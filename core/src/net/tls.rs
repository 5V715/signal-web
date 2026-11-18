// SPDX-License-Identifier: AGPL-3.0-only

//! Sans-IO TLS 1.3 client with pinned trust roots.
//!
//! The browser reaches Signal through an untrusted byte relay, so this layer is
//! the only thing authenticating the server. Hard rules, enforced by
//! construction:
//! - TLS 1.3 only (no `tls12` feature of the production build, and the version
//!   list is restricted explicitly).
//! - Certificate verification is rustls' stock `WebPkiServerVerifier`; there is
//!   no custom verifier and no `dangerous_configuration`.
//! - Trust roots come only from [`Roots`]; production code has no variant or
//!   constructor that accepts caller-supplied roots.
//! - No client auth, no session resumption (no ticket state kept in memory).
//! - A transport EOF without `close_notify` is an error, never a clean end.

use crate::CoreError;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use std::io::{Read, Write};
use std::sync::Arc;

pub type Result<T> = std::result::Result<T, CoreError>;

/// Signal's private root certificates (the same two libsignal pins).
const SIGNAL_ROOT_DER: [&[u8]; 2] = [
    include_bytes!("../../res/signal.cer"),
    include_bytes!("../../res/signal-ed25519.cer"),
];

/// Which trust anchors to accept.
#[derive(Clone)]
pub enum Roots {
    /// Signal's own roots only (chat and storage services).
    Signal,
    /// Mozilla's public roots via `webpki-roots` (CDN hosts).
    Public,
    /// Test-only injected roots; does not exist outside `cfg(test)`.
    #[cfg(test)]
    Custom(Vec<CertificateDer<'static>>),
}

/// Map a Signal host to the roots it must be verified against. Exact,
/// case-sensitive match; unknown hosts yield `None` and callers must refuse.
pub fn roots_for_host(host: &str) -> Option<Roots> {
    match host {
        "chat.signal.org" | "storage.signal.org" => Some(Roots::Signal),
        "cdn.signal.org" | "cdn2.signal.org" | "cdn3.signal.org" => Some(Roots::Public),
        _ => None,
    }
}

fn net_err(what: &str, e: impl std::fmt::Display) -> CoreError {
    CoreError::Network(format!("tls: {what}: {e}"))
}

fn signal_root_store() -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    for der in SIGNAL_ROOT_DER {
        store
            .add(CertificateDer::from(der.to_vec()))
            .map_err(|e| net_err("bad pinned root", e))?;
    }
    Ok(store)
}

impl Roots {
    fn store(self) -> Result<RootCertStore> {
        match self {
            Roots::Signal => signal_root_store(),
            Roots::Public => Ok(RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            }),
            #[cfg(test)]
            Roots::Custom(certs) => {
                let mut store = RootCertStore::empty();
                for c in certs {
                    store.add(c).map_err(|e| net_err("bad test root", e))?;
                }
                Ok(store)
            }
        }
    }
}

/// `SystemTime` panics on wasm32-unknown-unknown, so read the browser clock.
#[cfg(target_arch = "wasm32")]
#[derive(Debug)]
struct JsTime;

#[cfg(target_arch = "wasm32")]
impl rustls::time_provider::TimeProvider for JsTime {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        let ms = js_sys::Date::now();
        if !ms.is_finite() || ms < 0.0 {
            return None; // verification fails closed without a time
        }
        Some(rustls::pki_types::UnixTime::since_unix_epoch(
            std::time::Duration::from_millis(ms as u64),
        ))
    }
}

fn client_config(roots: Roots) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    #[cfg(target_arch = "wasm32")]
    let builder = ClientConfig::builder_with_details(provider, Arc::new(JsTime));
    #[cfg(not(target_arch = "wasm32"))]
    let builder = ClientConfig::builder_with_provider(provider);
    let mut cfg = builder
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| net_err("protocol versions", e))?
        .with_root_certificates(roots.store()?)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

/// A TLS client connection driven entirely by the caller's byte pushes/pulls.
pub struct TlsStream {
    conn: ClientConnection,
    /// Peer sent close_notify (clean end of stream).
    closed: bool,
    /// Transport EOF seen (via `feed_eof`).
    eof: bool,
    /// Sticky failure; once set every operation errors.
    failed: Option<String>,
    /// Truncation (EOF without close_notify) to report after buffered data.
    truncated: bool,
}

impl TlsStream {
    /// `host` must be a DNS name (it becomes SNI and the name the certificate
    /// is verified against); IP literals are refused.
    pub fn new(host: &str, roots: Roots) -> Result<Self> {
        let name = match ServerName::try_from(host.to_owned()) {
            Ok(n @ ServerName::DnsName(_)) => n,
            _ => return Err(net_err("invalid server name", host)),
        };
        let conn = ClientConnection::new(client_config(roots)?, name)
            .map_err(|e| net_err("connection setup", e))?;
        // Never refuse input for plaintext backpressure (memory is bounded by
        // what the caller feeds); refusing would silently drop ciphertext.
        let mut conn = conn;
        conn.set_buffer_limit(None);
        Ok(Self {
            conn,
            closed: false,
            eof: false,
            failed: None,
            truncated: false,
        })
    }

    fn check(&self) -> Result<()> {
        match &self.failed {
            Some(m) => Err(CoreError::Network(m.clone())),
            None => Ok(()),
        }
    }

    fn fail(&mut self, e: impl std::fmt::Display) -> CoreError {
        let m = format!("tls: {e}");
        self.failed = Some(m.clone());
        CoreError::Network(m)
    }

    /// Push ciphertext received from the tunnel.
    pub fn feed_network(&mut self, mut data: &[u8]) -> Result<()> {
        self.check()?;
        if self.eof {
            return Err(self.fail("data after EOF"));
        }
        while !data.is_empty() {
            let n = match self.conn.read_tls(&mut data) {
                Ok(n) => n,
                Err(e) => return Err(self.fail(e)),
            };
            if let Err(e) = self.conn.process_new_packets() {
                // rustls has queued the alert; take_network() still returns it.
                return Err(self.fail(e));
            }
            if n == 0 {
                // Unreachable with the buffer limit disabled; fail closed.
                return Err(self.fail("transport buffer refused input"));
            }
        }
        Ok(())
    }

    /// Tell the stream the transport hit EOF. Without a prior close_notify the
    /// next `read_app` (after buffered data) reports truncation.
    pub fn feed_eof(&mut self) -> Result<()> {
        self.check()?;
        if self.eof {
            return Ok(());
        }
        self.eof = true;
        match self.conn.read_tls(&mut &[][..]) {
            Ok(_) => {}
            Err(e) => return Err(self.fail(e)),
        }
        if let Err(e) = self.conn.process_new_packets() {
            return Err(self.fail(e));
        }
        Ok(())
    }

    /// Ciphertext to write to the tunnel (handshake flights, records, alerts).
    pub fn take_network(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            if self.conn.write_tls(&mut out).is_err() {
                break; // Vec writes cannot fail
            }
        }
        out
    }

    /// Queue plaintext; buffered until the handshake completes.
    pub fn write_app(&mut self, data: &[u8]) -> Result<()> {
        self.check()?;
        self.conn
            .writer()
            .write_all(data)
            .map_err(|e| net_err("write", e))
    }

    /// Drain decrypted plaintext. Empty means "nothing yet" (or clean EOF, see
    /// [`Self::is_closed`]). A transport EOF without close_notify is an `Err`
    /// once buffered data has been returned.
    pub fn read_app(&mut self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match self.conn.reader().read(&mut buf) {
                Ok(0) => {
                    self.closed = true;
                    break;
                }
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    self.truncated = true;
                    break;
                }
                Err(e) => return Err(self.fail(e)),
            }
        }
        // With buffered data, return it now; the error is raised on the next call.
        if self.truncated && out.is_empty() {
            return Err(self.fail("connection closed without close_notify (truncation)"));
        }
        Ok(out)
    }

    /// Queue a close_notify alert for the peer.
    pub fn send_close_notify(&mut self) {
        self.conn.send_close_notify();
    }

    pub fn is_handshaking(&self) -> bool {
        self.conn.is_handshaking()
    }

    /// True once the peer cleanly closed (close_notify received and all
    /// plaintext consumed by `read_app`).
    pub fn is_closed(&self) -> bool {
        self.closed
    }
}

#[cfg(test)]
mod tests;
