// SPDX-License-Identifier: AGPL-3.0-only

//! Test harness shared by the chat and client tests: in-memory transport
//! pipes, a manual clock, a throwaway PKI and a fake TLS/WebSocket server.

use crate::CoreError;
use crate::chat::proto::WebSocketMessage;
use crate::chat::{Clock, Transport};
use crate::store::{KvBackend, MemoryBackend};
use async_trait::async_trait;
use futures::StreamExt;
use futures::channel::mpsc;
use prost::Message;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Poll, Waker};

pub(crate) struct Pipe {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: futures::lock::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

pub(crate) fn pipe() -> (Pipe, Pipe) {
    let (t1, r1) = mpsc::unbounded();
    let (t2, r2) = mpsc::unbounded();
    (
        Pipe {
            tx: t1,
            rx: futures::lock::Mutex::new(r2),
        },
        Pipe {
            tx: t2,
            rx: futures::lock::Mutex::new(r1),
        },
    )
}

#[async_trait(?Send)]
impl Transport for Pipe {
    async fn send(&self, data: &[u8]) -> Result<(), CoreError> {
        self.tx
            .unbounded_send(data.to_vec())
            .map_err(|_| CoreError::Network("pipe closed".into()))
    }
    async fn recv(&self) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.rx.lock().await.next().await)
    }
}

#[derive(Clone, Default)]
pub(crate) struct FakeClock {
    now: Rc<Cell<u64>>,
    timers: Rc<RefCell<Vec<Waker>>>,
}

impl FakeClock {
    pub(crate) fn advance(&self, ms: u64) {
        self.now.set(self.now.get() + ms);
        for w in self.timers.borrow_mut().drain(..) {
            w.wake();
        }
    }
}

#[async_trait(?Send)]
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now.get()
    }
    async fn sleep_ms(&self, ms: u64) {
        let deadline = self.now.get() + ms;
        futures::future::poll_fn(|cx| {
            if self.now.get() >= deadline {
                Poll::Ready(())
            } else {
                self.timers.borrow_mut().push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

#[derive(Clone)]
pub(crate) struct Pki {
    pub(crate) ca_der: CertificateDer<'static>,
    leaf_der: CertificateDer<'static>,
    leaf_key: Vec<u8>,
}

pub(crate) fn make_pki(host: &str) -> Pki {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "test ca");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = p.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(p, ca_key);
    let leaf_params = CertificateParams::new(vec![host.to_string()]).unwrap();
    let k = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&k, &issuer).unwrap();
    Pki {
        ca_der: ca.der().clone(),
        leaf_der: leaf.der().clone(),
        leaf_key: k.serialize_der(),
    }
}

pub(crate) struct FakeServer {
    conn: ServerConnection,
    io: Pipe,
    plain: Vec<u8>,
    hold: Option<Vec<u8>>,
}

impl FakeServer {
    pub(crate) fn new(pki: &Pki, io: Pipe) -> Self {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.leaf_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key.clone())),
            )
            .unwrap();
        Self {
            conn: ServerConnection::new(Arc::new(cfg)).unwrap(),
            io,
            plain: Vec::new(),
            hold: None,
        }
    }

    pub(crate) fn flush(&mut self) {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut out).unwrap();
        }
        if out.is_empty() {
            return;
        }
        match &mut self.hold {
            Some(h) => h.extend_from_slice(&out),
            None => {
                let _ = self.io.tx.unbounded_send(out);
            }
        }
    }

    /// Pull more bytes from the client; false once the client side is gone.
    pub(crate) async fn fill(&mut self) -> bool {
        self.flush();
        let data = self.io.rx.lock().await.next().await;
        let Some(data) = data else { return false };
        let mut s = &data[..];
        let mut buf = [0u8; 4096];
        while !s.is_empty() {
            self.conn.read_tls(&mut s).unwrap();
            self.conn.process_new_packets().unwrap();
            // rustls buffers little plaintext: drain after every step.
            loop {
                match self.conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => self.plain.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        }
        self.flush();
        true
    }

    pub(crate) async fn need(&mut self, n: usize) -> bool {
        while self.plain.len() < n {
            if !self.fill().await {
                return false;
            }
        }
        true
    }

    pub(crate) async fn read_http_head(&mut self) -> String {
        loop {
            if let Some(p) = self.plain.windows(4).position(|w| w == b"\r\n\r\n") {
                let head: Vec<u8> = self.plain.drain(..p + 4).collect();
                return String::from_utf8(head).unwrap();
            }
            assert!(self.fill().await, "client went away during upgrade");
        }
    }

    /// Like [`Self::read_http_head`], but `None` when the client goes away.
    pub(crate) async fn try_read_http_head(&mut self) -> Option<String> {
        loop {
            if let Some(p) = self.plain.windows(4).position(|w| w == b"\r\n\r\n") {
                let head: Vec<u8> = self.plain.drain(..p + 4).collect();
                return Some(String::from_utf8(head).unwrap());
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// The next `n` plaintext bytes from the client; `None` if it goes away
    /// first.
    pub(crate) async fn read_exact(&mut self, n: usize) -> Option<Vec<u8>> {
        if !self.need(n).await {
            return None;
        }
        Some(self.plain.drain(..n).collect())
    }

    /// Payload of the next masked client data frame; None on close/EOF.
    pub(crate) async fn read_ws(&mut self) -> Option<Vec<u8>> {
        if !self.need(2).await {
            return None;
        }
        let opcode = self.plain[0] & 0x0f;
        let mut len = (self.plain[1] & 0x7f) as usize;
        let mut hdr = 2;
        if len == 126 {
            if !self.need(4).await {
                return None;
            }
            len = u16::from_be_bytes([self.plain[2], self.plain[3]]) as usize;
            hdr = 4;
        } else if len == 127 {
            if !self.need(10).await {
                return None;
            }
            len = u64::from_be_bytes(self.plain[2..10].try_into().unwrap()) as usize;
            hdr = 10;
        }
        if !self.need(hdr + 4 + len).await {
            return None;
        }
        let mask: [u8; 4] = self.plain[hdr..hdr + 4].try_into().unwrap();
        let payload: Vec<u8> = self.plain[hdr + 4..hdr + 4 + len]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        self.plain.drain(..hdr + 4 + len);
        if opcode == 8 { None } else { Some(payload) }
    }

    pub(crate) fn write_plain(&mut self, data: &[u8]) {
        for chunk in data.chunks(16 * 1024) {
            self.conn.writer().write_all(chunk).unwrap();
            self.flush();
        }
    }

    /// Queue a TLS close_notify (sent with the next flush or release).
    pub(crate) fn close_notify(&mut self) {
        self.conn.send_close_notify();
        self.flush();
    }

    /// Start collecting server output instead of sending it.
    pub(crate) fn hold(&mut self) {
        self.hold = Some(Vec::new());
    }

    /// Send everything collected since `hold()` as ONE transport chunk.
    pub(crate) fn release(&mut self) {
        if let Some(h) = self.hold.take() {
            let _ = self.io.tx.unbounded_send(h);
        }
    }

    pub(crate) fn write_ws(&mut self, payload: &[u8]) {
        let mut f = vec![0x82];
        if payload.len() < 126 {
            f.push(payload.len() as u8);
        } else if payload.len() > 0xffff {
            f.push(127);
            f.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        } else {
            f.push(126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        f.extend_from_slice(payload);
        self.write_plain(&f);
    }

    pub(crate) async fn upgrade(&mut self) {
        let head = self.read_http_head().await;
        assert!(head.starts_with("GET /v1/websocket/ HTTP/1.1"), "{head}");
        assert!(
            head.contains("x-test: 1") || head.contains("X-Test: 1"),
            "{head}"
        );
        let key = head
            .lines()
            .find_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim())
            })
            .unwrap();
        let accept = crate::net::ws::accept_key(key);
        self.write_plain(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .as_bytes(),
        );
    }

    /// Read the upgrade request and answer it: 101 (WebSocket accepted) or
    /// any other status (no upgrade). Returns the request head.
    pub(crate) async fn accept(&mut self, status: u16) -> String {
        let head = self.read_http_head().await;
        if status == 101 {
            let key = header(&head, "sec-websocket-key").expect("ws key");
            let accept = crate::net::ws::accept_key(&key);
            self.write_plain(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .as_bytes(),
            );
        } else {
            self.write_plain(
                format!("HTTP/1.1 {status} Nope\r\nContent-Length: 0\r\n\r\n").as_bytes(),
            );
        }
        head
    }

    pub(crate) async fn read_msg(&mut self) -> Option<WebSocketMessage> {
        let p = self.read_ws().await?;
        Some(WebSocketMessage::decode(&p[..]).unwrap())
    }

    pub(crate) fn send_msg(&mut self, m: WebSocketMessage) {
        self.write_ws(&m.encode_to_vec());
    }
}

/// Value of header `name` (case-insensitive) in an HTTP request head.
pub(crate) fn header(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (n, v) = l.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

/// Backend that watches one physical key (that of the next `put` after
/// [`FailKey::capture_next_put`]): counts its `get`s and, with `fail` set,
/// fails them like a vault outage.
#[derive(Clone)]
pub(crate) struct FailKey {
    pub(crate) inner: MemoryBackend,
    capture: Rc<Cell<bool>>,
    /// The physical key whose `get`s fail (see [`Self::capture_next_put`]).
    pub(crate) key: Rc<std::cell::RefCell<Option<Vec<u8>>>>,
    pub(crate) fail: Rc<Cell<bool>>,
    pub(crate) key_gets: Rc<Cell<usize>>,
    /// The next `put` of this physical key fails (once).
    pub(crate) fail_put: Rc<std::cell::RefCell<Option<Vec<u8>>>>,
}

impl FailKey {
    pub(crate) fn new(inner: MemoryBackend) -> Self {
        Self {
            inner,
            capture: Rc::new(Cell::new(false)),
            key: Rc::default(),
            fail: Rc::new(Cell::new(true)),
            key_gets: Rc::new(Cell::new(0)),
            fail_put: Rc::default(),
        }
    }

    pub(crate) fn capture_next_put(&self) {
        self.capture.set(true);
    }
}

#[async_trait(?Send)]
impl KvBackend for FailKey {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        if self.key.borrow().as_deref() == Some(k) {
            self.key_gets.set(self.key_gets.get() + 1);
            if self.fail.get() {
                return Err(CoreError::Storage("injected outage".into()));
            }
        }
        self.inner.get(k).await
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        if self.fail_put.borrow().as_deref() == Some(k) {
            self.fail_put.borrow_mut().take();
            return Err(CoreError::Storage("injected failure".into()));
        }
        if self.capture.replace(false) {
            *self.key.borrow_mut() = Some(k.to_vec());
        }
        self.inner.put(k, v).await
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        self.inner.put_if_absent(k, v).await
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.inner.delete(k).await
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.inner.scan_prefix(p).await
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.inner.clear().await
    }
}

/// A fetched group state with every field set (members, endorsements,
/// server title "Server Secret Title", timer 3600 s at revision 7, fetched
/// at server second 1_800_000_000; no avatar path).
pub(crate) fn sample_group_state() -> crate::model::StoredGroupState {
    use crate::groups::state::{Endorsements, MembershipStatus};
    let a = libsignal_core::Aci::from_uuid_bytes([0x11; 16]);
    let b = libsignal_core::Aci::from_uuid_bytes([0x22; 16]);
    crate::model::StoredGroupState {
        revision: 7,
        server_title: Some("Server Secret Title".into()),
        timer_secs: Some(3600),
        announcements_only: true,
        terminated: false,
        members: vec![(a, true), (b, false)],
        our_status: MembershipStatus::Member { admin: true },
        endorsements: Some(Endorsements {
            expiration_secs: 1_800_086_400,
            per_member: vec![(b, zeroize::Zeroizing::new(vec![0x5e; 33]))],
        }),
        fetched_at_secs: 1_800_000_000,
        timer_revision: 7,
        avatar_path: None,
    }
}

/// A stored `V3` group record (key `master_key`, no archive title, `state`)
/// whose avatar path is `path`, written as is: `encode_group` refuses a
/// malformed path, so the bytes are spliced from a valid record (the path
/// is the record's tail: `Some` tag, length varint, bytes).
pub(crate) fn group_record_with_path(
    master_key: [u8; 32],
    mut state: crate::model::StoredGroupState,
    path: &str,
) -> Vec<u8> {
    const VALID: &str = "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBB";
    state.avatar_path = Some(VALID.into());
    let valid = crate::model::encode_group(&crate::model::GroupInfo {
        title: None,
        master_key,
        state: Some(state),
    })
    .unwrap();
    let cut = valid.len() - VALID.len() - 2;
    assert_eq!(&valid[cut..cut + 2], &[1, VALID.len() as u8]);
    let mut forged = valid[..cut].to_vec();
    forged.extend(postcard::to_allocvec(&Some(path)).unwrap());
    forged
}
