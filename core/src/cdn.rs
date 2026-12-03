// SPDX-License-Identifier: AGPL-3.0-only

//! Attachment download from Signal's CDNs over the relay tunnel.
//!
//! One TLS 1.3 connection per download (TLS terminates here, as for chat),
//! one `GET /attachments/<id>` with `Connection: close`, no auth headers
//! (fact sheet 1.2). Locations follow fact sheet 1.1: cdn 0 → `cdn.signal.org`
//! with the decimal `cdnId`, cdn 2/3 → `cdn2`/`cdn3.signal.org` with the
//! `cdnKey`. The key is validated against `^[A-Za-z0-9_-]{1,256}$`, so it
//! needs no URL encoding and can never change the path or the host.
//!
//! Expiry (fact sheet 1.6, D3): 404 on any CDN, 403 on cdn 0 and 410 (never
//! seen, harmless) are [`Download::Gone`]; every other non-200 answer is a
//! [`CoreError::Network`]. The body of a 200 is capped by the caller's
//! `max_bytes` (see [`crate::attachment::max_ciphertext_len`]); a declared
//! Content-Length or chunk size over the cap fails when its header or size
//! line is parsed, before the data arrives.

use crate::CoreError;
use crate::chat::Transport;
use crate::client::{TransportFactory, USER_AGENT};
use crate::model::AttachmentRef;
use crate::net::http::{Request, Response, ResponseParser};
use crate::net::tls::{Roots, TlsStream, roots_for_host};

/// The CDN hosts by cdn number 0, 2, 3 (there is no cdn 1).
pub const CDN_HOSTS: [&str; 3] = ["cdn.signal.org", "cdn2.signal.org", "cdn3.signal.org"];
/// Largest `cdnKey` accepted (the server issues 20-character keys).
const MAX_CDN_KEY_LEN: usize = 256;
/// Body cap for non-2xx answers (their bodies are read, then discarded).
const ERROR_BODY_LIMIT: u64 = 64 * 1024;
/// Largest ciphertext fed to TLS per `feed_network`, so plaintext stays bounded.
const FEED_CHUNK: usize = 256 * 1024;

/// Outcome of a CDN download.
#[derive(Debug, PartialEq, Eq)]
pub enum Download {
    /// HTTP 200: the encrypted blob.
    Ok(Vec<u8>),
    /// The CDN no longer has the blob (expired or never existed).
    Gone,
}

fn net(msg: impl std::fmt::Display) -> CoreError {
    CoreError::Network(format!("cdn: {msg}"))
}

fn bad_pointer(msg: &str) -> CoreError {
    CoreError::Protocol(format!("attachment pointer: {msg}"))
}

/// `^[A-Za-z0-9_-]{1,256}$`
fn valid_cdn_key(key: &str) -> bool {
    (1..=MAX_CDN_KEY_LEN).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Host and path of an attachment's blob. Never a free-form host: unknown
/// cdn numbers, a missing locator or a malformed key are errors.
pub fn cdn_location(r: &AttachmentRef) -> Result<(&'static str, String), CoreError> {
    match r.cdn_number {
        0 => match r.cdn_id {
            // cdnId 0 means "absent" (Desktop processDataMessage).
            Some(id) if id != 0 => Ok((CDN_HOSTS[0], format!("/attachments/{id}"))),
            _ => Err(bad_pointer("cdn 0 without cdnId")),
        },
        2 | 3 => {
            let key = r
                .cdn_key
                .as_deref()
                .ok_or_else(|| bad_pointer("missing cdnKey"))?;
            if !valid_cdn_key(key) {
                return Err(bad_pointer("malformed cdnKey"));
            }
            let host = if r.cdn_number == 2 {
                CDN_HOSTS[1]
            } else {
                CDN_HOSTS[2]
            };
            Ok((host, format!("/attachments/{key}")))
        }
        n => Err(bad_pointer(&format!("unknown cdn number {n}"))),
    }
}

/// Download `path` from `host` (one of [`CDN_HOSTS`]) through a fresh
/// transport. `cdn_number` decides whether a 403 means "gone" (cdn 0 only);
/// `max_bytes` caps the 200 body.
pub async fn download<F: TransportFactory>(
    factory: &F,
    host: &str,
    path: &str,
    cdn_number: u32,
    max_bytes: u64,
) -> Result<Download, CoreError> {
    if !CDN_HOSTS.contains(&host) {
        return Err(net(format!("refusing non-CDN host {host}")));
    }
    let roots = roots_for_host(host).ok_or_else(|| net(format!("refusing unknown host {host}")))?;
    download_inner(factory, host, path, cdn_number, max_bytes, roots).await
}

#[cfg(test)]
pub(crate) async fn download_with_roots<F: TransportFactory>(
    factory: &F,
    host: &str,
    path: &str,
    cdn_number: u32,
    max_bytes: u64,
    roots: Roots,
) -> Result<Download, CoreError> {
    download_inner(factory, host, path, cdn_number, max_bytes, roots).await
}

async fn flush<T: Transport>(tls: &mut TlsStream, transport: &T) -> Result<(), CoreError> {
    let out = tls.take_network();
    if out.is_empty() {
        return Ok(());
    }
    transport.send(&out).await
}

async fn download_inner<F: TransportFactory>(
    factory: &F,
    host: &str,
    path: &str,
    cdn_number: u32,
    max_bytes: u64,
    roots: Roots,
) -> Result<Download, CoreError> {
    let request = Request {
        method: "GET".into(),
        path: path.into(),
        headers: vec![
            ("Host".into(), host.into()),
            ("User-Agent".into(), USER_AGENT.into()),
            ("Connection".into(), "close".into()),
        ],
        body: Vec::new(),
    }
    .encode()?;
    let mut tls = TlsStream::new(host, roots)?;
    tls.write_app(&request)?;
    let transport = factory.open(host).await?;
    let mut parser = ResponseParser::with_body_limits(max_bytes, ERROR_BODY_LIMIT);
    let resp = read_response(&mut tls, &transport, &mut parser).await?;
    // Best effort: the response is complete, a failed close changes nothing.
    tls.send_close_notify();
    let _ = flush(&mut tls, &transport).await;
    classify(resp, cdn_number)
}

async fn read_response<T: Transport>(
    tls: &mut TlsStream,
    transport: &T,
    parser: &mut ResponseParser,
) -> Result<Response, CoreError> {
    loop {
        flush(tls, transport).await?;
        let Some(data) = transport.recv().await? else {
            // Plaintext still buffered before the EOF may finish the
            // response; otherwise read_app reports truncation.
            tls.feed_eof()?;
            let plain = tls.read_app()?;
            if !plain.is_empty()
                && let Some(r) = parser.push(&plain)?
            {
                return Ok(r);
            }
            tls.read_app()?;
            return Err(net("tunnel closed before the response was complete"));
        };
        for chunk in data.chunks(FEED_CHUNK) {
            tls.feed_network(chunk)?;
            let plain = tls.read_app()?;
            if !plain.is_empty()
                && let Some(r) = parser.push(&plain)?
            {
                return Ok(r);
            }
        }
        if tls.is_closed() {
            return Err(net("server closed before the response was complete"));
        }
    }
}

fn classify(resp: Response, cdn_number: u32) -> Result<Download, CoreError> {
    match resp.status {
        200 => Ok(Download::Ok(resp.body)),
        404 | 410 => Ok(Download::Gone),
        // cdn 0 answers 403 for expired blobs (fact sheet 1.6, D3).
        403 if cdn_number == 0 => Ok(Download::Gone),
        s => Err(net(format!("HTTP {s}"))),
    }
}

#[cfg(test)]
mod tests;
