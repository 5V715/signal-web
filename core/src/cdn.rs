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
//! Content-Length or chunk size over the cap ends the download when its
//! header or size line is parsed, before the data arrives, as
//! [`Download::TooLarge`].
//!
//! Callers cannot pick the host, path or cdn number: [`download`] derives all
//! three from the pointer via [`cdn_location`]. A stalled CDN or relay cannot
//! hang a download: no bytes for [`IDLE_TIMEOUT_MS`] or a total time over
//! [`DOWNLOAD_TIMEOUT_MS`] is a [`CoreError::Network`].
//!
//! History archives ([`download_archive`]) may be larger than any attachment
//! (up to [`crate::backup::MAX_ARCHIVE_BYTES`]): their 200 body is parsed
//! with [`ResponseParser::for_large_body`] (the declared length is reserved
//! once, so memory peaks at the archive size), and their deadline scales
//! with the declared length ([`archive_deadline_ms`]): a slow but moving link
//! is never cut off by a fixed total time.

use crate::CoreError;
use crate::chat::{Clock, Transport};
use crate::client::{TransportFactory, USER_AGENT};
use crate::model::AttachmentRef;
use crate::net::http::{Request, Response, ResponseParser};
use crate::net::tls::{Roots, TlsStream, roots_for_host};
use futures::FutureExt;

/// The CDN hosts by cdn number 0, 2, 3 (there is no cdn 1).
pub const CDN_HOSTS: [&str; 3] = ["cdn.signal.org", "cdn2.signal.org", "cdn3.signal.org"];
/// Deadline for the whole download (connect, request and body).
pub const DOWNLOAD_TIMEOUT_MS: u64 = 120_000;
/// Longest wait for the next bytes from the tunnel.
pub const IDLE_TIMEOUT_MS: u64 = 30_000;
/// Time for connecting and the response head of a history archive, and the
/// fixed part of its deadline ([`archive_deadline_ms`]).
pub const ARCHIVE_DOWNLOAD_BASE_MS: u64 = 10 * 60_000;
/// The slowest link an archive download must still finish on: 256 kbit/s.
pub const ARCHIVE_MIN_BYTES_PER_S: u64 = 256_000 / 8;

/// Deadline (ms from the start) of a history archive download whose body
/// is `len` bytes: [`ARCHIVE_DOWNLOAD_BASE_MS`] plus `len` at
/// [`ARCHIVE_MIN_BYTES_PER_S`]. The idle timeout still applies.
pub fn archive_deadline_ms(len: u64) -> u64 {
    ARCHIVE_DOWNLOAD_BASE_MS.saturating_add(len.saturating_mul(1000) / ARCHIVE_MIN_BYTES_PER_S)
}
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
    /// HTTP 200 with a body over `max_bytes`: it cannot match the pointer.
    TooLarge,
}

fn net(msg: impl std::fmt::Display) -> CoreError {
    CoreError::Network(format!("cdn: {msg}"))
}

fn bad_pointer(msg: &str) -> CoreError {
    CoreError::Protocol(format!("attachment pointer: {msg}"))
}

/// `^[A-Za-z0-9_-]{1,256}$`
pub(crate) fn valid_cdn_key(key: &str) -> bool {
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

/// Host and path of a link-and-sync history archive (`cdn{n}/attachments/<key>`,
/// fact sheet §2.4.4): cdn 0, 2 or 3 and a key of the `cdnKey` form, else an
/// error. Never a free-form host or path.
pub fn archive_location(cdn: u32, key: &str) -> Result<(&'static str, String), CoreError> {
    let host = match cdn {
        0 => CDN_HOSTS[0],
        2 => CDN_HOSTS[1],
        3 => CDN_HOSTS[2],
        n => {
            return Err(CoreError::Protocol(format!(
                "history archive: unknown cdn number {n}"
            )));
        }
    };
    if !valid_cdn_key(key) {
        return Err(CoreError::Protocol("history archive: malformed key".into()));
    }
    Ok((host, format!("/attachments/{key}")))
}

/// Download a history archive (no auth, Signal roots only, through a fresh
/// transport). The 200 body is capped by `max_bytes`
/// ([`crate::backup::MAX_ARCHIVE_BYTES`]) and held in memory only; 404 and
/// 410 (and 403 on cdn 0) are [`Download::Gone`]. `on_bytes(n)` is called
/// after each piece that arrives with `n`, the response bytes (head and
/// body) received so far; callers throttle what they make of it.
pub async fn download_archive<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    cdn: u32,
    key: &str,
    max_bytes: u64,
    on_bytes: &dyn Fn(u64),
) -> Result<Download, CoreError> {
    let (host, path) = archive_location(cdn, key)?;
    let roots = roots_for_host(host).ok_or_else(|| net(format!("refusing unknown host {host}")))?;
    download_timed(
        factory,
        clock,
        Target {
            host,
            path: &path,
            cdn_number: cdn,
            archive: true,
        },
        max_bytes,
        roots,
        archive_deadline_ms(max_bytes),
        on_bytes,
    )
    .await
}

/// Like [`download_archive`] with test roots. Location rules are the same.
#[cfg(test)]
pub(crate) async fn download_archive_with_roots<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    cdn: u32,
    key: &str,
    max_bytes: u64,
    roots: Roots,
    on_bytes: &dyn Fn(u64),
) -> Result<Download, CoreError> {
    let (host, path) = archive_location(cdn, key)?;
    download_timed(
        factory,
        clock,
        Target {
            host,
            path: &path,
            cdn_number: cdn,
            archive: true,
        },
        max_bytes,
        roots,
        archive_deadline_ms(max_bytes),
        on_bytes,
    )
    .await
}

/// Download the blob `r` points to through a fresh transport. Host, path
/// and cdn number (which decides whether a 403 means "gone": cdn 0 only)
/// all come from [`cdn_location`]; `max_bytes` caps the 200 body (pass
/// [`crate::attachment::max_ciphertext_len`] of `r.size`).
pub async fn download<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    r: &AttachmentRef,
    max_bytes: u64,
) -> Result<Download, CoreError> {
    let (host, path) = cdn_location(r)?;
    let roots = roots_for_host(host).ok_or_else(|| net(format!("refusing unknown host {host}")))?;
    download_timed(
        factory,
        clock,
        Target {
            host,
            path: &path,
            cdn_number: r.cdn_number,
            archive: false,
        },
        max_bytes,
        roots,
        DOWNLOAD_TIMEOUT_MS,
        &|_| {},
    )
    .await
}

/// Like [`download`] with test roots. Location rules are the same.
#[cfg(test)]
pub(crate) async fn download_with_roots<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    r: &AttachmentRef,
    max_bytes: u64,
    roots: Roots,
) -> Result<Download, CoreError> {
    let (host, path) = cdn_location(r)?;
    download_timed(
        factory,
        clock,
        Target {
            host,
            path: &path,
            cdn_number: r.cdn_number,
            archive: false,
        },
        max_bytes,
        roots,
        DOWNLOAD_TIMEOUT_MS,
        &|_| {},
    )
    .await
}

/// Where one download goes: host, path and the cdn number (which decides
/// whether a 403 means "gone"); `archive`: a history archive (large body,
/// deadline scaled by its declared length).
struct Target<'a> {
    host: &'static str,
    path: &'a str,
    cdn_number: u32,
    archive: bool,
}

/// Races the download against the overall deadline `total_ms` (for an
/// archive the ceiling; its own deadline follows from the declared length).
async fn download_timed<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    target: Target<'_>,
    max_bytes: u64,
    roots: Roots,
    total_ms: u64,
    on_bytes: &dyn Fn(u64),
) -> Result<Download, CoreError> {
    let work = download_inner(factory, clock, target, max_bytes, roots, on_bytes).fuse();
    let deadline = clock.sleep_ms(total_ms).fuse();
    futures::pin_mut!(work, deadline);
    futures::select_biased! {
        r = work => r,
        _ = deadline => Err(net("download timed out")),
    }
}

async fn flush<T: Transport>(tls: &mut TlsStream, transport: &T) -> Result<(), CoreError> {
    let out = tls.take_network();
    if out.is_empty() {
        return Ok(());
    }
    transport.send(&out).await
}

async fn download_inner<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    target: Target<'_>,
    max_bytes: u64,
    roots: Roots,
    on_bytes: &dyn Fn(u64),
) -> Result<Download, CoreError> {
    let Target {
        host,
        path,
        cdn_number,
        archive,
    } = target;
    let started = clock.now_ms();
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
    let mut parser = if archive {
        ResponseParser::for_large_body(max_bytes, ERROR_BODY_LIMIT)
    } else {
        ResponseParser::with_body_limits(max_bytes, ERROR_BODY_LIMIT)
    };
    // An archive's own deadline, once its length is declared.
    let deadline = |p: &ResponseParser| {
        if archive {
            p.declared_len()
                .map(|n| started.saturating_add(archive_deadline_ms(n)))
        } else {
            None
        }
    };
    let resp = match read_response(
        &mut tls,
        &transport,
        clock,
        &mut parser,
        on_bytes,
        &deadline,
    )
    .await
    {
        Ok(resp) => resp,
        // A 200 over the cap is the blob's fault, not the network's.
        Err(_) if parser.body_too_large() == Some(200) => return Ok(Download::TooLarge),
        Err(e) => return Err(e),
    };
    // Best effort: the response is complete, a failed close changes nothing.
    tls.send_close_notify();
    let _ = flush(&mut tls, &transport).await;
    classify(resp, cdn_number)
}

/// `transport.recv()`, failing after [`IDLE_TIMEOUT_MS`] without bytes.
async fn recv_idle<T: Transport, C: Clock>(
    transport: &T,
    clock: &C,
) -> Result<Option<Vec<u8>>, CoreError> {
    let recv = transport.recv().fuse();
    let idle = clock.sleep_ms(IDLE_TIMEOUT_MS).fuse();
    futures::pin_mut!(recv, idle);
    futures::select_biased! {
        r = recv => r,
        _ = idle => Err(net("no data from the CDN (idle timeout)")),
    }
}

/// Read one response. `deadline(parser)` may name a local clock time (ms)
/// past which arriving bytes end the download as timed out (a stall ends it
/// through the idle timeout).
async fn read_response<T: Transport, C: Clock>(
    tls: &mut TlsStream,
    transport: &T,
    clock: &C,
    parser: &mut ResponseParser,
    on_bytes: &dyn Fn(u64),
    deadline: &dyn Fn(&ResponseParser) -> Option<u64>,
) -> Result<Response, CoreError> {
    let mut received: u64 = 0;
    loop {
        flush(tls, transport).await?;
        let Some(data) = recv_idle(transport, clock).await? else {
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
            if plain.is_empty() {
                continue;
            }
            received = received.saturating_add(plain.len() as u64);
            on_bytes(received);
            if let Some(r) = parser.push(&plain)? {
                return Ok(r);
            }
            if deadline(parser).is_some_and(|d| clock.now_ms() > d) {
                return Err(net("download timed out"));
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
