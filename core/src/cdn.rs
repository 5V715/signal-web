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
//! [`attachment_deadline_ms`] is a [`CoreError::Network`].
//!
//! Profile and group pictures ([`download_cdn0`], signal-facts §2.8.5)
//! always go to cdn 0 (`cdn.signal.org`); their path must be an avatar path
//! in an exact server format ([`crate::profile::valid_avatar_path`]).
//!
//! History archives ([`download_archive`]) may be larger than any attachment
//! (up to [`crate::backup::MAX_ARCHIVE_BYTES`]): their 200 body is parsed
//! with [`ResponseParser::for_large_body`] (the declared length is reserved
//! once, so memory peaks at the archive size), and their deadline scales
//! with the declared length ([`archive_deadline_ms`]): a slow but moving link
//! is never cut off by a fixed total time.

use crate::CoreError;
use crate::chat::Clock;
use crate::client::{TransportFactory, USER_AGENT};
use crate::model::AttachmentRef;
use crate::net::http::{Request, Response, ResponseParser};
use crate::net::oneshot::{Hooks, Labels, flush, read_response};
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

/// Deadline (ms from the start) of an attachment download whose body is at
/// most `len` bytes (`len` is the ciphertext upper bound,
/// `max_ciphertext_len`): never below [`DOWNLOAD_TIMEOUT_MS`], and scaled by
/// `len` at [`ARCHIVE_MIN_BYTES_PER_S`] (no archive base) so a 100 MiB
/// attachment on a slow but moving link is not cut off. The idle timeout
/// still applies.
pub fn attachment_deadline_ms(len: u64) -> u64 {
    DOWNLOAD_TIMEOUT_MS.max(len.saturating_mul(1000) / ARCHIVE_MIN_BYTES_PER_S)
}
/// Largest `cdnKey` accepted (the server issues 20-character keys).
const MAX_CDN_KEY_LEN: usize = 256;
/// Body cap for non-2xx answers (their bodies are read, then discarded).
const ERROR_BODY_LIMIT: u64 = 64 * 1024;
/// Error texts of the shared response reader.
const LABELS: Labels = Labels {
    prefix: "cdn",
    idle: "no data from the CDN (idle timeout)",
    deadline: "download timed out",
};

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
        attachment_deadline_ms(max_bytes),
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
        attachment_deadline_ms(max_bytes),
        &|_| {},
    )
    .await
}

/// Path of a picture blob on cdn 0: `/` + an avatar path in one of the
/// exact server formats ([`crate::profile::valid_avatar_path`], `profiles/`
/// or `groups/`), else a fixed error that names no path. Callers validate
/// first; this check keeps a free-form path from ever reaching the CDN.
fn cdn0_picture_path(path: &str) -> Result<String, CoreError> {
    if crate::profile::valid_avatar_path(path, "profiles/")
        || crate::profile::valid_avatar_path(path, "groups/")
    {
        Ok(format!("/{path}"))
    } else {
        Err(CoreError::Protocol("picture: malformed avatar path".into()))
    }
}

/// Download a profile or group avatar blob from cdn 0 (`cdn.signal.org`,
/// no auth, Signal roots only, a fresh transport; signal-facts §2.8.5).
/// `path` is the avatar path (`profiles/…` or `groups/…/…`, without a
/// leading slash). The 200 body is capped by `max_bytes`
/// ([`crate::profile::MAX_PICTURE_BLOB`]); 403 (cdn 0's "missing", D3),
/// 404 and 410 are [`Download::Gone`]. Deadline: [`attachment_deadline_ms`].
pub async fn download_cdn0<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    path: &str,
    max_bytes: u64,
) -> Result<Download, CoreError> {
    let path = cdn0_picture_path(path)?;
    let host = CDN_HOSTS[0];
    let roots = roots_for_host(host).ok_or_else(|| net("refusing unknown host"))?;
    download_cdn0_inner(factory, clock, &path, max_bytes, roots).await
}

/// Like [`download_cdn0`] with test roots. Path rules are the same.
#[cfg(test)]
pub(crate) async fn download_cdn0_with_roots<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    path: &str,
    max_bytes: u64,
    roots: Roots,
) -> Result<Download, CoreError> {
    let path = cdn0_picture_path(path)?;
    download_cdn0_inner(factory, clock, &path, max_bytes, roots).await
}

async fn download_cdn0_inner<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    path: &str,
    max_bytes: u64,
    roots: Roots,
) -> Result<Download, CoreError> {
    download_timed(
        factory,
        clock,
        Target {
            host: CDN_HOSTS[0],
            path,
            cdn_number: 0,
            archive: false,
        },
        max_bytes,
        roots,
        attachment_deadline_ms(max_bytes),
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
        IDLE_TIMEOUT_MS,
        &LABELS,
        Hooks {
            on_bytes: Some(on_bytes),
            deadline: Some(&deadline),
        },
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
