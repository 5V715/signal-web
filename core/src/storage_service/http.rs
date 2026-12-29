// SPDX-License-Identifier: AGPL-3.0-only

//! The storage service's HTTP calls (research §1.1-§1.3): three reads and
//! the one write, the pin list (signal-facts §7.9):
//!
//! - [`credentials`]: `GET /v1/storage/auth` on the chat service (JSON
//!   `{username, password}`), fresh for each sync and kept in memory only
//!   (Desktop fetches them every sync, storage.preload.ts L1630).
//! - [`fetch_manifest`]: `GET /v1/storage/manifest`, or
//!   `/v1/storage/manifest/version/{after}` for one newer than `after`
//!   (WebAPI.preload.ts L2219-2245). 204: [`ManifestAnswer::Same`]; 404:
//!   [`ManifestAnswer::NoManifest`] (Desktop creates and uploads one;
//!   signal-web never creates one, DIFFERS).
//! - [`read_items`]: `PUT /v1/storage/read` with a `ReadOperation` of at
//!   most [`MAX_READ_KEYS`] keys (storageConstants.std.ts L4-5).
//! - [`write_items`]: `PUT /v1/storage/` with one encoded
//!   `WriteOperation` (Desktop `modifyStorageRecords`, WebAPI.preload.ts
//!   L871, L2264-2280): [`WriteAnswer::Written`] or, on 409 (the server
//!   holds a newer manifest), [`WriteAnswer::Conflict`]. Only the pin job
//!   ([`super::sync::run_pin`]) calls it.
//!
//! Each storage call is one TLS 1.3 connection to `storage.signal.org`
//! (Signal roots only) with one request and `Connection: close`, through
//! [`crate::net::storage_host`] (shared with [`crate::groups::fetch`]).
//! Authorization is `Basic base64(username:password)` of the storage
//! credentials; the chat credentials never go there. The header and the
//! encoded request live in zeroized buffers. Every answer with a status
//! below 500 must carry `x-signal-timestamp`, else it is a network error: a
//! CDN in front of the server has answered by itself, and acting on it
//! could be destructive (WebAPI.preload.ts L544-567). Errors are fixed
//! strings with at most the status.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use prost::Message;
use serde::Deserialize;
use std::fmt;
use zeroize::Zeroizing;

use super::proto;
use crate::CoreError;
use crate::chat::Clock;
use crate::client::TransportFactory;
use crate::net::oneshot::Labels;
use crate::net::storage_host::{STORAGE_HOST, call, call_with_limits};
use crate::net::tls::{Roots, roots_for_host};
use crate::send::Requester;

/// Path of the storage credentials on the chat service.
pub(crate) const AUTH_PATH: &str = "/v1/storage/auth";
/// Path of the latest manifest.
pub(crate) const MANIFEST_PATH: &str = "/v1/storage/manifest";
/// Path of the record read.
pub(crate) const READ_PATH: &str = "/v1/storage/read";
/// Path of the write (Desktop `storageModify: 'v1/storage/'`, trailing
/// slash, WebAPI.preload.ts L871).
pub(crate) const WRITE_PATH: &str = "/v1/storage/";
/// Most keys per read (Desktop `MAX_READ_KEYS`, storageConstants.std.ts L4-5;
/// the server takes 5120).
pub(crate) const MAX_READ_KEYS: usize = 2500;
/// Largest manifest answer.
pub(crate) const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Largest read answer.
pub(crate) const MAX_READ_BYTES: u64 = 8 * 1024 * 1024;
const PROTOBUF: &str = "application/x-protobuf";
const LABELS: Labels = Labels {
    prefix: "storage",
    idle: "idle timeout",
    deadline: "timed out",
};

fn net(msg: &str) -> CoreError {
    CoreError::Network(format!("storage: {msg}"))
}

fn perr(msg: &str) -> CoreError {
    CoreError::Protocol(format!("storage: {msg}"))
}

fn status_err(status: u16) -> CoreError {
    CoreError::Network(format!("storage: HTTP {status}"))
}

/// Storage service credentials of one sync. Memory only; `Debug` prints
/// neither field.
pub(crate) struct Credentials {
    username: Zeroizing<String>,
    password: Zeroizing<String>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(..)")
    }
}

impl Credentials {
    #[cfg(test)]
    pub(crate) fn new(username: &str, password: &str) -> Self {
        Self {
            username: Zeroizing::new(username.to_owned()),
            password: Zeroizing::new(password.to_owned()),
        }
    }

    /// `Basic base64(username:password)`, zeroized.
    fn basic(&self) -> Zeroizing<String> {
        let mut raw = Zeroizing::new(String::with_capacity(
            self.username.len() + 1 + self.password.len(),
        ));
        raw.push_str(&self.username);
        raw.push(':');
        raw.push_str(&self.password);
        let mut header = Zeroizing::new(String::with_capacity(6 + raw.len().div_ceil(3) * 4));
        header.push_str("Basic ");
        STANDARD.encode_string(raw.as_bytes(), &mut header);
        header
    }
}

/// A JSON string that is zeroized on drop.
struct SecretString(Zeroizing<String>);

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(|s| Self(Zeroizing::new(s)))
    }
}

/// The answer of `GET /v1/storage/auth` (WebAPI.preload.ts L1468-1471).
#[derive(Deserialize)]
struct AuthJson {
    username: SecretString,
    password: SecretString,
}

/// Fresh storage credentials from the chat service (`GET /v1/storage/auth`).
/// Non-200: `Network("storage: HTTP {s}")`. A body that is not
/// `{username, password}` with a non-empty username without `:` and a
/// non-empty password: a fixed protocol error.
pub(crate) async fn credentials<R: Requester>(chat: &R) -> Result<Credentials, CoreError> {
    let resp = chat.request("GET", AUTH_PATH, vec![], None).await?;
    let status = resp.status;
    let body = Zeroizing::new(resp.body);
    if status != 200 {
        return Err(status_err(status));
    }
    // serde_json's error text can quote the input: never passed on.
    let parsed: AuthJson =
        serde_json::from_slice(&body).map_err(|_| perr("malformed credentials"))?;
    drop(body);
    let (username, password) = (parsed.username.0, parsed.password.0);
    if username.is_empty() || username.contains(':') || password.is_empty() {
        return Err(perr("malformed credentials"));
    }
    Ok(Credentials { username, password })
}

/// What `GET /v1/storage/manifest[/version/{v}]` answered.
pub(crate) enum ManifestAnswer {
    /// 204: no manifest newer than the one asked after.
    Same,
    /// 404: the account has no manifest (nothing is created).
    NoManifest,
    /// 200: the (still encrypted) manifest.
    Found(proto::StorageManifest),
}

impl fmt::Debug for ManifestAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Same => "Same",
            Self::NoManifest => "NoManifest",
            Self::Found(_) => "Found(..)",
        })
    }
}

/// The latest manifest (`after == 0`) or the one newer than `after`.
pub(crate) async fn fetch_manifest<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    creds: &Credentials,
    after: u64,
) -> Result<ManifestAnswer, CoreError> {
    let roots = roots_for_host(STORAGE_HOST).ok_or_else(|| net("no roots for host"))?;
    fetch_manifest_with(roots, factory, clock, creds, after).await
}

/// [`fetch_manifest`] against `roots` (tests use their own TLS roots).
pub(crate) async fn fetch_manifest_with<F: TransportFactory, C: Clock>(
    roots: Roots,
    factory: &F,
    clock: &C,
    creds: &Credentials,
    after: u64,
) -> Result<ManifestAnswer, CoreError> {
    let path = if after == 0 {
        MANIFEST_PATH.to_owned()
    } else {
        format!("{MANIFEST_PATH}/version/{after}")
    };
    let request = encode_request("GET", path, creds, Vec::new())?;
    let resp = call(factory, clock, roots, &request, MAX_MANIFEST_BYTES, &LABELS).await?;
    drop(request);
    match resp.status {
        200 => {}
        204 => return Ok(ManifestAnswer::Same),
        404 => return Ok(ManifestAnswer::NoManifest),
        s => return Err(status_err(s)),
    }
    let manifest =
        proto::StorageManifest::decode(&resp.body[..]).map_err(|_| perr("malformed manifest"))?;
    Ok(ManifestAnswer::Found(manifest))
}

/// The records with the storage ids `keys` (at most [`MAX_READ_KEYS`]; none
/// makes no request).
pub(crate) async fn read_items<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    creds: &Credentials,
    keys: &[Vec<u8>],
) -> Result<Vec<proto::StorageItem>, CoreError> {
    let roots = roots_for_host(STORAGE_HOST).ok_or_else(|| net("no roots for host"))?;
    read_items_with(roots, factory, clock, creds, keys).await
}

/// [`read_items`] against `roots` (tests use their own TLS roots).
pub(crate) async fn read_items_with<F: TransportFactory, C: Clock>(
    roots: Roots,
    factory: &F,
    clock: &C,
    creds: &Credentials,
    keys: &[Vec<u8>],
) -> Result<Vec<proto::StorageItem>, CoreError> {
    if keys.len() > MAX_READ_KEYS {
        return Err(perr("too many keys"));
    }
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let body = proto::ReadOperation {
        read_key: keys.to_vec(),
    }
    .encode_to_vec();
    let request = encode_request("PUT", READ_PATH.to_owned(), creds, body)?;
    let resp = call(factory, clock, roots, &request, MAX_READ_BYTES, &LABELS).await?;
    drop(request);
    if resp.status != 200 {
        return Err(status_err(resp.status));
    }
    let items =
        proto::StorageItems::decode(&resp.body[..]).map_err(|_| perr("malformed records"))?;
    Ok(items.items)
}

/// What `PUT /v1/storage/` answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteAnswer {
    /// The write was taken: the server's manifest is the one sent.
    Written,
    /// 409: the server holds another manifest than the one this write
    /// follows (Desktop: "If we run into a conflict, the current manifest
    /// is returned", WebAPI.preload.ts L2276-2277). Nothing was written.
    Conflict,
}

/// Send `body`, an encoded `WriteOperation`, with `PUT /v1/storage/`.
///
/// - 200-399 → [`WriteAnswer::Written`]: Desktop's `_ajax` succeeds on
///   `isSuccess`, `status >= 0 && status < 400` (WebAPI.preload.ts
///   L394-396, L642-651). 0 is fetch's own code for a request that got no
///   answer and 1xx are interim answers fetch never returns, so the final
///   statuses it accepts are 200-399.
/// - 409 → [`WriteAnswer::Conflict`]; its body (the current manifest) is
///   read up to [`MAX_MANIFEST_BYTES`] and dropped: the job syncs again.
/// - Anything else → `Network("storage: HTTP {s}")`.
///
/// An answer below 500 without `x-signal-timestamp` is a network error
/// (module docs), so a CDN's own answer is never taken for a write.
pub(crate) async fn write_items<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    creds: &Credentials,
    body: &[u8],
) -> Result<WriteAnswer, CoreError> {
    let roots = roots_for_host(STORAGE_HOST).ok_or_else(|| net("no roots for host"))?;
    write_items_with(roots, factory, clock, creds, body).await
}

/// [`write_items`] against `roots` (tests use their own TLS roots).
pub(crate) async fn write_items_with<F: TransportFactory, C: Clock>(
    roots: Roots,
    factory: &F,
    clock: &C,
    creds: &Credentials,
    body: &[u8],
) -> Result<WriteAnswer, CoreError> {
    let request = encode_request("PUT", WRITE_PATH.to_owned(), creds, body.to_vec())?;
    let resp = call_with_limits(
        factory,
        clock,
        roots,
        &request,
        MAX_MANIFEST_BYTES,
        MAX_MANIFEST_BYTES,
        &LABELS,
    )
    .await?;
    drop(request);
    match resp.status {
        200..=399 => Ok(WriteAnswer::Written),
        409 => Ok(WriteAnswer::Conflict),
        s => Err(status_err(s)),
    }
}

/// The encoded request (zeroized: it carries the credentials).
fn encode_request(
    method: &str,
    path: String,
    creds: &Credentials,
    body: Vec<u8>,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    crate::net::storage_host::encode_request(
        method,
        path,
        &creds.basic(),
        Some(PROTOBUF),
        body,
        &LABELS,
    )
}
