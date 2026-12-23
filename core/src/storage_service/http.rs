// SPDX-License-Identifier: AGPL-3.0-only

//! The storage service's HTTP calls (research §1.1-§1.3), read-only:
//!
//! - [`credentials`]: `GET /v1/storage/auth` on the chat service (JSON
//!   `{username, password}`), fresh for each sync and kept in memory only
//!   (Desktop fetches them every sync, storage.preload.ts L1630).
//! - [`fetch_manifest`]: `GET /v1/storage/manifest`, or
//!   `/v1/storage/manifest/version/{after}` for one newer than `after`
//!   (WebAPI.preload.ts L2219-2245). 204: [`ManifestAnswer::Same`]; 404:
//!   [`ManifestAnswer::NoManifest`] (Desktop creates and uploads one; a
//!   read-only client does nothing, DIFFERS).
//! - [`read_items`]: `PUT /v1/storage/read` with a `ReadOperation` of at
//!   most [`MAX_READ_KEYS`] keys (storageConstants.std.ts L4-5).
//!
//! Each storage call is one TLS 1.3 connection to `storage.signal.org`
//! (Signal roots only) with one request and `Connection: close`, as
//! [`crate::groups::fetch`], with its timeouts. Authorization is
//! `Basic base64(username:password)` of the storage credentials; the chat
//! credentials never go there. The header and the encoded request live in
//! zeroized buffers. Every answer with a status below 500 must carry
//! `x-signal-timestamp`, else it is a network error: a CDN in front of the
//! server has answered by itself, and acting on it could be destructive
//! (WebAPI.preload.ts L544-567). Errors are fixed strings with at most the
//! status.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures::FutureExt;
use prost::Message;
use serde::Deserialize;
use std::fmt;
use zeroize::Zeroizing;

use super::proto;
use crate::CoreError;
use crate::chat::Clock;
use crate::client::{TransportFactory, USER_AGENT};
use crate::groups::fetch::{FETCH_TIMEOUT_MS, IDLE_TIMEOUT_MS, STORAGE_HOST};
use crate::net::http::{Request, Response, ResponseParser};
use crate::net::oneshot::{Hooks, Labels, flush, read_response};
use crate::net::tls::{Roots, TlsStream, roots_for_host};
use crate::send::Requester;

/// Path of the storage credentials on the chat service.
pub(crate) const AUTH_PATH: &str = "/v1/storage/auth";
/// Path of the latest manifest.
pub(crate) const MANIFEST_PATH: &str = "/v1/storage/manifest";
/// Path of the record read.
pub(crate) const READ_PATH: &str = "/v1/storage/read";
/// Most keys per read (Desktop `MAX_READ_KEYS`, storageConstants.std.ts L4-5;
/// the server takes 5120).
pub(crate) const MAX_READ_KEYS: usize = 2500;
/// Largest manifest answer.
pub(crate) const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
/// Largest read answer.
pub(crate) const MAX_READ_BYTES: u64 = 8 * 1024 * 1024;
/// Body cap for answers other than 2xx (read, then discarded).
const ERROR_BODY_LIMIT: u64 = 64 * 1024;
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
    let resp = call(factory, clock, roots, &request, MAX_MANIFEST_BYTES).await?;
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
    let resp = call(factory, clock, roots, &request, MAX_READ_BYTES).await?;
    drop(request);
    if resp.status != 200 {
        return Err(status_err(resp.status));
    }
    let items =
        proto::StorageItems::decode(&resp.body[..]).map_err(|_| perr("malformed records"))?;
    Ok(items.items)
}

/// The encoded request (zeroized: it carries the credentials).
fn encode_request(
    method: &str,
    path: String,
    creds: &Credentials,
    body: Vec<u8>,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let auth = creds.basic();
    let mut request = Request {
        method: method.into(),
        path,
        headers: vec![
            ("Host".into(), STORAGE_HOST.into()),
            ("Authorization".into(), auth.as_str().into()),
            ("Content-Type".into(), PROTOBUF.into()),
            ("Accept".into(), PROTOBUF.into()),
            ("User-Agent".into(), USER_AGENT.into()),
            ("Connection".into(), "close".into()),
        ],
        body,
    };
    let encoded = request.encode().map(Zeroizing::new);
    drop(Zeroizing::new(std::mem::take(&mut request.headers)));
    encoded.map_err(|_| net("invalid request"))
}

/// One request with the fetch deadline; an answer below 500 without
/// `x-signal-timestamp` is a network error.
async fn call<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    roots: Roots,
    request: &[u8],
    limit: u64,
) -> Result<Response, CoreError> {
    let resp = {
        let work = exchange(factory, clock, roots, request, limit).fuse();
        let deadline = clock.sleep_ms(FETCH_TIMEOUT_MS).fuse();
        futures::pin_mut!(work, deadline);
        futures::select_biased! {
            r = work => r?,
            _ = deadline => return Err(net("timed out")),
        }
    };
    if resp.status < 500 && resp.header("x-signal-timestamp").is_none() {
        return Err(net("no timestamp"));
    }
    Ok(resp)
}

/// Send `request` on a fresh transport and read one response.
async fn exchange<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    roots: Roots,
    request: &[u8],
    limit: u64,
) -> Result<Response, CoreError> {
    let mut tls = TlsStream::new(STORAGE_HOST, roots)?;
    tls.write_app(request)?;
    let transport = factory.open(STORAGE_HOST).await?;
    let mut parser = ResponseParser::with_body_limits(limit, ERROR_BODY_LIMIT);
    let resp = read_response(
        &mut tls,
        &transport,
        clock,
        &mut parser,
        IDLE_TIMEOUT_MS,
        &LABELS,
        Hooks::default(),
    )
    .await?;
    // Best effort: the response is complete.
    tls.send_close_notify();
    let _ = flush(&mut tls, &transport).await;
    Ok(resp)
}
