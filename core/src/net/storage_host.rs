// SPDX-License-Identifier: AGPL-3.0-only

//! One request to `storage.signal.org`, shared by the group state fetch
//! ([`crate::groups::fetch`]) and the storage service reader
//! ([`crate::storage_service`]).
//!
//! One TLS 1.3 connection per request (the caller's roots: Signal's only,
//! except in tests), one request with `Connection: close`, one response
//! through [`read_response`]. The whole call has a deadline of
//! [`FETCH_TIMEOUT_MS`]; no bytes for [`IDLE_TIMEOUT_MS`] fails it too. The
//! 2xx body is capped by the caller, other bodies at 64 KiB (read, then
//! discarded) unless the caller gives its own cap ([`call_with_limits`]).
//! The encoded request, which carries the Authorization header, lives in a
//! zeroized buffer, and so do the header strings and the body.
//!
//! **`x-signal-timestamp` is required** on every answer with a status below
//! 500: without it the answer did not come from a Signal server (the CDN in
//! front of the storage and groups servers has answered 403 by itself) and
//! acting on it could be destructive. Such an answer is a network error
//! (Desktop drops it, `textsecure/WebAPI.preload.ts` L544-567).
//!
//! Errors are [`CoreError::Network`] with the caller's fixed labels: never
//! response bytes.

use futures::FutureExt;
use zeroize::Zeroizing;

use crate::CoreError;
use crate::chat::Clock;
use crate::client::{TransportFactory, USER_AGENT};
use crate::net::http::{Request, Response, ResponseParser};
use crate::net::oneshot::{Hooks, Labels, flush, read_response};
use crate::net::tls::{Roots, TlsStream};

/// The storage service host (group state, storage records).
pub const STORAGE_HOST: &str = "storage.signal.org";
/// Deadline for a whole call (connect, request and body).
pub const FETCH_TIMEOUT_MS: u64 = 60_000;
/// Longest wait for the next bytes from the tunnel.
pub const IDLE_TIMEOUT_MS: u64 = 30_000;
/// Body cap for answers other than 2xx (read, then discarded).
const ERROR_BODY_LIMIT: u64 = 64 * 1024;

/// The encoded request (zeroized: it carries `auth`). Headers: Host,
/// Authorization, `Content-Type` when given, Accept
/// `application/x-protobuf`, User-Agent, `Connection: close`.
pub(crate) fn encode_request(
    method: &str,
    path: String,
    auth: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
    labels: &Labels,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut headers: Vec<(String, String)> = vec![
        ("Host".into(), STORAGE_HOST.into()),
        ("Authorization".into(), auth.into()),
    ];
    if let Some(ct) = content_type {
        headers.push(("Content-Type".into(), ct.into()));
    }
    headers.extend([
        ("Accept".into(), "application/x-protobuf".into()),
        ("User-Agent".into(), USER_AGENT.into()),
        ("Connection".into(), "close".into()),
    ]);
    let mut request = Request {
        method: method.into(),
        path,
        headers,
        body,
    };
    let encoded = request.encode().map(Zeroizing::new);
    drop(Zeroizing::new(std::mem::take(&mut request.headers)));
    // The pin write's body (pin from web Task 2) is wiped as well.
    drop(Zeroizing::new(std::mem::take(&mut request.body)));
    encoded.map_err(|_| labels.err("invalid request"))
}

/// Send `request` and read its answer (see the module docs): a 2xx body
/// of at most `limit` bytes, within the deadline, carrying
/// `x-signal-timestamp` when the status is below 500.
pub(crate) async fn call<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    roots: Roots,
    request: &[u8],
    limit: u64,
    labels: &Labels,
) -> Result<Response, CoreError> {
    call_with_limits(
        factory,
        clock,
        roots,
        request,
        limit,
        ERROR_BODY_LIMIT,
        labels,
    )
    .await
}

/// [`call`] with the cap `other_limit` for bodies other than 2xx (the pin
/// write reads a 409's body, the current manifest, up to the manifest cap).
pub(crate) async fn call_with_limits<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    roots: Roots,
    request: &[u8],
    limit: u64,
    other_limit: u64,
    labels: &Labels,
) -> Result<Response, CoreError> {
    let resp = {
        let work = exchange(factory, clock, roots, request, limit, other_limit, labels).fuse();
        let deadline = clock.sleep_ms(FETCH_TIMEOUT_MS).fuse();
        futures::pin_mut!(work, deadline);
        futures::select_biased! {
            r = work => r?,
            _ = deadline => return Err(labels.err(labels.deadline)),
        }
    };
    if resp.status < 500 && resp.header("x-signal-timestamp").is_none() {
        return Err(labels.err("no timestamp"));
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
    other_limit: u64,
    labels: &Labels,
) -> Result<Response, CoreError> {
    let mut tls = TlsStream::new(STORAGE_HOST, roots)?;
    tls.write_app(request)?;
    let transport = factory.open(STORAGE_HOST).await?;
    let mut parser = ResponseParser::with_body_limits(limit, other_limit);
    let resp = read_response(
        &mut tls,
        &transport,
        clock,
        &mut parser,
        IDLE_TIMEOUT_MS,
        labels,
        Hooks::default(),
    )
    .await?;
    // Best effort: the response is complete.
    tls.send_close_notify();
    let _ = flush(&mut tls, &transport).await;
    Ok(resp)
}
