// SPDX-License-Identifier: AGPL-3.0-only

//! Group state fetch: `GET /v2/groups` on `storage.signal.org` (fact sheet
//! §2.3, §2.6.3) over the relay tunnel.
//!
//! One TLS 1.3 connection per fetch (Signal roots only, from
//! [`roots_for_host`]), one request with `Connection: close`, as
//! [`crate::cdn`]. Authorization is Basic
//! base64(`hex(groupPublicParams):hex(presentation)`), the presentation made
//! fresh from today's auth credential (the caller's
//! [`crate::groups::auth::credential_for_today`]) against the pinned server
//! params. The header and the encoded request live in zeroized buffers.
//!
//! Answers: 200 → [`state::decode`] (members, title, timer, verified
//! endorsements); 403 → a [`GroupState`] with
//! [`MembershipStatus::NotMember`](crate::groups::state::MembershipStatus)
//! and nothing else (removed, requesting, never a member: §2.6.3); any
//! other status → [`CoreError::Network`] with the status only. A 200 body is
//! capped at [`MAX_GROUP_RESPONSE_BYTES`] (a declared length over it fails
//! on the head). No bytes for [`IDLE_TIMEOUT_MS`] or more than
//! [`FETCH_TIMEOUT_MS`] in all fails the fetch; the [`Clock`] is used only
//! for these timeouts. Endorsements are verified at `now_secs`, the
//! caller's *server* time.
//!
//! `GroupSecretParams` (no zeroize on drop) is derived twice, for the
//! request and for the decode, so no copy is held across the round trip.
//! Errors are fixed strings: no ids, keys, bodies or credentials.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures::FutureExt;
use libsignal_core::Aci;
use prost::Message;
use rand_core09::RngCore;
use zeroize::Zeroizing;
use zkgroup::ServerPublicParams;
use zkgroup::auth::AuthCredentialWithPni;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

use crate::CoreError;
use crate::chat::{Clock, Transport};
use crate::client::{TransportFactory, USER_AGENT};
use crate::groups::params::server_public_params;
use crate::groups::state::{self, GroupState};
use crate::net::http::{Request, Response, ResponseParser};
use crate::net::tls::{Roots, TlsStream, roots_for_host};
use crate::provision::{SystemRng, proto};

/// The storage service host (group state).
pub const STORAGE_HOST: &str = "storage.signal.org";
/// Path of the group state.
pub const GROUP_PATH: &str = "/v2/groups";
/// Largest 200 body accepted (a 1000-member group with endorsements is far
/// below it).
pub const MAX_GROUP_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
/// Deadline for the whole fetch (connect, request and body).
pub const FETCH_TIMEOUT_MS: u64 = 60_000;
/// Longest wait for the next bytes from the tunnel.
pub const IDLE_TIMEOUT_MS: u64 = 30_000;
/// Body cap for non-200 answers (read, then discarded).
const ERROR_BODY_LIMIT: u64 = 64 * 1024;
/// Largest ciphertext fed to TLS per `feed_network`.
const FEED_CHUNK: usize = 256 * 1024;

fn net(msg: &str) -> CoreError {
    CoreError::Network(format!("group state: {msg}"))
}

/// Fetch and decode the state of the group with `master_key` as `our_aci`
/// (see the module docs). `credential` is today's auth credential;
/// `now_secs` is the current server time in seconds.
pub async fn fetch_group<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    master_key: &[u8; 32],
    credential: &AuthCredentialWithPni,
    now_secs: u64,
    our_aci: Aci,
) -> Result<GroupState, CoreError> {
    let roots = roots_for_host(STORAGE_HOST).ok_or_else(|| net("no roots for host"))?;
    fetch_group_with(
        server_public_params(),
        roots,
        factory,
        clock,
        master_key,
        credential,
        now_secs,
        our_aci,
    )
    .await
}

fn secret_params(master_key: &[u8; 32]) -> GroupSecretParams {
    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*master_key))
}

/// [`fetch_group`] against `params` and `roots` (tests use their own
/// issuing server and TLS roots).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fetch_group_with<F: TransportFactory, C: Clock>(
    params: &ServerPublicParams,
    roots: Roots,
    factory: &F,
    clock: &C,
    master_key: &[u8; 32],
    credential: &AuthCredentialWithPni,
    now_secs: u64,
    our_aci: Aci,
) -> Result<GroupState, CoreError> {
    let request = {
        let secret = secret_params(master_key);
        encode_request(&auth_header(params, &secret, credential))?
    };
    let resp = {
        let work = exchange(factory, clock, roots, &request).fuse();
        let deadline = clock.sleep_ms(FETCH_TIMEOUT_MS).fuse();
        futures::pin_mut!(work, deadline);
        futures::select_biased! {
            r = work => r?,
            _ = deadline => return Err(net("timed out")),
        }
    };
    drop(request);
    let status = resp.status;
    let body = Zeroizing::new(resp.body);
    match status {
        200 => {}
        // Removed, requesting to join, or never a member (§2.6.3).
        403 => return Ok(GroupState::default()),
        s => return Err(CoreError::Network(format!("group state: HTTP {s}"))),
    }
    let parsed = proto::GroupResponse::decode(&body[..]).map_err(|_| perr("malformed response"))?;
    drop(body);
    let endorsements = Zeroizing::new(parsed.group_send_endorsements_response);
    let group = parsed.group.ok_or_else(|| perr("response without group"))?;
    let secret = secret_params(master_key);
    state::decode(group, &endorsements, &secret, params, now_secs, our_aci)
}

fn perr(msg: &str) -> CoreError {
    CoreError::Protocol(format!("group state: {msg}"))
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn push_hex(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
}

/// `Basic base64(hex(groupPublicParams):hex(presentation))` (§2.3), with a
/// fresh presentation.
fn auth_header(
    params: &ServerPublicParams,
    secret: &GroupSecretParams,
    credential: &AuthCredentialWithPni,
) -> Zeroizing<String> {
    let mut randomness = Zeroizing::new([0u8; 32]);
    SystemRng.fill_bytes(&mut randomness[..]);
    let presentation = Zeroizing::new(zkgroup::serialize(&credential.present(
        params,
        secret,
        *randomness,
    )));
    let public = zkgroup::serialize(&secret.get_public_params());
    let mut raw = Zeroizing::new(String::with_capacity(
        2 * (public.len() + presentation.len()) + 1,
    ));
    push_hex(&mut raw, &public);
    raw.push(':');
    push_hex(&mut raw, &presentation);
    let mut header = Zeroizing::new(String::with_capacity(6 + raw.len().div_ceil(3) * 4));
    header.push_str("Basic ");
    STANDARD.encode_string(raw.as_bytes(), &mut header);
    header
}

/// The encoded request (zeroized: it carries the presentation).
fn encode_request(auth: &str) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let mut request = Request {
        method: "GET".into(),
        path: GROUP_PATH.into(),
        headers: vec![
            ("Host".into(), STORAGE_HOST.into()),
            ("Authorization".into(), auth.into()),
            ("Accept".into(), "application/x-protobuf".into()),
            ("User-Agent".into(), USER_AGENT.into()),
            ("Connection".into(), "close".into()),
        ],
        body: Vec::new(),
    };
    let encoded = request.encode().map(Zeroizing::new);
    drop(Zeroizing::new(std::mem::take(&mut request.headers)));
    encoded.map_err(|_| net("invalid request"))
}

async fn flush<T: Transport>(tls: &mut TlsStream, transport: &T) -> Result<(), CoreError> {
    let out = tls.take_network();
    if out.is_empty() {
        return Ok(());
    }
    transport.send(&out).await
}

/// Send `request` on a fresh transport and read one response.
async fn exchange<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    roots: Roots,
    request: &[u8],
) -> Result<Response, CoreError> {
    let mut tls = TlsStream::new(STORAGE_HOST, roots)?;
    tls.write_app(request)?;
    let transport = factory.open(STORAGE_HOST).await?;
    let mut parser = ResponseParser::with_body_limits(MAX_GROUP_RESPONSE_BYTES, ERROR_BODY_LIMIT);
    let resp = read_response(&mut tls, &transport, clock, &mut parser).await?;
    // Best effort: the response is complete.
    tls.send_close_notify();
    let _ = flush(&mut tls, &transport).await;
    Ok(resp)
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
        _ = idle => Err(net("idle timeout")),
    }
}

async fn read_response<T: Transport, C: Clock>(
    tls: &mut TlsStream,
    transport: &T,
    clock: &C,
    parser: &mut ResponseParser,
) -> Result<Response, CoreError> {
    loop {
        flush(tls, transport).await?;
        let Some(data) = recv_idle(transport, clock).await? else {
            tls.feed_eof()?;
            let plain = Zeroizing::new(tls.read_app()?);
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
            let plain = Zeroizing::new(tls.read_app()?);
            if plain.is_empty() {
                continue;
            }
            if let Some(r) = parser.push(&plain)? {
                return Ok(r);
            }
        }
        if tls.is_closed() {
            return Err(net("server closed before the response was complete"));
        }
    }
}

#[cfg(test)]
mod tests;
