// SPDX-License-Identifier: AGPL-3.0-only

//! Group state fetch: `GET /v2/groups` on `storage.signal.org` (fact sheet
//! §2.3, §2.6.3) over the relay tunnel.
//!
//! One TLS 1.3 connection per fetch (Signal roots only, from
//! [`roots_for_host`]), one request with `Connection: close`, through
//! [`crate::net::storage_host`] (shared with the storage service reader).
//! Authorization is Basic base64(`hex(groupPublicParams):hex(presentation)`),
//! the presentation made fresh from today's auth credential (the caller's
//! [`crate::groups::auth::credential_for_today`]) against the pinned server
//! params. The header and the encoded request live in zeroized buffers.
//!
//! An answer below 500 without `x-signal-timestamp` is a network error,
//! never "not a member": a CDN in front of the server can answer 403 by
//! itself (Desktop drops such answers, WebAPI.preload.ts L544-567).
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
use libsignal_core::{Aci, Pni};
use prost::Message;
use rand_core09::RngCore;
use zeroize::Zeroizing;
use zkgroup::ServerPublicParams;
use zkgroup::auth::AuthCredentialWithPni;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

use crate::CoreError;
use crate::chat::Clock;
use crate::client::TransportFactory;
use crate::groups::params::server_public_params;
use crate::groups::state::{self, GroupState};
use crate::net::oneshot::Labels;
pub use crate::net::storage_host::{FETCH_TIMEOUT_MS, IDLE_TIMEOUT_MS, STORAGE_HOST};
use crate::net::storage_host::{call, encode_request};
use crate::net::tls::{Roots, roots_for_host};
use crate::provision::{SystemRng, proto};

/// Path of the group state.
pub const GROUP_PATH: &str = "/v2/groups";
/// Largest 200 body accepted (a 1000-member group with endorsements is far
/// below it).
pub const MAX_GROUP_RESPONSE_BYTES: u64 = 2 * 1024 * 1024;
/// Error texts of the shared response reader.
const LABELS: Labels = Labels {
    prefix: "group state",
    idle: "idle timeout",
    deadline: "timed out",
};

fn net(msg: &str) -> CoreError {
    CoreError::Network(format!("group state: {msg}"))
}

/// Fetch and decode the state of the group with `master_key` as `our_aci`
/// (see the module docs). `credential` is today's auth credential;
/// `now_secs` is the current server time in seconds; `our_pni`, when
/// known, also counts as us among invited members (the server matches
/// membership by ACI or PNI, §2.6.3).
///
/// This makes a relay round trip: it must not be called while holding the
/// gate (lock order keep → aci → gate → read-sync → persist; only a
/// commit may go to the relay under the gate).
pub async fn fetch_group<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    master_key: &[u8; 32],
    credential: &AuthCredentialWithPni,
    now_secs: u64,
    our_aci: Aci,
    our_pni: Option<Pni>,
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
        our_pni,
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
    our_pni: Option<Pni>,
) -> Result<GroupState, CoreError> {
    let request = {
        let secret = secret_params(master_key);
        encode_request(
            "GET",
            GROUP_PATH.into(),
            &auth_header(params, &secret, credential),
            None,
            Vec::new(),
            &LABELS,
        )?
    };
    let resp = call(
        factory,
        clock,
        roots,
        &request,
        MAX_GROUP_RESPONSE_BYTES,
        &LABELS,
    )
    .await?;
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
    state::decode(
        group,
        &endorsements,
        &secret,
        params,
        now_secs,
        our_aci,
        our_pni,
    )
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

#[cfg(test)]
mod tests;
