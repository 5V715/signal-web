// SPDX-License-Identifier: AGPL-3.0-only

//! Our sender certificate (fact sheet §2.6.9): the server-signed statement
//! "this identity key is ACI x, device y, until t" that a sealed message
//! carries inside its encryption, so the recipient learns the sender and
//! the server does not.
//!
//! [`sender_certificate`]`(roots, store, chat, time, clock, aci, device,
//! identity)` returns the certificate from the vault
//! ([`SenderCertRecord`], namespace `sendercert`, key `current`) while it
//! still verifies, is ours and expires more than [`REUSE_MARGIN_MS`] after
//! Signal *server* time ([`ServerTime`]; the local clock never decides).
//! Otherwise it asks `GET /v1/certificate/delivery?includeE164=false` on
//! the authenticated socket (the server's default would put our phone
//! number into every sealed message). If that refetch fails in any way
//! while the stored certificate is inside the margin but still verifies at
//! server now (signer chain, expiry, our ACI, device and identity key), the
//! stored one is returned (flagged `refetch_failed`, so the caller backs
//! off); an expired or foreign one never is. A caller that backs off asks
//! without fetching (`may_fetch` false): the stored certificate if it
//! verifies, else an error, and no request.
//!
//! A certificate is used only if it verifies against the trust roots
//! (libsignal `validate_with_trust_roots`, at server now: signer chain and
//! expiry) and its sender is ours: our ACI, our device id and our identity
//! key (`identity`, the account's ACI identity key). A fetched
//! certificate that fails any check is rejected: nothing of it is stored or
//! used. The stored bytes are verified again on every use, so a record
//! that is stale, foreign, damaged or of an unknown version counts as
//! missing (it is overwritten by the next fetch). A certificate that
//! carries an E164 anyway is accepted when everything else checks; the
//! E164 is never logged or put into an error.
//!
//! The record is written without the commit gate or the persist lock, on
//! purpose (as `groups::auth`): one key, replaced whole (no
//! read-modify-write), so the next commit makes it durable whoever makes
//! it. The request goes out on the caller's task: callers must not hold
//! the gate across this call (no network under the gate). Two calls at
//! once may both fetch; the last write wins, both being valid.
//!
//! Errors are fixed strings: they never carry certificate bytes, ids, the
//! E164 or response bodies. libsignal's `SenderCertificate` does not
//! zeroize on drop, so it is never cached: it is returned to the caller,
//! who keeps it only for the send. Callers must never format the returned
//! certificate with `{:?}`: libsignal's `Debug` shows the sender ACI and
//! any E164.

use base64::Engine as _;
use libsignal_core::Aci;
use libsignal_protocol::{DeviceId, IdentityKey, PublicKey, SenderCertificate, Timestamp};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::CoreError;
use crate::chat::Clock;
use crate::expiry::ServerTime;
use crate::groups::auth::SecretB64;
use crate::model::{MAX_SENDER_CERTIFICATE, SenderCertRecord};
use crate::send::{LENIENT_B64, Requester};
use crate::store::{EncryptedStore, KvBackend};

/// Namespace of the stored certificate.
pub const NS_SENDER_CERT: &str = "sendercert";
/// Key of the stored certificate.
pub const K_SENDER_CERT: &str = "current";

/// A stored certificate is reused only while it expires more than this
/// long after server now (Desktop refreshes a day before expiry too).
pub const REUSE_MARGIN_MS: u64 = 24 * 60 * 60 * 1000;

const PATH: &str = "/v1/certificate/delivery?includeE164=false";

fn perr(msg: &'static str) -> CoreError {
    CoreError::Protocol(format!("sealed sender: {msg}"))
}

/// The answer of `GET /v1/certificate/delivery` (fact sheet §2.6.9).
/// Other keys are ignored; a missing or mistyped `certificate` fails the
/// parse.
#[derive(Deserialize)]
struct DeliveryCertificate {
    certificate: SecretB64,
}

/// What [`sender_certificate`] returns: the certificate, and whether a
/// refetch was tried and failed (the stored certificate served instead).
pub(crate) struct CertOutcome {
    pub(crate) cert: SenderCertificate,
    pub(crate) refetch_failed: bool,
}

/// Our verified sender certificate (see the module docs), checked against
/// `roots`: the sealed send passes [`crate::receive::Receiver::trust_roots`]
/// (the pinned production roots outside tests), so incoming and outgoing
/// certificates are verified against the same roots.
///
/// With `may_fetch` false (the caller backs off after a failed fetch) no
/// request is made: the stored certificate is returned if it verifies at
/// server now (even inside the reuse margin), else an error.
///
/// Fails without fresh server time (before any storage read or request),
/// on a storage error, a failed request, a non-200 answer or a rejected
/// certificate, unless the stored certificate still verifies (then it is
/// returned with `refetch_failed`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn sender_certificate<B: KvBackend + Clone>(
    roots: &[PublicKey],
    store: &EncryptedStore<B>,
    chat: &impl Requester,
    time: &ServerTime,
    clock: &impl Clock,
    aci: Aci,
    device: DeviceId,
    identity: &IdentityKey,
    may_fetch: bool,
) -> Result<CertOutcome, CoreError> {
    // "Now" is decided once, by server time only.
    let Some(now_ms) = time.fresh_now_ms(clock.now_ms()) else {
        return Err(perr("no server time"));
    };

    // A damaged or unknown-version record is only a cache miss (it is
    // overwritten below); a storage failure is returned.
    let stored = match store
        .get_with(NS_SENDER_CERT, K_SENDER_CERT, SenderCertRecord::decode)
        .await
    {
        Ok(r) => r,
        Err(CoreError::Decode(_)) => None,
        Err(e) => return Err(e),
    };
    // A stored certificate that verifies now: reused while it expires more
    // than the margin after now; inside the margin, the fallback should
    // the refetch fail or be skipped (it is still valid, only due for
    // renewal).
    let current = stored
        .as_ref()
        .and_then(|rec| verify(roots, &rec.certificate, aci, device, identity, now_ms).ok());
    drop(stored);
    let served = |cert, refetch_failed| CertOutcome {
        cert,
        refetch_failed,
    };
    let fallback = match current {
        Some(cert) if expires_after(&cert, now_ms.saturating_add(REUSE_MARGIN_MS)) => {
            return Ok(served(cert, false));
        }
        other => other,
    };
    if !may_fetch {
        return fallback
            .map(|c| served(c, false))
            .ok_or_else(|| perr("no certificate (fetch backing off)"));
    }

    match fetch(roots, store, chat, aci, device, identity, now_ms).await {
        Ok(cert) => Ok(served(cert, false)),
        // Any failure of the refetch (request, status, parse, verification):
        // the stored certificate, verified at server now above, still serves.
        Err(e) => fallback.map(|c| served(c, true)).ok_or(e),
    }
}

/// `GET` a fresh certificate, verify it at server `now_ms` and store it.
async fn fetch<B: KvBackend + Clone>(
    roots: &[PublicKey],
    store: &EncryptedStore<B>,
    chat: &impl Requester,
    aci: Aci,
    device: DeviceId,
    identity: &IdentityKey,
    now_ms: u64,
) -> Result<SenderCertificate, CoreError> {
    let resp = chat.request("GET", PATH, vec![], None).await?;
    let status = resp.status;
    let body = Zeroizing::new(resp.body);
    if status != 200 {
        return Err(CoreError::Network(format!(
            "sealed sender: certificate HTTP {status}"
        )));
    }
    // serde_json's error text can quote the input: never passed on.
    let parsed: DeliveryCertificate =
        serde_json::from_slice(&body).map_err(|_| perr("malformed certificate response"))?;
    drop(body);
    let bytes = Zeroizing::new(
        LENIENT_B64
            .decode(parsed.certificate.0.as_bytes())
            .map_err(|_| perr("malformed certificate"))?,
    );
    drop(parsed);

    let cert = verify(roots, &bytes, aci, device, identity, now_ms)?;
    // A fresh certificate that verifies is used even when it expires
    // within the reuse margin (it is then fetched again next time).
    let record = SenderCertRecord {
        certificate: bytes.to_vec(),
    };
    store
        .put_encoded(NS_SENDER_CERT, K_SENDER_CERT, &record.encode()?)
        .await?;
    Ok(cert)
}

/// `cert` expires strictly after `ms`.
fn expires_after(cert: &SenderCertificate, ms: u64) -> bool {
    cert.expiration()
        .is_ok_and(|exp| exp > Timestamp::from_epoch_millis(ms))
}

/// Parse a serialized sender certificate and accept it only if it chains
/// to one of `roots`, is unexpired at server time `now_ms`, and names our
/// ACI, device and identity key as its sender.
fn verify(
    roots: &[PublicKey],
    bytes: &[u8],
    aci: Aci,
    device: DeviceId,
    identity: &IdentityKey,
    now_ms: u64,
) -> Result<SenderCertificate, CoreError> {
    if bytes.is_empty() || bytes.len() > MAX_SENDER_CERTIFICATE {
        return Err(perr("malformed certificate"));
    }
    let cert = SenderCertificate::deserialize(bytes).map_err(|_| perr("malformed certificate"))?;
    // Signer chain and expiry, as the receive path validates incoming
    // certificates; an error counts as a failure.
    let valid = cert
        .validate_with_trust_roots(roots, Timestamp::from_epoch_millis(now_ms))
        .unwrap_or(false);
    if !valid {
        return Err(perr("certificate verification failed"));
    }
    let sender_is_us = cert
        .sender_uuid()
        .ok()
        .and_then(Aci::parse_from_service_id_string)
        == Some(aci);
    let device_is_us = cert.sender_device_id().ok() == Some(device);
    // A public key (not secret): a plain comparison is fine.
    let key_is_us = cert.key().is_ok_and(|k| k == *identity.public_key());
    if !(sender_is_us && device_is_us && key_is_us) {
        return Err(perr("certificate is not ours"));
    }
    Ok(cert)
}

#[cfg(test)]
mod tests;
