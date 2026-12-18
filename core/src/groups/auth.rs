// SPDX-License-Identifier: AGPL-3.0-only

//! Group auth credentials (fact sheet §2.6.2, §2.6.12): the zkgroup
//! `AuthCredentialWithPni` whose presentation authenticates `/v2/groups`
//! requests.
//!
//! [`credential_for_today`] returns the credential for the current UTC day
//! of Signal *server* time ([`ServerTime`]; the local clock never decides
//! the day). The verified set lives only in the vault ([`GroupAuthRecord`],
//! namespace `groupauth`, key `current`). Only when it has no entry for
//! today (or today's entry no longer verifies for our ACI/PNI) is
//! `GET /v1/certificate/auth/group` asked for today .. today + 6 days
//! (7 daily credentials; the server allows a span of at most 7 days). The
//! `zkcCredential` parameter is not sent: the server no longer reads it
//! (fact sheet §2.6.12).
//!
//! Every credential of a response is verified against the pinned
//! `serverPublicParams` ([`server_public_params`]) for our ACI and PNI and
//! its redemption day. A response whose `pni` is not ours, that does not
//! hold exactly the 7 requested days (each once), or has any credential
//! that fails verification is rejected whole: nothing of it is stored or used.
//!
//! The record is written without the commit gate or the persist lock, on
//! purpose: it is one key, replaced whole (no read-modify-write), so the
//! next commit makes it durable whoever makes it. Two refreshes running at
//! once (different groups) may both miss today's entry and both fetch; the
//! last write wins, both sets being valid.
//!
//! Errors never carry credential bytes, ids or response bodies. The
//! deserialized zkgroup credential does not zeroize on drop, so it is never
//! cached: it is returned to the caller, who keeps it only for the request.

use base64::Engine as _;
use libsignal_core::{Aci, Pni};
use serde::Deserialize;
use zeroize::Zeroizing;
use zkgroup::ServerPublicParams;
use zkgroup::auth::{AuthCredentialWithPni, AuthCredentialWithPniResponse};

use crate::CoreError;
use crate::chat::Clock;
use crate::expiry::ServerTime;
use crate::groups::params::server_public_params;
use crate::model::{
    GroupAuthEntry, GroupAuthRecord, MAX_GROUP_AUTH_CREDENTIAL, MAX_GROUP_AUTH_ENTRIES,
    SECONDS_PER_DAY,
};
use crate::send::{LENIENT_B64, Requester};
use crate::store::{EncryptedStore, KvBackend};

/// Namespace of the stored credentials.
pub const NS_GROUP_AUTH: &str = "groupauth";
/// Key of the stored credentials.
pub const K_GROUP_AUTH: &str = "current";

/// Today's verified group auth credential (see the module docs). Fails
/// without a PNI (before any request), without fresh server time, on a
/// storage error, a failed request, a non-200 answer or a rejected
/// response.
pub(crate) async fn credential_for_today<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    chat: &impl Requester,
    time: &ServerTime,
    clock: &impl Clock,
    aci: Aci,
    pni: Option<Pni>,
) -> Result<AuthCredentialWithPni, CoreError> {
    credential_for_today_with(server_public_params(), store, chat, time, clock, aci, pni).await
}

/// Days requested per fetch: today .. today + 6 days (fact sheet §2.6.2:
/// the server allows a span of at most 7 days; Desktop asks for the same).
const RANGE_DAYS: u64 = MAX_GROUP_AUTH_ENTRIES as u64;

fn perr(msg: &str) -> CoreError {
    CoreError::Protocol(format!("group auth credentials: {msg}"))
}

/// The answer of `GET /v1/certificate/auth/group` (fact sheet §2.6.2).
/// Other keys (`callLinkAuthCredentials`) are ignored; missing or mistyped
/// required fields fail the parse.
#[derive(Deserialize)]
struct CredentialsResponse {
    credentials: Vec<CredentialJson>,
    /// Raw UUID (no `PNI:` prefix); null for an account without a PNI.
    pni: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CredentialJson {
    credential: SecretB64,
    redemption_time: u64,
}

/// A base64 string that is zeroized on drop.
pub(crate) struct SecretB64(pub(crate) Zeroizing<String>);

impl<'de> Deserialize<'de> for SecretB64 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(|s| Self(Zeroizing::new(s)))
    }
}

/// [`credential_for_today`] against `params` (tests use their own issuing
/// server).
async fn credential_for_today_with<B: KvBackend + Clone>(
    params: &ServerPublicParams,
    store: &EncryptedStore<B>,
    chat: &impl Requester,
    time: &ServerTime,
    clock: &impl Clock,
    aci: Aci,
    pni: Option<Pni>,
) -> Result<AuthCredentialWithPni, CoreError> {
    let Some(pni) = pni else {
        return Err(CoreError::Protocol(
            "group state unavailable: no PNI".into(),
        ));
    };
    // The day is decided once, by server time only.
    let Some(now_ms) = time.fresh_now_ms(clock.now_ms()) else {
        return Err(CoreError::Protocol(
            "group state unavailable: no server time".into(),
        ));
    };
    let today = now_ms / 1000 / SECONDS_PER_DAY * SECONDS_PER_DAY;

    // A damaged or unknown-version record is only a cache miss (it is
    // overwritten below); a storage failure is returned.
    let stored = match store
        .get_with(NS_GROUP_AUTH, K_GROUP_AUTH, GroupAuthRecord::decode)
        .await
    {
        Ok(r) => r,
        Err(CoreError::Decode(_)) => None,
        Err(e) => return Err(e),
    };
    if let Some(entry) = stored.as_ref().and_then(|r| r.for_day(today)) {
        // Verified again on every use: a stored credential that no longer
        // verifies for our ACI/PNI (e.g. a changed PNI) is not used.
        if let Ok(c) = receive(params, &entry.credential, aci, pni, today) {
            return Ok(c);
        }
    }
    drop(stored);

    let end = today + (RANGE_DAYS - 1) * SECONDS_PER_DAY;
    let path = format!(
        "/v1/certificate/auth/group?redemptionStartSeconds={today}&redemptionEndSeconds={end}"
    );
    let resp = chat.request("GET", &path, vec![], None).await?;
    let status = resp.status;
    let body = Zeroizing::new(resp.body);
    if status != 200 {
        return Err(CoreError::Network(format!(
            "group auth credentials: HTTP {status}"
        )));
    }
    // serde_json's error text can quote the input: never passed on.
    let parsed: CredentialsResponse =
        serde_json::from_slice(&body).map_err(|_| perr("malformed response"))?;
    drop(body);

    let ours = uuid::Uuid::from(pni);
    match parsed.pni.as_deref().map(uuid::Uuid::try_parse) {
        Some(Ok(theirs)) if theirs == ours => {}
        _ => return Err(perr("PNI does not match the account")),
    }

    // Exactly the requested days, each once, in any order.
    let mut creds = parsed.credentials;
    creds.sort_by_key(|c| c.redemption_time);
    let days_match = creds.len() == RANGE_DAYS as usize
        && creds
            .iter()
            .zip((0..RANGE_DAYS).map(|i| today + i * SECONDS_PER_DAY))
            .all(|(c, day)| c.redemption_time == day);
    if !days_match {
        return Err(perr("redemption days do not match the request"));
    }

    // Every credential verified; any failure rejects the whole response.
    let mut entries = Vec::with_capacity(creds.len());
    let mut todays = None;
    for c in &creds {
        let mut bytes = Zeroizing::new(
            LENIENT_B64
                .decode(c.credential.0.as_bytes())
                .map_err(|_| perr("malformed credential"))?,
        );
        let received = receive(params, &bytes, aci, pni, c.redemption_time)?;
        if c.redemption_time == today {
            todays = Some(received);
        }
        entries.push(GroupAuthEntry {
            redemption_day_secs: c.redemption_time,
            credential: std::mem::take(&mut *bytes),
        });
    }
    let todays = todays.ok_or_else(|| perr("no credential for today"))?;

    // Only today and later are stored (the range starts today).
    let record = GroupAuthRecord { entries };
    store
        .put_encoded(NS_GROUP_AUTH, K_GROUP_AUTH, &record.encode()?)
        .await?;
    Ok(todays)
}

/// Verify one serialized `AuthCredentialWithPniResponse` for `aci`/`pni`
/// and the UTC day starting at `day_secs` against `params`.
fn receive(
    params: &ServerPublicParams,
    bytes: &[u8],
    aci: Aci,
    pni: Pni,
    day_secs: u64,
) -> Result<AuthCredentialWithPni, CoreError> {
    if bytes.is_empty() || bytes.len() > MAX_GROUP_AUTH_CREDENTIAL {
        return Err(perr("malformed credential"));
    }
    AuthCredentialWithPniResponse::new(bytes)
        .map_err(|_| perr("malformed credential"))?
        .receive(
            params,
            aci,
            pni,
            zkgroup::Timestamp::from_epoch_seconds(day_secs),
        )
        .map_err(|_| perr("credential verification failed"))
}

#[cfg(test)]
mod tests;
