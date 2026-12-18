// SPDX-License-Identifier: AGPL-3.0-only

//! Group send tokens (fact sheet §2.6.7, §2.6.8, §2.6.10): the serialized
//! `GroupSendFullToken` sent as `Group-Send-Token` with a sealed send.
//!
//! A token covers exactly the given recipients: their stored endorsements
//! are combined, turned into a token with the group's secret params and
//! bound to the endorsements' expiration. The multi-recipient send needs a
//! token over all recipients in the payload (§2.6.10); a single-member
//! token serves per-member sends.
//!
//! Endorsements expiring within an hour of server time are refused, so a
//! token is never sent that the server could reject as expired mid-send;
//! the caller refreshes the group state instead.
//!
//! Errors are fixed strings: no ids, keys, endorsements or tokens. Only the
//! recipients' endorsements are deserialized; the derived group secret
//! params live only for the call, and the token is returned in a
//! [`GroupSendTokenBytes`] ([`Zeroizing`] buffer, redacted `Debug`).
//!
//! zkgroup's `Copy` types (`GroupMasterKey`, `GroupSecretParams`, the
//! endorsements and tokens) do not implement `Zeroize`, so their stack
//! copies cannot be wiped; their lifetimes are kept to this call. Tokens
//! are short-lived bearer values (valid until the endorsements expire).

use std::collections::HashSet;

use libsignal_core::Aci;
use zeroize::Zeroizing;
use zkgroup::Timestamp;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams, GroupSendEndorsement};

use super::state::Endorsements;
use crate::CoreError;

/// A serialized `GroupSendFullToken`: a bearer credential, wiped on drop,
/// never printed (no `Display`, no `Serialize`, redacted `Debug`).
pub(crate) struct GroupSendTokenBytes(Zeroizing<Vec<u8>>);

impl GroupSendTokenBytes {
    /// The serialized token, for the `Group-Send-Token` header.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The serialized token as a wiped buffer (for
    /// [`crate::sealed::access::UnauthAccess::GroupSendToken`]).
    pub(crate) fn into_zeroizing(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl std::fmt::Debug for GroupSendTokenBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GroupSendTokenBytes(<redacted>)")
    }
}

/// Endorsements must outlive server time by more than this (seconds).
const MIN_REMAINING_SECS: u64 = 3600;

fn unavailable() -> CoreError {
    CoreError::Protocol("group state unavailable".into())
}

/// The serialized `GroupSendFullToken` for exactly `recipients`.
///
/// Every recipient must be in `endorsements` (each at most once, at least
/// one). `now_secs` is server time; endorsements expiring at or before
/// `now_secs + 3600` give "group state unavailable".
pub(crate) fn full_token(
    master_key: &[u8; 32],
    endorsements: &Endorsements,
    recipients: &[Aci],
    now_secs: u64,
) -> Result<GroupSendTokenBytes, CoreError> {
    if endorsements.expiration_secs <= now_secs.saturating_add(MIN_REMAINING_SECS) {
        return Err(unavailable());
    }
    if recipients.is_empty() {
        return Err(CoreError::Protocol("no token recipients".into()));
    }
    let mut seen = HashSet::with_capacity(recipients.len());
    let mut selected = Vec::with_capacity(recipients.len());
    for id in recipients {
        if !seen.insert(*id) {
            return Err(CoreError::Protocol("duplicate token recipient".into()));
        }
        let (_, bytes) = endorsements
            .per_member
            .iter()
            .find(|(m, _)| m == id)
            .ok_or_else(|| CoreError::Protocol("token recipient not in group".into()))?;
        let e: GroupSendEndorsement = zkgroup::deserialize(bytes)
            .map_err(|_| CoreError::Protocol("bad stored endorsement".into()))?;
        selected.push(e);
    }
    let combined = GroupSendEndorsement::combine(selected);
    let token = {
        let params = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*master_key));
        combined.to_token(params)
    };
    let full = token.into_full_token(Timestamp::from_epoch_seconds(endorsements.expiration_secs));
    Ok(GroupSendTokenBytes(Zeroizing::new(zkgroup::serialize(
        &full,
    ))))
}

/// [`full_token`] for one member (a per-member sealed send).
pub(crate) fn member_token(
    master_key: &[u8; 32],
    endorsements: &Endorsements,
    member: Aci,
    now_secs: u64,
) -> Result<GroupSendTokenBytes, CoreError> {
    full_token(master_key, endorsements, &[member], now_secs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_core::ServiceId;
    use zkgroup::ServerSecretParams;
    use zkgroup::groups::{
        GroupSendDerivedKeyPair, GroupSendEndorsementsResponse, GroupSendFullToken,
    };

    /// 2027-01-15T08:00:00Z, server time (seconds).
    const NOW: u64 = 1_800_000_000;

    fn random_aci() -> Aci {
        Aci::from_uuid_bytes(rand::random())
    }

    struct Fixture {
        master_key: [u8; 32],
        me: Aci,
        others: Vec<Aci>,
        endorsements: Endorsements,
        key: GroupSendDerivedKeyPair,
    }

    /// A group of `n` others plus us, endorsed by a test server and received
    /// the way the fetch stores them (our own entry excluded).
    fn fixture(n: usize) -> Fixture {
        let server = ServerSecretParams::generate(rand::random());
        let master_key: [u8; 32] = rand::random();
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key));
        let me = random_aci();
        let others: Vec<Aci> = (0..n).map(|_| random_aci()).collect();
        let mut members = others.clone();
        members.insert(1.min(n), me);
        let now = Timestamp::from_epoch_seconds(NOW);
        let expiration = GroupSendEndorsementsResponse::default_expiration(now);
        let key = GroupSendDerivedKeyPair::for_expiration(expiration, &server);
        let resp = GroupSendEndorsementsResponse::issue(
            members.iter().map(|&a| secret.encrypt_service_id(a.into())),
            &key,
            rand::random(),
        );
        let received = resp
            .receive_with_service_ids_single_threaded(
                members.iter().map(|&a| ServiceId::from(a)),
                now,
                &secret,
                server.get_public_params(),
            )
            .expect("receive");
        let per_member = members
            .iter()
            .zip(received.iter())
            .filter(|(a, _)| **a != me)
            .map(|(a, r)| (*a, Zeroizing::new(zkgroup::serialize(&r.compressed))))
            .collect();
        Fixture {
            master_key,
            me,
            others,
            endorsements: Endorsements {
                expiration_secs: expiration.epoch_seconds(),
                per_member,
            },
            key,
        }
    }

    fn verifies(token: &GroupSendTokenBytes, ids: &[Aci], key: &GroupSendDerivedKeyPair) -> bool {
        let t: GroupSendFullToken = zkgroup::deserialize(token.as_bytes()).expect("token");
        t.verify(
            ids.iter().map(|&a| ServiceId::from(a)),
            Timestamp::from_epoch_seconds(NOW),
            key,
        )
        .is_ok()
    }

    #[test]
    fn full_token_verifies_for_exactly_the_recipients() {
        let f = fixture(4);
        let set = &f.others[..3];
        let token = full_token(&f.master_key, &f.endorsements, set, NOW).expect("token");
        assert!(verifies(&token, set, &f.key));
        // Order does not matter.
        let rev: Vec<Aci> = set.iter().rev().copied().collect();
        assert!(verifies(&token, &rev, &f.key));
        // One more, one fewer, or ourselves added: rejected.
        assert!(!verifies(&token, &f.others, &f.key));
        assert!(!verifies(&token, &set[..2], &f.key));
        assert!(!verifies(&token, &[set, &[f.me]].concat(), &f.key));

        // All others (the multi-recipient case).
        let all = full_token(&f.master_key, &f.endorsements, &f.others, NOW).expect("token");
        assert!(verifies(&all, &f.others, &f.key));

        // Another group's master key: rejected.
        let other: [u8; 32] = rand::random();
        let bad = full_token(&other, &f.endorsements, set, NOW).expect("token");
        assert!(!verifies(&bad, set, &f.key));
    }

    #[test]
    fn member_token_verifies_for_one() {
        let f = fixture(3);
        let token = member_token(&f.master_key, &f.endorsements, f.others[1], NOW).expect("token");
        assert!(verifies(&token, &[f.others[1]], &f.key));
        assert!(!verifies(&token, &[f.others[0]], &f.key));
        assert!(!verifies(&token, &f.others[..2], &f.key));
    }

    #[test]
    fn unknown_recipient_errors() {
        let f = fixture(2);
        let stranger = random_aci();
        for set in [
            vec![stranger],
            vec![f.others[0], stranger],
            // We are not in the stored endorsements.
            vec![f.me],
        ] {
            assert!(full_token(&f.master_key, &f.endorsements, &set, NOW).is_err());
        }
        assert!(member_token(&f.master_key, &f.endorsements, stranger, NOW).is_err());
    }

    #[test]
    fn empty_duplicate_and_damaged_error() {
        let mut f = fixture(2);
        assert!(full_token(&f.master_key, &f.endorsements, &[], NOW).is_err());
        let dup = [f.others[0], f.others[1], f.others[0]];
        assert!(full_token(&f.master_key, &f.endorsements, &dup, NOW).is_err());
        f.endorsements.per_member[1].1 = Zeroizing::new(vec![0xff; 33]);
        assert!(full_token(&f.master_key, &f.endorsements, &[f.others[1]], NOW).is_err());
        // The undamaged entry still works.
        assert!(full_token(&f.master_key, &f.endorsements, &[f.others[0]], NOW).is_ok());
    }

    #[test]
    fn expiring_within_1h_errors() {
        let f = fixture(2);
        let exp = f.endorsements.expiration_secs;
        for now in [exp - 3600, exp - 1, exp, exp + 1, u64::MAX] {
            let err = full_token(&f.master_key, &f.endorsements, &f.others, now).unwrap_err();
            assert_eq!(err.to_string(), "protocol error: group state unavailable");
        }
        let token = full_token(&f.master_key, &f.endorsements, &f.others, exp - 3601);
        assert!(token.is_ok());
    }

    #[test]
    fn debug_and_errors_carry_no_ids() {
        let mut f = fixture(2);
        let stranger = random_aci();
        let token = full_token(&f.master_key, &f.endorsements, &f.others, NOW).expect("token");
        let endorsement = f.endorsements.per_member[0].1.clone();
        let mut errors = vec![
            full_token(&f.master_key, &f.endorsements, &[stranger], NOW),
            full_token(&f.master_key, &f.endorsements, &[], NOW),
            full_token(&f.master_key, &f.endorsements, &[f.others[0]; 2], NOW),
            full_token(&f.master_key, &f.endorsements, &f.others, u64::MAX),
        ];
        f.endorsements.per_member[0].1 = Zeroizing::new(vec![0xff; 33]);
        errors.push(full_token(
            &f.master_key,
            &f.endorsements,
            &[f.others[0]],
            NOW,
        ));
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        for r in errors {
            let e = r.unwrap_err();
            for text in [e.to_string(), format!("{e:?}")] {
                for id in [stranger, f.me, f.others[0], f.others[1]] {
                    assert!(!text.contains(&uuid::Uuid::from(id).to_string()), "{text}");
                    assert!(!text.contains(&id.service_id_string()), "{text}");
                }
                assert!(!text.contains(&hex(&f.master_key)), "{text}");
                assert!(!text.contains(&hex(token.as_bytes())), "{text}");
                assert!(!text.contains(&hex(&endorsement)), "{text}");
                assert!(
                    !text.contains(&format!("{:?}", &f.master_key[..4])),
                    "{text}"
                );
            }
        }
        // The stored endorsements' Debug stays redacted.
        let dbg = format!("{:?}", f.endorsements);
        for id in &f.others {
            assert!(!dbg.contains(&uuid::Uuid::from(*id).to_string()), "{dbg}");
        }
    }

    #[test]
    fn token_debug_shows_no_bytes() {
        let f = fixture(2);
        let token = full_token(&f.master_key, &f.endorsements, &f.others, NOW).expect("token");
        let dbg = format!("{token:?}");
        assert_eq!(dbg, "GroupSendTokenBytes(<redacted>)");
        assert!(
            !dbg.contains(&format!("{:?}", &token.as_bytes()[..4])),
            "{dbg}"
        );
        let wrapped = format!("{:?}", Ok::<_, CoreError>(&token));
        assert_eq!(wrapped, "Ok(GroupSendTokenBytes(<redacted>))");
    }
}
