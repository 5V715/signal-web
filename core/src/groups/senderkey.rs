// SPDX-License-Identifier: AGPL-3.0-only

//! Sender key state for group sends (fact sheet §2.6.11): one distribution
//! id per group, the member devices that hold our current sender key, and
//! when that key must be replaced.
//!
//! Like Desktop, the distribution id is created once per group (16 bytes
//! from the system CSPRNG, as a v4 UUID) and kept; the key itself is reset
//! (our libsignal sender key record for `(our address, distribution id)` is
//! deleted, so libsignal creates a fresh one on the next
//! `create_sender_key_distribution_message`) when
//! - it is [`MAX_KEY_AGE_SECS`] (90 days) old or older by server time, or
//!   was created more than [`MAX_FUTURE_SKEW_SECS`] after server now;
//! - a member left since our last send to the group (an ACI of
//!   `members_at_last_send` is not in the current members), or a departure
//!   could not be listed within the bound (`rotate_pending`). A member
//!   joining does not reset the key: the new member only gets the
//!   distribution message.
//!
//! A reset clears the holders, so every member device gets a distribution
//! message of the new key. The sender key record is deleted before the
//! state is written: an interrupted reset is repeated on the next
//! [`prepare`], never leaves the old key in use with cleared holders.
//!
//! [`prepare`] puts the current members on record (`members_at_last_send`)
//! in the same write, before any distribution message leaves (the send's
//! write-ahead commit makes it durable), so a removal is detected even if
//! [`record_holders`] never runs.
//!
//! Both [`prepare`] and [`record_holders`] write the vault: callers hold
//! gate → persist around them and make no network calls in between (the
//! send itself happens outside the gate). Times are Signal server time
//! (seconds) supplied by the caller, never the browser clock.
//!
//! Every reset changes the record's key epoch; [`record_holders`] only
//! records holders for the epoch its plan was made with, so a send that
//! raced a reset never marks devices as holding the new key.
//!
//! If the sender key delete succeeds but the state write fails and the
//! reset condition then disappears (the departed member is back), the
//! holders still list devices that only had the deleted key: libsignal
//! creates a fresh key on the next send and those devices get no
//! distribution message for it, so they cannot decrypt (an availability
//! failure, never reuse of the old key; the retry path or the next reset
//! recovers).
//!
//! Follow-up (not handled here): old libsignal sender keys orphaned by a
//! replaced damaged record, and `groupsk` records of removed groups, are
//! never deleted.
//!
//! Errors are fixed strings: no ids, devices or distribution ids.

use std::collections::HashSet;

use libsignal_core::Aci;
use libsignal_protocol::ProtocolAddress;
use rand_core09::RngCore;
use uuid::Uuid;

use crate::CoreError;
use crate::groups::state::MAX_LIST_ENTRIES;
use crate::model::{GroupSenderKeyRecord, MAX_DEVICE_ID, MAX_SENDER_KEY_DEVICES};
use crate::provision::SystemRng;
use crate::store::KvBackend;
use crate::stores::ProtocolStores;

/// Namespace of the [`GroupSenderKeyRecord`]s (key = conversation id).
pub(crate) const NS_GROUP_SENDER_KEY: &str = "groupsk";

/// A sender key this old (server time) is reset (Desktop: at most 90 days).
pub(crate) const MAX_KEY_AGE_SECS: u64 = 90 * 86_400;

/// A sender key created more than this after server now is reset (the
/// server clock moved back, or the record is damaged).
pub(crate) const MAX_FUTURE_SKEW_SECS: u64 = 86_400;

/// What a group send needs from the sender key state: the distribution id
/// to encrypt with, the member devices that need a distribution message
/// (SKDM) first, and the key epoch to pass to [`record_holders`]. `Debug`
/// is redacted. The distribution id is a plain `Uuid` (not zeroized): it
/// is an identifier sent in the clear in every SKDM and sender key
/// message, not key material.
pub(crate) struct SenderKeyPlan {
    pub(crate) distribution_id: Uuid,
    pub(crate) needs_key: Vec<(Aci, Vec<u32>)>,
    pub(crate) epoch: u64,
}

impl std::fmt::Debug for SenderKeyPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SenderKeyPlan")
            .field("distribution_id", &"<redacted>")
            .field(
                "needs_key",
                &format_args!("<{} redacted>", self.needs_key.len()),
            )
            .finish()
    }
}

fn err(msg: &'static str) -> CoreError {
    CoreError::Protocol(format!("sender key: {msg}"))
}

/// A fresh random v4 distribution id.
fn new_distribution_id() -> [u8; 16] {
    let mut b = [0u8; 16];
    SystemRng.fill_bytes(&mut b);
    *uuid::Builder::from_random_bytes(b).as_uuid().as_bytes()
}

/// `members` without duplicates, in order.
fn dedup(members: &[Aci]) -> Vec<Aci> {
    let mut seen = HashSet::with_capacity(members.len());
    members
        .iter()
        .copied()
        .filter(|a| seen.insert(*a))
        .collect()
}

fn check_members(members: &[Aci]) -> Result<(), CoreError> {
    if members.len() > MAX_LIST_ENTRIES {
        return Err(err("too many members"));
    }
    Ok(())
}

fn check_devices(devices: &[(Aci, Vec<u32>)]) -> Result<(), CoreError> {
    let ok = devices.iter().all(|(_, ids)| {
        ids.len() <= MAX_SENDER_KEY_DEVICES && ids.iter().all(|d| (1..=MAX_DEVICE_ID).contains(d))
    });
    if ok {
        Ok(())
    } else {
        Err(err("invalid devices"))
    }
}

/// The stored state; `Ok(None)` when absent or undecodable (a damaged or
/// unknown-version record is replaced by a fresh one with a new
/// distribution id, so no old key can be reused).
async fn load<B: KvBackend + Clone>(
    stores: &ProtocolStores<B>,
    conv_id: &str,
) -> Result<Option<GroupSenderKeyRecord>, CoreError> {
    match stores
        .vault()
        .get_with(NS_GROUP_SENDER_KEY, conv_id, GroupSenderKeyRecord::decode)
        .await
    {
        Ok(r) => Ok(r),
        Err(CoreError::Decode(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

async fn save<B: KvBackend + Clone>(
    stores: &ProtocolStores<B>,
    conv_id: &str,
    record: &GroupSenderKeyRecord,
) -> Result<(), CoreError> {
    let bytes = record.encode()?;
    stores
        .vault()
        .put_encoded(NS_GROUP_SENDER_KEY, conv_id, &bytes)
        .await
}

/// The sender key plan for a send to `members` of `conv_id` at server time
/// `now_secs`. `devices` are the member devices the caller will send to
/// (from known sessions and device fetches); devices of non-members are
/// ignored. Creates the state on first use and resets the key when due
/// (see the module docs); both write the vault.
///
/// Call under gate → persist; makes no network calls.
pub(crate) async fn prepare<B: KvBackend + Clone>(
    stores: &ProtocolStores<B>,
    conv_id: &str,
    our_address: &ProtocolAddress,
    members: &[Aci],
    devices: &[(Aci, Vec<u32>)],
    now_secs: u64,
) -> Result<SenderKeyPlan, CoreError> {
    check_members(members)?;
    check_devices(devices)?;
    let member_set: HashSet<&Aci> = members.iter().collect();

    let record = match load(stores, conv_id).await? {
        None => {
            let r = GroupSenderKeyRecord {
                distribution_id: new_distribution_id(),
                created_at_secs: now_secs,
                // Random start: a record recreated after damage never
                // matches the epoch of a plan made before.
                key_epoch: SystemRng.next_u64(),
                rotate_pending: false,
                // On record before any distribution message leaves.
                members_at_last_send: dedup(members),
                holders: Vec::new(),
            };
            save(stores, conv_id, &r).await?;
            r
        }
        Some(mut r) => {
            let too_old = now_secs.saturating_sub(r.created_at_secs) >= MAX_KEY_AGE_SECS
                || r.created_at_secs > now_secs.saturating_add(MAX_FUTURE_SKEW_SECS);
            let member_left = r
                .members_at_last_send
                .iter()
                .any(|a| !member_set.contains(a));
            if too_old || member_left || r.rotate_pending {
                // Key first: an interrupted reset is repeated next time.
                stores
                    .delete_sender_key(our_address, Uuid::from_bytes(r.distribution_id))
                    .await?;
                r.created_at_secs = now_secs;
                r.key_epoch = r.key_epoch.wrapping_add(1);
                r.holders.clear();
                r.rotate_pending = false;
                // The departure is consumed by this reset.
                r.members_at_last_send = dedup(members);
                save(stores, conv_id, &r).await?;
            } else {
                // Record joiners now, before any distribution message
                // leaves: a later removal is then detected even if
                // `record_holders` never runs (crash, failed write). No
                // member left here, so the stored list ∪ `members` is
                // `members` itself and always within the bound.
                let current = dedup(members);
                if r.members_at_last_send != current {
                    r.members_at_last_send = current;
                    save(stores, conv_id, &r).await?;
                }
            }
            r
        }
    };

    let mut seen = HashSet::new();
    let mut needs_key = Vec::new();
    for (aci, ids) in devices {
        if !member_set.contains(aci) || !seen.insert(*aci) {
            continue;
        }
        let held: &[u32] = record
            .holders
            .iter()
            .find(|(a, _)| a == aci)
            .map_or(&[], |(_, d)| d.as_slice());
        let mut missing: Vec<u32> = Vec::new();
        for d in ids {
            if !held.contains(d) && !missing.contains(d) {
                missing.push(*d);
            }
        }
        if !missing.is_empty() {
            needs_key.push((*aci, missing));
        }
    }
    Ok(SenderKeyPlan {
        distribution_id: Uuid::from_bytes(record.distribution_id),
        needs_key,
        epoch: record.key_epoch,
    })
}

/// After a send to `members` of `conv_id` with the plan of key `epoch`:
/// add the `delivered` member devices (they received the distribution
/// message or already held the key) to the holders and remember `members`
/// as the members at our last send. Members that left (in the stored list,
/// not in `members`) stay listed with their holder entries, so the next
/// [`prepare`] still resets the key; only a reset forgets them. If they
/// and `members` together exceed the bound, only `members` (and their
/// holders) are kept and `rotate_pending` makes the next [`prepare`] reset.
///
/// Returns `Ok(false)` and writes nothing when the key epoch changed since
/// the plan (another send reset the key: the devices got the old key).
/// Fails if [`prepare`] did not create the state.
///
/// Call under gate → persist after the send; makes no network calls.
pub(crate) async fn record_holders<B: KvBackend + Clone>(
    stores: &ProtocolStores<B>,
    conv_id: &str,
    delivered: &[(Aci, Vec<u32>)],
    members: &[Aci],
    epoch: u64,
) -> Result<bool, CoreError> {
    check_members(members)?;
    check_devices(delivered)?;
    let Some(mut record) = stores
        .vault()
        .get_with(NS_GROUP_SENDER_KEY, conv_id, GroupSenderKeyRecord::decode)
        .await?
    else {
        return Err(err("no state"));
    };
    if record.key_epoch != epoch {
        // The key was reset since the plan: these devices got the old key.
        return Ok(false);
    }

    let member_set: HashSet<&Aci> = members.iter().collect();
    // Members that left stay listed (with their holder entries) until the
    // next prepare resets the key. Nothing is ever truncated: if departed
    // and current members do not fit the bound, only the current members
    // are kept and the next prepare resets the key regardless.
    let current = dedup(members);
    let mut listed: Vec<Aci> = record
        .members_at_last_send
        .iter()
        .filter(|a| !member_set.contains(a))
        .copied()
        .collect();
    if listed.len() + current.len() > MAX_LIST_ENTRIES {
        record.rotate_pending = true;
        listed.clear();
    }
    listed.extend(current);
    let keep: HashSet<Aci> = listed.iter().copied().collect();

    for (aci, ids) in delivered {
        if !member_set.contains(aci) || ids.is_empty() {
            continue;
        }
        let pos = match record.holders.iter().position(|(a, _)| a == aci) {
            Some(p) => p,
            None => {
                record.holders.push((*aci, Vec::new()));
                record.holders.len() - 1
            }
        };
        let held = &mut record.holders[pos].1;
        for d in ids {
            if !held.contains(d) {
                held.push(*d);
            }
        }
        if held.len() > MAX_SENDER_KEY_DEVICES {
            return Err(err("invalid devices"));
        }
    }
    record.holders.retain(|(a, _)| keep.contains(a));
    record.members_at_last_send = listed;
    save(stores, conv_id, &record).await?;
    Ok(true)
}

#[cfg(test)]
mod tests;
