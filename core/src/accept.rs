// SPDX-License-Identifier: AGPL-3.0-only

//! Message acceptance ("message request" or not), by Signal Desktop's
//! `isConversationAccepted` (signal-facts 7.1).
//!
//! One [`Acceptance`] record per chat (namespace [`NS_ACCEPT`]) holds what
//! the phone knows of it. The key is a direct chat's ACI service id string,
//! a group's `g:<hex sha256(master key)>`, or, for a group known only by
//! its identifier, `gid:<hex group identifier>`. No record means the
//! default: nothing known. An unreadable record counts as not accepted.
//!
//! The adder's trust is checked when the question is asked
//! ([`is_accepted`]), not when the adder is stored, so it follows later
//! changes, as Desktop does.
//!
//! The block lists ([`Blocked`], client key [`K_BLOCKED`]) are one record.
//! [`apply_response`] applies a message request response from the phone to
//! both, [`apply_blocked_sync`] a Blocked sync (signal-facts 7.2).

use crate::CoreError;
use crate::model::{
    ConversationKind, Layout, V1, encode_tagged, exact, record_err, record_layout, unknown_version,
};
use crate::provision::proto as sp;
use crate::receive::{
    NS_GROUPIDX, get_contact, get_conversation, group_conversation_id, group_identifier, hex,
};
use crate::storage_service::records::Remote;
use crate::store::{EncryptedStore, KvBackend};
use libsignal_core::Aci;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fmt;
use zeroize::Zeroizing;

/// The namespace of the [`Acceptance`] records.
pub(crate) const NS_ACCEPT: &str = "accept";

/// The record's name in errors.
const WHAT: &str = "acceptance";

/// A message request response (`SyncMessage.MessageRequestResponse.Type`);
/// the variant index is the proto number, and is what is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum MrrType {
    Unknown,
    Accept,
    Delete,
    Block,
    BlockAndDelete,
    Spam,
    BlockAndSpam,
}

impl MrrType {
    /// The proto number `v`; absent or not known: [`MrrType::Unknown`].
    pub(crate) fn from_proto(v: Option<i32>) -> Self {
        match v {
            Some(1) => Self::Accept,
            Some(2) => Self::Delete,
            Some(3) => Self::Block,
            Some(4) => Self::BlockAndDelete,
            Some(5) => Self::Spam,
            Some(6) => Self::BlockAndSpam,
            _ => Self::Unknown,
        }
    }
}

/// Desktop's `removalStage` of a removed or hidden contact; either value
/// makes the chat not accepted. Stored as the variant index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RemovalStage {
    JustNotification,
    MessageRequest,
}

/// What is known about whether a chat is accepted. `Debug` leaves out the
/// adder's ACI.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Acceptance {
    /// The last message request response.
    pub response: Option<MrrType>,
    /// Desktop `profileSharing` (the phone's "whitelisted").
    pub profile_sharing: bool,
    pub removal_stage: Option<RemovalStage>,
    /// Reported as spam.
    pub reported: bool,
    /// Who added us to the group (Desktop `addedBy`).
    pub added_by: Option<Aci>,
    /// The chat was deleted on the phone: it counts as empty.
    pub cleared: bool,
    /// The chat's history was wiped by a synced DELETE in this vault (set
    /// by the wipe, never cleared: not by an ACCEPT, not by a new
    /// message). The archive was made before any live DELETE this vault
    /// sees, so the history import writes nothing of such a chat.
    pub wiped: bool,
    /// Set by the phone's live data (storage service, syncs): the history
    /// archive does not overwrite it.
    pub live: bool,
}

impl fmt::Debug for Acceptance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acceptance")
            .field("response", &self.response)
            .field("profile_sharing", &self.profile_sharing)
            .field("removal_stage", &self.removal_stage)
            .field("reported", &self.reported)
            .field("added_by", &self.added_by.map(|_| "<redacted>"))
            .field("cleared", &self.cleared)
            .field("wiped", &self.wiped)
            .field("live", &self.live)
            .finish()
    }
}

/// The stored layout of [`Acceptance`] `V1`: its fields in order, the
/// adder as the 16 UUID bytes.
#[derive(Serialize, Deserialize)]
struct AcceptanceV1 {
    response: Option<MrrType>,
    profile_sharing: bool,
    removal_stage: Option<RemovalStage>,
    reported: bool,
    added_by: Option<[u8; 16]>,
    cleared: bool,
    wiped: bool,
    live: bool,
}

/// The stored acceptance record. `V1` is postcard discriminant 1 followed
/// by the fields of [`Acceptance`] in declaration order. There is no M1
/// layout; unknown versions and trailing bytes are errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AcceptanceRecord {
    V1(Acceptance),
}

impl AcceptanceRecord {
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1(a) = self;
        let v = AcceptanceV1 {
            response: a.response,
            profile_sharing: a.profile_sharing,
            removal_stage: a.removal_stage,
            reported: a.reported,
            added_by: a.added_by.map(|aci| uuid::Uuid::from(aci).into_bytes()),
            cleared: a.cleared,
            wiped: a.wiped,
            live: a.live,
        };
        encode_tagged(WHAT, V1, &v)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let v: AcceptanceV1 = match record_layout(bytes) {
            Layout::Version(V1) => exact(WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(WHAT, tag)),
            Layout::M1 => return Err(record_err(WHAT, "not a versioned record")),
        };
        Ok(Self::V1(Acceptance {
            response: v.response,
            profile_sharing: v.profile_sharing,
            removal_stage: v.removal_stage,
            reported: v.reported,
            added_by: v.added_by.map(Aci::from_uuid_bytes),
            cleared: v.cleared,
            wiped: v.wiped,
            live: v.live,
        }))
    }
}

/// The acceptance record of chat `key` (`None`: none).
pub(crate) async fn get_acceptance<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
) -> Result<Option<Acceptance>, CoreError> {
    let r = store
        .get_with(NS_ACCEPT, key, AcceptanceRecord::decode)
        .await?;
    Ok(r.map(|AcceptanceRecord::V1(a)| a))
}

/// Store `a` for chat `key`; the default is no record.
pub(crate) async fn put_acceptance<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
    a: &Acceptance,
) -> Result<(), CoreError> {
    if *a == Acceptance::default() {
        return store.delete(NS_ACCEPT, key).await;
    }
    let bytes = AcceptanceRecord::V1(a.clone()).encode()?;
    store.put_encoded(NS_ACCEPT, key, &bytes).await
}

/// Whether chat `conv_id` leaves the list (signal-facts 7.3): deleted on
/// our phone (`cleared`) with no message since, as Desktop clears
/// `active_at` then. A removed contact (`removal_stage`) stays listed
/// (Desktop's left pane asks only `activeAt`); its stage affects
/// acceptance only. An unreadable record hides nothing. Reads only.
pub(crate) async fn is_hidden<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
) -> Result<bool, CoreError> {
    match get_acceptance(store, conv_id).await {
        Ok(Some(a)) => Ok(a.cleared),
        Ok(None) | Err(CoreError::Decode(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether a synced DELETE from our phone wiped chat `conv_id` in this
/// vault (`wiped`, whatever came since: a new message, an ACCEPT). The
/// archive is made at link time, before any live DELETE this vault sees,
/// so the history import writes nothing of such a chat (signal-facts
/// 7.3). An unreadable record counts as no. Reads only.
pub(crate) async fn deleted_on_phone<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
) -> Result<bool, CoreError> {
    match get_acceptance(store, conv_id).await {
        Ok(Some(a)) => Ok(a.wiped),
        Ok(None) | Err(CoreError::Decode(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// A new message is stored in chat `conv_id` (buffered, in its commit;
/// the caller holds the persist lock): the chat is no longer empty
/// (`cleared` goes), and a hidden contact's first incoming message makes
/// it a message request (Desktop `conversations.preload.ts` L1634-1643:
/// `justNotification` → `messageRequest` for an incoming message only).
/// An unreadable record is left as it is.
pub(crate) async fn note_new_message<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
    incoming: bool,
) -> Result<(), CoreError> {
    let mut a = match get_acceptance(store, conv_id).await {
        Ok(Some(a)) => a,
        Ok(None) | Err(CoreError::Decode(_)) => return Ok(()),
        Err(e) => return Err(e),
    };
    let old = a.clone();
    a.cleared = false;
    if incoming && a.removal_stage == Some(RemovalStage::JustNotification) {
        a.removal_stage = Some(RemovalStage::MessageRequest);
    }
    if a == old {
        return Ok(());
    }
    put_acceptance(store, conv_id, &a).await
}

/// After the history of chat `key` was wiped (a synced delete): it counts
/// as empty until its next message ([`note_new_message`]), and is marked
/// `wiped` for good. An unreadable record is replaced (as
/// [`apply_response`] does). Buffered.
pub(crate) async fn mark_wiped<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
) -> Result<(), CoreError> {
    let mut a = match get_acceptance(store, key).await {
        Ok(a) => a.unwrap_or_default(),
        Err(CoreError::Decode(_)) => Acceptance::default(),
        Err(e) => return Err(e),
    };
    if a.cleared && a.wiped {
        return Ok(());
    }
    a.cleared = true;
    a.wiped = true;
    put_acceptance(store, key, &a).await
}

/// Group chat `key` was added to by `adder` (`None`: we left, signal-facts
/// 7.6); the rest of its record stays. An unreadable record is left as it
/// is (it counts as not accepted either way). Buffered; the caller holds
/// the persist lock.
pub(crate) async fn set_added_by<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
    adder: Option<Aci>,
) -> Result<(), CoreError> {
    let mut a = match get_acceptance(store, key).await {
        Ok(a) => a.unwrap_or_default(),
        Err(CoreError::Decode(_)) => return Ok(()),
        Err(e) => return Err(e),
    };
    if a.added_by == adder {
        return Ok(());
    }
    a.added_by = adder;
    put_acceptance(store, key, &a).await
}

/// The client key of the [`Blocked`] record.
pub(crate) const K_BLOCKED: &str = "blocked";

/// The most entries of each block list; beyond it the oldest go
/// ([`keep_newest`]).
pub(crate) const MAX_BLOCKED: usize = 4096;

/// The record's name in errors.
const BLOCKED_WHAT: &str = "blocked";

/// Drop the oldest entries (by `blockedAt`, one without a time counting as
/// oldest) until at most `max` are left; the order of the rest stays.
fn keep_newest<T>(list: &mut Vec<(T, Option<u64>)>, max: usize) {
    let Some(excess) = list.len().checked_sub(max).filter(|n| *n > 0) else {
        return;
    };
    let mut oldest: Vec<usize> = (0..list.len()).collect();
    // Stable: of equal times, the earlier entry goes first.
    oldest.sort_by_key(|&i| list[i].1);
    let gone: HashSet<usize> = oldest.into_iter().take(excess).collect();
    let mut i = 0;
    list.retain(|_| {
        i += 1;
        !gone.contains(&(i - 1))
    });
}

/// Who and what we block, each with its `blockedAt` (ms) if known. `Debug`
/// gives the list sizes only.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Blocked {
    pub acis: Vec<(Aci, Option<u64>)>,
    pub e164s: Vec<(String, Option<u64>)>,
    /// zkgroup group identifiers.
    pub groups: Vec<([u8; 32], Option<u64>)>,
    /// Set by the phone's live data: the history archive does not
    /// overwrite it.
    pub live: bool,
}

impl fmt::Debug for Blocked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Blocked")
            .field("acis", &self.acis.len())
            .field("e164s", &self.e164s.len())
            .field("groups", &self.groups.len())
            .field("live", &self.live)
            .finish()
    }
}

impl Blocked {
    /// Whether the contact `aci`, with the stored phone number `e164`, is
    /// blocked.
    pub(crate) fn sender_blocked(&self, aci: &Aci, e164: Option<&str>) -> bool {
        self.acis.iter().any(|(a, _)| a == aci)
            || e164.is_some_and(|n| self.e164s.iter().any(|(b, _)| b == n))
    }

    pub(crate) fn group_blocked(&self, group_id: &[u8; 32]) -> bool {
        self.groups.iter().any(|(g, _)| g == group_id)
    }

    /// Block `aci`; an entry already there keeps its time. A full list
    /// loses its oldest entry.
    pub(crate) fn block_aci(&mut self, aci: Aci, at: Option<u64>) {
        if !self.acis.iter().any(|(a, _)| *a == aci) {
            keep_newest(&mut self.acis, MAX_BLOCKED - 1);
            self.acis.push((aci, at));
        }
    }

    /// Block the number `e164`; an entry already there keeps its time. A
    /// full list loses its oldest entry.
    pub(crate) fn block_e164(&mut self, e164: &str, at: Option<u64>) {
        if !self.e164s.iter().any(|(b, _)| b == e164) {
            keep_newest(&mut self.e164s, MAX_BLOCKED - 1);
            self.e164s.push((e164.to_owned(), at));
        }
    }

    /// Whether `aci` was blocked.
    pub(crate) fn unblock_aci(&mut self, aci: &Aci) -> bool {
        let n = self.acis.len();
        self.acis.retain(|(a, _)| a != aci);
        self.acis.len() != n
    }

    /// Block the group `id`; an entry already there keeps its time. A full
    /// list loses its oldest entry.
    pub(crate) fn block_group(&mut self, id: [u8; 32], at: Option<u64>) {
        if !self.group_blocked(&id) {
            keep_newest(&mut self.groups, MAX_BLOCKED - 1);
            self.groups.push((id, at));
        }
    }

    /// Whether the group `id` was blocked.
    pub(crate) fn unblock_group(&mut self, id: &[u8; 32]) -> bool {
        let n = self.groups.len();
        self.groups.retain(|(g, _)| g != id);
        self.groups.len() != n
    }

    /// Whether the number `e164` was blocked (and no longer is).
    fn unblock_e164(&mut self, e164: &str) -> bool {
        let n = self.e164s.len();
        self.e164s.retain(|(b, _)| b != e164);
        self.e164s.len() != n
    }
}

/// The stored layout of [`Blocked`] `V1`: its fields in order, ACIs as the
/// 16 UUID bytes.
#[derive(Serialize, Deserialize)]
struct BlockedV1 {
    acis: Vec<([u8; 16], Option<u64>)>,
    e164s: Vec<(String, Option<u64>)>,
    groups: Vec<([u8; 32], Option<u64>)>,
    live: bool,
}

/// The stored block lists. `V1` is postcard discriminant 1 followed by the
/// fields of [`Blocked`] in declaration order, each list cut to its newest
/// [`MAX_BLOCKED`]. There is no M1 layout; unknown versions and trailing
/// bytes are errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum BlockedRecord {
    V1(Blocked),
}

impl BlockedRecord {
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1(b) = self;
        let mut v = BlockedV1 {
            acis: b
                .acis
                .iter()
                .map(|(a, at)| (uuid::Uuid::from(*a).into_bytes(), *at))
                .collect(),
            e164s: b.e164s.clone(),
            groups: b.groups.clone(),
            live: b.live,
        };
        keep_newest(&mut v.acis, MAX_BLOCKED);
        keep_newest(&mut v.e164s, MAX_BLOCKED);
        keep_newest(&mut v.groups, MAX_BLOCKED);
        encode_tagged(BLOCKED_WHAT, V1, &v)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let v: BlockedV1 = match record_layout(bytes) {
            Layout::Version(V1) => exact(BLOCKED_WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(BLOCKED_WHAT, tag)),
            Layout::M1 => return Err(record_err(BLOCKED_WHAT, "not a versioned record")),
        };
        Ok(Self::V1(Blocked {
            acis: v
                .acis
                .into_iter()
                .map(|(a, at)| (Aci::from_uuid_bytes(a), at))
                .collect(),
            e164s: v.e164s,
            groups: v.groups,
            live: v.live,
        }))
    }
}

/// The stored block lists; none, or unreadable: empty (receiving never
/// fails on them, and the next Blocked sync replaces them).
pub(crate) async fn load_blocked<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Blocked, CoreError> {
    match read_blocked(store).await {
        Err(CoreError::Decode(_)) => Ok(Blocked::default()),
        r => r,
    }
}

/// The stored block lists (none: empty); one that does not decode is
/// `CoreError::Decode`, for the archive import, which leaves it alone.
pub(crate) async fn read_blocked<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Blocked, CoreError> {
    let r = store
        .get_with(crate::client::NS, K_BLOCKED, BlockedRecord::decode)
        .await?;
    Ok(r.map(|BlockedRecord::V1(b)| b).unwrap_or_default())
}

pub(crate) async fn store_blocked<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    blocked: &Blocked,
) -> Result<(), CoreError> {
    let bytes = BlockedRecord::V1(blocked.clone()).encode()?;
    store
        .put_encoded(crate::client::NS, K_BLOCKED, &bytes)
        .await
}

/// The phone number stored for contact `sid`; an unreadable record has
/// none.
async fn stored_e164<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    sid: &str,
) -> Result<Option<String>, CoreError> {
    match get_contact(store, sid).await {
        Ok(c) => Ok(c.and_then(|c| c.e164.clone())),
        Err(CoreError::Decode(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// [`Blocked::sender_blocked`] with `aci`'s stored phone number, read only
/// when a number is blocked.
pub(crate) async fn is_sender_blocked<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    blocked: &Blocked,
    aci: &Aci,
) -> Result<bool, CoreError> {
    let e164 = if blocked.e164s.is_empty() {
        None
    } else {
        stored_e164(store, &aci.service_id_string()).await?
    };
    Ok(blocked.sender_blocked(aci, e164.as_deref()))
}

/// The chat a message request response is about.
pub(crate) enum Thread {
    Direct(Aci),
    /// `conv_id` is set when the master key is known.
    Group {
        group_id: [u8; 32],
        conv_id: Option<String>,
    },
}

/// Where a response comes from (never a click here).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseSource {
    Storage,
    MrrSync,
    BlockSync,
}

/// What [`apply_response`] did.
pub(crate) struct Applied {
    /// The acceptance record's key.
    pub key: String,
    /// The chat's local history is to be deleted.
    pub wipe: bool,
    /// The acceptance record or the block lists changed.
    pub changed: bool,
}

/// The acceptance key of the group `group_id`: its conversation id, else
/// `gid:<hex>` while no stored group has this identifier.
async fn group_key<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    group_id: &[u8; 32],
    conv_id: Option<&str>,
) -> Result<String, CoreError> {
    if let Some(id) = conv_id {
        return Ok(id.to_owned());
    }
    let id = hex(group_id);
    match store.get::<String>(NS_GROUPIDX, &id).await {
        Ok(Some(conv)) => Ok(conv),
        Ok(None) | Err(CoreError::Decode(_)) => Ok(format!("gid:{id}")),
        Err(e) => Err(e),
    }
}

/// Desktop `unblock` (`models/conversations.preload.ts` L1084-1125): the
/// thread's ACI and its stored number, or its group, leave the block
/// lists (`key`: its acceptance key). Whether any was blocked.
async fn unblock<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    blocked: &mut Blocked,
    thread: &Thread,
    key: &str,
) -> Result<bool, CoreError> {
    Ok(match thread {
        Thread::Direct(aci) => {
            let by_aci = blocked.unblock_aci(aci);
            // No number blocked: no number to read (as `is_sender_blocked`).
            let e164 = if blocked.e164s.is_empty() {
                None
            } else {
                stored_e164(store, key).await?
            };
            let by_number = match e164 {
                Some(n) => blocked.unblock_e164(&n),
                None => false,
            };
            by_aci || by_number
        }
        Thread::Group { group_id, .. } => blocked.unblock_group(group_id),
    })
}

/// Desktop `applyMessageRequestResponse` for a response that is not our own
/// click (`models/conversations.preload.ts` L2682-2821): the acceptance
/// record of `thread` is written, and `blocked` changed; the caller stores
/// `blocked`. Sends nothing, leaves no group. Caller holds the persist
/// lock.
pub(crate) async fn apply_response<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    blocked: &mut Blocked,
    thread: &Thread,
    response: MrrType,
    source: ResponseSource,
    blocked_at: Option<u64>,
) -> Result<Applied, CoreError> {
    use MrrType::*;
    let key = match thread {
        Thread::Direct(aci) => aci.service_id_string(),
        Thread::Group { group_id, conv_id } => {
            group_key(store, group_id, conv_id.as_deref()).await?
        }
    };
    // An unreadable record is replaced.
    let old = acceptance_or_default(store, &key).await?;
    let mut a = old.clone();
    a.response = Some(response);
    a.live = true;
    let mut block_changed = false;
    if response == Accept {
        block_changed = unblock(store, blocked, thread, &key).await?;
        if source != ResponseSource::Storage {
            a.removal_stage = None;
        }
        a.profile_sharing = true;
    }
    if matches!(response, Block | BlockAndDelete | BlockAndSpam) {
        // Not by length: a full list stays as long.
        match thread {
            Thread::Direct(aci) => {
                block_changed = !blocked.sender_blocked(aci, None);
                blocked.block_aci(*aci, blocked_at);
            }
            Thread::Group { group_id, .. } => {
                block_changed = !blocked.group_blocked(group_id);
                blocked.block_group(*group_id, blocked_at);
            }
        }
    }
    if matches!(response, Block | Delete | BlockAndDelete | BlockAndSpam) {
        a.profile_sharing = false;
    }
    a.reported |= matches!(response, Spam | BlockAndSpam);
    blocked.live |= block_changed;
    let changed = block_changed || a != old;
    put_acceptance(store, &key, &a).await?;
    Ok(Applied {
        key,
        wipe: matches!(response, Delete | BlockAndDelete),
        changed,
    })
}

/// The acceptance record of `key`; none, or one that does not decode (it
/// is replaced): the default.
async fn acceptance_or_default<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
) -> Result<Acceptance, CoreError> {
    match get_acceptance(store, key).await {
        Ok(a) => Ok(a.unwrap_or_default()),
        Err(CoreError::Decode(_)) => Ok(Acceptance::default()),
        Err(e) => Err(e),
    }
}

/// One storage service record applied (research §1.6, Desktop
/// `applyMessageRequestState`, `services/storageRecordOps.preload.ts`
/// L1134-1179, then a contact's `hidden`, L1822-1832):
///
/// - blocked: BLOCK at `blocked_at`; else whitelisted: ACCEPT (which also
///   unblocks); else only unblocked;
/// - not whitelisted: profile sharing off;
/// - a contact's `hidden` set: when it has no removal stage yet
///   (`removeContact`, `models/conversations.preload.ts` L1131-1189), the
///   stage `JustNotification`, profile sharing off and the response
///   UNKNOWN; `hidden` clear: no stage (`restoreContact`).
///
/// The record is marked `live` (R8). A chat not known yet keeps its flags
/// by id: a contact by its ACI, a group by its conversation id (moved
/// nowhere: it is the id the group gets); a pending `gid:` record of the
/// group, older than this, is deleted (its `wiped` kept), so the last
/// writer wins as in Desktop. Returns the acceptance key when
/// the record or the block lists changed. The caller holds the persist
/// lock and stores `blocked`.
pub(crate) async fn apply_remote<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    blocked: &mut Blocked,
    r: &Remote,
) -> Result<Option<String>, CoreError> {
    let (thread, is_blocked, whitelisted, blocked_at, hidden) = match r {
        Remote::Contact {
            aci,
            blocked,
            whitelisted,
            hidden,
            blocked_at,
        } => (
            Thread::Direct(*aci),
            *blocked,
            *whitelisted,
            *blocked_at,
            Some(*hidden),
        ),
        Remote::Group {
            master_key,
            blocked,
            whitelisted,
            blocked_at,
        } => (
            Thread::Group {
                group_id: group_identifier(master_key),
                conv_id: Some(group_conversation_id(master_key)),
            },
            *blocked,
            *whitelisted,
            *blocked_at,
            None,
        ),
    };
    let key = remote_key(r);
    let mut changed = if is_blocked || whitelisted {
        let response = if is_blocked {
            MrrType::Block
        } else {
            MrrType::Accept
        };
        let at = blocked_at.filter(|_| is_blocked);
        apply_response(
            store,
            blocked,
            &thread,
            response,
            ResponseSource::Storage,
            at,
        )
        .await?
        .changed
    } else {
        let unblocked = unblock(store, blocked, &thread, &key).await?;
        blocked.live |= unblocked;
        unblocked
    };
    let mut a = acceptance_or_default(store, &key).await?;
    let before = a.clone();
    if !whitelisted {
        a.profile_sharing = false;
    }
    match hidden {
        Some(true) if a.removal_stage.is_none() => {
            a.removal_stage = Some(RemovalStage::JustNotification);
            a.profile_sharing = false;
            a.response = Some(MrrType::Unknown);
        }
        Some(false) => a.removal_stage = None,
        _ => {}
    }
    a.live = true;
    // A group's record by its identifier alone (`gid:`, an earlier MRR or
    // Blocked sync) is older than this one: it goes, so it cannot win the
    // adoption later (Desktop: the last writer). Only its wipe is kept.
    let pending = pending_key(r);
    let old = match &pending {
        Some(p) => match get_acceptance(store, p).await {
            Ok(o) => o,
            Err(CoreError::Decode(_)) => None,
            Err(e) => return Err(e),
        },
        None => None,
    };
    if let Some(o) = &old {
        a.wiped |= o.wiped;
    }
    if a != before {
        put_acceptance(store, &key, &a).await?;
        changed = true;
    }
    if let (Some(p), Some(_)) = (&pending, &old) {
        store.delete(NS_ACCEPT, p).await?;
    }
    Ok(changed.then_some(key))
}

/// The acceptance key [`apply_remote`] writes for `r`: a contact's ACI, a
/// group's conversation id (no lookup: storage gives the master key).
pub(crate) fn remote_key(r: &Remote) -> String {
    match r {
        Remote::Contact { aci, .. } => aci.service_id_string(),
        Remote::Group { master_key, .. } => group_conversation_id(master_key),
    }
}

/// The pending key (`gid:<hex>`, [`adopt_pending`]) of a group record.
fn pending_key(r: &Remote) -> Option<String> {
    match r {
        Remote::Contact { .. } => None,
        Remote::Group { master_key, .. } => {
            Some(format!("gid:{}", hex(&group_identifier(master_key))))
        }
    }
}

/// Load into the vault client's cache, in one round, what [`apply_remote`]
/// reads for `remotes` (the caller then takes its locks): the block lists,
/// each record's acceptance record (a group's pending one too) and, only
/// while a number is blocked (`unblock` reads none otherwise), each
/// contact's stored record; and the caller's `extra` keys in the same
/// round.
pub(crate) async fn prefetch_remotes<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    remotes: &[Remote],
    extra: &[(&str, &str)],
) -> Result<(), CoreError> {
    let numbers = !load_blocked(store).await?.e164s.is_empty();
    let keys: Vec<String> = remotes.iter().map(remote_key).collect();
    let pending: Vec<Option<String>> = remotes.iter().map(pending_key).collect();
    let mut wanted: Vec<(&str, &str)> = vec![(crate::client::NS, K_BLOCKED)];
    wanted.extend_from_slice(extra);
    for ((r, k), p) in remotes.iter().zip(&keys).zip(&pending) {
        wanted.push((NS_ACCEPT, k));
        if let Some(p) = p {
            wanted.push((NS_ACCEPT, p));
        }
        if numbers && matches!(r, Remote::Contact { .. }) {
            wanted.push((crate::receive::NS_CONTACT, k));
        }
    }
    store.prefetch(&wanted).await
}

/// Move what is known of a group by its identifier alone (`gid:<hex>`) to
/// its conversation `conv_id`. Where that has a record already, the live
/// one of the two wins (R8); when both are, the pending one (storage never
/// writes `gid:`, so it came from a later MRR or Blocked sync); when
/// neither is, the conversation's. A `wiped` of either is kept. The pending
/// record goes either way. An unreadable pending record counts as none and
/// is left.
pub(crate) async fn adopt_pending<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    group_id_hex: &str,
    conv_id: &str,
) -> Result<(), CoreError> {
    let pending = format!("gid:{group_id_hex}");
    let mut a = match get_acceptance(store, &pending).await {
        Ok(Some(a)) => a,
        Ok(None) | Err(CoreError::Decode(_)) => return Ok(()),
        Err(e) => return Err(e),
    };
    let target = match get_acceptance(store, conv_id).await {
        Ok(t) => Some(t),
        // Unreadable: not a live record.
        Err(CoreError::Decode(_)) => None,
        Err(e) => return Err(e),
    };
    let wins = match &target {
        Some(None) => true,
        Some(Some(_)) | None => a.live,
    };
    if wins {
        // A wipe of the group's own record still keeps the archive out.
        a.wiped |= matches!(&target, Some(Some(t)) if t.wiped);
        put_acceptance(store, conv_id, &a).await?;
    } else if a.wiped
        && let Some(Some(mut t)) = target
        && !t.wiped
    {
        // A wipe under the group's identifier still keeps the archive out.
        t.wiped = true;
        put_acceptance(store, conv_id, &t).await?;
    }
    store.delete(NS_ACCEPT, &pending).await
}

/// The acceptance record of `key` for the archive import: `None` when the
/// phone's live data set it (R8) or it does not decode (it may be newer
/// than this code: left alone), else the record or the default.
async fn importable<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
) -> Result<Option<Acceptance>, CoreError> {
    match get_acceptance(store, key).await {
        Ok(Some(a)) if a.live => Ok(None),
        Ok(a) => Ok(Some(a.unwrap_or_default())),
        Err(CoreError::Decode(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// `blockedAtTimestamp` (0: unknown).
fn blocked_at(ms: u64) -> Option<u64> {
    (ms != 0).then_some(ms)
}

/// Write `a` over `old` for `key` when it differs; whether it did.
async fn put_if_changed<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
    old: &Acceptance,
    a: &Acceptance,
) -> Result<bool, CoreError> {
    if a == old {
        return Ok(false);
    }
    put_acceptance(store, key, a).await?;
    Ok(true)
}

/// A contact of the history archive (Desktop `#fromContact`,
/// `services/backups/import.preload.ts` L1192-1285): `profileSharing`;
/// `visibility` `HIDDEN` → [`RemovalStage::JustNotification`],
/// `HIDDEN_MESSAGE_REQUEST` → [`RemovalStage::MessageRequest`], `VISIBLE`
/// → none; `blocked` blocks the ACI and the phone number `e164` at
/// `blockedAtTimestamp`. `aci` is `None` for a PNI- or phone-only contact:
/// only its number can be blocked. The rest of the record stays.
///
/// R8: a contact whose record is `live` (or unreadable) is skipped whole,
/// its block-list entries too; no entry is added once `blocked.live` (an
/// unreadable list is handed over as a live one, and not stored). The
/// caller holds the persist lock and stores `blocked` when it changed.
/// Whether the acceptance record changed. Buffered.
pub(crate) async fn apply_import_contact<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    blocked: &mut Blocked,
    aci: Option<Aci>,
    e164: Option<&str>,
    c: &crate::backup::proto::Contact,
) -> Result<bool, CoreError> {
    use crate::backup::proto::contact::Visibility;
    let mut changed = false;
    if let Some(aci) = aci {
        let key = aci.service_id_string();
        let Some(old) = importable(store, &key).await? else {
            return Ok(false);
        };
        let mut a = old.clone();
        a.profile_sharing = c.profile_sharing;
        a.removal_stage = match Visibility::try_from(c.visibility) {
            Ok(Visibility::Hidden) => Some(RemovalStage::JustNotification),
            Ok(Visibility::HiddenMessageRequest) => Some(RemovalStage::MessageRequest),
            Ok(Visibility::Visible) | Err(_) => None,
        };
        changed = put_if_changed(store, &key, &old, &a).await?;
    }
    if c.blocked && !blocked.live {
        let at = blocked_at(c.blocked_at_timestamp);
        if let Some(aci) = aci {
            blocked.block_aci(aci, at);
        }
        if let Some(n) = e164 {
            blocked.block_e164(n, at);
        }
    }
    Ok(changed)
}

/// A group of the history archive (Desktop `#fromGroup`,
/// `services/backups/import.preload.ts` L1349-1352, L1465-1471):
/// `whitelisted` is the profile sharing and, when set, an ACCEPT; `blocked`
/// blocks its identifier `group_id` at `blockedAtTimestamp`. `conv_id` is
/// its conversation id. The rest of the record (the adder) stays. The same
/// precedence and locking as [`apply_import_contact`].
pub(crate) async fn apply_import_group<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    blocked: &mut Blocked,
    conv_id: &str,
    group_id: [u8; 32],
    g: &crate::backup::proto::Group,
) -> Result<bool, CoreError> {
    let Some(old) = importable(store, conv_id).await? else {
        return Ok(false);
    };
    let mut a = old.clone();
    a.profile_sharing = g.whitelisted;
    a.response = g.whitelisted.then_some(MrrType::Accept);
    let changed = put_if_changed(store, conv_id, &old, &a).await?;
    if g.blocked && !blocked.live {
        blocked.block_group(group_id, blocked_at(g.blocked_at_timestamp));
    }
    Ok(changed)
}

/// The entries of a synced list, each value once, its newest
/// [`MAX_BLOCKED`].
fn distinct<T: std::hash::Hash + Eq + Clone>(
    items: impl Iterator<Item = (T, Option<u64>)>,
) -> Vec<(T, Option<u64>)> {
    let mut seen = HashSet::new();
    let mut list: Vec<_> = items.filter(|(v, _)| seen.insert(v.clone())).collect();
    keep_newest(&mut list, MAX_BLOCKED);
    list
}

/// A legacy list (values only) as entries: a kept one keeps its time.
fn keeping_times<T: PartialEq + std::hash::Hash + Eq + Clone>(
    previous: &[(T, Option<u64>)],
    values: impl Iterator<Item = T>,
) -> Vec<(T, Option<u64>)> {
    let times: HashMap<&T, Option<u64>> = previous.iter().map(|(v, at)| (v, *at)).collect();
    distinct(values.map(|v| {
        let at = times.get(&v).copied().flatten();
        (v, at)
    }))
}

/// The block lists a Blocked sync gives, over `previous` (Desktop
/// `_handleBlocked`, `textsecure/MessageReceiver.preload.ts` L4091-4420):
/// the fields with times, unless none of them is set and a legacy one is.
/// Legacy ACIs are kept as they are when neither ACI field is set.
/// Malformed entries are skipped.
fn synced_lists(msg: &sp::sync_message::Blocked, previous: &Blocked) -> Blocked {
    let number = |n: &String| (!n.is_empty()).then(|| n.clone());
    let aci = |b: &[u8]| <[u8; 16]>::try_from(b).ok().map(Aci::from_uuid_bytes);
    let group = |b: &[u8]| <[u8; 32]>::try_from(b).ok();
    let modern = !msg.blocked_e164s.is_empty()
        || !msg.blocked_acis.is_empty()
        || !msg.blocked_groups.is_empty();
    let legacy_acis = !msg.acis_binary.is_empty() || !msg.acis.is_empty();
    let legacy = legacy_acis || !msg.numbers.is_empty() || !msg.group_ids.is_empty();
    if modern || !legacy {
        return Blocked {
            acis: distinct(
                msg.blocked_acis
                    .iter()
                    .filter_map(|e| Some((aci(e.aci_binary.as_deref()?)?, e.timestamp))),
            ),
            e164s: distinct(
                msg.blocked_e164s
                    .iter()
                    .filter_map(|e| Some((number(e.e164.as_ref()?)?, e.timestamp))),
            ),
            groups: distinct(
                msg.blocked_groups
                    .iter()
                    .filter_map(|e| Some((group(e.group_id.as_deref()?)?, e.timestamp))),
            ),
            live: true,
        };
    }
    let acis = if !msg.acis_binary.is_empty() {
        keeping_times(
            &previous.acis,
            msg.acis_binary.iter().filter_map(|b| aci(b)),
        )
    } else if !msg.acis.is_empty() {
        keeping_times(
            &previous.acis,
            msg.acis
                .iter()
                .filter_map(|s| Aci::parse_from_service_id_string(s)),
        )
    } else {
        previous.acis.clone()
    };
    Blocked {
        acis,
        e164s: keeping_times(&previous.e164s, msg.numbers.iter().filter_map(number)),
        groups: keeping_times(
            &previous.groups,
            msg.group_ids.iter().filter_map(|b| group(b)),
        ),
        live: true,
    }
}

/// Apply a Blocked sync from our phone: an ACI or group no longer listed is
/// accepted (Desktop's unblock), a new one is blocked, then the lists are
/// replaced. `me` is never blocked (Desktop refuses to block Note to Self).
/// Caller holds the persist lock.
pub(crate) async fn apply_blocked_sync<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: &Aci,
    msg: &sp::sync_message::Blocked,
) -> Result<(), CoreError> {
    let mut blocked = load_blocked(store).await?;
    let mut new = synced_lists(msg, &blocked);
    new.unblock_aci(me);
    let old_acis: HashSet<Aci> = blocked.acis.iter().map(|(a, _)| *a).collect();
    let new_acis: HashSet<Aci> = new.acis.iter().map(|(a, _)| *a).collect();
    let old_groups: HashSet<[u8; 32]> = blocked.groups.iter().map(|(g, _)| *g).collect();
    let new_groups: HashSet<[u8; 32]> = new.groups.iter().map(|(g, _)| *g).collect();
    let group = |group_id| Thread::Group {
        group_id,
        conv_id: None,
    };
    let mut changes = vec![];
    for (a, _) in blocked.acis.iter().filter(|(a, _)| !new_acis.contains(a)) {
        changes.push((Thread::Direct(*a), MrrType::Accept, None));
    }
    for (g, _) in blocked
        .groups
        .iter()
        .filter(|(g, _)| !new_groups.contains(g))
    {
        changes.push((group(*g), MrrType::Accept, None));
    }
    for (a, at) in new.acis.iter().filter(|(a, _)| !old_acis.contains(a)) {
        changes.push((Thread::Direct(*a), MrrType::Block, *at));
    }
    for (g, at) in new.groups.iter().filter(|(g, _)| !old_groups.contains(g)) {
        changes.push((group(*g), MrrType::Block, *at));
    }
    for (thread, response, at) in changes {
        let source = ResponseSource::BlockSync;
        apply_response(store, &mut blocked, &thread, response, source, at).await?;
    }
    store_blocked(store, &new).await
}

/// The inputs of [`desktop_rule`].
pub(crate) struct RuleInput {
    pub is_me: bool,
    pub direct: bool,
    /// `removalStage` is set.
    pub removed: bool,
    /// The message request was accepted.
    pub response_accept: bool,
    /// Direct: a system contact or profile sharing. Group: the adder is a
    /// trusted contact.
    pub trusted: bool,
    /// We sent a message in the chat.
    pub sent: bool,
    /// The chat has no messages.
    pub empty: bool,
    pub profile_sharing: bool,
    /// Desktop's `ignoreEmptyConvo` (asked for calls: offers, group rings
    /// and `groupCallUpdate`): an empty direct chat does not count as
    /// accepted.
    pub ignore_empty_convo: bool,
}

/// Desktop `isConversationAccepted` (`util/isConversationAccepted.dom.ts`
/// L21-122), in its order. Its pending-join-request and
/// messages-before-message-requests inputs are not kept (signal-facts 7.1).
pub(crate) fn desktop_rule(i: &RuleInput) -> bool {
    if i.is_me {
        return true;
    }
    if i.removed {
        return false;
    }
    i.response_accept
        || i.trusted
        || i.sent
        // `isEmptyPrivateConvo` (unless `ignoreEmptyConvo`, L64-67),
        // `isEmptyWhitelistedGroup`.
        || (i.empty && ((i.direct && !i.ignore_empty_convo) || (!i.direct && i.profile_sharing)))
}

/// Desktop `isInSystemContacts`: the contact sync gave `sid` a system
/// name. An unreadable record counts as no.
pub(crate) async fn is_system_contact<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    sid: &str,
) -> Result<bool, CoreError> {
    let named = |n: &Option<String>| n.as_deref().is_some_and(|s| !s.is_empty());
    match get_contact(store, sid).await {
        Ok(Some(c)) => Ok(named(&c.system_given) || named(&c.system_family)),
        Ok(None) | Err(CoreError::Decode(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Desktop `isTrustedContact`: ourselves (`me`), a system contact, or a
/// contact we share our profile with. An unreadable acceptance record
/// gives no profile sharing.
pub(crate) async fn is_trusted_contact<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: &str,
    sid: &str,
) -> Result<bool, CoreError> {
    if sid == me || is_system_contact(store, sid).await? {
        return Ok(true);
    }
    match get_acceptance(store, sid).await {
        Ok(a) => Ok(a.is_some_and(|a| a.profile_sharing)),
        Err(CoreError::Decode(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether chat `conv_id` counts as accepted ([`desktop_rule`]); `me` is
/// our ACI service id string, `sent` whether we sent a message there.
/// Reads only.
pub(crate) async fn is_accepted<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: &str,
    conv_id: &str,
    kind: ConversationKind,
    sent: bool,
) -> Result<bool, CoreError> {
    is_accepted_with(store, me, conv_id, kind, sent, false).await
}

/// [`is_accepted`] with Desktop's `ignoreEmptyConvo`
/// (`isConversationAccepted.dom.ts` L64-67): with it, an empty direct chat
/// is not accepted for that reason alone (calls ask it so: `calling.preload.ts`
/// L3465, L3722; `handleDataMessage.preload.ts` L891). Reads only.
pub(crate) async fn is_accepted_with<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: &str,
    conv_id: &str,
    kind: ConversationKind,
    sent: bool,
    ignore_empty_convo: bool,
) -> Result<bool, CoreError> {
    if conv_id == me {
        return Ok(true);
    }
    let a = match get_acceptance(store, conv_id).await {
        Ok(a) => a.unwrap_or_default(),
        Err(CoreError::Decode(_)) => return Ok(false),
        Err(e) => return Err(e),
    };
    // No messages: no conversation record, none with a message time, or
    // deleted on the phone. No listing. An unreadable record is not empty.
    let empty = a.cleared
        || match get_conversation(store, conv_id).await {
            Ok(c) => c.is_none_or(|c| c.last_ts == 0),
            Err(CoreError::Decode(_)) => false,
            Err(e) => return Err(e),
        };
    let direct = kind == ConversationKind::Direct;
    let trusted = if direct {
        a.profile_sharing || is_system_contact(store, conv_id).await?
    } else {
        match a.added_by {
            Some(adder) => is_trusted_contact(store, me, &adder.service_id_string()).await?,
            None => false,
        }
    };
    Ok(desktop_rule(&RuleInput {
        is_me: false,
        direct,
        removed: a.removal_stage.is_some(),
        response_accept: a.response == Some(MrrType::Accept),
        trusted,
        sent,
        empty,
        profile_sharing: a.profile_sharing,
        ignore_empty_convo,
    }))
}

#[cfg(test)]
mod tests;
