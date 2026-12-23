// SPDX-License-Identifier: AGPL-3.0-only

//! The vault-backed retry queue of our own deletes for everyone, edits,
//! reactions and read receipts (`client/action-queue`, [`ActionQueue`];
//! signal-facts 6.1, 6.4-6.7, controller ruling of 2026-12-21).
//!
//! Desktop applies each of these locally first and then queues a job of
//! `conversationJobQueue`, which retries it with exponential backoff
//! ([`backoff_ms`], `util/exponentialBackoff.std.ts`) for at most
//! `MAX_RETRY_TIME = DAY` ([`MAX_ACTION_AGE_MS`],
//! `jobs/conversationJobQueue.preload.ts` L349-350, L892) and runs the
//! job's `markFailed` on its last attempt. signal-web has no job queue for
//! texts; this one carries only these four kinds. Read receipts are
//! Desktop's `Receipts` job of the same per-conversation queue
//! (`util/markConversationRead.preload.ts` L263-270): queued in the
//! conversation that was read, one entry per sender and chunk of
//! [`MAX_RECEIPT_TIMESTAMPS`] (`util/sendReceipts.preload.ts` L21, L135).
//!
//! # What an entry holds
//!
//! References and the smallest payload, never message content: the
//! conversation, the action's own sent timestamp (a retry re-uses it, so
//! the recipients' dedupe by timestamp makes it idempotent), the target
//! message's id and sent timestamp, and for a reaction its emoji and the
//! reaction of ours it replaced (for Desktop's revert); for a read receipt
//! the sender's ACI and the sent timestamps it names. An edit's body,
//! ranges, quote and attachments are read again from the stored message
//! when it is sent (the edit was applied locally first). The group members
//! still to reach after a partial group send are kept as raw ACIs.
//!
//! # Bounds
//!
//! At most [`MAX_ACTIONS`] entries: Desktop's job queue has no count
//! bound (only the 24 h one); the vault needs one for this single record.
//! 512 is far above what one person does in the 24 h an entry may live
//! while offline. A typical entry is a few hundred bytes (512 of them about
//! 100 KB, the read sync queue's bound), but a group entry may record up to
//! [`MAX_LIST_ENTRIES`] members (16 bytes each) between `pending` and
//! `delivered` together, so the worst case the bounds allow is about
//! 16.5 KB per entry and **8.43 MB** (8 432 643 bytes) for the record,
//! under [`MAX_RECORD_BYTES`] (10 MiB), which [`ActionQueue::encode`]
//! enforces as a backstop with a fixed error, well below the vault's
//! 16 MiB value limit. A new action over the cap is refused before
//! anything is stored or sent. Read receipts may
//! take at most [`MAX_RECEIPT_ENTRIES`] of the entries (each up to 100
//! timestamps, under 1 KB; about 100 KB more at most), so reading never
//! fills the queue for the user's own actions; receipts over it are not
//! queued (Desktop has no bound and never reports a receipt failure).
//!
//! The record (`V4`, postcard, with [`ActionEntry::sync_owed`],
//! [`ActionEntry::delivered`] and [`ActionEntry::synced`]; still read:
//! `V3`, the shipped layout with `sync_owed` only (fe4c949), as no members
//! recorded and synced when reached and not owed, exactly as that build
//! sent its next transcript; `V2`, Task 3's layout without `sync_owed`,
//! and `V1`, Task 2's without receipts, as not owed, no members recorded,
//! synced once reached) is checked strictly on
//! decode: unknown versions, trailing bytes, more than [`MAX_ACTIONS`]
//! entries or [`MAX_RECEIPT_ENTRIES`] receipts, a receipt in a `V1` record,
//! owed or synced a transcript or with members, members recorded outside a
//! group, empty or over-long ids, an emoji outside 1..=[`MAX_EMOJI_BYTES`]
//! bytes, more than [`MAX_LIST_ENTRIES`] pending or delivered members, a
//! receipt with pending members or outside 1..=[`MAX_RECEIPT_TIMESTAMPS`]
//! timestamps, or two entries with one timestamp are errors. An older build reads a newer
//! record as an unknown version (an error, never rewritten), so it never
//! mis-decodes one. Ids, emoji, senders and timestamps are wiped on
//! drop; `Debug` shows only the kind and the attempts.

use crate::CoreError;
use crate::groups::state::MAX_LIST_ENTRIES;
use crate::model::{
    Layout, MAX_EMOJI_BYTES, V1, V2, V3, V4, encode_tagged, exact, record_err, record_layout,
    unknown_version,
};
use crate::store::{EncryptedStore, KvBackend};
use libsignal_core::Aci;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Key of the queue record in the `client` namespace
/// ([`crate::client::NS`]).
pub(crate) const K_ACTION_QUEUE: &str = "action-queue";

/// Most entries the queue holds (module docs, "Bounds").
pub const MAX_ACTIONS: usize = 512;
/// Largest encoded record [`ActionQueue::encode`] gives (module docs,
/// "Bounds"): above the worst case the entry bounds allow (8.43 MB, 8 432 643 bytes),
/// well below the vault's `MAX_VALUE` (16 MiB). A backstop: a bigger
/// record is refused with a fixed error and never reaches the vault.
pub const MAX_RECORD_BYTES: usize = 10 * 1024 * 1024;
/// Most read receipt entries among them (module docs, "Bounds").
pub const MAX_RECEIPT_ENTRIES: usize = 128;
/// Desktop's `CHUNK_SIZE`: most timestamps in one `ReceiptMessage`
/// (`util/sendReceipts.preload.ts` L21).
pub const MAX_RECEIPT_TIMESTAMPS: usize = 100;
/// Desktop's `MAX_RETRY_TIME = DAY`: an entry older than this (local clock,
/// as Desktop's `Date.now()`) is given up.
pub const MAX_ACTION_AGE_MS: u64 = 86_400_000;
/// Longest conversation or message id an entry may hold (ours are
/// `<aci>.<ts>`, groups `g:<64 hex>`).
const MAX_ID: usize = 128;
/// Desktop's `MAX_BACKOFF` (15 minutes).
const MAX_BACKOFF_MS: u64 = 15 * 60_000;

/// Our reaction an entry replaced (Desktop keeps the last fully sent one
/// in the list, so a failed reaction falls back to it).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrevReaction {
    pub emoji: String,
    pub sent_ts: u64,
}

/// What an entry sends.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionKind {
    /// `DataMessage.reaction`: `target` is the message id, `target_ts` the
    /// timestamp sent as `targetSentTimestamp` (its newest version when
    /// queued); `prev` our reaction before this one.
    Reaction {
        target: String,
        target_ts: u64,
        emoji: String,
        remove: bool,
        prev: Option<PrevReaction>,
    },
    /// `DataMessage.delete`: the tombstone's id and its sent timestamp.
    Delete { target: String, target_ts: u64 },
    /// `EditMessage` of `target` whose edit timestamp is the entry's `ts`
    /// (built from the stored message when sent).
    Edit { target: String },
    /// `ReceiptMessage { READ, timestamps }` 1:1 to `sender` (16-byte
    /// ACI), whose messages of the entry's conversation they are; the
    /// entry's `ts` is the envelope's timestamp. New in `V2`.
    Receipt {
        sender: [u8; 16],
        timestamps: Vec<u64>,
    },
}

/// One queued action.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionEntry {
    pub conv: String,
    /// The action's own sent timestamp (the edit's timestamp for an edit).
    pub ts: u64,
    pub kind: ActionKind,
    /// When it was queued (local clock).
    pub created_ms: u64,
    /// Failed sends so far.
    pub attempts: u32,
    /// Not tried again before this (local clock).
    pub due_ms: u64,
    /// Groups: the members (16-byte ACIs) still to reach; `None`: every
    /// current member (and for direct chats).
    pub pending: Option<Vec<[u8; 16]>>,
    /// Somebody got it already (Desktop keeps such a reaction on failure).
    pub reached: bool,
    /// Its last transcript to our own devices failed (and none went
    /// since): the entry stays (Desktop fails the job when the sync message
    /// fails, `util/wrapWithSyncMessageSend.preload.ts` L83-97). Once every
    /// recipient has it, a retry sends the transcript alone. Never set on a
    /// receipt. New in `V3`.
    pub sync_owed: bool,
    /// Groups: the members (16-byte ACIs) that have it so far, in the
    /// order they got it: every transcript lists them all in
    /// `unidentifiedStatus` (Desktop's `sendSyncMessage` lists every
    /// recipient sent to so far, `messages/send.preload.ts` L365-389). At
    /// most [`MAX_LIST_ENTRIES`] together with `pending` (the oldest go first). Empty for direct
    /// chats, receipts and entries read from `V1`-`V3`. New in `V4`.
    pub delivered: Vec<[u8; 16]>,
    /// A transcript of it reached our own devices (Desktop's `synced`): the
    /// next one, also an owed one sent alone, is a recipient update
    /// (`isUpdate = synced`, L365). Never set on a receipt. New in `V4`
    /// (entries read from `V1`/`V2` count as synced once somebody had them,
    /// as their transcript went then; from `V3`, also only when not owed).
    pub synced: bool,
}

/// [`ActionEntry`] as `V1` and `V2` records hold it (no `sync_owed`);
/// wiped on drop as the entry is.
#[derive(Serialize, Deserialize)]
struct LegacyEntry {
    conv: String,
    ts: u64,
    kind: ActionKind,
    created_ms: u64,
    attempts: u32,
    due_ms: u64,
    pending: Option<Vec<[u8; 16]>>,
    reached: bool,
}

impl LegacyEntry {
    /// The entry it holds, not owed a transcript (moved out; what is left
    /// is empty).
    fn take(&mut self) -> ActionEntry {
        ActionEntry {
            conv: std::mem::take(&mut self.conv),
            ts: self.ts,
            kind: std::mem::replace(
                &mut self.kind,
                ActionKind::Edit {
                    target: String::new(),
                },
            ),
            created_ms: self.created_ms,
            attempts: self.attempts,
            due_ms: self.due_ms,
            pending: self.pending.take(),
            reached: self.reached,
            sync_owed: false,
            delivered: vec![],
            synced: self.reached && !matches!(self.kind, ActionKind::Receipt { .. }),
        }
    }
}

impl Drop for LegacyEntry {
    fn drop(&mut self) {
        // The same wipe as the entry's.
        drop(self.take());
    }
}

/// [`ActionEntry`] as `V3` records hold it (fe4c949's layout, shipped on
/// main: `V2`'s fields + `sync_owed`); wiped on drop as the entry is.
#[derive(Serialize, Deserialize)]
struct V3Entry {
    old: LegacyEntry,
    sync_owed: bool,
}

impl V3Entry {
    /// The entry it holds (moved out), with no members recorded and
    /// synced exactly when fe4c949 sent its next group transcript as a
    /// recipient update (`reached && !sync_owed`), so it goes on as it did.
    fn take(&mut self) -> ActionEntry {
        let mut e = self.old.take();
        e.sync_owed = self.sync_owed;
        e.synced = e.reached && !e.sync_owed && !e.is_receipt();
        e
    }
}

impl ActionEntry {
    /// The message the entry is about (none for a receipt).
    pub fn target(&self) -> Option<&str> {
        match &self.kind {
            ActionKind::Reaction { target, .. }
            | ActionKind::Delete { target, .. }
            | ActionKind::Edit { target } => Some(target),
            ActionKind::Receipt { .. } => None,
        }
    }

    pub fn is_receipt(&self) -> bool {
        matches!(self.kind, ActionKind::Receipt { .. })
    }

    /// Record a failed or partial attempt (the queue's reschedule): one
    /// more attempt, due at `due_ms`; `delivered_any`: somebody got it this
    /// time ([`Self::reached`]); `delivered`: the group members that got it
    /// this time (added to [`Self::delivered`]); `not_delivered`: the group
    /// members still owed (`None`: unknown, kept as it was); `sync`:
    /// whether its transcript went this time (`None`: none was tried).
    pub fn after_attempt(
        &mut self,
        due_ms: u64,
        delivered_any: bool,
        delivered: &[Aci],
        not_delivered: Option<&[Aci]>,
        sync: Option<bool>,
    ) {
        self.attempts = self.attempts.saturating_add(1);
        self.due_ms = due_ms;
        self.reached |= delivered_any || !delivered.is_empty();
        if let Some(ok) = sync
            && !self.is_receipt()
        {
            self.sync_owed = !ok;
            self.synced |= ok;
        }
        if self.conv.starts_with("g:") && !self.is_receipt() {
            for a in delivered {
                let b = uuid::Uuid::from(*a).into_bytes();
                if !self.delivered.contains(&b) {
                    self.delivered.push(b);
                }
            }
        }
        if let Some(nd) = not_delivered.filter(|_| !self.is_receipt()) {
            if let Some(p) = self.pending.as_mut() {
                p.zeroize();
            }
            self.pending = Some(
                nd.iter()
                    .map(|a| uuid::Uuid::from(*a).into_bytes())
                    .collect(),
            );
        }
        // Together at most a group's member list: the oldest of those who
        // have it go first (who is still owed is kept).
        let owed = self.pending.as_ref().map_or(0, Vec::len);
        let over = (owed + self.delivered.len())
            .saturating_sub(MAX_LIST_ENTRIES)
            .min(self.delivered.len());
        for mut gone in self.delivered.drain(..over) {
            gone.zeroize();
        }
    }

    /// The members that have it so far ([`Self::delivered`]).
    pub fn delivered_members(&self) -> Vec<Aci> {
        self.delivered
            .iter()
            .map(|b| Aci::from_uuid_bytes(*b))
            .collect()
    }

    fn kind_name(&self) -> &'static str {
        match self.kind {
            ActionKind::Reaction { .. } => "reaction",
            ActionKind::Delete { .. } => "delete",
            ActionKind::Edit { .. } => "edit",
            ActionKind::Receipt { .. } => "receipt",
        }
    }

    fn in_bounds(&self) -> bool {
        let id_ok = |s: &str| !s.is_empty() && s.len() <= MAX_ID;
        let emoji_ok = |s: &str| !s.is_empty() && s.len() <= MAX_EMOJI_BYTES;
        id_ok(&self.conv)
            && self.target().is_none_or(id_ok)
            && self.pending.as_ref().map_or(0, Vec::len) + self.delivered.len() <= MAX_LIST_ENTRIES
            && (self.delivered.is_empty() || self.conv.starts_with("g:"))
            && match &self.kind {
                ActionKind::Reaction { emoji, prev, .. } => {
                    emoji_ok(emoji) && prev.as_ref().is_none_or(|p| emoji_ok(&p.emoji))
                }
                ActionKind::Receipt { timestamps, .. } => {
                    (1..=MAX_RECEIPT_TIMESTAMPS).contains(&timestamps.len())
                        && self.pending.is_none()
                        && !self.sync_owed
                        && !self.synced
                        && self.delivered.is_empty()
                }
                _ => true,
            }
    }
}

impl Drop for ActionEntry {
    fn drop(&mut self) {
        self.conv.zeroize();
        if let Some(p) = self.pending.as_mut() {
            p.zeroize();
        }
        self.delivered.zeroize();
        match &mut self.kind {
            ActionKind::Reaction {
                target,
                emoji,
                prev,
                ..
            } => {
                target.zeroize();
                emoji.zeroize();
                if let Some(p) = prev.as_mut() {
                    p.emoji.zeroize();
                }
            }
            ActionKind::Delete { target, .. } | ActionKind::Edit { target } => target.zeroize(),
            ActionKind::Receipt { sender, timestamps } => {
                sender.zeroize();
                timestamps.zeroize();
            }
        }
    }
}

impl fmt::Debug for ActionEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActionEntry")
            .field("kind", &self.kind_name())
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

/// The queued actions, oldest first (`client/action-queue`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionQueue {
    pub entries: Vec<ActionEntry>,
}

impl ActionQueue {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let bytes = encode_tagged("action queue", V4, &self.entries)?;
        if bytes.len() > MAX_RECORD_BYTES {
            // (Dropped wiped.)
            return Err(CoreError::Storage("action queue record too large".into()));
        }
        Ok(bytes)
    }

    /// The newest `created_ms` among the entries of a record that does not
    /// decode strictly (a quarantined one), read leniently: the layout of
    /// its known version, trailing bytes and bounds ignored. `None` when
    /// even that fails or there are no entries. Reads only; what it read
    /// is wiped on drop.
    pub fn newest_created(bytes: &[u8]) -> Option<u64> {
        let rest = bytes.get(1..)?;
        let created: Vec<u64> = match record_layout(bytes) {
            Layout::Version(V1 | V2) => {
                let (old, _): (Vec<LegacyEntry>, _) = postcard::take_from_bytes(rest).ok()?;
                old.iter().map(|e| e.created_ms).collect()
            }
            Layout::Version(V3) => {
                let (old, _): (Vec<V3Entry>, _) = postcard::take_from_bytes(rest).ok()?;
                old.iter().map(|e| e.old.created_ms).collect()
            }
            Layout::Version(V4) => {
                let (new, _): (Vec<ActionEntry>, _) = postcard::take_from_bytes(rest).ok()?;
                new.iter().map(|e| e.created_ms).collect()
            }
            _ => return None,
        };
        created.into_iter().max()
    }

    /// Whether `bytes` are a record of a version newer than this build
    /// knows (written by a newer build: never damaged, never touched).
    pub fn is_newer(bytes: &[u8]) -> bool {
        matches!(record_layout(bytes), Layout::Version(tag) if tag > V4)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let legacy = |bytes: &[u8]| -> Result<Vec<ActionEntry>, CoreError> {
            let mut old: Vec<LegacyEntry> = exact("action queue", bytes)?;
            Ok(old.iter_mut().map(LegacyEntry::take).collect())
        };
        let (entries, v1): (Vec<ActionEntry>, bool) = match record_layout(bytes) {
            Layout::Version(V1) => (legacy(&bytes[1..])?, true),
            Layout::Version(V2) => (legacy(&bytes[1..])?, false),
            Layout::Version(V3) => {
                let mut old: Vec<V3Entry> = exact("action queue", &bytes[1..])?;
                (old.iter_mut().map(V3Entry::take).collect(), false)
            }
            Layout::Version(V4) => (exact("action queue", &bytes[1..])?, false),
            Layout::Version(tag) => return Err(unknown_version("action queue", tag)),
            Layout::M1 => return Err(record_err("action queue", "not a versioned record")),
        };
        let mut seen = std::collections::HashSet::new();
        let receipts = entries.iter().filter(|e| e.is_receipt()).count();
        if entries.len() > MAX_ACTIONS
            || receipts > MAX_RECEIPT_ENTRIES
            || (v1 && receipts > 0)
            || entries.iter().any(|e| !e.in_bounds() || !seen.insert(e.ts))
        {
            return Err(record_err("action queue", "out of bounds"));
        }
        Ok(Self { entries })
    }

    /// Append `e`; `false` (nothing changed) when the queue is full (for a
    /// receipt: also when [`MAX_RECEIPT_ENTRIES`] are queued), the entry
    /// is out of bounds, or its timestamp is queued already.
    pub fn push(&mut self, e: ActionEntry) -> bool {
        if self.entries.len() >= MAX_ACTIONS
            || (e.is_receipt() && !self.has_receipt_room())
            || !e.in_bounds()
            || self.entries.iter().any(|o| o.ts == e.ts)
        {
            return false;
        }
        self.entries.push(e);
        true
    }

    /// Whether another entry fits.
    pub fn has_room(&self) -> bool {
        self.entries.len() < MAX_ACTIONS
    }

    /// Whether another receipt entry fits.
    pub fn has_receipt_room(&self) -> bool {
        self.has_room()
            && self.entries.iter().filter(|e| e.is_receipt()).count() < MAX_RECEIPT_ENTRIES
    }

    /// The entry with timestamp `ts`.
    pub fn get(&self, ts: u64) -> Option<&ActionEntry> {
        self.entries.iter().find(|e| e.ts == ts)
    }

    pub fn get_mut(&mut self, ts: u64) -> Option<&mut ActionEntry> {
        self.entries.iter_mut().find(|e| e.ts == ts)
    }

    /// Remove the entry with timestamp `ts` (if any).
    pub fn remove(&mut self, ts: u64) -> Option<ActionEntry> {
        let i = self.entries.iter().position(|e| e.ts == ts)?;
        Some(self.entries.remove(i))
    }
}

/// Remove every entry of conversation `conv` from the queue (buffered;
/// the caller holds the persist lock and commits): a chat deleted on our
/// phone sends nothing more (signal-facts 7.3). An entry whose send runs
/// now is not cancelled; what it writes back afterwards finds no entry
/// (R7). An unreadable queue (damaged, or a newer build's) is left as it
/// is: the quarantine handles it. Returns how many entries went.
pub(crate) async fn drop_conversation<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
) -> Result<usize, CoreError> {
    let ns = crate::client::NS;
    let mut q = match store
        .get_with(ns, K_ACTION_QUEUE, ActionQueue::decode)
        .await
    {
        Ok(Some(q)) => q,
        Ok(None) | Err(CoreError::Decode(_)) => return Ok(0),
        Err(e) => return Err(e),
    };
    let before = q.entries.len();
    q.entries.retain(|e| e.conv != conv);
    let dropped = before - q.entries.len();
    if dropped == 0 {
        return Ok(0);
    }
    if q.entries.is_empty() {
        store.delete(ns, K_ACTION_QUEUE).await?;
    } else {
        store.put_encoded(ns, K_ACTION_QUEUE, &q.encode()?).await?;
    }
    Ok(dropped)
}

/// How long to wait before attempt `attempt` (1-based) of an entry:
/// Desktop's `exponentialBackoffSleepTime` with its defaults (first
/// backoffs 0 and 190 ms, then times 1.9 up to 15 minutes), in integer
/// milliseconds (each step rounded down).
pub fn backoff_ms(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 0,
        2 => 190,
        n => {
            // 190 / 1.9 * 1.9^(n - 1), as Desktop.
            let mut v: u64 = 100;
            for _ in 1..n {
                v = v * 19 / 10;
                if v >= MAX_BACKOFF_MS {
                    return MAX_BACKOFF_MS;
                }
            }
            v
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ts: u64, kind: ActionKind) -> ActionEntry {
        ActionEntry {
            conv: "g:ab".into(),
            ts,
            kind,
            created_ms: 5,
            attempts: 2,
            due_ms: 9,
            pending: Some(vec![[1; 16]]),
            reached: true,
            sync_owed: false,
            delivered: vec![],
            synced: false,
        }
    }

    fn reaction(ts: u64) -> ActionEntry {
        entry(
            ts,
            ActionKind::Reaction {
                target: "a.1".into(),
                target_ts: 1,
                emoji: "\u{1F44D}".into(),
                remove: false,
                prev: Some(PrevReaction {
                    emoji: "\u{2764}\u{FE0F}".into(),
                    sent_ts: 3,
                }),
            },
        )
    }

    #[test]
    fn roundtrip_and_strict_decode() {
        let q = ActionQueue {
            entries: vec![
                reaction(10),
                entry(
                    11,
                    ActionKind::Delete {
                        target: "a.1".into(),
                        target_ts: 1,
                    },
                ),
                entry(
                    12,
                    ActionKind::Edit {
                        target: "a.1".into(),
                    },
                ),
            ],
        };
        let bytes = q.encode().unwrap();
        assert_eq!(bytes[0], V4);
        assert_eq!(ActionQueue::decode(&bytes).unwrap(), q);
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(ActionQueue::decode(&extra).is_err(), "trailing bytes");
        let mut v9 = bytes.to_vec();
        v9[0] = 9;
        assert!(ActionQueue::decode(&v9).is_err(), "unknown version");
        // Two entries with one timestamp.
        let dup = ActionQueue {
            entries: vec![reaction(10), reaction(10)],
        };
        assert!(ActionQueue::decode(&dup.encode().unwrap()).is_err());
        // An emoji over the bound, an empty id.
        let mut big = reaction(10);
        if let ActionKind::Reaction { emoji, .. } = &mut big.kind {
            *emoji = "x".repeat(MAX_EMOJI_BYTES + 1);
        }
        let q = ActionQueue { entries: vec![big] };
        assert!(ActionQueue::decode(&q.encode().unwrap()).is_err());
        let mut empty = reaction(10);
        empty.conv.clear();
        let q = ActionQueue {
            entries: vec![empty],
        };
        assert!(ActionQueue::decode(&q.encode().unwrap()).is_err());
    }

    #[test]
    fn push_is_bounded_and_unique() {
        let mut q = ActionQueue::default();
        for ts in 0..MAX_ACTIONS as u64 {
            assert!(q.push(reaction(ts)));
        }
        assert!(!q.has_room());
        assert!(!q.push(reaction(u64::MAX)), "full");
        q.remove(0);
        assert!(!q.push(reaction(1)), "same timestamp");
        assert!(q.push(reaction(u64::MAX)));
        let too_many = ActionQueue {
            entries: (0..=MAX_ACTIONS as u64).map(reaction).collect(),
        };
        assert!(ActionQueue::decode(&too_many.encode().unwrap()).is_err());
    }

    #[test]
    fn debug_shows_no_ids_or_emoji() {
        let d = format!(
            "{:?}",
            ActionQueue {
                entries: vec![reaction(10)]
            }
        );
        assert!(!d.contains("a.1") && !d.contains("g:ab") && !d.contains('\u{1F44D}'));
        assert!(!d.contains("10"), "no timestamp: {d}");
    }

    /// `q` as a `V3` record (fe4c949's layout).
    fn v3_record(q: &ActionQueue) -> Vec<u8> {
        let old: Vec<V3Entry> = legacy(q)
            .into_iter()
            .zip(&q.entries)
            .map(|(old, e)| V3Entry {
                old,
                sync_owed: e.sync_owed,
            })
            .collect();
        encode_tagged("action queue", V3, &old).unwrap().to_vec()
    }

    /// `q` as a `V1`/`V2` record of it reads back: no members kept, synced
    /// once somebody had it.
    fn legacy_read(q: &ActionQueue) -> ActionQueue {
        let mut q = q.clone();
        for e in &mut q.entries {
            e.delivered.clear();
            e.synced = e.reached;
        }
        q
    }

    /// `q`'s entries in the `V1`/`V2` layout.
    fn legacy(q: &ActionQueue) -> Vec<LegacyEntry> {
        q.entries
            .iter()
            .map(|e| LegacyEntry {
                conv: e.conv.clone(),
                ts: e.ts,
                kind: e.kind.clone(),
                created_ms: e.created_ms,
                attempts: e.attempts,
                due_ms: e.due_ms,
                pending: e.pending.clone(),
                reached: e.reached,
            })
            .collect()
    }

    fn receipt(ts: u64, n: usize) -> ActionEntry {
        let mut e = entry(
            ts,
            ActionKind::Receipt {
                sender: [4; 16],
                timestamps: (0..n as u64).collect(),
            },
        );
        e.pending = None;
        e.reached = false;
        e
    }

    #[test]
    fn receipts_roundtrip_and_v1_still_reads() {
        let q = ActionQueue {
            entries: vec![reaction(10), receipt(11, MAX_RECEIPT_TIMESTAMPS)],
        };
        let bytes = q.encode().unwrap();
        assert_eq!(ActionQueue::decode(&bytes).unwrap(), q);
        let v2 = encode_tagged("action queue", V2, &legacy(&q)).unwrap();
        assert_eq!(ActionQueue::decode(&v2).unwrap(), legacy_read(&q));
        // A V1 record (Task 2's, no receipts) still reads.
        let v1 = ActionQueue {
            entries: vec![reaction(10)],
        };
        let old = encode_tagged("action queue", V1, &legacy(&v1)).unwrap();
        assert_eq!(ActionQueue::decode(&old).unwrap(), legacy_read(&v1));
        // A V1 record never holds a receipt.
        let mut bad = v2.to_vec();
        bad[0] = V1;
        assert!(ActionQueue::decode(&bad).is_err());
    }

    #[test]
    fn receipt_entries_are_bounded() {
        for bad in [receipt(1, 0), receipt(1, MAX_RECEIPT_TIMESTAMPS + 1), {
            let mut e = receipt(1, 3);
            e.pending = Some(vec![]);
            e
        }] {
            let mut q = ActionQueue::default();
            assert!(!q.push(bad.clone()));
            let q = ActionQueue { entries: vec![bad] };
            assert!(ActionQueue::decode(&q.encode().unwrap()).is_err());
        }
        // At most MAX_RECEIPT_ENTRIES receipts; actions still fit after.
        let mut q = ActionQueue::default();
        for ts in 0..MAX_RECEIPT_ENTRIES as u64 {
            assert!(q.has_receipt_room());
            assert!(q.push(receipt(ts, 1)));
        }
        assert!(!q.has_receipt_room());
        assert!(!q.push(receipt(u64::MAX, 1)), "receipt cap");
        assert!(q.has_room());
        assert!(q.push(reaction(u64::MAX)));
        let over = ActionQueue {
            entries: (0..=MAX_RECEIPT_ENTRIES as u64)
                .map(|t| receipt(t, 1))
                .collect(),
        };
        assert!(ActionQueue::decode(&over.encode().unwrap()).is_err());
        // Debug: the kind only, no sender or timestamps.
        let d = format!("{:?}", receipt(77, 2));
        assert!(
            d.contains("receipt") && !d.contains("77") && !d.contains('4'),
            "{d}"
        );
    }

    #[test]
    fn v3_keeps_the_owed_transcript_and_v2_v1_still_read() {
        // I1: `sync_owed` is stored (V3, read as V4 with no members and
        // synced as fe4c949 treated it); V2 and V1 records read with it
        // off; decoding stays strict.
        let mut owed = reaction(10);
        owed.sync_owed = true;
        let q = ActionQueue {
            entries: vec![owed, receipt(11, 2), reaction(12)],
        };
        let bytes = v3_record(&q);
        assert_eq!(bytes[0], 3, "V3");
        let back = ActionQueue::decode(&bytes).unwrap();
        let mut want = legacy_read(&q);
        want.entries[0].sync_owed = true;
        want.entries[0].synced = false;
        assert_eq!(back, want);
        assert!(back.entries[0].sync_owed && !back.entries[0].synced);
        assert!(back.entries[2].synced, "reached, not owed: an update next");
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(ActionQueue::decode(&extra).is_err(), "trailing bytes");
        // A V2 record (Task 3's layout) and a V1 one still read, not owed.
        let old = ActionQueue {
            entries: vec![reaction(10), receipt(11, 2)],
        };
        let v2 = encode_tagged("action queue", V2, &legacy(&old)).unwrap();
        assert_eq!(ActionQueue::decode(&v2).unwrap(), legacy_read(&old));
        let v1q = ActionQueue {
            entries: vec![reaction(10)],
        };
        let v1 = encode_tagged("action queue", V1, &legacy(&v1q)).unwrap();
        assert_eq!(ActionQueue::decode(&v1).unwrap(), legacy_read(&v1q));
        // A V3 record read as V2 is rejected (its layout differs), never
        // mis-read; a receipt is never owed a transcript.
        let mut as_v2 = bytes.to_vec();
        as_v2[0] = V2;
        assert!(ActionQueue::decode(&as_v2).is_err());
        let mut bad = receipt(12, 1);
        bad.sync_owed = true;
        let q = ActionQueue { entries: vec![bad] };
        assert!(ActionQueue::decode(&v3_record(&q)).is_err());
        let mut v5 = bytes.to_vec();
        v5[0] = 5;
        assert!(ActionQueue::decode(&v5).is_err(), "unknown version");
    }

    #[test]
    fn newest_created_reads_a_damaged_record_leniently() {
        let mut a = reaction(10);
        a.created_ms = 70;
        let mut b = receipt(11, 2);
        b.created_ms = 90;
        let q = ActionQueue {
            entries: vec![a, b],
        };
        let mut v4 = q.encode().unwrap().to_vec();
        v4.push(0);
        assert!(ActionQueue::decode(&v4).is_err());
        assert_eq!(ActionQueue::newest_created(&v4), Some(90));
        let v2 = encode_tagged("action queue", V2, &legacy(&q)).unwrap();
        assert_eq!(ActionQueue::newest_created(&v2), Some(90));
        for bad in [&[1u8, 0xff, 0xff][..], &[3, 0], &[], &[9, 1, 2], &[200, 1]] {
            assert_eq!(ActionQueue::newest_created(bad), None, "{bad:?}");
        }
        assert!(ActionQueue::is_newer(&[V4 + 1]) && !ActionQueue::is_newer(&v4));
        assert!(!ActionQueue::is_newer(&[200, 1]), "no version tag: damaged");
    }

    #[test]
    fn v4_keeps_who_has_it_and_whether_our_devices_do() {
        // Task 2 (item 1): `delivered` and `synced` are stored and bounded.
        let mut g = reaction(10);
        g.delivered = vec![[7; 16], [8; 16]];
        g.synced = true;
        g.sync_owed = true;
        let q = ActionQueue {
            entries: vec![g.clone(), receipt(11, 1)],
        };
        let bytes = q.encode().unwrap();
        assert_eq!(ActionQueue::decode(&bytes).unwrap(), q);
        let mut over = g.clone();
        over.delivered = (0..=MAX_LIST_ENTRIES as u32)
            .map(|i| uuid::Uuid::from_u128(u128::from(i) + 1).into_bytes())
            .collect();
        let mut direct = g.clone();
        direct.conv = "a.b".into();
        let mut synced_receipt = receipt(12, 1);
        synced_receipt.synced = true;
        let mut delivered_receipt = receipt(12, 1);
        delivered_receipt.conv = "g:ab".into();
        delivered_receipt.delivered = vec![[1; 16]];
        for bad in [over, direct, synced_receipt, delivered_receipt] {
            let q = ActionQueue { entries: vec![bad] };
            assert!(ActionQueue::decode(&q.encode().unwrap()).is_err());
        }
    }

    #[test]
    fn after_attempt_adds_who_got_it_once_and_stays_bounded() {
        let a = Aci::from_uuid_bytes([0xa; 16]);
        let b = Aci::from_uuid_bytes([0xb; 16]);
        let mut e = reaction(10);
        e.pending = None;
        e.reached = false;
        e.after_attempt(500, true, &[a], Some(&[b]), Some(false));
        assert_eq!((e.attempts, e.due_ms), (3, 500));
        assert!(e.reached && e.sync_owed && !e.synced);
        assert_eq!(e.delivered, vec![[0xa; 16]]);
        assert_eq!(e.pending, Some(vec![[0xb; 16]]));
        e.after_attempt(900, true, &[b, a], Some(&[]), Some(true));
        assert!(!e.sync_owed && e.synced);
        assert_eq!(
            e.delivered,
            vec![[0xa; 16], [0xb; 16]],
            "each once, in order"
        );
        // No transcript tried: as it was.
        e.after_attempt(950, false, &[], None, None);
        assert!(e.synced && !e.sync_owed);
        assert_eq!(e.pending, Some(vec![]));
        // At most MAX_LIST_ENTRIES, the oldest go first.
        let many: Vec<Aci> = (0..MAX_LIST_ENTRIES as u128 + 2)
            .map(|i| Aci::from_uuid_bytes(uuid::Uuid::from_u128(i + 100).into_bytes()))
            .collect();
        e.after_attempt(990, true, &many, None, Some(true));
        assert_eq!(e.delivered.len(), MAX_LIST_ENTRIES);
        assert_eq!(
            e.delivered.last(),
            Some(&uuid::Uuid::from(*many.last().unwrap()).into_bytes())
        );
        assert!(ActionQueue { entries: vec![e] }.encode().is_ok());
        // A direct chat keeps no members; a receipt is never synced.
        let mut d = reaction(11);
        d.conv = "a.b".into();
        d.after_attempt(1, true, &[], None, Some(true));
        assert!(d.reached, "a direct send reached its peer");
        assert!(d.delivered.is_empty() && d.synced);
        let mut r = receipt(12, 1);
        r.after_attempt(1, true, &[a], None, Some(true));
        r.after_attempt(2, false, &[], Some(&[a]), None);
        assert!(!r.synced && !r.sync_owed && r.delivered.is_empty() && r.pending.is_none());
        assert!(ActionQueue::decode(&ActionQueue { entries: vec![r] }.encode().unwrap()).is_ok());
    }

    /// A `V3` record as fe4c949's encoder wrote it (shipped on main): a
    /// group delete owed its transcript (attempts 2, pending one member,
    /// reached) and a reaction not owed (reached).
    const V3_FIXTURE: &str = "030204673a61620a0103612e3101050209010101010101010101010101010101010101010104673a61620b0003612e310104f09f918d0000060100000100";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn a_shipped_v3_record_still_reads_as_it_did() {
        let bytes = unhex(V3_FIXTURE);
        let q = ActionQueue::decode(&bytes).expect("a shipped V3 record reads");
        assert_eq!(q.entries.len(), 2);
        let (d, r) = (&q.entries[0], &q.entries[1]);
        assert_eq!(
            (d.conv.as_str(), d.ts, d.created_ms, d.attempts, d.due_ms),
            ("g:ab", 10, 5, 2, 9)
        );
        assert!(
            d.kind
                == ActionKind::Delete {
                    target: "a.1".into(),
                    target_ts: 1
                }
        );
        assert_eq!(d.pending, Some(vec![[1; 16]]));
        // Owed: its next transcript is a full one, as fe4c949 sent it
        // (`update = reached && !sync_owed`).
        assert!(d.reached && d.sync_owed && !d.synced && d.delivered.is_empty());
        // Not owed and reached: its next transcript is an update.
        assert!(r.reached && !r.sync_owed && r.synced && r.delivered.is_empty());
        assert!(matches!(&r.kind, ActionKind::Reaction { emoji, .. } if emoji == "\u{1F44D}"));
        // Strict as before.
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(ActionQueue::decode(&extra).is_err());
        assert!(!ActionQueue::is_newer(&bytes));
    }

    #[test]
    fn v4_roundtrips_and_is_what_this_build_writes() {
        let mut g = reaction(10);
        g.delivered = vec![[7; 16]];
        g.synced = true;
        let q = ActionQueue {
            entries: vec![g, receipt(11, 1)],
        };
        let bytes = q.encode().unwrap();
        assert_eq!(bytes[0], 4, "V4");
        assert_eq!(ActionQueue::decode(&bytes).unwrap(), q);
        let mut v5 = bytes.to_vec();
        v5[0] = 5;
        assert!(ActionQueue::is_newer(&v5) && ActionQueue::decode(&v5).is_err());
        // A V4 record read as V3 is rejected, never mis-read.
        let mut as_v3 = bytes.to_vec();
        as_v3[0] = V3;
        assert!(ActionQueue::decode(&as_v3).is_err());
    }

    /// The largest entry the bounds allow: a reaction with the longest
    /// ids and emoji, a previous reaction, and `MAX_LIST_ENTRIES` members
    /// between `pending` and `delivered`.
    fn largest(ts: u64) -> ActionEntry {
        let id = "x".repeat(MAX_ID);
        let emoji = "e".repeat(MAX_EMOJI_BYTES);
        let member = |i: usize| uuid::Uuid::from_u128(u128::MAX - i as u128).into_bytes();
        let half = MAX_LIST_ENTRIES / 2;
        ActionEntry {
            conv: format!("g:{}", "a".repeat(MAX_ID - 2)),
            ts: u64::MAX - ts,
            kind: ActionKind::Reaction {
                target: id,
                target_ts: u64::MAX,
                emoji: emoji.clone(),
                remove: true,
                prev: Some(PrevReaction {
                    emoji,
                    sent_ts: u64::MAX,
                }),
            },
            created_ms: u64::MAX,
            attempts: u32::MAX,
            due_ms: u64::MAX,
            pending: Some((0..half).map(member).collect()),
            reached: true,
            sync_owed: true,
            delivered: (half..MAX_LIST_ENTRIES).map(member).collect(),
            synced: true,
        }
    }

    #[test]
    fn pending_and_delivered_together_stay_within_the_member_bound() {
        // Minor 1: together never more than a group's member list.
        let mut over = largest(1);
        over.delivered.push([0x42; 16]);
        let q = ActionQueue {
            entries: vec![over],
        };
        assert!(ActionQueue::decode(&q.encode().unwrap()).is_err());
        let q = ActionQueue {
            entries: vec![largest(1)],
        };
        assert!(ActionQueue::decode(&q.encode().unwrap()).is_ok());
        // An attempt that would go over drops the oldest delivered first;
        // who is still owed is kept.
        let mut e = largest(1);
        let owed: Vec<Aci> = (0..600u128)
            .map(|i| Aci::from_uuid_bytes(uuid::Uuid::from_u128(i + 1).into_bytes()))
            .collect();
        let newest = Aci::from_uuid_bytes([0x43; 16]);
        e.after_attempt(1, true, &[newest], Some(&owed), Some(false));
        assert_eq!(e.pending.as_ref().unwrap().len(), 600);
        assert_eq!(
            e.pending.as_ref().unwrap().len() + e.delivered.len(),
            MAX_LIST_ENTRIES
        );
        assert_eq!(e.delivered.last(), Some(&[0x43; 16]), "the newest stays");
        let q = ActionQueue { entries: vec![e] };
        assert!(ActionQueue::decode(&q.encode().unwrap()).is_ok());
    }

    #[test]
    fn the_largest_queue_fits_and_an_oversized_record_is_refused() {
        // Minor 1: the worst case the bounds allow encodes well under the
        // record cap (and so under the vault's value limit).
        let q = ActionQueue {
            entries: (0..MAX_ACTIONS as u64).map(largest).collect(),
        };
        let bytes = q.encode().unwrap();
        assert!(bytes.len() <= MAX_RECORD_BYTES, "{}", bytes.len());
        assert!(bytes.len() > 8_000_000, "the worst case: {}", bytes.len());
        assert_eq!(
            ActionQueue::decode(&bytes).unwrap().entries.len(),
            MAX_ACTIONS
        );
        // A record over the cap (out of bounds) is refused with a fixed
        // error before anything is written.
        let mut huge = largest(1);
        huge.delivered = vec![[1; 16]; MAX_RECORD_BYTES / 16 + 1];
        let e = ActionQueue {
            entries: vec![huge],
        }
        .encode()
        .unwrap_err();
        assert!(
            matches!(&e, CoreError::Storage(m) if m == "action queue record too large"),
            "{e:?}"
        );
    }

    #[test]
    fn backoff_follows_desktop() {
        assert_eq!(backoff_ms(1), 0);
        assert_eq!(backoff_ms(2), 190);
        assert_eq!(backoff_ms(3), 361);
        assert_eq!(backoff_ms(4), 685);
        assert_eq!(backoff_ms(40), MAX_BACKOFF_MS);
        assert_eq!(backoff_ms(u32::MAX), MAX_BACKOFF_MS);
    }

    #[test]
    fn drop_conversation_removes_only_its_entries_and_leaves_unreadable_queue() {
        use crate::store::{MemoryBackend, crypto::TEST_PARAMS};
        futures::executor::block_on(async {
            let store = EncryptedStore::create_with(MemoryBackend::new(), "pw", TEST_PARAMS)
                .await
                .unwrap();
            let ns = crate::client::NS;
            assert_eq!(drop_conversation(&store, "g:ab").await.unwrap(), 0);
            let mut other = reaction(11);
            other.conv = "d".into();
            let q = ActionQueue {
                entries: vec![reaction(10), other.clone(), reaction(12)],
            };
            store
                .put_encoded(ns, K_ACTION_QUEUE, &q.encode().unwrap())
                .await
                .unwrap();
            assert_eq!(drop_conversation(&store, "g:ab").await.unwrap(), 2);
            let left = store
                .get_with(ns, K_ACTION_QUEUE, ActionQueue::decode)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(left.entries, vec![other]);
            assert_eq!(drop_conversation(&store, "d").await.unwrap(), 1);
            assert!(
                store
                    .get_with(ns, K_ACTION_QUEUE, ActionQueue::decode)
                    .await
                    .unwrap()
                    .is_none(),
                "an emptied queue goes"
            );
            // Unreadable (a newer build's): left exactly as it is.
            let newer = [9u8, 1, 2, 3];
            store.put_encoded(ns, K_ACTION_QUEUE, &newer).await.unwrap();
            assert_eq!(drop_conversation(&store, "g:ab").await.unwrap(), 0);
            let raw = store
                .get_with(ns, K_ACTION_QUEUE, |b| Ok(b.to_vec()))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(raw, newer);
        });
    }
}
