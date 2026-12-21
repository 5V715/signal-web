// SPDX-License-Identifier: AGPL-3.0-only

//! The vault-backed retry queue of our own deletes for everyone, edits and
//! reactions (`client/action-queue`, [`ActionQueue`]; signal-facts 6.1,
//! 6.4-6.6, controller ruling of 2026-12-21).
//!
//! Desktop applies each of these locally first and then queues a job of
//! `conversationJobQueue`, which retries it with exponential backoff
//! ([`backoff_ms`], `util/exponentialBackoff.std.ts`) for at most
//! `MAX_RETRY_TIME = DAY` ([`MAX_ACTION_AGE_MS`],
//! `jobs/conversationJobQueue.preload.ts` L349-350, L892) and runs the
//! job's `markFailed` on its last attempt. signal-web has no job queue for
//! texts; this one carries only these three kinds (read receipts follow in
//! Task 3).
//!
//! # What an entry holds
//!
//! References and the smallest payload, never message content: the
//! conversation, the action's own sent timestamp (a retry re-uses it, so
//! the recipients' dedupe by timestamp makes it idempotent), the target
//! message's id and sent timestamp, and for a reaction its emoji and the
//! reaction of ours it replaced (for Desktop's revert). An edit's body,
//! ranges, quote and attachments are read again from the stored message
//! when it is sent (the edit was applied locally first). The group members
//! still to reach after a partial group send are kept as raw ACIs.
//!
//! # Bounds
//!
//! At most [`MAX_ACTIONS`] entries: Desktop's job queue has no count
//! bound (only the 24 h one); the vault needs one for this single record.
//! 512 is far above what one person does in the 24 h an entry may live
//! while offline (Desktop's own receipt batching sends at most 100
//! timestamps per message for comparison), and keeps the record under
//! about 100 KB, the size of the read sync queue's bound. A new action
//! over the cap is refused before anything is stored or sent.
//!
//! The record (`V1`, postcard) is checked strictly on decode: unknown
//! versions, trailing bytes, more than [`MAX_ACTIONS`] entries, empty or
//! over-long ids, an emoji outside 1..=[`MAX_EMOJI_BYTES`] bytes, more
//! than [`MAX_LIST_ENTRIES`] pending members, or two entries with one
//! timestamp are errors. Ids and emoji are wiped on drop; `Debug` shows
//! only the kind and the attempts.

use crate::CoreError;
use crate::groups::state::MAX_LIST_ENTRIES;
use crate::model::{
    Layout, MAX_EMOJI_BYTES, V1, encode_tagged, exact, record_err, record_layout, unknown_version,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Most entries the queue holds (module docs, "Bounds").
pub const MAX_ACTIONS: usize = 512;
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
}

impl ActionEntry {
    /// The message the entry is about.
    pub fn target(&self) -> &str {
        match &self.kind {
            ActionKind::Reaction { target, .. }
            | ActionKind::Delete { target, .. }
            | ActionKind::Edit { target } => target,
        }
    }

    fn kind_name(&self) -> &'static str {
        match self.kind {
            ActionKind::Reaction { .. } => "reaction",
            ActionKind::Delete { .. } => "delete",
            ActionKind::Edit { .. } => "edit",
        }
    }

    fn in_bounds(&self) -> bool {
        let id_ok = |s: &str| !s.is_empty() && s.len() <= MAX_ID;
        let emoji_ok = |s: &str| !s.is_empty() && s.len() <= MAX_EMOJI_BYTES;
        id_ok(&self.conv)
            && id_ok(self.target())
            && self
                .pending
                .as_ref()
                .is_none_or(|p| p.len() <= MAX_LIST_ENTRIES)
            && match &self.kind {
                ActionKind::Reaction { emoji, prev, .. } => {
                    emoji_ok(emoji) && prev.as_ref().is_none_or(|p| emoji_ok(&p.emoji))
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
        encode_tagged("action queue", V1, &self.entries)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let entries: Vec<ActionEntry> = match record_layout(bytes) {
            Layout::Version(V1) => exact("action queue", &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version("action queue", tag)),
            Layout::M1 => return Err(record_err("action queue", "not a versioned record")),
        };
        let mut seen = std::collections::HashSet::new();
        if entries.len() > MAX_ACTIONS
            || entries.iter().any(|e| !e.in_bounds() || !seen.insert(e.ts))
        {
            return Err(record_err("action queue", "out of bounds"));
        }
        Ok(Self { entries })
    }

    /// Append `e`; `false` (nothing changed) when the queue is full, the
    /// entry is out of bounds, or its timestamp is queued already.
    pub fn push(&mut self, e: ActionEntry) -> bool {
        if self.entries.len() >= MAX_ACTIONS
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
        assert_eq!(bytes[0], V1);
        assert_eq!(ActionQueue::decode(&bytes).unwrap(), q);
        let mut extra = bytes.to_vec();
        extra.push(0);
        assert!(ActionQueue::decode(&extra).is_err(), "trailing bytes");
        let mut v2 = bytes.to_vec();
        v2[0] = 2;
        assert!(ActionQueue::decode(&v2).is_err(), "unknown version");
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

    #[test]
    fn backoff_follows_desktop() {
        assert_eq!(backoff_ms(1), 0);
        assert_eq!(backoff_ms(2), 190);
        assert_eq!(backoff_ms(3), 361);
        assert_eq!(backoff_ms(4), 685);
        assert_eq!(backoff_ms(40), MAX_BACKOFF_MS);
        assert_eq!(backoff_ms(u32::MAX), MAX_BACKOFF_MS);
    }
}
