// SPDX-License-Identifier: AGPL-3.0-only

//! Reactions, edits and deletes for everyone of our own
//! (`docs/protocol/signal-facts.md` 6.4-6.6, 6.8) and the vault-backed
//! retry queue that sends them ([`crate::send::queue`]).
//!
//! # One action
//!
//! [`Client::send_reaction`], [`Client::send_edit`] and
//! [`Client::send_delete`] name their target by a message id from the
//! view. Under the ACI lock and the commit gate (lock order keep → aci →
//! gate → persist; no network), the target is read and every rule is
//! checked; a refusal is a fixed error with no ids ([`ACTION_ERRORS`]) and
//! nothing is stored or sent. Then, in one commit:
//!
//! 1. an entry with references only is queued (`client/action-queue`);
//! 2. the action is applied locally exactly as the same action from our
//!    other device: the transcript it will send
//!    ([`crate::send::Sender::own_transcript`]) goes through the receive
//!    path's sent-sync handling ([`Receiver::apply_own_sent`]), so a delete
//!    wipes at once (not on the server's answer), an edit becomes the new
//!    version, a reaction replaces ours. If that fails, the entry is
//!    removed again: a later commit never makes a local effect durable
//!    without its entry.
//!
//! After the commit (no lock held) the conversation's queue is flushed
//! once; the answer says whether the entry went out (`{"status":"sent"}`)
//! or waits in the queue (`{"status":"queued"}`).
//!
//! # The queue
//!
//! Entries of one conversation go in order, one flush at a time per
//! conversation (`Session::actions_busy`); an entry that fails blocks the
//! later ones of its conversation (as Desktop's per-conversation job
//! queue). The connection's action worker flushes every conversation when
//! the connection starts (whatever the backoff says), after each wake-up
//! and when the earliest entry is due. A failed send counts an attempt and
//! waits [`backoff_ms`] (Desktop's). A partial group send keeps only the
//! members still owed. A transcript to our own devices that fails keeps
//! the entry too ([`ActionEntry::sync_owed`]; Desktop fails the job,
//! `util/wrapWithSyncMessageSend.preload.ts` L83-97): once every recipient
//! has it, the retry sends the transcript alone, with the same timestamp,
//! rebuilt from the store under the ACI lock. A group entry keeps who has
//! it so far ([`ActionEntry::delivered`]) and whether our devices have a
//! transcript ([`ActionEntry::synced`]): every transcript lists them all,
//! a recipient update once synced (Desktop's `sendSyncMessage`). A send takes the ACI lock for its delivery
//! (encrypt, PUT, transcript), by the send paths' existing convention, and
//! no other lock; the certificate fetch and the group refresh run outside
//! it. Queue changes are made under the commit gate and the persist lock
//! and committed at once.
//!
//! An entry gives up when it is a day old ([`MAX_ACTION_AGE_MS`], local
//! clock) or the send is refused for good (C3, unknown group): an edit
//! marks [`Message::edit_failed`] ("Not sent"; the send state stays the
//! original's), a delete marks the tombstone
//! with [`Message::delete_failed`] (Desktop's `deletedForEveryoneFailed`,
//! apart from the send state, so receipts never clear it), a reaction that
//! reached nobody, or any removal, falls back to our reaction before it
//! (Desktop's `markOutgoingReactionFailed`). [`Client::retry_action`]
//! sends a failed edit or delete again ("Retry Send", "Retry Delete for
//! Everyone"). A reaction or edit whose target was deleted, expired or
//! removed meanwhile is dropped without a send.
//!
//! # Groups
//!
//! Actions in a group that ended, that we left or are only invited to are
//! refused up front (`group ended`, `not a member`, `pending`: a stricter
//! signal-web rule for the last two); announcement-only groups take them
//! from every member (Desktop checks `announcementsOnly` only for
//! replies), also on the wire ([`crate::send::group::check_c3_action`]).
//! Our own message that reached nobody (`Failed`, and this device's send
//! reached no recipient: [`Message::delivered_some`]) takes no delete (`not sent`), reaction or
//! edit; a partly delivered one takes all three.
//!
//! The queue lives only in the vault: a lock keeps it (and the local
//! effects), a reset wipes it with everything else.

use super::*;
use crate::model::{MAX_REVISIONS, Message, MessageStatus, Style};
use crate::send::action::{ActionSent, EditInput, newest_ts};
use crate::send::queue::{
    ActionEntry, ActionKind, ActionQueue, K_ACTION_QUEUE, MAX_ACTION_AGE_MS,
    MAX_RECEIPT_TIMESTAMPS, PrevReaction, backoff_ms,
};

/// The target of an action is no message of this vault that it can name
/// (missing, malformed id, deleted, expired, our own `Failed` message for
/// a reaction).
pub const ERR_BAD_TARGET: &str = "bad target";
/// Edits and deletes: the target is not our own message.
pub const ERR_NOT_OWN: &str = "not own message";
/// The target is older than the action's window (24 h).
pub const ERR_TOO_OLD: &str = "too old";
/// An edit of a message edited 10 times already.
pub const ERR_TOO_MANY_EDITS: &str = "too many edits";
/// An edit of a message that cannot be edited (no body, never sent).
pub const ERR_NOT_EDITABLE: &str = "not editable";
/// A delete for everyone in Note to Self.
pub const ERR_NOTE_TO_SELF: &str = "note to self";
/// A reaction emoji that is not one of Desktop's.
pub const ERR_BAD_EMOJI: &str = "bad emoji";
/// A reaction removal without that reaction of ours.
pub const ERR_NO_REACTION: &str = "no reaction";
/// The retry queue is full ([`crate::send::queue::MAX_ACTIONS`]).
pub const ERR_QUEUE_FULL: &str = "send queue full";
/// A delete for everyone of our own message that no recipient got.
pub const ERR_NOT_SENT: &str = "not sent";
/// [`Client::retry_action`] of a message with no failed action.
pub const ERR_NOTHING_TO_RETRY: &str = "nothing to retry";
/// The group has ended (its stored state).
pub const ERR_GROUP_ENDED: &str = "group ended";
/// We are not a member of the group (its stored state).
pub const ERR_NOT_MEMBER: &str = "not a member";
/// We are only invited to the group (its stored state).
pub const ERR_PENDING: &str = "pending";
/// An edit's kept range is none of the target's, or no longer fits the new
/// text (signal-facts 6.4, [`KeepIn`]).
pub const ERR_BAD_RANGE: &str = "bad range";

/// The reaction picker's emoji: Desktop's six defaults in order, in the
/// default skin tone (`reactions/preferredReactionEmoji.std.ts` L9-16,
/// signal-facts 6.6); signal-web stores no preferred list (DIFFERS: no
/// customising). The UI's `protocol.ts` `DEFAULT_REACTIONS` is this list:
/// a new reaction from the UI is one of these, a removal names ours.
pub const DEFAULT_REACTIONS: [&str; 6] = [
    "\u{2764}\u{FE0F}",
    "\u{1F44D}",
    "\u{1F44E}",
    "\u{1F602}",
    "\u{1F62E}",
    "\u{1F622}",
];

/// The refusals that cross to the UI as they are (fixed texts that carry
/// no data).
pub const ACTION_REFUSALS: [&str; 18] = [
    ERR_BAD_TARGET,
    ERR_NOT_OWN,
    ERR_TOO_OLD,
    ERR_TOO_MANY_EDITS,
    ERR_NOT_EDITABLE,
    ERR_NOTE_TO_SELF,
    ERR_BAD_EMOJI,
    ERR_NO_REACTION,
    ERR_QUEUE_FULL,
    ERR_NOT_SENT,
    ERR_NOTHING_TO_RETRY,
    ERR_GROUP_ENDED,
    ERR_NOT_MEMBER,
    ERR_PENDING,
    ERR_BAD_MENTION,
    "empty message",
    "message body too long",
    ERR_BAD_RANGE,
];

/// Every text [`action_error_text`] can give (the wasm API rejects with
/// exactly these): [`ACTION_REFUSALS`], then `locked` and `send failed`.
pub const ACTION_ERRORS: [&str; 20] = [
    ERR_BAD_TARGET,
    ERR_NOT_OWN,
    ERR_TOO_OLD,
    ERR_TOO_MANY_EDITS,
    ERR_NOT_EDITABLE,
    ERR_NOTE_TO_SELF,
    ERR_BAD_EMOJI,
    ERR_NO_REACTION,
    ERR_QUEUE_FULL,
    ERR_NOT_SENT,
    ERR_NOTHING_TO_RETRY,
    ERR_GROUP_ENDED,
    ERR_NOT_MEMBER,
    ERR_PENDING,
    ERR_BAD_MENTION,
    "empty message",
    "message body too long",
    ERR_BAD_RANGE,
    "locked",
    "send failed",
];

/// The UI's text for a failed action: one of [`ACTION_ERRORS`] (`locked`
/// for a locked, unlinked or wiped client; `send failed` for anything
/// else, a storage failure or an unreadable queue), never anything taken
/// from the error beyond picking one of them.
pub fn action_error_text(e: &CoreError) -> &'static str {
    match e {
        CoreError::Protocol(m) => match ACTION_REFUSALS.iter().find(|t| **t == m) {
            Some(t) => t,
            None if m == "not linked" => "locked",
            None => "send failed",
        },
        CoreError::Storage(m) if m == "locked" || m == "store wiped (unlinked)" => "locked",
        CoreError::AuthFailed(_) => "locked",
        _ => "send failed",
    }
}

/// Longest message id an action may name (ours are `<aci>.<ts>`).
const MAX_TARGET_ID: usize = 128;
/// Desktop's `DAY` (edit and delete windows).
const DAY_MS: u64 = 86_400_000;
/// The action worker looks again at least this often while entries wait
/// on a conversation another flush holds, or after a storage failure.
const ACTION_RECHECK_MS: u64 = 5_000;

/// Most damaged queue records kept aside ([`Inner::quarantine_actions`]).
const MAX_QUARANTINED: usize = 8;

/// The error of a queue record of a version newer than this build
/// ([`ActionQueue::is_newer`]): it stays as it is, actions are refused
/// (`send failed`) and flushes have nothing to do.
const NEWER_QUEUE: &str = "action queue record: written by a newer version";

/// Key of quarantine slot `i` in the `client` namespace.
fn quarantine_key(i: usize) -> String {
    format!("{K_ACTION_QUEUE}.quarantine.{i}")
}

/// Key of the time (local clock, ms) slot `i` was filled; the slot itself
/// holds the record's bytes exactly as they were.
fn quarantine_at_key(i: usize) -> String {
    format!("{K_ACTION_QUEUE}.quarantine.{i}.at")
}

/// When the bytes in a quarantine slot filled at `at` go (local clock, as
/// the entries' own 24 h, [`MAX_ACTION_AGE_MS`]): when the newest entry the
/// record still tells of is a day old, but never before the quarantine
/// (low, corrupt timestamps cannot shorten it) and never later than a day
/// after it (a clock that went back): max(at, newest + 24 h), capped at
/// at + 24 h. A record that tells nothing goes a day after the quarantine.
pub(super) fn quarantine_ends(raw: &[u8], at: u64) -> u64 {
    let cap = at.saturating_add(MAX_ACTION_AGE_MS);
    match ActionQueue::newest_created(raw) {
        Some(newest) => at.max(newest.saturating_add(MAX_ACTION_AGE_MS)).min(cap),
        None => cap,
    }
}

/// The queued actions. An unreadable record is an error
/// ([`CoreError::Decode`]): it is never written back.
/// [`Inner::quarantine_actions`] moves it aside (bytes unchanged) before
/// an action is queued or the queue is flushed, so it blocks nothing.
async fn load_actions<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<ActionQueue, CoreError> {
    Ok(store
        .get_with(NS, K_ACTION_QUEUE, ActionQueue::decode)
        .await?
        .unwrap_or_default())
}

/// Change the queue under the persist lock (buffered; the caller holds
/// the commit gate and commits). Refused on a wiped store.
async fn change_actions<B: KvBackend + Clone, T>(
    s: &Session<B>,
    f: impl FnOnce(&mut ActionQueue) -> T,
) -> Result<T, CoreError> {
    let _p = s.receiver.persist_lock().lock().await;
    if s.receiver.is_wiped() {
        return Err(crate::receive::wiped_err());
    }
    let mut q = load_actions(&s.store).await?;
    let out = f(&mut q);
    if q.entries.is_empty() {
        s.store.delete(NS, K_ACTION_QUEUE).await?;
    } else {
        s.store
            .put_encoded(NS, K_ACTION_QUEUE, &q.encode()?)
            .await?;
    }
    Ok(out)
}

/// Whether read receipts can be queued now (signal-facts 6.7): the
/// setting is on and the queue record reads. An unreadable queue's
/// receipts are not queued (the reads go on; Desktop never reports a
/// receipt failure); the next flush quarantines it
/// ([`Inner::quarantine_actions`]) and later receipts queue again.
pub(super) async fn receipts_queueable<B: KvBackend + Clone>(
    s: &Session<B>,
) -> Result<bool, CoreError> {
    if !s.receiver.read_receipts().await? {
        return Ok(false);
    }
    match load_actions(&s.store).await {
        Ok(_) => Ok(true),
        Err(CoreError::Decode(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Queue the read receipts `receipts` (sender, sent timestamp, oldest
/// first) of conversation `conv` (buffered; the caller holds the commit
/// gate and commits): Desktop's `sendReceipts` batching (L61-164), one
/// entry per sender in order of first appearance and chunk of
/// [`MAX_RECEIPT_TIMESTAMPS`], in the read conversation's queue (its
/// `Receipts` job, `markConversationRead` L263-270), each with a fresh
/// timestamp of its own. Entries over [`crate::send::queue::MAX_RECEIPT_ENTRIES`]
/// are not queued (their messages stay read: at most one receipt each);
/// how many were not is returned ([`Client::receipts_dropped_full`]).
pub(super) async fn queue_receipts<B: KvBackend + Clone>(
    s: &Session<B>,
    conv: &str,
    receipts: &[(Aci, u64)],
    now: u64,
) -> Result<usize, CoreError> {
    let mut senders: Vec<(Aci, Vec<u64>)> = vec![];
    for (a, ts) in receipts {
        match senders.iter_mut().find(|(s, _)| s == a) {
            Some((_, v)) => v.push(*ts),
            None => senders.push((*a, vec![*ts])),
        }
    }
    let mut entries = vec![];
    for (a, all) in &senders {
        for chunk in all.chunks(MAX_RECEIPT_TIMESTAMPS) {
            entries.push(ActionEntry {
                conv: conv.to_owned(),
                // Unique across the queue: the sender's strictly increasing
                // counter (a `Cell`, no await, so no lock is needed for
                // uniqueness; the ACI lock only orders sends).
                ts: s.sender.next_ts(now),
                kind: ActionKind::Receipt {
                    sender: uuid::Uuid::from(*a).into_bytes(),
                    timestamps: chunk.to_vec(),
                },
                created_ms: now,
                attempts: 0,
                due_ms: 0,
                pending: None,
                reached: false,
                sync_owed: false,
                delivered: vec![],
                synced: false,
            });
        }
    }
    if entries.is_empty() {
        return Ok(0);
    }
    // At the cap the rest is not queued; an entry that cannot go in for
    // another reason (its timestamp taken) is skipped alone. All counted.
    change_actions(s, |q| {
        let mut dropped = 0;
        let n = entries.len();
        for (i, e) in entries.into_iter().enumerate() {
            if !q.has_receipt_room() {
                dropped += n - i;
                break;
            }
            if !q.push(e) {
                dropped += 1;
            }
        }
        dropped
    })
    .await
}

/// What the user asked for.
enum Request<'a> {
    Reaction {
        emoji: &'a str,
        remove: bool,
    },
    Edit {
        text: &'a str,
        mentions: &'a [MentionIn],
        keeps: &'a [KeepIn],
        styles: Option<&'a [StyleIn]>,
    },
    Delete,
}

/// Errors that end a flush (the entry stays as it is): the session is
/// gone.
fn stops_flush(e: &CoreError) -> bool {
    match e {
        CoreError::Storage(m) => m == "locked" || m == "store wiped (unlinked)",
        CoreError::Protocol(m) => m == "not linked",
        CoreError::AuthFailed(_) => true,
        _ => false,
    }
}

/// Refusals that a retry cannot change (the group's C3 states, an unknown
/// group or conversation): the entry gives up at once.
fn is_permanent(e: &CoreError) -> bool {
    matches!(e, CoreError::Protocol(m) if [
        "not a member",
        "admins only",
        "pending",
        "group ended",
        "unknown group",
        "bad conversation id",
    ].contains(&m.as_str()))
}

/// Refusals that end a read receipt at once (Desktop marks the sender
/// unregistered and ends the job, `util/handleMessageSend.dom.ts`
/// L131-160, then `shouldSendToDirectConversation` refuses them,
/// `jobs/helpers/shouldSendToConversation.dom.ts` L88-96): the server does
/// not know the sender (`404` on the key fetch or the send) or they have
/// no device.
fn receipt_gone(e: &CoreError) -> bool {
    match e {
        CoreError::Protocol(m) => m == "recipient not found" || m == "recipient has no devices",
        CoreError::Network(m) => m == "send failed: HTTP 404",
        _ => false,
    }
}

/// Removes a conversation from `Session::actions_busy` when the flush of
/// it ends, also when its future is dropped.
struct Busy<'a, B: KvBackend + Clone> {
    s: &'a Session<B>,
    conv: String,
}

impl<B: KvBackend + Clone> Drop for Busy<'_, B> {
    fn drop(&mut self) {
        self.s.actions_busy.borrow_mut().remove(&self.conv);
    }
}

impl<B, F, C> Client<B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    /// React to message `msg_id` with `emoji` (one of Desktop's,
    /// [`crate::emoji::is_emoji`]), or with `remove` take our reaction
    /// `emoji` back (signal-facts 6.6): refused for a deleted or expired
    /// target, our own message nobody got, an author that is not an ACI
    /// (`bad target`), a removal of an emoji that is not ours (`no
    /// reaction`). Allowed in Note to Self (transcript only). The
    /// reaction's `targetSentTimestamp` is the target's newest version.
    /// Module docs for the rest.
    pub async fn send_reaction(
        &self,
        msg_id: &str,
        emoji: &str,
        remove: bool,
    ) -> Result<String, CoreError> {
        if !crate::emoji::is_emoji(emoji) {
            return Err(perr(ERR_BAD_EMOJI));
        }
        self.act(msg_id, Request::Reaction { emoji, remove }).await
    }

    /// Edit our message `msg_id` to `text` with `mentions` (as
    /// [`Self::send_text`]; groups only) (signal-facts 6.4): refused when
    /// the target is not ours, deleted (`bad target`), has no body or was
    /// never sent (`not editable`), was sent 24 h ago or more (Note to Self
    /// exempt; `too old`) or has 10 edits already (`too many edits`; the
    /// vault bound holds in Note to Self too). The `EditMessage` names the
    /// newest version and keeps the original's attachments and the stored
    /// quote. Module docs for the rest.
    pub async fn send_edit(
        &self,
        msg_id: &str,
        text: &str,
        mentions: &[MentionIn],
    ) -> Result<String, CoreError> {
        self.send_edit_keeping(msg_id, text, mentions, &[], None)
            .await
    }

    /// [`Self::send_edit`] that also keeps ranges of the newest version
    /// (Desktop's edit draft keeps every body range, `setMessageToEdit`
    /// through `processBodyRanges`): each [`KeepIn`] copies the target's own
    /// range(s) starting at `from` to `start` of `text`, refused with
    /// [`ERR_BAD_RANGE`] when none starts there, the new text does not hold
    /// the same text over it (a mention: its U+FFFC), a mention names a
    /// member who is no longer a full member (a direct chat keeps none, as
    /// Desktop's `processBodyRanges`), or the keeps repeat a `from` or a
    /// `start` or are more than [`MAX_RANGES`], or a spoiler of the newest
    /// version is not kept (only when `styles` is `None`, see below).
    /// `styles` are the edit's own style ranges in `text` (plan R7), checked
    /// as a send's ([`style_ranges`]); with them, two overlapping ranges of
    /// one style are [`ERR_BAD_RANGE`] (without them the kept ranges are taken
    /// as stored, as before). With `Some` styles (an empty list too) the UI
    /// owns the edit's styles: a keep carries only its mention (the styles
    /// starting at its `from` are neither copied nor compared, and a keep
    /// without a mention is refused; Task 4 ruling), the target's spoilers
    /// need not be kept, and the renderer's spoiler guard (plan R7: the
    /// shadow, its gaps and the content check) is the fail-closed check
    /// (controller ruling: the renderer writes the whole text, so the core
    /// guard could not protect against it). `None` is the older UI's path,
    /// with the spoiler guard as before. Nothing is stored or sent when
    /// refused.
    pub async fn send_edit_keeping(
        &self,
        msg_id: &str,
        text: &str,
        mentions: &[MentionIn],
        keeps: &[KeepIn],
        styles: Option<&[StyleIn]>,
    ) -> Result<String, CoreError> {
        crate::send::check_text(text)?;
        self.act(
            msg_id,
            Request::Edit {
                text,
                mentions,
                keeps,
                styles,
            },
        )
        .await
    }

    /// Delete our message `msg_id` for everyone (signal-facts 6.5): refused
    /// when it is not ours, in Note to Self, more than 24 h old (no grace;
    /// `too old`), deleted already (`bad target`) or never received by
    /// anybody (`not sent`). It names the original's sent timestamp (which
    /// every holder matches, signal-facts 6.5). The wipe is local
    /// and committed before the send. Module docs for the rest.
    pub async fn send_delete(&self, msg_id: &str) -> Result<String, CoreError> {
        self.act(msg_id, Request::Delete).await
    }

    /// The queued actions, or `None` once the session is gone (tests).
    #[cfg(test)]
    pub(crate) fn queued_actions_or_locked(&self) -> Option<()> {
        self.session().ok().map(|_| ())
    }

    /// Store the read receipt setting as a configuration sync does, and
    /// commit (tests).
    #[cfg(test)]
    pub(crate) async fn set_read_receipts_for_test(&self, on: bool) -> Result<(), CoreError> {
        let s = self.session()?;
        let gate = s.receiver.commit_gate().lock().await;
        {
            let _p = s.receiver.persist_lock().lock().await;
            s.receiver.store_read_receipts(on).await?;
        }
        s.receiver.commit_held(&gate).await
    }

    /// The read receipt setting as the vault has it (tests).
    #[cfg(test)]
    pub(crate) async fn read_receipts_setting(&self) -> Result<bool, CoreError> {
        self.session()?.receiver.read_receipts().await
    }

    /// The queued actions (tests).
    #[cfg(test)]
    pub(crate) async fn queued_actions(&self) -> ActionQueue {
        let store = self.store().unwrap();
        load_actions(&store).await.unwrap()
    }

    /// Check, apply, queue and commit `req` on `msg_id`, then flush its
    /// conversation once (module docs).
    async fn act(&self, msg_id: &str, req: Request<'_>) -> Result<String, CoreError> {
        let session = self.session()?;
        if msg_id.is_empty() || msg_id.len() > MAX_TARGET_ID {
            return Err(perr(ERR_BAD_TARGET));
        }
        let (conv, ts, events) = {
            let aci_guard = session.receiver.aci_lock().lock().await;
            let gate = session.receiver.commit_gate().lock().await;
            if session.receiver.is_wiped() {
                return Err(crate::receive::wiped_err());
            }
            let now = self.inner.clock.now_ms();
            let server_now = self.inner.server_offset_ms.fresh_now_ms(now);
            let target = match crate::receive::find_message(&session.store, msg_id).await {
                Ok(Some(m)) => m,
                Ok(None) | Err(CoreError::Decode(_)) => return Err(perr(ERR_BAD_TARGET)),
                Err(e) => return Err(e),
            };
            // A call-history line is no message: it takes no reaction, edit
            // or delete (plan R4; its view offers none).
            if crate::send::compose::expired(&target, server_now) || target.call.is_some() {
                return Err(perr(ERR_BAD_TARGET));
            }
            // An edit is a send from the composer: it ends our typing in
            // the chat, with no STOPPED (Desktop `clearTypingTimers`).
            if matches!(req, Request::Edit { .. }) {
                session.typing_out.borrow_mut().clear(&target.conv_id);
            }
            let me = session.account.aci.service_id_string();
            let state = group_check(&session, &target.conv_id).await?;
            let (kind, ranges) = self
                .rules(&session, &target, state.as_ref(), &me, &req, now)
                .await?;
            if let Err(e) = Box::pin(self.inner.quarantine_actions(&session)).await {
                if session.receiver.is_uncommitted() {
                    // The move was written halfway (it ended the session
                    // uncommitted): lock, as the other half-writes here.
                    drop(gate);
                    drop(aci_guard);
                    self.lock().await;
                } else {
                    // Refused whole (no slot, a newer record): what its
                    // sweep wrote (complete changes) is committed now,
                    // never left to ride on a later commit.
                    session.receiver.commit_held(&gate).await?;
                }
                return Err(e);
            }
            if !load_actions(&session.store).await?.has_room() {
                return Err(perr(ERR_QUEUE_FULL));
            }
            let ts = session.sender.next_ts(now);
            let entry = ActionEntry {
                conv: target.conv_id.clone(),
                ts,
                kind,
                created_ms: now,
                attempts: 0,
                due_ms: 0,
                pending: None,
                reached: false,
                sync_owed: false,
                delivered: vec![],
                synced: false,
            };
            let edit = match &req {
                Request::Edit { text, .. } => Some(EditInput {
                    body: text,
                    ranges: &ranges,
                }),
                _ => None,
            };
            let sent = session
                .sender
                .own_transcript(&entry, edit, now)
                .await?
                .ok_or_else(|| perr(ERR_BAD_TARGET))?;
            let conv = entry.conv.clone();
            // The entry first: a write that fails after it leaves either
            // nothing buffered but the entry (removed again below), or the
            // entry with its local effect, never a local effect alone.
            if !change_actions(&session, |q| q.push(entry)).await? {
                return Err(perr(ERR_QUEUE_FULL));
            }
            let applied = session
                .receiver
                .apply_own_sent(sent, server_now.unwrap_or(now))
                .await;
            let failed = match applied {
                // (A new edit clears an edit of ours that gave up: the
                // receive edit code does, for every newer version.)
                Ok(ev) if !ev.is_empty() => Ok(ev),
                // Not applied (the receive rules dropped it: a voice or
                // view-once message, a full reaction list): nothing was
                // written but a dedupe entry; the entry goes again.
                Ok(_) => match change_actions(&session, |q| q.remove(ts)).await {
                    Ok(_) => {
                        return Err(perr(match req {
                            Request::Edit { .. } => ERR_NOT_EDITABLE,
                            _ => ERR_BAD_TARGET,
                        }));
                    }
                    Err(e) => Err(e),
                },
                Err(e) => Err(e),
            };
            let events = match failed {
                Ok(ev) => ev,
                Err(e) => {
                    // Written halfway, with no way to take it back: no
                    // commit may make part of it durable without the rest.
                    // The session ends as after a failed vault commit (its
                    // buffered writes are dropped).
                    self.inner.end_uncommitted(&session);
                    drop(gate);
                    drop(aci_guard);
                    self.lock().await;
                    return Err(e);
                }
            };
            session.receiver.commit_held(&gate).await?;
            (conv, ts, events)
        };
        self.after_queued(&session, &conv, ts, &events).await
    }

    /// Emit `events` (committed), flush `conv` once with no lock held, and
    /// answer whether entry `ts` went out.
    async fn after_queued(
        &self,
        session: &Rc<Session<B>>,
        conv: &str,
        ts: u64,
        events: &[Event],
    ) -> Result<String, CoreError> {
        self.inner.emit_all(events);
        let _ = self.inner.flush_actions(session, Some(conv), false).await;
        if session.receiver.is_uncommitted() {
            // A give-up or completion in that flush was written halfway
            // (N1): off the connection loop, so the lock can wait for it.
            self.lock().await;
            return Err(super::locked());
        }
        self.inner.action_wake.bump();
        let queued = load_actions(&session.store).await?.get(ts).is_some();
        Ok(serde_json::json!({ "status": if queued { "queued" } else { "sent" } }).to_string())
    }

    /// Send a failed action of ours on `msg_id` again (for "Retry Send" and
    /// "Retry Delete for Everyone"): the newest edit, when it gave up
    /// (`edit_failed == edited_at`), goes again with its own timestamp, its
    /// flag cleared (the send state is untouched), without the edit
    /// window or count (Desktop's `retryMessageSend`); a delete that gave
    /// up goes as a new delete of the timestamp it named, within 24 h
    /// (Desktop's `retryDeleteForEveryone`, `canRetrySendDeleteForEveryone`).
    /// Reactions have no manual retry. Anything else, also an edit already
    /// queued, is [`ERR_NOTHING_TO_RETRY`]; the group checks of an action
    /// apply. Resolves like [`Self::send_delete`].
    pub async fn retry_action(&self, msg_id: &str) -> Result<String, CoreError> {
        let session = self.session()?;
        let nothing = || perr(ERR_NOTHING_TO_RETRY);
        if msg_id.is_empty() || msg_id.len() > MAX_TARGET_ID {
            return Err(nothing());
        }
        let (conv, ts, events) = {
            let aci_guard = session.receiver.aci_lock().lock().await;
            let gate = session.receiver.commit_gate().lock().await;
            if session.receiver.is_wiped() {
                return Err(crate::receive::wiped_err());
            }
            let now = self.inner.clock.now_ms();
            let target = match crate::receive::find_message(&session.store, msg_id).await {
                Ok(Some(m)) => m,
                Ok(None) | Err(CoreError::Decode(_)) => return Err(nothing()),
                Err(e) => return Err(e),
            };
            let me = session.account.aci.service_id_string();
            if !target.outgoing || target.sender != me {
                return Err(nothing());
            }
            let (ts, kind, failed_delete) = match (target.deleted, target.delete_failed) {
                (true, Some(target_ts)) => {
                    if now.abs_diff(target.ts) > DAY_MS {
                        return Err(perr(ERR_TOO_OLD));
                    }
                    let kind = ActionKind::Delete {
                        target: target.id.clone(),
                        target_ts,
                    };
                    (None, kind, true)
                }
                // Only the newest edit, when it gave up; a failed original
                // keeps its own resend (`retry_group_send`,
                // `sendAttachment`).
                (false, _) => match target.edit_failed.filter(|t| target.edited_at == Some(*t)) {
                    Some(at) => (
                        Some(at),
                        ActionKind::Edit {
                            target: target.id.clone(),
                        },
                        false,
                    ),
                    None => return Err(nothing()),
                },
                _ => return Err(nothing()),
            };
            group_check(&session, &target.conv_id).await?;
            if let Err(e) = Box::pin(self.inner.quarantine_actions(&session)).await {
                if session.receiver.is_uncommitted() {
                    // The move was written halfway (it ended the session
                    // uncommitted): lock, as the other half-writes here.
                    drop(gate);
                    drop(aci_guard);
                    self.lock().await;
                } else {
                    // Refused whole (no slot, a newer record): what its
                    // sweep wrote (complete changes) is committed now,
                    // never left to ride on a later commit.
                    session.receiver.commit_held(&gate).await?;
                }
                return Err(e);
            }
            let q = load_actions(&session.store).await?;
            if ts.is_some_and(|t| q.get(t).is_some()) {
                return Err(nothing());
            }
            if !q.has_room() {
                return Err(perr(ERR_QUEUE_FULL));
            }
            drop(q);
            let ts = ts.unwrap_or_else(|| session.sender.next_ts(now));
            let entry = ActionEntry {
                conv: target.conv_id.clone(),
                ts,
                kind,
                created_ms: now,
                attempts: 0,
                due_ms: 0,
                pending: None,
                reached: false,
                sync_owed: false,
                delivered: vec![],
                synced: false,
            };
            let conv = entry.conv.clone();
            if !change_actions(&session, |q| q.push(entry)).await? {
                return Err(nothing());
            }
            // In flight again.
            let changed = if failed_delete {
                session
                    .receiver
                    .set_own_delete_failed(&target.conv_id, &target.id, None)
                    .await
            } else {
                session
                    .receiver
                    .set_own_edit_failed(&target.conv_id, &target.id, ts, false)
                    .await
            };
            let events = match changed {
                Ok(ev) => ev,
                Err(e) => {
                    // As a failed apply (see `act`): the session ends
                    // uncommitted.
                    self.inner.end_uncommitted(&session);
                    drop(gate);
                    drop(aci_guard);
                    self.lock().await;
                    return Err(e);
                }
            };
            session.receiver.commit_held(&gate).await?;
            (conv, ts, events)
        };
        self.after_queued(&session, &conv, ts, &events).await
    }

    /// The rules of `req` on `target` (module docs of each request; `state`:
    /// its group's stored state): the entry's kind and, for an edit, the
    /// new body's ranges. Reads only.
    async fn rules(
        &self,
        session: &Session<B>,
        target: &Message,
        state: Option<&crate::model::StoredGroupState>,
        me: &str,
        req: &Request<'_>,
        now: u64,
    ) -> Result<(ActionKind, Vec<BodyRange>), CoreError> {
        let ours = target.outgoing && target.sender == me;
        let note_to_self = target.conv_id == me;
        let nobody = ours && never_reached(target, state, me);
        let bad = || perr(ERR_BAD_TARGET);
        match *req {
            Request::Reaction { emoji, remove } => {
                // Desktop's `canReact`: our own message only once somebody
                // got it (`someRecipientSendStatus(isSent)`).
                if target.deleted
                    || nobody
                    || Aci::parse_from_service_id_string(&target.sender).is_none()
                {
                    return Err(bad());
                }
                let prev =
                    target
                        .reactions
                        .iter()
                        .find(|r| r.reactor == me)
                        .map(|r| PrevReaction {
                            emoji: r.emoji.clone(),
                            sent_ts: r.sent_ts,
                        });
                if remove && prev.as_ref().is_none_or(|p| p.emoji != emoji) {
                    return Err(perr(ERR_NO_REACTION));
                }
                Ok((
                    ActionKind::Reaction {
                        target: target.id.clone(),
                        target_ts: newest_ts(target),
                        emoji: emoji.to_owned(),
                        remove,
                        prev,
                    },
                    vec![],
                ))
            }
            Request::Edit {
                text,
                mentions,
                keeps,
                styles,
            } => {
                // Desktop's `canEditMessage` and `isWithinMaxEdits`.
                if target.deleted {
                    return Err(bad());
                }
                if !ours {
                    return Err(perr(ERR_NOT_OWN));
                }
                // DIFFERS: not a message nobody got (Desktop allows it; no
                // recipient could apply such an edit).
                if target.body.is_empty() || nobody {
                    return Err(perr(ERR_NOT_EDITABLE));
                }
                // `isMoreRecentThan(sent_at, DAY)`, Note to Self exempt.
                if !note_to_self && target.ts.saturating_add(DAY_MS) <= now {
                    return Err(perr(ERR_TOO_OLD));
                }
                if target.revisions.len() >= MAX_REVISIONS {
                    return Err(perr(ERR_TOO_MANY_EDITS));
                }
                // More distinct range starts than an edit can keep: no edit (fix round 2).
                if !crate::model::edit_starts_ok(target) {
                    return Err(perr(ERR_NOT_EDITABLE));
                }
                let mut ranges = mention_ranges(session, &target.conv_id, text, mentions).await?;
                // With explicit styles the keeps carry mentions only; without
                // them there are no explicit ones: no range is taken twice.
                let kept = kept_ranges(target, state, text, keeps, &ranges, styles.is_some())?;
                ranges.extend(kept);
                if let Some(styles) = styles {
                    ranges.extend(style_ranges(text, styles)?);
                    if styles_overlap(&ranges) {
                        return Err(perr(ERR_BAD_RANGE));
                    }
                    sort_ranges(&mut ranges);
                } else {
                    // The old path exactly as before (final ruling M3): kept ranges
                    // as stored, sorted by start only.
                    ranges.sort_by_key(|r| match r {
                        BodyRange::Mention { start, .. } | BodyRange::Style { start, .. } => *start,
                    });
                }
                // Per kind (mentions, each style), as the store and Desktop count them.
                if !crate::model::ranges_in_bounds(&ranges) {
                    return Err(perr(ERR_BAD_RANGE));
                }
                Ok((
                    ActionKind::Edit {
                        target: target.id.clone(),
                    },
                    ranges,
                ))
            }
            Request::Delete => {
                // Desktop's `canSendDeleteForEveryone` and the menu's
                // `someSendStatus(isSent)`.
                if target.deleted {
                    return Err(bad());
                }
                if !ours {
                    return Err(perr(ERR_NOT_OWN));
                }
                if note_to_self {
                    return Err(perr(ERR_NOTE_TO_SELF));
                }
                if nobody {
                    return Err(perr(ERR_NOT_SENT));
                }
                // `abs(now - sent_at) > DAY` (no grace on send).
                if now.abs_diff(target.ts) > DAY_MS {
                    return Err(perr(ERR_TOO_OLD));
                }
                // DIFFERS from Desktop's sender (`getMessageSentTimestamp`,
                // the newest version): the original's timestamp, which
                // every holder matches (Desktop's and Android's receive
                // look a delete up by any sent timestamp of the message,
                // the original's included; signal-facts 6.5), also when an
                // edit was cancelled, is still queued or reached only some.
                Ok((
                    ActionKind::Delete {
                        target: target.id.clone(),
                        target_ts: target.ts,
                    },
                    vec![],
                ))
            }
        }
    }
}

/// The ranges of `target`'s newest body that `keeps` carry into the edit's
/// `text` (see [`Client::send_edit_keeping`]); `fresh` are the edit's new
/// mentions (a kept mention may not land on one). With `explicit_styles`
/// (the edit sends its own styles) a keep carries only the mention at its
/// `from`: the styles starting there are neither copied nor compared, and a
/// keep without a mention is refused (plan R7, Task 4 ruling). Without them
/// (the older UI) it carries every range at `from`, and a stored spoiler
/// that is not kept is refused ([`ERR_BAD_RANGE`]).
fn kept_ranges(
    target: &Message,
    state: Option<&crate::model::StoredGroupState>,
    text: &str,
    keeps: &[KeepIn],
    fresh: &[BodyRange],
    explicit_styles: bool,
) -> Result<Vec<BodyRange>, CoreError> {
    let bad = || perr(ERR_BAD_RANGE);
    if keeps.len() > MAX_RANGES {
        return Err(bad());
    }
    let old: Vec<u16> = target.body.encode_utf16().collect();
    let new: Vec<u16> = text.encode_utf16().collect();
    let mut froms = HashSet::new();
    let mut starts = HashSet::new();
    let mut mention_at: HashSet<u32> = fresh
        .iter()
        .filter_map(|r| match r {
            BodyRange::Mention { start, .. } => Some(*start),
            BodyRange::Style { .. } => None,
        })
        .collect();
    let mut out = Vec::new();
    for k in keeps {
        if !froms.insert(k.from) || !starts.insert(k.start) {
            return Err(bad());
        }
        let mut found = false;
        for r in &target.ranges {
            let (start, length) = match r {
                BodyRange::Mention { start, length, .. }
                | BodyRange::Style { start, length, .. } => (*start, *length),
            };
            if start != k.from || (explicit_styles && matches!(r, BodyRange::Style { .. })) {
                continue;
            }
            found = true;
            let (f, s, n) = (k.from as usize, k.start as usize, length as usize);
            let same = n > 0
                && f.checked_add(n).is_some_and(|e| e <= old.len())
                && s.checked_add(n).is_some_and(|e| e <= new.len())
                && old[f..f + n] == new[s..s + n];
            if !same {
                return Err(bad());
            }
            match r {
                BodyRange::Mention { aci, .. } => {
                    // Desktop keeps a mention only in a group and only of a
                    // member still in it (`processBodyRanges`, `removeStaleMentions`).
                    // Compared as ACIs (canonical forms), as the view does.
                    let who = Aci::parse_from_service_id_string(aci);
                    let member = who.is_some_and(|w| {
                        state.is_some_and(|st| st.members.iter().any(|(a, _)| *a == w))
                    });
                    if n != 1 || new[s] != 0xFFFC || !member || !mention_at.insert(k.start) {
                        return Err(bad());
                    }
                    out.push(BodyRange::Mention {
                        start: k.start,
                        length: 1,
                        aci: who.map(|w| w.service_id_string()).unwrap_or_default(),
                    });
                }
                BodyRange::Style { style, .. } => out.push(BodyRange::Style {
                    start: k.start,
                    length,
                    style: *style,
                }),
            }
        }
        if !found {
            return Err(bad());
        }
    }
    // M7: the core backs the renderer's spoiler guard. Every spoiler of the
    // newest version must be carried over by a keep (which checked that
    // the text under it is the same): an edit can never drop one and so
    // show what it hid (Desktop's rich editor moves spoilers; ours cannot).
    // Only for an edit without explicit styles (the older UI): with them,
    // the renderer's shadow guard decides (plan R7, controller ruling).
    let spoiler_dropped = !explicit_styles
        && target.ranges.iter().any(|r| {
        matches!(r, BodyRange::Style { start, style: Style::Spoiler, .. } if !froms.contains(start))
    });
    if spoiler_dropped {
        return Err(bad());
    }
    Ok(out)
}

/// Whether our own message `m` reached nobody: `Failed` (an edit or
/// delete that gave up has its own flag), and as this device recorded the
/// send ([`Message::delivered_some`]); for a record without that (sent
/// before it was kept), a direct chat counts as nobody, and a group as
/// nobody only when every member of the stored state `state` (but us) is
/// still owed it.
fn never_reached(m: &Message, state: Option<&crate::model::StoredGroupState>, me: &str) -> bool {
    if m.status != MessageStatus::Failed {
        return false;
    }
    if let Some(d) = m.delivered_some {
        return !d;
    }
    if !m.conv_id.starts_with("g:") {
        return true;
    }
    state.is_none_or(|s| {
        s.members
            .iter()
            .filter(|(a, _)| a.service_id_string() != me)
            .all(|(a, _)| m.not_delivered.contains(a))
    })
}

/// The stored state of group `conv` (none for a direct chat or a group
/// without state), refused up front when the group ended, we left it or
/// are only invited (`check_c3_action`; never for announcement-only
/// groups). An unreadable record counts as no state.
async fn group_check<B: KvBackend + Clone>(
    session: &Session<B>,
    conv: &str,
) -> Result<Option<crate::model::StoredGroupState>, CoreError> {
    if !conv.starts_with("g:") {
        return Ok(None);
    }
    let state = match crate::receive::get_group(&session.store, conv).await {
        Ok(g) => g.and_then(|mut g| g.state.take()),
        Err(CoreError::Decode(_)) => None,
        Err(e) => return Err(e),
    };
    if let Some(s) = &state {
        crate::send::group::check_c3_action(s)?;
    }
    Ok(state)
}

impl<B, F, C> Inner<B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    fn emit_all(&self, events: &[Event]) {
        let sink = self.sink.borrow().clone();
        if let Some(sink) = sink {
            for e in events {
                emit(&sink, e);
            }
        }
    }

    /// Flush the queued actions while the connection is up (`ended` not
    /// fired): every conversation when it starts (backoff ignored), after
    /// each wake-up, and when the earliest entry is due.
    pub(super) async fn action_worker(&self, s: &Session<B>, ended: &Signal) {
        let mut force = true;
        loop {
            let seen = self.action_wake.count();
            let next = self.flush_actions(s, None, force).await;
            force = false;
            let wait = match next {
                Ok(Some(due)) => Some(due.saturating_sub(self.clock.now_ms()).max(
                    if due <= self.clock.now_ms() {
                        ACTION_RECHECK_MS
                    } else {
                        0
                    },
                )),
                Ok(None) => None,
                Err(_) => Some(ACTION_RECHECK_MS),
            };
            let woken = self.action_wake.after(seen);
            let later = async {
                match wait {
                    Some(ms) => self.clock.sleep_ms(ms).await,
                    None => futures::future::pending::<()>().await,
                }
            };
            pin_mut!(woken, later);
            if unless_stopped(select(woken, later), ended).await.is_none() {
                return;
            }
        }
    }

    /// Flush the queued actions of conversation `only` (all: `None`), each
    /// conversation in order (module docs); `force`: also entries still in
    /// backoff. The earliest time (local clock) an entry left becomes due
    /// or gives up.
    pub(super) async fn flush_actions(
        &self,
        s: &Session<B>,
        only: Option<&str>,
        force: bool,
    ) -> Result<Option<u64>, CoreError> {
        let q = match load_actions(&s.store).await {
            // Boxed: rare, kept off the stack of the connection's task.
            Err(CoreError::Decode(_)) => match Box::pin(self.quarantine_and_reload(s)).await {
                // A newer build's queue: nothing this build may send or
                // change (a new action is refused); quarantined bytes
                // still go when due.
                Err(CoreError::Decode(m)) if m == NEWER_QUEUE => {
                    return match only {
                        None => Box::pin(self.sweep_quarantine(s)).await,
                        Some(_) => Ok(None),
                    };
                }
                r => r?,
            },
            r => r?,
        };
        let mut convs: Vec<String> = vec![];
        for e in &q.entries {
            if only.is_none_or(|c| c == e.conv) && !convs.contains(&e.conv) {
                convs.push(e.conv.clone());
            }
        }
        drop(q);
        for conv in convs {
            if !s.actions_busy.borrow_mut().insert(conv.clone()) {
                continue;
            }
            let busy = Busy { s, conv };
            // Boxed: kept off the stack of the connection's task.
            Box::pin(self.flush_conversation(s, &busy.conv, force)).await?;
        }
        let q = load_actions(&s.store).await?;
        let next = q
            .entries
            .iter()
            .map(|e| e.due_ms.min(e.created_ms.saturating_add(MAX_ACTION_AGE_MS)))
            .min();
        // The connection's worker also drops quarantined bytes when due.
        let swept = match only {
            None => Box::pin(self.sweep_quarantine(s)).await?,
            Some(_) => None,
        };
        Ok(match (next, swept) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        })
    }

    /// Flush conversation `conv`'s entries in order. A read receipt never
    /// holds back what comes after it (receipts are best-effort; deletes,
    /// edits and reactions must not wait on them): one that is not due or
    /// fails is passed over (a failure rescheduled) and the flush goes on.
    /// The other entries keep their strict order: one that is not due or
    /// fails ends the flush (receipts behind it wait too).
    async fn flush_conversation(
        &self,
        s: &Session<B>,
        conv: &str,
        force: bool,
    ) -> Result<(), CoreError> {
        let mut passed: HashSet<u64> = HashSet::new();
        loop {
            let Some(e) = load_actions(&s.store)
                .await?
                .entries
                .iter()
                .find(|e| e.conv == conv && !passed.contains(&e.ts))
                .cloned()
            else {
                return Ok(());
            };
            let now = self.clock.now_ms();
            if now.saturating_sub(e.created_ms) >= MAX_ACTION_AGE_MS {
                self.give_up(s, &e).await?;
                continue;
            }
            let receipt = e.is_receipt();
            if !force && e.due_ms > now {
                if receipt {
                    passed.insert(e.ts);
                    continue;
                }
                return Ok(());
            }
            // Boxed: the send paths are a large future, kept off the
            // stack of the connection's task.
            let sent = Box::pin(s.sender.send_action(&e, now)).await;
            match sent {
                Ok(ActionSent::Cancelled) => self.done(s, &e).await?,
                Ok(ActionSent::Sent {
                    not_delivered,
                    delivered_any,
                    delivered,
                    sync,
                }) => {
                    // A transcript that failed (and none since) keeps the
                    // entry owed, as Desktop fails the job
                    // (`wrapWithSyncMessageSend` L83-97): its retry sends
                    // the transcript alone once every recipient has it.
                    let owed = sync.map_or(e.sync_owed, |ok| !ok) && !receipt;
                    if not_delivered.is_empty() && !owed {
                        self.done(s, &e).await?;
                    } else {
                        let pending = e.conv.starts_with("g:").then_some(not_delivered);
                        self.reschedule(s, &e, pending, delivered_any, &delivered, sync)
                            .await?;
                        return Ok(());
                    }
                }
                Err(f) if stops_flush(&f.error) => return Err(f.error),
                Err(f) if is_permanent(&f.error) || (receipt && receipt_gone(&f.error)) => {
                    self.give_up(s, &e).await?
                }
                Err(f) => {
                    self.reschedule(
                        s,
                        &e,
                        f.not_delivered,
                        f.delivered_any,
                        &f.delivered,
                        f.sync,
                    )
                    .await?;
                    if receipt {
                        passed.insert(e.ts);
                        continue;
                    }
                    return Ok(());
                }
            }
        }
    }

    /// `e` went out (or need not): it leaves the queue.
    async fn done(&self, s: &Session<B>, e: &ActionEntry) -> Result<(), CoreError> {
        let events = {
            let gate = s.receiver.commit_gate().lock().await;
            let changed = async {
                // The newest edit went: no "Not sent" for it any more.
                let events = match &e.kind {
                    ActionKind::Edit { target } => {
                        s.receiver
                            .set_own_edit_failed(&e.conv, target, e.ts, false)
                            .await?
                    }
                    _ => vec![],
                };
                change_actions(s, |q| q.remove(e.ts)).await?;
                Ok::<_, CoreError>(events)
            }
            .await;
            let events = self.or_end_uncommitted(s, changed)?;
            s.receiver.commit_held(&gate).await?;
            events
        };
        self.emit_all(&events);
        Ok(())
    }

    /// Move a damaged queue record aside (M3 ruling; caller holds the
    /// commit gate and commits; takes the persist lock): its bytes, exactly
    /// as stored, go to the first free of [`MAX_QUARANTINED`] quarantine
    /// keys, never rewritten or dropped, and the record goes, so an empty
    /// queue starts (the damaged entries were unsendable already); counted
    /// ([`Client::actions_quarantined`]). Damaged means a version this
    /// build knows (or no version tag) that does not decode. Nothing
    /// happens to a readable or absent record, nor to one of a version
    /// newer than this build ([`ActionQueue::is_newer`]: a newer build's,
    /// read after a downgrade): it stays exactly as it is and the error
    /// with it ([`NEWER_QUEUE`]; actions are refused, `send failed`), so a
    /// downgrade never loses its entries. With every slot taken the record
    /// stays and the error with it (fails closed the same way). The move
    /// is two writes: one that fails after the copy ends the session
    /// uncommitted.
    pub(super) async fn quarantine_actions(&self, s: &Session<B>) -> Result<(), CoreError> {
        let _p = s.receiver.persist_lock().lock().await;
        if s.receiver.is_wiped() {
            return Err(crate::receive::wiped_err());
        }
        match load_actions(&s.store).await {
            Err(CoreError::Decode(_)) => {}
            other => return other.map(|_| ()),
        }
        let Some(raw) = s
            .store
            .get_with(NS, K_ACTION_QUEUE, |b| {
                Ok(zeroize::Zeroizing::new(b.to_vec()))
            })
            .await?
        else {
            return Ok(());
        };
        if ActionQueue::is_newer(&raw) {
            return Err(CoreError::Decode(NEWER_QUEUE.into()));
        }
        // Slots whose bytes are due to go free up first.
        let now = self.clock.now_ms();
        self.sweep_quarantine_locked(s, now).await?;
        let mut slot = None;
        for i in 0..MAX_QUARANTINED {
            if s.store
                .get_with(NS, &quarantine_key(i), |_| Ok(()))
                .await?
                .is_none()
            {
                slot = Some(i);
                break;
            }
        }
        let Some(i) = slot else {
            return Err(CoreError::Decode(
                "action queue record: damaged, no quarantine slot left".into(),
            ));
        };
        s.store.put_encoded(NS, &quarantine_key(i), &raw).await?;
        let moved = async {
            s.store.put(NS, &quarantine_at_key(i), &now).await?;
            s.store.delete(NS, K_ACTION_QUEUE).await
        }
        .await;
        self.or_end_uncommitted(s, moved)?;
        let due = quarantine_ends(&raw, now);
        s.quarantine_due.set(Some(Some(
            s.quarantine_due.get().flatten().map_or(due, |d| d.min(due)),
        )));
        self.actions_quarantined
            .set(self.actions_quarantined.get().saturating_add(1));
        Ok(())
    }

    /// Drop the quarantined bytes that are due to go ([`quarantine_ends`];
    /// caller holds the persist lock and the commit gate, and commits):
    /// slot and time go together. A slot without a time (filled by an
    /// earlier build) gets the time now. Remembers when the next one is due
    /// ([`Session::quarantine_due`]) and returns that. A write that fails
    /// partway ends the session uncommitted.
    async fn sweep_quarantine_locked(
        &self,
        s: &Session<B>,
        now: u64,
    ) -> Result<Option<u64>, CoreError> {
        let mut next: Option<u64> = None;
        let swept = async {
            for i in 0..MAX_QUARANTINED {
                let Some(raw) = s
                    .store
                    .get_with(NS, &quarantine_key(i), |b| {
                        Ok(zeroize::Zeroizing::new(b.to_vec()))
                    })
                    .await?
                else {
                    continue;
                };
                let at = match s.store.get::<u64>(NS, &quarantine_at_key(i)).await {
                    Ok(Some(at)) => at,
                    Ok(None) | Err(CoreError::Decode(_)) => {
                        s.store.put(NS, &quarantine_at_key(i), &now).await?;
                        now
                    }
                    Err(e) => return Err(e),
                };
                let ends = quarantine_ends(&raw, at);
                if now >= ends {
                    s.store.delete(NS, &quarantine_key(i)).await?;
                    s.store.delete(NS, &quarantine_at_key(i)).await?;
                } else {
                    next = Some(next.map_or(ends, |n| n.min(ends)));
                }
            }
            Ok::<_, CoreError>(())
        }
        .await;
        self.or_end_uncommitted(s, swept)?;
        s.quarantine_due.set(Some(next));
        Ok(next)
    }

    /// [`Self::sweep_quarantine_locked`] when a slot may be due (or none is
    /// known yet), under the commit gate and the persist lock, committed.
    /// When the next one is due.
    async fn sweep_quarantine(&self, s: &Session<B>) -> Result<Option<u64>, CoreError> {
        let now = self.clock.now_ms();
        match s.quarantine_due.get() {
            Some(None) => return Ok(None),
            Some(Some(due)) if due > now => return Ok(Some(due)),
            _ => {}
        }
        let gate = s.receiver.commit_gate().lock().await;
        let next = {
            let _p = s.receiver.persist_lock().lock().await;
            if s.receiver.is_wiped() {
                return Err(crate::receive::wiped_err());
            }
            self.sweep_quarantine_locked(s, now).await?
        };
        s.receiver.commit_held(&gate).await?;
        Ok(next)
    }

    /// [`Self::quarantine_actions`] under the commit gate, committed; the
    /// queue read again.
    async fn quarantine_and_reload(&self, s: &Session<B>) -> Result<ActionQueue, CoreError> {
        let gate = s.receiver.commit_gate().lock().await;
        let moved = self.quarantine_actions(s).await;
        // Also on a refusal (no slot, a newer record): the sweep's writes
        // are committed, not left buffered (unless the session ended).
        if moved.is_ok() || !s.receiver.is_uncommitted() {
            s.receiver.commit_held(&gate).await?;
        }
        moved?;
        drop(gate);
        load_actions(&s.store).await
    }

    /// The N1 rule for a change of several buffered writes: on an error
    /// part of it may be written with no way to take it back, so the
    /// session ends uncommitted ([`Inner::end_uncommitted`]). On the
    /// connection's worker the loop's end tears it down; from a call
    /// (`after_queued`) the caller locks.
    fn or_end_uncommitted<T>(
        &self,
        s: &Session<B>,
        r: Result<T, CoreError>,
    ) -> Result<T, CoreError> {
        r.inspect_err(|_| self.end_uncommitted(s))
    }

    /// `e` failed: one more attempt, due after the backoff; a group send
    /// keeps only the members still owed (`not_delivered`) and adds who
    /// got it this time (`delivered`) to who had it; `sync`: whether its
    /// transcript went this time ([`ActionEntry::after_attempt`]).
    async fn reschedule(
        &self,
        s: &Session<B>,
        e: &ActionEntry,
        not_delivered: Option<Vec<Aci>>,
        delivered_any: bool,
        delivered: &[Aci],
        sync: Option<bool>,
    ) -> Result<(), CoreError> {
        let now = self.clock.now_ms();
        let gate = s.receiver.commit_gate().lock().await;
        change_actions(s, |q| {
            if let Some(x) = q.get_mut(e.ts) {
                let due = now.saturating_add(backoff_ms(x.attempts.saturating_add(2)));
                x.after_attempt(
                    due,
                    delivered_any,
                    delivered,
                    not_delivered.as_deref(),
                    sync,
                );
            }
        })
        .await?;
        s.receiver.commit_held(&gate).await
    }

    /// `e` gives up (module docs): its failed state, then it leaves the
    /// queue, in one commit; the events go to the sink.
    async fn give_up(&self, s: &Session<B>, e: &ActionEntry) -> Result<(), CoreError> {
        let events = {
            let _aci = s.receiver.aci_lock().lock().await;
            let gate = s.receiver.commit_gate().lock().await;
            let changed = async {
                let events = match &e.kind {
                    // Only while it is the newest version (signal-facts 6.4).
                    ActionKind::Edit { target } => {
                        s.receiver
                            .set_own_edit_failed(&e.conv, target, e.ts, true)
                            .await?
                    }
                    ActionKind::Delete { target, target_ts } => {
                        s.receiver
                            .set_own_delete_failed(&e.conv, target, Some(*target_ts))
                            .await?
                    }
                    ActionKind::Reaction {
                        target,
                        remove,
                        prev,
                        ..
                    } if *remove || !e.reached => {
                        s.receiver
                            .revert_own_reaction(
                                &e.conv,
                                target,
                                e.ts,
                                *remove,
                                prev.as_ref().map(|p| (p.emoji.as_str(), p.sent_ts)),
                            )
                            .await?
                    }
                    ActionKind::Reaction { .. } | ActionKind::Receipt { .. } => vec![],
                };
                change_actions(s, |q| {
                    q.remove(e.ts);
                    // A later reaction that replaced this one now replaces
                    // what this one replaced.
                    if let ActionKind::Reaction { target, prev, .. } = &e.kind
                        && (!e.reached)
                    {
                        for later in &mut q.entries {
                            if let ActionKind::Reaction {
                                target: t, prev: p, ..
                            } = &mut later.kind
                                && t == target
                                && p.as_ref().is_some_and(|p| p.sent_ts == e.ts)
                            {
                                *p = prev.clone();
                            }
                        }
                    }
                })
                .await?;
                Ok::<_, CoreError>(events)
            }
            .await;
            let events = self.or_end_uncommitted(s, changed)?;
            s.receiver.commit_held(&gate).await?;
            events
        };
        self.emit_all(&events);
        Ok(())
    }
}
