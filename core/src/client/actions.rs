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
//! 1. the action is applied locally exactly as the same action from our
//!    other device: the transcript it will send
//!    ([`crate::send::Sender::own_transcript`]) goes through the receive
//!    path's sent-sync handling ([`Receiver::apply_own_sent`]), so a delete
//!    wipes at once (not on the server's answer), an edit becomes the new
//!    version, a reaction replaces ours;
//! 2. an entry with references only is queued (`client/action-queue`).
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
//! members still owed. No lock is held while a send runs; queue changes
//! are made under the commit gate and the persist lock and committed at
//! once.
//!
//! An entry gives up when it is a day old ([`MAX_ACTION_AGE_MS`], local
//! clock) or the send is refused for good (C3, unknown group): an edit
//! leaves the message `Failed` ("Not sent"), a delete leaves the tombstone
//! `Failed` (Desktop's `deletedForEveryoneFailed`: "Retry Delete for
//! Everyone", which [`Client::send_delete`] on that tombstone does), a
//! reaction that reached nobody, or any removal, falls back to our
//! reaction before it (Desktop's `markOutgoingReactionFailed`). A reaction
//! or edit whose target was deleted, expired or removed meanwhile is
//! dropped without a send.
//!
//! The queue lives only in the vault: a lock keeps it (and the local
//! effects), a reset wipes it with everything else.

use super::*;
use crate::model::{MAX_REVISIONS, Message, MessageStatus};
use crate::send::action::{ActionSent, EditInput, newest_ts};
use crate::send::queue::{
    ActionEntry, ActionKind, ActionQueue, MAX_ACTION_AGE_MS, PrevReaction, backoff_ms,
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

/// Every text [`action_error_text`] can give (the wasm API rejects with
/// exactly these).
pub const ACTION_ERRORS: [&str; 14] = [
    ERR_BAD_TARGET,
    ERR_NOT_OWN,
    ERR_TOO_OLD,
    ERR_TOO_MANY_EDITS,
    ERR_NOT_EDITABLE,
    ERR_NOTE_TO_SELF,
    ERR_BAD_EMOJI,
    ERR_NO_REACTION,
    ERR_QUEUE_FULL,
    ERR_BAD_MENTION,
    "empty message",
    "message body too long",
    "locked",
    "send failed",
];

/// The UI's text for a failed action: one of [`ACTION_ERRORS`] (`locked`
/// for a locked, unlinked or wiped client; `send failed` for anything
/// else, a storage failure), never anything taken from the error beyond
/// picking one of them.
pub fn action_error_text(e: &CoreError) -> &'static str {
    match e {
        CoreError::Protocol(m) => match ACTION_ERRORS[..12].iter().find(|t| **t == m) {
            Some(t) => t,
            None if m == "not linked" => "locked",
            None => "send failed",
        },
        CoreError::Storage(m) if m == "locked" || m == "store wiped (unlinked)" => "locked",
        CoreError::AuthFailed(_) => "locked",
        _ => "send failed",
    }
}

/// Key of the queue record in the `client` namespace.
const K_ACTIONS: &str = "action-queue";
/// Longest message id an action may name (ours are `<aci>.<ts>`).
const MAX_TARGET_ID: usize = 128;
/// Desktop's `DAY` (edit and delete windows).
const DAY_MS: u64 = 86_400_000;
/// The action worker looks again at least this often while entries wait
/// on a conversation another flush holds, or after a storage failure.
const ACTION_RECHECK_MS: u64 = 5_000;

/// The queued actions; an unreadable record counts as empty (as the read
/// sync queue: a damaged record must not wedge every later action).
async fn load_actions<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<ActionQueue, CoreError> {
    match store.get_with(NS, K_ACTIONS, ActionQueue::decode).await {
        Ok(q) => Ok(q.unwrap_or_default()),
        Err(CoreError::Decode(_)) => Ok(ActionQueue::default()),
        Err(e) => Err(e),
    }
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
        s.store.delete(NS, K_ACTIONS).await?;
    } else {
        s.store.put_encoded(NS, K_ACTIONS, &q.encode()?).await?;
    }
    Ok(out)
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
    /// target, our own `Failed` message, an author that is not an ACI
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
        crate::send::check_text(text)?;
        self.act(msg_id, Request::Edit { text, mentions }).await
    }

    /// Delete our message `msg_id` for everyone (signal-facts 6.5): refused
    /// when it is not ours, in Note to Self, more than 24 h old (no grace;
    /// `too old`) or deleted already (`bad target`); a tombstone whose
    /// delete failed is sent again (Desktop's "Retry Delete for
    /// Everyone"). The wipe is local and committed before the send. Module
    /// docs for the rest.
    pub async fn send_delete(&self, msg_id: &str) -> Result<String, CoreError> {
        self.act(msg_id, Request::Delete).await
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
            let _aci = session.receiver.aci_lock().lock().await;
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
            if crate::send::compose::expired(&target, server_now) {
                return Err(perr(ERR_BAD_TARGET));
            }
            let me = session.account.aci.service_id_string();
            let (kind, ranges) = self.rules(&session, &target, &me, &req, now).await?;
            if !load_actions(&session.store).await?.has_room() {
                return Err(perr(ERR_QUEUE_FULL));
            }
            let ts = session.sender.next_ts(now);
            let retried_delete = matches!(kind, ActionKind::Delete { .. }) && target.deleted;
            let entry = ActionEntry {
                conv: target.conv_id.clone(),
                ts,
                kind,
                created_ms: now,
                attempts: 0,
                due_ms: 0,
                pending: None,
                reached: false,
            };
            let mut events = vec![];
            if !retried_delete {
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
                events = session
                    .receiver
                    .apply_own_sent(sent, server_now.unwrap_or(now))
                    .await?;
                if events.is_empty() {
                    // The receive rules did not apply it (a voice or
                    // view-once message, a full reaction list): nothing
                    // is queued; nothing was written but a dedupe entry.
                    return Err(perr(match req {
                        Request::Edit { .. } => ERR_NOT_EDITABLE,
                        _ => ERR_BAD_TARGET,
                    }));
                }
            }
            if matches!(req, Request::Delete) {
                // In flight: the tombstone does not read as a failed delete.
                events.extend(
                    session
                        .receiver
                        .set_own_status(&target.conv_id, &target.id, MessageStatus::Sent)
                        .await?,
                );
            }
            let conv = entry.conv.clone();
            if !change_actions(&session, |q| q.push(entry)).await? {
                return Err(perr(ERR_QUEUE_FULL));
            }
            session.receiver.commit_held(&gate).await?;
            (conv, ts, events)
        };
        self.inner.emit_all(&events);
        // Sent now if it can be; no lock is held.
        let _ = self.inner.flush_actions(&session, Some(&conv), false).await;
        self.inner.action_wake.bump();
        let queued = load_actions(&session.store).await?.get(ts).is_some();
        Ok(serde_json::json!({ "status": if queued { "queued" } else { "sent" } }).to_string())
    }

    /// The rules of `req` on `target` (module docs of each request): the
    /// entry's kind and, for an edit, the new body's ranges. Reads only.
    async fn rules(
        &self,
        session: &Session<B>,
        target: &Message,
        me: &str,
        req: &Request<'_>,
        now: u64,
    ) -> Result<(ActionKind, Vec<BodyRange>), CoreError> {
        let ours = target.outgoing && target.sender == me;
        let note_to_self = target.conv_id == me;
        let bad = || perr(ERR_BAD_TARGET);
        match *req {
            Request::Reaction { emoji, remove } => {
                // Desktop's `canReact` (= `canReply`).
                if target.deleted
                    || (target.outgoing && target.status == MessageStatus::Failed)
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
            Request::Edit { text, mentions } => {
                // Desktop's `canEditMessage` and `isWithinMaxEdits`.
                if target.deleted {
                    return Err(bad());
                }
                if !ours {
                    return Err(perr(ERR_NOT_OWN));
                }
                if target.body.is_empty()
                    || (target.status == MessageStatus::Failed && target.edited_at.is_none())
                {
                    return Err(perr(ERR_NOT_EDITABLE));
                }
                // `isMoreRecentThan(sent_at, DAY)`, Note to Self exempt.
                if !note_to_self && target.ts.saturating_add(DAY_MS) <= now {
                    return Err(perr(ERR_TOO_OLD));
                }
                if target.revisions.len() >= MAX_REVISIONS {
                    return Err(perr(ERR_TOO_MANY_EDITS));
                }
                let ranges = mention_ranges(session, &target.conv_id, text, mentions).await?;
                Ok((
                    ActionKind::Edit {
                        target: target.id.clone(),
                    },
                    ranges,
                ))
            }
            Request::Delete => {
                // Desktop's `canSendDeleteForEveryone`, and
                // `canRetrySendDeleteForEveryone` for a failed one.
                let failed_delete = target.deleted && target.status == MessageStatus::Failed;
                if target.deleted && !(ours && failed_delete) {
                    return Err(bad());
                }
                if !ours {
                    return Err(perr(ERR_NOT_OWN));
                }
                if note_to_self {
                    return Err(perr(ERR_NOTE_TO_SELF));
                }
                // `abs(now - sent_at) > DAY` (no grace on send).
                if now.abs_diff(target.ts) > DAY_MS {
                    return Err(perr(ERR_TOO_OLD));
                }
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
        let q = load_actions(&s.store).await?;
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
            self.flush_conversation(s, &busy.conv, force).await?;
        }
        let q = load_actions(&s.store).await?;
        Ok(q.entries
            .iter()
            .map(|e| e.due_ms.min(e.created_ms.saturating_add(MAX_ACTION_AGE_MS)))
            .min())
    }

    async fn flush_conversation(
        &self,
        s: &Session<B>,
        conv: &str,
        force: bool,
    ) -> Result<(), CoreError> {
        loop {
            let Some(e) = load_actions(&s.store)
                .await?
                .entries
                .iter()
                .find(|e| e.conv == conv)
                .cloned()
            else {
                return Ok(());
            };
            let now = self.clock.now_ms();
            if now.saturating_sub(e.created_ms) >= MAX_ACTION_AGE_MS {
                self.give_up(s, &e).await?;
                continue;
            }
            if !force && e.due_ms > now {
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
                    ..
                }) => {
                    if not_delivered.is_empty() {
                        self.done(s, &e).await?;
                    } else {
                        self.reschedule(s, &e, Some(not_delivered), delivered_any)
                            .await?;
                        return Ok(());
                    }
                }
                Err(f) if stops_flush(&f.error) => return Err(f.error),
                Err(f) if is_permanent(&f.error) => self.give_up(s, &e).await?,
                Err(f) => {
                    self.reschedule(s, &e, f.not_delivered, f.delivered_any)
                        .await?;
                    return Ok(());
                }
            }
        }
    }

    /// `e` went out (or need not): it leaves the queue.
    async fn done(&self, s: &Session<B>, e: &ActionEntry) -> Result<(), CoreError> {
        let gate = s.receiver.commit_gate().lock().await;
        change_actions(s, |q| q.remove(e.ts)).await?;
        s.receiver.commit_held(&gate).await
    }

    /// `e` failed: one more attempt, due after the backoff; a group send
    /// keeps only the members still owed (`not_delivered`).
    async fn reschedule(
        &self,
        s: &Session<B>,
        e: &ActionEntry,
        not_delivered: Option<Vec<Aci>>,
        delivered_any: bool,
    ) -> Result<(), CoreError> {
        let now = self.clock.now_ms();
        let gate = s.receiver.commit_gate().lock().await;
        change_actions(s, |q| {
            if let Some(x) = q.get_mut(e.ts) {
                x.attempts = x.attempts.saturating_add(1);
                x.due_ms = now.saturating_add(backoff_ms(x.attempts.saturating_add(1)));
                x.reached |= delivered_any;
                if let Some(nd) = not_delivered {
                    x.pending = Some(
                        nd.iter()
                            .map(|a| uuid::Uuid::from(*a).into_bytes())
                            .collect(),
                    );
                }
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
            let events = match &e.kind {
                ActionKind::Edit { target } | ActionKind::Delete { target, .. } => {
                    s.receiver
                        .set_own_status(&e.conv, target, MessageStatus::Failed)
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
                ActionKind::Reaction { .. } => vec![],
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
            s.receiver.commit_held(&gate).await?;
            events
        };
        self.emit_all(&events);
        Ok(())
    }
}
