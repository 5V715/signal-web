// SPDX-License-Identifier: AGPL-3.0-only

//! Receiving message edits, following Signal Desktop 8.42.0-alpha.1
//! (`docs/protocol/signal-facts.md`, section 3).
//!
//! An edit (`Content.editMessage`, or `SyncMessage.Sent.editMessage` for our
//! own edits from the phone) names the target by the sent timestamp of the
//! target's *newest* version and applies only if:
//!
//! - the sender is the target's author (the target id is
//!   `<sender>.<timestamp>`, so a lookup by the sender cannot find another
//!   author's message) and the edit arrives in the target's conversation;
//! - the target is not deleted and has at most [`MAX_REVISIONS`] - 1
//!   earlier versions (Desktop has no receive-side limit; the vault needs a
//!   bound, so the edit that would exceed it is ignored);
//! - the edit's server time is within 48 h of the target's (the edit's
//!   received time when the envelope has no server time; never skipped;
//!   Note to Self is exempt);
//! - its timestamp is not already one of the message's (the original's or
//!   an earlier edit's);
//! - the inner `DataMessage` passes the new-message checks
//!   ([`Receiver::payload_inner`]) and has a body: the body is replaced,
//!   the attachments are *kept from the original* (Desktop ignores the
//!   edit's), and the disappearing timer is untouched;
//! - the target is not a voice message or a view-once message.
//!
//! The previous version (its timestamp, body and attachments) is pushed
//! onto [`Message::revisions`]; the edit's sent timestamp becomes
//! [`Message::edited_at`]. The message keeps its id and original timestamp.
//!
//! # Chained edits: the `editidx` namespace
//!
//! A second edit names the first edit's timestamp, which is not part of the
//! message id. `editidx` maps `<author>.<edit ts>` to the id of the edited
//! message, one entry per edit (at most [`MAX_REVISIONS`] per message). It is
//! written with the edit and removed with the message
//! ([`drop_edit_index`], called by the expiry sweep's removal).
//!
//! # Early edits
//!
//! An edit whose target is not stored yet is held in memory only, in
//! [`Receiver::held_edits`]: at most [`MAX_HELD_EDITS`], dropped after 48 h
//! of server time, a duplicate (author, target, edit timestamp) held once,
//! cleared with [`Receiver::clear_held_state`] (client teardown: lock,
//! logout, unlink; and a wipe). When the target is stored, the held edits
//! naming it are applied right after, as Desktop's second `modifyTargetMessage`
//! run does, each against the version the previous one produced (bounded by
//! [`REPLAY_LIMIT`]). Nothing about a held edit is persisted: held modifiers
//! (edits and deletes) are lost if the envelope's commit fails, the same as
//! on lock or reload.

use super::quote::drop_quote_index;
use super::*;
use crate::kept::message_view;
use crate::model::BodyRange;
use crate::model::{MAX_REVISIONS, Revision, VOICE_MESSAGE_FLAG};

/// `editidx`: `<author>.<edit ts>` -> id of the edited message.
pub(crate) const NS_EDITIDX: &str = "editidx";

const DAY_MS: u64 = 86_400_000;
/// Receive window of an edit and age limit of a held one (48 h).
const EDIT_WINDOW_MS: u64 = 2 * DAY_MS;
/// Held early edits (oldest dropped first).
pub(crate) const MAX_HELD_EDITS: usize = 128;
/// Held edits applied in a row to one message (Desktop `RECURSION_LIMIT`).
const REPLAY_LIMIT: usize = 15;

/// A validated edit, waiting for its target or about to be applied. No
/// `Debug`: it carries message content.
pub(super) struct HeldEdit {
    author: String,
    conv_id: String,
    target_ts: u64,
    edit_ts: u64,
    body: Zeroizing<String>,
    /// The edit's own body ranges (they replace the message's).
    ranges: Vec<BodyRange>,
    /// Whether the edit carries a quote at all: if not, the message loses
    /// its quote (Desktop: "quote can be removed but not modified"); the
    /// edit's own quote is never stored.
    has_quote: bool,
    /// The edit's server time (the received time when it has none).
    received_ms: u64,
}

impl HeldEdit {
    fn same_as(&self, o: &Self) -> bool {
        self.author == o.author
            && self.conv_id == o.conv_id
            && self.target_ts == o.target_ts
            && self.edit_ts == o.edit_ts
    }
}

pub(super) enum Outcome {
    /// No stored message carries the target timestamp.
    Missing,
    /// The edit does not apply; nothing was written.
    Dropped,
    Applied(Box<Message>),
}

/// The `editidx` key of an edit: `<author>.<edit ts>`.
fn edit_key(author: &str, ts: u64) -> String {
    format!("{author}.{ts}")
}

/// Most `editidx` entries of one message ([`Message::index_ts`] holds the
/// ones the history import indexes beyond its revisions; live messages have
/// at most [`MAX_REVISIONS`]).
pub(crate) const MAX_EDIT_INDEX: usize = 64;

/// The `editidx` keys of `m`'s edits: its revisions' timestamps,
/// `edited_at` and [`Message::index_ts`], except the one that is the
/// message id's own (the original, resolved through `msgidx`).
/// Deduplicated, in order.
pub(crate) fn edit_index_keys(m: &Message) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    for ts in m
        .revisions
        .iter()
        .map(|r| r.ts)
        .chain(m.edited_at)
        .chain(m.index_ts.iter().copied())
        .filter(|ts| *ts != m.ts)
    {
        let key = edit_key(&m.sender, ts);
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

/// Write the `editidx` entries of `m`'s edits (buffered), as live edits
/// do, so a later edit or delete naming one of their timestamps finds the
/// message. An entry that exists is kept. For a message written by the
/// history import.
pub(crate) async fn put_edit_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    for key in edit_index_keys(m) {
        store.put_if_absent(NS_EDITIDX, &key, &m.id).await?;
    }
    Ok(())
}

/// Delete the `editidx` entries of `m`'s edits ([`edit_index_keys`];
/// buffered, with the message's removal), only those that name `m`: an
/// entry another message of the author owns (the history import writes
/// put-if-absent, so two messages may name one timestamp) stays. One read
/// per key (the history import prefetches them).
pub(crate) async fn drop_edit_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    for key in edit_index_keys(m) {
        if store.get::<String>(NS_EDITIDX, &key).await?.as_deref() == Some(m.id.as_str()) {
            store.delete(NS_EDITIDX, &key).await?;
        }
    }
    Ok(())
}

impl<B: KvBackend + Clone> Receiver<B> {
    /// Held early edits (tests).
    #[cfg(test)]
    pub(crate) fn held_edit_count(&self) -> usize {
        self.held_edits.borrow().len()
    }

    /// Forget every held early edit, delete, reaction and read sync, the
    /// record of wiped media and the queued typing messages.
    pub(crate) fn clear_held_state(&self) {
        self.held_edits.borrow_mut().clear();
        self.typing_seen.borrow_mut().clear();
        self.call_ops.borrow_mut().clear();
        self.wiped_convs.borrow_mut().clear();
        self.cancelled_rings.borrow_mut().clear();
        self.held_deletes.borrow_mut().clear();
        self.held_reactions.borrow_mut().clear();
        self.held_adders.borrow_mut().clear();
        self.clear_held_reads();
        self.deleted_media.take();
    }

    /// Drop the held edits that name any version of `m` (it is being
    /// deleted: they would find a deleted message).
    pub(super) fn drop_held_edits_of(&self, m: &Message) {
        let mut stamps: Vec<u64> = std::iter::once(m.ts)
            .chain(m.edited_at)
            .chain(m.revisions.iter().map(|r| r.ts))
            .collect();
        let mut held = self.held_edits.borrow_mut();
        // Held edits chain: E3 names E2, E2 names E1, E1 names the message.
        // Everything reachable goes (a fixpoint over the held targets).
        loop {
            let before = stamps.len();
            for h in held.iter() {
                if h.author == m.sender
                    && h.conv_id == m.conv_id
                    && stamps.contains(&h.target_ts)
                    && !stamps.contains(&h.edit_ts)
                {
                    stamps.push(h.edit_ts);
                }
            }
            if stamps.len() == before {
                break;
            }
        }
        held.retain(|h| {
            !(h.author == m.sender && h.conv_id == m.conv_id && stamps.contains(&h.target_ts))
        });
    }

    /// A live edit from `d.sender`: its envelope timestamp is the edit's.
    pub(super) async fn on_edit(
        &self,
        d: &Decrypted,
        client_ts: u64,
        em: &mut sp::EditMessage,
    ) -> Result<Vec<Event>, CoreError> {
        // The inner message's own profile key is never used: wiped on drop.
        let _key = em.data_message.as_mut().and_then(take_profile_key);
        let out = self.on_edit_inner(d, client_ts, em).await;
        wipe_pointer_keys(em);
        out
    }

    async fn on_edit_inner(
        &self,
        d: &Decrypted,
        client_ts: u64,
        em: &sp::EditMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(dm) = em.data_message.as_ref() else {
            return Ok(vec![]);
        };
        if client_ts == 0 || dm.timestamp != Some(client_ts) {
            return Ok(vec![]);
        }
        let Some(target) = data_target(dm, || Some(Target::direct(d.sender.clone(), None))) else {
            return Ok(vec![]);
        };
        self.apply_edit(&target, &d.sender, em, d.received_ms).await
    }

    /// Our own edit, from a sent transcript (`Sent.timestamp` is the edit's
    /// sent timestamp). Only our own outgoing messages can match.
    pub(super) async fn on_sent_edit(
        &self,
        d: &Decrypted,
        sent: &mut sp::sync_message::Sent,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(mut em) = sent.edit_message.take() else {
            return Ok(vec![]);
        };
        let _key = em.data_message.as_mut().and_then(take_profile_key);
        let out = self.on_sent_edit_inner(d, sent, &em).await;
        wipe_pointer_keys(&mut em);
        sent.edit_message = Some(em);
        out
    }

    async fn on_sent_edit_inner(
        &self,
        d: &Decrypted,
        sent: &sp::sync_message::Sent,
        em: &sp::EditMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let (Some(dm), Some(ts)) = (em.data_message.as_ref(), sent.timestamp) else {
            return Ok(vec![]);
        };
        if ts == 0 || dm.timestamp != Some(ts) {
            return Ok(vec![]);
        }
        let dest = || {
            parse_service_id(
                sent.destination_service_id_binary.as_deref(),
                sent.destination_service_id.as_deref(),
            )
            .map(|dest| Target::direct(dest.service_id_string(), None))
        };
        let Some(target) = data_target(dm, dest) else {
            return Ok(vec![]);
        };
        let me = self.our_aci_str();
        self.apply_edit(&target, &me, em, d.received_ms).await
    }

    /// Apply `edit`, sent by `author` into `target_conv`, received at
    /// server time `received_ms`: [`Event::MessageUpdated`] for the edited
    /// message, plus one for every held edit it unblocks. An edit whose
    /// target is not stored is held; one that breaks a rule of the module
    /// docs changes nothing. The caller has checked that the inner
    /// message's timestamp is the edit's sent timestamp, and wipes the
    /// pointer keys in `edit`.
    pub(super) async fn apply_edit(
        &self,
        target_conv: &Target,
        author: &str,
        edit: &sp::EditMessage,
        received_ms: u64,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(e) = Self::held_edit(&target_conv.id, author, edit, received_ms) else {
            return Ok(vec![]);
        };
        match self.try_apply(&e).await? {
            Outcome::Missing => {
                self.hold(e);
                Ok(vec![])
            }
            Outcome::Dropped => Ok(vec![]),
            Outcome::Applied(m) => {
                let mut events = vec![self.updated_event(&m).await?];
                // A held delete naming this edit's timestamp (Desktop's
                // second `modifyTargetMessage` run matches the whole
                // timestamp set).
                events.extend(self.settle_held_delete_of(&m, received_ms).await?);
                events.extend(
                    self.settle_held_edits(
                        &m.sender,
                        &m.conv_id,
                        newest_ts(&m),
                        received_ms,
                        self.server_now.get(),
                    )
                    .await?,
                );
                // Replies that named this edit's timestamp before it was
                // known.
                events.extend(self.settle_replies(&m.sender, e.edit_ts).await?);
                events.extend(
                    self.settle_held_reactions_of(&m, self.server_now.get())
                        .await?,
                );
                super::delete::finalize_deleted(&mut events);
                Ok(events)
            }
        }
    }

    /// `edit` by `author` into the conversation `conv_id` as a validated
    /// [`HeldEdit`], or `None` when it is malformed (no target or sent
    /// timestamp, view-once, or a body that a new message could not have).
    pub(super) fn held_edit(
        conv_id: &str,
        author: &str,
        edit: &sp::EditMessage,
        received_ms: u64,
    ) -> Option<HeldEdit> {
        let target_ts = edit.target_sent_timestamp.filter(|t| *t > 0)?;
        let dm = edit.data_message.as_ref()?;
        let edit_ts = dm.timestamp.filter(|t| *t > 0)?;
        if dm.is_view_once == Some(true) {
            return None;
        }
        // Same validation as a new message; its attachments are not used.
        let (body, _) = Self::payload_inner(dm, edit_ts)?;
        if body.is_empty() {
            return None;
        }
        Some(HeldEdit {
            author: author.to_owned(),
            conv_id: conv_id.to_owned(),
            target_ts,
            edit_ts,
            body: Zeroizing::new(body),
            ranges: super::quote::body_ranges(dm),
            has_quote: dm.quote.is_some(),
            received_ms,
        })
    }

    pub(super) async fn updated_event(&self, m: &Message) -> Result<Event, CoreError> {
        Ok(Event::MessageUpdated {
            message: message_view(&self.store, Some(&self.our_aci_str()), m).await?,
        })
    }

    /// Find the target of `e` and apply it, writing once (the `editidx`
    /// entry first, the record last, so a retry after a failed write
    /// starts clean).
    pub(super) async fn try_apply(&self, e: &HeldEdit) -> Result<Outcome, CoreError> {
        let id = format!("{}.{}", e.author, e.target_ts);
        let mut msg = match self.store.get::<String>(NS_MSGIDX, &id).await? {
            Some(conv) => {
                let Some(m) = get_message(&self.store, &conv, &id).await? else {
                    return Ok(Outcome::Dropped);
                };
                // The newest version's timestamp is the target; this one
                // names the original of an edited message.
                if m.edited_at.is_some() {
                    return Ok(Outcome::Dropped);
                }
                m
            }
            None => {
                let Some(orig) = self.store.get::<String>(NS_EDITIDX, &id).await? else {
                    return Ok(Outcome::Missing);
                };
                let Some(conv) = self.store.get::<String>(NS_MSGIDX, &orig).await? else {
                    return Ok(Outcome::Dropped);
                };
                let Some(m) = get_message(&self.store, &conv, &orig).await? else {
                    return Ok(Outcome::Dropped);
                };
                if m.sender != e.author || m.edited_at != Some(e.target_ts) {
                    return Ok(Outcome::Dropped);
                }
                m
            }
        };
        // A call line is never edited (plan R4).
        if msg.conv_id != e.conv_id || msg.deleted || msg.call.is_some() || msg.sender != e.author {
            return Ok(Outcome::Dropped);
        }
        let note_to_self = msg.conv_id == self.our_aci_str();
        let server_ts = if msg.received_ts > 0 {
            msg.received_ts
        } else {
            msg.ts
        };
        if !note_to_self && e.received_ms.abs_diff(server_ts) > EDIT_WINDOW_MS {
            return Ok(Outcome::Dropped);
        }
        let known = e.edit_ts == msg.ts
            || msg.edited_at == Some(e.edit_ts)
            || msg.revisions.iter().any(|r| r.ts == e.edit_ts)
            || msg.index_ts.contains(&e.edit_ts);
        if known
            || msg.revisions.len() >= MAX_REVISIONS
            || msg.body.len() > MAX_BODY_BYTES
            || msg.attachments.len() > MAX_ATTACHMENTS_PER_MESSAGE
            || msg
                .attachments
                .iter()
                .any(|a| a.flags & VOICE_MESSAGE_FLAG != 0)
            || is_view_once_body(&msg.body)
        {
            return Ok(Outcome::Dropped);
        }
        // The edit's timestamp must not be another message's id, or the
        // edit index of another message.
        let new_key = edit_key(&e.author, e.edit_ts);
        if self
            .store
            .get::<String>(NS_MSGIDX, &new_key)
            .await?
            .is_some()
        {
            return Ok(Outcome::Dropped);
        }
        if let Some(owner) = self.store.get::<String>(NS_EDITIDX, &new_key).await?
            && owner != msg.id
        {
            return Ok(Outcome::Dropped);
        }
        let previous = Revision {
            ts: newest_ts(&msg),
            body: std::mem::replace(&mut msg.body, String::clone(&e.body)),
            // Revisions keep no audio metadata (the `V9` record has it
            // only for the current attachments, which edits keep).
            attachments: msg
                .attachments
                .iter()
                .cloned()
                .map(|mut a| {
                    a.audio = None;
                    a
                })
                .collect(),
            // Its own ranges go with it (Desktop's `editHistory`).
            ranges: std::mem::take(&mut msg.ranges),
        };
        // The first revision is the original, whose timestamp is the id's
        // (for a live message; an imported one may have lost its oldest).
        msg.revisions.push(previous);
        // The old ranges belong to the old body: they never apply to the new
        // one; the edit's own ranges replace them.
        msg.ranges = e.ranges.clone();
        // The index entry of a dropped quote goes after the message write
        // (as `update_outgoing_group`): a failed write leaves the copy
        // indexed, so a later delete of its original still finds it.
        let indexed = (!e.has_quote && msg.quote.is_some()).then(|| msg.clone());
        if indexed.is_some() {
            if let Some(q) = msg.quote.as_mut() {
                q.text.zeroize();
            }
            msg.quote = None;
        }
        msg.edited_at = Some(e.edit_ts);
        // A newer version supersedes an edit of ours that gave up (ours from
        // this device or from the phone).
        msg.edit_failed = None;
        msg.index_ts.retain(|t| *t != e.edit_ts);
        self.store.put(NS_EDITIDX, &new_key, &msg.id).await?;
        put_message(&self.store, &msg).await?;
        if let Some(mut old) = indexed {
            drop_quote_index(&self.store, &old).await?;
            if let Some(q) = old.quote.as_mut() {
                q.text.zeroize();
            }
        }
        Ok(Outcome::Applied(Box::new(msg)))
    }

    fn hold(&self, e: HeldEdit) {
        let mut held = self.held_edits.borrow_mut();
        held.retain(|h| e.received_ms.saturating_sub(h.received_ms) <= EDIT_WINDOW_MS);
        if held.iter().any(|h| h.same_as(&e)) {
            return;
        }
        if held.len() >= MAX_HELD_EDITS {
            held.remove(0);
        }
        held.push(e);
    }

    /// The oldest held edit naming `target_ts` of `author` in `conv_id`
    /// (removed), after dropping the ones older than 48 h at `now_ms`.
    fn take_held(
        &self,
        author: &str,
        conv_id: &str,
        target_ts: u64,
        now_ms: u64,
    ) -> Option<HeldEdit> {
        let mut held = self.held_edits.borrow_mut();
        held.retain(|h| now_ms.saturating_sub(h.received_ms) <= EDIT_WINDOW_MS);
        let i = held
            .iter()
            .position(|h| h.author == author && h.conv_id == conv_id && h.target_ts == target_ts)?;
        Some(held.remove(i))
    }

    /// Apply the held edits that name the newest version (`newest`) of
    /// `author`'s message in `conv_id`, one after the other; `now_ms` is
    /// server time. Their validation happens now, as in Desktop. The held
    /// reactions of each version replay by `server_now`, the expiry clock
    /// of the caller (the live envelope's or the import's).
    pub(super) async fn settle_held_edits(
        &self,
        author: &str,
        conv_id: &str,
        mut newest: u64,
        now_ms: u64,
        server_now: Option<u64>,
    ) -> Result<Vec<Event>, CoreError> {
        let mut events = vec![];
        // Timestamps of the edits applied here: replies naming them are
        // settled once the held deletes have run (a deleted message copies
        // nothing).
        let mut applied: Vec<u64> = vec![];
        for _ in 0..REPLAY_LIMIT {
            if self.held_edits.borrow().is_empty() {
                break;
            }
            let Some(e) = self.take_held(author, conv_id, newest, now_ms) else {
                break;
            };
            if let Outcome::Applied(m) = self.try_apply(&e).await? {
                events.push(self.updated_event(&m).await?);
                applied.push(e.edit_ts);
                let deleted = self.settle_held_delete_of(&m, now_ms).await?;
                if !deleted.is_empty() {
                    events.extend(deleted);
                    break;
                }
                events.extend(self.settle_held_reactions_of(&m, server_now).await?);
                newest = newest_ts(&m);
            }
        }
        for ts in applied {
            events.extend(self.settle_replies(author, ts).await?);
        }
        Ok(events)
    }
}

/// The sent timestamp of `m`'s newest version.
fn newest_ts(m: &Message) -> u64 {
    m.edited_at.unwrap_or(m.ts)
}

/// A view-once message's body ends in the marker (Desktop refuses to edit
/// them).
/// The stored body of a view-once message (its marker, alone or after a
/// line of text).
pub(crate) fn is_view_once_body(body: &str) -> bool {
    body.strip_suffix(VIEW_ONCE_MARKER)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('\n'))
}

fn wipe_pointer_keys(em: &mut sp::EditMessage) {
    if let Some(dm) = em.data_message.as_mut() {
        for p in &mut dm.attachments {
            if let Some(k) = p.key.as_mut() {
                k.zeroize();
            }
        }
    }
}
