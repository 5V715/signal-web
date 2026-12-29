// SPDX-License-Identifier: AGPL-3.0-only

//! Receiving deletes for everyone, following Signal Desktop 8.42.0-alpha.1
//! (`docs/protocol/signal-facts.md`, section 3).
//!
//! A delete (`DataMessage.delete`, or the same in `SyncMessage.Sent.message`
//! for our own deletes from the phone) names the target by a sent timestamp
//! (the original's or any edit's) and applies only if:
//!
//! - the sender is the target's author (the target id is
//!   `<sender>.<timestamp>`, so a lookup by the sender cannot find another
//!   author's message; a transcript delete is by us, so it can only find
//!   our own messages);
//! - the delete arrives in the target's own conversation (stricter than
//!   Desktop, which compares author and timestamp only);
//! - the target is not already deleted (a second delete changes nothing)
//!   and not in Note to Self;
//! - the envelope has a server timestamp (else it is dropped, as Desktop's
//!   `strictAssert`) within 48 h of the target's.
//!
//! The target becomes a tombstone ([`Message::deleted`]): the `editidx`
//! entries, kept media (index entry, chunks, keep-queue entry) and media
//! index entries go, and body, quote, ranges, reactions (reactor and emoji
//! zeroized, facts 5.5), attachments, revisions, `edited_at` and
//! `not_kept` are cleared (content zeroized). The record, its `msgidx`
//! entry, the delivery state and the **expiry fields and entry stay**, as in
//! Desktop: the tombstone disappears on schedule. Written in one buffered
//! batch under the persist lock; the caller commits. A client cache of the
//! wiped media is told through [`Receiver::take_deleted_media`].
//!
//! # Early deletes
//!
//! A delete whose target is not stored yet is held in memory only, in
//! [`Receiver::held_deletes`]: at most [`MAX_HELD_DELETES`] (oldest dropped
//! first), dropped after 48 h of server time, a duplicate (author,
//! conversation, target timestamp) held once, cleared with
//! [`Receiver::clear_held_state`] and on a wipe. When the target is stored,
//! the held delete naming it is applied right after, **before** the held
//! edits, as Desktop's `modifyTargetMessage` does, and it is validated
//! then. Its `MessageAdded` carries the tombstone, never the content. A
//! held delete that names an *edit's* timestamp is applied when that edit
//! is (live, transcript or held), and the held edits of the deleted message
//! are dropped. Held modifiers are lost if the envelope's commit fails, the
//! same as on lock or reload.

use super::edit::{NS_EDITIDX, drop_edit_index};
use super::quote::{clear_quotes_of, drop_quote_index};
use super::*;
use crate::backup::import::{Settled, StoredRef};

const DAY_MS: u64 = 86_400_000;
/// Receive window of a delete and age limit of a held one (48 h).
const DELETE_WINDOW_MS: u64 = 2 * DAY_MS;
/// Held early deletes (oldest dropped first).
pub(crate) const MAX_HELD_DELETES: usize = 128;

/// A delete waiting for its target. Carries no message content.
pub(super) struct HeldDelete {
    author: String,
    conv_id: String,
    target_ts: u64,
    /// The delete's server time.
    received_ms: u64,
}

impl HeldDelete {
    fn same_as(&self, o: &Self) -> bool {
        self.author == o.author && self.conv_id == o.conv_id && self.target_ts == o.target_ts
    }
}

/// What deletes wiped since the last [`Receiver::take_deleted_media`]: the
/// client evicts the chunks from the vault cache and drops the decrypted
/// attachments of the messages.
#[derive(Default)]
pub(crate) struct DeletedMedia {
    /// `kept` keys of deleted chunks.
    pub chunks: Vec<String>,
    /// Ids of the tombstoned messages.
    pub messages: Vec<String>,
}

/// The delete rules on a found target: the author's own message in the
/// delete's conversation, not already deleted, not in Note to Self.
fn deletable(msg: &Message, author: &str, conv_id: &str, our_aci: &str) -> bool {
    msg.conv_id == conv_id && msg.sender == author && !msg.deleted && msg.conv_id != our_aci
}

/// The rules for an archive tombstone on a found target: the author's own
/// message in the item's conversation, not already deleted. Unlike a live
/// delete ([`deletable`], which refuses Note to Self as Desktop does), Note
/// to Self is allowed: the archive comes from our own phone, which deleted
/// our own note.
pub(crate) fn deletable_by_import(msg: &Message, author: &str, conv_id: &str) -> bool {
    msg.conv_id == conv_id && msg.sender == author && !msg.deleted
}

/// Tombstone the stored messages `targets` name ([`StoredRef`]), by
/// the live delete's rules but without the receive window (buffered; the
/// caller holds the persist lock and commits). `before` sees each message
/// before it is wiped. What was wiped is added to `out`. Returns the
/// conversations changed.
pub(crate) async fn tombstone_targets<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    targets: &[StoredRef],
    chunk: usize,
    before: &mut dyn FnMut(&Message),
    out: &mut DeletedMedia,
    cleared: &mut Vec<Message>,
) -> Result<Vec<String>, CoreError> {
    let mut changed = vec![];
    for t in targets {
        let Located::Found(mut msg) = locate_target(store, &t.author, t.ts).await? else {
            continue;
        };
        if !deletable_by_import(&msg, &t.author, &t.conv_id) {
            continue;
        }
        before(&msg);
        wipe_to_tombstone(store, &mut msg, chunk, &mut out.chunks, cleared).await?;
        out.messages.push(msg.id.clone());
        changed.push(msg.conv_id.clone());
    }
    Ok(changed)
}

/// What [`locate_target`] found.
pub(crate) enum Located {
    /// No stored message carries the timestamp.
    Missing,
    /// A stored index entry without a usable message, or one naming a
    /// timestamp that is not the message's or an edit's.
    Dropped,
    Found(Box<Message>),
}

/// The stored message of `author` named by the sent timestamp `ts`: by id,
/// else through the `editidx` entry of an edit's timestamp.
pub(crate) async fn locate_target<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    author: &str,
    ts: u64,
) -> Result<Located, CoreError> {
    let id = format!("{author}.{ts}");
    let msg = match store.get::<String>(NS_MSGIDX, &id).await? {
        Some(conv) => {
            let Some(m) = get_message(store, &conv, &id).await? else {
                return Ok(Located::Dropped);
            };
            m
        }
        None => {
            // An edit's timestamp.
            let Some(orig) = store.get::<String>(NS_EDITIDX, &id).await? else {
                return Ok(Located::Missing);
            };
            let Some(conv) = store.get::<String>(NS_MSGIDX, &orig).await? else {
                return Ok(Located::Dropped);
            };
            let Some(m) = get_message(store, &conv, &orig).await? else {
                return Ok(Located::Dropped);
            };
            let named = m.edited_at == Some(ts)
                || m.revisions.iter().any(|r| r.ts == ts)
                || m.index_ts.contains(&ts);
            if !named {
                return Ok(Located::Dropped);
            }
            m
        }
    };
    // A call line is never a target (no reaction, delete, quote or
    // tombstone: plan R4). Dropped, not held: nothing will ever match.
    if msg.call.is_some() {
        return Ok(Located::Dropped);
    }
    Ok(Located::Found(Box::new(msg)))
}

/// Turn `msg` into a tombstone (buffered): the `editidx` entries, kept
/// media (index entry, chunks, keep-queue entry) and media index entries
/// go; body (zeroized), quote (its text zeroized), body ranges, reactions,
/// attachments, revisions, `edited_at` and `not_kept` are cleared; `deleted`
/// is set and the record written. The record's other fields, its `msgidx`
/// entry and the expiry entry stay. Deleted kept chunk
/// keys are added to `evict`. The replies quoting it lose the content
/// they copied ([`clear_quotes_of`]); they are added to `cleared` (a
/// `MessageUpdated` each after the commit). The caller holds the persist
/// lock and has checked the rules (author, conversation, not already
/// deleted).
pub(crate) async fn wipe_to_tombstone<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    msg: &mut Message,
    chunk: usize,
    evict: &mut Vec<String>,
    cleared: &mut Vec<Message>,
) -> Result<(), CoreError> {
    // The replies' copies first, while every timestamp is still known.
    cleared.extend(clear_quotes_of(store, msg).await?);
    // The edit index first, while the edit timestamps are still known.
    drop_edit_index(store, msg).await?;
    // The quote's index entry, while the quote is still known.
    drop_quote_index(store, msg).await?;
    expiry::wipe_kept(store, msg, chunk, evict).await?;
    media::delete_for_message(store, msg).await?;
    msg.body.zeroize();
    for r in &mut msg.revisions {
        r.body.zeroize();
    }
    msg.revisions.clear();
    if let Some(q) = msg.quote.as_mut() {
        super::quote::wipe_quote(q);
    }
    msg.quote = None;
    msg.ranges.clear();
    for r in &mut msg.reactions {
        r.reactor.zeroize();
        r.emoji.zeroize();
    }
    msg.reactions.clear();
    msg.attachments.clear();
    msg.edited_at = None;
    msg.index_ts.clear();
    msg.not_kept = None;
    msg.edit_failed = None;
    msg.deleted = true;
    put_message(store, msg).await
}

enum Outcome {
    /// No stored message carries the target timestamp.
    Missing,
    /// The delete does not apply (or already did); nothing was written.
    Dropped,
    /// The tombstone, and the replies whose copied quote of it was wiped.
    Applied(Box<Message>, Vec<Message>),
}

impl<B: KvBackend + Clone> Receiver<B> {
    /// Held early deletes (tests).
    #[cfg(test)]
    pub(crate) fn held_delete_count(&self) -> usize {
        self.held_deletes.borrow().len()
    }

    /// Delete as [`Self::apply_delete`] does under the persist lock, then
    /// commit (tests: a delete landing while the client works).
    #[cfg(test)]
    pub(crate) async fn delete_for_test(
        &self,
        conv: &str,
        author: &str,
        target_ts: u64,
        now_ms: u64,
        chunk: usize,
    ) -> Result<Vec<Event>, CoreError> {
        self.kept_chunk.set(chunk);
        let events = {
            let _p = self.persist_lock.lock().await;
            let t = Target::direct(conv.to_owned(), None);
            self.apply_delete(&t, author, target_ts, now_ms).await?
        };
        self.commit().await?;
        Ok(events)
    }

    /// The client's kept chunk size, for the chunks a delete wipes.
    pub(crate) fn set_kept_chunk(&self, chunk: usize) {
        self.kept_chunk.set(chunk);
    }

    /// What deletes wiped since the last call (the record is cleared). Call
    /// after the envelopes' commit.
    pub(crate) fn take_deleted_media(&self) -> DeletedMedia {
        self.deleted_media.take()
    }

    /// A live delete from `d.sender`.
    pub(super) async fn on_delete(
        &self,
        d: &Decrypted,
        client_ts: u64,
        mut dm: sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        // Nothing is stored from it; this also wipes any pointer key.
        let _ = Self::payload(&mut dm, client_ts);
        let Some(target_ts) = dm
            .delete
            .as_ref()
            .and_then(|del| del.target_sent_timestamp)
            .filter(|t| *t > 0)
        else {
            return Ok(vec![]);
        };
        // Desktop asserts a server timestamp.
        if !d.has_server_ts {
            return Ok(vec![]);
        }
        let Some(target) = data_target(&dm, || Some(Target::direct(d.sender.clone(), None))) else {
            return Ok(vec![]);
        };
        self.apply_delete(&target, &d.sender, target_ts, d.received_ms)
            .await
    }

    /// Our own delete, from a sent transcript. Only our own outgoing
    /// messages can match.
    pub(super) async fn on_sent_delete(
        &self,
        d: &Decrypted,
        sent: &mut sp::sync_message::Sent,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(mut dm) = sent.message.take() else {
            return Ok(vec![]);
        };
        let _ = Self::payload(&mut dm, sent.timestamp.unwrap_or(0));
        let Some(target_ts) = dm
            .delete
            .as_ref()
            .and_then(|del| del.target_sent_timestamp)
            .filter(|t| *t > 0)
        else {
            return Ok(vec![]);
        };
        if !d.has_server_ts {
            return Ok(vec![]);
        }
        let dest = || {
            parse_service_id(
                sent.destination_service_id_binary.as_deref(),
                sent.destination_service_id.as_deref(),
            )
            .map(|dest| Target::direct(dest.service_id_string(), None))
        };
        let Some(target) = data_target(&dm, dest) else {
            return Ok(vec![]);
        };
        let me = self.our_aci_str();
        self.apply_delete(&target, &me, target_ts, d.received_ms)
            .await
    }

    /// Delete the message of `author` with sent timestamp `target_ts` (or
    /// with an edit of that timestamp) in `target_conv`, as of server time
    /// `received_ms`: [`Event::MessageUpdated`] with the tombstone. A delete
    /// whose target is not stored is held; one that breaks a rule of the
    /// module docs changes nothing. The caller checked the server
    /// timestamp.
    pub(super) async fn apply_delete(
        &self,
        target_conv: &Target,
        author: &str,
        target_ts: u64,
        received_ms: u64,
    ) -> Result<Vec<Event>, CoreError> {
        let h = HeldDelete {
            author: author.to_owned(),
            conv_id: target_conv.id.clone(),
            target_ts,
            received_ms,
        };
        match self.try_delete(&h).await? {
            Outcome::Missing => {
                self.hold_delete(h);
                Ok(vec![])
            }
            Outcome::Dropped => Ok(vec![]),
            Outcome::Applied(m, replies) => self.deleted_events(&m, &replies).await,
        }
    }

    /// The events of a delete applied to `m`: its tombstone, then one
    /// `MessageUpdated` per reply whose copied quote of it was wiped.
    async fn deleted_events(
        &self,
        m: &Message,
        replies: &[Message],
    ) -> Result<Vec<Event>, CoreError> {
        let own = self.our_aci_str();
        let mut events = vec![Event::MessageUpdated {
            message: message_view(&self.store, Some(&own), m).await?,
        }];
        for r in replies {
            events.push(Event::MessageUpdated {
                message: message_view(&self.store, Some(&own), r).await?,
            });
        }
        Ok(events)
    }

    /// Find the target of `h` and turn it into a tombstone (buffered).
    async fn try_delete(&self, h: &HeldDelete) -> Result<Outcome, CoreError> {
        let mut msg = match locate_target(&self.store, &h.author, h.target_ts).await? {
            Located::Missing => return Ok(Outcome::Missing),
            Located::Dropped => return Ok(Outcome::Dropped),
            Located::Found(m) => *m,
        };
        if !deletable(&msg, &h.author, &h.conv_id, &self.our_aci_str()) {
            return Ok(Outcome::Dropped);
        }
        let server_ts = if msg.received_ts > 0 {
            msg.received_ts
        } else {
            msg.ts
        };
        if h.received_ms.abs_diff(server_ts) > DELETE_WINDOW_MS {
            return Ok(Outcome::Dropped);
        }
        self.drop_held_edits_of(&msg);
        self.drop_held_reactions_of(&msg);
        let mut chunks = vec![];
        let mut replies = vec![];
        wipe_to_tombstone(
            &self.store,
            &mut msg,
            self.kept_chunk.get().max(1),
            &mut chunks,
            &mut replies,
        )
        .await?;
        let mut gone = self.deleted_media.borrow_mut();
        gone.chunks.extend(chunks);
        gone.messages.push(msg.id.clone());
        drop(gone);
        Ok(Outcome::Applied(Box::new(msg), replies))
    }

    /// What the history import leaves to the receiver, for one batch
    /// (buffered; the caller commits and then calls
    /// [`Self::take_deleted_media`]); takes the persist lock, the caller may
    /// hold the commit gate:
    ///
    /// - `deletes`: stored messages the archive has as deleted for everyone
    ///   become tombstones. Each `(conversation, author, sent timestamp)`
    ///   resolves as a live delete does (the id, then an edit's
    ///   timestamp), in the same conversation, from the same author,
    ///   without the receive window; Note to Self too
    ///   ([`deletable_by_import`]).
    /// - `written`: messages the import stored or updated. Held early
    ///   deletes naming any of their timestamps apply now, then held early
    ///   edits naming the newest, each with its own validation (48 h
    ///   window, author, conversation) as when a live message arrives
    ///   ([`Self::settle_held`]); then held early reactions naming any of
    ///   their timestamps, in arrival order, with live receive's rules
    ///   (a tombstone ignores them); `now_ms` is server time.
    ///
    /// Returns the conversations and the messages changed (the tombstoned
    /// ones, and those a held delete, edit or reaction changed), so the client can
    /// replace what a screen shows of them.
    pub(crate) async fn settle_imported(
        &self,
        deletes: &[StoredRef],
        written: &[StoredRef],
        now_ms: u64,
    ) -> Result<Settled, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.is_wiped() {
            return Err(CoreError::Storage("locked".into()));
        }
        // The held reactions replayed here judge expiry by the import's
        // server time, passed down (never through the live clock, which
        // `serve` may set while this waits on the store).
        let import_now = Some(now_ms);
        let mut changed: Vec<String> = vec![];
        let mut messages: Vec<String> = vec![];
        // Held modifiers and tombstones: nothing to do for neither, and the
        // written messages are not read again.
        if !(deletes.is_empty()
            && self.held_deletes.borrow().is_empty()
            && self.held_edits.borrow().is_empty()
            && self.held_reactions.borrow().is_empty())
        {
            let mut out = DeletedMedia::default();
            let mut cleared = vec![];
            changed = tombstone_targets(
                &self.store,
                deletes,
                self.kept_chunk.get().max(1),
                &mut |m| {
                    self.drop_held_edits_of(m);
                    self.drop_held_reactions_of(m);
                },
                &mut out,
                &mut cleared,
            )
            .await?;
            messages = out.messages.clone();
            // Replies whose copied quote of a wiped message went.
            for r in cleared {
                changed.push(r.conv_id);
                messages.push(r.id);
            }
            {
                let mut gone = self.deleted_media.borrow_mut();
                gone.chunks.extend(out.chunks);
                gone.messages.extend(out.messages);
            }
            for w in written {
                let id = format!("{}.{}", w.author, w.ts);
                let Some(m) = get_message(&self.store, &w.conv_id, &id).await? else {
                    continue;
                };
                if m.deleted {
                    // A tombstone ignores reactions: none stays held.
                    self.drop_held_reactions_of(&m);
                    continue;
                }
                let mut touched = false;
                // Every timestamp of the message may be named.
                let stamps: Vec<u64> = std::iter::once(m.ts)
                    .chain(m.edited_at)
                    .chain(m.revisions.iter().map(|r| r.ts))
                    .chain(m.index_ts.iter().copied())
                    .collect();
                if !self.held_deletes.borrow().is_empty() {
                    for ts in stamps {
                        while let Some(h) = self.take_held_delete(&m.sender, &m.conv_id, ts, now_ms)
                        {
                            if let Outcome::Applied(_, replies) = self.try_delete(&h).await? {
                                touched = true;
                                for r in replies {
                                    changed.push(r.conv_id);
                                    messages.push(r.id);
                                }
                            }
                        }
                    }
                }
                if !touched {
                    let newest = m.edited_at.unwrap_or(m.ts);
                    let events = self
                        .settle_held_edits(&m.sender, &m.conv_id, newest, now_ms, import_now)
                        .await?;
                    touched = !events.is_empty();
                    // The message itself, and any reply a held edit's
                    // timestamp settled (or a held delete's wipe cleared).
                    for e in events {
                        if let Event::MessageUpdated { message } = e
                            && message.id != m.id
                        {
                            changed.push(message.conv_id);
                            messages.push(message.id);
                        }
                    }
                }
                // Held reactions last, after the deletes and edits (a
                // tombstone ignores them): they follow the message's
                // current state, as when a live message arrives. Only the
                // updates are kept: the history import never notifies
                // (facts 5.11), so a `ReactionNotify` is dropped here.
                for e in self.settle_held_reactions_of(&m, import_now).await? {
                    if let Event::MessageUpdated { message } = e {
                        if message.id == m.id {
                            touched = true;
                        } else {
                            changed.push(message.conv_id);
                            messages.push(message.id);
                        }
                    }
                }
                if touched {
                    changed.push(m.conv_id.clone());
                    messages.push(m.id.clone());
                }
            }
        }
        // Replies waiting for a message the batch wrote (or an edit's
        // timestamp of it), by any of its timestamps: after the tombstones
        // (a deleted original is never copied from) and the held modifiers
        // (a copy has the message as it ends up), as a live write settles
        // them. One read of `quoteidx` per timestamp, prefetched by the
        // importer.
        for w in written {
            for ts in std::iter::once(w.ts).chain(w.stamps.iter().copied()) {
                for reply in self.resettle_replies(&w.author, ts).await? {
                    changed.push(reply.conv_id.clone());
                    messages.push(reply.id.clone());
                }
            }
        }
        Ok(Settled {
            conversations: changed,
            messages,
        })
    }

    fn hold_delete(&self, h: HeldDelete) {
        let mut held = self.held_deletes.borrow_mut();
        held.retain(|o| h.received_ms.saturating_sub(o.received_ms) <= DELETE_WINDOW_MS);
        if held.iter().any(|o| o.same_as(&h)) {
            return;
        }
        if held.len() >= MAX_HELD_DELETES {
            held.remove(0);
        }
        held.push(h);
    }

    /// The held delete naming `target_ts` of `author` in `conv_id`
    /// (removed), after dropping the ones older than 48 h at `now_ms`.
    fn take_held_delete(
        &self,
        author: &str,
        conv_id: &str,
        target_ts: u64,
        now_ms: u64,
    ) -> Option<HeldDelete> {
        let mut held = self.held_deletes.borrow_mut();
        held.retain(|h| now_ms.saturating_sub(h.received_ms) <= DELETE_WINDOW_MS);
        let i = held
            .iter()
            .position(|h| h.author == author && h.conv_id == conv_id && h.target_ts == target_ts)?;
        Some(held.remove(i))
    }

    /// Apply the held modifiers of a message just stored (`ts` is its
    /// timestamp) after `events` (what storing it produced): the delete
    /// first, then the edits, as Desktop. `now_ms` is server time. Events
    /// of a message that ends deleted are merged ([`finalize_deleted`]), so
    /// nothing announces its content (Desktop deletes before saving).
    pub(super) async fn settle_held(
        &self,
        events: &mut Vec<Event>,
        author: &str,
        conv_id: &str,
        ts: u64,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        if !self.held_deletes.borrow().is_empty()
            && let Some(h) = self.take_held_delete(author, conv_id, ts, now_ms)
            && let Outcome::Applied(m, replies) = self.try_delete(&h).await?
        {
            events.extend(self.deleted_events(&m, &replies).await?);
        } else {
            events.extend(
                self.settle_held_edits(author, conv_id, ts, now_ms, self.server_now.get())
                    .await?,
            );
        }
        // After the held deletes and edits: a deleted message ignores them.
        // Only if one names this message: otherwise no read (edits settle
        // the reactions that name their own timestamps).
        if self
            .held_reactions
            .borrow()
            .iter()
            .any(|h| h.names(author, conv_id, ts))
            && let Some(m) = get_message(&self.store, conv_id, &format!("{author}.{ts}")).await?
        {
            events.extend(
                self.settle_held_reactions_of(&m, self.server_now.get())
                    .await?,
            );
        }
        finalize_deleted(events);
        Ok(())
    }

    /// An edit was just applied to `m` (newest timestamp `newest`): a held
    /// delete naming it applies now ([`Event::MessageUpdated`] with the
    /// tombstone; empty if there is none).
    pub(super) async fn settle_held_delete_of(
        &self,
        m: &Message,
        now_ms: u64,
    ) -> Result<Vec<Event>, CoreError> {
        if self.held_deletes.borrow().is_empty() {
            return Ok(vec![]);
        }
        let newest = m.edited_at.unwrap_or(m.ts);
        let Some(h) = self.take_held_delete(&m.sender, &m.conv_id, newest, now_ms) else {
            return Ok(vec![]);
        };
        match self.try_delete(&h).await? {
            Outcome::Applied(t, replies) => self.deleted_events(&t, &replies).await,
            _ => Ok(vec![]),
        }
    }
}

/// Merge the events of every message that ends deleted in `events`: its
/// `MessageAdded` (if any) becomes the tombstone, every `MessageUpdated` of
/// it goes (a lone one is replaced by the last tombstone), so no event
/// carries content that was deleted within the same batch.
pub(super) fn finalize_deleted(events: &mut Vec<Event>) {
    let tomb = |e: &Event| match e {
        Event::MessageAdded { message } | Event::MessageUpdated { message } if message.deleted => {
            Some(message.clone())
        }
        _ => None,
    };
    let ids: Vec<String> = events
        .iter()
        .filter_map(|e| tomb(e).map(|m| m.id))
        .collect();
    for id in ids {
        let Some(last) = events
            .iter()
            .rev()
            .find_map(|e| tomb(e).filter(|m| m.id == id))
        else {
            continue;
        };
        let has_added = events
            .iter()
            .any(|e| matches!(e, Event::MessageAdded { message } if message.id == id));
        let mut placed = false;
        events.retain_mut(|e| match e {
            Event::MessageAdded { message } if message.id == id => {
                *message = last.clone();
                placed = true;
                true
            }
            Event::MessageUpdated { message } if message.id == id => {
                if has_added || placed {
                    false
                } else {
                    *message = last.clone();
                    placed = true;
                    true
                }
            }
            _ => true,
        });
    }
}
