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
//! index entries go, and body, attachments, revisions, `edited_at` and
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
//! [`Receiver::clear_held_edits`] and on a wipe. When the target is stored,
//! the held delete naming it is applied right after, **before** the held
//! edits, as Desktop's `modifyTargetMessage` does, and it is validated
//! then. Its `MessageAdded` carries the tombstone, never the content. A
//! held delete that names an *edit's* timestamp is applied when that edit
//! is (live, transcript or held), and the held edits of the deleted message
//! are dropped.

use super::edit::{NS_EDITIDX, drop_edit_index};
use super::*;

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

enum Outcome {
    /// No stored message carries the target timestamp.
    Missing,
    /// The delete does not apply (or already did); nothing was written.
    Dropped,
    Applied(Box<Message>),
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
            Outcome::Applied(m) => Ok(vec![Event::MessageUpdated {
                message: message_view(&self.store, &m).await?,
            }]),
        }
    }

    /// Find the target of `h` and turn it into a tombstone (buffered).
    async fn try_delete(&self, h: &HeldDelete) -> Result<Outcome, CoreError> {
        let id = format!("{}.{}", h.author, h.target_ts);
        let mut msg = match self.store.get::<String>(NS_MSGIDX, &id).await? {
            Some(conv) => {
                let Some(m) = get_message(&self.store, &conv, &id).await? else {
                    return Ok(Outcome::Dropped);
                };
                m
            }
            None => {
                // An edit's timestamp.
                let Some(orig) = self.store.get::<String>(NS_EDITIDX, &id).await? else {
                    return Ok(Outcome::Missing);
                };
                let Some(conv) = self.store.get::<String>(NS_MSGIDX, &orig).await? else {
                    return Ok(Outcome::Dropped);
                };
                let Some(m) = get_message(&self.store, &conv, &orig).await? else {
                    return Ok(Outcome::Dropped);
                };
                let named = m.edited_at == Some(h.target_ts)
                    || m.revisions.iter().any(|r| r.ts == h.target_ts);
                if !named {
                    return Ok(Outcome::Dropped);
                }
                m
            }
        };
        if msg.conv_id != h.conv_id
            || msg.sender != h.author
            || msg.deleted
            || msg.conv_id == self.our_aci_str()
        {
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

        // The edit index first, while the edit timestamps are still known.
        drop_edit_index(&self.store, &msg).await?;
        self.drop_held_edits_of(&msg);
        let mut chunks = vec![];
        expiry::wipe_kept(&self.store, &msg, self.kept_chunk.get().max(1), &mut chunks).await?;
        media::delete_for_message(&self.store, &msg).await?;
        msg.body.zeroize();
        for r in &mut msg.revisions {
            r.body.zeroize();
        }
        msg.revisions.clear();
        msg.attachments.clear();
        msg.edited_at = None;
        msg.not_kept = None;
        msg.deleted = true;
        put_message(&self.store, &msg).await?;
        let mut gone = self.deleted_media.borrow_mut();
        gone.chunks.extend(chunks);
        gone.messages.push(msg.id.clone());
        drop(gone);
        Ok(Outcome::Applied(Box::new(msg)))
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
            && let Outcome::Applied(m) = self.try_delete(&h).await?
        {
            events.push(Event::MessageUpdated {
                message: message_view(&self.store, &m).await?,
            });
        } else {
            events.extend(self.settle_held_edits(author, conv_id, ts, now_ms).await?);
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
            Outcome::Applied(t) => Ok(vec![Event::MessageUpdated {
                message: message_view(&self.store, &t).await?,
            }]),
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
