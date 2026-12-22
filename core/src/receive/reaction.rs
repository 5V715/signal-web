// SPDX-License-Identifier: AGPL-3.0-only

//! Receiving reactions, following Signal Desktop 8.42.0-alpha.1
//! (`docs/protocol/signal-facts.md`, section 5).
//!
//! A data message that carries `DataMessage.reaction` (live, or in a sent
//! transcript for our own reaction from the phone) is **only** a reaction:
//! it stores no message. Its own sent timestamp is the reaction's. The
//! reaction applies only if:
//!
//! - the emoji is set and exactly in Desktop's table
//!   ([`crate::emoji::is_emoji`]), for a removal too (facts 5.2);
//! - the target author is an ACI and the target timestamp is not 0 (5.1);
//! - the target is stored (its timestamp, or any edit's, 5.3) with that
//!   author, in the conversation the reaction arrived in (stricter than
//!   Desktop), and is not deleted for everyone (5.5);
//! - the reactor may react (5.3): **us**: always (a sync transcript); in a
//!   group, a full member of its stored state; in a direct chat, the peer.
//!   On our outgoing message the reactor must also have been sent it (a
//!   group: not in `not_delivered`; direct: the message is not `Failed`).
//!
//! One reaction per reactor (5.4). **Someone else's** add replaces what is
//! stored and goes to the end of the list (the last arrival wins, whatever
//! its timestamp); their removal is unconditional. **Our own** reaction
//! (a sync transcript): the greater `sent_ts` wins, a tie goes to the new
//! one, and the winner, even the stored one, goes to the end; a removal
//! applies only if the stored `sent_ts` is not above the removal's.
//!
//! A reaction whose target is not stored is held in memory only (at most
//! [`MAX_HELD_REACTIONS`], oldest dropped first, a duplicate held once) and
//! replayed in arrival order when the target is stored, after the held
//! deletes and edits; a held delete wins (the tombstone ignores them).
//! Cleared by [`Receiver::clear_held_state`] (lock, logout, unlink, wipe).
//! A reaction that is refused with its target present is ignored, not
//! held, with one exception: in a group whose state is not stored, or
//! whose stored revision is below the reaction's, a reactor who is not a
//! member (yet) holds the reaction until the group's refresh has stored the
//! state ([`Receiver::settle_held_reactions_of_group`]); a reactor who is
//! still no member then is dropped.
//!
//! The reaction's source is explicit: a sent transcript is our own
//! reaction (the sync rules, no membership check); a live one follows
//! the rules for others, whoever the sender is.
//!
//! Reactions create no message. The events are [`Event::MessageUpdated`]
//! and, as Desktop's notification rule (facts 5.11), a content-free
//! [`Event::ReactionNotify`] after it when an **added** reaction from
//! **someone else** (live, not our ACI) lands on **our outgoing**,
//! non-deleted message: never for a removal, our own or a sync
//! transcript's. A held reaction notifies when it is replayed, as Desktop's
//! early reactions do (`modifyTargetMessage.preload.ts` L305-327); within
//! one replay, a later removal by the same reactor takes it back, as
//! Desktop's `notificationService.removeBy` does, and the client drops a
//! notification that a later envelope of the same receive batch took back
//! ([`drop_taken_back`]). A target expired by server time is gone (no
//! reaction, no notification). The history import never
//! notifies (`Receiver::settle_imported` keeps only the updates). Every
//! caller emits the events after the commit that stored the reaction.

use super::*;
use crate::backup::proto as bp;
use crate::emoji;
use crate::model::{MAX_REACTIONS, NotifyKeys, Reaction};

/// Held early reactions (oldest dropped first); facts 5.8.
pub(crate) const MAX_HELD_REACTIONS: usize = 128;

/// A reaction waiting for its target or its group, or being applied. No
/// `Debug`.
pub(super) struct HeldReaction {
    /// Canonical ACI of the reactor.
    reactor: String,
    /// Canonical ACI of the target's author.
    author: String,
    /// The conversation the reaction arrived in.
    conv_id: String,
    group: bool,
    /// The group context's revision, if it named one.
    revision: Option<u32>,
    /// From a sent transcript: our own reaction on another device.
    from_sync: bool,
    /// The target is stored; the reactor was no member of a group whose
    /// state is missing or older than `revision`.
    awaiting_group: bool,
    /// A group refresh has run since: no more waiting for the state.
    settled: bool,
    target_ts: u64,
    emoji: Zeroizing<String>,
    remove: bool,
    /// The reaction message's own sent timestamp.
    sent_ts: u64,
}

impl HeldReaction {
    /// Whether it names the message of `author` in `conv_id` sent at `ts`.
    pub(super) fn names(&self, author: &str, conv_id: &str, ts: u64) -> bool {
        self.author == author && self.conv_id == conv_id && self.target_ts == ts
    }

    fn same_as(&self, o: &Self) -> bool {
        self.reactor == o.reactor
            && self.author == o.author
            && self.conv_id == o.conv_id
            && self.from_sync == o.from_sync
            && self.target_ts == o.target_ts
            && *self.emoji == *o.emoji
            && self.remove == o.remove
            && self.sent_ts == o.sent_ts
    }
}

enum Outcome {
    /// No stored message carries the target timestamp.
    Missing,
    /// Refused or nothing to change; nothing but the envelope dedupe entry
    /// was written.
    Dropped,
    /// The target is stored, but the group's state does not settle yet
    /// whether the reactor is a member.
    NeedsGroup,
    /// Written; the message as stored.
    Applied(Box<Message>),
}

/// Wipe the emoji the wire reaction of `dm` carries.
fn wipe_emoji(dm: &mut sp::DataMessage) {
    if let Some(r) = dm.reaction.as_mut() {
        r.emoji.zeroize();
    }
}

/// Overwrite and forget a reaction's text.
fn wipe(r: &mut Reaction) {
    r.reactor.zeroize();
    r.emoji.zeroize();
}

/// A copy of a reaction list that is wiped on drop.
struct Snapshot(Vec<Reaction>);

impl Drop for Snapshot {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(wipe);
    }
}

/// Keep what `keep` accepts; wipe the rest.
fn retain_wiping(list: &mut Vec<Reaction>, keep: impl Fn(&Reaction) -> bool) {
    let all = std::mem::take(list);
    for mut r in all {
        if keep(&r) {
            list.push(r);
        } else {
            wipe(&mut r);
        }
    }
}

impl<B: KvBackend + Clone> Receiver<B> {
    /// Fresh Signal server time for the next envelope (the expiry sweep's
    /// clock, `ServerTime::fresh_now_ms`): a reaction's target whose timer
    /// ran out by it is gone, even before the sweep removes it.
    pub(crate) fn set_server_now(&self, now: Option<u64>) {
        self.server_now.set(now);
    }

    /// Held early reactions (tests).
    #[cfg(test)]
    pub(crate) fn held_reaction_count(&self) -> usize {
        self.held_reactions.borrow().len()
    }

    /// Apply a live reaction of `reactor` in `conv_id` under the persist
    /// lock, then commit (tests: the group refresh).
    #[cfg(test)]
    pub(crate) async fn react_for_test(
        &self,
        conv_id: &str,
        group: bool,
        reactor: &str,
        mut dm: sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let events = {
            let _p = self.persist_lock.lock().await;
            let t = Target {
                id: conv_id.to_owned(),
                kind: if group {
                    ConversationKind::Group
                } else {
                    ConversationKind::Direct
                },
                e164: None,
            };
            let ts = dm.timestamp.unwrap_or(0);
            self.apply_reaction(&t, reactor, &mut dm, ts, false).await?
        };
        self.commit().await?;
        Ok(events)
    }

    /// A live reaction from `d.sender`; `dm` is wiped of key material.
    pub(super) async fn on_reaction(
        &self,
        d: &Decrypted,
        client_ts: u64,
        dm: &mut sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let out = self.on_reaction_inner(d, client_ts, dm).await;
        wipe_emoji(dm);
        out
    }

    async fn on_reaction_inner(
        &self,
        d: &Decrypted,
        client_ts: u64,
        dm: &mut sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        // Nothing is stored from it; this also wipes any pointer key.
        let _ = Self::payload(dm, client_ts);
        // Desktop (`processDataMessage`): the message's timestamp is the
        // envelope's.
        let Some(target) = data_target(dm, || Some(Target::direct(d.sender.clone(), None))) else {
            return Ok(vec![]);
        };
        let ts = dm.timestamp.unwrap_or(0);
        if client_ts == 0 || ts != client_ts {
            return Ok(vec![]);
        }
        // A replayed envelope timestamp changes nothing (Desktop dedupes
        // envelopes): an older reaction cannot replace a newer one.
        if !self.first_delivery(d, client_ts).await? {
            return Ok(vec![]);
        }
        self.apply_reaction(&target, &d.sender, dm, ts, false).await
    }

    /// Our own reaction, from a sent transcript; the message stays in
    /// `sent`, wiped of key material.
    pub(super) async fn on_sent_reaction(
        &self,
        d: &Decrypted,
        client_ts: u64,
        sent: &mut sp::sync_message::Sent,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(mut dm) = sent.message.take() else {
            return Ok(vec![]);
        };
        let out = self
            .on_sent_reaction_inner(d, client_ts, sent, &mut dm)
            .await;
        wipe_emoji(&mut dm);
        sent.message = Some(dm);
        out
    }

    async fn on_sent_reaction_inner(
        &self,
        d: &Decrypted,
        client_ts: u64,
        sent: &sp::sync_message::Sent,
        dm: &mut sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let ts = sent.timestamp.unwrap_or(0);
        let _ = Self::payload(dm, ts);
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
        if !self.first_delivery(d, client_ts).await? {
            return Ok(vec![]);
        }
        let me = self.our_aci_str();
        self.apply_reaction(&target, &me, dm, ts, true).await
    }

    /// Validate the wire reaction of `dm` and apply or hold it. The proto's
    /// emoji is wiped after use.
    async fn apply_reaction(
        &self,
        target: &Target,
        reactor: &str,
        dm: &mut sp::DataMessage,
        sent_ts: u64,
        from_sync: bool,
    ) -> Result<Vec<Event>, CoreError> {
        let h = self.parse_reaction(target, reactor, dm, sent_ts, from_sync);
        if let Some(r) = dm.reaction.as_mut() {
            r.emoji.zeroize();
        }
        let Some(h) = h else {
            return Ok(vec![]);
        };
        match self.try_reaction(&h, self.server_now.get()).await? {
            Outcome::Missing => {
                self.hold_reaction(h);
                Ok(vec![])
            }
            Outcome::NeedsGroup => {
                // Only now: an unknown group, or a newer revision, is
                // noted for a refresh. A dropped reaction writes nothing but the
                // envelope dedupe entry.
                self.note_group_of(dm).await?;
                self.hold_reaction(HeldReaction {
                    awaiting_group: true,
                    ..h
                });
                Ok(vec![])
            }
            Outcome::Dropped => Ok(vec![]),
            Outcome::Applied(m) => {
                let mut events = vec![self.updated_event(&m).await?];
                let key = NotifyKeys(vec![(m.id.clone(), h.reactor.clone())]);
                if self.notifies(&m, &h) {
                    events.push(Event::ReactionNotify {
                        conv_id: m.conv_id.clone(),
                        message_id: m.id.clone(),
                        keys: key,
                    });
                } else if self.takes_back(&m, &h) {
                    events.push(Event::ReactionTakenBack { keys: key });
                }
                Ok(events)
            }
        }
    }

    /// Whether `h`, just applied to `msg`, counts for a notification
    /// (facts 5.11; Desktop `Reactions.preload.ts` L533-542,
    /// `maybeNotify.preload.ts` L243-255): an add from someone else (not a
    /// sync transcript, not our ACI) to our outgoing message that is not
    /// deleted.
    fn notifies(&self, msg: &Message, h: &HeldReaction) -> bool {
        !h.remove && !h.from_sync && msg.outgoing && !msg.deleted && h.reactor != self.our_aci_str()
    }

    /// Whether `h`, just applied to `msg`, takes back a notification of
    /// this reactor (Desktop `Reactions.preload.ts` L482-490): someone
    /// else's removal of their reaction to our outgoing message.
    fn takes_back(&self, msg: &Message, h: &HeldReaction) -> bool {
        h.remove && !h.from_sync && msg.outgoing && h.reactor != self.our_aci_str()
    }

    /// Track, over one replay, the reactions that still count for a
    /// notification (`pending`) and the removals that take back one of an
    /// earlier envelope (`taken`): an add counts, a later removal by the
    /// same reactor takes it back (Desktop removes that reactor's
    /// notification, `Reactions.preload.ts` L482-490).
    fn track_notify(&self, t: &mut Replayed, msg: &Message, h: &HeldReaction) {
        let key = (msg.id.clone(), h.reactor.clone());
        if self.notifies(msg, h) {
            if !t.pending.contains(&key) {
                t.pending.push(key);
            }
        } else if self.takes_back(msg, h) {
            t.pending.retain(|k| *k != key);
            if !t.taken.contains(&key) {
                t.taken.push(key);
            }
        }
    }

    fn parse_reaction(
        &self,
        target: &Target,
        reactor: &str,
        dm: &sp::DataMessage,
        sent_ts: u64,
        from_sync: bool,
    ) -> Option<HeldReaction> {
        let r = dm.reaction.as_ref()?;
        // Desktop asserts an author and a target timestamp, and drops a
        // missing or invalid emoji, a removal's too.
        let (Some(ServiceId::Aci(author)), Some(target_ts)) = (
            parse_service_id(
                r.target_author_aci_binary.as_deref(),
                r.target_author_aci.as_deref(),
            ),
            r.target_sent_timestamp.filter(|t| *t > 0),
        ) else {
            return None;
        };
        let e = r.emoji.as_deref().filter(|e| emoji::is_emoji(e))?;
        Some(HeldReaction {
            reactor: reactor.to_owned(),
            author: author.service_id_string(),
            conv_id: target.id.clone(),
            group: target.kind == ConversationKind::Group,
            revision: dm.group_v2.as_ref().and_then(|g| g.revision),
            from_sync,
            awaiting_group: false,
            settled: false,
            target_ts,
            emoji: Zeroizing::new(e.to_owned()),
            remove: r.remove.unwrap_or(false),
            sent_ts,
        })
    }

    /// Find the target of `h` and apply it (written once). A target whose
    /// timer ran out by `server_now` (Signal server time, the expiry
    /// sweep's clock) is gone, as for a reply or a send action, even before
    /// the sweep removes it: the reaction is dropped.
    async fn try_reaction(
        &self,
        h: &HeldReaction,
        server_now: Option<u64>,
    ) -> Result<Outcome, CoreError> {
        let mut msg = match locate_target(&self.store, &h.author, h.target_ts).await? {
            Located::Missing => return Ok(Outcome::Missing),
            Located::Dropped => return Ok(Outcome::Dropped),
            Located::Found(m) => *m,
        };
        if msg.conv_id != h.conv_id
            || msg.sender != h.author
            || msg.deleted
            || crate::send::compose::expired(&msg, server_now)
        {
            return Ok(Outcome::Dropped);
        }
        match self.may_react(&msg, h).await? {
            May::No => return Ok(Outcome::Dropped),
            May::AfterRefresh => return Ok(Outcome::NeedsGroup),
            May::Yes => {}
        }
        let before = Snapshot(msg.reactions.clone());
        let ours = h.from_sync;
        let list = &mut msg.reactions;
        if h.remove {
            if ours {
                retain_wiping(list, |r| {
                    !(r.reactor == h.reactor && r.sent_ts <= h.sent_ts)
                });
            } else {
                retain_wiping(list, |r| r.reactor != h.reactor);
            }
        } else {
            let mut new = Reaction {
                reactor: h.reactor.clone(),
                emoji: (*h.emoji).clone(),
                sent_ts: h.sent_ts,
            };
            let stored = list.iter().find(|r| r.reactor == h.reactor).cloned();
            retain_wiping(list, |r| r.reactor != h.reactor);
            let mut stored = stored;
            // Our own: the greater `sent_ts`, a tie to the new one.
            let winner = match stored.take() {
                Some(old) if ours && old.sent_ts > new.sent_ts => {
                    wipe(&mut new);
                    old
                }
                Some(mut old) => {
                    wipe(&mut old);
                    new
                }
                None => new,
            };
            if list.len() >= MAX_REACTIONS {
                let mut w = winner;
                wipe(&mut w);
                // The list was changed (the reactor's old one went) only
                // in memory; nothing but the envelope dedupe entry is written.
                return Ok(Outcome::Dropped);
            }
            list.push(winner);
        }
        if msg.reactions == before.0 {
            return Ok(Outcome::Dropped);
        }
        put_message(&self.store, &msg).await?;
        Ok(Outcome::Applied(Box::new(msg)))
    }

    /// Who may react to `msg` (facts 5.3): us (a sync transcript) always;
    /// else a member of the group, or the peer of a direct chat, and on
    /// our outgoing message only someone it was not refused to.
    async fn may_react(&self, msg: &Message, h: &HeldReaction) -> Result<May, CoreError> {
        if h.from_sync {
            return Ok(May::Yes);
        }
        let failed = msg.outgoing && msg.status == MessageStatus::Failed;
        if !h.group {
            return Ok(if h.reactor == msg.conv_id && !failed {
                May::Yes
            } else {
                May::No
            });
        }
        let Some(ServiceId::Aci(reactor)) = ServiceId::parse_from_service_id_string(&h.reactor)
        else {
            return Ok(May::No);
        };
        let group = absent_if_undecodable(get_group(&self.store, &msg.conv_id).await)?;
        let state = group.as_ref().and_then(|g| g.state.as_ref());
        let member = state.is_some_and(|s| s.members.iter().any(|(a, _)| *a == reactor));
        if !member {
            // Missing or older state: the refresh may show a member.
            let unsettled = match state {
                None => true,
                Some(s) => h.revision.is_some_and(|r| r > s.revision),
            };
            return Ok(if unsettled && !h.settled {
                May::AfterRefresh
            } else {
                May::No
            });
        }
        if failed || (msg.outgoing && msg.not_delivered.contains(&reactor)) {
            return Ok(May::No);
        }
        Ok(May::Yes)
    }

    fn hold_reaction(&self, h: HeldReaction) {
        // Nothing is held for a receiver that was wiped meanwhile.
        if self.wiped.get() {
            return;
        }
        let mut held = self.held_reactions.borrow_mut();
        if held.iter().any(|o| o.same_as(&h)) {
            return;
        }
        if held.len() >= MAX_HELD_REACTIONS {
            held.remove(0);
        }
        held.push(h);
    }

    /// Replay the held reactions that name any timestamp of the stored
    /// message `m` (in arrival order, removed from the held list), after
    /// the held deletes and edits: one [`Event::MessageUpdated`] if any
    /// changed it. A message that is deleted by now ignores them.
    pub(super) async fn settle_held_reactions_of(
        &self,
        m: &Message,
        server_now: Option<u64>,
    ) -> Result<Vec<Event>, CoreError> {
        if self.held_reactions.borrow().is_empty() {
            return Ok(vec![]);
        }
        // Nothing held names this message: no read.
        if !self.held_reactions.borrow().iter().any(|h| {
            h.author == m.sender && h.conv_id == m.conv_id && names_message(m, h.target_ts)
        }) {
            return Ok(vec![]);
        }
        let Some(fresh) = get_message(&self.store, &m.conv_id, &m.id).await? else {
            return Ok(vec![]);
        };
        let stamps: Vec<u64> = std::iter::once(fresh.ts)
            .chain(fresh.edited_at)
            .chain(fresh.revisions.iter().map(|r| r.ts))
            .chain(fresh.index_ts.iter().copied())
            .collect();
        let mine = self.take_held_reactions(|h| {
            h.author == fresh.sender && h.conv_id == fresh.conv_id && stamps.contains(&h.target_ts)
        });
        let mut last = None;
        let mut replayed = Replayed::default();
        for h in mine {
            match self.try_reaction(&h, server_now).await? {
                Outcome::Applied(m) => {
                    self.track_notify(&mut replayed, &m, &h);
                    last = Some(m);
                }
                Outcome::NeedsGroup => {
                    // The target is stored, so the group's record exists
                    // (no key material needed): note it for a refresh, as
                    // a live reaction held for the state does.
                    if let Some(r) = h.revision {
                        self.note_revision(h.conv_id.clone(), r);
                    }
                    self.hold_reaction(HeldReaction {
                        awaiting_group: true,
                        ..h
                    });
                }
                Outcome::Missing | Outcome::Dropped => {}
            }
        }
        let Some(m) = last else {
            return Ok(vec![]);
        };
        let mut events = vec![self.updated_event(&m).await?];
        replayed.push_events(&mut events, &m.conv_id);
        Ok(events)
    }

    /// Drop (and wipe) the held reactions that name any timestamp of `m`,
    /// a message deleted for everyone: a tombstone ignores them.
    pub(crate) fn drop_held_reactions_of(&self, m: &Message) {
        if self.held_reactions.borrow().is_empty() {
            return;
        }
        // `HeldReaction.emoji` is `Zeroizing`: dropped wiped.
        drop(self.take_held_reactions(|h| {
            h.author == m.sender && h.conv_id == m.conv_id && names_message(m, h.target_ts)
        }));
    }

    /// The group `conv_id`'s state was just stored (the caller holds the
    /// persist lock; the client commits): replay the reactions that waited
    /// for it; `server_now` is Signal server time (an expired target is
    /// gone). A reactor who is still no member is dropped. One
    /// [`Event::MessageUpdated`] per changed message, then at most one
    /// [`Event::ReactionNotify`], to be emitted after the commit.
    pub(crate) async fn settle_held_reactions_of_group(
        &self,
        conv_id: &str,
        server_now: Option<u64>,
    ) -> Result<Vec<Event>, CoreError> {
        if self.held_reactions.borrow().is_empty() {
            return Ok(vec![]);
        }
        let mine = self.take_held_reactions(|h| h.awaiting_group && h.conv_id == conv_id);
        let mut events = vec![];
        let mut replayed = Replayed::default();
        for mut h in mine {
            // One refresh settles it, whatever the revision.
            h.settled = true;
            match self.try_reaction(&h, server_now).await? {
                Outcome::Applied(m) => {
                    self.track_notify(&mut replayed, &m, &h);
                    events.push(self.updated_event(&m).await?);
                }
                Outcome::Missing => self.hold_reaction(HeldReaction {
                    awaiting_group: false,
                    ..h
                }),
                Outcome::NeedsGroup | Outcome::Dropped => {}
            }
        }
        replayed.push_events(&mut events, conv_id);
        Ok(events)
    }

    fn take_held_reactions(&self, pick: impl Fn(&HeldReaction) -> bool) -> Vec<HeldReaction> {
        let mut held = self.held_reactions.borrow_mut();
        let all = std::mem::take(&mut *held);
        let mut taken = vec![];
        for h in all {
            if pick(&h) {
                taken.push(h);
            } else {
                held.push(h);
            }
        }
        taken
    }
}

/// The reactions of an archive's message (facts 5.6): each goes through
/// live receive's validation (`emoji` exactly in Desktop's table; the author
/// `resolve` names a canonical ACI, else it is dropped), ordered by
/// `sortOrder` ascending (ties in archive order, so the last is the most
/// recent, as list position is arrival order), one per reactor (the most
/// recent stays), at most [`MAX_REACTIONS`]: as live refuses a new reactor
/// when the list is full, the first by `sortOrder` stay and the newest are
/// dropped. `sentTimestamp` is clamped to `now_ms`. Every string of the
/// input and of what is dropped is wiped.
pub(crate) fn import_reactions(
    mut input: Vec<bp::Reaction>,
    now_ms: u64,
    resolve: impl Fn(u64) -> Option<String>,
) -> Vec<Reaction> {
    // Stable: a tie keeps the archive's order.
    input.sort_by_key(|r| r.sort_order);
    let mut valid: Vec<Reaction> = Vec::new();
    for mut r in input {
        if let Some(reactor) = resolve(r.author_id).filter(|_| emoji::is_emoji(&r.emoji)) {
            valid.push(Reaction {
                reactor,
                emoji: std::mem::take(&mut r.emoji),
                sent_ts: r.sent_timestamp.min(now_ms),
            });
        }
        r.emoji.zeroize();
    }
    let mut list = last_per_reactor(valid);
    if list.len() > MAX_REACTIONS {
        for mut r in list.drain(MAX_REACTIONS..) {
            wipe(&mut r);
        }
    }
    list
}

/// From a list ordered oldest first: the last reaction of each reactor, in
/// order. What is dropped is wiped.
fn last_per_reactor(sorted: Vec<Reaction>) -> Vec<Reaction> {
    let mut last: std::collections::HashMap<&str, usize> =
        std::collections::HashMap::with_capacity(sorted.len());
    for (i, r) in sorted.iter().enumerate() {
        last.insert(r.reactor.as_str(), i);
    }
    let keep: Vec<bool> = sorted
        .iter()
        .enumerate()
        .map(|(i, r)| last.get(r.reactor.as_str()) == Some(&i))
        .collect();
    let mut list: Vec<Reaction> = Vec::new();
    for (mut r, keep) in sorted.into_iter().zip(keep) {
        if keep {
            list.push(r);
        } else {
            wipe(&mut r);
        }
    }
    list
}

/// What one replay of held reactions leaves for notifications.
#[derive(Default)]
struct Replayed {
    /// (message id, reactor) of the adds that still count.
    pending: Vec<(String, String)>,
    /// (message id, reactor) of the removals that take back an earlier
    /// envelope's notification.
    taken: Vec<(String, String)>,
}

impl Replayed {
    /// The take-backs first (they concern earlier envelopes), then at most
    /// one notification: it names only the conversation.
    fn push_events(self, events: &mut Vec<Event>, conv_id: &str) {
        if !self.taken.is_empty() {
            events.push(Event::ReactionTakenBack {
                keys: NotifyKeys(self.taken),
            });
        }
        if let Some((message_id, _)) = self.pending.last().cloned() {
            events.push(Event::ReactionNotify {
                conv_id: conv_id.to_owned(),
                message_id,
                keys: NotifyKeys(self.pending),
            });
        }
    }
}

/// Before a batch's events are emitted: drop each
/// [`Event::ReactionNotify`] whose reactions a later event of the batch
/// took back ([`Event::ReactionTakenBack`]) or whose message any event of
/// the batch shows deleted for everyone (Desktop `Reactions.preload.ts`
/// L482-490, `deleteForEveryone.preload.ts` L114-115), and every take-back
/// (never emitted). A notification goes only when none of its reactions is
/// left. Deletes count wherever they stand: [`super::delete::finalize_deleted`]
/// moves a tombstone to its message's first event, which may come before
/// the notification (and a tombstone takes no reaction after it).
pub(crate) fn drop_taken_back(events: &mut Vec<Event>) {
    let mut taken: Vec<(String, String)> = vec![];
    let deleted: Vec<String> = events
        .iter()
        .filter_map(|e| match e {
            Event::MessageAdded { message } | Event::MessageUpdated { message }
                if message.deleted =>
            {
                Some(message.id.clone())
            }
            _ => None,
        })
        .collect();
    let mut keep = vec![true; events.len()];
    for (i, e) in events.iter_mut().enumerate().rev() {
        match e {
            Event::ReactionTakenBack { keys } => {
                taken.append(&mut keys.0);
                keep[i] = false;
            }
            Event::ReactionNotify {
                keys, message_id, ..
            } => {
                keys.0
                    .retain(|k| !taken.contains(k) && !deleted.contains(&k.0));
                keep[i] = !keys.0.is_empty();
                // The newest reaction still standing names the message.
                if let Some((id, _)) = keys.0.last() {
                    message_id.clone_from(id);
                }
            }
            _ => {}
        }
    }
    let mut it = keep.into_iter();
    events.retain(|_| it.next().unwrap_or(true));
}

/// Overwrite and forget a reaction list (a staged message's, once written
/// or skipped).
pub(crate) fn wipe_reactions(list: &mut Vec<Reaction>) {
    list.iter_mut().for_each(wipe);
    list.clear();
}

/// Whether `ts` is the message's timestamp or one of its edits'.
fn names_message(m: &Message, ts: u64) -> bool {
    m.ts == ts
        || m.edited_at == Some(ts)
        || m.revisions.iter().any(|r| r.ts == ts)
        || m.index_ts.contains(&ts)
}

/// Whether a reactor may react.
enum May {
    Yes,
    No,
    /// Not a member by the stored group state, which is missing or older
    /// than the reaction's revision.
    AfterRefresh,
}
