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
//! [`MAX_HELD_REACTIONS`], oldest dropped first) and replayed in arrival
//! order when the target is stored, after the held deletes and edits; a
//! held delete wins (the tombstone ignores them). Cleared by
//! [`Receiver::clear_held_state`] (lock, logout, unlink, wipe). A reaction
//! that is refused with its target present is ignored, not held.
//!
//! Reactions create no message and no notification (facts 5.11 DIFFERS,
//! not in this PR); the only event is [`Event::MessageUpdated`].

use super::*;
use crate::emoji;
use crate::model::{MAX_REACTIONS, Reaction};

/// Held early reactions (oldest dropped first); facts 5.8.
pub(crate) const MAX_HELD_REACTIONS: usize = 128;

/// A reaction waiting for its target, or being applied. No `Debug`.
pub(super) struct HeldReaction {
    /// Canonical ACI of the reactor.
    reactor: String,
    /// Canonical ACI of the target's author.
    author: String,
    /// The conversation the reaction arrived in.
    conv_id: String,
    group: bool,
    target_ts: u64,
    emoji: Zeroizing<String>,
    remove: bool,
    /// The reaction message's own sent timestamp.
    sent_ts: u64,
}

enum Outcome {
    /// No stored message carries the target timestamp.
    Missing,
    /// Refused or nothing to change; nothing was written.
    Dropped,
    /// Written; the message as stored.
    Applied(Box<Message>),
}

impl<B: KvBackend + Clone> Receiver<B> {
    /// Held early reactions (tests).
    #[cfg(test)]
    pub(crate) fn held_reaction_count(&self) -> usize {
        self.held_reactions.borrow().len()
    }

    /// A live reaction from `d.sender`.
    pub(super) async fn on_reaction(
        &self,
        d: &Decrypted,
        dm: sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(target) = data_target(&dm, || Some(Target::direct(d.sender.clone(), None))) else {
            return Ok(vec![]);
        };
        self.apply_reaction(&target, &d.sender.clone(), &dm).await
    }

    /// Our own reaction, from a sent transcript.
    pub(super) async fn on_sent_reaction(
        &self,
        sent: &sp::sync_message::Sent,
        dm: &sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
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
        self.apply_reaction(&target, &me, dm).await
    }

    /// Validate the wire reaction of `dm` and apply or hold it.
    async fn apply_reaction(
        &self,
        target: &Target,
        reactor: &str,
        dm: &sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(r) = dm.reaction.as_ref() else {
            return Ok(vec![]);
        };
        // Desktop asserts an author and a target timestamp, and drops a
        // missing or invalid emoji, a removal's too.
        let (Some(ServiceId::Aci(author)), Some(target_ts)) = (
            parse_service_id(
                r.target_author_aci_binary.as_deref(),
                r.target_author_aci.as_deref(),
            ),
            r.target_sent_timestamp.filter(|t| *t > 0),
        ) else {
            return Ok(vec![]);
        };
        let Some(sent_ts) = dm.timestamp.filter(|t| *t > 0) else {
            return Ok(vec![]);
        };
        let Some(e) = r.emoji.as_deref().filter(|e| emoji::is_emoji(e)) else {
            return Ok(vec![]);
        };
        let h = HeldReaction {
            reactor: reactor.to_owned(),
            author: author.service_id_string(),
            conv_id: target.id.clone(),
            group: target.kind == ConversationKind::Group,
            target_ts,
            emoji: Zeroizing::new(e.to_owned()),
            remove: r.remove.unwrap_or(false),
            sent_ts,
        };
        match self.try_reaction(&h).await? {
            Outcome::Missing => {
                self.hold_reaction(h);
                Ok(vec![])
            }
            Outcome::Dropped => Ok(vec![]),
            Outcome::Applied(m) => Ok(vec![self.updated_event(&m).await?]),
        }
    }

    /// Find the target of `h` and apply it (written once).
    async fn try_reaction(&self, h: &HeldReaction) -> Result<Outcome, CoreError> {
        let mut msg = match locate_target(&self.store, &h.author, h.target_ts).await? {
            Located::Missing => return Ok(Outcome::Missing),
            Located::Dropped => return Ok(Outcome::Dropped),
            Located::Found(m) => *m,
        };
        if msg.conv_id != h.conv_id || msg.sender != h.author || msg.deleted {
            return Ok(Outcome::Dropped);
        }
        if !self.may_react(&msg, h).await? {
            return Ok(Outcome::Dropped);
        }
        let before = msg.reactions.clone();
        let ours = h.reactor == self.our_aci_str();
        let list = &mut msg.reactions;
        if h.remove {
            if ours {
                list.retain(|r| !(r.reactor == h.reactor && r.sent_ts <= h.sent_ts));
            } else {
                list.retain(|r| r.reactor != h.reactor);
            }
        } else {
            let new = Reaction {
                reactor: h.reactor.clone(),
                emoji: (*h.emoji).clone(),
                sent_ts: h.sent_ts,
            };
            let stored = list.iter().find(|r| r.reactor == h.reactor).cloned();
            list.retain(|r| r.reactor != h.reactor);
            let winner = match stored {
                // Our own: the greater `sent_ts`, a tie to the new one.
                Some(old) if ours && old.sent_ts > new.sent_ts => old,
                _ => new,
            };
            if list.len() >= MAX_REACTIONS {
                return Ok(Outcome::Dropped);
            }
            list.push(winner);
        }
        if msg.reactions == before {
            return Ok(Outcome::Dropped);
        }
        put_message(&self.store, &msg).await?;
        Ok(Outcome::Applied(Box::new(msg)))
    }

    /// Who may react to `msg` (facts 5.3): us always; else a member of the
    /// group, or the peer of a direct chat, and on our outgoing message
    /// only someone it was sent to.
    async fn may_react(&self, msg: &Message, h: &HeldReaction) -> Result<bool, CoreError> {
        if h.reactor == self.our_aci_str() {
            return Ok(true);
        }
        if h.group {
            let group = absent_if_undecodable(get_group(&self.store, &msg.conv_id).await)?;
            let member = group
                .as_ref()
                .and_then(|g| g.state.as_ref())
                .is_some_and(|s| {
                    s.members
                        .iter()
                        .any(|(a, _)| a.service_id_string() == h.reactor)
                });
            if !member {
                return Ok(false);
            }
            if msg.outgoing && msg.status == MessageStatus::Failed {
                return Ok(false);
            }
            Ok(!(msg.outgoing
                && msg
                    .not_delivered
                    .iter()
                    .any(|a| a.service_id_string() == h.reactor)))
        } else {
            Ok(h.reactor == msg.conv_id && !(msg.outgoing && msg.status == MessageStatus::Failed))
        }
    }

    fn hold_reaction(&self, h: HeldReaction) {
        let mut held = self.held_reactions.borrow_mut();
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
    ) -> Result<Vec<Event>, CoreError> {
        if self.held_reactions.borrow().is_empty() {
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
        let mine: Vec<HeldReaction> = {
            let mut held = self.held_reactions.borrow_mut();
            let mut taken = vec![];
            let mut i = 0;
            while i < held.len() {
                let h = &held[i];
                if h.author == fresh.sender
                    && h.conv_id == fresh.conv_id
                    && stamps.contains(&h.target_ts)
                {
                    taken.push(held.remove(i));
                } else {
                    i += 1;
                }
            }
            taken
        };
        let mut last = None;
        for h in &mine {
            if let Outcome::Applied(m) = self.try_reaction(h).await? {
                last = Some(m);
            }
        }
        match last {
            Some(m) => Ok(vec![self.updated_event(&m).await?]),
            None => Ok(vec![]),
        }
    }
}
