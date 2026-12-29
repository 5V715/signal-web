// SPDX-License-Identifier: AGPL-3.0-only

//! Typing indicators (signal-facts §11): who is typing where, in memory
//! only. Nothing here is ever stored.
//!
//! [`Incoming`] keeps one deadline per (conversation, sender, device), as
//! Desktop's `notifyTyping` keeps one timer per `senderId.senderDevice`
//! token (conv L6191-6267): a STARTED (re)arms it for
//! [`TYPING_TIMEOUT_MS`], a STOPPED clears it. Events go per (conversation,
//! sender), as the UI keys typers by sender: `on` when its first device
//! starts, `off` when its last device stops or expires. The receiver
//! validates the `TypingMessage`s first (drop rules) and queues them as
//! [`TypingSeen`]; the client applies them after the batch commit.
//!
//! Bounded: at most [`MAX_TYPING`] entries; a new typer past that is
//! ignored, an existing one still refreshes. `Debug` prints counts only.
//!
//! [`Outgoing`] is Desktop's send throttle for our own typing (conv L555,
//! L1305-1355): the first bump of a chat queues a STARTED and arms a
//! [`REFRESH_MS`] refresh (another STARTED each time it runs out); every
//! bump re-arms a [`PAUSE_MS`] pause, whose end queues a STOPPED and
//! forgets the chat. Bumps are throttled to one per [`BUMP_THROTTLE_MS`]
//! with a trailing run, as lodash's `throttle`.
//! The client's typing worker ticks it at its deadlines and sends what is
//! queued; at most [`MAX_TYPING_OUT`] chats are tracked.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::model::{Event, TypingChange};

/// A typer goes off this long after its last STARTED (Desktop conv
/// L6233-6249; Android `TypingStatusRepository` L31).
pub(crate) const TYPING_TIMEOUT_MS: u64 = 15_000;

/// Most (conversation, sender, device) entries kept, and most distinct
/// (conversation, sender) pairs a receive batch ([`Batch`]) or the
/// receiver's queue takes typing messages from (INFERRED: Desktop shows 3
/// avatars and "+N").
pub(crate) const MAX_TYPING: usize = 64;

/// While we type, a STARTED goes again this often (Desktop
/// `setTypingRefreshTimer`, conv L1305-1355; Android `TypingStatusSender`
/// L20-21).
pub(crate) const REFRESH_MS: u64 = 10_000;

/// This long after our last keystroke a STOPPED goes (Desktop
/// `setTypingPauseTimer`, conv L1305-1355; Android `TypingStatusSender`
/// L20-21).
pub(crate) const PAUSE_MS: u64 = 3_000;

/// Bumps run at most once per this long (Desktop
/// `throttle(bumpTyping, 300)`, conv L555: lodash's, leading and trailing,
/// CONFIRMED by lodash 4.18.1 `throttle.js` L52-53).
pub(crate) const BUMP_THROTTLE_MS: u64 = 300;

/// Most chats [`Outgoing`] tracks at once (a hostile renderer's flood of
/// chats is bounded; INFERRED).
pub(crate) const MAX_TYPING_OUT: usize = 8;

/// One validated `TypingMessage`: `sender` (a canonical ACI string) on
/// `device` started (`true`) or stopped typing in `conv_id`. `Debug`
/// prints the action only.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct TypingSeen {
    pub conv_id: String,
    pub sender: String,
    pub device: u32,
    pub started: bool,
}

impl fmt::Debug for TypingSeen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypingSeen")
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

type Key = (String, String, u32);

/// Who is typing where: the deadline (clock ms) of each (conversation,
/// sender, device). `Debug` prints the count only.
#[derive(Default)]
pub(crate) struct Incoming {
    due: BTreeMap<Key, u64>,
}

impl fmt::Debug for Incoming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Incoming")
            .field("count", &self.due.len())
            .finish()
    }
}

fn event(conv_id: &str, sender: &str, on: bool) -> Event {
    Event::Typing(TypingChange {
        conv_id: conv_id.to_owned(),
        sender: sender.to_owned(),
        on,
    })
}

impl Incoming {
    /// Whether any device of `sender` types in `conv_id`.
    fn pair_on(&self, conv_id: &str, sender: &str) -> bool {
        self.due.keys().any(|(c, s, _)| c == conv_id && s == sender)
    }

    /// Apply `seen` at `now_ms`: a STARTED (re)arms its deadline, a
    /// STOPPED clears it. The event of a pair turning on or off.
    pub(crate) fn apply(&mut self, seen: TypingSeen, now_ms: u64) -> Option<Event> {
        let TypingSeen {
            conv_id,
            sender,
            device,
            started,
        } = seen;
        let key = (conv_id, sender, device);
        if started {
            let deadline = now_ms.saturating_add(TYPING_TIMEOUT_MS);
            if let Some(d) = self.due.get_mut(&key) {
                *d = deadline;
                return None;
            }
            if self.due.len() >= MAX_TYPING {
                return None;
            }
            let was_on = self.pair_on(&key.0, &key.1);
            let (conv_id, sender, _) = &key;
            let ev = (!was_on).then(|| event(conv_id, sender, true));
            self.due.insert(key, deadline);
            ev
        } else {
            self.due.remove(&key)?;
            let (conv_id, sender, _) = &key;
            (!self.pair_on(conv_id, sender)).then(|| event(conv_id, sender, false))
        }
    }

    /// A message from `sender` arrived in `conv_id`: every device of it
    /// stops typing there (Desktop clears that device only; DIFFERS, a
    /// stored message has no device).
    pub(crate) fn message_from(&mut self, conv_id: &str, sender: &str) -> Option<Event> {
        let before = self.due.len();
        self.due
            .retain(|(c, s, _), _| !(c == conv_id && s == sender));
        (self.due.len() != before).then(|| event(conv_id, sender, false))
    }

    /// Drop every entry whose deadline is `now_ms` or earlier; the `off`
    /// events of the pairs that went off.
    pub(crate) fn expire(&mut self, now_ms: u64) -> Vec<Event> {
        let mut gone: Vec<(String, String)> = vec![];
        self.due.retain(|(c, s, _), d| {
            if *d <= now_ms {
                gone.push((c.clone(), s.clone()));
                false
            } else {
                true
            }
        });
        gone.dedup();
        gone.into_iter()
            .filter(|(c, s)| !self.pair_on(c, s))
            .map(|(c, s)| event(&c, &s, false))
            .collect()
    }

    /// Drop every entry; one `off` per pair that was on.
    pub(crate) fn clear_all(&mut self) -> Vec<Event> {
        let mut pairs: Vec<(String, String)> = std::mem::take(&mut self.due)
            .into_keys()
            .map(|(c, s, _)| (c, s))
            .collect();
        pairs.dedup();
        pairs
            .into_iter()
            .map(|(c, s)| event(&c, &s, false))
            .collect()
    }

    /// The (conversation, sender) pairs typing now.
    pub(crate) fn pairs(&self) -> BTreeSet<(String, String)> {
        self.due
            .keys()
            .map(|(c, s, _)| (c.clone(), s.clone()))
            .collect()
    }

    /// Drop every device of the pairs in `gone` (a block hides them); one
    /// `off` per pair that was on.
    pub(crate) fn drop_pairs(&mut self, gone: &BTreeSet<(String, String)>) -> Vec<Event> {
        if gone.is_empty() {
            return vec![];
        }
        let on = self.pairs();
        self.due
            .retain(|(c, s, _), _| !gone.contains(&(c.clone(), s.clone())));
        on.intersection(gone)
            .map(|(c, s)| event(c, s, false))
            .collect()
    }

    /// The earliest deadline, if anyone types.
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.due.values().min().copied()
    }

    /// Entries (conversation, sender, device) kept.
    #[cfg_attr(not(test), expect(dead_code))]
    pub(crate) fn len(&self) -> usize {
        self.due.len()
    }
}

/// One receive batch's typing work, in envelope order (Desktop handles
/// each envelope in turn: `onTyping`, then `onNewMessage` clears its
/// sender, conv L1606-1624), applied after the batch's commit
/// ([`Self::apply`]). A typing message of a (conversation, sender) pair new
/// to the batch is dropped once [`MAX_TYPING`] pairs are in it, so one
/// sender's flood cannot crowd the others out; the ops are bounded by the
/// batch's envelopes. `Debug` prints counts only.
#[derive(Default)]
pub(crate) struct Batch {
    ops: Vec<Op>,
    pairs: BTreeSet<(String, String)>,
}

enum Op {
    Seen(TypingSeen),
    MessageFrom(String, String),
}

impl fmt::Debug for Batch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Batch")
            .field("ops", &self.ops.len())
            .field("pairs", &self.pairs.len())
            .finish()
    }
}

impl Batch {
    /// A validated typing message, next in the batch.
    pub(crate) fn seen(&mut self, seen: TypingSeen) {
        let pair = (seen.conv_id.clone(), seen.sender.clone());
        if !self.pairs.contains(&pair) {
            if self.pairs.len() >= MAX_TYPING {
                return;
            }
            self.pairs.insert(pair);
        }
        self.ops.push(Op::Seen(seen));
    }

    /// A message from `sender` in `conv_id`, next in the batch.
    pub(crate) fn message_from(&mut self, conv_id: &str, sender: &str) {
        self.ops
            .push(Op::MessageFrom(conv_id.to_owned(), sender.to_owned()));
    }

    /// Apply the ops in order at `now_ms`; the `typing` changes, in order.
    pub(crate) fn apply(self, incoming: &mut Incoming, now_ms: u64) -> Vec<Event> {
        self.ops
            .into_iter()
            .filter_map(|op| match op {
                Op::Seen(seen) => incoming.apply(seen, now_ms),
                Op::MessageFrom(c, s) => incoming.message_from(&c, &s),
            })
            .collect()
    }
}

/// One chat's send timers (clock ms) and its queued value.
struct Slot {
    /// When the next refresh STARTED is due; `None`: no refresh timer
    /// (Desktop's `typingRefreshTimer` unset).
    refresh_due: Option<u64>,
    /// When the STOPPED is due; `None`: the pause ran out (or the chat
    /// was cleared).
    pause_due: Option<u64>,
    /// The last bump that ran (the throttle's leading edge or its
    /// trailing run; lodash's `lastInvokeTime`).
    last_bump: u64,
    /// When the throttle's trailing run is due: a bump came within
    /// [`BUMP_THROTTLE_MS`] of `last_bump` (lodash `throttle`'s default
    /// `trailing: true`).
    trailing_due: Option<u64>,
    /// The value to send, coalesced (`true` STARTED; Desktop's
    /// `#lastIsTyping`, the last wins).
    pending: Option<bool>,
    /// A STARTED of this chat went out ([`Outgoing::sent`]) and no
    /// STOPPED since.
    started_out: bool,
    /// A STARTED was taken ([`Outgoing::take_pending`]) and its answer is
    /// not back yet: it may be on the wire, so [`Outgoing::setting_off`]
    /// keeps the chat until [`Outgoing::sent`] or
    /// [`Outgoing::send_failed`] says.
    in_flight: bool,
    /// The setting went off while this chat was tracked
    /// ([`Outgoing::setting_off`]): it only waits for its one STOPPED,
    /// until a bump (the setting is on again) ends it.
    draining: bool,
    /// Which tracking of the chat this is ([`Outgoing::generation`]).
    generation: u64,
}

impl Slot {
    fn idle(&self) -> bool {
        self.refresh_due.is_none()
            && self.pause_due.is_none()
            && self.trailing_due.is_none()
            && self.pending.is_none()
    }
}

/// Our own typing, per chat ([`Self::bump`] on each keystroke): what to
/// send and when. Memory only; `Debug` prints the count only.
#[derive(Default)]
pub(crate) struct Outgoing {
    chats: BTreeMap<String, Slot>,
    /// The generation the next new slot gets.
    next_generation: u64,
}

impl fmt::Debug for Outgoing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outgoing")
            .field("count", &self.chats.len())
            .finish()
    }
}

impl Outgoing {
    /// We typed in `conv_id` at `now_ms` (Desktop's `throttledBumpTyping`,
    /// conv L555: lodash `throttle(bumpTyping, 300)`, leading and trailing).
    /// A bump [`BUMP_THROTTLE_MS`] or more after the last one that ran runs
    /// at once ([`Self::run_bump`]); a closer one makes one trailing run at
    /// the end of that window ([`Self::tick`]). Ignored for a new chat when
    /// [`MAX_TYPING_OUT`] are tracked. `true` when the worker must wake: a
    /// value was queued, or a trailing run was armed.
    pub(crate) fn bump(&mut self, conv_id: &str, now_ms: u64) -> bool {
        let slot = match self.chats.get_mut(conv_id) {
            Some(slot) => {
                if now_ms.saturating_sub(slot.last_bump) < BUMP_THROTTLE_MS {
                    if slot.trailing_due.is_some() {
                        return false;
                    }
                    slot.trailing_due = Some(slot.last_bump.saturating_add(BUMP_THROTTLE_MS));
                    return true;
                }
                slot
            }
            None => {
                if self.chats.len() >= MAX_TYPING_OUT {
                    return false;
                }
                let generation = self.next_generation;
                self.next_generation = generation.wrapping_add(1);
                self.chats.entry(conv_id.to_owned()).or_insert(Slot {
                    refresh_due: None,
                    pause_due: None,
                    last_bump: now_ms,
                    trailing_due: None,
                    pending: None,
                    started_out: false,
                    in_flight: false,
                    draining: false,
                    generation,
                })
            }
        };
        Self::run_bump(slot, now_ms)
    }

    /// Desktop `bumpTyping` (conv L1305-1317) at `at_ms`: no refresh timer
    /// yet queues a STARTED and arms one; the pause is always re-armed.
    /// `true` when a value was queued.
    /// A bump means the setting is on (`composing` checks it), so the chat
    /// is no longer draining.
    fn run_bump(slot: &mut Slot, at_ms: u64) -> bool {
        slot.draining = false;
        slot.last_bump = at_ms;
        slot.trailing_due = None;
        slot.pause_due = Some(at_ms.saturating_add(PAUSE_MS));
        if slot.refresh_due.is_some() {
            return false;
        }
        slot.refresh_due = Some(at_ms.saturating_add(REFRESH_MS));
        slot.pending = Some(true);
        true
    }

    /// Run the timers due at `now_ms`: a pause that ran out queues the
    /// STOPPED and stops the refresh (Desktop `onTypingPauseTimeout`,
    /// conv L1344-1349), else a refresh queues a STARTED and re-arms itself
    /// (`onTypingRefreshTimeout`, conv L1305-1355).
    /// A trailing bump that is due runs first, at its own time.
    pub(crate) fn tick(&mut self, now_ms: u64) {
        for slot in self.chats.values_mut() {
            if let Some(t) = slot.trailing_due.filter(|&t| t <= now_ms) {
                Self::run_bump(slot, t);
            }
            if slot.pause_due.is_some_and(|d| d <= now_ms) {
                slot.pause_due = None;
                slot.refresh_due = None;
                slot.pending = Some(false);
            } else if slot.refresh_due.is_some_and(|d| d <= now_ms) {
                slot.refresh_due = Some(now_ms.saturating_add(REFRESH_MS));
                slot.pending = Some(true);
            }
        }
        self.chats.retain(|_, s| !s.idle());
    }

    /// A message was sent in `conv_id`: forget it, with no STOPPED
    /// (Desktop `clearTypingTimers`, conv L4448).
    pub(crate) fn clear(&mut self, conv_id: &str) {
        self.chats.remove(conv_id);
    }

    /// The connection ended: forget every chat (nothing can be sent).
    pub(crate) fn clear_all(&mut self) {
        self.chats.clear();
    }

    /// The setting went off: no refresh and no pending STARTED any more. A
    /// chat whose STARTED went out, or is on the wire, keeps its pause, so
    /// exactly one STOPPED follows at the pause (Desktop's pause timeout and
    /// `sendTypingMessage` do not check the setting, conv L1344-1349,
    /// L1497-1528); every other chat is forgotten.
    pub(crate) fn setting_off(&mut self) {
        self.chats.retain(|_, s| {
            // A STARTED on the wire may reach the peer: it owes the STOPPED
            // too, unless its send fails ([`Self::send_failed`]).
            if !s.started_out && !s.in_flight {
                return false;
            }
            s.draining = true;
            s.refresh_due = None;
            s.trailing_due = None;
            if s.pending == Some(true) {
                s.pending = None;
            }
            !s.idle()
        });
    }

    /// The queued values, one per chat (`true` STARTED), and clears them;
    /// a chat with nothing left is forgotten.
    pub(crate) fn take_pending(&mut self) -> Vec<(String, bool)> {
        let mut out = vec![];
        for (conv_id, slot) in &mut self.chats {
            if let Some(v) = slot.pending.take() {
                if v {
                    slot.in_flight = true;
                }
                out.push((conv_id.clone(), v));
            }
        }
        self.chats.retain(|_, s| !s.idle());
        out
    }

    /// A value taken from [`Self::take_pending`] for `conv_id`, while its
    /// tracking was `generation` ([`Self::generation`]), went out
    /// (`started`: a STARTED). Only then does the chat owe a STOPPED after
    /// [`Self::setting_off`]; a skipped or failed STARTED told nobody, and
    /// a late answer for an ended tracking says nothing about a newer one.
    pub(crate) fn sent(&mut self, conv_id: &str, started: bool, generation: Option<u64>) {
        if let Some(slot) = self.chats.get_mut(conv_id)
            && Some(slot.generation) == generation
        {
            slot.started_out = started;
            slot.in_flight = false;
        }
    }

    /// A value taken from [`Self::take_pending`] for `conv_id` (tracking
    /// `generation`) was skipped or failed: nobody was told. A chat kept
    /// by [`Self::setting_off`] only for that STARTED is forgotten, so no
    /// STOPPED goes while the setting is off; otherwise nothing changes
    /// (the next refresh tries again).
    pub(crate) fn send_failed(&mut self, conv_id: &str, generation: Option<u64>) {
        if let Some(slot) = self.chats.get_mut(conv_id)
            && Some(slot.generation) == generation
        {
            slot.in_flight = false;
            if slot.draining && !slot.started_out {
                self.chats.remove(conv_id);
            }
        }
    }

    /// Whether `conv_id` is tracked now.
    pub(crate) fn tracks(&self, conv_id: &str) -> bool {
        self.chats.contains_key(conv_id)
    }

    /// The generation of `conv_id`'s tracking, `None` when it is not
    /// tracked. A [`Self::clear`] (a message sent) ends it, and a later
    /// bump starts a new one: a STARTED taken before the clear is no longer
    /// current, so it is not sent after the message.
    pub(crate) fn generation(&self, conv_id: &str) -> Option<u64> {
        self.chats.get(conv_id).map(|s| s.generation)
    }

    /// The earliest timer, if any chat has one.
    pub(crate) fn next_due(&self) -> Option<u64> {
        self.chats
            .values()
            .flat_map(|s| [s.refresh_due, s.pause_due, s.trailing_due])
            .flatten()
            .min()
    }
}

#[cfg(test)]
mod tests;
