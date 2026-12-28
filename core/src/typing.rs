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

use std::collections::BTreeMap;
use std::fmt;

use crate::model::Event;

/// A typer goes off this long after its last STARTED (Desktop conv
/// L6233-6249; Android `TypingStatusRepository` L31).
pub(crate) const TYPING_TIMEOUT_MS: u64 = 15_000;

/// Most (conversation, sender, device) entries kept, and most
/// [`TypingSeen`] queued per receive batch (INFERRED: Desktop shows 3
/// avatars and "+N").
pub(crate) const MAX_TYPING: usize = 64;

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
    Event::Typing {
        conv_id: conv_id.to_owned(),
        sender: sender.to_owned(),
        on,
    }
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

#[cfg(test)]
mod tests;
