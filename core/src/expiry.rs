// SPDX-License-Identifier: AGPL-3.0-only

//! Disappearing messages: Signal server time (`ServerTime`), the expiry
//! index and the sweep that deletes expired messages.
//!
//! # Timers (Signal's rule)
//!
//! A message with a timer carries `expires_in_ms`; `expires_at` (Signal
//! server time) is set when the timer starts: incoming messages when they
//! are read on any device (a read sync from the phone, or a read here),
//! outgoing ones at send time (live sends and sent-sync transcripts), and
//! imported ones from the archive's `expireStartDate`. A conversation's
//! timer (`Conversation.expire_timer_s`) changes with timer-change messages
//! (`DataMessage.flags` `EXPIRATION_TIMER_UPDATE`) and is put on every
//! outgoing message.
//!
//! # Index (`expiry` namespace)
//!
//! Every message whose timer has started has an entry
//! `<expires_at, 20 digits>.<message id>` -> conversation id, so the sweep
//! lists only those entries, never all messages. A timer that should run
//! but whose start could not be stamped with server time (none known yet)
//! has a pending entry `p.<message id>`; the next sweep starts it at its own
//! server time (later than the real start, never earlier). Entries whose
//! message is gone or carries another `expires_at` are stale and dropped.
//!
//! # Sweep ([`sweep`])
//!
//! Compares against Signal server time only, never the local clock (a wrong
//! browser clock must not wipe the vault). Deleting a message removes, in
//! this order (a commit in between leaves a state the next sweep finishes):
//! its auto-keep queue entries, kept media (index entries and chunks), media
//! index entries ([`crate::media`]) and `msgidx` entry, then the message record (with its attachment pointers),
//! then the index entry. The client runs it once server time is known, every
//! [`SWEEP_INTERVAL_MS`] while connected and during a history import (after
//! its first and last batch, and at most every [`SWEEP_INTERVAL_MS`] of
//! server time in between), holding the keep lock and the receiver's
//! persist lock, then
//! commits and emits [`Event::MessageRemoved`] and
//! [`Event::ConversationUpdated`].

use crate::CoreError;
use crate::attachment::MAX_ATTACHMENT_BYTES;
use crate::chat::Clock;
use crate::kept::{
    self, KeptRecord, NS_KEEPQ, NS_KEPT, NS_KEPT_INDEX, attachment_id, chunk_count, chunk_key,
};
use crate::media;
use crate::model::{
    CallIndexRecord, Event, MAX_ATTACHMENTS_PER_MESSAGE, Message, MessageStatus, NS_CALLIDX,
};
use crate::receive::{
    NS_MSGIDX, get_conversation, get_message, msg_ns, put_conversation, put_message, titled,
};
use crate::store::{EncryptedStore, KvBackend};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::task::{Poll, Waker};

pub(crate) const NS_EXPIRY: &str = "expiry";
const PENDING: &str = "p.";

/// How often the client sweeps while connected.
pub const SWEEP_INTERVAL_MS: u64 = 60_000;

/// Server timestamps before this (2020-01-01) are not plausible.
const MIN_PLAUSIBLE_MS: u64 = 1_577_836_800_000;
/// Server timestamps from this on (2100-01-01) are not plausible.
const MAX_PLAUSIBLE_MS: u64 = 4_102_444_800_000;
/// A server timestamp further than this from the last accepted one is not
/// plausible within one session.
const MAX_JUMP_MS: u64 = 366 * 24 * 3_600_000;
/// Server time extrapolated further than this (local clock time since the
/// last timestamp) is stale: the local clock may have jumped. Keepalive
/// answers bring a new timestamp every 30 s.
pub(crate) const FRESH_MS: u64 = 120_000;

/// Signal server time, learned from the `X-Signal-Timestamp` header of the
/// chat connection's pushes and responses (keepalive answers included).
/// "Server now" is the last server timestamp plus the local [`Clock`] time
/// since it arrived (the offset of server time from the local clock); the
/// local clock alone is never used as server time. Implausible timestamps
/// (before 2020, from 2100 on, more than a year from the last accepted one,
/// or an offset outside `i64`) are ignored, never replaced by the local
/// clock. Unknown until the first accepted timestamp of a session; cleared
/// on teardown.
#[derive(Default)]
pub(crate) struct ServerTime {
    /// (server ms, local ms) of the last accepted timestamp.
    last: Cell<Option<(u64, u64)>>,
    wakers: RefCell<Vec<Waker>>,
}

impl ServerTime {
    /// Record that the server said `server_ms` at local time `local_ms`.
    /// `false` (and nothing changes) if the value is not plausible.
    pub(crate) fn observe(&self, server_ms: u64, local_ms: u64) -> bool {
        if !(MIN_PLAUSIBLE_MS..MAX_PLAUSIBLE_MS).contains(&server_ms)
            || i64::try_from(i128::from(server_ms) - i128::from(local_ms)).is_err()
        {
            return false;
        }
        if let Some((last, _)) = self.last.get()
            && server_ms.abs_diff(last) > MAX_JUMP_MS
        {
            return false;
        }
        self.last.set(Some((server_ms, local_ms)));
        for w in self.wakers.borrow_mut().drain(..) {
            w.wake();
        }
        true
    }

    /// The offset of server time from the local clock (ms), if known.
    pub(crate) fn offset_ms(&self) -> Option<i64> {
        let (server, local) = self.last.get()?;
        i64::try_from(i128::from(server) - i128::from(local)).ok()
    }

    /// Server time at local time `local_ms`, if known.
    pub(crate) fn now_ms(&self, local_ms: u64) -> Option<u64> {
        Some(local_ms.saturating_add_signed(self.offset_ms()?))
    }

    /// [`Self::now_ms`], but only while the last timestamp is at most
    /// [`FRESH_MS`] old by the local clock (either direction): after a jump
    /// of the local clock it is `None` until the next timestamp.
    pub(crate) fn fresh_now_ms(&self, local_ms: u64) -> Option<u64> {
        let (_, local) = self.last.get()?;
        if local_ms.abs_diff(local) > FRESH_MS {
            return None;
        }
        self.now_ms(local_ms)
    }

    /// Fresh server time now ([`Self::fresh_now_ms`]), waiting for the next
    /// timestamp if none came yet or the last one is stale (the local clock
    /// jumped).
    pub(crate) async fn wait_now_ms(&self, clock: &impl Clock) -> u64 {
        futures::future::poll_fn(|cx| match self.fresh_now_ms(clock.now_ms()) {
            Some(t) => Poll::Ready(t),
            None => {
                let mut w = self.wakers.borrow_mut();
                if !w.iter().any(|x| x.will_wake(cx.waker())) {
                    w.push(cx.waker().clone());
                }
                Poll::Pending
            }
        })
        .await
    }

    pub(crate) fn clear(&self) {
        self.last.set(None);
    }

    /// Record the `x-signal-timestamp` of `headers`, if any.
    pub(crate) fn observe_headers(&self, headers: &[String], local_ms: u64) {
        if let Some(ts) = crate::client::header_value(headers, "x-signal-timestamp")
            .and_then(|v| v.parse::<u64>().ok())
        {
            self.observe(ts, local_ms);
        }
    }
}

fn timed_key(at: u64, msg_id: &str) -> String {
    format!("{at:020}.{msg_id}")
}

fn pending_key(msg_id: &str) -> String {
    format!("{PENDING}{msg_id}")
}

/// Start `m`'s timer at server time `now_ms` if it has one that has not
/// started; `true` if it was started.
pub(crate) fn start_timer(m: &mut Message, now_ms: u64) -> bool {
    match (m.expires_in_ms, m.expires_at) {
        (Some(t), None) => {
            m.expires_at = Some(now_ms.saturating_add(t));
            true
        }
        _ => false,
    }
}

/// Index `m` (buffered) as stored now: started timers by `expires_at`;
/// timers that should run (outgoing, or read) but have no start yet as
/// pending. Messages without a timer, or unread incoming ones, get nothing.
pub(crate) async fn track<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    track_with(store, m, true).await
}

/// [`track`] for a message about to be written for the first time (the
/// history import): never deletes a pending entry, which can only belong
/// to a stored copy that wins over this one.
pub(crate) async fn track_new<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    track_with(store, m, false).await
}

async fn track_with<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
    drop_pending: bool,
) -> Result<(), CoreError> {
    match (m.expires_in_ms, m.expires_at) {
        (_, Some(at)) => {
            store
                .put(NS_EXPIRY, &timed_key(at, &m.id), &m.conv_id)
                .await?;
            if drop_pending {
                store.delete(NS_EXPIRY, &pending_key(&m.id)).await?;
            }
            Ok(())
        }
        (Some(_), None) if m.outgoing || m.status == MessageStatus::Read => {
            store.put(NS_EXPIRY, &pending_key(&m.id), &m.conv_id).await
        }
        _ => Ok(()),
    }
}

/// Delete every call tombstone whose expiry day is over at server time
/// `now_server_ms` (buffered; [`CallIndexRecord::tombstone_expired`]: kept
/// [`crate::model::TOMBSTONE_DAYS`] days after the deletion, owner ruling).
/// How many went. An unreadable entry is left (it counts as a tombstone).
///
/// It reads every `callidx` entry, so [`sweep_with`] runs it at most once
/// per server day ([`expire_tombstones_daily`]).
async fn remove_expired_tombstones<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    now_server_ms: u64,
) -> Result<usize, CoreError> {
    let mut n = 0;
    for (key, rec) in store
        .list_with_lenient(NS_CALLIDX, CallIndexRecord::decode)
        .await?
    {
        if rec.tombstone_expired(now_server_ms) {
            store.delete(NS_CALLIDX, &key).await?;
            n += 1;
        }
    }
    Ok(n)
}

/// [`remove_expired_tombstones`] on the first sweep of a server day
/// (review N3): `last` holds the day done last (`None`: none yet this
/// session); a sweep on that day or an earlier one (server time stepping
/// back) does nothing. A tombstone expires on a day boundary, so once a
/// day loses nothing but up to a day of its 45. `last` moves before the
/// caller's commit: a failed commit retries the next day.
async fn expire_tombstones_daily<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    now_server_ms: u64,
    last: &Cell<Option<u64>>,
) -> Result<usize, CoreError> {
    let today = now_server_ms / 86_400_000;
    if last.get().is_some_and(|d| d >= today) {
        return Ok(0);
    }
    let n = remove_expired_tombstones(store, now_server_ms).await?;
    last.set(Some(today));
    Ok(n)
}

/// Drop `m`'s index entries (timed and pending; buffered), for a message
/// deleted outside the sweep.
pub(crate) async fn untrack<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    if let Some(at) = m.expires_at {
        store.delete(NS_EXPIRY, &timed_key(at, &m.id)).await?;
    }
    store.delete(NS_EXPIRY, &pending_key(&m.id)).await
}

/// What a sweep did (see [`sweep_with`]).
#[derive(Debug, Default)]
pub(crate) struct Swept {
    /// `MessageRemoved` per deleted message, then `ConversationUpdated` per
    /// conversation that lost messages.
    pub events: Vec<Event>,
    /// Ids of the deleted messages.
    pub removed: Vec<String>,
    /// Deleted kept chunks (`kept` keys): evict them from the vault client's
    /// cache once committed.
    pub chunks: Vec<String>,
    /// Replies whose copied quote of a removed message was wiped (their
    /// records as written): the client emits `MessageUpdated` for each
    /// that is not removed itself, after the commit.
    pub cleared: Vec<Message>,
    /// Pending timers started.
    pub started: usize,
    /// Expired call tombstones removed ([`expire_tombstones_daily`]).
    pub tombstones: usize,
    /// A storage error reading a name record for a conversation's title.
    /// It comes after every write of the sweep (they stand); that
    /// conversation has no `ConversationUpdated` in `events`. Commit and
    /// emit `events` first, then report it.
    pub title_error: Option<CoreError>,
}

impl Swept {
    pub(crate) fn is_empty(&self) -> bool {
        self.removed.is_empty() && self.started == 0 && self.tombstones == 0
    }
}

/// Delete every message whose timer ran out by Signal server time
/// `now_server_ms` (see the module docs); start pending timers. Writes are
/// buffered (the caller commits, then emits the events, then reports
/// [`Swept::title_error`]). The caller holds the receiver's persist lock
/// (conversation updates). Tests only: the client uses [`sweep_with`].
#[cfg(test)]
pub(crate) async fn sweep<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    now_server_ms: u64,
) -> Result<Swept, CoreError> {
    sweep_with(
        store,
        now_server_ms,
        kept::KEPT_CHUNK_BYTES,
        "",
        &Cell::default(),
    )
    .await
}

/// [`sweep`] with the kept chunk size (tests lower it), our ACI `own`
/// (the titles of the conversation updates: Note to Self,
/// [`crate::receive::titled`]) and the server day whose expired call
/// tombstones went last (`tombstone_day`; [`expire_tombstones_daily`]:
/// at most once per server day).
pub(crate) async fn sweep_with<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    now_server_ms: u64,
    chunk: usize,
    own: &str,
    tombstone_day: &Cell<Option<u64>>,
) -> Result<Swept, CoreError> {
    let mut out = Swept::default();
    // Unread incoming messages removed, by conversation.
    let mut convs: BTreeMap<String, u32> = BTreeMap::new();
    for (key, conv_id) in store.list::<String>(NS_EXPIRY).await? {
        if let Some(msg_id) = key.strip_prefix(PENDING) {
            match get_message(store, &conv_id, msg_id).await? {
                Some(mut m) => {
                    if start_timer(&mut m, now_server_ms) {
                        // The new entry (it drops this one), then the
                        // message.
                        track(store, &m).await?;
                        put_message(store, &m).await?;
                        out.started += 1;
                    } else {
                        // Started meanwhile (it has its own entry) or no
                        // timer.
                        store.delete(NS_EXPIRY, &key).await?;
                    }
                }
                None => store.delete(NS_EXPIRY, &key).await?,
            }
            continue;
        }
        let Some((at, msg_id)) = key
            .split_once('.')
            .and_then(|(at, id)| Some((at.parse::<u64>().ok()?, id)))
        else {
            store.delete(NS_EXPIRY, &key).await?;
            continue;
        };
        if at > now_server_ms {
            continue;
        }
        match get_message(store, &conv_id, msg_id).await? {
            Some(m) if m.expires_at.is_some_and(|a| a <= now_server_ms) => {
                remove(store, &m, chunk, &mut out).await?;
                if !m.outgoing && m.status != MessageStatus::Read {
                    *convs.entry(m.conv_id.clone()).or_default() += 1;
                } else {
                    convs.entry(m.conv_id.clone()).or_default();
                }
                out.events.push(Event::MessageRemoved {
                    conv_id: m.conv_id.clone(),
                    message_id: m.id.clone(),
                });
                out.removed.push(m.id.clone());
            }
            // Gone, or another `expires_at` (stale entry).
            _ => {}
        }
        store.delete(NS_EXPIRY, &key).await?;
    }
    out.tombstones = expire_tombstones_daily(store, now_server_ms, tombstone_day).await?;
    // A reply removed later in the same sweep needs no update.
    out.cleared.retain(|r| !out.removed.contains(&r.id));
    // Every write first (unread fix-ups), then the titles: a storage error
    // reading a name record must not lose the events of what was written.
    let mut updated = Vec::with_capacity(convs.len());
    for (conv_id, unread) in convs {
        let Some(mut c) = get_conversation(store, &conv_id).await? else {
            continue;
        };
        if unread > 0 {
            c.unread = c.unread.saturating_sub(unread);
            put_conversation(store, &c).await?;
        }
        updated.push(c);
    }
    for c in updated {
        match titled(store, own, c).await {
            Ok(conversation) => out.events.push(Event::ConversationUpdated { conversation }),
            Err(e) => {
                out.title_error.get_or_insert(e);
            }
        }
    }
    Ok(out)
}

/// Delete `m`'s kept media (buffered): the keep-queue entry, the index
/// entry and the chunks of every attachment. The deleted chunk keys are
/// added to `evict`, for eviction from the vault client's cache once
/// committed. `chunk` is the kept chunk size.
pub(crate) async fn wipe_kept<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
    chunk: usize,
    evict: &mut Vec<String>,
) -> Result<(), CoreError> {
    let max = u64::from(MAX_ATTACHMENT_BYTES);
    for (index, a) in (0u32..).zip(m.attachments.iter().take(MAX_ATTACHMENTS_PER_MESSAGE)) {
        let id = attachment_id(&m.id, index);
        store.delete(NS_KEEPQ, &id).await?;
        // An unreadable index entry still goes; its chunks follow from the
        // declared size.
        let had = match kept::get_index(store, &id).await {
            Ok(Some(KeptRecord::V1 { chunks, .. })) => chunks,
            _ => 0,
        };
        store.delete(NS_KEPT_INDEX, &id).await?;
        let n = had
            .max(chunk_count(u64::from(a.size).min(max), chunk))
            .min(chunk_count(max, chunk));
        for k in 0..n {
            let key = chunk_key(&id, k);
            store.delete(NS_KEPT, &key).await?;
            evict.push(key);
        }
    }
    Ok(())
}

/// Delete `m` and everything that hangs off it except its index entry
/// (buffered): the sweep, and the removal of a failed message
/// ([`crate::client::Client::remove_failed_message`], which then calls
/// [`untrack`]). Deleted kept chunks are added to `out.chunks`; the
/// replies whose copied quote of `m` was wiped
/// ([`crate::receive::clear_quotes_of`]) to `out.cleared`.
pub(crate) async fn remove<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
    chunk: usize,
    out: &mut Swept,
) -> Result<(), CoreError> {
    // The replies' copies of it go first, while its timestamps are known
    // (a tombstone's went with its delete).
    if !m.deleted {
        for r in crate::receive::clear_quotes_of(store, m).await? {
            out.cleared.retain(|c| c.id != r.id);
            out.cleared.push(r);
        }
    }
    wipe_kept(store, m, chunk, &mut out.chunks).await?;
    media::delete_for_message(store, m).await?;
    crate::receive::drop_edit_index(store, m).await?;
    crate::receive::drop_quote_index(store, m).await?;
    store.delete(NS_MSGIDX, &m.id).await?;
    // A call line's index entry goes with it (maximum security: nothing
    // of the call outlives its line).
    crate::receive::drop_call_index_of(store, m).await?;
    store.delete(&msg_ns(&m.conv_id), &m.id).await
}

#[cfg(test)]
mod tests;
