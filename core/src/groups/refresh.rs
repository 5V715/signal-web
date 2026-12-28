// SPDX-License-Identifier: AGPL-3.0-only

//! Group state refresh: when to fetch a group's state, one fetch in flight
//! per group, and how a fetched state is stored and applied.
//!
//! # When ([`RefreshReason`])
//!
//! - [`RefreshReason::BeforeSend`] fetches when there is no stored state,
//!   when it was fetched [`BEFORE_SEND_STALE_SECS`] or more ago, when a
//!   higher revision than the stored one was seen in this session (see
//!   below), or when its endorsements expire in under
//!   [`ENDORSEMENT_MARGIN_SECS`]. So a membership change we were told about
//!   (even if its `RevisionSeen` fetch failed or was dropped) is never sent
//!   past: a removed member gets nothing and the sender key rotates.
//! - [`RefreshReason::Opened`] (the UI opened the chat) fetches when there
//!   is no stored state, when it was fetched [`STALE_AFTER_SECS`] or more
//!   ago, when a higher revision was seen, or when its endorsements expire
//!   in under [`ENDORSEMENT_MARGIN_SECS`].
//! - The highest revision seen is kept in memory per conversation, noted on
//!   every `RevisionSeen` (whether or not it fetches), and forgotten once a
//!   fetch started after it succeeds (the fetched state is authoritative,
//!   also against a made-up high revision: later notes at or below the
//!   revision so caught up with are ignored).
//! - [`RefreshReason::RevisionSeen`]`(r)` (a received group message carried
//!   revision `r`) fetches when `r` is above the stored revision (or there is
//!   no state), with memory against remote-triggered fetch storms (a fake
//!   high revision, a made-up master key, a group we left): never twice for
//!   the same or a lower `r` in a session (success or failure), and not for
//!   [`BACKOFF_SECS`] of server time after any failed fetch of that group
//!   (without server time: not at all). `Opened` and `BeforeSend` ignore
//!   both (the memory and the backoff apply to `RevisionSeen` only).
//!
//! All times are Signal server time (`GroupEnv::server_now_ms`: fresh
//! `ServerTime`), never the browser clock. Without fresh
//! server time a stored state counts as fresh (nothing is fetched); a group
//! without any state fails with `group state: no server time`.
//!
//! # One in flight (`GroupRefresher::refresh`)
//!
//! Refreshes are keyed by conversation id. A second caller while one runs
//! awaits the first and gets [`RefreshOutcome::Joined`] (or the first's
//! error; [`RefreshOutcome::Fresh`] when the first fetched nothing). The map
//! holds only weak handles: when every caller dropped its refresh, the work
//! is dropped too (no guard is ever left held by an unpolled future), and
//! the next caller starts anew. Entries leave the map when the work ends;
//! dead ones (every caller dropped them) are pruned on the next lookup or
//! insert. A joined run decided for its own reason, so a joiner checks
//! once more for its own: always after `Fresh` (memory, backoff or the
//! revision may have skipped the first, which need not apply to the
//! joiner), and after a fetch for a `RevisionSeen` (its revision may be
//! above the fetched one). Only one re-check per call.
//!
//! # Store and apply
//!
//! The credential and the fetch (`GroupEnv::fetch`: a relay round trip)
//! run with no lock held. Then, under the commit gate and the persist lock
//! (lock order keep → aci → gate → read-sync → persist): the conversation's
//! timer is applied (when the state's revision is above the stored
//! `timer_revision`, or on the first fetch; never from a `NotMember` state,
//! which carries no timer; `timer_revision` advances only when the group
//! conversation exists, so a conversation that appears later still gets
//! the timer), then the group record is written as `V3` with
//! the state (members, title, timer, endorsements, avatar path,
//! `fetched_at` = the server time of the fetch) and the archive title
//! kept. The timer goes
//! first so that an interrupted refresh at worst applies it again later.
//! An avatar path that changed (or went) also deletes the group's stored
//! picture ([`crate::pictures::forget`]). The group's acceptance record
//! gets who added us ([`crate::accept::set_added_by`]): an invite state's
//! `invited_by` when known, none from a `NotMember` state (we left); a
//! member state takes the adder the receiver holds from a verified change
//! at exactly our `joinedAtVersion` ([`Receiver::take_held_adders`]: those
//! at or below the state's revision are decided and dropped, later ones
//! stay held; a `NotMember` state drops them all), else keeps the known
//! one, unless we were a member in the stored state and joined after it (a
//! new membership: none). One commit under the gate makes all of it
//! durable; after it the conversation is reported as
//! `ConversationUpdated` (title, timer; a pinned group without a
//! conversation as its placeholder, signal-facts §7.8), and
//! `PictureUpdated` if a picture was deleted.
//!
//! A failed credential or fetch stores nothing: the previous state stays.
//! A `NotMember` answer (403) is stored like any state (no members, no
//! endorsements), keeping the last known revision, server title and avatar
//! path, so the chat stays readable and recognisable; later `Opened`
//! refreshes follow the 24 h rule, a higher `RevisionSeen` still fetches
//! (once).
//!
//! Errors are fixed strings (no ids, titles or keys).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use async_trait::async_trait;
use futures::FutureExt;
use futures::future::{LocalBoxFuture, Shared, WeakShared};
use libsignal_core::{Aci, Pni};
use zeroize::Zeroizing;

use crate::CoreError;
use crate::groups::state::{GroupState, MembershipStatus};
use crate::model::{Event, GroupInfo, StoredGroupState};
use crate::receive::{
    Receiver, absent_if_undecodable, apply_group_timer, get_group, put_group,
    titled_or_placeholder, wiped_err,
};
use crate::store::{EncryptedStore, KvBackend};

/// A stored state this old (server time) is fetched again on open.
pub const STALE_AFTER_SECS: u64 = 24 * 60 * 60;
/// Endorsements expiring sooner than this (server time) are fetched again.
pub const ENDORSEMENT_MARGIN_SECS: u64 = 2 * 60 * 60;
/// After a failed fetch, no `RevisionSeen` fetch of that group for this
/// long (server time).
pub const BACKOFF_SECS: u64 = 10 * 60;
/// A stored state this old (server time) is fetched again before a send.
pub const BEFORE_SEND_STALE_SECS: u64 = 5 * 60;

/// Why a refresh is asked for (see the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshReason {
    /// The UI opened the group chat.
    Opened,
    /// A received group message carried this revision.
    RevisionSeen(u32),
    /// A message is about to be sent to the group.
    BeforeSend,
}

/// What a refresh did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Fetched and stored a new state.
    Fetched,
    /// The stored state was fresh enough; nothing was fetched.
    Fresh,
    /// Awaited a fetch another caller had started.
    Joined,
}

/// What a refresh needs from the client: server time, the network and the
/// UI. Tests fake it.
#[async_trait(?Send)]
pub(crate) trait GroupEnv<B: KvBackend + Clone> {
    /// Fresh Signal server time now (ms), if known.
    fn server_now_ms(&self) -> Option<u64>;
    /// Today's group auth credential and `GET /v2/groups` for `master_key`
    /// at server time `now_secs` ([`crate::groups::auth::credential_for_today`],
    /// [`crate::groups::fetch::fetch_group`]). Relay round trips: called
    /// with no lock held.
    async fn fetch(
        &self,
        store: &EncryptedStore<B>,
        aci: Aci,
        pni: Option<Pni>,
        master_key: &[u8; 32],
        now_secs: u64,
    ) -> Result<GroupState, CoreError>;
    /// Report `event` to the UI (dropped when none listens).
    fn emit(&self, event: &Event);
    /// A conversation could not be read for its event (counted, no content).
    fn title_failed(&self);
}

type WorkFuture = LocalBoxFuture<'static, Result<RefreshOutcome, Rc<CoreError>>>;
type Work = Shared<WorkFuture>;

/// Refreshes the group states of one unlocked account (see the module
/// docs). Lives on the client session.
pub(crate) struct GroupRefresher<B: KvBackend + Clone> {
    inner: Rc<Inner<B>>,
}

impl<B: KvBackend + Clone> Clone for GroupRefresher<B> {
    /// Another handle to the same refresher (same in-flight map).
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

struct Inner<B: KvBackend + Clone> {
    store: Rc<EncryptedStore<B>>,
    receiver: Rc<Receiver<B>>,
    env: Rc<dyn GroupEnv<B>>,
    aci: Aci,
    pni: Option<Pni>,
    /// Weak: see the module docs ("One in flight").
    in_flight: RefCell<HashMap<String, WeakShared<WorkFuture>>>,
    /// The highest revision a `RevisionSeen` fetch was attempted for, per
    /// conversation (success or failure); lower or equal ones are skipped.
    attempted: RefCell<HashMap<String, u32>>,
    /// Server time (s) of the last failed fetch per conversation: no
    /// `RevisionSeen` fetch for [`BACKOFF_SECS`] after it.
    failed_at: RefCell<HashMap<String, u64>>,
    /// The highest revision seen per conversation (every `RevisionSeen`),
    /// until a fetch started after it succeeds: `Opened` and `BeforeSend`
    /// fetch while it is above the stored revision.
    highest_seen: RefCell<HashMap<String, u32>>,
    /// The highest seen revision a successful fetch caught up with, per
    /// conversation: notes at or below it are ignored (a made-up high
    /// revision repeated does not re-arm `Opened`/`BeforeSend` fetches).
    seen_settled: RefCell<HashMap<String, u32>>,
}

/// `e` again (`CoreError` is not `Clone`; a shared result is handed to
/// every waiter).
pub(crate) fn copy_err(e: &CoreError) -> CoreError {
    match e {
        CoreError::BadPassphrase => CoreError::BadPassphrase,
        CoreError::Storage(s) => CoreError::Storage(s.clone()),
        CoreError::Decode(s) => CoreError::Decode(s.clone()),
        CoreError::Protocol(s) => CoreError::Protocol(s.clone()),
        CoreError::Network(s) => CoreError::Network(s.clone()),
        CoreError::AuthFailed(c) => CoreError::AuthFailed(*c),
    }
}

fn perr(msg: &str) -> CoreError {
    CoreError::Protocol(format!("group state: {msg}"))
}

/// Whether stored state `s` needs a fetch for `reason` at server second
/// `now_secs`, `seen` being the highest revision seen (if any).
fn needs_fetch(
    s: &StoredGroupState,
    reason: RefreshReason,
    now_secs: u64,
    seen: Option<u32>,
) -> bool {
    let stale_after = match reason {
        RefreshReason::RevisionSeen(r) => return r > s.revision,
        RefreshReason::Opened => STALE_AFTER_SECS,
        RefreshReason::BeforeSend => BEFORE_SEND_STALE_SECS,
    };
    now_secs >= s.fetched_at_secs.saturating_add(stale_after)
        || seen.is_some_and(|r| r > s.revision)
        || s.endorsements
            .as_ref()
            .is_some_and(|e| e.expiration_secs < now_secs.saturating_add(ENDORSEMENT_MARGIN_SECS))
}

/// The stored form of fetched `state`.
fn stored(state: GroupState, fetched_at_secs: u64, timer_revision: u32) -> StoredGroupState {
    StoredGroupState {
        revision: state.revision,
        server_title: state.title,
        timer_secs: state.timer_secs,
        announcements_only: state.announcements_only,
        terminated: state.terminated,
        members: state
            .members
            .into_iter()
            .map(|m| (m.aci, m.admin))
            .collect(),
        our_status: state.our_status,
        endorsements: state.endorsements,
        fetched_at_secs,
        timer_revision,
        avatar_path: state.avatar_path,
    }
}

impl<B: KvBackend + Clone + 'static> GroupRefresher<B> {
    pub(crate) fn new(
        store: Rc<EncryptedStore<B>>,
        receiver: Rc<Receiver<B>>,
        env: Rc<dyn GroupEnv<B>>,
        aci: Aci,
        pni: Option<Pni>,
    ) -> Self {
        Self {
            inner: Rc::new(Inner {
                store,
                receiver,
                env,
                aci,
                pni,
                in_flight: RefCell::default(),
                attempted: RefCell::default(),
                failed_at: RefCell::default(),
                highest_seen: RefCell::default(),
                seen_settled: RefCell::default(),
            }),
        }
    }

    /// Refresh the state of group conversation `conv_id` if `reason` calls
    /// for it (see the module docs). Fails for an unknown group, without
    /// server time and no state, or when the credential, the fetch or the
    /// store write failed (nothing stored then).
    pub async fn refresh(
        &self,
        conv_id: &str,
        reason: RefreshReason,
    ) -> Result<RefreshOutcome, CoreError> {
        if let RefreshReason::RevisionSeen(r) = reason
            && self
                .inner
                .seen_settled
                .borrow()
                .get(conv_id)
                .is_none_or(|s| r > *s)
        {
            let mut seen = self.inner.highest_seen.borrow_mut();
            let e = seen.entry(conv_id.to_owned()).or_insert(r);
            *e = (*e).max(r);
        }
        // A joined run decided for its own reason. Checked once more for
        // ours: after `Fresh` always (its reason may have skipped for
        // causes that do not apply to ours: memory, backoff, revision),
        // after a fetch only for a revision seen (it may be above the
        // fetched one; memory and backoff still apply).
        let mut rechecked = false;
        let mut joined_fetch = false;
        loop {
            let running = {
                let mut map = self.inner.in_flight.borrow_mut();
                let running = map.get(conv_id).and_then(WeakShared::upgrade);
                if running.is_none() {
                    map.remove(conv_id);
                }
                running
            };
            let Some(work) = running else { break };
            let fetched = work.await.map_err(|e| copy_err(&e))? != RefreshOutcome::Fresh;
            joined_fetch |= fetched;
            if !rechecked && (!fetched || matches!(reason, RefreshReason::RevisionSeen(_))) {
                rechecked = true;
                continue;
            }
            return Ok(if joined_fetch {
                RefreshOutcome::Joined
            } else {
                RefreshOutcome::Fresh
            });
        }
        let inner = self.inner.clone();
        let id = conv_id.to_owned();
        let work: Work = async move {
            let r = inner.run(&id, reason).await.map_err(Rc::new);
            inner.in_flight.borrow_mut().remove(&id);
            r
        }
        .boxed_local()
        .shared();
        if let Some(weak) = work.downgrade() {
            let mut map = self.inner.in_flight.borrow_mut();
            // Entries of runs every caller dropped are dead: pruned here.
            map.retain(|_, w| w.upgrade().is_some());
            map.insert(conv_id.to_owned(), weak);
        }
        let outcome = work.await.map_err(|e| copy_err(&e))?;
        Ok(if joined_fetch && outcome == RefreshOutcome::Fresh {
            RefreshOutcome::Joined
        } else {
            outcome
        })
    }

    /// Test hook: conversations with a refresh in the map.
    #[cfg(test)]
    pub(crate) fn in_flight(&self) -> usize {
        self.inner.in_flight.borrow().len()
    }
}

impl<B: KvBackend + Clone + 'static> Inner<B> {
    async fn run(&self, conv_id: &str, reason: RefreshReason) -> Result<RefreshOutcome, CoreError> {
        if self.receiver.is_wiped() {
            return Err(wiped_err());
        }
        let Some(group) = get_group(&self.store, conv_id).await? else {
            return Err(perr("unknown group"));
        };
        if let RefreshReason::RevisionSeen(r) = reason
            && self
                .attempted
                .borrow()
                .get(conv_id)
                .is_some_and(|a| r <= *a)
        {
            return Ok(RefreshOutcome::Fresh);
        }
        let now_secs = match (&group.state, self.env.server_now_ms()) {
            (_, Some(ms)) => ms / 1000,
            (Some(_), None) => return Ok(RefreshOutcome::Fresh),
            (None, None) => return Err(perr("no server time")),
        };
        if matches!(reason, RefreshReason::RevisionSeen(_))
            && self
                .failed_at
                .borrow()
                .get(conv_id)
                .is_some_and(|t| now_secs < t.saturating_add(BACKOFF_SECS))
        {
            return Ok(RefreshOutcome::Fresh);
        }
        let seen = self.highest_seen.borrow().get(conv_id).copied();
        if group
            .state
            .as_ref()
            .is_some_and(|s| !needs_fetch(s, reason, now_secs, seen))
        {
            return Ok(RefreshOutcome::Fresh);
        }
        let master_key = Zeroizing::new(group.master_key);
        drop(group);
        if let RefreshReason::RevisionSeen(r) = reason {
            let mut attempted = self.attempted.borrow_mut();
            let a = attempted.entry(conv_id.to_owned()).or_insert(r);
            *a = (*a).max(r);
        }
        let result = self.fetch_and_store(conv_id, &master_key, now_secs).await;
        match &result {
            Ok(_) => {
                self.failed_at.borrow_mut().remove(conv_id);
                // Caught up with what was seen before this fetch (a
                // higher revision noted meanwhile stays).
                let mut highest = self.highest_seen.borrow_mut();
                if highest.get(conv_id).copied() <= seen {
                    highest.remove(conv_id);
                }
                if let Some(r) = seen {
                    let mut settled = self.seen_settled.borrow_mut();
                    let e = settled.entry(conv_id.to_owned()).or_insert(r);
                    *e = (*e).max(r);
                }
            }
            Err(_) => {
                self.failed_at
                    .borrow_mut()
                    .insert(conv_id.to_owned(), now_secs);
            }
        };
        result
    }

    /// Fetch (no lock held), then store and commit under gate -> persist,
    /// then report the conversation.
    async fn fetch_and_store(
        &self,
        conv_id: &str,
        master_key: &[u8; 32],
        now_secs: u64,
    ) -> Result<RefreshOutcome, CoreError> {
        // Network, with no lock held.
        let fetched = self
            .env
            .fetch(&self.store, self.aci, self.pni, master_key, now_secs)
            .await?;

        let gate = self.receiver.commit_gate().lock().await;
        let (picture_dropped, reacted) = {
            let _p = self.receiver.persist_lock().lock().await;
            if self.receiver.is_wiped() {
                return Err(wiped_err());
            }
            // Read again under the lock: the archive may have written a
            // title meanwhile.
            let current = absent_if_undecodable(get_group(&self.store, conv_id).await)?;
            let previous = current.as_ref().and_then(|g| g.state.as_ref());
            let apply_timer = fetched.our_status != MembershipStatus::NotMember
                && previous.is_none_or(|p| fetched.revision > p.timer_revision);
            let mut timer_revision = previous.map_or(0, |p| p.timer_revision);
            let title = current.as_ref().and_then(|g| g.title.clone());
            // NotMember carries nothing: the last known revision, server
            // title and avatar path stay, so the chat stays recognisable
            // and only a newer revision fetches again.
            let kept = previous
                .filter(|_| fetched.our_status == MembershipStatus::NotMember)
                .map(|p| (p.revision, p.server_title.clone(), p.avatar_path.clone()));
            let previous_avatar = previous.and_then(|p| p.avatar_path.clone());
            // A member before, but joined after that state: a new
            // membership (removed and re-added meanwhile).
            let rejoined = previous.is_some_and(|p| {
                matches!(p.our_status, MembershipStatus::Member { .. })
                    && fetched.our_joined_at.is_some_and(|j| j > p.revision)
            });
            drop(current);
            // Marked applied only when it was (the conversation exists);
            // otherwise the next fetch tries again.
            if apply_timer && apply_group_timer(&self.store, conv_id, fetched.timer_secs).await? {
                timer_revision = fetched.revision;
            }
            // Who added us (signal-facts 7.6): our invite's adder; none
            // once we are out (Desktop groups.preload.ts L6020-6023,
            // L6474-6476); as a member, a held adder of a verified change
            // at exactly our `joinedAtVersion` (L6266-6281), else what is
            // known. The held adders this state decides go either way.
            // A `NotMember` state (revision 0) decides them all.
            let decides = match fetched.our_status {
                MembershipStatus::NotMember => u32::MAX,
                _ => fetched.revision,
            };
            let held = self.receiver.take_held_adders(conv_id, decides);
            let adder = match fetched.our_status {
                MembershipStatus::Pending => fetched.invited_by.map(Some),
                MembershipStatus::NotMember => Some(None),
                MembershipStatus::Member { .. } => held
                    .iter()
                    .rev()
                    .find(|(_, v)| Some(*v) == fetched.our_joined_at)
                    .map(|(a, _)| Some(*a))
                    // The earlier membership's adder is not this one's.
                    .or(rejoined.then_some(None)),
            };
            let mut state = stored(fetched, now_secs, timer_revision);
            if let Some((revision, server_title, avatar_path)) = kept {
                state.revision = revision;
                state.server_title = server_title;
                state.avatar_path = avatar_path;
            }
            // A removed or changed avatar drops the stored picture in the
            // same commit (a new one is fetched when next in view).
            let picture_dropped = previous_avatar != state.avatar_path
                && crate::pictures::forget(&self.store, conv_id).await?;
            let record = GroupInfo {
                title,
                master_key: *master_key,
                state: Some(state),
            };
            put_group(&self.store, &record).await?;
            // After `put_group`: a record kept by the group's identifier
            // has been moved to the conversation by then.
            if let Some(adder) = adder {
                crate::accept::set_added_by(&self.store, conv_id, adder).await?;
            }
            // Reactions that waited for this state (memory only; lost with
            // the commit if it fails, as every held modifier).
            let reacted = self
                .receiver
                .settle_held_reactions_of_group(conv_id, self.env.server_now_ms())
                .await?;
            (picture_dropped, reacted)
        };
        self.receiver.commit_held(&gate).await?;
        drop(gate);
        let mut reacted = reacted;
        crate::receive::drop_taken_back(&mut reacted);
        for e in &reacted {
            self.env.emit(e);
        }
        if picture_dropped {
            self.env.emit(&Event::PictureUpdated {
                conv_id: conv_id.to_owned(),
            });
        }

        // Display only: a failed read skips the event (counted), not the
        // refresh. A pinned group without a conversation is reported as its
        // placeholder (signal-facts §7.8), so an opened pinned row leaves
        // "Loading group…".
        let conv = titled_or_placeholder(&self.store, &self.aci.service_id_string(), conv_id).await;
        match conv {
            Ok(Some(conversation)) => self.env.emit(&Event::ConversationUpdated { conversation }),
            Ok(None) => {}
            Err(_) => self.env.title_failed(),
        }
        Ok(RefreshOutcome::Fetched)
    }
}

#[cfg(test)]
mod tests;
