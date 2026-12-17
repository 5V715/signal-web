// SPDX-License-Identifier: AGPL-3.0-only

//! Group state refresh: when to fetch a group's state, one fetch in flight
//! per group, and how a fetched state is stored and applied.
//!
//! # When ([`RefreshReason`])
//!
//! - [`RefreshReason::Opened`] (the UI opened the chat) and
//!   [`RefreshReason::BeforeSend`] fetch when there is no stored state, when
//!   it was fetched [`STALE_AFTER_SECS`] or more ago, or when its
//!   endorsements expire in under [`ENDORSEMENT_MARGIN_SECS`].
//! - [`RefreshReason::RevisionSeen`]`(r)` (a received group message carried
//!   revision `r`) fetches when `r` is above the stored revision (or there is
//!   no state).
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
//! the next caller starts anew. Entries leave the map when the work ends.
//!
//! # Store and apply
//!
//! The credential and the fetch (`GroupEnv::fetch`: a relay round trip)
//! run with no lock held. Then, under the commit gate and the persist lock
//! (lock order keep → aci → gate → read-sync → persist): the conversation's
//! timer is applied (when the state's revision is above the stored
//! `timer_revision`, or on the first fetch; never from a `NotMember` state,
//! which carries no timer), then the group record is written as `V2` with
//! the state (members, title, timer, endorsements, `fetched_at` = the
//! server time of the fetch) and the archive title kept. The timer goes
//! first so that an interrupted refresh at worst applies it again later.
//! One commit under the gate makes both durable; after it the conversation
//! is reported as `ConversationUpdated` (title, timer).
//!
//! A failed credential or fetch stores nothing: the previous state stays.
//! A `NotMember` answer (403) is stored like any state (no members, no
//! endorsements, revision 0), so the chat stays readable; later `Opened`
//! refreshes follow the 24 h rule, a higher `RevisionSeen` still fetches.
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
    Receiver, absent_if_undecodable, apply_group_timer, get_conversation, get_group, put_group,
    titled, wiped_err,
};
use crate::store::{EncryptedStore, KvBackend};

/// A stored state this old (server time) is fetched again on open.
pub const STALE_AFTER_SECS: u64 = 24 * 60 * 60;
/// Endorsements expiring sooner than this (server time) are fetched again.
pub const ENDORSEMENT_MARGIN_SECS: u64 = 2 * 60 * 60;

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
}

type WorkFuture = LocalBoxFuture<'static, Result<RefreshOutcome, Rc<CoreError>>>;
type Work = Shared<WorkFuture>;

/// Refreshes the group states of one unlocked account (see the module
/// docs). Lives on the client session.
pub(crate) struct GroupRefresher<B: KvBackend + Clone> {
    inner: Rc<Inner<B>>,
}

struct Inner<B: KvBackend + Clone> {
    store: Rc<EncryptedStore<B>>,
    receiver: Rc<Receiver<B>>,
    env: Rc<dyn GroupEnv<B>>,
    aci: Aci,
    pni: Option<Pni>,
    /// Weak: see the module docs ("One in flight").
    in_flight: RefCell<HashMap<String, WeakShared<WorkFuture>>>,
}

/// `e` again (`CoreError` is not `Clone`; a shared result is handed to
/// every waiter).
fn copy_err(e: &CoreError) -> CoreError {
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
/// `now_secs`.
fn needs_fetch(s: &StoredGroupState, reason: RefreshReason, now_secs: u64) -> bool {
    match reason {
        RefreshReason::RevisionSeen(r) => r > s.revision,
        RefreshReason::Opened | RefreshReason::BeforeSend => {
            now_secs >= s.fetched_at_secs.saturating_add(STALE_AFTER_SECS)
                || s.endorsements.as_ref().is_some_and(|e| {
                    e.expiration_secs < now_secs.saturating_add(ENDORSEMENT_MARGIN_SECS)
                })
        }
    }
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
        let running = self
            .inner
            .in_flight
            .borrow()
            .get(conv_id)
            .and_then(WeakShared::upgrade);
        if let Some(work) = running {
            return match work.await {
                Ok(RefreshOutcome::Fresh) => Ok(RefreshOutcome::Fresh),
                Ok(_) => Ok(RefreshOutcome::Joined),
                Err(e) => Err(copy_err(&e)),
            };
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
            self.inner
                .in_flight
                .borrow_mut()
                .insert(conv_id.to_owned(), weak);
        }
        work.await.map_err(|e| copy_err(&e))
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
        let now_secs = match (&group.state, self.env.server_now_ms()) {
            (_, Some(ms)) => ms / 1000,
            (Some(_), None) => return Ok(RefreshOutcome::Fresh),
            (None, None) => return Err(perr("no server time")),
        };
        if group
            .state
            .as_ref()
            .is_some_and(|s| !needs_fetch(s, reason, now_secs))
        {
            return Ok(RefreshOutcome::Fresh);
        }
        let master_key = Zeroizing::new(group.master_key);
        drop(group);

        // Network, with no lock held.
        let fetched = self
            .env
            .fetch(&self.store, self.aci, self.pni, &master_key, now_secs)
            .await?;

        let gate = self.receiver.commit_gate().lock().await;
        {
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
            let timer_revision = if apply_timer {
                fetched.revision
            } else {
                previous.map_or(0, |p| p.timer_revision)
            };
            let title = current.as_ref().and_then(|g| g.title.clone());
            drop(current);
            if apply_timer {
                apply_group_timer(&self.store, conv_id, fetched.timer_secs).await?;
            }
            let record = GroupInfo {
                title,
                master_key: *master_key,
                state: Some(stored(fetched, now_secs, timer_revision)),
            };
            put_group(&self.store, &record).await?;
        }
        self.receiver.commit_held(&gate).await?;
        drop(gate);

        // Display only: a failed read skips the event, not the refresh.
        if let Ok(Some(conv)) = get_conversation(&self.store, conv_id).await
            && let Ok(conv) = titled(&self.store, conv).await
        {
            self.env
                .emit(&Event::ConversationUpdated { conversation: conv });
        }
        Ok(RefreshOutcome::Fetched)
    }
}

#[cfg(test)]
mod tests;
