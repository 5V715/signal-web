// SPDX-License-Identifier: AGPL-3.0-only

//! Refresh tests: a real store, receiver (locks, commit) and auth
//! credential path; the storage service is faked by [`Env`].

use super::*;
use crate::groups::auth::{K_GROUP_AUTH, NS_GROUP_AUTH};
use crate::groups::state::{Endorsements, GroupMember};
use crate::model::{Conversation, ConversationKind};
use crate::receive::{
    NS_GROUP, get_conversation, group_conversation_id, list_titled_conversations, put_conversation,
};
use crate::store::{MemoryBackend, crypto::TEST_PARAMS};
use crate::stores::{IdentityScope, ProtocolStores};
use futures::channel::oneshot;
use futures::executor::{LocalPool, block_on};
use futures::task::LocalSpawnExt;
use libsignal_protocol::IdentityKeyPair;
use std::cell::Cell;
use std::collections::VecDeque;

/// Server time of the stored sample state's fetch (seconds).
const FETCHED: u64 = 1_800_000_000;
const KEY: [u8; 32] = [0x44; 32];

/// The fake client side: server time, canned storage-service answers.
struct Env<B: KvBackend + Clone> {
    /// Fresh server time (ms).
    now_ms: Cell<Option<u64>>,
    answers: RefCell<VecDeque<Result<GroupState, CoreError>>>,
    fetches: Cell<usize>,
    /// When set, a fetch waits for it.
    hold: RefCell<Option<oneshot::Receiver<()>>>,
    events: RefCell<Vec<Event>>,
    title_failures: Cell<usize>,
    receiver: RefCell<Option<Rc<Receiver<B>>>>,
    time: crate::expiry::ServerTime,
}

impl<B: KvBackend + Clone> Default for Env<B> {
    fn default() -> Self {
        Self {
            now_ms: Cell::default(),
            answers: RefCell::default(),
            fetches: Cell::default(),
            hold: RefCell::default(),
            events: RefCell::default(),
            title_failures: Cell::default(),
            receiver: RefCell::default(),
            time: Default::default(),
        }
    }
}

/// A chat that must never be asked (no PNI fails before any request).
struct NoChat;

#[async_trait(?Send)]
impl crate::send::Requester for NoChat {
    async fn request(
        &self,
        _: &str,
        _: &str,
        _: Vec<String>,
        _: Option<Vec<u8>>,
    ) -> Result<crate::chat::Response, CoreError> {
        panic!("no request expected");
    }
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone + 'static> GroupEnv<B> for Env<B> {
    fn server_now_ms(&self) -> Option<u64> {
        self.now_ms.get()
    }

    async fn fetch(
        &self,
        store: &EncryptedStore<B>,
        aci: Aci,
        pni: Option<Pni>,
        _master_key: &[u8; 32],
        _now_secs: u64,
    ) -> Result<GroupState, CoreError> {
        // The network never runs under the gate or the persist lock.
        {
            let rx = self.receiver.borrow().clone().unwrap();
            assert!(rx.commit_gate().try_lock().is_some(), "gate held");
            assert!(rx.persist_lock().try_lock().is_some(), "persist held");
        }
        self.fetches.set(self.fetches.get() + 1);
        // The real credential path decides "no PNI" (before any request).
        if pni.is_none() {
            let clock = crate::testutil::FakeClock::default();
            let r = crate::groups::auth::credential_for_today(
                store, &NoChat, &self.time, &clock, aci, pni,
            )
            .await;
            return Err(r.err().expect("no PNI fails"));
        }
        let hold = self.hold.borrow_mut().take();
        if let Some(h) = hold {
            let _ = h.await;
        }
        self.answers
            .borrow_mut()
            .pop_front()
            .expect("an answer for each fetch")
    }

    fn emit(&self, event: &Event) {
        self.events.borrow_mut().push(event.clone());
    }

    fn title_failed(&self) {
        self.title_failures.set(self.title_failures.get() + 1);
    }
}

struct Fixture<B: KvBackend + Clone + 'static = MemoryBackend> {
    store: Rc<EncryptedStore<B>>,
    env: Rc<Env<B>>,
    groups: GroupRefresher<B>,
    gid: String,
    rx: Rc<Receiver<B>>,
}

impl<B: KvBackend + Clone + 'static> Fixture<B> {
    async fn group(&self) -> GroupInfo {
        get_group(&self.store, &self.gid).await.unwrap().unwrap()
    }

    async fn stored(&self) -> StoredGroupState {
        self.group().await.state.clone().unwrap()
    }

    async fn raw_group(&self) -> Option<Vec<u8>> {
        self.store
            .get::<Vec<u8>>(NS_GROUP, &self.gid)
            .await
            .ok()
            .flatten()
    }

    async fn conv(&self) -> Conversation {
        get_conversation(&self.store, &self.gid)
            .await
            .unwrap()
            .unwrap()
    }

    fn at(&self, secs: u64) {
        self.env.now_ms.set(Some(secs * 1000 + 123));
    }

    fn answer(&self, r: Result<GroupState, CoreError>) {
        self.env.answers.borrow_mut().push_back(r);
    }

    async fn refresh(&self, reason: RefreshReason) -> Result<RefreshOutcome, CoreError> {
        self.groups.refresh(&self.gid, reason).await
    }
}

/// The sample state, its endorsements far from expiry.
fn state() -> StoredGroupState {
    let mut s = crate::testutil::sample_group_state();
    s.endorsements.as_mut().unwrap().expiration_secs = FETCHED + 7 * 86_400;
    s
}

/// A fetched member state at `revision` with timer `timer`.
fn fetched(revision: u32, timer: Option<u32>) -> GroupState {
    let me = Aci::from_uuid_bytes([0x01; 16]);
    let other = Aci::from_uuid_bytes([0x02; 16]);
    GroupState {
        revision,
        title: Some("Fresh title".into()),
        timer_secs: timer,
        announcements_only: false,
        terminated: false,
        members: vec![
            GroupMember {
                aci: me,
                admin: false,
            },
            GroupMember {
                aci: other,
                admin: true,
            },
        ],
        our_status: MembershipStatus::Member { admin: false },
        endorsements: Some(Endorsements {
            expiration_secs: FETCHED + 3 * 86_400,
            per_member: vec![(other, Zeroizing::new(vec![7; 33]))],
        }),
        avatar_path: None,
        invited_by: None,
        our_joined_at: None,
    }
}

async fn fixture_with(state: Option<StoredGroupState>, pni: Option<Pni>) -> Fixture {
    fixture_on(MemoryBackend::new(), state, pni, || {}).await
}

/// A fixture over `backend`; `before_conv` runs right before the group
/// conversation is stored (to capture its key).
async fn fixture_on<B: KvBackend + Clone + 'static>(
    backend: B,
    state: Option<StoredGroupState>,
    pni: Option<Pni>,
    before_conv: impl FnOnce(),
) -> Fixture<B> {
    let store = Rc::new(
        EncryptedStore::create_with(backend, "pw", TEST_PARAMS)
            .await
            .unwrap(),
    );
    let aci = Aci::from_uuid_bytes([0x01; 16]);
    let identity = IdentityKeyPair::generate(&mut crate::provision::SystemRng);
    let stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, identity, 1);
    let receiver = Rc::new(Receiver::new(store.clone(), aci, 2, stores, None).unwrap());
    let env = Rc::new(Env::default());
    *env.receiver.borrow_mut() = Some(receiver.clone());
    let gid = group_conversation_id(&KEY);
    put_group(
        &store,
        &GroupInfo {
            title: Some("Archive".into()),
            master_key: KEY,
            state,
        },
    )
    .await
    .unwrap();
    before_conv();
    put_conversation(
        &store,
        &Conversation {
            id: gid.clone(),
            kind: ConversationKind::Group,
            title: "Group 0000".into(),
            last_ts: 1,
            unread: 0,
            auto_keep: false,
            expire_timer_s: Some(600),
            expire_timer_version: 5,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        },
    )
    .await
    .unwrap();
    store.flush().await.unwrap();
    let groups = GroupRefresher::new(store.clone(), receiver.clone(), env.clone(), aci, pni);
    Fixture {
        store,
        env,
        groups,
        gid,
        rx: receiver,
    }
}

async fn fixture(state: Option<StoredGroupState>) -> Fixture {
    fixture_with(state, Some(Pni::from_uuid_bytes([0x03; 16]))).await
}

#[test]
fn refresh_opened_fresh_does_not_fetch() {
    block_on(async {
        let f = fixture(Some(state())).await;
        f.at(FETCHED + 3600);
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
        f.at(FETCHED + 60);
        assert_eq!(
            f.refresh(RefreshReason::BeforeSend).await.unwrap(),
            RefreshOutcome::Fresh
        );
        // No fresh server time: a stored state counts as fresh.
        f.env.now_ms.set(None);
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
        assert_eq!(f.env.fetches.get(), 0);
        assert!(f.env.events.borrow().is_empty());
        assert_eq!(f.groups.in_flight(), 0);
    });
}

#[test]
fn refresh_stale_24h_fetches() {
    block_on(async {
        let f = fixture(Some(state())).await;
        f.at(FETCHED + STALE_AFTER_SECS - 1);
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
        assert_eq!(f.env.fetches.get(), 0);

        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(fetched(9, Some(60))));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(f.env.fetches.get(), 1);
        let g = f.group().await;
        assert_eq!(g.title.as_deref(), Some("Archive"), "archive title kept");
        let s = g.state.clone().unwrap();
        assert_eq!(s.revision, 9);
        assert_eq!(s.fetched_at_secs, FETCHED + STALE_AFTER_SECS);
        assert_eq!(s.server_title.as_deref(), Some("Fresh title"));
        assert_eq!(s.members.len(), 2);
        assert_eq!((s.timer_secs, s.timer_revision), (Some(60), 9));
        // Durable: committed under the gate.
        let reopened = EncryptedStore::unlock(f.store.backend_for_test(), "pw")
            .await
            .unwrap();
        let g2 = get_group(&reopened, &f.gid).await.unwrap().unwrap();
        assert_eq!(g2.state, Some(s));
        // Reported once: server title, group timer.
        let events = f.env.events.borrow();
        assert_eq!(events.len(), 1);
        let Event::ConversationUpdated { conversation } = &events[0] else {
            panic!("{events:?}");
        };
        assert_eq!(conversation.title, "Fresh title");
        assert_eq!(conversation.expire_timer_s, Some(60));
        assert_eq!(conversation.expire_timer_version, 5);
    });
}

#[test]
fn refresh_endorsements_expiring_fetches() {
    block_on(async {
        let now = FETCHED + 3600;
        let mut s = state();
        s.endorsements.as_mut().unwrap().expiration_secs = now + ENDORSEMENT_MARGIN_SECS;
        let f = fixture(Some(s.clone())).await;
        f.at(now);
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
        s.endorsements.as_mut().unwrap().expiration_secs = now + ENDORSEMENT_MARGIN_SECS - 1;
        let f = fixture(Some(s)).await;
        f.at(now);
        f.answer(Ok(fetched(7, Some(3600))));
        assert_eq!(
            f.refresh(RefreshReason::BeforeSend).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(f.env.fetches.get(), 1);
        assert_eq!(
            f.stored().await.endorsements.unwrap().expiration_secs,
            FETCHED + 3 * 86_400
        );
    });
}

#[test]
fn revision_seen_lower_does_not_fetch() {
    block_on(async {
        let f = fixture(Some(state())).await;
        // Revision seen fetches even when the state is otherwise fresh.
        f.at(FETCHED + 60);
        for r in [0, 5, 7] {
            assert_eq!(
                f.refresh(RefreshReason::RevisionSeen(r)).await.unwrap(),
                RefreshOutcome::Fresh,
                "revision {r}"
            );
        }
        assert_eq!(f.env.fetches.get(), 0);
        f.answer(Ok(fetched(8, Some(3600))));
        assert_eq!(
            f.refresh(RefreshReason::RevisionSeen(8)).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(f.stored().await.revision, 8);
    });
}

#[test]
fn concurrent_refresh_single_fetch() {
    let mut pool = LocalPool::new();
    let f = Rc::new(pool.run_until(fixture(None)));
    f.at(FETCHED);
    f.answer(Ok(fetched(3, None)));
    let (release, hold) = oneshot::channel();
    *f.env.hold.borrow_mut() = Some(hold);
    let results = Rc::new(RefCell::new(vec![]));
    for reason in [
        RefreshReason::Opened,
        RefreshReason::RevisionSeen(3),
        RefreshReason::BeforeSend,
    ] {
        let (f, results) = (f.clone(), results.clone());
        pool.spawner()
            .spawn_local(async move {
                let r = f.refresh(reason).await.unwrap();
                results.borrow_mut().push(r);
            })
            .unwrap();
    }
    pool.run_until_stalled();
    assert_eq!(f.env.fetches.get(), 1, "one fetch in flight");
    assert_eq!(f.groups.in_flight(), 1);
    assert!(results.borrow().is_empty());
    release.send(()).unwrap();
    pool.run_until_stalled();
    assert_eq!(
        *results.borrow(),
        vec![
            RefreshOutcome::Fetched,
            RefreshOutcome::Joined,
            RefreshOutcome::Joined
        ]
    );
    assert_eq!(f.env.fetches.get(), 1);
    assert_eq!(f.env.events.borrow().len(), 1);
    // The entry is gone: a later refresh decides afresh.
    assert_eq!(f.groups.in_flight(), 0);
    f.answer(Ok(fetched(4, None)));
    assert_eq!(
        pool.run_until(f.refresh(RefreshReason::RevisionSeen(4)))
            .unwrap(),
        RefreshOutcome::Fetched
    );
    assert_eq!(f.env.fetches.get(), 2);

    // A refresh dropped by every caller is dropped too (no guard left
    // held): the next caller starts a new one.
    f.at(FETCHED + STALE_AFTER_SECS);
    let (_release, hold) = oneshot::channel::<()>();
    *f.env.hold.borrow_mut() = Some(hold);
    f.answer(Ok(fetched(5, None)));
    {
        let fut = f.refresh(RefreshReason::Opened);
        futures::pin_mut!(fut);
        assert!(
            pool.run_until(futures::future::poll_fn(|cx| std::task::Poll::Ready(
                fut.as_mut().poll(cx).is_pending()
            )))
        );
    }
    assert_eq!(f.env.fetches.get(), 3);
    f.answer(Ok(fetched(5, None)));
    assert_eq!(
        pool.run_until(f.refresh(RefreshReason::Opened)).unwrap(),
        RefreshOutcome::Fetched
    );
    assert_eq!(f.env.fetches.get(), 4);
    assert_eq!(f.groups.in_flight(), 0);
}

#[test]
fn failed_fetch_keeps_state() {
    block_on(async {
        let f = fixture(Some(state())).await;
        let before = f.raw_group().await;
        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Err(CoreError::Network("group state: HTTP 500".into())));
        let r = f.refresh(RefreshReason::Opened).await;
        assert!(
            matches!(&r, Err(CoreError::Network(m)) if m == "group state: HTTP 500"),
            "{r:?}"
        );
        assert_eq!(f.raw_group().await, before);
        assert_eq!(f.group().await.state, Some(state()));
        assert_eq!(f.conv().await.expire_timer_s, Some(600));
        assert!(f.env.events.borrow().is_empty());
        assert_eq!(f.groups.in_flight(), 0);
        // Not cached: the next refresh tries again.
        f.answer(Ok(fetched(8, None)));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(f.env.fetches.get(), 2);
    });
}

#[test]
fn not_member_stored_and_chat_readable() {
    block_on(async {
        let f = fixture(Some(state())).await;
        f.at(FETCHED + STALE_AFTER_SECS);
        // 403: removed (fetch answers a default state, NotMember).
        f.answer(Ok(GroupState::default()));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        let g = f.group().await;
        let s = g.state.clone().unwrap();
        assert_eq!(s.our_status, MembershipStatus::NotMember);
        assert!(s.members.is_empty());
        assert!(s.endorsements.is_none());
        // Recognisable: the last server title and revision are kept.
        assert_eq!(s.server_title.as_deref(), Some("Server Secret Title"));
        assert_eq!(s.revision, 7);
        // The timer is not touched by a state that carries none.
        assert_eq!(s.timer_revision, 7);
        assert_eq!(f.conv().await.expire_timer_s, Some(600));
        // Readable: listed, with its last title.
        let listed = list_titled_conversations(&f.store, "").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].title, "Server Secret Title");
        // No retry storm: opening again within 24 h fetches nothing.
        f.at(FETCHED + STALE_AFTER_SECS + 60);
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
        assert_eq!(f.env.fetches.get(), 1);
        // A higher revision seen still fetches (re-added).
        f.answer(Ok(fetched(10, Some(60))));
        assert_eq!(
            f.refresh(RefreshReason::RevisionSeen(10)).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(f.conv().await.expire_timer_s, Some(60));
    });
}

#[test]
fn no_pni_unavailable_nothing_stored() {
    block_on(async {
        let f = fixture_with(None, None).await;
        let before = f.raw_group().await;
        f.at(FETCHED);
        let r = f.refresh(RefreshReason::Opened).await;
        assert!(
            matches!(&r, Err(CoreError::Protocol(m)) if m == "group state unavailable: no PNI"),
            "{r:?}"
        );
        assert_eq!(f.raw_group().await, before);
        assert!(f.group().await.state.is_none());
        assert!(
            f.store
                .get::<Vec<u8>>(NS_GROUP_AUTH, K_GROUP_AUTH)
                .await
                .unwrap()
                .is_none()
        );
        assert!(f.env.events.borrow().is_empty());
    });
}

#[test]
fn timer_applied_once_per_revision() {
    block_on(async {
        let f = fixture(None).await;
        f.at(FETCHED);
        f.answer(Ok(fetched(3, Some(60))));
        f.refresh(RefreshReason::Opened).await.unwrap();
        let c = f.conv().await;
        assert_eq!((c.expire_timer_s, c.expire_timer_version), (Some(60), 5));
        assert_eq!(f.stored().await.timer_revision, 3);

        // Changed locally (the archive), then the same revision fetched
        // again: not applied twice.
        let mut c = f.conv().await;
        c.expire_timer_s = Some(999);
        put_conversation(&f.store, &c).await.unwrap();
        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(fetched(3, Some(60))));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(f.conv().await.expire_timer_s, Some(999));

        // A new revision applies its timer ("off" included).
        f.answer(Ok(fetched(4, None)));
        f.refresh(RefreshReason::RevisionSeen(4)).await.unwrap();
        let c = f.conv().await;
        assert_eq!((c.expire_timer_s, c.expire_timer_version), (None, 5));
        assert_eq!(f.stored().await.timer_revision, 4);
    });
}

#[test]
fn missing_state_or_group_errors_without_fetch() {
    block_on(async {
        let f = fixture(None).await;
        // No state and no server time: an error, nothing fetched.
        let r = f.refresh(RefreshReason::Opened).await;
        assert!(
            matches!(&r, Err(CoreError::Protocol(m)) if m == "group state: no server time"),
            "{r:?}"
        );
        f.at(FETCHED);
        let r = f.groups.refresh("g:00", RefreshReason::Opened).await;
        assert!(
            matches!(&r, Err(CoreError::Protocol(m)) if m == "group state: unknown group"),
            "{r:?}"
        );
        assert_eq!(f.env.fetches.get(), 0);
        // No state, server time known: any reason fetches.
        f.answer(Ok(fetched(0, None)));
        assert_eq!(
            f.refresh(RefreshReason::RevisionSeen(0)).await.unwrap(),
            RefreshOutcome::Fetched
        );
    });
}

/// Fetches made so far.
fn fetches<B: KvBackend + Clone + 'static>(f: &Fixture<B>) -> usize {
    f.env.fetches.get()
}

#[test]
fn fake_high_revision_fetches_once() {
    block_on(async {
        let f = fixture(Some(state())).await;
        f.at(FETCHED + 60);
        f.answer(Ok(fetched(9, None)));
        for _ in 0..3 {
            f.refresh(RefreshReason::RevisionSeen(u32::MAX))
                .await
                .unwrap();
        }
        assert_eq!(fetches(&f), 1);
        assert_eq!(f.stored().await.revision, 9);
        // Opened is not affected (24 h rule only).
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
    });
}

#[test]
fn failing_fetch_backs_off_revision_seen() {
    block_on(async {
        // No state (e.g. a made-up master key: every fetch fails).
        let f = fixture(None).await;
        let fail = || Err(CoreError::Network("group state: HTTP 404".into()));
        f.at(FETCHED);
        f.answer(fail());
        for r in 1..=5u32 {
            let _ = f.refresh(RefreshReason::RevisionSeen(r)).await;
        }
        assert_eq!(fetches(&f), 1, "one fetch within the backoff");
        f.at(FETCHED + BACKOFF_SECS - 1);
        let _ = f.refresh(RefreshReason::RevisionSeen(6)).await;
        assert_eq!(fetches(&f), 1);
        f.at(FETCHED + BACKOFF_SECS);
        f.answer(fail());
        let _ = f.refresh(RefreshReason::RevisionSeen(7)).await;
        assert_eq!(fetches(&f), 2, "again after the backoff");
        // The same revision is never tried twice.
        f.at(FETCHED + 3 * BACKOFF_SECS);
        let _ = f.refresh(RefreshReason::RevisionSeen(7)).await;
        assert_eq!(fetches(&f), 2);
        // Without server time: skipped, no fetch.
        f.env.now_ms.set(None);
        assert!(f.refresh(RefreshReason::RevisionSeen(99)).await.is_err());
        assert_eq!(fetches(&f), 2);
        // Opened ignores the backoff.
        f.at(FETCHED + 3 * BACKOFF_SECS + 1);
        f.answer(fail());
        let _ = f.refresh(RefreshReason::RevisionSeen(100)).await;
        assert_eq!(fetches(&f), 3);
        f.answer(Ok(fetched(4, None)));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(fetches(&f), 4);
    });
}

#[test]
fn not_member_revision_seen_fetches_once() {
    block_on(async {
        let f = fixture(Some(state())).await;
        f.at(FETCHED + 60);
        f.answer(Ok(GroupState::default()));
        for _ in 0..4 {
            f.refresh(RefreshReason::RevisionSeen(8)).await.unwrap();
        }
        assert_eq!(fetches(&f), 1);
        let s = f.stored().await;
        assert_eq!(s.our_status, MembershipStatus::NotMember);
        assert_eq!(s.revision, 7);
        // Lower or equal revisions (the kept one) never fetch.
        f.refresh(RefreshReason::RevisionSeen(7)).await.unwrap();
        assert_eq!(fetches(&f), 1);
    });
}

/// A backend whose next `get` waits for a release (a slow vault read).
#[derive(Clone)]
struct HoldGet {
    inner: MemoryBackend,
    hold: Rc<RefCell<Option<oneshot::Receiver<()>>>>,
}

#[async_trait(?Send)]
impl KvBackend for HoldGet {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        let hold = self.hold.borrow_mut().take();
        if let Some(h) = hold {
            let _ = h.await;
        }
        self.inner.get(k).await
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        self.inner.put(k, v).await
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        self.inner.put_if_absent(k, v).await
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.inner.delete(k).await
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.inner.scan_prefix(p).await
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.inner.clear().await
    }
}

#[test]
fn revision_seen_joiner_rechecks_after_fresh() {
    let mut pool = LocalPool::new();
    let backend = HoldGet {
        inner: MemoryBackend::new(),
        hold: Rc::default(),
    };
    let hold = backend.hold.clone();
    let f = Rc::new(pool.run_until(fixture_on(
        backend,
        Some(state()),
        Some(Pni::from_uuid_bytes([3; 16])),
        || {},
    )));
    f.at(FETCHED + 60);
    // The Opened run waits on its read; the RevisionSeen caller joins it.
    let (release, held) = oneshot::channel();
    *hold.borrow_mut() = Some(held);
    let results = Rc::new(RefCell::new(vec![]));
    for reason in [RefreshReason::Opened, RefreshReason::RevisionSeen(8)] {
        let (f, results) = (f.clone(), results.clone());
        pool.spawner()
            .spawn_local(async move {
                let r = f.refresh(reason).await.unwrap();
                results.borrow_mut().push(r);
            })
            .unwrap();
    }
    pool.run_until_stalled();
    assert_eq!(f.groups.in_flight(), 1);
    assert!(results.borrow().is_empty());
    f.answer(Ok(fetched(8, None)));
    release.send(()).unwrap();
    pool.run_until_stalled();
    // The joiner noted revision 8 on arrival, so the Opened run (fresh by
    // the 24 h rule) fetched for it; the joiner's recheck finds 8 stored.
    assert_eq!(
        *results.borrow(),
        vec![RefreshOutcome::Fetched, RefreshOutcome::Joined]
    );
    assert_eq!(fetches(&f), 1);
    assert_eq!(pool.run_until(f.stored()).revision, 8);
}

#[test]
fn failed_title_read_counts() {
    block_on(async {
        let backend = crate::testutil::FailKey::new(MemoryBackend::new());
        backend.fail.set(false);
        let fk = backend.clone();
        let f = fixture_on(
            backend,
            Some(state()),
            Some(Pni::from_uuid_bytes([3; 16])),
            || fk.capture_next_put(),
        )
        .await;
        f.at(FETCHED + 60);
        // NotMember: no timer applied, so the conversation is read only
        // for the event.
        f.answer(Ok(GroupState::default()));
        fk.fail.set(true);
        assert_eq!(
            f.refresh(RefreshReason::RevisionSeen(8)).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert!(f.env.events.borrow().is_empty());
        assert_eq!(f.env.title_failures.get(), 1);
    });
}

/// The slot of [`HoldGet`]'s next held read.
type HoldSlot = Rc<RefCell<Option<oneshot::Receiver<()>>>>;

/// A fixture whose next store read can be held ([`HoldGet`]).
fn held_fixture(pool: &mut LocalPool, state: StoredGroupState) -> (Rc<Fixture<HoldGet>>, HoldSlot) {
    let backend = HoldGet {
        inner: MemoryBackend::new(),
        hold: Rc::default(),
    };
    let hold = backend.hold.clone();
    let f = pool.run_until(fixture_on(
        backend,
        Some(state),
        Some(Pni::from_uuid_bytes([3; 16])),
        || {},
    ));
    (Rc::new(f), hold)
}

/// Spawn one refresh per reason (in order); their outcomes land in the
/// returned list as they finish.
fn spawn_refreshes<B: KvBackend + Clone + 'static>(
    pool: &LocalPool,
    f: &Rc<Fixture<B>>,
    reasons: &[RefreshReason],
) -> Rc<RefCell<Vec<(RefreshReason, RefreshOutcome)>>> {
    let results = Rc::new(RefCell::new(vec![]));
    for &reason in reasons {
        let (f, results) = (f.clone(), results.clone());
        pool.spawner()
            .spawn_local(async move {
                let r = f.refresh(reason).await.unwrap();
                results.borrow_mut().push((reason, r));
            })
            .unwrap();
    }
    results
}

#[test]
fn joined_fresh_rechecks_for_every_reason() {
    // Opened on a stale state, and BeforeSend on expiring endorsements,
    // join a RevisionSeen run that is skipped (backoff): they still fetch.
    let t1 = FETCHED + STALE_AFTER_SECS;
    let mut fresh_but_expiring = state();
    fresh_but_expiring.fetched_at_secs = t1;
    fresh_but_expiring
        .endorsements
        .as_mut()
        .unwrap()
        .expiration_secs = t1 + 60 + 3600;
    for (s, reason) in [
        (state(), RefreshReason::Opened),
        (fresh_but_expiring, RefreshReason::BeforeSend),
    ] {
        let mut pool = LocalPool::new();
        let (f, hold) = held_fixture(&mut pool, s);
        // A failed fetch starts the RevisionSeen backoff.
        f.at(t1);
        f.answer(Err(CoreError::Network("group state: HTTP 500".into())));
        assert!(
            pool.run_until(f.refresh(RefreshReason::RevisionSeen(8)))
                .is_err()
        );
        f.at(t1 + 60);
        let (release, held) = oneshot::channel();
        *hold.borrow_mut() = Some(held);
        let results = spawn_refreshes(&pool, &f, &[RefreshReason::RevisionSeen(9), reason]);
        pool.run_until_stalled();
        assert_eq!(f.groups.in_flight(), 1, "{reason:?} joined");
        f.answer(Ok(fetched(9, None)));
        release.send(()).unwrap();
        pool.run_until_stalled();
        assert_eq!(
            *results.borrow(),
            vec![
                (RefreshReason::RevisionSeen(9), RefreshOutcome::Fresh),
                (reason, RefreshOutcome::Fetched)
            ],
            "{reason:?}"
        );
        assert_eq!(fetches(&f), 2, "{reason:?}");
    }
}

#[test]
fn revision_seen_joiner_after_lower_fetch_rechecks() {
    let mut pool = LocalPool::new();
    let f = Rc::new(pool.run_until(fixture(Some(state()))));
    f.at(FETCHED + STALE_AFTER_SECS);
    let (release, held) = oneshot::channel();
    *f.env.hold.borrow_mut() = Some(held);
    // Opened fetches revision 8 while a message announced revision 10.
    let results = spawn_refreshes(
        &pool,
        &f,
        &[RefreshReason::Opened, RefreshReason::RevisionSeen(10)],
    );
    pool.run_until_stalled();
    assert_eq!(fetches(&f), 1);
    f.answer(Ok(fetched(8, None)));
    f.answer(Ok(fetched(10, None)));
    release.send(()).unwrap();
    pool.run_until_stalled();
    assert_eq!(
        *results.borrow(),
        vec![
            (RefreshReason::Opened, RefreshOutcome::Fetched),
            (RefreshReason::RevisionSeen(10), RefreshOutcome::Fetched)
        ]
    );
    assert_eq!(fetches(&f), 2);
    assert_eq!(pool.run_until(f.stored()).revision, 10);
}

#[test]
fn timer_revision_waits_for_the_conversation() {
    block_on(async {
        let f = fixture(None).await;
        let conv = f.conv().await;
        f.store
            .delete(crate::receive::NS_CONV, &f.gid)
            .await
            .unwrap();
        f.at(FETCHED);
        f.answer(Ok(fetched(3, Some(60))));
        f.refresh(RefreshReason::Opened).await.unwrap();
        // No conversation yet: the timer is not applied, nor marked so.
        assert_eq!(f.stored().await.timer_revision, 0);
        // The conversation appears (e.g. the first message); the next fetch
        // at the same revision applies the server timer.
        put_conversation(&f.store, &conv).await.unwrap();
        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(fetched(3, Some(60))));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(f.conv().await.expire_timer_s, Some(60));
        assert_eq!(f.stored().await.timer_revision, 3);
    });
}

#[test]
fn dead_in_flight_entries_are_pruned() {
    let mut pool = LocalPool::new();
    let f = Rc::new(pool.run_until(fixture(None)));
    f.at(FETCHED);
    let (_release, held) = oneshot::channel::<()>();
    *f.env.hold.borrow_mut() = Some(held);
    f.answer(Ok(fetched(1, None)));
    {
        let fut = f.refresh(RefreshReason::Opened);
        futures::pin_mut!(fut);
        assert!(
            pool.run_until(futures::future::poll_fn(|cx| std::task::Poll::Ready(
                fut.as_mut().poll(cx).is_pending()
            )))
        );
    }
    // Dropped by its only caller: the map entry is dead; any later
    // refresh (here of another, unknown group) prunes it.
    let _ = pool.run_until(f.groups.refresh("g:00", RefreshReason::Opened));
    assert_eq!(f.groups.in_flight(), 0);
}

#[test]
fn before_send_fetches_after_failed_revision_seen() {
    block_on(async {
        let f = fixture(Some(state())).await;
        f.at(FETCHED + 60);
        // The fetch for a newer revision fails (or is dropped).
        f.answer(Err(CoreError::Network("group state: HTTP 500".into())));
        assert!(f.refresh(RefreshReason::RevisionSeen(9)).await.is_err());
        assert_eq!(fetches(&f), 1);
        // A send right after (state 1 min old, inside the backoff) still
        // fetches: a newer revision was seen. No backoff for sends.
        f.answer(Err(CoreError::Network("group state: HTTP 500".into())));
        assert!(f.refresh(RefreshReason::BeforeSend).await.is_err());
        assert_eq!(fetches(&f), 2);
        f.answer(Ok(fetched(9, None)));
        assert_eq!(
            f.refresh(RefreshReason::BeforeSend).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(f.stored().await.revision, 9);
        // Caught up: the next send within 5 minutes fetches nothing.
        assert_eq!(
            f.refresh(RefreshReason::BeforeSend).await.unwrap(),
            RefreshOutcome::Fresh
        );
        assert_eq!(fetches(&f), 3);
    });
}

#[test]
fn opened_fetches_when_a_newer_revision_was_seen() {
    block_on(async {
        let f = fixture(Some(state())).await;
        f.at(FETCHED + 60);
        f.answer(Err(CoreError::Network("group state: HTTP 500".into())));
        assert!(f.refresh(RefreshReason::RevisionSeen(9)).await.is_err());
        f.answer(Ok(fetched(9, None)));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
        assert_eq!(fetches(&f), 2);
    });
}

#[test]
fn before_send_refreshes_state_older_than_5_minutes() {
    block_on(async {
        let f = fixture(Some(state())).await;
        // 4 minutes old, nothing newer seen: no fetch.
        f.at(FETCHED + BEFORE_SEND_STALE_SECS - 60);
        assert_eq!(
            f.refresh(RefreshReason::BeforeSend).await.unwrap(),
            RefreshOutcome::Fresh
        );
        assert_eq!(fetches(&f), 0);
        // Opened keeps the 24 h rule.
        f.at(FETCHED + BEFORE_SEND_STALE_SECS + 60);
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
        assert_eq!(fetches(&f), 0);
        // 6 minutes old: a send fetches.
        f.answer(Ok(fetched(7, None)));
        assert_eq!(
            f.refresh(RefreshReason::BeforeSend).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(fetches(&f), 1);
    });
}

#[test]
fn refresh_stores_fetched_avatar_path() {
    const AVATAR: &str =
        "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBB";
    block_on(async {
        let f = fixture(Some(state())).await;
        assert_eq!(f.stored().await.avatar_path, None);
        // A fetch with an avatar stores its path.
        f.at(FETCHED + STALE_AFTER_SECS);
        let mut with = fetched(9, None);
        with.avatar_path = Some(AVATAR.into());
        f.answer(Ok(with));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(f.stored().await.avatar_path.as_deref(), Some(AVATAR));
        // Not a member (403 carries nothing): the last path stays, like
        // the server title.
        f.at(FETCHED + 2 * STALE_AFTER_SECS);
        f.answer(Ok(GroupState::default()));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(f.stored().await.avatar_path.as_deref(), Some(AVATAR));
        // A member state without an avatar: the avatar was removed.
        f.answer(Ok(fetched(10, None)));
        f.refresh(RefreshReason::RevisionSeen(10)).await.unwrap();
        assert_eq!(f.stored().await.avatar_path, None);
    });
}

/// Review Focus 5: a refresh that removes or changes the group's avatar
/// deletes the stored picture (committed with the state) and reports
/// `PictureUpdated`; an unchanged path leaves it alone.
#[test]
fn group_avatar_removed_drops_picture() {
    use crate::pictures::{PictureRecord, group_tag, read_record, store_record};
    const AVATAR: &str =
        "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBB";
    const OTHER: &str = "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/CCCCCCCCCCCCCCCCCCCCCC";
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDRpicture".to_vec();
    let updated = |f: &Fixture| {
        f.env
            .events
            .borrow()
            .iter()
            .filter(|e| matches!(e, Event::PictureUpdated { conv_id } if *conv_id == f.gid))
            .count()
    };
    block_on(async {
        let mut s = state();
        s.avatar_path = Some(AVATAR.into());
        let f = fixture(Some(s)).await;
        let picture = |path: &str| PictureRecord {
            source_tag: group_tag(path),
            fetched_at_secs: FETCHED,
            bytes: Some(Zeroizing::new(png.clone())),
        };
        store_record(&f.store, &f.gid, &picture(AVATAR), FETCHED)
            .await
            .unwrap();
        // The same path again: the picture stays, no event.
        f.at(FETCHED + STALE_AFTER_SECS);
        let mut same = fetched(8, None);
        same.avatar_path = Some(AVATAR.into());
        f.answer(Ok(same));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert!(read_record(&f.store, &f.gid).await.unwrap().is_some());
        assert_eq!(updated(&f), 0);
        // Another path: dropped (refetched when next in view).
        let mut other = fetched(9, None);
        other.avatar_path = Some(OTHER.into());
        f.answer(Ok(other));
        f.refresh(RefreshReason::RevisionSeen(9)).await.unwrap();
        assert!(read_record(&f.store, &f.gid).await.unwrap().is_none());
        assert_eq!(updated(&f), 1);
        // The avatar removed: dropped, committed with the state.
        store_record(&f.store, &f.gid, &picture(OTHER), FETCHED)
            .await
            .unwrap();
        f.answer(Ok(fetched(10, None)));
        f.refresh(RefreshReason::RevisionSeen(10)).await.unwrap();
        assert_eq!(f.stored().await.avatar_path, None);
        let reopened = EncryptedStore::unlock(f.store.backend_for_test(), "pw")
            .await
            .unwrap();
        assert!(read_record(&reopened, &f.gid).await.unwrap().is_none());
        assert_eq!(updated(&f), 2);
        // No picture stored and the path changes again: no event.
        let mut back = fetched(11, None);
        back.avatar_path = Some(AVATAR.into());
        f.answer(Ok(back));
        f.refresh(RefreshReason::RevisionSeen(11)).await.unwrap();
        assert_eq!(updated(&f), 2);
    });
}

#[test]
fn stored_invalid_avatar_path_still_loads_and_refreshes() {
    const AVATAR: &str =
        "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBB";
    block_on(async {
        let f = fixture(Some(state())).await;
        // A stored V3 record whose path is not in the server's format
        // (damaged, or written by a build with another rule).
        let forged = crate::testutil::group_record_with_path(KEY, state(), "groups/../x");
        f.store
            .put_encoded(NS_GROUP, &f.gid, &forged)
            .await
            .unwrap();
        f.store.flush().await.unwrap();
        // Loads (as sending does): the state is there, the path is none.
        let g = get_group(&f.store, &f.gid).await.unwrap().unwrap();
        let s = g.state.clone().unwrap();
        assert_eq!(s.avatar_path, None);
        assert_eq!(s.members, state().members);
        assert!(!matches!(
            crate::model::send_state(Some(&s)),
            crate::model::SendState::Loading
        ));
        // Refresh reads it: fresh, no fetch.
        f.at(FETCHED + 60);
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fresh
        );
        assert_eq!(f.env.fetches.get(), 0);
        // Stale: fetches and rewrites the record with the fetched path.
        f.at(FETCHED + STALE_AFTER_SECS);
        let mut with = fetched(9, None);
        with.avatar_path = Some(AVATAR.into());
        f.answer(Ok(with));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(f.stored().await.avatar_path.as_deref(), Some(AVATAR));
        let raw = f
            .store
            .get_with(NS_GROUP, &f.gid, |b| Ok(b.to_vec()))
            .await
            .unwrap()
            .unwrap();
        // Rewritten: the stored bytes are the current V3 encoding.
        let current = crate::model::encode_group(&f.group().await).unwrap();
        assert_eq!(raw, current.to_vec());
        assert_eq!(raw[0], 3);
    });
}

// ---- Held reactions wait for the group state ----

fn sample_message(conv: &str, author: &str, ts: u64) -> crate::model::Message {
    crate::model::Message {
        id: format!("{author}.{ts}"),
        conv_id: conv.into(),
        sender: author.into(),
        ts,
        body: "hi".into(),
        outgoing: false,
        status: crate::model::MessageStatus::Received,
        received_ts: ts,
        attachments: vec![],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    }
}

fn reaction_dm(author: &str, target: u64, ts: u64) -> crate::provision::proto::DataMessage {
    use crate::provision::proto as sp;
    sp::DataMessage {
        timestamp: Some(ts),
        reaction: Some(sp::data_message::Reaction {
            emoji: Some("\u{1F44D}".into()),
            remove: Some(false),
            target_author_aci: Some(author.into()),
            target_sent_timestamp: Some(target),
            ..Default::default()
        }),
        ..Default::default()
    }
}

#[test]
fn held_reactions_apply_after_the_refresh_and_non_members_are_dropped() {
    block_on(async {
        let f = fixture(None).await;
        let rx = f.env.receiver.borrow().clone().unwrap();
        let member = Aci::from_uuid_bytes([0x02; 16]).service_id_string();
        let stranger = Aci::from_uuid_bytes([0x09; 16]).service_id_string();
        let author = Aci::from_uuid_bytes([0x07; 16]).service_id_string();
        let ts = 1_800_000_000_000u64;
        let m = sample_message(&f.gid, &author, ts);
        crate::receive::put_message(&f.store, &m).await.unwrap();
        f.store
            .put(crate::receive::NS_MSGIDX, &m.id, &f.gid)
            .await
            .unwrap();
        // No state yet: both are held.
        for (who, at) in [(&member, ts + 1), (&stranger, ts + 2)] {
            let ev = rx
                .react_for_test(&f.gid, true, who, reaction_dm(&author, ts, at))
                .await
                .unwrap();
            assert!(ev.is_empty());
        }
        assert_eq!(rx.held_reaction_count(), 2);
        f.at(FETCHED + 10);
        f.answer(Ok(fetched(3, None)));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(rx.held_reaction_count(), 0, "settled either way");
        let got = crate::receive::get_message(&f.store, &f.gid, &m.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.reactions.len(), 1);
        assert_eq!(got.reactions[0].reactor, member);
        let updated = f
            .env
            .events
            .borrow()
            .iter()
            .filter(|e| matches!(e, Event::MessageUpdated { .. }))
            .count();
        assert_eq!(updated, 1);
    });
}

/// A reaction to our message held for the group's state notifies once the
/// refresh applied it (Desktop holds nothing for the state: its live
/// arrival would have notified, `Reactions.preload.ts` L533-542), after
/// the commit and after the update; a stranger's, dropped, does not.
#[test]
fn held_reaction_to_our_message_notifies_after_the_refresh() {
    block_on(async {
        let f = fixture(None).await;
        let rx = f.env.receiver.borrow().clone().unwrap();
        let member = Aci::from_uuid_bytes([0x02; 16]).service_id_string();
        let stranger = Aci::from_uuid_bytes([0x09; 16]).service_id_string();
        let me = Aci::from_uuid_bytes([0x01; 16]).service_id_string();
        let ts = 1_800_000_000_000u64;
        let mut m = sample_message(&f.gid, &me, ts);
        m.outgoing = true;
        m.status = crate::model::MessageStatus::Sent;
        crate::receive::put_message(&f.store, &m).await.unwrap();
        f.store
            .put(crate::receive::NS_MSGIDX, &m.id, &f.gid)
            .await
            .unwrap();
        for (who, at) in [(&stranger, ts + 1), (&member, ts + 2)] {
            let ev = rx
                .react_for_test(&f.gid, true, who, reaction_dm(&me, ts, at))
                .await
                .unwrap();
            assert!(ev.is_empty());
        }
        f.at(FETCHED + 10);
        f.answer(Ok(fetched(3, None)));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        let ev = f.env.events.borrow().clone();
        let notify: Vec<usize> = ev
            .iter()
            .enumerate()
            .filter(
                |(_, e)| matches!(e, Event::ReactionNotify { conv_id, .. } if *conv_id == f.gid),
            )
            .map(|(i, _)| i)
            .collect();
        assert_eq!(notify.len(), 1, "{ev:?}");
        assert!(
            ev[..notify[0]]
                .iter()
                .any(|e| matches!(e, Event::MessageUpdated { .. })),
            "{ev:?}"
        );
    });
}

/// Fix round 1: a reaction held for the group's state whose target (our
/// message) expired by the refresh's server time is dropped: no reaction,
/// no notification.
#[test]
fn held_reaction_to_an_expired_message_is_dropped_by_the_refresh() {
    block_on(async {
        let f = fixture(None).await;
        let rx = f.env.receiver.borrow().clone().unwrap();
        let member = Aci::from_uuid_bytes([0x02; 16]).service_id_string();
        let me = Aci::from_uuid_bytes([0x01; 16]).service_id_string();
        let ts = 1_800_000_000_000u64;
        let mut m = sample_message(&f.gid, &me, ts);
        m.outgoing = true;
        m.status = crate::model::MessageStatus::Sent;
        m.expires_in_ms = Some(5_000);
        m.expires_at = Some(FETCHED * 1000 + 5);
        crate::receive::put_message(&f.store, &m).await.unwrap();
        f.store
            .put(crate::receive::NS_MSGIDX, &m.id, &f.gid)
            .await
            .unwrap();
        let ev = rx
            .react_for_test(&f.gid, true, &member, reaction_dm(&me, ts, ts + 1))
            .await
            .unwrap();
        assert!(ev.is_empty());
        assert_eq!(rx.held_reaction_count(), 1);
        f.at(FETCHED + 10);
        f.answer(Ok(fetched(3, None)));
        assert_eq!(
            f.refresh(RefreshReason::Opened).await.unwrap(),
            RefreshOutcome::Fetched
        );
        assert_eq!(rx.held_reaction_count(), 0);
        let ev = f.env.events.borrow().clone();
        assert!(
            ev.iter().all(|e| !matches!(
                e,
                Event::ReactionNotify { .. } | Event::MessageUpdated { .. }
            )),
            "{ev:?}"
        );
        let got = crate::receive::get_message(&f.store, &f.gid, &m.id)
            .await
            .unwrap()
            .unwrap();
        assert!(got.reactions.is_empty());
    });
}

/// The acceptance record of the fixture's group.
async fn acceptance_of(f: &Fixture) -> Option<crate::accept::Acceptance> {
    crate::accept::get_acceptance(&f.store, &f.gid)
        .await
        .unwrap()
}

/// Whether the fixture's group counts as accepted (we sent nothing).
async fn accepted(f: &Fixture) -> bool {
    let me = Aci::from_uuid_bytes([0x01; 16]).service_id_string();
    crate::accept::is_accepted(&f.store, &me, &f.gid, ConversationKind::Group, false)
        .await
        .unwrap()
}

/// A fetched invite (pending) state at `revision`, invited by `by`.
fn invite(revision: u32, by: Option<Aci>) -> GroupState {
    GroupState {
        our_status: MembershipStatus::Pending,
        endorsements: None,
        invited_by: by,
        ..fetched(revision, None)
    }
}

#[test]
fn invite_adder_kept_from_state() {
    block_on(async {
        let f = fixture(Some(state())).await;
        let alice = Aci::from_uuid_bytes([0x0a; 16]);
        // Alice is trusted (we share our profile with her).
        let trusted = crate::accept::Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&f.store, &alice.service_id_string(), &trusted)
            .await
            .unwrap();
        assert!(!accepted(&f).await, "a request before");

        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(invite(8, Some(alice))));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(acceptance_of(&f).await.unwrap().added_by, Some(alice));
        assert!(accepted(&f).await);
        // Committed with the state.
        let reopened = EncryptedStore::unlock(f.store.backend_for_test(), "pw")
            .await
            .unwrap();
        let a = crate::accept::get_acceptance(&reopened, &f.gid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.added_by, Some(alice));

        // An invite state without an adder, then a member state: kept.
        f.at(FETCHED + 2 * STALE_AFTER_SECS);
        f.answer(Ok(invite(9, None)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(acceptance_of(&f).await.unwrap().added_by, Some(alice));
        f.at(FETCHED + 3 * STALE_AFTER_SECS);
        f.answer(Ok(fetched(10, None)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(acceptance_of(&f).await.unwrap().added_by, Some(alice));

        // Alice no longer trusted: a request again (asked, not stored).
        crate::accept::put_acceptance(&f.store, &alice.service_id_string(), &Default::default())
            .await
            .unwrap();
        assert!(!accepted(&f).await);
    });
}

#[test]
fn leaving_clears_adder() {
    block_on(async {
        let f = fixture(Some(state())).await;
        let alice = Aci::from_uuid_bytes([0x0a; 16]);
        let before = crate::accept::Acceptance {
            added_by: Some(alice),
            response: Some(crate::accept::MrrType::Unknown),
            ..Default::default()
        };
        crate::accept::put_acceptance(&f.store, &f.gid, &before)
            .await
            .unwrap();
        f.store.flush().await.unwrap();
        f.at(FETCHED + STALE_AFTER_SECS);
        // 403: removed.
        f.answer(Ok(GroupState::default()));
        f.refresh(RefreshReason::Opened).await.unwrap();
        let a = acceptance_of(&f).await.unwrap();
        assert_eq!(a.added_by, None);
        assert_eq!(
            a.response,
            Some(crate::accept::MrrType::Unknown),
            "rest kept"
        );
        let reopened = EncryptedStore::unlock(f.store.backend_for_test(), "pw")
            .await
            .unwrap();
        let a = crate::accept::get_acceptance(&reopened, &f.gid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.added_by, None);

        // Only an adder: the record goes (the default is no record). An
        // unreadable record is left as it is.
        let only = crate::accept::Acceptance {
            added_by: Some(alice),
            ..Default::default()
        };
        crate::accept::put_acceptance(&f.store, &f.gid, &only)
            .await
            .unwrap();
        f.at(FETCHED + 2 * STALE_AFTER_SECS);
        f.answer(Ok(GroupState::default()));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert!(acceptance_of(&f).await.is_none());

        f.store
            .put_encoded(crate::accept::NS_ACCEPT, &f.gid, &[0xff, 0xff])
            .await
            .unwrap();
        f.at(FETCHED + 3 * STALE_AFTER_SECS);
        f.answer(Ok(invite(12, Some(alice))));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert!(
            crate::accept::get_acceptance(&f.store, &f.gid)
                .await
                .is_err()
        );
        f.at(FETCHED + 4 * STALE_AFTER_SECS);
        f.answer(Ok(GroupState::default()));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert!(
            crate::accept::get_acceptance(&f.store, &f.gid)
                .await
                .is_err()
        );
    });
}

/// A fetched member state at `revision`, we joined at `joined`.
fn joined(revision: u32, joined: u32) -> GroupState {
    GroupState {
        our_joined_at: Some(joined),
        ..fetched(revision, None)
    }
}

async fn trust_aci(f: &Fixture, aci: Aci) {
    let trusted = crate::accept::Acceptance {
        profile_sharing: true,
        ..Default::default()
    };
    crate::accept::put_acceptance(&f.store, &aci.service_id_string(), &trusted)
        .await
        .unwrap();
}

#[test]
fn held_adder_confirmed_by_joined_at_version() {
    block_on(async {
        let f = fixture(Some(state())).await;
        let alice = Aci::from_uuid_bytes([0x0a; 16]);
        trust_aci(&f, alice).await;
        f.rx.hold_adder(&f.gid, alice, 8);
        assert!(acceptance_of(&f).await.is_none(), "not before the state");
        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(joined(9, 8)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(acceptance_of(&f).await.unwrap().added_by, Some(alice));
        assert!(accepted(&f).await);
        assert!(f.rx.held_adders().is_empty());
        let reopened = EncryptedStore::unlock(f.store.backend_for_test(), "pw")
            .await
            .unwrap();
        let a = crate::accept::get_acceptance(&reopened, &f.gid)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.added_by, Some(alice));
    });
}

/// Review I1: Alice added us (N), we were removed, Mallory re-added us
/// (N+2), all while offline. Alice's genuine change does not stand.
#[test]
fn removed_then_readded_ends_with_the_last_adder() {
    block_on(async {
        let f = fixture(Some(state())).await; // revision 7
        let alice = Aci::from_uuid_bytes([0x0a; 16]);
        let mallory = Aci::from_uuid_bytes([0x0b; 16]);
        trust_aci(&f, alice).await;
        f.rx.hold_adder(&f.gid, alice, 8);
        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(joined(10, 10)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert!(acceptance_of(&f).await.is_none_or(|a| a.added_by.is_none()));
        assert!(!accepted(&f).await);
        assert!(f.rx.held_adders().is_empty(), "decided by the state");
        // Mallory's update arrives after (at or below the stored revision).
        f.rx.hold_adder(&f.gid, mallory, 10);
        f.at(FETCHED + 2 * STALE_AFTER_SECS);
        f.answer(Ok(joined(10, 10)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(acceptance_of(&f).await.unwrap().added_by, Some(mallory));
        assert!(!accepted(&f).await, "Mallory is not trusted");
    });
}

/// Review I1: no state yet, an old genuine add of ours replayed.
#[test]
fn replayed_old_add_without_state_sets_nothing() {
    block_on(async {
        let f = fixture(None).await;
        let alice = Aci::from_uuid_bytes([0x0a; 16]);
        trust_aci(&f, alice).await;
        f.rx.hold_adder(&f.gid, alice, 3);
        // A later change is held past a fetch of an older state.
        f.rx.hold_adder(&f.gid, alice, 12);
        f.at(FETCHED);
        f.answer(Ok(joined(9, 7)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert!(acceptance_of(&f).await.is_none_or(|a| a.added_by.is_none()));
        assert!(!accepted(&f).await);
        assert_eq!(f.rx.held_adders(), [(f.gid.clone(), alice, 12)]);
        // Not a member, or invited: a held adder is dropped, not used.
        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(invite(12, None)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert!(acceptance_of(&f).await.is_none_or(|a| a.added_by.is_none()));
        assert!(f.rx.held_adders().is_empty());
    });
}

/// A member before and after, but joined after the stored state: a new
/// membership whose adder we did not see. The earlier adder goes; the
/// same membership keeps it.
#[test]
fn rejoin_seen_only_in_state_drops_earlier_adder() {
    block_on(async {
        let f = fixture(Some(state())).await; // member at revision 7
        let alice = Aci::from_uuid_bytes([0x0a; 16]);
        trust_aci(&f, alice).await;
        crate::accept::set_added_by(&f.store, &f.gid, Some(alice))
            .await
            .unwrap();
        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(joined(9, 5)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(acceptance_of(&f).await.unwrap().added_by, Some(alice));
        f.at(FETCHED + 2 * STALE_AFTER_SECS);
        f.answer(Ok(joined(12, 11)));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert!(acceptance_of(&f).await.is_none_or(|a| a.added_by.is_none()));
        assert!(!accepted(&f).await);
    });
}

/// A `NotMember` state (403, revision 0) drops every held adder of the
/// group: none of them can stand for a membership we no longer have.
#[test]
fn not_member_drops_held_adders() {
    block_on(async {
        let f = fixture(Some(state())).await;
        let alice = Aci::from_uuid_bytes([0x0a; 16]);
        f.rx.hold_adder(&f.gid, alice, 8);
        f.rx.hold_adder("g:other", alice, 8);
        f.at(FETCHED + STALE_AFTER_SECS);
        f.answer(Ok(GroupState::default()));
        f.refresh(RefreshReason::Opened).await.unwrap();
        assert_eq!(f.rx.held_adders(), [("g:other".to_owned(), alice, 8)]);
    });
}

/// The `ConversationUpdated` events so far.
fn updated_convs<B: KvBackend + Clone + 'static>(f: &Fixture<B>) -> Vec<Conversation> {
    f.env
        .events
        .borrow()
        .iter()
        .filter_map(|e| match e {
            Event::ConversationUpdated { conversation } => Some(conversation.clone()),
            _ => None,
        })
        .collect()
}

/// A pinned group with no conversation (its placeholder, signal-facts
/// §7.8) is opened: the fetched state is reported as the placeholder,
/// pinned and no longer loading, so its row and composer go live. Nothing
/// of the conversation is stored. Unpinned, such a group has no row and
/// gets no event.
#[test]
fn opened_group_placeholder_is_reported_pinned() {
    block_on(async {
        for pinned in [true, false] {
            let f = fixture(None).await;
            f.store
                .delete(crate::receive::NS_CONV, &f.gid)
                .await
                .unwrap();
            if pinned {
                crate::storage_service::pinned::store_pinned(
                    &f.store,
                    std::slice::from_ref(&f.gid),
                )
                .await
                .unwrap();
            }
            f.at(FETCHED);
            f.answer(Ok(fetched(3, Some(60))));
            assert_eq!(
                f.refresh(RefreshReason::Opened).await.unwrap(),
                RefreshOutcome::Fetched
            );
            let convs = updated_convs(&f);
            assert!(
                get_conversation(&f.store, &f.gid).await.unwrap().is_none(),
                "never stored"
            );
            if !pinned {
                assert!(convs.is_empty(), "{convs:?}");
                continue;
            }
            assert_eq!(convs.len(), 1, "{convs:?}");
            let c = &convs[0];
            assert_eq!(c.id, f.gid);
            assert_eq!(c.kind, ConversationKind::Group);
            assert_eq!(c.pinned, Some(0));
            assert_eq!(c.send_state, Some(crate::model::SendState::Ok));
            assert_eq!(c.last_ts, 0);
            assert_eq!(c.hidden, None);
        }
    });
}
