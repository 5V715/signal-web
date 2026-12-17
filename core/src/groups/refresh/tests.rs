// SPDX-License-Identifier: AGPL-3.0-only

//! Refresh tests: a real store, receiver (locks, commit) and auth
//! credential path; the storage service is faked by [`Env`].

use super::*;
use crate::groups::auth::{K_GROUP_AUTH, NS_GROUP_AUTH};
use crate::groups::state::{Endorsements, GroupMember};
use crate::model::{Conversation, ConversationKind};
use crate::receive::{
    NS_GROUP, group_conversation_id, list_titled_conversations, put_conversation,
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

type Store = Rc<EncryptedStore<MemoryBackend>>;

/// The fake client side: server time, canned storage-service answers.
#[derive(Default)]
struct Env {
    /// Fresh server time (ms).
    now_ms: Cell<Option<u64>>,
    answers: RefCell<VecDeque<Result<GroupState, CoreError>>>,
    fetches: Cell<usize>,
    /// When set, a fetch waits for it.
    hold: RefCell<Option<oneshot::Receiver<()>>>,
    events: RefCell<Vec<Event>>,
    receiver: RefCell<Option<Rc<Receiver<MemoryBackend>>>>,
    time: crate::expiry::ServerTime,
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
impl GroupEnv<MemoryBackend> for Env {
    fn server_now_ms(&self) -> Option<u64> {
        self.now_ms.get()
    }

    async fn fetch(
        &self,
        store: &EncryptedStore<MemoryBackend>,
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
}

struct Fixture {
    store: Store,
    env: Rc<Env>,
    groups: GroupRefresher<MemoryBackend>,
    gid: String,
}

impl Fixture {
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
    }
}

async fn fixture_with(state: Option<StoredGroupState>, pni: Option<Pni>) -> Fixture {
    let store: Store = Rc::new(
        EncryptedStore::create_with(MemoryBackend::new(), "pw", TEST_PARAMS)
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
        },
    )
    .await
    .unwrap();
    store.flush().await.unwrap();
    let groups = GroupRefresher::new(store.clone(), receiver, env.clone(), aci, pni);
    Fixture {
        store,
        env,
        groups,
        gid,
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
        for reason in [RefreshReason::Opened, RefreshReason::BeforeSend] {
            assert_eq!(f.refresh(reason).await.unwrap(), RefreshOutcome::Fresh);
        }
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
        assert_eq!(s.server_title, None);
        // The timer is not touched by a state that carries none.
        assert_eq!(s.timer_revision, 7);
        assert_eq!(f.conv().await.expire_timer_s, Some(600));
        // Readable: listed, titled from the archive.
        let listed = list_titled_conversations(&f.store).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].title, "Archive");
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
