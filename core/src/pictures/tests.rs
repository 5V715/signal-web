// SPDX-License-Identifier: AGPL-3.0-only

//! Picture store and queue tests: a real store and receiver (locks,
//! commit), a test clock and server time; the profile fetch and the CDN
//! are faked by [`Net`].

use super::*;
use crate::model::{ContactNames, GroupInfo};
use crate::profile::{NameField, ProfileAnswer};
use crate::receive::{group_conversation_id, put_contact, put_group};
use crate::store::{MemoryBackend, crypto::TEST_PARAMS};
use crate::stores::{IdentityScope, ProtocolStores};
use crate::testutil::FakeClock;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use futures::channel::oneshot;
use futures::executor::{LocalPool, block_on};
use futures::task::LocalSpawnExt;
use libsignal_protocol::IdentityKeyPair;
use prost::Message as _;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

/// Signal server time at the start of every test (ms).
const SERVER_T0: u64 = 1_800_000_000_000;
const GROUP_KEY: [u8; 32] = [0x44; 32];
const GROUP_PATH: &str =
    "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBB";

fn jpeg(seed: u8, len: usize) -> Vec<u8> {
    let mut v = b"\xff\xd8\xff\xe0\0\x10JFIF".to_vec();
    v.resize(len.max(v.len()), seed);
    v
}

fn png() -> Vec<u8> {
    b"\x89PNG\r\n\x1a\n\0\0\0\rIHDRpicture".to_vec()
}

fn profile_key(n: u8) -> [u8; 32] {
    [n; 32]
}

fn aci(n: u8) -> Aci {
    Aci::from_uuid_bytes([n; 16])
}

fn profile_avatar_path(n: u8) -> String {
    let c = (b'A' + n % 26) as char;
    format!("profiles/{}==", c.to_string().repeat(22))
}

/// IV(12) ‖ AES-256-GCM(`plain`) ‖ tag(16) under `key` (signal-facts §2.8.3).
fn encrypt_profile_avatar(plain: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let iv = [0x5a; 12];
    let mut buf = plain.to_vec();
    let tag = Aes256Gcm::new_from_slice(key)
        .unwrap()
        .encrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut buf)
        .unwrap();
    let mut out = iv.to_vec();
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    out
}

fn encrypt_group_avatar(plain: &[u8]) -> Vec<u8> {
    use crate::provision::proto;
    let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(GROUP_KEY));
    let blob = proto::GroupAttributeBlob {
        content: Some(proto::group_attribute_blob::Content::Avatar(plain.to_vec())),
    }
    .encode_to_vec();
    secret.encrypt_blob_with_padding(rand::random(), &blob, 0)
}

/// The `name` field a fake profile answer carries.
#[derive(Clone)]
enum TestName {
    Invalid,
    Cipher(Vec<u8>),
}

/// The fake network: profile answers by ACI, CDN answers by path, and a
/// log of every call.
#[derive(Default)]
struct Net {
    profiles: RefCell<HashMap<Aci, Result<Option<String>, CoreError>>>,
    /// The `name` of a 200 answer by ACI (none set: absent).
    names: RefCell<HashMap<Aci, TestName>>,
    blobs: RefCell<HashMap<String, Result<Download, CoreError>>>,
    /// Profile fetches (ACI, local clock ms).
    profile_calls: RefCell<Vec<(Aci, u64)>>,
    /// CDN downloads (path).
    downloads: RefCell<Vec<String>>,
    /// When set, the next download waits for it.
    hold: RefCell<Option<oneshot::Receiver<()>>>,
    clock: RefCell<Option<FakeClock>>,
    /// The locks that must be free during network calls.
    receiver: RefCell<Option<Rc<Receiver<FailPut>>>>,
}

fn clone_result<T: Clone>(r: &Result<T, CoreError>) -> Result<T, CoreError> {
    match r {
        Ok(v) => Ok(v.clone()),
        Err(CoreError::Network(m)) => Err(CoreError::Network(m.clone())),
        Err(e) => Err(CoreError::Protocol(e.to_string())),
    }
}

impl Net {
    fn assert_unlocked(&self) {
        let rx = self.receiver.borrow().clone().unwrap();
        assert!(rx.aci_lock().try_lock().is_some(), "aci lock held");
        assert!(rx.commit_gate().try_lock().is_some(), "gate held");
        assert!(rx.persist_lock().try_lock().is_some(), "persist held");
    }
}

#[async_trait(?Send)]
impl PictureNet for Net {
    async fn profile(
        &self,
        aci: &Aci,
        _key: &[u8; 32],
    ) -> Result<Option<ProfileAnswer>, CoreError> {
        self.assert_unlocked();
        let now = self.clock.borrow().as_ref().unwrap().now_ms();
        self.profile_calls.borrow_mut().push((*aci, now));
        let r = self
            .profiles
            .borrow()
            .get(aci)
            .map(clone_result)
            .unwrap_or(Ok(None));
        let name = match self.names.borrow().get(aci) {
            None => NameField::Absent,
            Some(TestName::Invalid) => NameField::Invalid,
            Some(TestName::Cipher(b)) => NameField::Cipher(Zeroizing::new(b.clone())),
        };
        r.map(|p| {
            p.map(|p| ProfileAnswer {
                // An empty path: a profile without a picture.
                avatar: (!p.is_empty()).then(|| Zeroizing::new(p)),
                name,
            })
        })
    }

    async fn download(&self, path: &str) -> Result<Download, CoreError> {
        self.assert_unlocked();
        self.downloads.borrow_mut().push(path.to_owned());
        let hold = self.hold.borrow_mut().take();
        if let Some(h) = hold {
            let _ = h.await;
        }
        let blobs = self.blobs.borrow();
        match blobs.get(path) {
            Some(Ok(Download::Ok(b))) => Ok(Download::Ok(b.clone())),
            Some(Ok(Download::Gone)) => Ok(Download::Gone),
            Some(Ok(Download::TooLarge)) => Ok(Download::TooLarge),
            Some(Err(e)) => Err(CoreError::Network(e.to_string())),
            None => Ok(Download::Gone),
        }
    }
}

struct Fixture {
    pool: LocalPool,
    store: Rc<EncryptedStore<FailPut>>,
    receiver: Rc<Receiver<FailPut>>,
    /// Fails every put of one physical key while set.
    fail: FailPut,
    /// When set, `alive` answers true this many more times, then false.
    alive_budget: Rc<Cell<Option<u32>>>,
    net: Rc<Net>,
    clock: FakeClock,
    server: Rc<ServerTime>,
    state: Rc<Pictures>,
    alive: Rc<Cell<bool>>,
    events: Rc<RefCell<Vec<Event>>>,
    gid: String,
}

impl Fixture {
    fn new() -> Self {
        let pool = LocalPool::new();
        let fail = FailPut::default();
        let store = Rc::new(
            block_on(EncryptedStore::create_with(fail.clone(), "pw", TEST_PARAMS)).unwrap(),
        );
        let identity = IdentityKeyPair::generate(&mut crate::provision::SystemRng);
        let stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, identity, 1);
        let receiver = Rc::new(Receiver::new(store.clone(), aci(0xee), 2, stores, None).unwrap());
        let clock = FakeClock::default();
        clock.advance(1_000_000);
        let server = Rc::new(ServerTime::default());
        assert!(server.observe(SERVER_T0, clock.now_ms()));
        let net = Rc::new(Net::default());
        *net.clock.borrow_mut() = Some(clock.clone());
        *net.receiver.borrow_mut() = Some(receiver.clone());
        Self {
            pool,
            store,
            receiver,
            fail,
            alive_budget: Rc::default(),
            net,
            clock,
            server,
            state: Rc::new(Pictures::default()),
            alive: Rc::new(Cell::new(true)),
            events: Rc::default(),
            gid: group_conversation_id(&GROUP_KEY),
        }
    }

    /// Start the worker on the pool (it runs until the test ends).
    fn start(&mut self) {
        let budget = self.alive_budget.clone();
        let (store, receiver, net, clock, server, state, alive, events) = (
            self.store.clone(),
            self.receiver.clone(),
            self.net.clone(),
            self.clock.clone(),
            self.server.clone(),
            self.state.clone(),
            self.alive.clone(),
            self.events.clone(),
        );
        self.pool
            .spawner()
            .spawn_local(async move {
                let is_alive = move || {
                    if let Some(n) = budget.get() {
                        if n == 0 {
                            return false;
                        }
                        budget.set(Some(n - 1));
                    }
                    alive.get()
                };
                let emit = move |e: &Event| events.borrow_mut().push(e.clone());
                Worker {
                    state: &state,
                    store: &store,
                    receiver: &receiver,
                    net: &*net,
                    clock: &clock,
                    server: &server,
                    alive: &is_alive,
                    emit: &emit,
                }
                .run()
                .await;
            })
            .unwrap();
        self.pool.run_until_stalled();
    }

    /// Advance the local clock by `ms` (server time stays fresh) and let
    /// the worker run.
    fn tick(&mut self, ms: u64) {
        let server_now = self.server.now_ms(self.clock.now_ms()).unwrap();
        self.clock.advance(ms);
        assert!(self.server.observe(server_now + ms, self.clock.now_ms()));
        self.pool.run_until_stalled();
    }

    fn now_secs(&self) -> u64 {
        self.server.fresh_now_ms(self.clock.now_ms()).unwrap() / 1000
    }

    fn contact(&mut self, n: u8, key: Option<[u8; 32]>) -> String {
        let id = aci(n).service_id_string();
        let mut c = ContactNames::default();
        c.profile_key = key;
        self.pool
            .run_until(put_contact(&self.store, &id, &c))
            .unwrap();
        id
    }

    /// Contact `n` with profile key `n`, whose profile names
    /// [`profile_avatar_path`] `n`, which serves `plain` encrypted.
    fn contact_with_picture(&mut self, n: u8, plain: &[u8]) -> String {
        let id = self.contact(n, Some(profile_key(n)));
        let path = profile_avatar_path(n);
        self.net
            .profiles
            .borrow_mut()
            .insert(aci(n), Ok(Some(path.clone())));
        self.net.blobs.borrow_mut().insert(
            path,
            Ok(Download::Ok(encrypt_profile_avatar(plain, &profile_key(n)))),
        );
        id
    }

    fn group(&mut self, path: Option<&str>) {
        let mut state = crate::testutil::sample_group_state();
        state.avatar_path = path.map(str::to_owned);
        self.pool
            .run_until(put_group(
                &self.store,
                &GroupInfo {
                    title: None,
                    master_key: GROUP_KEY,
                    state: Some(state),
                },
            ))
            .unwrap();
    }

    fn get(&mut self, ids: &[&str]) -> Vec<(String, Option<Vec<u8>>)> {
        let ids: Vec<String> = ids.iter().map(|s| (*s).to_owned()).collect();
        let now = self
            .server
            .fresh_now_ms(self.clock.now_ms())
            .map(|t| t / 1000);
        // The renderer's view: `ids` become the view set (open chat first).
        let ticket = self.state.next_view_seq();
        let (out, queue) = self.pool.run_until(lookup(&self.store, &ids, now)).unwrap();
        assert!(self.state.set_view_if(ticket, &ids, true, queue));
        self.pool.run_until_stalled();
        out.into_iter()
            .map(|(id, b)| (id, b.map(|b| b.to_vec())))
            .collect()
    }

    fn get_one(&mut self, id: &str) -> Option<Vec<u8>> {
        self.get(&[id]).pop().unwrap().1
    }

    fn record(&mut self, id: &str) -> Option<PictureRecord> {
        self.pool.run_until(read_record(&self.store, id)).unwrap()
    }

    fn put_record(&mut self, id: &str, r: &PictureRecord) {
        self.pool
            .run_until(store_record(&self.store, id, r, r.fetched_at_secs))
            .unwrap();
    }

    fn profile_calls(&self) -> usize {
        self.net.profile_calls.borrow().len()
    }

    fn updated(&self) -> Vec<String> {
        self.events
            .borrow()
            .iter()
            .filter_map(|e| match e {
                Event::PictureUpdated { conv_id } => Some(conv_id.clone()),
                _ => None,
            })
            .collect()
    }
}

// ------------------------------------------------------------ record

#[test]
fn picture_record_roundtrip_and_strict_decode() {
    let r = PictureRecord {
        source_tag: [7; 16],
        fetched_at_secs: 1_800_000_000,
        bytes: Some(Zeroizing::new(jpeg(1, 100))),
    };
    let bytes = r.encode().unwrap();
    assert_eq!(bytes[0], 1, "V1");
    let back = PictureRecord::decode(&bytes).unwrap();
    assert_eq!(back.source_tag, [7; 16]);
    assert_eq!(back.fetched_at_secs, 1_800_000_000);
    assert_eq!(
        back.bytes.as_deref().map(|b| b.to_vec()),
        Some(jpeg(1, 100))
    );

    let none = PictureRecord {
        source_tag: [8; 16],
        fetched_at_secs: 5,
        bytes: None,
    };
    let back = PictureRecord::decode(&none.encode().unwrap()).unwrap();
    assert!(back.bytes.is_none());
    assert_eq!(back.fetched_at_secs, 5);

    // Trailing bytes, unknown versions, truncation: refused.
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(matches!(
        PictureRecord::decode(&trailing),
        Err(CoreError::Decode(_))
    ));
    let mut v2 = bytes.to_vec();
    v2[0] = 2;
    assert!(matches!(
        PictureRecord::decode(&v2),
        Err(CoreError::Decode(_))
    ));
    assert!(PictureRecord::decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(PictureRecord::decode(&[]).is_err());

    // Stored bytes must be a picture of 1..=512 KiB: anything else does
    // not decode (and is never written).
    for bad in [
        Vec::new(),
        b"GIF89a\x01\0\x01\0".to_vec(),
        b"<html>".to_vec(),
        jpeg(2, MAX_PICTURE_BYTES + 1),
    ] {
        let r = PictureRecord {
            source_tag: [1; 16],
            fetched_at_secs: 1,
            bytes: Some(Zeroizing::new(bad)),
        };
        assert!(r.encode().is_err());
        let forged = crate::model::encode_tagged(
            "picture",
            1,
            &(
                [1u8; 16],
                1u64,
                r.bytes.as_deref().map(|b| serde_bytes_ref(b)),
            ),
        )
        .unwrap();
        assert!(matches!(
            PictureRecord::decode(&forged),
            Err(CoreError::Decode(_))
        ));
    }
    let max = PictureRecord {
        source_tag: [1; 16],
        fetched_at_secs: 1,
        bytes: Some(Zeroizing::new(jpeg(3, MAX_PICTURE_BYTES))),
    };
    assert!(PictureRecord::decode(&max.encode().unwrap()).is_ok());
    assert!(PictureRecord::decode(&encode_png_record()).is_ok());

    // Debug shows no tag and no bytes.
    let shown = format!("{r:?} {back:?}");
    assert!(!shown.contains("JFIF") && !shown.contains("255"), "{shown}");
    assert!(!shown.contains("[7, 7"), "{shown}");
}

/// A byte slice that serializes as postcard bytes.
fn serde_bytes_ref(b: &[u8]) -> BytesOut<'_> {
    BytesOut(b)
}

fn encode_png_record() -> Zeroizing<Vec<u8>> {
    PictureRecord {
        source_tag: [2; 16],
        fetched_at_secs: 2,
        bytes: Some(Zeroizing::new(png())),
    }
    .encode()
    .unwrap()
}

#[test]
fn source_tags_are_truncated_sha256() {
    use sha2_011::{Digest, Sha256};
    let key = profile_key(3);
    assert_eq!(profile_tag(&key)[..], Sha256::digest(key)[..16]);
    assert_eq!(
        group_tag(GROUP_PATH)[..],
        Sha256::digest(GROUP_PATH.as_bytes())[..16]
    );
}

// ------------------------------------------------------------ serving

#[test]
fn get_pictures_serves_fresh_and_queues_stale() {
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    let b = f.contact(2, Some(profile_key(2)));
    let c = f.contact(3, Some(profile_key(3)));
    let now = f.now_secs();
    // Fresh and current: served, not queued.
    f.put_record(
        &a,
        &PictureRecord {
            source_tag: profile_tag(&profile_key(1)),
            fetched_at_secs: now - 3600,
            bytes: Some(Zeroizing::new(jpeg(1, 50))),
        },
    );
    // 25 h old, same key: its old bytes are served and it is queued.
    f.put_record(
        &b,
        &PictureRecord {
            source_tag: profile_tag(&profile_key(2)),
            fetched_at_secs: now - 25 * 3600,
            bytes: Some(Zeroizing::new(jpeg(2, 50))),
        },
    );
    // Made from another key: not served, queued.
    f.put_record(
        &c,
        &PictureRecord {
            source_tag: profile_tag(&profile_key(9)),
            fetched_at_secs: now,
            bytes: Some(Zeroizing::new(jpeg(3, 50))),
        },
    );
    let out = f.get(&[&a, &b, &c, "nobody"]);
    assert_eq!(
        out,
        vec![
            (a.clone(), Some(jpeg(1, 50))),
            (b.clone(), Some(jpeg(2, 50))),
            (c.clone(), None),
            ("nobody".to_owned(), None),
        ]
    );
    assert_eq!(f.state.queued(), vec![b, c]);
}

#[test]
fn get_pictures_bounds_and_dedupes_ids() {
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    let ids = vec![a.clone(); MAX_IDS + 1];
    let r = f.pool.run_until(lookup(&f.store, &ids, Some(f.now_secs())));
    let e = r.expect_err("too many ids");
    assert_eq!(e.to_string(), "protocol error: pictures: too many ids");
    let out = f.get(&[&a, &a, ""]);
    assert_eq!(out.len(), 2);
    assert_eq!(f.state.queued(), vec![a]);
    let long = "x".repeat(MAX_ID_LEN + 1);
    assert_eq!(f.get(&[&long]), vec![(long, None)]);
    assert!(f.state.queued().is_empty());
}

// ------------------------------------------------------------ queue

#[test]
fn fetch_stores_and_serves_a_profile_picture() {
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 300));
    f.start();
    assert_eq!(f.get_one(&a), None);
    assert_eq!(f.profile_calls(), 1);
    assert_eq!(f.updated(), vec![a.clone()]);
    assert_eq!(f.get_one(&a), Some(jpeg(1, 300)));
    let r = f.record(&a).unwrap();
    assert_eq!(r.source_tag, profile_tag(&profile_key(1)));
    assert_eq!(r.fetched_at_secs, f.now_secs());
    // Committed: a fresh store over the same backend sees it.
    let reopened = block_on(EncryptedStore::unlock(f.store.backend_for_test(), "pw")).unwrap();
    assert!(block_on(read_record(&reopened, &a)).unwrap().is_some());
    // Fresh now: no second fetch.
    f.tick(60_000);
    f.get_one(&a);
    f.tick(60_000);
    assert_eq!(f.profile_calls(), 1);
}

#[test]
fn group_picture_is_fetched_without_a_profile_fetch() {
    let mut f = Fixture::new();
    f.group(Some(GROUP_PATH));
    f.net.blobs.borrow_mut().insert(
        GROUP_PATH.into(),
        Ok(Download::Ok(encrypt_group_avatar(&png()))),
    );
    f.start();
    let gid = f.gid.clone();
    assert_eq!(f.get_one(&gid), None);
    assert_eq!(f.profile_calls(), 0);
    assert_eq!(*f.net.downloads.borrow(), vec![GROUP_PATH.to_owned()]);
    assert_eq!(f.updated(), vec![gid.clone()]);
    assert_eq!(f.get_one(&gid), Some(png()));
    assert_eq!(f.record(&gid).unwrap().source_tag, group_tag(GROUP_PATH));
}

#[test]
fn none_is_cached_for_24h() {
    // Review Focus 1.
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    f.start();
    f.get_one(&a);
    assert_eq!(f.profile_calls(), 1);
    let r = f.record(&a).expect("a cached none");
    assert!(r.bytes.is_none());
    assert!(f.updated().is_empty(), "nothing shown changed");
    // Repeated views within 24 h: no fetch.
    for _ in 0..23 {
        f.tick(3_600_000);
        assert_eq!(f.get_one(&a), None);
    }
    assert_eq!(f.profile_calls(), 1);
    // After 24 h: one more.
    f.tick(3_600_000);
    f.get_one(&a);
    assert_eq!(f.profile_calls(), 2);
}

#[test]
fn rate_limit_30_per_10_minutes() {
    // Review Focus 1: 200 contacts in view.
    let mut f = Fixture::new();
    let ids: Vec<String> = (0..200u8)
        .map(|n| f.contact(n, Some(profile_key(n))))
        .collect();
    let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    f.start();
    let t0 = f.clock.now_ms();
    // The view stays the same: the renderer asks in chunks of 50, every
    // 10 s.
    for i in 0..600 {
        if i % 10 == 0 {
            for chunk in refs.chunks(MAX_IDS) {
                f.get(chunk);
            }
        }
        f.tick(1_000);
    }
    let calls = f.net.profile_calls.borrow().clone();
    let in_window = calls.iter().filter(|(_, t)| *t < t0 + 600_000).count();
    assert!(in_window <= 30, "{in_window} fetches in 10 minutes");
    assert!(in_window >= 25, "the limiter still lets fetches through");
    for w in calls.windows(2) {
        assert!(w[1].1 - w[0].1 >= 1_000, "at most 1 per second");
    }
    // Any 10-minute window holds at most 30.
    for (i, (_, t)) in calls.iter().enumerate() {
        let n = calls[i..]
            .iter()
            .take_while(|(_, u)| *u < t + 600_000)
            .count();
        assert!(n <= 30);
    }
}

#[test]
fn group_downloads_are_paced_and_counted() {
    let mut f = Fixture::new();
    f.group(Some(GROUP_PATH));
    let a = f.contact(1, Some(profile_key(1)));
    f.start();
    f.get(&[&f.gid.clone(), &a]);
    // The group goes first; the profile fetch waits a second.
    assert_eq!(f.net.downloads.borrow().len(), 1);
    assert_eq!(f.profile_calls(), 0);
    f.tick(999);
    assert_eq!(f.profile_calls(), 0);
    f.tick(1);
    assert_eq!(f.profile_calls(), 1);
    // Group downloads take from the same 30-per-10-minutes window.
    let mut l = RateLimiter::default();
    for i in 0..WINDOW_FETCHES as u64 {
        assert_eq!(l.wait_ms(i * 1_000), 0);
        l.take(i * 1_000);
    }
    assert!(l.wait_ms(100_000) > 0);
    assert_eq!(l.wait_ms(WINDOW_MS), 0);
}

#[test]
fn failing_group_download_counts_in_the_window() {
    // Fix round 1, item 5: a group whose download keeps failing (a
    // transient error, nothing cached) while in view.
    let mut f = Fixture::new();
    f.group(Some(GROUP_PATH));
    f.net.blobs.borrow_mut().insert(
        GROUP_PATH.into(),
        Err(CoreError::Network("cdn: HTTP 500".into())),
    );
    f.start();
    let gid = f.gid.clone();
    // Ten minutes, the last view at t0 + 599 s.
    for _ in 0..599 {
        f.get(&[&gid]);
        f.tick(1_000);
    }
    let n = f.net.downloads.borrow().len();
    assert!(n <= WINDOW_FETCHES, "{n} downloads in 10 minutes");
    assert!(
        n >= WINDOW_FETCHES - 1,
        "{n}: still retried within the limit"
    );
    assert!(f.record(&gid).is_none());
}

#[test]
fn open_chat_first_and_dropped_ids_leave_queue() {
    let mut f = Fixture::new();
    let ids: Vec<String> = (1..=5u8)
        .map(|n| f.contact(n, Some(profile_key(n))))
        .collect();
    f.start();
    // The open chat (first id) goes first, then the rows in order.
    f.get(&[&ids[4], &ids[0], &ids[1], &ids[2]]);
    assert_eq!(f.net.profile_calls.borrow()[0].0, aci(5));
    assert_eq!(
        f.state.queued(),
        vec![ids[0].clone(), ids[1].clone(), ids[2].clone()]
    );
    // The view changes before their turn: ids 1 and 2 are dropped, 4 is new.
    f.get(&[&ids[3], &ids[0]]);
    assert_eq!(f.state.queued(), vec![ids[3].clone(), ids[0].clone()]);
    f.tick(1_000);
    f.tick(1_000);
    f.tick(1_000);
    let order: Vec<Aci> = f.net.profile_calls.borrow().iter().map(|c| c.0).collect();
    assert_eq!(order, vec![aci(5), aci(4), aci(1)]);
    assert!(f.state.queued().is_empty());
}

#[test]
fn no_profile_key_never_fetched() {
    let mut f = Fixture::new();
    let a = f.contact(1, None);
    f.start();
    assert_eq!(f.get(&[&a]), vec![(a.clone(), None)]);
    assert!(f.state.queued().is_empty());
    f.tick(2_000);
    assert_eq!(f.profile_calls(), 0);
    assert!(f.record(&a).is_none());
    // A group without an avatar path: never fetched either.
    f.group(None);
    let gid = f.gid.clone();
    assert_eq!(f.get_one(&gid), None);
    assert!(f.state.queued().is_empty());
    f.tick(2_000);
    assert!(f.net.downloads.borrow().is_empty());
}

#[test]
fn new_profile_key_makes_picture_stale() {
    // Review Focus 2.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.start();
    f.get_one(&a);
    assert_eq!(f.get_one(&a), Some(jpeg(1, 100)));
    // A message brings a new key; the new profile has a new picture.
    let mut c = ContactNames::default();
    c.profile_key = Some(profile_key(2));
    f.pool.run_until(put_contact(&f.store, &a, &c)).unwrap();
    let new_path = profile_avatar_path(7);
    f.net
        .profiles
        .borrow_mut()
        .insert(aci(1), Ok(Some(new_path.clone())));
    f.net.blobs.borrow_mut().insert(
        new_path,
        Ok(Download::Ok(encrypt_profile_avatar(
            &jpeg(2, 100),
            &profile_key(2),
        ))),
    );
    f.tick(1_000);
    // The old bytes are never served under the new key.
    assert_eq!(f.get_one(&a), None);
    assert_eq!(f.profile_calls(), 2);
    assert_eq!(f.get_one(&a), Some(jpeg(2, 100)));
}

#[test]
fn result_for_a_key_replaced_during_the_fetch_is_dropped() {
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    let (tx, rx) = oneshot::channel();
    *f.net.hold.borrow_mut() = Some(rx);
    f.start();
    f.get_one(&a);
    assert_eq!(f.net.downloads.borrow().len(), 1);
    let mut c = ContactNames::default();
    c.profile_key = Some(profile_key(2));
    f.pool.run_until(put_contact(&f.store, &a, &c)).unwrap();
    tx.send(()).unwrap();
    f.pool.run_until_stalled();
    assert!(f.record(&a).is_none(), "made from the old key");
    assert!(f.updated().is_empty());
}

#[test]
fn bad_blob_is_cached_none() {
    // Review Focus 3.
    let mut f = Fixture::new();
    let key = |n: u8| profile_key(n);
    let html = b"<!DOCTYPE html><html>error</html>".to_vec();
    let cases: Vec<(u8, Result<Download, CoreError>)> = vec![
        // An HTML error page with status 200.
        (1, Ok(Download::Ok(html.clone()))),
        // A valid AES-GCM blob that decrypts to junk / a GIF / HTML.
        (
            2,
            Ok(Download::Ok(encrypt_profile_avatar(
                b"junk junk junk",
                &key(2),
            ))),
        ),
        (
            3,
            Ok(Download::Ok(encrypt_profile_avatar(
                b"GIF89a\x01\0\x01\0",
                &key(3),
            ))),
        ),
        (4, Ok(Download::Ok(encrypt_profile_avatar(&html, &key(4))))),
        // Encrypted under another key.
        (
            5,
            Ok(Download::Ok(encrypt_profile_avatar(&jpeg(5, 64), &key(6)))),
        ),
        // Over the blob cap (cdn.rs stops it), gone.
        (6, Ok(Download::TooLarge)),
        (7, Ok(Download::Gone)),
        // A picture over 512 KiB.
        (
            8,
            Ok(Download::Ok(encrypt_profile_avatar(
                &jpeg(8, MAX_PICTURE_BYTES + 1),
                &key(8),
            ))),
        ),
    ];
    let mut ids = vec![];
    for (n, blob) in cases {
        let id = f.contact(n, Some(key(n)));
        let path = profile_avatar_path(n);
        f.net
            .profiles
            .borrow_mut()
            .insert(aci(n), Ok(Some(path.clone())));
        f.net.blobs.borrow_mut().insert(path, blob);
        ids.push(id);
    }
    f.start();
    for id in &ids {
        f.get_one(id);
        f.tick(1_000);
    }
    assert_eq!(f.net.downloads.borrow().len(), ids.len());
    for id in &ids {
        let r = f.record(id).expect("a cached none");
        assert!(r.bytes.is_none());
        assert_eq!(f.get_one(id), None);
    }
    assert!(f.updated().is_empty());
    f.tick(1_000);
    assert_eq!(f.net.downloads.borrow().len(), ids.len(), "not retried");
    // A group blob that does not decrypt is a none too.
    f.group(Some(GROUP_PATH));
    f.net
        .blobs
        .borrow_mut()
        .insert(GROUP_PATH.into(), Ok(Download::Ok(vec![0xab; 200])));
    let gid = f.gid.clone();
    f.get_one(&gid);
    assert!(f.record(&gid).unwrap().bytes.is_none());
}

#[test]
fn transient_failures_store_nothing() {
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    let b = f.contact(2, Some(profile_key(2)));
    f.net.profiles.borrow_mut().insert(
        aci(1),
        Err(CoreError::Network("profile: rate limited".into())),
    );
    let path = profile_avatar_path(2);
    f.net
        .profiles
        .borrow_mut()
        .insert(aci(2), Ok(Some(path.clone())));
    f.net
        .blobs
        .borrow_mut()
        .insert(path, Err(CoreError::Network("cdn: HTTP 500".into())));
    f.start();
    f.get(&[&a, &b]);
    f.tick(1_000);
    assert_eq!(f.profile_calls(), 2);
    assert!(f.record(&a).is_none());
    assert!(f.record(&b).is_none());
    // The next view tries again (still rate limited).
    f.get(&[&a]);
    f.tick(1_000);
    assert_eq!(f.profile_calls(), 3);
}

/// A backend that fails every `put` of one physical key while set.
#[derive(Clone, Default)]
struct FailPut {
    inner: MemoryBackend,
    key: Rc<RefCell<Option<Vec<u8>>>>,
}

#[async_trait(?Send)]
impl KvBackend for FailPut {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.inner.get(k).await
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        if self.key.borrow().as_deref() == Some(k) {
            return Err(CoreError::Storage("injected put failure".into()));
        }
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
fn failed_index_write_leaves_no_unindexed_record() {
    // Fix round 1, item 1: the index is written before the record, so a
    // failure over-counts at worst and never orphans a record.
    block_on(async {
        let backend = FailPut::default();
        let store = EncryptedStore::create_with(backend.clone(), "pw", TEST_PARAMS)
            .await
            .unwrap();
        let rec = |n: u8| PictureRecord {
            source_tag: [n; 16],
            fetched_at_secs: 1_000,
            bytes: Some(Zeroizing::new(jpeg(n, 500))),
        };
        store_record(&store, "a", &rec(1), 1_000).await.unwrap();
        *backend.key.borrow_mut() = Some(store.physical_key_for_test(NS_PICTURE_INDEX, K_INDEX));
        assert!(store_record(&store, "b", &rec(2), 1_000).await.is_err());
        // Replacing an indexed record fails the same way: the old one stays.
        assert!(store_record(&store, "a", &rec(3), 1_000).await.is_err());
        *backend.key.borrow_mut() = None;
        assert!(read_record(&store, "b").await.unwrap().is_none());
        let a = read_record(&store, "a").await.unwrap().unwrap();
        assert_eq!(a.source_tag, [1; 16]);
        // Every stored record is indexed.
        let idx = load_index(&store).await.unwrap();
        let stored = store.list_with(NS_PICTURE, |v| Ok(v.len())).await.unwrap();
        for (id, _) in &stored {
            assert!(idx.entries.iter().any(|e| &e.id == id), "unindexed record");
        }
        assert_eq!(idx.total(), 500);
    });
}

#[test]
fn replacing_a_picture_updates_the_total() {
    // Fix round 1, item 4.
    let mut f = Fixture::new();
    let now = f.now_secs();
    let rec = |len: usize| PictureRecord {
        source_tag: [0; 16],
        fetched_at_secs: now,
        bytes: Some(Zeroizing::new(jpeg(1, len))),
    };
    f.put_record("a", &rec(1_000));
    f.put_record("b", &rec(700));
    let total = |f: &mut Fixture| f.pool.run_until(load_index(&f.store)).unwrap().total();
    assert_eq!(total(&mut f), 1_700);
    f.put_record("a", &rec(300));
    assert_eq!(total(&mut f), 1_000);
    f.put_record("a", &rec(4_000));
    assert_eq!(total(&mut f), 4_700);
    // A picture replaced by a "none" costs nothing.
    f.put_record(
        "a",
        &PictureRecord {
            source_tag: [0; 16],
            fetched_at_secs: now,
            bytes: None,
        },
    );
    assert_eq!(total(&mut f), 700);
    let idx = f.pool.run_until(load_index(&f.store)).unwrap();
    assert_eq!(idx.entries.len(), 2);
}

#[test]
fn group_picture_is_refetched_only_when_its_path_changes() {
    // Fix round 1, item 2: a stored group picture does not age (its path
    // names it); a group "none" still retries after 24 h.
    let mut f = Fixture::new();
    f.group(Some(GROUP_PATH));
    let gid = f.gid.clone();
    let old = f.now_secs() - 30 * 86_400;
    f.put_record(
        &gid,
        &PictureRecord {
            source_tag: group_tag(GROUP_PATH),
            fetched_at_secs: old,
            bytes: Some(Zeroizing::new(png())),
        },
    );
    assert_eq!(f.get_one(&gid), Some(png()));
    assert!(f.state.queued().is_empty(), "not refetched on age");
    // Unknown server time does not queue it either.
    let (_, queue) = f
        .pool
        .run_until(lookup(&f.store, std::slice::from_ref(&gid), None))
        .unwrap();
    assert!(queue.is_empty());
    // Another path: stale by tag.
    const OTHER: &str = "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/CCCCCCCCCCCCCCCCCCCCCC";
    f.group(Some(OTHER));
    assert_eq!(f.get_one(&gid), None);
    assert_eq!(f.state.queued(), vec![gid.clone()]);
    // A group "none" 25 h old is retried; one 23 h old is not.
    let now = f.now_secs();
    for (age, queued) in [(25 * 3600, true), (23 * 3600, false)] {
        f.put_record(
            &gid,
            &PictureRecord {
                source_tag: group_tag(OTHER),
                fetched_at_secs: now - age,
                bytes: None,
            },
        );
        f.get_one(&gid);
        assert_eq!(!f.state.queued().is_empty(), queued, "{age}");
    }
}

#[test]
fn fetch_time_in_the_future_is_stale() {
    // Fix round 1, item 3: a record "fetched" more than 300 s after now
    // (server time went back, or a damaged record) is refetched and, as a
    // none, evicted.
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    let now = f.now_secs();
    for (ahead, queued) in [(301, true), (300, false)] {
        f.put_record(
            &a,
            &PictureRecord {
                source_tag: profile_tag(&profile_key(1)),
                fetched_at_secs: now + ahead,
                bytes: Some(Zeroizing::new(jpeg(1, 50))),
            },
        );
        f.get_one(&a);
        assert_eq!(!f.state.queued().is_empty(), queued, "{ahead}");
    }
    // Groups too, whatever their age rule.
    f.group(Some(GROUP_PATH));
    let gid = f.gid.clone();
    f.put_record(
        &gid,
        &PictureRecord {
            source_tag: group_tag(GROUP_PATH),
            fetched_at_secs: now + 301,
            bytes: Some(Zeroizing::new(png())),
        },
    );
    f.get_one(&gid);
    assert_eq!(f.state.queued(), vec![gid.clone()]);
    // Eviction: a none from the future goes at the next write.
    let none = |at: u64| PictureRecord {
        source_tag: [0; 16],
        fetched_at_secs: at,
        bytes: None,
    };
    f.pool
        .run_until(store_record(&f.store, "future-none", &none(now + 301), now))
        .unwrap();
    f.pool
        .run_until(store_record(&f.store, "near-none", &none(now + 300), now))
        .unwrap();
    f.pool
        .run_until(store_record(&f.store, "other", &none(now), now))
        .unwrap();
    assert!(f.record("future-none").is_none());
    assert!(f.record("near-none").is_some());
}

#[test]
fn eviction_keeps_total_under_20_mib() {
    let mut f = Fixture::new();
    let now = f.now_secs();
    let size = MAX_PICTURE_BYTES;
    // 41 pictures of 512 KiB = 20.5 MiB: the oldest go.
    let n = (TOTAL_BYTES as usize / size) + 1;
    for i in 0..n {
        let id = format!("c{i}");
        f.put_record(
            &id,
            &PictureRecord {
                source_tag: [0; 16],
                fetched_at_secs: now - 10_000 + i as u64,
                bytes: Some(Zeroizing::new(jpeg(i as u8, size))),
            },
        );
    }
    assert!(f.record("c0").is_none(), "oldest evicted");
    assert!(f.record("c1").is_some());
    assert!(f.record(&format!("c{}", n - 1)).is_some());
    let idx = f.pool.run_until(load_index(&f.store)).unwrap();
    assert!(idx.total() <= TOTAL_BYTES);
    assert_eq!(idx.total(), ((n - 1) * size) as u64);
    // "None" records cost nothing but go once older than 24 h.
    f.put_record(
        "old-none",
        &PictureRecord {
            source_tag: [0; 16],
            fetched_at_secs: now - 25 * 3600,
            bytes: None,
        },
    );
    f.put_record(
        "new-none",
        &PictureRecord {
            source_tag: [0; 16],
            fetched_at_secs: now,
            bytes: None,
        },
    );
    assert!(f.record("new-none").is_some());
    f.put_record(
        "c-new",
        &PictureRecord {
            source_tag: [0; 16],
            fetched_at_secs: now,
            bytes: Some(Zeroizing::new(jpeg(9, 10))),
        },
    );
    assert!(f.record("old-none").is_none());
    assert!(f.record("new-none").is_some());
    let idx = f.pool.run_until(load_index(&f.store)).unwrap();
    assert!(idx.total() <= TOTAL_BYTES);
    // A damaged index is rebuilt from the records.
    f.pool
        .run_until(f.store.put_encoded(NS_PICTURE_INDEX, K_INDEX, b"\x09junk"))
        .unwrap();
    let idx = f.pool.run_until(load_index(&f.store)).unwrap();
    assert!(idx.total() <= TOTAL_BYTES && idx.total() > 0);
}

#[test]
fn index_record_decodes_strictly() {
    let mut idx = PictureIndex::default();
    idx.upsert("a", 5, 10);
    idx.upsert("b", 6, 0);
    let bytes = idx.encode().unwrap();
    let back = PictureIndex::decode(&bytes).unwrap();
    assert_eq!(back.total(), 10);
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(PictureIndex::decode(&trailing).is_err());
    let mut v2 = bytes.to_vec();
    v2[0] = 2;
    assert!(PictureIndex::decode(&v2).is_err());
    // Duplicate ids and oversize lengths are refused.
    let dup = crate::model::encode_tagged(
        "picture index",
        1,
        &vec![("a".to_owned(), 1u64, 1u32), ("a".to_owned(), 2u64, 1u32)],
    )
    .unwrap();
    assert!(PictureIndex::decode(&dup).is_err());
    let big = crate::model::encode_tagged(
        "picture index",
        1,
        &vec![("a".to_owned(), 1u64, MAX_PICTURE_BYTES as u32 + 1)],
    )
    .unwrap();
    assert!(PictureIndex::decode(&big).is_err());
    assert!(!format!("{back:?}").contains("\"a\""));
}

#[test]
fn lock_cancels_queue_and_writes_nothing() {
    // Review Focus 4: the fetch is in flight when the session ends.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    let b = f.contact_with_picture(2, &jpeg(2, 100));
    let (tx, rx) = oneshot::channel();
    *f.net.hold.borrow_mut() = Some(rx);
    f.start();
    f.get(&[&a, &b]);
    assert_eq!(f.net.downloads.borrow().len(), 1);
    assert_eq!(f.state.queued(), vec![b.clone()]);
    // Teardown: the session is gone and the queue reset.
    f.alive.set(false);
    f.state.reset();
    assert!(f.state.queued().is_empty());
    tx.send(()).unwrap();
    f.tick(5_000);
    assert!(f.record(&a).is_none());
    assert!(f.record(&b).is_none());
    assert!(f.updated().is_empty());
    assert_eq!(f.net.downloads.borrow().len(), 1);
    assert_eq!(f.profile_calls(), 1);
    // The limiter was reset too.
    let mut l = RateLimiter::default();
    l.take(0);
    assert!(l.wait_ms(0) > 0);
    f.state.limiter.replace(l);
    f.state.reset();
    assert_eq!(f.state.limiter.borrow_mut().wait_ms(0), 0);
}

#[test]
fn group_avatar_removed_drops_picture() {
    // Review Focus 5 (the store side; the refresh hook is tested in
    // groups::refresh).
    let mut f = Fixture::new();
    f.group(Some(GROUP_PATH));
    let gid = f.gid.clone();
    f.put_record(
        &gid,
        &PictureRecord {
            source_tag: group_tag(GROUP_PATH),
            fetched_at_secs: f.now_secs(),
            bytes: Some(Zeroizing::new(png())),
        },
    );
    assert_eq!(f.get_one(&gid), Some(png()));
    // The group no longer has an avatar: nothing is served even before the
    // record is gone.
    f.group(None);
    assert_eq!(f.get_one(&gid), None);
    assert!(f.state.queued().is_empty());
    assert!(f.pool.run_until(forget(&f.store, &gid)).unwrap());
    assert!(f.record(&gid).is_none());
    assert!(!f.pool.run_until(forget(&f.store, &gid)).unwrap());
    let idx = f.pool.run_until(load_index(&f.store)).unwrap();
    assert_eq!(idx.total(), 0);
}

#[test]
fn no_identifiers_in_errors() {
    let mut f = Fixture::new();
    let id = aci(1).service_id_string();
    let ids = vec![id.clone(); MAX_IDS + 1];
    let e = f.pool.run_until(lookup(&f.store, &ids, None)).unwrap_err();
    // Record decode errors and Debug output name no id, path, key or bytes.
    let r = PictureRecord {
        source_tag: profile_tag(&profile_key(1)),
        fetched_at_secs: 1,
        bytes: Some(Zeroizing::new(jpeg(0x61, 64))),
    };
    let de = PictureRecord::decode(b"\x01\x02").unwrap_err();
    let source = Source::Profile {
        aci: aci(1),
        key: Zeroizing::new(profile_key(1)),
    };
    let group = Source::Group {
        path: Zeroizing::new(GROUP_PATH.to_owned()),
        master_key: Zeroizing::new(GROUP_KEY),
    };
    let shown = format!("{e} {e:?} {de} {de:?} {r:?} {source:?} {group:?}");
    let aci_hex: String = [1u8; 16].iter().map(|b| format!("{b:02x}")).collect();
    for secret in [
        id.as_str(),
        &aci_hex[..8],
        "groups/",
        "AAAAAAAA",
        "JFIF",
        "aaaa",
        "[1, 1, 1",
        "68, 68",
    ] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

#[test]
fn picture_updated_event_json() {
    // The event carries the conversation id and nothing else (P1).
    let e = Event::PictureUpdated {
        conv_id: "c".into(),
    };
    assert_eq!(
        serde_json::to_string(&e).unwrap(),
        r#"{"type":"pictureUpdated","convId":"c"}"#
    );
}

#[test]
fn new_key_ending_in_none_reports_the_change() {
    // I2 (b): a shown picture, then a new profile key whose profile has no
    // picture (or answers 401): the stored bytes went, so the change is
    // reported even though nothing was served under the new tag before.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.start();
    f.get_one(&a);
    assert_eq!(f.updated(), vec![a.clone()]);
    let mut c = ContactNames::default();
    c.profile_key = Some(profile_key(2));
    f.pool.run_until(put_contact(&f.store, &a, &c)).unwrap();
    f.net.profiles.borrow_mut().insert(aci(1), Ok(None));
    f.tick(1_000);
    assert_eq!(f.get_one(&a), None);
    f.tick(1_000);
    assert_eq!(f.profile_calls(), 2);
    let r = f.record(&a).unwrap();
    assert!(r.bytes.is_none());
    assert_eq!(r.source_tag, profile_tag(&profile_key(2)));
    assert_eq!(f.updated(), vec![a.clone(), a.clone()]);
}

#[test]
fn new_key_with_the_same_picture_reports_the_change() {
    // I2 (b), the other side: what is served went from none (tag differs)
    // back to the same bytes under the new key: reported too.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.start();
    f.get_one(&a);
    let mut c = ContactNames::default();
    c.profile_key = Some(profile_key(2));
    f.pool.run_until(put_contact(&f.store, &a, &c)).unwrap();
    f.net.blobs.borrow_mut().insert(
        profile_avatar_path(1),
        Ok(Download::Ok(encrypt_profile_avatar(
            &jpeg(1, 100),
            &profile_key(2),
        ))),
    );
    assert_eq!(f.get_one(&a), None);
    f.tick(1_000);
    assert_eq!(f.get_one(&a), Some(jpeg(1, 100)));
    assert_eq!(f.updated(), vec![a.clone(), a.clone()]);
}

#[test]
fn failed_record_write_removes_the_replaced_record() {
    // A record write that fails after the index was written: the record it
    // was replacing is deleted (never an old picture under a new index
    // entry), and every stored record stays indexed.
    block_on(async {
        let backend = FailPut::default();
        let store = EncryptedStore::create_with(backend.clone(), "pw", TEST_PARAMS)
            .await
            .unwrap();
        let rec = |n: u8| PictureRecord {
            source_tag: [n; 16],
            fetched_at_secs: 1_000,
            bytes: Some(Zeroizing::new(jpeg(n, 500))),
        };
        store_record(&store, "a", &rec(1), 1_000).await.unwrap();
        store_record(&store, "b", &rec(2), 1_000).await.unwrap();
        *backend.key.borrow_mut() = Some(store.physical_key_for_test(NS_PICTURE, "a"));
        assert!(store_record(&store, "a", &rec(3), 1_000).await.is_err());
        *backend.key.borrow_mut() = None;
        assert!(
            read_record(&store, "a").await.unwrap().is_none(),
            "the old one went"
        );
        assert_eq!(
            read_record(&store, "b").await.unwrap().unwrap().source_tag,
            [2; 16]
        );
        let idx = load_index(&store).await.unwrap();
        let stored = store.list_with(NS_PICTURE, |v| Ok(v.len())).await.unwrap();
        assert_eq!(stored.len(), 1);
        for (id, _) in &stored {
            assert!(idx.entries.iter().any(|e| &e.id == id), "unindexed record");
        }
    });
}

// ------------------------------------------------------------ names

/// A profile name blob (signal-facts §2.2): `given` ‖ 0x00 ‖ `family`,
/// zero-padded to 53 (or 257) bytes, encrypted like an avatar.
fn encrypt_name(given: &str, family: &str, key: &[u8; 32]) -> Vec<u8> {
    let mut plain = given.as_bytes().to_vec();
    if !family.is_empty() {
        plain.push(0);
        plain.extend_from_slice(family.as_bytes());
    }
    let pad = if plain.len() <= 53 { 53 } else { 257 };
    plain.resize(pad.max(plain.len()), 0);
    encrypt_profile_avatar(&plain, key)
}

impl Fixture {
    /// Contact `n` (key `n`, a picture) whose profile has the name
    /// `given`/`family`, with a direct conversation.
    fn named_contact(&mut self, n: u8, given: &str, family: &str) -> String {
        let id = self.contact_with_picture(n, &jpeg(n, 100));
        self.set_name(n, given, family);
        self.conversation(&id);
        id
    }

    fn set_name(&self, n: u8, given: &str, family: &str) {
        self.net.names.borrow_mut().insert(
            aci(n),
            TestName::Cipher(encrypt_name(given, family, &profile_key(n))),
        );
    }

    fn conversation(&mut self, id: &str) {
        let c = crate::model::Conversation {
            id: id.to_owned(),
            kind: crate::model::ConversationKind::Direct,
            title: id.to_owned(),
            last_ts: 1,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        self.pool
            .run_until(crate::receive::put_conversation(&self.store, &c))
            .unwrap();
    }

    fn names(&mut self, id: &str) -> (Option<String>, Option<String>) {
        let c = self
            .pool
            .run_until(crate::receive::get_contact(&self.store, id))
            .unwrap()
            .unwrap();
        (c.profile_given.clone(), c.profile_family.clone())
    }

    /// The titles of the `ConversationUpdated` events, by conversation id.
    fn titles(&self) -> Vec<(String, String)> {
        self.events
            .borrow()
            .iter()
            .filter_map(|e| match e {
                Event::ConversationUpdated { conversation } => {
                    Some((conversation.id.clone(), conversation.title.clone()))
                }
                _ => None,
            })
            .collect()
    }

    /// The committed bytes of the contact record of `id`.
    fn raw_contact(&mut self, id: &str) -> Option<Vec<u8>> {
        let key = self
            .store
            .physical_key_for_test(crate::receive::NS_CONTACT, id);
        let backend = self.store.backend_for_test();
        self.pool.run_until(backend.get(&key)).unwrap()
    }

    /// Make every record stale (24 h later) and view `ids` again.
    fn day_later(&mut self, ids: &[&str]) {
        self.tick(REFETCH_SECS * 1000);
        self.get(ids);
        self.tick(1_000);
    }
}

fn some(s: &str) -> Option<String> {
    Some(s.to_owned())
}

#[test]
fn name_is_saved_and_title_refreshes() {
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "Liddell");
    f.start();
    f.get_one(&a);
    assert_eq!(f.names(&a), (some("Alice"), some("Liddell")));
    assert_eq!(f.titles(), vec![(a.clone(), "Alice Liddell".to_owned())]);
    // The picture is reported on its own.
    assert_eq!(f.updated(), vec![a.clone()]);
    // Committed.
    let reopened = block_on(EncryptedStore::unlock(f.store.backend_for_test(), "pw")).unwrap();
    let c = block_on(crate::receive::get_contact(&reopened, &a))
        .unwrap()
        .unwrap();
    assert_eq!(c.profile_given, some("Alice"));
}

#[test]
fn name_without_a_conversation_is_saved_silently() {
    // A group sender with no 1:1 chat: the name is stored, no title event.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.set_name(1, "Bob", "");
    f.start();
    f.get_one(&a);
    assert_eq!(f.names(&a), (some("Bob"), None));
    assert!(f.titles().is_empty());
}

#[test]
fn removed_name_clears() {
    // Review Focus 1.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "Liddell");
    f.start();
    f.get_one(&a);
    f.net.names.borrow_mut().remove(&aci(1));
    f.day_later(&[&a]);
    assert_eq!(f.profile_calls(), 2);
    assert_eq!(f.names(&a), (None, None));
    let titles = f.titles();
    assert_eq!(titles.len(), 2);
    // The fallback: the shortened id (no phone number stored).
    assert_eq!(titles[1], (a.clone(), a[..8].to_owned()));
}

#[test]
fn bad_name_or_401_keeps_the_old_name() {
    // Review Focus 2.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    f.start();
    f.get_one(&a);
    assert_eq!(f.titles().len(), 1);
    let before = f.raw_contact(&a);
    // Garbled base64 or an over-long blob.
    f.net.names.borrow_mut().insert(aci(1), TestName::Invalid);
    f.day_later(&[&a]);
    // A blob under another key (does not decrypt).
    f.net.names.borrow_mut().insert(
        aci(1),
        TestName::Cipher(encrypt_name("Mallory", "", &profile_key(9))),
    );
    f.day_later(&[&a]);
    // A blank given name.
    f.net.names.borrow_mut().insert(
        aci(1),
        TestName::Cipher(encrypt_name("  ", "X", &profile_key(1))),
    );
    f.day_later(&[&a]);
    // 401/403/404.
    f.net.profiles.borrow_mut().insert(aci(1), Ok(None));
    f.day_later(&[&a]);
    // A network error.
    f.net.profiles.borrow_mut().insert(
        aci(1),
        Err(CoreError::Network("profile: fetch failed".into())),
    );
    f.day_later(&[&a]);
    assert_eq!(f.profile_calls(), 6);
    assert_eq!(f.names(&a), (some("Alice"), None));
    assert_eq!(f.raw_contact(&a), before, "never rewritten");
    assert_eq!(f.titles().len(), 1);
}

#[test]
fn same_name_writes_nothing() {
    // Review Focus 5.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "Liddell");
    f.start();
    f.get_one(&a);
    let before = f.raw_contact(&a);
    // Fetched again (24 h later): same name, same picture.
    f.day_later(&[&a]);
    assert_eq!(f.profile_calls(), 2);
    assert_eq!(f.raw_contact(&a), before, "no put");
    assert_eq!(f.titles().len(), 1, "no event");
    assert_eq!(f.updated(), vec![a.clone()]);
}

#[test]
fn nickname_still_wins() {
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    let mut c = ContactNames::default();
    c.profile_key = Some(profile_key(1));
    c.nickname_given = some("Ali");
    c.system_given = some("Alice From Work");
    f.pool.run_until(put_contact(&f.store, &a, &c)).unwrap();
    f.start();
    f.get_one(&a);
    assert_eq!(f.names(&a), (some("Alice"), None));
    let c = f
        .pool
        .run_until(crate::receive::get_contact(&f.store, &a))
        .unwrap()
        .unwrap();
    assert_eq!(c.nickname_given, some("Ali"), "other names untouched");
    assert_eq!(c.system_given, some("Alice From Work"));
    assert_eq!(f.titles(), vec![(a.clone(), "Ali".to_owned())]);
}

#[test]
fn hostile_name_is_stored_bounded() {
    // Review Focus 3: control characters are stripped and the length is
    // bounded, as for history-import names (bidi controls are left to the
    // renderer's safeText, ruling in the ledger).
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.conversation(&a);
    let long = "x".repeat(400);
    f.set_name(1, &format!("A\u{7}\u{202e}b\n{long}"), "");
    f.start();
    f.get_one(&a);
    let (given, family) = f.names(&a);
    let given = given.unwrap();
    assert!(given.starts_with("A\u{202e}b"));
    assert!(!given.chars().any(char::is_control));
    assert_eq!(given.chars().count(), crate::names::MAX_NAME_CHARS);
    assert_eq!(family, None);
}

#[test]
fn name_is_saved_when_the_download_fails_transiently() {
    // The picture stores nothing (retried later); the name stands alone.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    f.net.blobs.borrow_mut().insert(
        profile_avatar_path(1),
        Err(CoreError::Network("cdn: HTTP 500".into())),
    );
    f.start();
    f.get_one(&a);
    assert!(f.record(&a).is_none());
    assert!(f.updated().is_empty());
    assert_eq!(f.names(&a), (some("Alice"), None));
    assert_eq!(f.titles(), vec![(a.clone(), "Alice".to_owned())]);
}

#[test]
fn name_without_a_picture_is_saved() {
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    f.conversation(&a);
    f.net
        .profiles
        .borrow_mut()
        .insert(aci(1), Ok(Some(String::new())));
    f.set_name(1, "Alice", "");
    f.start();
    f.get_one(&a);
    assert!(f.record(&a).unwrap().bytes.is_none());
    assert!(f.updated().is_empty(), "no picture before or after");
    assert_eq!(f.titles(), vec![(a.clone(), "Alice".to_owned())]);
}

#[test]
fn lock_during_name_save_writes_nothing() {
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    let before = f.raw_contact(&a);
    let (tx, rx) = oneshot::channel();
    *f.net.hold.borrow_mut() = Some(rx);
    f.start();
    f.get_one(&a);
    assert_eq!(f.profile_calls(), 1);
    f.alive.set(false);
    f.state.reset();
    tx.send(()).unwrap();
    f.tick(5_000);
    assert_eq!(f.names(&a), (None, None));
    assert_eq!(f.raw_contact(&a), before);
    assert!(f.events.borrow().is_empty());
}

#[test]
fn name_for_a_key_replaced_during_the_fetch_is_dropped() {
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    let (tx, rx) = oneshot::channel();
    *f.net.hold.borrow_mut() = Some(rx);
    f.start();
    f.get_one(&a);
    let mut c = ContactNames::default();
    c.profile_key = Some(profile_key(2));
    f.pool.run_until(put_contact(&f.store, &a, &c)).unwrap();
    tx.send(()).unwrap();
    f.pool.run_until_stalled();
    assert_eq!(f.names(&a), (None, None));
    assert!(f.titles().is_empty());
}

// ------------------------------------------------------------ fix round 1

#[test]
fn name_update_debug_is_redacted() {
    let set = NameUpdate::Set(
        Zeroizing::new("Alice".into()),
        Some(Zeroizing::new("Liddell".into())),
    );
    let text = format!("{set:?} {:?} {:?}", NameUpdate::Keep, NameUpdate::Clear);
    assert!(!text.contains("Alice") && !text.contains("Liddell"));
    assert_eq!(
        text,
        "NameUpdate::Set(<redacted>) NameUpdate::Keep NameUpdate::Clear"
    );
}

#[test]
fn absent_name_without_an_avatar_keeps_the_name() {
    // Controller ruling: name and avatar both null is also the answer to an
    // unknown key version (facts §2.8.1): the stored name stays.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    f.start();
    f.get_one(&a);
    let before = f.raw_contact(&a);
    f.net.names.borrow_mut().remove(&aci(1));
    f.net
        .profiles
        .borrow_mut()
        .insert(aci(1), Ok(Some(String::new())));
    f.day_later(&[&a]);
    assert_eq!(f.profile_calls(), 2);
    assert_eq!(f.names(&a), (some("Alice"), None));
    assert_eq!(f.raw_contact(&a), before);
    assert_eq!(f.titles().len(), 1);
}

#[test]
fn lock_between_picture_and_name_writes_no_name() {
    // `save_name`'s own session check: alive for the save's first check
    // and the picture write, gone before the name write.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    let (tx, rx) = oneshot::channel();
    *f.net.hold.borrow_mut() = Some(rx);
    f.start();
    f.get_one(&a);
    f.alive_budget.set(Some(2));
    tx.send(()).unwrap();
    f.pool.run_until_stalled();
    assert_eq!(f.alive_budget.get(), Some(0), "the name write checked too");
    assert!(f.record(&a).is_some(), "the picture was written");
    assert_eq!(f.names(&a), (None, None));
    assert!(f.events.borrow().is_empty());
}

#[test]
fn failed_picture_write_writes_no_name() {
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    let before = f.raw_contact(&a);
    *f.fail.key.borrow_mut() = Some(f.store.physical_key_for_test(NS_PICTURE, &a));
    f.start();
    f.get_one(&a);
    assert_eq!(f.profile_calls(), 1);
    *f.fail.key.borrow_mut() = None;
    assert!(f.record(&a).is_none());
    assert_eq!(f.names(&a), (None, None));
    assert_eq!(f.raw_contact(&a), before);
    assert!(f.events.borrow().is_empty());
}

#[test]
fn sender_pictures_are_stored_silently() {
    // Only ids in the view are reported: an open group's senders (queued
    // after the view) are stored without a PictureUpdated.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    let b = f.contact_with_picture(2, &jpeg(2, 100));
    f.start();
    let ticket = f.state.next_view_seq();
    assert!(f.state.set_view_if(
        ticket,
        std::slice::from_ref(&a),
        true,
        vec![a.clone(), b.clone()]
    ));
    f.pool.run_until_stalled();
    f.tick(1_000);
    assert_eq!(f.profile_calls(), 2);
    assert!(f.record(&b).unwrap().bytes.is_some());
    assert_eq!(f.updated(), vec![a.clone()]);
}

impl Fixture {
    /// A message from `sender` at `ts` in the fixture's group.
    fn group_message(&mut self, sender: &str, ts: u64) {
        let m = crate::model::Message {
            id: format!("{sender}.{ts}"),
            conv_id: self.gid.clone(),
            sender: sender.to_owned(),
            ts,
            body: String::new(),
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
        };
        self.pool
            .run_until(crate::receive::put_message(&self.store, &m))
            .unwrap();
    }

    /// The fixture's group conversation, sent last at `last_ts`.
    fn group_conversation(&mut self, last_ts: u64) {
        let c = crate::model::Conversation {
            id: self.gid.clone(),
            kind: crate::model::ConversationKind::Group,
            title: String::new(),
            last_ts,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        self.pool
            .run_until(crate::receive::put_conversation(&self.store, &c))
            .unwrap();
    }

    fn senders(&mut self) -> Vec<String> {
        let gid = self.gid.clone();
        self.pool
            .run_until(group_senders(
                &self.state,
                &self.store,
                &gid,
                &[],
                &aci(0xee),
            ))
            .unwrap()
    }
}

#[test]
fn pni_senders_are_skipped() {
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    let pni = format!("PNI:{}", aci(2).service_id_string());
    let mut c = ContactNames::default();
    c.profile_key = Some(profile_key(2));
    f.pool.run_until(put_contact(&f.store, &pni, &c)).unwrap();
    f.group_message(&a, 10);
    f.group_message(&pni, 11);
    f.group_conversation(11);
    assert_eq!(f.senders(), vec![a]);
}

#[test]
fn sender_candidates_are_memoized_by_last_ts() {
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    let b = f.contact(2, Some(profile_key(2)));
    f.group_message(&a, 10);
    f.group_message(&b, 11);
    f.group_conversation(11);
    assert_eq!(f.senders(), vec![b.clone(), a.clone()]);
    // The messages go, the conversation's last_ts stays: the second request
    // does not list them again.
    let ns = crate::receive::msg_ns(&f.gid);
    for id in [format!("{a}.10"), format!("{b}.11")] {
        f.pool.run_until(f.store.delete(&ns, &id)).unwrap();
    }
    assert_eq!(f.senders(), vec![b.clone(), a.clone()], "memoized");
    // The key filter still runs on every request.
    f.contact(1, None);
    assert_eq!(f.senders(), vec![b.clone()]);
    // A new last_ts lists again.
    f.group_conversation(12);
    assert!(f.senders().is_empty());
    // A reset forgets the memo.
    f.group_message(&a, 13);
    f.group_conversation(13);
    f.contact(1, Some(profile_key(1)));
    assert_eq!(f.senders(), vec![a.clone()]);
    f.pool
        .run_until(f.store.delete(&ns, &format!("{a}.13")))
        .unwrap();
    f.state.reset();
    assert!(f.senders().is_empty());
}

#[test]
fn snapshot_older_than_last_ts_is_not_memoized() {
    // The conversation is written before its newest message: a call in
    // between must not pin the incomplete listing under the new last_ts.
    let mut f = Fixture::new();
    let a = f.contact(1, Some(profile_key(1)));
    let b = f.contact(2, Some(profile_key(2)));
    f.group_message(&a, 10);
    f.group_conversation(11);
    assert_eq!(f.senders(), vec![a.clone()]);
    f.group_message(&b, 11);
    assert_eq!(f.senders(), vec![b.clone(), a.clone()]);
    // A complete snapshot (newest ts >= last_ts) is memoized again.
    let ns = crate::receive::msg_ns(&f.gid);
    f.pool
        .run_until(f.store.delete(&ns, &format!("{b}.11")))
        .unwrap();
    assert_eq!(f.senders(), vec![b, a]);
}

#[test]
fn picture_is_reported_to_a_view_set_while_the_fetch_ran() {
    // A lookup took its ticket during the fetch but has not set its view
    // yet at save time: it may have read the old picture, so the change
    // is reported.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    let x = f.contact(2, None);
    f.start();
    let (tx, rx) = oneshot::channel();
    *f.net.hold.borrow_mut() = Some(rx);
    let ticket = f.state.next_view_seq();
    assert!(
        f.state
            .set_view_if(ticket, std::slice::from_ref(&x), true, vec![a.clone()])
    );
    f.pool.run_until_stalled();
    f.tick(1_000);
    assert_eq!(f.net.downloads.borrow().len(), 1, "fetch in flight");
    let _later = f.state.next_view_seq();
    tx.send(()).unwrap();
    f.pool.run_until_stalled();
    assert!(f.record(&a).unwrap().bytes.is_some());
    assert_eq!(f.updated(), vec![a]);
}

// ------------------------------------------------- group sender-name refresh

impl Fixture {
    /// View `ids` (first id the open chat if `open`).
    fn view(&mut self, ids: &[&str], open: bool) {
        let ids: Vec<String> = ids.iter().map(|s| (*s).to_owned()).collect();
        let now = self
            .server
            .fresh_now_ms(self.clock.now_ms())
            .map(|t| t / 1000);
        let ticket = self.state.next_view_seq();
        let (_, queue) = self.pool.run_until(lookup(&self.store, &ids, now)).unwrap();
        assert!(self.state.set_view_if(ticket, &ids, open, queue));
        self.pool.run_until_stalled();
        self.tick(1_000);
    }

    fn sender_events(&self) -> Vec<String> {
        self.events
            .borrow()
            .iter()
            .filter_map(|e| match e {
                Event::SenderNamesChanged { conv_id } => Some(conv_id.clone()),
                _ => None,
            })
            .collect()
    }
}

#[test]
fn name_change_with_open_group_emits_sender_names_changed() {
    // A sender with no 1:1 chat still refreshes the open group.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.set_name(1, "Bob", "");
    let gid = f.gid.clone();
    f.start();
    f.view(&[&gid, &a], true);
    assert_eq!(f.names(&a), (some("Bob"), None));
    assert!(f.titles().is_empty());
    assert_eq!(f.sender_events(), vec![gid.clone()]);
    // With a 1:1 chat too: the title event comes first, then this one.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    let gid = f.gid.clone();
    f.start();
    f.view(&[&gid, &a], true);
    assert_eq!(f.titles().len(), 1);
    assert_eq!(f.sender_events(), vec![gid.clone()]);
    let events = f.events.borrow();
    let pos = |pred: fn(&Event) -> bool| events.iter().position(pred).unwrap();
    assert!(
        pos(|e| matches!(e, Event::ConversationUpdated { .. }))
            < pos(|e| matches!(e, Event::SenderNamesChanged { .. }))
    );
}

#[test]
fn name_change_without_open_group_emits_no_sender_event() {
    // The group is in the view but not the open chat.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    let gid = f.gid.clone();
    f.start();
    f.view(&[&gid, &a], false);
    assert_eq!(f.names(&a), (some("Alice"), None));
    assert!(f.sender_events().is_empty());
    // The open chat is a 1:1.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    let b = f.named_contact(2, "Bea", "");
    f.start();
    f.view(&[&a, &b], true);
    assert_eq!(f.names(&b), (some("Bea"), None));
    assert!(f.sender_events().is_empty());
    // No view at all after a reset.
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "");
    f.start();
    f.get_one(&a);
    f.state.reset();
    assert!(f.sender_events().is_empty());
}

#[test]
fn unchanged_name_emits_no_sender_event() {
    let mut f = Fixture::new();
    let a = f.named_contact(1, "Alice", "Liddell");
    let gid = f.gid.clone();
    f.start();
    f.view(&[&gid, &a], true);
    assert_eq!(f.sender_events().len(), 1);
    f.day_later(&[&gid, &a]);
    assert_eq!(f.profile_calls(), 2);
    assert_eq!(f.sender_events().len(), 1, "no second event");
}

#[test]
fn no_sender_event_after_lock() {
    // Lock the session at each point of the save: whenever the name was
    // committed but the session is gone, no event follows.
    let mut saw_gate = false;
    for budget in 0..12 {
        let mut f = Fixture::new();
        let a = f.contact_with_picture(1, &jpeg(1, 100));
        f.set_name(1, "Bob", "");
        let gid = f.gid.clone();
        f.start();
        f.alive_budget.set(Some(budget));
        f.view(&[&gid, &a], true);
        let emitted = !f.sender_events().is_empty();
        let saved = f.names(&a) == (some("Bob"), None);
        if saved && !emitted {
            saw_gate = true;
        }
        assert!(!emitted || saved, "event without a committed name");
    }
    assert!(saw_gate, "no budget stopped exactly before the event");
}

// ------------------------------------- which name changes refresh the open group

impl Fixture {
    /// An open group `gid` whose latest messages are from `senders`, ready to view.
    fn group_of(&mut self, senders: &[&str]) {
        for (i, s) in senders.iter().enumerate() {
            self.group_message(s, 10 + i as u64);
        }
        self.group_conversation(9 + senders.len() as u64);
        // As the view lookup does: the candidates are memoized for the group.
        assert_eq!(self.senders().len(), senders.len());
    }
}

#[test]
fn name_change_of_a_contact_outside_the_memo_senders_emits_no_event() {
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.set_name(1, "Bob", "");
    let b = f.contact(2, Some(profile_key(2)));
    f.group_of(&[&b]);
    assert!(!f.state.may_be_sender(&f.gid, &a), "memo lists only b");
    let gid = f.gid.clone();
    f.start();
    f.view(&[&gid, &a], true);
    assert_eq!(f.names(&a), (some("Bob"), None), "the name was saved");
    assert!(
        f.sender_events().is_empty(),
        "a sends nothing to this group"
    );
}

#[test]
fn name_change_hidden_behind_a_nickname_emits_no_event() {
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    let mut c = f
        .pool
        .run_until(crate::receive::get_contact(&f.store, &a))
        .unwrap()
        .unwrap();
    c.nickname_given = Some("Nick".to_owned());
    f.pool.run_until(put_contact(&f.store, &a, &c)).unwrap();
    f.set_name(1, "Bob", "");
    f.group_of(&[&a]);
    let gid = f.gid.clone();
    f.start();
    f.view(&[&gid, &a], true);
    assert_eq!(
        f.names(&a),
        (some("Bob"), None),
        "the profile name was saved"
    );
    assert!(f.sender_events().is_empty(), "the shown name stays Nick");
}

#[test]
fn real_name_change_of_a_memo_sender_emits_the_event() {
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.set_name(1, "Bob", "");
    f.group_of(&[&a]);
    let gid = f.gid.clone();
    f.start();
    f.view(&[&gid, &a], true);
    assert_eq!(f.sender_events(), vec![gid]);
}

#[test]
fn name_saved_after_a_reset_emits_no_sender_event() {
    // The fetch is in flight when the session's pictures are reset (the
    // view is gone): its save still commits the name (the source tag is
    // unchanged), but nothing is open any more, so no event follows.
    let mut f = Fixture::new();
    let a = f.contact_with_picture(1, &jpeg(1, 100));
    f.set_name(1, "Bob", "");
    f.group_of(&[&a]);
    let gid = f.gid.clone();
    f.start();
    let (tx, rx) = oneshot::channel();
    *f.net.hold.borrow_mut() = Some(rx);
    f.view(&[&gid, &a], true);
    assert_eq!(f.net.downloads.borrow().len(), 1, "fetch in flight");
    assert!(f.sender_events().is_empty());
    f.state.reset();
    tx.send(()).unwrap();
    f.pool.run_until_stalled();
    f.tick(1_000);
    assert_eq!(f.names(&a), (some("Bob"), None), "the name was committed");
    assert!(f.sender_events().is_empty(), "no open chat after the reset");
}
