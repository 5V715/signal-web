// SPDX-License-Identifier: AGPL-3.0-only

//! Importer tests. Fixtures are real archives (`make_archive`), read through
//! [`crate::backup::frames`]; the vault is a transparent store over
//! [`Staged`], which buffers writes until a commit like the vault does.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use async_trait::async_trait;
use futures::executor::block_on;
use futures::lock::{Mutex, MutexGuard};
use libsignal_core::Aci;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::backup::state::{DAY_MS, HistoryWindow, ImportCounters, ImportState, load_state};
use crate::backup::tests::{info, make_archive};
use crate::backup::{BackupKeys, Frame, derive_keys, frames, proto};
use crate::model::{
    AttachmentRef, ContactNames, ConversationKind, GroupInfo, Integrity, MAX_REVISIONS, Message,
    MessageStatus,
};
use crate::receive::{
    get_contact, get_conversation, get_group, get_message, group_conversation_id, list_messages,
    put_contact, put_conversation, put_message,
};
use crate::store::{EncryptedStore, KvBackend};

// --- A vault-like backend: writes are staged until `flush` ---

type Map<V> = Rc<RefCell<BTreeMap<Vec<u8>, V>>>;

#[derive(Clone, Default)]
pub(crate) struct Staged {
    pub(crate) committed: Map<Vec<u8>>,
    /// Uncommitted writes (`None` = delete).
    pub(crate) staged: Map<Option<Vec<u8>>>,
    pub(crate) commits: Rc<Cell<usize>>,
    /// Fail this commit (1-based): its writes are lost and the session is
    /// dead (every later call fails), like a vault session whose commit
    /// did not happen.
    pub(crate) fail_commit: Rc<Cell<Option<usize>>>,
    pub(crate) dead: Rc<Cell<bool>>,
    /// Keys of every effective write (put, put-if-absent that wrote,
    /// delete), in order.
    pub(crate) writes: Rc<RefCell<Vec<Vec<u8>>>>,
    /// When set, a "live" commit lands right after every write unless this
    /// gate (the receiver's commit gate) is held: the worst interleaving of
    /// the live receiver's commits with the importer's writes.
    pub(crate) live_gate: Rc<RefCell<Option<Rc<Mutex<()>>>>>,
    /// The session dies at this (1-based) `put`/`delete`, which is lost
    /// with everything staged.
    pub(crate) crash_at_write: Rc<Cell<Option<usize>>>,
    pub(crate) write_calls: Rc<Cell<usize>>,
    /// `get` of keys with this prefix fails (a storage outage).
    pub(crate) fail_get_prefix: Rc<RefCell<Option<Vec<u8>>>>,
    /// Keys of every `get` and `put_if_absent` call (round trips to a
    /// vault whose cache does not know the key), in order.
    pub(crate) gets: Rc<RefCell<Vec<Vec<u8>>>>,
    pub(crate) put_if_absent_calls: Rc<Cell<usize>>,
    /// Keys passed to `evict`, in order.
    pub(crate) evicted: Rc<RefCell<Vec<Vec<u8>>>>,
    /// The vault client's RAM cache, modelled (`with_cache`): the keys
    /// whose value (or absence) the client knows. A `get` or
    /// `put_if_absent` of a known key is answered locally; any other is a
    /// relay round trip (counted in `rpcs`). `None`: no model.
    pub(crate) cache: Rc<RefCell<Option<std::collections::BTreeSet<Vec<u8>>>>>,
    /// Relay round trips of single `get` / `put_if_absent` calls (cache
    /// model only).
    pub(crate) rpcs: Rc<Cell<usize>>,
    /// Those of `rpcs` made while the commit gate (`gate`) was held.
    pub(crate) rpcs_under_gate: Rc<Cell<usize>>,
    /// `prefetch` calls that asked the vault (all their keys in flight
    /// together: one round trip each), and the keys they asked for.
    pub(crate) prefetch_rounds: Rc<Cell<usize>>,
    pub(crate) prefetched: Rc<Cell<usize>>,
    /// The receiver's commit gate, to tell round trips under it.
    pub(crate) gate: Rc<RefCell<Option<Rc<Mutex<()>>>>>,
    /// `evict` calls so far ([`KvBackend::evictions`]).
    pub(crate) evictions: Rc<Cell<u64>>,
    /// After each of the next `n` prefetches, these keys are evicted (as
    /// if another task evicted them before the importer got the gate).
    pub(crate) evict_after_prefetch: Rc<RefCell<(usize, Vec<Vec<u8>>)>>,
}

impl Staged {
    /// A new session over the committed data only (a reload).
    pub(crate) fn reopen(&self) -> Self {
        Self {
            committed: self.committed.clone(),
            ..Self::default()
        }
    }

    /// Model the vault client's RAM cache (see `cache`), starting empty.
    pub(crate) fn with_cache(self) -> Self {
        *self.cache.borrow_mut() = Some(Default::default());
        self
    }

    /// A read of `k`: a round trip unless the modelled cache knows it.
    fn read_point(&self, k: &[u8]) {
        let mut cache = self.cache.borrow_mut();
        let Some(known) = cache.as_mut() else {
            return;
        };
        if known.insert(k.to_vec()) {
            self.rpcs.set(self.rpcs.get() + 1);
            let gate = self.gate.borrow().clone();
            if gate.is_some_and(|g| g.try_lock().is_none()) {
                self.rpcs_under_gate.set(self.rpcs_under_gate.get() + 1);
            }
        }
    }

    /// A write of `k`: the client knows it from now on.
    fn known(&self, k: &[u8]) {
        if let Some(known) = self.cache.borrow_mut().as_mut() {
            known.insert(k.to_vec());
        }
    }

    /// A commit of everything staged (as `flush`, without awaiting).
    fn commit_now(&self) -> Result<(), CoreError> {
        self.alive()?;
        let n = self.commits.get() + 1;
        self.commits.set(n);
        let staged = std::mem::take(&mut *self.staged.borrow_mut());
        if self.fail_commit.get() == Some(n) {
            self.dead.set(true);
            return Err(CoreError::Storage("injected commit failure".into()));
        }
        let mut c = self.committed.borrow_mut();
        for (k, v) in staged {
            match v {
                Some(v) => c.insert(k, v),
                None => c.remove(&k),
            };
        }
        Ok(())
    }

    /// Count a write; at the crash point the session dies (an error).
    fn write_point(&self) -> Result<(), CoreError> {
        let n = self.write_calls.get() + 1;
        self.write_calls.set(n);
        if self.crash_at_write.get() == Some(n) {
            self.crash();
            return Err(CoreError::Storage("crashed".into()));
        }
        Ok(())
    }

    /// A live commit after a write, if the commit gate is free.
    fn maybe_live_commit(&self) {
        let gate = self.live_gate.borrow().clone();
        if let Some(gate) = gate
            && let Some(_g) = gate.try_lock()
        {
            self.commit_now().unwrap();
        }
    }

    /// The session dies now: what is staged is lost.
    pub(crate) fn crash(&self) {
        self.staged.borrow_mut().clear();
        self.dead.set(true);
    }

    fn current(&self, k: &[u8]) -> Option<Vec<u8>> {
        match self.staged.borrow().get(k) {
            Some(v) => v.clone(),
            None => self.committed.borrow().get(k).cloned(),
        }
    }

    fn alive(&self) -> Result<(), CoreError> {
        if self.dead.get() {
            Err(CoreError::Storage("session closed".into()))
        } else {
            Ok(())
        }
    }

    /// Effective writes whose key starts with `prefix` (`ns\0` in a
    /// transparent store).
    pub(crate) fn writes_to(&self, ns: &str) -> usize {
        let mut prefix = ns.as_bytes().to_vec();
        prefix.push(0);
        self.writes
            .borrow()
            .iter()
            .filter(|k| k.starts_with(&prefix))
            .count()
    }

    pub(crate) fn data_writes(&self) -> Vec<String> {
        self.writes
            .borrow()
            .iter()
            .map(|k| String::from_utf8_lossy(k).into_owned())
            .filter(|k| !k.starts_with("import\0"))
            .collect()
    }
}

#[async_trait(?Send)]
impl KvBackend for Staged {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.alive()?;
        self.read_point(k);
        self.gets.borrow_mut().push(k.to_vec());
        if let Some(p) = self.fail_get_prefix.borrow().as_deref()
            && k.starts_with(p)
        {
            return Err(CoreError::Storage("injected outage".into()));
        }
        Ok(self.current(k))
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        self.alive()?;
        self.write_point()?;
        self.known(k);
        self.writes.borrow_mut().push(k.to_vec());
        self.staged
            .borrow_mut()
            .insert(k.to_vec(), Some(v.to_vec()));
        self.maybe_live_commit();
        Ok(())
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        self.alive()?;
        self.read_point(k);
        self.put_if_absent_calls
            .set(self.put_if_absent_calls.get() + 1);
        if self.current(k).is_some() {
            return Ok(false);
        }
        self.put(k, v).await?;
        Ok(true)
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.alive()?;
        self.write_point()?;
        self.known(k);
        if self.current(k).is_some() {
            self.writes.borrow_mut().push(k.to_vec());
        }
        self.staged.borrow_mut().insert(k.to_vec(), None);
        self.maybe_live_commit();
        Ok(())
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.alive()?;
        let mut all = self.committed.borrow().clone();
        for (k, v) in self.staged.borrow().iter() {
            match v {
                Some(v) => all.insert(k.clone(), v.clone()),
                None => all.remove(k),
            };
        }
        Ok(all.into_iter().filter(|(k, _)| k.starts_with(p)).collect())
    }
    async fn clear(&self) -> Result<(), CoreError> {
        unreachable!("not used by the importer")
    }
    async fn flush(&self) -> Result<(), CoreError> {
        self.commit_now()
    }
    fn evict(&self, k: &[u8]) {
        self.evictions.set(self.evictions.get() + 1);
        self.evicted.borrow_mut().push(k.to_vec());
        if let Some(known) = self.cache.borrow_mut().as_mut() {
            known.remove(k);
        }
    }
    fn evictions(&self) -> u64 {
        self.evictions.get()
    }
    async fn prefetch(&self, keys: &[Vec<u8>]) -> Result<(), CoreError> {
        self.alive()?;
        {
            let mut cache = self.cache.borrow_mut();
            let Some(known) = cache.as_mut() else {
                return Ok(());
            };
            let mut asked: usize = 0;
            for k in keys {
                if known.insert(k.clone()) {
                    asked += 1;
                }
            }
            // At most PREFETCH_IN_FLIGHT reads in flight: one round trip
            // per such group of keys the cache did not know.
            let rounds = asked.div_ceil(crate::store::PREFETCH_IN_FLIGHT);
            self.prefetch_rounds
                .set(self.prefetch_rounds.get() + rounds);
            self.prefetched.set(self.prefetched.get() + asked);
        }
        let evict = {
            let mut e = self.evict_after_prefetch.borrow_mut();
            if e.0 > 0 {
                e.0 -= 1;
                e.1.clone()
            } else {
                vec![]
            }
        };
        for k in evict {
            self.evict(&k);
        }
        Ok(())
    }
}

pub(crate) struct TestVault {
    pub(crate) store: EncryptedStore<Staged>,
    pub(crate) backend: Staged,
    pub(crate) lock: Mutex<()>,
    pub(crate) gate: Rc<Mutex<()>>,
    pub(crate) pauses: Cell<u64>,
    /// The importer's own commits so far.
    pub(crate) import_commits: Cell<usize>,
    /// The session dies at this (1-based) importer commit, before it lands.
    pub(crate) crash_at_import_commit: Cell<Option<usize>>,
    /// Every `after_batch` call: (touched conversations, last).
    pub(crate) batches: RefCell<Vec<(Vec<String>, bool)>>,
    /// At this pause (1-based), a live copy lands as the receiver stores
    /// one: under the commit gate and the persist lock, `msgidx`, the
    /// conversation (`unread` +1 if incoming and not read), the message.
    pub(crate) live_at: RefCell<Option<(u64, Message)>>,
    /// At this pause (1-based), the sweep deletes this message (under the
    /// commit gate and the persist lock: its media entries, `msgidx`, the
    /// record).
    pub(crate) sweep_at: RefCell<Option<(u64, Message)>>,
    /// At this pause (1-based), the store is wiped (reset), under the
    /// persist lock.
    pub(crate) wipe_at: Cell<Option<u64>>,
    pub(crate) wiped: Cell<bool>,
    /// The next `n` times the persist lock is asked for while the commit
    /// gate is held, these keys are evicted first (as if another task
    /// evicted them while the importer waited for the persist lock).
    pub(crate) evict_at_persist_under_gate: RefCell<(usize, Vec<Vec<u8>>)>,
    /// Kept chunk keys the importer's tombstones deleted.
    pub(crate) deleted_chunks: RefCell<Vec<String>>,
    /// At this pause (1-based), our phone deletes this chat (a synced
    /// DELETE, under the commit gate and the persist lock): its acceptance
    /// record becomes `cleared` and live.
    pub(crate) cleared_at: RefCell<Option<(u64, String)>>,
}

impl TestVault {
    pub(crate) fn new(backend: Staged) -> Self {
        let gate = Rc::new(Mutex::new(()));
        *backend.gate.borrow_mut() = Some(gate.clone());
        Self {
            store: EncryptedStore::transparent(backend.clone()),
            backend,
            lock: Mutex::new(()),
            gate,
            pauses: Cell::new(0),
            import_commits: Cell::new(0),
            crash_at_import_commit: Cell::new(None),
            batches: RefCell::new(vec![]),
            live_at: RefCell::new(None),
            sweep_at: RefCell::new(None),
            wipe_at: Cell::new(None),
            wiped: Cell::new(false),
            evict_at_persist_under_gate: RefCell::new((0, vec![])),
            deleted_chunks: RefCell::new(vec![]),
            cleared_at: RefCell::new(None),
        }
    }

    /// Live commits land after every write the commit gate allows.
    pub(crate) fn with_live_commits(self) -> Self {
        *self.backend.live_gate.borrow_mut() = Some(self.gate.clone());
        self
    }
}

#[async_trait(?Send)]
impl ImportVault for TestVault {
    type Backend = Staged;
    fn store(&self) -> &EncryptedStore<Staged> {
        &self.store
    }
    fn persist_lock(&self) -> &Mutex<()> {
        if self.gate.try_lock().is_none() {
            let evict = {
                let mut e = self.evict_at_persist_under_gate.borrow_mut();
                if e.0 > 0 {
                    e.0 -= 1;
                    e.1.clone()
                } else {
                    vec![]
                }
            };
            for k in evict {
                self.backend.evict(&k);
            }
        }
        &self.lock
    }
    fn commit_gate(&self) -> &Mutex<()> {
        &self.gate
    }
    async fn commit(&self) -> Result<(), CoreError> {
        // The importer never commits while holding the persist lock or the
        // commit gate (the receiver's commit takes the gate).
        assert!(self.lock.try_lock().is_some(), "commit under persist lock");
        let _gate = self.gate.try_lock().expect("commit under the commit gate");
        let n = self.import_commits.get() + 1;
        self.import_commits.set(n);
        if self.crash_at_import_commit.get() == Some(n) {
            self.backend.crash();
            return Err(CoreError::Storage("crashed".into()));
        }
        self.store.flush().await
    }
    async fn commit_held(&self, gate: &MutexGuard<'_, ()>) -> Result<(), CoreError> {
        // The batch commit: under the commit gate (held by the caller),
        // never under the persist lock.
        let _ = gate;
        assert!(self.lock.try_lock().is_some(), "commit under persist lock");
        assert!(
            self.gate.try_lock().is_none(),
            "batch commit without the gate"
        );
        let n = self.import_commits.get() + 1;
        self.import_commits.set(n);
        if self.crash_at_import_commit.get() == Some(n) {
            self.backend.crash();
            return Err(CoreError::Storage("crashed".into()));
        }
        self.store.flush().await
    }
    async fn settle_stored(
        &self,
        deletes: &[StoredRef],
        _written: &[StoredRef],
        _now_server_ms: u64,
    ) -> Result<Settled, CoreError> {
        // As the receiver does it: the persist lock, after the gate.
        assert!(
            self.gate.try_lock().is_none(),
            "tombstones without the gate"
        );
        let _p = self.lock.lock().await;
        let mut out = crate::receive::DeletedMedia::default();
        let mut cleared = vec![];
        let mut changed = crate::receive::tombstone_targets(
            &self.store,
            deletes,
            4096,
            &mut |_| {},
            &mut out,
            &mut cleared,
        )
        .await?;
        self.deleted_chunks.borrow_mut().extend(out.chunks);
        let mut messages = out.messages;
        for r in cleared {
            changed.push(r.conv_id);
            messages.push(r.id);
        }
        Ok(Settled {
            conversations: changed,
            messages,
        })
    }
    async fn pause(&self) {
        let n = self.pauses.get() + 1;
        self.pauses.set(n);
        let live = match &*self.live_at.borrow() {
            Some((at, m)) if *at == n => Some(m.clone()),
            _ => None,
        };
        if let Some(m) = live {
            let _g = self.gate.lock().await;
            let _p = self.lock.lock().await;
            self.store.put("msgidx", &m.id, &m.conv_id).await.unwrap();
            let mut c = get_conversation(&self.store, &m.conv_id)
                .await
                .unwrap()
                .unwrap();
            c.last_ts = c.last_ts.max(m.ts);
            if !m.outgoing && m.status != MessageStatus::Read {
                c.unread += 1;
            }
            put_conversation(&self.store, &c).await.unwrap();
            put_message(&self.store, &m).await.unwrap();
        }
        let swept = match &*self.sweep_at.borrow() {
            Some((at, m)) if *at == n => Some(m.clone()),
            _ => None,
        };
        if let Some(m) = swept {
            let _g = self.gate.lock().await;
            let _p = self.lock.lock().await;
            crate::media::delete_for_message(&self.store, &m)
                .await
                .unwrap();
            self.store.delete("msgidx", &m.id).await.unwrap();
            self.store.delete(&msg_ns(&m.conv_id), &m.id).await.unwrap();
        }
        let cleared = match &*self.cleared_at.borrow() {
            Some((at, conv)) if *at == n => Some(conv.clone()),
            _ => None,
        };
        if let Some(conv) = cleared {
            let _g = self.gate.lock().await;
            let _p = self.lock.lock().await;
            deleted_on_phone(&self.store, &conv).await;
        }
        if self.wipe_at.get() == Some(n) {
            let _p = self.lock.lock().await;
            self.wiped.set(true);
            // As `wipe_shared`: everything goes, durably.
            self.backend.staged.borrow_mut().clear();
            self.backend.committed.borrow_mut().clear();
        }
    }
    fn wiped(&self) -> bool {
        self.wiped.get()
    }
    async fn after_batch(&self, touched: &[String], _changed: &[String], last: bool) {
        self.batches.borrow_mut().push((touched.to_vec(), last));
    }
}

// --- Fixtures ---

const NOW: u64 = 1_800_000_000_000;
const ME: [u8; 16] = [0x11; 16];
pub(crate) const BOB: [u8; 16] = [0x22; 16];
const CAROL: [u8; 16] = [0x33; 16];
const GROUP_KEY: [u8; 32] = [0x55; 32];

pub(crate) const R_SELF: u64 = 1;
pub(crate) const R_BOB: u64 = 2;
const R_CAROL: u64 = 3;
const R_GROUP: u64 = 4;
const R_NOTES: u64 = 5;
const R_PNI_ONLY: u64 = 6;
pub(crate) const C_BOB: u64 = 10;
const C_GROUP: u64 = 11;
const C_NOTES: u64 = 12;
const C_SELF: u64 = 13;
const C_PNI_ONLY: u64 = 14;

fn me() -> Aci {
    Aci::from_uuid_bytes(ME)
}

pub(crate) fn sid(b: [u8; 16]) -> String {
    Aci::from_uuid_bytes(b).service_id_string()
}

fn keys() -> BackupKeys {
    derive_keys(&[7u8; 32], &me()).unwrap()
}

fn fresh_state() -> ImportState {
    window_state(HistoryWindow::Everything)
}

fn window_state(window: HistoryWindow) -> ImportState {
    ImportState::new(&[7u8; 32], 2, Zeroizing::new("archive".into()), window)
}

pub(crate) fn frame(item: proto::frame::Item) -> Frame {
    Frame::Item(Box::new(proto::Frame { item: Some(item) }))
}

pub(crate) fn recipient(id: u64, d: proto::recipient::Destination) -> Frame {
    frame(proto::frame::Item::Recipient(proto::Recipient {
        id,
        destination: Some(d),
    }))
}

pub(crate) fn contact(id: u64, aci: [u8; 16], c: proto::Contact) -> Frame {
    recipient(
        id,
        proto::recipient::Destination::Contact(proto::Contact {
            aci: Some(aci.to_vec()),
            ..c
        }),
    )
}

fn group(id: u64, master_key: [u8; 32], title: &str) -> Frame {
    use proto::group::group_attribute_blob::Content;
    recipient(
        id,
        proto::recipient::Destination::Group(proto::Group {
            master_key: master_key.to_vec(),
            snapshot: Some(proto::group::GroupSnapshot {
                title: Some(proto::group::GroupAttributeBlob {
                    content: Some(Content::Title(title.into())),
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
    )
}

pub(crate) fn chat(id: u64, recipient_id: u64) -> Frame {
    frame(proto::frame::Item::Chat(proto::Chat {
        id,
        recipient_id,
        ..Default::default()
    }))
}

/// The recipients and chats every fixture starts with.
pub(crate) fn header() -> Vec<Frame> {
    use proto::recipient::Destination;
    vec![
        info(),
        frame(proto::frame::Item::Account(proto::AccountData {
            given_name: "Me".into(),
            ..Default::default()
        })),
        recipient(R_SELF, Destination::Self_(proto::Self_::default())),
        contact(
            R_BOB,
            BOB,
            proto::Contact {
                e164: Some(4_930_123_456),
                profile_key: Some(vec![9; 32]),
                profile_given_name: Some("Bobby".into()),
                profile_family_name: Some("Tables".into()),
                nickname: Some(proto::contact::Name {
                    given: "Bob".into(),
                    family: String::new(),
                }),
                system_given_name: "Robert".into(),
                system_family_name: "T".into(),
                ..Default::default()
            },
        ),
        contact(
            R_CAROL,
            CAROL,
            proto::Contact {
                profile_given_name: Some("Carol".into()),
                ..Default::default()
            },
        ),
        group(R_GROUP, GROUP_KEY, "Family"),
        recipient(R_NOTES, Destination::ReleaseNotes(proto::ReleaseNotes {})),
        recipient(
            R_PNI_ONLY,
            Destination::Contact(proto::Contact {
                pni: Some(vec![0x66; 16]),
                ..Default::default()
            }),
        ),
        chat(C_BOB, R_BOB),
        chat(C_GROUP, R_GROUP),
        chat(C_NOTES, R_NOTES),
        chat(C_SELF, R_SELF),
        chat(C_PNI_ONLY, R_PNI_ONLY),
    ]
}

pub(crate) fn text(body: &str) -> proto::StandardMessage {
    proto::StandardMessage {
        text: Some(proto::Text {
            body: body.into(),
            body_ranges: vec![],
        }),
        ..Default::default()
    }
}

pub(crate) fn chat_item(
    chat_id: u64,
    author_id: u64,
    date_sent: u64,
    dir: proto::chat_item::DirectionalDetails,
    item: proto::chat_item::Item,
) -> proto::ChatItem {
    proto::ChatItem {
        chat_id,
        author_id,
        date_sent,
        directional_details: Some(dir),
        item: Some(item),
        ..Default::default()
    }
}

pub(crate) fn incoming(date_received: u64, read: bool) -> proto::chat_item::DirectionalDetails {
    proto::chat_item::DirectionalDetails::Incoming(proto::chat_item::IncomingMessageDetails {
        date_received,
        read,
        ..Default::default()
    })
}

pub(crate) fn outgoing(
    status: proto::send_status::DeliveryStatus,
) -> proto::chat_item::DirectionalDetails {
    proto::chat_item::DirectionalDetails::Outgoing(proto::chat_item::OutgoingMessageDetails {
        send_status: vec![proto::SendStatus {
            recipient_id: R_BOB,
            timestamp: 0,
            delivery_status: Some(status),
        }],
        date_received: 0,
    })
}

pub(crate) fn item_frame(ci: proto::ChatItem) -> Frame {
    frame(proto::frame::Item::ChatItem(ci))
}

/// Incoming text from Bob in his chat.
pub(crate) fn from_bob(ts: u64, body: &str) -> Frame {
    item_frame(chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        proto::chat_item::Item::StandardMessage(text(body)),
    ))
}

/// Incoming text from Bob whose timer started at `start` and runs `in_ms`.
pub(crate) fn timed_from_bob(ts: u64, start: u64, in_ms: u64) -> Frame {
    let mut ci = chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        proto::chat_item::Item::StandardMessage(text("timed")),
    );
    ci.expire_start_date = Some(start);
    ci.expires_in_ms = Some(in_ms);
    item_frame(ci)
}

/// Incoming message from Bob with one attachment that has no locator.
pub(crate) fn media_from_bob(ts: u64) -> Frame {
    item_frame(chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        with_attachments("", vec![pointer(None)]),
    ))
}

fn run_with(
    vault: &TestVault,
    frames_in: &[Frame],
    state: &mut ImportState,
    now: u64,
    progress: &dyn Fn(u64, u64),
) -> Result<ImportCounters, CoreError> {
    let keys = keys();
    let archive = make_archive(&keys, frames_in);
    let it = frames(&archive, &keys).unwrap();
    block_on(import(vault, &me(), it, state, now, progress))
}

fn run(vault: &TestVault, frames_in: &[Frame]) -> ImportCounters {
    run_with(vault, frames_in, &mut fresh_state(), NOW, &|_, _| {}).unwrap()
}

fn msg(vault: &TestVault, conv: &str, id: &str) -> Option<Message> {
    block_on(get_message(&vault.store, conv, id)).unwrap()
}

fn msgidx(vault: &TestVault, id: &str) -> Option<String> {
    block_on(vault.store.get::<String>("msgidx", id)).unwrap()
}

fn locator(cdn: u32, key: &str) -> proto::file_pointer::LocatorInfo {
    use proto::file_pointer::locator_info::IntegrityCheck;
    proto::file_pointer::LocatorInfo {
        key: vec![3; 64],
        size: 1234,
        transit_cdn_key: Some(key.into()),
        transit_cdn_number: Some(cdn),
        transit_tier_upload_timestamp: Some(NOW - 5),
        integrity_check: Some(IntegrityCheck::PlaintextHash(vec![4; 32])),
        ..Default::default()
    }
}

fn pointer(locator_info: Option<proto::file_pointer::LocatorInfo>) -> proto::FilePointer {
    proto::FilePointer {
        content_type: Some("image/jpeg".into()),
        file_name: Some("cat.jpg".into()),
        width: Some(640),
        height: Some(480),
        caption: Some("a cat".into()),
        blur_hash: Some("LKO2?U%2Tw=w".into()),
        locator_info,
        ..Default::default()
    }
}

fn with_attachments(body: &str, pointers: Vec<proto::FilePointer>) -> proto::chat_item::Item {
    let mut sm = text(body);
    sm.attachments = pointers
        .into_iter()
        .map(|p| proto::MessageAttachment {
            pointer: Some(p),
            flag: proto::message_attachment::Flag::Gif as i32,
            ..Default::default()
        })
        .collect();
    proto::chat_item::Item::StandardMessage(sm)
}

// --- Tests ---

#[test]
fn imports_contacts_groups_chats_messages() {
    use proto::send_status::{Delivered, DeliveryStatus};
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    f.push(from_bob(NOW - 3000, "hi from bob"));
    f.push(item_frame(chat_item(
        C_BOB,
        R_SELF,
        NOW - 2000,
        outgoing(DeliveryStatus::Delivered(Delivered::default())),
        with_attachments("look", vec![pointer(Some(locator(2, "abcKEY_1-x")))]),
    )));
    f.push(item_frame(chat_item(
        C_GROUP,
        R_CAROL,
        NOW - 1000,
        incoming(NOW - 900, false),
        proto::chat_item::Item::StandardMessage(text("hello group")),
    )));
    f.push(item_frame(chat_item(
        C_SELF,
        R_SELF,
        NOW - 500,
        proto::chat_item::DirectionalDetails::Outgoing(Default::default()),
        proto::chat_item::Item::StandardMessage(text("note to self")),
    )));
    let counters = run(&vault, &f);
    assert_eq!(
        counters,
        ImportCounters {
            conversations: 3,
            messages: 4,
            ..Default::default()
        }
    );

    // Contacts: every name the archive has, keyed by ACI.
    let bob = block_on(get_contact(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(bob.nickname_given.as_deref(), Some("Bob"));
    assert_eq!(bob.nickname_family, None);
    assert_eq!(bob.system_given.as_deref(), Some("Robert"));
    assert_eq!(bob.system_family.as_deref(), Some("T"));
    assert_eq!(bob.profile_given.as_deref(), Some("Bobby"));
    assert_eq!(bob.profile_family.as_deref(), Some("Tables"));
    assert_eq!(bob.e164.as_deref(), Some("+4930123456"));
    assert_eq!(bob.profile_key, Some([9; 32]));
    let carol = block_on(get_contact(&vault.store, &sid(CAROL)))
        .unwrap()
        .unwrap();
    assert_eq!(carol.profile_given.as_deref(), Some("Carol"));
    // No contact record for ourselves or the PNI-only contact.
    assert!(
        block_on(get_contact(&vault.store, &sid(ME)))
            .unwrap()
            .is_none()
    );
    assert_eq!(vault.backend.writes_to("contact"), 2);

    // The group: title and master key, under the live conversation id.
    let gid = group_conversation_id(&GROUP_KEY);
    let g = block_on(get_group(&vault.store, &gid)).unwrap().unwrap();
    assert_eq!(g.title.as_deref(), Some("Family"));
    assert_eq!(g.master_key, GROUP_KEY);

    // Conversations: Bob, the group, Note to Self; not release notes or
    // the PNI-only contact. last_ts is the newest imported message.
    let convs = block_on(crate::receive::list_conversations(&vault.store)).unwrap();
    assert_eq!(convs.len(), 3);
    let bob_conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(bob_conv.kind, ConversationKind::Direct);
    assert_eq!(bob_conv.last_ts, NOW - 2000);
    assert_eq!(bob_conv.unread, 0);
    assert_eq!(bob_conv.title, "Bob");
    let gconv = block_on(get_conversation(&vault.store, &gid))
        .unwrap()
        .unwrap();
    assert_eq!(gconv.kind, ConversationKind::Group);
    assert_eq!(gconv.last_ts, NOW - 1000);
    assert_eq!(gconv.title, "Family");
    // Carol's message is unread in the archive: counted.
    assert_eq!(gconv.unread, 1);
    let self_conv = block_on(get_conversation(&vault.store, &sid(ME)))
        .unwrap()
        .unwrap();
    assert_eq!(self_conv.last_ts, NOW - 500);

    // Messages: live id scheme, times, status, attachments; indexed.
    let in_id = format!("{}.{}", sid(BOB), NOW - 3000);
    let m = msg(&vault, &sid(BOB), &in_id).unwrap();
    assert_eq!(m.body, "hi from bob");
    assert!(!m.outgoing);
    assert_eq!(m.sender, sid(BOB));
    assert_eq!(m.ts, NOW - 3000);
    assert_eq!(m.received_ts, NOW - 2999);
    assert_eq!(m.status, MessageStatus::Read);
    assert_eq!((m.expires_in_ms, m.expires_at), (None, None));
    assert_eq!(msgidx(&vault, &in_id), Some(sid(BOB)));

    let out_id = format!("{}.{}", sid(ME), NOW - 2000);
    let m = msg(&vault, &sid(BOB), &out_id).unwrap();
    assert!(m.outgoing);
    assert_eq!(m.status, MessageStatus::Delivered);
    assert_eq!(m.received_ts, NOW - 2000);
    assert_eq!(m.attachments.len(), 1);
    let a = &m.attachments[0];
    assert!(!a.is_unavailable());
    assert_eq!(a.cdn_number, 2);
    assert_eq!(a.cdn_key.as_deref(), Some("abcKEY_1-x"));
    assert_eq!(a.key, [3; 64]);
    assert_eq!(a.integrity, Integrity::PlaintextHash(vec![4; 32]));
    assert_eq!(a.size, 1234);
    assert_eq!(a.content_type, "image/jpeg");
    assert_eq!(a.file_name.as_deref(), Some("cat.jpg"));
    assert_eq!(a.caption.as_deref(), Some("a cat"));
    assert_eq!((a.width, a.height), (640, 480));
    assert_eq!(a.blur_hash.as_deref(), Some("LKO2?U%2Tw=w"));
    assert_eq!(a.upload_ts, NOW - 5);
    assert_eq!(a.flags, 8, "GIF");

    let gm_id = format!("{}.{}", sid(CAROL), NOW - 1000);
    let m = msg(&vault, &gid, &gm_id).unwrap();
    assert_eq!(m.status, MessageStatus::Received);
    assert_eq!(m.received_ts, NOW - 900);
    assert_eq!(msgidx(&vault, &gm_id), Some(gid.clone()));

    let note = msg(&vault, &sid(ME), &format!("{}.{}", sid(ME), NOW - 500)).unwrap();
    assert_eq!(note.status, MessageStatus::Sent);

    // Done: import/state is gone (deleted in the last commit).
    assert!(block_on(load_state(&vault.store)).unwrap().is_none());
    assert!(vault.backend.staged.borrow().is_empty(), "all committed");
    assert!(vault.pauses.get() >= f.len() as u64 - 1);
}

#[test]
fn group_conv_id_matches_live_scheme() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    f.push(item_frame(chat_item(
        C_GROUP,
        R_BOB,
        NOW - 10,
        incoming(NOW - 9, true),
        proto::chat_item::Item::StandardMessage(text("x")),
    )));
    run(&vault, &f);
    // `Target::group` (live receive) = `group_conversation_id` = "g:" +
    // hex(SHA-256(master key)).
    let hex: String = Sha256::digest(GROUP_KEY)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let id = format!("g:{hex}");
    assert_eq!(group_conversation_id(&GROUP_KEY), id);
    assert!(
        block_on(get_conversation(&vault.store, &id))
            .unwrap()
            .is_some()
    );
    assert!(block_on(get_group(&vault.store, &id)).unwrap().is_some());
    assert_eq!(
        block_on(list_messages(&vault.store, &id)).unwrap().len(),
        1,
        "the group message is in the group conversation"
    );
}

#[test]
fn reimport_writes_nothing() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    for i in 0..250 {
        f.push(from_bob(NOW - 10_000 + i, &format!("m{i}")));
    }
    let first = run(&vault, &f);
    assert_eq!(first.messages, 250);
    let before = vault.backend.committed.borrow().clone();
    vault.backend.writes.borrow_mut().clear();

    let second = run(&vault, &f);
    assert_eq!(second, first, "same counts");
    assert_eq!(vault.backend.data_writes(), Vec::<String>::new());
    assert_eq!(*vault.backend.committed.borrow(), before);
}

#[test]
fn live_message_not_overwritten() {
    use proto::send_status::{DeliveryStatus, Sent};
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 5000;
    let id = format!("{}.{ts}", sid(ME));
    // Stored live (with a read receipt) before the import reaches it.
    let live = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(ME),
        ts,
        body: "live copy".into(),
        outgoing: true,
        status: MessageStatus::Read,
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
    block_on(put_message(&vault.store, &live)).unwrap();
    block_on(vault.store.put("msgidx", &id, &sid(BOB))).unwrap();
    block_on(vault.store.flush()).unwrap();

    let mut f = header();
    f.push(item_frame(chat_item(
        C_BOB,
        R_SELF,
        ts,
        outgoing(DeliveryStatus::Sent(Sent::default())),
        proto::chat_item::Item::StandardMessage(text("archive copy")),
    )));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 1, "counted as imported (it is there)");
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), live);
    assert_eq!(
        block_on(list_messages(&vault.store, &sid(BOB)))
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn contact_merge_fills_only_empty_fields() {
    let vault = TestVault::new(Staged::default());
    let mut existing = ContactNames::default();
    existing.system_given = Some("Bob from the phone book".into());
    existing.profile_given = Some(String::new());
    existing.profile_key = Some([1; 32]);
    block_on(put_contact(&vault.store, &sid(BOB), &existing)).unwrap();
    block_on(
        vault.store.put_encoded(
            "group",
            &group_conversation_id(&GROUP_KEY),
            &crate::model::encode_group(&GroupInfo {
                title: Some("Our name".into()),
                master_key: GROUP_KEY,
                state: None,
            })
            .unwrap(),
        ),
    )
    .unwrap();
    block_on(vault.store.flush()).unwrap();

    run(&vault, &header());
    let bob = block_on(get_contact(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    // Kept: the existing non-empty values.
    assert_eq!(bob.system_given.as_deref(), Some("Bob from the phone book"));
    assert_eq!(bob.profile_key, Some([1; 32]));
    // Filled: empty or absent fields.
    assert_eq!(bob.profile_given.as_deref(), Some("Bobby"));
    assert_eq!(bob.system_family.as_deref(), Some("T"));
    assert_eq!(bob.nickname_given.as_deref(), Some("Bob"));
    assert_eq!(bob.e164.as_deref(), Some("+4930123456"));
    let g = block_on(get_group(&vault.store, &group_conversation_id(&GROUP_KEY)))
        .unwrap()
        .unwrap();
    assert_eq!(g.title.as_deref(), Some("Our name"));
}

#[test]
fn put_group_preserves_fetched_state_on_import() {
    // The group was fetched before the archive arrived: the import fills
    // the archive title and keeps the fetched state (and the server title
    // still wins).
    let vault = TestVault::new(Staged::default());
    let state = crate::testutil::sample_group_state();
    block_on(
        vault.store.put_encoded(
            "group",
            &group_conversation_id(&GROUP_KEY),
            &crate::model::encode_group(&GroupInfo {
                title: None,
                master_key: GROUP_KEY,
                state: Some(state.clone()),
            })
            .unwrap(),
        ),
    )
    .unwrap();
    block_on(vault.store.flush()).unwrap();
    run(&vault, &header());
    let g = block_on(get_group(&vault.store, &group_conversation_id(&GROUP_KEY)))
        .unwrap()
        .unwrap();
    assert_eq!(g.title.as_deref(), Some("Family"));
    assert_eq!(g.state, Some(state));
    assert_eq!(
        crate::names::group_name(&g).as_deref(),
        Some("Server Secret Title")
    );
}

#[test]
fn name_record_outage_fails_the_import() {
    // An unreadable (undecodable) name record is left alone; a storage
    // outage while reading one ends the import with the error (nothing is
    // skipped silently). Contacts, groups, and the conversation title.
    for ns in ["contact\0", "group\0"] {
        let backend = Staged::default();
        *backend.fail_get_prefix.borrow_mut() = Some(ns.as_bytes().to_vec());
        let vault = TestVault::new(backend);
        let r = run_with(&vault, &header(), &mut fresh_state(), NOW, &|_, _| {});
        assert!(matches!(r, Err(CoreError::Storage(_))), "{ns}: {r:?}");
    }
    // Undecodable records: the import goes on and leaves them as they are.
    let vault = TestVault::new(Staged::default());
    let gid = group_conversation_id(&GROUP_KEY);
    block_on(vault.store.put_encoded("contact", &sid(BOB), &[0xff; 40])).unwrap();
    block_on(vault.store.put_encoded("group", &gid, &[0xff; 40])).unwrap();
    block_on(vault.store.flush()).unwrap();
    run(&vault, &header());
    assert!(matches!(
        block_on(get_contact(&vault.store, &sid(BOB))),
        Err(CoreError::Decode(_))
    ));
    assert!(matches!(
        block_on(get_group(&vault.store, &gid)),
        Err(CoreError::Decode(_))
    ));
    let conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(conv.title, sid(BOB));
}

/// 998 messages + Bob's contact + his chat = 1000 records = 5 batches.
fn five_batches() -> Vec<Frame> {
    use proto::recipient::Destination;
    let mut f = vec![
        info(),
        recipient(R_SELF, Destination::Self_(proto::Self_::default())),
        contact(R_BOB, BOB, proto::Contact::default()),
        chat(C_BOB, R_BOB),
    ];
    for i in 0..998 {
        f.push(from_bob(NOW - 100_000 + i, &format!("m{i}")));
    }
    f
}

#[test]
fn resume_after_interrupt_continues() {
    assert_eq!(IMPORT_BATCH, 200);
    let f = five_batches();

    // Uninterrupted reference run.
    let reference = run(&TestVault::new(Staged::default()), &f);
    assert_eq!(reference.messages, 998);

    // The vault fails the third commit: batches 1 and 2 are durable, batch
    // 3 is lost with the session.
    let backend = Staged::default();
    backend.fail_commit.set(Some(3));
    let vault = TestVault::new(backend.clone());
    let progress = RefCell::new(vec![]);
    let err = run_with(&vault, &f, &mut fresh_state(), NOW, &|d, t| {
        progress.borrow_mut().push((d, t));
    });
    assert!(matches!(err, Err(CoreError::Storage(_))), "{err:?}");
    assert_eq!(*progress.borrow(), vec![(198, 198), (398, 398)]);

    // Reload: a new session over what was committed.
    let vault = TestVault::new(backend.reopen());
    let mut state = block_on(load_state(&vault.store)).unwrap().expect("state");
    // Frame 0 is BackupInfo, 1..=3 recipients and chat: batch 2 ended
    // with the 400th record = frame 401 (message 398).
    assert_eq!(state.next_frame, 402);
    assert_eq!(state.counters.messages, 398);
    let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
    assert_eq!(stored.len(), 398);

    let counters = run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
    assert_eq!(counters, reference, "counted as one run");
    // Frames below next_frame wrote nothing again: only batches 3..5.
    assert_eq!(vault.backend.writes_to("contact"), 0);
    assert_eq!(vault.backend.writes_to("conv"), 3, "last_ts updates only");
    assert_eq!(vault.backend.writes_to(&format!("msg/{}", sid(BOB))), 600);
    let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
    assert_eq!(stored.len(), 998, "every message exactly once");
    let mut ids: Vec<&str> = stored.iter().map(|m| m.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 998);
    assert!(block_on(load_state(&vault.store)).unwrap().is_none());
}

#[test]
fn expired_skipped_and_counted() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let timed = |ts: u64, start: Option<u64>, in_ms: u64| {
        let mut ci = chat_item(
            C_BOB,
            R_BOB,
            ts,
            incoming(ts + 1, true),
            proto::chat_item::Item::StandardMessage(text("timed")),
        );
        ci.expire_start_date = start;
        ci.expires_in_ms = Some(in_ms);
        item_frame(ci)
    };
    // Expired by server time (exactly now counts as expired) ...
    f.push(timed(NOW - 100_000, Some(NOW - 90_000), 90_000));
    f.push(timed(NOW - 100_001, Some(NOW - 90_000), 10_000));
    // ... still running ...
    f.push(timed(NOW - 50_000, Some(NOW - 40_000), 60_000));
    // ... not started yet (never expires before it is read).
    f.push(timed(NOW - 30_000, None, 5_000));
    let c = run(&vault, &f);
    assert_eq!(c.skipped_expired, 2);
    assert_eq!(c.messages, 2);
    assert!(
        msg(
            &vault,
            &sid(BOB),
            &format!("{}.{}", sid(BOB), NOW - 100_000)
        )
        .is_none()
    );
    assert!(msgidx(&vault, &format!("{}.{}", sid(BOB), NOW - 100_000)).is_none());
    let running = msg(&vault, &sid(BOB), &format!("{}.{}", sid(BOB), NOW - 50_000)).unwrap();
    assert_eq!(running.expires_in_ms, Some(60_000));
    assert_eq!(running.expires_at, Some(NOW + 20_000));
    let unstarted = msg(&vault, &sid(BOB), &format!("{}.{}", sid(BOB), NOW - 30_000)).unwrap();
    assert_eq!(
        (unstarted.expires_in_ms, unstarted.expires_at),
        (Some(5_000), None)
    );
    // The running timer is indexed for the sweep. The unstarted one was
    // read on the phone without a start stamp: pending, started by the
    // next sweep.
    let mut keys: Vec<String> = block_on(vault.store.list::<String>("expiry"))
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            format!("{:020}.{}", NOW + 20_000, running.id),
            format!("p.{}", unstarted.id),
        ]
    );
}

#[test]
fn chat_timer_imported() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    for fr in &mut f {
        if let Frame::Item(item) = fr
            && let Some(proto::frame::Item::Chat(c)) = item.item.as_mut()
            && c.id == C_BOB
        {
            c.expiration_timer_ms = Some(604_800_000);
        }
    }
    run(&vault, &f);
    let conv = block_on(crate::receive::get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(conv.expire_timer_s, Some(604_800));
}

#[test]
fn unsupported_items_counted() {
    use proto::chat_item::Item;
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let unsupported = [
        Item::StickerMessage(Default::default()),
        // (`RemoteDeletedMessage` is imported as a tombstone.)
        Item::UpdateMessage(Default::default()),
        Item::PaymentNotification(Default::default()),
        Item::GiftBadge(Default::default()),
        Item::ViewOnceMessage(Default::default()),
        Item::ContactMessage(Default::default()),
        Item::DirectStoryReplyMessage(Default::default()),
        Item::Poll(Default::default()),
        Item::AdminDeletedMessage(Default::default()),
    ];
    let n = unsupported.len() as u64;
    for (i, it) in unsupported.into_iter().enumerate() {
        f.push(item_frame(chat_item(
            C_BOB,
            R_BOB,
            NOW - 1000 + i as u64,
            incoming(NOW, true),
            it,
        )));
    }
    // No item at all (a future type): unsupported.
    let mut empty = chat_item(
        C_BOB,
        R_BOB,
        NOW - 1,
        incoming(NOW, true),
        Item::Poll(Default::default()),
    );
    empty.item = None;
    f.push(item_frame(empty));
    // A chat whose recipient we cannot address: unsupported.
    f.push(item_frame(chat_item(
        C_PNI_ONLY,
        R_PNI_ONLY,
        NOW - 2,
        incoming(NOW, true),
        Item::StandardMessage(text("pni")),
    )));
    // Release notes: skipped silently.
    f.push(item_frame(chat_item(
        C_NOTES,
        R_NOTES,
        NOW - 3,
        incoming(NOW, true),
        Item::StandardMessage(text("news")),
    )));
    // Invalid: empty message, no date, unknown chat, wrong author,
    // directionless, outgoing not by us.
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        NOW - 4,
        incoming(NOW, true),
        Item::StandardMessage(text("")),
    )));
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        0,
        incoming(NOW, true),
        Item::StandardMessage(text("x")),
    )));
    f.push(item_frame(chat_item(
        999,
        R_BOB,
        NOW - 5,
        incoming(NOW, true),
        Item::StandardMessage(text("x")),
    )));
    f.push(item_frame(chat_item(
        C_BOB,
        R_CAROL,
        NOW - 6,
        incoming(NOW, true),
        Item::StandardMessage(text("x")),
    )));
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        NOW - 7,
        proto::chat_item::DirectionalDetails::Directionless(Default::default()),
        Item::StandardMessage(text("x")),
    )));
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        NOW - 8,
        proto::chat_item::DirectionalDetails::Outgoing(Default::default()),
        Item::StandardMessage(text("x")),
    )));
    let c = run(&vault, &f);
    assert_eq!(c.skipped_unsupported, n + 2);
    assert_eq!(c.skipped_invalid, 6);
    assert_eq!(c.skipped_expired, 0);
    assert_eq!(c.messages, 0);
    assert_eq!(c.conversations, 3);
    assert_eq!(progress(&c), (0, n + 8));
    assert!(
        block_on(list_messages(&vault.store, &sid(BOB)))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn attachment_without_locator_is_unavailable() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let mut bad_key = locator(2, "abc");
    bad_key.key = vec![3; 32];
    let mut bad_cdn = locator(7, "abc");
    bad_cdn.key = vec![3; 64];
    let mut no_hash = locator(2, "abc");
    no_hash.integrity_check = None;
    let cdn0 = locator(0, "123456");
    let pointers = vec![
        pointer(None),
        pointer(Some(bad_key)),
        pointer(Some(bad_cdn)),
        pointer(Some(no_hash)),
        pointer(Some(locator(2, "../etc"))),
        pointer(Some(cdn0)),
    ];
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        NOW - 10,
        incoming(NOW, true),
        with_attachments("", pointers),
    )));
    let c = run(&vault, &f);
    assert_eq!(
        c.messages, 1,
        "a message with only unavailable media is kept"
    );
    let m = msg(&vault, &sid(BOB), &format!("{}.{}", sid(BOB), NOW - 10)).unwrap();
    let a: &[AttachmentRef] = &m.attachments;
    assert_eq!(a.len(), 6);
    for (i, r) in a[..5].iter().enumerate() {
        assert!(r.is_unavailable(), "{i}");
        assert_eq!(r.key, [0; 64], "{i}");
        // The metadata is still shown.
        assert_eq!(r.content_type, "image/jpeg", "{i}");
        assert_eq!(r.file_name.as_deref(), Some("cat.jpg"), "{i}");
        assert_eq!(r.caption.as_deref(), Some("a cat"), "{i}");
    }
    assert!(!a[5].is_unavailable());
    assert_eq!((a[5].cdn_number, a[5].cdn_id), (0, Some(123_456)));
}

#[test]
fn oversized_fields_bounded() {
    use proto::recipient::Destination;
    let vault = TestVault::new(Staged::default());
    let long = "\u{202E}x\u{200B}".repeat(10_000);
    let mut f = vec![
        info(),
        recipient(R_SELF, Destination::Self_(proto::Self_::default())),
        contact(
            R_BOB,
            BOB,
            proto::Contact {
                profile_given_name: Some(long.clone()),
                system_given_name: long.clone(),
                nickname: Some(proto::contact::Name {
                    given: long.clone(),
                    family: long.clone(),
                }),
                ..Default::default()
            },
        ),
        group(R_GROUP, GROUP_KEY, &long),
        chat(C_BOB, R_BOB),
        chat(C_GROUP, R_GROUP),
    ];
    let mut big = pointer(Some(locator(2, "abc")));
    big.file_name = Some("n".repeat(10_000));
    big.caption = Some("c".repeat(10_000));
    big.content_type = Some("t".repeat(300));
    big.blur_hash = Some("b".repeat(100));
    let mut item = with_attachments(&"y".repeat(10_000), vec![big; 100]);
    if let proto::chat_item::Item::StandardMessage(sm) = &mut item {
        sm.long_text = Some(pointer(None));
    }
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        NOW - 1,
        incoming(NOW, true),
        item,
    )));
    run(&vault, &f);

    let bob = block_on(get_contact(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    for v in [
        &bob.profile_given,
        &bob.system_given,
        &bob.nickname_given,
        &bob.nickname_family,
    ] {
        assert_eq!(
            v.as_ref().unwrap().chars().count(),
            crate::names::MAX_NAME_CHARS
        );
    }
    let g = block_on(get_group(&vault.store, &group_conversation_id(&GROUP_KEY)))
        .unwrap()
        .unwrap();
    assert_eq!(
        g.title.as_ref().unwrap().chars().count(),
        crate::names::MAX_NAME_CHARS
    );
    let conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert!(conv.title.chars().count() <= crate::names::MAX_NAME_CHARS);

    let m = msg(&vault, &sid(BOB), &format!("{}.{}", sid(BOB), NOW - 1)).unwrap();
    assert!(m.body.len() <= crate::receive::MAX_BODY_BYTES);
    assert!(m.body.ends_with("[text shortened]"));
    assert_eq!(
        m.attachments.len(),
        crate::model::MAX_ATTACHMENTS_PER_MESSAGE
    );
    let a = &m.attachments[0];
    assert_eq!(a.file_name, None);
    assert_eq!(a.caption, None);
    assert_eq!(a.content_type, "application/octet-stream");
    assert_eq!(a.blur_hash, None);
}

#[test]
fn progress_reported() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    for i in 0..450 {
        f.push(from_bob(NOW - 10_000 + i, "m"));
    }
    let mut sticker = chat_item(
        C_BOB,
        R_BOB,
        NOW - 1,
        incoming(NOW, true),
        proto::chat_item::Item::StickerMessage(Default::default()),
    );
    sticker.date_sent = NOW - 1;
    f.push(item_frame(sticker));
    let seen = RefCell::new(vec![]);
    let c = run_with(&vault, &f, &mut fresh_state(), NOW, &|d, t| {
        seen.borrow_mut().push((d, t));
    })
    .unwrap();
    // Header: 3 contacts/groups + 3 conversations = 6 records; batches end
    // after 200 and 400 records. The last commit is not reported: the
    // returned counters are (the caller's `done`).
    assert_eq!(*seen.borrow(), vec![(194, 194), (394, 394)]);
    assert_eq!(progress(&c), (450, 451));
    assert_eq!(vault.backend.commits.get(), 3);
}

/// Signal's exporters put the latest version at the top level and the
/// earlier ones in `revisions`, oldest first (libsignal v0.108.1
/// `tests/res/test-cases/valid/incoming-message-with-edits.jsonproto`: top
/// level `dateSent` 3000 "Latest revision", revisions 1000 "Original
/// message", 2000 "First revision").
fn edited(
    original: u64,
    latest: u64,
    dir: proto::chat_item::DirectionalDetails,
    author: u64,
) -> Frame {
    let mut ci = chat_item(
        C_BOB,
        author,
        latest,
        dir.clone(),
        proto::chat_item::Item::StandardMessage(text("latest revision")),
    );
    ci.revisions = vec![
        chat_item(
            C_BOB,
            author,
            original,
            dir.clone(),
            proto::chat_item::Item::StandardMessage(text("original")),
        ),
        chat_item(
            C_BOB,
            author,
            original + 1,
            dir,
            proto::chat_item::Item::StandardMessage(text("first revision")),
        ),
    ];
    item_frame(ci)
}

#[test]
fn edited_message_keeps_original_id() {
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let mut f = header();
    f.push(edited(orig, latest, incoming(NOW - 900, true), R_BOB));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 1);
    let msgs = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
    assert_eq!(msgs.len(), 1);
    let m = &msgs[0];
    assert_eq!(m.id, format!("{}.{orig}", sid(BOB)));
    assert_eq!(m.ts, orig);
    assert_eq!(m.body, "latest revision");
    assert_eq!(msgidx(&vault, &m.id), Some(sid(BOB)));
    assert!(msgidx(&vault, &format!("{}.{latest}", sid(BOB))).is_none());
}

/// An edited item with `n` revisions at `base`, `base + 1`, ... (bodies
/// "rev 0", "rev 1", ...), the latest at the top level.
pub(crate) fn many_revisions(base: u64, n: u64, latest: u64) -> proto::ChatItem {
    let dir = incoming(NOW - 900, true);
    let mut ci = chat_item(
        C_BOB,
        R_BOB,
        latest,
        dir.clone(),
        proto::chat_item::Item::StandardMessage(text("latest revision")),
    );
    ci.revisions = (0..n)
        .map(|i| {
            chat_item(
                C_BOB,
                R_BOB,
                base + i,
                dir.clone(),
                proto::chat_item::Item::StandardMessage(text(&format!("rev {i}"))),
            )
        })
        .collect();
    ci
}

fn editidx(vault: &TestVault, author: &str, ts: u64) -> Option<String> {
    block_on(
        vault
            .store
            .get::<String>("editidx", &format!("{author}.{ts}")),
    )
    .unwrap()
}

#[test]
fn imported_edited_message_keeps_revisions() {
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let mut f = header();
    f.push(edited(orig, latest, incoming(NOW - 900, true), R_BOB));
    run(&vault, &f);
    let id = format!("{}.{orig}", sid(BOB));
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.body, "latest revision");
    assert_eq!(m.ts, orig);
    assert_eq!(m.edited_at, Some(latest));
    assert!(!m.deleted);
    let got: Vec<(u64, &str)> = m
        .revisions
        .iter()
        .map(|r| (r.ts, r.body.as_str()))
        .collect();
    assert_eq!(got, vec![(orig, "original"), (orig + 1, "first revision")]);
    // As live edits: a later edit or delete naming an imported edit's ts
    // finds the message.
    assert_eq!(editidx(&vault, &sid(BOB), latest), Some(id.clone()));
    assert_eq!(editidx(&vault, &sid(BOB), orig + 1), Some(id));
    // The original's ts is the id itself, resolved through `msgidx`.
    assert_eq!(editidx(&vault, &sid(BOB), orig), None);
}

#[test]
fn imported_revisions_keep_the_newest_bounded() {
    let vault = TestVault::new(Staged::default());
    let base = NOW - 5000;
    let n = MAX_REVISIONS as u64 + 5;
    let mut f = header();
    f.push(item_frame(many_revisions(base, n, NOW - 1000)));
    run(&vault, &f);
    // Identified by the oldest revision, even though it is dropped.
    let id = format!("{}.{base}", sid(BOB));
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.ts, base);
    assert_eq!(m.revisions.len(), MAX_REVISIONS);
    assert_eq!(m.revisions[0].body, "rev 5");
    assert_eq!(m.revisions[0].ts, base + 5);
    assert_eq!(m.revisions.last().unwrap().body, format!("rev {}", n - 1));
    assert_eq!(m.edited_at, Some(NOW - 1000));
    // The kept ones are indexed, and the dropped too (a delete naming
    // one still resolves); the original's ts is the id's.
    assert_eq!(editidx(&vault, &sid(BOB), base + 4), Some(id.clone()));
    assert_eq!(editidx(&vault, &sid(BOB), base + 5), Some(id));
    assert_eq!(editidx(&vault, &sid(BOB), base), None);
}

#[test]
fn imported_revisions_bound_bodies_and_keep_pointers() {
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let long = "x".repeat(MAX_BODY_BYTES + 100);
    let mut ci = many_revisions(orig, 2, latest);
    ci.revisions[1].item = Some(proto::chat_item::Item::StandardMessage(text(&long)));
    ci.revisions[0].item = Some(with_attachments(
        "with media",
        vec![pointer(Some(locator(2, "k1"))), pointer(None)],
    ));
    let mut f = header();
    f.push(item_frame(ci));
    run(&vault, &f);
    let m = msg(&vault, &sid(BOB), &format!("{}.{orig}", sid(BOB))).unwrap();
    assert_eq!(m.revisions.len(), 2);
    assert!(m.revisions[1].body.len() <= MAX_BODY_BYTES);
    assert_ne!(m.revisions[1].body, long);
    let a = &m.revisions[0].attachments;
    assert_eq!(a.len(), 2);
    assert!(!a[0].is_unavailable(), "usable locator kept as a pointer");
    assert!(a[1].is_unavailable());
}

#[test]
fn imported_revision_without_content_is_skipped() {
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let mut ci = many_revisions(orig, 3, latest);
    ci.revisions[1].item = Some(proto::chat_item::Item::StandardMessage(text("")));
    let mut f = header();
    f.push(item_frame(ci));
    run(&vault, &f);
    let m = msg(&vault, &sid(BOB), &format!("{}.{orig}", sid(BOB))).unwrap();
    let got: Vec<u64> = m.revisions.iter().map(|r| r.ts).collect();
    assert_eq!(got, vec![orig, orig + 2]);
}

#[test]
fn import_cutoff_still_uses_oldest_revision_time() {
    let vault = TestVault::new(Staged::default());
    let cutoff = NOW - 7 * DAY_MS;
    let mut f = header();
    // The oldest of 15 revisions is before the cutoff; the 10 kept ones and
    // the latest are inside. Still out of window.
    f.push(item_frame(many_revisions(cutoff - 1, 15, NOW - 1000)));
    // Oldest exactly at the cutoff: in.
    let mut inside = many_revisions(cutoff, 15, NOW - 500);
    inside.date_sent = NOW - 500;
    f.push(item_frame(inside));
    let mut state = window_state(HistoryWindow::Days(7));
    let c = run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
    assert_eq!((c.messages, c.skipped_out_of_window), (1, 1));
    assert!(msgidx(&vault, &format!("{}.{}", sid(BOB), cutoff - 1)).is_none());
    assert!(msgidx(&vault, &format!("{}.{cutoff}", sid(BOB))).is_some());
}

/// A remote-deleted item (backup.proto field 14).
pub(crate) fn remote_deleted(
    ts: u64,
    dir: proto::chat_item::DirectionalDetails,
    author: u64,
) -> proto::ChatItem {
    chat_item(
        C_BOB,
        author,
        ts,
        dir,
        proto::chat_item::Item::RemoteDeletedMessage(proto::RemoteDeletedMessage {}),
    )
}

#[test]
fn imported_remote_deleted_message_is_a_tombstone() {
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 3000;
    let mut timed = remote_deleted(ts + 1, incoming(NOW - 800, false), R_BOB);
    timed.expire_start_date = Some(NOW - 100);
    timed.expires_in_ms = Some(DAY_MS);
    // Even if a (malformed) exporter left revisions on it.
    let mut stray = remote_deleted(ts + 2, incoming(NOW - 700, true), R_BOB);
    stray.revisions = vec![chat_item(
        C_BOB,
        R_BOB,
        ts + 9,
        incoming(NOW - 700, true),
        proto::chat_item::Item::StandardMessage(text("secret")),
    )];
    let mut f = header();
    f.push(item_frame(remote_deleted(
        ts,
        incoming(NOW - 900, true),
        R_BOB,
    )));
    f.push(item_frame(timed));
    f.push(item_frame(stray));
    let c = run(&vault, &f);
    assert_eq!(
        (c.messages, c.skipped_unsupported, c.skipped_invalid),
        (3, 0, 0)
    );
    let m = msg(&vault, &sid(BOB), &format!("{}.{ts}", sid(BOB))).unwrap();
    assert!(m.deleted);
    assert!(m.body.is_empty() && m.attachments.is_empty());
    assert!(m.revisions.is_empty() && m.edited_at.is_none() && m.not_kept.is_none());
    assert_eq!(m.sender, sid(BOB));
    assert_eq!(m.ts, ts);
    assert_eq!(msgidx(&vault, &m.id), Some(sid(BOB)));
    // Its timer survives (it disappears on schedule).
    let t = msg(&vault, &sid(BOB), &format!("{}.{}", sid(BOB), ts + 1)).unwrap();
    assert!(t.deleted);
    assert_eq!(t.expires_in_ms, Some(DAY_MS));
    assert_eq!(t.expires_at, Some(NOW - 100 + DAY_MS));
    let s = msg(&vault, &sid(BOB), &format!("{}.{}", sid(BOB), ts + 2)).unwrap();
    assert!(s.deleted && s.revisions.is_empty() && s.edited_at.is_none());
    assert_eq!(unread_of(&vault, &sid(BOB)), 0, "a tombstone is not unread");
}

#[test]
fn stored_tombstone_wins_over_imported_content() {
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let id = format!("{}.{orig}", sid(BOB));
    let tomb = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(BOB),
        ts: orig,
        body: String::new(),
        outgoing: false,
        status: MessageStatus::Read,
        received_ts: orig,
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
        deleted: true,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    };
    block_on(put_message(&vault.store, &tomb)).unwrap();
    block_on(vault.store.put("msgidx", &id, &sid(BOB))).unwrap();
    block_on(vault.store.flush()).unwrap();
    let mut f = header();
    f.push(edited(orig, latest, incoming(NOW - 900, true), R_BOB));
    f.push(from_bob(orig + 5, "other"));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 2, "counted as imported (it is there)");
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), tomb);
    // No content, and no edit index, came back with it.
    assert_eq!(editidx(&vault, &sid(BOB), latest), None);
    assert_eq!(editidx(&vault, &sid(BOB), orig + 1), None);
    // Same for a plain imported copy.
    let mut f = header();
    f.push(from_bob(orig, "plain copy"));
    run(&vault, &f);
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), tomb);
}

/// A stored live message with kept media, a keep-queue entry, a timer,
/// revisions and edit-index entries, as live edits and keeps leave it.
/// `id_ts` is the id's timestamp (the original's), `edit_ts` the newest
/// edit's.
fn live_edited_with_media(vault: &TestVault, id_ts: u64, edit_ts: u64) -> Message {
    let id = format!("{}.{id_ts}", sid(BOB));
    let imported = {
        let probe = TestVault::new(Staged::default());
        let mut f = header();
        f.push(item_frame(chat_item(
            C_BOB,
            R_BOB,
            id_ts,
            incoming(id_ts + 1, true),
            with_attachments("probe", vec![pointer(Some(locator(2, "abc")))]),
        )));
        run(&probe, &f);
        msg(&probe, &sid(BOB), &id).unwrap()
    };
    let m = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(BOB),
        ts: id_ts,
        body: "live v2".into(),
        outgoing: false,
        status: MessageStatus::Read,
        received_ts: id_ts,
        attachments: imported.attachments.clone(),
        expires_in_ms: Some(DAY_MS),
        expires_at: Some(NOW + DAY_MS),
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![crate::model::Revision {
            ts: id_ts,
            body: "live v1".into(),
            attachments: imported.attachments,
            ranges: vec![],
        }],
        edited_at: Some(edit_ts),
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
    block_on(async {
        let s = &vault.store;
        s.put("msgidx", &id, &sid(BOB)).await.unwrap();
        s.put("editidx", &format!("{}.{edit_ts}", sid(BOB)), &id)
            .await
            .unwrap();
        crate::expiry::track_new(s, &m).await.unwrap();
        crate::media::put_for_message(s, &m).await.unwrap();
        put_message(s, &m).await.unwrap();
        // Kept: the queue entry, and a kept chunk with its index entry.
        let aid = crate::kept::attachment_id(&id, 0);
        s.put(crate::kept::NS_KEEPQ, &aid, &()).await.unwrap();
        s.put(crate::kept::NS_KEPT, &format!("{aid}.0"), &vec![1u8, 2, 3])
            .await
            .unwrap();
        s.flush().await.unwrap();
    });
    m
}

fn ns_keys(vault: &TestVault, ns: &str) -> Vec<String> {
    let mut k: Vec<String> = block_on(vault.store.list_with(ns, |_| Ok(())))
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    k.sort();
    k
}

/// The archive says a message is deleted for everyone; a live copy with
/// everything attached is stored: it becomes an empty tombstone, its
/// edit index, media index and keep-queue entry and kept chunks go, its
/// expiry entry stays.
#[test]
fn imported_tombstone_wipes_a_stored_live_copy() {
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 3000;
    let live = live_edited_with_media(&vault, ts, ts + 500);
    let expiry_before = ns_keys(&vault, "expiry");
    assert!(!expiry_before.is_empty());
    let mut f = header();
    f.push(item_frame(remote_deleted(
        ts,
        incoming(ts + 1, true),
        R_BOB,
    )));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 1);
    let m = msg(&vault, &sid(BOB), &live.id).unwrap();
    assert!(m.deleted);
    assert!(m.body.is_empty() && m.attachments.is_empty());
    assert!(m.revisions.is_empty() && m.edited_at.is_none() && m.not_kept.is_none());
    // Timer fields and expiry entry stay: it disappears on schedule.
    assert_eq!(
        (m.expires_in_ms, m.expires_at),
        (live.expires_in_ms, live.expires_at)
    );
    assert_eq!(ns_keys(&vault, "expiry"), expiry_before);
    assert!(ns_keys(&vault, "editidx").is_empty());
    assert!(media_entries(&vault).is_empty());
    assert!(ns_keys(&vault, crate::kept::NS_KEEPQ).is_empty());
    assert!(ns_keys(&vault, crate::kept::NS_KEPT).is_empty());
    assert!(!vault.deleted_chunks.borrow().is_empty(), "chunks evicted");
    assert_eq!(unread_of(&vault, &sid(BOB)), 0);
}

/// An edited message deleted for everyone: Signal-Android exports the
/// tombstone under the newest version's timestamp, not the original's.
/// The stored copy (under the original's id) is found through `editidx`
/// and no second record is written.
#[test]
fn imported_tombstone_under_an_edit_timestamp_wipes_the_original() {
    let vault = TestVault::new(Staged::default());
    let (ts, edit) = (NOW - 3000, NOW - 2500);
    let live = live_edited_with_media(&vault, ts, edit);
    let mut f = header();
    f.push(item_frame(remote_deleted(
        edit,
        incoming(edit + 1, true),
        R_BOB,
    )));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 1);
    let m = msg(&vault, &sid(BOB), &live.id).unwrap();
    assert!(m.deleted && m.body.is_empty() && m.revisions.is_empty());
    assert!(ns_keys(&vault, "editidx").is_empty());
    assert!(media_entries(&vault).is_empty());
    assert!(ns_keys(&vault, crate::kept::NS_KEEPQ).is_empty());
    // One record, no duplicate under the edit's timestamp.
    assert_eq!(
        block_on(list_messages(&vault.store, &sid(BOB)))
            .unwrap()
            .len(),
        1
    );
    assert!(msgidx(&vault, &format!("{}.{edit}", sid(BOB))).is_none());
}

/// Another conversation's or author's message is never wiped by an
/// archive tombstone.
#[test]
fn imported_tombstone_in_another_conversation_wipes_nothing() {
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 3000;
    let live = live_edited_with_media(&vault, ts, ts + 500);
    // The same author and timestamp, in the group chat.
    let mut f = header();
    let mut ci = remote_deleted(ts, incoming(ts + 1, true), R_BOB);
    ci.chat_id = C_GROUP;
    f.push(item_frame(ci));
    run(&vault, &f);
    assert_eq!(msg(&vault, &sid(BOB), &live.id).unwrap(), live);
}

/// The archive's version is newer than the stored copy's: body and
/// revisions are the archive's, the stored attachments stay, the edit
/// index follows. A stored copy that is newer or equal stays as it is.
#[test]
fn newer_archive_version_replaces_a_stale_stored_copy() {
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let id = format!("{}.{orig}", sid(BOB));
    // Stored: the original only, with an attachment.
    let mut stored = live_edited_with_media(&vault, orig, orig + 500);
    stored.body = "original".into();
    stored.revisions.clear();
    stored.edited_at = None;
    block_on(async {
        // As a copy stored before any edit arrived.
        vault
            .store
            .delete("editidx", &format!("{}.{}", sid(BOB), orig + 500))
            .await
            .unwrap();
        put_message(&vault.store, &stored).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    let mut f = header();
    f.push(edited(orig, latest, incoming(NOW - 900, true), R_BOB));
    run(&vault, &f);
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.body, "latest revision");
    assert_eq!(m.edited_at, Some(latest));
    let got: Vec<&str> = m.revisions.iter().map(|r| r.body.as_str()).collect();
    assert_eq!(got, vec!["original", "first revision"]);
    assert_eq!(m.attachments, stored.attachments, "attachments stay");
    assert_eq!(editidx(&vault, &sid(BOB), latest), Some(id.clone()));
    assert_eq!(editidx(&vault, &sid(BOB), orig + 1), Some(id.clone()));

    // A stored copy at least as new is left alone.
    let before = msg(&vault, &sid(BOB), &id).unwrap();
    let mut f = header();
    f.push(edited(orig, latest - 10, incoming(NOW - 900, true), R_BOB));
    run(&vault, &f);
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), before);
}

/// A refresh reads the owners of the stored copy's old `editidx` entries
/// with the batch's other reads, before any write: a read that fails leaves
/// nothing of the batch buffered for a live commit to flush.
#[test]
fn refresh_reads_edit_index_owners_before_any_write() {
    let backend = Staged::default();
    let vault = TestVault::new(backend.clone()).with_live_commits();
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    // Stored: an edited copy older than the archive's, with its own entry.
    let mut stored = live_edited_with_media(&vault, orig, orig + 500);
    stored.edited_at = Some(orig + 500);
    block_on(async {
        put_message(&vault.store, &stored).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    let mut f = header();
    // A new message first: written before the refresh in the batch, if the
    // refresh's reads were left to the write phase.
    f.push(from_bob(NOW - 500, "new"));
    f.push(edited(orig, latest, incoming(NOW - 900, true), R_BOB));
    // The owner read of the stored copy's entry the new version lacks fails.
    let old_key = format!("editidx\0{}.{}", sid(BOB), orig + 500);
    *backend.fail_get_prefix.borrow_mut() = Some(old_key.into_bytes());
    let r = run_with(&vault, &f, &mut fresh_state(), NOW, &|_, _| {});
    assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");
    let staged_keys: Vec<String> = backend
        .staged
        .borrow()
        .keys()
        .map(|k| String::from_utf8_lossy(k).into_owned())
        .collect();
    assert!(staged_keys.is_empty(), "{staged_keys:?}");
}

/// Every revision timestamp of the archive that maps to the message is
/// indexed, those dropped by the bound or by filtering too, at most
/// `MAX_EDIT_INDEX` in all.
#[test]
fn dropped_revision_timestamps_are_indexed_up_to_the_cap() {
    let vault = TestVault::new(Staged::default());
    let base = NOW - 5000;
    let n = MAX_REVISIONS as u64 + 5;
    let mut ci = many_revisions(base, n, NOW - 1000);
    // One without content: dropped by filtering.
    ci.revisions[7].item = Some(proto::chat_item::Item::StandardMessage(text("")));
    let mut f = header();
    f.push(item_frame(ci));
    run(&vault, &f);
    let id = format!("{}.{base}", sid(BOB));
    // Dropped by the bound (rev 1..4) and by filtering (rev 7).
    for i in [1, 4, 7] {
        assert_eq!(
            editidx(&vault, &sid(BOB), base + i),
            Some(id.clone()),
            "{i}"
        );
    }

    let vault = TestVault::new(Staged::default());
    let many = crate::receive::MAX_EDIT_INDEX as u64 * 2;
    let mut f = header();
    f.push(item_frame(many_revisions(base, many, NOW - 1000)));
    run(&vault, &f);
    assert_eq!(
        ns_keys(&vault, "editidx").len(),
        crate::receive::MAX_EDIT_INDEX
    );
    // The newest are kept in the index.
    assert!(editidx(&vault, &sid(BOB), NOW - 1000).is_some());
    assert!(editidx(&vault, &sid(BOB), base + many - 1).is_some());
}

/// The archive's revisions that are not kept are indexed and remembered in
/// the record (`index_ts`), so no `editidx` entry outlives its message:
/// not when it expires, not when an archive tombstone wipes it.
#[test]
fn every_index_entry_goes_with_its_imported_message() {
    let base = NOW - 5000;
    let item = || {
        let mut ci = many_revisions(base, 15, NOW - 1000);
        ci.expire_start_date = Some(NOW - 100);
        ci.expires_in_ms = Some(5_100);
        ci
    };
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    f.push(item_frame(item()));
    run(&vault, &f);
    let id = format!("{}.{base}", sid(BOB));
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.revisions.len(), MAX_REVISIONS);
    // 14 revision stamps besides the original's: 10 kept, 4 remembered.
    assert_eq!(m.index_ts.len(), 4);
    // 10 kept + edited_at + 4 remembered.
    assert_eq!(ns_keys(&vault, "editidx").len(), 15);

    // Expiry.
    block_on(crate::expiry::sweep(&vault.store, NOW + 5000)).unwrap();
    block_on(vault.store.flush()).unwrap();
    assert!(msg(&vault, &sid(BOB), &id).is_none());
    assert_eq!(ns_keys(&vault, "editidx"), Vec::<String>::new());

    // An archive tombstone.
    let vault = TestVault::new(Staged::default());
    run(&vault, &f);
    assert_eq!(ns_keys(&vault, "editidx").len(), 15);
    let mut g = header();
    g.push(item_frame(remote_deleted(
        base,
        incoming(base + 1, true),
        R_BOB,
    )));
    run(&vault, &g);
    assert!(msg(&vault, &sid(BOB), &id).unwrap().deleted);
    assert_eq!(ns_keys(&vault, "editidx"), Vec::<String>::new());
}

/// Two messages of one author share an edit timestamp (put-if-absent: the
/// first written owns the `editidx` entry). Removing the other one must not
/// delete the entry the first owns.
#[test]
fn removing_a_message_keeps_a_shared_edit_index_entry_of_another() {
    let (a, b, shared) = (NOW - 5000, NOW - 4000, NOW - 1000);
    let (id_a, id_b) = (format!("{}.{a}", sid(BOB)), format!("{}.{b}", sid(BOB)));
    let mut f = header();
    f.push(edited(a, shared, incoming(NOW - 900, true), R_BOB));
    f.push(edited(b, shared, incoming(NOW - 800, true), R_BOB));
    let setup = || {
        let vault = TestVault::new(Staged::default());
        run(&vault, &f);
        assert_eq!(editidx(&vault, &sid(BOB), shared), Some(id_a.clone()));
        assert_eq!(editidx(&vault, &sid(BOB), b + 1), Some(id_b.clone()));
        vault
    };

    // An archive tombstone wipes B.
    let vault = setup();
    let mut g = header();
    g.push(item_frame(remote_deleted(b, incoming(b + 1, true), R_BOB)));
    run(&vault, &g);
    assert!(msg(&vault, &sid(BOB), &id_b).unwrap().deleted);
    assert_eq!(
        editidx(&vault, &sid(BOB), b + 1),
        None,
        "B's own entry goes"
    );
    assert_eq!(
        editidx(&vault, &sid(BOB), shared),
        Some(id_a.clone()),
        "A's entry stays"
    );

    // The expiry sweep removes B.
    let vault = setup();
    let mb = msg(&vault, &sid(BOB), &id_b).unwrap();
    block_on(async {
        let mut out = crate::expiry::Swept::default();
        crate::expiry::remove(&vault.store, &mb, 1, &mut out)
            .await
            .unwrap();
        vault.store.flush().await.unwrap();
    });
    assert_eq!(editidx(&vault, &sid(BOB), b + 1), None);
    assert_eq!(editidx(&vault, &sid(BOB), shared), Some(id_a.clone()));

    // Removing A, the owner, takes the entry.
    let vault = setup();
    let ma = msg(&vault, &sid(BOB), &id_a).unwrap();
    block_on(async {
        let mut out = crate::expiry::Swept::default();
        crate::expiry::remove(&vault.store, &ma, 1, &mut out)
            .await
            .unwrap();
        vault.store.flush().await.unwrap();
    });
    assert_eq!(editidx(&vault, &sid(BOB), shared), None);
    assert_eq!(editidx(&vault, &sid(BOB), b + 1), Some(id_b));
}

/// Note to Self: our own data, deleted on our own devices. The live delete
/// refuses it (as Desktop); the archive's tombstone wipes the stored copy.
#[test]
fn imported_tombstone_wipes_a_stored_note_to_self() {
    use proto::send_status::{DeliveryStatus, Sent};
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 3000;
    let id = format!("{}.{ts}", sid(ME));
    let note = Message {
        id: id.clone(),
        conv_id: sid(ME),
        sender: sid(ME),
        ts,
        body: "note".into(),
        outgoing: true,
        status: MessageStatus::Read,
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
    block_on(put_message(&vault.store, &note)).unwrap();
    block_on(vault.store.put("msgidx", &id, &sid(ME))).unwrap();
    block_on(vault.store.flush()).unwrap();
    let mut f = header();
    let mut ci = remote_deleted(ts, outgoing(DeliveryStatus::Sent(Sent::default())), R_SELF);
    ci.chat_id = C_SELF;
    f.push(item_frame(ci));
    run(&vault, &f);
    let m = msg(&vault, &sid(ME), &id).unwrap();
    assert!(m.deleted && m.body.is_empty());
}

/// The tombstone's target chain (by edit timestamp: `msgidx`, `editidx`,
/// the original's `msgidx` and record, its kept index) is prefetched with
/// the batch: nothing goes to the relay while the gate is held.
#[test]
fn tombstone_target_chain_is_prefetched() {
    let (ts, edit) = (NOW - 3000, NOW - 2500);
    let first = TestVault::new(Staged::default());
    let live = live_edited_with_media(&first, ts, edit);
    // A kept index entry for its attachment, so the wipe reads it.
    let aid = crate::kept::attachment_id(&live.id, 0);
    block_on(async {
        let rec = crate::kept::KeptRecord::V1 {
            size: 3,
            chunks: 1,
            sha256: [0; 32],
            content_type: "image/jpeg".into(),
        };
        first
            .store
            .put_encoded(crate::kept::NS_KEPT_INDEX, &aid, &rec.encode().unwrap())
            .await
            .unwrap();
        first.store.flush().await.unwrap();
    });
    // A new session over the committed data: an empty cache.
    let vault = TestVault::new(first.backend.reopen().with_cache());
    let mut f = header();
    f.push(item_frame(remote_deleted(
        edit,
        incoming(edit + 1, true),
        R_BOB,
    )));
    run(&vault, &f);
    assert!(msg(&vault, &sid(BOB), &live.id).unwrap().deleted);
    assert_eq!(vault.backend.rpcs_under_gate.get(), 0);
}

#[test]
fn stored_live_copy_gets_no_imported_edit_index() {
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let id = format!("{}.{orig}", sid(BOB));
    let live = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(BOB),
        ts: orig,
        body: "live".into(),
        outgoing: false,
        status: MessageStatus::Read,
        received_ts: orig,
        attachments: vec![],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        // Newer than the archive's version (a live edit after the backup).
        revisions: vec![crate::model::Revision {
            ts: orig,
            body: "live v1".into(),
            attachments: vec![],
            ranges: vec![],
        }],
        edited_at: Some(latest + 100),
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
    block_on(put_message(&vault.store, &live)).unwrap();
    block_on(vault.store.put("msgidx", &id, &sid(BOB))).unwrap();
    block_on(vault.store.flush()).unwrap();
    let mut f = header();
    f.push(edited(orig, latest, incoming(NOW - 900, true), R_BOB));
    run(&vault, &f);
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), live);
    assert_eq!(editidx(&vault, &sid(BOB), latest), None);
}

#[test]
fn edited_message_and_live_original_stay_one() {
    use proto::send_status::{DeliveryStatus, Read};
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let id = format!("{}.{orig}", sid(ME));
    let live = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(ME),
        ts: orig,
        body: "live copy".into(),
        outgoing: true,
        status: MessageStatus::Read,
        received_ts: orig,
        attachments: vec![],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![crate::model::Revision {
            ts: orig,
            body: "live v1".into(),
            attachments: vec![],
            ranges: vec![],
        }],
        edited_at: Some(latest + 100),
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
    block_on(put_message(&vault.store, &live)).unwrap();
    block_on(vault.store.put("msgidx", &id, &sid(BOB))).unwrap();
    block_on(vault.store.flush()).unwrap();
    let mut f = header();
    f.push(edited(
        orig,
        latest,
        outgoing(DeliveryStatus::Read(Read::default())),
        R_SELF,
    ));
    run(&vault, &f);
    let msgs = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
    assert_eq!(msgs, vec![live], "one message, the live copy");
}

#[test]
fn outgoing_never_sent_is_failed() {
    use proto::send_status::{DeliveryStatus, Pending, Skipped};
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let with = |ts: u64, statuses: Vec<Option<DeliveryStatus>>| {
        item_frame(chat_item(
            C_BOB,
            R_SELF,
            ts,
            proto::chat_item::DirectionalDetails::Outgoing(
                proto::chat_item::OutgoingMessageDetails {
                    send_status: statuses
                        .into_iter()
                        .map(|d| proto::SendStatus {
                            recipient_id: R_BOB,
                            timestamp: 0,
                            delivery_status: d,
                        })
                        .collect(),
                    date_received: 0,
                },
            ),
            proto::chat_item::Item::StandardMessage(text("x")),
        ))
    };
    f.push(with(
        NOW - 5,
        vec![Some(DeliveryStatus::Pending(Pending::default()))],
    ));
    f.push(with(NOW - 4, vec![None]));
    f.push(with(
        NOW - 3,
        vec![
            Some(DeliveryStatus::Pending(Pending::default())),
            Some(DeliveryStatus::Skipped(Skipped::default())),
        ],
    ));
    f.push(with(NOW - 2, vec![]));
    run(&vault, &f);
    let status = |ts: u64| {
        msg(&vault, &sid(BOB), &format!("{}.{ts}", sid(ME)))
            .unwrap()
            .status
    };
    assert_eq!(status(NOW - 5), MessageStatus::Failed, "pending");
    assert_eq!(status(NOW - 4), MessageStatus::Failed, "unset = pending");
    assert_eq!(status(NOW - 3), MessageStatus::Failed, "pending + skipped");
    // No recipients at all (Note to Self style): sent.
    assert_eq!(status(NOW - 2), MessageStatus::Sent);
}

fn conv_with_timer(vault: &TestVault, timer: Option<u32>) {
    block_on(crate::receive::put_conversation(
        &vault.store,
        &crate::model::Conversation {
            id: sid(BOB),
            kind: crate::model::ConversationKind::Direct,
            title: "live".into(),
            last_ts: NOW,
            unread: 3,
            auto_keep: true,
            expire_timer_s: timer,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        },
    ))
    .unwrap();
    block_on(vault.store.flush()).unwrap();
}

fn with_chat_timer(ms: u64) -> Vec<Frame> {
    let mut f = header();
    for fr in &mut f {
        if let Frame::Item(item) = fr
            && let Some(proto::frame::Item::Chat(c)) = item.item.as_mut()
            && c.id == C_BOB
        {
            c.expiration_timer_ms = Some(ms);
        }
    }
    f
}

#[test]
fn chat_timer_fills_existing_conversation_without_timer() {
    // A live message created the conversation before the import reached
    // its Chat frame: the archive's timer is adopted, nothing else changes.
    let vault = TestVault::new(Staged::default());
    conv_with_timer(&vault, None);
    run(&vault, &with_chat_timer(3_600_000));
    let conv = block_on(crate::receive::get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(conv.expire_timer_s, Some(3_600));
    assert_eq!(
        (conv.title.as_str(), conv.unread, conv.auto_keep),
        ("live", 3, true)
    );
    // A timer the conversation already has wins.
    let vault = TestVault::new(Staged::default());
    conv_with_timer(&vault, Some(60));
    run(&vault, &with_chat_timer(3_600_000));
    let conv = block_on(crate::receive::get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(conv.expire_timer_s, Some(60));
}

/// Bob's chat with `ms` / `version`, and the group chat with a timer.
fn with_versioned_timers(ms: Option<u64>, version: u32) -> Vec<Frame> {
    let mut f = header();
    for fr in &mut f {
        if let Frame::Item(item) = fr
            && let Some(proto::frame::Item::Chat(c)) = item.item.as_mut()
        {
            if c.id == C_BOB {
                c.expiration_timer_ms = ms;
                c.expire_timer_version = version;
            } else if c.id == C_GROUP {
                c.expiration_timer_ms = Some(3_600_000);
                c.expire_timer_version = 9;
            }
        }
    }
    f
}

fn bob_timer(vault: &TestVault) -> (Option<u32>, u32) {
    let c = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    (c.expire_timer_s, c.expire_timer_version)
}

fn set_bob_timer(vault: &TestVault, timer: Option<u32>, version: u32) {
    let mut c = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    c.expire_timer_s = timer;
    c.expire_timer_version = version;
    block_on(put_conversation(&vault.store, &c)).unwrap();
    block_on(vault.store.flush()).unwrap();
}

#[test]
fn chat_timer_ordered_by_version() {
    // New conversation: the archive's timer and version.
    let vault = TestVault::new(Staged::default());
    run(&vault, &with_versioned_timers(Some(60_000), 4));
    assert_eq!(bob_timer(&vault), (Some(60), 4));
    // The group's timer, without a version (group timers are unversioned).
    let g = block_on(get_conversation(
        &vault.store,
        &group_conversation_id(&GROUP_KEY),
    ))
    .unwrap()
    .unwrap();
    assert_eq!((g.expire_timer_s, g.expire_timer_version), (Some(3_600), 0));

    // Existing conversation with a newer live timer: an older archive
    // version changes nothing (also not "off").
    for (ms, v) in [(Some(3_600_000), 3), (None, 3)] {
        let vault = TestVault::new(Staged::default());
        conv_with_timer(&vault, Some(60));
        set_bob_timer(&vault, Some(60), 4);
        run(&vault, &with_versioned_timers(ms, v));
        assert_eq!(bob_timer(&vault), (Some(60), 4), "{ms:?} v{v}");
    }
    // A newer or equal archive version replaces it, "off" included
    // (equal: the incoming value, Desktop's "expire version glare").
    for v in [4, 5] {
        for (ms, want) in [(Some(3_600_000), Some(3_600)), (None, None)] {
            let vault = TestVault::new(Staged::default());
            conv_with_timer(&vault, Some(60));
            set_bob_timer(&vault, Some(60), 4);
            run(&vault, &with_versioned_timers(ms, v));
            assert_eq!(bob_timer(&vault), (want, v), "{ms:?} v{v}");
        }
    }
    // A live conversation without a version (unknown) takes a versioned
    // archive timer, version included.
    let vault = TestVault::new(Staged::default());
    conv_with_timer(&vault, Some(60));
    run(&vault, &with_versioned_timers(Some(3_600_000), 2));
    assert_eq!(bob_timer(&vault), (Some(3_600), 2));
}

#[test]
fn import_keeps_pending_timer_of_live_copy() {
    // Read live (read sync before server time was known): timer pending.
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 5_000;
    let id = format!("{}.{ts}", sid(BOB));
    let live = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(BOB),
        ts,
        body: "live copy".into(),
        outgoing: false,
        status: MessageStatus::Read,
        received_ts: ts,
        attachments: vec![],
        expires_in_ms: Some(60_000),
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
    block_on(crate::expiry::track(&vault.store, &live)).unwrap();
    block_on(put_message(&vault.store, &live)).unwrap();
    block_on(vault.store.put("msgidx", &id, &sid(BOB))).unwrap();
    block_on(vault.store.flush()).unwrap();

    let mut f = header();
    f.push(timed_from_bob(ts, ts + 1_000, 60_000));
    run(&vault, &f);
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), live);
    let keys: Vec<String> = block_on(vault.store.list::<String>("expiry"))
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    assert_eq!(keys, vec![format!("p.{id}")]);
}

#[test]
fn unread_in_the_archive_counts_read_is_imported_read() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    // Two read, three unread incoming; one outgoing.
    for (i, read) in [true, false, true, false, false].into_iter().enumerate() {
        let ts = NOW - 10_000 + i as u64;
        f.push(item_frame(chat_item(
            C_BOB,
            R_BOB,
            ts,
            incoming(ts + 1, read),
            proto::chat_item::Item::StandardMessage(text("x")),
        )));
    }
    f.push(item_frame(chat_item(
        C_BOB,
        R_SELF,
        NOW - 100,
        proto::chat_item::DirectionalDetails::Outgoing(Default::default()),
        proto::chat_item::Item::StandardMessage(text("out")),
    )));
    run(&vault, &f);
    let conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(conv.unread, 3);
    let msgs = block_on(crate::receive::list_messages(&vault.store, &sid(BOB))).unwrap();
    let statuses = |st: MessageStatus| {
        msgs.iter()
            .filter(|m| !m.outgoing && m.status == st)
            .count()
    };
    assert_eq!(
        (
            statuses(MessageStatus::Read),
            statuses(MessageStatus::Received)
        ),
        (2, 3)
    );

    // A second run (resume or re-import) never counts a stored message again.
    run(&vault, &f);
    let conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(conv.unread, 3);
}

#[test]
fn all_read_archive_leaves_nothing_unread() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    for i in 0..5 {
        f.push(from_bob(NOW - 10_000 + i, "read"));
    }
    run(&vault, &f);
    let conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(conv.unread, 0);
    let msgs = block_on(crate::receive::list_messages(&vault.store, &sid(BOB))).unwrap();
    assert!(msgs.iter().all(|m| m.status == MessageStatus::Read));
}

/// `n` incoming messages from Bob, all unread in the archive, after Bob's
/// contact and chat (records: 2 + n).
fn unread_from_bob(n: u64) -> Vec<Frame> {
    use proto::recipient::Destination;
    let mut f = vec![
        info(),
        recipient(R_SELF, Destination::Self_(proto::Self_::default())),
        contact(R_BOB, BOB, proto::Contact::default()),
        chat(C_BOB, R_BOB),
    ];
    for i in 0..n {
        let ts = NOW - 100_000 + i;
        f.push(item_frame(chat_item(
            C_BOB,
            R_BOB,
            ts,
            incoming(ts + 1, false),
            proto::chat_item::Item::StandardMessage(text("unread")),
        )));
    }
    f
}

fn unread_of(vault: &TestVault, conv: &str) -> u32 {
    block_on(get_conversation(&vault.store, conv))
        .unwrap()
        .unwrap()
        .unread
}

/// Owner request U1: a live commit lands after every write the commit gate
/// allows, and the session dies at write `k` (every `k` over a multi-batch
/// import). After the resume `unread` equals the unread messages stored: no
/// commit ever made a message durable without its count, or the count
/// without the message.
#[test]
fn unread_exact_after_live_commits_and_crash_mid_batch() {
    let f = unread_from_bob(260);
    // Writes of an uninterrupted run (the crash points to try).
    let probe = TestVault::new(Staged::default()).with_live_commits();
    run(&probe, &f);
    let total = probe.backend.write_calls.get();
    assert!(total > 2 * 260, "{total}");
    for crash_at in 1..=total {
        let backend = Staged::default();
        backend.crash_at_write.set(Some(crash_at));
        let vault = TestVault::new(backend.clone()).with_live_commits();
        let r = run_with(&vault, &f, &mut fresh_state(), NOW, &|_, _| {});
        assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");

        // What the live commits made durable is consistent already.
        let vault = TestVault::new(backend.reopen());
        let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
        if let Some(c) = block_on(get_conversation(&vault.store, &sid(BOB))).unwrap() {
            assert_eq!(c.unread as usize, stored.len(), "crash at write {crash_at}");
        }

        // Resume (or start over when no state was committed yet).
        let mut state = block_on(load_state(&vault.store))
            .unwrap()
            .unwrap_or_else(fresh_state);
        let counters = run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
        assert_eq!(counters.messages, 260);
        let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
        assert_eq!(stored.len(), 260);
        assert_eq!(
            unread_of(&vault, &sid(BOB)),
            260,
            "crash at write {crash_at}"
        );
    }
}

/// C1: every committed batch reports the conversations it touched (the
/// last one flagged), so the client can show imported chats at once.
#[test]
fn after_batch_reports_touched_conversations() {
    let f = five_batches();
    let vault = TestVault::new(Staged::default());
    run(&vault, &f);
    let batches = vault.batches.borrow().clone();
    // Five full batches, then the final commit (nothing left to write).
    assert_eq!(batches.len(), 6, "{batches:?}");
    for (i, (touched, last)) in batches.iter().take(5).enumerate() {
        assert!(!last);
        assert_eq!(touched, &vec![sid(BOB)], "batch {i}");
    }
    assert_eq!(batches[5], (vec![], true));

    // A second run changes nothing: nothing touched.
    vault.batches.borrow_mut().clear();
    run(&vault, &f);
    let batches = vault.batches.borrow().clone();
    assert!(batches.iter().all(|(t, _)| t.is_empty()), "{batches:?}");
}

/// C1: names from the archive for an existing (live) conversation without
/// any new message still report it, so its title refreshes.
#[test]
fn after_batch_reports_renamed_existing_conversation() {
    let vault = TestVault::new(Staged::default());
    let carol = sid(CAROL);
    let conv = Conversation {
        id: carol.clone(),
        kind: ConversationKind::Direct,
        title: carol.clone(),
        last_ts: NOW - 1,
        unread: 0,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    };
    block_on(put_conversation(&vault.store, &conv)).unwrap();
    block_on(vault.store.flush()).unwrap();
    // Carol's names, no chat, no messages.
    let f = vec![
        info(),
        contact(
            R_CAROL,
            CAROL,
            proto::Contact {
                profile_given_name: Some("Carol".into()),
                ..Default::default()
            },
        ),
    ];
    run(&vault, &f);
    assert_eq!(
        vault.batches.borrow().clone(),
        vec![(vec![carol.clone()], true)]
    );
}

/// RF3: a live copy of a message lands in the middle of the import batch
/// that carries the same message: one copy stays, the live one (its body
/// and status), and it is counted once (not at all by the import).
#[test]
fn live_copy_landing_mid_batch_wins_and_counts_once() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let first = f.len();
    for i in 0..5u64 {
        let ts = NOW - 10_000 + i;
        f.push(item_frame(chat_item(
            C_BOB,
            R_BOB,
            ts,
            incoming(ts + 1, false),
            proto::chat_item::Item::StandardMessage(text("archive copy")),
        )));
    }
    // The third message, read on the phone, arrives live just before the
    // import reaches it (same id: author + sent time).
    let ts = NOW - 10_000 + 2;
    let id = format!("{}.{ts}", sid(BOB));
    let live = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(BOB),
        ts,
        body: "live copy".into(),
        outgoing: false,
        status: MessageStatus::Read,
        received_ts: ts + 5,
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
    // Pauses are 1-based, one per frame before it is handled.
    *vault.live_at.borrow_mut() = Some(((first + 2 + 1) as u64, live.clone()));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 5);
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), live, "live copy kept");
    let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
    assert_eq!(stored.len(), 5, "one copy each");
    // Four archive messages unread; the live one is read.
    assert_eq!(unread_of(&vault, &sid(BOB)), 4);
    assert_eq!(msgidx(&vault, &id), Some(sid(BOB)));
}

/// T6: an imported read message with a timer but no start date gets a
/// pending expiry entry; the sweep starts it at server time and deletes
/// it once that runs out.
#[test]
fn imported_read_message_without_start_expires_via_pending_entry() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let ts = NOW - 10_000;
    let mut ci = chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        proto::chat_item::Item::StandardMessage(text("timer, no start")),
    );
    ci.expires_in_ms = Some(60_000);
    ci.expire_start_date = None;
    f.push(item_frame(ci));
    run(&vault, &f);
    let id = format!("{}.{ts}", sid(BOB));
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!((m.expires_in_ms, m.expires_at), (Some(60_000), None));
    let keys = |vault: &TestVault| -> Vec<String> {
        block_on(vault.store.list::<String>("expiry"))
            .unwrap()
            .into_iter()
            .map(|(k, _)| k)
            .collect()
    };
    assert_eq!(keys(&vault), vec![format!("p.{id}")]);

    // The first sweep starts the timer at server time NOW.
    let ev = block_on(crate::expiry::sweep(&vault.store, NOW))
        .unwrap()
        .events;
    assert!(ev.is_empty(), "{ev:?}");
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.expires_at, Some(NOW + 60_000));
    assert_eq!(keys(&vault), vec![format!("{:020}.{id}", NOW + 60_000)]);
    // Not yet due.
    block_on(crate::expiry::sweep(&vault.store, NOW + 59_999)).unwrap();
    assert!(msg(&vault, &sid(BOB), &id).is_some());
    // Due: gone, with its index entries.
    let ev = block_on(crate::expiry::sweep(&vault.store, NOW + 60_000))
        .unwrap()
        .events;
    assert!(
        ev.iter().any(|e| matches!(e, crate::model::Event::MessageRemoved { message_id, .. } if *message_id == id)),
        "{ev:?}"
    );
    assert!(msg(&vault, &sid(BOB), &id).is_none());
    assert_eq!(msgidx(&vault, &id), None);
    assert!(keys(&vault).is_empty());
}

// --- History minors, task 2 ---

fn outgoing_received(date_received: u64) -> proto::chat_item::DirectionalDetails {
    use proto::send_status::{Delivered, DeliveryStatus};
    proto::chat_item::DirectionalDetails::Outgoing(proto::chat_item::OutgoingMessageDetails {
        send_status: vec![proto::SendStatus {
            recipient_id: R_BOB,
            timestamp: 0,
            delivery_status: Some(DeliveryStatus::Delivered(Delivered::default())),
        }],
        date_received,
    })
}

/// An outgoing message's `received_ts` is its `dateReceived` (a sync
/// message's arrival on the phone) when set, else its send time; an edited
/// one uses its original revision's, as incoming ones do.
#[test]
fn outgoing_received_ts_uses_date_received() {
    let vault = TestVault::new(Staged::default());
    let (a, b) = (NOW - 5000, NOW - 4000);
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let mut f = header();
    let item = |ts, dir| {
        item_frame(chat_item(
            C_BOB,
            R_SELF,
            ts,
            dir,
            proto::chat_item::Item::StandardMessage(text("out")),
        ))
    };
    f.push(item(a, outgoing_received(a + 70)));
    f.push(item(b, outgoing_received(0)));
    let mut ci = chat_item(
        C_BOB,
        R_SELF,
        latest,
        outgoing_received(latest + 9),
        proto::chat_item::Item::StandardMessage(text("latest")),
    );
    ci.revisions = vec![chat_item(
        C_BOB,
        R_SELF,
        orig,
        outgoing_received(orig + 7),
        proto::chat_item::Item::StandardMessage(text("original")),
    )];
    f.push(item_frame(ci));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 3);
    let received = |ts: u64| {
        msg(&vault, &sid(BOB), &format!("{}.{ts}", sid(ME)))
            .unwrap()
            .received_ts
    };
    assert_eq!(received(a), a + 70);
    assert_eq!(received(b), b, "unset: the send time");
    assert_eq!(received(orig), orig + 7, "the original revision's");
}

/// A chat item without `directionalDetails` (a direction this version does
/// not know) is unsupported, not invalid; `directionless` on a standard
/// message stays invalid.
#[test]
fn unset_direction_is_unsupported() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let mut ci = chat_item(
        C_BOB,
        R_BOB,
        NOW - 10,
        incoming(NOW, true),
        proto::chat_item::Item::StandardMessage(text("x")),
    );
    ci.directional_details = None;
    f.push(item_frame(ci));
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        NOW - 9,
        proto::chat_item::DirectionalDetails::Directionless(Default::default()),
        proto::chat_item::Item::StandardMessage(text("x")),
    )));
    let c = run(&vault, &f);
    assert_eq!((c.skipped_unsupported, c.skipped_invalid), (1, 1));
    assert_eq!(c.messages, 0);
}

/// `header()` and then `n` unsupported items (they write nothing).
fn skipped_run(n: usize) -> Vec<Frame> {
    let mut f = header();
    for i in 0..n {
        f.push(item_frame(chat_item(
            C_BOB,
            R_BOB,
            NOW - 100_000 + i as u64,
            incoming(NOW, true),
            proto::chat_item::Item::StickerMessage(Default::default()),
        )));
    }
    f
}

/// A long run of skipped items still commits `next_frame` every
/// `COMMIT_FRAMES` frames: a resume continues after it and counts nothing
/// twice.
#[test]
fn skipped_runs_advance_next_frame() {
    assert_eq!(COMMIT_FRAMES, 5000);
    let f = skipped_run(10_500);
    let reference = run(&TestVault::new(Staged::default()), &f);
    assert_eq!(reference.skipped_unsupported, 10_500);

    // The final commit is lost: the two before it (frames 0..5000,
    // 5000..10000) are durable.
    let backend = Staged::default();
    let vault = TestVault::new(backend.clone());
    vault.crash_at_import_commit.set(Some(3));
    let progress = RefCell::new(vec![]);
    let err = run_with(&vault, &f, &mut fresh_state(), NOW, &|d, t| {
        progress.borrow_mut().push((d, t));
    });
    assert!(matches!(err, Err(CoreError::Storage(_))), "{err:?}");
    let header_len = header().len() as u64;
    assert_eq!(
        *progress.borrow(),
        vec![(0, 5000 - header_len), (0, 10_000 - header_len)]
    );
    assert_eq!(vault.batches.borrow().len(), 2);

    let vault = TestVault::new(backend.reopen());
    let mut state = block_on(load_state(&vault.store)).unwrap().expect("state");
    assert_eq!(state.next_frame, 10_000);
    assert_eq!(state.counters.skipped_unsupported, 10_000 - header_len);
    let counters = run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
    assert_eq!(counters, reference, "counted as one run");
    assert_eq!(vault.import_commits.get(), 1, "only the rest");
}

/// A frame that cannot be read in the middle of a batch: the batch is
/// finished first (`last_ts`, state, commit, touched conversations
/// reported as the last batch), then the import ends as a protocol error.
#[test]
fn malformed_frame_mid_batch_finishes_the_batch() {
    let keys = keys();
    let mut f = header();
    for i in 0..5 {
        f.push(from_bob(NOW - 1000 + i, "before the bad frame"));
    }
    // A frame length far over the maximum: malformed, past the MAC.
    let archive =
        crate::backup::tests::make_archive_with_tail(&keys, &f, &[0xff, 0xff, 0xff, 0xff, 0x0f]);
    let backend = Staged::default();
    let vault = TestVault::new(backend.clone());
    let mut state = fresh_state();
    let it = frames(&archive, &keys).unwrap();
    let err = block_on(import(&vault, &me(), it, &mut state, NOW, &|_, _| {}));
    assert!(matches!(err, Err(CoreError::Protocol(_))), "{err:?}");
    assert_eq!(vault.import_commits.get(), 1);
    let batches = vault.batches.borrow().clone();
    assert_eq!(batches.len(), 1);
    assert!(batches[0].1, "reported as the last batch");
    assert!(batches[0].0.contains(&sid(BOB)), "{:?}", batches[0].0);

    // Durable, with its last_ts and a state that matches the counters.
    let vault = TestVault::new(backend.reopen());
    let conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!(conv.last_ts, NOW - 996);
    let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
    assert_eq!(stored.len(), 5);
    let saved = block_on(load_state(&vault.store)).unwrap().expect("state");
    assert_eq!(saved.next_frame, f.len() as u64);
    assert_eq!(saved.counters.messages, 5);
    assert_eq!(saved.counters, state.counters);
}

/// A stream that is malformed from its first frame commits nothing and
/// reports nothing (the caller ends it as "unverified").
#[test]
fn malformed_first_frame_commits_nothing() {
    let keys = keys();
    let archive =
        crate::backup::tests::make_archive_with_tail(&keys, &[], &[0xff, 0xff, 0xff, 0xff, 0x0f]);
    let vault = TestVault::new(Staged::default());
    let mut state = fresh_state();
    let it = frames(&archive, &keys).unwrap();
    let err = block_on(import(&vault, &me(), it, &mut state, NOW, &|_, _| {}));
    assert!(matches!(err, Err(CoreError::Protocol(_))), "{err:?}");
    assert_eq!(vault.import_commits.get(), 0);
    assert!(vault.batches.borrow().is_empty());
    assert_eq!(state.next_frame, 0);
}

/// The id maps keep every id apart: recipient and chat ids that differ
/// only above bit 32, ACIs and group keys that differ in one bit each map
/// to their own conversation, and a direct chat still rejects the
/// near-identical contact as its author.
#[test]
fn id_maps_keep_near_identical_ids_apart() {
    const HIGH: u64 = 1 << 32;
    let mut bob2 = BOB;
    bob2[15] ^= 1;
    let mut key2 = GROUP_KEY;
    key2[31] ^= 1;
    let (r_bob2, c_bob2) = (R_BOB + HIGH, C_BOB + HIGH);
    let (r_group2, c_group2) = (R_GROUP + HIGH, C_GROUP + HIGH);
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    f.push(contact(r_bob2, bob2, proto::Contact::default()));
    f.push(group(r_group2, key2, "Family 2"));
    f.push(chat(c_bob2, r_bob2));
    f.push(chat(c_group2, r_group2));
    let ts = NOW - 1000;
    let say = |chat, author, ts| {
        item_frame(chat_item(
            chat,
            author,
            ts,
            incoming(ts + 1, true),
            proto::chat_item::Item::StandardMessage(text("hi")),
        ))
    };
    f.push(say(C_BOB, R_BOB, ts));
    f.push(say(c_bob2, r_bob2, ts));
    f.push(say(C_GROUP, R_BOB, ts + 1));
    f.push(say(c_group2, r_bob2, ts + 1));
    // Invalid: the near-identical contact in Bob's chat, and an unknown
    // chat id that differs from Bob's only in a high bit.
    f.push(say(C_BOB, r_bob2, ts + 2));
    f.push(say(C_BOB + (1 << 33), R_BOB, ts + 3));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 4);
    assert_eq!(c.skipped_invalid, 2);
    assert_eq!(c.conversations, 5, "3 from the header, 2 new");
    let one = |conv: &str, sender: &str, ts: u64| {
        let msgs = block_on(list_messages(&vault.store, conv)).unwrap();
        assert_eq!(msgs.len(), 1, "{conv}");
        assert_eq!(msgs[0].sender, sender);
        assert_eq!(msgs[0].id, format!("{sender}.{ts}"));
    };
    let (g1, g2) = (
        group_conversation_id(&GROUP_KEY),
        group_conversation_id(&key2),
    );
    assert_ne!(g1, g2);
    one(&sid(BOB), &sid(BOB), ts);
    one(&sid(bob2), &sid(bob2), ts);
    one(&g1, &sid(BOB), ts + 1);
    one(&g2, &sid(bob2), ts + 1);
    let title = |id: &str| {
        block_on(get_group(&vault.store, id))
            .unwrap()
            .unwrap()
            .title
            .clone()
    };
    assert_eq!(title(&g1).as_deref(), Some("Family"));
    assert_eq!(title(&g2).as_deref(), Some("Family 2"));
}

/// The id maps' entries are fixed-size and small: with `MAX_IDS` entries in
/// each map, a contact (the common case) costs one 32-byte slot and no
/// allocation (before: a service id `String` per recipient, and a chat
/// entry with two `String`s).
#[test]
fn id_map_entries_are_compact() {
    assert!(
        std::mem::size_of::<Peer>() <= 24,
        "{}",
        std::mem::size_of::<Peer>()
    );
    assert!(std::mem::size_of::<(u64, Peer)>() <= 32);
}

/// Run `f` then a malformed frame; the importer's error, its commits and
/// the state it leaves.
fn run_then_corrupt(f: &[Frame]) -> (TestVault, ImportState) {
    let keys = keys();
    let archive =
        crate::backup::tests::make_archive_with_tail(&keys, f, &[0xff, 0xff, 0xff, 0xff, 0x0f]);
    let vault = TestVault::new(Staged::default());
    let mut state = fresh_state();
    let it = frames(&archive, &keys).unwrap();
    let err = block_on(import(&vault, &me(), it, &mut state, NOW, &|_, _| {}));
    assert!(matches!(err, Err(CoreError::Protocol(_))), "{err:?}");
    (vault, state)
}

/// Fix round 1, I1: frames that write no record (the backup info, account
/// settings, self, release notes, unaddressable recipients) and then a
/// malformed frame: nothing committed, no record written ("unverified").
#[test]
fn malformed_after_silent_frames_writes_no_record() {
    use proto::recipient::Destination;
    for f in [
        vec![info()],
        header()
            .into_iter()
            .take(2)
            .chain([
                recipient(R_SELF, Destination::Self_(proto::Self_::default())),
                recipient(R_NOTES, Destination::ReleaseNotes(proto::ReleaseNotes {})),
                recipient(
                    R_PNI_ONLY,
                    Destination::Contact(proto::Contact {
                        pni: Some(vec![0x66; 16]),
                        ..Default::default()
                    }),
                ),
            ])
            .collect(),
    ] {
        let (vault, state) = run_then_corrupt(&f);
        assert!(!state.records_written, "{} frames", f.len());
        assert_eq!(vault.import_commits.get(), 0);
        assert!(vault.batches.borrow().is_empty());
        assert!(vault.backend.data_writes().is_empty());
    }
}

/// Fix round 1, I1: names written, then a malformed frame: the batch is
/// committed and the state says records were written ("partial").
#[test]
fn malformed_after_names_has_records_written() {
    let mut f = vec![info()];
    f.push(contact(
        R_BOB,
        BOB,
        proto::Contact {
            profile_given_name: Some("Bob".into()),
            ..Default::default()
        },
    ));
    let (vault, state) = run_then_corrupt(&f);
    assert!(state.records_written);
    assert_eq!(vault.import_commits.get(), 1);
    let saved = block_on(load_state(&TestVault::new(vault.backend.reopen()).store))
        .unwrap()
        .expect("state");
    assert!(saved.records_written);
    assert_eq!(saved.next_frame, 2);
}

/// Fix round 1, M2: a group's chat shares its recipient's digest (one
/// 32-byte allocation per group, no per-entry string).
#[test]
fn group_entries_share_one_digest() {
    let vault = TestVault::new(Staged::default());
    let mut im = Importer {
        vault: &vault,
        me: sid(ME),
        me_uuid: ME,
        now_server_ms: NOW,
        cutoff_ms: None,
        peers: HashMap::new(),
        chats: HashMap::new(),
        staged: Vec::new(),
        last_ts: HashMap::new(),
        touched: BTreeSet::new(),
        changed: BTreeSet::new(),
        deleted: HashMap::new(),
    };
    let item = |f: Frame| match f {
        Frame::Item(f) => f.item.unwrap(),
        Frame::Info(_) => unreachable!(),
    };
    block_on(im.frame(item(group(R_GROUP, GROUP_KEY, "Family")), true)).unwrap();
    block_on(im.frame(item(chat(C_GROUP, R_GROUP)), true)).unwrap();
    let (Some(Peer::Group(a)), Some(Peer::Group(b))) =
        (im.peers.get(&R_GROUP), im.chats.get(&C_GROUP))
    else {
        panic!("group entries");
    };
    assert!(Rc::ptr_eq(a, b));
    assert_eq!(Rc::strong_count(a), 2);
    assert_eq!(
        group_conversation_id_of(a),
        group_conversation_id(&GROUP_KEY)
    );
    assert!(std::mem::size_of::<(u64, Peer)>() <= 32);
}

// --- Media index ---

/// The media index entries stored for `vault`'s messages, sorted.
fn media_entries(vault: &TestVault) -> Vec<(String, crate::media::MediaEntry)> {
    let mut e = block_on(crate::media::list_entries(&vault.store)).unwrap();
    e.sort_by(|a, b| a.0.cmp(&b.0));
    e
}

/// The entries `msgs` should have, sorted.
fn media_of(msgs: &[Message]) -> Vec<(String, crate::media::MediaEntry)> {
    let mut e: Vec<_> = msgs
        .iter()
        .flat_map(|m| {
            (0u32..)
                .zip(&m.attachments)
                .map(|(i, a)| {
                    (
                        crate::kept::attachment_id(&m.id, i),
                        crate::media::MediaEntry::of(m, a),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect();
    e.sort_by(|a, b| a.0.cmp(&b.0));
    e
}

#[test]
fn imported_attachments_are_indexed_unavailable_ones_too() {
    use crate::media::MediaEntry;
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let pointers = vec![
        pointer(None),
        pointer(Some(locator(2, "abc"))),
        pointer(Some(locator(7, "abc"))),
    ];
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        NOW - 10,
        incoming(NOW, true),
        with_attachments("", pointers),
    )));
    f.push(from_bob(NOW - 5, "text only"));
    run(&vault, &f);
    let id = format!("{}.{}", sid(BOB), NOW - 10);
    let e = media_entries(&vault);
    let at = |i| crate::kept::attachment_id(&id, i);
    assert_eq!(
        e,
        vec![
            // No locator: no size (it is in the locator) and the receipt
            // time.
            (
                at(0),
                MediaEntry::V1 {
                    upload_ts: NOW,
                    size: 0,
                    available: false
                }
            ),
            (
                at(1),
                MediaEntry::V1 {
                    upload_ts: NOW - 5,
                    size: 1234,
                    available: true
                }
            ),
            // An unusable locator: kept without one.
            (
                at(2),
                MediaEntry::V1 {
                    upload_ts: NOW,
                    size: 1234,
                    available: false
                }
            ),
        ]
    );
}

#[test]
fn live_copy_keeps_its_media_entries() {
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 5000;
    let mut frames = header();
    frames.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        with_attachments("", vec![pointer(Some(locator(2, "abc")))]),
    )));
    // Stored live first (with its entry, a different upload time).
    let id = format!("{}.{ts}", sid(BOB));
    let mut m = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(BOB),
        ts,
        body: String::new(),
        outgoing: false,
        status: MessageStatus::Read,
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
    let imported = {
        let probe = TestVault::new(Staged::default());
        run(&probe, &frames);
        msg(&probe, &sid(BOB), &id).unwrap()
    };
    m.attachments = imported.attachments.clone();
    m.attachments[0].upload_ts = NOW - 1;
    block_on(async {
        vault.store.put("msgidx", &id, &sid(BOB)).await.unwrap();
        crate::media::put_for_message(&vault.store, &m)
            .await
            .unwrap();
        put_message(&vault.store, &m).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    run(&vault, &frames);
    assert_eq!(media_entries(&vault), media_of(&[m]));
}

/// The live receiver commits after every write the commit gate allows, and
/// the session dies at write `k` (every `k`): what is committed never has
/// a message without its media entries or an entry without its message,
/// and the resumed import indexes every message.
#[test]
fn media_entries_commit_with_their_messages() {
    let mut f = header();
    let n = 30u64;
    for i in 0..n {
        let ts = NOW - 100_000 + i;
        let pointers = (0..(i % 3)).map(|_| pointer(Some(locator(2, "abc"))));
        f.push(item_frame(chat_item(
            C_BOB,
            R_BOB,
            ts,
            incoming(ts + 1, true),
            with_attachments("m", pointers.collect()),
        )));
    }
    let probe = TestVault::new(Staged::default()).with_live_commits();
    run(&probe, &f);
    let all = block_on(list_messages(&probe.store, &sid(BOB))).unwrap();
    assert_eq!(all.len() as u64, n);
    let want = media_of(&all);
    assert_eq!(want.len(), 30);
    assert_eq!(media_entries(&probe), want);
    let total = probe.backend.write_calls.get();
    for crash_at in 1..=total {
        let backend = Staged::default();
        backend.crash_at_write.set(Some(crash_at));
        let vault = TestVault::new(backend.clone()).with_live_commits();
        let r = run_with(&vault, &f, &mut fresh_state(), NOW, &|_, _| {});
        assert!(r.is_err(), "crash at write {crash_at}");

        let vault = TestVault::new(backend.reopen());
        let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
        assert_eq!(
            media_entries(&vault),
            media_of(&stored),
            "crash at write {crash_at}"
        );
        let mut state = block_on(load_state(&vault.store))
            .unwrap()
            .unwrap_or_else(fresh_state);
        run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
        assert_eq!(media_entries(&vault), want, "crash at write {crash_at}");
    }
}

// --- History window and batched writes ---

/// Incoming unread text from Bob sent at `ts`.
fn unread_bob_at(ts: u64) -> Frame {
    item_frame(chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, false),
        proto::chat_item::Item::StandardMessage(text("unread")),
    ))
}

/// Bob's contact and chat (2 records), then `ts` as unread messages.
fn bob_frames(ts: impl IntoIterator<Item = u64>) -> Vec<Frame> {
    use proto::recipient::Destination;
    let mut f = vec![
        info(),
        recipient(R_SELF, Destination::Self_(proto::Self_::default())),
        contact(R_BOB, BOB, proto::Contact::default()),
        chat(C_BOB, R_BOB),
    ];
    f.extend(ts.into_iter().map(unread_bob_at));
    f
}

fn ids_of(vault: &TestVault, conv: &str) -> Vec<u64> {
    let mut ts: Vec<u64> = block_on(list_messages(&vault.store, conv))
        .unwrap()
        .iter()
        .map(|m| m.ts)
        .collect();
    ts.sort_unstable();
    ts
}

/// Messages sent before the cutoff (server time − window) are counted and
/// skipped without any write; names, groups and chats are imported in
/// full, so a chat with only old messages is there, empty. The cutoff is
/// stored and committed before the first frame.
#[test]
fn window_skips_old_messages_without_writes() {
    let vault = TestVault::new(Staged::default());
    let cutoff = NOW - 45 * DAY_MS;
    let mut f = header();
    f.push(from_bob(cutoff - 1, "too old"));
    f.push(from_bob(cutoff, "just inside"));
    f.push(from_bob(NOW - 5_000, "recent"));
    // The group's only message is old: its chat stays, empty.
    f.push(item_frame(chat_item(
        C_GROUP,
        R_BOB,
        cutoff - 10 * DAY_MS,
        incoming(cutoff, true),
        proto::chat_item::Item::StandardMessage(text("old group message")),
    )));
    let mut state = window_state(HistoryWindow::Days(45));
    let c = run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
    assert_eq!(state.cutoff_ms, Some(cutoff));
    assert_eq!(c.messages, 2);
    assert_eq!(c.skipped_out_of_window, 2);
    assert_eq!((c.skipped_expired, c.skipped_invalid), (0, 0));
    // Not in the progress total.
    assert_eq!(progress(&c), (2, 2 + c.skipped_unsupported));
    assert_eq!(ids_of(&vault, &sid(BOB)), vec![cutoff, NOW - 5_000]);
    assert!(msgidx(&vault, &format!("{}.{}", sid(BOB), cutoff - 1)).is_none());
    let gid = group_conversation_id(&GROUP_KEY);
    assert!(
        block_on(get_conversation(&vault.store, &gid))
            .unwrap()
            .is_some()
    );
    assert!(
        block_on(list_messages(&vault.store, &gid))
            .unwrap()
            .is_empty()
    );
    assert!(
        block_on(get_contact(&vault.store, &sid(BOB)))
            .unwrap()
            .is_some()
    );
    assert!(block_on(get_group(&vault.store, &gid)).unwrap().is_some());
    // No write for any old message: msgidx, msg, expiry, media.
    assert_eq!(vault.backend.writes_to("msgidx"), 2);
    assert_eq!(vault.backend.writes_to(&format!("msg/{gid}")), 0);
    // The very first commit is the cutoff, before any record.
    let first = vault.backend.writes.borrow()[0].clone();
    assert_eq!(first, b"import\0state".to_vec());
}

/// RF2: an edited message is judged by its original send time (the
/// message id time), not its latest revision's: an old original edited
/// inside the window stays out; one sent inside stays in.
#[test]
fn edited_message_judged_by_original_send_time() {
    let vault = TestVault::new(Staged::default());
    let cutoff = NOW - 7 * DAY_MS;
    let mut f = header();
    // Original before the cutoff, latest revision well inside.
    f.push(edited(
        cutoff - 10,
        NOW - 1_000,
        incoming(NOW - 900, true),
        R_BOB,
    ));
    // Original inside: imported under its original id.
    f.push(edited(
        cutoff + 10,
        NOW - 500,
        incoming(NOW - 400, true),
        R_BOB,
    ));
    let mut state = window_state(HistoryWindow::Days(7));
    let c = run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
    assert_eq!((c.messages, c.skipped_out_of_window), (1, 1));
    let msgs = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].id, format!("{}.{}", sid(BOB), cutoff + 10));
    assert_eq!(msgs[0].body, "latest revision");
    assert!(msgidx(&vault, &format!("{}.{}", sid(BOB), cutoff - 10)).is_none());
    assert!(msgidx(&vault, &format!("{}.{}", sid(BOB), NOW - 1_000)).is_none());
}

/// Every chat item with a send time is judged by the window first, not
/// only standard messages: an old item of a type we do not show, an old
/// item in a chat we cannot address and an old item in an unknown chat
/// are counted as out of window (not in the total), while the same items
/// inside the window count as unsupported / invalid as before. An item
/// without a send time keeps its classification; release notes stay
/// silent whatever their age.
#[test]
fn window_applies_to_every_chat_item_with_a_send_time() {
    use proto::chat_item::Item;
    let vault = TestVault::new(Staged::default());
    let cutoff = NOW - 7 * DAY_MS;
    let mut f = header();
    let item = |chat: u64, author: u64, ts: u64, it: Item| {
        item_frame(chat_item(chat, author, ts, incoming(NOW, true), it))
    };
    let sticker = || Item::StickerMessage(Default::default());
    let std_msg = || Item::StandardMessage(text("x"));
    // Out of window: old non-standard item, old item with no item at all,
    // old item in an unaddressable chat, old item in an unknown chat.
    f.push(item(C_BOB, R_BOB, cutoff - 1, sticker()));
    let mut empty = chat_item(C_BOB, R_BOB, cutoff - 2, incoming(NOW, true), sticker());
    empty.item = None;
    f.push(item_frame(empty));
    f.push(item(C_PNI_ONLY, R_PNI_ONLY, cutoff - 3, std_msg()));
    f.push(item(999, R_BOB, cutoff - 4, std_msg()));
    // A standard message without a top-level time whose original
    // revision is old: out of window by the original.
    let mut no_top = chat_item(C_BOB, R_BOB, 0, incoming(NOW, true), std_msg());
    no_top.revisions = vec![proto::ChatItem {
        date_sent: cutoff - 5,
        ..chat_item(C_BOB, R_BOB, cutoff - 5, incoming(NOW, true), std_msg())
    }];
    f.push(item_frame(no_top));
    // Release notes: silent, however old.
    f.push(item(C_NOTES, R_NOTES, cutoff - 6, std_msg()));
    // Inside the window: as before.
    f.push(item(C_BOB, R_BOB, cutoff + 1, sticker()));
    f.push(item(C_PNI_ONLY, R_PNI_ONLY, cutoff + 2, std_msg()));
    f.push(item(999, R_BOB, cutoff + 3, std_msg()));
    // No send time at all: invalid (standard), unsupported (other).
    f.push(item(C_BOB, R_BOB, 0, std_msg()));
    f.push(item(C_BOB, R_BOB, 0, sticker()));
    let mut state = window_state(HistoryWindow::Days(7));
    let c = run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
    assert_eq!(c.skipped_out_of_window, 5);
    assert_eq!(c.skipped_unsupported, 3);
    assert_eq!(c.skipped_invalid, 2);
    assert_eq!(c.messages, 0);
    // Older items are not in the total.
    assert_eq!(progress(&c), (0, 5));
    assert_eq!(vault.backend.writes_to("msgidx"), 0);
}

/// RF1: a resumed import uses the stored cutoff, never one recomputed from
/// the later server time of the resume.
#[test]
fn resume_uses_the_stored_cutoff() {
    let cutoff = NOW - 45 * DAY_MS;
    // 20 messages before the cutoff, then 600 inside it at NOW but
    // outside a cutoff recomputed 30 days later.
    let old = (0..20).map(|i| cutoff - 1_000 + i);
    let inside = (0..600).map(|i| NOW - 40 * DAY_MS + i);
    let f = bob_frames(old.chain(inside));

    // Commits: 1 the cutoff, 2 batch one (200 records), 3 fails.
    let backend = Staged::default();
    backend.fail_commit.set(Some(3));
    let vault = TestVault::new(backend.clone());
    let mut state = window_state(HistoryWindow::Days(45));
    let r = run_with(&vault, &f, &mut state, NOW, &|_, _| {});
    assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");

    let vault = TestVault::new(backend.reopen());
    let mut state = block_on(load_state(&vault.store)).unwrap().expect("state");
    assert_eq!(state.window, HistoryWindow::Days(45));
    assert_eq!(state.cutoff_ms, Some(cutoff));
    assert_eq!(state.counters.skipped_out_of_window, 20);
    assert_eq!(state.counters.messages, 198);
    // 30 days later by server time.
    let later = NOW + 30 * DAY_MS;
    let c = run_with(&vault, &f, &mut state, later, &|_, _| {}).unwrap();
    assert_eq!(state.cutoff_ms, Some(cutoff), "not recomputed");
    assert_eq!((c.messages, c.skipped_out_of_window), (600, 20));
    assert_eq!(ids_of(&vault, &sid(BOB)).len(), 600);
    assert_eq!(unread_of(&vault, &sid(BOB)), 600);
}

/// A crash before the first batch, right after the cutoff was committed:
/// the resume keeps that cutoff too.
#[test]
fn cutoff_is_durable_before_the_first_batch() {
    let cutoff = NOW - 7 * DAY_MS;
    let f = bob_frames([cutoff - 1, cutoff + 1, NOW - 1]);
    let backend = Staged::default();
    let vault = TestVault::new(backend.clone());
    // Commit 1 is the cutoff; the session dies at the batch's commit.
    vault.crash_at_import_commit.set(Some(2));
    let mut state = window_state(HistoryWindow::Days(7));
    assert!(run_with(&vault, &f, &mut state, NOW, &|_, _| {}).is_err());
    let vault = TestVault::new(backend.reopen());
    let mut state = block_on(load_state(&vault.store)).unwrap().expect("state");
    assert_eq!(state.cutoff_ms, Some(cutoff));
    assert_eq!(state.next_frame, 0);
    let c = run_with(&vault, &f, &mut state, NOW + 3 * DAY_MS, &|_, _| {}).unwrap();
    assert_eq!((c.messages, c.skipped_out_of_window), (2, 1));
    assert_eq!(ids_of(&vault, &sid(BOB)), vec![cutoff + 1, NOW - 1]);
}

/// RF5: a state written before the window existed (V2) resumes with no
/// cutoff: everything is imported, and no cutoff is committed.
#[test]
fn pre_window_state_resumes_with_no_cutoff() {
    let body = (
        [7u8; 32],
        2u32,
        "archive",
        <[u8; 32]>::from(Sha256::digest(b"archive")),
        0u64,
        (0u64, 0u64, 0u64, 0u64, 0u64),
        false,
    );
    let mut v2 = vec![2u8];
    v2.extend(postcard::to_allocvec(&body).unwrap());
    let mut state = ImportState::decode(&v2).unwrap();
    assert_eq!(
        (state.window, state.cutoff_ms),
        (HistoryWindow::Everything, None)
    );
    let vault = TestVault::new(Staged::default());
    let f = bob_frames([NOW - 3_000 * DAY_MS, NOW - 1]);
    let c = run_with(&vault, &f, &mut state, NOW, &|_, _| {}).unwrap();
    assert_eq!((c.messages, c.skipped_out_of_window), (2, 0));
    assert_eq!(state.cutoff_ms, None);
    // Only the final commit: no cutoff commit for "everything".
    assert_eq!(vault.import_commits.get(), 1);
}

/// RF3 with a window: a live commit lands after every write the commit
/// gate allows, and the session dies at write `k` (every `k`, over two
/// batches with out-of-window items between) or at each importer commit. What is committed never has
/// a message without its count or index; the resumed import stores each
/// message once with exact unread and skip counts.
#[test]
fn crash_at_every_write_with_window_keeps_counts_exact() {
    let cutoff = NOW - 7 * DAY_MS;
    let ts: Vec<u64> = (0..230u64)
        .flat_map(|i| {
            let inside = NOW - 6 * DAY_MS + i;
            if i % 10 == 0 {
                vec![cutoff - 1_000 + i, inside]
            } else {
                vec![inside]
            }
        })
        .collect();
    let f = bob_frames(ts);
    let fresh = || window_state(HistoryWindow::Days(7));
    let probe = TestVault::new(Staged::default()).with_live_commits();
    run_with(&probe, &f, &mut fresh(), NOW, &|_, _| {}).unwrap();
    let total = probe.backend.write_calls.get();
    let check = |backend: &Staged, what: &str| {
        let vault = TestVault::new(backend.reopen());
        let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
        if let Some(c) = block_on(get_conversation(&vault.store, &sid(BOB))).unwrap() {
            assert_eq!(c.unread as usize, stored.len(), "{what}");
        }
        for m in &stored {
            assert_eq!(msgidx(&vault, &m.id), Some(sid(BOB)), "{what}");
        }
        // Resumed days later: the stored cutoff still decides. Without a
        // durable state (the cutoff's own commit was lost) nothing was
        // imported yet and the import starts over, with a new cutoff.
        let (mut state, now) = match block_on(load_state(&vault.store)).unwrap() {
            Some(state) => {
                assert_eq!(state.cutoff_ms, Some(cutoff), "{what}");
                (state, NOW + 3 * DAY_MS)
            }
            None => (fresh(), NOW),
        };
        let c = run_with(&vault, &f, &mut state, now, &|_, _| {}).unwrap();
        assert_eq!((c.messages, c.skipped_out_of_window), (230, 23), "{what}");
        let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
        assert_eq!(stored.len(), 230, "{what}");
        assert_eq!(unread_of(&vault, &sid(BOB)), 230, "{what}");
    };
    for crash_at in 1..=total {
        let backend = Staged::default();
        backend.crash_at_write.set(Some(crash_at));
        let vault = TestVault::new(backend.clone()).with_live_commits();
        let r = run_with(&vault, &f, &mut fresh(), NOW, &|_, _| {});
        assert!(r.is_err(), "crash at write {crash_at}");
        check(&backend, &format!("crash at write {crash_at}"));
    }
    // The importer's own commits (cutoff, one full batch, the last), each
    // lost.
    assert_eq!(probe.import_commits.get(), 3);
    for k in 1..=3 {
        let backend = Staged::default();
        let vault = TestVault::new(backend.clone()).with_live_commits();
        vault.crash_at_import_commit.set(Some(k));
        let r = run_with(&vault, &f, &mut fresh(), NOW, &|_, _| {});
        assert!(r.is_err(), "crash at import commit {k}");
        check(&backend, &format!("crash at import commit {k}"));
    }
}

/// RF4 for a whole batch: live envelopes wanting to commit while the batch
/// is written find the gate held, so none lands between the batch's
/// messages and its commit; a live copy of a batch message stored before
/// the batch is written keeps its status and is the only copy.
#[test]
fn live_copy_during_batch_keeps_status_and_one_copy() {
    let vault = TestVault::new(Staged::default()).with_live_commits();
    let f = bob_frames((0..250u64).map(|i| NOW - 10_000 + i));
    // Message 210 (in the second batch) arrives live, read, while the
    // second batch is being read.
    let ts = NOW - 10_000 + 210;
    let id = format!("{}.{ts}", sid(BOB));
    let live = Message {
        id: id.clone(),
        conv_id: sid(BOB),
        sender: sid(BOB),
        ts,
        body: "live copy".into(),
        outgoing: false,
        status: MessageStatus::Read,
        received_ts: ts + 5,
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
    // Pauses: one per frame; frame 4 is the first message.
    *vault.live_at.borrow_mut() = Some((4 + 205 + 1, live.clone()));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 250);
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), live);
    assert_eq!(ids_of(&vault, &sid(BOB)).len(), 250);
    assert_eq!(unread_of(&vault, &sid(BOB)), 249);
    // Every commit of the batch's messages carried all of them: after
    // the run, nothing is left uncommitted.
    assert!(vault.backend.staged.borrow().is_empty());
}

/// The round trips of a batch, with the vault client's RAM cache
/// modelled: the batch's reads are prefetched, at most
/// `PREFETCH_IN_FLIGHT` (64) in flight, nothing goes to the relay while the
/// commit gate is held, and the batch commits once. Before (one commit-gated write per message), the same
/// 398 messages took 796 single round trips under the gate (2 per message:
/// `msgidx` put-if-absent, `msg` read) and 799 in all, measured on
/// af07b2a with this model.
#[test]
fn batch_round_trips_are_prefetched_not_per_message() {
    let f = bob_frames((0..398u64).map(|i| NOW - 100_000 + i));
    let vault = TestVault::new(Staged::default().with_cache());
    let c = run(&vault, &f);
    assert_eq!(c.messages, 398);
    let b = &vault.backend;
    assert_eq!(
        b.rpcs_under_gate.get(),
        0,
        "no relay round trip under the gate"
    );
    // Outside the gate: Bob's contact record (the name merge), his
    // conversation (`create_conversation`'s put-if-absent) and, once, his
    // acceptance record (whether the phone deleted the chat; the cache
    // answers it after that).
    assert_eq!(b.rpcs.get(), 3);
    // Prefetched: msgidx + msg + the `quoteidx` entry of replies waiting for
    // the message, per message, and the account for the last batch. Bob's
    // conversation is not among them: created in this session, the cache
    // knows it already.
    assert_eq!(b.prefetched.get(), 3 * 398 + 1);
    // In groups of 64: batch one 600 keys (10 rounds), batch two 594 (10),
    // the last batch the account (1).
    assert_eq!(crate::store::PREFETCH_IN_FLIGHT, 64);
    assert_eq!(b.prefetch_rounds.get(), 10 + 10 + 1);
    // One commit per batch: 2 full batches and the last.
    assert_eq!(vault.import_commits.get(), 3);
    // Sequential round trips besides the commits: 799 before; now 3
    // single calls and 21 prefetch rounds.
    assert_eq!(b.rpcs.get() + b.prefetch_rounds.get(), 24);

    // A re-import finds everything in the cache already (same session):
    // no prefetch round trip, nothing written.
    b.writes.borrow_mut().clear();
    let again = run(&vault, &f);
    assert_eq!(again, c);
    assert_eq!(b.rpcs_under_gate.get(), 0);
    assert_eq!(b.data_writes(), Vec::<String>::new());
}

/// A read under the gate that fails (an evicted cache entry the vault
/// then cannot answer) comes before any of the batch's writes: nothing of
/// the batch is left buffered for a live commit to flush.
#[test]
fn failed_read_under_the_gate_buffers_nothing_of_the_batch() {
    let backend = Staged::default();
    let vault = TestVault::new(backend.clone()).with_live_commits();
    // Conversations are created with put-if-absent (no `get`); the batch
    // reads Bob's conversation under the gate for unread and `last_ts`.
    *backend.fail_get_prefix.borrow_mut() = Some(b"conv\0".to_vec());
    let f = bob_frames((0..5u64).map(|i| NOW - 1_000 + i));
    let r = run_with(&vault, &f, &mut fresh_state(), NOW, &|_, _| {});
    assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");
    let has = |prefix: &str| {
        backend
            .staged
            .borrow()
            .keys()
            .chain(backend.committed.borrow().keys())
            .any(|k| k.starts_with(prefix.as_bytes()))
    };
    assert!(!has("msgidx\0"));
    assert!(!has("msg/"));
    assert!(!has("media\0"));
    assert_eq!(backend.writes_to("msgidx"), 0);
}

/// An id the archive carries twice within one batch is written once: one
/// message, one `msgidx` entry, one expiry entry (of the first copy), one
/// unread count.
#[test]
fn duplicate_id_within_a_batch_is_written_once() {
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 1_000;
    let dup = |start: u64| {
        let mut ci = chat_item(
            C_BOB,
            R_BOB,
            ts,
            incoming(ts + 1, false),
            proto::chat_item::Item::StandardMessage(text("copy")),
        );
        ci.expire_start_date = Some(start);
        ci.expires_in_ms = Some(DAY_MS);
        item_frame(ci)
    };
    let mut f = bob_frames([]);
    f.push(dup(NOW - 500));
    f.push(dup(NOW - 400));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 2, "both frames counted, as before");
    let stored = block_on(list_messages(&vault.store, &sid(BOB))).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].expires_at, Some(NOW - 500 + DAY_MS), "first copy");
    assert_eq!(vault.backend.writes_to("msgidx"), 1);
    assert_eq!(vault.backend.writes_to(&format!("msg/{}", sid(BOB))), 1);
    assert_eq!(vault.backend.writes_to("expiry"), 1, "no stale timer entry");
    assert_eq!(unread_of(&vault, &sid(BOB)), 1);
}

/// A prefetched entry evicted before the importer gets the gate: it lets
/// the gate go and prefetches again (only the evicted key goes to the
/// vault), so nothing takes a relay round trip under the gate.
#[test]
fn eviction_before_the_gate_is_prefetched_again() {
    let f = bob_frames((0..3u64).map(|i| NOW - 1_000 + i));
    let backend = Staged::default().with_cache();
    let gone = format!("msgidx\0{}.{}", sid(BOB), NOW - 999).into_bytes();
    *backend.evict_after_prefetch.borrow_mut() = (1, vec![gone]);
    let vault = TestVault::new(backend.clone());
    let c = run(&vault, &f);
    assert_eq!(c.messages, 3);
    assert_eq!(backend.rpcs_under_gate.get(), 0);
    // The only (last) batch: 9 keys and the account in one round, then
    // the evicted key again in a second.
    assert_eq!(backend.prefetched.get(), 9 + 1 + 1);
    assert_eq!(backend.prefetch_rounds.get(), 2);
    assert_eq!(ids_of(&vault, &sid(BOB)).len(), 3);
}

/// An entry evicted after the importer took the gate, while it waits for
/// the persist lock (the wait can yield): the evictions are compared again
/// once both locks are held, so it lets both go and prefetches again
/// instead of reading from the vault under the gate.
#[test]
fn eviction_while_waiting_for_the_persist_lock_is_prefetched_again() {
    let f = bob_frames((0..3u64).map(|i| NOW - 1_000 + i));
    let backend = Staged::default().with_cache();
    let gone = format!("msgidx\0{}.{}", sid(BOB), NOW - 999).into_bytes();
    let vault = TestVault::new(backend.clone());
    *vault.evict_at_persist_under_gate.borrow_mut() = (1, vec![gone]);
    let c = run(&vault, &f);
    assert_eq!(c.messages, 3);
    assert_eq!(vault.evict_at_persist_under_gate.borrow().0, 0, "evicted");
    assert_eq!(backend.rpcs_under_gate.get(), 0);
    // 9 keys and the account in one round, then the evicted key again.
    assert_eq!(backend.prefetched.get(), 9 + 1 + 1);
    assert_eq!(backend.prefetch_rounds.get(), 2);
    assert_eq!(ids_of(&vault, &sid(BOB)).len(), 3);
    assert_eq!(unread_of(&vault, &sid(BOB)), 3);
}

/// Evictions that keep coming: after `PREFETCH_TRIES` prefetches the batch
/// goes on and the read asks the vault under the gate (correct, slower).
#[test]
fn endless_evictions_fall_back_to_reads_under_the_gate() {
    let f = bob_frames([NOW - 1_000]);
    let backend = Staged::default().with_cache();
    let gone = format!("msgidx\0{}.{}", sid(BOB), NOW - 1_000).into_bytes();
    *backend.evict_after_prefetch.borrow_mut() = (usize::MAX, vec![gone]);
    let vault = TestVault::new(backend.clone());
    let c = run(&vault, &f);
    assert_eq!(c.messages, 1);
    // The only (last) batch: three prefetches, each followed by the
    // eviction, then the one read under the gate.
    assert_eq!(backend.prefetch_rounds.get(), 3);
    assert_eq!(backend.rpcs_under_gate.get(), 1);
    assert_eq!(ids_of(&vault, &sid(BOB)).len(), 1);
    assert_eq!(unread_of(&vault, &sid(BOB)), 1);
}

// --- Replies, mentions and spoilers (facts 4.12) ---

/// A backup quote of `author` (a recipient id) at `target` with `body`.
pub(crate) fn bquote(target: Option<u64>, author: u64, body: &str) -> proto::Quote {
    proto::Quote {
        target_sent_timestamp: target,
        author_id: author,
        text: Some(proto::Text {
            body: body.into(),
            body_ranges: vec![],
        }),
        ..Default::default()
    }
}

/// An incoming reply from Bob in his chat quoting `quote`.
pub(crate) fn reply_item(ts: u64, quote: proto::Quote, body: &str) -> proto::ChatItem {
    let mut sm = text(body);
    sm.quote = Some(quote);
    chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        proto::chat_item::Item::StandardMessage(sm),
    )
}

fn brange_style(start: u32, length: u32, style: proto::body_range::Style) -> proto::BodyRange {
    proto::BodyRange {
        start,
        length,
        associated_value: Some(proto::body_range::AssociatedValue::Style(style as i32)),
    }
}

fn brange_mention(start: u32, length: u32, aci: &[u8]) -> proto::BodyRange {
    proto::BodyRange {
        start,
        length,
        associated_value: Some(proto::body_range::AssociatedValue::MentionAci(aci.to_vec())),
    }
}

/// A live Bob message stored in his chat (id, index, record, committed).
fn stored_bob(vault: &TestVault, ts: u64, body: &str) -> Message {
    let m = Message {
        id: format!("{}.{ts}", sid(BOB)),
        conv_id: sid(BOB),
        sender: sid(BOB),
        ts,
        body: body.into(),
        outgoing: false,
        status: MessageStatus::Read,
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
    block_on(async {
        vault.store.put("msgidx", &m.id, &m.conv_id).await.unwrap();
        put_message(&vault.store, &m).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    m
}

fn bob_msg(vault: &TestVault, ts: u64) -> Message {
    msg(vault, &sid(BOB), &format!("{}.{ts}", sid(BOB))).unwrap()
}

/// The ids under `quoteidx/<author>.<ts>` (empty if none).
fn quote_idx(vault: &TestVault, author: &str, ts: u64) -> Vec<String> {
    block_on(
        vault
            .store
            .get::<Vec<String>>("quoteidx", &format!("{author}.{ts}")),
    )
    .unwrap()
    .unwrap_or_default()
}

/// A backup reply keeps its quote (facts 4.12): the author is the archive
/// recipient's ACI; an original that is stored in the chat is copied
/// (live receive's `copy_from`); one that is not stored keeps the sender's
/// text, is flagged and indexed; a missing target (Desktop's "not found")
/// keeps the text, is flagged and never indexed; an author the archive
/// cannot name drops the quote and keeps the body.
#[test]
fn imported_reply_keeps_quote() {
    let vault = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    stored_bob(&vault, t, "the original body");
    let mut found = bquote(Some(t), R_BOB, "stale excerpt");
    found.attachments = vec![proto::quote::QuotedAttachment {
        content_type: Some("image/png".into()),
        file_name: Some("x.png".into()),
        thumbnail: None,
    }];
    let mut f = header();
    f.push(item_frame(reply_item(NOW - 900, found, "r found")));
    f.push(item_frame(reply_item(
        NOW - 800,
        bquote(Some(t - 5), R_BOB, "not stored"),
        "r missing",
    )));
    f.push(item_frame(reply_item(
        NOW - 700,
        bquote(None, R_BOB, "no target"),
        "r null",
    )));
    f.push(item_frame(reply_item(
        NOW - 600,
        bquote(Some(t), 999, "stranger"),
        "r no author",
    )));
    f.push(item_frame(reply_item(
        NOW - 500,
        bquote(Some(t), R_SELF, "quotes me"),
        "r self",
    )));
    let c = run(&vault, &f);
    assert_eq!(c.messages, 5);

    let r = bob_msg(&vault, NOW - 900);
    let q = r.quote.unwrap();
    assert_eq!((q.target_ts, q.author.as_str()), (t, sid(BOB).as_str()));
    assert_eq!(q.text, "the original body", "copied from the original");
    assert!(!q.referenced_not_found);
    assert_eq!(q.kind, crate::model::QuoteKind::Normal);
    // No attachment on the original: the quote's own summary stays.
    assert_eq!(q.attachments.len(), 1);
    assert_eq!(q.attachments[0].content_type, "image/png");
    assert_eq!(q.attachments[0].file_name.as_deref(), Some("x.png"));

    let r = bob_msg(&vault, NOW - 800);
    let q = r.quote.unwrap();
    assert_eq!((q.text.as_str(), q.target_ts), ("not stored", t - 5));
    assert!(q.referenced_not_found);
    assert_eq!(quote_idx(&vault, &sid(BOB), t - 5), vec![r.id.clone()]);

    let r = bob_msg(&vault, NOW - 700);
    let q = r.quote.unwrap();
    assert_eq!((q.text.as_str(), q.target_ts), ("no target", 0));
    assert!(q.referenced_not_found);
    assert!(
        ns_keys(&vault, "quoteidx")
            .iter()
            .all(|k| !k.ends_with(".0"))
    );

    let r = bob_msg(&vault, NOW - 600);
    assert!(r.quote.is_none());
    assert_eq!(r.body, "r no author");

    // A quote of one of our messages names us.
    let r = bob_msg(&vault, NOW - 500);
    let q = r.quote.unwrap();
    assert_eq!(q.author, sid(ME));
    assert!(q.referenced_not_found, "nothing of ours is stored");
    assert_eq!(quote_idx(&vault, &sid(ME), t), vec![r.id.clone()]);
    // Only the flagged, absent originals are indexed.
    assert_eq!(ns_keys(&vault, "quoteidx").len(), 2);
}

/// Mentions and spoilers of the body, and of a quote's text, are kept as
/// live receive keeps them: the mention ACI as the canonical service id,
/// other styles too (the views show them), the order of the archive.
#[test]
fn imported_mentions_and_spoilers_kept() {
    use proto::body_range::Style as S;
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 5_000;
    let mut sm = text("hi \u{fffc} secret bold");
    sm.text.as_mut().unwrap().body_ranges = vec![
        brange_mention(3, 1, &CAROL),
        brange_style(5, 6, S::Spoiler),
        brange_style(12, 4, S::Bold),
    ];
    let mut q = bquote(Some(ts - 100), R_BOB, "quoted \u{fffc} hidden");
    q.text.as_mut().unwrap().body_ranges =
        vec![brange_mention(7, 1, &CAROL), brange_style(9, 6, S::Spoiler)];
    sm.quote = Some(q);
    let mut f = header();
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        proto::chat_item::Item::StandardMessage(sm),
    )));
    run(&vault, &f);
    let m = bob_msg(&vault, ts);
    use crate::model::{BodyRange as B, Style};
    assert_eq!(
        m.ranges,
        vec![
            B::Mention {
                start: 3,
                length: 1,
                aci: sid(CAROL)
            },
            B::Style {
                start: 5,
                length: 6,
                style: Style::Spoiler
            },
            B::Style {
                start: 12,
                length: 4,
                style: Style::Bold
            },
        ]
    );
    let q = m.quote.unwrap();
    assert_eq!(
        q.ranges,
        vec![
            B::Mention {
                start: 7,
                length: 1,
                aci: sid(CAROL)
            },
            B::Style {
                start: 9,
                length: 6,
                style: Style::Spoiler
            },
        ]
    );
}

/// The archive's ranges go through the live receive's validation
/// (`parse_ranges`): no value, `NONE` or unknown style, a mention whose ACI
/// is not 16 bytes (or empty) are dropped; at most 250 of each kind are
/// kept, counted **after** the ACI check, in list order; offsets are not
/// checked here (the views do). A body without text keeps no ranges.
#[test]
fn imported_ranges_validated_like_live() {
    use proto::body_range::Style as S;
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 5_000;
    let mut ranges = vec![
        proto::BodyRange {
            start: 0,
            length: 1,
            associated_value: None,
        },
        brange_style(0, 1, S::None),
        proto::BodyRange {
            start: 0,
            length: 1,
            associated_value: Some(proto::body_range::AssociatedValue::Style(99)),
        },
        brange_mention(0, 1, &[1; 15]),
        brange_mention(0, 1, &[]),
        // Far outside the text: kept (no offset check on receive).
        brange_style(1_000_000, 5, S::Spoiler),
    ];
    // 10 bad mentions first must not use up the 250: the cap counts valid
    // ones. Then 251 good ones: the last goes.
    ranges.extend((0..10).map(|i| brange_mention(i, 1, &[2; 17])));
    ranges.extend((0..251).map(|i| brange_mention(i, 1, &BOB)));
    ranges.extend((0..251).map(|i| brange_style(i, 1, S::Spoiler)));
    let mut sm = text(&"\u{fffc}".repeat(300));
    sm.text.as_mut().unwrap().body_ranges = ranges.clone();
    // Attachment-only (no text): no ranges.
    let mut bare = with_attachments("", vec![pointer(None)]);
    if let proto::chat_item::Item::StandardMessage(b) = &mut bare {
        b.text.as_mut().unwrap().body_ranges = ranges;
    }
    let mut f = header();
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        proto::chat_item::Item::StandardMessage(sm),
    )));
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        ts + 1,
        incoming(ts + 2, true),
        bare,
    )));
    run(&vault, &f);
    use crate::model::BodyRange as B;
    let m = bob_msg(&vault, ts);
    let mentions = m
        .ranges
        .iter()
        .filter(|r| matches!(r, B::Mention { .. }))
        .count();
    let spoilers = m
        .ranges
        .iter()
        .filter(|r| {
            matches!(
                r,
                B::Style {
                    style: crate::model::Style::Spoiler,
                    ..
                }
            )
        })
        .count();
    assert_eq!((mentions, spoilers), (250, 250));
    // The far spoiler came first of its kind and stays; the 250th spoiler
    // of the list (index 248 of the 251) is the last kept.
    assert!(m.ranges.contains(&B::Style {
        start: 1_000_000,
        length: 5,
        style: crate::model::Style::Spoiler
    }));
    assert!(!m.ranges.contains(&B::Style {
        start: 249,
        length: 1,
        style: crate::model::Style::Spoiler
    }));
    assert!(
        m.ranges
            .iter()
            .all(|r| !matches!(r, B::Mention { aci, .. } if *aci != sid(BOB)))
    );
    assert!(bob_msg(&vault, ts + 1).ranges.is_empty());
}

/// A quote text over the bound is cut at 2048 bytes as live receive cuts
/// it (`bound_text`): a spoiler running past the cut is clamped to it, so
/// it still hides every kept character; a mention that does not fit goes.
#[test]
fn imported_quote_text_is_bounded_with_ranges_clamped() {
    use proto::body_range::Style as S;
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 5_000;
    // 10,000 characters with a bidi override, two bytes each after the
    // first run of ASCII.
    let long = format!("{}\u{202e}{}", "a".repeat(100), "é".repeat(5_000));
    let mut q = bquote(Some(ts - 100), R_BOB, &long);
    q.text.as_mut().unwrap().body_ranges = vec![
        brange_style(50, 9_000, S::Spoiler),
        brange_mention(1_000, 1, &CAROL),
        brange_mention(5_000, 1, &CAROL),
    ];
    let mut f = header();
    f.push(item_frame(reply_item(ts, q, "r")));
    run(&vault, &f);
    let q = bob_msg(&vault, ts).quote.unwrap();
    assert!(q.text.len() <= crate::model::MAX_QUOTE_TEXT);
    let len = q.text.encode_utf16().count() as u32;
    use crate::model::{BodyRange as B, Style};
    assert!(q.ranges.contains(&B::Style {
        start: 50,
        length: len - 50,
        style: Style::Spoiler
    }));
    let mentions: Vec<_> = q
        .ranges
        .iter()
        .filter(|r| matches!(r, B::Mention { .. }))
        .collect();
    assert_eq!(mentions.len(), 1, "{mentions:?}");
    assert!(matches!(mentions[0], B::Mention { start: 1_000, .. }));
}

/// Deleted originals are never copied from: a stored tombstone, an
/// original the same batch's tombstone wipes (before or after the reply),
/// and a message in another conversation. A reply to a deleted original
/// keeps none of the sender's text either (final wave: the owner's rule;
/// Desktop keeps it), flagged; the reply to the foreign message keeps the
/// sender's text, flagged. None is indexed (the original exists, so that
/// can never change).
#[test]
fn imported_reply_never_copies_a_deleted_or_foreign_original() {
    let vault = TestVault::new(Staged::default());
    let (t_stored_dead, t_wiped_after, t_wiped_before, t_foreign) =
        (NOW - 40_000, NOW - 30_000, NOW - 20_000, NOW - 10_000);
    let mut dead = stored_bob(&vault, t_stored_dead, "x");
    dead.body = String::new();
    dead.deleted = true;
    block_on(async {
        put_message(&vault.store, &dead).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    stored_bob(&vault, t_wiped_after, "secret one");
    stored_bob(&vault, t_wiped_before, "secret two");
    let mut foreign = stored_bob(&vault, t_foreign, "elsewhere");
    block_on(async {
        // Moved to a group conversation.
        foreign.conv_id = "g:ab".into();
        vault
            .store
            .put("msgidx", &foreign.id, &foreign.conv_id)
            .await
            .unwrap();
        vault
            .store
            .delete(&msg_ns(&sid(BOB)), &foreign.id)
            .await
            .unwrap();
        put_message(&vault.store, &foreign).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    let mut f = header();
    let tomb = |ts: u64| item_frame(remote_deleted(ts, incoming(ts + 1, true), R_BOB));
    f.push(item_frame(reply_item(
        NOW - 900,
        bquote(Some(t_stored_dead), R_BOB, "excerpt 0"),
        "r0",
    )));
    // The tombstone comes after the reply in the archive...
    f.push(item_frame(reply_item(
        NOW - 800,
        bquote(Some(t_wiped_after), R_BOB, "excerpt 1"),
        "r1",
    )));
    f.push(tomb(t_wiped_after));
    // ...and before it.
    f.push(tomb(t_wiped_before));
    f.push(item_frame(reply_item(
        NOW - 700,
        bquote(Some(t_wiped_before), R_BOB, "excerpt 2"),
        "r2",
    )));
    f.push(item_frame(reply_item(
        NOW - 600,
        bquote(Some(t_foreign), R_BOB, "excerpt 3"),
        "r3",
    )));
    run(&vault, &f);
    for (i, ts) in [NOW - 900, NOW - 800, NOW - 700, NOW - 600]
        .into_iter()
        .enumerate()
    {
        let q = bob_msg(&vault, ts).quote.unwrap();
        if i < 3 {
            assert_eq!(q.text, "", "reply {i}: nothing of a deleted original");
            assert_eq!(q.kind, crate::model::QuoteKind::Removed, "reply {i}");
        } else {
            assert_eq!(q.text, format!("excerpt {i}"), "reply {i}");
        }
        assert!(q.referenced_not_found, "reply {i}");
    }
    assert!(ns_keys(&vault, "quotedby").is_empty());
    assert!(bob_msg(&vault, t_wiped_after).deleted);
    assert!(bob_msg(&vault, t_wiped_before).deleted);
    assert!(ns_keys(&vault, "quoteidx").is_empty());
}

/// An imported tombstone that wipes a stored reply also drops the reply's
/// `quoteidx` entry (`wipe_to_tombstone` does it); one reply stays indexed.
#[test]
fn imported_tombstone_of_a_flagged_reply_drops_its_index_entry() {
    let vault = TestVault::new(Staged::default());
    let (gone, other) = (NOW - 900, NOW - 800);
    let t = NOW - 10_000;
    let mut f = header();
    f.push(item_frame(reply_item(
        gone,
        bquote(Some(t), R_BOB, "q"),
        "a",
    )));
    f.push(item_frame(reply_item(
        other,
        bquote(Some(t), R_BOB, "q"),
        "b",
    )));
    run(&vault, &f);
    let ids = quote_idx(&vault, &sid(BOB), t);
    assert_eq!(ids.len(), 2);

    let vault2 = TestVault::new(vault.backend.reopen().with_cache());
    let mut f = header();
    f.push(item_frame(remote_deleted(
        gone,
        incoming(gone + 1, true),
        R_BOB,
    )));
    run(&vault2, &f);
    let m = bob_msg(&vault2, gone);
    assert!(m.deleted && m.quote.is_none() && m.ranges.is_empty());
    assert_eq!(
        quote_idx(&vault2, &sid(BOB), t),
        vec![format!("{}.{other}", sid(BOB))]
    );
    assert_eq!(vault2.backend.rpcs_under_gate.get(), 0);
}

/// Two copies of a flagged reply in one batch index it once.
#[test]
fn duplicate_flagged_reply_is_indexed_once() {
    let vault = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    let mut f = header();
    f.push(item_frame(reply_item(
        NOW - 900,
        bquote(Some(t), R_BOB, "q"),
        "a",
    )));
    f.push(item_frame(reply_item(
        NOW - 900,
        bquote(Some(t), R_BOB, "q"),
        "a",
    )));
    run(&vault, &f);
    assert_eq!(quote_idx(&vault, &sid(BOB), t).len(), 1);
}

/// More than 32 flagged replies to one missing original: the first 32 are
/// indexed (live receive's bound), the rest stay flagged unindexed.
#[test]
fn imported_index_is_bounded_per_original() {
    let vault = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    let mut f = header();
    for i in 0..40u64 {
        f.push(item_frame(reply_item(
            NOW - 5_000 + i,
            bquote(Some(t), R_BOB, "q"),
            "a",
        )));
    }
    run(&vault, &f);
    assert_eq!(
        quote_idx(&vault, &sid(BOB), t).len(),
        crate::receive::MAX_QUOTE_REPLIES
    );
}

/// An archive version newer than the stored copy replaces the body and its
/// ranges, and the quote follows an edit's rule (Desktop `handleEditMessage`
/// L194-208, facts 4.2): a version without a quote drops the stored one
/// (and its index entry); a version with one keeps the stored quote as it
/// is (never replaced, never added).
#[test]
fn newer_archive_version_replaces_ranges_and_follows_edit_rule_for_quote() {
    use proto::body_range::Style as S;
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let id = format!("{}.{orig}", sid(BOB));
    let t_old = NOW - 20_000;
    let mut stored = stored_bob(&vault, orig, "stale body");
    stored.ranges = vec![crate::model::BodyRange::Style {
        start: 0,
        length: 5,
        style: crate::model::Style::Spoiler,
    }];
    let quote = crate::model::Quote {
        target_ts: t_old,
        author: sid(BOB),
        text: "old excerpt".into(),
        ranges: vec![],
        attachments: vec![],
        kind: crate::model::QuoteKind::Normal,
        group_id: None,
        referenced_not_found: true,
    };
    stored.quote = Some(quote.clone());
    let reset = |stored: &Message| {
        block_on(async {
            put_message(&vault.store, stored).await.unwrap();
            vault
                .store
                .put(
                    "quoteidx",
                    &format!("{}.{t_old}", sid(BOB)),
                    &vec![stored.id.clone()],
                )
                .await
                .unwrap();
            vault.store.flush().await.unwrap();
        });
    };
    reset(&stored);
    let mut ci = chat_item(
        C_BOB,
        R_BOB,
        latest,
        incoming(NOW - 900, true),
        proto::chat_item::Item::StandardMessage(text("fresh body")),
    );
    if let Some(proto::chat_item::Item::StandardMessage(sm)) = &mut ci.item {
        sm.text.as_mut().unwrap().body_ranges = vec![brange_style(1, 3, S::Spoiler)];
    }
    ci.revisions = vec![chat_item(
        C_BOB,
        R_BOB,
        orig,
        incoming(NOW - 900, true),
        proto::chat_item::Item::StandardMessage(text("first")),
    )];
    let spoiler = vec![crate::model::BodyRange::Style {
        start: 1,
        length: 3,
        style: crate::model::Style::Spoiler,
    }];

    // 1: the newer version has ranges and no quote: the quote and its
    // index entry go.
    let mut f = header();
    f.push(item_frame(ci.clone()));
    run(&vault, &f);
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.body, "fresh body");
    assert_eq!(m.ranges, spoiler);
    assert!(m.quote.is_none());
    assert!(ns_keys(&vault, "quoteidx").is_empty());

    // 2: with a quote (even another one): the stored quote stays, flag and
    // index entry too; the ranges are still the version's.
    reset(&stored);
    let mut with_q = ci.clone();
    if let Some(proto::chat_item::Item::StandardMessage(sm)) = &mut with_q.item {
        sm.quote = Some(bquote(Some(t_old + 7), R_BOB, "another excerpt"));
    }
    let mut f = header();
    f.push(item_frame(with_q.clone()));
    run(&vault, &f);
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.body, "fresh body");
    assert_eq!(m.ranges, spoiler);
    assert_eq!(m.quote, Some(quote));
    assert_eq!(quote_idx(&vault, &sid(BOB), t_old), vec![id.clone()]);
    assert!(quote_idx(&vault, &sid(BOB), t_old + 7).is_empty());

    // 3: a stored copy without a quote does not get the version's.
    stored.quote = None;
    reset(&stored);
    let mut f = header();
    f.push(item_frame(with_q));
    run(&vault, &f);
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.body, "fresh body");
    assert!(m.quote.is_none());
}

/// The quote lookups of a batch are prefetched (the original's chain, the
/// index entries): nothing takes a relay round trip under the gate, in a
/// fresh session over the committed data.
#[test]
fn quote_lookups_are_prefetched() {
    let first = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    stored_bob(&first, t, "original");
    let vault = TestVault::new(first.backend.reopen().with_cache());
    let mut f = header();
    f.push(item_frame(reply_item(
        NOW - 900,
        bquote(Some(t), R_BOB, "q"),
        "found",
    )));
    f.push(item_frame(reply_item(
        NOW - 800,
        bquote(Some(t + 1), R_BOB, "q"),
        "missing",
    )));
    run(&vault, &f);
    assert_eq!(vault.backend.rpcs_under_gate.get(), 0);
    assert_eq!(bob_msg(&vault, NOW - 900).quote.unwrap().text, "original");
    assert_eq!(quote_idx(&vault, &sid(BOB), t + 1).len(), 1);
}

/// A failed read of the original's chain comes before any write of the
/// batch (reads before writes): nothing is left buffered.
#[test]
fn failed_quote_lookup_buffers_nothing_of_the_batch() {
    let backend = Staged::default();
    let vault = TestVault::new(backend.clone()).with_live_commits();
    let t = NOW - 10_000;
    stored_bob(&vault, t, "original");
    let mut f = header();
    f.push(from_bob(NOW - 1_000, "plain"));
    f.push(item_frame(reply_item(
        NOW - 900,
        bquote(Some(t), R_BOB, "q"),
        "r",
    )));
    backend.staged.borrow_mut().clear();
    backend.writes.borrow_mut().clear();
    // The original's record: only a quote lookup reads it.
    *backend.fail_get_prefix.borrow_mut() =
        Some(format!("msg/{}\0{}.{t}", sid(BOB), sid(BOB)).into_bytes());
    let r = run_with(&vault, &f, &mut fresh_state(), NOW, &|_, _| {});
    assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");
    let msgs = backend
        .writes
        .borrow()
        .iter()
        .filter(|k| k.starts_with(b"msg"))
        .count();
    assert_eq!(msgs, 0);
}

/// A backup reaction of recipient `author`.
pub(crate) fn breaction(emoji: &str, author: u64, sent: u64, sort: u64) -> proto::Reaction {
    proto::Reaction {
        emoji: emoji.into(),
        author_id: author,
        sent_timestamp: sent,
        sort_order: sort,
    }
}

/// Incoming text from Bob with `reactions`.
pub(crate) fn bob_with_reactions(ts: u64, reactions: Vec<proto::Reaction>) -> Frame {
    let mut sm = text("reacted to");
    sm.reactions = reactions;
    item_frame(chat_item(
        C_BOB,
        R_BOB,
        ts,
        incoming(ts + 1, true),
        proto::chat_item::Item::StandardMessage(sm),
    ))
}

fn view(m: &Message) -> Vec<(String, String, u64)> {
    m.reactions
        .iter()
        .map(|r| (r.reactor.clone(), r.emoji.clone(), r.sent_ts))
        .collect()
}

/// An archive's reactions are kept (facts 5.6): the author is the recipient
/// the id resolves to, the list is ordered by `sortOrder` ascending (the
/// last is the most recent, as the arrival order of live reactions), ties
/// in archive order; `sentTimestamp` is kept. A revision's carry none.
#[test]
fn imported_reactions_kept_and_ordered() {
    let vault = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    let mut f = header();
    f.push(bob_with_reactions(
        t,
        vec![
            breaction("\u{1f44d}", R_BOB, 300, 30),
            breaction("\u{2764}\u{fe0f}", R_SELF, 100, 10),
        ],
    ));
    // Timestamps as sort orders, and a tie: archive order.
    f.push(bob_with_reactions(
        t + 10,
        vec![
            breaction("\u{1f602}", R_SELF, 4_000, 1_800_000_000_100),
            breaction("\u{1f62e}", R_BOB, 3_000, 1_800_000_000_100),
        ],
    ));
    // An edited message's reactions are the top level's; a revision's go.
    let mut e = chat_item(
        C_BOB,
        R_BOB,
        t + 40,
        incoming(t + 41, true),
        proto::chat_item::Item::StandardMessage({
            let mut sm = text("latest");
            sm.reactions = vec![breaction("\u{1f44d}", R_BOB, 7, 1)];
            sm
        }),
    );
    let mut old = text("original");
    old.reactions = vec![breaction("\u{1f602}", R_SELF, 8, 2)];
    e.revisions = vec![chat_item(
        C_BOB,
        R_BOB,
        t + 30,
        incoming(t + 31, true),
        proto::chat_item::Item::StandardMessage(old),
    )];
    f.push(item_frame(e));
    run(&vault, &f);

    let (bob, me) = (sid(BOB), sid(ME));
    assert_eq!(
        view(&bob_msg(&vault, t)),
        vec![
            (me.clone(), "\u{2764}\u{fe0f}".into(), 100),
            (bob.clone(), "\u{1f44d}".into(), 300),
        ]
    );
    assert_eq!(
        view(&bob_msg(&vault, t + 10)),
        vec![
            (me, "\u{1f602}".into(), 4_000),
            (bob.clone(), "\u{1f62e}".into(), 3_000),
        ],
        "a tie keeps the archive order"
    );
    // The edited message (stored under its original's id).
    let m = bob_msg(&vault, t + 30);
    assert_eq!(view(&m), vec![(bob, "\u{1f44d}".into(), 7)]);
}

/// In a direct chat the import applies live receive's membership rule
/// (facts 5.3, 5.6): only us or the chat's peer may have reacted; a third
/// contact's reaction is dropped (and the message and the rest stay).
#[test]
fn imported_reactions_in_a_direct_chat_only_from_us_or_the_peer() {
    let vault = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    let mut f = header();
    f.push(bob_with_reactions(
        t,
        vec![
            breaction("\u{1f44d}", R_BOB, 300, 30),
            breaction("\u{2764}\u{fe0f}", R_SELF, 100, 10),
            breaction("\u{1f602}", R_CAROL, 200, 20),
        ],
    ));
    run(&vault, &f);
    assert_eq!(
        view(&bob_msg(&vault, t)),
        vec![
            (sid(ME), "\u{2764}\u{fe0f}".into(), 100),
            (sid(BOB), "\u{1f44d}".into(), 300),
        ]
    );
}

/// Each archive reaction goes through live receive's validation (facts
/// 5.6): the emoji must be exactly one of Desktop's table (a bare `❤`, text,
/// an empty string, a skin-tone sequence the table lacks are dropped), the
/// author a contact with an ACI or us (a group, an unknown id, a contact
/// without ACI are dropped), and one reaction per reactor stays: the most
/// recent by `sortOrder` among the valid ones.
#[test]
fn imported_reactions_validated_like_live() {
    let vault = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    let mut f = header();
    f.push(bob_with_reactions(
        t,
        vec![
            breaction("lol", R_BOB, 1, 1),
            breaction("\u{2764}", R_BOB, 2, 2),
            breaction("", R_BOB, 3, 3),
            breaction("\u{1f44d}\u{200f}", R_BOB, 4, 4),
            breaction(&"\u{1f44d}".repeat(100), R_BOB, 5, 5),
            breaction("\u{1f44d}", 999, 6, 6),
            breaction("\u{1f44d}", R_GROUP, 7, 7),
            breaction("\u{1f44d}", R_PNI_ONLY, 8, 8),
            breaction("\u{1f44d}", R_NOTES, 9, 9),
            // Valid: Bob reacted twice; the higher sortOrder stays.
            breaction("\u{1f602}", R_BOB, 20, 12),
            breaction("\u{1f44d}", R_BOB, 10, 11),
            // An invalid later one does not displace the valid earlier one.
            breaction("nope", R_SELF, 30, 14),
            breaction("\u{1f62e}", R_SELF, 25, 13),
        ],
    ));
    run(&vault, &f);
    let m = bob_msg(&vault, t);
    assert_eq!(
        view(&m),
        vec![
            (sid(BOB), "\u{1f602}".into(), 20),
            (sid(ME), "\u{1f62e}".into(), 25)
        ]
    );
}

/// An archive's reactions are bounded as a record: at most `MAX_REACTIONS`
/// of them; as live refuses a new reactor when the list is full, the first
/// by ascending `sortOrder` stay and the newest are dropped.
#[test]
fn imported_reactions_are_bounded() {
    use crate::model::MAX_REACTIONS;
    let vault = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    let mut f = header();
    // One contact per reactor, ids from 100.
    let n = MAX_REACTIONS + 5;
    let mut reactions = vec![];
    for i in 0..n {
        let mut aci = [0u8; 16];
        aci[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
        aci[8] = 0x44;
        f.push(contact(100 + i as u64, aci, proto::Contact::default()));
        reactions.push(breaction(
            "\u{1f44d}",
            100 + i as u64,
            i as u64,
            i as u64 + 1,
        ));
    }
    // In a group: the import has no member list to check (facts 5.6).
    let mut sm = text("reacted to");
    sm.reactions = reactions;
    f.push(item_frame(chat_item(
        C_GROUP,
        R_BOB,
        t,
        incoming(t + 1, true),
        proto::chat_item::Item::StandardMessage(sm),
    )));
    run(&vault, &f);
    let m = msg(
        &vault,
        &group_conversation_id(&GROUP_KEY),
        &format!("{}.{t}", sid(BOB)),
    )
    .unwrap();
    assert_eq!(m.reactions.len(), MAX_REACTIONS);
    assert_eq!(m.reactions[0].sent_ts, 0);
    assert_eq!(
        m.reactions.last().unwrap().sent_ts,
        MAX_REACTIONS as u64 - 1,
        "the five newest went"
    );
}

/// A stored copy's reactions always win (facts 5.6): a newer archive
/// version replaces body and revisions, never the reactions, and an archive
/// reaction the stored copy lacks (one removed live since the archive was
/// made) does not come back. An archive copy that is not newer changes
/// nothing, and writes nothing on a re-import.
#[test]
fn refresh_keeps_or_replaces_reactions_as_desktop() {
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let id = format!("{}.{orig}", sid(BOB));
    let (bob, me) = (sid(BOB), sid(ME));
    let r = |who: &str, e: &str, ts: u64| crate::model::Reaction {
        reactor: who.into(),
        emoji: e.into(),
        sent_ts: ts,
    };
    let mut stored = stored_bob(&vault, orig, "original");
    // Carol's reaction was removed live: the stored list lacks it.
    stored.reactions = vec![r(&me, "\u{1f602}", 100), r(&bob, "\u{1f44d}", 500)];
    block_on(async {
        put_message(&vault.store, &stored).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    let mut item = chat_item(
        C_BOB,
        R_BOB,
        latest,
        incoming(NOW - 900, true),
        proto::chat_item::Item::StandardMessage({
            let mut sm = text("latest revision");
            sm.reactions = vec![
                breaction("\u{2764}\u{fe0f}", R_BOB, 400, 1),
                breaction("\u{1f973}", R_SELF, 900, 2),
                breaction("\u{1f621}", R_CAROL, 300, 3),
            ];
            sm
        }),
    );
    item.revisions = vec![chat_item(
        C_BOB,
        R_BOB,
        orig,
        incoming(NOW - 900, true),
        proto::chat_item::Item::StandardMessage(text("original")),
    )];
    let mut f = header();
    f.push(item_frame(item));
    run(&vault, &f);
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    assert_eq!(m.body, "latest revision");
    assert_eq!(
        view(&m),
        vec![
            (me, "\u{1f602}".into(), 100),
            (bob, "\u{1f44d}".into(), 500)
        ],
        "the stored reactions, untouched; the removed one stays removed"
    );

    // An archive copy that is not newer changes nothing, reactions too.
    let before = msg(&vault, &sid(BOB), &id).unwrap();
    let committed = vault.backend.committed.borrow().clone();
    vault.backend.writes.borrow_mut().clear();
    let mut f = header();
    f.push(bob_with_reactions(
        orig,
        vec![breaction("\u{1f44e}", R_CAROL, 9_999, 9)],
    ));
    run(&vault, &f);
    assert_eq!(msg(&vault, &sid(BOB), &id).unwrap(), before);
    assert_eq!(vault.backend.data_writes(), Vec::<String>::new());
    assert_eq!(*vault.backend.committed.borrow(), committed);
}

/// An archive tombstone over a stored copy that has reactions leaves none
/// behind (facts 5.5, 5.6).
#[test]
fn imported_tombstone_over_a_stored_copy_leaves_no_reactions() {
    let vault = TestVault::new(Staged::default());
    let ts = NOW - 3000;
    let mut stored = stored_bob(&vault, ts, "reacted to");
    stored.reactions = vec![crate::model::Reaction {
        reactor: sid(ME),
        emoji: "\u{1f44d}".into(),
        sent_ts: ts + 5,
    }];
    block_on(async {
        put_message(&vault.store, &stored).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    let mut f = header();
    f.push(item_frame(remote_deleted(
        ts,
        incoming(ts + 1, true),
        R_BOB,
    )));
    run(&vault, &f);
    let m = bob_msg(&vault, ts);
    assert!(m.deleted);
    assert!(m.reactions.is_empty());
}

/// An archive reaction's `sentTimestamp` is clamped to the import's time
/// (Signal server time), so a far-future value cannot block the sync rule
/// of later changes (facts 5.6).
#[test]
fn imported_reaction_timestamp_is_clamped_to_now() {
    let vault = TestVault::new(Staged::default());
    let t = NOW - 10_000;
    let mut f = header();
    f.push(bob_with_reactions(
        t,
        vec![
            breaction("\u{1f44d}", R_BOB, u64::MAX, 1),
            breaction("\u{1f602}", R_SELF, NOW - 5, 2),
        ],
    ));
    run(&vault, &f);
    let got: Vec<u64> = bob_msg(&vault, t)
        .reactions
        .iter()
        .map(|r| r.sent_ts)
        .collect();
    assert_eq!(got, vec![NOW, NOW - 5]);
}

/// Each imported revision keeps its own body ranges, bounded as live
/// receive bounds them (a revision without text has none).
#[test]
fn imported_revisions_keep_their_ranges() {
    use proto::body_range::Style as S;
    let vault = TestVault::new(Staged::default());
    let (orig, latest) = (NOW - 3000, NOW - 1000);
    let mut ci = many_revisions(orig, 2, latest);
    let mut first = text("hi \u{fffc}");
    first.text.as_mut().unwrap().body_ranges = vec![brange_mention(3, 1, &CAROL)];
    ci.revisions[0].item = Some(proto::chat_item::Item::StandardMessage(first));
    let mut second = text("secret");
    // Over the bound: the extra spoilers go, as live receive drops them.
    second.text.as_mut().unwrap().body_ranges =
        (0..300).map(|i| brange_style(i, 1, S::Spoiler)).collect();
    ci.revisions[1].item = Some(proto::chat_item::Item::StandardMessage(second));
    let mut f = header();
    f.push(item_frame(ci));
    run(&vault, &f);
    let id = format!("{}.{orig}", sid(BOB));
    let m = msg(&vault, &sid(BOB), &id).unwrap();
    use crate::model::BodyRange as B;
    assert_eq!(
        m.revisions[0].ranges,
        vec![B::Mention {
            start: 3,
            length: 1,
            aci: sid(CAROL)
        }]
    );
    assert_eq!(m.revisions[1].ranges.len(), crate::model::MAX_RANGES);
}

// --- A chat deleted on our phone (signal-facts 7.3) ---

/// What a synced DELETE leaves of chat `conv`: a live, `cleared` and
/// `wiped` acceptance record (the history is wiped by the receiver).
async fn deleted_on_phone<B: KvBackend + Clone>(store: &EncryptedStore<B>, conv: &str) {
    let mut a = crate::accept::get_acceptance(store, conv)
        .await
        .unwrap()
        .unwrap_or_default();
    a.response = Some(crate::accept::MrrType::Delete);
    a.cleared = true;
    a.wiped = true;
    a.live = true;
    crate::accept::put_acceptance(store, conv, &a)
        .await
        .unwrap();
}

/// Fix I1: the archive's old messages of a chat deleted on the phone are
/// skipped (counted with the expired ones: gone on the phone), so the
/// history the user deleted never comes back; the chat stays hidden and
/// empty.
#[test]
fn import_skips_the_history_of_a_chat_deleted_on_the_phone() {
    let vault = TestVault::new(Staged::default());
    block_on(deleted_on_phone(&vault.store, &sid(BOB)));
    let mut f = header();
    f.push(from_bob(NOW - 3000, "old one"));
    f.push(item_frame(chat_item(
        C_BOB,
        R_SELF,
        NOW - 2000,
        proto::chat_item::DirectionalDetails::Outgoing(Default::default()),
        proto::chat_item::Item::StandardMessage(text("old mine")),
    )));
    f.push(item_frame(chat_item(
        C_BOB,
        R_BOB,
        NOW - 1000,
        incoming(NOW - 900, false),
        proto::chat_item::Item::RemoteDeletedMessage(Default::default()),
    )));
    // Another chat is imported as usual.
    f.push(item_frame(chat_item(
        C_GROUP,
        R_CAROL,
        NOW - 500,
        incoming(NOW - 400, false),
        proto::chat_item::Item::StandardMessage(text("hello group")),
    )));
    let c = run(&vault, &f);
    assert_eq!((c.messages, c.skipped_expired), (1, 3));
    assert!(
        block_on(list_messages(&vault.store, &sid(BOB)))
            .unwrap()
            .is_empty()
    );
    assert!(msgidx(&vault, &format!("{}.{}", sid(BOB), NOW - 3000)).is_none());
    let conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!((conv.last_ts, conv.unread), (0, 0));
    assert!(block_on(crate::accept::is_hidden(&vault.store, &sid(BOB))).unwrap());
    assert_eq!(
        block_on(crate::receive::sent_flag(&vault.store, &sid(BOB))).unwrap(),
        None,
        "no sentin flag from the archive"
    );
    // Only the wipe's mark counts: a `cleared` record without it (not
    // from a wipe in this vault) does not stop the import.
    let vault = TestVault::new(Staged::default());
    block_on(async {
        deleted_on_phone(&vault.store, &sid(BOB)).await;
        let mut a = crate::accept::get_acceptance(&vault.store, &sid(BOB))
            .await
            .unwrap()
            .unwrap();
        a.live = false;
        a.wiped = false;
        crate::accept::put_acceptance(&vault.store, &sid(BOB), &a)
            .await
            .unwrap();
    });
    let mut f = header();
    f.push(from_bob(NOW - 3000, "kept"));
    assert_eq!(run(&vault, &f).messages, 1);
}

/// Fix I1: a DELETE from the phone that lands while the batch holding the
/// chat's messages is staged (before its commit) still wins: the staged
/// messages are not written.
#[test]
fn import_skips_staged_messages_of_a_chat_deleted_mid_batch() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    let first = f.len();
    for i in 0..3u64 {
        f.push(from_bob(NOW - 10_000 + i, "archive copy"));
    }
    // After the three are staged, before the batch is written.
    *vault.cleared_at.borrow_mut() = Some(((first + 3 + 1) as u64, sid(BOB)));
    f.push(item_frame(chat_item(
        C_GROUP,
        R_CAROL,
        NOW - 500,
        incoming(NOW - 400, false),
        proto::chat_item::Item::StandardMessage(text("hello group")),
    )));
    let c = run(&vault, &f);
    // The three staged ones count as skipped, not imported.
    assert_eq!((c.messages, c.skipped_expired), (1, 3));
    assert!(
        block_on(list_messages(&vault.store, &sid(BOB)))
            .unwrap()
            .is_empty()
    );
    assert!(msgidx(&vault, &format!("{}.{}", sid(BOB), NOW - 10_000)).is_none());
    let conv = block_on(get_conversation(&vault.store, &sid(BOB)))
        .unwrap()
        .unwrap();
    assert_eq!((conv.last_ts, conv.unread), (0, 0));
    let group = crate::receive::group_conversation_id(&GROUP_KEY);
    assert_eq!(
        block_on(list_messages(&vault.store, &group)).unwrap().len(),
        1
    );
}

/// Fix M3: listing the conversations asks the vault for their acceptance
/// records (whether each is hidden) in one prefetch round, not one read
/// after the other.
#[test]
fn listed_conversations_prefetch_their_acceptance_records() {
    let first = TestVault::new(Staged::default());
    let ids: Vec<String> = (0..20u8).map(|i| sid([0x40 + i; 16])).collect();
    block_on(async {
        for id in &ids {
            put_conversation(
                &first.store,
                &Conversation {
                    id: id.clone(),
                    kind: ConversationKind::Direct,
                    title: "t".into(),
                    last_ts: 1,
                    unread: 0,
                    auto_keep: false,
                    expire_timer_s: None,
                    expire_timer_version: 0,
                    send_state: None,
                    hidden: None,
                    note_to_self: None,
                    pinned: None,
                },
            )
            .await
            .unwrap();
        }
        deleted_on_phone(&first.store, &ids[3]).await;
        first.store.flush().await.unwrap();
    });
    // A new session over the committed data: an empty cache.
    let vault = TestVault::new(first.backend.reopen().with_cache());
    let listed = block_on(crate::receive::list_titled_conversations(&vault.store, "")).unwrap();
    assert_eq!(listed.len(), 20);
    let hidden: Vec<&str> = listed
        .iter()
        .filter(|c| c.hidden == Some(true))
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(hidden, vec![ids[3].as_str()]);
    // One read per contact record (names), the acceptance records in one
    // round.
    assert_eq!(vault.backend.rpcs.get(), 20);
    assert_eq!(vault.backend.prefetch_rounds.get(), 1);
}

/// Fix round 2 (New-1): a chat deleted on the phone takes nothing from the
/// archive even after a new message (no longer `cleared`) or an ACCEPT
/// (another response): the archive is older than any live DELETE.
#[test]
fn import_skips_a_wiped_chat_after_a_new_message_or_an_accept() {
    for accept in [false, true] {
        let vault = TestVault::new(Staged::default());
        let new_id = format!("{}.{}", sid(BOB), NOW - 100);
        block_on(async {
            deleted_on_phone(&vault.store, &sid(BOB)).await;
            let mut a = crate::accept::get_acceptance(&vault.store, &sid(BOB))
                .await
                .unwrap()
                .unwrap();
            if accept {
                a.response = Some(crate::accept::MrrType::Accept);
            } else {
                // A new message came: the chat is no longer empty.
                a.cleared = false;
            }
            crate::accept::put_acceptance(&vault.store, &sid(BOB), &a)
                .await
                .unwrap();
        });
        let mut f = header();
        f.push(from_bob(NOW - 3000, "old one"));
        f.push(from_bob(NOW - 2000, "old two"));
        if !accept {
            // The new message lands live while the import runs (pauses
            // are 1-based, one per frame).
            *vault.live_at.borrow_mut() = Some((
                f.len() as u64,
                Message {
                    id: new_id.clone(),
                    conv_id: sid(BOB),
                    sender: sid(BOB),
                    ts: NOW - 100,
                    body: "new".into(),
                    outgoing: false,
                    status: MessageStatus::Read,
                    received_ts: NOW - 99,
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
                },
            ));
        }
        let c = run(&vault, &f);
        assert_eq!((c.messages, c.skipped_expired), (0, 2), "accept {accept}");
        let ids: Vec<String> = block_on(list_messages(&vault.store, &sid(BOB)))
            .unwrap()
            .into_iter()
            .map(|m| m.id.clone())
            .collect();
        if accept {
            assert!(ids.is_empty(), "{ids:?}");
        } else {
            assert_eq!(ids, vec![new_id.clone()], "only the new message");
        }
    }
}

// --- Block, profile sharing and visibility (signal-facts 7.7) ---

const DAVE: [u8; 16] = [0x44; 16];
const R_DAVE: u64 = 7;
const R_PHONE: u64 = 8;
const R_GROUP_B: u64 = 9;
const GROUP_B_KEY: [u8; 32] = [0x56; 32];

fn acceptance(vault: &TestVault, key: &str) -> Option<crate::accept::Acceptance> {
    block_on(crate::accept::get_acceptance(&vault.store, key)).unwrap()
}

fn blocked(vault: &TestVault) -> crate::accept::Blocked {
    block_on(crate::accept::load_blocked(&vault.store)).unwrap()
}

/// Our own recipient, then `rest`.
fn with_recipients(rest: Vec<Frame>) -> Vec<Frame> {
    use proto::recipient::Destination;
    let mut f = vec![
        info(),
        recipient(R_SELF, Destination::Self_(proto::Self_::default())),
    ];
    f.extend(rest);
    f
}

fn flagged_group(id: u64, master_key: [u8; 32], g: proto::Group) -> Frame {
    recipient(
        id,
        proto::recipient::Destination::Group(proto::Group {
            master_key: master_key.to_vec(),
            ..g
        }),
    )
}

/// Desktop import.preload.ts L1192-1285: `profileSharing`, `visibility`
/// as the removal stage, `blocked` adds the ACI and the number with
/// `blockedAtTimestamp` (0: unknown). Nothing is marked live, and a second
/// import writes nothing.
#[test]
fn import_applies_contact_blocked_profile_sharing_visibility() {
    use crate::accept::RemovalStage;
    use proto::contact::Visibility;
    let vault = TestVault::new(Staged::default());
    let f = with_recipients(vec![
        contact(
            R_BOB,
            BOB,
            proto::Contact {
                e164: Some(4_930_123_456),
                blocked: true,
                blocked_at_timestamp: 1234,
                profile_sharing: true,
                visibility: Visibility::Hidden as i32,
                ..Default::default()
            },
        ),
        contact(
            R_CAROL,
            CAROL,
            proto::Contact {
                blocked: true,
                visibility: Visibility::HiddenMessageRequest as i32,
                ..Default::default()
            },
        ),
        contact(
            R_DAVE,
            DAVE,
            proto::Contact {
                profile_sharing: true,
                ..Default::default()
            },
        ),
        chat(C_BOB, R_BOB),
    ]);
    run(&vault, &f);
    let bob = acceptance(&vault, &sid(BOB)).unwrap();
    assert!(bob.profile_sharing);
    assert_eq!(bob.removal_stage, Some(RemovalStage::JustNotification));
    assert_eq!(bob.response, None);
    assert!(!bob.live);
    let carol = acceptance(&vault, &sid(CAROL)).unwrap();
    assert!(!carol.profile_sharing);
    assert_eq!(carol.removal_stage, Some(RemovalStage::MessageRequest));
    let dave = acceptance(&vault, &sid(DAVE)).unwrap();
    assert!(dave.profile_sharing && dave.removal_stage.is_none() && !dave.live);
    let b = blocked(&vault);
    assert_eq!(
        b.acis,
        vec![
            (Aci::from_uuid_bytes(BOB), Some(1234)),
            (Aci::from_uuid_bytes(CAROL), None)
        ]
    );
    assert_eq!(b.e164s, vec![("+4930123456".to_owned(), Some(1234))]);
    assert!(b.groups.is_empty() && !b.live);
    // A hidden contact is a message request.
    assert!(
        !block_on(crate::accept::is_accepted(
            &vault.store,
            &sid(ME),
            &sid(BOB),
            ConversationKind::Direct,
            false
        ))
        .unwrap()
    );

    let before = vault.backend.committed.borrow().clone();
    vault.backend.writes.borrow_mut().clear();
    run(&vault, &f);
    assert_eq!(vault.backend.data_writes(), Vec::<String>::new());
    assert_eq!(*vault.backend.committed.borrow(), before);
}

/// Desktop import.preload.ts L1349-1352 and L1465-1471: a whitelisted
/// group has profile sharing and an ACCEPT; a blocked one is blocked by
/// its identifier. The adder the record already has stays.
#[test]
fn import_group_whitelisted_accepts_and_blocked_blocks() {
    let vault = TestVault::new(Staged::default());
    let a_id = group_conversation_id(&GROUP_KEY);
    let b_id = group_conversation_id(&GROUP_B_KEY);
    block_on(crate::accept::set_added_by(
        &vault.store,
        &a_id,
        Some(Aci::from_uuid_bytes(CAROL)),
    ))
    .unwrap();
    let f = with_recipients(vec![
        flagged_group(
            R_GROUP,
            GROUP_KEY,
            proto::Group {
                whitelisted: true,
                ..Default::default()
            },
        ),
        flagged_group(
            R_GROUP_B,
            GROUP_B_KEY,
            proto::Group {
                blocked: true,
                blocked_at_timestamp: 77,
                ..Default::default()
            },
        ),
    ]);
    run(&vault, &f);
    let a = acceptance(&vault, &a_id).unwrap();
    assert_eq!(a.response, Some(crate::accept::MrrType::Accept));
    assert!(a.profile_sharing && !a.live);
    assert_eq!(a.added_by, Some(Aci::from_uuid_bytes(CAROL)));
    assert!(
        block_on(crate::accept::is_accepted(
            &vault.store,
            &sid(ME),
            &a_id,
            ConversationKind::Group,
            false
        ))
        .unwrap()
    );
    assert_eq!(acceptance(&vault, &b_id), None, "no flags but blocked");
    let b = blocked(&vault);
    assert_eq!(
        b.groups,
        vec![(crate::receive::group_identifier(&GROUP_B_KEY), Some(77))]
    );
    assert!(b.acis.is_empty() && !b.live);

    // A newer archive with the group not whitelisted: no ACCEPT any more
    // (Desktop L1350-1352); the adder stays.
    let f = with_recipients(vec![flagged_group(
        R_GROUP,
        GROUP_KEY,
        proto::Group::default(),
    )]);
    run(&vault, &f);
    let a = acceptance(&vault, &a_id).unwrap();
    assert_eq!(a.response, None);
    assert!(!a.profile_sharing);
    assert_eq!(a.added_by, Some(Aci::from_uuid_bytes(CAROL)));
}

/// A PNI- or phone-only contact (no ACI, no chat) that is blocked blocks
/// its number only; no acceptance record.
#[test]
fn blocked_phone_only_contact_blocks_its_number() {
    let vault = TestVault::new(Staged::default());
    let f = with_recipients(vec![
        recipient(
            R_PHONE,
            proto::recipient::Destination::Contact(proto::Contact {
                pni: Some(vec![0x66; 16]),
                e164: Some(491_701_234),
                blocked: true,
                blocked_at_timestamp: 5,
                profile_sharing: true,
                ..Default::default()
            }),
        ),
        // Blocked, without a number: nothing to block.
        recipient(
            R_PNI_ONLY,
            proto::recipient::Destination::Contact(proto::Contact {
                pni: Some(vec![0x67; 16]),
                blocked: true,
                ..Default::default()
            }),
        ),
    ]);
    run(&vault, &f);
    let b = blocked(&vault);
    assert_eq!(b.e164s, vec![("+491701234".to_owned(), Some(5))]);
    assert!(b.acis.is_empty() && b.groups.is_empty() && !b.live);
    assert_eq!(
        ns_keys(&vault, crate::accept::NS_ACCEPT),
        Vec::<String>::new()
    );
}

/// R8: the phone's live data wins. An MRR ACCEPT (no list change, so
/// `Blocked.live` stays false) keeps its record and keeps the contact off
/// the block lists; once a Blocked sync set the lists, the archive adds no
/// entry, but still sets a non-live record's flags.
#[test]
fn live_flags_win_over_import() {
    use crate::accept::{MrrType, ResponseSource, Thread};
    let vault = TestVault::new(Staged::default());
    block_on(async {
        let mut b = crate::accept::load_blocked(&vault.store).await.unwrap();
        let group = Thread::Group {
            group_id: crate::receive::group_identifier(&GROUP_KEY),
            conv_id: Some(group_conversation_id(&GROUP_KEY)),
        };
        for thread in [Thread::Direct(Aci::from_uuid_bytes(BOB)), group] {
            crate::accept::apply_response(
                &vault.store,
                &mut b,
                &thread,
                MrrType::Accept,
                ResponseSource::MrrSync,
                None,
            )
            .await
            .unwrap();
        }
        assert!(!b.live);
        crate::accept::store_blocked(&vault.store, &b)
            .await
            .unwrap();
    });
    let accepted = acceptance(&vault, &sid(BOB)).unwrap();
    assert!(accepted.live);
    let g_id = group_conversation_id(&GROUP_KEY);
    let group_accepted = acceptance(&vault, &g_id).unwrap();
    let f = with_recipients(vec![
        flagged_group(
            R_GROUP,
            GROUP_KEY,
            proto::Group {
                blocked: true,
                ..Default::default()
            },
        ),
        contact(
            R_BOB,
            BOB,
            proto::Contact {
                e164: Some(4_930_123_456),
                blocked: true,
                visibility: proto::contact::Visibility::Hidden as i32,
                ..Default::default()
            },
        ),
        chat(C_BOB, R_BOB),
    ]);
    run(&vault, &f);
    assert_eq!(acceptance(&vault, &sid(BOB)).unwrap(), accepted);
    assert_eq!(acceptance(&vault, &g_id).unwrap(), group_accepted);
    let b = blocked(&vault);
    assert!(b.acis.is_empty() && b.e164s.is_empty(), "Bob not blocked");
    assert!(b.groups.is_empty(), "the group not blocked");
    assert!(
        block_on(crate::accept::is_accepted(
            &vault.store,
            &sid(ME),
            &sid(BOB),
            ConversationKind::Direct,
            false
        ))
        .unwrap()
    );

    // Live lists (a Blocked sync blocked Carol): no entry from the archive.
    let vault = TestVault::new(Staged::default());
    block_on(async {
        let mut b = crate::accept::Blocked::default();
        b.block_aci(Aci::from_uuid_bytes(CAROL), None);
        b.live = true;
        crate::accept::store_blocked(&vault.store, &b)
            .await
            .unwrap();
    });
    let f = with_recipients(vec![
        contact(
            R_DAVE,
            DAVE,
            proto::Contact {
                e164: Some(4_930_999),
                blocked: true,
                profile_sharing: true,
                ..Default::default()
            },
        ),
        flagged_group(
            R_GROUP,
            GROUP_KEY,
            proto::Group {
                blocked: true,
                ..Default::default()
            },
        ),
    ]);
    run(&vault, &f);
    let b = blocked(&vault);
    assert_eq!(b.acis, vec![(Aci::from_uuid_bytes(CAROL), None)]);
    assert!(b.e164s.is_empty() && b.groups.is_empty() && b.live);
    assert!(acceptance(&vault, &sid(DAVE)).unwrap().profile_sharing);
}

/// The storage service applied after the import replaces what the archive
/// set: a blocked, hidden contact and a blocked group, whitelisted in
/// storage, are accepted and unblocked.
#[test]
fn storage_after_import_overrides() {
    use crate::storage_service::records::Remote;
    let vault = TestVault::new(Staged::default());
    let f = with_recipients(vec![
        contact(
            R_BOB,
            BOB,
            proto::Contact {
                blocked: true,
                visibility: proto::contact::Visibility::Hidden as i32,
                ..Default::default()
            },
        ),
        flagged_group(
            R_GROUP,
            GROUP_KEY,
            proto::Group {
                whitelisted: false,
                blocked: true,
                ..Default::default()
            },
        ),
        chat(C_BOB, R_BOB),
        chat(C_GROUP, R_GROUP),
    ]);
    run(&vault, &f);
    let b = blocked(&vault);
    assert_eq!(b.acis.len() + b.groups.len(), 2);
    let g_id = group_conversation_id(&GROUP_KEY);
    block_on(async {
        let mut b = crate::accept::load_blocked(&vault.store).await.unwrap();
        for r in [
            Remote::Contact {
                aci: Aci::from_uuid_bytes(BOB),
                blocked: false,
                whitelisted: true,
                hidden: false,
                blocked_at: None,
            },
            Remote::Group {
                master_key: Zeroizing::new(GROUP_KEY),
                blocked: false,
                whitelisted: true,
                blocked_at: None,
            },
        ] {
            crate::accept::apply_remote(&vault.store, &mut b, &r)
                .await
                .unwrap();
        }
        crate::accept::store_blocked(&vault.store, &b)
            .await
            .unwrap();
    });
    let b = blocked(&vault);
    assert!(b.acis.is_empty() && b.groups.is_empty());
    for (key, kind) in [
        (sid(BOB), ConversationKind::Direct),
        (g_id, ConversationKind::Group),
    ] {
        let a = acceptance(&vault, &key).unwrap();
        assert_eq!(a.response, Some(crate::accept::MrrType::Accept));
        assert!(a.profile_sharing && a.live && a.removal_stage.is_none());
        assert!(
            block_on(crate::accept::is_accepted(
                &vault.store,
                &sid(ME),
                &key,
                kind,
                false
            ))
            .unwrap()
        );
    }
}

/// Recipients without flags write no acceptance record and no block list.
#[test]
fn import_without_flags_writes_no_acceptance_record() {
    let vault = TestVault::new(Staged::default());
    let mut f = header();
    f.push(from_bob(NOW - 1000, "hi"));
    run(&vault, &f);
    assert_eq!(
        ns_keys(&vault, crate::accept::NS_ACCEPT),
        Vec::<String>::new()
    );
    assert!(
        !vault
            .backend
            .writes
            .borrow()
            .iter()
            .any(|k| String::from_utf8_lossy(k).contains("blocked")),
        "no block list"
    );
}

/// The raw bytes stored under `ns`/`key`.
fn raw(vault: &TestVault, ns: &str, key: &str) -> Option<Vec<u8>> {
    block_on(vault.store.get_with(ns, key, |b| Ok(b.to_vec()))).unwrap()
}

/// A record of a version this code does not know.
const UNREADABLE: &[u8] = &[9, 1, 2, 3];

/// An acceptance record that does not decode (perhaps newer, perhaps
/// live) is left alone, and its contact gets no block-list entry.
#[test]
fn import_leaves_an_unreadable_acceptance_record_and_its_blocks() {
    let vault = TestVault::new(Staged::default());
    block_on(
        vault
            .store
            .put_encoded(crate::accept::NS_ACCEPT, &sid(BOB), UNREADABLE),
    )
    .unwrap();
    let f = with_recipients(vec![contact(
        R_BOB,
        BOB,
        proto::Contact {
            e164: Some(4_930_123_456),
            blocked: true,
            profile_sharing: true,
            ..Default::default()
        },
    )]);
    run(&vault, &f);
    assert_eq!(
        raw(&vault, crate::accept::NS_ACCEPT, &sid(BOB)).as_deref(),
        Some(UNREADABLE)
    );
    let b = blocked(&vault);
    assert!(b.acis.is_empty() && b.e164s.is_empty());
}

/// An unreadable block list (perhaps newer, perhaps live) is not replaced
/// by the archive's entries; the acceptance flags still apply.
#[test]
fn import_never_overwrites_an_unreadable_block_list() {
    let vault = TestVault::new(Staged::default());
    block_on(
        vault
            .store
            .put_encoded(crate::client::NS, crate::accept::K_BLOCKED, UNREADABLE),
    )
    .unwrap();
    let f = with_recipients(vec![
        contact(
            R_BOB,
            BOB,
            proto::Contact {
                blocked: true,
                profile_sharing: true,
                ..Default::default()
            },
        ),
        flagged_group(
            R_GROUP,
            GROUP_KEY,
            proto::Group {
                blocked: true,
                ..Default::default()
            },
        ),
        recipient(
            R_PHONE,
            proto::recipient::Destination::Contact(proto::Contact {
                e164: Some(491_701_234),
                blocked: true,
                ..Default::default()
            }),
        ),
    ]);
    run(&vault, &f);
    assert_eq!(
        raw(&vault, crate::client::NS, crate::accept::K_BLOCKED).as_deref(),
        Some(UNREADABLE)
    );
    assert!(acceptance(&vault, &sid(BOB)).unwrap().profile_sharing);
}

/// A live MRR ACCEPT that named the group by its identifier alone (a
/// `gid:` record) before the import: storing the group adopts it first, so
/// the archive's `blocked` neither blocks the group nor changes its record.
#[test]
fn live_accept_by_group_identifier_wins_over_import() {
    use crate::accept::{MrrType, ResponseSource, Thread};
    let vault = TestVault::new(Staged::default());
    let group_id = crate::receive::group_identifier(&GROUP_KEY);
    block_on(async {
        let mut b = crate::accept::Blocked::default();
        let thread = Thread::Group {
            group_id,
            conv_id: None,
        };
        let got = crate::accept::apply_response(
            &vault.store,
            &mut b,
            &thread,
            MrrType::Accept,
            ResponseSource::MrrSync,
            None,
        )
        .await
        .unwrap();
        assert!(got.key.starts_with("gid:"));
        assert!(!b.live);
        crate::accept::store_blocked(&vault.store, &b)
            .await
            .unwrap();
    });
    let f = with_recipients(vec![flagged_group(
        R_GROUP,
        GROUP_KEY,
        proto::Group {
            blocked: true,
            ..Default::default()
        },
    )]);
    run(&vault, &f);
    let g_id = group_conversation_id(&GROUP_KEY);
    let a = acceptance(&vault, &g_id).unwrap();
    assert_eq!(a.response, Some(MrrType::Accept));
    assert!(a.live && a.profile_sharing);
    assert_eq!(ns_keys(&vault, crate::accept::NS_ACCEPT), vec![g_id]);
    assert!(!blocked(&vault).group_blocked(&group_id));
}
