// SPDX-License-Identifier: AGPL-3.0-only

//! The storage service sync through the client (signal-facts §7.5): at the
//! first connection of a session, on `FetchLatest{STORAGE_MANIFEST}` and
//! after a `Keys` sync, debounced and one at a time, against the fake
//! `storage.signal.org` of [`storage_server`]; Desktop's backoff and Keys
//! requests after a decrypt failure.

use super::actions::{Chat, offline};
use super::compose::{msg, put_msg};
use super::*;
use crate::accept::{Acceptance, Blocked, MrrType, NS_ACCEPT, RemovalStage};
use crate::model::{ConversationKind, MessageStatus};
use crate::storage_service::keys::{K_ACCOUNT_KEYS, KeysRecord, StorageKey, master_from_aep};
use crate::storage_service::pinned::{K_PINNED, load_pinned};
use crate::storage_service::proto;
use crate::storage_service::proto::manifest_record::Identifier;
use crate::storage_service::proto::manifest_record::identifier::Type;
use crate::storage_service::proto::storage_record::Record;
use crate::storage_service::sync::{K_STORAGE_STATE, store_version};
use crate::storage_service::tests::len_field;
use crate::storage_service::typing::K_TYPING;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

/// Run `f` on a thread with 8 MiB of stack: the debug build's receive
/// and sync futures need more than the test thread's 2 MiB.
fn on_big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

/// The master key the phone provisions ([`Phone::envelope_for`]).
pub(super) const MASTER: [u8; 32] = [9; 32];
/// The account's key after the phone rotated it.
const OTHER: [u8; 32] = [0x5a; 32];
/// The manifests' `recordIkm`.
const IKM: [u8; 32] = [0x33; 32];
const AEP: &str = "0123456789abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqr";

/// A random ACI that Desktop's `isAciString` accepts (version 4).
fn v4_aci() -> Aci {
    Aci::from(uuid::Builder::from_random_bytes(rand::random()).into_uuid())
}

fn seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    let iv: [u8; 12] = rand::random();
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

/// One record of a published manifest.
pub(super) enum Rec {
    Contact {
        aci: Aci,
        blocked: bool,
        whitelisted: bool,
        hidden: bool,
        blocked_at: u64,
    },
    Group {
        master_key: [u8; 32],
        blocked: bool,
        whitelisted: bool,
    },
    /// A record whose authenticated plaintext does not decode.
    Garbage,
    /// The ACCOUNT record, with this `typingIndicators` and these pins
    /// only.
    Account { typing: bool, pins: Vec<Pin> },
    /// An ACCOUNT identifier whose authenticated plaintext does not
    /// decode.
    GarbageAccount,
    /// An ACCOUNT identifier with this `StorageRecord` plaintext, as it is
    /// (the pin write's fixtures).
    RawAccount(Vec<u8>),
}

/// One pin of [`Rec::Account`].
pub(super) enum Pin {
    Aci(Aci),
    Group([u8; 32]),
    /// An e164-only contact (hand-encoded: the trimmed proto has no e164).
    E164(&'static str),
}

/// The `StorageRecord` plaintext of an ACCOUNT record with `typing` and
/// `pins`.
fn account_plaintext(typing: bool, pins: &[Pin]) -> Vec<u8> {
    use proto::account_record::PinnedConversation;
    use proto::account_record::pinned_conversation::{Contact, Identifier};
    let mut account = proto::AccountRecord {
        typing_indicators: typing,
        ..Default::default()
    }
    .encode_to_vec();
    for p in pins {
        let identifier = match p {
            Pin::Aci(aci) => Identifier::Contact(Contact {
                service_id_binary: uuid::Uuid::from(*aci).into_bytes().to_vec(),
                ..Default::default()
            }),
            Pin::Group(k) => Identifier::GroupMasterKey(k.to_vec()),
            Pin::E164(e) => {
                // pinnedConversations (14) { contact (1) { e164 (2) } }
                account.extend(len_field(14, &len_field(1, &len_field(2, e.as_bytes()))));
                continue;
            }
        };
        account.extend(
            proto::AccountRecord {
                pinned_conversations: vec![PinnedConversation {
                    identifier: Some(identifier),
                }],
                ..Default::default()
            }
            .encode_to_vec(),
        );
    }
    // StorageRecord.account (4).
    len_field(4, &account)
}

fn contact(aci: Aci, blocked: bool, whitelisted: bool, hidden: bool) -> Rec {
    Rec::Contact {
        aci,
        blocked,
        whitelisted,
        hidden,
        blocked_at: 0,
    }
}

/// What [`publish`] put on the fake host, for the secrets test.
pub(super) struct Published {
    plaintexts: Vec<Vec<u8>>,
    sealed: Vec<Vec<u8>>,
    /// The storage id of each record, in order.
    raws: Vec<[u8; 16]>,
}

/// Put the manifest `version` with `recs` on the fake storage host,
/// encrypted under `master` (the records replace all earlier ones).
pub(super) fn publish(w: &World, master: &[u8; 32], version: u64, recs: &[Rec]) -> Published {
    let raws: Vec<[u8; 16]> = recs.iter().map(|_| rand::random()).collect();
    publish_as(w, master, version, recs, &raws)
}

/// [`publish`] with the storage id of each record given (an unchanged
/// record keeps its id).
fn publish_as(
    w: &World,
    master: &[u8; 32],
    version: u64,
    recs: &[Rec],
    raws: &[[u8; 16]],
) -> Published {
    let k = StorageKey::from_master(master);
    let mut ids = vec![];
    let mut items = HashMap::new();
    let mut out = Published {
        plaintexts: vec![],
        sealed: vec![],
        raws: raws.to_vec(),
    };
    for (r, raw) in recs.iter().zip(raws) {
        let raw = *raw;
        let (ty, plain) = match r {
            Rec::Contact {
                aci,
                blocked,
                whitelisted,
                hidden,
                blocked_at,
            } => (
                Type::Contact,
                proto::StorageRecord {
                    record: Some(Record::Contact(proto::ContactRecord {
                        aci_binary: uuid::Uuid::from(*aci).into_bytes().to_vec(),
                        blocked: *blocked,
                        whitelisted: *whitelisted,
                        hidden: *hidden,
                        blocked_at_timestamp: *blocked_at,
                        ..Default::default()
                    })),
                }
                .encode_to_vec(),
            ),
            Rec::Group {
                master_key,
                blocked,
                whitelisted,
            } => (
                Type::Groupv2,
                proto::StorageRecord {
                    record: Some(Record::GroupV2(proto::GroupV2Record {
                        master_key: master_key.to_vec(),
                        blocked: *blocked,
                        whitelisted: *whitelisted,
                        ..Default::default()
                    })),
                }
                .encode_to_vec(),
            ),
            Rec::Garbage => (Type::Contact, vec![0xff; 7]),
            Rec::Account { typing, pins } => (Type::Account, account_plaintext(*typing, pins)),
            Rec::GarbageAccount => (Type::Account, vec![0xff; 7]),
            Rec::RawAccount(plain) => (Type::Account, plain.clone()),
        };
        let value = seal(&k.item_key(&raw, Some(&IKM)), &plain);
        out.plaintexts.push(plain);
        out.sealed.push(value.clone());
        ids.push(Identifier {
            raw: raw.to_vec(),
            r#type: ty as i32,
        });
        items.insert(
            raw.to_vec(),
            proto::StorageItem {
                key: raw.to_vec(),
                value,
            },
        );
    }
    let plain = proto::ManifestRecord {
        version,
        identifiers: ids,
        record_ikm: IKM.to_vec(),
    }
    .encode_to_vec();
    let value = seal(&k.manifest_key(version), &plain);
    out.plaintexts.push(plain);
    out.sealed.push(value.clone());
    *w.storage.manifest.borrow_mut() = Some(proto::StorageManifest { version, value });
    *w.storage.items.borrow_mut() = items;
    out
}

/// A linked client with the fake storage service on.
pub(super) fn storage_chat() -> Chat {
    let c = offline();
    c.e.world.storage.on.set(true);
    c
}

impl Chat {
    /// Connect with a push channel kept open (for envelopes from the
    /// phone); the sync it asks for waits for its debounce.
    fn connect_pushing(&mut self) -> mpsc::UnboundedSender<WebSocketRequestMessage> {
        let (push_tx, push_rx) = mpsc::unbounded();
        *self.e.world.pushes.borrow_mut() = Some(push_rx);
        let (sink, events) = events_sink();
        self.events = events;
        let _done = spawn_run(&self.pool, self.client.connect(sink).unwrap());
        self.pool.run_until_stalled();
        push_timestamp(&push_tx, SERVER_NOW);
        self.pool.run_until_stalled();
        push_tx
    }

    /// Let `ms` pass on the clock.
    fn wait(&mut self, ms: u64) {
        self.e.clock.advance(ms);
        self.pool.run_until_stalled();
    }

    /// The debounce passes: a wanted sync runs.
    pub(super) fn sync(&mut self) {
        self.wait(500);
    }

    fn acceptance(&self, key: &str) -> Option<Acceptance> {
        let store = self.client.store().unwrap();
        futures::executor::block_on(crate::accept::get_acceptance(&store, key)).unwrap()
    }

    pub(super) fn blocked(&self) -> Blocked {
        let store = self.client.store().unwrap();
        futures::executor::block_on(crate::accept::load_blocked(&store)).unwrap()
    }

    fn version(&self) -> Option<u64> {
        let store = self.client.store().unwrap();
        futures::executor::block_on(store.get_with(
            NS,
            K_STORAGE_STATE,
            crate::storage_service::sync::StorageStateRecord::decode,
        ))
        .unwrap()
        .map(|r| r.version())
    }

    /// The stored typing indicators setting (`None`: none read yet).
    pub(super) fn typing(&self) -> Option<bool> {
        let store = self.client.store().unwrap();
        futures::executor::block_on(crate::storage_service::typing::load_typing(&store)).unwrap()
    }

    /// The stored pins (`None`: none read yet).
    fn pinned(&self) -> Option<Vec<String>> {
        let store = self.client.store().unwrap();
        futures::executor::block_on(load_pinned(&store)).unwrap()
    }

    /// The ids of the `conversationUpdated` events from the `from`th on.
    fn updated_since(&self, from: usize) -> Vec<String> {
        self.events.borrow()[from..]
            .iter()
            .filter(|e| e["type"] == "conversationUpdated")
            .map(|e| e["conversation"]["id"].as_str().unwrap().to_owned())
            .collect()
    }

    /// The conversation of the one `conversationUpdated` event for `id`
    /// from the `from`th event on.
    fn update_since(&self, from: usize, id: &str) -> Value {
        let found: Vec<Value> = self.events.borrow()[from..]
            .iter()
            .filter(|e| e["type"] == "conversationUpdated" && e["conversation"]["id"] == id)
            .map(|e| e["conversation"].clone())
            .collect();
        assert_eq!(found.len(), 1, "{found:?}");
        found[0].clone()
    }

    fn keys_record(&self) -> Option<KeysRecord> {
        let store = self.client.store().unwrap();
        futures::executor::block_on(store.get_with(NS, K_ACCOUNT_KEYS, KeysRecord::decode)).unwrap()
    }

    /// `GET /v1/storage/auth` requests so far (one per sync that got past
    /// its key).
    fn syncs(&self) -> usize {
        self.e.world.requests_to("GET", "/v1/storage/auth").len()
    }

    /// Sends to our own devices so far: the Keys requests, here. Each
    /// fetches our own keys (no other device known yet: nothing is put) or,
    /// once our phone wrote to us, goes to it with its session.
    fn own_sends(&self) -> usize {
        let me = self.me();
        let w = &self.e.world;
        w.requests_to("GET", &format!("/v2/keys/{me}/*")).len()
            + w.requests_to("PUT", &format!("/v1/messages/{me}")).len()
    }

    /// Request lines the fake storage host saw.
    fn storage_lines(&self) -> Vec<String> {
        self.e
            .world
            .storage
            .log
            .borrow()
            .iter()
            .map(|(l, _, _)| l.clone())
            .collect()
    }

    /// `content` as a sync message from our phone (`own`), handled and
    /// committed.
    pub(super) fn phone_sends(
        &mut self,
        own: &Alice,
        tx: &mpsc::UnboundedSender<WebSocketRequestMessage>,
        id: u64,
        content: sp::sync_message::Content,
    ) {
        let content = sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(content),
                ..Default::default()
            })),
            ..Default::default()
        };
        let bytes =
            self.pool
                .run_until(own.content_to(&self.e.world, &self.phone, &content, T0 + id));
        tx.unbounded_send(WebSocketRequestMessage {
            verb: Some("PUT".into()),
            path: Some("/api/v1/message".into()),
            body: Some(bytes),
            headers: vec![format!("X-Signal-Timestamp:{}", SERVER_NOW + id)],
            id: Some(id),
        })
        .unwrap();
        self.pool.run_until_stalled();
        assert!(
            self.e.world.acks.borrow().contains(&(id, 200)),
            "acked {id}"
        );
    }

    pub(super) fn own_phone(&mut self) -> Alice {
        self.pool.run_until(Alice::own_phone(&self.phone))
    }
}

pub(super) fn fetch_latest() -> sp::sync_message::Content {
    use sp::sync_message::fetch_latest::Type;
    sp::sync_message::Content::FetchLatest(sp::sync_message::FetchLatest {
        r#type: Some(Type::StorageManifest as i32),
    })
}

fn keys(master: Option<Vec<u8>>, aep: Option<&str>) -> sp::sync_message::Content {
    sp::sync_message::Content::Keys(sp::sync_message::Keys {
        master,
        account_entropy_pool: aep.map(str::to_owned),
        media_root_backup_key: Some(vec![0x77; 32]),
    })
}

fn group_id(master_key: &[u8; 32]) -> String {
    crate::receive::group_conversation_id(master_key)
}

#[test]
fn first_sync_applies_blocked_whitelisted_hidden() {
    on_big_stack(first_sync_applies_blocked_whitelisted_hidden_run);
}

fn first_sync_applies_blocked_whitelisted_hidden_run() {
    let mut c = storage_chat();
    let (a, b, h) = (v4_aci(), v4_aci(), v4_aci());
    let g = [0x44; 32];
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            contact(a, false, true, false),
            Rec::Contact {
                aci: b,
                blocked: true,
                whitelisted: false,
                hidden: false,
                blocked_at: 1234,
            },
            contact(h, false, false, true),
            Rec::Group {
                master_key: g,
                blocked: false,
                whitelisted: true,
            },
        ],
    );
    // A has a chat (it gets an update); the others are not known yet.
    let (a_id, b_id, h_id) = (
        a.service_id_string(),
        b.service_id_string(),
        h.service_id_string(),
    );
    put_msg(
        &mut c.pool,
        &c.client,
        &msg(&a_id, &a_id, T0 - 1000, "hi", false),
        ConversationKind::Direct,
    );
    let _tx = c.connect_pushing();
    assert!(c.storage_lines().is_empty(), "debounced: nothing yet");
    c.wait(499);
    assert!(c.storage_lines().is_empty(), "debounced: nothing yet");
    c.wait(1);
    assert_eq!(
        c.storage_lines(),
        [
            "GET /v1/storage/manifest HTTP/1.1",
            "PUT /v1/storage/read HTTP/1.1"
        ]
    );
    // The storage credentials, never the chat's.
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("{STORAGE_USER}:{STORAGE_PASSWORD}"))
    );
    for (_, head, _) in c.e.world.storage.log.borrow().iter() {
        assert_eq!(header(head, "authorization"), Some(expected.clone()));
    }

    let ra = c.acceptance(&a_id).unwrap();
    assert_eq!(ra.response, Some(MrrType::Accept));
    assert!(ra.profile_sharing && ra.live);
    let rb = c.acceptance(&b_id).unwrap();
    assert_eq!(rb.response, Some(MrrType::Block));
    assert!(!rb.profile_sharing && rb.live);
    let blocked = c.blocked();
    assert_eq!(blocked.acis, vec![(b, Some(1234))]);
    assert!(blocked.live);
    let rh = c.acceptance(&h_id).unwrap();
    assert_eq!(rh.removal_stage, Some(RemovalStage::JustNotification));
    assert_eq!(rh.response, Some(MrrType::Unknown));
    assert!(!rh.profile_sharing && rh.live);
    let rg = c.acceptance(&group_id(&g)).unwrap();
    assert_eq!(rg.response, Some(MrrType::Accept));
    assert!(rg.profile_sharing && rg.live);
    assert_eq!(c.version(), Some(3));
    // Only the chat that exists is reported.
    let updated: Vec<Value> = c
        .events
        .borrow()
        .iter()
        .filter(|e| e["type"] == "conversationUpdated")
        .cloned()
        .collect();
    assert_eq!(updated.len(), 1, "{updated:?}");
    assert_eq!(updated[0]["conversation"]["id"], json!(a_id));
    assert_eq!(c.syncs(), 1);
    c.pool.run_until(c.client.lock());
}

#[test]
fn same_manifest_204_changes_nothing() {
    on_big_stack(same_manifest_204_changes_nothing_run);
}

fn same_manifest_204_changes_nothing_run() {
    let mut c = storage_chat();
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[contact(v4_aci(), false, true, false)],
    );
    let tx = c.connect_pushing();
    c.sync();
    assert_eq!(c.version(), Some(3));
    let own = c.own_phone();
    c.phone_sends(&own, &tx, 1, fetch_latest());
    let ops = c.e.backend.ops.borrow().len();
    let events = c.events.borrow().len();
    c.sync();
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "GET /v1/storage/manifest/version/3 HTTP/1.1"
    );
    assert_eq!(c.syncs(), 2);
    assert_eq!(c.e.backend.ops.borrow().len(), ops, "no write, no commit");
    assert_eq!(c.events.borrow().len(), events);
    c.pool.run_until(c.client.lock());
}

#[test]
fn no_manifest_404_writes_nothing_and_uploads_nothing() {
    on_big_stack(no_manifest_404_writes_nothing_and_uploads_nothing_run);
}

fn no_manifest_404_writes_nothing_and_uploads_nothing_run() {
    let mut c = storage_chat();
    let _tx = c.connect_pushing();
    let ops = c.e.backend.ops.borrow().len();
    c.sync();
    assert_eq!(c.syncs(), 1);
    // Desktop creates and uploads a manifest here; nothing is written to
    // the storage service, and nothing to the vault.
    assert_eq!(c.storage_lines(), ["GET /v1/storage/manifest HTTP/1.1"]);
    assert!(
        c.e.world
            .requests
            .borrow()
            .iter()
            .all(|r| !r.1.starts_with("/v1/storage/") || r.0 == "GET"),
        "no storage write through the chat service"
    );
    assert_eq!(c.e.backend.ops.borrow().len(), ops);
    assert_eq!(c.version(), None);
    c.pool.run_until(c.client.lock());
}

#[test]
fn unknown_contact_flags_kept_by_aci_and_used_on_first_message() {
    on_big_stack(unknown_contact_flags_kept_by_aci_and_used_on_first_message_run);
}

fn unknown_contact_flags_kept_by_aci_and_used_on_first_message_run() {
    let mut c = storage_chat();
    // Bob is whitelisted on the phone, Carol blocked; neither is known
    // here yet. Dave is not in the storage service.
    let bob = v4_aci();
    let bob_id = bob.service_id_string();
    let remote = c.pool.run_until(crate::send::tests::Remote::new(&[1]));
    c.e.world
        .recipients
        .borrow_mut()
        .insert(bob_id.clone(), remote.keys_json(None));
    let carol = c.pool.run_until(Alice::with(
        v4_aci(),
        IdentityKeyPair::generate(&mut SystemRng),
    ));
    let carol_id = carol.aci.service_id_string();
    let dave_id = v4_aci().service_id_string();
    publish(
        &c.e.world,
        &MASTER,
        1,
        &[
            contact(bob, false, true, false),
            contact(carol.aci, true, false, false),
        ],
    );
    let tx = c.connect_pushing();
    c.sync();
    assert!(
        c.pool
            .run_until(crate::receive::get_conversation(
                &c.client.store().unwrap(),
                &bob_id
            ))
            .unwrap()
            .is_none()
    );
    assert!(c.acceptance(&bob_id).unwrap().profile_sharing);

    // Their first messages: Bob's chat is accepted (profile sharing), so
    // reading it sends a receipt; Dave's is a message request.
    for who in [&bob_id, &dave_id] {
        let mut m = msg(who, who, T0 - 1000, "hi", false);
        m.status = MessageStatus::Received;
        put_msg(&mut c.pool, &c.client, &m, ConversationKind::Direct);
        let store = c.client.store().unwrap();
        c.pool.run_until(async {
            let mut conv = crate::receive::get_conversation(&store, who)
                .await
                .unwrap()
                .unwrap();
            conv.unread = 1;
            crate::receive::put_conversation(&store, &conv)
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
        c.pool
            .run_until(c.client.mark_conversation_read(who))
            .unwrap();
        c.pool.run_until_stalled();
    }
    let puts = |sid: &str| {
        c.e.world
            .requests_to("PUT", &format!("/v1/messages/{sid}"))
            .len()
    };
    assert_eq!(puts(&bob_id), 1, "a receipt: accepted");
    assert_eq!(puts(&dave_id), 0, "a message request: none");

    // Carol's first message is dropped: she is blocked.
    let bytes = c
        .pool
        .run_until(carol.message_to(&c.e.world, &c.phone, "hello", T0 + 5));
    tx.unbounded_send(WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some("/api/v1/message".into()),
        body: Some(bytes),
        headers: vec![format!("X-Signal-Timestamp:{}", SERVER_NOW + 5)],
        id: Some(5),
    })
    .unwrap();
    c.pool.run_until_stalled();
    assert!(c.e.world.acks.borrow().contains(&(5, 200)));
    assert!(
        c.pool
            .run_until(crate::receive::get_conversation(
                &c.client.store().unwrap(),
                &carol_id
            ))
            .unwrap()
            .is_none(),
        "dropped"
    );
    c.pool.run_until(c.client.lock());
}

/// Review Focus 1: the phone rotated the account key, so the manifest no
/// longer decrypts. No flag changes; after Desktop's waits a Keys request
/// goes out (none once the backoff is full); the `Keys` sync with the new
/// key makes the next sync apply the flags.
#[test]
fn decrypt_failure_requests_keys_with_backoff_then_recovers() {
    on_big_stack(decrypt_failure_requests_keys_with_backoff_then_recovers_run);
}

fn decrypt_failure_requests_keys_with_backoff_then_recovers_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    let a_id = a.service_id_string();
    publish(&c.e.world, &OTHER, 3, &[contact(a, false, true, false)]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    let base = c.own_sends();
    c.sync();
    assert_eq!(c.syncs(), 1);
    for (n, wait) in [(1, 1_000), (2, 5_000), (3, 30_000)] {
        c.wait(wait - 1);
        assert_eq!(c.own_sends(), base + n - 1, "step {n}: not yet");
        c.wait(1);
        assert_eq!(c.own_sends(), base + n, "step {n}: a Keys request");
        // The phone answers with the key we already have.
        c.phone_sends(&own, &tx, 10 + n as u64, keys(Some(MASTER.to_vec()), None));
        c.sync();
        assert_eq!(c.syncs(), n + 1, "step {n}: synced again");
    }
    // The fourth failure waits 2 min and asks no more (the backoff is full).
    c.wait(120_000);
    c.wait(600_000);
    assert_eq!(c.own_sends(), base + 3);
    assert_eq!(c.syncs(), 4);
    assert_eq!(c.acceptance(&a_id), None, "no flag changed");
    assert_eq!(c.version(), None);
    assert_eq!(c.blocked(), Blocked::default());

    // The new key arrives: the next sync succeeds.
    c.phone_sends(&own, &tx, 20, keys(Some(OTHER.to_vec()), None));
    c.sync();
    assert_eq!(c.syncs(), 5);
    assert_eq!(c.acceptance(&a_id).unwrap().response, Some(MrrType::Accept));
    assert_eq!(c.version(), Some(3));
    c.wait(600_000);
    assert_eq!(c.own_sends(), base + 3, "no request after success");
    c.pool.run_until(c.client.lock());
}

#[test]
fn no_key_resets_backoff_and_requests_keys_once() {
    on_big_stack(no_key_resets_backoff_and_requests_keys_once_run);
}

fn no_key_resets_backoff_and_requests_keys_once_run() {
    let mut c = storage_chat();
    publish(
        &c.e.world,
        &OTHER,
        3,
        &[contact(v4_aci(), false, true, false)],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    let base = c.own_sends();
    c.sync();
    c.wait(1_000);
    assert_eq!(c.own_sends(), base + 1, "after the first failure");
    // Another trigger while the key is dropped: no storage call, one Keys
    // request at once, and the backoff starts over.
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.syncs(), 1, "no key: no storage call");
    assert_eq!(c.own_sends(), base + 2);
    c.wait(600_000);
    assert_eq!(c.own_sends(), base + 2, "once");
    // The phone's answer (still the old key): the wait is 1 s again.
    c.phone_sends(&own, &tx, 2, keys(Some(MASTER.to_vec()), None));
    c.sync();
    assert_eq!(c.syncs(), 2);
    c.wait(999);
    assert_eq!(c.own_sends(), base + 2);
    c.wait(1);
    assert_eq!(c.own_sends(), base + 3, "the backoff was reset");
    c.pool.run_until(c.client.lock());
}

#[test]
fn fetch_latest_storage_manifest_triggers_one_debounced_sync() {
    on_big_stack(fetch_latest_storage_manifest_triggers_one_debounced_sync_run);
}

fn fetch_latest_storage_manifest_triggers_one_debounced_sync_run() {
    let mut c = storage_chat();
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[contact(v4_aci(), false, true, false)],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.syncs(), 1);
    // Another FetchLatest type does nothing.
    c.phone_sends(
        &own,
        &tx,
        1,
        sp::sync_message::Content::FetchLatest(sp::sync_message::FetchLatest {
            r#type: Some(sp::sync_message::fetch_latest::Type::LocalProfile as i32),
        }),
    );
    c.wait(10_000);
    assert_eq!(c.syncs(), 1);
    // Two within 500 ms: one sync, 500 ms after the second.
    c.phone_sends(&own, &tx, 2, fetch_latest());
    c.wait(300);
    c.phone_sends(&own, &tx, 3, fetch_latest());
    c.wait(499);
    assert_eq!(c.syncs(), 1, "debounced");
    c.wait(1);
    assert_eq!(c.syncs(), 2);
    c.wait(10_000);
    assert_eq!(c.syncs(), 2, "one sync");
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "GET /v1/storage/manifest/version/3 HTTP/1.1"
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn keys_sync_with_new_master_resets_version_and_resyncs() {
    on_big_stack(keys_sync_with_new_master_resets_version_and_resyncs_run);
}

fn keys_sync_with_new_master_resets_version_and_resyncs_run() {
    let mut c = storage_chat();
    let (a, b) = (v4_aci(), v4_aci());
    publish(&c.e.world, &MASTER, 3, &[contact(a, false, true, false)]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.version(), Some(3));
    // The phone rotates the key and re-uploads everything as version 4.
    publish(
        &c.e.world,
        &OTHER,
        4,
        &[
            contact(a, false, true, false),
            contact(b, true, false, false),
        ],
    );
    c.phone_sends(&own, &tx, 1, keys(Some(OTHER.to_vec()), None));
    // Stored with the envelope, and the version starts over.
    let rec = c.keys_record().unwrap();
    assert_eq!(
        rec,
        KeysRecord::V1 {
            master_key: Some(OTHER),
            aep: None
        }
    );
    assert_eq!(c.version(), Some(0));
    c.sync();
    assert_eq!(
        c.storage_lines()[2..],
        [
            "GET /v1/storage/manifest HTTP/1.1",
            "PUT /v1/storage/read HTTP/1.1"
        ],
        "the latest manifest, not one after version 3"
    );
    assert_eq!(c.version(), Some(4));
    assert!(c.blocked().sender_blocked(&b, None));

    // The same key again: the version is kept, a sync runs anyway.
    c.phone_sends(&own, &tx, 2, keys(Some(OTHER.to_vec()), None));
    assert_eq!(c.version(), Some(4));
    c.sync();
    assert_eq!(c.syncs(), 3);
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "GET /v1/storage/manifest/version/4 HTTP/1.1"
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn bad_keys_sync_fields_are_ignored() {
    on_big_stack(bad_keys_sync_fields_are_ignored_run);
}

fn bad_keys_sync_fields_are_ignored_run() {
    let mut c = storage_chat();
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    let syncs = c.syncs();
    // A master key that is not 32 bytes: the entropy pool is used.
    c.phone_sends(&own, &tx, 1, keys(Some(vec![1; 31]), Some(AEP)));
    assert_eq!(
        c.keys_record().unwrap(),
        KeysRecord::V1 {
            master_key: None,
            aep: Some(AEP.into())
        }
    );
    c.sync();
    assert_eq!(c.syncs(), syncs + 1);
    // An entropy pool that is not one: the master key is used.
    c.phone_sends(&own, &tx, 2, keys(Some(OTHER.to_vec()), Some("NOT-AN-AEP")));
    assert_eq!(
        c.keys_record().unwrap(),
        KeysRecord::V1 {
            master_key: Some(OTHER),
            aep: None
        }
    );
    c.sync();
    assert_eq!(c.syncs(), syncs + 2);
    // Neither: no key is left (Desktop removes it), and no sync runs (it
    // could only ask the phone again).
    c.phone_sends(&own, &tx, 3, keys(Some(vec![2; 33]), Some(&AEP[1..])));
    assert_eq!(
        c.keys_record().unwrap(),
        KeysRecord::V1 {
            master_key: None,
            aep: None
        }
    );
    c.sync();
    assert_eq!(c.syncs(), syncs + 2);
    assert!(master_from_aep(AEP).is_some());
    c.pool.run_until(c.client.lock());
}

#[test]
fn sync_runs_once_per_session_not_per_reconnect() {
    on_big_stack(sync_runs_once_per_session_not_per_reconnect_run);
}

fn sync_runs_once_per_session_not_per_reconnect_run() {
    let mut c = storage_chat();
    c.e.world.close_on_push_end.set(true);
    let tx = c.connect_pushing();
    c.sync();
    assert_eq!(c.syncs(), 1);
    // The server drops the connection; the client reconnects.
    let (tx2, rx2) = mpsc::unbounded();
    *c.e.world.pushes.borrow_mut() = Some(rx2);
    let opens = c.e.world.opens.borrow().len();
    drop(tx);
    c.pool.run_until_stalled();
    c.wait(1_000);
    assert!(c.e.world.opens.borrow().len() > opens, "reconnected");
    c.wait(10_000);
    assert_eq!(c.syncs(), 1, "not per reconnect");
    drop(tx2);
    // A new session syncs again.
    c.e.world.close_on_push_end.set(false);
    c.relock_and_connect();
    let _tx = c.connect_pushing();
    c.sync();
    assert_eq!(c.syncs(), 2);
    c.pool.run_until(c.client.lock());
}

#[test]
fn credentials_and_keys_never_reach_the_vault_or_events() {
    on_big_stack(credentials_and_keys_never_reach_the_vault_or_events_run);
}

fn credentials_and_keys_never_reach_the_vault_or_events_run() {
    let mut c = storage_chat();
    let (a, b) = (v4_aci(), v4_aci());
    let a_id = a.service_id_string();
    put_msg(
        &mut c.pool,
        &c.client,
        &msg(&a_id, &a_id, T0 - 1000, "hi", false),
        ConversationKind::Direct,
    );
    let published = publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            contact(a, false, true, false),
            contact(b, true, false, false),
        ],
    );
    let _tx = c.connect_pushing();
    let from = c.e.backend.ops.borrow().len();
    c.sync();
    assert_eq!(c.version(), Some(3));

    // What the sync wrote: the two acceptance records, the block lists,
    // the version, the pins (an empty list: the first applied manifest
    // stores it) and the typing setting (off, likewise), nothing else.
    let store = c.client.store().unwrap();
    let allowed = [
        store.physical_key_for_test(NS_ACCEPT, &a_id),
        store.physical_key_for_test(NS_ACCEPT, &b.service_id_string()),
        store.physical_key_for_test(NS, crate::accept::K_BLOCKED),
        store.physical_key_for_test(NS, K_STORAGE_STATE),
        store.physical_key_for_test(NS, K_PINNED),
        store.physical_key_for_test(NS, K_TYPING),
    ];
    let written: Vec<Vec<u8>> = c.e.backend.ops.borrow()[from..]
        .iter()
        .filter(|(op, _)| *op == "put")
        .map(|(_, k)| k.clone())
        .collect();
    assert_eq!(written.len(), 6, "{written:?}");
    assert!(written.iter().all(|k| allowed.contains(k)));
    assert_eq!(c.pinned(), Some(vec![]));
    assert_eq!(c.typing(), Some(false));

    let k = StorageKey::from_master(&MASTER);
    let mut secrets: Vec<Vec<u8>> = vec![
        STORAGE_USER.as_bytes().to_vec(),
        STORAGE_PASSWORD.as_bytes().to_vec(),
        MASTER.to_vec(),
        k.bytes().to_vec(),
        k.manifest_key(3).to_vec(),
        IKM.to_vec(),
    ];
    secrets.extend(published.plaintexts.iter().cloned());
    secrets.extend(published.sealed.iter().cloned());
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    let plain = |ns: &str, key: &str| {
        futures::executor::block_on(store.get_with(ns, key, |v| Ok(v.to_vec())))
            .unwrap()
            .unwrap()
    };
    for (ns, key) in [
        (NS_ACCEPT, a_id.as_str()),
        (NS_ACCEPT, b.service_id_string().as_str()),
        (NS, crate::accept::K_BLOCKED),
        (NS, K_STORAGE_STATE),
        (NS, K_PINNED),
        (NS, K_TYPING),
    ] {
        let v = plain(ns, key);
        for s in &secrets {
            assert!(!contains(&v, s), "{ns}/{key}");
        }
    }
    // The events: no credential, key or record, in any spelling.
    let ev = serde_json::to_string(&*c.events.borrow()).unwrap();
    assert!(ev.contains("conversationUpdated"), "{ev}");
    for s in [&MASTER[..], &k.bytes()[..]] {
        for text in [STANDARD.encode(s), crate::receive::hex(s)] {
            assert!(!ev.contains(&text));
        }
    }
    for s in [STORAGE_USER, STORAGE_PASSWORD] {
        assert!(!ev.contains(s));
    }
    drop(store);
    c.pool.run_until(c.client.lock());
}

#[test]
fn lock_during_sync_applies_nothing() {
    on_big_stack(lock_during_sync_applies_nothing_run);
}

fn lock_during_sync_applies_nothing_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    publish(&c.e.world, &MASTER, 3, &[contact(a, false, true, false)]);
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    let _tx = c.connect_pushing();
    c.sync();
    assert_eq!(c.storage_lines(), ["GET /v1/storage/manifest HTTP/1.1"]);
    // Locked while the manifest is on its way.
    c.pool.run_until(c.client.lock());
    gate.release();
    c.pool.run_until_stalled();
    c.wait(10_000);
    assert_eq!(c.storage_lines().len(), 1, "no record read after the lock");
    let again = c
        .pool
        .run_until(Client::unlock(
            c.e.backend.clone(),
            c.e.factory.clone(),
            c.e.clock.clone(),
            PASS,
        ))
        .unwrap();
    c.client = again;
    assert_eq!(c.acceptance(&a.service_id_string()), None);
    assert_eq!(c.version(), None);
    c.pool.run_until(c.client.lock());
}

/// A record the sync skips (its plaintext does not decode) is no
/// information: the flags it had stay.
#[test]
fn skipped_record_keeps_its_flags() {
    on_big_stack(skipped_record_keeps_its_flags_run);
}

fn skipped_record_keeps_its_flags_run() {
    let mut c = storage_chat();
    let (a, b) = (v4_aci(), v4_aci());
    publish(&c.e.world, &MASTER, 3, &[contact(b, true, false, false)]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert!(c.blocked().sender_blocked(&b, None));
    let before = c.acceptance(&b.service_id_string());
    publish(
        &c.e.world,
        &MASTER,
        4,
        &[contact(a, false, true, false), Rec::Garbage],
    );
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(4));
    assert!(
        c.acceptance(&a.service_id_string())
            .unwrap()
            .profile_sharing
    );
    assert!(c.blocked().sender_blocked(&b, None), "still blocked");
    assert_eq!(c.acceptance(&b.service_id_string()), before);
    c.pool.run_until(c.client.lock());
}

/// A later manifest: a contact neither blocked nor whitelisted is only
/// unblocked (profile sharing off); a contact no longer hidden is
/// restored.
#[test]
fn later_manifest_unblocks_and_restores() {
    on_big_stack(later_manifest_unblocks_and_restores_run);
}

fn later_manifest_unblocks_and_restores_run() {
    let mut c = storage_chat();
    let (b, h) = (v4_aci(), v4_aci());
    let g = [0x45; 32];
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            contact(b, true, false, false),
            contact(h, false, false, true),
            Rec::Group {
                master_key: g,
                blocked: true,
                whitelisted: false,
            },
        ],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert!(c.blocked().sender_blocked(&b, None));
    let gid = crate::receive::group_identifier(&g);
    assert!(c.blocked().group_blocked(&gid));
    publish(
        &c.e.world,
        &MASTER,
        4,
        &[
            contact(b, false, false, false),
            contact(h, false, true, false),
            Rec::Group {
                master_key: g,
                blocked: false,
                whitelisted: false,
            },
        ],
    );
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert!(!c.blocked().sender_blocked(&b, None));
    assert!(!c.blocked().group_blocked(&gid));
    let rb = c.acceptance(&b.service_id_string()).unwrap();
    assert_eq!(rb.response, Some(MrrType::Block), "only unblocked");
    assert!(!rb.profile_sharing);
    let rh = c.acceptance(&h.service_id_string()).unwrap();
    assert_eq!(rh.removal_stage, None);
    assert_eq!(rh.response, Some(MrrType::Accept));
    assert!(rh.profile_sharing);
    c.pool.run_until(c.client.lock());
}

/// Fix round 1 (M1): a `Keys` sync during the backoff's wait recovers at
/// once: the sync with the new key runs after its debounce, not after the
/// wait, and the wait then drops no key and asks for none.
#[test]
fn keys_sync_during_the_wait_recovers_at_once() {
    on_big_stack(keys_sync_during_the_wait_recovers_at_once_run);
}

fn keys_sync_during_the_wait_recovers_at_once_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    publish(&c.e.world, &OTHER, 3, &[contact(a, false, true, false)]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    let base = c.own_sends();
    c.sync();
    c.wait(1_000);
    assert_eq!(c.own_sends(), base + 1);
    // The answer with the old key: the second failure waits 5 s.
    c.phone_sends(&own, &tx, 1, keys(Some(MASTER.to_vec()), None));
    c.sync();
    assert_eq!(c.syncs(), 2);
    // 100 ms into the wait the new key arrives: synced 500 ms later.
    c.wait(100);
    c.phone_sends(&own, &tx, 2, keys(Some(OTHER.to_vec()), None));
    c.sync();
    assert_eq!(c.syncs(), 3, "not after the 5 s wait");
    assert_eq!(c.version(), Some(3));
    assert!(
        c.acceptance(&a.service_id_string())
            .unwrap()
            .profile_sharing
    );
    // The wait is over without a drop or a request: the key still works.
    c.wait(600_000);
    assert_eq!(c.own_sends(), base + 1);
    c.phone_sends(&own, &tx, 3, fetch_latest());
    c.sync();
    assert_eq!(c.syncs(), 4, "a sync with the key, not NoKey");
    assert_eq!(c.own_sends(), base + 1);
    c.pool.run_until(c.client.lock());
}

/// Fix round 1 (M1): a `FetchLatest` during the wait runs its sync with the
/// key (Desktop: the wait is not a sync). A failure again joins the wait
/// in progress: one Keys request, and the backoff advances one step.
#[test]
fn fetch_latest_during_the_wait_sends_no_second_keys_request() {
    on_big_stack(fetch_latest_during_the_wait_sends_no_second_keys_request_run);
}

fn fetch_latest_during_the_wait_sends_no_second_keys_request_run() {
    let mut c = storage_chat();
    publish(
        &c.e.world,
        &OTHER,
        3,
        &[contact(v4_aci(), false, true, false)],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    let base = c.own_sends();
    c.sync();
    assert_eq!(c.syncs(), 1);
    // 100 ms into the 1 s wait.
    c.wait(100);
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.syncs(), 2, "ran during the wait, with the key");
    assert_eq!(c.own_sends(), base, "no request yet");
    c.wait(400);
    assert_eq!(c.own_sends(), base + 1, "the first wait's end: one request");
    c.wait(600_000);
    assert_eq!(c.own_sends(), base + 1, "no second request");
    // The backoff took one step: the next failure waits 5 s.
    c.phone_sends(&own, &tx, 2, keys(Some(MASTER.to_vec()), None));
    c.sync();
    c.wait(4_999);
    assert_eq!(c.own_sends(), base + 1);
    c.wait(1);
    assert_eq!(c.own_sends(), base + 2);
    c.pool.run_until(c.client.lock());
}

/// Fix round 1 (M3): a sync cut off by the connection's end stays wanted
/// and runs on the next connection.
#[test]
fn sync_cut_off_by_connection_end_runs_on_the_next_connection() {
    on_big_stack(sync_cut_off_by_connection_end_runs_on_the_next_connection_run);
}

fn sync_cut_off_by_connection_end_runs_on_the_next_connection_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    publish(&c.e.world, &MASTER, 3, &[contact(a, false, true, false)]);
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.close_on_push_end.set(true);
    let tx = c.connect_pushing();
    c.sync();
    assert_eq!(c.storage_lines(), ["GET /v1/storage/manifest HTTP/1.1"]);
    // The connection ends while the manifest is held.
    let (tx2, rx2) = mpsc::unbounded();
    *c.e.world.pushes.borrow_mut() = Some(rx2);
    drop(tx);
    c.pool.run_until_stalled();
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(c.version(), None, "nothing applied");
    c.wait(1_000);
    c.sync();
    assert_eq!(c.syncs(), 2, "again on the next connection");
    assert_eq!(c.version(), Some(3));
    assert!(
        c.acceptance(&a.service_id_string())
            .unwrap()
            .profile_sharing
    );
    drop(tx2);
    c.pool.run_until(c.client.lock());
}

/// Fix round 1 (M3): a `Keys` sync that changes the effective key while
/// the records are on their way: nothing of the old key's sync is applied.
#[test]
fn nothing_applied_when_the_key_changes_mid_sync() {
    on_big_stack(nothing_applied_when_the_key_changes_mid_sync_run);
}

fn nothing_applied_when_the_key_changes_mid_sync_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    publish(&c.e.world, &MASTER, 3, &[contact(a, false, true, false)]);
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_reads_only.set(true);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert_eq!(
        c.storage_lines(),
        [
            "GET /v1/storage/manifest HTTP/1.1",
            "PUT /v1/storage/read HTTP/1.1"
        ]
    );
    c.phone_sends(&own, &tx, 1, keys(Some(OTHER.to_vec()), None));
    assert_eq!(c.version(), Some(0), "reset by the new key");
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(c.acceptance(&a.service_id_string()), None);
    assert_eq!(c.version(), Some(0));
    c.pool.run_until(c.client.lock());
}

/// Fix round 1 (M3): a failure after the sync staged a write ends the
/// session uncommitted: nothing of it is durable.
#[test]
fn failure_after_staging_ends_the_session_uncommitted() {
    on_big_stack(failure_after_staging_ends_the_session_uncommitted_run);
}

fn failure_after_staging_ends_the_session_uncommitted_run() {
    let mut c = storage_chat();
    let (a, b) = (v4_aci(), v4_aci());
    let (a_id, b_id) = (a.service_id_string(), b.service_id_string());
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            contact(a, false, true, false),
            contact(b, false, true, false),
        ],
    );
    // B's acceptance record cannot be read: A's is staged by then.
    let store = c.client.store().unwrap();
    *c.e.backend.fail_get.borrow_mut() = Some(store.physical_key_for_test(NS_ACCEPT, &b_id));
    drop(store);
    let _tx = c.connect_pushing();
    let flushes = c.e.backend.flushes.get();
    let from = c.e.backend.ops.borrow().len();
    // The committed state (the test backend writes through; the vault keeps
    // staged writes until a commit and drops them when the session ends).
    let committed = c.e.backend.inner.raw_entries();
    let a_key = c
        .client
        .store()
        .unwrap()
        .physical_key_for_test(NS_ACCEPT, &a_id);
    c.sync();
    assert_eq!(c.syncs(), 1);
    assert!(
        c.e.backend.ops.borrow()[from..].contains(&("put", a_key)),
        "A was staged"
    );
    assert_eq!(c.e.backend.flushes.get(), flushes, "no commit");
    assert!(c.client.session().is_err(), "the session ended");
    c.e.backend.fail_get.borrow_mut().take();
    // What the vault keeps of an uncommitted session: its last commit.
    c.pool.run_until(async {
        c.e.backend.inner.clear().await.unwrap();
        for (k, v) in committed {
            c.e.backend.inner.put(&k, &v).await.unwrap();
        }
    });
    let again = c
        .pool
        .run_until(Client::unlock(
            c.e.backend.clone(),
            c.e.factory.clone(),
            c.e.clock.clone(),
            PASS,
        ))
        .unwrap();
    c.client = again;
    assert_eq!(c.acceptance(&a_id), None, "nothing half-applied");
    assert_eq!(c.acceptance(&b_id), None);
    assert_eq!(c.version(), None);
    c.pool.run_until(c.client.lock());
}

/// Final review I1: with the vault client's cache cold (a new vault, a
/// first sync), applying a manifest makes no relay round trip while the
/// commit gate or the persist lock is held: the records' acceptance keys
/// and, only while a number is blocked, their contact records are asked
/// for in one round before the gate; the changed chats' records before
/// the persist lock of the emit. With no number blocked no contact record
/// is asked for at all.
#[test]
fn storage_apply_makes_no_round_trip_under_the_gate() {
    on_big_stack(storage_apply_makes_no_round_trip_under_the_gate_run);
}

fn storage_apply_makes_no_round_trip_under_the_gate_run() {
    for number_blocked in [false, true] {
        let mut c = storage_chat();
        let acis: Vec<Aci> = (0..90).map(|_| v4_aci()).collect();
        let g = [0x46; 32];
        // A third whitelisted, a third plain (only unblocked), a third
        // hidden; one group.
        let mut recs: Vec<Rec> = acis
            .iter()
            .enumerate()
            .map(|(n, a)| contact(*a, false, n % 3 == 0, n % 3 == 2))
            .collect();
        recs.push(Rec::Group {
            master_key: g,
            blocked: false,
            whitelisted: true,
        });
        publish(&c.e.world, &MASTER, 3, &recs);
        // Every fifth contact has a chat (it gets an update).
        for a in acis.iter().step_by(5) {
            let id = a.service_id_string();
            put_msg(
                &mut c.pool,
                &c.client,
                &msg(&id, &id, T0 - 1000, "hi", false),
                ConversationKind::Direct,
            );
        }
        let store = c.client.store().unwrap();
        if number_blocked {
            let mut b = Blocked::default();
            b.block_e164("+4915199999999", None);
            c.pool
                .run_until(crate::accept::store_blocked(&store, &b))
                .unwrap();
            c.pool.run_until(store.flush()).unwrap();
        }
        let _tx = c.connect_pushing();
        let session = Rc::downgrade(&c.client.session().unwrap());
        c.e.backend.cold_cache(Box::new(move || {
            session.upgrade().is_some_and(|s| {
                s.receiver.commit_gate().try_lock().is_none()
                    || s.receiver.persist_lock().try_lock().is_none()
            })
        }));
        c.sync();
        assert_eq!(c.syncs(), 1);
        assert_eq!(c.version(), Some(3), "applied");
        let updated = c
            .events
            .borrow()
            .iter()
            .filter(|e| e["type"] == "conversationUpdated")
            .count();
        assert_eq!(updated, 18);
        let b = &c.e.backend;
        assert_eq!(
            b.rpcs_locked.borrow().len(),
            0,
            "number blocked {number_blocked}: no round trip under the gate or the persist lock"
        );
        // The contacts without a chat: their records are asked for only
        // while a number is blocked.
        let asked = |k: &Vec<u8>| b.gets.borrow().contains(k) || b.prefetched.borrow().contains(k);
        let unseen = acis
            .iter()
            .enumerate()
            .filter(|(n, _)| n % 5 != 0)
            .map(|(_, a)| {
                store.physical_key_for_test(crate::receive::NS_CONTACT, &a.service_id_string())
            })
            .filter(|k| asked(k))
            .count();
        assert_eq!(unseen, if number_blocked { 72 } else { 0 });
        // A few prefetch rounds (64 keys each) in place of 273 single
        // round trips under the locks before (measured on 2de21ab).
        assert!(b.prefetch_rounds.get() <= 6, "{}", b.prefetch_rounds.get());
        drop(store);
        c.pool.run_until(c.client.lock());
    }
}

/// Final re-review N1: Desktop's order is the last writer. A response from
/// our phone by group id for a group not known yet (`gid:`), then a storage
/// sync with other flags for it (`g:`, newer): when the group becomes
/// known, the storage flags stand (the older pending record went with the
/// storage write).
#[test]
fn storage_after_a_pending_group_response_wins_at_adoption() {
    on_big_stack(storage_after_a_pending_group_response_wins_at_adoption_run);
}

fn storage_after_a_pending_group_response_wins_at_adoption_run() {
    use sp::sync_message::message_request_response::Type;
    let mut c = storage_chat();
    let g = [0x47; 32];
    let gid = crate::receive::group_identifier(&g);
    let pending = format!("gid:{}", crate::receive::hex(&gid));
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync(); // the first sync: no manifest yet
    c.phone_sends(
        &own,
        &tx,
        1,
        sp::sync_message::Content::MessageRequestResponse(
            sp::sync_message::MessageRequestResponse {
                group_id: Some(gid.to_vec()),
                r#type: Some(Type::Accept as i32),
                ..Default::default()
            },
        ),
    );
    assert_eq!(
        c.acceptance(&pending).unwrap().response,
        Some(MrrType::Accept)
    );
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Group {
            master_key: g,
            blocked: true,
            whitelisted: false,
        }],
    );
    c.phone_sends(&own, &tx, 2, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(3));
    // The group becomes known (a message, a refresh).
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: None,
                master_key: g,
                state: None,
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
    });
    drop(store);
    let got = c.acceptance(&group_id(&g)).unwrap();
    assert_eq!(
        got.response,
        Some(MrrType::Block),
        "the newer storage flags"
    );
    assert!(!got.profile_sharing);
    assert_eq!(c.acceptance(&pending), None);
    c.pool.run_until(c.client.lock());
}

// ---------------------------------------------------------------------------
// Pinned chats (the ACCOUNT record, signal-facts §7.8)

/// A group chat `g` that exists (its group record and a message).
fn put_group_chat(c: &mut Chat, g: &[u8; 32]) {
    let id = group_id(g);
    put_msg(
        &mut c.pool,
        &c.client,
        &msg(&id, &v4_aci().service_id_string(), T0 - 1000, "hi", false),
        ConversationKind::Group,
    );
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: None,
                master_key: *g,
                state: None,
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
    });
}

/// A direct chat with `aci` that exists (a message).
fn put_direct_chat(c: &mut Chat, aci: Aci) {
    let id = aci.service_id_string();
    put_msg(
        &mut c.pool,
        &c.client,
        &msg(&id, &id, T0 - 1000, "hi", false),
        ConversationKind::Direct,
    );
}

#[test]
fn account_record_pins_are_stored_and_reported() {
    on_big_stack(account_record_pins_are_stored_and_reported_run);
}

fn account_record_pins_are_stored_and_reported_run() {
    let mut c = storage_chat();
    let (a, unknown) = (v4_aci(), v4_aci());
    let me = c.phone.aci;
    let g = [0x48; 32];
    put_direct_chat(&mut c, a);
    put_group_chat(&mut c, &g);
    let flags = || {
        vec![
            contact(a, false, true, false),
            Rec::Group {
                master_key: g,
                blocked: false,
                whitelisted: true,
            },
        ]
    };
    // v2 applies the flags (and stores an empty pin list).
    publish(&c.e.world, &MASTER, 2, &flags());
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.version(), Some(2));
    assert_eq!(c.pinned(), Some(vec![]));
    // v3: the same flags, and the pins.
    let mut recs = flags();
    recs.push(Rec::Account {
        typing: false,
        pins: vec![Pin::Group(g), Pin::Aci(me), Pin::Aci(a), Pin::Aci(unknown)],
    });
    publish(&c.e.world, &MASTER, 3, &recs);
    let from = c.events.borrow().len();
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(3));
    assert_eq!(
        c.pinned(),
        Some(vec![
            group_id(&g),
            me.service_id_string(),
            a.service_id_string(),
            unknown.service_id_string(),
        ])
    );
    // Each pinned chat once, though its flags did not change: the
    // existing ones, and placeholders for our own (Note to Self) and the
    // unknown contact, which have no conversation.
    let mut updated = c.updated_since(from);
    updated.sort();
    let mut want = vec![
        a.service_id_string(),
        group_id(&g),
        me.service_id_string(),
        unknown.service_id_string(),
    ];
    want.sort();
    assert_eq!(updated, want);
    let upd = |id: &str| c.update_since(from, id);
    assert_eq!(upd(&a.service_id_string())["pinned"], 2);
    assert_eq!(upd(&group_id(&g))["pinned"], 0);
    let mine = upd(&me.service_id_string());
    assert_eq!(mine["pinned"], 1);
    assert_eq!(mine["noteToSelf"], true);
    assert_eq!(mine["title"], "Note to Self");
    let theirs = upd(&unknown.service_id_string());
    assert_eq!(theirs["pinned"], 3);
    assert_eq!(theirs["kind"], "direct");
    assert_eq!(theirs["lastTs"], 0);
    assert!(theirs.get("hidden").is_none(), "{theirs}");
    // Placeholders are never stored.
    let store = c.client.store().unwrap();
    for id in [me.service_id_string(), unknown.service_id_string()] {
        assert!(
            c.pool
                .run_until(crate::receive::get_conversation(&store, &id))
                .unwrap()
                .is_none()
        );
    }
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_removed_on_phone_unpins() {
    on_big_stack(pin_removed_on_phone_unpins_run);
}

fn pin_removed_on_phone_unpins_run() {
    let mut c = storage_chat();
    let (a, b) = (v4_aci(), v4_aci());
    put_direct_chat(&mut c, a);
    put_direct_chat(&mut c, b);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: false,
            pins: vec![Pin::Aci(a), Pin::Aci(b)],
        }],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    let (a_id, b_id) = (a.service_id_string(), b.service_id_string());
    assert_eq!(c.pinned(), Some(vec![a_id.clone(), b_id.clone()]));
    publish(
        &c.e.world,
        &MASTER,
        4,
        &[Rec::Account {
            typing: false,
            pins: vec![Pin::Aci(b)],
        }],
    );
    let from = c.events.borrow().len();
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(4));
    assert_eq!(c.pinned(), Some(vec![b_id.clone()]));
    // A is unpinned, B moved from index 1 to 0.
    let mut updated = c.updated_since(from);
    updated.sort();
    let mut want = vec![a_id.clone(), b_id.clone()];
    want.sort();
    assert_eq!(updated, want);
    let a_upd = c.update_since(from, &a_id);
    assert!(a_upd.get("pinned").is_none(), "{a_upd}");
    assert!(
        a_upd.get("hidden").is_none(),
        "a stored chat stays: {a_upd}"
    );
    assert_eq!(c.update_since(from, &b_id)["pinned"], 0);
    c.pool.run_until(c.client.lock());
}

#[test]
fn unpinned_placeholder_is_removed() {
    on_big_stack(unpinned_placeholder_is_removed_run);
}

fn unpinned_placeholder_is_removed_run() {
    let mut c = storage_chat();
    let (cc, a, d) = (v4_aci(), v4_aci(), v4_aci());
    let g = [0x4c; 32];
    put_direct_chat(&mut c, a);
    // D: a stored chat deleted on our phone (hidden while not pinned).
    put_direct_chat(&mut c, d);
    let d_id = d.service_id_string();
    let deleted = Acceptance {
        cleared: true,
        ..Default::default()
    };
    // A known group with no conversation.
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: None,
                master_key: g,
                state: None,
            },
        )
        .await
        .unwrap();
        crate::accept::put_acceptance(&store, &d_id, &deleted)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: false,
            pins: vec![Pin::Aci(cc), Pin::Group(g), Pin::Aci(a), Pin::Aci(d)],
        }],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    let from = c.events.borrow().len();
    c.sync();
    let cc_id = cc.service_id_string();
    let pinned = c.update_since(from, &cc_id);
    assert_eq!(pinned["pinned"], 0);
    assert!(pinned.get("hidden").is_none(), "{pinned}");
    assert_eq!(c.update_since(from, &group_id(&g))["pinned"], 1);
    // Pinned, the hidden chat is listed.
    let d_pinned = c.update_since(from, &d_id);
    assert_eq!(d_pinned["pinned"], 3);
    assert!(d_pinned.get("hidden").is_none(), "{d_pinned}");
    publish(
        &c.e.world,
        &MASTER,
        4,
        &[Rec::Account {
            typing: false,
            pins: vec![],
        }],
    );
    let from = c.events.borrow().len();
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.pinned(), Some(vec![]));
    // The placeholders leave the list; the stored chat stays, unpinned.
    for id in [cc_id.clone(), group_id(&g)] {
        let gone = c.update_since(from, &id);
        assert_eq!(gone["hidden"], true, "{gone}");
        assert!(gone.get("pinned").is_none(), "{gone}");
    }
    let a_upd = c.update_since(from, &a.service_id_string());
    assert!(a_upd.get("hidden").is_none(), "{a_upd}");
    assert!(a_upd.get("pinned").is_none(), "{a_upd}");
    // Unpinned, the chat deleted on the phone leaves the list again; it
    // stays stored.
    let d_gone = c.update_since(from, &d_id);
    assert_eq!(d_gone["hidden"], true, "{d_gone}");
    assert!(d_gone.get("pinned").is_none(), "{d_gone}");
    assert!(
        c.pool
            .run_until(crate::receive::get_conversation(&store, &d_id))
            .unwrap()
            .is_some()
    );
    // Nothing of them was ever stored.
    for id in [cc_id, group_id(&g)] {
        assert!(
            c.pool
                .run_until(crate::receive::get_conversation(&store, &id))
                .unwrap()
                .is_none()
        );
        assert!(c.acceptance(&id).is_none());
    }
    c.pool.run_until(c.client.lock());
}

#[test]
fn manifest_without_account_keeps_pins() {
    on_big_stack(manifest_without_account_keeps_pins_run);
}

fn manifest_without_account_keeps_pins_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    put_direct_chat(&mut c, a);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: true,
            pins: vec![Pin::Aci(a)],
        }],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    let a_id = a.service_id_string();
    assert_eq!(c.pinned(), Some(vec![a_id.clone()]));
    assert_eq!(c.typing(), Some(true));
    publish(
        &c.e.world,
        &MASTER,
        4,
        &[contact(v4_aci(), false, true, false)],
    );
    let from = c.events.borrow().len();
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(4));
    assert_eq!(c.pinned(), Some(vec![a_id.clone()]));
    assert_eq!(c.typing(), Some(true), "the setting stays too");
    assert!(!c.updated_since(from).contains(&a_id));
    c.pool.run_until(c.client.lock());
}

#[test]
fn undecodable_account_record_keeps_pins() {
    on_big_stack(undecodable_account_record_keeps_pins_run);
}

fn undecodable_account_record_keeps_pins_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: false,
            pins: vec![Pin::Aci(a)],
        }],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    let a_id = a.service_id_string();
    assert_eq!(c.pinned(), Some(vec![a_id.clone()]));
    publish(&c.e.world, &MASTER, 4, &[Rec::GarbageAccount]);
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    // Done: the version moved on, the pins stayed.
    assert_eq!(c.version(), Some(4));
    assert_eq!(c.pinned(), Some(vec![a_id]));
    c.pool.run_until(c.client.lock());
}

#[test]
fn existing_install_reads_the_account_record_once() {
    on_big_stack(existing_install_reads_the_account_record_once_run);
}

fn existing_install_reads_the_account_record_once_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    let a_id = a.service_id_string();
    // An install that synced version 3 before pins were read, whose
    // record of A changed since.
    let local = Acceptance {
        response: Some(MrrType::Block),
        live: true,
        ..Default::default()
    };
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        store_version(&store, 3).await.unwrap();
        crate::accept::put_acceptance(&store, &a_id, &local)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    drop(store);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            contact(a, false, true, false),
            Rec::Account {
                typing: false,
                pins: vec![Pin::Aci(a)],
            },
        ],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    // The latest manifest (not one after 3), then only its ACCOUNT record.
    assert_eq!(
        c.storage_lines(),
        [
            "GET /v1/storage/manifest HTTP/1.1",
            "PUT /v1/storage/read HTTP/1.1"
        ]
    );
    let body = c.e.world.storage.log.borrow()[1].2.clone();
    let op = proto::ReadOperation::decode(&body[..]).unwrap();
    assert_eq!(op.read_key.len(), 1);
    assert_eq!(c.pinned(), Some(vec![a_id.clone()]));
    // Flags not re-applied, the version not lowered.
    assert_eq!(c.acceptance(&a_id), Some(local));
    assert_eq!(c.version(), Some(3));
    // Once: the next sync asks for a manifest after 3 again.
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "GET /v1/storage/manifest/version/3 HTTP/1.1"
    );
    assert_eq!(c.storage_lines().len(), 3);
    c.pool.run_until(c.client.lock());
}

#[test]
fn pinned_keys_never_reach_the_vault_or_events() {
    on_big_stack(pinned_keys_never_reach_the_vault_or_events_run);
}

fn pinned_keys_never_reach_the_vault_or_events_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    let g = [0x49; 32];
    const E164: &str = "+4930123456";
    put_group_chat(&mut c, &g);
    let published = publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: false,
            pins: vec![Pin::Group(g), Pin::E164(E164), Pin::Aci(a)],
        }],
    );
    let _tx = c.connect_pushing();
    let from = c.e.backend.ops.borrow().len();
    c.sync();
    assert_eq!(c.version(), Some(3));
    assert_eq!(c.pinned(), Some(vec![group_id(&g), a.service_id_string()]));

    // What the sync wrote: the version, the pins and the typing setting,
    // nothing else.
    let store = c.client.store().unwrap();
    let allowed = [
        store.physical_key_for_test(NS, K_STORAGE_STATE),
        store.physical_key_for_test(NS, K_PINNED),
        store.physical_key_for_test(NS, K_TYPING),
    ];
    let written: Vec<Vec<u8>> = c.e.backend.ops.borrow()[from..]
        .iter()
        .filter(|(op, _)| *op == "put")
        .map(|(_, k)| k.clone())
        .collect();
    assert_eq!(written.len(), 3, "{written:?}");
    assert!(written.iter().all(|k| allowed.contains(k)));

    let (b64, hexed) = (STANDARD.encode(g), crate::receive::hex(&g));
    let mut secrets: Vec<Vec<u8>> = vec![
        g.to_vec(),
        E164.as_bytes().to_vec(),
        b64.clone().into_bytes(),
        hexed.clone().into_bytes(),
    ];
    secrets.extend(published.plaintexts.iter().cloned());
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for key in [K_STORAGE_STATE, K_PINNED, K_TYPING] {
        let v = futures::executor::block_on(store.get_with(NS, key, |v| Ok(v.to_vec())))
            .unwrap()
            .unwrap();
        for s in &secrets {
            assert!(!contains(&v, s), "{key}");
        }
    }
    // The events: the group's update, without its key or the number.
    let ev = serde_json::to_string(&*c.events.borrow()).unwrap();
    assert!(ev.contains("conversationUpdated"), "{ev}");
    for s in [E164, b64.as_str(), hexed.as_str()] {
        assert!(!ev.contains(s), "{ev}");
    }
    drop(store);
    c.pool.run_until(c.client.lock());
}

#[test]
fn pinned_group_known_only_from_storage_gets_a_row() {
    on_big_stack(pinned_group_known_only_from_storage_gets_a_row_run);
}

/// Desktop stores every GroupV2Record's group (`mergeGroupV2Record` →
/// `getGroupV2Conversation` → `ensureGroup`, storageRecordOps.preload.ts
/// L1386-1431), so a group pinned on the phone always has a row. Here a
/// pinned group whose GroupV2Record the sync read gets its group record
/// (key only, as a first group message stores it) and a placeholder row,
/// in the same sync or in a later one that brings the record. An unpinned
/// group's record is not stored. No conversation is stored.
fn pinned_group_known_only_from_storage_gets_a_row_run() {
    let mut c = storage_chat();
    let (g, h, late) = ([0x61; 32], [0x62; 32], [0x63; 32]);
    let group = |k: [u8; 32]| Rec::Group {
        master_key: k,
        blocked: false,
        whitelisted: true,
    };
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            group(g),
            group(h),
            Rec::Account {
                typing: false,
                pins: vec![Pin::Group(g), Pin::Group(late)],
            },
        ],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    let from = c.events.borrow().len();
    c.sync();
    assert_eq!(c.version(), Some(3));
    let store = c.client.store().unwrap();
    let group_of = |c: &mut Chat, k: &[u8; 32]| {
        c.pool
            .run_until(crate::receive::get_group(&store, &group_id(k)))
            .unwrap()
    };
    let stored = group_of(&mut c, &g).expect("the pinned group is stored");
    assert_eq!(stored.master_key, g);
    assert_eq!(stored.title, None);
    assert!(stored.state.is_none(), "fetched when opened");
    assert!(group_of(&mut c, &h).is_none(), "not pinned: not stored");
    assert!(group_of(&mut c, &late).is_none(), "no record yet");
    let row = c.update_since(from, &group_id(&g));
    assert_eq!(row["kind"], "group");
    assert_eq!(row["pinned"], 0);
    assert_eq!(row["sendState"], "loading");
    assert_eq!(row["lastTs"], 0);
    assert!(
        !c.updated_since(from).contains(&group_id(&late)),
        "no group record: no row"
    );
    let rows: Vec<Value> =
        serde_json::from_str(&c.pool.run_until(c.client.conversations()).unwrap()).unwrap();
    let ids: Vec<&str> = rows.iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, vec![group_id(&g).as_str()]);
    // v4 brings the late group's record; its pin is unchanged.
    publish(
        &c.e.world,
        &MASTER,
        4,
        &[
            group(g),
            group(h),
            group(late),
            Rec::Account {
                typing: false,
                pins: vec![Pin::Group(g), Pin::Group(late)],
            },
        ],
    );
    let from = c.events.borrow().len();
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(4));
    assert!(group_of(&mut c, &late).is_some());
    assert_eq!(c.update_since(from, &group_id(&late))["pinned"], 1);
    for k in [g, h, late] {
        assert!(
            c.pool
                .run_until(crate::receive::get_conversation(&store, &group_id(&k)))
                .unwrap()
                .is_none()
        );
    }
    drop(store);
    c.pool.run_until(c.client.lock());
}

#[test]
fn blocked_pinned_chats_are_listed() {
    on_big_stack(blocked_pinned_chats_are_listed_run);
}

/// Desktop's left pane lists a pinned chat whatever its state, blocked
/// included (`_getLeftPaneLists`, conversations.dom.ts L448-514, filters
/// nothing on `isBlocked`; blocking does not unpin,
/// models/conversations.preload.ts `block` L1012): a blocked pinned
/// contact, with a chat or without one, and a blocked pinned group are
/// listed pinned and not hidden.
fn blocked_pinned_chats_are_listed_run() {
    let mut c = storage_chat();
    let (a, p) = (v4_aci(), v4_aci());
    let g = [0x64; 32];
    put_direct_chat(&mut c, a);
    put_group_chat(&mut c, &g);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            contact(a, true, false, false),
            contact(p, true, false, false),
            Rec::Group {
                master_key: g,
                blocked: true,
                whitelisted: false,
            },
            Rec::Account {
                typing: false,
                pins: vec![Pin::Aci(a), Pin::Aci(p), Pin::Group(g)],
            },
        ],
    );
    let _tx = c.connect_pushing();
    let from = c.events.borrow().len();
    c.sync();
    let blocked = c.blocked();
    assert!(blocked.sender_blocked(&a, None));
    assert!(blocked.sender_blocked(&p, None));
    let ids = [a.service_id_string(), p.service_id_string(), group_id(&g)];
    for (i, id) in ids.iter().enumerate() {
        let u = c.update_since(from, id);
        assert_eq!(u["pinned"], i, "{u}");
        assert!(u.get("hidden").is_none(), "{u}");
    }
    let rows: Vec<Value> =
        serde_json::from_str(&c.pool.run_until(c.client.conversations()).unwrap()).unwrap();
    for (i, id) in ids.iter().enumerate() {
        let row = rows.iter().find(|r| r["id"] == *id).expect("listed");
        assert_eq!(row["pinned"], i, "{row}");
        assert!(row.get("hidden").is_none(), "{row}");
    }
    c.pool.run_until(c.client.lock());
}

#[test]
fn learned_group_writes_only_its_record_and_no_key_reaches_events() {
    on_big_stack(learned_group_writes_only_its_record_and_no_key_reaches_events_run);
}

/// The one storage sync path that writes a master key (a pinned group
/// learned from its GroupV2Record, signal-facts §7.8) writes exactly the
/// version, the pins, `group/<id>` and `groupidx/<hex>`, and deletes
/// nothing; no event carries the key (raw, hex or base64).
fn learned_group_writes_only_its_record_and_no_key_reaches_events_run() {
    let mut c = storage_chat();
    let g = [0x65; 32];
    let rec = || Rec::Group {
        master_key: g,
        blocked: false,
        whitelisted: false,
    };
    // v2: the group's flags only (its acceptance record, live), not pinned:
    // no group record. Not whitelisted: an unchanged record is not written
    // again (an ACCEPT is re-applied each sync).
    publish(&c.e.world, &MASTER, 2, &[rec()]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.version(), Some(2));
    let store = c.client.store().unwrap();
    assert!(
        c.pool
            .run_until(crate::receive::get_group(&store, &group_id(&g)))
            .unwrap()
            .is_none()
    );
    // v3: the same flags, now pinned: the group is learned.
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            rec(),
            Rec::Account {
                typing: false,
                pins: vec![Pin::Group(g)],
            },
        ],
    );
    let ev_from = c.events.borrow().len();
    c.phone_sends(&own, &tx, 1, fetch_latest());
    // From here on: what the sync writes (the envelope above is handled).
    let ops_from = c.e.backend.ops.borrow().len();
    c.sync();
    assert_eq!(c.version(), Some(3));
    assert_eq!(c.pinned(), Some(vec![group_id(&g)]));
    let gidx = crate::receive::hex(&crate::receive::group_identifier(&g));
    let mut allowed = vec![
        store.physical_key_for_test(NS, K_STORAGE_STATE),
        store.physical_key_for_test(NS, K_PINNED),
        store.physical_key_for_test(crate::receive::NS_GROUP, &group_id(&g)),
        store.physical_key_for_test(crate::receive::NS_GROUPIDX, &gidx),
    ];
    let ops = c.e.backend.ops.borrow()[ops_from..].to_vec();
    assert!(ops.iter().all(|(op, _)| *op != "delete"), "{ops:?}");
    let mut written: Vec<Vec<u8>> = ops
        .iter()
        .filter(|(op, _)| *op == "put")
        .map(|(_, k)| k.clone())
        .collect();
    written.sort();
    allowed.sort();
    assert_eq!(written, allowed);
    // The events of that sync: the group's row, without its key.
    let ev = serde_json::to_string(&c.events.borrow()[ev_from..]).unwrap();
    assert!(ev.contains(&group_id(&g)), "{ev}");
    let (b64, hexed) = (STANDARD.encode(g), crate::receive::hex(&g));
    for s in [b64.as_str(), hexed.as_str()] {
        assert!(!ev.contains(s), "{ev}");
    }
    assert!(!ev.as_bytes().windows(g.len()).any(|w| w == g));
    drop(store);
    c.pool.run_until(c.client.lock());
}

// ---- The typing indicators setting (signal-facts §11.3) ----

/// The `Configuration` sync of our phone with `typingIndicators`.
pub(super) fn configuration(typing: Option<bool>) -> sp::sync_message::Content {
    sp::sync_message::Content::Configuration(sp::sync_message::Configuration {
        typing_indicators: typing,
        ..Default::default()
    })
}

/// The physical keys put in each commit of the test backend, from its
/// `from`th op on (the last entry: puts not committed yet).
fn commits_since(c: &Chat, from: usize) -> Vec<Vec<Vec<u8>>> {
    let mut out = vec![vec![]];
    for (op, k) in &c.e.backend.ops.borrow()[from..] {
        match *op {
            "put" => out.last_mut().unwrap().push(k.clone()),
            "flush" => out.push(vec![]),
            _ => {}
        }
    }
    out
}

#[test]
fn account_record_typing_setting_is_stored() {
    on_big_stack(account_record_typing_setting_is_stored_run);
}

fn account_record_typing_setting_is_stored_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    put_direct_chat(&mut c, a);
    assert_eq!(c.typing(), None);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: true,
            pins: vec![Pin::Aci(a)],
        }],
    );
    let _tx = c.connect_pushing();
    let from = c.e.backend.ops.borrow().len();
    c.sync();
    assert_eq!(c.typing(), Some(true));
    assert_eq!(c.pinned(), Some(vec![a.service_id_string()]));
    assert_eq!(c.version(), Some(3));
    // In the one commit that holds the pins and the version.
    let store = c.client.store().unwrap();
    let key = |k: &str| store.physical_key_for_test(NS, k);
    let commit: Vec<_> = commits_since(&c, from)
        .into_iter()
        .filter(|puts| puts.contains(&key(K_TYPING)))
        .collect();
    assert_eq!(commit.len(), 1, "{commit:?}");
    assert!(commit[0].contains(&key(K_PINNED)));
    assert!(commit[0].contains(&key(K_STORAGE_STATE)));
    drop(store);
    c.pool.run_until(c.client.lock());
}

#[test]
fn typing_setting_follows_the_phone() {
    on_big_stack(typing_setting_follows_the_phone_run);
}

fn typing_setting_follows_the_phone_run() {
    let mut c = storage_chat();
    let rec = |typing| Rec::Account {
        typing,
        pins: vec![],
    };
    publish(&c.e.world, &MASTER, 3, &[rec(true)]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.typing(), Some(true));
    publish(&c.e.world, &MASTER, 4, &[rec(false)]);
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(4));
    assert_eq!(c.typing(), Some(false));
    // Unchanged: not written again.
    publish(&c.e.world, &MASTER, 5, &[rec(false)]);
    c.phone_sends(&own, &tx, 2, fetch_latest());
    let from = c.e.backend.ops.borrow().len();
    c.sync();
    assert_eq!(c.version(), Some(5));
    let store = c.client.store().unwrap();
    let typing_key = store.physical_key_for_test(NS, K_TYPING);
    assert!(
        commits_since(&c, from)
            .iter()
            .all(|puts| !puts.contains(&typing_key))
    );
    drop(store);
    c.pool.run_until(c.client.lock());
}

#[test]
fn existing_install_reads_typing_once() {
    on_big_stack(existing_install_reads_typing_once_run);
}

fn existing_install_reads_typing_once_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    let a_id = a.service_id_string();
    // An install that synced version 3, with its pins, before the setting
    // was read.
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        store_version(&store, 3).await.unwrap();
        crate::storage_service::pinned::store_pinned(&store, std::slice::from_ref(&a_id))
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    drop(store);
    assert_eq!(c.typing(), None);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[
            contact(a, true, false, false),
            Rec::Account {
                typing: true,
                pins: vec![Pin::Aci(a)],
            },
        ],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    // The latest manifest (not one after 3), then only its ACCOUNT record.
    assert_eq!(
        c.storage_lines(),
        [
            "GET /v1/storage/manifest HTTP/1.1",
            "PUT /v1/storage/read HTTP/1.1"
        ]
    );
    let body = c.e.world.storage.log.borrow()[1].2.clone();
    let op = proto::ReadOperation::decode(&body[..]).unwrap();
    assert_eq!(op.read_key.len(), 1);
    assert_eq!(c.typing(), Some(true));
    assert_eq!(c.version(), Some(3));
    assert_eq!(c.pinned(), Some(vec![a_id.clone()]));
    // The contact's flags were not applied (its record was not read).
    assert!(!c.blocked().sender_blocked(&a, None));
    // Once: the next sync asks for a manifest after 3 again.
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "GET /v1/storage/manifest/version/3 HTTP/1.1"
    );
    assert_eq!(c.storage_lines().len(), 3);
    c.pool.run_until(c.client.lock());
}

#[test]
fn configuration_sync_then_storage_last_wins() {
    on_big_stack(configuration_sync_then_storage_last_wins_run);
}

fn configuration_sync_then_storage_last_wins_run() {
    let mut c = storage_chat();
    let rec = |typing| Rec::Account {
        typing,
        pins: vec![],
    };
    publish(&c.e.world, &MASTER, 3, &[rec(false)]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.typing(), Some(false));
    // The Configuration sync, then the storage sync: off.
    c.phone_sends(&own, &tx, 1, configuration(Some(true)));
    assert_eq!(c.typing(), Some(true));
    publish(&c.e.world, &MASTER, 4, &[rec(false)]);
    c.phone_sends(&own, &tx, 2, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(4));
    assert_eq!(c.typing(), Some(false));
    // The storage sync, then the Configuration sync: on.
    publish(&c.e.world, &MASTER, 5, &[rec(false)]);
    c.phone_sends(&own, &tx, 3, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(5));
    assert_eq!(c.typing(), Some(false));
    c.phone_sends(&own, &tx, 4, configuration(Some(true)));
    assert_eq!(c.typing(), Some(true));
    // A Configuration sync without the field leaves it.
    c.phone_sends(&own, &tx, 5, configuration(None));
    assert_eq!(c.typing(), Some(true));
    c.pool.run_until(c.client.lock());
}

/// Desktop merges a record only when its storage id is new
/// (storage.preload.ts L2012-2017, L2449): an unchanged ACCOUNT record in
/// a newer manifest does not undo a later Configuration sync.
#[test]
fn unchanged_account_record_keeps_the_configuration_setting() {
    on_big_stack(unchanged_account_record_keeps_the_configuration_setting_run);
}

fn unchanged_account_record_keeps_the_configuration_setting_run() {
    let mut c = storage_chat();
    let a = v4_aci();
    let a_id = a.service_id_string();
    let recs = |pins: Vec<Pin>| {
        vec![Rec::Account {
            typing: false,
            pins,
        }]
    };
    let v3 = publish(&c.e.world, &MASTER, 3, &recs(vec![Pin::Aci(a)]));
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.typing(), Some(false));
    assert_eq!(c.pinned(), Some(vec![a_id.clone()]));
    c.phone_sends(&own, &tx, 1, configuration(Some(true)));
    assert_eq!(c.typing(), Some(true));
    // v4 with the same ACCOUNT record (same storage id): the setting stays.
    publish_as(&c.e.world, &MASTER, 4, &recs(vec![Pin::Aci(a)]), &v3.raws);
    c.phone_sends(&own, &tx, 2, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(4));
    assert_eq!(c.typing(), Some(true));
    assert_eq!(c.pinned(), Some(vec![a_id.clone()]));
    // v5 with a changed ACCOUNT record (a new storage id): it wins.
    publish(&c.e.world, &MASTER, 5, &recs(vec![]));
    c.phone_sends(&own, &tx, 3, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(5));
    assert_eq!(c.typing(), Some(false));
    assert_eq!(c.pinned(), Some(vec![]));
    // A manifest without an ACCOUNT record keeps a later Configuration
    // sync's setting.
    c.phone_sends(&own, &tx, 4, configuration(Some(true)));
    publish(
        &c.e.world,
        &MASTER,
        6,
        &[contact(v4_aci(), false, true, false)],
    );
    c.phone_sends(&own, &tx, 5, fetch_latest());
    c.sync();
    assert_eq!(c.version(), Some(6));
    assert_eq!(c.typing(), Some(true));
    c.pool.run_until(c.client.lock());
}

/// No ACCOUNT record and no Configuration sync: the first applied
/// manifest stores off (Desktop's unset item reads as `false`), and the
/// account counts as read, so the next sync asks for a newer manifest.
#[test]
fn manifest_without_account_stores_typing_off() {
    on_big_stack(manifest_without_account_stores_typing_off_run);
}

fn manifest_without_account_stores_typing_off_run() {
    let mut c = storage_chat();
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[contact(v4_aci(), false, true, false)],
    );
    let tx = c.connect_pushing();
    let own = c.own_phone();
    assert_eq!(c.typing(), None);
    c.sync();
    assert_eq!(c.version(), Some(3));
    assert_eq!(c.typing(), Some(false));
    c.phone_sends(&own, &tx, 1, fetch_latest());
    c.sync();
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "GET /v1/storage/manifest/version/3 HTTP/1.1"
    );
    c.pool.run_until(c.client.lock());
}

// ---- Pinning from signal-web (pin from web Task 2, signal-facts §7.9) ----

use crate::client::pin_error_text;
use crate::storage_service::sync::CONFLICT_WAIT_MS;
use crate::storage_service::tests::{AccountFixture, account_fixture, bin_entry, storage_record};

/// The `n`th write the fake host saw, opened with `master`.
struct OpenedWrite {
    version: u64,
    /// The manifest plaintext, decoded (identifiers, `recordIkm`).
    manifest: proto::ManifestRecord,
    /// The manifest plaintext's `sourceDevice` (field 3), read at the wire
    /// level (the trimmed proto does not declare it).
    source_device: Option<u64>,
    insert_key: Vec<u8>,
    insert_plain: Vec<u8>,
    delete_key: Vec<Vec<u8>>,
    clear_all: bool,
}

fn opened_write(c: &Chat, master: &[u8; 32], n: usize) -> OpenedWrite {
    use crate::storage_service::keys::open;
    let op = c.e.world.storage.writes.borrow()[n].clone();
    let k = StorageKey::from_master(master);
    let m = op.manifest.unwrap();
    let plain = open(&k.manifest_key(m.version), &m.value).unwrap();
    let source_device = crate::storage_service::wire::fields(&plain)
        .unwrap()
        .iter()
        .rfind(|f| f.number == 3)
        .map(|f| f.varint().unwrap());
    let manifest = proto::ManifestRecord::decode(&plain[..]).unwrap();
    assert_eq!(op.insert_item.len(), 1, "one insert");
    let item = &op.insert_item[0];
    let insert_plain = open(&k.item_key(&item.key, Some(&IKM)), &item.value)
        .unwrap()
        .to_vec();
    OpenedWrite {
        version: m.version,
        manifest,
        source_device,
        insert_key: item.key.clone(),
        insert_plain,
        delete_key: op.delete_key,
        clear_all: op.clear_all,
    }
}

impl Chat {
    /// Start `set_pinned(id, pinned)`; its answer (as its
    /// [`pin_error_text`]) lands in the cell once it resolved.
    fn start_pin(&self, id: &str, pinned: bool) -> Rc<RefCell<Option<Result<(), &'static str>>>> {
        let client = self.client.clone();
        let id = id.to_owned();
        let out = Rc::new(RefCell::new(None));
        let o = out.clone();
        self.pool
            .spawner()
            .spawn_local(async move {
                let r = client.set_pinned(&id, pinned).await;
                *o.borrow_mut() = Some(r.map_err(|e| pin_error_text(&e)));
            })
            .unwrap();
        out
    }

    /// `set_pinned(id, pinned)`, run until stalled; its answer.
    fn pin(&mut self, id: &str, pinned: bool) -> Result<(), &'static str> {
        let r = self.start_pin(id, pinned);
        self.pool.run_until_stalled();
        r.borrow_mut().take().expect("answered")
    }

    fn writes(&self) -> usize {
        self.e.world.storage.writes.borrow().len()
    }

    /// Our own other device (device 1, our account's identity) on the
    /// fake server: what we send our own ACI can be opened.
    fn own_device(&mut self) -> crate::send::tests::Remote {
        let dev = self
            .pool
            .run_until(crate::send::tests::Remote::with_identity(
                &[1],
                self.phone.aci_identity,
            ));
        let own = self.phone.aci.service_id_string();
        self.e
            .world
            .recipients
            .borrow_mut()
            .insert(own, dev.keys_json(None));
        dev
    }

    /// Every sync message sent to our own ACI so far, opened in order by
    /// `dev` (each body once).
    fn own_syncs(&mut self, dev: &crate::send::tests::Remote) -> Vec<sp::SyncMessage> {
        let own = self.phone.aci.service_id_string();
        let from = libsignal_protocol::ProtocolAddress::new(
            own.clone(),
            libsignal_protocol::DeviceId::try_from(OUR_DEVICE).unwrap(),
        );
        let bodies: Vec<Value> = self
            .e
            .world
            .requests_to("PUT", &format!("/v1/messages/{own}"))
            .into_iter()
            .map(|(_, b)| serde_json::from_slice(&b).unwrap())
            .collect();
        let mut out = vec![];
        for body in bodies {
            let content = self.pool.run_until(dev.open_put(&from, &own, 1, &body));
            if let Some(sp::content::Content::SyncMessage(m)) = content.content {
                out.push(m);
            }
        }
        out
    }

    fn clear_storage_log(&self) {
        self.e.world.storage.log.borrow_mut().clear();
    }
}

/// The FetchLatest type of a sync message, if it is one.
fn fetch_latest_type(m: &sp::SyncMessage) -> Option<i32> {
    match &m.content {
        Some(sp::sync_message::Content::FetchLatest(f)) => f.r#type,
        _ => None,
    }
}

/// `f`'s account as the phone publishes it at `version`, after a contact
/// and a group record.
fn publish_fixture(c: &Chat, f: &AccountFixture, version: u64, g: [u8; 32]) -> Published {
    publish(
        &c.e.world,
        &MASTER,
        version,
        &[
            contact(f.c, false, true, false),
            Rec::Group {
                master_key: g,
                blocked: false,
                whitelisted: true,
            },
            Rec::RawAccount(storage_record(&f.parts)),
        ],
    )
}

#[test]
fn pin_writes_v_plus_one_and_keeps_every_other_record() {
    on_big_stack(pin_writes_v_plus_one_and_keeps_every_other_record_run);
}

fn pin_writes_v_plus_one_and_keeps_every_other_record_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    let published = publish_fixture(&c, &f, 5, [0x44; 32]);
    let dev = c.own_device();
    let _tx = c.connect_pushing();
    c.sync();
    assert_eq!(c.version(), Some(5));
    let a_id = f.a.service_id_string();
    let g_id = group_id(&f.g);
    assert_eq!(c.pinned(), Some(vec![a_id.clone(), g_id.clone()]));
    c.clear_storage_log();
    let from = c.events.borrow().len();
    let b_id = f.b.service_id_string();

    assert_eq!(c.pin(&b_id, true), Ok(()));
    assert_eq!(
        c.storage_lines(),
        [
            "GET /v1/storage/manifest/version/5 HTTP/1.1",
            "GET /v1/storage/manifest HTTP/1.1",
            "PUT /v1/storage/read HTTP/1.1",
            "PUT /v1/storage/ HTTP/1.1",
        ]
    );
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    assert_eq!(w.version, 6);
    assert_eq!(w.manifest.version, 6);
    assert_eq!(
        w.source_device,
        Some(u64::from(c.client.session().unwrap().account.device_id))
    );
    assert_eq!(w.manifest.record_ikm, IKM);
    // v5's identifiers, in order, with only the ACCOUNT raw swapped.
    let want: Vec<(Vec<u8>, i32)> = published
        .raws
        .iter()
        .zip([Type::Contact, Type::Groupv2, Type::Account])
        .map(|(raw, ty)| {
            let raw = if ty == Type::Account {
                w.insert_key.clone()
            } else {
                raw.to_vec()
            };
            (raw, ty as i32)
        })
        .collect();
    let got: Vec<(Vec<u8>, i32)> = w
        .manifest
        .identifiers
        .iter()
        .map(|i| (i.raw.clone(), i.r#type))
        .collect();
    assert_eq!(got, want);
    assert_eq!(w.insert_key.len(), 16);
    assert_ne!(&w.insert_key[..], &published.raws[2][..]);
    assert_eq!(w.delete_key, [published.raws[2].to_vec()]);
    assert!(!w.clear_all);
    // Task 1's Pin(B): B's entry right after G's, every other byte kept.
    let mut parts = f.parts.clone();
    parts.insert(11, bin_entry(f.b));
    assert_eq!(w.insert_plain, storage_record(&parts));

    // Committed: v6, the new ACCOUNT id, B last.
    assert_eq!(c.version(), Some(6));
    assert_eq!(
        c.pinned(),
        Some(vec![a_id.clone(), g_id.clone(), b_id.clone()])
    );
    assert_eq!(c.updated_since(from), std::slice::from_ref(&b_id));
    assert_eq!(c.update_since(from, &b_id)["pinned"], 2);
    // The fake host took it: the next sync finds nothing newer.
    let state = futures::executor::block_on(crate::storage_service::sync::load_state(
        &c.client.store().unwrap(),
    ))
    .unwrap();
    assert_eq!(state, (6, Some(w.insert_key.clone())));
    // One FetchLatest{STORAGE_MANIFEST} to our own devices.
    let fetches: Vec<i32> = c
        .own_syncs(&dev)
        .iter()
        .filter_map(fetch_latest_type)
        .collect();
    assert_eq!(
        fetches,
        [sp::sync_message::fetch_latest::Type::StorageManifest as i32]
    );
    // The next sync: nothing newer than our write.
    c.clear_storage_log();
    let own = c.own_phone();
    c.phone_sends(&own, &_tx, 1, fetch_latest());
    c.sync();
    assert_eq!(
        c.storage_lines(),
        ["GET /v1/storage/manifest/version/6 HTTP/1.1"]
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn unpin_removes_both_spellings_and_keeps_unresolved() {
    on_big_stack(unpin_removes_both_spellings_and_keeps_unresolved_run);
}

fn unpin_removes_both_spellings_and_keeps_unresolved_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let from = c.events.borrow().len();
    let a_id = f.a.service_id_string();
    assert_eq!(c.pin(&a_id, false), Ok(()));
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    // Task 1's Unpin(A): all three spellings go, the e164-only, PNI,
    // legacy and release-notes pins and every other byte stay.
    let mut parts = f.parts.clone();
    parts.remove(9);
    parts.remove(8);
    parts.remove(2);
    assert_eq!(w.insert_plain, storage_record(&parts));
    assert_eq!(c.pinned(), Some(vec![group_id(&f.g)]));
    // A has no conversation: its placeholder, hidden.
    let a = c.update_since(from, &a_id);
    assert_eq!(a["hidden"], true);
    assert_eq!(c.version(), Some(6));
    c.pool.run_until(c.client.lock());
}

/// The phone's v6 for the conflict test: field 2 renamed and Z pinned
/// after G.
fn renamed_parts(f: &AccountFixture, z: Aci) -> Vec<Vec<u8>> {
    let mut parts = f.parts.clone();
    parts[1] = len_field(2, b"Renamed");
    parts.insert(11, bin_entry(z));
    parts
}

#[test]
fn conflict_keeps_the_phones_newer_account_fields() {
    on_big_stack(conflict_keeps_the_phones_newer_account_fields_run);
}

fn conflict_keeps_the_phones_newer_account_fields_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let z = v4_aci();
    let v6 = renamed_parts(&f, z);
    let plain = storage_record(&v6);
    let other = f.c;
    // The phone writes v6 between our read and our write.
    *c.e.world.storage.before_write.borrow_mut() = Some(Box::new(move |w: &World| {
        publish(
            w,
            &MASTER,
            6,
            &[
                contact(other, false, true, false),
                Rec::RawAccount(plain.clone()),
            ],
        );
    }));
    let b_id = f.b.service_id_string();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 1, "the first PUT: 409");
    assert!(answer.borrow().is_none(), "waiting");
    c.wait(CONFLICT_WAIT_MS[0] - 1);
    assert_eq!(c.writes(), 1);
    c.wait(1);
    assert_eq!(c.writes(), 2, "again after the wait");
    assert_eq!(*answer.borrow(), Some(Ok(())));
    let w = opened_write(&c, &MASTER, 1);
    assert_eq!(w.version, 7);
    // Rebuilt from the phone's v6: its name, Z, then B.
    let mut want = v6.clone();
    want.insert(12, bin_entry(f.b));
    assert_eq!(w.insert_plain, storage_record(&want));
    assert_eq!(c.version(), Some(7));
    assert_eq!(
        c.pinned(),
        Some(vec![
            f.a.service_id_string(),
            group_id(&f.g),
            z.service_id_string(),
            b_id
        ])
    );
    c.pool.run_until(c.client.lock());
}

/// The phone writes after our sync, before we read the latest manifest:
/// a conflict too (it must be the version just applied). The job waits,
/// syncs the phone's version and writes on top of it.
#[test]
fn manifest_newer_than_the_sync_is_a_conflict() {
    on_big_stack(manifest_newer_than_the_sync_is_a_conflict_run);
}

fn manifest_newer_than_the_sync_is_a_conflict_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    c.clear_storage_log();
    let z = v4_aci();
    let plain = storage_record(&renamed_parts(&f, z));
    *c.e.world.storage.before_latest.borrow_mut() = Some(Box::new(move |w: &World| {
        publish(w, &MASTER, 6, &[Rec::RawAccount(plain.clone())]);
    }));
    let answer = c.start_pin(&f.b.service_id_string(), true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 0, "nothing written over v6");
    assert_eq!(
        c.storage_lines(),
        [
            "GET /v1/storage/manifest/version/5 HTTP/1.1",
            "GET /v1/storage/manifest HTTP/1.1",
        ]
    );
    c.wait(CONFLICT_WAIT_MS[0]);
    assert_eq!(*answer.borrow(), Some(Ok(())));
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    assert_eq!(w.version, 7);
    let mut want = renamed_parts(&f, z);
    want.insert(12, bin_entry(f.b));
    assert_eq!(w.insert_plain, storage_record(&want));
    c.pool.run_until(c.client.lock());
}

/// The server's latest manifest is older than the one applied: nothing is
/// written over it.
#[test]
fn server_behind_the_applied_version_writes_nothing() {
    on_big_stack(server_behind_the_applied_version_writes_nothing_run);
}

fn server_behind_the_applied_version_writes_nothing_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    publish_fixture(&c, &f, 4, [0x44; 32]);
    assert_eq!(c.pin(&f.b.service_id_string(), true), Err("failed"));
    assert_eq!(c.writes(), 0);
    assert_eq!(c.version(), Some(5));
    c.pool.run_until(c.client.lock());
}

/// A phone that writes again before every write of ours (re-armed each
/// time), from `plain`'s account.
fn bump_before_every_write(plain: Rc<Vec<u8>>) -> StorageHook {
    Box::new(move |w: &World| {
        let v = w.storage.manifest.borrow().as_ref().unwrap().version;
        publish(w, &MASTER, v + 1, &[Rec::RawAccount((*plain).clone())]);
        *w.storage.before_write.borrow_mut() = Some(bump_before_every_write(plain.clone()));
    })
}

#[test]
fn three_conflicts_give_up() {
    on_big_stack(three_conflicts_give_up_run);
}

fn three_conflicts_give_up_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let plain = Rc::new(storage_record(&f.parts));
    *c.e.world.storage.before_write.borrow_mut() = Some(bump_before_every_write(plain));
    let b_id = f.b.service_id_string();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 1);
    c.wait(999);
    assert_eq!(c.writes(), 1);
    c.wait(1);
    assert_eq!(c.writes(), 2);
    c.wait(4_999);
    assert_eq!(c.writes(), 2);
    c.wait(1);
    assert_eq!(c.writes(), 3);
    assert_eq!(*answer.borrow(), Some(Err("failed")));
    c.wait(60_000);
    assert_eq!(c.writes(), 3, "given up");
    // What the last sync applied (v7; the phone's v8 came with the third
    // write), and no pin added.
    assert_eq!(c.version(), Some(7));
    assert!(!c.pinned().unwrap().contains(&b_id));
    c.e.world.storage.before_write.borrow_mut().take();
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_limit_counts_listed_pins_only() {
    on_big_stack(pin_limit_counts_listed_pins_only_run);
}

fn pin_limit_counts_listed_pins_only_run() {
    let mut c = storage_chat();
    let four: Vec<Aci> = (0..4).map(|_| v4_aci()).collect();
    let pins = |acis: &[Aci], extra: Option<[u8; 32]>| {
        let mut p: Vec<Pin> = acis.iter().map(|a| Pin::Aci(*a)).collect();
        p.extend(extra.map(Pin::Group));
        p
    };
    publish(
        &c.e.world,
        &MASTER,
        5,
        &[Rec::Account {
            typing: false,
            pins: pins(&four, None),
        }],
    );
    let _tx = c.connect_pushing();
    c.sync();
    let e = v4_aci().service_id_string();
    // Four contacts: full, nothing written.
    assert_eq!(c.pin(&e, true), Err("full"));
    assert_eq!(c.writes(), 0);
    assert!(
        c.storage_lines()
            .iter()
            .all(|l| !l.starts_with("PUT /v1/storage/ "))
    );
    // Unpinning always works.
    assert_eq!(c.pin(&four[0].service_id_string(), false), Ok(()));
    assert_eq!(c.writes(), 1);
    // Three contacts and a group nobody has a record of: three listed.
    let unknown = [0x66; 32];
    publish(
        &c.e.world,
        &MASTER,
        7,
        &[Rec::Account {
            typing: false,
            pins: pins(&four[1..], Some(unknown)),
        }],
    );
    // A group pin needs its group record; a contact pin does not.
    assert_eq!(c.pin(&e, true), Ok(()));
    assert_eq!(c.writes(), 2);
    let w = opened_write(&c, &MASTER, 1);
    assert_eq!(w.version, 8);
    assert_eq!(c.pinned().unwrap().len(), 5);
    c.pool.run_until(c.client.lock());
}

#[test]
fn already_pinned_or_not_pinned_writes_nothing() {
    on_big_stack(already_pinned_or_not_pinned_writes_nothing_run);
}

fn already_pinned_or_not_pinned_writes_nothing_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let from = c.events.borrow().len();
    // A is pinned already, C is not pinned: nothing written.
    assert_eq!(c.pin(&f.a.service_id_string(), true), Ok(()));
    assert_eq!(c.pin(&f.c.service_id_string(), false), Ok(()));
    assert_eq!(c.writes(), 0);
    assert_eq!(c.version(), Some(5));
    assert!(c.updated_since(from).is_empty());
    // G's unpin is a change (the one write).
    assert_eq!(c.pin(&group_id(&f.g), false), Ok(()));
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    let mut parts = f.parts.clone();
    parts.remove(10);
    assert_eq!(w.insert_plain, storage_record(&parts));
    assert_eq!(c.version(), Some(6));
    assert_eq!(c.updated_since(from), [group_id(&f.g)]);
    c.pool.run_until(c.client.lock());
}

#[test]
fn no_key_or_no_manifest_refuses_without_writing() {
    on_big_stack(no_key_or_no_manifest_refuses_without_writing_run);
}

fn no_key_or_no_manifest_refuses_without_writing_run() {
    let b = v4_aci().service_id_string();
    // No master key (a Keys sync left none): one Request{KEYS}.
    {
        let mut c = storage_chat();
        publish(&c.e.world, &MASTER, 5, &[]);
        let tx = c.connect_pushing();
        let own = c.own_phone();
        c.sync();
        c.phone_sends(&own, &tx, 1, keys(Some(vec![2; 33]), None));
        let base = c.own_sends();
        let syncs = c.syncs();
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.own_sends(), base + 1, "one Keys request");
        assert_eq!(c.syncs(), syncs, "no storage call");
        assert_eq!(c.writes(), 0);
        c.pool.run_until(c.client.lock());
    }
    // The key dropped after a decrypt failure.
    {
        let mut c = storage_chat();
        publish(&c.e.world, &OTHER, 5, &[]);
        let _tx = c.connect_pushing();
        c.sync();
        c.wait(1_000);
        assert!(c.client.session().unwrap().storage_key_dropped.get());
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.writes(), 0);
        c.pool.run_until(c.client.lock());
    }
    // No manifest (404): none is created.
    {
        let mut c = storage_chat();
        let _tx = c.connect_pushing();
        c.sync();
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.pin(&b, false), Err("unavailable"));
        assert_eq!(c.writes(), 0);
        assert!(c.e.world.storage.manifest.borrow().is_none());
        c.pool.run_until(c.client.lock());
    }
}

#[test]
fn no_account_record_refuses_without_writing() {
    on_big_stack(no_account_record_refuses_without_writing_run);
}

fn no_account_record_refuses_without_writing_run() {
    let b = v4_aci().service_id_string();
    // A manifest without an ACCOUNT identifier.
    {
        let mut c = storage_chat();
        publish(
            &c.e.world,
            &MASTER,
            5,
            &[contact(v4_aci(), false, true, false)],
        );
        let _tx = c.connect_pushing();
        c.sync();
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.writes(), 0);
        c.pool.run_until(c.client.lock());
    }
    // One whose ACCOUNT record is not on the host.
    {
        let mut c = storage_chat();
        let f = account_fixture();
        let published = publish_fixture(&c, &f, 5, [0x44; 32]);
        let _tx = c.connect_pushing();
        c.sync();
        c.e.world
            .storage
            .items
            .borrow_mut()
            .remove(&published.raws[2].to_vec());
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.writes(), 0);
        assert_eq!(c.version(), Some(5));
        c.pool.run_until(c.client.lock());
    }
}

/// Task 1 review M1+M2: the rewriter edits field 4 only when prost, as
/// Desktop and the read path, reads the record as an account. A later
/// contact member (field 1), or an account field prost cannot read (field
/// 8 as LEN): refused, nothing written.
#[test]
fn account_record_prost_does_not_read_as_account_is_refused() {
    on_big_stack(account_record_prost_does_not_read_as_account_is_refused_run);
}

fn account_record_prost_does_not_read_as_account_is_refused_run() {
    let f = account_fixture();
    let mut contact_after = storage_record(&f.parts);
    contact_after.extend(len_field(1, &len_field(1, b"x")));
    let mut bad_typing = f.parts.clone();
    bad_typing[3] = len_field(8, b"on");
    for plain in [contact_after, storage_record(&bad_typing)] {
        let mut c = storage_chat();
        publish(&c.e.world, &MASTER, 5, &[Rec::RawAccount(plain)]);
        let _tx = c.connect_pushing();
        c.sync();
        assert_eq!(c.pin(&f.b.service_id_string(), true), Err("failed"));
        assert_eq!(c.pin(&f.a.service_id_string(), false), Err("failed"));
        assert_eq!(c.writes(), 0);
        c.pool.run_until(c.client.lock());
    }
}

/// Task 1 review M4: a chat Desktop's pins cannot name, or a group whose
/// record is not stored, is refused before anything is queued.
#[test]
fn chat_that_cannot_be_pinned_is_refused_at_once() {
    on_big_stack(chat_that_cannot_be_pinned_is_refused_at_once_run);
}

fn chat_that_cannot_be_pinned_is_refused_at_once_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    put_group_chat(&mut c, &[0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    c.clear_storage_log();
    let v6 = uuid::Uuid::from_u128(0x11111111_1111_6111_8111_111111111111).to_string();
    for id in [
        "11111111-1111-4111-8111-111111111111",
        v6.as_str(),
        &f.a.service_id_string().to_uppercase(),
        "PNI:11111111-1111-4111-8111-111111111112",
        "g:00",
        &group_id(&[0x77; 32]),
        "",
    ] {
        assert_eq!(c.pin(id, true), Err("failed"), "{id}");
    }
    // A stored group is pinned by its record's key.
    assert_eq!(c.pin(&group_id(&[0x44; 32]), true), Ok(()));
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    let mut parts = f.parts.clone();
    parts.insert(11, len_field(14, &len_field(4, &[0x44; 32])));
    assert_eq!(w.insert_plain, storage_record(&parts));
    c.pool.run_until(c.client.lock());
}

#[test]
fn queued_changes_run_in_order() {
    on_big_stack(queued_changes_run_in_order_run);
}

fn queued_changes_run_in_order_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let b_id = f.b.service_id_string();
    let first = c.start_pin(&b_id, true);
    let second = c.start_pin(&b_id, false);
    c.pool.run_until_stalled();
    assert_eq!(*first.borrow(), Some(Ok(())));
    assert_eq!(*second.borrow(), Some(Ok(())));
    assert_eq!(c.writes(), 2);
    let (w1, w2) = (opened_write(&c, &MASTER, 0), opened_write(&c, &MASTER, 1));
    assert_eq!((w1.version, w2.version), (6, 7));
    let mut pinned = f.parts.clone();
    pinned.insert(11, bin_entry(f.b));
    assert_eq!(w1.insert_plain, storage_record(&pinned));
    assert_eq!(w2.insert_plain, storage_record(&f.parts));
    assert_eq!(w2.delete_key, std::slice::from_ref(&w1.insert_key));
    assert!(!c.pinned().unwrap().contains(&b_id));
    assert_eq!(c.version(), Some(7));
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_while_not_connected_or_queue_full() {
    on_big_stack(pin_while_not_connected_or_queue_full_run);
}

fn pin_while_not_connected_or_queue_full_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let b_id = f.b.service_id_string();
    // Not connected: no storage worker.
    assert_eq!(c.pin(&b_id, true), Err("unavailable"));
    let _tx = c.connect_pushing();
    c.sync();
    // Eight wait while the first one's read is held; the ninth is refused.
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_reads_only.set(true);
    let running = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    let queued: Vec<_> = (0..8).map(|i| c.start_pin(&b_id, i % 2 == 1)).collect();
    c.pool.run_until_stalled();
    assert_eq!(c.pin(&b_id, true), Err("failed"), "the queue is full");
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(*running.borrow(), Some(Ok(())));
    for q in &queued {
        assert_eq!(*q.borrow(), Some(Ok(())));
    }
    c.pool.run_until(c.client.lock());
    assert_eq!(c.pin(&b_id, true), Err("locked"));
}

#[test]
fn connection_end_during_the_write_fails_and_commits_nothing() {
    on_big_stack(connection_end_during_the_write_fails_and_commits_nothing_run);
}

fn connection_end_during_the_write_fails_and_commits_nothing_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    c.e.world.close_on_push_end.set(true);
    let tx = c.connect_pushing();
    c.sync();
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_writes_only.set(true);
    let b_id = f.b.service_id_string();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "PUT /v1/storage/ HTTP/1.1"
    );
    let store = c.client.store().unwrap();
    let state_keys = [
        store.physical_key_for_test(NS, K_STORAGE_STATE),
        store.physical_key_for_test(NS, K_PINNED),
    ];
    drop(store);
    let from = c.e.backend.ops.borrow().len();
    let flushes = c.e.backend.flushes.get();
    // The connection ends while the write is held.
    let (tx2, rx2) = mpsc::unbounded();
    *c.e.world.pushes.borrow_mut() = Some(rx2);
    drop(tx);
    c.pool.run_until_stalled();
    let got = answer.borrow_mut().take().expect("answered, not hung");
    assert!(matches!(got, Err("unavailable" | "failed")), "{got:?}");
    assert!(
        c.e.backend.ops.borrow()[from..]
            .iter()
            .all(|(op, k)| *op != "put" || !state_keys.contains(k)),
        "nothing of the pin staged"
    );
    assert_eq!(c.e.backend.flushes.get(), flushes, "nothing committed");
    assert_eq!(c.version(), Some(5));
    // The server took it after all: the next connection's sync applies it.
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    c.wait(1_000);
    c.sync();
    assert_eq!(c.version(), Some(6));
    assert!(c.pinned().unwrap().contains(&b_id));
    drop(tx2);
    c.pool.run_until(c.client.lock());
}

#[test]
fn lock_during_the_pin_job_answers_locked() {
    on_big_stack(lock_during_the_pin_job_answers_locked_run);
}

fn lock_during_the_pin_job_answers_locked_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_reads_only.set(true);
    let answer = c.start_pin(&f.b.service_id_string(), true);
    let queued = c.start_pin(&f.c.service_id_string(), true);
    c.pool.run_until_stalled();
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "PUT /v1/storage/read HTTP/1.1"
    );
    c.pool.run_until(c.client.lock());
    assert_eq!(*answer.borrow(), Some(Err("locked")));
    assert!(matches!(*queued.borrow(), Some(Err(_))), "answered too");
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 0);
}

#[test]
fn write_after_a_key_change_commits_nothing_locally() {
    on_big_stack(write_after_a_key_change_commits_nothing_locally_run);
}

fn write_after_a_key_change_commits_nothing_locally_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_writes_only.set(true);
    let b_id = f.b.service_id_string();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 0, "held");
    // A Keys sync with a new master lands while the write is held.
    c.phone_sends(&own, &tx, 1, keys(Some(OTHER.to_vec()), None));
    assert_eq!(c.version(), Some(0), "reset by the new key");
    let syncs = c.syncs();
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(*answer.borrow(), Some(Ok(())), "written");
    assert_eq!(c.writes(), 1);
    assert_eq!(c.version(), Some(0), "nothing committed locally");
    assert!(!c.pinned().unwrap().contains(&b_id));
    // The phone re-uploads under its new key; the next sync uses it.
    publish(
        &c.e.world,
        &OTHER,
        9,
        &[Rec::RawAccount(storage_record(&f.parts))],
    );
    c.sync();
    assert_eq!(c.syncs(), syncs + 1);
    assert_eq!(c.version(), Some(9));
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_success_resets_the_backoff() {
    on_big_stack(pin_success_resets_the_backoff_run);
}

fn pin_success_resets_the_backoff_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let s = c.client.session().unwrap();
    let mut b = s.storage_backoff.get();
    b.delay_and_increment();
    s.storage_backoff.set(b);
    assert_ne!(s.storage_backoff.get(), Default::default());
    assert_eq!(c.pin(&f.b.service_id_string(), true), Ok(()));
    assert_eq!(s.storage_backoff.get(), Default::default());
    drop(s);
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_keys_never_reach_the_vault_or_events() {
    on_big_stack(pin_keys_never_reach_the_vault_or_events_run);
}

fn pin_keys_never_reach_the_vault_or_events_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    let g = [0x44; 32];
    publish_fixture(&c, &f, 5, g);
    put_group_chat(&mut c, &g);
    let _tx = c.connect_pushing();
    c.sync();
    let from_ops = c.e.backend.ops.borrow().len();
    let from_events = c.events.borrow().len();
    // A contact pin after a 409 round, a group pin, a refused pin.
    let plain = storage_record(&f.parts);
    let other = f.c;
    *c.e.world.storage.before_write.borrow_mut() = Some(Box::new(move |w: &World| {
        publish(
            w,
            &MASTER,
            6,
            &[
                contact(other, false, true, false),
                Rec::Group {
                    master_key: [0x44; 32],
                    blocked: false,
                    whitelisted: true,
                },
                Rec::RawAccount(plain.clone()),
            ],
        );
    }));
    let answer = c.start_pin(&f.b.service_id_string(), true);
    c.pool.run_until_stalled();
    c.wait(CONFLICT_WAIT_MS[0]);
    assert_eq!(*answer.borrow(), Some(Ok(())));
    assert_eq!(c.pin(&group_id(&g), true), Ok(()));
    // A group with no stored record cannot be pinned.
    let errors = [c.pin(&group_id(&[0x77; 32]), true)];
    assert_eq!(errors, [Err("failed")]);
    assert_eq!(c.writes(), 3);
    assert_eq!(c.version(), Some(8));

    let store = c.client.store().unwrap();
    // What the pin jobs wrote: the version and ACCOUNT id, the pins, and
    // what their syncs apply.
    let allowed = [
        store.physical_key_for_test(NS, K_STORAGE_STATE),
        store.physical_key_for_test(NS, K_PINNED),
        store.physical_key_for_test(NS, K_TYPING),
        store.physical_key_for_test(NS, crate::accept::K_BLOCKED),
        store.physical_key_for_test(NS_ACCEPT, &f.c.service_id_string()),
        store.physical_key_for_test(NS_ACCEPT, &group_id(&g)),
    ];
    let written: Vec<Vec<u8>> = c.e.backend.ops.borrow()[from_ops..]
        .iter()
        .filter(|(op, _)| *op == "put")
        .map(|(_, k)| k.clone())
        .collect();
    assert!(!written.is_empty());
    assert!(written.iter().all(|k| allowed.contains(k)), "{written:?}");
    let k = StorageKey::from_master(&MASTER);
    let mut secrets: Vec<Vec<u8>> = vec![
        STORAGE_USER.as_bytes().to_vec(),
        STORAGE_PASSWORD.as_bytes().to_vec(),
        MASTER.to_vec(),
        k.bytes().to_vec(),
        IKM.to_vec(),
        g.to_vec(),
        f.g.to_vec(),
    ];
    for v in 5..=8 {
        secrets.push(k.manifest_key(v).to_vec());
    }
    for n in 0..c.writes() {
        let w = opened_write(&c, &MASTER, n);
        secrets.push(k.item_key(&w.insert_key, Some(&IKM)).to_vec());
        secrets.push(w.insert_plain.clone());
    }
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for (ns, key) in [(NS, K_STORAGE_STATE), (NS, K_PINNED)] {
        let v = futures::executor::block_on(store.get_with(ns, key, |v| Ok(v.to_vec())))
            .unwrap()
            .unwrap();
        for s in &secrets {
            assert!(!contains(&v, s), "{ns}/{key}");
        }
    }
    let ev = serde_json::to_string(&c.events.borrow()[from_events..]).unwrap();
    assert!(ev.contains("conversationUpdated"), "{ev}");
    for s in &secrets {
        for text in [STANDARD.encode(s), crate::receive::hex(s)] {
            assert!(!ev.contains(&text));
        }
    }
    for s in [STORAGE_USER, STORAGE_PASSWORD] {
        assert!(!ev.contains(s));
    }
    // The error texts are fixed.
    for e in errors {
        assert!(crate::client::PIN_ERRORS.contains(&e.unwrap_err()));
    }
    drop(store);
    c.pool.run_until(c.client.lock());
}
