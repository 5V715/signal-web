// SPDX-License-Identifier: AGPL-3.0-only

//! Send tests: a fake chat server answers `GET /v2/keys` and
//! `PUT /v1/messages` from in-memory "remote" accounts whose devices hold real
//! libsignal stores, so everything we send is decrypted by the other side.

// Tests hold shared borrows of the fake server across awaits; nothing borrows it
// mutably while they do (single-threaded executor).
#![allow(clippy::await_holding_refcell_ref)]

use super::*;
use crate::account::generate_prekeys;
use crate::model::{Event, MessageStatus};
use crate::provision::{SystemRng, proto as sp};
use crate::store::{EncryptedStore, MemoryBackend, crypto::TEST_PARAMS};
use crate::stores::IdentityScope;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use futures::executor::block_on;
use libsignal_protocol::{
    CiphertextMessage, DeviceId, GenericSignedPreKey, IdentityKeyPair, IdentityKeyStore, KeyPair,
    KyberPreKeyRecord, PreKeyRecord, PreKeySignalMessage, ProtocolAddress, SignalMessage,
    SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore, Timestamp, message_decrypt,
};
use rand_core09::RngCore;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};

type S = ProtocolStores<MemoryBackend>;

const OUR_DEVICE: u32 = 2;
const PROFILE_KEY: [u8; 32] = [9u8; 32];
const T0: u64 = 1_800_000_000_000;

fn random_aci() -> Aci {
    let mut b = [0u8; 16];
    SystemRng.fill_bytes(&mut b);
    Aci::from_uuid_bytes(b)
}

async fn new_store() -> Rc<EncryptedStore<MemoryBackend>> {
    Rc::new(
        EncryptedStore::create_with(MemoryBackend::new(), "pw", TEST_PARAMS)
            .await
            .unwrap(),
    )
}

/// One device of a remote account (a contact, or our own phone).
struct Dev {
    id: u32,
    reg: u32,
    stores: S,
    signed: SignedPreKeyRecord,
    ecs: Vec<PreKeyRecord>,
    kyber: KyberPreKeyRecord,
    next_ec: Cell<usize>,
}

async fn dev(name: &str, id: u32, reg: u32, identity: IdentityKeyPair) -> Dev {
    let _ = name;
    let mut rng = SystemRng;
    let mut stores = ProtocolStores::new(new_store().await, IdentityScope::Aci, identity, reg);
    let kp = KeyPair::generate(&mut rng);
    let sig = identity
        .private_key()
        .calculate_signature(&kp.public_key.serialize(), &mut rng)
        .unwrap();
    let signed = SignedPreKeyRecord::new(
        SignedPreKeyId::from(7),
        Timestamp::from_epoch_millis(1),
        &kp,
        &sig,
    );
    stores
        .save_signed_pre_key(signed.id().unwrap(), &signed)
        .await
        .unwrap();
    use libsignal_protocol::PreKeyStore;
    let (ecs, kys) = generate_prekeys(&identity, 100, 200, 8, &mut rng).unwrap();
    for ec in &ecs {
        stores.save_pre_key(ec.id().unwrap(), ec).await.unwrap();
    }
    let kyber = kys[0].clone();
    stores
        .save_last_resort_kyber_pre_key(kyber.id().unwrap(), &kyber)
        .await
        .unwrap();
    Dev {
        id,
        reg,
        stores,
        signed,
        ecs,
        kyber,
        next_ec: Cell::new(0),
    }
}

pub(crate) struct Remote {
    identity: IdentityKeyPair,
    devs: Vec<Dev>,
}

impl Remote {
    pub(crate) async fn new(ids: &[u32]) -> Self {
        let identity = IdentityKeyPair::generate(&mut SystemRng);
        let mut devs = vec![];
        for &i in ids {
            devs.push(dev("", i, 1000 + i, identity).await);
        }
        Self { identity, devs }
    }

    fn dev(&self, id: u32) -> &Dev {
        self.devs.iter().find(|d| d.id == id).unwrap()
    }

    pub(crate) fn keys_json(&self, only: Option<u32>) -> Value {
        let b64 = |b: &[u8]| STANDARD_NO_PAD.encode(b);
        let devices: Vec<Value> = self
            .devs
            .iter()
            .filter(|d| only.is_none_or(|o| o == d.id))
            .map(|d| {
                let i = d.next_ec.get();
                d.next_ec.set(i + 1);
                let ec = &d.ecs[i];
                json!({
                    "deviceId": d.id,
                    "registrationId": d.reg,
                    "preKey": {"keyId": u32::from(ec.id().unwrap()),
                        "publicKey": b64(&ec.public_key().unwrap().serialize())},
                    "signedPreKey": {"keyId": u32::from(d.signed.id().unwrap()),
                        "publicKey": b64(&d.signed.public_key().unwrap().serialize()),
                        "signature": b64(&d.signed.signature().unwrap())},
                    "pqPreKey": {"keyId": u32::from(d.kyber.id().unwrap()),
                        "publicKey": b64(&d.kyber.public_key().unwrap().serialize()),
                        "signature": b64(&d.kyber.signature().unwrap())},
                })
            })
            .collect();
        json!({"identityKey": b64(&self.identity.identity_key().serialize()), "devices": devices})
    }
}

#[derive(Clone, Debug)]
struct Put {
    sid: String,
    status: u16,
    body: Value,
    /// Vault commits (backend flushes) completed when the PUT arrived.
    flushes: usize,
}

#[derive(Default)]
struct Server {
    remotes: RefCell<HashMap<String, Remote>>,
    gets: RefCell<Vec<String>>,
    puts: RefCell<Vec<Put>>,
    backend: RefCell<Option<MemoryBackend>>,
    /// Canned (status, body) answers for the next PUTs, in order.
    script: RefCell<VecDeque<(u16, String)>>,
}

impl Server {
    fn add(&self, sid: &str, r: Remote) {
        self.remotes.borrow_mut().insert(sid.into(), r);
    }
    fn script(&self, status: u16, body: Value) {
        self.script
            .borrow_mut()
            .push_back((status, body.to_string()));
    }
    fn accepted(&self) -> Vec<Put> {
        self.puts
            .borrow()
            .iter()
            .filter(|p| p.status == 200)
            .cloned()
            .collect()
    }
}

struct FakeChat(Rc<Server>);

fn ok(status: u16, body: Vec<u8>) -> Result<Response, CoreError> {
    Ok(Response {
        status,
        headers: vec![],
        body,
    })
}

#[async_trait(?Send)]
impl Requester for FakeChat {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        _headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        let s = &self.0;
        if verb == "GET" {
            s.gets.borrow_mut().push(path.to_owned());
            let rest = path.strip_prefix("/v2/keys/").unwrap();
            let (sid, dev) = rest.split_once('/').unwrap();
            let remotes = s.remotes.borrow();
            let Some(r) = remotes.get(sid) else {
                return ok(404, vec![]);
            };
            let only = if dev == "*" {
                None
            } else {
                let d: u32 = dev.parse().unwrap();
                if !r.devs.iter().any(|x| x.id == d) {
                    return ok(404, vec![]);
                }
                Some(d)
            };
            return ok(200, r.keys_json(only).to_string().into_bytes());
        }
        assert_eq!(verb, "PUT");
        let sid = path.strip_prefix("/v1/messages/").unwrap().to_owned();
        let body: Value = serde_json::from_slice(&body.unwrap()).unwrap();
        let (status, resp) = s
            .script
            .borrow_mut()
            .pop_front()
            .unwrap_or((200, "{}".into()));
        let flushes = s
            .backend
            .borrow()
            .as_ref()
            .map_or(0, MemoryBackend::flush_count);
        s.puts.borrow_mut().push(Put {
            sid,
            status,
            body,
            flushes,
        });
        ok(status, resp.into_bytes())
    }
}

struct Us {
    store: Rc<EncryptedStore<MemoryBackend>>,
    stores: S,
    aci: Aci,
    identity: IdentityKeyPair,
    server: Rc<Server>,
    sender: Sender<MemoryBackend, FakeChat>,
}

impl Us {
    fn aci_str(&self) -> String {
        self.aci.service_id_string()
    }
    fn addr(&self) -> ProtocolAddress {
        ProtocolAddress::new(self.aci_str(), DeviceId::try_from(OUR_DEVICE).unwrap())
    }
}

async fn us() -> Us {
    let store = new_store().await;
    let identity = IdentityKeyPair::generate(&mut SystemRng);
    let stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, identity, 1234);
    let aci = random_aci();
    let server = Rc::new(Server::default());
    *server.backend.borrow_mut() = Some(store.backend_for_test());
    let receiver =
        Rc::new(Receiver::new(store.clone(), aci, OUR_DEVICE, stores.clone(), None).unwrap());
    let sender = Sender::new(
        receiver,
        stores.clone(),
        aci,
        OUR_DEVICE,
        PROFILE_KEY,
        FakeChat(server.clone()),
    )
    .unwrap();
    Us {
        store,
        stores,
        aci,
        identity,
        server,
        sender,
    }
}

/// Our own primary phone (device 1) registered on the fake server.
async fn with_phone(us: &Us) {
    let phone = Remote {
        identity: us.identity,
        devs: vec![dev("", 1, 77, us.identity).await],
    };
    us.server.add(&us.aci_str(), phone);
}

fn bob_name() -> String {
    random_aci().service_id_string()
}

/// Decrypt the message addressed to `device` in `put` and return the
/// unpadded `Content`.
async fn open(us: &Us, remote: &Remote, device: u32, put: &Put) -> (i64, sp::Content) {
    let msgs = put.body["messages"].as_array().unwrap();
    let m = msgs
        .iter()
        .find(|m| m["destinationDeviceId"] == device)
        .unwrap_or_else(|| panic!("no message for device {device}: {msgs:?}"));
    let ty = m["type"].as_i64().unwrap();
    let bytes = STANDARD.decode(m["content"].as_str().unwrap()).unwrap();
    let ct = match ty {
        3 => CiphertextMessage::PreKeySignalMessage(
            PreKeySignalMessage::try_from(&bytes[..]).unwrap(),
        ),
        1 => CiphertextMessage::SignalMessage(SignalMessage::try_from(&bytes[..]).unwrap()),
        t => panic!("unexpected type {t}"),
    };
    let d = remote.dev(device);
    assert_eq!(m["destinationRegistrationId"], d.reg);
    let name = put.sid.clone();
    let me = ProtocolAddress::new(name, DeviceId::try_from(device).unwrap());
    let mut s = d.stores.clone();
    let plain = message_decrypt(
        &ct,
        &us.addr(),
        &me,
        &mut s.clone(),
        &mut s.clone(),
        &mut s.clone(),
        &s.clone(),
        &mut s,
        &mut SystemRng,
    )
    .await
    .unwrap();
    // Desktop padding: 0x80 terminator then zeros; total length = 79 mod 80.
    assert_eq!((plain.len() + 1) % 80, 0, "padded length");
    let i = plain.iter().rposition(|b| *b != 0).unwrap();
    assert_eq!(plain[i], 0x80);
    (ty, sp::Content::decode(&plain[..i]).unwrap())
}

fn body_of(c: &sp::Content) -> (String, u64) {
    match &c.content {
        Some(sp::content::Content::DataMessage(d)) => {
            (d.body.clone().unwrap(), d.timestamp.unwrap())
        }
        other => panic!("not a data message: {other:?}"),
    }
}

fn sent_of(c: &sp::Content) -> sp::sync_message::Sent {
    match &c.content {
        Some(sp::content::Content::SyncMessage(sm)) => match &sm.content {
            Some(sp::sync_message::Content::Sent(s)) => s.clone(),
            other => panic!("not sent: {other:?}"),
        },
        other => panic!("not a sync message: {other:?}"),
    }
}

fn devices_of(put: &Put) -> Vec<u64> {
    let mut v: Vec<u64> = put.body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["destinationDeviceId"].as_u64().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn sends_to_recipient_and_sync_to_self() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);

        let out = us.sender.send_text(&bob, "hello bob", T0).await.unwrap();
        assert!(out.sync_ok);
        assert!(out.persist_error.is_none());
        assert!(matches!(out.events[0], Event::MessageAdded { .. }));
        assert!(matches!(out.events[1], Event::ConversationUpdated { .. }));
        let m = out.message;
        assert_eq!(m.id, format!("{}.{T0}", us.aci_str()));
        assert_eq!(
            (m.conv_id.as_str(), m.ts, m.outgoing),
            (bob.as_str(), T0, true)
        );
        assert_eq!(m.status, MessageStatus::Sent);
        assert_eq!(m.sender, us.aci_str());

        let puts = us.server.accepted();
        assert_eq!(puts.len(), 2);
        let (to_bob, to_us) = (&puts[0], &puts[1]);
        assert_eq!(to_bob.sid, bob);
        assert_eq!(to_us.sid, us.aci_str());
        for p in &puts {
            assert_eq!(p.body["timestamp"], T0);
            assert_eq!(p.body["online"], false);
            assert_eq!(p.body["urgent"], true);
        }
        assert_eq!(devices_of(to_bob), vec![1]);
        // Only the phone: never our own device.
        assert_eq!(devices_of(to_us), vec![1]);
        assert_eq!(
            *us.server.gets.borrow(),
            vec![
                format!("/v2/keys/{bob}/*"),
                format!("/v2/keys/{}/*", us.aci_str())
            ]
        );

        let remotes = us.server.remotes.borrow();
        let (ty, c) = open(&us, &remotes[&bob], 1, to_bob).await;
        assert_eq!(ty, 3);
        assert_eq!(body_of(&c), ("hello bob".to_string(), T0));
        match &c.content {
            Some(sp::content::Content::DataMessage(d)) => {
                assert_eq!(d.profile_key.as_deref(), Some(&PROFILE_KEY[..]));
            }
            _ => unreachable!(),
        }
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, to_us).await;
        let sent = sent_of(&c);
        assert_eq!(sent.destination_service_id.as_deref(), Some(bob.as_str()));
        assert_eq!(sent.timestamp, Some(T0));
        let d = sent.message.unwrap();
        assert_eq!(
            (d.body.as_deref(), d.timestamp),
            (Some("hello bob"), Some(T0))
        );

        // Persisted like the receiver does.
        let stored = crate::receive::get_message(&us.store, &bob, &m.id)
            .await
            .unwrap();
        assert_eq!(stored, Some(m.clone()));
        // Outgoing: received when sent.
        assert_eq!((m.received_ts, m.attachments.len()), (T0, 0));
        let conv = crate::receive::get_conversation(&us.store, &bob)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(conv.last_ts, T0);
        assert_eq!(
            us.store.get::<String>("msgidx", &m.id).await.unwrap(),
            Some(bob)
        );
    });
}

#[test]
fn bob_decrypts_text() {
    block_on(async {
        let us = us().await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        // No other devices of ours: the sync lookup finds nobody, still fine.
        us.server.add(
            &us.aci_str(),
            Remote {
                identity: us.identity,
                devs: vec![dev("", OUR_DEVICE, 5, us.identity).await],
            },
        );
        us.sender
            .send_text(&bob, "héllo \u{1F600}", T0)
            .await
            .unwrap();
        us.sender.send_text(&bob, "second", T0 + 1).await.unwrap();
        let puts = us.server.accepted();
        // Recipient only: nothing to sync to.
        assert_eq!(puts.len(), 2);
        let remotes = us.server.remotes.borrow();
        let r = &remotes[&bob];
        let (_, c1) = open(&us, r, 1, &puts[0]).await;
        let (_, c2) = open(&us, r, 1, &puts[1]).await;
        assert_eq!(body_of(&c1), ("héllo \u{1F600}".to_string(), T0));
        assert_eq!(body_of(&c2), ("second".to_string(), T0 + 1));
    });
}

#[test]
fn handles_409_missing_devices() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1, 3]).await);
        us.sender.send_text(&bob, "one", T0).await.unwrap();
        assert_eq!(devices_of(&us.server.accepted()[0]), vec![1, 3]);

        // Bob unlinks device 3 and links device 2.
        {
            let mut remotes = us.server.remotes.borrow_mut();
            let r = remotes.get_mut(&bob).unwrap();
            let identity = r.identity;
            r.devs.retain(|d| d.id != 3);
            r.devs.push(dev("", 2, 1002, identity).await);
        }
        us.server
            .script(409, json!({"missingDevices": [2], "extraDevices": [3]}));
        let before_puts = us.server.puts.borrow().len();
        us.server.gets.borrow_mut().clear();
        us.sender.send_text(&bob, "two", T0 + 1).await.unwrap();

        let puts: Vec<Put> = us.server.puts.borrow()[before_puts..].to_vec();
        let to_bob: Vec<&Put> = puts.iter().filter(|p| p.sid == bob).collect();
        assert_eq!(to_bob.len(), 2);
        assert_eq!(to_bob[0].status, 409);
        assert_eq!(devices_of(to_bob[0]), vec![1, 3]);
        assert_eq!(to_bob[1].status, 200);
        assert_eq!(devices_of(to_bob[1]), vec![1, 2]);
        // Only the missing device's bundle was fetched (sessions for 1 exist).
        let gets = us.server.gets.borrow().clone();
        assert_eq!(gets, vec![format!("/v2/keys/{bob}/2")]);

        let remotes = us.server.remotes.borrow();
        let r = &remotes[&bob];
        let (ty2, c2) = open(&us, r, 2, to_bob[1]).await;
        assert_eq!(ty2, 3);
        assert_eq!(body_of(&c2).0, "two");
        let (_, c1) = open(&us, r, 1, to_bob[1]).await;
        assert_eq!(body_of(&c1).0, "two");
        // The sync transcript went out after the recipient succeeded.
        assert_eq!(puts.last().unwrap().sid, us.aci_str());
    });
}

#[test]
fn handles_410_stale_devices() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        us.sender.send_text(&bob, "one", T0).await.unwrap();

        // Bob re-registers device 1: new registration id, fresh stores.
        {
            let mut remotes = us.server.remotes.borrow_mut();
            let r = remotes.get_mut(&bob).unwrap();
            let identity = r.identity;
            r.devs = vec![dev("", 1, 4242, identity).await];
        }
        us.server.script(410, json!({"staleDevices": [1]}));
        let before = us.server.puts.borrow().len();
        us.server.gets.borrow_mut().clear();
        us.sender.send_text(&bob, "two", T0 + 1).await.unwrap();

        let puts: Vec<Put> = us.server.puts.borrow()[before..].to_vec();
        let to_bob: Vec<&Put> = puts.iter().filter(|p| p.sid == bob).collect();
        assert_eq!(to_bob.len(), 2);
        assert_eq!(to_bob[0].status, 410);
        assert_eq!(to_bob[1].status, 200);
        assert_eq!(
            to_bob[1].body["messages"][0]["destinationRegistrationId"],
            4242
        );
        assert_eq!(to_bob[1].body["messages"][0]["type"], 3);
        assert_eq!(*us.server.gets.borrow(), vec![format!("/v2/keys/{bob}/1")]);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, to_bob[1]).await;
        assert_eq!(body_of(&c).0, "two");
    });
}

#[test]
fn second_409_fails_and_persists_failed() {
    block_on(async {
        let us = us().await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        us.server
            .script(409, json!({"missingDevices": [], "extraDevices": []}));
        us.server
            .script(409, json!({"missingDevices": [], "extraDevices": []}));
        let e = us.sender.send_text(&bob, "x", T0).await.unwrap_err();
        assert!(matches!(e, CoreError::Protocol(_)), "{e:?}");
        let stored = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].status, MessageStatus::Failed);
    });
}

#[test]
fn padding_matches_desktop() {
    // Desktop padMessage: getPaddedMessageLength(len + 1) - 1 with 80-byte
    // blocks and a 0x80 terminator.
    for (len, want) in [
        (0usize, 79usize),
        (1, 79),
        (77, 79),
        (78, 79),
        (79, 159),
        (158, 159),
        (159, 239),
    ] {
        let p = pad(vec![7u8; len]);
        assert_eq!(p.len(), want, "len {len}");
        assert_eq!(p[len], 0x80);
        assert!(p[..len].iter().all(|b| *b == 7));
        assert!(p[len + 1..].iter().all(|b| *b == 0));
    }
}

#[test]
fn untrusted_identity_aborts_send() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        // We already know a different identity key for Bob.
        let other = IdentityKeyPair::generate(&mut SystemRng);
        let mut stores = us.stores.clone();
        stores
            .save_identity(
                &ProtocolAddress::new(bob.clone(), DeviceId::try_from(1u32).unwrap()),
                other.identity_key(),
            )
            .await
            .unwrap();
        let e = us.sender.send_text(&bob, "hi", T0).await.unwrap_err();
        assert!(
            matches!(&e, CoreError::Protocol(m) if m == "identity changed"),
            "{e:?}"
        );
        assert!(us.server.puts.borrow().is_empty());
        assert!(
            crate::receive::list_messages(&us.store, &bob)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            crate::receive::get_conversation(&us.store, &bob)
                .await
                .unwrap()
                .is_none()
        );
    });
}

#[test]
fn group_send_not_supported() {
    block_on(async {
        let us = us().await;
        let e = us.sender.send_text("g:00ff", "hi", T0).await.unwrap_err();
        assert!(
            matches!(&e, CoreError::Protocol(m) if m == "group send not supported in M1"),
            "{e:?}"
        );
        assert!(us.server.puts.borrow().is_empty());
    });
}

#[test]
fn note_to_self_sends_only_sync() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let me = us.aci_str();
        us.sender.send_text(&me, "note", T0).await.unwrap();
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].sid, me);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&me], 1, &puts[0]).await;
        assert_eq!(
            sent_of(&c).destination_service_id.as_deref(),
            Some(me.as_str())
        );
    });
}

#[test]
fn rejects_empty_text() {
    block_on(async {
        let us = us().await;
        let e = us.sender.send_text(&bob_name(), "", T0).await.unwrap_err();
        assert!(
            matches!(&e, CoreError::Protocol(m) if m == "empty message"),
            "{e:?}"
        );
        assert!(us.server.puts.borrow().is_empty());
    });
}

#[test]
fn oversized_device_lists_are_rejected() {
    for body in [
        json!({"missingDevices": (1..=1000).collect::<Vec<u32>>()}),
        json!({"missingDevices": (1..=9).collect::<Vec<u32>>()}),
        json!({"staleDevices": [0]}),
        json!({"extraDevices": [128]}),
        // 4 + 5 distinct ids across lists: over the total cap of 8.
        json!({"missingDevices": [1,2,3,4], "extraDevices": [5,6,7,8,9]}),
    ] {
        block_on(async {
            let us = us().await;
            let bob = bob_name();
            us.server.add(&bob, Remote::new(&[1]).await);
            us.server.script(409, body.clone());
            let gets_before = us.server.gets.borrow().len();
            let e = us.sender.send_text(&bob, "x", T0).await.unwrap_err();
            assert!(matches!(e, CoreError::Protocol(_)), "{body}: {e:?}");
            // Only the initial `*` lookup: no per-device fetch storm.
            assert_eq!(us.server.gets.borrow().len() - gets_before, 1, "{body}");
            assert_eq!(us.server.puts.borrow().len(), 1);
        });
    }
    // Duplicates collapse before counting.
    block_on(async {
        let us = us().await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1, 2]).await);
        us.server.script(
            409,
            json!({"missingDevices": [2, 2, 2, 2, 2, 2, 2, 2, 2, 2]}),
        );
        us.sender.send_text(&bob, "x", T0).await.unwrap();
    });
}

#[test]
fn sync_failure_is_reported() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        us.server.script(200, json!({}));
        us.server.script(500, json!({}));
        let out = us.sender.send_text(&bob, "hi", T0).await.unwrap();
        assert!(!out.sync_ok);
        assert_eq!(out.message.status, MessageStatus::Sent);
        assert!(
            crate::receive::get_message(&us.store, &bob, &out.message.id)
                .await
                .unwrap()
                .is_some()
        );
    });
}

#[test]
fn timestamps_are_strictly_increasing() {
    block_on(async {
        let us = us().await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        let a = us.sender.send_text(&bob, "a", T0).await.unwrap().message;
        let b = us.sender.send_text(&bob, "b", T0).await.unwrap().message;
        let c = us
            .sender
            .send_text(&bob, "c", T0 - 5)
            .await
            .unwrap()
            .message;
        assert_eq!((a.ts, b.ts, c.ts), (T0, T0 + 1, T0 + 2));
        assert_ne!(a.id, b.id);
        let stored = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(stored.len(), 3);
        let puts = us.server.accepted();
        assert_eq!(puts[1].body["timestamp"], T0 + 1);
    });
}

#[test]
fn sync_request_goes_to_own_devices() {
    use sp::sync_message::request::Type;
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let me = us.aci_str();
        us.sender.request_sync(Type::Contacts, T0).await.unwrap();
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].sid, me);
        assert_eq!(devices_of(&puts[0]), vec![1]);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&me], 1, &puts[0]).await;
        let Some(sp::content::Content::SyncMessage(sm)) = &c.content else {
            panic!("not a sync message: {c:?}")
        };
        let Some(sp::sync_message::Content::Request(r)) = &sm.content else {
            panic!("not a request: {sm:?}")
        };
        assert_eq!(r.r#type, Some(Type::Contacts as i32));
        assert!(sm.padding.as_ref().is_some_and(|p| !p.is_empty()));
        // Nothing is stored for a sync request.
        assert!(
            crate::receive::list_conversations(&us.store)
                .await
                .unwrap()
                .is_empty()
        );
    });
}

#[test]
fn sync_request_without_other_devices_is_ok() {
    block_on(async {
        let us = us().await;
        // Our account has no other device registered: nothing to send.
        us.server.add(
            &us.aci_str(),
            Remote {
                identity: us.identity,
                devs: vec![],
            },
        );
        us.sender
            .request_sync(sp::sync_message::request::Type::Keys, T0)
            .await
            .unwrap();
        assert!(us.server.accepted().is_empty());
    });
}

#[test]
fn ratchet_is_committed_before_the_ciphertext_is_sent() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        let before = us.store.backend_for_test().flush_count();
        us.sender.send_text(&bob, "hi", T0).await.unwrap();
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 2, "recipient and own phone");
        // Each PUT saw a vault commit that happened after the previous state change.
        assert!(puts[0].flushes > before, "commit before the recipient PUT");
        assert!(
            puts[1].flushes > puts[0].flushes,
            "commit before the sync PUT"
        );
    });
}

#[test]
fn failed_commit_sends_nothing() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        us.store.backend_for_test().set_fail_flush(true);
        assert!(us.sender.send_text(&bob, "never leaves", T0).await.is_err());
        assert!(us.server.puts.borrow().is_empty(), "nothing was sent");
        // The same holds for sync requests to our own devices.
        assert!(
            us.sender
                .request_sync(sp::sync_message::request::Type::Contacts, T0)
                .await
                .is_err()
        );
        assert!(us.server.puts.borrow().is_empty());
    });
}

#[test]
fn outgoing_timer_starts_at_send() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        crate::receive::put_conversation(
            &us.store,
            &crate::model::Conversation {
                id: bob.clone(),
                kind: crate::model::ConversationKind::Direct,
                title: "Bob".into(),
                last_ts: 0,
                unread: 0,
                auto_keep: false,
                expire_timer_s: Some(60),
                expire_timer_version: 7,
            },
        )
        .await
        .unwrap();
        // Signal server time runs 3 years behind this (local) clock.
        let server_now = T0 - 3 * 365 * 86_400_000;
        let time = Rc::new(ServerTime::default());
        assert!(time.observe(server_now, T0));
        let receiver = Rc::new(
            Receiver::new(
                us.store.clone(),
                us.aci,
                OUR_DEVICE,
                us.stores.clone(),
                None,
            )
            .unwrap(),
        );
        let sender = Sender::new(
            receiver,
            us.stores.clone(),
            us.aci,
            OUR_DEVICE,
            PROFILE_KEY,
            FakeChat(us.server.clone()),
        )
        .unwrap()
        .with_server_time(time);

        let out = sender.send_text(&bob, "poof", T0).await.unwrap();
        let m = out.message;
        assert_eq!(m.expires_in_ms, Some(60_000));
        assert_eq!(m.expires_at, Some(server_now + 60_000));
        let stored = crate::receive::get_message(&us.store, &bob, &m.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.expires_at, Some(server_now + 60_000));
        assert_eq!(
            us.store
                .get::<String>("expiry", &format!("{:020}.{}", server_now + 60_000, m.id))
                .await
                .unwrap(),
            Some(bob.clone())
        );
        // The recipient and the phone learn the timer.
        let puts = us.server.accepted();
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[0]).await;
        match &c.content {
            Some(sp::content::Content::DataMessage(d)) => {
                assert_eq!(d.expire_timer, Some(60));
                // The stored version goes with it, so an old timer never
                // rolls back a newer one on the peer.
                assert_eq!(d.expire_timer_version, Some(7));
            }
            _ => unreachable!(),
        }
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &puts[1]).await;
        let sent = sent_of(&c);
        assert_eq!(sent.expiration_start_timestamp, Some(server_now));
        let dm = sent.message.unwrap();
        assert_eq!(dm.expire_timer, Some(60));
        assert_eq!(dm.expire_timer_version, Some(7));
    });
}

#[test]
fn outgoing_timer_waits_for_server_time() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        crate::receive::put_conversation(
            &us.store,
            &crate::model::Conversation {
                id: bob.clone(),
                kind: crate::model::ConversationKind::Direct,
                title: "Bob".into(),
                last_ts: 0,
                unread: 0,
                auto_keep: false,
                expire_timer_s: Some(60),
                expire_timer_version: 0,
            },
        )
        .await
        .unwrap();
        // No server time: never the local clock; the sweep starts it.
        let m = us.sender.send_text(&bob, "poof", T0).await.unwrap().message;
        assert_eq!((m.expires_in_ms, m.expires_at), (Some(60_000), None));
        // Version 0 (unknown) is not sent.
        {
            let puts = us.server.accepted();
            let remotes = us.server.remotes.borrow();
            let (_, c) = open(&us, &remotes[&bob], 1, &puts[0]).await;
            match &c.content {
                Some(sp::content::Content::DataMessage(d)) => {
                    assert_eq!((d.expire_timer, d.expire_timer_version), (Some(60), None));
                }
                _ => unreachable!(),
            }
        }
        assert_eq!(
            us.store
                .get::<String>("expiry", &format!("p.{}", m.id))
                .await
                .unwrap(),
            Some(bob)
        );
    });
}

#[test]
fn read_sync_lists_sender_and_timestamp_for_own_devices_only() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let me = us.aci_str();
        let alice = random_aci().service_id_string();
        let bob = random_aci().service_id_string();
        // 101 valid reads (two sync messages) and one author that is not an ACI.
        let mut reads: Vec<(String, u64)> = (0..101).map(|i| (alice.clone(), T0 + i)).collect();
        reads.insert(1, ("PNI:not-an-aci".into(), T0 + 500));
        reads.push((bob.clone(), T0 + 900));
        us.sender.send_read_sync(&reads, T0 + 1_000).await.unwrap();
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 2, "chunks of MAX_READS_PER_SYNC");
        let remotes = us.server.remotes.borrow();
        let mut got: Vec<(String, u64)> = vec![];
        for put in &puts {
            // Only our own account: never a receipt to the authors.
            assert_eq!(put.sid, me);
            assert_eq!(devices_of(put), vec![1]);
            let (_, c) = open(&us, &remotes[&me], 1, put).await;
            let Some(sp::content::Content::SyncMessage(sm)) = &c.content else {
                panic!("not a sync message: {c:?}")
            };
            assert!(sm.content.is_none());
            assert!(sm.read.len() <= MAX_READS_PER_SYNC);
            assert!(sm.padding.as_ref().is_some_and(|p| !p.is_empty()));
            for r in &sm.read {
                let author = r.sender_aci.clone().unwrap();
                let binary = r.sender_aci_binary.clone().unwrap();
                assert_eq!(binary.len(), 16);
                let from_binary = Aci::from_uuid_bytes(binary.try_into().unwrap());
                assert_eq!(from_binary.service_id_string(), author, "both forms agree");
                got.push((author, r.timestamp.unwrap()));
            }
        }
        let want: Vec<(String, u64)> = reads
            .into_iter()
            .filter(|(a, _)| a != "PNI:not-an-aci")
            .collect();
        assert_eq!(got, want);
    });
}

#[test]
fn read_sync_without_reads_sends_nothing() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        us.sender.send_read_sync(&[], T0).await.unwrap();
        assert!(us.server.accepted().is_empty());
    });
}

#[test]
fn read_sync_failure_is_permanent_only_for_refusals() {
    use crate::send::ReadSyncFailure;
    let f = |error: CoreError, http_status| ReadSyncFailure { error, http_status };
    let net = || CoreError::Network("x".into());
    for s in [400, 401, 403, 404, 413, 499] {
        assert!(f(net(), Some(s)).is_permanent(), "{s}");
    }
    for s in [408, 429, 500, 503] {
        assert!(!f(net(), Some(s)).is_permanent(), "{s}");
    }
    assert!(!f(net(), None).is_permanent());
    assert!(!f(CoreError::Storage("x".into()), None).is_permanent());
    assert!(f(CoreError::Protocol("x".into()), None).is_permanent());
}

/// (verb, path, headers, body) of a request.
type SeenRequest = (String, String, Vec<String>, Option<Vec<u8>>);

/// Answers every `GET /v2/keys/…` with the same body (a fixed fixture, so
/// two fetches see the same pre-keys) and records what it was asked.
struct CannedKeys {
    body: Vec<u8>,
    seen: RefCell<Vec<SeenRequest>>,
}

#[async_trait(?Send)]
impl Requester for CannedKeys {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        self.seen
            .borrow_mut()
            .push((verb.into(), path.into(), headers, body));
        ok(200, self.body.clone())
    }
}

/// A sender of a fresh account of our own on `chat`.
async fn sender_on<R: Requester>(chat: R) -> (S, Sender<MemoryBackend, R>) {
    let store = new_store().await;
    let identity = IdentityKeyPair::generate(&mut SystemRng);
    let stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, identity, 1234);
    let aci = random_aci();
    let receiver = Rc::new(Receiver::new(store, aci, OUR_DEVICE, stores.clone(), None).unwrap());
    let sender = Sender::new(receiver, stores.clone(), aci, OUR_DEVICE, PROFILE_KEY, chat).unwrap();
    (stores, sender)
}

#[test]
fn bundle_parsing_shared_with_authenticated_fetch() {
    use crate::sealed::access::UnauthAccess;
    use crate::sealed::unauth::fetch_prekeys_unauth;
    use libsignal_protocol::SessionStore;
    use zeroize::Zeroizing;
    block_on(async {
        let bob = Remote::new(&[1, 3]).await;
        let bob_aci = random_aci();
        let sid = bob_aci.service_id_string();
        let body = bob.keys_json(None).to_string().into_bytes();
        let now = systime(T0);
        let canned = |body: &[u8]| CannedKeys {
            body: body.to_vec(),
            seen: RefCell::default(),
        };

        // The authenticated fetch: unchanged on the wire (no header, no body).
        let (auth_stores, auth) = sender_on(canned(&body)).await;
        auth.fetch_bundles(&sid, None, None, now).await.unwrap();
        assert_eq!(
            *auth.chat.seen.borrow(),
            vec![("GET".to_owned(), format!("/v2/keys/{sid}/*"), vec![], None)]
        );

        // The unauthenticated fetch of the same fixture, processed by the
        // shared step.
        let unauth_chat = canned(&body);
        let access = UnauthAccess::AccessKey(Zeroizing::new([7u8; 16]));
        let bundles = fetch_prekeys_unauth(&unauth_chat, &ServiceId::from(bob_aci), "*", &access)
            .await
            .unwrap();
        let parsed = parse_bundles(&body, |_| Ok(true)).unwrap();
        assert_eq!(bundles.len(), parsed.len());
        for (a, b) in bundles.iter().zip(&parsed) {
            assert_eq!(a.device_id().unwrap(), b.device_id().unwrap());
            assert_eq!(a.registration_id().unwrap(), b.registration_id().unwrap());
            assert_eq!(a.pre_key_id().unwrap(), b.pre_key_id().unwrap());
            assert_eq!(
                a.signed_pre_key_id().unwrap(),
                b.signed_pre_key_id().unwrap()
            );
            assert_eq!(a.kyber_pre_key_id().unwrap(), b.kyber_pre_key_id().unwrap());
            assert_eq!(a.identity_key().unwrap(), b.identity_key().unwrap());
        }
        let (unauth_stores, unauth) = sender_on(canned(b"")).await;
        unauth.process_bundles(&sid, &bundles, now).await.unwrap();
        assert!(unauth.chat.seen.borrow().is_empty());

        // Same sessions.
        let devices = |s: &S| {
            let s = s.clone();
            let sid = sid.clone();
            async move { s.usable_session_devices(&sid, now).await.unwrap() }
        };
        let want: Vec<DeviceId> = [1u32, 3].map(|d| DeviceId::try_from(d).unwrap()).into();
        assert_eq!(devices(&auth_stores).await, want);
        assert_eq!(devices(&unauth_stores).await, want);
        for d in want {
            let addr = ProtocolAddress::new(sid.clone(), d);
            let a = auth_stores.load_session(&addr).await.unwrap().unwrap();
            let b = unauth_stores.load_session(&addr).await.unwrap().unwrap();
            assert_eq!(a.remote_registration_id().unwrap(), 1000 + u32::from(d));
            assert_eq!(
                a.remote_registration_id().unwrap(),
                b.remote_registration_id().unwrap()
            );
            assert_eq!(
                a.remote_identity_key_bytes().unwrap(),
                b.remote_identity_key_bytes().unwrap()
            );
            assert_eq!(a.session_version().unwrap(), b.session_version().unwrap());
            assert_eq!(
                auth_stores.get_identity(&addr).await.unwrap(),
                unauth_stores.get_identity(&addr).await.unwrap()
            );
        }
    });
}
