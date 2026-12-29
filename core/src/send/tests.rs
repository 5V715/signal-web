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
use crate::sealed::access::access_key;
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
    /// The device's own vault (a test recipient [`Receiver`] runs on it).
    store: Rc<EncryptedStore<MemoryBackend>>,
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
    let store = new_store().await;
    let mut stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, identity, reg);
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
        store,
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
        Self::with_identity(ids, IdentityKeyPair::generate(&mut SystemRng)).await
    }

    /// Devices `ids` of an account with `identity` (our own account's
    /// other devices).
    pub(crate) async fn with_identity(ids: &[u32], identity: IdentityKeyPair) -> Self {
        let mut devs = vec![];
        for &i in ids {
            devs.push(dev("", i, 1000 + i, identity).await);
        }
        Self { identity, devs }
    }

    fn dev(&self, id: u32) -> &Dev {
        self.devs.iter().find(|d| d.id == id).unwrap()
    }

    /// Open the message for `device` in a `PUT /v1/messages` JSON `body` sent
    /// by `from` (an authenticated 1:1 send: PreKey or Signal message) to
    /// account `to`, as the recipient does; the unpadded `Content`.
    pub(crate) async fn open_put(
        &self,
        from: &ProtocolAddress,
        to: &str,
        device: u32,
        body: &Value,
    ) -> sp::Content {
        open_put_with(&self.dev(device).stores, from, to, device, body).await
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

/// [`Remote::open_put`] as the account device `device` with `stores` opens
/// it (a test peer's own stores).
pub(crate) async fn open_put_with(
    stores: &S,
    from: &ProtocolAddress,
    to: &str,
    device: u32,
    body: &Value,
) -> sp::Content {
    let msgs = body["messages"].as_array().unwrap();
    let m = msgs
        .iter()
        .find(|m| m["destinationDeviceId"] == device)
        .unwrap();
    let bytes = STANDARD.decode(m["content"].as_str().unwrap()).unwrap();
    let ct = match m["type"].as_i64().unwrap() {
        3 => CiphertextMessage::PreKeySignalMessage(
            PreKeySignalMessage::try_from(&bytes[..]).unwrap(),
        ),
        1 => CiphertextMessage::SignalMessage(SignalMessage::try_from(&bytes[..]).unwrap()),
        t => panic!("unexpected type {t}"),
    };
    let me = ProtocolAddress::new(to.to_owned(), DeviceId::try_from(device).unwrap());
    let mut s = stores.clone();
    let plain = message_decrypt(
        &ct,
        from,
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
    let i = plain.iter().rposition(|b| *b != 0).unwrap();
    sp::Content::decode(&plain[..i]).unwrap()
}

#[derive(Clone, Debug)]
struct Put {
    sid: String,
    status: u16,
    body: Value,
    /// Request headers (`name:value`).
    headers: Vec<String>,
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
    /// `GET /v1/certificate/delivery` answer: the serialized certificate
    /// (`None`: HTTP 500).
    cert: RefCell<Option<Vec<u8>>>,
    /// Certificate requests seen.
    cert_gets: Cell<usize>,
    /// When set: the receiver whose ACI lock a certificate request must
    /// not find held ([`Self::cert_under_aci`] records it).
    cert_probe: RefCell<Option<Rc<Receiver<MemoryBackend>>>>,
    /// A certificate request came while the probe's ACI lock was held.
    cert_under_aci: Cell<bool>,
    /// Access keys the server knows, by service id (sealed sends).
    access: RefCell<HashMap<String, [u8; 16]>>,
    /// Unauthenticated socket: requests seen (verb, path, headers).
    unauth_reqs: RefCell<Vec<(String, String, Vec<String>)>>,
    /// Unauthenticated socket: PUTs seen.
    unauth_puts: RefCell<Vec<Put>>,
    /// Canned (status, body) answers for the next unauthenticated PUTs.
    unauth_script: RefCell<VecDeque<(u16, String)>>,
    /// The unauthenticated socket is unavailable (every request fails).
    unauth_down: Cell<bool>,
    /// Unauthenticated pre-key fetches get 401 whatever the key.
    unauth_get_denied: Cell<bool>,
    /// Upload form answer (status, body); `None`: a valid cdn2 form.
    form: RefCell<Option<(u16, String)>>,
    /// Upload form requests seen (paths).
    form_gets: RefCell<Vec<String>>,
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
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        let s = &self.0;
        if verb == "GET" && path.starts_with("/v1/certificate/delivery") {
            assert_eq!(path, "/v1/certificate/delivery?includeE164=false");
            s.cert_gets.set(s.cert_gets.get() + 1);
            if let Some(rx) = s.cert_probe.borrow().as_ref()
                && rx.aci_lock().try_lock().is_none()
            {
                s.cert_under_aci.set(true);
            }
            return match &*s.cert.borrow() {
                Some(c) => ok(
                    200,
                    json!({"certificate": STANDARD.encode(c)})
                        .to_string()
                        .into_bytes(),
                ),
                None => ok(500, vec![]),
            };
        }
        if verb == "GET" && path.starts_with("/v4/attachments/form/upload?") {
            s.form_gets.borrow_mut().push(path.to_owned());
            let (status, body) = s
                .form
                .borrow()
                .clone()
                .unwrap_or_else(|| (200, crate::upload::tests::cdn2_json()));
            return ok(status, body.into_bytes());
        }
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
            headers,
            flushes,
        });
        ok(status, resp.into_bytes())
    }
}

/// The unauthenticated socket of the fake server: `GET /v2/keys` and
/// `PUT /v1/messages` with exactly one `Unidentified-Access-Key` header,
/// which must match the recipient's access key (else 401).
struct FakeUnauth(Rc<Server>);

impl FakeUnauth {
    fn authorized(&self, sid: &str, headers: &[String]) -> bool {
        let Some(key) = self.0.access.borrow().get(sid).copied() else {
            return false;
        };
        let want = format!("Unidentified-Access-Key:{}", STANDARD.encode(key));
        headers
            .iter()
            .filter(|h| !h.starts_with("content-type:"))
            .count()
            == 1
            && headers.contains(&want)
    }
}

#[async_trait(?Send)]
impl Requester for FakeUnauth {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        let s = &self.0;
        s.unauth_reqs
            .borrow_mut()
            .push((verb.to_owned(), path.to_owned(), headers.clone()));
        if s.unauth_down.get() {
            return Err(crate::sealed::unauth::unavailable());
        }
        if verb == "GET" {
            let rest = path.strip_prefix("/v2/keys/").unwrap();
            let (sid, dev) = rest.split_once('/').unwrap();
            if s.unauth_get_denied.get() || !self.authorized(sid, &headers) {
                return ok(401, vec![]);
            }
            let remotes = s.remotes.borrow();
            let r = remotes.get(sid).unwrap();
            let only = (dev != "*").then(|| dev.parse::<u32>().unwrap());
            return ok(200, r.keys_json(only).to_string().into_bytes());
        }
        assert_eq!(verb, "PUT");
        let sid = path.strip_prefix("/v1/messages/").unwrap().to_owned();
        let body: Value = serde_json::from_slice(&body.unwrap()).unwrap();
        let (status, resp) = if self.authorized(&sid, &headers) {
            s.unauth_script
                .borrow_mut()
                .pop_front()
                .unwrap_or((200, "{}".into()))
        } else {
            (401, String::new())
        };
        s.unauth_puts.borrow_mut().push(Put {
            sid,
            status,
            body,
            headers,
            flushes: 0,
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
    /// The sealed-sender trust root of [`sealed_us`] (signs our
    /// certificate; recipients validate against it).
    root: Option<KeyPair>,
    /// The certificate signer of [`sealed_us`] (server key and certificate).
    signer: Option<(KeyPair, libsignal_protocol::ServerCertificate)>,
    /// The sender's server time in [`sealed_us`].
    time: Option<Rc<ServerTime>>,
}

impl Us {
    /// Have the certificate server issue our certificate expiring at
    /// `expires_ms` ([`sealed_us`] only).
    fn issue_cert(&self, expires_ms: u64) {
        let (server, server_cert) = self.signer.as_ref().unwrap();
        let cert = SenderCertificate::new(
            self.aci_str(),
            None,
            *self.identity.public_key(),
            DeviceId::try_from(OUR_DEVICE).unwrap(),
            Timestamp::from_epoch_millis(expires_ms),
            server_cert.clone(),
            &server.private_key,
            &mut SystemRng,
        )
        .unwrap();
        *self.server.cert.borrow_mut() = Some(cert.serialized().unwrap().to_vec());
    }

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
        root: None,
        signer: None,
        time: None,
    }
}

/// [`us`] able to send sealed: an unauthenticated chat, fresh server time
/// (`T0`), and a certificate server under a test trust root that the
/// receiver (and so the certificate check) trusts.
async fn sealed_us() -> Us {
    let time = Rc::new(ServerTime::default());
    assert!(time.observe(T0, T0));
    sealed_us_with(time).await
}

async fn sealed_us_with(time: Rc<ServerTime>) -> Us {
    let mut us = us().await;
    let mut rng = SystemRng;
    let root = KeyPair::generate(&mut rng);
    let server = KeyPair::generate(&mut rng);
    let server_cert = libsignal_protocol::ServerCertificate::new(
        1,
        server.public_key,
        &root.private_key,
        &mut rng,
    )
    .unwrap();
    us.signer = Some((server, server_cert));
    us.issue_cert(T0 + 30 * 86_400_000);
    us.time = Some(time.clone());
    let receiver = Rc::new(
        Receiver::new(
            us.store.clone(),
            us.aci,
            OUR_DEVICE,
            us.stores.clone(),
            None,
        )
        .unwrap()
        .with_trust_roots(vec![root.public_key]),
    );
    us.sender = Sender::new(
        receiver,
        us.stores.clone(),
        us.aci,
        OUR_DEVICE,
        PROFILE_KEY,
        FakeChat(us.server.clone()),
    )
    .unwrap()
    .with_server_time(time)
    .with_unauth(Rc::new(FakeUnauth(us.server.clone())));
    us.root = Some(root);
    us
}

/// Bob's profile key (the server derives his access key from it).
const BOB_PROFILE_KEY: [u8; 32] = [0x5b; 32];

/// Register `bob` (devices `ids`) with the server, which knows his access
/// key, and store `contact_key` as his profile key on our side.
async fn add_bob(us: &Us, bob: &str, ids: &[u32], contact_key: Option<[u8; 32]>) {
    us.server.add(bob, Remote::new(ids).await);
    us.server
        .access
        .borrow_mut()
        .insert(bob.to_owned(), *access_key(&BOB_PROFILE_KEY));
    if let Some(k) = contact_key {
        let mut c = crate::model::ContactNames::default();
        c.profile_key = Some(k);
        crate::receive::put_contact(&us.store, bob, &c)
            .await
            .unwrap();
    }
}

fn bob_access_header() -> String {
    format!(
        "Unidentified-Access-Key:{}",
        STANDARD.encode(*access_key(&BOB_PROFILE_KEY))
    )
}

/// PUTs to `sid` on the authenticated socket.
fn auth_puts_to(us: &Us, sid: &str) -> Vec<Put> {
    us.server
        .puts
        .borrow()
        .iter()
        .filter(|p| p.sid == sid)
        .cloned()
        .collect()
}

/// Open the sealed message for `device` in `put` like a recipient does
/// (`sealed_sender_decrypt` against our test trust root): the sender's
/// ACI string, its device id and the unpadded `Content`.
async fn open_sealed(
    us: &Us,
    remote: &Remote,
    device: u32,
    put: &Put,
) -> (String, DeviceId, sp::Content) {
    let msgs = put.body["messages"].as_array().unwrap();
    let m = msgs
        .iter()
        .find(|m| m["destinationDeviceId"] == device)
        .unwrap_or_else(|| panic!("no message for device {device}"));
    assert_eq!(m["type"], 6, "UnidentifiedSender");
    let d = remote.dev(device);
    assert_eq!(m["destinationRegistrationId"], d.reg);
    let bytes = STANDARD.decode(m["content"].as_str().unwrap()).unwrap();
    let mut s = d.stores.clone();
    let r = libsignal_protocol::sealed_sender_decrypt(
        &bytes,
        &us.root.as_ref().unwrap().public_key,
        Timestamp::from_epoch_millis(T0),
        None,
        put.sid.clone(),
        DeviceId::try_from(device).unwrap(),
        &mut s.clone(),
        &mut s.clone(),
        &mut s.clone(),
        &s.clone(),
        &mut s,
    )
    .await
    .unwrap();
    let plain = r.message;
    assert_eq!((plain.len() + 1) % 80, 0, "padded length");
    let i = plain.iter().rposition(|b| *b != 0).unwrap();
    assert_eq!(plain[i], 0x80);
    (
        r.sender_uuid,
        r.device_id,
        sp::Content::decode(&plain[..i]).unwrap(),
    )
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
fn group_ids_route_to_the_group_path() {
    block_on(async {
        let us = us().await;
        // Routed to `send_group_text`: an unknown group is refused before
        // any network, nothing is stored.
        let e = us.sender.send_text("g:00ff", "hi", T0).await.unwrap_err();
        assert!(
            matches!(&e, CoreError::Protocol(m) if m == "unknown group"),
            "{e:?}"
        );
        assert!(us.server.puts.borrow().is_empty());
        assert!(us.server.gets.borrow().is_empty());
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
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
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
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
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

// ---- Sealed sender (1:1) ----

#[test]
fn sealed_when_profile_key_known() {
    block_on(async {
        let us = sealed_us().await;
        with_phone(&us).await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1, 3], Some(BOB_PROFILE_KEY)).await;

        let out = us.sender.send_text(&bob, "psst", T0).await.unwrap();
        assert_eq!(out.message.status, MessageStatus::Sent);
        assert!(out.sync_ok);

        // The message went on the unauthenticated socket, type 6, with
        // Bob's access key and nothing else auth-related.
        let puts = us.server.unauth_puts.borrow().clone();
        assert_eq!(puts.len(), 1);
        let p = &puts[0];
        assert_eq!((p.sid.as_str(), p.status), (bob.as_str(), 200));
        assert_eq!(
            p.headers,
            vec![
                "content-type:application/json".to_owned(),
                bob_access_header()
            ]
        );
        assert_eq!(devices_of(p), vec![1, 3]);
        for m in p.body["messages"].as_array().unwrap() {
            assert_eq!(m["type"], 6);
        }
        assert_eq!(p.body["timestamp"], T0);
        // Bob's keys came unauthenticated too, with the same header.
        let reqs = us.server.unauth_reqs.borrow().clone();
        assert_eq!(reqs[0].0, "GET");
        assert_eq!(reqs[0].1, format!("/v2/keys/{bob}/*"));
        assert_eq!(reqs[0].2, vec![bob_access_header()]);

        // The authenticated socket saw nothing for Bob: only our sync
        // transcript (and our own keys).
        assert!(auth_puts_to(&us, &bob).is_empty());
        assert!(
            us.server.gets.borrow().iter().all(|g| !g.contains(&bob)),
            "{:?}",
            us.server.gets.borrow()
        );
        assert_eq!(auth_puts_to(&us, &us.aci_str()).len(), 1);
        assert_eq!(us.server.cert_gets.get(), 1);

        // Stored as today.
        let stored = crate::receive::get_message(&us.store, &bob, &out.message.id)
            .await
            .unwrap();
        assert_eq!(stored, Some(out.message));
    });
}

#[test]
fn recipient_decrypts_sealed_message() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        us.sender.send_text(&bob, "sealed one", T0).await.unwrap();
        us.sender
            .send_text(&bob, "sealed two", T0 + 1)
            .await
            .unwrap();

        let puts = us.server.unauth_puts.borrow().clone();
        assert_eq!(puts.len(), 2);
        let remotes = us.server.remotes.borrow();
        for (put, want) in puts.iter().zip(["sealed one", "sealed two"]) {
            let (sender, device, c) = open_sealed(&us, &remotes[&bob], 1, put).await;
            assert_eq!(sender, us.aci_str());
            assert_eq!(device, DeviceId::try_from(OUR_DEVICE).unwrap());
            let (body, ts) = body_of(&c);
            assert_eq!(body, want);
            assert_eq!(put.body["timestamp"], ts);
            match &c.content {
                Some(sp::content::Content::DataMessage(d)) => {
                    assert_eq!(d.profile_key.as_deref(), Some(&PROFILE_KEY[..]));
                }
                _ => unreachable!(),
            }
        }
    });
}

#[test]
fn identified_without_profile_key() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], None).await;
        us.sender.send_text(&bob, "hi", T0).await.unwrap();
        assert!(us.server.unauth_reqs.borrow().is_empty());
        assert_eq!(us.server.cert_gets.get(), 0, "no certificate needed");
        let to_bob = auth_puts_to(&us, &bob);
        assert_eq!(to_bob.len(), 1);
        assert_eq!(to_bob[0].headers, vec!["content-type:application/json"]);
        let remotes = us.server.remotes.borrow();
        let (ty, c) = open(&us, &remotes[&bob], 1, &to_bob[0]).await;
        assert_eq!(ty, 3);
        assert_eq!(body_of(&c).0, "hi");
    });
}

#[test]
fn unauthorized_401_resends_identified_once_and_marks_stale() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        us.sender.send_text(&bob, "one", T0).await.unwrap();
        assert_eq!(us.server.unauth_puts.borrow().len(), 1);

        // Bob rotated his profile key; ours is outdated: the sealed PUT
        // (sessions exist, no key fetch) gets 401.
        let mut c = crate::model::ContactNames::default();
        c.profile_key = Some([0x01; 32]);
        crate::receive::put_contact(&us.store, &bob, &c)
            .await
            .unwrap();
        let out = us.sender.send_text(&bob, "two", T0 + 1).await.unwrap();
        assert_eq!(out.message.status, MessageStatus::Sent);

        let unauth = us.server.unauth_puts.borrow().clone();
        assert_eq!(unauth.len(), 2);
        assert_eq!(unauth[1].status, 401);
        // Exactly one identified resend.
        let to_bob = auth_puts_to(&us, &bob);
        assert_eq!(to_bob.len(), 1);
        assert_eq!(to_bob[0].status, 200);
        let remotes = us.server.remotes.borrow();
        // Same session as the sealed send (Bob has not answered yet: still
        // a pre-key message).
        let (ty, c) = open(&us, &remotes[&bob], 1, &to_bob[0]).await;
        assert_eq!(ty, 3);
        assert_eq!(body_of(&c), ("two".to_owned(), T0 + 1));
        assert!(us.sender.stale_access.borrow().contains(&bob));
    });
}

#[test]
fn stale_contact_goes_identified_next_time() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        // Wrong key from the start: the unauthenticated key fetch gets 401,
        // so this send goes identified (with the authenticated fetch).
        add_bob(&us, &bob, &[1], Some([0x01; 32])).await;
        us.sender.send_text(&bob, "one", T0).await.unwrap();
        let reqs = us.server.unauth_reqs.borrow().len();
        assert_eq!(reqs, 1, "only the rejected key fetch");
        assert!(us.server.unauth_puts.borrow().is_empty());
        assert_eq!(auth_puts_to(&us, &bob).len(), 1);
        assert_eq!(
            us.server
                .gets
                .borrow()
                .iter()
                .filter(|g| g.contains(&bob))
                .count(),
            1,
            "1:1 falls back to the authenticated fetch"
        );

        // Later sends to Bob go identified without trying sealed again,
        // even once the right key is known (stale for the session).
        let mut c = crate::model::ContactNames::default();
        c.profile_key = Some(BOB_PROFILE_KEY);
        crate::receive::put_contact(&us.store, &bob, &c)
            .await
            .unwrap();
        for i in 1..3 {
            us.sender.send_text(&bob, "again", T0 + i).await.unwrap();
        }
        assert_eq!(us.server.unauth_reqs.borrow().len(), reqs);
        assert_eq!(auth_puts_to(&us, &bob).len(), 3);

        // Another contact still goes sealed.
        let carol = bob_name();
        add_bob(&us, &carol, &[1], Some(BOB_PROFILE_KEY)).await;
        us.sender.send_text(&carol, "hi", T0 + 5).await.unwrap();
        assert_eq!(us.server.unauth_puts.borrow().len(), 1);
        assert!(auth_puts_to(&us, &carol).is_empty());
    });
}

#[test]
fn unauth_network_failure_stores_failed_no_identified() {
    block_on(async {
        let us = sealed_us().await;
        with_phone(&us).await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        us.sender.send_text(&bob, "one", T0).await.unwrap();

        us.server.unauth_down.set(true);
        let before = us.server.puts.borrow().len();
        let e = us.sender.send_text(&bob, "two", T0 + 1).await.unwrap_err();
        assert!(matches!(e, CoreError::Network(_)), "{e:?}");
        assert_eq!(
            e.to_string(),
            "network error: unauthenticated socket unavailable"
        );
        // No identified resend, no sync transcript.
        assert_eq!(us.server.puts.borrow().len(), before);
        let stored = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(stored.len(), 2);
        let two = stored.iter().find(|m| m.body == "two").unwrap();
        assert_eq!(two.status, MessageStatus::Failed);
        // Not a 401: the contact is not marked stale.
        assert!(us.sender.stale_access.borrow().is_empty());
    });
}

#[test]
fn sealed_404_fails_without_identified_resend() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        us.server
            .unauth_script
            .borrow_mut()
            .push_back((404, String::new()));
        let e = us.sender.send_text(&bob, "x", T0).await.unwrap_err();
        assert!(matches!(e, CoreError::Network(_)), "{e:?}");
        assert!(auth_puts_to(&us, &bob).is_empty());
        let stored = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(stored[0].status, MessageStatus::Failed);
    });
}

#[test]
fn sealed_409_fetches_keys_unauth_with_access_key() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1, 3], Some(BOB_PROFILE_KEY)).await;
        us.sender.send_text(&bob, "one", T0).await.unwrap();

        // Bob unlinks device 3 and links device 2.
        {
            let mut remotes = us.server.remotes.borrow_mut();
            let r = remotes.get_mut(&bob).unwrap();
            let identity = r.identity;
            r.devs.retain(|d| d.id != 3);
            r.devs.push(dev("", 2, 1002, identity).await);
        }
        us.server.unauth_script.borrow_mut().push_back((
            409,
            json!({"missingDevices": [2], "extraDevices": [3]}).to_string(),
        ));
        us.server.unauth_reqs.borrow_mut().clear();
        us.sender.send_text(&bob, "two", T0 + 1).await.unwrap();

        let reqs = us.server.unauth_reqs.borrow().clone();
        let gets: Vec<_> = reqs.iter().filter(|r| r.0 == "GET").collect();
        assert_eq!(gets.len(), 1);
        assert_eq!(gets[0].1, format!("/v2/keys/{bob}/2"));
        assert_eq!(gets[0].2, vec![bob_access_header()]);
        let puts = us.server.unauth_puts.borrow().clone();
        assert_eq!(puts.len(), 3);
        assert_eq!((puts[1].status, devices_of(&puts[1])), (409, vec![1, 3]));
        assert_eq!((puts[2].status, devices_of(&puts[2])), (200, vec![1, 2]));
        // Never the authenticated socket for Bob.
        assert!(auth_puts_to(&us, &bob).is_empty());
        assert!(us.server.gets.borrow().iter().all(|g| !g.contains(&bob)));
        let remotes = us.server.remotes.borrow();
        let (_, _, c) = open_sealed(&us, &remotes[&bob], 2, &puts[2]).await;
        assert_eq!(body_of(&c).0, "two");
    });
}

#[test]
fn sealed_409_key_fetch_401_goes_identified_once() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        us.sender.send_text(&bob, "one", T0).await.unwrap();
        {
            let mut remotes = us.server.remotes.borrow_mut();
            let r = remotes.get_mut(&bob).unwrap();
            let identity = r.identity;
            r.devs.push(dev("", 2, 1002, identity).await);
        }
        us.server.unauth_script.borrow_mut().push_back((
            409,
            json!({"missingDevices": [2], "extraDevices": []}).to_string(),
        ));
        us.server
            .script(409, json!({"missingDevices": [2], "extraDevices": []}));
        // The unauthenticated fetch of device 2's keys gets 401.
        us.server.unauth_get_denied.set(true);
        let out = us.sender.send_text(&bob, "two", T0 + 1).await.unwrap();
        assert_eq!(out.message.status, MessageStatus::Sent);

        // The sealed attempt stopped at the rejected fetch (no second
        // sealed PUT); the identified send fixed the devices with the
        // authenticated fetch, as 1:1 does today, and delivered once.
        let unauth = us.server.unauth_puts.borrow().clone();
        assert_eq!(unauth.len(), 2);
        assert_eq!(unauth[1].status, 409);
        let to_bob = auth_puts_to(&us, &bob);
        assert_eq!(to_bob.len(), 2);
        assert_eq!(to_bob[0].status, 409);
        assert_eq!(
            (to_bob[1].status, devices_of(&to_bob[1])),
            (200, vec![1, 2])
        );
        assert!(
            us.server
                .gets
                .borrow()
                .contains(&format!("/v2/keys/{bob}/2"))
        );
        assert!(us.sender.stale_access.borrow().contains(&bob));
    });
}

#[test]
fn no_server_time_goes_identified() {
    block_on(async {
        // Never any server time.
        let us = sealed_us_with(Rc::new(ServerTime::default())).await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        us.sender.send_text(&bob, "a", T0).await.unwrap();
        // Server time gone stale by the local clock (a jump): identified
        // too, never judged on the local clock.
        let time = Rc::new(ServerTime::default());
        assert!(time.observe(T0, T0));
        let us2 = sealed_us_with(time).await;
        add_bob(&us2, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        us2.sender
            .send_text(&bob, "b", T0 + crate::expiry::FRESH_MS + 1)
            .await
            .unwrap();
        for u in [&us, &us2] {
            assert!(u.server.unauth_reqs.borrow().is_empty());
            assert_eq!(u.server.cert_gets.get(), 0);
            assert_eq!(auth_puts_to(u, &bob).len(), 1);
        }
    });
}

#[test]
fn certificate_failure_goes_identified() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        *us.server.cert.borrow_mut() = None;
        us.sender.send_text(&bob, "a", T0).await.unwrap();
        assert_eq!(us.server.cert_gets.get(), 1);
        assert!(us.server.unauth_reqs.borrow().is_empty());
        assert_eq!(auth_puts_to(&us, &bob).len(), 1);
        // Not a 401: the contact stays eligible.
        assert!(us.sender.stale_access.borrow().is_empty());
    });
}

#[test]
fn sync_transcript_reports_unidentified_truthfully() {
    block_on(async {
        let us = sealed_us().await;
        with_phone(&us).await;
        let bob = bob_name();
        let carol = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        add_bob(&us, &carol, &[1], None).await;
        let dave = bob_name();
        add_bob(&us, &dave, &[1], Some([0x01; 32])).await;

        us.sender.send_text(&bob, "sealed", T0).await.unwrap();
        us.sender
            .send_text(&carol, "identified", T0 + 1)
            .await
            .unwrap();
        // 401, then identified.
        us.sender
            .send_text(&dave, "fallback", T0 + 2)
            .await
            .unwrap();

        let own = us.aci_str();
        let syncs: Vec<Put> = auth_puts_to(&us, &own)
            .into_iter()
            .filter(|p| p.status == 200)
            .collect();
        assert_eq!(syncs.len(), 3);
        let remotes = us.server.remotes.borrow();
        for (put, (dest, want)) in syncs
            .iter()
            .zip([(&bob, true), (&carol, false), (&dave, false)])
        {
            // The transcript itself stays authenticated.
            assert_eq!(put.headers, vec!["content-type:application/json"]);
            let (_, c) = open(&us, &remotes[&own], 1, put).await;
            let sent = sent_of(&c);
            assert_eq!(sent.unidentified_status.len(), 1);
            let st = &sent.unidentified_status[0];
            assert_eq!(st.destination_service_id.as_deref(), Some(dest.as_str()));
            assert_eq!(st.unidentified, Some(want), "{dest}");
        }
    });
}

#[test]
fn libsignal_errors_carry_no_service_id() {
    block_on(async {
        let us = us().await;
        let bob = bob_name();
        let d1 = DeviceId::try_from(1u32).unwrap();
        let addr = ProtocolAddress::new(bob.clone(), d1);
        let uuid = bob.trim_start_matches("PNI:").to_owned();
        let clean = |e: &CoreError| {
            let shown = format!("{e} {e:?}");
            assert!(!shown.contains(&uuid), "service id leaked: {shown}");
        };
        // The send path: no session with Bob's device, libsignal names the
        // address in its error.
        let e = us
            .sender
            .encrypt_all(&bob, &[d1], &b"x"[..], systime(T0))
            .await
            .err()
            .unwrap();
        assert!(matches!(e, CoreError::Protocol(_)), "{e:?}");
        clean(&e);
        let e = proto_err(
            "encrypt",
            SignalProtocolError::InvalidRegistrationId(addr.clone(), 7),
        );
        clean(&e);
        assert_eq!(
            e.to_string(),
            CoreError::Protocol("encrypt failed".into()).to_string()
        );
        // Untrusted identity keeps its own error.
        let e = proto_err(
            "encrypt",
            SignalProtocolError::UntrustedIdentity(addr.clone()),
        );
        assert!(is_identity_changed(&e));
        // Store errors on the send path too.
        let e = store_err("session registration id")(SignalProtocolError::InvalidRegistrationId(
            addr, 7,
        ));
        assert!(matches!(e, CoreError::Storage(_)), "{e:?}");
        clean(&e);
    });
}

#[test]
fn stored_certificate_serves_when_refetch_fails_within_24h() {
    block_on(async {
        let us = sealed_us().await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        // Valid for 10 h: stored, but due for renewal on every use.
        us.issue_cert(T0 + 10 * 3_600_000);
        us.sender.send_text(&bob, "one", T0).await.unwrap();
        *us.server.cert.borrow_mut() = None;
        us.sender.send_text(&bob, "two", T0 + 1).await.unwrap();
        assert_eq!(us.server.cert_gets.get(), 2, "the refetch was tried");
        // The failed refetch starts the backoff even though the stored
        // certificate served: a send within 5 minutes uses the stored one
        // without asking again.
        let time = us.time.clone().unwrap();
        let later = T0 + 5 * 60_000 - 1;
        assert!(time.observe(later, later));
        us.sender.send_text(&bob, "three", later).await.unwrap();
        assert_eq!(us.server.cert_gets.get(), 2, "no request in the backoff");
        // All sealed.
        assert_eq!(us.server.unauth_puts.borrow().len(), 3);
        assert!(auth_puts_to(&us, &bob).is_empty());
    });
}

#[test]
fn failed_certificate_fetch_backs_off_five_minutes() {
    block_on(async {
        let us = sealed_us().await;
        let time = us.time.clone().unwrap();
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        *us.server.cert.borrow_mut() = None;
        us.sender.send_text(&bob, "one", T0).await.unwrap();
        // Within 5 minutes of server time: identified, no request.
        let later = T0 + 5 * 60_000 - 1;
        assert!(time.observe(later, later));
        us.sender.send_text(&bob, "two", later).await.unwrap();
        assert_eq!(us.server.cert_gets.get(), 1);
        assert_eq!(auth_puts_to(&us, &bob).len(), 2);
        assert!(us.server.unauth_reqs.borrow().is_empty());
        // Not a 401: the contact is not stale.
        assert!(us.sender.stale_access.borrow().is_empty());

        // After 5 minutes the certificate is asked for again (and now
        // works: sealed).
        us.issue_cert(T0 + 30 * 86_400_000);
        let after = T0 + 5 * 60_000;
        assert!(time.observe(after, after));
        us.sender.send_text(&bob, "three", after).await.unwrap();
        assert_eq!(us.server.cert_gets.get(), 2);
        assert_eq!(us.server.unauth_puts.borrow().len(), 1);
    });
}

#[test]
fn padded_plaintext_is_one_presized_wiped_buffer() {
    for body_len in [0usize, 1, 60, 77, 78, 79, 80, 158, 500, 2048] {
        let content = sp::Content {
            content: Some(sp::content::Content::DataMessage(sp::DataMessage {
                body: Some("x".repeat(body_len)),
                ..Default::default()
            })),
            ..Default::default()
        };
        let p = padded_plaintext(&content).unwrap();
        // Same bytes as Desktop padding of the encoded content.
        assert_eq!(*p, pad(content.encode_to_vec()), "body {body_len}");
        // Allocated once at its final size: nothing was reallocated (no
        // unwiped copy left behind), and nothing spare.
        assert_eq!(p.capacity(), p.len(), "body {body_len}");
    }
}

// ---- Replies and mentions on the wire (signal-facts 6.2, 6.3) ----

fn data_of(c: &sp::Content) -> sp::DataMessage {
    match &c.content {
        Some(sp::content::Content::DataMessage(d)) => d.clone(),
        other => panic!("not a data message: {other:?}"),
    }
}

fn uuid_bytes(sid: &str) -> Vec<u8> {
    let a = libsignal_core::Aci::parse_from_service_id_string(sid).unwrap();
    uuid::Uuid::from(a).as_bytes().to_vec()
}

/// A quote of `author`'s message `ts` with a spoiler and a mention of
/// `mentioned`, and an image summary.
pub(super) fn sample_quote(author: &str, mentioned: &str, ts: u64) -> crate::model::Quote {
    use crate::model::{BodyRange, Quote, QuoteKind, QuotedAttachment, Style};
    Quote {
        target_ts: ts,
        author: author.to_owned(),
        text: "see \u{FFFC}".into(),
        ranges: vec![
            BodyRange::Style {
                start: 0,
                length: 3,
                style: Style::Spoiler,
            },
            BodyRange::Mention {
                start: 4,
                length: 1,
                aci: mentioned.to_owned(),
            },
        ],
        attachments: vec![QuotedAttachment {
            content_type: "image/png".into(),
            file_name: Some("a.png".into()),
        }],
        kind: QuoteKind::Normal,
        group_id: None,
        referenced_not_found: false,
    }
}

/// `dm` carries `sample_quote(author, mentioned, ts)` and one body mention
/// of `mentioned` at 3, as Desktop sends them.
pub(super) fn assert_wire_compose(dm: &sp::DataMessage, author: &str, mentioned: &str, ts: u64) {
    use sp::body_range::{AssociatedValue as V, Style as S};
    assert_eq!(
        dm.body_ranges,
        vec![sp::BodyRange {
            start: Some(3),
            length: Some(1),
            associated_value: Some(V::MentionAciBinary(uuid_bytes(mentioned))),
        }]
    );
    assert_eq!(dm.required_protocol_version, Some(6));
    let q = dm.quote.as_ref().expect("quote");
    assert_eq!(q.id, Some(ts));
    assert_eq!(
        q.author_aci_binary.as_deref(),
        Some(&uuid_bytes(author)[..])
    );
    assert_eq!(q.author_aci, None);
    assert_eq!(q.text.as_deref(), Some("see \u{FFFC}"));
    assert_eq!(q.group_id, None);
    assert_eq!(q.r#type, Some(0));
    assert_eq!(q.attachments.len(), 1);
    assert_eq!(q.attachments[0].content_type.as_deref(), Some("image/png"));
    assert_eq!(q.attachments[0].file_name.as_deref(), Some("a.png"));
    assert!(q.attachments[0].thumbnail.is_none(), "no thumbnail is sent");
    assert_eq!(
        q.body_ranges,
        vec![
            sp::BodyRange {
                start: Some(0),
                length: Some(3),
                associated_value: Some(V::Style(S::Spoiler as i32)),
            },
            sp::BodyRange {
                start: Some(4),
                length: Some(1),
                associated_value: Some(V::MentionAciBinary(uuid_bytes(mentioned))),
            },
        ]
    );
}

/// Store the original that [`sample_quote`] quotes (its content, in
/// `conv`): a reply's quote is read again from it as the send goes out.
pub(super) async fn put_sample_original(
    store: &EncryptedStore<MemoryBackend>,
    conv: &str,
    author: &str,
    mentioned: &str,
    ts: u64,
) {
    let q = sample_quote(author, mentioned, ts);
    let mut m = original(conv, author, ts);
    m.body = q.text.clone();
    m.ranges = q.ranges.clone();
    m.attachments[0].content_type = "image/png".into();
    m.attachments[0].file_name = Some("a.png".into());
    put_original(store, &m).await;
}

#[test]
fn sync_transcript_carries_quote_and_ranges() {
    use crate::model::BodyRange;
    use crate::send::compose::Compose;
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        let carol = random_aci().service_id_string();
        put_sample_original(&us.store, &bob, &bob, &carol, T0 - 50).await;
        let compose = Compose {
            quote: Some(sample_quote(&bob, &carol, T0 - 50)),
            ranges: vec![BodyRange::Mention {
                start: 3,
                length: 1,
                aci: carol.clone(),
            }],
        };
        let out = us
            .sender
            .send_text_composed(&bob, "hi \u{FFFC}", &compose, T0)
            .await
            .unwrap();
        assert!(out.sync_ok);
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 2);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[0]).await;
        let dm = data_of(&c);
        assert_eq!(dm.body.as_deref(), Some("hi \u{FFFC}"));
        assert_wire_compose(&dm, &bob, &carol, T0 - 50);
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &puts[1]).await;
        let dm = sent_of(&c).message.unwrap();
        assert_wire_compose(&dm, &bob, &carol, T0 - 50);

        // Stored as a received reply would be: copied from the original.
        let stored = crate::receive::get_message(&us.store, &bob, &out.message.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.ranges, compose.ranges);
        assert_eq!(stored.quote, compose.quote);

        // A plain send carries neither (and no protocol version).
        drop(remotes);
        us.sender.send_text(&bob, "plain", T0 + 1).await.unwrap();
        let puts = us.server.accepted();
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[2]).await;
        let dm = data_of(&c);
        assert!(dm.quote.is_none() && dm.body_ranges.is_empty());
        // Desktop always sets it: 0 without ranges
        // (`SendMessage.preload.ts` L390, L734).
        assert_eq!(dm.required_protocol_version, Some(0));
    });
}

#[test]
fn removed_quote_is_sent_without_its_content() {
    use crate::model::QuoteKind;
    let author = random_aci().service_id_string();
    let mut q = sample_quote(&author, &author, T0);
    crate::receive::wipe_quote(&mut q);
    assert_eq!(q.kind, QuoteKind::Removed);
    let w = crate::send::compose::wire_quote(&q);
    assert_eq!(w.id, Some(T0));
    assert_eq!(
        w.author_aci_binary.as_deref(),
        Some(&uuid_bytes(&author)[..])
    );
    assert!(w.text.is_none() && w.attachments.is_empty() && w.body_ranges.is_empty());
    assert_eq!(w.r#type, Some(0));
}

/// An original of `sender` in `conv` at `ts` with a body, a mention, a
/// spoiler and a photo: what a reply copies.
pub(super) fn original(conv: &str, sender: &str, ts: u64) -> crate::model::Message {
    use crate::model::{AttachmentRef, BodyRange, Integrity, Message, Style};
    Message {
        id: format!("{sender}.{ts}"),
        conv_id: conv.to_owned(),
        sender: sender.to_owned(),
        ts,
        body: "secret \u{FFFC}".into(),
        outgoing: false,
        status: MessageStatus::Received,
        received_ts: ts,
        attachments: vec![AttachmentRef {
            cdn_number: 2,
            cdn_id: None,
            cdn_key: Some("k".into()),
            key: [7; 64],
            integrity: Integrity::EncryptedDigest(vec![1; 32]),
            size: 10,
            content_type: "image/png".into(),
            file_name: Some("s.png".into()),
            width: 1,
            height: 1,
            blur_hash: None,
            caption: None,
            upload_ts: 1,
            flags: 0,
            audio: None,
        }],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![
            BodyRange::Style {
                start: 0,
                length: 6,
                style: Style::Spoiler,
            },
            BodyRange::Mention {
                start: 7,
                length: 1,
                aci: sender.to_owned(),
            },
        ],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    }
}

/// Store `m` as the receive path would (index and record).
pub(super) async fn put_original(store: &EncryptedStore<MemoryBackend>, m: &crate::model::Message) {
    store
        .put(crate::receive::NS_MSGIDX, &m.id, &m.conv_id)
        .await
        .unwrap();
    crate::receive::put_message(store, m).await.unwrap();
    store.flush().await.unwrap();
}

/// Delete the stored `m` for everyone, as a received delete does (the
/// replies that copied it lose their copy).
pub(super) async fn wipe_original(store: &EncryptedStore<MemoryBackend>, conv: &str, id: &str) {
    let mut m = crate::receive::get_message(store, conv, id)
        .await
        .unwrap()
        .unwrap();
    let (mut evict, mut cleared) = (vec![], vec![]);
    crate::receive::wipe_to_tombstone(store, &mut m, 256 * 1024, &mut evict, &mut cleared)
        .await
        .unwrap();
    store.flush().await.unwrap();
}

/// `dm` quotes `author`'s `ts` with none of the original's content.
pub(super) fn assert_quote_wiped(dm: &sp::DataMessage, author: &str, ts: u64) {
    let q = dm.quote.as_ref().expect("quote");
    assert_eq!(q.id, Some(ts));
    assert_eq!(
        q.author_aci_binary.as_deref(),
        Some(&uuid_bytes(author)[..])
    );
    assert_eq!(q.text, None, "no deleted text");
    assert!(q.attachments.is_empty(), "no deleted attachment summary");
    assert!(q.body_ranges.is_empty(), "no deleted ranges");
}

#[test]
fn a_reply_whose_original_was_deleted_meanwhile_sends_no_content() {
    use crate::model::QuoteKind;
    use crate::send::compose::Compose;
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        let orig = original(&bob, &bob, T0 - 100);
        put_original(&us.store, &orig).await;
        // Composed while the original was there, deleted before the send
        // takes the ACI lock (the client's lock-free gap).
        let compose = Compose {
            quote: crate::receive::reply_quote(&orig),
            ranges: vec![],
        };
        assert_eq!(compose.quote.as_ref().unwrap().text, "secret \u{FFFC}");
        wipe_original(&us.store, &bob, &orig.id).await;
        let out = us
            .sender
            .send_text_composed(&bob, "too late", &compose, T0)
            .await
            .unwrap();
        let puts = us.server.accepted();
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[0]).await;
        assert_quote_wiped(&data_of(&c), &bob, T0 - 100);
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &puts[1]).await;
        assert_quote_wiped(&sent_of(&c).message.unwrap(), &bob, T0 - 100);
        let stored = crate::receive::get_message(&us.store, &bob, &out.message.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.quote.unwrap().kind, QuoteKind::Removed);
    });
}

#[test]
fn an_expired_or_corrupt_original_is_not_quoted_and_the_send_goes_on() {
    use crate::model::QuoteKind;
    use crate::send::compose::Compose;
    block_on(async {
        // Server time T0 (the sweep's clock).
        let us = sealed_us().await;
        with_phone(&us).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        // Its timer ran out at T0 - 1, not swept yet.
        let mut expired = original(&bob, &bob, T0 - 100);
        expired.expires_in_ms = Some(60_000);
        expired.expires_at = Some(T0 - 1);
        put_original(&us.store, &expired).await;
        // Its record no longer decodes.
        let rotten = original(&bob, &bob, T0 - 90);
        put_original(&us.store, &rotten).await;
        for (i, orig) in [&expired, &rotten].into_iter().enumerate() {
            let compose = Compose {
                quote: crate::receive::reply_quote(orig),
                ranges: vec![],
            };
            if i == 1 {
                us.store
                    .put_encoded(&crate::receive::msg_ns(&bob), &rotten.id, b"rot")
                    .await
                    .unwrap();
                us.store.flush().await.unwrap();
            }
            let out = us
                .sender
                .send_text_composed(&bob, "re", &compose, T0 + i as u64)
                .await
                .unwrap();
            let to_bob: Vec<Put> = us
                .server
                .accepted()
                .into_iter()
                .filter(|p| p.sid == bob)
                .collect();
            let remotes = us.server.remotes.borrow();
            let (_, c) = open(&us, &remotes[&bob], 1, &to_bob[i]).await;
            assert_quote_wiped(&data_of(&c), &bob, orig.ts);
            let stored = crate::receive::get_message(&us.store, &bob, &out.message.id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.quote.unwrap().kind, QuoteKind::Removed);
        }
    });
}

/// Make the stored `id` of `conv` expired by `at` (its timer ran out, not
/// swept), or, with `None`, a record that no longer decodes.
pub(super) async fn spoil_original(
    store: &EncryptedStore<MemoryBackend>,
    conv: &str,
    id: &str,
    at: Option<u64>,
) {
    match at {
        Some(at) => {
            let mut m = crate::receive::get_message(store, conv, id)
                .await
                .unwrap()
                .unwrap();
            m.expires_in_ms = Some(60_000);
            m.expires_at = Some(at);
            crate::receive::put_message(store, &m).await.unwrap();
        }
        None => store
            .put_encoded(&crate::receive::msg_ns(conv), id, b"rot")
            .await
            .unwrap(),
    }
    store.flush().await.unwrap();
}

#[test]
fn the_sealed_sender_certificate_is_fetched_before_the_aci_lock() {
    block_on(async {
        let us = sealed_us().await;
        with_phone(&us).await;
        let bob = bob_name();
        add_bob(&us, &bob, &[1], Some(BOB_PROFILE_KEY)).await;
        *us.server.cert_probe.borrow_mut() = Some(us.sender.receiver.clone());
        us.sender.send_text(&bob, "one", T0).await.unwrap();
        assert_eq!(us.server.unauth_puts.borrow().len(), 1, "sealed");
        assert_eq!(us.server.cert_gets.get(), 1);
        assert!(
            !us.server.cert_under_aci.get(),
            "no fetch under the ACI lock"
        );
        // The stored certificate serves the next send, as before.
        us.sender.send_text(&bob, "two", T0 + 1).await.unwrap();
        assert_eq!(us.server.unauth_puts.borrow().len(), 2, "sealed");
        assert_eq!(us.server.cert_gets.get(), 1);
        assert!(!us.server.cert_under_aci.get());
    });
}

mod action_tests;
mod attachment_tests;
mod group_tests;
mod typing_tests;
