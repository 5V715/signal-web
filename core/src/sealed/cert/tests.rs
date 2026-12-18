// SPDX-License-Identifier: AGPL-3.0-only

//! Sender certificate tests: a fake chat server issues real libsignal
//! sender certificates under its own trust root, and the client verifies
//! them against that root.

use super::*;
use crate::chat::Response;
use crate::provision::SystemRng;
use crate::store::{MemoryBackend, crypto::TEST_PARAMS};
use crate::testutil::FakeClock;
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use futures::executor::block_on;
use libsignal_protocol::{IdentityKeyPair, KeyPair, ServerCertificate};
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// 2027-01-15T08:00:00Z, server time.
const T0: u64 = 1_800_000_000_000;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
const PATH: &str = "/v1/certificate/delivery?includeE164=false";

fn random_aci() -> Aci {
    Aci::from_uuid_bytes(rand::random())
}

fn device(id: u8) -> DeviceId {
    DeviceId::try_from(u32::from(id)).unwrap()
}

/// A trust root and a server certificate it signed.
struct Issuer {
    root: KeyPair,
    server: KeyPair,
    server_cert: ServerCertificate,
}

impl Issuer {
    fn new() -> Self {
        let mut rng = SystemRng;
        let root = KeyPair::generate(&mut rng);
        let server = KeyPair::generate(&mut rng);
        let server_cert =
            ServerCertificate::new(1, server.public_key, &root.private_key, &mut rng).unwrap();
        Self {
            root,
            server,
            server_cert,
        }
    }

    /// A serialized sender certificate for `aci`/`device`/`identity`,
    /// expiring at `expires_ms`.
    fn issue(
        &self,
        aci: Aci,
        device: DeviceId,
        identity: IdentityKey,
        e164: Option<&str>,
        expires_ms: u64,
    ) -> Vec<u8> {
        let mut rng = SystemRng;
        SenderCertificate::new(
            aci.service_id_string(),
            e164.map(str::to_owned),
            *identity.public_key(),
            device,
            Timestamp::from_epoch_millis(expires_ms),
            self.server_cert.clone(),
            &self.server.private_key,
            &mut rng,
        )
        .unwrap()
        .serialized()
        .unwrap()
        .to_vec()
    }
}

/// How the fake server answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// A certificate for the configured account, device and expiry.
    Normal,
    /// As `Normal`, but base64 without padding.
    Unpadded,
    /// As `Normal`, with an E164 in the certificate.
    WithE164,
    /// Signed by a server certificate under another trust root.
    OtherRoot,
    /// This body, status 200.
    Raw(&'static str),
    /// This HTTP status, empty body.
    Status(u16),
}

struct FakeServer {
    issuer: Issuer,
    other: Issuer,
    aci: Cell<Aci>,
    device: Cell<DeviceId>,
    identity: Cell<IdentityKey>,
    expires_ms: Cell<u64>,
    answer: Cell<Answer>,
    paths: RefCell<Vec<String>>,
}

impl FakeServer {
    fn answer(&self) -> Response {
        let (aci, dev, exp) = (self.aci.get(), self.device.get(), self.expires_ms.get());
        let id = self.identity.get();
        let (status, body) = match self.answer.get() {
            Answer::Status(s) => (s, Vec::new()),
            Answer::Raw(b) => (200, b.as_bytes().to_vec()),
            a => {
                let cert = match a {
                    Answer::OtherRoot => self.other.issue(aci, dev, id, None, exp),
                    Answer::WithE164 => self.issuer.issue(aci, dev, id, Some("+4930123456"), exp),
                    _ => self.issuer.issue(aci, dev, id, None, exp),
                };
                let b64 = if a == Answer::Unpadded {
                    STANDARD_NO_PAD.encode(&cert)
                } else {
                    STANDARD.encode(&cert)
                };
                (200, json!({ "certificate": b64 }).to_string().into_bytes())
            }
        };
        Response {
            status,
            headers: vec![],
            body,
        }
    }
}

struct FakeChat(Rc<FakeServer>);

#[async_trait(?Send)]
impl Requester for FakeChat {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        assert_eq!(verb, "GET");
        assert!(headers.is_empty());
        assert!(body.is_none());
        self.0.paths.borrow_mut().push(path.to_owned());
        Ok(self.0.answer())
    }
}

struct Env {
    store: EncryptedStore<MemoryBackend>,
    server: Rc<FakeServer>,
    chat: FakeChat,
    roots: Vec<PublicKey>,
    time: ServerTime,
    clock: FakeClock,
    aci: Aci,
    device: DeviceId,
    identity: IdentityKey,
}

fn random_identity() -> IdentityKey {
    *IdentityKeyPair::generate(&mut SystemRng).identity_key()
}

impl Env {
    fn new() -> Self {
        let (aci, dev, identity) = (random_aci(), device(3), random_identity());
        let server = Rc::new(FakeServer {
            issuer: Issuer::new(),
            other: Issuer::new(),
            aci: Cell::new(aci),
            device: Cell::new(dev),
            identity: Cell::new(identity),
            expires_ms: Cell::new(T0 + 7 * DAY_MS),
            answer: Cell::new(Answer::Normal),
            paths: RefCell::new(Vec::new()),
        });
        let store = block_on(EncryptedStore::create_with(
            MemoryBackend::new(),
            "pw",
            TEST_PARAMS,
        ))
        .unwrap();
        let env = Self {
            store,
            roots: vec![server.issuer.root.public_key],
            chat: FakeChat(server.clone()),
            server,
            time: ServerTime::default(),
            clock: FakeClock::default(),
            aci,
            device: dev,
            identity,
        };
        env.set_server_now(T0);
        env
    }

    /// The server says `ms` now (local clock unchanged).
    fn set_server_now(&self, ms: u64) {
        assert!(self.time.observe(ms, self.clock.now_ms()));
    }

    fn call(&self) -> Result<SenderCertificate, CoreError> {
        self.call_with(true).map(|o| o.cert)
    }

    fn call_with(&self, may_fetch: bool) -> Result<CertOutcome, CoreError> {
        block_on(sender_certificate(
            &self.roots,
            &self.store,
            &self.chat,
            &self.time,
            &self.clock,
            self.aci,
            self.device,
            &self.identity,
            may_fetch,
        ))
    }

    fn paths(&self) -> Vec<String> {
        self.server.paths.borrow().clone()
    }

    fn stored(&self) -> Option<SenderCertRecord> {
        block_on(
            self.store
                .get_with(NS_SENDER_CERT, K_SENDER_CERT, SenderCertRecord::decode),
        )
        .unwrap()
    }

    fn put_raw(&self, bytes: &[u8]) {
        block_on(self.store.put_encoded(NS_SENDER_CERT, K_SENDER_CERT, bytes)).unwrap();
    }

    fn put_cert(&self, cert: Vec<u8>) {
        let rec = SenderCertRecord { certificate: cert };
        self.put_raw(&rec.encode().unwrap());
    }

    /// Ours, and the certificate the vault holds.
    fn assert_ours_and_stored(&self, c: &SenderCertificate) {
        assert_eq!(c.sender_uuid().unwrap(), self.aci.service_id_string());
        assert_eq!(c.sender_device_id().unwrap(), self.device);
        assert_eq!(c.key().unwrap(), *self.identity.public_key());
        assert_eq!(
            self.stored().unwrap().certificate,
            c.serialized().unwrap().to_vec()
        );
    }

    /// The error text must not reveal ids, the E164 or certificate bytes.
    fn assert_no_secrets(&self, e: &CoreError) {
        let text = format!("{e} {e:?}");
        for s in [
            self.aci.service_id_string(),
            uuid::Uuid::from(self.aci).simple().to_string(),
            "4930123456".to_owned(),
        ] {
            assert!(!text.contains(&s), "error reveals a secret: {text}");
        }
    }

    /// A rejected answer: an error naming `why`, nothing stored, one request.
    fn assert_rejected(&self, why: &str) -> CoreError {
        let e = self.call().map(|_| ()).unwrap_err();
        self.assert_no_secrets(&e);
        assert!(e.to_string().contains(why), "{e} does not say {why:?}");
        assert!(self.stored().is_none(), "nothing may be stored");
        assert_eq!(self.paths(), vec![PATH.to_owned()], "exactly one request");
        e
    }
}

#[test]
fn fetches_when_missing() {
    let env = Env::new();
    let c = env.call().unwrap();
    assert_eq!(env.paths(), vec![PATH.to_owned()]);
    env.assert_ours_and_stored(&c);
    assert_eq!(c.expiration().unwrap().epoch_millis(), T0 + 7 * DAY_MS);
}

#[test]
fn reuses_while_valid_over_24h() {
    let env = Env::new();
    let first = env.call().unwrap();
    // Just over 24 h before expiry: still from the vault.
    env.set_server_now(T0 + 6 * DAY_MS - 1);
    let again = env.call().unwrap();
    assert_eq!(env.paths().len(), 1);
    assert_eq!(again.serialized().unwrap(), first.serialized().unwrap());
    env.assert_ours_and_stored(&again);
}

#[test]
fn refetches_within_24h_of_expiry() {
    let env = Env::new();
    env.call().unwrap();
    // Exactly 24 h before expiry: no longer "more than 24 h".
    let now = T0 + 6 * DAY_MS;
    env.set_server_now(now);
    env.server.expires_ms.set(now + 7 * DAY_MS);
    let c = env.call().unwrap();
    assert_eq!(env.paths().len(), 2);
    assert_eq!(c.expiration().unwrap().epoch_millis(), now + 7 * DAY_MS);
    env.assert_ours_and_stored(&c);
    // And the new one is reused.
    env.call().unwrap();
    assert_eq!(env.paths().len(), 2);
}

#[test]
fn fresh_certificate_valid_under_24h_is_used() {
    let env = Env::new();
    env.server.expires_ms.set(T0 + HOUR_MS);
    let c = env.call().unwrap();
    env.assert_ours_and_stored(&c);
    // Not reused: it expires within 24 h.
    env.call().unwrap();
    assert_eq!(env.paths().len(), 2);
}

#[test]
fn rejects_wrong_signer() {
    let env = Env::new();
    env.server.answer.set(Answer::OtherRoot);
    env.assert_rejected("verification failed");
}

#[test]
fn rejects_wrong_signer_in_store() {
    let env = Env::new();
    let foreign = env
        .server
        .other
        .issue(env.aci, env.device, env.identity, None, T0 + 7 * DAY_MS);
    env.put_cert(foreign);
    let c = env.call().unwrap();
    assert_eq!(
        env.paths().len(),
        1,
        "a stored foreign-signed one is refetched"
    );
    env.assert_ours_and_stored(&c);
}

#[test]
fn rejects_other_account_or_device() {
    // Fetched for another account.
    let env = Env::new();
    env.server.aci.set(random_aci());
    env.assert_rejected("not ours");
    // Fetched for another device of our account.
    let env = Env::new();
    env.server.device.set(device(4));
    env.assert_rejected("not ours");
    // Fetched for our account and device, but another identity key.
    let env = Env::new();
    env.server.identity.set(random_identity());
    env.assert_rejected("not ours");
    // Stored for another account, device or identity key (Review Focus 2):
    // refetched.
    for which in 0..3 {
        let env = Env::new();
        let (aci, dev, id) = match which {
            0 => (random_aci(), env.device, env.identity),
            1 => (env.aci, device(4), env.identity),
            _ => (env.aci, env.device, random_identity()),
        };
        let other = env.server.issuer.issue(aci, dev, id, None, T0 + 7 * DAY_MS);
        env.put_cert(other);
        let c = env.call().unwrap();
        assert_eq!(env.paths().len(), 1);
        env.assert_ours_and_stored(&c);
    }
}

#[test]
fn certificate_with_e164_is_accepted() {
    let env = Env::new();
    env.server.answer.set(Answer::WithE164);
    let c = env.call().unwrap();
    env.assert_ours_and_stored(&c);
}

#[test]
fn rejects_expired() {
    let env = Env::new();
    env.server.expires_ms.set(T0 - 1);
    env.assert_rejected("verification failed");
}

#[test]
fn no_server_time_no_request() {
    // Never any server time.
    let env = Env::new();
    let time = ServerTime::default();
    let e = block_on(sender_certificate(
        &env.roots,
        &env.store,
        &env.chat,
        &time,
        &env.clock,
        env.aci,
        env.device,
        &env.identity,
        true,
    ))
    .map(|_| ())
    .unwrap_err();
    assert!(
        matches!(&e, CoreError::Protocol(m) if m == "sealed sender: no server time"),
        "{e:?}"
    );
    assert!(env.paths().is_empty());
    // Server time gone stale by the local clock, even with a valid stored
    // certificate: no decision on the browser clock.
    let env = Env::new();
    env.call().unwrap();
    env.clock.advance(10 * 60_000);
    let e = env.call().map(|_| ()).unwrap_err();
    assert!(
        matches!(&e, CoreError::Protocol(m) if m == "sealed sender: no server time"),
        "{e:?}"
    );
    assert_eq!(env.paths().len(), 1);
}

#[test]
fn record_v1_roundtrip_trailing_rejected() {
    let rec = SenderCertRecord {
        certificate: vec![7, 1, 2, 3],
    };
    let bytes = rec.encode().unwrap();
    assert_eq!(bytes[0], 1, "V1 tag");
    assert_eq!(&bytes[1..], &[4, 7, 1, 2, 3]);
    assert_eq!(SenderCertRecord::decode(&bytes).unwrap(), rec);
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(SenderCertRecord::decode(&trailing).is_err());
    let mut v2 = bytes.to_vec();
    v2[0] = 2;
    assert!(SenderCertRecord::decode(&v2).is_err());
    assert!(SenderCertRecord::decode(&[0x40]).is_err());
    assert!(SenderCertRecord::decode(&[]).is_err());
    // Out of bounds: empty or oversized; neither encoded nor decoded.
    for len in [0, MAX_SENDER_CERTIFICATE + 1] {
        let r = SenderCertRecord {
            certificate: vec![3; len],
        };
        assert!(r.encode().is_err());
        let raw = crate::model::encode_tagged("test", 1, &vec![3u8; len]).unwrap();
        assert!(SenderCertRecord::decode(&raw).is_err());
    }
    // Debug never shows the bytes.
    let shown = format!("{rec:?}");
    assert!(!shown.contains("7, 1, 2, 3"), "{shown}");
}

#[test]
fn damaged_stored_record_counts_as_missing() {
    for raw in [&[0x01, 0xff][..], &[0x09, 1, 2], &[0x01, 3, 1, 2, 3]] {
        let env = Env::new();
        env.put_raw(raw);
        let c = env.call().unwrap();
        assert_eq!(env.paths().len(), 1);
        env.assert_ours_and_stored(&c);
    }
}

#[test]
fn uses_server_time_not_local() {
    // The local clock (FakeClock starts at 0) would call every certificate
    // valid for years; server time decides.
    let env = Env::new();
    let later = T0 + 20 * DAY_MS;
    env.set_server_now(later);
    // Valid by the local clock, expired by server time.
    env.assert_rejected("verification failed");

    // A stored certificate within 24 h of expiry by server time (but far
    // from it by the local clock) is refetched.
    let env = Env::new();
    env.call().unwrap();
    env.set_server_now(T0 + 6 * DAY_MS + HOUR_MS);
    env.server.expires_ms.set(T0 + 14 * DAY_MS);
    let c = env.call().unwrap();
    assert_eq!(env.paths().len(), 2);
    env.assert_ours_and_stored(&c);
}

#[test]
fn strict_parse_and_http_errors() {
    for (answer, why) in [
        (Answer::Status(500), "HTTP 500"),
        (Answer::Status(401), "HTTP 401"),
        (Answer::Raw("not json"), "malformed"),
        (Answer::Raw("{}"), "malformed"),
        (Answer::Raw(r#"{"certificate":null}"#), "malformed"),
        (Answer::Raw(r#"{"certificate":5}"#), "malformed"),
        (Answer::Raw(r#"{"certificate":"!!!"}"#), "malformed"),
        (Answer::Raw(r#"{"certificate":""}"#), "malformed"),
        (Answer::Raw(r#"{"certificate":"AAAA"}"#), "malformed"),
    ] {
        let env = Env::new();
        env.server.answer.set(answer);
        env.assert_rejected(why);
    }
}

#[test]
fn accepts_unpadded_base64() {
    let env = Env::new();
    env.server.answer.set(Answer::Unpadded);
    let c = env.call().unwrap();
    env.assert_ours_and_stored(&c);
}

#[test]
fn production_roots_reject_test_certificates() {
    let env = Env::new();
    assert_eq!(crate::receive::production_trust_roots().unwrap().len(), 2);
    let roots = crate::receive::production_trust_roots().unwrap();
    let e = block_on(sender_certificate(
        &roots,
        &env.store,
        &env.chat,
        &env.time,
        &env.clock,
        env.aci,
        env.device,
        &env.identity,
        true,
    ))
    .map(|_| ())
    .unwrap_err();
    assert!(e.to_string().contains("verification failed"), "{e}");
    assert!(env.stored().is_none());
}

#[test]
fn failed_refetch_within_24h_uses_stored_certificate() {
    let env = Env::new();
    env.server.expires_ms.set(T0 + 10 * HOUR_MS);
    let first = env.call().unwrap();
    // Valid for 10 more hours (inside the reuse margin): a refetch is due,
    // and it fails in every way; the stored certificate is used.
    for answer in [Answer::Status(500), Answer::Raw("{}"), Answer::OtherRoot] {
        env.server.answer.set(answer);
        let c = env.call().unwrap();
        assert_eq!(c.serialized().unwrap(), first.serialized().unwrap());
        env.assert_ours_and_stored(&c);
    }
    assert_eq!(env.paths().len(), 4, "a refetch was tried each time");
}

#[test]
fn failed_refetch_with_expired_stored_certificate_fails() {
    let env = Env::new();
    env.server.expires_ms.set(T0 + HOUR_MS);
    env.call().unwrap();
    // Just past expiry (libsignal accepts the expiry instant itself).
    env.set_server_now(T0 + HOUR_MS + 1);
    env.server.answer.set(Answer::Status(500));
    let e = env.call().map(|_| ()).unwrap_err();
    assert!(e.to_string().contains("HTTP 500"), "{e}");
    env.assert_no_secrets(&e);
}

#[test]
fn failed_refetch_never_uses_a_foreign_stored_certificate() {
    let env = Env::new();
    // Ours in every way but the device, valid for 10 h.
    let foreign =
        env.server
            .issuer
            .issue(env.aci, device(9), env.identity, None, T0 + 10 * HOUR_MS);
    env.put_cert(foreign);
    env.server.answer.set(Answer::Status(500));
    assert!(env.call().is_err());
}

#[test]
fn failed_refetch_is_reported_and_no_fetch_serves_stored_only() {
    let env = Env::new();
    env.server.expires_ms.set(T0 + 10 * HOUR_MS);
    let first = env.call_with(true).unwrap();
    assert!(!first.refetch_failed);
    // Inside the margin, the refetch fails: the stored one, flagged.
    env.server.answer.set(Answer::Status(500));
    let o = env.call_with(true).unwrap();
    assert!(o.refetch_failed);
    assert_eq!(
        o.cert.serialized().unwrap(),
        first.cert.serialized().unwrap()
    );
    assert_eq!(env.paths().len(), 2);
    // Without fetching: the stored one (it verifies), no request.
    let o = env.call_with(false).unwrap();
    assert!(!o.refetch_failed);
    assert_eq!(
        o.cert.serialized().unwrap(),
        first.cert.serialized().unwrap()
    );
    assert_eq!(env.paths().len(), 2);
    // Expired: without fetching, an error and still no request.
    env.set_server_now(T0 + 10 * HOUR_MS + 1);
    let e = env.call_with(false).map(|_| ()).unwrap_err();
    assert!(e.to_string().contains("backing off"), "{e}");
    assert_eq!(env.paths().len(), 2);
}

#[test]
fn no_fetch_without_stored_certificate_fails_without_request() {
    let env = Env::new();
    assert!(env.call_with(false).is_err());
    assert!(env.paths().is_empty());
}
