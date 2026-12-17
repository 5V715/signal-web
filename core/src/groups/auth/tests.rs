// SPDX-License-Identifier: AGPL-3.0-only

//! Group auth credential tests: a fake chat server issues real Zkc
//! credentials with its own `ServerSecretParams`, and the client verifies
//! them against that server's public params.

use super::*;
use crate::chat::Response;
use crate::store::{MemoryBackend, crypto::TEST_PARAMS};
use crate::testutil::FakeClock;
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use futures::executor::block_on;
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use zkgroup::auth::AuthCredentialWithPniZkcResponse;
use zkgroup::{ServerSecretParams, Timestamp};

/// 2027-01-15T08:00:00Z, server time.
const T0: u64 = 1_800_000_000_000;
const DAY_MS: u64 = SECONDS_PER_DAY * 1000;

fn day_of(ms: u64) -> u64 {
    ms / DAY_MS * SECONDS_PER_DAY
}

fn random_aci() -> Aci {
    Aci::from_uuid_bytes(rand::random())
}

fn random_pni() -> Pni {
    Pni::from_uuid_bytes(rand::random())
}

/// How the fake server answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// One credential per requested day.
    Normal,
    /// As `Normal`, but base64 without padding.
    Unpadded,
    /// The credential for the last day is issued for another ACI.
    OneForOtherAci,
    /// No credential for the first requested day.
    WithoutFirstDay,
    /// The last requested day replaced by the day after the range.
    ExtraDayAfterRange,
    /// No credential for the last requested day (6 credentials, today
    /// included).
    WithoutLastDay,
    /// The last requested day replaced by a second credential for today.
    DuplicateToday,
    /// This body, status 200.
    Raw(&'static str),
    /// `pni` is null.
    NullPni,
    /// This HTTP status, empty body.
    Status(u16),
    /// A body that is not the expected JSON.
    Garbage,
}

struct FakeServer {
    secret: ServerSecretParams,
    /// ACI and PNI the credentials are issued for (and the `pni` answered).
    aci: Cell<Aci>,
    pni: Cell<Pni>,
    answer: Cell<Answer>,
    paths: RefCell<Vec<String>>,
}

impl FakeServer {
    fn new(aci: Aci, pni: Pni) -> Rc<Self> {
        Rc::new(Self {
            secret: ServerSecretParams::generate(rand::random()),
            aci: Cell::new(aci),
            pni: Cell::new(pni),
            answer: Cell::new(Answer::Normal),
            paths: RefCell::new(Vec::new()),
        })
    }

    fn issue(&self, aci: Aci, day: u64) -> Vec<u8> {
        zkgroup::serialize(&AuthCredentialWithPniZkcResponse::issue_credential(
            aci,
            self.pni.get(),
            Timestamp::from_epoch_seconds(day),
            &self.secret,
            rand::random(),
        ))
    }

    fn answer(&self, path: &str) -> Response {
        let answer = self.answer.get();
        let (status, body) = match answer {
            Answer::Status(s) => (s, Vec::new()),
            Answer::Garbage => (200, br#"{"credentials":"nope","pni":null}"#.to_vec()),
            Answer::Raw(body) => (200, body.as_bytes().to_vec()),
            _ => (200, self.credentials_json(path, answer)),
        };
        Response {
            status,
            headers: vec![],
            body,
        }
    }

    fn credentials_json(&self, path: &str, answer: Answer) -> Vec<u8> {
        let query = path.split_once('?').unwrap().1;
        let param = |name: &str| -> u64 {
            query
                .split('&')
                .find_map(|kv| kv.strip_prefix(&format!("{name}=")))
                .unwrap()
                .parse()
                .unwrap()
        };
        let (start, end) = (
            param("redemptionStartSeconds"),
            param("redemptionEndSeconds"),
        );
        let mut days: Vec<u64> = (start..=end).step_by(SECONDS_PER_DAY as usize).collect();
        if answer == Answer::WithoutFirstDay {
            days.remove(0);
        }
        if answer == Answer::WithoutLastDay {
            days.pop();
        }
        if answer == Answer::DuplicateToday {
            days.pop();
            days.push(start);
        }
        if answer == Answer::ExtraDayAfterRange {
            days.pop();
            days.push(end + SECONDS_PER_DAY);
        }
        let last = *days.last().unwrap();
        let creds: Vec<_> = days
            .iter()
            .map(|&d| {
                let aci = if answer == Answer::OneForOtherAci && d == last {
                    random_aci()
                } else {
                    self.aci.get()
                };
                let bytes = self.issue(aci, d);
                let b64 = if answer == Answer::Unpadded {
                    STANDARD_NO_PAD.encode(&bytes)
                } else {
                    STANDARD.encode(&bytes)
                };
                json!({"credential": b64, "redemptionTime": d})
            })
            .collect();
        let pni = if answer == Answer::NullPni {
            serde_json::Value::Null
        } else {
            json!(uuid::Uuid::from(self.pni.get()).to_string())
        };
        json!({"credentials": creds, "callLinkAuthCredentials": [], "pni": pni})
            .to_string()
            .into_bytes()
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
        Ok(self.0.answer(path))
    }
}

struct Env {
    store: EncryptedStore<MemoryBackend>,
    server: Rc<FakeServer>,
    chat: FakeChat,
    params: ServerPublicParams,
    time: ServerTime,
    clock: FakeClock,
    aci: Aci,
    pni: Pni,
}

impl Env {
    fn new() -> Self {
        let (aci, pni) = (random_aci(), random_pni());
        let server = FakeServer::new(aci, pni);
        let store = block_on(EncryptedStore::create_with(
            MemoryBackend::new(),
            "pw",
            TEST_PARAMS,
        ))
        .unwrap();
        let env = Self {
            store,
            params: server.secret.get_public_params(),
            chat: FakeChat(server.clone()),
            server,
            time: ServerTime::default(),
            clock: FakeClock::default(),
            aci,
            pni,
        };
        env.set_server_now(T0);
        env
    }

    /// The server says `ms` now (local clock unchanged).
    fn set_server_now(&self, ms: u64) {
        assert!(self.time.observe(ms, self.clock.now_ms()));
    }

    fn call_with(&self, pni: Option<Pni>) -> Result<AuthCredentialWithPni, CoreError> {
        block_on(credential_for_today_with(
            &self.params,
            &self.store,
            &self.chat,
            &self.time,
            &self.clock,
            self.aci,
            pni,
        ))
    }

    fn call(&self) -> Result<AuthCredentialWithPni, CoreError> {
        self.call_with(Some(self.pni))
    }

    fn paths(&self) -> Vec<String> {
        self.server.paths.borrow().clone()
    }

    fn stored(&self) -> Option<GroupAuthRecord> {
        block_on(
            self.store
                .get_with(NS_GROUP_AUTH, K_GROUP_AUTH, GroupAuthRecord::decode),
        )
        .unwrap()
    }

    fn expected_path(day: u64) -> String {
        format!(
            "/v1/certificate/auth/group?redemptionStartSeconds={day}&redemptionEndSeconds={}",
            day + 6 * SECONDS_PER_DAY
        )
    }

    /// The error text must not reveal ids.
    fn assert_no_ids(&self, e: &CoreError) {
        let text = format!("{e} {e:?}");
        for id in [
            uuid::Uuid::from(self.aci).to_string(),
            uuid::Uuid::from(self.pni).to_string(),
        ] {
            assert!(!text.contains(&id), "error reveals an id: {text}");
        }
    }

    /// A rejected answer: an error naming `why`, nothing stored.
    fn assert_rejected(&self, why: &str) -> CoreError {
        let e = self.call().map(|_| ()).unwrap_err();
        self.assert_no_ids(&e);
        assert!(e.to_string().contains(why), "{e} does not say {why:?}");
        assert!(self.stored().is_none(), "nothing may be stored");
        assert_eq!(self.paths().len(), 1, "exactly one request");
        e
    }
}

/// The returned credential presents for a group, and the issuing server
/// accepts that presentation at server time `now_ms` for the day `day`.
fn assert_presents(env: &Env, c: &AuthCredentialWithPni, now_ms: u64, day: u64) {
    let group = zkgroup::groups::GroupSecretParams::generate(rand::random());
    let presentation = c.present(&env.params, &group, rand::random());
    assert_eq!(
        presentation.get_redemption_time(),
        Timestamp::from_epoch_seconds(day)
    );
    env.server
        .secret
        .verify_auth_credential_presentation(
            group.get_public_params(),
            &presentation,
            Timestamp::from_epoch_seconds(now_ms / 1000),
        )
        .expect("the issuing server accepts the presentation");
    // Not for another group.
    let other = zkgroup::groups::GroupSecretParams::generate(rand::random());
    assert!(
        env.server
            .secret
            .verify_auth_credential_presentation(
                other.get_public_params(),
                &presentation,
                Timestamp::from_epoch_seconds(now_ms / 1000),
            )
            .is_err()
    );
}

#[test]
fn fetches_once_per_week_window() {
    let env = Env::new();
    let today = day_of(T0);
    let c = env.call().unwrap();
    assert_presents(&env, &c, T0, today);
    assert_eq!(env.paths(), vec![Env::expected_path(today)]);
    // The same day again: from the vault.
    env.set_server_now(T0 + 3_600_000);
    let c = env.call().unwrap();
    assert_presents(&env, &c, T0 + 3_600_000, today);
    assert_eq!(env.paths().len(), 1);
    // All 7 days are stored, verified, ascending.
    let rec = env.stored().unwrap();
    let days: Vec<u64> = rec.entries.iter().map(|e| e.redemption_day_secs).collect();
    let want: Vec<u64> = (0..7).map(|i| today + i * SECONDS_PER_DAY).collect();
    assert_eq!(days, want);
    // The last day of the window still needs no request.
    env.set_server_now(T0 + 6 * DAY_MS);
    env.call().unwrap();
    assert_eq!(env.paths().len(), 1);
}

#[test]
fn refetches_when_today_missing() {
    let env = Env::new();
    env.call().unwrap();
    let later = T0 + 8 * DAY_MS;
    env.set_server_now(later);
    env.call().unwrap();
    let paths = env.paths();
    assert_eq!(paths.len(), 2);
    assert_eq!(paths[1], Env::expected_path(day_of(later)));
    // Older entries are gone: the stored set starts today.
    let rec = env.stored().unwrap();
    assert_eq!(rec.entries[0].redemption_day_secs, day_of(later));
    assert_eq!(rec.entries.len(), 7);
}

#[test]
fn rejects_credential_for_wrong_aci() {
    let env = Env::new();
    env.server.aci.set(random_aci());
    env.assert_rejected("verification failed");
}

#[test]
fn one_bad_credential_rejects_the_whole_response() {
    let env = Env::new();
    env.server.answer.set(Answer::OneForOtherAci);
    env.assert_rejected("verification failed");
}

#[test]
fn rejects_credential_for_wrong_pni() {
    let env = Env::new();
    // Issued for, and answered with, another PNI.
    env.server.pni.set(random_pni());
    env.assert_rejected("PNI does not match");
}

#[test]
fn rejects_null_pni() {
    let env = Env::new();
    env.server.answer.set(Answer::NullPni);
    env.assert_rejected("PNI does not match");
}

#[test]
fn rejects_response_without_today() {
    let env = Env::new();
    env.server.answer.set(Answer::WithoutFirstDay);
    env.assert_rejected("redemption days");
}

#[test]
fn rejects_day_outside_requested_range() {
    let env = Env::new();
    env.server.answer.set(Answer::ExtraDayAfterRange);
    env.assert_rejected("redemption days");
}

#[test]
fn rejects_fewer_than_the_requested_days() {
    let env = Env::new();
    env.server.answer.set(Answer::WithoutLastDay);
    env.assert_rejected("redemption days");
}

#[test]
fn rejects_duplicate_day() {
    let env = Env::new();
    env.server.answer.set(Answer::DuplicateToday);
    env.assert_rejected("redemption days");
}

#[test]
fn strict_parse_rejects_mistyped_and_missing_fields() {
    for body in [
        // redemptionTime as a string.
        r#"{"credentials":[{"credential":"AwAA","redemptionTime":"1800000000"}],"pni":null}"#,
        // redemptionTime negative.
        r#"{"credentials":[{"credential":"AwAA","redemptionTime":-86400}],"pni":null}"#,
        // credentials missing.
        r#"{"callLinkAuthCredentials":[],"pni":"00000000-0000-0000-0000-000000000000"}"#,
        // credential missing.
        r#"{"credentials":[{"redemptionTime":86400}],"pni":null}"#,
        // credential mistyped.
        r#"{"credentials":[{"credential":3,"redemptionTime":86400}],"pni":null}"#,
    ] {
        let env = Env::new();
        env.server.answer.set(Answer::Raw(body));
        env.assert_rejected("malformed response");
    }
}

#[test]
fn missing_pni_key_rejects_via_pni_check() {
    let env = Env::new();
    env.server.answer.set(Answer::Raw(
        r#"{"credentials":[{"credential":"AwAA","redemptionTime":86400}],"callLinkAuthCredentials":[]}"#,
    ));
    env.assert_rejected("PNI does not match");
}

#[test]
fn rejects_non_200_and_malformed() {
    let env = Env::new();
    env.server.answer.set(Answer::Status(500));
    assert!(matches!(
        env.assert_rejected("HTTP 500"),
        CoreError::Network(_)
    ));
    let env = Env::new();
    env.server.answer.set(Answer::Garbage);
    let e = env.assert_rejected("malformed response");
    assert!(
        !e.to_string().contains("nope"),
        "no response body in errors"
    );
}

#[test]
fn accepts_unpadded_base64() {
    let env = Env::new();
    env.server.answer.set(Answer::Unpadded);
    env.call().unwrap();
    assert_eq!(env.stored().unwrap().entries.len(), 7);
}

#[test]
fn pinned_params_reject_other_servers_credentials() {
    // The public entry point verifies against Signal's pinned params, which
    // the fake server's credentials do not match.
    let env = Env::new();
    let e = block_on(credential_for_today(
        &env.store,
        &env.chat,
        &env.time,
        &env.clock,
        env.aci,
        Some(env.pni),
    ))
    .map(|_| ())
    .unwrap_err();
    env.assert_no_ids(&e);
    assert!(e.to_string().contains("verification failed"), "{e}");
    assert!(env.stored().is_none());
}

#[test]
fn stored_entry_that_no_longer_verifies_is_refetched() {
    // E.g. our PNI changed: today's stored credential is not used.
    let env = Env::new();
    env.call().unwrap();
    let new_pni = random_pni();
    env.server.pni.set(new_pni);
    env.call_with(Some(new_pni)).unwrap();
    assert_eq!(env.paths().len(), 2);
}

#[test]
fn no_pni_is_unavailable() {
    let env = Env::new();
    let e = env.call_with(None).map(|_| ()).unwrap_err();
    assert_eq!(
        e.to_string(),
        CoreError::Protocol("group state unavailable: no PNI".into()).to_string()
    );
    assert!(env.paths().is_empty(), "no request without a PNI");
}

#[test]
fn uses_server_time_not_local() {
    let env = Env::new();
    // The local clock is 3.5 days ahead of the server's; the server says T0.
    env.clock.advance(T0 + 3 * DAY_MS + DAY_MS / 2);
    env.set_server_now(T0);
    env.call().unwrap();
    assert_eq!(env.paths(), vec![Env::expected_path(day_of(T0))]);
    // A minute later by the local clock: still the server's day, no request.
    env.clock.advance(60_000);
    env.call().unwrap();
    assert_eq!(env.paths().len(), 1);
}

#[test]
fn no_fresh_server_time_is_an_error_without_request() {
    let env = Env::new();
    // The last server timestamp is stale by the local clock.
    env.clock.advance(10 * 60_000);
    let e = env.call().map(|_| ()).unwrap_err();
    assert!(e.to_string().contains("no server time"), "{e}");
    assert!(env.paths().is_empty());
}

#[test]
fn record_v1_roundtrip_and_trailing_bytes_rejected() {
    let day = day_of(T0);
    let rec = GroupAuthRecord {
        entries: vec![
            GroupAuthEntry {
                redemption_day_secs: day,
                credential: vec![3, 1, 2],
            },
            GroupAuthEntry {
                redemption_day_secs: day + SECONDS_PER_DAY,
                credential: vec![3, 4, 5, 6],
            },
        ],
    };
    let bytes = rec.encode().unwrap();
    assert_eq!(bytes[0], 1, "V1 tag");
    assert_eq!(GroupAuthRecord::decode(&bytes).unwrap(), rec);
    // Trailing bytes, other versions and the M1 layout are errors.
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(GroupAuthRecord::decode(&trailing).is_err());
    let mut v2 = bytes.to_vec();
    v2[0] = 2;
    assert!(GroupAuthRecord::decode(&v2).is_err());
    assert!(GroupAuthRecord::decode(&[0x40]).is_err());
    assert!(GroupAuthRecord::decode(&[]).is_err());
    // Out of bounds: unaligned day, not ascending, empty or oversized
    // credential, too many entries; neither encoded nor decoded.
    let bad = |entries: Vec<GroupAuthEntry>| {
        let r = GroupAuthRecord { entries };
        assert!(r.encode().is_err());
        let raw = crate::model::encode_tagged(
            "test",
            1,
            &r.entries
                .iter()
                .map(|e| (e.redemption_day_secs, e.credential.clone()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(GroupAuthRecord::decode(&raw).is_err());
    };
    let e = |d: u64, len: usize| GroupAuthEntry {
        redemption_day_secs: d,
        credential: vec![3; len],
    };
    bad(vec![e(day + 1, 4)]);
    bad(vec![e(day + SECONDS_PER_DAY, 4), e(day, 4)]);
    bad(vec![e(day, 4), e(day, 4)]);
    bad(vec![e(day, 0)]);
    bad(vec![e(day, MAX_GROUP_AUTH_CREDENTIAL + 1)]);
    bad((0..=MAX_GROUP_AUTH_ENTRIES as u64)
        .map(|i| e(day + i * SECONDS_PER_DAY, 4))
        .collect());
    // Debug redacts the credential bytes.
    let dbg = format!("{rec:?}");
    assert!(dbg.contains("<redacted>") && !dbg.contains("[3, 1, 2]"));
}
