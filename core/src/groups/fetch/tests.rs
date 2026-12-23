// SPDX-License-Identifier: AGPL-3.0-only

//! Group state fetch tests: a test storage server with its own
//! `ServerSecretParams` builds a real encrypted `Group` (members, title,
//! timer) and real `GroupSendEndorsementsResponse`s; a fake TLS server for
//! `storage.signal.org` answers the request with them.

use super::*;
use crate::groups::state::{GroupMember, MembershipStatus};
use crate::provision::proto;
use crate::testutil::{FakeClock, FakeServer, Pipe, Pki, header, make_pki, pipe};
use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use futures::executor::LocalPool;
use futures::task::LocalSpawnExt;
use libsignal_core::{Pni, ServiceId};
use prost::Message;
use std::cell::RefCell;
use std::rc::Rc;
use zkgroup::auth::{
    AnyAuthCredentialPresentation, AuthCredentialWithPniResponse, AuthCredentialWithPniZkcResponse,
};
use zkgroup::groups::{
    GroupMasterKey, GroupSecretParams, GroupSendDerivedKeyPair, GroupSendEndorsementsResponse,
};
use zkgroup::{SECONDS_PER_DAY, ServerSecretParams, Timestamp};

/// 2027-01-15T08:00:00Z, server time (seconds).
const NOW: u64 = 1_800_000_000;

fn random_aci() -> Aci {
    Aci::from_uuid_bytes(rand::random())
}

/// A test storage server and one group on it.
struct TestGroup {
    server: ServerSecretParams,
    master_key: [u8; 32],
    secret: GroupSecretParams,
}

impl TestGroup {
    fn new() -> Self {
        let master_key: [u8; 32] = rand::random();
        Self {
            server: ServerSecretParams::generate(rand::random()),
            master_key,
            secret: GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key)),
        }
    }

    fn public(&self) -> zkgroup::ServerPublicParams {
        self.server.get_public_params()
    }

    /// Today's auth credential for `aci`, as `credential_for_today` would
    /// return it.
    fn credential(&self, aci: Aci) -> AuthCredentialWithPni {
        let pni = Pni::from_uuid_bytes(rand::random());
        let day = Timestamp::from_epoch_seconds(NOW / SECONDS_PER_DAY * SECONDS_PER_DAY);
        let resp = AuthCredentialWithPniZkcResponse::issue_credential(
            aci,
            pni,
            day,
            &self.server,
            rand::random(),
        );
        AuthCredentialWithPniResponse::new(&zkgroup::serialize(&resp))
            .unwrap()
            .receive(&self.public(), aci, pni, day)
            .unwrap()
    }

    fn user_id(&self, id: impl Into<ServiceId>) -> Vec<u8> {
        zkgroup::serialize(&self.secret.encrypt_service_id(id.into()))
    }

    fn member(&self, aci: Aci, admin: bool) -> proto::Member {
        proto::Member {
            user_id: self.user_id(aci),
            role: if admin {
                proto::member::Role::Administrator
            } else {
                proto::member::Role::Default
            } as i32,
            ..Default::default()
        }
    }

    fn pending(&self, id: impl Into<ServiceId>) -> proto::MemberPendingProfileKey {
        proto::MemberPendingProfileKey {
            member: Some(proto::Member {
                user_id: self.user_id(id),
                role: proto::member::Role::Default as i32,
                ..Default::default()
            }),
            added_by_user_id: Vec::new(),
            timestamp: 0,
        }
    }

    fn blob(&self, content: proto::group_attribute_blob::Content) -> Vec<u8> {
        let plain = proto::GroupAttributeBlob {
            content: Some(content),
        }
        .encode_to_vec();
        self.secret
            .encrypt_blob_with_padding(rand::random(), &plain, 7)
    }

    /// A group at revision 5 with title "Team" and a 3600 s timer.
    fn group(&self, members: &[(Aci, bool)]) -> proto::Group {
        proto::Group {
            public_key: zkgroup::serialize(&self.secret.get_public_params()),
            title: self.blob(proto::group_attribute_blob::Content::Title("Team".into())),
            disappearing_messages_timer: self
                .blob(proto::group_attribute_blob::Content::DisappearingMessagesDuration(3600)),
            version: 5,
            members: members.iter().map(|&(a, ad)| self.member(a, ad)).collect(),
            ..Default::default()
        }
    }

    /// Endorsements for `members` signed by `signer`, expiring at the
    /// default expiration for [`NOW`].
    fn endorsements_by(&self, signer: &ServerSecretParams, members: &[Aci]) -> Vec<u8> {
        let expiration =
            GroupSendEndorsementsResponse::default_expiration(Timestamp::from_epoch_seconds(NOW));
        let key = GroupSendDerivedKeyPair::for_expiration(expiration, signer);
        let resp = GroupSendEndorsementsResponse::issue(
            members
                .iter()
                .map(|&a| self.secret.encrypt_service_id(a.into())),
            &key,
            rand::random(),
        );
        zkgroup::serialize(&resp)
    }

    fn endorsements(&self, members: &[Aci]) -> Vec<u8> {
        self.endorsements_by(&self.server, members)
    }
}

fn response_bytes(group: proto::Group, endorsements: Vec<u8>) -> Vec<u8> {
    let body = proto::GroupResponse {
        group: Some(group),
        group_send_endorsements_response: endorsements,
    }
    .encode_to_vec();
    http(200, &body)
}

fn http(status: u16, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} X\r\nX-Signal-Timestamp: 1800000000000\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// Hands out one pre-made pipe and records the hosts it was asked for.
struct FakeFactory {
    pipe: RefCell<Option<Pipe>>,
    opened: Rc<RefCell<Vec<String>>>,
}

#[async_trait(?Send)]
impl TransportFactory for FakeFactory {
    type Transport = Pipe;
    async fn open(&self, host: &str) -> Result<Pipe, CoreError> {
        self.opened.borrow_mut().push(host.to_string());
        self.pipe
            .borrow_mut()
            .take()
            .ok_or_else(|| CoreError::Network("no pipe".into()))
    }
}

/// Fetches `tg`'s group as `our_aci` from a fake storage server that
/// answers `response` (raw HTTP). Returns the result and the request head.
fn run(tg: &TestGroup, our_aci: Aci, response: Vec<u8>) -> (Result<GroupState, CoreError>, String) {
    run_as(tg, our_aci, None, response)
}

/// [`run`] with our PNI.
fn run_as(
    tg: &TestGroup,
    our_aci: Aci,
    our_pni: Option<Pni>,
    response: Vec<u8>,
) -> (Result<GroupState, CoreError>, String) {
    let pki: Pki = make_pki(STORAGE_HOST);
    let mut pool = LocalPool::new();
    let (c, s) = pipe();
    let seen = Rc::new(RefCell::new(String::new()));
    let seen2 = seen.clone();
    let pki2 = pki.clone();
    pool.spawner()
        .spawn_local(async move {
            let mut s = FakeServer::new(&pki2, s);
            *seen2.borrow_mut() = s.read_http_head().await;
            s.write_plain(&response);
        })
        .unwrap();
    let factory = FakeFactory {
        pipe: RefCell::new(Some(c)),
        opened: Rc::default(),
    };
    let credential = tg.credential(our_aci);
    let r = pool.run_until(fetch_group_with(
        &tg.public(),
        Roots::Custom(vec![pki.ca_der.clone()]),
        &factory,
        &FakeClock::default(),
        &tg.master_key,
        &credential,
        NOW,
        our_aci,
        our_pni,
    ));
    assert_eq!(*factory.opened.borrow(), [STORAGE_HOST]);
    let head = seen.borrow().clone();
    (r, head)
}

#[test]
fn decodes_members_title_timer_revision() {
    let tg = TestGroup::new();
    let (me, a, b) = (random_aci(), random_aci(), random_aci());
    let group = tg.group(&[(a, true), (me, false), (b, false)]);
    let endo = tg.endorsements(&[a, me, b]);
    let resp = response_bytes(group, endo.clone());
    let (r, _) = run(&tg, me, resp);
    let st = r.unwrap();
    assert_eq!(st.revision, 5);
    assert_eq!(st.title.as_deref(), Some("Team"));
    assert_eq!(st.timer_secs, Some(3600));
    assert!(!st.announcements_only);
    assert!(!st.terminated);
    assert_eq!(
        st.members,
        [
            GroupMember {
                aci: a,
                admin: true
            },
            GroupMember {
                aci: me,
                admin: false
            },
            GroupMember {
                aci: b,
                admin: false
            },
        ]
    );
    assert_eq!(st.our_status, MembershipStatus::Member { admin: false });

    // Endorsements: verified, member order, our own entry excluded; the
    // bytes are the compressed endorsements a client would derive itself.
    let e = st.endorsements.as_ref().expect("endorsements");
    let expected_exp =
        GroupSendEndorsementsResponse::default_expiration(Timestamp::from_epoch_seconds(NOW));
    assert_eq!(e.expiration_secs, expected_exp.epoch_seconds());
    let expected: Vec<Vec<u8>> = zkgroup::deserialize::<GroupSendEndorsementsResponse>(&endo)
        .unwrap()
        .receive_with_service_ids_single_threaded(
            [a, me, b].map(ServiceId::from),
            Timestamp::from_epoch_seconds(NOW),
            &tg.secret,
            tg.public(),
        )
        .unwrap()
        .iter()
        .map(|r| zkgroup::serialize(&r.compressed))
        .collect();
    let ids: Vec<Aci> = e.per_member.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, [a, b]);
    let got: Vec<&[u8]> = e.per_member.iter().map(|(_, b)| &b[..]).collect();
    assert_eq!(got, [&expected[0][..], &expected[2][..]]);

    // Debug redacts ids, title and endorsements.
    let dbg = format!("{st:?}");
    assert!(!dbg.contains("Team"), "{dbg}");
    for id in [a, me, b] {
        let u = uuid::Uuid::from(id).to_string();
        assert!(!dbg.contains(&u), "{dbg}");
        assert!(!dbg.contains(&id.service_id_string()), "{dbg}");
    }
    assert!(dbg.contains("revision: 5"), "{dbg}");
}

#[test]
fn our_status_member_and_pending() {
    // Admin member.
    let tg = TestGroup::new();
    let (me, a) = (random_aci(), random_aci());
    let resp = response_bytes(
        tg.group(&[(me, true), (a, false)]),
        tg.endorsements(&[me, a]),
    );
    let st = run(&tg, me, resp).0.unwrap();
    assert_eq!(st.our_status, MembershipStatus::Member { admin: true });
    assert!(st.endorsements.is_some());

    // Invited (pending profile key): 200 without endorsements.
    let tg = TestGroup::new();
    let (me, a) = (random_aci(), random_aci());
    let mut group = tg.group(&[(a, true)]);
    group.members_pending_profile_key = vec![tg.pending(me)];
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.our_status, MembershipStatus::Pending);
    assert!(st.endorsements.is_none());
    assert_eq!(
        st.members,
        [GroupMember {
            aci: a,
            admin: true
        }]
    );

    // A full member whose response lacks endorsements: no error, None.
    let tg = TestGroup::new();
    let me = random_aci();
    let st = run(
        &tg,
        me,
        response_bytes(tg.group(&[(me, false)]), Vec::new()),
    )
    .0
    .unwrap();
    assert_eq!(st.our_status, MembershipStatus::Member { admin: false });
    assert!(st.endorsements.is_none());
}

#[test]
fn terminated_flag_decoded() {
    let tg = TestGroup::new();
    let (me, a) = (random_aci(), random_aci());
    let mut group = tg.group(&[(me, false), (a, false)]);
    group.terminated = true;
    group.announcements_only = true;
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert!(st.terminated);
    assert!(st.announcements_only);
    assert!(st.endorsements.is_none());
}

#[test]
fn forbidden_is_not_member() {
    let tg = TestGroup::new();
    let me = random_aci();
    let (r, _) = run(&tg, me, http(403, b"{\"secret\":\"body\"}"));
    let st = r.unwrap();
    assert_eq!(st.our_status, MembershipStatus::NotMember);
    assert_eq!(st.revision, 0);
    assert!(st.members.is_empty());
    assert!(st.title.is_none());
    assert!(st.endorsements.is_none());
}

/// A 403 (or any answer below 500) without `x-signal-timestamp` did not
/// come from a Signal server (a CDN in front answered by itself,
/// WebAPI.preload.ts L544-567): a network error, never "not a member".
#[test]
fn answer_without_timestamp_is_network_error() {
    for status in [200, 403, 404, 499] {
        let tg = TestGroup::new();
        let me = random_aci();
        let resp = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n");
        match run(&tg, me, resp.into_bytes()).0 {
            Err(CoreError::Network(m)) => assert_eq!(m, "group state: no timestamp", "{status}"),
            other => panic!("{status}: {other:?}"),
        }
    }
    // 500 and up need none: the status is the error.
    let tg = TestGroup::new();
    let resp = b"HTTP/1.1 503 X\r\nContent-Length: 0\r\n\r\n".to_vec();
    match run(&tg, random_aci(), resp).0 {
        Err(CoreError::Network(m)) => assert_eq!(m, "group state: HTTP 503"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn other_statuses_are_network_errors() {
    for status in [401, 404, 500, 204, 302] {
        let tg = TestGroup::new();
        let (r, _) = run(&tg, random_aci(), http(status, b"body-text"));
        match r {
            Err(CoreError::Network(msg)) => assert!(!msg.contains("body-text"), "{msg}"),
            other => panic!("{status}: {other:?}"),
        }
    }
}

#[test]
fn bad_endorsements_reject_whole_fetch() {
    let tg = TestGroup::new();
    let (me, a) = (random_aci(), random_aci());
    // Signed by another server.
    let other = ServerSecretParams::generate(rand::random());
    let resp = response_bytes(
        tg.group(&[(me, false), (a, false)]),
        tg.endorsements_by(&other, &[me, a]),
    );
    assert!(matches!(run(&tg, me, resp).0, Err(CoreError::Protocol(_))));
    // Issued over a different member set.
    let resp = response_bytes(
        tg.group(&[(me, false), (a, false)]),
        tg.endorsements(&[me, random_aci()]),
    );
    assert!(matches!(run(&tg, me, resp).0, Err(CoreError::Protocol(_))));
    // Garbage.
    let resp = response_bytes(tg.group(&[(me, false)]), vec![0u8; 40]);
    assert!(matches!(run(&tg, me, resp).0, Err(CoreError::Protocol(_))));
}

#[test]
fn expired_endorsements_reject_whole_fetch() {
    // Valid signatures, but `now` is past the expiration (server time).
    let tg = TestGroup::new();
    let me = random_aci();
    let expiration =
        GroupSendEndorsementsResponse::default_expiration(Timestamp::from_epoch_seconds(NOW))
            .epoch_seconds();
    let resp = response_bytes(tg.group(&[(me, false)]), tg.endorsements(&[me]));
    let st = decode_response(&tg, resp, expiration + 1, me);
    assert!(matches!(st, Err(CoreError::Protocol(_))));
}

/// Runs only the decode step on an HTTP 200 response with `now_secs`.
fn decode_response(
    tg: &TestGroup,
    http_resp: Vec<u8>,
    now_secs: u64,
    our_aci: Aci,
) -> Result<GroupState, CoreError> {
    let split = http_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let gr = proto::GroupResponse::decode(&http_resp[split..]).unwrap();
    crate::groups::state::decode(
        gr.group.unwrap(),
        &gr.group_send_endorsements_response,
        &tg.secret,
        &tg.public(),
        now_secs,
        our_aci,
        None,
    )
}

#[test]
fn undecryptable_member_rejects() {
    let tg = TestGroup::new();
    let other = TestGroup::new();
    let (me, a) = (random_aci(), random_aci());
    // A member encrypted for another group.
    let mut group = tg.group(&[(me, false)]);
    group.members.push(other.member(a, false));
    let (r, _) = run(&tg, me, response_bytes(group, Vec::new()));
    match r {
        Err(CoreError::Protocol(msg)) => {
            assert!(!msg.contains(&uuid::Uuid::from(a).to_string()), "{msg}")
        }
        other => panic!("{other:?}"),
    }
    // Garbage user id.
    let mut group = tg.group(&[(me, false)]);
    group.members[0].user_id = vec![1, 2, 3];
    assert!(matches!(
        run(&tg, me, response_bytes(group, Vec::new())).0,
        Err(CoreError::Protocol(_))
    ));
    // An undecryptable pending member rejects too.
    let mut group = tg.group(&[(me, false)]);
    group.members_pending_profile_key = vec![other.pending(a)];
    assert!(matches!(
        run(&tg, me, response_bytes(group, Vec::new())).0,
        Err(CoreError::Protocol(_))
    ));
    // An unknown role rejects (fact sheet §2.6.4).
    let mut group = tg.group(&[(me, false)]);
    group.members[0].role = proto::member::Role::Unknown as i32;
    assert!(matches!(
        run(&tg, me, response_bytes(group, Vec::new())).0,
        Err(CoreError::Protocol(_))
    ));
}

#[test]
fn oversized_body_rejected() {
    let tg = TestGroup::new();
    let me = random_aci();
    let head = format!(
        "HTTP/1.1 200 OK\r\nX-Signal-Timestamp: 1\r\nContent-Length: {}\r\n\r\n",
        MAX_GROUP_RESPONSE_BYTES + 1
    );
    assert!(run(&tg, me, head.into_bytes()).0.is_err());
    // Chunked past the cap.
    let mut resp =
        b"HTTP/1.1 200 OK\r\nX-Signal-Timestamp: 1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    resp.extend_from_slice(format!("{:x}\r\n", MAX_GROUP_RESPONSE_BYTES + 1).as_bytes());
    assert!(run(&tg, me, resp).0.is_err());
}

#[test]
fn auth_header_shape() {
    let tg = TestGroup::new();
    let me = random_aci();
    let resp = response_bytes(tg.group(&[(me, false)]), tg.endorsements(&[me]));
    let (r, head) = run(&tg, me, resp);
    r.unwrap();
    assert!(head.starts_with("GET /v2/groups HTTP/1.1\r\n"), "{head}");
    assert_eq!(header(&head, "host").as_deref(), Some(STORAGE_HOST));
    assert_eq!(header(&head, "connection").as_deref(), Some("close"));
    assert_eq!(
        header(&head, "user-agent").as_deref(),
        Some(crate::client::USER_AGENT)
    );
    let auth = header(&head, "authorization").expect("authorization");
    let raw = STANDARD
        .decode(auth.strip_prefix("Basic ").expect("Basic"))
        .unwrap();
    let raw = String::from_utf8(raw).unwrap();
    let (user, pass) = raw.split_once(':').unwrap();
    let unhex = |s: &str| -> Vec<u8> {
        assert!(
            s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let public = tg.secret.get_public_params();
    assert_eq!(unhex(user), zkgroup::serialize(&public));
    // The presentation verifies for this group at the test server.
    let pres = AnyAuthCredentialPresentation::new(&unhex(pass)).unwrap();
    tg.server
        .verify_auth_credential_presentation(public, &pres, Timestamp::from_epoch_seconds(NOW))
        .unwrap();
    assert_eq!(
        tg.secret
            .decrypt_service_id(pres.get_aci_ciphertext())
            .unwrap(),
        ServiceId::from(me)
    );
}

#[test]
fn thousand_members_decode() {
    let tg = TestGroup::new();
    let me = random_aci();
    let mut ids: Vec<Aci> = (0..999).map(|_| random_aci()).collect();
    ids.insert(500, me);
    let members: Vec<(Aci, bool)> = ids.iter().map(|&a| (a, false)).collect();
    let resp = response_bytes(tg.group(&members), tg.endorsements(&ids));
    let st = run(&tg, me, resp).0.unwrap();
    assert_eq!(st.members.len(), 1000);
    assert_eq!(st.our_status, MembershipStatus::Member { admin: false });
    let e = st.endorsements.unwrap();
    assert_eq!(e.per_member.len(), 999);
    assert!(e.per_member.iter().all(|(id, _)| *id != me));
}

#[test]
fn group_key_mismatch_rejects() {
    let tg = TestGroup::new();
    let me = random_aci();
    let mut group = tg.group(&[(me, false)]);
    group.public_key = zkgroup::serialize(&TestGroup::new().secret.get_public_params());
    assert!(matches!(
        run(&tg, me, response_bytes(group, Vec::new())).0,
        Err(CoreError::Protocol(_))
    ));
}

#[test]
fn duplicate_member_rejects() {
    let tg = TestGroup::new();
    let me = random_aci();
    let group = tg.group(&[(me, false), (me, true)]);
    assert!(matches!(
        run(&tg, me, response_bytes(group, Vec::new())).0,
        Err(CoreError::Protocol(_))
    ));
}

#[test]
fn absent_or_undecryptable_title_and_timer_are_none() {
    let tg = TestGroup::new();
    let other = TestGroup::new();
    let me = random_aci();
    let mut group = tg.group(&[(me, false)]);
    group.title = Vec::new();
    group.disappearing_messages_timer =
        other.blob(proto::group_attribute_blob::Content::DisappearingMessagesDuration(60));
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.title, None);
    assert_eq!(st.timer_secs, None);
    // Wrong variants: none either.
    let mut group = tg.group(&[(me, false)]);
    group.title = tg.blob(proto::group_attribute_blob::Content::DisappearingMessagesDuration(5));
    group.disappearing_messages_timer =
        tg.blob(proto::group_attribute_blob::Content::Title("x".into()));
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.title, None);
    assert_eq!(st.timer_secs, None);
}

#[test]
fn pni_invite_is_pending() {
    let tg = TestGroup::new();
    let (me, a) = (random_aci(), random_aci());
    let pni = Pni::from_uuid_bytes(rand::random());
    let mut group = tg.group(&[(a, true)]);
    group.members_pending_profile_key = vec![tg.pending(pni)];
    let resp = response_bytes(group, Vec::new());
    let st = run_as(&tg, me, Some(pni), resp.clone()).0.unwrap();
    assert_eq!(st.our_status, MembershipStatus::Pending);
    // Without our PNI (or with another one) the invite is not ours.
    let st = run_as(&tg, me, None, resp.clone()).0.unwrap();
    assert_eq!(st.our_status, MembershipStatus::NotMember);
    let other = Pni::from_uuid_bytes(rand::random());
    let st = run_as(&tg, me, Some(other), resp).0.unwrap();
    assert_eq!(st.our_status, MembershipStatus::NotMember);
}

#[test]
fn too_many_members_rejects_before_decryption() {
    use crate::groups::state::MAX_LIST_ENTRIES;
    assert_eq!(MAX_LIST_ENTRIES, 1001);
    let tg = TestGroup::new();
    let me = random_aci();
    // Garbage ids: a decryption attempt would fail with another message.
    let junk = || proto::Member {
        user_id: vec![9; 8],
        role: proto::member::Role::Default as i32,
        ..Default::default()
    };
    let n = MAX_LIST_ENTRIES + 1;
    let expect_cap = |group: proto::Group| match run(&tg, me, response_bytes(group, Vec::new())).0 {
        Err(CoreError::Protocol(m)) => assert!(m.contains("too many members"), "{m}"),
        other => panic!("{other:?}"),
    };
    let mut g = tg.group(&[(me, false)]);
    g.members = (0..n).map(|_| junk()).collect();
    expect_cap(g);
    let mut g = tg.group(&[(me, false)]);
    g.members_pending_profile_key = (0..n)
        .map(|_| proto::MemberPendingProfileKey {
            member: Some(junk()),
            ..Default::default()
        })
        .collect();
    expect_cap(g);
    let mut g = tg.group(&[(me, false)]);
    g.members_pending_admin_approval = (0..n)
        .map(|_| proto::MemberPendingAdminApproval::default())
        .collect();
    expect_cap(g);
    let mut g = tg.group(&[(me, false)]);
    g.members_banned = (0..n).map(|_| proto::MemberBanned::default()).collect();
    expect_cap(g);
}

/// A group avatar path in the server's format (§2.8.2).
const AVATAR: &str = "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBB";

#[test]
fn fetched_state_keeps_valid_avatar_path() {
    let tg = TestGroup::new();
    let me = random_aci();
    let mut group = tg.group(&[(me, false)]);
    group.avatar_url = AVATAR.into();
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.avatar_path.as_deref(), Some(AVATAR));
    // Debug redacts it.
    let dbg = format!("{st:?} {st:#?}");
    assert!(!dbg.contains("groups/"), "{dbg}");
    assert!(dbg.contains("avatar_path: Some(\"<redacted>\")"), "{dbg}");
    // Empty (no avatar) or malformed: none, and the state still decodes.
    for bad in [
        "",
        "profiles/AAAAAAAAAAAAAAAAAAAAAA",
        "groups/AAAA/BBBB",
        "https://cdn.signal.org/groups/x",
        &format!("/{AVATAR}"),
        &format!("{AVATAR}/../x"),
        &format!("{AVATAR}?x"),
    ] {
        let mut group = tg.group(&[(me, false)]);
        group.avatar_url = bad.to_string();
        let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
        assert_eq!(st.avatar_path, None, "{bad:?}");
        assert_eq!(st.title.as_deref(), Some("Team"));
    }
}

#[test]
fn decrypt_group_avatar_vectors() {
    use crate::groups::state::decrypt_group_avatar;
    use crate::profile::MAX_PICTURE_BYTES;
    let tg = TestGroup::new();
    let other = TestGroup::new();
    let png = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3];
    let blob = tg.blob(proto::group_attribute_blob::Content::Avatar(png.to_vec()));
    // The avatar variant: its bytes.
    let got = decrypt_group_avatar(&blob, &tg.secret).expect("avatar");
    assert_eq!(&got[..], &png[..]);
    // Another variant: none.
    let title = tg.blob(proto::group_attribute_blob::Content::Title("Team".into()));
    assert!(decrypt_group_avatar(&title, &tg.secret).is_none());
    // Other group's params, junk, a flipped byte, empty: none.
    assert!(decrypt_group_avatar(&blob, &other.secret).is_none());
    assert!(decrypt_group_avatar(b"<html>error</html>", &tg.secret).is_none());
    // A flipped ciphertext or nonce byte. (The last byte is zkgroup's
    // reserved byte, outside the AEAD: zkgroup ignores it, as for titles.)
    for i in [0, blob.len() - 2] {
        let mut flipped = blob.clone();
        flipped[i] ^= 1;
        assert!(decrypt_group_avatar(&flipped, &tg.secret).is_none(), "{i}");
    }
    assert!(decrypt_group_avatar(&[], &tg.secret).is_none());
    // An empty avatar: none.
    let empty = tg.blob(proto::group_attribute_blob::Content::Avatar(Vec::new()));
    assert!(decrypt_group_avatar(&empty, &tg.secret).is_none());
    // Exactly the cap: kept; one byte over: none.
    let at = tg.blob(proto::group_attribute_blob::Content::Avatar(vec![
        7;
        MAX_PICTURE_BYTES
    ]));
    assert_eq!(
        decrypt_group_avatar(&at, &tg.secret).map(|p| p.len()),
        Some(MAX_PICTURE_BYTES)
    );
    let over = tg.blob(proto::group_attribute_blob::Content::Avatar(vec![
        7;
        MAX_PICTURE_BYTES
            + 1
    ]));
    assert!(decrypt_group_avatar(&over, &tg.secret).is_none());
}

/// `tg.pending(id)` added by the encrypted `by`.
fn invited(
    tg: &TestGroup,
    id: impl Into<ServiceId>,
    by: Vec<u8>,
) -> proto::MemberPendingProfileKey {
    let mut p = tg.pending(id);
    p.added_by_user_id = by;
    p
}

#[test]
fn invite_adder_decoded_from_state() {
    let tg = TestGroup::new();
    let (me, alice, carol, dave) = (random_aci(), random_aci(), random_aci(), random_aci());
    let pni = Pni::from_uuid_bytes(rand::random());
    // Our invite (by ACI) names alice; another invite names carol.
    let mut group = tg.group(&[(alice, true)]);
    group.members_pending_profile_key = vec![
        invited(&tg, dave, tg.user_id(carol)),
        invited(&tg, me, tg.user_id(alice)),
    ];
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.our_status, MembershipStatus::Pending);
    assert_eq!(st.invited_by, Some(alice));
    assert!(!format!("{st:?}").contains(&uuid::Uuid::from(alice).to_string()));
    // Invited by our PNI.
    let mut group = tg.group(&[(alice, true)]);
    group.members_pending_profile_key = vec![invited(&tg, pni, tg.user_id(alice))];
    let st = run_as(&tg, me, Some(pni), response_bytes(group, Vec::new()))
        .0
        .unwrap();
    assert_eq!(st.invited_by, Some(alice));
    // Someone else's invite only: no adder of ours.
    let mut group = tg.group(&[(alice, true)]);
    group.members_pending_profile_key = vec![invited(&tg, dave, tg.user_id(carol))];
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.invited_by, None);
}

#[test]
fn bad_invite_adder_does_not_reject_state() {
    let tg = TestGroup::new();
    let other = TestGroup::new();
    let (me, alice) = (random_aci(), random_aci());
    for by in [
        Vec::new(),
        vec![1, 2, 3],
        other.user_id(alice),
        tg.user_id(Pni::from_uuid_bytes(rand::random())),
    ] {
        let mut group = tg.group(&[(alice, true)]);
        group.members_pending_profile_key = vec![invited(&tg, me, by)];
        let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
        assert_eq!(st.our_status, MembershipStatus::Pending);
        assert_eq!(st.invited_by, None);
    }
}

#[test]
fn our_joined_at_version_decoded() {
    let tg = TestGroup::new();
    let (me, a) = (random_aci(), random_aci());
    let mut group = tg.group(&[(a, true), (me, false)]);
    group.members[0].joined_at_version = 2;
    group.members[1].joined_at_version = 4;
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.our_joined_at, Some(4));
    // Joined at the creation (0) is a version too.
    let mut group = tg.group(&[(me, false)]);
    group.members[0].joined_at_version = 0;
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.our_joined_at, Some(0));
    // Invited only: none.
    let mut group = tg.group(&[(a, true)]);
    group.members_pending_profile_key = vec![tg.pending(me)];
    let st = run(&tg, me, response_bytes(group, Vec::new())).0.unwrap();
    assert_eq!(st.our_joined_at, None);
}
