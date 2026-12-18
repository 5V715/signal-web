// SPDX-License-Identifier: AGPL-3.0-only

//! Group send tests: a fake unauthenticated server that checks every group
//! send token with a test zkgroup server key, parses the multi-recipient
//! body with libsignal's own parser (`SealedSenderV2SentMessage`), answers
//! 409/410 from the registered devices like the real server, and real
//! member devices ([`Receiver`]s on their own vaults) that process the
//! distribution messages and decrypt their share of the payload.

use super::*;
use crate::groups::state::{Endorsements, MembershipStatus};
use crate::model::{GroupInfo, StoredGroupState};
use crate::send::group::{GroupStateRefresh, parse_mismatches, parse_uuids404};
use libsignal_protocol::{SealedSenderV2SentMessage, SenderKeyDistributionMessage};
use zkgroup::ServerSecretParams;
use zkgroup::groups::{
    GroupMasterKey, GroupSecretParams, GroupSendDerivedKeyPair, GroupSendEndorsementsResponse,
    GroupSendFullToken,
};

const NOW_S: u64 = T0 / 1000;

/// One accepted delivery, in order.
#[derive(Clone)]
enum Delivery {
    /// A sealed 1:1 PUT (a distribution message).
    Skdm(Put),
    /// An accepted multi-recipient body and its `ts`.
    Multi(Vec<u8>, u64),
}

#[derive(Clone)]
struct Multi {
    path: String,
    headers: Vec<String>,
    status: u16,
    /// Recipients of the body (libsignal's parse), in order.
    recipients: Vec<Aci>,
    /// The token verified for exactly `recipients`.
    token_ok: bool,
}

/// The unauthenticated side of the fake server for group sends.
struct GroupServer {
    base: Rc<Server>,
    key: GroupSendDerivedKeyPair,
    /// Every request: (verb, path, headers).
    reqs: RefCell<Vec<(String, String, Vec<String>)>>,
    skdm_puts: RefCell<Vec<Put>>,
    multi: RefCell<Vec<Multi>>,
    log: RefCell<Vec<Delivery>>,
    /// Canned answers for the next multi-recipient PUTs.
    multi_script: RefCell<VecDeque<(u16, String)>>,
    /// Members whose pre-key fetch is refused (401).
    keys_denied: RefCell<HashSet<String>>,
    /// The sender's receiver: requests check its commit gate and persist
    /// lock are free.
    rx: RefCell<Option<Rc<Receiver<MemoryBackend>>>>,
    under_lock: Cell<bool>,
}

struct GroupUnauth(Rc<GroupServer>);

impl GroupServer {
    /// The single `Group-Send-Token` header verifies for exactly `ids`.
    fn token_ok(&self, headers: &[String], ids: &[Aci]) -> bool {
        let auth: Vec<&String> = headers
            .iter()
            .filter(|h| !h.starts_with("content-type:"))
            .collect();
        let [h] = auth[..] else { return false };
        let Some(b64) = h.strip_prefix("Group-Send-Token:") else {
            return false;
        };
        let Ok(bytes) = STANDARD.decode(b64) else {
            return false;
        };
        let Ok(t) = zkgroup::deserialize::<GroupSendFullToken>(&bytes) else {
            return false;
        };
        t.verify(
            ids.iter().map(|a| ServiceId::from(*a)),
            zkgroup::Timestamp::from_epoch_seconds(NOW_S),
            &self.key,
        )
        .is_ok()
    }

    /// The registered (device, registration id) of `sid`.
    fn devices(&self, sid: &str) -> Vec<(u32, u32)> {
        self.base
            .remotes
            .borrow()
            .get(sid)
            .map(|r| r.devs.iter().map(|d| (d.id, d.reg)).collect())
            .unwrap_or_default()
    }
}

#[async_trait(?Send)]
impl Requester for GroupUnauth {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        let g = &self.0;
        g.reqs
            .borrow_mut()
            .push((verb.to_owned(), path.to_owned(), headers.clone()));
        if let Some(rx) = g.rx.borrow().as_ref() {
            let free =
                rx.commit_gate().try_lock().is_some() && rx.persist_lock().try_lock().is_some();
            if !free {
                g.under_lock.set(true);
            }
        }
        if verb == "GET" {
            let rest = path.strip_prefix("/v2/keys/").unwrap();
            let (sid, dev) = rest.split_once('/').unwrap();
            let aci = Aci::parse_from_service_id_string(sid).unwrap();
            if g.keys_denied.borrow().contains(sid) || !g.token_ok(&headers, &[aci]) {
                return ok(401, vec![]);
            }
            let remotes = g.base.remotes.borrow();
            let r = remotes.get(sid).unwrap();
            let only = (dev != "*").then(|| dev.parse::<u32>().unwrap());
            return ok(200, r.keys_json(only).to_string().into_bytes());
        }
        assert_eq!(verb, "PUT");
        let body = body.unwrap();
        if path.starts_with("/v1/messages/multi_recipient") {
            let parsed = SealedSenderV2SentMessage::parse(&body).unwrap();
            let recipients: Vec<Aci> = parsed
                .recipients
                .keys()
                .map(|s| match s {
                    ServiceId::Aci(a) => *a,
                    _ => panic!("not an ACI"),
                })
                .collect();
            let token_ok = g.token_ok(&headers, &recipients);
            let (status, resp) = if !token_ok {
                (401, String::new())
            } else if let Some(s) = g.multi_script.borrow_mut().pop_front() {
                s
            } else {
                // As the server: the devices must match exactly.
                let mut c409 = vec![];
                let mut c410 = vec![];
                for (sid, r) in &parsed.recipients {
                    let sid = sid.service_id_string();
                    let reg = g.devices(&sid);
                    let sent: Vec<(u32, u16)> = r
                        .devices
                        .iter()
                        .map(|(d, rid)| (u32::from(*d), *rid))
                        .collect();
                    let missing: Vec<u32> = reg
                        .iter()
                        .filter(|(d, _)| !sent.iter().any(|(s, _)| s == d))
                        .map(|(d, _)| *d)
                        .collect();
                    let extra: Vec<u32> = sent
                        .iter()
                        .filter(|(s, _)| !reg.iter().any(|(d, _)| d == s))
                        .map(|(s, _)| *s)
                        .collect();
                    let stale: Vec<u32> = sent
                        .iter()
                        .filter(|(s, rid)| reg.iter().any(|(d, r)| d == s && *r != u32::from(*rid)))
                        .map(|(s, _)| *s)
                        .collect();
                    if !missing.is_empty() || !extra.is_empty() {
                        c409.push(json!({"uuid": sid,
                            "devices": {"missingDevices": missing, "extraDevices": extra}}));
                    } else if !stale.is_empty() {
                        c410.push(json!({"uuid": sid, "devices": {"staleDevices": stale}}));
                    }
                }
                if !c409.is_empty() {
                    (409, Value::Array(c409).to_string())
                } else if !c410.is_empty() {
                    (410, Value::Array(c410).to_string())
                } else {
                    (200, json!({"uuids404": []}).to_string())
                }
            };
            g.multi.borrow_mut().push(Multi {
                path: path.to_owned(),
                headers,
                status,
                recipients,
                token_ok,
            });
            if status == 200 {
                let ts = path
                    .split(['?', '&'])
                    .find_map(|q| q.strip_prefix("ts="))
                    .unwrap()
                    .parse()
                    .unwrap();
                g.log.borrow_mut().push(Delivery::Multi(body, ts));
            }
            return ok(status, resp.into_bytes());
        }
        let sid = path.strip_prefix("/v1/messages/").unwrap().to_owned();
        let aci = Aci::parse_from_service_id_string(&sid).unwrap();
        let json: Value = serde_json::from_slice(&body).unwrap();
        let sent: Vec<u64> = json["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["destinationDeviceId"].as_u64().unwrap())
            .collect();
        let missing: Vec<u32> = g
            .devices(&sid)
            .iter()
            .map(|(d, _)| *d)
            .filter(|d| !sent.contains(&u64::from(*d)))
            .collect();
        let (status, resp) = if !g.token_ok(&headers, &[aci]) {
            (401, String::new())
        } else if !missing.is_empty() {
            (409, json!({"missingDevices": missing}).to_string())
        } else {
            (200, "{}".to_owned())
        };
        let put = Put {
            sid,
            status,
            body: json,
            headers,
            flushes: 0,
        };
        g.skdm_puts.borrow_mut().push(put.clone());
        if status == 200 {
            g.log.borrow_mut().push(Delivery::Skdm(put));
        }
        ok(status, resp.into_bytes())
    }
}

/// The refresh a send runs: counts calls, and each call stores the next
/// queued state (if any), as a fetch would.
struct FakeRefresh {
    store: Rc<EncryptedStore<MemoryBackend>>,
    master_key: [u8; 32],
    calls: Cell<usize>,
    next: RefCell<VecDeque<StoredGroupState>>,
}

#[async_trait(?Send)]
impl GroupStateRefresh for FakeRefresh {
    async fn before_send(&self, _conv_id: &str) -> Result<(), CoreError> {
        self.calls.set(self.calls.get() + 1);
        let next = self.next.borrow_mut().pop_front();
        if let Some(state) = next {
            put_state(&self.store, self.master_key, state).await;
        }
        Ok(())
    }
}

async fn put_state(
    store: &EncryptedStore<MemoryBackend>,
    master_key: [u8; 32],
    state: StoredGroupState,
) {
    crate::receive::put_group(
        store,
        &GroupInfo {
            title: None,
            master_key,
            state: Some(state),
        },
    )
    .await
    .unwrap();
}

struct World {
    us: Us,
    sender: Sender<MemoryBackend, FakeChat>,
    rx: Rc<Receiver<MemoryBackend>>,
    gs: Rc<GroupServer>,
    refresh: Rc<FakeRefresh>,
    zk: ServerSecretParams,
    master_key: [u8; 32],
    conv: String,
    /// Members but us, in order.
    others: Vec<Aci>,
}

impl World {
    /// A stored state with `others` and us as full members, endorsed for
    /// them at `NOW_S`.
    fn state(&self, others: &[Aci]) -> StoredGroupState {
        let mut members = vec![self.us.aci];
        members.extend_from_slice(others);
        StoredGroupState {
            revision: 3,
            server_title: None,
            timer_secs: Some(600),
            announcements_only: false,
            terminated: false,
            members: members.iter().map(|a| (*a, false)).collect(),
            our_status: MembershipStatus::Member { admin: false },
            endorsements: Some(endorse(&self.zk, self.master_key, &members, self.us.aci)),
            fetched_at_secs: NOW_S,
            timer_revision: 3,
        }
    }

    fn sid(&self, i: usize) -> String {
        self.others[i].service_id_string()
    }

    async fn store_state(&self, s: StoredGroupState) {
        put_state(&self.us.store, self.master_key, s).await;
    }

    async fn send(&self, text: &str, at: u64) -> Result<crate::send::GroupSendOutcome, CoreError> {
        self.sender.send_group_text(&self.conv, text, at).await
    }

    fn skdm_puts(&self) -> Vec<Put> {
        self.gs.skdm_puts.borrow().clone()
    }

    fn multi(&self) -> Vec<Multi> {
        self.gs.multi.borrow().clone()
    }

    /// Feed every accepted delivery, in order, to a fresh [`Receiver`] on
    /// device `device` of member `i`: the message bodies it stored.
    async fn read(&self, i: usize, device: u32) -> Vec<String> {
        let sid = self.sid(i);
        let remotes = self.us.server.remotes.borrow();
        let d = remotes[&sid].dev(device);
        let rx = Receiver::new(
            d.store.clone(),
            self.others[i],
            device,
            d.stores.clone(),
            None,
        )
        .unwrap()
        .with_trust_roots(vec![self.us.root.as_ref().unwrap().public_key]);
        let mut bodies = vec![];
        for delivery in self.gs.log.borrow().iter() {
            let (content, ts) = match delivery {
                Delivery::Skdm(put) if put.sid == sid => {
                    let msgs = put.body["messages"].as_array().unwrap();
                    let Some(m) = msgs.iter().find(|m| m["destinationDeviceId"] == device) else {
                        continue;
                    };
                    assert_eq!(m["type"], 6);
                    (
                        STANDARD.decode(m["content"].as_str().unwrap()).unwrap(),
                        put.body["timestamp"].as_u64().unwrap(),
                    )
                }
                Delivery::Multi(body, ts) => {
                    let parsed = SealedSenderV2SentMessage::parse(body).unwrap();
                    let Some(r) = parsed.recipients.get(&ServiceId::from(self.others[i])) else {
                        continue;
                    };
                    if !r.devices.iter().any(|(dd, _)| u32::from(*dd) == device) {
                        continue;
                    }
                    let parts = parsed.received_message_parts_for_recipient(r);
                    (parts.as_ref().concat(), *ts)
                }
                Delivery::Skdm(_) => continue,
            };
            let env = sp::Envelope {
                r#type: Some(sp::envelope::Type::UnidentifiedSender as i32),
                destination_service_id: Some(sid.clone()),
                client_timestamp: Some(ts),
                content: Some(content),
                server_timestamp: Some(T0 + 5),
                ..Default::default()
            }
            .encode_to_vec();
            for e in rx.handle(&env, T0 + 5).await.unwrap() {
                match e {
                    Event::MessageAdded { message } => {
                        assert_eq!(message.conv_id, self.conv);
                        assert_eq!(message.sender, self.us.aci_str());
                        bodies.push(message.body);
                    }
                    Event::DecryptionError { .. } => bodies.push("<decryption error>".into()),
                    _ => {}
                }
            }
        }
        bodies
    }
}

/// Endorsements for `members` (stored without `me`), as the fetch keeps
/// them, from a test zkgroup server.
fn endorse(
    zk: &ServerSecretParams,
    master_key: [u8; 32],
    members: &[Aci],
    me: Aci,
) -> Endorsements {
    let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key));
    let now = zkgroup::Timestamp::from_epoch_seconds(NOW_S);
    let expiration = GroupSendEndorsementsResponse::default_expiration(now);
    let key = GroupSendDerivedKeyPair::for_expiration(expiration, zk);
    let resp = GroupSendEndorsementsResponse::issue(
        members.iter().map(|&a| secret.encrypt_service_id(a.into())),
        &key,
        rand::random(),
    );
    let received = resp
        .receive_with_service_ids_single_threaded(
            members.iter().map(|&a| ServiceId::from(a)),
            now,
            &secret,
            zk.get_public_params(),
        )
        .unwrap();
    Endorsements {
        expiration_secs: expiration.epoch_seconds(),
        per_member: members
            .iter()
            .zip(received.iter())
            .filter(|(a, _)| **a != me)
            .map(|(a, r)| {
                (
                    *a,
                    zeroize::Zeroizing::new(zkgroup::serialize(&r.compressed)),
                )
            })
            .collect(),
    }
}

/// Us in a group with `n` others (each with `devices`, registered), a
/// stored state, and a sender with the fake unauthenticated server and
/// refresh.
async fn world(n: usize, devices: &[u32]) -> World {
    let us = sealed_us().await;
    let zk = ServerSecretParams::generate(rand::random());
    let master_key: [u8; 32] = rand::random();
    let expiration = GroupSendEndorsementsResponse::default_expiration(
        zkgroup::Timestamp::from_epoch_seconds(NOW_S),
    );
    let gs = Rc::new(GroupServer {
        base: us.server.clone(),
        key: GroupSendDerivedKeyPair::for_expiration(expiration, &zk),
        reqs: RefCell::default(),
        skdm_puts: RefCell::default(),
        multi: RefCell::default(),
        log: RefCell::default(),
        multi_script: RefCell::default(),
        keys_denied: RefCell::default(),
        rx: RefCell::default(),
        under_lock: Cell::new(false),
    });
    let mut others = vec![];
    for _ in 0..n {
        let a = random_aci();
        us.server
            .add(&a.service_id_string(), Remote::new(devices).await);
        others.push(a);
    }
    let rx = Rc::new(
        Receiver::new(
            us.store.clone(),
            us.aci,
            OUR_DEVICE,
            us.stores.clone(),
            None,
        )
        .unwrap()
        .with_trust_roots(vec![us.root.as_ref().unwrap().public_key]),
    );
    *gs.rx.borrow_mut() = Some(rx.clone());
    let refresh = Rc::new(FakeRefresh {
        store: us.store.clone(),
        master_key,
        calls: Cell::new(0),
        next: RefCell::default(),
    });
    let sender = Sender::new(
        rx.clone(),
        us.stores.clone(),
        us.aci,
        OUR_DEVICE,
        PROFILE_KEY,
        FakeChat(us.server.clone()),
    )
    .unwrap()
    .with_server_time(us.time.clone().unwrap())
    .with_unauth(Rc::new(GroupUnauth(gs.clone())))
    .with_groups(refresh.clone());
    let w = World {
        conv: crate::receive::group_conversation_id(&master_key),
        us,
        sender,
        rx,
        gs,
        refresh,
        zk,
        master_key,
        others,
    };
    w.store_state(w.state(&w.others.clone())).await;
    w
}

fn perr_text(e: &CoreError) -> &str {
    match e {
        CoreError::Protocol(m) => m,
        other => panic!("not a protocol error: {other:?}"),
    }
}

async fn stored_messages(w: &World) -> Vec<Message> {
    crate::receive::list_messages(&w.us.store, &w.conv)
        .await
        .unwrap()
}

#[test]
fn c3_states_refused_without_network() {
    block_on(async {
        let w = world(2, &[1]).await;
        let base = w.state(&w.others);
        let cases: Vec<(&str, StoredGroupState)> = vec![
            ("not a member", {
                let mut s = base.clone();
                s.our_status = MembershipStatus::NotMember;
                s
            }),
            ("admins only", {
                let mut s = base.clone();
                s.announcements_only = true;
                s
            }),
            ("pending", {
                let mut s = base.clone();
                s.our_status = MembershipStatus::Pending;
                s
            }),
            ("group ended", {
                let mut s = base.clone();
                s.terminated = true;
                s
            }),
        ];
        for (want, s) in cases {
            w.store_state(s).await;
            let e = w.send("hi", T0).await.unwrap_err();
            assert_eq!(perr_text(&e), want);
        }
        // Refused on the stored state: no refresh, no request at all.
        assert_eq!(w.refresh.calls.get(), 0);
        assert!(w.gs.reqs.borrow().is_empty());
        assert_eq!(w.us.server.cert_gets.get(), 0);
        assert!(w.us.server.puts.borrow().is_empty());
        assert!(stored_messages(&w).await.is_empty());

        // An admin may send to an announcements-only group: C3 passes.
        let mut s = base.clone();
        s.announcements_only = true;
        s.our_status = MembershipStatus::Member { admin: true };
        w.store_state(s).await;
        w.send("from admin", T0).await.unwrap();

        // A refresh that finds us removed refuses before any send.
        let reqs = w.gs.reqs.borrow().len();
        let mut removed = base.clone();
        removed.our_status = MembershipStatus::NotMember;
        w.refresh.next.borrow_mut().push_back(removed);
        let e = w.send("hi", T0 + 10).await.unwrap_err();
        assert_eq!(perr_text(&e), "not a member");
        assert_eq!(w.gs.reqs.borrow().len(), reqs);
    });
}

#[test]
fn before_send_refresh_runs_and_short_endorsements_refresh_again() {
    block_on(async {
        let w = world(2, &[1]).await;
        w.send("one", T0).await.unwrap();
        assert_eq!(w.refresh.calls.get(), 1, "BeforeSend refresh every send");

        // Endorsements expiring within the hour: refreshed once more.
        let good = w.state(&w.others);
        let mut short = good.clone();
        short.endorsements.as_mut().unwrap().expiration_secs = NOW_S + 3600;
        w.refresh.next.borrow_mut().push_back(short.clone());
        w.refresh.next.borrow_mut().push_back(good.clone());
        w.send("two", T0 + 10).await.unwrap();
        assert_eq!(w.refresh.calls.get(), 3);

        // Still short after the second refresh: refused, nothing sent.
        let reqs = w.gs.reqs.borrow().len();
        let stored = stored_messages(&w).await.len();
        w.refresh.next.borrow_mut().push_back(short.clone());
        w.refresh.next.borrow_mut().push_back(short.clone());
        let e = w.send("three", T0 + 20).await.unwrap_err();
        assert_eq!(perr_text(&e), "group state unavailable");
        assert_eq!(w.refresh.calls.get(), 5);
        assert_eq!(w.gs.reqs.borrow().len(), reqs);
        assert_eq!(stored_messages(&w).await.len(), stored);

        // No endorsements at all: the same.
        let mut none = good.clone();
        none.endorsements = None;
        w.refresh.next.borrow_mut().push_back(none.clone());
        w.refresh.next.borrow_mut().push_back(none);
        let e = w.send("four", T0 + 30).await.unwrap_err();
        assert_eq!(perr_text(&e), "group state unavailable");
        assert_eq!(w.gs.reqs.borrow().len(), reqs);
    });
}

#[test]
fn multi_recipient_token_covers_exactly_payload_recipients() {
    block_on(async {
        let w = world(3, &[1]).await;
        // The third member's keys cannot be fetched: not delivered, and
        // not in the payload or the token.
        w.gs.keys_denied.borrow_mut().insert(w.sid(2));
        let out = w.send("hello group", T0).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[2]]);
        assert_eq!(out.message.status, MessageStatus::Sent);
        let multi = w.multi();
        assert_eq!(multi.len(), 1);
        let m = &multi[0];
        assert_eq!(
            m.path,
            format!(
                "/v1/messages/multi_recipient?ts={}&online=false&urgent=true",
                out.ts
            )
        );
        assert!(
            m.headers
                .contains(&"content-type:application/vnd.signal-messenger.mrm".to_owned())
        );
        let mut got = m.recipients.clone();
        got.sort();
        let mut want = w.others[..2].to_vec();
        want.sort();
        assert_eq!(got, want);
        assert!(m.token_ok);
        // Exactly those: not one more, not one fewer.
        assert!(!w.gs.token_ok(&m.headers, &w.others));
        assert!(!w.gs.token_ok(&m.headers, &w.others[..1]));
        assert_eq!(m.status, 200);
        // Stored once, with the group's timer.
        let stored = stored_messages(&w).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].expires_in_ms, Some(600_000));
        assert_eq!(stored[0].status, MessageStatus::Sent);
    });
}

#[test]
fn skdm_sent_sealed_with_member_token_to_new_devices_only() {
    block_on(async {
        let w = world(2, &[1, 2]).await;
        w.send("one", T0).await.unwrap();
        let puts = w.skdm_puts();
        let mut sids: Vec<&str> = puts.iter().map(|p| p.sid.as_str()).collect();
        sids.sort();
        let mut want = vec![w.sid(0), w.sid(1)];
        want.sort();
        assert_eq!(sids, want);
        for p in &puts {
            assert_eq!(p.status, 200);
            let aci = Aci::parse_from_service_id_string(&p.sid).unwrap();
            assert!(w.gs.token_ok(&p.headers, &[aci]), "member token");
            assert_eq!(devices_of(p), vec![1, 2]);
            for m in p.body["messages"].as_array().unwrap() {
                assert_eq!(m["type"], 6, "sealed");
            }
            let (sender, _, content) =
                open_sealed(&w.us, &w.us.server.remotes.borrow()[&p.sid], 1, p).await;
            assert_eq!(sender, w.us.aci_str());
            assert!(content.content.is_none());
            SenderKeyDistributionMessage::try_from(
                &content.sender_key_distribution_message.unwrap()[..],
            )
            .unwrap();
        }

        // Everybody holds the key: no distribution message.
        w.send("two", T0 + 10).await.unwrap();
        assert_eq!(w.skdm_puts().len(), 2);

        // A new member: only it gets one.
        let d = random_aci();
        w.us.server
            .add(&d.service_id_string(), Remote::new(&[1]).await);
        let mut others = w.others.clone();
        others.push(d);
        w.refresh.next.borrow_mut().push_back(w.state(&others));
        w.send("three", T0 + 20).await.unwrap();
        let puts = w.skdm_puts();
        assert_eq!(puts.len(), 3);
        assert_eq!(puts[2].sid, d.service_id_string());
        assert_eq!(w.multi().last().unwrap().recipients.len(), 3);
    });
}

#[test]
fn recipient_decrypts_group_message() {
    block_on(async {
        let w = world(2, &[1, 2]).await;
        w.send("hello group", T0).await.unwrap();
        w.send("and again", T0 + 10).await.unwrap();
        for i in 0..2 {
            for dev in [1, 2] {
                assert_eq!(
                    w.read(i, dev).await,
                    vec!["hello group".to_owned(), "and again".to_owned()],
                    "member {i} device {dev}"
                );
            }
        }
    });
}

#[test]
fn uuids404_marked_not_delivered() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.gs.multi_script
            .borrow_mut()
            .push_back((200, json!({"uuids404": [w.sid(1)]}).to_string()));
        let out = w.send("hi", T0).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[1]]);
        assert_eq!(out.message.status, MessageStatus::Sent);
        assert!(!format!("{out:?}").contains(&w.sid(1)), "Debug redacted");

        // All of them unknown: nobody got it, stored Failed.
        let all: Vec<String> = (0..3).map(|i| w.sid(i)).collect();
        w.gs.multi_script
            .borrow_mut()
            .push_back((200, json!({ "uuids404": all }).to_string()));
        let out = w.send("again", T0 + 10).await.unwrap();
        assert_eq!(out.not_delivered.len(), 3);
        assert_eq!(out.message.status, MessageStatus::Failed);
    });
}

#[test]
fn malformed_multi_recipient_answers_are_rejected() {
    let a = random_aci();
    let b = random_aci();
    let stranger = random_aci();
    let payload = [a, b];
    assert!(parse_uuids404(b"", &payload).unwrap().is_empty());
    assert_eq!(
        parse_uuids404(
            json!({"uuids404": [b.service_id_string()]})
                .to_string()
                .as_bytes(),
            &payload
        )
        .unwrap(),
        vec![b]
    );
    for bad in [
        json!({"uuids404": [stranger.service_id_string()]}),
        json!({"uuids404": [a.service_id_string(), a.service_id_string()]}),
        json!({"uuids404": ["nope"]}),
        json!({"uuids404": "x"}),
        json!([1]),
    ] {
        assert!(
            parse_uuids404(bad.to_string().as_bytes(), &payload).is_err(),
            "{bad}"
        );
    }
    let ok409 = json!([{"uuid": a.service_id_string(),
        "devices": {"missingDevices": [2], "extraDevices": [3]}}]);
    let fixes = parse_mismatches(409, ok409.to_string().as_bytes(), &payload).unwrap();
    assert_eq!(fixes.len(), 1);
    assert_eq!(fixes[0].0, a);
    for (status, bad) in [
        (409, json!([])),
        (409, json!({})),
        (
            409,
            json!([{"uuid": stranger.service_id_string(), "devices": {"missingDevices": [2]}}]),
        ),
        (
            409,
            json!([{"uuid": a.service_id_string(), "devices": {"missingDevices": [2]}},
                     {"uuid": a.service_id_string(), "devices": {"missingDevices": [3]}}]),
        ),
        (
            409,
            json!([{"uuid": a.service_id_string(), "devices": {"missingDevices": [0]}}]),
        ),
        (
            409,
            json!([{"uuid": a.service_id_string(), "devices": {"missingDevices": [2, 3, 4, 5, 6, 7, 8, 9, 10]}}]),
        ),
        (
            409,
            json!([{"uuid": a.service_id_string(), "devices": {"staleDevices": [2]}}]),
        ),
        (409, json!([{"uuid": a.service_id_string(), "devices": {}}])),
        (
            410,
            json!([{"uuid": a.service_id_string(), "devices": {"missingDevices": [2]}}]),
        ),
        (409, json!([{"uuid": a.service_id_string()}])),
        (
            409,
            json!([{"uuid": a.service_id_string(), "devices": {"missingDevices": ["2"]}}]),
        ),
    ] {
        assert!(
            parse_mismatches(status, bad.to_string().as_bytes(), &payload).is_err(),
            "{status} {bad}"
        );
    }
}

/// Register another device of member `i` on the server.
async fn add_device(w: &World, i: usize, id: u32) {
    let identity = w.us.server.remotes.borrow()[&w.sid(i)].identity;
    let d = dev("", id, 1000 + id, identity).await;
    w.us.server
        .remotes
        .borrow_mut()
        .get_mut(&w.sid(i))
        .unwrap()
        .devs
        .push(d);
}

#[test]
fn new_device_409_gets_skdm_and_message_in_one_retry() {
    block_on(async {
        let w = world(2, &[1]).await;
        w.send("before", T0).await.unwrap();
        add_device(&w, 0, 2).await;
        let skdms = w.skdm_puts().len();
        let out = w.send("after", T0 + 10).await.unwrap();
        assert!(out.not_delivered.is_empty());
        let statuses: Vec<u16> = w.multi().iter().map(|m| m.status).collect();
        assert_eq!(statuses, vec![200, 409, 200], "one retry");
        // The new device's keys came from the unauthenticated fetch with
        // the member's token.
        let path = format!("/v2/keys/{}/2", w.sid(0));
        let reqs = w.gs.reqs.borrow();
        let get = reqs
            .iter()
            .find(|(v, p, _)| v == "GET" && *p == path)
            .unwrap();
        assert!(w.gs.token_ok(&get.2, &[w.others[0]]));
        drop(reqs);
        // One distribution message, to that member only.
        let puts = w.skdm_puts();
        assert_eq!(puts.len(), skdms + 1);
        assert_eq!(puts.last().unwrap().sid, w.sid(0));
        assert_eq!(devices_of(puts.last().unwrap()), vec![1, 2]);
        assert_eq!(w.read(0, 2).await, vec!["after".to_owned()]);
        assert_eq!(
            w.read(0, 1).await,
            vec!["before".to_owned(), "after".to_owned()]
        );
        assert_eq!(
            w.read(1, 1).await,
            vec!["before".to_owned(), "after".to_owned()]
        );

        // The next send needs no fix and no distribution message.
        w.send("later", T0 + 20).await.unwrap();
        assert_eq!(w.multi().last().unwrap().status, 200);
        assert_eq!(w.multi().len(), 4);
        assert_eq!(w.skdm_puts().len(), skdms + 1);
    });
}

#[test]
fn second_mismatch_marks_members_not_delivered() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.send("first", T0).await.unwrap();
        let body = json!([{"uuid": w.sid(1), "devices": {"missingDevices": [5]}}]).to_string();
        w.gs.multi_script
            .borrow_mut()
            .push_back((409, body.clone()));
        w.gs.multi_script.borrow_mut().push_back((409, body));
        // Member 1's device 5 does not exist: its fetch gives no bundle, the
        // retry is refused again. The rest go per-member (Task 4): until
        // then the send fails and the message is stored Failed.
        let e = w.send("second", T0 + 10).await.unwrap_err();
        assert_eq!(perr_text(&e), "group send: per-member path not available");
        assert_eq!(w.multi().len(), 3);
        let stored = stored_messages(&w).await;
        let second = stored.iter().find(|m| m.body == "second").unwrap();
        assert_eq!(second.status, MessageStatus::Failed);
    });
}

#[test]
fn fewer_than_two_or_401_use_the_per_member_path() {
    block_on(async {
        // One other member: no multi-recipient send.
        let w = world(1, &[1]).await;
        let e = w.send("hi", T0).await.unwrap_err();
        assert_eq!(perr_text(&e), "group send: per-member path not available");
        assert!(w.multi().is_empty());

        let w = world(2, &[1]).await;
        w.gs.multi_script
            .borrow_mut()
            .push_back((401, String::new()));
        let e = w.send("hi", T0).await.unwrap_err();
        assert_eq!(perr_text(&e), "group send: per-member path not available");
        assert_eq!(w.multi().len(), 1);
        // Never identified.
        assert!(w.us.server.puts.borrow().is_empty());
        assert!(w.us.server.gets.borrow().is_empty());
    });
}

#[test]
fn removed_member_rotation_on_send() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.send("all three", T0).await.unwrap();
        let first = w.skdm_puts();
        assert_eq!(first.len(), 3);
        // Member 2 leaves.
        w.refresh
            .next
            .borrow_mut()
            .push_back(w.state(&w.others[..2]));
        w.send("two left", T0 + 10).await.unwrap();
        let puts = w.skdm_puts();
        // A new key: both remaining members get a distribution message.
        assert_eq!(puts.len(), 5);
        let mut sids: Vec<&str> = puts[3..].iter().map(|p| p.sid.as_str()).collect();
        sids.sort();
        let mut want = vec![w.sid(0), w.sid(1)];
        want.sort();
        assert_eq!(sids, want);
        let mut recipients = w.multi().last().unwrap().recipients.clone();
        recipients.sort();
        assert_eq!(recipients, want_acis(&w.others[..2]));
        // Same distribution id, another chain (the key was reset).
        let old = skdm_of(&w, first.iter().find(|p| p.sid == w.sid(0)).unwrap()).await;
        let new = skdm_of(&w, puts[3..].iter().find(|p| p.sid == w.sid(0)).unwrap()).await;
        assert_eq!(
            old.distribution_id().unwrap(),
            new.distribution_id().unwrap()
        );
        assert_ne!(old.chain_id().unwrap(), new.chain_id().unwrap());
        assert_ne!(old.chain_key().unwrap(), new.chain_key().unwrap());
    });
}

/// The distribution message in `p` (opened for device 1).
async fn skdm_of(w: &World, p: &Put) -> SenderKeyDistributionMessage {
    let remotes = w.us.server.remotes.borrow();
    let (_, _, c) = open_sealed(&w.us, &remotes[&p.sid], 1, p).await;
    SenderKeyDistributionMessage::try_from(&c.sender_key_distribution_message.unwrap()[..]).unwrap()
}

fn want_acis(a: &[Aci]) -> Vec<Aci> {
    let mut v = a.to_vec();
    v.sort();
    v
}

#[test]
fn never_identified() {
    block_on(async {
        let w = world(3, &[1]).await;
        // Unknown keys, a 409 retry, a failed key fetch: all unauthenticated.
        w.gs.keys_denied.borrow_mut().insert(w.sid(2));
        w.send("one", T0).await.unwrap();
        add_device(&w, 0, 3).await;
        w.send("two", T0 + 10).await.unwrap();
        assert!(w.us.server.puts.borrow().is_empty(), "no /v1/messages");
        assert!(w.us.server.gets.borrow().is_empty(), "no /v2/keys");
        // Every unauthenticated request carries exactly one group send
        // token and nothing else auth-related.
        for (_, _, headers) in w.gs.reqs.borrow().iter() {
            let auth: Vec<&String> = headers
                .iter()
                .filter(|h| !h.starts_with("content-type:"))
                .collect();
            assert_eq!(auth.len(), 1);
            assert!(auth[0].starts_with("Group-Send-Token:"));
        }
    });
}

#[test]
fn no_sender_certificate_sends_nothing() {
    block_on(async {
        let w = world(2, &[1]).await;
        *w.us.server.cert.borrow_mut() = None;
        let e = w.send("hi", T0).await.unwrap_err();
        assert_eq!(perr_text(&e), "sealed sender unavailable");
        assert!(w.gs.reqs.borrow().is_empty());
        assert!(w.us.server.puts.borrow().is_empty());
        assert!(stored_messages(&w).await.is_empty());
        // The 5-minute backoff: no new certificate request.
        let gets = w.us.server.cert_gets.get();
        let e = w.send("hi", T0 + 1000).await.unwrap_err();
        assert_eq!(perr_text(&e), "sealed sender unavailable");
        assert_eq!(w.us.server.cert_gets.get(), gets);
    });
}

#[test]
fn upload_not_under_gate() {
    block_on(async {
        let w = world(2, &[1]).await;
        w.send("one", T0).await.unwrap();
        add_device(&w, 1, 2).await;
        w.send("two", T0 + 10).await.unwrap();
        assert!(!w.multi().is_empty());
        assert!(
            !w.gs.under_lock.get(),
            "no request while the commit gate or persist lock is held"
        );
        // The send keeps the sender's own lock order: nothing left held.
        assert!(w.rx.commit_gate().try_lock().is_some());
    });
}

#[test]
fn members_recorded_before_skdm_survive_a_failed_holder_record() {
    block_on(async {
        let w = world(3, &[1]).await;
        // The distribution messages go out; recording the holders fails.
        w.sender.fail_record_holders.set(true);
        let out = w.send("all three", T0).await.unwrap();
        assert_eq!(
            out.persist_error.as_deref(),
            Some("sender key holders not recorded")
        );
        let first = w.skdm_puts();
        assert_eq!(first.len(), 3);
        w.sender.fail_record_holders.set(false);

        // Member 2 is removed: the next send still rotates the key.
        w.refresh
            .next
            .borrow_mut()
            .push_back(w.state(&w.others[..2]));
        w.send("two left", T0 + 10).await.unwrap();
        let puts = w.skdm_puts();
        assert_eq!(puts.len(), 5);
        assert!(
            puts[3..].iter().all(|p| p.sid != w.sid(2)),
            "no SKDM to the removed member"
        );
        let old = skdm_of(&w, first.iter().find(|p| p.sid == w.sid(0)).unwrap()).await;
        let new = skdm_of(&w, puts[3..].iter().find(|p| p.sid == w.sid(0)).unwrap()).await;
        assert_ne!(
            old.chain_id().unwrap(),
            new.chain_id().unwrap(),
            "new chain"
        );
        assert_eq!(
            want_acis(&w.multi().last().unwrap().recipients),
            want_acis(&w.others[..2])
        );
    });
}

#[test]
fn changed_identity_member_excluded_from_payload() {
    block_on(async {
        let w = world(3, &[1, 2]).await;
        w.send("one", T0).await.unwrap();
        // Member 0's identity changed (we learned a new key; the session
        // still has the old one).
        let new_key = IdentityKeyPair::generate(&mut SystemRng);
        let addr = ProtocolAddress::new(w.sid(0), DeviceId::try_from(1).unwrap());
        w.us.stores
            .clone()
            .save_identity(&addr, new_key.identity_key())
            .await
            .unwrap();
        let out = w.send("two", T0 + 10).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[0]]);
        assert_eq!(out.identity_changed, vec![w.others[0]]);
        assert_eq!(out.message.status, MessageStatus::Sent);
        let m = w.multi().last().unwrap().clone();
        assert_eq!(m.status, 200);
        assert_eq!(want_acis(&m.recipients), want_acis(&w.others[1..]));
        assert!(m.token_ok, "token over the remaining members");
        assert!(!w.gs.token_ok(&m.headers, &w.others));
        assert_eq!(w.read(1, 2).await, vec!["one".to_owned(), "two".to_owned()]);
    });
}
