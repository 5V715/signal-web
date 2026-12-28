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
pub(super) enum Delivery {
    /// A sealed 1:1 PUT (a distribution message).
    Skdm(Put),
    /// An accepted multi-recipient body and its `ts`.
    Multi(Vec<u8>, u64),
}

#[derive(Clone)]
pub(super) struct Multi {
    pub(super) path: String,
    pub(super) headers: Vec<String>,
    pub(super) status: u16,
    /// Recipients of the body (libsignal's parse), in order.
    pub(super) recipients: Vec<Aci>,
    /// The token verified for exactly `recipients`.
    pub(super) token_ok: bool,
}

/// The unauthenticated side of the fake server for group sends.
pub(super) struct GroupServer {
    base: Rc<Server>,
    key: GroupSendDerivedKeyPair,
    /// Every request: (verb, path, headers).
    pub(super) reqs: RefCell<Vec<(String, String, Vec<String>)>>,
    pub(super) skdm_puts: RefCell<Vec<Put>>,
    pub(super) multi: RefCell<Vec<Multi>>,
    pub(super) log: RefCell<Vec<Delivery>>,
    /// Canned answers for the next multi-recipient PUTs.
    multi_script: RefCell<VecDeque<(u16, String)>>,
    /// Members whose pre-key fetch is refused (401).
    keys_denied: RefCell<HashSet<String>>,
    /// Members whose sealed 1:1 PUTs are refused (401).
    single_denied: RefCell<HashSet<String>>,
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
        let (status, resp) =
            if !g.token_ok(&headers, &[aci]) || g.single_denied.borrow().contains(&sid) {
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
pub(super) struct FakeRefresh {
    store: Rc<EncryptedStore<MemoryBackend>>,
    master_key: [u8; 32],
    pub(super) calls: Cell<usize>,
    next: RefCell<VecDeque<StoredGroupState>>,
    /// A message of the group to delete for everyone during the next
    /// refresh (a delete handled while the send waits for the network).
    wipe: RefCell<Option<String>>,
    /// A message of the group whose disappearing timer runs out (by
    /// server time) during the next refresh.
    expire: RefCell<Option<String>>,
}

#[async_trait(?Send)]
impl GroupStateRefresh for FakeRefresh {
    async fn before_send(&self, _conv_id: &str) -> Result<(), CoreError> {
        self.calls.set(self.calls.get() + 1);
        let next = self.next.borrow_mut().pop_front();
        if let Some(state) = next {
            put_state(&self.store, self.master_key, state).await;
        }
        let wipe = self.wipe.borrow_mut().take();
        if let Some(id) = wipe {
            super::wipe_original(&self.store, _conv_id, &id).await;
        }
        let expire = self.expire.borrow_mut().take();
        if let Some(id) = expire {
            let mut m = crate::receive::get_message(&self.store, _conv_id, &id)
                .await
                .unwrap()
                .unwrap();
            m.expires_in_ms = Some(1_000);
            m.expires_at = Some(T0 - 1);
            crate::receive::put_message(&self.store, &m).await.unwrap();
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

pub(super) struct World {
    pub(super) us: Us,
    pub(super) sender: Sender<MemoryBackend, FakeChat>,
    pub(super) rx: Rc<Receiver<MemoryBackend>>,
    pub(super) gs: Rc<GroupServer>,
    pub(super) refresh: Rc<FakeRefresh>,
    zk: ServerSecretParams,
    pub(super) master_key: [u8; 32],
    pub(super) conv: String,
    /// Members but us, in order.
    pub(super) others: Vec<Aci>,
}

impl World {
    /// A stored state with `others` and us as full members, endorsed for
    /// them at `NOW_S`.
    pub(super) fn state(&self, others: &[Aci]) -> StoredGroupState {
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
            avatar_path: None,
        }
    }

    pub(super) fn sid(&self, i: usize) -> String {
        self.others[i].service_id_string()
    }

    pub(super) async fn store_state(&self, s: StoredGroupState) {
        put_state(&self.us.store, self.master_key, s).await;
    }

    async fn send(&self, text: &str, at: u64) -> Result<crate::send::GroupSendOutcome, CoreError> {
        self.sender.send_group_text(&self.conv, text, at).await
    }

    pub(super) fn skdm_puts(&self) -> Vec<Put> {
        self.gs.skdm_puts.borrow().clone()
    }

    pub(super) fn multi(&self) -> Vec<Multi> {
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
pub(super) async fn world(n: usize, devices: &[u32]) -> World {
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
        single_denied: RefCell::default(),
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
        wipe: RefCell::default(),
        expire: RefCell::default(),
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
    // Our primary phone: it gets the sync transcripts.
    with_phone(&w.us).await;
    w
}

impl World {
    async fn retry(&self, id: &str, at: u64) -> Result<crate::send::GroupSendOutcome, CoreError> {
        self.sender.retry_group(&self.conv, id, at).await
    }

    async fn stored(&self, id: &str) -> Message {
        crate::receive::get_message(&self.us.store, &self.conv, id)
            .await
            .unwrap()
            .unwrap()
    }

    /// Accepted sealed 1:1 PUTs to member `i`, from index `from` on.
    fn singles_to(&self, i: usize, from: usize) -> Vec<Put> {
        self.skdm_puts()[from..]
            .iter()
            .filter(|p| p.sid == self.sid(i) && p.status == 200)
            .cloned()
            .collect()
    }

    /// The `Content` of a sealed 1:1 PUT for `device` of its member.
    async fn open_single(&self, p: &Put, device: u32) -> sp::Content {
        let remotes = self.us.server.remotes.borrow();
        let (sender, _, c) = open_sealed(&self.us, &remotes[&p.sid], device, p).await;
        assert_eq!(sender, self.us.aci_str());
        c
    }

    /// Accepted sync transcripts to our own account.
    pub(super) fn syncs(&self) -> Vec<Put> {
        auth_puts_to(&self.us, &self.us.aci_str())
            .into_iter()
            .filter(|p| p.status == 200)
            .collect()
    }

    /// Never an identified request about a member: the authenticated
    /// socket only carried our own sync transcripts (and our key fetch).
    fn assert_never_identified_to_members(&self) {
        let own = self.us.aci_str();
        for p in self.us.server.puts.borrow().iter() {
            assert_eq!(p.sid, own, "identified PUT to a member");
        }
        for g in self.us.server.gets.borrow().iter() {
            assert!(
                g.starts_with(&format!("/v2/keys/{own}/")),
                "identified GET {g}"
            );
        }
        for (_, _, headers) in self.gs.reqs.borrow().iter() {
            let auth: Vec<&String> = headers
                .iter()
                .filter(|h| !h.starts_with("content-type:"))
                .collect();
            assert_eq!(auth.len(), 1);
            assert!(auth[0].starts_with("Group-Send-Token:"));
        }
    }
}

/// The group text of a 1:1 `Content` (body, timestamp, groupV2).
fn group_text(c: &sp::Content) -> (String, u64, sp::GroupContextV2) {
    let Some(sp::content::Content::DataMessage(d)) = &c.content else {
        panic!("not a data message");
    };
    assert!(c.sender_key_distribution_message.is_none());
    (
        d.body.clone().unwrap(),
        d.timestamp.unwrap(),
        d.group_v2.clone().unwrap(),
    )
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
        // retry is refused again. Member 1 is not delivered; the rest go
        // the per-member path.
        let singles = w.skdm_puts().len();
        let out = w.send("second", T0 + 10).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[1]]);
        assert_eq!(out.message.status, MessageStatus::Sent);
        assert_eq!(w.multi().len(), 3);
        for i in [0, 2] {
            let p = w.singles_to(i, singles);
            assert_eq!(p.len(), 1, "member {i}");
            assert!(w.gs.token_ok(&p[0].headers, &[w.others[i]]));
            assert_eq!(group_text(&w.open_single(&p[0], 1).await).0, "second");
        }
        // Member 1 got at most the distribution message of the fix.
        for p in w.singles_to(1, singles) {
            assert!(w.open_single(&p, 1).await.content.is_none());
        }
        let stored = w.stored(&out.message.id).await;
        assert_eq!(stored.not_delivered, vec![w.others[1]]);
        w.assert_never_identified_to_members();
    });
}

#[test]
fn one_recipient_uses_member_token_never_multi_never_identified() {
    block_on(async {
        let w = world(1, &[1, 2]).await;
        let out = w.send("just us two", T0).await.unwrap();
        assert!(out.not_delivered.is_empty());
        assert_eq!(out.message.status, MessageStatus::Sent);
        assert!(w.multi().is_empty(), "no multi-recipient send");
        // One sealed 1:1 PUT with the member's own token, for both of its
        // devices: the group text itself (no distribution message).
        let puts = w.skdm_puts();
        assert_eq!(puts.len(), 1);
        let p = &puts[0];
        assert_eq!(p.status, 200);
        assert!(w.gs.token_ok(&p.headers, &[w.others[0]]));
        assert_eq!(devices_of(p), vec![1, 2]);
        assert_eq!(p.body["timestamp"], out.ts);
        // Both devices store it in the group (`read` checks the
        // conversation, i.e. the master key).
        assert_eq!(w.read(0, 1).await, vec!["just us two".to_owned()]);
        assert_eq!(w.read(0, 2).await, vec!["just us two".to_owned()]);
        // Its keys came from the unauthenticated fetch with its token.
        let get =
            w.gs.reqs
                .borrow()
                .iter()
                .find(|(v, _, _)| v == "GET")
                .cloned()
                .unwrap();
        assert!(w.gs.token_ok(&get.2, &[w.others[0]]));
        w.assert_never_identified_to_members();

        // Refused (401): not delivered, Failed, and still never identified.
        w.gs.single_denied.borrow_mut().insert(w.sid(0));
        let out = w.send("refused", T0 + 10).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[0]]);
        assert_eq!(out.message.status, MessageStatus::Failed);
        w.assert_never_identified_to_members();
    });
}

#[test]
fn multi_401_falls_back_per_member_sealed() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.gs.multi_script
            .borrow_mut()
            .push_back((401, String::new()));
        // Member 2 refuses its sealed 1:1 send too: not delivered.
        w.gs.single_denied.borrow_mut().insert(w.sid(2));
        let out = w.send("fallback", T0).await.unwrap();
        assert_eq!(w.multi().len(), 1);
        assert_eq!(out.not_delivered, vec![w.others[2]]);
        assert_eq!(out.message.status, MessageStatus::Sent);
        for i in 0..2 {
            // The distribution message, then the text with the message's
            // timestamp: both sealed with the member's own token.
            let puts = w.singles_to(i, 0);
            assert_eq!(puts.len(), 2, "member {i}");
            for p in &puts {
                assert!(w.gs.token_ok(&p.headers, &[w.others[i]]), "member token");
            }
            assert_eq!(puts[1].body["timestamp"], out.ts);
            assert_eq!(w.read(i, 1).await, vec!["fallback".to_owned()]);
        }
        w.assert_never_identified_to_members();
    });
}

#[test]
fn partial_failure_stored_not_delivered() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.gs.keys_denied.borrow_mut().insert(w.sid(2));
        let out = w.send("partial", T0).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[2]]);
        let stored = w.stored(&out.message.id).await;
        assert_eq!(stored.status, MessageStatus::Sent);
        assert_eq!(stored.not_delivered, vec![w.others[2]]);
        assert_eq!(out.message.not_delivered, vec![w.others[2]]);
        // Everybody got it: an empty list.
        w.gs.keys_denied.borrow_mut().clear();
        let out = w.send("all", T0 + 10).await.unwrap();
        let stored = w.stored(&out.message.id).await;
        assert_eq!(stored.status, MessageStatus::Sent);
        assert!(stored.not_delivered.is_empty());
    });
}

#[test]
fn not_delivered_events_carry_names_only() {
    block_on(async {
        let w = world(3, &[1]).await;
        let mut c = crate::model::ContactNames::default();
        c.profile_given = Some("Bea".into());
        crate::receive::put_contact(&w.us.store, &w.others[1].service_id_string(), &c)
            .await
            .unwrap();
        w.gs.keys_denied.borrow_mut().insert(w.sid(1));
        w.gs.keys_denied.borrow_mut().insert(w.sid(2));
        let out = w.send("partial", T0).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[1], w.others[2]]);
        let view = |events: &[Event]| {
            events
                .iter()
                .find_map(|e| match e {
                    Event::MessageAdded { message } | Event::MessageUpdated { message } => {
                        Some(message.clone())
                    }
                    _ => None,
                })
                .expect("a message event")
        };
        let v = view(&out.events);
        assert_eq!(v.not_delivered, 2);
        assert_eq!(v.not_delivered_names, vec!["Bea", "Unknown member"]);
        let json = serde_json::to_string(&v).unwrap();
        for a in &w.others {
            assert!(!json.contains(&a.service_id_string()), "an id crossed");
        }
        // The retry's update: still names only.
        w.gs.keys_denied.borrow_mut().remove(&w.sid(1));
        let r = w.retry(&out.message.id, T0 + 60_000).await.unwrap();
        let v = view(&r.events);
        assert_eq!(v.not_delivered, 1);
        assert_eq!(v.not_delivered_names, vec!["Unknown member"]);
    });
}

#[test]
fn all_failed_is_failed() {
    block_on(async {
        let w = world(2, &[1]).await;
        for i in 0..2 {
            w.gs.keys_denied.borrow_mut().insert(w.sid(i));
        }
        let out = w.send("nobody", T0).await.unwrap();
        assert_eq!(want_acis(&out.not_delivered), want_acis(&w.others));
        assert_eq!(out.message.status, MessageStatus::Failed);
        let stored = w.stored(&out.message.id).await;
        assert_eq!(stored.status, MessageStatus::Failed);
        assert_eq!(want_acis(&stored.not_delivered), want_acis(&w.others));
        // Nobody got it: no transcript to our devices.
        assert!(!out.sync_ok);
        assert!(w.syncs().is_empty());
    });
}

#[test]
fn retry_reaches_only_not_delivered_same_timestamp() {
    block_on(async {
        let w = world(4, &[1]).await;
        // Members 2 and 3 cannot be reached at first.
        for i in [2, 3] {
            w.gs.keys_denied.borrow_mut().insert(w.sid(i));
        }
        let out = w.send("hello", T0).await.unwrap();
        assert_eq!(want_acis(&out.not_delivered), want_acis(&w.others[2..]));
        let id = out.message.id.clone();
        w.gs.keys_denied.borrow_mut().clear();
        let multis = w.multi().len();
        let singles = w.skdm_puts().len();
        let refreshes = w.refresh.calls.get();

        let r = w.retry(&id, T0 + 60_000).await.unwrap();
        assert_eq!(r.ts, out.ts);
        assert!(r.not_delivered.is_empty());
        assert_eq!(r.message.status, MessageStatus::Sent);
        assert_eq!(w.refresh.calls.get(), refreshes + 1, "BeforeSend refresh");
        // Two targets: one multi-recipient send, to exactly them, with the
        // original timestamp and a token over exactly them.
        let m = w.multi()[multis..].to_vec();
        assert_eq!(m.len(), 1);
        assert_eq!(want_acis(&m[0].recipients), want_acis(&w.others[2..]));
        assert!(m[0].token_ok);
        assert!(m[0].path.contains(&format!("ts={}&", out.ts)));
        // Distribution messages only to the new targets.
        for i in 0..2 {
            assert!(w.singles_to(i, singles).is_empty(), "member {i}");
        }
        for i in 2..4 {
            assert_eq!(w.read(i, 1).await, vec!["hello".to_owned()], "member {i}");
        }
        // Members 0 and 1 got it once.
        assert_eq!(w.read(0, 1).await, vec!["hello".to_owned()]);
        let stored = w.stored(&id).await;
        assert!(stored.not_delivered.is_empty());
        assert_eq!(stored.status, MessageStatus::Sent);
        assert_eq!((stored.ts, stored.body.as_str()), (out.ts, "hello"));
        assert_eq!(stored_messages(&w).await.len(), 1, "no new message");
        // Nothing left: refused without a request.
        let reqs = w.gs.reqs.borrow().len();
        let e = w.retry(&id, T0 + 70_000).await.unwrap_err();
        assert_eq!(perr_text(&e), "nothing to retry");
        assert_eq!(w.gs.reqs.borrow().len(), reqs);
        w.assert_never_identified_to_members();
    });
}

#[test]
fn retry_one_member_per_member_and_drops_members_who_left() {
    block_on(async {
        let w = world(3, &[1]).await;
        for i in [1, 2] {
            w.gs.keys_denied.borrow_mut().insert(w.sid(i));
        }
        let out = w.send("hi", T0).await.unwrap();
        assert_eq!(out.message.status, MessageStatus::Sent);
        w.gs.keys_denied.borrow_mut().clear();
        // Member 2 left since.
        w.refresh
            .next
            .borrow_mut()
            .push_back(w.state(&w.others[..2]));
        let multis = w.multi().len();
        let singles = w.skdm_puts().len();
        let r = w.retry(&out.message.id, T0 + 60_000).await.unwrap();
        assert!(r.not_delivered.is_empty());
        // One target: per-member, sealed with its token, same timestamp.
        assert_eq!(w.multi().len(), multis);
        let p = w.singles_to(1, singles);
        assert_eq!(p.len(), 1);
        assert!(w.gs.token_ok(&p[0].headers, &[w.others[1]]));
        assert_eq!(p[0].body["timestamp"], out.ts);
        let (body, ts, g) = group_text(&w.open_single(&p[0], 1).await);
        assert_eq!((body.as_str(), ts), ("hi", out.ts));
        assert_eq!(g.revision, Some(3));
        // The member who left is dropped from the list, never contacted.
        assert!(w.singles_to(2, singles).is_empty());
        let sid2 = w.sid(2);
        assert!(
            !w.gs
                .reqs
                .borrow()
                .iter()
                .any(|(_, path, _)| path.starts_with("/v1/") && path.contains(&sid2)),
        );
        assert!(w.stored(&out.message.id).await.not_delivered.is_empty());

        // Still refused: kept, and the status stays.
        let w = world(2, &[1]).await;
        w.gs.keys_denied.borrow_mut().insert(w.sid(1));
        let out = w.send("x", T0).await.unwrap();
        let r = w.retry(&out.message.id, T0 + 60_000).await.unwrap();
        assert_eq!(r.not_delivered, vec![w.others[1]]);
        let stored = w.stored(&out.message.id).await;
        assert_eq!(stored.not_delivered, vec![w.others[1]]);
        assert_eq!(stored.status, MessageStatus::Sent);
    });
}

#[test]
fn retry_refusals() {
    block_on(async {
        let w = world(2, &[1]).await;
        let out = w.send("fine", T0).await.unwrap();
        // Nothing to retry: delivered to all, or unknown.
        for id in [out.message.id.as_str(), "nope.1"] {
            let e = w.retry(id, T0 + 10).await.unwrap_err();
            assert_eq!(perr_text(&e), "nothing to retry");
        }
        // C3 refuses before any request; the list stays.
        w.gs.multi_script
            .borrow_mut()
            .push_back((200, json!({"uuids404": [w.sid(1)]}).to_string()));
        let out = w.send("again", T0 + 20).await.unwrap();
        let mut s = w.state(&w.others);
        s.terminated = true;
        w.store_state(s).await;
        let reqs = w.gs.reqs.borrow().len();
        let e = w.retry(&out.message.id, T0 + 30).await.unwrap_err();
        assert_eq!(perr_text(&e), "group ended");
        assert_eq!(w.gs.reqs.borrow().len(), reqs);
        assert_eq!(
            w.stored(&out.message.id).await.not_delivered,
            vec![w.others[1]]
        );
    });
}

#[test]
fn sync_transcript_groupv2_and_unidentified_status() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.gs.keys_denied.borrow_mut().insert(w.sid(2));
        let out = w.send("to the group", T0).await.unwrap();
        assert!(out.sync_ok);
        let syncs = w.syncs();
        assert_eq!(syncs.len(), 1);
        let own = w.us.aci_str();
        // Authenticated, to our phone only.
        assert_eq!(syncs[0].headers, vec!["content-type:application/json"]);
        assert_eq!(devices_of(&syncs[0]), vec![1]);
        let sent = {
            let remotes = w.us.server.remotes.borrow();
            sent_of(&open(&w.us, &remotes[&own], 1, &syncs[0]).await.1)
        };
        assert_eq!(sent.destination_service_id, None);
        assert_eq!(sent.timestamp, Some(out.ts));
        let dm = sent.message.unwrap();
        assert_eq!(dm.body.as_deref(), Some("to the group"));
        assert_eq!(dm.timestamp, Some(out.ts));
        assert_eq!(dm.expire_timer, Some(600));
        let g = dm.group_v2.unwrap();
        assert_eq!(g.master_key.as_deref(), Some(&w.master_key[..]));
        assert_eq!(g.revision, Some(3));
        let mut listed: Vec<Aci> = sent
            .unidentified_status
            .iter()
            .map(|s| {
                assert_eq!(s.unidentified, Some(true));
                Aci::parse_from_service_id_string(s.destination_service_id.as_deref().unwrap())
                    .unwrap()
            })
            .collect();
        listed.sort();
        assert_eq!(listed, want_acis(&w.others[..2]), "delivered members only");

        // A retry: a transcript for the newly delivered member.
        w.gs.keys_denied.borrow_mut().clear();
        let r = w.retry(&out.message.id, T0 + 60_000).await.unwrap();
        assert!(r.sync_ok);
        let syncs = w.syncs();
        assert_eq!(syncs.len(), 2);
        let sent = {
            let remotes = w.us.server.remotes.borrow();
            sent_of(&open(&w.us, &remotes[&own], 1, &syncs[1]).await.1)
        };
        assert_eq!(sent.timestamp, Some(out.ts));
        assert_eq!(sent.destination_service_id, None);
        assert!(sent.message.unwrap().group_v2.is_some());
        assert_eq!(sent.unidentified_status.len(), 1);
        assert_eq!(
            sent.unidentified_status[0]
                .destination_service_id
                .as_deref(),
            Some(w.sid(2).as_str())
        );
        assert_eq!(sent.unidentified_status[0].unidentified, Some(true));

        // A failed transcript does not change the message.
        w.us.server.script(500, json!({}));
        let out = w.send("sync fails", T0 + 120_000).await.unwrap();
        assert!(!out.sync_ok);
        assert_eq!(w.stored(&out.message.id).await.status, MessageStatus::Sent);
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
        // Every unauthenticated request carries exactly one group send
        // token and nothing else auth-related; nothing identified but our
        // own transcripts.
        w.assert_never_identified_to_members();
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
        assert_eq!(
            w.stored(&out.message.id).await.not_delivered,
            vec![w.others[0]],
            "stored with the not-delivered members"
        );
        let m = w.multi().last().unwrap().clone();
        assert_eq!(m.status, 200);
        assert_eq!(want_acis(&m.recipients), want_acis(&w.others[1..]));
        assert!(m.token_ok, "token over the remaining members");
        assert!(!w.gs.token_ok(&m.headers, &w.others));
        assert_eq!(w.read(1, 2).await, vec!["one".to_owned(), "two".to_owned()]);
    });
}

/// A group text that fails after the recipients are known (startup-speed Task 3): the
/// failure carries its `Failed` record's events, which the client commits and emits, and
/// names that record.
#[test]
fn a_failed_group_text_carries_its_record_for_the_client() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.gs.multi_script
            .borrow_mut()
            .push_back((500, String::new()));
        let f = w
            .sender
            .send_text_recorded(&w.conv, "server error", &Default::default(), T0)
            .await
            .unwrap_err();
        assert!(f.recorded);
        let stored = stored_messages(&w).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].status, MessageStatus::Failed);
        assert!(f.events.iter().any(|e| matches!(e,
            crate::model::Event::MessageAdded { message } if message.id == stored[0].id)));
        assert_eq!(
            crate::client::failed_record_id(&f),
            Some(stored[0].id.clone())
        );
    });
}

#[test]
fn error_after_recipients_known_stores_failed_with_not_delivered() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.gs.multi_script
            .borrow_mut()
            .push_back((500, String::new()));
        let e = w.send("server error", T0).await.unwrap_err();
        assert!(matches!(e, CoreError::Network(_)), "{e:?}");
        let stored = stored_messages(&w).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].status, MessageStatus::Failed);
        assert_eq!(want_acis(&stored[0].not_delivered), want_acis(&w.others));
        // So a retry reaches everybody.
        let r = w.retry(&stored[0].id, T0 + 60_000).await.unwrap();
        assert!(r.not_delivered.is_empty());
        assert_eq!(r.message.status, MessageStatus::Sent);
        assert!(w.stored(&stored[0].id).await.not_delivered.is_empty());
    });
}

#[test]
fn retry_all_targets_left_clears_list_nothing_to_retry() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.gs.keys_denied.borrow_mut().insert(w.sid(2));
        let out = w.send("hi", T0).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[2]]);
        w.refresh
            .next
            .borrow_mut()
            .push_back(w.state(&w.others[..2]));
        let reqs = w.gs.reqs.borrow().len();
        let e = w.retry(&out.message.id, T0 + 60_000).await.unwrap_err();
        assert_eq!(perr_text(&e), "nothing to retry");
        assert_eq!(w.gs.reqs.borrow().len(), reqs, "nothing sent");
        assert!(w.stored(&out.message.id).await.not_delivered.is_empty());
    });
}

#[test]
fn untrusted_fetched_identity_is_identity_changed() {
    for n in [3, 1] {
        block_on(async {
            let w = world(n, &[1]).await;
            // We know another identity for member 0 than the server's: its
            // fetched keys are not trusted.
            let other = IdentityKeyPair::generate(&mut SystemRng);
            let addr = ProtocolAddress::new(w.sid(0), DeviceId::try_from(1).unwrap());
            w.us.stores
                .clone()
                .save_identity(&addr, other.identity_key())
                .await
                .unwrap();
            let out = w.send("hi", T0).await.unwrap();
            assert_eq!(out.not_delivered, vec![w.others[0]], "n = {n}");
            assert_eq!(out.identity_changed, vec![w.others[0]], "n = {n}");
        });
    }
}

#[test]
fn retry_refuses_expired_message() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.gs.keys_denied.borrow_mut().insert(w.sid(2));
        let out = w.send("gone soon", T0).await.unwrap();
        let mut m = w.stored(&out.message.id).await;
        m.expires_at = Some(T0 + 1000);
        crate::receive::put_message(&w.us.store, &m).await.unwrap();
        let refreshes = w.refresh.calls.get();
        let e = w.retry(&m.id, T0 + 60_000).await.unwrap_err();
        assert_eq!(perr_text(&e), "nothing to retry");
        assert_eq!(
            w.refresh.calls.get(),
            refreshes,
            "refused before the refresh"
        );
    });
}

/// The storage service for a real [`GroupRefresher`]: canned answers,
/// counted.
struct StateServer {
    time: Rc<ServerTime>,
    answers: RefCell<VecDeque<Result<crate::groups::state::GroupState, CoreError>>>,
    fetches: Cell<usize>,
}

#[async_trait(?Send)]
impl crate::groups::refresh::GroupEnv<MemoryBackend> for StateServer {
    fn server_now_ms(&self) -> Option<u64> {
        self.time.fresh_now_ms(T0)
    }

    async fn fetch(
        &self,
        _store: &EncryptedStore<MemoryBackend>,
        _aci: Aci,
        _pni: Option<libsignal_core::Pni>,
        _master_key: &[u8; 32],
        _now_secs: u64,
    ) -> Result<crate::groups::state::GroupState, CoreError> {
        self.fetches.set(self.fetches.get() + 1);
        self.answers.borrow_mut().pop_front().expect("an answer")
    }

    fn emit(&self, _event: &Event) {}

    fn title_failed(&self) {}
}

/// The server's state of `w`'s group at `revision` with `others` and us.
fn server_state(w: &World, revision: u32, others: &[Aci]) -> crate::groups::state::GroupState {
    let s = w.state(others);
    crate::groups::state::GroupState {
        revision,
        title: None,
        timer_secs: s.timer_secs,
        announcements_only: false,
        terminated: false,
        members: s
            .members
            .iter()
            .map(|(aci, admin)| crate::groups::state::GroupMember {
                aci: *aci,
                admin: *admin,
            })
            .collect(),
        our_status: s.our_status,
        endorsements: s.endorsements,
        avatar_path: None,
        invited_by: None,
        our_joined_at: None,
    }
}

#[test]
fn removed_member_after_failed_revision_fetch_gets_nothing() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.send("all three", T0).await.unwrap();
        let first = w.skdm_puts();
        assert_eq!(first.len(), 3);
        // A real refresher and a sender using it.
        let server = Rc::new(StateServer {
            time: w.us.time.clone().unwrap(),
            answers: RefCell::default(),
            fetches: Cell::new(0),
        });
        let groups = crate::groups::refresh::GroupRefresher::new(
            w.us.store.clone(),
            w.rx.clone(),
            server.clone(),
            w.us.aci,
            None,
        );
        let sender = Sender::new(
            w.rx.clone(),
            w.us.stores.clone(),
            w.us.aci,
            OUR_DEVICE,
            PROFILE_KEY,
            FakeChat(w.us.server.clone()),
        )
        .unwrap()
        .with_server_time(w.us.time.clone().unwrap())
        .with_unauth(Rc::new(GroupUnauth(w.gs.clone())))
        .with_groups(Rc::new(groups.clone()));
        // Member 2 is removed (revision 4); our fetch for it fails.
        server
            .answers
            .borrow_mut()
            .push_back(Err(CoreError::Network("group state: HTTP 500".into())));
        assert!(
            groups
                .refresh(
                    &w.conv,
                    crate::groups::refresh::RefreshReason::RevisionSeen(4)
                )
                .await
                .is_err()
        );
        // The next send, seconds later, fetches the new state first.
        server
            .answers
            .borrow_mut()
            .push_back(Ok(server_state(&w, 4, &w.others[..2])));
        let out = sender
            .send_group_text(&w.conv, "two left", T0 + 10)
            .await
            .unwrap();
        assert_eq!(server.fetches.get(), 2, "BeforeSend fetched");
        assert!(out.not_delivered.is_empty());
        // Rotated: both remaining members get a new key, member 2 nothing.
        let puts = w.skdm_puts();
        assert_eq!(puts.len(), 5);
        assert!(
            puts[3..].iter().all(|p| p.sid != w.sid(2)),
            "no SKDM to member 2"
        );
        let old = skdm_of(&w, first.iter().find(|p| p.sid == w.sid(0)).unwrap()).await;
        let new = skdm_of(&w, puts[3..].iter().find(|p| p.sid == w.sid(0)).unwrap()).await;
        assert_ne!(old.chain_id().unwrap(), new.chain_id().unwrap(), "rotated");
        assert_eq!(
            want_acis(&w.multi().last().unwrap().recipients),
            want_acis(&w.others[..2]),
            "no payload entry for member 2"
        );
    });
}

#[test]
fn member_without_endorsement_not_delivered() {
    block_on(async {
        let w = world(3, &[1]).await;
        w.send("all three", T0).await.unwrap();
        // The stored endorsements lack member 2 (all hold the key already).
        let mut s = w.state(&w.others);
        s.endorsements
            .as_mut()
            .unwrap()
            .per_member
            .retain(|(a, _)| *a != w.others[2]);
        w.refresh.next.borrow_mut().push_back(s);
        let out = w.send("two endorsed", T0 + 10).await.unwrap();
        assert_eq!(out.not_delivered, vec![w.others[2]]);
        assert_eq!(out.message.status, MessageStatus::Sent);
        let m = w.multi().last().unwrap().clone();
        assert_eq!(m.status, 200);
        assert!(m.token_ok);
        assert_eq!(want_acis(&m.recipients), want_acis(&w.others[..2]));
    });
}

// ------------------------------------------------------------ attachments

use super::attachment_tests::{CdnUp, att, png, send_started, send_with};
use futures::executor::LocalPool;

/// The messages member `i` (device 1) stored after reading every delivery.
async fn member_messages(w: &World, i: usize) -> Vec<Message> {
    let remotes = w.us.server.remotes.borrow();
    let d = remotes[&w.sid(i)].dev(1);
    crate::receive::list_messages(&d.store, &w.conv)
        .await
        .unwrap()
}

#[test]
fn group_attachment_uploads_once_and_sends_hidden() {
    let mut pool = LocalPool::new();
    let w = pool.run_until(world(2, &[1]));
    let up = CdnUp::new(&pool, w.rx.clone());
    pool.run_until(async {
        let a = att(png(4000), Some("dropped.png"), 32, 16);
        let out = send_with(
            &w.sender,
            &up,
            &w.conv,
            &a,
            Some("group pic"),
            None,
            T0,
            &|| false,
        )
        .await
        .unwrap();
        assert!(out.uploaded);
        assert_eq!(up.calls.get(), 1, "uploaded once for all members");
        assert_eq!(*up.locks_free.borrow(), vec![true]);
        let m = out.outcome.message.clone();
        assert_eq!(m.status, MessageStatus::Sent);
        assert!(m.not_delivered.is_empty());
        assert_eq!(m.attachments.len(), 1);
        // The group path: one multi-recipient payload, sealed, never an
        // identified request about a member.
        assert_eq!(w.multi().len(), 1);
        w.assert_never_identified_to_members();
        let ours = &m.attachments[0];
        for i in 0..2 {
            assert_eq!(
                w.read(i, 1).await,
                vec!["group pic".to_owned()],
                "member {i}"
            );
            let got = member_messages(&w, i).await;
            assert_eq!(got.len(), 1);
            let theirs = &got[0].attachments[0];
            assert_eq!(theirs, ours, "member {i} got the stored pointer");
            assert_eq!(theirs.file_name, None);
            assert_eq!(theirs.content_type, "image/png");
        }
        // Our phone's transcript carries the same pointer.
        let syncs = w.syncs();
        assert_eq!(syncs.len(), 1);
        let remotes = w.us.server.remotes.borrow();
        let (_, c) = open(&w.us, &remotes[&w.us.aci_str()], 1, &syncs[0]).await;
        let sent = sent_of(&c);
        let dm = sent.message.unwrap();
        assert!(dm.group_v2.is_some());
        assert_eq!(dm.attachments.len(), 1);
        assert_eq!(
            crate::receive::attachment_ref(&dm.attachments[0]).as_ref(),
            Some(ours)
        );
        // Stored like a group text (with the group's timer).
        let stored = w.stored(&m.id).await;
        assert_eq!(stored, m);
        assert_eq!(stored.expires_in_ms, Some(600_000));
    });
}

#[test]
fn group_retry_resends_same_pointer_without_upload() {
    let mut pool = LocalPool::new();
    let w = pool.run_until(world(3, &[1]));
    let up = CdnUp::new(&pool, w.rx.clone());
    pool.run_until(async {
        w.gs.keys_denied.borrow_mut().insert(w.sid(2));
        let a = att(png(3000), None, 8, 8);
        let out = send_with(&w.sender, &up, &w.conv, &a, Some("pic"), None, T0, &|| {
            false
        })
        .await
        .unwrap();
        let first = out.outcome.message.clone();
        assert_eq!(first.not_delivered, vec![w.others[2]]);
        assert_eq!(up.calls.get(), 1);
        w.gs.keys_denied.borrow_mut().clear();

        // Retry: the stored pointer to the member that missed it, no
        // upload (the bytes given are not even looked at).
        let other = att(png(10), None, 0, 0);
        let (r, started) = send_started(
            &w.sender,
            &up,
            &w.conv,
            &other,
            None,
            Some(&first.id),
            T0 + 60_000,
            &|| false,
        )
        .await;
        let r = r.unwrap();
        // Reported started once, with the retried message's id.
        assert_eq!(started, std::slice::from_ref(&first.id));
        assert!(!r.uploaded);
        assert_eq!(up.calls.get(), 1, "no new upload");
        assert!(w.us.server.form_gets.borrow().len() == 1, "no new form");
        assert!(r.outcome.message.not_delivered.is_empty());
        assert_eq!(r.outcome.message.ts, first.ts);
        assert_eq!(r.outcome.message.attachments, first.attachments);
        assert_eq!(w.read(2, 1).await, vec!["pic".to_owned()]);
        let got = member_messages(&w, 2).await;
        assert_eq!(got[0].attachments, first.attachments, "the same pointer");
        assert_eq!(got[0].ts, first.ts);
        assert_eq!(stored_messages(&w).await.len(), 1);
        w.assert_never_identified_to_members();
        // Nobody left: nothing to retry, still no upload (and never
        // reported as started).
        let (e, started) = send_started(
            &w.sender,
            &up,
            &w.conv,
            &other,
            None,
            Some(&first.id),
            T0 + 70_000,
            &|| false,
        )
        .await;
        let e = e.unwrap_err();
        assert_eq!(perr_text(&e), "nothing to retry");
        assert!(started.is_empty(), "{started:?}");
        assert_eq!(up.calls.get(), 1);
    });
}

#[test]
fn group_failed_upload_stores_failed_and_retry_uploads_again() {
    let mut pool = LocalPool::new();
    let w = pool.run_until(world(2, &[1]));
    let up = CdnUp::new(&pool, w.rx.clone());
    pool.run_until(async {
        up.cdn.borrow_mut().fail_next_body = Some(404);
        let a = att(png(2000), None, 2, 2);
        send_with(&w.sender, &up, &w.conv, &a, Some("x"), None, T0, &|| false)
            .await
            .unwrap_err();
        // Nothing reached the group.
        assert!(w.multi().is_empty() && w.skdm_puts().is_empty());
        let msgs = stored_messages(&w).await;
        assert_eq!(msgs.len(), 1);
        let failed = msgs[0].clone();
        assert_eq!(failed.status, MessageStatus::Failed);
        assert!(failed.not_delivered.is_empty());
        assert!(failed.attachments[0].is_unavailable());
        // The text retry has nothing to resend for it.
        let e = w.retry(&failed.id, T0 + 10).await.unwrap_err();
        assert_eq!(perr_text(&e), "nothing to retry");

        let out = send_with(
            &w.sender,
            &up,
            &w.conv,
            &a,
            Some("x"),
            Some(&failed.id),
            T0 + 20,
            &|| false,
        )
        .await
        .unwrap();
        assert!(out.uploaded);
        assert_eq!(up.calls.get(), 2);
        let m = out.outcome.message;
        assert_eq!((m.id.as_str(), m.ts), (failed.id.as_str(), failed.ts));
        assert_eq!(m.status, MessageStatus::Sent);
        assert_eq!(stored_messages(&w).await, vec![m.clone()]);
        for i in 0..2 {
            assert_eq!(w.read(i, 1).await, vec!["x".to_owned()]);
        }
        w.assert_never_identified_to_members();
    });
}

#[test]
fn group_c3_refusal_before_upload() {
    let mut pool = LocalPool::new();
    let w = pool.run_until(world(2, &[1]));
    let up = CdnUp::new(&pool, w.rx.clone());
    pool.run_until(async {
        let mut s = w.state(&w.others);
        s.terminated = true;
        w.store_state(s).await;
        let a = att(png(100), None, 0, 0);
        let (e, started) =
            send_started(&w.sender, &up, &w.conv, &a, None, None, T0, &|| false).await;
        let e = e.unwrap_err();
        assert_eq!(perr_text(&e), "group ended");
        assert!(started.is_empty(), "refused before it began");
        assert_eq!(up.calls.get(), 0);
        assert!(w.us.server.form_gets.borrow().is_empty());
        assert!(stored_messages(&w).await.is_empty());
    });
}

#[test]
fn group_refusal_after_upload_stores_failed_for_retry() {
    let mut pool = LocalPool::new();
    let w = pool.run_until(world(2, &[1]));
    let up = CdnUp::new(&pool, w.rx.clone());
    pool.run_until(async {
        // The refresh shows the group ended (the stored state still
        // allowed sending, so the upload ran).
        let mut ended = w.state(&w.others);
        ended.terminated = true;
        w.refresh.next.borrow_mut().push_back(ended);
        let a = att(png(900), None, 3, 3);
        let e = send_with(&w.sender, &up, &w.conv, &a, Some("late"), None, T0, &|| {
            false
        })
        .await
        .unwrap_err();
        assert_eq!(perr_text(&e), "group ended");
        assert_eq!(up.calls.get(), 1);
        assert!(w.multi().is_empty() && w.skdm_puts().is_empty());
        let msgs = stored_messages(&w).await;
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].status, MessageStatus::Failed);
        assert_eq!(msgs[0].body, "late");
        assert!(msgs[0].attachments[0].is_unavailable());
        assert_eq!(msgs[0].attachments[0].key, [0; 64]);
        assert!(msgs[0].not_delivered.is_empty());
    });
}

#[test]
fn group_send_and_retry_carry_quote_and_ranges() {
    use crate::model::BodyRange;
    use crate::send::compose::Compose;
    block_on(async {
        let w = world(2, &[1]).await;
        // Member 1 does not get it at first.
        w.gs.keys_denied.borrow_mut().insert(w.sid(1));
        let (author, mentioned) = (w.sid(0), w.sid(1));
        super::put_sample_original(&w.us.store, &w.conv, &author, &mentioned, T0 - 50).await;
        let compose = Compose {
            quote: Some(super::sample_quote(&author, &mentioned, T0 - 50)),
            ranges: vec![BodyRange::Mention {
                start: 3,
                length: 1,
                aci: mentioned.clone(),
            }],
        };
        let out = w
            .sender
            .send_text_composed(&w.conv, "hi \u{FFFC}", &compose, T0)
            .await
            .unwrap();
        assert_eq!(out.message.not_delivered.len(), 1);
        // The member stores quote and ranges as sent.
        assert_eq!(w.read(0, 1).await, vec!["hi \u{FFFC}".to_owned()]);
        let theirs = {
            let remotes = w.us.server.remotes.borrow();
            crate::receive::list_messages(&remotes[&w.sid(0)].dev(1).store, &w.conv)
                .await
                .unwrap()
        };
        assert_eq!(theirs[0].ranges, compose.ranges);
        let q = theirs[0].quote.clone().unwrap();
        assert_eq!((q.target_ts, q.author.as_str()), (T0 - 50, author.as_str()));
        assert_eq!(q.text, "see \u{FFFC}");
        // The transcript to our phone carries them.
        let own = w.us.aci_str();
        let sent = {
            let remotes = w.us.server.remotes.borrow();
            sent_of(&open(&w.us, &remotes[&own], 1, &w.syncs()[0]).await.1)
        };
        super::assert_wire_compose(&sent.message.unwrap(), &author, &mentioned, T0 - 50);

        // A retry sends the stored quote and ranges again.
        w.gs.keys_denied.borrow_mut().clear();
        let r = w.retry(&out.message.id, T0 + 60_000).await.unwrap();
        assert!(r.not_delivered.is_empty());
        assert_eq!(w.read(1, 1).await, vec!["hi \u{FFFC}".to_owned()]);
        let theirs = {
            let remotes = w.us.server.remotes.borrow();
            crate::receive::list_messages(&remotes[&w.sid(1)].dev(1).store, &w.conv)
                .await
                .unwrap()
        };
        assert_eq!(theirs[0].ranges, compose.ranges);
        assert_eq!(theirs[0].quote.as_ref().unwrap().text, "see \u{FFFC}");
        let sent = {
            let remotes = w.us.server.remotes.borrow();
            sent_of(&open(&w.us, &remotes[&own], 1, &w.syncs()[1]).await.1)
        };
        super::assert_wire_compose(&sent.message.unwrap(), &author, &mentioned, T0 - 50);
    });
}

#[test]
fn group_send_and_retry_drop_a_quote_deleted_meanwhile() {
    use crate::model::QuoteKind;
    use crate::send::compose::Compose;
    block_on(async {
        let w = world(2, &[1]).await;
        let author = w.sid(0);
        let own = w.us.aci_str();
        // A send whose original is deleted during the group refresh.
        let orig = super::original(&w.conv, &author, T0 - 100);
        super::put_original(&w.us.store, &orig).await;
        let compose = Compose {
            quote: crate::receive::reply_quote(&orig),
            ranges: vec![],
        };
        *w.refresh.wipe.borrow_mut() = Some(orig.id.clone());
        w.sender
            .send_text_composed(&w.conv, "late", &compose, T0)
            .await
            .unwrap();
        let wr = &w;
        let theirs = |i: usize| async move {
            let store = wr.us.server.remotes.borrow()[&wr.sid(i)]
                .dev(1)
                .store
                .clone();
            crate::receive::list_messages(&store, &wr.conv)
                .await
                .unwrap()
        };
        w.read(0, 1).await;
        let got = theirs(0).await;
        let q = got[0].quote.clone().unwrap();
        assert!(q.text.is_empty() && q.attachments.is_empty() && q.ranges.is_empty());
        let sent = {
            let remotes = w.us.server.remotes.borrow();
            sent_of(&open(&w.us, &remotes[&own], 1, &w.syncs()[0]).await.1)
        };
        super::assert_quote_wiped(&sent.message.unwrap(), &author, T0 - 100);

        // A retry whose original is deleted during its refresh.
        let w = world(2, &[1]).await;
        let author = w.sid(0);
        let own = w.us.aci_str();
        let wr = &w;
        let theirs = |i: usize| async move {
            let store = wr.us.server.remotes.borrow()[&wr.sid(i)]
                .dev(1)
                .store
                .clone();
            crate::receive::list_messages(&store, &wr.conv)
                .await
                .unwrap()
        };
        let orig = super::original(&w.conv, &author, T0 - 50);
        super::put_original(&w.us.store, &orig).await;
        let compose = Compose {
            quote: crate::receive::reply_quote(&orig),
            ranges: vec![],
        };
        w.gs.keys_denied.borrow_mut().insert(w.sid(1));
        let out = w
            .sender
            .send_text_composed(&w.conv, "first try", &compose, T0 + 10)
            .await
            .unwrap();
        assert_eq!(out.message.not_delivered.len(), 1);
        w.gs.keys_denied.borrow_mut().clear();
        *w.refresh.wipe.borrow_mut() = Some(orig.id.clone());
        w.retry(&out.message.id, T0 + 60_000).await.unwrap();
        w.read(1, 1).await;
        let got = theirs(1).await;
        let r = got.iter().find(|m| m.body == "first try").unwrap();
        let q = r.quote.clone().unwrap();
        assert!(q.text.is_empty() && q.attachments.is_empty() && q.ranges.is_empty());
        let syncs = w.syncs();
        let sent = {
            let remotes = w.us.server.remotes.borrow();
            sent_of(
                &open(&w.us, &remotes[&own], 1, syncs.last().unwrap())
                    .await
                    .1,
            )
        };
        super::assert_quote_wiped(&sent.message.unwrap(), &author, T0 - 50);
        assert_eq!(
            w.stored(&out.message.id).await.quote.unwrap().kind,
            QuoteKind::Removed
        );
    });
}

#[test]
fn the_sender_certificate_is_fetched_before_the_aci_lock() {
    block_on(async {
        let w = world(2, &[1]).await;
        *w.us.server.cert_probe.borrow_mut() = Some(w.rx.clone());
        w.send("one", T0).await.unwrap();
        assert_eq!(w.us.server.cert_gets.get(), 1);
        assert!(
            !w.us.server.cert_under_aci.get(),
            "no fetch under the ACI lock"
        );
        // The stored certificate serves the next send, as before.
        w.send("two", T0 + 10).await.unwrap();
        assert_eq!(w.us.server.cert_gets.get(), 1);
        assert!(!w.us.server.cert_under_aci.get());
    });
}

#[test]
fn a_group_retry_whose_original_expired_or_rotted_stores_what_went_out() {
    use crate::model::QuoteKind;
    use crate::send::compose::Compose;
    for spoil in [Some(T0), None] {
        block_on(async {
            let w = world(2, &[1]).await;
            let author = w.sid(0);
            let own = w.us.aci_str();
            let orig = super::original(&w.conv, &author, T0 - 50);
            super::put_original(&w.us.store, &orig).await;
            let compose = Compose {
                quote: crate::receive::reply_quote(&orig),
                ranges: vec![],
            };
            w.gs.keys_denied.borrow_mut().insert(w.sid(1));
            let out = w
                .sender
                .send_text_composed(&w.conv, "first try", &compose, T0 - 10)
                .await
                .unwrap();
            assert_eq!(out.message.not_delivered.len(), 1);
            // The original runs out (server time T0) or rots before the retry.
            super::spoil_original(&w.us.store, &w.conv, &orig.id, spoil).await;
            w.gs.keys_denied.borrow_mut().clear();
            w.retry(&out.message.id, T0 + 60_000).await.unwrap();
            w.read(1, 1).await;
            let store = w.us.server.remotes.borrow()[&w.sid(1)].dev(1).store.clone();
            let got = crate::receive::list_messages(&store, &w.conv)
                .await
                .unwrap();
            let q = got
                .iter()
                .find(|m| m.body == "first try")
                .unwrap()
                .quote
                .clone()
                .unwrap();
            assert!(q.text.is_empty() && q.attachments.is_empty() && q.ranges.is_empty());
            let sent = {
                let remotes = w.us.server.remotes.borrow();
                sent_of(
                    &open(&w.us, &remotes[&own], 1, w.syncs().last().unwrap())
                        .await
                        .1,
                )
            };
            super::assert_quote_wiped(&sent.message.unwrap(), &author, T0 - 50);
            let q = w.stored(&out.message.id).await.quote.unwrap();
            assert_eq!(q.kind, QuoteKind::Removed, "stored as sent");
            assert!(q.text.is_empty() && q.attachments.is_empty() && q.ranges.is_empty());
            let by = crate::receive::read_quoted_by(&w.us.store, &orig.id)
                .await
                .unwrap();
            assert!(by.ids.is_empty());
        });
    }
}

/// Queued reactions, edits and deletes to a group (signal-facts 6.4-6.6):
/// sender key fan-out to every member, decrypted and applied by each
/// member's receive code; retries reach only who is still owed.
mod actions {
    use super::*;
    use crate::send::action::ActionSent;
    use crate::send::queue::{ActionEntry, ActionKind};

    const THUMBS: &str = "\u{1F44D}";

    fn entry(w: &World, ts: u64, kind: ActionKind) -> ActionEntry {
        ActionEntry {
            conv: w.conv.clone(),
            ts,
            kind,
            created_ms: ts,
            attempts: 0,
            due_ms: 0,
            pending: None,
            reached: false,
            sync_owed: false,
            delivered: vec![],
            synced: false,
        }
    }

    impl World {
        /// Every event a fresh receiver on device `device` of member `i`
        /// gets from all accepted deliveries, in order.
        async fn read_events(&self, i: usize, device: u32) -> Vec<Event> {
            let sid = self.sid(i);
            let remotes = self.us.server.remotes.borrow();
            let d = remotes[&sid].dev(device);
            // The member knows the group (a reaction needs its members).
            put_state(&d.store, self.master_key, self.state(&self.others)).await;
            let rx = Receiver::new(
                d.store.clone(),
                self.others[i],
                device,
                d.stores.clone(),
                None,
            )
            .unwrap()
            .with_trust_roots(vec![self.us.root.as_ref().unwrap().public_key]);
            let mut out = vec![];
            for delivery in self.gs.log.borrow().iter() {
                let (content, ts) = match delivery {
                    Delivery::Skdm(put) if put.sid == sid => {
                        let msgs = put.body["messages"].as_array().unwrap();
                        let Some(m) = msgs.iter().find(|m| m["destinationDeviceId"] == device)
                        else {
                            continue;
                        };
                        (
                            STANDARD.decode(m["content"].as_str().unwrap()).unwrap(),
                            put.body["timestamp"].as_u64().unwrap(),
                        )
                    }
                    Delivery::Multi(body, ts) => {
                        let parsed = SealedSenderV2SentMessage::parse(body).unwrap();
                        let Some(r) = parsed.recipients.get(&ServiceId::from(self.others[i]))
                        else {
                            continue;
                        };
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
                out.extend(rx.handle(&env, T0 + 5).await.unwrap());
            }
            out
        }
    }

    fn updates(events: &[Event]) -> Vec<crate::model::MessageView> {
        events
            .iter()
            .filter_map(|e| match e {
                Event::MessageUpdated { message } => Some(message.clone()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn group_sends_use_sender_keys() {
        block_on(async {
            let w = world(2, &[1]).await;
            let out = w.send("hello", T0).await.unwrap();
            let id = out.message.id.clone();
            let multis = w.multi().len();
            let r = entry(
                &w,
                T0 + 10,
                ActionKind::Reaction {
                    target: id.clone(),
                    target_ts: out.ts,
                    emoji: THUMBS.into(),
                    remove: false,
                    prev: None,
                },
            );
            let sent = w.sender.send_action(&r, T0 + 10).await.unwrap();
            assert!(
                matches!(sent, ActionSent::Sent { ref not_delivered, delivered_any: true, sync: Some(true), .. } if not_delivered.is_empty())
            );
            // The edit, applied locally first (the stored message is the
            // edited one), then the delete.
            let mut m = w.stored(&id).await;
            m.revisions = vec![crate::model::Revision {
                ts: m.ts,
                body: m.body.clone(),
                attachments: vec![],
                ranges: vec![],
            }];
            m.body = "hello!".into();
            m.edited_at = Some(T0 + 20);
            crate::receive::put_message(&w.us.store, &m).await.unwrap();
            let e = entry(&w, T0 + 20, ActionKind::Edit { target: id.clone() });
            w.sender.send_action(&e, T0 + 20).await.unwrap();
            let d = entry(
                &w,
                T0 + 30,
                ActionKind::Delete {
                    target: id.clone(),
                    target_ts: out.ts,
                },
            );
            w.sender.send_action(&d, T0 + 30).await.unwrap();
            // One multi-recipient (sender key) send each, to both members.
            let m = w.multi()[multis..].to_vec();
            assert_eq!(m.len(), 3);
            for (send, ts) in m.iter().zip([T0 + 10, T0 + 20, T0 + 30]) {
                assert_eq!(want_acis(&send.recipients), want_acis(&w.others));
                assert!(send.token_ok);
                assert!(send.path.contains(&format!("ts={ts}&")));
            }
            w.assert_never_identified_to_members();
            // Each member's receive code applies all three to our message.
            for i in 0..2 {
                let ev = w.read_events(i, 1).await;
                let up = updates(&ev);
                assert_eq!(up.len(), 3, "member {i}: {up:?}");
                let chips = &up[0].reactions.as_ref().expect("reaction").chips;
                assert_eq!(chips[0].emoji, THUMBS);
                assert_eq!((up[1].body.as_str(), up[1].edited), ("hello!", true));
                assert!(up[2].deleted && up[2].body.is_empty());
            }
            // Our phone gets a transcript of each, with the group context.
            let syncs = w.syncs();
            let own = w.us.aci_str();
            let remotes = w.us.server.remotes.borrow();
            let mut last = None;
            for p in &syncs[syncs.len() - 3..] {
                last = Some(sent_of(&open(&w.us, &remotes[&own], 1, p).await.1));
            }
            let sent = last.unwrap();
            assert_eq!(sent.timestamp, Some(T0 + 30));
            assert_eq!(sent.destination_service_id, None);
            let dm = sent.message.unwrap();
            assert_eq!(
                dm.group_v2.unwrap().master_key.as_deref(),
                Some(&w.master_key[..])
            );
            assert_eq!(dm.delete.unwrap().target_sent_timestamp, Some(out.ts));
            assert_eq!(sent.unidentified_status.len(), 2);
        });
    }

    #[test]
    fn a_sync_owed_group_entry_sends_only_the_transcript() {
        // I1: every member has it (`pending` empty); our devices are owed
        // the transcript, which goes alone, as a full one (not a recipient
        // update: they never got the first).
        block_on(async {
            let w = world(2, &[1]).await;
            let out = w.send("hello", T0).await.unwrap();
            let mut e = entry(
                &w,
                T0 + 10,
                ActionKind::Delete {
                    target: out.message.id.clone(),
                    target_ts: out.ts,
                },
            );
            e.attempts = 1;
            e.reached = true;
            e.sync_owed = true;
            e.pending = Some(vec![]);
            let multis = w.multi().len();
            let syncs = w.syncs().len();
            let r = w.sender.send_action(&e, T0 + 20).await.unwrap();
            assert!(
                matches!(r, ActionSent::Sent { ref not_delivered, delivered_any: false, sync: Some(true), .. } if not_delivered.is_empty()),
                "{r:?}"
            );
            assert_eq!(w.multi().len(), multis, "nothing to the members");
            let all = w.syncs();
            assert_eq!(all.len(), syncs + 1);
            let own = w.us.aci_str();
            let remotes = w.us.server.remotes.borrow();
            let sent = sent_of(&open(&w.us, &remotes[&own], 1, &all[syncs]).await.1);
            assert_eq!(sent.timestamp, Some(T0 + 10));
            assert_eq!(sent.is_recipient_update, None);
            assert_eq!(
                sent.message.unwrap().delete.unwrap().target_sent_timestamp,
                Some(out.ts)
            );
            drop(remotes);
            // Not owed: an empty `pending` is done, nothing sent.
            e.sync_owed = false;
            let r = w.sender.send_action(&e, T0 + 30).await.unwrap();
            assert!(matches!(r, ActionSent::Sent { sync: None, .. }), "{r:?}");
            assert_eq!(w.syncs().len(), syncs + 1);
        });
    }

    /// Our own transcript of `put` (to our device 1).
    async fn transcript_of(w: &World, put: &Put) -> sp::sync_message::Sent {
        let own = w.us.aci_str();
        let remotes = w.us.server.remotes.borrow();
        sent_of(&open(&w.us, &remotes[&own], 1, put).await.1)
    }

    fn listed(sent: &sp::sync_message::Sent) -> Vec<String> {
        let mut v: Vec<String> = sent
            .unidentified_status
            .iter()
            .map(|u| {
                assert_eq!(u.unidentified, Some(true));
                u.destination_service_id.clone().unwrap()
            })
            .collect();
        v.sort();
        v
    }

    /// One attempt of `e` as the queue makes it: send, then record it
    /// ([`ActionEntry::after_attempt`], as the client's reschedule does).
    async fn attempt(w: &World, e: &mut ActionEntry, now: u64) -> ActionSent {
        let r = w.sender.send_action(e, now).await.unwrap();
        if let ActionSent::Sent {
            not_delivered,
            delivered_any,
            delivered,
            sync,
        } = &r
        {
            e.after_attempt(now, *delivered_any, delivered, Some(not_delivered), *sync);
        }
        r
    }

    /// Task 2 (item 1): after a partial send whose transcript failed, the
    /// full transcript that goes once the last member has it lists every
    /// member reached so far (not only this attempt's), as Desktop's
    /// `sendSyncMessage` lists every recipient sent to so far.
    #[test]
    fn an_owed_full_transcript_lists_every_member_reached_so_far() {
        block_on(async {
            let w = world(3, &[1]).await;
            w.gs.keys_denied.borrow_mut().insert(w.sid(2));
            let out = w.send("hello", T0).await.unwrap();
            let mut e = entry(
                &w,
                T0 + 10,
                ActionKind::Delete {
                    target: out.message.id.clone(),
                    target_ts: out.ts,
                },
            );
            // Members 0 and 1 get it; our transcript fails.
            w.us.server.script(500, json!({}));
            let r = attempt(&w, &mut e, T0 + 10).await;
            assert!(
                matches!(
                    r,
                    ActionSent::Sent {
                        sync: Some(false),
                        ..
                    }
                ),
                "{r:?}"
            );
            assert!(e.sync_owed && !e.synced);
            // Member 2 now: the transcript goes, a full one, listing all.
            w.gs.keys_denied.borrow_mut().clear();
            let syncs = w.syncs().len();
            let r = attempt(&w, &mut e, T0 + 60_000).await;
            assert!(
                matches!(
                    r,
                    ActionSent::Sent {
                        sync: Some(true),
                        ..
                    }
                ),
                "{r:?}"
            );
            let all = w.syncs();
            assert_eq!(all.len(), syncs + 1);
            let sent = transcript_of(&w, &all[syncs]).await;
            assert_eq!(sent.is_recipient_update, None, "our devices never had one");
            let mut want: Vec<String> = (0..3).map(|i| w.sid(i)).collect();
            want.sort();
            assert_eq!(listed(&sent), want);
        });
    }

    /// Task 2 (item 1): a recipient update that fails is retried as a
    /// recipient update (our devices have the first transcript), alone once
    /// every member has it, listing every member reached so far.
    #[test]
    fn a_failed_recipient_update_is_retried_as_an_update() {
        block_on(async {
            let w = world(3, &[1]).await;
            w.gs.keys_denied.borrow_mut().insert(w.sid(2));
            let out = w.send("hello", T0).await.unwrap();
            let mut e = entry(
                &w,
                T0 + 10,
                ActionKind::Delete {
                    target: out.message.id.clone(),
                    target_ts: out.ts,
                },
            );
            let r = attempt(&w, &mut e, T0 + 10).await;
            assert!(
                matches!(
                    r,
                    ActionSent::Sent {
                        sync: Some(true),
                        ..
                    }
                ),
                "{r:?}"
            );
            assert!(e.synced && !e.sync_owed);
            // Member 2 gets it; the recipient update fails.
            w.gs.keys_denied.borrow_mut().clear();
            w.us.server.script(500, json!({}));
            let r = attempt(&w, &mut e, T0 + 60_000).await;
            assert!(
                matches!(
                    r,
                    ActionSent::Sent {
                        sync: Some(false),
                        ..
                    }
                ),
                "{r:?}"
            );
            assert!(e.sync_owed && e.synced);
            assert_eq!(e.pending.as_deref(), Some(&[][..]));
            // The retry: the update alone, nothing to the members.
            let (multis, syncs) = (w.multi().len(), w.syncs().len());
            let r = attempt(&w, &mut e, T0 + 120_000).await;
            assert!(
                matches!(
                    r,
                    ActionSent::Sent {
                        sync: Some(true),
                        ..
                    }
                ),
                "{r:?}"
            );
            assert_eq!(w.multi().len(), multis, "nothing to the members");
            let all = w.syncs();
            assert_eq!(all.len(), syncs + 1);
            let sent = transcript_of(&w, &all[syncs]).await;
            assert_eq!(sent.is_recipient_update, Some(true), "retried as an update");
            assert_eq!(sent.timestamp, Some(T0 + 10));
            let mut want: Vec<String> = (0..3).map(|i| w.sid(i)).collect();
            want.sort();
            assert_eq!(listed(&sent), want);
            assert!(!e.sync_owed);
        });
    }

    #[test]
    fn a_group_action_retry_reaches_only_who_is_owed() {
        block_on(async {
            let w = world(3, &[1]).await;
            // Member 2 cannot be reached (no session, its keys refused).
            w.gs.keys_denied.borrow_mut().insert(w.sid(2));
            let out = w.send("hello", T0).await.unwrap();
            let mut e = entry(
                &w,
                T0 + 10,
                ActionKind::Delete {
                    target: out.message.id.clone(),
                    target_ts: out.ts,
                },
            );
            let r = w.sender.send_action(&e, T0 + 10).await.unwrap();
            assert!(
                matches!(r, ActionSent::Sent { ref not_delivered, delivered_any: true, .. } if *not_delivered == vec![w.others[2]])
            );
            let multis = w.multi().len();
            let singles = w.skdm_puts().len();
            // Retry as the queue does: only member 2, same timestamp.
            e.attempts = 1;
            e.reached = true;
            e.pending = Some(vec![uuid::Uuid::from(w.others[2]).into_bytes()]);
            w.gs.keys_denied.borrow_mut().clear();
            let r = w.sender.send_action(&e, T0 + 60_000).await.unwrap();
            assert!(
                matches!(r, ActionSent::Sent { ref not_delivered, .. } if not_delivered.is_empty())
            );
            let multi = w.multi()[multis..].to_vec();
            let singles: Vec<Put> = w.skdm_puts()[singles..]
                .iter()
                .filter(|p| p.status == 200)
                .cloned()
                .collect();
            for m in &multi {
                assert_eq!(want_acis(&m.recipients), want_acis(&w.others[2..]));
                assert!(m.path.contains(&format!("ts={}&", T0 + 10)));
            }
            for p in &singles {
                assert_eq!(p.sid, w.sid(2), "only member 2");
            }
            assert!(!multi.is_empty() || !singles.is_empty(), "sent to member 2");
            let ev = w.read_events(2, 1).await;
            let up = updates(&ev);
            assert_eq!(up.len(), 0, "member 2 never had the text: {up:?}");
            assert!(
                w.read_events(0, 1)
                    .await
                    .iter()
                    .any(|e| matches!(e, Event::MessageUpdated { message } if message.deleted))
            );
            // A pending member who left is dropped: nothing to send.
            let mut gone = e.clone();
            gone.ts = T0 + 11;
            gone.pending = Some(vec![[0x77; 16]]);
            let before = (w.multi().len(), w.skdm_puts().len());
            let r = w.sender.send_action(&gone, T0 + 61_000).await.unwrap();
            assert!(
                matches!(r, ActionSent::Sent { ref not_delivered, .. } if not_delivered.is_empty())
            );
            assert_eq!((w.multi().len(), w.skdm_puts().len()), before);
        });
    }

    #[test]
    fn a_group_retry_of_a_message_deleted_meanwhile_sends_nothing() {
        block_on(async {
            let w = world(2, &[1]).await;
            w.gs.keys_denied.borrow_mut().insert(w.sid(1));
            let out = w.send("secret", T0).await.unwrap();
            assert_eq!(out.not_delivered, vec![w.others[1]]);
            w.gs.keys_denied.borrow_mut().clear();
            // Deleted for everyone while the retry waits for the refresh
            // (before its ACI lock).
            *w.refresh.wipe.borrow_mut() = Some(out.message.id.clone());
            let before = (w.multi().len(), w.skdm_puts().len(), w.syncs().len());
            let e = w.retry(&out.message.id, T0 + 1000).await.unwrap_err();
            assert_eq!(perr_text(&e), "nothing to retry");
            assert_eq!(
                (w.multi().len(), w.skdm_puts().len(), w.syncs().len()),
                before,
                "nothing went out"
            );
            assert!(w.read(1, 1).await.is_empty(), "member 1 never got it");
            let stored = w.stored(&out.message.id).await;
            assert!(stored.deleted && stored.body.is_empty());
        });
    }

    #[test]
    fn announcement_only_groups_take_actions_of_non_admins() {
        block_on(async {
            let w = world(2, &[1]).await;
            let out = w.send("hello", T0).await.unwrap();
            let mut s = w.state(&w.others.clone());
            s.announcements_only = true;
            s.our_status = MembershipStatus::Member { admin: false };
            w.store_state(s).await;
            // A text is refused (C3), as Desktop's `canReply`.
            let e = w.send("not allowed", T0 + 5).await.unwrap_err();
            assert_eq!(perr_text(&e), "admins only");
            for (ts, kind) in [
                (
                    T0 + 10,
                    ActionKind::Reaction {
                        target: out.message.id.clone(),
                        target_ts: out.ts,
                        emoji: THUMBS.into(),
                        remove: false,
                        prev: None,
                    },
                ),
                (
                    T0 + 20,
                    ActionKind::Delete {
                        target: out.message.id.clone(),
                        target_ts: out.ts,
                    },
                ),
            ] {
                let r = w
                    .sender
                    .send_action(&entry(&w, ts, kind), ts)
                    .await
                    .unwrap();
                assert!(
                    matches!(r, ActionSent::Sent { ref not_delivered, .. } if not_delivered.is_empty())
                );
            }
        });
    }

    #[test]
    fn a_superseded_edit_goes_with_its_own_ranges() {
        use crate::model::BodyRange;
        block_on(async {
            let w = world(2, &[1]).await;
            let out = w.send("plain", T0).await.unwrap();
            let id = out.message.id.clone();
            // Edits A (with a mention) and B applied locally; A failed and
            // is retried after B.
            let mention = BodyRange::Mention {
                start: 3,
                length: 1,
                aci: w.sid(0),
            };
            let mut m = w.stored(&id).await;
            m.revisions = vec![
                crate::model::Revision {
                    ts: m.ts,
                    body: "plain".into(),
                    attachments: vec![],
                    ranges: vec![],
                },
                crate::model::Revision {
                    ts: T0 + 10,
                    body: "hi \u{FFFC}".into(),
                    attachments: vec![],
                    ranges: vec![mention],
                },
            ];
            m.body = "bye".into();
            m.edited_at = Some(T0 + 20);
            crate::receive::put_message(&w.us.store, &m).await.unwrap();
            let mut a = entry(&w, T0 + 10, ActionKind::Edit { target: id.clone() });
            a.attempts = 1;
            w.sender.send_action(&a, T0 + 30).await.unwrap();
            let own = w.us.aci_str();
            let remotes = w.us.server.remotes.borrow();
            let sent = sent_of(
                &open(&w.us, &remotes[&own], 1, w.syncs().last().unwrap())
                    .await
                    .1,
            );
            let em = sent.edit_message.unwrap();
            assert_eq!(em.target_sent_timestamp, Some(m.ts));
            let dm = em.data_message.unwrap();
            assert_eq!(dm.body.as_deref(), Some("hi \u{FFFC}"));
            assert_eq!(dm.body_ranges.len(), 1, "A's mention");
            assert_eq!(
                dm.body_ranges[0].associated_value,
                Some(sp::body_range::AssociatedValue::MentionAciBinary(
                    uuid::Uuid::from(w.others[0]).as_bytes().to_vec()
                ))
            );
            assert_eq!(dm.required_protocol_version, Some(6));
        });
    }

    /// Minor 5: a group resend whose record's disappearing timer ran out
    /// during the refresh (after the caller read it, before the ACI lock)
    /// is never sent: `nothing to retry`, for the upload's resend of its
    /// pending record and for a text retry to who did not get it.
    #[test]
    fn a_group_resend_of_a_message_expired_meanwhile_sends_nothing() {
        block_on(async {
            let w = world(2, &[1]).await;
            let mut pending = super::super::original(&w.conv, &w.us.aci_str(), T0 - 300);
            pending.outgoing = true;
            pending.status = MessageStatus::Failed;
            super::super::put_original(&w.us.store, &pending).await;
            *w.refresh.expire.borrow_mut() = Some(pending.id.clone());
            let before = (w.multi().len(), w.skdm_puts().len(), w.syncs().len());
            let r = w
                .sender
                .send_group_message(
                    &w.conv,
                    &pending.body,
                    pending.attachments.clone(),
                    &crate::send::compose::Compose::of(&pending),
                    T0,
                    Some(&pending),
                )
                .await;
            assert_eq!(perr_text(&r.unwrap_err().error), "nothing to retry");
            assert_eq!(
                (w.multi().len(), w.skdm_puts().len(), w.syncs().len()),
                before,
                "nothing went out"
            );
            // A text retry: member 1 did not get it; it expires during the
            // retry's refresh.
            w.gs.keys_denied.borrow_mut().insert(w.sid(1));
            let out = w.send("brief", T0 + 10).await.unwrap();
            assert_eq!(out.message.not_delivered.len(), 1);
            w.gs.keys_denied.borrow_mut().clear();
            *w.refresh.expire.borrow_mut() = Some(out.message.id.clone());
            let before = (w.multi().len(), w.skdm_puts().len(), w.syncs().len());
            let r = w.retry(&out.message.id, T0 + 20).await;
            assert!(
                matches!(&r, Err(CoreError::Protocol(m)) if m == "nothing to retry"),
                "{:?}",
                r.as_ref().map(|_| ())
            );
            assert_eq!(
                (w.multi().len(), w.skdm_puts().len(), w.syncs().len()),
                before,
                "nothing went out"
            );
        });
    }

    /// Final wave: swept (its record gone) after the caller read an
    /// expired copy: never sent.
    #[test]
    fn a_group_resend_of_a_message_swept_meanwhile_sends_nothing() {
        block_on(async {
            let w = world(2, &[1]).await;
            let mut pending = super::super::original(&w.conv, &w.us.aci_str(), T0 - 300);
            pending.outgoing = true;
            pending.status = MessageStatus::Failed;
            pending.expires_in_ms = Some(1_000);
            pending.expires_at = Some(T0 - 1);
            let before = (w.multi().len(), w.skdm_puts().len(), w.syncs().len());
            let r = w
                .sender
                .send_group_message(
                    &w.conv,
                    &pending.body,
                    pending.attachments.clone(),
                    &crate::send::compose::Compose::of(&pending),
                    T0,
                    Some(&pending),
                )
                .await;
            assert_eq!(perr_text(&r.unwrap_err().error), "nothing to retry");
            assert_eq!(
                (w.multi().len(), w.skdm_puts().len(), w.syncs().len()),
                before,
                "nothing went out"
            );
        });
    }

    #[test]
    fn a_group_resend_of_a_message_deleted_meanwhile_sends_nothing() {
        block_on(async {
            let w = world(2, &[1]).await;
            // A failed attachment message of ours whose upload just
            // finished; deleted during the refresh before the resend.
            let mut pending = super::super::original(&w.conv, &w.us.aci_str(), T0 - 300);
            pending.outgoing = true;
            pending.status = MessageStatus::Failed;
            super::super::put_original(&w.us.store, &pending).await;
            *w.refresh.wipe.borrow_mut() = Some(pending.id.clone());
            let before = (w.multi().len(), w.skdm_puts().len(), w.syncs().len());
            let r = w
                .sender
                .send_group_message(
                    &w.conv,
                    &pending.body,
                    pending.attachments.clone(),
                    &crate::send::compose::Compose::of(&pending),
                    T0,
                    Some(&pending),
                )
                .await;
            let f = r.unwrap_err();
            assert_eq!(perr_text(&f.error), "nothing to retry");
            assert_eq!(
                (w.multi().len(), w.skdm_puts().len(), w.syncs().len()),
                before,
                "nothing went out"
            );
            assert!(w.stored(&pending.id).await.deleted);
        });
    }

    #[test]
    fn a_delete_after_a_partly_delivered_edit_matches_everywhere() {
        block_on(async {
            let w = world(2, &[1]).await;
            let out = w.send("hello", T0).await.unwrap();
            let id = out.message.id.clone();
            // The edit, applied locally, reached member 0 only.
            let mut m = w.stored(&id).await;
            m.revisions = vec![crate::model::Revision {
                ts: m.ts,
                body: "hello".into(),
                attachments: vec![],
                ranges: vec![],
            }];
            m.body = "hello!".into();
            m.edited_at = Some(T0 + 10);
            crate::receive::put_message(&w.us.store, &m).await.unwrap();
            let mut e = entry(&w, T0 + 10, ActionKind::Edit { target: id.clone() });
            e.pending = Some(vec![uuid::Uuid::from(w.others[0]).into_bytes()]);
            e.attempts = 1;
            w.sender.send_action(&e, T0 + 10).await.unwrap();
            // The delete names the original's timestamp.
            let d = entry(
                &w,
                T0 + 20,
                ActionKind::Delete {
                    target: id.clone(),
                    target_ts: out.ts,
                },
            );
            w.sender.send_action(&d, T0 + 20).await.unwrap();
            // Member 0 (it has the edit) and member 1 (only the original)
            // both wipe it.
            for i in 0..2 {
                let up = updates(&w.read_events(i, 1).await);
                assert!(up.last().is_some_and(|v| v.deleted), "member {i}: {up:?}");
                assert_eq!(up.iter().any(|v| v.edited), i == 0, "member {i} edit");
            }
        });
    }

    #[test]
    fn a_group_send_records_whether_it_reached_anybody() {
        block_on(async {
            let w = world(3, &[1]).await;
            w.gs.keys_denied.borrow_mut().insert(w.sid(2));
            let out = w.send("partial", T0).await.unwrap();
            assert_eq!(w.stored(&out.message.id).await.delivered_some, Some(true));
            for i in 0..3 {
                w.gs.keys_denied.borrow_mut().insert(w.sid(i));
            }
            // Members 0 and 1 have sessions now: deny the payload instead.
            w.gs.multi_script
                .borrow_mut()
                .push_back((500, String::new()));
            let e = w.send("nobody", T0 + 10).await.unwrap_err();
            assert!(matches!(e, CoreError::Network(_)), "{e:?}");
            let lost = stored_messages(&w)
                .await
                .into_iter()
                .find(|m| m.status == MessageStatus::Failed)
                .unwrap();
            assert_eq!(lost.delivered_some, Some(false));
        });
    }
}

/// Sending in a pinned group that has no conversation yet (its
/// placeholder, signal-facts §7.8) works as for any known group: the send
/// stores the conversation, which is reported still pinned.
#[test]
fn send_in_pinned_group_placeholder_stores_it_pinned() {
    block_on(async {
        let w = world(2, &[1]).await;
        assert!(
            crate::receive::get_conversation(&w.us.store, &w.conv)
                .await
                .unwrap()
                .is_none(),
            "a placeholder: no conversation yet"
        );
        crate::storage_service::pinned::store_pinned(&w.us.store, std::slice::from_ref(&w.conv))
            .await
            .unwrap();
        let out = w.send("hello group", T0).await.unwrap();
        assert!(out.not_delivered.is_empty());
        let convs: Vec<&crate::model::Conversation> = out
            .events
            .iter()
            .filter_map(|e| match e {
                Event::ConversationUpdated { conversation } => Some(conversation),
                _ => None,
            })
            .collect();
        assert_eq!(convs.len(), 1, "{convs:?}");
        assert_eq!(convs[0].id, w.conv);
        assert_eq!(convs[0].pinned, Some(0));
        assert_eq!(convs[0].hidden, None);
        let stored = crate::receive::get_conversation(&w.us.store, &w.conv)
            .await
            .unwrap()
            .expect("stored by the send");
        assert_eq!(stored.pinned, None, "the pin is never stored");
        assert_eq!(w.read(0, 1).await, vec!["hello group".to_owned()]);
    });
}
