// SPDX-License-Identifier: AGPL-3.0-only

//! Typing sends ([`Sender::send_typing`], signal-facts §11.2): online-only,
//! not urgent, sealed when possible, to direct chats and through the group
//! fan-out on stored state only. Nothing is stored, no transcript goes to
//! our devices, and a skipped send makes no request at all.

use super::group_tests::{Delivery, World, world};
use super::*;
use crate::groups::state::MembershipStatus;
use crate::model::{Conversation, ConversationKind};
use libsignal_protocol::{
    ContentHint, SealedSenderV2SentMessage, SenderKeyDistributionMessage, group_decrypt,
    process_sender_key_distribution_message, sealed_sender_decrypt_to_usmc,
};
use sp::typing_message::Action;

/// Store a direct chat `id`.
async fn put_direct(store: &EncryptedStore<MemoryBackend>, id: &str) {
    crate::receive::put_conversation(
        store,
        &Conversation {
            id: id.to_owned(),
            kind: ConversationKind::Direct,
            title: "Bob".into(),
            last_ts: 0,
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

/// Sealed-capable us, the setting on, our phone, and Bob (devices 1 and
/// 3, profile key known) with a stored chat.
async fn typing_us() -> (Us, String) {
    let us = sealed_us().await;
    us.sender.receiver.set_typing_enabled(true).await;
    with_phone(&us).await;
    let bob = bob_name();
    add_bob(&us, &bob, &[1, 3], Some(BOB_PROFILE_KEY)).await;
    put_direct(&us.store, &bob).await;
    (us, bob)
}

/// The `TypingMessage` of `c`, which must carry nothing else.
fn typing_of(c: &sp::Content) -> sp::TypingMessage {
    let Some(sp::content::Content::TypingMessage(tm)) = &c.content else {
        panic!("not a typing message");
    };
    let only = sp::Content {
        content: Some(sp::content::Content::TypingMessage(tm.clone())),
        ..Default::default()
    };
    assert_eq!(c, &only, "only a typing message");
    tm.clone()
}

/// The content hint of the sealed message for `device` in `put` (the
/// sealed layer only; the session message inside is not opened).
async fn sealed_hint(remote: &Remote, device: u32, put: &Put) -> ContentHint {
    let m = put.body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["destinationDeviceId"] == device)
        .unwrap();
    assert_eq!(m["type"], 6, "sealed");
    let bytes = STANDARD.decode(m["content"].as_str().unwrap()).unwrap();
    sealed_sender_decrypt_to_usmc(&bytes, &remote.dev(device).stores)
        .await
        .unwrap()
        .content_hint()
        .unwrap()
}

/// Every request either socket saw (PUTs and GETs).
fn request_count(us: &Us) -> usize {
    us.server.puts.borrow().len()
        + us.server.gets.borrow().len()
        + us.server.unauth_reqs.borrow().len()
        + us.server.cert_gets.get()
}

/// The raw keys in our vault (a new record of any kind adds one).
fn vault_keys(us: &Us) -> Vec<Vec<u8>> {
    us.store
        .backend_for_test()
        .raw_entries()
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

#[test]
fn typing_direct_is_online_not_urgent_and_sealed() {
    block_on(async {
        let (us, bob) = typing_us().await;
        let conv_before = crate::receive::get_conversation(&us.store, &bob)
            .await
            .unwrap();
        let sent = us.sender.send_typing(&bob, true, T0).await.unwrap();
        assert!(sent);

        let puts = us.server.unauth_puts.borrow().clone();
        assert_eq!(puts.len(), 1);
        let p = &puts[0];
        assert_eq!((p.sid.as_str(), p.status), (bob.as_str(), 200));
        assert!(p.headers.contains(&bob_access_header()), "sealed");
        assert_eq!(p.body["online"], json!(true));
        assert_eq!(p.body["urgent"], json!(false));
        assert_eq!(devices_of(p), vec![1, 3]);
        let remotes = us.server.remotes.borrow();
        // Desktop's typing hint (conv L1553, L1566): no delivery issue
        // shows when it fails to decrypt.
        for d in [1, 3] {
            assert_eq!(
                sealed_hint(&remotes[&bob], d, p).await,
                ContentHint::Implicit
            );
        }
        let (sender, _, c) = open_sealed(&us, &remotes[&bob], 1, p).await;
        assert_eq!(sender, us.aci_str());
        let tm = typing_of(&c);
        assert_eq!(tm.action, Some(Action::Started as i32));
        assert_eq!(tm.timestamp, p.body["timestamp"].as_u64());
        assert_eq!(tm.group_id, None);

        // No transcript to our own devices; nothing stored.
        assert!(auth_puts_to(&us, &us.aci_str()).is_empty());
        assert!(auth_puts_to(&us, &bob).is_empty());
        assert!(
            crate::receive::list_messages(&us.store, &bob)
                .await
                .unwrap()
                .is_empty()
        );
        let conv_after = crate::receive::get_conversation(&us.store, &bob)
            .await
            .unwrap();
        assert_eq!(conv_after, conv_before);
    });
}

#[test]
fn typing_direct_falls_back_to_identified() {
    block_on(async {
        let (us, bob) = typing_us().await;
        // No sender certificate: the identified send.
        *us.server.cert.borrow_mut() = None;
        assert!(us.sender.send_typing(&bob, true, T0).await.unwrap());
        assert!(us.server.unauth_reqs.borrow().iter().all(|r| r.0 != "PUT"));
        let to_bob = auth_puts_to(&us, &bob);
        assert_eq!(to_bob.len(), 1);
        assert_eq!(to_bob[0].headers, vec!["content-type:application/json"]);
        assert_eq!(to_bob[0].body["online"], json!(true));
        assert_eq!(to_bob[0].body["urgent"], json!(false));
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &to_bob[0]).await;
        assert_eq!(typing_of(&c).action, Some(Action::Started as i32));
        assert!(auth_puts_to(&us, &us.aci_str()).is_empty(), "no transcript");
    });
}

#[test]
fn normal_sends_stay_offline_urgent() {
    block_on(async {
        let (us, bob) = typing_us().await;
        us.sender.send_typing(&bob, true, T0).await.unwrap();
        us.sender.send_text(&bob, "hi", T0 + 1).await.unwrap();
        let puts = us.server.unauth_puts.borrow().clone();
        assert_eq!(puts.len(), 2);
        assert_eq!(puts[1].body["online"], json!(false));
        assert_eq!(puts[1].body["urgent"], json!(true));
        let remotes = us.server.remotes.borrow();
        assert_eq!(
            sealed_hint(&remotes[&bob], 1, &puts[0]).await,
            ContentHint::Implicit
        );
        assert_eq!(
            sealed_hint(&remotes[&bob], 1, &puts[1]).await,
            ContentHint::Default,
            "the text after it"
        );
        // The transcript too.
        let own = auth_puts_to(&us, &us.aci_str());
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].body["online"], json!(false));
        assert_eq!(own[0].body["urgent"], json!(true));
    });
}

#[test]
fn typing_to_note_to_self_is_never_sent() {
    block_on(async {
        let (us, _) = typing_us().await;
        let me = us.aci_str();
        put_direct(&us.store, &me).await;
        let before = request_count(&us);
        for started in [true, false] {
            assert!(!us.sender.send_typing(&me, started, T0).await.unwrap());
        }
        assert_eq!(request_count(&us), before);
    });
}

#[test]
fn typing_to_blocked_contact_is_not_sent() {
    block_on(async {
        let (us, bob) = typing_us().await;
        let mut b = crate::accept::Blocked::default();
        b.block_aci(Aci::parse_from_service_id_string(&bob).unwrap(), None);
        crate::accept::store_blocked(&us.store, &b).await.unwrap();
        for started in [true, false] {
            assert!(!us.sender.send_typing(&bob, started, T0).await.unwrap());
        }
        assert!(us.server.unauth_puts.borrow().is_empty());
        assert!(us.server.puts.borrow().is_empty());
    });
}

#[test]
fn typing_to_unknown_chat_is_not_sent() {
    block_on(async {
        let (us, _) = typing_us().await;
        let before = request_count(&us);
        // A contact without a stored chat, a group we do not know, and
        // ids that are neither.
        let stranger = bob_name();
        add_bob(&us, &stranger, &[1], Some(BOB_PROFILE_KEY)).await;
        let unknown_group = crate::receive::group_conversation_id(&[7u8; 32]);
        for id in [stranger.as_str(), unknown_group.as_str(), "", "nonsense"] {
            assert!(!us.sender.send_typing(id, true, T0).await.unwrap(), "{id}");
        }
        assert_eq!(request_count(&us), before);
    });
}

#[test]
fn typing_started_when_setting_off_is_not_sent() {
    block_on(async {
        let (us, bob) = typing_us().await;
        us.sender.receiver.set_typing_enabled(false).await;
        let before = request_count(&us);
        assert!(!us.sender.send_typing(&bob, true, T0).await.unwrap());
        assert_eq!(request_count(&us), before);
    });
}

#[test]
fn typing_stopped_goes_with_the_setting_off() {
    block_on(async {
        let (us, bob) = typing_us().await;
        us.sender.receiver.set_typing_enabled(false).await;
        assert!(us.sender.send_typing(&bob, false, T0).await.unwrap());
        let puts = us.server.unauth_puts.borrow().clone();
        assert_eq!(puts.len(), 1);
        let remotes = us.server.remotes.borrow();
        let (_, _, c) = open_sealed(&us, &remotes[&bob], 1, &puts[0]).await;
        assert_eq!(typing_of(&c).action, Some(Action::Stopped as i32));
    });
}

#[test]
fn typing_send_failure_stores_nothing() {
    block_on(async {
        // Identified (no unauthenticated chat): every failure is the PUT's.
        let us = us().await;
        us.sender.receiver.set_typing_enabled(true).await;
        let bob = bob_name();
        us.server.add(&bob, Remote::new(&[1]).await);
        put_direct(&us.store, &bob).await;
        // A first send sets up the session (its records exist from now on).
        assert!(us.sender.send_typing(&bob, true, T0).await.unwrap());
        let keys = vault_keys(&us);
        for (i, status) in [500u16, 401, 428].into_iter().enumerate() {
            us.server.script(status, json!({}));
            let at = T0 + 10 * (i as u64 + 1);
            let e = us.sender.send_typing(&bob, true, at).await.unwrap_err();
            assert!(matches!(e, CoreError::Network(_)), "{status}: {e:?}");
            assert_eq!(vault_keys(&us), keys, "{status}: a new record");
        }
        assert!(
            crate::receive::list_messages(&us.store, &bob)
                .await
                .unwrap()
                .is_empty()
        );
        // The session goes on: the next one is sent.
        assert!(us.sender.send_typing(&bob, true, T0 + 100).await.unwrap());
        assert_eq!(auth_puts_to(&us, &bob).last().unwrap().status, 200);
    });
}

// ---- Groups ----

/// Turn the setting on for `w`'s sender.
async fn typing_world(n: usize) -> World {
    let w = unaccepted_world(n).await;
    accept_chat(&w.us.store, &w.conv).await;
    w
}

/// [`typing_world`] whose group is still a message request (empty, no
/// profile sharing, nobody trusted added us).
async fn unaccepted_world(n: usize) -> World {
    let w = world(n, &[1]).await;
    w.rx.set_typing_enabled(true).await;
    // The group's chat, with no message yet.
    put_direct(&w.us.store, &w.conv).await;
    let mut c = crate::receive::get_conversation(&w.us.store, &w.conv)
        .await
        .unwrap()
        .unwrap();
    c.kind = ConversationKind::Group;
    crate::receive::put_conversation(&w.us.store, &c)
        .await
        .unwrap();
    w
}

/// Accept chat `id` (a message request response, as from the phone).
async fn accept_chat(store: &EncryptedStore<MemoryBackend>, id: &str) {
    let a = crate::accept::Acceptance {
        response: Some(crate::accept::MrrType::Accept),
        ..Default::default()
    };
    crate::accept::put_acceptance(store, id, &a).await.unwrap();
}

/// Member `i`'s device 1 opens every delivery to it, in order (the
/// distribution messages first): the `Content`, `ts` and content hint of
/// each multi-recipient payload, checking its sealed group id.
async fn group_contents(w: &World, i: usize) -> Vec<(sp::Content, u64, ContentHint)> {
    let sid = w.sid(i);
    let remotes = w.us.server.remotes.borrow();
    let mut stores = remotes[&sid].dev(1).stores.clone();
    let sender = w.us.addr();
    let group_id = crate::receive::group_identifier(&w.master_key);
    let mut out = vec![];
    for delivery in w.gs.log.borrow().iter() {
        match delivery {
            Delivery::Skdm(p) if p.sid == sid => {
                let (_, _, c) = open_sealed(&w.us, &remotes[&sid], 1, p).await;
                let skdm = SenderKeyDistributionMessage::try_from(
                    &c.sender_key_distribution_message.unwrap()[..],
                )
                .unwrap();
                process_sender_key_distribution_message(&sender, &skdm, &mut stores)
                    .await
                    .unwrap();
            }
            Delivery::Multi(body, ts) => {
                let parsed = SealedSenderV2SentMessage::parse(body).unwrap();
                let Some(r) = parsed.recipients.get(&ServiceId::from(w.others[i])) else {
                    continue;
                };
                let bytes = parsed
                    .received_message_parts_for_recipient(r)
                    .as_ref()
                    .concat();
                let usmc = sealed_sender_decrypt_to_usmc(&bytes, &stores)
                    .await
                    .unwrap();
                assert_eq!(usmc.group_id().unwrap(), Some(&group_id[..]));
                let plain = group_decrypt(usmc.contents().unwrap(), &mut stores, &sender)
                    .await
                    .unwrap();
                let end = plain.iter().rposition(|b| *b != 0).unwrap();
                assert_eq!(plain[end], 0x80);
                out.push((
                    sp::Content::decode(&plain[..end]).unwrap(),
                    *ts,
                    usmc.content_hint().unwrap(),
                ));
            }
            Delivery::Skdm(_) => {}
        }
    }
    out
}

/// Every request the group world saw on both sockets.
fn group_requests(w: &World) -> usize {
    w.gs.reqs.borrow().len() + request_count(&w.us)
}

#[test]
fn typing_group_uses_multi_recipient_online() {
    block_on(async {
        let w = typing_world(2).await;
        assert!(w.sender.send_typing(&w.conv, true, T0).await.unwrap());
        let multi = w.multi();
        assert_eq!(multi.len(), 1);
        let ts = {
            let path = &multi[0].path;
            assert!(path.ends_with("&online=true&urgent=false"), "{path}");
            assert_eq!(multi[0].status, 200);
            path.split(['?', '&'])
                .find_map(|q| q.strip_prefix("ts="))
                .unwrap()
                .parse::<u64>()
                .unwrap()
        };
        for i in 0..2 {
            let got = group_contents(&w, i).await;
            assert_eq!(got.len(), 1, "member {i}");
            let tm = typing_of(&got[0].0);
            assert_eq!(tm.action, Some(Action::Started as i32));
            assert_eq!(tm.timestamp, Some(ts));
            let gid = crate::receive::group_identifier(&w.master_key);
            assert_eq!(tm.group_id.as_deref(), Some(&gid[..]));
            assert_eq!(got[0].2, ContentHint::Implicit, "member {i}");
        }
        // Stored state only: no refresh. No transcript, nothing stored.
        assert_eq!(w.refresh.calls.get(), 0);
        assert!(w.syncs().is_empty());
        assert!(
            crate::receive::list_messages(&w.us.store, &w.conv)
                .await
                .unwrap()
                .is_empty()
        );
    });
}

#[test]
fn typing_skdm_goes_online_false() {
    block_on(async {
        let w = typing_world(2).await;
        assert!(w.sender.send_typing(&w.conv, true, T0).await.unwrap());
        // Nobody held our sender key: each member got it first.
        let skdms = w.skdm_puts();
        assert_eq!(skdms.len(), 2);
        for p in &skdms {
            assert_eq!(p.status, 200);
            assert_eq!(p.body["online"], json!(false), "distribution message");
            assert_eq!(p.body["urgent"], json!(false));
            // The send's hint (Desktop `sendToGroupViaSenderKey` passes its
            // `contentHint` to the distribution message too).
            let remotes = w.us.server.remotes.borrow();
            assert_eq!(
                sealed_hint(&remotes[&p.sid], 1, p).await,
                ContentHint::Implicit
            );
        }
        let log = w.gs.log.borrow().clone();
        assert!(
            matches!(log.last(), Some(Delivery::Multi(..))),
            "then the payload"
        );
        assert!(w.multi()[0].path.ends_with("&online=true&urgent=false"));
        // A normal group text after it: as before.
        w.sender
            .send_group_text(&w.conv, "hi", T0 + 10)
            .await
            .unwrap();
        assert!(
            w.multi()
                .last()
                .unwrap()
                .path
                .ends_with("&online=false&urgent=true")
        );
        let hints: Vec<ContentHint> = group_contents(&w, 0)
            .await
            .into_iter()
            .map(|(_, _, h)| h)
            .collect();
        assert_eq!(hints, vec![ContentHint::Implicit, ContentHint::Default]);
    });
}

#[test]
fn typing_to_a_group_we_left_is_not_sent() {
    block_on(async {
        let w = typing_world(2).await;
        let mut s = w.state(&w.others);
        s.our_status = MembershipStatus::NotMember;
        w.store_state(s).await;
        let before = group_requests(&w);
        for started in [true, false] {
            assert!(!w.sender.send_typing(&w.conv, started, T0).await.unwrap());
        }
        assert_eq!(group_requests(&w), before);
        assert_eq!(w.refresh.calls.get(), 0);
    });
}

#[test]
fn typing_to_ended_group_is_not_sent() {
    block_on(async {
        let w = typing_world(2).await;
        let mut s = w.state(&w.others);
        s.terminated = true;
        w.store_state(s).await;
        let before = group_requests(&w);
        assert!(!w.sender.send_typing(&w.conv, true, T0).await.unwrap());
        assert_eq!(group_requests(&w), before);
        assert_eq!(w.refresh.calls.get(), 0);
    });
}

#[test]
fn typing_with_expired_endorsements_is_not_sent() {
    block_on(async {
        let w = typing_world(2).await;
        let mut s = w.state(&w.others);
        s.endorsements.as_mut().unwrap().expiration_secs = T0 / 1000;
        w.store_state(s).await;
        let before = group_requests(&w);
        assert!(!w.sender.send_typing(&w.conv, true, T0).await.unwrap());
        assert_eq!(group_requests(&w), before);
        assert_eq!(w.refresh.calls.get(), 0, "never refreshed for typing");
    });
}

#[test]
fn typing_to_blocked_group_is_not_sent() {
    block_on(async {
        let w = typing_world(2).await;
        let mut b = crate::accept::Blocked::default();
        b.block_group(crate::receive::group_identifier(&w.master_key), None);
        crate::accept::store_blocked(&w.us.store, &b).await.unwrap();
        let before = group_requests(&w);
        assert!(!w.sender.send_typing(&w.conv, true, T0).await.unwrap());
        assert_eq!(group_requests(&w), before);
    });
}

#[test]
fn typing_group_started_when_setting_off_is_not_sent() {
    block_on(async {
        let w = typing_world(2).await;
        w.rx.set_typing_enabled(false).await;
        let before = group_requests(&w);
        assert!(!w.sender.send_typing(&w.conv, true, T0).await.unwrap());
        assert_eq!(group_requests(&w), before);
        // A STOPPED still goes.
        assert!(w.sender.send_typing(&w.conv, false, T0 + 1).await.unwrap());
        let got = group_contents(&w, 0).await;
        assert_eq!(typing_of(&got[0].0).action, Some(Action::Stopped as i32));
    });
}

#[test]
fn typing_to_a_pinned_chat_without_a_record_is_sent() {
    block_on(async {
        let us = sealed_us().await;
        us.sender.receiver.set_typing_enabled(true).await;
        // A v4 UUID (pins hold valid ACIs only).
        let mut b = [0u8; 16];
        SystemRng.fill_bytes(&mut b);
        let carol = Aci::from(uuid::Builder::from_random_bytes(b).into_uuid()).service_id_string();
        add_bob(&us, &carol, &[1], Some(BOB_PROFILE_KEY)).await;
        // Pinned on the phone, no conversation stored yet: the core shows
        // its placeholder, so it is a chat we have.
        crate::storage_service::pinned::store_pinned(&us.store, std::slice::from_ref(&carol))
            .await
            .unwrap();
        assert!(us.sender.send_typing(&carol, true, T0).await.unwrap());
        assert_eq!(us.server.unauth_puts.borrow().len(), 1);
        assert!(
            crate::receive::get_conversation(&us.store, &carol)
                .await
                .unwrap()
                .is_none(),
            "still no record"
        );
    });
}

#[test]
fn typing_to_a_message_request_is_not_sent() {
    block_on(async {
        let (us, bob) = typing_us().await;
        // Bob wrote first; we never answered: a message request.
        let mut c = crate::receive::get_conversation(&us.store, &bob)
            .await
            .unwrap()
            .unwrap();
        c.last_ts = T0 - 1_000;
        crate::receive::put_conversation(&us.store, &c)
            .await
            .unwrap();
        let before = request_count(&us);
        for started in [true, false] {
            assert!(!us.sender.send_typing(&bob, started, T0).await.unwrap());
        }
        assert_eq!(request_count(&us), before);
        // Accepted: typing goes.
        accept_chat(&us.store, &bob).await;
        assert!(us.sender.send_typing(&bob, true, T0 + 1).await.unwrap());
        assert_eq!(us.server.unauth_puts.borrow().len(), 1);
    });
}

#[test]
fn typing_to_a_group_message_request_is_not_sent() {
    block_on(async {
        let w = unaccepted_world(2).await;
        let before = group_requests(&w);
        assert!(!w.sender.send_typing(&w.conv, true, T0).await.unwrap());
        assert_eq!(group_requests(&w), before);
        accept_chat(&w.us.store, &w.conv).await;
        assert!(w.sender.send_typing(&w.conv, true, T0 + 1).await.unwrap());
        assert_eq!(w.multi().len(), 1);
    });
}

#[test]
fn typing_to_a_group_invite_is_not_sent() {
    block_on(async {
        // Accepted or not, an invite (pending membership) gets no typing.
        let w = typing_world(2).await;
        let mut s = w.state(&w.others);
        s.our_status = MembershipStatus::Pending;
        w.store_state(s).await;
        let before = group_requests(&w);
        assert!(!w.sender.send_typing(&w.conv, true, T0).await.unwrap());
        assert_eq!(group_requests(&w), before);
    });
}

// ---- Fix round 3: acceptance and the group block asked under the ACI lock ----

/// Run `send` while another send holds the ACI lock; `meanwhile` runs
/// once `send` waits for the lock, then the lock is released.
async fn under_held_lock<T>(
    rx: &Receiver<MemoryBackend>,
    send: impl std::future::Future<Output = T>,
    meanwhile: impl std::future::Future<Output = ()>,
) -> T {
    let guard = rx.aci_lock().lock().await;
    let other = async move {
        meanwhile.await;
        drop(guard);
    };
    // `join` polls `send` first: it runs until it waits for the lock.
    futures::join!(send, other).0
}

#[test]
fn typing_unaccepted_while_waiting_for_the_lock_is_not_sent() {
    block_on(async {
        let (us, bob) = typing_us().await;
        let sent = under_held_lock(
            &us.sender.receiver,
            us.sender.send_typing(&bob, true, T0),
            async {
                // Bob's message arrives meanwhile: the empty chat becomes a
                // message request.
                let mut c = crate::receive::get_conversation(&us.store, &bob)
                    .await
                    .unwrap()
                    .unwrap();
                c.last_ts = T0 - 1_000;
                crate::receive::put_conversation(&us.store, &c)
                    .await
                    .unwrap();
            },
        )
        .await;
        assert!(!sent.unwrap());
        assert!(us.server.unauth_puts.borrow().is_empty());
        assert!(auth_puts_to(&us, &bob).is_empty());
    });
}

#[test]
fn group_typing_unaccepted_or_blocked_while_waiting_for_the_lock_is_not_sent() {
    block_on(async {
        let w = typing_world(2).await;
        let sent = under_held_lock(&w.rx, w.sender.send_typing(&w.conv, true, T0), async {
            crate::accept::put_acceptance(&w.us.store, &w.conv, &Default::default())
                .await
                .unwrap();
        })
        .await;
        assert!(!sent.unwrap(), "un-accepted meanwhile");
        assert!(w.multi().is_empty() && w.skdm_puts().is_empty());

        accept_chat(&w.us.store, &w.conv).await;
        let sent = under_held_lock(&w.rx, w.sender.send_typing(&w.conv, true, T0 + 1), async {
            let mut b = crate::accept::Blocked::default();
            b.block_group(crate::receive::group_identifier(&w.master_key), None);
            crate::accept::store_blocked(&w.us.store, &b).await.unwrap();
        })
        .await;
        assert!(!sent.unwrap(), "blocked meanwhile");
        assert!(w.multi().is_empty() && w.skdm_puts().is_empty());
    });
}
