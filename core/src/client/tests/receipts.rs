// SPDX-License-Identifier: AGPL-3.0-only

//! Read receipts through the client (signal-facts 6.7, 6.10): queued with
//! the read marks in one commit, only with the setting on, only for
//! incoming messages of others that this device turned from unread to
//! read, in accepted conversations, batched per sender (100 timestamps),
//! always 1:1 to the sender, sent by the vault-backed retry queue. The
//! configuration sync from our phone sets the setting.

use super::actions::{Chat, add_bob, connected, offline};
use super::compose::{msg, put_group_with, put_msg};
use super::*;
use crate::model::{ContactNames, ConversationKind, Message, MessageStatus};
use crate::send::queue::{ActionKind, MAX_RECEIPT_TIMESTAMPS};

impl Chat {
    /// Store `msgs` (incoming ones unread) in their conversation (`kind`)
    /// and count the unread ones in it, as the receive path does.
    fn unread(&mut self, kind: ConversationKind, msgs: &[Message]) {
        for m in msgs {
            put_msg(&mut self.pool, &self.client, m, kind);
        }
        let conv = msgs[0].conv_id.clone();
        let n = msgs
            .iter()
            .filter(|m| !m.outgoing && m.status == MessageStatus::Received)
            .count() as u32;
        let store = self.client.store().unwrap();
        self.pool.run_until(async {
            let mut c = crate::receive::get_conversation(&store, &conv)
                .await
                .unwrap()
                .unwrap();
            c.unread = n;
            crate::receive::put_conversation(&store, &c).await.unwrap();
            store.flush().await.unwrap();
        });
    }

    fn puts_to(&self, sid: &str) -> Vec<(Vec<String>, Vec<u8>)> {
        self.e
            .world
            .requests_to("PUT", &format!("/v1/messages/{sid}"))
    }

    /// The queued receipts: (conversation, sender, timestamps).
    fn receipts(&mut self) -> Vec<(String, Aci, Vec<u64>)> {
        self.queue()
            .entries
            .iter()
            .filter_map(|e| match &e.kind {
                ActionKind::Receipt { sender, timestamps } => Some((
                    e.conv.clone(),
                    Aci::from_uuid_bytes(*sender),
                    timestamps.clone(),
                )),
                _ => None,
            })
            .collect()
    }

    fn read(&mut self, conv: &str) {
        self.pool
            .run_until(self.client.mark_conversation_read(conv))
            .unwrap();
        self.pool.run_until_stalled();
    }

    fn set_receipts(&mut self, on: bool) {
        self.pool
            .run_until(self.client.set_read_receipts_for_test(on))
            .unwrap();
    }

    /// Connect with a push channel kept open (for envelopes from the
    /// phone).
    fn connect_with_push(&mut self) -> mpsc::UnboundedSender<WebSocketRequestMessage> {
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
}

fn aci(s: &str) -> Aci {
    Aci::parse_from_service_id_string(s).unwrap()
}

/// A `SyncMessage.Configuration` from our phone.
fn configuration(read_receipts: Option<bool>) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Configuration(
                sp::sync_message::Configuration {
                    read_receipts,
                    ..Default::default()
                },
            )),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn push_envelope(tx: &mpsc::UnboundedSender<WebSocketRequestMessage>, id: u64, bytes: Vec<u8>) {
    tx.unbounded_send(WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some("/api/v1/message".into()),
        body: Some(bytes),
        headers: vec![format!("X-Signal-Timestamp:{}", SERVER_NOW + id)],
        id: Some(id),
    })
    .unwrap();
}

#[test]
fn read_receipts_sent_when_setting_on() {
    let mut c = connected();
    let me = c.me();
    let bob = c.bob.clone();
    // We wrote in this chat: it is accepted (Desktop `hasSentMessages`).
    let ours = msg(&bob, &me, T0 - 3000, "mine", true);
    let a = msg(&bob, &bob, T0 - 2000, "a", false);
    let b = msg(&bob, &bob, T0 - 1000, "b", false);
    c.unread(ConversationKind::Direct, &[ours, a, b]);
    c.read(&bob);
    // One receipt with both timestamps, 1:1 to Bob, and nothing left.
    let puts = c.puts_to(&bob);
    assert_eq!(puts.len(), 1);
    let body: Value = serde_json::from_slice(&puts[0].1).unwrap();
    assert!(
        body["timestamp"].as_u64().unwrap() >= T0,
        "a fresh timestamp"
    );
    assert!(c.queue().entries.is_empty());
    // The read marks stay as they were.
    let a_stored = c.stored(&msg(&bob, &bob, T0 - 2000, "a", false));
    assert_eq!(a_stored.status, MessageStatus::Read);

    // One message read on its own (`mark_read`): its own receipt.
    let d = msg(&bob, &bob, T0 - 500, "d", false);
    c.unread(ConversationKind::Direct, std::slice::from_ref(&d));
    c.pool.run_until(c.client.mark_read(&d.id)).unwrap();
    c.pool.run_until_stalled();
    assert_eq!(c.puts_to(&bob).len(), 2);
    assert!(c.queue().entries.is_empty());

    // A system contact's chat is accepted too, without a message of ours.
    let carol = add_bob(&mut c.pool, &c.e);
    let store = c.client.store().unwrap();
    let mut names = ContactNames::default();
    names.system_given = Some("Carol".into());
    c.pool.run_until(async {
        crate::receive::put_contact(&store, &carol, &names)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    drop(store);
    c.unread(
        ConversationKind::Direct,
        &[msg(&carol, &carol, T0 - 400, "hi", false)],
    );
    c.read(&carol);
    assert_eq!(c.puts_to(&carol).len(), 1);
    c.pool.run_until(c.client.lock());
}

#[test]
fn no_receipts_when_setting_off() {
    // Off: the read marks go, no receipt is queued or sent.
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    c.set_receipts(false);
    c.unread(
        ConversationKind::Direct,
        &[
            msg(&bob, &me, T0 - 3000, "mine", true),
            msg(&bob, &bob, T0 - 2000, "a", false),
        ],
    );
    c.read(&bob);
    assert!(c.receipts().is_empty());
    assert_eq!(
        c.stored(&msg(&bob, &bob, T0 - 2000, "a", false)).status,
        MessageStatus::Read
    );

    // Queued while on, turned off before it went: dropped at send time
    // (Desktop checks the setting when the job runs, `sendReceipts`
    // L53-56), nothing sent.
    c.set_receipts(true);
    c.unread(
        ConversationKind::Direct,
        &[msg(&bob, &bob, T0 - 1000, "b", false)],
    );
    c.read(&bob);
    assert_eq!(c.receipts().len(), 1);
    c.set_receipts(false);
    c.connect();
    assert!(c.puts_to(&bob).is_empty());
    assert!(c.queue().entries.is_empty(), "dropped");
    c.pool.run_until(c.client.lock());

    // The configuration sync from our phone sets it (in the vault): off,
    // absent (Desktop `Boolean(readReceipts)`: off), then on.
    let mut c = offline();
    let bob = c.bob.clone();
    let tx = c.connect_with_push();
    let phone = c.pool.run_until(Alice::own_phone(&c.phone));
    let sync = |c: &mut Chat, id: u64, rr: Option<bool>| {
        let bytes =
            c.pool
                .run_until(phone.content_to(&c.e.world, &c.phone, &configuration(rr), T0 + id));
        push_envelope(&tx, id, bytes);
        c.pool.run_until_stalled();
        assert!(c.e.world.acks.borrow().contains(&(id, 200)));
    };
    assert!(c.pool.run_until(c.client.read_receipts_setting()).unwrap());
    sync(&mut c, 7001, Some(false));
    assert!(!c.pool.run_until(c.client.read_receipts_setting()).unwrap());
    let me = c.me();
    c.unread(
        ConversationKind::Direct,
        &[
            msg(&bob, &me, T0 - 3000, "mine", true),
            msg(&bob, &bob, T0 - 2000, "a", false),
        ],
    );
    c.read(&bob);
    assert!(c.puts_to(&bob).is_empty());
    sync(&mut c, 7002, Some(true));
    assert!(c.pool.run_until(c.client.read_receipts_setting()).unwrap());
    sync(&mut c, 7003, None);
    assert!(!c.pool.run_until(c.client.read_receipts_setting()).unwrap());
    sync(&mut c, 7004, Some(true));
    // Kept in the vault: on after a lock.
    c.relock_and_connect();
    assert!(c.pool.run_until(c.client.read_receipts_setting()).unwrap());
    c.unread(
        ConversationKind::Direct,
        &[msg(&bob, &bob, T0 - 1000, "b", false)],
    );
    c.read(&bob);
    assert_eq!(c.receipts().len(), 1, "on again: queued");
    c.pool.run_until(c.client.lock());
}

#[test]
fn no_receipt_for_own_or_already_receipted() {
    let mut c = connected();
    let me = c.me();
    let bob = c.bob.clone();
    let a = msg(&bob, &bob, T0 - 2000, "a", false);
    c.unread(
        ConversationKind::Direct,
        &[msg(&bob, &me, T0 - 3000, "mine", true), a.clone()],
    );
    c.read(&bob);
    assert_eq!(c.puts_to(&bob).len(), 1);
    // Read again (nothing unread), and the same message read on its own:
    // no second receipt (the unread -> read transition is the guard).
    c.read(&bob);
    c.pool.run_until(c.client.mark_read(&a.id)).unwrap();
    c.pool.run_until_stalled();
    assert_eq!(c.puts_to(&bob).len(), 1);
    // Read on the phone already (a read sync): the phone sends its receipt.
    let mut on_phone = msg(&bob, &bob, T0 - 1000, "p", false);
    on_phone.status = MessageStatus::Read;
    let fresh = msg(&bob, &bob, T0 - 900, "q", false);
    c.unread(ConversationKind::Direct, &[on_phone.clone(), fresh]);
    c.read(&bob);
    assert_eq!(c.puts_to(&bob).len(), 2, "only the fresh one");
    c.pool.run_until(c.client.mark_read(&on_phone.id)).unwrap();
    c.pool.run_until_stalled();
    assert_eq!(c.puts_to(&bob).len(), 2);

    // Note to Self, even an incoming-looking message of ours: none.
    let mut self_msg = msg(&me, &me, T0 - 800, "note", false);
    self_msg.outgoing = false;
    c.unread(
        ConversationKind::Direct,
        &[msg(&me, &me, T0 - 850, "out", true), self_msg],
    );
    c.read(&me);
    assert!(c.receipts().is_empty());
    assert!(c.puts_to(&me).is_empty());

    // A stranger's chat (no message of ours, not a system contact): not
    // accepted (Desktop's message request), no receipt.
    let stranger = add_bob(&mut c.pool, &c.e);
    c.unread(
        ConversationKind::Direct,
        &[msg(&stranger, &stranger, T0 - 700, "hey", false)],
    );
    c.read(&stranger);
    assert!(c.puts_to(&stranger).is_empty());
    assert!(c.receipts().is_empty());
    assert_eq!(
        c.stored(&msg(&stranger, &stranger, T0 - 700, "hey", false))
            .status,
        MessageStatus::Read,
        "read all the same"
    );
    // Messages that came before: still none once we wrote there.
    c.unread(
        ConversationKind::Direct,
        &[msg(&stranger, &me, T0 - 600, "hello", true)],
    );
    c.read(&stranger);
    assert!(c.puts_to(&stranger).is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn receipts_batched_per_sender() {
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    let carol = random_aci().service_id_string();
    let gid = put_group_with(
        &mut c.pool,
        &c.client,
        [5; 32],
        aci(&me),
        &[aci(&bob), aci(&carol)],
        &[None, None],
    );
    let mut msgs = vec![msg(&gid, &me, T0 - 10_000, "mine", true)];
    // 150 of Bob's and 3 of Carol's, interleaved.
    for i in 0..150u64 {
        msgs.push(msg(&gid, &bob, T0 - 5000 + i * 10, "b", false));
        if i < 3 {
            msgs.push(msg(&gid, &carol, T0 - 4999 + i * 10, "c", false));
        }
    }
    c.unread(ConversationKind::Group, &msgs);
    c.read(&gid);
    let r = c.receipts();
    assert_eq!(r.len(), 3, "Bob: 100 + 50, Carol: 3");
    let bobs: Vec<&(String, Aci, Vec<u64>)> = r.iter().filter(|x| x.1 == aci(&bob)).collect();
    assert_eq!(bobs.len(), 2);
    assert_eq!(bobs[0].2.len(), MAX_RECEIPT_TIMESTAMPS);
    assert_eq!(bobs[1].2.len(), 50);
    // In read order (oldest first).
    let expect: Vec<u64> = (0..150u64).map(|i| T0 - 5000 + i * 10).collect();
    assert_eq!([bobs[0].2.clone(), bobs[1].2.clone()].concat(), expect);
    let carols: Vec<&(String, Aci, Vec<u64>)> = r.iter().filter(|x| x.1 == aci(&carol)).collect();
    assert_eq!(carols.len(), 1);
    assert_eq!(carols[0].2, vec![T0 - 4999, T0 - 4989, T0 - 4979]);
    // Every entry is queued in the read conversation (Desktop's
    // per-conversation job queue), each with its own timestamp.
    assert!(r.iter().all(|x| x.0 == gid));
    let q = c.queue();
    let mut ts: Vec<u64> = q.entries.iter().map(|e| e.ts).collect();
    ts.dedup();
    assert_eq!(ts.len(), 3);
    c.pool.run_until(c.client.lock());
}

#[test]
fn group_message_receipt_goes_to_sender_only() {
    let mut c = connected();
    let me = c.me();
    let bob = c.bob.clone();
    let carol = add_bob(&mut c.pool, &c.e);
    let gid = put_group_with(
        &mut c.pool,
        &c.client,
        [6; 32],
        aci(&me),
        &[aci(&bob), aci(&carol)],
        &[None, None],
    );
    let before = super::compose::message_puts(&c.e.world);
    c.unread(
        ConversationKind::Group,
        &[
            msg(&gid, &me, T0 - 3000, "mine", true),
            msg(&gid, &bob, T0 - 2000, "a", false),
        ],
    );
    c.read(&gid);
    // 1:1 to Bob (Desktop `sendIndividualProto` to `senderAci`), nobody
    // else, no group send.
    assert_eq!(c.puts_to(&bob).len(), 1);
    assert!(c.puts_to(&carol).is_empty());
    assert_eq!(super::compose::message_puts(&c.e.world), before + 1);
    assert!(
        c.e.world
            .requests_to("PUT", "/v1/messages/multi_recipient")
            .is_empty()
    );
    assert!(c.queue().entries.is_empty());

    // A group sender whose 1:1 chat with us is a message request (theirs
    // only, not a system contact): Desktop's `shouldSendToDirectConversation`
    // refuses; an empty 1:1 chat is accepted (`isEmptyPrivateConvo`).
    let dave = add_bob(&mut c.pool, &c.e);
    c.unread(
        ConversationKind::Direct,
        &[msg(&dave, &dave, T0 - 2500, "psst", false)],
    );
    c.read(&dave);
    c.unread(
        ConversationKind::Group,
        &[
            msg(&gid, &dave, T0 - 1500, "d", false),
            msg(&gid, &carol, T0 - 1400, "c", false),
        ],
    );
    c.read(&gid);
    assert!(c.puts_to(&dave).is_empty());
    assert_eq!(c.puts_to(&carol).len(), 1);
    c.pool.run_until(c.client.lock());
}

#[test]
fn group_receipt_needs_accepted_group_and_sender() {
    use crate::accept::{Acceptance, RemovalStage, put_acceptance};
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    let carol = random_aci().service_id_string();
    let gid = put_group_with(
        &mut c.pool,
        &c.client,
        [7; 32],
        aci(&me),
        &[aci(&bob), aci(&carol)],
        &[None, None],
    );
    let put = |c: &mut Chat, key: &str, a: Acceptance| {
        let store = c.client.store().unwrap();
        c.pool.run_until(async {
            put_acceptance(&store, key, &a).await.unwrap();
            store.flush().await.unwrap();
        });
    };
    // Added by Carol, whom we share our profile with: the group counts as
    // accepted though we never wrote there.
    put(
        &mut c,
        &gid,
        Acceptance {
            added_by: Some(aci(&carol)),
            ..Default::default()
        },
    );
    c.unread(
        ConversationKind::Group,
        &[msg(&gid, &bob, T0 - 3000, "a", false)],
    );
    c.read(&gid);
    assert!(c.receipts().is_empty(), "the adder is not trusted");
    put(
        &mut c,
        &carol,
        Acceptance {
            profile_sharing: true,
            ..Default::default()
        },
    );
    c.unread(
        ConversationKind::Group,
        &[msg(&gid, &bob, T0 - 2000, "b", false)],
    );
    c.read(&gid);
    let r = c.receipts();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].2, vec![T0 - 2000]);
    // The sender removed on the phone: their 1:1 chat is not accepted, so
    // no further receipt.
    put(
        &mut c,
        &bob,
        Acceptance {
            removal_stage: Some(RemovalStage::MessageRequest),
            ..Default::default()
        },
    );
    c.unread(
        ConversationKind::Group,
        &[msg(&gid, &bob, T0 - 1000, "c", false)],
    );
    c.read(&gid);
    assert_eq!(c.receipts().len(), 1);
    c.pool.run_until(c.client.lock());
}

#[test]
fn receipts_survive_lock_in_queue() {
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    c.unread(
        ConversationKind::Direct,
        &[
            msg(&bob, &me, T0 - 3000, "mine", true),
            msg(&bob, &bob, T0 - 2000, "a", false),
        ],
    );
    let flushes = c.e.backend.flushes.get();
    c.read(&bob);
    assert_eq!(
        c.e.backend.flushes.get(),
        flushes + 1,
        "read marks, read syncs and receipts: one commit"
    );
    let r = c.receipts();
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].2, vec![T0 - 2000]);
    let ts = c.queue().entries[0].ts;
    c.relock_and_connect();
    assert_eq!(c.receipts().len(), 1, "kept on lock");
    assert!(c.puts_to(&bob).is_empty());
    c.connect();
    let puts = c.puts_to(&bob);
    assert_eq!(puts.len(), 1);
    let body: Value = serde_json::from_slice(&puts[0].1).unwrap();
    assert_eq!(body["timestamp"], ts);
    assert_eq!(body["urgent"], false, "Desktop: urgent false");
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn read_sync_unchanged() {
    // With receipts on, the read sync to our own devices is queued and
    // sent as before: every message read, author and timestamp, in the
    // same commit as the read marks.
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    c.unread(
        ConversationKind::Direct,
        &[
            msg(&bob, &me, T0 - 3000, "mine", true),
            msg(&bob, &bob, T0 - 2000, "a", false),
            msg(&bob, &bob, T0 - 1000, "b", false),
        ],
    );
    c.read(&bob);
    let syncs = read_syncs(&mut c.pool, &c.client);
    let got: Vec<(String, u64)> = syncs.iter().map(|e| (e.author.clone(), e.ts)).collect();
    assert_eq!(
        got,
        vec![(bob.clone(), T0 - 2000), (bob.clone(), T0 - 1000)]
    );
    // A stranger's chat (no receipt): the read sync still goes.
    let stranger = random_aci().service_id_string();
    c.unread(
        ConversationKind::Direct,
        &[msg(&stranger, &stranger, T0 - 500, "x", false)],
    );
    c.read(&stranger);
    assert_eq!(read_syncs(&mut c.pool, &c.client).len(), 3);
    // Off: the same read syncs.
    c.set_receipts(false);
    c.unread(
        ConversationKind::Direct,
        &[msg(&bob, &bob, T0 - 400, "c", false)],
    );
    c.read(&bob);
    assert_eq!(read_syncs(&mut c.pool, &c.client).len(), 4);
    // Once connected they go to our own account.
    c.connect();
    assert!(read_syncs(&mut c.pool, &c.client).is_empty());
    let own = format!("/v2/keys/{}/*", c.phone.aci.service_id_string());
    assert!(!c.e.world.requests_to("GET", &own).is_empty());
    // The receipt queued while on is dropped: off when it would go.
    assert!(c.puts_to(&bob).is_empty());
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

// ------------------------------------------------------------ fix round 1

/// I1 (a): a receipt to a sender the server does not know gives up at
/// once (Desktop marks them unregistered and ends the job,
/// `handleMessageSend.dom.ts` L131-160).
#[test]
fn a_receipt_to_an_unregistered_sender_gives_up_at_once() {
    let mut c = offline();
    let me = c.me();
    let gone = random_aci().service_id_string();
    c.e.world.unregistered.borrow_mut().insert(gone.clone());
    let gid = put_group_with(
        &mut c.pool,
        &c.client,
        [7; 32],
        aci(&me),
        &[aci(&c.bob.clone()), aci(&gone)],
        &[None, None],
    );
    c.unread(
        ConversationKind::Group,
        &[
            msg(&gid, &me, T0 - 3000, "mine", true),
            msg(&gid, &gone, T0 - 2000, "bye", false),
        ],
    );
    c.read(&gid);
    assert_eq!(c.receipts().len(), 1);
    c.connect();
    assert!(c.queue().entries.is_empty(), "given up, not retried");
    assert!(c.puts_to(&gone).is_empty());
    c.pool.run_until(c.client.lock());
}

/// I1 (a)+(b): a receipt answered 404 gives up, and our delete queued
/// after it in the same conversation still goes out at once. (The client
/// test server has no group endpoints, so the per-conversation order is
/// shown in a direct chat; the rule is the same for groups.)
#[test]
fn a_404_receipt_does_not_hold_back_a_later_delete() {
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    let mine = msg(&bob, &me, T0 - 3000, "mine", true);
    c.unread(
        ConversationKind::Direct,
        &[mine.clone(), msg(&bob, &bob, T0 - 2000, "a", false)],
    );
    c.read(&bob);
    let r = c.pool.run_until(c.client.send_delete(&mine.id));
    assert!(r.is_ok(), "{r:?}");
    let q = c.queue();
    assert_eq!(q.entries.len(), 2);
    assert!(q.entries[0].is_receipt(), "the receipt is first");
    c.e.world.fail_not_urgent.set(Some(404));
    c.connect();
    assert!(c.queue().entries.is_empty());
    let puts = c.puts_to(&bob);
    let urgent: Vec<bool> = puts
        .iter()
        .map(|p| serde_json::from_slice::<Value>(&p.1).unwrap()["urgent"] == json!(true))
        .collect();
    assert_eq!(
        urgent,
        [false, true],
        "the receipt (refused), then the delete"
    );
    c.pool.run_until(c.client.lock());
}

/// I1 (b): a receipt that fails for now is retried later on its own; the
/// delete behind it does not wait for it.
#[test]
fn a_failing_receipt_does_not_delay_a_later_delete() {
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    let mine = msg(&bob, &me, T0 - 3000, "mine", true);
    c.unread(
        ConversationKind::Direct,
        &[mine.clone(), msg(&bob, &bob, T0 - 2000, "a", false)],
    );
    c.read(&bob);
    c.pool.run_until(c.client.send_delete(&mine.id)).unwrap();
    c.e.world.fail_not_urgent.set(Some(500));
    c.connect();
    let q = c.queue();
    assert_eq!(q.entries.len(), 1, "only the receipt waits");
    assert!(q.entries[0].is_receipt());
    // (Tried offline when the delete was queued, then once connected.)
    assert_eq!(q.entries[0].attempts, 2);
    assert_eq!(c.puts_to(&bob).len(), 2, "receipt tried, delete sent");
    // It goes on its own later.
    c.e.world.fail_not_urgent.set(None);
    c.e.clock.advance(60_000);
    c.pool.run_until_stalled();
    assert!(c.queue().entries.is_empty());
    assert_eq!(c.puts_to(&bob).len(), 3);
    c.pool.run_until(c.client.lock());
}

/// M1: a write that fails once read marks are staged ends the session: no
/// commit, locked, nothing sent; after unlocking the message is still
/// unread and gets exactly one receipt.
#[test]
fn a_half_written_read_ends_the_session() {
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    let a = msg(&bob, &bob, T0 - 2000, "a", false);
    c.unread(
        ConversationKind::Direct,
        &[msg(&bob, &me, T0 - 3000, "mine", true), a.clone()],
    );
    *c.e.backend.fail_put.borrow_mut() =
        Some(kept_key(&c.client, crate::client::NS, "action-queue"));
    let flushes = c.e.backend.flushes.get();
    // The committed state (the test backend writes through; the vault keeps
    // staged writes until a commit and drops them when the session ends).
    let committed = c.e.backend.inner.raw_entries();
    let r = c.pool.run_until(c.client.mark_conversation_read(&bob));
    assert!(r.is_err(), "{r:?}");
    assert_eq!(c.e.backend.flushes.get(), flushes, "nothing committed");
    assert!(c.client.session().is_err(), "locked");
    assert!(c.puts_to(&bob).is_empty());
    // What the vault keeps of an uncommitted session: its last commit.
    c.pool.run_until(async {
        c.e.backend.inner.clear().await.unwrap();
        for (k, v) in committed {
            c.e.backend.inner.put(&k, &v).await.unwrap();
        }
    });
    c.relock_and_connect();
    assert_eq!(c.stored(&a).status, MessageStatus::Received, "still unread");
    c.connect();
    c.read(&bob);
    assert_eq!(c.puts_to(&bob).len(), 1, "one receipt");
    assert_eq!(c.stored(&a).status, MessageStatus::Read);
    c.pool.run_until(c.client.lock());
}

/// M2: receipts over the cap are counted, and the cap stops queuing.
#[test]
fn receipts_over_the_cap_are_counted() {
    use crate::send::queue::MAX_RECEIPT_ENTRIES;
    let mut c = offline();
    let me = c.me();
    let senders: Vec<String> = (0..=MAX_RECEIPT_ENTRIES)
        .map(|_| random_aci().service_id_string())
        .collect();
    let acis: Vec<Aci> = senders.iter().map(|s| aci(s)).collect();
    let names: Vec<Option<&str>> = senders.iter().map(|_| None).collect();
    let gid = put_group_with(&mut c.pool, &c.client, [8; 32], aci(&me), &acis, &names);
    let mut msgs = vec![msg(&gid, &me, T0 - 10_000, "mine", true)];
    for (i, s) in senders.iter().enumerate() {
        msgs.push(msg(&gid, s, T0 - 5000 + i as u64, "x", false));
    }
    c.unread(ConversationKind::Group, &msgs);
    assert_eq!(c.client.receipts_dropped_full(), 0);
    c.read(&gid);
    assert_eq!(c.receipts().len(), MAX_RECEIPT_ENTRIES);
    assert_eq!(c.client.receipts_dropped_full(), 1);
    c.pool.run_until(c.client.lock());
}

/// M3: whether we wrote in a chat is known without listing it once any
/// message of ours was stored there.
#[test]
fn reading_one_message_does_not_list_the_chat() {
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    let a = msg(&bob, &bob, T0 - 2000, "a", false);
    c.unread(
        ConversationKind::Direct,
        &[msg(&bob, &me, T0 - 3000, "mine", true), a.clone()],
    );
    let scans = c.e.backend.scans.borrow().len();
    c.pool.run_until(c.client.mark_read(&a.id)).unwrap();
    assert_eq!(c.e.backend.scans.borrow().len(), scans, "no listing");
    assert_eq!(c.receipts().len(), 1);
    c.pool.run_until(c.client.lock());
}

/// M5: reading one message also queues its read sync (Desktop always
/// sends both).
#[test]
fn reading_one_message_queues_its_read_sync() {
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    let a = msg(&bob, &bob, T0 - 2000, "a", false);
    c.unread(
        ConversationKind::Direct,
        &[msg(&bob, &me, T0 - 3000, "mine", true), a.clone()],
    );
    c.pool.run_until(c.client.mark_read(&a.id)).unwrap();
    let syncs = read_syncs(&mut c.pool, &c.client);
    assert_eq!(syncs.len(), 1);
    assert_eq!(
        (syncs[0].author.as_str(), syncs[0].ts),
        (bob.as_str(), a.ts)
    );
    assert_eq!(c.receipts().len(), 1);
    c.pool.run_until(c.client.lock());
}

/// M6: one connected session sends both the read syncs (to our phone)
/// and the receipts (to Bob); both queues empty.
#[test]
fn read_syncs_and_receipts_both_go_out() {
    let mut c = offline();
    let own = c.phone.aci.service_id_string();
    let phone_dev = c.pool.run_until(crate::send::tests::Remote::with_identity(
        &[1],
        c.phone.aci_identity,
    ));
    c.e.world
        .recipients
        .borrow_mut()
        .insert(own.clone(), phone_dev.keys_json(None));
    c.connect();
    let me = c.me();
    let bob = c.bob.clone();
    c.unread(
        ConversationKind::Direct,
        &[
            msg(&bob, &me, T0 - 3000, "mine", true),
            msg(&bob, &bob, T0 - 2000, "a", false),
            msg(&bob, &bob, T0 - 1000, "b", false),
        ],
    );
    let before = c.puts_to(&own).len();
    c.read(&bob);
    assert_eq!(c.puts_to(&own).len(), before + 1, "the read sync");
    assert_eq!(c.puts_to(&bob).len(), 1, "the receipt");
    assert!(read_syncs(&mut c.pool, &c.client).is_empty());
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

/// Final fix wave (triage): a receipt entry whose timestamp is queued
/// already (an entry kept from an earlier session, the clock set back) is
/// skipped alone and counted; the next sender's still goes in, and the
/// entry it met is left as it was.
#[test]
fn a_receipt_whose_timestamp_is_taken_is_skipped_alone() {
    use crate::send::queue::{ActionEntry, ActionQueue};
    let mut c = offline();
    let me = c.me();
    let (a, b) = (
        random_aci().service_id_string(),
        random_aci().service_id_string(),
    );
    let gid = put_group_with(
        &mut c.pool,
        &c.client,
        [9; 32],
        aci(&me),
        &[aci(&a), aci(&b)],
        &[None, None],
    );
    let mine = msg(&gid, &me, T0 - 10_000, "mine", true);
    c.unread(
        ConversationKind::Group,
        &[
            mine.clone(),
            msg(&gid, &a, T0 - 5000, "x", false),
            msg(&gid, &b, T0 - 4000, "y", false),
        ],
    );
    // The first timestamp the sender hands out is taken.
    let taken = c.e.clock.now_ms();
    let held = ActionEntry {
        conv: gid.clone(),
        ts: taken,
        kind: ActionKind::Delete {
            target: mine.id.clone(),
            target_ts: mine.ts,
        },
        created_ms: taken,
        attempts: 3,
        due_ms: taken + 1,
        pending: Some(vec![]),
        reached: true,
        sync_owed: false,
        delivered: vec![],
        synced: false,
    };
    let store = c.client.store().unwrap();
    let q = ActionQueue {
        entries: vec![held.clone()],
    };
    c.pool.run_until(async {
        store
            .put_encoded(crate::client::NS, "action-queue", &q.encode().unwrap())
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    c.read(&gid);
    let r = c.receipts();
    assert_eq!(r.len(), 1, "{r:?}");
    assert_eq!((r[0].1, r[0].2.clone()), (aci(&b), vec![T0 - 4000]));
    assert_eq!(c.client.receipts_dropped_full(), 1, "counted");
    assert_eq!(c.queue().get(taken), Some(&held), "left as it was");
    c.pool.run_until(c.client.lock());
}

/// Desktop asks "blocked?" when the receipt job runs (`util/
/// sendReceipts.preload.ts` L107-113): a receipt waiting in the queue when
/// the phone blocks its sender is dropped, not sent.
#[test]
fn a_queued_receipt_to_a_since_blocked_sender_is_cancelled() {
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    c.unread(
        ConversationKind::Direct,
        &[
            msg(&bob, &me, T0 - 3000, "mine", true),
            msg(&bob, &bob, T0 - 2000, "a", false),
        ],
    );
    c.read(&bob);
    c.e.world.fail_not_urgent.set(Some(500));
    let tx = c.connect_with_push();
    assert_eq!(c.receipts().len(), 1, "waits for a retry");
    assert_eq!(c.puts_to(&bob).len(), 1);
    let phone = c.pool.run_until(Alice::own_phone(&c.phone));
    let block = sp::Content {
        content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Blocked(
                sp::sync_message::Blocked {
                    blocked_acis: vec![sp::sync_message::blocked::BlockedAci {
                        aci_binary: Some(aci(&bob).service_id_binary()),
                        timestamp: Some(T0),
                    }],
                    ..Default::default()
                },
            )),
            ..Default::default()
        })),
        ..Default::default()
    };
    let bytes = c
        .pool
        .run_until(phone.content_to(&c.e.world, &c.phone, &block, T0 + 1));
    push_envelope(&tx, 7001, bytes);
    c.pool.run_until_stalled();
    assert!(c.e.world.acks.borrow().contains(&(7001, 200)));
    c.e.world.fail_not_urgent.set(None);
    c.e.clock.advance(60_000);
    c.pool.run_until_stalled();
    assert!(c.queue().entries.is_empty(), "cancelled");
    assert_eq!(c.puts_to(&bob).len(), 1, "not sent again");
    c.pool.run_until(c.client.lock());
}

/// The ids of the conversations [`Client::conversations`] lists.
fn listed(c: &mut Chat) -> Vec<String> {
    let v: Value =
        serde_json::from_str(&c.pool.run_until(c.client.conversations()).unwrap()).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .map(|c| {
            assert!(c.get("hidden").is_none(), "a listed chat is never hidden");
            c["id"].as_str().unwrap().to_owned()
        })
        .collect()
}

/// A message request DELETE from our phone for the chat with `peer` (Review
/// Focus 4, client): its history goes, the decrypted attachments of the
/// open chat leave the cache, and nothing queued for it is sent. The chat
/// leaves the list until a new message.
#[test]
fn synced_delete_drops_queued_actions_and_empties_open_chat() {
    // The debug build's text send (the last step) needs more than the test
    // thread's 2 MiB of stack.
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(synced_delete_drops_queued_actions)
        .unwrap()
        .join()
        .unwrap();
}

fn synced_delete_drops_queued_actions() {
    use sp::sync_message::message_request_response::Type;
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    c.unread(
        ConversationKind::Direct,
        &[
            msg(&bob, &me, T0 - 3000, "mine", true),
            msg(&bob, &bob, T0 - 2000, "a", false),
        ],
    );
    // A picture in the open chat, decrypted and cached.
    let (blob, key, integrity) = crate::attachment::tests::encrypt(b"secret");
    c.e.world
        .cdn
        .borrow_mut()
        .insert("/attachments/kdel".into(), (200, blob));
    let pic = crate::model::AttachmentRef {
        cdn_number: 2,
        cdn_id: None,
        cdn_key: Some("kdel".into()),
        key,
        integrity,
        size: 6,
        content_type: "image/png".into(),
        file_name: None,
        width: 1,
        height: 1,
        blur_hash: None,
        caption: None,
        upload_ts: T0,
        flags: 0,
        audio: None,
    };
    let pic_id = format!("{bob}.{}", T0 - 1500);
    c.pool.run_until(put_attachment_message(
        &c.client,
        &pic_id,
        &bob,
        T0 - 1500,
        vec![pic],
    ));
    c.pool
        .run_until(c.client.open_attachment(&pic_id, 0))
        .unwrap();
    assert!(c.client.open_cache_bytes() > 0);
    c.read(&bob);
    c.e.world.fail_not_urgent.set(Some(500));
    let tx = c.connect_with_push();
    assert_eq!(c.receipts().len(), 1, "waits for a retry");
    let sent = c.puts_to(&bob).len();
    assert!(listed(&mut c).contains(&bob));
    let phone = c.pool.run_until(Alice::own_phone(&c.phone));
    let delete = sp::Content {
        content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
            content: Some(sp::sync_message::Content::MessageRequestResponse(
                sp::sync_message::MessageRequestResponse {
                    thread_aci_binary: Some(aci(&bob).service_id_binary()),
                    r#type: Some(Type::Delete as i32),
                    ..Default::default()
                },
            )),
            ..Default::default()
        })),
        ..Default::default()
    };
    let before = c.events.borrow().len();
    let bytes = c
        .pool
        .run_until(phone.content_to(&c.e.world, &c.phone, &delete, T0 + 1));
    push_envelope(&tx, 7002, bytes);
    c.pool.run_until_stalled();
    assert!(c.e.world.acks.borrow().contains(&(7002, 200)));
    assert!(c.queue().entries.is_empty(), "dropped");
    assert_eq!(
        c.client.open_cache_bytes(),
        0,
        "the open chat's media left the cache"
    );
    let page: Value = serde_json::from_str(
        &c.pool
            .run_until(c.client.messages(&bob, u64::MAX, 10))
            .unwrap(),
    )
    .unwrap();
    assert!(page.as_array().unwrap().is_empty());
    let hidden: Vec<Value> = c.events.borrow()[before..]
        .iter()
        .filter(|e| e["type"] == "conversationUpdated")
        .cloned()
        .collect();
    assert_eq!(hidden.len(), 1, "{hidden:?}");
    assert_eq!(hidden[0]["conversation"]["id"], json!(bob));
    assert_eq!(hidden[0]["conversation"]["hidden"], json!(true));
    c.e.world.fail_not_urgent.set(None);
    c.e.clock.advance(60_000);
    c.pool.run_until_stalled();
    assert_eq!(c.puts_to(&bob).len(), sent, "nothing for it is sent");
    assert!(!listed(&mut c).contains(&bob));

    // A new message brings it back.
    let _ = c
        .pool
        .run_until(c.client.send_text(&bob, "again", None, &[], &[]));
    c.pool.run_until_stalled();
    assert!(listed(&mut c).contains(&bob));
    c.pool.run_until(c.client.lock());
}

/// Final review M1: a chat whose "we sent" answer a notification listed
/// (no stored `sentin` flag: the session keeps the answer) loses it with a
/// synced DELETE, as the stored flag goes (Desktop's `sentMessageCount =
/// 0`): the next incoming message's notification says "Message Request".
#[test]
fn synced_delete_forgets_the_listed_sent_answer() {
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(synced_delete_forgets_the_listed_sent_answer_run)
        .unwrap()
        .join()
        .unwrap();
}

fn synced_delete_forgets_the_listed_sent_answer_run() {
    use crate::model::NotifyContent;
    use sp::sync_message::message_request_response::Type;
    let mut c = offline();
    let me = c.me();
    let bob = c.bob.clone();
    c.pool
        .run_until(c.client.set_notify_content(NotifyContent::NameAndMessage))
        .unwrap();
    let theirs = msg(&bob, &bob, T0 - 2000, "before", false);
    c.unread(
        ConversationKind::Direct,
        &[msg(&bob, &me, T0 - 3000, "mine", true), theirs.clone()],
    );
    // A chat from before the stored flag: its answer is listed.
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        store.delete(crate::receive::NS_SENTIN, &bob).await.unwrap();
        store.flush().await.unwrap();
    });
    let body = |c: &mut Chat, m: &Message| {
        c.pool
            .run_until(c.client.notification_text(&m.conv_id, &m.id, false))
            .unwrap()
            .unwrap()
            .body
            .clone()
    };
    assert_eq!(body(&mut c, &theirs), "before", "we sent: accepted");
    let tx = c.connect_with_push();
    let phone = c.pool.run_until(Alice::own_phone(&c.phone));
    let delete = sp::Content {
        content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
            content: Some(sp::sync_message::Content::MessageRequestResponse(
                sp::sync_message::MessageRequestResponse {
                    thread_aci_binary: Some(aci(&bob).service_id_binary()),
                    r#type: Some(Type::Delete as i32),
                    ..Default::default()
                },
            )),
            ..Default::default()
        })),
        ..Default::default()
    };
    let bytes = c
        .pool
        .run_until(phone.content_to(&c.e.world, &c.phone, &delete, T0 + 1));
    push_envelope(&tx, 7003, bytes);
    c.pool.run_until_stalled();
    assert!(c.e.world.acks.borrow().contains(&(7003, 200)));
    // A new message from Bob (as the receive path stores it).
    let after = msg(&bob, &bob, T0 + 10, "after", false);
    put_msg(&mut c.pool, &c.client, &after, ConversationKind::Direct);
    c.pool
        .run_until(crate::accept::note_new_message(&store, &bob, true))
        .unwrap();
    c.pool.run_until(store.flush()).unwrap();
    assert_eq!(body(&mut c, &after), "Message Request");
    drop(store);
    c.pool.run_until(c.client.lock());
}
