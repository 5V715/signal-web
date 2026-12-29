// SPDX-License-Identifier: AGPL-3.0-only

//! Typing indicators through the client (signal-facts §11.1): validated by
//! the receiver, applied to the session's in-memory state after the
//! batch commit, expired on the clock, cleared by a message from the
//! typer and at the end of the connection. Never stored, never notifies.

use super::actions::{Chat, offline};
use super::*;
use crate::typing::TYPING_TIMEOUT_MS;

/// Run `f` on a thread with 8 MiB of stack: the debug build's receive
/// futures need more than the test thread's 2 MiB.
fn on_big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

type Push = mpsc::UnboundedSender<WebSocketRequestMessage>;

impl Chat {
    /// Store the typing setting, as a storage or configuration sync would.
    fn set_typing(&mut self, on: bool) {
        let store = self.client.store().unwrap();
        self.pool.run_until(async {
            crate::storage_service::typing::store_typing(&store, on)
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }

    /// Accept chat `conv` (as from the phone): typing from a message
    /// request is dropped (final review I1).
    fn accept(&mut self, conv: &str) {
        let store = self.client.store().unwrap();
        let a = crate::accept::Acceptance {
            response: Some(crate::accept::MrrType::Accept),
            ..Default::default()
        };
        self.pool.run_until(async {
            crate::accept::put_acceptance(&store, conv, &a)
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }

    /// Connect with a push channel kept open; also returns the vault
    /// commits done when each event was emitted.
    fn typing_connect(&mut self) -> (Push, Rc<RefCell<Vec<usize>>>) {
        let (push_tx, push_rx) = mpsc::unbounded();
        *self.e.world.pushes.borrow_mut() = Some(push_rx);
        let (inner, events) = events_sink();
        self.events = events;
        let commits: Rc<RefCell<Vec<usize>>> = Rc::default();
        let (seen, flushes) = (commits.clone(), self.e.backend.flushes.clone());
        let sink: EventSink = Rc::new(move |s: String| {
            seen.borrow_mut().push(flushes.get());
            inner(s);
        });
        let _done = spawn_run(&self.pool, self.client.connect(sink).unwrap());
        self.pool.run_until_stalled();
        push_timestamp(&push_tx, SERVER_NOW);
        self.pool.run_until_stalled();
        (push_tx, commits)
    }

    /// Push `bytes` as envelope `id` and run until it is acked.
    fn push(&mut self, tx: &Push, id: u64, bytes: Vec<u8>) {
        tx.unbounded_send(WebSocketRequestMessage {
            verb: Some("PUT".into()),
            path: Some("/api/v1/message".into()),
            body: Some(bytes),
            headers: vec![format!("X-Signal-Timestamp:{}", SERVER_NOW + id)],
            id: Some(id),
        })
        .unwrap();
        self.pool.run_until_stalled();
        assert!(self.e.world.acks.borrow().contains(&(id, 200)), "{id}");
    }

    /// `content` from `from` (its one-time pre-keys at `at`) at `ts`.
    fn push_from(&mut self, tx: &Push, from: &Alice, at: usize, id: u64, c: &sp::Content, ts: u64) {
        let bytes = self
            .pool
            .run_until(from.content_to_at(&self.e.world, &self.phone, c, ts, at));
        self.push(tx, id, bytes);
    }

    /// The events since the last call.
    fn take_events(&mut self) -> Vec<Value> {
        std::mem::take(&mut *self.events.borrow_mut())
    }

    fn unread_of(&mut self, conv: &str) -> u32 {
        let store = self.client.store().unwrap();
        self.pool
            .run_until(crate::receive::get_conversation(&store, conv))
            .unwrap()
            .unwrap()
            .unread
    }
}

fn started(ts: u64) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::TypingMessage(sp::TypingMessage {
            timestamp: Some(ts),
            action: Some(0),
            group_id: None,
        })),
        ..Default::default()
    }
}

fn text(body: &str, ts: u64) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            body: Some(body.into()),
            timestamp: Some(ts),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn typing_json(conv: &str, on: bool) -> Value {
    json!({"type": "typing", "convId": conv, "sender": conv, "on": on})
}

/// The setting on, connected, and `n` contacts with a direct chat each
/// (their texts are envelopes 1..=n); the events so far are taken.
fn typing_chat(n: usize) -> (Chat, Push, Vec<(Alice, String)>) {
    let (c, tx, peers, _) = typing_chat_seen(n);
    (c, tx, peers)
}

/// [`typing_chat`] with the commits seen at each event.
#[allow(clippy::type_complexity)]
fn typing_chat_seen(n: usize) -> (Chat, Push, Vec<(Alice, String)>, Rc<RefCell<Vec<usize>>>) {
    let mut c = offline();
    c.set_typing(true);
    let (tx, commits) = c.typing_connect();
    let mut peers = vec![];
    for i in 0..n {
        let a = c.pool.run_until(Alice::new());
        let id = a.aci.service_id_string();
        c.push_from(&tx, &a, i, 1 + i as u64, &text("hi", T0 - 1000), T0 - 1000);
        c.accept(&id);
        peers.push((a, id));
    }
    c.take_events();
    (c, tx, peers, commits)
}

#[test]
fn client_typing_event_follows_the_commit() {
    on_big_stack(client_typing_event_follows_the_commit_run);
}

fn client_typing_event_follows_the_commit_run() {
    let (mut c, tx, peers, commits) = typing_chat_seen(1);
    let (a, id) = &peers[0];
    let before = c.e.backend.flushes.get();
    let from = commits.borrow().len();
    c.push_from(&tx, a, 0, 100, &started(T0), T0);
    assert_eq!(c.take_events(), vec![typing_json(id, true)]);
    // Emitted after the batch's commit (the ratchet's advance).
    assert!(commits.borrow()[from] > before, "{:?}", commits.borrow());
    c.pool.run_until(c.client.lock());
}

#[test]
fn client_typing_expires_on_the_fake_clock() {
    on_big_stack(client_typing_expires_on_the_fake_clock_run);
}

fn client_typing_expires_on_the_fake_clock_run() {
    let (mut c, tx, peers) = typing_chat(1);
    let (a, id) = &peers[0];
    c.push_from(&tx, a, 0, 100, &started(T0), T0);
    assert_eq!(c.take_events(), vec![typing_json(id, true)]);
    c.e.clock.advance(TYPING_TIMEOUT_MS - 1);
    c.pool.run_until_stalled();
    let typing = |evs: Vec<Value>| -> Vec<Value> {
        evs.into_iter().filter(|e| e["type"] == "typing").collect()
    };
    assert!(typing(c.take_events()).is_empty());
    c.e.clock.advance(1);
    c.pool.run_until_stalled();
    assert_eq!(typing(c.take_events()), vec![typing_json(id, false)]);
    c.e.clock.advance(TYPING_TIMEOUT_MS);
    c.pool.run_until_stalled();
    assert!(typing(c.take_events()).is_empty(), "once");
    c.pool.run_until(c.client.lock());
}

#[test]
fn message_from_the_typer_clears_it() {
    on_big_stack(message_from_the_typer_clears_it_run);
}

fn message_from_the_typer_clears_it_run() {
    let (mut c, tx, peers) = typing_chat(1);
    let (a, id) = &peers[0];
    c.push_from(&tx, a, 0, 100, &started(T0), T0);
    assert_eq!(c.take_events(), vec![typing_json(id, true)]);
    c.push_from(&tx, a, 0, 101, &text("done", T0 + 1), T0 + 1);
    let evs = c.take_events();
    let added = evs
        .iter()
        .position(|e| e["type"] == "messageAdded")
        .expect("messageAdded");
    let off = evs
        .iter()
        .position(|e| *e == typing_json(id, false))
        .expect("typing off");
    assert!(added < off, "{evs:?}");
    assert_eq!(evs.iter().filter(|e| e["type"] == "typing").count(), 1);
    // Nothing left to expire.
    c.e.clock.advance(TYPING_TIMEOUT_MS);
    c.pool.run_until_stalled();
    assert!(!c.take_events().iter().any(|e| e["type"] == "typing"));
    c.pool.run_until(c.client.lock());
}

#[test]
fn connection_end_clears_all_typers() {
    on_big_stack(connection_end_clears_all_typers_run);
}

fn connection_end_clears_all_typers_run() {
    let (mut c, tx, peers) = typing_chat(2);
    for (i, (a, _)) in peers.iter().enumerate() {
        c.push_from(&tx, a, i, 100 + i as u64, &started(T0), T0);
    }
    assert_eq!(c.take_events().len(), 2);
    // The server drops the connection.
    c.e.world.close_on_push_end.set(true);
    drop(tx);
    c.pool.run_until_stalled();
    let mut off: Vec<Value> = c
        .take_events()
        .into_iter()
        .filter(|e| e["type"] == "typing")
        .collect();
    off.sort_by_key(|e| e["convId"].as_str().unwrap().to_owned());
    let mut want: Vec<Value> = peers.iter().map(|(_, id)| typing_json(id, false)).collect();
    want.sort_by_key(|e| e["convId"].as_str().unwrap().to_owned());
    assert_eq!(off, want);
    c.pool.run_until(c.client.lock());
}

#[test]
fn typing_never_notifies() {
    on_big_stack(typing_never_notifies_run);
}

fn typing_never_notifies_run() {
    let (mut c, tx, peers) = typing_chat(5);
    let unread: Vec<u32> = peers.iter().map(|(_, id)| c.unread_of(id)).collect();
    let mut n = 100;
    for round in 0..10u64 {
        for (i, (a, _)) in peers.iter().enumerate() {
            c.push_from(&tx, a, i, n, &started(T0 + round), T0 + round);
            n += 1;
        }
    }
    let evs = c.take_events();
    assert!(evs.iter().all(|e| e["type"] == "typing"), "{evs:?}");
    assert_eq!(evs.len(), 5, "one `on` per typer");
    let after: Vec<u32> = peers.iter().map(|(_, id)| c.unread_of(id)).collect();
    assert_eq!(after, unread);
    c.pool.run_until(c.client.lock());
}

impl Chat {
    /// Push `envs` (id, bytes) together, so `serve` takes them in one
    /// batch (one commit), and run until all are acked.
    fn push_batch(&mut self, tx: &Push, envs: Vec<(u64, Vec<u8>)>) {
        let before = self.e.backend.flushes.get();
        let ids: Vec<u64> = envs.iter().map(|(id, _)| *id).collect();
        for (id, bytes) in envs {
            tx.unbounded_send(WebSocketRequestMessage {
                verb: Some("PUT".into()),
                path: Some("/api/v1/message".into()),
                body: Some(bytes),
                headers: vec![format!("X-Signal-Timestamp:{}", SERVER_NOW + id)],
                id: Some(id),
            })
            .unwrap();
        }
        self.pool.run_until_stalled();
        for id in ids {
            assert!(self.e.world.acks.borrow().contains(&(id, 200)), "{id}");
        }
        assert_eq!(self.e.backend.flushes.get(), before + 1, "one batch");
    }

    /// `c` from `from` at `ts`, encrypted now (not pushed).
    fn envelope_from(&mut self, from: &Alice, at: usize, c: &sp::Content, ts: u64) -> Vec<u8> {
        self.pool
            .run_until(from.content_to_at(&self.e.world, &self.phone, c, ts, at))
    }
}

fn typing_events(evs: &[Value]) -> Vec<Value> {
    evs.iter()
        .filter(|e| e["type"] == "typing")
        .cloned()
        .collect()
}

/// Review I1 (Desktop wins): typing and the clearing by a message apply
/// in envelope order within one batch.
#[test]
fn batch_keeps_envelope_order() {
    on_big_stack(batch_keeps_envelope_order_run);
}

fn batch_keeps_envelope_order_run() {
    let (mut c, tx, peers) = typing_chat(1);
    let (a, id) = &peers[0];
    // [text from A, STARTED from A]: A types (the next line).
    let text_env = c.envelope_from(a, 0, &text("sent", T0), T0);
    let typing_env = c.envelope_from(a, 0, &started(T0 + 1), T0 + 1);
    c.push_batch(&tx, vec![(100, text_env), (101, typing_env)]);
    let evs = c.take_events();
    assert!(evs.iter().any(|e| e["type"] == "messageAdded"), "{evs:?}");
    assert_eq!(typing_events(&evs), vec![typing_json(id, true)]);
    // Still on: the expiry is 15 s after the STARTED.
    c.e.clock.advance(TYPING_TIMEOUT_MS - 1);
    c.pool.run_until_stalled();
    assert!(typing_events(&c.take_events()).is_empty());

    // [STARTED from A, text from A]: A is off at the end.
    let typing_env = c.envelope_from(a, 0, &started(T0 + 2), T0 + 2);
    let text_env = c.envelope_from(a, 0, &text("again", T0 + 3), T0 + 3);
    c.push_batch(&tx, vec![(102, typing_env), (103, text_env)]);
    let evs = c.take_events();
    // The refresh of a typer already on emits nothing; the text clears it.
    assert_eq!(typing_events(&evs), vec![typing_json(id, false)]);
    c.e.clock.advance(TYPING_TIMEOUT_MS);
    c.pool.run_until_stalled();
    assert!(typing_events(&c.take_events()).is_empty(), "nothing left");
    c.pool.run_until(c.client.lock());
}

/// Review M8: a group message clears its sender's group typing (the
/// message's `sender` and the typer's are the same canonical ACI).
#[test]
fn group_message_clears_its_typer() {
    on_big_stack(group_message_clears_its_typer_run);
}

fn group_message_clears_its_typer_run() {
    const KEY: [u8; 32] = [0x4e; 32];
    let (mut c, tx, peers) = typing_chat(1);
    let (a, aid) = &peers[0];
    let me = c.phone.aci;
    let store = c.client.store().unwrap();
    let gid = crate::receive::group_conversation_id(&KEY);
    let mut s = crate::testutil::sample_group_state();
    s.announcements_only = false;
    s.our_status = crate::groups::state::MembershipStatus::Member { admin: false };
    s.members = vec![(me, false), (a.aci, false)];
    s.endorsements = None;
    c.pool.run_until(async {
        crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: None,
                master_key: KEY,
                state: Some(s),
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
    });
    c.accept(&gid);
    let group_typing = sp::Content {
        content: Some(sp::content::Content::TypingMessage(sp::TypingMessage {
            timestamp: Some(T0),
            action: Some(0),
            group_id: Some(crate::receive::group_identifier(&KEY).to_vec()),
        })),
        ..Default::default()
    };
    c.push_from(&tx, a, 0, 100, &group_typing, T0);
    let on = json!({"type": "typing", "convId": gid, "sender": aid, "on": true});
    assert_eq!(c.take_events(), vec![on]);
    let bytes = c
        .pool
        .run_until(a.group_message_to(&c.e.world, &c.phone, KEY, 7, T0 + 1));
    c.push(&tx, 101, bytes);
    let evs = c.take_events();
    let added = evs
        .iter()
        .position(|e| e["type"] == "messageAdded" && e["message"]["convId"] == gid)
        .expect("group messageAdded");
    let off = json!({"type": "typing", "convId": gid, "sender": aid, "on": false});
    let at = evs.iter().position(|e| *e == off).expect("typing off");
    assert!(added < at, "{evs:?}");
    assert_eq!(typing_events(&evs).len(), 1);
    c.pool.run_until(c.client.lock());
}

// ---- Our own typing (signal-facts §11.2): `composing` and the worker ----

use crate::typing::{PAUSE_MS, REFRESH_MS};
use sp::typing_message::Action;

/// Bob on the fake server (his devices decrypt what we send him) with a
/// stored direct chat.
struct TypingBob {
    id: String,
    remote: crate::send::tests::Remote,
    /// PUTs to Bob already opened (in order: his ratchet).
    opened: usize,
    /// What each opened PUT carried: `Some(true)` STARTED, `Some(false)`
    /// STOPPED, `None` anything else (a message).
    seen: Vec<Option<bool>>,
}

impl Chat {
    /// The setting `on`, connected, and Bob with a stored chat.
    fn typing_bob(on: bool) -> (Chat, Push, TypingBob) {
        let (mut c, bob) = Chat::typing_bob_offline(on);
        let (tx, _) = c.typing_connect();
        c.take_events();
        (c, tx, bob)
    }

    /// [`Self::typing_bob`] before the connection.
    fn typing_bob_offline(on: bool) -> (Chat, TypingBob) {
        Chat::typing_bob_with(on, 0)
    }

    /// [`Self::typing_bob_offline`] whose chat has its newest message at
    /// `last_ts` (not 0: a message request until accepted).
    fn typing_bob_with(on: bool, last_ts: u64) -> (Chat, TypingBob) {
        Chat::typing_bob_setting(Some(on), last_ts)
    }

    /// [`Self::typing_bob_with`] with the setting `on` stored (`None`:
    /// none, as before it is ever read).
    fn typing_bob_setting(on: Option<bool>, last_ts: u64) -> (Chat, TypingBob) {
        let mut c = offline();
        if let Some(on) = on {
            c.set_typing(on);
        }
        let id = random_aci().service_id_string();
        let remote = c.pool.run_until(crate::send::tests::Remote::new(&[1]));
        c.e.world
            .recipients
            .borrow_mut()
            .insert(id.clone(), remote.keys_json(None));
        let store = c.client.store().unwrap();
        let conv = crate::model::Conversation {
            id: id.clone(),
            kind: crate::model::ConversationKind::Direct,
            title: "Bob".into(),
            last_ts,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        c.pool.run_until(async {
            crate::receive::put_conversation(&store, &conv)
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
        let bob = TypingBob {
            id,
            remote,
            opened: 0,
            seen: vec![],
        };
        (c, bob)
    }

    /// Let `ms` pass on the clock, then run until stalled.
    fn pass(&mut self, ms: u64) {
        self.e.clock.advance(ms);
        self.pool.run_until_stalled();
    }

    /// `composing(conv, has_text)`, then run until stalled.
    fn compose(&mut self, conv: &str, has_text: bool) {
        self.pool
            .run_until(self.client.composing(conv, has_text))
            .unwrap();
        self.pool.run_until_stalled();
    }

    /// Open the PUTs to Bob not opened yet (as Bob's device 1 does); what
    /// all of them carried, in order.
    fn sent_to_bob(&mut self, bob: &mut TypingBob) -> Vec<Option<bool>> {
        let puts = self
            .e
            .world
            .requests_to("PUT", &format!("/v1/messages/{}", bob.id));
        let s = self.client.session().unwrap();
        let from = libsignal_protocol::ProtocolAddress::new(
            s.account.aci.service_id_string(),
            libsignal_protocol::DeviceId::try_from(s.account.device_id).unwrap(),
        );
        for (_, body) in &puts[bob.opened..] {
            let json: Value = serde_json::from_slice(body).unwrap();
            let c = self
                .pool
                .run_until(bob.remote.open_put(&from, &bob.id, 1, &json));
            let what = match c.content {
                Some(sp::content::Content::TypingMessage(tm)) => {
                    // Online-only, not urgent, the envelope's timestamp.
                    assert_eq!(json["online"], json!(true));
                    assert_eq!(json["urgent"], json!(false));
                    assert_eq!(tm.timestamp, json["timestamp"].as_u64());
                    Some(tm.action == Some(Action::Started as i32))
                }
                _ => {
                    assert_eq!(json["online"], json!(false));
                    None
                }
            };
            bob.seen.push(what);
        }
        bob.opened = puts.len();
        bob.seen.clone()
    }
}

const STARTED: Option<bool> = Some(true);
const STOPPED: Option<bool> = Some(false);

#[test]
fn composing_drives_started_refresh_stopped() {
    on_big_stack(composing_drives_started_refresh_stopped_run);
}

fn composing_drives_started_refresh_stopped_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    // Keystrokes at 0, 2 000, …, 12 000.
    for i in 0..=6 {
        if i > 0 {
            c.pass(2_000);
        }
        c.compose(&conv, true);
        let want = if i * 2_000 < REFRESH_MS { 1 } else { 2 };
        assert_eq!(c.sent_to_bob(&mut bob).len(), want, "at {}", i * 2_000);
    }
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STARTED]);
    // The pause ends 3 s after the last keystroke (12 000): 15 000.
    c.pass(PAUSE_MS - 1);
    assert_eq!(c.sent_to_bob(&mut bob).len(), 2);
    c.pass(1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STARTED, STOPPED]);
    c.pass(2 * REFRESH_MS);
    assert_eq!(
        c.sent_to_bob(&mut bob).len(),
        3,
        "nothing after the STOPPED"
    );
    assert!(typing_events(&c.take_events()).is_empty(), "no events");
    c.pool.run_until(c.client.lock());
}

#[test]
fn composing_flood_sends_one_started_per_refresh() {
    on_big_stack(composing_flood_sends_one_started_per_refresh_run);
}

fn composing_flood_sends_one_started_per_refresh_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    // 1 000 reports in one second (a hostile renderer).
    for _ in 0..1_000 {
        c.pool.run_until(c.client.composing(&conv, true)).unwrap();
        c.e.clock.advance(1);
    }
    c.pool.run_until_stalled();
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pool.run_until(c.client.lock());
}

/// Final review M4: a keystroke within 300 ms of the last one that ran
/// runs at the end of that window (lodash `throttle`'s trailing call, conv
/// L555): the worker wakes for it, and the STOPPED comes 3 s after it.
#[test]
fn composing_within_300ms_runs_at_the_trailing_edge() {
    on_big_stack(composing_within_300ms_runs_at_the_trailing_edge_run);
}

fn composing_within_300ms_runs_at_the_trailing_edge_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(100);
    c.compose(&conv, true);
    // The trailing run at 300 re-arms the pause: 3 300, not 3 000.
    c.pass(PAUSE_MS - 100);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED], "not at 3 000");
    c.pass(BUMP_THROTTLE - 1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STOPPED], "at 3 300");
    c.pool.run_until(c.client.lock());
}

#[test]
fn composing_empty_sends_nothing_at_once() {
    on_big_stack(composing_empty_sends_nothing_at_once_run);
}

fn composing_empty_sends_nothing_at_once_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    // An empty draft alone sends nothing, ever.
    c.compose(&conv, false);
    c.pass(PAUSE_MS);
    assert!(c.sent_to_bob(&mut bob).is_empty());
    // Typed, then cleared: nothing at once, the STOPPED at the pause.
    c.compose(&conv, true);
    c.pass(1_000);
    c.compose(&conv, false);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(PAUSE_MS - 1_000 - 1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STOPPED]);
    c.pool.run_until(c.client.lock());
}

#[test]
fn sending_a_message_clears_typing_without_stopped() {
    on_big_stack(sending_a_message_clears_typing_without_stopped_run);
}

fn sending_a_message_clears_typing_without_stopped_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    c.compose(&conv, true);
    c.pool
        .run_until(c.client.send_text(&conv, "hi", None, &[], &[]))
        .unwrap();
    c.pool.run_until_stalled();
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, None]);
    c.pass(PAUSE_MS);
    c.pass(2 * REFRESH_MS);
    assert_eq!(
        c.sent_to_bob(&mut bob),
        vec![STARTED, None],
        "no STOPPED, ever"
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn sending_an_attachment_or_edit_clears_typing_without_stopped() {
    on_big_stack(sending_an_attachment_or_edit_clears_typing_without_stopped_run);
}

fn sending_an_attachment_or_edit_clears_typing_without_stopped_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    c.compose(&conv, true);
    let out = c
        .pool
        .run_until(c.client.send_attachment(
            &conv,
            outgoing(png_file(300, 3)),
            Some("a caption"),
            None,
            |_| {},
            || false,
            &mut |_| {},
        ))
        .unwrap();
    c.pool.run_until_stalled();
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, None]);
    c.pass(PAUSE_MS);
    assert_eq!(
        c.sent_to_bob(&mut bob).len(),
        2,
        "no STOPPED after the attachment"
    );
    // Typed again (past the throttle), then an edit of what we sent.
    c.pass(REFRESH_MS);
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob).len(), 3);
    let m = out.message;
    c.pool
        .run_until(c.client.send_edit(&m.id, "now with words", &[]))
        .unwrap();
    c.pool.run_until_stalled();
    c.pass(PAUSE_MS);
    c.pass(2 * REFRESH_MS);
    let seen = c.sent_to_bob(&mut bob);
    assert!(!seen.contains(&STOPPED), "{seen:?}");
    assert_eq!(seen.iter().filter(|s| **s == STARTED).count(), 2);
    c.pool.run_until(c.client.lock());
}

#[test]
fn leaving_the_chat_sends_stopped_at_the_pause() {
    on_big_stack(leaving_the_chat_sends_stopped_at_the_pause_run);
}

fn leaving_the_chat_sends_stopped_at_the_pause_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    c.compose(&conv, true);
    // No more reports (the chat was left).
    c.pass(PAUSE_MS - 1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STOPPED]);
    c.pool.run_until(c.client.lock());
}

#[test]
fn typing_send_failure_is_dropped_and_retried_at_refresh() {
    on_big_stack(typing_send_failure_is_dropped_and_retried_at_refresh_run);
}

fn typing_send_failure_is_dropped_and_retried_at_refresh_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    // Every not-urgent PUT fails (typing messages are not urgent).
    c.e.world.fail_not_urgent.set(Some(500));
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED], "tried once");
    c.e.world.fail_not_urgent.set(None);
    assert!(c.take_events().is_empty(), "no event");
    assert!(c.client.session().is_ok(), "the session goes on");
    // Still typing: the refresh at 10 s sends STARTED again.
    for _ in 0..4 {
        c.pass(2_000);
        c.compose(&conv, true);
    }
    assert_eq!(
        c.sent_to_bob(&mut bob).len(),
        1,
        "no retry before the refresh"
    );
    c.pass(2_000);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STARTED]);
    assert!(c.take_events().is_empty(), "no event");
    c.pool.run_until(c.client.lock());
}

#[test]
fn lock_while_typing_sends_nothing_more() {
    on_big_stack(lock_while_typing_sends_nothing_more_run);
}

fn lock_while_typing_sends_nothing_more_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    let before = c.e.world.requests.borrow().len();
    c.pool.run_until(c.client.lock());
    c.pass(20_000);
    let puts_to_bob =
        c.e.world
            .requests
            .borrow()
            .iter()
            .skip(before)
            .filter(|r| r.0 == "PUT" && r.1 == format!("/v1/messages/{}", bob.id))
            .count();
    assert_eq!(puts_to_bob, 0, "no PUT after the lock");
    // A report while locked is dropped.
    c.pool.run_until(c.client.composing(&conv, true)).unwrap();
}

#[test]
fn setting_off_sends_nothing() {
    on_big_stack(setting_off_sends_nothing_run);
}

fn setting_off_sends_nothing_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(false);
    let conv = bob.id.clone();
    c.compose(&conv, true);
    c.pass(PAUSE_MS);
    c.compose(&conv, true);
    c.pass(2 * REFRESH_MS);
    assert!(c.sent_to_bob(&mut bob).is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn composing_before_the_connection_sends_started_at_connect() {
    on_big_stack(composing_before_the_connection_sends_started_at_connect_run);
}

fn composing_before_the_connection_sends_started_at_connect_run() {
    let (mut c, mut bob) = Chat::typing_bob_offline(true);
    let conv = bob.id.clone();
    c.compose(&conv, true);
    let (_tx, _) = c.typing_connect();
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(PAUSE_MS);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STOPPED]);
    c.pool.run_until(c.client.lock());
}

// ---- Fix round 1 ----

#[test]
fn composing_ignores_chats_the_core_does_not_have() {
    on_big_stack(composing_ignores_chats_the_core_does_not_have_run);
}

fn composing_ignores_chats_the_core_does_not_have_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    // A hostile renderer reports junk: unknown contacts and groups, and
    // ids that are no chat id at all. None of them takes a slot.
    let mut junk: Vec<String> = (0..4).map(|_| random_aci().service_id_string()).collect();
    junk.extend((0..4u8).map(|i| crate::receive::group_conversation_id(&[i; 32])));
    junk.extend(["x".to_owned(), String::new()]);
    for id in &junk {
        c.compose(id, true);
    }
    let conv = bob.id.clone();
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    let typing_puts =
        c.e.world
            .requests
            .borrow()
            .iter()
            .filter(|r| r.0 == "PUT" && r.1.starts_with("/v1/messages/"))
            .count();
    assert_eq!(typing_puts, 1, "nothing for the junk ids");
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_started_in_flight_is_dropped_when_a_send_clears_the_chat() {
    on_big_stack(a_started_in_flight_is_dropped_when_a_send_clears_the_chat_run);
}

fn a_started_in_flight_is_dropped_when_a_send_clears_the_chat_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    let s = c.client.session().unwrap();
    // Another send holds the ACI lock: the worker's STARTED waits for it.
    let guard = c.pool.run_until(s.receiver.aci_lock().lock());
    c.compose(&conv, true);
    // The text clears the chat while the STARTED waits, then waits too.
    let client = c.client.clone();
    let text_conv = conv.clone();
    c.pool
        .spawner()
        .spawn_local(async move {
            client
                .send_text(&text_conv, "sent", None, &[], &[])
                .await
                .unwrap();
        })
        .unwrap();
    c.pool.run_until_stalled();
    drop(guard);
    c.pool.run_until_stalled();
    // Only the text: a STARTED after it would show Bob a typer that
    // never stops (his client clears it when the message arrives).
    assert_eq!(c.sent_to_bob(&mut bob), vec![None]);
    c.pass(PAUSE_MS);
    c.pass(2 * REFRESH_MS);
    assert_eq!(c.sent_to_bob(&mut bob), vec![None]);
    drop(s);
    c.pool.run_until(c.client.lock());
}

#[test]
fn incoming_expiry_runs_while_a_send_waits() {
    on_big_stack(incoming_expiry_runs_while_a_send_waits_run);
}

fn incoming_expiry_runs_while_a_send_waits_run() {
    let (mut c, tx, mut bob) = Chat::typing_bob(true);
    let a = c.pool.run_until(Alice::new());
    let aid = a.aci.service_id_string();
    c.push_from(&tx, &a, 0, 1, &text("hi", T0 - 1000), T0 - 1000);
    c.accept(&aid);
    c.push_from(&tx, &a, 0, 2, &started(T0), T0);
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&aid, true)]
    );
    let s = c.client.session().unwrap();
    // Our STARTED to Bob is stuck behind a held ACI lock.
    let guard = c.pool.run_until(s.receiver.aci_lock().lock());
    let conv = bob.id.clone();
    c.compose(&conv, true);
    c.pass(TYPING_TIMEOUT_MS);
    // Alice still goes off on time.
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&aid, false)]
    );
    drop(guard);
    c.pool.run_until_stalled();
    // Then it goes, followed by its STOPPED.
    assert_eq!(c.sent_to_bob(&mut bob).first(), Some(&STARTED));
    drop(s);
    c.pool.run_until(c.client.lock());
}

#[test]
fn composing_in_a_message_request_sends_nothing_until_accepted() {
    on_big_stack(composing_in_a_message_request_sends_nothing_until_accepted_run);
}

fn composing_in_a_message_request_sends_nothing_until_accepted_run() {
    let (mut c, mut bob) = Chat::typing_bob_with(true, T0 - 1_000);
    let (_tx, _) = c.typing_connect();
    c.take_events();
    let conv = bob.id.clone();
    c.compose(&conv, true);
    c.pass(PAUSE_MS);
    assert!(c.sent_to_bob(&mut bob).is_empty(), "a message request");
    // Accepted (as from the phone): typing goes.
    let store = c.client.store().unwrap();
    let a = crate::accept::Acceptance {
        response: Some(crate::accept::MrrType::Accept),
        ..Default::default()
    };
    c.pool.run_until(async {
        crate::accept::put_acceptance(&store, &conv, &a)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pool.run_until(c.client.lock());
}

// ---- Fix round 3 ----

#[test]
fn typing_stops_without_a_stopped_when_the_chat_is_unaccepted() {
    on_big_stack(typing_stops_without_a_stopped_when_the_chat_is_unaccepted_run);
}

fn typing_stops_without_a_stopped_when_the_chat_is_unaccepted_run() {
    let (mut c, _tx, mut bob) = Chat::typing_bob(true);
    let conv = bob.id.clone();
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    // Bob's message arrives (from outside the core's view): the chat is a
    // message request now, while we are tracked.
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        let mut cv = crate::receive::get_conversation(&store, &conv)
            .await
            .unwrap()
            .unwrap();
        cv.last_ts = T0 - 1_000;
        crate::receive::put_conversation(&store, &cv).await.unwrap();
        store.flush().await.unwrap();
    });
    c.pass(1_000);
    c.compose(&conv, true);
    c.pass(PAUSE_MS);
    c.pass(2 * REFRESH_MS);
    assert_eq!(
        c.sent_to_bob(&mut bob),
        vec![STARTED],
        "nothing more, no STOPPED"
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn composing_in_a_message_request_lists_the_chat_once() {
    on_big_stack(composing_in_a_message_request_lists_the_chat_once_run);
}

fn composing_in_a_message_request_lists_the_chat_once_run() {
    let (mut c, mut bob) = Chat::typing_bob_with(true, T0 - 1_000);
    let (_tx, _) = c.typing_connect();
    c.take_events();
    let conv = bob.id.clone();
    let listings = || crate::receive::SENT_LISTINGS.with(std::cell::Cell::get);
    let before = listings();
    for _ in 0..5 {
        c.compose(&conv, true);
        c.pass(BUMP_THROTTLE);
    }
    assert!(
        listings() - before <= 1,
        "listed {} times",
        listings() - before
    );
    assert!(c.sent_to_bob(&mut bob).is_empty());
    c.pool.run_until(c.client.lock());
}

const BUMP_THROTTLE: u64 = crate::typing::BUMP_THROTTLE_MS;

// ---- The setting (signal-facts §11.3): stored by the storage and
// Configuration syncs, gating sending and showing ----

use super::storage::{MASTER, Pin, Rec, configuration, fetch_latest, publish};

/// The one-time pre-keys our phone's first message takes (the contacts'
/// are at 0..).
const PHONE_AT: usize = 20;

impl Chat {
    /// A new contact with a direct chat (its text is envelope `id`, its
    /// pre-key 0), then its STARTED (envelope `id + 1`, pre-key 1).
    fn alice_typing(&mut self, tx: &Push, id: u64) -> (Alice, String) {
        let a = self.pool.run_until(Alice::new());
        let a_id = a.aci.service_id_string();
        self.push_from(tx, &a, 0, id, &text("hi", T0 - 1000), T0 - 1000);
        self.accept(&a_id);
        self.push_from(tx, &a, 1, id + 1, &started(T0 + id), T0 + id);
        (a, a_id)
    }

    /// `content` as a sync message from our phone `own` (envelope `id`;
    /// its first one takes the one-time pre-keys at [`PHONE_AT`], apart
    /// from the contacts').
    fn phone_syncs(&mut self, own: &Alice, tx: &Push, id: u64, content: sp::sync_message::Content) {
        let bytes = self.own_envelope(own, id, content);
        self.push(tx, id, bytes);
    }

    /// The envelope of [`Self::phone_syncs`], encrypted now (not pushed).
    fn own_envelope(
        &mut self,
        own: &Alice,
        id: u64,
        content: sp::sync_message::Content,
    ) -> Vec<u8> {
        let c = sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(content),
                ..Default::default()
            })),
            ..Default::default()
        };
        self.envelope_from(own, PHONE_AT, &c, T0 + id)
    }

    /// The ACCOUNT record with `typing` (and `pins`) published as
    /// `version`, then a `FetchLatest` from `own` (envelope `id`) and the
    /// debounced sync.
    fn storage_typing(
        &mut self,
        own: &Alice,
        tx: &Push,
        id: u64,
        version: u64,
        typing: bool,
        pins: Vec<Pin>,
    ) {
        publish(
            &self.e.world,
            &MASTER,
            version,
            &[Rec::Account { typing, pins }],
        );
        self.phone_syncs(own, tx, id, fetch_latest());
        self.sync();
    }
}

#[test]
fn setting_off_clears_typers_and_sends_one_stopped() {
    on_big_stack(setting_off_clears_typers_and_sends_one_stopped_run);
}

fn setting_off_clears_typers_and_sends_one_stopped_run() {
    let (mut c, mut bob) = Chat::typing_bob_offline(true);
    c.e.world.storage.on.set(true);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: true,
            pins: vec![],
        }],
    );
    let (tx, _) = c.typing_connect();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.typing(), Some(true));
    let conv = bob.id.clone();
    let (a, a_id) = c.alice_typing(&tx, 1);
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&a_id, true)]
    );
    // Our STARTED to Bob at 0.
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    // v4 turns it off at 1 000 (and pins Alice, so the sync reports her).
    c.pass(500);
    c.storage_typing(&own, &tx, 3, 4, false, vec![Pin::Aci(a.aci)]);
    assert_eq!(c.typing(), Some(false));
    let evs = c.take_events();
    let kinds: Vec<&str> = evs.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(kinds, ["conversationUpdated", "typing"], "{evs:?}");
    assert_eq!(evs[0]["conversation"]["id"], json!(a_id));
    assert_eq!(evs[1], typing_json(&a_id, false));
    // Exactly one STOPPED, at the pause (3 000), and no refresh after.
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(PAUSE_MS - 1_000 - 1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STOPPED]);
    c.pass(REFRESH_MS);
    assert_eq!(c.sent_to_bob(&mut bob).len(), 2);
    // While off: composing sends nothing, ever; a STARTED is not shown.
    c.compose(&conv, true);
    c.pass(2 * REFRESH_MS);
    assert_eq!(c.sent_to_bob(&mut bob).len(), 2);
    c.push_from(&tx, &a, 2, 4, &started(T0 + 4), T0 + 4);
    assert!(typing_events(&c.take_events()).is_empty());
    // v5 turns it on again.
    c.storage_typing(&own, &tx, 5, 5, true, vec![Pin::Aci(a.aci)]);
    assert_eq!(c.typing(), Some(true));
    c.take_events();
    c.push_from(&tx, &a, 3, 6, &started(T0 + 6), T0 + 6);
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&a_id, true)]
    );
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STOPPED, STARTED]);
    c.pool.run_until(c.client.lock());
}

#[test]
fn configuration_sync_off_clears_typers() {
    on_big_stack(configuration_sync_off_clears_typers_run);
}

fn configuration_sync_off_clears_typers_run() {
    let (mut c, tx, mut bob) = Chat::typing_bob(true);
    let own = c.own_phone();
    let conv = bob.id.clone();
    let (_a, a_id) = c.alice_typing(&tx, 1);
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&a_id, true)]
    );
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(1_000);
    let commits = c.e.backend.flushes.get();
    c.phone_syncs(&own, &tx, 3, configuration(Some(false)));
    assert_eq!(c.typing(), Some(false));
    // `typing off` after that batch's commit.
    assert_eq!(c.take_events(), vec![typing_json(&a_id, false)]);
    assert!(c.e.backend.flushes.get() > commits);
    // The one STOPPED at the pause, nothing after.
    c.pass(PAUSE_MS - 1_000 - 1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED]);
    c.pass(1);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STOPPED]);
    c.compose(&conv, true);
    c.pass(2 * REFRESH_MS);
    assert_eq!(c.sent_to_bob(&mut bob).len(), 2);
    // On again from the phone: composing sends again.
    c.phone_syncs(&own, &tx, 4, configuration(Some(true)));
    assert!(c.take_events().is_empty());
    c.compose(&conv, true);
    assert_eq!(c.sent_to_bob(&mut bob), vec![STARTED, STOPPED, STARTED]);
    c.pool.run_until(c.client.lock());
}

/// A STARTED earlier in the batch that turns the setting off is not shown.
#[test]
fn typing_in_the_batch_that_turns_it_off_is_not_shown() {
    on_big_stack(typing_in_the_batch_that_turns_it_off_is_not_shown_run);
}

fn typing_in_the_batch_that_turns_it_off_is_not_shown_run() {
    let (mut c, tx, _bob) = Chat::typing_bob(true);
    let own = c.own_phone();
    let a = c.pool.run_until(Alice::new());
    c.push_from(&tx, &a, 0, 1, &text("hi", T0 - 1000), T0 - 1000);
    c.take_events();
    let typing = c.envelope_from(&a, 1, &started(T0 + 2), T0 + 2);
    let off = c.own_envelope(&own, 3, configuration(Some(false)));
    c.push_batch(&tx, vec![(2, typing), (3, off)]);
    assert_eq!(c.typing(), Some(false));
    assert!(typing_events(&c.take_events()).is_empty());
    c.pool.run_until(c.client.lock());
}

/// No setting stored yet (never read): off, Desktop's default.
#[test]
fn no_typing_before_the_setting_is_read() {
    on_big_stack(no_typing_before_the_setting_is_read_run);
}

fn no_typing_before_the_setting_is_read_run() {
    let (mut c, mut bob) = Chat::typing_bob_setting(None, 0);
    let (tx, _) = c.typing_connect();
    assert_eq!(c.typing(), None);
    c.take_events();
    let _ = c.alice_typing(&tx, 1);
    assert!(typing_events(&c.take_events()).is_empty());
    c.compose(&bob.id.clone(), true);
    c.pass(2 * REFRESH_MS);
    assert!(c.sent_to_bob(&mut bob).is_empty());
    c.pool.run_until(c.client.lock());
}

/// [Configuration off, STARTED] in one batch: the STARTED is not shown.
#[test]
fn typing_after_the_configuration_off_in_one_batch_is_not_shown() {
    on_big_stack(typing_after_the_configuration_off_in_one_batch_is_not_shown_run);
}

fn typing_after_the_configuration_off_in_one_batch_is_not_shown_run() {
    let (mut c, tx, _bob) = Chat::typing_bob(true);
    let own = c.own_phone();
    let a = c.pool.run_until(Alice::new());
    c.push_from(&tx, &a, 0, 1, &text("hi", T0 - 1000), T0 - 1000);
    c.take_events();
    let off = c.own_envelope(&own, 2, configuration(Some(false)));
    let typing = c.envelope_from(&a, 1, &started(T0 + 3), T0 + 3);
    c.push_batch(&tx, vec![(2, off), (3, typing)]);
    assert_eq!(c.typing(), Some(false));
    assert!(typing_events(&c.take_events()).is_empty());
    c.pool.run_until(c.client.lock());
}

/// While the setting stays off, a storage sync does no typing work (no
/// `setting_off`, no wake of the typing workers); a change does.
#[test]
fn storage_sync_while_off_does_no_typing_work() {
    on_big_stack(storage_sync_while_off_does_no_typing_work_run);
}

fn storage_sync_while_off_does_no_typing_work_run() {
    let (mut c, _bob) = Chat::typing_bob_offline(false);
    c.e.world.storage.on.set(true);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: false,
            pins: vec![],
        }],
    );
    let (tx, _) = c.typing_connect();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.typing(), Some(false));
    let before = c.client.session().unwrap().typing_wake.count();
    c.storage_typing(&own, &tx, 1, 4, false, vec![]);
    assert_eq!(c.client.session().unwrap().typing_wake.count(), before);
    // On, then off again: that change does the work.
    c.storage_typing(&own, &tx, 2, 5, true, vec![]);
    assert_eq!(c.typing(), Some(true));
    let on = c.client.session().unwrap().typing_wake.count();
    c.storage_typing(&own, &tx, 3, 6, false, vec![]);
    assert_eq!(c.typing(), Some(false));
    assert!(c.client.session().unwrap().typing_wake.count() > on);
    c.pool.run_until(c.client.lock());
}

/// A storage sync whose commit fails after staging "on" (the test backend
/// writes through, so the vault keeps it, as a backend that makes a
/// buffered write durable at the next commit would): the next "off" still
/// does the full work and clears the typers shown meanwhile.
#[test]
fn off_after_a_failed_storage_commit_clears_the_typers() {
    on_big_stack(off_after_a_failed_storage_commit_clears_the_typers_run);
}

fn off_after_a_failed_storage_commit_clears_the_typers_run() {
    let (mut c, _bob) = Chat::typing_bob_offline(false);
    c.e.world.storage.on.set(true);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: false,
            pins: vec![],
        }],
    );
    let (tx, _) = c.typing_connect();
    let own = c.own_phone();
    c.sync();
    assert_eq!(c.typing(), Some(false));
    // v4 turns it on, but its commit fails.
    publish(
        &c.e.world,
        &MASTER,
        4,
        &[Rec::Account {
            typing: true,
            pins: vec![],
        }],
    );
    c.phone_syncs(&own, &tx, 1, fetch_latest());
    c.e.backend.fail_flush.set(true);
    c.sync();
    c.e.backend.fail_flush.set(false);
    assert!(c.client.session().is_ok(), "the session goes on");
    assert_eq!(c.typing(), Some(true), "the staged value was kept");
    // A typer is shown (the gate reads the vault) …
    c.take_events();
    let (_a, a_id) = c.alice_typing(&tx, 2);
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&a_id, true)]
    );
    // … and the next "off" clears it at once.
    c.phone_syncs(&own, &tx, 4, configuration(Some(false)));
    assert_eq!(c.typing(), Some(false));
    assert_eq!(c.take_events(), vec![typing_json(&a_id, false)]);
    c.pool.run_until(c.client.lock());
}

// ---- Final review M7: a block clears that sender's typers at once ----

/// A Blocked sync from our phone naming `acis` and groups `groups` (their
/// identifiers).
fn blocked_sync(acis: &[Aci], groups: &[[u8; 32]]) -> sp::sync_message::Content {
    use sp::sync_message::blocked::{BlockedAci, BlockedGroup};
    sp::sync_message::Content::Blocked(sp::sync_message::Blocked {
        blocked_acis: acis
            .iter()
            .map(|a| BlockedAci {
                aci_binary: Some(a.service_id_binary()),
                timestamp: Some(T0),
            })
            .collect(),
        blocked_groups: groups
            .iter()
            .map(|g| BlockedGroup {
                group_id: Some(g.to_vec()),
                timestamp: Some(T0),
            })
            .collect(),
        ..Default::default()
    })
}

/// Desktop's row switches to "Blocked" at once (ConversationListItem
/// L136-151): the blocked sender's dots go with the Blocked sync's batch,
/// another typer's stay.
#[test]
fn a_blocked_sync_clears_that_senders_typers_at_once() {
    on_big_stack(a_blocked_sync_clears_that_senders_typers_at_once_run);
}

fn a_blocked_sync_clears_that_senders_typers_at_once_run() {
    let (mut c, tx, _bob) = Chat::typing_bob(true);
    let own = c.own_phone();
    let (a, a_id) = c.alice_typing(&tx, 1);
    let b = c.pool.run_until(Alice::new());
    let b_id = b.aci.service_id_string();
    c.push_from(&tx, &b, 2, 3, &text("hi", T0 - 1000), T0 - 1000);
    c.accept(&b_id);
    c.push_from(&tx, &b, 2, 4, &started(T0 + 4), T0 + 4);
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&a_id, true), typing_json(&b_id, true)]
    );
    c.phone_syncs(&own, &tx, 5, blocked_sync(&[a.aci], &[]));
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&a_id, false)],
        "at once, not after 15 s"
    );
    c.pass(TYPING_TIMEOUT_MS);
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&b_id, false)],
        "the other typer expires as usual"
    );
    c.pool.run_until(c.client.lock());
}

/// A group blocked by the Blocked sync: every typer in it goes off.
#[test]
fn a_blocked_group_clears_its_typers_at_once() {
    on_big_stack(a_blocked_group_clears_its_typers_at_once_run);
}

fn a_blocked_group_clears_its_typers_at_once_run() {
    const KEY: [u8; 32] = [0x4f; 32];
    let (mut c, tx, _bob) = Chat::typing_bob(true);
    let own = c.own_phone();
    let a = c.pool.run_until(Alice::new());
    let aid = a.aci.service_id_string();
    c.push_from(&tx, &a, 0, 1, &text("hi", T0 - 1000), T0 - 1000);
    c.accept(&aid);
    let me = c.phone.aci;
    let store = c.client.store().unwrap();
    let gid = crate::receive::group_conversation_id(&KEY);
    let mut s = crate::testutil::sample_group_state();
    s.announcements_only = false;
    s.terminated = false;
    s.our_status = crate::groups::state::MembershipStatus::Member { admin: false };
    s.members = vec![(me, false), (a.aci, false)];
    s.endorsements = None;
    c.pool.run_until(async {
        crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: None,
                master_key: KEY,
                state: Some(s),
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
    });
    c.accept(&gid);
    let group_typing = sp::Content {
        content: Some(sp::content::Content::TypingMessage(sp::TypingMessage {
            timestamp: Some(T0),
            action: Some(0),
            group_id: Some(crate::receive::group_identifier(&KEY).to_vec()),
        })),
        ..Default::default()
    };
    c.push_from(&tx, &a, 0, 2, &group_typing, T0);
    c.push_from(&tx, &a, 0, 3, &started(T0 + 1), T0 + 1);
    let on = json!({"type": "typing", "convId": gid, "sender": aid, "on": true});
    assert_eq!(
        typing_events(&c.take_events()),
        vec![on, typing_json(&aid, true)]
    );
    c.phone_syncs(
        &own,
        &tx,
        4,
        blocked_sync(&[], &[crate::receive::group_identifier(&KEY)]),
    );
    let off = json!({"type": "typing", "convId": gid, "sender": aid, "on": false});
    assert_eq!(
        typing_events(&c.take_events()),
        vec![off],
        "the group's typer only; Alice's own chat is not blocked"
    );
    c.pool.run_until(c.client.lock());
}

/// A contact blocked by a storage sync: its dots go after the sync's
/// commit, as for the setting.
#[test]
fn a_storage_sync_block_clears_that_senders_typers_at_once() {
    on_big_stack(a_storage_sync_block_clears_that_senders_typers_at_once_run);
}

fn a_storage_sync_block_clears_that_senders_typers_at_once_run() {
    let (mut c, _bob) = Chat::typing_bob_offline(true);
    c.e.world.storage.on.set(true);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: true,
            pins: vec![],
        }],
    );
    let (tx, _) = c.typing_connect();
    let own = c.own_phone();
    c.sync();
    let (a, a_id) = c.alice_typing(&tx, 1);
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&a_id, true)]
    );
    publish(
        &c.e.world,
        &MASTER,
        4,
        &[
            Rec::Account {
                typing: true,
                pins: vec![],
            },
            Rec::Contact {
                aci: a.aci,
                blocked: true,
                whitelisted: true,
                hidden: false,
                blocked_at: T0,
            },
        ],
    );
    c.phone_syncs(&own, &tx, 3, fetch_latest());
    c.sync();
    assert!(c.blocked().sender_blocked(&a.aci, None), "stored");
    assert_eq!(
        typing_events(&c.take_events()),
        vec![typing_json(&a_id, false)],
        "at once, not after 15 s"
    );
    c.pool.run_until(c.client.lock());
}
