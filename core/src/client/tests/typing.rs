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
