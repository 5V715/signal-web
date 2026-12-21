// SPDX-License-Identifier: AGPL-3.0-only

//! Reactions, edits and deletes for everyone through the client
//! (signal-facts 6.4-6.6): refused in the core before anything is stored
//! or sent, applied locally as the receive path applies our other device's
//! action, then sent through the vault-backed retry queue.

use super::compose::{is_err, message_puts, msg, put_group_with, put_msg};
use super::*;
use crate::model::{ConversationKind, Message, MessageStatus, Reaction, Revision};
use crate::send::queue::{ActionEntry, ActionKind, ActionQueue, MAX_ACTIONS};

const THUMBS: &str = "\u{1F44D}";
const HEART: &str = "\u{2764}\u{FE0F}";
const DAY: u64 = 86_400_000;

/// A linked, connected client with Bob registered on the server (one
/// device) and a message of his and one of ours in his chat.
struct Chat {
    pool: LocalPool,
    e: Env,
    client: C,
    phone: Phone,
    bob: String,
    events: Rc<RefCell<Vec<Value>>>,
}

fn add_bob(pool: &mut LocalPool, e: &Env) -> String {
    let bob = random_aci().service_id_string();
    let remote = pool.run_until(crate::send::tests::Remote::new(&[1]));
    e.world
        .recipients
        .borrow_mut()
        .insert(bob.clone(), remote.keys_json(None));
    bob
}

fn connected() -> Chat {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let bob = add_bob(&mut pool, &e);
    Chat {
        pool,
        e,
        client,
        phone,
        bob,
        events,
    }
}

impl Chat {
    fn me(&self) -> String {
        self.phone.aci.service_id_string()
    }

    fn put(&mut self, m: &Message) {
        put_msg(&mut self.pool, &self.client, m, ConversationKind::Direct);
    }

    /// Bob's message at `ts`.
    fn theirs(&mut self, ts: u64) -> Message {
        let m = msg(&self.bob, &self.bob.clone(), ts, "hi there", false);
        self.put(&m);
        m
    }

    /// Our message to Bob at `ts`.
    fn ours(&mut self, ts: u64) -> Message {
        let me = self.me();
        let m = msg(&self.bob, &me, ts, "my words", true);
        self.put(&m);
        m
    }

    fn stored(&mut self, m: &Message) -> Message {
        let store = self.client.store().unwrap();
        self.pool
            .run_until(crate::receive::get_message(&store, &m.conv_id, &m.id))
            .unwrap()
            .unwrap()
    }

    fn sends(&self) -> usize {
        self.e
            .world
            .requests_to("PUT", &format!("/v1/messages/{}", self.bob))
            .len()
    }

    fn queue(&mut self) -> ActionQueue {
        self.pool.run_until(self.client.queued_actions())
    }

    fn updated(&self, id: &str) -> Vec<Value> {
        self.events
            .borrow()
            .iter()
            .filter(|e| e["type"] == "messageUpdated" && e["message"]["id"] == json!(id))
            .cloned()
            .collect()
    }
}

fn status(r: Result<String, CoreError>) -> String {
    let v: Value = serde_json::from_str(&r.unwrap()).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 1, "only the status: {v}");
    v["status"].as_str().unwrap().to_owned()
}

fn our_reaction(m: &Message, me: &str) -> Option<Reaction> {
    m.reactions.iter().find(|r| r.reactor == me).cloned()
}

#[test]
fn reaction_sent_and_applied_locally() {
    let mut c = connected();
    let m = c.theirs(T0 - 1000);
    let r = c
        .pool
        .run_until(c.client.send_reaction(&m.id, THUMBS, false));
    assert_eq!(status(r), "sent");
    assert_eq!(c.sends(), 1);
    // Stored as our other device's reaction would be: ours, the emoji, the
    // reaction's own timestamp.
    let stored = c.stored(&m);
    let me = c.me();
    let mine = our_reaction(&stored, &me).expect("our reaction");
    assert_eq!(mine.emoji, THUMBS);
    assert!(mine.sent_ts >= T0);
    let ev = c.updated(&m.id);
    assert!(!ev.is_empty(), "the bubble is updated");
    assert_eq!(
        ev.last().unwrap()["message"]["reactions"]["chips"][0]["mine"],
        true
    );
    assert!(c.queue().entries.is_empty(), "nothing left to retry");
    // Another emoji replaces it (Desktop: one reaction per reactor).
    let r = c
        .pool
        .run_until(c.client.send_reaction(&m.id, HEART, false));
    assert_eq!(status(r), "sent");
    let stored = c.stored(&m);
    assert_eq!(stored.reactions.len(), 1);
    assert_eq!(our_reaction(&stored, &me).unwrap().emoji, HEART);
    assert_eq!(c.sends(), 2);
    c.pool.run_until(c.client.lock());
}

#[test]
fn reaction_removal_sent() {
    let mut c = connected();
    let m = c.theirs(T0 - 1000);
    let me = c.me();
    // Nothing to remove yet: refused, nothing sent.
    let r = c
        .pool
        .run_until(c.client.send_reaction(&m.id, THUMBS, true));
    assert!(is_err(&r, ERR_NO_REACTION), "{r:?}");
    status(
        c.pool
            .run_until(c.client.send_reaction(&m.id, THUMBS, false)),
    );
    // Removing another emoji than ours is refused too.
    let r = c.pool.run_until(c.client.send_reaction(&m.id, HEART, true));
    assert!(is_err(&r, ERR_NO_REACTION), "{r:?}");
    assert_eq!(c.sends(), 1);
    let r = c
        .pool
        .run_until(c.client.send_reaction(&m.id, THUMBS, true));
    assert_eq!(status(r), "sent");
    assert_eq!(c.sends(), 2);
    assert_eq!(our_reaction(&c.stored(&m), &me), None);
    c.pool.run_until(c.client.lock());
}

#[test]
fn invalid_emoji_refused() {
    let mut c = connected();
    let m = c.theirs(T0 - 1000);
    let before = c.stored(&m);
    for bad in [
        "",
        "x",
        "\u{1F44D}\u{1F44D}",
        ":+1:",
        &"\u{1F44D}".repeat(40),
    ] {
        let r = c.pool.run_until(c.client.send_reaction(&m.id, bad, false));
        assert!(is_err(&r, ERR_BAD_EMOJI), "{r:?}");
    }
    // Bad targets: forged, missing, deleted, our own `Failed` message.
    let mut gone = c.ours(T0 - 900);
    gone.deleted = true;
    gone.body.clear();
    gone.attachments.clear();
    c.put(&gone);
    let mut failed = c.ours(T0 - 800);
    failed.status = MessageStatus::Failed;
    c.put(&failed);
    for target in [
        String::new(),
        "x".repeat(300),
        format!("{}.{}", c.bob, T0 - 1),
        gone.id.clone(),
        failed.id.clone(),
    ] {
        let r = c
            .pool
            .run_until(c.client.send_reaction(&target, THUMBS, false));
        assert!(is_err(&r, ERR_BAD_TARGET), "{r:?}");
    }
    assert_eq!(c.sends(), 0);
    assert_eq!(c.stored(&m), before);
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn edit_own_message_within_limits() {
    let mut c = connected();
    let m = c.ours(T0 - DAY + 1);
    let r = c
        .pool
        .run_until(c.client.send_edit(&m.id, "better words", &[]));
    assert_eq!(status(r), "sent");
    assert_eq!(c.sends(), 1);
    // Applied as our other device's edit: new body, the old one kept as a
    // revision, the message's id and timestamp unchanged.
    let stored = c.stored(&m);
    assert_eq!(stored.body, "better words");
    assert_eq!(stored.revisions.len(), 1);
    assert_eq!(stored.revisions[0].body, "my words");
    assert_eq!(stored.revisions[0].ts, m.ts);
    assert!(stored.edited_at.unwrap() >= T0);
    assert_eq!(stored.ts, m.ts);
    let ev = c.updated(&m.id);
    assert_eq!(ev.last().unwrap()["message"]["edited"], true);
    // Up to the tenth edit.
    for i in 2..=10 {
        let r = c
            .pool
            .run_until(c.client.send_edit(&m.id, &format!("take {i}"), &[]));
        assert_eq!(status(r), "sent", "edit {i}");
    }
    assert_eq!(c.stored(&m).revisions.len(), 10);
    assert_eq!(c.sends(), 10);

    // Note to Self has no 24 h window.
    let me = c.me();
    let note = msg(&me, &me, T0 - 3 * DAY, "note", true);
    c.put(&note);
    let r = c.pool.run_until(c.client.send_edit(&note.id, "note!", &[]));
    assert_eq!(status(r), "sent");
    assert_eq!(c.stored(&note).body, "note!");
    c.pool.run_until(c.client.lock());
}

#[test]
fn edit_refused_not_ours_too_old_or_too_many() {
    let mut c = connected();
    let theirs = c.theirs(T0 - 1000);
    let old = c.ours(T0 - DAY);
    let mut many = c.ours(T0 - 900);
    many.revisions = (0..10)
        .map(|i| Revision {
            ts: T0 - 900 + i,
            body: format!("v{i}"),
            attachments: vec![],
        })
        .collect();
    many.edited_at = Some(T0 - 800);
    c.put(&many);
    let mut gone = c.ours(T0 - 700);
    gone.deleted = true;
    gone.body.clear();
    c.put(&gone);
    let mut bare = c.ours(T0 - 600);
    bare.body.clear();
    bare.attachments = vec![super::compose::image("image/png", None)];
    c.put(&bare);
    let mut unsent = c.ours(T0 - 500);
    unsent.status = MessageStatus::Failed;
    c.put(&unsent);
    let fine = c.ours(T0 - 400);
    let cases: Vec<(&Message, &str, &str)> = vec![
        (&theirs, "x", ERR_NOT_OWN),
        (&old, "x", ERR_TOO_OLD),
        (&many, "x", ERR_TOO_MANY_EDITS),
        (&gone, "x", ERR_BAD_TARGET),
        (&bare, "x", ERR_NOT_EDITABLE),
        (&unsent, "x", ERR_NOT_EDITABLE),
        (&fine, "", "empty message"),
    ];
    for (m, text, want) in cases {
        let before = c.stored(m);
        let r = c.pool.run_until(c.client.send_edit(&m.id, text, &[]));
        assert!(is_err(&r, want), "{want}: {r:?}");
        assert_eq!(c.stored(m), before, "{want}: unchanged");
    }
    let r = c
        .pool
        .run_until(c.client.send_edit(&fine.id, &"x".repeat(2049), &[]));
    assert!(is_err(&r, "message body too long"), "{r:?}");
    let r = c.pool.run_until(c.client.send_edit("forged", "x", &[]));
    assert!(is_err(&r, ERR_BAD_TARGET), "{r:?}");
    // Mentions only name members of a group (a direct chat has none).
    let r = c.pool.run_until(c.client.send_edit(
        &fine.id,
        "\u{FFFC}",
        &[super::compose::mention(0, "00")],
    ));
    assert!(is_err(&r, ERR_BAD_MENTION), "{r:?}");
    assert_eq!(c.sends(), 0, "nothing was sent");
    assert!(c.queue().entries.is_empty(), "nothing was queued");
    c.pool.run_until(c.client.lock());
}

#[test]
fn delete_own_message_wipes_locally_and_sends() {
    let mut c = connected();
    let m = c.ours(T0 - DAY);
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert_eq!(status(r), "sent");
    assert_eq!(c.sends(), 1);
    let stored = c.stored(&m);
    assert!(stored.deleted);
    assert!(stored.body.is_empty() && stored.attachments.is_empty());
    assert_eq!(stored.status, MessageStatus::Sent);
    let ev = c.updated(&m.id);
    assert_eq!(ev.last().unwrap()["message"]["deleted"], true);
    assert!(c.queue().entries.is_empty());
    // A failed message of ours can be deleted too (Desktop): its
    // tombstone does not read as a failed delete.
    let mut failed = c.ours(T0 - 100);
    failed.status = MessageStatus::Failed;
    c.put(&failed);
    assert_eq!(
        status(c.pool.run_until(c.client.send_delete(&failed.id))),
        "sent"
    );
    let t = c.stored(&failed);
    assert!(t.deleted);
    assert_eq!(t.status, MessageStatus::Sent);
    // A tombstone whose delete gave up ("Retry Delete for Everyone") is
    // sent again, without a second local wipe; once it went, not again.
    let mut gave_up = t.clone();
    gave_up.status = MessageStatus::Failed;
    c.put(&gave_up);
    let sends = c.sends();
    assert_eq!(
        status(c.pool.run_until(c.client.send_delete(&gave_up.id))),
        "sent"
    );
    assert_eq!(c.sends(), sends + 1);
    assert_eq!(c.stored(&gave_up).status, MessageStatus::Sent);
    let r = c.pool.run_until(c.client.send_delete(&gave_up.id));
    assert!(is_err(&r, ERR_BAD_TARGET), "{r:?}");
    c.pool.run_until(c.client.lock());
}

#[test]
fn delete_refused_not_ours_or_too_old() {
    let mut c = connected();
    let theirs = c.theirs(T0 - 1000);
    let old = c.ours(T0 - DAY - 1);
    let me = c.me();
    let note = msg(&me, &me, T0 - 10, "note", true);
    c.put(&note);
    let mut gone = c.ours(T0 - 700);
    gone.deleted = true;
    gone.body.clear();
    c.put(&gone);
    for (m, want) in [
        (&theirs, ERR_NOT_OWN),
        (&old, ERR_TOO_OLD),
        (&note, ERR_NOTE_TO_SELF),
        (&gone, ERR_BAD_TARGET),
    ] {
        let before = c.stored(m);
        let r = c.pool.run_until(c.client.send_delete(&m.id));
        assert!(is_err(&r, want), "{want}: {r:?}");
        assert_eq!(c.stored(m), before);
    }
    assert_eq!(c.sends(), 0);
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

/// A linked client that is not connected, with Bob registered.
fn offline() -> Chat {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let bob = add_bob(&mut pool, &e);
    Chat {
        pool,
        e,
        client,
        phone,
        bob,
        events: Rc::default(),
    }
}

impl Chat {
    /// Lock, unlock and connect again (the queue's entries come back).
    fn relock_and_connect(&mut self) {
        self.pool.run_until(self.client.lock());
        let again = self
            .pool
            .run_until(Client::unlock(
                self.e.backend.clone(),
                self.e.factory.clone(),
                self.e.clock.clone(),
                PASS,
            ))
            .unwrap();
        again.set_test_roots(self.e.roots());
        again.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
        self.client = again;
    }

    fn connect(&mut self) {
        let (_push_tx, push_rx) = mpsc::unbounded();
        *self.e.world.pushes.borrow_mut() = Some(push_rx);
        let (sink, events) = events_sink();
        self.events = events;
        let _done = spawn_run(&self.pool, self.client.connect(sink).unwrap());
        self.pool.run_until_stalled();
        std::mem::forget(_push_tx);
    }
}

#[test]
fn delete_while_offline_survives_lock_in_queue() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert_eq!(status(r), "queued");
    // The wipe is done and committed, whatever happens to the send.
    assert!(c.stored(&m).deleted);
    let q = c.queue();
    assert_eq!(q.entries.len(), 1);
    let e = &q.entries[0];
    assert!(
        matches!(&e.kind, ActionKind::Delete { target, target_ts } if *target == m.id && *target_ts == m.ts)
    );
    let ts = e.ts;
    assert_eq!(e.attempts, 1, "the first try failed");

    c.relock_and_connect();
    assert!(c.stored(&m).deleted, "still wiped after the lock");
    assert_eq!(c.queue().entries.len(), 1, "still queued after the lock");
    assert_eq!(c.sends(), 0);
    // The connection sends it, with its own timestamp, and it leaves the
    // queue.
    c.connect();
    let puts =
        c.e.world
            .requests_to("PUT", &format!("/v1/messages/{}", c.bob));
    assert_eq!(puts.len(), 1);
    let body: Value = serde_json::from_slice(&puts[0].1).unwrap();
    assert_eq!(body["timestamp"], ts);
    assert!(c.queue().entries.is_empty());
    assert_eq!(c.stored(&m).status, MessageStatus::Sent);
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_failed_action_is_retried_with_backoff_on_the_connection() {
    let mut c = offline();
    let m = c.theirs(T0 - 1000);
    let r = c
        .pool
        .run_until(c.client.send_reaction(&m.id, THUMBS, false));
    assert_eq!(status(r), "queued");
    let ts = c.queue().entries[0].ts;
    c.connect();
    assert_eq!(c.sends(), 1, "sent once connected");
    assert!(c.queue().entries.is_empty());
    let puts =
        c.e.world
            .requests_to("PUT", &format!("/v1/messages/{}", c.bob));
    let body: Value = serde_json::from_slice(&puts[0].1).unwrap();
    assert_eq!(body["timestamp"], ts, "the same timestamp");
    c.pool.run_until(c.client.lock());
}

#[test]
fn actions_given_up_after_a_day_fall_back_as_desktop() {
    let mut c = offline();
    let me = c.me();
    let edited = c.ours(T0 - 1000);
    let deleted = c.ours(T0 - 900);
    let mut theirs = c.theirs(T0 - 800);
    theirs.reactions = vec![Reaction {
        reactor: me.clone(),
        emoji: HEART.into(),
        sent_ts: T0 - 700,
    }];
    c.put(&theirs);
    for r in [
        c.pool
            .run_until(c.client.send_edit(&edited.id, "changed", &[])),
        c.pool.run_until(c.client.send_delete(&deleted.id)),
        c.pool
            .run_until(c.client.send_reaction(&theirs.id, THUMBS, false)),
    ] {
        assert_eq!(status(r), "queued");
    }
    assert_eq!(our_reaction(&c.stored(&theirs), &me).unwrap().emoji, THUMBS);
    assert_eq!(c.queue().entries.len(), 3);
    // A day later, still never sent: given up.
    c.e.clock.advance(DAY);
    c.connect();
    assert_eq!(c.sends(), 0, "nothing goes out after a day");
    assert!(c.queue().entries.is_empty());
    // The edit stays applied, marked failed ("Not sent").
    let e = c.stored(&edited);
    assert_eq!(
        (e.body.as_str(), e.status),
        ("changed", MessageStatus::Failed)
    );
    // The delete stays done; its tombstone reads as a failed delete.
    let d = c.stored(&deleted);
    assert!(d.deleted);
    assert_eq!(d.status, MessageStatus::Failed);
    // The reaction that reached nobody is dropped: our last one shows.
    let t = c.stored(&theirs);
    assert_eq!(our_reaction(&t, &me).unwrap().emoji, HEART);
    assert_eq!(our_reaction(&t, &me).unwrap().sent_ts, T0 - 700);
    for id in [&edited.id, &deleted.id, &theirs.id] {
        assert!(!c.updated(id).is_empty(), "the bubble is updated");
    }
    // Its retry is past the 24 h window now (Desktop's
    // `canRetrySendDeleteForEveryone` checks the age too).
    let r = c.pool.run_until(c.client.send_delete(&deleted.id));
    assert!(is_err(&r, ERR_TOO_OLD), "{r:?}");
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_full_queue_refuses_before_anything_is_stored() {
    let mut c = offline();
    let m = c.theirs(T0 - 1000);
    let mine = c.ours(T0 - 900);
    // Fill the queue (entries for another message).
    let store = c.client.store().unwrap();
    let q = ActionQueue {
        entries: (0..MAX_ACTIONS as u64)
            .map(|i| ActionEntry {
                conv: c.bob.clone(),
                ts: 10 + i,
                kind: ActionKind::Delete {
                    target: format!("{}.{}", c.me(), 5),
                    target_ts: 5,
                },
                created_ms: T0,
                attempts: 1,
                due_ms: u64::MAX,
                pending: None,
                reached: false,
            })
            .collect(),
    };
    c.pool.run_until(async {
        store
            .put_encoded(crate::client::NS, "action-queue", &q.encode().unwrap())
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    let before = (c.stored(&m), c.stored(&mine));
    for r in [
        c.pool
            .run_until(c.client.send_reaction(&m.id, THUMBS, false)),
        c.pool.run_until(c.client.send_edit(&mine.id, "x", &[])),
        c.pool.run_until(c.client.send_delete(&mine.id)),
    ] {
        assert!(is_err(&r, ERR_QUEUE_FULL), "{r:?}");
    }
    assert_eq!((c.stored(&m), c.stored(&mine)), before);
    assert_eq!(c.queue().entries.len(), MAX_ACTIONS);
    c.pool.run_until(c.client.lock());
}

#[test]
fn reset_wipes_the_queue() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    status(c.pool.run_until(c.client.send_delete(&m.id)));
    assert_eq!(c.queue().entries.len(), 1);
    let store = c.client.store().unwrap();
    c.pool
        .run_until(c.client.reset_data(RESET_CONFIRM))
        .unwrap();
    let left =
        c.pool
            .run_until(store.get_with(crate::client::NS, "action-queue", ActionQueue::decode));
    assert!(matches!(left, Ok(None) | Err(_)), "no queue left");
}

#[test]
fn group_actions_go_to_the_group() {
    let mut c = connected();
    let bob = random_aci();
    let gid = put_group_with(
        &mut c.pool,
        &c.client,
        [0x42; 32],
        c.phone.aci,
        &[bob],
        &[Some("Bob")],
    );
    let me = c.me();
    let m = msg(&gid, &me, T0 - 100, "group words", true);
    put_msg(&mut c.pool, &c.client, &m, ConversationKind::Group);
    // The client test server has no group endpoints: the group refresh
    // fails, so the edit is applied and queued (the wire is tested in
    // `send::tests::group_tests`).
    let r = c.pool.run_until(c.client.send_edit(&m.id, "edited", &[]));
    assert_eq!(status(r), "queued");
    assert_eq!(c.stored(&m).body, "edited");
    let q = c.queue();
    assert_eq!(q.entries.len(), 1);
    assert_eq!(q.entries[0].conv, gid);
    assert_eq!(message_puts(&c.e.world), 0);
    c.pool.run_until(c.client.lock());
}

#[test]
fn action_errors_are_fixed_strings() {
    for t in &ACTION_ERRORS[..12] {
        assert_eq!(action_error_text(&CoreError::Protocol((*t).to_owned())), *t);
    }
    let id = random_aci().service_id_string();
    for e in [
        CoreError::Protocol(format!("something about {id}")),
        CoreError::Network(format!("send failed: HTTP 500 {id}")),
        CoreError::Storage("disk".into()),
        CoreError::Decode(id.clone()),
    ] {
        let t = action_error_text(&e);
        assert!(ACTION_ERRORS.contains(&t) && !t.contains(&id), "{t}");
    }
    assert_eq!(
        action_error_text(&CoreError::Storage("locked".into())),
        "locked"
    );
    assert_eq!(
        action_error_text(&CoreError::Protocol("not linked".into())),
        "locked"
    );
}
