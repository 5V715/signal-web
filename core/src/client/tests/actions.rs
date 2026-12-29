// SPDX-License-Identifier: AGPL-3.0-only

//! Reactions, edits and deletes for everyone through the client
//! (signal-facts 6.4-6.6): refused in the core before anything is stored
//! or sent, applied locally as the receive path applies our other device's
//! action, then sent through the vault-backed retry queue.

use super::compose::{call_line, is_err, message_puts, msg, put_group_with, put_msg};
use super::*;
use crate::model::{ConversationKind, Message, MessageStatus, Reaction, Revision};
use crate::send::queue::{ActionEntry, ActionKind, ActionQueue, MAX_ACTIONS, backoff_ms};

const THUMBS: &str = "\u{1F44D}";
const HEART: &str = "\u{2764}\u{FE0F}";
const DAY: u64 = 86_400_000;

/// A linked, connected client with Bob registered on the server (one
/// device) and a message of his and one of ours in his chat.
pub(super) struct Chat {
    pub(super) pool: LocalPool,
    pub(super) e: Env,
    pub(super) client: C,
    pub(super) phone: Phone,
    pub(super) bob: String,
    pub(super) events: Rc<RefCell<Vec<Value>>>,
}

pub(super) fn add_bob(pool: &mut LocalPool, e: &Env) -> String {
    let bob = random_aci().service_id_string();
    let remote = pool.run_until(crate::send::tests::Remote::new(&[1]));
    e.world
        .recipients
        .borrow_mut()
        .insert(bob.clone(), remote.keys_json(None));
    bob
}

pub(super) fn connected() -> Chat {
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
    pub(super) fn me(&self) -> String {
        self.phone.aci.service_id_string()
    }

    pub(super) fn put(&mut self, m: &Message) {
        put_msg(&mut self.pool, &self.client, m, ConversationKind::Direct);
    }

    /// Bob's message at `ts`.
    pub(super) fn theirs(&mut self, ts: u64) -> Message {
        let m = msg(&self.bob, &self.bob.clone(), ts, "hi there", false);
        self.put(&m);
        m
    }

    /// Our message to Bob at `ts`.
    pub(super) fn ours(&mut self, ts: u64) -> Message {
        let me = self.me();
        let m = msg(&self.bob, &me, ts, "my words", true);
        self.put(&m);
        m
    }

    pub(super) fn stored(&mut self, m: &Message) -> Message {
        let store = self.client.store().unwrap();
        self.pool
            .run_until(crate::receive::get_message(&store, &m.conv_id, &m.id))
            .unwrap()
            .unwrap()
    }

    pub(super) fn sends(&self) -> usize {
        self.e
            .world
            .requests_to("PUT", &format!("/v1/messages/{}", self.bob))
            .len()
    }

    pub(super) fn queue(&mut self) -> ActionQueue {
        self.pool.run_until(self.client.queued_actions())
    }

    pub(super) fn updated(&self, id: &str) -> Vec<Value> {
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
            ranges: vec![],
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
    assert_eq!(stored.delete_failed, None);
    let ev = c.updated(&m.id);
    assert_eq!(ev.last().unwrap()["message"]["deleted"], true);
    assert!(c.queue().entries.is_empty());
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
pub(super) fn offline() -> Chat {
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
    pub(super) fn relock_and_connect(&mut self) {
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

    pub(super) fn connect(&mut self) {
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
    // The edit stays applied, marked failed ("Not sent") apart from the
    // original's send state.
    let e = c.stored(&edited);
    assert_eq!(e.body, "changed");
    assert_eq!(e.edit_failed, e.edited_at);
    assert_eq!(e.status, MessageStatus::Sent);
    // The delete stays done; its tombstone carries the failed delete
    // (apart from the send state), naming the version it targeted.
    let d = c.stored(&deleted);
    assert!(d.deleted);
    assert_eq!(d.delete_failed, Some(deleted.ts));
    assert_eq!(d.status, MessageStatus::Sent);
    // The reaction that reached nobody is dropped: our last one shows.
    let t = c.stored(&theirs);
    assert_eq!(our_reaction(&t, &me).unwrap().emoji, HEART);
    assert_eq!(our_reaction(&t, &me).unwrap().sent_ts, T0 - 700);
    for id in [&edited.id, &deleted.id, &theirs.id] {
        assert!(!c.updated(id).is_empty(), "the bubble is updated");
    }
    // Its retry is past the 24 h window now (Desktop's
    // `canRetrySendDeleteForEveryone` checks the age too).
    let r = c.pool.run_until(c.client.retry_action(&deleted.id));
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
                sync_owed: false,
                delivered: vec![],
                synced: false,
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
    let key = kept_key(&c.client, crate::client::NS, "action-queue");
    assert!(raw_has(&c.e, &key), "the queue is in the vault");
    c.pool
        .run_until(c.client.reset_data(RESET_CONFIRM))
        .unwrap();
    assert!(!raw_has(&c.e, &key), "the queue record left the vault");
    assert!(
        c.e.backend.inner.raw_entries().is_empty(),
        "the vault is empty"
    );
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
fn default_reactions_are_desktops_six_parents() {
    // Desktop's `DEFAULT_PREFERRED_REACTION_EMOJI` in order (signal-facts
    // 6.6), each a parent of the emoji table (the default skin tone); the
    // UI's protocol.ts DEFAULT_REACTIONS mirrors this list.
    assert_eq!(
        DEFAULT_REACTIONS,
        [
            "\u{2764}\u{FE0F}",
            "\u{1F44D}",
            "\u{1F44E}",
            "\u{1F602}",
            "\u{1F62E}",
            "\u{1F622}"
        ]
    );
    for e in DEFAULT_REACTIONS {
        assert!(crate::emoji::is_emoji(e));
        assert_eq!(crate::emoji::parent(e), Some(e));
    }
    assert_eq!(DEFAULT_REACTIONS[0], HEART);
    assert_eq!(DEFAULT_REACTIONS[1], THUMBS);
}

#[test]
fn action_errors_are_fixed_strings() {
    assert_eq!(
        &ACTION_ERRORS[..ACTION_REFUSALS.len()],
        &ACTION_REFUSALS[..]
    );
    assert_eq!(
        &ACTION_ERRORS[ACTION_REFUSALS.len()..],
        &["locked", "send failed"]
    );
    for t in ACTION_REFUSALS {
        assert_eq!(action_error_text(&CoreError::Protocol(t.to_owned())), t);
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

// ------------------------------------------------------------ fix round 1

impl Chat {
    /// A group with us and `others` (stored state changed by `f`), and
    /// its conversation.
    fn group(
        &mut self,
        key: [u8; 32],
        others: &[Aci],
        f: impl FnOnce(&mut crate::model::StoredGroupState),
    ) -> String {
        let names: Vec<Option<&str>> = others.iter().map(|_| Some("M")).collect();
        let gid = put_group_with(
            &mut self.pool,
            &self.client,
            key,
            self.phone.aci,
            others,
            &names,
        );
        let store = self.client.store().unwrap();
        self.pool.run_until(async {
            let mut g = crate::receive::get_group(&store, &gid)
                .await
                .unwrap()
                .unwrap();
            f(g.state.as_mut().unwrap());
            crate::receive::put_group(&store, &g).await.unwrap();
            store.flush().await.unwrap();
        });
        gid
    }

    fn put_group_msg(&mut self, m: &Message) {
        put_msg(&mut self.pool, &self.client, m, ConversationKind::Group);
    }
}

#[test]
fn a_delete_after_an_edit_names_the_original_and_the_edit_never_leaks() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    // The edit waits in the queue (offline), then the delete.
    status(c.pool.run_until(c.client.send_edit(&m.id, "changed", &[])));
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert_eq!(status(r), "queued");
    // Our own receive path wiped it.
    assert!(c.stored(&m).deleted);
    // The delete names the original: every holder matches it (Desktop
    // and Android look a delete up by any sent timestamp of the message,
    // the original's included), even one that never got the edit.
    let q = c.queue();
    let del = q
        .entries
        .iter()
        .find(|e| matches!(e.kind, ActionKind::Delete { .. }))
        .unwrap();
    assert!(
        matches!(&del.kind, ActionKind::Delete { target_ts, .. } if *target_ts == m.ts),
        "{del:?}"
    );
    let del_ts = del.ts;
    // Both flushed: the edit's target is a tombstone now, so it is
    // dropped unsent; only the delete goes.
    c.connect();
    assert!(c.queue().entries.is_empty());
    let puts =
        c.e.world
            .requests_to("PUT", &format!("/v1/messages/{}", c.bob));
    assert_eq!(puts.len(), 1, "nothing of the edit went out");
    let body: Value = serde_json::from_slice(&puts[0].1).unwrap();
    assert_eq!(body["timestamp"], del_ts);
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_failed_delete_retries_with_the_timestamp_it_named() {
    let mut c = offline();
    let mut t = c.ours(T0 - 1000);
    t.deleted = true;
    t.body.clear();
    t.delete_failed = Some(T0 - 500);
    c.put(&t);
    let r = c.pool.run_until(c.client.retry_action(&t.id));
    assert_eq!(status(r), "queued");
    let q = c.queue();
    assert_eq!(q.entries.len(), 1);
    assert!(
        matches!(&q.entries[0].kind, ActionKind::Delete { target_ts, .. } if *target_ts == T0 - 500)
    );
    assert!(q.entries[0].ts >= T0, "a new delete timestamp");
    let s = c.stored(&t);
    assert!(s.deleted && s.delete_failed.is_none(), "in flight again");
    // Not twice.
    let r = c.pool.run_until(c.client.retry_action(&t.id));
    assert!(is_err(&r, ERR_NOTHING_TO_RETRY), "{r:?}");
    c.pool.run_until(c.client.lock());
}

#[test]
fn retry_action_requeues_a_failed_edit_with_its_own_timestamp() {
    let mut c = offline();
    // Old and edited ten times: a retry is no new edit (Desktop's
    // `retryMessageSend` checks neither window nor count).
    let mut m = c.ours(T0 - 3 * DAY);
    m.revisions = (0..10)
        .map(|i| Revision {
            ts: T0 - 3 * DAY + i,
            body: format!("v{i}"),
            attachments: vec![],
            ranges: vec![],
        })
        .collect();
    m.revisions[0].ts = m.ts;
    m.edited_at = Some(T0 - 2 * DAY);
    m.edit_failed = m.edited_at;
    c.put(&m);
    let r = c.pool.run_until(c.client.retry_action(&m.id));
    assert_eq!(status(r), "queued");
    let q = c.queue();
    assert_eq!(q.entries.len(), 1);
    assert_eq!(q.entries[0].ts, T0 - 2 * DAY, "the edit's own timestamp");
    assert!(matches!(&q.entries[0].kind, ActionKind::Edit { target } if *target == m.id));
    let s = c.stored(&m);
    assert_eq!(s.status, MessageStatus::Sent);
    assert_eq!(s.edit_failed, None, "in flight again");
    assert_eq!(
        (s.body.as_str(), s.revisions.len()),
        ("my words", 10),
        "not edited again"
    );
    // Nothing else is retried here: a sent message, a reaction (none in
    // Desktop), someone else's message, a tombstone that did not fail, a
    // never-sent message (its own resend path), a forged id.
    let sent = c.ours(T0 - 100);
    let theirs = c.theirs(T0 - 90);
    let mut gone = c.ours(T0 - 80);
    gone.deleted = true;
    gone.body.clear();
    c.put(&gone);
    let mut unsent = c.ours(T0 - 70);
    unsent.status = MessageStatus::Failed;
    c.put(&unsent);
    for id in [
        &sent.id,
        &theirs.id,
        &gone.id,
        &unsent.id,
        &m.id,
        &"x".to_owned(),
    ] {
        let r = c.pool.run_until(c.client.retry_action(id));
        assert!(is_err(&r, ERR_NOTHING_TO_RETRY), "{r:?}");
    }
    c.pool.run_until(c.client.lock());
}

#[test]
fn deleting_a_message_nobody_got_is_refused() {
    let mut c = offline();
    let me = c.me();
    let mut lost = c.ours(T0 - 100);
    lost.status = MessageStatus::Failed;
    c.put(&lost);
    let (x, y) = (random_aci(), random_aci());
    let gid = c.group([0x51; 32], &[x, y], |_| {});
    let mut nobody = msg(&gid, &me, T0 - 90, "g1", true);
    nobody.status = MessageStatus::Failed;
    nobody.not_delivered = vec![x, y];
    c.put_group_msg(&nobody);
    let mut some = msg(&gid, &me, T0 - 80, "g2", true);
    some.status = MessageStatus::Failed;
    some.not_delivered = vec![y];
    c.put_group_msg(&some);
    let mut partial = msg(&gid, &me, T0 - 70, "g3", true);
    partial.not_delivered = vec![x];
    c.put_group_msg(&partial);
    for m in [&lost, &nobody] {
        let before = c.stored(m);
        let r = c.pool.run_until(c.client.send_delete(&m.id));
        assert!(is_err(&r, ERR_NOT_SENT), "{r:?}");
        let r = c
            .pool
            .run_until(c.client.send_reaction(&m.id, THUMBS, false));
        assert!(is_err(&r, ERR_BAD_TARGET), "{r:?}");
        assert_eq!(c.stored(m), before);
    }
    // Somebody got these: a delete, a reaction and an edit all go.
    for m in [&some, &partial] {
        status(
            c.pool
                .run_until(c.client.send_reaction(&m.id, THUMBS, false)),
        );
        status(c.pool.run_until(c.client.send_edit(&m.id, "fixed", &[])));
        status(c.pool.run_until(c.client.send_delete(&m.id)));
        assert!(c.stored(m).deleted);
    }
    c.pool.run_until(c.client.lock());
}

#[test]
fn announcement_only_groups_take_actions_of_non_admins() {
    use crate::groups::state::MembershipStatus;
    let mut c = offline();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0x52; 32], &[x], |s| {
        s.announcements_only = true;
        s.our_status = MembershipStatus::Member { admin: false };
    });
    let theirs = msg(&gid, &x.service_id_string(), T0 - 100, "news", false);
    c.put_group_msg(&theirs);
    let mine = msg(&gid, &me, T0 - 90, "old post", true);
    c.put_group_msg(&mine);
    status(
        c.pool
            .run_until(c.client.send_reaction(&theirs.id, THUMBS, false)),
    );
    status(
        c.pool
            .run_until(c.client.send_edit(&mine.id, "new post", &[])),
    );
    status(c.pool.run_until(c.client.send_delete(&mine.id)));
    assert_eq!(c.queue().entries.len(), 3);
    c.pool.run_until(c.client.lock());
}

#[test]
fn ended_left_or_pending_groups_refuse_up_front() {
    use crate::groups::state::MembershipStatus;
    let mut c = offline();
    let me = c.me();
    let x = random_aci();
    type Change = fn(&mut crate::model::StoredGroupState);
    let cases: [(u8, &str, Change); 3] = [
        (0x61, ERR_GROUP_ENDED, |s| s.terminated = true),
        (0x62, ERR_NOT_MEMBER, |s| {
            s.our_status = MembershipStatus::NotMember
        }),
        (0x63, ERR_PENDING, |s| {
            s.our_status = MembershipStatus::Pending
        }),
    ];
    for (k, want, f) in cases {
        let gid = c.group([k; 32], &[x], f);
        let theirs = msg(&gid, &x.service_id_string(), T0 - 100, "hi", false);
        c.put_group_msg(&theirs);
        let mine = msg(&gid, &me, T0 - 90, "mine", true);
        c.put_group_msg(&mine);
        let before = (c.stored(&theirs), c.stored(&mine));
        for r in [
            c.pool
                .run_until(c.client.send_reaction(&theirs.id, THUMBS, false)),
            c.pool.run_until(c.client.send_edit(&mine.id, "x", &[])),
            c.pool.run_until(c.client.send_delete(&mine.id)),
        ] {
            assert!(is_err(&r, want), "{want}: {r:?}");
        }
        assert_eq!((c.stored(&theirs), c.stored(&mine)), before);
    }
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_failed_queue_write_comes_before_any_local_apply() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    // The queue record's write fails.
    *c.e.backend.fail_put.borrow_mut() =
        Some(kept_key(&c.client, crate::client::NS, "action-queue"));
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert!(r.is_err(), "{r:?}");
    // Whatever commits next must not make a wipe durable without its send.
    c.pool
        .run_until(c.client.set_theme(crate::model::ThemeMode::Light))
        .unwrap();
    let s = c.stored(&m);
    let queued = c.queue().entries.len();
    assert!(
        (!s.deleted && queued == 0) || (s.deleted && queued == 1),
        "deleted {} with {queued} queued",
        s.deleted
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn an_unreadable_queue_is_quarantined_and_a_fresh_one_starts() {
    // M3 ruling: a damaged record no longer blocks every action for good.
    // Its bytes move, unchanged, to a quarantine key (never rewritten or
    // dropped), a counter goes up, and an empty queue starts.
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    let store = c.client.store().unwrap();
    let damaged = [1u8, 0xff, 0xff];
    c.pool.run_until(async {
        store
            .put_encoded(crate::client::NS, "action-queue", &damaged)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    let plain = |c: &mut Chat, key: &str| {
        let store = c.client.store().unwrap();
        c.pool
            .run_until(store.get_with(crate::client::NS, key, |b| Ok(b.to_vec())))
            .unwrap()
    };
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert_eq!(status(r), "queued");
    assert!(c.stored(&m).deleted);
    assert_eq!(c.client.actions_quarantined(), 1);
    assert_eq!(
        plain(&mut c, "action-queue.quarantine.0").as_deref(),
        Some(&damaged[..]),
        "the damaged bytes, kept as they were"
    );
    assert_eq!(c.queue().entries.len(), 1, "a fresh queue with the delete");
    // It survives a lock (committed with the action).
    c.relock_and_connect();
    assert_eq!(
        plain(&mut c, "action-queue.quarantine.0").as_deref(),
        Some(&damaged[..])
    );
    // Damaged again: the next slot, the first one kept.
    c.pool.run_until(c.client.lock());
    let again = Client::unlock(
        c.e.backend.clone(),
        c.e.factory.clone(),
        c.e.clock.clone(),
        PASS,
    );
    c.client = c.pool.run_until(again).unwrap();
    c.client.set_test_roots(c.e.roots());
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        store
            .put_encoded(crate::client::NS, "action-queue", &[1, 0xfe])
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    c.connect();
    assert_eq!(c.client.actions_quarantined(), 1, "this client's own count");
    assert_eq!(
        plain(&mut c, "action-queue.quarantine.1").as_deref(),
        Some(&[1u8, 0xfe][..])
    );
    assert_eq!(
        plain(&mut c, "action-queue.quarantine.0").as_deref(),
        Some(&damaged[..])
    );
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

/// The raw bytes of `key` in the `client` namespace (as stored).
fn plain_record(c: &mut Chat, key: &str) -> Option<Vec<u8>> {
    let store = c.client.store().unwrap();
    c.pool
        .run_until(store.get_with(crate::client::NS, key, |b| Ok(b.to_vec())))
        .unwrap()
}

fn put_record(c: &mut Chat, key: &str, bytes: &[u8]) {
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        store
            .put_encoded(crate::client::NS, key, bytes)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
}

/// Task 2 (item 5, Review Focus 4): a queue record of a version newer than
/// this build (written by a newer build, read after a downgrade) is never
/// quarantined, rewritten or deleted: its bytes survive every action and
/// flush, actions are refused with `send failed`, and nothing is stored
/// or sent for them. Only a known version that does not decode is damaged.
#[test]
fn a_newer_queue_record_is_never_touched_and_actions_fail_closed() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    let b = c.theirs(T0 - 900);
    let newer = [crate::model::V4 + 1, 0x01, 0x02, 0x03];
    put_record(&mut c, "action-queue", &newer);
    let before = c.stored(&m);
    for r in [
        c.pool.run_until(c.client.send_delete(&m.id)),
        c.pool.run_until(c.client.send_edit(&m.id, "x", &[])),
        c.pool
            .run_until(c.client.send_reaction(&b.id, THUMBS, false)),
    ] {
        let e = r.unwrap_err();
        assert_eq!(crate::client::action_error_text(&e), "send failed", "{e:?}");
    }
    assert_eq!(c.stored(&m), before, "nothing applied");
    // The connection's flushes leave it too.
    c.connect();
    c.pool.run_until_stalled();
    assert_eq!(
        plain_record(&mut c, "action-queue").as_deref(),
        Some(&newer[..])
    );
    assert_eq!(c.client.actions_quarantined(), 0);
    for i in 0..8 {
        assert!(plain_record(&mut c, &format!("action-queue.quarantine.{i}")).is_none());
    }
    // It survives a lock and unlock as it was.
    c.relock_and_connect();
    assert_eq!(
        plain_record(&mut c, "action-queue").as_deref(),
        Some(&newer[..])
    );
    assert!(
        c.e.world
            .requests_to("PUT", &format!("/v1/messages/{}", c.bob))
            .is_empty(),
        "nothing sent"
    );
    c.pool.run_until(c.client.lock());
}

/// V4 ruling: a `V3` queue record as shipped (fe4c949's encoder; the
/// fixture of `send::queue::tests`) is read, never quarantined: its
/// entries stay queued next to a new action, which writes the record as
/// `V4`.
#[test]
fn a_shipped_v3_queue_is_kept_not_quarantined() {
    let mut c = offline();
    let fixture = "030204673a61620a0103612e3101050209010101010101010101010101010101010101010104673a61620b0003612e310104f09f918d0000060100000100";
    let bytes: Vec<u8> = (0..fixture.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&fixture[i..i + 2], 16).unwrap())
        .collect();
    put_record(&mut c, "action-queue", &bytes);
    let b = c.theirs(T0 - 500);
    status(
        c.pool
            .run_until(c.client.send_reaction(&b.id, THUMBS, false)),
    );
    assert_eq!(c.client.actions_quarantined(), 0);
    assert!(plain_record(&mut c, "action-queue.quarantine.0").is_none());
    let q = c.queue();
    let ts: Vec<u64> = q.entries.iter().map(|e| e.ts).collect();
    assert!(ts.starts_with(&[10, 11]), "{ts:?}");
    assert!(q.entries[0].sync_owed && !q.entries[0].synced);
    assert_eq!(
        plain_record(&mut c, "action-queue").unwrap()[0],
        4,
        "written as V4"
    );
    c.pool.run_until(c.client.lock());
}

/// Final wave: with every slot taken by an earlier build (no `.at`), the
/// sweep before a quarantine gives each slot its time; when no slot can be
/// freed the action is refused, and those writes are committed with the
/// refusal (never left buffered to ride on a later commit).
#[test]
fn a_refused_quarantine_commits_the_sweeps_writes() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    for i in 0..8u8 {
        put_record(
            &mut c,
            &format!("action-queue.quarantine.{i}"),
            &[1, 0xf0, i],
        );
    }
    put_record(&mut c, "action-queue", &[1u8, 0xff, 0xff]);
    let flushes = c.e.backend.flushes.get();
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert!(r.is_err(), "{r:?}");
    assert!(
        c.e.backend.flushes.get() > flushes,
        "committed with the refusal"
    );
    // Durable: still there after a lock (which drops what is buffered).
    c.relock_and_connect();
    for i in 0..8 {
        assert!(
            plain_record(&mut c, &format!("action-queue.quarantine.{i}.at")).is_some(),
            "slot {i}"
        );
    }
    c.pool.run_until(c.client.lock());
}

/// Minor 6: a quarantine slot lives until max(at, newest + 24 h), capped
/// at at + 24 h: never past a day after its quarantine, never before its
/// quarantine (low, corrupt timestamps), and as long as its entries live
/// when that is within the day.
#[test]
fn a_quarantine_slot_lives_by_its_entries_within_a_day() {
    use crate::client::actions::quarantine_ends;
    let at = 400 * DAY;
    let hour = 3_600_000;
    let record = |created: u64| {
        let e = ActionEntry {
            conv: "g:ab".into(),
            ts: 1,
            kind: ActionKind::Delete {
                target: "x.1".into(),
                target_ts: 1,
            },
            created_ms: created,
            attempts: 1,
            due_ms: 0,
            pending: None,
            reached: false,
            sync_owed: false,
            delivered: vec![],
            synced: false,
        };
        let mut b = ActionQueue { entries: vec![e] }.encode().unwrap().to_vec();
        b.push(0);
        b
    };
    assert_eq!(quarantine_ends(&record(at - hour), at), at + 23 * hour);
    assert_eq!(
        quarantine_ends(&record(at + 5 * hour), at),
        at + DAY,
        "capped"
    );
    assert_eq!(
        quarantine_ends(&record(0), at),
        at,
        "never before the quarantine"
    );
    assert_eq!(quarantine_ends(&record(at - 2 * DAY), at), at);
    assert_eq!(
        quarantine_ends(&[1, 0xff, 0xff], at),
        at + DAY,
        "tells nothing"
    );
}

/// Minor 2: a newer build's queue record leaves nothing to flush, but the
/// worker still drops quarantined bytes when they are due (and wakes for
/// it); the newer record stays as it is.
#[test]
fn quarantined_bytes_go_also_next_to_a_newer_queue_record() {
    let mut c = offline();
    let at = c.e.clock.now_ms();
    put_record(&mut c, "action-queue.quarantine.0", &[1, 0xff, 0xff]);
    let store = c.client.store().unwrap();
    c.pool.run_until(async {
        store
            .put(crate::client::NS, "action-queue.quarantine.0.at", &at)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    let newer = [crate::model::V4 + 1, 0x09];
    put_record(&mut c, "action-queue", &newer);
    c.connect();
    c.e.clock.advance(DAY - 1);
    c.pool.run_until_stalled();
    assert!(plain_record(&mut c, "action-queue.quarantine.0").is_some());
    c.e.clock.advance(1);
    c.pool.run_until_stalled();
    assert!(
        plain_record(&mut c, "action-queue.quarantine.0").is_none(),
        "dropped when due"
    );
    assert!(plain_record(&mut c, "action-queue.quarantine.0.at").is_none());
    assert_eq!(
        plain_record(&mut c, "action-queue").as_deref(),
        Some(&newer[..])
    );
    c.pool.run_until(c.client.lock());
}

/// Task 2 (item 3, Review Focus 5): with all 8 quarantine slots taken, a
/// damaged record fails closed: actions are refused (`send failed`), the
/// record and every slot keep their bytes, and no slot or key is added.
#[test]
fn all_quarantine_slots_full_fails_closed() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    for i in 0..8u8 {
        put_record(
            &mut c,
            &format!("action-queue.quarantine.{i}"),
            &[1, 0xf0, i],
        );
    }
    let damaged = [1u8, 0xff, 0xff];
    put_record(&mut c, "action-queue", &damaged);
    let snapshot = |c: &mut Chat| {
        let mut all: Vec<_> = (0..9)
            .map(|i| plain_record(c, &format!("action-queue.quarantine.{i}")))
            .collect();
        all.push(plain_record(c, "action-queue"));
        all
    };
    let before = snapshot(&mut c);
    assert!(before[8].is_none(), "no ninth slot");
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    let e = r.unwrap_err();
    assert_eq!(crate::client::action_error_text(&e), "send failed", "{e:?}");
    assert!(!c.stored(&m).deleted, "nothing applied");
    c.connect();
    c.pool.run_until_stalled();
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert!(r.is_err(), "{r:?}");
    assert_eq!(snapshot(&mut c), before, "every byte kept, nothing added");
    assert_eq!(c.client.actions_quarantined(), 0);
    c.pool.run_until(c.client.lock());
}

/// Task 2 (item 2): quarantined queue bytes are dropped once their
/// entries' 24 h life is over, which the record's own timestamps tell
/// (the newest entry's `created_ms`); bytes that do not decode at all go
/// 24 h after they were quarantined. The connection's worker wakes for it.
/// A reset wipes them with everything else.
#[test]
fn quarantined_bytes_go_when_their_entries_life_is_over() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    let slot0 = "action-queue.quarantine.0";
    let hour = 3_600_000;
    // Damaged (a trailing byte), but its entries read: the newest was
    // queued an hour before the quarantine.
    let at = c.e.clock.now_ms();
    let entry = |ts: u64, created_ms: u64| ActionEntry {
        conv: m.conv_id.clone(),
        ts,
        kind: ActionKind::Delete {
            target: "x.1".into(),
            target_ts: 1,
        },
        created_ms,
        attempts: 1,
        due_ms: 0,
        pending: None,
        reached: false,
        sync_owed: false,
        delivered: vec![],
        synced: false,
    };
    let q = ActionQueue {
        entries: vec![entry(1, at - 3 * hour), entry(2, at - hour)],
    };
    let mut readable = q.encode().unwrap().to_vec();
    readable.push(0);
    put_record(&mut c, "action-queue", &readable);
    c.connect();
    assert_eq!(c.client.actions_quarantined(), 1);
    assert_eq!(plain_record(&mut c, slot0).as_deref(), Some(&readable[..]));
    c.e.clock.advance(23 * hour - 1);
    c.pool.run_until_stalled();
    assert!(
        plain_record(&mut c, slot0).is_some(),
        "an entry still lives"
    );
    c.e.clock.advance(1);
    c.pool.run_until_stalled();
    assert!(
        plain_record(&mut c, slot0).is_none(),
        "dropped at 24 h of the newest"
    );
    // Bytes that do not decode: 24 h after the quarantine.
    let damaged = [1u8, 0xff, 0xff];
    put_record(&mut c, "action-queue", &damaged);
    let at = c.e.clock.now_ms();
    assert_eq!(
        status(c.pool.run_until(c.client.send_delete(&m.id))),
        "sent"
    );
    assert_eq!(plain_record(&mut c, slot0).as_deref(), Some(&damaged[..]));
    // Across a lock: the time of the quarantine is stored with it.
    c.relock_and_connect();
    c.connect();
    c.e.clock.advance(24 * hour - 1);
    c.pool.run_until_stalled();
    assert!(plain_record(&mut c, slot0).is_some(), "kept until 24 h");
    assert_eq!(c.e.clock.now_ms(), at + 24 * hour - 1);
    c.e.clock.advance(1);
    c.pool.run_until_stalled();
    assert!(plain_record(&mut c, slot0).is_none(), "dropped 24 h after");
    // A reset wipes a quarantined record.
    put_record(&mut c, "action-queue", &damaged);
    let b = c.theirs(T0 - 500);
    status(
        c.pool
            .run_until(c.client.send_reaction(&b.id, THUMBS, false)),
    );
    assert!(plain_record(&mut c, slot0).is_some());
    c.pool.run_until(c.client.reset_data("RESET")).unwrap();
    assert!(c.e.backend.inner.raw_entries().is_empty(), "wiped");
}

#[test]
fn a_failing_entry_backs_off_and_blocks_its_conversation_only() {
    let mut c = connected();
    let me = c.me();
    // The client's test server has no group endpoints: every group send
    // fails at its refresh.
    let gid = c.group([0x71; 32], &[random_aci()], |_| {});
    let g = msg(&gid, &me, T0 - 100, "group words", true);
    c.put_group_msg(&g);
    status(c.pool.run_until(c.client.send_edit(&g.id, "one", &[])));
    c.pool.run_until_stalled();
    let first = c.queue().entries[0].clone();
    assert_eq!(first.attempts, 1);
    assert_eq!(
        first.due_ms,
        c.e.clock.now_ms() + 190,
        "Desktop's second backoff"
    );
    // A second action in that group waits behind it, untried; one to Bob
    // goes at once.
    status(c.pool.run_until(c.client.send_delete(&g.id)));
    let b = c.theirs(T0 - 50);
    assert_eq!(
        status(
            c.pool
                .run_until(c.client.send_reaction(&b.id, THUMBS, false))
        ),
        "sent"
    );
    let q = c.queue();
    assert_eq!(q.entries.len(), 2);
    assert_eq!(q.entries[1].attempts, 0, "blocked behind the first");
    // The worker's timer fires when it is due: the second failure backs
    // off longer.
    c.e.clock.advance(190);
    c.pool.run_until_stalled();
    let q = c.queue();
    assert_eq!(q.entries[0].attempts, 2);
    assert_eq!(q.entries[0].due_ms, c.e.clock.now_ms() + 361);
    assert_eq!(q.entries[1].attempts, 0);
    c.pool.run_until(c.client.lock());
}

#[test]
fn given_up_reactions_fall_back_through_the_chain() {
    let mut c = offline();
    let me = c.me();
    let mut t = c.theirs(T0 - 800);
    t.reactions = vec![Reaction {
        reactor: me.clone(),
        emoji: HEART.into(),
        sent_ts: T0 - 700,
    }];
    c.put(&t);
    status(
        c.pool
            .run_until(c.client.send_reaction(&t.id, THUMBS, false)),
    );
    status(
        c.pool
            .run_until(c.client.send_reaction(&t.id, "\u{1F602}", false)),
    );
    c.e.clock.advance(DAY);
    c.connect();
    assert!(c.queue().entries.is_empty());
    let r = our_reaction(&c.stored(&t), &me).unwrap();
    assert_eq!(
        (r.emoji.as_str(), r.sent_ts),
        (HEART, T0 - 700),
        "back to the last sent one"
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_group_reaction_that_reached_somebody_stays_on_give_up() {
    let mut c = offline();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0x72; 32], &[x], |_| {});
    let mut t = msg(&gid, &x.service_id_string(), T0 - 100, "hi", false);
    t.reactions = vec![Reaction {
        reactor: me.clone(),
        emoji: THUMBS.into(),
        sent_ts: T0 - 50,
    }];
    c.put_group_msg(&t);
    let store = c.client.store().unwrap();
    let q = ActionQueue {
        entries: vec![ActionEntry {
            conv: gid.clone(),
            ts: T0 - 50,
            kind: ActionKind::Reaction {
                target: t.id.clone(),
                target_ts: t.ts,
                emoji: THUMBS.into(),
                remove: false,
                prev: None,
            },
            created_ms: T0 - DAY,
            attempts: 3,
            due_ms: 0,
            pending: Some(vec![[9; 16]]),
            reached: true,
            sync_owed: false,
            delivered: vec![],
            synced: false,
        }],
    };
    c.pool.run_until(async {
        store
            .put_encoded(crate::client::NS, "action-queue", &q.encode().unwrap())
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    c.connect();
    assert!(c.queue().entries.is_empty(), "given up");
    assert_eq!(
        our_reaction(&c.stored(&t), &me).unwrap().emoji,
        THUMBS,
        "kept"
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn group_edits_keep_each_versions_mentions() {
    let mut c = connected();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0x73; 32], &[x], |_| {});
    let g = msg(&gid, &me, T0 - 100, "plain", true);
    c.put_group_msg(&g);
    let list = super::compose::members(&mut c.pool, &c.client, &gid);
    let handle = list[0].0.clone();
    // Edit A with a mention, then B without: both wait (no group server).
    status(c.pool.run_until(c.client.send_edit(
        &g.id,
        "hi \u{FFFC}",
        &[super::compose::mention(3, &handle)],
    )));
    status(c.pool.run_until(c.client.send_edit(&g.id, "bye", &[])));
    let s = c.stored(&g);
    assert_eq!(s.body, "bye");
    assert_eq!(
        s.revisions[1].ranges,
        vec![crate::model::BodyRange::Mention {
            start: 3,
            length: 1,
            aci: x.service_id_string()
        }],
        "A's mention stays with A's version"
    );
    // The queue names no member.
    let q = c.queue();
    assert_eq!(q.entries.len(), 2);
    assert!(q.entries.iter().all(|e| e.pending.is_none()));
    c.pool.run_until(c.client.lock());
}

// ------------------------------------------------------------ fix round 2

#[test]
fn a_member_who_joined_after_the_send_does_not_count_as_reached() {
    let mut c = offline();
    let me = c.me();
    let (x, y) = (random_aci(), random_aci());
    // `y` joined after the send; nobody of those it went to got it.
    let gid = c.group([0x81; 32], &[x, y], |_| {});
    let mut m = msg(&gid, &me, T0 - 100, "lost", true);
    m.status = MessageStatus::Failed;
    m.not_delivered = vec![x];
    m.delivered_some = Some(false);
    c.put_group_msg(&m);
    let before = c.stored(&m);
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert!(is_err(&r, ERR_NOT_SENT), "{r:?}");
    let r = c.pool.run_until(c.client.send_edit(&m.id, "x", &[]));
    assert!(is_err(&r, ERR_NOT_EDITABLE), "{r:?}");
    let r = c
        .pool
        .run_until(c.client.send_reaction(&m.id, THUMBS, false));
    assert!(is_err(&r, ERR_BAD_TARGET), "{r:?}");
    assert_eq!(c.stored(&m), before);
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn retry_action_leaves_a_failed_original_to_its_own_resend() {
    let mut c = offline();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0x82; 32], &[x, random_aci()], |_| {});
    // The original reached some members and failed for the others; a
    // later edit of it went fine.
    let mut m = msg(&gid, &me, T0 - 100, "now", true);
    m.status = MessageStatus::Failed;
    m.not_delivered = vec![x];
    m.delivered_some = Some(true);
    m.revisions = vec![Revision {
        ts: m.ts,
        body: "then".into(),
        attachments: vec![],
        ranges: vec![],
    }];
    m.edited_at = Some(T0 - 50);
    c.put_group_msg(&m);
    let r = c.pool.run_until(c.client.retry_action(&m.id));
    assert!(is_err(&r, ERR_NOTHING_TO_RETRY), "{r:?}");
    let s = c.stored(&m);
    assert_eq!(
        s.status,
        MessageStatus::Failed,
        "the original's Not sent stays"
    );
    assert_eq!(s.not_delivered, vec![x]);
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_dropped_local_apply_takes_its_entry_back() {
    let mut c = offline();
    // A full reaction list: the receive rules drop our new reaction.
    let mut t = c.theirs(T0 - 100);
    t.reactions = (0..crate::model::MAX_REACTIONS)
        .map(|i| Reaction {
            reactor: random_aci().service_id_string(),
            emoji: HEART.into(),
            sent_ts: T0 - 90 + i as u64,
        })
        .collect();
    c.put(&t);
    let r = c
        .pool
        .run_until(c.client.send_reaction(&t.id, THUMBS, false));
    assert!(is_err(&r, ERR_BAD_TARGET), "{r:?}");
    assert!(c.queue().entries.is_empty(), "the entry was taken back");
    assert_eq!(c.stored(&t), t);
    assert_eq!(c.sends(), 0);
    // When taking it back fails too, the session ends without another
    // commit: the entry never becomes durable.
    let flushes = c.e.backend.flushes.get();
    *c.e.backend.fail_delete.borrow_mut() =
        Some(kept_key(&c.client, crate::client::NS, "action-queue"));
    let r = c
        .pool
        .run_until(c.client.send_reaction(&t.id, THUMBS, false));
    assert!(r.is_err(), "{r:?}");
    assert!(
        c.client.queued_actions_or_locked().is_none(),
        "the session ended"
    );
    assert_eq!(c.e.backend.flushes.get(), flushes, "nothing was committed");
}

#[test]
fn a_local_apply_that_fails_partway_ends_the_session_uncommitted() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    let flushes = c.e.backend.flushes.get();
    // The tombstone's write fails, after the delete wrote its index
    // changes.
    *c.e.backend.fail_put.borrow_mut() = Some(kept_key(
        &c.client,
        &crate::receive::msg_ns(&m.conv_id),
        &m.id,
    ));
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert!(r.is_err(), "{r:?}");
    assert!(
        c.client.queued_actions_or_locked().is_none(),
        "the session ended"
    );
    assert_eq!(c.e.backend.flushes.get(), flushes, "nothing was committed");
}

// ------------------------------------------------------------ fix round 3

#[test]
fn an_older_edit_that_gave_up_leaves_no_flag_once_a_newer_one_went() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    status(c.pool.run_until(c.client.send_edit(&m.id, "A", &[])));
    status(c.pool.run_until(c.client.send_edit(&m.id, "B", &[])));
    let b_ts = c.stored(&m).edited_at.unwrap();
    // A is a day old (it gives up at the next flush); B is not, and goes.
    let store = c.client.store().unwrap();
    let mut q = c.queue();
    q.entries[0].created_ms = c.e.clock.now_ms() - DAY;
    c.pool.run_until(async {
        store
            .put_encoded(crate::client::NS, "action-queue", &q.encode().unwrap())
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    c.connect();
    assert!(c.queue().entries.is_empty());
    assert_eq!(c.sends(), 1, "only B went");
    let s = c.stored(&m);
    assert_eq!(s.edited_at, Some(b_ts));
    assert_eq!(
        s.edit_failed, None,
        "B, the newest version, reached everyone"
    );
    let r = c.pool.run_until(c.client.retry_action(&m.id));
    assert!(is_err(&r, ERR_NOTHING_TO_RETRY), "{r:?}");
    c.pool.run_until(c.client.lock());
}

#[test]
fn the_newest_edit_that_gave_up_is_retried_as_that_version() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    status(c.pool.run_until(c.client.send_edit(&m.id, "A", &[])));
    status(c.pool.run_until(c.client.send_edit(&m.id, "B", &[])));
    let b_ts = c.stored(&m).edited_at.unwrap();
    // Both give up after a day.
    c.e.clock.advance(DAY);
    c.connect();
    assert!(c.queue().entries.is_empty());
    let s = c.stored(&m);
    assert_eq!(s.edit_failed, Some(b_ts), "the newest edit failed");
    // Its retry sends B (its own timestamp), and goes now.
    let r = c.pool.run_until(c.client.retry_action(&m.id));
    assert_eq!(status(r), "sent");
    let puts =
        c.e.world
            .requests_to("PUT", &format!("/v1/messages/{}", c.bob));
    assert_eq!(puts.len(), 1);
    let body: Value = serde_json::from_slice(&puts[0].1).unwrap();
    assert_eq!(body["timestamp"], b_ts);
    assert_eq!(c.stored(&m).edit_failed, None);
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_give_up_that_fails_halfway_ends_the_session_uncommitted() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    status(c.pool.run_until(c.client.send_delete(&m.id)));
    c.e.clock.advance(DAY);
    let flushes = c.e.backend.flushes.get();
    // Marking the failed delete works; taking the entry out of the queue
    // (its last one: the record is deleted) fails.
    *c.e.backend.fail_delete.borrow_mut() =
        Some(kept_key(&c.client, crate::client::NS, "action-queue"));
    c.connect();
    assert_eq!(c.e.backend.flushes.get(), flushes, "nothing was committed");
    let r = c
        .pool
        .run_until(c.client.set_theme(crate::model::ThemeMode::Light));
    assert!(r.is_err(), "no later commit: {r:?}");
}

// ------------------------------------------------------------ fix round 4

impl Chat {
    /// Everything the client did on the network so far: requests, opened
    /// transports, uploads and CDN requests.
    fn wire(&self) -> (usize, usize, usize, usize) {
        let w = &self.e.world;
        (
            w.requests.borrow().len(),
            w.opens.borrow().len(),
            w.upload_log.borrow().len(),
            w.cdn_paths.borrow().len(),
        )
    }

    /// After a half-written change on the connection's worker (N1): the
    /// session is torn down as after `lock()`, a text and an attachment
    /// send are refused before anything goes on the wire or is committed,
    /// and connecting again is refused as locked. Then a new unlock starts
    /// from the last commit and its connection works.
    fn assert_torn_down_and_sends_nothing(&mut self) {
        let wire = self.wire();
        let flushes = self.e.backend.flushes.get();
        let bob = self.bob.clone();
        let r = self.pool.run_until(self.client.send_text(
            &bob,
            "after the half-write",
            None,
            &[],
            &[],
        ));
        let text = r;
        let r = self.pool.run_until(self.client.send_attachment(
            &bob,
            outgoing(png_file(300, 3)),
            Some("pic"),
            None,
            |_| {},
            || false,
            &mut |_| {},
        ));
        self.pool.run_until_stalled();
        assert_eq!(self.wire(), wire, "nothing went on the wire");
        assert_eq!(self.e.backend.flushes.get(), flushes, "nothing committed");
        assert!(!self.client.is_linked(), "the session is gone");
        assert!(self.client.store().is_err(), "the store handle is gone");
        for r in [text.map(|_| ()), r.map(|_| ())] {
            assert!(
                matches!(&r, Err(CoreError::Storage(m)) if m == "locked"),
                "{r:?}"
            );
        }
        let (sink, _events) = events_sink();
        let r = self.client.connect(sink).map(|_| ());
        assert!(
            matches!(&r, Err(CoreError::Storage(m)) if m == "locked"),
            "{r:?}"
        );
        self.pool.run_until_stalled();
        assert_eq!(self.wire(), wire, "nothing went on the wire");
        assert_eq!(self.e.backend.flushes.get(), flushes, "nothing committed");
        // A new unlock starts from the last commit; its connection works.
        self.relock_and_connect();
        self.connect();
        assert!(self.client.is_linked());
        assert!(self.queue().entries.is_empty(), "the entry finished now");
        let r = self
            .pool
            .run_until(self.client.send_text(&bob, "next session", None, &[], &[]));
        assert!(r.is_ok(), "{r:?}");
    }
}

#[test]
fn a_half_written_give_up_tears_the_session_down_and_sends_nothing() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    status(c.pool.run_until(c.client.send_delete(&m.id)));
    c.e.clock.advance(DAY);
    *c.e.backend.fail_delete.borrow_mut() =
        Some(kept_key(&c.client, crate::client::NS, "action-queue"));
    let sends = c.sends();
    c.connect();
    assert_eq!(c.sends(), sends, "a give-up sends nothing");
    c.assert_torn_down_and_sends_nothing();
    // The next session gave it up again, completely this time.
    assert_eq!(c.stored(&m).delete_failed, Some(m.ts));
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_half_written_done_tears_the_session_down_and_sends_nothing() {
    let mut c = offline();
    let m = c.theirs(T0 - 1000);
    assert_eq!(
        status(
            c.pool
                .run_until(c.client.send_reaction(&m.id, THUMBS, false))
        ),
        "queued"
    );
    *c.e.backend.fail_delete.borrow_mut() =
        Some(kept_key(&c.client, crate::client::NS, "action-queue"));
    let sends = c.sends();
    c.connect();
    assert_eq!(c.sends(), sends + 1, "the reaction went");
    c.assert_torn_down_and_sends_nothing();
    // The next session sent it again (same timestamp: idempotent), then
    // the text.
    assert_eq!(c.sends(), sends + 3);
    c.pool.run_until(c.client.lock());
}

#[test]
fn an_older_edit_that_gives_up_under_a_newer_one_sets_no_flag() {
    let mut c = offline();
    let me = c.me();
    // Group sends fail here (no group endpoints): B stays queued.
    let gid = c.group([0x72; 32], &[random_aci()], |_| {});
    let g = msg(&gid, &me, T0 - 100, "group words", true);
    c.put_group_msg(&g);
    status(c.pool.run_until(c.client.send_edit(&g.id, "A", &[])));
    status(c.pool.run_until(c.client.send_edit(&g.id, "B", &[])));
    let b_ts = c.stored(&g).edited_at.unwrap();
    let store = c.client.store().unwrap();
    let mut q = c.queue();
    assert_eq!(q.entries.len(), 2);
    let a_ts = q.entries[0].ts;
    assert_ne!(a_ts, b_ts);
    q.entries[0].created_ms = c.e.clock.now_ms() - DAY;
    c.pool.run_until(async {
        store
            .put_encoded(crate::client::NS, "action-queue", &q.encode().unwrap())
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    drop(store);
    c.connect();
    // A gave up; B was tried, failed and waits: between the two, no flag.
    let q = c.queue();
    assert_eq!(q.entries.len(), 1, "only B is left");
    assert_eq!(q.entries[0].ts, b_ts);
    assert!(q.entries[0].attempts >= 1, "B was tried");
    let s = c.stored(&g);
    assert_eq!(s.edited_at, Some(b_ts));
    assert_eq!(s.edit_failed, None, "A is not the newest version");
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_half_write_in_a_calls_own_flush_locks_the_session() {
    let mut c = offline();
    let m = c.ours(T0 - 1000);
    status(c.pool.run_until(c.client.send_delete(&m.id)));
    c.e.clock.advance(DAY);
    // A reaction in the same chat flushes it: the delete gives up first,
    // and marking it failed is not written.
    let t = c.theirs(c.e.clock.now_ms() - 10);
    *c.e.backend.fail_put.borrow_mut() = Some(kept_key(
        &c.client,
        &crate::receive::msg_ns(&m.conv_id),
        &m.id,
    ));
    let flushes = c.e.backend.flushes.get();
    let r = c
        .pool
        .run_until(c.client.send_reaction(&t.id, THUMBS, false));
    assert!(
        matches!(&r, Err(CoreError::Storage(m)) if m == "locked"),
        "{r:?}"
    );
    assert_eq!(
        c.e.backend.flushes.get(),
        flushes + 1,
        "only the reaction's own commit"
    );
    c.assert_torn_down_and_sends_nothing();
    c.pool.run_until(c.client.lock());
}

// ------------------------------------------------------------ fix round 5

/// A resend of an attachment message deleted for everyone while the retry
/// read its conversation (before `store_failed` takes the ACI lock) is
/// refused as `nothing to retry`: nothing is uploaded and the tombstone
/// stays.
#[test]
fn an_attachment_resend_of_a_message_deleted_meanwhile_is_nothing_to_retry() {
    let mut hit = 0;
    for n in 0..4 {
        let (mut pool, e) = env();
        let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
        let me = phone.aci.service_id_string();
        pool.run_until(client.send_attachment(
            &me,
            outgoing(png_file(500, 57)),
            Some("cap"),
            None,
            |_| {},
            || true,
            &mut |_| {},
        ))
        .unwrap_err();
        let store = client.store().unwrap();
        let msgs: Value =
            serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap())
                .unwrap();
        let id = msgs[0]["id"].as_str().unwrap().to_owned();
        let conv_key = store.physical_key_for_test(crate::receive::NS_CONV, &me);
        *e.backend.gate.watch.borrow_mut() = Some((conv_key, n));
        e.backend.gate.seen.set(0);
        let result: Rc<RefCell<Option<Result<(), CoreError>>>> = Rc::default();
        let started = Rc::new(Cell::new(false));
        let (c, r, id2, me2, st) = (
            client.clone(),
            result.clone(),
            id.clone(),
            me.clone(),
            started.clone(),
        );
        pool.spawner()
            .spawn_local(async move {
                let out = c
                    .send_attachment(
                        &me2,
                        outgoing(png_file(500, 57)),
                        Some("cap"),
                        Some(&id2),
                        |_| {},
                        || false,
                        &mut |_| st.set(true),
                    )
                    .await;
                *r.borrow_mut() = Some(out.map(|_| ()));
            })
            .unwrap();
        pool.run_until_stalled();
        if !e.backend.gate.held.get() {
            continue;
        }
        hit += 1;
        // Held before `started` (in `store_failed`): nothing may be
        // uploaded; after it, the post-upload check still sends nothing.
        let in_store_failed = !started.get();
        // Deleted for everyone meanwhile (as our phone's delete would).
        let mut m = pool
            .run_until(crate::receive::get_message(&store, &me, &id))
            .unwrap()
            .unwrap();
        pool.run_until(async {
            let (mut evict, mut cleared) = (vec![], vec![]);
            crate::receive::wipe_to_tombstone(&store, &mut m, 256 * 1024, &mut evict, &mut cleared)
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
        e.backend.gate.release();
        pool.run_until_stalled();
        let r = result.borrow_mut().take().expect("finished");
        assert!(
            matches!(&r, Err(CoreError::Protocol(m)) if m == "nothing to retry"),
            "n={n}: {r:?}"
        );
        if in_store_failed {
            assert!(
                e.world.uploaded.borrow().is_empty(),
                "n={n}: nothing uploaded"
            );
        }
        assert!(
            e.world
                .requests_to("PUT", &format!("/v1/messages/{me}"))
                .is_empty(),
            "n={n}: nothing sent"
        );
        let again = pool
            .run_until(crate::receive::get_message(&store, &me, &id))
            .unwrap()
            .unwrap();
        assert!(again.deleted, "n={n}: the tombstone stays");
    }
    assert!(hit >= 1);
}

/// Task 2 (item 7): a resend of an attachment message whose record is gone
/// (its timer ran out and the sweep removed it) while the retry read its
/// conversation answers `nothing to retry`, not a storage error: nothing is
/// stored, uploaded or sent.
#[test]
fn an_attachment_resend_of_a_message_gone_meanwhile_is_nothing_to_retry() {
    let mut hit = 0;
    for n in 0..4 {
        let (mut pool, e) = env();
        let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
        let me = phone.aci.service_id_string();
        pool.run_until(client.send_attachment(
            &me,
            outgoing(png_file(500, 58)),
            Some("cap"),
            None,
            |_| {},
            || true,
            &mut |_| {},
        ))
        .unwrap_err();
        let store = client.store().unwrap();
        let msgs: Value =
            serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap())
                .unwrap();
        let id = msgs[0]["id"].as_str().unwrap().to_owned();
        let conv_key = store.physical_key_for_test(crate::receive::NS_CONV, &me);
        *e.backend.gate.watch.borrow_mut() = Some((conv_key, n));
        e.backend.gate.seen.set(0);
        let result: Rc<RefCell<Option<Result<(), CoreError>>>> = Rc::default();
        let started = Rc::new(Cell::new(false));
        let (c, r, id2, me2, st) = (
            client.clone(),
            result.clone(),
            id.clone(),
            me.clone(),
            started.clone(),
        );
        pool.spawner()
            .spawn_local(async move {
                let out = c
                    .send_attachment(
                        &me2,
                        outgoing(png_file(500, 58)),
                        Some("cap"),
                        Some(&id2),
                        |_| {},
                        || false,
                        &mut |_| st.set(true),
                    )
                    .await;
                *r.borrow_mut() = Some(out.map(|_| ()));
            })
            .unwrap();
        pool.run_until_stalled();
        if !e.backend.gate.held.get() || started.get() {
            // Not held, or held after `store_failed` (the record it wrote
            // is a new message's pending record by then).
            e.backend.gate.release();
            pool.run_until_stalled();
            continue;
        }
        hit += 1;
        // Gone meanwhile (as the expiry sweep removes it).
        pool.run_until(async {
            store
                .delete(&crate::receive::msg_ns(&me), &id)
                .await
                .unwrap();
            store.delete(crate::receive::NS_MSGIDX, &id).await.unwrap();
            store.flush().await.unwrap();
        });
        e.backend.gate.release();
        pool.run_until_stalled();
        let r = result.borrow_mut().take().expect("finished");
        assert!(
            matches!(&r, Err(CoreError::Protocol(m)) if m == "nothing to retry"),
            "n={n}: {r:?}"
        );
        assert!(!started.get(), "n={n}: refused before `started`");
        assert!(
            e.world.uploaded.borrow().is_empty(),
            "n={n}: nothing uploaded"
        );
        assert!(
            e.world
                .requests_to("PUT", &format!("/v1/messages/{me}"))
                .is_empty(),
            "n={n}: nothing sent"
        );
        assert!(
            pool.run_until(crate::receive::get_message(&store, &me, &id))
                .unwrap()
                .is_none(),
            "n={n}: nothing stored"
        );
    }
    assert!(hit >= 1);
}

// ------------------------------------------------- Task 5 fix round 1: edit keeps

use crate::client::KeepIn;
use crate::model::{BodyRange, Style};
use crate::model::{MAX_EDIT_STARTS, MessageView};

fn keep(start: u32, from: u32) -> KeepIn {
    KeepIn { start, from }
}

fn spoiler(start: u32, length: u32) -> BodyRange {
    BodyRange::Style {
        start,
        length,
        style: Style::Spoiler,
    }
}

#[test]
fn a_spoiler_survives_a_typo_edit() {
    let mut c = connected();
    let me = c.me();
    // "teh secret plan": the spoiler covers "secret".
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh secret plan", true);
    m.ranges = vec![spoiler(4, 6)];
    c.put(&m);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &m.id,
        "the secret plan!",
        &[],
        &[keep(4, 4)],
        None,
    ));
    assert_eq!(status(r), "sent");
    // The stored copy is the transcript that went out (`apply_own_sent`).
    let s = c.stored(&m);
    assert_eq!(s.body, "the secret plan!");
    assert_eq!(s.ranges, vec![spoiler(4, 6)]);
    let ev = c.updated(&m.id);
    let v = &ev.last().unwrap()["message"];
    assert_eq!(
        v["ranges"],
        json!([{"start": 4, "length": 6, "kind": "spoiler"}])
    );
    // The view tells the renderer where the ranges are, kinds only.
    assert_eq!(
        v["editRanges"],
        json!([{"start": 4, "length": 6, "kind": "spoiler"}])
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_kept_mention_names_the_same_member_when_two_share_a_name() {
    let mut c = connected();
    let me = c.me();
    let (x, y) = (random_aci(), random_aci());
    // Both are called "M".
    let gid = c.group([0x91; 32], &[x, y], |_| {});
    let mut g = msg(&gid, &me, T0 - 100, "hi \u{FFFC}", true);
    g.ranges = vec![BodyRange::Mention {
        start: 3,
        length: 1,
        aci: y.service_id_string(),
    }];
    c.put_group_msg(&g);
    status(
        c.pool.run_until(c.client.send_edit_keeping(
            &g.id,
            "hey \u{FFFC}",
            &[],
            &[keep(4, 3)],
            None,
        )),
    );
    assert_eq!(
        c.stored(&g).ranges,
        vec![BodyRange::Mention {
            start: 4,
            length: 1,
            aci: y.service_id_string()
        }]
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_mention_of_a_member_who_left_is_not_kept_as_desktop() {
    // Desktop's edit draft turns a mention of a member who is no longer in the group
    // into plain "@Name" text (CompositionInput removeStaleMentions on mount).
    let mut c = connected();
    let me = c.me();
    let (x, gone) = (random_aci(), random_aci());
    let gid = c.group([0x92; 32], &[x], |_| {});
    let mut g = msg(&gid, &me, T0 - 100, "hi \u{FFFC} and \u{FFFC}", true);
    g.ranges = vec![
        BodyRange::Mention {
            start: 3,
            length: 1,
            aci: x.service_id_string(),
        },
        BodyRange::Mention {
            start: 9,
            length: 1,
            aci: gone.service_id_string(),
        },
    ];
    c.put_group_msg(&g);
    let before = c.stored(&g);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "hi \u{FFFC} and \u{FFFC}!",
        &[],
        &[keep(3, 3), keep(9, 9)],
        None,
    ));
    assert!(is_err(&r, ERR_BAD_RANGE), "{r:?}");
    assert_eq!(c.stored(&g), before, "nothing stored");
    // Keeping only the member still in the group goes.
    status(c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "hi \u{FFFC} and @M!",
        &[],
        &[keep(3, 3)],
        None,
    )));
    assert_eq!(
        c.stored(&g).ranges,
        vec![BodyRange::Mention {
            start: 3,
            length: 1,
            aci: x.service_id_string()
        }]
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn forged_or_broken_keeps_are_refused_with_a_fixed_code() {
    let mut c = offline();
    let me = c.me();
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh secret plan", true);
    m.ranges = vec![
        spoiler(4, 6),
        BodyRange::Style {
            start: 0,
            length: 3,
            style: Style::Bold,
        },
    ];
    c.put(&m);
    let before = c.stored(&m);
    for keeps in [
        vec![keep(4, 5)],             // no range starts there
        vec![keep(4, 4), keep(4, 4)], // a duplicate
        vec![keep(4, 4), keep(5, 4)], // the same range twice
        vec![keep(12, 4)],            // past the end of the new text
        vec![keep(0, 0)],             // "the" no longer the bold "teh"
        vec![keep(3, 4)],             // the spoiler's text moved: not covered
        (0..251).map(|i| keep(i, 4)).collect(),
    ] {
        let r = c.pool.run_until(c.client.send_edit_keeping(
            &m.id,
            "the secret plan",
            &[],
            &keeps,
            None,
        ));
        assert!(is_err(&r, ERR_BAD_RANGE), "{keeps:?}: {r:?}");
    }
    // A mention kept onto text that is no placeholder.
    let y = random_aci();
    let gid = c.group([0x93; 32], &[y], |_| {});
    let mut g = msg(&gid, &me, T0 - 100, "hi \u{FFFC}", true);
    g.ranges = vec![BodyRange::Mention {
        start: 3,
        length: 1,
        aci: y.service_id_string(),
    }];
    c.put_group_msg(&g);
    let r = c.pool.run_until(
        c.client
            .send_edit_keeping(&g.id, "hi x", &[], &[keep(3, 3)], None),
    );
    assert!(is_err(&r, ERR_BAD_RANGE), "{r:?}");
    assert_eq!(c.stored(&m), before);
    assert!(c.queue().entries.is_empty(), "nothing queued or sent");
    // The keeps JSON is parsed strictly.
    for j in [
        "[{\"start\":1}]",
        "[{\"start\":1,\"from\":2,\"x\":3}]",
        "{}",
        "[{\"start\":-1,\"from\":0}]",
    ] {
        assert!(is_err(&crate::client::parse_keeps(j), ERR_BAD_RANGE), "{j}");
    }
    assert_eq!(
        crate::client::parse_keeps("[{\"start\":1,\"from\":2}]").unwrap(),
        vec![keep(1, 2)]
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_reply_to_our_partly_delivered_group_message_goes_as_desktop() {
    let mut c = connected();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0x94; 32], &[x], |_| {});
    let mut part = msg(&gid, &me, T0 - 100, "partly", true);
    part.status = MessageStatus::Failed;
    part.delivered_some = Some(true);
    c.put_group_msg(&part);
    let mut none = msg(&gid, &me, T0 - 90, "nobody", true);
    none.status = MessageStatus::Failed;
    none.delivered_some = Some(false);
    c.put_group_msg(&none);
    let q = c
        .pool
        .run_until(c.client.compose_for(&gid, "re", Some(&part.id), &[], &[]))
        .unwrap();
    assert_eq!(q.quote.unwrap().text, "partly");
    let r = c
        .pool
        .run_until(c.client.compose_for(&gid, "re", Some(&none.id), &[], &[]));
    assert!(is_err(&r, crate::client::ERR_BAD_REPLY), "{r:?}");
    c.pool.run_until(c.client.lock());
}

// ------------------------------------------------- Task 5 fix round 2

#[test]
fn a_kept_spoiler_goes_on_the_wire() {
    let mut c = connected();
    let me = c.me();
    let carol = random_aci().service_id_string();
    let remote = c.pool.run_until(crate::send::tests::Remote::new(&[1]));
    c.e.world
        .recipients
        .borrow_mut()
        .insert(carol.clone(), remote.keys_json(None));
    let mut m = msg(&carol, &me, T0 - 1000, "teh secret plan", true);
    m.ranges = vec![spoiler(4, 6)];
    c.put(&m);
    let puts = |c: &Chat| {
        c.e.world
            .requests_to("PUT", &format!("/v1/messages/{carol}"))
    };
    let before = puts(&c).len();
    status(c.pool.run_until(c.client.send_edit_keeping(
        &m.id,
        "the secret plan",
        &[],
        &[keep(4, 4)],
        None,
    )));
    let all = puts(&c);
    assert_eq!(all.len(), before + 1);
    let body: Value = serde_json::from_slice(&all.last().unwrap().1).unwrap();
    let from = libsignal_protocol::ProtocolAddress::new(
        me.clone(),
        libsignal_protocol::DeviceId::try_from(OUR_DEVICE).unwrap(),
    );
    let content = c.pool.run_until(remote.open_put(&from, &carol, 1, &body));
    let Some(crate::provision::proto::content::Content::EditMessage(em)) = content.content else {
        panic!("not an EditMessage");
    };
    let dm = em.data_message.unwrap();
    assert_eq!(dm.body.as_deref(), Some("the secret plan"));
    assert_eq!(dm.body_ranges.len(), 1);
    let r = &dm.body_ranges[0];
    assert_eq!((r.start, r.length), (Some(4), Some(6)));
    assert_eq!(
        r.associated_value,
        Some(crate::provision::proto::body_range::AssociatedValue::Style(
            crate::provision::proto::body_range::Style::Spoiler as i32
        ))
    );
    c.pool.run_until(c.client.lock());
}

/// Our message to Bob with `n` distinct range starts: a bold and an italic one character
/// each at every even offset (two kinds per start).
fn formatted(c: &mut Chat, n: u32) -> Message {
    let me = c.me();
    let mut m = msg(
        &c.bob.clone(),
        &me,
        T0 - 1000,
        &"ab".repeat(n as usize),
        true,
    );
    m.ranges = (0..n)
        .flat_map(|i| {
            [Style::Bold, Style::Italic].map(|style| BodyRange::Style {
                start: 2 * i,
                length: 1,
                style,
            })
        })
        .collect();
    c.put(&m);
    m
}

#[test]
fn a_heavily_formatted_message_just_under_the_limit_edits_with_every_range() {
    let mut c = offline();
    let m = formatted(&mut c, MAX_EDIT_STARTS as u32);
    let keeps: Vec<KeepIn> = (0..MAX_EDIT_STARTS as u32)
        .map(|i| keep(2 * i, 2 * i))
        .collect();
    let text = format!("{}!", "ab".repeat(MAX_EDIT_STARTS));
    status(
        c.pool
            .run_until(c.client.send_edit_keeping(&m.id, &text, &[], &keeps, None)),
    );
    // 250 bold and 250 italic: counted per style, as the store and Desktop do.
    let s = c.stored(&m);
    assert_eq!(s.ranges.len(), 2 * MAX_EDIT_STARTS);
    assert!(crate::model::ranges_in_bounds(&s.ranges));
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_message_over_the_limit_of_range_starts_cannot_be_edited() {
    let mut c = offline();
    let me = c.me();
    // 250 bold starts and one italic start: within the store's per-kind bound, 251 starts.
    let mut m = msg(
        &c.bob.clone(),
        &me,
        T0 - 1000,
        &"ab".repeat(MAX_EDIT_STARTS),
        true,
    );
    m.ranges = (0..MAX_EDIT_STARTS as u32)
        .map(|i| BodyRange::Style {
            start: 2 * i,
            length: 1,
            style: Style::Bold,
        })
        .chain([BodyRange::Style {
            start: 1,
            length: 1,
            style: Style::Italic,
        }])
        .collect();
    c.put(&m);
    let v = MessageView::from(&c.stored(&m));
    assert!(!v.can_edit && !v.edit_any_time && v.edit_ranges.is_none());
    let r = c.pool.run_until(c.client.send_edit(&m.id, "x", &[]));
    assert!(is_err(&r, ERR_NOT_EDITABLE), "{r:?}");
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_kept_mention_compares_member_acis_canonically() {
    let mut c = connected();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0x95; 32], &[x], |_| {});
    let mut g = msg(&gid, &me, T0 - 100, "hi \u{FFFC}", true);
    // Stored in another spelling of the same ACI.
    g.ranges = vec![BodyRange::Mention {
        start: 3,
        length: 1,
        aci: x.service_id_string().to_uppercase(),
    }];
    c.put_group_msg(&g);
    status(
        c.pool.run_until(c.client.send_edit_keeping(
            &g.id,
            "hey \u{FFFC}",
            &[],
            &[keep(4, 3)],
            None,
        )),
    );
    assert_eq!(
        c.stored(&g).ranges,
        vec![BodyRange::Mention {
            start: 4,
            length: 1,
            aci: x.service_id_string()
        }]
    );
    c.pool.run_until(c.client.lock());
}

// ------------------------------------------------- Task 5 fix round 3

#[test]
fn an_own_message_with_an_invalid_stored_range_cannot_be_edited() {
    // Ranges are not validated when stored (a sync from our other device): an overrunning
    // spoiler is shown clamped, so an edit could not keep it; the message takes no edit.
    let mut c = offline();
    let me = c.me();
    let bad = [
        spoiler(4, 50), // overruns the body
        spoiler(4, 0),  // empty
        BodyRange::Mention {
            start: 0,
            length: 1,
            aci: random_aci().service_id_string(),
        }, // not on U+FFFC
    ];
    // In Bob's chat and in Note to Self (where `editAnyTime` would be set:
    // the control below), three days old.
    let bob = c.bob.clone();
    for (k, conv) in [bob.as_str(), me.as_str()].into_iter().enumerate() {
        for (i, r) in bad.iter().enumerate() {
            let ts = T0 - 1000 + 100 * k as u64 + i as u64;
            let mut m = msg(conv, &me, ts, "teh secret plan", true);
            m.ranges = vec![r.clone()];
            c.put(&m);
            let v = MessageView::from(&c.stored(&m));
            assert!(
                !v.can_edit && !v.edit_any_time && v.edit_ranges.is_none(),
                "{i}"
            );
            let r = c
                .pool
                .run_until(c.client.send_edit(&m.id, "the secret plan", &[]));
            assert!(is_err(&r, ERR_NOT_EDITABLE), "{i}: {r:?}");
        }
    }
    let mut note = msg(&me, &me, T0 - 3 * DAY, "teh secret plan", true);
    note.ranges = vec![spoiler(4, 6)];
    c.put(&note);
    let v = MessageView::from(&c.stored(&note));
    assert!(v.can_edit && v.edit_any_time, "the control: a valid range");
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

// ------------------------------------------------------- final fix wave

impl Chat {
    /// Fetches of our own account's keys (each transcript to our devices
    /// starts with one: the test server registers no other device).
    fn own_fetches(&self) -> usize {
        self.e
            .world
            .requests_to("GET", &format!("/v2/keys/{}/*", self.me()))
            .len()
    }
}

#[test]
fn a_failed_transcript_keeps_a_delete_owed_and_the_retry_sends_only_it() {
    // I1: Desktop fails the job when the sync message fails
    // (`wrapWithSyncMessageSend` L83-97); the entry stays owed, and the
    // retry goes to our devices only, with the same timestamp.
    let mut c = connected();
    let m = c.ours(T0 - 1000);
    c.e.world.own_keys_status.set(Some(500));
    let r = c.pool.run_until(c.client.send_delete(&m.id));
    assert_eq!(status(r), "queued");
    assert_eq!(c.sends(), 1, "Bob got it");
    let q = c.queue();
    assert_eq!(q.entries.len(), 1, "still owed to our own devices");
    let e = q.entries[0].clone();
    assert!(e.sync_owed && e.reached && e.attempts == 1, "{e:?}");
    let before = c.own_fetches();
    c.e.world.own_keys_status.set(None);
    c.e.clock.advance(backoff_ms(2));
    c.pool.run_until_stalled();
    assert_eq!(c.sends(), 1, "not sent to Bob again");
    assert_eq!(c.own_fetches(), before + 1, "the transcript went");
    assert!(c.queue().entries.is_empty());
    assert!(c.stored(&m).deleted);
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_failed_note_to_self_transcript_keeps_the_edit_owed() {
    // I1: in Note to Self the transcript is the only send; a failed one
    // must not lose the edit for our other devices.
    let mut c = connected();
    let me = c.me();
    let note = msg(&me, &me, T0 - 1000, "note", true);
    c.put(&note);
    c.e.world.own_keys_status.set(Some(500));
    let r = c.pool.run_until(c.client.send_edit(&note.id, "note!", &[]));
    assert_eq!(status(r), "queued");
    let stored = c.stored(&note);
    assert_eq!(stored.body, "note!");
    let q = c.queue();
    assert_eq!(q.entries.len(), 1, "still owed");
    let e = q.entries[0].clone();
    assert!(e.sync_owed && !e.reached, "{e:?}");
    assert_eq!(Some(e.ts), stored.edited_at);
    let before = c.own_fetches();
    c.e.world.own_keys_status.set(None);
    c.e.clock.advance(backoff_ms(2));
    c.pool.run_until_stalled();
    assert_eq!(c.own_fetches(), before + 1, "the transcript went");
    assert!(c.queue().entries.is_empty());
    assert_eq!(c.stored(&note).edit_failed, None);

    // One that never reaches our devices gives up after a day, as any
    // edit: "Not sent".
    c.e.world.own_keys_status.set(Some(500));
    status(
        c.pool
            .run_until(c.client.send_edit(&note.id, "note!!", &[])),
    );
    assert_eq!(c.queue().entries.len(), 1);
    c.e.clock.advance(DAY);
    c.pool.run_until_stalled();
    assert!(c.queue().entries.is_empty());
    let s = c.stored(&note);
    assert_eq!(s.edit_failed, s.edited_at);
    c.e.world.own_keys_status.set(None);
    c.pool.run_until(c.client.lock());
}

#[test]
fn the_core_refuses_an_edit_that_drops_a_stored_spoiler() {
    // M7: the core backs the renderer's guard. A spoiler of the newest
    // version that no identical-text keep carries over refuses the edit
    // (`bad range`): nothing stored or sent, the spoiler never dropped.
    let mut c = offline();
    let me = c.me();
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh secret plan", true);
    m.ranges = vec![
        spoiler(4, 6),
        BodyRange::Style {
            start: 0,
            length: 3,
            style: Style::Bold,
        },
    ];
    c.put(&m);
    let before = c.stored(&m);
    for keeps in [vec![], vec![keep(0, 0)]] {
        let r = c.pool.run_until(c.client.send_edit_keeping(
            &m.id,
            "the secret plan",
            &[],
            &keeps,
            None,
        ));
        assert!(is_err(&r, ERR_BAD_RANGE), "{keeps:?}: {r:?}");
    }
    assert_eq!(c.stored(&m), before);
    assert!(c.queue().entries.is_empty());
    // Formatting other than a spoiler may go; the spoiler kept, it goes.
    status(c.pool.run_until(c.client.send_edit_keeping(
        &m.id,
        "the secret plan",
        &[],
        &[keep(4, 4)],
        None,
    )));
    assert_eq!(c.stored(&m).ranges, vec![spoiler(4, 6)]);
    c.pool.run_until(c.client.lock());
}

#[test]
fn duplicate_mention_starts_take_no_edit() {
    // Triage: two mentions at one start (stored unvalidated) could not
    // both be kept: no canEdit, and the edit is refused up front.
    let mut c = connected();
    let me = c.me();
    let (x, y) = (random_aci(), random_aci());
    let gid = c.group([0x97; 32], &[x, y], |_| {});
    let mut g = msg(&gid, &me, T0 - 100, "hi \u{FFFC}", true);
    g.ranges = [x, y]
        .map(|a| BodyRange::Mention {
            start: 3,
            length: 1,
            aci: a.service_id_string(),
        })
        .to_vec();
    c.put_group_msg(&g);
    let v = MessageView::from(&c.stored(&g));
    assert!(!v.can_edit && v.edit_ranges.is_none(), "{v:?}");
    let r = c.pool.run_until(c.client.send_edit(&g.id, "hey", &[]));
    assert!(is_err(&r, ERR_NOT_EDITABLE), "{r:?}");
    assert!(c.queue().entries.is_empty());
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_stored_mention_of_length_other_than_one_takes_no_edit() {
    // Triage: a mention is one U+FFFC; one of another length could not be
    // kept, so the message takes no edit (Note to Self too: `editAnyTime`
    // is refused with `canEdit`, and is set for a well-formed note).
    let mut c = offline();
    let me = c.me();
    let x = random_aci().service_id_string();
    for (i, length) in [0u32, 2].into_iter().enumerate() {
        let mut n = msg(
            &me,
            &me,
            T0 - 3 * DAY + i as u64,
            "\u{FFFC}\u{FFFC} note",
            true,
        );
        n.ranges = vec![BodyRange::Mention {
            start: 0,
            length,
            aci: x.clone(),
        }];
        c.put(&n);
        let v = MessageView::from(&c.stored(&n));
        assert!(!v.can_edit && !v.edit_any_time, "length {length}");
        let r = c.pool.run_until(c.client.send_edit(&n.id, "note", &[]));
        assert!(is_err(&r, ERR_NOT_EDITABLE), "length {length}: {r:?}");
    }
    // The same note well formed: editable at any time.
    let mut ok = msg(&me, &me, T0 - 3 * DAY + 5, "\u{FFFC}\u{FFFC} note", true);
    ok.ranges = vec![BodyRange::Mention {
        start: 0,
        length: 1,
        aci: x.clone(),
    }];
    c.put(&ok);
    let v = MessageView::from(&c.stored(&ok));
    assert!(v.can_edit && v.edit_any_time);
    c.pool.run_until(c.client.lock());
}

// ------------------------------------------------------- Task 2 (item 4)

/// A reaction through the client's whole retry path: queued and applied
/// locally, its first send fails (Bob unknown for now) and backs off, the
/// retry reaches Bob while our transcript fails (owed, as Desktop fails the
/// job), and the next retry sends the transcript alone. The reaction stays.
#[test]
fn a_reaction_goes_through_the_client_retry_path() {
    let mut c = connected();
    let me = c.me();
    let b = c.theirs(T0 - 500);
    c.e.world.unregistered.borrow_mut().insert(c.bob.clone());
    let r = c
        .pool
        .run_until(c.client.send_reaction(&b.id, THUMBS, false));
    assert_eq!(status(r), "queued");
    assert_eq!(our_reaction(&c.stored(&b), &me).unwrap().emoji, THUMBS);
    let e = c.queue().entries[0].clone();
    assert!(
        e.attempts == 1 && !e.reached && !e.sync_owed && !e.synced,
        "{e:?}"
    );
    assert_eq!(c.sends(), 0);
    // The retry when due: Bob gets it, our transcript fails.
    c.e.world.unregistered.borrow_mut().clear();
    c.e.world.own_keys_status.set(Some(500));
    c.e.clock.advance(backoff_ms(2));
    c.pool.run_until_stalled();
    assert_eq!(c.sends(), 1, "Bob got it");
    let e = c.queue().entries[0].clone();
    assert!(
        e.attempts == 2 && e.reached && e.sync_owed && !e.synced,
        "{e:?}"
    );
    assert!(e.delivered.is_empty(), "a direct chat keeps no members");
    // The transcript alone, same timestamp; then done.
    let before = c.own_fetches();
    c.e.world.own_keys_status.set(None);
    c.e.clock.advance(backoff_ms(3));
    c.pool.run_until_stalled();
    assert_eq!(c.sends(), 1, "not to Bob again");
    assert_eq!(c.own_fetches(), before + 1, "the transcript went");
    assert!(c.queue().entries.is_empty());
    assert_eq!(our_reaction(&c.stored(&b), &me).unwrap().emoji, THUMBS);
    c.pool.run_until(c.client.lock());
}

/// A group reaction through the client's whole retry path: queued and
/// applied locally, every attempt fails (this test server has no group
/// endpoints) and backs off by Desktop's steps, the entry (with what it
/// records of who has it) survives a lock in the vault, and after a day it
/// gives up: having reached nobody, our reaction falls back to the one
/// before it.
#[test]
fn a_group_reaction_goes_through_the_client_retry_path() {
    let mut c = connected();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0x74; 32], &[x], |_| {});
    let mut t = msg(&gid, &x.service_id_string(), T0 - 100, "hi", false);
    t.reactions = vec![Reaction {
        reactor: me.clone(),
        emoji: HEART.into(),
        sent_ts: T0 - 90,
    }];
    c.put_group_msg(&t);
    let r = c
        .pool
        .run_until(c.client.send_reaction(&t.id, THUMBS, false));
    assert_eq!(status(r), "queued");
    assert_eq!(our_reaction(&c.stored(&t), &me).unwrap().emoji, THUMBS);
    let first = c.queue().entries[0].clone();
    assert_eq!(first.attempts, 1);
    assert_eq!(first.due_ms, c.e.clock.now_ms() + backoff_ms(2));
    for n in 2..5u32 {
        c.e.clock.advance(backoff_ms(n));
        c.pool.run_until_stalled();
        let e = c.queue().entries[0].clone();
        assert_eq!(e.attempts, n, "retried when due");
        assert_eq!(e.due_ms, c.e.clock.now_ms() + backoff_ms(n + 1));
        assert!(!e.reached && e.delivered.is_empty() && !e.synced);
    }
    // In the vault across a lock, as it was.
    let kept = c.queue().entries[0].clone();
    c.relock_and_connect();
    c.connect();
    let back = c.queue().entries[0].clone();
    assert_eq!((back.ts, back.created_ms), (kept.ts, kept.created_ms));
    assert!(back.attempts >= kept.attempts);
    // A day after it was queued: given up, the reaction falls back.
    c.e.clock.advance(DAY);
    c.pool.run_until_stalled();
    assert!(c.queue().entries.is_empty(), "given up");
    let r = our_reaction(&c.stored(&t), &me).unwrap();
    assert_eq!((r.emoji.as_str(), r.sent_ts), (HEART, T0 - 90));
    c.pool.run_until(c.client.lock());
}

// ------------------------------------------------- text styles Task 2: explicit styles

#[test]
fn an_edit_sends_explicit_styles_and_kept_mentions() {
    use super::compose::style_in;
    let mut c = connected();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0x94; 32], &[x], |_| {});
    let mut g = msg(&gid, &me, T0 - 100, "\u{FFFC} old", true);
    let mention = BodyRange::Mention {
        start: 0,
        length: 1,
        aci: x.service_id_string(),
    };
    g.ranges = vec![mention.clone()];
    c.put_group_msg(&g);
    status(c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} old!",
        &[],
        &[keep(0, 0)],
        Some(&[style_in(2, 3, Style::Spoiler)]),
    )));
    assert_eq!(c.stored(&g).ranges, vec![mention, spoiler(2, 3)]);

    // With explicit styles a keep carries a mention only (Task 4 ruling): a style is sent, never kept.
    let bold = |start, length| BodyRange::Style {
        start,
        length,
        style: Style::Bold,
    };
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh plan", true);
    m.ranges = vec![bold(0, 3)];
    c.put(&m);
    let before = c.stored(&m);
    let queued = c.queue().entries.len();
    // A keep with no mention to carry, overlapping explicit ranges of one style: refused.
    for (keeps, styles) in [
        (vec![keep(0, 0)], vec![style_in(0, 3, Style::Bold)]),
        (
            vec![],
            vec![style_in(0, 3, Style::Bold), style_in(2, 3, Style::Bold)],
        ),
        // Past the end of the new text.
        (vec![], vec![style_in(5, 5, Style::Italic)]),
    ] {
        let r = c.pool.run_until(c.client.send_edit_keeping(
            &m.id,
            "teh plans",
            &[],
            &keeps,
            Some(&styles),
        ));
        assert!(is_err(&r, ERR_BAD_RANGE), "{keeps:?} {styles:?}: {r:?}");
    }
    assert_eq!(c.stored(&m), before, "nothing stored");
    assert_eq!(c.queue().entries.len(), queued, "nothing queued or sent");
    status(c.pool.run_until(c.client.send_edit_keeping(
        &m.id,
        "teh plans",
        &[],
        &[],
        Some(&[style_in(4, 5, Style::Italic), style_in(0, 3, Style::Bold)]),
    )));
    assert_eq!(
        c.stored(&m).ranges,
        vec![
            bold(0, 3),
            BodyRange::Style {
                start: 4,
                length: 5,
                style: Style::Italic,
            },
        ]
    );
    c.pool.run_until(c.client.lock());
}

// ---------------------------- text styles Task 2 ruling: explicit styles own the spoilers

#[test]
fn an_edit_with_explicit_styles_widens_a_spoiler_by_typing_inside_it() {
    use super::compose::style_in;
    let mut c = connected();
    let me = c.me();
    // "teh secret plan": the spoiler covers "secret".
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh secret plan", true);
    m.ranges = vec![spoiler(4, 6)];
    c.put(&m);
    // Typed inside the spoiler: "secrets" (no keep could carry it), bold over "ecr".
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &m.id,
        "teh secrets plan",
        &[],
        &[],
        Some(&[style_in(4, 7, Style::Spoiler), style_in(5, 3, Style::Bold)]),
    ));
    assert_eq!(status(r), "sent");
    assert_eq!(
        c.stored(&m).ranges,
        vec![
            spoiler(4, 7),
            BodyRange::Style {
                start: 5,
                length: 3,
                style: Style::Bold,
            },
        ]
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn an_edit_with_empty_explicit_styles_may_drop_a_spoiler() {
    let mut c = connected();
    let me = c.me();
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh secret plan", true);
    m.ranges = vec![spoiler(4, 6)];
    c.put(&m);
    let r =
        c.pool.run_until(
            c.client
                .send_edit_keeping(&m.id, "the secret plan", &[], &[], Some(&[])),
        );
    assert_eq!(status(r), "sent");
    let s = c.stored(&m);
    assert_eq!(s.body, "the secret plan");
    assert!(s.ranges.is_empty(), "{:?}", s.ranges);
    c.pool.run_until(c.client.lock());
}

#[test]
fn an_edit_without_styles_that_drops_a_spoiler_is_still_refused() {
    let mut c = offline();
    let me = c.me();
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh secret plan", true);
    m.ranges = vec![spoiler(4, 6)];
    c.put(&m);
    let before = c.stored(&m);
    for keeps in [vec![], vec![keep(3, 4)]] {
        let r = c.pool.run_until(c.client.send_edit_keeping(
            &m.id,
            "the secret plan",
            &[],
            &keeps,
            None,
        ));
        assert!(is_err(&r, ERR_BAD_RANGE), "{keeps:?}: {r:?}");
    }
    // `send_edit` (no keeps, no styles) is the old path too.
    let r = c
        .pool
        .run_until(c.client.send_edit(&m.id, "the secret plan", &[]));
    assert!(is_err(&r, ERR_BAD_RANGE), "{r:?}");
    assert_eq!(c.stored(&m), before, "nothing stored");
    assert!(c.queue().entries.is_empty(), "nothing queued or sent");
    c.pool.run_until(c.client.lock());
}

#[test]
fn an_edit_counts_explicit_styles_per_style() {
    use super::compose::style_in;
    let mut c = offline();
    let me = c.me();
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh plan", true);
    m.ranges = vec![bold4(0, 3)];
    c.put(&m);
    let before = c.stored(&m);
    let text = format!("teh {}", "x".repeat(600));
    // `n` explicit bolds of one character each at 4, 6, 8, ...
    let explicit = |n: u32| -> Vec<StyleIn> {
        (0..n)
            .map(|i| style_in(4 + 2 * i, 1, Style::Bold))
            .collect()
    };
    // 251 bolds: past the bound (the stored bold is not kept: styles are sent, Task 4 ruling).
    let r =
        c.pool.run_until(
            c.client
                .send_edit_keeping(&m.id, &text, &[], &[], Some(&explicit(251))),
        );
    assert!(is_err(&r, ERR_BAD_RANGE), "{r:?}");
    assert_eq!(c.stored(&m), before, "nothing stored");
    assert!(c.queue().entries.is_empty(), "nothing queued or sent");
    // 250: the bound.
    c.pool
        .run_until(
            c.client
                .send_edit_keeping(&m.id, &text, &[], &[], Some(&explicit(250))),
        )
        .unwrap();
    let s = c.stored(&m);
    assert_eq!(s.ranges.len(), 250);
    assert_eq!(s.ranges[0], bold4(4, 1));
    c.pool.run_until(c.client.lock());
}

// ------------- text styles Task 4 ruling: with explicit styles a keep carries its mention only

/// A group message "\u{FFFC} is here" whose bold [0, 4) starts at its mention (Ann's).
fn bold_at_a_mention(c: &mut Chat, id: u8) -> (Message, BodyRange) {
    let me = c.me();
    let x = random_aci();
    let gid = c.group([id; 32], &[x], |_| {});
    let mut g = msg(&gid, &me, T0 - 100, "\u{FFFC} is here", true);
    let mention = BodyRange::Mention {
        start: 0,
        length: 1,
        aci: x.service_id_string(),
    };
    g.ranges = vec![mention.clone(), bold4(0, 4)];
    c.put_group_msg(&g);
    (g, mention)
}

fn bold4(start: u32, length: u32) -> BodyRange {
    BodyRange::Style {
        start,
        length,
        style: Style::Bold,
    }
}

#[test]
fn an_edit_with_styles_keeps_a_mention_without_the_style_that_starts_there() {
    use super::compose::style_in;
    let mut c = connected();
    // The text under the bold changes ("is" -> "was"): sent with the bold explicit.
    let (g, mention) = bold_at_a_mention(&mut c, 0xa1);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} was here",
        &[],
        &[keep(0, 0)],
        Some(&[style_in(0, 5, Style::Bold)]),
    ));
    status(r); // queued: no group server in the tests
    assert_eq!(c.stored(&g).ranges, vec![mention, bold4(0, 5)]);
    // The bold extended over the same text: no overlap with a copy.
    let (g, mention) = bold_at_a_mention(&mut c, 0xa2);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} is here!",
        &[],
        &[keep(0, 0)],
        Some(&[style_in(0, 9, Style::Bold)]),
    ));
    status(r); // queued: no group server in the tests
    assert_eq!(c.stored(&g).ranges, vec![mention, bold4(0, 9)]);
    // The bold toggled off: it does not come back.
    let (g, mention) = bold_at_a_mention(&mut c, 0xa3);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} is here!",
        &[],
        &[keep(0, 0)],
        Some(&[]),
    ));
    status(r); // queued: no group server in the tests
    assert_eq!(c.stored(&g).ranges, vec![mention]);
    c.pool.run_until(c.client.lock());
}

#[test]
fn an_edit_with_styles_refuses_a_keep_of_styles_only() {
    // The renderer keeps mentions only: a keep with nothing to carry is malformed.
    let mut c = offline();
    let me = c.me();
    let mut m = msg(&c.bob.clone(), &me, T0 - 1000, "teh plan", true);
    m.ranges = vec![bold4(0, 3)];
    c.put(&m);
    let before = c.stored(&m);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &m.id,
        "teh plans",
        &[],
        &[keep(0, 0)],
        Some(&[]),
    ));
    assert!(is_err(&r, ERR_BAD_RANGE), "{r:?}");
    assert_eq!(c.stored(&m), before, "nothing stored");
    assert!(c.queue().entries.is_empty(), "nothing queued or sent");
    c.pool.run_until(c.client.lock());
}

#[test]
fn an_edit_without_styles_still_copies_the_style_at_a_kept_mention() {
    let mut c = connected();
    // Unchanged text under the bold: the keep carries mention and bold, as before.
    let (g, mention) = bold_at_a_mention(&mut c, 0xa4);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} is here!",
        &[],
        &[keep(0, 0)],
        None,
    ));
    status(r); // queued: no group server in the tests
    assert_eq!(c.stored(&g).ranges, vec![mention, bold4(0, 4)]);
    // Changed text under it: refused, as before.
    let (g, _) = bold_at_a_mention(&mut c, 0xa5);
    let before = c.stored(&g);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} was here",
        &[],
        &[keep(0, 0)],
        None,
    ));
    assert!(is_err(&r, ERR_BAD_RANGE), "{r:?}");
    assert_eq!(c.stored(&g), before, "nothing stored");
    c.pool.run_until(c.client.lock());
}

#[test]
fn only_an_edit_with_styles_refuses_overlapping_styles() {
    use super::compose::style_in;
    let mut c = connected();
    // Final ruling M3: without styles (the old path) kept styles that overlap within a style (as
    // stored from another device) are kept as before.
    let (mut g, mention) = bold_at_a_mention(&mut c, 0xa7);
    g.ranges = vec![mention.clone(), bold4(0, 4), bold4(2, 4)];
    c.put_group_msg(&g);
    status(c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} is here!",
        &[],
        &[keep(0, 0), keep(2, 2)],
        None,
    )));
    assert_eq!(c.stored(&g).ranges, vec![mention, bold4(0, 4), bold4(2, 4)]);
    // With explicit styles an overlap is refused.
    let (g, _) = bold_at_a_mention(&mut c, 0xa8);
    let before = c.stored(&g);
    let r = c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} is here!",
        &[],
        &[keep(0, 0)],
        Some(&[style_in(0, 4, Style::Bold), style_in(2, 4, Style::Bold)]),
    ));
    assert!(is_err(&r, ERR_BAD_RANGE), "{r:?}");
    assert_eq!(c.stored(&g), before, "nothing stored");
    c.pool.run_until(c.client.lock());
}

#[test]
fn an_edit_with_styles_keeps_a_mention_without_the_spoiler_that_starts_there() {
    use super::compose::style_in;
    let mut c = connected();
    let me = c.me();
    let x = random_aci();
    let gid = c.group([0xa6; 32], &[x], |_| {});
    let mut g = msg(&gid, &me, T0 - 100, "\u{FFFC} is here", true);
    let mention = BodyRange::Mention {
        start: 0,
        length: 1,
        aci: x.service_id_string(),
    };
    g.ranges = vec![mention.clone(), spoiler(0, 4)];
    c.put_group_msg(&g);
    // The text under the spoiler changes: the spoiler is the explicit one, not a copy.
    status(c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} was here",
        &[],
        &[keep(0, 0)],
        Some(&[style_in(0, 5, Style::Spoiler)]),
    )));
    assert_eq!(c.stored(&g).ranges, vec![mention.clone(), spoiler(0, 5)]);
    // Toggled off (the renderer's guard allowed it): not copied back, and no spoiler guard here.
    status(c.pool.run_until(c.client.send_edit_keeping(
        &g.id,
        "\u{FFFC} was here",
        &[],
        &[keep(0, 0)],
        Some(&[]),
    )));
    assert_eq!(c.stored(&g).ranges, vec![mention]);
    c.pool.run_until(c.client.lock());
}

/// Call-history lines are no messages: no reply quotes one, and no
/// reaction, edit or delete for everyone names one (plan R4), whichever
/// way the line goes. Nothing is stored, queued or sent.
#[test]
fn call_lines_take_no_reply_reaction_edit_or_delete() {
    let mut c = connected();
    let me = c.me();
    let bob = c.bob.clone();
    let incoming = call_line(&bob, &bob, T0 - 1000, None);
    c.put(&incoming);
    // An outgoing line: our own id, as the receiver names one.
    let mut outgoing = call_line(&bob, &me, T0 - 900, None);
    outgoing.call.as_mut().unwrap().incoming = false;
    outgoing.call.as_mut().unwrap().status = crate::model::CallStatus::Accepted;
    c.put(&outgoing);
    let gid = put_group_with(&mut c.pool, &c.client, [3; 32], c.phone.aci, &[], &[]);
    let group = call_line(&gid, &me, T0 - 800, None);
    put_msg(&mut c.pool, &c.client, &group, ConversationKind::Group);
    let before = message_puts(&c.e.world);
    for line in [&incoming, &outgoing, &group] {
        let stored = c.stored(line);
        for emoji in [THUMBS, HEART] {
            let r = c
                .pool
                .run_until(c.client.send_reaction(&line.id, emoji, false));
            assert!(is_err(&r, ERR_BAD_TARGET), "react {}: {r:?}", line.ts);
            let r = c
                .pool
                .run_until(c.client.send_reaction(&line.id, emoji, true));
            assert!(is_err(&r, ERR_BAD_TARGET), "unreact {}: {r:?}", line.ts);
        }
        let r = c.pool.run_until(c.client.send_edit(&line.id, "x", &[]));
        assert!(is_err(&r, ERR_BAD_TARGET), "edit {}: {r:?}", line.ts);
        let r = c.pool.run_until(c.client.send_delete(&line.id));
        assert!(is_err(&r, ERR_BAD_TARGET), "delete {}: {r:?}", line.ts);
        let r = c.pool.run_until(
            c.client
                .send_text(&line.conv_id, "re", Some(&line.id), &[], &[]),
        );
        assert!(
            is_err(&r, crate::client::ERR_BAD_REPLY),
            "reply {}: {r:?}",
            line.ts
        );
        assert_eq!(c.stored(line), stored, "unchanged");
    }
    assert_eq!(message_puts(&c.e.world), before, "nothing was sent");
    assert!(c.queue().entries.is_empty(), "nothing was queued");
    c.pool.run_until(c.client.lock());
}
