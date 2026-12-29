// SPDX-License-Identifier: AGPL-3.0-only

//! Pictures through the client: `get_pictures`, the connection's picture
//! worker (unauthenticated profile fetch, cdn 0 download) and lock.

use super::*;
use crate::model::ContactNames;
use crate::pictures::{MAX_IDS, profile_tag, read_record};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

const KEY: [u8; 32] = [0x31; 32];

fn avatar_path(n: u8) -> String {
    format!("profiles/{}==", ((b'A' + n) as char).to_string().repeat(22))
}

fn jpeg(n: u8) -> Vec<u8> {
    let mut v = b"\xff\xd8\xff\xe0\0\x10JFIF".to_vec();
    v.resize(200, n);
    v
}

fn encrypt(plain: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let iv = [7u8; 12];
    let mut buf = plain.to_vec();
    let tag = Aes256Gcm::new_from_slice(key)
        .unwrap()
        .encrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut buf)
        .unwrap();
    let mut out = iv.to_vec();
    out.extend_from_slice(&buf);
    out.extend_from_slice(&tag);
    out
}

/// A contact `n` with profile key [`KEY`] whose profile names
/// [`avatar_path`] `n`, served (encrypted [`jpeg`] `n`) by cdn 0.
fn contact_with_picture(pool: &mut LocalPool, e: &Env, client: &C, n: u8) -> String {
    let aci = Aci::from_uuid_bytes([n; 16]).service_id_string();
    picture_of(pool, e, client, aci, n)
}

/// [`contact_with_picture`] for contact `aci`.
fn picture_of(pool: &mut LocalPool, e: &Env, client: &C, aci: String, n: u8) -> String {
    let mut c = ContactNames::default();
    c.profile_key = Some(KEY);
    let store = client.store().unwrap();
    pool.run_until(crate::receive::put_contact(&store, &aci, &c))
        .unwrap();
    pool.run_until(store.flush()).unwrap();
    let path = avatar_path(n);
    e.world
        .profiles
        .borrow_mut()
        .insert(aci.clone(), (200, json!({ "avatar": path })));
    e.world
        .cdn
        .borrow_mut()
        .insert(format!("/{path}"), (200, encrypt(&jpeg(n), &KEY)));
    aci
}

/// A running connection: its push channel, the events and whether it ended.
type Connected = (
    mpsc::UnboundedSender<WebSocketRequestMessage>,
    Rc<RefCell<Vec<Value>>>,
    Rc<Cell<bool>>,
);

/// Connect with a push channel and give the client Signal server time.
fn connect(pool: &mut LocalPool, e: &Env, client: &C) -> Connected {
    let (push_tx, push_rx) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let done = spawn_run(pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();
    (push_tx, events, done)
}

/// The renderer's request with `ids[0]` the open chat: `ids` become the
/// view (queueing on).
fn get(pool: &mut LocalPool, client: &C, ids: &[&str]) -> Vec<(String, Option<Vec<u8>>)> {
    lookup(pool, client, ids, true, true)
}

/// The renderer's request with no chat open (`ids`: list rows only).
fn get_closed(pool: &mut LocalPool, client: &C, ids: &[&str]) -> Vec<(String, Option<Vec<u8>>)> {
    lookup(pool, client, ids, true, false)
}

/// The worker's answer to `pictureUpdated` (queueing off).
fn serve(pool: &mut LocalPool, client: &C, ids: &[&str]) -> Vec<(String, Option<Vec<u8>>)> {
    lookup(pool, client, ids, false, false)
}

fn lookup(
    pool: &mut LocalPool,
    client: &C,
    ids: &[&str],
    queue: bool,
    open: bool,
) -> Vec<(String, Option<Vec<u8>>)> {
    let ids: Vec<String> = ids.iter().map(|s| (*s).to_owned()).collect();
    let out = pool
        .run_until(client.get_pictures(&ids, queue, open))
        .unwrap();
    pool.run_until_stalled();
    out.into_iter()
        .map(|(id, b)| (id, b.map(|b| b.to_vec())))
        .collect()
}

fn cdn0_opens(w: &World) -> usize {
    w.opens.borrow().iter().filter(|o| o.0 == CDN0_HOST).count()
}

fn updated(events: &RefCell<Vec<Value>>) -> Vec<Value> {
    events
        .borrow()
        .iter()
        .filter(|v| v["type"] == "pictureUpdated")
        .cloned()
        .collect()
}

#[test]
fn get_pictures_fetches_anonymously_stores_and_serves() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let a = contact_with_picture(&mut pool, &e, &client, 1);
    let (_push, events, _done) = connect(&mut pool, &e, &client);
    // Nothing stored yet: none now, the fetch runs in the background.
    assert_eq!(get(&mut pool, &client, &[&a]), vec![(a.clone(), None)]);
    assert_eq!(
        updated(&events),
        vec![json!({"type": "pictureUpdated", "convId": a})]
    );
    assert_eq!(
        get(&mut pool, &client, &[&a]),
        vec![(a.clone(), Some(jpeg(1)))]
    );
    // The profile fetch went out once, with only the access key header.
    let fetches: Vec<Seen> = e
        .world
        .requests
        .borrow()
        .iter()
        .filter(|r| r.1.starts_with("/v1/profile/"))
        .cloned()
        .collect();
    assert_eq!(fetches.len(), 1);
    assert!(fetches[0].1.starts_with(&format!("/v1/profile/{a}/")));
    assert_eq!(fetches[0].2.len(), 1);
    assert!(
        fetches[0].2[0]
            .to_ascii_lowercase()
            .starts_with("unidentified-access-key:")
    );
    // On an unauthenticated socket: some chat upgrade had no credentials.
    assert!(
        e.world.heads.borrow().iter().any(|h| {
            h.starts_with("GET /v1/websocket/ ") && header(h, "authorization").is_none()
        })
    );
    // The blob came from cdn 0 at the avatar path.
    assert_eq!(
        *e.world.cdn_paths.borrow(),
        vec![format!("/{}", avatar_path(1))]
    );
    assert_eq!(cdn0_opens(&e.world), 1);
    // Stored in the vault under the profile key's tag, committed.
    let store = client.store().unwrap();
    let r = pool.run_until(read_record(&store, &a)).unwrap().unwrap();
    assert_eq!(r.source_tag, profile_tag(&KEY));
    assert_eq!(r.fetched_at_secs, SERVER_NOW / 1000);
    pool.run_until(client.lock());
    let reopened = reopen(&mut pool, &e);
    let store = reopened.store().unwrap();
    assert!(pool.run_until(read_record(&store, &a)).unwrap().is_some());
}

#[test]
fn get_pictures_refuses_too_many_ids_and_locked_clients() {
    {
        let (mut pool, e) = env();
        let unlinked = pool.run_until(e.create());
        assert!(
            pool.run_until(unlinked.get_pictures(&[], true, false))
                .is_err()
        );
    }
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let ids = vec!["x".to_owned(); MAX_IDS + 1];
    let err = pool
        .run_until(client.get_pictures(&ids, true, false))
        .unwrap_err();
    assert_eq!(err.to_string(), "protocol error: pictures: too many ids");
    assert!(
        pool.run_until(client.get_pictures(&ids[..MAX_IDS], true, false))
            .is_ok()
    );
    pool.run_until(client.lock());
    assert!(
        pool.run_until(client.get_pictures(&[], true, false))
            .is_err()
    );
}

#[test]
fn lock_cancels_queue_and_writes_nothing() {
    // Review Focus 4, through the client: a download in flight and another
    // id queued when the lock comes.
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let a = contact_with_picture(&mut pool, &e, &client, 1);
    let b = contact_with_picture(&mut pool, &e, &client, 2);
    let (_push, events, done) = connect(&mut pool, &e, &client);
    let gate = Rc::new(Gate::default());
    *e.world.cdn_gate.borrow_mut() = Some(gate.clone());
    get(&mut pool, &client, &[&a, &b]);
    assert_eq!(cdn0_opens(&e.world), 1);
    assert_eq!(client.inner.pictures.queued(), vec![b.clone()]);

    pool.run_until(client.lock());
    pool.run_until_stalled();
    assert!(done.get());
    assert!(client.inner.pictures.queued().is_empty());
    // The download was dropped with its transport, before the gate opened.
    assert_eq!(e.world.cdn_closed.get(), 1);
    gate.release();
    e.clock.advance(5_000);
    pool.run_until_stalled();
    assert!(updated(&events).is_empty());

    let reopened = reopen(&mut pool, &e);
    let store = reopened.store().unwrap();
    assert!(pool.run_until(read_record(&store, &a)).unwrap().is_none());
    assert!(pool.run_until(read_record(&store, &b)).unwrap().is_none());
    assert!(reopened.inner.pictures.queued().is_empty());
}

#[test]
fn lock_during_get_pictures_queues_nothing() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let a = contact_with_picture(&mut pool, &e, &client, 1);
    // Hold the read of the picture record.
    let key = client.store().unwrap().physical_key_for_test("picture", &a);
    *e.backend.gate.watch.borrow_mut() = Some((key, 0));
    let result = Rc::new(RefCell::new(None));
    let (c2, a2, r2) = (client.clone(), a.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.get_pictures(&[a2], true, true).await.map(|_| ()));
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get());
    pool.run_until(client.lock());
    e.backend.gate.release();
    pool.run_until_stalled();
    assert!(result.borrow_mut().take().unwrap().is_err());
    assert!(client.inner.pictures.queued().is_empty());
}

/// C1: the worker answers each `pictureUpdated` with a lookup of that one
/// id; that lookup must not replace the in-view queue (the other rows
/// still load).
#[test]
fn event_path_lookup_keeps_the_view_queue() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let a = contact_with_picture(&mut pool, &e, &client, 1);
    let b = contact_with_picture(&mut pool, &e, &client, 2);
    let (_push, events, _done) = connect(&mut pool, &e, &client);
    // The renderer's view: both rows.
    get(&mut pool, &client, &[&a, &b]);
    assert_eq!(
        updated(&events),
        vec![json!({"type": "pictureUpdated", "convId": a})]
    );
    // The worker's answer to that event: a lookup of `a` alone.
    assert_eq!(
        serve(&mut pool, &client, &[&a]),
        vec![(a.clone(), Some(jpeg(1)))]
    );
    assert_eq!(client.inner.pictures.queued(), vec![b.clone()]);
    e.clock.advance(5_000);
    pool.run_until_stalled();
    assert_eq!(
        updated(&events),
        vec![
            json!({"type": "pictureUpdated", "convId": a}),
            json!({"type": "pictureUpdated", "convId": b}),
        ]
    );
    let store = client.store().unwrap();
    assert!(pool.run_until(read_record(&store, &b)).unwrap().is_some());
}

/// M3: an empty view (the renderer's list went empty) clears the view set
/// and the queue.
#[test]
fn empty_view_clears_view_and_queue() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let a = contact_with_picture(&mut pool, &e, &client, 1);
    let b = contact_with_picture(&mut pool, &e, &client, 2);
    let (_push, events, _done) = connect(&mut pool, &e, &client);
    get(&mut pool, &client, &[&a, &b]);
    assert_eq!(client.inner.pictures.queued(), vec![b.clone()]);
    assert_eq!(client.inner.pictures.view(), vec![a.clone(), b.clone()]);
    // Serving only leaves both alone.
    assert!(serve(&mut pool, &client, &[]).is_empty());
    assert_eq!(client.inner.pictures.queued(), vec![b.clone()]);
    assert!(get(&mut pool, &client, &[]).is_empty());
    assert!(client.inner.pictures.queued().is_empty());
    assert!(client.inner.pictures.view().is_empty());
    e.clock.advance(5_000);
    pool.run_until_stalled();
    assert_eq!(
        updated(&events),
        vec![json!({"type": "pictureUpdated", "convId": a})]
    );
}

fn profile_fetches(w: &World) -> usize {
    w.requests
        .borrow()
        .iter()
        .filter(|r| r.1.starts_with("/v1/profile/"))
        .count()
}

/// M4: an unchanged view is looked at again every 10 minutes (by the local
/// clock): an id whose last attempt failed transiently is retried, and a
/// picture that became stale (24 h) is fetched again, still rate-limited.
#[test]
fn unchanged_view_is_revisited_every_ten_minutes() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let a = contact_with_picture(&mut pool, &e, &client, 1);
    // The profile fetch fails transiently first (500: nothing stored).
    let ok = e.world.profiles.borrow_mut().remove(&a).unwrap();
    e.world
        .profiles
        .borrow_mut()
        .insert(a.clone(), (500, json!({})));
    let (push, events, _done) = connect(&mut pool, &e, &client);
    assert_eq!(get(&mut pool, &client, &[&a]), vec![(a.clone(), None)]);
    assert_eq!(profile_fetches(&e.world), 1);
    let store = client.store().unwrap();
    assert!(pool.run_until(read_record(&store, &a)).unwrap().is_none());
    e.world.profiles.borrow_mut().insert(a.clone(), ok);
    // Not before 10 minutes.
    e.clock.advance(9 * 60_000);
    push_timestamp(&push, SERVER_NOW + 9 * 60_000);
    pool.run_until_stalled();
    assert_eq!(profile_fetches(&e.world), 1);
    e.clock.advance(60_000);
    push_timestamp(&push, SERVER_NOW + 10 * 60_000);
    pool.run_until_stalled();
    assert_eq!(profile_fetches(&e.world), 2, "retried");
    assert_eq!(
        updated(&events),
        vec![json!({"type": "pictureUpdated", "convId": a})]
    );
    // Fresh: the next looks fetch nothing.
    e.clock.advance(10 * 60_000);
    push_timestamp(&push, SERVER_NOW + 20 * 60_000);
    pool.run_until_stalled();
    assert_eq!(profile_fetches(&e.world), 2);
    // 24 h later by server time: stale, fetched again at the next look.
    let later = SERVER_NOW + 20 * 60_000 + 86_400_000;
    push_timestamp(&push, later);
    pool.run_until_stalled();
    assert_eq!(profile_fetches(&e.world), 2);
    e.clock.advance(10 * 60_000);
    push_timestamp(&push, later + 10 * 60_000);
    pool.run_until_stalled();
    assert_eq!(profile_fetches(&e.world), 3, "refreshed");
}

/// I2 (c) with M4: a new profile key in a message reports the picture (the
/// old one goes) and the view is looked at again at once, so the new
/// profile's picture is fetched without a new view.
#[test]
fn new_profile_key_in_a_message_refetches_the_picture() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let alice = pool.run_until(Alice::new());
    let a = alice.aci.service_id_string();
    let mut c = ContactNames::default();
    c.profile_key = Some(KEY);
    let store = client.store().unwrap();
    pool.run_until(crate::receive::put_contact(&store, &a, &c))
        .unwrap();
    pool.run_until(store.flush()).unwrap();
    let path = avatar_path(1);
    w.profiles
        .borrow_mut()
        .insert(a.clone(), (200, json!({ "avatar": path })));
    w.cdn
        .borrow_mut()
        .insert(format!("/{path}"), (200, encrypt(&jpeg(1), &KEY)));
    let (push, events, _done) = connect(&mut pool, &e, &client);
    get(&mut pool, &client, &[&a]);
    assert_eq!(
        get(&mut pool, &client, &[&a]),
        vec![(a.clone(), Some(jpeg(1)))]
    );
    assert_eq!(profile_fetches(&w), 1);
    // Alice's messages carry her new profile key ([3; 32]); her profile
    // under it has another picture.
    let new_key = [3u8; 32];
    w.cdn
        .borrow_mut()
        .insert(format!("/{path}"), (200, encrypt(&jpeg(2), &new_key)));
    let body = pool.run_until(alice.message_to(&w, &phone, "new key", T0 + 10));
    push.unbounded_send(WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some("/api/v1/message".into()),
        body: Some(body),
        headers: vec![format!("X-Signal-Timestamp:{}", SERVER_NOW + 1_000)],
        id: Some(77),
    })
    .unwrap();
    pool.run_until_stalled();
    assert_eq!(
        updated(&events).len(),
        2,
        "the key change is reported: the old picture goes"
    );
    assert_eq!(serve(&mut pool, &client, &[&a]), vec![(a.clone(), None)]);
    e.clock.advance(1_000);
    push_timestamp(&push, SERVER_NOW + 2_000);
    pool.run_until_stalled();
    assert_eq!(profile_fetches(&w), 2, "fetched again without a new view");
    assert_eq!(updated(&events).len(), 3);
    assert_eq!(
        serve(&mut pool, &client, &[&a]),
        vec![(a.clone(), Some(jpeg(2)))]
    );
}

/// N1: an older view request that finishes after a newer one never
/// overwrites the newer view and queue (the worker runs commands
/// concurrently; a vault read can outlast the shell's pacing).
#[test]
fn an_older_view_finishing_last_does_not_undo_a_newer_one() {
    for newer_is_empty in [false, true] {
        let (mut pool, e) = env();
        let (client, _phone) = pool.run_until(link(&e));
        let a = contact_with_picture(&mut pool, &e, &client, 1);
        let b = contact_with_picture(&mut pool, &e, &client, 2);
        // Hold the read of a's picture record (the older request).
        let key = client.store().unwrap().physical_key_for_test("picture", &a);
        *e.backend.gate.watch.borrow_mut() = Some((key, 0));
        let result = Rc::new(RefCell::new(None));
        let (c2, a2, r2) = (client.clone(), a.clone(), result.clone());
        pool.spawner()
            .spawn_local(async move {
                *r2.borrow_mut() = Some(c2.get_pictures(&[a2], true, true).await.map(|_| ()));
            })
            .unwrap();
        pool.run_until_stalled();
        assert!(e.backend.gate.held.get());
        // The newer request completes first.
        let newer: Vec<&str> = if newer_is_empty { vec![] } else { vec![&b] };
        get(&mut pool, &client, &newer);
        let want: Vec<String> = newer.iter().map(|s| (*s).to_owned()).collect();
        assert_eq!(client.inner.pictures.view(), want);
        assert_eq!(client.inner.pictures.queued(), want);
        e.backend.gate.release();
        pool.run_until_stalled();
        // The older one still serves its caller, but changes nothing.
        assert!(result.borrow_mut().take().unwrap().is_ok());
        assert_eq!(
            client.inner.pictures.view(),
            want,
            "empty: {newer_is_empty}"
        );
        assert_eq!(
            client.inner.pictures.queued(),
            want,
            "empty: {newer_is_empty}"
        );
    }
}

/// N2: a group-avatar `PictureUpdated` from the group refresher (through
/// its env) asks for the view to be looked at again; other events do not.
#[test]
fn group_env_picture_event_bumps_the_revisit() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let group_env = ClientGroupEnv::shared(&client.inner);
    let before = client.inner.pictures.revisit_count();
    group_env.emit(&Event::KeepCapReached);
    assert_eq!(client.inner.pictures.revisit_count(), before);
    group_env.emit(&Event::PictureUpdated {
        conv_id: "g:x".into(),
    });
    assert_eq!(client.inner.pictures.revisit_count(), before + 1);
}

/// A profile name blob (signal-facts §2.2), base64 as the server sends it.
fn name_blob(given: &str, key: &[u8; 32]) -> String {
    let mut plain = given.as_bytes().to_vec();
    plain.resize(53, 0);
    base64::engine::general_purpose::STANDARD.encode(encrypt(&plain, key))
}

fn direct_conversation(id: &str) -> crate::model::Conversation {
    crate::model::Conversation {
        id: id.to_owned(),
        kind: crate::model::ConversationKind::Direct,
        title: id.to_owned(),
        last_ts: T0,
        unread: 0,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    }
}

/// Through the client: the profile's `name` is decrypted, stored in the
/// contact record and the chat's title is reported refreshed.
#[test]
fn name_is_saved_and_title_refreshes() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let a = contact_with_picture(&mut pool, &e, &client, 1);
    e.world.profiles.borrow_mut().insert(
        a.clone(),
        (
            200,
            json!({ "avatar": avatar_path(1), "name": name_blob("Alice", &KEY) }),
        ),
    );
    let store = client.store().unwrap();
    pool.run_until(crate::receive::put_conversation(
        &store,
        &direct_conversation(&a),
    ))
    .unwrap();
    pool.run_until(store.flush()).unwrap();
    let (_push, events, _done) = connect(&mut pool, &e, &client);
    get(&mut pool, &client, &[&a]);
    let titles: Vec<Value> = events
        .borrow()
        .iter()
        .filter(|v| v["type"] == "conversationUpdated" && v["conversation"]["id"] == a)
        .map(|v| v["conversation"]["title"].clone())
        .collect();
    assert_eq!(titles, vec![json!("Alice")]);
    assert_eq!(updated(&events).len(), 1);
    let c = pool
        .run_until(crate::receive::get_contact(&store, &a))
        .unwrap()
        .unwrap();
    assert_eq!(c.profile_given.as_deref(), Some("Alice"));
    let convs: Vec<Value> =
        serde_json::from_str(&pool.run_until(client.conversations()).unwrap()).unwrap();
    assert_eq!(convs[0]["title"], "Alice");
}

/// An open group with 300 senders: up to 50 of the senders of its latest
/// 200 messages are queued after the view's ids (newest first), never our
/// own id, a view id twice or a contact without a profile key. They are not
/// part of the view set.
#[test]
fn open_group_queues_its_senders() {
    use crate::model::MessageStatus;
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let store = client.store().unwrap();
    let me = client.session().unwrap().account.aci.service_id_string();
    let gid = crate::receive::group_conversation_id(&[0x44; 32]);
    let sender = |i: usize| {
        let mut b = [0x50u8; 16];
        b[..8].copy_from_slice(&(i as u64).to_be_bytes());
        Aci::from_uuid_bytes(b).service_id_string()
    };
    // Message i (sent at T0 + i): ours if i % 10 == 0, else sender i, who
    // has a profile key if i is even. Message 300 is sender 290 again.
    let mut put = |i: usize, from: String| {
        let m = Message {
            id: format!("{from}.{}", T0 + i as u64),
            conv_id: gid.clone(),
            sender: from.clone(),
            ts: T0 + i as u64,
            body: String::new(),
            outgoing: from == me,
            status: MessageStatus::Received,
            received_ts: T0 + i as u64,
            attachments: vec![],
            expires_in_ms: None,
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        pool.run_until(crate::receive::put_message(&store, &m))
            .unwrap();
    };
    for i in 0..300 {
        put(i, if i % 10 == 0 { me.clone() } else { sender(i) });
    }
    put(300, sender(290));
    for i in 0..300 {
        let mut c = ContactNames::default();
        c.profile_key = (i % 2 == 0).then_some(KEY);
        pool.run_until(crate::receive::put_contact(&store, &sender(i), &c))
            .unwrap();
    }
    let mut conv = direct_conversation(&gid);
    conv.kind = crate::model::ConversationKind::Group;
    conv.last_ts = T0 + 300;
    pool.run_until(crate::receive::put_conversation(&store, &conv))
        .unwrap();
    // Our own record with a key: excluded by id, not for lack of a key.
    let mut c = ContactNames::default();
    c.profile_key = Some(KEY);
    pool.run_until(crate::receive::put_contact(&store, &me, &c))
        .unwrap();
    pool.run_until(store.flush()).unwrap();
    let in_view = sender(298);
    // No chat open, the group only the top row: no senders.
    get_closed(&mut pool, &client, &[&gid, &in_view]);
    assert_eq!(client.inner.pictures.queued(), vec![in_view.clone()]);
    assert!(!client.inner.pictures.view_open());
    let s = client.session().unwrap();
    pool.run_until(client.inner.revisit_view(&s));
    assert_eq!(
        client.inner.pictures.queued(),
        vec![in_view.clone()],
        "the look again keeps the flag"
    );
    // The group open.
    get(&mut pool, &client, &[&gid, &in_view]);
    assert!(client.inner.pictures.view_open());
    // Newest first over messages 101..=300: 290 (message 300), then the
    // even non-multiples of 10 from 296 down, without 298 and 290 again.
    let mut want = vec![in_view.clone(), sender(290)];
    for i in (101..300).rev() {
        if i % 2 == 0 && i % 10 != 0 && i != 298 && i != 290 && want.len() < 51 {
            want.push(sender(i));
        }
    }
    let queued = client.inner.pictures.queued();
    assert_eq!(queued.len(), 51, "at most 50 senders");
    assert_eq!(queued, want);
    assert!(!queued.contains(&me));
    assert_eq!(client.inner.pictures.view(), vec![gid.clone(), in_view]);
    // The 10-minute look at the view adds them the same way.
    client.inner.pictures.set_queue(vec![]);
    pool.run_until(client.inner.revisit_view(&s));
    assert_eq!(client.inner.pictures.queued(), want);
    // A direct chat first: no senders. Serving only: queue untouched.
    serve(&mut pool, &client, &[&gid]);
    assert_eq!(client.inner.pictures.queued(), want);
    get(&mut pool, &client, &[&sender(2), &gid]);
    assert_eq!(client.inner.pictures.queued(), vec![sender(2)]);
}

/// Note to Self (signal-facts 6.16): our own ACI is never looked up,
/// fetched or served as a picture, wherever it stands in the request (the
/// renderer does not ask for it either). Dropped as the open chat, the
/// view has no open chat.
#[test]
fn own_aci_is_never_a_picture() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    let a = contact_with_picture(&mut pool, &e, &client, 1);
    // Our own ACI as fetchable as any contact (a profile key, a profile
    // naming an avatar, the blob on cdn 0): only the filter keeps it out.
    let mut c = ContactNames::default();
    c.profile_key = Some(KEY);
    let store = client.store().unwrap();
    pool.run_until(crate::receive::put_contact(&store, &me, &c))
        .unwrap();
    pool.run_until(store.flush()).unwrap();
    e.world
        .profiles
        .borrow_mut()
        .insert(me.clone(), (200, json!({ "avatar": avatar_path(9) })));
    e.world.cdn.borrow_mut().insert(
        format!("/{}", avatar_path(9)),
        (200, encrypt(&jpeg(9), &KEY)),
    );
    let (_push, events, _done) = connect(&mut pool, &e, &client);
    // Behind another chat: not served and not waiting in the queue.
    let served = get(&mut pool, &client, &[&a, &me]);
    assert!(!client.inner.pictures.queued().contains(&me));
    assert_eq!(served, vec![(a.clone(), None)]);
    assert_eq!(client.inner.pictures.view(), vec![a.clone()]);
    assert!(client.inner.pictures.view_open());
    // As the open chat (an upper-case spelling is still us): dropped, and
    // the view has no open chat.
    let served = get(&mut pool, &client, &[&me.to_uppercase(), &a]);
    assert_eq!(served.len(), 1);
    assert_eq!(client.inner.pictures.view(), vec![a.clone()]);
    assert!(
        !client.inner.pictures.view_open(),
        "our chat was the open one"
    );
    assert!(serve(&mut pool, &client, &[&me]).is_empty());
    e.clock.advance(5_000);
    pool.run_until_stalled();
    assert!(!client.inner.pictures.queued().contains(&me));
    let own_fetches = e
        .world
        .requests
        .borrow()
        .iter()
        .filter(|r| r.1.starts_with(&format!("/v1/profile/{me}")))
        .count();
    assert_eq!(own_fetches, 0);
    assert!(updated(&events).iter().all(|v| v["convId"] != me.as_str()));
    assert!(pool.run_until(read_record(&store, &me)).unwrap().is_none());
}

/// An earlier build asked for our own picture (Note to Self was listed
/// under our ACI), so a record of it may be in the vault, counted against
/// the picture budget and never served again: each connection drops it.
#[test]
fn own_picture_from_an_earlier_build_is_dropped() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    let store = client.store().unwrap();
    let record = crate::pictures::PictureRecord {
        source_tag: profile_tag(&KEY),
        fetched_at_secs: SERVER_NOW / 1000,
        bytes: Some(zeroize::Zeroizing::new(jpeg(9))),
    };
    pool.run_until(crate::pictures::store_record(
        &store,
        &me,
        &record,
        SERVER_NOW / 1000,
    ))
    .unwrap();
    // Another contact's picture next to it: never touched.
    let other = Aci::from_uuid_bytes([2; 16]).service_id_string();
    let theirs = crate::pictures::PictureRecord {
        source_tag: profile_tag(&KEY),
        fetched_at_secs: SERVER_NOW / 1000,
        bytes: Some(zeroize::Zeroizing::new(jpeg(2))),
    };
    pool.run_until(crate::pictures::store_record(
        &store,
        &other,
        &theirs,
        SERVER_NOW / 1000,
    ))
    .unwrap();
    pool.run_until(store.flush()).unwrap();
    let total = |pool: &mut LocalPool, store| {
        pool.run_until(crate::pictures::load_index(store))
            .unwrap()
            .total()
    };
    assert_eq!(
        total(&mut pool, &store),
        (jpeg(9).len() + jpeg(2).len()) as u64
    );
    // The step itself, alone (a connection's other commits would flush its
    // writes too, so a connection's ops alone would not tell): exactly the
    // record's delete and the index's put, then its own vault commit.
    let record_key = kept_key(&client, crate::pictures::NS_PICTURE, &me);
    let index_key = kept_key(
        &client,
        crate::pictures::NS_PICTURE_INDEX,
        crate::pictures::K_INDEX,
    );
    let session = client.inner.session.borrow().clone().unwrap();
    e.backend.ops.borrow_mut().clear();
    pool.run_until(client.inner.forget_own_picture(&session));
    assert_eq!(
        *e.backend.ops.borrow(),
        vec![
            ("delete", record_key),
            ("put", index_key),
            ("flush", vec![])
        ],
        "deleted, indexed, then committed"
    );
    // Nothing left to drop: no write, no commit.
    e.backend.ops.borrow_mut().clear();
    pool.run_until(client.inner.forget_own_picture(&session));
    assert!(e.backend.ops.borrow().is_empty());
    drop(session);
    assert!(pool.run_until(read_record(&store, &me)).unwrap().is_none());
    assert_eq!(
        total(&mut pool, &store),
        jpeg(2).len() as u64,
        "only the other picture is counted"
    );
    let kept = pool
        .run_until(read_record(&store, &other))
        .unwrap()
        .unwrap();
    assert_eq!(kept.bytes.as_deref().map(|b| b.to_vec()), Some(jpeg(2)));
    // Each connection runs it: a record put back is gone after connecting.
    pool.run_until(crate::pictures::store_record(
        &store,
        &me,
        &record,
        SERVER_NOW / 1000,
    ))
    .unwrap();
    pool.run_until(store.flush()).unwrap();
    let (_push, events, _done) = connect(&mut pool, &e, &client);
    assert!(pool.run_until(read_record(&store, &me)).unwrap().is_none());
    assert_eq!(total(&mut pool, &store), jpeg(2).len() as u64);
    // Still gone after a restart; the other one stays.
    pool.run_until(client.lock());
    let reopened = reopen(&mut pool, &e);
    let store = reopened.store().unwrap();
    assert!(pool.run_until(read_record(&store, &me)).unwrap().is_none());
    assert!(
        pool.run_until(read_record(&store, &other))
            .unwrap()
            .is_some()
    );
    assert!(updated(&events).is_empty());
}

/// A profile name saved for a pinned contact without a chat retitles its
/// placeholder row (signal-facts §7.8), which stays unstored. A contact
/// that is neither pinned nor has a chat still gets no event.
#[test]
fn name_retitles_a_pinned_placeholder() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    // Valid (v4) ACIs: only those can be pinned.
    let a = picture_of(&mut pool, &e, &client, random_aci().service_id_string(), 1);
    let b = picture_of(&mut pool, &e, &client, random_aci().service_id_string(), 2);
    for (id, n, given) in [(&a, 1, "Alice"), (&b, 2, "Bea")] {
        e.world.profiles.borrow_mut().insert(
            id.clone(),
            (
                200,
                json!({ "avatar": avatar_path(n), "name": name_blob(given, &KEY) }),
            ),
        );
    }
    let store = client.store().unwrap();
    pool.run_until(async {
        crate::storage_service::pinned::store_pinned(&store, std::slice::from_ref(&a))
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    let (_push, events, _done) = connect(&mut pool, &e, &client);
    get(&mut pool, &client, &[&a, &b]);
    // The second lookup waits for its pace.
    e.clock.advance(crate::pictures::PACE_MS);
    pool.run_until_stalled();
    let updates: Vec<Value> = events
        .borrow()
        .iter()
        .filter(|v| v["type"] == "conversationUpdated")
        .map(|v| v["conversation"].clone())
        .collect();
    assert_eq!(updates.len(), 1, "{updates:?}");
    assert_eq!(updates[0]["id"], a);
    assert_eq!(updates[0]["title"], "Alice");
    assert_eq!(updates[0]["pinned"], 0);
    assert_eq!(updates[0]["lastTs"], 0);
    for id in [&a, &b] {
        assert!(
            pool.run_until(crate::receive::get_conversation(&store, id))
                .unwrap()
                .is_none()
        );
    }
    let c = pool
        .run_until(crate::receive::get_contact(&store, &b))
        .unwrap()
        .unwrap();
    assert_eq!(c.profile_given.as_deref(), Some("Bea"), "both names saved");
}
