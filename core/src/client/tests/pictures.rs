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

/// The renderer's request: `ids` become the view (queueing on).
fn get(pool: &mut LocalPool, client: &C, ids: &[&str]) -> Vec<(String, Option<Vec<u8>>)> {
    lookup(pool, client, ids, true)
}

/// The worker's answer to `pictureUpdated` (queueing off).
fn serve(pool: &mut LocalPool, client: &C, ids: &[&str]) -> Vec<(String, Option<Vec<u8>>)> {
    lookup(pool, client, ids, false)
}

fn lookup(
    pool: &mut LocalPool,
    client: &C,
    ids: &[&str],
    queue: bool,
) -> Vec<(String, Option<Vec<u8>>)> {
    let ids: Vec<String> = ids.iter().map(|s| (*s).to_owned()).collect();
    let out = pool.run_until(client.get_pictures(&ids, queue)).unwrap();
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
        assert!(pool.run_until(unlinked.get_pictures(&[], true)).is_err());
    }
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let ids = vec!["x".to_owned(); MAX_IDS + 1];
    let err = pool.run_until(client.get_pictures(&ids, true)).unwrap_err();
    assert_eq!(err.to_string(), "protocol error: pictures: too many ids");
    assert!(
        pool.run_until(client.get_pictures(&ids[..MAX_IDS], true))
            .is_ok()
    );
    pool.run_until(client.lock());
    assert!(pool.run_until(client.get_pictures(&[], true)).is_err());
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
            *r2.borrow_mut() = Some(c2.get_pictures(&[a2], true).await.map(|_| ()));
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
