// SPDX-License-Identifier: AGPL-3.0-only

//! Server time plausibility and the sweep, on an in-memory store.

use super::*;
use crate::model::{AttachmentRef, Conversation, ConversationKind, Integrity};
use crate::store::MemoryBackend;
use crate::store::crypto::TEST_PARAMS;
use futures::executor::block_on;

/// Signal server time in these tests (2027).
const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const PEER: &str = "11111111-2222-4333-8444-555555555555";
const CHUNK: usize = 100;

async fn store() -> EncryptedStore<MemoryBackend> {
    EncryptedStore::create_with(MemoryBackend::new(), "pw", TEST_PARAMS)
        .await
        .unwrap()
}

fn attachment(size: u32) -> AttachmentRef {
    AttachmentRef {
        cdn_number: 3,
        cdn_id: None,
        cdn_key: Some("k".into()),
        key: [7; 64],
        integrity: Integrity::EncryptedDigest(vec![1; 32]),
        size,
        content_type: "image/png".into(),
        file_name: None,
        width: 1,
        height: 1,
        blur_hash: None,
        caption: None,
        upload_ts: 0,
        flags: 0,
        audio: None,
    }
}

fn message(ts: u64, status: MessageStatus, expires: Option<(u64, Option<u64>)>) -> Message {
    Message {
        id: format!("{PEER}.{ts}"),
        conv_id: PEER.into(),
        sender: PEER.into(),
        ts,
        body: "secret".into(),
        outgoing: false,
        status,
        received_ts: ts,
        attachments: vec![],
        expires_in_ms: expires.map(|(t, _)| t),
        expires_at: expires.and_then(|(_, at)| at),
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
    }
}

/// Store `m` as the receiver does (index, timer entry, record).
async fn put(store: &EncryptedStore<MemoryBackend>, m: &Message) {
    store.put(NS_MSGIDX, &m.id, &m.conv_id).await.unwrap();
    track(store, m).await.unwrap();
    put_message(store, m).await.unwrap();
}

async fn conversation(store: &EncryptedStore<MemoryBackend>, unread: u32) {
    put_conversation(
        store,
        &Conversation {
            id: PEER.into(),
            kind: ConversationKind::Direct,
            title: "Bob".into(),
            last_ts: NOW,
            unread,
            auto_keep: true,
            expire_timer_s: Some(60),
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

/// Keep attachment `index` of `m` (index entry + chunks) and queue it.
async fn keep(store: &EncryptedStore<MemoryBackend>, m: &Message, index: u32, chunks: u32) {
    let id = attachment_id(&m.id, index);
    for k in 0..chunks {
        store
            .put(NS_KEPT, &chunk_key(&id, k), &vec![9u8; CHUNK])
            .await
            .unwrap();
    }
    let rec = KeptRecord::V1 {
        size: u64::from(chunks) * CHUNK as u64,
        chunks,
        sha256: [0; 32],
        content_type: "image/png".into(),
    };
    store
        .put_encoded(NS_KEPT_INDEX, &id, &rec.encode().unwrap())
        .await
        .unwrap();
    store.put(NS_KEEPQ, &id, &()).await.unwrap();
}

async fn has(store: &EncryptedStore<MemoryBackend>, ns: &str, key: &str) -> bool {
    store.get_with(ns, key, |_| Ok(())).await.unwrap().is_some()
}

async fn expiry_keys(store: &EncryptedStore<MemoryBackend>) -> Vec<String> {
    let mut keys: Vec<String> = store
        .list::<String>(NS_EXPIRY)
        .await
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect();
    keys.sort();
    keys
}

#[test]
fn server_time_rejects_implausible_values() {
    let t = ServerTime::default();
    // Before 2020, from 2100 on: ignored, never replaced by the local clock.
    assert!(!t.observe(1_000, NOW));
    assert!(!t.observe(MIN_PLAUSIBLE_MS - 1, NOW));
    assert!(!t.observe(MAX_PLAUSIBLE_MS, NOW));
    assert!(!t.observe(u64::MAX, 0));
    assert_eq!(t.now_ms(NOW), None);
    // An offset outside i64: ignored.
    assert!(!t.observe(NOW, u64::MAX));
    assert_eq!(t.offset_ms(), None);
    // A plausible one, with a local clock ten years ahead.
    let local = NOW + 3_650 * DAY;
    assert!(t.observe(NOW, local));
    assert_eq!(t.now_ms(local + 5), Some(NOW + 5));
    // More than a year from the last accepted timestamp: ignored.
    assert!(!t.observe(NOW + 367 * DAY, local + 10));
    assert!(!t.observe(NOW - 367 * DAY, local + 10));
    assert_eq!(t.now_ms(local + 10), Some(NOW + 10));
    // Within a year: accepted.
    assert!(t.observe(NOW + DAY, local + 20));
    assert_eq!(t.now_ms(local + 20), Some(NOW + DAY));
    // Headers go through the same checks.
    t.observe_headers(&["X-Signal-Timestamp:1000".into()], local + 30);
    assert_eq!(t.now_ms(local + 30), Some(NOW + DAY + 10));
    t.clear();
    assert_eq!(t.now_ms(local), None);
}

#[test]
fn server_time_goes_stale_after_a_local_clock_jump() {
    let t = ServerTime::default();
    assert_eq!(t.fresh_now_ms(NOW), None);
    t.observe(NOW, NOW);
    assert_eq!(t.fresh_now_ms(NOW + FRESH_MS), Some(NOW + FRESH_MS));
    // The local clock jumped ten years (either way): no sweep time until
    // the next server timestamp.
    assert_eq!(t.fresh_now_ms(NOW + 3_650 * DAY), None);
    assert_eq!(t.fresh_now_ms(NOW - 3_650 * DAY), None);
    t.observe(NOW + 1_000, NOW + 3_650 * DAY);
    assert_eq!(t.fresh_now_ms(NOW + 3_650 * DAY + 5), Some(NOW + 1_005));
}

/// Note to Self (signal-facts 6.16): the sweep's conversation update of our
/// own conversation keeps Desktop's title and the flag, never its name or id.
#[test]
fn sweep_update_of_our_own_conversation_is_note_to_self() {
    block_on(async {
        let s = store().await;
        conversation(&s, 0).await;
        let gone = message(NOW - DAY, MessageStatus::Read, Some((DAY, Some(NOW - 1))));
        put(&s, &gone).await;
        // `PEER` is our own ACI here.
        let out = sweep_with(&s, NOW, CHUNK, PEER, &Cell::default())
            .await
            .unwrap();
        let Some(Event::ConversationUpdated { conversation }) = out.events.last() else {
            panic!("{:?}", out.events);
        };
        assert_eq!(conversation.title, "Note to Self");
        assert_eq!(conversation.note_to_self, Some(true));
    });
}

#[test]
fn sweep_deletes_expired_with_index_and_kept_media() {
    block_on(async {
        let s = store().await;
        conversation(&s, 1).await;
        // Expired: read, two attachments, one kept, one only queued.
        let mut gone = message(NOW - DAY, MessageStatus::Read, Some((DAY, Some(NOW - 1))));
        gone.attachments = vec![attachment(250), attachment(50)];
        put(&s, &gone).await;
        keep(&s, &gone, 0, 3).await;
        s.put(NS_KEEPQ, &attachment_id(&gone.id, 1), &())
            .await
            .unwrap();
        // Still running.
        let alive = message(NOW - 10, MessageStatus::Read, Some((DAY, Some(NOW + 1))));
        put(&s, &alive).await;
        // No timer; unread with a timer that has not started.
        let plain = message(NOW - 20, MessageStatus::Read, None);
        put(&s, &plain).await;
        let unread = message(NOW - 30, MessageStatus::Received, Some((DAY, None)));
        put(&s, &unread).await;
        assert_eq!(expiry_keys(&s).await.len(), 2, "only started timers");

        let out = sweep_with(&s, NOW, CHUNK, "", &Cell::default())
            .await
            .unwrap();
        assert_eq!(out.removed, vec![gone.id.clone()]);
        assert_eq!(out.events.len(), 2);
        assert_eq!(
            out.events[0],
            Event::MessageRemoved {
                conv_id: PEER.into(),
                message_id: gone.id.clone(),
            }
        );
        let Event::ConversationUpdated { conversation } = &out.events[1] else {
            panic!("{:?}", out.events[1]);
        };
        // A read message does not change the unread count.
        assert_eq!((conversation.id.as_str(), conversation.unread), (PEER, 1));

        // Gone: record, index, kept media (index entry and every chunk),
        // queue entries, timer entry.
        assert_eq!(get_message(&s, PEER, &gone.id).await.unwrap(), None);
        assert!(!has(&s, NS_MSGIDX, &gone.id).await);
        for index in 0..2 {
            let id = attachment_id(&gone.id, index);
            assert!(!has(&s, NS_KEPT_INDEX, &id).await);
            assert!(!has(&s, NS_KEEPQ, &id).await);
        }
        let kept0 = attachment_id(&gone.id, 0);
        for k in 0..3 {
            assert!(!has(&s, NS_KEPT, &chunk_key(&kept0, k)).await, "chunk {k}");
        }
        assert!(out.chunks.contains(&chunk_key(&kept0, 2)));
        assert_eq!(expiry_keys(&s).await, vec![timed_key(NOW + 1, &alive.id)]);
        // The others stay.
        for m in [&alive, &plain, &unread] {
            assert_eq!(
                get_message(&s, PEER, &m.id).await.unwrap().as_ref(),
                Some(m)
            );
            assert!(has(&s, NS_MSGIDX, &m.id).await);
        }
        // Idempotent.
        let again = sweep_with(&s, NOW, CHUNK, "", &Cell::default())
            .await
            .unwrap();
        assert!(again.is_empty() && again.events.is_empty());
        // Its time comes: the last one goes.
        let out = sweep(&s, NOW + 1).await.unwrap().events;
        assert!(
            matches!(&out[0], Event::MessageRemoved { message_id, .. } if *message_id == alive.id)
        );
        assert_eq!(expiry_keys(&s).await, Vec::<String>::new());
    });
}

#[test]
fn sweep_counts_unread_and_drops_stale_entries() {
    block_on(async {
        let s = store().await;
        conversation(&s, 2).await;
        // Imported unread with a started timer (expireStartDate set).
        let m = message(
            NOW - DAY,
            MessageStatus::Received,
            Some((DAY, Some(NOW - 5))),
        );
        put(&s, &m).await;
        // A stale entry: the stored copy has another expiry.
        let other = message(NOW - 7, MessageStatus::Read, Some((DAY, Some(NOW + DAY))));
        put(&s, &other).await;
        s.put(NS_EXPIRY, &timed_key(NOW - 9, &other.id), &PEER.to_string())
            .await
            .unwrap();
        // An entry without its message, and a malformed key.
        s.put(
            NS_EXPIRY,
            &timed_key(NOW - 9, "nobody.1"),
            &PEER.to_string(),
        )
        .await
        .unwrap();
        s.put(NS_EXPIRY, "garbage", &PEER.to_string())
            .await
            .unwrap();

        let out = sweep_with(&s, NOW, CHUNK, "", &Cell::default())
            .await
            .unwrap();
        assert_eq!(out.removed, vec![m.id.clone()]);
        let conv = get_conversation(&s, PEER).await.unwrap().unwrap();
        assert_eq!(conv.unread, 1);
        assert_eq!(
            get_message(&s, PEER, &other.id).await.unwrap().as_ref(),
            Some(&other)
        );
        assert_eq!(expiry_keys(&s).await, vec![timed_key(NOW + DAY, &other.id)]);
    });
}

#[test]
fn sweep_starts_pending_timers_at_server_time() {
    block_on(async {
        let s = store().await;
        conversation(&s, 0).await;
        // Sent while server time was unknown.
        let mut sent = message(NOW - 1_000, MessageStatus::Sent, Some((60_000, None)));
        sent.outgoing = true;
        put(&s, &sent).await;
        assert_eq!(expiry_keys(&s).await, vec![pending_key(&sent.id)]);

        let out = sweep_with(&s, NOW, CHUNK, "", &Cell::default())
            .await
            .unwrap();
        assert_eq!((out.started, out.removed.len()), (1, 0));
        let stored = get_message(&s, PEER, &sent.id).await.unwrap().unwrap();
        assert_eq!(stored.expires_at, Some(NOW + 60_000));
        assert_eq!(
            expiry_keys(&s).await,
            vec![timed_key(NOW + 60_000, &sent.id)]
        );
        let out = sweep_with(&s, NOW + 60_000, CHUNK, "", &Cell::default())
            .await
            .unwrap();
        assert_eq!(out.removed, vec![sent.id.clone()]);
    });
}

#[test]
fn wait_for_server_time_needs_a_fresh_observation() {
    use crate::testutil::FakeClock;
    use futures::FutureExt;
    let clock = FakeClock::default();
    clock.advance(NOW);
    let t = ServerTime::default();
    assert_eq!(t.wait_now_ms(&clock).now_or_never(), None);
    t.observe(NOW, NOW);
    assert_eq!(t.wait_now_ms(&clock).now_or_never(), Some(NOW));
    // The local clock jumps ten years: the old observation is stale, so a
    // waiter (the history import's skip time) waits for the next one.
    clock.advance(3_650 * DAY);
    let mut wait = Box::pin(t.wait_now_ms(&clock));
    assert_eq!((&mut wait).now_or_never(), None);
    t.observe(NOW + 1_000, clock.now_ms());
    assert_eq!(wait.now_or_never(), Some(NOW + 1_000));
}

#[test]
fn sweep_title_outage_keeps_events_and_unread_fixups() {
    // A storage error reading a name record for a conversation's title
    // comes after every write: the removals and unread fix-ups of all
    // conversations stand, their events are all there (the conversation
    // without a title has none), and the error is reported at the end.
    block_on(async {
        use crate::testutil::FailKey;
        const PEER2: &str = "22222222-2222-4333-8444-555555555555";
        let fk = FailKey::new(MemoryBackend::new());
        let s = EncryptedStore::create_with(fk.clone(), "pw", TEST_PARAMS)
            .await
            .unwrap();
        let mut ids = vec![];
        for peer in [PEER, PEER2] {
            put_conversation(
                &s,
                &Conversation {
                    id: peer.into(),
                    kind: ConversationKind::Direct,
                    title: "t".into(),
                    last_ts: NOW,
                    unread: 3,
                    auto_keep: false,
                    expire_timer_s: Some(60),
                    expire_timer_version: 0,
                    send_state: None,
                    hidden: None,
                    note_to_self: None,
                    pinned: None,
                },
            )
            .await
            .unwrap();
            let mut m = message(NOW - 9, MessageStatus::Received, Some((5, Some(NOW - 4))));
            m.id = format!("{peer}.{}", NOW - 9);
            m.conv_id = peer.into();
            m.sender = peer.into();
            s.put(NS_MSGIDX, &m.id, &m.conv_id).await.unwrap();
            track(&s, &m).await.unwrap();
            put_message(&s, &m).await.unwrap();
            ids.push(m.id);
        }
        let mut names = crate::model::ContactNames::default();
        names.nickname_given = Some("Nick".into());
        fk.capture_next_put();
        crate::receive::put_contact(&s, PEER, &names).await.unwrap();

        let out = sweep_with(&s, NOW, CHUNK, "", &Cell::default())
            .await
            .unwrap();
        assert!(
            matches!(out.title_error, Some(CoreError::Storage(_))),
            "{:?}",
            out.title_error
        );
        let mut removed = out.removed.clone();
        removed.sort();
        assert_eq!(removed, ids);
        let removed_events = out
            .events
            .iter()
            .filter(|e| matches!(e, Event::MessageRemoved { .. }))
            .count();
        assert_eq!(removed_events, 2);
        let titled: Vec<&str> = out
            .events
            .iter()
            .filter_map(|e| match e {
                Event::ConversationUpdated { conversation } => Some(conversation.id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(titled, vec![PEER2]);
        for peer in [PEER, PEER2] {
            let c = get_conversation(&s, peer).await.unwrap().unwrap();
            assert_eq!(c.unread, 2, "{peer}");
        }
    });
}

/// A swept message's media index entries go with it, in the same buffered
/// writes (the caller's one commit); other messages keep theirs.
#[test]
fn sweep_deletes_media_index_entries_with_the_message() {
    block_on(async {
        let backend = MemoryBackend::new();
        let s = EncryptedStore::create_with(backend.clone(), "pw", TEST_PARAMS)
            .await
            .unwrap();
        conversation(&s, 0).await;
        let mut gone = message(NOW - DAY, MessageStatus::Read, Some((DAY, Some(NOW - 1))));
        gone.attachments = vec![attachment(250), attachment(50)];
        let mut alive = message(NOW - 10, MessageStatus::Read, Some((DAY, Some(NOW + 1))));
        alive.attachments = vec![attachment(70)];
        for m in [&gone, &alive] {
            media::put_for_message(&s, m).await.unwrap();
            put(&s, m).await;
        }
        let flushes = backend.flush_count();
        let out = sweep_with(&s, NOW, CHUNK, "", &Cell::default())
            .await
            .unwrap();
        assert_eq!(out.removed, vec![gone.id.clone()]);
        assert_eq!(backend.flush_count(), flushes, "the caller commits");
        let entries = media::list_entries(&s).await.unwrap();
        assert_eq!(
            entries,
            vec![(
                attachment_id(&alive.id, 0),
                media::MediaEntry::of(&alive, &alive.attachments[0])
            )]
        );
        assert_eq!(get_message(&s, PEER, &gone.id).await.unwrap(), None);
    });
}

/// A call tombstone (`CallIndexRecord::Tombstone`) at `key` expiring on
/// day `expires_day`.
async fn tombstone(s: &EncryptedStore<MemoryBackend>, key: &str, expires_day: u32) {
    let t = CallIndexRecord::Tombstone { expires_day };
    s.put_encoded(NS_CALLIDX, key, &t.encode().unwrap())
        .await
        .unwrap();
}

async fn callidx_keys(s: &EncryptedStore<MemoryBackend>) -> Vec<String> {
    let mut v: Vec<String> = s
        .list_with_lenient(NS_CALLIDX, |_| Ok(()))
        .await
        .unwrap()
        .into_iter()
        .map(|(k, ())| k)
        .collect();
    v.sort();
    v
}

/// Review N2: a sweep that only removes expired tombstones reports them
/// (`tombstones`) and is not empty, so the client commits it; an
/// unexpired tombstone and a live line stay.
#[test]
fn a_tombstone_only_sweep_is_not_empty() {
    block_on(async {
        let s = store().await;
        let today = u32::try_from(NOW / DAY).unwrap();
        tombstone(&s, "c/1", today - 1).await;
        tombstone(&s, "c/2", today).await;
        let line = CallIndexRecord::Line {
            line_id: "a.1".into(),
            ts: 1,
        };
        s.put_encoded(NS_CALLIDX, "c/3", &line.encode().unwrap())
            .await
            .unwrap();
        let out = sweep_with(&s, NOW, CHUNK, "", &Cell::default())
            .await
            .unwrap();
        assert_eq!(out.tombstones, 1);
        assert!(!out.is_empty(), "a tombstone-only sweep commits");
        assert_eq!(callidx_keys(&s).await, vec!["c/2", "c/3"]);
    });
}

/// Review N3: tombstones are expired at most once per server day (the
/// first sweep of a day; `day` keeps the last day done), not on every
/// 60 s sweep.
#[test]
fn tombstones_expire_once_per_server_day() {
    block_on(async {
        let s = store().await;
        let today = u32::try_from(NOW / DAY).unwrap();
        let day = Cell::default();
        tombstone(&s, "c/1", today - 1).await;
        let out = sweep_with(&s, NOW, CHUNK, "", &day).await.unwrap();
        assert_eq!(out.tombstones, 1);
        assert_eq!(day.get(), Some(NOW / DAY));
        // Another expired one the same day: left until the next day.
        tombstone(&s, "c/2", today - 1).await;
        let out = sweep_with(&s, NOW + 60_000, CHUNK, "", &day).await.unwrap();
        assert_eq!(out.tombstones, 0);
        assert!(out.is_empty());
        assert_eq!(callidx_keys(&s).await, vec!["c/2"]);
        // An earlier server time (a clock step back) does not run it
        // again, even for one expired by then.
        tombstone(&s, "c/3", today - 3).await;
        let out = sweep_with(&s, NOW - DAY, CHUNK, "", &day).await.unwrap();
        assert_eq!(out.tombstones, 0);
        assert_eq!(day.get(), Some(NOW / DAY));
        let out = sweep_with(&s, NOW + DAY, CHUNK, "", &day).await.unwrap();
        assert_eq!(out.tombstones, 2);
        assert!(callidx_keys(&s).await.is_empty());
    });
}
