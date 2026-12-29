// SPDX-License-Identifier: AGPL-3.0-only

//! Media index records, the per-message helpers and the backfill (over the
//! importer tests' vault-like backend, which stages writes until a commit).

use super::*;
use crate::backup::import::tests::{Staged, TestVault};
use crate::kept::{NS_KEPT, NS_KEPT_INDEX, chunk_key};
use crate::model::{Conversation, ConversationKind, Integrity, MessageStatus};
use crate::receive::{NS_MSGIDX, put_conversation, put_message};
use futures::executor::block_on;
use std::cell::RefCell;

const T: u64 = 1_800_000_000_000;

fn peer(n: u8) -> String {
    format!("{n:08x}-2222-4333-8444-555555555555")
}

fn att(size: u32, upload_ts: u64, located: bool) -> AttachmentRef {
    AttachmentRef {
        cdn_number: if located { 3 } else { 0 },
        cdn_id: None,
        cdn_key: located.then(|| "abc".into()),
        key: [7; 64],
        integrity: Integrity::EncryptedDigest(vec![1; 32]),
        size,
        content_type: "image/png".into(),
        file_name: Some("secret.png".into()),
        width: 1,
        height: 1,
        blur_hash: None,
        caption: Some("secret caption".into()),
        upload_ts,
        flags: 0,
        audio: None,
    }
}

fn message(conv: &str, ts: u64, attachments: Vec<AttachmentRef>) -> Message {
    Message {
        id: format!("{conv}.{ts}"),
        conv_id: conv.into(),
        sender: conv.into(),
        ts,
        body: "secret".into(),
        outgoing: false,
        status: MessageStatus::Read,
        received_ts: ts + 5,
        attachments,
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
    }
}

fn entry(upload_ts: u64, size: u64, available: bool) -> MediaEntry {
    MediaEntry::V1 {
        upload_ts,
        size,
        available,
    }
}

async fn conversation<B: KvBackend + Clone>(store: &EncryptedStore<B>, id: &str) {
    put_conversation(
        store,
        &Conversation {
            id: id.into(),
            kind: ConversationKind::Direct,
            title: "Secret Title".into(),
            last_ts: T,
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

/// A message stored the way it was before the index existed.
async fn legacy<B: KvBackend + Clone>(store: &EncryptedStore<B>, m: &Message) {
    store.put(NS_MSGIDX, &m.id, &m.conv_id).await.unwrap();
    put_message(store, m).await.unwrap();
}

async fn entries<B: KvBackend + Clone>(store: &EncryptedStore<B>) -> Vec<(String, MediaEntry)> {
    let mut e = list_entries(store).await.unwrap();
    e.sort_by(|a, b| a.0.cmp(&b.0));
    e
}

fn tuple(p: BackfillProgress) -> (u64, u64, u64) {
    (p.conversations_done, p.conversations_total, p.messages_done)
}

/// The entries `m` should have.
fn expected(m: &Message) -> Vec<(String, MediaEntry)> {
    entries_of(m).collect()
}

#[test]
fn entry_roundtrip_and_version_policy() {
    for e in [
        entry(T, 3_000_000, true),
        entry(0, 0, false),
        entry(u64::MAX, u64::MAX, true),
    ] {
        let bytes = e.encode().unwrap();
        assert_eq!(bytes[0], 1, "V1 = postcard discriminant 1");
        assert_eq!(MediaEntry::decode(&bytes).unwrap(), e);
    }
    let bytes = entry(T, 42, true).encode().unwrap();
    // Unknown versions are errors, never read as another layout.
    for tag in [0u8, 2, 31, 32, 36, 0xff] {
        let mut b = bytes.to_vec();
        b[0] = tag;
        assert!(
            matches!(MediaEntry::decode(&b), Err(CoreError::Decode(_))),
            "{tag}"
        );
    }
    let mut long = bytes.to_vec();
    long.push(0);
    assert!(MediaEntry::decode(&long).is_err(), "trailing bytes");
    assert!(MediaEntry::decode(&bytes[..bytes.len() - 1]).is_err());
    assert!(MediaEntry::decode(&[]).is_err());
    // `available` is a strict bool.
    let mut b = bytes.to_vec();
    *b.last_mut().unwrap() = 2;
    assert!(MediaEntry::decode(&b).is_err());
}

#[test]
fn marker_roundtrip_and_version_policy() {
    let bytes = BackfillMarker::V1.encode().unwrap();
    assert_eq!(&bytes[..], &[1]);
    assert_eq!(BackfillMarker::decode(&bytes).unwrap(), BackfillMarker::V1);
    for bad in [&[][..], &[0], &[2], &[1, 0], &[40]] {
        assert!(BackfillMarker::decode(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn debug_is_redacted() {
    let e = entry(1_799_999_123_456, 987_654_321, true);
    let s = format!("{e:?} {e:#?}");
    for secret in ["1799999123456", "987654321"] {
        assert!(!s.contains(secret), "{s}");
    }
    assert!(s.contains("available: true"), "{s}");
    assert_eq!(format!("{:?}", BackfillMarker::V1), "V1");
}

#[test]
fn entry_of_attachment() {
    let m = message(&peer(1), T, vec![]);
    assert_eq!(
        MediaEntry::of(&m, &att(1234, T - 7, true)),
        entry(T - 7, 1234, true)
    );
    // No locator (imported without media): not available.
    assert_eq!(
        MediaEntry::of(&m, &att(1234, T - 7, false)),
        entry(T - 7, 1234, false)
    );
    // A locator that cannot be used counts as none.
    let mut bad = att(5, T, true);
    bad.cdn_number = 9;
    assert!(!MediaEntry::of(&m, &bad).available());
    let mut cdn0 = att(5, T, false);
    cdn0.cdn_id = Some(123);
    assert!(MediaEntry::of(&m, &cdn0).available());
    // No upload time: the message's receipt time.
    assert_eq!(MediaEntry::of(&m, &att(1, 0, true)).upload_ts(), T + 5);
    // A sender's upload time more than a day after the receipt: the
    // receipt time. Up to a day later it stands.
    let day_later = T + 5 + DAY_MS;
    assert_eq!(
        MediaEntry::of(&m, &att(1, day_later, true)).upload_ts(),
        day_later
    );
    assert_eq!(
        MediaEntry::of(&m, &att(1, day_later + 1, true)).upload_ts(),
        T + 5
    );
    assert_eq!(
        MediaEntry::of(&m, &att(1, u64::MAX, true)).upload_ts(),
        T + 5
    );
    // Hostile sizes are kept whole.
    assert_eq!(
        MediaEntry::of(&m, &att(u32::MAX, T, true)).size(),
        u64::from(u32::MAX)
    );
}

#[test]
fn sizes_sum_in_u64() {
    let big = entry(T, u64::from(u32::MAX), true);
    let many = vec![big; 10_000];
    assert_eq!(sum_sizes(&many), 10_000 * u64::from(u32::MAX));
    // From hostile pointers: 32 attachments of u32::MAX in one message.
    let m = message(&peer(1), T, vec![att(u32::MAX, T, true); 32]);
    let e: Vec<MediaEntry> = entries_of(&m).map(|(_, e)| e).collect();
    assert_eq!(sum_sizes(&e), 32 * u64::from(u32::MAX));
    // Saturates instead of wrapping.
    assert_eq!(sum_sizes(&[entry(0, u64::MAX, true), big]), u64::MAX);
    assert_eq!(sum_sizes(&[]), 0);
}

#[test]
fn put_and_delete_for_message() {
    let store = EncryptedStore::transparent(crate::store::MemoryBackend::new());
    block_on(async {
        // More attachments than a message keeps: the first 32 only.
        let atts = (0..40).map(|i| att(i, T, i % 2 == 0)).collect();
        let m = message(&peer(1), T, atts);
        let other = message(&peer(1), T + 1, vec![att(9, T, true)]);
        put_for_message(&store, &m).await.unwrap();
        put_for_message(&store, &other).await.unwrap();
        store
            .put_encoded(
                NS_MEDIA,
                BACKFILLED_KEY,
                &BackfillMarker::V1.encode().unwrap(),
            )
            .await
            .unwrap();
        let all = entries(&store).await;
        assert_eq!(all.len(), 33, "marker skipped, 32 + 1");
        assert_eq!(
            get_entry(&store, &attachment_id(&m.id, 3)).await.unwrap(),
            Some(entry(T, 3, false))
        );
        assert_eq!(
            get_entry(&store, &attachment_id(&m.id, 4)).await.unwrap(),
            Some(entry(T, 4, true))
        );
        assert_eq!(
            get_entry(&store, &attachment_id(&m.id, 32)).await.unwrap(),
            None
        );
        assert_eq!(get_entry(&store, BACKFILLED_KEY).await.unwrap(), None);

        delete_for_message(&store, &m).await.unwrap();
        assert_eq!(entries(&store).await, expected(&other));
        assert!(is_backfilled(&store).await.unwrap(), "marker stays");
    });
}

/// Three conversations; messages without attachments get nothing; an
/// existing entry is left as it is.
fn backfill_fixture(vault: &TestVault) -> Vec<Message> {
    block_on(async {
        let s = &vault.store;
        let mut with_media = vec![];
        for c in 1..=3u8 {
            let conv = peer(c);
            conversation(s, &conv).await;
            for i in 0..5u64 {
                let atts = (0..i).map(|n| att(100 * n as u32, T - i, n != 1)).collect();
                let m = message(&conv, T + i, atts);
                legacy(s, &m).await;
                if i > 0 {
                    with_media.push(m);
                }
            }
        }
        s.flush().await.unwrap();
        with_media
    })
}

#[test]
fn backfill_indexes_existing_messages_once() {
    let vault = TestVault::new(Staged::default());
    let msgs = backfill_fixture(&vault);
    // Already indexed (as by a live store): kept as it is.
    let pre_id = attachment_id(&msgs[0].id, 0);
    let pre = entry(1, 1, false);
    block_on(async {
        vault
            .store
            .put_encoded(NS_MEDIA, &pre_id, &pre.encode().unwrap())
            .await
            .unwrap();
        vault.store.flush().await.unwrap();
    });
    vault.backend.writes.borrow_mut().clear();

    let seen = RefCell::new(vec![]);
    let ran = block_on(backfill(&vault, &|p| seen.borrow_mut().push(tuple(p)))).unwrap();
    assert!(ran);
    // Per batch (4 messages with media per conversation) and per
    // conversation.
    assert_eq!(
        *seen.borrow(),
        vec![
            (0, 3, 0),
            (0, 3, 4),
            (1, 3, 4),
            (1, 3, 8),
            (2, 3, 8),
            (2, 3, 12),
            (3, 3, 12)
        ]
    );
    let mut want: Vec<(String, MediaEntry)> = msgs.iter().flat_map(expected).collect();
    for (id, e) in &mut want {
        if *id == pre_id {
            *e = pre;
        }
    }
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(want.len(), 3 * (1 + 2 + 3 + 4));
    // Committed, with the marker.
    let reopened = TestVault::new(vault.backend.reopen());
    assert_eq!(block_on(entries(&reopened.store)), want);
    assert!(block_on(is_backfilled(&reopened.store)).unwrap());
    // Only media records were written, the existing one not again.
    let writes = vault.backend.data_writes();
    assert_eq!(writes.len(), want.len(), "{writes:?}");
    assert!(writes.iter().all(|k| k.starts_with("media\0")));
    assert!(!writes.contains(&format!("media\0{pre_id}")));

    // Once: a second run reads nothing but the marker and writes nothing.
    vault.backend.writes.borrow_mut().clear();
    let commits = vault.import_commits.get();
    let seen = RefCell::new(vec![]);
    let ran = block_on(backfill(&vault, &|p| seen.borrow_mut().push(tuple(p)))).unwrap();
    assert!(!ran);
    assert!(seen.borrow().is_empty());
    assert!(vault.backend.data_writes().is_empty());
    assert_eq!(vault.import_commits.get(), commits);
}

#[test]
fn backfill_is_resumable_and_idempotent() {
    // One conversation with more messages than a batch: several commits.
    let n = 2 * BACKFILL_BATCH + 50;
    let msgs: Vec<Message> = (0..n as u64)
        .map(|i| message(&peer(1), T + i, vec![att(10, T, true)]))
        .collect();
    let backend = Staged::default();
    let vault = TestVault::new(backend.clone());
    block_on(async {
        conversation(&vault.store, &peer(1)).await;
        for m in &msgs {
            legacy(&vault.store, m).await;
        }
        vault.store.flush().await.unwrap();
    });
    // The session dies at the second batch commit.
    vault.crash_at_import_commit.set(Some(2));
    assert!(block_on(backfill(&vault, &|_| {})).is_err());

    let vault = TestVault::new(backend.reopen());
    let done = block_on(entries(&vault.store)).len();
    assert_eq!(done, BACKFILL_BATCH, "the first batch is committed");
    assert!(!block_on(is_backfilled(&vault.store)).unwrap());
    assert!(block_on(backfill(&vault, &|_| {})).unwrap());
    // Only what was missing was written, then the marker.
    assert_eq!(vault.backend.writes_to(NS_MEDIA), n - done + 1);
    // Three commits: two batches and the marker.
    assert_eq!(vault.import_commits.get(), 3);
    let mut want: Vec<(String, MediaEntry)> = msgs.iter().flat_map(expected).collect();
    want.sort_by(|a, b| a.0.cmp(&b.0));
    let reopened = TestVault::new(vault.backend.reopen());
    assert_eq!(block_on(entries(&reopened.store)), want);
    assert!(block_on(is_backfilled(&reopened.store)).unwrap());
}

#[test]
fn backfill_reads_no_kept_media() {
    let vault = TestVault::new(Staged::default());
    let msgs = backfill_fixture(&vault);
    block_on(async {
        let id = attachment_id(&msgs[0].id, 0);
        vault
            .store
            .put(NS_KEPT, &chunk_key(&id, 0), &vec![9u8; 10])
            .await
            .unwrap();
        vault.store.put(NS_KEPT_INDEX, &id, &1u8).await.unwrap();
        vault.store.flush().await.unwrap();
    });
    // Any read of `kept` or `kept-index` fails.
    *vault.backend.fail_get_prefix.borrow_mut() = Some(b"kept".to_vec());
    assert!(block_on(backfill(&vault, &|_| {})).unwrap());
    assert_eq!(block_on(entries(&vault.store)).len(), 3 * (1 + 2 + 3 + 4));
}

#[test]
fn damaged_marker_runs_the_backfill_again() {
    let vault = TestVault::new(Staged::default());
    let msgs = backfill_fixture(&vault);
    block_on(async {
        vault
            .store
            .put_encoded(NS_MEDIA, BACKFILLED_KEY, &[2])
            .await
            .unwrap();
    });
    assert!(!block_on(is_backfilled(&vault.store)).unwrap());
    assert!(block_on(backfill(&vault, &|_| {})).unwrap());
    assert!(block_on(is_backfilled(&vault.store)).unwrap());
    assert_eq!(
        block_on(entries(&vault.store)).len(),
        msgs.iter().map(|m| m.attachments.len()).sum::<usize>()
    );
}

#[test]
fn backfill_of_an_empty_vault_sets_the_marker() {
    let vault = TestVault::new(Staged::default());
    let seen = RefCell::new(vec![]);
    assert!(block_on(backfill(&vault, &|p| seen.borrow_mut().push(tuple(p)))).unwrap());
    assert_eq!(*seen.borrow(), vec![(0, 0, 0)]);
    let reopened = TestVault::new(vault.backend.reopen());
    assert!(block_on(is_backfilled(&reopened.store)).unwrap());
    assert!(block_on(entries(&reopened.store)).is_empty());
}

/// One conversation with `n` legacy messages, one attachment each.
fn many(vault: &TestVault, n: usize) -> Vec<Message> {
    let msgs: Vec<Message> = (0..n as u64)
        .map(|i| message(&peer(1), T + i, vec![att(10, T, true)]))
        .collect();
    block_on(async {
        conversation(&vault.store, &peer(1)).await;
        for m in &msgs {
            legacy(&vault.store, m).await;
        }
        vault.store.flush().await.unwrap();
    });
    msgs
}

/// No `put_if_absent` (a round trip each on the vault): the existing ids
/// are scanned once, and the missing entries buffered with `put`. The only
/// reads besides the scans are the marker and the re-check of each message
/// (a cache hit on the vault after its conversation's scan); no entry is
/// read one by one.
#[test]
fn backfill_scans_once_and_never_puts_if_absent() {
    let vault = TestVault::new(Staged::default());
    let msgs = many(&vault, 2 * BACKFILL_BATCH + 7);
    // Half indexed already.
    block_on(async {
        for m in msgs.iter().step_by(2) {
            put_for_message(&vault.store, m).await.unwrap();
        }
        vault.store.flush().await.unwrap();
    });
    vault.backend.gets.borrow_mut().clear();
    assert!(block_on(backfill(&vault, &|_| {})).unwrap());
    assert_eq!(vault.backend.put_if_absent_calls.get(), 0);
    let gets = vault.backend.gets.borrow().clone();
    let media_gets: Vec<_> = gets.iter().filter(|k| k.starts_with(b"media\0")).collect();
    assert_eq!(media_gets, vec![&b"media\0_backfilled".to_vec()]);
    // Re-checks only for messages that were missing entries.
    assert_eq!(gets.len(), 1 + msgs.len() / 2);
    let mut want: Vec<(String, MediaEntry)> = msgs.iter().flat_map(expected).collect();
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(block_on(entries(&vault.store)), want);
}

/// Every scanned message record leaves the vault client's cache once its
/// conversation is done, also those without attachments.
#[test]
fn backfill_evicts_scanned_messages() {
    let vault = TestVault::new(Staged::default());
    backfill_fixture(&vault);
    assert!(block_on(backfill(&vault, &|_| {})).unwrap());
    let mut evicted = vault.backend.evicted.borrow().clone();
    evicted.sort();
    let mut want = vec![];
    for c in 1..=3u8 {
        for i in 0..5u64 {
            let conv = peer(c);
            want.push(format!("msg/{conv}\0{conv}.{}", T + i).into_bytes());
        }
    }
    want.sort();
    assert_eq!(evicted, want);
}

/// A message listed for a later batch but deleted (by the sweep) before
/// that batch runs gets no entry.
#[test]
fn backfill_skips_a_message_deleted_after_the_listing() {
    let vault = TestVault::new(Staged::default());
    let msgs = many(&vault, 2 * BACKFILL_BATCH + 7);
    // Listing order is key order; the first pause comes after batch 1.
    let mut sorted = msgs.clone();
    sorted.sort_by(|a, b| a.id.cmp(&b.id));
    let victim = sorted[BACKFILL_BATCH + 3].clone();
    *vault.sweep_at.borrow_mut() = Some((1, victim.clone()));
    assert!(block_on(backfill(&vault, &|_| {})).unwrap());
    let reopened = TestVault::new(vault.backend.reopen());
    assert_eq!(
        block_on(get_entry(&reopened.store, &attachment_id(&victim.id, 0))).unwrap(),
        None
    );
    let mut want: Vec<(String, MediaEntry)> = msgs
        .iter()
        .filter(|m| m.id != victim.id)
        .flat_map(expected)
        .collect();
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(block_on(entries(&reopened.store)), want);
}

/// A reset during the backfill: it stops at the next batch (under the
/// persist lock) and writes neither entries nor the marker afterwards.
#[test]
fn backfill_stops_after_a_wipe() {
    for at in [1, 2, 3] {
        let vault = TestVault::new(Staged::default());
        many(&vault, 2 * BACKFILL_BATCH + 7);
        vault.wipe_at.set(Some(at));
        vault.backend.writes.borrow_mut().clear();
        let r = block_on(backfill(&vault, &|_| {}));
        assert!(matches!(r, Err(CoreError::Storage(_))), "{at}: {r:?}");
        // Nothing at all was written after the wipe.
        assert!(vault.backend.staged.borrow().is_empty(), "{at}");
        assert!(vault.backend.committed.borrow().is_empty(), "{at}");
    }
    // Wiped before it starts: nothing is read or written.
    let vault = TestVault::new(Staged::default());
    vault.wiped.set(true);
    assert!(block_on(backfill(&vault, &|_| {})).is_err());
    assert!(vault.backend.gets.borrow().is_empty());
}

// ---- Backlog table and bulk job ----

const NOW: u64 = T + 100 * DAY_MS;

fn ids(items: &[BulkItem]) -> Vec<&str> {
    items.iter().map(|i| i.id.as_str()).collect()
}

/// `(id, entry)` uploaded `age` ms before [`NOW`].
fn aged(id: &str, age: u64, size: u64, available: bool) -> (String, MediaEntry) {
    (id.into(), entry(NOW - age, size, available))
}

#[test]
fn backlog_buckets_by_server_day_and_excludes_what_cannot_be_loaded() {
    let entries = vec![
        aged("a.1.0", 0, 10, true),                     // day 1
        aged("a.2.0", DAY_MS - 1, 20, true),            // day 1
        aged("a.3.0", DAY_MS, 30, true),                // day 2
        aged("a.4.0", 44 * DAY_MS + 5, 40, true),       // day 45
        aged("a.5.0", 45 * DAY_MS, 1_000, true),        // out of the window
        aged("a.6.0", 2 * DAY_MS, 1_000, false),        // unavailable
        aged("a.7.0", 3 * DAY_MS, 1_000, true),         // kept
        aged("a.8.0", 3 * DAY_MS, u64::MAX, true),      // over the attachment limit
        ("a.9.0".into(), entry(NOW + DAY_MS, 7, true)), // "future": just uploaded
    ];
    let kept: HashSet<String> = ["a.7.0".to_owned()].into();
    let t = backlog(&entries, &kept, NOW, 500, 2);
    assert_eq!(t.max_days, MEDIA_WINDOW_DAYS);
    assert_eq!(t.days.len(), MEDIA_WINDOW_DAYS as usize);
    assert_eq!(t.remaining_cap_bytes, 500);
    assert_eq!(t.damaged, 2);
    for (i, d) in t.days.iter().enumerate() {
        assert_eq!(d.days_back, i as u32 + 1);
    }
    assert_eq!((t.days[0].count, t.days[0].bytes), (3, 37));
    assert_eq!((t.days[1].count, t.days[1].bytes), (1, 30));
    assert_eq!((t.days[44].count, t.days[44].bytes), (1, 40));
    let rest: u32 = t.days[2..44].iter().map(|d| d.count).sum();
    assert_eq!(rest, 0);
    // The same entries a day later by server time: the oldest drops out.
    let later = backlog(&entries, &kept, NOW + DAY_MS, 500, 0);
    let counted: u32 = later.days.iter().map(|d| d.count).sum();
    assert_eq!(counted, 4);
}

#[test]
fn backlog_sums_never_overflow() {
    let max = u64::from(crate::attachment::MAX_ATTACHMENT_BYTES);
    let entries: Vec<_> = (0..1000)
        .map(|i| aged(&format!("a.{i}.0"), 0, max, true))
        .collect();
    let t = backlog(&entries, &HashSet::new(), NOW, u64::MAX, 0);
    assert_eq!(t.days[0].count, 1000);
    assert_eq!(t.days[0].bytes, 1000 * max);
    assert_eq!(t.remaining_cap_bytes, JS_MAX_SAFE);
    let sel = select(&entries, &HashSet::new(), NOW, 1, u64::MAX);
    assert_eq!(sel.len(), 1000);
}

#[test]
fn select_is_newest_first_within_days_and_stops_at_the_limit() {
    let entries = vec![
        aged("old.0", 5 * DAY_MS, 10, true),
        aged("new.0", 1, 30, true),
        aged("mid.0", 2 * DAY_MS, 20, true),
        aged("mid.1", 2 * DAY_MS, 5, true),
        aged("gone.0", 3 * DAY_MS, 1, false),
        aged("kept.0", 1, 1, true),
    ];
    let kept: HashSet<String> = ["kept.0".to_owned()].into();
    let all = select(&entries, &kept, NOW, 45, u64::MAX);
    assert_eq!(ids(&all), ["new.0", "mid.0", "mid.1", "old.0"]);
    assert_eq!(
        all.iter().map(|i| i.size).collect::<Vec<_>>(),
        [30, 20, 5, 10]
    );
    // Days: only uploads less than `days` days old.
    assert_eq!(
        ids(&select(&entries, &kept, NOW, 3, u64::MAX)),
        ["new.0", "mid.0", "mid.1"]
    );
    assert_eq!(ids(&select(&entries, &kept, NOW, 1, u64::MAX)), ["new.0"]);
    // Out-of-range days are clamped (0 -> 1).
    assert_eq!(ids(&select(&entries, &kept, NOW, 0, u64::MAX)), ["new.0"]);
    // The limit: the first that does not fit ends the list (a prefix).
    assert_eq!(
        ids(&select(&entries, &kept, NOW, 45, 54)),
        ["new.0", "mid.0"]
    );
    assert_eq!(
        ids(&select(&entries, &kept, NOW, 45, 55)),
        ["new.0", "mid.0", "mid.1"]
    );
    assert!(select(&entries, &kept, NOW, 45, 29).is_empty());
}

#[test]
fn bulk_records_roundtrip_and_version_policy() {
    let job = BulkJob::V1 {
        job_id: 77,
        items: vec![
            BulkItem {
                id: "secret-id.1.0".into(),
                size: 5,
            },
            BulkItem {
                id: "secret-id.2.1".into(),
                size: u64::MAX,
            },
        ],
    };
    let bytes = job.encode().unwrap();
    assert_eq!(bytes[0], 1);
    assert_eq!(BulkJob::decode(&bytes).unwrap(), job);
    assert_eq!(job.bytes_total(), u64::MAX);
    let mut bad = bytes.to_vec();
    bad[0] = 2;
    assert!(BulkJob::decode(&bad).is_err());
    let mut long = bytes.to_vec();
    long.push(0);
    assert!(BulkJob::decode(&long).is_err());
    assert!(BulkJob::decode(&[]).is_err());
    assert!(BulkJob::decode(&[40, 1, 2]).is_err(), "no M1 layout");
    let dbg = format!("{job:?}");
    assert!(!dbg.contains("secret"), "{dbg}");
    assert!(dbg.contains("items: 2"), "{dbg}");

    let c = BulkCursor {
        job_id: 77,
        next: 3,
        kept: 2,
        failed: 1,
        bytes_done: 99,
        attempts: 1,
    };
    let bytes = c.encode().unwrap();
    assert_eq!(bytes[0], 1);
    assert_eq!(BulkCursor::decode(&bytes).unwrap(), c);
    let mut bad = bytes.to_vec();
    bad[0] = 9;
    assert!(BulkCursor::decode(&bad).is_err());
    let mut long = bytes.to_vec();
    long.push(0);
    assert!(BulkCursor::decode(&long).is_err());

    let p = BulkProgress::of(&job, &c);
    assert_eq!(
        (p.done, p.total, p.bytes_done, p.bytes_total, p.failed),
        (2, 2, 99, JS_MAX_SAFE, 1),
        "done never passes total; totals stay JS-safe"
    );
}

#[test]
fn job_cursor_falls_back_to_the_start() {
    let vault = TestVault::new(Staged::default());
    let store = &vault.store;
    let job = BulkJob::V1 {
        job_id: 5,
        items: vec![BulkItem {
            id: "x.1.0".into(),
            size: 1,
        }],
    };
    block_on(async {
        assert!(load_job(store).await.unwrap().is_none());
        assert!(!has_job(store).await.unwrap());
        put_job(store, &job).await.unwrap();
        let (j, c) = load_job(store).await.unwrap().unwrap();
        assert_eq!(j, job);
        assert_eq!(
            c,
            BulkCursor {
                job_id: 5,
                ..Default::default()
            }
        );
        // A cursor of another job, or one that does not decode: the start.
        let other = BulkCursor {
            job_id: 6,
            next: 1,
            ..Default::default()
        };
        store
            .put_encoded(NS_BULK, K_CURSOR, &other.encode().unwrap())
            .await
            .unwrap();
        assert_eq!(load_job(store).await.unwrap().unwrap().1.next, 0);
        store.put_encoded(NS_BULK, K_CURSOR, &[7, 7]).await.unwrap();
        assert_eq!(load_job(store).await.unwrap().unwrap().1.next, 0);
        // A job that does not decode is an error, but exists.
        store.put_encoded(NS_BULK, K_JOB, &[9]).await.unwrap();
        assert!(load_job(store).await.is_err());
        assert!(has_job(store).await.unwrap());
        delete_job(store).await.unwrap();
        assert!(!has_job(store).await.unwrap());
        assert!(load_cursor(store).await.unwrap().is_none());
    });
}

#[test]
fn lenient_listing_skips_and_counts_damaged_entries() {
    let vault = TestVault::new(Staged::default());
    let store = &vault.store;
    block_on(async {
        store
            .put_encoded(NS_MEDIA, "a.1.0", &entry(1, 2, true).encode().unwrap())
            .await
            .unwrap();
        store.put_encoded(NS_MEDIA, "a.2.0", &[9, 9]).await.unwrap();
        store
            .put_encoded(NS_MEDIA, "noindex", &entry(1, 2, true).encode().unwrap())
            .await
            .unwrap();
        store
            .put_encoded(
                NS_MEDIA,
                BACKFILLED_KEY,
                &BackfillMarker::V1.encode().unwrap(),
            )
            .await
            .unwrap();
        let (entries, damaged) = list_entries_lenient(store).await.unwrap();
        assert_eq!(entries, vec![("a.1.0".to_owned(), entry(1, 2, true))]);
        assert_eq!(damaged, 2);
        assert!(
            list_entries(store).await.is_err(),
            "the strict listing fails"
        );
    });
}

#[test]
fn load_args_accept_only_integers_in_range() {
    assert_eq!(load_args(1.0, 0.0).unwrap(), (1, 0));
    assert_eq!(load_args(45.0, 1e9).unwrap(), (45, 1_000_000_000));
    assert_eq!(load_args(3.0, 1e30).unwrap(), (3, u64::MAX), "saturates");
    for days in [
        0.0,
        46.0,
        -1.0,
        1.5,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        4_294_967_297.0, // u32 wrap-around of 1
    ] {
        assert!(load_args(days, 1.0).is_err(), "{days}");
    }
    for size in [-1.0, -0.5, 0.5, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(load_args(1.0, size).is_err(), "{size}");
    }
}
