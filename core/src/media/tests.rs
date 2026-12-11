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
    let ran = block_on(backfill(&vault, &|d, t| seen.borrow_mut().push((d, t)))).unwrap();
    assert!(ran);
    assert_eq!(*seen.borrow(), vec![(0, 3), (1, 3), (2, 3), (3, 3)]);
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
    let ran = block_on(backfill(&vault, &|d, t| seen.borrow_mut().push((d, t)))).unwrap();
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
    assert!(block_on(backfill(&vault, &|_, _| {})).is_err());

    let vault = TestVault::new(backend.reopen());
    let done = block_on(entries(&vault.store)).len();
    assert_eq!(done, BACKFILL_BATCH, "the first batch is committed");
    assert!(!block_on(is_backfilled(&vault.store)).unwrap());
    assert!(block_on(backfill(&vault, &|_, _| {})).unwrap());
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
    assert!(block_on(backfill(&vault, &|_, _| {})).unwrap());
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
    assert!(block_on(backfill(&vault, &|_, _| {})).unwrap());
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
    assert!(block_on(backfill(&vault, &|d, t| seen.borrow_mut().push((d, t)))).unwrap());
    assert_eq!(*seen.borrow(), vec![(0, 0)]);
    let reopened = TestVault::new(vault.backend.reopen());
    assert!(block_on(is_backfilled(&reopened.store)).unwrap());
    assert!(block_on(entries(&reopened.store)).is_empty());
}
