// SPDX-License-Identifier: AGPL-3.0-only

//! Media index: one small record per stored attachment, so the media
//! picker can see what there is (when it was uploaded, how large, whether
//! it can still be downloaded) without reading every message.
//!
//! # Namespace `media`
//!
//! - `media/<attachment id>`: [`MediaEntry`] (attachment id =
//!   [`attachment_id`]`(message id, index)`, for the message's first
//!   [`MAX_ATTACHMENTS_PER_MESSAGE`] attachments).
//! - `media/_backfilled`: the backfill marker ([`backfill`]). Attachment ids
//!   start with a service id and never with `_`; [`list_entries`] skips it.
//!
//! # Namespace `bulk-keep`
//!
//! - `bulk-keep/job`: [`BulkJob`], the media picker's load (see
//!   [`crate::client::Client::load_media`]): the attachment ids to keep,
//!   newest first, written once.
//! - `bulk-keep/cursor`: [`BulkCursor`], how far the job is, rewritten
//!   after every attachment.
//!
//! The picker's table ([`backlog`]) and selection ([`select`]) only use
//! entries that are available, not kept, at most
//! [`crate::attachment::MAX_ATTACHMENT_BYTES`], and uploaded less than
//! [`MEDIA_WINDOW_DAYS`] before fresh Signal server time.
//!
//! # Consistency with the messages
//!
//! An entry is written in the same commit as its message: by the live
//! receiver ([`put_for_message`] in `store_message`, under the commit gate,
//! before the message record, which goes last) and by the history import
//! (under the commit gate, only when its put-if-absent wrote the message).
//! It is deleted in the same commit as its message by the disappearing
//! timer sweep ([`delete_for_message`], before the message record). A reset
//! wipes the whole store, this namespace included.
//!
//! # Backfill
//!
//! Messages stored before the index existed get their entries from
//! [`backfill`], once per vault (the versioned marker): it lists the
//! existing entry ids and the conversation ids (keys only), then each
//! conversation's message records (never kept chunks or any other record),
//! and writes the missing entries in batches, each under the receiver's
//! persist lock (which the sweep and a wipe hold, so a message is
//! re-checked and written as one step, and nothing is written after a
//! wipe) and committed after the lock is released. Interrupted, it starts
//! over and writes only what is still missing.
//!
//! No plaintext leaves the vault; `Debug` of the records prints no sizes
//! or times.

use crate::CoreError;
use crate::backup::import::ImportVault;
use crate::cdn::cdn_location;
use crate::kept::attachment_id;
use crate::model::{
    AttachmentRef, Layout, MAX_ATTACHMENTS_PER_MESSAGE, Message, V1, encode_tagged, exact,
    record_err, record_layout, unknown_version,
};
use crate::receive::{NS_CONV, list_messages, msg_ns, wiped_err};
use crate::store::{EncryptedStore, KvBackend};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use zeroize::Zeroizing;

pub(crate) const NS_MEDIA: &str = "media";
/// Key of the backfill marker in [`NS_MEDIA`].
pub(crate) const BACKFILLED_KEY: &str = "_backfilled";
/// Messages (with attachments) per backfill commit.
pub const BACKFILL_BATCH: usize = 200;

/// One stored attachment in the media index. `V1` is postcard discriminant
/// 1 followed by `upload_ts`, `size` (varints) and `available` (a bool).
/// There is no M1 layout: any other first byte, an unknown version and
/// trailing bytes are errors. `Debug` redacts the time and the size.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum MediaEntry {
    V1 {
        /// Upload time (ms). Its source:
        /// - live and sent-sync pointers: `AttachmentPointer.uploadTimestamp`,
        ///   stamped by the uploading (sending) device's clock, so it is
        ///   sender-controlled and may be wrong or hostile;
        /// - imported pointers: the archive's
        ///   `LocatorInfo.transitTierUploadTimestamp`, as the exporting phone
        ///   recorded it;
        /// - a pointer without one (0), or with one more than [`DAY_MS`]
        ///   after the message's `received_ts`: that `received_ts`, which
        ///   is Signal server time for live incoming messages, the sending
        ///   device's send time for outgoing messages and sent-sync
        ///   transcripts, and the archive's `dateReceived` (the phone's
        ///   clock) for imported ones.
        ///
        /// Never the browser clock. Readers compare it with fresh Signal
        /// server time only.
        upload_ts: u64,
        /// Plaintext bytes the pointer declares.
        size: u64,
        /// The pointer has a usable CDN locator (it is not one of the
        /// imported attachments without media, see
        /// [`AttachmentRef::is_unavailable`]).
        available: bool,
    },
}

/// The postcard layout of `V1` after its version tag.
#[derive(Serialize, Deserialize)]
struct MediaV1 {
    upload_ts: u64,
    size: u64,
    available: bool,
}

impl fmt::Debug for MediaEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::V1 { available, .. } = self;
        f.debug_struct("MediaEntry::V1")
            .field("upload_ts", &"<redacted>")
            .field("size", &"<redacted>")
            .field("available", available)
            .finish()
    }
}

impl MediaEntry {
    /// The entry of attachment `a` of message `m`.
    pub fn of(m: &Message, a: &AttachmentRef) -> Self {
        Self::V1 {
            // Sender-stamped: more than a day past the receipt it cannot
            // be (and would keep the entry "newest" for ever).
            upload_ts: if a.upload_ts == 0 || a.upload_ts > m.received_ts.saturating_add(DAY_MS) {
                m.received_ts
            } else {
                a.upload_ts
            },
            size: u64::from(a.size),
            available: !a.is_unavailable() && cdn_location(a).is_ok(),
        }
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 {
            upload_ts,
            size,
            available,
        } = *self;
        encode_tagged(
            "media",
            V1,
            &MediaV1 {
                upload_ts,
                size,
                available,
            },
        )
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => {
                let v: MediaV1 = exact("media", &bytes[1..])?;
                Ok(Self::V1 {
                    upload_ts: v.upload_ts,
                    size: v.size,
                    available: v.available,
                })
            }
            Layout::Version(tag) => Err(unknown_version("media", tag)),
            Layout::M1 => Err(record_err("media", "not a versioned record")),
        }
    }

    pub fn upload_ts(&self) -> u64 {
        let Self::V1 { upload_ts, .. } = self;
        *upload_ts
    }

    pub fn size(&self) -> u64 {
        let Self::V1 { size, .. } = self;
        *size
    }

    pub fn available(&self) -> bool {
        let Self::V1 { available, .. } = self;
        *available
    }
}

/// The total size of `entries` (u64, saturating: hostile sizes never wrap).
pub fn sum_sizes<'a>(entries: impl IntoIterator<Item = &'a MediaEntry>) -> u64 {
    entries
        .into_iter()
        .fold(0u64, |t, e| t.saturating_add(e.size()))
}

/// `media/_backfilled`: the backfill ran to its end. `V1` is the byte 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BackfillMarker {
    V1,
}

impl BackfillMarker {
    pub(crate) fn encode(self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        encode_tagged("media marker", V1, &())
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => exact::<()>("media marker", &bytes[1..]).map(|()| Self::V1),
            Layout::Version(tag) => Err(unknown_version("media marker", tag)),
            Layout::M1 => Err(record_err("media marker", "not a versioned record")),
        }
    }
}

/// The ids and entries of `m`'s attachments (at most
/// [`MAX_ATTACHMENTS_PER_MESSAGE`]).
fn entries_of(m: &Message) -> impl Iterator<Item = (String, MediaEntry)> + '_ {
    (0u32..)
        .zip(m.attachments.iter().take(MAX_ATTACHMENTS_PER_MESSAGE))
        .map(|(index, a)| (attachment_id(&m.id, index), MediaEntry::of(m, a)))
}

/// Write the entries of `m`'s attachments (buffered: the caller commits
/// them with the message).
pub(crate) async fn put_for_message<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    for (id, e) in entries_of(m) {
        store.put_encoded(NS_MEDIA, &id, &e.encode()?).await?;
    }
    Ok(())
}

/// Delete the entries of `m`'s attachments (buffered: the caller commits
/// with the message's deletion).
pub(crate) async fn delete_for_message<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    for index in (0u32..).take(m.attachments.len().min(MAX_ATTACHMENTS_PER_MESSAGE)) {
        store.delete(NS_MEDIA, &attachment_id(&m.id, index)).await?;
    }
    Ok(())
}

/// The entry of attachment `id`, if indexed.
pub async fn get_entry<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<MediaEntry>, CoreError> {
    if id == BACKFILLED_KEY {
        return Ok(None);
    }
    store.get_with(NS_MEDIA, id, MediaEntry::decode).await
}

/// Every entry (attachment id, entry), unordered; the marker is skipped.
pub async fn list_entries<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Vec<(String, MediaEntry)>, CoreError> {
    store
        .list_with(NS_MEDIA, |b| Ok(Zeroizing::new(b.to_vec())))
        .await?
        .into_iter()
        .filter(|(k, _)| k != BACKFILLED_KEY)
        .map(|(k, b)| Ok((k, MediaEntry::decode(&b)?)))
        .collect()
}

/// Whether [`backfill`] ran to its end in this vault. A marker that does
/// not decode counts as "no".
pub async fn is_backfilled<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<bool, CoreError> {
    Ok(store
        .get_with(NS_MEDIA, BACKFILLED_KEY, |b| Ok(BackfillMarker::decode(b)))
        .await?
        .is_some_and(|m| m.is_ok()))
}

/// How far [`backfill`] is, reported at the start, after every batch and
/// after every conversation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackfillProgress {
    /// Conversations whose messages are all done.
    pub conversations_done: u64,
    pub conversations_total: u64,
    /// Messages with attachments looked at so far (all conversations).
    pub messages_done: u64,
}

/// Index the attachments of every stored message that has no entry yet,
/// once per vault (see the module docs). Returns whether it ran (`false`:
/// already done).
///
/// Relay round trips: one scan of the `media` ids, one scan of the
/// conversation ids, one scan per conversation's messages, and the
/// commits. Under the persist lock it only re-reads messages the scan just
/// cached and buffers writes; it holds the lock only per batch, never
/// across a commit, and stops (an error) once the store was wiped. It
/// reads message records only (no kept media). The scanned message records
/// are evicted from the vault client's cache once their conversation is
/// done.
pub async fn backfill<V: ImportVault>(
    vault: &V,
    progress: &dyn Fn(BackfillProgress),
) -> Result<bool, CoreError> {
    let store = vault.store();
    if vault.wiped() {
        return Err(wiped_err());
    }
    if is_backfilled(store).await? {
        return Ok(false);
    }
    // Ids only: nothing is decoded. An entry that exists stays as it is
    // (it was written with its message); one deleted meanwhile went with
    // its message, which the check under the lock then misses.
    let indexed: HashSet<String> = store
        .list_with(NS_MEDIA, |_| Ok(()))
        .await?
        .into_iter()
        .map(|(id, ())| id)
        .collect();
    let convs: Vec<String> = store
        .list_with(NS_CONV, |_| Ok(()))
        .await?
        .into_iter()
        .map(|(id, ())| id)
        .collect();
    let mut p = BackfillProgress {
        conversations_total: convs.len() as u64,
        ..Default::default()
    };
    progress(p);
    for conv_id in &convs {
        let msgs = list_messages(store, conv_id).await?;
        let r = backfill_conversation(vault, &msgs, &indexed, &mut p, progress).await;
        evict_conversation(store, conv_id, &msgs);
        r?;
        p.conversations_done += 1;
        progress(p);
    }
    {
        let _p = vault.persist_lock().lock().await;
        if vault.wiped() {
            return Err(wiped_err());
        }
        store
            .put_encoded(NS_MEDIA, BACKFILLED_KEY, &BackfillMarker::V1.encode()?)
            .await?;
    }
    vault.commit().await?;
    Ok(true)
}

/// An attachment id and its encoded entry.
type EncodedEntry = (String, Zeroizing<Vec<u8>>);

/// The batches of one conversation's messages `msgs` (see [`backfill`]).
async fn backfill_conversation<V: ImportVault>(
    vault: &V,
    msgs: &[Message],
    indexed: &HashSet<String>,
    p: &mut BackfillProgress,
    progress: &dyn Fn(BackfillProgress),
) -> Result<(), CoreError> {
    let store = vault.store();
    let with_media: Vec<&Message> = msgs.iter().filter(|m| !m.attachments.is_empty()).collect();
    for batch in with_media.chunks(BACKFILL_BATCH) {
        // Encoded before taking the lock: the missing entries per message.
        let mut todo: Vec<(&Message, Vec<EncodedEntry>)> = vec![];
        for m in batch {
            let missing = entries_of(m)
                .filter(|(id, _)| !indexed.contains(id))
                .map(|(id, e)| Ok((id, e.encode()?)))
                .collect::<Result<Vec<_>, CoreError>>()?;
            if !missing.is_empty() {
                todo.push((m, missing));
            }
        }
        let mut wrote = false;
        if !todo.is_empty() {
            // The sweep deletes messages under this lock: a message still
            // stored now gets its entries before any sweep can delete it
            // (and then deletes them with it). A wipe also takes it.
            let _p = vault.persist_lock().lock().await;
            if vault.wiped() {
                return Err(wiped_err());
            }
            for (m, missing) in &todo {
                // Answered from the cache the conversation's scan filled
                // (or the sweep's buffered delete): no round trip.
                let stored = store
                    .get_with(&msg_ns(&m.conv_id), &m.id, |_| Ok(()))
                    .await?
                    .is_some();
                if !stored {
                    continue;
                }
                for (id, bytes) in missing {
                    store.put_encoded(NS_MEDIA, id, bytes).await?;
                    wrote = true;
                }
            }
        }
        if wrote {
            if vault.wiped() {
                return Err(wiped_err());
            }
            vault.commit().await?;
        }
        p.messages_done += batch.len() as u64;
        progress(*p);
        vault.pause().await;
    }
    Ok(())
}

/// Drop the scanned message records of `conv_id` from the vault client's
/// cache (the records stay stored).
fn evict_conversation<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
    msgs: &[Message],
) {
    let ns = msg_ns(conv_id);
    for m in msgs {
        store.evict(&ns, &m.id);
    }
}

// ---- The backlog table (media picker) ----

/// How far back the picker reaches (days): Signal's transit tier keeps
/// attachments this long after their upload.
pub const MEDIA_WINDOW_DAYS: u32 = 45;
/// One day (ms).
pub const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// Largest integer a JS number holds exactly: byte totals handed to the UI
/// never pass it.
pub const JS_MAX_SAFE: u64 = (1 << 53) - 1;

/// Every entry (attachment id, entry), unordered, with the number of
/// entries that did not decode (skipped; a count only, never content). The
/// marker is skipped.
pub async fn list_entries_lenient<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<(Vec<(String, MediaEntry)>, u32), CoreError> {
    let all = store
        .list_with(NS_MEDIA, |b| Ok(MediaEntry::decode(b)))
        .await?;
    let mut damaged = 0u32;
    let mut out = Vec::with_capacity(all.len());
    for (k, e) in all {
        if k == BACKFILLED_KEY {
            continue;
        }
        match e {
            Ok(e) if crate::kept::parse_attachment_id(&k).is_some() => out.push((k, e)),
            _ => damaged = damaged.saturating_add(1),
        }
    }
    Ok((out, damaged))
}

/// One day of the backlog: the not yet kept, still downloadable
/// attachments uploaded `days_back - 1` to `days_back` days before server
/// "now" (`days_back` from 1: day 1 is the last 24 hours).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DayBucket {
    pub days_back: u32,
    pub count: u32,
    pub bytes: u64,
}

/// The picker's table ([`backlog`]): one [`DayBucket`] per day, `days_back`
/// 1 to `max_days` in order (empty days included; not cumulative).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MediaBacklog {
    pub days: Vec<DayBucket>,
    /// [`crate::kept::KEPT_CAP_BYTES`] minus what is kept now.
    pub remaining_cap_bytes: u64,
    pub max_days: u32,
    /// Index entries that did not decode and were skipped (a count only).
    pub damaged: u32,
}

/// The age (ms) of an upload at server time `now`; an upload "in the
/// future" (a sender's wrong clock) counts as just uploaded.
fn age_ms(e: &MediaEntry, now: u64) -> u64 {
    now.saturating_sub(e.upload_ts())
}

/// Whether `e` belongs in the picker: available, inside the window by
/// server time `now`, not too large to keep, not kept.
fn wanted(id: &str, e: &MediaEntry, kept: &HashSet<String>, now: u64) -> bool {
    e.available()
        && age_ms(e, now) < u64::from(MEDIA_WINDOW_DAYS) * DAY_MS
        && e.size() <= u64::from(crate::attachment::MAX_ATTACHMENT_BYTES)
        && !kept.contains(id)
}

/// The per-day table of `entries` at Signal server time `now` (never the
/// browser clock), without the ids in `kept`. Sums saturate (and stay
/// below [`JS_MAX_SAFE`]).
pub fn backlog(
    entries: &[(String, MediaEntry)],
    kept: &HashSet<String>,
    now: u64,
    remaining_cap_bytes: u64,
    damaged: u32,
) -> MediaBacklog {
    let mut days: Vec<DayBucket> = (1..=MEDIA_WINDOW_DAYS)
        .map(|days_back| DayBucket {
            days_back,
            count: 0,
            bytes: 0,
        })
        .collect();
    for (id, e) in entries {
        if !wanted(id, e, kept, now) {
            continue;
        }
        // < MEDIA_WINDOW_DAYS by `wanted`.
        let Some(b) = usize::try_from(age_ms(e, now) / DAY_MS)
            .ok()
            .and_then(|i| days.get_mut(i))
        else {
            continue;
        };
        b.count = b.count.saturating_add(1);
        b.bytes = b.bytes.saturating_add(e.size()).min(JS_MAX_SAFE);
    }
    MediaBacklog {
        days,
        remaining_cap_bytes: remaining_cap_bytes.min(JS_MAX_SAFE),
        max_days: MEDIA_WINDOW_DAYS,
        damaged,
    }
}

/// The wasm `loadMedia` arguments (JS numbers): `days` an integer in
/// 1..=[`MEDIA_WINDOW_DAYS`], `max_bytes` a finite, non-negative integer
/// (above `u64::MAX` it saturates; the cap bounds it anyway). Anything else
/// is an error.
pub fn load_args(days: f64, max_bytes: f64) -> Result<(u32, u64), CoreError> {
    let bad = |what: &str| CoreError::Protocol(format!("media load: bad {what}"));
    if !days.is_finite()
        || days.fract() != 0.0
        || !(1.0..=f64::from(MEDIA_WINDOW_DAYS)).contains(&days)
    {
        return Err(bad("days"));
    }
    if !max_bytes.is_finite() || max_bytes.fract() != 0.0 || max_bytes < 0.0 {
        return Err(bad("size"));
    }
    // Both checked above: exact (days) or saturating (max_bytes).
    Ok((days as u32, max_bytes as u64))
}

/// At most this many attachments per bulk job (bounds the job record).
pub const MAX_BULK_ITEMS: usize = 10_000;

/// The bulk job's attachments for "the last `days` days, at most
/// `max_bytes`": the [`backlog`] entries uploaded less than `days` days
/// (clamped to 1..=[`MEDIA_WINDOW_DAYS`]) before server time `now`, newest
/// first (ties by id), as long as the running total stays within
/// `max_bytes` (the first one that does not fit ends the list) and
/// [`MAX_BULK_ITEMS`].
pub fn select(
    entries: &[(String, MediaEntry)],
    kept: &HashSet<String>,
    now: u64,
    days: u32,
    max_bytes: u64,
) -> Vec<BulkItem> {
    let days = days.clamp(1, MEDIA_WINDOW_DAYS);
    let mut picked: Vec<(&String, &MediaEntry)> = entries
        .iter()
        .filter(|(id, e)| wanted(id, e, kept, now) && age_ms(e, now) < u64::from(days) * DAY_MS)
        .map(|(id, e)| (id, e))
        .collect();
    picked.sort_by(|a, b| b.1.upload_ts().cmp(&a.1.upload_ts()).then(a.0.cmp(b.0)));
    let mut total = 0u64;
    let mut out = vec![];
    for (id, e) in picked {
        let Some(next) = total.checked_add(e.size()).filter(|t| *t <= max_bytes) else {
            break;
        };
        if out.len() >= MAX_BULK_ITEMS {
            break;
        }
        total = next;
        out.push(BulkItem {
            id: id.clone(),
            size: e.size(),
        });
    }
    out
}

// ---- The bulk keep job ----

/// Namespace of the bulk keep job ("Load media from your history").
pub(crate) const NS_BULK: &str = "bulk-keep";
/// [`BulkJob`]: what to keep, in order.
pub(crate) const K_JOB: &str = "job";
/// [`BulkCursor`]: how far the job is (small, rewritten after every
/// attachment, so the job's id list is written once).
pub(crate) const K_CURSOR: &str = "cursor";

/// One attachment of a bulk job. `Debug` redacts both fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BulkItem {
    /// Attachment id (`<message id>.<index>`).
    pub id: String,
    /// Declared plaintext size (from the media index).
    pub size: u64,
}

impl fmt::Debug for BulkItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BulkItem(<redacted>)")
    }
}

/// `bulk-keep/job`. `V1`: postcard discriminant 1, then `job_id` (varint)
/// and the items. Unknown versions and trailing bytes are errors (no M1
/// layout). `Debug` prints only the number of items.
#[derive(Clone, PartialEq, Eq)]
pub enum BulkJob {
    V1 {
        /// Random; ties the [`BulkCursor`] to this job.
        job_id: u64,
        /// Newest first.
        items: Vec<BulkItem>,
    },
}

#[derive(Serialize, Deserialize)]
struct BulkJobV1 {
    job_id: u64,
    items: Vec<BulkItem>,
}

impl fmt::Debug for BulkJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::V1 { items, .. } = self;
        f.debug_struct("BulkJob::V1")
            .field("items", &items.len())
            .finish_non_exhaustive()
    }
}

impl BulkJob {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 { job_id, items } = self;
        encode_tagged(
            "bulk job",
            V1,
            &BulkJobV1 {
                job_id: *job_id,
                items: items.clone(),
            },
        )
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => {
                let v: BulkJobV1 = exact("bulk job", &bytes[1..])?;
                Ok(Self::V1 {
                    job_id: v.job_id,
                    items: v.items,
                })
            }
            Layout::Version(tag) => Err(unknown_version("bulk job", tag)),
            Layout::M1 => Err(record_err("bulk job", "not a versioned record")),
        }
    }

    pub fn job_id(&self) -> u64 {
        let Self::V1 { job_id, .. } = self;
        *job_id
    }

    pub fn items(&self) -> &[BulkItem] {
        let Self::V1 { items, .. } = self;
        items
    }

    /// The sum of the items' sizes (saturating).
    pub fn bytes_total(&self) -> u64 {
        self.items()
            .iter()
            .fold(0u64, |t, i| t.saturating_add(i.size))
    }
}

/// `bulk-keep/cursor`. `V1`: postcard discriminant 1, then the fields
/// (varints). Unknown versions and trailing bytes are errors.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BulkCursor {
    /// The [`BulkJob`] this belongs to.
    pub job_id: u64,
    /// Items done (kept or failed); the next one to work.
    pub next: u32,
    pub kept: u32,
    pub failed: u32,
    /// Sum of the sizes of the items done.
    pub bytes_done: u64,
    /// Network failures of item `next` so far (across connections).
    pub attempts: u32,
}

#[derive(Serialize, Deserialize)]
struct BulkCursorV1 {
    job_id: u64,
    next: u32,
    kept: u32,
    failed: u32,
    bytes_done: u64,
    attempts: u32,
}

impl BulkCursor {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        encode_tagged(
            "bulk cursor",
            V1,
            &BulkCursorV1 {
                job_id: self.job_id,
                next: self.next,
                kept: self.kept,
                failed: self.failed,
                bytes_done: self.bytes_done,
                attempts: self.attempts,
            },
        )
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => {
                let v: BulkCursorV1 = exact("bulk cursor", &bytes[1..])?;
                Ok(Self {
                    job_id: v.job_id,
                    next: v.next,
                    kept: v.kept,
                    failed: v.failed,
                    bytes_done: v.bytes_done,
                    attempts: v.attempts,
                })
            }
            Layout::Version(tag) => Err(unknown_version("bulk cursor", tag)),
            Layout::M1 => Err(record_err("bulk cursor", "not a versioned record")),
        }
    }
}

/// How far a bulk job is ([`crate::model::Event::MediaLoadProgress`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BulkProgress {
    pub done: u32,
    pub total: u32,
    pub bytes_done: u64,
    pub bytes_total: u64,
    pub failed: u32,
}

impl BulkProgress {
    pub fn of(job: &BulkJob, c: &BulkCursor) -> Self {
        let total = u32::try_from(job.items().len()).unwrap_or(u32::MAX);
        Self {
            done: c.next.min(total),
            total,
            bytes_done: c.bytes_done.min(JS_MAX_SAFE),
            bytes_total: job.bytes_total().min(JS_MAX_SAFE),
            failed: c.failed,
        }
    }

    pub fn event(self) -> crate::model::Event {
        crate::model::Event::MediaLoadProgress {
            done: self.done,
            total: self.total,
            bytes_done: self.bytes_done,
            bytes_total: self.bytes_total,
            failed: self.failed,
        }
    }
}

/// The stored job and its cursor (a missing, damaged or foreign cursor
/// reads as the job's start). `None`: no job.
pub async fn load_job<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Option<(BulkJob, BulkCursor)>, CoreError> {
    let Some(job) = store.get_with(NS_BULK, K_JOB, BulkJob::decode).await? else {
        return Ok(None);
    };
    // A cursor that does not decode starts over: the kept items are
    // skipped without a download.
    let cursor = store
        .get_with(NS_BULK, K_CURSOR, |b| Ok(BulkCursor::decode(b).ok()))
        .await?
        .flatten()
        .filter(|c| c.job_id == job.job_id())
        .unwrap_or(BulkCursor {
            job_id: job.job_id(),
            ..Default::default()
        });
    Ok(Some((job, cursor)))
}

/// The stored cursor, if any.
pub async fn load_cursor<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Option<BulkCursor>, CoreError> {
    store.get_with(NS_BULK, K_CURSOR, BulkCursor::decode).await
}

/// Whether a job record exists (decodable or not).
pub async fn has_job<B: KvBackend + Clone>(store: &EncryptedStore<B>) -> Result<bool, CoreError> {
    Ok(store.get_with(NS_BULK, K_JOB, |_| Ok(())).await?.is_some())
}

/// Buffer the job and its start cursor (the caller commits).
pub(crate) async fn put_job<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    job: &BulkJob,
) -> Result<(), CoreError> {
    store.put_encoded(NS_BULK, K_JOB, &job.encode()?).await?;
    let c = BulkCursor {
        job_id: job.job_id(),
        ..Default::default()
    };
    store.put_encoded(NS_BULK, K_CURSOR, &c.encode()?).await
}

/// Buffer the deletion of the job and its cursor (the caller commits).
pub(crate) async fn delete_job<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<(), CoreError> {
    store.delete(NS_BULK, K_JOB).await?;
    store.delete(NS_BULK, K_CURSOR).await
}

#[cfg(test)]
mod tests;
