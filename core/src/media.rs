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
        /// - a pointer without one (0): the message's `received_ts`, which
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
            upload_ts: if a.upload_ts == 0 {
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

#[cfg(test)]
mod tests;
