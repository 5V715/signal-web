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
//! conversation ids and each conversation's message records (never kept
//! chunks or any other record) and writes the missing entries in batches,
//! each under the receiver's persist lock (which the sweep holds, so a
//! message is re-checked and written as one step) and committed after the
//! lock is released. Interrupted, it starts over: every write is
//! put-if-absent, so a rerun writes only what is missing.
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
use crate::receive::{NS_CONV, list_messages, msg_ns};
use crate::store::{EncryptedStore, KvBackend};
use serde::{Deserialize, Serialize};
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
        /// Upload time (ms) the pointer reports; the message's
        /// `received_ts` when the pointer has none (0).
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

/// [`put_for_message`], leaving existing entries alone; whether anything
/// was written.
async fn put_missing<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<bool, CoreError> {
    let mut wrote = false;
    for (id, e) in entries_of(m) {
        wrote |= store
            .put_encoded_if_absent(NS_MEDIA, &id, &e.encode()?)
            .await?;
    }
    Ok(wrote)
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

/// Index the attachments of every stored message that has no entry yet,
/// once per vault (see the module docs). `progress(done, total)` counts
/// conversations. Returns whether it ran (`false`: already done).
///
/// Holds the persist lock only while it writes a batch, never across a
/// commit; reads message records only. The caller makes sure no wipe
/// happens while it runs (as for the history import).
pub async fn backfill<V: ImportVault>(
    vault: &V,
    progress: &dyn Fn(u64, u64),
) -> Result<bool, CoreError> {
    let store = vault.store();
    if is_backfilled(store).await? {
        return Ok(false);
    }
    // Ids only: no conversation record is decoded.
    let convs: Vec<String> = store
        .list_with(NS_CONV, |_| Ok(()))
        .await?
        .into_iter()
        .map(|(id, ())| id)
        .collect();
    let total = convs.len() as u64;
    progress(0, total);
    for (done, conv_id) in (1u64..).zip(&convs) {
        let with_media: Vec<Message> = list_messages(store, conv_id)
            .await?
            .into_iter()
            .filter(|m| !m.attachments.is_empty())
            .collect();
        for batch in with_media.chunks(BACKFILL_BATCH) {
            let mut wrote = false;
            {
                // The sweep deletes messages under this lock: a message
                // still stored now gets its entries before any sweep can
                // delete it (and then deletes them with it).
                let _p = vault.persist_lock().lock().await;
                for m in batch {
                    let stored = store
                        .get_with(&msg_ns(&m.conv_id), &m.id, |_| Ok(()))
                        .await?
                        .is_some();
                    if stored {
                        wrote |= put_missing(store, m).await?;
                    }
                }
            }
            if wrote {
                vault.commit().await?;
            }
            vault.pause().await;
        }
        progress(done, total);
    }
    store
        .put_encoded(NS_MEDIA, BACKFILLED_KEY, &BackfillMarker::V1.encode()?)
        .await?;
    vault.commit().await?;
    Ok(true)
}

#[cfg(test)]
mod tests;
