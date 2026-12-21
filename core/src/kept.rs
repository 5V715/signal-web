// SPDX-License-Identifier: AGPL-3.0-only

//! Kept attachments: decrypted attachment bytes stored in the vault, so they
//! stay available after the CDN dropped them. The client side (keep, unkeep,
//! reading a kept copy, the auto-keep queue) is in [`crate::client`]; this
//! module owns the layout.
//!
//! Namespaces (attachment id = `<message id>.<index>`):
//! - `kept/<attachment id>.<n>`: chunk `n` (from 0) of the plaintext, raw
//!   bytes, [`KEPT_CHUNK_BYTES`] each (the last one shorter). **Never listed**:
//!   a scan would pull every kept file into the vault client's RAM cache.
//!   Chunks are only read or written by key, and evicted from that cache once
//!   committed or read.
//! - `kept-index/<attachment id>`: [`KeptRecord`]. Written after all chunks
//!   were committed: its presence means "complete". Small; listed for the
//!   total kept size (the cap, [`KEPT_CAP_BYTES`]) and for the `kept` flag of
//!   message views.
//! - `keepq/<attachment id>`: `()`, the auto-keep queue.
//!
//! A `kept-index` record that does not decode never blocks a keep: for the
//! cap it counts at the size its media index entry declares (or
//! [`MAX_ATTACHMENT_BYTES`]), and for its own attachment it reads as "not
//! kept" (a keep rewrites it, an unkeep deletes it, an open uses the CDN;
//! see [`read_index`], [`get_index_lenient`]).
//!
//! A keep interrupted before its index entry leaves chunks without an index;
//! they are overwritten by the next keep of that attachment, or deleted by
//! an unkeep or a failed keep of it (the number of chunks follows from the
//! attachment's size in its pointer).

use crate::CoreError;
use crate::attachment::MAX_ATTACHMENT_BYTES;
use crate::model::{MAX_ATTACHMENTS_PER_MESSAGE, Message, MessageView};
use crate::store::{EncryptedStore, KvBackend};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Plaintext bytes per chunk.
pub const KEPT_CHUNK_BYTES: usize = 1024 * 1024;
/// At most this many chunks are written per vault commit (the vault's
/// message limit is 32 MiB).
pub const KEPT_CHUNKS_PER_FLUSH: usize = 8;
/// Total plaintext bytes kept at most (sum over `kept-index`).
pub const KEPT_CAP_BYTES: u64 = 1024 * 1024 * 1024;

pub(crate) const NS_KEPT: &str = "kept";
pub(crate) const NS_KEPT_INDEX: &str = "kept-index";
pub(crate) const NS_KEEPQ: &str = "keepq";

/// Version tag of `V1` records (postcard discriminant 1, as in
/// [`crate::model`]).
const V1: u8 = 1;

/// A complete kept attachment (`kept-index` namespace).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeptRecord {
    V1 {
        /// Plaintext bytes.
        size: u64,
        chunks: u32,
        /// SHA-256 of the plaintext.
        sha256: [u8; 32],
        content_type: String,
    },
}

/// The postcard layout of `V1` after its version tag.
#[derive(Serialize, Deserialize)]
struct KeptV1 {
    size: u64,
    chunks: u32,
    sha256: [u8; 32],
    content_type: String,
}

impl KeptRecord {
    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        let Self::V1 {
            size,
            chunks,
            sha256,
            content_type,
        } = self;
        let mut out = vec![V1];
        let body = KeptV1 {
            size: *size,
            chunks: *chunks,
            sha256: *sha256,
            content_type: content_type.clone(),
        };
        out.extend(postcard::to_allocvec(&body).map_err(record_err)?);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match bytes.split_first() {
            Some((&V1, rest)) => {
                let (v, tail): (KeptV1, _) = postcard::take_from_bytes(rest).map_err(record_err)?;
                if !tail.is_empty() {
                    return Err(record_err("trailing bytes"));
                }
                Ok(Self::V1 {
                    size: v.size,
                    chunks: v.chunks,
                    sha256: v.sha256,
                    content_type: v.content_type,
                })
            }
            Some((tag, _)) => Err(record_err(format!("unknown record version {tag}"))),
            None => Err(record_err("empty")),
        }
    }

    pub fn size(&self) -> u64 {
        match self {
            Self::V1 { size, .. } => *size,
        }
    }
}

fn record_err(e: impl std::fmt::Display) -> CoreError {
    CoreError::Storage(format!("kept record: {e}"))
}

/// `<message id>.<index>`.
pub fn attachment_id(msg_id: &str, index: u32) -> String {
    format!("{msg_id}.{index}")
}

/// The (message id, index) of an attachment id.
pub fn parse_attachment_id(id: &str) -> Option<(&str, u32)> {
    let (msg_id, index) = id.rsplit_once('.')?;
    Some((msg_id, index.parse().ok()?))
}

/// Key of chunk `n` of `id` in [`NS_KEPT`].
pub fn chunk_key(id: &str, n: u32) -> String {
    format!("{id}.{n}")
}

/// Chunks of `size` plaintext bytes in pieces of `chunk` bytes.
pub fn chunk_count(size: u64, chunk: usize) -> u32 {
    let chunk = chunk.max(1) as u64;
    u32::try_from(size.div_ceil(chunk)).unwrap_or(u32::MAX)
}

/// The index entry of `id`, if it is kept.
pub(crate) async fn get_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<KeptRecord>, CoreError> {
    store.get_with(NS_KEPT_INDEX, id, KeptRecord::decode).await
}

/// The index entry of `id`, if it is kept; an entry that does not decode
/// reads as "not kept" (a keep rewrites it, as after an interrupted keep).
/// Storage failures are errors.
pub(crate) async fn get_index_lenient<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<KeptRecord>, CoreError> {
    Ok(store
        .get_with(NS_KEPT_INDEX, id, |b| Ok(KeptRecord::decode(b).ok()))
        .await?
        .flatten())
}

/// The kept attachments as listed from `kept-index`, read leniently.
#[derive(Debug, Default)]
pub(crate) struct KeptIndex {
    /// Ids with a record that decodes.
    pub kept: HashSet<String>,
    /// Ids whose record does not decode.
    pub damaged: HashSet<String>,
    /// Plaintext bytes kept, for the cap: decodable records at their size;
    /// damaged ones at the size their media index entry declares, or
    /// [`MAX_ATTACHMENT_BYTES`] if none is known (the conservative
    /// choice). Saturating.
    pub total: u64,
}

/// List `kept-index` (small; never the chunks), without `except` (the
/// attachment a keep is about to write: its damaged record is rewritten,
/// so it does not count). One media index read per damaged record.
pub(crate) async fn read_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    except: Option<&str>,
) -> Result<KeptIndex, CoreError> {
    let listed = store
        .list_with(NS_KEPT_INDEX, |b| Ok(KeptRecord::decode(b).ok()))
        .await?;
    let mut out = KeptIndex::default();
    for (id, rec) in listed {
        if except == Some(id.as_str()) {
            continue;
        }
        let size = match rec {
            Some(r) => {
                out.kept.insert(id);
                r.size()
            }
            None => {
                let declared = crate::media::get_entry(store, &id)
                    .await
                    .ok()
                    .flatten()
                    .map_or(u64::from(MAX_ATTACHMENT_BYTES), |e| e.size());
                out.damaged.insert(id);
                declared
            }
        };
        out.total = out.total.saturating_add(size);
    }
    Ok(out)
}

/// The ids of all kept attachments (records that decode).
pub(crate) async fn kept_ids<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<HashSet<String>, CoreError> {
    Ok(read_index(store, None).await?.kept)
}

/// `m` as the UI sees it, with `kept` set from the ids in `kept`.
pub(crate) fn view_with(m: &Message, kept: &HashSet<String>) -> MessageView {
    let mut v = MessageView::from(m);
    for a in &mut v.attachments {
        a.kept = kept.contains(&attachment_id(&m.id, a.index));
    }
    v
}

/// `m` as the UI sees it, with `kept` looked up per attachment (one index
/// read each; for single messages, see [`kept_ids`] for many) and the
/// not-delivered member names ([`crate::receive::with_member_names`]).
pub(crate) async fn message_view<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    own_aci: Option<&str>,
    m: &Message,
) -> Result<MessageView, CoreError> {
    let mut v = MessageView::from(m);
    for a in v.attachments.iter_mut().take(MAX_ATTACHMENTS_PER_MESSAGE) {
        a.kept = store
            .get_with(NS_KEPT_INDEX, &attachment_id(&m.id, a.index), |_| Ok(()))
            .await?
            .is_some();
    }
    Ok(crate::receive::with_member_names(
        store,
        m,
        v,
        &mut crate::receive::MemberNames::for_account(own_aci),
    )
    .await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_is_versioned_and_roundtrips() {
        let r = KeptRecord::V1 {
            size: 3_000_000,
            chunks: 3,
            sha256: [7; 32],
            content_type: "image/png".into(),
        };
        let bytes = r.encode().unwrap();
        assert_eq!(bytes[0], 1, "V1 = postcard discriminant 1");
        assert_eq!(KeptRecord::decode(&bytes).unwrap(), r);
        let mut bad = bytes.clone();
        bad[0] = 2;
        assert!(KeptRecord::decode(&bad).is_err());
        let mut long = bytes;
        long.push(0);
        assert!(KeptRecord::decode(&long).is_err());
        assert!(KeptRecord::decode(&[]).is_err());
    }

    #[test]
    fn ids_and_chunks() {
        let id = attachment_id("aci-1.1700", 3);
        assert_eq!(id, "aci-1.1700.3");
        assert_eq!(parse_attachment_id(&id), Some(("aci-1.1700", 3)));
        assert_eq!(parse_attachment_id("nodot"), None);
        assert_eq!(parse_attachment_id("a.x"), None);
        assert_eq!(chunk_key(&id, 0), "aci-1.1700.3.0");
        assert_eq!(chunk_count(0, 10), 0);
        assert_eq!(chunk_count(10, 10), 1);
        assert_eq!(chunk_count(11, 10), 2);
        assert_eq!(chunk_count(3 * 1024 * 1024, KEPT_CHUNK_BYTES), 3);
    }
}
