// SPDX-License-Identifier: AGPL-3.0-only

//! Contact and group pictures: a small picture store in the vault and a
//! rate-limited, in-view-first fetch queue.
//!
//! # Store
//!
//! - **Records.** [`PictureRecord`] `V1` in namespace [`NS_PICTURE`], key =
//!   the conversation id: the source tag (ruling P2), when it was fetched
//!   (Signal server time, seconds) and the decoded picture, or `None` for
//!   a cached "none" (no picture, a failed download, a blob that does not
//!   decrypt or is not a JPEG, PNG or WebP of at most
//!   [`MAX_PICTURE_BYTES`]). Decoded strictly: stored bytes that are not
//!   such a picture make the record undecodable (read as absent).
//! - **Source tags (P2).** A profile picture is tagged with the first 16
//!   bytes of SHA-256 over the profile key ([`profile_tag`]), a group
//!   picture with those over its avatar path ([`group_tag`]). A record
//!   whose tag differs from the conversation's current source is stale: its
//!   bytes are never served, so a new profile key or group avatar never
//!   shows the old picture. The tag lives only in the vault.
//! - **Index and eviction.** [`PictureIndex`] `V1` ([`NS_PICTURE_INDEX`])
//!   lists every record's id, fetch time and picture length, so the total
//!   is known without reading the pictures. Each write keeps the total at
//!   or under [`TOTAL_BYTES`] by evicting the oldest-fetched pictures
//!   first; "none" records cost 0 bytes and are evicted once older than
//!   [`REFETCH_SECS`]. An index that does not decode is rebuilt from the
//!   records.
//!
//! # Serving ([`lookup`])
//!
//! At most [`MAX_IDS`] ids per call. For each id with a source (a contact
//! with a profile key, a group with an avatar path) the stored bytes are
//! served if the record's tag matches; the id is queued for a fetch if its
//! record is missing, stale by tag, fetched more than [`MAX_AHEAD_SECS`]
//! after now, or at least [`REFETCH_SECS`] old by Signal server time (not
//! a group picture with bytes: its avatar path names it, so only a new
//! path makes it stale; unknown server time: queued, the worker decides).
//! While connected, the view set is looked at again every [`REVISIT_MS`]
//! (local clock) and when a source changes (a new profile key or group
//! avatar): its due ids replace the queue, so a transient failure is
//! retried and a stale picture refreshed without a new view, still under
//! the rate limits.
//!
//! No network call is made. A lookup made with queueing on (the renderer's
//! request) sets the view set to its ids and replaces the queue with the
//! ids to fetch, in order (the open chat first, then the list rows): ids
//! no longer in view leave the queue (P4). Each such lookup takes a view
//! ticket before it reads; one superseded meanwhile (a newer request, a
//! reset) changes neither view nor queue. A lookup with queueing off (the
//! worker answering `pictureUpdated`) only serves: view and queue stay.
//!
//! **Open group senders.** When the first id is a group and `open` is set
//! (a view request, or the view set looked at again), [`view_lookup`] also
//! queues the senders of its latest [`SENDER_MESSAGES`] stored messages,
//! after the view's ids: distinct ACIs, not our own, not already in the view, only
//! contacts with a profile key, at most [`MAX_SENDERS`], each by the same
//! freshness rule. This loads their profile names (and pictures, in the
//! same budget); they are not part of the view set.
//!
//! # Fetching ([`Worker`])
//!
//! One task works the queue front to back. Before each fetch it re-checks
//! the id with fresh server time (a record fetched meanwhile costs nothing)
//! and waits for the [`RateLimiter`]: at most one fetch per [`PACE_MS`]
//! and at most [`WINDOW_FETCHES`] fetches per [`WINDOW_MS`], profiles and
//! group downloads alike (a list of groups never bursts, and a group whose
//! download keeps failing in view cannot retry every second).
//!
//! - Profile: `GET /v1/profile/…` on the unauthenticated chat
//!   ([`crate::profile::fetch_profile`], anonymous only, P3), then the
//!   blob from cdn 0 and [`crate::profile::decrypt_profile_avatar`].
//! - Group: the blob from cdn 0 and
//!   [`crate::groups::state::decrypt_group_avatar`] with the group's secret
//!   params (from its stored master key). No group-state fetch.
//!
//! The network runs with no lock held. A result is written under the ACI
//! lock and then the persist lock, after checking that the session is
//! still alive and that the conversation's source still has the fetched
//! tag (else it is dropped), and committed (the commit gate) before the
//! ACI lock is released: the order keep → aci → gate → read-sync →
//! persist holds. [`Event::PictureUpdated`] is emitted only when the bytes
//! [`lookup`] would serve changed, or the stored bytes did (a picture kept
//! under an old source tag may still be on screen: a "none" under the new
//! tag removes it). Transient network failures (the
//! profile fetch or the CDN unreachable, 429) store nothing: the next view
//! queues the id again, still rate-limited.
//!
//! # Profile names
//!
//! The same anonymous profile fetch carries the contact's encrypted
//! `name` ([`crate::profile::decrypt_profile_name`]); it is saved in the
//! same step as the picture, under the same locks and checks, into the
//! contact record's `profile_given` / `profile_family`:
//! - a 200 answer without a `name` but with an avatar path clears both (the
//!   contact removed it); without either it keeps them (an unknown profile
//!   key version is answered so, signal-facts §2.8.1);
//! - a name that decrypts sets both (bounded, [`crate::names::bound`]);
//! - a 401/403/404, a network error, or a `name` that is malformed or does
//!   not decrypt leaves them as they are.
//!
//! The record is written only when they change, and then
//! [`Event::ConversationUpdated`] goes out for the contact's 1:1
//! conversation, if one exists or the contact is pinned (its placeholder,
//! signal-facts §7.8; a group's title does not depend on its
//! members' names). A transient download failure after a 200 answer still
//! saves the name; the picture stores nothing and is retried. The name
//! follows the picture's freshness (its record's 24 h and source tag).
//!
//! Queue and limiter live in memory only ([`Pictures`]); teardown resets
//! both and the session check drops results still in flight.
//!
//! No CDN path, key, tag or picture byte appears in an error, an event or
//! `Debug` output; errors are fixed strings.

use crate::CoreError;
use crate::cdn::Download;
use crate::chat::Clock;
use crate::client::Pulse;
use crate::expiry::ServerTime;
use crate::groups::state::decrypt_group_avatar;
use crate::model::{
    Event, Layout, V1, encode_tagged, exact, record_err, record_layout, unknown_version,
};
use crate::profile::{
    MAX_PICTURE_BYTES, NameField, ProfileAnswer, decrypt_profile_avatar, decrypt_profile_name,
    picture_kind,
};
use crate::receive::{
    Receiver, absent_if_undecodable, get_contact, get_conversation, get_group, list_messages,
    put_contact,
};
use crate::store::{EncryptedStore, KvBackend};
use async_trait::async_trait;
use futures::future::select;
use futures::pin_mut;
use libsignal_core::Aci;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2_011::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{HashSet, VecDeque};
use std::fmt;
use zeroize::Zeroizing;
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

/// Namespace of [`PictureRecord`]s (key = conversation id).
pub(crate) const NS_PICTURE: &str = "picture";
/// Namespace of the [`PictureIndex`] (one record, [`K_INDEX`]).
pub(crate) const NS_PICTURE_INDEX: &str = "picture-index";
pub(crate) const K_INDEX: &str = "index";
/// Most ids per [`lookup`] (the renderer's rows plus the open chat).
pub(crate) const MAX_IDS: usize = 50;
/// Longest conversation id accepted (real ones: 36 or 66 characters).
pub(crate) const MAX_ID_LEN: usize = 128;
/// Most bytes of pictures in the vault (20 MiB).
pub(crate) const TOTAL_BYTES: u64 = 20 * 1024 * 1024;
/// A picture (or a "none") is fetched again after this long (24 h).
pub(crate) const REFETCH_SECS: u64 = 86_400;
/// A record fetched more than this after now (server time went back, or a
/// damaged record) counts as stale (5 min).
pub(crate) const MAX_AHEAD_SECS: u64 = 300;
/// At most one fetch per this long (profiles and group downloads).
pub(crate) const PACE_MS: u64 = 1_000;
/// At most [`WINDOW_FETCHES`] fetches (profiles and group downloads) per
/// this long (10 min).
pub(crate) const WINDOW_MS: u64 = 10 * 60_000;
pub(crate) const WINDOW_FETCHES: usize = 30;
/// While unlocked and connected, the view set is looked at again this
/// often (local clock, not server time): ids whose last attempt failed
/// transiently or that became stale are queued again (10 min).
pub(crate) const REVISIT_MS: u64 = 10 * 60_000;
/// An open group's latest this many stored messages are looked at for
/// senders to queue ([`view_lookup`]).
pub(crate) const SENDER_MESSAGES: usize = 200;
/// Most senders of an open group queued after the view's ids.
pub(crate) const MAX_SENDERS: usize = 50;
const _: () = assert!(MAX_SENDERS <= MAX_IDS);
/// Most entries in the index (none records included).
const MAX_INDEX_ENTRIES: usize = 4096;

/// A record's source tag (P2).
pub(crate) type Tag = [u8; 16];

fn first16(digest: &[u8]) -> Tag {
    let mut t = [0u8; 16];
    t.copy_from_slice(&digest[..16]);
    t
}

/// The tag of a profile picture made with `key`.
pub(crate) fn profile_tag(key: &[u8; 32]) -> Tag {
    first16(&Sha256::digest(key))
}

/// The tag of a group picture downloaded from `path`.
pub(crate) fn group_tag(path: &str) -> Tag {
    first16(&Sha256::digest(path.as_bytes()))
}

fn too_many() -> CoreError {
    CoreError::Protocol("pictures: too many ids".into())
}

/// Whether `id` can be a conversation id: 1..=[`MAX_ID_LEN`] characters
/// of `[A-Za-z0-9:-]`.
fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_LEN).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b':' || b == b'-')
}

/// Whether `bytes` may be stored and shown: 1..=[`MAX_PICTURE_BYTES`] of a
/// JPEG, PNG or WebP by magic bytes.
fn is_picture(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.len() <= MAX_PICTURE_BYTES && picture_kind(bytes).is_some()
}

// ------------------------------------------------------------ record

/// A stored picture (`picture` namespace, `V1`); module docs. The bytes are
/// zeroized on drop; `Debug` shows neither tag nor bytes.
pub(crate) struct PictureRecord {
    pub(crate) source_tag: Tag,
    /// Signal server time (seconds) of the fetch.
    pub(crate) fetched_at_secs: u64,
    /// The picture; `None`: a cached "none".
    pub(crate) bytes: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for PictureRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PictureRecord")
            .field("source_tag", &"<redacted>")
            .field("fetched_at_secs", &self.fetched_at_secs)
            .field("bytes", &self.bytes.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// A byte slice serialized as postcard bytes (length, then the bytes).
pub(crate) struct BytesOut<'a>(pub(crate) &'a [u8]);

impl Serialize for BytesOut<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(self.0)
    }
}

/// Postcard bytes read straight into a wiped buffer.
struct BytesIn(Zeroizing<Vec<u8>>);

impl<'de> Deserialize<'de> for BytesIn {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = BytesIn;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<BytesIn, E> {
                Ok(BytesIn(Zeroizing::new(v.to_vec())))
            }
        }
        d.deserialize_bytes(V)
    }
}

/// `V1` layout (written). Field order = [`RecordIn`].
#[derive(Serialize)]
struct RecordOut<'a> {
    source_tag: &'a Tag,
    fetched_at_secs: u64,
    bytes: Option<BytesOut<'a>>,
}

/// `V1` layout (read).
#[derive(Deserialize)]
struct RecordIn {
    source_tag: Tag,
    fetched_at_secs: u64,
    bytes: Option<BytesIn>,
}

impl PictureRecord {
    const WHAT: &'static str = "picture";

    /// Stored length of the picture (0 for a "none").
    fn len(&self) -> u32 {
        // At most MAX_PICTURE_BYTES once encoded or decoded.
        self.bytes
            .as_ref()
            .map_or(0, |b| u32::try_from(b.len()).unwrap_or(u32::MAX))
    }

    /// `V1` as stored bytes. Bytes that are not a picture
    /// ([`is_picture`]) are refused.
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if self.bytes.as_ref().is_some_and(|b| !is_picture(b)) {
            return Err(CoreError::Storage("picture record: not a picture".into()));
        }
        encode_tagged(
            Self::WHAT,
            V1,
            &RecordOut {
                source_tag: &self.source_tag,
                fetched_at_secs: self.fetched_at_secs,
                bytes: self.bytes.as_deref().map(|b| BytesOut(b)),
            },
        )
    }

    /// Decode a stored record: `V1` only, all bytes used, and stored bytes
    /// that are a picture ([`is_picture`]); anything else is a
    /// [`CoreError::Decode`] that names nothing stored.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let r: RecordIn = match record_layout(bytes) {
            Layout::Version(V1) => exact(Self::WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(Self::WHAT, tag)),
            Layout::M1 => return Err(record_err(Self::WHAT, "not a versioned record")),
        };
        let bytes = r.bytes.map(|b| b.0);
        if bytes.as_ref().is_some_and(|b| !is_picture(b)) {
            return Err(record_err(Self::WHAT, "not a picture"));
        }
        Ok(Self {
            source_tag: r.source_tag,
            fetched_at_secs: r.fetched_at_secs,
            bytes,
        })
    }
}

/// What [`needs_fetch`] needs of a record: its tag, fetch time and whether
/// it holds a picture (no bytes copied).
pub(crate) struct RecordMeta {
    source_tag: Tag,
    fetched_at_secs: u64,
    has_bytes: bool,
}

impl PictureRecord {
    fn meta(&self) -> RecordMeta {
        RecordMeta {
            source_tag: self.source_tag,
            fetched_at_secs: self.fetched_at_secs,
            has_bytes: self.bytes.is_some(),
        }
    }
}

/// Stored picture bytes checked in place ([`is_picture`]), never copied.
struct PictureCheck;

impl<'de> Deserialize<'de> for PictureCheck {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = PictureCheck;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<PictureCheck, E> {
                if is_picture(v) {
                    Ok(PictureCheck)
                } else {
                    Err(E::custom("not a picture"))
                }
            }
        }
        d.deserialize_bytes(V)
    }
}

/// `V1` layout (read for [`RecordMeta`]). Field order = [`RecordIn`].
#[derive(Deserialize)]
struct MetaIn {
    source_tag: Tag,
    fetched_at_secs: u64,
    bytes: Option<PictureCheck>,
}

/// [`PictureRecord::decode`]'s checks, keeping only the [`RecordMeta`]:
/// the picture bytes are checked where they lie and not copied out.
fn decode_meta(bytes: &[u8]) -> Result<RecordMeta, CoreError> {
    const WHAT: &str = PictureRecord::WHAT;
    let r: MetaIn = match record_layout(bytes) {
        Layout::Version(V1) => exact(WHAT, &bytes[1..])?,
        Layout::Version(tag) => return Err(unknown_version(WHAT, tag)),
        Layout::M1 => return Err(record_err(WHAT, "not a versioned record")),
    };
    Ok(RecordMeta {
        source_tag: r.source_tag,
        fetched_at_secs: r.fetched_at_secs,
        has_bytes: r.bytes.is_some(),
    })
}

/// The [`RecordMeta`] of the stored record of `id`; one that does not
/// decode reads as absent (as in [`read_record`]).
async fn read_meta<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<RecordMeta>, CoreError> {
    absent_if_undecodable(store.get_with(NS_PICTURE, id, decode_meta).await)
}

/// The stored record of `id`; one that does not decode reads as absent.
pub(crate) async fn read_record<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<PictureRecord>, CoreError> {
    absent_if_undecodable(store.get_with(NS_PICTURE, id, PictureRecord::decode).await)
}

// ------------------------------------------------------------ index

struct IndexEntry {
    id: String,
    fetched_at_secs: u64,
    len: u32,
}

/// Every picture record's id, fetch time and length (`picture-index`,
/// `V1`). `Debug` shows counts only.
#[derive(Default)]
pub(crate) struct PictureIndex {
    entries: Vec<IndexEntry>,
}

impl fmt::Debug for PictureIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PictureIndex")
            .field("entries", &self.entries.len())
            .field("total", &self.total())
            .finish()
    }
}

impl PictureIndex {
    const WHAT: &'static str = "picture index";

    /// Bytes of all pictures.
    pub(crate) fn total(&self) -> u64 {
        self.entries.iter().map(|e| u64::from(e.len)).sum()
    }

    /// Set the entry of `id`.
    pub(crate) fn upsert(&mut self, id: &str, fetched_at_secs: u64, len: u32) {
        self.remove(id);
        self.entries.push(IndexEntry {
            id: id.to_owned(),
            fetched_at_secs,
            len,
        });
    }

    /// Drop the entry of `id`; whether there was one.
    fn remove(&mut self, id: &str) -> bool {
        let n = self.entries.len();
        self.entries.retain(|e| e.id != id);
        self.entries.len() != n
    }

    /// Drop what must go and return those ids: with `now_secs`, "none"
    /// entries at least [`REFETCH_SECS`] old or fetched more than
    /// [`MAX_AHEAD_SECS`] after it; then the oldest-fetched
    /// entries while the total is over [`TOTAL_BYTES`] or there are more
    /// than [`MAX_INDEX_ENTRIES`]. `keep` (the entry just written) stays.
    fn evict(&mut self, now_secs: Option<u64>, keep: Option<&str>) -> Vec<String> {
        let mut gone = Vec::new();
        let kept = |e: &IndexEntry| Some(e.id.as_str()) == keep;
        if let Some(now) = now_secs {
            self.entries.retain(|e| {
                let old = e.len == 0
                    && (e.fetched_at_secs.saturating_add(REFETCH_SECS) <= now
                        || e.fetched_at_secs > now.saturating_add(MAX_AHEAD_SECS));
                if old && !kept(e) {
                    gone.push(e.id.clone());
                    false
                } else {
                    true
                }
            });
        }
        while self.total() > TOTAL_BYTES || self.entries.len() > MAX_INDEX_ENTRIES {
            let Some(i) = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !kept(e))
                .min_by(|(_, a), (_, b)| {
                    (a.fetched_at_secs, &a.id).cmp(&(b.fetched_at_secs, &b.id))
                })
                .map(|(i, _)| i)
            else {
                break;
            };
            gone.push(self.entries.swap_remove(i).id);
        }
        gone
    }

    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let rows: Vec<(&str, u64, u32)> = self
            .entries
            .iter()
            .map(|e| (e.id.as_str(), e.fetched_at_secs, e.len))
            .collect();
        encode_tagged(Self::WHAT, V1, &rows)
    }

    /// `V1` only, all bytes used, at most [`MAX_INDEX_ENTRIES`] entries of
    /// distinct valid ids with lengths of at most [`MAX_PICTURE_BYTES`].
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let rows: Vec<(String, u64, u32)> = match record_layout(bytes) {
            Layout::Version(V1) => exact(Self::WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(Self::WHAT, tag)),
            Layout::M1 => return Err(record_err(Self::WHAT, "not a versioned record")),
        };
        if rows.len() > MAX_INDEX_ENTRIES {
            return Err(record_err(Self::WHAT, "too many entries"));
        }
        let mut seen = HashSet::with_capacity(rows.len());
        let mut entries = Vec::with_capacity(rows.len());
        for (id, fetched_at_secs, len) in rows {
            if !valid_id(&id) || len as usize > MAX_PICTURE_BYTES || !seen.insert(id.clone()) {
                return Err(record_err(Self::WHAT, "malformed entry"));
            }
            entries.push(IndexEntry {
                id,
                fetched_at_secs,
                len,
            });
        }
        Ok(Self { entries })
    }
}

/// The stored index: none yet is empty; one that does not decode is
/// rebuilt from the records (undecodable records are deleted). Callers
/// that write hold the persist lock.
pub(crate) async fn load_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<PictureIndex, CoreError> {
    match store
        .get_with(NS_PICTURE_INDEX, K_INDEX, PictureIndex::decode)
        .await
    {
        Ok(Some(i)) => Ok(i),
        Ok(None) => Ok(PictureIndex::default()),
        Err(CoreError::Decode(_)) => rebuild_index(store).await,
        Err(e) => Err(e),
    }
}

async fn rebuild_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<PictureIndex, CoreError> {
    let all = store
        .list_with(NS_PICTURE, |v| {
            Ok(PictureRecord::decode(v)
                .ok()
                .map(|r| (r.fetched_at_secs, r.len())))
        })
        .await?;
    let mut idx = PictureIndex::default();
    let mut gone = Vec::new();
    for (id, meta) in all {
        match meta {
            Some((at, len)) if valid_id(&id) => idx.upsert(&id, at, len),
            _ => gone.push(id),
        }
    }
    gone.extend(idx.evict(None, None));
    for id in gone {
        store.delete(NS_PICTURE, &id).await?;
    }
    Ok(idx)
}

/// Write `record` for `id` with its index entry, evicting (module docs) at
/// server time `now_secs`. Buffered: the caller holds the persist
/// lock and commits.
pub(crate) async fn store_record<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
    record: &PictureRecord,
    now_secs: u64,
) -> Result<(), CoreError> {
    if !valid_id(id) {
        return Err(CoreError::Storage("picture record: bad id".into()));
    }
    let bytes = record.encode()?;
    let mut idx = load_index(store).await?;
    idx.upsert(id, record.fetched_at_secs, record.len());
    let gone = idx.evict(Some(now_secs), Some(id));
    let index = idx.encode()?;
    // Order: a failure at any step leaves the index counting at least what
    // is stored, never a record outside it. Evicted records go first (the
    // old index still lists them), then the new index, then the record;
    // a failed record write removes the record it was replacing.
    for g in gone {
        store.delete(NS_PICTURE, &g).await?;
    }
    store.put_encoded(NS_PICTURE_INDEX, K_INDEX, &index).await?;
    if let Err(e) = store.put_encoded(NS_PICTURE, id, &bytes).await {
        let _ = store.delete(NS_PICTURE, id).await;
        return Err(e);
    }
    Ok(())
}

/// Delete the picture of `id` (a group whose avatar changed or went);
/// whether there was one. Buffered: the caller holds the persist lock and
/// commits.
pub(crate) async fn forget<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<bool, CoreError> {
    let mut idx = load_index(store).await?;
    let indexed = idx.remove(id);
    let existed = indexed || store.get_with(NS_PICTURE, id, |_| Ok(())).await?.is_some();
    if existed {
        store.delete(NS_PICTURE, id).await?;
        store
            .put_encoded(NS_PICTURE_INDEX, K_INDEX, &idx.encode()?)
            .await?;
    }
    Ok(existed)
}

// ------------------------------------------------------------ sources

/// Where a conversation's picture comes from. Keys and path are wiped on
/// drop; `Debug` names only the kind.
pub(crate) enum Source {
    Profile {
        aci: Aci,
        key: Zeroizing<[u8; 32]>,
    },
    Group {
        path: Zeroizing<String>,
        master_key: Zeroizing<[u8; 32]>,
    },
}

impl fmt::Debug for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Profile { .. } => "Source::Profile(<redacted>)",
            Self::Group { .. } => "Source::Group(<redacted>)",
        })
    }
}

impl Source {
    pub(crate) fn tag(&self) -> Tag {
        match self {
            Self::Profile { key, .. } => profile_tag(key),
            Self::Group { path, .. } => group_tag(path),
        }
    }

    fn is_profile(&self) -> bool {
        matches!(self, Self::Profile { .. })
    }
}

/// The picture source of conversation `id`: a contact (`id` = its ACI)
/// with a profile key, or a group (`g:…`) whose stored state has an avatar
/// path. Anything else (no key, no path, an unknown or undecodable
/// record) has none.
pub(crate) async fn source_of<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<Source>, CoreError> {
    if id.starts_with("g:") {
        let g = absent_if_undecodable(get_group(store, id).await)?;
        return Ok(g.and_then(|g| {
            let path = g.state.as_ref()?.avatar_path.clone()?;
            Some(Source::Group {
                path: Zeroizing::new(path),
                master_key: Zeroizing::new(g.master_key),
            })
        }));
    }
    let Some(aci) = Aci::parse_from_service_id_string(id) else {
        return Ok(None);
    };
    let c = absent_if_undecodable(get_contact(store, id).await)?;
    Ok(c.and_then(|c| {
        c.profile_key.as_ref().map(|k| Source::Profile {
            aci,
            key: Zeroizing::new(*k),
        })
    }))
}

/// Whether the picture of `source` must be fetched: no record, a record
/// made from another source, or, by server time `now_secs`:
/// - one fetched more than [`MAX_AHEAD_SECS`] after now;
/// - one at least [`REFETCH_SECS`] old, unless it is a group picture with
///   bytes (its avatar path names it: only a new path, a new tag, makes it
///   stale; a group "none" ages like any other).
///
/// Unknown server time: yes for records that age (the worker decides with
/// fresh time), no for a group picture with bytes.
fn needs_fetch(record: Option<&RecordMeta>, source: &Source, now_secs: Option<u64>) -> bool {
    let Some(r) = record.filter(|r| r.source_tag == source.tag()) else {
        return true;
    };
    let ages = source.is_profile() || !r.has_bytes;
    match now_secs {
        None => ages,
        Some(now) => {
            r.fetched_at_secs > now.saturating_add(MAX_AHEAD_SECS)
                || (ages && now >= r.fetched_at_secs.saturating_add(REFETCH_SECS))
        }
    }
}

/// A picture per id.
pub(crate) type Served = Vec<(String, Option<Zeroizing<Vec<u8>>>)>;

/// The stored pictures of `ids` (each id once, in order) and the ids to
/// queue, at server time `now_secs` (module docs, "Serving"). More than
/// [`MAX_IDS`] ids is an error; no network call.
pub(crate) async fn lookup<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    ids: &[String],
    now_secs: Option<u64>,
) -> Result<(Served, Vec<String>), CoreError> {
    if ids.len() > MAX_IDS {
        return Err(too_many());
    }
    let mut seen = HashSet::with_capacity(ids.len());
    let ids: Vec<&String> = ids.iter().filter(|id| seen.insert(id.as_str())).collect();
    // One round trip for every record that will be read.
    let mut keys = Vec::with_capacity(ids.len() * 2);
    for id in ids.iter().filter(|id| valid_id(id)) {
        keys.push((NS_PICTURE, id.as_str()));
        let ns = if id.starts_with("g:") {
            crate::receive::NS_GROUP
        } else {
            crate::receive::NS_CONTACT
        };
        keys.push((ns, id.as_str()));
    }
    // Best effort: the reads below fetch what is missing.
    let _ = store.prefetch(&keys).await;
    let mut out = Vec::with_capacity(ids.len());
    let mut queue = Vec::new();
    for id in ids {
        let source = if valid_id(id) {
            source_of(store, id).await?
        } else {
            None
        };
        let Some(source) = source else {
            out.push((id.clone(), None));
            continue;
        };
        let tag = source.tag();
        let record = read_record(store, id).await?;
        if needs_fetch(
            record.as_ref().map(PictureRecord::meta).as_ref(),
            &source,
            now_secs,
        ) {
            queue.push(id.clone());
        }
        let served = record
            .filter(|r| r.source_tag == tag)
            .and_then(|mut r| r.bytes.take());
        out.push((id.clone(), served));
    }
    Ok((out, queue))
}

/// The ids among `ids` (at most [`MAX_IDS`], each once, in order) whose
/// picture must be fetched, at server time `now_secs`: [`lookup`]'s rule,
/// without serving (no picture bytes are copied out).
pub(crate) async fn due_ids<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    ids: &[String],
    now_secs: Option<u64>,
) -> Result<Vec<String>, CoreError> {
    if ids.len() > MAX_IDS {
        return Err(too_many());
    }
    let mut seen = HashSet::with_capacity(ids.len());
    let ids: Vec<&String> = ids
        .iter()
        .filter(|id| valid_id(id) && seen.insert(id.as_str()))
        .collect();
    let mut keys = Vec::with_capacity(ids.len() * 2);
    for id in &ids {
        keys.push((NS_PICTURE, id.as_str()));
        let ns = if id.starts_with("g:") {
            crate::receive::NS_GROUP
        } else {
            crate::receive::NS_CONTACT
        };
        keys.push((ns, id.as_str()));
    }
    // Best effort: the reads below fetch what is missing.
    let _ = store.prefetch(&keys).await;
    let mut due = Vec::new();
    for id in ids {
        let Some(source) = source_of(store, id).await? else {
            continue;
        };
        let meta = read_meta(store, id).await?;
        if needs_fetch(meta.as_ref(), &source, now_secs) {
            due.push(id.clone());
        }
    }
    Ok(due)
}

/// [`lookup`] of a view request (`ids`: the open chat first if `open`,
/// then the list rows), with the senders of an open group queued after
/// the view's ids: when `open` and the first id is a group, its senders
/// ([`group_senders`], memoized in `state`) that are due ([`due_ids`])
/// are appended. They are served to nobody: the view stays `ids`; their
/// pictures share the 20 MiB budget. Collecting them is best effort (a
/// read failure queues none) and reads the vault only.
pub(crate) async fn view_lookup<B: KvBackend + Clone>(
    state: &Pictures,
    store: &EncryptedStore<B>,
    ids: &[String],
    open: bool,
    now_secs: Option<u64>,
    me: &Aci,
) -> Result<(Served, Vec<String>), CoreError> {
    let (served, mut due) = lookup(store, ids, now_secs).await?;
    let gid = ids
        .first()
        .filter(|g| open && g.starts_with("g:") && valid_id(g));
    let Some(gid) = gid else {
        return Ok((served, due));
    };
    let senders = group_senders(state, store, gid, ids, me)
        .await
        .unwrap_or_default();
    if !senders.is_empty()
        && let Ok(extra) = due_ids(store, &senders, now_secs).await
    {
        due.extend(extra);
    }
    Ok((served, due))
}

/// The distinct senders (ACIs; their 1:1 conversation ids) of the latest
/// [`SENDER_MESSAGES`] stored messages of group `gid`, newest first:
/// not `me`, not in `exclude`, only contacts with a profile key, at most
/// [`MAX_SENDERS`]. The candidates (before the key filter) are memoized
/// in `state` by (`gid`, the conversation's `last_ts`), only when the
/// newest listed message has `ts >= last_ts` (else the listing may be
/// incomplete and is only used). The messages are listed again when
/// `last_ts` changes or the snapshot was incomplete; senders of expired
/// or deleted messages stay in the memo until `last_ts` moves. No
/// conversation: none.
pub(crate) async fn group_senders<B: KvBackend + Clone>(
    state: &Pictures,
    store: &EncryptedStore<B>,
    gid: &str,
    exclude: &[String],
    me: &Aci,
) -> Result<Vec<String>, CoreError> {
    let epoch = state.epoch.get();
    let Some(conv) = get_conversation(store, gid).await? else {
        return Ok(Vec::new());
    };
    let all = match state.memo_get(gid, conv.last_ts) {
        Some(all) => all,
        None => {
            let (all, newest) = sender_candidates(store, gid).await?;
            // A conversation is written before its message: a listing
            // older than `last_ts` may be incomplete, so it is only used.
            if newest.is_some_and(|ts| ts >= conv.last_ts) {
                state.memo_put(epoch, gid, conv.last_ts, all.clone());
            }
            all
        }
    };
    let me = me.service_id_string();
    let candidates: Vec<&String> = all
        .iter()
        .filter(|c| **c != me && !exclude.contains(c))
        .collect();
    let keys: Vec<(&str, &str)> = candidates
        .iter()
        .map(|c| (crate::receive::NS_CONTACT, c.as_str()))
        .collect();
    // Best effort: the reads below fetch what is missing.
    let _ = store.prefetch(&keys).await;
    let mut out = Vec::new();
    for c in candidates {
        if out.len() >= MAX_SENDERS {
            break;
        }
        let contact = absent_if_undecodable(get_contact(store, c).await)?;
        if contact.is_some_and(|k| k.profile_key.is_some()) {
            out.push(c.clone());
        }
    }
    Ok(out)
}

/// The distinct ACI senders of the latest [`SENDER_MESSAGES`] stored
/// messages of `gid`, newest first (a PNI has no profile: skipped), and
/// the `ts` of the newest listed message (none: no messages).
async fn sender_candidates<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    gid: &str,
) -> Result<(Vec<String>, Option<u64>), CoreError> {
    let mut msgs: Vec<(u64, String, String)> = list_messages(store, gid)
        .await?
        .into_iter()
        .map(|m| (m.ts, m.id.clone(), m.sender.clone()))
        .collect();
    msgs.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    msgs.truncate(SENDER_MESSAGES);
    let newest = msgs.first().map(|m| m.0);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (_, _, sender) in msgs {
        if Aci::parse_from_service_id_string(&sender).is_some()
            && valid_id(&sender)
            && seen.insert(sender.clone())
        {
            out.push(sender);
        }
    }
    Ok((out, newest))
}

// ------------------------------------------------------------ queue

/// The fetch rate limits (module docs), by the local clock (ms): every
/// fetch, profile or group download, is paced and counted in the window. A
/// stamp later than now (the clock went back) counts as now.
#[derive(Default)]
pub(crate) struct RateLimiter {
    last_ms: Option<u64>,
    window_ms: VecDeque<u64>,
}

impl RateLimiter {
    /// How long until a fetch may start.
    pub(crate) fn wait_ms(&mut self, now: u64) -> u64 {
        if let Some(last) = self.last_ms.as_mut() {
            *last = (*last).min(now);
        }
        for t in self.window_ms.iter_mut() {
            *t = (*t).min(now);
        }
        while self
            .window_ms
            .front()
            .is_some_and(|&t| t.saturating_add(WINDOW_MS) <= now)
        {
            self.window_ms.pop_front();
        }
        let mut wait = self
            .last_ms
            .map_or(0, |last| last.saturating_add(PACE_MS).saturating_sub(now));
        if self.window_ms.len() >= WINDOW_FETCHES
            && let Some(&oldest) = self.window_ms.front()
        {
            wait = wait.max(oldest.saturating_add(WINDOW_MS).saturating_sub(now));
        }
        wait
    }

    /// A fetch starts now.
    pub(crate) fn take(&mut self, now: u64) {
        self.last_ms = Some(now);
        self.window_ms.push_back(now);
    }
}

/// The fetch queue, the view set and the rate limiter of a session
/// (memory only).
#[derive(Default)]
pub(crate) struct Pictures {
    queue: RefCell<VecDeque<String>>,
    /// The ids of the last lookup made with queueing on (the renderer's
    /// view: the open chat, then the list rows), each once, in order.
    view: RefCell<Vec<String>>,
    /// Whether the view's first id is the open chat (the renderer's
    /// `open`): only then are an open group's senders queued.
    view_open: Cell<bool>,
    /// The sender candidates of one group ([`group_senders`]): (group id,
    /// its conversation's `last_ts`, the ACIs). Cleared by [`Self::reset`].
    senders_memo: RefCell<Option<(String, u64, Vec<String>)>>,
    /// Bumped by [`Self::reset`]: a memo read in an earlier session is not
    /// kept.
    epoch: Cell<u64>,
    /// The latest view ticket ([`Self::next_view_seq`]): only the lookup
    /// holding it may set the view, so an older request finishing last
    /// never undoes a newer one. Bumped by [`Self::reset`] too.
    view_seq: Cell<u64>,
    limiter: RefCell<RateLimiter>,
    /// Bumped when the queue changes.
    wake: Pulse,
    /// Bumped when the view set should be looked at again now (a source
    /// changed: a new profile key, a new group avatar).
    revisit: Pulse,
}

impl Pictures {
    /// The ids to fetch, in order, replacing the queue (P4).
    pub(crate) fn set_queue(&self, ids: Vec<String>) {
        let ids = VecDeque::from(ids);
        if *self.queue.borrow() != ids {
            *self.queue.borrow_mut() = ids;
            self.wake.bump();
        }
    }

    /// A ticket for a view lookup, taken before it reads; it supersedes
    /// every earlier one.
    pub(crate) fn next_view_seq(&self) -> u64 {
        let n = self.view_seq.get().wrapping_add(1);
        self.view_seq.set(n);
        n
    }

    /// The current view ticket (taken by nobody new): for a look at the
    /// view that must not overtake a newer request ([`Self::requeue_view`]).
    pub(crate) fn view_seq(&self) -> u64 {
        self.view_seq.get()
    }

    /// [`Self::set_view`] if `ticket` is still the latest; whether it was.
    pub(crate) fn set_view_if(
        &self,
        ticket: u64,
        ids: &[String],
        open: bool,
        queue: Vec<String>,
    ) -> bool {
        if self.view_seq.get() != ticket {
            return false;
        }
        self.view_open.set(open && !ids.is_empty());
        self.set_view(ids, queue);
        true
    }

    /// Whether the view's first id is the open chat ([`Self::set_view_if`]).
    pub(crate) fn view_open(&self) -> bool {
        self.view_open.get()
    }

    /// The open chat's id, if the view's first id is the open chat and a
    /// group (`g:`).
    fn open_group(&self) -> Option<String> {
        if !self.view_open.get() {
            return None;
        }
        self.view
            .borrow()
            .first()
            .filter(|id| id.starts_with("g:"))
            .cloned()
    }

    /// Whether `id` is in the view set.
    fn in_view(&self, id: &str) -> bool {
        self.view.borrow().iter().any(|v| v == id)
    }

    fn memo_get(&self, gid: &str, last_ts: u64) -> Option<Vec<String>> {
        match &*self.senders_memo.borrow() {
            Some((g, t, all)) if g == gid && *t == last_ts => Some(all.clone()),
            _ => None,
        }
    }

    /// Whether `id` may be a sender of group `gid`: it is among the memoized
    /// candidates of `gid`, or there is no memo for `gid` (then yes: the
    /// refresh is not skipped for want of knowing).
    fn may_be_sender(&self, gid: &str, id: &str) -> bool {
        match &*self.senders_memo.borrow() {
            Some((g, _, all)) if g == gid => all.iter().any(|s| s == id),
            _ => true,
        }
    }

    /// Remember `all` for (`gid`, `last_ts`) unless a reset came since
    /// `epoch`.
    fn memo_put(&self, epoch: u64, gid: &str, last_ts: u64, all: Vec<String>) {
        if self.epoch.get() == epoch {
            *self.senders_memo.borrow_mut() = Some((gid.to_owned(), last_ts, all));
        }
    }

    /// Remember `ids` as the view set and queue `queue` (their missing and
    /// stale ids, in order), replacing both (P4).
    fn set_view(&self, ids: &[String], queue: Vec<String>) {
        let mut seen = HashSet::with_capacity(ids.len());
        *self.view.borrow_mut() = ids
            .iter()
            .filter(|id| seen.insert(id.as_str()))
            .cloned()
            .collect();
        self.set_queue(queue);
    }

    /// The view set ([`Self::set_view`]).
    pub(crate) fn view(&self) -> Vec<String> {
        self.view.borrow().clone()
    }

    /// Ask for the view set to be looked at again now ([`Self::revisits`]).
    pub(crate) fn revisit(&self) {
        self.revisit.bump();
    }

    /// Ready after [`REVISIT_MS`] by `clock`, or at once after a
    /// [`Self::revisit`] once `seen` (from [`Self::revisit_count`]).
    pub(crate) async fn revisits<C: Clock>(&self, clock: &C, seen: u64) {
        let sleep = clock.sleep_ms(REVISIT_MS);
        let woken = self.revisit.after(seen);
        pin_mut!(sleep, woken);
        select(sleep, woken).await;
    }

    pub(crate) fn revisit_count(&self) -> u64 {
        self.revisit.count()
    }

    /// Replace the queue with `due` (the result of looking at the view
    /// again, begun at view ticket `seq`) if no view request or reset came
    /// since and the view set is still `view`: a newer view wins.
    pub(crate) fn requeue_view(&self, seq: u64, view: &[String], due: Vec<String>) {
        if self.view_seq.get() == seq && *self.view.borrow() == view {
            self.set_queue(due);
        }
    }

    /// Empty the queue and the view set and forget the rate limits
    /// (teardown).
    pub(crate) fn reset(&self) {
        self.queue.borrow_mut().clear();
        self.view.borrow_mut().clear();
        self.view_open.set(false);
        *self.senders_memo.borrow_mut() = None;
        self.epoch.set(self.epoch.get().wrapping_add(1));
        self.view_seq.set(self.view_seq.get().wrapping_add(1));
        *self.limiter.borrow_mut() = RateLimiter::default();
        self.wake.bump();
    }

    #[cfg(test)]
    pub(crate) fn queued(&self) -> Vec<String> {
        self.queue.borrow().iter().cloned().collect()
    }

    fn front(&self) -> Option<String> {
        self.queue.borrow().front().cloned()
    }

    /// Pop the front if it is `id`.
    fn pop_front_if(&self, id: &str) -> bool {
        let mut q = self.queue.borrow_mut();
        if q.front().is_some_and(|f| f == id) {
            q.pop_front();
            true
        } else {
            false
        }
    }
}

/// The network side of a fetch.
#[async_trait(?Send)]
pub(crate) trait PictureNet {
    /// The profile of contact `aci` with profile key `key`
    /// ([`crate::profile::fetch_profile`]).
    async fn profile(&self, aci: &Aci, key: &[u8; 32]) -> Result<Option<ProfileAnswer>, CoreError>;

    /// The blob at avatar `path` on cdn 0, capped at
    /// [`crate::profile::MAX_PICTURE_BLOB`] ([`crate::cdn::download_cdn0`]).
    async fn download(&self, path: &str) -> Result<Download, CoreError>;
}

/// What a fetch found: `None` = a transient failure (nothing stored),
/// `Some(None)` = a "none", `Some(Some(bytes))` = a picture.
type Fetched = Option<Option<Zeroizing<Vec<u8>>>>;

/// What a profile fetch says about the contact's profile name. `Debug`
/// shows only the kind.
enum NameUpdate {
    /// No answer, a 401/403/404, or a `name` that is malformed or does not
    /// decrypt: the stored name stays.
    Keep,
    /// A 200 answer without a `name` but with an avatar path: the contact
    /// removed it.
    Clear,
    /// The decrypted, bounded given and family name.
    Set(Zeroizing<String>, Option<Zeroizing<String>>),
}

impl fmt::Debug for NameUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Keep => "NameUpdate::Keep",
            Self::Clear => "NameUpdate::Clear",
            Self::Set(..) => "NameUpdate::Set(<redacted>)",
        })
    }
}

impl NameUpdate {
    /// The update a 200 answer's `name` field asks for, under `key`. An
    /// absent name clears only if the same answer has an avatar path
    /// (`has_avatar`): name and avatar both null is also what an unknown
    /// profile key version gets (signal-facts §2.8.1), so it keeps.
    fn of(name: &NameField, has_avatar: bool, key: &[u8; 32]) -> Self {
        match name {
            NameField::Absent if has_avatar => Self::Clear,
            NameField::Absent => Self::Keep,
            NameField::Invalid => Self::Keep,
            NameField::Cipher(blob) => match decrypt_profile_name(blob, key) {
                Ok((given, family)) => Self::Set(Zeroizing::new(given), family.map(Zeroizing::new)),
                Err(_) => Self::Keep,
            },
        }
    }

    /// The `(profile_given, profile_family)` this update leads to, or
    /// `None` to leave them (borrowed: copied only when written).
    fn target(&self) -> Option<(Option<&str>, Option<&str>)> {
        match self {
            Self::Keep => None,
            Self::Clear => Some((None, None)),
            Self::Set(g, f) => Some((Some(g.as_str()), f.as_ref().map(|f| f.as_str()))),
        }
    }
}

/// The queue's task (module docs, "Fetching"). [`Self::run`] never ends:
/// the caller races it against the end of the connection or session.
pub(crate) struct Worker<'a, B: KvBackend + Clone, C: Clock> {
    pub(crate) state: &'a Pictures,
    pub(crate) store: &'a EncryptedStore<B>,
    pub(crate) receiver: &'a Receiver<B>,
    pub(crate) net: &'a dyn PictureNet,
    pub(crate) clock: &'a C,
    pub(crate) server: &'a ServerTime,
    /// The session is still the one this worker belongs to.
    pub(crate) alive: &'a dyn Fn() -> bool,
    pub(crate) emit: &'a dyn Fn(&Event),
}

impl<B: KvBackend + Clone, C: Clock> Worker<'_, B, C> {
    pub(crate) async fn run(&self) {
        loop {
            let seen = self.state.wake.count();
            let Some(id) = self.state.front() else {
                self.state.wake.after(seen).await;
                continue;
            };
            let now_secs = self.server.wait_now_ms(self.clock).await / 1000;
            let source = match self.due(&id, now_secs).await {
                Ok(Some(s)) => s,
                // Fresh, no source, or unreadable: nothing to fetch.
                _ => {
                    self.state.pop_front_if(&id);
                    continue;
                }
            };
            let wait = self.state.limiter.borrow_mut().wait_ms(self.clock.now_ms());
            if wait > 0 {
                // A new view may put another id first meanwhile.
                let sleep = self.clock.sleep_ms(wait);
                let woken = self.state.wake.after(seen);
                pin_mut!(sleep, woken);
                select(sleep, woken).await;
                continue;
            }
            if !self.state.pop_front_if(&id) {
                continue; // the view changed during the reads
            }
            self.state.limiter.borrow_mut().take(self.clock.now_ms());
            let seq = self.state.view_seq();
            let (found, name) = self.fetch(&source).await;
            if found.is_none() && matches!(name, NameUpdate::Keep) {
                continue; // transient: nothing to store
            }
            self.save(&id, &source.tag(), found, name, now_secs, seq)
                .await;
        }
    }

    /// The source of `id` if its picture must be fetched now.
    async fn due(&self, id: &str, now_secs: u64) -> Result<Option<Source>, CoreError> {
        let Some(source) = source_of(self.store, id).await? else {
            return Ok(None);
        };
        let record = read_meta(self.store, id).await?;
        Ok(needs_fetch(record.as_ref(), &source, Some(now_secs)).then_some(source))
    }

    /// Fetch, download and decrypt (no lock held): the picture and, for a
    /// profile, its name. A name comes only from a 200 answer; a transient
    /// download failure after it still carries the name.
    async fn fetch(&self, source: &Source) -> (Fetched, NameUpdate) {
        match source {
            Source::Profile { aci, key } => {
                let answer = match self.net.profile(aci, key).await {
                    Ok(Some(a)) => a,
                    Ok(None) => return (Some(None), NameUpdate::Keep),
                    Err(CoreError::Network(_)) => return (None, NameUpdate::Keep),
                    Err(_) => return (Some(None), NameUpdate::Keep),
                };
                let ProfileAnswer { avatar, name } = answer;
                let name = NameUpdate::of(&name, avatar.is_some(), key);
                let Some(path) = avatar else {
                    return (Some(None), name);
                };
                let plain = match self.download(&path).await {
                    None => return (None, name),
                    Some(None) => return (Some(None), name),
                    Some(Some(blob)) => decrypt_profile_avatar(&blob, key).ok(),
                };
                (Some(plain.filter(|p| is_picture(p))), name)
            }
            Source::Group { path, master_key } => {
                (self.fetch_group(path, master_key).await, NameUpdate::Keep)
            }
        }
    }

    /// Download and decrypt a group picture (no lock held).
    async fn fetch_group(&self, path: &str, master_key: &[u8; 32]) -> Fetched {
        let Some(blob) = self.download(path).await? else {
            return Some(None);
        };
        let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*master_key));
        Some(decrypt_group_avatar(&blob, &secret).filter(|p| is_picture(p)))
    }

    /// The blob at `path`, in [`Fetched`]'s terms.
    async fn download(&self, path: &str) -> Fetched {
        match self.net.download(path).await {
            Ok(Download::Ok(blob)) => Some(Some(Zeroizing::new(blob))),
            Ok(Download::Gone | Download::TooLarge) => Some(None),
            Err(CoreError::Network(_)) => None,
            Err(_) => Some(None),
        }
    }

    /// Store `found` (if not transient) and `name` for `id` if the session
    /// is alive and the source still has `tag` (module docs for the
    /// locks); emit `PictureUpdated` if what is served changed and
    /// `ConversationUpdated` (the contact's 1:1 chat, if any) if the
    /// stored profile name did. `fallback_secs`: server time when the
    /// fetch started, used if no fresh time is known now. `seq`: the view
    /// ticket before the fetch; a newer one means a lookup may have read
    /// the old picture and not set its view yet, so the change is
    /// reported even if `id` is not in the view now.
    async fn save(
        &self,
        id: &str,
        tag: &Tag,
        found: Fetched,
        name: NameUpdate,
        fallback_secs: u64,
        seq: u64,
    ) {
        let now_secs = self
            .server
            .fresh_now_ms(self.clock.now_ms())
            .map_or(fallback_secs, |t| t / 1000);
        let _aci = self.receiver.aci_lock().lock().await;
        let (changed, named) = {
            let _p = self.receiver.persist_lock().lock().await;
            if !(self.alive)() || self.receiver.is_wiped() {
                return;
            }
            match source_of(self.store, id).await {
                Ok(Some(s)) if s.tag() == *tag => {}
                _ => return,
            }
            // The picture first: a failure there stores nothing (the name
            // is not left buffered without its commit and event).
            let changed = match found {
                Some(found) => match self.save_picture(id, tag, found, now_secs).await {
                    Some(c) => c,
                    None => return,
                },
                None => false,
            };
            // A failed name write (nothing buffered) leaves the stored name.
            let named = self.save_name(id, &name).await.unwrap_or(None);
            (changed, named)
        };
        if self.receiver.commit().await.is_err() {
            return;
        }
        drop(_aci);
        if let Some(shown_changed) = named {
            self.report_name(id, shown_changed).await;
        }
        // Only a picture the renderer shows is reported; an open group's
        // senders are stored silently. A lookup that began during the
        // fetch may not have set its view yet: report for it too.
        if changed && (self.alive)() && (self.state.in_view(id) || self.state.view_seq() != seq) {
            (self.emit)(&Event::PictureUpdated {
                conv_id: id.to_owned(),
            });
        }
    }

    /// Write the picture `found` for `id` under `tag` (buffered; the
    /// caller holds the ACI and persist locks and commits); whether what
    /// is served or stored changed, or `None` if nothing was written.
    async fn save_picture(
        &self,
        id: &str,
        tag: &Tag,
        found: Option<Zeroizing<Vec<u8>>>,
        now_secs: u64,
    ) -> Option<bool> {
        // Whatever tag the old record had: a picture stored under an
        // old key may still be on screen (I2), so its removal is a
        // change too, as is a new value of what is served.
        let (before_served, before_stored) = match read_record(self.store, id).await {
            Ok(r) => {
                let same_tag = r.as_ref().is_some_and(|r| r.source_tag == *tag);
                let bytes = r.and_then(|mut r| r.bytes.take());
                (if same_tag { bytes.clone() } else { None }, bytes)
            }
            Err(_) => return None,
        };
        let record = PictureRecord {
            source_tag: *tag,
            fetched_at_secs: now_secs,
            bytes: found,
        };
        if !(self.alive)() {
            return None;
        }
        store_record(self.store, id, &record, now_secs).await.ok()?;
        let after = record.bytes.as_deref().map(Vec::as_slice);
        Some(
            before_served.as_deref().map(Vec::as_slice) != after
                || before_stored.as_deref().map(Vec::as_slice) != after,
        )
    }

    /// Write `name` into the contact record of `id` if it changes
    /// `profile_given` / `profile_family` (buffered; the caller holds the
    /// ACI and persist locks and commits). `Some(shown)` if it did, with
    /// whether the member's displayed name ([`names::member_name`]) differs
    /// before and after (a nickname or system name can hide the profile
    /// name); `None` if nothing was written. No record (it went
    /// meanwhile): nothing.
    async fn save_name(&self, id: &str, name: &NameUpdate) -> Result<Option<bool>, CoreError> {
        let Some((given, family)) = name.target() else {
            return Ok(None);
        };
        let Some(mut c) = get_contact(self.store, id).await? else {
            return Ok(None);
        };
        if c.profile_given.as_deref() == given && c.profile_family.as_deref() == family {
            return Ok(None);
        }
        if !(self.alive)() {
            return Ok(None);
        }
        let before = crate::names::member_name(Some(&c));
        // Plain copies only here, as every contact record holds its names.
        c.profile_given = given.map(str::to_owned);
        c.profile_family = family.map(str::to_owned);
        let shown = crate::names::member_name(Some(&c)) != before;
        put_contact(self.store, id, &c).await?;
        Ok(Some(shown))
    }

    /// Report a committed name change of `id`, under the persist lock
    /// (taken after the commit, never across it), so another update lands
    /// before the reads or after the emits. First `ConversationUpdated` for
    /// the 1:1 conversation of `id`, if one exists or `id` is pinned (its
    /// placeholder, signal-facts §7.8), titled from the committed name (a
    /// record that cannot be read: no event, never a fallback title; group
    /// titles do not depend on member names). Then,
    /// if the open chat is a group, the displayed name of `id` changed
    /// (`shown_changed`) and `id` may be a sender there
    /// ([`Pictures::may_be_sender`]), `SenderNamesChanged` for it, whether
    /// or not `id` has a 1:1 chat.
    async fn report_name(&self, id: &str, shown_changed: bool) {
        let _p = self.receiver.persist_lock().lock().await;
        if !(self.alive)() || self.receiver.is_wiped() {
            return;
        }
        let conversation =
            crate::receive::titled_or_placeholder(self.store, &self.receiver.our_aci_str(), id)
                .await
                .ok()
                .flatten();
        if let Some(conversation) = conversation {
            (self.emit)(&Event::ConversationUpdated { conversation });
        }
        if shown_changed
            && let Some(gid) = self.state.open_group()
            && self.state.may_be_sender(&gid, id)
        {
            (self.emit)(&Event::SenderNamesChanged { conv_id: gid });
        }
    }
}

#[cfg(test)]
mod tests;
