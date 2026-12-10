// SPDX-License-Identifier: AGPL-3.0-only

//! The unfinished history import, `import/state` in the vault (decision O1).
//!
//! While an import is unfinished the vault keeps the transfer key
//! (`ephemeralBackupKey`, also in the account record) and the archive
//! locator `{cdn, key}`, so a reload re-downloads, re-verifies and continues
//! after `next_frame`. [`clear_state`] deletes both on completion, skip or a
//! terminal failure. The derived `MessageBackupKey` is never stored.
//!
//! `import/requested` marks that the user linked *with* history (written at
//! link time, before the account): only then does a transfer key in the
//! account mean "wait for the archive". A key without it (accounts linked
//! before this marker existed stored the key unconditionally) is stale and
//! is cleared without a wait.
//!
//! Layout: the version byte `1`, then postcard of the V1 fields (see
//! `model.rs`, "Record versions"); unknown versions are an error. The
//! marker ([`HistoryMarker`]) is versioned too: V1 is the single byte `1`
//! (written at link time); V2 is the byte `2` and the Signal server time
//! (ms, big-endian u64) at which the wait for the archive started, so a
//! restarted wait keeps its original deadline. A marker that is neither is
//! [`HistoryMarker::Corrupt`]: the caller clears it with the stale key
//! rather than failing every session. None of these functions commits:
//! callers make the writes durable.
//!
//! The locator `cdn_key` is wiped like the key (it names the archive on the
//! CDN). Accepted residual copies: the chat/TLS receive buffers of the
//! `transfer_archive` answer, serde_json's scratch while decoding it, and the
//! request path / HTTP request bytes of the CDN download (`cdn.rs`).

use serde::{Deserialize, Serialize};
use sha2_011::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;
use crate::client::{K_ACCOUNT, NS as NS_CLIENT, StoredAccount};
use crate::store::{EncryptedStore, KvBackend};

/// Namespace of the import record.
pub const NS_IMPORT: &str = "import";
/// Key of the import record.
pub const K_STATE: &str = "state";
/// Key of the "linked with history" marker.
pub const K_REQUESTED: &str = "requested";

const V1: u8 = 1;
/// `import/requested` V2: the wait's start (server time) follows.
const MARKER_V2: u8 = 2;

/// What an import has written and skipped so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCounters {
    pub conversations: u64,
    pub messages: u64,
    pub skipped_expired: u64,
    pub skipped_unsupported: u64,
    pub skipped_invalid: u64,
}

/// `import/state`, version 1. The key is wiped on drop.
///
/// `PartialEq` exists only in test builds: a derived comparison of the key
/// would not be constant time, and nothing outside the tests compares
/// states.
///
/// ```compile_fail
/// fn same(a: &signal_web_core::backup::state::ImportState) -> bool {
///     a == a
/// }
/// ```
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct ImportState {
    /// Record version (1).
    pub v: u8,
    pub ephemeral_backup_key: [u8; 32],
    pub cdn: u32,
    pub cdn_key: Zeroizing<String>,
    /// SHA-256 of `cdn_key`: names this archive without repeating the locator.
    pub archive_id: [u8; 32],
    /// The first frame not yet committed.
    pub next_frame: u64,
    pub counters: ImportCounters,
}

impl Drop for ImportState {
    fn drop(&mut self) {
        self.ephemeral_backup_key.zeroize();
    }
}

impl std::fmt::Debug for ImportState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportState")
            .field("v", &self.v)
            .field("ephemeral_backup_key", &"<redacted>")
            .field("cdn", &self.cdn)
            .field("next_frame", &self.next_frame)
            .field("counters", &self.counters)
            .finish_non_exhaustive()
    }
}

/// The V1 payload after the version byte (encoding side, borrowed).
#[derive(Serialize)]
struct V1Ref<'a> {
    ephemeral_backup_key: &'a [u8; 32],
    cdn: u32,
    cdn_key: &'a str,
    archive_id: &'a [u8; 32],
    next_frame: u64,
    counters: ImportCounters,
}

/// The V1 payload (decoding side); its key copy is wiped on drop.
#[derive(Deserialize)]
struct V1Owned {
    ephemeral_backup_key: [u8; 32],
    cdn: u32,
    cdn_key: String,
    archive_id: [u8; 32],
    next_frame: u64,
    counters: ImportCounters,
}

impl Drop for V1Owned {
    fn drop(&mut self) {
        self.ephemeral_backup_key.zeroize();
        self.cdn_key.zeroize();
    }
}

fn err(e: impl std::fmt::Display) -> CoreError {
    CoreError::Storage(format!("import state record: {e}"))
}

impl ImportState {
    /// A fresh state for the archive at `{cdn, cdn_key}`.
    pub fn new(ephemeral_backup_key: &[u8; 32], cdn: u32, cdn_key: Zeroizing<String>) -> Self {
        // sha2 0.11 with `zeroize`: the hash state over the locator is
        // wiped on drop.
        let archive_id = Sha256::digest(cdn_key.as_bytes()).into();
        Self {
            v: V1,
            ephemeral_backup_key: *ephemeral_backup_key,
            cdn,
            cdn_key,
            archive_id,
            next_frame: 0,
            counters: ImportCounters::default(),
        }
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let body = V1Ref {
            ephemeral_backup_key: &self.ephemeral_backup_key,
            cdn: self.cdn,
            cdn_key: &self.cdn_key,
            archive_id: &self.archive_id,
            next_frame: self.next_frame,
            counters: self.counters,
        };
        // Exact size: no reallocation leaves a stray copy of the key.
        let n = postcard::experimental::serialized_size(&body).map_err(err)?;
        let mut out = Zeroizing::new(vec![0u8; n + 1]);
        out[0] = V1;
        postcard::to_slice(&body, &mut out[1..]).map_err(err)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match bytes.split_first() {
            Some((&V1, rest)) => {
                let (mut b, tail): (V1Owned, _) = postcard::take_from_bytes(rest).map_err(err)?;
                if !tail.is_empty() {
                    return Err(err("trailing bytes"));
                }
                Ok(Self {
                    v: V1,
                    ephemeral_backup_key: b.ephemeral_backup_key,
                    cdn: b.cdn,
                    cdn_key: Zeroizing::new(std::mem::take(&mut b.cdn_key)),
                    archive_id: b.archive_id,
                    next_frame: b.next_frame,
                    counters: b.counters,
                })
            }
            Some((v, _)) => Err(err(format!("unknown record version {v}"))),
            None => Err(err("empty")),
        }
    }
}

/// Write `import/state` (not committed).
pub async fn save_state<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    state: &ImportState,
) -> Result<(), CoreError> {
    let bytes = state.encode()?;
    store.put_encoded(NS_IMPORT, K_STATE, &bytes).await
}

/// The unfinished import, if any.
pub async fn load_state<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Option<ImportState>, CoreError> {
    store
        .get_with(NS_IMPORT, K_STATE, ImportState::decode)
        .await
}

/// Record that the user linked with history (V1 marker; not committed).
pub async fn mark_requested<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<(), CoreError> {
    store.put_encoded(NS_IMPORT, K_REQUESTED, &[V1]).await
}

/// Record that the wait for the archive started at `server_ms` (Signal
/// server time): the V2 marker (not committed).
pub async fn mark_wait_started<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    server_ms: u64,
) -> Result<(), CoreError> {
    store
        .put_encoded(NS_IMPORT, K_REQUESTED, &encode_marker(server_ms))
        .await
}

/// `import/requested`, as read from the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryMarker {
    /// No marker: nobody asked for a transfer (or it ended).
    Absent,
    /// Linked with history. `wait_started_ms`: the Signal server time the
    /// wait for the archive started (V2), `None` before it started (V1).
    Requested { wait_started_ms: Option<u64> },
    /// Neither V1 nor V2 (unknown version or length): not a request.
    Corrupt,
}

fn encode_marker(wait_started_ms: u64) -> [u8; 9] {
    let mut out = [0u8; 9];
    out[0] = MARKER_V2;
    out[1..].copy_from_slice(&wait_started_ms.to_be_bytes());
    out
}

fn decode_marker(bytes: &[u8]) -> HistoryMarker {
    match bytes {
        [V1] => HistoryMarker::Requested {
            wait_started_ms: None,
        },
        [MARKER_V2, rest @ ..] => match <[u8; 8]>::try_from(rest) {
            Ok(ms) => HistoryMarker::Requested {
                wait_started_ms: Some(u64::from_be_bytes(ms)),
            },
            Err(_) => HistoryMarker::Corrupt,
        },
        _ => HistoryMarker::Corrupt,
    }
}

/// The history marker. A record the vault cannot read is an error; a
/// readable record with bad contents is [`HistoryMarker::Corrupt`].
pub async fn load_marker<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<HistoryMarker, CoreError> {
    let marker = store
        .get_with(NS_IMPORT, K_REQUESTED, |v| Ok(decode_marker(v)))
        .await?;
    Ok(marker.unwrap_or(HistoryMarker::Absent))
}

/// Whether the user linked with history (and the transfer is unfinished).
pub async fn is_requested<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<bool, CoreError> {
    Ok(matches!(
        load_marker(store).await?,
        HistoryMarker::Requested { .. }
    ))
}

/// Delete `import/state`, the history marker and the transfer key in the
/// account record (not committed). The in-memory copies loaded here are
/// wiped on drop.
pub async fn clear_state<B: KvBackend + Clone>(store: &EncryptedStore<B>) -> Result<(), CoreError> {
    store.delete(NS_IMPORT, K_STATE).await?;
    store.delete(NS_IMPORT, K_REQUESTED).await?;
    if let Some(mut account) = store.get::<StoredAccount>(NS_CLIENT, K_ACCOUNT).await?
        && account.ephemeral_backup_key.is_some()
    {
        // Zeroize on an Option wipes the key, then sets `None`.
        account.ephemeral_backup_key.zeroize();
        store.put(NS_CLIENT, K_ACCOUNT, &account).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_version_checks() {
        let mut s = ImportState::new(&[3; 32], 2, Zeroizing::new("abc".into()));
        s.next_frame = 7;
        s.counters.messages = 5;
        s.counters.skipped_invalid = 1;
        assert_eq!(s.archive_id, <[u8; 32]>::from(Sha256::digest(b"abc")));
        let bytes = s.encode().unwrap();
        assert_eq!(bytes[0], 1);
        assert_eq!(ImportState::decode(&bytes).unwrap(), s);

        let mut other = bytes.to_vec();
        other[0] = 2;
        assert!(ImportState::decode(&other).is_err());
        let mut long = bytes.to_vec();
        long.push(0);
        assert!(ImportState::decode(&long).is_err());
        assert!(ImportState::decode(&[]).is_err());
        assert!(ImportState::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn marker_versions_decode() {
        assert_eq!(
            decode_marker(&[1]),
            HistoryMarker::Requested {
                wait_started_ms: None
            }
        );
        let v2 = encode_marker(1_700_000_000_123);
        assert_eq!(v2[0], 2);
        assert_eq!(
            decode_marker(&v2),
            HistoryMarker::Requested {
                wait_started_ms: Some(1_700_000_000_123)
            }
        );
        for bad in [
            &[][..],
            &[0],
            &[3],
            &[1, 0],
            &v2[..8],
            &[&v2[..], &[0]].concat(),
        ] {
            assert_eq!(decode_marker(bad), HistoryMarker::Corrupt, "{bad:?}");
        }
    }

    #[test]
    fn debug_redacts_the_key_and_locator() {
        let s = ImportState::new(&[0xab; 32], 3, Zeroizing::new("secretlocator".into()));
        let d = format!("{s:?}");
        assert!(d.contains("redacted"));
        assert!(!d.contains("171") && !d.contains("secretlocator"), "{d}");
    }
}
