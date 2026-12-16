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
//! Layout: the version byte, then postcard of that version's fields (see
//! `model.rs`, "Record versions"); unknown versions are an error. V3 (written
//! now) is V2 plus the [`HistoryWindow`], the cutoff and the
//! `skipped_out_of_window` counter; V2 is V1 plus `records_written`; a V1
//! record decodes with `records_written = next_frame > 0` (exact: V1
//! committed state only after a batch of records). V1 and V2 records were
//! written before the window existed and decode as
//! [`HistoryWindow::Everything`] (what the user chose then).
//!
//! The marker ([`HistoryMarker`]) is versioned too: V1 is the single byte
//! `1` (written at link time); V2 is the byte `2` and the Signal server time
//! (ms, big-endian u64) at which the wait for the archive started, so a
//! restarted wait keeps its original deadline; V3 is the byte `3`, the
//! window (days, big-endian u32, 0 = everything) and, once the wait
//! started, its start as in V2 (5 or 13 bytes). V1 and V2 read as
//! [`HistoryWindow::Everything`]. A marker that is none of these is
//! [`HistoryMarker::Corrupt`]: the caller clears it with the stale key
//! rather than failing every session. None of these functions commits:
//! callers make the writes durable.
//!
//! # Window and cutoff
//!
//! The window travels from `start_linking` in the marker into the state
//! ([`ImportState::new`]). The cutoff (`server time − window`) is fixed
//! once, from fresh Signal server time, when the import starts
//! ([`ImportState::begin`]; never the browser clock), and stored with the
//! state, so a resumed import uses the same cutoff and never recomputes it
//! from a later server time.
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
/// `import/state` V2: V1 plus `records_written`.
const V2: u8 = 2;
/// `import/state` V3: V2 plus window, cutoff and `skipped_out_of_window`.
const V3: u8 = 3;
/// `import/requested` V2: the wait's start (server time) follows.
const MARKER_V2: u8 = 2;
/// `import/requested` V3: the window, then (once started) the wait's start.
const MARKER_V3: u8 = 3;

/// One day in ms.
pub const DAY_MS: u64 = 86_400_000;

/// How much history the user asked for (link screen presets).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryWindow {
    /// The whole archive (also every import requested before the window
    /// existed).
    Everything,
    /// Chat items sent in the last `n` days (one of [`Self::PRESET_DAYS`]).
    Days(u32),
}

/// The error of every window check ([`HistoryWindow::from_days`],
/// [`HistoryWindow::days_from_js`]): fixed text, no input echoed.
const WINDOW_ERROR: &str = "history window must be 7, 45 or 365 days";

fn window_error() -> CoreError {
    CoreError::Protocol(WINDOW_ERROR.into())
}

/// The JS `windowDays` argument as the wasm boundary sees it, without
/// coercion: `null`/`undefined`, a JS number (`typeof` "number", NaN
/// included), or any other value (a string such as `"45"`, a boolean, an
/// object), which is rejected.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum JsWindowDays {
    Absent,
    Number(f64),
    Other,
}

impl HistoryWindow {
    /// The only windows offered (and accepted): 7 days, 45 days, 1 year.
    pub const PRESET_DAYS: [u32; 3] = [7, 45, 365];

    /// `None` = everything; else one of [`Self::PRESET_DAYS`] (anything
    /// else is an error).
    pub fn from_days(days: Option<u32>) -> Result<Self, CoreError> {
        match days {
            None => Ok(Self::Everything),
            Some(d) if Self::PRESET_DAYS.contains(&d) => Ok(Self::Days(d)),
            Some(_) => Err(window_error()),
        }
    }

    /// The JS `windowDays` argument (a number, or null/undefined for
    /// everything) as days: a number exactly 7, 45 or 365, else an error
    /// (no rounding: 45.5, NaN, infinities, negatives are rejected; so is
    /// anything that is not a JS number, such as the string `"45"`).
    pub fn days_from_js(arg: JsWindowDays) -> Result<Option<u32>, CoreError> {
        let d = match arg {
            JsWindowDays::Absent => return Ok(None),
            JsWindowDays::Number(d) => d,
            JsWindowDays::Other => return Err(window_error()),
        };
        let preset = Self::PRESET_DAYS
            .into_iter()
            .find(|p| f64::from(*p) == d)
            .ok_or_else(window_error)?;
        Ok(Some(preset))
    }

    /// `None` = everything.
    pub fn days(self) -> Option<u32> {
        match self {
            Self::Everything => None,
            Self::Days(d) => Some(d),
        }
    }

    /// The stored form: days, 0 = everything.
    fn to_wire(self) -> u32 {
        self.days().unwrap_or(0)
    }

    /// The stored form back; `None` for anything but 0 or a preset.
    fn from_wire(days: u32) -> Option<Self> {
        match days {
            0 => Some(Self::Everything),
            d => Self::from_days(Some(d)).ok(),
        }
    }

    /// The cutoff for Signal server time `server_now_ms`: chat items sent
    /// before it are not imported (`None`: no cutoff).
    pub fn cutoff_ms(self, server_now_ms: u64) -> Option<u64> {
        self.days()
            .map(|d| server_now_ms.saturating_sub(u64::from(d).saturating_mul(DAY_MS)))
    }
}

/// What an import has written and skipped so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCounters {
    pub conversations: u64,
    pub messages: u64,
    pub skipped_expired: u64,
    pub skipped_unsupported: u64,
    pub skipped_invalid: u64,
    /// Chat items sent before the cutoff (V3).
    pub skipped_out_of_window: u64,
}

/// The counters of V1 and V2 records (no `skipped_out_of_window`).
#[derive(Clone, Copy, Deserialize)]
struct CountersV1 {
    conversations: u64,
    messages: u64,
    skipped_expired: u64,
    skipped_unsupported: u64,
    skipped_invalid: u64,
}

impl From<CountersV1> for ImportCounters {
    fn from(c: CountersV1) -> Self {
        Self {
            conversations: c.conversations,
            messages: c.messages,
            skipped_expired: c.skipped_expired,
            skipped_unsupported: c.skipped_unsupported,
            skipped_invalid: c.skipped_invalid,
            skipped_out_of_window: 0,
        }
    }
}

/// `import/state`, version 3. The key is wiped on drop.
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
    /// Record version (3).
    pub v: u8,
    pub ephemeral_backup_key: [u8; 32],
    pub cdn: u32,
    pub cdn_key: Zeroizing<String>,
    /// SHA-256 of `cdn_key`: names this archive without repeating the locator.
    pub archive_id: [u8; 32],
    /// The first frame not yet committed.
    pub next_frame: u64,
    pub counters: ImportCounters,
    /// Some record (name, conversation, message) was written: a transfer
    /// that ends malformed now ended "partly imported", not "unverified".
    pub records_written: bool,
    /// How much history the user asked for (V1/V2: everything).
    pub window: HistoryWindow,
    /// Chat items sent before this Signal server time are skipped. Set
    /// once by [`Self::begin`] (`None` until then, and always `None` for
    /// [`HistoryWindow::Everything`]).
    pub cutoff_ms: Option<u64>,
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
            .field("records_written", &self.records_written)
            .field("window", &self.window)
            .field("cutoff_ms", &self.cutoff_ms)
            .finish_non_exhaustive()
    }
}

/// The V3 payload after the version byte (encoding side, borrowed).
#[derive(Serialize)]
struct V3Ref<'a> {
    ephemeral_backup_key: &'a [u8; 32],
    cdn: u32,
    cdn_key: &'a str,
    archive_id: &'a [u8; 32],
    next_frame: u64,
    counters: ImportCounters,
    records_written: bool,
    /// Days, 0 = everything.
    window_days: u32,
    cutoff_ms: Option<u64>,
}

/// The V3 payload (decoding side); its key copy is wiped on drop.
#[derive(Deserialize)]
struct V3Owned {
    ephemeral_backup_key: [u8; 32],
    cdn: u32,
    cdn_key: String,
    archive_id: [u8; 32],
    next_frame: u64,
    counters: ImportCounters,
    records_written: bool,
    window_days: u32,
    cutoff_ms: Option<u64>,
}

impl Drop for V3Owned {
    fn drop(&mut self) {
        self.ephemeral_backup_key.zeroize();
        self.cdn_key.zeroize();
    }
}

/// The V2 payload (decoding side); its key copy is wiped on drop.
#[derive(Deserialize)]
struct V2Owned {
    v1: V1Owned,
    records_written: bool,
}

/// The V1 payload (decoding side); its key copy is wiped on drop.
#[derive(Deserialize)]
struct V1Owned {
    ephemeral_backup_key: [u8; 32],
    cdn: u32,
    cdn_key: String,
    archive_id: [u8; 32],
    next_frame: u64,
    counters: CountersV1,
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

/// `T` from all of `bytes` (trailing bytes are an error).
fn take_all<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, CoreError> {
    let (b, tail): (T, _) = postcard::take_from_bytes(bytes).map_err(err)?;
    if !tail.is_empty() {
        return Err(err("trailing bytes"));
    }
    Ok(b)
}

impl ImportState {
    /// The current version from V1 fields (the key moves out, `b` is
    /// wiped on drop). Written before the window existed: everything.
    fn from_v1(b: &mut V1Owned, records_written: bool) -> Self {
        Self {
            v: V3,
            ephemeral_backup_key: b.ephemeral_backup_key,
            cdn: b.cdn,
            cdn_key: Zeroizing::new(std::mem::take(&mut b.cdn_key)),
            archive_id: b.archive_id,
            next_frame: b.next_frame,
            counters: b.counters.into(),
            records_written,
            window: HistoryWindow::Everything,
            cutoff_ms: None,
        }
    }

    /// The current version from V3 fields; a window that is no preset, or
    /// a cutoff without a window, is an error.
    fn from_v3(b: &mut V3Owned) -> Result<Self, CoreError> {
        let window = HistoryWindow::from_wire(b.window_days).ok_or_else(|| err("bad window"))?;
        if window == HistoryWindow::Everything && b.cutoff_ms.is_some() {
            return Err(err("cutoff without a window"));
        }
        Ok(Self {
            v: V3,
            ephemeral_backup_key: b.ephemeral_backup_key,
            cdn: b.cdn,
            cdn_key: Zeroizing::new(std::mem::take(&mut b.cdn_key)),
            archive_id: b.archive_id,
            next_frame: b.next_frame,
            counters: b.counters,
            records_written: b.records_written,
            window,
            cutoff_ms: b.cutoff_ms,
        })
    }

    /// A fresh state for the archive at `{cdn, cdn_key}`, importing
    /// `window` (its cutoff is fixed by [`Self::begin`]).
    pub fn new(
        ephemeral_backup_key: &[u8; 32],
        cdn: u32,
        cdn_key: Zeroizing<String>,
        window: HistoryWindow,
    ) -> Self {
        // sha2 0.11 with `zeroize`: the hash state over the locator is
        // wiped on drop.
        let archive_id = Sha256::digest(cdn_key.as_bytes()).into();
        Self {
            v: V3,
            ephemeral_backup_key: *ephemeral_backup_key,
            cdn,
            cdn_key,
            archive_id,
            next_frame: 0,
            counters: ImportCounters::default(),
            records_written: false,
            window,
            cutoff_ms: None,
        }
    }

    /// The import starts at Signal server time `server_now_ms`: fix the
    /// cutoff if the window has one and it is not fixed yet. `true` if it
    /// was set now (the caller stores the state before importing); a
    /// resumed import keeps the stored cutoff (`false`).
    pub fn begin(&mut self, server_now_ms: u64) -> bool {
        if self.cutoff_ms.is_some() {
            return false;
        }
        self.cutoff_ms = self.window.cutoff_ms(server_now_ms);
        self.cutoff_ms.is_some()
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let body = V3Ref {
            ephemeral_backup_key: &self.ephemeral_backup_key,
            cdn: self.cdn,
            cdn_key: &self.cdn_key,
            archive_id: &self.archive_id,
            next_frame: self.next_frame,
            counters: self.counters,
            records_written: self.records_written,
            window_days: self.window.to_wire(),
            cutoff_ms: self.cutoff_ms,
        };
        // Exact size: no reallocation leaves a stray copy of the key.
        let n = postcard::experimental::serialized_size(&body).map_err(err)?;
        let mut out = Zeroizing::new(vec![0u8; n + 1]);
        out[0] = V3;
        postcard::to_slice(&body, &mut out[1..]).map_err(err)?;
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match bytes.split_first() {
            Some((&V1, rest)) => {
                let mut b: V1Owned = take_all(rest)?;
                // V1 committed state only after a batch of records.
                let written = b.next_frame > 0;
                Ok(Self::from_v1(&mut b, written))
            }
            Some((&V2, rest)) => {
                let mut b: V2Owned = take_all(rest)?;
                Ok(Self::from_v1(&mut b.v1, b.records_written))
            }
            Some((&V3, rest)) => {
                let mut b: V3Owned = take_all(rest)?;
                Self::from_v3(&mut b)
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

/// Record that the user linked with history, asking for `window` (V3
/// marker without a wait start; not committed).
pub async fn mark_requested<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    window: HistoryWindow,
) -> Result<(), CoreError> {
    store
        .put_encoded(NS_IMPORT, K_REQUESTED, &encode_marker(window, None))
        .await
}

/// Record that the wait for the archive (of `window`, as requested) started
/// at `server_ms` (Signal server time): the V3 marker with its start (not
/// committed).
pub async fn mark_wait_started<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    window: HistoryWindow,
    server_ms: u64,
) -> Result<(), CoreError> {
    store
        .put_encoded(
            NS_IMPORT,
            K_REQUESTED,
            &encode_marker(window, Some(server_ms)),
        )
        .await
}

/// `import/requested`, as read from the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryMarker {
    /// No marker: nobody asked for a transfer (or it ended).
    Absent,
    /// Linked with history. `wait_started_ms`: the Signal server time the
    /// wait for the archive started (V2/V3), `None` before it started.
    /// `window`: what the user asked for (V1/V2: everything).
    Requested {
        wait_started_ms: Option<u64>,
        window: HistoryWindow,
    },
    /// No known version or length (or a window that is no preset): not a
    /// request.
    Corrupt,
}

fn encode_marker(window: HistoryWindow, wait_started_ms: Option<u64>) -> Vec<u8> {
    let mut out = Vec::with_capacity(13);
    out.push(MARKER_V3);
    out.extend_from_slice(&window.to_wire().to_be_bytes());
    if let Some(ms) = wait_started_ms {
        out.extend_from_slice(&ms.to_be_bytes());
    }
    out
}

fn decode_marker(bytes: &[u8]) -> HistoryMarker {
    match bytes {
        [V1] => HistoryMarker::Requested {
            wait_started_ms: None,
            window: HistoryWindow::Everything,
        },
        [MARKER_V2, rest @ ..] => match <[u8; 8]>::try_from(rest) {
            Ok(ms) => HistoryMarker::Requested {
                wait_started_ms: Some(u64::from_be_bytes(ms)),
                window: HistoryWindow::Everything,
            },
            Err(_) => HistoryMarker::Corrupt,
        },
        [MARKER_V3, d0, d1, d2, d3, rest @ ..] => {
            let Some(window) = HistoryWindow::from_wire(u32::from_be_bytes([*d0, *d1, *d2, *d3]))
            else {
                return HistoryMarker::Corrupt;
            };
            let wait_started_ms = match rest.len() {
                0 => None,
                8 => Some(u64::from_be_bytes(rest.try_into().expect("8 bytes"))),
                _ => return HistoryMarker::Corrupt,
            };
            HistoryMarker::Requested {
                wait_started_ms,
                window,
            }
        }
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

    fn state(window: HistoryWindow) -> ImportState {
        ImportState::new(&[3; 32], 2, Zeroizing::new("abc".into()), window)
    }

    #[test]
    fn roundtrip_and_version_checks() {
        let mut s = state(HistoryWindow::Days(45));
        s.next_frame = 7;
        s.counters.messages = 5;
        s.counters.skipped_invalid = 1;
        s.counters.skipped_out_of_window = 9;
        assert_eq!(s.archive_id, <[u8; 32]>::from(Sha256::digest(b"abc")));
        s.records_written = true;
        let bytes = s.encode().unwrap();
        assert_eq!(bytes[0], 3);
        assert_eq!(ImportState::decode(&bytes).unwrap(), s);
        s.records_written = false;
        assert_eq!(ImportState::decode(&s.encode().unwrap()).unwrap(), s);
        assert!(s.begin(1_000 * DAY_MS));
        assert_eq!(s.cutoff_ms, Some(955 * DAY_MS));
        assert_eq!(ImportState::decode(&s.encode().unwrap()).unwrap(), s);
        let e = state(HistoryWindow::Everything);
        assert_eq!(ImportState::decode(&e.encode().unwrap()).unwrap(), e);

        let mut other = bytes.to_vec();
        other[0] = 4;
        assert!(ImportState::decode(&other).is_err());
        let mut long = bytes.to_vec();
        long.push(0);
        assert!(ImportState::decode(&long).is_err());
        assert!(ImportState::decode(&[]).is_err());
        assert!(ImportState::decode(&bytes[..bytes.len() - 1]).is_err());
    }

    /// The V3 window is a preset or 0 (everything); a cutoff needs one.
    #[test]
    fn v3_rejects_bad_window_and_stray_cutoff() {
        let body = |window_days: u32, cutoff_ms: Option<u64>| {
            let b = V3Ref {
                ephemeral_backup_key: &[3; 32],
                cdn: 2,
                cdn_key: "abc",
                archive_id: &[0; 32],
                next_frame: 0,
                counters: ImportCounters::default(),
                records_written: false,
                window_days,
                cutoff_ms,
            };
            let mut out = vec![V3];
            out.extend(postcard::to_allocvec(&b).unwrap());
            out
        };
        for d in [0, 7, 45, 365] {
            assert!(ImportState::decode(&body(d, None)).is_ok(), "{d}");
        }
        assert!(ImportState::decode(&body(45, Some(5))).is_ok());
        for d in [1, 30, 46, u32::MAX] {
            assert!(ImportState::decode(&body(d, None)).is_err(), "{d}");
        }
        assert!(ImportState::decode(&body(0, Some(5))).is_err());
    }

    /// A V1 record (written before `records_written` existed) still
    /// decodes; it had records committed exactly when `next_frame > 0`.
    /// Written before the window: everything, no cutoff.
    #[test]
    fn v1_state_decodes() {
        let v1 = |next_frame: u64| {
            let body = (
                [3u8; 32],
                2u32,
                "abc",
                <[u8; 32]>::from(Sha256::digest(b"abc")),
                next_frame,
                (1u64, 5u64, 2u64, 3u64, 4u64),
            );
            let mut out = vec![V1];
            out.extend(postcard::to_allocvec(&body).unwrap());
            out
        };
        let s = ImportState::decode(&v1(7)).unwrap();
        assert_eq!(s.v, 3);
        assert_eq!((s.cdn, s.cdn_key.as_str(), s.next_frame), (2, "abc", 7));
        assert_eq!(
            s.counters,
            ImportCounters {
                conversations: 1,
                messages: 5,
                skipped_expired: 2,
                skipped_unsupported: 3,
                skipped_invalid: 4,
                skipped_out_of_window: 0,
            }
        );
        assert!(s.records_written);
        assert_eq!((s.window, s.cutoff_ms), (HistoryWindow::Everything, None));
        assert!(!ImportState::decode(&v1(0)).unwrap().records_written);
        let mut long = v1(7);
        long.push(0);
        assert!(ImportState::decode(&long).is_err());
    }

    /// RF5: a V2 record (pre-window) resumes as everything, and `begin`
    /// never gives it a cutoff.
    #[test]
    fn v2_state_decodes_as_everything() {
        let body = (
            [3u8; 32],
            2u32,
            "abc",
            <[u8; 32]>::from(Sha256::digest(b"abc")),
            9u64,
            (1u64, 5u64, 0u64, 0u64, 0u64),
            true,
        );
        let mut bytes = vec![V2];
        bytes.extend(postcard::to_allocvec(&body).unwrap());
        let mut s = ImportState::decode(&bytes).unwrap();
        assert_eq!(s.v, 3);
        assert_eq!((s.next_frame, s.counters.messages), (9, 5));
        assert!(s.records_written);
        assert_eq!((s.window, s.cutoff_ms), (HistoryWindow::Everything, None));
        assert!(!s.begin(1_800_000_000_000));
        assert_eq!(s.cutoff_ms, None);
        let mut long = bytes.clone();
        long.push(0);
        assert!(ImportState::decode(&long).is_err());
    }

    /// The cutoff is fixed once: a later `begin` (a resume at a later
    /// server time) keeps it.
    #[test]
    fn begin_fixes_the_cutoff_once() {
        let mut s = state(HistoryWindow::Days(7));
        assert_eq!(s.cutoff_ms, None);
        assert!(s.begin(100 * DAY_MS));
        assert_eq!(s.cutoff_ms, Some(93 * DAY_MS));
        assert!(!s.begin(200 * DAY_MS));
        assert_eq!(s.cutoff_ms, Some(93 * DAY_MS));
        let mut resumed = ImportState::decode(&s.encode().unwrap()).unwrap();
        assert!(!resumed.begin(300 * DAY_MS));
        assert_eq!(resumed.cutoff_ms, Some(93 * DAY_MS));
        // Saturates instead of wrapping.
        let mut early = state(HistoryWindow::Days(365));
        assert!(early.begin(DAY_MS));
        assert_eq!(early.cutoff_ms, Some(0));
        let mut all = state(HistoryWindow::Everything);
        assert!(!all.begin(100 * DAY_MS));
        assert_eq!(all.cutoff_ms, None);
    }

    #[test]
    fn window_presets_only() {
        assert_eq!(
            HistoryWindow::from_days(None).unwrap(),
            HistoryWindow::Everything
        );
        for d in [7, 45, 365] {
            assert_eq!(
                HistoryWindow::from_days(Some(d)).unwrap(),
                HistoryWindow::Days(d)
            );
        }
        for d in [0, 1, 6, 8, 30, 44, 46, 364, 366, u32::MAX] {
            assert!(HistoryWindow::from_days(Some(d)).is_err(), "{d}");
        }
        assert_eq!(HistoryWindow::Everything.cutoff_ms(5 * DAY_MS), None);
        assert_eq!(
            HistoryWindow::Days(45).cutoff_ms(50 * DAY_MS),
            Some(5 * DAY_MS)
        );
    }

    /// Both window checks fail with the one fixed message.
    #[test]
    fn window_errors_share_one_message() {
        let msg = |e: CoreError| match e {
            CoreError::Protocol(m) => m,
            other => panic!("{other:?}"),
        };
        let a = msg(HistoryWindow::from_days(Some(8)).unwrap_err());
        let b = msg(HistoryWindow::days_from_js(JsWindowDays::Number(8.0)).unwrap_err());
        let c = msg(HistoryWindow::days_from_js(JsWindowDays::Other).unwrap_err());
        assert_eq!(a, WINDOW_ERROR);
        assert_eq!(b, WINDOW_ERROR);
        assert_eq!(c, WINDOW_ERROR);
    }

    #[test]
    fn js_window_days_are_exact_presets() {
        assert_eq!(
            HistoryWindow::days_from_js(JsWindowDays::Absent).unwrap(),
            None
        );
        for d in [7.0, 45.0, 365.0] {
            assert_eq!(
                HistoryWindow::days_from_js(JsWindowDays::Number(d)).unwrap(),
                Some(d as u32)
            );
        }
        // Not a JS number (a string "45", a boolean, an object): rejected,
        // never coerced.
        assert!(HistoryWindow::days_from_js(JsWindowDays::Other).is_err());
        for d in [
            0.0,
            -7.0,
            7.5,
            44.999_999,
            45.000_001,
            364.0,
            1e300,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.0,
        ] {
            assert!(
                HistoryWindow::days_from_js(JsWindowDays::Number(d)).is_err(),
                "{d}"
            );
        }
    }

    #[test]
    fn marker_versions_decode() {
        let everything = HistoryWindow::Everything;
        assert_eq!(
            decode_marker(&[1]),
            HistoryMarker::Requested {
                wait_started_ms: None,
                window: everything,
            }
        );
        let mut v2 = vec![2u8];
        v2.extend_from_slice(&1_700_000_000_123u64.to_be_bytes());
        assert_eq!(
            decode_marker(&v2),
            HistoryMarker::Requested {
                wait_started_ms: Some(1_700_000_000_123),
                window: everything,
            }
        );
        for (window, wait) in [
            (HistoryWindow::Days(45), None),
            (HistoryWindow::Days(7), Some(1_700_000_000_123)),
            (HistoryWindow::Days(365), Some(0)),
            (everything, None),
            (everything, Some(5)),
        ] {
            let v3 = encode_marker(window, wait);
            assert_eq!(v3[0], 3);
            assert_eq!(v3.len(), if wait.is_some() { 13 } else { 5 });
            assert_eq!(
                decode_marker(&v3),
                HistoryMarker::Requested {
                    wait_started_ms: wait,
                    window,
                }
            );
        }
        let v3 = encode_marker(HistoryWindow::Days(45), Some(9));
        for bad in [
            &[][..],
            &[0],
            &[4],
            &[1, 0],
            &v2[..8],
            &[&v2[..], &[0]].concat(),
            &[3],
            &v3[..4],
            &v3[..6],
            &v3[..12],
            &[&v3[..], &[0]].concat(),
            &[3, 0, 0, 0, 30],
        ] {
            assert_eq!(decode_marker(bad), HistoryMarker::Corrupt, "{bad:?}");
        }
    }

    #[test]
    fn debug_redacts_the_key_and_locator() {
        let s = ImportState::new(
            &[0xab; 32],
            3,
            Zeroizing::new("secretlocator".into()),
            HistoryWindow::Everything,
        );
        let d = format!("{s:?}");
        assert!(d.contains("redacted"));
        assert!(!d.contains("171") && !d.contains("secretlocator"), "{d}");
    }
}
