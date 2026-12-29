// SPDX-License-Identifier: AGPL-3.0-only

//! Target-independent client orchestration: the encrypted store, device
//! linking, the authenticated connection loop and sending, composed from the
//! protocol modules. The wasm layer (`crate::wasm`, wasm32 only) adds a browser
//! [`TransportFactory`] (WebSockets to the relay's tunnel) and a `setTimeout`
//! [`Clock`]; the vault mailbox socket comes from `vault-client`. All state
//! lives in the vault: the browser store is a transparent [`EncryptedStore`]
//! over [`VaultKv`] ([`Client::pair`], a [`VaultSession`]); there is no local
//! persistence and no passphrase.
//!
//! # Linking ([`Client::start_linking`])
//!
//! Mirrors Signal-Desktop (`AccountManager.registerAsLinkedDevice`,
//! `WebAPI.linkDevice`, `SocketManager`):
//!
//! 1. Provisioning socket `chat.signal.org` `/v1/websocket/provisioning/`:
//!    [`Provisioner`] turns the server's address into the `sgnl://linkdevice`
//!    URL (`onUrl`), then decrypts the primary's envelope.
//! 2. `PUT /v1/devices/link` over an *unauthenticated* chat socket
//!    (`/v1/websocket/`), credentials in the request's `Authorization` header
//!    (Desktop: `_withNewCredentials` logs out, so `SocketManager.fetch` uses
//!    the unauthenticated socket and forwards the header).
//! 3. The signed pre-keys and last-resort Kyber keys are stored, then the
//!    account (its presence means "linked").
//! 4. Over an authenticated socket, 100 one-time EC + Kyber pre-keys are
//!    uploaded for the ACI and (when the account has a number) the PNI
//!    (Desktop `registerKeys` right after linking). An upload failure does not
//!    fail linking: the account exists server-side, and [`Client::connect`]
//!    refills missing keys.
//!
//! # History transfer (link-and-sync, fact sheet §2.4)
//!
//! `start_linking(.., with_history = true, ..)` lists `backup5` in the QR URL
//! and keeps the phone's `ephemeralBackupKey` in the account record (vault
//! only). The transfer runs inside the [`Client::connect`] future, so a lock
//! or an unlink drops it and the next session resumes it:
//! `import/state` exists → download its locator again; else the account
//! still has a key and `import/requested` (written at link time) exists →
//! wait for the archive (`transfer_archive` long polls on a separate
//! authenticated socket, up to 1 h of Signal server time, never the browser
//! clock; the start is kept in the marker, so a restarted wait keeps its
//! deadline; any failure past that deadline counts as no history); a key
//! without that marker, or with an unreadable one, is stale and silently
//! deleted.
//! On an archive, save `import/state` and
//! commit it, then download. The archive is held in worker memory only
//! (capped at [`MAX_ARCHIVE_BYTES`]), its MAC verified, then handed to the
//! importer ([`crate::backup::import`]; batched, resumable after the last
//! committed batch). The MAC pass and the import yield to the event loop
//! every `PACE_MS`. What has already expired is decided by fresh Signal
//! server time from `ServerTime` (validated `X-Signal-Timestamp`s of the
//! `transfer_archive` answers and of the connection: pushes and responses
//! such as the 30 s keepalive); the import waits for it, it never uses the
//! local clock. No history,
//! relink, CDN expiry, a failed verification (or a malformed frame stream)
//! or [`Client::skip_history`] delete the state and the key
//! ([`crate::backup::state::clear_state`]); network and storage failures
//! keep them and pause the job (`failed` without a detail): it runs again
//! after the next reconnect (or `HISTORY_RETRY_MS`) in this session, unless
//! [`Client::stop_history`] stopped it, and in any later session (other
//! errors, vault or socket protocol errors included, pause it the same
//! way). A wait rejected for good (`TransferOutcome::Rejected`: a permanent
//! 4xx from `transfer_archive`, a malformed locator) keeps them too, but is
//! not retried in this session before `HISTORY_REJECTED_RETRY_MS` (1 h).
//! That gate lives in memory only: a reload or a new session polls once
//! right away (and is gated again if rejected again); the persisted
//! server-time deadline still ends the wait. Progress:
//! [`Event::HistoryProgress`] and [`Client::history_status`].
//!
//! The post-link sync requests (contacts, configuration, blocked, and keys
//! when no account entropy pool was provisioned) are sent on the first
//! authenticated connection, as Desktop does (`postRegistrationSyncsStatus`),
//! and retried on later connections until they all went out.
//!
//! # Connection ([`Client::connect`])
//!
//! Authenticated socket `/v1/websocket/` with `Authorization: Basic
//! base64(aci.deviceId:password)`, `X-Signal-Receive-Stories: false` and
//! `User-Agent` (libsignal-net's auth headers). Each handshake is raced
//! with a 30 s timeout; reconnects use [`Backoff`] (1 s doubling to 60 s,
//! reset after a successful connection). Server pushes:
//! - `PUT /api/v1/message`: [`Receiver::handle`]; on `Ok` the events are
//!   emitted and the request acked 200. On `Err` (storage) it is not acked:
//!   the server redelivers it after reconnecting.
//! - `PUT /api/v1/queue/empty`: ack 200 and emit `{"type":"queueEmpty"}`.
//! - anything else: ack 200 (Desktop answers every non-message request so).
//!
//! A 401/403 on the upgrade means the device was unlinked:
//! [`Receiver::on_auth_failure`] wipes the store, `{"type":"unlinked"}` is
//! emitted, and the client drops every store handle and stops.
//!
//! After each connect the pre-key counts are checked (`GET /v2/keys?identity=`)
//! and a fresh batch of 100 uploaded for each kind below 10 (Desktop
//! `maybeUpdateKeys`), with ids continuing from the stored counters.
//!
//! # Disappearing messages
//!
//! Layout and rules: [`crate::expiry`]. Each connection runs a sweep once
//! Signal server time is known (the first accepted `X-Signal-Timestamp`)
//! and then every [`SWEEP_INTERVAL_MS`]; the history import sweeps after
//! its first and last committed batch and at most every
//! [`SWEEP_INTERVAL_MS`] of server time in between. A sweep only runs with fresh server time (an
//! observation at most `expiry::FRESH_MS` old by the local clock), so a
//! jump of the browser clock never deletes anything. Outgoing timers start
//! at send time and [`Client::mark_read`] starts incoming ones, both by
//! server time (unknown: at the next sweep). Deleted messages are also
//! dropped from the open-attachment cache.
//!
//! # Opening attachments ([`Client::open_attachment`])
//!
//! Attachments are fetched only when the UI asks for one, and decrypted in
//! memory only. The path: the stored message (`index` checked against its
//! attachments and [`MAX_ATTACHMENTS_PER_MESSAGE`]) → a kept copy (see
//! below) →
//! the in-memory LRU cache ([`OPEN_CACHE_BYTES`] of plaintext, keyed
//! `<msg_id>.<index>`; an item larger than the cap is not cached) →
//! [`cdn::download`] over a fresh tunnel from the client's
//! [`TransportFactory`] (independent of the chat socket) →
//! [`decrypt_attachment`]. Concurrent opens of one attachment share one
//! download. Failures are not cached. Lock, unlink and the end of a vault
//! session clear the cache and end every open in progress: it fails with
//! `NotFound` at its next step (a running download is dropped at once) and
//! never returns bytes or refills the cache.
//!
//! # Keeping attachments ([`Client::keep_attachment`])
//!
//! Layout and namespaces: [`crate::kept`]. A keep checks the message and
//! index as an open does, refuses with `CapReached` if the kept total plus
//! the attachment's size would pass [`KEPT_CAP_BYTES`] (before anything is
//! downloaded), opens the attachment, then writes its plaintext in
//! [`KEPT_CHUNK_BYTES`] chunks, committing after at most
//! [`KEPT_CHUNKS_PER_FLUSH`] and evicting the committed chunks from the
//! vault client's cache, and writes the `kept-index` entry last (its
//! presence = complete). A kept copy is read chunk by chunk, each evicted
//! once copied, and checked against the index's size and SHA-256
//! (`Damaged`, never the CDN). Keeps and unkeeps run one at a time. A lock
//! stops them like opens: no data is written after a lock; cleanup deletes
//! of a cancelled keep may still run (a partial keep has no index entry and
//! is cleaned up by the next keep or unkeep of it).
//! Commits go through the receiver's commit gate when linked, so a keep
//! never commits half of an envelope. Keep and unkeep emit
//! `MessageUpdated` for the message as stored at that point; every [`MessageView`] the UI gets has `kept` set from
//! `kept-index`.
//!
//! Auto-keep: storing an incoming message in a conversation with
//! `autoKeep` queues its attachments (`keepq`). Each connection works the
//! queue one attachment at a time, starting after `queueEmpty` and again
//! after each committed batch that queued something. `CapReached` drops the
//! entry and emits `{"type":"keepCapReached"}` once per session; `Gone`,
//! `Damaged`, `TooLarge` and a missing message drop it; `Network` keeps it
//! for the next connection. When the connection ends, the keep in progress
//! is abandoned (its download dropped, its chunks deleted, its entry kept),
//! so the queue never holds up the reconnect. Every failed keep deletes
//! what it may have written (see `Inner::keep_with`); after a lock that is
//! left to the next keep or unkeep of the attachment.
//!
//! # Loading media from the history ([`Client::load_media`])
//!
//! [`Client::media_backlog`] folds the media index ([`crate::media`]) into
//! a per-day table at fresh Signal server time (never the browser clock;
//! without it the answer is "waiting for server time"), after running the
//! one-time index backfill if needed. [`Client::load_media`] writes a bulk
//! job (`bulk-keep/job`: the attachment ids, newest first, within the
//! chosen days, size and the remaining kept media cap; `bulk-keep/cursor`:
//! how far it is). The connection's keep worker works it after the
//! auto-keep queue, one attachment at a time through the same keep path
//! (`Inner::keep_with`: cap, cleanup, lock), serving newly queued auto-keep
//! entries before each next attachment. Each attachment is counted (kept,
//! also when it already was; or failed: gone or expired, damaged, too
//! large, unavailable, over the cap, message deleted) and the cursor
//! committed before [`Event::MediaLoadProgress`]; the last one deletes the
//! job and emits [`Event::MediaLoadDone`]. A network failure pauses the
//! job until the next connection; after `BULK_MAX_ATTEMPTS` connections it
//! counts as failed. A `Gone` attachment (expired on the CDN) also gets its
//! media index entry marked unavailable, in the cursor's commit, so the
//! table never offers it again. The keep's cap check uses a cached kept
//! total (`Inner::kept_total`, under the keep lock), so a job lists
//! `kept-index` about once, not per attachment. [`Client::stop_media_load`] abandons the attachment in
//! progress (its partial copy is deleted) and deletes the job; kept media
//! and the auto-keep queue (`keepq`) are never touched. A job survives a
//! reload and is resumed by the next connection; a reset wipes it.
//!
//! # Group state ([`Client::refresh_group`])
//!
//! Rules and layout: [`crate::groups::refresh`]. The session's refresher
//! fetches through the client's [`TransportFactory`] with today's group
//! auth credential, at fresh Signal server time only. Triggers here: the UI
//! opening a group chat ([`Client::refresh_group`]) and, after each
//! committed batch of envelopes, every group whose messages carried a
//! higher revision (the connection's group worker; refreshes cut off with
//! the connection are dropped). The network runs with no lock held; the
//! store write takes the commit gate, then the persist lock.
//!
//! Locks: the bulk job lock (`Inner::bulk_lock`) and the backfill lock are
//! taken with no other lock held and are never taken under the keep lock;
//! under them only the persist lock and then (after releasing it) the
//! commit gate are taken. The global order stays keep → aci → gate →
//! read-sync → persist, with bulk/backfill before gate and persist.

use crate::CoreError;
use crate::account::{
    self, Account, IdentityKind, LinkKeys, PRE_KEY_BATCH, basic_auth_header,
    link_basic_auth_header, link_request_body,
};
use crate::attachment::{
    AttachmentError, MAX_ATTACHMENT_BYTES, decrypt_attachment, max_ciphertext_len,
};
use crate::backup::import::{self, ImportVault, Settled, StoredRef};
use crate::backup::state::{
    HistoryMarker, HistoryWindow, ImportCounters, ImportState, clear_state, load_marker,
    load_state, mark_requested, mark_wait_started, save_state,
};
use crate::backup::transfer::{TransferOutcome, WAIT_MS, wait_for_archive};
use crate::backup::{FrameIter, MAX_ARCHIVE_BYTES, derive_keys, verify_archive_yielding};
use crate::cdn::{self, Download};
use crate::chat::{
    Backoff, Chat, ChatDriver, ChatEvent, Clock, IncomingRequest, IncomingStream, Transport,
};
use crate::expiry::{self, SWEEP_INTERVAL_MS, ServerTime};
use crate::groups::refresh::{GroupEnv, GroupRefresher, RefreshOutcome, RefreshReason};
use crate::groups::state::GroupState;
use crate::kept::{
    self, KEPT_CAP_BYTES, KEPT_CHUNK_BYTES, KEPT_CHUNKS_PER_FLUSH, KeptRecord, NS_KEEPQ, NS_KEPT,
    NS_KEPT_INDEX, attachment_id, chunk_count, chunk_key,
};
use crate::media::{self, BackfillProgress, BulkCursor, BulkJob, BulkProgress, MediaBacklog};
use crate::model::{
    AttachmentRef, AudioMeta, BodyRange, EmojiRecord, Event, HistoryDetail, HistoryPhase,
    HistoryProgress, HistoryStatus, MAX_ATTACHMENTS_PER_MESSAGE, MAX_EMOJI_RECENTS, MAX_RANGES,
    MAX_WAVEFORM, Message, MessageStatus, MessageView, NotKept, NotifyContent, NotifyContentRecord,
    NotifyRecord, Quote, ReadSyncEntry, ReadSyncQueue, SkinTone, Style, ThemeMode, ThemeRecord,
};
use crate::names;
use crate::provision::{ProvisionData, ProvisionStep, Provisioner, SystemRng, proto as sp};
use crate::receive::{
    Receiver, find_message, get_conversation, get_message, list_messages,
    list_titled_conversations, put_conversation, titled, titled_or_placeholder,
};
use crate::sealed::unauth::{UnauthChat, UnauthConn};
use crate::send::attachment::Uploader;
use crate::send::{MAX_READS_PER_SYNC, OutgoingAttachment, Requester, Sender};
use crate::store::{EncryptedStore, KvBackend, VaultKv, vault_err};
use crate::stores::{IdentityScope, ProtocolStores};
use async_trait::async_trait;
use futures::channel::mpsc;
use futures::future::{Either, LocalBoxFuture, Shared, WeakShared, select};
use futures::{FutureExt, StreamExt, pin_mut};
use libsignal_core::{Aci, Pni};
use libsignal_protocol::{
    GenericSignedPreKey, IdentityKeyPair, KyberPreKeyStore, PreKeyStore, SignedPreKeyStore,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
// sha2 0.11 with `zeroize`: the hash state over kept plaintext is wiped on drop.
use sha2_011::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::future::Future;
use std::rc::{Rc, Weak};
use std::task::{Poll, Waker};
use vault_client::{
    MailboxFactory, RemoteBackend, SessionCallbacks, SessionOptions, SessionState, VaultSession,
};
use zeroize::{Zeroize, Zeroizing};

/// The only host the client talks to in M1.
pub const CHAT_HOST: &str = "chat.signal.org";
const PROVISIONING_PATH: &str = "/v1/websocket/provisioning/";
const CHAT_PATH: &str = "/v1/websocket/";
const HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
/// Desktop `PRE_KEY_MINIMUM`.
const PRE_KEY_MINIMUM: u64 = 10;
/// Our own agent string (we do not claim to be Signal-Desktop).
pub const USER_AGENT: &str = concat!("signal-web/", env!("CARGO_PKG_VERSION"));
const QUEUE_EMPTY: &str = r#"{"type":"queueEmpty"}"#;

/// Client namespace in the encrypted store.
pub(crate) const NS: &str = "client";
pub(crate) const K_ACCOUNT: &str = "account";
const K_SYNC_PENDING: &str = "sync-pending";
/// What [`Client::read_here`] marks read.
#[derive(Clone, Copy)]
enum ReadTarget<'a> {
    Message(&'a str),
    Conversation(&'a str),
}

/// Read syncs still to send ([`ReadSyncQueue`]).
const K_READ_SYNC: &str = "read-sync";
/// First retry of a failed read sync; doubles per failure up to
/// [`READ_SYNC_RETRY_MAX_MS`]. A new connection, or newly queued reads,
/// try at once.
const READ_SYNC_RETRY_MIN_MS: u64 = 5_000;
const READ_SYNC_RETRY_MAX_MS: u64 = 5 * 60_000;
/// Permanent failures in a row (HTTP 4xx other than 408/429, or errors
/// other than network or storage errors) after which a chunk of read syncs
/// is dropped ([`Client::read_syncs_given_up`]).
const READ_SYNC_MAX_ATTEMPTS: u32 = 5;
/// UI settings in the encrypted store (no secrets, but only ever in the vault).
const NS_SETTINGS: &str = "settings";
/// [`ThemeRecord`].
const K_THEME: &str = "theme";
/// [`NotifyRecord`].
const K_NOTIFY: &str = "notify";
/// [`NotifyContentRecord`] (beside [`K_NOTIFY`]).
const K_NOTIFY_CONTENT: &str = "notify-content";
/// [`EmojiRecord`] (beside [`K_NOTIFY`]).
const K_EMOJI: &str = "emoji";

/// The emoji settings of the vault session ([`Client::get_emoji_prefs`],
/// signal-facts 6.14): the default skin tone (`None` until one is chosen)
/// and the recent emoji, most recent first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmojiPrefs {
    pub skin_tone: Option<SkinTone>,
    pub recents: Vec<String>,
}

impl EmojiPrefs {
    /// The UI's view (`ui/src/protocol.ts` `EmojiPrefs` without `t`):
    /// `{"skinTone": null | 0..=5, "recents": [...]}`.
    pub fn to_json(&self) -> String {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct View<'a> {
            skin_tone: Option<u8>,
            recents: &'a [String],
        }
        let v = View {
            skin_tone: self.skin_tone.map(SkinTone::index),
            recents: &self.recents,
        };
        // A struct of an Option<u8> and strings always serialises.
        serde_json::to_string(&v).unwrap_or_default()
    }
}

/// What the user types to confirm [`Client::reset_data`].
pub const RESET_CONFIRM: &str = "RESET";

/// Plaintext bytes the open-attachment cache holds at most.
pub const OPEN_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// A decrypted attachment. The bytes are wiped when the last reference (the
/// cache's or a caller's) goes away.
#[derive(Clone)]
pub struct Opened {
    pub bytes: Rc<Zeroizing<Vec<u8>>>,
    pub content_type: String,
}

impl std::fmt::Debug for Opened {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Opened")
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .field("content_type", &self.content_type)
            .finish()
    }
}

/// Why [`Client::open_attachment`] failed. Carries no detail on purpose:
/// only [`Self::code`] reaches the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachmentFailure {
    /// The CDN no longer has the blob (expired).
    Gone,
    /// Transport, TLS, HTTP or storage failure; trying again may work.
    Network,
    /// The blob or the pointer is invalid (digest, MAC, padding, size,
    /// malformed locator). Never comes with bytes.
    Damaged,
    /// The declared size is over [`MAX_ATTACHMENT_BYTES`]; nothing was
    /// downloaded.
    TooLarge,
    /// No such message or attachment index, or the client is locked.
    NotFound,
    /// Transferred history whose media the archive did not carry (no
    /// transit locator): never downloadable, nothing was fetched.
    Unavailable,
    /// [`Client::cancel_attachment`] ended it; nothing was cached.
    Cancelled,
}

impl AttachmentFailure {
    /// The fixed string the UI sees.
    pub fn code(self) -> &'static str {
        match self {
            Self::Gone => "gone",
            Self::Network => "network",
            Self::Damaged => "damaged",
            Self::TooLarge => "tooLarge",
            Self::NotFound => "notFound",
            Self::Unavailable => "unavailable",
            Self::Cancelled => "cancelled",
        }
    }
}

type OpenResult = Result<Opened, AttachmentFailure>;

/// Why [`Client::keep_attachment`], [`Client::unkeep_attachment`] or
/// [`Client::set_auto_keep`] failed: an [`AttachmentFailure`] of the open
/// behind a keep, or the cap. Only [`Self::code`] reaches the UI.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepFailure {
    Gone,
    Network,
    Damaged,
    TooLarge,
    /// No such message, attachment index or conversation, or the client is
    /// locked (also when a lock ended the keep).
    NotFound,
    /// Keeping it would put the kept media over [`KEPT_CAP_BYTES`].
    CapReached,
    /// See [`AttachmentFailure::Unavailable`].
    Unavailable,
    /// [`Client::cancel_attachment`] ended it; what it wrote was deleted.
    Cancelled,
}

impl KeepFailure {
    /// The fixed string the UI sees.
    pub fn code(self) -> &'static str {
        match self {
            Self::Gone => "gone",
            Self::Network => "network",
            Self::Damaged => "damaged",
            Self::TooLarge => "tooLarge",
            Self::NotFound => "notFound",
            Self::CapReached => "capReached",
            Self::Unavailable => "unavailable",
            Self::Cancelled => "cancelled",
        }
    }
}

impl From<AttachmentFailure> for KeepFailure {
    fn from(f: AttachmentFailure) -> Self {
        match f {
            AttachmentFailure::Gone => Self::Gone,
            AttachmentFailure::Network => Self::Network,
            AttachmentFailure::Damaged => Self::Damaged,
            AttachmentFailure::TooLarge => Self::TooLarge,
            AttachmentFailure::NotFound => Self::NotFound,
            AttachmentFailure::Unavailable => Self::Unavailable,
            AttachmentFailure::Cancelled => Self::Cancelled,
        }
    }
}

/// Decrypted attachments by `<msg_id>.<index>`, least recently used first,
/// bounded by plaintext bytes.
struct OpenCache {
    cap: usize,
    bytes: usize,
    entries: VecDeque<(String, Opened)>,
}

impl OpenCache {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            bytes: 0,
            entries: VecDeque::new(),
        }
    }

    /// The entry for `key`, now the most recently used.
    fn get(&mut self, key: &str) -> Option<Opened> {
        let i = self.entries.iter().position(|(k, _)| k == key)?;
        let e = self.entries.remove(i)?;
        let o = e.1.clone();
        self.entries.push_back(e);
        Some(o)
    }

    /// Add `o` as the most recently used entry, evicting the least recently
    /// used ones until it fits. Items larger than the cap are not cached.
    fn insert(&mut self, key: String, o: Opened) {
        let n = o.bytes.len();
        if n > self.cap {
            return;
        }
        if let Some(i) = self.entries.iter().position(|(k, _)| *k == key)
            && let Some((_, old)) = self.entries.remove(i)
        {
            self.bytes -= old.bytes.len();
        }
        while self.bytes + n > self.cap {
            let Some((_, old)) = self.entries.pop_front() else {
                break;
            };
            self.bytes -= old.bytes.len();
        }
        self.bytes += n;
        self.entries.push_back((key, o));
    }

    /// Drop every cached attachment of message `msg_id`.
    fn remove_message(&mut self, msg_id: &str) {
        let mut kept = VecDeque::with_capacity(self.entries.len());
        for (k, o) in self.entries.drain(..) {
            if kept::parse_attachment_id(&k).is_some_and(|(m, _)| m == msg_id) {
                self.bytes -= o.bytes.len();
            } else {
                kept.push_back((k, o));
            }
        }
        self.entries = kept;
    }

    fn take(&mut self) -> VecDeque<(String, Opened)> {
        self.bytes = 0;
        std::mem::take(&mut self.entries)
    }
}

/// Receives JSON-serialized [`Event`]s (plus `{"type":"queueEmpty"}`).
pub type EventSink = Rc<dyn Fn(String)>;

/// Opens a raw byte pipe to `host:443` (on wasm: a WebSocket to the relay's
/// `/tunnel`, see [`tunnel_url`]). The vault mailbox socket is a separate
/// [`vault_client::MailboxFactory`] (see [`Client::pair`]).
#[async_trait(?Send)]
pub trait TransportFactory {
    type Transport: Transport + 'static;
    async fn open(&self, host: &str) -> Result<Self::Transport, CoreError>;
}

/// URLSearchParams encoding: alphanumerics and `*-._` stay, space is `+`.
const FORM_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'*')
    .remove(b'-')
    .remove(b'.')
    .remove(b'_');

/// `{relay}/tunnel?host={host}&port=443` (relay URL without trailing `/`).
pub fn tunnel_url(relay_url: &str, host: &str) -> String {
    let host = utf8_percent_encode(host, FORM_ENCODE)
        .to_string()
        .replace("%20", "+");
    format!(
        "{}/tunnel?host={host}&port=443",
        relay_url.trim_end_matches('/')
    )
}

/// QR code for `text`: `(size, modules)`, `modules` row-major `size * size`,
/// 1 = dark.
pub fn qr_matrix(text: &str) -> Result<(usize, Vec<u8>), CoreError> {
    let code = qrcode::QrCode::new(text.as_bytes())
        .map_err(|e| CoreError::Protocol(format!("qr: {e}")))?;
    let size = code.width();
    let modules = code
        .to_colors()
        .into_iter()
        .map(|c| u8::from(c == qrcode::Color::Dark))
        .collect();
    Ok((size, modules))
}

fn storage(e: impl std::fmt::Display) -> CoreError {
    CoreError::Storage(e.to_string())
}

fn perr(msg: impl Into<String>) -> CoreError {
    CoreError::Protocol(msg.into())
}

fn locked() -> CoreError {
    CoreError::Storage("locked".into())
}

fn not_linked() -> CoreError {
    CoreError::Protocol("not linked".into())
}

/// Most `RevisionSeen` group refreshes the connection's group worker runs
/// at once (the rest wait in its queue).
const GROUP_REFRESH_CONCURRENCY: usize = 4;

/// Run `work` for each item of `items`, at most `limit` at once, until
/// `items` ends and every started item finished. Items beyond the limit
/// stay in `items` until a slot frees.
async fn run_capped<T, Fut: Future<Output = ()>>(
    mut items: impl futures::Stream<Item = T> + Unpin,
    limit: usize,
    mut work: impl FnMut(T) -> Fut,
) {
    let mut running = futures::stream::FuturesUnordered::new();
    let mut open = true;
    while open || !running.is_empty() {
        if !open || running.len() >= limit {
            running.next().await;
            continue;
        }
        if running.is_empty() {
            match items.next().await {
                Some(item) => running.push(work(item)),
                None => open = false,
            }
            continue;
        }
        let next = match select(items.next(), running.next()).await {
            Either::Left((next, _)) => Some(next),
            Either::Right(_) => None,
        };
        match next {
            Some(Some(item)) => running.push(work(item)),
            Some(None) => open = false,
            None => {}
        }
    }
}

/// The fixed strings a failed [`Client::decline_call`] may show (the wasm
/// API rejects with exactly these).
pub const DECLINE_ERRORS: [&str; 3] = [crate::send::call::ERR_NO_CALL, "locked", "send failed"];

/// The UI's text for a failed [`Client::decline_call`], one of
/// [`DECLINE_ERRORS`]: `no call` (nothing rings in that chat, or its caller
/// or group is blocked); `locked` for a locked, unlinked or wiped client
/// (or rejected credentials); else `send failed`. Never anything taken from
/// the error beyond picking one of them.
pub fn decline_error_text(e: &CoreError) -> &'static str {
    match e {
        CoreError::Protocol(m) if m == crate::send::call::ERR_NO_CALL => {
            crate::send::call::ERR_NO_CALL
        }
        CoreError::Protocol(m) if m == "not linked" => "locked",
        CoreError::Storage(m) if m == "locked" || m == "store wiped (unlinked)" => "locked",
        CoreError::AuthFailed(_) => "locked",
        _ => "send failed",
    }
}

/// The fixed strings a failed [`Client::set_pinned`] may show (the wasm
/// API rejects with exactly these).
pub const PIN_ERRORS: [&str; 4] = ["full", "unavailable", "locked", "failed"];

/// Fixed internal messages of [`Client::set_pinned`]'s errors.
const PIN_FULL: &str = "pin: full";
const PIN_UNAVAILABLE: &str = "pin: unavailable";
const PIN_FAILED: &str = "pin: failed";
/// A chat that cannot be pinned (not an ACI or `g:` id Desktop's pins can
/// name, or a group without its stored record): refused before anything
/// is queued, as the job's [`crate::storage_service::write::WriteError::Malformed`]
/// would be (shown as `failed`).
const PIN_INVALID: &str = "pin: invalid chat";

/// The UI's text for a failed [`Client::set_pinned`], one of
/// [`PIN_ERRORS`]: `full` (the limit, [`crate::storage_service::write::PIN_LIMIT`]
/// listed pins); `unavailable` (no storage key, no manifest or ACCOUNT
/// record, not connected); `locked` for a locked, unlinked or wiped client
/// (or rejected credentials); else `failed` (a chat that cannot be
/// pinned, a network or storage error, a record not read exactly, the
/// conflicts given up). Never anything taken from the error beyond picking
/// one of them.
pub fn pin_error_text(e: &CoreError) -> &'static str {
    match e {
        CoreError::Protocol(m) if m == PIN_FULL => "full",
        CoreError::Protocol(m) if m == PIN_UNAVAILABLE => "unavailable",
        CoreError::Protocol(m) if m == "not linked" => "locked",
        CoreError::Storage(m) if m == "locked" || m == "store wiped (unlinked)" => "locked",
        CoreError::AuthFailed(_) => "locked",
        _ => "failed",
    }
}

/// Most pin jobs queued in a session (the UI sends one per chat at a time).
const PIN_QUEUE_MAX: usize = 8;

/// One queued [`Client::set_pinned`]: the change and where its answer
/// goes. `Debug` prints the change's variant only.
struct PinJob {
    change: crate::storage_service::write::PinChange,
    reply: futures::channel::oneshot::Sender<Result<(), CoreError>>,
}

impl fmt::Debug for PinJob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PinJob")
            .field("change", &self.change)
            .finish_non_exhaustive()
    }
}

/// The fixed strings a failed [`Client::refresh_group`] may show (the wasm
/// API rejects with exactly these).
pub const REFRESH_ERRORS: [&str; 7] = [
    "locked",
    "not linked",
    "group state: unknown group",
    "group state: no server time",
    "group state unavailable: no PNI",
    "group state unavailable: no server time",
    "group state: refresh failed",
];

/// The UI's text for a failed [`Client::refresh_group`]: one of
/// [`REFRESH_ERRORS`], never anything taken from the error itself beyond
/// picking one of them.
pub fn refresh_error_text(e: &CoreError) -> &'static str {
    let text = match e {
        CoreError::Storage(m) | CoreError::Protocol(m) => m.as_str(),
        _ => "",
    };
    REFRESH_ERRORS
        .iter()
        .copied()
        .find(|t| *t == text)
        .unwrap_or("group state: refresh failed")
}

/// A mention in a text to send: the UTF-16 `start` and `length` of its
/// placeholder in the text, and the member's opaque handle (from
/// [`Client::group_members`]).
#[derive(Clone, PartialEq, Eq)]
pub struct MentionIn {
    pub start: u32,
    pub length: u32,
    pub member: String,
}

impl fmt::Debug for MentionIn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MentionIn")
            .field("start", &self.start)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// A text style of a send or an edit from the UI: the UTF-16 `start` and
/// `length` of its range in the text, and the style (signal-facts 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StyleIn {
    pub start: u32,
    pub length: u32,
    pub style: Style,
}

/// At most this many styles [`parse_styles`] reads: [`MAX_RANGES`] of each
/// of the five styles, plus one (more are refused by the send).
const MAX_STYLES: usize = 5 * MAX_RANGES + 1;

/// Longest styles JSON [`parse_styles`] reads (bytes): room for
/// [`MAX_STYLES`] entries of 56 bytes each. That is enough because a body is
/// at most `MAX_BODY_BYTES` (2048) bytes, so a valid `start` or `length` has
/// at most 4 digits, and the longest entry
/// (`{"start":2047,"length":2048,"style":"strikethrough"}`) is 52 bytes plus
/// a comma. If the body limit grows, this must grow with it.
const MAX_STYLES_JSON: usize = MAX_STYLES * 56;

/// The styles of a send or an edit from the UI: JSON `[{"start",
/// "length", "style"}]`, exactly these keys, `start`/`length` integers
/// 0..2^32, `style` exactly one of `"bold"`, `"italic"`, `"spoiler"`,
/// `"strikethrough"`, `"monospace"`, at most `5 * MAX_RANGES + 1` entries
/// in at most `MAX_STYLES_JSON` bytes. Anything else is
/// [`ERR_BAD_RANGE`](actions::ERR_BAD_RANGE) (nothing of the input is
/// echoed); the ranges themselves are checked by [`style_ranges`].
pub fn parse_styles(json: &str) -> Result<Vec<StyleIn>, CoreError> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Name {
        Bold,
        Italic,
        Spoiler,
        Strikethrough,
        Monospace,
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct In {
        start: u32,
        length: u32,
        style: Name,
    }
    let bad = || perr(actions::ERR_BAD_RANGE);
    if json.len() > MAX_STYLES_JSON {
        return Err(bad());
    }
    let list: Vec<In> = serde_json::from_str(json).map_err(|_| bad())?;
    if list.len() > MAX_STYLES {
        return Err(bad());
    }
    Ok(list
        .into_iter()
        .map(|s| StyleIn {
            start: s.start,
            length: s.length,
            style: match s.style {
                Name::Bold => Style::Bold,
                Name::Italic => Style::Italic,
                Name::Spoiler => Style::Spoiler,
                Name::Strikethrough => Style::Strikethrough,
                Name::Monospace => Style::Monospace,
            },
        })
        .collect())
}

/// The order of a message's ranges: by start, then by kind (mention, then
/// the styles in [`Style`] order; plan R2). Stable, so equal keys keep
/// their order.
pub(crate) fn sort_ranges(ranges: &mut [BodyRange]) {
    ranges.sort_by_key(|r| match r {
        BodyRange::Mention { start, .. } | BodyRange::Style { start, .. } => {
            (*start, r.kind_index())
        }
    });
}

/// Whether two style ranges of one style overlap in `ranges` (touching is
/// fine; ranges of different styles may overlap). Mentions are not looked
/// at.
pub(crate) fn styles_overlap(ranges: &[BodyRange]) -> bool {
    let mut spans: Vec<(usize, u64, u64)> = ranges
        .iter()
        .filter_map(|r| match r {
            BodyRange::Style {
                start,
                length,
                style,
            } => Some((
                *style as usize,
                u64::from(*start),
                u64::from(*start) + u64::from(*length),
            )),
            BodyRange::Mention { .. } => None,
        })
        .collect();
    spans.sort_unstable();
    spans
        .windows(2)
        .any(|w| w[0].0 == w[1].0 && w[1].1 < w[0].2)
}

/// The body ranges of `styles` in `text` (plan R2), sorted as
/// [`sort_ranges`]: each must have `length` >= 1 and end within the UTF-16
/// length of `text`, start and end on no low surrogate of a pair, overlap
/// no other range of its style, and be one of at most [`MAX_RANGES`] of
/// its style. Anything else is [`ERR_BAD_RANGE`](actions::ERR_BAD_RANGE):
/// nothing is sent or stored.
pub(crate) fn style_ranges(text: &str, styles: &[StyleIn]) -> Result<Vec<BodyRange>, CoreError> {
    if styles.is_empty() {
        return Ok(vec![]);
    }
    let bad = || perr(actions::ERR_BAD_RANGE);
    let units: Vec<u16> = text.encode_utf16().collect();
    // Whether offset `p` (<= len) falls between the two halves of a pair.
    let splits = |p: usize| {
        p > 0
            && p < units.len()
            && (0xD800..0xDC00).contains(&units[p - 1])
            && (0xDC00..0xE000).contains(&units[p])
    };
    let mut counts = [0usize; 5];
    let mut out = Vec::with_capacity(styles.len());
    for s in styles {
        let start = s.start as usize;
        let end = start.checked_add(s.length as usize).ok_or_else(bad)?;
        if s.length == 0 || end > units.len() || splits(start) || splits(end) {
            return Err(bad());
        }
        let n = &mut counts[s.style as usize];
        *n += 1;
        if *n > MAX_RANGES {
            return Err(bad());
        }
        out.push(BodyRange::Style {
            start: s.start,
            length: s.length,
            style: s.style,
        });
    }
    if styles_overlap(&out) {
        return Err(bad());
    }
    sort_ranges(&mut out);
    Ok(out)
}

/// A range of the edited message kept by an edit (signal-facts 6.4): the
/// UTF-16 `from` where it starts in the newest version's body, and `start`
/// where the UI placed it in the new text. The core copies its own stored
/// range(s) starting at `from` (kind, ACI or style, length); the UI never
/// names a member or a style.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeepIn {
    pub start: u32,
    pub from: u32,
}

/// Longest keeps JSON [`parse_keeps`] reads (bytes).
const MAX_KEEPS_JSON: usize = (MAX_RANGES + 1) * 40;

/// The keeps of an edit from the UI: JSON `[{"start", "from"}]`, exactly
/// these keys, integers 0..2^32, at most [`MAX_RANGES`] + 1 entries (more
/// are refused by the edit). Anything else is
/// [`ERR_BAD_RANGE`](actions::ERR_BAD_RANGE).
pub fn parse_keeps(json: &str) -> Result<Vec<KeepIn>, CoreError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct In {
        start: u32,
        from: u32,
    }
    let bad = || perr(actions::ERR_BAD_RANGE);
    if json.len() > MAX_KEEPS_JSON {
        return Err(bad());
    }
    let list: Vec<In> = serde_json::from_str(json).map_err(|_| bad())?;
    if list.len() > MAX_RANGES + 1 {
        return Err(bad());
    }
    Ok(list
        .into_iter()
        .map(|k| KeepIn {
            start: k.start,
            from: k.from,
        })
        .collect())
}

/// Longest mentions JSON [`parse_mentions`] reads (bytes): room for
/// [`MAX_RANGES`] + 1 entries with a handle each.
const MAX_MENTIONS_JSON: usize = (MAX_RANGES + 1) * 96;

/// The mentions of a send from the UI: JSON `[{"start", "length",
/// "member"}]`, exactly these keys, `start`/`length` integers 0..2^32,
/// `member` a string of at most 64 bytes, at most [`MAX_RANGES`] + 1
/// entries (more are refused by the send). Anything else is
/// [`ERR_BAD_MENTION`] (nothing of the input is echoed).
pub fn parse_mentions(json: &str) -> Result<Vec<MentionIn>, CoreError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct In {
        start: u32,
        length: u32,
        member: String,
    }
    let bad = || perr(ERR_BAD_MENTION);
    if json.len() > MAX_MENTIONS_JSON {
        return Err(bad());
    }
    let list: Vec<In> = serde_json::from_str(json).map_err(|_| bad())?;
    if list.len() > MAX_RANGES + 1 || list.iter().any(|m| m.member.len() > 64) {
        return Err(bad());
    }
    Ok(list
        .into_iter()
        .map(|m| MentionIn {
            start: m.start,
            length: m.length,
            member: m.member,
        })
        .collect())
}

/// A voice note to send, from the shell: its waveform (at most
/// [`MAX_WAVEFORM`] bytes, 0 silence … 255 loudest) and its duration in
/// seconds (finite, `0 < d <= `[`MAX_VOICE_SECONDS`]).
#[derive(Clone, Debug, PartialEq)]
pub struct VoiceIn {
    pub waveform: Vec<u8>,
    pub duration_s: f32,
}

impl VoiceIn {
    /// As stored and sent: the duration in whole milliseconds.
    fn to_meta(&self) -> AudioMeta {
        AudioMeta {
            waveform: self.waveform.clone(),
            // `parse_voice` bounds it to 1 ms ..= 3601 s: exact in u32.
            duration_ms: Some((f64::from(self.duration_s) * 1000.0).round() as u32),
        }
    }
}

/// Longest voice note [`parse_voice`] accepts (seconds): Desktop's one hour
/// plus a second for the encoder's flush.
pub const MAX_VOICE_SECONDS: f64 = 3601.0;

/// [`MAX_VOICE_SECONDS`] in ms: the longest voice note a send takes.
pub const MAX_VOICE_MS: u32 = 3_601_000;

/// Longest voice JSON [`parse_voice`] reads (bytes).
const MAX_VOICE_JSON: usize = 1024;

/// The voice note of a send from the shell: JSON
/// `{"waveform":[u8…],"durationS":number}`, exactly these keys, at most
/// [`MAX_VOICE_JSON`] bytes, a waveform of at most [`MAX_WAVEFORM`]
/// entries, a duration finite and `0 < d <= `[`MAX_VOICE_SECONDS`] that is
/// at least 1 ms once rounded to whole ms (as it is stored and sent).
/// Anything else is [`ERR_BAD_VOICE`] (nothing of the input is echoed).
pub fn parse_voice(json: &str) -> Result<VoiceIn, CoreError> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields, rename_all = "camelCase")]
    struct In {
        waveform: Vec<u8>,
        duration_s: f64,
    }
    let bad = || perr(ERR_BAD_VOICE);
    if json.len() > MAX_VOICE_JSON {
        return Err(bad());
    }
    let v: In = serde_json::from_str(json).map_err(|_| bad())?;
    let d = v.duration_s;
    if v.waveform.len() > MAX_WAVEFORM || !d.is_finite() || d <= 0.0 || d > MAX_VOICE_SECONDS {
        return Err(bad());
    }
    let voice = VoiceIn {
        waveform: v.waveform,
        duration_s: d as f32,
    };
    if voice.to_meta().duration_ms < Some(1) {
        return Err(bad());
    }
    Ok(voice)
}

/// A voice note that is no MP3, comes with a file name, a caption, mentions
/// or styles, or has metadata out of bounds (a fixed text).
pub const ERR_BAD_VOICE: &str = "bad voice note";
/// The reply target of a send is not a message that can be replied to.
pub const ERR_BAD_REPLY: &str = "bad reply target";
/// A mention of a send is malformed, or names no member of the group.
pub const ERR_BAD_MENTION: &str = "bad mention";
/// [`Client::group_members`] of a conversation that has no member list.
pub const ERR_NO_MEMBERS: &str = "no member list";

/// Longest message id a reply may name (ours are `<aci>.<ts>`).
const MAX_REPLY_ID: usize = 128;

/// The quote of a reply to message `id` of `conv_id` (see
/// [`Client::compose_in`]).
async fn reply_target<B: KvBackend + Clone>(
    session: &Session<B>,
    conv_id: &str,
    id: &str,
    server_now: Option<u64>,
    wipe_gone: bool,
) -> Result<Quote, CoreError> {
    let bad = || perr(ERR_BAD_REPLY);
    let conv = crate::send::attachment::normalized_conv(conv_id).map_err(|_| bad())?;
    if id.is_empty() || id.len() > MAX_REPLY_ID {
        return Err(bad());
    }
    let orig = match crate::receive::get_message(&session.store, &conv, id).await {
        Ok(Some(m)) => m,
        Ok(None) | Err(CoreError::Decode(_)) => return Err(bad()),
        Err(e) => return Err(e),
    };
    // Desktop's `canReply`: never a message deleted for everyone, and our
    // own only once it went to somebody (`someRecipientSendStatus(isSent)`,
    // `canReplyOrReact` L2494-2502: a partly delivered group message too).
    // Its timer ran out by Signal server time (the sweep's clock): gone,
    // even before the sweep removes it.
    let gone = orig.deleted || crate::send::compose::expired(&orig, server_now);
    // A call-history line is no message: never quoted (plan R4).
    if orig.conv_id != conv
        || orig.call.is_some()
        || (orig.outgoing
            && orig.status == MessageStatus::Failed
            && orig.delivered_some != Some(true))
        || (gone && !wipe_gone)
    {
        return Err(bad());
    }
    let mut q = crate::receive::reply_quote(&orig).ok_or_else(bad)?;
    // An attachment reply queued in the UI before its original was deleted
    // (or expired) goes with the quote wiped, as the send-time check
    // (`send::compose::fresh`) wipes one (controller ruling, Task 5 fix 1).
    if gone {
        crate::receive::wipe_quote(&mut q);
    }
    Ok(q)
}

/// The body ranges of `mentions` in `text`, for a send to `conv_id`
/// (signal-facts 6.3): none without mentions. Each mention must be
/// `length` 1 over a U+FFFC of `text` (UTF-16 offsets), on its own
/// placeholder, at most [`MAX_RANGES`] of them, name by its handle a
/// current full member of the group `conv_id` (not us) handed out by this
/// session for that group. Anything else is [`ERR_BAD_MENTION`]: nothing
/// is sent or stored, and no member is named. Sorted by offset.
async fn mention_ranges<B: KvBackend + Clone>(
    session: &Session<B>,
    conv_id: &str,
    text: &str,
    mentions: &[MentionIn],
) -> Result<Vec<BodyRange>, CoreError> {
    if mentions.is_empty() {
        return Ok(vec![]);
    }
    let bad = || perr(ERR_BAD_MENTION);
    if !conv_id.starts_with("g:") || mentions.len() > MAX_RANGES {
        return Err(bad());
    }
    let state = match crate::receive::get_group(&session.store, conv_id).await {
        Ok(Some(mut g)) => g.state.take().ok_or_else(bad)?,
        Ok(None) | Err(CoreError::Decode(_)) => return Err(bad()),
        Err(e) => return Err(e),
    };
    let units: Vec<u16> = text.encode_utf16().collect();
    let our = session.account.aci;
    let handles = session.member_handles.borrow();
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(mentions.len());
    for m in mentions {
        let at = usize::try_from(m.start)
            .ok()
            .filter(|i| *i < units.len())
            .ok_or_else(bad)?;
        if m.length != 1 || units[at] != 0xFFFC || !seen.insert(m.start) {
            return Err(bad());
        }
        let aci = handles.resolve(conv_id, &m.member).ok_or_else(bad)?;
        if aci == our || !state.members.iter().any(|(a, _)| *a == aci) {
            return Err(bad());
        }
        out.push(BodyRange::Mention {
            start: m.start,
            length: 1,
            aci: aci.service_id_string(),
        });
    }
    out.sort_by_key(|r| match r {
        BodyRange::Mention { start, .. } | BodyRange::Style { start, .. } => *start,
    });
    Ok(out)
}

/// The fixed code of a C3 refusal of [`Client::send_text`] /
/// [`Client::retry_group_send`] / [`Client::send_attachment`] (decided from
/// the stored group state, without contacting the server): `not-member`,
/// `admins-only`, `pending` or `ended`; for an attachment also
/// `too-large` (over the send cap, or a 413) and `cancelled`. `None` for
/// any other error (it keeps its own text).
pub fn send_error_code(e: &CoreError) -> Option<&'static str> {
    // A note appended after "; " (a failed status record) keeps the code.
    let head = |m: &str| m.split("; ").next().unwrap_or_default().to_owned();
    let e = &match e {
        CoreError::Protocol(m) => CoreError::Protocol(head(m)),
        CoreError::Network(m) => CoreError::Network(head(m)),
        _ => return None,
    };
    if crate::upload::is_too_large(e) {
        return Some("too-large");
    }
    if crate::upload::is_cancelled(e) {
        return Some("cancelled");
    }
    let CoreError::Protocol(m) = e else {
        return None;
    };
    match m.as_str() {
        "not a member" => Some("not-member"),
        "admins only" => Some("admins-only"),
        "pending" => Some("pending"),
        "group ended" => Some("ended"),
        _ => None,
    }
}

/// [`Client::send_attachment_json`] refused: another upload of the same
/// conversation is still running. [`Client::remove_failed_message`]
/// refused: an upload of that conversation runs, or a retry of that
/// message runs.
pub const ERR_UPLOAD_IN_PROGRESS: &str = "upload in progress";

/// [`Client::remove_failed_message`] refused: no such message in that
/// conversation, or it is incoming or not `Failed`.
pub const ERR_NOT_REMOVABLE: &str = "not removable";

/// The fixed strings a failed [`Client::remove_failed_message`] may show
/// (the wasm API rejects with exactly these).
pub const REMOVE_FAILED_ERRORS: [&str; 4] = [
    ERR_NOT_REMOVABLE,
    ERR_UPLOAD_IN_PROGRESS,
    "locked",
    "remove failed",
];

/// The UI's text for a failed [`Client::remove_failed_message`]: one of
/// [`REMOVE_FAILED_ERRORS`] (`locked` for a locked, unlinked or wiped
/// client; `remove failed` for anything else, a storage failure), never
/// anything taken from the error beyond picking one of them.
pub fn remove_failed_error_text(e: &CoreError) -> &'static str {
    match e {
        CoreError::Protocol(m) if m == ERR_NOT_REMOVABLE => ERR_NOT_REMOVABLE,
        CoreError::Protocol(m) if m == ERR_UPLOAD_IN_PROGRESS => ERR_UPLOAD_IN_PROGRESS,
        CoreError::Protocol(m) if m == "not linked" => "locked",
        CoreError::Storage(m) if m == "locked" || m == "store wiped (unlinked)" => "locked",
        CoreError::AuthFailed(_) => "locked",
        _ => "remove failed",
    }
}

/// The note on a failed attachment send whose `Failed` record could not
/// be saved (see [`Client::send_attachment`]).
const NOTE_NOT_SAVED: &str = "the failed message could not be saved";

/// A text send's error ([`Client::send_text_with_record`]): `error` as
/// [`Client::send_text`] reports it, and `record_id` the opaque message id
/// of the `Failed` record the send stored and emitted (the same id its
/// message view carries), if it did.
#[derive(Debug)]
pub struct TextSendError {
    pub error: CoreError,
    pub record_id: Option<String>,
}

impl From<CoreError> for TextSendError {
    fn from(error: CoreError) -> Self {
        Self {
            error,
            record_id: None,
        }
    }
}

/// The id of the `Failed` message a failed send recorded (its event), if any.
pub(crate) fn failed_record_id(f: &crate::send::SendFailure) -> Option<String> {
    if !f.recorded {
        return None;
    }
    f.events.iter().find_map(|e| match e {
        Event::MessageAdded { message } | Event::MessageUpdated { message }
            if message.outgoing && message.status == MessageStatus::Failed =>
        {
            Some(message.id.clone())
        }
        _ => None,
    })
}

/// Protocol refusals of an attachment send that cross to the UI as is
/// (fixed texts that carry no data).
const ATTACHMENT_SEND_TEXTS: [&str; 10] = [
    ERR_UPLOAD_IN_PROGRESS,
    "retry in progress",
    "nothing to retry",
    "bad conversation id",
    "message body too long",
    "empty attachment",
    ERR_BAD_REPLY,
    ERR_BAD_MENTION,
    ERR_BAD_RANGE,
    ERR_BAD_VOICE,
];

/// Every text [`attachment_send_error_text`] can give (before the note);
/// `bad dimensions` is the wasm layer's own. The UI's parser accepts
/// exactly these (its parity test reads this list: texts spelled out or
/// `ERR_` constants of this file).
pub const ATTACHMENT_SEND_ERRORS: [&str; 20] = [
    "not-member",
    "admins-only",
    "pending",
    "ended",
    "too-large",
    "cancelled",
    ERR_UPLOAD_IN_PROGRESS,
    "retry in progress",
    "nothing to retry",
    "bad conversation id",
    "message body too long",
    "empty attachment",
    ERR_BAD_REPLY,
    ERR_BAD_MENTION,
    ERR_BAD_RANGE,
    ERR_BAD_VOICE,
    "network",
    "locked",
    "identity changed",
    "send failed",
];

/// The UI's text for a failed [`Client::send_attachment_json`], one of
/// [`ATTACHMENT_SEND_ERRORS`]: a code of [`send_error_code`]; a fixed
/// refusal text; `network` for any network or transport failure (upload,
/// CDN, chat socket); `locked` for a locked, unlinked or wiped client (or
/// rejected credentials); `identity changed`; else `send failed`. With
/// `; the failed message could not be saved` when that note is on the
/// error. Never anything taken from the error beyond picking one of them
/// (no URL, host, file name or key can cross).
pub fn attachment_send_error_text(e: &CoreError) -> String {
    let (m, noted) = match e {
        CoreError::Protocol(m)
        | CoreError::Network(m)
        | CoreError::Storage(m)
        | CoreError::Decode(m) => (
            m.split("; ").next().unwrap_or_default(),
            m.split("; ").skip(1).any(|n| n == NOTE_NOT_SAVED),
        ),
        _ => ("", false),
    };
    let text = match (send_error_code(e), e) {
        (Some(code), _) => code,
        (None, CoreError::Network(_)) => "network",
        (None, CoreError::AuthFailed(_)) => "locked",
        (None, CoreError::Storage(_)) if m == "locked" || m == "store wiped (unlinked)" => "locked",
        (None, CoreError::Protocol(_)) if m == "not linked" => "locked",
        (None, CoreError::Protocol(_)) if m == "identity changed" => "identity changed",
        (None, CoreError::Protocol(_)) => ATTACHMENT_SEND_TEXTS
            .iter()
            .copied()
            .find(|t| *t == m)
            .unwrap_or("send failed"),
        _ => "send failed",
    };
    if noted {
        format!("{text}; {NOTE_NOT_SAVED}")
    } else {
        text.to_owned()
    }
}

/// The persisted account (the encrypted store holds it; secrets are wiped
/// from memory on drop).
///
/// `ephemeral_backup_key` is only stored when linking with history, and
/// only until the transfer ends ([`crate::backup::state::clear_state`]); it
/// is never copied into the in-memory [`Account`] of a session.
#[derive(Serialize, Deserialize)]
pub(crate) struct StoredAccount {
    aci: String,
    pni: Option<String>,
    device_id: u32,
    password: String,
    number: Option<String>,
    registration_id: u32,
    pni_registration_id: u32,
    profile_key: [u8; 32],
    master_key: Option<[u8; 32]>,
    account_entropy_pool: Option<String>,
    read_receipts: bool,
    auth_credential_salt: Option<[u8; 16]>,
    pub(crate) ephemeral_backup_key: Option<[u8; 32]>,
    media_root_backup_key: Option<[u8; 32]>,
    aci_identity: Vec<u8>,
    pni_identity: Option<Vec<u8>>,
}

impl Drop for StoredAccount {
    fn drop(&mut self) {
        self.password.zeroize();
        self.profile_key.zeroize();
        self.master_key.zeroize();
        self.account_entropy_pool.zeroize();
        self.auth_credential_salt.zeroize();
        self.ephemeral_backup_key.zeroize();
        self.media_root_backup_key.zeroize();
        self.aci_identity.zeroize();
        self.pni_identity.zeroize();
    }
}

impl StoredAccount {
    fn new(data: &ProvisionData, keys: &LinkKeys, device_id: u32, with_history: bool) -> Self {
        Self {
            aci: data.aci.service_id_string(),
            pni: data.pni.map(|p| p.service_id_string()),
            device_id,
            password: keys.password().to_owned(),
            number: data.number.clone(),
            registration_id: keys.registration_id,
            pni_registration_id: keys.pni_registration_id,
            profile_key: data.profile_key,
            master_key: data.master_key,
            account_entropy_pool: data.account_entropy_pool.clone(),
            read_receipts: data.read_receipts,
            auth_credential_salt: data.auth_credential_salt,
            // Only needed for the history transfer.
            ephemeral_backup_key: data.ephemeral_backup_key.filter(|_| with_history),
            media_root_backup_key: data.media_root_backup_key,
            aci_identity: data.aci_identity.serialize().to_vec(),
            pni_identity: data.pni_identity.map(|k| k.serialize().to_vec()),
        }
    }

    fn account(&self) -> Result<Account, CoreError> {
        let aci = Aci::parse_from_service_id_string(&self.aci)
            .ok_or_else(|| storage("stored ACI is invalid"))?;
        let pni = match &self.pni {
            Some(p) => Some(
                Pni::parse_from_service_id_string(p)
                    .ok_or_else(|| storage("stored PNI is invalid"))?,
            ),
            None => None,
        };
        Ok(Account {
            aci,
            pni,
            device_id: self.device_id,
            password: zeroize::Zeroizing::new(self.password.clone()),
            number: self.number.clone(),
            registration_id: self.registration_id,
            pni_registration_id: self.pni_registration_id,
            profile_key: self.profile_key,
            master_key: self.master_key,
            account_entropy_pool: self.account_entropy_pool.clone(),
            read_receipts: self.read_receipts,
            auth_credential_salt: self.auth_credential_salt,
            // Read from the vault only by the history job, never kept here.
            ephemeral_backup_key: None,
            media_root_backup_key: self.media_root_backup_key,
        })
    }
}

fn identity(bytes: &[u8]) -> Result<IdentityKeyPair, CoreError> {
    IdentityKeyPair::try_from(bytes).map_err(|_| storage("stored identity key is invalid"))
}

/// Next one-time pre-key ids for one identity.
#[derive(Serialize, Deserialize, Clone, Copy)]
struct KeyIds {
    next_ec: u32,
    next_kyber: u32,
}

impl KeyIds {
    fn random() -> Self {
        Self {
            next_ec: account::random_key_id(&mut SystemRng),
            next_kyber: account::random_key_id(&mut SystemRng),
        }
    }
}

fn key_ids_slot(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::Aci => "keyids.aci",
        IdentityKind::Pni => "keyids.pni",
    }
}

fn kind_name(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::Aci => "aci",
        IdentityKind::Pni => "pni",
    }
}

/// The current authenticated chat, shared with the [`Sender`].
#[derive(Clone, Default)]
struct SharedChat(Rc<RefCell<Option<Chat>>>);

impl SharedChat {
    fn set(&self, chat: Option<Chat>) {
        *self.0.borrow_mut() = chat;
    }
}

#[async_trait(?Send)]
impl Requester for SharedChat {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<crate::chat::Response, CoreError> {
        let chat = self
            .0
            .borrow()
            .clone()
            .ok_or_else(|| CoreError::Network("not connected".into()))?;
        chat.request(verb, path, headers, body).await
    }
}

/// The client side of group state refreshes: fresh server time, today's
/// auth credential and the storage-service fetch through the client's
/// [`TransportFactory`], and the event sink. Weak, so a session never keeps
/// its client alive.
///
/// Today's credential is single-flight: refreshes running at once share
/// one `credential_for_today` (one request when the day is missing; its
/// failure is shared too), then each reads the stored credential (never
/// cached in memory: it does not zeroize).
struct ClientGroupEnv<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> {
    inner: Weak<Inner<B, F, C>>,
    credential: RefCell<Option<WeakShared<CredentialFlight>>>,
}

/// The shared "make sure today's credential is stored" step.
type CredentialFlight = LocalBoxFuture<'static, Result<(), Rc<CoreError>>>;

impl<B, F, C> ClientGroupEnv<B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    fn shared(inner: &Rc<Inner<B, F, C>>) -> Rc<dyn GroupEnv<B>> {
        Rc::new(Self {
            inner: Rc::downgrade(inner),
            credential: RefCell::new(None),
        })
    }

    /// The running credential step, or a new one for `store`.
    fn credential_flight(
        &self,
        inner: &Rc<Inner<B, F, C>>,
        store: Rc<EncryptedStore<B>>,
        aci: Aci,
        pni: Option<Pni>,
    ) -> Shared<CredentialFlight> {
        let running = self
            .credential
            .borrow()
            .as_ref()
            .and_then(WeakShared::upgrade);
        if let Some(f) = running {
            return f;
        }
        let inner = inner.clone();
        let flight = async move {
            crate::groups::auth::credential_for_today(
                &store,
                &inner.chat,
                &inner.server_offset_ms,
                &inner.clock,
                aci,
                pni,
            )
            .await
            .map(drop)
            .map_err(Rc::new)
        }
        .boxed_local()
        .shared();
        *self.credential.borrow_mut() = flight.downgrade();
        flight
    }
}

#[async_trait(?Send)]
impl<B, F, C> GroupEnv<B> for ClientGroupEnv<B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    fn server_now_ms(&self) -> Option<u64> {
        let inner = self.inner.upgrade()?;
        inner.server_offset_ms.fresh_now_ms(inner.clock.now_ms())
    }

    async fn fetch(
        &self,
        store: &EncryptedStore<B>,
        aci: Aci,
        pni: Option<Pni>,
        master_key: &[u8; 32],
        now_secs: u64,
    ) -> Result<GroupState, CoreError> {
        let inner = self.inner.upgrade().ok_or_else(locked)?;
        // A lock (or a new session) since the refresh started: no network,
        // and nothing written to the old store.
        let current = |inner: &Inner<B, F, C>| {
            inner
                .store
                .borrow()
                .as_ref()
                .is_some_and(|s| std::ptr::eq(&**s, store))
        };
        let Some(shared_store) = inner
            .store
            .borrow()
            .clone()
            .filter(|s| std::ptr::eq(&**s, store))
        else {
            return Err(locked());
        };
        // One request for all refreshes running now; a shared failure
        // fails them all without asking again.
        self.credential_flight(&inner, shared_store, aci, pni)
            .await
            .map_err(|e| crate::groups::refresh::copy_err(&e))?;
        // Stored now: read (and verified) from the vault, no request.
        let credential = crate::groups::auth::credential_for_today(
            store,
            &inner.chat,
            &inner.server_offset_ms,
            &inner.clock,
            aci,
            pni,
        )
        .await?;
        let state = crate::groups::fetch::fetch_group(
            &inner.factory,
            &inner.clock,
            master_key,
            &credential,
            now_secs,
            aci,
            pni,
        )
        .await?;
        if !current(&inner) {
            return Err(locked());
        }
        Ok(state)
    }

    fn emit(&self, event: &Event) {
        let Some(inner) = self.inner.upgrade() else {
            return;
        };
        let sink = inner.sink.borrow().clone();
        if let Some(sink) = sink {
            emit(&sink, event);
        }
        // A new group avatar: the view is looked at again now.
        if matches!(event, Event::PictureUpdated { .. }) {
            inner.pictures.revisit();
        }
    }

    fn title_failed(&self) {
        if let Some(inner) = self.inner.upgrade() {
            inner.count_title_failure();
        }
    }
}

/// Everything bound to an unlocked, linked account.
struct Session<B: KvBackend + Clone> {
    store: Rc<EncryptedStore<B>>,
    account: Account,
    has_aep: bool,
    aci_identity: IdentityKeyPair,
    pni_identity: Option<IdentityKeyPair>,
    aci_stores: ProtocolStores<B>,
    pni_stores: Option<ProtocolStores<B>>,
    receiver: Rc<Receiver<B>>,
    sender: Sender<B, SharedChat>,
    /// Per identity (ACI, PNI): serializes pre-key uploads from reading the
    /// id counter to the server's answer, so concurrent uploads never reuse
    /// ids.
    upload_locks: [futures::lock::Mutex<()>; 2],
    /// [`Event::KeepCapReached`] was emitted in this session.
    cap_noticed: Cell<bool>,
    /// Serializes changes to the pending read syncs (`client/read-sync`):
    /// from reading the record to its commit.
    read_sync_lock: futures::lock::Mutex<()>,
    /// The head chunk of read syncs that keeps failing permanently (its
    /// first entry) and its failures in a row, for the whole session (a
    /// reconnect does not reset it).
    read_sync_strikes: Cell<Option<(ReadSyncEntry, u32)>>,
    /// Group state refreshes of this account ([`crate::groups::refresh`]).
    groups: GroupRefresher<B>,
    /// The unauthenticated chat of this account (sealed sender; shared
    /// with the sender): connects on first use, closed by
    /// [`Inner::teardown`].
    unauth: Rc<UnauthChat>,
    /// The mention picker's opaque member handles ([`members`]): memory
    /// only, cleared by [`Inner::teardown`].
    member_handles: RefCell<members::MemberHandles>,
    /// Conversations whose queued actions a flush is sending now
    /// ([`actions`]): one flush per conversation, so they go in order.
    /// Memory only.
    actions_busy: RefCell<HashSet<String>>,
    /// When the next quarantined queue record is due to go
    /// (`actions::sweep_quarantine`): `None` not known yet (read the
    /// slots), `Some(None)` no slot is taken. Memory only.
    quarantine_due: Cell<Option<Option<u64>>>,
    /// The storage sync of this session's first connection was asked for
    /// (once per session, not per reconnect).
    storage_ran: Cell<bool>,
    /// Desktop's backoff after a storage sync that did not decrypt.
    storage_backoff: Cell<crate::storage_service::sync::Backoff>,
    /// The storage key was dropped after a decrypt failure (Desktop removes
    /// `storageKey`): syncs end `NoKey` until a `Keys` sync clears it.
    storage_key_dropped: Cell<bool>,
    /// A storage sync is wanted and has not started yet.
    storage_pending: Cell<bool>,
    /// Bumped with each storage trigger (wakes the storage worker).
    storage_wake: Pulse,
    /// `Keys` syncs seen in this session (whether one came during a run).
    storage_keys_seen: Cell<u64>,
    /// After a decrypt failure: when the stop is due (clock ms) and the
    /// `storage_keys_seen` it was set at (a newer `Keys` sync cancels it).
    storage_stop: Cell<Option<(u64, u64)>>,
    /// [`Inner::after_done`] runs (each applied sync is handled once).
    #[cfg(test)]
    after_done_runs: Cell<u32>,
    /// Pin changes waiting for the storage worker, in the order asked (at
    /// most [`PIN_QUEUE_MAX`]). Memory only.
    pin_jobs: RefCell<VecDeque<PinJob>>,
    /// The storage worker runs (a connection is up): pin jobs can run.
    storage_up: Cell<bool>,
    /// Who is typing where ([`crate::typing::Incoming`]): memory only,
    /// dropped with the session; never borrowed across an `.await`.
    typing_in: RefCell<crate::typing::Incoming>,
    /// Our own typing, per chat ([`crate::typing::Outgoing`], Desktop's
    /// send throttle): memory only, dropped with the session; never
    /// borrowed across an `.await`.
    typing_out: RefCell<crate::typing::Outgoing>,
    /// Bumped when `typing_in` changed or `typing_out` queued a value
    /// (wakes the typing worker).
    typing_wake: Pulse,
    /// The typing setting `apply_typing_setting` last saw (`None`: not
    /// yet): an "off" it already applied is not applied again.
    typing_applied: Cell<Option<bool>>,
    /// The calls ringing now ([`crate::calls::Rings`], signal-facts §12):
    /// memory only, dropped with the session; never borrowed across an
    /// `.await`.
    rings: RefCell<crate::calls::Rings>,
    /// Bumped when `rings` changed (wakes the ring worker).
    rings_wake: Pulse,
}

impl<B: KvBackend + Clone + 'static> Session<B> {
    fn new(
        store: Rc<EncryptedStore<B>>,
        stored: &StoredAccount,
        chat: SharedChat,
        server_time: Rc<ServerTime>,
        group_env: Rc<dyn GroupEnv<B>>,
        unauth: UnauthChat,
    ) -> Result<Self, CoreError> {
        let account = stored.account()?;
        let aci_identity = identity(&stored.aci_identity)?;
        let pni_identity = stored.pni_identity.as_deref().map(identity).transpose()?;
        let aci_stores = ProtocolStores::new(
            store.clone(),
            IdentityScope::Aci,
            aci_identity,
            account.registration_id,
        );
        let pni_stores = match (account.pni, pni_identity) {
            (Some(_), Some(id)) => Some(ProtocolStores::new(
                store.clone(),
                IdentityScope::Pni,
                id,
                account.pni_registration_id,
            )),
            _ => None,
        };
        let receiver = Rc::new(Receiver::from_account(
            store.clone(),
            &account,
            aci_stores.clone(),
            pni_stores.clone(),
        )?);
        let unauth = Rc::new(unauth);
        // The sender's set of stale access keys lives as long as this
        // session (dropped on lock, logout and unlink).
        let groups = GroupRefresher::new(
            store.clone(),
            receiver.clone(),
            group_env,
            account.aci,
            account.pni,
        );
        let sender = Sender::new(
            receiver.clone(),
            aci_stores.clone(),
            account.aci,
            account.device_id,
            account.profile_key,
            chat,
        )?
        .with_server_time(server_time)
        .with_unauth(unauth.clone())
        .with_groups(Rc::new(groups.clone()));
        Ok(Self {
            store,
            has_aep: account.account_entropy_pool.is_some(),
            account,
            aci_identity,
            pni_identity,
            aci_stores,
            pni_stores,
            receiver,
            sender,
            upload_locks: Default::default(),
            cap_noticed: Cell::new(false),
            read_sync_lock: futures::lock::Mutex::new(()),
            read_sync_strikes: Cell::new(None),
            groups,
            unauth,
            member_handles: RefCell::default(),
            actions_busy: RefCell::default(),
            quarantine_due: Cell::new(None),
            storage_ran: Cell::new(false),
            storage_backoff: Cell::default(),
            storage_key_dropped: Cell::new(false),
            storage_pending: Cell::new(false),
            storage_wake: Pulse::default(),
            storage_keys_seen: Cell::new(0),
            storage_stop: Cell::new(None),
            #[cfg(test)]
            after_done_runs: Cell::new(0),
            pin_jobs: RefCell::default(),
            storage_up: Cell::new(false),
            typing_in: RefCell::default(),
            typing_out: RefCell::default(),
            typing_applied: Cell::new(None),
            typing_wake: Pulse::default(),
            rings: RefCell::default(),
            rings_wake: Pulse::default(),
        })
    }
}

impl<B: KvBackend + Clone> Session<B> {
    /// Ask for a storage sync (the storage worker runs it, debounced).
    fn want_storage(&self) {
        self.storage_pending.set(true);
        self.storage_wake.bump();
    }

    fn identity_for(
        &self,
        kind: IdentityKind,
    ) -> Option<(
        IdentityKeyPair,
        &ProtocolStores<B>,
        &futures::lock::Mutex<()>,
    )> {
        match kind {
            IdentityKind::Aci => Some((
                self.aci_identity,
                &self.aci_stores,
                self.receiver.aci_lock(),
            )),
            IdentityKind::Pni => Some((
                self.pni_identity?,
                self.pni_stores.as_ref()?,
                self.receiver.pni_lock(),
            )),
        }
    }
}

/// One-shot broadcast flag with async waiters.
///
/// Each pending [`Self::wait`] future holds one waker slot, replaced on every
/// poll and removed when the future is dropped, so a long-lived signal that
/// is raced against many reads keeps at most one waker per live waiter.
#[derive(Default)]
pub(crate) struct Signal {
    set: Cell<bool>,
    next_slot: Cell<u64>,
    wakers: RefCell<HashMap<u64, Waker>>,
}

impl Signal {
    pub(crate) fn fire(&self) {
        self.set.set(true);
        let wakers = std::mem::take(&mut *self.wakers.borrow_mut());
        for (_, w) in wakers {
            w.wake();
        }
    }

    pub(crate) fn is_set(&self) -> bool {
        self.set.get()
    }

    pub(crate) fn wait(&self) -> SignalWait<'_> {
        let slot = self.next_slot.get();
        self.next_slot.set(slot.wrapping_add(1));
        SignalWait { signal: self, slot }
    }

    #[cfg(test)]
    fn waker_count(&self) -> usize {
        self.wakers.borrow().len()
    }
}

/// [`Inner::loop_end`] while a loop's end owns the session: on drop (the
/// end is over, or its future went), the signal fires and the slot is
/// cleared if it still holds this one.
struct LoopEnded<'a> {
    slot: &'a RefCell<Option<Rc<Signal>>>,
    ended: Rc<Signal>,
}

impl Drop for LoopEnded<'_> {
    fn drop(&mut self) {
        let mut slot = self.slot.borrow_mut();
        if slot.as_ref().is_some_and(|s| Rc::ptr_eq(s, &self.ended)) {
            *slot = None;
        }
        drop(slot);
        self.ended.fire();
    }
}

/// Future of [`Signal::wait`]; frees its waker slot when dropped.
pub(crate) struct SignalWait<'a> {
    signal: &'a Signal,
    slot: u64,
}

impl Future for SignalWait<'_> {
    type Output = ();

    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<()> {
        if self.signal.set.get() {
            self.signal.wakers.borrow_mut().remove(&self.slot);
            return Poll::Ready(());
        }
        let mut wakers = self.signal.wakers.borrow_mut();
        match wakers.get_mut(&self.slot) {
            Some(w) if w.will_wake(cx.waker()) => {}
            Some(w) => w.clone_from(cx.waker()),
            None => {
                wakers.insert(self.slot, cx.waker().clone());
            }
        }
        Poll::Pending
    }
}

impl Drop for SignalWait<'_> {
    fn drop(&mut self) {
        self.signal.wakers.borrow_mut().remove(&self.slot);
    }
}

/// Race `fut` against `stop`; `None` if stopped first.
pub(crate) async fn unless_stopped<T>(fut: impl Future<Output = T>, stop: &Signal) -> Option<T> {
    let w = stop.wait();
    pin_mut!(fut, w);
    match select(fut, w).await {
        Either::Left((v, _)) => Some(v),
        Either::Right(_) => None,
    }
}

enum Conn {
    /// `lock()` was called.
    Stopped,
    /// The server rejected our credentials; the store is wiped.
    Unlinked,
    /// The connection failed or ended; `connected` = it was established.
    Dropped { connected: bool },
}

struct Running {
    stop: Rc<Signal>,
    done: Rc<Signal>,
}

/// The storage worker of a session runs: [`Session::storage_up`] while it
/// lives; on drop, every queued pin job is answered `unavailable`.
struct StorageUp<'a, B: KvBackend + Clone>(&'a Session<B>);

impl<'a, B: KvBackend + Clone> StorageUp<'a, B> {
    fn new(s: &'a Session<B>) -> Self {
        s.storage_up.set(true);
        Self(s)
    }
}

impl<B: KvBackend + Clone> Drop for StorageUp<'_, B> {
    fn drop(&mut self) {
        self.0.storage_up.set(false);
        let jobs = std::mem::take(&mut *self.0.pin_jobs.borrow_mut());
        for job in jobs {
            let _ = job.reply.send(Err(perr(PIN_UNAVAILABLE)));
        }
    }
}

/// The history transfer job of the current connection (see
/// [`Client::skip_history`]).
struct HistoryJob {
    skip: Rc<Signal>,
    done: Rc<Signal>,
}

/// Clears [`Inner::history`] (if still ours) and fires `done` when the job
/// ends or is dropped.
struct HistoryGuard<'a>(&'a RefCell<Option<HistoryJob>>, Rc<Signal>);

impl Drop for HistoryGuard<'_> {
    fn drop(&mut self) {
        {
            let mut slot = self.0.borrow_mut();
            if slot.as_ref().is_some_and(|j| Rc::ptr_eq(&j.done, &self.1)) {
                *slot = None;
            }
        }
        self.1.fire();
    }
}

/// How a run of the history job ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HistoryEnd {
    /// Nothing (more) to do: done, ended for good, skipped, or no transfer.
    Over,
    /// Network or storage trouble: the vault state stays; the job runs
    /// again after the next reconnect (or [`HISTORY_RETRY_MS`]).
    Paused,
    /// The wait was rejected for good ([`TransferOutcome::Rejected`]: a
    /// permanent 4xx from `transfer_archive`, a malformed locator): the
    /// vault state stays; the job runs again after
    /// [`HISTORY_REJECTED_RETRY_MS`] only, not on a reconnect. Every other
    /// error, protocol errors of the vault or the socket included, is
    /// [`HistoryEnd::Paused`].
    Rejected,
    /// The user stopped it ([`Client::stop_history`]): not again this session.
    Stopped,
}

/// Counts events (established chat connections, queued work); a task can
/// wait for the next one.
#[derive(Default)]
pub(crate) struct Pulse {
    n: Cell<u64>,
    wakers: RefCell<Vec<Waker>>,
}

impl Pulse {
    pub(crate) fn bump(&self) {
        self.n.set(self.n.get().wrapping_add(1));
        for w in self.wakers.borrow_mut().drain(..) {
            w.wake();
        }
    }

    pub(crate) fn count(&self) -> u64 {
        self.n.get()
    }

    /// Ready once the count differs from `seen`.
    pub(crate) async fn after(&self, seen: u64) {
        futures::future::poll_fn(|cx| {
            if self.n.get() != seen {
                return Poll::Ready(());
            }
            let mut w = self.wakers.borrow_mut();
            if !w.iter().any(|x| x.will_wake(cx.waker())) {
                w.push(cx.waker().clone());
            }
            Poll::Pending
        })
        .await;
    }
}

/// A paused history job (network or storage failure) runs again after the
/// next reconnect, or after this long while the connection stays up (e.g.
/// the CDN failed but the chat connection did not).
const HISTORY_RETRY_MS: u64 = 5 * 60_000;

/// A history job whose wait was rejected ([`HistoryEnd::Rejected`]) runs
/// again after this long in the same session (reconnects do not shorten
/// it). By then the wait's own deadline has normally passed. The gate is
/// held in memory only: a reload or a new session polls again at once
/// (once; the persisted deadline still bounds the wait).
const HISTORY_REJECTED_RETRY_MS: u64 = 3_600_000;

/// Archive download attempts per job on network failures (then the job
/// pauses: it runs again after a reconnect, see [`HistoryEnd::Paused`]).
const ARCHIVE_TRIES: u32 = 3;

/// Longest stretch of history work (MAC pass, frame import) between two
/// yields to the event loop.
const PACE_MS: u64 = 50;

/// Least time between two `downloading` progress events with byte counts.
pub(crate) const DOWNLOAD_PROGRESS_MS: u64 = 250;

/// Lets an event through at most once per `every_ms` (the first at once).
pub(crate) struct Throttle {
    every_ms: u64,
    last: Cell<Option<u64>>,
}

impl Throttle {
    pub(crate) fn new(every_ms: u64) -> Self {
        Self {
            every_ms,
            last: Cell::new(None),
        }
    }

    /// Whether an event may go out at `now_ms` (and if so, it counts as sent).
    pub(crate) fn ready(&self, now_ms: u64) -> bool {
        match self.last.get() {
            Some(last) if now_ms < last.saturating_add(self.every_ms) => false,
            _ => {
                self.last.set(Some(now_ms));
                true
            }
        }
    }
}

/// Yields (a 0 ms timer, so the browser runs its event loop: socket
/// messages, keepalive timers) once [`PACE_MS`] passed since the last yield.
struct Pacer<'a, C: Clock> {
    clock: &'a C,
    last: Cell<u64>,
}

impl<'a, C: Clock> Pacer<'a, C> {
    fn new(clock: &'a C) -> Self {
        Self {
            clock,
            last: Cell::new(clock.now_ms()),
        }
    }

    async fn pause(&self) {
        if self.clock.now_ms().saturating_sub(self.last.get()) >= PACE_MS {
            self.clock.sleep_ms(0).await;
            self.last.set(self.clock.now_ms());
        }
    }
}

/// The history importer's view of a live session: the session's store,
/// the receiver's persist lock and commit gate; after a batch its
/// conversations are reported and, at most every [`SWEEP_INTERVAL_MS`] of
/// server time and after the last batch, expired messages swept (a sweep
/// lists the whole expiry index).
struct LiveVault<'a, B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> {
    inner: &'a Inner<B, F, C>,
    session: &'a Session<B>,
    pacer: &'a Pacer<'a, C>,
    /// Server time of the import's last sweep.
    swept_at: Cell<Option<u64>>,
}

#[async_trait(?Send)]
impl<B, F, C> ImportVault for LiveVault<'_, B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    type Backend = B;
    fn store(&self) -> &EncryptedStore<B> {
        &self.session.store
    }
    fn persist_lock(&self) -> &futures::lock::Mutex<()> {
        self.session.receiver.persist_lock()
    }
    fn commit_gate(&self) -> &futures::lock::Mutex<()> {
        self.session.receiver.commit_gate()
    }
    async fn commit(&self) -> Result<(), CoreError> {
        self.session.receiver.commit().await
    }
    async fn commit_held(&self, gate: &futures::lock::MutexGuard<'_, ()>) -> Result<(), CoreError> {
        self.session.receiver.commit_held(gate).await
    }
    async fn pause(&self) {
        self.pacer.pause().await;
    }
    async fn settle_stored(
        &self,
        deletes: &[StoredRef],
        written: &[StoredRef],
        now_server_ms: u64,
    ) -> Result<Settled, CoreError> {
        self.session
            .receiver
            .set_kept_chunk(self.inner.kept_chunk.get());
        self.session
            .receiver
            .settle_imported(deletes, written, now_server_ms)
            .await
    }
    fn wiped(&self) -> bool {
        self.session.receiver.is_wiped()
    }
    async fn after_batch(&self, touched: &[String], changed: &[String], last: bool) {
        // Kept media the batch's tombstones wiped (now committed): out of
        // the caches.
        self.inner.forget_deleted(self.session);
        // Messages the batch changed in place (wiped, refreshed, held edits
        // and deletes applied): what the committed record says replaces
        // what a screen shows of them, which may be older pages the
        // reload of the latest page does not reach.
        self.inner.report_changed(self.session, changed).await;
        // Show the batch's conversations now, not at the next unlock.
        self.inner.report_imported(self.session, touched).await;
        // Throttled by server time (no fresh time: the sweep would not run
        // anyway); the connection's own sweeper runs meanwhile.
        let Some(now) = self
            .inner
            .server_offset_ms
            .fresh_now_ms(self.inner.clock.now_ms())
        else {
            return;
        };
        let due = self
            .swept_at
            .get()
            .is_none_or(|at| now.saturating_sub(at) >= SWEEP_INTERVAL_MS);
        if !(last || due) {
            return;
        }
        self.swept_at.set(Some(now));
        // Never waits for a keep in progress (the periodic sweep catches
        // up); failures are retried by the next sweep.
        let _ = self.inner.sweep_once(self.session, false).await;
    }
}

struct Inner<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> {
    factory: F,
    clock: C,
    store: RefCell<Option<Rc<EncryptedStore<B>>>>,
    session: RefCell<Option<Rc<Session<B>>>>,
    chat: SharedChat,
    sink: RefCell<Option<EventSink>>,
    /// `ConversationUpdated` events skipped because a stored record (the
    /// conversation or its name record) could not be read: a count only,
    /// never content ([`Client::title_read_failures`]).
    title_failures: Cell<u64>,
    running: RefCell<Option<Running>>,
    /// Set while [`Client::start_linking`] runs; fired by `lock()` (and by
    /// dropping the last handle) to abandon the link.
    link_stop: RefCell<Option<Rc<Signal>>>,
    /// The vault session (see [`Client::pair`]); `None` for clients not paired
    /// with a vault, and once [`Client::lock`] or the last handle released it.
    pair: RefCell<Option<VaultSession>>,
    /// Set while the connection loop's own end ([`Inner::end_session_from_loop`])
    /// owns the session (it took the pair and is locking the vault, whose
    /// goodbye is in flight); fired once that lock (or the teardown) is
    /// over, also when the loop's future is dropped meanwhile.
    /// [`Client::lock`] and [`Client::reset_data`] wait for it.
    loop_end: RefCell<Option<Rc<Signal>>>,
    /// Set when this session ended uncommitted (N1, [`Inner::end_uncommitted`]):
    /// the vault session's `Closed` is then reported as a failed commit's
    /// (shared with the `on_state` hook of [`Client::pair`]).
    ended_uncommitted: Rc<Cell<bool>>,
    /// Decrypted attachments (see [`Client::open_attachment`]).
    open_cache: RefCell<OpenCache>,
    /// Downloads in flight by cache key, shared by concurrent opens.
    ///
    /// A panic inside a shared download poisons its waiters (they panic
    /// too). On wasm a panic aborts the whole instance anyway; natively the
    /// entry stays until [`Inner::teardown`] clears it.
    pending: RefCell<HashMap<String, Shared<LocalBoxFuture<'static, OpenResult>>>>,
    /// The current open "epoch": every open captures it when it starts, and
    /// [`Inner::teardown`] fires it and puts a fresh one in place. An open
    /// whose signal fired stops at its next step (downloads are abandoned at
    /// once, dropping their transport) and fails with `NotFound`; it never
    /// returns bytes, fills the cache or touches `pending`.
    open_stop: RefCell<Rc<Signal>>,
    /// Serializes keeps and unkeeps (auto-keep included): the cap check and
    /// the chunk writes of one attachment never interleave with another.
    keep_lock: futures::lock::Mutex<()>,
    /// [`KEPT_CAP_BYTES`] (tests lower it).
    kept_cap: Cell<u64>,
    /// [`KEPT_CHUNK_BYTES`] (tests lower it).
    kept_chunk: Cell<usize>,
    /// The server day whose expired call tombstones the sweep removed
    /// last (`expiry::sweep_with`: once per server day).
    tombstone_day: Cell<Option<u64>>,
    /// The history job running now (inside the connection future).
    history: RefCell<Option<HistoryJob>>,
    /// The last history progress of this session.
    history_progress: Cell<Option<HistoryProgress>>,
    /// Cancel signals of the UI's opens and keeps in progress, by
    /// attachment id, with the number of users (see
    /// [`Client::cancel_attachment`]).
    attachment_cancels: RefCell<HashMap<String, (Rc<Signal>, usize)>>,
    /// The cancel flag of each conversation's running attachment upload
    /// ([`Client::send_attachment_json`], at most one per conversation),
    /// by normalized conversation id.
    upload_slots: RefCell<HashMap<String, Rc<Cell<bool>>>>,
    /// Linked with history, but the phone sent no transfer key: reported as
    /// "no history" by the first connection.
    history_no_key: Cell<bool>,
    /// Fired by [`Client::stop_history`]: the history job does not restart
    /// in this session (a fresh one after teardown).
    history_halt: RefCell<Rc<Signal>>,
    /// Established chat connections (a paused history job waits for one).
    connections: Pulse,
    /// Bumped when read syncs were queued: the read sync worker tries at once.
    read_sync_wake: Pulse,
    /// Bumped when an action was queued or a flush skipped a conversation
    /// another flush held: the action worker looks again
    /// ([`actions`]).
    action_wake: Pulse,
    /// Read syncs dropped because the queue was full ([`Client::read_syncs_dropped_full`]).
    read_syncs_dropped_full: Cell<u64>,
    /// Read receipts dropped at the queue's cap ([`Client::receipts_dropped_full`]).
    receipts_dropped_full: Cell<u64>,
    /// Damaged action queue records moved aside in this client's lifetime
    /// ([`Client::actions_quarantined`]).
    pub(super) actions_quarantined: Cell<u64>,
    /// Read syncs dropped after repeated failures ([`Client::read_syncs_given_up`]).
    read_syncs_given_up: Cell<u64>,
    /// Signal server time from the chat connection (history import expiry
    /// now; the timer sweep later).
    server_offset_ms: Rc<ServerTime>,
    /// Wakes the keep worker of the current connection (`None` while not
    /// connected): [`Client::load_media`] starts a bulk job with it.
    keep_wake: RefCell<Option<mpsc::UnboundedSender<KeepWake>>>,
    /// Serializes changes to the bulk job (`bulk-keep`): load, stop and
    /// the worker's cursor updates. Taken with no other lock held; under
    /// it only the persist lock and the commit gate (a commit).
    bulk_lock: futures::lock::Mutex<()>,
    /// Fired (and replaced) by [`Client::stop_media_load`]: the bulk keep
    /// in progress is abandoned.
    bulk_stop: RefCell<Rc<Signal>>,
    /// One media index backfill at a time ([`Client::media_backlog`]).
    /// Taken with no other lock held.
    backfill_lock: futures::lock::Mutex<()>,
    /// The kept total ([`kept::read_index`] over all of `kept-index`) as
    /// the keep path last knew it, so a keep's cap check does not list the
    /// index each time. Set (`Some`) only under the keep lock, by a keep
    /// that listed the index or committed its own record; anything else
    /// that changes `kept-index` (unkeep, sweep, reset, a failed keep's
    /// cleanup of a damaged record) and every new connection or session
    /// clears it (`None`: list again).
    kept_total: Cell<Option<u64>>,
    /// The picture fetch queue and its rate limits (memory only; reset by
    /// teardown), worked by the connection's picture worker.
    pictures: crate::pictures::Pictures,
    #[cfg(test)]
    roots: RefCell<Option<crate::net::tls::Roots>>,
}

impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Inner<B, F, C> {
    /// Abandon a link in progress (its provisioning socket closes and it
    /// releases its store handle).
    fn stop_linking(&self) {
        let stop = self.link_stop.borrow_mut().take();
        if let Some(s) = stop {
            s.fire();
        }
    }

    /// N1: a change of session `s` was written halfway with no way to take
    /// it back. No later commit may make part of it durable (every commit,
    /// so every send's write-ahead commit, is refused, and
    /// [`Client::session`] refuses), and the session ends as after a
    /// failed vault commit: the connection loop stops, and its end (or the
    /// caller's [`Client::lock`], off the loop) tears the session down;
    /// the vault's `Closed` reads `commit failed`. The next unlock starts
    /// from the last commit.
    pub(super) fn end_uncommitted(&self, s: &Session<B>) {
        s.receiver.end_uncommitted();
        self.ended_uncommitted.set(true);
        if let Some(run) = self.running.borrow().as_ref() {
            run.stop.fire();
        }
    }

    /// The end of the connection loop whose stop signal is `stop`, after
    /// [`Self::end_uncommitted`]: the teardown of [`Client::lock`] from
    /// inside the loop's own future, unless somebody else already ends
    /// the session. Exactly one owner tears down and reports `Closed`:
    /// - Our `Running` is still there: nobody else does. It is taken (so
    ///   the vault's `deactivate` never waits for this very loop), then
    ///   the vault session is locked: its `deactivate` tears down and it
    ///   reports `Closed`. Without a vault session, the teardown is here.
    /// - It was taken: [`Client::lock`], [`Client::reset_data`] or the
    ///   vault's own end (`deactivate`) is ending the session and waits
    ///   for this loop's `done`, then tears down itself. Nothing here may
    ///   wait for that owner (the vault's `lock` waits for its session
    ///   future, which waits for this loop): return at once.
    ///
    /// While this end owns the session, [`Self::loop_end`] is set: a
    /// [`Client::lock`] or [`Client::reset_data`] meanwhile finds neither
    /// the pair nor the loop to end and waits for it instead, so it never
    /// tears down, wipes or answers before the vault's goodbye and close.
    /// No deadlock: that wait is never on the loop's own future (both are
    /// calls from outside it), and the vault's close waits for neither.
    async fn end_session_from_loop(&self, stop: &Rc<Signal>) {
        let ours = self
            .running
            .borrow()
            .as_ref()
            .is_some_and(|r| Rc::ptr_eq(&r.stop, stop));
        if !ours {
            return;
        }
        let ended = Rc::new(Signal::default());
        *self.loop_end.borrow_mut() = Some(ended.clone());
        // Fired (and cleared) on every way out, also a drop of this future.
        let _over = LoopEnded {
            slot: &self.loop_end,
            ended,
        };
        drop(self.running.borrow_mut().take());
        self.stop_linking();
        let pair = self.pair.borrow_mut().take();
        match pair {
            Some(p) => p.lock().await,
            None => self.teardown(),
        }
    }

    /// Wait until a loop's end that owns the session ([`Self::loop_end`])
    /// is over (none: at once).
    async fn wait_loop_end(&self) {
        let ending = self.loop_end.borrow().clone();
        if let Some(e) = ending {
            e.wait().await;
        }
    }

    /// Drop every key-bearing handle (zeroized when the last one goes).
    fn teardown(&self) {
        // Running attachment uploads stop at their next poll (spec C1: a
        // lock aborts the upload; its message stays "Not sent").
        for flag in self.upload_slots.borrow().values() {
            flag.set(true);
        }
        self.chat.set(None);
        // An `Rc<Session>` may outlive the session (a call in flight): its
        // unauthenticated socket closes now all the same.
        let session = self.session.borrow_mut().take();
        if let Some(s) = &session {
            s.unauth.close();
            s.receiver.clear_held_state();
            s.member_handles.borrow_mut().clear();
        }
        drop(session);
        *self.store.borrow_mut() = None;
        *self.sink.borrow_mut() = None;
        self.clear_open_cache();
        self.history_progress.set(None);
        self.history_no_key.set(false);
        *self.history_halt.borrow_mut() = Rc::default();
        self.server_offset_ms.clear();
        *self.keep_wake.borrow_mut() = None;
        self.kept_total.set(None);
        // Queued fetches go; one in flight is dropped with the connection
        // (and its result by the worker's session check).
        self.pictures.reset();
    }

    /// Whether message `msg_id` is stored as a tombstone.
    async fn message_deleted(&self, msg_id: &str) -> bool {
        let store = self.store.borrow().clone();
        let Some(store) = store else { return false };
        matches!(find_message(&store, msg_id).await, Ok(Some(m)) if m.deleted)
    }

    /// Forget every decrypted attachment and end every open in progress:
    /// opens (including callers awaiting a shared download) fail with
    /// `NotFound`. Callers that already hold an [`Opened`] keep it.
    fn clear_open_cache(&self) {
        let old = std::mem::take(&mut *self.open_stop.borrow_mut());
        old.fire();
        // Dropped outside the borrows.
        let pending = std::mem::take(&mut *self.pending.borrow_mut());
        let cached = self.open_cache.borrow_mut().take();
        drop((pending, cached));
    }

    /// Download and decrypt `r`, then cache the result under `key` and
    /// retire the pending entry. Runs once per shared download. Abandoned
    /// (transport and `r` dropped, `NotFound`) as soon as `stop` fires.
    async fn fetch_attachment(
        self: Rc<Self>,
        key: String,
        r: AttachmentRef,
        stop: Rc<Signal>,
    ) -> OpenResult {
        let result = unless_stopped(self.download_attachment(&r), &stop).await;
        drop(r);
        match result {
            Some(result) if !stop.is_set() => {
                self.pending.borrow_mut().remove(&key);
                // A delete for everyone while this ran: the bytes are not
                // cached (its cache wipe has passed) nor returned.
                let gone = match kept::parse_attachment_id(&key) {
                    Some((msg_id, _)) => self.message_deleted(msg_id).await,
                    None => false,
                };
                if gone || stop.is_set() {
                    return Err(AttachmentFailure::NotFound);
                }
                if let Ok(o) = &result {
                    self.open_cache.borrow_mut().insert(key, o.clone());
                }
                result
            }
            _ => Err(AttachmentFailure::NotFound),
        }
    }

    async fn download_attachment(&self, r: &AttachmentRef) -> OpenResult {
        // Transferred history without media: nothing to download.
        if r.is_unavailable() {
            return Err(AttachmentFailure::Unavailable);
        }
        // An unusable locator is the pointer's fault, not the network's.
        cdn::cdn_location(r).map_err(|_| AttachmentFailure::Damaged)?;
        let blob = match self.cdn_download(r, max_ciphertext_len(r.size)).await {
            Ok(Download::Ok(blob)) => blob,
            Ok(Download::Gone) => return Err(AttachmentFailure::Gone),
            // The blob cannot match the pointer: never retried.
            Ok(Download::TooLarge) => return Err(AttachmentFailure::Damaged),
            Err(_) => return Err(AttachmentFailure::Network),
        };
        let bytes =
            decrypt_attachment(&blob, &r.key, &r.integrity, r.size).map_err(|e| match e {
                AttachmentError::Damaged => AttachmentFailure::Damaged,
                AttachmentError::TooLarge => AttachmentFailure::TooLarge,
            })?;
        Ok(Opened {
            bytes: Rc::new(bytes),
            content_type: r.content_type.clone(),
        })
    }

    async fn cdn_download(&self, r: &AttachmentRef, max_bytes: u64) -> Result<Download, CoreError> {
        #[cfg(test)]
        {
            let roots = self.roots.borrow().clone();
            if let Some(roots) = roots {
                return cdn::download_with_roots(&self.factory, &self.clock, r, max_bytes, roots)
                    .await;
            }
        }
        cdn::download(&self.factory, &self.clock, r, max_bytes).await
    }
}

/// The network side of the picture worker: the profile fetch on the
/// session's unauthenticated chat (anonymous only, P3) and cdn 0 through
/// the client's transport factory.
struct ClientPictureNet<'a, B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> {
    inner: &'a Inner<B, F, C>,
    unauth: &'a UnauthChat,
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> crate::pictures::PictureNet
    for ClientPictureNet<'_, B, F, C>
{
    async fn profile(
        &self,
        aci: &Aci,
        key: &[u8; 32],
    ) -> Result<Option<crate::profile::ProfileAnswer>, CoreError> {
        crate::profile::fetch_profile(self.unauth, aci, key).await
    }

    async fn download(&self, path: &str) -> Result<Download, CoreError> {
        let max = crate::profile::MAX_PICTURE_BLOB;
        #[cfg(test)]
        {
            let roots = self.inner.roots.borrow().clone();
            if let Some(roots) = roots {
                return cdn::download_cdn0_with_roots(
                    &self.inner.factory,
                    &self.inner.clock,
                    path,
                    max,
                    roots,
                )
                .await;
            }
        }
        cdn::download_cdn0(&self.inner.factory, &self.inner.clock, path, max).await
    }
}

/// The client's attachment [`Uploader`]: [`crate::upload::upload`] through
/// its transport factory (the relay tunnel) and clock.
struct ClientUploader<'a, B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone>(
    &'a Inner<B, F, C>,
);

#[async_trait(?Send)]
impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Uploader
    for ClientUploader<'_, B, F, C>
{
    async fn upload(
        &self,
        form: &crate::upload::UploadForm,
        ciphertext: &[u8],
        progress: &dyn Fn(u64),
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), CoreError> {
        let inner = self.0;
        #[cfg(test)]
        {
            let roots = inner.roots.borrow().clone();
            if let Some(roots) = roots {
                return crate::upload::upload_with_roots(
                    &inner.factory,
                    &inner.clock,
                    form,
                    ciphertext,
                    progress,
                    cancel,
                    roots,
                    crate::upload::CDN2_CHUNK,
                )
                .await;
            }
        }
        crate::upload::upload(
            &inner.factory,
            &inner.clock,
            form,
            ciphertext,
            progress,
            cancel,
        )
        .await
    }
}

/// What [`Client::media_backlog`] answers (JSON: `status` tag, camelCase).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum BacklogAnswer {
    /// No fresh Signal server time yet (never the browser clock): ask
    /// again once connected.
    WaitingForServerTime,
    Ready(MediaBacklog),
}

/// What [`Client::load_media`] answers (JSON: `status` tag, camelCase).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(
    tag = "status",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum LoadAnswer {
    WaitingForServerTime,
    /// A job exists (stop it first); nothing was written.
    AlreadyRunning,
    /// Nothing in the period fits; nothing was written.
    NothingToLoad,
    Started {
        total: u32,
        bytes_total: u64,
    },
}

/// Cheap clonable handle (all clones share one state).
///
/// Call [`Client::lock`] before dropping the last handle: dropping it only
/// signals the connection loop to stop (it winds down asynchronously) and
/// releases this handle's references to the keys.
pub struct Client<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> {
    inner: Rc<Inner<B, F, C>>,
    /// Shared by all clones; its drop (the last handle going away) stops the
    /// connection loop, whose future holds `inner` but not this.
    _handle: Rc<Handle<B, F, C>>,
}

struct Handle<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone>(Rc<Inner<B, F, C>>);

impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Drop for Handle<B, F, C> {
    fn drop(&mut self) {
        let running = self.0.running.borrow_mut().take();
        if let Some(r) = running {
            r.stop.fire();
        }
        // Dropping the session handle ends the vault session (without waiting).
        drop(self.0.pair.borrow_mut().take());
        self.0.stop_linking();
        self.0.teardown();
    }
}

impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Clone for Client<B, F, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _handle: self._handle.clone(),
        }
    }
}

/// Fires its signal when dropped (also when the owning future is dropped
/// without ever being polled).
struct FireOnDrop(Rc<Signal>);

impl Drop for FireOnDrop {
    fn drop(&mut self) {
        self.0.fire();
    }
}

/// The pending read syncs; none stored: empty. A record that does not
/// decode is dropped (read as empty, replaced by the next write): those
/// syncs are lost, the reads themselves are not.
async fn load_read_syncs<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<ReadSyncQueue, CoreError> {
    match store.get_with(NS, K_READ_SYNC, ReadSyncQueue::decode).await {
        Ok(q) => Ok(q.unwrap_or_default()),
        Err(CoreError::Decode(_)) => Ok(ReadSyncQueue::default()),
        Err(e) => Err(e),
    }
}

/// [`store_read_syncs`] unless the store was wiped (unlinked): checked and
/// written under the persist lock, which [`Receiver::wipe`] takes, so the
/// record never lands in a cleared store. The caller holds the commit gate
/// and the read sync lock (taken before the persist lock) and commits.
async fn store_read_syncs_unless_wiped<B: KvBackend + Clone>(
    s: &Session<B>,
    q: &ReadSyncQueue,
) -> Result<(), CoreError> {
    let _p = s.receiver.persist_lock().lock().await;
    if s.receiver.is_wiped() {
        return Err(CoreError::Storage("store wiped (unlinked)".into()));
    }
    store_read_syncs(&s.store, q).await
}

/// Stage `q` as the pending read syncs (deleted when empty); the caller
/// commits.
async fn store_read_syncs<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    q: &ReadSyncQueue,
) -> Result<(), CoreError> {
    if q.entries.is_empty() {
        store.delete(NS, K_READ_SYNC).await
    } else {
        store.put_encoded(NS, K_READ_SYNC, &q.encode()?).await
    }
}

fn emit(sink: &EventSink, e: &Event) {
    // Core only: never serialized (`drop_taken_back` removes it first).
    if matches!(e, Event::ReactionTakenBack { .. }) {
        return;
    }
    sink(serde_json::to_string(e).expect("events serialize"));
}

/// After a committed removal: a `MessageUpdated` for each reply whose
/// copied quote of the removed message was wiped (`cleared`, the records
/// as written; the UI drops the ones it has not loaded). A view whose
/// kept flags cannot be read is skipped: the next page shows it.
async fn emit_cleared<B: KvBackend + Clone>(
    sink: &EventSink,
    store: &EncryptedStore<B>,
    own: Option<&str>,
    cleared: &[Message],
) {
    for r in cleared {
        if let Ok(message) = kept::message_view(store, own, r).await {
            emit(sink, &Event::MessageUpdated { message });
        }
    }
}

/// Value of `name` in `name:value` header lines (case-insensitive).
pub(crate) fn header_value<'a>(headers: &'a [String], name: &str) -> Option<&'a str> {
    headers.iter().find_map(|h| {
        let (n, v) = h.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn base_headers() -> Vec<(String, String)> {
    vec![("User-Agent".into(), USER_AGENT.into())]
}

/// libsignal-net's authenticated chat headers (`ChatHeaders::Auth` +
/// user agent); Desktop has stories disabled by default here.
fn auth_headers(account: &Account) -> zeroize::Zeroizing<Vec<(String, String)>> {
    zeroize::Zeroizing::new(vec![
        (
            "Authorization".into(),
            basic_auth_header(account).to_string(),
        ),
        ("X-Signal-Receive-Stories".into(), "false".into()),
        ("User-Agent".into(), USER_AGENT.into()),
    ])
}

/// One open's or keep's share of an attachment's cancel signal
/// ([`Inner::attachment_cancels`]); the entry goes with its last user.
struct CancelShare<'a> {
    map: &'a RefCell<HashMap<String, (Rc<Signal>, usize)>>,
    key: String,
    signal: Rc<Signal>,
}

impl<'a> CancelShare<'a> {
    fn new(map: &'a RefCell<HashMap<String, (Rc<Signal>, usize)>>, key: String) -> Self {
        let signal = {
            let mut m = map.borrow_mut();
            let e = m
                .entry(key.clone())
                .or_insert_with(|| (Rc::new(Signal::default()), 0));
            e.1 += 1;
            e.0.clone()
        };
        Self { map, key, signal }
    }
}

impl Drop for CancelShare<'_> {
    fn drop(&mut self) {
        let mut m = self.map.borrow_mut();
        let last = match m.get_mut(&self.key) {
            Some(e) if Rc::ptr_eq(&e.0, &self.signal) => {
                e.1 -= 1;
                e.1 == 0
            }
            _ => false,
        };
        if last {
            m.remove(&self.key);
        }
    }
}

/// A conversation's attachment upload slot ([`Inner::upload_slots`]) and
/// its cancel flag; freed when dropped.
pub(crate) struct UploadSlot<'a> {
    map: &'a RefCell<HashMap<String, Rc<Cell<bool>>>>,
    key: String,
    cancelled: Rc<Cell<bool>>,
}

impl<'a> UploadSlot<'a> {
    /// `None` when an upload of conversation `key` already runs.
    fn take(map: &'a RefCell<HashMap<String, Rc<Cell<bool>>>>, key: String) -> Option<Self> {
        let mut m = map.borrow_mut();
        if m.contains_key(&key) {
            return None;
        }
        let cancelled = Rc::new(Cell::new(false));
        m.insert(key.clone(), cancelled.clone());
        drop(m);
        Some(Self {
            map,
            key,
            cancelled,
        })
    }
}

impl Drop for UploadSlot<'_> {
    fn drop(&mut self) {
        let mut m = self.map.borrow_mut();
        if m.get(&self.key)
            .is_some_and(|c| Rc::ptr_eq(c, &self.cancelled))
        {
            m.remove(&self.key);
        }
    }
}

/// Clears [`Inner::link_stop`] when linking ends (if it is still ours).
struct LinkingGuard<'a>(&'a RefCell<Option<Rc<Signal>>>, Rc<Signal>);

impl Drop for LinkingGuard<'_> {
    fn drop(&mut self) {
        let mut slot = self.0.borrow_mut();
        if slot.as_ref().is_some_and(|s| Rc::ptr_eq(s, &self.1)) {
            *slot = None;
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkResult {
    uuid: String,
    pni: Option<String>,
    device_id: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyCounts {
    count: u64,
    pq_count: u64,
}

impl<B, F, C> Client<B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    fn with_store(factory: F, clock: C, store: Option<EncryptedStore<B>>) -> Self {
        let inner = Rc::new(Inner {
            factory,
            clock,
            store: RefCell::new(store.map(Rc::new)),
            session: RefCell::new(None),
            chat: SharedChat::default(),
            sink: RefCell::new(None),
            title_failures: Cell::new(0),
            running: RefCell::new(None),
            link_stop: RefCell::new(None),
            pair: RefCell::new(None),
            loop_end: RefCell::new(None),
            ended_uncommitted: Rc::default(),
            open_cache: RefCell::new(OpenCache::new(OPEN_CACHE_BYTES)),
            pending: RefCell::new(HashMap::new()),
            open_stop: RefCell::default(),
            keep_lock: futures::lock::Mutex::new(()),
            kept_cap: Cell::new(KEPT_CAP_BYTES),
            kept_chunk: Cell::new(KEPT_CHUNK_BYTES),
            tombstone_day: Cell::new(None),
            history: RefCell::new(None),
            history_progress: Cell::new(None),
            attachment_cancels: RefCell::default(),
            upload_slots: RefCell::default(),
            history_no_key: Cell::new(false),
            history_halt: RefCell::default(),
            connections: Pulse::default(),
            read_sync_wake: Pulse::default(),
            action_wake: Pulse::default(),
            read_syncs_dropped_full: Cell::new(0),
            receipts_dropped_full: Cell::new(0),
            actions_quarantined: Cell::new(0),
            read_syncs_given_up: Cell::new(0),
            server_offset_ms: Rc::default(),
            keep_wake: RefCell::new(None),
            bulk_lock: futures::lock::Mutex::new(()),
            bulk_stop: RefCell::default(),
            backfill_lock: futures::lock::Mutex::new(()),
            kept_total: Cell::new(None),
            pictures: Default::default(),
            #[cfg(test)]
            roots: RefCell::new(None),
        });
        Self {
            _handle: Rc::new(Handle(inner.clone())),
            inner,
        }
    }

    /// Whether a store (header) exists in `backend`. Native tests only: the
    /// browser keeps no local store.
    #[cfg(test)]
    pub async fn is_initialized(backend: &B) -> Result<bool, CoreError> {
        EncryptedStore::is_initialized(backend).await
    }

    /// Create a new, empty passphrase-sealed store (native tests only).
    #[cfg(test)]
    pub async fn create(
        backend: B,
        factory: F,
        clock: C,
        passphrase: &str,
    ) -> Result<Self, CoreError> {
        let store = EncryptedStore::create(backend, passphrase).await?;
        Ok(Self::with_store(factory, clock, Some(store)))
    }

    #[cfg(test)]
    pub(crate) async fn create_with_params(
        backend: B,
        factory: F,
        clock: C,
        passphrase: &str,
        params: crate::store::crypto::KdfParams,
    ) -> Result<Self, CoreError> {
        let store = EncryptedStore::create_with(backend, passphrase, params).await?;
        Ok(Self::with_store(factory, clock, Some(store)))
    }

    #[cfg(test)]
    pub(crate) fn set_test_roots(&self, roots: crate::net::tls::Roots) {
        *self.inner.roots.borrow_mut() = Some(roots);
    }

    #[cfg(test)]
    pub(crate) fn set_open_cache_cap(&self, cap: usize) {
        self.inner.open_cache.borrow_mut().cap = cap;
    }

    #[cfg(test)]
    pub(crate) fn set_kept_limits(&self, cap: u64, chunk: usize) {
        self.inner.kept_cap.set(cap);
        self.inner.kept_chunk.set(chunk);
    }

    /// Plaintext bytes currently in the open-attachment cache.
    #[cfg(test)]
    pub(crate) fn open_cache_bytes(&self) -> usize {
        self.inner.open_cache.borrow().bytes
    }

    /// Unlock an existing sealed store; loads the account if one is linked
    /// (native tests only).
    #[cfg(test)]
    pub async fn unlock(
        backend: B,
        factory: F,
        clock: C,
        passphrase: &str,
    ) -> Result<Self, CoreError> {
        let store = EncryptedStore::unlock(backend, passphrase).await?;
        let client = Self::with_store(factory, clock, Some(store));
        let store = client.store()?;
        if let Some(stored) = store.get::<StoredAccount>(NS, K_ACCOUNT).await? {
            let session = Session::new(
                store,
                &stored,
                client.inner.chat.clone(),
                client.inner.server_offset_ms.clone(),
                ClientGroupEnv::shared(&client.inner),
                client.inner.unauth_chat(),
            )?;
            let session = Rc::new(session);
            *client.inner.session.borrow_mut() = Some(session.clone());
            // Groups stored before the `groupidx` index existed get their
            // entry now, once per vault (a persisted marker), so a private
            // reply resolves on the first page. A failure (storage) is
            // retried before each connection ([`Inner::run`]); unlocking
            // does not fail for it.
            let _ = session.receiver.ensure_group_index().await;
        }
        Ok(client)
    }

    pub fn is_linked(&self) -> bool {
        self.inner.session.borrow().is_some()
    }

    fn store(&self) -> Result<Rc<EncryptedStore<B>>, CoreError> {
        self.inner.store.borrow().clone().ok_or_else(locked)
    }

    /// The open session; refused as locked once it ended uncommitted
    /// (N1: nothing more may be sent with its keys, see
    /// [`Inner::end_uncommitted`]), also before it is torn down.
    fn session(&self) -> Result<Rc<Session<B>>, CoreError> {
        if self.inner.store.borrow().is_none() {
            return Err(locked());
        }
        let session = self.inner.session.borrow().clone().ok_or_else(not_linked)?;
        if session.receiver.is_uncommitted() {
            return Err(locked());
        }
        Ok(session)
    }

    /// Link this browser as a secondary device; `on_url` receives the
    /// `sgnl://linkdevice` URL to show as a QR code. Resolves once linked.
    ///
    /// With `with_history` the URL lists the `backup5` capability and the
    /// phone's transfer key is kept in the vault; the transfer itself (wait,
    /// download, verify, import) runs inside the [`Self::connect`] future
    /// (see [`Self::history_status`]). `window_days`: how much history to
    /// import, `None` = everything, else 7, 45 or 365 days (anything else is
    /// rejected before linking starts); kept with the request in the vault
    /// (`import/requested`).
    ///
    /// [`Self::lock`] abandons it at any point (`Err`): the provisioning
    /// socket closes, so a later scan of the shown QR links nothing, and the
    /// store is only taken once the primary's envelope has arrived.
    pub async fn start_linking(
        &self,
        device_name: &str,
        with_history: bool,
        window_days: Option<u32>,
        on_url: &dyn Fn(&str),
    ) -> Result<(), CoreError> {
        let window = HistoryWindow::from_days(window_days)?;
        if self.inner.store.borrow().is_none() {
            return Err(locked());
        }
        if self.is_linked() {
            return Err(perr("already linked"));
        }
        if self.inner.link_stop.borrow().is_some() {
            return Err(perr("linking already in progress"));
        }
        let stop = Rc::new(Signal::default());
        *self.inner.link_stop.borrow_mut() = Some(stop.clone());
        let _guard = LinkingGuard(&self.inner.link_stop, stop.clone());
        unless_stopped(self.link(device_name, with_history, window, on_url), &stop)
            .await
            .unwrap_or_else(|| Err(locked()))
    }

    async fn link(
        &self,
        device_name: &str,
        with_history: bool,
        window: HistoryWindow,
        on_url: &dyn Fn(&str),
    ) -> Result<(), CoreError> {
        let inner = &self.inner;
        let data = inner
            .with_chat(PROVISIONING_PATH, &base_headers(), |chat| {
                provision(chat, with_history, on_url)
            })
            .await?;
        // Only now: no store handle (DEK) is held while the QR is shown.
        let store = self.store()?;

        let mut rng = SystemRng;
        let keys = LinkKeys::generate(&data, &mut rng)?;
        let body = link_request_body(&data, &keys, device_name, &mut rng)?.to_string();
        let auth = link_basic_auth_header(&data.aci, &keys);
        let resp = inner
            .with_chat(CHAT_PATH, &base_headers(), |chat| async move {
                chat.request(
                    "PUT",
                    "/v1/devices/link",
                    vec![
                        format!("authorization:{}", auth.as_str()),
                        "content-type:application/json; charset=utf-8".into(),
                    ],
                    Some(body.into_bytes()),
                )
                .await
            })
            .await?;
        let device_id = check_link_response(&data, resp)?;

        let stored = StoredAccount::new(&data, &keys, device_id, with_history);
        persist_link(&store, &data, &keys, &stored, window).await?;
        let session = Rc::new(Session::new(
            store.clone(),
            &stored,
            inner.chat.clone(),
            inner.server_offset_ms.clone(),
            ClientGroupEnv::shared(inner),
            inner.unauth_chat(),
        )?);
        // `lock()` while linking: the link is stored, but stay locked. No
        // await between this check and the assignment, so a lock cannot
        // slip in and leave a live session behind.
        if !inner
            .store
            .borrow()
            .as_ref()
            .is_some_and(|s| Rc::ptr_eq(s, &store))
        {
            return Err(locked());
        }
        *inner.session.borrow_mut() = Some(session.clone());
        // A new vault has no group before the index: this only writes the
        // marker ([`Receiver::ensure_group_index`]).
        let _ = session.receiver.ensure_group_index().await;
        inner
            .history_no_key
            .set(with_history && data.ephemeral_backup_key.is_none());

        // Desktop `registerKeys` after linking; PNI failures are tolerated
        // there too. Not fatal: `connect` refills missing keys.
        let headers = auth_headers(&session.account);
        let s = session.clone();
        let _ = inner
            .with_chat(CHAT_PATH, &headers, |chat| async move {
                upload_prekeys(&s, &chat, IdentityKind::Aci, true, true).await?;
                if s.pni_stores.is_some() {
                    let _ = upload_prekeys(&s, &chat, IdentityKind::Pni, true, true).await;
                }
                Ok(())
            })
            .await;
        Ok(())
    }

    /// Start the authenticated connection loop. Returns the future that runs
    /// it (spawn it); it ends on [`Self::lock`] or when unlinked.
    pub fn connect(&self, on_event: EventSink) -> Result<LocalBoxFuture<'static, ()>, CoreError> {
        let session = self.session()?;
        if self.inner.running.borrow().is_some() {
            return Err(perr("already connected"));
        }
        let stop = Rc::new(Signal::default());
        let done = Rc::new(Signal::default());
        *self.inner.running.borrow_mut() = Some(Running {
            stop: stop.clone(),
            done: done.clone(),
        });
        *self.inner.sink.borrow_mut() = Some(on_event.clone());
        let inner = self.inner.clone();
        // `done` fires when the loop ends or the future is dropped, even
        // unpolled, so `lock()` never waits for a loop that cannot run.
        let done = FireOnDrop(done);
        Ok(async move {
            let _done = done;
            // The history job lives as long as the connection loop: a lock or
            // an unlink drops it (its vault state stays for the next session).
            // A paused job (network or storage failure) runs again after the
            // next reconnect, unless the user stopped it in this session.
            let run = inner.run(&session, &stop, &on_event);
            let halt = inner.history_halt.borrow().clone();
            let history = async {
                loop {
                    match inner.history(&session).await {
                        HistoryEnd::Paused => inner.history_retry_wait(&halt).await,
                        HistoryEnd::Rejected => inner.history_rejected_wait(&halt).await,
                        HistoryEnd::Over | HistoryEnd::Stopped => break,
                    }
                    if halt.is_set() {
                        break;
                    }
                }
                futures::future::pending::<()>().await;
            };
            pin_mut!(run, history);
            select(run, history).await;
            // Stopped by a change written halfway on this loop (N1): the
            // session ends here, as after a failed vault commit.
            if session.receiver.is_uncommitted() {
                inner.end_session_from_loop(&stop).await;
            }
        }
        .boxed_local())
    }

    /// How many conversation updates were not shown in this client's
    /// lifetime because a stored record could not be read (storage
    /// failures while titling after an import batch or an auto-keep
    /// change). Content-free: a count, nothing is logged.
    pub fn title_read_failures(&self) -> u64 {
        self.inner.title_failures.get()
    }

    /// Read receipts not queued because [`crate::send::queue::MAX_RECEIPT_ENTRIES`]
    /// were queued already (their messages stay read). Content-free: a
    /// count, nothing is logged.
    pub fn receipts_dropped_full(&self) -> u64 {
        self.inner.receipts_dropped_full.get()
    }

    /// Read syncs dropped in this client's lifetime because the queue was
    /// full ([`crate::model::MAX_PENDING_READ_SYNCS`]; the oldest go).
    /// Content-free: a count, nothing is logged.
    pub fn read_syncs_dropped_full(&self) -> u64 {
        self.inner.read_syncs_dropped_full.get()
    }

    /// Damaged action queue records moved to a quarantine key in this
    /// client's lifetime (their bytes kept there unchanged; an empty queue
    /// started). Content-free: a count, nothing is logged.
    pub fn actions_quarantined(&self) -> u64 {
        self.inner.actions_quarantined.get()
    }

    /// Read syncs dropped in this client's lifetime after their message
    /// failed [`READ_SYNC_MAX_ATTEMPTS`] times in a row permanently (an HTTP
    /// 4xx other than 408/429, or an error that is neither a network nor a
    /// storage error). Content-free.
    pub fn read_syncs_given_up(&self) -> u64 {
        self.inner.read_syncs_given_up.get()
    }

    /// Whether a history transfer runs now, and its last progress in this
    /// session (also emitted as [`Event::HistoryProgress`] to the
    /// [`Self::connect`] sink).
    pub fn history_status(&self) -> HistoryStatus {
        HistoryStatus {
            running: self.inner.history.borrow().is_some(),
            progress: self.inner.history_progress.get(),
        }
    }

    /// Skip the history transfer while it still waits for the phone: end
    /// the wait and delete the transfer key and marker. `Ok` also when no
    /// transfer runs and none was started. Refused (an error, nothing
    /// changes) once the archive's locator is saved, i.e. from the download
    /// on: deleting the state then would leave a half-done import that can
    /// never resume (use [`Self::stop_history`]). Fails when locked.
    pub async fn skip_history(&self) -> Result<(), CoreError> {
        let not_now = || perr("history: only the wait for the phone can be skipped");
        let past_waiting = |p: Option<HistoryProgress>| {
            p.is_some_and(|p| {
                matches!(
                    p.phase,
                    HistoryPhase::Downloading | HistoryPhase::Verifying | HistoryPhase::Importing
                )
            })
        };
        let store = self.store()?;
        let running = self.inner.history.borrow().is_some();
        if (running && past_waiting(self.inner.history_progress.get()))
            || load_state(&store).await?.is_some()
        {
            return Err(not_now());
        }
        drop(store);
        let job = self
            .inner
            .history
            .borrow()
            .as_ref()
            .map(|j| (j.skip.clone(), j.done.clone()));
        if let Some((skip, done)) = job {
            skip.fire();
            done.wait().await;
        }
        // The wait may have ended with a locator just before the skip: then
        // the download had begun and the state stays for a resume.
        if past_waiting(self.inner.history_progress.get()) {
            return Err(not_now());
        }
        let store = self.store()?;
        clear_state(&store).await?;
        self.inner.commit_then(&store, || {}).await?;
        self.inner.history_progress.set(None);
        Ok(())
    }

    /// Stop the history transfer of this session (the wait, a download, the
    /// verification or the import), keeping its vault state and key, as a
    /// lock does: the next session resumes it (the import after its last
    /// committed batch); a reconnect in this session does not. `Ok` also
    /// when none runs. Fails when locked.
    pub async fn stop_history(&self) -> Result<(), CoreError> {
        self.store()?;
        // Not restarted after a reconnect in this session either.
        self.inner.history_halt.borrow().fire();
        let job = self
            .inner
            .history
            .borrow()
            .as_ref()
            .map(|j| (j.skip.clone(), j.done.clone()));
        if let Some((stop, done)) = job {
            // The job ends at once on this signal, before it writes anything
            // more; the state is only deleted by `skip_history`.
            stop.fire();
            done.wait().await;
        }
        Ok(())
    }

    /// Conversations, newest first (JSON array of [`crate::model::Conversation`]),
    /// with titles computed from the name records ([`crate::names`]).
    /// Chats deleted on our phone (hidden until their next message;
    /// signal-facts 7.3) are not listed, unless pinned. A pinned chat with
    /// no stored conversation is listed as an empty placeholder (never
    /// stored; signal-facts §7.8, [`crate::receive::pinned_placeholders`]).
    /// The UI groups the pinned rows (`pinned`).
    pub async fn conversations(&self) -> Result<String, CoreError> {
        let store = self.store()?;
        // No session (no account linked): no conversation is ours ("" is
        // no ACI).
        let own = self.inner.own_aci().unwrap_or_default();
        let mut convs = list_titled_conversations(&store, &own).await?;
        let listed: std::collections::BTreeSet<String> =
            convs.iter().map(|c| c.id.clone()).collect();
        convs.extend(crate::receive::pinned_placeholders(&store, &own, &listed).await?);
        convs.retain(|c| c.hidden != Some(true));
        convs.sort_by(|a, b| b.last_ts.cmp(&a.last_ts).then_with(|| a.id.cmp(&b.id)));
        serde_json::to_string(&convs).map_err(storage)
    }

    /// Up to `limit` messages of `conv_id` sent before `before_ts`, oldest
    /// first (JSON array of [`MessageView`]).
    pub async fn messages(
        &self,
        conv_id: &str,
        before_ts: u64,
        limit: usize,
    ) -> Result<String, CoreError> {
        let store = self.store()?;
        let all: Vec<Message> = list_messages(&store, conv_id).await?;
        let mut msgs: Vec<&Message> = all.iter().filter(|m| m.ts < before_ts).collect();
        msgs.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));
        msgs.truncate(limit);
        msgs.reverse();
        // `kept-index` is small and may be listed (`kept` never is).
        let kept = if msgs.iter().any(|m| !m.attachments.is_empty()) {
            kept::kept_ids(&store).await?
        } else {
            HashSet::new()
        };
        let mut views: Vec<MessageView> = Vec::with_capacity(msgs.len());
        // One cache for the page: the quotes of an original in this
        // conversation are answered from the listing above (no read per
        // reply); the names, and the chain of each private reply, are
        // prefetched together before the views are built.
        let own = self.inner.own_aci();
        let mut names = crate::receive::MemberNames::for_account(own.as_deref())
            .with_conversation(conv_id, &all);
        crate::receive::prefetch_page(&store, &msgs).await;
        for m in msgs {
            let v = kept::view_with(m, &kept);
            views.push(crate::receive::with_member_names(&store, m, v, &mut names).await);
        }
        serde_json::to_string(&views).map_err(storage)
    }

    /// Attachment `index` of message `msg_id`, decrypted (see the module
    /// docs, "Opening attachments").
    pub async fn open_attachment(&self, msg_id: &str, index: u32) -> OpenResult {
        let share = CancelShare::new(&self.inner.attachment_cancels, attachment_id(msg_id, index));
        // Cancelled: this open is dropped. As its download's last waiter it
        // drops the download too (transport closed); nothing is cached.
        unless_stopped(self.inner.open(msg_id, index), &share.signal)
            .await
            .unwrap_or(Err(AttachmentFailure::Cancelled))
    }

    /// Cancel the UI's open and keep of attachment `index` of `msg_id` in
    /// progress: they fail with `Cancelled`. A running download is dropped
    /// at once; an open leaves nothing cached, a keep deletes what it wrote
    /// (see `Inner::keep_with`). Nothing happens when none runs (a later
    /// open or keep is not affected).
    pub fn cancel_attachment(&self, msg_id: &str, index: u32) {
        let entry = self
            .inner
            .attachment_cancels
            .borrow_mut()
            .remove(&attachment_id(msg_id, index));
        if let Some((signal, _)) = entry {
            signal.fire();
        }
    }

    /// Keep attachment `index` of `msg_id` in the vault (see the module docs,
    /// "Keeping attachments"). `Ok` once the copy is complete and committed,
    /// or if it was already kept.
    pub async fn keep_attachment(&self, msg_id: &str, index: u32) -> Result<(), KeepFailure> {
        let share = CancelShare::new(&self.inner.attachment_cancels, attachment_id(msg_id, index));
        let r = self.inner.keep_with(msg_id, index, &share.signal).await;
        match r {
            // A lock wins over the cancel (`NotFound`).
            Err(KeepFailure::Network) if share.signal.is_set() => Err(KeepFailure::Cancelled),
            r => r,
        }
    }

    /// Delete the kept copy of attachment `index` of `msg_id` (and any
    /// partial one). `Ok` also if nothing was kept.
    pub async fn unkeep_attachment(&self, msg_id: &str, index: u32) -> Result<(), KeepFailure> {
        self.inner.unkeep(msg_id, index).await
    }

    /// Turn "keep media automatically" of conversation `conv_id` on or off
    /// (emits `ConversationUpdated`); off also drops its pending queue
    /// entries (a keep already running finishes). Fails with `NotFound` for an unknown
    /// conversation or a locked or unlinked client, `Network` if the vault
    /// write failed.
    pub async fn set_auto_keep(&self, conv_id: &str, on: bool) -> Result<(), KeepFailure> {
        let s = self.session().map_err(|_| KeepFailure::NotFound)?;
        let conv = s
            .receiver
            .set_auto_keep(conv_id, on)
            .await
            .map_err(|_| KeepFailure::Network)?
            .ok_or(KeepFailure::NotFound)?;
        s.receiver
            .commit()
            .await
            .map_err(|_| KeepFailure::Network)?;
        // The title the UI sees; reading it cannot undo the committed change.
        // If its name record cannot be read (a storage failure), the change
        // stands and is reported as done; only the event is skipped (never
        // a fallback title).
        let conv = match self.store() {
            Ok(store) => titled(&store, &s.receiver.our_aci_str(), conv).await.ok(),
            Err(_) => Some(conv),
        };
        if conv.is_none() {
            self.inner.count_title_failure();
        }
        let sink = self.inner.sink.borrow().clone();
        if let (Some(sink), Some(conv)) = (sink, conv) {
            emit(&sink, &Event::ConversationUpdated { conversation: conv });
        }
        Ok(())
    }

    /// The media picker's table (see the module docs, "Loading media from
    /// the history"). Runs the media index backfill first if this vault
    /// never ran it (reported as [`Event::MediaBackfillProgress`] to the
    /// [`Self::connect`] sink). Needs fresh Signal server time; without it
    /// the answer is [`BacklogAnswer::WaitingForServerTime`] (ask again once
    /// connected), given before any listing. Index entries that do not decode are skipped and counted
    /// ([`MediaBacklog::damaged`]). Fails when locked or not linked.
    pub async fn media_backlog(&self) -> Result<BacklogAnswer, CoreError> {
        let s = self.session()?;
        // Once per vault: then a single read of its marker.
        self.ensure_media_index(&s).await?;
        // No listing while waiting (the dialog asks again every few seconds).
        if !self.has_fresh_server_time() {
            return Ok(BacklogAnswer::WaitingForServerTime);
        }
        let (entries, damaged) = media::list_entries_lenient(&s.store).await?;
        let (kept, remaining) = self.kept_and_remaining(&s.store).await?;
        // Read only now: the listing may have taken a while.
        let Some(now) = self
            .inner
            .server_offset_ms
            .fresh_now_ms(self.inner.clock.now_ms())
        else {
            return Ok(BacklogAnswer::WaitingForServerTime);
        };
        Ok(BacklogAnswer::Ready(media::backlog(
            &entries, &kept, now, remaining, damaged,
        )))
    }

    /// Start the bulk load of the last `days` days (1 to
    /// [`media::MEDIA_WINDOW_DAYS`], else an error) of media, newest first,
    /// at most `max_bytes` and never past the kept media cap: writes the
    /// bulk job (`bulk-keep`) and wakes the connection's keep worker, which
    /// works it (also after a reload, until it is done or stopped). Emits
    /// the job's first [`Event::MediaLoadProgress`]. Needs fresh Signal
    /// server time ([`LoadAnswer::WaitingForServerTime`] otherwise). Writes
    /// nothing when a job exists ([`LoadAnswer::AlreadyRunning`]) or
    /// nothing is selected ([`LoadAnswer::NothingToLoad`]). Fails when
    /// locked or not linked.
    pub async fn load_media(&self, days: u32, max_bytes: u64) -> Result<LoadAnswer, CoreError> {
        if !(1..=media::MEDIA_WINDOW_DAYS).contains(&days) {
            return Err(perr("media load: days out of range"));
        }
        let s = self.session()?;
        self.ensure_media_index(&s).await?;
        let (job, cursor) = {
            let _b = self.inner.bulk_lock.lock().await;
            if media::has_job(&s.store).await? {
                return Ok(LoadAnswer::AlreadyRunning);
            }
            if !self.has_fresh_server_time() {
                return Ok(LoadAnswer::WaitingForServerTime);
            }
            let (entries, _) = media::list_entries_lenient(&s.store).await?;
            let (kept, remaining) = self.kept_and_remaining(&s.store).await?;
            let Some(now) = self
                .inner
                .server_offset_ms
                .fresh_now_ms(self.inner.clock.now_ms())
            else {
                return Ok(LoadAnswer::WaitingForServerTime);
            };
            let items = media::select(&entries, &kept, now, days, max_bytes.min(remaining));
            if items.is_empty() {
                return Ok(LoadAnswer::NothingToLoad);
            }
            let job = BulkJob::V1 {
                job_id: rand_core09::RngCore::next_u64(&mut SystemRng),
                items,
            };
            {
                let _p = s.receiver.persist_lock().lock().await;
                if s.receiver.is_wiped() {
                    return Err(locked());
                }
                media::put_job(&s.store, &job).await?;
            }
            s.receiver.commit().await?;
            let cursor = BulkCursor {
                job_id: job.job_id(),
                ..Default::default()
            };
            (job, cursor)
        };
        let progress = BulkProgress::of(&job, &cursor);
        let sink = self.inner.sink.borrow().clone();
        if let Some(sink) = sink {
            emit(&sink, &progress.event());
        }
        let wake = self.inner.keep_wake.borrow().clone();
        if let Some(wake) = wake {
            let _ = wake.unbounded_send(KeepWake::Bulk);
        }
        Ok(LoadAnswer::Started {
            total: progress.total,
            bytes_total: progress.bytes_total,
        })
    }

    /// Stop the bulk load: deletes its job (an attachment being loaded is
    /// abandoned and its partial copy deleted). What is kept stays kept;
    /// the auto-keep queue is not touched. `Ok` also when no job exists.
    /// Fails when locked or not linked.
    pub async fn stop_media_load(&self) -> Result<(), CoreError> {
        let s = self.session()?;
        let _b = self.inner.bulk_lock.lock().await;
        let halt = std::mem::take(&mut *self.inner.bulk_stop.borrow_mut());
        halt.fire();
        {
            let _p = s.receiver.persist_lock().lock().await;
            if s.receiver.is_wiped() {
                return Err(locked());
            }
            media::delete_job(&s.store).await?;
        }
        s.receiver.commit().await
    }

    /// The bulk load's progress, if a job exists (`None`: none). Fails when
    /// locked or not linked, or when the job record cannot be read.
    pub async fn media_load_status(&self) -> Result<Option<BulkProgress>, CoreError> {
        let s = self.session()?;
        Ok(media::load_job(&s.store)
            .await?
            .map(|(job, c)| BulkProgress::of(&job, &c)))
    }

    /// Whether fresh Signal server time is known now.
    fn has_fresh_server_time(&self) -> bool {
        self.inner
            .server_offset_ms
            .fresh_now_ms(self.inner.clock.now_ms())
            .is_some()
    }

    /// The kept attachment ids (damaged records included: they are not
    /// offered again) and what is left under the cap
    /// ([`kept::read_index`]: damaged records at their declared size).
    async fn kept_and_remaining(
        &self,
        store: &EncryptedStore<B>,
    ) -> Result<(HashSet<String>, u64), CoreError> {
        let index = kept::read_index(store, None).await?;
        let remaining = self.inner.kept_cap.get().saturating_sub(index.total);
        let mut ids = index.kept;
        ids.extend(index.damaged);
        Ok((ids, remaining))
    }

    /// Run the media index backfill if this vault never finished it.
    async fn ensure_media_index(&self, s: &Session<B>) -> Result<(), CoreError> {
        let _b = self.inner.backfill_lock.lock().await;
        if media::is_backfilled(&s.store).await? {
            return Ok(());
        }
        let pacer = Pacer::new(&self.inner.clock);
        let vault = LiveVault {
            inner: &self.inner,
            session: s,
            pacer: &pacer,
            swept_at: Cell::new(None),
        };
        let sink = self.inner.sink.borrow().clone();
        let progress = |p: BackfillProgress| {
            if let Some(sink) = &sink {
                emit(
                    sink,
                    &Event::MediaBackfillProgress {
                        conversations_done: p.conversations_done,
                        conversations_total: p.conversations_total,
                        messages_done: p.messages_done,
                    },
                );
            }
        };
        media::backfill(&vault, &progress).await.map(|_| ())
    }

    /// The theme in effect: [`ThemeMode::Light`] or [`ThemeMode::Dark`].
    /// Dark when none was set, and for a stored [`ThemeMode::System`] (from an
    /// earlier build; the record is left as it is). Fails when locked or when
    /// the stored record cannot be decoded.
    pub async fn theme(&self) -> Result<ThemeMode, CoreError> {
        let store = self.store()?;
        let rec = store
            .get_with(NS_SETTINGS, K_THEME, ThemeRecord::decode)
            .await?;
        Ok(match rec.map(ThemeRecord::mode) {
            Some(ThemeMode::Light) => ThemeMode::Light,
            Some(ThemeMode::Dark | ThemeMode::System) | None => ThemeMode::Dark,
        })
    }

    /// Store the theme setting (Light or Dark) as `settings/theme`
    /// ([`ThemeRecord::V1`]) and commit it (through the receiver's commit gate
    /// when linked). Works once the vault session is active, linked or not;
    /// fails when locked and for [`ThemeMode::System`] (no longer a choice).
    pub async fn set_theme(&self, mode: ThemeMode) -> Result<(), CoreError> {
        if mode == ThemeMode::System {
            return Err(CoreError::Protocol(
                "theme: only light or dark can be stored".into(),
            ));
        }
        let store = self.store()?;
        let bytes = ThemeRecord::V1 { mode }.encode()?;
        store.put_encoded(NS_SETTINGS, K_THEME, &bytes).await?;
        self.inner.commit_then(&store, || {}).await
    }

    /// Whether notifications are on (`settings/notify`, [`NotifyRecord`]).
    /// Off when none was set. Fails when locked or when the stored record
    /// cannot be decoded (it is not read as off).
    pub async fn get_notify(&self) -> Result<bool, CoreError> {
        let store = self.store()?;
        let rec = store
            .get_with(NS_SETTINGS, K_NOTIFY, NotifyRecord::decode)
            .await?;
        Ok(rec.is_some_and(NotifyRecord::on))
    }

    /// Store the notifications setting as `settings/notify`
    /// ([`NotifyRecord::V1`]) and commit it (through the receiver's commit
    /// gate when linked). Works once the vault session is active, linked or
    /// not; fails when locked.
    pub async fn set_notify(&self, on: bool) -> Result<(), CoreError> {
        let store = self.store()?;
        let bytes = NotifyRecord::V1 { on }.encode()?;
        store.put_encoded(NS_SETTINGS, K_NOTIFY, &bytes).await?;
        self.inner.commit_then(&store, || {}).await
    }

    /// What notifications show (`settings/notify-content`,
    /// [`NotifyContentRecord`]): [`NotifyContent::NoNameOrMessage`] when
    /// none was set. Fails when locked or when the stored record cannot be
    /// decoded (it is not read as a choice).
    pub async fn get_notify_content(&self) -> Result<NotifyContent, CoreError> {
        let store = self.store()?;
        let rec = store
            .get_with(NS_SETTINGS, K_NOTIFY_CONTENT, NotifyContentRecord::decode)
            .await?;
        Ok(rec.map_or(NotifyContent::NoNameOrMessage, NotifyContentRecord::content))
    }

    /// Store what notifications show as `settings/notify-content`
    /// ([`NotifyContentRecord::V1`]), beside `settings/notify`, and commit
    /// it (through the receiver's commit gate when linked). Fails when
    /// locked.
    pub async fn set_notify_content(&self, content: NotifyContent) -> Result<(), CoreError> {
        let store = self.store()?;
        let bytes = NotifyContentRecord::V1 { content }.encode()?;
        store
            .put_encoded(NS_SETTINGS, K_NOTIFY_CONTENT, &bytes)
            .await?;
        self.inner.commit_then(&store, || {}).await
    }

    /// The emoji settings (`settings/emoji`, [`EmojiRecord`]): no tone and
    /// no recents when none was set. Fails when locked or when the stored
    /// record cannot be decoded (it is not read as settings).
    pub async fn get_emoji_prefs(&self) -> Result<EmojiPrefs, CoreError> {
        let store = self.store()?;
        let rec = store
            .get_with(NS_SETTINGS, K_EMOJI, EmojiRecord::decode)
            .await?;
        Ok(rec.map_or_else(EmojiPrefs::default, |r| EmojiPrefs {
            skin_tone: r.skin_tone(),
            recents: r.recents().to_vec(),
        }))
    }

    /// Desktop's `onUseEmoji` (`state/ducks/emojis.dom.ts` L38-83): the
    /// parent of `emoji` (an emoji of the table, [`crate::emoji::parent`])
    /// goes first in the recents, once, the oldest beyond
    /// [`MAX_EMOJI_RECENTS`] dropped; stored and committed. The new settings.
    /// Fails for anything else, or when locked.
    pub async fn use_emoji(&self, emoji: &str) -> Result<EmojiPrefs, CoreError> {
        let parent = crate::emoji::parent(emoji).ok_or_else(|| perr(ERR_BAD_EMOJI))?;
        self.update_emoji_prefs(|p| {
            p.recents.retain(|e| e != parent);
            p.recents.insert(0, parent.to_owned());
            p.recents.truncate(MAX_EMOJI_RECENTS);
        })
        .await
    }

    /// Several uses and the newest skin tone at once (review M6: the worker
    /// coalesces the writes of a short window): each of `uses` as
    /// [`Self::use_emoji`], in order, then `tone` if any, as one write and
    /// one commit. Refused, with nothing stored, for no change at all, more
    /// than [`MAX_EMOJI_RECENTS`] uses (only that many can count) or any use
    /// that is not an emoji of the table. The new settings.
    pub async fn update_emoji(
        &self,
        uses: &[String],
        tone: Option<SkinTone>,
    ) -> Result<EmojiPrefs, CoreError> {
        if (uses.is_empty() && tone.is_none()) || uses.len() > MAX_EMOJI_RECENTS {
            return Err(perr(ERR_BAD_EMOJI));
        }
        let parents = uses
            .iter()
            .map(|e| crate::emoji::parent(e).ok_or_else(|| perr(ERR_BAD_EMOJI)))
            .collect::<Result<Vec<_>, _>>()?;
        self.update_emoji_prefs(|p| {
            for parent in parents {
                p.recents.retain(|e| e != parent);
                p.recents.insert(0, parent.to_owned());
            }
            p.recents.truncate(MAX_EMOJI_RECENTS);
            if let Some(t) = tone {
                p.skin_tone = Some(t);
            }
        })
        .await
    }

    /// Store the default skin tone (Desktop's `setEmojiSkinToneDefault`,
    /// `state/ducks/items.preload.ts` L95-99) beside the recents and commit
    /// it. The new settings. Fails when locked.
    pub async fn set_emoji_skin_tone(&self, tone: SkinTone) -> Result<EmojiPrefs, CoreError> {
        self.update_emoji_prefs(|p| p.skin_tone = Some(tone)).await
    }

    /// Read, change and write `settings/emoji`. A record that does not
    /// decode is never read as settings: the write starts from none (a
    /// storage failure still fails).
    async fn update_emoji_prefs(
        &self,
        change: impl FnOnce(&mut EmojiPrefs),
    ) -> Result<EmojiPrefs, CoreError> {
        let mut p = match self.get_emoji_prefs().await {
            Ok(p) => p,
            Err(CoreError::Decode(_)) => EmojiPrefs::default(),
            Err(e) => return Err(e),
        };
        change(&mut p);
        let store = self.store()?;
        let bytes = EmojiRecord::V1 {
            skin_tone: p.skin_tone,
            recents: p.recents.clone(),
        }
        .encode()?;
        store.put_encoded(NS_SETTINGS, K_EMOJI, &bytes).await?;
        self.inner.commit_then(&store, || {}).await?;
        Ok(p)
    }

    /// The text of the notification for message `msg_id` of `conv_id`
    /// ([`Self::notification_outcome`]): `Some` only for a text to show.
    pub async fn notification_text(
        &self,
        conv_id: &str,
        msg_id: &str,
        reaction: bool,
    ) -> Result<Option<crate::notify::NotificationText>, CoreError> {
        Ok(
            match self.notification_outcome(conv_id, msg_id, reaction).await? {
                crate::notify::NotifyOutcome::Text(t) => Some(t),
                _ => None,
            },
        )
    }

    /// The notification for message `msg_id` of `conv_id`, by the stored
    /// setting and Desktop's rules ([`crate::notify`], facts 6.13), from
    /// the vault only. `reaction`: for the newest reaction from someone
    /// else to that message (ours; the last of them to arrive, as the list
    /// keeps arrival order: a `sent_ts` is the reactor's own claim); else
    /// for the incoming message itself. [`NotifyOutcome::Fixed`]: the
    /// setting is "No name or content" (or the setting is unreadable);
    /// [`NotifyOutcome::Nothing`]: the message is a call-history line (at
    /// every setting), or it is missing, deleted or not
    /// incoming (for a reaction, not ours, or no reaction from someone else
    /// is left). Reads only (no lock, no write). Fails when locked.
    ///
    /// [`NotifyOutcome::Fixed`]: crate::notify::NotifyOutcome::Fixed
    /// [`NotifyOutcome::Nothing`]: crate::notify::NotifyOutcome::Nothing
    pub async fn notification_outcome(
        &self,
        conv_id: &str,
        msg_id: &str,
        reaction: bool,
    ) -> Result<crate::notify::NotifyOutcome, CoreError> {
        use crate::notify::NotifyOutcome;
        let store = self.store()?;
        // Unreadable: the fixed text, never more.
        let content = self
            .get_notify_content()
            .await
            .unwrap_or(NotifyContent::NoNameOrMessage);
        if content == NotifyContent::NoNameOrMessage {
            // A call-history line has no notification of its own at any
            // level (plan R11: the call's is the fixed "Incoming call").
            // Anything else, a missing message too, is the fixed text; a
            // record that cannot be read is an error, as at the other
            // levels (the worker then shows the fixed text).
            let call = crate::receive::get_message(&store, conv_id, msg_id)
                .await?
                .is_some_and(|m| m.call.is_some());
            return Ok(if call {
                NotifyOutcome::Nothing
            } else {
                NotifyOutcome::Fixed
            });
        }
        let Some(conv) = crate::receive::get_conversation(&store, conv_id).await? else {
            return Ok(NotifyOutcome::Nothing);
        };
        let Some(m) = crate::receive::get_message(&store, conv_id, msg_id).await? else {
            return Ok(NotifyOutcome::Nothing);
        };
        if m.deleted || m.call.is_some() || m.conv_id != conv.id || m.outgoing != reaction {
            return Ok(NotifyOutcome::Nothing);
        }
        let me = self.inner.own_aci();
        let react = if reaction {
            let Some(r) = m
                .reactions
                .iter()
                .rev()
                .find(|r| me.as_deref() != Some(r.reactor.as_str()))
            else {
                return Ok(NotifyOutcome::Nothing);
            };
            Some((r.reactor.clone(), r.emoji.clone()))
        } else {
            None
        };
        let sender_id = react.as_ref().map_or(m.sender.as_str(), |r| r.0.as_str());
        // A record that cannot be read counts as no name (display only).
        let contact = crate::receive::get_contact(&store, sender_id)
            .await
            .ok()
            .flatten();
        let sender = contact.as_ref().and_then(names::contact_name);
        let is_group = conv.kind == crate::model::ConversationKind::Group;
        let group = if is_group {
            let info = crate::receive::get_group(&store, conv_id)
                .await
                .ok()
                .flatten();
            Some(info.as_ref().and_then(names::group_name))
        } else {
            None
        };
        let expiring = m.expires_in_ms.is_some_and(|t| t > 0);
        // Only what is shown is built: under "Name only", or for a
        // disappearing message, the body is fixed (review I1).
        let shows_text = content == NotifyContent::NameAndMessage && !expiring;
        let text = if shows_text {
            let listed = self.inner.session.borrow().clone();
            let accepted = crate::receive::conversation_accepted(
                &store,
                me.as_deref(),
                &conv,
                listed.as_ref().map(|s| s.receiver.sent_listed()),
            )
            .await?;
            let view = crate::receive::with_member_names(
                &store,
                &m,
                MessageView::from(&m),
                &mut crate::receive::MemberNames::for_account(me.as_deref()),
            )
            .await;
            zeroize::Zeroizing::new(crate::notify::message_text(&crate::notify::Source {
                accepted,
                body: &view.body,
                ranges: &view.ranges,
                attachments: &m.attachments,
                view_once: crate::receive::is_view_once_body(&m.body),
            }))
        } else {
            zeroize::Zeroizing::new(String::new())
        };
        Ok(crate::notify::build(&crate::notify::Notice {
            content,
            sender: sender.as_deref(),
            group: group.as_ref().map(Option::as_deref),
            text: &text,
            reaction: react.as_ref().map(|r| r.1.as_str()),
            expiring,
        })
        .map_or(NotifyOutcome::Fixed, NotifyOutcome::Text))
    }

    /// Send a text; emits the resulting events to the `connect` sink and
    /// returns `{"message", "syncOk", "persistError", "notDelivered"}`
    /// (`notDelivered`: for a group, how many members did not get it;
    /// `null` for a direct conversation).
    pub async fn send_text(
        &self,
        conv_id: &str,
        text: &str,
        reply_to: Option<&str>,
        mentions: &[MentionIn],
        styles: &[StyleIn],
    ) -> Result<String, CoreError> {
        self.send_text_with_record(conv_id, text, reply_to, mentions, styles)
            .await
            .map_err(|e| e.error)
    }

    /// [`Self::send_text`] whose error also names the `Failed` record it
    /// stored and emitted ([`TextSendError::record_id`]); the result's
    /// `message.id` names the stored message on success.
    pub async fn send_text_with_record(
        &self,
        conv_id: &str,
        text: &str,
        reply_to: Option<&str>,
        mentions: &[MentionIn],
        styles: &[StyleIn],
    ) -> Result<String, TextSendError> {
        let session = self.session()?;
        // A send ends our typing in the chat, with no STOPPED (Desktop
        // `clearTypingTimers`, conv L4448).
        session.typing_out.borrow_mut().clear(conv_id);
        // The reply's quote, the mentions and the styles are resolved and
        // checked first: a bad target, handle or range sends and stores
        // nothing.
        let compose = self
            .compose_in(&session, conv_id, text, reply_to, mentions, styles, false)
            .await?;
        let now_ms = self.inner.clock.now_ms();
        // Groups: always sealed (`crate::send::group`); the members that did
        // not get it are stored, and counted for the UI (no ids).
        // Boxed: the send paths are a large future, kept off the caller's
        // stack.
        let out = match Box::pin(
            session
                .sender
                .send_text_recorded(conv_id, text, &compose, now_ms),
        )
        .await
        {
            Ok(out) => out,
            Err(f) => {
                let record_id = failed_record_id(&f);
                let (error, emitted) = self.failed_send_emitted(&session, f).await;
                // Named only when its event went out (a failed commit emits none).
                let record_id = record_id.filter(|_| emitted);
                self.lock_if_uncommitted(&session).await;
                return Err(TextSendError { error, record_id });
            }
        };
        let not_delivered = conv_id
            .starts_with("g:")
            .then_some(out.message.not_delivered.len());
        Ok(self.sent_json(&session, out, not_delivered).await)
    }

    /// The quote and ranges of a send to `conv_id` ([`Self::compose_in`]).
    #[cfg(test)]
    pub(crate) async fn compose_for(
        &self,
        conv_id: &str,
        text: &str,
        reply_to: Option<&str>,
        mentions: &[MentionIn],
        styles: &[StyleIn],
    ) -> Result<crate::send::compose::Compose, CoreError> {
        let session = self.session()?;
        self.compose_in(&session, conv_id, text, reply_to, mentions, styles, false)
            .await
    }

    /// The quote of a reply to `reply_to` and the ranges of `mentions` in
    /// `text`, for a send to `conv_id` (signal-facts 6.2, 6.3). Reads only;
    /// no lock, no network. [`ERR_BAD_REPLY`]: the target is not a stored
    /// message of this conversation that may be replied to (missing,
    /// deleted for everyone, our own `Failed` message, an author that is
    /// not an ACI). [`ERR_BAD_MENTION`]: see [`mention_ranges`]; then
    /// [`ERR_BAD_RANGE`](actions::ERR_BAD_RANGE): see [`style_ranges`]. The
    /// ranges are the mentions' and the styles', sorted as [`sort_ranges`].
    #[allow(clippy::too_many_arguments)]
    async fn compose_in(
        &self,
        session: &Session<B>,
        conv_id: &str,
        text: &str,
        reply_to: Option<&str>,
        mentions: &[MentionIn],
        styles: &[StyleIn],
        wipe_gone: bool,
    ) -> Result<crate::send::compose::Compose, CoreError> {
        if reply_to.is_some() || !mentions.is_empty() || !styles.is_empty() {
            // A bad conversation id is reported as such, first.
            crate::send::attachment::normalized_conv(conv_id)?;
        }
        let quote = match reply_to {
            None => None,
            Some(id) => {
                let now = self
                    .inner
                    .server_offset_ms
                    .fresh_now_ms(self.inner.clock.now_ms());
                Some(reply_target(session, conv_id, id, now, wipe_gone).await?)
            }
        };
        let mut ranges = mention_ranges(session, conv_id, text, mentions).await?;
        ranges.extend(style_ranges(text, styles)?);
        sort_ranges(&mut ranges);
        Ok(crate::send::compose::Compose { quote, ranges })
    }

    /// The members of group `conv_id` a mention can name, as JSON
    /// `[{"handle", "name"}]`: its full members but us, each with an
    /// opaque per-session handle ([`members`]; never an id, not derived
    /// from one) and its display name ([`names::member_name`]: "Unknown
    /// member" without one), sorted by name (lowercased, stable: equal
    /// names in the server's order). [`ERR_NO_MEMBERS`] for a
    /// direct chat or a group without stored state. Reads only.
    pub async fn group_members(&self, conv_id: &str) -> Result<String, CoreError> {
        let session = self.session()?;
        let none = || perr(ERR_NO_MEMBERS);
        if !conv_id.starts_with("g:") {
            return Err(none());
        }
        let state = match crate::receive::get_group(&session.store, conv_id).await {
            Ok(Some(mut g)) => g.state.take().ok_or_else(none)?,
            Ok(None) | Err(CoreError::Decode(_)) => return Err(none()),
            Err(e) => return Err(e),
        };
        let our = session.account.aci;
        // Desktop also leaves out blocked and unregistered members; the
        // core keeps no such state yet (signal-facts 6.3, DIFFERS).
        let mut seen = HashSet::new();
        let mut named = vec![];
        for (a, _) in &state.members {
            if *a == our || !seen.insert(*a) || named.len() >= members::MAX_MEMBER_HANDLES {
                continue;
            }
            // A record that cannot be read counts as absent.
            let c = crate::receive::get_contact(&session.store, &a.service_id_string())
                .await
                .ok()
                .flatten();
            named.push((*a, names::member_name(c.as_ref())));
        }
        // By name, lowercased; a stable sort, so equal names keep the
        // server's order (Desktop's `sortConversationTitles` without the
        // ICU collator, signal-facts 6.3).
        let mut keyed: Vec<_> = named
            .into_iter()
            .map(|(a, n)| (n.to_lowercase(), a, n))
            .collect();
        keyed.sort_by(|x, y| x.0.cmp(&y.0));
        let named: Vec<(Aci, String)> = keyed.into_iter().map(|(_, a, n)| (a, n)).collect();
        let mut handles = session.member_handles.borrow_mut();
        let new = named
            .iter()
            .filter(|(a, _)| handles.resolve_member(conv_id, *a).is_none())
            .count();
        handles.reserve(new);
        let list: Vec<serde_json::Value> = named
            .into_iter()
            .map(|(a, name)| {
                serde_json::json!({ "handle": handles.handle_for(conv_id, a), "name": name })
            })
            .collect();
        Ok(serde_json::Value::Array(list).to_string())
    }

    /// N2: a public entry point whose call ended session `s` uncommitted
    /// ([`Inner::end_uncommitted`]) tears it down itself once its guards
    /// are dropped, so it ends also with no connection loop running (whose
    /// stop would otherwise do it). Only while `s` is still the session.
    async fn lock_if_uncommitted(&self, s: &Rc<Session<B>>) {
        let current = self
            .inner
            .session
            .borrow()
            .as_ref()
            .is_some_and(|c| Rc::ptr_eq(c, s));
        if current && s.receiver.is_uncommitted() {
            self.lock().await;
        }
    }

    /// A send that failed (`f`): a `Failed` record is durable before the
    /// error is reported, and the UI gets its events; a failed commit is
    /// noted on the error (never dropped), emits nothing and ends the
    /// session uncommitted ([`Inner::end_uncommitted`]). Called with
    /// no send lock held (as every send's commit).
    async fn failed_send(&self, session: &Session<B>, f: crate::send::SendFailure) -> CoreError {
        self.failed_send_emitted(session, f).await.0
    }

    /// [`Self::failed_send`], and whether its events were emitted.
    async fn failed_send_emitted(
        &self,
        session: &Session<B>,
        f: crate::send::SendFailure,
    ) -> (CoreError, bool) {
        match session.receiver.commit().await {
            Ok(()) => {
                let sink = self.inner.sink.borrow().clone();
                let emitted = sink.is_some();
                if let Some(sink) = sink {
                    for e in &f.events {
                        emit(&sink, e);
                    }
                }
                (f.error, emitted)
            }
            Err(_) => {
                // Written halfway (the record, the send's own state) with no way to take
                // it back: no later commit may make it durable without its event. The
                // session ends as after a failed vault commit (N1).
                self.inner.end_uncommitted(session);
                if f.recorded {
                    (crate::send::with_note(f.error, NOTE_NOT_SAVED), false)
                } else {
                    (f.error, false)
                }
            }
        }
    }

    /// Resend the outgoing group message `message_id` of group `conv_id`
    /// to the members it did not reach ([`crate::send::Sender::retry_group`]: same
    /// message and timestamp; members who left are dropped). The same
    /// JSON as [`Self::send_text`] for a group (`notDelivered`: how many
    /// still did not get it; no ids). `nothing to retry` when there is no
    /// such message, its disappearing timer ran out, or nobody is left to
    /// reach (every not-delivered member left the group: the list is
    /// cleared). `retry in progress` (before anything is read or sent)
    /// while another retry of the message, or its
    /// [`Self::remove_failed_message`], runs. A direct `conv_id`: our
    /// `Failed` text `message_id` is sent again in place
    /// ([`crate::send::Sender::retry_direct_text`]; `notDelivered` null).
    pub async fn retry_group_send(
        &self,
        conv_id: &str,
        message_id: &str,
    ) -> Result<String, CoreError> {
        let session = self.session()?;
        // Held through the send and its commit (the attachment path's
        // group retry holds its own and calls the unguarded inner retry).
        let _retrying = session
            .sender
            .retry_guard(conv_id, message_id)
            .ok_or_else(|| perr("retry in progress"))?;
        let now_ms = self.inner.clock.now_ms();
        if !conv_id.starts_with("g:") {
            // A direct text that failed: the same message again, in place
            // (committed and emitted as a first send, failed or not).
            let out = match Box::pin(
                session
                    .sender
                    .retry_direct_text(conv_id, message_id, now_ms),
            )
            .await
            {
                Ok(out) => out,
                Err(f) => {
                    let error = self.failed_send(&session, f).await;
                    drop(_retrying);
                    self.lock_if_uncommitted(&session).await;
                    return Err(error);
                }
            };
            return Ok(self.sent_json(&session, out, None).await);
        }
        let g = session
            .sender
            .retry_group(conv_id, message_id, now_ms)
            .await?;
        let n = g.not_delivered.len();
        Ok(self
            .sent_json(&session, crate::send::SendOutcome::from(g), Some(n))
            .await)
    }

    /// Send `att` to `conv_id` (a contact or a group) with `caption` as the
    /// message text ([`crate::send::Sender::send_attachment`]: sniffed type,
    /// fresh key, upload with no lock held, the pointer through the 1:1 or
    /// group path with the sync transcript). `progress(n)`: encrypted bytes
    /// that left the relay socket's send buffer (the blob's length only
    /// once the CDN confirmed the upload); `cancel`: polled during the
    /// upload and once after it (once it returns true nothing is sent and
    /// the message is stored `Failed`); after that the send completes and
    /// `cancel` is not asked again.
    /// `retry_of`: the `Failed` message to send again (same id and
    /// timestamp; a group message whose upload succeeded is resent from its
    /// stored pointer, without an upload).
    /// `started(id)`: called exactly once with the stored message's id
    /// once the send has passed its checks: for a new message after its
    /// `Failed` record is committed and before the first upload byte; for
    /// `retry_of`, with that id. Never when the send is refused first (bad
    /// id, too large, empty, C3, retry in progress, nothing to retry; see
    /// [`crate::send::attachment`], "Started"). No lock is held when it
    /// runs.
    ///
    /// Commits and emits the send's events like [`Self::send_text`]. After
    /// a successful send of uploaded bytes the plaintext is kept as the
    /// message's own copy (kept media `<msg id>.0`, emitting
    /// `MessageUpdated`); over the kept media cap it is not kept and the
    /// message is marked not kept, `full` (C3: nothing is evicted). A failed
    /// keep for any other reason marks it `noCopy`. The returned outcome
    /// carries the message as stored last. Errors: as the send paths. The
    /// message is stored `Failed` and committed before the upload starts
    /// (spec C1) and replaced by the send; a lock or a new session during
    /// the upload cancels it (nothing is sent, the record stays "Not
    /// sent"). A failure after the checks leaves that record committed
    /// before the error is returned.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_attachment(
        &self,
        conv_id: &str,
        att: OutgoingAttachment,
        caption: Option<&str>,
        retry_of: Option<&str>,
        progress: impl Fn(u64),
        cancel: impl Fn() -> bool,
        started: &mut dyn FnMut(&str),
    ) -> Result<crate::send::SendOutcome, CoreError> {
        let session = self.session()?;
        let r = self
            .send_attachment_in(
                conv_id,
                att,
                caption,
                &Default::default(),
                retry_of,
                progress,
                cancel,
                started,
                None,
            )
            .await;
        if r.is_err() {
            self.lock_if_uncommitted(&session).await;
        }
        r.map(|(out, _)| out)
    }

    /// [`Self::send_attachment`] holding the conversation's upload `slot`
    /// (if any) until the send is committed: it is freed before the own
    /// copy is kept. With whether the message is stored (false: delivered,
    /// but its pending record vanished meanwhile, see
    /// [`crate::send::attachment::AttachmentSend::stored`]).
    #[allow(clippy::too_many_arguments)]
    async fn send_attachment_in(
        &self,
        conv_id: &str,
        att: OutgoingAttachment,
        caption: Option<&str>,
        compose: &crate::send::compose::Compose,
        retry_of: Option<&str>,
        progress: impl Fn(u64),
        cancel: impl Fn() -> bool,
        started: &mut dyn FnMut(&str),
        slot: Option<UploadSlot<'_>>,
    ) -> Result<(crate::send::SendOutcome, bool), CoreError> {
        let session = self.session()?;
        // A new send (a voice note too) ends our typing in the chat, with
        // no STOPPED (Desktop `clearTypingTimers`); a retry is no new send.
        if retry_of.is_none() {
            session.typing_out.borrow_mut().clear(conv_id);
        }
        let clock = self.inner.clock.clone();
        let now_ms = move || clock.now_ms();
        let uploader = ClientUploader(&self.inner);
        // A lock (or a new session) during the upload cancels it: polled
        // by the upload and checked once after it, before anything is sent.
        let current = || {
            self.inner
                .session
                .borrow()
                .as_ref()
                .is_some_and(|s| Rc::ptr_eq(s, &session))
        };
        let cancel = || cancel() || !current();
        // The sender calls it at most once (never reentrantly).
        let started = RefCell::new(started);
        let started = |id: &str| (*started.borrow_mut())(id);
        let ctx = crate::send::attachment::UploadCtx {
            uploader: &uploader,
            progress: &progress,
            cancel: &cancel,
            now_ms: &now_ms,
            started: &started,
        };
        let sent = session
            .sender
            .send_attachment(conv_id, &att, caption, compose, retry_of, &ctx)
            .await;
        let sent = match sent {
            Ok(s) => s,
            Err(f) => return Err(self.failed_send(&session, f).await),
        };
        let stored = sent.stored;
        Ok((
            self.finish_attachment_send(&session, sent, att, slot).await,
            stored,
        ))
    }

    /// [`Self::send_attachment`] for the JS API: at most one upload per
    /// conversation (a second one while it runs fails with
    /// [`ERR_UPLOAD_IN_PROGRESS`] before anything is checked, encrypted or
    /// stored; the conversation is free again once the send is committed,
    /// before the own copy is kept), cancelled by
    /// [`Self::cancel_attachment_send`] of that conversation. `progress(sent, total)`: encrypted bytes sent of the
    /// blob's exact length (as [`Self::send_attachment`]); `started(id)`:
    /// the stored message's id, as [`Self::send_attachment`] (never when
    /// refused with [`ERR_UPLOAD_IN_PROGRESS`]). Resolves with the JSON of
    /// [`Self::send_text`] (`notDelivered` a count for a group, `null`
    /// for a direct conversation; `message` is `null` when the message was
    /// delivered but its record had meanwhile been removed by its
    /// disappearing timer); errors as [`Self::send_attachment`]
    /// (for the UI: [`attachment_send_error_text`]). `voice`: send it as a
    /// voice note with that waveform and duration (see
    /// [`crate::send::attachment`]); with mentions or styles it is
    /// [`ERR_BAD_VOICE`] before anything is checked, stored or uploaded. A
    /// retry ignores it (the stored record decides).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_attachment_json(
        &self,
        conv_id: &str,
        att: OutgoingAttachment,
        caption: Option<&str>,
        reply_to: Option<&str>,
        mentions: &[MentionIn],
        styles: &[StyleIn],
        voice: Option<&VoiceIn>,
        retry_of: Option<&str>,
        progress: impl Fn(u64, u64),
        started: &mut dyn FnMut(&str),
    ) -> Result<String, CoreError> {
        let mut att = att;
        let key = crate::send::attachment::normalized_conv(conv_id)?;
        let slot = UploadSlot::take(&self.inner.upload_slots, key)
            .ok_or_else(|| perr(ERR_UPLOAD_IN_PROGRESS))?;
        // A voice note has no mentions or styles (nor a caption or file
        // name: the send checks those). A retry's stored record decides.
        if retry_of.is_none() {
            if voice.is_some() && (!mentions.is_empty() || !styles.is_empty()) {
                return Err(perr(ERR_BAD_VOICE));
            }
            att.voice = voice.map(VoiceIn::to_meta);
        }
        // A retry resends what is stored (its own ranges); a new message
        // resolves its reply, mentions and styles first (a bad one uploads,
        // stores and sends nothing).
        let compose = match retry_of {
            Some(_) => crate::send::compose::Compose::default(),
            None => {
                let session = self.session()?;
                self.compose_in(
                    &session,
                    conv_id,
                    caption.unwrap_or_default(),
                    reply_to,
                    mentions,
                    styles,
                    true,
                )
                .await?
            }
        };
        let total = u32::try_from(att.bytes.len())
            .map(crate::attachment::encrypted_len)
            .unwrap_or(u64::MAX);
        let cancelled = slot.cancelled.clone();
        let session = self.session()?;
        // The slot is freed once the send is committed, before the own copy
        // is kept (or with the error).
        let out = self
            .send_attachment_in(
                conv_id,
                att,
                caption,
                &compose,
                retry_of,
                |sent| progress(sent, total),
                move || cancelled.get(),
                started,
                Some(slot),
            )
            .await;
        let out = match out {
            Ok(out) => out,
            Err(e) => {
                // The slot went with the call; no guard is held here.
                self.lock_if_uncommitted(&session).await;
                return Err(e);
            }
        };
        let (out, stored) = out;
        let not_delivered = conv_id
            .starts_with("g:")
            .then_some(out.message.not_delivered.len());
        if !stored {
            // Delivered, but its record vanished meanwhile (removed, not
            // expired: an expired one is never sent): no message for the
            // UI to show.
            return Ok(serde_json::json!({
                "message": null,
                "syncOk": out.sync_ok,
                "persistError": null,
                "notDelivered": not_delivered,
            })
            .to_string());
        }
        Ok(self.result_json(&out, not_delivered).await)
    }

    /// Cancel the running [`Self::send_attachment_json`] upload of
    /// conversation `conv_id`: it fails with `cancelled`, nothing is sent
    /// and the message is stored `Failed`. Does nothing when none runs (a
    /// later send is not affected).
    pub fn cancel_attachment_send(&self, conv_id: &str) {
        let Ok(key) = crate::send::attachment::normalized_conv(conv_id) else {
            return;
        };
        if let Some(flag) = self.inner.upload_slots.borrow().get(&key) {
            flag.set(true);
        }
    }

    /// Remove the outgoing `Failed` message `msg_id` of conversation
    /// `conv_id` (the user gave up on sending it): everything that hangs
    /// off it goes as when its disappearing timer runs out
    /// ([`expiry::remove`]: keep queue, kept media, media index, message
    /// index, the record; then its expiry index entries). The
    /// conversation's `last_ts` falls back to its newest remaining message
    /// (0 when none is left) if it was this message's. Commits, then emits
    /// [`Event::MessageRemoved`] and [`Event::ConversationUpdated`] (the
    /// latter only when the title can be read); once committed it returns
    /// `Ok` whatever follows. No network.
    ///
    /// Holds the message's retry guard (see
    /// [`crate::send::attachment::RetryGuard`]) through the commit, the
    /// keep lock through the commit (as the sweep) and the receiver's
    /// persist lock for the writes, and checks under them. Refusals change
    /// nothing: [`ERR_NOT_REMOVABLE`] (missing, a bad conversation id,
    /// incoming, or not `Failed`) and [`ERR_UPLOAD_IN_PROGRESS`], which
    /// also means "a retry is running" (an upload of that conversation
    /// runs, or a retry of this message: attachment or
    /// [`Self::retry_group_send`]). A send that
    /// starts meanwhile waits for the persist lock; a retry of this
    /// message then finds no record and fails before any upload. Errors
    /// for the UI: [`remove_failed_error_text`].
    pub async fn remove_failed_message(
        &self,
        conv_id: &str,
        msg_id: &str,
    ) -> Result<(), CoreError> {
        let session = self.session()?;
        let conv = crate::send::attachment::normalized_conv(conv_id)
            .map_err(|_| perr(ERR_NOT_REMOVABLE))?;
        let inner = &self.inner;
        let current = || {
            inner
                .session
                .borrow()
                .as_ref()
                .is_some_and(|s| Rc::ptr_eq(s, &session))
        };
        let store = &session.store;
        // No retry of this message may run while it goes, nor start (it
        // would deliver a message the user removed).
        let _retrying = session
            .sender
            .retry_guard(&conv, msg_id)
            .ok_or_else(|| perr(ERR_UPLOAD_IN_PROGRESS))?;
        let keeping = inner.keep_lock.lock().await;
        let (message, conversation, chunks, cleared) = {
            let _p = session.receiver.persist_lock().lock().await;
            if session.receiver.is_wiped() || !current() {
                return Err(locked());
            }
            if inner.upload_slots.borrow().contains_key(&conv) {
                return Err(perr(ERR_UPLOAD_IN_PROGRESS));
            }
            let m = get_message(store, &conv, msg_id)
                .await?
                .filter(|m| m.outgoing && m.status == MessageStatus::Failed)
                .ok_or_else(|| perr(ERR_NOT_REMOVABLE))?;
            // Kept media of it may go.
            inner.kept_total.set(None);
            let mut swept = expiry::Swept::default();
            expiry::remove(store, &m, inner.kept_chunk.get(), &mut swept).await?;
            expiry::untrack(store, &m).await?;
            let conversation = match get_conversation(store, &conv).await? {
                Some(mut c) => {
                    if c.last_ts == m.ts {
                        c.last_ts = list_messages(store, &conv)
                            .await?
                            .iter()
                            .filter(|o| o.id != m.id)
                            .map(|o| o.ts)
                            .max()
                            .unwrap_or(0);
                        put_conversation(store, &c).await?;
                    }
                    Some(c)
                }
                None => None,
            };
            (m, conversation, swept.chunks, swept.cleared)
        };
        session
            .receiver
            .commit_then(|| {
                for k in &chunks {
                    store.evict(NS_KEPT, k);
                }
            })
            .await?;
        drop(keeping);
        inner.open_cache.borrow_mut().remove_message(&message.id);
        let removed = Event::MessageRemoved {
            conv_id: message.conv_id.clone(),
            message_id: message.id.clone(),
        };
        // The title is read after the commit: a failed name read must not
        // hide the committed removal's event.
        let titled = match conversation {
            Some(c) => Some(titled(store, &session.receiver.our_aci_str(), c).await),
            None => None,
        };
        let sink = inner.sink.borrow().clone();
        if let Some(sink) = &sink {
            emit(sink, &removed);
            emit_cleared(sink, store, inner.own_aci().as_deref(), &cleared).await;
        }
        // Committed: the removal is done whatever follows. A title that
        // cannot be read skips only ConversationUpdated (its preview shows
        // on the next list); an Err here would make the UI offer Remove
        // for a message that is gone. Nothing is logged.
        if let (Some(Ok(conversation)), Some(sink)) = (titled, &sink) {
            emit(sink, &Event::ConversationUpdated { conversation });
        }
        Ok(())
    }

    /// Test hook: hold conversation `conv_id`'s upload slot as a running
    /// upload would.
    #[cfg(test)]
    pub(crate) fn take_upload_slot_for_test(&self, conv_id: &str) -> Option<UploadSlot<'_>> {
        let key = crate::send::attachment::normalized_conv(conv_id).ok()?;
        UploadSlot::take(&self.inner.upload_slots, key)
    }

    /// After a delivered attachment send: commit and emit, free the upload
    /// `slot`, then keep the own copy (uploaded bytes) or mark the message
    /// `not_kept`.
    async fn finish_attachment_send(
        &self,
        session: &Session<B>,
        sent: crate::send::attachment::AttachmentSend,
        att: OutgoingAttachment,
        slot: Option<UploadSlot<'_>>,
    ) -> crate::send::SendOutcome {
        let mut out = sent.outcome;
        self.commit_and_emit(session, &mut out).await;
        drop(slot);
        if !sent.stored {
            // Delivered, no record (it vanished): nothing to keep or mark.
            return out;
        }
        let delivered = out.persist_error.is_none()
            && out.message.status == MessageStatus::Sent
            && out.message.attachments.len() == 1;
        if delivered && sent.uploaded {
            self.keep_own_copy(session, &mut out, att).await;
        } else if delivered && out.message.not_kept.is_none() {
            // A group retry from the stored pointer (no bytes here): if
            // no own copy was kept at the first send (nobody got it
            // then), say so instead of leaving it silently unkept.
            let kept = match self.store() {
                Ok(store) => {
                    let id = attachment_id(&out.message.id, 0);
                    matches!(kept::get_index(&store, &id).await, Ok(Some(_)))
                }
                Err(_) => true,
            };
            if !kept {
                self.mark_not_kept(session, &mut out, NotKept::NoCopy).await;
            }
        }
        out
    }

    /// Test hook: [`Self::finish_attachment_send`] of `sent` (a send that
    /// did not run through this client's network).
    #[cfg(test)]
    pub(crate) async fn finish_attachment_send_for_test(
        &self,
        sent: crate::send::attachment::AttachmentSend,
        att: OutgoingAttachment,
    ) -> crate::send::SendOutcome {
        let session = self.session().unwrap();
        self.finish_attachment_send(&session, sent, att, None).await
    }

    /// Mark the message of `out` not kept for `reason`, commit, emit its
    /// update.
    async fn mark_not_kept(
        &self,
        session: &Session<B>,
        out: &mut crate::send::SendOutcome,
        reason: NotKept,
    ) {
        let marked = session
            .receiver
            .set_not_kept(&out.message.conv_id, &out.message.id, reason)
            .await;
        let Ok((message, events)) = marked else {
            return;
        };
        if session.receiver.commit().await.is_err() {
            return;
        }
        out.message = message;
        let sink = self.inner.sink.borrow().clone();
        if let Some(sink) = sink {
            for e in &events {
                emit(&sink, e);
            }
        }
    }

    /// Keep `att` as the own copy of the message just sent in `out`
    /// (attachment 0); over the kept media cap mark it `not_kept` instead.
    async fn keep_own_copy(
        &self,
        session: &Session<B>,
        out: &mut crate::send::SendOutcome,
        mut att: OutgoingAttachment,
    ) {
        let content_type = out.message.attachments[0].content_type.clone();
        let given = Opened {
            bytes: Rc::new(std::mem::take(&mut att.bytes)),
            content_type,
        };
        drop(att);
        let msg_id = out.message.id.clone();
        let share = CancelShare::new(&self.inner.attachment_cancels, attachment_id(&msg_id, 0));
        let r = self
            .inner
            .keep_given(&msg_id, 0, &share.signal, given)
            .await;
        drop(share);
        match r {
            Ok(()) => {}
            Err(KeepFailure::CapReached) => {
                self.mark_not_kept(session, out, NotKept::Full).await;
            }
            // Any other failed keep: no local copy (never "storage full").
            Err(_) => self.mark_not_kept(session, out, NotKept::NoCopy).await,
        }
    }

    /// Commit a send's writes and emit its events (none if storing failed;
    /// a failed commit is reported as `persist_error`).
    async fn commit_and_emit(&self, session: &Session<B>, out: &mut crate::send::SendOutcome) {
        // Durable in the vault before success is reported. The message already
        // went out, so a failed commit is reported like a failed local write.
        if let Err(e) = session.receiver.commit().await {
            out.persist_error.get_or_insert_with(|| e.to_string());
        }
        let sink = self.inner.sink.borrow().clone();
        if let Some(sink) = sink
            && out.persist_error.is_none()
        {
            for e in &out.events {
                emit(&sink, e);
            }
        }
    }

    /// Commit a send's writes, emit its events, and its result JSON.
    async fn sent_json(
        &self,
        session: &Session<B>,
        mut out: crate::send::SendOutcome,
        not_delivered: Option<usize>,
    ) -> String {
        self.commit_and_emit(session, &mut out).await;
        self.result_json(&out, not_delivered).await
    }

    /// The result JSON of a send already committed and emitted:
    /// `{"message", "syncOk", "persistError", "notDelivered"}`.
    async fn result_json(
        &self,
        out: &crate::send::SendOutcome,
        not_delivered: Option<usize>,
    ) -> String {
        // The not-delivered members by name only (no ids), as in the events.
        // Locked (no store): the result carries the count but no names, and
        // the UI's strict parser drops that message (the session is gone
        // anyway; events were emitted with names before the lock).
        // With its `kept` flags (a sent attachment's own copy).
        let own = self.inner.own_aci();
        let view = match self.store() {
            Ok(store) => match kept::message_view(&store, own.as_deref(), &out.message).await {
                Ok(view) => view,
                Err(_) => {
                    let view = MessageView::from(&out.message);
                    crate::receive::with_member_names(
                        &store,
                        &out.message,
                        view,
                        &mut crate::receive::MemberNames::for_account(own.as_deref()),
                    )
                    .await
                }
            },
            Err(_) => MessageView::from(&out.message),
        };
        serde_json::json!({
            "message": view,
            "syncOk": out.sync_ok,
            "persistError": out.persist_error,
            "notDelivered": not_delivered,
        })
        .to_string()
    }

    /// The incoming message `msg_id` was read on this device: mark it read
    /// and start its disappearing timer at Signal server time (not known
    /// yet: at the next sweep). Emits the resulting events to the `connect`
    /// sink. As [`Self::mark_conversation_read`] (Desktop always sends
    /// both), its read sync to our own devices and, with the read receipt
    /// setting on, the read receipt it is owed are queued in the same
    /// commit. `Ok` also when there is no such unread incoming message.
    pub async fn mark_read(&self, msg_id: &str) -> Result<(), CoreError> {
        self.read_here(ReadTarget::Message(msg_id)).await
    }

    /// The stored pictures of conversations `ids` (at most
    /// [`crate::pictures::MAX_IDS`]; the first is the open chat, then the
    /// chat list rows in order), each id once: the decoded picture
    /// (JPEG, PNG or WebP) if one is stored for the conversation's current
    /// source (profile key or group avatar), else `None` (show the
    /// initial). No network call is made here. With `queue` (the
    /// renderer's view), `ids` become the remembered view set and their
    /// missing and stale pictures are queued for the connection's picture
    /// worker, replacing the previous view and queue (an empty `ids`
    /// clears both; `open`: `ids[0]` is the open chat, kept with the view
    /// set; when it is and that chat is a group, up to
    /// [`crate::pictures::MAX_SENDERS`] of its recent senders are queued
    /// after them, [`crate::pictures::view_lookup`]); a request superseded
    /// by a newer one (or a lock) before its reads finish serves but
    /// changes neither. Without it (the answer to `pictureUpdated`) the
    /// call only serves: view and queue are left as they are. A changed
    /// picture is reported later as `{"type":"pictureUpdated","convId"}`,
    /// a changed profile name as `conversationUpdated`. Our own ACI (Note
    /// to Self) is dropped from `ids`: never served or fetched. Errors are fixed strings
    /// (too many ids, locked, not linked, storage); never an id, path or
    /// key.
    pub async fn get_pictures(
        &self,
        ids: &[String],
        queue: bool,
        open: bool,
    ) -> Result<crate::pictures::Served, CoreError> {
        if ids.len() > crate::pictures::MAX_IDS {
            return Err(CoreError::Protocol("pictures: too many ids".into()));
        }
        let session = self.session()?;
        // Our own ACI is Note to Self, whose avatar is never a picture
        // (signal-facts 6.16): never looked up, queued or served (the
        // renderer does not ask for it either). Dropped as the open chat
        // (`ids[0]`), the view has no open chat.
        let me = session.account.aci;
        let not_me = |id: &String| Aci::parse_from_service_id_string(id) != Some(me);
        let open = open && ids.first().is_some_and(not_me);
        let ids: Vec<String> = ids.iter().filter(|id| not_me(id)).cloned().collect();
        let ids = ids.as_slice();
        let now_secs = self
            .inner
            .server_offset_ms
            .fresh_now_ms(self.inner.clock.now_ms())
            .map(|t| t / 1000);
        // Taken before the reads: a newer request (or a lock) supersedes it,
        // so an older one finishing last never undoes a newer view (N1).
        let ticket = queue.then(|| self.inner.pictures.next_view_seq());
        // A view request also queues an open group's senders (after its
        // ids); serving only reads the ids.
        let (served, due) = if queue {
            crate::pictures::view_lookup(
                &self.inner.pictures,
                &session.store,
                ids,
                open,
                now_secs,
                &session.account.aci,
            )
            .await?
        } else {
            crate::pictures::lookup(&session.store, ids, now_secs).await?
        };
        // A lock meanwhile: the next session starts with an empty queue.
        let current = self
            .inner
            .session
            .borrow()
            .as_ref()
            .is_some_and(|s| Rc::ptr_eq(s, &session));
        if !current {
            return Err(locked());
        }
        if let Some(ticket) = ticket {
            // Superseded: it still serves its caller, the newer view stays.
            self.inner.pictures.set_view_if(ticket, ids, open, due);
        }
        Ok(served)
    }

    /// The UI opened group chat `conv_id`: refresh its group state if it is
    /// missing or stale ([`crate::groups::refresh`], reason `Opened`; one
    /// fetch in flight per group). `Fetched` (also when it awaited a fetch
    /// already running: `Joined`) or `Fresh`; a fetched state is committed
    /// and reported as `ConversationUpdated`. Fails when locked or not
    /// linked, for an unknown group, without server time and no state, or
    /// when the credential or fetch failed (the previous state stays).
    pub async fn refresh_group(&self, conv_id: &str) -> Result<RefreshOutcome, CoreError> {
        let s = self.session()?;
        s.groups.refresh(conv_id, RefreshReason::Opened).await
    }

    /// Pin (`pinned`) or unpin the chat `conv_id`, written to the storage
    /// service, so the phone and every linked device follow (signal-facts
    /// §7.9). Resolves once the job ended: `Ok` when the account says so
    /// (written, or it already did); the UI shows the pin only after the
    /// core's `conversationUpdated` (pin-after-save).
    ///
    /// - A pin takes a canonical ACI that Desktop's pins can name
    ///   ([`crate::storage_service::pinned::is_pin_id`]) or a `g:` id whose
    ///   group record is stored (its master key is the pin); an unpin any
    ///   such id. Anything else is refused at once (`failed`), nothing
    ///   queued.
    /// - Not connected (no storage worker): `unavailable`. More than
    ///   [`PIN_QUEUE_MAX`] queued: `failed`.
    /// - Otherwise the job queues for the storage worker, which runs the
    ///   jobs one at a time in the order asked
    ///   ([`crate::storage_service::sync::run_pin`]): `full`, `unavailable`
    ///   or `failed` as it ends; `locked` when the session ends meanwhile.
    ///
    /// Errors are only [`PIN_ERRORS`] ([`pin_error_text`]).
    pub async fn set_pinned(&self, conv_id: &str, pinned: bool) -> Result<(), CoreError> {
        use crate::storage_service::pinned::is_pin_id;
        use crate::storage_service::write::{PinChange, PinTarget};
        let s = self.session()?;
        if !is_pin_id(conv_id) {
            return Err(perr(PIN_INVALID));
        }
        let change = if !pinned {
            PinChange::Unpin(conv_id.to_owned())
        } else if conv_id.starts_with("g:") {
            let group = crate::receive::get_group(&s.store, conv_id)
                .await
                .map_err(|_| perr(PIN_FAILED))?
                .ok_or_else(|| perr(PIN_INVALID))?;
            let key = Zeroizing::new(group.master_key);
            drop(group);
            if crate::receive::group_conversation_id(&key) != conv_id {
                return Err(perr(PIN_INVALID));
            }
            PinChange::Pin(PinTarget::Group(key))
        } else {
            let aci =
                Aci::parse_from_service_id_string(conv_id).ok_or_else(|| perr(PIN_INVALID))?;
            PinChange::Pin(PinTarget::Contact(aci))
        };
        if !s.storage_up.get() {
            return Err(perr(PIN_UNAVAILABLE));
        }
        if s.pin_jobs.borrow().len() >= PIN_QUEUE_MAX {
            return Err(perr(PIN_FAILED));
        }
        let (reply, answer) = futures::channel::oneshot::channel();
        s.pin_jobs.borrow_mut().push_back(PinJob { change, reply });
        s.want_storage();
        drop(s);
        // Dropped unanswered: the worker went with the session.
        answer.await.unwrap_or_else(|_| Err(locked()))
    }

    /// The user declined the call ringing in chat `conv_id`, as a linked
    /// Desktop declines it (signal-facts §12.7). Its newest ring is taken
    /// ([`crate::calls::Rings::take`]) and ends at once (`CallRingEnded`,
    /// or `CallRinging` with the chat's next ring, to the `connect` sink);
    /// nothing rings there: `no call`. A caller, ringer or group blocked
    /// by now: `no call` too, nothing sent.
    /// - **1:1** (CS `declineDirectCall` L2572-2586 → RingRTC `decline` →
    ///   `handle_hangup`, `call_manager.rs` L1560-1570): `CallMessage {
    ///   hangup { id, HANGUP_NORMAL, deviceId 0 } }` to every device of the
    ///   caller, `urgent: false` (CS L3842-3844). Then the line follows our
    ///   hangup ([`Receiver::ring_declined`]) under the same ACI lock,
    ///   committed; a write that fails for any reason but a gone vault
    ///   (`locked`) is not an error, the hangup went out. Only if it is now
    ///   Declined (an Accepted one stays Accepted) our own devices get the
    ///   `CallEvent` NOT_ACCEPTED sync (CD `updateRemoteCallHistory`
    ///   L1410-1462). A failed sync is not an error (DIFFERS: Desktop's
    ///   job queue retries it).
    /// - **Group** (CS `declineGroupCall` L2588-2610 → RingRTC
    ///   `cancel_group_ring` L832-876): the ring id is noted cancelled and
    ///   the opaque `ring_response { group_id, ring_id, DECLINED }` goes
    ///   to our own ACI, `HANDLE_IMMEDIATELY` (`urgent: true`, CS
    ///   L3591-3605). The line is left as it is and nothing is synced.
    ///
    /// A failed send leaves the line as it was; the ring stays ended (the
    /// bar does not come back). Errors are only [`DECLINE_ERRORS`]
    /// ([`decline_error_text`]).
    pub async fn decline_call(&self, conv_id: &str) -> Result<(), CoreError> {
        use crate::send::call::ERR_NO_CALL;
        let s = self.session()?;
        let Some(ring) = s.rings.borrow_mut().take(conv_id) else {
            return Err(perr(ERR_NO_CALL));
        };
        let end = s.rings.borrow().ended(&ring, &[]);
        s.rings_wake.bump();
        let sink = self.inner.sink.borrow().clone();
        if let (Some(sink), Some(end)) = (&sink, &end) {
            emit(sink, end);
        }
        let blocked = crate::accept::load_blocked(&s.store).await;
        let hidden_by = (ring.peer, ring.group.map(|(g, _)| g));
        if crate::send::call::ring_hidden(&s.store, &blocked, hidden_by.0, hidden_by.1).await {
            return Err(perr(ERR_NO_CALL));
        }
        let now = self.inner.clock.now_ms();
        if let Some((group_id, ring_id)) = ring.group {
            use crate::calls::rtc::call_message::{RingResponse, ring_response};
            use prost::Message as _;
            s.receiver.note_cancelled_ring(ring_id);
            let data = crate::calls::rtc::CallMessage {
                ring_intention: None,
                ring_response: Some(RingResponse {
                    group_id: Some(group_id.to_vec()),
                    ring_id: Some(ring_id),
                    r#type: Some(ring_response::Type::Declined as i32),
                }),
            }
            .encode_to_vec();
            let cm = sp::CallMessage {
                opaque: Some(sp::call_message::Opaque {
                    data: Some(data),
                    urgency: Some(sp::call_message::opaque::Urgency::HandleImmediately as i32),
                }),
                ..Default::default()
            };
            return Box::pin(s.sender.send_call_message(
                &s.account.aci,
                cm,
                true,
                now,
                hidden_by,
                async || {},
            ))
            .await;
        }
        let Some(peer) = ring.peer else {
            return Err(perr(ERR_NO_CALL));
        };
        let cm = sp::CallMessage {
            hangup: Some(sp::call_message::Hangup {
                id: Some(ring.call_id),
                r#type: Some(sp::call_message::hangup::Type::HangupNormal as i32),
                device_id: Some(0),
            }),
            ..Default::default()
        };
        let written =
            Box::pin(
                s.sender
                    .send_call_message(&peer, cm, false, now, hidden_by, async || {
                        Box::pin(self.record_decline(&s, &ring)).await
                    }),
            )
            .await?;
        let (events, declined) = match written {
            Ok(w) => w,
            // The vault is gone (locked, wiped, an uncommitted session).
            Err(e) if decline_error_text(&e) == "locked" => return Err(e),
            // The hangup went out; the line stays as it was.
            Err(_) => return Ok(()),
        };
        if let Some(sink) = &sink {
            for e in &events {
                emit(sink, e);
            }
        }
        if let Some((ts, video)) = declined {
            use sp::sync_message::call_event::{Direction, Event as Ev, Type};
            let ev = sp::sync_message::CallEvent {
                conversation_id: Some(uuid::Uuid::from(peer).into_bytes().to_vec()),
                call_id: Some(ring.call_id),
                timestamp: Some(ts),
                r#type: Some(if video {
                    Type::VideoCall
                } else {
                    Type::AudioCall
                } as i32),
                direction: Some(Direction::Incoming as i32),
                event: Some(Ev::NotAccepted as i32),
            };
            let now = self.inner.clock.now_ms();
            // Not an error: the hangup went out and the line is written.
            let _ = Box::pin(s.sender.send_call_event_sync(ev, now)).await;
        }
        Ok(())
    }

    /// Record our hangup of `ring` ([`Receiver::ring_declined`]) and
    /// commit. Called under the ACI lock the hangup was sent under (nothing
    /// is received between the two: Desktop's order, CD
    /// `transitionDirectCallStatus` L867-871: Declined and the NOT_ACCEPTED
    /// sync first; a caller's `ACCEPTED` hangup handled afterwards turns
    /// the line Accepted, L846-852); takes the persist lock inside, as
    /// [`Self::time_out_ring`]. The events, and the sync's timestamp and
    /// type if the line is now Declined.
    async fn record_decline(
        &self,
        s: &Session<B>,
        ring: &crate::calls::Ring,
    ) -> Result<(Vec<Event>, Option<(u64, bool)>), CoreError> {
        let server_now = self
            .inner
            .server_offset_ms
            .fresh_now_ms(self.inner.clock.now_ms());
        let out = s.receiver.ring_declined(ring, server_now).await?;
        if out.0.is_empty() && out.1.is_none() {
            return Ok(out);
        }
        s.receiver.commit_then(|| {}).await?;
        Ok(out)
    }

    /// The user is composing in chat `conv_id` (the renderer's report for
    /// the open chat, through the shell): `has_text` is whether the draft is
    /// non-empty. A non-empty draft bumps our typing
    /// ([`crate::typing::Outgoing::bump`], Desktop's `throttledBumpTyping`,
    /// with its trailing run); the typing worker sends the STARTED, its
    /// refreshes and the STOPPED at the pause. An empty draft does nothing
    /// at once, as Desktop (its STOPPED comes at the pause). Nothing happens
    /// with no session, with the typing setting off, for a chat the core
    /// does not have (not stored and not pinned, or an id longer than any
    /// chat id), so junk ids never take one of the tracked chats, or for a
    /// message request (a chat we have not accepted: Desktop shows no
    /// composer there). Fails only on a storage error (reading the setting,
    /// the chat or its acceptance). The core decides every send; this only
    /// reports a keystroke.
    pub async fn composing(&self, conv_id: &str, has_text: bool) -> Result<(), CoreError> {
        if !has_text || conv_id.len() > MAX_CONV_ID_LEN {
            return Ok(());
        }
        let Ok(session) = self.session() else {
            return Ok(());
        };
        if !session.receiver.typing_enabled().await? {
            return Ok(());
        }
        // A chat the core has (stored, or pinned): a cheap read.
        let Some(conv) = crate::receive::known_chat(&session.store, conv_id).await? else {
            return Ok(());
        };
        // Not a message request: asked when the chat starts being tracked
        // (each send asks again right before it goes).
        if !session.typing_out.borrow().tracks(conv_id) {
            let own = session.account.aci.service_id_string();
            let listed = Some(session.receiver.sent_listed());
            if !crate::receive::conversation_accepted(&session.store, Some(&own), &conv, listed)
                .await?
            {
                return Ok(());
            }
        }
        let now = self.inner.clock.now_ms();
        if session.typing_out.borrow_mut().bump(conv_id, now) {
            session.typing_wake.bump();
        }
        Ok(())
    }

    /// The user saw conversation `conv_id` (opened, or new messages while
    /// it is open and visible): every unread incoming message is marked
    /// read in one commit, their disappearing timers start at Signal server
    /// time (not known yet: at the next sweep), and the resulting events go
    /// to the `connect` sink. Then our own devices get a read sync
    /// ([`Sender::send_read_sync`]: author and sent timestamp of each), so
    /// the phone starts the same timers. With the read receipt setting on,
    /// the senders' read receipts are queued in the same commit
    /// ([`Self::read_here`]) and sent by the action worker (vault-backed
    /// retry queue). `Ok` also when nothing was unread. The read syncs are
    /// queued in the vault (`client/read-sync`, [`ReadSyncQueue`]) in the
    /// same commit as the read marks, and sent by the connection's read
    /// sync worker, which retries failures with backoff and on every
    /// reconnect until they went out (a repeated read sync is harmless:
    /// Signal's read syncs are idempotent). A failed read sync is not an
    /// error here: the messages stay read.
    pub async fn mark_conversation_read(&self, conv_id: &str) -> Result<(), CoreError> {
        self.read_here(ReadTarget::Conversation(conv_id)).await
    }

    /// [`Self::mark_read`] and [`Self::mark_conversation_read`]: the read
    /// marks, the read syncs and the read receipts
    /// (signal-facts 6.7: [`crate::receive::Receiver::mark_conversation_read_here`]
    /// picks them; only with the setting on) land in one commit: no other
    /// commit can start between them (commit gate, then the read sync
    /// lock, then the persist lock). The read sync queue and the setting
    /// are read before any mark is staged, so a failed read leaves nothing
    /// behind. A failure once marks are staged ends the session as an
    /// uncommitted write ([`Inner::end_uncommitted`]): no later commit makes
    /// read marks durable without their receipts and read syncs. The
    /// unread -> read transition, committed with the receipt's queue entry,
    /// is the marker that a message got its receipt: an incoming message's
    /// status never goes back to unread, so it never gets a second one. No
    /// network call here: the connection's action worker sends the
    /// receipts.
    async fn read_here(&self, target: ReadTarget<'_>) -> Result<(), CoreError> {
        let session = self.session()?;
        let local_now = self.inner.clock.now_ms();
        let now = self.inner.server_offset_ms.fresh_now_ms(local_now);
        let (events, receipts) = {
            let gate = session.receiver.commit_gate().lock().await;
            let _queue = session.read_sync_lock.lock().await;
            let mut q = load_read_syncs(&session.store).await?;
            let receipts_on = actions::receipts_queueable(&session).await?;
            let staged = async {
                let read = match target {
                    ReadTarget::Conversation(c) => {
                        session
                            .receiver
                            .mark_conversation_read_here(c, now, receipts_on)
                            .await?
                    }
                    ReadTarget::Message(id) => {
                        session
                            .receiver
                            .mark_read_here(id, now, receipts_on)
                            .await?
                    }
                };
                if read.events.is_empty() {
                    return Ok((read, 0, 0));
                }
                // Only ACI authors get a read sync (`send_read_sync` skips
                // others).
                let dropped = q.push(read.reads.iter().filter_map(|(author, ts)| {
                    Aci::parse_from_service_id_string(author)?;
                    Some(ReadSyncEntry {
                        author: author.clone(),
                        ts: *ts,
                    })
                }));
                store_read_syncs_unless_wiped(&session, &q).await?;
                let receipts_dropped =
                    actions::queue_receipts(&session, &read.conv_id, &read.receipts, local_now)
                        .await?;
                Ok::<_, CoreError>((read, dropped, receipts_dropped))
            }
            .await;
            let (read, dropped, receipts_dropped) = match staged {
                Ok(r) => r,
                Err(e) => {
                    // Marks may be staged with no way to take them back.
                    self.inner.end_uncommitted(&session);
                    drop(_queue);
                    drop(gate);
                    self.lock().await;
                    return Err(e);
                }
            };
            if read.events.is_empty() {
                return Ok(());
            }
            session.receiver.commit_held(&gate).await?;
            self.inner.read_syncs_dropped_full.set(
                self.inner
                    .read_syncs_dropped_full
                    .get()
                    .saturating_add(dropped as u64),
            );
            self.inner.receipts_dropped_full.set(
                self.inner
                    .receipts_dropped_full
                    .get()
                    .saturating_add(receipts_dropped as u64),
            );
            (read.events, !read.receipts.is_empty())
        };
        let sink = self.inner.sink.borrow().clone();
        if let Some(sink) = sink {
            for e in &events {
                emit(&sink, e);
            }
        }
        self.inner.read_sync_wake.bump();
        if receipts {
            self.inner.action_wake.bump();
        }
        Ok(())
    }

    /// Delete all signal-web data from the vault (design C2), then lock.
    /// Only proceeds when `confirm` is exactly [`RESET_CONFIRM`] (else an
    /// error, nothing changes). A link in progress and the connection loop
    /// (with the history job and the keep queue) are stopped first and no
    /// keep runs, so nothing writes after the wipe. The wipe clears the
    /// whole signal-web store: conversations (`conv`), messages (`msg/*`,
    /// `msgidx`), names (`contact`, `group`), kept media (`kept`,
    /// `kept-index`, `keepq`), the media index (`media`), the bulk media
    /// job (`bulk-keep`), the history transfer (`import`), settings
    /// (theme), timers, and the account and protocol session records. Old
    /// data leaves the vault and its replicas at the vault's next
    /// compaction. Signal is not told: the user removes the old linked
    /// device on the phone. The session is locked afterwards also when the
    /// wipe failed (its error is returned).
    pub async fn reset_data(&self, confirm: &str) -> Result<(), CoreError> {
        if confirm != RESET_CONFIRM {
            return Err(perr("reset not confirmed"));
        }
        let store = self.store()?;
        self.inner.stop_linking();
        let running = self.inner.running.borrow_mut().take();
        if let Some(r) = running {
            r.stop.fire();
            r.done.wait().await;
        }
        // The loop's own end is locking the vault: nothing is wiped against
        // the closing vault, and the answer comes after its close.
        if self.inner.loop_end.borrow().is_some() {
            drop(store);
            self.lock().await;
            return Err(locked());
        }
        let wiped = {
            let _keeping = self.inner.keep_lock.lock().await;
            self.inner.kept_total.set(None);
            let session = self.inner.session.borrow().clone();
            match session {
                Some(s) => s.receiver.wipe().await,
                None => store.wipe_shared().await,
            }
        };
        drop(store);
        self.lock().await;
        wiped
    }

    /// Stop the connection loop (waits for it) and forget all keys. When
    /// the loop's own end is already ending the session, wait for it (the
    /// vault's goodbye and close) first.
    pub async fn lock(&self) {
        self.inner.stop_linking();
        // A vault session ends first (it says goodbye, drops the cache and
        // stops the connection loop itself, see `on_deactivate`).
        let pair = self.inner.pair.borrow_mut().take();
        if let Some(p) = pair {
            p.lock().await;
        }
        let running = self.inner.running.borrow_mut().take();
        if let Some(r) = running {
            r.stop.fire();
            r.done.wait().await;
        }
        self.inner.wait_loop_end().await;
        self.inner.teardown();
    }
}

/// One open's share of a pending download. Dropped before the download
/// finished (the open was abandoned) as its last waiter, it drops the
/// download too, which closes its transport.
struct Waiting<'a, B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> {
    inner: &'a Inner<B, F, C>,
    key: String,
    download: Option<Shared<LocalBoxFuture<'static, OpenResult>>>,
}

impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Waiting<'_, B, F, C> {
    async fn wait(&mut self) -> OpenResult {
        let d = self.download.as_mut().expect("waited once");
        let r = d.await;
        self.download = None;
        r
    }
}

impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Drop for Waiting<'_, B, F, C> {
    fn drop(&mut self) {
        let Some(mine) = self.download.take() else {
            return;
        };
        let mut pending = self.inner.pending.borrow_mut();
        // Ours and the map's: nobody else waits for it.
        let last = pending
            .get(&self.key)
            .is_some_and(|f| f.ptr_eq(&mine) && mine.strong_count() == Some(2));
        let gone = if last {
            pending.remove(&self.key)
        } else {
            None
        };
        drop(pending);
        drop((mine, gone));
    }
}

/// Wakes the auto-keep worker of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeepWake {
    /// The server delivered its queue.
    QueueEmpty,
    /// An incoming message queued attachments.
    Enqueued,
    /// A bulk job was written ([`Client::load_media`]).
    Bulk,
}

/// What one step of the bulk job did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BulkStep {
    /// Nothing (more) to do now.
    Idle,
    /// An attachment was worked (or the job was stopped meanwhile).
    Progressed,
    /// Locked, the vault failed or the connection ended.
    Stop,
}

/// How one attachment of the bulk job went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BulkOutcome {
    Kept,
    Failed,
    /// Failed with `Gone` (expired or deleted on the CDN): its media index
    /// entry is marked unavailable.
    Gone,
    /// A network failure: tried again on the next connection, counted as
    /// failed after [`BULK_MAX_ATTEMPTS`].
    Retry,
}

/// Network failures of one bulk job attachment (across connections) after
/// which it counts as failed.
const BULK_MAX_ATTEMPTS: u32 = 3;

/// Feed provisioning-socket requests to a [`Provisioner`] until the
/// primary's envelope arrives.
async fn provision(
    chat: Chat,
    with_history: bool,
    on_url: &dyn Fn(&str),
) -> Result<Box<ProvisionData>, CoreError> {
    let mut incoming = chat
        .incoming()
        .ok_or_else(|| perr("provisioning stream taken"))?;
    let mut p = Provisioner::new(&mut SystemRng).with_history(with_history);
    while let Some(req) = incoming.next().await {
        let id = req.id;
        let ev = ChatEvent::Request {
            id,
            verb: req.verb,
            path: req.path,
            headers: req.headers,
            body: req.body,
        };
        match p.on_request(ev) {
            Ok((ProvisionStep::Url(url), status)) => {
                chat.respond(id, status).await?;
                on_url(&url);
            }
            Ok((ProvisionStep::Envelope(data), status)) => {
                chat.respond(id, status).await?;
                return Ok(data);
            }
            Err(e) => {
                let _ = chat.respond(id, 400).await;
                return Err(e);
            }
        }
    }
    Err(CoreError::Network("provisioning socket closed".into()))
}

/// Validate `PUT /v1/devices/link`'s answer; returns our device id.
fn check_link_response(
    data: &ProvisionData,
    resp: crate::chat::Response,
) -> Result<u32, CoreError> {
    match resp.status {
        200 => {}
        403 => return Err(perr("link rejected: verification code invalid or expired")),
        409 => return Err(perr("link rejected: missing capabilities")),
        411 => return Err(perr("link rejected: too many linked devices")),
        s => return Err(CoreError::Network(format!("link failed: HTTP {s}"))),
    }
    let r: LinkResult =
        serde_json::from_slice(&resp.body).map_err(|e| perr(format!("bad link response: {e}")))?;
    if Aci::parse_from_service_id_string(&r.uuid) != Some(data.aci) {
        return Err(perr("link response names another account"));
    }
    if let (Some(got), Some(ours)) = (&r.pni, data.pni)
        && !ours
            .service_id_string()
            .eq_ignore_ascii_case(&format!("PNI:{got}"))
    {
        return Err(perr("link response names another PNI"));
    }
    if !(2..=127).contains(&r.device_id) {
        return Err(perr(format!(
            "bad device id {} for a linked device",
            r.device_id
        )));
    }
    Ok(r.device_id)
}

/// Store the link-time keys, the key-id counters and finally the account.
async fn persist_link<B: KvBackend + Clone>(
    store: &Rc<EncryptedStore<B>>,
    data: &ProvisionData,
    keys: &LinkKeys,
    account: &StoredAccount,
    window: HistoryWindow,
) -> Result<(), CoreError> {
    let mut sets = vec![(
        IdentityScope::Aci,
        IdentityKind::Aci,
        data.aci_identity,
        keys.registration_id,
        &keys.aci,
    )];
    if let (Some(set), Some(id)) = (&keys.pni, data.pni_identity) {
        sets.push((
            IdentityScope::Pni,
            IdentityKind::Pni,
            id,
            keys.pni_registration_id,
            set,
        ));
    }
    for (scope, kind, identity, reg, set) in sets {
        let mut s = ProtocolStores::new(store.clone(), scope, identity, reg);
        let signed_id = set.signed_pre_key.id().map_err(storage)?;
        s.save_signed_pre_key(signed_id, &set.signed_pre_key)
            .await
            .map_err(storage)?;
        let kyber_id = set.kyber_last_resort.id().map_err(storage)?;
        s.save_last_resort_kyber_pre_key(kyber_id, &set.kyber_last_resort)
            .await
            .map_err(storage)?;
        store.put(NS, key_ids_slot(kind), &KeyIds::random()).await?;
    }
    store.put(NS, K_SYNC_PENDING, &true).await?;
    // Linked with history (the key is only stored then): the history job
    // waits for the archive only with this marker.
    if account.ephemeral_backup_key.is_some() {
        mark_requested(store, window).await?;
    }
    // Last: the account's presence means "linked".
    store.put(NS, K_ACCOUNT, account).await?;
    // Durable (vault commit) before the link counts as done.
    store.flush().await
}

/// Generate, store and upload a batch of one-time pre-keys (`ec` / `pq`
/// select the kinds). Keys are stored and the id counters advanced before
/// the upload, so an uploaded key is never missing locally.
async fn upload_prekeys<B: KvBackend + Clone, R: Requester>(
    s: &Session<B>,
    chat: &R,
    kind: IdentityKind,
    ec: bool,
    pq: bool,
) -> Result<(), CoreError> {
    let (identity, stores, lock) = s
        .identity_for(kind)
        .ok_or_else(|| perr("no PNI identity"))?;
    let slot_lock = match kind {
        IdentityKind::Aci => &s.upload_locks[0],
        IdentityKind::Pni => &s.upload_locks[1],
    };
    let _upload = slot_lock.lock().await;
    let slot = key_ids_slot(kind);
    let mut ids = s
        .store
        .get::<KeyIds>(NS, slot)
        .await?
        .unwrap_or_else(KeyIds::random);
    let (ecs, kys) = account::generate_prekeys(
        &identity,
        ids.next_ec,
        ids.next_kyber,
        PRE_KEY_BATCH,
        &mut SystemRng,
    )?;
    let ecs = if ec { ecs } else { vec![] };
    let kys = if pq { kys } else { vec![] };
    {
        let _g = lock.lock().await;
        if s.receiver.is_wiped() {
            return Err(storage("store wiped (unlinked)"));
        }
        let mut st = stores.clone();
        for r in &ecs {
            st.save_pre_key(r.id().map_err(storage)?, r)
                .await
                .map_err(storage)?;
        }
        for r in &kys {
            st.save_kyber_pre_key(r.id().map_err(storage)?, r)
                .await
                .map_err(storage)?;
        }
        let n = PRE_KEY_BATCH as u32;
        if ec {
            ids.next_ec = account::next_key_id(ids.next_ec, n);
        }
        if pq {
            ids.next_kyber = account::next_key_id(ids.next_kyber, n);
        }
        s.store.put(NS, slot, &ids).await?;
        // Committed before the upload: an uploaded key is never missing in the vault.
        s.receiver.commit().await?;
    }
    let mut body = account::prekey_upload_body(&ecs, &kys)?;
    if let Some(obj) = body.as_object_mut() {
        if ecs.is_empty() {
            obj.remove("preKeys");
        }
        if kys.is_empty() {
            obj.remove("pqPreKeys");
        }
    }
    let resp = chat
        .request(
            "PUT",
            kind.upload_path(),
            vec!["content-type:application/json; charset=utf-8".into()],
            Some(body.to_string().into_bytes()),
        )
        .await?;
    match resp.status {
        200 | 204 => Ok(()),
        st => Err(CoreError::Network(format!(
            "pre-key upload failed: HTTP {st}"
        ))),
    }
}

/// Desktop `maybeUpdateKeys` (one-time keys only): top up each kind below
/// [`PRE_KEY_MINIMUM`].
async fn refill_prekeys<B: KvBackend + Clone>(
    s: &Session<B>,
    chat: &Chat,
    kind: IdentityKind,
) -> Result<(), CoreError> {
    let resp = chat
        .request(
            "GET",
            &format!("/v2/keys?identity={}", kind_name(kind)),
            vec![],
            None,
        )
        .await?;
    if resp.status != 200 {
        return Err(CoreError::Network(format!(
            "pre-key count failed: HTTP {}",
            resp.status
        )));
    }
    let counts: KeyCounts =
        serde_json::from_slice(&resp.body).map_err(|e| perr(format!("bad pre-key count: {e}")))?;
    let ec = counts.count < PRE_KEY_MINIMUM;
    let pq = counts.pq_count < PRE_KEY_MINIMUM;
    if !ec && !pq {
        return Ok(());
    }
    upload_prekeys(s, chat, kind, ec, pq).await
}

impl<B, F, C> Inner<B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    fn store(&self) -> Result<Rc<EncryptedStore<B>>, CoreError> {
        self.store.borrow().clone().ok_or_else(locked)
    }

    /// Our own ACI (service id string) while a session exists: the views
    /// show a quote of our own message as "You".
    fn own_aci(&self) -> Option<String> {
        self.session
            .borrow()
            .as_ref()
            .map(|s| s.receiver.our_aci_str())
    }

    /// The unauthenticated chat of a new session ([`UnauthChat`]): the
    /// chat host, [`CHAT_PATH`], through the client's
    /// [`TransportFactory`] like the authenticated chat, with the user
    /// agent only (no auth header of any kind), within the handshake
    /// timeout.
    fn unauth_chat(self: &Rc<Self>) -> UnauthChat {
        let weak = Rc::downgrade(self);
        UnauthChat::new(Box::new(move || {
            let weak = weak.clone();
            async move {
                let inner = weak.upgrade().ok_or_else(locked)?;
                let (chat, driver) = inner.open_chat(CHAT_PATH, &base_headers()).await?;
                Ok(UnauthConn {
                    chat: Box::new(chat),
                    driver: driver.run().map(drop).boxed_local().fuse(),
                })
            }
            .boxed_local()
        }))
    }

    /// Make buffered writes durable, then run `after` before any other
    /// commit can start (through the receiver's commit gate when linked).
    async fn commit_then(
        &self,
        store: &EncryptedStore<B>,
        after: impl FnOnce(),
    ) -> Result<(), CoreError> {
        let session = self.session.borrow().clone();
        match session {
            Some(s) => s.receiver.commit_then(after).await,
            None => {
                store.flush().await?;
                after();
                Ok(())
            }
        }
    }

    /// The stored message `msg_id` and its attachment `index`'s size, if
    /// the UI could have shown that index. Fails with `NotFound` if `stop`
    /// fired meanwhile.
    async fn find_attachment(
        &self,
        msg_id: &str,
        index: u32,
        stop: &Signal,
    ) -> Result<(Message, usize), AttachmentFailure> {
        let store = self.store().map_err(|_| AttachmentFailure::NotFound)?;
        let msg = find_message(&store, msg_id).await;
        drop(store);
        if stop.is_set() {
            return Err(AttachmentFailure::NotFound);
        }
        let msg = msg
            .map_err(|_| AttachmentFailure::Network)?
            .ok_or(AttachmentFailure::NotFound)?;
        // Only indices the UI was shown (`MessageView`) exist.
        let i = usize::try_from(index).map_err(|_| AttachmentFailure::NotFound)?;
        if i >= msg.attachments.len().min(MAX_ATTACHMENTS_PER_MESSAGE) {
            return Err(AttachmentFailure::NotFound);
        }
        Ok((msg, i))
    }

    /// See [`Client::open_attachment`].
    async fn open(self: &Rc<Self>, msg_id: &str, index: u32) -> OpenResult {
        // A lock at any await below makes this open fail with NotFound.
        let stop = self.open_stop.borrow().clone();
        let stale = || stop.is_set();
        let (msg, i) = self.find_attachment(msg_id, index, &stop).await?;
        let mut attachments = msg.attachments;
        let r = attachments.swap_remove(i);
        drop(attachments);

        let kept = self.kept_read(msg_id, index, &stop).await;
        if stale() {
            return Err(AttachmentFailure::NotFound);
        }
        if let Some(o) = kept? {
            return Ok(o);
        }
        let key = attachment_id(msg_id, index);
        let cached = self.open_cache.borrow_mut().get(&key);
        if let Some(o) = cached {
            return Ok(o);
        }
        if r.size > MAX_ATTACHMENT_BYTES {
            return Err(AttachmentFailure::TooLarge);
        }
        let download = self
            .pending
            .borrow_mut()
            .entry(key.clone())
            .or_insert_with(|| {
                self.clone()
                    .fetch_attachment(key.clone(), r, stop.clone())
                    .boxed_local()
                    .shared()
            })
            .clone();
        let mut waiting = Waiting {
            inner: self,
            key,
            download: Some(download),
        };
        let result = waiting.wait().await;
        if stale() {
            return Err(AttachmentFailure::NotFound);
        }
        result
    }

    /// The kept copy of attachment `index` of `msg_id`, if its index entry
    /// exists: read chunk by chunk by key (each evicted from the vault
    /// client's cache right after it was copied out), checked against the
    /// index's size, chunk count and SHA-256 (`Damaged` on any mismatch or
    /// missing chunk). Never touches the CDN. A chunk missing because an
    /// unkeep removed the index entry meanwhile means "not kept" (`None`).
    async fn kept_read(
        &self,
        msg_id: &str,
        index: u32,
        stop: &Signal,
    ) -> Result<Option<Opened>, AttachmentFailure> {
        let store = self.store().map_err(|_| AttachmentFailure::NotFound)?;
        let id = attachment_id(msg_id, index);
        // A damaged record is no copy: the CDN is tried (a keep rewrites it).
        let rec = kept::get_index_lenient(&store, &id)
            .await
            .map_err(|_| AttachmentFailure::Network)?;
        let Some(KeptRecord::V1 {
            size,
            chunks,
            sha256,
            content_type,
        }) = rec
        else {
            return Ok(None);
        };
        let size = usize::try_from(size)
            .ok()
            .filter(|&n| n as u64 <= u64::from(MAX_ATTACHMENT_BYTES))
            .ok_or(AttachmentFailure::Damaged)?;
        if chunks != chunk_count(size as u64, self.kept_chunk.get()) {
            return Err(AttachmentFailure::Damaged);
        }
        // Exact capacity: the buffer never reallocates, so no stray copies.
        let mut buf = Zeroizing::new(Vec::with_capacity(size));
        for n in 0..chunks {
            if stop.is_set() {
                return Err(AttachmentFailure::NotFound);
            }
            let key = chunk_key(&id, n);
            let overflow = Cell::new(false);
            let got = store
                .get_with(NS_KEPT, &key, |v| {
                    if buf.len() + v.len() > size {
                        overflow.set(true);
                    } else {
                        buf.extend_from_slice(v);
                    }
                    Ok(())
                })
                .await;
            store.evict(NS_KEPT, &key);
            match got {
                Ok(Some(())) if !overflow.get() => {}
                // Unkept meanwhile (the index goes first): not kept.
                Ok(None) if matches!(kept::get_index(&store, &id).await, Ok(None)) => {
                    return Ok(None);
                }
                Ok(_) => return Err(AttachmentFailure::Damaged),
                Err(_) => return Err(AttachmentFailure::Network),
            }
        }
        if buf.len() != size || <[u8; 32]>::from(Sha256::digest(&buf[..])) != sha256 {
            return Err(AttachmentFailure::Damaged);
        }
        Ok(Some(Opened {
            bytes: Rc::new(buf),
            content_type,
        }))
    }

    /// See [`Client::keep_attachment`]; abandoned (`Network`) once `cancel` fires: a running
    /// download is dropped at once (the auto-keep queue cancels at the end
    /// of its connection).
    ///
    /// Cleanup: once the index entry is known to be absent, every failure
    /// deletes this attachment's index entry and chunks (bounded by its
    /// declared size) before returning. Not after a lock: nothing is written
    /// then, and the leftover chunks (never an index entry) are overwritten
    /// by the next keep or deleted by the next unkeep of that attachment.
    /// An unreadable index entry is no cleanup case either (a complete copy
    /// may exist).
    async fn keep_with(
        self: &Rc<Self>,
        msg_id: &str,
        index: u32,
        cancel: &Signal,
    ) -> Result<(), KeepFailure> {
        self.keep_from(msg_id, index, cancel, None).await
    }

    /// [`Self::keep_with`] of plaintext already at hand (`given`: the bytes
    /// of a sent attachment, never downloaded), through the same cap
    /// check, chunk writes and cleanup.
    async fn keep_given(
        self: &Rc<Self>,
        msg_id: &str,
        index: u32,
        cancel: &Signal,
        given: Opened,
    ) -> Result<(), KeepFailure> {
        self.keep_from(msg_id, index, cancel, Some(given)).await
    }

    async fn keep_from(
        self: &Rc<Self>,
        msg_id: &str,
        index: u32,
        cancel: &Signal,
        given: Option<Opened>,
    ) -> Result<(), KeepFailure> {
        let stop = self.open_stop.borrow().clone();
        let Some(_keeping) = unless_stopped(self.keep_lock.lock(), cancel).await else {
            return Err(KeepFailure::Network);
        };
        if stop.is_set() {
            return Err(KeepFailure::NotFound);
        }
        let (msg, i) = self.find_attachment(msg_id, index, &stop).await?;
        let declared = u64::from(msg.attachments[i].size);
        // Given bytes must be exactly the attachment's.
        if given
            .as_ref()
            .is_some_and(|g| g.bytes.len() as u64 != declared)
        {
            return Err(KeepFailure::Damaged);
        }
        let id = attachment_id(msg_id, index);
        {
            let store = self.store().map_err(|_| KeepFailure::NotFound)?;
            // A record that does not decode is no copy: rewritten.
            let existing = store
                .get_with(NS_KEPT_INDEX, &id, |b| Ok(KeptRecord::decode(b).ok()))
                .await;
            if stop.is_set() {
                return Err(KeepFailure::NotFound);
            }
            match existing.map_err(|_| KeepFailure::Network)? {
                Some(Some(_)) => {
                    drop(store);
                    if self.clear_not_kept(&msg).await
                        && let Ok(store) = self.store()
                    {
                        self.message_updated(&store, &msg).await;
                    }
                    return Ok(());
                }
                // Its size is in the cached total: list again.
                Some(None) => self.kept_total.set(None),
                None => {}
            }
        }
        let mut result = self
            .keep_absent(msg_id, index, &id, declared, &stop, cancel, given)
            .await;
        // A delete for everyone does not take the keep lock: if one wiped
        // the message while this keep ran, the copy it wrote goes too
        // (undone below like a failed keep).
        if result.is_ok() && !stop.is_set() && self.message_deleted(msg_id).await {
            self.kept_total.set(None);
            result = Err(KeepFailure::NotFound);
        }
        if result.is_err() && !stop.is_set() {
            let cleaned = match self.store() {
                Ok(store) => store.delete(NS_KEPT_INDEX, &id).await.is_ok(),
                Err(_) => false,
            };
            if cleaned {
                let _ = self.delete_chunks(&id, declared, 0, &stop).await;
            }
        }
        if result.is_ok() {
            self.clear_not_kept(&msg).await;
            if let Ok(store) = self.store() {
                self.message_updated(&store, &msg).await;
            }
        }
        result
    }

    /// `NotFound` if message `msg_id` is stored as a tombstone.
    async fn not_deleted(&self, msg_id: &str) -> Result<(), KeepFailure> {
        if self.message_deleted(msg_id).await {
            self.kept_total.set(None);
            Err(KeepFailure::NotFound)
        } else {
            Ok(())
        }
    }

    /// A kept copy of `msg` exists now: clear its `not_kept` reason and
    /// commit (the caller emits `MessageUpdated`). Whether it changed.
    async fn clear_not_kept(&self, msg: &Message) -> bool {
        if msg.not_kept.is_none() {
            return false;
        }
        let session = self.session.borrow().clone();
        let Some(s) = session else { return false };
        match s.receiver.clear_not_kept(&msg.conv_id, &msg.id).await {
            Ok(true) => s.receiver.commit().await.is_ok(),
            _ => false,
        }
    }

    /// The keep of `id` whose index entry is absent: cap, download (unless
    /// `given`), chunks, index entry.
    #[allow(clippy::too_many_arguments)]
    async fn keep_absent(
        self: &Rc<Self>,
        msg_id: &str,
        index: u32,
        id: &str,
        declared: u64,
        stop: &Signal,
        cancel: &Signal,
        given: Option<Opened>,
    ) -> Result<(), KeepFailure> {
        let check = || {
            if stop.is_set() {
                Err(KeepFailure::NotFound)
            } else if cancel.is_set() {
                Err(KeepFailure::Network)
            } else {
                Ok(())
            }
        };
        if declared > u64::from(MAX_ATTACHMENT_BYTES) {
            return Err(KeepFailure::TooLarge);
        }
        // The kept total of the other attachments. Damaged records of
        // other attachments count at their declared size; this
        // attachment's own (if damaged; then the cache was cleared) is
        // rewritten. Listed only when the cache is unknown.
        let total = match self.kept_total.get() {
            Some(t) => t,
            None => {
                let store = self.store().map_err(|_| KeepFailure::NotFound)?;
                let listed = kept::read_index(&store, Some(id)).await;
                check()?;
                let listed = listed.map_err(|_| KeepFailure::Network)?;
                // Exact for all of the index only if `id` has no record.
                if !listed.damaged.contains(id) && !listed.kept.contains(id) {
                    self.kept_total.set(Some(listed.total));
                }
                listed.total
            }
        };
        check()?;
        if total.saturating_add(declared) > self.kept_cap.get() {
            return Err(KeepFailure::CapReached);
        }
        let opened = match given {
            Some(g) => g,
            None => {
                // No store handle is held during the download.
                let opened = unless_stopped(self.open(msg_id, index), cancel).await;
                check()?;
                opened.ok_or(KeepFailure::Network)??
            }
        };
        // A delete for everyone does not take the keep lock: nothing is
        // written once it is visible (what was committed before it is
        // wiped by the delete, which counts the chunks by declared size).
        self.not_deleted(msg_id).await?;
        let store = self.store().map_err(|_| KeepFailure::NotFound)?;
        // No session (a store-only client): no receive path to race with.
        let session = self.session.borrow().clone();
        let bytes = &opened.bytes[..];
        let chunk = self.kept_chunk.get().max(1);
        let chunks = chunk_count(bytes.len() as u64, chunk);
        let mut n = 0u32;
        for batch in bytes.chunks(chunk * KEPT_CHUNKS_PER_FLUSH) {
            let mut written = Vec::with_capacity(KEPT_CHUNKS_PER_FLUSH);
            {
                // Under the persist lock (keep lock -> persist, as the
                // sweep): a delete for everyone holds it for its whole
                // wipe, so "not deleted" stays true while this batch is
                // written. Vault reads and buffered puts only, never
                // held across the commit.
                let _persist = match &session {
                    Some(s) => Some(s.receiver.persist_lock().lock().await),
                    None => None,
                };
                if session.as_ref().is_some_and(|s| s.receiver.is_wiped()) {
                    return Err(KeepFailure::NotFound);
                }
                self.not_deleted(msg_id).await?;
                for part in batch.chunks(chunk) {
                    check()?;
                    let key = chunk_key(id, n);
                    store
                        .put_encoded(NS_KEPT, &key, part)
                        .await
                        .map_err(|_| KeepFailure::Network)?;
                    written.push(key);
                    n += 1;
                }
            }
            check()?;
            self.commit_then(&store, || {
                for k in &written {
                    store.evict(NS_KEPT, k);
                }
            })
            .await
            .map_err(|_| KeepFailure::Network)?;
        }
        let rec = KeptRecord::V1 {
            size: bytes.len() as u64,
            chunks,
            sha256: Sha256::digest(bytes).into(),
            content_type: opened.content_type.clone(),
        };
        let new_total = total.saturating_add(bytes.len() as u64);
        drop(opened);
        check()?;
        let rec = rec.encode().map_err(|_| KeepFailure::Network)?;
        {
            let _persist = match &session {
                Some(s) => Some(s.receiver.persist_lock().lock().await),
                None => None,
            };
            if session.as_ref().is_some_and(|s| s.receiver.is_wiped()) {
                return Err(KeepFailure::NotFound);
            }
            self.not_deleted(msg_id).await?;
            // Unknown until the record is committed.
            self.kept_total.set(None);
            store
                .put_encoded(NS_KEPT_INDEX, id, &rec)
                .await
                .map_err(|_| KeepFailure::Network)?;
        }
        // Past this point the keep completes: only a lock stops it.
        if stop.is_set() {
            return Err(KeepFailure::NotFound);
        }
        // Evict every chunk once more (the vault client also retries
        // evictions after each commit): none may stay cached.
        self.commit_then(&store, || {
            for n in 0..chunks {
                store.evict(NS_KEPT, &chunk_key(id, n));
            }
        })
        .await
        .map_err(|_| KeepFailure::Network)?;
        self.kept_total.set(Some(new_total));
        Ok(())
    }

    /// See [`Client::unkeep_attachment`].
    async fn unkeep(self: &Rc<Self>, msg_id: &str, index: u32) -> Result<(), KeepFailure> {
        let stop = self.open_stop.borrow().clone();
        let _keeping = self.keep_lock.lock().await;
        if stop.is_set() {
            return Err(KeepFailure::NotFound);
        }
        let (msg, i) = self.find_attachment(msg_id, index, &stop).await?;
        let declared = u64::from(msg.attachments[i].size);
        let id = attachment_id(msg_id, index);
        let store = self.store().map_err(|_| KeepFailure::NotFound)?;
        // A damaged record goes too (its chunks follow from the declared
        // size).
        let rec = kept::get_index_lenient(&store, &id).await;
        if stop.is_set() {
            return Err(KeepFailure::NotFound);
        }
        let had = match rec.map_err(|_| KeepFailure::Network)? {
            Some(KeptRecord::V1 { chunks, .. }) => chunks,
            None => 0,
        };
        self.kept_total.set(None);
        // The index goes first: a crash after it leaves only chunks, which
        // the next keep or unkeep cleans up.
        store
            .delete(NS_KEPT_INDEX, &id)
            .await
            .map_err(|_| KeepFailure::Network)?;
        self.delete_chunks(&id, declared, had, &stop).await?;
        self.message_updated(&store, &msg).await;
        Ok(())
    }

    /// Delete chunks `0..max(had, chunks for declared size)` of `id` (at
    /// most the chunks of [`MAX_ATTACHMENT_BYTES`]), commit
    /// (with any other buffered write) and evict them.
    async fn delete_chunks(
        &self,
        id: &str,
        declared: u64,
        had: u32,
        stop: &Signal,
    ) -> Result<(), KeepFailure> {
        let store = self.store().map_err(|_| KeepFailure::NotFound)?;
        let chunk = self.kept_chunk.get();
        let max = u64::from(MAX_ATTACHMENT_BYTES);
        let n = had
            .max(chunk_count(declared.min(max), chunk))
            .min(chunk_count(max, chunk));
        for k in 0..n {
            if stop.is_set() {
                return Err(KeepFailure::NotFound);
            }
            store
                .delete(NS_KEPT, &chunk_key(id, k))
                .await
                .map_err(|_| KeepFailure::Network)?;
        }
        if stop.is_set() {
            return Err(KeepFailure::NotFound);
        }
        self.commit_then(&store, || {
            for k in 0..n {
                store.evict(NS_KEPT, &chunk_key(id, k));
            }
        })
        .await
        .map_err(|_| KeepFailure::Network)
    }

    /// Emit `MessageUpdated` for `msg` as stored now (re-read, so a receipt
    /// or read sync stored during the keep is not overwritten in the UI),
    /// with its current `kept` flags (when connected).
    async fn message_updated(&self, store: &EncryptedStore<B>, msg: &Message) {
        let sink = self.sink.borrow().clone();
        let Some(sink) = sink else { return };
        let Ok(Some(current)) = crate::receive::get_message(store, &msg.conv_id, &msg.id).await
        else {
            return;
        };
        let own = self.own_aci();
        if let Ok(view) = kept::message_view(store, own.as_deref(), &current).await {
            emit(&sink, &Event::MessageUpdated { message: view });
        }
    }

    /// The keep work of one connection: the auto-keep queue and the bulk
    /// job ([`Client::load_media`]). Started by the first `queueEmpty`,
    /// worked again on every later wake-up (a new `queueEmpty`, an enqueue,
    /// a new bulk job). The auto-keep queue goes first; the bulk job is
    /// worked one attachment at a time, and an enqueue that arrives
    /// meanwhile is served before its next attachment. Ends when the
    /// connection `ended` (or its wake-ups end).
    async fn keep_worker(
        self: &Rc<Self>,
        s: &Session<B>,
        mut wake: mpsc::UnboundedReceiver<KeepWake>,
        sink: &EventSink,
        ended: &Signal,
    ) {
        let mut started = false;
        // `Network` failures of this connection: retried on the next one.
        let mut skip = HashSet::new();
        // The bulk job (its id) that hit a network failure: resumed on the
        // next connection. Another job (after a Stop and a new load) runs.
        let mut bulk_paused: Option<u64> = None;
        loop {
            let Some(Some(w)) = unless_stopped(wake.next(), ended).await else {
                return;
            };
            started |= w == KeepWake::QueueEmpty;
            while let Ok(w) = wake.try_recv() {
                started |= w == KeepWake::QueueEmpty;
            }
            if !started {
                continue;
            }
            let mut queue_due = true;
            loop {
                if queue_due && !self.work_keep_queue(s, &mut skip, sink, ended).await {
                    return;
                }
                queue_due = false;
                match self.work_bulk_step(sink, ended, &mut bulk_paused).await {
                    BulkStep::Stop => return,
                    BulkStep::Idle => break,
                    BulkStep::Progressed => {
                        while let Ok(w) = wake.try_recv() {
                            queue_due |= w != KeepWake::Bulk;
                        }
                    }
                }
            }
        }
    }

    /// Work the next attachment of the bulk job (see the module docs,
    /// "Loading media from the history").
    async fn work_bulk_step(
        self: &Rc<Self>,
        sink: &EventSink,
        ended: &Signal,
        paused: &mut Option<u64>,
    ) -> BulkStep {
        let stop = self.open_stop.borrow().clone();
        if stop.is_set() || ended.is_set() {
            return BulkStep::Stop;
        }
        // Read under the bulk lock, with the stop signal of this job: a
        // Stop after this point fires `halt`.
        let (job, cursor, halt) = {
            let _b = self.bulk_lock.lock().await;
            let Ok(store) = self.store() else {
                return BulkStep::Stop;
            };
            let loaded = media::load_job(&store).await;
            let halt = self.bulk_stop.borrow().clone();
            match loaded {
                Ok(Some((job, cursor))) => (job, cursor, halt),
                // No job; or one that cannot be read (left alone until
                // Stop or reset; a storage failure is retried on the next
                // wake-up).
                Ok(None) | Err(_) => return BulkStep::Idle,
            }
        };
        // Paused by a network failure until the next connection.
        if *paused == Some(job.job_id()) {
            return BulkStep::Idle;
        }
        let Ok(next) = usize::try_from(cursor.next) else {
            return BulkStep::Idle;
        };
        let Some(item) = job.items().get(next) else {
            // Every item done (a commit was interrupted before the end).
            return self.update_bulk(&job, cursor, None, sink).await;
        };
        let size = item.size;
        let item_id = item.id.clone();
        let outcome = match kept::parse_attachment_id(&item.id) {
            None => BulkOutcome::Failed,
            Some((msg_id, index)) => {
                let r = self.keep_unless(msg_id, index, ended, &halt).await;
                if stop.is_set() || ended.is_set() {
                    return BulkStep::Stop;
                }
                if halt.is_set() {
                    // Stopped: the job is gone, nothing is counted.
                    return BulkStep::Progressed;
                }
                match r {
                    Ok(()) => BulkOutcome::Kept,
                    Err(KeepFailure::Network) => BulkOutcome::Retry,
                    // Expired or deleted on the CDN: never offered again.
                    Err(KeepFailure::Gone) => BulkOutcome::Gone,
                    // Gone or expired, damaged, too large, unavailable, over
                    // the cap, or its message was deleted meanwhile.
                    Err(_) => BulkOutcome::Failed,
                }
            }
        };
        let step = self
            .update_bulk(&job, cursor, Some((outcome, &item_id, size)), sink)
            .await;
        // Not counted as failed yet: tried again on the next connection.
        if outcome == BulkOutcome::Retry
            && step == BulkStep::Progressed
            && cursor.attempts.saturating_add(1) < BULK_MAX_ATTEMPTS
        {
            *paused = Some(job.job_id());
            return BulkStep::Idle;
        }
        step
    }

    /// [`Self::keep_with`], abandoned when `ended` or `halt` fires (its
    /// cleanup runs as for a cancel).
    async fn keep_unless(
        self: &Rc<Self>,
        msg_id: &str,
        index: u32,
        ended: &Signal,
        halt: &Signal,
    ) -> Result<(), KeepFailure> {
        let cancel = Signal::default();
        let keep = self.keep_with(msg_id, index, &cancel);
        let relay = async {
            {
                let a = ended.wait();
                let b = halt.wait();
                pin_mut!(a, b);
                select(a, b).await;
            }
            cancel.fire();
            futures::future::pending::<Result<(), KeepFailure>>().await
        };
        pin_mut!(keep, relay);
        match select(keep, relay).await {
            Either::Left((r, _)) | Either::Right((r, _)) => r,
        }
    }

    /// Count `done` (an outcome and the item's size; `None`: nothing new)
    /// into the job's cursor and commit it, or, once every item is done,
    /// delete the job and emit [`Event::MediaLoadDone`]. Nothing happens
    /// when the job was stopped or replaced meanwhile.
    async fn update_bulk(
        &self,
        job: &BulkJob,
        mut c: BulkCursor,
        done: Option<(BulkOutcome, &str, u64)>,
        sink: &EventSink,
    ) -> BulkStep {
        let s = self.session.borrow().clone();
        let Some(s) = s else {
            return BulkStep::Stop;
        };
        let _b = self.bulk_lock.lock().await;
        // Still this job? (Stop deletes the cursor with the job; a new job
        // has another id.)
        match media::load_job(&s.store).await {
            Ok(Some((j, _))) if j.job_id() == job.job_id() => {}
            Ok(_) => return BulkStep::Progressed,
            Err(_) => return BulkStep::Stop,
        }
        let total = u32::try_from(job.items().len()).unwrap_or(u32::MAX);
        let mut gone: Option<&str> = None;
        if let Some((outcome, id, size)) = done {
            let advance = match outcome {
                BulkOutcome::Kept => {
                    c.kept = c.kept.saturating_add(1);
                    true
                }
                BulkOutcome::Failed => {
                    c.failed = c.failed.saturating_add(1);
                    true
                }
                BulkOutcome::Gone => {
                    c.failed = c.failed.saturating_add(1);
                    gone = Some(id);
                    true
                }
                BulkOutcome::Retry => {
                    c.attempts = c.attempts.saturating_add(1);
                    if c.attempts >= BULK_MAX_ATTEMPTS {
                        c.failed = c.failed.saturating_add(1);
                        true
                    } else {
                        false
                    }
                }
            };
            if advance {
                c.next = c.next.saturating_add(1);
                c.bytes_done = c.bytes_done.saturating_add(size);
                c.attempts = 0;
            }
        }
        let finished = c.next >= total;
        let staged = async {
            let _p = s.receiver.persist_lock().lock().await;
            if s.receiver.is_wiped() {
                return Err(locked());
            }
            // A gone attachment's index entry: no longer available (in the
            // cursor's commit; an entry deleted with its message stays
            // deleted).
            if let Some(id) = gone
                && let Some(media::MediaEntry::V1 {
                    upload_ts, size, ..
                }) = media::get_entry(&s.store, id).await?
            {
                let e = media::MediaEntry::V1 {
                    upload_ts,
                    size,
                    available: false,
                };
                s.store
                    .put_encoded(media::NS_MEDIA, id, &e.encode()?)
                    .await?;
            }
            if finished {
                media::delete_job(&s.store).await
            } else {
                s.store
                    .put_encoded(media::NS_BULK, media::K_CURSOR, &c.encode()?)
                    .await
            }
        };
        if staged.await.is_err() || s.receiver.commit().await.is_err() {
            return BulkStep::Stop;
        }
        emit(sink, &BulkProgress::of(job, &c).event());
        if finished {
            emit(
                sink,
                &Event::MediaLoadDone {
                    kept: c.kept,
                    failed: c.failed,
                },
            );
            return BulkStep::Idle;
        }
        BulkStep::Progressed
    }

    /// Keep queued attachments one at a time until none is left to try.
    /// `false` once locked, the vault failed or the connection `ended` (stop
    /// working; a keep in progress is abandoned and its entry stays).
    async fn work_keep_queue(
        self: &Rc<Self>,
        s: &Session<B>,
        skip: &mut HashSet<String>,
        sink: &EventSink,
        ended: &Signal,
    ) -> bool {
        let stop = self.open_stop.borrow().clone();
        loop {
            if stop.is_set() || ended.is_set() {
                return false;
            }
            let Ok(store) = self.store() else {
                return false;
            };
            let queue = store.list_with(NS_KEEPQ, |_| Ok(())).await;
            // No store handle is held during a keep.
            drop(store);
            let Ok(queue) = queue else {
                return false;
            };
            let Some(id) = queue
                .into_iter()
                .map(|(k, _)| k)
                .find(|k| !skip.contains(k))
            else {
                return true;
            };
            let drop_entry = match kept::parse_attachment_id(&id) {
                None => true,
                Some((msg_id, index)) => match self.keep_with(msg_id, index, ended).await {
                    _ if ended.is_set() => return false,
                    Err(KeepFailure::Network) => {
                        skip.insert(id.clone());
                        false
                    }
                    Err(KeepFailure::NotFound) if stop.is_set() => return false,
                    Err(KeepFailure::CapReached) => {
                        if !s.cap_noticed.replace(true) {
                            emit(sink, &Event::KeepCapReached);
                        }
                        true
                    }
                    // Kept, or never keepable (gone, damaged, too large, no
                    // such message).
                    _ => true,
                },
            };
            if drop_entry {
                let Ok(store) = self.store() else {
                    return false;
                };
                if stop.is_set() || store.delete(NS_KEEPQ, &id).await.is_err() {
                    return false;
                }
                if self.commit_then(&store, || {}).await.is_err() {
                    return false;
                }
            }
        }
    }

    /// Kept media wiped by deletes for everyone (call after the commit):
    /// out of the vault cache and the open-attachment cache.
    fn forget_deleted(&self, s: &Session<B>) {
        let gone = s.receiver.take_deleted_media();
        if gone.chunks.is_empty() && gone.messages.is_empty() {
            return;
        }
        for k in &gone.chunks {
            s.store.evict(NS_KEPT, k);
        }
        let mut cache = self.open_cache.borrow_mut();
        for id in &gone.messages {
            cache.remove_message(id);
        }
        drop(cache);
        self.kept_total.set(None);
    }

    /// Sweep expired messages ([`expiry`]) by Signal server time, if it is
    /// known and fresh (else nothing happens: `Ok(false)`). Holds the keep
    /// lock (a keep in progress never writes media of a deleted message;
    /// `wait_keep = false`: skip the sweep if a keep runs), then the ACI
    /// lock (no message is removed while a send holds it, so a quoted
    /// original cannot expire during a send's network part;
    /// `wait_keep = false`: skip the sweep if it is held), then the persist
    /// lock (order keep -> aci -> persist; the ACI and persist locks are
    /// released before the commit), commits, evicts deleted chunks and dropped decrypted
    /// attachments of deleted messages from the caches, then emits the
    /// events.
    async fn sweep_once(&self, s: &Session<B>, wait_keep: bool) -> Result<bool, CoreError> {
        if self
            .server_offset_ms
            .fresh_now_ms(self.clock.now_ms())
            .is_none()
        {
            return Ok(false);
        }
        let _keeping = if wait_keep {
            self.keep_lock.lock().await
        } else {
            match self.keep_lock.try_lock() {
                Some(g) => g,
                None => return Ok(false),
            }
        };
        let swept = {
            // The ACI lock (order keep -> aci -> persist): no message is
            // removed while a send holds it, so an original cannot expire
            // during the network part of a send that quotes it (signal-facts
            // 6.2). The opportunistic sweep does not wait for it.
            let _aci = if wait_keep {
                s.receiver.aci_lock().lock().await
            } else {
                match s.receiver.aci_lock().try_lock() {
                    Some(g) => g,
                    None => return Ok(false),
                }
            };
            let _p = s.receiver.persist_lock().lock().await;
            if s.receiver.is_wiped() {
                return Err(locked());
            }
            // Read only now: the locks may have taken a while.
            let Some(now) = self.server_offset_ms.fresh_now_ms(self.clock.now_ms()) else {
                return Ok(false);
            };
            let own = s.receiver.our_aci_str();
            let swept = expiry::sweep_with(
                &s.store,
                now,
                self.kept_chunk.get(),
                &own,
                &self.tombstone_day,
            )
            .await;
            // Kept media of deleted messages may have gone.
            if swept.as_ref().map_or(true, |w| !w.is_empty()) {
                self.kept_total.set(None);
            }
            swept?
        };
        if swept.is_empty() {
            return Ok(true);
        }
        let store = &s.store;
        s.receiver
            .commit_then(|| {
                for k in &swept.chunks {
                    store.evict(NS_KEPT, k);
                }
            })
            .await?;
        if !swept.removed.is_empty() {
            let mut cache = self.open_cache.borrow_mut();
            for id in &swept.removed {
                cache.remove_message(id);
            }
        }
        let sink = self.sink.borrow().clone();
        if let Some(sink) = sink {
            for e in &swept.events {
                emit(&sink, e);
            }
            // Replies whose copied quote of a removed message was wiped.
            emit_cleared(&sink, store, self.own_aci().as_deref(), &swept.cleared).await;
        }
        // A title that could not be read: reported only now, after the
        // committed removals' events are out.
        if let Some(e) = swept.title_error {
            return Err(e);
        }
        Ok(true)
    }

    /// The sweep of one connection: once Signal server time is known, then
    /// every [`SWEEP_INTERVAL_MS`] until the connection `ended`.
    async fn sweeper(&self, s: &Session<B>, ended: &Signal) {
        loop {
            if unless_stopped(self.server_offset_ms.wait_now_ms(&self.clock), ended)
                .await
                .is_none()
            {
                return;
            }
            let _ = self.sweep_once(s, true).await;
            if unless_stopped(self.clock.sleep_ms(SWEEP_INTERVAL_MS), ended)
                .await
                .is_none()
            {
                return;
            }
        }
    }

    /// Refresh the groups whose messages carried a higher revision
    /// (`RevisionSeen`, queued by `serve` after each commit), concurrently,
    /// while the connection is up (`ended` not fired). Failures are dropped,
    /// but the revision stays noted as seen: the next open or send fetches
    /// the state first (`BeforeSend` and `Opened` fetch while a newer
    /// revision than the stored one was seen; no backoff for them). Another
    /// message with a still higher revision asks again (the same or a
    /// lower one does not, and not within the backoff). A refresh cut off by the
    /// end of the connection is dropped with it (its writes, if any, are
    /// committed by the next commit; see [`crate::groups::refresh`]).
    async fn group_worker(
        &self,
        s: &Session<B>,
        mut seen: mpsc::UnboundedReceiver<(String, u32)>,
        ended: &Signal,
    ) {
        let work = run_capped(
            &mut seen,
            GROUP_REFRESH_CONCURRENCY,
            |(conv_id, revision)| async move {
                let _ = s
                    .groups
                    .refresh(&conv_id, RefreshReason::RevisionSeen(revision))
                    .await;
            },
        );
        unless_stopped(work, ended).await;
    }

    /// Work the picture queue ([`crate::pictures`]) while the connection
    /// is up (`ended` not fired): profile fetches on the session's
    /// unauthenticated chat, blobs from cdn 0 through this client's
    /// transport factory. A fetch cut off by the end of the connection is
    /// dropped with it; a result that outlives its session is never
    /// written (the session check runs under the persist lock).
    async fn picture_worker(&self, s: &Rc<Session<B>>, sink: &EventSink, ended: &Signal) {
        self.forget_own_picture(s).await;
        let net = ClientPictureNet {
            inner: self,
            unauth: &s.unauth,
        };
        let alive = || {
            self.session
                .borrow()
                .as_ref()
                .is_some_and(|c| Rc::ptr_eq(c, s))
        };
        let emit_event = |e: &Event| emit(sink, e);
        let revisit = async {
            loop {
                let seen = self.pictures.revisit_count();
                self.revisit_view(s).await;
                self.pictures.revisits(&self.clock, seen).await;
            }
        };
        let worker = crate::pictures::Worker {
            state: &self.pictures,
            store: &s.store,
            receiver: &s.receiver,
            net: &net,
            clock: &self.clock,
            server: &self.server_offset_ms,
            alive: &alive,
            emit: &emit_event,
        };
        let run = worker.run();
        pin_mut!(revisit, run);
        unless_stopped(select(revisit, run), ended).await;
    }

    /// Note to Self's avatar is never a picture (signal-facts 6.16), but
    /// builds before it asked for ours (the chat was listed under our ACI):
    /// a record of our own ACI left by one is deleted when the connection
    /// starts, so it no longer counts against
    /// [`crate::pictures::TOTAL_BYTES`]. Under the ACI and persist locks,
    /// committed as the picture worker does. Best effort: a failure leaves
    /// it for the next connection (it is never served either way).
    async fn forget_own_picture(&self, s: &Rc<Session<B>>) {
        let me = s.receiver.our_aci_str();
        let _aci = s.receiver.aci_lock().lock().await;
        let forgotten = {
            let _p = s.receiver.persist_lock().lock().await;
            if s.receiver.is_wiped() {
                return;
            }
            crate::pictures::forget(&s.store, &me).await
        };
        if matches!(forgotten, Ok(true)) {
            let _ = s.receiver.commit().await;
        }
    }

    /// Look at the view set again ([`crate::pictures`], "Serving"): its
    /// due ids replace the queue, unless the session or the view changed
    /// meanwhile. When the connection starts, then every
    /// [`crate::pictures::REVISIT_MS`] and on [`crate::pictures::Pictures::revisit`].
    async fn revisit_view(&self, s: &Rc<Session<B>>) {
        let seq = self.pictures.view_seq();
        let view = self.pictures.view();
        let open = self.pictures.view_open();
        if view.is_empty() {
            return;
        }
        let now_secs = self
            .server_offset_ms
            .fresh_now_ms(self.clock.now_ms())
            .map(|t| t / 1000);
        let Ok((_, due)) = crate::pictures::view_lookup(
            &self.pictures,
            &s.store,
            &view,
            open,
            now_secs,
            &s.account.aci,
        )
        .await
        else {
            return;
        };
        let current = self
            .session
            .borrow()
            .as_ref()
            .is_some_and(|c| Rc::ptr_eq(c, s));
        if current {
            self.pictures.requeue_view(seq, &view, due);
        }
    }

    /// Run the wanted storage syncs while the connection is up (`ended` not
    /// fired), one at a time, each after [`STORAGE_DEBOUNCE_MS`] without a
    /// new trigger (Desktop's debounced, serialized job,
    /// `storage.preload.ts` L3298-3338). Then, by outcome
    /// (L1366-1394, L2888-2897):
    /// - `Done`: a stop in progress is cancelled, and the typing setting
    ///   it may have changed applies (`apply_typing_setting`; its events
    ///   to `sink`);
    /// - `NoKey`: the backoff is reset and the phone asked for its keys
    ///   once;
    /// - `Undecryptable`: a stop is due after the backoff's wait
    ///   (`Session::storage_stop`; Desktop's detached, deduplicated
    ///   `stopStorageServiceSync`). The wait blocks nothing: syncs wanted
    ///   meanwhile run with the key, and one that fails again joins the
    ///   stop in progress (no second step, no second request). When it is
    ///   due, the key is dropped and, unless the backoff is full, the phone
    ///   asked for its keys. A `Keys` sync during the run or the wait, or
    ///   a sync that applied a manifest meanwhile, cancels the stop. The
    ///   stop is the session's: a reconnect keeps it;
    /// - `Failed`: the typing setting's cache is dropped (a failed commit
    ///   may have left its staged value in the vault), so the next
    ///   `apply_typing_setting` does the full work;
    /// - anything else: nothing (the next trigger tries again), except a
    ///   sync cut off by the connection's end, which the next connection
    ///   runs again.
    ///
    /// A queued pin job ([`Client::set_pinned`]) runs at the next turn,
    /// without the debounce, in the same serialized order
    /// ([`crate::storage_service::sync::run_pin`]; Desktop's upload job runs
    /// in `storageJobQueue` with the syncs, L3264-3289). Its last sync's
    /// outcome is handled as above. After a write the backoff is reset and
    /// our other devices get `FetchLatest{STORAGE_MANIFEST}` (Desktop
    /// `uploadManifest` L1345-1351). A job cut off by the connection's end
    /// (the server may have taken its write) leaves a sync wanted for the
    /// next connection. When the worker ends, every job still queued is
    /// answered `unavailable`.
    async fn storage_worker(&self, s: &Session<B>, chat: &Chat, sink: &EventSink, ended: &Signal) {
        use crate::storage_service::sync::PinResult;
        // Pin jobs run while this is up; the queued ones are answered when
        // it ends (also when this future is dropped).
        let _up = StorageUp::new(s);
        loop {
            // A stop that is due, or moot after a `Keys` sync.
            if let Some((due, keys_seen)) = s.storage_stop.get() {
                if s.storage_keys_seen.get() != keys_seen {
                    s.storage_stop.set(None);
                } else if self.clock.now_ms() >= due {
                    s.storage_stop.set(None);
                    s.storage_key_dropped.set(true);
                    if !s.storage_backoff.get().is_full() {
                        self.request_keys(s).await;
                    }
                    continue;
                }
            }
            // A queued pin job runs now, without the debounce: its first
            // step is a sync, which takes a wanted one along.
            // Not once the connection ended: the queued ones are answered
            // when the worker ends.
            let job = if ended.is_set() {
                None
            } else {
                s.pin_jobs.borrow_mut().pop_front()
            };
            if let Some(job) = job {
                s.storage_pending.set(false);
                let keys_seen = s.storage_keys_seen.get();
                // Boxed: the job's future (TLS calls) stays off the
                // connection future's stack.
                let run = Box::pin(self.storage_pin(s, chat, sink, ended, &job.change)).await;
                let cut = Box::pin(self.after_sync(s, sink, run.sync, keys_seen, ended)).await;
                let written = run.result == PinResult::Written;
                if written {
                    // Desktop `uploadManifest` L1345-1347.
                    let mut b = s.storage_backoff.get();
                    b.reset();
                    s.storage_backoff.set(b);
                }
                let _ = job.reply.send(self.pin_answer(s, run.result, ended));
                // Cut off by the connection's end, maybe after the server
                // took the write: the next connection syncs.
                if run.result == PinResult::Failed && ended.is_set() {
                    s.storage_pending.set(true);
                }
                if written {
                    self.send_fetch_latest(s).await;
                }
                if cut {
                    return;
                }
                continue;
            }
            let seen = s.storage_wake.count();
            let stop_in = s
                .storage_stop
                .get()
                .map(|(due, _)| due.saturating_sub(self.clock.now_ms()));
            let stop = async {
                match stop_in {
                    Some(ms) => self.clock.sleep_ms(ms).await,
                    None => futures::future::pending::<()>().await,
                }
            };
            let woken = s.storage_wake.after(seen);
            pin_mut!(stop, woken);
            if !s.storage_pending.get() {
                // A trigger, or the stop's time.
                if unless_stopped(select(woken, stop), ended).await.is_none() {
                    return;
                }
                continue;
            }
            // Debounced: a new trigger starts the wait again.
            let quiet = self.clock.sleep_ms(STORAGE_DEBOUNCE_MS);
            pin_mut!(quiet);
            match unless_stopped(select(quiet, woken), ended).await {
                None => return,
                Some(Either::Right(_)) => continue,
                Some(Either::Left(_)) => {}
            }
            s.storage_pending.set(false);
            let keys_seen = s.storage_keys_seen.get();
            // Boxed: the sync's future (TLS calls) stays off the
            // connection future's stack.
            let outcome = Box::pin(self.storage_sync(s, chat, ended)).await;
            if Box::pin(self.after_sync(s, sink, outcome, keys_seen, ended)).await {
                return;
            }
        }
    }

    /// The storage worker's handling of a sync's `outcome` (a plain sync's,
    /// or the last of a pin job's), `keys_seen` the `Keys` syncs seen when
    /// it started (see [`Self::storage_worker`]). True: the worker ends
    /// (the sync was cut off by the connection's end; the next connection
    /// runs it again).
    async fn after_sync(
        &self,
        s: &Session<B>,
        sink: &EventSink,
        outcome: crate::storage_service::sync::SyncOutcome,
        keys_seen: u64,
        ended: &Signal,
    ) -> bool {
        use crate::storage_service::sync::SyncOutcome;
        match outcome {
            SyncOutcome::NoKey => {
                let mut b = s.storage_backoff.get();
                b.reset();
                s.storage_backoff.set(b);
                self.request_keys(s).await;
            }
            // A stop in progress takes it (Desktop deduplicates); new
            // keys during the run make it moot.
            SyncOutcome::Undecryptable
                if s.storage_stop.get().is_some() || s.storage_keys_seen.get() != keys_seen => {}
            SyncOutcome::Undecryptable => {
                let mut b = s.storage_backoff.get();
                let wait = b.delay_and_increment();
                s.storage_backoff.set(b);
                let due = self.clock.now_ms().saturating_add(wait);
                s.storage_stop.set(Some((due, keys_seen)));
            }
            // The key works ([`Self::after_done`]).
            SyncOutcome::Done => self.after_done(s, sink).await,
            // Cut off by the connection's end: the next one tries again.
            SyncOutcome::Failed if ended.is_set() => {
                s.typing_applied.set(None);
                s.storage_pending.set(true);
                return true;
            }
            // A failed commit may still leave its staged setting in the
            // vault: the next `apply_typing_setting` does the full work.
            SyncOutcome::Failed => s.typing_applied.set(None),
            SyncOutcome::Same | SyncOutcome::NoManifest => {}
        }
        false
    }

    /// The handling of a sync that applied a manifest: a stop in progress
    /// is cancelled (the key works) and the typing setting it may have
    /// changed applies now, after its commit and its
    /// `conversationUpdated`s; its records may have blocked a typer or a
    /// caller.
    async fn after_done(&self, s: &Session<B>, sink: &EventSink) {
        #[cfg(test)]
        s.after_done_runs.set(s.after_done_runs.get() + 1);
        s.storage_stop.set(None);
        self.apply_typing_setting(s, sink).await;
        Box::pin(self.drop_blocked_typers(s, sink)).await;
        Box::pin(self.drop_blocked_rings(s, sink)).await;
    }

    /// What [`Client::set_pinned`] answers for a pin job that ended with
    /// `result`: `Written` and `Unchanged` are done; a job cut off by a
    /// lock, or by the session's end (uncommitted, wiped), is `locked`;
    /// `Full`, `Unavailable` and `Failed` their fixed errors
    /// ([`pin_error_text`]).
    fn pin_answer(
        &self,
        s: &Session<B>,
        result: crate::storage_service::sync::PinResult,
        ended: &Signal,
    ) -> Result<(), CoreError> {
        use crate::storage_service::sync::PinResult;
        // `Client::lock` takes `running` before it stops the loop.
        let locking = ended.is_set()
            && (self.running.borrow().is_none()
                || s.receiver.is_uncommitted()
                || s.receiver.is_wiped());
        match result {
            PinResult::Written | PinResult::Unchanged => Ok(()),
            PinResult::Full => Err(perr(PIN_FULL)),
            _ if locking => Err(locked()),
            PinResult::Unavailable => Err(perr(PIN_UNAVAILABLE)),
            PinResult::Failed => Err(perr(PIN_FAILED)),
        }
    }

    /// Tell our other devices that the storage service has a new manifest
    /// (`FetchLatest{STORAGE_MANIFEST}`, Desktop `uploadManifest`
    /// L1349-1351); a failure is dropped (the phone also syncs on its
    /// own). Boxed: a send is a large future.
    async fn send_fetch_latest(&self, s: &Session<B>) {
        use sp::sync_message::fetch_latest::Type;
        let send = s
            .sender
            .send_fetch_latest(Type::StorageManifest, self.clock.now_ms());
        let _ = Box::pin(send).await;
    }

    /// Ask our phone for its keys (`Request{KEYS}`); a failure is dropped
    /// (the next trigger asks again). Boxed: a send is a large future.
    async fn request_keys(&self, s: &Session<B>) {
        use sp::sync_message::request::Type;
        let send = s.sender.request_sync(Type::Keys, self.clock.now_ms());
        let _ = Box::pin(send).await;
    }

    /// One storage sync of session `s` ([`crate::storage_service::sync::run_sync`]):
    /// credentials over `chat`, storage calls through the transport
    /// factory, events to the sink. A failure after staging ends the
    /// session uncommitted; the connection loop's end tears it down.
    async fn storage_sync(
        &self,
        s: &Session<B>,
        chat: &Chat,
        ended: &Signal,
    ) -> crate::storage_service::sync::SyncOutcome {
        #[cfg(test)]
        let roots = self.roots.borrow().clone();
        #[cfg(not(test))]
        let roots = None;
        let sink = self.sink.borrow().clone();
        let emit_to = |e: &Event| {
            if let Some(sink) = &sink {
                emit(sink, e);
            }
        };
        let end = || self.end_uncommitted(s);
        let want = || s.storage_pending.set(true);
        let env = crate::storage_service::sync::SyncEnv {
            store: &s.store,
            receiver: &s.receiver,
            factory: &self.factory,
            clock: &self.clock,
            roots,
            chat,
            account: &s.account,
            storage_key_dropped: &s.storage_key_dropped,
            emit: &emit_to,
            end_uncommitted: &end,
            want_sync: &want,
            ended,
        };
        crate::storage_service::sync::run_sync(&env).await
    }

    /// One pin job of session `s` ([`crate::storage_service::sync::run_pin`]),
    /// written from our device id, in [`Self::storage_sync`]'s setting.
    async fn storage_pin(
        &self,
        s: &Session<B>,
        chat: &Chat,
        out: &EventSink,
        ended: &Signal,
        change: &crate::storage_service::write::PinChange,
    ) -> crate::storage_service::sync::PinRun {
        #[cfg(test)]
        let roots = self.roots.borrow().clone();
        #[cfg(not(test))]
        let roots = None;
        let sink = self.sink.borrow().clone();
        let emit_to = |e: &Event| {
            if let Some(sink) = &sink {
                emit(sink, e);
            }
        };
        let end = || self.end_uncommitted(s);
        let want = || s.storage_pending.set(true);
        let env = crate::storage_service::sync::SyncEnv {
            store: &s.store,
            receiver: &s.receiver,
            factory: &self.factory,
            clock: &self.clock,
            roots,
            chat,
            account: &s.account,
            storage_key_dropped: &s.storage_key_dropped,
            emit: &emit_to,
            end_uncommitted: &end,
            want_sync: &want,
            ended,
        };
        // A sync that applied a manifest before a retry: its handling now.
        let on_done = || Box::pin(self.after_done(s, out));
        crate::storage_service::sync::run_pin(&env, change, s.account.device_id, on_done).await
    }

    /// Send the queued read syncs while the connection is up (`ended` not
    /// fired): at once when it starts and whenever reads are queued; after
    /// a failure again after [`READ_SYNC_RETRY_MIN_MS`], doubling up to
    /// [`READ_SYNC_RETRY_MAX_MS`].
    async fn read_sync_worker(&self, s: &Session<B>, ended: &Signal) {
        let mut failures = 0u32;
        loop {
            let seen = self.read_sync_wake.count();
            // Reads queued while this ran bumped the wake: tried again at once.
            let retry_ms = match self.flush_read_syncs(s).await {
                Ok(()) => {
                    failures = 0;
                    None
                }
                Err(_) => {
                    let ms =
                        (READ_SYNC_RETRY_MIN_MS << failures.min(10)).min(READ_SYNC_RETRY_MAX_MS);
                    failures = failures.saturating_add(1);
                    Some(ms)
                }
            };
            let woken = self.read_sync_wake.after(seen);
            let later = async {
                match retry_ms {
                    Some(ms) => self.clock.sleep_ms(ms).await,
                    None => futures::future::pending::<()>().await,
                }
            };
            pin_mut!(woken, later);
            if unless_stopped(select(woken, later), ended).await.is_none() {
                return;
            }
        }
    }

    /// Send the queued read syncs, [`MAX_READS_PER_SYNC`] per message, oldest
    /// first; each sent chunk leaves the queue (committed). Stops at the
    /// first failure (its entries stay queued). A chunk that failed
    /// [`READ_SYNC_MAX_ATTEMPTS`] times in a row permanently (an HTTP 4xx
    /// other than 408/429, or an error that is neither a network nor a
    /// storage error; see [`crate::send::ReadSyncFailure::is_permanent`]) is
    /// dropped and counted
    /// ([`Client::read_syncs_given_up`]), so it cannot block the queue. The
    /// strikes are counted per session (`Session::read_sync_strikes`), across
    /// reconnects.
    async fn flush_read_syncs(&self, s: &Session<B>) -> Result<(), CoreError> {
        let head = &s.read_sync_strikes;
        let pending = {
            let _queue = s.read_sync_lock.lock().await;
            load_read_syncs(&s.store).await?.entries
        };
        for chunk in pending.chunks(MAX_READS_PER_SYNC) {
            let reads: Vec<(String, u64)> =
                chunk.iter().map(|e| (e.author.clone(), e.ts)).collect();
            match s
                .sender
                .send_read_sync_reporting(&reads, self.clock.now_ms())
                .await
            {
                Ok(()) => head.set(None),
                Err(f) if !f.is_permanent() => return Err(f.error),
                Err(f) => {
                    let e = f.error;
                    let first = &chunk[0];
                    let n = match head.take() {
                        Some((f, n)) if &f == first => n + 1,
                        _ => 1,
                    };
                    if n < READ_SYNC_MAX_ATTEMPTS {
                        head.set(Some((first.clone(), n)));
                        return Err(e);
                    }
                    self.read_syncs_given_up.set(
                        self.read_syncs_given_up
                            .get()
                            .saturating_add(chunk.len() as u64),
                    );
                }
            }
            // Gate before the read sync lock (as in `mark_conversation_read`).
            let gate = s.receiver.commit_gate().lock().await;
            let _queue = s.read_sync_lock.lock().await;
            let mut q = load_read_syncs(&s.store).await?;
            q.remove(chunk);
            store_read_syncs_unless_wiped(s, &q).await?;
            s.receiver.commit_held(&gate).await?;
        }
        Ok(())
    }

    /// Count one conversation update not shown for a read failure
    /// ([`Client::title_read_failures`]).
    fn count_title_failure(&self) {
        self.title_failures
            .set(self.title_failures.get().saturating_add(1));
    }

    /// Emit [`Event::MessageUpdated`] (the stored state) for each message an
    /// import batch changed in place that still exists. Called after the
    /// batch's commit.
    async fn report_changed(&self, s: &Session<B>, ids: &[String]) {
        let sink = self.sink.borrow().clone();
        let Some(sink) = sink else {
            return;
        };
        if ids.is_empty() {
            return;
        }
        // As [`Self::report_imported`]: the reads and the emits under the
        // persist lock, so a live update never lands between them.
        let _p = s.receiver.persist_lock().lock().await;
        let mut views = Vec::with_capacity(ids.len());
        for id in ids {
            // Gone (expired) or unreadable: nothing to replace.
            if let Ok(Some(m)) = find_message(&s.store, id).await
                && let Ok(message) =
                    kept::message_view(&s.store, Some(&s.receiver.our_aci_str()), &m).await
            {
                views.push(message);
            }
        }
        for message in views {
            emit(&sink, &Event::MessageUpdated { message });
        }
    }

    /// Emit [`Event::ConversationUpdated`] (titled) for each conversation an
    /// import batch touched that exists, or that is pinned without one (its
    /// placeholder, with the batch's names: [`titled_or_placeholder`]), then
    /// one [`Event::HistoryImported`] naming them. Called after the batch's commit. All are read first and
    /// then emitted back to back (no await in between), so the UI sees the
    /// batch's updates together and can post them as one.
    async fn report_imported(&self, s: &Session<B>, touched: &[String]) {
        let store = &s.store;
        let sink = self.sink.borrow().clone();
        let Some(sink) = sink else {
            return;
        };
        // The pins (for the placeholders), asked for before the lock; a
        // failure only means a slower read.
        let _ = store
            .prefetch(&[(NS, crate::storage_service::pinned::K_PINNED)])
            .await;
        // Held from the first read to the last emit: a live update of one of
        // these conversations (written under this lock) lands before the
        // reads or after the emits, never between, so the last update the UI
        // sees for each is the newest. Never held across a commit; no commit
        // gate is taken while holding it.
        let _p = s.receiver.persist_lock().lock().await;
        let mut shown = Vec::with_capacity(touched.len());
        let mut updated = Vec::with_capacity(touched.len());
        let own = s.receiver.our_aci_str();
        for id in touched {
            // Missing and not pinned (a contact without a chat): nothing to
            // show. A record that cannot be read (the conversation, the pins
            // or a name record): not shown either (never a fallback title),
            // but counted.
            match titled_or_placeholder(store, &own, id).await {
                Ok(Some(c)) => {
                    updated.push(c);
                    shown.push(id.clone());
                }
                Ok(None) => {}
                Err(_) => self.count_title_failure(),
            }
        }
        for conversation in updated {
            emit(&sink, &Event::ConversationUpdated { conversation });
        }
        if !shown.is_empty() {
            emit(&sink, &Event::HistoryImported { conv_ids: shown });
        }
    }

    /// Record and emit one history progress step.
    fn history_step(
        &self,
        phase: HistoryPhase,
        done: u64,
        total: u64,
        detail: Option<HistoryDetail>,
    ) {
        self.history_emit(HistoryProgress {
            phase,
            done,
            total,
            older: 0,
            detail,
        });
    }

    /// Record and emit the import's `done` step for its final `counters`
    /// (with the items outside the window).
    fn history_done(&self, counters: &ImportCounters) {
        let (done, total) = import::progress(counters);
        self.history_emit(HistoryProgress {
            phase: HistoryPhase::Done,
            done,
            total,
            older: counters.skipped_out_of_window,
            detail: None,
        });
    }

    fn history_emit(&self, p: HistoryProgress) {
        self.history_progress.set(Some(p));
        let sink = self.sink.borrow().clone();
        if let Some(sink) = sink {
            emit(&sink, &p.event());
        }
    }

    /// A paused history job's pause: until the next established connection
    /// (counted from now), [`HISTORY_RETRY_MS`], or `halt`.
    async fn history_retry_wait(&self, halt: &Signal) {
        let seen = self.connections.count();
        let reconnected = self.connections.after(seen);
        let later = self.clock.sleep_ms(HISTORY_RETRY_MS);
        let halted = halt.wait();
        pin_mut!(reconnected, later, halted);
        select(select(reconnected, later), halted).await;
    }

    /// A rejected history job's pause: [`HISTORY_REJECTED_RETRY_MS`] or
    /// `halt`, whatever the connection does.
    async fn history_rejected_wait(&self, halt: &Signal) {
        let later = self.clock.sleep_ms(HISTORY_REJECTED_RETRY_MS);
        let halted = halt.wait();
        pin_mut!(later, halted);
        select(later, halted).await;
    }

    /// The history transfer of this connection: resume `import/state` if
    /// it exists, else wait for the archive if the account still has a
    /// transfer key, else nothing. Ends at once when skipped.
    async fn history(&self, s: &Session<B>) -> HistoryEnd {
        let skip = Rc::new(Signal::default());
        let done = Rc::new(Signal::default());
        *self.history.borrow_mut() = Some(HistoryJob {
            skip: skip.clone(),
            done: done.clone(),
        });
        let _guard = HistoryGuard(&self.history, done);
        if self.history_no_key.replace(false) {
            self.history_step(HistoryPhase::Failed, 0, 0, Some(HistoryDetail::NoHistory));
            return HistoryEnd::Over;
        }
        let rejected = Cell::new(false);
        let job = self.history_steps(s, &skip, &rejected);
        match unless_stopped(job, &skip).await {
            // The wait was rejected for good (a permanent 4xx, a malformed
            // locator): the vault state stays, but polling again soon would
            // only get the same answer.
            Some(Ok(())) if rejected.get() => {
                self.history_step(HistoryPhase::Failed, 0, 0, None);
                HistoryEnd::Rejected
            }
            // Storage or network trouble: the vault state stays; this
            // session tries again after a reconnect ("paused").
            Some(Err(_)) => {
                self.history_step(HistoryPhase::Failed, 0, 0, None);
                HistoryEnd::Paused
            }
            Some(Ok(())) => HistoryEnd::Over,
            None => HistoryEnd::Stopped,
        }
    }

    /// The steps of [`Self::history`]; sets `rejected` when the wait ended
    /// as [`TransferOutcome::Rejected`] (state kept).
    async fn history_steps(
        &self,
        s: &Session<B>,
        skip: &Signal,
        rejected: &Cell<bool>,
    ) -> Result<(), CoreError> {
        let store = self.store()?;
        let resumed = load_state(&store).await?;
        let state = match resumed {
            Some(state) => state,
            None => {
                let Some(key) = store
                    .get::<StoredAccount>(NS, K_ACCOUNT)
                    .await?
                    .and_then(|a| a.ephemeral_backup_key.map(Zeroizing::new))
                else {
                    return Ok(());
                };
                let (wait_started_ms, window) = match load_marker(&store).await? {
                    HistoryMarker::Requested {
                        wait_started_ms,
                        window,
                    } => (wait_started_ms, window),
                    // A key without the "linked with history" marker (stored
                    // by builds before the marker existed), or with one that
                    // cannot be read: stale. Delete both silently (an
                    // unreadable marker would otherwise fail every session);
                    // nobody asked for a transfer.
                    HistoryMarker::Absent | HistoryMarker::Corrupt => {
                        drop(key);
                        clear_state(&store).await?;
                        return self.commit_then(&store, || {}).await;
                    }
                };
                drop(store);
                // `total`: the longest wait (ms), for the UI's "up to N min".
                self.history_step(HistoryPhase::Waiting, 0, WAIT_MS, None);
                match self.wait_archive(s, wait_started_ms, window, skip).await? {
                    TransferOutcome::Archive { cdn, key: cdn_key } => {
                        // The cutoff is fixed when the import starts.
                        let state = ImportState::new(&key, cdn, cdn_key, window);
                        drop(key);
                        // Durable before the download starts, so a reload
                        // resumes with this locator.
                        let store = self.store()?;
                        save_state(&store, &state).await?;
                        self.commit_then(&store, || {}).await?;
                        state
                    }
                    TransferOutcome::NoHistory => {
                        return self.end_history(Some(HistoryDetail::NoHistory)).await;
                    }
                    TransferOutcome::RelinkRequested => {
                        return self.end_history(Some(HistoryDetail::Relink)).await;
                    }
                    // `skip_history` clears the state.
                    TransferOutcome::Skipped => return Ok(()),
                    // Kept for a later try ([`HistoryEnd::Rejected`]).
                    TransferOutcome::Rejected => {
                        rejected.set(true);
                        return Ok(());
                    }
                }
            }
        };
        self.history_step(HistoryPhase::Downloading, 0, 0, None);
        // Bytes received so far (`total` unknown: 0), at most every
        // DOWNLOAD_PROGRESS_MS; the 0 above counts as the first.
        let throttle = Throttle::new(DOWNLOAD_PROGRESS_MS);
        throttle.ready(self.clock.now_ms());
        let on_bytes = |n: u64| {
            if throttle.ready(self.clock.now_ms()) {
                self.history_step(HistoryPhase::Downloading, n, 0, None);
            }
        };
        // Held in worker memory only: one download, verified, then parsed
        // from the same buffer.
        let archive = match self.fetch_archive(&state, skip, &on_bytes).await {
            Ok(Download::Ok(archive)) => {
                let n = archive.len() as u64;
                self.history_step(HistoryPhase::Downloading, n, n, None);
                archive
            }
            Ok(Download::Gone) => return self.end_history(Some(HistoryDetail::Expired)).await,
            // Over MAX_ARCHIVE_BYTES (declared on the head): it will not
            // shrink, so this is final.
            Ok(Download::TooLarge) => {
                return self.end_history(Some(HistoryDetail::TooLarge)).await;
            }
            // A locator that cannot be fetched (only a damaged record): the
            // state is deleted, so this is final, never "paused".
            Err(CoreError::Protocol(_)) => {
                return self.end_history(Some(HistoryDetail::Unverified)).await;
            }
            Err(e) => return Err(e),
        };
        self.history_step(HistoryPhase::Verifying, 0, 0, None);
        let pacer = Pacer::new(&self.clock);
        let Ok(keys) = derive_keys(&state.ephemeral_backup_key, &s.account.aci) else {
            return self.end_history(Some(HistoryDetail::Unverified)).await;
        };
        // The MAC pass yields now and then: up to 512 MiB on the one
        // worker thread must not starve the chat connection.
        let frames = verify_archive_yielding(&archive, &keys, || pacer.pause())
            .await
            .and_then(|verified| verified.frames());
        let Ok(frames) = frames else {
            drop(archive);
            return self.end_history(Some(HistoryDetail::Unverified)).await;
        };
        self.import_archive(s, state, frames, &pacer).await
    }

    /// Import the verified archive's `frames` (see [`crate::backup::import`]),
    /// continuing after `state.next_frame`. Expiry is decided by fresh,
    /// validated Signal server time ([`ServerTime`]: the transfer polls' and
    /// this connection's timestamps; waited for if none is fresh; never the
    /// local clock). Reports `importing` after each batch and
    /// `done` (messages / messages + skipped) at the end; the importer's
    /// last commit deletes the state and the key. A malformed archive ends
    /// the transfer as unverified, or as partial once records were
    /// written; storage errors keep the state. After a malformed frame the
    /// final expiry sweep may be skipped (no last batch to report); the
    /// periodic sweep covers it.
    async fn import_archive(
        &self,
        s: &Session<B>,
        mut state: ImportState,
        frames: FrameIter<'_>,
        pacer: &Pacer<'_, C>,
    ) -> Result<(), CoreError> {
        let (done, total) = import::progress(&state.counters);
        self.history_step(HistoryPhase::Importing, done, total, None);
        let now = self.server_offset_ms.wait_now_ms(&self.clock).await;
        let vault = LiveVault {
            inner: self,
            session: s,
            pacer,
            swept_at: Cell::new(None),
        };
        let on_progress = |done, total| {
            self.history_step(HistoryPhase::Importing, done, total, None);
        };
        match import::import(
            &vault,
            &s.account.aci,
            frames,
            &mut state,
            now,
            &on_progress,
        )
        .await
        {
            Ok(counters) => {
                self.history_done(&counters);
                Ok(())
            }
            // A malformed frame (past the MAC): final. Records written so
            // far (committed batches, the current one finished by the
            // importer) stay, so say "partly" then; with none written (only
            // the backup info, silent or skipped frames) "unverified".
            Err(CoreError::Protocol(_)) => {
                let detail = if state.records_written {
                    HistoryDetail::Partial
                } else {
                    HistoryDetail::Unverified
                };
                self.end_history(Some(detail)).await
            }
            Err(e) => Err(e),
        }
    }

    /// The transfer ended for good: delete the state and the key, then
    /// report `failed` with `detail`.
    async fn end_history(&self, detail: Option<HistoryDetail>) -> Result<(), CoreError> {
        let store = self.store()?;
        clear_state(&store).await?;
        self.commit_then(&store, || {}).await?;
        self.history_step(HistoryPhase::Failed, 0, 0, detail);
        Ok(())
    }

    /// Poll `transfer_archive` on a fresh authenticated socket; a failed
    /// socket is replaced (with backoff) until the wait's deadline passes by
    /// Signal server time ([`wait_for_archive`]; the browser clock never
    /// ends the wait, since that deletes the key). The deadline is
    /// [`WAIT_MS`] after `wait_started_ms` (from the marker) when an earlier
    /// run already started the wait; else the start is taken now and
    /// committed to the marker (V3, keeping the requested `window`) before
    /// the first poll that counts.
    async fn wait_archive(
        &self,
        s: &Session<B>,
        wait_started_ms: Option<u64>,
        window: HistoryWindow,
        skip: &Signal,
    ) -> Result<TransferOutcome, CoreError> {
        let deadline = Cell::new(wait_started_ms.map(|t| t.saturating_add(WAIT_MS)));
        let started = async |start: u64| -> Result<(), CoreError> {
            let store = self.store()?;
            mark_wait_started(&store, window, start).await?;
            self.commit_then(&store, || {}).await
        };
        let mut backoff = Backoff::new();
        loop {
            let headers = auth_headers(&s.account);
            let (clock, server, deadline) = (&self.clock, &*self.server_offset_ms, &deadline);
            let started = &started;
            let r = self
                .with_chat(CHAT_PATH, &headers, |chat| async move {
                    wait_for_archive(&chat, clock, server, deadline, started, skip).await
                })
                .await;
            let over = deadline
                .get()
                .zip(self.server_offset_ms.fresh_now_ms(self.clock.now_ms()))
                .is_some_and(|(d, now)| now >= d);
            match r {
                // Past the deadline (server time) every failure means "no
                // archive came", as the deadline check itself does (the key
                // is cleared).
                Err(_) | Ok(TransferOutcome::Rejected) if over => {
                    return Ok(TransferOutcome::NoHistory);
                }
                Err(CoreError::Network(_)) => {
                    let delay = u64::try_from(backoff.next_delay().as_millis()).unwrap_or(60_000);
                    if unless_stopped(self.clock.sleep_ms(delay), skip)
                        .await
                        .is_none()
                    {
                        return Ok(TransferOutcome::Skipped);
                    }
                }
                r => return r,
            }
        }
    }

    /// Download the archive of `state`, retrying network failures
    /// ([`ARCHIVE_TRIES`] attempts with backoff).
    async fn fetch_archive(
        &self,
        state: &ImportState,
        skip: &Signal,
        on_bytes: &dyn Fn(u64),
    ) -> Result<Download, CoreError> {
        let mut backoff = Backoff::new();
        let mut tries = 1;
        loop {
            match self
                .archive_download(state.cdn, &state.cdn_key, on_bytes)
                .await
            {
                Err(CoreError::Network(_)) if tries < ARCHIVE_TRIES && !skip.is_set() => {
                    tries += 1;
                    let delay = u64::try_from(backoff.next_delay().as_millis()).unwrap_or(60_000);
                    self.clock.sleep_ms(delay).await;
                }
                r => return r,
            }
        }
    }

    async fn archive_download(
        &self,
        cdn: u32,
        key: &str,
        on_bytes: &dyn Fn(u64),
    ) -> Result<Download, CoreError> {
        #[cfg(test)]
        {
            let roots = self.roots.borrow().clone();
            if let Some(roots) = roots {
                return cdn::download_archive_with_roots(
                    &self.factory,
                    &self.clock,
                    cdn,
                    key,
                    MAX_ARCHIVE_BYTES,
                    roots,
                    on_bytes,
                )
                .await;
            }
        }
        cdn::download_archive(
            &self.factory,
            &self.clock,
            cdn,
            key,
            MAX_ARCHIVE_BYTES,
            on_bytes,
        )
        .await
    }

    async fn handshake(
        &self,
        t: F::Transport,
        path: &str,
        headers: &[(String, String)],
    ) -> Result<(Chat, ChatDriver<F::Transport, C>), CoreError> {
        #[cfg(test)]
        {
            let roots = self.roots.borrow().clone();
            if let Some(roots) = roots {
                return crate::chat::socket::connect_with_roots(
                    t,
                    self.clock.clone(),
                    CHAT_HOST,
                    path,
                    headers,
                    roots,
                )
                .await;
            }
        }
        crate::chat::connect(t, self.clock.clone(), CHAT_HOST, path, headers).await
    }

    /// Open a transport and complete the TLS + WebSocket handshake within
    /// [`HANDSHAKE_TIMEOUT_MS`].
    async fn open_chat(
        &self,
        path: &str,
        headers: &[(String, String)],
    ) -> Result<(Chat, ChatDriver<F::Transport, C>), CoreError> {
        let attempt = async {
            let t = self.factory.open(CHAT_HOST).await?;
            self.handshake(t, path, headers).await
        };
        let timeout = self.clock.sleep_ms(HANDSHAKE_TIMEOUT_MS);
        pin_mut!(attempt);
        match select(attempt, timeout).await {
            Either::Left((r, _)) => r,
            Either::Right(_) => Err(CoreError::Network("handshake timed out".into())),
        }
    }

    /// Run `body` on a fresh chat connection, then close it.
    async fn with_chat<T, Fut>(
        &self,
        path: &str,
        headers: &[(String, String)],
        body: impl FnOnce(Chat) -> Fut,
    ) -> Result<T, CoreError>
    where
        Fut: Future<Output = Result<T, CoreError>>,
    {
        let (chat, driver) = self.open_chat(path, headers).await?;
        let work = async {
            let r = body(chat.clone()).await;
            chat.close().await;
            r
        };
        let (r, _) = futures::future::join(work, driver.run()).await;
        r
    }

    /// The session's connection loop ([`Self::connection_loop`]) and, beside
    /// it for the whole session, the ring worker: rings outlive a
    /// reconnect (signal-facts §12.5; Desktop's RingRTC ring does not
    /// depend on the chat websocket) and end only with the session (lock,
    /// unlink).
    async fn run(self: &Rc<Self>, s: &Rc<Session<B>>, stop: &Signal, sink: &EventSink) {
        let over = Signal::default();
        let connections = async {
            self.connection_loop(s, stop, sink).await;
            over.fire();
        };
        // Boxed: it holds the ring timeout's write path.
        futures::future::join(connections, Box::pin(self.ring_worker(s, sink, &over))).await;
    }

    async fn connection_loop(self: &Rc<Self>, s: &Rc<Session<B>>, stop: &Signal, sink: &EventSink) {
        let mut backoff = Backoff::new();
        loop {
            // The `groupidx` backfill if unlock could not finish it (a
            // no-op once done): before any envelope is handled, so
            // `Receiver::handle` never scans. A failure does not hold up
            // the connection (private replies to such old groups stay
            // unresolved until it succeeds).
            let _ = s.receiver.ensure_group_index().await;
            match self.connection(s, stop, sink).await {
                Conn::Stopped | Conn::Unlinked => return,
                Conn::Dropped { connected } => {
                    if connected {
                        backoff.reset();
                    }
                }
            }
            let delay = u64::try_from(backoff.next_delay().as_millis()).unwrap_or(60_000);
            if unless_stopped(self.clock.sleep_ms(delay), stop)
                .await
                .is_none()
            {
                return;
            }
        }
    }

    async fn connection(
        self: &Rc<Self>,
        s: &Rc<Session<B>>,
        stop: &Signal,
        sink: &EventSink,
    ) -> Conn {
        if stop.is_set() {
            return Conn::Stopped;
        }
        let headers = auth_headers(&s.account);
        let (chat, driver) = match unless_stopped(self.open_chat(CHAT_PATH, &headers), stop).await {
            None => return Conn::Stopped,
            Some(Err(CoreError::AuthFailed(_))) => {
                self.unlinked(s, sink).await;
                return Conn::Unlinked;
            }
            Some(Err(_)) => return Conn::Dropped { connected: false },
            Some(Ok(c)) => c,
        };
        self.connections.bump();
        // Another session of this vault may have kept or unkept meanwhile.
        self.kept_total.set(None);
        let Some(incoming) = chat.incoming() else {
            return Conn::Dropped { connected: true };
        };
        // Signal's time from every response, keepalives included: a quiet
        // account gets no pushes, but a keepalive answer every 30 s.
        {
            let (server, clock) = (self.server_offset_ms.clone(), self.clock.clone());
            chat.on_response_headers(move |h| server.observe_headers(h, clock.now_ms()));
        }
        self.chat.set(Some(chat.clone()));
        let finished = Signal::default();
        // Fired when `serve` returned: the keep worker drops the keep in
        // progress (and its download) and ends, so a long queue never holds
        // up the reconnect.
        let served = Signal::default();
        let (wake_tx, wake_rx) = mpsc::unbounded();
        *self.keep_wake.borrow_mut() = Some(wake_tx.clone());
        let (groups_tx, groups_rx) = mpsc::unbounded();
        let tasks = async {
            futures::future::join(
                futures::future::join5(
                    self.after_connect(s, &chat),
                    async {
                        // Boxed: kept off the connection future's stack.
                        Box::pin(self.serve(s, &chat, incoming, sink, wake_tx, groups_tx)).await;
                        // The worker's wake-ups end with this connection.
                        *self.keep_wake.borrow_mut() = None;
                        served.fire();
                    },
                    self.keep_worker(s, wake_rx, sink, &served),
                    self.sweeper(s, &served),
                    self.read_sync_worker(s, &served),
                ),
                futures::future::join5(
                    self.group_worker(s, groups_rx, &served),
                    self.picture_worker(s, sink, &served),
                    self.typing_worker(s, sink, &served),
                    // Boxed: it holds the send paths, a large future.
                    Box::pin(self.action_worker(s, &served)),
                    // Boxed: kept off the connection future's stack.
                    Box::pin(self.storage_worker(s, &chat, sink, &served)),
                ),
            )
            .await;
            finished.fire();
        };
        let closer = async {
            {
                let a = stop.wait();
                let b = finished.wait();
                pin_mut!(a, b);
                select(a, b).await;
            }
            self.chat.set(None);
            chat.close().await;
        };
        // The driver's own error only says why the connection ended.
        let _ = futures::future::join3(tasks, closer, driver.run()).await;
        if stop.is_set() {
            Conn::Stopped
        } else {
            Conn::Dropped { connected: true }
        }
    }

    async fn unlinked(&self, s: &Session<B>, sink: &EventSink) {
        self.chat.set(None);
        // Even if wiping fails the server no longer knows this device.
        let ev = s
            .receiver
            .on_auth_failure()
            .await
            .unwrap_or(Event::Unlinked);
        self.teardown();
        emit(sink, &ev);
    }

    /// The session's storage sync (on its first connection only), pre-key
    /// maintenance and pending sync requests.
    async fn after_connect(&self, s: &Session<B>, chat: &Chat) {
        if !s.storage_ran.replace(true) {
            s.want_storage();
        }
        let _ = refill_prekeys(s, chat, IdentityKind::Aci).await;
        if s.pni_stores.is_some() {
            let _ = refill_prekeys(s, chat, IdentityKind::Pni).await;
        }
        let _ = self.sync_requests(s).await;
    }

    /// Desktop `sendSyncRequests` (+ keys when no AEP was provisioned),
    /// until all went out once.
    async fn sync_requests(&self, s: &Session<B>) -> Result<(), CoreError> {
        use sp::sync_message::request::Type;
        if s.store.get::<bool>(NS, K_SYNC_PENDING).await? != Some(true) {
            return Ok(());
        }
        let mut kinds = vec![Type::Contacts, Type::Configuration, Type::Blocked];
        if !s.has_aep {
            kinds.push(Type::Keys);
        }
        for k in kinds {
            s.sender.request_sync(k, self.clock.now_ms()).await?;
        }
        s.store.put(NS, K_SYNC_PENDING, &false).await?;
        s.receiver.commit().await
    }

    /// Handle server pushes until the connection ends.
    ///
    /// Messages are handled in batches: after one arrives, the envelopes
    /// already queued (up to [`BATCH_MAX`], within [`BATCH_WINDOW_MS`]) are
    /// handled too, then one [`EncryptedStore::flush`] makes all of it durable
    /// (a vault commit), and only then are the events emitted and the
    /// envelopes acked. A failed flush acks nothing (the server redelivers).
    async fn serve(
        &self,
        s: &Session<B>,
        chat: &Chat,
        mut incoming: IncomingStream,
        sink: &EventSink,
        wake: mpsc::UnboundedSender<KeepWake>,
        group_revisions: mpsc::UnboundedSender<(String, u32)>,
    ) {
        let mut carry: Option<IncomingRequest> = None;
        loop {
            let req = match carry.take() {
                Some(r) => r,
                None => match incoming.next().await {
                    Some(r) => r,
                    None => return,
                },
            };
            if !is_message(&req) {
                self.other_push(chat, &req, sink, &wake).await;
                continue;
            }
            let started = self.clock.now_ms();
            let mut acks = Vec::new();
            let mut events = Vec::new();
            // This batch's typing work, in envelope order; applied after
            // the commit.
            let mut typing = crate::typing::Batch::default();
            // This batch's ring changes, in envelope order; applied after
            // the commit too.
            let mut rings = crate::calls::Batch::default();
            let mut ended = false;
            let mut cur = req;
            loop {
                let local = self.clock.now_ms();
                self.server_offset_ms.observe_headers(&cur.headers, local);
                // Server time (the envelope's own `serverTimestamp` comes
                // first in the receiver); the local clock only as the last
                // resort for sealed-sender validation.
                let header: Option<u64> =
                    header_value(&cur.headers, "x-signal-timestamp").and_then(|v| v.parse().ok());
                let ts = header
                    .or_else(|| self.server_offset_ms.now_ms(local))
                    .unwrap_or(local);
                // The message age of call messages: the delivery's own
                // header only (Desktop `#calculateMessageAge`).
                s.receiver.set_delivery_header_ms(header);
                // Err: not persisted; no ack, so the server redelivers.
                s.receiver.set_kept_chunk(self.kept_chunk.get());
                // The expiry sweep's clock: a reaction's target whose timer
                // ran out by it is gone.
                s.receiver
                    .set_server_now(self.server_offset_ms.fresh_now_ms(self.clock.now_ms()));
                if let Ok(evs) = s.receiver.handle(&cur.body, ts).await {
                    note_typing(&mut typing, &evs, s.receiver.take_typing_seen());
                    rings.extend(s.receiver.take_call_ops());
                    events.extend(evs);
                    acks.push(cur.id);
                } else {
                    // Not acked: redelivered (a typing or call message is
                    // not).
                    s.receiver.take_typing_seen();
                    s.receiver.take_call_ops();
                }
                if acks.len() >= BATCH_MAX
                    || self.clock.now_ms().saturating_sub(started) >= BATCH_WINDOW_MS
                {
                    break;
                }
                match incoming.next().now_or_never() {
                    None => break,
                    Some(None) => {
                        ended = true;
                        break;
                    }
                    Some(Some(next)) if is_message(&next) => cur = next,
                    Some(Some(next)) => {
                        carry = Some(next);
                        break;
                    }
                }
            }
            if !acks.is_empty() {
                // Commit failed: nothing is acked or emitted; the session is dead
                // (the backend closed it) and the server redelivers.
                if s.receiver.commit().await.is_err() {
                    return;
                }
                self.forget_deleted(s);
                if s.receiver.take_keep_enqueued() {
                    let _ = wake.unbounded_send(KeepWake::Enqueued);
                }
                // Higher group revisions seen: refreshed only now, after
                // the commit, by the group worker (never inside `handle`).
                for seen in s.receiver.take_revisions_seen() {
                    let _ = group_revisions.unbounded_send(seen);
                }
                // A `FetchLatest` or `Keys` sync: the storage worker syncs.
                if let Some(why) = s.receiver.take_storage_wanted() {
                    if why == crate::receive::StorageWanted::NewKeys {
                        s.storage_key_dropped.set(false);
                        s.storage_keys_seen
                            .set(s.storage_keys_seen.get().wrapping_add(1));
                    }
                    s.want_storage();
                }
                // A reaction notification a later envelope of this batch
                // took back (removal, delete for everyone) is not shown.
                crate::receive::drop_taken_back(&mut events);
                for e in &events {
                    emit(sink, e);
                }
                // A Configuration sync of this batch stored the typing
                // setting: applied first. Off, all of this batch's typing
                // is dropped, whether it came before or after the sync
                // (tests `typing_in_the_batch_that_turns_it_off_is_not_shown`,
                // `typing_after_the_configuration_off_in_one_batch_is_not_shown`).
                let shown =
                    !s.receiver.take_typing_changed() || self.apply_typing_setting(s, sink).await;
                let typing = if shown {
                    typing.apply(&mut s.typing_in.borrow_mut(), self.clock.now_ms())
                } else {
                    vec![]
                };
                for e in &typing {
                    emit(sink, e);
                }
                if !typing.is_empty() {
                    s.typing_wake.bump();
                }
                // The rings, after the commit that recorded their lines.
                if !rings.is_empty() {
                    let evs = rings.apply(&mut s.rings.borrow_mut(), self.clock.now_ms());
                    for e in &evs {
                        emit(sink, e);
                    }
                    s.rings_wake.bump();
                }
                // A block of this batch hides its typers and ends its rings
                // at once, as Desktop's row turns "Blocked" (a STARTED or an
                // offer before it in the batch too).
                if s.receiver.take_blocked_changed() {
                    Box::pin(self.drop_blocked_typers(s, sink)).await;
                    Box::pin(self.drop_blocked_rings(s, sink)).await;
                }
                // A new profile key: the view is looked at again now, so
                // the new profile's picture is fetched (rate-limited).
                if events
                    .iter()
                    .any(|e| matches!(e, Event::PictureUpdated { .. }))
                {
                    self.pictures.revisit();
                }
                for id in acks {
                    let _ = chat.respond(id, 200).await;
                }
            }
            if ended {
                return;
            }
        }
    }

    /// Apply the stored typing indicators setting (signal-facts §11.3)
    /// after a commit that may have changed it (a storage sync, or a
    /// receive batch with a Configuration sync): when it is off (or cannot
    /// be read), every incoming typer goes off at once (`typing` events to
    /// `sink`) and our own typing stops ([`crate::typing::Outgoing::setting_off`]:
    /// a STARTED already out still gets its one STOPPED at its pause, as
    /// Desktop; nothing else goes). An "off" already applied is not
    /// applied again (nothing could have started meanwhile: showing and
    /// sending check the setting). Whether it is on.
    async fn apply_typing_setting(&self, s: &Session<B>, sink: &EventSink) -> bool {
        let on = s.receiver.typing_enabled().await.unwrap_or(false);
        if s.typing_applied.replace(Some(on)) == Some(on) || on {
            return on;
        }
        let off = s.typing_in.borrow_mut().clear_all();
        s.typing_out.borrow_mut().setting_off();
        for e in &off {
            emit(sink, e);
        }
        // The workers' deadlines changed.
        s.typing_wake.bump();
        false
    }

    /// Drop the incoming typers the stored block lists now hide (final
    /// review M7): a blocked sender anywhere, and everyone in a blocked
    /// group, each with a `typing` off to `sink` at once. Desktop's row
    /// shows "Blocked" from the moment of the block (ConversationListItem
    /// L136-151); new typing from them is dropped on receive
    /// (`is_blocked_content`). Reads only; a pair whose check fails to read
    /// is dropped too (hidden, never shown wrongly).
    async fn drop_blocked_typers(&self, s: &Session<B>, sink: &EventSink) {
        let pairs = s.typing_in.borrow().pairs();
        if pairs.is_empty() {
            return;
        }
        let blocked = crate::accept::load_blocked(&s.store).await;
        let mut gone = std::collections::BTreeSet::new();
        for (conv, sender) in pairs {
            let hidden = match &blocked {
                Err(_) => true,
                Ok(b) => {
                    let by_sender = match Aci::parse_from_service_id_string(&sender) {
                        Some(aci) => crate::accept::is_sender_blocked(&s.store, b, &aci)
                            .await
                            .unwrap_or(true),
                        None => true,
                    };
                    by_sender
                        || (crate::receive::kind_of(&conv) == crate::model::ConversationKind::Group
                            && !b.groups.is_empty()
                            && match crate::receive::get_group(&s.store, &conv).await {
                                Ok(Some(g)) => b.group_blocked(&crate::receive::group_identifier(
                                    &g.master_key,
                                )),
                                Ok(None) => false,
                                Err(_) => true,
                            })
                }
            };
            if hidden {
                gone.insert((conv, sender));
            }
        }
        let off = s.typing_in.borrow_mut().drop_pairs(&gone);
        for e in &off {
            emit(sink, e);
        }
        if !off.is_empty() {
            s.typing_wake.bump();
        }
    }

    /// While the connection is up (`ended` not fired): incoming typers
    /// expire on their deadlines ([`Self::typing_expiry`]) and, apart from
    /// that, our own typing is sent ([`Self::typing_sends`]), so a slow or
    /// waiting send never holds an expiry back. At the end of the
    /// connection every typer goes off at once and our timers are dropped
    /// (nothing can be sent).
    async fn typing_worker(&self, s: &Session<B>, sink: &EventSink, ended: &Signal) {
        // Boxed: the send half holds the send paths, a large future.
        futures::future::join(
            self.typing_expiry(s, sink, ended),
            Box::pin(self.typing_sends(s, ended)),
        )
        .await;
    }

    /// Sleep until `due` (`None`: forever) or a `typing_wake` change from
    /// `seen`; `false` once `ended` fired.
    async fn typing_wait(
        &self,
        s: &Session<B>,
        due: Option<u64>,
        seen: u64,
        ended: &Signal,
    ) -> bool {
        self.pulse_wait(&s.typing_wake, due, seen, ended).await
    }

    /// Sleep until `due` (`None`: forever) or a change of `pulse` from
    /// `seen`; `false` once `ended` fired.
    async fn pulse_wait(&self, pulse: &Pulse, due: Option<u64>, seen: u64, ended: &Signal) -> bool {
        let sleep = async {
            match due {
                Some(t) => {
                    self.clock
                        .sleep_ms(t.saturating_sub(self.clock.now_ms()))
                        .await;
                }
                None => futures::future::pending::<()>().await,
            }
        };
        let wake = pulse.after(seen);
        pin_mut!(sleep, wake);
        unless_stopped(select(sleep, wake), ended).await.is_some()
    }

    /// Expire incoming typers at their deadlines; at the end of the
    /// connection every typer goes off at once.
    async fn typing_expiry(&self, s: &Session<B>, sink: &EventSink, ended: &Signal) {
        let mut seen = s.typing_wake.count();
        loop {
            let due = s.typing_in.borrow().next_due();
            let up = self.typing_wait(s, due, seen, ended).await;
            seen = s.typing_wake.count();
            let off = if up {
                s.typing_in.borrow_mut().expire(self.clock.now_ms())
            } else {
                s.typing_in.borrow_mut().clear_all()
            };
            for e in &off {
                emit(sink, e);
            }
            if !up {
                return;
            }
        }
    }

    /// Drop the rings the stored block lists now hide (signal-facts §12.5):
    /// a ring whose caller or ringer is blocked, or in a blocked group, ends
    /// at once (`CallRingEnded` to `sink`); its line stays as it is. Reads
    /// only; a ring whose check fails to read ends too (never shown
    /// wrongly).
    async fn drop_blocked_rings(&self, s: &Session<B>, sink: &EventSink) {
        let ringing = s.rings.borrow().ringing();
        if ringing.is_empty() {
            return;
        }
        let blocked = crate::accept::load_blocked(&s.store).await;
        let mut gone = std::collections::BTreeSet::new();
        for (conv, peer, group) in ringing {
            if crate::send::call::ring_hidden(&s.store, &blocked, peer, group).await {
                gone.insert(conv);
            }
        }
        let ended = s.rings.borrow_mut().drop_convs(&gone);
        for e in &ended {
            emit(sink, e);
        }
        if !ended.is_empty() {
            s.rings_wake.bump();
        }
    }

    /// For the whole session (`ended`: its connection loop is over), not
    /// one connection: rings time out at their deadlines (RingRTC's 60 s),
    /// as `typing_expiry` expires typers, also while offline or
    /// reconnecting. Each due ring's line goes Missed under the ACI and the
    /// persist lock ([`Receiver::ring_timed_out`], as `sweep_once`),
    /// committed, then its `MessageUpdated`, `ConversationUpdated` and the
    /// chat's ring event go to `sink` ([`crate::calls::Rings::ended`]:
    /// none while a newer ring of the chat rings; the ring ends even when
    /// the write fails: its line stays as it was). At the end of the
    /// session (lock, unlink) every ring ends at once and the lines stay
    /// as they are; nothing is sent. After an unlink this can still emit
    /// (`CallRingEnded`, or a racing timeout's updates after the wipe);
    /// the UI worker drops them: on `unlinked` its `dropClient` bumps the
    /// generation, and events of a stale generation are dropped.
    async fn ring_worker(&self, s: &Session<B>, sink: &EventSink, ended: &Signal) {
        let mut seen = s.rings_wake.count();
        loop {
            let due = s.rings.borrow().next_due();
            let up = self.pulse_wait(&s.rings_wake, due, seen, ended).await;
            seen = s.rings_wake.count();
            if !up {
                let off = s.rings.borrow_mut().clear_all();
                for e in &off {
                    emit(sink, e);
                }
                return;
            }
            let due = s.rings.borrow_mut().due(self.clock.now_ms());
            for ring in &due {
                let events = Box::pin(self.time_out_ring(s, ring)).await;
                for e in &events {
                    emit(sink, e);
                }
                if let Some(end) = s.rings.borrow().ended(ring, &due) {
                    emit(sink, &end);
                }
            }
        }
    }

    /// Record `ring`'s timeout (its line goes Missed) and commit; the
    /// events to emit (none when it failed: the line stays as it was).
    async fn time_out_ring(&self, s: &Session<B>, ring: &crate::calls::Ring) -> Vec<Event> {
        let events = {
            // The ACI lock, then the persist lock (`ring_timed_out`), as the
            // expiry sweep.
            let _aci = s.receiver.aci_lock().lock().await;
            let server_now = self.server_offset_ms.fresh_now_ms(self.clock.now_ms());
            match s.receiver.ring_timed_out(ring, server_now).await {
                Ok(e) => e,
                Err(_) => return vec![],
            }
        };
        if events.is_empty() {
            return events;
        }
        match s.receiver.commit_then(|| {}).await {
            Ok(()) => events,
            Err(_) => vec![],
        }
    }

    /// Run our own send timers ([`crate::typing::Outgoing::tick`]) at their
    /// deadlines and send what they queued, one at a time
    /// ([`Sender::send_typing_if`]; a failure is dropped, the next refresh
    /// tries again). A STARTED goes only while its chat's tracking is the
    /// one it was taken from: a message sent meanwhile ended it. The first
    /// round runs at once: a STARTED queued while there was no connection
    /// goes now. At the end of the connection the timers are dropped.
    async fn typing_sends(&self, s: &Session<B>, ended: &Signal) {
        let mut seen = s.typing_wake.count();
        let mut first = true;
        loop {
            let due = if std::mem::take(&mut first) {
                Some(self.clock.now_ms())
            } else {
                s.typing_out.borrow().next_due()
            };
            let up = self.typing_wait(s, due, seen, ended).await;
            // Read before the sends: a change during them wakes the next
            // round at once.
            seen = s.typing_wake.count();
            if !up {
                s.typing_out.borrow_mut().clear_all();
                return;
            }
            let pending: Vec<(String, bool, Option<u64>)> = {
                let mut out = s.typing_out.borrow_mut();
                out.tick(self.clock.now_ms());
                out.take_pending()
                    .into_iter()
                    .map(|(c, v)| {
                        let g = out.generation(&c);
                        (c, v, g)
                    })
                    .collect()
            };
            for (conv_id, started, generation) in pending {
                if ended.is_set() {
                    break;
                }
                // A STOPPED is never held back (it only ever clears).
                let current =
                    || !started || s.typing_out.borrow().generation(&conv_id) == generation;
                // Boxed: the send paths are a large future. A failure is
                // dropped (no event, no record, no retry queue).
                let sent = Box::pin(s.sender.send_typing_if(
                    &conv_id,
                    started,
                    self.clock.now_ms(),
                    &current,
                ))
                .await;
                // A skipped or failed one told nobody (`send_failed`).
                if matches!(sent, Ok(true)) {
                    s.typing_out
                        .borrow_mut()
                        .sent(&conv_id, started, generation);
                } else {
                    s.typing_out.borrow_mut().send_failed(&conv_id, generation);
                }
            }
        }
    }

    async fn other_push(
        &self,
        chat: &Chat,
        req: &IncomingRequest,
        sink: &EventSink,
        wake: &mpsc::UnboundedSender<KeepWake>,
    ) {
        self.server_offset_ms
            .observe_headers(&req.headers, self.clock.now_ms());
        match (req.verb.as_str(), req.path.as_str()) {
            ("PUT", "/api/v1/queue/empty") => {
                let _ = chat.respond(req.id, 200).await;
                sink(QUEUE_EMPTY.into());
                let _ = wake.unbounded_send(KeepWake::QueueEmpty);
            }
            _ => {
                let _ = chat.respond(req.id, 200).await;
            }
        }
    }
}

/// Note one handled envelope's typing work in `batch`, in its order: the
/// typers its incoming messages clear (Desktop `onNewMessage`), then its
/// validated typing messages.
fn note_typing(
    batch: &mut crate::typing::Batch,
    evs: &[Event],
    seen: Vec<crate::typing::TypingSeen>,
) {
    for e in evs {
        // A call line has no source: it clears no typer (Desktop
        // `saveCallHistory` sets none, CD L1344-1360; conv L1606-1624).
        if let Event::MessageAdded { message } = e
            && !message.outgoing
            && message.call.is_none()
        {
            batch.message_from(&message.conv_id, &message.sender);
        }
    }
    for t in seen {
        batch.seen(t);
    }
}

fn is_message(req: &IncomingRequest) -> bool {
    req.verb == "PUT" && req.path == "/api/v1/message"
}

/// A storage sync starts after this long without a new trigger (Desktop's
/// `debounce`, `storage.preload.ts` L3337).
const STORAGE_DEBOUNCE_MS: u64 = 500;

/// At most this many envelopes are committed and acked together.
const BATCH_MAX: usize = 64;
/// Handling more queued envelopes into one batch stops after this long.
const BATCH_WINDOW_MS: u64 = 200;

/// The longest chat id [`Client::composing`] takes: a group's `g:` and 64
/// hex digits (a direct chat's service id is shorter).
const MAX_CONV_ID_LEN: usize = 66;

/// The app id signal-web pairs with (`vaultctl init --app signal-web`); a
/// vault created for another app refuses the session (`wrong app`).
pub const APP_ID: &str = "signal-web";

/// State of the vault session, reported to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairState {
    /// The QR code is shown; waiting for the phone.
    Pairing,
    /// The SAS is shown; waiting for the user's approval on the phone.
    AwaitingApproval,
    /// The vault approved; the store is open.
    Active,
    /// The session ended (cache and buffered writes are gone) with this reason.
    Closed(String),
}

/// Callbacks of [`Client::pair`].
#[derive(Clone)]
pub struct PairCallbacks {
    /// The QR text (`vault-pair:v1:...`) to show.
    pub on_offer: Rc<dyn Fn(&str)>,
    /// The 6-digit code to compare with the phone's.
    pub on_sas: Rc<dyn Fn(&str)>,
    pub on_state: Rc<dyn Fn(PairState)>,
}

/// [`vault_client::Clock`] over this crate's [`Clock`].
struct VaultClock<C>(C);

impl<C: Clock + Clone + 'static> vault_client::Clock for VaultClock<C> {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }

    fn sleep(&self, ms: u64) -> LocalBoxFuture<'static, ()> {
        let c = self.0.clone();
        async move { c.sleep_ms(ms).await }.boxed_local()
    }
}

fn pair_state(s: SessionState) -> PairState {
    match s {
        SessionState::Pairing => PairState::Pairing,
        SessionState::AwaitingApproval => PairState::AwaitingApproval,
        SessionState::Active => PairState::Active,
        SessionState::Closed(r) => PairState::Closed(r.to_string()),
    }
}

/// Pairing with a vault; all persistence lives there.
impl<F, C> Client<VaultKv, F, C>
where
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    /// Pair this browser session with a vault through the relay at
    /// `relay_origin`, opening the mailbox socket with `mailboxes`. `origin`
    /// is the page's origin (`location.origin`); together with [`APP_ID`] it
    /// must match what the vault was created for, or the session closes with
    /// `wrong app` before anyone is asked. Returns the
    /// (not yet usable) client and the future that runs the whole session
    /// (spawn it): it reports the QR text, the SAS and the states
    /// [`PairState`]; once `Active`, the client works like an unlocked one
    /// ([`Self::is_linked`], [`Self::start_linking`], [`Self::connect`], ...).
    /// When the session ends (disconnect, the vault's
    /// `SessionTerminated`/`Locked`, a failed commit, [`Self::lock`]) the cache
    /// and buffered writes are dropped, the Signal loop stops and `Closed` is
    /// reported. A client pairs once; pair again with a new one.
    pub fn pair<M: MailboxFactory + 'static>(
        factory: F,
        mailboxes: M,
        clock: C,
        relay_origin: &str,
        origin: &str,
        device_name: &str,
        callbacks: PairCallbacks,
    ) -> Result<(Self, LocalBoxFuture<'static, ()>), CoreError> {
        Self::pair_with(
            factory,
            mailboxes,
            clock,
            relay_origin,
            origin,
            device_name,
            callbacks,
            vault_client::PING_INTERVAL_MS,
        )
    }

    /// [`Self::pair`] with a custom ping interval (tests; protocol maximum 30 s).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn pair_with<M: MailboxFactory + 'static>(
        factory: F,
        mailboxes: M,
        clock: C,
        relay_origin: &str,
        origin: &str,
        device_name: &str,
        callbacks: PairCallbacks,
        ping_interval_ms: u64,
    ) -> Result<(Self, LocalBoxFuture<'static, ()>), CoreError> {
        let client = Self::with_store(factory, clock.clone(), None);
        let on_state = callbacks.on_state.clone();
        // Between both approvals and `Active`: open the store and load the
        // account (`Active` is reported only once that worked). Read-only: a
        // cancel can still win here, so nothing may be written or committed.
        let activate = {
            let inner = client.inner.clone();
            Rc::new(move |backend: RemoteBackend| {
                let inner = inner.clone();
                async move { inner.activate(backend).await }.boxed_local()
            })
        };
        // After the backend was discarded and before `Closed`: stop the Signal
        // loop and drop every key-bearing handle.
        let deactivate = {
            let inner = client.inner.clone();
            Rc::new(move || {
                let inner = inner.clone();
                async move { inner.deactivate().await }.boxed_local()
            })
        };
        // A session that ended uncommitted, and that we locked for it,
        // closes as a failed commit does (the vault's `lock` says
        // `locked`); a vault session that ended on its own keeps its
        // reason.
        let uncommitted = client.inner.ended_uncommitted.clone();
        let locked_reason = vault_client::CloseReason::Locked.to_string();
        let cb = SessionCallbacks::new(
            callbacks.on_offer,
            callbacks.on_sas,
            Rc::new(move |s| {
                on_state(match pair_state(s) {
                    PairState::Closed(r) if uncommitted.get() && r == locked_reason => {
                        PairState::Closed(vault_client::CloseReason::CommitFailed.to_string())
                    }
                    other => other,
                })
            }),
        )
        .with_activate(activate)
        .with_deactivate(deactivate);
        let (session, fut) = VaultSession::pair_with(
            mailboxes,
            VaultClock(clock),
            &vault_client::SystemRng,
            relay_origin,
            APP_ID,
            origin,
            device_name,
            cb,
            SessionOptions { ping_interval_ms },
        )
        .map_err(vault_err)?;
        *client.inner.pair.borrow_mut() = Some(session);
        Ok((client, fut))
    }

    /// The user confirmed in the browser that the phone shows the same code
    /// (the "Codes match" button). The session becomes `Active` only once both
    /// this and the vault's `Approved` happened, in either order; until then no
    /// store request is sent and nothing can be linked or connected. Refused
    /// before the code was shown and after the pairing was cancelled or ended.
    pub fn confirm_sas(&self) -> Result<(), CoreError> {
        match self.inner.pair.borrow().as_ref() {
            None => Err(perr("no pairing in progress")),
            Some(s) => s.confirm_sas().map_err(vault_err),
        }
    }

    /// The user cancelled the code comparison (or closed the dialog): the
    /// session ends with reason `denied`. Cancel wins at any point before
    /// `Active`, also after "Codes match" and while the account is being
    /// loaded. Idempotent while pending; refused (an error, nothing changes)
    /// once the session is `Active` (use [`Self::lock`]) or closed.
    pub fn cancel_pairing(&self) -> Result<(), CoreError> {
        match self.inner.pair.borrow().as_ref() {
            None => Err(perr("no pairing in progress")),
            Some(s) => s.cancel_pairing().map_err(vault_err),
        }
    }

    /// Test hook: the backend of the active session.
    #[cfg(test)]
    pub(crate) fn remote_backend(&self) -> Option<RemoteBackend> {
        self.inner.pair.borrow().as_ref().and_then(|s| s.backend())
    }
}

impl<F, C> Inner<VaultKv, F, C>
where
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    /// Both sides approved: the vault is the store; load the account if one
    /// is linked. `Err` ends the session with that reason.
    ///
    /// Read-only (only `get`; `Session::new` only builds handles): a cancel
    /// can still end the session after this ran, so it must leave no data
    /// behind. Anything that writes (pre-key refresh, ...) runs after
    /// `Active`, from `connect`/`start_linking`.
    async fn activate(self: &Rc<Self>, backend: RemoteBackend) -> Result<(), String> {
        let store = Rc::new(EncryptedStore::transparent(VaultKv::new(backend)));
        *self.store.borrow_mut() = Some(store.clone());
        match store.get::<StoredAccount>(NS, K_ACCOUNT).await {
            Ok(Some(stored)) => match Session::new(
                store,
                &stored,
                self.chat.clone(),
                self.server_offset_ms.clone(),
                ClientGroupEnv::shared(self),
                self.unauth_chat(),
            ) {
                Ok(session) => *self.session.borrow_mut() = Some(Rc::new(session)),
                Err(e) => return Err(format!("stored account unusable: {e}")),
            },
            Ok(None) => {}
            Err(e) => return Err(format!("vault read failed: {e}")),
        }
        #[cfg(test)]
        tests::vaultkit::activation_probe(&self.clock).await;
        Ok(())
    }

    /// End of session (the backend and its cache are already gone): stop the
    /// Signal loop and wait for it, abandon linking, forget every key.
    async fn deactivate(&self) {
        #[cfg(test)]
        tests::vaultkit::deactivation_probe(&self.clock).await;
        let running = self.running.borrow_mut().take();
        if let Some(r) = running {
            r.stop.fire();
            r.done.wait().await;
        }
        self.stop_linking();
        self.teardown();
    }
}

mod actions;
mod members;

pub use actions::{
    ACTION_ERRORS, ACTION_REFUSALS, DEFAULT_REACTIONS, ERR_BAD_EMOJI, ERR_BAD_RANGE,
    ERR_BAD_TARGET, ERR_GROUP_ENDED, ERR_NO_REACTION, ERR_NOT_EDITABLE, ERR_NOT_MEMBER,
    ERR_NOT_OWN, ERR_NOT_SENT, ERR_NOTE_TO_SELF, ERR_NOTHING_TO_RETRY, ERR_PENDING, ERR_QUEUE_FULL,
    ERR_TOO_MANY_EDITS, ERR_TOO_OLD, action_error_text,
};

#[cfg(test)]
mod tests;
