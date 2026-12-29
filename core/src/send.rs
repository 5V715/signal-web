// SPDX-License-Identifier: AGPL-3.0-only

//! Send pipeline (1:1 text, sealed when possible, else identified; group
//! texts in [`group`], always sealed; attachments in [`attachment`], which
//! upload, then send their pointer through these same paths; typing
//! indicators in [`typing`], online-only).
//!
//! [`Sender::send_text`] builds `Content{DataMessage}`, pads it like Signal
//! Desktop (`padMessage`), encrypts it for each device of the recipient
//! (establishing sessions from `GET /v2/keys/{serviceId}/*` pre-key bundles
//! when there is none), `PUT`s `/v1/messages/{serviceId}`, handles 409/410
//! device mismatches (one retry each), then sends a `SyncMessage.Sent`
//! transcript to our own other devices so the phone shows the message.
//!
//! Mirrors Signal-Desktop `OutgoingMessage.preload.ts`, `SendMessage` and
//! `WebAPI.sendMessagesLegacy` / `getKeysForServiceId`.
//!
//! # Sealed sender (1:1)
//!
//! A text to a contact goes sealed ([`Sender::send_sealed_to`]: envelope
//! type 6 on the unauthenticated socket, with the contact's access key,
//! signal-facts §2.6.9) when all of these hold: the session has an
//! unauthenticated chat, the contact's profile key is known, its access
//! key was not marked stale in this session, Signal server time is fresh
//! and our sender certificate is available ([`crate::sealed::cert`]).
//! Otherwise the identified path is used, as before. Failure rules:
//!
//! - 401 (wrong access key, from the send or its unauthenticated pre-key
//!   fetch): the contact's access key is marked stale for the session (an
//!   in-memory set on the [`Sender`], gone with the session) and the
//!   message is sent identified, once.
//! - Any other failure of the sealed send (the unauthenticated socket is
//!   unavailable, an unexpected HTTP status such as 404, a device mismatch
//!   that persists) fails the send like an identified failure: the message
//!   is stored `Failed`; there is no identified resend.
//! - The certificate is unavailable (no server time, a failed fetch or
//!   verification): identified send (never decided on the browser clock).
//!   A failed fetch (also a failed refetch while the stored certificate
//!   still serves) is remembered in memory for [`CERT_BACKOFF_MS`] of
//!   server time: sends in that window make no certificate request; they
//!   go sealed with the stored certificate if it still verifies, else
//!   identified.
//!
//! The sync transcript to our own devices stays authenticated; its
//! `unidentified_status` says whether the recipient got it sealed.
//!
//! # Concurrency
//!
//! The whole send (encrypt, network, persist) holds the [`Receiver`]'s ACI
//! lock, as [`ProtocolStores`] requires one operation at a time per identity.
//!
//! # Failure handling
//!
//! - Identity key changed (`CoreError::Protocol("identity changed")`): nothing
//!   is sent and nothing is stored; the UI surfaces the safety-number change.
//! - Any other recipient failure: the message is stored with
//!   [`MessageStatus::Failed`] and the error returned.
//! - A failing sync transcript does not fail the send (the recipient already
//!   has the message): [`SendOutcome::sync_ok`] is false.
//! - Delivered but not stored locally: `Ok` with [`SendOutcome::persist_error`]
//!   set (an `Err` would invite a duplicate resend). If recording a `Failed`
//!   status fails, the original send error is returned with a note.
//!
//! All time comes from the caller (`now_ms`): wasm32 has no `SystemTime::now`.

use crate::CoreError;
use crate::chat::{Chat, Response};
use crate::expiry::{self, ServerTime};
use crate::model::{AttachmentRef, Event, Message, MessageStatus};
use crate::provision::{SystemRng, proto as sp};
use crate::receive::Receiver;
use crate::sealed::access::{UnauthAccess, access_key};
use crate::sealed::cert::sender_certificate;
use crate::sealed::unauth::fetch_prekeys_unauth;
use crate::store::KvBackend;
use crate::stores::ProtocolStores;
use async_trait::async_trait;
use base64::Engine as _;
use base64::alphabet::STANDARD as STANDARD_ALPHABET;
use base64::engine::DecodePaddingMode;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig, STANDARD};
use libsignal_core::{Aci, ServiceId};
use libsignal_protocol::{
    CiphertextMessageType, ContentHint, DeviceId, IdentityKey, IdentityKeyStore, PreKeyBundle,
    ProtocolAddress, PublicKey, SenderCertificate, SignalProtocolError,
    UnidentifiedSenderMessageContent, kem, message_encrypt, process_prekey_bundle,
    sealed_sender_encrypt_from_usmc,
};
use prost::Message as _;
use rand_core09::RngCore;
use serde::Deserialize;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

/// Desktop `MAX_MESSAGE_BODY_BYTE_LENGTH`; longer text must be an attachment.
const MAX_BODY_BYTES: usize = 2048;
/// Desktop `PADDING_BLOCK`.
const PADDING_BLOCK: usize = 80;
/// After a failed sender certificate fetch, sends go identified without a
/// new request for this long (server time).
const CERT_BACKOFF_MS: u64 = 5 * 60_000;
/// Envelope type of a sealed sender message (`Envelope.Type.UNIDENTIFIED_SENDER`).
const ENVELOPE_UNIDENTIFIED_SENDER: u8 = 6;
/// Entries per `SyncMessage.Read` (the receiving side reads at most as many
/// per envelope, see `receive.rs` `MAX_RECEIPTS_PER_ENVELOPE`).
pub const MAX_READS_PER_SYNC: usize = 100;

/// The server sends unpadded base64; tolerate either.
pub(crate) const LENIENT_B64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD_ALPHABET,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// What the sender needs from the chat connection (implemented by [`Chat`];
/// tests substitute a fake server).
#[async_trait(?Send)]
pub trait Requester {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError>;
}

#[async_trait(?Send)]
impl Requester for Chat {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        Chat::request(self, verb, path, headers, body).await
    }
}

fn perr(msg: impl Into<String>) -> CoreError {
    CoreError::Protocol(msg.into())
}

fn identity_changed() -> CoreError {
    perr("identity changed")
}

/// Map a libsignal store failure to a fixed `Storage` error: libsignal's
/// text can name the protocol address (a service id), so it is dropped.
fn store_err(what: &'static str) -> impl FnOnce(SignalProtocolError) -> CoreError {
    move |_| CoreError::Storage(format!("{what} failed"))
}

/// Map a libsignal failure to a fixed error; an untrusted identity is its
/// own error. libsignal's text is dropped: several variants carry the
/// protocol address (a service id).
fn proto_err(what: &'static str, e: SignalProtocolError) -> CoreError {
    match e {
        SignalProtocolError::UntrustedIdentity(_) => identity_changed(),
        _ => perr(format!("{what} failed")),
    }
}

fn systime(ms: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(ms)
}

/// Desktop `padMessage`: `getPaddedMessageLength(len + 1) - 1` bytes (80-byte
/// blocks counting the terminator), content then 0x80 then zeros.
/// Tests only (reference and test input); the send path uses
/// [`padded_plaintext`].
#[cfg(test)]
pub(crate) fn pad(mut v: Vec<u8>) -> Vec<u8> {
    let len = v.len();
    v.resize(padded_len(len), 0);
    v[len] = 0x80;
    v
}

/// Length of `len` content bytes after Desktop padding.
fn padded_len(len: usize) -> usize {
    (len + 2).div_ceil(PADDING_BLOCK) * PADDING_BLOCK - 1
}

/// `content` encoded and padded (Desktop `padMessage`: 80-byte blocks, 0x80
/// terminator, zeros), into one buffer allocated at
/// its final size: no reallocation leaves an unwiped copy of the plaintext
/// behind, and the buffer is wiped on drop.
fn padded_plaintext(content: &sp::Content) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let len = content.encoded_len();
    let total = padded_len(len);
    let mut buf = Zeroizing::new(Vec::with_capacity(total));
    // Into a `Vec` this cannot run out of room; within capacity it never
    // reallocates.
    content
        .encode(&mut *buf)
        .map_err(|_| perr("content encoding failed"))?;
    if buf.len() != len {
        return Err(perr("content encoding failed"));
    }
    buf.resize(total, 0);
    buf[len] = 0x80;
    Ok(buf)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeysResponse {
    identity_key: String,
    devices: Vec<DeviceKeys>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DeviceKeys {
    device_id: u32,
    registration_id: u32,
    pre_key: Option<PreKeyJson>,
    signed_pre_key: Option<SignedPreKeyJson>,
    pq_pre_key: Option<SignedPreKeyJson>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreKeyJson {
    key_id: u32,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignedPreKeyJson {
    key_id: u32,
    public_key: String,
    signature: String,
}

/// 409/410 bodies (`missingDevices`/`extraDevices`/`staleDevices`).
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Mismatch {
    missing_devices: Vec<u32>,
    extra_devices: Vec<u32>,
    stale_devices: Vec<u32>,
}

/// Server-controlled lists are untrusted: each id must be a valid device id
/// (1..=127) and at most [`MAX_MISMATCH_DEVICES`] distinct ids in total, so a
/// hostile or buggy server cannot make us fetch hundreds of bundles.
const MAX_MISMATCH_DEVICES: usize = 8;

impl Mismatch {
    fn validated(mut self) -> Result<Self, CoreError> {
        let mut total = 0;
        for list in [
            &mut self.missing_devices,
            &mut self.extra_devices,
            &mut self.stale_devices,
        ] {
            list.sort_unstable();
            list.dedup();
            // Check size before range so a huge list is cheap to reject.
            total += list.len();
            if total > MAX_MISMATCH_DEVICES {
                return Err(perr("device mismatch lists too large"));
            }
            if list.iter().any(|d| !(1..=127).contains(d)) {
                return Err(perr("device mismatch with invalid device id"));
            }
        }
        Ok(self)
    }
}

/// Append context to an error without changing its kind.
pub(crate) fn with_note(e: CoreError, note: &str) -> CoreError {
    match e {
        CoreError::Protocol(m) => CoreError::Protocol(format!("{m}; {note}")),
        CoreError::Network(m) => CoreError::Network(format!("{m}; {note}")),
        CoreError::Storage(m) => CoreError::Storage(format!("{m}; {note}")),
        CoreError::Decode(m) => CoreError::Decode(format!("{m}; {note}")),
        e => e,
    }
}

fn b64(s: &str) -> Result<Vec<u8>, CoreError> {
    LENIENT_B64
        .decode(s)
        .map_err(|_| perr("bad base64 in pre-key bundle"))
}

fn device_id(d: u32) -> Result<DeviceId, CoreError> {
    DeviceId::try_from(d).map_err(|_| perr(format!("bad device id {d}")))
}

fn bundle_for(identity: IdentityKey, d: &DeviceKeys) -> Result<PreKeyBundle, CoreError> {
    let signed = d
        .signed_pre_key
        .as_ref()
        .ok_or_else(|| perr("pre-key bundle without signed pre-key"))?;
    let pq = d
        .pq_pre_key
        .as_ref()
        .ok_or_else(|| perr("pre-key bundle without Kyber pre-key"))?;
    // libsignal's text is dropped (fixed strings only).
    fn bad(what: &str, _e: impl std::fmt::Display) -> CoreError {
        perr(format!("bad {what} in bundle"))
    }
    let pre_key = match &d.pre_key {
        Some(p) => Some((
            p.key_id.into(),
            PublicKey::deserialize(&b64(&p.public_key)?).map_err(|e| bad("pre-key", e))?,
        )),
        None => None,
    };
    PreKeyBundle::new(
        d.registration_id,
        device_id(d.device_id)?,
        pre_key,
        signed.key_id.into(),
        PublicKey::deserialize(&b64(&signed.public_key)?).map_err(|e| bad("signed pre-key", e))?,
        b64(&signed.signature)?,
        pq.key_id.into(),
        kem::PublicKey::deserialize(&b64(&pq.public_key)?).map_err(|e| bad("Kyber key", e))?,
        b64(&pq.signature)?,
        identity,
    )
    .map_err(|e| bad("bundle", e))
}

/// Parse a `GET /v2/keys/{serviceId}/{device|*}` answer (strict: typed
/// JSON fields, base64 lenient on padding) into the bundles of the devices
/// `keep` selects (called with each device id in answer order; an `Err`
/// fails the parse). Shared by the authenticated and the unauthenticated
/// fetch.
pub(crate) fn parse_bundles(
    body: &[u8],
    mut keep: impl FnMut(u32) -> Result<bool, CoreError>,
) -> Result<Vec<PreKeyBundle>, CoreError> {
    let keys: KeysResponse =
        // serde_json's text can quote the input: dropped.
        serde_json::from_slice(body).map_err(|_| perr("bad pre-key response"))?;
    let identity =
        IdentityKey::decode(&b64(&keys.identity_key)?).map_err(|_| perr("bad identity key"))?;
    let mut bundles = vec![];
    for d in &keys.devices {
        if keep(d.device_id)? {
            bundles.push(bundle_for(identity, d)?);
        }
    }
    Ok(bundles)
}

/// One element of the `messages` array of `PUT /v1/messages/{serviceId}`.
struct Outgoing {
    ty: u8,
    device: u32,
    registration_id: u32,
    content: Vec<u8>,
}

/// Result of a delivered [`Sender::send_text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendOutcome {
    /// The outgoing message; `status` is `Sent` (delivery to the recipient
    /// succeeded) even when `persist_error` is set.
    pub message: Message,
    /// False when the sync transcript to our other devices failed: the
    /// recipient has the message but our phone will not show it.
    pub sync_ok: bool,
    /// `MessageAdded` / `ConversationUpdated` for the UI (empty if persisting
    /// failed).
    pub events: Vec<Event>,
    /// Set when the message was delivered but storing it locally failed
    /// (returned as `Ok` because resending would duplicate it).
    pub persist_error: Option<String>,
}

/// A failed send (crate-internal paths): the error, the UI events of
/// storing the message `Failed` (empty when none was stored or storing
/// failed), and whether a `Failed` record was written or attempted.
pub(crate) struct SendFailure {
    pub(crate) error: CoreError,
    pub(crate) events: Vec<Event>,
    pub(crate) recorded: bool,
}

impl From<CoreError> for SendFailure {
    fn from(error: CoreError) -> Self {
        Self {
            error,
            events: vec![],
            recorded: false,
        }
    }
}

impl std::fmt::Debug for SendFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendFailure")
            .field("error", &self.error)
            .field("events", &self.events.len())
            .field("recorded", &self.recorded)
            .finish()
    }
}

impl SendFailure {
    /// `error` after storing the message `Failed` gave `stored` (its
    /// events, or the storage error, noted on `error`).
    pub(crate) fn recorded(error: CoreError, stored: Result<Vec<Event>, CoreError>) -> Self {
        match stored {
            Ok(events) => Self {
                error,
                events,
                recorded: true,
            },
            Err(pe) => Self {
                error: with_note(error, &format!("also failed to record status: {pe}")),
                events: vec![],
                recorded: true,
            },
        }
    }
}

/// Resets [`Sender::not_urgent`] when dropped.
pub(crate) struct NotUrgent<'a>(&'a Cell<bool>);

impl Drop for NotUrgent<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

/// Resets [`Sender::online`], [`Sender::not_urgent`] and
/// [`Sender::implicit`] when dropped.
pub(crate) struct OnlineOnly<'a> {
    online: &'a Cell<bool>,
    not_urgent: &'a Cell<bool>,
    implicit: &'a Cell<bool>,
}

impl Drop for OnlineOnly<'_> {
    fn drop(&mut self) {
        self.online.set(false);
        self.not_urgent.set(false);
        self.implicit.set(false);
    }
}

pub struct Sender<B: KvBackend + Clone, R: Requester> {
    receiver: Rc<Receiver<B>>,
    stores: ProtocolStores<B>,
    chat: R,
    our_aci: Aci,
    device: DeviceId,
    profile_key: [u8; 32],
    /// Last sent timestamp; timestamps are strictly increasing (they are
    /// message ids).
    last_ts: Cell<u64>,
    /// Signal server time: disappearing timers of sent messages start at
    /// send time by it (unknown: at the next sweep).
    server_time: Rc<ServerTime>,
    /// HTTP status of the last unexpected answer (a send or pre-key fetch
    /// mapped to [`CoreError::Network`]). Content-free; read by
    /// [`Self::send_read_sync_reporting`] under the ACI lock, which every
    /// send holds, so it belongs to that send.
    last_http_status: Cell<Option<u16>>,
    /// The 1:1 `PUT`s of the send in progress (ACI lock held) go with
    /// `urgent: false` (Desktop's receipts, `SendMessage.preload.ts`
    /// L2729); set only by [`Sender::not_urgent`] and
    /// [`Sender::online_only`].
    not_urgent: Cell<bool>,
    /// The `PUT`s of the send in progress (ACI lock held) go with
    /// `online: true` (Desktop's typing messages, conv L1569-1572): the
    /// server delivers them only to connected devices and never queues
    /// them. Set only by [`Sender::online_only`]; a distribution message
    /// always goes `online: false` ([`group`]).
    online: Cell<bool>,
    /// The sealed messages of the send in progress (ACI lock held) carry
    /// `ContentHint::Implicit` (Desktop's typing messages, conv L1553,
    /// L1566: a recipient that cannot decrypt one shows nothing), else
    /// `Default`. Set only by [`Sender::online_only`]; the hint is the
    /// send's, its distribution messages included (Desktop
    /// `sendToGroupViaSenderKey`).
    implicit: Cell<bool>,
    /// The session's unauthenticated chat (sealed sends); `None`: every
    /// send is identified.
    unauth: Option<Rc<dyn Requester>>,
    /// Contacts (service id strings) whose access key the server rejected
    /// (401) in this session: they get identified sends until the session
    /// ends (lock, logout, unlink drop it). Never persisted or shown.
    stale_access: RefCell<HashSet<String>>,
    /// Server time (ms) of the last failed sender certificate fetch: for
    /// [`CERT_BACKOFF_MS`] after it, sends go identified without asking
    /// again. In memory only, gone with the session.
    cert_failed_at: Cell<Option<u64>>,
    /// Group state refreshes before a group send (the session's
    /// [`crate::groups::refresh::GroupRefresher`]); `None`: group sends
    /// fail with "group state unavailable".
    groups: Option<Rc<dyn group::GroupStateRefresh>>,
    /// One group send at a time per group, from the refresh to
    /// `record_holders` ([`group`]); entries leave when unused.
    group_send_locks: RefCell<HashMap<String, Rc<futures::lock::Mutex<()>>>>,
    /// Attachment messages with a retry in progress (conversation and
    /// message id): a second retry of one is refused ([`attachment`]).
    retries_in_progress: RefCell<HashSet<String>>,
    /// Test seam: recording the sender key holders fails.
    #[cfg(test)]
    pub(crate) fail_record_holders: Cell<bool>,
}

/// A fixed "now" for [`sender_certificate`]: the send's clock reading
/// (local time, turned into server time there; never used as such).
struct At(u64);

#[async_trait(?Send)]
impl crate::chat::Clock for At {
    fn now_ms(&self) -> u64 {
        self.0
    }
    async fn sleep_ms(&self, _ms: u64) {}
}

/// A failed [`Sender::send_read_sync_reporting`]: the error, and the HTTP
/// status behind it when it was an unexpected server answer (the error
/// itself says only "network" for those).
#[derive(Debug)]
pub struct ReadSyncFailure {
    pub error: CoreError,
    pub http_status: Option<u16>,
}

impl ReadSyncFailure {
    /// Whether trying again cannot help: an HTTP 4xx other than 408
    /// (timeout) and 429 (rate limit), or any error that is neither a
    /// network nor a storage error (those can pass).
    pub fn is_permanent(&self) -> bool {
        match self.http_status {
            Some(s) if (400..500).contains(&s) => s != 408 && s != 429,
            Some(_) => false,
            None => !matches!(self.error, CoreError::Network(_) | CoreError::Storage(_)),
        }
    }
}

impl<B: KvBackend + Clone, R: Requester> Sender<B, R> {
    /// `receiver` supplies the shared ACI lock and persistence; `stores` must
    /// be the same ACI stores the receiver uses.
    pub fn new(
        receiver: Rc<Receiver<B>>,
        stores: ProtocolStores<B>,
        aci: Aci,
        device_id: u32,
        profile_key: [u8; 32],
        chat: R,
    ) -> Result<Self, CoreError> {
        Ok(Self {
            receiver,
            stores,
            chat,
            our_aci: aci,
            device: self::device_id(device_id)?,
            profile_key,
            last_ts: Cell::new(0),
            server_time: Rc::default(),
            last_http_status: Cell::new(None),
            not_urgent: Cell::new(false),
            online: Cell::new(false),
            implicit: Cell::new(false),
            unauth: None,
            stale_access: RefCell::default(),
            cert_failed_at: Cell::new(None),
            groups: None,
            group_send_locks: RefCell::default(),
            retries_in_progress: RefCell::default(),
            #[cfg(test)]
            fail_record_holders: Cell::new(false),
        })
    }

    /// Use `t` (the client's server time) to start disappearing timers and
    /// to judge sender certificate expiry.
    pub(crate) fn with_server_time(mut self, t: Rc<ServerTime>) -> Self {
        self.server_time = t;
        self
    }

    /// Send 1:1 texts sealed on `unauth` (the session's unauthenticated
    /// chat) when the module's conditions hold.
    pub(crate) fn with_unauth(mut self, unauth: Rc<dyn Requester>) -> Self {
        self.unauth = Some(unauth);
        self
    }

    /// Refresh group state through `groups` before group sends.
    pub(crate) fn with_groups(mut self, groups: Rc<dyn group::GroupStateRefresh>) -> Self {
        self.groups = Some(groups);
        self
    }

    fn our_name(&self) -> String {
        self.our_aci.service_id_string()
    }

    fn local(&self) -> ProtocolAddress {
        ProtocolAddress::new(self.our_name(), self.device)
    }

    /// Send a text to a direct conversation (`conv_id` is the peer's service
    /// id string). `now_ms` is the message's sent timestamp and the clock for
    /// all libsignal operations.
    pub async fn send_text(
        &self,
        conv_id: &str,
        text: &str,
        now_ms: u64,
    ) -> Result<SendOutcome, CoreError> {
        self.send_text_composed(conv_id, text, &compose::Compose::default(), now_ms)
            .await
    }

    /// [`Self::send_text`] with a reply's quote and the body's ranges
    /// ([`compose::Compose`]): on the `DataMessage` (so in the sync
    /// transcript too) and on the stored message, which is stored as a
    /// received one (its quote settled against the original).
    pub(crate) async fn send_text_composed(
        &self,
        conv_id: &str,
        text: &str,
        compose: &compose::Compose,
        now_ms: u64,
    ) -> Result<SendOutcome, CoreError> {
        self.send_text_recorded(conv_id, text, compose, now_ms)
            .await
            .map_err(|f| f.error)
    }

    /// [`Self::send_text_composed`] with the failure as it is
    /// ([`SendFailure`]: a `Failed` record's events, uncommitted), for the
    /// client to commit and emit before it reports the error.
    pub(crate) async fn send_text_recorded(
        &self,
        conv_id: &str,
        text: &str,
        compose: &compose::Compose,
        now_ms: u64,
    ) -> Result<SendOutcome, SendFailure> {
        check_text(text)?;
        if conv_id.starts_with("g:") {
            return self
                .send_group_message(conv_id, text, vec![], compose, now_ms, None)
                .await
                .map(SendOutcome::from);
        }
        self.send_direct(conv_id, text, vec![], compose, now_ms, None)
            .await
    }

    /// Send our stored `Failed` text `message_id` (no attachments, not
    /// deleted) of direct conversation `conv_id` again in place: the same
    /// message, timestamp, quote and ranges ([`Self::send_direct`] with
    /// `retry`). `nothing to retry` for any other message.
    pub(crate) async fn retry_direct_text(
        &self,
        conv_id: &str,
        message_id: &str,
        now_ms: u64,
    ) -> Result<SendOutcome, SendFailure> {
        // Anything but a stored message of ours is "nothing to retry", a
        // malformed conversation id too (as a group retry answers it).
        let conv = ServiceId::parse_from_service_id_string(conv_id)
            .ok_or_else(|| perr("nothing to retry"))?
            .service_id_string();
        let m = crate::receive::get_message(self.receiver.store(), &conv, message_id)
            .await?
            .filter(|m| {
                m.outgoing
                    && m.sender == self.our_name()
                    && m.status == MessageStatus::Failed
                    && m.attachments.is_empty()
                    && !m.deleted
            })
            .ok_or_else(|| perr("nothing to retry"))?;
        self.send_direct(
            &conv,
            &m.body,
            vec![],
            &compose::Compose::default(),
            now_ms,
            Some(&m),
        )
        .await
    }

    /// [`Self::send_text`] to a direct conversation, of `body` (may be
    /// empty) with `attachments` (pointers to uploaded blobs, sent as
    /// stored) and `compose` (quote and ranges). `retry`: the stored
    /// `Failed` message this send replaces, with its id and timestamp (an
    /// attachment message sent again).
    pub(crate) async fn send_direct(
        &self,
        conv_id: &str,
        body: &str,
        attachments: Vec<AttachmentRef>,
        compose: &compose::Compose,
        now_ms: u64,
        retry: Option<&Message>,
    ) -> Result<SendOutcome, SendFailure> {
        let dest = ServiceId::parse_from_service_id_string(conv_id)
            .ok_or_else(|| perr("bad conversation id"))?;
        if body.len() > MAX_BODY_BYTES {
            return Err(perr("message body too long").into());
        }
        let dest_str = dest.service_id_string();
        // The conversation's disappearing timer goes on the message, with
        // its version (when known): a peer that versions timers otherwise
        // takes ours as unversioned and may roll a newer one back. The
        // sync transcript carries the same `data`.
        let (timer, version) = self.receiver.expire_timer(&dest_str).await?;
        let mut data = sp::DataMessage {
            body: Some(body.to_owned()).filter(|b| !b.is_empty()),
            attachments: attachment::pointers(&attachments),
            profile_key: Some(self.profile_key.to_vec()),
            expire_timer: timer,
            expire_timer_version: Some(version).filter(|v| *v > 0),
            ..Default::default()
        };
        let mut message = Message {
            id: String::new(),
            conv_id: dest_str.clone(),
            sender: self.our_name(),
            ts: 0,
            body: body.to_owned(),
            outgoing: true,
            status: MessageStatus::Sent,
            received_ts: 0,
            attachments,
            expires_in_ms: timer.map(|t| u64::from(t) * 1000),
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
        };

        // The sealed-sender inputs before the ACI lock: the certificate
        // fetch is a network call (a stored one serves without a request).
        let note_to_self = dest_str == self.our_name();
        let sealed = match self.unauth.as_deref() {
            Some(_) if !note_to_self => self.sealed_inputs(&dest_str, now_ms).await,
            _ => None,
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(CoreError::Storage("store wiped (unlinked)".into()).into());
        }
        // A resend of a record deleted for everyone or expired since is
        // never sent (one gone otherwise goes without a record,
        // `resend_still_wanted`).
        if let Some(r) = retry {
            let server_now = self.server_time.fresh_now_ms(now_ms);
            resend_still_wanted(self.receiver.store(), &dest_str, r, true, server_now).await?;
        }
        // The quote as it may go now (a delete handled meanwhile under
        // this lock wiped it), read before anything is built or sent.
        let compose = compose::fresh(
            self.receiver.store(),
            &dest_str,
            compose,
            retry,
            self.server_time.fresh_now_ms(now_ms),
        )
        .await?;
        compose.apply(&mut data);
        message.quote = compose.quote;
        message.ranges = compose.ranges;

        // Strictly increasing sent timestamp (also the message id); a
        // resend keeps the replaced message's.
        let ts = match retry {
            Some(r) => r.ts,
            None => {
                let ts = now_ms.max(self.last_ts.get() + 1);
                self.last_ts.set(ts);
                ts
            }
        };
        message.ts = ts;
        // Outgoing: received when sent.
        message.received_ts = ts;
        message.id = format!("{}.{ts}", self.our_name());
        data.timestamp = Some(ts);
        // Key material (our profile key, attachment keys) is wiped on drop.
        let content = group::WipedContent::data(data);

        let delivered = if note_to_self {
            Ok(false)
        } else {
            self.deliver(&dest, &dest_str, &content.0, ts, now_ms, sealed)
                .await
        };
        // Outgoing timers start at send time (Signal server time; the send
        // just refreshed it). Unknown: the next sweep starts it.
        if let Some(at) = self.server_time.fresh_now_ms(now_ms) {
            expiry::start_timer(&mut message, at);
        }
        let replace = retry.is_some();
        let sealed = match delivered {
            Ok(sealed) => {
                message.delivered_some = Some(true);
                sealed
            }
            // Nothing was sent: leave no trace, the UI shows the change.
            Err(e) if is_identity_changed(&e) => return Err(e.into()),
            Err(e) => {
                message.status = MessageStatus::Failed;
                message.delivered_some = Some(false);
                // Keep the original error if recording the failure fails too.
                let stored = self.persist_direct(message, replace).await;
                return Err(SendFailure::recorded(e, stored.map(|(_, ev)| ev)));
            }
        };

        let padding = sync_padding();
        let sync = group::WipedContent(sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                    destination_service_id: Some(dest_str.clone()),
                    timestamp: Some(ts),
                    message: content.data_message().cloned(),
                    expiration_start_timestamp: message
                        .expires_at
                        .zip(message.expires_in_ms)
                        .map(|(at, t)| at.saturating_sub(t)),
                    unidentified_status: vec![sp::sync_message::sent::UnidentifiedDeliveryStatus {
                        destination_service_id: Some(dest_str),
                        // What actually happened: sealed only if the sealed
                        // send was delivered.
                        unidentified: Some(sealed),
                        ..Default::default()
                    }],
                    ..Default::default()
                })),
                padding: Some(padding),
                ..Default::default()
            })),
            ..Default::default()
        });
        drop(content);
        // A failed transcript does not fail the send; it is reported.
        let own = self.our_name();
        let sync_ok = self.send_to(&own, &sync.0, ts, now_ms, true).await.is_ok();
        drop(sync);

        let (message, events, persist_error) =
            match self.persist_direct(message.clone(), replace).await {
                Ok((m, ev)) => (m, ev, None),
                Err(e) => (message, vec![], Some(e.to_string())),
            };
        Ok(SendOutcome {
            message,
            sync_ok,
            events,
            persist_error,
        })
    }

    /// Store a direct send's message: new, or replacing the `Failed` one
    /// it resends (`replace`). The stored message and its events. Caller
    /// holds the ACI lock.
    async fn persist_direct(
        &self,
        message: Message,
        replace: bool,
    ) -> Result<(Message, Vec<Event>), CoreError> {
        if replace {
            self.receiver.replace_outgoing(message).await
        } else {
            let events = self.receiver.persist_outgoing(message.clone()).await?;
            Ok((message, events))
        }
    }

    /// The 1:1 `PUT`s until the guard drops go with `urgent: false`.
    /// Call with the ACI lock held (every send holds it, so the flag
    /// belongs to this send only).
    pub(crate) fn not_urgent(&self) -> NotUrgent<'_> {
        self.not_urgent.set(true);
        NotUrgent(&self.not_urgent)
    }

    /// The `PUT`s until the guard drops go with `online: true` and
    /// `urgent: false` (1:1 and multi-recipient alike), and their sealed
    /// messages with `ContentHint::Implicit` (Desktop's typing messages).
    /// Call with the ACI lock held, as [`Self::not_urgent`].
    pub(crate) fn online_only(&self) -> OnlineOnly<'_> {
        self.online.set(true);
        self.not_urgent.set(true);
        self.implicit.set(true);
        OnlineOnly {
            online: &self.online,
            not_urgent: &self.not_urgent,
            implicit: &self.implicit,
        }
    }

    /// The content hint of the send in progress ([`Self::implicit`]).
    pub(crate) fn content_hint(&self) -> ContentHint {
        if self.implicit.get() {
            ContentHint::Implicit
        } else {
            ContentHint::Default
        }
    }

    /// Ask our other devices (the primary) for a sync of `kind` (Desktop
    /// `getRequest*SyncMessage`: a padded `SyncMessage.Request` sent to our
    /// own ACI). Having no other device is not an error. Nothing is stored.
    pub async fn request_sync(
        &self,
        kind: sp::sync_message::request::Type,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        let content = sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(sp::sync_message::Content::Request(
                    sp::sync_message::Request {
                        r#type: Some(kind as i32),
                    },
                )),
                padding: Some(sync_padding()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(CoreError::Storage("store wiped (unlinked)".into()));
        }
        let ts = now_ms.max(self.last_ts.get() + 1);
        self.last_ts.set(ts);
        let own = self.our_name();
        self.send_to(&own, &content, ts, now_ms, true).await
    }

    /// Tell our other devices that the storage service holds something new
    /// of `kind` (Desktop `getFetchManifestSyncMessage`,
    /// SendMessage.preload.ts L1828-1850: a padded `SyncMessage.FetchLatest`
    /// sent to our own ACI),
    /// after a pin written to the storage service. The shape of
    /// [`Self::request_sync`]: having no other device is not an error;
    /// nothing is stored.
    pub async fn send_fetch_latest(
        &self,
        kind: sp::sync_message::fetch_latest::Type,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        let content = sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(sp::sync_message::Content::FetchLatest(
                    sp::sync_message::FetchLatest {
                        r#type: Some(kind as i32),
                    },
                )),
                padding: Some(sync_padding()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(CoreError::Storage("store wiped (unlinked)".into()));
        }
        let ts = now_ms.max(self.last_ts.get() + 1);
        self.last_ts.set(ts);
        let own = self.our_name();
        self.send_to(&own, &content, ts, now_ms, true).await
    }

    /// Tell our other devices (the primary) that the incoming messages
    /// `reads` (author service id, sent timestamp) were read here: padded
    /// `SyncMessage.Read` lists sent to our own ACI, at most
    /// [`MAX_READS_PER_SYNC`] entries each (Desktop `sendReadReceipts` sync
    /// half), so their disappearing timers start too. Authors that are not
    /// an ACI are skipped. No read receipt goes to the authors. Having no
    /// other device is not an error. Nothing is stored.
    pub async fn send_read_sync(
        &self,
        reads: &[(String, u64)],
        now_ms: u64,
    ) -> Result<(), CoreError> {
        self.send_read_sync_reporting(reads, now_ms)
            .await
            .map_err(|f| f.error)
    }

    /// [`Self::send_read_sync`], with the HTTP status of an unexpected
    /// server answer kept apart ([`ReadSyncFailure`]) so the read sync
    /// queue can tell a permanent refusal from a passing failure.
    pub async fn send_read_sync_reporting(
        &self,
        reads: &[(String, u64)],
        now_ms: u64,
    ) -> Result<(), ReadSyncFailure> {
        let fail = |error| ReadSyncFailure {
            error,
            http_status: None,
        };
        let entries: Vec<sp::sync_message::Read> = reads
            .iter()
            .filter_map(|(author, ts)| {
                let aci = Aci::parse_from_service_id_string(author)?;
                // Both forms (the pinned proto has `senderAciBinary`, a
                // 16-byte UUID); receivers accept either.
                Some(sp::sync_message::Read {
                    sender_aci: Some(aci.service_id_string()),
                    timestamp: Some(*ts),
                    sender_aci_binary: Some(uuid::Uuid::from(aci).into_bytes().to_vec()),
                })
            })
            .collect();
        for chunk in entries.chunks(MAX_READS_PER_SYNC) {
            let content = sp::Content {
                content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                    read: chunk.to_vec(),
                    padding: Some(sync_padding()),
                    ..Default::default()
                })),
                ..Default::default()
            };
            let _guard = self.receiver.aci_lock().lock().await;
            if self.receiver.is_wiped() {
                return Err(fail(CoreError::Storage("store wiped (unlinked)".into())));
            }
            let ts = now_ms.max(self.last_ts.get() + 1);
            self.last_ts.set(ts);
            let own = self.our_name();
            // Set only by this send while the ACI lock is held.
            self.last_http_status.set(None);
            if let Err(error) = self.send_to(&own, &content, ts, now_ms, true).await {
                let http_status = match error {
                    CoreError::Network(_) => self.last_http_status.get(),
                    _ => None,
                };
                return Err(ReadSyncFailure { error, http_status });
            }
        }
        Ok(())
    }

    /// Test hook: deliver any `content` to `sid` as [`Self::send_text`]
    /// does (a test peer's group messages).
    #[cfg(test)]
    pub(crate) async fn send_content_for_test(
        &self,
        sid: &str,
        content: &sp::Content,
        ts: u64,
    ) -> Result<(), CoreError> {
        self.send_to(sid, content, ts, ts, false).await
    }

    /// Encrypt `content` for every device of `sid` and deliver it, handling
    /// 409/410 with one retry. `own` = `sid` is our account: skip this device,
    /// and having no other device is fine.
    async fn send_to(
        &self,
        sid: &str,
        content: &sp::Content,
        ts: u64,
        now_ms: u64,
        own: bool,
    ) -> Result<(), CoreError> {
        let now = systime(now_ms);
        let plaintext = padded_plaintext(content)?;
        let skip = own.then_some(self.device);

        let mut devices = self.known_devices(sid, skip, now).await?;
        if devices.is_empty() {
            self.fetch_bundles(sid, None, skip, now).await?;
            devices = self.known_devices(sid, skip, now).await?;
        }
        for attempt in 0..2 {
            if devices.is_empty() {
                if own {
                    return Ok(());
                }
                return Err(perr("recipient has no devices"));
            }
            let msgs = self.encrypt_all(sid, &devices, &plaintext, now).await?;
            // Write-ahead: the advanced ratchet (and any new session) must be
            // durable in the vault before the ciphertext leaves the device;
            // otherwise a lost commit would make the next session reuse the
            // message key. A failed commit sends nothing.
            self.receiver.commit().await?;
            let resp = self.put(sid, &msgs, ts).await?;
            match resp.status {
                200 | 204 => return Ok(()),
                409 | 410 if attempt == 0 => {
                    self.fix_devices(sid, &resp, skip, now, &KeySource::Authenticated)
                        .await?;
                    devices = self.known_devices(sid, skip, now).await?;
                }
                409 | 410 => {
                    return Err(perr(format!(
                        "device mismatch persists after retry ({})",
                        resp.status
                    )));
                }
                s => {
                    self.last_http_status.set(Some(s));
                    return Err(CoreError::Network(format!("send failed: HTTP {s}")));
                }
            }
        }
        unreachable!("loop returns on both attempts")
    }

    /// Deliver a 1:1 `content` to `dest` (`dest_str`): sealed when the
    /// module's conditions hold (`sealed`: [`Self::sealed_inputs`], read by
    /// the caller before it took the ACI lock; an access key marked stale
    /// since is not used), else identified. `Ok(true)`: it went sealed. On a
    /// 401 of the sealed send the contact's access key is marked stale and
    /// the identified send runs once; any other sealed failure is returned
    /// as is (no identified resend).
    async fn deliver(
        &self,
        dest: &ServiceId,
        dest_str: &str,
        content: &sp::Content,
        ts: u64,
        now_ms: u64,
        sealed: Option<(UnauthAccess, SenderCertificate)>,
    ) -> Result<bool, CoreError> {
        if let Some(unauth) = self.unauth.as_deref()
            && let Some((access, cert)) = sealed
            && !self.stale_access.borrow().contains(dest_str)
        {
            let plaintext = padded_plaintext(content)?;
            // `ts` (the sent timestamp) is the envelope timestamp, as the
            // identified PUT carries it.
            match self
                .send_sealed_to(unauth, dest, &plaintext, &access, &cert, ts, ts)
                .await
            {
                Ok(()) => return Ok(true),
                Err(CoreError::AuthFailed(_)) => {
                    self.stale_access.borrow_mut().insert(dest_str.to_owned());
                }
                Err(e) => return Err(e),
            }
        }
        self.send_to(dest_str, content, ts, now_ms, false)
            .await
            .map(|()| false)
    }

    /// The access key and our sender certificate for a sealed send to
    /// `dest_str`, or `None` (identified send); called before the ACI lock
    /// (the certificate fetch is a network call): its access key is stale in
    /// this session, server time is not fresh, no profile key is known (or
    /// the contact record cannot be read), or the certificate is
    /// unavailable (its error is dropped: identified is today's path).
    async fn sealed_inputs(
        &self,
        dest_str: &str,
        now_ms: u64,
    ) -> Option<(UnauthAccess, SenderCertificate)> {
        if self.stale_access.borrow().contains(dest_str) {
            return None;
        }
        // Never the local clock: no fresh server time, no sealed send.
        self.server_time.fresh_now_ms(now_ms)?;
        let access = {
            // `ContactNames` wipes its profile key on drop.
            let contact = crate::receive::get_contact(self.receiver.store(), dest_str)
                .await
                .ok()
                .flatten()?;
            UnauthAccess::AccessKey(access_key(contact.profile_key.as_ref()?))
        };
        let cert = self.sender_cert(now_ms).await?;
        Some((access, cert))
    }

    /// Our verified sender certificate at server time, or `None` (no fresh
    /// server time, or no certificate: the error is dropped). A failed
    /// fetch starts the [`CERT_BACKOFF_MS`] window, in which no new request
    /// is made and only a stored certificate that still verifies serves.
    /// Shared by 1:1 sealed sends and group sends.
    pub(crate) async fn sender_cert(&self, now_ms: u64) -> Option<SenderCertificate> {
        let server_now = self.server_time.fresh_now_ms(now_ms)?;
        // A recent failed certificate fetch: no new request; only a stored
        // certificate that still verifies serves. (Server time running
        // backwards ends the backoff early.)
        let backing_off = self
            .cert_failed_at
            .get()
            .is_some_and(|at| (at..at.saturating_add(CERT_BACKOFF_MS)).contains(&server_now));
        let identity = self.stores.get_identity_key_pair().await.ok()?;
        let cert = sender_certificate(
            self.receiver.trust_roots(),
            self.receiver.store(),
            &self.chat,
            &self.server_time,
            &At(now_ms),
            self.our_aci,
            self.device,
            identity.identity_key(),
            !backing_off,
        )
        .await;
        match cert {
            // A failed refetch starts the backoff, even when the stored
            // certificate served.
            Ok(o) if o.refetch_failed => {
                self.cert_failed_at.set(Some(server_now));
                Some(o.cert)
            }
            Ok(o) => {
                // Served without a request while backing off: the window
                // stays; otherwise a fetch (or reuse) worked.
                if !backing_off {
                    self.cert_failed_at.set(None);
                }
                Some(o.cert)
            }
            Err(_) => {
                // While backing off nothing was asked: the window stays.
                if !backing_off {
                    self.cert_failed_at.set(Some(server_now));
                }
                None
            }
        }
    }

    /// Sealed sender send (signal-facts §2.6.9): encrypt `content` (a
    /// padded `Content`) for every device of `recipient` with
    /// `sealed_sender_encrypt` under `cert`, then `PUT /v1/messages/{sid}`
    /// on `unauth` with `access`'s header (and no other auth), every
    /// message envelope type 6. Sessions come from the store, missing ones
    /// from [`fetch_prekeys_unauth`] with the same `access` (never the
    /// authenticated fetch). 409/410 as in [`Self::send_to`], one retry.
    /// `envelope_ts` is the PUT's timestamp (the message's sent
    /// timestamp); `now_ms` is the clock for libsignal (a group retry
    /// resends an old message now).
    ///
    /// 401 (of the send or a pre-key fetch) is `CoreError::AuthFailed`;
    /// any other unexpected status is `Network("send failed: HTTP n")`, as
    /// in the identified send (404 included). Errors carry no ids, keys or
    /// bodies. Callers hold the ACI lock; the ratchet is committed before
    /// the ciphertext leaves, as in [`Self::send_to`]. The unauthenticated
    /// socket never sends a `PUT` twice.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn send_sealed_to(
        &self,
        unauth: &dyn Requester,
        recipient: &ServiceId,
        content: &[u8],
        access: &UnauthAccess,
        cert: &SenderCertificate,
        envelope_ts: u64,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        let sid = recipient.service_id_string();
        let now = systime(now_ms);
        // Our own account: never this device (sync transcripts are
        // authenticated anyway).
        let skip = (sid == self.our_name()).then_some(self.device);
        let src = KeySource::Unauthenticated {
            chat: unauth,
            recipient,
            access,
        };

        let mut devices = self.known_devices(&sid, skip, now).await?;
        if devices.is_empty() {
            self.fetch_from(&src, &sid, None, skip, now).await?;
            devices = self.known_devices(&sid, skip, now).await?;
        }
        for attempt in 0..2 {
            if devices.is_empty() {
                return Err(perr("recipient has no devices"));
            }
            let msgs = self.seal_all(&sid, &devices, content, cert, now).await?;
            // Write-ahead, as in `send_to`.
            self.receiver.commit().await?;
            let resp = self
                .put_on(unauth, &sid, &msgs, envelope_ts, Some(access))
                .await?;
            match resp.status {
                200 | 204 => return Ok(()),
                401 => return Err(CoreError::AuthFailed(401)),
                409 | 410 if attempt == 0 => {
                    self.fix_devices(&sid, &resp, skip, now, &src).await?;
                    devices = self.known_devices(&sid, skip, now).await?;
                }
                409 | 410 => {
                    return Err(perr(format!(
                        "device mismatch persists after retry ({})",
                        resp.status
                    )));
                }
                s => {
                    self.last_http_status.set(Some(s));
                    return Err(CoreError::Network(format!("send failed: HTTP {s}")));
                }
            }
        }
        unreachable!("loop returns on both attempts")
    }

    /// Apply a 409/410 answer (`resp`) for `sid`: archive extra and stale
    /// sessions, fetch keys for missing and stale devices from `src`.
    /// `skip` (our own device) is never touched.
    async fn fix_devices(
        &self,
        sid: &str,
        resp: &Response,
        skip: Option<DeviceId>,
        now: SystemTime,
        src: &KeySource<'_>,
    ) -> Result<(), CoreError> {
        let m: Mismatch = serde_json::from_slice::<Mismatch>(&resp.body)
            .unwrap_or_default()
            .validated()?;
        let conn = |d: &u32| skip.is_none_or(|s| u32::from(s) != *d);
        if resp.status == 409 {
            for d in m.extra_devices.iter().filter(|d| conn(d)) {
                self.archive(sid, *d).await?;
            }
            for d in m.missing_devices.iter().filter(|d| conn(d)) {
                self.fetch_from(src, sid, Some(*d), skip, now).await?;
            }
        } else {
            for d in m.stale_devices.iter().filter(|d| conn(d)) {
                self.archive(sid, *d).await?;
                self.fetch_from(src, sid, Some(*d), skip, now).await?;
            }
        }
        Ok(())
    }

    /// Fetch `sid`'s pre-keys (one device or all) from `src` and build
    /// sessions, never for `skip`.
    async fn fetch_from(
        &self,
        src: &KeySource<'_>,
        sid: &str,
        device: Option<u32>,
        skip: Option<DeviceId>,
        now: SystemTime,
    ) -> Result<(), CoreError> {
        match src {
            KeySource::Authenticated => self.fetch_bundles(sid, device, skip, now).await,
            KeySource::Unauthenticated {
                chat,
                recipient,
                access,
            } => {
                let which = device.map_or("*".to_owned(), |d| d.to_string());
                let mut bundles = vec![];
                for b in fetch_prekeys_unauth(*chat, recipient, &which, access).await? {
                    let d = b.device_id().map_err(|_| perr("bad pre-key bundle"))?;
                    if Some(d) != skip {
                        bundles.push(b);
                    }
                }
                self.process_bundles(sid, &bundles, now).await
            }
        }
    }

    /// `sealed_sender_encrypt` of `plaintext` under `cert` for each device;
    /// envelope type 6. Errors are fixed strings (an untrusted identity is
    /// its own error, as in [`Self::encrypt_all`]).
    async fn seal_all(
        &self,
        sid: &str,
        devices: &[DeviceId],
        plaintext: &[u8],
        cert: &SenderCertificate,
        now: SystemTime,
    ) -> Result<Vec<Outgoing>, CoreError> {
        let mut out = vec![];
        let hint = self.content_hint();
        let sender = ProtocolAddress::new(
            cert.sender_uuid()
                .map_err(|_| perr("sealed encrypt failed"))?
                .to_owned(),
            cert.sender_device_id()
                .map_err(|_| perr("sealed encrypt failed"))?,
        );
        let err = |e| match e {
            SignalProtocolError::UntrustedIdentity(_) => identity_changed(),
            _ => perr("sealed encrypt failed"),
        };
        for d in devices {
            let remote = ProtocolAddress::new(sid.to_owned(), *d);
            // libsignal's `sealed_sender_encrypt` with the send's hint (it
            // always uses `Default`).
            let message = message_encrypt(
                plaintext,
                &remote,
                &sender,
                &mut self.stores.clone(),
                &mut self.stores.clone(),
                now,
                &mut SystemRng,
            )
            .await
            .map_err(err)?;
            let usmc = UnidentifiedSenderMessageContent::new(
                message.message_type(),
                cert.clone(),
                message.serialize().to_vec(),
                hint,
                None,
            )
            .map_err(err)?;
            let ct = sealed_sender_encrypt_from_usmc(&remote, &usmc, &self.stores, &mut SystemRng)
                .await
                .map_err(err)?;
            let registration_id = self
                .stores
                .load_session_registration_id(&remote)
                .await
                .map_err(store_err("session registration id"))?;
            out.push(Outgoing {
                ty: ENVELOPE_UNIDENTIFIED_SENDER,
                device: u32::from(*d),
                registration_id,
                content: ct,
            });
        }
        Ok(out)
    }

    async fn known_devices(
        &self,
        sid: &str,
        skip: Option<DeviceId>,
        now: SystemTime,
    ) -> Result<Vec<DeviceId>, CoreError> {
        let all = self
            .stores
            .usable_session_devices(sid, now)
            .await
            .map_err(store_err("session lookup"))?;
        Ok(all.into_iter().filter(|d| Some(*d) != skip).collect())
    }

    async fn archive(&self, sid: &str, device: u32) -> Result<(), CoreError> {
        let addr = ProtocolAddress::new(sid.to_owned(), device_id(device)?);
        self.stores
            .archive_session(&addr)
            .await
            .map_err(store_err("session archive"))
    }

    /// `GET /v2/keys/{sid}/{device|*}` and build sessions from the bundles
    /// (signatures and identity trust are checked by libsignal).
    async fn fetch_bundles(
        &self,
        sid: &str,
        device: Option<u32>,
        skip: Option<DeviceId>,
        now: SystemTime,
    ) -> Result<(), CoreError> {
        let which = device.map_or("*".to_owned(), |d| d.to_string());
        let resp = self
            .chat
            .request("GET", &format!("/v2/keys/{sid}/{which}"), vec![], None)
            .await?;
        match resp.status {
            200 => {}
            // A specific device that no longer exists is simply gone.
            404 if device.is_some() => return Ok(()),
            404 => return Err(perr("recipient not found")),
            s => {
                self.last_http_status.set(Some(s));
                return Err(CoreError::Network(format!(
                    "pre-key fetch failed: HTTP {s}"
                )));
            }
        }
        let bundles = parse_bundles(&resp.body, |d| {
            Ok(!(device.is_some_and(|w| w != d) || skip == Some(device_id(d)?)))
        })?;
        self.process_bundles(sid, &bundles, now).await
    }

    /// Build sessions with `sid`'s devices from `bundles` (from
    /// [`parse_bundles`]; signatures and identity trust are checked by
    /// libsignal). Shared by the authenticated and the unauthenticated
    /// pre-key fetch.
    pub(crate) async fn process_bundles(
        &self,
        sid: &str,
        bundles: &[PreKeyBundle],
        now: SystemTime,
    ) -> Result<(), CoreError> {
        for bundle in bundles {
            let device = bundle
                .device_id()
                .map_err(|e| proto_err("pre-key bundle", e))?;
            let remote = ProtocolAddress::new(sid.to_owned(), device);
            process_prekey_bundle(
                &remote,
                &self.local(),
                &mut self.stores.clone(),
                &mut self.stores.clone(),
                bundle,
                now,
                &mut SystemRng,
            )
            .await
            .map_err(|e| proto_err("pre-key bundle", e))?;
        }
        Ok(())
    }

    async fn encrypt_all(
        &self,
        sid: &str,
        devices: &[DeviceId],
        plaintext: &[u8],
        now: SystemTime,
    ) -> Result<Vec<Outgoing>, CoreError> {
        let mut out = vec![];
        for d in devices {
            let remote = ProtocolAddress::new(sid.to_owned(), *d);
            let ct = message_encrypt(
                plaintext,
                &remote,
                &self.local(),
                &mut self.stores.clone(),
                &mut self.stores.clone(),
                now,
                &mut SystemRng,
            )
            .await
            .map_err(|e| proto_err("encrypt", e))?;
            // Desktop/server envelope types: 1 = ciphertext, 3 = pre-key bundle.
            let ty = match ct.message_type() {
                CiphertextMessageType::Whisper => 1,
                CiphertextMessageType::PreKey => 3,
                t => return Err(perr(format!("unexpected ciphertext type {t:?}"))),
            };
            let registration_id = self
                .stores
                .load_session_registration_id(&remote)
                .await
                .map_err(store_err("session registration id"))?;
            out.push(Outgoing {
                ty,
                device: u32::from(*d),
                registration_id,
                content: ct.serialize().to_vec(),
            });
        }
        Ok(out)
    }

    async fn put(&self, sid: &str, msgs: &[Outgoing], ts: u64) -> Result<Response, CoreError> {
        self.put_on(&self.chat, sid, msgs, ts, None).await
    }

    /// `PUT /v1/messages/{sid}` on `chat`, with `access`'s header when
    /// given (the unauthenticated socket).
    async fn put_on(
        &self,
        chat: &dyn Requester,
        sid: &str,
        msgs: &[Outgoing],
        ts: u64,
        access: Option<&UnauthAccess>,
    ) -> Result<Response, CoreError> {
        let body = serde_json::json!({
            "messages": msgs.iter().map(|m| serde_json::json!({
                "type": m.ty,
                "destinationDeviceId": m.device,
                "destinationRegistrationId": m.registration_id,
                "content": STANDARD.encode(&m.content),
            })).collect::<Vec<_>>(),
            "timestamp": ts,
            "online": self.online.get(),
            "urgent": !self.not_urgent.get(),
        });
        let mut headers = vec!["content-type:application/json".to_owned()];
        if let Some(access) = access {
            // Wiped here; the copy handed to the chat layer is not (see
            // `sealed::unauth`).
            let (name, value) = access.header();
            let header = Zeroizing::new(format!("{name}:{}", value.as_str()));
            headers.push((*header).clone());
        }
        chat.request(
            "PUT",
            &format!("/v1/messages/{sid}"),
            headers,
            Some(body.to_string().into_bytes()),
        )
        .await
    }
}

/// Where the pre-keys of missing devices come from: the authenticated
/// fetch (identified sends), or the unauthenticated fetch with the send's
/// own credential (sealed sends; never the authenticated one).
enum KeySource<'a> {
    Authenticated,
    Unauthenticated {
        chat: &'a dyn Requester,
        recipient: &'a ServiceId,
        access: &'a UnauthAccess,
    },
}

/// Desktop `padSyncMessage`: 1..=512 random bytes.
fn sync_padding() -> Vec<u8> {
    let mut padding = vec![0u8; 1 + (SystemRng.next_u32() & 0x1ff) as usize];
    SystemRng.fill_bytes(&mut padding);
    padding
}

/// The checks of a text send (direct or group): not empty, at most
/// [`MAX_BODY_BYTES`].
pub(crate) fn check_text(text: &str) -> Result<(), CoreError> {
    if text.is_empty() {
        return Err(perr("empty message"));
    }
    if text.len() > MAX_BODY_BYTES {
        return Err(perr("message body too long"));
    }
    Ok(())
}

/// The check of a resend of the stored message `r` of `conv` under the
/// ACI lock, right before anything is built: a record deleted for everyone
/// since (a delete of our own `Failed` message handled while the upload or
/// refresh ran), or one that no longer decodes, is never sent: `nothing to
/// retry`, nothing is sent or stored. A record that is gone: with
/// `gone_sends`, the pending record of a send whose upload ran, removed
/// meanwhile while its timer had not run out, is still sent, without a
/// record, as before; without it (a resend before anything is stored or
/// uploaded, `store_failed`), there is nothing left to resend: `nothing
/// to retry`.
/// A record whose disappearing timer ran out by `server_now` (Signal
/// server time; still stored, or swept: the caller's copy `r` had
/// expired) is never resent either: `nothing to retry`.
/// Reads only.
pub(crate) async fn resend_still_wanted<B: KvBackend + Clone>(
    store: &crate::store::EncryptedStore<B>,
    conv: &str,
    r: &Message,
    gone_sends: bool,
    server_now: Option<u64>,
) -> Result<(), CoreError> {
    match crate::receive::get_message(store, conv, &r.id).await {
        // Gone: the caller's copy tells whether the sweep took it because
        // its timer ran out (never resent) or it went otherwise.
        Ok(None) if gone_sends && !compose::expired(r, server_now) => Ok(()),
        Ok(None) => Err(perr("nothing to retry")),
        Ok(Some(m)) if !m.deleted && m.ts == r.ts && !compose::expired(&m, server_now) => Ok(()),
        Ok(Some(_)) | Err(CoreError::Decode(_)) => Err(perr("nothing to retry")),
        Err(e) => Err(e),
    }
}

fn is_identity_changed(e: &CoreError) -> bool {
    matches!(e, CoreError::Protocol(m) if m == "identity changed")
}

pub(crate) mod action;
pub(crate) mod attachment;
pub(crate) mod call;
pub(crate) mod compose;
pub(crate) mod group;
pub(crate) mod queue;
pub(crate) mod typing;
pub use attachment::OutgoingAttachment;
pub use group::GroupSendOutcome;

#[cfg(test)]
pub(crate) mod tests;
