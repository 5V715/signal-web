// SPDX-License-Identifier: AGPL-3.0-only

//! Attachment sends (spec goals 5, 7, 8; C1): [`Sender::send_attachment`].
//!
//! 1. **Checks**, before anything is encrypted or stored: the conversation
//!    id, the caption length, a non-empty file whose encrypted, padded size
//!    fits [`MAX_UPLOAD_CIPHERTEXT_BYTES`] ([`fits_upload`]; else
//!    [`crate::upload::ERR_TOO_LARGE`]), and for a group the C3 refusals on
//!    its stored state. A refusal stores nothing.
//! 2. **Type and name**: the content type is sniffed from the bytes
//!    ([`crate::sniff`]), never taken from the caller. Images and videos are
//!    sent without a file name (as Desktop does, signal-facts §2.7.7); for
//!    other files the name is cleaned ([`clean_file_name`]). A voice note
//!    ([`OutgoingAttachment::voice`]) must sniff as `audio/mpeg` and comes
//!    with no file name, no caption and no body ranges, and its metadata
//!    must be in bounds ([`voice_in_bounds`]), else
//!    [`ERR_BAD_VOICE`]; it goes as Desktop sends one: flag
//!    `VOICE_MESSAGE`, `audioWaveform` (when not empty) and
//!    `audioDurationSeconds` (signal-facts 10).
//! 3. **Encrypt** with a fresh 64-byte key and IV from the CSPRNG.
//! 4. **Upload form** over the authenticated chat, then the **upload**
//!    ([`Uploader`]), both with no lock held (never under the commit gate
//!    or the ACI lock). `cancel` is polled by the upload and checked again
//!    after it; a cancel after that check is ignored (the send completes).
//! 5. **Pointer**: `cdnNumber`/`cdnKey` from the form, key, digest,
//!    plaintext size, content type, file name, width/height (images and
//!    videos only), `uploadTimestamp` = Signal server time (omitted when
//!    no fresh server time is known: never the browser clock). The stored
//!    [`AttachmentRef`] is made from that pointer by the receive path's
//!    conversion, so a sent attachment renders and opens like a received
//!    one. The caption is the `DataMessage.body`.
//! 6. **Send** through the existing paths: 1:1 [`Sender::send_direct`]
//!    (sealed with the contact's access key when its profile key is known,
//!    else identified), groups [`Sender::send_group_message`] (C3, refresh,
//!    sender key, multi-recipient, per-member fallback, always sealed). The
//!    sync transcript carries the same `DataMessage`, so the same pointer.
//!
//! **Pending record** (C1): after the checks and before the encryption,
//! the message is stored `Failed` with a placeholder attachment (type,
//! size, name, no key, no CDN locator: it opens as unavailable) and
//! committed; a failed commit stops the send before any upload. Its UI
//! events are held back. So a lock, reload or crash during the upload
//! leaves the message "Not sent" (the bytes are gone then). The send
//! replaces that record (same id and timestamp), and the UI hears of the
//! message once, in its final state. If that replace fails after the
//! delivery, the held placeholder events are dropped: a record that
//! vanished during the upload (removed while its timer had not run out; a
//! record the expiry sweep removed is never sent, and its held view is
//! never shown) means delivered with no record ([`AttachmentSend::stored`] false); any other
//! failure is reported as [`ERR_SENT_NOT_SAVED`], and the vault may keep
//! the `Failed` record of the delivered message. A failure or cancel
//! before the send (form, upload, cancel, or the client's lock: see
//! [`crate::client::Client::send_attachment`]), and a send refused before
//! it stored anything (an identity change, a group refusal that came with
//! the refresh), leaves the pending record and returns the error with its
//! events; nothing is sent. A second retry of a message while one runs is
//! refused with `retry in progress` before any upload. A failed send
//! stores it `Failed` as the text paths do. No plaintext is ever stored
//! here (C1): the caller keeps its own copy after a successful send
//! ([`AttachmentSend::uploaded`]).
//!
//! **Retry** (`retry_of`): a stored outgoing message of ours in that
//! conversation. A group message whose pointer was uploaded goes through
//! [`Sender::retry_group`] to the members that did not get it (the stored
//! pointer, no upload; the bytes are not used). Otherwise the message must
//! be `Failed` (1:1, or a group upload that failed): the bytes are
//! encrypted and uploaded again with a fresh key, and the send reuses the
//! message's id and timestamp and replaces its record. Anything else is
//! `nothing to retry`. A retry of a voice note (its stored attachment
//! flagged `VOICE_MESSAGE`) resends the stored waveform and duration, and
//! is checked as a voice note; the caller's [`OutgoingAttachment::voice`]
//! is not used then.
//!
//! **Started** ([`UploadCtx::started`]): called exactly once with the
//! stored message's id, with no lock held, once the send has passed its
//! checks: for a new message and for a retry that uploads, after the
//! pending record is committed and before the upload form is requested
//! (so before the first upload byte); for a group retry of a stored
//! pointer, after the stored C3 check and the check that someone is left
//! to resend to, before [`Sender::retry_group`]. Never for a send refused
//! before that (a bad conversation id, a long caption, too large, empty,
//! C3 on the stored state, `retry in progress`, `nothing to retry`, a
//! failed commit of the pending record).

use super::compose::Compose;
use super::{MAX_BODY_BYTES, Requester, SendFailure, SendOutcome, Sender, perr};
use crate::CoreError;
use crate::attachment::{MAX_UPLOAD_CIPHERTEXT_BYTES, encrypt_attachment, fits_upload};
use crate::client::{ERR_BAD_VOICE, MAX_VOICE_MS};
use crate::expiry;
use crate::model::{
    AttachmentRef, AudioMeta, Event, Integrity, MAX_WAVEFORM, Message, MessageStatus,
    VOICE_MESSAGE_FLAG,
};
use crate::provision::{SystemRng, proto as sp};
use crate::receive::APPLICATION_OCTET_STREAM;
use crate::sniff::{is_visual_media, sniff};
use crate::store::KvBackend;
use crate::upload::{self, UploadForm};
use async_trait::async_trait;
use libsignal_core::ServiceId;
use rand_core09::RngCore;
use std::cell::RefCell;
use std::collections::HashSet;
use zeroize::{Zeroize, Zeroizing};

/// Longest file name sent (bytes, UTF-8).
pub const MAX_FILE_NAME_BYTES: usize = 255;
/// Longest extension kept when a long file name is shortened (bytes, with
/// the dot).
const MAX_KEPT_EXTENSION_BYTES: usize = 16;

/// A file to send. `Debug` shows only sizes and whether a name and voice
/// metadata are set; the bytes are wiped on drop, the name too.
pub struct OutgoingAttachment {
    pub bytes: Zeroizing<Vec<u8>>,
    /// The caller's file name (cleaned, or dropped for images and videos).
    pub file_name: Option<String>,
    /// Pixel size (images and videos; 0: unknown).
    pub width: u32,
    pub height: u32,
    /// A voice note (Desktop's format, see the module docs) with this
    /// waveform and duration; `None`: an ordinary file. Not used by a
    /// retry (the stored record decides).
    pub voice: Option<AudioMeta>,
}

impl Drop for OutgoingAttachment {
    fn drop(&mut self) {
        if let Some(n) = self.file_name.as_mut() {
            n.zeroize();
        }
    }
}

impl std::fmt::Debug for OutgoingAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutgoingAttachment")
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .field(
                "file_name",
                &if self.file_name.is_some() {
                    "<redacted>"
                } else {
                    "None"
                },
            )
            .field("width", &self.width)
            .field("height", &self.height)
            .field("voice", &self.voice.is_some())
            .finish()
    }
}

/// Uploads an encrypted blob to the slot a form names ([`upload::upload`]
/// in production; a fake CDN in tests). Called with no lock held.
#[async_trait(?Send)]
pub(crate) trait Uploader {
    async fn upload(
        &self,
        form: &UploadForm,
        ciphertext: &[u8],
        progress: &dyn Fn(u64),
        cancel: &dyn Fn() -> bool,
    ) -> Result<(), CoreError>;
}

/// The upload side of one [`Sender::send_attachment`]: the uploader,
/// progress (blob bytes sent, see [`upload::upload`]), cancel (polled
/// during the upload and once after it, never during the send), the
/// local clock
/// (the send's timestamp after the upload; server time is derived from
/// it, never taken as such), and `started` (see the module docs).
pub(crate) struct UploadCtx<'a> {
    pub(crate) uploader: &'a dyn Uploader,
    pub(crate) progress: &'a dyn Fn(u64),
    pub(crate) cancel: &'a dyn Fn() -> bool,
    pub(crate) now_ms: &'a dyn Fn() -> u64,
    /// Called once with the stored message's id when the send begins
    /// (module docs, "Started"); no lock is held then.
    pub(crate) started: &'a dyn Fn(&str),
}

/// A delivered [`Sender::send_attachment`].
#[derive(Debug)]
pub(crate) struct AttachmentSend {
    pub(crate) outcome: SendOutcome,
    /// The caller's bytes were uploaded and sent as attachment 0 of
    /// `outcome.message` (false for a group retry of a stored pointer):
    /// only then may they be kept as its own copy.
    pub(crate) uploaded: bool,
    /// The message is stored: false when it was delivered but its pending
    /// record had vanished meanwhile (removed while its timer had not run
    /// out), so there is nothing to show or keep.
    pub(crate) stored: bool,
}

/// `persist_error` of a delivered attachment send whose pending `Failed`
/// record could not be replaced (fixed text; the vault may keep that
/// `Failed` record for the delivered message).
pub(crate) const ERR_SENT_NOT_SAVED: &str = "the sent message could not be saved";

/// The file name sent for a file of `content_type`: none for images and
/// videos; otherwise the last path component (after `/` or `\`), without
/// control and bidirectional formatting characters, trimmed, at most
/// [`MAX_FILE_NAME_BYTES`] (a long name keeps a short extension). Empty,
/// `.` and `..` give none.
pub fn clean_file_name(name: Option<&str>, content_type: &str) -> Option<String> {
    if is_visual_media(content_type) {
        return None;
    }
    let name = name?;
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let bidi = |c: char| matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    let cleaned: String = last
        .chars()
        .filter(|c| !c.is_control() && !bidi(*c))
        .collect();
    let cleaned = cleaned.trim();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return None;
    }
    if cleaned.len() <= MAX_FILE_NAME_BYTES {
        return Some(cleaned.to_owned());
    }
    let ext = cleaned
        .rfind('.')
        .filter(|&i| i > 0 && cleaned.len() - i <= MAX_KEPT_EXTENSION_BYTES)
        .map_or("", |i| &cleaned[i..]);
    let mut cut = MAX_FILE_NAME_BYTES - ext.len();
    while !cleaned.is_char_boundary(cut) {
        cut -= 1;
    }
    Some(format!("{}{ext}", &cleaned[..cut]))
}

/// The pointers of `refs` that have a CDN locator (a placeholder of a
/// failed upload has none and is never sent).
pub(super) fn pointers(refs: &[AttachmentRef]) -> Vec<sp::AttachmentPointer> {
    refs.iter()
        .filter(|r| !r.is_unavailable())
        .map(pointer_of)
        .collect()
}

/// `r` as an `AttachmentPointer` (the inverse of the receive path's
/// conversion; zero and empty values are left out).
pub(crate) fn pointer_of(r: &AttachmentRef) -> sp::AttachmentPointer {
    use sp::attachment_pointer::AttachmentIdentifier as Id;
    let nonzero = |n: u32| (n > 0).then_some(n);
    sp::AttachmentPointer {
        attachment_identifier: match (&r.cdn_key, r.cdn_id) {
            (Some(k), _) => Some(Id::CdnKey(k.clone())),
            (None, Some(id)) => Some(Id::CdnId(id)),
            (None, None) => None,
        },
        cdn_number: Some(r.cdn_number),
        content_type: Some(r.content_type.clone()),
        key: Some(r.key.to_vec()),
        size: Some(r.size),
        digest: match &r.integrity {
            Integrity::EncryptedDigest(d) => Some(d.clone()),
            Integrity::PlaintextHash(_) => None,
        },
        file_name: r.file_name.clone(),
        width: nonzero(r.width),
        height: nonzero(r.height),
        caption: r.caption.clone(),
        blur_hash: r.blur_hash.clone(),
        upload_timestamp: (r.upload_ts > 0).then_some(r.upload_ts),
        flags: nonzero(r.flags),
        audio_waveform: audio_waveform(r.audio.as_ref()),
        audio_duration_seconds: audio_duration_seconds(r.audio.as_ref()),
        ..Default::default()
    }
}

/// Whether a voice note's metadata may be sent: at most [`MAX_WAVEFORM`]
/// waveform bytes and a duration of 1 ms ..= [`MAX_VOICE_MS`] (what
/// [`crate::client::parse_voice`] lets through; checked again here for the
/// Rust callers of the send).
fn voice_in_bounds(a: &AudioMeta) -> bool {
    a.waveform.len() <= MAX_WAVEFORM
        && a.duration_ms
            .is_some_and(|d| (1..=MAX_VOICE_MS).contains(&d))
}

/// `AttachmentPointer.audioWaveform` of `audio`: left out when empty.
fn audio_waveform(audio: Option<&AudioMeta>) -> Option<Vec<u8>> {
    audio
        .filter(|a| !a.waveform.is_empty())
        .map(|a| a.waveform.clone())
}

/// `AttachmentPointer.audioDurationSeconds` of `audio`.
fn audio_duration_seconds(audio: Option<&AudioMeta>) -> Option<f32> {
    audio
        .and_then(|a| a.duration_ms)
        .map(|ms| ms as f32 / 1000.0)
}

/// Wipe the key, digest and CDN key of a pointer.
pub(crate) fn wipe_pointer(p: &mut sp::AttachmentPointer) {
    if let Some(k) = p.key.as_mut() {
        k.zeroize();
    }
    if let Some(d) = p.digest.as_mut() {
        d.zeroize();
    }
    if let Some(sp::attachment_pointer::AttachmentIdentifier::CdnKey(k)) =
        p.attachment_identifier.as_mut()
    {
        k.zeroize();
    }
}

/// `conv_id` as the send paths store it: a group id as given, a contact's
/// service id in its canonical form (`bad conversation id` if it is none).
pub(crate) fn normalized_conv(conv_id: &str) -> Result<String, CoreError> {
    if conv_id.starts_with("g:") {
        return Ok(conv_id.to_owned());
    }
    ServiceId::parse_from_service_id_string(conv_id)
        .map(|s| s.service_id_string())
        .ok_or_else(|| perr("bad conversation id"))
}

/// A message id (of a conversation) with a retry in progress; removed
/// from the set when dropped. Held by an attachment retry, by
/// [`crate::client::Client::retry_group_send`] and by
/// [`crate::client::Client::remove_failed_message`] (so none of them
/// overlaps another on one message).
pub(crate) struct RetryGuard<'a> {
    set: &'a RefCell<HashSet<String>>,
    key: String,
}

impl<'a> RetryGuard<'a> {
    /// `None` when a retry of `id` in `conv` is already running.
    fn take(set: &'a RefCell<HashSet<String>>, conv: &str, id: &str) -> Option<Self> {
        let key = format!("{conv}\u{0}{id}");
        let fresh = set.borrow_mut().insert(key.clone());
        // Built only when inserted: a dropped guard removes its key.
        fresh.then(|| Self { set, key })
    }
}

impl Drop for RetryGuard<'_> {
    fn drop(&mut self) {
        self.set.borrow_mut().remove(&self.key);
    }
}

/// What a failed attachment message shows: type, size, name, pixel size,
/// the voice note flag and its audio metadata (so it already shows the
/// player, and a retry resends them); no CDN locator (it opens as
/// unavailable, never downloads) and no key.
fn placeholder(meta: &Meta) -> AttachmentRef {
    AttachmentRef {
        cdn_number: 0,
        cdn_id: None,
        cdn_key: None,
        key: [0; 64],
        integrity: Integrity::EncryptedDigest(vec![]),
        size: meta.size,
        content_type: meta.content_type.to_owned(),
        file_name: meta.file_name.clone(),
        width: meta.width,
        height: meta.height,
        blur_hash: None,
        caption: None,
        upload_ts: 0,
        flags: meta.flags,
        audio: meta.audio.clone(),
    }
}

/// Whether `events` carry a message event of message `id`.
fn has_message_event(events: &[Event], id: &str) -> bool {
    events.iter().any(|e| {
        matches!(e, Event::MessageAdded { message } | Event::MessageUpdated { message }
            if message.id == id)
    })
}

/// The UI events of a send that replaced its pending `Failed` record `id`
/// (whose events, `pending`, were held back): `pending` with its message
/// event (`MessageAdded` for a new message, `MessageUpdated` for a retry)
/// carrying the message as the send stored it, then the send's other
/// events. The UI hears of the message once, in its final state. If the
/// send stored nothing: with `keep_pending` (the send failed; the
/// `Failed` record is durable) `pending` as it was, else (delivered, the
/// record not replaced) `pending` without its message event, so the UI
/// never shows a "Not sent" for a delivered message.
fn merge_events(pending: Vec<Event>, sent: Vec<Event>, id: &str, keep_pending: bool) -> Vec<Event> {
    let is_ours = |m: &crate::model::MessageView| m.id == id;
    let mut last = None;
    let mut rest = Vec::with_capacity(sent.len());
    for e in sent {
        match e {
            Event::MessageAdded { message } | Event::MessageUpdated { message }
                if is_ours(&message) =>
            {
                last = Some(message);
            }
            other => rest.push(other),
        }
    }
    let drop_pending = last.is_none() && !keep_pending;
    let mut out: Vec<Event> = pending
        .into_iter()
        .filter(|e| {
            !(drop_pending
                && matches!(e, Event::MessageAdded { message } | Event::MessageUpdated { message }
                    if is_ours(message)))
        })
        .map(|e| match (e, &last) {
            (Event::MessageAdded { message }, Some(m)) if is_ours(&message) => {
                Event::MessageAdded { message: m.clone() }
            }
            (Event::MessageUpdated { message }, Some(m)) if is_ours(&message) => {
                Event::MessageUpdated { message: m.clone() }
            }
            (e, _) => e,
        })
        .collect();
    out.extend(rest);
    out
}

/// The checked, sniffed facts of the file being sent.
struct Meta {
    size: u32,
    content_type: &'static str,
    file_name: Option<String>,
    width: u32,
    height: u32,
    /// `VOICE_MESSAGE` for a voice note, else 0.
    flags: u32,
    /// A voice note's waveform and duration.
    audio: Option<AudioMeta>,
}

impl<B: KvBackend + Clone, R: Requester> Sender<B, R> {
    /// The retry guard of message `id` of `conv_id` (keyed by the
    /// conversation id as the send paths spell it; an id that does not
    /// normalize is used as given); `None` while it is held.
    pub(crate) fn retry_guard(&self, conv_id: &str, id: &str) -> Option<RetryGuard<'_>> {
        let conv = normalized_conv(conv_id).unwrap_or_else(|_| conv_id.to_owned());
        RetryGuard::take(&self.retries_in_progress, &conv, id)
    }

    /// Send `att` to `conv_id` (a contact's service id, or a group `g:…`)
    /// with `caption` as the message text: see the module docs.
    pub(crate) async fn send_attachment(
        &self,
        conv_id: &str,
        att: &OutgoingAttachment,
        caption: Option<&str>,
        compose: &Compose,
        retry_of: Option<&str>,
        up: &UploadCtx<'_>,
    ) -> Result<AttachmentSend, SendFailure> {
        let conv = normalized_conv(conv_id)?;
        // One retry of a message at a time (in memory, this session),
        // keyed by the conversation id as the send path spells it.
        let _retrying = match retry_of {
            Some(id) => Some(
                RetryGuard::take(&self.retries_in_progress, &conv, id)
                    .ok_or_else(|| perr("retry in progress"))?,
            ),
            None => None,
        };
        self.send_attachment_unguarded(&conv, att, caption, compose, retry_of, up)
            .await
    }

    async fn send_attachment_unguarded(
        &self,
        conv_id: &str,
        att: &OutgoingAttachment,
        caption: Option<&str>,
        compose: &Compose,
        retry_of: Option<&str>,
        up: &UploadCtx<'_>,
    ) -> Result<AttachmentSend, SendFailure> {
        // A voice note takes no caption, not even an empty one.
        let has_caption = caption.is_some();
        let caption = caption.unwrap_or_default();
        if caption.len() > MAX_BODY_BYTES {
            return Err(perr("message body too long").into());
        }
        let is_group = conv_id.starts_with("g:");
        let conv = normalized_conv(conv_id)?;
        let retry = match retry_of {
            Some(id) => Some(self.own_outgoing(&conv, id).await?),
            None => None,
        };
        if is_group
            && let Some(r) = &retry
            && r.attachments.iter().any(|a| !a.is_unavailable())
        {
            // Uploaded before: resend the stored pointer to whoever did
            // not get it (no upload; `nothing to retry` when nobody is
            // left). Checked here too (as `retry_group` does) so that a
            // refusal comes before `started`.
            if r.not_delivered.is_empty() {
                return Err(perr("nothing to retry").into());
            }
            // C3 on the stored state now, so that a refusal comes before
            // `started`; `retry_group` checks it again after its refresh.
            self.group_precheck(&conv).await?;
            (up.started)(&r.id);
            let g = self.retry_group(&conv, &r.id, (up.now_ms)()).await?;
            return Ok(AttachmentSend {
                outcome: g.into(),
                uploaded: false,
                stored: true,
            });
        }
        // Only a failed attachment message is sent again this way.
        if retry
            .as_ref()
            .is_some_and(|r| r.status != MessageStatus::Failed || r.attachments.len() != 1)
        {
            return Err(perr("nothing to retry").into());
        }
        let size = u32::try_from(att.bytes.len())
            .ok()
            .filter(|&n| fits_upload(n))
            .ok_or_else(upload::too_large)?;
        if size == 0 {
            return Err(perr("empty attachment").into());
        }
        if is_group {
            self.group_precheck(&conv).await?;
        }
        let content_type = sniff(&att.bytes).unwrap_or(APPLICATION_OCTET_STREAM);
        let visual = is_visual_media(content_type);
        // A voice note (with its metadata): the caller's, or for a retry
        // the stored one's (its ranges are the stored ones then).
        let voice: Option<Option<AudioMeta>> = match &retry {
            Some(r) => {
                let a = &r.attachments[0];
                (a.flags & VOICE_MESSAGE_FLAG != 0).then(|| a.audio.clone())
            }
            None => att.voice.clone().map(Some),
        };
        let ranges = match &retry {
            Some(r) => &r.ranges,
            None => &compose.ranges,
        };
        if let Some(meta) = &voice
            && (!meta.as_ref().is_some_and(voice_in_bounds)
                || content_type != "audio/mpeg"
                || att.file_name.is_some()
                || has_caption
                || !ranges.is_empty())
        {
            return Err(perr(ERR_BAD_VOICE).into());
        }
        let meta = Meta {
            size,
            content_type,
            file_name: clean_file_name(att.file_name.as_deref(), content_type),
            width: if visual { att.width } else { 0 },
            height: if visual { att.height } else { 0 },
            flags: if voice.is_some() {
                VOICE_MESSAGE_FLAG
            } else {
                0
            },
            audio: voice.flatten(),
        };

        // C1: the message is "Not sent" in the vault before a byte goes
        // out, so that a lock, reload or crash during the upload leaves it
        // that way (the bytes are gone then). The send replaces it.
        // A retry sends the stored quote and ranges again.
        let compose = match &retry {
            Some(r) => Compose::of(r),
            None => compose.clone(),
        };
        let (pending, pending_events) = self
            .store_failed(
                &conv,
                caption,
                &meta,
                &compose,
                retry.as_ref(),
                (up.now_ms)(),
            )
            .await?;
        // Sent as stored (the quote settled against its original).
        let compose = Compose::of(&pending);
        if let Err(e) = self.receiver.commit().await {
            // Not durable: nothing is uploaded (the caller commits again).
            return Err(SendFailure::recorded(e, Ok(pending_events)));
        }
        // Durable and no lock held: the caller learns the message's id
        // before the first upload byte.
        (up.started)(&pending.id);

        let uploaded = self.encrypt_and_upload(&att.bytes, up).await;
        let (key, digest, mut form) = match uploaded {
            Ok(u) => u,
            Err(e) => return Err(SendFailure::recorded(e, Ok(pending_events))),
        };
        let now_ms = (up.now_ms)();
        let mut pointer = sp::AttachmentPointer {
            attachment_identifier: Some(sp::attachment_pointer::AttachmentIdentifier::CdnKey(
                std::mem::take(&mut form.key),
            )),
            cdn_number: Some(form.cdn),
            content_type: Some(content_type.to_owned()),
            key: Some(key.to_vec()),
            size: Some(size),
            digest: Some(digest.to_vec()),
            file_name: meta.file_name.clone(),
            width: (meta.width > 0).then_some(meta.width),
            height: (meta.height > 0).then_some(meta.height),
            // Signal server time only; unknown: left out.
            upload_timestamp: self.server_time.fresh_now_ms(now_ms),
            flags: (meta.flags > 0).then_some(meta.flags),
            audio_waveform: audio_waveform(meta.audio.as_ref()),
            audio_duration_seconds: audio_duration_seconds(meta.audio.as_ref()),
            ..Default::default()
        };
        drop(form);
        // The stored reference comes from the pointer exactly as a
        // received one would.
        let stored = crate::receive::attachment_ref(&pointer);
        wipe_pointer(&mut pointer);
        let stored = stored.ok_or_else(|| perr("attachment pointer rejected"))?;
        // Sent as a resend of the pending record: same id and timestamp,
        // replacing it.
        let sent = if is_group {
            self.send_group_message(
                &conv,
                caption,
                vec![stored],
                &compose,
                now_ms,
                Some(&pending),
            )
            .await
            .map(Into::into)
        } else {
            self.send_direct(
                &conv,
                caption,
                vec![stored],
                &compose,
                now_ms,
                Some(&pending),
            )
            .await
        };
        match sent {
            Ok(mut outcome) => {
                let mut stored = true;
                if outcome.persist_error.is_some()
                    && !has_message_event(&outcome.events, &pending.id)
                {
                    // Delivered, but the pending record was not replaced:
                    // gone (removed meanwhile, its timer not run out: an
                    // expired one is never sent) means delivered with no
                    // record; otherwise the vault keeps
                    // the `Failed` record and the caller hears "not saved".
                    let left =
                        crate::receive::get_message(self.receiver.store(), &conv, &pending.id)
                            .await;
                    if matches!(left, Ok(None)) {
                        outcome.persist_error = None;
                        stored = false;
                    } else {
                        outcome.persist_error = Some(ERR_SENT_NOT_SAVED.into());
                    }
                }
                outcome.events = merge_events(pending_events, outcome.events, &pending.id, false);
                Ok(AttachmentSend {
                    outcome,
                    uploaded: true,
                    stored,
                })
            }
            Err(mut f) if f.recorded => {
                f.events = merge_events(pending_events, f.events, &pending.id, true);
                Err(f)
            }
            // Refused or failed before anything was stored (an identity
            // change, a group refusal that came with the refresh): the
            // pending record stays `Failed` with the placeholder (no key,
            // no locator), so the user can retry with the same file. One
            // deleted for everyone meanwhile was not sent: its pending
            // view (the caption) is not shown again. Nor is one the expiry
            // sweep removed (gone, its timer ran out by server time): no
            // record is left that could ever clear that view.
            Err(f) => {
                let left =
                    crate::receive::get_message(self.receiver.store(), &conv, &pending.id).await;
                let swept = || {
                    super::compose::expired(&pending, self.server_time.fresh_now_ms((up.now_ms)()))
                };
                let events = match left {
                    Ok(Some(m)) if m.deleted => vec![],
                    Ok(None) if swept() => vec![],
                    _ => pending_events,
                };
                Err(SendFailure::recorded(f.error, Ok(events)))
            }
        }
    }

    /// The stored outgoing message `id` of ours in `conv`, or `nothing to
    /// retry`.
    async fn own_outgoing(&self, conv: &str, id: &str) -> Result<Message, CoreError> {
        crate::receive::get_message(self.receiver.store(), conv, id)
            .await?
            .filter(|m| m.outgoing && m.sender == self.our_name())
            .ok_or_else(|| perr("nothing to retry"))
    }

    /// Steps 3-4 of the module docs: a fresh key and IV, encryption, the
    /// upload form, the upload, and the cancel check after it. The key,
    /// digest and form. No lock is held.
    async fn encrypt_and_upload(
        &self,
        plaintext: &[u8],
        up: &UploadCtx<'_>,
    ) -> Result<(Zeroizing<[u8; 64]>, [u8; 32], UploadForm), CoreError> {
        let mut key = Zeroizing::new([0u8; 64]);
        let mut iv = [0u8; 16];
        SystemRng.fill_bytes(&mut key[..]);
        SystemRng.fill_bytes(&mut iv);
        // Fails only over the size cap, which was checked before.
        let enc = encrypt_attachment(plaintext, &key, iv).map_err(|_| upload::too_large())?;
        iv.zeroize();
        if (up.cancel)() {
            return Err(upload::cancelled());
        }
        let len = enc.ciphertext.len() as u64;
        debug_assert!(len <= MAX_UPLOAD_CIPHERTEXT_BYTES);
        let form = upload::request_form(&self.chat, len).await?;
        up.uploader
            .upload(&form, &enc.ciphertext, up.progress, up.cancel)
            .await?;
        // A cancel after the last byte still wins: nothing is sent. This
        // is the last look: from here on the send completes and a cancel
        // is ignored (documented for the UI).
        if (up.cancel)() {
            return Err(upload::cancelled());
        }
        Ok((key, enc.digest, form))
    }

    /// Store the attachment message to `conv` as `Failed` with the
    /// placeholder and `compose`'s quote and ranges (nothing sent yet):
    /// new, or replacing `retry` (same id and timestamp). Takes the ACI
    /// lock. The message as stored (its quote settled) and its events; the
    /// caller commits.
    async fn store_failed(
        &self,
        conv: &str,
        caption: &str,
        meta: &Meta,
        compose: &Compose,
        retry: Option<&Message>,
        now_ms: u64,
    ) -> Result<(Message, Vec<Event>), CoreError> {
        let is_group = conv.starts_with("g:");
        let timer = if is_group {
            self.group_timer(conv).await?
        } else {
            self.receiver.expire_timer(conv).await?.0
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err());
        }
        // Deleted for everyone, gone (its timer ran out) or unreadable since
        // it was read: `nothing to retry`, as the other resend paths say
        // under this lock; nothing is stored or uploaded.
        if let Some(r) = retry {
            let server_now = self.server_time.fresh_now_ms(now_ms);
            super::resend_still_wanted(self.receiver.store(), conv, r, false, server_now).await?;
        }
        let ts = match retry {
            Some(r) => r.ts,
            None => {
                let ts = now_ms.max(self.last_ts.get() + 1);
                self.last_ts.set(ts);
                ts
            }
        };
        let mut message = Message {
            id: format!("{}.{ts}", self.our_name()),
            conv_id: conv.to_owned(),
            sender: self.our_name(),
            ts,
            body: caption.to_owned(),
            outgoing: true,
            status: MessageStatus::Failed,
            received_ts: ts,
            attachments: vec![placeholder(meta)],
            expires_in_ms: timer.map(|t| u64::from(t) * 1000),
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: compose.quote.clone(),
            ranges: compose.ranges.clone(),
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            // Not sent yet: nobody has it.
            delivered_some: Some(false),
            call: None,
            edit_failed: None,
        };
        if let Some(at) = self.server_time.fresh_now_ms(now_ms) {
            expiry::start_timer(&mut message, at);
        }
        if retry.is_some() {
            self.receiver.replace_outgoing(message).await
        } else {
            let events = if is_group {
                self.receiver
                    .persist_outgoing_group(message.clone())
                    .await?
            } else {
                self.receiver.persist_outgoing(message.clone()).await?
            };
            // The record as stored (its quote settled), from the batch.
            let stored = crate::receive::get_message(self.receiver.store(), conv, &message.id)
                .await?
                .unwrap_or(message);
            Ok((stored, events))
        }
    }
}
