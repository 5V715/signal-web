// SPDX-License-Identifier: AGPL-3.0-only

//! Persisted conversation/message model and the events handed to the UI.
//!
//! [`Conversation`] is stored (postcard, inside the encrypted store) and
//! serialized to JSON for the UI as is; it carries no key material.
//! [`Message`] and [`AttachmentRef`] hold attachment keys, digests and CDN
//! locations and do not implement `Serialize` at all: the only way to encode
//! them is [`encode_message`] (postcard bytes for the store, through a
//! private mirror type), so no serializer (JSON, serde-wasm-bindgen, CBOR,
//! ...) can be handed one by mistake: such code does not compile. The UI
//! gets a [`MessageView`].
//!
//! # Record versions
//!
//! Every structured record written from M2a on starts with a version tag:
//! [`MessageRecord`] / [`ConversationRecord`] `V1` is postcard discriminant 1
//! (the byte `0x01`). M1 wrote the bare structs, whose first byte is the
//! length varint of the id; M1 ids are service ids (36+ bytes), `g:<hex>` or
//! `<service id>.<ts>`, so that byte is always >= 36. The rule
//! (`record_layout`): first byte in `1..=31` is a version tag and the
//! record is decoded strictly as that version (unknown tags are an error,
//! never an M1 fallback); any other first byte means an M1 record. Trailing
//! bytes are an error in both layouts.

use crate::CoreError;
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;
use zeroize::Zeroize;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConversationKind {
    Direct,
    Group,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Conversation {
    /// Direct: the peer's ACI service id string. Group (M1): `g:` + hex of
    /// SHA-256(master key).
    pub id: String,
    pub kind: ConversationKind,
    pub title: String,
    /// Sent timestamp (ms) of the newest message.
    pub last_ts: u64,
    pub unread: u32,
    /// Keep this conversation's media automatically (M2a; M1 records: false).
    pub auto_keep: bool,
}

/// Delivery state. Incoming: `Received` -> `Read`. Outgoing: `Sent` ->
/// `Delivered` -> `Read`; an outgoing send that could not be delivered is
/// `Failed`. Never moves backwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MessageStatus {
    Received,
    Sent,
    Delivered,
    Read,
    Failed,
}

impl MessageStatus {
    fn rank(self) -> u8 {
        match self {
            Self::Received | Self::Sent | Self::Failed => 0,
            Self::Delivered => 1,
            Self::Read => 2,
        }
    }

    /// Whether moving to `next` is an upgrade.
    pub fn is_upgrade(self, next: Self) -> bool {
        next.rank() > self.rank()
    }
}

/// The 64-byte attachment key as postcard bytes.
mod key64 {
    use serde::{Deserializer, Serializer, de};
    use std::fmt;

    pub fn serialize<S: Serializer>(key: &&[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&key[..])
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        struct V;
        impl de::Visitor<'_> for V {
            type Value = [u8; 64];
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("64 key bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<[u8; 64], E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"64 bytes"))
            }
        }
        d.deserialize_bytes(V)
    }
}

/// At most this many attachment pointers are kept per message and listed in
/// a [`MessageView`]. On receive the cap is applied before validation: only
/// the first 32 pointers are looked at, the rest are ignored, and invalid
/// ones among those 32 are dropped without being replaced by later ones.
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 32;

/// A received attachment pointer: where the encrypted blob lives on the CDN
/// and how to decrypt and verify it, plus the preview metadata the UI shows.
/// Persisted only; the UI sees an [`AttachmentView`].
///
/// No `Serialize` on purpose: only [`encode_message`] can encode it (see the
/// module docs), so key material cannot reach JSON or any other format.
///
/// The key is zeroized when this value is dropped. That does not cover
/// copies made elsewhere: clones (each zeroizes its own copy on drop),
/// moves and `Vec` reallocations (the old buffer is freed, not wiped), or
/// the postcard input it was decoded from. `PartialEq` compares the key in
/// variable time; it exists for tests, never compare keys with it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct AttachmentRef {
    pub cdn_number: u32,
    /// CDN 0 locator (legacy numeric id).
    pub cdn_id: Option<u64>,
    /// CDN 2/3 locator.
    pub cdn_key: Option<String>,
    /// AES-256 key ‖ HMAC-SHA256 key. Zeroized on drop.
    #[serde(deserialize_with = "key64::deserialize")]
    pub key: [u8; 64],
    /// SHA-256 of the encrypted blob.
    pub digest: Vec<u8>,
    /// Plaintext size (bytes).
    pub size: u32,
    pub content_type: String,
    pub file_name: Option<String>,
    pub width: u32,
    pub height: u32,
    pub blur_hash: Option<String>,
    pub caption: Option<String>,
    /// Upload time (ms) reported by the sender.
    pub upload_ts: u64,
    /// `AttachmentPointer.flags`.
    pub flags: u32,
}

impl Drop for AttachmentRef {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentRef")
            .field("cdn_number", &self.cdn_number)
            .field("cdn_id", &"<redacted>")
            .field("cdn_key", &"<redacted>")
            .field("key", &"<redacted>")
            .field("digest", &"<redacted>")
            .field("size", &self.size)
            .field("content_type", &self.content_type)
            .field("file_name", &self.file_name)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("blur_hash", &self.blur_hash)
            .field("caption", &self.caption)
            .field("upload_ts", &self.upload_ts)
            .field("flags", &self.flags)
            .finish()
    }
}

/// A stored message. Persisted only, through [`encode_message`]; the UI gets
/// a [`MessageView`]. No `Serialize` on purpose (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Message {
    /// `<author service id>.<sent timestamp>` (Signal identifies messages by
    /// author and sent timestamp; receipts and read syncs reference them so).
    pub id: String,
    pub conv_id: String,
    /// Author's service id string.
    pub sender: String,
    /// Sent timestamp (ms).
    pub ts: u64,
    pub body: String,
    pub outgoing: bool,
    pub status: MessageStatus,
    /// When this device got the message (ms): server receipt time for live
    /// messages, the send time for outgoing ones and sent-sync transcripts;
    /// `ts` for M1 records.
    pub received_ts: u64,
    pub attachments: Vec<AttachmentRef>,
}

/// What the UI sees of an attachment: preview metadata, no key, digest or
/// CDN location. `index` is its position in [`Message::attachments`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentView {
    pub index: u32,
    pub content_type: String,
    pub file_name: Option<String>,
    pub size: u32,
    pub width: u32,
    pub height: u32,
    pub blur_hash: Option<String>,
    pub caption: Option<String>,
    /// Whether the decrypted bytes are kept in the vault (its `kept-index`
    /// entry exists, see [`crate::kept`]). [`MessageView::from`] leaves it
    /// false; the views the UI gets set it.
    pub kept: bool,
}

/// A [`Message`] as the UI sees it (JSON, camelCase): the M1 fields plus
/// attachment views.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageView {
    pub id: String,
    pub conv_id: String,
    pub sender: String,
    pub ts: u64,
    pub body: String,
    pub outgoing: bool,
    pub status: MessageStatus,
    pub attachments: Vec<AttachmentView>,
}

impl From<&Message> for MessageView {
    fn from(m: &Message) -> Self {
        Self {
            id: m.id.clone(),
            conv_id: m.conv_id.clone(),
            sender: m.sender.clone(),
            ts: m.ts,
            body: m.body.clone(),
            outgoing: m.outgoing,
            status: m.status,
            attachments: m
                .attachments
                .iter()
                .take(MAX_ATTACHMENTS_PER_MESSAGE)
                .zip(0u32..)
                .map(|(a, index)| AttachmentView {
                    index,
                    content_type: a.content_type.clone(),
                    file_name: a.file_name.clone(),
                    size: a.size,
                    width: a.width,
                    height: a.height,
                    blur_hash: a.blur_hash.clone(),
                    caption: a.caption.clone(),
                    kept: false,
                })
                .collect(),
        }
    }
}

/// A decoded [`Message`] record (`msg/<conv id>` namespace). `V1` is
/// postcard discriminant 1; M1 records decode as `V1` (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageRecord {
    V1(Message),
}

/// A decoded [`Conversation`] record (`conv` namespace); as [`MessageRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConversationRecord {
    V1(Conversation),
}

/// Version tag of `V1` records (postcard discriminant 1).
const V1: u8 = 1;
/// First bytes reserved for version tags. M1 records start with their id's
/// length varint, which is >= 36.
const VERSION_TAGS: std::ops::RangeInclusive<u8> = 1..=31;

/// How a stored record is laid out, by its first byte.
#[derive(Debug, PartialEq, Eq)]
enum Layout {
    /// A version-tagged record (the tag).
    Version(u8),
    /// M1: a bare struct.
    M1,
}

/// The one place that decides between versioned and M1 records.
fn record_layout(bytes: &[u8]) -> Layout {
    match bytes.first() {
        Some(&b) if VERSION_TAGS.contains(&b) => Layout::Version(b),
        _ => Layout::M1,
    }
}

fn record_err(what: &str, e: impl fmt::Display) -> CoreError {
    CoreError::Storage(format!("{what} record: {e}"))
}

/// Postcard-decode all of `bytes` (trailing bytes are an error).
fn exact<'a, T: Deserialize<'a>>(what: &str, bytes: &'a [u8]) -> Result<T, CoreError> {
    let (v, rest) = postcard::take_from_bytes(bytes).map_err(|e| record_err(what, e))?;
    if !rest.is_empty() {
        return Err(record_err(what, "trailing bytes"));
    }
    Ok(v)
}

/// Decode the payload of a version-`V1` record, or an M1 record.
fn decode_record<'a, T: Deserialize<'a>, L: Deserialize<'a>>(
    what: &str,
    bytes: &'a [u8],
    legacy: impl FnOnce(L) -> T,
) -> Result<T, CoreError> {
    match record_layout(bytes) {
        Layout::Version(V1) => exact(what, &bytes[1..]),
        Layout::Version(tag) => Err(record_err(what, format!("unknown record version {tag}"))),
        Layout::M1 => exact(what, bytes).map(legacy),
    }
}

/// `V1` + `value` as postcard bytes, in an exact-size zeroizing buffer.
fn encode_v1<T: Serialize>(what: &str, value: &T) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    struct Tagged<'a, T>(&'a T);
    impl<T: Serialize> Serialize for Tagged<'_, T> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_newtype_variant("Record", V1.into(), "V1", self.0)
        }
    }
    let v = Tagged(value);
    let n = postcard::experimental::serialized_size(&v).map_err(|e| record_err(what, e))?;
    let mut out = Zeroizing::new(vec![0u8; n]);
    postcard::to_slice(&v, &mut out).map_err(|e| record_err(what, e))?;
    Ok(out)
}

/// The private serializable mirror of [`Message`] / [`AttachmentRef`]: the
/// only `Serialize` implementations for them, reachable only through
/// [`encode_message`]. Field order = the `Deserialize` layout of the real
/// types (pinned by `v1_roundtrip`).
mod persist {
    use super::{AttachmentRef, Message, MessageStatus, key64};
    use serde::Serialize;

    #[derive(Serialize)]
    pub struct MessageV1<'a> {
        id: &'a str,
        conv_id: &'a str,
        sender: &'a str,
        ts: u64,
        body: &'a str,
        outgoing: bool,
        status: MessageStatus,
        received_ts: u64,
        attachments: Vec<AttachmentV1<'a>>,
    }

    #[derive(Serialize)]
    struct AttachmentV1<'a> {
        cdn_number: u32,
        cdn_id: Option<u64>,
        cdn_key: Option<&'a str>,
        #[serde(serialize_with = "key64::serialize")]
        key: &'a [u8; 64],
        digest: &'a [u8],
        size: u32,
        content_type: &'a str,
        file_name: Option<&'a str>,
        width: u32,
        height: u32,
        blur_hash: Option<&'a str>,
        caption: Option<&'a str>,
        upload_ts: u64,
        flags: u32,
    }

    impl<'a> From<&'a AttachmentRef> for AttachmentV1<'a> {
        fn from(a: &'a AttachmentRef) -> Self {
            Self {
                cdn_number: a.cdn_number,
                cdn_id: a.cdn_id,
                cdn_key: a.cdn_key.as_deref(),
                key: &a.key,
                digest: &a.digest,
                size: a.size,
                content_type: &a.content_type,
                file_name: a.file_name.as_deref(),
                width: a.width,
                height: a.height,
                blur_hash: a.blur_hash.as_deref(),
                caption: a.caption.as_deref(),
                upload_ts: a.upload_ts,
                flags: a.flags,
            }
        }
    }

    impl<'a> From<&'a Message> for MessageV1<'a> {
        fn from(m: &'a Message) -> Self {
            Self {
                id: &m.id,
                conv_id: &m.conv_id,
                sender: &m.sender,
                ts: m.ts,
                body: &m.body,
                outgoing: m.outgoing,
                status: m.status,
                received_ts: m.received_ts,
                attachments: m.attachments.iter().map(Into::into).collect(),
            }
        }
    }
}

/// M1 layouts (unversioned structs), decode only.
mod m1 {
    use super::{ConversationKind, MessageStatus};
    use serde::Deserialize;

    #[derive(Deserialize)]
    pub struct Conversation {
        pub id: String,
        pub kind: ConversationKind,
        pub title: String,
        pub last_ts: u64,
        pub unread: u32,
    }

    #[derive(Deserialize)]
    pub struct Message {
        pub id: String,
        pub conv_id: String,
        pub sender: String,
        pub ts: u64,
        pub body: String,
        pub outgoing: bool,
        pub status: MessageStatus,
    }
}

/// `MessageRecord::V1(m)` as stored bytes (postcard).
pub fn encode_message(m: &Message) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    encode_v1("message", &persist::MessageV1::from(m))
}

/// `ConversationRecord::V1(c)` as stored bytes (postcard).
pub fn encode_conversation(c: &Conversation) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    encode_v1("conversation", c)
}

impl MessageRecord {
    /// Decode a stored message record (V1, or M1 converted to V1).
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        decode_record("message", bytes, |m: m1::Message| Message {
            received_ts: m.ts,
            id: m.id,
            conv_id: m.conv_id,
            sender: m.sender,
            ts: m.ts,
            body: m.body,
            outgoing: m.outgoing,
            status: m.status,
            attachments: vec![],
        })
        .map(Self::V1)
    }
}

impl ConversationRecord {
    /// Decode a stored conversation record (V1, or M1 converted to V1).
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        decode_record("conversation", bytes, |c: m1::Conversation| Conversation {
            id: c.id,
            kind: c.kind,
            title: c.title,
            last_ts: c.last_ts,
            unread: c.unread,
            auto_keep: false,
        })
        .map(Self::V1)
    }
}

/// Decode a stored message to the current [`Message`].
pub fn decode_message(bytes: &[u8]) -> Result<Message, CoreError> {
    match MessageRecord::decode(bytes)? {
        MessageRecord::V1(m) => Ok(m),
    }
}

/// Decode a stored conversation to the current [`Conversation`].
pub fn decode_conversation(bytes: &[u8]) -> Result<Conversation, CoreError> {
    match ConversationRecord::decode(bytes)? {
        ConversationRecord::V1(c) => Ok(c),
    }
}

/// The UI theme setting (`settings/theme`, [`ThemeRecord`]). Holds no
/// secret, but like everything persisted it lives only in the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    /// Followed the operating system in earlier builds. Kept so that such a
    /// stored record still decodes; it reads as [`Self::Dark`] and can no
    /// longer be stored or named by the UI.
    System,
    Light,
    Dark,
}

impl ThemeMode {
    /// The fixed string the UI sees.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    /// The mode the UI may choose: `"light"` or `"dark"`; anything else
    /// (including `"system"`) is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }
}

/// The stored theme setting (`settings/theme`). `V1` is postcard
/// discriminant 1 followed by the [`ThemeMode`] discriminant (System 0,
/// Light 1, Dark 2). There is no M1 layout: any first byte other than a
/// known version tag, an unknown mode and trailing bytes are errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeRecord {
    V1 { mode: ThemeMode },
}

impl ThemeRecord {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 { mode } = self;
        encode_v1("theme", mode)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => exact("theme", &bytes[1..]).map(|mode| Self::V1 { mode }),
            Layout::Version(tag) => {
                Err(record_err("theme", format!("unknown record version {tag}")))
            }
            Layout::M1 => Err(record_err("theme", "not a versioned record")),
        }
    }

    pub fn mode(self) -> ThemeMode {
        let Self::V1 { mode } = self;
        mode
    }
}

/// What the receive pipeline reports to the UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Event {
    ConversationUpdated {
        conversation: Conversation,
    },
    MessageAdded {
        message: MessageView,
    },
    MessageUpdated {
        message: MessageView,
    },
    /// A contact's identity key changed (safety number change).
    IdentityChanged {
        conv_id: String,
    },
    /// An envelope could not be decrypted or was invalid; nothing was stored.
    /// `sender` is the service id when known (absent for sealed sender).
    DecryptionError {
        sender: Option<String>,
    },
    /// The server rejected our credentials; the local store was wiped.
    Unlinked,
    /// The auto-keep queue dropped an attachment because the kept media
    /// reached their cap (once per session).
    KeepCapReached,
    /// Progress of the link-and-sync history transfer. `detail` is only ever
    /// one of the fixed [`HistoryDetail`] codes, never content.
    HistoryProgress {
        phase: HistoryPhase,
        done: u64,
        total: u64,
        detail: Option<HistoryDetail>,
    },
}

/// Phase of the history transfer ([`Event::HistoryProgress`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HistoryPhase {
    Waiting,
    Downloading,
    Verifying,
    Importing,
    Done,
    Failed,
}

/// Why the history transfer ended without an import (the fixed codes the
/// UI sees).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryDetail {
    /// No archive: 404, `CONTINUE_WITHOUT_UPLOAD`, the wait ran out, or the
    /// phone sent no transfer key.
    NoHistory,
    /// The phone asked to link again (`RELINK_REQUESTED`).
    Relink,
    /// The archive is no longer on the CDN (transit expiry).
    Expired,
    /// The archive failed its MAC or bounds check (or was over the cap).
    Unverified,
}

/// One [`Event::HistoryProgress`] (also kept as [`HistoryStatus::progress`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct HistoryProgress {
    pub phase: HistoryPhase,
    pub done: u64,
    pub total: u64,
    pub detail: Option<HistoryDetail>,
}

impl HistoryProgress {
    pub fn event(self) -> Event {
        Event::HistoryProgress {
            phase: self.phase,
            done: self.done,
            total: self.total,
            detail: self.detail,
        }
    }
}

/// What `Client::history_status` reports: whether a transfer job runs now,
/// and the last progress of this session (`None`: nothing happened yet).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HistoryStatus {
    pub running: bool,
    pub progress: Option<HistoryProgress>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use serde_json::{Value, json};

    fn j(e: &Event) -> Value {
        serde_json::to_value(e).unwrap()
    }

    fn attachment(seed: u8) -> AttachmentRef {
        let mut key = [0u8; 64];
        for (i, b) in key.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(7) | 1;
        }
        AttachmentRef {
            cdn_number: 3,
            cdn_id: Some(987_654_321),
            cdn_key: Some(format!("cdnkeyvalue{seed}")),
            key,
            digest: vec![seed ^ 0x5a; 32],
            size: 12_345,
            content_type: "image/jpeg".into(),
            file_name: Some("photo.jpg".into()),
            width: 640,
            height: 480,
            blur_hash: Some("LEHV6nWB2yk8".into()),
            caption: Some("look".into()),
            upload_ts: 1_700_000_000_000,
            flags: 4,
        }
    }

    fn message(attachments: Vec<AttachmentRef>) -> Message {
        Message {
            id: "11111111-2222-4333-8444-555555555555.1700000000000".into(),
            conv_id: "11111111-2222-4333-8444-555555555555".into(),
            sender: "11111111-2222-4333-8444-555555555555".into(),
            ts: 1_700_000_000_000,
            body: "hi".into(),
            outgoing: false,
            status: MessageStatus::Received,
            received_ts: 1_700_000_000_123,
            attachments,
        }
    }

    #[test]
    fn events_serialize_with_type_tag_and_camel_case() {
        let message = Message {
            id: "a.1".into(),
            conv_id: "c".into(),
            sender: "a".into(),
            ts: 1,
            body: "hi".into(),
            outgoing: false,
            status: MessageStatus::Received,
            received_ts: 9,
            attachments: vec![],
        };
        assert_eq!(
            j(&Event::MessageAdded {
                message: MessageView::from(&message)
            }),
            json!({"type": "messageAdded", "message": {"id": "a.1", "convId": "c",
                "sender": "a", "ts": 1, "body": "hi", "outgoing": false, "status": "received",
                "attachments": []}})
        );
        let conversation = Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: false,
        };
        assert_eq!(
            j(&Event::ConversationUpdated { conversation }),
            json!({"type": "conversationUpdated", "conversation": {"id": "g:00",
                "kind": "group", "title": "t", "lastTs": 5, "unread": 2, "autoKeep": false}})
        );
        assert_eq!(
            j(&Event::IdentityChanged {
                conv_id: "x".into()
            }),
            json!({"type": "identityChanged", "convId": "x"})
        );
        assert_eq!(
            j(&Event::DecryptionError { sender: None }),
            json!({"type": "decryptionError", "sender": null})
        );
        assert_eq!(j(&Event::Unlinked), json!({"type": "unlinked"}));
        assert_eq!(j(&Event::KeepCapReached), json!({"type": "keepCapReached"}));
        assert_eq!(
            j(&Event::HistoryProgress {
                phase: HistoryPhase::Failed,
                done: 1,
                total: 2,
                detail: Some(HistoryDetail::NoHistory),
            }),
            json!({"type": "historyProgress", "phase": "failed", "done": 1, "total": 2, "detail": "no_history"})
        );
        for (d, s) in [
            (HistoryDetail::NoHistory, "no_history"),
            (HistoryDetail::Relink, "relink"),
            (HistoryDetail::Expired, "expired"),
            (HistoryDetail::Unverified, "unverified"),
        ] {
            assert_eq!(serde_json::to_value(d).unwrap(), json!(s));
        }
        for (p, s) in [
            (HistoryPhase::Waiting, "waiting"),
            (HistoryPhase::Downloading, "downloading"),
            (HistoryPhase::Verifying, "verifying"),
            (HistoryPhase::Importing, "importing"),
            (HistoryPhase::Done, "done"),
            (HistoryPhase::Failed, "failed"),
        ] {
            assert_eq!(serde_json::to_value(p).unwrap(), json!(s));
        }
    }

    #[test]
    fn status_never_moves_backwards() {
        use MessageStatus::*;
        assert!(Sent.is_upgrade(Delivered));
        assert!(Delivered.is_upgrade(Read));
        assert!(Received.is_upgrade(Read));
        assert!(!Read.is_upgrade(Delivered));
        assert!(!Delivered.is_upgrade(Delivered));
    }

    /// Verbatim copies of the M1 (unversioned) records as they were stored.
    mod m1 {
        use super::super::{ConversationKind, MessageStatus};
        use serde::Serialize;

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        pub struct Conversation {
            pub id: String,
            pub kind: ConversationKind,
            pub title: String,
            pub last_ts: u64,
            pub unread: u32,
        }

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        pub struct Message {
            pub id: String,
            pub conv_id: String,
            pub sender: String,
            pub ts: u64,
            pub body: String,
            pub outgoing: bool,
            pub status: MessageStatus,
        }
    }

    #[test]
    fn legacy_m1_records_decode() {
        let aci = "11111111-2222-4333-8444-555555555555";
        let old = m1::Message {
            id: format!("{aci}.1700000000000"),
            conv_id: aci.into(),
            sender: aci.into(),
            ts: 1_700_000_000_000,
            body: "hello".into(),
            outgoing: true,
            status: MessageStatus::Delivered,
        };
        let bytes = postcard::to_allocvec(&old).unwrap();
        assert_ne!(bytes[0], 1, "an M1 record never starts with discriminant 1");
        assert_eq!(
            decode_message(&bytes).unwrap(),
            Message {
                id: old.id.clone(),
                conv_id: aci.into(),
                sender: aci.into(),
                ts: 1_700_000_000_000,
                body: "hello".into(),
                outgoing: true,
                status: MessageStatus::Delivered,
                received_ts: 1_700_000_000_000,
                attachments: vec![],
            }
        );

        for (id, kind) in [
            (aci.to_owned(), ConversationKind::Direct),
            (format!("g:{}", "ab".repeat(32)), ConversationKind::Group),
        ] {
            let old = m1::Conversation {
                id: id.clone(),
                kind,
                title: "T".into(),
                last_ts: 7,
                unread: 3,
            };
            let bytes = postcard::to_allocvec(&old).unwrap();
            assert_ne!(bytes[0], 1);
            assert_eq!(
                decode_conversation(&bytes).unwrap(),
                Conversation {
                    id,
                    kind,
                    title: "T".into(),
                    last_ts: 7,
                    unread: 3,
                    auto_keep: false,
                }
            );
        }

        // The first byte of an M1 record is the id's length varint. M1 ids
        // are service ids (36 bytes), `g:<hex>` or `<service id>.<ts>`, so it
        // is >= 36, outside the version tags 1..=31; ids of 32+ bytes (first
        // byte 32..=127, or a multi-byte varint from 128) decode as M1.
        for len in 32..=400 {
            let old = m1::Conversation {
                id: "x".repeat(len),
                kind: ConversationKind::Direct,
                title: String::new(),
                last_ts: 0,
                unread: 0,
            };
            let bytes = postcard::to_allocvec(&old).unwrap();
            assert!(!VERSION_TAGS.contains(&bytes[0]), "id length {len}");
            assert_eq!(record_layout(&bytes), Layout::M1, "id length {len}");
            assert!(decode_conversation(&bytes).is_ok(), "id length {len}");
        }
    }

    #[test]
    fn v1_roundtrip() {
        let m = message(vec![attachment(1), attachment(2)]);
        let bytes = encode_message(&m).unwrap();
        assert_eq!(bytes[0], 1, "postcard discriminant of V1");
        assert_eq!(record_layout(&bytes), Layout::Version(1));
        assert_eq!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V1(m.clone())
        );
        assert_eq!(decode_message(&bytes).unwrap(), m);
        // V1 = tag + the fields in declaration order (the private mirror
        // writes what `Message`'s Deserialize reads).
        assert_eq!(
            exact::<Message>("message", &bytes[1..]).unwrap(),
            m,
            "payload is a plain Message"
        );

        let c = Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: true,
        };
        let bytes = encode_conversation(&c).unwrap();
        assert_eq!(bytes[0], 1);
        assert_eq!(&bytes[1..], &postcard::to_allocvec(&c).unwrap()[..]);
        assert_eq!(
            ConversationRecord::decode(&bytes).unwrap(),
            ConversationRecord::V1(c.clone())
        );
        assert_eq!(decode_conversation(&bytes).unwrap(), c);
    }

    #[test]
    fn v1_record_never_falls_back_to_m1() {
        // An M1-shaped record whose first byte is 1 (a one-byte id) is read
        // as V1 and refused, never as M1.
        let m1_shaped = postcard::to_allocvec(&m1::Message {
            id: "x".into(),
            conv_id: "c".repeat(36),
            sender: "s".repeat(36),
            ts: 1,
            body: "b".into(),
            outgoing: false,
            status: MessageStatus::Received,
        })
        .unwrap();
        assert_eq!(m1_shaped[0], 1);
        assert!(decode_message(&m1_shaped).is_err());
        let m1_conv = postcard::to_allocvec(&m1::Conversation {
            id: "x".into(),
            kind: ConversationKind::Direct,
            title: String::new(),
            last_ts: 0,
            unread: 0,
        })
        .unwrap();
        assert!(decode_conversation(&m1_conv).is_err());

        // Corrupted V1 bytes: truncated, trailing garbage, bad field.
        let good = encode_message(&message(vec![attachment(1)])).unwrap();
        assert!(decode_message(&good).is_ok());
        for cut in [1, 2, good.len() / 2, good.len() - 1] {
            assert!(decode_message(&good[..cut]).is_err(), "cut at {cut}");
        }
        let mut trailing = good.to_vec();
        trailing.push(0);
        assert!(decode_message(&trailing).is_err(), "trailing byte");
        let mut bad_len = good.to_vec();
        bad_len[1] = 0xff; // id length varint runs past the end
        assert!(decode_message(&bad_len).is_err());
    }

    #[test]
    fn unknown_version_tag_is_an_error() {
        let m = encode_message(&message(vec![])).unwrap();
        let c = encode_conversation(&Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: false,
        })
        .unwrap();
        for tag in 2..=31u8 {
            let mut b = m.to_vec();
            b[0] = tag;
            let e = decode_message(&b).unwrap_err().to_string();
            assert!(e.contains("unknown record version"), "{tag}: {e}");
            let mut b = c.to_vec();
            b[0] = tag;
            let e = decode_conversation(&b).unwrap_err().to_string();
            assert!(e.contains("unknown record version"), "{tag}: {e}");
        }
    }

    #[test]
    fn view_json_has_no_key_material() {
        let a = attachment(9);
        let key = a.key;
        let digest = a.digest.clone();
        let m = message(vec![a, attachment(10)]);
        let view = MessageView::from(&m);
        assert_eq!(view.attachments.len(), 2);
        assert_eq!(
            view.attachments[1],
            AttachmentView {
                index: 1,
                content_type: "image/jpeg".into(),
                file_name: Some("photo.jpg".into()),
                size: 12_345,
                width: 640,
                height: 480,
                blur_hash: Some("LEHV6nWB2yk8".into()),
                caption: Some("look".into()),
                kept: false,
            }
        );
        let text = serde_json::to_string(&Event::MessageAdded { message: view }).unwrap();
        for name in [
            "\"key\"",
            "digest",
            "cdnKey",
            "cdn_key",
            "cdnId",
            "cdn_id",
            "cdnNumber",
            "cdn_number",
            "uploadTs",
            "flags",
            "cdnkeyvalue",
            "987654321",
        ] {
            assert!(!text.contains(name), "{name} in {text}");
        }
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };
        for secret in [&key[..], &digest[..]] {
            let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
            let mut forms = vec![hex.clone(), hex.to_uppercase()];
            for e in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
                forms.push(e.encode(secret));
            }
            // A JSON byte array, as serde would write a `Vec<u8>`.
            forms.push(serde_json::to_string(secret).unwrap());
            for f in forms {
                assert!(!text.contains(&f[..f.len().min(16)]), "{f} in {text}");
            }
        }
    }

    #[test]
    fn attachment_debug_redacts_key() {
        // (`Message`/`AttachmentRef` have no `Serialize`, so
        // `serde_json::to_string(&message)` does not compile; there is no
        // compile-fail harness in this repo to pin that.)
        let a = attachment(3);
        let dbg = format!("{:?}", message(vec![a.clone()]));
        let first: Vec<String> = a.key[..4].iter().map(|b| b.to_string()).collect();
        assert!(!dbg.contains(&first.join(", ")), "{dbg}");
        assert!(dbg.contains("key: \"<redacted>\""), "{dbg}");
        for secret in ["cdnkeyvalue", "987654321", "digest: ["] {
            assert!(!dbg.contains(secret), "{secret} in {dbg}");
        }
    }

    #[test]
    fn attachment_key_is_zeroized_on_drop() {
        let mut slot = std::mem::ManuallyDrop::new(attachment(5));
        assert!(slot.key.iter().any(|b| *b != 0));
        let p: *mut AttachmentRef = &mut *slot;
        // SAFETY: `slot` is never used or dropped again; only the plain
        // byte array is read back from its (still allocated) storage.
        let key = unsafe {
            std::ptr::drop_in_place(p);
            std::ptr::addr_of!((*p).key).read()
        };
        assert_eq!(key, [0u8; 64]);
    }
}
