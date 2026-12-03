// SPDX-License-Identifier: AGPL-3.0-only

//! Persisted conversation/message model and the events handed to the UI.
//!
//! [`Conversation`] is stored (postcard, inside the encrypted store) and
//! serialized to JSON for the UI as is; it carries no key material.
//! [`Message`] is persisted only: its [`AttachmentRef`]s hold attachment keys,
//! digests and CDN locations, and both refuse to serialize to a
//! human-readable format (JSON). The UI gets a [`MessageView`] instead.
//!
//! # Record versions
//!
//! Every structured record written from M2a on is a version enum
//! ([`MessageRecord`], [`ConversationRecord`]); `V1` has postcard
//! discriminant 1 (the varint byte `0x01`). M1 wrote the bare structs, whose
//! first byte is the length varint of the id; M1 ids are never one byte long,
//! so that byte is never 1. Decoding tries the record enum first and falls
//! back to the M1 layout ([`decode_message`], [`decode_conversation`]).

use serde::{Deserialize, Serialize, Serializer};
use std::fmt;
use zeroize::Zeroize;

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

/// Error for a persisted-only value handed to a human-readable serializer.
fn refuse_json<S: Serializer>() -> S::Error {
    serde::ser::Error::custom("persisted-only record: serialize its view for the UI")
}

/// `serialize_with` guard: postcard only (never JSON).
fn persisted_only<T: Serialize, S: Serializer>(v: &T, s: S) -> Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        return Err(refuse_json::<S>());
    }
    v.serialize(s)
}

/// The 64-byte attachment key as postcard bytes; never human-readable.
mod key64 {
    use super::refuse_json;
    use serde::{Deserializer, Serializer, de};
    use std::fmt;

    pub fn serialize<S: Serializer>(key: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            return Err(refuse_json::<S>());
        }
        s.serialize_bytes(key)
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

/// A received attachment pointer: where the encrypted blob lives on the CDN
/// and how to decrypt and verify it, plus the preview metadata the UI shows.
/// Persisted only; the UI sees an [`AttachmentView`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRef {
    pub cdn_number: u32,
    /// CDN 0 locator (legacy numeric id).
    pub cdn_id: Option<u64>,
    /// CDN 2/3 locator.
    pub cdn_key: Option<String>,
    /// AES-256 key ‖ HMAC-SHA256 key. Zeroized on drop.
    #[serde(with = "key64")]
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
            .field("cdn_id", &self.cdn_id)
            .field("cdn_key", &self.cdn_key)
            .field("key", &"<redacted>")
            .field("digest", &self.digest)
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

/// A stored message. Persisted only (postcard); the UI gets a
/// [`MessageView`], and serializing this to JSON fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(serialize_with = "persisted_only")]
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
    /// Whether the decrypted bytes are kept in the vault (Task 8; false
    /// until then).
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

/// Uninhabited: fills postcard discriminant 0 of the record enums, so that
/// `V1` is discriminant 1. Never written; decoding 0 fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Unused {}

/// A stored [`Message`] record (`msg/<conv id>` namespace).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MessageRecord {
    #[doc(hidden)]
    Unused(Unused),
    /// Discriminant 1.
    V1(Message),
}

/// A stored [`Conversation`] record (`conv` namespace).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConversationRecord {
    #[doc(hidden)]
    Unused(Unused),
    /// Discriminant 1.
    V1(Conversation),
}

/// Serializes `V1(value)` of a record enum without cloning `value`; the
/// bytes equal those of `MessageRecord::V1` / `ConversationRecord::V1`.
pub struct RecordV1<'a, T>(pub &'a T);

impl<T: Serialize> Serialize for RecordV1<'_, T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_newtype_variant("Record", 1, "V1", self.0)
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

/// Decode the record enum, else the M1 layout (see the module docs). On
/// failure the error belongs to the format the first byte points to.
fn decode_versioned<'a, R: Deserialize<'a>, L: Deserialize<'a>, T>(
    bytes: &'a [u8],
    current: impl FnOnce(R) -> T,
    legacy: impl FnOnce(L) -> T,
) -> Result<T, postcard::Error> {
    match postcard::from_bytes::<R>(bytes) {
        Ok(r) => Ok(current(r)),
        Err(e) => match postcard::from_bytes::<L>(bytes) {
            Ok(l) => Ok(legacy(l)),
            Err(le) => Err(if bytes.first() == Some(&1) { e } else { le }),
        },
    }
}

/// Decode a stored message (`MessageRecord`, or an M1 `Message`).
pub fn decode_message(bytes: &[u8]) -> Result<Message, postcard::Error> {
    decode_versioned(
        bytes,
        |r: MessageRecord| match r {
            MessageRecord::V1(m) => m,
            MessageRecord::Unused(n) => match n {},
        },
        |m: m1::Message| Message {
            received_ts: m.ts,
            id: m.id,
            conv_id: m.conv_id,
            sender: m.sender,
            ts: m.ts,
            body: m.body,
            outgoing: m.outgoing,
            status: m.status,
            attachments: vec![],
        },
    )
}

/// Decode a stored conversation (`ConversationRecord`, or an M1
/// `Conversation`).
pub fn decode_conversation(bytes: &[u8]) -> Result<Conversation, postcard::Error> {
    decode_versioned(
        bytes,
        |r: ConversationRecord| match r {
            ConversationRecord::V1(c) => c,
            ConversationRecord::Unused(n) => match n {},
        },
        |c: m1::Conversation| Conversation {
            id: c.id,
            kind: c.kind,
            title: c.title,
            last_ts: c.last_ts,
            unread: c.unread,
            auto_keep: false,
        },
    )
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

        // The first byte of an M1 record is the id's length varint: 1 only
        // for a one-byte id, which M1 never wrote (ids are service ids,
        // `g:<hex>` or `<service id>.<ts>`). Any longer id cannot collide.
        for len in 2..=400 {
            let old = m1::Conversation {
                id: "x".repeat(len),
                kind: ConversationKind::Direct,
                title: String::new(),
                last_ts: 0,
                unread: 0,
            };
            let bytes = postcard::to_allocvec(&old).unwrap();
            assert_ne!(bytes[0], 1, "id length {len}");
            assert!(decode_conversation(&bytes).is_ok(), "id length {len}");
        }
    }

    #[test]
    fn v1_roundtrip() {
        let m = message(vec![attachment(1), attachment(2)]);
        let bytes = postcard::to_allocvec(&RecordV1(&m)).unwrap();
        assert_eq!(bytes[0], 1, "postcard discriminant of V1");
        assert_eq!(
            bytes,
            postcard::to_allocvec(&MessageRecord::V1(m.clone())).unwrap()
        );
        assert_eq!(decode_message(&bytes).unwrap(), m);

        let c = Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: true,
        };
        let bytes = postcard::to_allocvec(&RecordV1(&c)).unwrap();
        assert_eq!(bytes[0], 1);
        assert_eq!(
            bytes,
            postcard::to_allocvec(&ConversationRecord::V1(c.clone())).unwrap()
        );
        assert_eq!(decode_conversation(&bytes).unwrap(), c);

        // Unknown versions (0, 2) are refused, not misread.
        for v in [0u8, 2] {
            let mut b = postcard::to_allocvec(&RecordV1(&m)).unwrap();
            b[0] = v;
            assert!(decode_message(&b).is_err(), "version {v}");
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
    fn persisted_records_refuse_json() {
        // Only the views go to JSON: the persisted structs fail loudly.
        assert!(serde_json::to_string(&attachment(1)).is_err());
        assert!(serde_json::to_string(&message(vec![])).is_err());
        assert!(serde_json::to_string(&message(vec![attachment(1)])).is_err());
        assert!(serde_json::to_value(MessageRecord::V1(message(vec![]))).is_err());
        // Debug output does not show the key either.
        let a = attachment(3);
        let dbg = format!("{:?}", message(vec![a.clone()]));
        let first: Vec<String> = a.key[..4].iter().map(|b| b.to_string()).collect();
        assert!(!dbg.contains(&first.join(", ")), "{dbg}");
        assert!(dbg.contains("key: \"<redacted>\""), "{dbg}");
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
