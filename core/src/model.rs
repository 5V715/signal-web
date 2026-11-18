// SPDX-License-Identifier: AGPL-3.0-only

//! Persisted conversation/message model and the events handed to the UI.
//!
//! The same structs are stored (postcard, inside the encrypted store) and
//! serialized to JSON for the UI. None of them carries key material.

use serde::{Deserialize, Serialize};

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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
        message: Message,
    },
    MessageUpdated {
        message: Message,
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
    use serde_json::{Value, json};

    fn j(e: &Event) -> Value {
        serde_json::to_value(e).unwrap()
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
        };
        assert_eq!(
            j(&Event::MessageAdded { message }),
            json!({"type": "messageAdded", "message": {"id": "a.1", "convId": "c",
                "sender": "a", "ts": 1, "body": "hi", "outgoing": false, "status": "received"}})
        );
        let conversation = Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
        };
        assert_eq!(
            j(&Event::ConversationUpdated { conversation }),
            json!({"type": "conversationUpdated", "conversation": {"id": "g:00",
                "kind": "group", "title": "t", "lastTs": 5, "unread": 2}})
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
}
