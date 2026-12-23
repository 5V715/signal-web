// SPDX-License-Identifier: AGPL-3.0-only

pub(crate) mod accept;
pub mod account;
pub mod attachment;
pub mod backup;
pub mod cdn;
pub mod chat;
pub mod client;
pub mod emoji;
pub mod expiry;
pub mod groups;
pub mod kept;
pub mod media;
pub mod model;
pub mod names;
pub mod net;
pub mod notify;
pub(crate) mod pictures;
pub(crate) mod profile;
pub mod provision;
pub mod receive;
pub mod sealed;
pub mod send;
pub mod sniff;
pub mod store;
pub mod stores;
// The storage sync job that calls this reader comes with the next commit
// of the message-acceptance plan (Task 5); until then it is used by its tests only.
#[allow(dead_code)]
pub(crate) mod storage_service;
#[cfg(test)]
mod testutil;
pub(crate) mod upload;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

/// Errors surfaced by the core library.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("bad passphrase")]
    BadPassphrase,
    /// The store could not be read or written (an I/O or vault failure,
    /// a record that fails authentication).
    #[error("storage error: {0}")]
    Storage(String),
    /// A stored record was read but does not decode (damaged, unknown
    /// version). Shown like [`Self::Storage`] (same text, so the UI sees
    /// the same error); kept apart so that display-only lookups (names,
    /// titles) can treat such a record as absent while a real storage
    /// failure still surfaces.
    #[error("storage error: {0}")]
    Decode(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("network error: {0}")]
    Network(String),
    /// The server rejected our credentials (HTTP 401/403 on the WebSocket
    /// upgrade): the device was unlinked or its password is wrong.
    #[error("authentication rejected (HTTP {0})")]
    AuthFailed(u16),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_display_readably() {
        assert_eq!(CoreError::BadPassphrase.to_string(), "bad passphrase");
        assert_eq!(
            CoreError::Storage("disk".into()).to_string(),
            "storage error: disk"
        );
        assert_eq!(
            CoreError::Decode("contact record: x".into()).to_string(),
            "storage error: contact record: x"
        );
    }

    /// Generated protobuf types print no content in `Debug` (`build.rs`
    /// `redact_debug`): not message bodies, names, numbers, keys or bytes.
    #[test]
    fn proto_debug_is_redacted() {
        use crate::backup::proto as bp;
        use crate::provision::proto as sp;
        let dm = sp::DataMessage {
            body: Some("secret body".into()),
            profile_key: Some(vec![0xab; 32]),
            expire_timer: Some(4242),
            ..Default::default()
        };
        let content = sp::Content {
            content: Some(sp::content::Content::DataMessage(dm.clone())),
            ..Default::default()
        };
        let frame = bp::Frame {
            item: Some(bp::frame::Item::Recipient(bp::Recipient {
                id: 7,
                destination: Some(bp::recipient::Destination::Contact(bp::Contact {
                    e164: Some(4_930_123_456),
                    profile_given_name: Some("Secret Name".into()),
                    ..Default::default()
                })),
            })),
        };
        let ws = crate::chat::proto::WebSocketMessage {
            request: Some(crate::chat::proto::WebSocketRequestMessage {
                path: Some("/secret/path".into()),
                body: Some(b"secret bytes".to_vec()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let group = sp::GroupResponse {
            group: Some(sp::Group {
                title: b"secret title".to_vec(),
                members: vec![sp::Member {
                    user_id: vec![0xab; 65],
                    ..Default::default()
                }],
                ..Default::default()
            }),
            group_send_endorsements_response: vec![0xab; 8],
        };
        let all = format!(
            "{dm:?} {dm:#?} {content:?} {frame:?} {frame:#?} {:?} {ws:?} {group:?} {group:#?} {:?}",
            frame.item, group.group
        );
        for secret in ["secret", "Secret", "4242", "4930123456", "171", "ab"] {
            assert!(!all.contains(secret), "{secret} in {all}");
        }
        assert_eq!(format!("{dm:?}"), "DataMessage { .. }");
        assert_eq!(format!("{frame:?}"), "Frame { .. }");
        assert_eq!(format!("{group:?}"), "GroupResponse { .. }");
        assert_eq!(format!("{:?}", frame.item), "Some(Item { .. })");
        // Enumerations keep their variant names (no content).
        assert_eq!(format!("{:?}", sp::envelope::Type::Unknown), "UNKNOWN");
    }
}
