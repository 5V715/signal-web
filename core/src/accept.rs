// SPDX-License-Identifier: AGPL-3.0-only

//! Message acceptance ("message request" or not), by Signal Desktop's
//! `isConversationAccepted` (signal-facts 7.1).
//!
//! One [`Acceptance`] record per chat (namespace [`NS_ACCEPT`]) holds what
//! the phone knows of it. The key is a direct chat's ACI service id string,
//! a group's `g:<hex sha256(master key)>`, or, for a group known only by
//! its identifier, `gid:<hex group identifier>`. No record means the
//! default: nothing known. An unreadable record counts as not accepted.
//!
//! The adder's trust is checked when the question is asked
//! ([`is_accepted`]), not when the adder is stored, so it follows later
//! changes, as Desktop does.

use crate::CoreError;
use crate::model::{
    ConversationKind, Layout, V1, encode_tagged, exact, record_err, record_layout, unknown_version,
};
use crate::receive::{get_contact, get_conversation};
use crate::store::{EncryptedStore, KvBackend};
use libsignal_core::Aci;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

/// The namespace of the [`Acceptance`] records.
pub(crate) const NS_ACCEPT: &str = "accept";

/// The record's name in errors.
const WHAT: &str = "acceptance";

/// A message request response (`SyncMessage.MessageRequestResponse.Type`);
/// the variant index is the proto number, and is what is stored.
#[cfg_attr(not(test), allow(dead_code))] // built by the sync handlers
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum MrrType {
    Unknown,
    Accept,
    Delete,
    Block,
    BlockAndDelete,
    Spam,
    BlockAndSpam,
}

impl MrrType {
    /// The proto number `v`; absent or not known: [`MrrType::Unknown`].
    #[cfg_attr(not(test), allow(dead_code))] // for the sync handlers
    pub(crate) fn from_proto(v: Option<i32>) -> Self {
        match v {
            Some(1) => Self::Accept,
            Some(2) => Self::Delete,
            Some(3) => Self::Block,
            Some(4) => Self::BlockAndDelete,
            Some(5) => Self::Spam,
            Some(6) => Self::BlockAndSpam,
            _ => Self::Unknown,
        }
    }
}

/// Desktop's `removalStage` of a removed or hidden contact; either value
/// makes the chat not accepted. Stored as the variant index.
#[cfg_attr(not(test), allow(dead_code))] // built by the sync handlers
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum RemovalStage {
    JustNotification,
    MessageRequest,
}

/// What is known about whether a chat is accepted. `Debug` leaves out the
/// adder's ACI.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct Acceptance {
    /// The last message request response.
    pub response: Option<MrrType>,
    /// Desktop `profileSharing` (the phone's "whitelisted").
    pub profile_sharing: bool,
    pub removal_stage: Option<RemovalStage>,
    /// Reported as spam.
    pub reported: bool,
    /// Who added us to the group (Desktop `addedBy`).
    pub added_by: Option<Aci>,
    /// The chat was deleted on the phone: it counts as empty.
    pub cleared: bool,
    /// Set by the phone's live data (storage service, syncs): the history
    /// archive does not overwrite it.
    pub live: bool,
}

impl fmt::Debug for Acceptance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acceptance")
            .field("response", &self.response)
            .field("profile_sharing", &self.profile_sharing)
            .field("removal_stage", &self.removal_stage)
            .field("reported", &self.reported)
            .field("added_by", &self.added_by.map(|_| "<redacted>"))
            .field("cleared", &self.cleared)
            .field("live", &self.live)
            .finish()
    }
}

/// The stored layout of [`Acceptance`] `V1`: its fields in order, the
/// adder as the 16 UUID bytes.
#[derive(Serialize, Deserialize)]
struct AcceptanceV1 {
    response: Option<MrrType>,
    profile_sharing: bool,
    removal_stage: Option<RemovalStage>,
    reported: bool,
    added_by: Option<[u8; 16]>,
    cleared: bool,
    live: bool,
}

/// The stored acceptance record. `V1` is postcard discriminant 1 followed
/// by the fields of [`Acceptance`] in declaration order. There is no M1
/// layout; unknown versions and trailing bytes are errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AcceptanceRecord {
    V1(Acceptance),
}

impl AcceptanceRecord {
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1(a) = self;
        let v = AcceptanceV1 {
            response: a.response,
            profile_sharing: a.profile_sharing,
            removal_stage: a.removal_stage,
            reported: a.reported,
            added_by: a.added_by.map(|aci| aci.service_id_binary()).map(|b| {
                let mut out = [0; 16];
                out.copy_from_slice(&b);
                out
            }),
            cleared: a.cleared,
            live: a.live,
        };
        encode_tagged(WHAT, V1, &v)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let v: AcceptanceV1 = match record_layout(bytes) {
            Layout::Version(V1) => exact(WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(WHAT, tag)),
            Layout::M1 => return Err(record_err(WHAT, "not a versioned record")),
        };
        Ok(Self::V1(Acceptance {
            response: v.response,
            profile_sharing: v.profile_sharing,
            removal_stage: v.removal_stage,
            reported: v.reported,
            added_by: v.added_by.map(Aci::from_uuid_bytes),
            cleared: v.cleared,
            live: v.live,
        }))
    }
}

/// The acceptance record of chat `key` (`None`: none).
pub(crate) async fn get_acceptance<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
) -> Result<Option<Acceptance>, CoreError> {
    let r = store
        .get_with(NS_ACCEPT, key, AcceptanceRecord::decode)
        .await?;
    Ok(r.map(|AcceptanceRecord::V1(a)| a))
}

/// Store `a` for chat `key`; the default is no record.
#[cfg_attr(not(test), allow(dead_code))] // for the sync handlers
pub(crate) async fn put_acceptance<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
    a: &Acceptance,
) -> Result<(), CoreError> {
    if *a == Acceptance::default() {
        return store.delete(NS_ACCEPT, key).await;
    }
    let bytes = AcceptanceRecord::V1(a.clone()).encode()?;
    store.put_encoded(NS_ACCEPT, key, &bytes).await
}

/// The inputs of [`desktop_rule`].
pub(crate) struct RuleInput {
    pub is_me: bool,
    pub direct: bool,
    /// `removalStage` is set.
    pub removed: bool,
    /// The message request was accepted.
    pub response_accept: bool,
    /// Direct: a system contact or profile sharing. Group: the adder is a
    /// trusted contact.
    pub trusted: bool,
    /// We sent a message in the chat.
    pub sent: bool,
    /// The chat has no messages.
    pub empty: bool,
    pub profile_sharing: bool,
}

/// Desktop `isConversationAccepted` (`util/isConversationAccepted.dom.ts`
/// L21-122), in its order. Its pending-join-request and
/// messages-before-message-requests inputs are not kept (signal-facts 7.1).
pub(crate) fn desktop_rule(i: &RuleInput) -> bool {
    if i.is_me {
        return true;
    }
    if i.removed {
        return false;
    }
    i.response_accept
        || i.trusted
        || i.sent
        // `isEmptyPrivateConvo`, `isEmptyWhitelistedGroup`.
        || (i.empty && (i.direct || i.profile_sharing))
}

/// Desktop `isInSystemContacts`: the contact sync gave `sid` a system
/// name. An unreadable record counts as no.
pub(crate) async fn is_system_contact<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    sid: &str,
) -> Result<bool, CoreError> {
    let named = |n: &Option<String>| n.as_deref().is_some_and(|s| !s.is_empty());
    match get_contact(store, sid).await {
        Ok(Some(c)) => Ok(named(&c.system_given) || named(&c.system_family)),
        Ok(None) | Err(CoreError::Decode(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Desktop `isTrustedContact`: ourselves (`me`), a system contact, or a
/// contact we share our profile with. An unreadable acceptance record
/// gives no profile sharing.
pub(crate) async fn is_trusted_contact<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: &str,
    sid: &str,
) -> Result<bool, CoreError> {
    if sid == me || is_system_contact(store, sid).await? {
        return Ok(true);
    }
    match get_acceptance(store, sid).await {
        Ok(a) => Ok(a.is_some_and(|a| a.profile_sharing)),
        Err(CoreError::Decode(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether chat `conv_id` counts as accepted ([`desktop_rule`]); `me` is
/// our ACI service id string, `sent` whether we sent a message there.
/// Reads only.
pub(crate) async fn is_accepted<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: &str,
    conv_id: &str,
    kind: ConversationKind,
    sent: bool,
) -> Result<bool, CoreError> {
    if conv_id == me {
        return Ok(true);
    }
    let a = match get_acceptance(store, conv_id).await {
        Ok(a) => a.unwrap_or_default(),
        Err(CoreError::Decode(_)) => return Ok(false),
        Err(e) => return Err(e),
    };
    // No messages: no conversation record, none with a message time, or
    // deleted on the phone. No listing. An unreadable record is not empty.
    let empty = a.cleared
        || match get_conversation(store, conv_id).await {
            Ok(c) => c.is_none_or(|c| c.last_ts == 0),
            Err(CoreError::Decode(_)) => false,
            Err(e) => return Err(e),
        };
    let direct = kind == ConversationKind::Direct;
    let trusted = if direct {
        a.profile_sharing || is_system_contact(store, conv_id).await?
    } else {
        match a.added_by {
            Some(adder) => is_trusted_contact(store, me, &adder.service_id_string()).await?,
            None => false,
        }
    };
    Ok(desktop_rule(&RuleInput {
        is_me: false,
        direct,
        removed: a.removal_stage.is_some(),
        response_accept: a.response == Some(MrrType::Accept),
        trusted,
        sent,
        empty,
        profile_sharing: a.profile_sharing,
    }))
}

#[cfg(test)]
mod tests;
