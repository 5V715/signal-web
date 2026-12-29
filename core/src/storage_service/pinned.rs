// SPDX-License-Identifier: AGPL-3.0-only

//! The pinned chats (signal-facts §7.8): the conversation ids the
//! ACCOUNT record's `pinnedConversations` names, in its order
//! ([`super::records::pinned_ids`]), kept in the vault as a
//! [`PinnedRecord`] next to the stored manifest version. The phone's pins
//! arrive with each sync; signal-web's own pin or unpin is written to the
//! storage service first ([`super::sync::run_pin`], signal-facts §7.9) and
//! stored here only after the server took it.
//!
//! An id is a contact's ACI (ours for Note to Self) or a group's `g:` id
//! ([`crate::receive::group_conversation_id`]); nothing else of the
//! account record is kept (no master key, no e164).

use std::collections::BTreeSet;
use std::fmt;
use zeroize::Zeroizing;

use libsignal_core::Aci;

use super::records::{is_reserved, is_valid_uuid};
use crate::CoreError;
use crate::model::{Layout, V1, encode_tagged, exact, record_err, record_layout, unknown_version};
use crate::store::{EncryptedStore, KvBackend};

/// Most pins kept: the first `MAX_PINNED` distinct valid pins in the
/// record's order, the rest ignored. Desktop's merge has no cap
/// (storageRecordOps.preload.ts L2025-2136); this is a safety bound
/// against a hostile record. 32 is eight times Desktop's and the phones'
/// pin limit (`global.pinnedChatLimit`, default 4), so a raised remote
/// limit still fits, while the vault record stays small (32 × 66 bytes at
/// most) and an index fits in one byte.
pub(crate) const MAX_PINNED: usize = 32;

/// Client key (namespace [`crate::client::NS`]) of the [`PinnedRecord`].
pub(crate) const K_PINNED: &str = "storage-pinned";

const WHAT: &str = "storage pinned";

/// The pinned conversation ids, in the account's order. `V1` is postcard
/// discriminant 1 followed by the ids; there is no M1 layout. Decoding is
/// strict: at most [`MAX_PINNED`] ids, each an [`is_pin_id`], none twice,
/// no trailing bytes. `Debug` prints the count only.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum PinnedRecord {
    V1 { ids: Vec<String> },
}

impl fmt::Debug for PinnedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::V1 { ids } = self;
        f.debug_struct("PinnedRecord::V1")
            .field("count", &ids.len())
            .finish()
    }
}

/// Whether `ids` is a list [`PinnedRecord`] holds.
fn valid_list<S: AsRef<str>>(ids: &[S]) -> bool {
    let mut seen = BTreeSet::new();
    ids.len() <= MAX_PINNED
        && ids
            .iter()
            .all(|id| is_pin_id(id.as_ref()) && seen.insert(id.as_ref()))
}

impl PinnedRecord {
    /// Refuses a list that [`Self::decode`] would refuse.
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 { ids } = self;
        if !valid_list(ids) {
            return Err(CoreError::Storage(format!("{WHAT} record: invalid ids")));
        }
        encode_tagged(WHAT, V1, ids)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => {
                let ids: Vec<&str> = exact(WHAT, &bytes[1..])?;
                if !valid_list(&ids) {
                    return Err(record_err(WHAT, "invalid ids"));
                }
                Ok(Self::V1 {
                    ids: ids.into_iter().map(str::to_owned).collect(),
                })
            }
            Layout::Version(tag) => Err(unknown_version(WHAT, tag)),
            Layout::M1 => Err(record_err(WHAT, "not a versioned record")),
        }
    }
}

/// A pinned conversation id: a canonical ACI string
/// (`Aci::service_id_string`, lowercase, no prefix) of a UUID Desktop's
/// `isValidUuid` accepts and not a reserved one (as
/// [`super::records::pinned_ids`] produces), or `g:` + 64 lowercase hex
/// digits.
pub(crate) fn is_pin_id(id: &str) -> bool {
    if let Some(hex) = id.strip_prefix("g:") {
        return hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    }
    Aci::parse_from_service_id_string(id).is_some_and(|aci| {
        is_valid_uuid(aci.into()) && !is_reserved(aci) && aci.service_id_string() == id
    })
}

/// The stored pins; `None` when there is no record or it does not decode
/// (no pins read yet). A storage error is returned.
pub(crate) async fn load_pinned<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Option<Vec<String>>, CoreError> {
    match store
        .get_with(crate::client::NS, K_PINNED, PinnedRecord::decode)
        .await
    {
        Ok(Some(PinnedRecord::V1 { ids })) => Ok(Some(ids)),
        Ok(None) | Err(CoreError::Decode(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Stage `ids` as the stored pins (buffered; the caller holds the persist
/// lock and commits).
pub(crate) async fn store_pinned<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    ids: &[String],
) -> Result<(), CoreError> {
    let bytes = PinnedRecord::V1 { ids: ids.to_vec() }.encode()?;
    store.put_encoded(crate::client::NS, K_PINNED, &bytes).await
}

/// The index of `conv_id` in `ids` (an exact match: both are canonical).
pub(crate) fn pin_index(ids: &[String], conv_id: &str) -> Option<u8> {
    ids.iter()
        .position(|id| id == conv_id)
        .and_then(|n| u8::try_from(n).ok())
}
