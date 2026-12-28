// SPDX-License-Identifier: AGPL-3.0-only

//! The typing indicators setting (signal-facts §11): the ACCOUNT record's
//! `typingIndicators` and the Configuration sync's, the last one received
//! winning, as Desktop's single `typingIndicators` item. Kept as its own
//! record in the client namespace (a `V1`-tagged `bool`), decoded
//! strictly. Absent or undecodable: off, Desktop's default
//! (`Settings.dom.ts` L9-11).

use crate::CoreError;
use crate::model::{V1, encode_tagged};
use crate::store::{EncryptedStore, KvBackend};

/// Client key (namespace [`crate::client::NS`]) of the setting.
pub(crate) const K_TYPING: &str = "storage-typing";

const WHAT: &str = "storage typing";

/// The stored setting; `None` when absent or undecodable.
pub(crate) async fn load_typing<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Option<bool>, CoreError> {
    match store
        .get_with(crate::client::NS, K_TYPING, |b| {
            crate::receive::decode_flag(WHAT, b)
        })
        .await
    {
        Err(CoreError::Decode(_)) => Ok(None),
        r => r,
    }
}

/// Store the setting (buffered: the caller holds the persist lock and
/// commits). The storage sync ([`super::sync`]) and the Configuration sync
/// (`Receiver::on_sync_message`) call it.
pub(crate) async fn store_typing<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    on: bool,
) -> Result<(), CoreError> {
    let bytes = encode_tagged(WHAT, V1, &on)?;
    store.put_encoded(crate::client::NS, K_TYPING, &bytes).await
}
