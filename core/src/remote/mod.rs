// SPDX-License-Identifier: AGPL-3.0-only

//! Browser side of the vault protocol (`docs/protocol/vault.md`): the browser
//! keeps no user data and reads and writes all state in the vault's container
//! through a Noise channel carried by a relay mailbox.
//!
//! - [`MailboxTransport`]: the mailbox WebSocket (binary frames), implemented
//!   by `wasm::WsTransport` in the browser and by a tokio-tungstenite client
//!   in the native tests.
//! - [`rpc::Rpc`]: Noise transport, chunking and request/response matching.
//!   Before the vault reports `Approved` and the user confirmed the code in
//!   the browser, only `OpenSession`, `Ping` and `Close` are sent.
//! - [`RemoteBackend`]: a [`crate::store::KvBackend`] over that channel with a
//!   RAM write-back cache. Reads hit the cache, then the vault; writes are
//!   buffered; `flush` sends them in order and then `Commit`, resolving once the
//!   vault answered `Committed`. Nothing is ever written to local storage.

mod backend;
pub(crate) mod rpc;
#[cfg(test)]
pub(crate) mod testkit;
#[cfg(test)]
pub(crate) mod tests;

use crate::CoreError;
use async_trait::async_trait;

pub use backend::RemoteBackend;
pub(crate) use rpc::handshake;
pub use rpc::mailbox_url;

/// A relay mailbox WebSocket: one binary frame per Noise message.
#[async_trait(?Send)]
pub trait MailboxTransport {
    async fn send(&self, frame: &[u8]) -> Result<(), CoreError>;
    /// Next binary frame; `None` once the socket is closed.
    async fn recv(&self) -> Result<Option<Vec<u8>>, CoreError>;
    /// Close the socket (idempotent); pending and later `recv` calls end.
    fn close(&self);
}

/// Seconds between keepalive pings (protocol: at least every 30 s).
pub const PING_INTERVAL_MS: u64 = 30_000;

/// Error message of a denied `OpenSession`.
pub(crate) const DENIED: &str = "pairing denied on the vault";

/// Send `OpenSession` and wait for the user's decision on the vault. `Ok` means
/// the vault answered `Approved`; the caller opens the channel for store
/// requests ([`rpc::Rpc::set_approved`]) only once the user also confirmed the
/// code in the browser.
pub(crate) async fn open_session(rpc: &rpc::Rpc, device_name: &str) -> Result<(), CoreError> {
    use vault_proto::{RequestBody, ResponseBody};
    match rpc
        .call(RequestBody::OpenSession {
            device_name: device_name.to_string(),
        })
        .await?
    {
        ResponseBody::Approved => Ok(()),
        ResponseBody::Denied => Err(CoreError::Protocol(DENIED.into())),
        _ => Err(CoreError::Protocol(
            "unexpected answer to OpenSession".into(),
        )),
    }
}
