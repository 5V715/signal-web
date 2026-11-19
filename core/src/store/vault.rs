// SPDX-License-Identifier: AGPL-3.0-only
//! [`KvBackend`] over the vault: a thin newtype around
//! [`vault_client::RemoteBackend`] (RAM write-back cache over the Noise channel;
//! nothing is written locally). [`KvBackend::flush`] is the vault commit
//! ([`vault_client::RemoteBackend::flush_commit`]): it resolves only once the
//! vault answered `Committed`, and a failure ends the vault session.

use super::KvBackend;
use crate::CoreError;
use async_trait::async_trait;
use vault_client::{ClientError, ErrorKind, RemoteBackend};

/// Map a vault-client error onto [`CoreError`] with the same text
/// (`network error: ...`, `protocol error: ...`, `storage error: ...`).
pub fn vault_err(e: ClientError) -> CoreError {
    let m = e.message();
    match e.kind() {
        ErrorKind::Network => CoreError::Network(m),
        ErrorKind::Protocol => CoreError::Protocol(m),
        ErrorKind::Storage => CoreError::Storage(m),
    }
}

/// The browser's only backend: the vault session's [`RemoteBackend`].
#[derive(Clone)]
pub struct VaultKv(pub RemoteBackend);

impl VaultKv {
    /// The underlying vault-client backend.
    pub fn remote(&self) -> &RemoteBackend {
        &self.0
    }
}

#[async_trait(?Send)]
impl KvBackend for VaultKv {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.0.get(k).await.map_err(vault_err)
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        self.0.put(k, v).await.map_err(vault_err)
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        self.0.put_if_absent(k, v).await.map_err(vault_err)
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.0.delete(k).await.map_err(vault_err)
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.0.scan_prefix(p).await.map_err(vault_err)
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.0.clear().await.map_err(vault_err)
    }
    /// Send the buffered writes and `Commit`; durable once this returns `Ok`.
    async fn flush(&self) -> Result<(), CoreError> {
        self.0.flush_commit().await.map_err(vault_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_client::CloseReason;

    /// The texts the UI shows are those of the old in-tree vault client.
    #[test]
    fn error_texts_are_unchanged() {
        let cases = [
            (
                ClientError::BackendClosed,
                "storage error: vault session closed",
            ),
            (
                ClientError::CommitFailed(Box::new(ClientError::BackendClosed)),
                "storage error: vault session closed",
            ),
            (
                ClientError::Closed(CloseReason::Disconnected),
                "network error: vault session closed: disconnected",
            ),
            (
                ClientError::Transport("relay: connection failed".into()),
                "network error: relay: connection failed",
            ),
            (
                ClientError::Protocol("no code to confirm yet".into()),
                "protocol error: no code to confirm yet",
            ),
            (
                ClientError::Denied,
                "protocol error: pairing denied on the vault",
            ),
        ];
        for (e, text) in cases {
            assert_eq!(e.to_string(), text);
            assert_eq!(vault_err(e).to_string(), text);
        }
    }
}
