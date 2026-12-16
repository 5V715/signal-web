// SPDX-License-Identifier: AGPL-3.0-only
//! [`KvBackend`] over the vault: a thin newtype around
//! [`vault_client::RemoteBackend`] (RAM write-back cache over the Noise channel;
//! nothing is written locally). [`KvBackend::flush`] is the vault commit
//! ([`vault_client::RemoteBackend::flush_commit`]): it resolves only once the
//! vault answered `Committed`, and a failure ends the vault session.
//!
//! [`KvBackend::evict`] is [`RemoteBackend::evict`], which does nothing while
//! a flush runs or `put_if_absent` writes are staged at the vault. So every
//! evicted key is also remembered and evicted again after the next
//! successful flush: a value read in such a window leaves the cache at the
//! next commit at the latest.

use super::KvBackend;
use super::kv::PREFETCH_IN_FLIGHT;
use crate::CoreError;
use async_trait::async_trait;
use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;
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
/// Clones share the backend and the keys to evict again.
#[derive(Clone)]
pub struct VaultKv {
    remote: RemoteBackend,
    /// Keys evicted since the last successful flush (see the module docs).
    evicted: Rc<RefCell<BTreeSet<Vec<u8>>>>,
    /// Every eviction so far ([`KvBackend::evictions`]).
    evictions: Rc<Cell<u64>>,
}

impl VaultKv {
    pub fn new(remote: RemoteBackend) -> Self {
        Self {
            remote,
            evicted: Rc::default(),
            evictions: Rc::default(),
        }
    }

    /// The underlying vault-client backend.
    pub fn remote(&self) -> &RemoteBackend {
        &self.remote
    }
}

#[async_trait(?Send)]
impl KvBackend for VaultKv {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.remote.get(k).await.map_err(vault_err)
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        self.remote.put(k, v).await.map_err(vault_err)
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        self.remote.put_if_absent(k, v).await.map_err(vault_err)
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.remote.delete(k).await.map_err(vault_err)
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.remote.scan_prefix(p).await.map_err(vault_err)
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.remote.clear().await.map_err(vault_err)
    }
    /// Send the buffered writes and `Commit`; durable once this returns `Ok`.
    async fn flush(&self) -> Result<(), CoreError> {
        self.remote.flush_commit().await.map_err(vault_err)?;
        // No await from here on: nothing can start a flush or stage a write
        // before these evictions ran.
        let keys = std::mem::take(&mut *self.evicted.borrow_mut());
        if !keys.is_empty() {
            self.evictions.set(self.evictions.get() + 1);
        }
        for k in keys {
            self.remote.evict(&k);
        }
        Ok(())
    }
    fn evict(&self, k: &[u8]) {
        self.evictions.set(self.evictions.get() + 1);
        self.remote.evict(k);
        self.evicted.borrow_mut().insert(k.to_vec());
    }
    /// One `get` per key, at most [`PREFETCH_IN_FLIGHT`] in flight (the
    /// vault channel pipelines them). Each answer lands in the client's
    /// cache (known keys are answered from it without a call); the copies
    /// returned here are wiped.
    async fn prefetch(&self, keys: &[Vec<u8>]) -> Result<(), CoreError> {
        use futures::stream::{self, StreamExt, TryStreamExt};
        stream::iter(keys.iter().map(|k| self.remote.get(k)))
            .buffer_unordered(PREFETCH_IN_FLIGHT)
            .map_err(vault_err)
            .try_for_each(|v| {
                drop(v.map(zeroize::Zeroizing::new));
                futures::future::ready(Ok(()))
            })
            .await
    }
    fn evictions(&self) -> u64 {
        self.evictions.get()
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
