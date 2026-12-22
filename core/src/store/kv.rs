// SPDX-License-Identifier: AGPL-3.0-only

use crate::CoreError;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

/// Raw byte key/value backend (IndexedDB on wasm, memory in tests).
/// `?Send`: wasm has no threads and libsignal's store traits are `?Send`.
#[async_trait::async_trait(?Send)]
pub trait KvBackend {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError>;
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError>;
    /// Atomically store `v` at `k` only if `k` is absent; returns whether it was
    /// stored. (IndexedDB: `add`, which fails on an existing key.)
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError>;
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError>;
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError>;
    async fn clear(&self) -> Result<(), CoreError>;
    /// Make every earlier write durable. Local backends write through, so the
    /// default does nothing; the remote (vault) backend buffers writes and
    /// commits them here, resolving only once the vault confirmed the commit.
    async fn flush(&self) -> Result<(), CoreError> {
        Ok(())
    }
    /// Forget the in-memory copy of `k`, if the backend keeps one (the
    /// vault's RAM cache); the stored value is untouched. Local backends
    /// keep no copy, so the default does nothing.
    fn evict(&self, _k: &[u8]) {}
    /// Load `keys` into the in-memory copy, if the backend keeps one, so
    /// that later reads and `put_if_absent`s of them are answered locally
    /// (the vault: at most [`PREFETCH_IN_FLIGHT`] reads in flight at once,
    /// so about `keys / PREFETCH_IN_FLIGHT` round trips). Local backends
    /// answer every read locally anyway: the default does nothing.
    async fn prefetch(&self, _keys: &[Vec<u8>]) -> Result<(), CoreError> {
        Ok(())
    }
    /// A count of evictions from the in-memory copy so far (every `evict`
    /// and every eviction the backend does on its own). Unchanged between
    /// two reads means nothing prefetched in between has left it. Local
    /// backends keep no copy: always 0.
    fn evictions(&self) -> u64 {
        0
    }
}

/// Most reads one [`KvBackend::prefetch`] keeps in flight (the relay and
/// mailbox limits on pipelined requests are not specified; `flush` already
/// pipelines a whole commit, this stays well below that).
pub const PREFETCH_IN_FLIGHT: usize = 64;

/// In-memory backend for tests. Cloning yields another handle to the same data
/// (like a cheap IndexedDB connection), so tests can keep inspecting it.
#[derive(Clone, Default)]
pub struct MemoryBackend {
    map: Rc<RefCell<BTreeMap<Vec<u8>, Vec<u8>>>>,
    #[cfg(test)]
    flushes: Rc<std::cell::Cell<usize>>,
    #[cfg(test)]
    fail_flush: Rc<std::cell::Cell<bool>>,
    #[cfg(test)]
    yield_gets: Rc<std::cell::Cell<usize>>,
}

impl MemoryBackend {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test-only: number of successful `flush` calls.
    #[cfg(test)]
    pub(crate) fn flush_count(&self) -> usize {
        self.flushes.get()
    }

    /// Test-only: make `flush` fail (a vault commit that does not happen).
    #[cfg(test)]
    pub(crate) fn set_fail_flush(&self, fail: bool) {
        self.fail_flush.set(fail);
    }

    /// Test-only: the next `n` gets each yield once to the executor before
    /// they answer (another task may run in between, as with a real
    /// backend).
    #[cfg(test)]
    pub(crate) fn yield_next_gets(&self, n: usize) {
        self.yield_gets.set(n);
    }

    /// Test-only: every raw (key, value) pair currently stored.
    #[cfg(test)]
    pub(crate) fn raw_entries(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.map
            .borrow()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

#[async_trait::async_trait(?Send)]
impl KvBackend for MemoryBackend {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        #[cfg(test)]
        if self.yield_gets.get() > 0 {
            self.yield_gets.set(self.yield_gets.get() - 1);
            let mut yielded = false;
            futures::future::poll_fn(|cx| {
                if yielded {
                    std::task::Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
        }
        Ok(self.map.borrow().get(k).cloned())
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        self.map.borrow_mut().insert(k.to_vec(), v.to_vec());
        Ok(())
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        let mut m = self.map.borrow_mut();
        if m.contains_key(k) {
            return Ok(false);
        }
        m.insert(k.to_vec(), v.to_vec());
        Ok(true)
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.map.borrow_mut().remove(k);
        Ok(())
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        Ok(self
            .map
            .borrow()
            .range(p.to_vec()..)
            .take_while(|(k, _)| k.starts_with(p))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.map.borrow_mut().clear();
        Ok(())
    }
    #[cfg(test)]
    async fn flush(&self) -> Result<(), CoreError> {
        if self.fail_flush.get() {
            return Err(CoreError::Storage("injected commit failure".into()));
        }
        self.flushes.set(self.flushes.get() + 1);
        Ok(())
    }
}
