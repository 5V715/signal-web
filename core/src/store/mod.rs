// SPDX-License-Identifier: AGPL-3.0-only
//! Typed key/value store over a [`KvBackend`], in one of two modes.
//!
//! **Transparent** (the browser, over [`VaultKv`], the vault session's backend): physical key
//! `ns ‖ 0x00 ‖ key`, value = postcard. The browser holds no storage key: the
//! vault encrypts at rest, and sees logical key names (it is the user's own
//! trusted device). The rest of this comment describes the **sealed** mode
//! (native tests and tools only; no passphrase reaches the browser build's API).
//!
//! Sealed mode: logical (namespace, key) pairs are hashed
//! into opaque physical keys; values are AES-256-GCM sealed and carry their
//! logical key so `list` can recover it.
//!
//! # Threat model
//!
//! Protects secrets at rest against someone who can read the browser profile's
//! IndexedDB (stolen disk/profile copy, backup leak): without the passphrase
//! they see only random-looking keys and AES-256-GCM ciphertext. Values are
//! bound to their physical key via AAD, so records cannot be swapped between
//! keys, and the header (KDF params, salt) is bound into the DEK-wrap AAD.
//!
//! Out of scope: an attacker with *write* access to the profile's IndexedDB
//! can delete records or roll individual records, or the whole database, back
//! to an older valid snapshot, and this is not detectable: doing so would need
//! external monotonic state, and such an attacker could equally replace the
//! service-worker cache (i.e. the application code itself). Also out of scope:
//! a compromised running page/process (keys live in memory while unlocked),
//! and leakage of record count, namespace membership and value sizes.

pub mod crypto;
pub mod kv;
pub mod vault;

use crate::CoreError;
use crypto::{KdfParams, Key, SubKeys};
pub use kv::{KvBackend, MemoryBackend, PREFETCH_IN_FLIGHT};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
pub use vault::{VaultKv, vault_err};
use zeroize::Zeroizing;

const HDR_KEY: &[u8] = b"hdr";
const HDR_AAD: &[u8] = b"signal-web/v1/hdr";
const NS_TAG_LEN: usize = 16;

#[derive(Serialize, Deserialize)]
struct Header {
    v: u8,
    salt: [u8; crypto::SALT_LEN],
    params: KdfParams,
    /// nonce || AES-GCM(KEK, DEK), AAD = `header_aad(v, salt, params)`
    wrapped_dek: Vec<u8>,
}

/// AAD for the DEK wrap: binds the plaintext header fields to the ciphertext.
fn header_aad(v: u8, salt: &[u8; crypto::SALT_LEN], params: KdfParams) -> Vec<u8> {
    let mut aad = HDR_AAD.to_vec();
    aad.extend(postcard::to_allocvec(&(v, salt, params)).expect("header fields serialize"));
    aad
}

/// How records are protected.
enum Mode {
    /// Opaque keys, AES-256-GCM sealed values, DEK wrapped by a passphrase KEK
    /// (native tests and tools; the browser no longer holds a storage key).
    Sealed(SubKeys),
    /// Namespace-prefixed plaintext keys and postcard values, for a backend
    /// that is itself a trusted encrypted store (the vault, over a Noise
    /// channel): physical key = `ns ‖ 0x00 ‖ key`.
    Transparent,
}

pub struct EncryptedStore<B: KvBackend> {
    backend: B,
    mode: Mode,
}

fn storage<E: std::fmt::Display>(e: E) -> CoreError {
    CoreError::Storage(e.to_string())
}

/// `B: Clone` (backends are cheap handles) lets callers retry `unlock` after a
/// failure by passing `backend.clone()`.
impl<B: KvBackend + Clone> EncryptedStore<B> {
    pub async fn is_initialized(backend: &B) -> Result<bool, CoreError> {
        Ok(backend.get(HDR_KEY).await?.is_some())
    }

    /// Create a new store. Fails if a header already exists.
    pub async fn create(backend: B, passphrase: &str) -> Result<Self, CoreError> {
        Self::create_with(backend, passphrase, crypto::PRODUCTION_PARAMS).await
    }

    pub async fn unlock(backend: B, passphrase: &str) -> Result<Self, CoreError> {
        let raw = backend
            .get(HDR_KEY)
            .await?
            .ok_or_else(|| CoreError::Storage("store not initialized".into()))?;
        let hdr: Header = postcard::from_bytes(&raw).map_err(storage)?;
        if hdr.v != 1 {
            return Err(CoreError::Storage(format!(
                "unsupported header version {}",
                hdr.v
            )));
        }
        hdr.params.validate()?;
        let kek = crypto::derive_kek(passphrase, &hdr.salt, hdr.params)?;
        let dek = crypto::open(
            &kek,
            &header_aad(hdr.v, &hdr.salt, hdr.params),
            &hdr.wrapped_dek,
        )
        .ok_or(CoreError::BadPassphrase)?;
        let dek: Key = Zeroizing::new(
            <[u8; crypto::KEY_LEN]>::try_from(dek.as_slice())
                .map_err(|_| CoreError::Storage("bad DEK length".into()))?,
        );
        Ok(Self {
            backend,
            mode: Mode::Sealed(crypto::derive_subkeys(&dek)),
        })
    }

    /// Transparent mode over `backend` (see [`Mode::Transparent`]): no
    /// passphrase, no storage key; the backend provides confidentiality.
    pub fn transparent(backend: B) -> Self {
        Self {
            backend,
            mode: Mode::Transparent,
        }
    }

    /// Crate-private: tests inject a cheap profile; the public API cannot.
    pub(crate) async fn create_with(
        backend: B,
        passphrase: &str,
        params: KdfParams,
    ) -> Result<Self, CoreError> {
        if Self::is_initialized(&backend).await? {
            return Err(CoreError::Storage("store already exists".into()));
        }
        let salt = crypto::random_bytes::<{ crypto::SALT_LEN }>();
        let kek = crypto::derive_kek(passphrase, &salt, params)?;
        let dek = crypto::new_key();
        let hdr = Header {
            v: 1,
            salt,
            params,
            wrapped_dek: crypto::seal(&kek, &header_aad(1, &salt, params), &*dek)?,
        };
        let bytes = postcard::to_allocvec(&hdr).map_err(storage)?;
        // Atomic: a concurrent create can never overwrite an existing header.
        if !backend.put_if_absent(HDR_KEY, &bytes).await? {
            return Err(CoreError::Storage("store already exists".into()));
        }
        Ok(Self {
            backend,
            mode: Mode::Sealed(crypto::derive_subkeys(&dek)),
        })
    }

    fn ns_tag(&self, mac: &Key, ns: &str) -> [u8; NS_TAG_LEN] {
        let full = crypto::hmac(mac, &[ns.as_bytes()]);
        full[..NS_TAG_LEN].try_into().expect("16 <= 32")
    }

    #[cfg(test)]
    pub(crate) fn backend_for_test(&self) -> B
    where
        B: Clone,
    {
        self.backend.clone()
    }

    /// The scan prefix of namespace `ns` (what [`Self::list`] scans).
    #[cfg(test)]
    pub(crate) fn scan_prefix_for_test(&self, ns: &str) -> Vec<u8> {
        match &self.mode {
            Mode::Sealed(keys) => self.ns_tag(&keys.mac, ns).to_vec(),
            Mode::Transparent => format!("{ns}\0").into_bytes(),
        }
    }

    #[cfg(test)]
    pub(crate) fn physical_key_for_test(&self, ns: &str, key: &str) -> Vec<u8> {
        self.physical_key(ns, key).expect("valid namespace")
    }

    fn physical_key(&self, ns: &str, key: &str) -> Result<Vec<u8>, CoreError> {
        match &self.mode {
            Mode::Sealed(keys) => {
                let mut k = self.ns_tag(&keys.mac, ns).to_vec();
                k.extend_from_slice(&crypto::hmac(
                    &keys.mac,
                    &[ns.as_bytes(), &[0], key.as_bytes()],
                ));
                Ok(k)
            }
            Mode::Transparent => {
                if ns.as_bytes().contains(&0) {
                    return Err(CoreError::Storage("namespace contains NUL".into()));
                }
                let mut k = Vec::with_capacity(ns.len() + 1 + key.len());
                k.extend_from_slice(ns.as_bytes());
                k.push(0);
                k.extend_from_slice(key.as_bytes());
                Ok(k)
            }
        }
    }

    pub async fn get<T: DeserializeOwned>(
        &self,
        ns: &str,
        key: &str,
    ) -> Result<Option<T>, CoreError> {
        self.get_with(ns, key, |v| postcard::from_bytes(v).map_err(storage))
            .await
    }

    /// Like [`get`](Self::get), with the value's postcard bytes decoded by
    /// `decode` (for values with more than one layout, e.g. versioned
    /// records with a legacy fallback).
    pub async fn get_with<T>(
        &self,
        ns: &str,
        key: &str,
        decode: impl FnOnce(&[u8]) -> Result<T, CoreError>,
    ) -> Result<Option<T>, CoreError> {
        let pk = self.physical_key(ns, key)?;
        match self.backend.get(&pk).await? {
            None => Ok(None),
            Some(blob) => {
                let blob = Zeroizing::new(blob);
                let (k, v) = self.decode(&pk, &blob, decode)?;
                if let Some(k) = k
                    && k != key
                {
                    return Err(CoreError::Storage("record key mismatch".into()));
                }
                Ok(Some(v))
            }
        }
    }

    fn seal_record<T: Serialize>(
        &self,
        pk: &[u8],
        key: &str,
        value: &T,
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        match &self.mode {
            // The record bytes are the secret itself: wiped when dropped.
            Mode::Transparent => postcard::to_allocvec(value)
                .map(Zeroizing::new)
                .map_err(storage),
            Mode::Sealed(keys) => {
                // Exact-size buffer: no reallocation, so no stale plaintext copies are left behind.
                let n = postcard::experimental::serialized_size(&(key, value)).map_err(storage)?;
                let mut plain = Zeroizing::new(vec![0u8; n]);
                postcard::to_slice(&(key, value), &mut plain).map_err(storage)?;
                crypto::seal(&keys.enc, pk, &plain).map(Zeroizing::new)
            }
        }
    }

    pub async fn put<T: Serialize>(&self, ns: &str, key: &str, value: &T) -> Result<(), CoreError> {
        let pk = self.physical_key(ns, key)?;
        let blob = self.seal_record(&pk, key, value)?;
        self.backend.put(&pk, &blob).await
    }

    /// Store a value that is already postcard-encoded (`value` is written
    /// as the value bytes, not wrapped again): for types that are encoded by
    /// their own code instead of a `Serialize` impl. Reads back with
    /// [`get_with`](Self::get_with) / [`list_with`](Self::list_with).
    pub async fn put_encoded(&self, ns: &str, key: &str, value: &[u8]) -> Result<(), CoreError> {
        let pk = self.physical_key(ns, key)?;
        let blob = self.seal_encoded(&pk, key, value)?;
        self.backend.put(&pk, &blob).await
    }

    /// [`put_encoded`](Self::put_encoded), only if the key is absent (atomic
    /// in the backend). Returns whether the value was written.
    pub async fn put_encoded_if_absent(
        &self,
        ns: &str,
        key: &str,
        value: &[u8],
    ) -> Result<bool, CoreError> {
        let pk = self.physical_key(ns, key)?;
        let blob = self.seal_encoded(&pk, key, value)?;
        self.backend.put_if_absent(&pk, &blob).await
    }

    /// The stored bytes of an already postcard-encoded value.
    fn seal_encoded(
        &self,
        pk: &[u8],
        key: &str,
        value: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        Ok(match &self.mode {
            Mode::Transparent => Zeroizing::new(value.to_vec()),
            Mode::Sealed(keys) => {
                // postcard `(key, value)` = postcard(key) ‖ value bytes.
                let n = postcard::experimental::serialized_size(&key).map_err(storage)?;
                let mut plain = Zeroizing::new(vec![0u8; n + value.len()]);
                postcard::to_slice(&key, &mut plain[..n]).map_err(storage)?;
                plain[n..].copy_from_slice(value);
                Zeroizing::new(crypto::seal(&keys.enc, pk, &plain)?)
            }
        })
    }

    /// Store only if the key is absent (atomic in the backend). Returns whether
    /// the value was written.
    pub async fn put_if_absent<T: Serialize>(
        &self,
        ns: &str,
        key: &str,
        value: &T,
    ) -> Result<bool, CoreError> {
        let pk = self.physical_key(ns, key)?;
        let blob = self.seal_record(&pk, key, value)?;
        self.backend.put_if_absent(&pk, &blob).await
    }

    pub async fn delete(&self, ns: &str, key: &str) -> Result<(), CoreError> {
        self.backend.delete(&self.physical_key(ns, key)?).await
    }

    pub async fn list<T: DeserializeOwned>(&self, ns: &str) -> Result<Vec<(String, T)>, CoreError> {
        self.list_with(ns, |v| postcard::from_bytes(v).map_err(storage))
            .await
    }

    /// Like [`list`](Self::list), with each value's postcard bytes decoded by
    /// `decode` (see [`get_with`](Self::get_with)).
    pub async fn list_with<T>(
        &self,
        ns: &str,
        mut decode: impl FnMut(&[u8]) -> Result<T, CoreError>,
    ) -> Result<Vec<(String, T)>, CoreError> {
        let prefix = match &self.mode {
            Mode::Sealed(keys) => self.ns_tag(&keys.mac, ns).to_vec(),
            Mode::Transparent => {
                let mut p = self.physical_key(ns, "")?;
                p.truncate(ns.len() + 1);
                p
            }
        };
        let mut out = Vec::new();
        for (pk, blob) in self.backend.scan_prefix(&prefix).await? {
            let blob = Zeroizing::new(blob);
            let (k, v) = self.decode(&pk, &blob, &mut decode)?;
            let k = match k {
                Some(k) => k,
                None => String::from_utf8(pk[prefix.len()..].to_vec())
                    .map_err(|_| CoreError::Storage("record key is not UTF-8".into()))?,
            };
            out.push((k, v));
        }
        Ok(out)
    }

    /// [`list_with`](Self::list_with) that **skips** a record that cannot be
    /// read (damaged, not decryptable, or `decode` fails) instead of failing
    /// the whole listing; a backend error still fails it. For index rebuilds,
    /// where one bad record must not hide the others. Which records were
    /// skipped is not reported (it would name content).
    pub async fn list_with_lenient<T>(
        &self,
        ns: &str,
        mut decode: impl FnMut(&[u8]) -> Result<T, CoreError>,
    ) -> Result<Vec<(String, T)>, CoreError> {
        let prefix = match &self.mode {
            Mode::Sealed(keys) => self.ns_tag(&keys.mac, ns).to_vec(),
            Mode::Transparent => {
                let mut p = self.physical_key(ns, "")?;
                p.truncate(ns.len() + 1);
                p
            }
        };
        let mut out = Vec::new();
        for (pk, blob) in self.backend.scan_prefix(&prefix).await? {
            let blob = Zeroizing::new(blob);
            let Ok((k, v)) = self.decode(&pk, &blob, &mut decode) else {
                continue;
            };
            let Some(k) = k.or_else(|| String::from_utf8(pk[prefix.len()..].to_vec()).ok()) else {
                continue;
            };
            out.push((k, v));
        }
        Ok(out)
    }

    /// The logical key is recovered from the record itself in sealed mode
    /// (`Some`); in transparent mode it is part of the physical key (`None`).
    /// `value` decodes the value's postcard bytes.
    fn decode<T>(
        &self,
        pk: &[u8],
        blob: &[u8],
        value: impl FnOnce(&[u8]) -> Result<T, CoreError>,
    ) -> Result<(Option<String>, T), CoreError> {
        match &self.mode {
            Mode::Transparent => Ok((None, value(blob)?)),
            Mode::Sealed(keys) => {
                let plain = crypto::open(&keys.enc, pk, blob)
                    .ok_or_else(|| CoreError::Storage("record failed authentication".into()))?;
                // The sealed plaintext is postcard `(key, value)`.
                let (k, rest): (String, &[u8]) =
                    postcard::take_from_bytes(&plain).map_err(storage)?;
                Ok((Some(k), value(rest)?))
            }
        }
    }

    /// Drop the backend's in-memory copy of (`ns`, `key`) (see
    /// [`KvBackend::evict`]); the stored record stays.
    pub fn evict(&self, ns: &str, key: &str) {
        if let Ok(pk) = self.physical_key(ns, key) {
            self.backend.evict(&pk);
        }
    }

    /// Load the records at `keys` (namespace, key) into the backend's
    /// in-memory copy (see [`KvBackend::prefetch`]); nothing is decoded.
    pub async fn prefetch(&self, keys: &[(&str, &str)]) -> Result<(), CoreError> {
        let pks = keys
            .iter()
            .map(|(ns, key)| self.physical_key(ns, key))
            .collect::<Result<Vec<_>, _>>()?;
        self.backend.prefetch(&pks).await
    }

    /// [`KvBackend::evictions`] of the backend.
    pub fn evictions(&self) -> u64 {
        self.backend.evictions()
    }

    /// Make earlier writes durable (a vault commit for the remote backend;
    /// local backends write through).
    pub async fn flush(&self) -> Result<(), CoreError> {
        self.backend.flush().await
    }

    /// Clear the backend (header included) and drop (zeroize) in-memory keys.
    pub async fn wipe(self) -> Result<(), CoreError> {
        self.backend.clear().await?;
        self.backend.flush().await
        // Sealed keys zeroize on drop.
    }

    /// Clear the backend (header included) through a shared handle, for when
    /// other `Rc` clones exist (e.g. held by [`crate::stores::ProtocolStores`]).
    /// In-memory keys are zeroized only when the last handle drops; the caller
    /// must stop writing through any handle afterwards (writes would create
    /// orphan records that can never be read without the header).
    pub async fn wipe_shared(&self) -> Result<(), CoreError> {
        self.backend.clear().await?;
        self.backend.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::TEST_PARAMS;
    use futures::executor::block_on;

    const PASSPHRASE: &str = "correct-horse-PASSPHRASE-xyz";

    fn new_store() -> EncryptedStore<MemoryBackend> {
        block_on(EncryptedStore::create_with(
            MemoryBackend::new(),
            PASSPHRASE,
            TEST_PARAMS,
        ))
        .unwrap()
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn put_get_roundtrip() {
        let s = new_store();
        block_on(async {
            s.put("ns", "k", &vec![1u32, 2, 3]).await.unwrap();
            assert_eq!(
                s.get::<Vec<u32>>("ns", "k").await.unwrap(),
                Some(vec![1, 2, 3])
            );
            assert_eq!(s.get::<Vec<u32>>("ns", "missing").await.unwrap(), None);
            s.delete("ns", "k").await.unwrap();
            assert_eq!(s.get::<Vec<u32>>("ns", "k").await.unwrap(), None);
        });
    }

    #[test]
    fn keys_are_opaque_in_backend() {
        let s = new_store();
        block_on(s.put(
            "identity-keys",
            "alice@example",
            &"SECRET-VALUE-123".to_string(),
        ))
        .unwrap();
        let raw = s.backend.raw_entries();
        assert!(raw.len() >= 2);
        let needles: [&[u8]; 4] = [
            b"identity-keys",
            b"alice@example",
            b"SECRET-VALUE-123",
            PASSPHRASE.as_bytes(),
        ];
        for (k, v) in raw {
            for n in needles {
                assert!(!contains(&k, n), "plaintext in key");
                assert!(!contains(&v, n), "plaintext in value/header");
            }
        }
    }

    #[test]
    fn wrong_passphrase_is_rejected_and_store_unchanged() {
        let s = new_store();
        block_on(s.put("ns", "k", &7u8)).unwrap();
        let backend = s.backend.clone();
        let before = backend.raw_entries();
        let err = block_on(EncryptedStore::unlock(backend.clone(), "nope"))
            .err()
            .unwrap();
        assert!(matches!(err, CoreError::BadPassphrase));
        // The very backend handed to unlock is untouched.
        assert_eq!(backend.raw_entries(), before);
        // And a retry with the right passphrase on the same backend succeeds.
        let s2 = block_on(EncryptedStore::unlock(backend, PASSPHRASE)).unwrap();
        assert_eq!(block_on(s2.get::<u8>("ns", "k")).unwrap(), Some(7));
    }

    #[test]
    fn value_swapped_between_keys_fails_auth() {
        let s = new_store();
        block_on(async {
            s.put("ns", "a", &1u8).await.unwrap();
            s.put("ns", "b", &2u8).await.unwrap();
            let (ka, kb) = (
                s.physical_key_for_test("ns", "a"),
                s.physical_key_for_test("ns", "b"),
            );
            let vb = s.backend.get(&kb).await.unwrap().unwrap();
            s.backend.put(&ka, &vb).await.unwrap();
            assert!(s.get::<u8>("ns", "a").await.is_err());
            assert!(s.list::<u8>("ns").await.is_err());
        });
    }

    #[test]
    fn list_returns_only_namespace() {
        let s = new_store();
        block_on(async {
            s.put("one", "a", &1u8).await.unwrap();
            s.put("one", "b", &2u8).await.unwrap();
            s.put("two", "c", &3u8).await.unwrap();
            let mut l = s.list::<u8>("one").await.unwrap();
            l.sort();
            assert_eq!(l, vec![("a".to_string(), 1), ("b".to_string(), 2)]);
            assert_eq!(
                s.list::<u8>("two").await.unwrap(),
                vec![("c".to_string(), 3)]
            );
            assert!(s.list::<u8>("none").await.unwrap().is_empty());
        });
    }

    #[test]
    fn create_refuses_existing_store() {
        let s = new_store();
        block_on(s.put("ns", "k", &9u8)).unwrap();
        let b = s.backend.clone();
        let before = b.raw_entries();
        let err = block_on(EncryptedStore::create_with(b.clone(), "other", TEST_PARAMS)).err();
        assert!(matches!(err, Some(CoreError::Storage(_))));
        assert_eq!(b.raw_entries(), before);
        let s = block_on(EncryptedStore::unlock(b, PASSPHRASE)).unwrap();
        assert_eq!(block_on(s.get::<u8>("ns", "k")).unwrap(), Some(9));
    }

    #[test]
    fn put_if_absent_is_atomic_and_never_overwrites() {
        let b = MemoryBackend::new();
        block_on(async {
            assert!(b.put_if_absent(b"k", b"first").await.unwrap());
            assert!(!b.put_if_absent(b"k", b"second").await.unwrap());
            assert_eq!(b.get(b"k").await.unwrap(), Some(b"first".to_vec()));
        });
    }

    /// Backend whose `get` always reports "no header" (stale read, as in a race
    /// between two concurrent creates) so only `put_if_absent` can stop the overwrite.
    #[derive(Clone)]
    struct StaleGet(MemoryBackend);

    #[async_trait::async_trait(?Send)]
    impl KvBackend for StaleGet {
        async fn get(&self, _k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
            Ok(None)
        }
        async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
            self.0.put(k, v).await
        }
        async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
            self.0.put_if_absent(k, v).await
        }
        async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
            self.0.delete(k).await
        }
        async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
            self.0.scan_prefix(p).await
        }
        async fn clear(&self) -> Result<(), CoreError> {
            self.0.clear().await
        }
    }

    #[test]
    fn concurrent_create_cannot_overwrite_header() {
        let mem = MemoryBackend::new();
        block_on(EncryptedStore::create_with(
            StaleGet(mem.clone()),
            "first",
            TEST_PARAMS,
        ))
        .unwrap();
        let before = mem.raw_entries();
        let err = block_on(EncryptedStore::create_with(
            StaleGet(mem.clone()),
            "second",
            TEST_PARAMS,
        ))
        .err();
        assert!(matches!(err, Some(CoreError::Storage(_))));
        assert_eq!(mem.raw_entries(), before);
    }

    #[test]
    fn wipe_clears_backend_including_header() {
        let s = new_store();
        let b = s.backend.clone();
        block_on(s.put("ns", "k", &1u8)).unwrap();
        assert!(block_on(EncryptedStore::is_initialized(&b)).unwrap());
        block_on(s.wipe()).unwrap();
        assert!(b.raw_entries().is_empty());
        assert!(!block_on(EncryptedStore::is_initialized(&b)).unwrap());
    }

    #[test]
    fn wipe_shared_clears_backend_through_shared_handle() {
        let s = std::rc::Rc::new(new_store());
        let b = s.backend.clone();
        let other = s.clone();
        block_on(s.put("ns", "k", &1u8)).unwrap();
        block_on(other.wipe_shared()).unwrap();
        assert!(b.raw_entries().is_empty());
        assert!(!block_on(EncryptedStore::is_initialized(&b)).unwrap());
    }

    #[test]
    fn production_params_roundtrip_via_public_api() {
        let b = MemoryBackend::new();
        let s = block_on(EncryptedStore::create(b.clone(), "pw")).unwrap();
        block_on(s.put("ns", "k", &1u8)).unwrap();
        let hdr: Header =
            postcard::from_bytes(&block_on(b.get(HDR_KEY)).unwrap().unwrap()).unwrap();
        assert_eq!(hdr.params, crypto::PRODUCTION_PARAMS);
        let s = block_on(EncryptedStore::unlock(b, "pw")).unwrap();
        assert_eq!(block_on(s.get::<u8>("ns", "k")).unwrap(), Some(1));
    }

    fn rewrite_header(b: &MemoryBackend, f: impl FnOnce(&mut Header)) {
        let raw = block_on(b.get(HDR_KEY)).unwrap().unwrap();
        let mut h: Header = postcard::from_bytes(&raw).unwrap();
        f(&mut h);
        block_on(b.put(HDR_KEY, &postcard::to_allocvec(&h).unwrap())).unwrap();
    }

    #[test]
    fn header_param_bounds_enforced_on_all_targets() {
        for (m, t) in [(262_145, 1), (8, 11)] {
            let b = MemoryBackend::new();
            block_on(EncryptedStore::create_with(b.clone(), "pw", TEST_PARAMS)).unwrap();
            rewrite_header(&b, |h| {
                h.params.m = m;
                h.params.t = t;
            });
            let err = block_on(EncryptedStore::unlock(b, "pw")).err();
            assert!(matches!(err, Some(CoreError::Storage(_))), "m={m} t={t}");
        }
    }

    #[test]
    fn tampered_header_params_fail_unlock() {
        let b = MemoryBackend::new();
        block_on(EncryptedStore::create_with(b.clone(), "pw", TEST_PARAMS)).unwrap();
        rewrite_header(&b, |h| h.params.t += 1);
        let err = block_on(EncryptedStore::unlock(b, "pw")).err();
        assert!(matches!(err, Some(CoreError::BadPassphrase)));
    }

    #[test]
    fn header_aad_binds_version_salt_and_params() {
        let salt = [1u8; crypto::SALT_LEN];
        let base = header_aad(1, &salt, TEST_PARAMS);
        assert!(base.starts_with(HDR_AAD) && base.len() > HDR_AAD.len());
        let mut p2 = TEST_PARAMS;
        p2.t += 1;
        assert_ne!(base, header_aad(1, &salt, p2));
        assert_ne!(base, header_aad(2, &salt, TEST_PARAMS));
        assert_ne!(base, header_aad(1, &[2u8; crypto::SALT_LEN], TEST_PARAMS));
    }

    #[test]
    fn transparent_mode_layout_and_roundtrip() {
        let backend = MemoryBackend::new();
        let s = EncryptedStore::transparent(backend.clone());
        block_on(async {
            s.put("conv", "a", &7u8).await.unwrap();
        });
        // Physical key = ns ‖ 0x00 ‖ key; value = postcard of the value.
        assert_eq!(
            backend.raw_entries()[0],
            (b"conv\0a".to_vec(), postcard::to_allocvec(&7u8).unwrap())
        );
    }

    #[test]
    fn transparent_list_put_if_absent_delete_and_ns_isolation() {
        let s = EncryptedStore::transparent(MemoryBackend::new());
        block_on(async {
            s.put("one", "a", &1u8).await.unwrap();
            s.put("one", "b", &2u8).await.unwrap();
            s.put("one2", "c", &3u8).await.unwrap();
            let mut l = s.list::<u8>("one").await.unwrap();
            l.sort();
            assert_eq!(l, vec![("a".to_string(), 1), ("b".to_string(), 2)]);
            assert!(!s.put_if_absent("one", "a", &9u8).await.unwrap());
            assert!(s.put_if_absent("one", "z", &9u8).await.unwrap());
            s.delete("one", "a").await.unwrap();
            assert_eq!(s.get::<u8>("one", "a").await.unwrap(), None);
            assert_eq!(s.get::<u8>("one", "z").await.unwrap(), Some(9));
            assert!(s.put("bad\0ns", "k", &1u8).await.is_err());
            s.wipe_shared().await.unwrap();
            assert!(s.list::<u8>("one").await.unwrap().is_empty());
        });
    }
}
