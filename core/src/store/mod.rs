// SPDX-License-Identifier: AGPL-3.0-only
//! Encrypted-at-rest key/value store. Logical (namespace, key) pairs are hashed
//! into opaque physical keys; values are AES-256-GCM sealed and carry their
//! logical key so `list` can recover it.

pub mod crypto;
pub mod kv;

use crate::CoreError;
use crypto::{KdfParams, Key, SubKeys};
pub use kv::{KvBackend, MemoryBackend};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

const HDR_KEY: &[u8] = b"hdr";
const HDR_AAD: &[u8] = b"signal-web/v1/hdr";
const NS_TAG_LEN: usize = 16;

#[derive(Serialize, Deserialize)]
struct Header {
    v: u8,
    salt: [u8; crypto::SALT_LEN],
    params: KdfParams,
    /// nonce || AES-GCM(KEK, DEK), AAD = HDR_AAD
    wrapped_dek: Vec<u8>,
}

pub struct EncryptedStore<B: KvBackend> {
    backend: B,
    keys: SubKeys,
}

fn storage<E: std::fmt::Display>(e: E) -> CoreError {
    CoreError::Storage(e.to_string())
}

impl<B: KvBackend> EncryptedStore<B> {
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
        let dek = crypto::open(&kek, HDR_AAD, &hdr.wrapped_dek).ok_or(CoreError::BadPassphrase)?;
        let dek: Key = Zeroizing::new(
            <[u8; crypto::KEY_LEN]>::try_from(dek.as_slice())
                .map_err(|_| CoreError::Storage("bad DEK length".into()))?,
        );
        Ok(Self {
            backend,
            keys: crypto::derive_subkeys(&dek),
        })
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
            wrapped_dek: crypto::seal(&kek, HDR_AAD, &*dek)?,
        };
        let bytes = postcard::to_allocvec(&hdr).map_err(storage)?;
        backend.put(HDR_KEY, &bytes).await?;
        Ok(Self {
            backend,
            keys: crypto::derive_subkeys(&dek),
        })
    }

    fn ns_tag(&self, ns: &str) -> [u8; NS_TAG_LEN] {
        let full = crypto::hmac(&self.keys.mac, &[ns.as_bytes()]);
        full[..NS_TAG_LEN].try_into().expect("16 <= 32")
    }

    fn physical_key(&self, ns: &str, key: &str) -> Vec<u8> {
        let mut k = self.ns_tag(ns).to_vec();
        k.extend_from_slice(&crypto::hmac(
            &self.keys.mac,
            &[ns.as_bytes(), &[0], key.as_bytes()],
        ));
        k
    }

    pub async fn get<T: DeserializeOwned>(
        &self,
        ns: &str,
        key: &str,
    ) -> Result<Option<T>, CoreError> {
        let pk = self.physical_key(ns, key);
        match self.backend.get(&pk).await? {
            None => Ok(None),
            Some(blob) => {
                let (k, v) = self.decode::<T>(&pk, &blob)?;
                if k != key {
                    return Err(CoreError::Storage("record key mismatch".into()));
                }
                Ok(Some(v))
            }
        }
    }

    pub async fn put<T: Serialize>(&self, ns: &str, key: &str, value: &T) -> Result<(), CoreError> {
        let pk = self.physical_key(ns, key);
        let plain = Zeroizing::new(postcard::to_allocvec(&(key, value)).map_err(storage)?);
        let blob = crypto::seal(&self.keys.enc, &pk, &plain)?;
        self.backend.put(&pk, &blob).await
    }

    pub async fn delete(&self, ns: &str, key: &str) -> Result<(), CoreError> {
        self.backend.delete(&self.physical_key(ns, key)).await
    }

    pub async fn list<T: DeserializeOwned>(&self, ns: &str) -> Result<Vec<(String, T)>, CoreError> {
        let tag = self.ns_tag(ns);
        let mut out = Vec::new();
        for (pk, blob) in self.backend.scan_prefix(&tag).await? {
            out.push(self.decode::<T>(&pk, &blob)?);
        }
        Ok(out)
    }

    fn decode<T: DeserializeOwned>(
        &self,
        pk: &[u8],
        blob: &[u8],
    ) -> Result<(String, T), CoreError> {
        let plain = crypto::open(&self.keys.enc, pk, blob)
            .ok_or_else(|| CoreError::Storage("record failed authentication".into()))?;
        postcard::from_bytes(&plain).map_err(storage)
    }

    /// Clear the backend (header included) and drop (zeroize) in-memory keys.
    pub async fn wipe(self) -> Result<(), CoreError> {
        self.backend.clear().await
        // `self.keys` zeroizes on drop.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto::TEST_PARAMS;
    use futures::executor::block_on;

    fn new_store() -> EncryptedStore<MemoryBackend> {
        block_on(EncryptedStore::create_with(
            MemoryBackend::new(),
            "pw",
            TEST_PARAMS,
        ))
        .unwrap()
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

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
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
        for (k, v) in raw {
            for needle in [
                &b"identity-keys"[..],
                b"alice@example",
                b"SECRET-VALUE-123",
                b"pw",
            ] {
                if k != HDR_KEY {
                    assert!(!contains(&k, needle) && !contains(&v, needle));
                } else {
                    assert!(!contains(&v, b"SECRET-VALUE-123"));
                }
            }
        }
    }

    #[test]
    fn wrong_passphrase_is_rejected_and_store_unchanged() {
        let s = new_store();
        block_on(s.put("ns", "k", &7u8)).unwrap();
        let before = s.backend.raw_entries();
        let backend = s.backend;
        let err = block_on(EncryptedStore::unlock(backend, "nope"))
            .err()
            .unwrap();
        assert!(matches!(err, CoreError::BadPassphrase));
        // unlock consumed the backend; rebuild from the snapshot to prove nothing changed
        let b2 = MemoryBackend::new();
        block_on(async {
            for (k, v) in &before {
                b2.put(k, v).await.unwrap();
            }
        });
        let s2 = block_on(EncryptedStore::unlock(b2, "pw")).unwrap();
        assert_eq!(block_on(s2.get::<u8>("ns", "k")).unwrap(), Some(7));
        assert_eq!(s2.backend.raw_entries(), before);
    }

    #[test]
    fn value_swapped_between_keys_fails_auth() {
        let s = new_store();
        block_on(async {
            s.put("ns", "a", &1u8).await.unwrap();
            s.put("ns", "b", &2u8).await.unwrap();
            let (ka, kb) = (s.physical_key("ns", "a"), s.physical_key("ns", "b"));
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

    /// Shared handle so tests can keep inspecting the backend after the store takes it.
    #[derive(Clone, Default)]
    struct Shared(std::rc::Rc<MemoryBackend>);

    #[async_trait::async_trait(?Send)]
    impl KvBackend for Shared {
        async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
            self.0.get(k).await
        }
        async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
            self.0.put(k, v).await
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
    fn create_refuses_existing_store() {
        let b = Shared::default();
        let s = block_on(EncryptedStore::create_with(b.clone(), "pw", TEST_PARAMS)).unwrap();
        block_on(s.put("ns", "k", &9u8)).unwrap();
        let before = b.0.raw_entries();
        let err = block_on(EncryptedStore::create_with(b.clone(), "other", TEST_PARAMS)).err();
        assert!(matches!(err, Some(CoreError::Storage(_))));
        assert_eq!(b.0.raw_entries(), before);
        // original passphrase still opens it
        let s = block_on(EncryptedStore::unlock(b, "pw")).unwrap();
        assert_eq!(block_on(s.get::<u8>("ns", "k")).unwrap(), Some(9));
    }

    #[test]
    fn wipe_clears_backend_including_header() {
        let b = Shared::default();
        let s = block_on(EncryptedStore::create_with(b.clone(), "pw", TEST_PARAMS)).unwrap();
        block_on(s.put("ns", "k", &1u8)).unwrap();
        assert!(block_on(EncryptedStore::is_initialized(&b)).unwrap());
        block_on(s.wipe()).unwrap();
        assert!(b.0.raw_entries().is_empty());
        assert!(!block_on(EncryptedStore::is_initialized(&b)).unwrap());
    }

    #[test]
    fn production_params_roundtrip_via_public_api() {
        let b = Shared::default();
        let s = block_on(EncryptedStore::create(b.clone(), "pw")).unwrap();
        block_on(s.put("ns", "k", &1u8)).unwrap();
        let hdr: Header =
            postcard::from_bytes(&block_on(b.get(HDR_KEY)).unwrap().unwrap()).unwrap();
        assert_eq!(hdr.params, crypto::PRODUCTION_PARAMS);
        let s = block_on(EncryptedStore::unlock(b, "pw")).unwrap();
        assert_eq!(block_on(s.get::<u8>("ns", "k")).unwrap(), Some(1));
    }
}
