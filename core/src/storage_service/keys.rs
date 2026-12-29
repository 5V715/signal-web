// SPDX-License-Identifier: AGPL-3.0-only

//! The storage service key chain (research §1.4, Desktop
//! `ts/Crypto.node.ts` L224-271) and record opening (L628-650):
//!
//! ```text
//! master key     = provisioned master key, else HKDF-SHA256(AEP, salt none,
//!                  "20240801_SIGNAL_SVR_MASTER_KEY")            (ruling R3)
//! storage key    = HMAC-SHA256(master, "Storage Service Encryption")
//! manifest key   = HMAC-SHA256(storage key, "Manifest_" ‖ decimal(version))
//! item key       = HKDF-SHA256(recordIkm, salt none,
//!                  "20240801_SIGNAL_STORAGE_SERVICE_ITEM_" ‖ raw id)
//!                  when the manifest has a non-empty recordIkm, else
//!                  HMAC-SHA256(storage key, "Item_" ‖ base64(raw id))
//! plaintext      = AES-256-GCM-open(value = iv(12) ‖ ct ‖ tag(16))
//! value          = random iv(12) ‖ AES-256-GCM(key, plaintext) ‖ tag(16)
//!                  ([`seal`], the pin write: Desktop `encryptProfile`,
//!                  Crypto.node.ts L613-626)
//! ```
//!
//! Every key is a `Zeroizing` array. HMAC and HKDF are the zeroizing
//! hmac 0.13 / hkdf 0.13 / sha2 0.11 (their hash states are wiped on drop;
//! the HKDF PRK copy is wiped here), with the stack residuals described in
//! [`crate::backup`]. For the residual of decoded `bytes` fields, see
//! [`super::records`].
//!
//! [`KeysRecord`] (client key [`K_ACCOUNT_KEYS`], ruling R4) holds the keys
//! of the latest `Keys` sync; [`effective_master`] prefers it to the
//! account's provisioned keys.

use aes_gcm::aead::{AeadInPlace, KeyInit as _};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hkdf013::Hkdf;
use hmac013::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2_011::Sha256;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;
use crate::account::Account;
use crate::model::{Layout, V1, encode_tagged, exact, record_err, record_layout, unknown_version};
use crate::store::{EncryptedStore, KvBackend};

/// Client key (namespace [`crate::client::NS`]) of the [`KeysRecord`].
pub(crate) const K_ACCOUNT_KEYS: &str = "account-keys";

/// HKDF info of the master key from the account entropy pool (libsignal
/// account-keys `AccountEntropyPool::derive_svr_key`, lib.rs L45-51).
const AEP_INFO: &[u8] = b"20240801_SIGNAL_SVR_MASTER_KEY";
/// Length of an account entropy pool (libsignal lib.rs L36).
const AEP_LEN: usize = 64;
/// HMAC label of the storage key (Crypto.node.ts L230-234).
const STORAGE_LABEL: &[u8] = b"Storage Service Encryption";
/// HKDF info prefix of an item key (Crypto.node.ts L243-244).
const ITEM_INFO_PREFIX: &[u8] = b"20240801_SIGNAL_STORAGE_SERVICE_ITEM_";
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Shortest sealed value: iv, one byte, tag (Crypto.node.ts L632).
const MIN_SEALED: usize = IV_LEN + 1 + TAG_LEN;

/// A manifest or record that does not decrypt. Carries nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Undecryptable;

/// HMAC-SHA256(`key`, `parts` concatenated), in a zeroizing array.
fn hmac(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        mac.update(p);
    }
    let mut tag = mac.finalize().into_bytes();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&tag);
    tag.as_mut_slice().zeroize();
    out
}

/// HKDF-SHA256(`ikm`, no salt, `info` concatenated), 32 bytes. The PRK copy
/// `extract` returns is wiped; the `Hkdf` holds it only as HMAC state,
/// wiped on drop.
fn hkdf(ikm: &[u8], info: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let (mut prk, h) = Hkdf::<Sha256>::extract(None, ikm);
    prk.as_mut_slice().zeroize();
    let mut out = Zeroizing::new([0u8; 32]);
    h.expand_multi_info(info, &mut out[..])
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

/// Exactly [`AEP_LEN`] characters of `[0-9a-z]` (libsignal
/// `AccountEntropyPool::from_str`, lib.rs L174-195).
fn valid_aep(aep: &str) -> bool {
    aep.len() == AEP_LEN
        && aep
            .bytes()
            .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase())
}

/// The master key of the account entropy pool `aep` (ruling R3); `None`
/// unless `aep` is exactly 64 characters of `[0-9a-z]`.
pub(crate) fn master_from_aep(aep: &str) -> Option<Zeroizing<[u8; 32]>> {
    valid_aep(aep).then(|| hkdf(aep.as_bytes(), &[AEP_INFO]))
}

/// The storage service key of one sync. No `Debug` derive: its `Debug`
/// prints no key bytes.
pub(crate) struct StorageKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for StorageKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StorageKey(..)")
    }
}

impl StorageKey {
    pub(crate) fn from_master(master: &[u8; 32]) -> Self {
        Self(hmac(master, &[STORAGE_LABEL]))
    }

    /// The key of the manifest at `version`.
    pub(crate) fn manifest_key(&self, version: u64) -> Zeroizing<[u8; 32]> {
        let label = format!("Manifest_{version}");
        hmac(&self.0[..], &[label.as_bytes()])
    }

    /// The key of the record with storage id `raw`. `record_ikm` is the
    /// manifest's `recordIkm`; empty counts as absent (Desktop
    /// `Bytes.isNotEmpty`, storage.preload.ts L2056-2060), which selects the
    /// legacy key with standard padded base64 of `raw`.
    pub(crate) fn item_key(&self, raw: &[u8], record_ikm: Option<&[u8]>) -> Zeroizing<[u8; 32]> {
        match record_ikm {
            Some(ikm) if !ikm.is_empty() => hkdf(ikm, &[ITEM_INFO_PREFIX, raw]),
            _ => {
                let mut label =
                    Zeroizing::new(String::with_capacity(5 + raw.len().div_ceil(3) * 4));
                label.push_str("Item_");
                STANDARD.encode_string(raw, &mut label);
                hmac(&self.0[..], &[label.as_bytes()])
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// AES-256-GCM-open `value` = `iv(12) ‖ ciphertext ‖ tag(16)` with `key`, no
/// associated data. Shorter than 29 bytes, or a failed tag check:
/// [`Undecryptable`].
pub(crate) fn open(key: &[u8; 32], value: &[u8]) -> Result<Zeroizing<Vec<u8>>, Undecryptable> {
    if value.len() < MIN_SEALED {
        return Err(Undecryptable);
    }
    let (iv, rest) = value.split_at(IV_LEN);
    let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| Undecryptable)?;
    let mut buf = Zeroizing::new(ct.to_vec());
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(iv), b"", &mut buf, Tag::from_slice(tag))
        .map_err(|_| Undecryptable)?;
    Ok(buf)
}

/// AES-256-GCM-seal `plain` with `key` under a random 12-byte iv
/// (`getrandom03::fill`), no associated data: `iv ‖ ciphertext ‖ tag(16)`,
/// what [`open`] opens (Desktop `encryptProfile`, Crypto.node.ts L613-626).
/// The result is a ciphertext, so a plain `Vec`.
#[cfg_attr(not(test), expect(dead_code))] // until the pin write (Task 2)
pub(crate) fn seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    let mut iv = [0u8; IV_LEN];
    getrandom03::fill(&mut iv).expect("system RNG unavailable");
    seal_with_iv(key, &iv, plain)
}

/// [`seal`] with the iv given (its body, and the vector test). The
/// plaintext is copied only into a `Zeroizing` buffer allocated at its
/// final size and encrypted there in place; the buffer is moved out (not
/// copied) once it holds only the ciphertext, and wiped if anything panics
/// before.
#[cfg_attr(not(test), expect(dead_code))] // until the pin write (Task 2)
pub(super) fn seal_with_iv(key: &[u8; 32], iv: &[u8; IV_LEN], plain: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).expect("AES-256 takes a 32-byte key");
    let mut buf = Zeroizing::new(Vec::with_capacity(IV_LEN + plain.len() + TAG_LEN));
    buf.extend_from_slice(iv);
    buf.extend_from_slice(plain);
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(iv), b"", &mut buf[IV_LEN..])
        .expect("a storage record is far below AES-GCM's length limit");
    buf.extend_from_slice(&tag);
    std::mem::take(&mut *buf)
}

const KEYS_WHAT: &str = "account keys";

/// The keys of the latest `Keys` sync from our phone (ruling R4), client
/// key [`K_ACCOUNT_KEYS`]. They override the account's provisioned keys;
/// `StoredAccount` is never rewritten for them. `V1` is postcard
/// discriminant 1, then `Option<[u8; 32]>` (the master key) and
/// `Option<String>` (the account entropy pool: exactly 64 of `[0-9a-z]`).
/// There is no M1 layout; unknown versions, an invalid pool and trailing
/// bytes are errors. Zeroized on drop; `Debug` prints no keys. Equality
/// (not constant-time) exists for tests only.
#[cfg_attr(test, derive(PartialEq, Eq))]
pub(crate) enum KeysRecord {
    V1 {
        master_key: Option<[u8; 32]>,
        aep: Option<String>,
    },
}

impl Drop for KeysRecord {
    fn drop(&mut self) {
        let Self::V1 { master_key, aep } = self;
        master_key.zeroize();
        aep.zeroize();
    }
}

impl fmt::Debug for KeysRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self::V1 { master_key, aep } = self;
        f.debug_struct("KeysRecord::V1")
            .field("master_key", &master_key.as_ref().map(|_| ".."))
            .field("aep", &aep.as_ref().map(|_| ".."))
            .finish()
    }
}

#[derive(Serialize)]
struct KeysV1Ref<'a> {
    master_key: Option<&'a [u8; 32]>,
    aep: Option<&'a str>,
}

#[derive(Deserialize)]
struct KeysV1 {
    master_key: Option<[u8; 32]>,
    aep: Option<String>,
}

impl Drop for KeysV1 {
    fn drop(&mut self) {
        self.master_key.zeroize();
        self.aep.zeroize();
    }
}

impl KeysRecord {
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 { master_key, aep } = self;
        if aep.as_deref().is_some_and(|a| !valid_aep(a)) {
            return Err(CoreError::Storage(format!(
                "{KEYS_WHAT} record: invalid entropy pool"
            )));
        }
        let v = KeysV1Ref {
            master_key: master_key.as_ref(),
            aep: aep.as_deref(),
        };
        encode_tagged(KEYS_WHAT, V1, &v)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut v: KeysV1 = match record_layout(bytes) {
            Layout::Version(V1) => exact(KEYS_WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(KEYS_WHAT, tag)),
            Layout::M1 => return Err(record_err(KEYS_WHAT, "not a versioned record")),
        };
        if v.aep.as_deref().is_some_and(|a| !valid_aep(a)) {
            return Err(record_err(KEYS_WHAT, "invalid entropy pool"));
        }
        Ok(Self::V1 {
            master_key: v.master_key.take(),
            aep: v.aep.take(),
        })
    }

    /// Its master key, else the one of its entropy pool; `None` with
    /// neither (Desktop removes the key, background.preload.ts L3815-3876).
    pub(crate) fn master(&self) -> Option<Zeroizing<[u8; 32]>> {
        let Self::V1 { master_key, aep } = self;
        match (master_key, aep) {
            (Some(m), _) => Some(Zeroizing::new(*m)),
            (None, Some(a)) => master_from_aep(a),
            (None, None) => None,
        }
    }
}

/// The account's provisioned master key, else that of its provisioned
/// entropy pool.
pub(crate) fn provisioned_master(account: &Account) -> Option<Zeroizing<[u8; 32]>> {
    match (&account.master_key, &account.account_entropy_pool) {
        (Some(m), _) => Some(Zeroizing::new(*m)),
        (None, Some(a)) => master_from_aep(a),
        (None, None) => None,
    }
}

/// The master key the storage service is read with:
///
/// - with a [`KeysRecord`]: its master key, else that of its entropy pool;
///   a record with neither gives `None`;
/// - without one: the account's provisioned master key, else that of its
///   entropy pool.
///
/// A record that does not decode gives `None` (no key, so the sync asks the
/// phone for its keys, whose answer replaces the record), never the
/// account's possibly outdated keys. A storage failure is returned.
pub(crate) async fn effective_master<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    account: &Account,
) -> Result<Option<Zeroizing<[u8; 32]>>, CoreError> {
    effective_master_or(store, provisioned_master(account).as_deref()).await
}

/// [`effective_master`] with the account's [`provisioned_master`] given.
pub(crate) async fn effective_master_or<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    provisioned: Option<&[u8; 32]>,
) -> Result<Option<Zeroizing<[u8; 32]>>, CoreError> {
    match store
        .get_with(crate::client::NS, K_ACCOUNT_KEYS, KeysRecord::decode)
        .await
    {
        Ok(Some(rec)) => Ok(rec.master()),
        Ok(None) => Ok(provisioned.map(|m| Zeroizing::new(*m))),
        Err(CoreError::Decode(_)) => Ok(None),
        Err(e) => Err(e),
    }
}
