// SPDX-License-Identifier: AGPL-3.0-only

use crate::CoreError;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

/// Argon2id parameters (memory in KiB, iterations, lanes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m: u32,
    pub t: u32,
    pub p: u32,
}

/// Production profile: m = 65536 KiB, t = 3, p = 1.
pub const PRODUCTION_PARAMS: KdfParams = KdfParams {
    m: 65536,
    t: 3,
    p: 1,
};

/// Cheap profile, only compiled for tests.
#[cfg(test)]
pub const TEST_PARAMS: KdfParams = KdfParams { m: 8, t: 1, p: 1 };

impl KdfParams {
    /// Header params are attacker-controlled plaintext: refuse weakened params
    /// (outside tests) and absurd ones that would exhaust memory/CPU.
    pub(crate) fn validate(&self) -> Result<(), CoreError> {
        #[cfg(not(test))]
        if self.m < PRODUCTION_PARAMS.m || self.t < PRODUCTION_PARAMS.t || self.p < 1 {
            return Err(CoreError::Storage("kdf parameters too weak".into()));
        }
        if self.m > MAX_M_KIB || self.t > MAX_T || self.p > MAX_P {
            return Err(CoreError::Storage("kdf parameters out of range".into()));
        }
        Ok(())
    }
}

pub const MAX_M_KIB: u32 = 262_144;
pub const MAX_T: u32 = 10;
pub const MAX_P: u32 = 16;

pub type Key = Zeroizing<[u8; KEY_LEN]>;

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    OsRng.fill_bytes(&mut b);
    b
}

pub fn new_key() -> Key {
    Zeroizing::new(random_bytes::<KEY_LEN>())
}

/// Argon2id passphrase -> 32-byte key-encryption key.
pub fn derive_kek(passphrase: &str, salt: &[u8], params: KdfParams) -> Result<Key, CoreError> {
    let p = argon2::Params::new(params.m, params.t, params.p, Some(KEY_LEN))
        .map_err(|e| CoreError::Storage(format!("kdf params: {e}")))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    a.hash_password_into(passphrase.as_bytes(), salt, &mut *out)
        .map_err(|e| CoreError::Storage(format!("kdf: {e}")))?;
    Ok(out)
}

/// Independent subkeys derived from the DEK via HKDF-SHA256.
pub struct SubKeys {
    pub enc: Key,
    pub mac: Key,
}

pub fn derive_subkeys(dek: &Key) -> SubKeys {
    // Note: hkdf 0.12 offers no zeroize support, so its internal PRK/HMAC state
    // is not wiped on drop. The PRK is derived from the DEK and lives only for
    // the duration of this function.
    let hk = Hkdf::<Sha256>::new(None, &**dek);
    let mut enc = Zeroizing::new([0u8; KEY_LEN]);
    let mut mac = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(b"signal-web/v1/enc", &mut *enc)
        .expect("32 bytes is a valid HKDF output length");
    hk.expand(b"signal-web/v1/mac", &mut *mac)
        .expect("32 bytes is a valid HKDF output length");
    SubKeys { enc, mac }
}

pub fn hmac(key: &Key, parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&**key).expect("HMAC accepts any key size");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Returns nonce || ciphertext||tag.
pub fn seal(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    let c = Aes256Gcm::new_from_slice(&**key).expect("32-byte key");
    let nonce = random_bytes::<NONCE_LEN>();
    let ct = c
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::Storage("encryption failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Inverse of `seal`; any authentication failure yields `None`.
pub fn open(key: &Key, aad: &[u8], blob: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    if blob.len() < NONCE_LEN + 16 {
        return None;
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let c = Aes256Gcm::new_from_slice(&**key).expect("32-byte key");
    c.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .ok()
        .map(Zeroizing::new)
}
