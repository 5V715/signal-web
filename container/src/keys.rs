// SPDX-License-Identifier: AGPL-3.0-only

//! Key hierarchy: container root key, HKDF subkeys, recovery key and CRK wrapping.
//!
//! All secret material lives in [`Zeroizing`] buffers and no type here prints
//! key bytes through `Debug`.

use crate::{Error, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use data_encoding::BASE32_NOPAD;
use hkdf::Hkdf;
use rand::{CryptoRng, TryRngCore, rngs::OsRng};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const INFO_ENC: &[u8] = b"signal-web/vault/v1/enc";
const INFO_MAC: &[u8] = b"signal-web/vault/v1/mac";
const INFO_MANIFEST: &[u8] = b"signal-web/vault/v1/manifest";
const INFO_REPLICA_ID: &[u8] = b"signal-web/vault/v1/replica-id";
const INFO_RECOVERY: &[u8] = b"signal-web/vault/v1/recovery";
const RECOVERY_CHECK_DOMAIN: &[u8] = b"signal-web/vault/v1/recovery-check";
const CRK_WRAP_AAD: &[u8] = b"signal-web/vault/v1/crk-wrap";
const QR_PREFIX: &str = "signal-web-recovery:v1:";
const WRAP_VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const CHECK_LEN: usize = 8;

fn hkdf_expand(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(info, &mut *out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

fn random_key(rng: &mut impl CryptoRng) -> Zeroizing<[u8; KEY_LEN]> {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    rng.fill_bytes(&mut *k);
    k
}

fn os_rng() -> impl CryptoRng {
    OsRng.unwrap_err()
}

/// Container root key: 32 random bytes from which all subkeys are derived.
pub struct Crk(Zeroizing<[u8; KEY_LEN]>);

/// Keys derived from the [`Crk`].
pub struct Subkeys {
    pub enc: Zeroizing<[u8; KEY_LEN]>,
    pub mac: Zeroizing<[u8; KEY_LEN]>,
    pub manifest: Zeroizing<[u8; KEY_LEN]>,
    pub replica_id: Zeroizing<[u8; KEY_LEN]>,
}

impl Crk {
    /// Generates a CRK from the operating system RNG.
    pub fn generate() -> Self {
        Self::generate_with(&mut os_rng())
    }

    /// Generates a CRK from the given RNG (tests may pass a seeded one).
    pub fn generate_with(rng: &mut impl CryptoRng) -> Self {
        Self(random_key(rng))
    }

    /// Derives the four subkeys via HKDF-SHA256.
    pub fn subkeys(&self) -> Subkeys {
        Subkeys {
            enc: hkdf_expand(&*self.0, INFO_ENC),
            mac: hkdf_expand(&*self.0, INFO_MAC),
            manifest: hkdf_expand(&*self.0, INFO_MANIFEST),
            replica_id: hkdf_expand(&*self.0, INFO_REPLICA_ID),
        }
    }
}

impl fmt::Debug for Crk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Crk(<redacted>)")
    }
}

impl fmt::Debug for Subkeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Subkeys(<redacted>)")
    }
}

/// User-facing recovery key: 32 random bytes shown as 64 base32 characters
/// (32 key bytes plus an 8-byte checksum).
pub struct RecoveryKey(Zeroizing<[u8; KEY_LEN]>);

impl RecoveryKey {
    /// Generates a recovery key from the operating system RNG.
    pub fn generate() -> Self {
        Self::generate_with(&mut os_rng())
    }

    /// Generates a recovery key from the given RNG.
    pub fn generate_with(rng: &mut impl CryptoRng) -> Self {
        Self(random_key(rng))
    }

    fn checksum(key: &[u8]) -> [u8; CHECK_LEN] {
        let mut h = Sha256::new();
        h.update(RECOVERY_CHECK_DOMAIN);
        h.update(key);
        let digest = h.finalize();
        let mut out = [0u8; CHECK_LEN];
        out.copy_from_slice(&digest[..CHECK_LEN]);
        out
    }

    fn encoded(&self) -> Zeroizing<String> {
        let mut buf = Zeroizing::new(Vec::with_capacity(KEY_LEN + CHECK_LEN));
        buf.extend_from_slice(&*self.0);
        buf.extend_from_slice(&Self::checksum(&*self.0));
        Zeroizing::new(BASE32_NOPAD.encode(&buf))
    }

    /// 64 base32 characters in 16 groups of 4 separated by `-`.
    pub fn to_display(&self) -> String {
        let enc = self.encoded();
        let groups: Vec<&str> = enc
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).expect("base32 is ASCII"))
            .collect();
        groups.join("-")
    }

    /// Payload for a QR code: `signal-web-recovery:v1:<64 chars>`.
    pub fn qr_payload(&self) -> String {
        format!("{QR_PREFIX}{}", &**self.encoded())
    }

    /// Parses a QR payload produced by [`RecoveryKey::qr_payload`].
    pub fn parse_qr(payload: &str) -> Result<Self> {
        let rest = payload
            .trim()
            .strip_prefix(QR_PREFIX)
            .ok_or_else(|| Error::Format("not a recovery key QR payload".into()))?;
        Self::parse(rest)
    }

    /// Parses user-typed text: case-insensitive, ignores spaces and dashes and
    /// maps `0`, `1`, `8` to `O`, `I`, `B`.
    pub fn parse(text: &str) -> Result<Self> {
        let mut clean = Zeroizing::new(String::with_capacity(64));
        for c in text.chars() {
            match c {
                ' ' | '-' => {}
                '0' => clean.push('O'),
                '1' => clean.push('I'),
                '8' => clean.push('B'),
                c if c.is_ascii_alphanumeric() => clean.push(c.to_ascii_uppercase()),
                _ => return Err(Error::Format("invalid character in recovery key".into())),
            }
        }
        if clean.len() != 64 {
            return Err(Error::Format("recovery key must be 64 characters".into()));
        }
        let bytes = Zeroizing::new(
            BASE32_NOPAD
                .decode(clean.as_bytes())
                .map_err(|_| Error::Format("invalid character in recovery key".into()))?,
        );
        if bytes.len() != KEY_LEN + CHECK_LEN {
            return Err(Error::Format("recovery key has wrong length".into()));
        }
        let (key, check) = bytes.split_at(KEY_LEN);
        if !bool::from(Self::checksum(key).ct_eq(check)) {
            return Err(Error::RecoveryKeyTypo);
        }
        let mut k = Zeroizing::new([0u8; KEY_LEN]);
        k.copy_from_slice(key);
        Ok(Self(k))
    }

    fn wrap_key(&self) -> Zeroizing<[u8; KEY_LEN]> {
        hkdf_expand(&*self.0, INFO_RECOVERY)
    }
}

impl fmt::Debug for RecoveryKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryKey(<redacted>)")
    }
}

/// Wraps the CRK: `version(1) || nonce(12) || GCM(ct || tag)`, AAD `signal-web/vault/v1/crk-wrap`.
pub fn wrap_crk(crk: &Crk, rk: &RecoveryKey, rng: &mut impl CryptoRng) -> Vec<u8> {
    let key = rk.wrap_key();
    let cipher = Aes256Gcm::new_from_slice(&*key).expect("32-byte key");
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &*crk.0,
                aad: CRK_WRAP_AAD,
            },
        )
        .expect("AES-GCM encryption of a short message cannot fail");
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(WRAP_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    out
}

/// Unwraps a CRK produced by [`wrap_crk`].
pub fn unwrap_crk(blob: &[u8], rk: &RecoveryKey) -> Result<Crk> {
    if blob.len() < 1 + NONCE_LEN + 16 {
        return Err(Error::Format("wrapped CRK too short".into()));
    }
    if blob[0] != WRAP_VERSION {
        return Err(Error::Unsupported(format!(
            "wrapped CRK version {}",
            blob[0]
        )));
    }
    let key = rk.wrap_key();
    let cipher = Aes256Gcm::new_from_slice(&*key).expect("32-byte key");
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&blob[1..1 + NONCE_LEN]),
                Payload {
                    msg: &blob[1 + NONCE_LEN..],
                    aad: CRK_WRAP_AAD,
                },
            )
            .map_err(|_| Error::Crypto)?,
    );
    if pt.len() != KEY_LEN {
        return Err(Error::Crypto);
    }
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    k.copy_from_slice(&pt);
    Ok(Crk(k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    fn rng(seed: u64) -> ChaCha20Rng {
        ChaCha20Rng::seed_from_u64(seed)
    }

    #[test]
    fn subkeys_are_distinct_and_deterministic() {
        let crk = Crk::generate_with(&mut rng(1));
        let a = crk.subkeys();
        let b = crk.subkeys();
        assert_eq!(a.enc[..], b.enc[..]);
        assert_eq!(a.mac[..], b.mac[..]);
        assert_eq!(a.manifest[..], b.manifest[..]);
        assert_eq!(a.replica_id[..], b.replica_id[..]);
        let all = [&a.enc[..], &a.mac[..], &a.manifest[..], &a.replica_id[..]];
        for i in 0..4 {
            for j in (i + 1)..4 {
                assert_ne!(all[i], all[j]);
            }
        }
        let other = Crk::generate_with(&mut rng(2)).subkeys();
        assert_ne!(a.enc[..], other.enc[..]);
    }

    #[test]
    fn recovery_roundtrip_display_and_qr() {
        let rk = RecoveryKey::generate_with(&mut rng(3));
        let shown = rk.to_display();
        assert_eq!(shown.len(), 16 * 4 + 15);
        let groups: Vec<&str> = shown.split('-').collect();
        assert_eq!(groups.len(), 16);
        assert!(groups.iter().all(|g| g.len() == 4));
        assert!(
            shown
                .chars()
                .all(|c| c == '-' || c.is_ascii_uppercase() || ('2'..='7').contains(&c))
        );
        assert_eq!(RecoveryKey::parse(&shown).unwrap().to_display(), shown);
        // case-insensitive, spaces instead of dashes
        let loose = shown.to_lowercase().replace('-', " ");
        assert_eq!(RecoveryKey::parse(&loose).unwrap().to_display(), shown);
        let qr = rk.qr_payload();
        let rest = qr.strip_prefix("signal-web-recovery:v1:").unwrap();
        assert_eq!(rest.len(), 64);
        assert_eq!(RecoveryKey::parse(rest).unwrap().to_display(), shown);
    }

    #[test]
    fn digit_aliases_map_to_letters() {
        // Find a key whose display contains O, I or B and check the digit form parses to the same key.
        for seed in 0..50 {
            let rk = RecoveryKey::generate_with(&mut rng(seed));
            let shown = rk.to_display();
            let aliased = shown.replace('O', "0").replace('I', "1").replace('B', "8");
            if aliased != shown {
                assert_eq!(RecoveryKey::parse(&aliased).unwrap().to_display(), shown);
                return;
            }
        }
        panic!("no sample contained O/I/B");
    }

    #[test]
    fn recovery_key_typo_detected() {
        let rk = RecoveryKey::generate_with(&mut rng(4));
        let shown = rk.to_display();
        let mut chars: Vec<char> = shown.chars().collect();
        let i = chars.iter().position(|c| *c != '-').unwrap();
        chars[i] = if chars[i] == 'A' { 'C' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(matches!(
            RecoveryKey::parse(&typo),
            Err(Error::RecoveryKeyTypo)
        ));
        assert!(matches!(
            RecoveryKey::parse("ABCD-EFGH"),
            Err(Error::Format(_))
        ));
        assert!(matches!(
            RecoveryKey::parse(&format!("{}!", shown)),
            Err(Error::Format(_))
        ));
    }

    #[test]
    fn wrap_unwrap_roundtrip_and_format() {
        let crk = Crk::generate_with(&mut rng(5));
        let rk = RecoveryKey::generate_with(&mut rng(6));
        let blob = wrap_crk(&crk, &rk, &mut rng(7));
        assert_eq!(blob[0], 1);
        assert_eq!(blob.len(), 1 + 12 + 32 + 16);
        let back = unwrap_crk(&blob, &rk).unwrap();
        assert_eq!(back.subkeys().enc[..], crk.subkeys().enc[..]);
        // fresh nonce each call
        let blob2 = wrap_crk(&crk, &rk, &mut rng(8));
        assert_ne!(blob[1..13], blob2[1..13]);
    }

    #[test]
    fn wrong_recovery_key_fails_unwrap() {
        let crk = Crk::generate_with(&mut rng(9));
        let rk = RecoveryKey::generate_with(&mut rng(10));
        let wrong = RecoveryKey::generate_with(&mut rng(11));
        let blob = wrap_crk(&crk, &rk, &mut rng(12));
        assert!(matches!(unwrap_crk(&blob, &wrong), Err(Error::Crypto)));
        let mut tampered = blob.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(matches!(unwrap_crk(&tampered, &rk), Err(Error::Crypto)));
        let mut badver = blob.clone();
        badver[0] = 2;
        assert!(matches!(
            unwrap_crk(&badver, &rk),
            Err(Error::Unsupported(_))
        ));
        assert!(matches!(
            unwrap_crk(&blob[..10], &rk),
            Err(Error::Format(_))
        ));
    }

    #[test]
    fn debug_redacts_secrets() {
        let crk = Crk::generate_with(&mut rng(13));
        let rk = RecoveryKey::generate_with(&mut rng(14));
        let sub = crk.subkeys();
        let shown = rk.to_display();
        let first_group = &shown[..4];
        for dbg in [format!("{crk:?}"), format!("{rk:?}"), format!("{sub:?}")] {
            assert!(dbg.contains("redacted"), "{dbg}");
            assert!(!dbg.contains(first_group), "{dbg}");
        }
        let hex: String = crk
            .subkeys()
            .enc
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!format!("{sub:?}").contains(&hex));
    }
}
