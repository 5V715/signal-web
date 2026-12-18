// SPDX-License-Identifier: AGPL-3.0-only

//! Attachment decryption (fact sheet section 1.3): blob = IV(16) || AES-256-CBC
//! ciphertext (PKCS#7) || HMAC-SHA256(32) over IV || ciphertext. The blob is
//! checked against an [`Integrity`]: the SHA-256 of the whole blob (live
//! pointers' `digest`) or the SHA-256 of the plaintext (backup archives'
//! `plaintextHash`). Plaintext padding is not checked, only cut off.

use crate::model::Integrity;
use aes::Aes256;
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
// hmac 0.13 / sha2 0.11 with `zeroize`: the MAC key state and the
// plaintext-hash state are wiped on drop (see `backup` for the residuals).
use hmac013::{Hmac, KeyInit, Mac};
use sha2_011::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const IV_LEN: usize = 16;
const MAC_LEN: usize = 32;

/// Largest plaintext `size` we accept.
pub const MAX_ATTACHMENT_BYTES: u32 = 100 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AttachmentError {
    #[error("attachment is damaged")]
    Damaged,
    #[error("attachment is too large")]
    TooLarge,
}

/// Signal's padding bucket for a plaintext of `size` bytes (fact sheet 1.4).
/// All arithmetic is u64 so results do not depend on the target's usize.
fn padded_len(size: u32) -> u64 {
    let size = f64::from(size);
    let p = 1.05f64.powf((size.ln() / 1.05f64.ln()).ceil()).floor();
    // `as` saturates for floats; the value is below 2^33 for any u32 size.
    (p as u64).max(541)
}

/// Upper bound for a blob holding `size` plaintext bytes: the padded bucket's
/// ciphertext length (IV + PKCS#7 ciphertext + MAC) plus 5 % slack, rounded up
/// (fact sheet 1.4, D9). A cap for the download, not an exact-length check.
/// Saturates instead of wrapping.
pub fn max_ciphertext_len(size: u32) -> u64 {
    let blocks = (padded_len(size) / 16).saturating_add(1);
    let exact = blocks
        .saturating_mul(16)
        .saturating_add((IV_LEN + MAC_LEN) as u64);
    exact.saturating_mul(105).div_ceil(100)
}

/// Verifies and decrypts a downloaded attachment blob, returning the first
/// `size` plaintext bytes. Order: size cap, length sanity, encrypted digest
/// ([`Integrity::EncryptedDigest`]), MAC, decrypt, plaintext hash of those
/// `size` bytes ([`Integrity::PlaintextHash`]; on a mismatch the plaintext
/// is wiped and nothing is returned).
pub fn decrypt_attachment(
    blob: &[u8],
    key: &[u8; 64],
    integrity: &Integrity,
    size: u32,
) -> Result<Zeroizing<Vec<u8>>, AttachmentError> {
    if size > MAX_ATTACHMENT_BYTES {
        return Err(AttachmentError::TooLarge);
    }
    if blob.len() as u64 > max_ciphertext_len(MAX_ATTACHMENT_BYTES) {
        return Err(AttachmentError::TooLarge);
    }
    // IV + at least one cipher block + MAC; ciphertext is whole blocks.
    if blob.len() < IV_LEN + 16 + MAC_LEN || !(blob.len() - IV_LEN - MAC_LEN).is_multiple_of(16) {
        return Err(AttachmentError::Damaged);
    }
    if let Integrity::EncryptedDigest(digest) = integrity
        && !bool::from(Sha256::digest(blob).as_slice().ct_eq(digest))
    {
        return Err(AttachmentError::Damaged);
    }
    let (signed, mac) = blob.split_at(blob.len() - MAC_LEN);
    let mut hmac =
        Hmac::<Sha256>::new_from_slice(&key[32..]).map_err(|_| AttachmentError::Damaged)?;
    hmac.update(signed);
    hmac.verify_slice(mac)
        .map_err(|_| AttachmentError::Damaged)?;

    let (iv, ct) = signed.split_at(IV_LEN);
    let mut buf = Zeroizing::new(ct.to_vec());
    let plain_len = cbc::Decryptor::<Aes256>::new((&key[..32]).into(), iv.into())
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| AttachmentError::Damaged)?
        .len();
    let size = size as usize;
    if size > plain_len {
        return Err(AttachmentError::Damaged);
    }
    buf.truncate(size);
    if let Integrity::PlaintextHash(hash) = integrity
        && !bool::from(Sha256::digest(&buf[..]).as_slice().ct_eq(hash))
    {
        // `buf` (Zeroizing) wipes the plaintext as it drops here.
        return Err(AttachmentError::Damaged);
    }
    Ok(buf)
}

#[cfg(test)]
pub(crate) mod tests;
