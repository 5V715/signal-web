// SPDX-License-Identifier: AGPL-3.0-only

//! Attachment encryption and decryption (fact sheet section 1.3): blob =
//! IV(16) || AES-256-CBC ciphertext (PKCS#7) || HMAC-SHA256(32) over IV ||
//! ciphertext. The blob is checked against an [`Integrity`]: the SHA-256 of
//! the whole blob (live pointers' `digest`) or the SHA-256 of the plaintext
//! (backup archives' `plaintextHash`). Plaintext padding is not checked,
//! only cut off.
//!
//! [`encrypt_attachment`] zero-pads the plaintext to Signal's bucket
//! (fact sheet 1.4) and encrypts in chunks of at most [`ENCRYPT_CHUNK`]
//! bytes, so no padded copy of the plaintext is ever made: the only
//! plaintext held besides the caller's is one zeroized chunk buffer.

use crate::model::Integrity;
use aes::Aes256;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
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
/// Largest blob we upload (IV, padded ciphertext and MAC; Desktop applies
/// its limit to this size, fact sheet 2.7.8).
pub const MAX_UPLOAD_CIPHERTEXT_BYTES: u64 = 100 * 1024 * 1024;
/// Largest plaintext that [`fits_upload`] (fact sheet 2.7.8): the transport
/// limit for the bytes of a file to send at every hop (worker, wasm).
pub const MAX_SEND_PLAINTEXT_BYTES: u32 = 102_224_512;
/// Plaintext bytes encrypted per step (a multiple of the AES block).
const ENCRYPT_CHUNK: usize = 1024 * 1024;

/// An encrypted attachment blob and its `digest` (SHA-256 of the blob).
/// `Debug` shows only the length.
pub struct EncryptedAttachment {
    pub ciphertext: Vec<u8>,
    pub digest: [u8; 32],
}

impl std::fmt::Debug for EncryptedAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "EncryptedAttachment {{ len: {}, .. }}",
            self.ciphertext.len()
        )
    }
}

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

/// Exact blob length for a plaintext of `size` bytes: IV, the PKCS#7
/// ciphertext of the padded bucket, MAC (fact sheet 1.4).
pub fn encrypted_len(size: u32) -> u64 {
    // `padded_len` can come out one below `size` only through float error
    // at a bucket boundary; the encryptor never pads below `size`.
    let padded = padded_len(size).max(u64::from(size));
    (padded / 16 + 1) * 16 + (IV_LEN + MAC_LEN) as u64
}

/// Whether a plaintext of `size` bytes may be sent: its blob is at most
/// [`MAX_UPLOAD_CIPHERTEXT_BYTES`] (checked before encryption).
pub fn fits_upload(size: u32) -> bool {
    encrypted_len(size) <= MAX_UPLOAD_CIPHERTEXT_BYTES
}

/// Encrypts `plaintext` for upload: zero padding up to the bucket, then
/// IV ‖ AES-256-CBC(PKCS#7) ‖ HMAC-SHA256(IV ‖ ct) with `key` (AES key ‖
/// MAC key) and `iv`; the digest is the SHA-256 of that blob. Works in
/// chunks of at most [`ENCRYPT_CHUNK`] bytes (one zeroized buffer); only
/// the ciphertext is allocated in full (once, at its exact length; a
/// refused allocation is [`AttachmentError::TooLarge`]). Over
/// [`MAX_ATTACHMENT_BYTES`] is [`AttachmentError::TooLarge`].
pub fn encrypt_attachment(
    plaintext: &[u8],
    key: &[u8; 64],
    iv: [u8; 16],
) -> Result<EncryptedAttachment, AttachmentError> {
    let size = u32::try_from(plaintext.len())
        .ok()
        .filter(|s| *s <= MAX_ATTACHMENT_BYTES)
        .ok_or(AttachmentError::TooLarge)?;
    let total = usize::try_from(encrypted_len(size)).map_err(|_| AttachmentError::TooLarge)?;
    // The padded plaintext plus PKCS#7: everything between IV and MAC.
    let body_len = total - IV_LEN - MAC_LEN;
    let padded = usize::try_from(padded_len(size).max(u64::from(size)))
        .map_err(|_| AttachmentError::TooLarge)?;
    // 1..=16, so it fits a byte.
    let pad = (body_len - padded) as u8;

    let mut out = Vec::new();
    out.try_reserve_exact(total)
        .map_err(|_| AttachmentError::TooLarge)?;
    out.extend_from_slice(&iv);
    let mut enc = cbc::Encryptor::<Aes256>::new((&key[..32]).into(), (&iv).into());
    let mut hmac =
        Hmac::<Sha256>::new_from_slice(&key[32..]).map_err(|_| AttachmentError::Damaged)?;
    hmac.update(&iv);

    let mut buf = Zeroizing::new(vec![0u8; ENCRYPT_CHUNK.min(body_len)]);
    let mut pos = 0usize;
    while pos < body_len {
        let n = ENCRYPT_CHUNK.min(body_len - pos);
        let chunk = &mut buf[..n];
        // Plaintext, then zero padding up to `padded`, then PKCS#7 bytes.
        let plain_end = plaintext.len().clamp(pos, pos + n);
        let zero_end = padded.clamp(pos, pos + n);
        chunk[..plain_end - pos].copy_from_slice(&plaintext[pos..plain_end]);
        chunk[plain_end - pos..zero_end - pos].fill(0);
        chunk[zero_end - pos..].fill(pad);
        // `ENCRYPT_CHUNK` and `body_len` are multiples of the AES block, so
        // every chunk is whole blocks.
        let (blocks, rest) = chunk.as_chunks_mut::<16>();
        debug_assert!(rest.is_empty());
        for block in blocks {
            enc.encrypt_block_mut(block.into());
        }
        hmac.update(chunk);
        out.extend_from_slice(chunk);
        pos += n;
    }
    out.extend_from_slice(&hmac.finalize().into_bytes());
    debug_assert_eq!(out.len(), total);
    let digest = Sha256::digest(&out).into();
    Ok(EncryptedAttachment {
        ciphertext: out,
        digest,
    })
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
