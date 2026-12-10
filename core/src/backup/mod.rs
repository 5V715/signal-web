// SPDX-License-Identifier: AGPL-3.0-only

//! Link-and-sync history archive reader (fact sheet §2.4.5).
//!
//! Legacy layout (no `SBACKUP\x01` magic, no forward-secrecy metadata):
//! `IV(16) ‖ AES-256-CBC(gzip(varint-delimited BackupInfo, Frame, Frame, …)) ‖
//! HMAC-SHA256(32)`, the MAC over everything before it. Keys come from
//! `MessageBackupKey(ephemeralBackupKey, backupId(ownAci))`.
//!
//! Order of work: length bounds, then the whole-file MAC (constant time), and
//! only then is anything decrypted, decompressed or parsed. [`frames`] runs
//! [`verify_archive`] itself, so a [`FrameIter`] only exists for a verified
//! archive. Decryption, gunzip and frame decoding are streamed: memory stays
//! bounded by one frame ([`MAX_FRAME_BYTES`]) plus fixed buffers, and the
//! decompressed total is capped ([`MAX_DECOMPRESSED_BYTES`]).
//!
//! No error carries archive content or key material.
//!
//! Key material in hash state: HKDF (its PRK is an HMAC key state) and the
//! archive HMAC use hmac 0.13 / hkdf 0.13 / sha2 0.11 with `zeroize`, whose
//! SHA-256 cores (the HMAC ipad/opad states) and block buffers are wiped on
//! drop. The raw PRK that HKDF-Extract hands back (`Hkdf::new` would drop
//! it unwiped) is wiped by [`hkdf_extract`]. Accepted residuals, inside
//! those crates, on the stack only (no heap copies): the padded key block
//! of HMAC's key setup (the key XOR ipad/opad; for HKDF the PRK's), HMAC's
//! inner hash in `finalize` (also the PRK before it is returned), and
//! HKDF-Expand's previous output block (`T(n-1)`, i.e. derived key bytes);
//! the crates offer no hook to wipe them, and the stack frames are reused
//! by later calls.

use hkdf013::Hkdf;
use hmac013::{Hmac, KeyInit, Mac};
use libsignal_core::Aci;
use sha2_011::Sha256;
use zeroize::Zeroize;

pub mod import;
mod reader;
pub mod state;
pub mod transfer;
pub use reader::FrameIter;

/// Pinned libsignal v0.108.1 `backup.proto` (`core/proto/Backup.proto`).
#[allow(clippy::all, clippy::pedantic, unreachable_pub)]
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/signal.backup.rs"));
}

/// Largest archive (ciphertext) we accept.
pub const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
/// Largest single varint-delimited frame.
pub const MAX_FRAME_BYTES: u64 = 4 * 1024 * 1024;
/// Largest total decompressed frame stream (gzip-bomb cap).
pub const MAX_DECOMPRESSED_BYTES: u64 = 4 * 1024 * 1024 * 1024;

const IV_LEN: usize = 16;
const BLOCK_LEN: usize = 16;
const MAC_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BackupError {
    #[error("history archive could not be verified")]
    Mac,
    #[error("history archive is malformed: {0}")]
    Format(&'static str),
    #[error("history archive is too large")]
    TooLarge,
    #[error("history archive could not be decrypted")]
    Crypto,
}

/// One decoded item of the archive's frame stream: the leading `BackupInfo`
/// (always index 0), then `Frame`s.
#[derive(Debug, Clone, PartialEq)]
pub enum Frame {
    Info(proto::BackupInfo),
    Item(Box<proto::Frame>),
}

/// The derived `MessageBackupKey` halves. Never stored; zeroized on drop.
pub struct BackupKeys {
    hmac_key: [u8; 32],
    aes_key: [u8; 32],
}

impl Drop for BackupKeys {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
        self.aes_key.zeroize();
    }
}

impl std::fmt::Debug for BackupKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupKeys(..)")
    }
}

/// HKDF-SHA256-Extract with no salt. The PRK copy `extract` returns is
/// wiped here; the returned `Hkdf` keeps the PRK only as HMAC state (wiped
/// on drop).
fn hkdf_extract(ikm: &[u8]) -> Hkdf<Sha256> {
    let (mut prk, hkdf) = Hkdf::<Sha256>::extract(None, ikm);
    prk.as_mut_slice().zeroize();
    hkdf
}

/// libsignal `BackupKey::derive_backup_id` (account-keys `backup.rs`, V1):
/// HKDF-SHA256(no salt, backup key, "20241024_SIGNAL_BACKUP_ID:" ‖ ACI bytes), 16 bytes.
fn backup_id(backup_key: &[u8; 32], aci: &Aci) -> [u8; 16] {
    const INFO: &[u8] = b"20241024_SIGNAL_BACKUP_ID:";
    let mut id = [0u8; 16];
    hkdf_extract(backup_key)
        .expand_multi_info(&[INFO, &aci.service_id_binary()], &mut id)
        .expect("16 bytes is a valid HKDF-SHA256 length");
    id
}

/// libsignal `MessageBackupKey::derive(backupKey, backupId, None)` (message-backup
/// `key.rs`; no forward-secrecy token = the link-and-sync legacy layout):
/// HKDF-SHA256(no salt, backup key, DST ‖ backup id) → 64 bytes = HMAC key ‖ AES key.
pub fn derive_keys(
    ephemeral_backup_key: &[u8; 32],
    own_aci: &Aci,
) -> Result<BackupKeys, BackupError> {
    const DST: &[u8] = b"20241007_SIGNAL_BACKUP_ENCRYPT_MESSAGE_BACKUP:";
    let id = backup_id(ephemeral_backup_key, own_aci);
    let mut okm = zeroize::Zeroizing::new([0u8; 64]);
    hkdf_extract(ephemeral_backup_key)
        .expand_multi_info(&[DST, &id], &mut okm[..])
        .map_err(|_| BackupError::Crypto)?;
    let mut keys = BackupKeys {
        hmac_key: [0u8; 32],
        aes_key: [0u8; 32],
    };
    keys.hmac_key.copy_from_slice(&okm[..32]);
    keys.aes_key.copy_from_slice(&okm[32..]);
    Ok(keys)
}

/// Length bounds, checked before the MAC: at most [`MAX_ARCHIVE_BYTES`], at least
/// IV + one cipher block + MAC, and whole cipher blocks in between.
fn check_len(len: usize) -> Result<(), BackupError> {
    if len as u64 > MAX_ARCHIVE_BYTES {
        return Err(BackupError::TooLarge);
    }
    if len < IV_LEN + BLOCK_LEN + MAC_LEN {
        return Err(BackupError::Format("archive too short"));
    }
    if !(len - IV_LEN - MAC_LEN).is_multiple_of(BLOCK_LEN) {
        return Err(BackupError::Format("archive not block aligned"));
    }
    Ok(())
}

/// Checks the bounds and the whole-file HMAC-SHA256 (constant-time compare).
/// Decrypts nothing.
pub fn verify_archive(ciphertext: &[u8], keys: &BackupKeys) -> Result<(), BackupError> {
    check_len(ciphertext.len())?;
    let (signed, tag) = ciphertext.split_at(ciphertext.len() - MAC_LEN);
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&keys.hmac_key).map_err(|_| BackupError::Crypto)?;
    mac.update(signed);
    mac.verify_slice(tag).map_err(|_| BackupError::Mac)
}

/// Bytes MACed between two calls of the `pause` hook of
/// [`verify_archive_yielding`].
pub const VERIFY_CHUNK: usize = 1024 * 1024;

/// A ciphertext whose bounds and MAC verified under `keys`
/// ([`verify_archive_yielding`]); [`Self::frames`] reads it without a
/// second MAC pass.
pub struct VerifiedArchive<'a> {
    ciphertext: &'a [u8],
    keys: &'a BackupKeys,
}

impl std::fmt::Debug for VerifiedArchive<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedArchive")
            .field("len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl<'a> VerifiedArchive<'a> {
    /// The verified archive's frames (see [`frames`]).
    pub fn frames(&self) -> Result<FrameIter<'a>, BackupError> {
        open(self.ciphertext, self.keys)
    }
}

/// The frame stream of a ciphertext whose MAC has verified.
fn open<'a>(ciphertext: &'a [u8], keys: &BackupKeys) -> Result<FrameIter<'a>, BackupError> {
    let (iv, rest) = ciphertext.split_at(IV_LEN);
    let body = &rest[..rest.len() - MAC_LEN];
    FrameIter::new(&keys.aes_key, iv, body, MAX_DECOMPRESSED_BYTES)
}

/// [`open`] with another decompression cap (tests: a small gzip bomb).
#[cfg(test)]
fn open_with_cap<'a>(
    ciphertext: &'a [u8],
    keys: &BackupKeys,
    max_decompressed: u64,
) -> Result<FrameIter<'a>, BackupError> {
    let (iv, rest) = ciphertext.split_at(IV_LEN);
    let body = &rest[..rest.len() - MAC_LEN];
    FrameIter::new(&keys.aes_key, iv, body, max_decompressed)
}

/// [`verify_archive`] in [`VERIFY_CHUNK`] steps, awaiting `pause()` after
/// each one, so a single-threaded executor can run other work (chat
/// keepalives) during the MAC pass over a large archive.
pub async fn verify_archive_yielding<'a, F: Future<Output = ()>>(
    ciphertext: &'a [u8],
    keys: &'a BackupKeys,
    mut pause: impl FnMut() -> F,
) -> Result<VerifiedArchive<'a>, BackupError> {
    check_len(ciphertext.len())?;
    let (signed, tag) = ciphertext.split_at(ciphertext.len() - MAC_LEN);
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&keys.hmac_key).map_err(|_| BackupError::Crypto)?;
    for chunk in signed.chunks(VERIFY_CHUNK) {
        mac.update(chunk);
        pause().await;
    }
    mac.verify_slice(tag).map_err(|_| BackupError::Mac)?;
    Ok(VerifiedArchive { ciphertext, keys })
}

/// Verifies the archive ([`verify_archive`]), then returns a streaming iterator
/// over its frames: `(index, Frame)`, index 0 being the `BackupInfo`. The
/// iterator stops after the first error.
pub fn frames<'a>(ciphertext: &'a [u8], keys: &BackupKeys) -> Result<FrameIter<'a>, BackupError> {
    verify_archive(ciphertext, keys)?;
    open(ciphertext, keys)
}

#[cfg(test)]
pub(crate) mod tests;
