// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};

/// Signal's padding bucket (fact sheet 1.4).
fn padded(size: usize) -> usize {
    let p = 1.05f64
        .powf(((size as f64).ln() / 1.05f64.ln()).ceil())
        .floor();
    (p as usize).max(541)
}

/// Expected blob length for a plaintext of `size` (fact sheet 1.4).
fn ciphertext_len(p: usize) -> usize {
    16 + (p / 16 + 1) * 16 + 32
}

/// Test-only encryptor written from fact sheet 1.3/1.4. Returns (blob, key,
/// encrypted digest).
fn encrypt_with(plain: &[u8], padding_byte: u8) -> (Vec<u8>, [u8; 64], Integrity) {
    let mut key = [0u8; 64];
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut iv);
    let mut padded_plain = plain.to_vec();
    padded_plain.resize(padded(plain.len()), padding_byte);
    let ct = cbc::Encryptor::<aes::Aes256>::new((&key[..32]).into(), (&iv).into())
        .encrypt_padded_vec_mut::<Pkcs7>(&padded_plain);
    let mut blob = iv.to_vec();
    blob.extend_from_slice(&ct);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[32..]).unwrap();
    mac.update(&blob);
    blob.extend_from_slice(&mac.finalize().into_bytes());
    let digest = Integrity::EncryptedDigest(Sha256::digest(&blob).to_vec());
    (blob, key, digest)
}

pub(crate) fn encrypt(plain: &[u8]) -> (Vec<u8>, [u8; 64], Integrity) {
    encrypt_with(plain, 0)
}

fn sample(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 + 3) as u8).collect()
}

#[test]
fn encryptor_matches_fact_sheet_examples() {
    // Fact sheet 1.4 worked examples.
    assert_eq!(padded(1000), 1020);
    assert_eq!(padded(1_000_000), 1_041_743);
    assert_eq!(padded(100 * 1024 * 1024), 107_335_738);
    assert_eq!(ciphertext_len(1020), 1072);
    assert_eq!(ciphertext_len(1_041_743), 1_041_792);
    assert_eq!(ciphertext_len(107_335_738), 107_335_792);
    assert_eq!(padded(0), 541);
    // The encryptor really produces those lengths.
    assert_eq!(encrypt(&sample(1000)).0.len(), 1072);
    assert_eq!(encrypt(&sample(1_000_000)).0.len(), 1_041_792);
}

#[test]
fn decrypts_known_vector() {
    for n in [0usize, 1, 540, 541, 1000, 70_000] {
        let plain = sample(n);
        let (blob, key, digest) = encrypt(&plain);
        let out = decrypt_attachment(&blob, &key, &digest, n as u32).unwrap();
        assert_eq!(&out[..], &plain[..], "size {n}");
    }
}

#[test]
fn padding_bytes_are_ignored() {
    let plain = sample(1000);
    let (blob, key, digest) = encrypt_with(&plain, 0xAB);
    let out = decrypt_attachment(&blob, &key, &digest, 1000).unwrap();
    assert_eq!(&out[..], &plain[..]);
}

#[test]
fn wrong_digest_is_damaged() {
    let (blob, key, _) = encrypt(&sample(1000));
    let mut digest = Sha256::digest(&blob).to_vec();
    digest[0] ^= 1;
    assert_eq!(
        decrypt_attachment(&blob, &key, &ed(&digest), 1000).unwrap_err(),
        AttachmentError::Damaged
    );
    // Wrong-length digest too.
    assert_eq!(
        decrypt_attachment(&blob, &key, &ed(&digest[..31]), 1000).unwrap_err(),
        AttachmentError::Damaged
    );
}

fn ed(digest: &[u8]) -> Integrity {
    Integrity::EncryptedDigest(digest.to_vec())
}

fn ph(plain: &[u8]) -> Integrity {
    Integrity::PlaintextHash(Sha256::digest(plain).to_vec())
}

#[test]
fn plaintext_hash_attachment_verifies() {
    for n in [0usize, 1, 1000, 70_000] {
        let plain = sample(n);
        let (blob, key, _) = encrypt(&plain);
        // No encrypted digest at all: only MAC + plaintext hash.
        let out = decrypt_attachment(&blob, &key, &ph(&plain), n as u32).unwrap();
        assert_eq!(&out[..], &plain[..], "size {n}");
    }
    // The hash covers the `size` bytes returned, not the padding.
    let plain = sample(1000);
    let (blob, key, _) = encrypt_with(&plain, 0xAB);
    let out = decrypt_attachment(&blob, &key, &ph(&plain), 1000).unwrap();
    assert_eq!(&out[..], &plain[..]);
}

#[test]
fn plaintext_hash_mismatch_rejected() {
    let plain = sample(1000);
    let (blob, key, _) = encrypt(&plain);
    let mut other = plain.clone();
    other[999] ^= 1;
    assert_eq!(
        decrypt_attachment(&blob, &key, &ph(&other), 1000).unwrap_err(),
        AttachmentError::Damaged
    );
    // A hash of the padded plaintext is not the plaintext hash.
    let mut padded_plain = plain.clone();
    padded_plain.resize(1020, 0);
    assert_eq!(
        decrypt_attachment(&blob, &key, &ph(&padded_plain), 1000).unwrap_err(),
        AttachmentError::Damaged
    );
    // Wrong length, and the blob's digest given as a plaintext hash.
    let mut short = Sha256::digest(&plain).to_vec();
    short.pop();
    for bad in [short, Sha256::digest(&blob).to_vec(), vec![]] {
        assert_eq!(
            decrypt_attachment(&blob, &key, &Integrity::PlaintextHash(bad), 1000).unwrap_err(),
            AttachmentError::Damaged
        );
    }
    // The MAC is still checked first: a tampered blob fails even with the
    // right plaintext hash.
    let mut tampered = blob.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        decrypt_attachment(&tampered, &key, &ph(&plain), 1000).unwrap_err(),
        AttachmentError::Damaged
    );
}

#[test]
fn flipped_mac_is_damaged() {
    let (mut blob, key, _) = encrypt(&sample(1000));
    let last = blob.len() - 1;
    blob[last] ^= 1;
    // Digest recomputed so only the MAC check can fail.
    let digest = ed(&Sha256::digest(&blob));
    assert_eq!(
        decrypt_attachment(&blob, &key, &digest, 1000).unwrap_err(),
        AttachmentError::Damaged
    );
}

#[test]
fn flipped_ciphertext_is_damaged() {
    let (mut blob, key, _) = encrypt(&sample(1000));
    blob[20] ^= 1;
    let digest = ed(&Sha256::digest(&blob));
    assert_eq!(
        decrypt_attachment(&blob, &key, &digest, 1000).unwrap_err(),
        AttachmentError::Damaged
    );
}

#[test]
fn size_larger_than_plaintext_is_damaged() {
    let (blob, key, digest) = encrypt(&sample(1000));
    // Padded plaintext is 1020 bytes; 1021 cannot be right.
    assert_eq!(
        decrypt_attachment(&blob, &key, &digest, 1021).unwrap_err(),
        AttachmentError::Damaged
    );
}

#[test]
fn truncated_ciphertext_is_damaged() {
    let (blob, key, _) = encrypt(&sample(1000));
    for cut in [1usize, 16, 40] {
        let short = &blob[..blob.len() - cut];
        let digest = ed(&Sha256::digest(short));
        assert_eq!(
            decrypt_attachment(short, &key, &digest, 1000).unwrap_err(),
            AttachmentError::Damaged,
            "cut {cut}"
        );
    }
    assert_eq!(
        decrypt_attachment(&[], &key, &ed(&[0; 32]), 0).unwrap_err(),
        AttachmentError::Damaged
    );
}

#[test]
fn oversized_size_is_too_large() {
    let (blob, key, digest) = encrypt(&sample(1000));
    assert_eq!(
        decrypt_attachment(&blob, &key, &digest, MAX_ATTACHMENT_BYTES + 1).unwrap_err(),
        AttachmentError::TooLarge
    );
}

#[test]
fn invalid_pkcs7_is_damaged() {
    // Valid MAC and digest over a ciphertext whose last block is not valid PKCS#7.
    let mut key = [0u8; 64];
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut iv);
    let ct = cbc::Encryptor::<aes::Aes256>::new((&key[..32]).into(), (&iv).into())
        .encrypt_padded_vec_mut::<aes::cipher::block_padding::NoPadding>(&[0u8; 1024]);
    let mut blob = iv.to_vec();
    blob.extend_from_slice(&ct);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[32..]).unwrap();
    mac.update(&blob);
    blob.extend_from_slice(&mac.finalize().into_bytes());
    let digest = ed(&Sha256::digest(&blob));
    assert_eq!(
        decrypt_attachment(&blob, &key, &digest, 10).unwrap_err(),
        AttachmentError::Damaged
    );
}

#[test]
fn size_equal_to_plaintext_len_decrypts() {
    let plain = sample(1000);
    let (blob, key, digest) = encrypt(&plain);
    // Unpadded plaintext is the whole 1020-byte bucket.
    let out = decrypt_attachment(&blob, &key, &digest, 1020).unwrap();
    assert_eq!(out.len(), 1020);
    assert_eq!(&out[..1000], &plain[..]);
    assert!(out[1000..].iter().all(|&b| b == 0));
}

#[test]
fn oversized_blob_is_too_large() {
    let key = [0u8; 64];
    let blob = vec![0u8; max_ciphertext_len(MAX_ATTACHMENT_BYTES) as usize + 1];
    assert_eq!(
        decrypt_attachment(&blob, &key, &ed(&[0; 32]), 1000).unwrap_err(),
        AttachmentError::TooLarge
    );
}

#[test]
fn max_ciphertext_len_matches_fact_sheet_examples() {
    // Exact ciphertext lengths from 1.4, times 1.05 rounded up.
    assert_eq!(max_ciphertext_len(1000), 1126); // 1072
    assert_eq!(max_ciphertext_len(1_000_000), 1_093_882); // 1_041_792
    assert_eq!(max_ciphertext_len(0), 622); // padded 541 -> 592
    assert_eq!(max_ciphertext_len(100 * 1024 * 1024), 112_702_582); // 107_335_792
}

#[test]
fn max_ciphertext_len_never_wraps() {
    let at_100_mib = max_ciphertext_len(100 * 1024 * 1024);
    assert!(max_ciphertext_len(u32::MAX) >= at_100_mib);
    let mut prev = 0;
    let mut size = 0u32;
    while size < u32::MAX / 2 {
        let v = max_ciphertext_len(size);
        assert!(v >= prev, "not monotonic at {size}");
        prev = v;
        size = size * 2 + 1;
    }
    // Guards against a wrapped (small) cap: must exceed the plaintext limit.
    assert!(max_ciphertext_len(MAX_ATTACHMENT_BYTES) > u64::from(MAX_ATTACHMENT_BYTES));
}

#[test]
fn cap_is_100_mib() {
    assert_eq!(MAX_ATTACHMENT_BYTES, 100 * 1024 * 1024);
    assert!(max_ciphertext_len(MAX_ATTACHMENT_BYTES) > u64::from(MAX_ATTACHMENT_BYTES));
}

fn random_key_iv() -> ([u8; 64], [u8; 16]) {
    let mut key = [0u8; 64];
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut iv);
    (key, iv)
}

#[test]
fn encrypt_roundtrips_through_decrypt() {
    for n in [0usize, 1, 15, 16, 1024 * 1024 + 3, 5 * 1024 * 1024] {
        let plain = sample(n);
        let (key, iv) = random_key_iv();
        let enc = encrypt_attachment(&plain, &key, iv).unwrap();
        assert_eq!(&enc.ciphertext[..16], &iv, "{n}: IV prefix");
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(&enc.ciphertext)),
            enc.digest,
            "{n}: digest is SHA-256 of the whole blob"
        );
        let out = decrypt_attachment(&enc.ciphertext, &key, &ed(&enc.digest), n as u32).unwrap();
        assert_eq!(&out[..], &plain[..], "{n}");
        // The padding is zero bytes (fact sheet 1.3): the whole padded
        // plaintext decrypts to plain ‖ zeros.
        let (signed, _) = enc.ciphertext.split_at(enc.ciphertext.len() - 32);
        let mut buf = signed[16..].to_vec();
        let padded_plain = cbc::Decryptor::<aes::Aes256>::new((&key[..32]).into(), (&iv).into())
            .decrypt_padded_mut::<Pkcs7>(&mut buf)
            .unwrap();
        assert_eq!(padded_plain.len(), padded(n), "{n}");
        assert!(padded_plain[n..].iter().all(|b| *b == 0), "{n}");
    }
}

#[test]
fn encrypt_matches_reference_encryptor() {
    // Same key and IV: the chunked encryptor equals the one-shot test
    // encryptor written from the fact sheet.
    let plain = sample(3 * 1024 * 1024 + 17);
    let (key, iv) = random_key_iv();
    let enc = encrypt_attachment(&plain, &key, iv).unwrap();
    let mut padded_plain = plain.clone();
    padded_plain.resize(padded(plain.len()), 0);
    let ct = cbc::Encryptor::<aes::Aes256>::new((&key[..32]).into(), (&iv).into())
        .encrypt_padded_vec_mut::<Pkcs7>(&padded_plain);
    let mut blob = iv.to_vec();
    blob.extend_from_slice(&ct);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key[32..]).unwrap();
    mac.update(&blob);
    blob.extend_from_slice(&mac.finalize().into_bytes());
    assert!(enc.ciphertext == blob);
}

#[test]
fn encrypt_pads_to_bucket() {
    for n in [0usize, 1, 541, 542, 1000, 1_000_000, 2 * 1024 * 1024 + 5] {
        let (key, iv) = random_key_iv();
        let enc = encrypt_attachment(&sample(n), &key, iv).unwrap();
        let p = padded(n);
        assert_eq!(enc.ciphertext.len(), 16 + (p / 16 + 1) * 16 + 32, "{n}");
        assert_eq!(enc.ciphertext.len(), ciphertext_len(p), "{n}");
        assert_eq!(enc.ciphertext.len() as u64, encrypted_len(n as u32), "{n}");
    }
    // Fact sheet 1.4 / 2.7.8 examples.
    assert_eq!(encrypted_len(1000), 1072);
    assert_eq!(encrypted_len(100 * 1024 * 1024), 107_335_792);
}

#[test]
fn encrypt_rejects_over_cap() {
    let (key, iv) = random_key_iv();
    let plain = vec![0u8; MAX_ATTACHMENT_BYTES as usize + 1];
    assert_eq!(
        encrypt_attachment(&plain, &key, iv).unwrap_err(),
        AttachmentError::TooLarge
    );
}

#[test]
fn upload_cap_boundary() {
    // Fact sheet 2.7.8: the largest plaintext whose padded ciphertext fits
    // 100 MiB is 102,224,512 bytes.
    assert_eq!(MAX_UPLOAD_CIPHERTEXT_BYTES, 100 * 1024 * 1024);
    assert!(fits_upload(102_224_512));
    assert!(!fits_upload(102_224_513));
    assert_eq!(MAX_SEND_PLAINTEXT_BYTES, 102_224_512);
    assert!(fits_upload(MAX_SEND_PLAINTEXT_BYTES));
    assert!(!fits_upload(MAX_SEND_PLAINTEXT_BYTES + 1));
    assert!(fits_upload(0));
    assert!(!fits_upload(MAX_ATTACHMENT_BYTES));
}

#[test]
fn encrypted_attachment_debug_is_redacted() {
    let (key, iv) = random_key_iv();
    let enc = encrypt_attachment(b"secret", &key, iv).unwrap();
    let d = format!("{enc:?}");
    assert!(!d.contains(&format!("{:?}", enc.digest)), "{d}");
    assert_eq!(
        d,
        format!(
            "EncryptedAttachment {{ len: {}, .. }}",
            enc.ciphertext.len()
        )
    );
}

#[test]
fn exactly_the_receive_cap_passes_the_size_checks() {
    // A blob of a MAX_ATTACHMENT_BYTES plaintext, at its exact length,
    // is within the download bound...
    let exact = encrypted_len(MAX_ATTACHMENT_BYTES);
    assert_eq!(exact, 107_335_792);
    assert!(exact <= max_ciphertext_len(MAX_ATTACHMENT_BYTES));
    // ...and decrypt_attachment takes it with size == the cap past the
    // size check and the length bound: what fails is the digest (these
    // bytes are not a real blob), never "too large".
    let key = [0u8; 64];
    let blob = vec![0u8; exact as usize];
    assert_eq!(
        decrypt_attachment(&blob, &key, &ed(&[0; 32]), MAX_ATTACHMENT_BYTES).unwrap_err(),
        AttachmentError::Damaged
    );
    // One byte more of size is too large, before any hashing.
    assert_eq!(
        decrypt_attachment(&blob, &key, &ed(&[0; 32]), MAX_ATTACHMENT_BYTES + 1).unwrap_err(),
        AttachmentError::TooLarge
    );
}
