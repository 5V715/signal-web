// SPDX-License-Identifier: AGPL-3.0-only

use std::io::Write as _;

use aes::Aes256;
use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use flate2::write::GzEncoder;
use flate2::{Compress, Compression, FlushCompress};
use hmac::{Hmac, Mac};
use libsignal_core::Aci;
use prost::Message as _;
use sha2::Sha256;

use super::*;

const IV: [u8; 16] = [b'I'; 16];

fn test_aci() -> Aci {
    Aci::from_uuid_bytes([0x11; 16])
}

fn test_keys() -> BackupKeys {
    derive_keys(&[7u8; 32], &test_aci()).expect("derive")
}

/// Encrypts and MACs an arbitrary (already gzipped) plaintext in the legacy layout.
pub(crate) fn seal(keys: &BackupKeys, gzipped: &[u8]) -> Vec<u8> {
    let enc = cbc::Encryptor::<Aes256>::new((&keys.aes_key).into(), (&IV).into());
    let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(gzipped);
    let mut out = IV.to_vec();
    out.extend_from_slice(&ct);
    let mut mac = Hmac::<Sha256>::new_from_slice(&keys.hmac_key).unwrap();
    mac.update(&out);
    out.extend_from_slice(&mac.finalize().into_bytes());
    out
}

fn gzip(plain: &[u8]) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(plain).unwrap();
    gz.finish().unwrap()
}

fn encode_frame(frame: &Frame) -> Vec<u8> {
    match frame {
        Frame::Info(info) => info.encode_length_delimited_to_vec(),
        Frame::Item(item) => item.encode_length_delimited_to_vec(),
    }
}

/// Test-only archive writer: varint-delimited frames, gzip, AES-256-CBC, HMAC-SHA256.
pub(crate) fn make_archive(keys: &BackupKeys, frames: &[Frame]) -> Vec<u8> {
    let plain: Vec<u8> = frames.iter().flat_map(encode_frame).collect();
    seal(keys, &gzip(&plain))
}

/// [`make_archive`] with `tail` (raw bytes, e.g. a broken frame) after the
/// frames, inside the MAC.
pub(crate) fn make_archive_with_tail(keys: &BackupKeys, frames: &[Frame], tail: &[u8]) -> Vec<u8> {
    let mut plain: Vec<u8> = frames.iter().flat_map(encode_frame).collect();
    plain.extend_from_slice(tail);
    seal(keys, &gzip(&plain))
}

pub(crate) fn info() -> Frame {
    Frame::Info(proto::BackupInfo {
        version: 1,
        backup_time_ms: 1_705_692_409_729,
        ..Default::default()
    })
}

fn item(item: proto::frame::Item) -> Frame {
    Frame::Item(Box::new(proto::Frame { item: Some(item) }))
}

fn sample_frames() -> Vec<Frame> {
    vec![
        info(),
        item(proto::frame::Item::Account(proto::AccountData {
            given_name: "Alice".into(),
            ..Default::default()
        })),
        item(proto::frame::Item::Recipient(proto::Recipient {
            id: 2,
            destination: Some(proto::recipient::Destination::Self_(proto::Self_::default())),
        })),
        item(proto::frame::Item::Chat(proto::Chat {
            id: 1,
            recipient_id: 2,
            ..Default::default()
        })),
    ]
}

fn collect(ciphertext: &[u8], keys: &BackupKeys) -> Result<Vec<(u64, Frame)>, BackupError> {
    frames(ciphertext, keys)?.collect()
}

#[test]
fn roundtrip_frames_in_order() {
    let keys = test_keys();
    let input = sample_frames();
    let archive = make_archive(&keys, &input);
    verify_archive(&archive, &keys).expect("verifies");
    let got = collect(&archive, &keys).expect("reads");
    let expected: Vec<(u64, Frame)> = input
        .into_iter()
        .enumerate()
        .map(|(i, f)| (i as u64, f))
        .collect();
    assert_eq!(got, expected);
}

#[test]
fn bad_mac_rejected_before_decrypt() {
    let keys = test_keys();
    let archive = make_archive(&keys, &sample_frames());
    // Every single-byte flip (IV, ciphertext, MAC) is a MAC failure.
    for i in [
        0,
        15,
        16,
        archive.len() / 2,
        archive.len() - 33,
        archive.len() - 1,
    ] {
        let mut bad = archive.clone();
        bad[i] ^= 0x01;
        assert_eq!(
            verify_archive(&bad, &keys),
            Err(BackupError::Mac),
            "byte {i}"
        );
        assert_eq!(
            frames(&bad, &keys).err(),
            Some(BackupError::Mac),
            "byte {i}"
        );
    }
    // Garbage that would fail gzip/padding is reported as a MAC failure: nothing
    // is decrypted or parsed before the MAC has verified.
    let garbage = vec![0x5a; 16 + 64 + 32];
    assert_eq!(frames(&garbage, &keys).err(), Some(BackupError::Mac));
    // The wrong key is a MAC failure too.
    let other = derive_keys(&[8u8; 32], &test_aci()).unwrap();
    assert_eq!(frames(&archive, &other).err(), Some(BackupError::Mac));
}

#[test]
fn truncated_rejected() {
    let keys = test_keys();
    let archive = make_archive(&keys, &sample_frames());
    assert!(frames(&archive[..47], &keys).is_err());
    assert!(verify_archive(&archive[..47], &keys).is_err());
    // Every prefix (and the empty input) fails cleanly.
    for len in 0..archive.len() {
        assert!(frames(&archive[..len], &keys).is_err(), "prefix {len}");
    }
}

#[test]
fn truncated_plaintext_rejected_after_mac() {
    // A correctly MACed archive whose frame stream ends mid-frame.
    let keys = test_keys();
    let mut plain: Vec<u8> = sample_frames().iter().flat_map(encode_frame).collect();
    plain.truncate(plain.len() - 3);
    let archive = seal(&keys, &gzip(&plain));
    let got = collect(&archive, &keys);
    assert!(matches!(got, Err(BackupError::Format(_))), "{got:?}");
    // Not gzip at all.
    let archive = seal(&keys, b"definitely not a gzip stream");
    assert!(matches!(
        collect(&archive, &keys),
        Err(BackupError::Format(_))
    ));
    // Valid gzip, empty frame stream: no BackupInfo.
    let archive = seal(&keys, &gzip(&[]));
    assert!(matches!(
        collect(&archive, &keys),
        Err(BackupError::Format(_))
    ));
}

/// A correctly MACed archive whose PKCS#7 padding is wrong: a decryption
/// failure (`Crypto`), never a frame or a format error.
#[test]
fn bad_padding_with_valid_mac_is_a_crypto_error() {
    use aes::cipher::block_padding::NoPadding;
    let keys = test_keys();
    let gz = gzip(
        &sample_frames()
            .iter()
            .flat_map(encode_frame)
            .collect::<Vec<u8>>(),
    );
    let fill = 16 - gz.len() % 16;
    // Last byte 0; last byte over the block size; inconsistent pad bytes; a
    // pad byte count that is right but whose bytes are not all equal.
    let bad_tails: [Vec<u8>; 4] = [
        vec![0u8; fill],
        [vec![0u8; fill - 1], vec![17]].concat(),
        [vec![1u8; 16 + fill - 1], vec![16]].concat(),
        [vec![9u8; fill + 16 - 3], vec![2, 3, 3]].concat(),
    ];
    for tail in bad_tails {
        let mut plain = gz.clone();
        plain.extend_from_slice(&tail);
        assert!(plain.len().is_multiple_of(16));
        let enc = cbc::Encryptor::<Aes256>::new((&keys.aes_key).into(), (&IV).into());
        let ct = enc.encrypt_padded_vec_mut::<NoPadding>(&plain);
        let mut archive = IV.to_vec();
        archive.extend_from_slice(&ct);
        let mut mac = Hmac::<Sha256>::new_from_slice(&keys.hmac_key).unwrap();
        mac.update(&archive);
        archive.extend_from_slice(&mac.finalize().into_bytes());
        verify_archive(&archive, &keys).expect("MAC ok");
        assert_eq!(
            collect(&archive, &keys),
            Err(BackupError::Crypto),
            "{tail:?}"
        );
    }
}

/// Bytes after the end of the gzip member (inside the MAC) are ignored, as
/// libsignal's reader does: the frames before them are all read.
#[test]
fn trailing_bytes_after_the_gzip_member_are_accepted() {
    let keys = test_keys();
    let input = sample_frames();
    let plain: Vec<u8> = input.iter().flat_map(encode_frame).collect();
    for tail in [&b"x"[..], &[0u8; 100][..], &[0x1f, 0x8b, 8, 0][..]] {
        let mut gz = gzip(&plain);
        gz.extend_from_slice(tail);
        let archive = seal(&keys, &gz);
        let got = collect(&archive, &keys).expect("reads");
        assert_eq!(got.len(), input.len());
        assert_eq!(got.last().unwrap().1, input[input.len() - 1]);
    }
}

#[test]
fn oversized_frame_rejected() {
    let keys = test_keys();
    let mut plain = encode_frame(&info());
    prost::encoding::encode_varint(MAX_FRAME_BYTES + 1, &mut plain);
    let archive = seal(&keys, &gzip(&plain));
    let mut it = frames(&archive, &keys).expect("MAC ok");
    assert!(matches!(it.next(), Some(Ok((0, Frame::Info(_))))));
    assert!(matches!(it.next(), Some(Err(BackupError::Format(_)))));
    // The iterator is fused after an error.
    assert!(it.next().is_none());

    // A varint longer than 10 bytes is a format error as well.
    let mut plain = encode_frame(&info());
    plain.extend_from_slice(&[0xff; 11]);
    let archive = seal(&keys, &gzip(&plain));
    let got = collect(&archive, &keys);
    assert!(matches!(got, Err(BackupError::Format(_))), "{got:?}");
}

#[test]
fn bad_frame_bytes_rejected() {
    let keys = test_keys();
    let mut plain = encode_frame(&info());
    // Length 3, then bytes that are not a valid Frame (truncated varint field).
    plain.extend_from_slice(&[3, 0x08, 0xff, 0xff]);
    let archive = seal(&keys, &gzip(&plain));
    let got = collect(&archive, &keys);
    assert!(matches!(got, Err(BackupError::Format(_))), "{got:?}");
}

/// A gzip stream that inflates to more than `cap` bytes of valid-looking
/// frames (each just under `MAX_FRAME_BYTES`, holding one unknown field of
/// zeros), from about `cap / 1000` bytes. Built from one sync-flushed deflate
/// segment repeated: every repetition sees the same 32 KiB window (zeros),
/// so it decodes the same way.
fn gzip_bomb(cap: u64) -> Vec<u8> {
    const UNKNOWN_FIELD_KEY: u64 = (1000 << 3) | 2;
    let body_len = MAX_FRAME_BYTES - 16;
    let mut frame = Vec::new();
    prost::encoding::encode_varint(UNKNOWN_FIELD_KEY, &mut frame);
    prost::encoding::encode_varint(body_len, &mut frame);
    frame.resize(frame.len() + body_len as usize, 0);
    let mut unit = Vec::new();
    prost::encoding::encode_varint(frame.len() as u64, &mut unit);
    unit.extend_from_slice(&frame);

    let mut z = Compress::new(Compression::best(), false);
    // Compresses `input` and sync-flushes: the output ends on a byte boundary.
    let mut segment = |input: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        let start = z.total_in();
        loop {
            out.reserve(64 * 1024);
            let consumed = (z.total_in() - start) as usize;
            z.compress_vec(&input[consumed..], &mut out, FlushCompress::Sync)
                .unwrap();
            // Done once all input is in and the flush did not fill the buffer.
            if (z.total_in() - start) as usize == input.len() && out.len() < out.capacity() {
                break out;
            }
        }
    };
    let head = segment(&encode_frame(&info()));
    let first = segment(&unit);
    let repeat = segment(&unit);

    let units = (cap / unit.len() as u64) + 2;
    let mut gz = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    gz.extend_from_slice(&head);
    gz.extend_from_slice(&first);
    for _ in 1..units {
        gz.extend_from_slice(&repeat);
    }
    gz
}

/// Reads `archive` (MAC-checked) with a decompression cap of `cap` until the
/// first error; returns it and the number of frames read before it.
fn read_bomb(archive: &[u8], keys: &BackupKeys, cap: u64) -> (BackupError, u64) {
    verify_archive(archive, keys).expect("MAC ok");
    let mut it = open_with_cap(archive, keys, cap).expect("opens");
    let mut count = 0u64;
    let err = loop {
        match it.next() {
            Some(Ok(_)) => count += 1,
            Some(Err(e)) => break e,
            None => panic!("bomb ended without error after {count} frames"),
        }
    };
    assert!(it.next().is_none(), "fused");
    (err, count)
}

/// The cap stops a gzip bomb. Run with a 64 MiB cap so it is fast in debug
/// builds; `gzip_bomb_bounded_at_the_production_cap` (ignored) runs the
/// same bomb against the real 4 GiB cap, and
/// `production_reader_uses_the_production_cap` pins that `frames()` uses it.
#[test]
fn gzip_bomb_bounded() {
    const CAP: u64 = 64 * 1024 * 1024;
    let keys = test_keys();
    let archive = seal(&keys, &gzip_bomb(CAP));
    assert!(
        archive.len() < 1024 * 1024,
        "bomb is small: {}",
        archive.len()
    );
    let (err, count) = read_bomb(&archive, &keys, CAP);
    assert_eq!(err, BackupError::TooLarge);
    // It got past most of the limit: the cap, not some other error, stopped it.
    assert!(
        count * MAX_FRAME_BYTES > CAP - 2 * MAX_FRAME_BYTES,
        "{count}"
    );
    // Under a larger cap the same stream reads further.
    let (err, more) = read_bomb(&archive, &keys, 2 * CAP);
    assert_ne!(err, BackupError::TooLarge);
    assert!(more > count);
}

/// The full-size bomb against [`MAX_DECOMPRESSED_BYTES`] (about 25 s in a
/// debug build): `cargo test -p signal-web-core --release -- --ignored gzip_bomb`.
#[test]
#[ignore = "slow in debug builds; gzip_bomb_bounded covers the cap with 64 MiB"]
fn gzip_bomb_bounded_at_the_production_cap() {
    let keys = test_keys();
    let archive = seal(&keys, &gzip_bomb(MAX_DECOMPRESSED_BYTES));
    assert!(
        archive.len() < 16 * 1024 * 1024,
        "bomb is small: {}",
        archive.len()
    );
    let mut it = frames(&archive, &keys).expect("MAC ok");
    let mut count = 0u64;
    let err = loop {
        match it.next() {
            Some(Ok(_)) => count += 1,
            Some(Err(e)) => break e,
            None => panic!("bomb ended without error after {count} frames"),
        }
    };
    assert_eq!(err, BackupError::TooLarge);
    assert!(count * MAX_FRAME_BYTES > MAX_DECOMPRESSED_BYTES - 2 * MAX_FRAME_BYTES);
}

/// `frames()` and `VerifiedArchive::frames()` read with the 4 GiB cap, not
/// the small one the fast bomb test injects.
#[test]
fn production_reader_uses_the_production_cap() {
    let keys = test_keys();
    let archive = make_archive(&keys, &sample_frames());
    assert_eq!(
        frames(&archive, &keys).unwrap().limit(),
        MAX_DECOMPRESSED_BYTES
    );
    let verified =
        futures::executor::block_on(verify_archive_yielding(&archive, &keys, || async {})).unwrap();
    assert_eq!(verified.frames().unwrap().limit(), MAX_DECOMPRESSED_BYTES);
}

#[test]
fn oversized_archive_rejected() {
    // Length is checked before anything else; no 512 MiB allocation needed to
    // see the bound, so check the predicate directly.
    assert_eq!(MAX_ARCHIVE_BYTES, 512 * 1024 * 1024);
    assert_eq!(MAX_FRAME_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_DECOMPRESSED_BYTES, 4 * 1024 * 1024 * 1024);
    assert_eq!(
        check_len(MAX_ARCHIVE_BYTES as usize + 1),
        Err(BackupError::TooLarge)
    );
    assert_eq!(check_len(47), Err(BackupError::Format("archive too short")));
    assert_eq!(
        check_len(16 + 16 + 32 + 1),
        Err(BackupError::Format("archive not block aligned"))
    );
    assert_eq!(check_len(16 + 16 + 32), Ok(()));
}

#[test]
fn errors_carry_no_content() {
    assert_eq!(
        BackupError::Mac.to_string(),
        "history archive could not be verified"
    );
    assert_eq!(
        BackupError::TooLarge.to_string(),
        "history archive is too large"
    );
    assert_eq!(
        BackupError::Crypto.to_string(),
        "history archive could not be decrypted"
    );
    assert_eq!(
        BackupError::Format("x").to_string(),
        "history archive is malformed: x"
    );
}

/// libsignal's own vector (rust/message-backup/src/key.rs, `message_backup_key_legacy`):
/// account entropy pool + ACI -> legacy (no forward-secrecy token) MessageBackupKey.
#[test]
fn key_derivation_matches_vector() {
    use libsignal_account_keys::{AccountEntropyPool, BackupKey};
    let aep: AccountEntropyPool =
        "dtjs858asj6tv0jzsqrsmj0ubp335pisj98e9ssnss8myoc08drhtcktyawvx45l"
            .parse()
            .unwrap();
    let backup_key = BackupKey::derive_from_account_entropy_pool(&aep);
    let aci = Aci::from_uuid_bytes(hex16("659aa5f4a28dfcc11ea1b997537a3d95"));
    let keys = derive_keys(&backup_key.0, &aci).unwrap();
    assert_eq!(
        hex(&keys.hmac_key),
        "f425e22a607c529717e1e1b29f9fe139f9d1c7e7d01e371c7753c544a3026649"
    );
    assert_eq!(
        hex(&keys.aes_key),
        "e143f4ad5668d8bfed2f88562f0693f53bda2c0e55c9d71730f30e24695fd6df"
    );
    // Our backup id equals libsignal's.
    assert_eq!(
        backup_id(&backup_key.0, &aci),
        backup_key.derive_backup_id(&aci).0
    );
}

/// libsignal's legacy-layout test archive
/// (rust/message-backup/tests/res/test-cases/valid-encrypted/legacy-account.binproto.encrypted,
/// v0.108.1): account entropy pool "m" x 64, ACI 0x11 x 16; BackupInfo + 3 frames.
#[test]
fn reads_libsignal_legacy_test_archive() {
    use libsignal_account_keys::{AccountEntropyPool, BackupKey};
    let aep: AccountEntropyPool = "m".repeat(64).parse().unwrap();
    let backup_key = BackupKey::derive_from_account_entropy_pool(&aep);
    let keys = derive_keys(&backup_key.0, &test_aci()).unwrap();
    let archive = include_bytes!("testdata/legacy-account.binproto.encrypted");
    let got = collect(archive, &keys).expect("reads");
    assert_eq!(got.len(), 4);
    let Frame::Info(info) = &got[0].1 else {
        panic!("first frame is BackupInfo")
    };
    assert_eq!(info.version, 1);
    assert_eq!(info.backup_time_ms, 1_705_692_409_729);
    let kinds: Vec<_> = got[1..]
        .iter()
        .map(|(i, f)| match f {
            Frame::Item(f) => (
                *i,
                match f.item {
                    Some(proto::frame::Item::Account(_)) => "account",
                    Some(proto::frame::Item::Recipient(_)) => "recipient",
                    Some(proto::frame::Item::Chat(_)) => "chat",
                    _ => "other",
                },
            ),
            Frame::Info(_) => (*i, "info"),
        })
        .collect();
    assert_eq!(kinds, [(1, "account"), (2, "recipient"), (3, "chat")]);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex16(s: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

#[test]
fn verify_yielding_pauses_and_reads_once_verified() {
    use std::cell::Cell;
    let keys = test_keys();
    // Over two VERIFY_CHUNKs of incompressible-ish frames.
    let mut input = vec![info()];
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..3 {
        let name: String = (0..VERIFY_CHUNK)
            .map(|_| {
                // xorshift: letters that gzip cannot squeeze much.
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                char::from(b'a' + (x % 26) as u8)
            })
            .collect();
        input.push(item(proto::frame::Item::Account(proto::AccountData {
            given_name: name,
            ..Default::default()
        })));
    }
    let archive = make_archive(&keys, &input);
    let pauses = Cell::new(0usize);
    let pause = || {
        pauses.set(pauses.get() + 1);
        async {}
    };
    let verified =
        futures::executor::block_on(verify_archive_yielding(&archive, &keys, pause)).unwrap();
    assert_eq!(pauses.get(), (archive.len() - 32).div_ceil(VERIFY_CHUNK));
    assert!(pauses.get() >= 2);
    let got: Vec<(u64, Frame)> = verified
        .frames()
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(got.len(), input.len());
    assert_eq!(got[3].1, input[3]);

    // Any flipped byte is a MAC failure; nothing to read.
    let mut bad = archive.clone();
    bad[archive.len() / 2] ^= 1;
    let r = futures::executor::block_on(verify_archive_yielding(&bad, &keys, || async {}));
    assert_eq!(r.err(), Some(BackupError::Mac));
    let r = futures::executor::block_on(verify_archive_yielding(&bad[..40], &keys, || async {}));
    assert!(matches!(r, Err(BackupError::Format(_))));
}

/// The hash and MAC state behind the archive keys (HKDF's PRK, the HMAC
/// ipad/opad states), the locator hash and the attachment plaintext hashes
/// is wiped on drop: the crates in use implement `ZeroizeOnDrop` for it.
/// (A compile-time check: with hmac 0.12/hkdf 0.12/sha2 0.10, or without
/// their `zeroize` feature, this does not build.)
#[test]
fn hash_and_mac_state_is_wiped_on_drop() {
    use zeroize::ZeroizeOnDrop;
    fn wiped<T: ZeroizeOnDrop>() {}
    // The hasher (locator hash, plaintext hashes): core and block buffer.
    // `super::Sha256` is the one HKDF and the archive HMAC run on.
    wiped::<super::Sha256>();
    wiped::<sha2_011::Sha256>();
    // The core HMAC and HKDF keep their key states in (`HmacCore` holds two).
    wiped::<<sha2_011::Sha256 as sha2_011::digest::block_api::EagerHash>::Core>();
    // HMAC's own block buffer.
    wiped::<sha2_011::digest::block_api::Buffer<hmac013::block_api::HmacCore<sha2_011::Sha256>>>();
}
