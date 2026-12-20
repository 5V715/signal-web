// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::chat::Response as ChatResponse;
use crate::sealed::access::access_key;
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures::executor::block_on;
use std::cell::RefCell;
use zkgroup::profiles::ProfileKey;

/// 22 base64url characters (a 16-byte object, as the servers encode it).
const OBJ: &str = "AbCdEfGhIjKlMnOpQr_-01";
/// 43 base64url characters (a 32-byte group id, unpadded).
fn gid() -> String {
    "Zz9_-".repeat(8) + "abc"
}
fn profile_path() -> String {
    format!("profiles/{OBJ}==")
}
fn group_path() -> String {
    format!("groups/{}/{OBJ}", gid())
}

const PK: [u8; 32] = [0x42; 32];
fn aci() -> Aci {
    Aci::from_uuid_bytes([0x5a; 16])
}

// ------------------------------------------------------------ paths

#[test]
fn avatar_path_formats() {
    assert_eq!(OBJ.len(), 22);
    assert_eq!(gid().len(), 43);
    assert!(valid_avatar_path(&profile_path(), "profiles/"));
    assert!(valid_avatar_path(&group_path(), "groups/"));
    // A path is only valid under its own prefix; unknown prefixes never.
    assert!(!valid_avatar_path(&profile_path(), "groups/"));
    assert!(!valid_avatar_path(&group_path(), "profiles/"));
    assert!(!valid_avatar_path(&profile_path(), "attachments/"));
    assert!(!valid_avatar_path(&profile_path(), ""));

    let short = &OBJ[..21];
    let long = format!("{OBJ}A");
    let bad_profiles = [
        String::new(),
        "profiles/".into(),
        format!("profiles/{OBJ}"),       // missing ==
        format!("profiles/{OBJ}="),      // one =
        format!("profiles/{OBJ}==="),    // three =
        format!("profiles/{short}=="),   // 21 chars
        format!("profiles/{long}=="),    // 23 chars
        format!("profiles/{short}A=A"),  // = inside
        format!("profiles//{short}=="),  // extra slash
        format!("profiles/{OBJ}==/"),    // trailing slash
        format!("/profiles/{OBJ}=="),    // leading slash
        format!("profiles/{short}%=="),  // %
        format!("profiles/{short}.=="),  // .
        format!("profiles/{short}?=="),  // ?
        format!("profiles/{short}#=="),  // #
        format!("profiles/{short}+=="),  // standard alphabet
        format!("profiles/../{OBJ}"),    // traversal
        format!("profiles/%2f{OBJ}"),    // encoded slash
        format!("profiles/{OBJ}==?x=1"), // query
        format!("Profiles/{OBJ}=="),     // case
        format!("profiles/{short}é=="),  // non-ASCII
        format!("groups/{OBJ}=="),       // wrong prefix
    ];
    for p in &bad_profiles {
        assert!(!valid_avatar_path(p, "profiles/"), "{p:?}");
    }

    let g = gid();
    let g42 = &g[..42];
    let bad_groups = [
        "groups/".to_string(),
        format!("groups/{g}"),                 // no object
        format!("groups/{g}/"),                // empty object
        format!("groups/{g}{OBJ}"),            // no inner slash
        format!("groups/{g}//{OBJ}"),          // double slash
        format!("groups/{g}/{OBJ}/"),          // trailing slash
        format!("groups/{g}/{OBJ}/x"),         // extra part
        format!("groups/{g42}/{OBJ}"),         // 42-char id
        format!("groups/{g}A/{OBJ}"),          // 44-char id
        format!("groups/{g}/{}", &OBJ[..21]),  // 21-char object
        format!("groups/{g}/{OBJ}A"),          // 23-char object
        format!("groups/{g}/{OBJ}=="),         // padded object
        format!("groups/{g42}%/{OBJ}"),        // %
        format!("groups/{g42}./{OBJ}"),        // .
        format!("groups/{g}/{}?", &OBJ[..21]), // ?
        format!("groups/{g}/{}#", &OBJ[..21]), // #
        format!("groups/{g42}%2f{OBJ}"),       // encoded slash
        format!("/groups/{g}/{OBJ}"),          // leading slash
        format!("groups/../{OBJ}"),            // traversal
    ];
    for p in &bad_groups {
        assert!(!valid_avatar_path(p, "groups/"), "{p:?}");
    }
}

// ------------------------------------------------------------ fetch

/// One recorded request: verb, path, headers and body.
type Seen = (String, String, Vec<String>, Option<Vec<u8>>);

/// Answers every request with one canned response and records requests.
struct Canned {
    status: u16,
    body: Vec<u8>,
    seen: RefCell<Vec<Seen>>,
}

#[async_trait(?Send)]
impl Requester for Canned {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<ChatResponse, CoreError> {
        self.seen
            .borrow_mut()
            .push((verb.into(), path.into(), headers, body));
        Ok(ChatResponse {
            status: self.status,
            headers: vec![],
            body: self.body.clone(),
        })
    }
}

fn canned(status: u16, body: impl Into<Vec<u8>>) -> Canned {
    Canned {
        status,
        body: body.into(),
        seen: RefCell::default(),
    }
}

fn fetch(chat: &Canned) -> Result<Option<String>, CoreError> {
    block_on(fetch_avatar_path(chat, &aci(), &PK))
}

/// Known answer for zkgroup `ProfileKeyVersion` of (`PK` = 32 × 0x42,
/// `aci()` = UUID bytes 16 × 0x5a). libsignal v0.108.1 has no fixed vector
/// for it, so it was computed once with zkgroup v0.108.1
/// (`ProfileKey::create(PK).get_profile_key_version(aci()).hex_bytes()`) on
/// 2026-12-20 and pinned here: a change in the derivation or the hex
/// encoding fails [`profile_key_version_kat`].
const VERSION_KAT: &str = "571205c03a763a0cb771aa37d1dec6fa0841905218a1bbf07ee1c5b9b9172bbe";

#[test]
fn profile_key_version_kat() {
    assert_eq!(version_hex(), VERSION_KAT);
    assert_eq!(
        profile_key_version_hex(&aci(), &PK).as_str(),
        VERSION_KAT,
        "the request path uses the pinned version"
    );
}

fn version_hex() -> String {
    let v = ProfileKey::create(PK).get_profile_key_version(aci());
    String::from_utf8(v.hex_bytes().to_vec()).unwrap()
}

#[test]
fn avatar_path_from_profile_json() {
    let ok = format!(
        r#"{{"identityKey":"BQ==","name":"bmFtZQ==","avatar":"{}","unidentifiedAccess":"x","capabilities":{{}},"badges":[]}}"#,
        profile_path()
    );
    assert_eq!(fetch(&canned(200, ok)).unwrap(), Some(profile_path()));
    for body in [
        r#"{"name":"bmFtZQ=="}"#.to_string(),
        r#"{"avatar":null}"#.into(),
        r#"{"avatar":""}"#.into(),
        format!(r#"{{"avatar":"profiles/../{OBJ}"}}"#),
        format!(r#"{{"avatar":"profiles/%2f{OBJ}"}}"#),
        format!(r#"{{"avatar":"profiles/{OBJ}==?x=1"}}"#),
        format!(r#"{{"avatar":"{}"}}"#, group_path()),
        format!(r#"{{"avatar":"attachments/{OBJ}=="}}"#),
        format!(r#"{{"avatar":"https://cdn.signal.org/profiles/{OBJ}=="}}"#),
    ] {
        assert_eq!(fetch(&canned(200, body.clone())).unwrap(), None, "{body}");
    }
    // Not JSON, or the wrong type: an error, with no body text in it.
    for body in ["<html>secret</html>", r#"{"avatar":7}"#, "[]", ""] {
        let e = fetch(&canned(200, body)).unwrap_err().to_string();
        assert!(!e.contains("secret") && !e.contains("html"), "{e}");
    }
}

#[test]
fn profile_fetch_statuses() {
    for s in [401, 403, 404] {
        assert_eq!(fetch(&canned(s, "{}")).unwrap(), None, "{s}");
    }
    let aci_s = aci().service_id_string();
    let ver = version_hex();
    let check = |r: Result<Option<String>, CoreError>, what: &str| {
        let e = r.expect_err(what);
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(&aci_s), "{what}: {shown}");
        assert!(!shown.contains(&ver), "{what}: {shown}");
        assert!(!shown.contains("/v1/profile"), "{what}: {shown}");
        e
    };
    for s in [500, 429, 302, 400, 413] {
        let e = check(fetch(&canned(s, "{}")), &format!("{s}"));
        assert!(matches!(e, CoreError::Network(_)), "{s}: {e:?}");
    }
    // A body over 64 KiB, even valid JSON, is refused.
    let big = format!(
        r#"{{"avatar":"{}","pad":"{}"}}"#,
        profile_path(),
        "a".repeat(64 * 1024)
    );
    check(fetch(&canned(200, big)), "over 64 KiB");
    let at_cap = {
        let head = format!(r#"{{"avatar":"{}","pad":""#, profile_path());
        let pad = 64 * 1024 - head.len() - 2;
        format!("{head}{}\"}}", "a".repeat(pad))
    };
    assert_eq!(at_cap.len(), 64 * 1024);
    assert_eq!(fetch(&canned(200, at_cap)).unwrap(), Some(profile_path()));
}

#[test]
fn profile_fetch_sends_access_key() {
    let chat = canned(200, "{}");
    fetch(&chat).unwrap();
    let seen = chat.seen.borrow();
    assert_eq!(seen.len(), 1);
    let (verb, path, headers, body) = &seen[0];
    assert_eq!(verb, "GET");
    let ver = version_hex();
    assert_eq!(ver.len(), 64);
    assert!(
        ver.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(
        path,
        &format!("/v1/profile/{}/{VERSION_KAT}", aci().service_id_string())
    );
    let key = STANDARD.encode(*access_key(&PK));
    assert_eq!(headers, &vec![format!("Unidentified-Access-Key:{key}")]);
    assert!(body.is_none());
}

// ------------------------------------------------------------ decrypt

/// Made with Python `cryptography` AESGCM: key 00..1f, IV a0..ab,
/// plaintext `ff d8 ff e0 "avatar-jpeg"`, no AAD.
const REF_BLOB: &str =
    "a0a1a2a3a4a5a6a7a8a9aaab19c083cd24bd63cb0317aab9771fa7b0c289d6fc998aeaec7379237ce60311";

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn ref_key() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

#[test]
fn decrypt_profile_avatar_roundtrip() {
    let blob = hex(REF_BLOB);
    let pt = decrypt_profile_avatar(&blob, &ref_key()).unwrap();
    assert_eq!(&pt[..], b"\xff\xd8\xff\xe0avatar-jpeg");

    let mut wrong = ref_key();
    wrong[0] ^= 1;
    assert!(decrypt_profile_avatar(&blob, &wrong).is_err());
    let mut tag = blob.clone();
    *tag.last_mut().unwrap() ^= 1;
    assert!(decrypt_profile_avatar(&tag, &ref_key()).is_err());
    let mut iv = blob.clone();
    iv[0] ^= 1;
    assert!(decrypt_profile_avatar(&iv, &ref_key()).is_err());
    // Under 12 + 16 + 1 bytes (Desktop's minimum): refused.
    for n in [0, 12, 28] {
        assert!(
            decrypt_profile_avatar(&blob[..n], &ref_key()).is_err(),
            "{n}"
        );
    }
    // Over the blob cap: refused before decrypting.
    let huge = vec![0u8; MAX_PICTURE_BLOB as usize + 1];
    assert!(decrypt_profile_avatar(&huge, &ref_key()).is_err());
    // Errors carry no key or bytes.
    let e = decrypt_profile_avatar(&tag, &ref_key()).unwrap_err();
    let shown = format!("{e} {e:?}");
    assert!(
        !shown.contains("a0a1") && !shown.contains("avatar-jpeg"),
        "{shown}"
    );
}

// ------------------------------------------------------------ kinds

#[test]
fn picture_kind_vectors() {
    let mut webp = b"RIFF\x10\0\0\0WEBPVP8 ".to_vec();
    webp.extend_from_slice(&[0; 8]);
    let cases: [(&[u8], Option<&str>); 11] = [
        (b"\xff\xd8\xff\xe0\0\x10JFIF", Some("image/jpeg")),
        (b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", Some("image/png")),
        (&webp, Some("image/webp")),
        (b"GIF89a\x01\0\x01\0", None),
        (b"GIF87a\x01\0\x01\0", None),
        (b"<!DOCTYPE html><html>", None),
        (b"", None),
        (b"\xff\xd8", None),
        (b"RIFF\x10\0\0\0WAVEfmt ", None),
        (b"%PDF-1.7", None),
        (b"\0\0\0\x18ftypheic\0\0\0\0heicmif1", None),
    ];
    for (bytes, want) in cases {
        assert_eq!(picture_kind(bytes), want, "{bytes:?}");
    }
}

#[test]
fn picture_limits() {
    assert_eq!(MAX_PICTURE_BLOB, 2 * 1024 * 1024);
    assert_eq!(MAX_PICTURE_BYTES, 512 * 1024);
}
