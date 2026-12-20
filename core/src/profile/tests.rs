// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::chat::Response as ChatResponse;
use crate::sealed::access::access_key;
use async_trait::async_trait;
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

fn fetch_answer(chat: &Canned) -> Result<Option<ProfileAnswer>, CoreError> {
    block_on(fetch_profile(chat, &aci(), &PK))
}

/// The avatar path of a fetch (`None` for no profile or no avatar).
fn fetch(chat: &Canned) -> Result<Option<String>, CoreError> {
    fetch_answer(chat).map(|a| a.and_then(|a| a.avatar).map(|p| (*p).clone()))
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

#[test]
fn profile_answer_has_name_and_avatar() {
    // Name and avatar together.
    let body = format!(r#"{{"name":"AQID","avatar":"{}"}}"#, profile_path());
    let a = fetch_answer(&canned(200, body)).unwrap().unwrap();
    assert_eq!(
        a.avatar.as_deref().map(String::as_str),
        Some(&*profile_path())
    );
    assert!(matches!(&a.name, NameField::Cipher(c) if c[..] == [1, 2, 3]));
    // Name only: the avatar is none, the name is kept.
    let a = fetch_answer(&canned(200, r#"{"name":"AQID"}"#))
        .unwrap()
        .unwrap();
    assert!(a.avatar.is_none());
    assert!(matches!(&a.name, NameField::Cipher(c) if c[..] == [1, 2, 3]));
    // Missing or null name: absent.
    for body in ["{}", r#"{"name":null}"#, r#"{"avatar":null}"#] {
        let a = fetch_answer(&canned(200, body)).unwrap().unwrap();
        assert!(matches!(a.name, NameField::Absent), "{body}");
    }
    // A `name` that is not a string, not base64 or over 1 KiB decoded is
    // `Invalid`; the answer and its avatar are kept (a bad name must not
    // drop the picture). No name text is in Debug.
    let long = STANDARD.encode(vec![7u8; 1025]);
    for name in [
        "7".to_string(),
        "true".into(),
        r#"["AQID"]"#.into(),
        "{}".into(),
        r#""not base64!!""#.into(),
        format!(r#""{long}""#),
    ] {
        let body = format!(r#"{{"name":{name},"avatar":"{}"}}"#, profile_path());
        let a = fetch_answer(&canned(200, body)).unwrap().unwrap();
        assert!(matches!(a.name, NameField::Invalid), "{name}");
        assert_eq!(
            a.avatar.as_deref().map(String::as_str),
            Some(&*profile_path())
        );
        let dbg = format!("{a:?}");
        assert!(dbg.contains("invalid") && !dbg.contains("AQID"), "{dbg}");
    }
    // The body itself must still be a JSON object, and `avatar` a string.
    for body in ["[]", "", r#"{"avatar":7,"name":"AQID"}"#] {
        assert!(fetch_answer(&canned(200, body)).is_err(), "{body}");
    }
    // Exactly 1 KiB decoded is accepted.
    let ok = STANDARD.encode(vec![7u8; 1024]);
    let a = fetch_answer(&canned(200, format!(r#"{{"name":"{ok}"}}"#)))
        .unwrap()
        .unwrap();
    assert!(matches!(&a.name, NameField::Cipher(c) if c.len() == 1024));
    // 401, 403 and 404 stay "no answer".
    for s in [401, 403, 404] {
        assert!(
            fetch_answer(&canned(s, r#"{"name":"AQID"}"#))
                .unwrap()
                .is_none()
        );
    }
    // Debug shows neither name nor path.
    let body = format!(r#"{{"name":"AQID","avatar":"{}"}}"#, profile_path());
    let a = fetch_answer(&canned(200, body)).unwrap().unwrap();
    let dbg = format!("{a:?}");
    assert!(!dbg.contains(OBJ) && !dbg.contains("AQID"), "{dbg}");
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

// ------------------------------------------------------------ names

// Made with Python `cryptography` 50.0.1 `AESGCM(key).encrypt(iv, pt, None)`
// on 2026-12-20: key 00..1f, IV b0..bb, no AAD; blob = IV ‖ ct ‖ tag. The
// plaintext of each is named in its comment.
/// `"Ada\0Lovelace\0\0\0"`
const NAME_ADA_LOVELACE: &str =
    "b0b1b2b3b4b5b6b7b8b9babbd8313baba0a2cd3a2b99f4c7cd5d88e5dac4ef86edbdf22ca125147f555904";
/// `"Ada\0\0\0"`
const NAME_ADA_ONLY: &str = "b0b1b2b3b4b5b6b7b8b9babbd8313babeccdf6562ace020c717bfacc657654314993";
/// `"\0Lovelace"`
const NAME_EMPTY_GIVEN: &str =
    "b0b1b2b3b4b5b6b7b8b9babb991935dd89a1da3c2204d9368cae33023f6415a6a710837d6a";
/// `b"Ad\xff\0Lovelace"` (invalid UTF-8)
const NAME_BAD_UTF8: &str =
    "b0b1b2b3b4b5b6b7b8b9babbd831a5aba0a2cd3a2b99f4c7dd6ee77e6ee18034eda9a7c8e54a34c7";
/// `"A\x07d\u202ea\x7f\0Lo\x1bve"` (controls, an RTL override)
const NAME_CTRL_RTL: &str =
    "b0b1b2b3b4b5b6b7b8b9babbd8523e496c63da2047b4f8b9bb38218fce030ebe4ef13ecc5e460757fbe8";
/// `"   \0Lovelace"` (a blank given name)
const NAME_BLANK_GIVEN: &str =
    "b0b1b2b3b4b5b6b7b8b9babbb9757aaba0a2cd3a2b99f4c793d241ea446984fb6d957350798b5724";
/// `"Ada"` (no NUL separator)
const NAME_NO_NUL: &str = "b0b1b2b3b4b5b6b7b8b9babbd8313bb3a1ffc945ae2677d47a373fbe595aa7";
/// `"\u202e\0x"` (the given name is only an override)
const NAME_ONLY_OVERRIDE: &str =
    "b0b1b2b3b4b5b6b7b8b9babb7bd5f4ab9470c861b215f37990935f9a7a42971902";

/// Encrypts `pt` as a profile name under `key` (test-only; the vectors
/// above pin the format independently).
fn seal_name(pt: &[u8], key: &[u8; 32]) -> Vec<u8> {
    use aes_gcm::aead::Aead;
    let iv = [9u8; 12];
    let ct = Aes256Gcm::new_from_slice(key)
        .unwrap()
        .encrypt(Nonce::from_slice(&iv), pt)
        .unwrap();
    [&iv[..], &ct].concat()
}

#[test]
fn decrypt_profile_name_vectors() {
    let k = ref_key();
    let d = |h: &str| decrypt_profile_name(&hex(h), &k);
    assert_eq!(
        d(NAME_ADA_LOVELACE).unwrap(),
        ("Ada".to_string(), Some("Lovelace".to_string()))
    );
    assert_eq!(d(NAME_ADA_ONLY).unwrap(), ("Ada".to_string(), None));
    assert_eq!(d(NAME_NO_NUL).unwrap(), ("Ada".to_string(), None));
    // Control characters are stripped by `names::bound`; the override is
    // kept, as for names from the history import (controller ruling: names
    // are bounded like history-import names, and the renderer's safeText
    // shows bidi controls as visible labels).
    assert_eq!(
        d(NAME_CTRL_RTL).unwrap(),
        ("Ad\u{202e}a".to_string(), Some("Love".to_string()))
    );
    // An empty given name (also after bounding) and bad UTF-8 are errors.
    for h in [NAME_EMPTY_GIVEN, NAME_BLANK_GIVEN, NAME_BAD_UTF8] {
        assert!(d(h).is_err(), "{h}");
    }
    assert_eq!(
        d(NAME_ONLY_OVERRIDE).unwrap(),
        ("\u{202e}".to_string(), Some("x".to_string()))
    );
    // Wrong key, flipped tag or IV bit, too short, too long.
    let blob = hex(NAME_ADA_LOVELACE);
    let mut wrong = k;
    wrong[0] ^= 1;
    assert!(decrypt_profile_name(&blob, &wrong).is_err());
    let mut tag = blob.clone();
    *tag.last_mut().unwrap() ^= 1;
    assert!(decrypt_profile_name(&tag, &k).is_err());
    let mut iv = blob.clone();
    iv[0] ^= 1;
    assert!(decrypt_profile_name(&iv, &k).is_err());
    for n in [0, 12, 28] {
        assert!(decrypt_profile_name(&blob[..n], &k).is_err(), "{n}");
    }
    assert!(decrypt_profile_name(&vec![0u8; 1025], &k).is_err());
    // A name filling the 1 KiB blob cap: the given name is bounded to 256 chars.
    let long = seal_name(
        format!("{}\0{}", "a".repeat(850), "b".repeat(100)).as_bytes(),
        &k,
    );
    let (g, f) = decrypt_profile_name(&long, &k).unwrap();
    assert_eq!((g.chars().count(), f.unwrap().chars().count()), (256, 100));
    // Errors carry no name, key or bytes.
    for blob in [&tag, &hex(NAME_EMPTY_GIVEN), &hex(NAME_BAD_UTF8)] {
        let e = decrypt_profile_name(blob, &k).unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(
            !shown.contains("Lovelace") && !shown.contains("b0b1") && !shown.contains("Ad"),
            "{shown}"
        );
    }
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

#[test]
fn profile_answer_debug_is_exact_and_redacted() {
    let answer = |avatar: bool, name| ProfileAnswer {
        avatar: avatar.then(|| Zeroizing::new(profile_path().to_string())),
        name,
    };
    let cipher = || NameField::Cipher(Zeroizing::new(vec![1, 2, 3]));
    for (a, want) in [
        (
            answer(true, cipher()),
            r#"ProfileAnswer { avatar: Some("<redacted>"), name: "<redacted>" }"#,
        ),
        (
            answer(false, NameField::Absent),
            r#"ProfileAnswer { avatar: None, name: "absent" }"#,
        ),
        (
            answer(false, NameField::Invalid),
            r#"ProfileAnswer { avatar: None, name: "invalid" }"#,
        ),
    ] {
        assert_eq!(format!("{a:?}"), want);
    }
}
