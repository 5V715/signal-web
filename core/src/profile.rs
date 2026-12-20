// SPDX-License-Identifier: AGPL-3.0-only

//! Contact profiles: the avatar path and the encrypted name from a
//! contact's profile, their decryption, and the image types that may be
//! shown.
//!
//! - [`fetch_profile`]: `GET /v1/profile/{aci}/{version}` on the
//!   **unauthenticated** chat with the contact's access key, and nothing
//!   else (signal-facts §2.8.4; ruling P3: anonymous only, no authenticated
//!   fallback, so the server never learns who looks up whom).
//! - [`decrypt_profile_name`]: the same cipher for the `name` (§2.2).
//! - [`valid_avatar_path`]: the exact formats the servers issue (§2.8.2).
//! - [`decrypt_profile_avatar`]: IV(12) ‖ AES-256-GCM ‖ tag(16) under the
//!   profile key, no AAD (§2.8.3).
//! - [`picture_kind`]: JPEG, PNG or WebP by magic bytes, else nothing.
//!
//! Errors are fixed strings: no ACI, path, key, version or body in them.

use crate::CoreError;
use crate::sealed::access::{UnauthAccess, access_key};
use crate::send::Requester;
use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use base64::Engine as _;
use libsignal_core::Aci;
use zeroize::{Zeroize, Zeroizing};
use zkgroup::profiles::ProfileKey;

/// Largest encrypted picture blob downloaded from the CDN (2 MiB).
pub(crate) const MAX_PICTURE_BLOB: u64 = 2 * 1024 * 1024;
/// Largest decoded picture kept (512 KiB).
pub(crate) const MAX_PICTURE_BYTES: usize = 512 * 1024;

/// Body cap of a profile answer (64 KiB; real ones are about 1 KiB).
const PROFILE_BODY_LIMIT: usize = 64 * 1024;
/// AES-GCM nonce and tag lengths of profile ciphertexts.
const IV_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// Shortest blob Desktop accepts: IV, tag and one byte (`decryptProfile`).
const MIN_BLOB: usize = IV_LEN + TAG_LEN + 1;
/// Largest profile name blob accepted (1 KiB; real ones are 81 or 285).
const MAX_NAME_BLOB: usize = 1024;
/// Length of a base64url-encoded 16-byte object without padding.
const OBJECT_LEN: usize = 22;
/// Length of a base64url-encoded 32-byte group id without padding.
const GROUP_ID_LEN: usize = 43;

fn bad_profile() -> CoreError {
    CoreError::Protocol("profile: malformed answer".into())
}

/// What one profile fetch returned: the avatar path and the encrypted
/// name. `Debug` shows neither.
pub(crate) struct ProfileAnswer {
    /// The avatar path, only if [`valid_avatar_path`] accepts it under
    /// `profiles/`; no, an empty or a malformed avatar is `None`.
    pub avatar: Option<Zeroizing<String>>,
    /// The `name` field.
    pub name: NameField,
}

/// The `name` field of a 200 profile answer.
pub(crate) enum NameField {
    /// Missing or null: the contact has no profile name.
    Absent,
    /// Present but not a base64 string, or over [`MAX_NAME_BLOB`] bytes
    /// decoded: no usable name, but the rest of the answer stands.
    Invalid,
    /// The decoded ciphertext (at most [`MAX_NAME_BLOB`] bytes), still
    /// encrypted ([`decrypt_profile_name`]).
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "read by the picture worker's name saving (Task 2)"
        )
    )]
    Cipher(Zeroizing<Vec<u8>>),
}

impl std::fmt::Debug for ProfileAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileAnswer")
            .field("avatar", &self.avatar.as_ref().map(|_| "<redacted>"))
            .field(
                "name",
                &match self.name {
                    NameField::Absent => "absent",
                    NameField::Invalid => "invalid",
                    NameField::Cipher(_) => "<redacted>",
                },
            )
            .finish()
    }
}

/// The profile of the contact `aci` whose profile key is `profile_key`:
/// `GET /v1/profile/{aci}/{version}` on `chat` (the unauthenticated chat)
/// with exactly one header, the contact's `Unidentified-Access-Key`
/// (module docs, P3).
///
/// 401, 403 (wrong or stale access key, unknown account: the server never
/// answers 404 to an unauthenticated request) and 404 are `Ok(None)`:
/// never retried authenticated. 429 and every other status are a fixed
/// `Network` error; a 200 body over 64 KiB or one that does not parse is
/// a fixed `Protocol` error, and so is a non-string `avatar`. A bad `name` is
/// [`NameField::Invalid`], not an error: the avatar stays usable.
///
/// The 64 KiB cap bounds the parse only: the answer has already been
/// received whole by then. The receive itself is bounded by the chat
/// layer's WebSocket limits ([`crate::net::ws::MAX_FRAME_PAYLOAD`] and
/// [`crate::net::ws::MAX_MESSAGE`], 16 MiB).
pub(crate) async fn fetch_profile(
    chat: &(impl Requester + ?Sized),
    aci: &Aci,
    profile_key: &[u8; 32],
) -> Result<Option<ProfileAnswer>, CoreError> {
    let version = profile_key_version_hex(aci, profile_key);
    let (name, value) = UnauthAccess::AccessKey(access_key(profile_key)).header();
    let header = Zeroizing::new(format!("{name}:{}", value.as_str()));
    let path = Zeroizing::new(format!(
        "/v1/profile/{}/{}",
        aci.service_id_string(),
        version.as_str()
    ));
    let resp = chat
        .request("GET", &path, vec![(*header).clone()], None)
        .await?;
    let body = Zeroizing::new(resp.body);
    match resp.status {
        200 => {}
        401 | 403 | 404 => return Ok(None),
        429 => return Err(CoreError::Network("profile: rate limited".into())),
        _ => return Err(CoreError::Network("profile: fetch failed".into())),
    }
    if body.len() > PROFILE_BODY_LIMIT {
        return Err(bad_profile());
    }
    // serde_json's error text can quote the input: never passed on.
    // A JSON object; only `avatar` and `name` matter (absent or null: none,
    // a string: checked, anything else: malformed). Other fields are ignored.
    let mut obj: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&body).map_err(|_| bad_profile())?;
    let avatar = match obj.remove("avatar") {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(p)) => {
            valid_avatar_path(&p, "profiles/").then(|| Zeroizing::new(p))
        }
        Some(_) => return Err(bad_profile()),
    };
    let name = match obj.remove("name") {
        None | Some(serde_json::Value::Null) => NameField::Absent,
        Some(serde_json::Value::String(s)) => decode_name(&Zeroizing::new(s)),
        Some(_) => NameField::Invalid,
    };
    Ok(Some(ProfileAnswer { avatar, name }))
}

/// The `name` string as a [`NameField`]: `Invalid` unless it is base64 of
/// at most [`MAX_NAME_BLOB`] bytes.
fn decode_name(s: &str) -> NameField {
    // Over the cap even before decoding (4 characters per 3 bytes).
    if s.len() > MAX_NAME_BLOB.div_ceil(3) * 4 {
        return NameField::Invalid;
    }
    match base64::engine::general_purpose::STANDARD.decode(s.as_bytes()) {
        Ok(raw) if raw.len() <= MAX_NAME_BLOB => NameField::Cipher(Zeroizing::new(raw)),
        _ => NameField::Invalid,
    }
}

/// Decrypts a profile name blob: IV(12) ‖ AES-256-GCM ciphertext ‖ tag(16),
/// key = the profile key, no AAD (signal-facts §2.2). The plaintext is the
/// given name, `0x00`, the family name, then zero padding (held in
/// `Zeroizing`). It is split at the first `0x00`, trailing NULs are
/// stripped, and both parts go through [`crate::names::bound`]. An empty
/// family name is `None`.
///
/// A blob under 29 or over [`MAX_NAME_BLOB`] bytes, a failed tag check,
/// invalid UTF-8 and an empty given name (also once bounded, or blank after `trim`) are one fixed
/// `Protocol` error.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "called by the picture worker's name saving (Task 2)"
    )
)]
pub(crate) fn decrypt_profile_name(
    blob: &[u8],
    profile_key: &[u8; 32],
) -> Result<(String, Option<String>), CoreError> {
    let bad = || CoreError::Protocol("profile name: cannot decrypt".into());
    if blob.len() < MIN_BLOB || blob.len() > MAX_NAME_BLOB {
        return Err(bad());
    }
    let (iv, rest) = blob.split_at(IV_LEN);
    let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
    let cipher = Aes256Gcm::new_from_slice(profile_key).map_err(|_| bad())?;
    let mut buf = Zeroizing::new(ct.to_vec());
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(iv), b"", &mut buf, Tag::from_slice(tag))
        .map_err(|_| bad())?;
    let (given, family) = match buf.iter().position(|&b| b == 0) {
        Some(i) => (&buf[..i], &buf[i + 1..]),
        None => (&buf[..], &buf[..0]),
    };
    let family = {
        let end = family.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        &family[..end]
    };
    let given = Zeroizing::new(std::str::from_utf8(given).map_err(|_| bad())?.to_owned());
    let given_b = crate::names::bound(&given);
    if given_b.trim().is_empty() {
        return Err(bad());
    }
    let family_b = crate::names::bound(std::str::from_utf8(family).map_err(|_| bad())?);
    Ok((given_b, (!family_b.is_empty()).then_some(family_b)))
}

/// zkgroup's `ProfileKeyVersion` of (`profile_key`, `aci`) as 64 lowercase
/// hex characters. The zkgroup copy of the key is wiped, as in
/// [`access_key`].
fn profile_key_version_hex(aci: &Aci, profile_key: &[u8; 32]) -> Zeroizing<String> {
    let mut pk = ProfileKey::create(*profile_key);
    let mut hex = pk.get_profile_key_version(*aci).hex_bytes();
    pk.bytes.zeroize();
    let out = Zeroizing::new(hex.iter().map(|&b| b as char).collect::<String>());
    hex.zeroize();
    out
}

/// `true` if `c` is in the base64url alphabet `[A-Za-z0-9_-]`.
fn b64url(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// The exact avatar path formats the servers issue (signal-facts §2.8.2):
/// - `prefix` `"profiles/"`: `^profiles/[A-Za-z0-9_-]{22}==$` (padded
///   base64url of 16 bytes, Signal-Server `ProfileHelper`);
/// - `prefix` `"groups/"`: `^groups/[A-Za-z0-9_-]{43}/[A-Za-z0-9_-]{22}$`
///   (unpadded group id and object, storage-service `GroupsController`).
///
/// Any other prefix is `false`. Such a path cannot change the host or
/// carry `.`, `%`, `?` or `#`, so it needs no encoding.
pub(crate) fn valid_avatar_path(p: &str, prefix: &str) -> bool {
    let Some(rest) = p.strip_prefix(prefix) else {
        return false;
    };
    let rest = rest.as_bytes();
    match prefix {
        "profiles/" => {
            rest.len() == OBJECT_LEN + 2
                && rest[..OBJECT_LEN].iter().all(|&c| b64url(c))
                && &rest[OBJECT_LEN..] == b"=="
        }
        "groups/" => {
            rest.len() == GROUP_ID_LEN + 1 + OBJECT_LEN
                && rest[..GROUP_ID_LEN].iter().all(|&c| b64url(c))
                && rest[GROUP_ID_LEN] == b'/'
                && rest[GROUP_ID_LEN + 1..].iter().all(|&c| b64url(c))
        }
        _ => false,
    }
}

/// Decrypts a profile avatar blob: IV(12) ‖ AES-256-GCM ciphertext ‖
/// tag(16), key = the profile key, no AAD (signal-facts §2.8.3). Blobs
/// under 29 bytes or over [`MAX_PICTURE_BLOB`] and a failed tag check are
/// one fixed `Protocol` error. The plaintext is the image file, unchecked
/// here (see [`picture_kind`]; the caller applies [`MAX_PICTURE_BYTES`]).
pub(crate) fn decrypt_profile_avatar(
    blob: &[u8],
    profile_key: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    let bad = || CoreError::Protocol("profile avatar: cannot decrypt".into());
    if blob.len() < MIN_BLOB || blob.len() as u64 > MAX_PICTURE_BLOB {
        return Err(bad());
    }
    let (iv, rest) = blob.split_at(IV_LEN);
    let (ct, tag) = rest.split_at(rest.len() - TAG_LEN);
    let cipher = Aes256Gcm::new_from_slice(profile_key).map_err(|_| bad())?;
    let mut buf = Zeroizing::new(ct.to_vec());
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(iv), b"", &mut buf, Tag::from_slice(tag))
        .map_err(|_| bad())?;
    Ok(buf)
}

/// `"image/jpeg"`, `"image/png"` or `"image/webp"` by magic bytes
/// ([`crate::sniff::sniff`]); anything else (GIF included) is `None`.
pub(crate) fn picture_kind(bytes: &[u8]) -> Option<&'static str> {
    crate::sniff::sniff(bytes).filter(|k| matches!(*k, "image/jpeg" | "image/png" | "image/webp"))
}

#[cfg(test)]
mod tests;
