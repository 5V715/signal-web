// SPDX-License-Identifier: AGPL-3.0-only
//! Offline release signer: canonical manifest, Ed25519 sign/verify.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer};
use rand::rngs::OsRng;
use serde_json::Value;
use sha2::{Digest, Sha256};

pub use ed25519_dalek::{SigningKey, VerifyingKey};

pub const MANIFEST: &str = "manifest.json";
pub const SIGNATURE: &str = "manifest.sig";
pub const HEADERS: &str = ".headers.json";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error at {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("invalid {0}")]
    Invalid(String),
    #[error("verification failed: {0}")]
    Verify(String),
}

fn io_err(path: &Path, source: std::io::Error) -> Error {
    Error::Io {
        path: path.display().to_string(),
        source,
    }
}

fn collect(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) -> Result<(), Error> {
    for entry in fs::read_dir(dir).map_err(|e| io_err(dir, e))? {
        let entry = entry.map_err(|e| io_err(dir, e))?;
        let path = entry.path();
        // Excluded names are skipped by name, whatever they are (e.g. a stale
        // manifest.sig symlink that sign_dist is about to unlink).
        if dir == root
            && entry
                .file_name()
                .to_str()
                .is_some_and(|n| [MANIFEST, SIGNATURE, HEADERS].contains(&n))
        {
            continue;
        }
        let ft = entry.file_type().map_err(|e| io_err(&path, e))?;
        if ft.is_dir() {
            collect(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path.strip_prefix(root).expect("under root");
            let parts: Vec<String> =
                rel.components()
                    .map(|c| {
                        c.as_os_str().to_str().map(str::to_owned).ok_or_else(|| {
                            Error::Invalid(format!("non-UTF-8 path {}", rel.display()))
                        })
                    })
                    .collect::<Result<_, _>>()?;
            if parts.len() == 1 && [MANIFEST, SIGNATURE, HEADERS].contains(&parts[0].as_str()) {
                continue;
            }
            let bytes = fs::read(&path).map_err(|e| io_err(&path, e))?;
            out.insert(parts.join("/"), hex::encode(Sha256::digest(bytes)));
        } else {
            return Err(Error::Invalid(format!(
                "{} is not a regular file or directory (symlinks are not allowed)",
                path.display()
            )));
        }
    }
    Ok(())
}

fn read_headers(dir: &Path) -> Result<BTreeMap<String, String>, Error> {
    let path = dir.join(HEADERS);
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let text = fs::read_to_string(&path).map_err(|e| io_err(&path, e))?;
    let value: Value =
        serde_json::from_str(&text).map_err(|e| Error::Invalid(format!("{HEADERS}: {e}")))?;
    let Value::Object(map) = value else {
        return Err(Error::Invalid(format!("{HEADERS} must be a JSON object")));
    };
    map.into_iter()
        .map(|(k, v)| match v {
            Value::String(s) => Ok((k, s)),
            _ => Err(Error::Invalid(format!(
                "{HEADERS}: value of {k:?} must be a string"
            ))),
        })
        .collect()
}

/// Channel of a bundle signed offline by the owner's release key.
pub const CHANNEL_RELEASE: &str = "release";
/// Channel of a bundle CI signed with a key generated for that one build and
/// discarded: never an owner release.
pub const CHANNEL_CI: &str = "ci-ephemeral";

/// Fingerprint of a public key: lower-case hex SHA-256 of its 32 bytes.
pub fn key_fingerprint(pk: &VerifyingKey) -> String {
    hex::encode(Sha256::digest(pk.to_bytes()))
}

/// Who a manifest says signed it: the channel and the key's fingerprint. Both
/// are inside the signed bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub channel: String,
    pub signer: String,
}

impl Identity {
    pub fn new(channel: &str, pk: &VerifyingKey) -> Result<Self, Error> {
        if channel != CHANNEL_RELEASE && channel != CHANNEL_CI {
            return Err(Error::Invalid(format!(
                "channel {channel:?} must be {CHANNEL_RELEASE:?} or {CHANNEL_CI:?}"
            )));
        }
        Ok(Self {
            channel: channel.to_string(),
            signer: key_fingerprint(pk),
        })
    }
}

/// Version, channel and signer as written in a manifest.
fn read_identity(parsed: &Value) -> Result<(u64, Identity), Error> {
    let version = parsed
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::Invalid("manifest.json has no numeric version".into()))?;
    let text = |k: &str| {
        parsed
            .get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| Error::Invalid(format!("manifest.json has no {k}")))
    };
    let channel = text("channel")?;
    let signer = text("signer")?;
    if channel != CHANNEL_RELEASE && channel != CHANNEL_CI {
        return Err(Error::Invalid(format!("manifest channel {channel:?}")));
    }
    if signer.len() != 64
        || !signer
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(Error::Invalid(
            "manifest signer is not a SHA-256 hex digest".into(),
        ));
    }
    Ok((version, Identity { channel, signer }))
}

/// Canonical manifest bytes: sorted keys, no whitespace.
pub fn build_manifest(dir: &Path, version: u64, id: &Identity) -> Result<Vec<u8>, Error> {
    if version > MAX_VERSION {
        return Err(Error::Invalid(format!(
            "version {version} exceeds the maximum {MAX_VERSION} (2^53-1)"
        )));
    }
    let mut files = BTreeMap::new();
    collect(dir, dir, &mut files)?;
    let headers = read_headers(dir)?;
    // BTreeMap<&str, Value> keeps top-level keys sorted: channel, files, headers, signer, version.
    let mut top: BTreeMap<&str, Value> = BTreeMap::new();
    top.insert("channel", Value::from(id.channel.as_str()));
    top.insert("files", serde_json::to_value(files).expect("map"));
    top.insert("headers", serde_json::to_value(headers).expect("map"));
    top.insert("signer", Value::from(id.signer.as_str()));
    top.insert("version", Value::from(version));
    Ok(serde_json::to_vec(&top).expect("serialize"))
}

pub fn sign(manifest: &[u8], sk: &SigningKey) -> [u8; 64] {
    sk.sign(manifest).to_bytes()
}

pub fn verify(manifest: &[u8], sig: &[u8; 64], pk: &VerifyingKey) -> bool {
    pk.verify_strict(manifest, &Signature::from_bytes(sig))
        .is_ok()
}

/// Largest version the service worker can parse exactly (JSON numbers are doubles).
pub const MAX_VERSION: u64 = (1 << 53) - 1;

/// Strict decimal parse: ASCII digits only (no sign, spaces, prefixes), <= MAX_VERSION.
pub fn parse_version(s: &str) -> Result<u64, Error> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Invalid(format!(
            "version {s:?} must be a non-negative decimal integer (digits only)"
        )));
    }
    match s.parse::<u64>() {
        Ok(v) if v <= MAX_VERSION => Ok(v),
        _ => Err(Error::Invalid(format!(
            "version {s} exceeds the maximum {MAX_VERSION} (2^53-1)"
        ))),
    }
}

/// Sign `<dir>/manifest.json` into `<dir>/manifest.sig`, but only if the
/// manifest still matches the directory contents. Returns the public key.
pub fn sign_dist(dir: &Path, sk: &SigningKey) -> Result<VerifyingKey, Error> {
    let mpath = dir.join(MANIFEST);
    let manifest = fs::read(&mpath).map_err(|e| io_err(&mpath, e))?;
    let parsed = serde_json::from_slice::<Value>(&manifest)
        .map_err(|_| Error::Invalid("manifest.json is not valid JSON".into()))?;
    let (version, id) = read_identity(&parsed)?;
    if id.signer != key_fingerprint(&sk.verifying_key()) {
        return Err(Error::Invalid(
            "manifest.json names a different signer key than this signing key; re-run `signer manifest --pub`"
                .into(),
        ));
    }
    if build_manifest(dir, version, &id)? != manifest {
        return Err(Error::Invalid(
            "manifest.json is stale or non-canonical; re-run `signer manifest`".into(),
        ));
    }
    let spath = dir.join(SIGNATURE);
    // remove_file unlinks a symlink itself rather than following it.
    match fs::remove_file(&spath) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&spath, e)),
    }
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&spath)
        .map_err(|e| io_err(&spath, e))?;
    f.write_all(&sign(&manifest, sk))
        .map_err(|e| io_err(&spath, e))?;
    Ok(sk.verifying_key())
}

fn fail<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::Verify(msg.into()))
}

/// Verify `<dir>/manifest.sig` over `<dir>/manifest.json`, then that the
/// directory contents (files and headers) match the manifest exactly.
pub fn verify_dist(dir: &Path, pk: &VerifyingKey) -> Result<(), Error> {
    let mpath = dir.join(MANIFEST);
    let spath = dir.join(SIGNATURE);
    let manifest = fs::read(&mpath).map_err(|e| io_err(&mpath, e))?;
    let sig_bytes = fs::read(&spath).map_err(|e| io_err(&spath, e))?;
    let sig: [u8; 64] = match sig_bytes.try_into() {
        Ok(s) => s,
        Err(_) => return fail("manifest.sig is not 64 bytes"),
    };
    if !verify(&manifest, &sig, pk) {
        return fail("signature does not match manifest.json");
    }
    let parsed: Value = serde_json::from_slice(&manifest)
        .map_err(|e| Error::Verify(format!("manifest.json is not valid JSON: {e}")))?;
    let (version, id) = match read_identity(&parsed) {
        Ok(v) => v,
        Err(e) => return fail(e.to_string()),
    };
    if id.signer != key_fingerprint(pk) {
        return fail("manifest.json names a different signer key");
    }
    if version > MAX_VERSION {
        return fail(format!("version {version} exceeds {MAX_VERSION} (2^53-1)"));
    }
    let listed = parsed
        .get("files")
        .and_then(Value::as_object)
        .ok_or_else(|| Error::Verify("manifest.json has no files object".into()))?;
    let mut actual = BTreeMap::new();
    collect(dir, dir, &mut actual)?;
    for (path, hash) in &actual {
        match listed.get(path).and_then(Value::as_str) {
            None => return fail(format!("unlisted file: {path}")),
            Some(h) if h != hash => return fail(format!("hash mismatch: {path}")),
            Some(_) => {}
        }
    }
    for path in listed.keys() {
        if !actual.contains_key(path) {
            return fail(format!("missing file: {path}"));
        }
    }
    // Catches headers drift and any non-canonical encoding.
    if build_manifest(dir, version, &id)? != manifest {
        return fail("manifest.json does not match directory contents (headers changed?)");
    }
    Ok(())
}

/// Writes `<out>.key` (32-byte seed, mode 0600) and `<out>.pub` (32 bytes).
/// Never overwrites existing files.
pub fn generate_keypair(out: &Path) -> Result<VerifyingKey, Error> {
    let with_ext = |ext: &str| {
        let mut s = out.as_os_str().to_owned();
        s.push(".");
        s.push(ext);
        PathBuf::from(s)
    };
    let (kp, pp) = (with_ext("key"), with_ext("pub"));
    let sk = SigningKey::generate(&mut OsRng);
    let pk = sk.verifying_key();
    let create = |path: &Path, mode: u32| {
        let mut o = fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, mode);
        #[cfg(not(unix))]
        let _ = mode;
        o.open(path).map_err(|e| io_err(path, e))
    };
    let mut kf = create(&kp, 0o600)?;
    if let Err(e) = kf.write_all(&sk.to_bytes()) {
        drop(kf);
        let _ = fs::remove_file(&kp);
        return Err(io_err(&kp, e));
    }
    let mut pf = match create(&pp, 0o644) {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_file(&kp);
            return Err(e);
        }
    };
    pf.write_all(&pk.to_bytes()).map_err(|e| io_err(&pp, e))?;
    Ok(pk)
}

fn read32(path: &Path) -> Result<[u8; 32], Error> {
    let b = fs::read(path).map_err(|e| io_err(path, e))?;
    b.try_into()
        .map_err(|_| Error::Invalid(format!("{} must be exactly 32 bytes", path.display())))
}

pub fn load_signing_key(path: &Path) -> Result<SigningKey, Error> {
    Ok(SigningKey::from_bytes(&read32(path)?))
}

pub fn load_verifying_key(path: &Path) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_bytes(&read32(path)?)
        .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn sample_dist() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("index.html"), "hi").unwrap();
        fs::create_dir_all(d.path().join("a/b")).unwrap();
        fs::write(d.path().join("a/b/z.js"), "z").unwrap();
        fs::write(d.path().join("a/c.js"), "c").unwrap();
        d
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn release_id() -> Identity {
        Identity::new(CHANNEL_RELEASE, &key().verifying_key()).unwrap()
    }

    /// A manifest of the release channel signed for `key()`.
    fn bm(d: &Path, version: u64) -> Result<Vec<u8>, Error> {
        build_manifest(d, version, &release_id())
    }

    #[test]
    fn manifest_is_canonical_and_sorted() {
        let d = sample_dist();
        fs::write(d.path().join(HEADERS), r#"{"X-B": "2", "A-A": "1"}"#).unwrap();
        let m = bm(d.path(), 3).unwrap();
        let s = String::from_utf8(m).unwrap();
        let h = |b: &str| hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b.as_bytes()));
        let expected = format!(
            r#"{{"channel":"release","files":{{"a/b/z.js":"{}","a/c.js":"{}","index.html":"{}"}},"headers":{{"A-A":"1","X-B":"2"}},"signer":"{}","version":3}}"#,
            h("z"),
            h("c"),
            h("hi"),
            key_fingerprint(&key().verifying_key())
        );
        assert_eq!(s, expected);
    }

    #[test]
    fn manifest_excludes_manifest_and_sig_files() {
        let d = sample_dist();
        fs::write(d.path().join(MANIFEST), "x").unwrap();
        fs::write(d.path().join(SIGNATURE), "x").unwrap();
        fs::write(d.path().join(HEADERS), "{}").unwrap();
        let m = String::from_utf8(bm(d.path(), 1).unwrap()).unwrap();
        assert!(!m.contains("manifest.json"));
        assert!(!m.contains("manifest.sig"));
        assert!(!m.contains(".headers.json"));
        assert!(m.contains(r#""headers":{}"#));
    }

    #[test]
    fn missing_headers_file_gives_empty_headers_and_non_string_rejected() {
        let d = sample_dist();
        let m = String::from_utf8(bm(d.path(), 1).unwrap()).unwrap();
        assert!(m.contains(r#""headers":{}"#));
        fs::write(d.path().join(HEADERS), r#"{"A": 1}"#).unwrap();
        assert!(bm(d.path(), 1).is_err());
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let sk = key();
        let sig = sign(b"hello", &sk);
        assert!(verify(b"hello", &sig, &sk.verifying_key()));
        assert!(!verify(b"hellO", &sig, &sk.verifying_key()));
    }

    #[test]
    fn verify_rejects_tampered_manifest() {
        let d = sample_dist();
        let sk = key();
        let m = bm(d.path(), 1).unwrap();
        let sig = sign(&m, &sk);
        let mut t = m.clone();
        t[5] ^= 1;
        assert!(!verify(&t, &sig, &sk.verifying_key()));
    }

    fn signed_dist() -> (tempfile::TempDir, VerifyingKey) {
        let d = sample_dist();
        let sk = key();
        let m = bm(d.path(), 1).unwrap();
        fs::write(d.path().join(MANIFEST), &m).unwrap();
        fs::write(d.path().join(SIGNATURE), sign(&m, &sk)).unwrap();
        (d, sk.verifying_key())
    }

    #[test]
    fn verify_dist_accepts_good_dist() {
        let (d, pk) = signed_dist();
        verify_dist(d.path(), &pk).unwrap();
    }

    #[test]
    fn verify_rejects_unlisted_or_modified_file() {
        let (d, pk) = signed_dist();
        fs::write(d.path().join("extra.js"), "evil").unwrap();
        assert!(verify_dist(d.path(), &pk).is_err());
        fs::remove_file(d.path().join("extra.js")).unwrap();
        verify_dist(d.path(), &pk).unwrap();
        fs::write(d.path().join("index.html"), "tampered").unwrap();
        assert!(verify_dist(d.path(), &pk).is_err());
    }

    #[test]
    fn verify_dist_rejects_wrong_key_and_missing_file() {
        let (d, _) = signed_dist();
        let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        assert!(verify_dist(d.path(), &other).is_err());
        let (d, pk) = signed_dist();
        fs::remove_file(d.path().join("a/c.js")).unwrap();
        assert!(verify_dist(d.path(), &pk).is_err());
    }

    #[test]
    fn keygen_writes_files_and_refuses_overwrite() {
        let d = tempfile::tempdir().unwrap();
        let out = d.path().join("rel");
        let pk = generate_keypair(&out).unwrap();
        let sk = load_signing_key(&d.path().join("rel.key")).unwrap();
        assert_eq!(sk.verifying_key(), pk);
        assert_eq!(fs::read(d.path().join("rel.pub")).unwrap(), pk.to_bytes());
        assert_eq!(fs::read(d.path().join("rel.key")).unwrap().len(), 32);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(d.path().join("rel.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(load_verifying_key(&d.path().join("rel.pub")).unwrap(), pk);
        assert!(generate_keypair(&out).is_err());
    }

    fn sign_raw(d: &Path, manifest: &[u8]) -> VerifyingKey {
        let sk = key();
        fs::write(d.join(MANIFEST), manifest).unwrap();
        fs::write(d.join(SIGNATURE), sign(manifest, &sk)).unwrap();
        sk.verifying_key()
    }

    #[test]
    fn verify_dist_rejects_signed_manifest_with_whitespace() {
        let d = sample_dist();
        let m = String::from_utf8(bm(d.path(), 1).unwrap()).unwrap();
        let pk = sign_raw(d.path(), m.replacen('{', "{ ", 1).as_bytes());
        assert!(verify_dist(d.path(), &pk).is_err());
    }

    #[test]
    fn verify_dist_rejects_signed_manifest_with_duplicate_key() {
        let d = sample_dist();
        let m = String::from_utf8(bm(d.path(), 1).unwrap()).unwrap();
        let dup = m.replacen("\"version\":1", "\"version\":1,\"version\":1", 1);
        assert_ne!(m, dup);
        let pk = sign_raw(d.path(), dup.as_bytes());
        assert!(verify_dist(d.path(), &pk).is_err());
    }

    #[test]
    fn verify_dist_rejects_headers_changed_after_signing() {
        let (d, pk) = signed_dist();
        fs::write(d.path().join(HEADERS), r#"{"X-A":"1"}"#).unwrap();
        assert!(verify_dist(d.path(), &pk).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn verify_dist_rejects_symlink() {
        let (d, pk) = signed_dist();
        std::os::unix::fs::symlink("index.html", d.path().join("link.html")).unwrap();
        assert!(verify_dist(d.path(), &pk).is_err());
        assert!(bm(d.path(), 1).is_err());
    }

    #[test]
    fn non_ascii_and_quote_names_are_canonical() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("é.js"), "a").unwrap();
        fs::write(d.path().join("q\"x.js"), "b").unwrap();
        let m = String::from_utf8(bm(d.path(), 1).unwrap()).unwrap();
        let h = |b: &str| hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b.as_bytes()));
        let expected = format!(
            r#"{{"channel":"release","files":{{"q\"x.js":"{}","é.js":"{}"}},"headers":{{}},"signer":"{}","version":1}}"#,
            h("b"),
            h("a"),
            key_fingerprint(&key().verifying_key())
        );
        assert_eq!(m, expected);
    }

    #[test]
    fn version_is_limited_to_2_pow_53_minus_1() {
        let d = sample_dist();
        assert!(bm(d.path(), MAX_VERSION).is_ok());
        assert!(bm(d.path(), MAX_VERSION + 1).is_err());
        assert_eq!(parse_version("9007199254740991").unwrap(), MAX_VERSION);
        assert!(parse_version("9007199254740992").is_err());
        for bad in ["+5", "-1", "", " 5", "5 ", "0x5", "1e3", "abc"] {
            assert!(parse_version(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_version("42").unwrap(), 42);
        // verify rejects a validly signed manifest whose version is too large
        let m = String::from_utf8(bm(d.path(), 1).unwrap()).unwrap();
        let big = m.replace("\"version\":1", "\"version\":9007199254740992");
        let pk = sign_raw(d.path(), big.as_bytes());
        assert!(verify_dist(d.path(), &pk).is_err());
    }

    #[test]
    fn sign_dist_signs_matching_manifest_and_returns_pubkey() {
        let d = sample_dist();
        let m = bm(d.path(), 4).unwrap();
        fs::write(d.path().join(MANIFEST), &m).unwrap();
        let sk = key();
        let pk = sign_dist(d.path(), &sk).unwrap();
        assert_eq!(pk, sk.verifying_key());
        verify_dist(d.path(), &pk).unwrap();
    }

    #[test]
    fn sign_dist_refuses_stale_manifest() {
        let d = sample_dist();
        let m = bm(d.path(), 4).unwrap();
        fs::write(d.path().join(MANIFEST), &m).unwrap();
        fs::write(d.path().join("index.html"), "changed").unwrap();
        assert!(sign_dist(d.path(), &key()).is_err());
        assert!(!d.path().join(SIGNATURE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn sign_dist_does_not_follow_sig_symlink() {
        let d = sample_dist();
        let m = bm(d.path(), 4).unwrap();
        fs::write(d.path().join(MANIFEST), &m).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let target = outside.path().join("victim");
        fs::write(&target, "keep").unwrap();
        std::os::unix::fs::symlink(&target, d.path().join(SIGNATURE)).unwrap();
        let pk = sign_dist(d.path(), &key()).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        verify_dist(d.path(), &pk).unwrap();
    }

    #[test]
    fn manifest_names_channel_and_signer_and_both_are_signed() {
        let d = sample_dist();
        let ci = Identity::new(CHANNEL_CI, &key().verifying_key()).unwrap();
        let m = String::from_utf8(build_manifest(d.path(), 0, &ci).unwrap()).unwrap();
        assert!(
            m.starts_with(r#"{"channel":"ci-ephemeral","files":"#),
            "{m}"
        );
        assert!(m.contains(&format!(
            r#""signer":"{}""#,
            key_fingerprint(&key().verifying_key())
        )));
        assert!(Identity::new("beta", &key().verifying_key()).is_err());
        // Changing the channel after signing breaks the signature.
        fs::write(d.path().join(MANIFEST), m.as_bytes()).unwrap();
        sign_dist(d.path(), &key()).unwrap();
        verify_dist(d.path(), &key().verifying_key()).unwrap();
        let flipped = m.replace("ci-ephemeral", "release");
        fs::write(d.path().join(MANIFEST), flipped).unwrap();
        assert!(verify_dist(d.path(), &key().verifying_key()).is_err());
    }

    #[test]
    fn sign_refuses_a_manifest_prepared_for_another_key() {
        let d = sample_dist();
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let id = Identity::new(CHANNEL_RELEASE, &other.verifying_key()).unwrap();
        fs::write(
            d.path().join(MANIFEST),
            build_manifest(d.path(), 1, &id).unwrap(),
        )
        .unwrap();
        let e = sign_dist(d.path(), &key()).unwrap_err().to_string();
        assert!(e.contains("different signer key"), "{e}");
        // A dist signed by its own key does not verify under another key.
        sign_dist(d.path(), &other).unwrap();
        assert!(verify_dist(d.path(), &key().verifying_key()).is_err());
        verify_dist(d.path(), &other.verifying_key()).unwrap();
    }

    #[test]
    fn manifest_without_channel_or_signer_is_refused() {
        let d = sample_dist();
        let m = String::from_utf8(bm(d.path(), 1).unwrap()).unwrap();
        let no_channel = m.replace(r#""channel":"release","#, "");
        fs::write(d.path().join(MANIFEST), no_channel).unwrap();
        assert!(sign_dist(d.path(), &key()).is_err());
    }
}
