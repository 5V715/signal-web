// SPDX-License-Identifier: AGPL-3.0-only
//! Static file serving for the signed bundle. No listing, no traversal.
//!
//! Every file response carries a strong `ETag` (SHA-256 of the bytes sent)
//! with `cache-control: no-cache`; a matching `If-None-Match` gets a 304
//! without a body. A client that accepts `br` or `gzip` gets the file's
//! precompressed sibling (`<file>.br` / `<file>.gz`, written at image build
//! time by tools/precompress, which checks that each decodes to the original)
//! with `Content-Encoding`; every other client gets the original. Siblings are
//! never served under their own names. Hashes in the signed manifest are over
//! the decoded bytes, which is what a browser hands to the service worker.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::SystemTime;

use bytes::{Bytes, BytesMut};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Method, Response, StatusCode};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

pub const HEADERS_FILE: &str = ".headers.json";

/// Headers the bundle's `.headers.json` may not override.
const PROTECTED: [&str; 8] = [
    "content-type",
    "content-length",
    "cache-control",
    "x-content-type-options",
    "content-encoding",
    "x-decoded-length",
    "etag",
    "vary",
];

/// Precompressed sibling suffixes, in order of preference, with their coding.
const SIBLINGS: [(&str, &str); 2] = [("br", "br"), ("gz", "gzip")];

pub type Body = UnsyncBoxBody<Bytes, std::io::Error>;
pub type Resp = Response<Body>;

pub fn full(b: impl Into<Bytes>) -> Body {
    Full::new(b.into())
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn file_body(file: tokio::fs::File, len: u64) -> Body {
    let stream = futures_util::stream::unfold((file, len), |(mut f, remaining)| async move {
        if remaining == 0 {
            return None;
        }
        let mut buf = BytesMut::with_capacity(64 * 1024);
        match f.read_buf(&mut buf).await {
            Ok(0) => Some((Err(std::io::ErrorKind::UnexpectedEof.into()), (f, 0))),
            Ok(n) => {
                let n = (n as u64).min(remaining);
                buf.truncate(n as usize);
                Some((Ok(Frame::data(buf.freeze())), (f, remaining - n)))
            }
            Err(e) => Some((Err(e), (f, 0))),
        }
    });
    StreamBody::new(stream).boxed_unsync()
}

fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("json") => "application/json",
        Some("webmanifest") => "application/manifest+json",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("woff2") => "font/woff2",
        Some("sig") => "application/octet-stream",
        _ => "application/octet-stream",
    }
}

fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let (hi, lo) = (*b.get(i + 1)?, *b.get(i + 2)?);
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return None;
            }
            let h = std::str::from_utf8(&[hi, lo]).ok()?.to_owned();
            out.push(u8::from_str_radix(&h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

enum Resolved {
    File(PathBuf),
    Bad,
    NotFound,
}

/// Map a request path to a relative path inside the root, purely lexically.
fn relative_path(req_path: &str) -> Resolved {
    let Some(decoded) = percent_decode(req_path) else {
        return Resolved::Bad;
    };
    if decoded.contains('\0') || decoded.contains('\\') || !decoded.starts_with('/') {
        return Resolved::Bad;
    }
    let mut rel = PathBuf::new();
    for seg in decoded[1..].split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Resolved::Bad,
            s if s.starts_with('.') => return Resolved::NotFound, // dotfiles
            s => rel.push(s),
        }
    }
    if rel.as_os_str().is_empty() || decoded.ends_with('/') {
        rel.push("index.html");
    }
    // Defence in depth: only plain names may remain.
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Resolved::Bad;
    }
    // A precompressed sibling is only ever a representation of its original
    // (the bundle itself holds no .br/.gz file: scripts/bundle.sh refuses one).
    if rel
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| SIBLINGS.iter().any(|(s, _)| e.eq_ignore_ascii_case(s)))
    {
        return Resolved::NotFound;
    }
    Resolved::File(rel)
}

fn plain(status: StatusCode, msg: &'static str) -> Resp {
    let mut r = Response::new(full(Bytes::from_static(msg.as_bytes())));
    *r.status_mut() = status;
    r.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    apply_base_headers(&mut r);
    r
}

fn apply_base_headers(r: &mut Resp) {
    let h = r.headers_mut();
    h.insert("cache-control", HeaderValue::from_static("no-cache"));
    h.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
}

/// Extra security headers from `<static>/.headers.json` (flat name -> value object).
async fn bundle_headers(root: &Path) -> Vec<(HeaderName, HeaderValue)> {
    let Ok(raw) = tokio::fs::read(root.join(HEADERS_FILE)).await else {
        return Vec::new();
    };
    let Ok(serde_json::Value::Object(map)) = serde_json::from_slice(&raw) else {
        tracing::warn!("{HEADERS_FILE} is not a JSON object; ignoring");
        return Vec::new();
    };
    map.into_iter()
        .filter_map(|(k, v)| {
            let name = HeaderName::from_bytes(k.as_bytes()).ok()?;
            if PROTECTED.contains(&name.as_str()) {
                return None;
            }
            let value = HeaderValue::from_str(v.as_str()?).ok()?;
            Some((name, value))
        })
        .collect()
}

/// The codings the client accepts (`Accept-Encoding`, all header lines), in
/// the order to try: highest q first, `br` before `gzip` on a tie. Only `br`,
/// `gzip` and `x-gzip` are recognised; `*`, an absent header and anything
/// unparsable select nothing (the original is always acceptable to us).
fn accepted_codings(headers: &hyper::HeaderMap) -> Vec<&'static str> {
    let mut q = [0u16; SIBLINGS.len()];
    for v in headers.get_all(hyper::header::ACCEPT_ENCODING) {
        let Ok(v) = v.to_str() else { continue };
        for item in v.split(',') {
            let mut parts = item.split(';');
            let name = parts.next().unwrap_or("").trim();
            let idx = if name.eq_ignore_ascii_case("br") {
                0
            } else if name.eq_ignore_ascii_case("gzip") || name.eq_ignore_ascii_case("x-gzip") {
                1
            } else {
                continue;
            };
            let mut weight = Some(1000);
            for p in parts {
                let p = p.trim();
                if let Some(val) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                    weight = parse_qvalue(val.trim());
                }
            }
            if let Some(w) = weight {
                q[idx] = q[idx].max(w);
            }
        }
    }
    let mut order: Vec<usize> = (0..SIBLINGS.len()).filter(|&i| q[i] > 0).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(q[i])); // stable: br first on a tie
    order.into_iter().map(|i| SIBLINGS[i].0).collect()
}

/// RFC 9110 qvalue in thousandths: `0`, `1`, `0.d{0,3}` or `1.0{0,3}`.
fn parse_qvalue(s: &str) -> Option<u16> {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let f: u16 = format!("{frac:0<3}").parse().ok()?;
    match int {
        "0" => Some(f),
        "1" if f == 0 => Some(1000),
        _ => None,
    }
}

/// Does `If-None-Match` match `etag` (weak comparison, RFC 9110 13.1.2)?
/// The weak prefix is `W/`, case-sensitive (RFC 9110 8.8.3).
fn none_match(headers: &hyper::HeaderMap, etag: &str) -> bool {
    headers
        .get_all(hyper::header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .any(|t| t == "*" || t.strip_prefix("W/").unwrap_or(t) == etag)
}

/// ETag cache key: canonical path, and the open file's length, mtime, inode
/// and ctime, so a replaced file (rename, even with the same length and mtime)
/// is hashed again. Each file is hashed once while unchanged.
type TagKey = (PathBuf, u64, Option<SystemTime>, u64, i64, i64);
type TagCell = Arc<tokio::sync::OnceCell<String>>;
static TAGS: OnceLock<Mutex<HashMap<TagKey, TagCell>>> = OnceLock::new();
const MAX_TAGS: usize = 4096;

fn tag_key(path: &Path, meta: &std::fs::Metadata) -> TagKey {
    #[cfg(unix)]
    let (ino, ctime, ctime_ns) = {
        use std::os::unix::fs::MetadataExt;
        (meta.ino(), meta.ctime(), meta.ctime_nsec())
    };
    #[cfg(not(unix))]
    let (ino, ctime, ctime_ns) = (0, 0, 0);
    (
        path.to_path_buf(),
        meta.len(),
        meta.modified().ok(),
        ino,
        ctime,
        ctime_ns,
    )
}

#[cfg(test)]
static HASHED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// How often `path` was hashed (tests only).
#[cfg(test)]
fn hash_count(path: &Path) -> usize {
    HASHED
        .lock()
        .unwrap()
        .iter()
        .filter(|p| p.as_path() == path)
        .count()
}

/// Quoted lowercase SHA-256 hex of the rest of `file`.
async fn hash_file(file: &mut tokio::fs::File) -> std::io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut tag = String::with_capacity(66);
    tag.push('"');
    for b in h.finalize() {
        tag.push(HEX[(b >> 4) as usize] as char);
        tag.push(HEX[(b & 15) as usize] as char);
    }
    tag.push('"');
    Ok(tag)
}

/// The strong ETag of an open file: a quoted SHA-256 hex of its bytes.
/// Concurrent first requests for one key share a single hash (a per-key
/// once-cell); the others wait for it. Leaves the file positioned at its start.
async fn etag(
    path: &Path,
    file: &mut tokio::fs::File,
    meta: &std::fs::Metadata,
) -> std::io::Result<String> {
    let key = tag_key(path, meta);
    let cell = {
        let mut map = TAGS
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_TAGS && !map.contains_key(&key) {
            map.clear();
        }
        map.entry(key).or_default().clone()
    };
    let tag = cell
        .get_or_try_init(|| async {
            #[cfg(test)]
            HASHED.lock().unwrap().push(path.to_path_buf());
            hash_file(file).await
        })
        .await?
        .clone();
    file.seek(SeekFrom::Start(0)).await?;
    Ok(tag)
}

/// Open a regular file; `None` for anything else.
async fn open_file(path: &Path) -> Option<(tokio::fs::File, std::fs::Metadata)> {
    let file = tokio::fs::File::open(path).await.ok()?;
    match file.metadata().await {
        Ok(m) if m.is_file() => Some((file, m)),
        _ => None,
    }
}

/// The precompressed sibling `<canon>.<suffix>`, if it is a regular file
/// right beside the original: not a symlink, not a directory.
async fn open_sibling(
    canon: &Path,
    suffix: &str,
) -> Option<(PathBuf, tokio::fs::File, std::fs::Metadata)> {
    let mut name = OsString::from(canon.as_os_str());
    name.push(".");
    name.push(suffix);
    let path = PathBuf::from(name);
    let lmeta = tokio::fs::symlink_metadata(&path).await.ok()?;
    if !lmeta.file_type().is_file() {
        return None;
    }
    let (file, meta) = open_file(&path).await?;
    Some((path, file, meta))
}

pub async fn serve(
    root: &Path,
    method: &Method,
    req_path: &str,
    headers: &hyper::HeaderMap,
) -> Resp {
    let head = method == Method::HEAD;
    if method != Method::GET && !head {
        let mut r = plain(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        r.headers_mut()
            .insert("allow", HeaderValue::from_static("GET, HEAD"));
        return r;
    }
    let rel = match relative_path(req_path) {
        Resolved::File(p) => p,
        Resolved::Bad => return plain(StatusCode::BAD_REQUEST, "bad request"),
        Resolved::NotFound => return plain(StatusCode::NOT_FOUND, "not found"),
    };
    let not_found = || plain(StatusCode::NOT_FOUND, "not found");
    let Ok(canon_root) = tokio::fs::canonicalize(root).await else {
        return not_found();
    };
    let Ok(canon) = tokio::fs::canonicalize(canon_root.join(&rel)).await else {
        return not_found();
    };
    if !canon.starts_with(&canon_root) {
        return not_found();
    }
    let Some((file, meta)) = open_file(&canon).await else {
        return not_found();
    };
    // The original's size: an encoded body announces it (X-Decoded-Length), so the service
    // worker can show install progress in decoded bytes. Display only, never verified.
    let decoded_len = meta.len();
    // The representation: the first accepted sibling that exists, else the original.
    let mut chosen = (canon.clone(), file, meta, None);
    for suffix in accepted_codings(headers) {
        if let Some((p, f, m)) = open_sibling(&canon, suffix).await {
            let coding = SIBLINGS.iter().find(|(s, _)| *s == suffix).map(|(_, c)| *c);
            chosen = (p, f, m, coding);
            break;
        }
    }
    let (path, mut file, meta, coding) = chosen;
    let Ok(tag) = etag(&path, &mut file, &meta).await else {
        return not_found();
    };
    let tag_value = HeaderValue::from_str(&tag).expect("hex etag is a valid header value");
    let len = meta.len();
    let mut r = if none_match(headers, &tag) {
        let mut r = Response::new(full(Bytes::new()));
        *r.status_mut() = StatusCode::NOT_MODIFIED;
        r
    } else {
        let mut r = Response::new(if head {
            full(Bytes::new())
        } else {
            file_body(file, len)
        });
        let h = r.headers_mut();
        h.insert(
            "content-type",
            HeaderValue::from_static(content_type(&canon)),
        );
        h.insert("content-length", HeaderValue::from(len));
        if let Some(c) = coding {
            h.insert("content-encoding", HeaderValue::from_static(c));
            h.insert("x-decoded-length", HeaderValue::from(decoded_len));
        }
        r
    };
    apply_base_headers(&mut r);
    let h = r.headers_mut();
    h.insert("etag", tag_value);
    h.insert("vary", HeaderValue::from_static("accept-encoding"));
    for (k, v) in bundle_headers(&canon_root).await {
        r.headers_mut().insert(k, v);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_covers_the_app_manifest_and_icons() {
        assert_eq!(
            content_type(Path::new("manifest.webmanifest")),
            "application/manifest+json"
        );
        assert_eq!(content_type(Path::new("icons/icon-512.png")), "image/png");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_requests_hash_once() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("big.wasm");
        std::fs::write(&path, vec![7u8; 4 * 1024 * 1024]).unwrap();
        let path = std::fs::canonicalize(&path).unwrap();
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let path = path.clone();
                tokio::spawn(async move {
                    let (mut f, m) = open_file(&path).await.unwrap();
                    etag(&path, &mut f, &m).await.unwrap()
                })
            })
            .collect();
        let mut tags = std::collections::BTreeSet::new();
        for t in tasks {
            tags.insert(t.await.unwrap());
        }
        assert_eq!(tags.len(), 1);
        assert_eq!(
            hash_count(&path),
            1,
            "hashed once for 16 concurrent first requests"
        );
    }
}
