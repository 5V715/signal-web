// SPDX-License-Identifier: AGPL-3.0-only
//! Static file serving for the signed bundle. No listing, no traversal.

use std::path::{Component, Path, PathBuf};

use bytes::{Bytes, BytesMut};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::header::{HeaderName, HeaderValue};
use hyper::{Method, Response, StatusCode};
use tokio::io::AsyncReadExt;

pub const HEADERS_FILE: &str = ".headers.json";

/// Headers the bundle's `.headers.json` may not override.
const PROTECTED: [&str; 4] = [
    "content-type",
    "content-length",
    "cache-control",
    "x-content-type-options",
];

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

pub async fn serve(root: &Path, method: &Method, req_path: &str) -> Resp {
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
    let Ok(file) = tokio::fs::File::open(&canon).await else {
        return not_found();
    };
    let len = match file.metadata().await {
        Ok(m) if m.is_file() => m.len(),
        _ => return not_found(),
    };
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
    apply_base_headers(&mut r);
    for (k, v) in bundle_headers(&canon_root).await {
        r.headers_mut().insert(k, v);
    }
    r
}
