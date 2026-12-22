// SPDX-License-Identifier: AGPL-3.0-only
//! Static bundle: strong ETag + 304, precompressed `.br`/`.gz` siblings,
//! `Vary: Accept-Encoding`, and the signed headers on every variant.
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use relay::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CSP: &str = "default-src 'self'";

async fn start(dir: &Path) -> SocketAddr {
    let cfg = Config {
        static_dir: dir.to_path_buf(),
        allowed_origins: vec!["https://app.example".into()],
        ..Config::default()
    };
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(relay::serve(l, Arc::new(cfg), std::future::pending()));
    addr
}

struct Got {
    status: u16,
    head: String,
    body: Vec<u8>,
}

impl Got {
    /// The value of a (lowercased) header, if present once.
    fn header(&self, name: &str) -> Option<String> {
        let prefix = format!("{name}: ");
        let mut hits = self
            .head
            .lines()
            .filter_map(|l| l.strip_prefix(&prefix).map(str::to_owned));
        let first = hits.next();
        assert!(hits.next().is_none(), "{name} sent twice: {}", self.head);
        first
    }
}

async fn req(addr: SocketAddr, method: &str, path: &str, extra: &[&str]) -> Got {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut r = format!("{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n");
    for h in extra {
        r.push_str(h);
        r.push_str("\r\n");
    }
    r.push_str("\r\n");
    s.write_all(r.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..split]).to_lowercase();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    Got {
        status,
        head,
        body: buf[split + 4..].to_vec(),
    }
}

async fn get(addr: SocketAddr, path: &str, extra: &[&str]) -> Got {
    req(addr, "GET", path, extra).await
}

const JS: &[u8] = b"export const a = 1; // the original file\n";
const JS_BR: &[u8] = b"pretend brotli bytes";
const JS_GZ: &[u8] = b"pretend gzip bytes!!";

/// A bundle root with app.js and both siblings, only.js with a .br sibling
/// only, and plain.wasm without siblings.
fn bundle() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let p = d.path();
    std::fs::write(p.join("index.html"), "<h1>hi</h1>").unwrap();
    std::fs::write(p.join("app.js"), JS).unwrap();
    std::fs::write(p.join("app.js.br"), JS_BR).unwrap();
    std::fs::write(p.join("app.js.gz"), JS_GZ).unwrap();
    std::fs::write(p.join("only.js"), JS).unwrap();
    std::fs::write(p.join("only.js.br"), JS_BR).unwrap();
    std::fs::write(p.join("plain.wasm"), [0, 97, 115, 109]).unwrap();
    std::fs::write(p.join("orphan.js.br"), JS_BR).unwrap();
    std::fs::write(
        p.join(".headers.json"),
        format!(
            r#"{{"Content-Security-Policy":"{CSP}","Cross-Origin-Embedder-Policy":"require-corp","Content-Encoding":"evil","ETag":"\"evil\"","Vary":"evil"}}"#
        ),
    )
    .unwrap();
    d
}

fn is_strong_etag(e: &str) -> bool {
    e.len() > 2 && e.starts_with('"') && e.ends_with('"') && !e[1..e.len() - 1].contains('"')
}

#[tokio::test]
async fn etag_and_304() {
    let d = bundle();
    let addr = start(d.path()).await;
    let first = get(addr, "/plain.wasm", &[]).await;
    assert_eq!(first.status, 200);
    let etag = first.header("etag").expect("etag on 200");
    assert!(is_strong_etag(&etag), "strong etag: {etag}");
    assert_eq!(first.header("cache-control").as_deref(), Some("no-cache"));
    // Same bytes, same tag.
    assert_eq!(
        get(addr, "/plain.wasm", &[]).await.header("etag"),
        Some(etag.clone())
    );

    for inm in [
        etag.clone(),
        format!("W/{etag}"),
        format!("\"other\", {etag}"),
        "*".to_owned(),
    ] {
        let h = format!("If-None-Match: {inm}");
        let r = get(addr, "/plain.wasm", &[&h]).await;
        assert_eq!(r.status, 304, "If-None-Match {inm}");
        assert!(r.body.is_empty(), "304 has no body");
        assert_eq!(r.header("etag"), Some(etag.clone()));
        assert_eq!(r.header("cache-control").as_deref(), Some("no-cache"));
        assert_eq!(r.header("content-type"), None);
        let r = req(addr, "HEAD", "/plain.wasm", &[&h]).await;
        assert_eq!(r.status, 304, "HEAD If-None-Match {inm}");
    }
    // Only the uppercase weak prefix is valid (RFC 9110 8.8.3): `w/` is no match.
    let h = format!("If-None-Match: w/{etag}");
    assert_eq!(
        get(addr, "/plain.wasm", &[&h]).await.status,
        200,
        "w/ prefix"
    );
    let r = get(addr, "/plain.wasm", &["If-None-Match: \"nope\""]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, [0, 97, 115, 109]);

    // Other bytes: another tag, and the old one no longer matches.
    std::fs::write(d.path().join("plain.wasm"), [0, 97, 115, 109, 1, 0, 0, 0]).unwrap();
    let h = format!("If-None-Match: {etag}");
    let r = get(addr, "/plain.wasm", &[&h]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, [0, 97, 115, 109, 1, 0, 0, 0]);
    let new = r.header("etag").unwrap();
    assert_ne!(new, etag);
    assert!(is_strong_etag(&new));

    // Errors and the API carry no ETag and never answer 304.
    let r = get(addr, "/nope.js", &["If-None-Match: *"]).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.header("etag"), None);
    let r = get(addr, "/healthz", &["If-None-Match: *"]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.header("etag"), None);
}

#[tokio::test]
async fn serves_br_or_gz_when_accepted_else_identity() {
    let d = bundle();
    let addr = start(d.path()).await;
    let cases: &[(&[&str], &[u8], Option<&str>)] = &[
        (&[], JS, None),
        (&["Accept-Encoding: identity"], JS, None),
        (&["Accept-Encoding: *"], JS, None),
        (&["Accept-Encoding: deflate"], JS, None),
        (&["Accept-Encoding: br"], JS_BR, Some("br")),
        (&["Accept-Encoding: gzip"], JS_GZ, Some("gzip")),
        (&["Accept-Encoding: x-gzip"], JS_GZ, Some("gzip")),
        (
            &["Accept-Encoding: gzip, deflate, br, zstd"],
            JS_BR,
            Some("br"),
        ),
        (
            &["Accept-Encoding: GZIP;q=0.5, BR;q=0.4"],
            JS_GZ,
            Some("gzip"),
        ),
        (&["Accept-Encoding: br;q=0, gzip"], JS_GZ, Some("gzip")),
        (&["Accept-Encoding: br;q=0.0, gzip;q=0"], JS, None),
        (&["Accept-Encoding: br;q=1.5"], JS, None),
        (
            &["Accept-Encoding: gzip", "Accept-Encoding: br"],
            JS_BR,
            Some("br"),
        ),
    ];
    let mut tags = std::collections::BTreeMap::new();
    for (hs, body, enc) in cases {
        let r = get(addr, "/app.js", hs).await;
        assert_eq!(r.status, 200, "{hs:?}");
        assert_eq!(r.body, *body, "{hs:?}");
        assert_eq!(r.header("content-encoding").as_deref(), *enc, "{hs:?}");
        assert_eq!(
            r.header("content-type").as_deref(),
            Some("text/javascript; charset=utf-8"),
            "{hs:?}"
        );
        assert_eq!(
            r.header("content-length"),
            Some(body.len().to_string()),
            "{hs:?}"
        );
        // An encoded body also says its decoded size (the install's progress bar); a plain one
        // has Content-Length for that.
        assert_eq!(
            r.header("x-decoded-length"),
            enc.map(|_| JS.len().to_string()),
            "{hs:?}"
        );
        let tag = r.header("etag").unwrap();
        assert!(is_strong_etag(&tag));
        if let Some(prev) = tags.insert(enc.unwrap_or("identity"), tag.clone()) {
            assert_eq!(prev, tag, "one tag per representation");
        }
        // HEAD: the same headers, no body.
        let h = req(addr, "HEAD", "/app.js", hs).await;
        assert_eq!(h.status, 200);
        assert!(h.body.is_empty());
        assert_eq!(h.header("content-encoding").as_deref(), *enc);
        assert_eq!(h.header("content-length"), Some(body.len().to_string()));
        assert_eq!(
            h.header("x-decoded-length"),
            enc.map(|_| JS.len().to_string())
        );
        assert_eq!(h.header("etag"), Some(tag));
    }
    // Every representation has its own strong tag.
    assert_eq!(tags.len(), 3);
    let distinct: std::collections::BTreeSet<_> = tags.values().collect();
    assert_eq!(distinct.len(), 3);

    // The identity tag does not validate the br representation, and back.
    let br_tag = format!("If-None-Match: {}", tags["br"]);
    let id_tag = format!("If-None-Match: {}", tags["identity"]);
    let r = get(addr, "/app.js", &["Accept-Encoding: br", &id_tag]).await;
    assert_eq!((r.status, r.body.as_slice()), (200, JS_BR));
    let r = get(addr, "/app.js", &[&br_tag]).await;
    assert_eq!((r.status, r.body.as_slice()), (200, JS));
    let r = get(addr, "/app.js", &["Accept-Encoding: br", &br_tag]).await;
    assert_eq!(r.status, 304);
    assert!(r.body.is_empty());
    assert_eq!(r.header("content-encoding"), None);
    assert_eq!(r.header("x-decoded-length"), None);

    // Only a .br sibling: gzip-only clients get the original.
    let r = get(addr, "/only.js", &["Accept-Encoding: gzip"]).await;
    assert_eq!(
        (r.body.as_slice(), r.header("content-encoding")),
        (JS, None)
    );
    let r = get(addr, "/only.js", &["Accept-Encoding: gzip, br"]).await;
    assert_eq!(
        (r.body.as_slice(), r.header("content-encoding").as_deref()),
        (JS_BR, Some("br"))
    );
    // No sibling at all.
    let r = get(addr, "/plain.wasm", &["Accept-Encoding: br, gzip"]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, [0, 97, 115, 109]);
    assert_eq!(r.header("content-encoding"), None);
    assert_eq!(
        r.header("content-type").as_deref(),
        Some("application/wasm")
    );

    // API and error responses are never compressed.
    for p in ["/healthz", "/nope.js", "/tunnel"] {
        let r = get(addr, p, &["Accept-Encoding: br, gzip"]).await;
        assert_eq!(r.header("content-encoding"), None, "{p}");
    }
}

#[tokio::test]
async fn vary_accept_encoding_set() {
    let d = bundle();
    let addr = start(d.path()).await;
    for (path, hs) in [
        ("/app.js", &[][..]),
        ("/app.js", &["Accept-Encoding: br"][..]),
        ("/app.js", &["Accept-Encoding: gzip"][..]),
        ("/plain.wasm", &[][..]),
        ("/", &["Accept-Encoding: br"][..]),
    ] {
        let r = get(addr, path, hs).await;
        assert_eq!(r.status, 200);
        assert_eq!(
            r.header("vary").as_deref(),
            Some("accept-encoding"),
            "{path} {hs:?}"
        );
        let inm = format!("If-None-Match: {}", r.header("etag").unwrap());
        let mut with = hs.to_vec();
        with.push(&inm);
        let r = get(addr, path, &with).await;
        assert_eq!(r.status, 304);
        assert_eq!(
            r.header("vary").as_deref(),
            Some("accept-encoding"),
            "304 {path}"
        );
    }
}

#[tokio::test]
async fn compressed_sibling_not_served_directly() {
    let d = bundle();
    let p = d.path();
    std::fs::write(p.join("secret.txt"), "secret").unwrap();
    std::fs::write(p.join("link.js"), JS).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(p.join("secret.txt"), p.join("link.js.br")).unwrap();
    std::fs::create_dir(p.join("dir.js.br")).unwrap();
    std::fs::write(p.join("dir.js"), JS).unwrap();
    let addr = start(p).await;
    for path in [
        "/app.js.br",
        "/app.js.gz",
        "/APP.JS.BR",
        "/app.js.Gz",
        "/orphan.js.br",
        "/app.js%2ebr",
        "/only.js.gz",
    ] {
        for hs in [&[][..], &["Accept-Encoding: br, gzip"][..]] {
            let r = get(addr, path, hs).await;
            assert_eq!(r.status, 404, "{path} {hs:?}");
            assert!(!r.body.starts_with(JS_BR) && !r.body.starts_with(JS_GZ));
        }
    }
    // A sibling without its original is never served.
    let r = get(addr, "/orphan.js", &["Accept-Encoding: br"]).await;
    assert_eq!(r.status, 404);
    // A sibling that is a symlink or not a file is ignored: the original is served.
    for path in ["/link.js", "/dir.js"] {
        let r = get(addr, path, &["Accept-Encoding: br"]).await;
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.body, JS, "{path}");
        assert_eq!(r.header("content-encoding"), None, "{path}");
    }
}

#[tokio::test]
async fn headers_json_still_applied_to_compressed() {
    let d = bundle();
    let addr = start(d.path()).await;
    for hs in [
        &["Accept-Encoding: br"][..],
        &["Accept-Encoding: gzip"][..],
        &[][..],
    ] {
        let r = get(addr, "/app.js", hs).await;
        assert_eq!(r.status, 200);
        let check = |r: &Got, what: &str| {
            assert_eq!(
                r.header("content-security-policy").as_deref(),
                Some(CSP),
                "{what}"
            );
            assert_eq!(
                r.header("cross-origin-embedder-policy").as_deref(),
                Some("require-corp"),
                "{what}"
            );
            assert_eq!(
                r.header("x-content-type-options").as_deref(),
                Some("nosniff")
            );
            assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
            // The relay's own values win over the bundle file.
            assert_ne!(
                r.header("content-encoding").as_deref(),
                Some("evil"),
                "{what}"
            );
            assert_ne!(r.header("etag").as_deref(), Some("\"evil\""), "{what}");
            assert_eq!(
                r.header("vary").as_deref(),
                Some("accept-encoding"),
                "{what}"
            );
        };
        check(&r, &format!("200 {hs:?}"));
        let inm = format!("If-None-Match: {}", r.header("etag").unwrap());
        let mut with = hs.to_vec();
        with.push(&inm);
        let r = get(addr, "/app.js", &with).await;
        assert_eq!(r.status, 304);
        check(&r, &format!("304 {hs:?}"));
    }
}

/// Same length, same mtime, other bytes (an in-place replacement by rename):
/// the inode and ctime differ, so the cached tag is not reused.
#[cfg(unix)]
#[tokio::test]
async fn etag_follows_a_same_size_same_mtime_replacement() {
    let d = bundle();
    let p = d.path();
    let addr = start(p).await;
    let first = get(addr, "/plain.wasm", &[]).await;
    let tag = first.header("etag").unwrap();
    let mtime = std::fs::metadata(p.join("plain.wasm"))
        .unwrap()
        .modified()
        .unwrap();
    let tmp = p.join("plain.tmp");
    std::fs::write(&tmp, [9, 9, 9, 9]).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&tmp)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    std::fs::rename(&tmp, p.join("plain.wasm")).unwrap();
    let h = format!("If-None-Match: {tag}");
    let r = get(addr, "/plain.wasm", &[&h]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, [9, 9, 9, 9]);
    assert_ne!(r.header("etag").unwrap(), tag);
}
