// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::model::AttachmentRef;
use crate::net::tls::Roots;
use crate::testutil::{FakeServer, Pipe, Pki, header, make_pki, pipe};
use async_trait::async_trait;
use futures::executor::LocalPool;
use futures::task::LocalSpawnExt;
use std::cell::RefCell;
use std::rc::Rc;

/// Hands out one pre-made pipe and records the hosts it was asked for.
struct FakeFactory {
    pipe: RefCell<Option<Pipe>>,
    opened: Rc<RefCell<Vec<String>>>,
}

#[async_trait(?Send)]
impl TransportFactory for FakeFactory {
    type Transport = Pipe;
    async fn open(&self, host: &str) -> Result<Pipe, CoreError> {
        self.opened.borrow_mut().push(host.to_string());
        self.pipe
            .borrow_mut()
            .take()
            .ok_or_else(|| CoreError::Network("no pipe".into()))
    }
}

/// Runs one download against a fake TLS server that reads the request head
/// and answers with `response` (raw HTTP bytes), then closes. Returns the
/// result and the request head the server saw (empty if none).
fn run(
    host: &str,
    cdn_number: u32,
    max_bytes: u64,
    response: Vec<u8>,
) -> (Result<Download, CoreError>, String) {
    let pki = make_pki(host);
    run_with(&pki, host, cdn_number, max_bytes, response)
}

fn run_with(
    pki: &Pki,
    host: &str,
    cdn_number: u32,
    max_bytes: u64,
    response: Vec<u8>,
) -> (Result<Download, CoreError>, String) {
    let mut pool = LocalPool::new();
    let (c, s) = pipe();
    let seen = Rc::new(RefCell::new(String::new()));
    let seen2 = seen.clone();
    let pki2 = pki.clone();
    pool.spawner()
        .spawn_local(async move {
            let mut s = FakeServer::new(&pki2, s);
            *seen2.borrow_mut() = s.read_http_head().await;
            s.write_plain(&response);
            // `s` drops here: the client sees the tunnel close.
        })
        .unwrap();
    let factory = FakeFactory {
        pipe: RefCell::new(Some(c)),
        opened: Rc::default(),
    };
    let roots = Roots::Custom(vec![pki.ca_der.clone()]);
    let r = pool.run_until(download_with_roots(
        &factory,
        host,
        "/attachments/abc_DEF-123",
        cdn_number,
        max_bytes,
        roots,
    ));
    let head = seen.borrow().clone();
    (r, head)
}

fn is_network(r: &Result<Download, CoreError>) -> bool {
    matches!(r, Err(CoreError::Network(_)))
}

#[test]
fn downloads_200_body() {
    let body = b"ciphertext bytes".to_vec();
    let mut resp =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    resp.extend_from_slice(&body);
    let (r, head) = run("cdn2.signal.org", 2, 1000, resp);
    match r {
        Ok(Download::Ok(b)) => assert_eq!(b, body),
        other => panic!("{other:?}"),
    }
    assert!(
        head.starts_with("GET /attachments/abc_DEF-123 HTTP/1.1\r\n"),
        "{head}"
    );
    assert_eq!(header(&head, "host").as_deref(), Some("cdn2.signal.org"));
    assert_eq!(
        header(&head, "user-agent").as_deref(),
        Some(crate::client::USER_AGENT)
    );
    assert_eq!(header(&head, "connection").as_deref(), Some("close"));
    assert_eq!(header(&head, "authorization"), None);
    assert_eq!(header(&head, "x-signal-agent"), None);
}

#[test]
fn downloads_chunked_body() {
    let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec();
    let (r, _) = run("cdn3.signal.org", 3, 1000, resp);
    match r {
        Ok(Download::Ok(b)) => assert_eq!(b, b"hello world"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn expired_status_codes_are_gone() {
    let cases = [
        ("cdn.signal.org", 0, 403),
        ("cdn.signal.org", 0, 404),
        ("cdn2.signal.org", 2, 404),
        ("cdn3.signal.org", 3, 404),
        ("cdn2.signal.org", 2, 410),
        ("cdn.signal.org", 0, 410),
    ];
    for (host, cdn, status) in cases {
        let resp = format!(
            "HTTP/1.1 {status} Nope\r\nContent-Type: application/xml\r\nContent-Length: 5\r\n\r\n<x/>\n"
        )
        .into_bytes();
        // A 1-byte cap: the error body is not held to the download cap.
        let (r, _) = run(host, cdn, 1, resp);
        assert!(matches!(r, Ok(Download::Gone)), "{host} {status}: {r:?}");
    }
}

#[test]
fn status_403_on_cdn2_is_network_error() {
    for (host, cdn) in [("cdn2.signal.org", 2), ("cdn3.signal.org", 3)] {
        let resp = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec();
        let (r, _) = run(host, cdn, 1000, resp);
        assert!(is_network(&r), "{host}: {r:?}");
    }
}

#[test]
fn status_500_is_network_error() {
    for status in [500, 302, 206, 204] {
        let resp = format!("HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n").into_bytes();
        let (r, _) = run("cdn2.signal.org", 2, 1000, resp);
        assert!(is_network(&r), "{status}: {r:?}");
    }
}

#[test]
fn body_over_limit_is_refused_early() {
    // Declared Content-Length over the cap: refused on the head alone. The
    // server sends no body, so a client that waited for it would see the
    // tunnel close instead (a different error).
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n".to_vec();
    let (r, _) = run("cdn2.signal.org", 2, 100, resp);
    match r {
        Err(CoreError::Network(m)) => assert!(m.contains("body too large"), "{m}"),
        other => panic!("{other:?}"),
    }
    // Chunked: refused at the chunk-size line that crosses the cap, before
    // that chunk's data.
    let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n".to_vec();
    let mut resp = resp;
    resp.extend_from_slice(&[b'a'; 0x40]);
    resp.extend_from_slice(b"\r\n40\r\n");
    let (r, _) = run("cdn2.signal.org", 2, 100, resp);
    match r {
        Err(CoreError::Network(m)) => assert!(m.contains("body too large"), "{m}"),
        other => panic!("{other:?}"),
    }
    // Exactly at the cap is accepted.
    let mut resp = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec();
    resp.extend_from_slice(&[7u8; 100]);
    let (r, _) = run("cdn2.signal.org", 2, 100, resp);
    assert!(matches!(r, Ok(Download::Ok(b)) if b.len() == 100));
}

#[test]
fn truncated_body_is_network_error() {
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc".to_vec();
    let (r, _) = run("cdn2.signal.org", 2, 100, resp);
    assert!(is_network(&r), "{r:?}");
}

#[test]
fn wrong_certificate_is_refused() {
    // Certificate issued for another name.
    let pki = make_pki("evil.example");
    let mut pool = LocalPool::new();
    let (c, s) = pipe();
    let pki2 = pki.clone();
    pool.spawner()
        .spawn_local(async move {
            let mut s = FakeServer::new(&pki2, s);
            let _ = s.fill().await;
        })
        .unwrap();
    let factory = FakeFactory {
        pipe: RefCell::new(Some(c)),
        opened: Rc::default(),
    };
    let r = pool.run_until(download_with_roots(
        &factory,
        "cdn2.signal.org",
        "/attachments/x",
        2,
        100,
        Roots::Custom(vec![pki.ca_der.clone()]),
    ));
    assert!(is_network(&r), "{r:?}");
}

#[test]
fn unknown_host_is_refused() {
    for host in [
        "evil.example",
        "chat.signal.org",
        "storage.signal.org",
        "CDN2.signal.org",
        "cdn1.signal.org",
    ] {
        let opened: Rc<RefCell<Vec<String>>> = Rc::default();
        let factory = FakeFactory {
            pipe: RefCell::new(Some(pipe().0)),
            opened: opened.clone(),
        };
        let r = futures::executor::block_on(download(&factory, host, "/attachments/x", 2, 100));
        assert!(is_network(&r), "{host}: {r:?}");
        assert!(opened.borrow().is_empty(), "{host} was opened");
    }
}

fn pointer(cdn_number: u32, cdn_id: Option<u64>, cdn_key: Option<&str>) -> AttachmentRef {
    AttachmentRef {
        cdn_number,
        cdn_id,
        cdn_key: cdn_key.map(str::to_string),
        key: [0; 64],
        digest: vec![],
        size: 0,
        content_type: String::new(),
        file_name: None,
        width: 0,
        height: 0,
        blur_hash: None,
        caption: None,
        upload_ts: 0,
        flags: 0,
    }
}

#[test]
fn location_maps_cdn_numbers() {
    assert_eq!(
        cdn_location(&pointer(0, Some(1234567890123), None)).unwrap(),
        ("cdn.signal.org", "/attachments/1234567890123".to_string())
    );
    assert_eq!(
        cdn_location(&pointer(2, None, Some("AbC_-09xyzAbC_-09xyz"))).unwrap(),
        (
            "cdn2.signal.org",
            "/attachments/AbC_-09xyzAbC_-09xyz".to_string()
        )
    );
    assert_eq!(
        cdn_location(&pointer(3, Some(5), Some("k"))).unwrap(),
        ("cdn3.signal.org", "/attachments/k".to_string())
    );
    let max = "a".repeat(256);
    assert_eq!(
        cdn_location(&pointer(2, None, Some(&max))).unwrap().1,
        format!("/attachments/{max}")
    );
}

#[test]
fn location_rejects_bad_cdn_key_and_unknown_cdn_number() {
    let long = "a".repeat(257);
    for key in [
        "", "a/b", "../x", "a b", "a%2F", "a?b", "a#b", "a.b", "ä", "a\r\nb", &long,
    ] {
        for cdn in [2, 3] {
            assert!(
                cdn_location(&pointer(cdn, None, Some(key))).is_err(),
                "cdn {cdn} key {key:?}"
            );
        }
    }
    // Missing locators.
    assert!(cdn_location(&pointer(2, Some(5), None)).is_err());
    assert!(cdn_location(&pointer(0, None, Some("123"))).is_err());
    assert!(cdn_location(&pointer(0, Some(0), None)).is_err()); // 0 means absent
    // Unknown cdn numbers.
    for cdn in [1, 4, 99, u32::MAX] {
        assert!(
            cdn_location(&pointer(cdn, Some(5), Some("k"))).is_err(),
            "{cdn}"
        );
    }
}

#[test]
fn location_hosts_are_downloadable() {
    for p in [
        pointer(0, Some(1), None),
        pointer(2, None, Some("k")),
        pointer(3, None, Some("k")),
    ] {
        let (host, _) = cdn_location(&p).unwrap();
        assert!(CDN_HOSTS.contains(&host), "{host}");
        assert!(roots_for_host(host).is_some(), "{host}");
    }
}
