// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::model::AttachmentRef;
use crate::net::tls::Roots;
use crate::testutil::{FakeClock, FakeServer, Pipe, Pki, header, make_pki, pipe};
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
    let p = test_pointer(cdn_number);
    assert_eq!(cdn_location(&p).unwrap().0, host);
    let roots = Roots::Custom(vec![pki.ca_der.clone()]);
    let r = pool.run_until(download_with_roots(
        &factory,
        &FakeClock::default(),
        &p,
        max_bytes,
        roots,
    ));
    assert_eq!(*factory.opened.borrow(), [host]);
    let head = seen.borrow().clone();
    (r, head)
}

/// cdn 0: id 77; cdn 2/3: key `abc_DEF-123`.
fn test_pointer(cdn_number: u32) -> AttachmentRef {
    if cdn_number == 0 {
        pointer(0, Some(77), None)
    } else {
        pointer(cdn_number, None, Some("abc_DEF-123"))
    }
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
    // A typed outcome: the blob cannot match the pointer.
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 101\r\n\r\n".to_vec();
    let (r, _) = run("cdn2.signal.org", 2, 100, resp);
    assert_eq!(r.unwrap(), Download::TooLarge);
    // Chunked: refused at the chunk-size line that crosses the cap, before
    // that chunk's data.
    let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40\r\n".to_vec();
    let mut resp = resp;
    resp.extend_from_slice(&[b'a'; 0x40]);
    resp.extend_from_slice(b"\r\n40\r\n");
    let (r, _) = run("cdn2.signal.org", 2, 100, resp);
    assert_eq!(r.unwrap(), Download::TooLarge);
    // An error answer over its own (error body) cap stays a network error.
    let resp = b"HTTP/1.1 500 X\r\nContent-Length: 100000\r\n\r\n".to_vec();
    let (r, _) = run("cdn2.signal.org", 2, 100, resp);
    assert!(is_network(&r), "{r:?}");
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
        &FakeClock::default(),
        &test_pointer(2),
        100,
        Roots::Custom(vec![pki.ca_der.clone()]),
    ));
    assert!(is_network(&r), "{r:?}");
}

/// Bad pointers never reach a transport: the host cannot be chosen freely.
#[test]
fn unknown_host_is_refused() {
    for p in [
        pointer(1, Some(5), Some("k")),
        pointer(4, Some(5), Some("k")),
        pointer(2, None, Some("../v1/accounts")),
        pointer(3, None, Some("x?y")),
        pointer(2, None, None),
        pointer(0, None, Some("123")),
    ] {
        let opened: Rc<RefCell<Vec<String>>> = Rc::default();
        let factory = FakeFactory {
            pipe: RefCell::new(Some(pipe().0)),
            opened: opened.clone(),
        };
        let r = futures::executor::block_on(download(&factory, &FakeClock::default(), &p, 100));
        assert!(r.is_err(), "{p:?}: {r:?}");
        assert!(opened.borrow().is_empty(), "{p:?} was opened");
    }
}

#[test]
fn download_derives_location_from_pointer() {
    // cdn 0: decimal id on cdn.signal.org, and its 403 means gone.
    let (r, head) = run(
        "cdn.signal.org",
        0,
        100,
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec(),
    );
    assert!(
        head.starts_with("GET /attachments/77 HTTP/1.1\r\n"),
        "{head}"
    );
    assert_eq!(header(&head, "host").as_deref(), Some("cdn.signal.org"));
    assert_eq!(r.unwrap(), Download::Gone);
    // cdn 3: key on cdn3.signal.org, and its 403 is an error.
    let (r, head) = run(
        "cdn3.signal.org",
        3,
        100,
        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_vec(),
    );
    assert!(
        head.starts_with("GET /attachments/abc_DEF-123 HTTP/1.1\r\n"),
        "{head}"
    );
    assert_eq!(header(&head, "host").as_deref(), Some("cdn3.signal.org"));
    assert!(is_network(&r), "{r:?}");
}

/// Starts a download against a server that answers the head with `head`
/// and then sends body bytes only when told to over the returned channel.
/// Returns the pool, the clock and the shared result slot.
#[allow(clippy::type_complexity)]
fn stalling(
    head: &'static [u8],
) -> (
    LocalPool,
    FakeClock,
    futures::channel::mpsc::UnboundedSender<Vec<u8>>,
    Rc<RefCell<Option<Result<Download, CoreError>>>>,
) {
    let host = "cdn2.signal.org";
    let pki = make_pki(host);
    let pool = LocalPool::new();
    let sp = pool.spawner();
    let (c, s) = pipe();
    let (feed_tx, mut feed_rx) = futures::channel::mpsc::unbounded::<Vec<u8>>();
    let pki2 = pki.clone();
    sp.spawn_local(async move {
        use futures::StreamExt;
        let mut s = FakeServer::new(&pki2, s);
        s.read_http_head().await;
        s.write_plain(head);
        // Keep the tunnel open; send only what the test feeds.
        while let Some(bytes) = feed_rx.next().await {
            s.write_plain(&bytes);
        }
    })
    .unwrap();
    let clock = FakeClock::default();
    let out: Rc<RefCell<Option<Result<Download, CoreError>>>> = Rc::default();
    let (out2, clock2) = (out.clone(), clock.clone());
    sp.spawn_local(async move {
        let factory = FakeFactory {
            pipe: RefCell::new(Some(c)),
            opened: Rc::default(),
        };
        let r = download_with_roots(
            &factory,
            &clock2,
            &test_pointer(2),
            1000,
            Roots::Custom(vec![pki.ca_der.clone()]),
        )
        .await;
        *out2.borrow_mut() = Some(r);
    })
    .unwrap();
    (pool, clock, feed_tx, out)
}

fn expect_timeout(out: &Rc<RefCell<Option<Result<Download, CoreError>>>>, what: &str) {
    match out.borrow_mut().take() {
        Some(Err(CoreError::Network(m))) => assert!(m.contains(what), "{m}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn stalled_download_times_out() {
    let (mut pool, clock, _feed, out) =
        stalling(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
    pool.run_until_stalled();
    assert!(out.borrow().is_none(), "finished early");
    clock.advance(IDLE_TIMEOUT_MS - 1);
    pool.run_until_stalled();
    assert!(out.borrow().is_none(), "idle timer fired early");
    clock.advance(1);
    pool.run_until_stalled();
    expect_timeout(&out, "idle timeout");
}

#[test]
fn slow_download_hits_overall_deadline() {
    let (mut pool, clock, feed, out) = stalling(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n");
    pool.run_until_stalled();
    // One byte every 20 s: never idle, but over the overall deadline.
    let mut elapsed = 0;
    while elapsed < DOWNLOAD_TIMEOUT_MS {
        assert!(out.borrow().is_none(), "ended at {elapsed} ms");
        clock.advance(20_000);
        elapsed += 20_000;
        feed.unbounded_send(b"x".to_vec()).unwrap();
        pool.run_until_stalled();
    }
    expect_timeout(&out, "download timed out");
}

fn pointer(cdn_number: u32, cdn_id: Option<u64>, cdn_key: Option<&str>) -> AttachmentRef {
    AttachmentRef {
        cdn_number,
        cdn_id,
        cdn_key: cdn_key.map(str::to_string),
        key: [0; 64],
        integrity: crate::model::Integrity::EncryptedDigest(vec![]),
        size: 0,
        content_type: String::new(),
        file_name: None,
        width: 0,
        height: 0,
        blur_hash: None,
        caption: None,
        upload_ts: 0,
        flags: 0,
        audio: None,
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

#[test]
fn archive_location_is_fixed_hosts_and_checked_keys() {
    assert_eq!(
        archive_location(2, "Ab_9-z").unwrap(),
        ("cdn2.signal.org", "/attachments/Ab_9-z".to_owned())
    );
    assert_eq!(archive_location(3, "k").unwrap().0, "cdn3.signal.org");
    assert_eq!(archive_location(0, "k").unwrap().0, "cdn.signal.org");
    for (cdn, key) in [
        (1, "k"),
        (4, "k"),
        (2, ""),
        (2, "a/b"),
        (2, "a?b"),
        (2, "a b"),
    ] {
        assert!(archive_location(cdn, key).is_err(), "{cdn} {key}");
    }
    assert!(archive_location(2, &"a".repeat(257)).is_err());
}

#[test]
fn archive_download_reports_received_bytes() {
    let host = "cdn3.signal.org";
    let pki = make_pki(host);
    // Large enough to arrive in more than one TLS record.
    let body: Vec<u8> = (0..100_000u32).map(|i| i as u8).collect();
    let mut resp =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    resp.extend_from_slice(&body);
    let total = resp.len() as u64;
    let mut pool = LocalPool::new();
    let (c, s) = pipe();
    let pki2 = pki.clone();
    pool.spawner()
        .spawn_local(async move {
            let mut s = FakeServer::new(&pki2, s);
            s.read_http_head().await;
            s.write_plain(&resp);
        })
        .unwrap();
    let factory = FakeFactory {
        pipe: RefCell::new(Some(c)),
        opened: Rc::default(),
    };
    let seen = RefCell::new(Vec::<u64>::new());
    let on_bytes = |n: u64| seen.borrow_mut().push(n);
    let r = pool.run_until(download_archive_with_roots(
        &factory,
        &FakeClock::default(),
        3,
        "abc_DEF-123",
        1 << 20,
        Roots::Custom(vec![pki.ca_der.clone()]),
        &on_bytes,
    ));
    assert_eq!(r.unwrap(), Download::Ok(body));
    let seen = seen.into_inner();
    assert!(seen.len() > 1, "{seen:?}");
    assert!(seen.windows(2).all(|w| w[0] < w[1]), "increasing: {seen:?}");
    assert_eq!(*seen.last().unwrap(), total);
}

/// Starts an archive download (cap `crate::backup::MAX_ARCHIVE_BYTES`)
/// against a server that answers with `head` and then sends only what the
/// test feeds.
#[allow(clippy::type_complexity)]
fn archive_stalling(
    head: Vec<u8>,
) -> (
    LocalPool,
    FakeClock,
    futures::channel::mpsc::UnboundedSender<Vec<u8>>,
    Rc<RefCell<Option<Result<Download, CoreError>>>>,
) {
    let host = "cdn3.signal.org";
    let pki = make_pki(host);
    let pool = LocalPool::new();
    let sp = pool.spawner();
    let (c, s) = pipe();
    let (feed_tx, mut feed_rx) = futures::channel::mpsc::unbounded::<Vec<u8>>();
    let pki2 = pki.clone();
    sp.spawn_local(async move {
        use futures::StreamExt;
        let mut s = FakeServer::new(&pki2, s);
        s.read_http_head().await;
        s.write_plain(&head);
        while let Some(bytes) = feed_rx.next().await {
            s.write_plain(&bytes);
        }
    })
    .unwrap();
    let clock = FakeClock::default();
    let out: Rc<RefCell<Option<Result<Download, CoreError>>>> = Rc::default();
    let (out2, clock2) = (out.clone(), clock.clone());
    sp.spawn_local(async move {
        let factory = FakeFactory {
            pipe: RefCell::new(Some(c)),
            opened: Rc::default(),
        };
        let r = download_archive_with_roots(
            &factory,
            &clock2,
            3,
            "abc_DEF-123",
            crate::backup::MAX_ARCHIVE_BYTES,
            Roots::Custom(vec![pki.ca_der.clone()]),
            &|_| {},
        )
        .await;
        *out2.borrow_mut() = Some(r);
    })
    .unwrap();
    (pool, clock, feed_tx, out)
}

fn head_of(len: u64) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes()
}

/// I1: a 200 MiB archive (over the 100 MiB attachment cap) is downloaded,
/// not refused as too large.
#[test]
fn archive_head_of_200_mib_is_not_too_large() {
    let (mut pool, _clock, feed, out) = archive_stalling(head_of(200 * 1024 * 1024));
    pool.run_until_stalled();
    assert!(out.borrow().is_none(), "{:?}", out.borrow());
    feed.unbounded_send(vec![1; 1000]).unwrap();
    pool.run_until_stalled();
    assert!(out.borrow().is_none(), "{:?}", out.borrow());
}

/// I1: over `MAX_ARCHIVE_BYTES` the head alone ends the download as
/// `TooLarge`, before any body byte.
#[test]
fn archive_head_over_512_mib_is_too_large_before_the_body() {
    let (mut pool, _clock, _feed, out) =
        archive_stalling(head_of(crate::backup::MAX_ARCHIVE_BYTES + 1));
    pool.run_until_stalled();
    assert_eq!(
        out.borrow_mut().take().unwrap().unwrap(),
        Download::TooLarge
    );
}

/// I1: a large archive on a slow but moving link (one piece every 20 s) is
/// not cut off after a fixed half hour; its deadline scales with its
/// declared length (256 kbit/s), and only past that does it time out.
#[test]
fn slow_archive_download_gets_a_deadline_scaled_by_its_length() {
    let len: u64 = 100 * 1024 * 1024;
    let deadline = archive_deadline_ms(len);
    assert!(deadline > 60 * 60_000, "{deadline}");
    let (mut pool, clock, feed, out) = archive_stalling(head_of(len));
    pool.run_until_stalled();
    let mut elapsed = 0;
    while elapsed + 20_000 <= deadline {
        assert!(out.borrow().is_none(), "ended at {elapsed} ms");
        clock.advance(20_000);
        elapsed += 20_000;
        feed.unbounded_send(vec![0; 1024]).unwrap();
        pool.run_until_stalled();
    }
    assert!(out.borrow().is_none(), "ended at {elapsed} ms");
    clock.advance(20_000);
    feed.unbounded_send(vec![0; 1024]).unwrap();
    pool.run_until_stalled();
    expect_timeout(&out, "download timed out");
}

#[test]
fn attachment_deadline_scales() {
    let mib: u64 = 1024 * 1024;
    assert_eq!(attachment_deadline_ms(100), DOWNLOAD_TIMEOUT_MS);
    assert_eq!(attachment_deadline_ms(mib), DOWNLOAD_TIMEOUT_MS);
    let max = crate::attachment::max_ciphertext_len(crate::attachment::MAX_ATTACHMENT_BYTES);
    assert_eq!(
        attachment_deadline_ms(max),
        max * 1000 / ARCHIVE_MIN_BYTES_PER_S
    );
    assert!(attachment_deadline_ms(max) > DOWNLOAD_TIMEOUT_MS);
    let mut prev = 0;
    for len in [0, 1, mib, 10 * mib, max, u64::MAX] {
        let d = attachment_deadline_ms(len);
        assert!(d >= prev);
        prev = d;
    }
}

// ------------------------------------------------------------ cdn 0 pictures

const PIC: &str = "profiles/AbCdEfGhIjKlMnOpQr_-01==";

/// One `download_cdn0` against a fake `cdn.signal.org`: the result and the
/// request head the server saw.
fn run_cdn0(
    path: &str,
    max_bytes: u64,
    response: Vec<u8>,
) -> (Result<Download, CoreError>, String) {
    let host = "cdn.signal.org";
    let pki = make_pki(host);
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
        })
        .unwrap();
    let factory = FakeFactory {
        pipe: RefCell::new(Some(c)),
        opened: Rc::default(),
    };
    let r = pool.run_until(download_cdn0_with_roots(
        &factory,
        &FakeClock::default(),
        path,
        max_bytes,
        Roots::Custom(vec![pki.ca_der.clone()]),
    ));
    assert_eq!(*factory.opened.borrow(), [host]);
    let head = seen.borrow().clone();
    (r, head)
}

#[test]
fn download_cdn0_uses_cdn_signal_org() {
    let body = b"encrypted avatar".to_vec();
    let mut resp =
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    resp.extend_from_slice(&body);
    let (r, head) = run_cdn0(PIC, 1000, resp);
    assert_eq!(r.unwrap(), Download::Ok(body));
    assert!(
        head.starts_with(&format!("GET /{PIC} HTTP/1.1\r\n")),
        "{head}"
    );
    assert_eq!(header(&head, "host").as_deref(), Some("cdn.signal.org"));
    assert_eq!(header(&head, "connection").as_deref(), Some("close"));
    assert_eq!(header(&head, "authorization"), None);
    assert_eq!(header(&head, "unidentified-access-key"), None);
    // A group avatar path goes out raw (one inner slash).
    let group = format!("groups/{}abc/AbCdEfGhIjKlMnOpQr_-01", "Zz9_-".repeat(8));
    let (r, head) = run_cdn0(
        &group,
        1000,
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx".to_vec(),
    );
    assert_eq!(r.unwrap(), Download::Ok(b"x".to_vec()));
    assert!(
        head.starts_with(&format!("GET /{group} HTTP/1.1\r\n")),
        "{head}"
    );
    // The production entry point resolves the same host with Signal's roots.
    assert!(matches!(roots_for_host(CDN_HOSTS[0]), Some(Roots::Signal)));
}

#[test]
fn download_cdn0_403_and_404_are_gone() {
    for status in ["403 Forbidden", "404 Not Found"] {
        let resp = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").into_bytes();
        let (r, _) = run_cdn0(PIC, 1000, resp);
        assert_eq!(r.unwrap(), Download::Gone, "{status}");
    }
    let (r, _) = run_cdn0(
        PIC,
        1000,
        b"HTTP/1.1 500 X\r\nContent-Length: 0\r\n\r\n".to_vec(),
    );
    assert!(is_network(&r), "{r:?}");
}

/// Review Focus 3: a 3 MB answer is refused at the 2 MiB picture cap,
/// declared or chunked, before its data arrives.
#[test]
fn download_cdn0_caps_body() {
    let cap = crate::profile::MAX_PICTURE_BLOB;
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 3000000\r\n\r\n".to_vec();
    let (r, _) = run_cdn0(PIC, cap, resp);
    assert_eq!(r.unwrap(), Download::TooLarge);
    let resp = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2DC6C0\r\n".to_vec();
    let (r, _) = run_cdn0(PIC, cap, resp);
    assert_eq!(r.unwrap(), Download::TooLarge);
    // The error text names no path.
    let (r, _) = run_cdn0(
        PIC,
        cap,
        b"HTTP/1.1 502 X\r\nContent-Length: 0\r\n\r\n".to_vec(),
    );
    let e = r.unwrap_err();
    assert!(!format!("{e} {e:?}").contains("AbCd"), "{e:?}");
}

/// A path that is not an avatar path never reaches a transport.
#[test]
fn download_cdn0_refuses_other_paths() {
    for p in [
        "",
        "attachments/123",
        "profiles/../v1/accounts",
        "profiles/AbCdEfGhIjKlMnOpQr_-01==?x",
        "/profiles/AbCdEfGhIjKlMnOpQr_-01==",
        "profiles/AbCdEfGhIjKlMnOpQr_-01",
        "stickers/1/full/2",
    ] {
        let opened: Rc<RefCell<Vec<String>>> = Rc::default();
        let factory = FakeFactory {
            pipe: RefCell::new(Some(pipe().0)),
            opened: opened.clone(),
        };
        let r = futures::executor::block_on(download_cdn0(&factory, &FakeClock::default(), p, 100));
        let e = r.expect_err(p);
        assert!(!format!("{e} {e:?}").contains("AbCd"), "{e:?}");
        assert!(opened.borrow().is_empty(), "{p:?} was opened");
    }
}
