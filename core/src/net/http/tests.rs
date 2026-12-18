// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn parse_all(bytes: &[u8]) -> Result<Option<Response>, CoreError> {
    ResponseParser::new().push(bytes)
}

fn ok(bytes: &[u8]) -> Response {
    parse_all(bytes).unwrap().expect("complete response")
}

fn req(method: &str, path: &str, headers: &[(&str, &str)]) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        headers: headers
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        body: vec![],
    }
}

#[test]
fn encodes_request() {
    let r = req("GET", "/a?b=1", &[("Host", "cdn.example")]);
    assert_eq!(
        r.encode().unwrap(),
        b"GET /a?b=1 HTTP/1.1\r\nHost: cdn.example\r\n\r\n"
    );
    let mut p = req("PUT", "/x", &[("Host", "h")]);
    p.body = b"hello".to_vec();
    assert_eq!(
        p.encode().unwrap(),
        b"PUT /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello"
    );
}

#[test]
fn encode_allocates_exactly_once() {
    // A large credential header (as the group state's presentation): the
    // output must be sized exactly, so no reallocation leaves copies of it.
    let secret = "a".repeat(5000);
    let r = req(
        "GET",
        "/v2/groups",
        &[("Host", "storage.signal.org"), ("Authorization", &secret)],
    );
    let out = r.encode().unwrap();
    assert_eq!(out.capacity(), out.len());
    let mut p = req("PUT", "/x", &[("Authorization", &secret)]);
    p.body = vec![7; 3000];
    let out = p.encode().unwrap();
    assert_eq!(out.capacity(), out.len());
    assert!(out.ends_with(&[7; 3000]));
}

#[test]
fn rejects_header_injection() {
    for bad in ["a\r\nX: y", "a\nb", "a\rb", "a\0b"] {
        assert!(req(bad, "/", &[]).encode().is_err(), "method {bad:?}");
        assert!(req("GET", bad, &[]).encode().is_err(), "path {bad:?}");
        assert!(
            req("GET", "/", &[(bad, "v")]).encode().is_err(),
            "name {bad:?}"
        );
        assert!(
            req("GET", "/", &[("N", bad)]).encode().is_err(),
            "value {bad:?}"
        );
    }
    assert!(req("GET", "/ HTTP/1.1\r\n", &[]).encode().is_err());
    assert!(req("", "/", &[]).encode().is_err());
    assert!(req("GET", "", &[]).encode().is_err());
    assert!(req("GET", "/", &[("", "v")]).encode().is_err());
}

#[test]
fn parses_content_length_response() {
    let r = ok(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-A:  b c \r\n\r\nhello");
    assert_eq!(r.status, 200);
    assert_eq!(r.reason, "OK");
    assert_eq!(r.body, b"hello");
    assert_eq!(r.header("x-a"), Some("b c"));
    assert_eq!(r.header("CONTENT-LENGTH"), Some("5"));
}

#[test]
fn parses_chunked_response() {
    let r = ok(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n4;ext=1\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nTrailer: x\r\n\r\n");
    assert_eq!(r.body, b"Wikipedia in\r\n\r\nchunks.");
}

#[test]
fn parses_response_split_across_pushes() {
    for (raw, want) in [
        (&b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"[..], &b"hello"[..]),
        (
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n"[..],
            &b"abcde"[..],
        ),
    ] {
        let mut p = ResponseParser::new();
        let mut got = None;
        for (i, b) in raw.iter().enumerate() {
            let r = p.push(&[*b]).unwrap();
            if i + 1 < raw.len() {
                assert!(r.is_none(), "early completion at {i}");
            } else {
                got = r;
            }
        }
        assert_eq!(got.unwrap().body, want);
    }
}

#[test]
fn surplus_bytes_remain_available() {
    let mut p = ResponseParser::new();
    let mut raw = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec();
    raw.extend_from_slice(&[0x82, 0x01, 0xAA]);
    let r = p.push(&raw).unwrap().unwrap();
    assert_eq!(r.status, 101);
    assert!(r.body.is_empty());
    assert_eq!(p.take_remaining(), vec![0x82, 0x01, 0xAA]);
    assert!(p.take_remaining().is_empty());

    // surplus after a Content-Length body and after chunked trailers
    let mut p = ResponseParser::new();
    assert!(
        p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiXYZ")
            .unwrap()
            .is_some()
    );
    assert_eq!(p.take_remaining(), b"XYZ");
    let mut p = ResponseParser::new();
    assert!(
        p.push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nQQ")
            .unwrap()
            .is_some()
    );
    assert_eq!(p.take_remaining(), b"QQ");
}

#[test]
fn rejects_oversized_head() {
    let mut raw = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
    raw.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES));
    // never terminated -> must error rather than buffer forever
    assert!(parse_all(&raw).is_err());
    raw.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
    assert!(parse_all(&raw).is_err());
}

#[test]
fn head_at_limit_is_accepted() {
    let prefix = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ";
    let suffix = b"\r\n\r\n";
    let fill = MAX_HEAD_BYTES - prefix.len() - suffix.len();
    let mut raw = prefix.to_vec();
    raw.extend(std::iter::repeat_n(b'a', fill));
    raw.extend_from_slice(suffix);
    assert_eq!(raw.len(), MAX_HEAD_BYTES);
    assert!(parse_all(&raw).unwrap().is_some());
}

#[test]
fn rejects_too_many_headers() {
    let build = |n: usize| {
        let mut raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n".to_vec();
        for i in 0..n - 1 {
            raw.extend_from_slice(format!("H{i}: v\r\n").as_bytes());
        }
        raw.extend_from_slice(b"\r\n");
        raw
    };
    assert!(parse_all(&build(MAX_HEADERS)).unwrap().is_some());
    assert!(parse_all(&build(MAX_HEADERS + 1)).is_err());
}

#[test]
fn rejects_body_over_limit() {
    let over = MAX_BODY_BYTES + 1;
    let raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {over}\r\n\r\n");
    assert!(parse_all(raw.as_bytes()).is_err());
    let ok_len = format!("HTTP/1.1 200 OK\r\nContent-Length: {MAX_BODY_BYTES}\r\n\r\n");
    assert!(parse_all(ok_len.as_bytes()).unwrap().is_none());
    let chunk = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{over:x}\r\n");
    assert!(parse_all(chunk.as_bytes()).is_err());
}

#[test]
fn rejects_chunked_total_over_limit() {
    let mut p = ResponseParser::new();
    p.push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    let big = vec![0u8; (MAX_BODY_BYTES / 2) as usize];
    for _ in 0..2 {
        p.push(format!("{:x}\r\n", big.len()).as_bytes()).unwrap();
        p.push(&big).unwrap();
        p.push(b"\r\n").unwrap();
    }
    assert!(p.push(b"1\r\n").is_err()); // 100 MiB + 1
}

#[test]
fn rejects_bad_chunk_sizes() {
    let pre = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    for line in [
        "00000000000000001", // 17 hex digits
        "FFFFFFFFFFFFFFFFF",
        "FFFFFFFFFFFFFFFF", // 16 digits but over body limit
        "g",
        "",
        "-1",
        "+1",
        " 1",
        "0x1",
    ] {
        let mut raw = pre.to_vec();
        raw.extend_from_slice(line.as_bytes());
        raw.extend_from_slice(b"\r\nabc\r\n");
        assert!(parse_all(&raw).is_err(), "chunk line {line:?}");
    }
    // overlong line without any CRLF must not buffer forever
    let mut raw = pre.to_vec();
    raw.extend(std::iter::repeat_n(b'1', 5000));
    assert!(parse_all(&raw).is_err());
    // missing CRLF after chunk data
    let mut raw = pre.to_vec();
    raw.extend_from_slice(b"3\r\nabcXX");
    assert!(parse_all(&raw).is_err());
}

#[test]
fn rejects_ambiguous_framing() {
    let cases: &[&str] = &[
        "Content-Length: 1\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: chunked\r\nContent-Length: 1",
        "Content-Length: 1\r\nContent-Length: 1",
        "Content-Length: 1\r\nContent-Length: 2",
        "Content-Length: abc",
        "Content-Length: +1",
        "Content-Length: -1",
        "Content-Length: 1 2",
        "Content-Length: 1,1",
        "Content-Length: ",
        "Content-Length: 99999999999999999999999",
        "Transfer-Encoding: gzip, chunked",
        "Transfer-Encoding: identity",
        "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
    ];
    for h in cases {
        let raw = format!("HTTP/1.1 200 OK\r\n{h}\r\n\r\nx");
        assert!(parse_all(raw.as_bytes()).is_err(), "{h:?}");
    }
    // no framing at all on a body-carrying status: close-delimited is unsupported
    assert!(parse_all(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n").is_err());
}

#[test]
fn rejects_malformed_heads() {
    for raw in [
        &b"HTTP/2 200 OK\r\n\r\n"[..],
        b"HTTP/1.1 20 OK\r\n\r\n",
        b"HTTP/1.1 abc OK\r\n\r\n",
        b"HTTP/1.1 600 OK\r\n\r\n",
        b"GARBAGE\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nBad Header: x\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\n folded: x\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nNoColon\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nX: a\nb\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nX: a\0b\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nX: a\rb\r\n\r\n",
    ] {
        assert!(
            parse_all(raw).is_err(),
            "{:?}",
            String::from_utf8_lossy(raw)
        );
    }
}

#[test]
fn bodyless_statuses_complete_at_head() {
    assert!(ok(b"HTTP/1.1 204 No Content\r\n\r\n").body.is_empty());
    assert!(ok(b"HTTP/1.1 304 Not Modified\r\n\r\n").body.is_empty());
}

#[test]
fn errors_are_sticky() {
    let mut p = ResponseParser::new();
    assert!(p.push(b"BOGUS\r\n\r\n").is_err());
    assert!(p.push(b"HTTP/1.1 204 No Content\r\n\r\n").is_err());
}

#[test]
fn many_small_chunks_in_one_push_are_linear() {
    let run = |n: usize| {
        let mut p = ResponseParser::new();
        p.push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
        let mut raw = Vec::new();
        for _ in 0..n {
            raw.extend_from_slice(b"1\r\nA\r\n");
        }
        raw.extend_from_slice(b"0\r\n\r\n");
        let start = std::time::Instant::now();
        let r = p.push(&raw).unwrap().unwrap();
        let t = start.elapsed();
        assert_eq!(r.body, vec![b'A'; n]);
        t
    };
    let best = |n| (0..3).map(|_| run(n)).min().unwrap();
    let (t1, t4) = (best(50_000), best(200_000));
    assert!(t4 < 10 * t1, "not linear: {t1:?} vs {t4:?}");
}

#[test]
fn push_after_complete_is_an_error_but_surplus_survives() {
    let mut p = ResponseParser::new();
    assert!(
        p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nAxy")
            .unwrap()
            .is_some()
    );
    assert!(p.push(b"more").is_err());
    assert!(p.push(b"more").is_err());
    assert_eq!(p.take_remaining(), b"xy");
}

#[test]
fn content_length_body_with_surplus_split_correctly() {
    let mut p = ResponseParser::new();
    let r = p
        .push(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef")
        .unwrap()
        .unwrap();
    assert_eq!(r.body, b"abc");
    assert_eq!(p.take_remaining(), b"def");
}

#[test]
fn body_limits_apply_per_status_class() {
    // 2xx: the success limit, checked on the declared Content-Length.
    let mut p = ResponseParser::with_body_limits(10, 100);
    let e = p
        .push(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n")
        .unwrap_err();
    assert!(e.to_string().contains("body too large"), "{e}");
    assert_eq!(p.body_too_large(), Some(200));
    let r = ResponseParser::with_body_limits(10, 100)
        .push(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789")
        .unwrap()
        .expect("complete");
    assert_eq!(r.body, b"0123456789");
    // Non-2xx: the other limit.
    let r = ResponseParser::with_body_limits(10, 100)
        .push(b"HTTP/1.1 404 Not Found\r\nContent-Length: 50\r\n\r\n")
        .unwrap();
    assert!(r.is_none());
    let mut p = ResponseParser::with_body_limits(10, 100);
    assert!(
        p.push(b"HTTP/1.1 404 Not Found\r\nContent-Length: 101\r\n\r\n")
            .is_err()
    );
    assert_eq!(p.body_too_large(), Some(404));
    // Other failures are not "too large".
    let mut p = ResponseParser::with_body_limits(10, 100);
    assert!(
        p.push(b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n")
            .is_err()
    );
    assert_eq!(p.body_too_large(), None);
    // Chunked: refused at the chunk-size line, before the data arrives.
    let mut p = ResponseParser::with_body_limits(10, 100);
    p.push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nabcdef\r\n")
        .unwrap();
    assert!(p.push(b"5\r\n").is_err()); // 6 + 5 > 10
    assert_eq!(p.body_too_large(), Some(200));
    // Limits never exceed MAX_BODY_BYTES.
    let over = MAX_BODY_BYTES + 1;
    let raw = format!("HTTP/1.1 200 OK\r\nContent-Length: {over}\r\n\r\n");
    assert!(
        ResponseParser::with_body_limits(u64::MAX, u64::MAX)
            .push(raw.as_bytes())
            .is_err()
    );
}

/// I1: the archive parser takes a 2xx body past [`MAX_BODY_BYTES`] up to its
/// own cap, reserving the declared length at once (no doubling reallocs).
#[test]
fn large_body_parser_accepts_200_mib_and_reserves_it() {
    let n: u64 = 200 * 1024 * 1024;
    assert!(n > MAX_BODY_BYTES);
    let mut p = ResponseParser::for_large_body(MAX_LARGE_BODY_BYTES, 64 * 1024);
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\nabc");
    assert!(p.push(head.as_bytes()).unwrap().is_none());
    assert_eq!(p.body_too_large(), None);
    assert_eq!(p.declared_len(), Some(n));
    let cap = p.buf.capacity() as u64;
    assert!(cap >= n, "reserved {cap}");
    // More body bytes do not reallocate.
    let ptr = p.buf.as_ptr();
    assert!(p.push(&[7u8; 4096]).unwrap().is_none());
    assert_eq!(p.buf.as_ptr(), ptr);
    assert_eq!(p.buf.capacity() as u64, cap);
}

/// I1: over the archive cap the head alone fails ("too large"), before any
/// body byte is read; the error answer cap stays small.
#[test]
fn large_body_parser_rejects_over_its_cap_on_the_head() {
    let over = MAX_LARGE_BODY_BYTES + 1;
    let mut p = ResponseParser::for_large_body(MAX_LARGE_BODY_BYTES, 64 * 1024);
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {over}\r\n\r\n");
    assert!(p.push(head.as_bytes()).is_err());
    assert_eq!(p.body_too_large(), Some(200));
    assert!(p.buf.capacity() < 1024 * 1024, "nothing reserved");
    // A larger requested cap is clamped to MAX_LARGE_BODY_BYTES.
    let mut p = ResponseParser::for_large_body(u64::MAX, 64 * 1024);
    assert!(p.push(head.as_bytes()).is_err());
    assert_eq!(p.body_too_large(), Some(200));
    // Non-2xx answers keep the small cap.
    let mut p = ResponseParser::for_large_body(MAX_LARGE_BODY_BYTES, 64 * 1024);
    assert!(
        p.push(b"HTTP/1.1 500 X\r\nContent-Length: 70000\r\n\r\n")
            .is_err()
    );
    assert_eq!(p.body_too_large(), Some(500));
    // The ordinary parser still stops at MAX_BODY_BYTES.
    let mut p = ResponseParser::with_body_limits(MAX_LARGE_BODY_BYTES, 64 * 1024);
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
        MAX_BODY_BYTES + 1
    );
    assert!(p.push(head.as_bytes()).is_err());
}

/// R1: a reservation the allocator refuses (in wasm: a 512 MiB claim in a
/// worker without that much memory) is "too large", not an abort.
#[test]
fn large_body_reservation_failure_is_too_large() {
    let _fail = super::FailReserve::set();
    let mut p = ResponseParser::for_large_body(MAX_LARGE_BODY_BYTES, 64 * 1024);
    let e = p
        .push(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        .unwrap_err();
    assert!(e.to_string().contains("too large"), "{e}");
    assert_eq!(p.body_too_large(), Some(200));
    assert!(p.buf.capacity() < 1000, "nothing reserved");
}

/// R1: bytes past the declared Content-Length are a protocol error, and the
/// reserved buffer never grows past its reservation (no doubling).
#[test]
fn large_body_surplus_is_rejected_without_growing() {
    let mut p = ResponseParser::for_large_body(MAX_LARGE_BODY_BYTES, 64 * 1024);
    assert!(
        p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
            .unwrap()
            .is_none()
    );
    let cap = p.buf.capacity();
    assert!(cap >= 100);
    assert!(p.push(&[1; 60]).unwrap().is_none());
    // 60 + 60 > 100: refused before the bytes are appended.
    let e = p.push(&[2; 60]).unwrap_err();
    assert!(matches!(e, CoreError::Protocol(_)), "{e:?}");
    assert_eq!(p.buf.capacity(), cap, "never grown");
    assert_eq!(p.body_too_large(), None);

    // Surplus in the same piece as the head (whole body plus more).
    let mut p = ResponseParser::for_large_body(MAX_LARGE_BODY_BYTES, 64 * 1024);
    let e = p
        .push(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabcdef")
        .unwrap_err();
    assert!(matches!(e, CoreError::Protocol(_)), "{e:?}");

    // Exactly the body: fine.
    let mut p = ResponseParser::for_large_body(MAX_LARGE_BODY_BYTES, 64 * 1024);
    p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nabc")
        .unwrap();
    let r = p.push(b"def").unwrap().expect("complete");
    assert_eq!(r.body, b"abcdef");
}

/// R1 (chunked): a legitimate chunked large body still parses, and its
/// buffer never grows past the body cap (no doubling past it).
#[test]
fn large_chunked_body_never_outgrows_its_cap() {
    let mut p = ResponseParser::for_large_body(1000, 64 * 1024);
    p.push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    for _ in 0..3 {
        let mut piece = b"12c\r\n".to_vec(); // 300
        piece.extend_from_slice(&[7; 300]);
        piece.extend_from_slice(b"\r\n");
        assert!(p.push(&piece).unwrap().is_none());
    }
    let r = p.push(b"0\r\n\r\n").unwrap().expect("complete");
    assert_eq!(r.body, vec![7; 900]);
    assert!(r.body.capacity() <= 1000, "capacity {}", r.body.capacity());
}

/// R1 (chunked): a chunk whose memory cannot be reserved is "too large",
/// not an abort.
#[test]
fn large_chunked_reservation_failure_is_too_large() {
    let mut p = ResponseParser::for_large_body(MAX_LARGE_BODY_BYTES, 64 * 1024);
    p.push(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
        .unwrap();
    let _fail = super::FailReserve::set();
    let e = p.push(b"10\r\n").unwrap_err();
    assert!(e.to_string().contains("too large"), "{e}");
    assert_eq!(p.body_too_large(), Some(200));
}

#[test]
fn head_answer_has_no_body() {
    // A HEAD answer declares the length of a body it never sends.
    let mut p = ResponseParser::for_head();
    let r = p
        .push(b"HTTP/1.1 200 OK\r\nContent-Length: 104857600\r\nUpload-Offset: 5\r\n\r\n")
        .unwrap()
        .expect("complete after the head");
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty());
    assert_eq!(r.header("upload-offset"), Some("5"));
    // Framing syntax is still checked.
    let mut p = ResponseParser::for_head();
    assert!(
        p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n")
            .is_err()
    );
    // A normal parser would wait for the body.
    let mut p = ResponseParser::new();
    assert!(
        p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n")
            .unwrap()
            .is_none()
    );
}
