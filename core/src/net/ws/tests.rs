// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::net::http::ResponseParser;
use base64::Engine;

fn resp(raw: &str) -> Response {
    ResponseParser::new().push(raw.as_bytes()).unwrap().unwrap()
}

/// Build an unmasked (server-style) frame with minimal length encoding.
fn sframe(fin: bool, op: u8, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![(if fin { 0x80 } else { 0 }) | op];
    match payload.len() {
        n if n < 126 => v.push(n as u8),
        n if n <= 0xFFFF => {
            v.push(126);
            v.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            v.push(127);
            v.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    v.extend_from_slice(payload);
    v
}

fn decode_one(bytes: &[u8]) -> Result<Option<Frame>, CoreError> {
    let mut c = Codec::new();
    c.push(bytes).unwrap();
    c.next()
}

#[test]
fn accept_key_matches_rfc6455_example() {
    assert_eq!(
        accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn handshake_request_shape() {
    let (bytes, key) =
        client_handshake("chat.signal.org", "/v1/websocket/", &[("X-Test", "1")]).unwrap();
    let text = String::from_utf8(bytes).unwrap();
    assert!(text.starts_with("GET /v1/websocket/ HTTP/1.1\r\n"));
    assert!(text.contains("\r\nHost: chat.signal.org\r\n"));
    assert!(text.contains("\r\nUpgrade: websocket\r\n"));
    assert!(text.contains("\r\nConnection: Upgrade\r\n"));
    assert!(text.contains("\r\nSec-WebSocket-Version: 13\r\n"));
    assert!(text.contains(&format!("\r\nSec-WebSocket-Key: {key}\r\n")));
    assert!(text.contains("\r\nX-Test: 1\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&key)
        .unwrap();
    assert_eq!(raw.len(), 16);
    let (_, key2) = client_handshake("h", "/", &[]).unwrap();
    assert_ne!(key, key2);
}

#[test]
fn handshake_rejects_injection_and_reserved_headers() {
    assert!(client_handshake("h\r\nX: y", "/", &[]).is_err());
    assert!(client_handshake("h", "/\r\n", &[]).is_err());
    assert!(client_handshake("h", "/", &[("X", "a\r\nb")]).is_err());
    for reserved in [
        "Host",
        "upgrade",
        "CONNECTION",
        "Sec-WebSocket-Key",
        "sec-websocket-extensions",
    ] {
        assert!(
            client_handshake("h", "/", &[(reserved, "x")]).is_err(),
            "{reserved}"
        );
    }
}

const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACC: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

fn upgrade(status: &str, extra: &str) -> Response {
    resp(&format!("HTTP/1.1 {status}\r\n{extra}\r\n"))
}

#[test]
fn verify_accept_ok_and_case_insensitive() {
    let good =
        format!("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {ACC}\r\n");
    assert!(verify_accept(&upgrade("101 Switching Protocols", &good), KEY).is_ok());
    let good2 = format!(
        "upgrade: WebSocket\r\nCONNECTION: keep-alive, UPGRADE\r\nsec-websocket-accept: {ACC}\r\n"
    );
    assert!(verify_accept(&upgrade("101 Switching Protocols", &good2), KEY).is_ok());
}

#[test]
fn verify_accept_rejects_bad_responses() {
    let hdr = |up: &str, conn: &str, acc: &str| {
        let mut s = String::new();
        if !up.is_empty() {
            s += &format!("Upgrade: {up}\r\n");
        }
        if !conn.is_empty() {
            s += &format!("Connection: {conn}\r\n");
        }
        if !acc.is_empty() {
            s += &format!("Sec-WebSocket-Accept: {acc}\r\n");
        }
        s
    };
    let sw = "101 Switching Protocols";
    assert!(
        verify_accept(
            &upgrade(
                "200 OK",
                &format!("Content-Length: 0\r\n{}", hdr("websocket", "Upgrade", ACC))
            ),
            KEY
        )
        .is_err()
    );
    assert!(
        verify_accept(
            &upgrade(
                "403 Forbidden",
                &format!("Content-Length: 0\r\n{}", hdr("websocket", "Upgrade", ACC))
            ),
            KEY
        )
        .is_err()
    );
    assert!(verify_accept(&upgrade(sw, &hdr("", "Upgrade", ACC)), KEY).is_err());
    assert!(verify_accept(&upgrade(sw, &hdr("h2c", "Upgrade", ACC)), KEY).is_err());
    assert!(verify_accept(&upgrade(sw, &hdr("websocket", "", ACC)), KEY).is_err());
    assert!(verify_accept(&upgrade(sw, &hdr("websocket", "keep-alive", ACC)), KEY).is_err());
    assert!(verify_accept(&upgrade(sw, &hdr("websocket", "Upgrade", "")), KEY).is_err());
    assert!(verify_accept(&upgrade(sw, &hdr("websocket", "Upgrade", "AAAA")), KEY).is_err());
    // duplicate accept
    let dup = format!(
        "{}Sec-WebSocket-Accept: {ACC}\r\n",
        hdr("websocket", "Upgrade", ACC)
    );
    assert!(verify_accept(&upgrade(sw, &dup), KEY).is_err());
    // un-negotiated extension / subprotocol
    let ext = format!(
        "{}Sec-WebSocket-Extensions: permessage-deflate\r\n",
        hdr("websocket", "Upgrade", ACC)
    );
    assert!(verify_accept(&upgrade(sw, &ext), KEY).is_err());
    let sub = format!(
        "{}Sec-WebSocket-Protocol: x\r\n",
        hdr("websocket", "Upgrade", ACC)
    );
    assert!(verify_accept(&upgrade(sw, &sub), KEY).is_err());
}

#[test]
fn client_frames_are_masked() {
    let c = Codec::new();
    let payload: Vec<u8> = (0..=255u8).cycle().take(300).collect();
    let mut masks = std::collections::HashSet::new();
    for _ in 0..8 {
        let f = c.encode(&Frame::Binary(payload.clone())).unwrap();
        assert_eq!(f[0], 0x82);
        assert_eq!(f[1], 0x80 | 126, "mask bit set, 16-bit length");
        assert_eq!(u16::from_be_bytes([f[2], f[3]]), 300);
        let mask = [f[4], f[5], f[6], f[7]];
        masks.insert(mask);
        let unmasked: Vec<u8> = f[8..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        assert_eq!(unmasked, payload);
        assert_eq!(f.len(), 8 + 300);
    }
    assert!(masks.len() > 1, "masks must be fresh per frame");
}

#[test]
fn encode_all_frame_kinds() {
    let c = Codec::new();
    let un = |f: Vec<u8>| -> (u8, Vec<u8>) {
        assert!(f[1] & 0x80 != 0);
        let len = (f[1] & 0x7F) as usize;
        assert!(len < 126);
        let m = [f[2], f[3], f[4], f[5]];
        (
            f[0],
            f[6..]
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ m[i % 4])
                .collect(),
        )
    };
    assert_eq!(
        un(c.encode(&Frame::Text("hé".into())).unwrap()),
        (0x81, "hé".as_bytes().to_vec())
    );
    assert_eq!(
        un(c.encode(&Frame::Ping(vec![1, 2])).unwrap()),
        (0x89, vec![1, 2])
    );
    assert_eq!(un(c.encode(&Frame::Pong(vec![])).unwrap()), (0x8A, vec![]));
    assert_eq!(
        un(c.encode(&Frame::Close(Some(1000))).unwrap()),
        (0x88, vec![0x03, 0xE8])
    );
    assert_eq!(un(c.encode(&Frame::Close(None)).unwrap()), (0x88, vec![]));
    // 64-bit length form
    let big = c.encode(&Frame::Binary(vec![0; 70_000])).unwrap();
    assert_eq!(big[1], 0x80 | 127);
    assert_eq!(u64::from_be_bytes(big[2..10].try_into().unwrap()), 70_000);
    // limits on encode
    assert!(c.encode(&Frame::Ping(vec![0; 126])).is_err());
    assert!(
        c.encode(&Frame::Binary(vec![0; MAX_FRAME_PAYLOAD + 1]))
            .is_err()
    );
}

#[test]
fn decodes_simple_and_split_frames() {
    let mut raw = sframe(true, 2, &[1, 2, 3]);
    raw.extend(sframe(true, 1, "héllo".as_bytes()));
    raw.extend(sframe(true, 2, &vec![7u8; 300]));
    let mut c = Codec::new();
    let mut out = vec![];
    for b in &raw {
        c.push(&[*b]).unwrap();
        while let Some(f) = c.next().unwrap() {
            out.push(f);
        }
    }
    assert_eq!(
        out,
        vec![
            Frame::Binary(vec![1, 2, 3]),
            Frame::Text("héllo".into()),
            Frame::Binary(vec![7; 300])
        ]
    );
    assert_eq!(c.next().unwrap(), None);
}

#[test]
fn reassembles_fragmented_binary() {
    let mut c = Codec::new();
    c.push(&sframe(false, 2, b"ab")).unwrap();
    assert_eq!(c.next().unwrap(), None);
    c.push(&sframe(false, 0, b"cd")).unwrap();
    assert_eq!(c.next().unwrap(), None);
    c.push(&sframe(true, 0, b"ef")).unwrap();
    assert_eq!(c.next().unwrap(), Some(Frame::Binary(b"abcdef".to_vec())));
    assert_eq!(c.next().unwrap(), None);
}

#[test]
fn delivers_interleaved_control_frames() {
    let mut c = Codec::new();
    c.push(&sframe(false, 2, b"ab")).unwrap();
    c.push(&sframe(true, 9, b"p")).unwrap();
    c.push(&sframe(false, 0, b"cd")).unwrap();
    c.push(&sframe(true, 10, b"q")).unwrap();
    c.push(&sframe(true, 0, b"e")).unwrap();
    assert_eq!(c.next().unwrap(), Some(Frame::Ping(b"p".to_vec())));
    assert_eq!(c.next().unwrap(), Some(Frame::Pong(b"q".to_vec())));
    assert_eq!(c.next().unwrap(), Some(Frame::Binary(b"abcde".to_vec())));
}

#[test]
fn text_utf8_is_validated_on_whole_message() {
    // a multi-byte char split across fragments is fine
    let e = "é".as_bytes();
    let mut c = Codec::new();
    c.push(&sframe(false, 1, &e[..1])).unwrap();
    c.push(&sframe(true, 0, &e[1..])).unwrap();
    assert_eq!(c.next().unwrap(), Some(Frame::Text("é".into())));
    assert!(decode_one(&sframe(true, 1, &[0xFF, 0xFE])).is_err());
    assert!(decode_one(&sframe(true, 1, &e[..1])).is_err());
}

#[test]
fn close_frames() {
    assert_eq!(
        decode_one(&sframe(true, 8, &[])).unwrap(),
        Some(Frame::Close(None))
    );
    assert_eq!(
        decode_one(&sframe(true, 8, &[0x03, 0xE8])).unwrap(),
        Some(Frame::Close(Some(1000)))
    );
    let mut with_reason = vec![0x03, 0xE9];
    with_reason.extend_from_slice(b"going away");
    assert_eq!(
        decode_one(&sframe(true, 8, &with_reason)).unwrap(),
        Some(Frame::Close(Some(1001)))
    );
    assert!(decode_one(&sframe(true, 8, &[0x03])).is_err());
    assert!(decode_one(&sframe(true, 8, &[0x03, 0xE8, 0xFF])).is_err());
}

#[test]
fn rejects_protocol_violations() {
    // masked server frame
    let mut masked = sframe(true, 2, b"x");
    masked[1] |= 0x80;
    masked.splice(2..2, [1, 2, 3, 4]);
    assert!(decode_one(&masked).is_err());
    // RSV bits
    for rsv in [0x40, 0x20, 0x10] {
        let mut f = sframe(true, 2, b"x");
        f[0] |= rsv;
        assert!(decode_one(&f).is_err(), "rsv {rsv:#x}");
    }
    // control frame too long / fragmented
    assert!(decode_one(&sframe(true, 9, &[0; 126])).is_err());
    assert!(decode_one(&sframe(true, 9, &[0; 125])).unwrap().is_some());
    assert!(decode_one(&sframe(false, 9, b"x")).is_err());
    assert!(decode_one(&sframe(false, 8, b"")).is_err());
    // unknown opcodes
    for op in [3u8, 4, 5, 6, 7, 11, 12, 13, 14, 15] {
        assert!(decode_one(&sframe(true, op, b"")).is_err(), "op {op}");
    }
    // continuation without start
    assert!(decode_one(&sframe(true, 0, b"x")).is_err());
    // new data frame mid-message
    let mut c = Codec::new();
    c.push(&sframe(false, 2, b"a")).unwrap();
    c.push(&sframe(true, 2, b"b")).unwrap();
    assert!(c.next().is_err());
    // non-minimal and top-bit-set lengths
    let mut f = vec![0x82, 126, 0, 5];
    f.extend_from_slice(b"hello");
    assert!(decode_one(&f).is_err());
    let mut f = vec![0x82, 127];
    f.extend_from_slice(&100u64.to_be_bytes());
    f.extend_from_slice(&[0; 100]);
    assert!(decode_one(&f).is_err());
    let mut f = vec![0x82, 127];
    f.extend_from_slice(&(1u64 << 63).to_be_bytes());
    assert!(decode_one(&f).is_err());
}

#[test]
fn errors_are_sticky() {
    let mut c = Codec::new();
    c.push(&[0xC2, 0x00]).unwrap();
    assert!(c.next().is_err());
    assert!(c.push(&sframe(true, 2, b"ok")).is_err());
    assert!(c.next().is_err());
}

#[test]
fn rejects_frame_over_16mib() {
    let mut f = vec![0x82, 127];
    f.extend_from_slice(&((MAX_FRAME_PAYLOAD as u64) + 1).to_be_bytes());
    // rejected from the header alone, without waiting for the payload
    assert!(decode_one(&f).is_err());
    // exactly at the limit: header accepted, waits for payload
    let mut f = vec![0x82, 127];
    f.extend_from_slice(&(MAX_FRAME_PAYLOAD as u64).to_be_bytes());
    assert_eq!(decode_one(&f).unwrap(), None);
}

#[test]
fn frame_at_limit_decodes() {
    let payload = vec![0xA5u8; MAX_FRAME_PAYLOAD];
    match decode_one(&sframe(true, 2, &payload)).unwrap() {
        Some(Frame::Binary(v)) => assert_eq!(v.len(), MAX_FRAME_PAYLOAD),
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn rejects_reassembled_message_over_16mib() {
    let half = vec![1u8; MAX_MESSAGE / 2 + 1];
    let mut c = Codec::new();
    c.push(&sframe(false, 2, &half)).unwrap();
    assert_eq!(c.next().unwrap(), None);
    c.push(&sframe(true, 0, &half)).unwrap();
    assert!(c.next().is_err());
    // exactly at the limit across two fragments is fine
    let h = vec![1u8; MAX_MESSAGE / 2];
    let mut c = Codec::new();
    c.push(&sframe(false, 2, &h)).unwrap();
    c.push(&sframe(true, 0, &h)).unwrap();
    assert!(matches!(c.next().unwrap(), Some(Frame::Binary(v)) if v.len() == MAX_MESSAGE));
}

#[test]
fn close_codes_are_validated() {
    let code = |c: u16| decode_one(&sframe(true, 8, &c.to_be_bytes()));
    let valid = [
        1000u16, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 4000, 4999,
    ];
    for c in valid {
        assert_eq!(code(c).unwrap(), Some(Frame::Close(Some(c))), "{c}");
    }
    for c in [
        0u16, 1, 999, 1004, 1005, 1006, 1015, 1016, 2000, 2999, 5000, 65535,
    ] {
        assert!(code(c).is_err(), "{c}");
    }
}

#[test]
fn push_rejects_unbounded_buffering() {
    let limit = MAX_FRAME_PAYLOAD + 14 + 1024 * 1024;
    let mut c = Codec::new();
    assert!(c.push(&vec![0x82; limit]).is_ok());
    assert!(c.push(&[0]).is_err());
    assert!(c.next().is_err());
    let mut c = Codec::new();
    assert!(c.push(&vec![0x82; limit + 1]).is_err());
}

#[test]
fn many_small_frames_in_one_push_are_linear() {
    let run = |n: usize| {
        let mut raw = Vec::new();
        for _ in 0..n {
            raw.extend_from_slice(&sframe(true, 9, &[]));
        }
        let start = std::time::Instant::now();
        let mut c = Codec::new();
        c.push(&raw).unwrap();
        let mut count = 0;
        while let Some(f) = c.next().unwrap() {
            assert_eq!(f, Frame::Ping(vec![]));
            count += 1;
        }
        assert_eq!(count, n);
        start.elapsed()
    };
    let best = |n| (0..3).map(|_| run(n)).min().unwrap();
    let (t1, t4) = (best(50_000), best(200_000));
    assert!(t4 < 10 * t1, "not linear: {t1:?} vs {t4:?}");
}
