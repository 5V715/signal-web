// SPDX-License-Identifier: AGPL-3.0-only

//! RFC 6455 client side: opening handshake and frame codec (sans-IO).
//! Client frames are always masked; server frames must not be. No extensions.

use super::http::{Request, Response};
use crate::CoreError;
use base64::Engine;
use rand::RngCore;
use sha1::{Digest, Sha1};

/// Maximum payload of a single frame (sent or received).
pub const MAX_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;
/// Maximum size of a reassembled (fragmented) message.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
/// Largest buffered-but-undecoded input: one max frame, its header, and slack.
const MAX_BUFFERED: usize = MAX_FRAME_PAYLOAD + 14 + 1024 * 1024;
const MAX_CONTROL_PAYLOAD: usize = 125;
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

fn err(msg: &str) -> CoreError {
    CoreError::Network(format!("ws: {msg}"))
}

/// `Sec-WebSocket-Accept` value for a given `Sec-WebSocket-Key`.
pub fn accept_key(key: &str) -> String {
    let mut h = Sha1::new();
    h.update(key.as_bytes());
    h.update(GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

/// Build the upgrade request. Returns the bytes to send and the generated key
/// to pass to [`verify_accept`]. `extra` headers must not override handshake ones.
pub fn client_handshake(
    host: &str,
    path: &str,
    extra: &[(&str, &str)],
) -> Result<(Vec<u8>, String), CoreError> {
    const RESERVED: [&str; 7] = [
        "host",
        "upgrade",
        "connection",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-protocol",
    ];
    if extra
        .iter()
        .any(|(n, _)| RESERVED.iter().any(|r| n.eq_ignore_ascii_case(r)))
    {
        return Err(err("reserved handshake header"));
    }
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    let key = base64::engine::general_purpose::STANDARD.encode(raw);
    let mut headers = vec![
        ("Host".to_string(), host.to_string()),
        ("Upgrade".to_string(), "websocket".to_string()),
        ("Connection".to_string(), "Upgrade".to_string()),
        ("Sec-WebSocket-Key".to_string(), key.clone()),
        ("Sec-WebSocket-Version".to_string(), "13".to_string()),
    ];
    headers.extend(extra.iter().map(|(n, v)| (n.to_string(), v.to_string())));
    let req = Request {
        method: "GET".into(),
        path: path.into(),
        headers,
        body: Vec::new(),
    };
    Ok((req.encode()?, key))
}

/// Check the server's handshake response: 101, `Upgrade: websocket`,
/// `Connection` contains `upgrade`, and the correct single `Sec-WebSocket-Accept`.
/// Extensions/subprotocols were not offered, so any answer is rejected.
pub fn verify_accept(resp: &Response, key: &str) -> Result<(), CoreError> {
    if resp.status != 101 {
        return Err(err("handshake status is not 101"));
    }
    if !resp
        .header("upgrade")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
    {
        return Err(err("missing Upgrade: websocket"));
    }
    let conn_ok = resp.headers_named("connection").any(|v| {
        v.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
    });
    if !conn_ok {
        return Err(err("Connection does not contain upgrade"));
    }
    let mut acc = resp.headers_named("sec-websocket-accept");
    match (acc.next(), acc.next()) {
        (Some(a), None) if a.trim() == accept_key(key) => {}
        _ => return Err(err("bad Sec-WebSocket-Accept")),
    }
    if resp.header("sec-websocket-extensions").is_some()
        || resp.header("sec-websocket-protocol").is_some()
    {
        return Err(err("unnegotiated extension or subprotocol"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Binary(Vec<u8>),
    Text(String),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    /// Close with the status code, if the peer sent one.
    Close(Option<u16>),
}

/// Frame encoder/decoder. Decoding errors are sticky.
#[derive(Default)]
pub struct Codec {
    buf: Vec<u8>,
    /// Read cursor into `buf`; consumed bytes are compacted on the next `push`.
    pos: usize,
    /// In-progress fragmented message: (is_text, data).
    partial: Option<(bool, Vec<u8>)>,
    failed: bool,
}

impl Codec {
    pub fn new() -> Self {
        Self::default()
    }

    /// Encode one masked, unfragmented client frame with a fresh random mask.
    pub fn encode(&self, frame: &Frame) -> Result<Vec<u8>, CoreError> {
        let close_buf;
        let (op, payload): (u8, &[u8]) = match frame {
            Frame::Binary(d) => (2, d),
            Frame::Text(s) => (1, s.as_bytes()),
            Frame::Ping(d) => (9, d),
            Frame::Pong(d) => (10, d),
            Frame::Close(code) => {
                close_buf = code
                    .map(u16::to_be_bytes)
                    .map(Vec::from)
                    .unwrap_or_default();
                (8, &close_buf)
            }
        };
        if payload.len() > MAX_FRAME_PAYLOAD || (op >= 8 && payload.len() > MAX_CONTROL_PAYLOAD) {
            return Err(err("payload too large"));
        }
        let mut out = Vec::with_capacity(payload.len() + 14);
        out.push(0x80 | op);
        match payload.len() {
            n if n < 126 => out.push(0x80 | n as u8),
            n if n <= 0xFFFF => {
                out.push(0x80 | 126);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            n => {
                out.push(0x80 | 127);
                out.extend_from_slice(&(n as u64).to_be_bytes());
            }
        }
        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        Ok(out)
    }

    /// Append received bytes. Call [`next`](Self::next) until it returns `None`.
    /// Callers must feed at most 1 MiB per call (TLS records are <= 16 KiB). Fails
    /// (stickily) if more than one maximal frame plus 1 MiB of slack would be buffered.
    pub fn push(&mut self, data: &[u8]) -> Result<(), CoreError> {
        if self.failed {
            return Err(err("codec failed earlier"));
        }
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        if self.buf.len().saturating_add(data.len()) > MAX_BUFFERED {
            self.fail();
            return Err(err("too much buffered data"));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Next complete message or control frame, if any. Control frames that arrive
    /// in the middle of a fragmented message are delivered immediately.
    #[allow(clippy::should_implement_trait)] // name fixed by the task interface; fallible, not an Iterator
    pub fn next(&mut self) -> Result<Option<Frame>, CoreError> {
        if self.failed {
            return Err(err("codec failed earlier"));
        }
        let r = self.next_inner();
        if r.is_err() {
            self.fail();
        } else if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        r
    }

    fn fail(&mut self) {
        self.failed = true;
        self.buf = Vec::new();
        self.pos = 0;
        self.partial = None;
    }

    fn next_inner(&mut self) -> Result<Option<Frame>, CoreError> {
        loop {
            let b = &self.buf[self.pos..];
            if b.len() < 2 {
                return Ok(None);
            }
            let (fin, rsv, op) = (b[0] & 0x80 != 0, b[0] & 0x70, b[0] & 0x0F);
            if rsv != 0 {
                return Err(err("RSV bits set"));
            }
            if b[1] & 0x80 != 0 {
                return Err(err("masked server frame"));
            }
            let (len, hdr) = match b[1] & 0x7F {
                n @ 0..=125 => (u64::from(n), 2),
                126 => {
                    if b.len() < 4 {
                        return Ok(None);
                    }
                    let n = u64::from(u16::from_be_bytes([b[2], b[3]]));
                    if n < 126 {
                        return Err(err("non-minimal length"));
                    }
                    (n, 4)
                }
                _ => {
                    if b.len() < 10 {
                        return Ok(None);
                    }
                    let n = u64::from_be_bytes(b[2..10].try_into().expect("8 bytes"));
                    if n <= 0xFFFF || n >> 63 != 0 {
                        return Err(err("bad 64-bit length"));
                    }
                    (n, 10)
                }
            };
            let control = op >= 8;
            if len > MAX_FRAME_PAYLOAD as u64 {
                return Err(err("frame payload too large"));
            }
            let len = len as usize;
            match op {
                0 | 1 | 2 | 8 | 9 | 10 => {}
                _ => return Err(err("unknown opcode")),
            }
            if control && (!fin || len > MAX_CONTROL_PAYLOAD) {
                return Err(err("invalid control frame"));
            }
            match (op, &self.partial) {
                (0, None) => return Err(err("continuation without start")),
                (1 | 2, Some(_)) => return Err(err("new message during fragmented message")),
                _ => {}
            }
            if op < 3 {
                let have = self.partial.as_ref().map_or(0, |(_, d)| d.len());
                if have + len > MAX_MESSAGE {
                    return Err(err("message too large"));
                }
            }
            if b.len() < hdr + len {
                return Ok(None);
            }
            let payload = b[hdr..hdr + len].to_vec();
            self.pos += hdr + len;
            match op {
                8 => {
                    return match payload.len() {
                        0 => Ok(Some(Frame::Close(None))),
                        1 => Err(err("close payload of 1 byte")),
                        _ => {
                            if std::str::from_utf8(&payload[2..]).is_err() {
                                return Err(err("close reason is not UTF-8"));
                            }
                            let code = u16::from_be_bytes([payload[0], payload[1]]);
                            // RFC 6455 section 7.4: reserved/unassigned ranges are invalid on the wire
                            if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
                                return Err(err("invalid close code"));
                            }
                            Ok(Some(Frame::Close(Some(code))))
                        }
                    };
                }
                9 => return Ok(Some(Frame::Ping(payload))),
                10 => return Ok(Some(Frame::Pong(payload))),
                _ => {}
            }
            // data frame: 0 = continuation, 1 = text, 2 = binary
            let (is_text, mut data) = match (op, self.partial.take()) {
                (0, Some(p)) => p,
                _ => (op == 1, Vec::new()),
            };
            data.extend_from_slice(&payload);
            if !fin {
                self.partial = Some((is_text, data));
                continue;
            }
            return if is_text {
                String::from_utf8(data)
                    .map(|s| Some(Frame::Text(s)))
                    .map_err(|_| err("text frame is not UTF-8"))
            } else {
                Ok(Some(Frame::Binary(data)))
            };
        }
    }
}

#[cfg(test)]
mod tests;
