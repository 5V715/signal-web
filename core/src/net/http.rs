// SPDX-License-Identifier: AGPL-3.0-only

//! Minimal sans-IO HTTP/1.1 client: request encoding and an incremental response
//! parser (Content-Length and chunked). Strict by design: anything ambiguous
//! (request-smuggling shapes, oversized heads/bodies, malformed lines) is an error.

use crate::CoreError;

/// Maximum size of a response head, including the terminating blank line.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// Maximum number of response header fields.
pub const MAX_HEADERS: usize = 100;
/// Maximum body size (Content-Length, or total of all chunks).
pub const MAX_BODY_BYTES: u64 = 100 * 1024 * 1024;
/// Hard ceiling for the 2xx body of a parser made with
/// [`ResponseParser::for_large_body`] (the history archive).
pub const MAX_LARGE_BODY_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum length of a chunk-size line (hex digits plus extensions).
const MAX_CHUNK_LINE: usize = 1024;
/// Maximum hex digits in a chunk size.
const MAX_CHUNK_DIGITS: usize = 16;

#[cfg(test)]
thread_local! {
    static FAIL_RESERVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Test seam: while held, every large-body reservation fails as if the
/// allocator refused it (tests run on their own threads).
#[cfg(test)]
pub(crate) struct FailReserve;

#[cfg(test)]
impl FailReserve {
    pub(crate) fn set() -> Self {
        FAIL_RESERVE.with(|f| f.set(true));
        Self
    }
}

#[cfg(test)]
impl Drop for FailReserve {
    fn drop(&mut self) {
        FAIL_RESERVE.with(|f| f.set(false));
    }
}

fn err(msg: &str) -> CoreError {
    CoreError::Network(format!("http: {msg}"))
}

/// A response that breaks the framing it declared (bytes past its
/// Content-Length in large-body mode).
fn protocol_err(msg: &str) -> CoreError {
    CoreError::Protocol(format!("http: {msg}"))
}

/// Reserve `additional` bytes in `buf` exactly; `false` if the allocator
/// refuses (never an abort).
fn try_reserve(buf: &mut Vec<u8>, additional: usize) -> bool {
    #[cfg(test)]
    if FAIL_RESERVE.with(std::cell::Cell::get) {
        return false;
    }
    buf.try_reserve_exact(additional).is_ok()
}

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_token_byte)
}

/// No CR, LF, NUL or other control characters (HTAB allowed).
fn clean_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// An HTTP/1.1 request.
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// Serialise the request. Adds `Content-Length` when the body is non-empty.
    /// Rejects CR/LF/NUL (and other control bytes) anywhere in the head.
    ///
    /// Everything is validated before anything is copied, and the output
    /// is allocated once at its exact length, so it never reallocates: a
    /// caller that zeroizes the result (headers carrying credentials)
    /// leaves no stale copies behind in freed memory.
    pub fn encode(&self) -> Result<Vec<u8>, CoreError> {
        if !is_token(&self.method) {
            return Err(err("invalid method"));
        }
        if self.path.is_empty() || !self.path.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            return Err(err("invalid path"));
        }
        for (n, v) in &self.headers {
            if !is_token(n) || !clean_value(v) {
                return Err(err("invalid header"));
            }
            if !self.body.is_empty() && n.eq_ignore_ascii_case("content-length") {
                return Err(err("Content-Length is set automatically"));
            }
        }
        const VERSION: &[u8] = b" HTTP/1.1\r\n";
        let content_length = if self.body.is_empty() {
            String::new()
        } else {
            format!("Content-Length: {}\r\n", self.body.len())
        };
        let len = self.method.len()
            + 1
            + self.path.len()
            + VERSION.len()
            + self
                .headers
                .iter()
                .map(|(n, v)| n.len() + 2 + v.len() + 2)
                .sum::<usize>()
            + content_length.len()
            + 2
            + self.body.len();
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(self.method.as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.path.as_bytes());
        out.extend_from_slice(VERSION);
        for (n, v) in &self.headers {
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(content_length.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        debug_assert_eq!(out.len(), len);
        Ok(out)
    }
}

/// A fully parsed response.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    /// First header with this name (case-insensitive).
    pub fn header<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        self.headers_named(name).next()
    }

    /// All headers with this name (case-insensitive), in order.
    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Clone, Copy)]
enum Chunk {
    Size,
    Data(usize),
    DataCrlf,
    Trailers { lines: usize, bytes: usize },
}

enum State {
    Head,
    Body { resp: Response, len: usize },
    Chunked { resp: Response, phase: Chunk },
    Done,
    Failed,
}

/// Incremental response parser. Feed bytes with [`push`](Self::push); after a
/// response completes, bytes past its end are kept for [`take_remaining`](Self::take_remaining).
pub struct ResponseParser {
    buf: Vec<u8>,
    /// Read cursor into `buf`; consumed bytes are compacted once per `push`.
    pos: usize,
    state: State,
    /// Body cap for 2xx responses.
    success_limit: u64,
    /// Body cap for every other status.
    other_limit: u64,
    /// Cap for the response being parsed (set once the status is known).
    limit: u64,
    /// Status of a response whose declared body passed its cap.
    too_large: Option<u16>,
    /// Reserve the whole declared Content-Length at once (large bodies: no
    /// doubling reallocations, so the peak stays at the body size).
    reserve: bool,
    /// The Content-Length of the response being parsed, once its head is.
    declared: Option<u64>,
    /// The answer to a HEAD request: never a body, whatever its framing
    /// headers declare.
    no_body: bool,
}

impl Default for ResponseParser {
    fn default() -> Self {
        Self::new()
    }
}

/// Split on CRLF. Stray CR/LF/NUL inside a line are rejected by the line parsers.
fn split_crlf(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(buf);
    std::iter::from_fn(move || {
        let r = rest?;
        match find_crlf(r) {
            Some(i) => {
                rest = Some(&r[i + 2..]);
                Some(&r[..i])
            }
            None => {
                rest = None;
                Some(r)
            }
        }
    })
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Validate one `name: value` line (no folding, no bare CR/LF/NUL) and split it.
fn parse_field(line: &[u8]) -> Result<(String, String), CoreError> {
    if line.first().is_some_and(|b| *b == b' ' || *b == b'\t') {
        return Err(err("obsolete line folding"));
    }
    let colon = line
        .iter()
        .position(|b| *b == b':')
        .ok_or_else(|| err("header without colon"))?;
    let name = &line[..colon];
    if name.is_empty() || !name.iter().all(|b| is_token_byte(*b)) {
        return Err(err("invalid header name"));
    }
    let value = &line[colon + 1..];
    if !value
        .iter()
        .all(|b| *b == b'\t' || (*b >= 0x20 && *b != 0x7f))
    {
        return Err(err("control byte in header value"));
    }
    let value = String::from_utf8_lossy(value)
        .trim_matches([' ', '\t'])
        .to_string();
    Ok((String::from_utf8_lossy(name).into_owned(), value))
}

fn parse_status_line(line: &[u8]) -> Result<(u16, String), CoreError> {
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .ok_or_else(|| err("bad status line"))?;
    if rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) {
        return Err(err("bad status code"));
    }
    let reason = match &rest[3..] {
        [] => &[][..],
        [b' ', r @ ..] => r,
        _ => return Err(err("bad status line")),
    };
    if !reason
        .iter()
        .all(|b| *b == b'\t' || (*b >= 0x20 && *b != 0x7f))
    {
        return Err(err("control byte in reason phrase"));
    }
    let status = rest[..3]
        .iter()
        .fold(0u16, |a, d| a * 10 + u16::from(d - b'0'));
    if !(100..=599).contains(&status) {
        return Err(err("status out of range"));
    }
    Ok((status, String::from_utf8_lossy(reason).into_owned()))
}

enum Framing {
    None,
    Length(usize),
    Chunked,
}

/// `too_large` is set to the status when a Content-Length passes `limit`.
fn framing(resp: &Response, limit: u64, too_large: &mut Option<u16>) -> Result<Framing, CoreError> {
    let cls: Vec<&str> = resp.headers_named("content-length").collect();
    let tes: Vec<&str> = resp.headers_named("transfer-encoding").collect();
    if !tes.is_empty() {
        if !cls.is_empty() {
            return Err(err("both Content-Length and Transfer-Encoding"));
        }
        if tes.len() != 1 || !tes[0].eq_ignore_ascii_case("chunked") {
            return Err(err("unsupported Transfer-Encoding"));
        }
        return Ok(Framing::Chunked);
    }
    if cls.len() > 1 {
        return Err(err("duplicate Content-Length"));
    }
    if let Some(v) = cls.first() {
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err("non-numeric Content-Length"));
        }
        let n: u64 = v.parse().map_err(|_| err("Content-Length overflow"))?;
        if n > limit {
            *too_large = Some(resp.status);
            return Err(err("body too large"));
        }
        return Ok(Framing::Length(n as usize));
    }
    Ok(Framing::None)
}

impl ResponseParser {
    pub fn new() -> Self {
        Self::with_body_limits(MAX_BODY_BYTES, MAX_BODY_BYTES)
    }

    /// A parser with tighter body caps: `success` for 2xx responses, `other`
    /// for the rest (each clamped to [`MAX_BODY_BYTES`]). A declared
    /// Content-Length or chunk size over the cap fails as soon as it is
    /// parsed, before the body arrives.
    pub fn with_body_limits(success: u64, other: u64) -> Self {
        Self {
            buf: Vec::new(),
            pos: 0,
            state: State::Head,
            success_limit: success.min(MAX_BODY_BYTES),
            other_limit: other.min(MAX_BODY_BYTES),
            limit: 0,
            too_large: None,
            reserve: false,
            declared: None,
            no_body: false,
        }
    }

    /// A parser for the answer to a HEAD request: complete after the head,
    /// whatever Content-Length or Transfer-Encoding it declares (their
    /// syntax is still checked, their size is not).
    pub fn for_head() -> Self {
        Self {
            no_body: true,
            ..Self::with_body_limits(0, 0)
        }
    }

    /// A parser for one large 2xx body (the history archive): `success` is
    /// clamped to [`MAX_LARGE_BODY_BYTES`] instead of [`MAX_BODY_BYTES`],
    /// `other` as usual. A declared Content-Length over the cap still fails
    /// on the head; one within it is reserved in full before the body
    /// arrives, so the buffer never grows by doubling (peak memory = body).
    /// A chunked body reserves room for each chunk as its size line arrives
    /// (at most doubling, never past the cap). A reservation the allocator
    /// refuses counts as too large ([`Self::body_too_large`]), never an
    /// abort. Bytes past the declared
    /// length are a [`CoreError::Protocol`], refused before they are
    /// appended (the buffer never outgrows its reservation).
    pub fn for_large_body(success: u64, other: u64) -> Self {
        Self {
            success_limit: success.min(MAX_LARGE_BODY_BYTES),
            reserve: true,
            ..Self::with_body_limits(0, other)
        }
    }

    /// The Content-Length of the response, once its head was parsed (`None`
    /// for chunked or before the head).
    pub fn declared_len(&self) -> Option<u64> {
        self.declared
    }

    /// The status of the response if parsing failed because its body
    /// (declared length or chunk sizes) passed the cap for that status.
    pub fn body_too_large(&self) -> Option<u16> {
        self.too_large
    }

    /// Feed received bytes. Returns the response once complete. Any error is
    /// sticky: the connection must be dropped.
    pub fn push(&mut self, data: &[u8]) -> Result<Option<Response>, CoreError> {
        match self.state {
            State::Failed => return Err(err("parser failed earlier")),
            // Surplus goes via take_remaining() to the next layer (e.g. the WS codec).
            State::Done => return Err(err("push after complete response")),
            _ => {}
        }
        // Large body: never append past the declared length.
        if self.reserve
            && let State::Body { len, .. } = &self.state
            && self.buf.len().saturating_add(data.len()) > *len
        {
            self.state = State::Failed;
            self.buf.clear();
            return Err(protocol_err("data after the declared body"));
        }
        self.buf.extend_from_slice(data);
        let r = self.advance();
        if self.pos > 0 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        match r {
            Ok(r) => Ok(r),
            Err(e) => {
                self.state = State::Failed;
                self.buf.clear();
                Err(e)
            }
        }
    }

    /// Bytes received after the end of the completed response (e.g. the first
    /// WebSocket frame sent right after a 101). Empties the internal buffer.
    pub fn take_remaining(&mut self) -> Vec<u8> {
        if matches!(self.state, State::Done) {
            std::mem::take(&mut self.buf)
        } else {
            Vec::new()
        }
    }

    fn advance(&mut self) -> Result<Option<Response>, CoreError> {
        loop {
            match std::mem::replace(&mut self.state, State::Failed) {
                State::Done => {
                    self.state = State::Done;
                    return Ok(None);
                }
                State::Failed => return Err(err("parser failed earlier")),
                State::Head => match self.parse_head()? {
                    None => {
                        self.state = State::Head;
                        return Ok(None);
                    }
                    Some((resp, fr)) => {
                        let bodyless = self.no_body
                            || resp.status < 200
                            || resp.status == 204
                            || resp.status == 304;
                        self.state = match (bodyless, fr) {
                            (true, _) | (_, Framing::Length(0)) => {
                                self.state = State::Done;
                                return Ok(Some(resp));
                            }
                            (_, Framing::None) => {
                                return Err(err("close-delimited body unsupported"));
                            }
                            (_, Framing::Length(len)) => {
                                // Within the cap (checked on the head); a
                                // refused allocation is "too large" too.
                                let additional = len.saturating_sub(self.buf.len());
                                if self.reserve && !try_reserve(&mut self.buf, additional) {
                                    self.too_large = Some(resp.status);
                                    return Err(err("body too large for memory"));
                                }
                                State::Body { resp, len }
                            }
                            (_, Framing::Chunked) => State::Chunked {
                                resp,
                                phase: Chunk::Size,
                            },
                        };
                    }
                },
                State::Body { mut resp, len } => {
                    if self.buf.len() < len {
                        self.state = State::Body { resp, len };
                        return Ok(None);
                    }
                    if self.reserve && self.buf.len() > len {
                        return Err(protocol_err("data after the declared body"));
                    }
                    let rest = self.buf.split_off(len);
                    resp.body = std::mem::replace(&mut self.buf, rest);
                    self.state = State::Done;
                    return Ok(Some(resp));
                }
                State::Chunked {
                    mut resp,
                    mut phase,
                } => {
                    let finished = self.step_chunked(&mut resp, &mut phase)?;
                    if finished {
                        self.state = State::Done;
                        return Ok(Some(resp));
                    }
                    self.state = State::Chunked { resp, phase };
                    return Ok(None);
                }
            }
        }
    }

    fn parse_head(&mut self) -> Result<Option<(Response, Framing)>, CoreError> {
        let Some(end) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") else {
            if self.buf.len() >= MAX_HEAD_BYTES {
                return Err(err("response head too large"));
            }
            return Ok(None);
        };
        if end + 4 > MAX_HEAD_BYTES {
            return Err(err("response head too large"));
        }
        let head: Vec<u8> = self.buf.drain(..end + 4).take(end).collect();
        let mut parts = split_crlf(&head);
        let first = parts.next().ok_or_else(|| err("empty head"))?;
        let (status, reason) = parse_status_line(first)?;
        let mut headers = Vec::new();
        for line in parts {
            if headers.len() >= MAX_HEADERS {
                return Err(err("too many headers"));
            }
            headers.push(parse_field(line)?);
        }
        let resp = Response {
            status,
            reason,
            headers,
            body: Vec::new(),
        };
        self.limit = if (200..300).contains(&status) {
            self.success_limit
        } else {
            self.other_limit
        };
        if self.no_body {
            // Syntax only: a HEAD answer's length describes a body never sent.
            framing(&resp, u64::MAX, &mut self.too_large)?;
            return Ok(Some((resp, Framing::Length(0))));
        }
        let fr = framing(&resp, self.limit, &mut self.too_large)?;
        if let Framing::Length(n) = fr {
            self.declared = Some(n as u64);
        }
        Ok(Some((resp, fr)))
    }

    /// Returns true when the final CRLF of the trailer section was consumed.
    fn step_chunked(&mut self, resp: &mut Response, phase: &mut Chunk) -> Result<bool, CoreError> {
        loop {
            match *phase {
                Chunk::Size => {
                    let Some(i) = find_crlf(&self.buf[self.pos..]) else {
                        if self.buf.len() - self.pos > MAX_CHUNK_LINE {
                            return Err(err("chunk size line too long"));
                        }
                        return Ok(false);
                    };
                    if i > MAX_CHUNK_LINE {
                        return Err(err("chunk size line too long"));
                    }
                    let line = self.buf[self.pos..self.pos + i].to_vec();
                    self.pos += i + 2;
                    let (digits, ext) = match line.iter().position(|b| *b == b';') {
                        Some(p) => (&line[..p], &line[p..]),
                        None => (&line[..], &[][..]),
                    };
                    if !ext
                        .iter()
                        .all(|b| *b == b'\t' || (*b >= 0x20 && *b != 0x7f))
                    {
                        return Err(err("control byte in chunk extension"));
                    }
                    if digits.is_empty()
                        || digits.len() > MAX_CHUNK_DIGITS
                        || !digits.iter().all(u8::is_ascii_hexdigit)
                    {
                        return Err(err("bad chunk size"));
                    }
                    let size = u64::from_str_radix(std::str::from_utf8(digits).unwrap_or(""), 16)
                        .map_err(|_| err("bad chunk size"))?;
                    let total = (resp.body.len() as u64).checked_add(size);
                    if total.is_none_or(|t| t > self.limit) {
                        self.too_large = Some(resp.status);
                        return Err(err("body too large"));
                    }
                    // Large body: make room for the whole chunk now, at
                    // most doubling and never past the cap; a refused
                    // allocation is "too large" (never an abort), and the
                    // data below never reallocates.
                    if self.reserve && size > 0 {
                        let len = resp.body.len();
                        let needed = len + size as usize; // <= limit (checked above)
                        if needed > resp.body.capacity() {
                            let cap = usize::try_from(self.limit).unwrap_or(usize::MAX);
                            let target =
                                needed.max(resp.body.capacity().saturating_mul(2)).min(cap);
                            if !try_reserve(&mut resp.body, target - len) {
                                self.too_large = Some(resp.status);
                                return Err(err("body too large for memory"));
                            }
                        }
                    }
                    *phase = if size == 0 {
                        Chunk::Trailers { lines: 0, bytes: 0 }
                    } else {
                        Chunk::Data(size as usize)
                    };
                }
                Chunk::Data(n) => {
                    let take = n.min(self.buf.len() - self.pos);
                    resp.body
                        .extend_from_slice(&self.buf[self.pos..self.pos + take]);
                    self.pos += take;
                    if take < n {
                        *phase = Chunk::Data(n - take);
                        return Ok(false);
                    }
                    *phase = Chunk::DataCrlf;
                }
                Chunk::DataCrlf => {
                    if self.buf.len() - self.pos < 2 {
                        return Ok(false);
                    }
                    if &self.buf[self.pos..self.pos + 2] != b"\r\n" {
                        return Err(err("missing CRLF after chunk data"));
                    }
                    self.pos += 2;
                    *phase = Chunk::Size;
                }
                Chunk::Trailers { lines, bytes } => {
                    let Some(i) = find_crlf(&self.buf[self.pos..]) else {
                        if bytes + (self.buf.len() - self.pos) > MAX_HEAD_BYTES {
                            return Err(err("trailers too large"));
                        }
                        return Ok(false);
                    };
                    if i == 0 {
                        self.pos += 2;
                        return Ok(true);
                    }
                    if lines >= MAX_HEADERS || bytes + i + 2 > MAX_HEAD_BYTES {
                        return Err(err("trailers too large"));
                    }
                    let line = self.buf[self.pos..self.pos + i].to_vec();
                    self.pos += i + 2;
                    parse_field(&line)?; // validated, then discarded
                    *phase = Chunk::Trailers {
                        lines: lines + 1,
                        bytes: bytes + i + 2,
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
