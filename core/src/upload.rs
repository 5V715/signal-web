// SPDX-License-Identifier: AGPL-3.0-only

//! Attachment upload (fact sheet §2.7): an upload form over the
//! authenticated chat socket, then the encrypted blob to Signal's CDN
//! through the relay tunnel.
//!
//! - **Form** ([`request_form`]): `GET /v4/attachments/form/upload?uploadLength=<n>`
//!   (§2.7.1; `n` is the blob size, required). The JSON answer (§2.7.2) is
//!   parsed strictly and validated: cdn 2 or 3, a `cdnKey`-shaped key, an
//!   `https://` location on exactly `cdn2.signal.org` / `cdn3.signal.org`
//!   (port 443 or none, no userinfo, no fragment), and form headers that
//!   are clean, unique and never framing headers. A cdn2 form must carry a
//!   `host` header equal to `cdn2.signal.org` (it is signed, §2.7.2).
//! - **cdn2** (GCS resumable, §2.7.4): `POST` to the form URL with the form
//!   headers → `Location` (resolved against the request URL, RFC 3986,
//!   and held to the same host rules) → `PUT`s of at most [`CDN2_CHUNK`]
//!   bytes with `Content-Range: bytes S-E/T`. `308` with `Range: bytes=0-N`
//!   continues at `N + 1`; no `Range` at 0. After a failure the offset is
//!   asked with `Content-Range: bytes */T`. 404/410 mean the session is
//!   gone: the upload fails (no new session is started here).
//! - **cdn3** (TUS 1.0.0, §2.7.5): creation with upload (`POST` with the form
//!   headers, the form's `Upload-Metadata` as given, `Upload-Length` and the
//!   blob). After a failure: `HEAD <url>/<key>` → `Upload-Offset`, then
//!   `PATCH` from there (`Upload-Offset`, no `Upload-Length`, no checksum).
//!   A `PATCH` completes the upload only when its 2xx answer carries
//!   `Upload-Offset` equal to the blob length; otherwise `HEAD` asks again
//!   (a creation's 2xx without it counts as complete, as Desktop).
//!   A creation the server never confirmed (no answer, or a 2xx before
//!   its body was out) and that `HEAD` cannot find is sent again, once
//!   per upload. The location has no query and no
//!   trailing `/`; the key is appended to its path.
//!
//! Every request opens a fresh TLS connection (Signal roots only, via
//! [`roots_for_host`]) with `Connection: close`, after its host was checked
//! against the form's host; the handshake completes before the request is
//! written and the body is streamed in [`WRITE_PIECE`] pieces with
//! backpressure: after each piece the upload waits (in [`DRAIN_STEP_MS`]
//! sleeps) until at most [`BUFFER_HIGH`] bytes are left in the transport's
//! send buffer ([`Transport::buffered`], a WebSocket's `bufferedAmount`),
//! and the answer is awaited (its idle timeout started) only once the
//! buffer is empty. A buffer that does not shrink for [`IDLE_TIMEOUT_MS`]
//! fails the request. While it waits the upload also reads: an answer
//! that comes before the body is out (an early 413 or refusal) ends the
//! writing and is handled at once (413: too large; another refusal:
//! fatal; a 2xx for a body not all out is never completion: the offset
//! is asked at once, without a back-off, and the request counts as a
//! failure only if that shows no progress), and a transport that closes
//! with nothing received fails the request at once
//! ([`Transport::is_open`]; a browser keeps `bufferedAmount` after a
//! close). So at most [`BUFFER_HIGH`] and a piece are ever queued (never
//! the blob), and the idle timeout measures the CDN, not
//! the link. A failed request's transport is dropped (closed) before the
//! back-off; what it still had queued (at most that bound) may yet drain
//! into its dead connection. `cancel` is polled before every connection,
//! every piece and every drain step: once it returns true no further byte
//! is written. At most [`MAX_ATTEMPTS`] requests in a row may
//! fail (connection loss, 429, 5xx, no progress); the run resets whenever
//! the server-confirmed offset advances. Back-off between failures is
//! slept in short steps that poll `cancel`. An upload makes at most
//! [`MAX_REQUESTS`] requests in all, and is bounded by
//! [`upload_deadline_ms`].
//!
//! Errors are fixed strings (never a key, header, URL, status line or
//! body); a 413 anywhere is [`ERR_TOO_LARGE`] ([`is_too_large`]), a cancel
//! [`ERR_CANCELLED`] ([`is_cancelled`]). The upload never touches stored
//! state, so callers run it outside every lock.

use crate::CoreError;
use crate::attachment::MAX_UPLOAD_CIPHERTEXT_BYTES;
use crate::cdn::{ARCHIVE_MIN_BYTES_PER_S, CDN_HOSTS, valid_cdn_key};
use crate::chat::{Clock, Transport};
use crate::client::{TransportFactory, USER_AGENT};
use crate::net::http::{Request, Response, ResponseParser};
use crate::net::oneshot::{FEED_CHUNK, Hooks, Labels, flush, handshake, read_response_from};
use crate::net::tls::{Roots, TlsStream, roots_for_host};
use crate::send::Requester;
use futures::FutureExt;
use serde::Deserialize;
use std::cell::Cell;
use zeroize::{Zeroize, Zeroizing};

/// Consecutive failed requests allowed (Desktop retries cdn2 10 times).
pub(crate) const MAX_ATTEMPTS: u32 = 10;
/// Longest wait for the next bytes from the tunnel.
pub(crate) const IDLE_TIMEOUT_MS: u64 = 30_000;
/// Fixed part of [`upload_deadline_ms`].
pub(crate) const UPLOAD_BASE_MS: u64 = 10 * 60_000;
/// Error text of a 413 (or a blob over [`MAX_UPLOAD_CIPHERTEXT_BYTES`]).
pub(crate) const ERR_TOO_LARGE: &str = "upload: attachment is too large";
/// Error text of a cancelled upload.
pub(crate) const ERR_CANCELLED: &str = "upload: cancelled";

/// Bytes per cdn2 `PUT` (a multiple of 256 KiB, as GCS requires for every
/// chunk but the last).
pub(crate) const CDN2_CHUNK: usize = 8 * 1024 * 1024;
/// Body bytes written (and `cancel` polled) per step.
const WRITE_PIECE: usize = 64 * 1024;
/// Most bytes left in the transport's send buffer ([`Transport::buffered`])
/// before the next piece is written.
const BUFFER_HIGH: usize = 512 * 1024;
/// Poll step while waiting for the send buffer to drain.
const DRAIN_STEP_MS: u64 = 10;
/// Cap of the form's JSON.
const FORM_BODY_LIMIT: usize = 64 * 1024;
/// Body cap of every CDN answer (they are read, then discarded).
const ANSWER_BODY_LIMIT: u64 = 64 * 1024;
/// Form header limits.
const MAX_FORM_HEADERS: usize = 16;
const MAX_HEADER_NAME: usize = 64;
const MAX_HEADER_VALUE: usize = 8 * 1024;
/// Back-off is slept in steps of at most this, polling `cancel` between.
const BACKOFF_STEP_MS: u64 = 250;
/// Requests allowed per upload, however much progress each makes.
pub(crate) const MAX_REQUESTS: u32 = 50;
/// Longest back-off between attempts.
const MAX_BACKOFF_MS: u64 = 16_000;
/// Headers this module sets itself, or that change framing: never taken
/// from a form.
const RESERVED_HEADERS: [&str; 17] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "content-range",
    "content-type",
    "range",
    "upload-offset",
    "upload-length",
    "tus-resumable",
    "user-agent",
    "proxy-authorization",
    "proxy-connection",
];
/// Labels of the shared response reader (never shown: every failure in
/// here is mapped to a fixed text).
const LABELS: Labels = Labels {
    prefix: "upload",
    idle: "no data from the CDN (idle timeout)",
    deadline: "upload timed out",
};

const CDN2_HOST: &str = CDN_HOSTS[1];
const CDN3_HOST: &str = CDN_HOSTS[2];

fn net(msg: &'static str) -> CoreError {
    CoreError::Network(msg.into())
}

fn bad_form(msg: &'static str) -> CoreError {
    CoreError::Protocol(format!("upload form: {msg}"))
}

pub(crate) fn too_large() -> CoreError {
    CoreError::Network(ERR_TOO_LARGE.into())
}

/// The cancelled-upload failure ([`ERR_CANCELLED`]).
pub(crate) fn cancelled() -> CoreError {
    CoreError::Network(ERR_CANCELLED.into())
}

/// Whether `e` is the "too large" failure (a 413, or over the send cap).
pub(crate) fn is_too_large(e: &CoreError) -> bool {
    matches!(e, CoreError::Network(m) if m == ERR_TOO_LARGE)
}

/// Whether `e` is a cancelled upload.
pub(crate) fn is_cancelled(e: &CoreError) -> bool {
    matches!(e, CoreError::Network(m) if m == ERR_CANCELLED)
}

/// Deadline (ms from the start) of an upload of `len` bytes:
/// [`UPLOAD_BASE_MS`] plus `len` at 256 kbit/s. The idle timeout still
/// applies to every wait.
pub(crate) fn upload_deadline_ms(len: u64) -> u64 {
    UPLOAD_BASE_MS.saturating_add(len.saturating_mul(1000) / ARCHIVE_MIN_BYTES_PER_S)
}

/// An upload slot (fact sheet §2.7.2). `Debug` shows only `cdn`; the key,
/// the headers (a bearer token on cdn3) and the signed location are wiped
/// on drop.
pub(crate) struct UploadForm {
    pub(crate) cdn: u32,
    pub(crate) key: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) location: String,
}

impl std::fmt::Debug for UploadForm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UploadForm")
            .field("cdn", &self.cdn)
            .field("key", &"<redacted>")
            .field("headers", &"<redacted>")
            .field("location", &"<redacted>")
            .finish()
    }
}

impl Drop for UploadForm {
    fn drop(&mut self) {
        self.key.zeroize();
        for (n, v) in &mut self.headers {
            n.zeroize();
            v.zeroize();
        }
        self.location.zeroize();
    }
}

/// The form's JSON (§2.7.2). serde's derive refuses duplicate and missing
/// fields; `headers` refuses duplicate names (any case).
#[derive(Deserialize)]
struct RawForm {
    cdn: u32,
    key: String,
    headers: FormHeaders,
    #[serde(rename = "signedUploadLocation")]
    location: String,
}

impl Drop for RawForm {
    fn drop(&mut self) {
        self.key.zeroize();
        self.location.zeroize();
    }
}

struct FormHeaders(Vec<(String, String)>);

impl Drop for FormHeaders {
    fn drop(&mut self) {
        for (n, v) in &mut self.0 {
            n.zeroize();
            v.zeroize();
        }
    }
}

impl<'de> Deserialize<'de> for FormHeaders {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = FormHeaders;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an object of strings")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<FormHeaders, A::Error> {
                let mut out = FormHeaders(Vec::new());
                while let Some((n, v)) = map.next_entry::<String, String>()? {
                    if out.0.len() >= MAX_FORM_HEADERS {
                        return Err(serde::de::Error::custom("too many headers"));
                    }
                    if out.0.iter().any(|(m, _)| m.eq_ignore_ascii_case(&n)) {
                        return Err(serde::de::Error::custom("duplicate header"));
                    }
                    out.0.push((n, v));
                }
                Ok(out)
            }
        }
        d.deserialize_map(V)
    }
}

/// The CDN host of an upload on `cdn`.
fn host_of(cdn: u32) -> Result<&'static str, CoreError> {
    match cdn {
        2 => Ok(CDN2_HOST),
        3 => Ok(CDN3_HOST),
        _ => Err(bad_form("unknown cdn")),
    }
}

/// Where one request goes: a host from [`CDN_HOSTS`] and the path (with
/// query) sent on the request line. No `Debug`: the path is a credential.
#[derive(Clone, PartialEq, Eq)]
struct Target {
    host: &'static str,
    path: String,
}

impl Drop for Target {
    fn drop(&mut self) {
        self.path.zeroize();
    }
}

/// A path for the request line: starts with `/`, printable ASCII without
/// space, `#` or `\`.
fn valid_path(p: &str) -> bool {
    p.starts_with('/')
        && p.bytes()
            .all(|b| (0x21..0x7f).contains(&b) && b != b'#' && b != b'\\')
}

/// Parses an absolute `https://` URL whose host must be exactly `host`
/// (port 443 or none, no userinfo, no fragment). `None` otherwise.
fn parse_url(url: &str, host: &'static str) -> Option<Target> {
    let rest = url.strip_prefix("https://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    if authority.contains('@') {
        return None;
    }
    let name = match authority.split_once(':') {
        Some((name, "443")) => name,
        Some(_) => return None,
        None => authority,
    };
    if name != host {
        return None;
    }
    // The path is a credential (signed URL): temporaries are wiped.
    let mut path = Zeroizing::new(match path.chars().next() {
        None => "/".to_string(),
        Some('?') => format!("/{path}"),
        _ => path.to_string(),
    });
    valid_path(&path).then(|| Target {
        host,
        path: std::mem::take(&mut *path),
    })
}

/// Resolves a `Location` against the request target (RFC 3986 §5.2 for
/// the forms a server sends: absolute URL, network-path and absolute-path
/// references; relative-path and query-only references are refused) and
/// holds the result to `host`.
fn resolve_location(loc: &str, base: &Target) -> Option<Target> {
    if loc.starts_with("//") {
        return parse_url(&Zeroizing::new(format!("https:{loc}")), base.host);
    }
    if loc.starts_with('/') {
        return valid_path(loc).then(|| Target {
            host: base.host,
            path: loc.to_string(),
        });
    }
    // An absolute URL: only https passes `parse_url`.
    let scheme_end = loc.find(':')?;
    let scheme = &loc[..scheme_end];
    let is_scheme = scheme
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    if !is_scheme {
        return None;
    }
    parse_url(loc, base.host)
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Checks a form (from [`request_form`] or built by a caller) and returns
/// the upload's host and its first request target.
fn check_form(form: &UploadForm) -> Result<Target, CoreError> {
    let host = host_of(form.cdn)?;
    if !valid_cdn_key(&form.key) {
        return Err(bad_form("malformed key"));
    }
    let target = parse_url(&form.location, host).ok_or_else(|| bad_form("location refused"))?;
    // The TUS resume URL is `<location>/<key>` (§2.7.5): a query or a
    // trailing `/` would make it something else.
    if form.cdn == 3 && (target.path.contains('?') || target.path.ends_with('/')) {
        return Err(bad_form("location refused"));
    }
    if form.headers.len() > MAX_FORM_HEADERS {
        return Err(bad_form("too many headers"));
    }
    let mut has_host = false;
    for (i, (n, v)) in form.headers.iter().enumerate() {
        if n.len() > MAX_HEADER_NAME || !is_token(n) {
            return Err(bad_form("invalid header"));
        }
        if v.len() > MAX_HEADER_VALUE
            || v.trim() != v
            || !v.bytes().all(|b| (0x20..0x7f).contains(&b))
        {
            return Err(bad_form("invalid header"));
        }
        let lower = n.to_ascii_lowercase();
        if RESERVED_HEADERS.contains(&lower.as_str()) {
            return Err(bad_form("reserved header"));
        }
        if form.headers[..i]
            .iter()
            .any(|(m, _)| m.eq_ignore_ascii_case(n))
        {
            return Err(bad_form("duplicate header"));
        }
        if lower == "host" {
            if v != host {
                return Err(bad_form("host header refused"));
            }
            has_host = true;
        }
    }
    // The cdn2 `host` header is signed (§2.7.2): without it the upload
    // cannot verify, with another value it would name a foreign origin.
    if form.cdn == 2 && !has_host {
        return Err(bad_form("missing host header"));
    }
    Ok(target)
}

/// Asks the server for an upload slot for a blob of `upload_length` bytes
/// over the authenticated chat socket (§2.7.1) and validates it (see the
/// module docs). Zero or over [`MAX_UPLOAD_CIPHERTEXT_BYTES`] fails before
/// any request (the latter as [`ERR_TOO_LARGE`]); 413 is [`ERR_TOO_LARGE`].
pub(crate) async fn request_form(
    chat: &(impl Requester + ?Sized),
    upload_length: u64,
) -> Result<UploadForm, CoreError> {
    if upload_length == 0 {
        return Err(bad_form("empty upload"));
    }
    if upload_length > MAX_UPLOAD_CIPHERTEXT_BYTES {
        return Err(too_large());
    }
    let path = format!("/v4/attachments/form/upload?uploadLength={upload_length}");
    let resp = chat.request("GET", &path, vec![], None).await?;
    let body = Zeroizing::new(resp.body);
    match resp.status {
        200 => {}
        413 => return Err(too_large()),
        429 => return Err(net("upload: rate limited")),
        _ => return Err(net("upload: upload form refused")),
    }
    if body.len() > FORM_BODY_LIMIT {
        return Err(bad_form("malformed"));
    }
    // serde_json's error text can quote the input: never passed on.
    let mut raw: RawForm = serde_json::from_slice(&body).map_err(|_| bad_form("malformed"))?;
    let form = UploadForm {
        cdn: raw.cdn,
        key: std::mem::take(&mut raw.key),
        headers: std::mem::take(&mut raw.headers.0),
        location: std::mem::take(&mut raw.location),
    };
    check_form(&form)?;
    Ok(form)
}

/// Uploads `ciphertext` (the whole blob) to the slot `form` describes (see
/// the module docs). `progress(n)` reports blob bytes that left the
/// transport's send buffer (written and drained to the network, that is
/// to the relay; not yet confirmed by the CDN), strictly increasing; it
/// reaches the blob length only once the CDN confirmed the upload. Bytes
/// resent after a failure are not counted twice. `cancel` is polled
/// before every write and while the send buffer drains.
pub(crate) async fn upload<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    form: &UploadForm,
    ciphertext: &[u8],
    progress: &dyn Fn(u64),
    cancel: &dyn Fn() -> bool,
) -> Result<(), CoreError> {
    upload_timed(
        factory, clock, form, ciphertext, progress, cancel, None, CDN2_CHUNK,
    )
    .await
}

/// Like [`upload`] with test roots and cdn2 chunk size.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upload_with_roots<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    form: &UploadForm,
    ciphertext: &[u8],
    progress: &dyn Fn(u64),
    cancel: &dyn Fn() -> bool,
    roots: Roots,
    cdn2_chunk: usize,
) -> Result<(), CoreError> {
    upload_timed(
        factory,
        clock,
        form,
        ciphertext,
        progress,
        cancel,
        Some(roots),
        cdn2_chunk,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn upload_timed<F: TransportFactory, C: Clock>(
    factory: &F,
    clock: &C,
    form: &UploadForm,
    ciphertext: &[u8],
    progress: &dyn Fn(u64),
    cancel: &dyn Fn() -> bool,
    roots: Option<Roots>,
    cdn2_chunk: usize,
) -> Result<(), CoreError> {
    let start = check_form(form)?;
    if ciphertext.is_empty() {
        return Err(bad_form("empty upload"));
    }
    if ciphertext.len() as u64 > MAX_UPLOAD_CIPHERTEXT_BYTES {
        return Err(too_large());
    }
    let up = Uploader {
        factory,
        clock,
        roots,
        host: start.host,
        total: ciphertext.len() as u64,
        progress,
        reported: Cell::new(0),
        cancel,
        failures: Cell::new(0),
        confirmed: Cell::new(0),
        requests: Cell::new(0),
    };
    let work = async {
        if form.cdn == 2 {
            up.cdn2(form, &start, ciphertext, cdn2_chunk).await
        } else {
            up.cdn3(form, &start, ciphertext).await
        }
    }
    .fuse();
    let deadline = clock
        .sleep_ms(upload_deadline_ms(ciphertext.len() as u64))
        .fuse();
    futures::pin_mut!(work, deadline);
    let r = futures::select_biased! {
        r = work => r,
        _ = deadline => Err(Fail::Fatal("upload: upload timed out")),
    };
    match r {
        Ok(()) => {
            up.report_done();
            Ok(())
        }
        Err(Fail::Cancelled) => Err(net(ERR_CANCELLED)),
        Err(Fail::TooLarge) => Err(too_large()),
        Err(Fail::Retry | Fail::Unverified) => Err(net("upload: upload failed")),
        Err(Fail::Fatal(m)) => Err(net(m)),
    }
}

/// Why one request did not give a usable answer.
enum Fail {
    /// Connection lost, idle timeout, TLS failure (other than a refused
    /// certificate, which is fatal), 429 or 5xx: may be retried (each
    /// counts against [`MAX_ATTEMPTS`]).
    Retry,
    /// A 2xx that came before the whole body was out: maybe complete,
    /// maybe not, and no proof that the upload resource exists (a cdn3
    /// creation answered this way is not confirmed). The caller asks where
    /// the server stands at once (no back-off) and counts a failure only
    /// if that shows no progress.
    Unverified,
    Cancelled,
    TooLarge,
    Fatal(&'static str),
}

struct Uploader<'a, F, C> {
    factory: &'a F,
    clock: &'a C,
    /// Test roots; `None` = [`roots_for_host`].
    roots: Option<Roots>,
    /// The form's host: every request must go there.
    host: &'static str,
    total: u64,
    progress: &'a dyn Fn(u64),
    reported: Cell<u64>,
    cancel: &'a dyn Fn() -> bool,
    /// Failed requests since the server-confirmed offset last advanced.
    failures: Cell<u32>,
    /// Highest offset the server confirmed.
    confirmed: Cell<u64>,
    /// Requests made (see [`MAX_REQUESTS`]).
    requests: Cell<u32>,
}

/// A response status that may be retried.
fn retryable(status: u16) -> bool {
    status == 429 || (500..600).contains(&status)
}

/// The value of the only `name` header, `None` if absent; more than one is
/// an error.
fn single<'r>(resp: &'r Response, name: &'r str) -> Result<Option<&'r str>, Fail> {
    let mut it = resp.headers_named(name);
    let first = it.next();
    if it.next().is_some() {
        return Err(Fail::Fatal("upload: malformed CDN answer"));
    }
    Ok(first)
}

/// A decimal without sign or leading `+` (at most 19 digits).
fn parse_u64(s: &str) -> Option<u64> {
    (!s.is_empty() && s.len() <= 19 && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

impl<F: TransportFactory, C: Clock> Uploader<'_, F, C> {
    fn cancelled(&self) -> Result<(), Fail> {
        if (self.cancel)() {
            Err(Fail::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Reports `n` blob bytes drained, held below the total until the CDN
    /// confirms.
    fn report(&self, n: u64) {
        let n = n.min(self.total - 1);
        if n > self.reported.get() {
            self.reported.set(n);
            (self.progress)(n);
        }
    }

    fn report_done(&self) {
        if self.total > self.reported.get() {
            self.reported.set(self.total);
            (self.progress)(self.total);
        }
    }

    /// The server confirmed `offset` bytes: progress resets the run of
    /// consecutive failures.
    fn confirm(&self, offset: u64) {
        if offset > self.confirmed.get() {
            self.confirmed.set(offset);
            self.failures.set(0);
        }
    }

    /// Counts a failed request; fails the upload after [`MAX_ATTEMPTS`]
    /// consecutive failures, else waits a back-off (in steps of
    /// [`BACKOFF_STEP_MS`], polling `cancel`).
    async fn failed(&self) -> Result<(), Fail> {
        let n = self.failures.get() + 1;
        self.failures.set(n);
        if n >= MAX_ATTEMPTS {
            return Err(Fail::Retry);
        }
        let mut left = (1000u64 << (n - 1).min(4)).min(MAX_BACKOFF_MS);
        while left > 0 {
            self.cancelled()?;
            let step = left.min(BACKOFF_STEP_MS);
            self.clock.sleep_ms(step).await;
            left -= step;
        }
        self.cancelled()
    }

    /// One request on a fresh connection: `method` to `target` with
    /// `headers` (Host, User-Agent, Content-Length and Connection are
    /// added) and `body` (blob bytes from `offset`, for progress). A HEAD
    /// answer has no body.
    async fn exchange(
        &self,
        target: &Target,
        method: &str,
        headers: &[(&str, &str)],
        body: &[u8],
        offset: u64,
    ) -> Result<Response, Fail> {
        self.cancelled()?;
        let n = self.requests.get();
        if n >= MAX_REQUESTS {
            return Err(Fail::Fatal("upload: upload failed"));
        }
        self.requests.set(n + 1);
        // Re-checked for every request, whatever produced the target.
        if target.host != self.host {
            return Err(Fail::Fatal("upload: refusing a host outside the form"));
        }
        let roots = match &self.roots {
            Some(r) => r.clone(),
            None => roots_for_host(target.host)
                .ok_or(Fail::Fatal("upload: refusing a host outside the form"))?,
        };
        let head_request = method == "HEAD";
        let length = body.len().to_string();
        let mut all: Vec<(String, String)> = Vec::with_capacity(headers.len() + 4);
        all.push(("Host".into(), target.host.into()));
        all.push(("User-Agent".into(), USER_AGENT.into()));
        for (n, v) in headers {
            // The form's `host` equals the target host (checked): sent once.
            if !n.eq_ignore_ascii_case("host") {
                all.push(((*n).into(), (*v).into()));
            }
        }
        if !head_request {
            all.push(("Content-Length".into(), length));
        }
        all.push(("Connection".into(), "close".into()));
        let request = Request {
            method: method.into(),
            path: target.path.clone(),
            headers: all,
            body: Vec::new(),
        };
        let encoded = request.encode();
        // The head carries credentials (signed URL, bearer token).
        let Request {
            mut path,
            mut headers,
            ..
        } = request;
        path.zeroize();
        for (n, v) in &mut headers {
            n.zeroize();
            v.zeroize();
        }
        let head = Zeroizing::new(encoded.map_err(|_| Fail::Fatal("upload: invalid request"))?);

        let mut tls = TlsStream::new(target.host, roots)
            .map_err(|_| Fail::Fatal("upload: TLS setup failed"))?;
        let transport = self
            .factory
            .open(target.host)
            .await
            .map_err(|_| Fail::Retry)?;
        handshake(&mut tls, &transport, self.clock, IDLE_TIMEOUT_MS, &LABELS)
            .await
            .map_err(|_| {
                // A certificate that does not verify will not verify on
                // the next attempt either.
                if tls.certificate_rejected() {
                    Fail::Fatal("upload: CDN certificate refused")
                } else {
                    Fail::Retry
                }
            })?;
        self.cancelled()?;
        tls.write_app(&head).map_err(|_| Fail::Retry)?;
        flush(&mut tls, &transport).await.map_err(|_| Fail::Retry)?;
        let mut sent = 0u64;
        // An answer that comes while the body is written (an early 413 or
        // refusal, or a 308) ends the writing: it is read at once.
        let mut early = None;
        for piece in body.chunks(WRITE_PIECE) {
            self.cancelled()?;
            tls.write_app(piece).map_err(|_| Fail::Retry)?;
            flush(&mut tls, &transport).await.map_err(|_| Fail::Retry)?;
            sent += piece.len() as u64;
            early = self
                .drain(&mut tls, &transport, BUFFER_HIGH as u64, offset + sent)
                .await?;
            if early.is_some() {
                break;
            }
        }
        // The answer's idle timer starts only once the whole request is
        // out: until then the wait is the link's, bounded by the drain.
        if early.is_none() {
            early = self.drain(&mut tls, &transport, 0, offset + sent).await?;
        }
        // Whether the answer came before the whole body was out (not all
        // written, or some still in the send buffer). A request without a
        // body is not affected (a stale buffered count must not restart a
        // cdn2 session).
        let cut_short = early.is_some()
            && !body.is_empty()
            && (sent < body.len() as u64 || transport.buffered() > 0);
        let mut parser = if head_request {
            ResponseParser::for_head()
        } else {
            ResponseParser::with_body_limits(ANSWER_BODY_LIMIT, ANSWER_BODY_LIMIT)
        };
        let resp = read_response_from(
            &mut tls,
            &transport,
            self.clock,
            &mut parser,
            IDLE_TIMEOUT_MS,
            &LABELS,
            Hooks::default(),
            early,
        )
        .await
        .map_err(|_| Fail::Retry)?;
        if !(self.cancel)() {
            // Best effort: the answer is complete.
            tls.send_close_notify();
            let _ = flush(&mut tls, &transport).await;
        }
        if resp.status == 413 {
            return Err(Fail::TooLarge);
        }
        if cut_short && (200..300).contains(&resp.status) {
            // A success for a body that was not all out is never taken
            // as completion: the caller asks where the server stands
            // (cdn2 offset query, cdn3 HEAD) and resumes from there.
            return Err(Fail::Unverified);
        }
        Ok(resp)
    }

    /// Waits until at most `limit` bytes are left in `transport`'s send
    /// buffer ([`Transport::buffered`]), polling every [`DRAIN_STEP_MS`],
    /// and reports `end` (the blob offset written up to) minus what is
    /// still buffered as sent. A browser updates `bufferedAmount` only
    /// between event-loop tasks, so the buffer can only shrink while this
    /// sleeps: the writes above never run ahead by more than `limit` and
    /// a piece, and every wait lets the worker handle a cancel.
    ///
    /// While it waits it also listens: bytes from the server are fed to
    /// `tls`; response plaintext (an answer before the body is out) ends
    /// the wait and is returned (`Some`), to be read as the answer (TLS
    /// records without plaintext, such as session tickets, do not). A
    /// closed transport ([`Transport::is_open`],
    /// or the end of its stream) with nothing received fails the request
    /// at once (a browser keeps `bufferedAmount` after a close, so the
    /// buffer alone would only look stalled). `cancel` is polled each
    /// step; a buffer that does not shrink for [`IDLE_TIMEOUT_MS`] (by the
    /// local clock) fails the request (retried like a lost connection).
    async fn drain<T: Transport>(
        &self,
        tls: &mut TlsStream,
        transport: &T,
        limit: u64,
        end: u64,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Fail> {
        let mut left = transport.buffered();
        // When the buffer last shrank, on the uploader's local clock (a
        // clamped timer may sleep far longer than a step).
        let mut moved_at = self.clock.now_ms();
        loop {
            // Anything already received comes first.
            while let Some(r) = transport.recv().now_or_never() {
                if let Some(plain) = Self::answer(tls, r)? {
                    return Ok(Some(plain));
                }
            }
            if !transport.is_open() {
                return Err(Fail::Retry);
            }
            self.report(end.saturating_sub(left));
            if left <= limit {
                return Ok(None);
            }
            self.cancelled()?;
            if self.clock.now_ms().saturating_sub(moved_at) >= IDLE_TIMEOUT_MS {
                return Err(Fail::Retry);
            }
            {
                let recv = transport.recv().fuse();
                let step = self.clock.sleep_ms(DRAIN_STEP_MS).fuse();
                futures::pin_mut!(recv, step);
                let got = futures::select_biased! {
                    r = recv => Some(r),
                    _ = step => None,
                };
                if let Some(r) = got
                    && let Some(plain) = Self::answer(tls, r)?
                {
                    return Ok(Some(plain));
                }
            }
            let now = transport.buffered();
            if now < left {
                moved_at = self.clock.now_ms();
            }
            left = now;
        }
    }

    /// What [`Self::drain`] makes of bytes received while writing: the
    /// response plaintext they carry (an early answer), none (TLS records
    /// only), or (stream ended, receive or TLS failed, the server closed
    /// TLS without an answer) a lost connection.
    fn answer(
        tls: &mut TlsStream,
        r: Result<Option<Vec<u8>>, CoreError>,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, Fail> {
        let Ok(Some(data)) = r else {
            return Err(Fail::Retry);
        };
        // Decrypted pieces are joined into one buffer of the exact size:
        // no growing buffer leaves unwiped copies behind.
        let mut pieces: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for chunk in data.chunks(FEED_CHUNK) {
            tls.feed_network(chunk).map_err(|_| Fail::Retry)?;
            let piece = Zeroizing::new(tls.read_app().map_err(|_| Fail::Retry)?);
            if !piece.is_empty() {
                pieces.push(piece);
            }
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(pieces.iter().map(|p| p.len()).sum()));
        for p in &pieces {
            plain.extend_from_slice(p);
        }
        if !plain.is_empty() {
            Ok(Some(plain))
        } else if tls.is_closed() {
            Err(Fail::Retry)
        } else {
            Ok(None)
        }
    }

    // ------------------------------------------------------------ cdn2

    async fn cdn2(
        &self,
        form: &UploadForm,
        start: &Target,
        ct: &[u8],
        chunk: usize,
    ) -> Result<(), Fail> {
        let form_headers: Vec<(&str, &str)> = form
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        let session = loop {
            match self.exchange(start, "POST", &form_headers, &[], 0).await {
                Ok(mut resp) if (200..300).contains(&resp.status) => {
                    let session =
                        single(&resp, "location")?.and_then(|loc| resolve_location(loc, start));
                    // The session URL is a credential.
                    for (_, v) in &mut resp.headers {
                        v.zeroize();
                    }
                    break session.ok_or(Fail::Fatal("upload: session URL refused"))?;
                }
                Ok(resp) if retryable(resp.status) => {}
                Ok(_) => return Err(Fail::Fatal("upload: upload refused")),
                Err(Fail::Retry) => {}
                Err(e) => return Err(e),
            }
            self.failed().await?;
        };

        let total = self.total;
        let range_query = format!("bytes */{total}");
        let mut offset: u64 = 0;
        let mut query = false;
        // After an unverified 2xx: the offset its PUT started at.
        let mut verify_from: Option<u64> = None;
        loop {
            if query {
                let unverified = verify_from.take();
                let r = self
                    .exchange(&session, "PUT", &[("Content-Range", &range_query)], &[], 0)
                    .await;
                match r {
                    Ok(resp) => match resp.status {
                        200 | 201 => return Ok(()),
                        308 => {
                            offset = persisted(&resp, total)?;
                            self.confirm(offset);
                            query = offset == total;
                            // An unverified 2xx without progress is a
                            // failure after all.
                            let no_progress = unverified.is_some_and(|p| offset <= p);
                            if query || no_progress {
                                // Everything persisted, not yet final, or
                                // nothing gained: ask again after a back-off.
                                self.failed().await?;
                            }
                            continue;
                        }
                        404 | 410 => return Err(Fail::Fatal("upload: upload session expired")),
                        s if retryable(s) => {}
                        _ => return Err(Fail::Fatal("upload: upload refused")),
                    },
                    Err(Fail::Retry) => {}
                    Err(e) => return Err(e),
                }
                self.failed().await?;
                continue;
            }
            let end = offset.saturating_add(chunk as u64).min(total);
            // `offset < end <= total <= MAX_UPLOAD_CIPHERTEXT_BYTES`.
            let body = &ct[offset as usize..end as usize];
            let range = format!("bytes {offset}-{}/{total}", end - 1);
            let r = self
                .exchange(&session, "PUT", &[("Content-Range", &range)], body, offset)
                .await;
            match r {
                Ok(resp) => match resp.status {
                    200 | 201 if end == total => return Ok(()),
                    308 => {
                        let next = persisted(&resp, total)?;
                        if next > end {
                            return Err(Fail::Fatal("upload: malformed CDN answer"));
                        }
                        let stalled = next <= offset;
                        offset = next;
                        self.confirm(offset);
                        query = offset == total;
                        if stalled || query {
                            self.failed().await?;
                        }
                        continue;
                    }
                    404 | 410 => return Err(Fail::Fatal("upload: upload session expired")),
                    s if retryable(s) => {}
                    _ => return Err(Fail::Fatal("upload: upload refused")),
                },
                Err(Fail::Unverified) => {
                    // Verified at once, no failure counted yet.
                    query = true;
                    verify_from = Some(offset);
                    continue;
                }
                Err(Fail::Retry) => {}
                Err(e) => return Err(e),
            }
            query = true;
            self.failed().await?;
        }
    }

    // ------------------------------------------------------------ cdn3

    async fn cdn3(&self, form: &UploadForm, create: &Target, ct: &[u8]) -> Result<(), Fail> {
        let total = self.total;
        let total_s = total.to_string();
        let mut base: Vec<(&str, &str)> = form
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        base.push(("Tus-Resumable", "1.0.0"));
        let mut create_headers = base.clone();
        create_headers.push(("Upload-Length", &total_s));
        create_headers.push(("Content-Type", "application/offset+octet-stream"));
        // `create.path` has no query and no trailing `/` (check_form),
        // the key is `[A-Za-z0-9_-]+`.
        let resume = Target {
            host: create.host,
            path: format!("{}/{}", create.path, form.key),
        };

        // Whether the server confirmed the upload resource exists: a
        // creation's 2xx answer to the whole body, or a HEAD's 2xx (never
        // an unverified 2xx).
        let mut confirmed = false;
        // A creation is sent again at most once per upload.
        let mut recreated = false;
        let mut need_create = true;
        // After an unverified 2xx: the offset its request started at.
        let mut verify_from: Option<u64> = None;
        loop {
            if need_create {
                match self.exchange(create, "POST", &create_headers, ct, 0).await {
                    Ok(resp) if (200..300).contains(&resp.status) => {
                        confirmed = true;
                        need_create = false;
                        match upload_offset(&resp, total)? {
                            None => return Ok(()),
                            Some(o) if o == total => return Ok(()),
                            Some(o) => self.confirm(o),
                        }
                        continue;
                    }
                    Ok(resp) if retryable(resp.status) => {}
                    Ok(_) => return Err(Fail::Fatal("upload: upload refused")),
                    Err(Fail::Unverified) => {
                        // A 2xx before the body was out confirms nothing:
                        // ask HEAD at once (a 404 then still allows the
                        // one re-creation).
                        need_create = false;
                        verify_from = Some(0);
                        continue;
                    }
                    Err(Fail::Retry) => {}
                    Err(e) => return Err(e),
                }
                need_create = false;
                self.failed().await?;
                continue;
            }
            // Where does the server stand?
            let unverified = verify_from.take();
            let offset = match self.exchange(&resume, "HEAD", &base, &[], 0).await {
                Ok(resp) if (200..300).contains(&resp.status) => {
                    confirmed = true;
                    let o = upload_offset(&resp, total)?
                        .ok_or(Fail::Fatal("upload: malformed CDN answer"))?;
                    self.confirm(o);
                    if o < total && unverified.is_some_and(|p| o <= p) {
                        // An unverified 2xx without progress is a failure
                        // after all.
                        self.failed().await?;
                    }
                    o
                }
                Ok(resp) if matches!(resp.status, 404 | 410) => {
                    if confirmed {
                        return Err(Fail::Fatal("upload: upload session expired"));
                    }
                    if recreated {
                        return Err(Fail::Retry);
                    }
                    // The creation never arrived: send it again (once; a
                    // failure like any other).
                    recreated = true;
                    need_create = true;
                    self.failed().await?;
                    continue;
                }
                Ok(resp) if retryable(resp.status) => {
                    self.failed().await?;
                    continue;
                }
                Ok(_) => return Err(Fail::Fatal("upload: upload refused")),
                Err(Fail::Retry) => {
                    self.failed().await?;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if offset == total {
                return Ok(());
            }
            let offset_s = offset.to_string();
            let mut patch = base.clone();
            patch.push(("Upload-Offset", &offset_s));
            patch.push(("Content-Type", "application/offset+octet-stream"));
            let body = &ct[offset as usize..];
            match self.exchange(&resume, "PATCH", &patch, body, offset).await {
                // Complete only with `Upload-Offset` = the total; without
                // it (or short) the next HEAD says where the server stands.
                Ok(resp) if (200..300).contains(&resp.status) => match upload_offset(&resp, total)?
                {
                    Some(o) if o == total => return Ok(()),
                    Some(o) => self.confirm(o),
                    None => {}
                },
                Ok(resp) if matches!(resp.status, 404 | 410) => {
                    return Err(Fail::Fatal("upload: upload session expired"));
                }
                // 409: the offset moved; ask again.
                Ok(resp) if resp.status == 409 || retryable(resp.status) => {}
                Ok(_) => return Err(Fail::Fatal("upload: upload refused")),
                Err(Fail::Unverified) => {
                    verify_from = Some(offset);
                    continue;
                }
                Err(Fail::Retry) => {}
                Err(e) => return Err(e),
            }
            self.failed().await?;
        }
    }
}

/// The next byte to send after a cdn2 `308`: `N + 1` from `Range:
/// bytes=0-N` (inclusive, §2.7.4), 0 without `Range`. At most `total`.
fn persisted(resp: &Response, total: u64) -> Result<u64, Fail> {
    let bad = Fail::Fatal("upload: malformed CDN answer");
    let Some(range) = single(resp, "range")? else {
        return Ok(0);
    };
    let n = range
        .strip_prefix("bytes=0-")
        .and_then(parse_u64)
        .ok_or(bad)?;
    match n.checked_add(1) {
        Some(next) if next <= total => Ok(next),
        _ => Err(Fail::Fatal("upload: malformed CDN answer")),
    }
}

/// A TUS `Upload-Offset` (at most `total`), `None` if absent.
fn upload_offset(resp: &Response, total: u64) -> Result<Option<u64>, Fail> {
    match single(resp, "upload-offset")? {
        None => Ok(None),
        Some(v) => match parse_u64(v) {
            Some(n) if n <= total => Ok(Some(n)),
            _ => Err(Fail::Fatal("upload: malformed CDN answer")),
        },
    }
}

#[cfg(test)]
pub(crate) mod tests;
