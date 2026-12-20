// SPDX-License-Identifier: AGPL-3.0-only

//! [`request_form`] against a canned chat answer, and [`upload`] against
//! fake cdn2 (GCS resumable) and cdn3 (TUS) servers behind real TLS that can
//! cut the connection in the middle of a body.

use super::*;
use crate::attachment::{decrypt_attachment, encrypt_attachment};
use crate::chat::{Clock, Response as ChatResponse, Transport};
use crate::model::Integrity;
use crate::send::Requester;
use crate::testutil::{FakeServer, Pipe, Pki, header, make_pki, pipe};
use async_trait::async_trait;
use futures::executor::{LocalPool, LocalSpawner};
use futures::task::LocalSpawnExt;
use rand::RngCore;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::task::Poll;

// ---------------------------------------------------------------- form

pub(crate) const KEY: &str = "abcDEF123_-xyz789AB0";

struct FakeChat {
    status: u16,
    body: Vec<u8>,
    paths: RefCell<Vec<String>>,
}

#[async_trait(?Send)]
impl Requester for FakeChat {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<ChatResponse, CoreError> {
        assert_eq!(verb, "GET");
        assert!(headers.is_empty());
        assert!(body.is_none());
        self.paths.borrow_mut().push(path.to_owned());
        Ok(ChatResponse {
            status: self.status,
            headers: vec![],
            body: self.body.clone(),
        })
    }
}

fn chat(status: u16, body: &str) -> FakeChat {
    FakeChat {
        status,
        body: body.as_bytes().to_vec(),
        paths: RefCell::default(),
    }
}

pub(crate) fn cdn2_json() -> String {
    format!(
        r#"{{"cdn":2,"key":"{KEY}","headers":{{"host":"cdn2.signal.org","x-goog-content-length-range":"1,1072","x-goog-resumable":"start"}},"signedUploadLocation":"https://cdn2.signal.org/attachments/{KEY}?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=ab12"}}"#
    )
}

pub(crate) fn cdn3_json() -> String {
    format!(
        r#"{{"cdn":3,"key":"{KEY}","headers":{{"Authorization":"Bearer eyJ.token.sig","Upload-Metadata":"filename YWJj"}},"signedUploadLocation":"https://cdn3.signal.org/attachments"}}"#
    )
}

fn form_of(c: &FakeChat) -> Result<UploadForm, CoreError> {
    futures::executor::block_on(request_form(c, 1072))
}

#[test]
fn form_parses_and_validates() {
    let c = chat(200, &cdn2_json());
    let f = form_of(&c).unwrap();
    assert_eq!(
        *c.paths.borrow(),
        ["/v4/attachments/form/upload?uploadLength=1072"]
    );
    assert_eq!(f.cdn, 2);
    assert_eq!(f.key, KEY);
    assert!(
        f.location
            .starts_with("https://cdn2.signal.org/attachments/")
    );
    assert_eq!(f.headers.len(), 3);
    assert!(
        f.headers
            .contains(&("x-goog-resumable".to_string(), "start".to_string()))
    );

    let f = form_of(&chat(200, &cdn3_json())).unwrap();
    assert_eq!(f.cdn, 3);
    assert_eq!(f.location, "https://cdn3.signal.org/attachments");
    // Explicit port 443 is the same origin.
    let j = cdn3_json().replace("cdn3.signal.org/", "cdn3.signal.org:443/");
    assert!(form_of(&chat(200, &j)).is_ok());
}

fn assert_rejected(json: &str, what: &str) {
    match form_of(&chat(200, json)) {
        Err(CoreError::Protocol(m)) => {
            assert!(!m.contains(KEY) && !m.contains("signal.org"), "{what}: {m}")
        }
        other => panic!("{what}: {other:?}"),
    }
}

#[test]
fn form_rejections() {
    let j2 = cdn2_json();
    let j3 = cdn3_json();
    assert_rejected(&j2.replace(r#""cdn":2"#, r#""cdn":0"#), "cdn 0");
    assert_rejected(&j2.replace(r#""cdn":2"#, r#""cdn":1"#), "cdn 1");
    assert_rejected(
        &j2.replace(r#""cdn":2"#, r#""cdn":3"#),
        "cdn 3 on cdn2 host",
    );
    assert_rejected(&j2.replace(r#""cdn":2"#, r#""cdn":"2""#), "cdn as string");
    assert_rejected(&j2.replace("https://cdn2", "http://cdn2"), "http");
    assert_rejected(&j3.replace("https://cdn3", "HTTPS://cdn3"), "scheme case");
    assert_rejected(
        &j3.replace("cdn3.signal.org", "storage.googleapis.com"),
        "foreign host",
    );
    assert_rejected(
        &j3.replace("cdn3.signal.org", "cdn3.signal.org.evil.example"),
        "suffix host",
    );
    assert_rejected(&j3.replace("https://cdn3", "https://user@cdn3"), "userinfo");
    assert_rejected(
        &j3.replace("cdn3.signal.org/", "cdn3.signal.org:8443/"),
        "port",
    );
    assert_rejected(&j3.replace("/attachments", "/a#frag"), "fragment");
    assert_rejected(&j3.replace(KEY, "bad/key"), "bad key");
    assert_rejected(&j3.replace(KEY, ""), "empty key");
    assert_rejected(
        &j3.replace(
            r#","signedUploadLocation":"https://cdn3.signal.org/attachments""#,
            "",
        ),
        "missing location",
    );
    assert_rejected(
        &j3.replace(&format!(r#""key":"{KEY}","#), ""),
        "missing key",
    );
    assert_rejected(
        &j2.replace(r#""host":"cdn2.signal.org","#, ""),
        "cdn2 without host header",
    );
    assert_rejected(
        &j2.replace(r#""host":"cdn2.signal.org""#, r#""host":"evil.example""#),
        "cdn2 foreign host header",
    );
    assert_rejected(
        &j3.replace(r#""Authorization""#, r#""Content-Length""#),
        "framing header in form",
    );
    assert_rejected(
        &j3.replace(r#""Upload-Metadata""#, r#""authorization""#),
        "duplicate header",
    );
    assert_rejected(
        &j3.replace("filename YWJj", "a\\r\\nX-Injected: 1"),
        "CRLF in header value",
    );
    assert_rejected("not json", "garbage");
    assert_rejected(&format!("{j3}x"), "trailing bytes");
}

#[test]
fn form_status_errors() {
    let e = form_of(&chat(413, "")).unwrap_err();
    assert!(is_too_large(&e), "{e:?}");
    let e = form_of(&chat(429, "")).unwrap_err();
    assert!(matches!(e, CoreError::Network(_)) && !is_too_large(&e));
    let e = form_of(&chat(500, &cdn2_json())).unwrap_err();
    assert!(matches!(e, CoreError::Network(_)));
    // Over the send cap or zero: refused before any request.
    let c = chat(200, &cdn2_json());
    let e =
        futures::executor::block_on(request_form(&c, MAX_UPLOAD_CIPHERTEXT_BYTES + 1)).unwrap_err();
    assert!(is_too_large(&e));
    assert!(futures::executor::block_on(request_form(&c, 0)).is_err());
    assert!(c.paths.borrow().is_empty());
}

#[test]
fn form_debug_is_redacted() {
    let f = form_of(&chat(200, &cdn3_json())).unwrap();
    let d = format!("{f:?}");
    assert!(!d.contains(KEY), "{d}");
    assert!(!d.contains("Bearer") && !d.contains("signal.org"), "{d}");
    assert!(d.contains("cdn: 3"), "{d}");
}

// ------------------------------------------------------- fake servers

/// Sleeps shorter than the idle timeout end after one yield to the
/// executor (other tasks, such as a fake server, run meanwhile), moving
/// the clock by at least the time asked (the second field: a minimum, as
/// a clamped browser timer); longer ones (idle timeout, overall
/// deadline) never end. The third field is the modelled send buffer of
/// a [`Link`] once the request head was written: an idle-length wait
/// (the uploader awaiting an answer) that starts with any of it still
/// queued fails the test at once (it would otherwise hang: nothing
/// drains while the clock stands, and the server answers only after the
/// body). Handshake flights are not counted (they go out at once). The
/// fourth field: the server has started its answer on the open
/// connection; the check is then off (an answer may come in pieces while
/// the rest of the body is still queued).
#[derive(Clone, Default)]
pub(crate) struct AutoClock(Rc<Cell<u64>>, Rc<Cell<u64>>, Rc<Cell<u64>>, Rc<Cell<bool>>);

#[async_trait(?Send)]
impl Clock for AutoClock {
    fn now_ms(&self) -> u64 {
        self.0.get()
    }
    async fn sleep_ms(&self, ms: u64) {
        if ms < IDLE_TIMEOUT_MS {
            self.0.set(self.0.get() + ms.max(self.1.get()));
            let mut yielded = false;
            futures::future::poll_fn(|cx| {
                if yielded {
                    Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            return;
        }
        let queued = self.2.get();
        assert!(
            queued == 0 || self.3.get(),
            "an answer was awaited with {queued} bytes still queued"
        );
        futures::future::poll_fn(|_| Poll::<()>::Pending).await
    }
}

/// A transport that counts writes made after `cancelled` was set, and
/// with a [`Link`] models a browser WebSocket's send buffer.
pub(crate) struct Counting {
    inner: Pipe,
    cancelled: Rc<Cell<bool>>,
    late_writes: Rc<Cell<usize>>,
    link: Option<Rc<Link>>,
    /// Bytes accepted by `send` that have not drained into `inner` yet.
    queue: RefCell<Vec<u8>>,
    /// Simulated time (ms) up to which `queue` has drained.
    drained_at: Cell<u64>,
    /// The server side is gone: nothing drains any more (as a browser,
    /// the buffered amount is not reset) and `send` fails.
    closed: Cell<bool>,
    /// Lengths of the first three sends: ClientHello, the client's
    /// Finished, the request head. Later sends are body.
    head_sends: RefCell<Vec<u64>>,
    /// Bytes this connection drained to the server.
    drained_conn: Cell<u64>,
}

/// A flight this small is sent at once when the uploader waits for bytes
/// (handshake messages; the simulated link only moves while it sleeps).
const SMALL_FLIGHT: usize = 16 * 1024;

/// A slow link behind a send buffer (a WebSocket's `bufferedAmount`):
/// bytes `send` accepts reach the server only as simulated time passes,
/// at `rate` bytes per ms. Time is the [`AutoClock`]'s, which moves only
/// while the uploader sleeps. Records what the tests assert.
#[derive(Default)]
pub(crate) struct Link {
    clock: Rc<Cell<u64>>,
    /// The server started its answer on the open connection.
    answered: Rc<Cell<bool>>,
    /// Bytes `buffered()` reports on top of the real queue (a stale
    /// `bufferedAmount`: the browser may report it after the answer).
    lag: Cell<u64>,
    /// The open connection's queued bytes once its request head was
    /// written (0 before), as the clock sees them.
    queued: Rc<Cell<u64>>,
    rate: u64,
    /// Bytes that reached the server, over every connection.
    pub(crate) drained: Cell<u64>,
    /// Largest send buffer seen right after a `send`.
    pub(crate) max_buffered: Cell<u64>,
    /// Body bytes (after the request head) the open connection drained.
    pub(crate) body_drained: Cell<u64>,
    /// Progress reports above the server-confirmed offset plus the body
    /// bytes the open connection drained: (reported, bound).
    pub(crate) early_progress: RefCell<Vec<(u64, u64)>>,
    /// Transports open now, and the most open at once.
    alive: Cell<usize>,
    pub(crate) max_alive: Cell<usize>,
}

impl Link {
    pub(crate) fn new(clock: &AutoClock, rate: u64) -> Rc<Self> {
        Rc::new(Self {
            clock: clock.0.clone(),
            queued: clock.2.clone(),
            answered: clock.3.clone(),
            rate,
            ..Self::default()
        })
    }
}

impl Counting {
    fn new(inner: Pipe, f: &Factory) -> Self {
        if let Some(l) = &f.link {
            l.alive.set(l.alive.get() + 1);
            l.max_alive.set(l.max_alive.get().max(l.alive.get()));
            // A new connection: its server has not answered yet.
            l.answered.set(false);
        }
        Self {
            inner,
            cancelled: f.cancelled.clone(),
            late_writes: f.late_writes.clone(),
            drained_at: Cell::new(f.link.as_ref().map_or(0, |l| l.clock.get())),
            link: f.link.clone(),
            queue: RefCell::default(),
            closed: Cell::new(false),
            head_sends: RefCell::default(),
            drained_conn: Cell::new(0),
        }
    }

    /// What is queued, once the request head is among it.
    fn queued_after_head(&self) -> u64 {
        if self.head_sends.borrow().len() < 3 {
            0
        } else {
            self.queue.borrow().len() as u64
        }
    }

    /// Moves what the link carried since the last call to the server.
    fn drain(&self, all: bool) {
        let Some(l) = &self.link else { return };
        let now = l.clock.get();
        let budget = (now - self.drained_at.get()).saturating_mul(l.rate);
        self.drained_at.set(now);
        if self.closed.get() {
            return;
        }
        let q = self.queue.borrow();
        let n = if all {
            q.len()
        } else {
            (budget.min(q.len() as u64)) as usize
        };
        if n == 0 {
            return;
        }
        let out: Vec<u8> = q[..n].to_vec();
        drop(q);
        if self
            .inner
            .send(&out)
            .now_or_never()
            .is_none_or(|r| r.is_err())
        {
            // The server dropped the connection: the rest stays queued.
            self.closed.set(true);
            return;
        }
        self.queue.borrow_mut().drain(..n);
        l.queued.set(self.queued_after_head());
        l.drained.set(l.drained.get() + n as u64);
        let conn = self.drained_conn.get() + n as u64;
        self.drained_conn.set(conn);
        let heads = self.head_sends.borrow();
        if heads.len() == 3 {
            l.body_drained.set(conn.saturating_sub(heads.iter().sum()));
        }
    }
}

impl Drop for Counting {
    fn drop(&mut self) {
        if let Some(l) = &self.link {
            l.alive.set(l.alive.get() - 1);
            l.queued.set(0);
        }
    }
}

#[async_trait(?Send)]
impl Transport for Counting {
    async fn send(&self, data: &[u8]) -> Result<(), CoreError> {
        if self.cancelled.get() {
            self.late_writes.set(self.late_writes.get() + 1);
        }
        let Some(l) = &self.link else {
            return self.inner.send(data).await;
        };
        self.drain(false);
        if self.closed.get() {
            return Err(CoreError::Network("closed".into()));
        }
        {
            let mut h = self.head_sends.borrow_mut();
            if h.len() < 3 {
                h.push(data.len() as u64);
                if h.len() == 3 {
                    l.body_drained.set(0);
                }
            }
        }
        self.queue.borrow_mut().extend_from_slice(data);
        let b = self.queue.borrow().len() as u64;
        l.queued.set(self.queued_after_head());
        l.max_buffered.set(l.max_buffered.get().max(b));
        Ok(())
    }
    async fn recv(&self) -> Result<Option<Vec<u8>>, CoreError> {
        if self.link.is_some() {
            self.drain(false);
            // Handshake flights only: once the request head was written,
            // what is queued drains at the link's pace.
            if self.head_sends.borrow().len() < 3 && self.queue.borrow().len() <= SMALL_FLIGHT {
                self.drain(true);
            }
        }
        let r = self.inner.recv().await;
        if matches!(r, Ok(None)) {
            self.closed.set(true);
        }
        r
    }
    fn buffered(&self) -> u64 {
        self.drain(false);
        let lag = self.link.as_ref().map_or(0, |l| l.lag.get());
        self.queue.borrow().len() as u64 + lag
    }
    fn is_open(&self) -> bool {
        self.drain(false);
        !self.closed.get()
    }
}

/// A cut: when an upload body reaches absolute offset `at`, the server
/// stops reading, keeps the first `persist` bytes and drops the connection.
#[derive(Clone, Copy)]
pub(crate) struct Cut {
    at: usize,
    persist: usize,
}

#[derive(Default)]
pub(crate) struct Cdn {
    /// Set when the server starts writing its answer on a connection
    /// (shared with the [`Link`] and its clock; cleared per connection).
    pub(crate) answered: Rc<Cell<bool>>,
    pub(crate) total: usize,
    /// Persisted bytes.
    pub(crate) stored: Vec<u8>,
    pub(crate) complete: bool,
    /// cdn3: the upload resource exists.
    pub(crate) created: bool,
    /// cdn2: `Location` of the session.
    pub(crate) location: String,
    pub(crate) cuts: Vec<Cut>,
    /// Every request head, in order.
    pub(crate) log: Vec<String>,
    /// Status answered to the next PUT/PATCH with a body instead of
    /// handling it.
    pub(crate) fail_next_body: Option<u16>,
    /// cdn3: a creation that is cut, or answered early
    /// ([`Self::early_ok_at`]), leaves no upload resource behind.
    pub(crate) uncreate_on_cut: bool,
    /// cdn3: this many PATCHes keep only half their body yet answer 204
    /// without `Upload-Offset`.
    pub(crate) patch_no_offset: usize,
    /// A body request (cdn2 PUT, cdn3 creation) that covers this absolute
    /// offset is answered 2xx (cdn3: without `Upload-Offset`) once the
    /// bytes before it arrived, keeping only those, before the rest of
    /// the body; then the connection is dropped. Once.
    pub(crate) early_ok_at: Option<usize>,
    /// The next this many body requests (cdn2 PUT, cdn3 creation or
    /// PATCH) are answered 503 right after their head.
    pub(crate) fail_bodies: usize,
    /// Every body request is answered 2xx (no offset) after half its
    /// body, and nothing of it is kept: an early "success" without
    /// progress.
    pub(crate) early_ok_nothing: bool,
    /// Every body request is answered 2xx (no offset) after half its
    /// body, keeping only this many bytes of it (0: off): an early
    /// "success" with tiny progress.
    pub(crate) early_ok_tiny: usize,
    /// cdn3: the next creation is answered 413 early, in two TLS chunks
    /// with the uploader waiting for the second.
    pub(crate) split_413: bool,
    /// cdn3: status answered to the next creation right after its head,
    /// without reading the body (then the connection is dropped).
    pub(crate) fail_next_create: Option<u16>,
    /// Protocol violations seen (asserted empty by the tests).
    pub(crate) violations: Vec<String>,
}

impl Cdn {
    fn new(total: usize) -> Self {
        Self {
            total,
            location: "https://cdn2.signal.org/upload/session?upload_id=sess1".into(),
            ..Self::default()
        }
    }
}

pub(crate) struct Factory {
    spawner: LocalSpawner,
    pki: Pki,
    cdn: Rc<RefCell<Cdn>>,
    opened: RefCell<Vec<String>>,
    cancelled: Rc<Cell<bool>>,
    late_writes: Rc<Cell<usize>>,
    /// A modelled send buffer for every transport (none: sends go out at
    /// once).
    link: Option<Rc<Link>>,
}

#[async_trait(?Send)]
impl TransportFactory for Factory {
    type Transport = Counting;
    async fn open(&self, host: &str) -> Result<Counting, CoreError> {
        self.opened.borrow_mut().push(host.to_string());
        let (c, s) = pipe();
        let pki = self.pki.clone();
        let cdn = self.cdn.clone();
        self.spawner
            .spawn_local(async move { serve(pki, s, cdn).await })
            .unwrap();
        Ok(Counting::new(c, self))
    }
}

/// A fake cdn2/cdn3 (both hosts, real TLS under a test CA) for upload
/// tests elsewhere: the factory, its CDN state (`total` must be set to the
/// blob length before an upload) and the roots to verify it with.
pub(crate) fn fake_cdn(spawner: LocalSpawner, host: &str) -> (Factory, Rc<RefCell<Cdn>>, Roots) {
    let pki = make_pki(host);
    let cdn = Rc::new(RefCell::new(Cdn::new(0)));
    let roots = Roots::Custom(vec![pki.ca_der.clone()]);
    let factory = Factory {
        spawner,
        pki,
        cdn: cdn.clone(),
        opened: RefCell::default(),
        cancelled: Rc::default(),
        late_writes: Rc::default(),
        link: None,
    };
    (factory, cdn, roots)
}

impl Factory {
    /// Hosts of every transport opened.
    pub(crate) fn opened(&self) -> Vec<String> {
        self.opened.borrow().clone()
    }
}

fn respond(s: &mut FakeServer, cdn: &Rc<RefCell<Cdn>>, status: u16, headers: &[(&str, String)]) {
    cdn.borrow().answered.set(true);
    let mut r = format!("HTTP/1.1 {status} X\r\n");
    for (n, v) in headers {
        r.push_str(&format!("{n}: {v}\r\n"));
    }
    if !headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("content-length"))
    {
        r.push_str("Content-Length: 0\r\n");
    }
    r.push_str("\r\n");
    s.write_plain(r.as_bytes());
}

/// Read a body of `len` bytes that starts at absolute offset `start` into
/// `cdn.stored`, honouring cuts. False when the connection was cut.
async fn read_body(s: &mut FakeServer, cdn: &Rc<RefCell<Cdn>>, start: usize, len: usize) -> bool {
    let cut = {
        let c = cdn.borrow();
        c.cuts
            .iter()
            .position(|k| k.at > start && k.at < start + len)
    };
    if let Some(i) = cut {
        let k = cdn.borrow_mut().cuts.remove(i);
        let Some(part) = s.read_exact(k.at - start).await else {
            return false;
        };
        let mut c = cdn.borrow_mut();
        c.stored.extend_from_slice(&part);
        c.stored.truncate(k.persist);
        return false;
    }
    let Some(body) = s.read_exact(len).await else {
        return false;
    };
    cdn.borrow_mut().stored.extend_from_slice(&body);
    true
}

/// [`Cdn::early_ok_at`] for a body of `len` bytes at `start`: true when
/// it answered (`status`, no other header) and the request is over.
async fn early_ok(
    s: &mut FakeServer,
    cdn: &Rc<RefCell<Cdn>>,
    start: usize,
    len: usize,
    status: u16,
) -> bool {
    if cdn.borrow().fail_bodies > 0 {
        cdn.borrow_mut().fail_bodies -= 1;
        respond(s, cdn, 503, &[]);
        return true;
    }
    if cdn.borrow().early_ok_nothing {
        if s.read_exact(len / 2).await.is_some() {
            respond(s, cdn, status, &[]);
        }
        return true;
    }
    let tiny = cdn.borrow().early_ok_tiny;
    if tiny > 0 {
        if let Some(part) = s.read_exact(len / 2).await {
            cdn.borrow_mut()
                .stored
                .extend_from_slice(&part[..tiny.min(part.len())]);
            respond(s, cdn, status, &[]);
        }
        return true;
    }
    let at = match cdn.borrow().early_ok_at {
        Some(at) if at > start && at < start + len => at,
        _ => return false,
    };
    cdn.borrow_mut().early_ok_at = None;
    if let Some(part) = s.read_exact(at - start).await {
        cdn.borrow_mut().stored.extend_from_slice(&part);
        respond(s, cdn, status, &[]);
    }
    true
}

fn content_length(head: &str) -> usize {
    header(head, "content-length").map_or(0, |v| v.parse().unwrap())
}

async fn serve(pki: Pki, io: Pipe, cdn: Rc<RefCell<Cdn>>) {
    let mut s = FakeServer::new(&pki, io);
    let Some(head) = s.try_read_http_head().await else {
        return;
    };
    cdn.borrow_mut().log.push(head.clone());
    let line = head.lines().next().unwrap().to_string();
    let mut parts = line.split(' ');
    let method = parts.next().unwrap().to_string();
    let path = parts.next().unwrap().to_string();
    let host = header(&head, "host").unwrap_or_default();
    let violation = |m: String| cdn.borrow_mut().violations.push(m);
    if header(&head, "connection").as_deref() != Some("close") {
        violation(format!("no Connection: close on {line}"));
    }
    let total = cdn.borrow().total;
    if host == "cdn2.signal.org" {
        match method.as_str() {
            "POST" => {
                if path
                    != format!(
                        "/attachments/{KEY}?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=ab12"
                    )
                    || header(&head, "x-goog-resumable").as_deref() != Some("start")
                    || header(&head, "x-goog-content-length-range").is_none()
                    || content_length(&head) != 0
                {
                    violation(format!("bad start {head}"));
                }
                let loc = cdn.borrow().location.clone();
                respond(&mut s, &cdn, 201, &[("Location", loc)]);
            }
            "PUT" => {
                if path != "/upload/session?upload_id=sess1" {
                    violation(format!("PUT to {path}"));
                }
                if header(&head, "x-goog-resumable").is_some() {
                    violation("form header on PUT".into());
                }
                let range = header(&head, "content-range").unwrap();
                let persisted = |c: &Cdn| -> Vec<(&str, String)> {
                    if c.stored.is_empty() {
                        vec![]
                    } else {
                        vec![("Range", format!("bytes=0-{}", c.stored.len() - 1))]
                    }
                };
                if range == format!("bytes */{total}") {
                    if content_length(&head) != 0 {
                        violation("query with body".into());
                    }
                    let c = cdn.borrow();
                    if c.complete {
                        drop(c);
                        respond(&mut s, &cdn, 200, &[]);
                    } else {
                        let h = persisted(&c);
                        drop(c);
                        respond(&mut s, &cdn, 308, &h);
                    }
                    return;
                }
                let spec = range.strip_prefix("bytes ").unwrap();
                let (se, t) = spec.split_once('/').unwrap();
                let (a, b) = se.split_once('-').unwrap();
                let (a, b): (usize, usize) = (a.parse().unwrap(), b.parse().unwrap());
                assert_eq!(t.parse::<usize>().unwrap(), total);
                let len = content_length(&head);
                if b + 1 - a != len {
                    violation(format!("range {range} vs length {len}"));
                }
                if a != cdn.borrow().stored.len() {
                    violation(format!(
                        "PUT at {a}, persisted {}",
                        cdn.borrow().stored.len()
                    ));
                }
                let next = cdn.borrow_mut().fail_next_body.take();
                if let Some(st) = next {
                    respond(&mut s, &cdn, st, &[]);
                    return;
                }
                if early_ok(&mut s, &cdn, a, len, 200).await {
                    return;
                }
                if !read_body(&mut s, &cdn, a, len).await {
                    return; // cut: `s` drops
                }
                let mut c = cdn.borrow_mut();
                if c.stored.len() == total {
                    c.complete = true;
                    drop(c);
                    respond(&mut s, &cdn, 200, &[]);
                } else {
                    let h = persisted(&c);
                    drop(c);
                    respond(&mut s, &cdn, 308, &h);
                }
            }
            _ => violation(format!("method {method}")),
        }
        return;
    }
    // cdn3 (TUS)
    assert_eq!(host, "cdn3.signal.org");
    if header(&head, "tus-resumable").as_deref() != Some("1.0.0")
        || header(&head, "authorization").as_deref() != Some("Bearer eyJ.token.sig")
    {
        violation(format!("missing TUS/form headers: {head}"));
    }
    let resume = format!("/attachments/{KEY}");
    match (method.as_str(), path.as_str()) {
        ("POST", "/attachments") => {
            if header(&head, "upload-length") != Some(total.to_string())
                || header(&head, "upload-metadata").as_deref() != Some("filename YWJj")
                || header(&head, "content-type").as_deref()
                    != Some("application/offset+octet-stream")
            {
                violation(format!("bad creation {head}"));
            }
            if std::mem::take(&mut cdn.borrow_mut().split_413) {
                cdn.borrow().answered.set(true);
                s.write_plain(b"HTTP/1.1 413 X\r\n");
                // Let the uploader take the first piece and wait.
                for _ in 0..50 {
                    let mut yielded = false;
                    futures::future::poll_fn(|cx| {
                        if yielded {
                            Poll::Ready(())
                        } else {
                            yielded = true;
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        }
                    })
                    .await;
                }
                s.write_plain(b"Content-Length: 0\r\n\r\n");
                return;
            }
            let next = cdn.borrow_mut().fail_next_create.take();
            if let Some(st) = next {
                respond(&mut s, &cdn, st, &[]);
                return;
            }
            {
                let mut c = cdn.borrow_mut();
                c.created = true;
                c.stored.clear();
            }
            let len = content_length(&head);
            if early_ok(&mut s, &cdn, 0, len, 201).await {
                let mut c = cdn.borrow_mut();
                if c.uncreate_on_cut {
                    c.created = false;
                    c.stored.clear();
                }
                return;
            }
            if !read_body(&mut s, &cdn, 0, len).await {
                let mut c = cdn.borrow_mut();
                if c.uncreate_on_cut {
                    c.created = false;
                    c.stored.clear();
                }
                return;
            }
            let n = cdn.borrow().stored.len();
            cdn.borrow_mut().complete = n == total;
            respond(&mut s, &cdn, 201, &[("Upload-Offset", n.to_string())]);
        }
        ("HEAD", p) if p == resume => {
            let c = cdn.borrow();
            if !c.created {
                drop(c);
                respond(&mut s, &cdn, 404, &[]);
                return;
            }
            let n = c.stored.len();
            drop(c);
            // A length for the body a HEAD answer never sends.
            respond(
                &mut s,
                &cdn,
                200,
                &[
                    ("Upload-Offset", n.to_string()),
                    ("Upload-Length", total.to_string()),
                    ("Content-Length", "4096".into()),
                ],
            );
        }
        ("PATCH", p) if p == resume => {
            if header(&head, "upload-length").is_some()
                || header(&head, "content-type").as_deref()
                    != Some("application/offset+octet-stream")
            {
                violation(format!("bad PATCH {head}"));
            }
            let off: usize = header(&head, "upload-offset").unwrap().parse().unwrap();
            if off != cdn.borrow().stored.len() {
                respond(&mut s, &cdn, 409, &[]);
                return;
            }
            let next = cdn.borrow_mut().fail_next_body.take();
            if let Some(st) = next {
                respond(&mut s, &cdn, st, &[]);
                return;
            }
            let len = content_length(&head);
            if early_ok(&mut s, &cdn, off, len, 204).await {
                return;
            }
            if !read_body(&mut s, &cdn, off, len).await {
                return;
            }
            if cdn.borrow().patch_no_offset > 0 {
                let mut c = cdn.borrow_mut();
                c.patch_no_offset -= 1;
                c.stored.truncate(off + len / 2);
                drop(c);
                respond(&mut s, &cdn, 204, &[]);
                return;
            }
            let n = cdn.borrow().stored.len();
            cdn.borrow_mut().complete = n == total;
            respond(&mut s, &cdn, 204, &[("Upload-Offset", n.to_string())]);
        }
        _ => violation(format!("unexpected {line}")),
    }
}

// ----------------------------------------------------------- harness

struct Run {
    result: Result<(), CoreError>,
    cdn: Rc<RefCell<Cdn>>,
    opened: Vec<String>,
    progress: Vec<u64>,
    late_writes: usize,
    /// Total back-off slept.
    slept_ms: u64,
    /// The modelled link, if any.
    link: Option<Rc<Link>>,
}

fn form(cdn: u32) -> UploadForm {
    let json = if cdn == 2 { cdn2_json() } else { cdn3_json() };
    form_of(&chat(200, &json)).unwrap()
}

/// Encrypts a random plaintext of `n` bytes: (plaintext, key, blob).
fn blob(n: usize) -> (Vec<u8>, [u8; 64], crate::attachment::EncryptedAttachment) {
    let mut plain = vec![0u8; n];
    let mut key = [0u8; 64];
    let mut iv = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut plain);
    rand::thread_rng().fill_bytes(&mut key);
    rand::thread_rng().fill_bytes(&mut iv);
    let enc = encrypt_attachment(&plain, &key, iv).unwrap();
    (plain, key, enc)
}

/// Upload `ct` with `form`; `setup` adjusts the fake CDN; `cancel_at`:
/// cancel once progress reaches this many bytes.
fn run_upload(
    form: &UploadForm,
    ct: &[u8],
    chunk: usize,
    setup: impl FnOnce(&mut Cdn),
    cancel_at: Option<u64>,
) -> Run {
    run_upload_ex(form, ct, chunk, setup, cancel_at, false)
}

/// `cancel_on_sleep`: cancel as soon as the clock has moved (that is,
/// during the first back-off).
fn run_upload_ex(
    form: &UploadForm,
    ct: &[u8],
    chunk: usize,
    setup: impl FnOnce(&mut Cdn),
    cancel_at: Option<u64>,
    cancel_on_sleep: bool,
) -> Run {
    run_upload_on(
        form,
        ct,
        chunk,
        setup,
        cancel_at,
        cancel_on_sleep.then_some(1),
        None,
    )
}

/// The general harness: `cancel_after_ms`: cancel once the clock reached
/// this; `rate`: model a send buffer draining at this many bytes per ms
/// ([`Link`]); progress is checked against what drained.
fn run_upload_on(
    form: &UploadForm,
    ct: &[u8],
    chunk: usize,
    setup: impl FnOnce(&mut Cdn),
    cancel_at: Option<u64>,
    cancel_after_ms: Option<u64>,
    rate: Option<u64>,
) -> Run {
    run_upload_clamped(
        form,
        ct,
        chunk,
        setup,
        cancel_at,
        cancel_after_ms,
        rate,
        0,
        0,
    )
}

/// [`run_upload_on`] with a clock whose every sleep lasts at least
/// `min_sleep_ms` (a clamped browser timer).
#[allow(clippy::too_many_arguments)]
fn run_upload_clamped(
    form: &UploadForm,
    ct: &[u8],
    chunk: usize,
    setup: impl FnOnce(&mut Cdn),
    cancel_at: Option<u64>,
    cancel_after_ms: Option<u64>,
    rate: Option<u64>,
    min_sleep_ms: u64,
    lag: u64,
) -> Run {
    let host = if form.cdn == 2 {
        "cdn2.signal.org"
    } else {
        "cdn3.signal.org"
    };
    let pki = make_pki(host);
    let mut pool = LocalPool::new();
    let mut c = Cdn::new(ct.len());
    setup(&mut c);
    let cdn = Rc::new(RefCell::new(c));
    let clock = AutoClock::default();
    clock.1.set(min_sleep_ms);
    // The server's "answered" flag is the clock's.
    cdn.borrow_mut().answered = clock.3.clone();
    let link = rate.map(|r| Link::new(&clock, r));
    if let Some(l) = &link {
        l.lag.set(lag);
    }
    let factory = Factory {
        spawner: pool.spawner(),
        pki: pki.clone(),
        cdn: cdn.clone(),
        opened: RefCell::default(),
        cancelled: Rc::default(),
        late_writes: Rc::default(),
        link: link.clone(),
    };
    let progress = RefCell::new(Vec::new());
    let cancelled = factory.cancelled.clone();
    let on_progress = |n: u64| {
        progress.borrow_mut().push(n);
        if let Some(l) = &link {
            let bound = cdn.borrow().stored.len() as u64 + l.body_drained.get();
            if n > bound {
                l.early_progress.borrow_mut().push((n, bound));
            }
        }
        if cancel_at.is_some_and(|at| n >= at) {
            cancelled.set(true);
        }
    };
    let is_cancelled = || {
        if cancel_after_ms.is_some_and(|t| clock.now_ms() >= t) {
            factory.cancelled.set(true);
        }
        factory.cancelled.get()
    };
    let roots = Roots::Custom(vec![pki.ca_der.clone()]);
    let result = pool.run_until(upload_with_roots(
        &factory,
        &clock,
        form,
        ct,
        &on_progress,
        &is_cancelled,
        roots,
        chunk,
    ));
    // Let server tasks finish their bookkeeping.
    pool.run_until_stalled();
    let opened = factory.opened.borrow().clone();
    let late_writes = factory.late_writes.get();
    Run {
        result,
        cdn,
        opened,
        progress: progress.into_inner(),
        late_writes,
        slept_ms: clock.now_ms(),
        link,
    }
}

fn assert_clean(r: &Run) {
    let v = &r.cdn.borrow().violations;
    assert!(v.is_empty(), "{v:#?}");
}

fn assert_uploaded(
    r: &Run,
    plain: &[u8],
    key: &[u8; 64],
    enc: &crate::attachment::EncryptedAttachment,
) {
    assert!(r.result.is_ok(), "{:?}", r.result);
    assert_clean(r);
    let c = r.cdn.borrow();
    assert!(c.complete);
    assert!(c.stored == enc.ciphertext, "stored bytes differ");
    let out = decrypt_attachment(
        &c.stored,
        key,
        &Integrity::EncryptedDigest(enc.digest.to_vec()),
        plain.len() as u32,
    )
    .unwrap();
    assert!(&out[..] == plain);
}

const CHUNK: usize = 256 * 1024;

// ------------------------------------------------------------- cdn2

#[test]
fn cdn2_upload_happy() {
    let (plain, key, enc) = blob(700_000);
    let r = run_upload(&form(2), &enc.ciphertext, CHUNK, |_| {}, None);
    assert_uploaded(&r, &plain, &key, &enc);
    assert!(r.opened.iter().all(|h| h == "cdn2.signal.org"));
    let log = &r.cdn.borrow().log;
    // Start, then three chunks (256 KiB, 256 KiB, rest).
    assert_eq!(log.len(), 4, "{log:#?}");
    assert!(log[0].starts_with("POST /attachments/"));
    let total = enc.ciphertext.len();
    assert_eq!(
        header(&log[1], "content-range").unwrap(),
        format!("bytes 0-{}/{total}", CHUNK - 1)
    );
    assert_eq!(
        header(&log[3], "content-range").unwrap(),
        format!("bytes {}-{}/{total}", 2 * CHUNK, total - 1)
    );
    // The form's signed headers go on the start only.
    assert_eq!(
        header(&log[0], "x-goog-resumable").as_deref(),
        Some("start")
    );
    assert_eq!(header(&log[0], "host").as_deref(), Some("cdn2.signal.org"));
    assert_eq!(log[0].matches("ost: ").count(), 1, "one Host header");
    assert_eq!(*r.progress.last().unwrap(), total as u64);
}

#[test]
fn cdn2_resumes_after_drop() {
    let (plain, key, enc) = blob(900_000);
    // Cut in the middle of the second chunk; the server kept 300,000 bytes
    // (more than the first chunk, less than what was sent).
    let r = run_upload(
        &form(2),
        &enc.ciphertext,
        CHUNK,
        |c| {
            c.cuts.push(Cut {
                at: CHUNK + 100_000,
                persist: 300_000,
            })
        },
        None,
    );
    assert_uploaded(&r, &plain, &key, &enc);
    let log = &r.cdn.borrow().log;
    let total = enc.ciphertext.len();
    let query = log
        .iter()
        .position(|h| header(h, "content-range").as_deref() == Some(&format!("bytes */{total}")))
        .expect("offset query");
    // Continued at N + 1 = 300,000.
    assert!(
        header(&log[query + 1], "content-range")
            .unwrap()
            .starts_with("bytes 300000-"),
        "{}",
        log[query + 1]
    );
}

#[test]
fn cdn2_resumes_from_zero_without_range() {
    let (plain, key, enc) = blob(600_000);
    let r = run_upload(
        &form(2),
        &enc.ciphertext,
        CHUNK,
        |c| {
            c.cuts.push(Cut {
                at: 1000,
                persist: 0,
            })
        },
        None,
    );
    assert_uploaded(&r, &plain, &key, &enc);
}

#[test]
fn cdn2_session_gone_fails() {
    let (_, _, enc) = blob(600_000);
    let r = run_upload(
        &form(2),
        &enc.ciphertext,
        CHUNK,
        |c| c.fail_next_body = Some(404),
        None,
    );
    let e = r.result.unwrap_err();
    assert_eq!(
        e.to_string(),
        "network error: upload: upload session expired"
    );
    // No new session was started.
    assert_eq!(
        r.cdn
            .borrow()
            .log
            .iter()
            .filter(|h| h.starts_with("POST"))
            .count(),
        1
    );
}

#[test]
fn status_413_is_too_large() {
    let (_, _, enc) = blob(600_000);
    for cdn in [2, 3] {
        let f = form(cdn);
        let setup = |c: &mut Cdn| {
            c.fail_next_body = Some(413);
            if cdn == 3 {
                // Creation is cut, so the 413 comes on the PATCH.
                c.cuts.push(Cut {
                    at: 5000,
                    persist: 5000,
                });
            }
        };
        let r = run_upload(&f, &enc.ciphertext, CHUNK, setup, None);
        let e = r.result.unwrap_err();
        assert!(is_too_large(&e), "cdn{cdn}: {e:?}");
    }
}

#[test]
fn gives_up_after_max_attempts() {
    let (_, _, enc) = blob(600_000);
    // Every PUT is cut after 10 bytes and nothing is kept.
    let r = run_upload(
        &form(2),
        &enc.ciphertext,
        CHUNK,
        |c| {
            for _ in 0..20 {
                c.cuts.push(Cut { at: 10, persist: 0 });
            }
        },
        None,
    );
    let e = r.result.unwrap_err();
    assert_eq!(e.to_string(), "network error: upload: upload failed");
    let puts = r
        .cdn
        .borrow()
        .log
        .iter()
        .filter(|h| h.starts_with("PUT") && !h.contains(&format!("*/{}", enc.ciphertext.len())))
        .count();
    assert_eq!(puts as u32, MAX_ATTEMPTS);
}

#[test]
fn location_to_foreign_host_rejected() {
    let (_, _, enc) = blob(600_000);
    for loc in [
        "https://storage.googleapis.com/upload?upload_id=x",
        "http://cdn2.signal.org/upload/session?upload_id=sess1",
        "https://cdn2.signal.org:8443/upload/session?upload_id=sess1",
        "https://u:p@cdn2.signal.org/upload/session?upload_id=sess1",
        "//evil.example/upload",
        "ftp://cdn2.signal.org/x",
        "relative/path",
    ] {
        let r = run_upload(
            &form(2),
            &enc.ciphertext,
            CHUNK,
            |c| c.location = loc.into(),
            None,
        );
        let e = r.result.unwrap_err();
        assert_eq!(
            e.to_string(),
            "network error: upload: session URL refused",
            "{loc}"
        );
        // Only the start went out; no byte of the blob left.
        assert_eq!(r.opened, ["cdn2.signal.org"], "{loc}");
        assert_eq!(r.cdn.borrow().log.len(), 1, "{loc}");
        assert!(r.progress.is_empty(), "{loc}");
    }
    // Relative references on the same host are resolved and accepted.
    for loc in [
        "/upload/session?upload_id=sess1",
        "//cdn2.signal.org/upload/session?upload_id=sess1",
        "https://cdn2.signal.org:443/upload/session?upload_id=sess1",
    ] {
        let r = run_upload(
            &form(2),
            &enc.ciphertext,
            CHUNK,
            |c| c.location = loc.into(),
            None,
        );
        assert!(r.result.is_ok(), "{loc}: {:?}", r.result);
        assert_clean(&r);
    }
}

#[test]
fn foreign_form_rejected_before_connecting() {
    let (_, _, enc) = blob(1000);
    let mut f = form(3);
    f.location = "https://evil.example/attachments".into();
    let r = run_upload(&f, &enc.ciphertext, CHUNK, |_| {}, None);
    assert!(r.result.is_err());
    assert!(r.opened.is_empty());
    let mut f = form(2);
    f.headers.retain(|(n, _)| n != "host");
    f.headers.push(("host".into(), "evil.example".into()));
    let r = run_upload(&f, &enc.ciphertext, CHUNK, |_| {}, None);
    assert!(r.result.is_err());
    assert!(r.opened.is_empty());
    let mut f = form(2);
    f.cdn = 0;
    let r = run_upload(&f, &enc.ciphertext, CHUNK, |_| {}, None);
    assert!(r.result.is_err());
    assert!(r.opened.is_empty());
}

#[test]
fn cancel_stops_writes() {
    let (_, _, enc) = blob(900_000);
    for cdn in [2, 3] {
        let r = run_upload(&form(cdn), &enc.ciphertext, CHUNK, |_| {}, Some(100_000));
        let e = r.result.unwrap_err();
        assert!(is_cancelled(&e), "cdn{cdn}: {e:?}");
        assert_eq!(e.to_string(), "network error: upload: cancelled");
        assert_eq!(r.late_writes, 0, "cdn{cdn}: writes after cancel");
        let last = *r.progress.last().unwrap();
        assert!(last < 100_000 + 2 * WRITE_PIECE as u64, "cdn{cdn}: {last}");
        assert!(!r.cdn.borrow().complete);
    }
}

#[test]
fn cancel_before_start_opens_nothing() {
    let (_, _, enc) = blob(1000);
    let pki = make_pki("cdn2.signal.org");
    let pool = LocalPool::new();
    let factory = Factory {
        spawner: pool.spawner(),
        pki: pki.clone(),
        cdn: Rc::new(RefCell::new(Cdn::new(enc.ciphertext.len()))),
        opened: RefCell::default(),
        cancelled: Rc::default(),
        late_writes: Rc::default(),
        link: None,
    };
    let e = futures::executor::block_on(upload_with_roots(
        &factory,
        &AutoClock::default(),
        &form(2),
        &enc.ciphertext,
        &|_| {},
        &|| true,
        Roots::Custom(vec![pki.ca_der.clone()]),
        CHUNK,
    ))
    .unwrap_err();
    assert!(is_cancelled(&e));
    assert!(factory.opened.borrow().is_empty());
}

#[test]
fn progress_monotonic() {
    let (plain, key, enc) = blob(900_000);
    for cdn in [2, 3] {
        let r = run_upload(
            &form(cdn),
            &enc.ciphertext,
            CHUNK,
            |c| {
                c.cuts.push(Cut {
                    at: 600_000,
                    persist: 200_000,
                })
            },
            None,
        );
        assert_uploaded(&r, &plain, &key, &enc);
        assert!(r.progress.len() > 3, "cdn{cdn}");
        assert!(
            r.progress.windows(2).all(|w| w[0] < w[1]),
            "cdn{cdn}: not strictly increasing"
        );
        assert_eq!(*r.progress.last().unwrap(), enc.ciphertext.len() as u64);
    }
}

// ------------------------------------------------------------- cdn3

#[test]
fn cdn3_tus_happy() {
    let (plain, key, enc) = blob(700_000);
    let r = run_upload(&form(3), &enc.ciphertext, CHUNK, |_| {}, None);
    assert_uploaded(&r, &plain, &key, &enc);
    let log = &r.cdn.borrow().log;
    assert_eq!(log.len(), 1, "creation with upload: {log:#?}");
    assert!(log[0].starts_with("POST /attachments HTTP/1.1"));
    assert_eq!(r.opened, ["cdn3.signal.org"]);
}

#[test]
fn cdn3_resumes_after_drop() {
    let (plain, key, enc) = blob(900_000);
    let r = run_upload(
        &form(3),
        &enc.ciphertext,
        CHUNK,
        |c| {
            c.cuts.push(Cut {
                at: 500_000,
                persist: 499_000,
            })
        },
        None,
    );
    assert_uploaded(&r, &plain, &key, &enc);
    let log = &r.cdn.borrow().log;
    let kinds: Vec<&str> = log.iter().map(|h| h.split(' ').next().unwrap()).collect();
    assert_eq!(kinds, ["POST", "HEAD", "PATCH"]);
    assert_eq!(header(&log[2], "upload-offset").as_deref(), Some("499000"));
    assert_eq!(content_length(&log[2]), enc.ciphertext.len() - 499_000);
}

#[test]
fn cdn3_recreates_when_creation_never_arrived() {
    let (plain, key, enc) = blob(5000);
    let r = run_upload(
        &form(3),
        &enc.ciphertext,
        CHUNK,
        |c| {
            // The creation is cut and the server forgets it.
            c.cuts.push(Cut {
                at: 100,
                persist: 0,
            });
            c.uncreate_on_cut = true;
        },
        None,
    );
    // HEAD finds nothing, so the creation is sent again.
    assert_uploaded(&r, &plain, &key, &enc);
    let log = &r.cdn.borrow().log;
    let kinds: Vec<&str> = log.iter().map(|h| h.split(' ').next().unwrap()).collect();
    assert_eq!(kinds, ["POST", "HEAD", "POST"]);
}

// ------------------------------------------------------ fix round 1

fn kinds(r: &Run) -> Vec<String> {
    r.cdn
        .borrow()
        .log
        .iter()
        .map(|h| h.split(' ').next().unwrap().to_string())
        .collect()
}

#[test]
fn cdn3_recreates_at_most_once() {
    let (_, _, enc) = blob(5000);
    let r = run_upload(
        &form(3),
        &enc.ciphertext,
        CHUNK,
        |c| {
            for _ in 0..20 {
                c.cuts.push(Cut {
                    at: 100,
                    persist: 0,
                });
            }
            c.uncreate_on_cut = true;
        },
        None,
    );
    let e = r.result.as_ref().unwrap_err();
    assert_eq!(e.to_string(), "network error: upload: upload failed");
    assert_eq!(kinds(&r), ["POST", "HEAD", "POST", "HEAD"]);
    // Cut creation, the re-creation path, cut creation: three back-offs.
    assert_eq!(r.slept_ms, 1000 + 2000 + 4000);
}

#[test]
fn cancel_during_backoff_is_prompt() {
    let (_, _, enc) = blob(600_000);
    for cdn in [2, 3] {
        let r = run_upload_ex(
            &form(cdn),
            &enc.ciphertext,
            CHUNK,
            |c| {
                c.cuts.push(Cut {
                    at: 1000,
                    persist: 0,
                })
            },
            None,
            true,
        );
        let e = r.result.as_ref().unwrap_err();
        assert!(is_cancelled(e), "cdn{cdn}: {e:?}");
        assert!(
            r.slept_ms <= BACKOFF_STEP_MS,
            "cdn{cdn}: slept {}",
            r.slept_ms
        );
        let expected = if cdn == 2 { 2 } else { 1 };
        assert_eq!(r.opened.len(), expected, "cdn{cdn}: no further connection");
    }
}

#[test]
fn failure_budget_resets_on_progress() {
    let (plain, key, enc) = blob(900_000);
    // 15 drops, each after the server kept 20,000 more bytes: more than
    // MAX_ATTEMPTS failures in total, never more than one in a row.
    for cdn in [2, 3] {
        let r = run_upload(
            &form(cdn),
            &enc.ciphertext,
            CHUNK,
            |c| {
                for i in 1..=15 {
                    c.cuts.push(Cut {
                        at: i * 20_000 + 500,
                        persist: i * 20_000,
                    });
                }
            },
            None,
        );
        assert_uploaded(&r, &plain, &key, &enc);
    }
}

#[test]
fn request_ceiling_per_upload() {
    let (_, _, enc) = blob(900_000);
    // Progress after every drop, but too many drops: the ceiling ends it.
    for cdn in [2, 3] {
        let r = run_upload(
            &form(cdn),
            &enc.ciphertext,
            CHUNK,
            |c| {
                for i in 1..=60 {
                    c.cuts.push(Cut {
                        at: i * 10_000 + 500,
                        persist: i * 10_000,
                    });
                }
            },
            None,
        );
        let e = r.result.as_ref().unwrap_err();
        assert_eq!(
            e.to_string(),
            "network error: upload: upload failed",
            "cdn{cdn}"
        );
        assert_eq!(r.cdn.borrow().log.len() as u32, MAX_REQUESTS, "cdn{cdn}");
    }
}

#[test]
fn cdn3_location_shape() {
    assert_rejected(
        &cdn3_json().replace("/attachments\"", "/attachments?x=1\""),
        "cdn3 query",
    );
    assert_rejected(
        &cdn3_json().replace("/attachments\"", "/attachments/\""),
        "cdn3 trailing slash",
    );
    // cdn2 keeps its signed query.
    assert!(form_of(&chat(200, &cdn2_json())).is_ok());
}

#[test]
fn production_entry_point_checks_cancel_first() {
    // `upload` (Signal roots, 8 MiB chunks) shares every rule with the
    // test entry point; cancelled up front it opens nothing.
    let (_, _, enc) = blob(1000);
    let pool = LocalPool::new();
    let factory = Factory {
        spawner: pool.spawner(),
        pki: make_pki("cdn2.signal.org"),
        cdn: Rc::new(RefCell::new(Cdn::new(enc.ciphertext.len()))),
        opened: RefCell::default(),
        cancelled: Rc::default(),
        late_writes: Rc::default(),
        link: None,
    };
    let e = futures::executor::block_on(upload(
        &factory,
        &AutoClock::default(),
        &form(2),
        &enc.ciphertext,
        &|_| {},
        &|| true,
    ))
    .unwrap_err();
    assert!(is_cancelled(&e));
    assert!(factory.opened.borrow().is_empty());
    assert_eq!(CDN2_CHUNK % (256 * 1024), 0);
}

// ------------------------------------------- flow control (send buffer)

/// 200 bytes per ms: 1.6 Mbit/s, below the ~2.2 Mbit/s at which a 8 MiB
/// chunk queued at once would outlast the idle timeout.
const SLOW: u64 = 200;

/// The flow-control properties of a finished run on a [`Link`].
fn assert_flow(r: &Run) {
    let l = r.link.as_ref().expect("a link");
    assert!(
        l.early_progress.borrow().is_empty(),
        "progress ahead of the link (reported, drained): {:?}",
        &l.early_progress.borrow()[..l.early_progress.borrow().len().min(4)]
    );
    // At most the threshold, one piece and its TLS framing (and a
    // request head) are ever queued.
    assert!(
        l.max_buffered.get() <= (BUFFER_HIGH + WRITE_PIECE + 4096) as u64,
        "send buffer grew to {}",
        l.max_buffered.get()
    );
    assert!(l.max_alive.get() <= 1, "two transports open at once");
    assert!(r.progress.windows(2).all(|w| w[0] < w[1]));
}

#[test]
fn slow_link_cdn2_multi_chunk_completes() {
    let (plain, key, enc) = blob(2_500_000);
    let r = run_upload_on(
        &form(2),
        &enc.ciphertext,
        1024 * 1024,
        |_| {},
        None,
        None,
        Some(SLOW),
    );
    assert_uploaded(&r, &plain, &key, &enc);
    assert_flow(&r);
    // Three PUTs; progress moved in many small steps as bytes drained.
    let puts = r
        .cdn
        .borrow()
        .log
        .iter()
        .filter(|h| h.starts_with("PUT "))
        .count();
    assert_eq!(puts, 3);
    assert!(r.progress.len() > 50, "{} reports", r.progress.len());
    assert_eq!(
        r.progress.last().copied(),
        Some(enc.ciphertext.len() as u64)
    );
}

#[test]
fn slow_link_cdn3_completes_without_queueing_the_blob() {
    let (plain, key, enc) = blob(2_500_000);
    let r = run_upload_on(
        &form(3),
        &enc.ciphertext,
        CHUNK,
        |_| {},
        None,
        None,
        Some(SLOW),
    );
    assert_uploaded(&r, &plain, &key, &enc);
    assert_flow(&r);
    assert!(r.progress.len() > 50, "{} reports", r.progress.len());
}

#[test]
fn slow_link_resume_closes_the_old_transport_first() {
    for cdn in [2, 3] {
        let (plain, key, enc) = blob(1_500_000);
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |c| {
                c.cuts.push(Cut {
                    at: 700_000,
                    persist: 600_000,
                })
            },
            None,
            None,
            Some(SLOW),
        );
        assert_uploaded(&r, &plain, &key, &enc);
        assert_flow(&r);
    }
}

#[test]
fn cancel_while_the_body_drains_stops_writes() {
    for cdn in [2, 3] {
        let (_, _, enc) = blob(1_500_000);
        // 2 s in, about 400 KB have drained: mid-body.
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |_| {},
            None,
            Some(2_000),
            Some(SLOW),
        );
        let e = r.result.as_ref().unwrap_err();
        assert!(is_cancelled(e), "cdn{cdn}: {e:?}");
        assert_eq!(r.late_writes, 0, "cdn{cdn}: writes after cancel");
        assert!(!r.cdn.borrow().complete);
        // Stopped within one poll step of the cancel.
        assert!(
            r.slept_ms <= 2_000 + DRAIN_STEP_MS,
            "cdn{cdn}: {}",
            r.slept_ms
        );
        assert_flow(&r);
    }
}

#[test]
fn stalled_link_fails_instead_of_hanging() {
    for cdn in [2, 3] {
        let (_, _, enc) = blob(1_500_000);
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |_| {},
            None,
            None,
            Some(0),
        );
        let e = r.result.as_ref().unwrap_err();
        assert_eq!(
            e.to_string(),
            "network error: upload: upload failed",
            "cdn{cdn}"
        );
        assert!(!r.cdn.borrow().complete);
        let l = r.link.as_ref().unwrap();
        assert!(l.max_alive.get() <= 1);
        assert!(l.max_buffered.get() <= (BUFFER_HIGH + WRITE_PIECE + 4096) as u64);
    }
}

#[test]
fn certificate_failure_is_not_retried() {
    for cdn in [2, 3] {
        let host = if cdn == 2 {
            "cdn2.signal.org"
        } else {
            "cdn3.signal.org"
        };
        let (_, _, enc) = blob(1000);
        let mut pool = LocalPool::new();
        let factory = Factory {
            spawner: pool.spawner(),
            pki: make_pki(host),
            cdn: Rc::new(RefCell::new(Cdn::new(enc.ciphertext.len()))),
            opened: RefCell::default(),
            cancelled: Rc::default(),
            late_writes: Rc::default(),
            link: None,
        };
        // Verified against another CA: the server's certificate is refused.
        let other = Roots::Custom(vec![make_pki(host).ca_der.clone()]);
        let clock = AutoClock::default();
        let e = pool
            .run_until(upload_with_roots(
                &factory,
                &clock,
                &form(cdn),
                &enc.ciphertext,
                &|_| {},
                &|| false,
                other,
                CHUNK,
            ))
            .unwrap_err();
        assert_eq!(
            e.to_string(),
            "network error: upload: CDN certificate refused",
            "cdn{cdn}"
        );
        assert_eq!(factory.opened().len(), 1, "cdn{cdn}: retried");
        assert_eq!(clock.now_ms(), 0, "cdn{cdn}: backed off");
    }
}

#[test]
fn cdn3_patch_without_offset_is_not_completion() {
    let (plain, key, enc) = blob(600_000);
    // The creation is cut; the PATCH that follows answers 2xx without
    // Upload-Offset although the server kept only part of it.
    let r = run_upload(
        &form(3),
        &enc.ciphertext,
        CHUNK,
        |c| {
            c.cuts.push(Cut {
                at: 200_000,
                persist: 150_000,
            });
            c.patch_no_offset = 1;
        },
        None,
    );
    assert_uploaded(&r, &plain, &key, &enc);
    // HEAD, PATCH (no offset), HEAD again, PATCH.
    let k = kinds(&r);
    assert_eq!(k.iter().filter(|m| *m == "PATCH").count(), 2, "{k:?}");
    assert_eq!(k.iter().filter(|m| *m == "HEAD").count(), 2, "{k:?}");
}

// ------------------------------- early answers and closes while draining

/// Requests of `method` the fake CDN saw.
fn count(r: &Run, method: &str) -> usize {
    kinds(r).iter().filter(|m| *m == method).count()
}

#[test]
fn early_413_while_the_body_drains_is_too_large_at_once() {
    for cdn in [2, 3] {
        let (_, _, enc) = blob(1_500_000);
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |c| {
                // Answered right after the head (Upload-Length or range
                // over the limit), before the body.
                if cdn == 2 {
                    c.fail_next_body = Some(413);
                } else {
                    c.fail_next_create = Some(413);
                }
            },
            None,
            None,
            Some(SLOW),
        );
        let e = r.result.as_ref().unwrap_err();
        assert!(is_too_large(e), "cdn{cdn}: {e:?}");
        let method = if cdn == 2 { "PUT" } else { "POST" };
        assert_eq!(count(&r, method), 1, "cdn{cdn}: one attempt");
        assert!(r.slept_ms < 5_000, "cdn{cdn}: waited {} ms", r.slept_ms);
    }
}

#[test]
fn early_fatal_answer_while_the_body_drains_is_not_retried() {
    for cdn in [2, 3] {
        let (_, _, enc) = blob(1_500_000);
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |c| {
                if cdn == 2 {
                    c.fail_next_body = Some(400);
                } else {
                    c.fail_next_create = Some(400);
                }
            },
            None,
            None,
            Some(SLOW),
        );
        let e = r.result.as_ref().unwrap_err();
        assert_eq!(
            e.to_string(),
            "network error: upload: upload refused",
            "cdn{cdn}"
        );
        assert_eq!(kinds(&r).len(), if cdn == 2 { 2 } else { 1 }, "cdn{cdn}");
        assert!(r.slept_ms < 5_000, "cdn{cdn}: waited {} ms", r.slept_ms);
    }
}

#[test]
fn close_mid_body_on_a_slow_link_retries_without_the_idle_wait() {
    for cdn in [2, 3] {
        let (plain, key, enc) = blob(1_500_000);
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |c| {
                c.cuts.push(Cut {
                    at: 300_000,
                    persist: 200_000,
                })
            },
            None,
            None,
            Some(SLOW),
        );
        assert_uploaded(&r, &plain, &key, &enc);
        assert_flow(&r);
        // About 8 s of link time and a 1 s back-off; an idle-timeout wait
        // for the dead socket would add 30 s.
        assert!(r.slept_ms < 15_000, "cdn{cdn}: {} ms", r.slept_ms);
    }
}

#[test]
fn a_stall_is_measured_on_the_clock_not_in_steps() {
    // Timers clamped to 1 s (a throttled worker): a stalled link still
    // gives up after about the idle timeout per attempt, not after 3000
    // clamped 10 ms steps (50 min) each.
    let (_, _, enc) = blob(1_500_000);
    let r = run_upload_clamped(
        &form(2),
        &enc.ciphertext,
        1024 * 1024,
        |_| {},
        None,
        None,
        Some(0),
        1000,
        0,
    );
    let e = r.result.as_ref().unwrap_err();
    assert_eq!(e.to_string(), "network error: upload: upload failed");
    // 10 stalls of ~31 s plus clamped back-offs (~380 s).
    assert!(r.slept_ms < 1_500_000, "{} ms", r.slept_ms);
}

#[test]
fn an_early_2xx_before_the_body_is_out_is_not_completion() {
    for cdn in [2, 3] {
        let (plain, key, enc) = blob(1_500_000);
        // cdn2: inside the last of two chunks; cdn3: inside the creation.
        let at = if cdn == 2 { 1_200_000 } else { 400_000 };
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |c| c.early_ok_at = Some(at),
            None,
            None,
            Some(SLOW),
        );
        // Verified (offset query / HEAD), resumed, complete.
        assert_uploaded(&r, &plain, &key, &enc);
        assert_flow(&r);
        let k = kinds(&r);
        if cdn == 2 {
            assert_eq!(count(&r, "PUT"), 4, "{k:?}"); // 2 chunks, query, rest
        } else {
            assert_eq!((count(&r, "HEAD"), count(&r, "PATCH")), (1, 1), "{k:?}");
        }
    }
}

#[test]
fn an_early_answer_in_two_pieces_is_read_while_the_body_is_queued() {
    let (_, _, enc) = blob(1_500_000);
    let r = run_upload_on(
        &form(3),
        &enc.ciphertext,
        CHUNK,
        |c| c.split_413 = true,
        None,
        None,
        Some(SLOW),
    );
    let e = r.result.as_ref().unwrap_err();
    assert!(is_too_large(e), "{e:?}");
    assert_eq!(count(&r, "POST"), 1);
}

// ---------------------------------- an unconfirmed 2xx is verified at once

/// Fast enough that the link takes well under a back-off second.
const FAST: u64 = 10_000;

#[test]
fn a_stale_buffer_count_does_not_cost_a_back_off() {
    for cdn in [2, 3] {
        let (plain, key, enc) = blob(600_000);
        // The browser still reports bytes after the answer: every answer
        // looks early, a real completion is verified, not retried.
        let r = run_upload_clamped(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |_| {},
            None,
            None,
            Some(FAST),
            0,
            1000,
        );
        assert_uploaded(&r, &plain, &key, &enc);
        let k = kinds(&r);
        if cdn == 2 {
            assert_eq!(count(&r, "PUT"), 2, "cdn2: the chunk and one query: {k:?}");
        } else {
            assert_eq!(
                (count(&r, "POST"), count(&r, "HEAD")),
                (1, 1),
                "cdn3: {k:?}"
            );
        }
        assert!(
            r.slept_ms < 1000,
            "cdn{cdn}: slept {} ms (a back-off)",
            r.slept_ms
        );
    }
}

#[test]
fn a_verified_completion_succeeds_after_nine_failures() {
    for cdn in [2, 3] {
        let (plain, key, enc) = blob(600_000);
        let r = run_upload_clamped(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |c| c.fail_bodies = MAX_ATTEMPTS as usize - 1,
            None,
            None,
            Some(FAST),
            0,
            1000,
        );
        // The tenth body request completes; its verification is no
        // failure, so the budget is not spent.
        assert_uploaded(&r, &plain, &key, &enc);
    }
}

#[test]
fn early_successes_without_progress_still_end_within_the_budget() {
    for cdn in [2, 3] {
        let (_, _, enc) = blob(600_000);
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |c| c.early_ok_nothing = true,
            None,
            None,
            Some(SLOW),
        );
        let e = r.result.as_ref().unwrap_err();
        assert_eq!(
            e.to_string(),
            "network error: upload: upload failed",
            "cdn{cdn}"
        );
        assert!(!r.cdn.borrow().complete);
        let n = kinds(&r).len();
        if cdn == 2 {
            // The start, then per failure the PUT and its offset query.
            assert_eq!(n, 1 + 2 * MAX_ATTEMPTS as usize, "{:?}", kinds(&r));
        } else {
            assert!(n <= MAX_REQUESTS as usize, "cdn{cdn}");
        }
    }
}

#[test]
fn early_successes_with_tiny_progress_end_at_max_requests() {
    for cdn in [2, 3] {
        let (_, _, enc) = blob(600_000);
        // Each early "success" keeps a few bytes: the run of failures
        // resets every time, so only the request ceiling ends it.
        let r = run_upload_on(
            &form(cdn),
            &enc.ciphertext,
            1024 * 1024,
            |c| c.early_ok_tiny = 100,
            None,
            None,
            Some(SLOW),
        );
        let e = r.result.as_ref().unwrap_err();
        assert_eq!(
            e.to_string(),
            "network error: upload: upload failed",
            "cdn{cdn}"
        );
        assert_clean(&r);
        assert!(!r.cdn.borrow().complete);
        assert_eq!(
            kinds(&r).len(),
            MAX_REQUESTS as usize,
            "cdn{cdn}: {:?}",
            kinds(&r)
        );
    }
}

#[test]
fn cut_short_creation_then_404_recreates_once() {
    let (plain, key, enc) = blob(1_500_000);
    // The creation is answered 2xx before its body is out, and the server
    // forgets it: that answer confirmed nothing, so the HEAD's 404 leads
    // to the one re-creation (not "session expired").
    let r = run_upload_on(
        &form(3),
        &enc.ciphertext,
        1024 * 1024,
        |c| {
            c.early_ok_at = Some(400_000);
            c.uncreate_on_cut = true;
        },
        None,
        None,
        Some(SLOW),
    );
    assert_uploaded(&r, &plain, &key, &enc);
    assert_eq!(kinds(&r), ["POST", "HEAD", "POST"]);
}
