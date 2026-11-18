// SPDX-License-Identifier: AGPL-3.0-only
use super::proto::{WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage};
use super::socket::{Chat, Clock, Transport, connect_with_roots};
use super::*;
use crate::CoreError;
use crate::net::tls::Roots;
use crate::net::ws::Frame;
use async_trait::async_trait;
use futures::StreamExt;
use futures::channel::mpsc;
use futures::executor::LocalPool;
use futures::executor::LocalSpawner;
use futures::task::LocalSpawnExt;
use prost::Message;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Poll, Waker};
use std::time::Duration;

fn bin(f: &Frame) -> Vec<u8> {
    match f {
        Frame::Binary(b) => b.clone(),
        other => panic!("expected binary, got {other:?}"),
    }
}

fn response_frame(id: u64, status: u32, body: &[u8]) -> Frame {
    Frame::Binary(
        WebSocketMessage {
            r#type: Some(proto::web_socket_message::Type::Response as i32),
            request: None,
            response: Some(WebSocketResponseMessage {
                id: Some(id),
                status: Some(status),
                message: Some("OK".into()),
                headers: vec!["x:y".into()],
                body: Some(body.to_vec()),
            }),
        }
        .encode_to_vec(),
    )
}

// ---- sans-IO ----

#[test]
fn request_ids_are_unique_and_matched() {
    let mut c = ChatConnection::new(0);
    let (a, fa) = c.send_request("GET", "/v1/a", vec!["h:1".into()], None);
    let (b, fb) = c.send_request("PUT", "/v1/b", vec![], Some(b"xyz".to_vec()));
    assert_ne!(a, b);
    let ma = WebSocketMessage::decode(&bin(&fa)[..]).unwrap();
    let ra = ma.request.unwrap();
    assert_eq!(ma.r#type, Some(1));
    assert_eq!(
        (ra.id, ra.verb.as_deref(), ra.path.as_deref()),
        (Some(a), Some("GET"), Some("/v1/a"))
    );
    assert_eq!(ra.headers, vec!["h:1".to_string()]);
    let rb = WebSocketMessage::decode(&bin(&fb)[..])
        .unwrap()
        .request
        .unwrap();
    assert_eq!(rb.id, Some(b));
    assert_eq!(rb.body.as_deref(), Some(&b"xyz"[..]));
    // answered out of order, each matched by id
    let ev = c.on_frame(response_frame(b, 204, b"B"));
    assert_eq!(
        ev,
        vec![ChatEvent::Response {
            id: b,
            status: 204,
            headers: vec!["x:y".into()],
            body: b"B".to_vec()
        }]
    );
    let ev = c.on_frame(response_frame(a, 200, b"A"));
    assert!(matches!(&ev[..], [ChatEvent::Response { id, status: 200, .. }] if *id == a));
}

#[test]
fn incoming_request_surfaced_and_ack_encoded() {
    let mut c = ChatConnection::new(0);
    let frame = Frame::Binary(
        WebSocketMessage {
            r#type: Some(1),
            request: Some(WebSocketRequestMessage {
                verb: Some("PUT".into()),
                path: Some("/api/v1/message".into()),
                body: Some(b"env".to_vec()),
                headers: vec!["X-Signal-Timestamp:5".into()],
                id: Some(77),
            }),
            response: None,
        }
        .encode_to_vec(),
    );
    let ev = c.on_frame(frame);
    assert_eq!(
        ev,
        vec![ChatEvent::Request {
            id: 77,
            verb: "PUT".into(),
            path: "/api/v1/message".into(),
            headers: vec!["X-Signal-Timestamp:5".into()],
            body: b"env".to_vec()
        }]
    );
    let ack = WebSocketMessage::decode(&bin(&c.respond(77, 200))[..]).unwrap();
    assert_eq!(ack.r#type, Some(2));
    let r = ack.response.unwrap();
    assert_eq!((r.id, r.status), (Some(77), Some(200)));
}

#[test]
fn malformed_frames_are_reported_and_non_binary_ignored() {
    let mut c = ChatConnection::new(0);
    assert!(matches!(
        &c.on_frame(Frame::Binary(vec![0xff, 0xff, 0xff]))[..],
        [ChatEvent::Malformed(_)]
    ));
    assert!(c.on_frame(Frame::Text("hi".into())).is_empty());
    assert!(c.on_frame(Frame::Pong(vec![])).is_empty());
}

#[test]
fn response_without_status_is_malformed() {
    let mut c = ChatConnection::new(0);
    let f = Frame::Binary(
        WebSocketMessage {
            r#type: Some(2),
            request: None,
            response: Some(WebSocketResponseMessage {
                id: Some(1),
                status: None,
                message: None,
                headers: vec![],
                body: None,
            }),
        }
        .encode_to_vec(),
    );
    assert!(matches!(&c.on_frame(f)[..], [ChatEvent::Malformed(_)]));
}

#[test]
fn keepalive_every_30s() {
    let mut c = ChatConnection::new(1_000);
    assert!(c.keepalive_due(30_999).is_none());
    let f = c.keepalive_due(31_000).expect("due at +30s");
    let m = WebSocketMessage::decode(&bin(&f)[..])
        .unwrap()
        .request
        .unwrap();
    assert_eq!(
        (m.verb.as_deref(), m.path.as_deref()),
        (Some("GET"), Some("/v1/keepalive"))
    );
    // not again while outstanding
    assert!(c.keepalive_due(61_000).is_none());
    // answer, then the next one is 30 s after the previous send
    assert!(
        c.on_frame(response_frame(m.id.unwrap(), 200, b""))
            .is_empty()
    );
    assert!(c.keepalive_due(60_999).is_none());
    assert!(c.keepalive_due(61_000).is_some());
}

#[test]
fn keepalive_timeout_detected() {
    let mut c = ChatConnection::new(0);
    assert!(!c.keepalive_timed_out(100_000));
    c.keepalive_due(30_000).unwrap();
    assert!(!c.keepalive_timed_out(59_999));
    assert!(c.keepalive_timed_out(60_000));
}

#[test]
fn backoff_caps_at_60s() {
    let mut b = Backoff::new();
    let secs: Vec<u64> = (0..9).map(|_| b.next_delay().as_secs()).collect();
    assert_eq!(secs, vec![1, 2, 4, 8, 16, 32, 60, 60, 60]);
    b.reset();
    assert_eq!(b.next_delay(), Duration::from_secs(1));
}

// ---- async over a fake TLS server ----

struct Pipe {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: futures::lock::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

fn pipe() -> (Pipe, Pipe) {
    let (t1, r1) = mpsc::unbounded();
    let (t2, r2) = mpsc::unbounded();
    (
        Pipe {
            tx: t1,
            rx: futures::lock::Mutex::new(r2),
        },
        Pipe {
            tx: t2,
            rx: futures::lock::Mutex::new(r1),
        },
    )
}

#[async_trait(?Send)]
impl Transport for Pipe {
    async fn send(&self, data: &[u8]) -> Result<(), CoreError> {
        self.tx
            .unbounded_send(data.to_vec())
            .map_err(|_| CoreError::Network("pipe closed".into()))
    }
    async fn recv(&self) -> Result<Option<Vec<u8>>, CoreError> {
        Ok(self.rx.lock().await.next().await)
    }
}

#[derive(Clone, Default)]
struct FakeClock {
    now: Rc<Cell<u64>>,
    timers: Rc<RefCell<Vec<Waker>>>,
}

impl FakeClock {
    fn advance(&self, ms: u64) {
        self.now.set(self.now.get() + ms);
        for w in self.timers.borrow_mut().drain(..) {
            w.wake();
        }
    }
}

#[async_trait(?Send)]
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now.get()
    }
    async fn sleep_ms(&self, ms: u64) {
        let deadline = self.now.get() + ms;
        futures::future::poll_fn(|cx| {
            if self.now.get() >= deadline {
                Poll::Ready(())
            } else {
                self.timers.borrow_mut().push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

struct Pki {
    ca_der: CertificateDer<'static>,
    leaf_der: CertificateDer<'static>,
    leaf_key: Vec<u8>,
}

fn make_pki(host: &str) -> Pki {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "test ca");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = p.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(p, ca_key);
    let leaf_params = CertificateParams::new(vec![host.to_string()]).unwrap();
    let k = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&k, &issuer).unwrap();
    Pki {
        ca_der: ca.der().clone(),
        leaf_der: leaf.der().clone(),
        leaf_key: k.serialize_der(),
    }
}

struct FakeServer {
    conn: ServerConnection,
    io: Pipe,
    plain: Vec<u8>,
    hold: Option<Vec<u8>>,
}

impl FakeServer {
    fn new(pki: &Pki, io: Pipe) -> Self {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![pki.leaf_der.clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key.clone())),
            )
            .unwrap();
        Self {
            conn: ServerConnection::new(Arc::new(cfg)).unwrap(),
            io,
            plain: Vec::new(),
            hold: None,
        }
    }

    fn flush(&mut self) {
        let mut out = Vec::new();
        while self.conn.wants_write() {
            self.conn.write_tls(&mut out).unwrap();
        }
        if out.is_empty() {
            return;
        }
        match &mut self.hold {
            Some(h) => h.extend_from_slice(&out),
            None => {
                let _ = self.io.tx.unbounded_send(out);
            }
        }
    }

    /// Pull more bytes from the client; false once the client side is gone.
    async fn fill(&mut self) -> bool {
        self.flush();
        let data = self.io.rx.lock().await.next().await;
        let Some(data) = data else { return false };
        let mut s = &data[..];
        let mut buf = [0u8; 4096];
        while !s.is_empty() {
            self.conn.read_tls(&mut s).unwrap();
            self.conn.process_new_packets().unwrap();
            // rustls buffers little plaintext: drain after every step.
            loop {
                match self.conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => self.plain.extend_from_slice(&buf[..n]),
                    Err(_) => break,
                }
            }
        }
        self.flush();
        true
    }

    async fn need(&mut self, n: usize) -> bool {
        while self.plain.len() < n {
            if !self.fill().await {
                return false;
            }
        }
        true
    }

    async fn read_http_head(&mut self) -> String {
        loop {
            if let Some(p) = self.plain.windows(4).position(|w| w == b"\r\n\r\n") {
                let head: Vec<u8> = self.plain.drain(..p + 4).collect();
                return String::from_utf8(head).unwrap();
            }
            assert!(self.fill().await, "client went away during upgrade");
        }
    }

    /// Payload of the next masked client data frame; None on close/EOF.
    async fn read_ws(&mut self) -> Option<Vec<u8>> {
        if !self.need(2).await {
            return None;
        }
        let opcode = self.plain[0] & 0x0f;
        let mut len = (self.plain[1] & 0x7f) as usize;
        let mut hdr = 2;
        if len == 126 {
            if !self.need(4).await {
                return None;
            }
            len = u16::from_be_bytes([self.plain[2], self.plain[3]]) as usize;
            hdr = 4;
        } else if len == 127 {
            if !self.need(10).await {
                return None;
            }
            len = u64::from_be_bytes(self.plain[2..10].try_into().unwrap()) as usize;
            hdr = 10;
        }
        if !self.need(hdr + 4 + len).await {
            return None;
        }
        let mask: [u8; 4] = self.plain[hdr..hdr + 4].try_into().unwrap();
        let payload: Vec<u8> = self.plain[hdr + 4..hdr + 4 + len]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask[i % 4])
            .collect();
        self.plain.drain(..hdr + 4 + len);
        if opcode == 8 { None } else { Some(payload) }
    }

    fn write_plain(&mut self, data: &[u8]) {
        for chunk in data.chunks(16 * 1024) {
            self.conn.writer().write_all(chunk).unwrap();
            self.flush();
        }
    }

    /// Start collecting server output instead of sending it.
    fn hold(&mut self) {
        self.hold = Some(Vec::new());
    }

    /// Send everything collected since `hold()` as ONE transport chunk.
    fn release(&mut self) {
        if let Some(h) = self.hold.take() {
            let _ = self.io.tx.unbounded_send(h);
        }
    }

    fn write_ws(&mut self, payload: &[u8]) {
        let mut f = vec![0x82];
        if payload.len() < 126 {
            f.push(payload.len() as u8);
        } else if payload.len() > 0xffff {
            f.push(127);
            f.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        } else {
            f.push(126);
            f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        f.extend_from_slice(payload);
        self.write_plain(&f);
    }

    async fn upgrade(&mut self) {
        let head = self.read_http_head().await;
        assert!(head.starts_with("GET /v1/websocket/ HTTP/1.1"), "{head}");
        assert!(
            head.contains("x-test: 1") || head.contains("X-Test: 1"),
            "{head}"
        );
        let key = head
            .lines()
            .find_map(|l| {
                let (n, v) = l.split_once(':')?;
                n.eq_ignore_ascii_case("sec-websocket-key")
                    .then(|| v.trim())
            })
            .unwrap();
        let accept = crate::net::ws::accept_key(key);
        self.write_plain(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .as_bytes(),
        );
    }

    async fn read_msg(&mut self) -> Option<WebSocketMessage> {
        let p = self.read_ws().await?;
        Some(WebSocketMessage::decode(&p[..]).unwrap())
    }

    fn send_msg(&mut self, m: WebSocketMessage) {
        self.write_ws(&m.encode_to_vec());
    }
}

const HOST: &str = "chat.signal.org";

fn hdrs() -> Vec<(String, String)> {
    vec![("X-Test".to_string(), "1".to_string())]
}

/// Client transport that logs, at each send, how many recvs had completed.
struct Spy {
    inner: Pipe,
    recvs: Cell<usize>,
    sends: Rc<RefCell<Vec<usize>>>,
}

#[async_trait(?Send)]
impl Transport for Spy {
    async fn send(&self, data: &[u8]) -> Result<(), CoreError> {
        self.sends.borrow_mut().push(self.recvs.get());
        self.inner.send(data).await
    }
    async fn recv(&self) -> Result<Option<Vec<u8>>, CoreError> {
        let r = self.inner.recv().await;
        self.recvs.set(self.recvs.get() + 1);
        r
    }
}

type Ack = (Option<u64>, Option<u32>);
type DriverResult = Rc<RefCell<Option<Result<(), CoreError>>>>;

/// Spawn the fake server, connect over an in-memory pipe, spawn the driver.
async fn start<F, Fut>(sp: &LocalSpawner, clock: &FakeClock, server_fn: F) -> (Chat, DriverResult)
where
    F: FnOnce(FakeServer) -> Fut + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    let (chat, done, _) = start_spy(sp, clock, server_fn).await;
    (chat, done)
}

/// Like `start`, also returning the client's send log (recv count at each send,
/// cleared once connected).
async fn start_spy<F, Fut>(
    sp: &LocalSpawner,
    clock: &FakeClock,
    server_fn: F,
) -> (Chat, DriverResult, Rc<RefCell<Vec<usize>>>)
where
    F: FnOnce(FakeServer) -> Fut + 'static,
    Fut: std::future::Future<Output = ()> + 'static,
{
    let pki = make_pki(HOST);
    let sends: Rc<RefCell<Vec<usize>>> = Rc::default();
    let (c, s) = pipe();
    sp.spawn_local(server_fn(FakeServer::new(&pki, s))).unwrap();
    let roots = Roots::Custom(vec![pki.ca_der.clone()]);
    let spy = Spy {
        inner: c,
        recvs: Cell::new(0),
        sends: sends.clone(),
    };
    let (chat, driver) =
        connect_with_roots(spy, clock.clone(), HOST, "/v1/websocket/", &hdrs(), roots)
            .await
            .expect("connect");
    sends.borrow_mut().clear();
    let done: DriverResult = Rc::default();
    let done2 = done.clone();
    sp.spawn_local(async move {
        *done2.borrow_mut() = Some(driver.run().await);
    })
    .unwrap();
    (chat, done, sends)
}

fn req_msg(id: u64, verb: &str, path: &str, body: &[u8]) -> WebSocketMessage {
    WebSocketMessage {
        r#type: Some(1),
        request: Some(WebSocketRequestMessage {
            verb: Some(verb.into()),
            path: Some(path.into()),
            body: Some(body.to_vec()),
            headers: vec!["a:b".into()],
            id: Some(id),
        }),
        response: None,
    }
}

fn resp_msg(id: u64, status: u32, body: &[u8]) -> WebSocketMessage {
    WebSocketMessage::decode(&bin(&response_frame(id, status, body))[..]).unwrap()
}

#[test]
fn connect_and_request_over_fake_tls_server() {
    let mut pool = LocalPool::new();
    let sp = pool.spawner();
    let clock = FakeClock::default();
    let acked: Rc<RefCell<Option<Ack>>> = Rc::default();
    let acked2 = acked.clone();
    pool.run_until(async {
        let (chat, done) = start(&sp, &clock, move |mut s| async move {
            s.upgrade().await;
            let m = s.read_msg().await.unwrap();
            let r = m.request.unwrap();
            assert_eq!(r.verb.as_deref(), Some("GET"));
            assert_eq!(r.path.as_deref(), Some("/v1/test"));
            assert_eq!(r.body.as_deref(), Some(&b"ping"[..]));
            s.send_msg(resp_msg(r.id.unwrap(), 200, b"pong"));
            s.send_msg(req_msg(99, "PUT", "/api/v1/message", b"env"));
            let ack = s.read_msg().await.unwrap().response.unwrap();
            *acked2.borrow_mut() = Some((ack.id, ack.status));
            assert!(s.read_ws().await.is_none()); // client close
        })
        .await;
        let mut incoming = chat.incoming().expect("first take");
        assert!(chat.incoming().is_none(), "take-once");
        let resp = chat
            .request("GET", "/v1/test", vec![], Some(b"ping".to_vec()))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"pong");
        assert_eq!(resp.headers, vec!["x:y".to_string()]);
        let inc = incoming.next().await.unwrap();
        assert_eq!(
            (inc.id, inc.verb.as_str(), inc.path.as_str(), &inc.body[..]),
            (99, "PUT", "/api/v1/message", &b"env"[..])
        );
        assert_eq!(inc.headers, vec!["a:b".to_string()]);
        chat.respond(inc.id, 200).await.unwrap();
        chat.close().await;
        assert!(incoming.next().await.is_none(), "stream ends");
        assert!(matches!(done.borrow().as_ref(), Some(Ok(()))));
    });
    pool.run_until_stalled();
    assert_eq!(*acked.borrow(), Some((Some(99), Some(200))));
}

#[test]
fn pending_requests_fail_when_driver_ends() {
    let mut pool = LocalPool::new();
    let sp = pool.spawner();
    let clock = FakeClock::default();
    pool.run_until(async {
        let (chat, done) = start(&sp, &clock, |mut s| async move {
            s.upgrade().await;
            let _ = s.read_ws().await; // read the request, then vanish
        })
        .await;
        let mut incoming = chat.incoming().unwrap();
        let err = chat
            .request("GET", "/v1/x", vec![], None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, CoreError::Network(m) if m == "chat closed"),
            "{err:?}"
        );
        assert!(incoming.next().await.is_none());
        assert!(matches!(done.borrow().as_ref(), Some(Err(_))));
        let err = chat
            .request("GET", "/v1/y", vec![], None)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, CoreError::Network(m) if m == "chat closed"),
            "{err:?}"
        );
    });
}

#[test]
fn request_times_out_after_30s() {
    let mut pool = LocalPool::new();
    let sp = pool.spawner();
    let clock = FakeClock::default();
    let result: Rc<RefCell<Option<Result<super::socket::Response, CoreError>>>> = Rc::default();
    let chat_slot: Rc<RefCell<Option<Chat>>> = Rc::default();
    pool.run_until(async {
        let (chat, _done) = start(&sp, &clock, |mut s| async move {
            s.upgrade().await;
            while s.read_ws().await.is_some() {} // never answers
        })
        .await;
        *chat_slot.borrow_mut() = Some(chat.clone());
        let r2 = result.clone();
        sp.spawn_local(async move {
            *r2.borrow_mut() = Some(chat.request("GET", "/v1/slow", vec![], None).await);
        })
        .unwrap();
    });
    pool.run_until_stalled();
    clock.advance(29_999);
    pool.run_until_stalled();
    assert!(result.borrow().is_none(), "not yet");
    clock.advance(1);
    pool.run_until_stalled();
    let r = result.borrow_mut().take().expect("timed out");
    assert!(
        matches!(r, Err(CoreError::Network(ref m)) if m.contains("timed out")),
        "{r:?}"
    );
}

#[test]
fn keepalive_timeout_ends_driver() {
    let mut pool = LocalPool::new();
    let sp = pool.spawner();
    let clock = FakeClock::default();
    let done = pool.run_until(async {
        let (chat, done) = start(&sp, &clock, |mut s| async move {
            s.upgrade().await;
            while s.read_ws().await.is_some() {}
        })
        .await;
        (chat, done)
    });
    let (_chat, done) = done;
    pool.run_until_stalled();
    clock.advance(30_000);
    pool.run_until_stalled();
    assert!(done.borrow().is_none(), "keepalive sent, waiting");
    clock.advance(30_000);
    pool.run_until_stalled();
    let r = done.borrow_mut().take().expect("driver ended");
    assert!(
        matches!(r, Err(CoreError::Network(ref m)) if m == "keepalive timeout"),
        "{r:?}"
    );
}

#[test]
fn acks_are_not_starved_by_an_incoming_burst() {
    const BURST: u64 = 200;
    let mut pool = LocalPool::new();
    let sp = pool.spawner();
    let clock = FakeClock::default();
    let sends = pool.run_until(async {
        let (chat, _done, sends) = start_spy(&sp, &clock, |mut s| async move {
            s.upgrade().await;
            for i in 0..BURST {
                s.send_msg(req_msg(1000 + i, "PUT", "/api/v1/message", b"e"));
            }
            while s.read_ws().await.is_some() {}
        })
        .await;
        // Queued before the driver first runs, with the whole burst already pending.
        chat.respond(1, 200).await.unwrap();
        (chat, sends)
    });
    let (_chat, sends) = sends;
    pool.run_until_stalled();
    let log = sends.borrow();
    assert!(!log.is_empty(), "ack was never sent");
    assert!(
        (log[0] as u64) < BURST / 4,
        "ack went out only after {} of {BURST} burst chunks were read",
        log[0]
    );
}

#[test]
fn large_request_body_round_trips() {
    let body: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let expect = body.clone();
    let mut pool = LocalPool::new();
    let sp = pool.spawner();
    let clock = FakeClock::default();
    let resp = pool.run_until(async {
        let (chat, done) = start(&sp, &clock, |mut s| async move {
            s.upgrade().await;
            let r = s.read_msg().await.unwrap().request.unwrap();
            let b = r.body.unwrap();
            s.send_msg(resp_msg(r.id.unwrap(), 200, &b));
            while s.read_ws().await.is_some() {}
        })
        .await;
        let resp = chat
            .request("PUT", "/v1/big", vec![], Some(body))
            .await
            .unwrap();
        assert!(done.borrow().is_none(), "driver must survive big frames");
        resp
    });
    assert_eq!(resp.status, 200);
    assert!(resp.body == expect, "echoed body differs");
}

#[test]
fn single_20mib_transport_chunk_of_many_frames() {
    const N: usize = 2000;
    let body = vec![7u8; 10 * 1024];
    let mut pool = LocalPool::new();
    let sp = pool.spawner();
    let clock = FakeClock::default();
    let got = pool.run_until(async {
        let (chat, done) = start(&sp, &clock, move |mut s| async move {
            s.upgrade().await;
            s.hold();
            for i in 0..N {
                s.send_msg(req_msg(i as u64, "PUT", "/api/v1/message", &body));
            }
            s.release();
            while s.read_ws().await.is_some() {}
        })
        .await;
        let mut incoming = chat.incoming().unwrap();
        let mut got = 0;
        while got < N {
            incoming.next().await.expect("stream ended early");
            got += 1;
        }
        assert!(done.borrow().is_none(), "driver died: {:?}", done.borrow());
        got
    });
    assert_eq!(got, N);
}
