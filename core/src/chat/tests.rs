// SPDX-License-Identifier: AGPL-3.0-only
use super::proto::{WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage};
use super::socket::{Chat, Transport, connect_with_roots};
use super::*;
use crate::CoreError;
use crate::net::tls::Roots;
use crate::net::ws::Frame;
use crate::testutil::{FakeClock, FakeServer, Pipe, make_pki, pipe};
use async_trait::async_trait;
use futures::StreamExt;
use futures::executor::LocalPool;
use futures::executor::LocalSpawner;
use futures::task::LocalSpawnExt;
use prost::Message;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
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
    // The answer is consumed here; only its headers go out (server time).
    assert_eq!(
        c.on_frame(response_frame(m.id.unwrap(), 200, b"")),
        vec![ChatEvent::KeepaliveAnswered {
            headers: vec!["x:y".into()]
        }]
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

#[test]
fn upgrade_401_and_403_are_auth_failures() {
    for status in [401u16, 403] {
        let mut pool = LocalPool::new();
        let sp = pool.spawner();
        let clock = FakeClock::default();
        let pki = make_pki(HOST);
        let (c, s) = pipe();
        let pki2 = pki.clone();
        sp.spawn_local(async move {
            let mut s = FakeServer::new(&pki2, s);
            s.accept(status).await;
            let _ = s.fill().await;
        })
        .unwrap();
        let roots = Roots::Custom(vec![pki.ca_der.clone()]);
        let r = pool.run_until(connect_with_roots(
            c,
            clock.clone(),
            HOST,
            "/v1/websocket/",
            &hdrs(),
            roots,
        ));
        let err = r.err().expect("must fail");
        assert!(
            matches!(err, CoreError::AuthFailed(s) if s == status),
            "{err:?}"
        );
    }
    // Other non-101 statuses stay network errors.
    let mut pool = LocalPool::new();
    let sp = pool.spawner();
    let pki = make_pki(HOST);
    let (c, s) = pipe();
    let pki2 = pki.clone();
    sp.spawn_local(async move {
        let mut s = FakeServer::new(&pki2, s);
        s.accept(500).await;
        let _ = s.fill().await;
    })
    .unwrap();
    let roots = Roots::Custom(vec![pki.ca_der.clone()]);
    let r = pool.run_until(connect_with_roots(
        c,
        FakeClock::default(),
        HOST,
        "/v1/websocket/",
        &hdrs(),
        roots,
    ));
    assert!(matches!(r.err(), Some(CoreError::Network(_))));
}
