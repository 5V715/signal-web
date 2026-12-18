// SPDX-License-Identifier: AGPL-3.0-only

//! [`UnauthChat`] against a fake connector (connect, reuse, reconnect,
//! close) and [`fetch_prekeys_unauth`] against a fake [`Requester`]. The
//! real upgrade (no auth header) and the teardown on lock are tested in
//! `client/tests.rs`.

use super::*;
use crate::send::tests::Remote;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures::FutureExt;
use futures::executor::{LocalPool, block_on};
use futures::task::LocalSpawnExt;
use libsignal_core::Aci;
use std::collections::HashSet;
use std::rc::Rc;

const KEY: [u8; 16] = [0x5a; 16];

fn key() -> UnauthAccess {
    UnauthAccess::AccessKey(Zeroizing::new(KEY))
}

fn token() -> UnauthAccess {
    UnauthAccess::GroupSendToken(Zeroizing::new(vec![0xfb, 0xff, 0x01, 0x02, 0x03, 0x04]))
}

fn net_err() -> CoreError {
    CoreError::Network("chat closed".into())
}

fn is_unavailable(r: &Result<Response, CoreError>) -> bool {
    matches!(r, Err(CoreError::Network(m)) if m == "unauthenticated socket unavailable")
}

/// (verb, path, headers) of a request.
type SeenRequestHead = (String, String, Vec<String>);
/// (verb, path, headers, body) of a request.
type SeenRequest = (String, String, Vec<String>, Option<Vec<u8>>);

/// What the fake connector and its connections saw and how they behave.
#[derive(Default)]
struct Net {
    /// Connect attempts (successful or not).
    connects: Cell<usize>,
    /// Fail this many upcoming connects.
    fail_connects: Cell<usize>,
    /// Connections (by connect index) whose requests fail at once.
    broken: RefCell<HashSet<usize>>,
    /// Requests wait until their connection's driver ends, then fail.
    hang: Cell<bool>,
    /// Status of every answer.
    status: Cell<u16>,
    /// (connection, verb, path, headers) of every request.
    log: RefCell<Vec<(usize, SeenRequestHead)>>,
    /// Connection handles dropped.
    dropped: Cell<usize>,
    /// Per connection: dropping (taking) it ends that connection's driver.
    kills: RefCell<Vec<Option<oneshot::Sender<()>>>>,
}

impl Net {
    fn new() -> Rc<Self> {
        let n = Self::default();
        n.status.set(200);
        Rc::new(n)
    }
    fn kill(&self, conn: usize) {
        drop(self.kills.borrow_mut()[conn].take());
    }
    fn conns_used(&self) -> Vec<usize> {
        self.log.borrow().iter().map(|r| r.0).collect()
    }
}

struct FakeConn {
    net: Rc<Net>,
    idx: usize,
    /// Resolves when this connection's driver ended.
    dead: RefCell<Option<oneshot::Receiver<()>>>,
}

impl Drop for FakeConn {
    fn drop(&mut self) {
        self.net.dropped.set(self.net.dropped.get() + 1);
    }
}

#[async_trait(?Send)]
impl Requester for FakeConn {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        _body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        self.net
            .log
            .borrow_mut()
            .push((self.idx, (verb.into(), path.into(), headers)));
        if self.net.hang.get() {
            let dead = self.dead.borrow_mut().take();
            match dead {
                Some(rx) => {
                    let _ = rx.await;
                    return Err(net_err());
                }
                None => futures::future::pending().await,
            }
        }
        if self.net.broken.borrow().contains(&self.idx) {
            return Err(net_err());
        }
        Ok(Response {
            status: self.net.status.get(),
            headers: vec![],
            body: vec![u8::try_from(self.idx).unwrap()],
        })
    }
}

fn connector(net: &Rc<Net>) -> Connector {
    let net = net.clone();
    Box::new(move || {
        let net = net.clone();
        async move {
            let idx = net.connects.get();
            net.connects.set(idx + 1);
            if net.fail_connects.get() > 0 {
                net.fail_connects.set(net.fail_connects.get() - 1);
                net.kills.borrow_mut().push(None);
                return Err(CoreError::Network("relay refused".into()));
            }
            let (kill_tx, kill_rx) = oneshot::channel::<()>();
            let (dead_tx, dead_rx) = oneshot::channel::<()>();
            net.kills.borrow_mut().push(Some(kill_tx));
            let driver = async move {
                let _ = kill_rx.await;
                let _ = dead_tx.send(());
            };
            Ok(UnauthConn {
                chat: Box::new(FakeConn {
                    net: net.clone(),
                    idx,
                    dead: RefCell::new(Some(dead_rx)),
                }),
                driver: driver.boxed_local().fuse(),
            })
        }
        .boxed_local()
    })
}

fn get(chat: &UnauthChat) -> Result<Response, CoreError> {
    block_on(chat.request("GET", "/x", vec!["a:b".into()], None))
}

#[test]
fn connects_lazily_and_passes_the_request_through() {
    let net = Net::new();
    let chat = UnauthChat::new(connector(&net));
    assert_eq!(net.connects.get(), 0, "no socket before the first request");
    assert!(!chat.is_open());
    let r = block_on(chat.request(
        "GET",
        "/v2/keys/x/*",
        vec!["Unidentified-Access-Key:abc".into()],
        None,
    ))
    .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(net.connects.get(), 1);
    assert_eq!(
        *net.log.borrow(),
        vec![(
            0,
            (
                "GET".to_owned(),
                "/v2/keys/x/*".to_owned(),
                vec!["Unidentified-Access-Key:abc".to_owned()]
            )
        )]
    );
    assert!(chat.is_open());
}

#[test]
fn reuses_open_socket() {
    let net = Net::new();
    let chat = UnauthChat::new(connector(&net));
    for _ in 0..3 {
        assert_eq!(get(&chat).unwrap().body, vec![0]);
    }
    assert_eq!(net.connects.get(), 1);
    assert_eq!(net.conns_used(), vec![0, 0, 0]);
    assert_eq!(net.dropped.get(), 0);
    // An HTTP error is an answer, not a connection failure.
    net.status.set(500);
    assert_eq!(get(&chat).unwrap().status, 500);
    net.status.set(401);
    assert_eq!(get(&chat).unwrap().status, 401);
    assert_eq!(net.connects.get(), 1, "HTTP errors keep the socket");
    assert!(chat.is_open());
}

#[test]
fn reconnects_once_then_fails() {
    // The socket fails, the reconnect fails too: unavailable, no third try.
    let net = Net::new();
    net.broken.borrow_mut().extend([0, 1]);
    let chat = UnauthChat::new(connector(&net));
    assert!(is_unavailable(&get(&chat)));
    assert_eq!(net.connects.get(), 2);
    assert_eq!(net.conns_used(), vec![0, 1]);
    assert_eq!(net.dropped.get(), 2, "failed sockets are dropped");
    assert!(!chat.is_open());
    // The next request gets its own reconnect.
    net.broken.borrow_mut().clear();
    assert_eq!(get(&chat).unwrap().body, vec![2]);
    assert_eq!(net.connects.get(), 3);

    // An open socket fails: one reconnect, which works and is kept.
    let net = Net::new();
    let chat = UnauthChat::new(connector(&net));
    get(&chat).unwrap();
    net.broken.borrow_mut().insert(0);
    assert_eq!(get(&chat).unwrap().body, vec![1]);
    assert_eq!(get(&chat).unwrap().body, vec![1]);
    assert_eq!(net.connects.get(), 2);
    assert_eq!(net.conns_used(), vec![0, 0, 1, 1]);

    // Connects that fail count as well.
    let net = Net::new();
    net.fail_connects.set(2);
    let chat = UnauthChat::new(connector(&net));
    assert!(is_unavailable(&get(&chat)));
    assert_eq!(net.connects.get(), 2);
    assert!(net.log.borrow().is_empty());
    net.fail_connects.set(1);
    assert_eq!(get(&chat).unwrap().body, vec![3]);
    assert_eq!(net.connects.get(), 4);
}

#[test]
fn socket_dropping_during_a_request_reconnects_once() {
    let mut pool = LocalPool::new();
    let net = Net::new();
    net.hang.set(true);
    let chat = Rc::new(UnauthChat::new(connector(&net)));
    let out = Rc::new(RefCell::new(None));
    let (c, o) = (chat.clone(), out.clone());
    pool.spawner()
        .spawn_local(async move {
            *o.borrow_mut() = Some(c.request("GET", "/x", vec![], None).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(net.conns_used(), vec![0]);
    // The connection ends under the request: one reconnect...
    net.kill(0);
    pool.run_until_stalled();
    assert_eq!(net.conns_used(), vec![0, 1]);
    assert!(out.borrow().is_none());
    // ...which drops too: unavailable.
    net.kill(1);
    pool.run_until_stalled();
    assert!(is_unavailable(out.borrow().as_ref().unwrap()));
    assert_eq!(net.connects.get(), 2);
    assert_eq!(net.dropped.get(), 2);
    assert!(!chat.is_open());
}

#[test]
fn close_drops_the_socket_and_refuses_later_requests() {
    let net = Net::new();
    let chat = UnauthChat::new(connector(&net));
    get(&chat).unwrap();
    assert!(chat.is_open());
    chat.close();
    assert!(!chat.is_open());
    assert_eq!(net.dropped.get(), 1, "socket dropped at once");
    assert!(is_unavailable(&get(&chat)));
    assert_eq!(net.connects.get(), 1, "no connect after close");
}

#[test]
fn close_aborts_the_request_in_flight() {
    let mut pool = LocalPool::new();
    let net = Net::new();
    net.hang.set(true);
    let chat = Rc::new(UnauthChat::new(connector(&net)));
    let out = Rc::new(RefCell::new(None));
    let (c, o) = (chat.clone(), out.clone());
    pool.spawner()
        .spawn_local(async move {
            *o.borrow_mut() = Some(c.request("GET", "/x", vec![], None).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(net.connects.get(), 1);
    chat.close();
    pool.run_until_stalled();
    assert!(is_unavailable(out.borrow().as_ref().unwrap()));
    assert_eq!(net.dropped.get(), 1);
    assert_eq!(net.connects.get(), 1, "no reconnect after close");
    assert!(!chat.is_open());
}

#[test]
fn close_during_connect_keeps_nothing() {
    let mut pool = LocalPool::new();
    let net = Net::new();
    let gate: Rc<RefCell<Option<oneshot::Sender<()>>>> = Rc::default();
    let g = gate.clone();
    let inner = connector(&net);
    // Connects only once the gate opens (or its sender is dropped).
    let slow: Connector = Box::new(move || {
        let (tx, rx) = oneshot::channel::<()>();
        *g.borrow_mut() = Some(tx);
        let fut = inner();
        async move {
            let _ = rx.await;
            fut.await
        }
        .boxed_local()
    });
    let chat = Rc::new(UnauthChat::new(slow));
    let out = Rc::new(RefCell::new(None));
    let (c, o) = (chat.clone(), out.clone());
    pool.spawner()
        .spawn_local(async move {
            *o.borrow_mut() = Some(c.request("GET", "/x", vec![], None).await);
        })
        .unwrap();
    pool.run_until_stalled();
    chat.close();
    pool.run_until_stalled();
    assert!(is_unavailable(out.borrow().as_ref().unwrap()));
    drop(gate.borrow_mut().take());
    pool.run_until_stalled();
    assert!(!chat.is_open());
    assert!(net.log.borrow().is_empty(), "nothing sent");
}

// ---- fetch_prekeys_unauth ----

/// A fake server answering every request with `(status, body)`.
struct Canned {
    status: u16,
    body: Vec<u8>,
    seen: RefCell<Vec<SeenRequest>>,
}

impl Canned {
    fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            body,
            seen: RefCell::default(),
        }
    }
}

#[async_trait(?Send)]
impl Requester for Canned {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        self.seen
            .borrow_mut()
            .push((verb.into(), path.into(), headers, body));
        Ok(Response {
            status: self.status,
            headers: vec![],
            body: self.body.clone(),
        })
    }
}

fn sid() -> ServiceId {
    ServiceId::from(Aci::from_uuid_bytes([0x11; 16]))
}

/// The error of a fetch that must fail (`PreKeyBundle` has no `Debug`).
fn fetch_err(
    f: impl std::future::Future<Output = Result<Vec<PreKeyBundle>, CoreError>>,
) -> CoreError {
    match block_on(f) {
        Ok(b) => panic!("expected an error, got {} bundles", b.len()),
        Err(e) => e,
    }
}

fn keys_body(remote: &Remote, only: Option<u32>) -> Vec<u8> {
    remote.keys_json(only).to_string().into_bytes()
}

#[test]
fn prekeys_unauth_sends_one_header() {
    let remote = block_on(Remote::new(&[1, 3]));
    let s = sid();
    for (access, expected) in [
        (
            key(),
            format!("Unidentified-Access-Key:{}", STANDARD.encode(KEY)),
        ),
        (
            token(),
            format!(
                "Group-Send-Token:{}",
                STANDARD.encode([0xfb, 0xff, 0x01, 0x02, 0x03, 0x04])
            ),
        ),
    ] {
        let chat = Canned::new(200, keys_body(&remote, None));
        let bundles = block_on(fetch_prekeys_unauth(&chat, &s, "*", &access)).unwrap();
        let devices: Vec<u32> = bundles
            .iter()
            .map(|b| u32::from(b.device_id().unwrap()))
            .collect();
        assert_eq!(devices, vec![1, 3]);
        let seen = chat.seen.borrow();
        assert_eq!(seen.len(), 1, "one request, no retry");
        let (verb, path, headers, body) = &seen[0];
        assert_eq!(verb, "GET");
        assert_eq!(path, &format!("/v2/keys/{}/*", s.service_id_string()));
        assert_eq!(headers, &vec![expected], "exactly the one access header");
        assert!(body.is_none());

        // One device.
        let chat = Canned::new(200, keys_body(&remote, Some(3)));
        let bundles = block_on(fetch_prekeys_unauth(&chat, &s, "3", &access)).unwrap();
        assert_eq!(bundles.len(), 1);
        assert_eq!(u32::from(bundles[0].device_id().unwrap()), 3);
        assert_eq!(
            chat.seen.borrow()[0].1,
            format!("/v2/keys/{}/3", s.service_id_string())
        );
    }
}

#[test]
fn prekeys_unauth_single_device_ignores_other_devices() {
    // A server answering more than asked for: only the asked device counts.
    let remote = block_on(Remote::new(&[1, 3]));
    let chat = Canned::new(200, keys_body(&remote, None));
    let bundles = block_on(fetch_prekeys_unauth(&chat, &sid(), "3", &key())).unwrap();
    assert_eq!(bundles.len(), 1);
    assert_eq!(u32::from(bundles[0].device_id().unwrap()), 3);
}

#[test]
fn prekeys_unauth_401_is_authfailed() {
    for access in [key(), token()] {
        let chat = Canned::new(401, b"{}".to_vec());
        let e = fetch_err(fetch_prekeys_unauth(&chat, &sid(), "*", &access));
        assert!(matches!(e, CoreError::AuthFailed(401)), "{e:?}");
        assert_eq!(chat.seen.borrow().len(), 1, "not retried");
    }
}

#[test]
fn prekeys_unauth_maps_other_statuses_to_fixed_errors() {
    let s = sid();
    let chat = Canned::new(404, vec![]);
    let e = fetch_err(fetch_prekeys_unauth(&chat, &s, "*", &key()));
    assert!(
        matches!(&e, CoreError::Protocol(m) if m == "recipient not found"),
        "{e:?}"
    );
    // A single device that is gone: no bundle (as the authenticated fetch).
    let chat = Canned::new(404, vec![]);
    assert!(
        block_on(fetch_prekeys_unauth(&chat, &s, "2", &key()))
            .unwrap()
            .is_empty()
    );
    let (_, b64) = key().header();
    for status in [400, 403, 429, 500, 503] {
        let chat = Canned::new(status, b"secret body".to_vec());
        let e = fetch_err(fetch_prekeys_unauth(&chat, &s, "*", &key()));
        assert!(
            matches!(&e, CoreError::Network(m) if m == "unauthenticated pre-key fetch failed"),
            "{e:?}"
        );
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(&s.service_id_string()));
        assert!(!shown.contains(b64.as_str()));
        assert!(!shown.contains("secret"));
        assert_eq!(chat.seen.borrow().len(), 1, "not retried");
    }
}

#[test]
fn prekeys_unauth_rejects_a_bad_device_selector() {
    for which in ["", "0", "128", "-1", "1 ", "abc", "**", "1/../x"] {
        let chat = Canned::new(200, vec![]);
        let e = fetch_err(fetch_prekeys_unauth(&chat, &sid(), which, &key()));
        assert!(matches!(e, CoreError::Protocol(_)), "{which:?}: {e:?}");
        assert!(chat.seen.borrow().is_empty(), "{which:?}: nothing sent");
    }
}

#[test]
fn prekeys_unauth_parses_strictly() {
    let remote = block_on(Remote::new(&[1]));
    let good: serde_json::Value = remote.keys_json(None);
    let mut bad = vec![];
    let mut v = good.clone();
    v["devices"][0]["deviceId"] = "1".into();
    bad.push(v);
    let mut v = good.clone();
    v["devices"][0]
        .as_object_mut()
        .unwrap()
        .remove("signedPreKey");
    bad.push(v);
    let mut v = good.clone();
    v["identityKey"] = "!!!".into();
    bad.push(v);
    let mut v = good.clone();
    v.as_object_mut().unwrap().remove("devices");
    bad.push(v);
    for body in bad {
        let chat = Canned::new(200, body.to_string().into_bytes());
        let e = fetch_err(fetch_prekeys_unauth(&chat, &sid(), "*", &key()));
        assert!(matches!(e, CoreError::Protocol(_)), "{e:?}");
    }
    let chat = Canned::new(200, b"not json".to_vec());
    assert!(block_on(fetch_prekeys_unauth(&chat, &sid(), "*", &key())).is_err());

    // Padded base64 is accepted as well as unpadded.
    let pad = |s: &str| {
        let mut s = s.to_owned();
        while !s.len().is_multiple_of(4) {
            s.push('=');
        }
        s
    };
    let mut v = good.clone();
    let ik = pad(v["identityKey"].as_str().unwrap());
    v["identityKey"] = ik.into();
    for k in ["signedPreKey", "pqPreKey", "preKey"] {
        let p = pad(v["devices"][0][k]["publicKey"].as_str().unwrap());
        v["devices"][0][k]["publicKey"] = p.into();
    }
    let chat = Canned::new(200, v.to_string().into_bytes());
    assert_eq!(
        block_on(fetch_prekeys_unauth(&chat, &sid(), "*", &key()))
            .unwrap()
            .len(),
        1
    );
}

// ---- retry rule: one reconnect before the write; after it, GET only ----

fn spawn_request(
    pool: &LocalPool,
    chat: &Rc<UnauthChat>,
    verb: &'static str,
) -> Rc<RefCell<Option<Result<Response, CoreError>>>> {
    let out = Rc::new(RefCell::new(None));
    let (c, o) = (chat.clone(), out.clone());
    pool.spawner()
        .spawn_local(async move {
            *o.borrow_mut() = Some(c.request(verb, "/x", vec![], Some(vec![1])).await);
        })
        .unwrap();
    out
}

#[test]
fn put_whose_socket_drops_mid_request_is_not_resent() {
    // The socket ends after the request was handed to it.
    let mut pool = LocalPool::new();
    let net = Net::new();
    net.hang.set(true);
    let chat = Rc::new(UnauthChat::new(connector(&net)));
    let out = spawn_request(&pool, &chat, "PUT");
    pool.run_until_stalled();
    net.kill(0);
    pool.run_until_stalled();
    assert!(is_unavailable(out.borrow().as_ref().unwrap()));
    assert_eq!(net.conns_used(), vec![0], "no second request");
    assert_eq!(net.connects.get(), 1, "no reconnect");

    // The request fails on the socket at once: no second request either.
    let net = Net::new();
    net.broken.borrow_mut().insert(0);
    let chat = UnauthChat::new(connector(&net));
    let r = block_on(chat.request("PUT", "/x", vec![], Some(vec![1])));
    assert!(is_unavailable(&r));
    assert_eq!(net.conns_used(), vec![0]);
    assert_eq!(net.connects.get(), 1);
}

#[test]
fn get_whose_socket_drops_mid_request_is_retried_once() {
    let mut pool = LocalPool::new();
    let net = Net::new();
    net.hang.set(true);
    let chat = Rc::new(UnauthChat::new(connector(&net)));
    let out = spawn_request(&pool, &chat, "GET");
    pool.run_until_stalled();
    net.kill(0);
    pool.run_until_stalled();
    assert_eq!(net.conns_used(), vec![0, 1], "one retry");
    net.kill(1);
    pool.run_until_stalled();
    assert!(is_unavailable(out.borrow().as_ref().unwrap()));
    assert_eq!(net.conns_used(), vec![0, 1], "only one");
}

#[test]
fn idle_socket_closed_by_server_is_replaced_before_use() {
    // A PUT never goes out on a socket that already ended.
    let net = Net::new();
    let chat = UnauthChat::new(connector(&net));
    get(&chat).unwrap();
    net.kill(0);
    let r = block_on(chat.request("PUT", "/x", vec![], Some(vec![1]))).unwrap();
    assert_eq!(r.body, vec![1]);
    assert_eq!(net.conns_used(), vec![0, 1]);
    assert!(chat.is_open());

    // The replacement does not use up the retry: a GET whose fresh socket
    // fails still gets its one reconnect.
    let net = Net::new();
    let chat = UnauthChat::new(connector(&net));
    get(&chat).unwrap();
    net.kill(0);
    net.broken.borrow_mut().insert(1);
    assert_eq!(get(&chat).unwrap().body, vec![2]);
    assert_eq!(net.conns_used(), vec![0, 1, 2]);
    assert_eq!(net.connects.get(), 3);

    // Nor for a connect failure before a PUT.
    let net = Net::new();
    let chat = UnauthChat::new(connector(&net));
    get(&chat).unwrap();
    net.kill(0);
    net.fail_connects.set(1);
    let r = block_on(chat.request("PUT", "/x", vec![], Some(vec![1]))).unwrap();
    assert_eq!(r.body, vec![2]);
    assert_eq!(net.conns_used(), vec![0, 2]);
}
