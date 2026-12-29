// SPDX-License-Identifier: AGPL-3.0-only

//! Client tests against a fake Signal server: every connection the client
//! opens is a real TLS 1.3 + WebSocket session (test roots) to an in-process
//! server that plays the provisioning, link, key and message endpoints.

// The fake server's state is shared through RefCells that are never borrowed
// across awaits by more than one task at a time (single-threaded executor).
#![allow(clippy::await_holding_refcell_ref)]

use super::*;
use crate::chat::proto::{WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage};
use crate::net::tls::Roots;
use crate::receive::{NS_CONV, msg_ns};
use crate::store::MemoryBackend;
use crate::store::crypto::TEST_PARAMS;
use crate::testutil::{FakeClock, FakeServer, Pipe, Pki, header, make_pki, pipe};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use futures::StreamExt;
use futures::channel::mpsc;
use futures::executor::{LocalPool, LocalSpawner};
use futures::task::LocalSpawnExt;
use libsignal_core::Aci;
use libsignal_protocol::IdentityKeyPair;
use prost::Message as _;
use rand_core09::RngCore;
use serde_json::{Value, json};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

const T0: u64 = 1_800_000_000_000;
const OUR_DEVICE: u32 = 2;
const PASS: &str = "correct horse";
const CDN_HOST: &str = "cdn2.signal.org";
/// cdn 0 (profile and group pictures).
const CDN0_HOST: &str = "cdn.signal.org";
/// Signal server time in `X-Signal-Timestamp` of transfer-archive answers.
const SERVER_NOW: u64 = 1_800_000_123_456;

mod actions;
mod calls;
mod compose;
mod emoji;
mod notify;
mod pictures;
mod receipts;
mod storage;
mod text_send;
mod typing;
mod vault;
pub(crate) mod vaultkit;

/// A random ACI that Desktop's `isAciString` accepts (version 4), so it
/// can be pinned ([`crate::storage_service::pinned::is_pin_id`]).
fn random_aci() -> Aci {
    let mut b = [0u8; 16];
    SystemRng.fill_bytes(&mut b);
    Aci::from(uuid::Builder::from_random_bytes(b).into_uuid())
}

/// A request the client made: (verb, path, headers, body).
type Seen = (String, String, Vec<String>, Vec<u8>);

/// What the fake server saw and how it should behave.
#[derive(Default)]
struct World {
    /// (host, clock time) of every transport the client opened.
    opens: RefCell<Vec<(String, u64)>>,
    /// Fail this many upcoming opens.
    fail_opens: Cell<usize>,
    /// Answer authenticated upgrades with this status instead of 101.
    reject_auth: Cell<Option<u16>>,
    /// Close accepted authenticated sockets right after the upgrade.
    drop_auth: Cell<bool>,
    /// Close an authenticated socket once its push channel ends.
    close_on_push_end: Cell<bool>,
    /// Upgrade heads per path.
    heads: RefCell<Vec<String>>,
    /// Provision envelopes queued by the test's onUrl.
    envelopes: RefCell<Option<mpsc::UnboundedReceiver<Vec<u8>>>>,
    /// Server pushes for the next authenticated socket.
    pushes: RefCell<Option<mpsc::UnboundedReceiver<WebSocketRequestMessage>>>,
    /// Requests the client made: (verb, path, headers, body).
    requests: RefCell<Vec<Seen>>,
    /// Acks the client sent for pushed requests: (id, status).
    acks: RefCell<Vec<(u64, u32)>>,
    /// `GET /v2/keys?identity=…` answers: identity -> (count, pqCount).
    counts: RefCell<HashMap<String, (u64, u64)>>,
    /// Answer for `PUT /v1/devices/link` (status, body).
    link_answer: RefCell<Option<(u16, Value)>>,
    /// Our ACI identity public key (for the own-device key answer).
    our_identity: RefCell<Option<String>>,
    /// Pre-key bundles of other accounts: service id -> `GET /v2/keys/{sid}/*` body.
    recipients: RefCell<HashMap<String, Value>>,
    /// CDN blobs by request path: (status, body). Unknown paths answer 404.
    cdn: RefCell<HashMap<String, (u16, Vec<u8>)>>,
    /// While set, CDN connections wait for this gate before answering.
    cdn_gate: RefCell<Option<Rc<Gate>>>,
    /// Gated CDN connections whose client side went away before the gate opened.
    cdn_closed: Cell<usize>,
    /// Paths of every CDN request, in order.
    cdn_paths: RefCell<Vec<String>>,
    /// Runs whenever the client opens a CDN transport.
    cdn_open_hook: RefCell<Option<Box<dyn Fn()>>>,
    /// Raw CDN answers by request path (sent as they are, before `cdn`).
    cdn_raw: RefCell<HashMap<String, Vec<u8>>>,
    /// Answers to `GET /v1/devices/transfer_archive?…`, in order: (status,
    /// body). When none is left, the request is held (a long poll).
    transfer: RefCell<std::collections::VecDeque<(u16, Vec<u8>)>>,
    /// `X-Signal-Timestamp` of transfer-archive answers (default
    /// [`SERVER_NOW`]).
    transfer_ts: Cell<Option<u64>>,
    /// When set, `GET /v1/keepalive` answers 200 with this
    /// `X-Signal-Timestamp` (Signal-Server stamps every response).
    keepalive_ts: Cell<Option<u64>>,
    /// While set, `GET /v2/keys/<our own account>/*` answers this status
    /// (500: a network error; 404: a protocol error) and a read sync to our
    /// own devices fails.
    own_keys_status: Cell<Option<u16>>,
    /// The next this many own-key fetches answer this status (then normal).
    own_keys_fail_next: Cell<(u16, usize)>,
    /// Accounts the server does not know: their key fetches answer 404.
    unregistered: RefCell<std::collections::HashSet<String>>,
    /// While set, `PUT /v1/messages/…` with `urgent: false` (receipts)
    /// answers this status.
    fail_not_urgent: Cell<Option<u16>>,
    /// Chat sockets without an `Authorization` header (link, sealed
    /// sender) whose client side went away.
    unauth_ended: Cell<usize>,
    /// cdn2 uploads: the blob as the fake CDN persisted it.
    uploaded: RefCell<Vec<u8>>,
    /// Upload requests (method and path), in order.
    upload_log: RefCell<Vec<String>>,
    /// `GET /v1/profile/{aci}/…` answers by ACI service id: (status, body).
    /// Unknown ACIs answer 404.
    profiles: RefCell<HashMap<String, (u16, Value)>>,
    /// The fake `storage.signal.org` ([`storage_server`]).
    storage: StorageWorld,
    /// While set, requests to this path are held unanswered (in
    /// [`World::held`]); once cleared, they are answered at the socket's
    /// next event (a push, say).
    /// Held requests still unanswered when the socket loop ends are
    /// dropped silently.
    hold_path: RefCell<Option<String>>,
    /// Requests held by [`World::hold_path`], in order.
    held: RefCell<Vec<WebSocketRequestMessage>>,
}

/// What the fake storage host runs once before an answer (the phone acts
/// in between).
type StorageHook = Box<dyn Fn(&World)>;

/// The fake storage service: off (credentials answer 404) unless `on`.
#[derive(Default)]
struct StorageWorld {
    /// `GET /v1/storage/auth` answers [`STORAGE_USER`] / [`STORAGE_PASSWORD`].
    on: Cell<bool>,
    /// The account's manifest (`None`: 404).
    manifest: RefCell<Option<crate::storage_service::proto::StorageManifest>>,
    /// Records by storage id.
    items: RefCell<HashMap<Vec<u8>, crate::storage_service::proto::StorageItem>>,
    /// Every request: (request line, head, body).
    log: RefCell<Vec<(String, String, Vec<u8>)>>,
    /// While set, answers wait for this gate.
    gate: RefCell<Option<Rc<Gate>>>,
    /// The gate holds only `PUT /v1/storage/read`.
    gate_reads_only: Cell<bool>,
    /// The gate holds only `PUT /v1/storage/` (the write).
    gate_writes_only: Cell<bool>,
    /// Every `PUT /v1/storage/` the client sent, decoded, in order.
    writes: RefCell<Vec<crate::storage_service::proto::WriteOperation>>,
    /// Taken and run once before a write is answered (the phone writes in
    /// between).
    before_write: RefCell<Option<StorageHook>>,
    /// Taken and run once before `GET /v1/storage/manifest` (the latest)
    /// is answered.
    before_latest: RefCell<Option<StorageHook>>,
    /// While set, every write answers this status (nothing written).
    write_status: Cell<Option<u16>>,
}

/// The fake storage credentials.
const STORAGE_USER: &str = "storage-user-1";
const STORAGE_PASSWORD: &str = "storage-secret-pw-77";

impl World {
    fn requests_to(&self, verb: &str, path: &str) -> Vec<(Vec<String>, Vec<u8>)> {
        self.requests
            .borrow()
            .iter()
            .filter(|r| r.0 == verb && r.1 == path)
            .map(|r| (r.2.clone(), r.3.clone()))
            .collect()
    }
}

fn response(id: u64, status: u16, body: Vec<u8>) -> WebSocketMessage {
    WebSocketMessage {
        r#type: Some(2),
        request: None,
        response: Some(WebSocketResponseMessage {
            id: Some(id),
            status: Some(status.into()),
            message: Some("OK".into()),
            headers: vec![],
            body: Some(body),
        }),
    }
}

fn request(
    id: u64,
    verb: &str,
    path: &str,
    headers: Vec<String>,
    body: Vec<u8>,
) -> WebSocketMessage {
    WebSocketMessage {
        r#type: Some(1),
        request: Some(WebSocketRequestMessage {
            verb: Some(verb.into()),
            path: Some(path.into()),
            body: Some(body),
            headers,
            id: Some(id),
        }),
        response: None,
    }
}

fn upgrade_ok(s: &mut FakeServer, head: &str) {
    let key = header(head, "sec-websocket-key").unwrap();
    let accept = crate::net::ws::accept_key(&key);
    s.write_plain(
        format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        .as_bytes(),
    );
}

/// Every connection: dispatch on the upgrade path.
async fn server(w: Rc<World>, mut s: FakeServer) {
    let head = s.read_http_head().await;
    w.heads.borrow_mut().push(head.clone());
    if head.starts_with("GET /v1/websocket/provisioning/ HTTP/1.1") {
        upgrade_ok(&mut s, &head);
        provisioning(w, s).await;
    } else {
        assert!(head.starts_with("GET /v1/websocket/ HTTP/1.1"), "{head}");
        let authed = header(&head, "authorization").is_some();
        chat_socket(w.clone(), s, head).await;
        if !authed {
            w.unauth_ended.set(w.unauth_ended.get() + 1);
        }
    }
}

async fn provisioning(w: Rc<World>, mut s: FakeServer) {
    s.send_msg(request(
        1,
        "PUT",
        "/v1/address",
        vec![],
        crate::provision::proto::ProvisioningAddress {
            address: Some("prov-addr".into()),
        }
        .encode_to_vec(),
    ));
    let ack = s.read_msg().await.unwrap().response.unwrap();
    assert_eq!((ack.id, ack.status), (Some(1), Some(200)));
    let mut rx = w.envelopes.borrow_mut().take().expect("envelope channel");
    let Some(env) = rx.next().await else { return };
    s.send_msg(request(2, "PUT", "/v1/message", vec![], env));
    // A client that gave up (lock while the QR was shown) is gone by now.
    let Some(ack) = s.read_msg().await else {
        return;
    };
    let ack = ack.response.unwrap();
    assert_eq!((ack.id, ack.status), (Some(2), Some(200)));
    assert!(s.read_ws().await.is_none(), "client closes");
}

/// Answer one client request on an authenticated or link socket.
fn answer(w: &World, s: &mut FakeServer, r: WebSocketRequestMessage) {
    let (verb, path) = (r.verb.clone().unwrap(), r.path.clone().unwrap());
    let body = r.body.clone().unwrap_or_default();
    w.requests
        .borrow_mut()
        .push((verb.clone(), path.clone(), r.headers.clone(), body.clone()));
    let id = r.id.unwrap();
    if verb == "GET" && path.starts_with("/v1/devices/transfer_archive?") {
        // Nothing queued: the long poll stays open.
        let Some((status, body)) = w.transfer.borrow_mut().pop_front() else {
            return;
        };
        let mut m = response(id, status, body);
        if let Some(r) = m.response.as_mut() {
            let ts = w.transfer_ts.get().unwrap_or(SERVER_NOW);
            r.headers = vec![format!("X-Signal-Timestamp:{ts}")];
        }
        s.send_msg(m);
        return;
    }
    if verb == "GET"
        && path == "/v1/keepalive"
        && let Some(ts) = w.keepalive_ts.get()
    {
        let mut m = response(id, 200, vec![]);
        if let Some(r) = m.response.as_mut() {
            r.headers = vec![format!("X-Signal-Timestamp:{ts}")];
        }
        s.send_msg(m);
        return;
    }
    let (status, out): (u16, Value) = match (verb.as_str(), path.as_str()) {
        ("GET", "/v1/storage/auth") if w.storage.on.get() => (
            200,
            json!({"username": STORAGE_USER, "password": STORAGE_PASSWORD}),
        ),
        ("PUT", "/v1/devices/link") => w.link_answer.borrow().clone().unwrap_or((500, json!({}))),
        ("GET", p) if p.starts_with("/v1/profile/") => {
            let aci = p["/v1/profile/".len()..]
                .split('/')
                .next()
                .unwrap_or_default();
            w.profiles
                .borrow()
                .get(aci)
                .cloned()
                .unwrap_or((404, json!({})))
        }
        ("GET", p) if p.starts_with("/v2/keys?identity=") => {
            let which = &p["/v2/keys?identity=".len()..];
            let (c, pq) = w.counts.borrow().get(which).copied().unwrap_or((100, 100));
            (200, json!({"count": c, "pqCount": pq}))
        }
        ("PUT", p) if p.starts_with("/v2/keys?identity=") => (200, json!({})),
        ("PUT", p)
            if p.starts_with("/v1/messages/")
                && w.fail_not_urgent.get().is_some()
                && serde_json::from_slice::<Value>(&body)
                    .is_ok_and(|v| v["urgent"] == json!(false)) =>
        {
            (w.fail_not_urgent.get().unwrap(), json!({}))
        }
        ("PUT", p) if p.starts_with("/v1/messages/") => (200, json!({})),
        ("GET", p)
            if p.starts_with("/v2/keys/") && p.ends_with("/*") && {
                let sid = &p["/v2/keys/".len()..p.len() - 2];
                w.unregistered.borrow().contains(sid)
            } =>
        {
            (404, json!({}))
        }
        ("GET", p) if p.starts_with("/v4/attachments/form/upload?") => (
            200,
            serde_json::from_str(&crate::upload::tests::cdn2_json()).unwrap(),
        ),
        ("GET", p)
            if p.starts_with("/v2/keys/") && p.ends_with("/*") && {
                let sid = &p["/v2/keys/".len()..p.len() - 2];
                w.recipients.borrow().contains_key(sid)
            } =>
        {
            let sid = &p["/v2/keys/".len()..p.len() - 2];
            (200, w.recipients.borrow()[sid].clone())
        }
        ("GET", p) if p.starts_with("/v2/keys/") && w.own_keys_status.get().is_some() => {
            (w.own_keys_status.get().unwrap(), json!({}))
        }
        ("GET", p) if p.starts_with("/v2/keys/") && w.own_keys_fail_next.get().1 > 0 => {
            let (status, n) = w.own_keys_fail_next.get();
            w.own_keys_fail_next.set((status, n - 1));
            (status, json!({}))
        }
        // Our own account: no other device registered.
        ("GET", p) if p.starts_with("/v2/keys/") => (
            200,
            json!({"identityKey": w.our_identity.borrow().clone().unwrap(), "devices": []}),
        ),
        _ => (404, json!({})),
    };
    s.send_msg(response(id, status, out.to_string().into_bytes()));
}

async fn chat_socket(w: Rc<World>, mut s: FakeServer, head: String) {
    let authed = header(&head, "authorization").is_some();
    if authed && let Some(status) = w.reject_auth.get() {
        s.write_plain(format!("HTTP/1.1 {status} No\r\nContent-Length: 0\r\n\r\n").as_bytes());
        let _ = s.fill().await;
        return;
    }
    upgrade_ok(&mut s, &head);
    if authed && w.drop_auth.get() {
        s.flush();
        return; // vanish without close_notify
    }
    let mut pushes = if authed {
        w.pushes.borrow_mut().take()
    } else {
        None
    };
    loop {
        let next = {
            let read = s.read_msg();
            futures::pin_mut!(read);
            match pushes.as_mut() {
                Some(p) => {
                    let push = p.next();
                    match futures::future::select(read, push).await {
                        futures::future::Either::Left((m, _)) => Ok(m),
                        futures::future::Either::Right((p, _)) => Err(p),
                    }
                }
                None => Ok(read.await),
            }
        };
        match next {
            Ok(None) => return,
            Ok(Some(m)) => {
                if let Some(r) = m.request {
                    if w.hold_path.borrow().as_deref() == r.path.as_deref() {
                        w.held.borrow_mut().push(r);
                    } else {
                        answer(&w, &mut s, r);
                    }
                } else if let Some(r) = m.response {
                    w.acks.borrow_mut().push((r.id.unwrap(), r.status.unwrap()));
                }
            }
            Err(Some(p)) => s.send_msg(WebSocketMessage {
                r#type: Some(1),
                request: Some(p),
                response: None,
            }),
            Err(None) if w.close_on_push_end.get() => return,
            Err(None) => pushes = None,
        }
        if w.hold_path.borrow().is_none() {
            let held = std::mem::take(&mut *w.held.borrow_mut());
            for r in held {
                answer(&w, &mut s, r);
            }
        }
    }
}

/// A cdn2 resumable upload request (`POST` start, `PUT` of the whole
/// blob): the blob is kept in [`World::uploaded`].
async fn cdn_upload(w: &World, s: &mut FakeServer, head: &str) {
    let line = head.lines().next().unwrap_or_default().to_owned();
    w.upload_log.borrow_mut().push(line.clone());
    let reply = |s: &mut FakeServer, status: u16, extra: &str| {
        s.write_plain(
            format!("HTTP/1.1 {status} X\r\n{extra}Content-Length: 0\r\n\r\n").as_bytes(),
        );
    };
    if line.starts_with("POST ") {
        // A new upload session: a fresh blob.
        w.uploaded.borrow_mut().clear();
        reply(
            s,
            201,
            "Location: https://cdn2.signal.org/upload/session?upload_id=s1\r\n",
        );
        return;
    }
    let len: usize = header(head, "content-length").map_or(0, |v| v.parse().unwrap());
    let range = header(head, "content-range").unwrap_or_default();
    if len == 0 {
        // An offset query: whatever is persisted.
        let n = w.uploaded.borrow().len();
        if n == 0 {
            reply(s, 308, "");
        } else {
            reply(s, 308, &format!("Range: bytes=0-{}\r\n", n - 1));
        }
        return;
    }
    let Some(body) = s.read_exact(len).await else {
        return;
    };
    w.uploaded.borrow_mut().extend_from_slice(&body);
    let total: usize = range.rsplit('/').next().unwrap().parse().unwrap();
    if w.uploaded.borrow().len() == total {
        reply(s, 200, "");
    } else {
        let n = w.uploaded.borrow().len();
        reply(s, 308, &format!("Range: bytes=0-{}\r\n", n - 1));
    }
}

/// One CDN request: `GET <path>`, answered from [`World::cdn`] (uploads go
/// to [`cdn_upload`]).
async fn cdn_server(w: Rc<World>, mut s: FakeServer) {
    let head = s.read_http_head().await;
    if head.starts_with("POST ") || head.starts_with("PUT ") {
        cdn_upload(&w, &mut s, &head).await;
        return;
    }
    let gate = w.cdn_gate.borrow().clone();
    if let Some(g) = gate {
        let opened = futures::future::poll_fn(|cx| {
            if g.open.get() {
                std::task::Poll::Ready(())
            } else {
                g.wakers.borrow_mut().push(cx.waker().clone());
                std::task::Poll::Pending
            }
        });
        // `fill` returns false once the client dropped its transport.
        let closed = async { while s.fill().await {} };
        futures::pin_mut!(opened, closed);
        if let futures::future::Either::Right(_) = futures::future::select(opened, closed).await {
            w.cdn_closed.set(w.cdn_closed.get() + 1);
            return;
        }
    }
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    w.cdn_paths.borrow_mut().push(path.clone());
    let raw = w.cdn_raw.borrow().get(&path).cloned();
    if let Some(raw) = raw {
        s.write_plain(&raw);
        // Keep the tunnel open until the client goes.
        while s.fill().await {}
        return;
    }
    let (status, body) = w.cdn.borrow().get(&path).cloned().unwrap_or((404, vec![]));
    let mut resp = format!(
        "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    resp.extend_from_slice(&body);
    s.write_plain(&resp);
}

/// One `storage.signal.org` request, answered from [`World::storage`]
/// (with `X-Signal-Timestamp`, as the server does).
async fn storage_server(w: Rc<World>, mut s: FakeServer) {
    use crate::storage_service::proto;
    let head = s.read_http_head().await;
    let len: usize = header(&head, "content-length").map_or(0, |v| v.parse().unwrap());
    let body = s.read_exact(len).await.unwrap_or_default();
    let line = head.lines().next().unwrap_or_default().to_owned();
    w.storage
        .log
        .borrow_mut()
        .push((line.clone(), head.clone(), body.clone()));
    let held = if w.storage.gate_reads_only.get() {
        line.starts_with("PUT /v1/storage/read ")
    } else if w.storage.gate_writes_only.get() {
        line.starts_with("PUT /v1/storage/ ")
    } else {
        true
    };
    let gate = w.storage.gate.borrow().clone().filter(|_| held);
    if let Some(g) = gate {
        futures::future::poll_fn(|cx| {
            if g.open.get() {
                std::task::Poll::Ready(())
            } else {
                g.wakers.borrow_mut().push(cx.waker().clone());
                std::task::Poll::Pending
            }
        })
        .await;
    }
    let mut parts = line.split(' ');
    let (method, path) = (parts.next().unwrap(), parts.next().unwrap());
    if (method, path) == ("PUT", "/v1/storage/") {
        let op = proto::WriteOperation::decode(&body[..]).unwrap();
        w.storage.writes.borrow_mut().push(op.clone());
        let hook = w.storage.before_write.borrow_mut().take();
        if let Some(hook) = hook {
            hook(&w);
        }
    }
    if (method, path) == ("GET", "/v1/storage/manifest") {
        let hook = w.storage.before_latest.borrow_mut().take();
        if let Some(hook) = hook {
            hook(&w);
        }
    }
    let manifest = w.storage.manifest.borrow().clone();
    let (status, out) = match (method, path) {
        ("GET", "/v1/storage/manifest") => match manifest {
            Some(m) => (200, m.encode_to_vec()),
            None => (404, vec![]),
        },
        ("GET", p) if p.starts_with("/v1/storage/manifest/version/") => {
            let after: u64 = p.rsplit('/').next().unwrap().parse().unwrap();
            match manifest {
                Some(m) if m.version > after => (200, m.encode_to_vec()),
                Some(_) => (204, vec![]),
                None => (404, vec![]),
            }
        }
        ("PUT", "/v1/storage/read") => {
            let op = proto::ReadOperation::decode(&body[..]).unwrap();
            let items = w.storage.items.borrow();
            let found = op
                .read_key
                .iter()
                .filter_map(|k| items.get(k).cloned())
                .collect();
            (200, proto::StorageItems { items: found }.encode_to_vec())
        }
        // The write: only on top of the current manifest (else 409 with
        // it, as the server answers).
        ("PUT", "/v1/storage/") => {
            let op = w.storage.writes.borrow().last().cloned().unwrap();
            let current = manifest.as_ref().map_or(0, |m| m.version);
            let next = op.manifest.clone().unwrap_or_default();
            if let Some(status) = w.storage.write_status.get() {
                (status, vec![])
            } else if next.version != current + 1 {
                (409, manifest.map(|m| m.encode_to_vec()).unwrap_or_default())
            } else {
                let mut items = w.storage.items.borrow_mut();
                for k in &op.delete_key {
                    items.remove(k);
                }
                for i in op.insert_item {
                    items.insert(i.key.clone(), i);
                }
                *w.storage.manifest.borrow_mut() = Some(next);
                (200, vec![])
            }
        }
        _ => (405, vec![]),
    };
    let mut resp = format!(
        "HTTP/1.1 {status} X\r\nX-Signal-Timestamp: {SERVER_NOW}\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n\r\n",
        out.len()
    )
    .into_bytes();
    resp.extend_from_slice(&out);
    s.write_plain(&resp);
}

#[derive(Clone)]
struct Factory {
    world: Rc<World>,
    clock: FakeClock,
    pki: Rc<Pki>,
    /// Certificate for [`CDN_HOST`].
    cdn_pki: Rc<Pki>,
    /// Certificate for [`CDN0_HOST`].
    cdn0_pki: Rc<Pki>,
    /// Certificate for `storage.signal.org`.
    storage_pki: Rc<Pki>,
    spawner: LocalSpawner,
}

#[async_trait(?Send)]
impl TransportFactory for Factory {
    type Transport = Pipe;
    async fn open(&self, host: &str) -> Result<Pipe, CoreError> {
        self.world
            .opens
            .borrow_mut()
            .push((host.to_owned(), self.clock.now_ms()));
        if self.world.fail_opens.get() > 0 {
            self.world.fail_opens.set(self.world.fail_opens.get() - 1);
            return Err(CoreError::Network("relay refused".into()));
        }
        let (c, s) = pipe();
        if host == CDN_HOST || host == CDN0_HOST {
            if let Some(hook) = &*self.world.cdn_open_hook.borrow() {
                hook();
            }
            let pki = if host == CDN_HOST {
                &self.cdn_pki
            } else {
                &self.cdn0_pki
            };
            let srv = FakeServer::new(pki, s);
            self.spawner
                .spawn_local(cdn_server(self.world.clone(), srv))
                .unwrap();
            return Ok(c);
        }
        if host == crate::net::storage_host::STORAGE_HOST {
            let srv = FakeServer::new(&self.storage_pki, s);
            self.spawner
                .spawn_local(storage_server(self.world.clone(), srv))
                .unwrap();
            return Ok(c);
        }
        let srv = FakeServer::new(&self.pki, s);
        self.spawner
            .spawn_local(server(self.world.clone(), srv))
            .unwrap();
        Ok(c)
    }
}

/// A backend operation and its physical key (empty for `flush`).
type Op = (&'static str, Vec<u8>);

/// Memory backend whose operations can yield once (to interleave tasks) or
/// be held at the n-th operation on one physical key.
#[derive(Clone, Default)]
struct TestBackend {
    inner: MemoryBackend,
    yield_ops: Rc<Cell<bool>>,
    gate: Rc<Gate>,
    /// Holds the n-th `flush` (watch key `FLUSH_KEY`).
    flush_gate: Rc<Gate>,
    /// The next `put` of this physical key fails (once).
    fail_put: Rc<RefCell<Option<Vec<u8>>>>,
    /// That failure is a vault protocol error (as `vault_err` maps
    /// `ErrorKind::Protocol`), not a storage error.
    fail_put_protocol: Rc<Cell<bool>>,
    /// Completed `flush` calls (vault commits in production).
    flushes: Rc<Cell<usize>>,
    /// `put`/`delete` (with the physical key) and `flush`, in order.
    ops: Rc<RefCell<Vec<Op>>>,
    /// Every scanned prefix, in order.
    scans: Rc<RefCell<Vec<Vec<u8>>>>,
    /// A scan of a prefix overlapping this one fails (and is counted).
    forbid_scan: Rc<RefCell<Option<Vec<u8>>>>,
    forbidden_scans: Rc<Cell<usize>>,
    /// Every `get` of this physical key fails (a storage outage).
    fail_get: Rc<RefCell<Option<Vec<u8>>>>,
    /// Every `get`, by physical key, in order.
    gets: Rc<RefCell<Vec<Vec<u8>>>>,
    /// Every `flush` (a vault commit) fails while set.
    fail_flush: Rc<Cell<bool>>,
    /// The next `delete` of this physical key fails (once).
    fail_delete: Rc<RefCell<Option<Vec<u8>>>>,
    /// The vault client's RAM cache, modelled (see [`TestBackend::cold_cache`]):
    /// the physical keys whose value (or absence) the client knows. A `get`
    /// or `put_if_absent` of another key, and every scan, is a relay round
    /// trip. `None`: no model.
    cache: Rc<RefCell<Option<std::collections::BTreeSet<Vec<u8>>>>>,
    /// Whether a lock that no round trip may be made under is held now.
    locked: Rc<RefCell<Option<LockProbe>>>,
    /// The round trips made while `locked` said yes: the physical key (a
    /// scan: its prefix).
    rpcs_locked: Rc<RefCell<Vec<Vec<u8>>>>,
    /// Single round trips (`get`, `put_if_absent`, scans), cache model only.
    rpcs: Rc<Cell<usize>>,
    /// `prefetch` round trips (at most `PREFETCH_IN_FLIGHT` keys each).
    prefetch_rounds: Rc<Cell<usize>>,
    /// The keys `prefetch` asked the relay for, in order.
    prefetched: Rc<RefCell<Vec<Vec<u8>>>>,
}

/// See [`TestBackend::locked`].
type LockProbe = Box<dyn Fn() -> bool>;

#[derive(Default)]
struct Gate {
    watch: RefCell<Option<(Vec<u8>, usize)>>,
    seen: Cell<usize>,
    held: Cell<bool>,
    open: Cell<bool>,
    wakers: RefCell<Vec<std::task::Waker>>,
}

impl TestBackend {
    /// Start modelling the vault client's RAM cache, empty (a cold cache),
    /// with round trips under a lock told by `locked`.
    fn cold_cache(&self, locked: LockProbe) {
        *self.cache.borrow_mut() = Some(Default::default());
        *self.locked.borrow_mut() = Some(locked);
        self.rpcs_locked.borrow_mut().clear();
        self.rpcs.set(0);
        self.prefetch_rounds.set(0);
        self.prefetched.borrow_mut().clear();
    }

    /// A single read of `k` (`known`: one the cache may answer).
    fn read_point(&self, k: &[u8], known: bool) {
        let mut cache = self.cache.borrow_mut();
        let Some(cache) = cache.as_mut() else {
            return;
        };
        if cache.insert(k.to_vec()) || !known {
            self.rpcs.set(self.rpcs.get() + 1);
            if self.locked.borrow().as_ref().is_some_and(|f| f()) {
                self.rpcs_locked.borrow_mut().push(k.to_vec());
            }
        }
    }

    /// A write of `k`: the client knows it from now on.
    fn write_point(&self, k: &[u8]) {
        if let Some(cache) = self.cache.borrow_mut().as_mut() {
            cache.insert(k.to_vec());
        }
    }
}

impl Gate {
    fn release(&self) {
        self.open.set(true);
        for w in self.wakers.borrow_mut().drain(..) {
            w.wake();
        }
    }
}

/// The watch key of [`TestBackend::flush_gate`].
const FLUSH_KEY: &[u8] = b"flush";

impl TestBackend {
    async fn before(&self, k: &[u8]) {
        self.hold(&self.gate, k).await;
    }

    async fn hold(&self, gate: &Gate, k: &[u8]) {
        if self.yield_ops.get() {
            let mut yielded = false;
            futures::future::poll_fn(|cx| {
                if yielded {
                    std::task::Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                }
            })
            .await;
        }
        let hit = match &*gate.watch.borrow() {
            Some((wk, n)) if wk.as_slice() == k => {
                let seen = gate.seen.get();
                gate.seen.set(seen + 1);
                seen == *n
            }
            _ => false,
        };
        if hit {
            gate.held.set(true);
            futures::future::poll_fn(|cx| {
                if gate.open.get() {
                    std::task::Poll::Ready(())
                } else {
                    gate.wakers.borrow_mut().push(cx.waker().clone());
                    std::task::Poll::Pending
                }
            })
            .await;
            gate.held.set(false);
        }
    }
}

#[async_trait(?Send)]
impl KvBackend for TestBackend {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.before(k).await;
        self.gets.borrow_mut().push(k.to_vec());
        self.read_point(k, true);
        if self.fail_get.borrow().as_deref() == Some(k) {
            return Err(CoreError::Storage("injected outage".into()));
        }
        self.inner.get(k).await
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        self.before(k).await;
        let fail = self.fail_put.borrow().as_deref() == Some(k);
        if fail {
            self.fail_put.borrow_mut().take();
            if self.fail_put_protocol.get() {
                return Err(CoreError::Protocol("protocol error: injected".into()));
            }
            return Err(CoreError::Storage("injected failure".into()));
        }
        self.ops.borrow_mut().push(("put", k.to_vec()));
        self.write_point(k);
        self.inner.put(k, v).await
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        self.before(k).await;
        self.read_point(k, true);
        self.inner.put_if_absent(k, v).await
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.before(k).await;
        if self.fail_delete.borrow().as_deref() == Some(k) {
            self.fail_delete.borrow_mut().take();
            return Err(CoreError::Storage("injected failure".into()));
        }
        self.ops.borrow_mut().push(("delete", k.to_vec()));
        self.write_point(k);
        self.inner.delete(k).await
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.before(p).await;
        self.scans.borrow_mut().push(p.to_vec());
        self.read_point(p, false);
        let forbidden = self
            .forbid_scan
            .borrow()
            .as_ref()
            .is_some_and(|f| f.starts_with(p) || p.starts_with(f));
        if forbidden {
            self.forbidden_scans.set(self.forbidden_scans.get() + 1);
            return Err(CoreError::Storage("scan of a forbidden namespace".into()));
        }
        self.inner.scan_prefix(p).await
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.inner.clear().await
    }
    async fn flush(&self) -> Result<(), CoreError> {
        self.hold(&self.flush_gate, FLUSH_KEY).await;
        if self.fail_flush.get() {
            return Err(CoreError::Storage("injected commit failure".into()));
        }
        self.flushes.set(self.flushes.get() + 1);
        self.ops.borrow_mut().push(("flush", vec![]));
        Ok(())
    }
    async fn prefetch(&self, keys: &[Vec<u8>]) -> Result<(), CoreError> {
        if let Some(cache) = self.cache.borrow_mut().as_mut() {
            let asked: Vec<Vec<u8>> = keys
                .iter()
                .filter(|k| cache.insert(k.to_vec()))
                .cloned()
                .collect();
            let rounds = asked.len().div_ceil(crate::store::PREFETCH_IN_FLIGHT);
            self.prefetched.borrow_mut().extend(asked);
            self.prefetch_rounds
                .set(self.prefetch_rounds.get() + rounds);
        }
        Ok(())
    }
}

type C = Client<TestBackend, Factory, FakeClock>;

struct Env {
    world: Rc<World>,
    clock: FakeClock,
    factory: Factory,
    backend: TestBackend,
}

fn env() -> (LocalPool, Env) {
    let pool = LocalPool::new();
    let world = Rc::new(World::default());
    let clock = FakeClock::default();
    clock.advance(T0);
    let factory = Factory {
        world: world.clone(),
        clock: clock.clone(),
        pki: Rc::new(make_pki(CHAT_HOST)),
        cdn_pki: Rc::new(make_pki(CDN_HOST)),
        cdn0_pki: Rc::new(make_pki(CDN0_HOST)),
        storage_pki: Rc::new(make_pki(crate::net::storage_host::STORAGE_HOST)),
        spawner: pool.spawner(),
    };
    let e = Env {
        world,
        clock,
        factory,
        backend: TestBackend::default(),
    };
    (pool, e)
}

impl Env {
    fn roots(&self) -> Roots {
        Roots::Custom(vec![
            self.factory.pki.ca_der.clone(),
            self.factory.cdn_pki.ca_der.clone(),
            self.factory.cdn0_pki.ca_der.clone(),
            self.factory.storage_pki.ca_der.clone(),
        ])
    }

    async fn create(&self) -> C {
        let c = Client::create_with_params(
            self.backend.clone(),
            self.factory.clone(),
            self.clock.clone(),
            PASS,
            TEST_PARAMS,
        )
        .await
        .unwrap();
        c.set_test_roots(self.roots());
        c
    }
}

/// The primary device's side of linking.
struct Phone {
    aci: Aci,
    aci_bytes: [u8; 16],
    pni_bytes: [u8; 16],
    aci_identity: IdentityKeyPair,
    pni_identity: IdentityKeyPair,
    /// `ephemeralBackupKey` for link-and-sync (absent by default).
    backup_key: Option<[u8; 32]>,
}

impl Phone {
    fn new() -> Self {
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        SystemRng.fill_bytes(&mut a);
        SystemRng.fill_bytes(&mut b);
        // A version-4 UUID, as real ACIs are (Desktop's `isValidUuid`
        // rejects others, e.g. as a pin of Note to Self).
        a[6] = (a[6] & 0x0f) | 0x40;
        a[8] = (a[8] & 0x3f) | 0x80;
        Self {
            aci: Aci::from_uuid_bytes(a),
            aci_bytes: a,
            pni_bytes: b,
            aci_identity: IdentityKeyPair::generate(&mut SystemRng),
            pni_identity: IdentityKeyPair::generate(&mut SystemRng),
            backup_key: None,
        }
    }

    /// Encrypt the ProvisionMessage to the public key in the link URL.
    fn envelope_for(&self, url: &str) -> Vec<u8> {
        let q = url.split_once('?').unwrap().1;
        let pub_key = q
            .split('&')
            .find_map(|kv| kv.strip_prefix("pub_key="))
            .unwrap();
        let pub_key = percent_encoding::percent_decode_str(pub_key)
            .decode_utf8()
            .unwrap()
            .replace(' ', "+");
        let key: [u8; 33] = STANDARD.decode(pub_key).unwrap().try_into().unwrap();
        let msg = crate::provision::proto::ProvisionMessage {
            aci_identity_key_public: Some(self.aci_identity.public_key().serialize().to_vec()),
            aci_identity_key_private: Some(self.aci_identity.private_key().serialize()),
            pni_identity_key_public: Some(self.pni_identity.public_key().serialize().to_vec()),
            pni_identity_key_private: Some(self.pni_identity.private_key().serialize()),
            aci_binary: Some(self.aci_bytes.to_vec()),
            pni_binary: Some(self.pni_bytes.to_vec()),
            number: Some("+4915112345678".into()),
            provisioning_code: Some("code-123".into()),
            user_agent: Some("OWA".into()),
            profile_key: Some(vec![7; 32]),
            read_receipts: Some(true),
            master_key: Some(vec![9; 32]),
            account_entropy_pool: Some("a".repeat(64)),
            ephemeral_backup_key: self.backup_key.map(|k| k.to_vec()),
            ..Default::default()
        };
        libsignal_provisioning::encrypt_provision_message(
            &mut SystemRng,
            &key,
            &msg.encode_to_vec(),
        )
        .unwrap()
    }
}

/// Run the whole link flow; returns the client and the phone.
async fn link(e: &Env) -> (C, Phone) {
    let (client, phone, _url) = link_with(e, false, None).await;
    (client, phone)
}

/// [`link`] with the history option and the phone's `ephemeralBackupKey`;
/// also returns the QR URL.
async fn link_with(
    e: &Env,
    with_history: bool,
    backup_key: Option<[u8; 32]>,
) -> (C, Phone, String) {
    link_with_window(e, with_history, backup_key, None).await
}

/// [`link_with`], asking for `window_days` of history.
async fn link_with_window(
    e: &Env,
    with_history: bool,
    backup_key: Option<[u8; 32]>,
    window_days: Option<u32>,
) -> (C, Phone, String) {
    let mut phone = Phone::new();
    phone.backup_key = backup_key;
    *e.world.our_identity.borrow_mut() =
        Some(STANDARD_NO_PAD.encode(phone.aci_identity.identity_key().serialize()));
    *e.world.link_answer.borrow_mut() = Some((
        200,
        json!({"uuid": phone.aci.service_id_string(),
               "pni": uuid::Uuid::from_bytes(phone.pni_bytes).to_string(),
               "deviceId": OUR_DEVICE}),
    ));
    let (tx, rx) = mpsc::unbounded();
    *e.world.envelopes.borrow_mut() = Some(rx);
    let client = e.create().await;
    assert!(!client.is_linked());
    let urls = RefCell::new(vec![]);
    let on_url = |u: &str| {
        urls.borrow_mut().push(u.to_owned());
        tx.unbounded_send(phone.envelope_for(u)).unwrap();
    };
    client
        .start_linking("My Browser", with_history, window_days, &on_url)
        .await
        .unwrap();
    // provisioning, link (unauthenticated), key upload (authenticated)
    assert_eq!(e.world.opens.borrow().len(), 3);
    let mut urls = urls.into_inner();
    assert_eq!(urls.len(), 1);
    assert!(urls[0].starts_with("sgnl://linkdevice?uuid=prov-addr&pub_key="));
    (client, phone, urls.remove(0))
}

fn auth_head(w: &World) -> Option<String> {
    w.heads
        .borrow()
        .iter()
        .rev()
        .find(|h| header(h, "authorization").is_some())
        .cloned()
}

fn events_sink() -> (EventSink, Rc<RefCell<Vec<Value>>>) {
    let got: Rc<RefCell<Vec<Value>>> = Rc::default();
    let g = got.clone();
    let sink: EventSink = Rc::new(move |s: String| {
        g.borrow_mut().push(serde_json::from_str(&s).unwrap());
    });
    (sink, got)
}

/// A contact that sends us a real encrypted message, using our uploaded keys.
struct Alice {
    aci: Aci,
    sender: crate::send::Sender<MemoryBackend, AliceNet>,
    net: Rc<RefCell<AliceState>>,
    /// Her device 1's protocol stores (she opens what we send her).
    stores: ProtocolStores<MemoryBackend>,
}

#[derive(Default)]
struct AliceState {
    keys_json: Value,
    put: Option<Value>,
}

struct AliceNet(Rc<RefCell<AliceState>>);

#[async_trait(?Send)]
impl Requester for AliceNet {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        _headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<crate::chat::Response, CoreError> {
        let r = |status: u16, body: Vec<u8>| {
            Ok(crate::chat::Response {
                status,
                headers: vec![],
                body,
            })
        };
        let mut st = self.0.borrow_mut();
        match verb {
            "GET" if path.ends_with("/*") && !st.keys_json.is_null() => {
                let j = std::mem::take(&mut st.keys_json);
                r(200, j.to_string().into_bytes())
            }
            "GET" => r(404, vec![]),
            _ => {
                st.put = Some(serde_json::from_slice(&body.unwrap()).unwrap());
                r(200, b"{}".to_vec())
            }
        }
    }
}

impl Alice {
    async fn new() -> Self {
        Self::with(random_aci(), IdentityKeyPair::generate(&mut SystemRng)).await
    }

    /// Our own phone (device 1, our account's identity): it sends us sync
    /// messages.
    async fn own_phone(phone: &Phone) -> Self {
        Self::with(phone.aci, phone.aci_identity).await
    }

    async fn with(aci: Aci, identity: IdentityKeyPair) -> Self {
        let store = Rc::new(
            EncryptedStore::create_with(MemoryBackend::new(), "x", TEST_PARAMS)
                .await
                .unwrap(),
        );
        let stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, identity, 4321);
        let receiver = Rc::new(Receiver::new(store, aci, 1, stores.clone(), None).unwrap());
        let net = Rc::new(RefCell::new(AliceState::default()));
        let sender = crate::send::Sender::new(
            receiver,
            stores.clone(),
            aci,
            1,
            [3; 32],
            AliceNet(net.clone()),
        )
        .unwrap();
        Self {
            aci,
            sender,
            net,
            stores,
        }
    }

    /// Open, as her device 1, the identified `PUT /v1/messages/…` JSON
    /// `body` that `from` sent her; the unpadded `Content`.
    async fn open_put(
        &self,
        from: &libsignal_protocol::ProtocolAddress,
        body: &Value,
    ) -> sp::Content {
        let to = self.aci.service_id_string();
        crate::send::tests::open_put_with(&self.stores, from, &to, 1, body).await
    }

    /// Encrypt `text` to our device with the keys the client uploaded and
    /// return the server push (`PUT /api/v1/message`).
    async fn message_to(&self, w: &World, phone: &Phone, text: &str, ts: u64) -> Vec<u8> {
        self.prepare_keys(w, phone);
        let to = phone.aci.service_id_string();
        self.sender.send_text(&to, text, ts).await.unwrap();
        self.pushed(phone, ts)
    }

    /// [`Self::message_to`] for a text in the group with `key` at `revision`.
    async fn group_message_to(
        &self,
        w: &World,
        phone: &Phone,
        key: [u8; 32],
        revision: u32,
        ts: u64,
    ) -> Vec<u8> {
        self.prepare_keys(w, phone);
        let content = sp::Content {
            content: Some(sp::content::Content::DataMessage(sp::DataMessage {
                body: Some("group hello".into()),
                timestamp: Some(ts),
                group_v2: Some(sp::GroupContextV2 {
                    master_key: Some(key.to_vec()),
                    revision: Some(revision),
                    group_change: None,
                }),
                ..Default::default()
            })),
            ..Default::default()
        };
        let to = phone.aci.service_id_string();
        self.sender
            .send_content_for_test(&to, &content, ts)
            .await
            .unwrap();
        self.pushed(phone, ts)
    }

    /// Encrypt any `content` to our device and return the server push.
    async fn content_to(
        &self,
        w: &World,
        phone: &Phone,
        content: &sp::Content,
        ts: u64,
    ) -> Vec<u8> {
        self.prepare_keys(w, phone);
        let to = phone.aci.service_id_string();
        self.sender
            .send_content_for_test(&to, content, ts)
            .await
            .unwrap();
        self.pushed(phone, ts)
    }

    /// [`Self::content_to`] with the uploaded one-time pre-keys at `at`
    /// (two senders in one test must not take the same ones).
    async fn content_to_at(
        &self,
        w: &World,
        phone: &Phone,
        content: &sp::Content,
        ts: u64,
        at: usize,
    ) -> Vec<u8> {
        self.prepare_keys_at(w, phone, at);
        let to = phone.aci.service_id_string();
        self.sender
            .send_content_for_test(&to, content, ts)
            .await
            .unwrap();
        self.pushed(phone, ts)
    }

    /// Our device's pre-keys as the client uploaded them.
    fn prepare_keys(&self, w: &World, phone: &Phone) {
        self.prepare_keys_at(w, phone, 0);
    }

    /// [`Self::prepare_keys`] with the one-time pre-keys at `at`.
    fn prepare_keys_at(&self, w: &World, phone: &Phone, at: usize) {
        let link: Value =
            serde_json::from_slice(&w.requests_to("PUT", "/v1/devices/link")[0].1).unwrap();
        let upload: Value =
            serde_json::from_slice(&w.requests_to("PUT", "/v2/keys?identity=aci")[0].1).unwrap();
        self.net.borrow_mut().keys_json = json!({
            "identityKey": STANDARD.encode(phone.aci_identity.identity_key().serialize()),
            "devices": [{
                "deviceId": OUR_DEVICE,
                "registrationId": link["accountAttributes"]["registrationId"],
                "preKey": upload["preKeys"][at],
                "signedPreKey": link["aciSignedPreKey"],
                "pqPreKey": upload["pqPreKeys"][at],
            }],
        });
    }

    /// The server push of the message just sent.
    fn pushed(&self, phone: &Phone, ts: u64) -> Vec<u8> {
        let to = phone.aci.service_id_string();
        let put = self.net.borrow_mut().put.take().unwrap();
        let m = &put["messages"][0];
        assert_eq!(m["destinationDeviceId"], OUR_DEVICE);
        sp::Envelope {
            r#type: Some(m["type"].as_i64().unwrap() as i32),
            source_service_id: Some(self.aci.service_id_string()),
            source_device_id: Some(1),
            destination_service_id: Some(to),
            client_timestamp: Some(ts),
            content: Some(STANDARD.decode(m["content"].as_str().unwrap()).unwrap()),
            server_timestamp: Some(ts + 5),
            ..Default::default()
        }
        .encode_to_vec()
    }
}

fn spawn_run(
    pool: &LocalPool,
    run: futures::future::LocalBoxFuture<'static, ()>,
) -> Rc<Cell<bool>> {
    let done = Rc::new(Cell::new(false));
    let d = done.clone();
    pool.spawner()
        .spawn_local(async move {
            run.await;
            d.set(true);
        })
        .unwrap();
    done
}

#[test]
fn link_flow_end_to_end_with_fake_server() {
    // A first contact's receive (ML-KEM decapsulation in the debug build)
    // under the connection's workers needs more than the test thread's
    // 2 MiB of stack.
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(link_flow_end_to_end)
        .unwrap()
        .join()
        .unwrap();
}

fn link_flow_end_to_end() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    assert!(client.is_linked());

    // Link request: unauthenticated socket, link credentials in the request.
    let heads = w.heads.borrow().clone();
    assert!(heads[0].starts_with("GET /v1/websocket/provisioning/ HTTP/1.1"));
    let link_head = &heads[1];
    assert!(
        link_head.starts_with("GET /v1/websocket/ HTTP/1.1"),
        "{link_head}"
    );
    assert!(header(link_head, "authorization").is_none());
    for h in &heads {
        assert_eq!(header(h, "user-agent").as_deref(), Some(USER_AGENT));
    }
    let (lh, lb) = w.requests_to("PUT", "/v1/devices/link").remove(0);
    let auth = lh
        .iter()
        .find_map(|h| h.strip_prefix("authorization:"))
        .expect("link auth header");
    let raw = STANDARD
        .decode(auth.trim().strip_prefix("Basic ").unwrap())
        .unwrap();
    let raw = String::from_utf8(raw).unwrap();
    let (user, password) = raw.split_once(':').unwrap();
    assert_eq!(user, phone.aci.service_id_string());
    assert_eq!(password.len(), 22);
    let lb: Value = serde_json::from_slice(&lb).unwrap();
    assert_eq!(lb["verificationCode"], "code-123");
    assert!(lb["accountAttributes"]["name"].is_string());
    assert!(lb["pniSignedPreKey"].is_object());

    // One-time keys uploaded for both identities over an authenticated socket.
    for id in ["aci", "pni"] {
        let ups = w.requests_to("PUT", &format!("/v2/keys?identity={id}"));
        assert_eq!(ups.len(), 1, "{id}");
        let b: Value = serde_json::from_slice(&ups[0].1).unwrap();
        assert_eq!(b["preKeys"].as_array().unwrap().len(), 100);
        assert_eq!(b["pqPreKeys"].as_array().unwrap().len(), 100);
    }
    let head = auth_head(&w).expect("authenticated socket");
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!(
            "{}.{OUR_DEVICE}:{password}",
            phone.aci.service_id_string()
        ))
    );
    assert_eq!(header(&head, "authorization"), Some(expected));
    assert_eq!(
        header(&head, "x-signal-receive-stories").as_deref(),
        Some("false")
    );

    // Connect, receive one message from Alice.
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    // Sync requests (contacts, configuration, blocked) went to our own
    // account; the AEP is present so there is no keys request.
    let own = format!("/v2/keys/{}/*", phone.aci.service_id_string());
    assert_eq!(w.requests_to("GET", &own).len(), 3);
    assert_eq!(w.requests_to("GET", "/v2/keys?identity=aci").len(), 1);

    let alice = pool.run_until(Alice::new());
    let env_bytes = pool.run_until(alice.message_to(&w, &phone, "hello from alice", T0 + 10));
    let push = |id: u64, path: &str, body: Option<Vec<u8>>, headers: Vec<String>| {
        push_tx
            .unbounded_send(WebSocketRequestMessage {
                verb: Some("PUT".into()),
                path: Some(path.into()),
                body,
                headers,
                id: Some(id),
            })
            .unwrap();
    };
    push(
        4242,
        "/api/v1/message",
        Some(env_bytes),
        vec![format!("X-Signal-Timestamp:{}", T0 + 20)],
    );
    push(4243, "/api/v1/queue/empty", None, vec![]);
    pool.run_until_stalled();
    assert_eq!(*w.acks.borrow(), vec![(4242, 200), (4243, 200)]);
    let ev = events.borrow().clone();
    let added: Vec<&Value> = ev.iter().filter(|e| e["type"] == "messageAdded").collect();
    assert_eq!(added.len(), 1, "{ev:?}");
    assert_eq!(added[0]["message"]["body"], "hello from alice");
    assert_eq!(ev.last().unwrap(), &json!({"type": "queueEmpty"}));
    let alice_id = alice.aci.service_id_string();
    let convs: Value =
        serde_json::from_str(&pool.run_until(client.conversations()).unwrap()).unwrap();
    assert_eq!(convs[0]["id"], alice_id);
    let msgs: Value = serde_json::from_str(
        &pool
            .run_until(client.messages(&alice_id, u64::MAX, 10))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(msgs[0]["body"], "hello from alice");
    let none: Value = serde_json::from_str(
        &pool
            .run_until(client.messages(&alice_id, T0 + 10, 10))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(none, json!([]));

    // A note to self: delivered (no other devices), events emitted.
    let before = events.borrow().len();
    let me = phone.aci.service_id_string();
    let sent: Value = serde_json::from_str(
        &pool
            .run_until(client.send_text(&me, "note", None, &[], &[]))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sent["message"]["body"], "note");
    assert_eq!(sent["message"]["status"], "sent");
    assert_eq!(sent["syncOk"], true);
    assert!(
        events.borrow()[before..]
            .iter()
            .any(|e| e["type"] == "messageAdded" && e["message"]["body"] == "note")
    );
    // Our own conversation is Note to Self (signal-facts 6.16): never its
    // id, flagged for the UI; Alice's is not.
    let convs: Value =
        serde_json::from_str(&pool.run_until(client.conversations()).unwrap()).unwrap();
    let convs = convs.as_array().unwrap();
    let mine = convs.iter().find(|c| c["id"] == me).expect("listed");
    assert_eq!(mine["title"], "Note to Self");
    assert_eq!(mine["noteToSelf"], true);
    let theirs = convs.iter().find(|c| c["id"] == alice_id).unwrap();
    assert!(theirs.get("noteToSelf").is_none(), "{theirs}");
    let ours: Vec<Value> = events
        .borrow()
        .iter()
        .filter(|e| e["type"] == "conversationUpdated" && e["conversation"]["id"] == me)
        .cloned()
        .collect();
    assert!(!ours.is_empty(), "the send reported our conversation");
    for e in &ours {
        assert_eq!(e["conversation"]["title"], "Note to Self", "{e}");
        assert_eq!(e["conversation"]["noteToSelf"], true, "{e}");
    }

    pool.run_until(client.lock());
    pool.run_until_stalled();
    assert!(done.get(), "connection loop ended on lock");
    assert!(pool.run_until(client.conversations()).is_err());

    // The account survives a restart.
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    assert!(again.is_linked());
}

#[test]
fn reconnects_with_backoff_after_drop() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone) = pool.run_until(link(&e));
    let start = e.clock.now_ms();
    let base = w.opens.borrow().len();
    w.fail_opens.set(2);
    w.drop_auth.set(true);
    let (sink, _events) = events_sink();
    let done = spawn_run(&pool, client.connect(sink).unwrap());
    let times = |w: &World| -> Vec<u64> {
        w.opens.borrow()[base..]
            .iter()
            .map(|(_, t)| t - start)
            .collect()
    };
    pool.run_until_stalled();
    assert_eq!(times(&w), vec![0]); // refused
    e.clock.advance(999);
    pool.run_until_stalled();
    assert_eq!(times(&w), vec![0]);
    e.clock.advance(1);
    pool.run_until_stalled();
    assert_eq!(times(&w), vec![0, 1000]); // refused again: 2 s next
    e.clock.advance(1999);
    pool.run_until_stalled();
    assert_eq!(times(&w), vec![0, 1000]);
    e.clock.advance(1);
    pool.run_until_stalled();
    // Connected, then dropped by the server: back to 1 s.
    assert_eq!(times(&w), vec![0, 1000, 3000]);
    e.clock.advance(1000);
    pool.run_until_stalled();
    assert_eq!(times(&w), vec![0, 1000, 3000, 4000]);
    assert!(!done.get());
    pool.run_until(client.lock());
    pool.run_until_stalled();
    assert!(done.get());
    e.clock.advance(120_000);
    pool.run_until_stalled();
    assert_eq!(times(&w).len(), 4, "no reconnect after lock");
}

#[test]
fn auth_401_emits_unlinked_and_stops() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone) = pool.run_until(link(&e));
    w.reject_auth.set(Some(401));
    let base = w.opens.borrow().len();
    let (sink, events) = events_sink();
    let done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(*events.borrow(), vec![json!({"type": "unlinked"})]);
    assert!(done.get(), "loop stopped");
    assert!(!client.is_linked());
    e.clock.advance(300_000);
    pool.run_until_stalled();
    assert_eq!(w.opens.borrow().len(), base + 1, "no reconnect");
    // Store wiped; the client refuses work.
    assert!(!pool.run_until(C::is_initialized(&e.backend)).unwrap());
    assert!(pool.run_until(client.conversations()).is_err());
    assert!(
        pool.run_until(client.send_text("x", "y", None, &[], &[]))
            .is_err()
    );
    let (sink, _) = events_sink();
    assert!(client.connect(sink).is_err());
}

#[test]
fn prekeys_refilled_when_low() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone) = pool.run_until(link(&e));
    let first: Value =
        serde_json::from_slice(&w.requests_to("PUT", "/v2/keys?identity=aci")[0].1).unwrap();
    w.counts.borrow_mut().insert("aci".into(), (9, 10));
    w.counts.borrow_mut().insert("pni".into(), (10, 3));
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();

    assert_eq!(w.requests_to("GET", "/v2/keys?identity=aci").len(), 1);
    assert_eq!(w.requests_to("GET", "/v2/keys?identity=pni").len(), 1);
    // ACI: EC low only -> 100 EC keys continuing the id sequence, no Kyber.
    let ups = w.requests_to("PUT", "/v2/keys?identity=aci");
    assert_eq!(ups.len(), 2);
    let b: Value = serde_json::from_slice(&ups[1].1).unwrap();
    let ec = b["preKeys"].as_array().unwrap();
    assert_eq!(ec.len(), 100);
    assert!(b.get("pqPreKeys").is_none(), "{b}");
    let last_first = first["preKeys"][99]["keyId"].as_u64().unwrap();
    assert_eq!(
        ec[0]["keyId"].as_u64().unwrap(),
        (last_first + 1) & 0xff_ffff
    );
    // PNI: Kyber low only.
    let ups = w.requests_to("PUT", "/v2/keys?identity=pni");
    assert_eq!(ups.len(), 2);
    let b: Value = serde_json::from_slice(&ups[1].1).unwrap();
    assert!(b.get("preKeys").is_none(), "{b}");
    assert_eq!(b["pqPreKeys"].as_array().unwrap().len(), 100);
    // Nothing more once the counts are fine again.
    pool.run_until(client.lock());
}

#[test]
fn tunnel_url_encodes_host() {
    assert_eq!(
        tunnel_url("wss://relay.example/", "chat.signal.org"),
        "wss://relay.example/tunnel?host=chat.signal.org&port=443"
    );
    assert_eq!(
        tunnel_url("wss://r", "a b&c"),
        "wss://r/tunnel?host=a+b%26c&port=443"
    );
}

#[test]
fn qr_matrix_is_square_and_binary() {
    let (size, modules) = qr_matrix("sgnl://linkdevice?uuid=x&pub_key=y").unwrap();
    assert!(size >= 21);
    assert_eq!(modules.len(), size * size);
    assert!(modules.iter().all(|m| *m <= 1));
    // Finder pattern: top-left corner module is dark.
    assert_eq!(modules[0], 1);
}

#[test]
fn locked_client_refuses_work() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    assert!(pool.run_until(C::is_initialized(&e.backend)).unwrap());
    // Not linked yet: nothing to connect.
    let (sink, _) = events_sink();
    assert!(client.connect(sink).is_err());
    assert_eq!(pool.run_until(client.conversations()).unwrap(), "[]");
    pool.run_until(client.lock());
    assert!(pool.run_until(client.conversations()).is_err());
    // Wrong passphrase.
    let r = pool.run_until(Client::unlock(
        e.backend.clone(),
        e.factory.clone(),
        e.clock.clone(),
        "wrong",
    ));
    assert!(matches!(r.err(), Some(CoreError::BadPassphrase)));
}

/// Prepare the fake server and phone for a link; returns the `onUrl` callback.
fn prepare_link(e: &Env) -> (Rc<Phone>, impl Fn(&str) + 'static) {
    let phone = Rc::new(Phone::new());
    *e.world.our_identity.borrow_mut() =
        Some(STANDARD_NO_PAD.encode(phone.aci_identity.identity_key().serialize()));
    *e.world.link_answer.borrow_mut() = Some((
        200,
        json!({"uuid": phone.aci.service_id_string(),
               "pni": uuid::Uuid::from_bytes(phone.pni_bytes).to_string(),
               "deviceId": OUR_DEVICE}),
    ));
    let (tx, rx) = mpsc::unbounded();
    *e.world.envelopes.borrow_mut() = Some(rx);
    let p = phone.clone();
    (phone, move |u: &str| {
        tx.unbounded_send(p.envelope_for(u)).unwrap();
    })
}

#[test]
fn lock_during_linking_never_leaves_a_session() {
    let mut hit = 0;
    // Hold the n-th store operation on the account record, lock meanwhile.
    for n in 0..3 {
        let (mut pool, e) = env();
        let client = pool.run_until(e.create());
        let key = client.store().unwrap().physical_key_for_test(NS, K_ACCOUNT);
        *e.backend.gate.watch.borrow_mut() = Some((key, n));
        let (_phone, on_url) = prepare_link(&e);
        let result: Rc<RefCell<Option<Result<(), CoreError>>>> = Rc::default();
        let (c, r) = (client.clone(), result.clone());
        pool.spawner()
            .spawn_local(async move {
                *r.borrow_mut() = Some(c.start_linking("x", false, None, &on_url).await);
            })
            .unwrap();
        pool.run_until_stalled();
        if !e.backend.gate.held.get() {
            // No n-th operation: linking finished without a lock window.
            assert!(matches!(&*result.borrow(), Some(Ok(()))));
            continue;
        }
        hit += 1;
        pool.run_until(client.lock());
        e.backend.gate.release();
        pool.run_until_stalled();
        assert!(
            matches!(&*result.borrow(), Some(Err(_))),
            "n={n}: {:?}",
            result.borrow()
        );
        assert!(!client.is_linked(), "n={n}: session survived lock");
        assert!(client.inner.session.borrow().is_none());
        assert!(client.inner.store.borrow().is_none());
    }
    assert!(hit >= 1);
}

struct Recorder(RefCell<Vec<Value>>);

#[async_trait(?Send)]
impl Requester for Recorder {
    async fn request(
        &self,
        _verb: &str,
        _path: &str,
        _headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<crate::chat::Response, CoreError> {
        self.0
            .borrow_mut()
            .push(serde_json::from_slice(&body.unwrap()).unwrap());
        Ok(crate::chat::Response {
            status: 200,
            headers: vec![],
            body: vec![],
        })
    }
}

#[test]
fn concurrent_uploads_use_disjoint_ids() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let s = client.session().unwrap();
    let net = Recorder(RefCell::new(vec![]));
    // Every store operation yields, so the two uploads interleave.
    e.backend.yield_ops.set(true);
    let (a, b) = pool.run_until(futures::future::join(
        upload_prekeys(&s, &net, IdentityKind::Aci, true, true),
        upload_prekeys(&s, &net, IdentityKind::Aci, true, true),
    ));
    a.unwrap();
    b.unwrap();
    let bodies = net.0.borrow();
    assert_eq!(bodies.len(), 2);
    for field in ["preKeys", "pqPreKeys"] {
        let ids = |b: &Value| -> std::collections::BTreeSet<u64> {
            b[field]
                .as_array()
                .unwrap()
                .iter()
                .map(|k| k["keyId"].as_u64().unwrap())
                .collect()
        };
        let (x, y) = (ids(&bodies[0]), ids(&bodies[1]));
        assert_eq!((x.len(), y.len()), (100, 100));
        assert!(x.is_disjoint(&y), "{field} ids reused");
    }
}

#[test]
fn dropping_the_client_stops_the_connect_loop() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (sink, _) = events_sink();
    let done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert!(!done.get());
    drop(client);
    pool.run_until_stalled();
    assert!(done.get(), "loop must end when the last handle is dropped");
    let base = e.world.opens.borrow().len();
    e.clock.advance(120_000);
    pool.run_until_stalled();
    assert_eq!(e.world.opens.borrow().len(), base);
}

#[test]
fn lock_returns_when_connect_future_was_never_polled() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (sink, _) = events_sink();
    drop(client.connect(sink).unwrap());
    assert!(
        futures::FutureExt::now_or_never(client.lock()).is_some(),
        "lock() hung on an unpolled connect future"
    );
    assert!(!client.is_linked());
}

#[test]
fn lock_while_qr_shown_cancels_linking() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let client = pool.run_until(e.create());
    let weak = Rc::downgrade(&client.store().unwrap());
    let (_phone, scan) = prepare_link(&e);
    let url: Rc<RefCell<Option<String>>> = Rc::default();
    let result: Rc<RefCell<Option<Result<(), CoreError>>>> = Rc::default();
    let (c, r, u) = (client.clone(), result.clone(), url.clone());
    pool.spawner()
        .spawn_local(async move {
            let on_url = |s: &str| *u.borrow_mut() = Some(s.to_owned());
            *r.borrow_mut() = Some(c.start_linking("x", false, None, &on_url).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(url.borrow().is_some(), "QR shown");
    assert!(result.borrow().is_none(), "waiting for the scan");

    pool.run_until(client.lock());
    pool.run_until_stalled();
    assert!(
        matches!(&*result.borrow(), Some(Err(_))),
        "{:?}",
        result.borrow()
    );
    assert!(weak.upgrade().is_none(), "store (DEK) survived lock");

    // The phone scans the old QR afterwards: nothing is linked.
    scan(url.borrow().as_deref().unwrap());
    pool.run_until_stalled();
    assert!(w.requests_to("PUT", "/v1/devices/link").is_empty());
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    assert!(!again.is_linked());
}

#[test]
fn storage_failure_is_not_acked_and_redelivery_is_persisted_once() {
    // Fail each write of the incoming message's records in turn.
    for which in ["msg", "msgidx", "conv"] {
        let (mut pool, e) = env();
        let w = e.world.clone();
        let (client, phone) = pool.run_until(link(&e));
        w.close_on_push_end.set(true);
        let (push_tx, push_rx) = mpsc::unbounded();
        *w.pushes.borrow_mut() = Some(push_rx);
        let (sink, events) = events_sink();
        let _done = spawn_run(&pool, client.connect(sink).unwrap());
        pool.run_until_stalled();

        let alice = pool.run_until(Alice::new());
        let ts = T0 + 10;
        let env_bytes = pool.run_until(alice.message_to(&w, &phone, "once", ts));
        let alice_id = alice.aci.service_id_string();
        let msg_id = format!("{alice_id}.{ts}");
        let store = client.store().unwrap();
        let key = match which {
            "msg" => store.physical_key_for_test(&msg_ns(&alice_id), &msg_id),
            "msgidx" => store.physical_key_for_test("msgidx", &msg_id),
            _ => store.physical_key_for_test(NS_CONV, &alice_id),
        };
        drop(store);
        *e.backend.fail_put.borrow_mut() = Some(key);
        let push = |tx: &mpsc::UnboundedSender<WebSocketRequestMessage>, id: u64| {
            tx.unbounded_send(WebSocketRequestMessage {
                verb: Some("PUT".into()),
                path: Some("/api/v1/message".into()),
                body: Some(env_bytes.clone()),
                headers: vec![format!("X-Signal-Timestamp:{}", T0 + 20)],
                id: Some(id),
            })
            .unwrap();
        };
        push(&push_tx, 1);
        pool.run_until_stalled();
        assert!(
            e.backend.fail_put.borrow().is_none(),
            "{which}: failure hit"
        );
        assert!(
            w.acks.borrow().iter().all(|a| a.0 != 1),
            "{which}: not acked"
        );
        let added = |ev: &[Value]| ev.iter().filter(|e| e["type"] == "messageAdded").count();
        assert_eq!(added(&events.borrow()), 0, "{which}");

        // The server drops the connection; after the reconnect it
        // redelivers the unacknowledged envelope.
        let (tx2, rx2) = mpsc::unbounded();
        *w.pushes.borrow_mut() = Some(rx2);
        drop(push_tx);
        pool.run_until_stalled();
        e.clock.advance(1_000);
        pool.run_until_stalled();
        push(&tx2, 2);
        pool.run_until_stalled();
        assert!(
            w.acks.borrow().contains(&(2, 200)),
            "{which}: redelivery acked"
        );
        assert_eq!(added(&events.borrow()), 1, "{which}: one messageAdded");
        let msgs: Value = serde_json::from_str(
            &pool
                .run_until(client.messages(&alice_id, u64::MAX, 10))
                .unwrap(),
        )
        .unwrap();
        assert_eq!(msgs.as_array().unwrap().len(), 1, "{which}: {msgs}");
        assert_eq!(msgs[0]["body"], "once");
        let convs: Value =
            serde_json::from_str(&pool.run_until(client.conversations()).unwrap()).unwrap();
        assert_eq!(convs.as_array().unwrap().len(), 1, "{which}: {convs}");
        assert_eq!(convs[0]["id"], alice_id);
        // Only a failure of the final (message) write counts it twice.
        let unread = if which == "msg" { 2 } else { 1 };
        assert_eq!(convs[0]["unread"], unread, "{which}");
        pool.run_until(client.lock());
    }
}

// ---- Opening attachments ----

/// Stores a message (id `<sender>.<ts>`) with one attachment per plaintext and
/// serves each attachment's blob on the fake CDN. Returns the message id and
/// the pointers (blob path is `/attachments/k<ts>_<i>`).
async fn store_with_attachments<B: KvBackend + Clone + 'static, K: Clock + Clone + 'static>(
    e: &Env,
    client: &Client<B, Factory, K>,
    ts: u64,
    plains: &[&[u8]],
) -> (String, Vec<crate::model::AttachmentRef>) {
    let sender = random_aci().service_id_string();
    let id = format!("{sender}.{ts}");
    let mut refs = vec![];
    for (i, plain) in plains.iter().enumerate() {
        let (blob, key, digest) = crate::attachment::tests::encrypt(plain);
        let cdn_key = format!("k{ts}_{i}");
        e.world
            .cdn
            .borrow_mut()
            .insert(format!("/attachments/{cdn_key}"), (200, blob));
        refs.push(crate::model::AttachmentRef {
            cdn_number: 2,
            cdn_id: None,
            cdn_key: Some(cdn_key),
            key,
            integrity: digest,
            size: plain.len() as u32,
            content_type: format!("image/test{i}"),
            file_name: None,
            width: 1,
            height: 1,
            blur_hash: None,
            caption: None,
            upload_ts: ts,
            flags: 0,
            audio: None,
        });
    }
    put_attachment_message(client, &id, &sender, ts, refs.clone()).await;
    (id, refs)
}

async fn put_attachment_message<B: KvBackend + Clone + 'static, K: Clock + Clone + 'static>(
    client: &Client<B, Factory, K>,
    id: &str,
    conv: &str,
    ts: u64,
    attachments: Vec<crate::model::AttachmentRef>,
) {
    let store = client.store().unwrap();
    let m = Message {
        id: id.to_owned(),
        conv_id: conv.to_owned(),
        sender: conv.to_owned(),
        ts,
        body: String::new(),
        outgoing: false,
        status: crate::model::MessageStatus::Delivered,
        received_ts: ts,
        attachments,
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    };
    store.put("msgidx", id, &conv.to_owned()).await.unwrap();
    crate::receive::put_message(&store, &m).await.unwrap();
}

fn cdn_opens(w: &World) -> usize {
    w.opens.borrow().iter().filter(|o| o.0 == CDN_HOST).count()
}

fn sample(n: usize, seed: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31) ^ seed).collect()
}

#[test]
fn open_downloads_decrypts_and_caches() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let plain = sample(1000, 1);
    let other = sample(700, 2);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain, &other]));

    let first = pool.run_until(client.open_attachment(&id, 1)).unwrap();
    assert_eq!(&**first.bytes, &other[..]);
    assert_eq!(first.content_type, "image/test1");
    assert_eq!(cdn_opens(&e.world), 1);
    // Second open: from the cache, no network.
    let again = pool.run_until(client.open_attachment(&id, 1)).unwrap();
    assert!(Rc::ptr_eq(&first.bytes, &again.bytes));
    assert_eq!(again.content_type, "image/test1");
    assert_eq!(cdn_opens(&e.world), 1);
    // The other attachment is a separate entry.
    let zero = pool.run_until(client.open_attachment(&id, 0)).unwrap();
    assert_eq!(&**zero.bytes, &plain[..]);
    assert_eq!(cdn_opens(&e.world), 2);

    // No such index / message: NotFound, nothing downloaded.
    for (m, i) in [(id.as_str(), 2), (id.as_str(), u32::MAX), ("nope.1", 0)] {
        assert_eq!(
            pool.run_until(client.open_attachment(m, i)).unwrap_err(),
            AttachmentFailure::NotFound,
            "{m} {i}"
        );
    }
    assert_eq!(cdn_opens(&e.world), 2);
}

#[test]
fn open_index_past_the_view_limit_is_not_found() {
    // The UI only ever sees MAX_ATTACHMENTS_PER_MESSAGE indices.
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let max = crate::model::MAX_ATTACHMENTS_PER_MESSAGE;
    let (_, refs) = pool.run_until(store_with_attachments(&e, &client, 6, &[b"x"]));
    let many = vec![refs[0].clone(); max + 1];
    pool.run_until(put_attachment_message(&client, "m.7", "m", 7, many));
    assert!(
        pool.run_until(client.open_attachment("m.7", max as u32 - 1))
            .is_ok()
    );
    assert_eq!(
        pool.run_until(client.open_attachment("m.7", max as u32))
            .unwrap_err(),
        AttachmentFailure::NotFound
    );
}

#[test]
fn open_gone_maps_to_gone() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"hello"]));
    e.world.cdn.borrow_mut().clear(); // 404
    assert_eq!(
        pool.run_until(client.open_attachment(&id, 0)).unwrap_err(),
        AttachmentFailure::Gone
    );
    assert_eq!(cdn_opens(&e.world), 1);
}

#[test]
fn open_network_failure_maps_to_network_and_is_retried() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"hello"]));
    e.world.fail_opens.set(1);
    assert_eq!(
        pool.run_until(client.open_attachment(&id, 0)).unwrap_err(),
        AttachmentFailure::Network
    );
    // A 500 is a network error too.
    let path = "/attachments/k5_0".to_owned();
    let blob = e.world.cdn.borrow_mut().insert(path.clone(), (500, vec![]));
    assert_eq!(
        pool.run_until(client.open_attachment(&id, 0)).unwrap_err(),
        AttachmentFailure::Network
    );
    // Failures are not cached: the next open downloads again.
    e.world.cdn.borrow_mut().insert(path, blob.unwrap());
    let ok = pool.run_until(client.open_attachment(&id, 0)).unwrap();
    assert_eq!(&**ok.bytes, b"hello");
    assert_eq!(cdn_opens(&e.world), 3);
}

#[test]
fn open_damaged_never_returns_bytes() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"secret"]));
    {
        let mut cdn = e.world.cdn.borrow_mut();
        let blob = &mut cdn.get_mut("/attachments/k5_0").unwrap().1;
        let mid = blob.len() / 2;
        blob[mid] ^= 1;
    }
    for _ in 0..2 {
        assert_eq!(
            pool.run_until(client.open_attachment(&id, 0)).unwrap_err(),
            AttachmentFailure::Damaged
        );
    }
    // Not cached: each open tried the CDN.
    assert_eq!(cdn_opens(&e.world), 2);
    assert_eq!(client.open_cache_bytes(), 0);

    // An unusable pointer (malformed cdnKey) is damaged too, without a download.
    let (_, refs) = pool.run_until(store_with_attachments(&e, &client, 6, &[b"x"]));
    let mut bad = refs[0].clone();
    bad.cdn_key = Some("../etc".into());
    pool.run_until(put_attachment_message(&client, "b.8", "b", 8, vec![bad]));
    assert_eq!(
        pool.run_until(client.open_attachment("b.8", 0))
            .unwrap_err(),
        AttachmentFailure::Damaged
    );
    assert_eq!(cdn_opens(&e.world), 2);
}

#[test]
fn open_too_large_does_not_download() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (_, refs) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"x"]));
    let mut big = refs[0].clone();
    big.size = crate::attachment::MAX_ATTACHMENT_BYTES + 1;
    pool.run_until(put_attachment_message(&client, "t.9", "t", 9, vec![big]));
    assert_eq!(
        pool.run_until(client.open_attachment("t.9", 0))
            .unwrap_err(),
        AttachmentFailure::TooLarge
    );
    assert_eq!(cdn_opens(&e.world), 0);
}

#[test]
fn cache_evicts_by_bytes() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_open_cache_cap(2500);
    let (a, b, c, d) = (
        sample(1000, 1),
        sample(1000, 2),
        sample(1000, 3),
        sample(3000, 4),
    );
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&a, &b, &c, &d]));
    let open = |pool: &mut LocalPool, i: u32| {
        pool.run_until(client.open_attachment(&id, i)).unwrap();
        cdn_opens(&e.world)
    };
    assert_eq!(open(&mut pool, 0), 1); // a
    assert_eq!(open(&mut pool, 1), 2); // a b
    assert_eq!(open(&mut pool, 0), 2); // b a (hit)
    assert_eq!(open(&mut pool, 2), 3); // a c: b (least recent) evicted
    assert_eq!(client.open_cache_bytes(), 2000);
    assert_eq!(open(&mut pool, 0), 3); // c a (hit)
    assert_eq!(open(&mut pool, 1), 4); // a b: c evicted
    assert_eq!(open(&mut pool, 0), 4); // hit
    // Larger than the whole cache: never cached, evicts nothing.
    assert_eq!(open(&mut pool, 3), 5);
    assert_eq!(open(&mut pool, 3), 6);
    assert_eq!(client.open_cache_bytes(), 2000);
    assert_eq!(open(&mut pool, 0), 6);
    assert_eq!(open(&mut pool, 1), 6);
}

#[test]
fn lock_clears_cache() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"one", b"two"]));
    pool.run_until(client.open_attachment(&id, 0)).unwrap();
    assert_eq!(client.open_cache_bytes(), 3);

    // A download still running at lock time neither returns bytes nor
    // fills the cache.
    let gate = Rc::new(Gate::default());
    *e.world.cdn_gate.borrow_mut() = Some(gate.clone());
    let pending = Rc::new(RefCell::new(None));
    let (c2, id2, p2) = (client.clone(), id.clone(), pending.clone());
    pool.spawner()
        .spawn_local(async move {
            *p2.borrow_mut() = Some(c2.open_attachment(&id2, 1).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 2);
    assert!(pending.borrow().is_none());

    pool.run_until(client.lock());
    assert_eq!(client.open_cache_bytes(), 0);
    gate.release();
    pool.run_until_stalled();
    assert_eq!(
        pending.borrow_mut().take().unwrap().unwrap_err(),
        AttachmentFailure::NotFound
    );
    assert_eq!(client.open_cache_bytes(), 0);
    // Locked: nothing to open.
    assert_eq!(
        pool.run_until(client.open_attachment(&id, 0)).unwrap_err(),
        AttachmentFailure::NotFound
    );
    assert_eq!(cdn_opens(&e.world), 2);
}

#[test]
fn lock_cancels_in_flight_download() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"one"]));
    // The CDN never answers (the gate stays shut).
    *e.world.cdn_gate.borrow_mut() = Some(Rc::new(Gate::default()));
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.open_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    assert!(result.borrow().is_none());

    // No clock advance: the open ends and drops its transport at the lock,
    // not at the download timeout.
    pool.run_until(client.lock());
    pool.run_until_stalled();
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap_err(),
        AttachmentFailure::NotFound
    );
    assert_eq!(e.world.cdn_closed.get(), 1);
    assert_eq!(client.open_cache_bytes(), 0);
}

#[test]
fn lock_during_store_read_caches_nothing() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"one"]));
    // Hold the first read of the message index entry.
    let idx_key = client.store().unwrap().physical_key_for_test("msgidx", &id);
    *e.backend.gate.watch.borrow_mut() = Some((idx_key, 0));
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.open_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get());

    pool.run_until(client.lock());
    e.backend.gate.release();
    pool.run_until_stalled();
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap_err(),
        AttachmentFailure::NotFound
    );
    assert_eq!(client.open_cache_bytes(), 0);
    assert_eq!(cdn_opens(&e.world), 0);
}

#[test]
fn concurrent_opens_share_one_download() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let plain = sample(5000, 9);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain]));
    let (x, y, z) = pool.run_until(futures::future::join3(
        client.open_attachment(&id, 0),
        client.open_attachment(&id, 0),
        client.open_attachment(&id, 0),
    ));
    let (x, y, z) = (x.unwrap(), y.unwrap(), z.unwrap());
    assert_eq!(&**x.bytes, &plain[..]);
    assert!(Rc::ptr_eq(&x.bytes, &y.bytes) && Rc::ptr_eq(&x.bytes, &z.bytes));
    assert_eq!(cdn_opens(&e.world), 1);
    // Failures are shared too, and the next open tries again.
    e.world.cdn.borrow_mut().clear();
    let (_, refs) = pool.run_until(store_with_attachments(&e, &client, 6, &[b"q"]));
    e.world.cdn.borrow_mut().clear();
    pool.run_until(put_attachment_message(&client, "g.1", "g", 1, refs));
    let (x, y) = pool.run_until(futures::future::join(
        client.open_attachment("g.1", 0),
        client.open_attachment("g.1", 0),
    ));
    assert_eq!(
        (x.unwrap_err(), y.unwrap_err()),
        (AttachmentFailure::Gone, AttachmentFailure::Gone)
    );
    assert_eq!(cdn_opens(&e.world), 2);
    assert_eq!(
        pool.run_until(client.open_attachment("g.1", 0))
            .unwrap_err(),
        AttachmentFailure::Gone
    );
    assert_eq!(cdn_opens(&e.world), 3);
}

#[test]
fn failure_codes_are_fixed_strings() {
    use AttachmentFailure::*;
    let codes: Vec<_> = [Gone, Network, Damaged, TooLarge, NotFound, Unavailable]
        .iter()
        .map(|f| f.code())
        .collect();
    assert_eq!(
        codes,
        [
            "gone",
            "network",
            "damaged",
            "tooLarge",
            "notFound",
            "unavailable"
        ]
    );
    assert_eq!(KeepFailure::from(Unavailable).code(), "unavailable");
}

#[test]
fn throttle_lets_one_event_through_per_interval() {
    let t = Throttle::new(DOWNLOAD_PROGRESS_MS);
    assert!(t.ready(1_000), "the first goes out at once");
    assert!(!t.ready(1_000));
    assert!(!t.ready(1_249));
    assert!(t.ready(1_250));
    assert!(!t.ready(1_400));
    assert!(t.ready(9_000));
    // A clock that goes back never lets a burst through.
    assert!(!t.ready(8_000));
}

#[test]
fn signal_wait_does_not_accumulate_wakers() {
    use std::task::Context;
    let signal = Signal::default();
    let waker = futures::task::noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut a = Box::pin(signal.wait());
    let mut b = Box::pin(signal.wait());
    for _ in 0..1000 {
        assert!(a.as_mut().poll(&mut cx).is_pending());
        assert!(b.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(signal.waker_count(), 2);
    // Waiters that go away (as in `unless_stopped` after each read) free
    // their slot.
    for _ in 0..1000 {
        let mut w = Box::pin(signal.wait());
        assert!(w.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(signal.waker_count(), 2);
    drop(b);
    assert_eq!(signal.waker_count(), 1);
    signal.fire();
    assert_eq!(signal.waker_count(), 0);
    assert!(a.as_mut().poll(&mut cx).is_ready());
    assert!(Box::pin(signal.wait()).as_mut().poll(&mut cx).is_ready());
    assert_eq!(signal.waker_count(), 0);
}

#[test]
fn open_after_relock_and_unlock_is_not_stopped() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"one"]));
    pool.run_until(client.open_attachment(&id, 0)).unwrap();
    pool.run_until(client.lock());
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    again.set_test_roots(e.roots());
    let opened = pool.run_until(again.open_attachment(&id, 0)).unwrap();
    assert_eq!(&**opened.bytes, b"one");
    assert_eq!(cdn_opens(&e.world), 2);
    // Locking and opening again on the relocked handle: NotFound, and the
    // unlocked one is unaffected (a fresh epoch per client and per lock).
    pool.run_until(client.lock());
    assert_eq!(
        pool.run_until(client.open_attachment(&id, 0)).unwrap_err(),
        AttachmentFailure::NotFound
    );
    assert!(pool.run_until(again.open_attachment(&id, 0)).is_ok());
    assert_eq!(cdn_opens(&e.world), 2);
}

// ---- Keeping attachments ----

/// Small chunks so that a few hundred bytes span several commits.
const CHUNK: usize = 100;

fn kept_key(client: &C, ns: &str, key: &str) -> Vec<u8> {
    client.store().unwrap().physical_key_for_test(ns, key)
}

fn raw_has(e: &Env, k: &[u8]) -> bool {
    e.backend.inner.raw_entries().iter().any(|(rk, _)| rk == k)
}

#[test]
fn keep_writes_chunks_then_index_and_reads_back() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    client.set_open_cache_cap(0); // reads below cannot come from the LRU
    let plain = sample(950, 3); // 10 chunks: 8 + 2
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain, b"x"]));
    e.backend.ops.borrow_mut().clear();

    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    assert_eq!(cdn_opens(&e.world), 1);
    let aid = crate::kept::attachment_id(&id, 0);
    let chunk = |n: u32| kept_key(&client, "kept", &crate::kept::chunk_key(&aid, n));
    let index = kept_key(&client, "kept-index", &aid);
    let ops: Vec<Op> = e.backend.ops.borrow().clone();
    let mut expected: Vec<Op> = vec![];
    for n in 0..8 {
        expected.push(("put", chunk(n)));
    }
    expected.push(("flush", vec![]));
    expected.extend([("put", chunk(8)), ("put", chunk(9)), ("flush", vec![])]);
    expected.extend([("put", index.clone()), ("flush", vec![])]);
    assert_eq!(ops, expected, "chunks in commits of at most 8, index last");
    let rec = pool
        .run_until(crate::kept::get_index(&client.store().unwrap(), &aid))
        .unwrap()
        .unwrap();
    assert_eq!(
        rec,
        crate::kept::KeptRecord::V1 {
            size: 950,
            chunks: 10,
            sha256: Sha256::digest(&plain).into(),
            content_type: "image/test0".into(),
        }
    );

    // Read back from the vault: the CDN is gone, nothing is downloaded.
    e.world.cdn.borrow_mut().clear();
    let o = pool.run_until(client.open_attachment(&id, 0)).unwrap();
    assert_eq!(&**o.bytes, &plain[..]);
    assert_eq!(o.content_type, "image/test0");
    assert_eq!(cdn_opens(&e.world), 1);
    // Keeping again is a no-op.
    e.backend.ops.borrow_mut().clear();
    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    assert!(e.backend.ops.borrow().is_empty());

    // The views say which attachment is kept.
    let conv = id.rsplit_once('.').unwrap().0;
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(conv, u64::MAX, 10)).unwrap())
            .unwrap();
    assert_eq!(msgs[0]["attachments"][0]["kept"], true);
    assert_eq!(msgs[0]["attachments"][1]["kept"], false);

    // Range checks as for opening.
    for (m, i) in [(id.as_str(), 2), (id.as_str(), u32::MAX), ("nope.1", 0)] {
        assert_eq!(
            pool.run_until(client.keep_attachment(m, i)).unwrap_err(),
            KeepFailure::NotFound
        );
        assert_eq!(
            pool.run_until(client.unkeep_attachment(m, i)).unwrap_err(),
            KeepFailure::NotFound
        );
    }
}

#[test]
fn kept_namespace_is_never_listed() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(1000, CHUNK);
    // Sealed mode: a namespace's keys share its 16-byte tag.
    let tag = kept_key(&client, "kept", "x")[..16].to_vec();
    *e.backend.forbid_scan.borrow_mut() = Some(tag);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&sample(450, 1)]));
    let (id2, _) = pool.run_until(store_with_attachments(&e, &client, 6, &[&sample(600, 2)]));
    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    assert_eq!(
        pool.run_until(client.keep_attachment(&id2, 0)).unwrap_err(),
        KeepFailure::CapReached
    );
    pool.run_until(client.open_attachment(&id, 0)).unwrap();
    let conv = id.rsplit_once('.').unwrap().0;
    pool.run_until(client.messages(conv, u64::MAX, 10)).unwrap();
    pool.run_until(client.unkeep_attachment(&id, 0)).unwrap();
    pool.run_until(client.keep_attachment(&id2, 0)).unwrap();
    assert_eq!(e.backend.forbidden_scans.get(), 0);
    // The guard works: a list of `kept` is caught.
    let store = client.store().unwrap();
    assert!(pool.run_until(store.list::<Vec<u8>>("kept")).is_err());
    assert_eq!(e.backend.forbidden_scans.get(), 1);
}

#[test]
fn keep_over_cap_is_refused() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(1500, CHUNK);
    let (a, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&sample(1000, 1)]));
    let (b, _) = pool.run_until(store_with_attachments(&e, &client, 6, &[&sample(501, 2)]));
    let (c, _) = pool.run_until(store_with_attachments(&e, &client, 7, &[&sample(500, 3)]));
    pool.run_until(client.keep_attachment(&a, 0)).unwrap();
    assert_eq!(cdn_opens(&e.world), 1);
    e.backend.ops.borrow_mut().clear();
    // 1000 + 501 > 1500: refused before downloading or writing anything.
    assert_eq!(
        pool.run_until(client.keep_attachment(&b, 0)).unwrap_err(),
        KeepFailure::CapReached
    );
    assert_eq!(cdn_opens(&e.world), 1);
    // Nothing written (only the cleanup's blind deletes of its chunks).
    assert!(e.backend.ops.borrow().iter().all(|o| o.0 != "put"));
    assert_eq!(KeepFailure::CapReached.code(), "capReached");
    // Exactly at the cap is fine.
    pool.run_until(client.keep_attachment(&c, 0)).unwrap();
    // Freeing space makes room again.
    pool.run_until(client.unkeep_attachment(&a, 0)).unwrap();
    pool.run_until(client.keep_attachment(&b, 0)).unwrap();
}

#[test]
fn unkeep_deletes_chunks_and_index() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    client.set_open_cache_cap(0);
    let plain = sample(250, 4);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain]));
    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    let aid = crate::kept::attachment_id(&id, 0);
    let keys: Vec<Vec<u8>> = (0..3)
        .map(|n| kept_key(&client, "kept", &crate::kept::chunk_key(&aid, n)))
        .chain([kept_key(&client, "kept-index", &aid)])
        .collect();
    assert!(keys.iter().all(|k| raw_has(&e, k)));
    let flushes = e.backend.flushes.get();

    pool.run_until(client.unkeep_attachment(&id, 0)).unwrap();
    assert!(
        keys.iter().all(|k| !raw_has(&e, k)),
        "chunks and index gone"
    );
    assert!(e.backend.flushes.get() > flushes, "committed");
    // Opening downloads again.
    let o = pool.run_until(client.open_attachment(&id, 0)).unwrap();
    assert_eq!(&**o.bytes, &plain[..]);
    assert_eq!(cdn_opens(&e.world), 2);
    // Unkeeping what is not kept is fine.
    pool.run_until(client.unkeep_attachment(&id, 0)).unwrap();
}

#[test]
fn tampered_chunk_is_damaged() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    client.set_open_cache_cap(0);
    let plain = sample(250, 5);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain]));
    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    e.world.cdn.borrow_mut().clear();
    let aid = crate::kept::attachment_id(&id, 0);
    let store = client.store().unwrap();
    let put = |n: u32, v: &[u8]| {
        pool_put(&store, &crate::kept::chunk_key(&aid, n), v);
    };
    // Same length, other bytes: the hash does not match.
    let mut other = plain[100..200].to_vec();
    other[0] ^= 1;
    put(1, &other);
    let open = |pool: &mut LocalPool| pool.run_until(client.open_attachment(&id, 0));
    assert_eq!(open(&mut pool).unwrap_err(), AttachmentFailure::Damaged);
    // Too long, or a chunk missing: damaged too.
    put(1, &sample(150, 0));
    assert_eq!(open(&mut pool).unwrap_err(), AttachmentFailure::Damaged);
    put(1, &plain[100..200]);
    assert_eq!(&**open(&mut pool).unwrap().bytes, &plain[..]);
    // An index whose chunk count does not fit its size.
    let rec = |chunks: u32| crate::kept::KeptRecord::V1 {
        size: 250,
        chunks,
        sha256: Sha256::digest(&plain).into(),
        content_type: "image/test0".into(),
    };
    let put_index = |r: crate::kept::KeptRecord| {
        futures::executor::block_on(store.put_encoded("kept-index", &aid, &r.encode().unwrap()))
            .unwrap();
    };
    put_index(rec(2));
    assert_eq!(open(&mut pool).unwrap_err(), AttachmentFailure::Damaged);
    put_index(rec(3));
    assert!(open(&mut pool).is_ok());
    pool.run_until(store.delete("kept", &crate::kept::chunk_key(&aid, 2)))
        .unwrap();
    assert_eq!(open(&mut pool).unwrap_err(), AttachmentFailure::Damaged);
    assert_eq!(cdn_opens(&e.world), 1, "never falls back to the CDN");
}

fn pool_put<B: KvBackend + Clone>(store: &EncryptedStore<B>, key: &str, v: &[u8]) {
    futures::executor::block_on(store.put_encoded("kept", key, v)).unwrap();
}

#[test]
fn partial_keep_without_index_is_cleaned() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    client.set_open_cache_cap(0);
    let plain = sample(250, 6);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain]));
    let aid = crate::kept::attachment_id(&id, 0);
    let store = client.store().unwrap();
    let chunks: Vec<Vec<u8>> = (0..3)
        .map(|n| kept_key(&client, "kept", &crate::kept::chunk_key(&aid, n)))
        .collect();
    let partial = || {
        pool_put(&store, &crate::kept::chunk_key(&aid, 0), &plain[..100]);
        pool_put(&store, &crate::kept::chunk_key(&aid, 1), &plain[100..200]);
    };
    // A keep that stopped before its index entry: not kept, opened from
    // the CDN.
    partial();
    let o = pool.run_until(client.open_attachment(&id, 0)).unwrap();
    assert_eq!(&**o.bytes, &plain[..]);
    assert_eq!(cdn_opens(&e.world), 1);
    // Unkeep cleans it up.
    pool.run_until(client.unkeep_attachment(&id, 0)).unwrap();
    assert!(chunks.iter().all(|k| !raw_has(&e, k)));
    // So does a keep that fails.
    partial();
    e.world.cdn.borrow_mut().clear();
    assert_eq!(
        pool.run_until(client.keep_attachment(&id, 0)).unwrap_err(),
        KeepFailure::Gone
    );
    assert!(chunks.iter().all(|k| !raw_has(&e, k)));
}

#[test]
fn lock_during_keep_writes_nothing_more() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&sample(950, 7)]));
    let aid = crate::kept::attachment_id(&id, 0);
    // Hold the write of chunk 3.
    let held = kept_key(&client, "kept", &crate::kept::chunk_key(&aid, 3));
    *e.backend.gate.watch.borrow_mut() = Some((held, 0));
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.keep_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get());
    let ops = e.backend.ops.borrow().len();
    pool.run_until(client.lock());
    e.backend.gate.release();
    pool.run_until_stalled();
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap_err(),
        KeepFailure::NotFound
    );
    // Only the held put itself completed; no flush, no index.
    let after: Vec<&str> = e.backend.ops.borrow()[ops..].iter().map(|o| o.0).collect();
    assert_eq!(after, vec!["put"]);
    // The next session's unkeep removes the leftover chunks.
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    again.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let chunks: Vec<Vec<u8>> = (0..10)
        .map(|n| kept_key(&again, "kept", &crate::kept::chunk_key(&aid, n)))
        .collect();
    assert_eq!(chunks.iter().filter(|k| raw_has(&e, k)).count(), 4);
    pool.run_until(again.unkeep_attachment(&id, 0)).unwrap();
    assert!(chunks.iter().all(|k| !raw_has(&e, k)));
}

#[test]
fn cap_reached_after_partial_keep_leaves_no_chunks() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(100, CHUNK);
    let plain = sample(250, 6);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain]));
    let aid = crate::kept::attachment_id(&id, 0);
    let store = client.store().unwrap();
    pool_put(&store, &crate::kept::chunk_key(&aid, 0), &plain[..100]);
    pool_put(&store, &crate::kept::chunk_key(&aid, 1), &plain[100..200]);
    assert_eq!(
        pool.run_until(client.keep_attachment(&id, 0)).unwrap_err(),
        KeepFailure::CapReached
    );
    let chunks: Vec<Vec<u8>> = (0..3)
        .map(|n| kept_key(&client, "kept", &crate::kept::chunk_key(&aid, n)))
        .collect();
    assert!(chunks.iter().all(|k| !raw_has(&e, k)));
    assert_eq!(cdn_opens(&e.world), 0);
}

#[test]
fn open_during_unkeep_falls_back_to_download() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    client.set_open_cache_cap(0);
    let plain = sample(250, 2);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain]));
    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    let aid = crate::kept::attachment_id(&id, 0);
    // Hold the open's read of chunk 1; meanwhile an unkeep removes the
    // index entry and the chunk.
    let held = kept_key(&client, "kept", &crate::kept::chunk_key(&aid, 1));
    *e.backend.gate.watch.borrow_mut() = Some((held, 0));
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.open_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get());
    let store = client.store().unwrap();
    pool.run_until(store.delete("kept-index", &aid)).unwrap();
    pool.run_until(store.delete("kept", &crate::kept::chunk_key(&aid, 1)))
        .unwrap();
    e.backend.gate.release();
    pool.run_until_stalled();
    let o = result.borrow_mut().take().unwrap().unwrap();
    assert_eq!(&**o.bytes, &plain[..]);
    assert_eq!(cdn_opens(&e.world), 2, "downloaded, not damaged");
}

/// A linked, connected client with one stored attachment message per
/// plaintext queued for auto-keep; returns (client, msg ids, push sender,
/// events).
#[allow(clippy::type_complexity)]
fn auto_keep_setup(
    pool: &mut LocalPool,
    e: &Env,
    cap: u64,
    plains: &[&[u8]],
) -> (
    C,
    Vec<String>,
    mpsc::UnboundedSender<WebSocketRequestMessage>,
    Rc<RefCell<Vec<Value>>>,
) {
    let (client, _phone) = pool.run_until(link(e));
    client.set_kept_limits(cap, CHUNK);
    let mut ids = vec![];
    for (i, p) in plains.iter().enumerate() {
        let (id, _) = pool.run_until(store_with_attachments(e, &client, 100 + i as u64, &[p]));
        let store = client.store().unwrap();
        pool.run_until(store.put(
            crate::kept::NS_KEEPQ,
            &crate::kept::attachment_id(&id, 0),
            &(),
        ))
        .unwrap();
        ids.push(id);
    }
    let (push_tx, push_rx) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(push_rx);
    e.world.close_on_push_end.set(true);
    let (sink, events) = events_sink();
    let _done = spawn_run(pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    (client, ids, push_tx, events)
}

fn queue_empty(tx: &mpsc::UnboundedSender<WebSocketRequestMessage>, id: u64) {
    tx.unbounded_send(WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some("/api/v1/queue/empty".into()),
        body: None,
        headers: vec![],
        id: Some(id),
    })
    .unwrap();
}

fn queued(pool: &mut LocalPool, client: &C) -> usize {
    let store = client.store().unwrap();
    pool.run_until(store.list::<()>(crate::kept::NS_KEEPQ))
        .unwrap()
        .len()
}

#[test]
fn auto_keep_queue_survives_reconnect() {
    let (mut pool, e) = env();
    let plain = sample(250, 8);
    let (client, ids, push, events) = auto_keep_setup(&mut pool, &e, KEPT_CAP_BYTES, &[&plain]);
    // Not before the server's queue was delivered.
    assert_eq!(cdn_opens(&e.world), 0);
    // The CDN fails: a network error keeps the entry, no retry on this
    // connection.
    let path = "/attachments/k100_0".to_owned();
    let blob = e.world.cdn.borrow_mut().insert(path.clone(), (500, vec![]));
    queue_empty(&push, 1);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    assert_eq!(queued(&mut pool, &client), 1);
    queue_empty(&push, 2);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1, "not retried on this connection");

    // Reconnect: the entry is worked again after the queue.
    e.world.cdn.borrow_mut().insert(path, blob.unwrap());
    let (push2, rx2) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(rx2);
    drop(push);
    pool.run_until_stalled();
    e.clock.advance(1_000);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    queue_empty(&push2, 3);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 2);
    assert_eq!(queued(&mut pool, &client), 0);
    let aid = crate::kept::attachment_id(&ids[0], 0);
    assert!(
        pool.run_until(crate::kept::get_index(&client.store().unwrap(), &aid))
            .unwrap()
            .is_some()
    );
    let ev = events.borrow();
    let up = ev
        .iter()
        .find(|v| v["type"] == "messageUpdated")
        .expect("messageUpdated");
    assert_eq!(up["message"]["id"], ids[0].as_str());
    assert_eq!(up["message"]["attachments"][0]["kept"], true);
    drop(ev);
    pool.run_until(client.lock());
}

#[test]
fn auto_keep_cap_emits_event_once() {
    let (mut pool, e) = env();
    let (a, b) = (sample(300, 1), sample(300, 2));
    let (client, _ids, push, events) = auto_keep_setup(&mut pool, &e, 200, &[&a, &b]);
    queue_empty(&push, 1);
    pool.run_until_stalled();
    let caps = |ev: &Rc<RefCell<Vec<Value>>>| {
        ev.borrow()
            .iter()
            .filter(|v| **v == json!({"type": "keepCapReached"}))
            .count()
    };
    assert_eq!(caps(&events), 1);
    assert_eq!(queued(&mut pool, &client), 0, "both entries dropped");
    assert_eq!(cdn_opens(&e.world), 0);
    // Another over-cap entry later in the session: no second notice.
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 300, &[&sample(300, 3)]));
    let store = client.store().unwrap();
    pool.run_until(store.put(
        crate::kept::NS_KEEPQ,
        &crate::kept::attachment_id(&id, 0),
        &(),
    ))
    .unwrap();
    drop(store);
    queue_empty(&push, 2);
    pool.run_until_stalled();
    assert_eq!(queued(&mut pool, &client), 0);
    assert_eq!(caps(&events), 1);
    pool.run_until(client.lock());
}

#[test]
fn set_auto_keep_updates_conversation_and_enqueue_wakes_the_queue() {
    let (mut pool, e) = env();
    let plain = sample(250, 9);
    let (client, ids, push, events) = auto_keep_setup(&mut pool, &e, KEPT_CAP_BYTES, &[]);
    assert!(ids.is_empty());
    queue_empty(&push, 1);
    pool.run_until_stalled();

    // A conversation to switch: a stored message from someone.
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 400, &[&plain]));
    let conv = id.rsplit_once('.').unwrap().0.to_owned();
    let store = client.store().unwrap();
    let c = crate::model::Conversation {
        id: conv.clone(),
        kind: crate::model::ConversationKind::Direct,
        title: "x".into(),
        last_ts: 400,
        unread: 0,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    };
    pool.run_until(crate::receive::put_conversation(&store, &c))
        .unwrap();
    assert_eq!(
        pool.run_until(client.set_auto_keep("nobody", true))
            .unwrap_err(),
        KeepFailure::NotFound
    );
    pool.run_until(client.set_auto_keep(&conv, true)).unwrap();
    let last = events.borrow().last().cloned().unwrap();
    assert_eq!(last["type"], "conversationUpdated");
    assert_eq!(last["conversation"]["autoKeep"], true);
    let convs: Value =
        serde_json::from_str(&pool.run_until(client.conversations()).unwrap()).unwrap();
    assert_eq!(convs[0]["autoKeep"], true);

    // An enqueue during the connection wakes the worker once the batch is
    // committed.
    pool.run_until(store.put(
        crate::kept::NS_KEEPQ,
        &crate::kept::attachment_id(&id, 0),
        &(),
    ))
    .unwrap();
    drop(store);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 0, "no wake-up yet");
    client.session().unwrap().receiver.mark_keep_enqueued();
    push.unbounded_send(WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some("/api/v1/message".into()),
        body: Some(b"not an envelope".to_vec()),
        headers: vec![format!("X-Signal-Timestamp:{}", T0 + 20)],
        id: Some(2),
    })
    .unwrap();
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    assert_eq!(queued(&mut pool, &client), 0);

    pool.run_until(client.lock());
    assert_eq!(
        pool.run_until(client.set_auto_keep(&conv, false))
            .unwrap_err(),
        KeepFailure::NotFound
    );
}

/// Make every `get` of contact `aci`'s name record fail: write one and
/// fail its physical key.
fn fail_name_reads(pool: &mut LocalPool, e: &Env, client: &C, aci: &str) {
    let store = client.store().unwrap();
    let mut names = crate::model::ContactNames::default();
    names.nickname_given = Some("Nick".into());
    pool.run_until(crate::receive::put_contact(&store, aci, &names))
        .unwrap();
    let key = e
        .backend
        .ops
        .borrow()
        .iter()
        .rev()
        .find(|(op, _)| *op == "put")
        .map(|(_, k)| k.clone())
        .unwrap();
    *e.backend.fail_get.borrow_mut() = Some(key);
}

#[test]
fn set_auto_keep_committed_despite_title_outage_skips_only_the_event() {
    let (mut pool, e) = env();
    let (client, _ids, push, events) = auto_keep_setup(&mut pool, &e, KEPT_CAP_BYTES, &[]);
    queue_empty(&push, 1);
    pool.run_until_stalled();
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 400, &[&sample(10, 1)]));
    let conv = id.rsplit_once('.').unwrap().0.to_owned();
    let c = crate::model::Conversation {
        id: conv.clone(),
        kind: crate::model::ConversationKind::Direct,
        title: "x".into(),
        last_ts: 400,
        unread: 0,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    };
    pool.run_until(crate::receive::put_conversation(
        &client.store().unwrap(),
        &c,
    ))
    .unwrap();
    fail_name_reads(&mut pool, &e, &client, &conv);
    let before = events.borrow().len();
    let flushes = e.backend.flushes.get();

    // The change is committed and reported as done; only its event (which
    // needs the title) is skipped.
    pool.run_until(client.set_auto_keep(&conv, true)).unwrap();
    assert!(e.backend.flushes.get() > flushes, "committed");
    let store = client.store().unwrap();
    let c = pool
        .run_until(crate::receive::get_conversation(&store, &conv))
        .unwrap()
        .unwrap();
    assert!(c.auto_keep);
    assert!(
        events.borrow()[before..]
            .iter()
            .all(|ev| ev["type"] != "conversationUpdated"),
        "{:?}",
        &events.borrow()[before..]
    );
    pool.run_until(client.lock());
}

#[test]
fn report_imported_counts_unreadable_titles_without_content() {
    let (mut pool, e) = env();
    let (client, _ids, push, events) = auto_keep_setup(&mut pool, &e, KEPT_CAP_BYTES, &[]);
    queue_empty(&push, 1);
    pool.run_until_stalled();
    let store = client.store().unwrap();
    let ids = [
        "11111111-2222-4333-8444-555555555555",
        "22222222-2222-4333-8444-555555555555",
    ];
    for id in ids {
        let c = crate::model::Conversation {
            id: id.into(),
            kind: crate::model::ConversationKind::Direct,
            title: "x".into(),
            last_ts: 1,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        pool.run_until(crate::receive::put_conversation(&store, &c))
            .unwrap();
    }
    fail_name_reads(&mut pool, &e, &client, ids[0]);
    assert_eq!(client.title_read_failures(), 0);
    let before = events.borrow().len();
    let touched: Vec<String> = ids.iter().map(|s| (*s).to_owned()).collect();
    pool.run_until(
        client
            .inner
            .report_imported(&client.session().unwrap(), &touched),
    );
    let ev = events.borrow()[before..].to_vec();
    // The readable conversation is shown; the other is counted (no
    // content: a number), never shown with a fallback title.
    let updated: Vec<&Value> = ev
        .iter()
        .filter(|e| e["type"] == "conversationUpdated")
        .map(|e| &e["conversation"]["id"])
        .collect();
    assert_eq!(updated, vec![&json!(ids[1])]);
    let imported = ev.iter().find(|e| e["type"] == "historyImported").unwrap();
    assert_eq!(imported["convIds"], json!([ids[1]]));
    assert_eq!(client.title_read_failures(), 1);
    // set_auto_keep's skipped event counts too.
    pool.run_until(client.set_auto_keep(ids[0], true)).unwrap();
    assert_eq!(client.title_read_failures(), 2);
    pool.run_until(client.lock());
}

#[test]
fn connection_drop_stops_keep_queue_and_reconnects() {
    let (mut pool, e) = env();
    let (client, ids, push, _events) =
        auto_keep_setup(&mut pool, &e, KEPT_CAP_BYTES, &[&sample(250, 4)]);
    // The CDN never answers: the keep would wait for its timeout.
    *e.world.cdn_gate.borrow_mut() = Some(Rc::new(Gate::default()));
    queue_empty(&push, 1);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    let chats = |w: &World| w.opens.borrow().iter().filter(|o| o.0 == CHAT_HOST).count();
    let before = chats(&e.world);

    // The server drops the connection: the keep is abandoned at once (its
    // download closed), the entry stays, and the reconnect follows the
    // backoff without waiting for the download.
    let (_push2, rx2) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(rx2);
    drop(push);
    pool.run_until_stalled();
    assert_eq!(e.world.cdn_closed.get(), 1, "download dropped");
    assert_eq!(queued(&mut pool, &client), 1, "entry kept");
    let aid = crate::kept::attachment_id(&ids[0], 0);
    assert!(
        pool.run_until(crate::kept::get_index(&client.store().unwrap(), &aid))
            .unwrap()
            .is_none()
    );
    e.clock.advance(1_000);
    pool.run_until_stalled();
    assert_eq!(chats(&e.world), before + 1, "reconnected after 1 s");
    pool.run_until(client.lock());
}

#[test]
fn keep_and_unkeep_emit_the_current_message() {
    let (mut pool, e) = env();
    let (client, _ids, _push, events) = auto_keep_setup(&mut pool, &e, KEPT_CAP_BYTES, &[]);
    let (id, refs) = pool.run_until(store_with_attachments(&e, &client, 500, &[&sample(250, 5)]));
    let conv = id.rsplit_once('.').unwrap().0.to_owned();
    // A change to the stored message (a read sync) while the keep downloads.
    let set_status = |pool: &mut LocalPool, status: crate::model::MessageStatus| {
        let store = client.store().unwrap();
        let mut m = pool
            .run_until(crate::receive::get_message(&store, &conv, &id))
            .unwrap()
            .unwrap();
        m.status = status;
        pool.run_until(crate::receive::put_message(&store, &m))
            .unwrap();
    };
    let last_update = |events: &Rc<RefCell<Vec<Value>>>| {
        events
            .borrow()
            .iter()
            .rev()
            .find(|v| v["type"] == "messageUpdated")
            .cloned()
            .expect("messageUpdated")
    };
    let gate = Rc::new(Gate::default());
    *e.world.cdn_gate.borrow_mut() = Some(gate.clone());
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.keep_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    set_status(&mut pool, crate::model::MessageStatus::Read);
    gate.release();
    pool.run_until_stalled();
    result.borrow_mut().take().unwrap().unwrap();
    let up = last_update(&events);
    assert_eq!(up["message"]["id"], id.as_str());
    assert_eq!(up["message"]["status"], "read");
    assert_eq!(up["message"]["attachments"][0]["kept"], true);

    // Unkeep: the change lands while a chunk delete is held.
    set_status(&mut pool, crate::model::MessageStatus::Delivered);
    let aid = crate::kept::attachment_id(&id, 0);
    let held = kept_key(&client, "kept", &crate::kept::chunk_key(&aid, 0));
    *e.backend.gate.watch.borrow_mut() = Some((held, 0));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.unkeep_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get());
    set_status(&mut pool, crate::model::MessageStatus::Read);
    e.backend.gate.release();
    pool.run_until_stalled();
    result.borrow_mut().take().unwrap().unwrap();
    let up = last_update(&events);
    assert_eq!(up["message"]["status"], "read");
    assert_eq!(up["message"]["attachments"][0]["kept"], false);
    drop(refs);
    pool.run_until(client.lock());
}

#[test]
fn cdn_body_over_cap_is_damaged_and_leaves_the_queue() {
    let (mut pool, e) = env();
    let plain = sample(250, 3);
    let (client, ids, push, _events) = auto_keep_setup(&mut pool, &e, KEPT_CAP_BYTES, &[&plain]);
    // The CDN answers with far more than the pointer's size allows.
    e.world
        .cdn
        .borrow_mut()
        .insert("/attachments/k100_0".into(), (200, vec![0u8; 64 * 1024]));
    queue_empty(&push, 1);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    assert_eq!(queued(&mut pool, &client), 0, "never keepable: dropped");
    assert_eq!(
        pool.run_until(client.open_attachment(&ids[0], 0))
            .unwrap_err(),
        AttachmentFailure::Damaged
    );
    pool.run_until(client.lock());
}

// ---- Theme setting ----

fn raw_theme(pool: &mut LocalPool, client: &C) -> Option<Vec<u8>> {
    let store = client.store().unwrap();
    pool.run_until(store.get_with(NS_SETTINGS, K_THEME, |b| Ok(b.to_vec())))
        .unwrap()
}

#[test]
fn theme_defaults_to_dark() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    assert_eq!(pool.run_until(client.theme()).unwrap(), ThemeMode::Dark);
    assert_eq!(
        raw_theme(&mut pool, &client),
        None,
        "reading writes nothing"
    );
    assert_eq!(ThemeMode::Dark.as_str(), "dark");
    assert_eq!(ThemeMode::Light.as_str(), "light");
    assert_eq!(ThemeMode::parse("dark"), Some(ThemeMode::Dark));
    assert_eq!(ThemeMode::parse("light"), Some(ThemeMode::Light));
    assert_eq!(ThemeMode::parse("system"), None, "no longer a choice");
    assert_eq!(ThemeMode::parse("Dark"), None);
    // Locked: no store, no setting.
    pool.run_until(client.lock());
    assert!(pool.run_until(client.theme()).is_err());
    assert!(pool.run_until(client.set_theme(ThemeMode::Dark)).is_err());
}

#[test]
fn stored_system_theme_reads_as_dark() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    // A previous build stored V1 { System } (discriminant 0): it reads as Dark,
    // and the record is left as it is (no format change, no rewrite on read).
    let store = client.store().unwrap();
    pool.run_until(store.put_encoded(NS_SETTINGS, K_THEME, &[1, 0]))
        .unwrap();
    assert_eq!(pool.run_until(client.theme()).unwrap(), ThemeMode::Dark);
    assert_eq!(raw_theme(&mut pool, &client), Some(vec![1, 0]));
    // System can no longer be stored.
    assert!(pool.run_until(client.set_theme(ThemeMode::System)).is_err());
    assert_eq!(raw_theme(&mut pool, &client), Some(vec![1, 0]));
}

#[test]
fn set_theme_persists_versioned_record() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    e.backend.ops.borrow_mut().clear();
    pool.run_until(client.set_theme(ThemeMode::Dark)).unwrap();
    let key = kept_key(&client, NS_SETTINGS, K_THEME);
    assert_eq!(
        *e.backend.ops.borrow(),
        vec![("put", key), ("flush", vec![])],
        "written, then committed"
    );
    // V1 (postcard discriminant 1), then the mode (Dark = 2).
    assert_eq!(raw_theme(&mut pool, &client), Some(vec![1, 2]));
    assert_eq!(pool.run_until(client.theme()).unwrap(), ThemeMode::Dark);
    pool.run_until(client.set_theme(ThemeMode::Light)).unwrap();
    assert_eq!(raw_theme(&mut pool, &client), Some(vec![1, 1]));

    // Survives a lock: it is in the store, not in memory.
    pool.run_until(client.lock());
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    assert_eq!(pool.run_until(again.theme()).unwrap(), ThemeMode::Light);
    pool.run_until(again.set_theme(ThemeMode::Dark)).unwrap();
    assert_eq!(raw_theme(&mut pool, &again), Some(vec![1, 2]));
    assert_eq!(pool.run_until(again.theme()).unwrap(), ThemeMode::Dark);
}

#[test]
fn theme_record_rejects_unknown_version() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let store = client.store().unwrap();
    for bad in [
        &[2u8, 2][..], // unknown version
        &[31, 0],
        &[0, 2],    // not a version tag
        &[1, 3],    // unknown mode
        &[1, 2, 0], // trailing bytes
        &[1],
        &[],
    ] {
        pool.run_until(store.put_encoded(NS_SETTINGS, K_THEME, bad))
            .unwrap();
        assert!(pool.run_until(client.theme()).is_err(), "{bad:?}");
    }
    let e2 = ThemeRecord::decode(&[2, 2]).unwrap_err().to_string();
    assert!(e2.contains("unknown record version 2"), "{e2}");
    for m in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
        let r = ThemeRecord::V1 { mode: m };
        assert_eq!(ThemeRecord::decode(&r.encode().unwrap()).unwrap(), r);
    }
}

// ---- Notifications setting ----

fn raw_notify(pool: &mut LocalPool, client: &C) -> Option<Vec<u8>> {
    let store = client.store().unwrap();
    pool.run_until(store.get_with(NS_SETTINGS, K_NOTIFY, |b| Ok(b.to_vec())))
        .unwrap()
}

#[test]
fn notify_defaults_off_and_persists() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    assert!(
        !pool.run_until(client.get_notify()).unwrap(),
        "off by default"
    );
    assert_eq!(
        raw_notify(&mut pool, &client),
        None,
        "reading writes nothing"
    );
    e.backend.ops.borrow_mut().clear();
    pool.run_until(client.set_notify(true)).unwrap();
    let key = kept_key(&client, NS_SETTINGS, K_NOTIFY);
    assert_eq!(
        *e.backend.ops.borrow(),
        vec![("put", key), ("flush", vec![])],
        "written, then committed"
    );
    assert_eq!(raw_notify(&mut pool, &client), Some(vec![1, 1]));
    assert!(pool.run_until(client.get_notify()).unwrap());

    // Survives a lock: it is in the store, not in memory.
    pool.run_until(client.lock());
    assert!(pool.run_until(client.get_notify()).is_err(), "locked");
    assert!(pool.run_until(client.set_notify(false)).is_err(), "locked");
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    assert!(pool.run_until(again.get_notify()).unwrap());
    pool.run_until(again.set_notify(false)).unwrap();
    assert_eq!(raw_notify(&mut pool, &again), Some(vec![1, 0]));
    assert!(!pool.run_until(again.get_notify()).unwrap());
}

#[test]
fn notify_bad_record_is_an_error_not_off() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let store = client.store().unwrap();
    for bad in [&[2u8, 1][..], &[1, 2], &[1, 1, 0], &[1], &[]] {
        pool.run_until(store.put_encoded(NS_SETTINGS, K_NOTIFY, bad))
            .unwrap();
        assert!(pool.run_until(client.get_notify()).is_err(), "{bad:?}");
    }
}

// --- Link with history (link-and-sync transfer) ---

use crate::backup::state::{ImportState, load_state};
use crate::backup::transfer::{TransferOutcome, wait_for_archive};
use crate::model::{HistoryDetail, HistoryPhase};

const BACKUP_KEY: [u8; 32] = [0x42; 32];
const TRANSFER_PATH: &str = "/v1/devices/transfer_archive?timeout=300";
const ARCHIVE_KEY: &str = "archiveKey_1-x";

fn transfer_json(v: Value) -> (u16, Vec<u8>) {
    (200, v.to_string().into_bytes())
}

fn locator() -> (u16, Vec<u8>) {
    transfer_json(json!({"cdn": 2, "key": ARCHIVE_KEY}))
}

/// A valid (MAC-checked) archive for `phone`'s ACI under [`BACKUP_KEY`].
fn archive_for(phone: &Phone) -> Vec<u8> {
    let keys = crate::backup::derive_keys(&BACKUP_KEY, &phone.aci).unwrap();
    crate::backup::tests::make_archive(&keys, &[crate::backup::tests::info()])
}

fn stored_backup_key(pool: &mut LocalPool, client: &C) -> Option<[u8; 32]> {
    let store = client.store().unwrap();
    pool.run_until(store.get::<StoredAccount>(NS, K_ACCOUNT))
        .unwrap()
        .unwrap()
        .ephemeral_backup_key
}

fn history_marker(pool: &mut LocalPool, client: &C) -> bool {
    let store = client.store().unwrap();
    pool.run_until(crate::backup::state::is_requested(&store))
        .unwrap()
}

fn import_state(pool: &mut LocalPool, client: &C) -> Option<ImportState> {
    let store = client.store().unwrap();
    pool.run_until(load_state(&store)).unwrap()
}

fn history_events(events: &RefCell<Vec<Value>>) -> Vec<Value> {
    events
        .borrow()
        .iter()
        .filter(|e| e["type"] == "historyProgress")
        .cloned()
        .collect()
}

/// Run [`wait_for_archive`] on an authenticated socket of `client`, with
/// `deadline` (server time) and the client's server time.
async fn wait_on(
    client: &C,
    clock: &FakeClock,
    deadline: &Cell<Option<u64>>,
    skip: &Signal,
) -> Result<TransferOutcome, CoreError> {
    let s = client.session().unwrap();
    let headers = auth_headers(&s.account);
    let server = client.inner.server_offset_ms.clone();
    client
        .inner
        .with_chat(CHAT_PATH, &headers, |chat| async move {
            wait_for_archive(&chat, clock, &server, deadline, async |_| Ok(()), skip).await
        })
        .await
}

/// [`wait_on`] with no deadline yet; returns the result and the server
/// time the client knows afterwards.
fn run_wait(
    pool: &mut LocalPool,
    e: &Env,
    client: &C,
) -> (Result<TransferOutcome, CoreError>, Option<u64>) {
    let skip = Signal::default();
    let deadline = Cell::new(None);
    let r = pool.run_until(wait_on(client, &e.clock, &deadline, &skip));
    (r, client.inner.server_offset_ms.now_ms(e.clock.now_ms()))
}

#[test]
fn qr_lists_backup5_only_with_history() {
    let (mut pool, e) = env();
    let (client, _phone, url) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    assert!(
        url.ends_with("&capabilities=nopni%2Cnopni2%2Cbackup5"),
        "{url}"
    );
    // The key is kept (vault only) while the transfer is unfinished, with
    // the "linked with history" marker.
    assert_eq!(stored_backup_key(&mut pool, &client), Some(BACKUP_KEY));
    assert!(history_marker(&mut pool, &client));

    let (mut pool, e) = env();
    let (client, _phone, url) = pool.run_until(link_with(&e, false, Some(BACKUP_KEY)));
    assert!(url.ends_with("&capabilities=nopni%2Cnopni2"), "{url}");
    assert!(!url.contains("backup5"));
    // Without history the key is never stored.
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    assert!(!history_marker(&mut pool, &client));
}

#[test]
fn wait_polls_until_200() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    e.world
        .transfer
        .borrow_mut()
        .extend([(204, vec![]), (204, vec![]), locator()]);
    let (r, server) = run_wait(&mut pool, &e, &client);
    assert_eq!(
        r.unwrap(),
        TransferOutcome::Archive {
            cdn: 2,
            key: Zeroizing::new(ARCHIVE_KEY.into())
        }
    );
    assert_eq!(e.world.requests_to("GET", TRANSFER_PATH).len(), 3);
    assert_eq!(server, Some(SERVER_NOW));
}

#[test]
fn wait_timeout_never_passes_the_deadline() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    e.world.transfer.borrow_mut().push_back(locator());
    let skip = Signal::default();
    // Server time known (and fresh); the deadline 42.5 s ahead of it.
    let server = client.inner.server_offset_ms.clone();
    assert!(server.observe(SERVER_NOW, e.clock.now_ms()));
    let deadline = Cell::new(Some(SERVER_NOW + 42_500));
    let r = pool.run_until(wait_on(&client, &e.clock, &deadline, &skip));
    assert!(matches!(r, Ok(TransferOutcome::Archive { .. })));
    assert_eq!(
        e.world
            .requests_to("GET", "/v1/devices/transfer_archive?timeout=43")
            .len(),
        1
    );
    // Past the deadline: no history, no request.
    let n = e.world.requests.borrow().len();
    let deadline = Cell::new(Some(SERVER_NOW));
    let r = pool.run_until(wait_on(&client, &e.clock, &deadline, &skip));
    assert_eq!(r.unwrap(), TransferOutcome::NoHistory);
    assert_eq!(e.world.requests.borrow().len(), n);
}

#[test]
fn wait_404_is_no_history() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    e.world.transfer.borrow_mut().push_back((404, vec![]));
    let (r, _) = run_wait(&mut pool, &e, &client);
    assert_eq!(r.unwrap(), TransferOutcome::NoHistory);
}

#[test]
fn wait_continue_without_upload_is_no_history() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    e.world
        .transfer
        .borrow_mut()
        .push_back(transfer_json(json!({"error": "CONTINUE_WITHOUT_UPLOAD"})));
    let (r, _) = run_wait(&mut pool, &e, &client);
    assert_eq!(r.unwrap(), TransferOutcome::NoHistory);
}

#[test]
fn wait_relink_requested() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    e.world
        .transfer
        .borrow_mut()
        .push_back(transfer_json(json!({"error": "RELINK_REQUESTED"})));
    let (r, _) = run_wait(&mut pool, &e, &client);
    assert_eq!(r.unwrap(), TransferOutcome::RelinkRequested);
}

#[test]
fn wait_rejects_a_malformed_locator() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    for bad in [
        json!({"cdn": 2, "key": "../etc"}),
        json!({"cdn": 7, "key": "abc"}),
        json!({"cdn": 2}),
    ] {
        e.world.transfer.borrow_mut().push_back(transfer_json(bad));
        let (r, _) = run_wait(&mut pool, &e, &client);
        assert!(matches!(r, Ok(TransferOutcome::Rejected)), "{r:?}");
    }
}

#[test]
fn wait_skip_ends_early() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let skip = Rc::new(Signal::default());
    let result: Rc<RefCell<Option<Result<TransferOutcome, CoreError>>>> = Rc::default();
    let (c, k, r, clock) = (
        client.clone(),
        skip.clone(),
        result.clone(),
        e.clock.clone(),
    );
    pool.spawner()
        .spawn_local(async move {
            let deadline = Cell::new(None);
            *r.borrow_mut() = Some(wait_on(&c, &clock, &deadline, &k).await);
        })
        .unwrap();
    pool.run_until_stalled();
    // The long poll is open and unanswered.
    assert_eq!(e.world.requests_to("GET", TRANSFER_PATH).len(), 1);
    assert!(result.borrow().is_none());
    skip.fire();
    pool.run_until_stalled();
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap(),
        TransferOutcome::Skipped
    );
}

#[test]
fn state_persisted_before_download_and_skip_refused_after() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_for(&phone)),
    );
    // Hold the download; record the store ops at the moment it starts.
    let gate = Rc::new(Gate::default());
    *w.cdn_gate.borrow_mut() = Some(gate.clone());
    let state_key = client
        .store()
        .unwrap()
        .physical_key_for_test("import", "state");
    let ops_at_open: Rc<RefCell<Option<Vec<Op>>>> = Rc::default();
    {
        let (ops, at) = (e.backend.ops.clone(), ops_at_open.clone());
        *w.cdn_open_hook.borrow_mut() = Some(Box::new(move || {
            *at.borrow_mut() = Some(ops.borrow().clone());
        }));
    }
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();

    // The locator was saved and committed before the download started.
    let ops = ops_at_open.borrow().clone().expect("download started");
    let put = ops
        .iter()
        .rposition(|(op, k)| *op == "put" && *k == state_key)
        .expect("state written before the download");
    assert!(
        ops[put..].iter().any(|(op, _)| *op == "flush"),
        "state committed before the download"
    );
    let st = import_state(&mut pool, &client).expect("import/state");
    assert_eq!(st.v, 3);
    assert_eq!(st.cdn, 2);
    assert_eq!(st.cdn_key.as_str(), ARCHIVE_KEY);
    assert_eq!(st.ephemeral_backup_key, BACKUP_KEY);
    assert_eq!(st.archive_id, <[u8; 32]>::from(Sha256::digest(ARCHIVE_KEY)));
    assert_eq!(st.next_frame, 0);
    let phases: Vec<Value> = history_events(&events)
        .iter()
        .map(|e| e["phase"].clone())
        .collect();
    assert_eq!(phases, vec![json!("waiting"), json!("downloading")]);
    // Waiting carries the longest wait for the UI's "up to N min".
    let waiting = &history_events(&events)[0];
    assert_eq!(
        (waiting["done"].clone(), waiting["total"].clone()),
        (json!(0), json!(crate::backup::transfer::WAIT_MS))
    );
    let status = client.history_status();
    assert!(status.running);
    assert_eq!(status.progress.unwrap().phase, HistoryPhase::Downloading);

    // Past the wait a skip is refused: nothing changes, the download goes on.
    assert!(pool.run_until(client.skip_history()).is_err());
    pool.run_until_stalled();
    assert_eq!(w.cdn_closed.get(), 0);
    assert!(client.history_status().running);
    assert!(import_state(&mut pool, &client).is_some());
    assert_eq!(stored_backup_key(&mut pool, &client), Some(BACKUP_KEY));
    assert!(history_marker(&mut pool, &client));
    // Stop for now instead: the download is dropped, the state stays.
    pool.run_until(client.stop_history()).unwrap();
    pool.run_until_stalled();
    assert_eq!(w.cdn_closed.get(), 1);
    assert!(!client.history_status().running);
    assert!(import_state(&mut pool, &client).is_some());
    // Even with no job running, a stored locator cannot be skipped.
    assert!(pool.run_until(client.skip_history()).is_err());
    assert!(import_state(&mut pool, &client).is_some());
    assert!(
        !history_events(&events)
            .iter()
            .any(|e| e["phase"] == "done" || e["phase"] == "failed")
    );
    // The connection itself goes on.
    assert!(client.is_linked());
    pool.run_until(client.lock());
}

#[test]
fn skip_during_the_wait_clears_the_key_and_marker() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    // No transfer answer: the long poll stays open.
    let (sink, events) = events_sink();
    let done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(e.world.requests_to("GET", TRANSFER_PATH).len(), 1);
    assert_eq!(
        client.history_status().progress.unwrap().phase,
        HistoryPhase::Waiting
    );
    pool.run_until(client.skip_history()).unwrap();
    pool.run_until_stalled();
    assert!(!client.history_status().running);
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    assert!(!history_marker(&mut pool, &client));
    assert!(import_state(&mut pool, &client).is_none());
    assert!(
        !history_events(&events)
            .iter()
            .any(|e| e["phase"] == "done" || e["phase"] == "failed")
    );
    assert!(!done.get(), "the connection goes on");
    // Nothing runs any more: a second skip is fine.
    pool.run_until(client.skip_history()).unwrap();
    pool.run_until(client.lock());
}

/// Link with history, receive the locator, hold the download, then lock.
fn link_and_lock_mid_download(pool: &mut LocalPool, e: &Env) -> Phone {
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back(locator());
    let gate = Rc::new(Gate::default());
    *w.cdn_gate.borrow_mut() = Some(gate);
    let (sink, _events) = events_sink();
    let done = spawn_run(pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert!(import_state(pool, &client).is_some());
    pool.run_until(client.lock());
    pool.run_until_stalled();
    assert!(done.get());
    *w.cdn_gate.borrow_mut() = None;
    phone
}

fn reopen(pool: &mut LocalPool, e: &Env) -> C {
    let c = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    c.set_test_roots(e.roots());
    c
}

#[test]
fn resume_after_reload_uses_stored_locator() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let phone = link_and_lock_mid_download(&mut pool, &e);
    let polls = w.requests_to("GET", TRANSFER_PATH).len();
    assert_eq!(polls, 1);
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_for(&phone)),
    );

    let client = reopen(&mut pool, &e);
    // Locked: the state stayed for the resume.
    assert!(import_state(&mut pool, &client).is_some());
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    // A resumed import needs Signal server time from the connection.
    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();

    assert_eq!(
        w.requests_to("GET", TRANSFER_PATH).len(),
        polls,
        "no new poll"
    );
    let paths = w.cdn_paths.borrow().clone();
    assert_eq!(
        paths.last().map(String::as_str),
        Some(format!("/attachments/{ARCHIVE_KEY}").as_str())
    );
    let mut phases: Vec<Value> = history_events(&events)
        .iter()
        .map(|e| e["phase"].clone())
        .collect();
    phases.dedup();
    assert_eq!(
        phases,
        vec![
            json!("downloading"),
            json!("verifying"),
            json!("importing"),
            json!("done")
        ]
    );
    // The last download step reports the real byte count.
    let size = archive_for(&phone).len() as u64;
    let last_download = history_events(&events)
        .into_iter()
        .rfind(|e| e["phase"] == "downloading")
        .unwrap();
    assert_eq!(
        (
            last_download["done"].clone(),
            last_download["total"].clone()
        ),
        (json!(size), json!(size))
    );
    // Done: the importer's last commit deleted the state and the key.
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    let status = client.history_status();
    assert!(!status.running);
    assert_eq!(status.progress.unwrap().phase, HistoryPhase::Done);
    pool.run_until(client.lock());
}

/// `PUT /api/v1/queue/empty` with `X-Signal-Timestamp: ts` (Signal-Server
/// stamps every push).
fn push_timestamp(tx: &mpsc::UnboundedSender<WebSocketRequestMessage>, ts: u64) {
    tx.unbounded_send(WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some("/api/v1/queue/empty".into()),
        body: None,
        headers: vec![format!("X-Signal-Timestamp:{ts}")],
        id: Some(ts),
    })
    .unwrap();
}

/// An archive for `phone` (under [`BACKUP_KEY`]) with `frames`.
fn archive_with(phone: &Phone, frames: &[crate::backup::Frame]) -> Vec<u8> {
    let keys = crate::backup::derive_keys(&BACKUP_KEY, &phone.aci).unwrap();
    crate::backup::tests::make_archive(&keys, frames)
}

/// The window chosen at link time travels in the marker (V3) into the
/// import: messages sent before Signal server time − 45 days are not
/// imported, and the done step counts them as `older`.
#[test]
fn window_from_linking_skips_older_messages() {
    use crate::backup::import::tests as fx;
    use crate::backup::state::{DAY_MS, HistoryMarker, HistoryWindow};
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with_window(&e, true, Some(BACKUP_KEY), Some(45)));
    assert_eq!(
        history_marker_record(&mut pool, &client),
        HistoryMarker::Requested {
            wait_started_ms: None,
            window: HistoryWindow::Days(45),
        }
    );
    let mut frames = fx::header();
    frames.push(fx::from_bob(SERVER_NOW - 46 * DAY_MS, "too old"));
    frames.push(fx::from_bob(SERVER_NOW - 44 * DAY_MS, "inside"));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "done", "done": 1, "total": 1,
               "older": 1, "detail": null})
    );
    let status = serde_json::to_value(client.history_status()).unwrap();
    assert_eq!(status["progress"]["older"], 1);
    let bob = fx::sid(fx::BOB);
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&bob, u64::MAX, 10)).unwrap())
            .unwrap();
    let bodies: Vec<&str> = msgs
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["body"].as_str().unwrap())
        .collect();
    assert_eq!(bodies, vec!["inside"]);
    pool.run_until(client.lock());
}

/// Starting the wait rewrites the marker with its start and keeps the
/// requested window.
#[test]
fn wait_start_keeps_the_window_in_the_marker() {
    use crate::backup::state::{HistoryMarker, HistoryWindow};
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone, _) = pool.run_until(link_with_window(&e, true, Some(BACKUP_KEY), Some(7)));
    w.transfer.borrow_mut().push_back((204, vec![]));
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(
        history_marker_record(&mut pool, &client),
        HistoryMarker::Requested {
            wait_started_ms: Some(SERVER_NOW),
            window: HistoryWindow::Days(7),
        }
    );
    pool.run_until(client.lock());
}

/// Only the presets are accepted; anything else rejects before linking
/// starts (no socket opened).
#[test]
fn start_linking_rejects_a_window_that_is_no_preset() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    for days in [0, 1, 30, 44, 46, 366] {
        let r = pool.run_until(client.start_linking("x", true, Some(days), &|_| {}));
        assert!(matches!(r, Err(CoreError::Protocol(_))), "{days}: {r:?}");
    }
    assert!(e.world.opens.borrow().is_empty());
    assert!(!client.is_linked());
}

#[test]
fn fresh_import_uses_transfer_server_time() {
    use crate::backup::import::tests as fx;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    // The local clock (T0) is behind Signal's (SERVER_NOW): a timer that
    // ran out between the two has expired.
    const { assert!(T0 + 60_000 < SERVER_NOW) };
    let mut frames = fx::header();
    frames.push(fx::from_bob(T0 - 5_000, "from the archive"));
    frames.push(fx::timed_from_bob(T0 - 4_000, T0 - 4_000, 64_000));
    frames.push(fx::media_from_bob(T0 - 3_000));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();

    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "done", "done": 2, "total": 3, "detail": null})
    );
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    let bob = fx::sid(fx::BOB);
    let convs: Value =
        serde_json::from_str(&pool.run_until(client.conversations()).unwrap()).unwrap();
    let titles: Vec<&str> = convs
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["title"].as_str().unwrap())
        .collect();
    assert!(titles.contains(&"Bob"), "{titles:?}");
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&bob, u64::MAX, 10)).unwrap())
            .unwrap();
    let bodies: Vec<&str> = msgs
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["body"].as_str().unwrap())
        .collect();
    assert_eq!(
        bodies,
        vec!["from the archive", ""],
        "the timed one expired"
    );

    // Media without a locator: "unavailable" (not "gone") without any
    // download, also for a keep.
    let cdn_before = w.cdn_paths.borrow().len();
    let id = format!("{bob}.{}", T0 - 3_000);
    let opened = pool.run_until(client.open_attachment(&id, 0));
    assert_eq!(opened.err(), Some(AttachmentFailure::Unavailable));
    let kept = pool.run_until(client.keep_attachment(&id, 0));
    assert_eq!(kept.err(), Some(KeepFailure::Unavailable));
    assert_eq!(w.cdn_paths.borrow().len(), cdn_before);
    pool.run_until(client.lock());
}

#[test]
fn resumed_import_waits_for_server_time() {
    use crate::backup::import::tests as fx;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let phone = link_and_lock_mid_download(&mut pool, &e);
    // While locked, the local clock jumps ten years ahead: it must not
    // decide what has expired.
    e.clock.advance(10 * 365 * 24 * 3_600_000);
    let mut frames = fx::header();
    // Running until SERVER_NOW + 1 h: kept.
    frames.push(fx::timed_from_bob(
        SERVER_NOW - 10_000,
        SERVER_NOW - 10_000,
        3_600_000,
    ));
    // Ran out before SERVER_NOW: skipped.
    frames.push(fx::timed_from_bob(
        SERVER_NOW - 20_000,
        SERVER_NOW - 20_000,
        10_000,
    ));
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    let client = reopen(&mut pool, &e);
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();

    // No server timestamp yet: the import waits, nothing written.
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "importing");
    assert!(client.history_status().running);
    let bob = fx::sid(fx::BOB);
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&bob, u64::MAX, 10)).unwrap())
            .unwrap();
    assert_eq!(msgs, json!([]));
    assert!(import_state(&mut pool, &client).is_some());

    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "done", "done": 1, "total": 2, "detail": null})
    );
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&bob, u64::MAX, 10)).unwrap())
            .unwrap();
    assert_eq!(msgs.as_array().unwrap().len(), 1);
    assert!(import_state(&mut pool, &client).is_none());
    pool.run_until(client.lock());
}

#[test]
fn resumed_import_gets_server_time_from_keepalive() {
    use crate::backup::import::tests as fx;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let phone = link_and_lock_mid_download(&mut pool, &e);
    let mut frames = fx::header();
    frames.push(fx::from_bob(SERVER_NOW - 10_000, "quiet account"));
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    w.keepalive_ts.set(Some(SERVER_NOW));
    let client = reopen(&mut pool, &e);
    // No pushes at all on this connection.
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(history_events(&events).pop().unwrap()["phase"], "importing");
    // The first keepalive (30 s) answers with Signal's time.
    e.clock.advance(30_000);
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "done", "done": 1, "total": 1, "detail": null})
    );
    assert!(import_state(&mut pool, &client).is_none());
    pool.run_until(client.lock());
}

#[test]
fn malformed_archive_after_mac_ends_unverified() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    // MAC-valid, but the frame stream is not gzip.
    let keys = crate::backup::derive_keys(&BACKUP_KEY, &phone.aci).unwrap();
    let archive = crate::backup::tests::seal(&keys, b"not a gzip stream");
    w.transfer.borrow_mut().push_back(locator());
    w.cdn
        .borrow_mut()
        .insert(format!("/attachments/{ARCHIVE_KEY}"), (200, archive));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "failed");
    assert_eq!(last["detail"], "unverified");
    assert!(import_state(&mut pool, &client).is_none());
    pool.run_until(client.lock());
}

#[test]
fn cdn_404_on_resume_ends_expired() {
    let (mut pool, e) = env();
    let _phone = link_and_lock_mid_download(&mut pool, &e);
    // No blob on the CDN any more: 404.
    let client = reopen(&mut pool, &e);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "failed", "done": 0, "total": 0, "detail": "expired"})
    );
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    assert_eq!(
        client.history_status().progress.unwrap().detail,
        Some(HistoryDetail::Expired)
    );
    pool.run_until(client.lock());
}

#[test]
fn tampered_archive_fails_unverified_and_clears() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back(locator());
    let mut archive = archive_for(&phone);
    archive[20] ^= 1;
    w.cdn
        .borrow_mut()
        .insert(format!("/attachments/{ARCHIVE_KEY}"), (200, archive));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "failed");
    assert_eq!(last["detail"], "unverified");
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    pool.run_until(client.lock());
}

#[test]
fn no_history_and_relink_clear_the_key() {
    for (answer, detail) in [
        ((404, vec![]), "no_history"),
        (
            transfer_json(json!({"error": "CONTINUE_WITHOUT_UPLOAD"})),
            "no_history",
        ),
        (
            transfer_json(json!({"error": "RELINK_REQUESTED"})),
            "relink",
        ),
    ] {
        let (mut pool, e) = env();
        let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
        e.world.transfer.borrow_mut().push_back(answer);
        let (sink, events) = events_sink();
        let _done = spawn_run(&pool, client.connect(sink).unwrap());
        pool.run_until_stalled();
        let last = history_events(&events).pop().unwrap();
        assert_eq!(last["phase"], "failed");
        assert_eq!(last["detail"], detail);
        assert_eq!(stored_backup_key(&mut pool, &client), None);
        assert!(import_state(&mut pool, &client).is_none());
        pool.run_until(client.lock());
    }
}

#[test]
fn history_without_a_key_from_the_phone_is_no_history() {
    let (mut pool, e) = env();
    let (client, _phone, url) = pool.run_until(link_with(&e, true, None));
    assert!(url.contains("backup5"));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert!(e.world.requests_to("GET", TRANSFER_PATH).is_empty());
    let ev = history_events(&events);
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0]["detail"], "no_history");
    pool.run_until(client.lock());
}

#[test]
fn stale_key_without_marker_is_cleared_without_a_wait() {
    // An account linked before the marker existed: key stored, no marker.
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let store = client.store().unwrap();
    pool.run_until(store.delete("import", "requested")).unwrap();
    pool.run_until(store.flush()).unwrap();
    drop(store);
    assert_eq!(stored_backup_key(&mut pool, &client), Some(BACKUP_KEY));

    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert!(
        e.world.requests_to("GET", TRANSFER_PATH).is_empty(),
        "no poll"
    );
    assert_eq!(stored_backup_key(&mut pool, &client), None, "key cleared");
    assert!(history_events(&events).is_empty(), "no progress events");
    let status = client.history_status();
    assert!(!status.running);
    assert!(status.progress.is_none());
    pool.run_until(client.lock());
}

fn history_marker_record(pool: &mut LocalPool, client: &C) -> crate::backup::state::HistoryMarker {
    let store = client.store().unwrap();
    pool.run_until(crate::backup::state::load_marker(&store))
        .unwrap()
}

/// An unreadable `import/requested` marker (unknown version, bad length)
/// is stale like a missing one: it and the key are cleared without a wait,
/// instead of failing the job in every session.
#[test]
fn corrupt_marker_is_cleared_with_the_stale_key() {
    use crate::backup::state::HistoryMarker;
    for bad in [&[7u8][..], &[2, 0, 0, 0][..], &[1, 1][..], &[][..]] {
        let (mut pool, e) = env();
        let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
        let store = client.store().unwrap();
        pool.run_until(store.put_encoded("import", "requested", bad))
            .unwrap();
        pool.run_until(store.flush()).unwrap();
        drop(store);
        assert_eq!(
            history_marker_record(&mut pool, &client),
            HistoryMarker::Corrupt
        );

        let (sink, events) = events_sink();
        let _done = spawn_run(&pool, client.connect(sink).unwrap());
        pool.run_until_stalled();
        assert!(
            e.world.requests_to("GET", TRANSFER_PATH).is_empty(),
            "no poll"
        );
        assert_eq!(stored_backup_key(&mut pool, &client), None, "key cleared");
        assert_eq!(
            history_marker_record(&mut pool, &client),
            HistoryMarker::Absent,
            "marker cleared"
        );
        assert!(
            history_events(&events).is_empty(),
            "{bad:?}: no progress events"
        );
        assert!(!client.history_status().running);
        pool.run_until(client.lock());
    }
}

/// A permanent 4xx from `transfer_archive` is a protocol failure; 429 and
/// 5xx stay transient (network) so the caller backs off and polls again.
#[test]
fn wait_status_classes() {
    for (status, permanent) in [
        (400, true),
        (401, true),
        (403, true),
        (410, true),
        (429, false),
        (500, false),
        (502, false),
        (503, false),
    ] {
        let (mut pool, e) = env();
        let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
        e.world.transfer.borrow_mut().push_back((status, vec![]));
        let (r, _) = run_wait(&mut pool, &e, &client);
        if permanent {
            assert!(
                matches!(r, Ok(TransferOutcome::Rejected)),
                "{status}: {r:?}"
            );
        } else {
            assert!(matches!(r, Err(CoreError::Network(_))), "{status}: {r:?}");
        }
        pool.run_until(client.lock());
    }
}

/// A 403 ends the job as a protocol failure: `failed` (no detail), the key
/// and marker kept, and no new poll on reconnects or the 5-minute retry,
/// only after an hour. A 429 keeps polling (backoff) without failing.
#[test]
fn permanent_4xx_pauses_the_wait_for_an_hour() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back((403, vec![]));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(w.requests_to("GET", TRANSFER_PATH).len(), 1);
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "failed");
    assert!(last["detail"].is_null(), "{last}");
    assert_eq!(stored_backup_key(&mut pool, &client), Some(BACKUP_KEY));
    assert!(history_marker(&mut pool, &client));
    // 59 minutes (reconnects included): no new poll.
    for _ in 0..59 {
        e.clock.advance(60_000);
        pool.run_until_stalled();
    }
    assert_eq!(w.requests_to("GET", TRANSFER_PATH).len(), 1, "not retried");
    // After an hour it polls again.
    e.clock.advance(61_000);
    pool.run_until_stalled();
    let polls = w
        .requests
        .borrow()
        .iter()
        .filter(|r| r.0 == "GET" && r.1.starts_with("/v1/devices/transfer_archive?"))
        .count();
    assert_eq!(polls, 2, "polled again after an hour");
    pool.run_until(client.lock());

    // 429: backs off and polls again; the job does not fail.
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back((429, vec![]));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    e.clock.advance(1_000);
    pool.run_until_stalled();
    assert_eq!(w.requests_to("GET", TRANSFER_PATH).len(), 2, "polled again");
    assert!(
        !history_events(&events)
            .iter()
            .any(|e| e["phase"] == "failed"),
        "{:?}",
        history_events(&events)
    );
    assert!(client.history_status().running);
    pool.run_until(client.lock());
}

/// A vault protocol error during the wait (here: committing the wait's
/// start) pauses the job like any other vault or network trouble: it runs
/// again after `HISTORY_RETRY_MS`, not after the 1 h of a rejected wait.
#[test]
fn vault_protocol_error_during_the_wait_pauses() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let store = client.store().unwrap();
    let key = store.physical_key_for_test("import", "requested");
    drop(store);
    *e.backend.fail_put.borrow_mut() = Some(key);
    e.backend.fail_put_protocol.set(true);
    // The first answer brings server time: the start is committed (fails).
    w.transfer.borrow_mut().push_back((204, vec![]));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert!(e.backend.fail_put.borrow().is_none(), "failure hit");
    assert_eq!(w.requests_to("GET", TRANSFER_PATH).len(), 1);
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "failed");
    assert!(last["detail"].is_null(), "{last}");
    assert_eq!(stored_backup_key(&mut pool, &client), Some(BACKUP_KEY));
    // Paused, not rejected: polls again within the 5-minute retry.
    for _ in 0..6 {
        e.clock.advance(60_000);
        pool.run_until_stalled();
    }
    assert!(
        w.requests_to("GET", TRANSFER_PATH).len() >= 2,
        "retried before an hour"
    );
    pool.run_until(client.lock());
}

/// Past the wait's deadline (server time), a failure of the poll that is
/// not a network error (a 403 or a malformed locator: `Rejected`; an
/// unparseable answer: an error) still means "no archive came" (the
/// `Err(_) | Ok(Rejected) if over` branch), never a paused job.
#[test]
fn failure_past_the_deadline_is_no_history() {
    use crate::backup::state::HistoryWindow::Everything;
    use crate::backup::transfer::WAIT_MS;
    for (answer, rejected) in [
        ((403, vec![]), true),
        (transfer_json(json!({"cdn": 2})), true),
        ((200, b"not json".to_vec()), false),
    ] {
        let (mut pool, e) = env();
        let w = e.world.clone();
        let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
        // Started 59 min before SERVER_NOW: the deadline is SERVER_NOW + 1 min;
        // the answer comes 2 min later by server time.
        let started = SERVER_NOW + 60_000 - WAIT_MS;
        w.transfer_ts.set(Some(SERVER_NOW + 120_000));
        w.transfer.borrow_mut().push_back(answer.clone());
        let s = client.session().unwrap();
        let skip = Signal::default();
        let r = pool.run_until(
            client
                .inner
                .wait_archive(&s, Some(started), Everything, &skip),
        );
        assert_eq!(r.unwrap(), TransferOutcome::NoHistory);
        // Before the deadline the same answer is a rejection or an error.
        w.transfer_ts.set(Some(SERVER_NOW));
        w.transfer.borrow_mut().push_back(answer);
        let r = pool.run_until(
            client
                .inner
                .wait_archive(&s, Some(SERVER_NOW), Everything, &skip),
        );
        if rejected {
            assert!(matches!(r, Ok(TransferOutcome::Rejected)), "{r:?}");
        } else {
            assert!(matches!(r, Err(CoreError::Protocol(_))), "{r:?}");
        }
        drop(s);
        pool.run_until(client.lock());
    }
}

/// A wait restarted in a new session keeps the deadline of the first one
/// (its start is kept in the marker, V2), instead of a fresh hour.
#[test]
fn restarted_wait_keeps_the_original_deadline() {
    use crate::backup::state::{HistoryMarker, HistoryWindow};
    use crate::backup::transfer::WAIT_MS;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    assert_eq!(
        history_marker_record(&mut pool, &client),
        HistoryMarker::Requested {
            wait_started_ms: None,
            window: HistoryWindow::Everything,
        }
    );
    // The first answer brings server time: the wait starts at SERVER_NOW.
    w.transfer.borrow_mut().push_back((204, vec![]));
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(w.requests_to("GET", TRANSFER_PATH).len(), 2);
    assert_eq!(
        history_marker_record(&mut pool, &client),
        HistoryMarker::Requested {
            wait_started_ms: Some(SERVER_NOW),
            window: HistoryWindow::Everything,
        }
    );
    pool.run_until(client.lock());

    // Next session, 58 min later by server time: 2 min are left.
    let client = reopen(&mut pool, &e);
    w.transfer_ts.set(Some(SERVER_NOW + WAIT_MS - 120_000));
    w.transfer.borrow_mut().push_back((204, vec![]));
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(
        w.requests_to("GET", "/v1/devices/transfer_archive?timeout=120")
            .len(),
        1,
        "polls only for the 2 min left: {:?}",
        w.requests
            .borrow()
            .iter()
            .map(|r| r.1.clone())
            .filter(|p| p.starts_with("/v1/devices/transfer"))
            .collect::<Vec<_>>()
    );
    // The start is not moved.
    assert_eq!(
        history_marker_record(&mut pool, &client),
        HistoryMarker::Requested {
            wait_started_ms: Some(SERVER_NOW),
            window: HistoryWindow::Everything,
        }
    );
    pool.run_until(client.lock());
}

/// I2: the browser clock jumping two hours ahead mid-wait never ends the
/// wait (that would delete the key): the unanswered poll times out locally,
/// a new socket polls again. Only Signal server time past the deadline
/// (first fresh server time + `WAIT_MS`) ends it as "no history".
#[test]
fn wait_deadline_is_server_time_not_the_browser_clock() {
    use crate::backup::transfer::WAIT_MS;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    // The first poll answers 204 at SERVER_NOW (the deadline is set from
    // it); the second stays open.
    w.transfer.borrow_mut().push_back((204, vec![]));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(w.requests_to("GET", TRANSFER_PATH).len(), 2);

    // The browser clock jumps 2 h: the open poll times out locally.
    e.clock.advance(2 * 3_600_000);
    pool.run_until_stalled();
    // Reconnect backoff (local timers only delay, never decide).
    for _ in 0..5 {
        e.clock.advance(60_000);
        pool.run_until_stalled();
    }
    let still_waiting = |events: &RefCell<Vec<Value>>| {
        !history_events(events)
            .iter()
            .any(|e| e["phase"] == "failed" || e["phase"] == "done")
    };
    assert!(still_waiting(&events), "{:?}", history_events(&events));
    assert!(client.history_status().running);
    assert_eq!(stored_backup_key(&mut pool, &client), Some(BACKUP_KEY));
    assert!(history_marker(&mut pool, &client));
    let polls = w.requests_to("GET", TRANSFER_PATH).len();
    assert!(polls >= 3, "polled again after the jump: {polls}");

    // Server time 10 min on: still waiting; the poll asks for at most the
    // 50 min left.
    w.transfer_ts.set(Some(SERVER_NOW + 600_000));
    w.transfer.borrow_mut().push_back((204, vec![]));
    w.transfer.borrow_mut().push_back((204, vec![]));
    // Answer the open poll (a fresh socket poll picks up the queue).
    e.clock.advance(400_000);
    pool.run_until_stalled();
    for _ in 0..5 {
        e.clock.advance(60_000);
        pool.run_until_stalled();
    }
    assert!(still_waiting(&events), "{:?}", history_events(&events));
    assert_eq!(stored_backup_key(&mut pool, &client), Some(BACKUP_KEY));

    // Server time past the deadline: no history, key cleared.
    w.transfer_ts.set(Some(SERVER_NOW + WAIT_MS));
    w.transfer.borrow_mut().push_back((204, vec![]));
    for _ in 0..10 {
        e.clock.advance(400_000);
        pool.run_until_stalled();
        if !still_waiting(&events) {
            break;
        }
    }
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "failed");
    assert_eq!(last["detail"], "no_history");
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    assert!(!history_marker(&mut pool, &client));
    pool.run_until(client.lock());
}

/// M1: an implausible `X-Signal-Timestamp` on the transfer answer (here
/// past 2100) is not taken as server time for the import's expiry: the
/// import waits for validated, fresh server time, and a timer still
/// running then is kept.
#[test]
fn implausible_transfer_timestamp_is_not_import_time() {
    use crate::backup::import::tests as fx;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let mut frames = fx::header();
    // Running until SERVER_NOW + 1 h.
    frames.push(fx::timed_from_bob(
        SERVER_NOW - 10_000,
        SERVER_NOW - 10_000,
        3_600_000,
    ));
    w.transfer_ts.set(Some(5_000_000_000_000));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    // Not taken: the import waits for server time.
    assert_eq!(history_events(&events).pop().unwrap()["phase"], "importing");
    assert_eq!(client.inner.server_offset_ms.offset_ms(), None);

    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "done", "done": 1, "total": 1, "detail": null})
    );
    let bob = fx::sid(fx::BOB);
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&bob, u64::MAX, 10)).unwrap())
            .unwrap();
    assert_eq!(msgs.as_array().unwrap().len(), 1, "not expired");
    pool.run_until(client.lock());
}

#[test]
fn transfer_outcome_debug_redacts_the_locator() {
    let o = TransferOutcome::Archive {
        cdn: 2,
        key: Zeroizing::new(ARCHIVE_KEY.into()),
    };
    let d = format!("{o:?}");
    assert!(!d.contains(ARCHIVE_KEY) && d.contains("redacted"), "{d}");
}

/// Store a read incoming message whose timer runs out at `expires_at`
/// (server time), as the receiver would; returns (conversation, id).
fn put_timed(pool: &mut LocalPool, client: &C, ts: u64, expires_at: u64) -> (String, String) {
    let store = client.store().unwrap();
    let peer = random_aci().service_id_string();
    let m = Message {
        id: format!("{peer}.{ts}"),
        conv_id: peer.clone(),
        sender: peer.clone(),
        ts,
        body: "poof".into(),
        outgoing: false,
        status: crate::model::MessageStatus::Read,
        received_ts: ts,
        attachments: vec![],
        expires_in_ms: Some(60_000),
        expires_at: Some(expires_at),
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    };
    pool.run_until(async {
        crate::receive::put_conversation(
            &store,
            &crate::model::Conversation {
                id: peer.clone(),
                kind: crate::model::ConversationKind::Direct,
                title: "Bob".into(),
                last_ts: ts,
                unread: 0,
                auto_keep: false,
                expire_timer_s: Some(60),
                expire_timer_version: 0,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            },
        )
        .await
        .unwrap();
        store.put("msgidx", &m.id, &peer).await.unwrap();
        crate::expiry::track(&store, &m).await.unwrap();
        crate::receive::put_message(&store, &m).await.unwrap();
        store.flush().await.unwrap();
    });
    (peer, m.id)
}

fn stored(pool: &mut LocalPool, client: &C, conv: &str, id: &str) -> bool {
    let store = client.store().unwrap();
    pool.run_until(crate::receive::get_message(&store, conv, id))
        .unwrap()
        .is_some()
}

fn removed(events: &RefCell<Vec<Value>>) -> Vec<Value> {
    events
        .borrow()
        .iter()
        .filter(|e| e["type"] == "messageRemoved")
        .cloned()
        .collect()
}

#[test]
fn sweep_waits_for_server_time() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    // Expired by Signal server time, and by the local clock.
    let (conv, id) = put_timed(
        &mut pool,
        &client,
        SERVER_NOW - 120_000,
        SERVER_NOW - 60_000,
    );
    let (push_tx, push_rx) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    // No server timestamp yet: no sweep, however much local time passes.
    for _ in 0..3 {
        e.clock.advance(SWEEP_INTERVAL_MS);
        pool.run_until_stalled();
    }
    assert!(stored(&mut pool, &client, &conv, &id));
    assert!(removed(&events).is_empty());

    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();
    assert!(!stored(&mut pool, &client, &conv, &id));
    assert_eq!(
        removed(&events),
        vec![json!({"type": "messageRemoved", "convId": conv, "messageId": id})]
    );
    let conv_event = events
        .borrow()
        .iter()
        .rev()
        .find(|e| e["type"] == "conversationUpdated")
        .cloned()
        .unwrap();
    assert_eq!(conv_event["conversation"]["id"], json!(conv));
    assert_eq!(conv_event["conversation"]["expireTimerS"], json!(60));
    let store = client.store().unwrap();
    assert!(
        pool.run_until(store.get::<String>(crate::receive::NS_MSGIDX, &id))
            .unwrap()
            .is_none()
    );
    pool.run_until(client.lock());
}

#[test]
fn sweep_uses_server_time_not_browser_clock() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    // Valid for another hour by Signal server time.
    let (conv, id) = put_timed(
        &mut pool,
        &client,
        SERVER_NOW - 1_000,
        SERVER_NOW + 3_600_000,
    );
    // Due by Signal server time: proves the sweep ran.
    let (due_conv, due) = put_timed(&mut pool, &client, SERVER_NOW - 2_000, SERVER_NOW - 1);
    // The browser clock is ten years ahead.
    e.clock.advance(10 * 365 * 24 * 3_600_000);
    let (push_tx, push_rx) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();
    // The session-start sweep ran: the due message is gone, the other
    // stays.
    assert!(!stored(&mut pool, &client, &due_conv, &due));
    assert_eq!(
        removed(&events),
        vec![json!({"type": "messageRemoved", "convId": due_conv, "messageId": due})]
    );
    assert!(stored(&mut pool, &client, &conv, &id));
    // Periodic sweeps keep it too.
    for i in 1..=3 {
        e.clock.advance(SWEEP_INTERVAL_MS);
        push_timestamp(&push_tx, SERVER_NOW + i * SWEEP_INTERVAL_MS);
        pool.run_until_stalled();
    }
    assert!(stored(&mut pool, &client, &conv, &id));
    assert_eq!(removed(&events).len(), 1);
    // An hour later by server time it goes.
    push_timestamp(&push_tx, SERVER_NOW + 3_600_000);
    pool.run_until_stalled();
    e.clock.advance(SWEEP_INTERVAL_MS);
    pool.run_until_stalled();
    assert!(!stored(&mut pool, &client, &conv, &id));
    assert_eq!(removed(&events).len(), 2);
    pool.run_until(client.lock());
}

// --- Read on this device, reset ---

/// A direct conversation with `unread` incoming unread messages (sent at
/// `T0 + 1..`, 60 s timers not started) and one outgoing message.
fn put_unread(pool: &mut LocalPool, client: &C, unread: u32) -> (String, Vec<String>) {
    use crate::model::{ConversationKind, MessageStatus};
    let store = client.store().unwrap();
    let me = client.session().unwrap().account.aci.service_id_string();
    let peer = random_aci().service_id_string();
    let mut msgs: Vec<Message> = (1..=u64::from(unread))
        .map(|i| Message {
            id: format!("{peer}.{}", T0 + i),
            conv_id: peer.clone(),
            sender: peer.clone(),
            ts: T0 + i,
            body: format!("in {i}"),
            outgoing: false,
            status: MessageStatus::Received,
            received_ts: T0 + i,
            attachments: vec![],
            expires_in_ms: Some(60_000),
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        })
        .collect();
    msgs.push(Message {
        id: format!("{me}.{}", T0 + 100),
        conv_id: peer.clone(),
        sender: me.clone(),
        ts: T0 + 100,
        body: "out".into(),
        outgoing: true,
        status: MessageStatus::Delivered,
        received_ts: T0 + 100,
        attachments: vec![],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    });
    pool.run_until(async {
        crate::receive::put_conversation(
            &store,
            &crate::model::Conversation {
                id: peer.clone(),
                kind: ConversationKind::Direct,
                title: "Bob".into(),
                last_ts: T0 + 100,
                unread,
                auto_keep: false,
                expire_timer_s: Some(60),
                expire_timer_version: 0,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            },
        )
        .await
        .unwrap();
        for m in &msgs {
            store.put("msgidx", &m.id, &peer).await.unwrap();
            crate::receive::put_message(&store, m).await.unwrap();
        }
        store.flush().await.unwrap();
    });
    let ids = msgs
        .iter()
        .take(unread as usize)
        .map(|m| m.id.clone())
        .collect();
    (peer, ids)
}

#[test]
fn mark_conversation_read_commits_once_and_syncs_own_devices() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    // Signal server time is known: the timers start at it.
    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();
    // Read syncs only: receipts (on at link) are `receipts.rs`'s.
    pool.run_until(client.set_read_receipts_for_test(false))
        .unwrap();
    let (peer, ids) = put_unread(&mut pool, &client, 2);
    events.borrow_mut().clear();
    let own_keys = format!("/v2/keys/{}/*", phone.aci.service_id_string());
    let key_fetches = w.requests_to("GET", &own_keys).len();
    let flushes = e.backend.flushes.get();

    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    assert_eq!(
        e.backend.flushes.get(),
        flushes + 1,
        "one commit: the read marks and the queued read syncs"
    );
    // The connection's read sync worker sends them, then empties the queue
    // (one more commit).
    pool.run_until_stalled();
    assert_eq!(e.backend.flushes.get(), flushes + 2);
    assert!(read_syncs(&mut pool, &client).is_empty());
    let msgs: Value = serde_json::from_str(
        &pool
            .run_until(client.messages(&peer, u64::MAX, 10))
            .unwrap(),
    )
    .unwrap();
    let statuses: Vec<&str> = msgs
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["status"].as_str().unwrap())
        .collect();
    assert_eq!(statuses, ["read", "read", "delivered"]);
    let store = client.store().unwrap();
    for id in &ids {
        let m = pool
            .run_until(crate::receive::get_message(&store, &peer, id))
            .unwrap()
            .unwrap();
        assert_eq!(
            m.expires_at,
            Some(SERVER_NOW + 60_000),
            "timer at server time"
        );
    }
    drop(store);
    let ev = events.borrow().clone();
    let updated: Vec<&Value> = ev
        .iter()
        .filter(|e| e["type"] == "messageUpdated")
        .collect();
    assert_eq!(updated.len(), 2);
    let conv = ev
        .iter()
        .find(|e| e["type"] == "conversationUpdated")
        .unwrap();
    assert_eq!(conv["conversation"]["unread"], 0);
    // The read sync went the own-device path (our account has no other
    // device on the fake server, so nothing is put); no receipt to the peer.
    assert_eq!(w.requests_to("GET", &own_keys).len(), key_fetches + 1);
    assert!(
        w.requests_to("PUT", &format!("/v1/messages/{peer}"))
            .is_empty()
    );
    assert!(
        w.requests_to("GET", &format!("/v2/keys/{peer}/*"))
            .is_empty()
    );

    // Nothing unread any more: no write, no sync.
    events.borrow_mut().clear();
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(e.backend.flushes.get(), flushes + 2);
    assert_eq!(w.requests_to("GET", &own_keys).len(), key_fetches + 1);
    assert!(events.borrow().is_empty());
    pool.run_until(client.lock());
}

/// The read syncs still queued in the vault (`client/read-sync`).
fn read_syncs(pool: &mut LocalPool, client: &C) -> Vec<ReadSyncEntry> {
    let store = client.store().unwrap();
    pool.run_until(store.get_with(NS, K_READ_SYNC, ReadSyncQueue::decode))
        .unwrap()
        .unwrap_or_default()
        .entries
}

#[test]
fn failed_read_sync_is_retried_with_backoff_until_sent() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let (peer, ids) = put_unread(&mut pool, &client, 2);
    let own_keys = format!("/v2/keys/{}/*", phone.aci.service_id_string());
    let fetches = || w.requests_to("GET", &own_keys).len();
    w.own_keys_status.set(Some(500));
    let before = fetches();

    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(fetches(), before + 1, "tried at once");
    let queued: Vec<(String, u64)> = read_syncs(&mut pool, &client)
        .into_iter()
        .map(|r| (r.author, r.ts))
        .collect();
    let want: Vec<(String, u64)> = ids
        .iter()
        .map(|id| {
            let (author, ts) = id.rsplit_once('.').unwrap();
            (author.to_string(), ts.parse().unwrap())
        })
        .collect();
    assert_eq!(queued, want, "kept for a retry");

    // Not before the backoff, then again after 5 s, 10 s.
    e.clock.advance(READ_SYNC_RETRY_MIN_MS - 1);
    pool.run_until_stalled();
    assert_eq!(fetches(), before + 1);
    e.clock.advance(1);
    pool.run_until_stalled();
    assert_eq!(fetches(), before + 2);
    e.clock.advance(READ_SYNC_RETRY_MIN_MS);
    pool.run_until_stalled();
    assert_eq!(fetches(), before + 2, "the delay doubled");
    e.clock.advance(READ_SYNC_RETRY_MIN_MS);
    pool.run_until_stalled();
    assert_eq!(fetches(), before + 3);
    assert_eq!(read_syncs(&mut pool, &client).len(), 2);

    // The server works again: the next retry sends and empties the queue,
    // and nothing is sent after that.
    w.own_keys_status.set(None);
    e.clock.advance(4 * READ_SYNC_RETRY_MIN_MS);
    pool.run_until_stalled();
    assert_eq!(fetches(), before + 4);
    assert!(read_syncs(&mut pool, &client).is_empty());
    e.clock.advance(READ_SYNC_RETRY_MAX_MS);
    pool.run_until_stalled();
    assert_eq!(fetches(), before + 4);
    pool.run_until(client.lock());
}

#[test]
fn read_sync_chunk_failing_otherwise_is_dropped_after_five_tries_network_never() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let own_keys = format!("/v2/keys/{}/*", phone.aci.service_id_string());
    let fetches = || w.requests_to("GET", &own_keys).len();
    // Backoff after failure n (1-based): 5 s << (n - 1).
    let step = |pool: &mut LocalPool, n: u32| {
        e.clock.advance(READ_SYNC_RETRY_MIN_MS << (n - 1));
        pool.run_until_stalled();
    };

    // A protocol error (404 on our own keys): dropped after 5 tries, counted.
    let (peer, _) = put_unread(&mut pool, &client, 2);
    w.own_keys_status.set(Some(404));
    let before = fetches();
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    pool.run_until_stalled();
    for n in 1..READ_SYNC_MAX_ATTEMPTS {
        assert_eq!(
            read_syncs(&mut pool, &client).len(),
            2,
            "kept after {n} tries"
        );
        step(&mut pool, n);
    }
    assert_eq!(fetches(), before + READ_SYNC_MAX_ATTEMPTS as usize);
    assert!(read_syncs(&mut pool, &client).is_empty(), "dropped");
    assert_eq!(client.read_syncs_given_up(), 2);
    e.clock.advance(READ_SYNC_RETRY_MAX_MS);
    pool.run_until_stalled();
    assert_eq!(
        fetches(),
        before + READ_SYNC_MAX_ATTEMPTS as usize,
        "not tried again"
    );

    // A network error (500): never dropped.
    let (peer, _) = put_unread(&mut pool, &client, 1);
    w.own_keys_status.set(Some(500));
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    pool.run_until_stalled();
    for n in 1..=READ_SYNC_MAX_ATTEMPTS + 2 {
        step(&mut pool, n);
    }
    assert_eq!(read_syncs(&mut pool, &client).len(), 1);
    assert_eq!(client.read_syncs_given_up(), 2);
    w.own_keys_status.set(None);
    e.clock.advance(READ_SYNC_RETRY_MAX_MS);
    pool.run_until_stalled();
    assert!(read_syncs(&mut pool, &client).is_empty());
    pool.run_until(client.lock());
}

#[test]
fn read_sync_chunk_refused_with_4xx_is_dropped_after_five_tries_429_never() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let own_keys = format!("/v2/keys/{}/*", phone.aci.service_id_string());
    let fetches = || w.requests_to("GET", &own_keys).len();
    let step = |pool: &mut LocalPool, n: u32| {
        e.clock.advance(READ_SYNC_RETRY_MIN_MS << (n - 1));
        pool.run_until_stalled();
    };

    // 403 (mapped to a network error by the send path, but permanent):
    // two chunks queued; the first is refused five times, dropped and
    // counted, and the second goes out right after.
    // Read syncs only (receipts would add sends and commits).
    pool.run_until(client.set_read_receipts_for_test(false))
        .unwrap();
    let n_reads = MAX_READS_PER_SYNC as u32 + 1;
    let (peer, _) = put_unread(&mut pool, &client, n_reads);
    w.own_keys_fail_next
        .set((403, READ_SYNC_MAX_ATTEMPTS as usize));
    let before = fetches();
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    pool.run_until_stalled();
    for n in 1..READ_SYNC_MAX_ATTEMPTS {
        assert_eq!(
            read_syncs(&mut pool, &client).len(),
            n_reads as usize,
            "kept after {n} tries"
        );
        step(&mut pool, n);
    }
    assert_eq!(client.read_syncs_given_up(), MAX_READS_PER_SYNC as u64);
    assert_eq!(
        fetches(),
        before + READ_SYNC_MAX_ATTEMPTS as usize + 1,
        "the next chunk was sent at once"
    );
    assert!(read_syncs(&mut pool, &client).is_empty());

    // 429 (rate limited): never dropped.
    let (peer, _) = put_unread(&mut pool, &client, 1);
    w.own_keys_status.set(Some(429));
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    pool.run_until_stalled();
    for n in 1..=READ_SYNC_MAX_ATTEMPTS + 2 {
        step(&mut pool, n);
    }
    assert_eq!(read_syncs(&mut pool, &client).len(), 1);
    assert_eq!(client.read_syncs_given_up(), MAX_READS_PER_SYNC as u64);
    w.own_keys_status.set(None);
    e.clock.advance(READ_SYNC_RETRY_MAX_MS);
    pool.run_until_stalled();
    assert!(read_syncs(&mut pool, &client).is_empty());
    pool.run_until(client.lock());
}

#[test]
fn unreadable_read_sync_queue_leaves_no_read_marks_for_the_next_commit() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (peer, ids) = put_unread(&mut pool, &client, 1);
    let store = client.store().unwrap();
    let key = store.physical_key_for_test(NS, K_READ_SYNC);
    *e.backend.fail_get.borrow_mut() = Some(key);
    assert!(
        pool.run_until(client.mark_conversation_read(&peer))
            .is_err()
    );
    *e.backend.fail_get.borrow_mut() = None;
    // The next commit (any writer) must not make read marks durable that
    // have no read sync queued.
    let session = client.session().unwrap();
    pool.run_until(session.receiver.commit()).unwrap();
    let m = pool
        .run_until(crate::receive::get_message(&store, &peer, &ids[0]))
        .unwrap()
        .unwrap();
    assert_eq!(m.status, crate::model::MessageStatus::Received);
    assert!(read_syncs(&mut pool, &client).is_empty());
    drop((store, session));
    pool.run_until(client.lock());
}

#[test]
fn read_sync_queue_never_lands_in_a_wiped_store() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (peer, _) = put_unread(&mut pool, &client, 1);
    let store = client.store().unwrap();
    let key = store.physical_key_for_test(NS, K_READ_SYNC);
    // Hold the queue's write (its 2nd access, after the read).
    *e.backend.gate.watch.borrow_mut() = Some((key.clone(), 1));
    let result = Rc::new(RefCell::new(None));
    let (c2, p2, r2) = (client.clone(), peer.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.mark_conversation_read(&p2).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get());
    // An unlink wipes the store meanwhile.
    let session = client.session().unwrap();
    let s2 = session.clone();
    pool.spawner()
        .spawn_local(async move { s2.receiver.wipe().await.unwrap() })
        .unwrap();
    pool.run_until_stalled();
    e.backend.gate.release();
    pool.run_until_stalled();
    assert!(result.borrow_mut().take().is_some());
    assert!(
        pool.run_until(e.backend.inner.get(&key)).unwrap().is_none(),
        "no orphan read sync record"
    );
    // Once wiped, nothing more is written.
    assert!(session.receiver.is_wiped());
    assert!(
        pool.run_until(client.mark_conversation_read(&peer))
            .is_err()
    );
    assert!(pool.run_until(e.backend.inner.get(&key)).unwrap().is_none());
    drop((store, session));
}

#[test]
fn read_sync_strikes_add_up_across_reconnects() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let (peer, _) = put_unread(&mut pool, &client, 1);
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    assert_eq!(read_syncs(&mut pool, &client).len(), 1);
    w.own_keys_status.set(Some(403));
    w.close_on_push_end.set(true);
    let own_keys = format!("/v2/keys/{}/*", phone.aci.service_id_string());
    let (mut push_tx, push_rx) = mpsc::unbounded::<WebSocketRequestMessage>();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    // One strike per connection: each drops well before the worker's own
    // 5 s retry.
    for strike in 1..READ_SYNC_MAX_ATTEMPTS {
        assert_eq!(
            read_syncs(&mut pool, &client).len(),
            1,
            "kept after {strike}"
        );
        let (tx, rx) = mpsc::unbounded();
        *w.pushes.borrow_mut() = Some(rx);
        drop(std::mem::replace(&mut push_tx, tx)); // the socket closes
        pool.run_until_stalled();
        e.clock.advance(1_000); // reconnect backoff
        pool.run_until_stalled();
    }
    assert!(w.requests_to("GET", &own_keys).len() >= READ_SYNC_MAX_ATTEMPTS as usize);
    assert!(
        read_syncs(&mut pool, &client).is_empty(),
        "dropped after {READ_SYNC_MAX_ATTEMPTS} strikes over reconnects"
    );
    assert_eq!(client.read_syncs_given_up(), 1);
    drop(push_tx);
    pool.run_until(client.lock());
}

#[test]
fn read_syncs_dropped_at_the_cap_are_counted() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (peer, _) = put_unread(&mut pool, &client, 2);
    let full = ReadSyncQueue {
        entries: (0..crate::model::MAX_PENDING_READ_SYNCS as u64)
            .map(|ts| ReadSyncEntry {
                author: peer.clone(),
                ts,
            })
            .collect(),
    };
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store
                .put_encoded(NS, K_READ_SYNC, &full.encode().unwrap())
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }
    assert_eq!(client.read_syncs_dropped_full(), 0);
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    let q = read_syncs(&mut pool, &client);
    assert_eq!(q.len(), crate::model::MAX_PENDING_READ_SYNCS);
    assert_eq!(q[0].ts, 2, "the two oldest went");
    assert_eq!(client.read_syncs_dropped_full(), 2);
    pool.run_until(client.lock());
}

/// Ready after being polled `n` times (lets other futures of a join run).
async fn yield_now(n: usize) {
    let mut left = n;
    futures::future::poll_fn(|cx| {
        if left == 0 {
            return std::task::Poll::Ready(());
        }
        left -= 1;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    })
    .await;
}

#[test]
fn read_marks_and_their_read_syncs_land_in_one_commit() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (peer, _) = put_unread(&mut pool, &client, 1);
    let session = client.session().unwrap();
    let queue_key = client
        .store()
        .unwrap()
        .physical_key_for_test(NS, K_READ_SYNC);
    e.backend.ops.borrow_mut().clear();
    pool.run_until(async {
        // The read sync lock is busy: the mark waits for it after staging
        // the read marks. A commit attempted meanwhile must not make the
        // marks durable without the queue entry.
        let busy = session.read_sync_lock.lock().await;
        let mark = client.mark_conversation_read(&peer);
        let other = async {
            yield_now(3).await;
            session.receiver.commit().await.unwrap();
        };
        let release = async {
            yield_now(20).await;
            drop(busy);
        };
        let (r, (), ()) = futures::future::join3(mark, other, release).await;
        r.unwrap();
    });
    let ops = e.backend.ops.borrow().clone();
    let first_flush = ops.iter().position(|o| o.0 == "flush").unwrap();
    assert!(
        ops[..first_flush].iter().any(|o| o.0 == "put"),
        "the read marks are in the first commit"
    );
    assert!(
        ops[..first_flush]
            .iter()
            .any(|o| o.0 == "put" && o.1 == queue_key),
        "and so is the queued read sync"
    );
    drop(session);
    pool.run_until(client.lock());
}

/// Conversation `id` (direct) with `unread` unread messages, stored and
/// committed.
fn put_conv(pool: &mut LocalPool, client: &C, id: &str, unread: u32) {
    let store = client.store().unwrap();
    pool.run_until(async {
        crate::receive::put_conversation(
            &store,
            &crate::model::Conversation {
                id: id.into(),
                kind: crate::model::ConversationKind::Direct,
                title: String::new(),
                last_ts: T0,
                unread,
                auto_keep: false,
                expire_timer_s: None,
                expire_timer_version: 0,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
    });
}

#[test]
fn import_batch_report_never_overwrites_a_newer_live_update() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (x, y) = (
        random_aci().service_id_string(),
        random_aci().service_id_string(),
    );
    put_conv(&mut pool, &client, &x, 1);
    put_conv(&mut pool, &client, &y, 1);
    let (sink, events) = events_sink();
    *client.inner.sink.borrow_mut() = Some(sink.clone());
    let session = client.session().unwrap();
    // The batch report has read X and waits on reading Y.
    let y_key = client.store().unwrap().physical_key_for_test(NS_CONV, &y);
    *e.backend.gate.watch.borrow_mut() = Some((y_key, 0));
    let (c2, s2, touched) = (client.clone(), session.clone(), vec![x.clone(), y.clone()]);
    pool.spawner()
        .spawn_local(async move { c2.inner.report_imported(&s2, &touched).await })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get());
    // A live message to X meanwhile: written under the persist lock,
    // committed, then emitted (as the receive path does).
    let (s3, x3, sink3) = (session.clone(), x.clone(), sink.clone());
    pool.spawner()
        .spawn_local(async move {
            let newer = {
                let _p = s3.receiver.persist_lock().lock().await;
                let mut c = crate::receive::get_conversation(&s3.store, &x3)
                    .await
                    .unwrap()
                    .unwrap();
                c.unread = 7;
                crate::receive::put_conversation(&s3.store, &c)
                    .await
                    .unwrap();
                c
            };
            s3.receiver.commit().await.unwrap();
            emit(
                &sink3,
                &Event::ConversationUpdated {
                    conversation: newer,
                },
            );
        })
        .unwrap();
    pool.run_until_stalled();
    e.backend.gate.release();
    pool.run_until_stalled();
    let ev = events.borrow().clone();
    let last_x = ev
        .iter()
        .rfind(|e| e["type"] == "conversationUpdated" && e["conversation"]["id"] == x.as_str())
        .unwrap();
    assert_eq!(last_x["conversation"]["unread"], 7, "the newest state last");
    drop(session);
    pool.run_until(client.lock());
}

#[test]
fn import_batch_updates_reach_the_sink_together_before_history_imported() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let ids: Vec<String> = (0..3).map(|_| random_aci().service_id_string()).collect();
    for id in &ids {
        put_conv(&mut pool, &client, id, 0);
    }
    let (sink, events) = events_sink();
    *client.inner.sink.borrow_mut() = Some(sink.clone());
    let session = client.session().unwrap();
    // Every store access yields; another emitter is busy meanwhile.
    e.backend.yield_ops.set(true);
    let other = random_aci().service_id_string();
    let (c2, s2, touched) = (client.clone(), session.clone(), ids.clone());
    let report = async move { c2.inner.report_imported(&s2, &touched).await };
    let noise = async {
        for _ in 0..50 {
            emit(
                &sink,
                &Event::ConversationUpdated {
                    conversation: crate::model::Conversation {
                        id: other.clone(),
                        kind: crate::model::ConversationKind::Direct,
                        title: "x".into(),
                        last_ts: 1,
                        unread: 0,
                        auto_keep: false,
                        expire_timer_s: None,
                        expire_timer_version: 0,
                        send_state: None,
                        hidden: None,
                        note_to_self: None,
                        pinned: None,
                    },
                },
            );
            yield_now(1).await;
        }
    };
    pool.run_until(futures::future::join(report, noise));
    e.backend.yield_ops.set(false);
    let ev = events.borrow().clone();
    let at: Vec<usize> = ev
        .iter()
        .enumerate()
        .filter(|(_, e)| {
            e["type"] == "conversationUpdated"
                && ids.iter().any(|id| e["conversation"]["id"] == id.as_str())
        })
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at.len(), 3);
    assert!(
        at.windows(2).all(|w| w[1] == w[0] + 1),
        "contiguous: {at:?}"
    );
    assert_eq!(ev[at[2] + 1]["type"], "historyImported");
    assert!(at[0] > 0, "the other emitter ran meanwhile");
    drop(session);
    pool.run_until(client.lock());
}

#[test]
fn read_syncs_queued_offline_go_out_once_connected() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let (peer, _) = put_unread(&mut pool, &client, 1);
    // No connection yet: the sync waits in the vault.
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(read_syncs(&mut pool, &client).len(), 1);
    // The link's sync requests count as sent: only the read sync goes to
    // our own devices.
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store.put(NS, K_SYNC_PENDING, &false).await.unwrap();
            store.flush().await.unwrap();
        });
    }
    let own_keys = format!("/v2/keys/{}/*", phone.aci.service_id_string());
    let before = w.requests_to("GET", &own_keys).len();

    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert_eq!(w.requests_to("GET", &own_keys).len(), before + 1);
    assert!(read_syncs(&mut pool, &client).is_empty());
    pool.run_until(client.lock());
}

#[test]
fn unreadable_read_sync_queue_does_not_block_marking_read() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (peer, _) = put_unread(&mut pool, &client, 1);
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store.put_encoded(NS, K_READ_SYNC, &[9, 0]).await.unwrap();
            store.flush().await.unwrap();
        });
    }
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    assert_eq!(read_syncs(&mut pool, &client).len(), 1, "replaced");
    pool.run_until(client.lock());
}

#[test]
fn mark_conversation_read_without_server_time_leaves_timers_to_the_sweep() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (peer, ids) = put_unread(&mut pool, &client, 1);
    pool.run_until(client.mark_conversation_read(&peer))
        .unwrap();
    let store = client.store().unwrap();
    let m = pool
        .run_until(crate::receive::get_message(&store, &peer, &ids[0]))
        .unwrap()
        .unwrap();
    assert_eq!(m.status, crate::model::MessageStatus::Read);
    assert_eq!(m.expires_at, None);
    drop(store);
    pool.run_until(client.lock());
}

#[test]
fn reset_requires_exact_confirm_and_deletes_all_namespaces() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let (peer, _) = put_unread(&mut pool, &client, 1);
    pool.run_until(client.set_theme(ThemeMode::Light)).unwrap();
    let names = [
        NS_CONV,
        "msgidx",
        "contact",
        "group",
        NS_KEPT,
        NS_KEPT_INDEX,
        NS_KEEPQ,
        crate::media::NS_MEDIA,
        crate::media::NS_BULK,
        crate::backup::state::NS_IMPORT,
        NS_SETTINGS,
        NS,
    ];
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store.put("contact", "x", &1u8).await.unwrap();
            store.put("group", "y", &1u8).await.unwrap();
            store.put(NS_KEPT, "k", &1u8).await.unwrap();
            store.put(NS_KEPT_INDEX, "k", &1u8).await.unwrap();
            store.put(NS_KEEPQ, "k", &1u8).await.unwrap();
            store
                .put_encoded(
                    crate::media::NS_MEDIA,
                    "k",
                    &crate::media::MediaEntry::V1 {
                        upload_ts: 1,
                        size: 1,
                        available: true,
                    }
                    .encode()
                    .unwrap(),
                )
                .await
                .unwrap();
            crate::media::put_job(
                &store,
                &crate::media::BulkJob::V1 {
                    job_id: 1,
                    items: vec![],
                },
            )
            .await
            .unwrap();
            store.flush().await.unwrap();
        });
    }
    let raw_len = || pool_len(&e);
    let before = raw_len();
    assert!(before > 10);

    // Anything but exactly "RESET": refused, nothing changes.
    for wrong in [
        "",
        "reset",
        "RESET ",
        " RESET",
        "RESET\n",
        "RESE",
        "ＲＥＳＥＴ",
    ] {
        let r = pool.run_until(client.reset_data(wrong));
        assert!(r.is_err(), "{wrong:?}");
        assert!(client.is_linked());
        assert_eq!(raw_len(), before, "{wrong:?}");
    }
    let store = client.store().unwrap();
    let msgs = pool
        .run_until(crate::receive::list_messages(&store, &peer))
        .unwrap();
    assert_eq!(msgs.len(), 2);
    for ns in names {
        let n = pool
            .run_until(store.list_with(ns, |_| Ok(())))
            .unwrap()
            .len();
        assert!(n > 0, "{ns} has data before the reset");
    }
    drop(store);

    let flushes = e.backend.flushes.get();
    pool.run_until(client.reset_data("RESET")).unwrap();
    // Everything is gone (header, account, protocol records, every
    // namespace), durably, and the session is locked.
    assert_eq!(raw_len(), 0);
    assert!(e.backend.flushes.get() > flushes);
    assert!(!client.is_linked());
    assert!(client.store().is_err());
    assert!(
        pool.run_until(Client::<TestBackend, Factory, FakeClock>::is_initialized(
            &e.backend
        ))
        .map(|init| !init)
        .unwrap()
    );
}

#[test]
fn reset_stops_the_connection_and_the_history_wait() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let (sink, _events) = events_sink();
    let done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    // The transfer long poll is open.
    assert_eq!(e.world.requests_to("GET", TRANSFER_PATH).len(), 1);
    assert!(client.history_status().running);
    pool.run_until(client.reset_data("RESET")).unwrap();
    pool.run_until_stalled();
    assert!(done.get(), "the connection loop ended");
    assert_eq!(pool_len(&e), 0);
    assert!(!client.is_linked());
}

/// Records in the raw backend.
fn pool_len(e: &Env) -> usize {
    futures::executor::block_on(e.backend.inner.scan_prefix(b""))
        .unwrap()
        .len()
}

// --- Cancelling opens and keeps; stopping the history job ---

#[test]
fn cancel_open_drops_the_download_and_caches_nothing() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"one"]));
    let gate = Rc::new(Gate::default());
    *e.world.cdn_gate.borrow_mut() = Some(gate.clone());
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.open_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    // Another attachment's cancel changes nothing.
    client.cancel_attachment(&id, 1);
    client.cancel_attachment("nope.1", 0);
    pool.run_until_stalled();
    assert!(result.borrow().is_none());

    client.cancel_attachment(&id, 0);
    pool.run_until_stalled();
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap_err(),
        AttachmentFailure::Cancelled
    );
    assert_eq!(AttachmentFailure::Cancelled.code(), "cancelled");
    assert_eq!(e.world.cdn_closed.get(), 1, "the transport was dropped");
    assert_eq!(client.open_cache_bytes(), 0);
    assert!(client.inner.pending.borrow().is_empty());
    assert!(client.inner.attachment_cancels.borrow().is_empty());

    // A later open is not affected by the old cancel.
    *e.world.cdn_gate.borrow_mut() = None;
    gate.release();
    let o = pool.run_until(client.open_attachment(&id, 0)).unwrap();
    assert_eq!(&**o.bytes, b"one");
}

#[test]
fn cancel_keep_mid_write_deletes_what_it_wrote() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let plain = sample(950, 3); // 10 chunks: 8 + 2
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain]));
    let aid = crate::kept::attachment_id(&id, 0);
    // Hold the write of chunk 9: the first batch of 8 is committed by then.
    let chunk9 = kept_key(&client, "kept", &crate::kept::chunk_key(&aid, 9));
    *e.backend.gate.watch.borrow_mut() = Some((chunk9, 0));
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.keep_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get());
    assert!(raw_has(
        &e,
        &kept_key(&client, "kept", &crate::kept::chunk_key(&aid, 0))
    ));
    client.cancel_attachment(&id, 0);
    e.backend.gate.release();
    pool.run_until_stalled();
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap_err(),
        KeepFailure::Cancelled
    );
    for n in 0..10 {
        let k = kept_key(&client, "kept", &crate::kept::chunk_key(&aid, n));
        assert!(!raw_has(&e, &k), "chunk {n} deleted");
    }
    assert!(!raw_has(&e, &kept_key(&client, "kept-index", &aid)));
    assert!(client.inner.attachment_cancels.borrow().is_empty());
}

#[test]
fn cancel_keep_during_download_writes_nothing() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"one"]));
    *e.world.cdn_gate.borrow_mut() = Some(Rc::new(Gate::default()));
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.clone(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.keep_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    e.backend.ops.borrow_mut().clear();
    client.cancel_attachment(&id, 0);
    pool.run_until_stalled();
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap_err(),
        KeepFailure::Cancelled
    );
    assert_eq!(e.world.cdn_closed.get(), 1);
    let aid = crate::kept::attachment_id(&id, 0);
    assert!(!raw_has(&e, &kept_key(&client, "kept-index", &aid)));
    assert!(
        !e.backend.ops.borrow().iter().any(|(op, _)| *op == "put"),
        "nothing written"
    );
}

#[test]
fn stop_history_keeps_the_state_for_the_next_session() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_for(&phone)),
    );
    let gate = Rc::new(Gate::default());
    *w.cdn_gate.borrow_mut() = Some(gate.clone());
    let (sink, events) = events_sink();
    let done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert!(client.history_status().running);

    pool.run_until(client.stop_history()).unwrap();
    pool.run_until_stalled();
    assert_eq!(w.cdn_closed.get(), 1, "the download was dropped");
    assert!(!client.history_status().running);
    // Kept for the resume: the locator, the key and the marker.
    let st = import_state(&mut pool, &client).expect("import/state kept");
    assert_eq!(st.cdn_key.as_str(), ARCHIVE_KEY);
    assert_eq!(stored_backup_key(&mut pool, &client), Some(BACKUP_KEY));
    assert!(
        !history_events(&events)
            .iter()
            .any(|e| e["phase"] == "done" || e["phase"] == "failed")
    );
    // The connection goes on; nothing runs to stop any more.
    assert!(!done.get());
    pool.run_until(client.stop_history()).unwrap();
    pool.run_until(client.lock());
    assert!(pool.run_until(client.stop_history()).is_err(), "locked");

    // The next session resumes the same download.
    *w.cdn_gate.borrow_mut() = None;
    gate.release();
    let client = reopen(&mut pool, &e);
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();
    assert_eq!(w.requests_to("GET", TRANSFER_PATH).len(), 1, "no new poll");
    assert!(history_events(&events).iter().any(|e| e["phase"] == "done"));
    assert!(import_state(&mut pool, &client).is_none());
    pool.run_until(client.lock());
}

#[test]
fn unfetchable_stored_locator_ends_unverified_not_paused() {
    let (mut pool, e) = env();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    // A damaged record: a key the CDN path refuses.
    let st = ImportState::new(
        &BACKUP_KEY,
        2,
        Zeroizing::new("../etc".into()),
        crate::backup::state::HistoryWindow::Everything,
    );
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            crate::backup::state::save_state(&store, &st).await.unwrap();
            store.flush().await.unwrap();
        });
    }
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "failed");
    assert_eq!(last["detail"], "unverified", "final: the state is gone");
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    assert!(e.world.cdn_paths.borrow().is_empty(), "nothing fetched");
    pool.run_until(client.lock());
}

// --- Final review fixes ---

/// C1: every committed import batch reports its conversations to the UI
/// (`conversationUpdated`, titled, then `historyImported`), before `done`:
/// imported chats show (and can be opened) without a new unlock.
#[test]
fn import_emits_conversations_per_batch() {
    use crate::backup::import::tests as fx;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let mut frames = fx::header();
    // More than one batch of Bob's messages.
    for i in 0..300 {
        frames.push(fx::from_bob(T0 - 10_000 + i, "imported"));
    }
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();

    let bob = fx::sid(fx::BOB);
    let ev = events.borrow().clone();
    let done_at = ev
        .iter()
        .position(|e| e["type"] == "historyProgress" && e["phase"] == "done")
        .expect("done");
    let imported: Vec<usize> = ev
        .iter()
        .enumerate()
        .filter(|(_, e)| e["type"] == "historyImported")
        .map(|(i, _)| i)
        .collect();
    // 300 messages + names + chats: two batches, both touching Bob.
    assert_eq!(imported.len(), 2, "{ev:?}");
    for &i in &imported {
        assert!(i < done_at);
        let ids = ev[i]["convIds"].as_array().unwrap();
        assert!(ids.contains(&json!(bob)), "{ids:?}");
        // Each id was reported as a (titled) conversation just before.
        for id in ids {
            assert!(
                ev[..i]
                    .iter()
                    .rev()
                    .take(ids.len())
                    .any(|e| e["type"] == "conversationUpdated" && e["conversation"]["id"] == *id),
                "{id} before historyImported"
            );
        }
    }
    let first = imported[0];
    let bob_conv = ev[..first]
        .iter()
        .rfind(|e| e["type"] == "conversationUpdated" && e["conversation"]["id"] == json!(bob))
        .unwrap();
    assert_eq!(bob_conv["conversation"]["title"], "Bob");
    // The first batch was reported while the import still ran.
    assert!(
        ev[..first]
            .iter()
            .any(|e| e["type"] == "historyProgress" && e["phase"] == "importing")
    );
    pool.run_until(client.lock());
}

/// An import that wipes a stored message (archive tombstone) or refreshes a
/// stale stored copy reports each as a `messageUpdated` after its commit, so
/// a screen that loaded the message on an older page drops the old content.
/// No event carries the wiped body.
#[test]
fn import_reports_wiped_and_refreshed_messages_to_the_screen() {
    use crate::backup::import::tests as fx;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let bob = fx::sid(fx::BOB);
    put_conv(&mut pool, &client, &bob, 0);
    let (wiped_ts, stale_ts, latest) = (T0 - 20_000, T0 - 30_000, T0 - 15_000);
    let (wiped_id, stale_id) = (format!("{bob}.{wiped_ts}"), format!("{bob}.{stale_ts}"));
    let store = client.store().unwrap();
    pool.run_until(async {
        for (id, ts, body) in [
            (&wiped_id, wiped_ts, "secret body of the wiped one"),
            (&stale_id, stale_ts, "stale body before the edit"),
        ] {
            let m = Message {
                id: id.clone(),
                conv_id: bob.clone(),
                sender: bob.clone(),
                ts,
                body: body.into(),
                outgoing: false,
                status: crate::model::MessageStatus::Received,
                received_ts: ts,
                attachments: vec![],
                expires_in_ms: None,
                expires_at: None,
                not_delivered: vec![],
                not_kept: None,
                revisions: vec![],
                edited_at: None,
                index_ts: vec![],
                quote: None,
                ranges: vec![],
                reactions: vec![],
                deleted: false,
                delete_failed: None,
                delivered_some: None,
                call: None,
                edit_failed: None,
            };
            store.put("msgidx", id, &bob).await.unwrap();
            crate::receive::put_message(&store, &m).await.unwrap();
        }
        store.flush().await.unwrap();
    });
    let mut frames = fx::header();
    frames.push(fx::item_frame(fx::remote_deleted(
        wiped_ts,
        fx::incoming(wiped_ts + 1, true),
        fx::R_BOB,
    )));
    frames.push(fx::item_frame(fx::many_revisions(stale_ts, 2, latest)));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();

    let ev = events.borrow().clone();
    let updates = |id: &str| -> Vec<Value> {
        ev.iter()
            .filter(|v| v["type"] == "messageUpdated" && v["message"]["id"] == id)
            .cloned()
            .collect()
    };
    let wiped = updates(&wiped_id);
    assert_eq!(wiped.len(), 1, "{ev:?}");
    assert_eq!(wiped[0]["message"]["deleted"], true);
    assert_eq!(wiped[0]["message"]["body"], "");
    let stale = updates(&stale_id);
    assert_eq!(stale.len(), 1, "{ev:?}");
    assert_eq!(stale[0]["message"]["body"], "latest revision");
    assert_eq!(stale[0]["message"]["edited"], true);
    // Nothing the client emitted carries the wiped content.
    let all = serde_json::to_string(&ev).unwrap();
    assert!(!all.contains("secret body of the wiped one"));
    // The update comes after the batch's commit, before `done`.
    let at = ev
        .iter()
        .position(|v| v["type"] == "messageUpdated" && v["message"]["id"] == wiped_id.as_str())
        .unwrap();
    let done_at = ev
        .iter()
        .position(|v| v["type"] == "historyProgress" && v["phase"] == "done")
        .unwrap();
    assert!(at < done_at);
    pool.run_until(client.lock());
}

/// I1: an archive declared over `MAX_ARCHIVE_BYTES` ends the transfer with
/// its own detail (`too_large`, not "could not be verified"); it is final,
/// so the key goes.
#[test]
fn archive_over_the_cap_ends_too_large() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn_raw.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            crate::backup::MAX_ARCHIVE_BYTES + 1
        )
        .into_bytes(),
    );
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "failed", "done": 0, "total": 0, "detail": "too_large"})
    );
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    pool.run_until(client.lock());
}

/// Link with history; the CDN answers 500 to every archive download, so the
/// job pauses (network failure) with its state kept. The authenticated
/// socket closes when `push_tx` is dropped. Returns the phone, the push
/// sender and the events.
#[allow(clippy::type_complexity)]
fn paused_by_cdn_failures(
    pool: &mut LocalPool,
    e: &Env,
) -> (
    C,
    Phone,
    mpsc::UnboundedSender<WebSocketRequestMessage>,
    Rc<RefCell<Vec<Value>>>,
) {
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn
        .borrow_mut()
        .insert(format!("/attachments/{ARCHIVE_KEY}"), (500, vec![]));
    w.close_on_push_end.set(true);
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    // The download retries with backoff (1 s, 2 s), then the job pauses.
    for _ in 0..3 {
        e.clock.advance(2_000);
        pool.run_until_stalled();
    }
    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "failed", "done": 0, "total": 0, "detail": null}),
        "paused"
    );
    assert!(import_state(pool, &client).is_some(), "state kept");
    assert_eq!(w.cdn_paths.borrow().len(), 3);
    (client, phone, push_tx, events)
}

/// I3: "History import paused. It continues when you're online again." is
/// true: after a network failure the job runs again once the connection is
/// back, in the same session, and finishes the import.
#[test]
fn paused_history_resumes_after_a_reconnect() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, push_tx, events) = paused_by_cdn_failures(&mut pool, &e);
    // The CDN is back; the connection drops and comes back.
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_for(&phone)),
    );
    w.keepalive_ts.set(Some(SERVER_NOW));
    drop(push_tx);
    pool.run_until_stalled();
    e.clock.advance(1_000); // reconnect backoff
    pool.run_until_stalled();
    assert_eq!(w.cdn_paths.borrow().len(), 4, "downloaded again");
    // Server time from the new connection's first keepalive.
    e.clock.advance(30_000);
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "done", "{last}");
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    pool.run_until(client.lock());
}

/// I3: a paused job the user stopped is not restarted by a reconnect in
/// this session (its state stays for the next unlock).
#[test]
fn stopped_history_is_not_restarted_by_a_reconnect() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, push_tx, events) = paused_by_cdn_failures(&mut pool, &e);
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_for(&phone)),
    );
    pool.run_until(client.stop_history()).unwrap();
    drop(push_tx);
    pool.run_until_stalled();
    for _ in 0..10 {
        e.clock.advance(60_000);
        pool.run_until_stalled();
    }
    assert!(
        w.opens
            .borrow()
            .iter()
            .filter(|(h, _)| h == CHAT_HOST)
            .count()
            >= 3,
        "reconnected"
    );
    assert_eq!(w.cdn_paths.borrow().len(), 3, "no new download");
    assert_eq!(history_events(&events).pop().unwrap()["phase"], "failed");
    assert!(import_state(&mut pool, &client).is_some());
    pool.run_until(client.lock());
}

/// M2: the import does not list the whole expiry namespace after every
/// batch: with server time standing still it sweeps after the first batch
/// and after the last one only (the connection's own sweeper adds one).
#[test]
fn import_sweeps_are_throttled() {
    use crate::backup::import::tests as fx;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let mut frames = fx::header();
    for i in 0..1200 {
        frames.push(fx::from_bob(T0 - 10_000 + i, "imported"));
    }
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    let expiry = client.store().unwrap().scan_prefix_for_test("expiry");
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "done");
    let batches = events
        .borrow()
        .iter()
        .filter(|e| e["type"] == "historyImported")
        .count();
    assert!(batches >= 6, "{batches}");
    let sweeps = e
        .backend
        .scans
        .borrow()
        .iter()
        .filter(|p| **p == expiry)
        .count();
    assert!(sweeps <= 3, "{sweeps} expiry scans for {batches} batches");
    pool.run_until(client.lock());
}

/// M3: a frame stream that breaks after batches were committed keeps them
/// (and says so: `partial`, not "was not imported"); the transfer ends.
#[test]
fn malformed_frame_after_committed_batches_is_partial() {
    use crate::backup::import::tests as fx;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let mut frames = fx::header();
    for i in 0..250 {
        frames.push(fx::from_bob(T0 - 10_000 + i, "imported"));
    }
    let keys = crate::backup::derive_keys(&BACKUP_KEY, &phone.aci).unwrap();
    // A frame length far over MAX_FRAME_BYTES: malformed, past the MAC.
    let archive = crate::backup::tests::make_archive_with_tail(
        &keys,
        &frames,
        &[0xff, 0xff, 0xff, 0xff, 0x0f],
    );
    w.transfer.borrow_mut().push_back(locator());
    w.cdn
        .borrow_mut()
        .insert(format!("/attachments/{ARCHIVE_KEY}"), (200, archive));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "failed");
    assert_eq!(last["detail"], "partial");
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    let bob = fx::sid(fx::BOB);
    let msgs: Value = serde_json::from_str(
        &pool
            .run_until(client.messages(&bob, u64::MAX, 500))
            .unwrap(),
    )
    .unwrap();
    assert!(
        !msgs.as_array().unwrap().is_empty(),
        "the committed batches stay"
    );
    pool.run_until(client.lock());
}

/// The detail of a transfer whose archive is `frames` and then a malformed
/// frame (past the MAC).
fn detail_after_corrupt_tail(frames: &[crate::backup::Frame]) -> Value {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let keys = crate::backup::derive_keys(&BACKUP_KEY, &phone.aci).unwrap();
    let archive = crate::backup::tests::make_archive_with_tail(
        &keys,
        frames,
        &[0xff, 0xff, 0xff, 0xff, 0x0f],
    );
    w.transfer.borrow_mut().push_back(locator());
    w.cdn
        .borrow_mut()
        .insert(format!("/attachments/{ARCHIVE_KEY}"), (200, archive));
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(last["phase"], "failed");
    assert!(import_state(&mut pool, &client).is_none());
    pool.run_until(client.lock());
    last["detail"].clone()
}

/// Fix round 1, I1: only the backup info (or only silent frames), then a
/// malformed frame: nothing was imported, so "unverified", not "partial".
#[test]
fn malformed_frame_after_backup_info_is_unverified() {
    let d = detail_after_corrupt_tail(&[crate::backup::tests::info()]);
    assert_eq!(d, "unverified");
    // More silent frames than one commit holds: their batch is committed
    // (next_frame > 0), still no record.
    let account = crate::backup::Frame::Item(Box::new(crate::backup::proto::Frame {
        item: Some(crate::backup::proto::frame::Item::Account(
            Default::default(),
        )),
    }));
    let mut frames = vec![crate::backup::tests::info()];
    let n = usize::try_from(crate::backup::import::COMMIT_FRAMES).unwrap() + 10;
    frames.extend(std::iter::repeat_n(account, n));
    assert_eq!(detail_after_corrupt_tail(&frames), "unverified");
}

/// Fix round 1, I1: a name record written, then a malformed frame:
/// "partial".
#[test]
fn malformed_frame_after_names_is_partial() {
    use crate::backup::import::tests as fx;
    let frames = vec![
        crate::backup::tests::info(),
        fx::contact(
            fx::R_BOB,
            fx::BOB,
            crate::backup::proto::Contact {
                profile_given_name: Some("Bob".into()),
                ..Default::default()
            },
        ),
    ];
    assert_eq!(detail_after_corrupt_tail(&frames), "partial");
}

/// R1: when the archive's buffer cannot be reserved, the transfer ends as
/// `too_large` (the existing final path: state and key are deleted), never
/// an aborted worker that would repeat at every unlock.
#[test]
fn archive_reservation_failure_ends_too_large() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_for(&phone)),
    );
    let _fail = crate::net::http::FailReserve::set();
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let last = history_events(&events).pop().unwrap();
    assert_eq!(
        last,
        json!({"type": "historyProgress", "phase": "failed", "done": 0, "total": 0, "detail": "too_large"})
    );
    assert!(import_state(&mut pool, &client).is_none());
    assert_eq!(stored_backup_key(&mut pool, &client), None);
    assert!(!history_marker(&mut pool, &client));
    pool.run_until(client.lock());
}

// --- Media picker: backlog table and bulk keep job ---

const DAY: u64 = crate::media::DAY_MS;

/// [`store_with_attachments`] uploaded at `upload` (server time; also the
/// message's timestamps), with its media index entries.
fn put_indexed(pool: &mut LocalPool, e: &Env, client: &C, upload: u64, plains: &[&[u8]]) -> String {
    let (id, _) = pool.run_until(store_with_attachments(e, client, upload, plains));
    let store = client.store().unwrap();
    pool.run_until(async {
        let m = find_message(&store, &id).await.unwrap().unwrap();
        crate::media::put_for_message(&store, &m).await.unwrap();
        store.flush().await.unwrap();
    });
    id
}

fn server_time(client: &C, e: &Env, now: u64) {
    assert!(client.inner.server_offset_ms.observe(now, e.clock.now_ms()));
}

fn ready(a: BacklogAnswer) -> MediaBacklog {
    match a {
        BacklogAnswer::Ready(t) => t,
        other => panic!("not ready: {other:?}"),
    }
}

fn is_kept(pool: &mut LocalPool, client: &C, msg_id: &str) -> bool {
    let aid = crate::kept::attachment_id(msg_id, 0);
    pool.run_until(crate::kept::get_index(&client.store().unwrap(), &aid))
        .unwrap()
        .is_some()
}

fn job_items(pool: &mut LocalPool, client: &C) -> Option<Vec<String>> {
    let store = client.store().unwrap();
    pool.run_until(crate::media::load_job(&store))
        .unwrap()
        .map(|(j, _)| j.items().iter().map(|i| i.id.clone()).collect())
}

fn media_events(events: &RefCell<Vec<Value>>) -> Vec<Value> {
    events
        .borrow()
        .iter()
        .filter(|v| {
            v["type"]
                .as_str()
                .is_some_and(|t| t == "mediaLoadProgress" || t == "mediaLoadDone")
        })
        .cloned()
        .collect()
}

fn connect_with_pushes(
    pool: &mut LocalPool,
    e: &Env,
    client: &C,
) -> (
    mpsc::UnboundedSender<WebSocketRequestMessage>,
    Rc<RefCell<Vec<Value>>>,
) {
    let (push_tx, push_rx) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    (push_tx, events)
}

#[test]
fn media_backlog_backfills_first_and_waits_for_server_time() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(10_000, CHUNK);
    // A message stored before the index existed (with its conversation, so
    // the backfill finds it), uploaded a day and a bit before server now.
    let (legacy, _) = pool.run_until(store_with_attachments(
        &e,
        &client,
        SERVER_NOW - DAY - 1_000,
        &[&sample(300, 1)],
    ));
    let conv = legacy.rsplit_once('.').unwrap().0.to_owned();
    put_conv(&mut pool, &client, &conv, 0);
    // Indexed: one kept, one too old, one fresh.
    let kept = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(200, 2)]);
    pool.run_until(client.keep_attachment(&kept, 0)).unwrap();
    put_indexed(
        &mut pool,
        &e,
        &client,
        SERVER_NOW - 45 * DAY,
        &[&sample(50, 3)],
    );
    put_indexed(&mut pool, &e, &client, SERVER_NOW - 5, &[&sample(70, 4)]);
    // A damaged entry is skipped and counted.
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store
                .put_encoded(crate::media::NS_MEDIA, "x.1.0", &[9])
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }
    // The browser clock is far ahead; no server time yet.
    e.clock.advance(400 * DAY);
    let store = client.store().unwrap();
    assert!(!pool.run_until(crate::media::is_backfilled(&store)).unwrap());
    assert_eq!(
        pool.run_until(client.media_backlog()).unwrap(),
        BacklogAnswer::WaitingForServerTime
    );
    // The backfill ran anyway.
    assert!(pool.run_until(crate::media::is_backfilled(&store)).unwrap());
    assert_eq!(
        pool.run_until(client.load_media(45, u64::MAX)).unwrap(),
        LoadAnswer::WaitingForServerTime
    );
    assert!(job_items(&mut pool, &client).is_none(), "nothing written");

    server_time(&client, &e, SERVER_NOW);
    let t = ready(pool.run_until(client.media_backlog()).unwrap());
    assert_eq!((t.days[0].count, t.days[0].bytes), (1, 70));
    assert_eq!((t.days[1].count, t.days[1].bytes), (1, 300));
    assert_eq!(t.days.iter().map(|d| d.count).sum::<u32>(), 2);
    assert_eq!(t.remaining_cap_bytes, 10_000 - 200);
    assert_eq!(t.max_days, 45);
    assert_eq!(t.damaged, 1);
    let json = serde_json::to_value(BacklogAnswer::Ready(t)).unwrap();
    assert_eq!(json["status"], "ready");
    assert_eq!(
        json["days"][1],
        json!({"daysBack": 2, "count": 1, "bytes": 300})
    );
    assert_eq!(json["remainingCapBytes"], 9_800);
    assert_eq!(
        serde_json::to_value(BacklogAnswer::WaitingForServerTime).unwrap(),
        json!({"status": "waitingForServerTime"})
    );

    // Stale server time (the local clock moved on without a timestamp).
    e.clock.advance(crate::expiry::FRESH_MS + 1);
    assert_eq!(
        pool.run_until(client.media_backlog()).unwrap(),
        BacklogAnswer::WaitingForServerTime
    );
}

#[test]
fn load_media_selects_newest_first_within_size_and_cap() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(1_000, CHUNK);
    let kept = put_indexed(&mut pool, &e, &client, SERVER_NOW - 1, &[&sample(400, 1)]);
    pool.run_until(client.keep_attachment(&kept, 0)).unwrap();
    // Remaining cap: 600.
    let a = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(300, 2)]);
    let b = put_indexed(
        &mut pool,
        &e,
        &client,
        SERVER_NOW - 2 * DAY,
        &[&sample(200, 3)],
    );
    let c = put_indexed(
        &mut pool,
        &e,
        &client,
        SERVER_NOW - 3 * DAY,
        &[&sample(200, 4)],
    );
    let d = put_indexed(
        &mut pool,
        &e,
        &client,
        SERVER_NOW - 4 * DAY,
        &[&sample(50, 5)],
    );
    server_time(&client, &e, SERVER_NOW);
    for days in [0, 46, u32::MAX] {
        assert!(pool.run_until(client.load_media(days, 1)).is_err());
    }
    assert_eq!(
        pool.run_until(client.load_media(45, 299)).unwrap(),
        LoadAnswer::NothingToLoad
    );
    assert!(job_items(&mut pool, &client).is_none());
    // Within the size: newest first, the first that does not fit ends it.
    let aid = |m: &str| crate::kept::attachment_id(m, 0);
    assert_eq!(
        pool.run_until(client.load_media(45, 550)).unwrap(),
        LoadAnswer::Started {
            total: 2,
            bytes_total: 500
        }
    );
    assert_eq!(job_items(&mut pool, &client).unwrap(), [aid(&a), aid(&b)]);
    assert_eq!(
        pool.run_until(client.load_media(45, 550)).unwrap(),
        LoadAnswer::AlreadyRunning
    );
    pool.run_until(client.stop_media_load()).unwrap();
    // A size above the remaining cap: the cap wins (600, not 750).
    assert_eq!(
        pool.run_until(client.load_media(45, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 2,
            bytes_total: 500
        }
    );
    pool.run_until(client.stop_media_load()).unwrap();
    // Days: only the last 3 days (a, b), whatever the size.
    client.set_kept_limits(u64::MAX, CHUNK);
    assert_eq!(
        pool.run_until(client.load_media(3, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 2,
            bytes_total: 500
        }
    );
    pool.run_until(client.stop_media_load()).unwrap();
    pool.run_until(client.load_media(45, u64::MAX)).unwrap();
    assert_eq!(
        job_items(&mut pool, &client).unwrap(),
        [aid(&a), aid(&b), aid(&c), aid(&d)]
    );
    assert_eq!(
        pool.run_until(client.media_load_status()).unwrap(),
        Some(BulkProgress {
            done: 0,
            total: 4,
            bytes_done: 0,
            bytes_total: 750,
            failed: 0
        })
    );
    assert_eq!(
        serde_json::to_value(LoadAnswer::Started {
            total: 4,
            bytes_total: 750
        })
        .unwrap(),
        json!({"status": "started", "total": 4, "bytesTotal": 750})
    );
}

#[test]
fn bulk_job_is_worked_on_the_connection_after_the_auto_keep_queue() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    // An auto-keep entry (not in the media index).
    let (queued_msg, _) =
        pool.run_until(store_with_attachments(&e, &client, 50, &[&sample(120, 9)]));
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store
                .put(NS_KEEPQ, &crate::kept::attachment_id(&queued_msg, 0), &())
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }
    let b1 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(250, 1)]);
    let b2 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 20, &[&sample(150, 2)]);
    let b3 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 30, &[&sample(100, 3)]);
    // b2 expired on the CDN (still "available" in the index).
    e.world
        .cdn
        .borrow_mut()
        .remove(&format!("/attachments/k{}_0", SERVER_NOW - 20));

    let (push, events) = connect_with_pushes(&mut pool, &e, &client);
    server_time(&client, &e, SERVER_NOW);
    assert_eq!(
        pool.run_until(client.load_media(45, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 3,
            bytes_total: 500
        }
    );
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 0, "not before the server's queue");
    queue_empty(&push, 1);
    pool.run_until_stalled();

    let paths = e.world.cdn_paths.borrow().clone();
    let p = |ts: u64| format!("/attachments/k{ts}_0");
    assert_eq!(
        paths,
        [
            p(50),
            p(SERVER_NOW - 10),
            p(SERVER_NOW - 20),
            p(SERVER_NOW - 30)
        ],
        "auto-keep first, then the job newest first"
    );
    assert!(is_kept(&mut pool, &client, &queued_msg));
    assert!(is_kept(&mut pool, &client, &b1));
    assert!(!is_kept(&mut pool, &client, &b2));
    assert!(is_kept(&mut pool, &client, &b3));
    assert_eq!(queued(&mut pool, &client), 0);
    assert!(job_items(&mut pool, &client).is_none(), "job deleted");
    assert_eq!(pool.run_until(client.media_load_status()).unwrap(), None);
    // The expired one stays in the index (counted as failed).
    let store = client.store().unwrap();
    let entries = pool.run_until(crate::media::list_entries(&store)).unwrap();
    assert!(
        entries
            .iter()
            .any(|(k, _)| *k == crate::kept::attachment_id(&b2, 0))
    );
    let prog = |done: u32, bytes: u64, failed: u32| {
        json!({"type": "mediaLoadProgress", "done": done, "total": 3,
               "bytesDone": bytes, "bytesTotal": 500, "failed": failed})
    };
    assert_eq!(
        media_events(&events),
        vec![
            prog(0, 0, 0),
            prog(1, 250, 0),
            prog(2, 400, 1),
            prog(3, 500, 1),
            json!({"type": "mediaLoadDone", "kept": 2, "failed": 1}),
        ]
    );
    // The expired one is marked unavailable: not offered again.
    let b2_entry = entries
        .iter()
        .find(|(k, _)| *k == crate::kept::attachment_id(&b2, 0))
        .unwrap()
        .1;
    assert!(!b2_entry.available());
    assert_eq!(b2_entry.size(), 150);
    // The table no longer counts the kept ones nor the expired one.
    server_time(&client, &e, SERVER_NOW);
    let t = ready(pool.run_until(client.media_backlog()).unwrap());
    assert_eq!(t.days.iter().map(|d| d.count).sum::<u32>(), 0);
    pool.run_until(client.lock());
}

#[test]
fn stop_deletes_only_the_job() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    // Kept before (CDN open #1).
    let kept = put_indexed(&mut pool, &e, &client, SERVER_NOW - 5, &[&sample(100, 1)]);
    pool.run_until(client.keep_attachment(&kept, 0)).unwrap();
    // An auto-keep entry whose download fails (CDN open #2): it stays.
    let (queued_msg, _) =
        pool.run_until(store_with_attachments(&e, &client, 60, &[&sample(90, 2)]));
    e.world
        .cdn
        .borrow_mut()
        .insert("/attachments/k60_0".into(), (500, vec![]));
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store
                .put(NS_KEEPQ, &crate::kept::attachment_id(&queued_msg, 0), &())
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }
    let b1 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(950, 3)]);
    // The job's download (CDN open #3) never answers.
    let world = Rc::downgrade(&e.world);
    *e.world.cdn_open_hook.borrow_mut() = Some(Box::new(move || {
        let w = world.upgrade().unwrap();
        if cdn_opens(&w) == 3 {
            *w.cdn_gate.borrow_mut() = Some(Rc::new(Gate::default()));
        }
    }));

    let (push, events) = connect_with_pushes(&mut pool, &e, &client);
    server_time(&client, &e, SERVER_NOW);
    assert_eq!(
        pool.run_until(client.load_media(45, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 1,
            bytes_total: 950
        }
    );
    queue_empty(&push, 1);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 3);
    assert_eq!(queued(&mut pool, &client), 1);

    // Stop while the job's download runs (the keep lock is held): the
    // download is dropped, the job deleted.
    pool.run_until(client.stop_media_load()).unwrap();
    pool.run_until_stalled();
    assert_eq!(e.world.cdn_closed.get(), 1, "download dropped");
    assert!(job_items(&mut pool, &client).is_none());
    assert!(!is_kept(&mut pool, &client, &b1));
    let chunk0 = kept_key(
        &client,
        "kept",
        &crate::kept::chunk_key(&crate::kept::attachment_id(&b1, 0), 0),
    );
    assert!(!raw_has(&e, &chunk0));
    // Kept media and the auto-keep queue are untouched.
    assert!(is_kept(&mut pool, &client, &kept));
    assert_eq!(queued(&mut pool, &client), 1);
    assert!(
        media_events(&events)
            .iter()
            .all(|v| v["type"] == "mediaLoadProgress"),
        "no done event after a stop"
    );
    // Stop again: nothing to do. A new job can start.
    pool.run_until(client.stop_media_load()).unwrap();
    *e.world.cdn_gate.borrow_mut() = None;
    *e.world.cdn_open_hook.borrow_mut() = None;
    assert_eq!(
        pool.run_until(client.load_media(45, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 1,
            bytes_total: 950
        }
    );
    pool.run_until_stalled();
    assert!(is_kept(&mut pool, &client, &b1));
    assert!(job_items(&mut pool, &client).is_none());
    pool.run_until(client.lock());
}

#[test]
fn stop_before_the_queue_leaves_auto_keep_alone() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let (queued_msg, _) =
        pool.run_until(store_with_attachments(&e, &client, 60, &[&sample(90, 2)]));
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store
                .put(NS_KEEPQ, &crate::kept::attachment_id(&queued_msg, 0), &())
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }
    put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 3)]);
    let (push, _events) = connect_with_pushes(&mut pool, &e, &client);
    server_time(&client, &e, SERVER_NOW);
    pool.run_until(client.load_media(45, u64::MAX)).unwrap();
    pool.run_until(client.stop_media_load()).unwrap();
    assert_eq!(queued(&mut pool, &client), 1);
    // The auto-keep queue still runs.
    queue_empty(&push, 1);
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    assert!(is_kept(&mut pool, &client, &queued_msg));
    assert_eq!(queued(&mut pool, &client), 0);
    pool.run_until(client.lock());
}

#[test]
fn bulk_job_resumes_after_reload() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let b1 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 1)]);
    let b2 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 20, &[&sample(200, 2)]);
    // Written offline; worked by the next connection.
    server_time(&client, &e, SERVER_NOW);
    pool.run_until(client.load_media(45, u64::MAX)).unwrap();
    // The second download never answers.
    let world = Rc::downgrade(&e.world);
    *e.world.cdn_open_hook.borrow_mut() = Some(Box::new(move || {
        let w = world.upgrade().unwrap();
        if cdn_opens(&w) == 2 {
            *w.cdn_gate.borrow_mut() = Some(Rc::new(Gate::default()));
        }
    }));
    let (push, _events) = connect_with_pushes(&mut pool, &e, &client);
    queue_empty(&push, 1);
    pool.run_until_stalled();
    assert!(is_kept(&mut pool, &client, &b1));
    assert_eq!(cdn_opens(&e.world), 2);
    // Reload: lock, unlock.
    pool.run_until(client.lock());
    *e.world.cdn_gate.borrow_mut() = None;
    *e.world.cdn_open_hook.borrow_mut() = None;
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    again.set_test_roots(e.roots());
    again.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    assert_eq!(
        pool.run_until(again.media_load_status()).unwrap(),
        Some(BulkProgress {
            done: 1,
            total: 2,
            bytes_done: 100,
            bytes_total: 300,
            failed: 0
        }),
        "the cursor survived"
    );
    let (push, events) = connect_with_pushes(&mut pool, &e, &again);
    queue_empty(&push, 2);
    pool.run_until_stalled();
    assert!(is_kept(&mut pool, &again, &b2));
    assert_eq!(cdn_opens(&e.world), 3, "only the second one again");
    assert_eq!(
        media_events(&events),
        vec![
            json!({"type": "mediaLoadProgress", "done": 2, "total": 2,
                   "bytesDone": 300, "bytesTotal": 300, "failed": 0}),
            json!({"type": "mediaLoadDone", "kept": 2, "failed": 0}),
        ]
    );
    assert!(job_items(&mut pool, &again).is_none());
    pool.run_until(again.lock());
}

#[test]
fn bulk_network_failure_waits_for_the_next_connection_then_counts_as_failed() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let b1 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 1)]);
    let b2 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 20, &[&sample(100, 2)]);
    let path = format!("/attachments/k{}_0", SERVER_NOW - 10);
    e.world.cdn.borrow_mut().insert(path, (500, vec![]));
    server_time(&client, &e, SERVER_NOW);
    pool.run_until(client.load_media(45, u64::MAX)).unwrap();
    let mut client = client;
    for attempt in 1..=BULK_MAX_ATTEMPTS {
        let (push, events) = connect_with_pushes(&mut pool, &e, &client);
        queue_empty(&push, u64::from(attempt));
        pool.run_until_stalled();
        queue_empty(&push, 100 + u64::from(attempt));
        pool.run_until_stalled();
        if attempt < BULK_MAX_ATTEMPTS {
            assert_eq!(
                cdn_opens(&e.world),
                attempt as usize,
                "one try per connection"
            );
            assert!(!is_kept(&mut pool, &client, &b2), "the job waits");
        } else {
            // Counted as failed; the job goes on at once.
            assert_eq!(cdn_opens(&e.world), attempt as usize + 1);
            assert!(!is_kept(&mut pool, &client, &b1));
            assert!(is_kept(&mut pool, &client, &b2));
            assert_eq!(
                media_events(&events).last().unwrap(),
                &json!({"type": "mediaLoadDone", "kept": 1, "failed": 1})
            );
            assert!(job_items(&mut pool, &client).is_none());
        }
        pool.run_until(client.lock());
        client = pool
            .run_until(Client::unlock(
                e.backend.clone(),
                e.factory.clone(),
                e.clock.clone(),
                PASS,
            ))
            .unwrap();
        client.set_test_roots(e.roots());
        client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    }
}

#[test]
fn a_paused_job_does_not_hold_back_the_next_one() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let a = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 1)]);
    let a_path = format!("/attachments/k{}_0", SERVER_NOW - 10);
    let a_blob = e
        .world
        .cdn
        .borrow_mut()
        .insert(a_path.clone(), (500, vec![]))
        .unwrap();
    let (push, events) = connect_with_pushes(&mut pool, &e, &client);
    server_time(&client, &e, SERVER_NOW);
    queue_empty(&push, 1);
    pool.run_until_stalled();
    // Job A: a network failure pauses it on this connection.
    pool.run_until(client.load_media(1, u64::MAX)).unwrap();
    pool.run_until_stalled();
    assert_eq!(cdn_opens(&e.world), 1);
    assert!(!is_kept(&mut pool, &client, &a));
    // Stop it; job B runs on the same connection.
    pool.run_until(client.stop_media_load()).unwrap();
    e.world.cdn.borrow_mut().insert(a_path, a_blob);
    let b = put_indexed(&mut pool, &e, &client, SERVER_NOW - 5, &[&sample(80, 2)]);
    assert_eq!(
        pool.run_until(client.load_media(1, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 2,
            bytes_total: 180
        }
    );
    pool.run_until_stalled();
    assert!(is_kept(&mut pool, &client, &a));
    assert!(is_kept(&mut pool, &client, &b));
    assert_eq!(cdn_opens(&e.world), 3);
    assert_eq!(
        media_events(&events).last().unwrap(),
        &json!({"type": "mediaLoadDone", "kept": 2, "failed": 0})
    );
    pool.run_until(client.lock());
}

#[test]
fn damaged_kept_record_counts_against_the_cap() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(1_000, CHUNK);
    let x = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(300, 1)]);
    put_indexed(&mut pool, &e, &client, SERVER_NOW - 20, &[&sample(100, 2)]);
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            // x's record and one without an index entry do not decode.
            store
                .put_encoded(NS_KEPT_INDEX, &crate::kept::attachment_id(&x, 0), &[9])
                .await
                .unwrap();
            store
                .put_encoded(NS_KEPT_INDEX, "y.1.0", &[9])
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }
    server_time(&client, &e, SERVER_NOW);
    let t = ready(pool.run_until(client.media_backlog()).unwrap());
    // x counts as kept (300 bytes); y as the largest attachment.
    assert_eq!((t.days[0].count, t.days[0].bytes), (1, 100));
    assert_eq!(t.remaining_cap_bytes, 0);
    client.set_kept_limits(u64::from(MAX_ATTACHMENT_BYTES) + 400, CHUNK);
    let t = ready(pool.run_until(client.media_backlog()).unwrap());
    assert_eq!(t.remaining_cap_bytes, 100);
    assert_eq!(
        pool.run_until(client.load_media(45, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 1,
            bytes_total: 100
        }
    );
}

#[test]
fn sweep_and_reset_empty_the_backlog() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let id = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 1)]);
    // Give it a timer that ran out (indexed for the sweep).
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            let mut m = find_message(&store, &id).await.unwrap().unwrap();
            m.expires_in_ms = Some(1_000);
            m.expires_at = Some(SERVER_NOW - 1);
            put_conversation_for(&store, &m.conv_id).await;
            crate::expiry::track(&store, &m).await.unwrap();
            crate::receive::put_message(&store, &m).await.unwrap();
            store.flush().await.unwrap();
        });
    }
    let other = put_indexed(&mut pool, &e, &client, SERVER_NOW - 20, &[&sample(50, 2)]);
    server_time(&client, &e, SERVER_NOW);
    let total = |t: &MediaBacklog| t.days.iter().map(|d| d.count).sum::<u32>();
    let t = ready(pool.run_until(client.media_backlog()).unwrap());
    assert_eq!((total(&t), t.days[0].bytes), (2, 150));
    let s = client.session().unwrap();
    assert!(pool.run_until(client.inner.sweep_once(&s, true)).unwrap());
    drop(s);
    let t = ready(pool.run_until(client.media_backlog()).unwrap());
    assert_eq!(
        (total(&t), t.days[0].bytes),
        (1, 50),
        "the swept one is gone"
    );
    let _ = other;

    pool.run_until(client.reset_data("RESET")).unwrap();
    // Linked anew on the wiped vault: nothing left to count.
    e.world.opens.borrow_mut().clear();
    let (again, _phone) = pool.run_until(link(&e));
    server_time(&again, &e, SERVER_NOW);
    let t = ready(pool.run_until(again.media_backlog()).unwrap());
    assert_eq!(total(&t), 0);
    assert!(t.days.iter().all(|d| d.bytes == 0));
}

async fn put_conversation_for<B: KvBackend + Clone>(store: &EncryptedStore<B>, id: &str) {
    crate::receive::put_conversation(
        store,
        &crate::model::Conversation {
            id: id.to_owned(),
            kind: crate::model::ConversationKind::Direct,
            title: "Bob".into(),
            last_ts: 1,
            unread: 0,
            auto_keep: false,
            expire_timer_s: Some(1),
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        },
    )
    .await
    .unwrap();
}

#[test]
fn auto_keep_filling_the_cap_fails_the_job_item() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(300, CHUNK);
    let (queued_msg, _) =
        pool.run_until(store_with_attachments(&e, &client, 60, &[&sample(250, 1)]));
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            store
                .put(NS_KEEPQ, &crate::kept::attachment_id(&queued_msg, 0), &())
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }
    let b = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 2)]);
    let (push, events) = connect_with_pushes(&mut pool, &e, &client);
    server_time(&client, &e, SERVER_NOW);
    // Selected while 300 bytes were free.
    assert_eq!(
        pool.run_until(client.load_media(45, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 1,
            bytes_total: 100
        }
    );
    queue_empty(&push, 1);
    pool.run_until_stalled();
    assert!(is_kept(&mut pool, &client, &queued_msg));
    assert!(!is_kept(&mut pool, &client, &b));
    assert_eq!(cdn_opens(&e.world), 1, "refused before any download");
    assert_eq!(
        media_events(&events),
        vec![
            json!({"type": "mediaLoadProgress", "done": 0, "total": 1,
                   "bytesDone": 0, "bytesTotal": 100, "failed": 0}),
            json!({"type": "mediaLoadProgress", "done": 1, "total": 1,
                   "bytesDone": 100, "bytesTotal": 100, "failed": 1}),
            json!({"type": "mediaLoadDone", "kept": 0, "failed": 1}),
        ]
    );
    assert!(job_items(&mut pool, &client).is_none());
    pool.run_until(client.lock());
}

/// A `kept-index` record for `id` that does not decode.
fn damaged_kept(pool: &mut LocalPool, client: &C, id: &str) {
    let store = client.store().unwrap();
    pool.run_until(async {
        store.put_encoded(NS_KEPT_INDEX, id, &[9]).await.unwrap();
        store.flush().await.unwrap();
    });
}

#[test]
fn keep_succeeds_with_a_damaged_foreign_record() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    let max = u64::from(MAX_ATTACHMENT_BYTES);
    // No media entry: it counts as the largest attachment.
    damaged_kept(&mut pool, &client, "other.1.0");
    let plain = sample(400, 1);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&plain, &plain]));
    client.set_kept_limits(max + 300, CHUNK);
    assert_eq!(
        pool.run_until(client.keep_attachment(&id, 0)).unwrap_err(),
        KeepFailure::CapReached,
        "counted at the maximum"
    );
    client.set_kept_limits(max + 400, CHUNK);
    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    assert!(is_kept(&mut pool, &client, &id));
    // The message list still loads; the damaged record is no copy.
    let conv = id.rsplit_once('.').unwrap().0;
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(conv, u64::MAX, 10)).unwrap())
            .unwrap();
    assert_eq!(msgs[0]["attachments"][0]["kept"], true);
    assert_eq!(msgs[0]["attachments"][1]["kept"], false);

    // Its own damaged record: not kept, the keep rewrites it.
    damaged_kept(&mut pool, &client, &crate::kept::attachment_id(&id, 1));
    client.set_kept_limits(max + 800, CHUNK);
    pool.run_until(client.keep_attachment(&id, 1)).unwrap();
    let store = client.store().unwrap();
    let rec = pool
        .run_until(crate::kept::get_index(
            &store,
            &crate::kept::attachment_id(&id, 1),
        ))
        .unwrap()
        .unwrap();
    assert_eq!(rec.size(), 400);
    e.world.cdn.borrow_mut().clear();
    client.set_open_cache_cap(0);
    let o = pool.run_until(client.open_attachment(&id, 1)).unwrap();
    assert_eq!(&**o.bytes, &plain[..]);
    // Unkeep of a damaged record works too.
    damaged_kept(&mut pool, &client, &crate::kept::attachment_id(&id, 0));
    pool.run_until(client.unkeep_attachment(&id, 0)).unwrap();
    assert!(!is_kept(&mut pool, &client, &id));
}

#[test]
fn bulk_job_succeeds_with_a_damaged_foreign_record() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    // Damaged, with a media entry: counted at its declared 700 bytes.
    let x = put_indexed(&mut pool, &e, &client, SERVER_NOW - 5, &[&sample(700, 9)]);
    damaged_kept(&mut pool, &client, &crate::kept::attachment_id(&x, 0));
    let b1 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 1)]);
    let b2 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 20, &[&sample(200, 2)]);
    client.set_kept_limits(1_000, CHUNK);
    let (push, events) = connect_with_pushes(&mut pool, &e, &client);
    server_time(&client, &e, SERVER_NOW);
    let t = ready(pool.run_until(client.media_backlog()).unwrap());
    assert_eq!(t.remaining_cap_bytes, 300);
    assert_eq!(
        (t.days[0].count, t.days[0].bytes),
        (2, 300),
        "x not offered"
    );
    pool.run_until(client.load_media(45, u64::MAX)).unwrap();
    queue_empty(&push, 1);
    pool.run_until_stalled();
    assert!(is_kept(&mut pool, &client, &b1));
    assert!(is_kept(&mut pool, &client, &b2));
    assert_eq!(
        media_events(&events).last().unwrap(),
        &json!({"type": "mediaLoadDone", "kept": 2, "failed": 0})
    );
    pool.run_until(client.lock());
}

fn kept_index_scans(e: &Env, client: &C) -> usize {
    let prefix = client.store().unwrap().scan_prefix_for_test(NS_KEPT_INDEX);
    e.backend
        .scans
        .borrow()
        .iter()
        .filter(|p| **p == prefix)
        .count()
}

#[test]
fn waiting_for_server_time_lists_nothing() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 1)]);
    // The one-time backfill, with server time.
    server_time(&client, &e, SERVER_NOW);
    ready(pool.run_until(client.media_backlog()).unwrap());
    client.inner.server_offset_ms.clear();
    let scans = e.backend.scans.borrow().len();
    for _ in 0..3 {
        assert_eq!(
            pool.run_until(client.media_backlog()).unwrap(),
            BacklogAnswer::WaitingForServerTime
        );
        assert_eq!(
            pool.run_until(client.load_media(45, u64::MAX)).unwrap(),
            LoadAnswer::WaitingForServerTime
        );
    }
    assert_eq!(
        e.backend.scans.borrow().len(),
        scans,
        "no listing while waiting"
    );
}

#[test]
fn bulk_job_lists_the_kept_index_once() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let ids: Vec<String> = (0..6)
        .map(|i| {
            put_indexed(
                &mut pool,
                &e,
                &client,
                SERVER_NOW - 10 - i,
                &[&sample(50, i as u8)],
            )
        })
        .collect();
    let (push, events) = connect_with_pushes(&mut pool, &e, &client);
    server_time(&client, &e, SERVER_NOW);
    pool.run_until(client.load_media(45, u64::MAX)).unwrap();
    let before = kept_index_scans(&e, &client);
    queue_empty(&push, 1);
    pool.run_until_stalled();
    for id in &ids {
        assert!(is_kept(&mut pool, &client, id));
    }
    assert_eq!(
        media_events(&events).last().unwrap(),
        &json!({"type": "mediaLoadDone", "kept": 6, "failed": 0})
    );
    assert_eq!(
        kept_index_scans(&e, &client) - before,
        1,
        "one listing for the whole job"
    );
    pool.run_until(client.lock());
}

#[test]
fn bulk_cap_stays_exact_after_an_unkeep_between_items() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(400, CHUNK);
    // Two days old: out of the 1-day loads below once unkept.
    let k = put_indexed(
        &mut pool,
        &e,
        &client,
        SERVER_NOW - 2 * DAY,
        &[&sample(200, 9)],
    );
    pool.run_until(client.keep_attachment(&k, 0)).unwrap();
    let b1 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(100, 1)]);
    let b2 = put_indexed(&mut pool, &e, &client, SERVER_NOW - 20, &[&sample(100, 2)]);
    let b2_path = format!("/attachments/k{}_0", SERVER_NOW - 20);
    let b2_blob = e
        .world
        .cdn
        .borrow_mut()
        .insert(b2_path.clone(), (500, vec![]))
        .unwrap();
    let (push, events) = connect_with_pushes(&mut pool, &e, &client);
    server_time(&client, &e, SERVER_NOW);
    pool.run_until(client.load_media(1, u64::MAX)).unwrap();
    queue_empty(&push, 1);
    pool.run_until_stalled();
    // b1 kept (300 of 400); b2 hit a network failure (job paused).
    assert!(is_kept(&mut pool, &client, &b1));
    assert!(!is_kept(&mut pool, &client, &b2));
    // Between items: k is unkept (100 kept now) and the cap lowered to 250.
    pool.run_until(client.unkeep_attachment(&k, 0)).unwrap();
    client.set_kept_limits(250, CHUNK);
    e.world.cdn.borrow_mut().insert(b2_path, b2_blob);
    pool.run_until(client.stop_media_load()).unwrap();
    assert_eq!(
        pool.run_until(client.load_media(1, u64::MAX)).unwrap(),
        LoadAnswer::Started {
            total: 1,
            bytes_total: 100
        }
    );
    pool.run_until_stalled();
    // 100 + 100 <= 250 (a stale total of 300 would refuse it).
    assert!(is_kept(&mut pool, &client, &b2));
    assert_eq!(
        media_events(&events).last().unwrap(),
        &json!({"type": "mediaLoadDone", "kept": 1, "failed": 0})
    );
    pool.run_until(client.lock());
}

#[test]
fn keep_cap_stays_exact_after_a_sweep_and_a_reconnect() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(300, CHUNK);
    // k: kept, with a timer that ran out.
    let k = put_indexed(&mut pool, &e, &client, SERVER_NOW - 10, &[&sample(200, 1)]);
    pool.run_until(client.keep_attachment(&k, 0)).unwrap();
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            let mut m = find_message(&store, &k).await.unwrap().unwrap();
            m.expires_in_ms = Some(1_000);
            m.expires_at = Some(SERVER_NOW - 1);
            put_conversation_for(&store, &m.conv_id).await;
            crate::expiry::track(&store, &m).await.unwrap();
            crate::receive::put_message(&store, &m).await.unwrap();
            store.flush().await.unwrap();
        });
    }
    let (b, _) = pool.run_until(store_with_attachments(&e, &client, 50, &[&sample(250, 2)]));
    // 200 + 250 > 300.
    assert_eq!(
        pool.run_until(client.keep_attachment(&b, 0)).unwrap_err(),
        KeepFailure::CapReached
    );
    server_time(&client, &e, SERVER_NOW);
    let s = client.session().unwrap();
    assert!(pool.run_until(client.inner.sweep_once(&s, true)).unwrap());
    drop(s);
    assert!(!is_kept(&mut pool, &client, &k), "swept");
    // 0 + 250 <= 300 (a stale total of 200 would refuse it).
    pool.run_until(client.keep_attachment(&b, 0)).unwrap();

    // Another session of the vault keeps something: a new connection
    // lists again, and the cap holds.
    {
        let store = client.store().unwrap();
        let rec = crate::kept::KeptRecord::V1 {
            size: 40,
            chunks: 1,
            sha256: [0; 32],
            content_type: "x".into(),
        };
        pool.run_until(async {
            store
                .put_encoded(NS_KEPT_INDEX, "elsewhere.1.0", &rec.encode().unwrap())
                .await
                .unwrap();
            store.flush().await.unwrap();
        });
    }
    let (c, _) = pool.run_until(store_with_attachments(&e, &client, 60, &[&sample(20, 3)]));
    let (_push, _events) = connect_with_pushes(&mut pool, &e, &client);
    // 250 + 40 + 20 > 300.
    assert_eq!(
        pool.run_until(client.keep_attachment(&c, 0)).unwrap_err(),
        KeepFailure::CapReached
    );
    pool.run_until(client.lock());
}

// ---- Group state refresh ----

#[test]
fn refresh_group_needs_a_known_group_and_server_time() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let r = pool.run_until(client.refresh_group("g:00"));
    assert!(
        matches!(&r, Err(CoreError::Protocol(m)) if m == "group state: unknown group"),
        "{r:?}"
    );
    let key = [0x55; 32];
    let gid = crate::receive::group_conversation_id(&key);
    let store = client.store().unwrap();
    let put = |state| {
        let store = store.clone();
        async move {
            crate::receive::put_group(
                &store,
                &crate::model::GroupInfo {
                    title: None,
                    master_key: key,
                    state,
                },
            )
            .await
            .unwrap();
            store.flush().await.unwrap();
        }
    };
    // No state and no server time yet (not connected): nothing fetched.
    pool.run_until(put(None));
    let r = pool.run_until(client.refresh_group(&gid));
    assert!(
        matches!(&r, Err(CoreError::Protocol(m)) if m == "group state: no server time"),
        "{r:?}"
    );
    // A stored state without server time counts as fresh.
    pool.run_until(put(Some(crate::testutil::sample_group_state())));
    assert_eq!(
        pool.run_until(client.refresh_group(&gid)).unwrap(),
        RefreshOutcome::Fresh
    );
    assert!(
        e.world
            .requests
            .borrow()
            .iter()
            .all(|r| !r.1.starts_with("/v1/certificate/auth/group"))
    );
    drop(store);
    pool.run_until(client.lock());
    assert!(pool.run_until(client.refresh_group(&gid)).is_err());
}

#[test]
fn revision_bump_refreshes_after_commit() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();

    let alice = pool.run_until(Alice::new());
    let key = [0x66; 32];
    let gid = crate::receive::group_conversation_id(&key);
    let ts = T0 + 10;
    let env_bytes = pool.run_until(alice.group_message_to(&w, &phone, key, 4, ts));
    let auth_requests = |w: &World| {
        w.requests
            .borrow()
            .iter()
            .filter(|r| r.0 == "GET" && r.1.starts_with("/v1/certificate/auth/group?"))
            .count()
    };
    assert_eq!(auth_requests(&w), 0);
    push_tx
        .unbounded_send(WebSocketRequestMessage {
            verb: Some("PUT".into()),
            path: Some("/api/v1/message".into()),
            body: Some(env_bytes),
            headers: vec![format!("X-Signal-Timestamp:{}", T0 + 20)],
            id: Some(1),
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(w.acks.borrow().contains(&(1, 200)));
    assert!(
        events
            .borrow()
            .iter()
            .any(|e| e["type"] == "messageAdded" && e["message"]["convId"] == gid.as_str())
    );
    // After the envelope's commit the group (new: key only, revision 4
    // above "no state") was refreshed: today's credential was asked for.
    // The fake server answers 404, so nothing is stored.
    assert_eq!(auth_requests(&w), 1);
    let reopened = pool
        .run_until(EncryptedStore::unlock(e.backend.clone(), PASS))
        .unwrap();
    let g = pool
        .run_until(crate::receive::get_group(&reopened, &gid))
        .unwrap()
        .unwrap();
    assert_eq!(g.master_key, key);
    assert!(g.state.is_none());
    pool.run_until(client.lock());
}

#[test]
fn refresh_errors_are_fixed_strings() {
    for (e, want) in [
        (CoreError::Storage("locked".into()), "locked"),
        (CoreError::Protocol("not linked".into()), "not linked"),
        (
            CoreError::Protocol("group state unavailable: no PNI".into()),
            "group state unavailable: no PNI",
        ),
        (
            CoreError::Protocol("group state: no server time".into()),
            "group state: no server time",
        ),
        (
            CoreError::Network("group state: HTTP 500".into()),
            "group state: refresh failed",
        ),
        (
            CoreError::Storage("vault said: something".into()),
            "group state: refresh failed",
        ),
        (
            CoreError::Protocol("group state: endorsement verification failed".into()),
            "group state: refresh failed",
        ),
    ] {
        assert_eq!(refresh_error_text(&e), want, "{e:?}");
        assert!(REFRESH_ERRORS.contains(&refresh_error_text(&e)));
    }
}

#[test]
fn concurrent_group_refreshes_share_one_credential_request() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, _phone) = pool.run_until(link(&e));
    let (_push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert!(
        client
            .inner
            .server_offset_ms
            .observe(T0 + 1_000, e.clock.now_ms())
    );
    let store = client.store().unwrap();
    let mut gids = vec![];
    for i in 0..10u8 {
        let key = [0x70 + i; 32];
        gids.push(crate::receive::group_conversation_id(&key));
        pool.run_until(crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: None,
                master_key: key,
                state: None,
            },
        ))
        .unwrap();
    }
    pool.run_until(store.flush()).unwrap();
    drop(store);
    let errors = Rc::new(Cell::new(0));
    for gid in gids {
        let (client, errors) = (client.clone(), errors.clone());
        pool.spawner()
            .spawn_local(async move {
                if client.refresh_group(&gid).await.is_err() {
                    errors.set(errors.get() + 1);
                }
            })
            .unwrap();
    }
    pool.run_until_stalled();
    let auth = w
        .requests
        .borrow()
        .iter()
        .filter(|r| r.1.starts_with("/v1/certificate/auth/group?"))
        .count();
    // One credential fetch for all of them (the fake server refuses it, so
    // every refresh fails, and none asks again).
    assert_eq!(auth, 1);
    assert_eq!(errors.get(), 10);
    pool.run_until(client.lock());
}

#[test]
fn capped_runner_keeps_at_most_four_in_flight() {
    let mut pool = LocalPool::new();
    let current = Rc::new(Cell::new(0usize));
    let max = Rc::new(Cell::new(0usize));
    let started = Rc::new(Cell::new(0usize));
    let mut releases = vec![];
    let mut holds = vec![];
    for _ in 0..10 {
        let (tx, rx) = futures::channel::oneshot::channel::<()>();
        releases.push(tx);
        holds.push(rx);
    }
    let done = Rc::new(Cell::new(false));
    {
        let (current, max, started, done) =
            (current.clone(), max.clone(), started.clone(), done.clone());
        pool.spawner()
            .spawn_local(async move {
                run_capped(
                    futures::stream::iter(holds),
                    GROUP_REFRESH_CONCURRENCY,
                    |hold| {
                        let (current, max, started) =
                            (current.clone(), max.clone(), started.clone());
                        async move {
                            started.set(started.get() + 1);
                            current.set(current.get() + 1);
                            max.set(max.get().max(current.get()));
                            let _ = hold.await;
                            current.set(current.get() - 1);
                        }
                    },
                )
                .await;
                done.set(true);
            })
            .unwrap();
    }
    pool.run_until_stalled();
    assert_eq!(GROUP_REFRESH_CONCURRENCY, 4);
    assert_eq!(started.get(), 4);
    for (i, tx) in releases.into_iter().enumerate() {
        tx.send(()).unwrap();
        pool.run_until_stalled();
        assert_eq!(started.get(), (i + 5).min(10), "after release {i}");
        assert!(current.get() <= 4);
    }
    assert_eq!(max.get(), 4);
    assert!(done.get());
}

/// A request on the session's unauthenticated chat.
fn unauth_get(
    pool: &mut LocalPool,
    s: &Session<TestBackend>,
    path: &str,
) -> Result<crate::chat::Response, CoreError> {
    pool.run_until(s.unauth.request(
        "GET",
        path,
        vec!["Unidentified-Access-Key:AAAAAAAAAAAAAAAAAAAAAA==".into()],
        None,
    ))
}

#[test]
fn unauth_connect_has_no_auth_header() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let s = client.session().unwrap();
    let (opens, heads) = (w.opens.borrow().len(), w.heads.borrow().len());
    assert!(!s.unauth.is_open(), "connects on first use only");
    let path = format!("/v2/keys/{}/*", phone.aci.service_id_string());

    assert_eq!(unauth_get(&mut pool, &s, &path).unwrap().status, 200);
    let new_opens = w.opens.borrow()[opens..].to_vec();
    assert_eq!(new_opens.len(), 1);
    assert_eq!(
        new_opens[0].0, CHAT_HOST,
        "same host (and relay) as the chat"
    );
    let new_heads = w.heads.borrow()[heads..].to_vec();
    assert_eq!(new_heads.len(), 1);
    let head = &new_heads[0];
    assert!(head.starts_with("GET /v1/websocket/ HTTP/1.1"), "{head}");
    for name in [
        "authorization",
        "x-signal-receive-stories",
        "unidentified-access-key",
        "group-send-token",
        "cookie",
    ] {
        assert!(header(head, name).is_none(), "{name} on the upgrade");
    }
    assert_eq!(header(head, "user-agent").as_deref(), Some(USER_AGENT));
    // The access header travels on the request only.
    let reqs = w.requests_to("GET", &path);
    assert_eq!(reqs.len(), 1);
    assert_eq!(
        reqs[0].0,
        vec!["Unidentified-Access-Key:AAAAAAAAAAAAAAAAAAAAAA==".to_owned()]
    );

    // The open socket is reused.
    assert!(s.unauth.is_open());
    assert_eq!(unauth_get(&mut pool, &s, &path).unwrap().status, 200);
    assert_eq!(w.opens.borrow().len(), opens + 1);
    assert_eq!(w.requests_to("GET", &path).len(), 2);
}

#[test]
fn closed_on_lock() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let s = client.session().unwrap();
    let path = format!("/v2/keys/{}/*", phone.aci.service_id_string());
    unauth_get(&mut pool, &s, &path).unwrap();
    let ended = w.unauth_ended.get();

    pool.run_until(client.lock());
    pool.run_until_stalled();
    assert!(!s.unauth.is_open());
    assert_eq!(w.unauth_ended.get(), ended + 1, "socket closed on lock");
    // A session handle that outlived the lock connects no more.
    let opens = w.opens.borrow().len();
    let err = unauth_get(&mut pool, &s, &path).unwrap_err();
    assert!(
        matches!(&err, CoreError::Network(m) if m == "unauthenticated socket unavailable"),
        "{err:?}"
    );
    assert_eq!(w.opens.borrow().len(), opens);
    drop(s);

    // A new unlock gets a fresh one.
    let client = reopen(&mut pool, &e);
    let s = client.session().unwrap();
    assert!(!s.unauth.is_open());
    unauth_get(&mut pool, &s, &path).unwrap();
    assert_eq!(w.opens.borrow().len(), opens + 1);

    // Unlinked (401 on the authenticated socket): closed too.
    let ended = w.unauth_ended.get();
    w.reject_auth.set(Some(401));
    let (sink, _events) = events_sink();
    let done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    assert!(done.get());
    assert!(!s.unauth.is_open());
    assert_eq!(w.unauth_ended.get(), ended + 1, "socket closed on unlink");
}

// ---- Group send retry ----

#[test]
fn retry_group_send_nothing_to_retry() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    // Not a group, unknown message: refused before any request.
    for (conv, id) in [("g:00", "nope.1"), ("not-a-group", "x.1")] {
        let r = pool.run_until(client.retry_group_send(conv, id));
        assert!(
            matches!(&r, Err(CoreError::Protocol(m)) if m == "nothing to retry"),
            "{r:?}"
        );
    }
    pool.run_until(client.lock());
    assert!(
        pool.run_until(client.retry_group_send("g:00", "x.1"))
            .is_err()
    );
}

// ---- Group composer state and not-delivered names (UI views) ----

use crate::model::{Conversation, ConversationKind, MessageStatus, NotKept};

fn group_conv(id: &str) -> Conversation {
    Conversation {
        id: id.into(),
        kind: ConversationKind::Group,
        title: "Group".into(),
        last_ts: 1,
        unread: 0,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    }
}

#[test]
fn conversations_carry_group_send_state() {
    use crate::groups::state::MembershipStatus;
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let key = [0x56; 32];
    let gid = crate::receive::group_conversation_id(&key);
    let store = client.store().unwrap();
    let put = |state| {
        let store = store.clone();
        let gid = gid.clone();
        async move {
            crate::receive::put_group(
                &store,
                &crate::model::GroupInfo {
                    title: None,
                    master_key: key,
                    state,
                },
            )
            .await
            .unwrap();
            crate::receive::put_conversation(&store, &group_conv(&gid))
                .await
                .unwrap();
            let mut direct = group_conv("11111111-2222-4333-8444-555555555555");
            direct.kind = ConversationKind::Direct;
            crate::receive::put_conversation(&store, &direct)
                .await
                .unwrap();
            store.flush().await.unwrap();
        }
    };
    let states = |json: String| {
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        v.as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["kind"].as_str().unwrap().to_owned(),
                    c.get("sendState").cloned(),
                )
            })
            .collect::<Vec<_>>()
    };
    let group_state = |v: &Vec<(String, Option<serde_json::Value>)>| {
        // Direct conversations never carry one.
        assert!(
            v.iter()
                .filter(|(k, _)| k == "direct")
                .all(|(_, s)| s.is_none()),
            "{v:?}"
        );
        v.iter()
            .find(|(k, _)| k == "group")
            .and_then(|(_, s)| s.clone())
    };
    pool.run_until(put(None));
    assert_eq!(
        group_state(&states(pool.run_until(client.conversations()).unwrap())),
        Some(serde_json::json!("loading"))
    );
    let mut s = crate::testutil::sample_group_state();
    s.our_status = MembershipStatus::Member { admin: false };
    pool.run_until(put(Some(s.clone())));
    assert_eq!(
        group_state(&states(pool.run_until(client.conversations()).unwrap())),
        Some(serde_json::json!("admins-only"))
    );
    s.our_status = MembershipStatus::Pending;
    pool.run_until(put(Some(s.clone())));
    assert_eq!(
        group_state(&states(pool.run_until(client.conversations()).unwrap())),
        Some(serde_json::json!("pending"))
    );
    s.terminated = true;
    pool.run_until(put(Some(s.clone())));
    assert_eq!(
        group_state(&states(pool.run_until(client.conversations()).unwrap())),
        Some(serde_json::json!("ended"))
    );
    s.terminated = false;
    s.announcements_only = false;
    s.our_status = MembershipStatus::Member { admin: false };
    pool.run_until(put(Some(s)));
    assert_eq!(
        group_state(&states(pool.run_until(client.conversations()).unwrap())),
        Some(serde_json::json!("ok"))
    );
    drop(store);
    pool.run_until(client.lock());
}

#[test]
fn messages_show_not_delivered_names_never_ids() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let store = client.store().unwrap();
    let gid = crate::receive::group_conversation_id(&[0x57; 32]);
    let named = Aci::from_uuid_bytes([0x61; 16]);
    let mut not_delivered = vec![named];
    for i in 0..(crate::model::MAX_NOT_DELIVERED_NAMES as u8 + 2) {
        not_delivered.push(Aci::from_uuid_bytes([
            0x70 + (i % 16),
            i,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            i,
        ]));
    }
    let total = not_delivered.len();
    let m = Message {
        id: "me.5".into(),
        conv_id: gid.clone(),
        sender: "me".into(),
        ts: 5,
        body: "hi".into(),
        outgoing: true,
        status: MessageStatus::Sent,
        received_ts: 5,
        attachments: vec![],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: not_delivered.clone(),
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    };
    pool.run_until(async {
        let mut c = crate::model::ContactNames::default();
        c.profile_given = Some("Ann".into());
        crate::receive::put_contact(&store, &named.service_id_string(), &c)
            .await
            .unwrap();
        crate::receive::put_conversation(&store, &group_conv(&gid))
            .await
            .unwrap();
        crate::receive::put_message(&store, &m).await.unwrap();
        store.flush().await.unwrap();
    });
    let json = pool.run_until(client.messages(&gid, u64::MAX, 50)).unwrap();
    for a in &not_delivered {
        assert!(!json.contains(&a.service_id_string()), "an id crossed");
    }
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let view = &v[0];
    assert_eq!(view["notDelivered"], serde_json::json!(total));
    let names = view["notDeliveredNames"].as_array().unwrap();
    assert_eq!(names.len(), crate::model::MAX_NOT_DELIVERED_NAMES);
    assert_eq!(names[0], "Ann");
    assert!(names[1..].iter().all(|n| n == "Unknown member"));

    // The single-message view (receipts, keeps) resolves them too.
    let single = pool
        .run_until(crate::kept::message_view(&store, None, &m))
        .unwrap();
    assert_eq!(single.not_delivered_names[0], "Ann");
    assert_eq!(
        single.not_delivered_names.len(),
        crate::model::MAX_NOT_DELIVERED_NAMES
    );
    drop(store);
    pool.run_until(client.lock());
}

#[test]
fn group_page_carries_sender_names() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let store = client.store().unwrap();
    let gid = crate::receive::group_conversation_id(&[0x58; 32]);
    let ann = Aci::from_uuid_bytes([0x61; 16]).service_id_string();
    let bea = Aci::from_uuid_bytes([0x62; 16]).service_id_string();
    let msg = |sender: &str, ts: u64, outgoing: bool| Message {
        id: format!("{sender}.{ts}"),
        conv_id: gid.clone(),
        sender: sender.into(),
        ts,
        body: "hi".into(),
        outgoing,
        status: if outgoing {
            MessageStatus::Sent
        } else {
            MessageStatus::Received
        },
        received_ts: ts,
        attachments: vec![],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    };
    pool.run_until(async {
        for (id, name) in [(&ann, "Ann"), (&bea, "Bea")] {
            let mut c = crate::model::ContactNames::default();
            c.profile_given = Some(name.into());
            crate::receive::put_contact(&store, id, &c).await.unwrap();
        }
        crate::receive::put_conversation(&store, &group_conv(&gid))
            .await
            .unwrap();
        for m in [
            msg(&ann, 1, false),
            msg(&bea, 2, false),
            msg("me", 3, true),
            msg(&ann, 4, false),
        ] {
            crate::receive::put_message(&store, &m).await.unwrap();
        }
        store.flush().await.unwrap();
    });
    e.backend.gets.borrow_mut().clear();
    let json = pool.run_until(client.messages(&gid, u64::MAX, 50)).unwrap();
    // One contact read per distinct sender (Ann sends twice), not per message.
    for id in [&ann, &bea] {
        let key = store.physical_key_for_test(crate::receive::NS_CONTACT, id);
        let reads = e
            .backend
            .gets
            .borrow()
            .iter()
            .filter(|k| **k == key)
            .count();
        assert_eq!(reads, 1, "one contact read per distinct sender");
    }
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let names: Vec<Option<&str>> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m.get("senderName").and_then(|n| n.as_str()))
        .collect();
    assert_eq!(names, vec![Some("Ann"), Some("Bea"), None, Some("Ann")]);
    drop(store);
    pool.run_until(client.lock());
}

#[test]
fn send_error_codes_are_fixed() {
    let p = |s: &str| CoreError::Protocol(s.into());
    assert_eq!(send_error_code(&p("not a member")), Some("not-member"));
    assert_eq!(send_error_code(&p("admins only")), Some("admins-only"));
    assert_eq!(send_error_code(&p("pending")), Some("pending"));
    assert_eq!(send_error_code(&p("group ended")), Some("ended"));
    for other in [
        p("group state unavailable"),
        p("sealed sender unavailable"),
        p("nothing to retry"),
        p("not a member!"),
        CoreError::Storage("not a member".into()),
        CoreError::Network("pending".into()),
    ] {
        assert_eq!(send_error_code(&other), None, "{other:?}");
    }
}

// ---- Sending attachments ----

/// A linked, connected client with kept media cap `cap` (small chunks):
/// the client, our phone, the push channel (keeps the socket open) and
/// the events.
#[allow(clippy::type_complexity)]
fn send_setup(
    pool: &mut LocalPool,
    e: &Env,
    cap: u64,
) -> (
    C,
    Phone,
    mpsc::UnboundedSender<WebSocketRequestMessage>,
    Rc<RefCell<Vec<Value>>>,
) {
    let (client, phone) = pool.run_until(link(e));
    client.set_kept_limits(cap, CHUNK);
    let (push_tx, push_rx) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    (client, phone, push_tx, events)
}

/// `n` bytes of a PNG file.
fn png_file(n: usize, seed: u8) -> Vec<u8> {
    let mut v = sample(n, seed);
    v[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
    v
}

fn outgoing(bytes: Vec<u8>) -> OutgoingAttachment {
    OutgoingAttachment {
        bytes: Zeroizing::new(bytes),
        file_name: Some("pic.png".into()),
        width: 3,
        height: 2,
        voice: None,
    }
}

#[test]
fn kept_copy_stored() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let plain = png_file(950, 7);
    let progress = RefCell::new(vec![]);
    let out = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(plain.clone()),
            Some("mine"),
            None,
            |n| progress.borrow_mut().push(n),
            || false,
            &mut |_| {},
        ))
        .unwrap();
    assert_eq!(out.message.status, MessageStatus::Sent);
    assert!(out.persist_error.is_none());
    assert_eq!(out.message.not_kept, None);
    assert_eq!(out.message.body, "mine");
    // The CDN got the encrypted file; the stored pointer opens it.
    let r = out.message.attachments[0].clone();
    let blob = e.world.uploaded.borrow().clone();
    assert_eq!(progress.borrow().last().copied(), Some(blob.len() as u64));
    let back = decrypt_attachment(&blob, &r.key, &r.integrity, r.size).unwrap();
    assert!(back[..] == plain[..]);
    assert_eq!(r.content_type, "image/png");
    assert!(
        e.world
            .upload_log
            .borrow()
            .iter()
            .all(|l| l.starts_with("POST /attachments/") || l.starts_with("PUT /upload/"))
    );

    // Kept as `<msg id>.0`, from the bytes in memory (no download).
    let aid = crate::kept::attachment_id(&out.message.id, 0);
    let rec = pool
        .run_until(crate::kept::get_index(&client.store().unwrap(), &aid))
        .unwrap()
        .unwrap();
    assert_eq!(
        rec,
        crate::kept::KeptRecord::V1 {
            size: 950,
            chunks: 10,
            sha256: Sha256::digest(&plain).into(),
            content_type: "image/png".into(),
        }
    );
    let o = pool
        .run_until(client.open_attachment(&out.message.id, 0))
        .unwrap();
    assert_eq!(&**o.bytes, &plain[..]);
    assert!(e.world.cdn_paths.borrow().is_empty(), "never downloaded");

    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert_eq!(msgs[0]["attachments"][0]["kept"], true);
    assert!(msgs[0].get("notKept").is_none());
    let ev = events.borrow().clone();
    assert!(
        ev.iter()
            .any(|e| e["type"] == "messageAdded" && e["message"]["id"] == out.message.id.as_str())
    );
    assert!(
        ev.iter().any(
            |e| e["type"] == "messageUpdated" && e["message"]["attachments"][0]["kept"] == true
        )
    );
}

/// Startup speed Task 7: our own sent attachment can be saved. Kept, it
/// opens from the kept copy (no download); not kept (over the cap), from
/// our own CDN pointer, downloaded and decrypted as a received one.
#[test]
fn sent_attachment_can_be_saved() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, 1500);
    let me = phone.aci.service_id_string();
    // Kept: from the vault, never the CDN.
    let kept = png_file(500, 3);
    let out = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(kept.clone()),
            None,
            None,
            |_| {},
            || false,
            &mut |_| {},
        ))
        .unwrap();
    assert_eq!(out.message.not_kept, None);
    let o = pool
        .run_until(client.open_attachment(&out.message.id, 0))
        .unwrap();
    assert!(o.bytes[..] == kept[..]);
    assert!(e.world.cdn_paths.borrow().is_empty(), "never downloaded");

    // Not kept (1100 more would pass the 1500-byte cap): from our CDN pointer.
    let plain = png_file(1100, 4);
    let out = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(plain.clone()),
            None,
            None,
            |_| {},
            || false,
            &mut |_| {},
        ))
        .unwrap();
    assert_eq!(out.message.not_kept, Some(NotKept::Full));
    let store = client.store().unwrap();
    let stored = pool
        .run_until(crate::receive::get_message(&store, &me, &out.message.id))
        .unwrap()
        .unwrap();
    drop(store);
    let key = stored.attachments[0].cdn_key.clone().expect("our pointer");
    let blob = e.world.uploaded.borrow().clone();
    e.world
        .cdn
        .borrow_mut()
        .insert(format!("/attachments/{key}"), (200, blob));
    let o = pool
        .run_until(client.open_attachment(&out.message.id, 0))
        .unwrap();
    assert!(o.bytes[..] == plain[..], "decrypted from our own upload");
    assert_eq!(o.content_type, "image/png");
    assert_eq!(
        *e.world.cdn_paths.borrow(),
        vec![format!("/attachments/{key}")]
    );
}

#[test]
fn over_cap_sets_not_kept_and_evicts_nothing() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, 1500);
    let me = phone.aci.service_id_string();
    // 1000 bytes already kept.
    let (old, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&sample(1000, 1)]));
    pool.run_until(client.keep_attachment(&old, 0)).unwrap();
    let old_id = crate::kept::attachment_id(&old, 0);
    e.backend.ops.borrow_mut().clear();

    // 600 more would pass the cap: sent, not kept, nothing evicted.
    let out = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(png_file(600, 2)),
            None,
            None,
            |_| {},
            || false,
            &mut |_| {},
        ))
        .unwrap();
    assert_eq!(out.message.status, MessageStatus::Sent);
    assert_eq!(out.message.not_kept, Some(NotKept::Full));
    let store = client.store().unwrap();
    let stored = pool
        .run_until(crate::receive::get_message(&store, &me, &out.message.id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.not_kept, Some(NotKept::Full));
    let new_id = crate::kept::attachment_id(&out.message.id, 0);
    assert!(
        pool.run_until(crate::kept::get_index(&store, &new_id))
            .unwrap()
            .is_none()
    );
    assert!(
        pool.run_until(crate::kept::get_index(&store, &old_id))
            .unwrap()
            .is_some()
    );
    let old_chunk = kept_key(&client, "kept", &crate::kept::chunk_key(&old_id, 0));
    let new_chunk = kept_key(&client, "kept", &crate::kept::chunk_key(&new_id, 0));
    assert!(raw_has(&e, &old_chunk), "the kept copy stays");
    assert!(!raw_has(&e, &new_chunk));
    assert!(
        !e.backend
            .ops
            .borrow()
            .iter()
            .any(|o| o.0 == "delete" && o.1 == old_chunk),
        "nothing evicted"
    );
    // The old copy still reads back.
    pool.run_until(client.open_attachment(&old, 0)).unwrap();

    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert_eq!(msgs[0]["notKept"], "full");
    assert_eq!(msgs[0]["attachments"][0]["kept"], false);
    assert!(events.borrow().iter().any(|e| e["type"] == "messageUpdated"
        && e["message"]["id"] == out.message.id.as_str()
        && e["message"]["notKept"] == "full"));
}

#[test]
fn cancelled_send_stores_failed_and_keeps_nothing() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let err = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(png_file(500, 3)),
            None,
            None,
            |_| {},
            || true,
            &mut |_| {},
        ))
        .unwrap_err();
    assert_eq!(send_error_code(&err), Some("cancelled"));
    assert!(e.world.uploaded.borrow().is_empty(), "no byte uploaded");
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert_eq!(msgs.as_array().unwrap().len(), 1);
    assert_eq!(msgs[0]["status"], "failed");
    assert_eq!(msgs[0]["attachments"][0]["kept"], false);
    let store = client.store().unwrap();
    assert!(
        pool.run_until(store.list_with(crate::kept::NS_KEPT_INDEX, |_| Ok(())))
            .unwrap()
            .is_empty()
    );
    // Committed before the error was returned.
    let id = msgs[0]["id"].as_str().unwrap();
    assert!(e.backend.flushes.get() > 0);
    assert!(
        pool.run_until(crate::receive::get_message(&store, &me, id))
            .unwrap()
            .is_some()
    );
}

#[test]
fn failed_send_emits_its_record_and_notes_a_failed_commit() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let before = events.borrow().len();
    pool.run_until(client.send_attachment(
        &me,
        outgoing(png_file(300, 4)),
        None,
        None,
        |_| {},
        || true,
        &mut |_| {},
    ))
    .unwrap_err();
    let ev: Vec<Value> = events.borrow()[before..].to_vec();
    assert!(
        ev.iter()
            .any(|e| e["type"] == "messageAdded" && e["message"]["status"] == "failed"),
        "{ev:?}"
    );

    // The commit fails: the "Not sent" record is not durable, so nothing
    // is uploaded (C1); the error says so, no event claims a stored record.
    e.backend.fail_flush.set(true);
    let before = events.borrow().len();
    let err = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(png_file(300, 5)),
            None,
            None,
            |_| {},
            || false,
            &mut |_| {},
        ))
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("the failed message could not be saved"),
        "{err}"
    );
    assert_eq!(
        attachment_send_error_text(&err),
        "send failed; the failed message could not be saved"
    );
    assert_eq!(events.borrow().len(), before);
    assert!(e.world.upload_log.borrow().is_empty(), "uploaded");
    assert!(e.world.uploaded.borrow().is_empty(), "uploaded");
    e.backend.fail_flush.set(false);
}

#[test]
fn group_retry_without_own_copy_is_marked_not_kept() {
    let (mut pool, e) = env();
    let (client, _phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    // A group attachment message nobody got at first, now delivered by a
    // retry of its stored pointer (no bytes at hand).
    let (_, refs) = pool.run_until(store_with_attachments(&e, &client, 9, &[&sample(200, 6)]));
    let conv = "g:0011".to_owned();
    let store = client.store().unwrap();
    let mut m = Message {
        id: "me.42".into(),
        conv_id: conv.clone(),
        sender: "me".into(),
        ts: 42,
        body: String::new(),
        outgoing: true,
        status: MessageStatus::Sent,
        received_ts: 42,
        attachments: refs,
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    };
    pool.run_until(async {
        store.put("msgidx", &m.id, &conv).await.unwrap();
        crate::receive::put_message(&store, &m).await.unwrap();
    });
    let sent = crate::send::attachment::AttachmentSend {
        outcome: crate::send::SendOutcome {
            message: m.clone(),
            sync_ok: true,
            events: vec![],
            persist_error: None,
        },
        uploaded: false,
        stored: true,
    };
    let out = pool.run_until(client.finish_attachment_send_for_test(sent, outgoing(vec![1, 2, 3])));
    assert_eq!(out.message.not_kept, Some(NotKept::NoCopy));
    let stored = pool
        .run_until(crate::receive::get_message(&store, &conv, &m.id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.not_kept, Some(NotKept::NoCopy));
    // The given bytes were not kept.
    let aid = crate::kept::attachment_id(&m.id, 0);
    assert!(
        pool.run_until(crate::kept::get_index(&store, &aid))
            .unwrap()
            .is_none()
    );
    assert!(
        events
            .borrow()
            .iter()
            .any(|e| e["type"] == "messageUpdated" && e["message"]["notKept"] == "noCopy")
    );

    // Already kept at the first send: left alone.
    m.id = "me.43".into();
    m.ts = 43;
    pool.run_until(async {
        store.put("msgidx", &m.id, &conv).await.unwrap();
        crate::receive::put_message(&store, &m).await.unwrap();
        let rec = crate::kept::KeptRecord::V1 {
            size: 200,
            chunks: 2,
            sha256: [0; 32],
            content_type: "x".into(),
        }
        .encode()
        .unwrap();
        store
            .put_encoded(
                crate::kept::NS_KEPT_INDEX,
                &crate::kept::attachment_id(&m.id, 0),
                &rec,
            )
            .await
            .unwrap();
    });
    let sent = crate::send::attachment::AttachmentSend {
        outcome: crate::send::SendOutcome {
            message: m.clone(),
            sync_ok: true,
            events: vec![],
            persist_error: None,
        },
        uploaded: false,
        stored: true,
    };
    let out = pool.run_until(client.finish_attachment_send_for_test(sent, outgoing(vec![1])));
    assert_eq!(out.message.not_kept, None);
}

// ---- The JS API of attachment sends (wasm `sendAttachment`) ----

#[test]
fn send_attachment_json_has_the_send_text_shape_and_reports_progress() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let progress = RefCell::new(vec![]);
    let json = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(950, 8)),
            Some("cap"),
            None,
            &[],
            &[],
            None,
            None,
            |sent, total| progress.borrow_mut().push((sent, total)),
            &mut |_| {},
        ))
        .unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["message", "notDelivered", "persistError", "syncOk"]);
    assert_eq!(v["notDelivered"], Value::Null);
    assert_eq!(v["persistError"], Value::Null);
    assert_eq!(v["message"]["body"], "cap");
    assert_eq!(v["message"]["status"], "sent");
    assert_eq!(v["message"]["attachments"][0]["contentType"], "image/png");
    // The result carries the message as stored last (its own copy kept).
    assert_eq!(v["message"]["attachments"][0]["kept"], true);
    assert!(v["message"].get("notKept").is_none());
    let total = crate::attachment::encrypted_len(950);
    let p = progress.borrow();
    assert!(!p.is_empty());
    assert!(p.iter().all(|&(s, t)| t == total && s <= total), "{p:?}");
    assert_eq!(p.last().copied(), Some((total, total)));
    assert_eq!(e.world.uploaded.borrow().len() as u64, total);
    // Nothing secret in the result: no key, digest or CDN key.
    for k in ["key", "digest", "cdnKey", "cdn_key", "integrity", "pic.png"] {
        assert!(!json.contains(k), "{k} crossed");
    }
}

#[test]
fn one_attachment_upload_per_conversation() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    // An upload runs for this conversation (its slot is taken; spelled
    // differently, the same conversation).
    let slot = client
        .take_upload_slot_for_test(&me.to_uppercase())
        .unwrap();
    let err = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(300, 9)),
            None,
            None,
            &[],
            &[],
            None,
            None,
            |_, _| {},
            &mut |_| {},
        ))
        .unwrap_err();
    assert!(
        matches!(&err, CoreError::Protocol(m) if m == "upload in progress"),
        "{err:?}"
    );
    assert_eq!(attachment_send_error_text(&err), "upload in progress");
    assert!(e.world.uploaded.borrow().is_empty(), "nothing uploaded");
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert!(msgs.as_array().unwrap().is_empty(), "nothing stored");
    // Another conversation is not affected.
    assert!(client.take_upload_slot_for_test("g:0011").is_some());
    drop(slot);
    pool.run_until(client.send_attachment_json(
        &me,
        outgoing(png_file(300, 9)),
        None,
        None,
        &[],
        &[],
        None,
        None,
        |_, _| {},
        &mut |_| {},
    ))
    .unwrap();
}

#[test]
fn cancel_attachment_send_cancels_that_conversations_upload() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    // A cancel with nothing running, or for another conversation, changes
    // nothing (no flag is left behind for a later send).
    client.cancel_attachment_send(&me);
    client.cancel_attachment_send("not a conversation");
    let other = "11111111-2222-4333-8444-555555555555";
    let err = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(500, 10)),
            None,
            None,
            &[],
            &[],
            None,
            None,
            |_, _| client.cancel_attachment_send(other),
            &mut |_| {},
        ))
        .map(drop);
    assert!(err.is_ok(), "{err:?}");
    // Cancelled while its upload runs: nothing sent, stored `Failed`.
    let err = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(500, 11)),
            None,
            None,
            &[],
            &[],
            None,
            None,
            |_, _| client.cancel_attachment_send(&me.to_uppercase()),
            &mut |_| {},
        ))
        .unwrap_err();
    assert_eq!(send_error_code(&err), Some("cancelled"));
    assert_eq!(attachment_send_error_text(&err), "cancelled");
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    let last = msgs.as_array().unwrap().last().unwrap().clone();
    assert_eq!(last["status"], "failed");
    assert_eq!(last["attachments"][0]["kept"], false);
    // The slot is free again and the next send is not cancelled.
    pool.run_until(client.send_attachment_json(
        &me,
        outgoing(png_file(500, 12)),
        None,
        None,
        &[],
        &[],
        None,
        None,
        |_, _| {},
        &mut |_| {},
    ))
    .unwrap();
}

#[test]
fn attachment_send_errors_are_fixed_strings() {
    let p = |s: &str| CoreError::Protocol(s.into());
    let n = |s: &str| CoreError::Network(s.into());
    for (e, want) in [
        (p("not a member"), "not-member"),
        (p("admins only"), "admins-only"),
        (p("pending"), "pending"),
        (p("group ended"), "ended"),
        (n(crate::upload::ERR_TOO_LARGE), "too-large"),
        (n(crate::upload::ERR_CANCELLED), "cancelled"),
        (p("upload in progress"), "upload in progress"),
        (p("retry in progress"), "retry in progress"),
        (p("nothing to retry"), "nothing to retry"),
        (p("bad conversation id"), "bad conversation id"),
        (p("message body too long"), "message body too long"),
        (p("empty attachment"), "empty attachment"),
        // Anything else: one fixed text, never the error's own.
        (p("https://cdn2.signal.org/secret?x=1"), "send failed"),
        (CoreError::Storage("pic.png".into()), "send failed"),
        (CoreError::Decode("pic.png".into()), "send failed"),
        (CoreError::BadPassphrase, "send failed"),
        (p("not a member!"), "send failed"),
    ] {
        let got = attachment_send_error_text(&e);
        assert_eq!(got, want, "{e:?}");
        assert!(ATTACHMENT_SEND_ERRORS.contains(&got.as_str()), "{got}");
    }
    // A failed status record is noted with fixed text only.
    let noted = crate::send::with_note(
        n(crate::upload::ERR_CANCELLED),
        "the failed message could not be saved",
    );
    assert_eq!(
        attachment_send_error_text(&noted),
        "cancelled; the failed message could not be saved"
    );
    let noted = crate::send::with_note(p("https://x"), "the failed message could not be saved");
    assert_eq!(
        attachment_send_error_text(&noted),
        "send failed; the failed message could not be saved"
    );
}

#[test]
fn attachment_send_network_failures_are_network() {
    let n = |s: &str| CoreError::Network(s.into());
    // Upload, CDN and transport failures: one code, never their text.
    for e in [
        n("upload: rate limited"),
        n("upload: upload failed"),
        n("upload: upload form refused"),
        n("upload: malformed CDN answer"),
        n("tls: host cdn3.signal.org"),
        n("chat socket closed"),
    ] {
        assert_eq!(attachment_send_error_text(&e), "network", "{e:?}");
    }
    let noted = crate::send::with_note(n("upload: upload failed"), NOTE_NOT_SAVED);
    assert_eq!(
        attachment_send_error_text(&noted),
        "network; the failed message could not be saved"
    );
}

#[test]
fn attachment_send_on_a_locked_client_is_locked() {
    for e in [
        locked(),
        not_linked(),
        crate::receive::wiped_err(),
        CoreError::AuthFailed(401),
    ] {
        assert_eq!(attachment_send_error_text(&e), "locked", "{e:?}");
    }
    // From a real locked client.
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    pool.run_until(client.lock());
    let err = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(100, 1)),
            None,
            None,
            &[],
            &[],
            None,
            None,
            |_, _| {},
            &mut |_| {},
        ))
        .unwrap_err();
    assert_eq!(attachment_send_error_text(&err), "locked");
}

#[test]
fn attachment_send_identity_change_is_its_code() {
    let e = CoreError::Protocol("identity changed".into());
    assert_eq!(attachment_send_error_text(&e), "identity changed");
    let e = CoreError::Protocol("identity changed!".into());
    assert_eq!(attachment_send_error_text(&e), "send failed");
}

#[test]
fn a_later_kept_copy_clears_not_kept() {
    let (mut pool, e) = env();
    let (client, _phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    // An outgoing attachment message whose own copy was not kept.
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 7, &[&sample(400, 3)]));
    let store = client.store().unwrap();
    let mut m = pool
        .run_until(crate::receive::find_message(&store, &id))
        .unwrap()
        .unwrap();
    m.outgoing = true;
    m.status = MessageStatus::Sent;
    m.not_kept = Some(NotKept::Full);
    pool.run_until(async {
        crate::receive::put_message(&store, &m).await.unwrap();
        store.flush().await.unwrap();
    });
    let before = events.borrow().len();
    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    let stored = pool
        .run_until(crate::receive::get_message(&store, &m.conv_id, &id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.not_kept, None);
    let ev: Vec<Value> = events.borrow()[before..].to_vec();
    let updates: Vec<&Value> = ev
        .iter()
        .filter(|e| e["type"] == "messageUpdated" && e["message"]["id"] == id.as_str())
        .collect();
    assert!(!updates.is_empty(), "{ev:?}");
    let last = updates.last().unwrap();
    assert!(last["message"].get("notKept").is_none(), "{last}");
    assert_eq!(last["message"]["attachments"][0]["kept"], true);
    // Durable: committed.
    let msgs: Value = serde_json::from_str(
        &pool
            .run_until(client.messages(&m.conv_id, u64::MAX, 10))
            .unwrap(),
    )
    .unwrap();
    assert!(msgs[0].get("notKept").is_none());

    // Already kept, and a message never flagged: nothing more is written.
    let flushes = e.backend.flushes.get();
    pool.run_until(client.keep_attachment(&id, 0)).unwrap();
    assert_eq!(e.backend.flushes.get(), flushes);
}

// ---- Lock during an attachment upload (spec C1) ----

/// Chat sends of messages (to anybody, sync transcripts included).
fn message_puts(w: &World) -> usize {
    w.requests
        .borrow()
        .iter()
        .filter(|r| r.0 == "PUT" && r.1.starts_with("/v1/messages/"))
        .count()
}

/// Drive `fut` until `flag` is set (by its progress callback), leaving it
/// pending.
fn run_until_flag<F: std::future::Future + Unpin>(
    pool: &mut LocalPool,
    fut: &mut F,
    flag: &Cell<bool>,
) {
    pool.run_until(futures::future::poll_fn(|cx| {
        if std::pin::Pin::new(&mut *fut).poll(cx).is_ready() {
            panic!("finished before the flag was set");
        }
        if flag.get() {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    }));
}

#[test]
fn lock_mid_upload_aborts_and_leaves_not_sent() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let puts_before = message_puts(&e.world);
    let progressed = Cell::new(false);
    // The placeholder was committed before the first byte went out: the
    // last store operation then was a commit.
    let committed_first = Cell::new(None);
    let fut = client.send_attachment_json(
        &me,
        outgoing(png_file(700, 21)),
        Some("pending"),
        None,
        &[],
        &[],
        None,
        None,
        |_, _| {
            if !progressed.get() {
                let ops = e.backend.ops.borrow();
                committed_first.set(Some(ops.last().is_some_and(|o| o.0 == "flush")));
            }
            progressed.set(true);
        },
        Box::leak(Box::new(|_: &str| {})),
    );
    let mut fut = Box::pin(fut);
    run_until_flag(&mut pool, &mut fut, &progressed);
    assert_eq!(
        committed_first.get(),
        Some(true),
        "placeholder committed before the upload"
    );
    // ... and it is the message, "Not sent", while the upload runs.
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert_eq!(msgs.as_array().unwrap().len(), 1, "{msgs:?}");
    assert_eq!(msgs[0]["status"], "failed");

    let ops_at_lock = e.backend.ops.borrow().len();
    // (The request in flight was written before the lock; the server may
    // log it later.) No new connection after the lock.
    let opens_at_lock = e.world.opens.borrow().len();
    pool.run_until(client.lock());
    let err = pool.run_until(fut).unwrap_err();
    assert_eq!(send_error_code(&err), Some("cancelled"), "{err:?}");
    // Nothing sent and nothing more uploaded or written after the lock.
    assert_eq!(message_puts(&e.world), puts_before, "a message went out");
    assert!(
        !e.world.opens.borrow()[opens_at_lock..]
            .iter()
            .any(|(h, _)| h.starts_with("cdn")),
        "a CDN connection after the lock"
    );
    assert!(
        !e.backend.ops.borrow()[ops_at_lock..]
            .iter()
            .any(|o| o.0 == "put" || o.0 == "delete"),
        "written after the lock"
    );

    // Re-opened: the message is there, "Not sent", with a placeholder.
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    again.set_test_roots(e.roots());
    let msgs: Value =
        serde_json::from_str(&pool.run_until(again.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    let msgs = msgs.as_array().unwrap();
    assert_eq!(msgs.len(), 1, "{msgs:?}");
    assert_eq!(msgs[0]["status"], "failed");
    assert_eq!(msgs[0]["body"], "pending");
    assert_eq!(msgs[0]["attachments"][0]["contentType"], "image/png");
    assert_eq!(msgs[0]["attachments"][0]["kept"], false);
    let store = again.store().unwrap();
    let id = msgs[0]["id"].as_str().unwrap().to_owned();
    let m = pool
        .run_until(crate::receive::get_message(&store, &me, &id))
        .unwrap()
        .unwrap();
    assert!(m.attachments[0].is_unavailable());
    assert_eq!(m.attachments[0].key, [0; 64]);

    // It can be sent again from the same file (same id and timestamp).
    let (push_tx, push_rx) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(push_rx);
    let (sink, _) = events_sink();
    let _done = spawn_run(&pool, again.connect(sink).unwrap());
    pool.run_until_stalled();
    let json = pool
        .run_until(again.send_attachment_json(
            &me,
            outgoing(png_file(700, 21)),
            Some("pending"),
            None,
            &[],
            &[],
            None,
            Some(&id),
            |_, _| {},
            &mut |_| {},
        ))
        .unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["message"]["id"], id.as_str());
    assert_eq!(v["message"]["status"], "sent");
    let msgs: Value =
        serde_json::from_str(&pool.run_until(again.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert_eq!(msgs.as_array().unwrap().len(), 1);
    drop(push_tx);
}

#[test]
fn a_session_ended_during_the_upload_sends_nothing() {
    // Through `send_attachment` (no upload slot): the session check after
    // the upload stops the send all the same.
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let puts_before = message_puts(&e.world);
    let progressed = Cell::new(false);
    let fut = client.send_attachment(
        &me,
        outgoing(png_file(700, 22)),
        None,
        None,
        |_| progressed.set(true),
        || false,
        Box::leak(Box::new(|_: &str| {})),
    );
    let mut fut = Box::pin(fut);
    run_until_flag(&mut pool, &mut fut, &progressed);
    pool.run_until(client.lock());
    let err = pool.run_until(fut).unwrap_err();
    assert_eq!(send_error_code(&err), Some("cancelled"), "{err:?}");
    assert_eq!(message_puts(&e.world), puts_before);
}

#[test]
fn a_sent_attachment_replaces_its_placeholder() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let before = events.borrow().len();
    let out = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(png_file(400, 23)),
            None,
            None,
            |_| {},
            || false,
            &mut |_| {},
        ))
        .unwrap();
    assert_eq!(out.message.status, MessageStatus::Sent);
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    let msgs = msgs.as_array().unwrap();
    assert_eq!(msgs.len(), 1, "one message, not two");
    assert_eq!(msgs[0]["id"], out.message.id.as_str());
    assert_eq!(msgs[0]["status"], "sent");
    // The UI hears of it once, as sent: never as a failed placeholder.
    let ev: Vec<Value> = events.borrow()[before..].to_vec();
    let added: Vec<&Value> = ev.iter().filter(|e| e["type"] == "messageAdded").collect();
    assert_eq!(added.len(), 1, "{ev:?}");
    assert_eq!(added[0]["message"]["status"], "sent");
    assert!(
        !ev.iter().any(|e| e["message"]["status"] == "failed"),
        "{ev:?}"
    );
    assert!(ev.iter().any(|e| e["type"] == "conversationUpdated"));
}

#[test]
fn lock_cancels_every_running_upload() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let a = client.take_upload_slot_for_test(&me).unwrap();
    let b = client.take_upload_slot_for_test("g:0011").unwrap();
    assert!(!a.cancelled.get() && !b.cancelled.get());
    pool.run_until(client.lock());
    assert!(a.cancelled.get() && b.cancelled.get());
}

#[test]
fn the_upload_slot_is_free_while_the_own_copy_is_kept() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let p1 = Cell::new(false);
    let mut first = Box::pin(client.send_attachment_json(
        &me,
        outgoing(png_file(950, 31)),
        None,
        None,
        &[],
        &[],
        None,
        None,
        |_, _| p1.set(true),
        Box::leak(Box::new(|_: &str| {})),
    ));
    run_until_flag(&mut pool, &mut first, &p1);
    // The pending record names the message: hold its first kept chunk.
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    let id = msgs[0]["id"].as_str().unwrap().to_owned();
    let aid = crate::kept::attachment_id(&id, 0);
    // A kept chunk's write is a buffered put under the persist lock, so
    // hold the keep at its second read of the index entry (no lock held).
    let held = kept_key(&client, "kept-index", &aid);
    *e.backend.gate.watch.borrow_mut() = Some((held, 1));
    run_until_flag(&mut pool, &mut first, &e.backend.gate.held);

    // Sent, keeping its own copy: a second send to the conversation is
    // not refused with "upload in progress".
    let p2 = Cell::new(false);
    let mut second = Box::pin(client.send_attachment_json(
        &me,
        outgoing(png_file(300, 32)),
        None,
        None,
        &[],
        &[],
        None,
        None,
        |_, _| p2.set(true),
        Box::leak(Box::new(|_: &str| {})),
    ));
    let early = pool.run_until(futures::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(r) = second.as_mut().poll(cx) {
            return std::task::Poll::Ready(Some(r));
        }
        if p2.get() {
            std::task::Poll::Ready(None)
        } else {
            std::task::Poll::Pending
        }
    }));
    if let Some(r) = early {
        panic!("the second send ended before uploading: {r:?}");
    }
    e.backend.gate.release();
    let (a, b) = pool.run_until(futures::future::join(first, second));
    let a: Value = serde_json::from_str(&a.unwrap()).unwrap();
    let b: Value = serde_json::from_str(&b.unwrap()).unwrap();
    assert_eq!(a["message"]["attachments"][0]["kept"], true);
    assert_eq!(b["message"]["status"], "sent");
}

// ---- The pending record cannot be replaced after delivery ----

/// Start a send of a PNG to our own account, pause it mid-upload and
/// return it with the pending message's id.
#[allow(clippy::type_complexity)]
fn paused_send<'a>(
    pool: &mut LocalPool,
    client: &'a C,
    me: &'a str,
    progressed: &'a Cell<bool>,
) -> (
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, CoreError>> + 'a>>,
    String,
) {
    let mut fut: std::pin::Pin<Box<dyn std::future::Future<Output = _>>> =
        Box::pin(client.send_attachment_json(
            me,
            outgoing(png_file(600, 41)),
            None,
            None,
            &[],
            &[],
            None,
            None,
            |_, _| progressed.set(true),
            Box::leak(Box::new(|_: &str| {})),
        ));
    run_until_flag(pool, &mut fut, progressed);
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(me, u64::MAX, 10)).unwrap()).unwrap();
    let id = msgs[0]["id"].as_str().unwrap().to_owned();
    (fut, id)
}

/// A pending record deleted by hand mid-upload (no disappearing timer is
/// set, so nothing expired) is still sent, without a record. (A record the
/// expiry sweep removed is never sent:
/// `a_pending_record_swept_for_its_expiry_shows_nothing`.)
#[test]
fn a_pending_record_deleted_by_hand_during_the_upload_is_sent_without_a_record() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let before = events.borrow().len();
    let progressed = Cell::new(false);
    let (fut, id) = paused_send(&mut pool, &client, &me, &progressed);
    let store = client.store().unwrap();
    pool.run_until(async {
        store
            .delete(&crate::receive::msg_ns(&me), &id)
            .await
            .unwrap();
        store.delete(crate::receive::NS_MSGIDX, &id).await.unwrap();
        store.flush().await.unwrap();
    });
    let json = pool.run_until(fut).unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    // Delivered: no error, and no message for the UI to show again.
    assert_eq!(v["persistError"], Value::Null, "{v}");
    assert_eq!(v["message"], Value::Null, "{v}");
    let ev: Vec<Value> = events.borrow()[before..].to_vec();
    assert!(
        !ev.iter().any(|e| e["message"]["id"] == id.as_str()),
        "{ev:?}"
    );
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert!(msgs.as_array().unwrap().is_empty(), "{msgs:?}");
    // No own copy of a message that is gone.
    assert!(
        pool.run_until(store.list_with(crate::kept::NS_KEPT_INDEX, |_| Ok(())))
            .unwrap()
            .is_empty()
    );
}

/// Residual: a send whose pending record's disappearing timer ran out
/// during the upload, and that the sweep removed, is not sent; and its
/// held pending view (the caption, "Not sent") never reaches the screen:
/// nothing could ever clear it. 1:1 (Note to Self) and group.
#[test]
fn a_pending_record_swept_for_its_expiry_shows_nothing() {
    for group in [false, true] {
        let (mut pool, e) = env();
        let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
        let me = phone.aci.service_id_string();
        server_time(&client, &e, e.clock.now_ms());
        let store = client.store().unwrap();
        let conv = if group {
            let gid = super::tests::compose::put_group_with(
                &mut pool,
                &client,
                [0x5a; 32],
                phone.aci,
                &[random_aci()],
                &[Some("M")],
            );
            pool.run_until(async {
                let mut g = crate::receive::get_group(&store, &gid)
                    .await
                    .unwrap()
                    .unwrap();
                g.state.as_mut().unwrap().timer_secs = Some(1);
                crate::receive::put_group(&store, &g).await.unwrap();
                store.flush().await.unwrap();
            });
            gid
        } else {
            pool.run_until(async {
                put_conversation_for(&store, &me).await;
                store.flush().await.unwrap();
            });
            me.clone()
        };
        let before = events.borrow().len();
        let progressed = Cell::new(false);
        let mut fut: std::pin::Pin<Box<dyn std::future::Future<Output = _>>> =
            Box::pin(client.send_attachment_json(
                &conv,
                outgoing(png_file(600, 47)),
                Some("the caption"),
                None,
                &[],
                &[],
                None,
                None,
                |_, _| progressed.set(true),
                Box::leak(Box::new(|_: &str| {})),
            ));
        run_until_flag(&mut pool, &mut fut, &progressed);
        let msgs: Value = serde_json::from_str(
            &pool
                .run_until(client.messages(&conv, u64::MAX, 10))
                .unwrap(),
        )
        .unwrap();
        let id = msgs[0]["id"].as_str().unwrap().to_owned();
        let pending = pool
            .run_until(crate::receive::get_message(&store, &conv, &id))
            .unwrap()
            .unwrap();
        assert!(
            pending.expires_at.is_some(),
            "group {group}: its timer runs"
        );
        // Its timer runs out; the sweep removes it.
        e.clock.advance(5_000);
        pool.run_until(async {
            store
                .delete(&crate::receive::msg_ns(&conv), &id)
                .await
                .unwrap();
            store.delete(crate::receive::NS_MSGIDX, &id).await.unwrap();
            store.flush().await.unwrap();
        });
        let r = pool.run_until(fut);
        assert!(r.is_err(), "group {group}: {r:?}");
        assert!(
            e.world
                .requests_to("PUT", &format!("/v1/messages/{me}"))
                .is_empty(),
            "group {group}: nothing sent"
        );
        let ev: Vec<Value> = events.borrow()[before..].to_vec();
        assert!(
            !ev.iter().any(|e| e["message"]["id"] == id.as_str()),
            "group {group}: {ev:?}"
        );
    }
}

#[test]
fn a_replace_that_fails_after_delivery_reports_not_saved_only() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let before = events.borrow().len();
    let progressed = Cell::new(false);
    let (fut, id) = paused_send(&mut pool, &client, &me, &progressed);
    // The write of the sent record fails.
    *e.backend.fail_put.borrow_mut() = Some(kept_key(&client, &crate::receive::msg_ns(&me), &id));
    let json = pool.run_until(fut).unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["message"]["status"], "sent", "{v}");
    assert_eq!(
        v["persistError"], "the sent message could not be saved",
        "{v}"
    );
    // The UI never hears of the held "Not sent" placeholder.
    let ev: Vec<Value> = events.borrow()[before..].to_vec();
    assert!(
        !ev.iter().any(|e| e["message"]["status"] == "failed"),
        "{ev:?}"
    );
    // Documented: the vault keeps the Failed record of a delivered message.
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert_eq!(msgs[0]["status"], "failed");
}

// ---- The message id at start, and removing a failed message ----

#[test]
fn started_reports_the_placeholder_before_upload() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let flushes = e.backend.flushes.get();
    let seen: RefCell<Vec<(String, bool, bool)>> = RefCell::default();
    // Cancelled once started: the record stays "Not sent" with that id.
    let err = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(png_file(700, 51)),
            Some("first"),
            None,
            |_| {},
            || !seen.borrow().is_empty(),
            &mut |id| {
                let nothing_uploaded =
                    e.world.uploaded.borrow().is_empty() && e.world.upload_log.borrow().is_empty();
                let committed = e.backend.flushes.get() > flushes;
                seen.borrow_mut()
                    .push((id.to_owned(), nothing_uploaded, committed));
            },
        ))
        .unwrap_err();
    assert_eq!(send_error_code(&err), Some("cancelled"));
    let seen = seen.into_inner();
    assert_eq!(seen.len(), 1, "called once");
    let (id, nothing_uploaded, committed) = &seen[0];
    assert!(*nothing_uploaded, "the CDN saw a byte before");
    assert!(*committed, "called before the placeholder was committed");
    let store = client.store().unwrap();
    let m = pool
        .run_until(crate::receive::get_message(&store, &me, id))
        .unwrap()
        .expect("the stored record has that id");
    assert_eq!(m.status, MessageStatus::Failed);
    assert_eq!(m.body, "first");

    // A send that goes through reports it once too: the id of the
    // message it delivers.
    let ids = RefCell::new(vec![]);
    let json = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(700, 52)),
            None,
            None,
            &[],
            &[],
            None,
            None,
            |_, _| {},
            &mut |id| ids.borrow_mut().push(id.to_owned()),
        ))
        .unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(*ids.borrow(), [v["message"]["id"].as_str().unwrap()]);
}

#[test]
fn started_not_called_when_refused() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let calls = Cell::new(0);
    let mut started = |_: &str| calls.set(calls.get() + 1);
    // Too large: one byte over the largest sendable file.
    let over = crate::attachment::MAX_SEND_PLAINTEXT_BYTES as usize + 1;
    let err = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(png_file(over, 53)),
            None,
            None,
            |_| {},
            || false,
            &mut started,
        ))
        .unwrap_err();
    assert_eq!(send_error_code(&err), Some("too-large"), "{err:?}");
    // Empty.
    let err = pool
        .run_until(client.send_attachment(
            &me,
            outgoing(vec![]),
            None,
            None,
            |_| {},
            || false,
            &mut started,
        ))
        .unwrap_err();
    assert_eq!(attachment_send_error_text(&err), "empty attachment");
    // A bad conversation id, and a retry of an unknown message.
    pool.run_until(client.send_attachment(
        "not a conversation",
        outgoing(png_file(300, 54)),
        None,
        None,
        |_| {},
        || false,
        &mut started,
    ))
    .unwrap_err();
    pool.run_until(client.send_attachment(
        &me,
        outgoing(png_file(300, 55)),
        None,
        Some("me.1"),
        |_| {},
        || false,
        &mut started,
    ))
    .unwrap_err();
    // A second send while an upload of the conversation runs.
    let slot = client.take_upload_slot_for_test(&me).unwrap();
    let err = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(300, 56)),
            None,
            None,
            &[],
            &[],
            None,
            None,
            |_, _| {},
            &mut started,
        ))
        .unwrap_err();
    assert_eq!(attachment_send_error_text(&err), "upload in progress");
    drop(slot);
    assert_eq!(calls.get(), 0);
    assert!(e.world.upload_log.borrow().is_empty());
}

#[test]
fn started_on_retry_is_the_retried_id() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    pool.run_until(client.send_attachment(
        &me,
        outgoing(png_file(500, 57)),
        None,
        None,
        |_| {},
        || true,
        &mut |_| {},
    ))
    .unwrap_err();
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    let failed = msgs[0]["id"].as_str().unwrap().to_owned();
    let ids = RefCell::new(vec![]);
    let uploaded_then = Cell::new(None);
    let json = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(500, 57)),
            None,
            None,
            &[],
            &[],
            None,
            Some(&failed),
            |_, _| {},
            &mut |id| {
                uploaded_then.set(Some(e.world.uploaded.borrow().len()));
                ids.borrow_mut().push(id.to_owned());
            },
        ))
        .unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["message"]["id"], failed.as_str());
    assert_eq!(*ids.borrow(), [failed]);
    assert_eq!(uploaded_then.get(), Some(0), "before the upload");
}

/// A sent message, then a failed one (cancelled), to our own account: their
/// ids and timestamps.
fn sent_then_failed(pool: &mut LocalPool, client: &C, me: &str) -> ((String, u64), (String, u64)) {
    let sent = pool
        .run_until(client.send_attachment(
            me,
            outgoing(png_file(300, 61)),
            None,
            None,
            |_| {},
            || false,
            &mut |_| {},
        ))
        .unwrap();
    pool.run_until(client.send_attachment(
        me,
        outgoing(png_file(300, 62)),
        Some("not sent"),
        None,
        |_| {},
        || true,
        &mut |_| {},
    ))
    .unwrap_err();
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(me, u64::MAX, 10)).unwrap()).unwrap();
    let failed = msgs
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["status"] == "failed")
        .unwrap();
    (
        (sent.message.id.clone(), sent.message.ts),
        (
            failed["id"].as_str().unwrap().to_owned(),
            failed["ts"].as_u64().unwrap(),
        ),
    )
}

fn conversation_of(pool: &mut LocalPool, client: &C, id: &str) -> Value {
    let convs: Value =
        serde_json::from_str(&pool.run_until(client.conversations()).unwrap()).unwrap();
    convs
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()
        .clone()
}

#[test]
fn remove_failed_message_deletes_it() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let ((sent, sent_ts), (failed, failed_ts)) = sent_then_failed(&mut pool, &client, &me);
    assert!(failed_ts > sent_ts);
    assert_eq!(
        conversation_of(&mut pool, &client, &me)["lastTs"],
        failed_ts
    );
    // Things hang off it in the keep queue and the expiry index: they go
    // with it.
    let store = client.store().unwrap();
    let aid = crate::kept::attachment_id(&failed, 0);
    let pending = format!("p.{failed}");
    pool.run_until(async {
        store.put(crate::kept::NS_KEEPQ, &aid, &()).await.unwrap();
        store
            .put(crate::expiry::NS_EXPIRY, &pending, &me)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    let flushes = e.backend.flushes.get();
    let before = events.borrow().len();
    let opens = e.world.opens.borrow().len();
    let requests = e.world.requests.borrow().len();

    pool.run_until(client.remove_failed_message(&me, &failed))
        .unwrap();
    assert!(e.backend.flushes.get() > flushes, "committed");
    assert_eq!(e.world.opens.borrow().len(), opens, "no network");
    assert_eq!(e.world.requests.borrow().len(), requests, "no network");
    assert!(
        pool.run_until(crate::receive::get_message(&store, &me, &failed))
            .unwrap()
            .is_none()
    );
    assert!(
        pool.run_until(store.get::<String>(crate::receive::NS_MSGIDX, &failed))
            .unwrap()
            .is_none()
    );
    assert!(
        pool.run_until(store.get::<()>(crate::kept::NS_KEEPQ, &aid))
            .unwrap()
            .is_none()
    );
    assert!(
        pool.run_until(store.get::<String>(crate::expiry::NS_EXPIRY, &pending))
            .unwrap()
            .is_none()
    );
    let ev: Vec<Value> = events.borrow()[before..].to_vec();
    assert_eq!(ev.len(), 2, "{ev:?}");
    assert_eq!(ev[0]["type"], "messageRemoved");
    assert_eq!(ev[0]["convId"], me.as_str());
    assert_eq!(ev[0]["messageId"], failed.as_str());
    assert_eq!(ev[1]["type"], "conversationUpdated");
    assert_eq!(ev[1]["conversation"]["id"], me.as_str());
    // The conversation no longer shows it: its time is the sent message's.
    assert_eq!(ev[1]["conversation"]["lastTs"], sent_ts);
    assert_eq!(conversation_of(&mut pool, &client, &me)["lastTs"], sent_ts);
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    let ids: Vec<&str> = msgs
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [sent.as_str()]);
    // Gone for good: a second removal finds nothing.
    let err = pool
        .run_until(client.remove_failed_message(&me, &failed))
        .unwrap_err();
    assert!(
        matches!(&err, CoreError::Protocol(m) if m == "not removable"),
        "{err:?}"
    );

    // The removal survives a reopen.
    drop(store);
    pool.run_until(client.lock());
    let again = reopen(&mut pool, &e);
    let msgs: Value =
        serde_json::from_str(&pool.run_until(again.messages(&me, u64::MAX, 10)).unwrap()).unwrap();
    assert_eq!(msgs.as_array().unwrap().len(), 1, "{msgs:?}");
    assert_eq!(msgs[0]["id"], sent.as_str());
    assert_eq!(conversation_of(&mut pool, &again, &me)["lastTs"], sent_ts);
}

#[test]
fn remove_failed_message_committed_despite_title_outage_is_ok() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let (_, (failed, _)) = sent_then_failed(&mut pool, &client, &me);
    fail_name_reads(&mut pool, &e, &client, &me);
    let before = events.borrow().len();
    let flushes = e.backend.flushes.get();

    // Committed: reported as done (the UI must not offer Remove again);
    // only the event that needs the title is skipped.
    pool.run_until(client.remove_failed_message(&me, &failed))
        .unwrap();
    assert!(e.backend.flushes.get() > flushes, "committed");
    let store = client.store().unwrap();
    assert!(
        pool.run_until(crate::receive::get_message(&store, &me, &failed))
            .unwrap()
            .is_none()
    );
    let ev: Vec<Value> = events.borrow()[before..].to_vec();
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0]["type"], "messageRemoved");
    assert_eq!(ev[0]["messageId"], failed.as_str());
    *e.backend.fail_get.borrow_mut() = None;
    pool.run_until(client.lock());
}

#[test]
fn remove_refuses_sent_incoming_and_missing() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let ((sent, _), (failed, _)) = sent_then_failed(&mut pool, &client, &me);
    // An incoming message, even one marked failed.
    let store = client.store().unwrap();
    let peer = random_aci().service_id_string();
    let incoming = format!("{peer}.7");
    pool.run_until(async {
        let m = Message {
            id: incoming.clone(),
            conv_id: me.clone(),
            sender: peer.clone(),
            ts: 7,
            body: String::new(),
            outgoing: false,
            status: MessageStatus::Failed,
            received_ts: 7,
            attachments: vec![],
            expires_in_ms: None,
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        store
            .put(crate::receive::NS_MSGIDX, &incoming, &me)
            .await
            .unwrap();
        crate::receive::put_message(&store, &m).await.unwrap();
        store.flush().await.unwrap();
    });
    let msgs_before = pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap();
    let events_before = events.borrow().len();
    let ops_before = e.backend.ops.borrow().len();
    for (conv, id) in [
        (me.as_str(), sent.as_str()),
        (me.as_str(), incoming.as_str()),
        (me.as_str(), "me.1"),
        // The failed message, but named in another conversation.
        ("g:0011", failed.as_str()),
    ] {
        let err = pool
            .run_until(client.remove_failed_message(conv, id))
            .unwrap_err();
        assert!(
            matches!(&err, CoreError::Protocol(m) if m == "not removable"),
            "{id}: {err:?}"
        );
        // No id in the error.
        assert!(!format!("{err:?}").contains(id));
    }
    assert_eq!(
        pool.run_until(client.messages(&me, u64::MAX, 10)).unwrap(),
        msgs_before
    );
    assert_eq!(events.borrow().len(), events_before, "no event");
    assert!(
        !e.backend.ops.borrow()[ops_before..]
            .iter()
            .any(|o| o.0 == "put" || o.0 == "delete"),
        "written"
    );
}

#[test]
fn remove_refuses_while_uploading() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let (_, (failed, _)) = sent_then_failed(&mut pool, &client, &me);
    let events_before = events.borrow().len();
    // An upload of that conversation runs (spelled differently).
    let slot = client
        .take_upload_slot_for_test(&me.to_uppercase())
        .unwrap();
    let err = pool
        .run_until(client.remove_failed_message(&me, &failed))
        .unwrap_err();
    assert!(
        matches!(&err, CoreError::Protocol(m) if m == "upload in progress"),
        "{err:?}"
    );
    assert_eq!(events.borrow().len(), events_before, "no event");
    let store = client.store().unwrap();
    assert!(
        pool.run_until(crate::receive::get_message(&store, &me, &failed))
            .unwrap()
            .is_some()
    );
    // An upload of another conversation does not stop it; once the upload
    // ends it goes.
    drop(slot);
    let _other = client.take_upload_slot_for_test("g:0011").unwrap();
    pool.run_until(client.remove_failed_message(&me, &failed))
        .unwrap();
    assert!(
        pool.run_until(crate::receive::get_message(&store, &me, &failed))
            .unwrap()
            .is_none()
    );
}

#[test]
fn remove_failed_error_texts_are_fixed() {
    let p = |s: &str| CoreError::Protocol(s.into());
    let cases = [
        (p("not removable"), "not removable"),
        (p("upload in progress"), "upload in progress"),
        (p("not linked"), "locked"),
        (CoreError::Storage("locked".into()), "locked"),
        (
            CoreError::Storage("store wiped (unlinked)".into()),
            "locked",
        ),
        (
            CoreError::Storage("disk: a.1 broke".into()),
            "remove failed",
        ),
        (p("not removable; me.1"), "remove failed"),
        (CoreError::Network("x".into()), "remove failed"),
    ];
    for (e, want) in cases {
        let got = remove_failed_error_text(&e);
        assert_eq!(got, want, "{e:?}");
        assert!(REMOVE_FAILED_ERRORS.contains(&got));
    }
}

// ---- A removal and a group retry of one message never overlap ----

/// A failed group message of ours to `g:0011` that one member did not get
/// (committed): its id.
fn failed_group_message(pool: &mut LocalPool, client: &C, me: &str) -> String {
    let store = client.store().unwrap();
    let conv = "g:0011".to_owned();
    let id = format!("{me}.77");
    let m = Message {
        id: id.clone(),
        conv_id: conv.clone(),
        sender: me.to_owned(),
        ts: 77,
        body: "to the group".into(),
        outgoing: true,
        status: MessageStatus::Failed,
        received_ts: 77,
        attachments: vec![],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![random_aci()],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: None,
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    };
    pool.run_until(async {
        crate::receive::put_conversation(&store, &group_conv(&conv))
            .await
            .unwrap();
        store
            .put(crate::receive::NS_MSGIDX, &id, &conv)
            .await
            .unwrap();
        crate::receive::put_message(&store, &m).await.unwrap();
        store.flush().await.unwrap();
    });
    id
}

#[test]
fn remove_refuses_while_a_group_retry_runs() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let id = failed_group_message(&mut pool, &client, &me);
    let store = client.store().unwrap();
    let before = pool
        .run_until(crate::receive::get_message(&store, "g:0011", &id))
        .unwrap()
        .unwrap();
    // The retry is held at its first read of the message.
    let key = store.physical_key_for_test(&crate::receive::msg_ns("g:0011"), &id);
    *e.backend.gate.watch.borrow_mut() = Some((key, 0));
    let mut retry = Box::pin(client.retry_group_send("g:0011", &id));
    run_until_flag(&mut pool, &mut retry, &e.backend.gate.held);

    let events_before = events.borrow().len();
    let ops_before = e.backend.ops.borrow().len();
    let err = pool
        .run_until(client.remove_failed_message("g:0011", &id))
        .unwrap_err();
    assert!(
        matches!(&err, CoreError::Protocol(m) if m == "upload in progress"),
        "{err:?}"
    );
    assert_eq!(remove_failed_error_text(&err), "upload in progress");
    assert_eq!(events.borrow().len(), events_before, "no event");
    assert!(
        !e.backend.ops.borrow()[ops_before..]
            .iter()
            .any(|o| o.0 == "put" || o.0 == "delete"),
        "written"
    );
    e.backend.gate.release();
    // (The retry ends as it may: this client has no group server.)
    let _ = pool.run_until(retry);
    let after = pool
        .run_until(crate::receive::get_message(&store, "g:0011", &id))
        .unwrap()
        .expect("the record stays");
    assert_eq!(after.id, before.id);
    assert_eq!(after.body, before.body);
    // Once the retry ended the removal goes through.
    pool.run_until(client.remove_failed_message("g:0011", &id))
        .unwrap();
}

#[test]
fn a_group_retry_is_refused_while_a_removal_runs() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let id = failed_group_message(&mut pool, &client, &me);
    // The removal waits for the keep lock (a keep runs).
    let keeping = client.inner.keep_lock.try_lock().unwrap();
    let mut removal = Box::pin(client.remove_failed_message("g:0011", &id));
    assert!(
        pool.run_until(futures::future::poll_fn(|cx| std::task::Poll::Ready(
            removal.as_mut().poll(cx).is_pending()
        ))),
        "the removal waits"
    );
    let requests = e.world.requests.borrow().len();
    let err = pool
        .run_until(client.retry_group_send("g:0011", &id))
        .unwrap_err();
    assert!(
        matches!(&err, CoreError::Protocol(m) if m == "retry in progress"),
        "{err:?}"
    );
    assert_eq!(e.world.requests.borrow().len(), requests, "no request");
    drop(keeping);
    pool.run_until(removal).unwrap();
    let store = client.store().unwrap();
    assert!(
        pool.run_until(crate::receive::get_message(&store, "g:0011", &id))
            .unwrap()
            .is_none()
    );
    // Gone: a retry now has nothing to retry.
    let err = pool
        .run_until(client.retry_group_send("g:0011", &id))
        .unwrap_err();
    assert!(
        matches!(&err, CoreError::Protocol(m) if m == "nothing to retry"),
        "{err:?}"
    );
}

// ---- Deletes for everyone against keeps and opens in flight ----

/// A delete for everyone of message `id` (from `conv`, which is also its
/// author) lands now, as the receive path does it.
async fn delete_for_everyone(client: &C, id: &str) {
    let (conv, ts) = id.split_once('.').unwrap();
    let ts: u64 = ts.parse().unwrap();
    let s = client.session().unwrap();
    let ev = s
        .receiver
        .delete_for_test(conv, conv, ts, ts + 1_000, CHUNK)
        .await
        .unwrap();
    assert_eq!(ev.len(), 1, "the delete applied");
    client.inner.forget_deleted(&s);
}

fn spawn_delete(pool: &mut futures::executor::LocalPool, client: &C, id: &str) {
    let (c2, id2) = (client.clone(), id.to_owned());
    pool.spawner()
        .spawn_local(async move { delete_for_everyone(&c2, &id2).await })
        .unwrap();
    pool.run_until_stalled();
}

fn all_chunks(client: &C, id: &str, n: u32) -> Vec<Vec<u8>> {
    let aid = crate::kept::attachment_id(id, 0);
    (0..n)
        .map(|k| kept_key(client, "kept", &crate::kept::chunk_key(&aid, k)))
        .collect()
}

fn spawn_keep(
    pool: &mut futures::executor::LocalPool,
    client: &C,
    id: &str,
) -> Rc<RefCell<Option<Result<(), KeepFailure>>>> {
    let result = Rc::new(RefCell::new(None));
    let (c2, id2, r2) = (client.clone(), id.to_owned(), result.clone());
    pool.spawner()
        .spawn_local(async move {
            *r2.borrow_mut() = Some(c2.keep_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    result
}

#[test]
fn delete_during_keep_download_writes_nothing() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&sample(950, 7)]));
    let gate = Rc::new(Gate::default());
    *e.world.cdn_gate.borrow_mut() = Some(gate.clone());
    let result = spawn_keep(&mut pool, &client, &id);
    assert!(result.borrow().is_none(), "the download is held");

    pool.run_until(delete_for_everyone(&client, &id));
    gate.release();
    pool.run_until_stalled();
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap_err(),
        KeepFailure::NotFound
    );
    let aid = crate::kept::attachment_id(&id, 0);
    assert!(all_chunks(&client, &id, 10).iter().all(|k| !raw_has(&e, k)));
    assert!(!raw_has(&e, &kept_key(&client, "kept-index", &aid)));
}

#[test]
fn delete_during_keep_batch_then_resume_leaves_nothing() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&sample(950, 7)]));
    let aid = crate::kept::attachment_id(&id, 0);
    // Held at the commit of the first batch (chunks 0-7 written).
    e.backend.flush_gate.seen.set(0);
    *e.backend.flush_gate.watch.borrow_mut() = Some((FLUSH_KEY.to_vec(), 0));
    let result = spawn_keep(&mut pool, &client, &id);
    assert!(e.backend.flush_gate.held.get());
    let chunks = all_chunks(&client, &id, 10);
    assert_eq!(chunks.iter().filter(|k| raw_has(&e, k)).count(), 8);

    // The delete applies (its commit waits behind the held one).
    spawn_delete(&mut pool, &client, &id);
    e.backend.flush_gate.release();
    pool.run_until_stalled();
    assert!(
        chunks.iter().all(|k| !raw_has(&e, k)),
        "the delete wipes the committed batch"
    );
    assert_eq!(
        result.borrow_mut().take().unwrap().unwrap_err(),
        KeepFailure::NotFound
    );
    assert!(chunks.iter().all(|k| !raw_has(&e, k)));
    assert!(!raw_has(&e, &kept_key(&client, "kept-index", &aid)));
}

#[test]
fn delete_during_keep_batch_then_lock_leaves_nothing() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&sample(950, 7)]));
    let aid = crate::kept::attachment_id(&id, 0);
    e.backend.flush_gate.seen.set(0);
    *e.backend.flush_gate.watch.borrow_mut() = Some((FLUSH_KEY.to_vec(), 0));
    let result = spawn_keep(&mut pool, &client, &id);
    assert!(e.backend.flush_gate.held.get());

    // The delete applies (its commit waits behind the held one), then
    // the keep resumes and the session is locked.
    spawn_delete(&mut pool, &client, &id);
    e.backend.flush_gate.release();
    pool.run_until(client.lock());
    pool.run_until_stalled();
    assert!(result.borrow_mut().take().unwrap().is_err());
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    again.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    assert!(all_chunks(&again, &id, 10).iter().all(|k| !raw_has(&e, k)));
    assert!(!raw_has(&e, &kept_key(&again, "kept-index", &aid)));
}

/// N1: a delete for everyone lands while the keep's last batch commits. The
/// keep resumes; the `not_deleted` check under the persist lock must stop it
/// before it writes the index record, because the keep's own backstop (a
/// last read of the tombstone, then cleanup) may never run: the session is
/// locked right before it. Nothing may survive in the next session: no
/// kept-index record, no chunk.
#[test]
fn delete_during_the_last_keep_batch_then_lock_leaves_nothing() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[&sample(950, 7)]));
    let aid = crate::kept::attachment_id(&id, 0);
    // Ten chunks: the first batch (flush 0) holds eight, the last (flush 1)
    // the other two. Held at the last batch's commit.
    e.backend.flush_gate.seen.set(0);
    *e.backend.flush_gate.watch.borrow_mut() = Some((FLUSH_KEY.to_vec(), 1));
    let result = spawn_keep(&mut pool, &client, &id);
    assert!(e.backend.flush_gate.held.get(), "held at the last batch");
    let chunks = all_chunks(&client, &id, 10);
    assert_eq!(chunks.iter().filter(|k| raw_has(&e, k)).count(), 10);

    // The delete applies (its commit waits behind the held one).
    spawn_delete(&mut pool, &client, &id);
    // The keep's next read of the message's index entry pauses: with the
    // check, that is the check itself; without it, the backstop's.
    let msgidx = client.store().unwrap().physical_key_for_test("msgidx", &id);
    e.backend.gate.seen.set(0);
    *e.backend.gate.watch.borrow_mut() = Some((msgidx, 0));
    e.backend.flush_gate.release();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get(), "the keep is paused at a read");
    pool.run_until(client.lock());
    e.backend.gate.release();
    pool.run_until_stalled();
    assert!(result.borrow_mut().take().unwrap().is_err());
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    again.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    assert!(chunks.iter().all(|k| !raw_has(&e, k)), "no chunk");
    assert!(
        !raw_has(&e, &kept_key(&again, "kept-index", &aid)),
        "no kept-index record"
    );
}

#[test]
fn delete_during_open_download_does_not_fill_the_cache() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (id, _) = pool.run_until(store_with_attachments(&e, &client, 5, &[b"one"]));
    let gate = Rc::new(Gate::default());
    *e.world.cdn_gate.borrow_mut() = Some(gate.clone());
    let pending = Rc::new(RefCell::new(None));
    let (c2, id2, p2) = (client.clone(), id.clone(), pending.clone());
    pool.spawner()
        .spawn_local(async move {
            *p2.borrow_mut() = Some(c2.open_attachment(&id2, 0).await);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(pending.borrow().is_none());

    pool.run_until(delete_for_everyone(&client, &id));
    gate.release();
    pool.run_until_stalled();
    assert_eq!(
        pending.borrow_mut().take().unwrap().unwrap_err(),
        AttachmentFailure::NotFound
    );
    assert_eq!(client.open_cache_bytes(), 0);
}

#[test]
fn delete_paused_between_attachments_cannot_be_undone_by_a_keep() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    client.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    // Attachment 0 is ten chunks (two batches); attachment 1 is tiny.
    let (id, _) = pool.run_until(store_with_attachments(
        &e,
        &client,
        5,
        &[&sample(950, 7), b"x"],
    ));
    // The keep of attachment 0 is held at the commit of its first batch.
    e.backend.flush_gate.seen.set(0);
    *e.backend.flush_gate.watch.borrow_mut() = Some((FLUSH_KEY.to_vec(), 0));
    let result = spawn_keep(&mut pool, &client, &id);
    assert!(e.backend.flush_gate.held.get(), "held at the first commit");

    // The delete wipes attachment 0, then pauses reading the index of
    // attachment 1 (a vault read in production).
    let index1 = kept_key(&client, "kept-index", &crate::kept::attachment_id(&id, 1));
    e.backend.gate.seen.set(0);
    *e.backend.gate.watch.borrow_mut() = Some((index1, 0));
    let done = Rc::new(Cell::new(false));
    let (c2, id2, d2) = (client.clone(), id.clone(), done.clone());
    pool.spawner()
        .spawn_local(async move {
            delete_for_everyone(&c2, &id2).await;
            d2.set(true);
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get(), "the delete is paused");

    // The keep resumes while the delete is paused, and the delete ends
    // before the keep can clean up: the session is locked at once.
    e.backend.flush_gate.release();
    pool.run_until_stalled();
    e.backend.gate.release();
    pool.run_until(async {
        while !done.get() {
            futures::pending!();
        }
    });
    pool.run_until(client.lock());
    pool.run_until_stalled();

    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    again.set_kept_limits(KEPT_CAP_BYTES, CHUNK);
    let aid = crate::kept::attachment_id(&id, 0);
    assert!(all_chunks(&again, &id, 10).iter().all(|k| !raw_has(&e, k)));
    assert!(!raw_has(&e, &kept_key(&again, "kept-index", &aid)));
    assert!(result.borrow_mut().take().unwrap().is_err());
}

/// Finding 3 (final wave): an old vault (groups stored before `groupidx`,
/// no marker) is indexed at unlock, under the normal write path, so a
/// private reply resolves on the first page after unlock, before any
/// connection.
#[test]
fn old_vault_groups_are_indexed_at_unlock_and_private_replies_resolve() {
    use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    let peer = random_aci().service_id_string();
    let master = [5u8; 32];
    let gid = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master))
        .get_group_identifier();
    let gkey: String = gid.iter().map(|b| format!("{b:02x}")).collect();
    let group_conv = crate::receive::group_conversation_id(&master);
    {
        let store = client.store().unwrap();
        pool.run_until(async {
            crate::receive::put_group(
                &store,
                &crate::model::GroupInfo {
                    title: Some("Club".into()),
                    master_key: master,
                    state: None,
                },
            )
            .await
            .unwrap();
            // As an old vault has it: no index entry, no marker.
            store
                .delete(crate::receive::NS_GROUPIDX, &gkey)
                .await
                .unwrap();
            store
                .delete(crate::client::NS, crate::receive::K_GROUPIDX_MARKER)
                .await
                .unwrap();
            // The original (ours, in the group) and the peer's private reply.
            let mut orig = Message {
                id: format!("{me}.{T0}"),
                conv_id: group_conv.clone(),
                sender: me.clone(),
                ts: T0,
                body: "in the group".into(),
                outgoing: true,
                status: crate::model::MessageStatus::Sent,
                received_ts: T0,
                attachments: vec![],
                expires_in_ms: None,
                expires_at: None,
                not_delivered: vec![],
                not_kept: None,
                revisions: vec![],
                edited_at: None,
                index_ts: vec![],
                quote: None,
                ranges: vec![],
                reactions: vec![],
                deleted: false,
                delete_failed: None,
                delivered_some: None,
                call: None,
                edit_failed: None,
            };
            store.put("msgidx", &orig.id, &group_conv).await.unwrap();
            crate::receive::put_message(&store, &orig).await.unwrap();
            orig.id = format!("{peer}.{}", T0 + 1);
            orig.conv_id = peer.clone();
            orig.sender = peer.clone();
            orig.ts = T0 + 1;
            orig.outgoing = false;
            orig.body = "private".into();
            orig.quote = Some(crate::model::Quote {
                target_ts: T0,
                author: me.clone(),
                text: "in the group".into(),
                ranges: vec![],
                attachments: vec![],
                kind: crate::model::QuoteKind::Normal,
                group_id: Some(gid),
                referenced_not_found: false,
            });
            store.put("msgidx", &orig.id, &peer).await.unwrap();
            crate::receive::put_message(&store, &orig).await.unwrap();
            store.flush().await.unwrap();
        });
    }
    pool.run_until(client.lock());
    let again = reopen(&mut pool, &e);
    let store = again.store().unwrap();
    let (entry, marker) = pool.run_until(async {
        (
            store
                .get::<String>(crate::receive::NS_GROUPIDX, &gkey)
                .await
                .unwrap(),
            store
                .get::<()>(crate::client::NS, crate::receive::K_GROUPIDX_MARKER)
                .await
                .unwrap(),
        )
    });
    assert_eq!(
        entry.as_deref(),
        Some(group_conv.as_str()),
        "indexed at unlock"
    );
    assert!(marker.is_some(), "the marker is persisted");
    // Committed: a reload of the raw vault has them too.
    drop(store);
    pool.run_until(again.lock());
    let third = reopen(&mut pool, &e);
    let views: Value =
        serde_json::from_str(&pool.run_until(third.messages(&peer, u64::MAX, 10)).unwrap())
            .unwrap();
    let q = &views[0]["quote"];
    assert_eq!(q["groupName"], "Club", "{q}");
    assert_eq!(q["state"], "normal");
    assert!(q.get("groupMissing").is_none());
}

/// Finding 2 (final wave): a page of 50 replies in one conversation
/// resolves its quotes from the conversation's own listing (no read per
/// reply) and its names in at most one prefetch round, on a vault-like
/// backend whose cache starts cold.
#[test]
fn a_page_of_replies_resolves_quotes_without_a_read_per_reply() {
    use crate::backup::import::tests::Staged;
    let (mut pool, e) = env();
    let backend = Staged::default();
    let client = pool
        .run_until(Client::create_with_params(
            backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
            TEST_PARAMS,
        ))
        .unwrap();
    let peer = random_aci().service_id_string();
    let other = random_aci().service_id_string();
    let store = client.store().unwrap();
    pool.run_until(async {
        for who in [&peer, &other] {
            let mut c = crate::model::ContactNames::default();
            c.profile_given = Some(format!("N{}", &who[..4]));
            crate::receive::put_contact(&store, who, &c).await.unwrap();
        }
        let base = |id: String, sender: &str, ts: u64| Message {
            id,
            conv_id: peer.clone(),
            sender: sender.to_owned(),
            ts,
            body: format!("m{ts}"),
            outgoing: false,
            status: crate::model::MessageStatus::Read,
            received_ts: ts,
            attachments: vec![],
            expires_in_ms: None,
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        for n in 0..50u64 {
            // The original (every fifth one deleted, one edited and quoted
            // by its edit's timestamp) and its reply.
            let ts = T0 + 2 * n;
            let mut orig = base(format!("{peer}.{ts}"), &peer, ts);
            if n == 7 {
                orig.revisions = vec![crate::model::Revision {
                    ts,
                    body: "old".into(),
                    attachments: vec![],
                    ranges: vec![],
                }];
                orig.edited_at = Some(ts + 1_000_000);
                crate::receive::put_edit_index(&store, &orig).await.unwrap();
            }
            if n % 5 == 0 {
                orig.body.clear();
                orig.deleted = true;
            }
            store.put("msgidx", &orig.id, &peer).await.unwrap();
            crate::receive::put_message(&store, &orig).await.unwrap();
            let rts = ts + 1;
            let mut reply = base(format!("{other}.{rts}"), &other, rts);
            reply.quote = Some(crate::model::Quote {
                target_ts: if n == 7 { ts + 1_000_000 } else { ts },
                author: peer.clone(),
                text: format!("m{ts}"),
                ranges: vec![],
                attachments: vec![],
                kind: crate::model::QuoteKind::Normal,
                group_id: None,
                referenced_not_found: false,
            });
            store.put("msgidx", &reply.id, &peer).await.unwrap();
            crate::receive::put_message(&store, &reply).await.unwrap();
        }
        store.flush().await.unwrap();
    });
    // A cold cache: every key the page reads one by one is a round trip.
    *backend.cache.borrow_mut() = Some(Default::default());
    let views: Value = serde_json::from_str(
        &pool
            .run_until(client.messages(&peer, u64::MAX, 100))
            .unwrap(),
    )
    .unwrap();
    let views = views.as_array().unwrap();
    assert_eq!(views.len(), 100);
    let replies: Vec<&Value> = views.iter().filter(|v| v.get("quote").is_some()).collect();
    assert_eq!(replies.len(), 50);
    for (n, r) in replies.iter().enumerate() {
        let q = &r["quote"];
        let want = if n % 5 == 0 { "deleted" } else { "normal" };
        assert_eq!(q["state"], want, "reply {n}: {q}");
        assert_eq!(q["targetId"].is_string(), n % 5 != 0, "reply {n}");
    }
    assert_eq!(
        backend.rpcs.get(),
        0,
        "no sequential per-reply (or per-name) read"
    );
    assert!(
        backend.prefetch_rounds.get() <= 1,
        "at most one prefetch round"
    );
}

/// Finding 1 (final wave): the sweep that removes an original emits, after
/// its commit, a `MessageUpdated` for each reply whose copied quote it
/// wiped; no event carries the old text.
#[test]
fn sweep_emits_the_replies_whose_copied_quote_it_wiped() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let (conv, id) = put_timed(
        &mut pool,
        &client,
        SERVER_NOW - 120_000,
        SERVER_NOW - 60_000,
    );
    let store = client.store().unwrap();
    let reply_id = pool.run_until(async {
        let orig = crate::receive::get_message(&store, &conv, &id)
            .await
            .unwrap()
            .unwrap();
        let mut r = orig.clone();
        r.id = format!("{}.{}", orig.sender, orig.ts + 1);
        r.ts += 1;
        r.body = "reply".into();
        r.expires_in_ms = None;
        r.expires_at = None;
        r.quote = Some(crate::model::Quote {
            target_ts: orig.ts,
            author: orig.sender.clone(),
            text: "SECRET poof".into(),
            ranges: vec![],
            attachments: vec![],
            kind: crate::model::QuoteKind::Normal,
            group_id: None,
            referenced_not_found: false,
        });
        store.put("msgidx", &r.id, &conv).await.unwrap();
        crate::receive::put_message(&store, &r).await.unwrap();
        crate::receive::write_quoted_by(
            &store,
            &orig.id,
            &crate::receive::QuotedBy {
                ids: vec![r.id.clone()],
                overflow: false,
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
        r.id
    });
    let (push_tx, push_rx) = mpsc::unbounded();
    *e.world.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    push_timestamp(&push_tx, SERVER_NOW);
    pool.run_until_stalled();
    assert!(!stored(&mut pool, &client, &conv, &id));
    let updates: Vec<Value> = events
        .borrow()
        .iter()
        .filter(|e| e["type"] == "messageUpdated")
        .cloned()
        .collect();
    assert_eq!(updates.len(), 1, "{updates:?}");
    let m = &updates[0]["message"];
    assert_eq!(m["id"], json!(reply_id));
    assert_eq!(m["quote"]["text"], json!(""));
    assert_eq!(m["quote"]["state"], json!("not_found"));
    let all = serde_json::to_string(&*events.borrow()).unwrap();
    assert!(!all.contains("SECRET"), "{all}");
    pool.run_until(client.lock());
}

/// Facts 5.11: the history import never notifies, also for a reaction of
/// someone else to our message in the archive (it emits no `messageAdded`
/// either). The control: a live reaction of the same contact to the same
/// imported message does, as `{"type":"reactionNotify","convId","messageId"}` only.
#[test]
fn imported_reaction_never_notifies() {
    use crate::backup::import::tests as fx;
    use crate::backup::proto as bp;
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone, _) = pool.run_until(link_with(&e, true, Some(BACKUP_KEY)));
    let bob = fx::sid(fx::BOB);
    let ours = T0 - 20_000;
    let mut sm = fx::text("ours");
    sm.reactions = vec![fx::breaction("\u{1F44D}", fx::R_BOB, ours + 10, 1)];
    let mut frames = fx::header();
    frames.push(fx::item_frame(fx::chat_item(
        fx::C_BOB,
        fx::R_SELF,
        ours,
        fx::outgoing(bp::send_status::DeliveryStatus::Delivered(
            bp::send_status::Delivered::default(),
        )),
        bp::chat_item::Item::StandardMessage(sm),
    )));
    w.transfer.borrow_mut().push_back(locator());
    w.cdn.borrow_mut().insert(
        format!("/attachments/{ARCHIVE_KEY}"),
        (200, archive_with(&phone, &frames)),
    );
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let ev = events.borrow().clone();
    assert!(
        ev.iter()
            .any(|v| v["type"] == "historyProgress" && v["phase"] == "done"),
        "{ev:?}"
    );
    assert!(ev.iter().all(|v| v["type"] != "reactionNotify"), "{ev:?}");
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&bob, u64::MAX, 10)).unwrap())
            .unwrap();
    assert_eq!(msgs[0]["outgoing"], true, "{msgs}");
    assert!(msgs[0]["reactions"].is_object(), "imported: {msgs}");

    // Control: Bob's live reaction to it.
    let b = pool.run_until(Alice::with(
        Aci::from_uuid_bytes(fx::BOB),
        IdentityKeyPair::generate(&mut SystemRng),
    ));
    let ts = T0 + 10;
    let content = sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            timestamp: Some(ts),
            reaction: Some(sp::data_message::Reaction {
                emoji: Some("\u{2764}\u{FE0F}".into()),
                remove: Some(false),
                target_author_aci: Some(phone.aci.service_id_string()),
                target_sent_timestamp: Some(ours),
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    };
    let env_bytes = pool.run_until(b.content_to(&w, &phone, &content, ts));
    let before = events.borrow().len();
    push_tx
        .unbounded_send(WebSocketRequestMessage {
            verb: Some("PUT".into()),
            path: Some("/api/v1/message".into()),
            body: Some(env_bytes),
            headers: vec![format!("X-Signal-Timestamp:{}", ts + 5)],
            id: Some(77),
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(w.acks.borrow().contains(&(77, 200)));
    let ev = events.borrow()[before..].to_vec();
    let n: Vec<&Value> = ev
        .iter()
        .filter(|v| v["type"] == "reactionNotify")
        .collect();
    assert_eq!(
        n,
        vec![&json!({"type": "reactionNotify", "convId": bob, "messageId": msgs[0]["id"]})],
        "{ev:?}"
    );
    pool.run_until(client.lock());
}

/// Fix round 1 (minor 2): within one receive batch, a `reactionNotify` is
/// dropped when a later envelope of the batch takes that reactor's
/// reaction back or turns the message into a tombstone (Desktop's
/// `removeBy`, `Reactions.preload.ts` L482-490, and
/// `deleteForEveryone.preload.ts` L114-115). A replacing add keeps it.
#[test]
fn a_reaction_taken_back_in_the_same_batch_does_not_notify() {
    // The debug build's receive futures for a first contact need more than
    // the test thread's 2 MiB of stack.
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(taken_back_in_the_same_batch)
        .unwrap()
        .join()
        .unwrap();
}

fn taken_back_in_the_same_batch() {
    use crate::model::{ConversationKind, MessageStatus};
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(Box::pin(link(&e)));
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();
    let bob = pool.run_until(Box::pin(Alice::new()));
    let own = pool.run_until(Box::pin(Alice::own_phone(&phone)));
    let bob_id = bob.aci.service_id_string();
    let me = phone.aci.service_id_string();
    let ours = [T0 - 4_000, T0 - 3_000, T0 - 2_000, T0 - 1_000];
    for ts in ours {
        let mut m = compose::msg(&bob_id, &me, ts, "ours", true);
        m.status = MessageStatus::Delivered;
        compose::put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    }
    let react = |target: u64, emoji: &str, remove: bool, ts: u64| sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            timestamp: Some(ts),
            reaction: Some(sp::data_message::Reaction {
                emoji: Some(emoji.into()),
                remove: Some(remove),
                target_author_aci: Some(me.clone()),
                target_sent_timestamp: Some(target),
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    };
    let delete = |target: u64, ts: u64| sp::Content {
        content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(bob_id.clone()),
                timestamp: Some(ts),
                message: Some(sp::DataMessage {
                    delete: Some(sp::data_message::Delete {
                        target_sent_timestamp: Some(target),
                    }),
                    timestamp: Some(ts),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        })),
        ..Default::default()
    };
    let mut id = 500u64;
    let mut batch = |pool: &mut LocalPool, items: Vec<(&Alice, sp::Content, u64)>| -> Vec<Value> {
        let bodies: Vec<(u64, Vec<u8>)> = items
            .into_iter()
            .map(|(who, c, ts)| {
                id += 1;
                // Bob takes the first one-time pre-keys, our phone the next.
                let at = usize::from(std::ptr::eq(who, &own));
                (
                    id,
                    pool.run_until(Box::pin(who.content_to_at(&w, &phone, &c, ts, at))),
                )
            })
            .collect();
        let before = events.borrow().len();
        for (id, body) in &bodies {
            push_tx
                .unbounded_send(WebSocketRequestMessage {
                    verb: Some("PUT".into()),
                    path: Some("/api/v1/message".into()),
                    body: Some(body.clone()),
                    headers: vec![format!("X-Signal-Timestamp:{}", T0 + 50)],
                    id: Some(*id),
                })
                .unwrap();
        }
        pool.run_until_stalled();
        for (id, _) in &bodies {
            assert!(w.acks.borrow().contains(&(*id, 200)), "acked {id}");
        }
        let ev = events.borrow()[before..].to_vec();
        ev.into_iter()
            .filter(|v| v["type"] == "reactionNotify")
            .collect()
    };
    let thumb = "\u{1F44D}";
    let heart = "\u{2764}\u{FE0F}";
    // Control: an add alone notifies.
    let n = batch(
        &mut pool,
        vec![(&bob, react(ours[0], thumb, false, T0 + 1), T0 + 1)],
    );
    assert_eq!(
        n,
        vec![
            json!({"type": "reactionNotify", "convId": bob_id, "messageId": format!("{me}.{}", ours[0])})
        ]
    );
    // Added, then removed by Bob in the same batch: none.
    let n = batch(
        &mut pool,
        vec![
            (&bob, react(ours[1], thumb, false, T0 + 2), T0 + 2),
            (&bob, react(ours[1], thumb, true, T0 + 3), T0 + 3),
        ],
    );
    assert!(n.is_empty(), "{n:?}");
    // Added, then our phone deletes the message for everyone: none.
    let n = batch(
        &mut pool,
        vec![
            (&bob, react(ours[2], thumb, false, T0 + 4), T0 + 4),
            (&own, delete(ours[2], T0 + 5), T0 + 5),
        ],
    );
    assert!(n.is_empty(), "{n:?}");
    // Added, then replaced by Bob: kept (both adds notify).
    let n = batch(
        &mut pool,
        vec![
            (&bob, react(ours[3], thumb, false, T0 + 6), T0 + 6),
            (&bob, react(ours[3], heart, false, T0 + 7), T0 + 7),
        ],
    );
    assert_eq!(n.len(), 2, "{n:?}");
    pool.run_until(Box::pin(client.lock()));
}

// ---- Pinned chats without a stored conversation (signal-facts §7.8) ----

/// Store `ids` as the pins the phone set.
fn pin_chats(pool: &mut LocalPool, client: &C, ids: &[String]) {
    let store = client.store().unwrap();
    pool.run_until(async {
        crate::storage_service::pinned::store_pinned(&store, ids)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
}

fn listed(pool: &mut LocalPool, client: &C) -> Vec<Value> {
    let v: Value = serde_json::from_str(&pool.run_until(client.conversations()).unwrap()).unwrap();
    v.as_array().unwrap().clone()
}

/// Whether anything of conversation `id` is stored: its conversation, a
/// message or an acceptance record.
fn anything_stored(pool: &mut LocalPool, client: &C, id: &str) -> bool {
    let store = client.store().unwrap();
    pool.run_until(async {
        crate::receive::get_conversation(&store, id)
            .await
            .unwrap()
            .is_some()
            || !crate::receive::list_messages(&store, id)
                .await
                .unwrap()
                .is_empty()
            || crate::accept::get_acceptance(&store, id)
                .await
                .unwrap()
                .is_some()
    })
}

#[test]
fn pinned_contact_without_chat_is_a_placeholder() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let c = random_aci().service_id_string();
    pin_chats(&mut pool, &client, std::slice::from_ref(&c));
    // No contact record: the fallback title (the shortened id).
    let rows = listed(&mut pool, &client);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0],
        json!({
            "id": c,
            "kind": "direct",
            "title": crate::names::display_name(None, &c),
            "lastTs": 0,
            "unread": 0,
            "autoKeep": false,
            "expireTimerS": null,
            "pinned": 0,
        })
    );
    // Titled from its contact record.
    let store = client.store().unwrap();
    let mut names = crate::model::ContactNames::default();
    names.system_given = Some("Cleo".into());
    pool.run_until(async {
        crate::receive::put_contact(&store, &c, &names)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    let rows = listed(&mut pool, &client);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["title"], "Cleo");
    assert_eq!(rows[0]["pinned"], 0);
    assert!(rows[0].get("hidden").is_none(), "{rows:?}");
}

#[test]
fn placeholder_is_never_stored() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let c = random_aci().service_id_string();
    pin_chats(&mut pool, &client, std::slice::from_ref(&c));
    e.backend.ops.borrow_mut().clear();
    assert_eq!(listed(&mut pool, &client).len(), 1);
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&c, u64::MAX, 10)).unwrap()).unwrap();
    assert_eq!(msgs, json!([]));
    assert_eq!(listed(&mut pool, &client).len(), 1);
    let ops = e.backend.ops.borrow().clone();
    assert!(
        ops.iter().all(|(op, _)| *op != "put" && *op != "delete"),
        "{ops:?}"
    );
    assert!(!anything_stored(&mut pool, &client, &c));
}

#[test]
fn unknown_group_pin_has_no_row() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let key = [0x57; 32];
    let gid = crate::receive::group_conversation_id(&key);
    pin_chats(&mut pool, &client, std::slice::from_ref(&gid));
    // Desktop resolves a group pin only to a group it knows
    // (`ConversationController.get`).
    assert!(listed(&mut pool, &client).is_empty());
    let store = client.store().unwrap();
    pool.run_until(async {
        crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: Some("Book club".into()),
                master_key: key,
                state: None,
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
    });
    let rows = listed(&mut pool, &client);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["id"], gid);
    assert_eq!(rows[0]["kind"], "group");
    assert_eq!(rows[0]["title"], "Book club");
    assert_eq!(rows[0]["lastTs"], 0);
    assert_eq!(rows[0]["pinned"], 0);
    // As `titled` gives any group with no state yet.
    assert_eq!(rows[0]["sendState"], "loading");
    assert!(
        pool.run_until(crate::receive::get_conversation(&store, &gid))
            .unwrap()
            .is_none()
    );
}

#[test]
fn first_message_stores_the_pinned_chat() {
    let (mut pool, e) = env();
    let (client, phone, tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let alice = pool.run_until(Alice::new());
    let c = alice.aci.service_id_string();
    pin_chats(&mut pool, &client, std::slice::from_ref(&c));
    let bytes = pool.run_until(alice.message_to(&e.world, &phone, "first", T0 + 10));
    tx.unbounded_send(WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some("/api/v1/message".into()),
        body: Some(bytes),
        headers: vec![format!("X-Signal-Timestamp:{}", T0 + 20)],
        id: Some(77),
    })
    .unwrap();
    pool.run_until_stalled();
    assert!(e.world.acks.borrow().contains(&(77, 200)));
    let updated: Vec<Value> = events
        .borrow()
        .iter()
        .filter(|e| e["type"] == "conversationUpdated" && e["conversation"]["id"] == c)
        .cloned()
        .collect();
    assert_eq!(updated.len(), 1, "{updated:?}");
    assert_eq!(updated[0]["conversation"]["pinned"], 0);
    let store = client.store().unwrap();
    let stored = pool
        .run_until(crate::receive::get_conversation(&store, &c))
        .unwrap()
        .expect("stored by its first message");
    assert_eq!(stored.pinned, None);
    // Listed once (no placeholder beside it), still pinned.
    let rows = listed(&mut pool, &client);
    let mine: Vec<&Value> = rows.iter().filter(|r| r["id"] == c).collect();
    assert_eq!(mine.len(), 1, "{rows:?}");
    assert_eq!(mine[0]["pinned"], 0);
    assert_eq!(mine[0]["lastTs"], T0 + 10);
    assert_eq!(mine[0]["unread"], 1);
    pool.run_until(client.lock());
}

#[test]
fn send_in_placeholder_chat_creates_the_conversation() {
    let mut c = actions::connected();
    let bob = c.bob.clone();
    pin_chats(&mut c.pool, &c.client, std::slice::from_ref(&bob));
    assert!(!anything_stored(&mut c.pool, &c.client, &bob));
    let sent: Value = serde_json::from_str(
        &c.pool
            .run_until(c.client.send_text(&bob, "hello", None, &[], &[]))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sent["message"]["status"], "sent");
    let store = c.client.store().unwrap();
    assert!(
        c.pool
            .run_until(crate::receive::get_conversation(&store, &bob))
            .unwrap()
            .is_some()
    );
    let rows = listed(&mut c.pool, &c.client);
    let mine: Vec<&Value> = rows.iter().filter(|r| r["id"] == bob).collect();
    assert_eq!(mine.len(), 1, "{rows:?}");
    assert_eq!(mine[0]["pinned"], 0);
    assert!(mine[0]["lastTs"].as_u64().unwrap() > 0);
    c.pool.run_until(c.client.lock());
}

/// A stored chat deleted on our phone (hidden) is listed while pinned, once:
/// the placeholder merge skips it, as it is stored.
#[test]
fn hidden_pinned_chat_is_listed_once() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let a = random_aci().service_id_string();
    let store = client.store().unwrap();
    let mut conv = group_conv(&a);
    conv.kind = ConversationKind::Direct;
    pool.run_until(async {
        crate::receive::put_conversation(&store, &conv)
            .await
            .unwrap();
        let deleted = crate::accept::Acceptance {
            cleared: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&store, &a, &deleted)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    assert!(listed(&mut pool, &client).is_empty(), "hidden, unpinned");
    pin_chats(&mut pool, &client, std::slice::from_ref(&a));
    let rows = listed(&mut pool, &client);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["id"], a);
    assert_eq!(rows[0]["pinned"], 0);
    assert_eq!(rows[0]["lastTs"], 1, "the stored chat, not a placeholder");
    assert!(rows[0].get("hidden").is_none(), "{rows:?}");
    pin_chats(&mut pool, &client, &[]);
    assert!(
        listed(&mut pool, &client).is_empty(),
        "unpinned: gone again"
    );
}

/// An import batch that merges the contact record of a pinned contact
/// without a chat, or the group record of a pinned group that came after
/// the pins, reports their placeholders with the new titles (and names
/// them in `historyImported`). A touched contact that is not pinned and has
/// no chat still shows nothing. Nothing of a placeholder is stored.
#[test]
fn import_reports_pinned_placeholders() {
    let (mut pool, e) = env();
    let (client, _ids, push, events) = auto_keep_setup(&mut pool, &e, KEPT_CAP_BYTES, &[]);
    queue_empty(&push, 1);
    pool.run_until_stalled();
    let (c, other) = (
        random_aci().service_id_string(),
        random_aci().service_id_string(),
    );
    let key = [0x5a; 32];
    let gid = crate::receive::group_conversation_id(&key);
    pin_chats(&mut pool, &client, &[c.clone(), gid.clone()]);
    // What the batch merged: both names and the group.
    let store = client.store().unwrap();
    pool.run_until(async {
        for id in [&c, &other] {
            let mut names = crate::model::ContactNames::default();
            names.system_given = Some("Cleo".into());
            crate::receive::put_contact(&store, id, &names)
                .await
                .unwrap();
        }
        crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: Some("Book club".into()),
                master_key: key,
                state: None,
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
    });
    let before = events.borrow().len();
    let touched = vec![c.clone(), gid.clone(), other.clone()];
    pool.run_until(
        client
            .inner
            .report_imported(&client.session().unwrap(), &touched),
    );
    let ev = events.borrow()[before..].to_vec();
    let updated: Vec<&Value> = ev
        .iter()
        .filter(|e| e["type"] == "conversationUpdated")
        .map(|e| &e["conversation"])
        .collect();
    assert_eq!(updated.len(), 2, "{updated:?}");
    assert_eq!(updated[0]["id"], c);
    assert_eq!(updated[0]["title"], "Cleo");
    assert_eq!(updated[0]["pinned"], 0);
    assert_eq!(updated[1]["id"], gid);
    assert_eq!(updated[1]["kind"], "group");
    assert_eq!(updated[1]["title"], "Book club");
    assert_eq!(updated[1]["pinned"], 1);
    for u in &updated {
        assert!(u.get("hidden").is_none(), "{u}");
        assert_eq!(u["lastTs"], 0);
    }
    let imported = ev.iter().find(|e| e["type"] == "historyImported").unwrap();
    assert_eq!(imported["convIds"], json!([c, gid]));
    for id in [&c, &gid, &other] {
        assert!(!anything_stored(&mut pool, &client, id), "{id}");
    }
    pool.run_until(client.lock());
}

/// A pinned group placeholder opens as any chat: its page is empty, marking
/// it read works, and nothing of it is stored (the refresh and the send
/// are covered in `groups::refresh` and `send::group` tests).
#[test]
fn group_placeholder_opens_without_storing() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let key = [0x5b; 32];
    let gid = crate::receive::group_conversation_id(&key);
    pin_chats(&mut pool, &client, std::slice::from_ref(&gid));
    let store = client.store().unwrap();
    pool.run_until(async {
        crate::receive::put_group(
            &store,
            &crate::model::GroupInfo {
                title: None,
                master_key: key,
                state: None,
            },
        )
        .await
        .unwrap();
        store.flush().await.unwrap();
    });
    e.backend.ops.borrow_mut().clear();
    let msgs: Value =
        serde_json::from_str(&pool.run_until(client.messages(&gid, u64::MAX, 10)).unwrap())
            .unwrap();
    assert_eq!(msgs, json!([]));
    pool.run_until(client.mark_conversation_read(&gid)).unwrap();
    let rows = listed(&mut pool, &client);
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["id"], gid);
    assert_eq!(rows[0]["pinned"], 0);
    assert!(!anything_stored(&mut pool, &client, &gid));
}
