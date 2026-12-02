// SPDX-License-Identifier: AGPL-3.0-only
//! `/mailbox/<id>` as mounted in this relay. The mailbox itself (pairing,
//! piping, caps, timeouts, logging) is tested in `vault-mailbox` (5V715/vault);
//! these check the wiring: routing, the config mapping, the peer address for
//! the per-IP limit, the separate limit pools and the shutdown hook.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use relay::Config;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::{self, Message};

/// The page origin every test relay allows.
const APP_ORIGIN: &str = "https://app.example";
const ID: &str = "0123456789abcdef0123456789abcdef";
const ID1: &str = "11111111111111111111111111111111";
const ID2: &str = "22222222222222222222222222222222";

struct Relay {
    addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

async fn start(cfg: Config) -> Relay {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(relay::serve(l, Arc::new(cfg), async move {
        let _ = rx.await;
    }));
    Relay {
        addr,
        stop: Some(tx),
        handle: Some(handle),
    }
}

fn cfg() -> Config {
    Config {
        static_dir: std::env::temp_dir(),
        allowed_hosts: vec!["127.0.0.1".into()],
        allow_private_ips: true,
        allowed_origins: vec![APP_ORIGIN.into()],
        ..Config::default()
    }
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

async fn join_with(
    r: &Relay,
    id: &str,
    headers: &[(&'static str, &str)],
) -> Result<Ws, tungstenite::Error> {
    use tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://{}/mailbox/{id}", r.addr)
        .into_client_request()
        .unwrap();
    for (k, v) in headers {
        req.headers_mut().insert(*k, v.parse().unwrap());
    }
    tokio_tungstenite::connect_async(req).await.map(|(w, _)| w)
}

async fn join(r: &Relay, id: &str) -> Result<Ws, tungstenite::Error> {
    join_with(r, id, &[]).await
}

fn http_status(e: tungstenite::Error) -> u16 {
    match e {
        tungstenite::Error::Http(resp) => resp.status().as_u16(),
        other => panic!("expected http error, got {other:?}"),
    }
}

async fn next_bin(ws: &mut Ws) -> Vec<u8> {
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
    {
        Message::Binary(b) => b.to_vec(),
        other => panic!("unexpected {other:?}"),
    }
}

async fn close_code(ws: &mut Ws, within: Duration) -> Option<u16> {
    tokio::time::timeout(within, async {
        while let Some(m) = ws.next().await {
            match m {
                Ok(Message::Close(Some(f))) => return Some(u16::from(f.code)),
                Ok(Message::Close(None)) | Err(_) => return None,
                _ => {}
            }
        }
        None
    })
    .await
    .expect("no close within deadline")
}

/// A TCP target for tunnels that accepts and holds connections.
async fn sink_target() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            held.push(s);
        }
    });
    port
}

async fn tunnel(r: &Relay, port: u16) -> Result<Ws, tungstenite::Error> {
    use tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://{}/tunnel?host=127.0.0.1&port={port}", r.addr)
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("origin", APP_ORIGIN.parse().unwrap());
    tokio_tungstenite::connect_async(req).await.map(|(w, _)| w)
}

#[tokio::test]
async fn mounted_mailbox_pairs_and_pipes() {
    let r = start(cfg()).await;
    let mut a = join(&r, ID).await.unwrap();
    let mut b = join(&r, ID).await.unwrap();
    a.send(Message::Binary(b"from a".to_vec().into()))
        .await
        .unwrap();
    b.send(Message::Binary(b"from b".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_bin(&mut b).await, b"from a");
    assert_eq!(next_bin(&mut a).await, b"from b");
    assert_eq!(http_status(join(&r, ID).await.err().unwrap()), 409);
    assert_eq!(http_status(join(&r, "xyz").await.err().unwrap()), 400);
    // Non-GET is refused by the relay's router, as before.
    let mut s = TcpStream::connect(r.addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    s.write_all(format!("POST /mailbox/{ID} HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    assert!(
        out.starts_with(b"HTTP/1.1 405"),
        "{}",
        String::from_utf8_lossy(&out)
    );
}

#[tokio::test]
async fn mailbox_uses_the_relay_origin_allowlist() {
    let r = start(Config {
        allowed_origins: vec!["https://ok.example".into()],
        ..cfg()
    })
    .await;
    // Missing Origin (native vault) is allowed; a browser one must match.
    join(&r, ID).await.unwrap();
    join_with(&r, ID, &[("origin", "https://ok.example")])
        .await
        .unwrap();
    let e = join_with(&r, ID1, &[("origin", "https://evil")])
        .await
        .err()
        .unwrap();
    assert_eq!(http_status(e), 403);
    // The same list gates tunnels (tunnel() sends the unlisted APP_ORIGIN).
    let port = sink_target().await;
    assert_eq!(http_status(tunnel(&r, port).await.err().unwrap()), 403);
}

/// A browser must come from a listed page origin to open a mailbox (an
/// unlisted one or a non-canonical spelling is refused); a native vault sends
/// no Origin and is always admitted.
#[tokio::test]
async fn mailbox_refuses_unlisted_origin() {
    let r = start(cfg()).await;
    for o in [
        "https://evil.example",
        "http://app.example",
        "https://app.example:8443",
        "https://APP.example",
        "null",
    ] {
        let e = join_with(&r, ID1, &[("origin", o)])
            .await
            .err()
            .unwrap_or_else(|| panic!("{o} was admitted"));
        assert_eq!(http_status(e), 403, "{o}");
    }
    let mut browser = join_with(&r, ID, &[("origin", APP_ORIGIN)]).await.unwrap();
    let mut vault = join(&r, ID).await.unwrap();
    browser
        .send(Message::Binary(b"x".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(next_bin(&mut vault).await, b"x");
}

/// The per-IP cap applies to mailboxes (the relay passes the peer address), as
/// a pool of its own: full mailboxes do not block tunnels and vice versa.
#[tokio::test]
async fn mailbox_and_tunnel_limits_are_separate_pools() {
    let port = sink_target().await;
    let r = start(Config {
        max_tunnels_per_ip: 2,
        allowed_port: port,
        ..cfg()
    })
    .await;
    let _m1 = join(&r, ID).await.unwrap();
    let _m2 = join(&r, ID1).await.unwrap();
    assert_eq!(http_status(join(&r, ID2).await.err().unwrap()), 429);
    let _t1 = tunnel(&r, port).await.unwrap();
    let _t2 = tunnel(&r, port).await.unwrap();
    assert_eq!(http_status(tunnel(&r, port).await.err().unwrap()), 429);
}

/// With `RELAY_TRUST_PROXY` the mailbox's per-IP limit keys on the rightmost
/// `X-Forwarded-For` entry (from a loopback peer, as in these tests).
#[tokio::test]
async fn mailbox_per_ip_limit_follows_trusted_proxy_header() {
    let r = start(Config {
        max_tunnels_per_ip: 1,
        trust_proxy: true,
        ..cfg()
    })
    .await;
    let _a = join_with(&r, ID, &[("x-forwarded-for", "203.0.113.1")])
        .await
        .unwrap();
    let e = join_with(&r, ID1, &[("x-forwarded-for", "203.0.113.1")])
        .await
        .err()
        .unwrap();
    assert_eq!(http_status(e), 429);
    join_with(&r, ID1, &[("x-forwarded-for", "203.0.113.2")])
        .await
        .unwrap();
}

#[tokio::test]
async fn shutdown_closes_mailboxes_1001() {
    let mut r = start(cfg()).await;
    let mut a = join(&r, ID).await.unwrap();
    let mut b = join(&r, ID).await.unwrap();
    let mut w = join(&r, ID1).await.unwrap();
    r.stop.take().unwrap().send(()).unwrap();
    for ws in [&mut a, &mut b, &mut w] {
        assert_eq!(close_code(ws, Duration::from_secs(5)).await, Some(1001));
    }
    tokio::time::timeout(Duration::from_secs(8), r.handle.take().unwrap())
        .await
        .unwrap()
        .unwrap();
}
