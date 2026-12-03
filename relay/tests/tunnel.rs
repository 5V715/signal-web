// SPDX-License-Identifier: AGPL-3.0-only
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use relay::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::{self, Message};

/// The page origin every test relay allows.
const APP_ORIGIN: &str = "https://app.example";

async fn flood_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let chunk = vec![7u8; 64 * 1024];
                while s.write_all(&chunk).await.is_ok() {}
            });
        }
    });
    port
}

async fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

fn test_config(echo_port: u16, static_dir: &Path) -> Config {
    Config {
        allowed_hosts: vec!["127.0.0.1".into()],
        allowed_port: echo_port,
        allow_private_ips: true,
        static_dir: static_dir.to_path_buf(),
        allowed_origins: vec![APP_ORIGIN.into()],
        ..Config::default()
    }
}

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

type Ws = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>;

async fn connect(r: &Relay, host: &str, port: u16) -> Result<Ws, tungstenite::Error> {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut req = format!("ws://{}/tunnel?host={host}&port={port}", r.addr)
        .into_client_request()
        .unwrap();
    req.headers_mut()
        .insert("Origin", APP_ORIGIN.parse().unwrap());
    tokio_tungstenite::connect_async(req)
        .await
        .map(|(ws, _)| ws)
}

fn http_status(e: tungstenite::Error) -> u16 {
    match e {
        tungstenite::Error::Http(resp) => resp.status().as_u16(),
        other => panic!("expected http error, got {other:?}"),
    }
}

/// Raw HTTP/1.1 request; returns (status, lowercase header block, body).
async fn raw_get(addr: SocketAddr, path: &str, extra: &str) -> (u16, String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{extra}\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..split]).to_lowercase();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    (status, head, buf[split + 4..].to_vec())
}

#[tokio::test]
async fn pipes_bytes_both_ways() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let r = start(test_config(port, dir.path())).await;
    let mut ws = connect(&r, "127.0.0.1", port).await.unwrap();
    ws.send(Message::Binary(b"hello".to_vec().into()))
        .await
        .unwrap();
    let mut got = Vec::new();
    while got.len() < 5 {
        match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => got.extend_from_slice(&b),
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(got, b"hello");

    // Large payload: reads are chunked to <= 64 KiB frames.
    let big: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let (mut tx, mut rx) = ws.split();
    let send = big.clone();
    let writer = tokio::spawn(async move {
        for c in send.chunks(32 * 1024) {
            tx.send(Message::Binary(c.to_vec().into())).await.unwrap();
        }
        tx
    });
    let mut got = Vec::new();
    while got.len() < big.len() {
        match rx.next().await.unwrap().unwrap() {
            Message::Binary(b) => {
                assert!(b.len() <= 64 * 1024);
                got.extend_from_slice(&b);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(got, big);
    drop(writer.await.unwrap());
}

#[tokio::test]
async fn rejects_host_not_in_allowlist() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let r = start(test_config(port, dir.path())).await;
    let e = connect(&r, "example.com", port).await.err().unwrap();
    assert_eq!(http_status(e), 403);
}

#[tokio::test]
async fn rejects_port_other_than_443() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let r = start(test_config(port, dir.path())).await;
    let e = connect(&r, "127.0.0.1", port.wrapping_add(1))
        .await
        .err()
        .unwrap();
    assert_eq!(http_status(e), 403);
}

#[tokio::test]
async fn enforces_per_ip_limit() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        max_tunnels_per_ip: 2,
        ..test_config(port, dir.path())
    };
    let r = start(cfg).await;
    let a = connect(&r, "127.0.0.1", port).await.unwrap();
    let b = connect(&r, "127.0.0.1", port).await.unwrap();
    let e = connect(&r, "127.0.0.1", port).await.err().unwrap();
    assert_eq!(http_status(e), 429);
    drop(a);
    // Slot is released once the tunnel task notices the close.
    let mut ok = false;
    for _ in 0..50 {
        if connect(&r, "127.0.0.1", port).await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok, "slot should be released after close");
    drop(b);
}

#[tokio::test]
async fn closes_idle_tunnel() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        idle_timeout: Duration::from_millis(500),
        ..test_config(port, dir.path())
    };
    let r = start(cfg).await;
    let mut ws = connect(&r, "127.0.0.1", port).await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(res.is_ok(), "idle tunnel should be closed");
}

#[tokio::test]
async fn rejects_text_frames() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let r = start(test_config(port, dir.path())).await;
    let mut ws = connect(&r, "127.0.0.1", port).await.unwrap();
    ws.send(Message::Text("hi".into())).await.unwrap();
    let mut code = None;
    while let Some(m) = ws.next().await {
        if let Ok(Message::Close(Some(f))) = m {
            code = Some(u16::from(f.code));
            break;
        }
    }
    assert_eq!(code, Some(1003));
}

#[tokio::test]
async fn ssrf_private_ip_rejected() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        allow_private_ips: false,
        ..test_config(port, dir.path())
    };
    let r = start(cfg).await;
    let e = connect(&r, "127.0.0.1", port).await.err().unwrap();
    assert_eq!(http_status(e), 403);
}

#[tokio::test]
async fn origin_allowlist_enforced() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        allowed_origins: vec!["https://good.example".into()],
        ..test_config(port, dir.path())
    };
    let r = start(cfg).await;
    let url = format!("ws://{}/tunnel?host=127.0.0.1&port={port}", r.addr);
    let mk = |origin: Option<&str>| {
        let mut req = url.clone().into_client_request().unwrap();
        if let Some(o) = origin {
            req.headers_mut().insert("Origin", o.parse().unwrap());
        }
        req
    };
    let e = tokio_tungstenite::connect_async(mk(Some("https://evil.example")))
        .await
        .err()
        .unwrap();
    assert_eq!(http_status(e), 403);
    let e = tokio_tungstenite::connect_async(mk(None))
        .await
        .err()
        .unwrap();
    assert_eq!(http_status(e), 403);
    assert!(
        tokio_tungstenite::connect_async(mk(Some("https://good.example")))
            .await
            .is_ok()
    );
}

/// Only a listed page origin may open a tunnel: an unlisted one, a missing one
/// and any spelling other than the canonical (normalized) form are refused.
#[tokio::test]
async fn tunnel_refuses_unlisted_origin() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let r = start(test_config(port, dir.path())).await;
    let url = format!("ws://{}/tunnel?host=127.0.0.1&port={port}", r.addr);
    let mk = |origin: Option<&str>| {
        let mut req = url.clone().into_client_request().unwrap();
        if let Some(o) = origin {
            req.headers_mut().insert("Origin", o.parse().unwrap());
        }
        req
    };
    for o in [
        Some("https://evil.example"),
        Some("http://app.example"),
        Some("https://app.example:8443"),
        Some("https://app.example/"),
        Some("https://APP.example"),
        Some("null"),
        None,
    ] {
        let e = tokio_tungstenite::connect_async(mk(o))
            .await
            .err()
            .unwrap_or_else(|| panic!("{o:?} was admitted"));
        assert_eq!(http_status(e), 403, "{o:?}");
    }
    let (mut ws, _) = tokio_tungstenite::connect_async(mk(Some(APP_ORIGIN)))
        .await
        .unwrap();
    ws.send(Message::Binary(b"hi".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(
        ws.next().await.unwrap().unwrap().into_data().as_ref(),
        b"hi"
    );
}

#[tokio::test]
async fn static_traversal_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("site");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("index.html"), "<h1>hi</h1>").unwrap();
    std::fs::write(dir.path().join("secret.txt"), "secret").unwrap();
    std::fs::write(root.join(".headers.json"), "{}").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("secret.txt"), root.join("link.js")).unwrap();
    let r = start(test_config(1, &root)).await;
    for p in [
        "/../secret.txt",
        "/%2e%2e/secret.txt",
        "/%2E%2E%2Fsecret.txt",
        "/a/../../secret.txt",
        "/..%5Csecret.txt",
        "/a%5Cb",
        "/%00",
        "/index.html%00.js",
        "/%+f",
        "/%4",
    ] {
        let (status, _, body) = raw_get(r.addr, p, "").await;
        assert!(status == 400 || status == 404, "{p} -> {status}");
        assert!(!String::from_utf8_lossy(&body).contains("secret"), "{p}");
    }
    let (status, _, _) = raw_get(r.addr, "/.headers.json", "").await;
    assert_eq!(status, 404);
    #[cfg(unix)]
    {
        let (status, _, body) = raw_get(r.addr, "/link.js", "").await;
        assert_eq!(status, 404);
        assert!(!String::from_utf8_lossy(&body).contains("secret"));
    }
    let (status, _, body) = raw_get(r.addr, "/", "").await;
    assert_eq!(status, 200);
    assert_eq!(body, b"<h1>hi</h1>");
    let (status, head, _) = raw_get(r.addr, "/healthz", "").await;
    assert_eq!(status, 200);
    assert!(head.contains("200"));
}

#[tokio::test]
async fn static_headers_from_headers_json() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("index.html"), "x").unwrap();
    std::fs::write(dir.path().join("app.wasm"), [0, 97, 115, 109]).unwrap();
    std::fs::write(
        dir.path().join(".headers.json"),
        r#"{"Content-Security-Policy":"default-src 'self'","Cross-Origin-Opener-Policy":"same-origin","Cross-Origin-Embedder-Policy":"require-corp","Permissions-Policy":"camera=()","Cache-Control":"max-age=999","Content-Type":"text/evil","X-Content-Type-Options":"sniff","Content-Length":"1"}"#,
    )
    .unwrap();
    let r = start(test_config(1, dir.path())).await;
    let (status, head, _) = raw_get(r.addr, "/app.wasm", "").await;
    assert_eq!(status, 200);
    for h in [
        "content-type: application/wasm",
        "cache-control: no-cache",
        "x-content-type-options: nosniff",
        "referrer-policy: no-referrer",
        "content-security-policy: default-src 'self'",
        "cross-origin-opener-policy: same-origin",
        "cross-origin-embedder-policy: require-corp",
        "permissions-policy: camera=()",
    ] {
        assert!(head.contains(h), "missing {h} in {head}");
    }
    assert!(
        !head.contains("max-age=999")
            && !head.contains("text/evil")
            && !head.contains("options: sniff")
    );
    let (_, head, _) = raw_get(r.addr, "/", "").await;
    assert!(head.contains("content-type: text/html"));
    assert!(head.contains("content-security-policy"));
}

#[tokio::test]
async fn stalled_client_does_not_pin_tunnel() {
    let port = flood_server().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        max_tunnels_per_ip: 1,
        idle_timeout: Duration::from_secs(1),
        ..test_config(port, dir.path())
    };
    let r = start(cfg).await;
    let _stalled = connect(&r, "127.0.0.1", port).await.unwrap(); // never read
    let e = connect(&r, "127.0.0.1", port).await.err().unwrap();
    assert_eq!(http_status(e), 429);
    let mut ok = false;
    for _ in 0..100 {
        if connect(&r, "127.0.0.1", port).await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "stalled tunnel must be reaped and its permit released");
}

#[tokio::test]
async fn caps_concurrent_connections() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        max_connections: 2,
        ..test_config(1, dir.path())
    };
    let r = start(cfg).await;
    let c1 = TcpStream::connect(r.addr).await.unwrap();
    let _c2 = TcpStream::connect(r.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let blocked =
        tokio::time::timeout(Duration::from_millis(300), raw_get(r.addr, "/healthz", "")).await;
    assert!(blocked.is_err(), "third connection must wait for a slot");
    drop(c1);
    let (status, _, _) =
        tokio::time::timeout(Duration::from_secs(5), raw_get(r.addr, "/healthz", ""))
            .await
            .unwrap();
    assert_eq!(status, 200);
}

#[tokio::test]
async fn shutdown_closes_tunnels_with_1001() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let mut r = start(test_config(port, dir.path())).await;
    let mut ws = connect(&r, "127.0.0.1", port).await.unwrap();
    r.stop.take().unwrap().send(()).unwrap();
    let code = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(m) = ws.next().await {
            if let Ok(Message::Close(Some(f))) = m {
                return Some(u16::from(f.code));
            }
        }
        None
    })
    .await
    .unwrap();
    assert_eq!(code, Some(1001));
    tokio::time::timeout(Duration::from_secs(8), r.handle.take().unwrap())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn pings_do_not_keep_stalled_tunnel_alive() {
    let port = flood_server().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        max_tunnels_per_ip: 1,
        idle_timeout: Duration::from_secs(1),
        ..test_config(port, dir.path())
    };
    let r = start(cfg).await;
    let mut ws = connect(&r, "127.0.0.1", port).await.unwrap(); // never reads
    let pinger = tokio::spawn(async move {
        loop {
            if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let mut ok = false;
    for _ in 0..100 {
        if connect(&r, "127.0.0.1", port).await.is_ok() {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    pinger.abort();
    assert!(ok, "pinging must not defeat the idle timeout");
}

#[tokio::test]
async fn slow_static_reader_is_cut_off() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("big.bin"), vec![0u8; 64 * 1024 * 1024]).unwrap();
    let cfg = Config {
        max_connections: 1,
        static_timeout: Duration::from_secs(1),
        ..test_config(1, dir.path())
    };
    let r = start(cfg).await;
    let mut slow = TcpStream::connect(r.addr).await.unwrap();
    slow.write_all(b"GET /big.bin HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap(); // never read
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (status, _, _) =
        tokio::time::timeout(Duration::from_secs(6), raw_get(r.addr, "/healthz", ""))
            .await
            .unwrap();
    assert_eq!(status, 200);
    drop(slow);
}

#[tokio::test]
async fn static_timeout_does_not_kill_tunnels() {
    let port = echo_server().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        static_timeout: Duration::from_secs(1),
        ..test_config(port, dir.path())
    };
    let r = start(cfg).await;
    let mut ws = connect(&r, "127.0.0.1", port).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1600)).await;
    ws.send(Message::Binary(b"x".to_vec().into()))
        .await
        .unwrap();
    match ws.next().await.unwrap().unwrap() {
        Message::Binary(b) => assert_eq!(&b[..], b"x"),
        other => panic!("unexpected {other:?}"),
    }
}

/// Read one HTTP/1.1 response with a Content-Length body from a kept-alive
/// connection; `pace` throttles the body read (slow but progressing client).
async fn read_response(s: &mut TcpStream, pace: Option<(usize, Duration)>) -> (u16, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 256 * 1024];
    let split = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        let n = s.read(&mut chunk).await.unwrap();
        assert!(n > 0, "connection closed before the response head");
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..split]).to_lowercase();
    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
    let len: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let mut body = buf[split + 4..].to_vec();
    while body.len() < len {
        let want = pace.map_or(chunk.len(), |(n, _)| n).min(len - body.len());
        let n = s.read(&mut chunk[..want]).await.unwrap();
        assert!(n > 0, "connection cut after {} of {len} bytes", body.len());
        body.extend_from_slice(&chunk[..n]);
        if let Some((_, d)) = pace {
            tokio::time::sleep(d).await;
        }
    }
    (status, body)
}

#[tokio::test]
async fn keep_alive_requests_spanning_static_timeout_succeed() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        static_timeout: Duration::from_secs(1),
        ..test_config(1, dir.path())
    };
    let r = start(cfg).await;
    let mut s = TcpStream::connect(r.addr).await.unwrap();
    // One keep-alive connection (as a reverse proxy reuses it), requests
    // spread over more than static_timeout.
    for i in 0..3 {
        if i > 0 {
            tokio::time::sleep(Duration::from_millis(700)).await;
        }
        s.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        let (status, body) =
            tokio::time::timeout(Duration::from_secs(5), read_response(&mut s, None))
                .await
                .unwrap();
        assert_eq!((status, &body[..]), (200, &b"ok"[..]), "request {i}");
    }
}

#[tokio::test]
async fn slow_but_progressing_static_reader_completes() {
    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..32 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(dir.path().join("big.bin"), &data).unwrap();
    let cfg = Config {
        static_timeout: Duration::from_secs(1),
        ..test_config(1, dir.path())
    };
    let r = start(cfg).await;
    let mut s = TcpStream::connect(r.addr).await.unwrap();
    s.write_all(b"GET /big.bin HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .unwrap();
    // 32 MiB (far beyond socket buffers) at 256 KiB per 20 ms: over 2 s,
    // twice static_timeout.
    let (status, body) = tokio::time::timeout(
        Duration::from_secs(20),
        read_response(&mut s, Some((256 * 1024, Duration::from_millis(20)))),
    )
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert!(body == data, "body differs");
}
