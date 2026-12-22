// SPDX-License-Identifier: AGPL-3.0-only
//! signal-web relay: a dumb WebSocket-to-TCP byte pipe to an allowlisted set of
//! Signal hosts, the vault protocol's `/mailbox/<id>` (the `vault-mailbox`
//! crate, mounted here), plus a static file server for the signed bundle.
//!
//! Connection limits: tunnels and mailboxes have **separate** pools with the
//! same caps (`RELAY_MAX_TUNNELS_PER_IP` / `RELAY_MAX_TUNNELS_TOTAL` each), so a
//! client address can hold up to twice the per-IP cap in total.
//!
//! The relay speaks plain HTTP; terminate TLS in a reverse proxy (set
//! `RELAY_TRUST_PROXY=true` behind it) or serve on a trusted LAN.

pub mod config;
mod progress;
mod static_files;
mod tunnel;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::{CONNECTION, HeaderValue, SEC_WEBSOCKET_ACCEPT, UPGRADE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

pub use config::Config;
use tunnel::{Limits, Reject};

use static_files::{Resp, full};

struct State {
    cfg: Arc<Config>,
    limits: Arc<Limits>,
    mailboxes: vault_mailbox::Mailboxes,
    stop: tokio::sync::watch::Receiver<bool>,
}

fn text(status: StatusCode, msg: &'static str) -> Resp {
    let mut r = Response::new(full(Bytes::from_static(msg.as_bytes())));
    *r.status_mut() = status;
    r.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    r
}

/// The address the per-IP limits count. With `trust_proxy`, the RIGHTMOST
/// `X-Forwarded-For` entry (the one the single reverse proxy in front appended;
/// every entry to its left is whatever the client sent), and only when the TCP
/// peer is a loopback or private address (that proxy, on the host or a container
/// network). A public peer reached the relay directly, so its header is ignored;
/// so is an unparseable rightmost entry. This is the rule `vault-mailbox` applies
/// to the mailbox pool, so both pools count the same client address.
fn client_ip(cfg: &Config, headers: &hyper::HeaderMap, peer: SocketAddr) -> IpAddr {
    if cfg.trust_proxy
        && is_proxy_peer(peer.ip())
        && let Some(ip) = headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }
    peer.ip()
}

/// Loopback, RFC 1918 or IPv6 unique-local (fc00::/7): where a reverse proxy on
/// the same host or container network connects from.
fn is_proxy_peer(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_loopback() || v4.is_private();
            }
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Validate WebSocket upgrade headers and the Origin allowlist (`/tunnel`; the
/// mailbox checks its own); returns the `Sec-WebSocket-Accept` value.
fn ws_handshake(cfg: &Config, h: &hyper::HeaderMap) -> Result<String, (StatusCode, &'static str)> {
    let is_ws = h
        .get(UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && h.get(CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.to_ascii_lowercase().contains("upgrade"))
        && h.get("sec-websocket-version").is_some_and(|v| v == "13");
    let Some(key) = h
        .get("sec-websocket-key")
        .map(|k| derive_accept_key(k.as_bytes()))
    else {
        return Err((StatusCode::BAD_REQUEST, "websocket upgrade required"));
    };
    if !is_ws {
        return Err((StatusCode::BAD_REQUEST, "websocket upgrade required"));
    }
    // A tunnel is for browsers only: the Origin must be listed (canonical form,
    // byte for byte); a missing one and an empty list admit nothing.
    let ok = h
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|o| cfg.allowed_origins.iter().any(|a| a == o));
    if !ok {
        return Err((StatusCode::FORBIDDEN, "origin not allowed"));
    }
    Ok(key)
}

fn switching_protocols(key: &str) -> Resp {
    let mut r = Response::new(full(Bytes::new()));
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let hh = r.headers_mut();
    hh.insert(UPGRADE, HeaderValue::from_static("websocket"));
    hh.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    hh.insert(SEC_WEBSOCKET_ACCEPT, HeaderValue::from_str(key).unwrap());
    r
}

/// `GET /mailbox/<id>`: `vault-mailbox` does the Origin check (a missing Origin,
/// a native vault, is allowed), the upgrade, its own connection limits and the
/// pairing. It sees the TCP peer address (or the first `X-Forwarded-For` hop
/// with `RELAY_TRUST_PROXY`) for its per-IP limit.
async fn mailbox_route(state: &State, req: Request<Incoming>, peer: SocketAddr, id: &str) -> Resp {
    state
        .mailboxes
        .handle_from(id, req, Some(peer.ip()))
        .await
        .map(|b| b.map_err(|never| match never {}).boxed_unsync())
}

async fn tunnel_route(state: &State, mut req: Request<Incoming>, peer: SocketAddr) -> Resp {
    let cfg = &state.cfg;
    let key = match ws_handshake(cfg, req.headers()) {
        Ok(k) => k,
        Err((st, m)) => return text(st, m),
    };
    let Some((host, port)) = tunnel::parse_target(req.uri().query()) else {
        return text(StatusCode::BAD_REQUEST, "host and port required");
    };
    let ip = client_ip(cfg, req.headers(), peer);
    let Some(permit) = state.limits.acquire(ip, cfg) else {
        tracing::info!("tunnel refused: limit");
        return text(StatusCode::TOO_MANY_REQUESTS, "too many tunnels");
    };
    let tcp = match tunnel::open_target(cfg, &host, port).await {
        Ok(s) => s,
        Err(Reject::Forbidden) => {
            tracing::info!(%host, port, "tunnel refused: target not allowed");
            return text(StatusCode::FORBIDDEN, "target not allowed");
        }
        Err(_) => {
            tracing::info!(%host, port, "tunnel refused: connect failed");
            return text(StatusCode::BAD_GATEWAY, "upstream unreachable");
        }
    };
    let on_upgrade = hyper::upgrade::on(&mut req);
    tracing::info!(%host, port, "tunnel open");
    tokio::spawn(tunnel::run(
        on_upgrade,
        tcp,
        cfg.clone(),
        permit,
        state.stop.clone(),
    ));
    switching_protocols(&key)
}

async fn route(
    state: Arc<State>,
    req: Request<Incoming>,
    peer: SocketAddr,
) -> Result<Resp, std::convert::Infallible> {
    let path = req.uri().path().to_string();
    Ok(match (req.method(), path.as_str()) {
        (&Method::GET, "/healthz") => text(StatusCode::OK, "ok"),
        (&Method::GET, "/tunnel") => tunnel_route(&state, req, peer).await,
        (_, "/tunnel") => text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        (&Method::GET, p) if p.starts_with("/mailbox/") => {
            mailbox_route(&state, req, peer, &p["/mailbox/".len()..]).await
        }
        (_, p) if p.starts_with("/mailbox/") => {
            text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed")
        }
        (m, p) => static_files::serve(&state.cfg.static_dir, m, p, req.headers()).await,
    })
}

/// Serve until `shutdown` resolves, then stop accepting, close tunnels and
/// mailboxes with 1001 and wait up to 5 s for connections, tunnels and
/// mailboxes to drain.
pub async fn serve(listener: TcpListener, cfg: Arc<Config>, shutdown: impl Future<Output = ()>) {
    if tokio::fs::metadata(cfg.static_dir.join(static_files::HEADERS_FILE))
        .await
        .is_err()
    {
        tracing::warn!(
            dir = %cfg.static_dir.display(),
            "{} not found: serving WITHOUT CSP/COOP/COEP/Permissions-Policy on first load",
            static_files::HEADERS_FILE
        );
    }
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let slots = Arc::new(tokio::sync::Semaphore::new(cfg.max_connections));
    let state = Arc::new(State {
        cfg: cfg.clone(),
        limits: Arc::new(Limits::default()),
        mailboxes: vault_mailbox::Mailboxes::new(cfg.mailbox_config()),
        stop: stop_rx.clone(),
    });
    let mut tasks = tokio::task::JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        // Wait for a connection slot before accepting (backpressure via the kernel backlog).
        let slot = tokio::select! {
            _ = &mut shutdown => break,
            p = slots.clone().acquire_owned() => p.expect("semaphore never closed"),
        };
        let (stream, peer) = tokio::select! {
            _ = &mut shutdown => break,
            acc = listener.accept() => match acc {
                Ok(v) => v,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        while tasks.try_join_next().is_some() {}
        let state = state.clone();
        let mut stop = stop_rx.clone();
        let static_timeout = state.cfg.static_timeout;
        tasks.spawn(async move {
            let _slot = slot;
            let svc = service_fn({
                let state = state.clone();
                move |req| route(state.clone(), req, peer)
            });
            let progress = progress::Progress::new();
            let io = progress::Tracked::new(stream, progress.clone());
            // header_read_timeout also closes keep-alive connections idle
            // between requests.
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(hyper_util::rt::TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .serve_connection(TokioIo::new(io), svc)
                .with_upgrades();
            tokio::pin!(conn);
            tokio::select! {
                _ = &mut conn => {}
                // Bounds stalled readers/writers: no I/O progress for
                // static_timeout cuts the connection (an upgraded tunnel has
                // left `conn` by then and has its own idle timeout).
                _ = progress.stalled(static_timeout) => {}
                _ = stopped(&mut stop) => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(5), conn).await;
                }
            }
        });
    }
    let _ = stop_tx.send(true);
    state.mailboxes.shutdown();
    let drain = async {
        while tasks.join_next().await.is_some() {}
        while state.limits.total() > 0 || state.mailboxes.open_connections() > 0 {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    if tokio::time::timeout(Duration::from_secs(5), drain)
        .await
        .is_err()
    {
        tracing::warn!("shutdown drain timed out");
    }
}

async fn stopped(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> hyper::HeaderMap {
        let mut h = hyper::HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", v.parse().unwrap());
        }
        h
    }

    fn trusting() -> Config {
        Config {
            trust_proxy: true,
            ..Config::default()
        }
    }

    fn peer(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), 4000)
    }

    #[test]
    fn rightmost_entry_from_a_private_peer() {
        let ip = |hs: &[&str], p: &str| client_ip(&trusting(), &headers(hs), peer(p));
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        // The client's own (spoofed) entries to the left are never used.
        assert_eq!(ip(&["198.51.100.1, 203.0.113.7"], "127.0.0.1"), a);
        assert_eq!(ip(&["198.51.100.1", "203.0.113.7"], "10.1.2.3"), a);
        assert_eq!(ip(&["203.0.113.7"], "172.16.0.9"), a);
        assert_eq!(ip(&["203.0.113.7"], "192.168.1.5"), a);
        assert_eq!(ip(&["203.0.113.7"], "::1"), a);
        assert_eq!(ip(&["203.0.113.7"], "fd00::1"), a);
        assert_eq!(ip(&["203.0.113.7"], "::ffff:10.0.0.2"), a);
    }

    #[test]
    fn header_ignored_unless_trusted_and_from_a_proxy_peer() {
        let h = headers(&["203.0.113.7"]);
        // A public peer reached the relay directly: its header is its own claim.
        let direct: IpAddr = "8.8.8.8".parse().unwrap();
        assert_eq!(client_ip(&trusting(), &h, peer("8.8.8.8")), direct);
        assert_eq!(
            client_ip(&trusting(), &h, peer("2001:db8::1")),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        // Not trusting: always the peer.
        let off = Config::default();
        assert_eq!(
            client_ip(&off, &h, peer("127.0.0.1")),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
        // No header, or an unparseable rightmost entry: the peer.
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(client_ip(&trusting(), &headers(&[]), peer("127.0.0.1")), lo);
        assert_eq!(
            client_ip(
                &trusting(),
                &headers(&["203.0.113.7, nonsense"]),
                peer("127.0.0.1")
            ),
            lo
        );
    }
}
