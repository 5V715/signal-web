// SPDX-License-Identifier: AGPL-3.0-only
//! signal-web relay: a dumb WebSocket-to-TCP byte pipe to an allowlisted set of
//! Signal hosts, plus a static file server for the signed bundle.
//!
//! The relay speaks plain HTTP; terminate TLS in a reverse proxy (set
//! `RELAY_TRUST_PROXY=true` behind it) or serve on a trusted LAN.

pub mod config;
mod static_files;
mod tunnel;

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{CONNECTION, HeaderValue, SEC_WEBSOCKET_ACCEPT, UPGRADE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;

pub use config::Config;
use tunnel::{Limits, Reject};

type Resp = Response<Full<Bytes>>;

struct State {
    cfg: Arc<Config>,
    limits: Arc<Limits>,
}

fn text(status: StatusCode, msg: &'static str) -> Resp {
    let mut r = Response::new(Full::new(Bytes::from_static(msg.as_bytes())));
    *r.status_mut() = status;
    r.headers_mut().insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r.headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    r
}

fn client_ip(cfg: &Config, req: &Request<Incoming>, peer: SocketAddr) -> IpAddr {
    if cfg.trust_proxy
        && let Some(ip) = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(',').next())
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return ip;
    }
    peer.ip()
}

async fn tunnel_route(state: &State, mut req: Request<Incoming>, peer: SocketAddr) -> Resp {
    let cfg = &state.cfg;
    let h = req.headers();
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
        return text(StatusCode::BAD_REQUEST, "websocket upgrade required");
    };
    if !is_ws {
        return text(StatusCode::BAD_REQUEST, "websocket upgrade required");
    }
    if let Some(allowed) = &cfg.allowed_origins {
        let ok = h
            .get("origin")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|o| allowed.iter().any(|a| a == o));
        if !ok {
            return text(StatusCode::FORBIDDEN, "origin not allowed");
        }
    }
    let Some((host, port)) = tunnel::parse_target(req.uri().query()) else {
        return text(StatusCode::BAD_REQUEST, "host and port required");
    };
    let ip = client_ip(cfg, &req, peer);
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
    tokio::spawn(tunnel::run(on_upgrade, tcp, cfg.clone(), permit));
    let mut r = Response::new(Full::new(Bytes::new()));
    *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    let hh = r.headers_mut();
    hh.insert(UPGRADE, HeaderValue::from_static("websocket"));
    hh.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    hh.insert(SEC_WEBSOCKET_ACCEPT, HeaderValue::from_str(&key).unwrap());
    r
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
        (m, p) => static_files::serve(&state.cfg.static_dir, m, p).await,
    })
}

/// Serve until `shutdown` resolves, then stop accepting and drain briefly.
pub async fn serve(listener: TcpListener, cfg: Arc<Config>, shutdown: impl Future<Output = ()>) {
    let state = Arc::new(State {
        cfg,
        limits: Arc::new(Limits::default()),
    });
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            acc = listener.accept() => {
                let Ok((stream, peer)) = acc else { continue };
                let state = state.clone();
                let mut stop = stop_rx.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req| route(state.clone(), req, peer));
                    let conn = hyper::server::conn::http1::Builder::new()
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(std::time::Duration::from_secs(10))
                        .serve_connection(TokioIo::new(stream), svc)
                        .with_upgrades();
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => {}
                        _ = stop.changed() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), conn).await;
                        }
                    }
                });
            }
        }
    }
    let _ = stop_tx.send(true);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
}
