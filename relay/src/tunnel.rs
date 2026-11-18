// SPDX-License-Identifier: AGPL-3.0-only
//! WebSocket <-> TCP byte pipe. Payloads are never logged.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};

use crate::config::Config;

pub const MAX_READ_FRAME: usize = 64 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    Forbidden,
    BadGateway,
}

/// Counts live tunnels, per client IP and in total.
#[derive(Default)]
pub struct Limits {
    inner: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

pub struct Permit {
    limits: Arc<Limits>,
    ip: IpAddr,
}

impl Limits {
    pub fn acquire(self: &Arc<Self>, ip: IpAddr, cfg: &Config) -> Option<Permit> {
        let mut g = self.inner.lock().unwrap();
        let per_ip = g.1.get(&ip).copied().unwrap_or(0);
        if g.0 >= cfg.max_tunnels_total || per_ip >= cfg.max_tunnels_per_ip {
            return None;
        }
        g.0 += 1;
        *g.1.entry(ip).or_default() += 1;
        Some(Permit {
            limits: self.clone(),
            ip,
        })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let mut g = self.limits.inner.lock().unwrap();
        g.0 -= 1;
        if let Some(n) = g.1.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                g.1.remove(&self.ip);
            }
        }
    }
}

/// SSRF guard: true for addresses a public Signal host must never resolve to.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64/10
                || o[0] == 0
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        }
    }
}

/// Parse `host` and `port` from a query string (no decoding needed for valid targets).
pub fn parse_target(query: Option<&str>) -> Option<(String, u16)> {
    let (mut host, mut port) = (None, None);
    for pair in query?.split('&') {
        match pair.split_once('=') {
            Some(("host", v)) => host = Some(v.to_ascii_lowercase()),
            Some(("port", v)) => port = v.parse::<u16>().ok(),
            _ => {}
        }
    }
    Some((host?, port?))
}

/// Validate the target, resolve it, apply the SSRF guard, and connect.
pub async fn open_target(cfg: &Config, host: &str, port: u16) -> Result<TcpStream, Reject> {
    if port != cfg.allowed_port || !cfg.allowed_hosts.iter().any(|h| h == host) {
        return Err(Reject::Forbidden);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| Reject::BadGateway)?
        .collect();
    if addrs.is_empty() {
        return Err(Reject::BadGateway);
    }
    if !cfg.allow_private_ips && addrs.iter().any(|a| is_forbidden_ip(a.ip())) {
        return Err(Reject::Forbidden);
    }
    // Connect to the vetted addresses directly (no second resolution).
    for addr in addrs {
        if let Ok(Ok(s)) = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = s.set_nodelay(true);
            return Ok(s);
        }
    }
    Err(Reject::BadGateway)
}

/// Run the tunnel after the HTTP upgrade completes. Holds `permit` for its lifetime.
pub async fn run(on_upgrade: OnUpgrade, tcp: TcpStream, cfg: Arc<Config>, permit: Permit) {
    let _permit = permit;
    let Ok(upgraded) = on_upgrade.await else {
        return;
    };
    let ws_cfg = WebSocketConfig::default()
        .max_frame_size(Some(cfg.max_frame_bytes))
        .max_message_size(Some(cfg.max_frame_bytes));
    let ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(ws_cfg)).await;
    let (sink, mut stream) = ws.split();
    let sink = Arc::new(tokio::sync::Mutex::new(sink));
    let (mut tcp_r, mut tcp_w) = tcp.into_split();

    let start = Instant::now();
    let last = Arc::new(AtomicU64::new(0));
    let touch = {
        let last = last.clone();
        move || last.store(start.elapsed().as_millis() as u64, Ordering::Relaxed)
    };
    let close = |code: CloseCode, reason: &'static str| {
        Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }))
    };

    // Client -> TCP
    let up = {
        let sink = sink.clone();
        let touch = touch.clone();
        async move {
            while let Some(msg) = stream.next().await {
                touch();
                match msg {
                    Ok(Message::Binary(b)) => {
                        if tcp_w.write_all(&b).await.is_err() {
                            return;
                        }
                    }
                    Ok(Message::Text(_)) => {
                        let _ = sink
                            .lock()
                            .await
                            .send(close(CloseCode::Unsupported, "binary only"))
                            .await;
                        return;
                    }
                    Ok(Message::Close(_)) | Err(_) => return,
                    Ok(_) => {} // ping/pong handled by the protocol layer
                }
            }
            let _ = tcp_w.shutdown().await;
        }
    };
    // TCP -> client
    let down = {
        let sink = sink.clone();
        let touch = touch.clone();
        async move {
            let mut buf = vec![0u8; MAX_READ_FRAME];
            loop {
                match tcp_r.read(&mut buf).await {
                    Ok(0) | Err(_) => {
                        let _ = sink.lock().await.send(close(CloseCode::Normal, "")).await;
                        return;
                    }
                    Ok(n) => {
                        touch();
                        if sink
                            .lock()
                            .await
                            .send(Message::Binary(buf[..n].to_vec().into()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            }
        }
    };
    // Idle watchdog
    let idle = {
        let sink = sink.clone();
        let timeout = cfg.idle_timeout;
        async move {
            loop {
                let idle_for = Duration::from_millis(
                    (start.elapsed().as_millis() as u64)
                        .saturating_sub(last.load(Ordering::Relaxed)),
                );
                if idle_for >= timeout {
                    let _ = sink.lock().await.send(close(CloseCode::Away, "idle")).await;
                    return;
                }
                tokio::time::sleep(timeout - idle_for).await;
            }
        }
    };
    tokio::select! {
        _ = up => {}
        _ = down => {}
        _ = idle => {}
    }
    let _ = sink.lock().await.close().await;
    tracing::debug!("tunnel closed");
}
