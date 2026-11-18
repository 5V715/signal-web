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
use tokio::sync::watch;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};

use crate::config::Config;

pub const MAX_READ_FRAME: usize = 64 * 1024;
const CONNECT_DEADLINE: Duration = Duration::from_secs(10);
const CLOSE_SEND_TIMEOUT: Duration = Duration::from_secs(2);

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
    pub fn total(&self) -> usize {
        self.inner.lock().unwrap().0
    }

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

fn v4_from(hi: u16, lo: u16) -> std::net::Ipv4Addr {
    let [a, b] = hi.to_be_bytes();
    let [c, d] = lo.to_be_bytes();
    std::net::Ipv4Addr::new(a, b, c, d)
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
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18/15
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF protocol 192.0.0.0/24
                || o[0] == 0
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            let fv4 = |a, b| is_forbidden_ip(IpAddr::V4(v4_from(a, b)));
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA
                || (s[0] & 0xffc0) == 0xfe80 // link-local
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                // IPv4-compatible ::a.b.c.d
                || (s[..6].iter().all(|x| *x == 0) && fv4(s[6], s[7]))
                // NAT64 64:ff9b::/96 (embedded v4) and local-use 64:ff9b:1::/48
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1)
                || (s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0) && fv4(s[6], s[7]))
                // 6to4 2002::/16 (embedded v4 in bits 16..48)
                || (s[0] == 0x2002 && fv4(s[1], s[2]))
                // Teredo 2001::/32: server v4 plain, client v4 inverted
                || (s[0] == 0x2001 && s[1] == 0 && (fv4(s[2], s[3]) || fv4(!s[6], !s[7])))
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

/// Validate the target, resolve it, apply the SSRF guard, and connect. DNS and
/// connect share one overall deadline.
pub async fn open_target(cfg: &Config, host: &str, port: u16) -> Result<TcpStream, Reject> {
    if port != cfg.allowed_port || !cfg.allowed_hosts.iter().any(|h| h == host) {
        return Err(Reject::Forbidden);
    }
    tokio::time::timeout(CONNECT_DEADLINE, async {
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
            if let Ok(s) = TcpStream::connect(addr).await {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
        }
        Err(Reject::BadGateway)
    })
    .await
    .unwrap_or(Err(Reject::BadGateway))
}

type Fin = Option<(CloseCode, &'static str)>;

/// Run the tunnel after the HTTP upgrade completes. Holds `permit` for its lifetime.
/// Nothing is shared between the directions, so a stalled peer in one direction can
/// never prevent the idle watchdog or shutdown from ending the tunnel.
pub async fn run(
    on_upgrade: OnUpgrade,
    tcp: TcpStream,
    cfg: Arc<Config>,
    permit: Permit,
    mut stop: watch::Receiver<bool>,
) {
    let _permit = permit;
    let Ok(upgraded) = on_upgrade.await else {
        return;
    };
    let ws_cfg = WebSocketConfig::default()
        .max_frame_size(Some(cfg.max_frame_bytes))
        .max_message_size(Some(cfg.max_frame_bytes));
    let ws =
        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, Some(ws_cfg)).await;
    let (mut sink, mut stream) = ws.split();
    let (mut tcp_r, mut tcp_w) = tcp.into_split();

    let start = Instant::now();
    let last = AtomicU64::new(0);
    let now_ms = || start.elapsed().as_millis() as u64;
    let touch = || last.store(now_ms(), Ordering::Relaxed);

    // Client -> TCP
    let up = async {
        while let Some(msg) = stream.next().await {
            // Only binary payload progress counts as activity; pings/pongs must not
            // keep a stalled tunnel alive.
            match msg {
                Ok(Message::Binary(b)) => {
                    touch();
                    if tcp_w.write_all(&b).await.is_err() {
                        return None;
                    }
                    touch();
                }
                Ok(Message::Text(_)) => return Some((CloseCode::Unsupported, "binary only")),
                Ok(Message::Close(_)) | Err(_) => return None,
                Ok(_) => {} // ping/pong handled by the protocol layer
            }
        }
        None
    };
    // TCP -> client
    let down = async {
        let mut buf = vec![0u8; MAX_READ_FRAME];
        loop {
            match tcp_r.read(&mut buf).await {
                Ok(0) | Err(_) => return Some((CloseCode::Normal, "")),
                Ok(n) => {
                    touch();
                    if sink
                        .send(Message::Binary(buf[..n].to_vec().into()))
                        .await
                        .is_err()
                    {
                        return None;
                    }
                    touch();
                }
            }
        }
    };
    let idle = async {
        loop {
            let idle_for =
                Duration::from_millis(now_ms().saturating_sub(last.load(Ordering::Relaxed)));
            if idle_for >= cfg.idle_timeout {
                return Some((CloseCode::Away, "idle"));
            }
            tokio::time::sleep(cfg.idle_timeout - idle_for).await;
        }
    };
    let shutdown = async {
        let _ = stop.wait_for(|v| *v).await;
        Some((CloseCode::Away, "shutdown"))
    };
    let fin: Fin = tokio::select! {
        r = up => r,
        r = down => r,
        r = idle => r,
        r = shutdown => r,
    };
    // The directional futures are dropped here, releasing the sink.
    if let Some((code, reason)) = fin {
        let frame = Message::Close(Some(CloseFrame {
            code,
            reason: reason.into(),
        }));
        let _ = tokio::time::timeout(CLOSE_SEND_TIMEOUT, sink.send(frame)).await;
    }
    tracing::debug!("tunnel closed");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bad(s: &str) -> bool {
        is_forbidden_ip(s.parse().unwrap())
    }

    #[test]
    fn ip_guard() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.1",
            "172.16.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "198.19.255.1",
            "192.0.0.8",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2002:a00:1::",
            "::7f00:1",
            "::a00:1",
            "2001:0:4136:e378:8000:63bf:80ff:fffe",
            "2001:0:7f00:1::1",
        ] {
            assert!(bad(ip), "{ip} should be forbidden");
        }
        for ip in [
            "8.8.8.8",
            "13.248.212.111",
            "2606:4700::1111",
            "64:ff9b::808:808",
            "2002:808:808::1",
            "2001:db9::1",
        ] {
            assert!(!bad(ip), "{ip} should be allowed");
        }
    }
}
