// SPDX-License-Identifier: AGPL-3.0-only
//! The `relay` binary: it must not start without a browser origin allowlist
//! (`RELAY_ALLOWED_ORIGINS`), and each entry follows the vault app-binding
//! origin rules (`vault_proto::binding::normalize_origin`: https, or http only
//! for loopback; no path, query, fragment or userinfo), stored normalized.

use std::io::{BufRead, BufReader};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_relay");
const ENV: &str = "RELAY_ALLOWED_ORIGINS";

/// The relay with a clean environment (no inherited `RELAY_*`), on a free
/// loopback port.
fn relay(origins: Option<&str>) -> Command {
    let mut c = Command::new(BIN);
    c.env_clear()
        .env("RELAY_BIND", "127.0.0.1")
        .env("RELAY_PORT", "0")
        .env("RELAY_STATIC_DIR", std::env::temp_dir())
        .env("NO_COLOR", "1")
        .env("RUST_LOG", "info");
    if let Some(v) = origins {
        c.env(ENV, v);
    }
    c
}

/// Runs a relay that is expected to refuse to start (killed after 5 s otherwise).
fn refused(mut c: Command) -> Output {
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            child.kill().unwrap();
            let out = child.wait_with_output().unwrap();
            panic!("relay started: {}", String::from_utf8_lossy(&out.stdout));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

#[test]
fn relay_requires_allowed_origins() {
    for v in [None, Some(""), Some(" , "), Some(",")] {
        let out = refused(relay(v));
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{v:?}: {err}");
        assert!(
            err.contains(ENV) && err.contains("required") && err.contains("https://"),
            "{v:?}: {err}"
        );
    }
}

#[test]
fn relay_rejects_invalid_allowed_origin() {
    for bad in [
        "app.example",
        "http://app.example",
        "https://app.example/",
        "https://app.example/path",
        "https://app.example?q",
        "https://app.example#f",
        "https://user@app.example",
        "wss://app.example",
        "*",
        "null",
    ] {
        // Also when listed next to a valid origin: one bad entry refuses all.
        let out = refused(relay(Some(&format!("https://ok.example,{bad}"))));
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{bad}: {err}");
        assert!(
            err.contains(ENV) && err.contains(&format!("{bad:?}")),
            "{bad}: {err}"
        );
    }
}

/// Valid origins start the relay; they are normalized (lower case, no default
/// port) and deduplicated, and the canonical form is what browsers must send.
#[tokio::test]
async fn relay_starts_with_normalized_origins() {
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    let mut child = relay(Some(
        " HTTPS://App.Example:443 , http://localhost:5173,https://app.example",
    ))
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(Stdio::null())
    .spawn()
    .unwrap();
    let stdout = child.stdout.take().unwrap();
    let line = tokio::task::spawn_blocking(move || {
        BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
            .find(|l| l.contains("relay listening"))
    });
    let line = tokio::time::timeout(Duration::from_secs(10), line)
        .await
        .expect("relay did not start")
        .unwrap()
        .expect("relay exited");
    assert!(
        line.contains(r#"["https://app.example", "http://localhost:5173"]"#),
        "{line}"
    );
    let addr = line
        .split_whitespace()
        .find_map(|w| w.strip_prefix("addr="))
        .unwrap_or_else(|| panic!("{line}"))
        .to_string();
    let join = |origin: &str| {
        let mut req = format!("ws://{addr}/mailbox/0123456789abcdef0123456789abcdef")
            .into_client_request()
            .unwrap();
        req.headers_mut().insert("origin", origin.parse().unwrap());
        tokio_tungstenite::connect_async(req)
    };
    assert!(join("https://app.example").await.is_ok());
    match join("https://evil.example").await {
        Err(tokio_tungstenite::tungstenite::Error::Http(r)) => assert_eq!(r.status(), 403),
        other => panic!("expected 403, got {:?}", other.map(|_| ())),
    }
    child.kill().unwrap();
    child.wait().unwrap();
}
