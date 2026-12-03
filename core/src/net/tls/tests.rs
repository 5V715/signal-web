// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, date_time_ymd};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection};
use std::sync::Arc;

struct Pki {
    ca_der: CertificateDer<'static>,
    leaf_der: CertificateDer<'static>,
    leaf_key: Vec<u8>,
}

fn make_ca() -> (rcgen::Certificate, KeyPair, CertificateParams) {
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "test ca");
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let k = KeyPair::generate().unwrap();
    let c = p.self_signed(&k).unwrap();
    (c, k, p)
}

fn pki_with(host: &str, expired: bool) -> Pki {
    let (ca, ca_key, ca_params) = make_ca();
    let issuer = Issuer::new(ca_params, ca_key);
    let mut p = CertificateParams::new(vec![host.to_string()]).unwrap();
    if expired {
        p.not_before = date_time_ymd(2020, 1, 1);
        p.not_after = date_time_ymd(2021, 1, 1);
    }
    let k = KeyPair::generate().unwrap();
    let leaf = p.signed_by(&k, &issuer).unwrap();
    Pki {
        ca_der: ca.der().clone(),
        leaf_der: leaf.der().clone(),
        leaf_key: k.serialize_der(),
    }
}

fn pki() -> Pki {
    pki_with("chat.signal.org", false)
}

fn server(p: &Pki, versions: &[&'static rustls::SupportedProtocolVersion]) -> ServerConnection {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![p.leaf_der.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(p.leaf_key.clone())),
        )
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    ServerConnection::new(Arc::new(cfg)).unwrap()
}

fn client(host: &str, p: &Pki) -> TlsStream {
    TlsStream::new(host, Roots::Custom(vec![p.ca_der.clone()])).unwrap()
}

/// Move bytes client->server. Returns Err if server rejected.
fn c2s(c: &mut TlsStream, s: &mut ServerConnection) -> std::io::Result<()> {
    let mut b = c.take_network();
    while !b.is_empty() {
        let n = s.read_tls(&mut &b[..])?;
        b.drain(..n);
        s.process_new_packets()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
    }
    Ok(())
}

fn s2c(s: &mut ServerConnection, c: &mut TlsStream) -> Result<()> {
    let mut out = Vec::new();
    while s.wants_write() {
        s.write_tls(&mut out).unwrap();
    }
    if out.is_empty() {
        return Ok(());
    }
    c.feed_network(&out)
}

/// Pump until handshake finishes or someone errors.
fn handshake(c: &mut TlsStream, s: &mut ServerConnection) -> Result<()> {
    for _ in 0..10 {
        if c2s(c, s).is_err() {
            // deliver the server's alert to the client, then stop
            let _ = s2c(s, c);
            return Err(CoreError::Network("server rejected".into()));
        }
        s2c(s, c)?;
        if !c.is_handshaking() && !s.is_handshaking() {
            // flush client's Finished etc.
            c2s(c, s).unwrap();
            return Ok(());
        }
    }
    panic!("handshake did not converge");
}

#[test]
fn handshake_and_echo_with_trusted_ca() {
    let p = pki();
    let mut c = client("chat.signal.org", &p);
    let mut s = server(&p, &[&rustls::version::TLS13]);
    assert!(c.is_handshaking());
    handshake(&mut c, &mut s).unwrap();
    assert!(!c.is_handshaking());
    assert_eq!(s.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert_eq!(s.server_name(), Some("chat.signal.org"));

    c.write_app(b"hello").unwrap();
    c2s(&mut c, &mut s).unwrap();
    let mut got = [0u8; 16];
    use std::io::{Read, Write};
    let n = s.reader().read(&mut got).unwrap();
    assert_eq!(&got[..n], b"hello");
    s.writer().write_all(b"world").unwrap();
    s2c(&mut s, &mut c).unwrap();
    assert_eq!(c.read_app().unwrap(), b"world");
    assert!(c.read_app().unwrap().is_empty());
}

#[test]
fn write_before_handshake_is_buffered_and_flushed() {
    let p = pki();
    let mut c = client("chat.signal.org", &p);
    let mut s = server(&p, &[&rustls::version::TLS13]);
    c.write_app(b"early").unwrap();
    handshake(&mut c, &mut s).unwrap();
    c2s(&mut c, &mut s).unwrap();
    use std::io::Read;
    let mut got = [0u8; 16];
    let n = s.reader().read(&mut got).unwrap();
    assert_eq!(&got[..n], b"early");
}

#[test]
fn rejects_untrusted_ca() {
    let p = pki();
    let other = pki(); // different CA
    let mut c = TlsStream::new("chat.signal.org", Roots::Custom(vec![other.ca_der])).unwrap();
    let mut s = server(&p, &[&rustls::version::TLS13]);
    assert!(handshake(&mut c, &mut s).is_err());
    // stream is dead afterwards
    assert!(c.feed_network(&[0x17, 3, 3, 0, 1, 0]).is_err());
    assert!(c.write_app(b"x").is_err());
}

#[test]
fn rejects_wrong_hostname() {
    let p = pki_with("evil.example.com", false);
    let mut c = client("chat.signal.org", &p);
    let mut s = server(&p, &[&rustls::version::TLS13]);
    assert!(handshake(&mut c, &mut s).is_err());
}

#[test]
fn rejects_expired_leaf() {
    let p = pki_with("chat.signal.org", true);
    let mut c = client("chat.signal.org", &p);
    let mut s = server(&p, &[&rustls::version::TLS13]);
    assert!(handshake(&mut c, &mut s).is_err());
}

#[test]
fn rejects_tls12_only_server() {
    let p = pki();
    let mut c = client("chat.signal.org", &p);
    let mut s = server(&p, &[&rustls::version::TLS12]);
    assert!(handshake(&mut c, &mut s).is_err());
}

#[test]
fn rejects_ip_literal_and_bad_host() {
    assert!(TlsStream::new("127.0.0.1", Roots::Signal).is_err());
    assert!(TlsStream::new("", Roots::Signal).is_err());
}

#[test]
fn signal_root_parses() {
    let store = signal_root_store().unwrap();
    assert_eq!(store.roots.len(), 2);
    assert!(TlsStream::new("chat.signal.org", Roots::Signal).is_ok());
    assert!(TlsStream::new("cdn.signal.org", Roots::Signal).is_ok());
}

#[test]
fn signal_root_does_not_trust_test_server() {
    let p = pki();
    let mut c = TlsStream::new("chat.signal.org", Roots::Signal).unwrap();
    let mut s = server(&p, &[&rustls::version::TLS13]);
    assert!(handshake(&mut c, &mut s).is_err());
}

#[test]
fn close_notify_vs_truncation() {
    use std::io::Write;
    // clean close
    let p = pki();
    let mut c = client("chat.signal.org", &p);
    let mut s = server(&p, &[&rustls::version::TLS13]);
    handshake(&mut c, &mut s).unwrap();
    s.writer().write_all(b"bye").unwrap();
    s.send_close_notify();
    s2c(&mut s, &mut c).unwrap();
    c.feed_eof().unwrap();
    assert_eq!(c.read_app().unwrap(), b"bye");
    assert!(c.is_closed());
    assert!(c.read_app().unwrap().is_empty());

    // truncation: data then EOF without close_notify
    let mut c = client("chat.signal.org", &p);
    let mut s = server(&p, &[&rustls::version::TLS13]);
    handshake(&mut c, &mut s).unwrap();
    s.writer().write_all(b"partial").unwrap();
    s2c(&mut s, &mut c).unwrap();
    c.feed_eof().unwrap();
    assert_eq!(c.read_app().unwrap(), b"partial");
    assert!(!c.is_closed());
    assert!(c.read_app().is_err(), "truncation must be an error");
    assert!(c.read_app().is_err(), "and stay an error");
}

/// Owner decision D1: the CDN hosts verify against Signal's root, never public CAs.
#[test]
fn cdn_hosts_use_signal_root() {
    for h in ["cdn.signal.org", "cdn2.signal.org", "cdn3.signal.org"] {
        let roots = roots_for_host(h).unwrap_or_else(|| panic!("{h} must be allowed"));
        let store = roots.store().unwrap();
        assert_eq!(
            store.roots.len(),
            2,
            "{h}: exactly Signal's two pinned roots"
        );
    }
}

#[test]
fn roots_for_host_mapping() {
    assert!(matches!(
        roots_for_host("chat.signal.org"),
        Some(Roots::Signal)
    ));
    assert!(matches!(
        roots_for_host("storage.signal.org"),
        Some(Roots::Signal)
    ));
    for h in ["cdn.signal.org", "cdn2.signal.org", "cdn3.signal.org"] {
        assert!(matches!(roots_for_host(h), Some(Roots::Signal)), "{h}");
    }
    for h in [
        "signal.org",
        "evil.signal.org",
        "chat.signal.org.evil.com",
        "xchat.signal.org",
        "CHAT.signal.org.",
        "",
        "cdn4.signal.org",
    ] {
        assert!(roots_for_host(h).is_none(), "{h}");
    }
}

fn established() -> (TlsStream, ServerConnection) {
    let p = pki();
    let mut c = client("chat.signal.org", &p);
    let mut s = server(&p, &[&rustls::version::TLS13]);
    handshake(&mut c, &mut s).unwrap();
    (c, s)
}

#[test]
fn large_record_burst() {
    use std::io::Write;
    let (mut c, mut s) = established();
    let payload: Vec<u8> = (0..256 * 1024u32).map(|i| (i % 251) as u8).collect();
    let mut wire = Vec::new();
    for chunk in payload.chunks(8192) {
        s.writer().write_all(chunk).unwrap();
        while s.wants_write() {
            s.write_tls(&mut wire).unwrap();
        }
    }
    assert!(wire.len() > payload.len());
    c.feed_network(&wire).unwrap(); // one call
    let mut got = Vec::new();
    loop {
        let part = c.read_app().unwrap();
        if part.is_empty() {
            break;
        }
        got.extend(part);
    }
    assert_eq!(got, payload);
}

#[test]
fn data_after_close_notify_is_specific_error() {
    let (mut c, mut s) = established();
    s.send_close_notify();
    s2c(&mut s, &mut c).unwrap();
    let e = c.feed_network(&[0x17, 3, 3, 0, 1, 0]).unwrap_err();
    assert!(e.to_string().contains("data after close_notify"), "{e}");
}

#[test]
fn write_rejected_after_close_or_eof_and_sticky() {
    // after peer close_notify
    let (mut c, mut s) = established();
    s.send_close_notify();
    s2c(&mut s, &mut c).unwrap();
    assert!(c.write_app(b"x").is_err());
    // after eof
    let (mut c, _s) = established();
    c.feed_eof().unwrap();
    assert!(c.write_app(b"x").is_err());
    // after local close_notify
    let (mut c, _s) = established();
    c.send_close_notify();
    assert!(c.write_app(b"x").is_err());
}

#[test]
fn write_beyond_outgoing_limit_fails_closed() {
    // Callers must take_network() after write_app; if they do not, the 1 MiB
    // buffer limit makes write_app return an error and kills the stream.
    let (mut c, _s) = established();
    let chunk = vec![0u8; 256 * 1024];
    let mut failed = false;
    for _ in 0..16 {
        if c.write_app(&chunk).is_err() {
            failed = true;
            break;
        }
    }
    assert!(failed);
    assert!(c.write_app(b"x").is_err(), "sticky");
    // draining between writes is fine
    let (mut c, _s) = established();
    for _ in 0..16 {
        c.write_app(&chunk).unwrap();
        let _ = c.take_network();
    }
}

#[test]
fn write_after_close_keeps_pending_plaintext_readable() {
    use std::io::Write;
    let (mut c, mut s) = established();
    s.writer().write_all(b"last words").unwrap();
    s.send_close_notify();
    s2c(&mut s, &mut c).unwrap();
    assert!(c.write_app(b"x").is_err());
    assert_eq!(c.read_app().unwrap(), b"last words");
    assert!(c.is_closed());
    assert!(c.read_app().unwrap().is_empty());
}

#[test]
fn real_failure_is_sticky_for_read_and_write() {
    let p = pki();
    let other = pki();
    let mut c = TlsStream::new("chat.signal.org", Roots::Custom(vec![other.ca_der])).unwrap();
    let mut s = server(&p, &[&rustls::version::TLS13]);
    assert!(handshake(&mut c, &mut s).is_err());
    assert!(c.read_app().is_err());
    assert!(c.write_app(b"x").is_err());
    assert!(c.feed_eof().is_err());
}
