// SPDX-License-Identifier: AGPL-3.0-only

//! One HTTPS response over a relay-tunnel transport, shared by the CDN
//! download ([`crate::cdn`]), the group state fetch
//! ([`crate::groups::fetch`]) and the attachment upload
//! ([`crate::upload`], which completes the [`handshake`] first and then
//! streams its request body with [`flush`]).
//!
//! [`read_response`] flushes pending TLS output, reads from the transport
//! (an idle timeout bounds each wait), feeds TLS in bounded chunks and the
//! plaintext to a [`ResponseParser`] until one response is complete. A
//! tunnel or TLS close before that is an error (truncation is never a
//! response). Decrypted plaintext chunks are held in zeroized buffers.
//! Every error is a [`CoreError::Network`] with the caller's fixed labels
//! ([`Labels`]): never response bytes.

use futures::FutureExt;
use zeroize::Zeroizing;

use crate::CoreError;
use crate::chat::{Clock, Transport};
use crate::net::http::{Response, ResponseParser};
use crate::net::tls::TlsStream;

/// Largest ciphertext fed to TLS per `feed_network`, so plaintext stays bounded.
pub(crate) const FEED_CHUNK: usize = 256 * 1024;

/// Fixed error texts of one caller: `"{prefix}: {msg}"`.
#[derive(Clone, Copy)]
pub(crate) struct Labels {
    pub prefix: &'static str,
    /// Message of an idle timeout.
    pub idle: &'static str,
    /// Message of a passed [`Hooks::deadline`].
    pub deadline: &'static str,
}

impl Labels {
    pub(crate) fn err(&self, msg: &str) -> CoreError {
        CoreError::Network(format!("{}: {msg}", self.prefix))
    }
}

/// A deadline hook: a local clock time (ms), or none yet.
pub(crate) type DeadlineFn<'a> = &'a dyn Fn(&ResponseParser) -> Option<u64>;

/// Optional callbacks of [`read_response`].
#[derive(Default, Clone, Copy)]
pub(crate) struct Hooks<'a> {
    /// Called after each plaintext piece with the response bytes (head and
    /// body) received so far.
    pub on_bytes: Option<&'a dyn Fn(u64)>,
    /// May name a local clock time (ms) past which arriving bytes end the
    /// read with [`Labels::deadline`] (a stall ends it via the idle timeout).
    pub deadline: Option<DeadlineFn<'a>>,
}

/// Write out what TLS has queued.
pub(crate) async fn flush<T: Transport>(
    tls: &mut TlsStream,
    transport: &T,
) -> Result<(), CoreError> {
    let out = tls.take_network();
    if out.is_empty() {
        return Ok(());
    }
    transport.send(&out).await
}

/// Drive the TLS handshake to completion before any request is written
/// (rustls holds at most 1 MiB of plaintext until then, so a large request
/// body can only be streamed afterwards). Each wait for bytes is bounded by
/// `idle_ms`; a tunnel close is an error.
pub(crate) async fn handshake<T: Transport, C: Clock>(
    tls: &mut TlsStream,
    transport: &T,
    clock: &C,
    idle_ms: u64,
    labels: &Labels,
) -> Result<(), CoreError> {
    while tls.is_handshaking() {
        flush(tls, transport).await?;
        let Some(data) = recv_idle(transport, clock, idle_ms, labels).await? else {
            return Err(labels.err("tunnel closed during the TLS handshake"));
        };
        for chunk in data.chunks(FEED_CHUNK) {
            tls.feed_network(chunk)?;
        }
    }
    // The client's Finished.
    flush(tls, transport).await
}

/// `transport.recv()`, failing after `idle_ms` without bytes.
async fn recv_idle<T: Transport, C: Clock>(
    transport: &T,
    clock: &C,
    idle_ms: u64,
    labels: &Labels,
) -> Result<Option<Vec<u8>>, CoreError> {
    let recv = transport.recv().fuse();
    let idle = clock.sleep_ms(idle_ms).fuse();
    futures::pin_mut!(recv, idle);
    futures::select_biased! {
        r = recv => r,
        _ = idle => Err(labels.err(labels.idle)),
    }
}

/// Read one response (see the module docs); each wait for bytes is bounded
/// by `idle_ms`.
pub(crate) async fn read_response<T: Transport, C: Clock>(
    tls: &mut TlsStream,
    transport: &T,
    clock: &C,
    parser: &mut ResponseParser,
    idle_ms: u64,
    labels: &Labels,
    hooks: Hooks<'_>,
) -> Result<Response, CoreError> {
    read_response_from(tls, transport, clock, parser, idle_ms, labels, hooks, None).await
}

/// [`read_response`] whose first response plaintext, `first`, the caller
/// already decrypted (an answer that came while it was writing).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn read_response_from<T: Transport, C: Clock>(
    tls: &mut TlsStream,
    transport: &T,
    clock: &C,
    parser: &mut ResponseParser,
    idle_ms: u64,
    labels: &Labels,
    hooks: Hooks<'_>,
    first: Option<Zeroizing<Vec<u8>>>,
) -> Result<Response, CoreError> {
    let mut received: u64 = 0;
    if let Some(plain) = first.filter(|p| !p.is_empty()) {
        received = plain.len() as u64;
        if let Some(f) = hooks.on_bytes {
            f(received);
        }
        if let Some(r) = parser.push(&plain)? {
            return Ok(r);
        }
        // As in the loop below: a passed deadline, or a server that has
        // already closed TLS, ends the read now (no wait for more bytes).
        if let Some(deadline) = hooks.deadline
            && deadline(parser).is_some_and(|d| clock.now_ms() > d)
        {
            return Err(labels.err(labels.deadline));
        }
        if tls.is_closed() {
            return Err(labels.err("server closed before the response was complete"));
        }
    }
    loop {
        flush(tls, transport).await?;
        let Some(data) = recv_idle(transport, clock, idle_ms, labels).await? else {
            // Plaintext still buffered before the EOF may finish the
            // response; otherwise read_app reports truncation.
            tls.feed_eof()?;
            let plain = Zeroizing::new(tls.read_app()?);
            if !plain.is_empty()
                && let Some(r) = parser.push(&plain)?
            {
                return Ok(r);
            }
            tls.read_app()?;
            return Err(labels.err("tunnel closed before the response was complete"));
        };
        for chunk in data.chunks(FEED_CHUNK) {
            tls.feed_network(chunk)?;
            let plain = Zeroizing::new(tls.read_app()?);
            if plain.is_empty() {
                continue;
            }
            received = received.saturating_add(plain.len() as u64);
            if let Some(f) = hooks.on_bytes {
                f(received);
            }
            if let Some(r) = parser.push(&plain)? {
                return Ok(r);
            }
            if let Some(deadline) = hooks.deadline
                && deadline(parser).is_some_and(|d| clock.now_ms() > d)
            {
                return Err(labels.err(labels.deadline));
            }
        }
        if tls.is_closed() {
            return Err(labels.err("server closed before the response was complete"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::http::ResponseParser;
    use crate::net::tls::Roots;
    use crate::testutil::{FakeClock, FakeServer, Pipe, make_pki, pipe};
    use futures::executor::LocalPool;
    use futures::task::LocalSpawnExt;

    const L: Labels = Labels {
        prefix: "test",
        idle: "idle",
        deadline: "too late",
    };

    /// A client TLS stream that sent a request and got `answer` back in
    /// one chunk (with `close`, followed by a close_notify in that chunk);
    /// the server keeps the tunnel open. The stream, the transport and
    /// the plaintext the caller decrypted from that chunk (as the upload
    /// does with an early answer).
    fn answered(
        pool: &mut LocalPool,
        clock: &FakeClock,
        answer: &'static [u8],
        close: bool,
    ) -> (TlsStream, Pipe, Zeroizing<Vec<u8>>) {
        let host = "cdn2.signal.org";
        let pki = make_pki(host);
        let roots = Roots::Custom(vec![pki.ca_der.clone()]);
        let (c, srv) = pipe();
        pool.spawner()
            .spawn_local(async move {
                let mut s = FakeServer::new(&pki, srv);
                s.read_http_head().await;
                s.hold();
                s.write_plain(answer);
                if close {
                    s.close_notify();
                }
                s.release();
                futures::future::pending::<()>().await;
            })
            .unwrap();
        let mut tls = TlsStream::new(host, roots).unwrap();
        let plain = pool.run_until(async {
            handshake(&mut tls, &c, clock, 30_000, &L).await.unwrap();
            tls.write_app(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
            flush(&mut tls, &c).await.unwrap();
            let mut plain = Zeroizing::new(Vec::new());
            while plain.is_empty() {
                let data = c.recv().await.unwrap().unwrap();
                tls.feed_network(&data).unwrap();
                plain.extend_from_slice(&tls.read_app().unwrap());
            }
            plain
        });
        (tls, c, plain)
    }

    #[test]
    fn a_close_with_the_first_bytes_ends_the_read() {
        let mut pool = LocalPool::new();
        let clock = FakeClock::default();
        let (mut tls, c, plain) =
            answered(&mut pool, &clock, b"HTTP/1.1 200 OK\r\nContent-Le", true);
        assert!(tls.is_closed());
        let mut parser = ResponseParser::with_body_limits(1024, 1024);
        let r = read_response_from(
            &mut tls,
            &c,
            &clock,
            &mut parser,
            30_000,
            &L,
            Hooks::default(),
            Some(plain),
        )
        .now_or_never()
        .expect("waited for bytes after the server closed");
        assert_eq!(
            r.unwrap_err().to_string(),
            "network error: test: server closed before the response was complete"
        );
    }

    #[test]
    fn a_passed_deadline_is_checked_after_the_first_bytes() {
        let mut pool = LocalPool::new();
        let clock = FakeClock::default();
        clock.advance(10);
        let (mut tls, c, plain) =
            answered(&mut pool, &clock, b"HTTP/1.1 200 OK\r\nContent-Le", false);
        let mut parser = ResponseParser::with_body_limits(1024, 1024);
        let past = |_: &ResponseParser| Some(1);
        let hooks = Hooks {
            on_bytes: None,
            deadline: Some(&past),
        };
        let r = read_response_from(
            &mut tls,
            &c,
            &clock,
            &mut parser,
            30_000,
            &L,
            hooks,
            Some(plain),
        )
        .now_or_never()
        .expect("waited for bytes past the deadline");
        assert_eq!(r.unwrap_err().to_string(), "network error: test: too late");
    }
}
