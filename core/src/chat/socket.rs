// SPDX-License-Identifier: AGPL-3.0-only

//! Async composition of the chat stack: transport bytes -> TLS -> HTTP upgrade ->
//! WebSocket -> [`ChatConnection`]. Single-threaded and runtime-agnostic: the
//! caller spawns [`ChatDriver::run`] on whatever executor it has.

use super::{ChatConnection, ChatEvent};
use crate::CoreError;
use crate::net::http::ResponseParser;
use crate::net::tls::{Roots, TlsStream, roots_for_host};
use crate::net::ws::{self, Codec, Frame};
use async_trait::async_trait;
use futures::channel::{mpsc, oneshot};
use futures::{FutureExt, StreamExt};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

/// Largest slice handed to the ws codec per `push`.
const PUSH_CHUNK: usize = 1024 * 1024;
/// Largest plaintext handed to TLS per `write_app` (TLS caps queued output at 1 MiB).
const WRITE_CHUNK: usize = 256 * 1024;
/// Largest ciphertext fed to TLS per `feed_network`, so plaintext stays bounded.
const FEED_CHUNK: usize = 256 * 1024;
const REQUEST_TIMEOUT_MS: u64 = 30_000;

fn closed() -> CoreError {
    CoreError::Network("chat closed".into())
}

/// Raw byte pipe to the server (e.g. the relay tunnel).
#[async_trait(?Send)]
pub trait Transport {
    async fn send(&self, data: &[u8]) -> Result<(), CoreError>;
    /// `None` means the tunnel is closed.
    async fn recv(&self) -> Result<Option<Vec<u8>>, CoreError>;
    /// Bytes `send` accepted that have not yet gone out to the network
    /// (a browser WebSocket's `bufferedAmount`). A transport whose `send`
    /// completes only once its bytes are out has none (the default). Used
    /// for backpressure by the attachment upload ([`crate::upload`]).
    fn buffered(&self) -> u64 {
        0
    }
    /// Whether the pipe is still open for sending (a browser WebSocket in
    /// state `OPEN`). A closed one keeps its [`Self::buffered`] count, so
    /// a waiting writer must look here too. Default: open (a closed
    /// transport shows in `send` and `recv`).
    fn is_open(&self) -> bool {
        true
    }
}

/// Time source; injectable so timers are testable and wasm-friendly.
#[async_trait(?Send)]
pub trait Clock {
    fn now_ms(&self) -> u64;
    async fn sleep_ms(&self, ms: u64);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingRequest {
    pub id: u64,
    pub verb: String,
    pub path: String,
    pub headers: Vec<String>,
    pub body: Vec<u8>,
}

pub type IncomingStream = mpsc::UnboundedReceiver<IncomingRequest>;

/// Called with the headers of every response the server sends (our
/// requests and keepalives), see [`Chat::on_response_headers`].
type HeadersHook = Rc<RefCell<Option<Box<dyn Fn(&[String])>>>>;

enum Command {
    Request {
        verb: String,
        path: String,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
        reply: oneshot::Sender<Result<Response, CoreError>>,
    },
    Respond {
        id: u64,
        status: u16,
    },
    Close {
        done: oneshot::Sender<()>,
    },
}

/// Cheap clonable handle to a running chat connection.
#[derive(Clone)]
pub struct Chat {
    cmd: mpsc::UnboundedSender<Command>,
    clock: Rc<dyn Clock>,
    incoming: Rc<RefCell<Option<IncomingStream>>>,
    headers_hook: HeadersHook,
}

impl Chat {
    /// Call `f` with the headers of every response from now on, keepalive
    /// answers included (their `X-Signal-Timestamp` gives Signal's time on
    /// a connection that has no pushes). Replaces an earlier hook.
    pub fn on_response_headers(&self, f: impl Fn(&[String]) + 'static) {
        *self.headers_hook.borrow_mut() = Some(Box::new(f));
    }

    /// Send a request and await its response (30 s timeout).
    pub async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        self.request_with_timeout(verb, path, headers, body, REQUEST_TIMEOUT_MS)
            .await
    }

    /// [`Self::request`] with its own timeout (long polls).
    pub async fn request_with_timeout(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
        timeout_ms: u64,
    ) -> Result<Response, CoreError> {
        let (reply, rx) = oneshot::channel();
        self.cmd
            .unbounded_send(Command::Request {
                verb: verb.into(),
                path: path.into(),
                headers,
                body,
                reply,
            })
            .map_err(|_| closed())?;
        let mut rx = rx.fuse();
        let mut timeout = self.clock.sleep_ms(timeout_ms).fuse();
        futures::select_biased! {
            r = rx => r.unwrap_or_else(|_| Err(closed())),
            _ = timeout => Err(CoreError::Network("request timed out".into())),
        }
    }

    /// Take the stream of server-initiated requests (first caller only).
    pub fn incoming(&self) -> Option<IncomingStream> {
        self.incoming.borrow_mut().take()
    }

    /// Answer a server request received via [`Self::incoming`]. Resolves once
    /// the ack is queued for the driver, not when it has been written; if the
    /// connection dies first the server may redeliver, so handlers must
    /// tolerate duplicates.
    pub async fn respond(&self, id: u64, status: u16) -> Result<(), CoreError> {
        self.cmd
            .unbounded_send(Command::Respond { id, status })
            .map_err(|_| closed())
    }

    /// Close the WebSocket (1000) and TLS session, resolving when the driver
    /// has finished (or was already gone).
    pub async fn close(&self) {
        let (done, rx) = oneshot::channel();
        if self.cmd.unbounded_send(Command::Close { done }).is_ok() {
            let _ = rx.await;
        }
    }
}

struct Core {
    tls: TlsStream,
    codec: Codec,
    conn: ChatConnection,
    pending: HashMap<u64, oneshot::Sender<Result<Response, CoreError>>>,
    incoming: mpsc::UnboundedSender<IncomingRequest>,
    headers_hook: HeadersHook,
}

/// The single future that pumps the connection; the caller must spawn
/// [`ChatDriver::run`]. When it ends, pending requests fail and the incoming
/// stream ends.
pub struct ChatDriver<T: Transport, C: Clock> {
    transport: T,
    clock: Rc<C>,
    core: Core,
    cmd_rx: mpsc::UnboundedReceiver<Command>,
}

async fn flush<T: Transport>(tls: &mut TlsStream, transport: &T) -> Result<(), CoreError> {
    let out = tls.take_network();
    if out.is_empty() {
        return Ok(());
    }
    transport.send(&out).await
}

/// Handshake over `transport` and return the handle plus the driver future.
///
/// There is no handshake timeout here: the caller should race this future
/// against a [`Clock`] timer and drop it on expiry. A 401/403 answer to the
/// upgrade is [`CoreError::AuthFailed`].
pub async fn connect<T: Transport, C: Clock + 'static>(
    transport: T,
    clock: C,
    host: &str,
    path: &str,
    headers: &[(String, String)],
) -> Result<(Chat, ChatDriver<T, C>), CoreError> {
    let roots = roots_for_host(host)
        .ok_or_else(|| CoreError::Network(format!("refusing unknown host {host}")))?;
    connect_inner(transport, clock, host, path, headers, roots).await
}

#[cfg(test)]
pub(crate) async fn connect_with_roots<T: Transport, C: Clock + 'static>(
    transport: T,
    clock: C,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    roots: Roots,
) -> Result<(Chat, ChatDriver<T, C>), CoreError> {
    connect_inner(transport, clock, host, path, headers, roots).await
}

async fn connect_inner<T: Transport, C: Clock + 'static>(
    transport: T,
    clock: C,
    host: &str,
    path: &str,
    headers: &[(String, String)],
    roots: Roots,
) -> Result<(Chat, ChatDriver<T, C>), CoreError> {
    let mut tls = TlsStream::new(host, roots)?;
    let extra: Vec<(&str, &str)> = headers
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    let (req, key) = ws::client_handshake(host, path, &extra)?;
    tls.write_app(&req)?;
    let mut parser = ResponseParser::new();
    let resp = loop {
        flush(&mut tls, &transport).await?;
        let Some(data) = transport.recv().await? else {
            return Err(CoreError::Network("tunnel closed during handshake".into()));
        };
        tls.feed_network(&data)?;
        let plain = tls.read_app()?;
        if !plain.is_empty()
            && let Some(r) = parser.push(&plain)?
        {
            break r;
        }
    };
    flush(&mut tls, &transport).await?;
    if matches!(resp.status, 401 | 403) {
        return Err(CoreError::AuthFailed(resp.status));
    }
    ws::verify_accept(&resp, &key)?;
    let mut codec = Codec::new();
    let surplus = parser.take_remaining();
    for chunk in surplus.chunks(PUSH_CHUNK) {
        codec.push(chunk)?;
    }

    let (cmd_tx, cmd_rx) = mpsc::unbounded();
    let (inc_tx, inc_rx) = mpsc::unbounded();
    let clock = Rc::new(clock);
    let conn = ChatConnection::new(clock.now_ms());
    let dyn_clock: Rc<dyn Clock> = clock.clone();
    let headers_hook = HeadersHook::default();
    let chat = Chat {
        cmd: cmd_tx,
        clock: dyn_clock,
        incoming: Rc::new(RefCell::new(Some(inc_rx))),
        headers_hook: headers_hook.clone(),
    };
    let driver = ChatDriver {
        transport,
        clock,
        core: Core {
            tls,
            codec,
            conn,
            pending: HashMap::new(),
            incoming: inc_tx,
            headers_hook,
        },
        cmd_rx,
    };
    Ok((chat, driver))
}

enum Wake<R> {
    Net(R),
    Cmd(Option<Command>),
    Tick,
}

impl Core {
    async fn send_frame<T: Transport>(&mut self, t: &T, f: &Frame) -> Result<(), CoreError> {
        let bytes = self.codec.encode(f)?;
        for chunk in bytes.chunks(WRITE_CHUNK) {
            self.tls.write_app(chunk)?;
            flush(&mut self.tls, t).await?;
        }
        Ok(())
    }

    /// Decode and act on every complete ws frame. Ok(true) = peer closed.
    async fn drain_frames<T: Transport>(&mut self, t: &T) -> Result<bool, CoreError> {
        while let Some(frame) = self.codec.next()? {
            match frame {
                Frame::Ping(p) => self.send_frame(t, &Frame::Pong(p)).await?,
                Frame::Pong(_) | Frame::Text(_) => {}
                Frame::Close(_) => {
                    // Best-effort echo; the connection is finished either way.
                    let _ = self.send_frame(t, &Frame::Close(Some(1000))).await;
                    self.tls.send_close_notify();
                    let _ = flush(&mut self.tls, t).await;
                    return Ok(true);
                }
                bin @ Frame::Binary(_) => {
                    for ev in self.conn.on_frame(bin) {
                        self.dispatch(ev)?;
                    }
                }
            }
        }
        Ok(false)
    }

    fn report_headers(&self, headers: &[String]) {
        if let Some(f) = self.headers_hook.borrow().as_ref() {
            f(headers);
        }
    }

    fn dispatch(&mut self, ev: ChatEvent) -> Result<(), CoreError> {
        match ev {
            ChatEvent::Response {
                id,
                status,
                headers,
                body,
            } => {
                self.report_headers(&headers);
                if let Some(tx) = self.pending.remove(&id) {
                    let _ = tx.send(Ok(Response {
                        status,
                        headers,
                        body,
                    }));
                }
            }
            ChatEvent::Request {
                id,
                verb,
                path,
                headers,
                body,
            } => {
                let _ = self.incoming.unbounded_send(IncomingRequest {
                    id,
                    verb,
                    path,
                    headers,
                    body,
                });
            }
            ChatEvent::KeepaliveAnswered { headers } => self.report_headers(&headers),
            ChatEvent::Malformed(m) => return Err(CoreError::Protocol(format!("chat: {m}"))),
        }
        Ok(())
    }

    /// Handle bytes from the tunnel. Ok(true) = peer closed the chat.
    async fn on_network<T: Transport>(
        &mut self,
        t: &T,
        data: Option<Vec<u8>>,
    ) -> Result<bool, CoreError> {
        let Some(data) = data else {
            self.tls.feed_eof()?;
            // Drain whatever was buffered; a truncation surfaces as an error here.
            let plain = self.tls.read_app()?;
            let closed = self.push_and_drain(t, &plain).await?;
            let _ = flush(&mut self.tls, t).await;
            return if closed || self.tls.is_closed() {
                Ok(true)
            } else {
                Err(CoreError::Network("tunnel closed".into()))
            };
        };
        for slice in data.chunks(FEED_CHUNK) {
            self.tls.feed_network(slice)?;
            let plain = self.tls.read_app()?;
            flush(&mut self.tls, t).await?;
            if self.push_and_drain(t, &plain).await? {
                return Ok(true);
            }
        }
        Ok(self.tls.is_closed())
    }

    /// Push plaintext into the codec in <= 1 MiB chunks, handling frames after
    /// each chunk. Ok(true) = peer closed the chat.
    async fn push_and_drain<T: Transport>(
        &mut self,
        t: &T,
        plain: &[u8],
    ) -> Result<bool, CoreError> {
        for chunk in plain.chunks(PUSH_CHUNK) {
            self.codec.push(chunk)?;
            if self.drain_frames(t).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn on_command<T: Transport>(&mut self, t: &T, cmd: Command) -> Result<bool, CoreError> {
        match cmd {
            Command::Request {
                verb,
                path,
                headers,
                body,
                reply,
            } => {
                let (id, frame) = self.conn.send_request(&verb, &path, headers, body);
                match self.send_frame(t, &frame).await {
                    Ok(()) => {
                        self.pending.insert(id, reply);
                    }
                    Err(e) => {
                        let _ = reply.send(Err(CoreError::Network(format!("send failed: {e}"))));
                        return Err(e);
                    }
                }
            }
            Command::Respond { id, status } => {
                let f = self.conn.respond(id, status);
                self.send_frame(t, &f).await?;
            }
            Command::Close { done } => {
                let r = self.send_frame(t, &Frame::Close(Some(1000))).await;
                self.tls.send_close_notify();
                let r2 = flush(&mut self.tls, t).await;
                let _ = done.send(());
                r?;
                r2?;
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl<T: Transport, C: Clock> ChatDriver<T, C> {
    pub async fn run(self) -> Result<(), CoreError> {
        let ChatDriver {
            transport,
            clock,
            mut core,
            mut cmd_rx,
        } = self;
        let t = &transport;
        // Frames that arrived together with the 101 response.
        if core.drain_frames(t).await? {
            return Ok(());
        }
        let mut recv = t.recv().fuse();
        loop {
            core.pending.retain(|_, tx| !tx.is_canceled());
            let now = clock.now_ms();
            if core.conn.keepalive_timed_out(now) {
                return Err(CoreError::Network("keepalive timeout".into()));
            }
            if let Some(f) = core.conn.keepalive_due(now) {
                core.send_frame(t, &f).await?;
            }
            let wake = {
                let mut sleep = clock.sleep_ms(core.conn.next_wakeup_ms(now)).fuse();
                futures::select_biased! {
                    // Commands first: acks and requests must not starve behind a
                    // long run of ready network input.
                    c = cmd_rx.next() => Wake::Cmd(c),
                    r = recv => Wake::Net(r),
                    _ = sleep => Wake::Tick,
                }
            };
            match wake {
                Wake::Tick => {}
                Wake::Net(r) => {
                    recv = t.recv().fuse();
                    if core.on_network(t, r?).await? {
                        return Ok(());
                    }
                }
                Wake::Cmd(Some(c)) => {
                    if core.on_command(t, c).await? {
                        return Ok(());
                    }
                }
                Wake::Cmd(None) => {
                    // Every handle dropped: shut down cleanly.
                    core.tls.send_close_notify();
                    let _ = flush(&mut core.tls, t).await;
                    return Ok(());
                }
            }
        }
    }
}
