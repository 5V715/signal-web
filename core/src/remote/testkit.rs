// SPDX-License-Identifier: AGPL-3.0-only

//! Native test harness: an in-process relay and vault server (on tokio worker
//! threads), a tokio-tungstenite [`MailboxTransport`], and helpers to run the
//! single-threaded browser side on a `LocalPool` with the runtime entered.

use super::MailboxTransport;
use crate::CoreError;
use crate::chat::Clock;
use async_trait::async_trait;
use container::Result as CResult;
use container::backend::{ContainerBackend, Etag, MemoryBackend, PutOutcome};
use container::engine::Container;
use futures::channel::mpsc;
use futures::lock::Mutex;
use futures::{SinkExt, StreamExt};
use std::cell::RefCell;
use std::net::SocketAddr;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};
use vault_proto::PairOffer;
use vault_server::{Approver, ServerConfig, SharedBackend, VaultServer};
use zeroize::Zeroizing;

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// Real-time [`Clock`] (tokio timers; the runtime must be entered).
#[derive(Clone, Copy, Default)]
pub(crate) struct TokioClock;

#[async_trait(?Send)]
impl Clock for TokioClock {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
    async fn sleep_ms(&self, ms: u64) {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
}

thread_local! {
    static OPEN: RefCell<Vec<mpsc::UnboundedSender<()>>> = const { RefCell::new(Vec::new()) };
    static FRAMES_SENT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Frames the browser side of this test thread has written to any mailbox.
pub(crate) fn frames_sent() -> usize {
    FRAMES_SENT.with(|f| f.get())
}

/// Simulate a network drop: close every mailbox socket this test opened.
pub(crate) fn sever_all() {
    OPEN.with(|o| {
        for tx in o.borrow().iter() {
            let _ = tx.unbounded_send(());
        }
    });
}

/// Mailbox socket over tokio-tungstenite.
pub(crate) struct TokioMailbox {
    sink: Mutex<Option<futures::stream::SplitSink<Ws, Message>>>,
    stream: Mutex<Option<futures::stream::SplitStream<Ws>>>,
    shutdown_tx: mpsc::UnboundedSender<()>,
    shutdown_rx: Mutex<mpsc::UnboundedReceiver<()>>,
    /// Frames sent (for assertions on what went over the wire).
    pub sent: Rc<RefCell<usize>>,
}

impl TokioMailbox {
    pub(crate) async fn open(url: &str) -> Result<Self, CoreError> {
        let (ws, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|e| CoreError::Network(format!("mailbox: {e}")))?;
        let (sink, stream) = ws.split();
        let (shutdown_tx, shutdown_rx) = mpsc::unbounded();
        OPEN.with(|o| o.borrow_mut().push(shutdown_tx.clone()));
        Ok(Self {
            sink: Mutex::new(Some(sink)),
            stream: Mutex::new(Some(stream)),
            shutdown_tx,
            shutdown_rx: Mutex::new(shutdown_rx),
            sent: Rc::default(),
        })
    }
}

#[async_trait(?Send)]
impl MailboxTransport for TokioMailbox {
    async fn send(&self, frame: &[u8]) -> Result<(), CoreError> {
        let mut g = self.sink.lock().await;
        let sink = g
            .as_mut()
            .ok_or_else(|| CoreError::Network("mailbox closed".into()))?;
        *self.sent.borrow_mut() += 1;
        FRAMES_SENT.with(|f| f.set(f.get() + 1));
        sink.send(Message::Binary(frame.to_vec().into()))
            .await
            .map_err(|e| CoreError::Network(format!("mailbox send: {e}")))
    }

    async fn recv(&self) -> Result<Option<Vec<u8>>, CoreError> {
        let mut g = self.stream.lock().await;
        let Some(stream) = g.as_mut() else {
            return Ok(None);
        };
        let mut shutdown = self.shutdown_rx.lock().await;
        loop {
            let next = stream.next();
            let stop = shutdown.next();
            futures::pin_mut!(next, stop);
            match futures::future::select(next, stop).await {
                futures::future::Either::Left((Some(Ok(Message::Binary(b))), _)) => {
                    return Ok(Some(b.to_vec()));
                }
                futures::future::Either::Left((Some(Ok(Message::Close(_))) | None, _))
                | futures::future::Either::Left((Some(Err(_)), _)) => return Ok(None),
                futures::future::Either::Left((Some(Ok(_)), _)) => {}
                futures::future::Either::Right(_) => {
                    // Dropping the halves closes the TCP connection.
                    *g = None;
                    if let Some(mut s) = self.sink.try_lock() {
                        *s = None;
                    }
                    return Ok(None);
                }
            }
        }
    }

    fn close(&self) {
        let _ = self.shutdown_tx.unbounded_send(());
    }
}

/// Container backend whose writes can be held back or made to fail.
#[derive(Default)]
pub(crate) struct Knobs {
    inner: MemoryBackend,
    pub hold: AtomicBool,
    pub fail: AtomicBool,
    pub writes_started: std::sync::atomic::AtomicUsize,
}

impl Knobs {
    async fn gate(&self) -> CResult<()> {
        self.writes_started.fetch_add(1, Ordering::SeqCst);
        while self.hold.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(container::Error::Io("injected".into()));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl ContainerBackend for Knobs {
    async fn get(&self, name: &str) -> CResult<Option<(Vec<u8>, Etag)>> {
        self.inner.get(name).await
    }
    async fn put_if_absent(&self, name: &str, data: &[u8]) -> CResult<PutOutcome> {
        self.gate().await?;
        self.inner.put_if_absent(name, data).await
    }
    async fn put_if_match(&self, name: &str, data: &[u8], etag: &Etag) -> CResult<PutOutcome> {
        self.gate().await?;
        self.inner.put_if_match(name, data, etag).await
    }
    async fn delete(&self, name: &str) -> CResult<()> {
        self.inner.delete(name).await
    }
    async fn list(&self, prefix: &str) -> CResult<Vec<String>> {
        self.inner.list(prefix).await
    }
}

/// Test approver: answers per `answer`, optionally after `hold` is released.
pub(crate) struct TestApprover {
    pub answer: AtomicBool,
    pub hold: AtomicBool,
    pub calls: StdMutex<Vec<(String, String)>>,
}

impl TestApprover {
    pub(crate) fn new(answer: bool) -> Self {
        Self {
            answer: AtomicBool::new(answer),
            hold: AtomicBool::new(false),
            calls: StdMutex::default(),
        }
    }
}

#[async_trait::async_trait]
impl Approver for TestApprover {
    async fn approve(&self, device_name: &str, sas: &str) -> bool {
        self.calls
            .lock()
            .unwrap()
            .push((device_name.into(), sas.into()));
        while self.hold.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.answer.load(Ordering::SeqCst)
    }
}

/// Relay + vault server on a tokio runtime.
pub(crate) struct Stack {
    pub rt: tokio::runtime::Runtime,
    pub addr: SocketAddr,
    pub server: VaultServer,
    pub approver: Arc<TestApprover>,
    pub knobs: Arc<Knobs>,
    _stop: oneshot::Sender<()>,
}

impl Stack {
    pub(crate) fn new() -> Self {
        Self::with_idle(Duration::from_secs(120))
    }

    /// `relay_idle`: the relay closes mailboxes idle for longer than this.
    pub(crate) fn with_idle(relay_idle: Duration) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (addr, stop) = rt.block_on(async {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let (tx, rx) = oneshot::channel::<()>();
            let cfg = relay::Config {
                static_dir: std::env::temp_dir(),
                idle_timeout: relay_idle,
                ..relay::Config::default()
            };
            tokio::spawn(relay::serve(l, Arc::new(cfg), async move {
                let _ = rx.await;
            }));
            (addr, tx)
        });
        let knobs = Arc::new(Knobs::default());
        let approver = Arc::new(TestApprover::new(true));
        let server = {
            let backend: SharedBackend = knobs.clone();
            let appr = approver.clone();
            rt.block_on(async move {
                let (c, _rk) = Container::create(backend).await.unwrap();
                VaultServer::new(c, Zeroizing::new([42u8; 32]), appr, ServerConfig::default())
                    .unwrap()
            })
        };
        Self {
            rt,
            addr,
            server,
            approver,
            knobs,
            _stop: stop,
        }
    }

    pub(crate) fn origin(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The phone scans the QR: dial the mailbox and serve the session.
    pub(crate) fn scan(&self, qr: &str) {
        let offer = PairOffer::from_qr(qr).expect("valid offer");
        let server = self.server.clone();
        self.rt.spawn(async move {
            if let Ok(h) = server.serve_offer(offer).await {
                let _ = h.finished().await;
            }
        });
    }
}

/// Wait (real time) until `cond` holds; panics after 10 s.
pub(crate) async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !cond() {
        assert!(start.elapsed() < Duration::from_secs(10), "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
