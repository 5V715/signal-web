// SPDX-License-Identifier: AGPL-3.0-only

//! Native test harness for the Signal-dependent vault tests: signal-web's
//! relay (which mounts `vault-mailbox`) and a `vault-server` in process (on
//! tokio worker threads), `vault-client`'s tokio mailbox socket, and helpers to
//! run the single-threaded browser side on a `LocalPool` with the runtime
//! entered.

use crate::chat::Clock;
use async_trait::async_trait;
use futures::executor::LocalPool;
use std::cell::RefCell;
use std::future::Future;
use std::net::SocketAddr;
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use vault_client::native::TokioMailbox;
use vault_client::{ClientError, MailboxFactory, MailboxTransport};
use vault_container::Result as CResult;
use vault_container::backend::{ContainerBackend, Etag, MemoryBackend, PutOutcome};
use vault_container::engine::Container;
use vault_server::{
    ApprovalDecision, ApprovalRequest, Approver, ServerConfig, SharedBackend, VaultServer,
};

/// The page origin the native tests pair from (the browser passes
/// `self.location.origin`).
pub(crate) const TEST_ORIGIN: &str = "https://signal-web.test";

/// Probe in the client's activation hook (`Inner::activate`, test builds):
/// `entered` once the account was loaded, and it waits there while `hold`.
#[derive(Default)]
pub(crate) struct ActivationProbe {
    pub entered: std::cell::Cell<bool>,
    pub hold: std::cell::Cell<bool>,
}

thread_local! {
    pub(crate) static ACTIVATION: ActivationProbe = ActivationProbe::default();
}

/// Called at the end of `Inner::activate`.
pub(crate) async fn activation_probe(clock: &impl Clock) {
    ACTIVATION.with(|a| a.entered.set(true));
    while ACTIVATION.with(|a| a.hold.get()) {
        clock.sleep_ms(5).await;
    }
}

thread_local! {
    /// Probe at the start of the client's deactivation hook
    /// (`Inner::deactivate`, test builds): the vault's close waits there
    /// (before `Closed`) while `hold`.
    pub(crate) static DEACTIVATION: ActivationProbe = ActivationProbe::default();
}

/// Called at the start of `Inner::deactivate`.
pub(crate) async fn deactivation_probe(clock: &impl Clock) {
    DEACTIVATION.with(|a| a.entered.set(true));
    while DEACTIVATION.with(|a| a.hold.get()) {
        clock.sleep_ms(5).await;
    }
}

/// Run `f` on `pool` with the stack's tokio runtime entered.
pub(crate) fn run<F: Future>(pool: &mut LocalPool, st: &Stack, f: F) -> F::Output {
    let _g = st.rt.enter();
    pool.run_until(f)
}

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
    static OPEN: RefCell<Vec<Weak<TokioMailbox>>> = const { RefCell::new(Vec::new()) };
}

/// Simulate a network drop: close every mailbox socket this test thread opened.
pub(crate) fn sever_all() {
    OPEN.with(|o| {
        for m in o.borrow().iter().filter_map(Weak::upgrade) {
            m.close();
        }
    });
}

/// `vault-client`'s tokio mailbox socket, registered for [`sever_all`].
pub(crate) struct TestMailbox(Rc<TokioMailbox>);

#[async_trait(?Send)]
impl MailboxTransport for TestMailbox {
    async fn send(&self, frame: &[u8]) -> Result<(), ClientError> {
        self.0.send(frame).await
    }
    async fn recv(&self) -> Result<Option<Vec<u8>>, ClientError> {
        self.0.recv().await
    }
    fn close(&self) {
        self.0.close();
    }
}

/// Opens [`TestMailbox`]es.
#[derive(Clone, Copy, Default)]
pub(crate) struct TestMailboxes;

#[async_trait(?Send)]
impl MailboxFactory for TestMailboxes {
    type Mailbox = TestMailbox;
    async fn open_mailbox(&self, url: &str) -> Result<TestMailbox, ClientError> {
        let m = Rc::new(TokioMailbox::open(url).await?);
        OPEN.with(|o| o.borrow_mut().push(Rc::downgrade(&m)));
        Ok(TestMailbox(m))
    }
}

/// Container backend whose writes can be held back or made to fail.
#[derive(Default)]
pub(crate) struct Knobs {
    inner: MemoryBackend,
    pub hold: AtomicBool,
    pub fail: AtomicBool,
    pub writes_started: std::sync::atomic::AtomicUsize,
    /// Object deletes (garbage collection after commits and compaction).
    pub deletes: std::sync::atomic::AtomicUsize,
}

impl Knobs {
    /// Every write and delete that reached the storage so far.
    pub(crate) fn mutations(&self) -> usize {
        self.writes_started.load(Ordering::SeqCst) + self.deletes.load(Ordering::SeqCst)
    }
}

impl Knobs {
    async fn gate(&self) -> CResult<()> {
        self.writes_started.fetch_add(1, Ordering::SeqCst);
        while self.hold.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(vault_container::Error::Io("injected".into()));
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
        self.deletes.fetch_add(1, Ordering::SeqCst);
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
    /// (device name, SAS) per prompt.
    pub calls: StdMutex<Vec<(String, String)>>,
    /// (app id, origin) the vault showed per prompt.
    pub bindings: StdMutex<Vec<(String, String)>>,
}

impl TestApprover {
    pub(crate) fn new(answer: bool) -> Self {
        Self {
            answer: AtomicBool::new(answer),
            hold: AtomicBool::new(false),
            calls: StdMutex::default(),
            bindings: StdMutex::default(),
        }
    }
}

#[async_trait::async_trait]
impl Approver for TestApprover {
    async fn approve(&self, req: &ApprovalRequest<'_>) -> ApprovalDecision {
        self.calls
            .lock()
            .unwrap()
            .push((req.device_name.into(), req.sas.into()));
        self.bindings
            .lock()
            .unwrap()
            .push((req.app_id.into(), req.origin.into()));
        while self.hold.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // A vault that is already unlocked: `true` approves with nothing to unlock.
        self.answer.load(Ordering::SeqCst).into()
    }
}

/// signal-web relay (with the mounted mailbox) + vault server on a tokio runtime.
pub(crate) struct Stack {
    pub rt: tokio::runtime::Runtime,
    pub addr: SocketAddr,
    pub server: VaultServer,
    pub approver: Arc<TestApprover>,
    pub knobs: Arc<Knobs>,
    _stop: oneshot::Sender<()>,
}

impl Stack {
    /// A vault bound to signal-web at [`TEST_ORIGIN`].
    pub(crate) fn new() -> Self {
        Self::with_idle(Duration::from_secs(120))
    }

    /// A vault created for another app id or origin.
    pub(crate) fn bound_to(app_id: &str, origin: &str) -> Self {
        Self::build(Duration::from_secs(120), app_id, origin)
    }

    /// `relay_idle`: the relay closes mailboxes (and tunnels) idle for longer
    /// than this.
    pub(crate) fn with_idle(relay_idle: Duration) -> Self {
        Self::build(relay_idle, crate::client::APP_ID, TEST_ORIGIN)
    }

    fn build(relay_idle: Duration, app_id: &str, origin: &str) -> Self {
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
                let (c, _rk) = Container::create(backend, app_id, origin).await.unwrap();
                VaultServer::new(c, appr, ServerConfig::default()).unwrap()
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
}

/// Wait (real time) until `cond` holds; panics after 10 s.
pub(crate) async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !cond() {
        assert!(start.elapsed() < Duration::from_secs(10), "timeout: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
