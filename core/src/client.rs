// SPDX-License-Identifier: AGPL-3.0-only

//! Target-independent client orchestration: the encrypted store, device
//! linking, the authenticated connection loop and sending, composed from the
//! protocol modules. The wasm layer (`crate::wasm`, wasm32 only) adds a browser
//! [`TransportFactory`] (WebSockets to the relay: tunnels and the vault
//! mailbox) and a `setTimeout` [`Clock`]. All state lives in the vault: the
//! browser store is a transparent [`EncryptedStore`] over [`RemoteBackend`]
//! ([`Client::pair`]); there is no local persistence and no passphrase.
//!
//! # Linking ([`Client::start_linking`])
//!
//! Mirrors Signal-Desktop (`AccountManager.registerAsLinkedDevice`,
//! `WebAPI.linkDevice`, `SocketManager`):
//!
//! 1. Provisioning socket `chat.signal.org` `/v1/websocket/provisioning/`:
//!    [`Provisioner`] turns the server's address into the `sgnl://linkdevice`
//!    URL (`onUrl`), then decrypts the primary's envelope.
//! 2. `PUT /v1/devices/link` over an *unauthenticated* chat socket
//!    (`/v1/websocket/`), credentials in the request's `Authorization` header
//!    (Desktop: `_withNewCredentials` logs out, so `SocketManager.fetch` uses
//!    the unauthenticated socket and forwards the header).
//! 3. The signed pre-keys and last-resort Kyber keys are stored, then the
//!    account (its presence means "linked").
//! 4. Over an authenticated socket, 100 one-time EC + Kyber pre-keys are
//!    uploaded for the ACI and (when the account has a number) the PNI
//!    (Desktop `registerKeys` right after linking). An upload failure does not
//!    fail linking: the account exists server-side, and [`Client::connect`]
//!    refills missing keys.
//!
//! The post-link sync requests (contacts, configuration, blocked, and keys
//! when no account entropy pool was provisioned) are sent on the first
//! authenticated connection, as Desktop does (`postRegistrationSyncsStatus`),
//! and retried on later connections until they all went out.
//!
//! # Connection ([`Client::connect`])
//!
//! Authenticated socket `/v1/websocket/` with `Authorization: Basic
//! base64(aci.deviceId:password)`, `X-Signal-Receive-Stories: false` and
//! `User-Agent` (libsignal-net's auth headers). Each handshake is raced
//! with a 30 s timeout; reconnects use [`Backoff`] (1 s doubling to 60 s,
//! reset after a successful connection). Server pushes:
//! - `PUT /api/v1/message`: [`Receiver::handle`]; on `Ok` the events are
//!   emitted and the request acked 200. On `Err` (storage) it is not acked:
//!   the server redelivers it after reconnecting.
//! - `PUT /api/v1/queue/empty`: ack 200 and emit `{"type":"queueEmpty"}`.
//! - anything else: ack 200 (Desktop answers every non-message request so).
//!
//! A 401/403 on the upgrade means the device was unlinked:
//! [`Receiver::on_auth_failure`] wipes the store, `{"type":"unlinked"}` is
//! emitted, and the client drops every store handle and stops.
//!
//! After each connect the pre-key counts are checked (`GET /v2/keys?identity=`)
//! and a fresh batch of 100 uploaded for each kind below 10 (Desktop
//! `maybeUpdateKeys`), with ids continuing from the stored counters.

use crate::CoreError;
use crate::account::{
    self, Account, IdentityKind, LinkKeys, PRE_KEY_BATCH, basic_auth_header,
    link_basic_auth_header, link_request_body,
};
use crate::chat::{
    Backoff, Chat, ChatDriver, ChatEvent, Clock, IncomingRequest, IncomingStream, Transport,
};
use crate::model::{Conversation, Event, Message};
use crate::provision::{ProvisionData, ProvisionStep, Provisioner, SystemRng, proto as sp};
use crate::receive::{NS_CONV, Receiver, msg_ns};
use crate::remote::{self, MailboxTransport, RemoteBackend};
use crate::send::{Requester, Sender};
use crate::store::{EncryptedStore, KvBackend};
use crate::stores::{IdentityScope, ProtocolStores};
use async_trait::async_trait;
use futures::future::{Either, LocalBoxFuture, select};
use futures::{FutureExt, StreamExt, pin_mut};
use libsignal_core::{Aci, Pni};
use libsignal_protocol::{
    GenericSignedPreKey, IdentityKeyPair, KyberPreKeyStore, PreKeyStore, SignedPreKeyStore,
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;
use std::task::{Poll, Waker};
use zeroize::Zeroize;

/// The only host the client talks to in M1.
pub const CHAT_HOST: &str = "chat.signal.org";
const PROVISIONING_PATH: &str = "/v1/websocket/provisioning/";
const CHAT_PATH: &str = "/v1/websocket/";
const HANDSHAKE_TIMEOUT_MS: u64 = 30_000;
/// Desktop `PRE_KEY_MINIMUM`.
const PRE_KEY_MINIMUM: u64 = 10;
/// Our own agent string (we do not claim to be Signal-Desktop).
pub const USER_AGENT: &str = concat!("signal-web/", env!("CARGO_PKG_VERSION"));
const QUEUE_EMPTY: &str = r#"{"type":"queueEmpty"}"#;

/// Client namespace in the encrypted store.
const NS: &str = "client";
const K_ACCOUNT: &str = "account";
const K_SYNC_PENDING: &str = "sync-pending";

/// Receives JSON-serialized [`Event`]s (plus `{"type":"queueEmpty"}`).
pub type EventSink = Rc<dyn Fn(String)>;

/// Opens a raw byte pipe to `host:443` (on wasm: a WebSocket to the relay's
/// `/tunnel`, see [`tunnel_url`]).
#[async_trait(?Send)]
pub trait TransportFactory {
    type Transport: Transport + 'static;
    /// The vault mailbox socket (`{relay}/mailbox/<hex>`).
    type Mailbox: MailboxTransport + 'static;
    async fn open(&self, host: &str) -> Result<Self::Transport, CoreError>;
    /// Open the relay's mailbox WebSocket at the full `ws(s)://` `url`.
    async fn open_mailbox(&self, url: &str) -> Result<Self::Mailbox, CoreError>;
}

/// URLSearchParams encoding: alphanumerics and `*-._` stay, space is `+`.
const FORM_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'*')
    .remove(b'-')
    .remove(b'.')
    .remove(b'_');

/// `{relay}/tunnel?host={host}&port=443` (relay URL without trailing `/`).
pub fn tunnel_url(relay_url: &str, host: &str) -> String {
    let host = utf8_percent_encode(host, FORM_ENCODE)
        .to_string()
        .replace("%20", "+");
    format!(
        "{}/tunnel?host={host}&port=443",
        relay_url.trim_end_matches('/')
    )
}

/// QR code for `text`: `(size, modules)`, `modules` row-major `size * size`,
/// 1 = dark.
pub fn qr_matrix(text: &str) -> Result<(usize, Vec<u8>), CoreError> {
    let code = qrcode::QrCode::new(text.as_bytes())
        .map_err(|e| CoreError::Protocol(format!("qr: {e}")))?;
    let size = code.width();
    let modules = code
        .to_colors()
        .into_iter()
        .map(|c| u8::from(c == qrcode::Color::Dark))
        .collect();
    Ok((size, modules))
}

fn storage(e: impl std::fmt::Display) -> CoreError {
    CoreError::Storage(e.to_string())
}

fn perr(msg: impl Into<String>) -> CoreError {
    CoreError::Protocol(msg.into())
}

fn locked() -> CoreError {
    CoreError::Storage("locked".into())
}

fn not_linked() -> CoreError {
    CoreError::Protocol("not linked".into())
}

/// The persisted account (the encrypted store holds it; secrets are wiped
/// from memory on drop).
#[derive(Serialize, Deserialize)]
struct StoredAccount {
    aci: String,
    pni: Option<String>,
    device_id: u32,
    password: String,
    number: Option<String>,
    registration_id: u32,
    pni_registration_id: u32,
    profile_key: [u8; 32],
    master_key: Option<[u8; 32]>,
    account_entropy_pool: Option<String>,
    read_receipts: bool,
    auth_credential_salt: Option<[u8; 16]>,
    ephemeral_backup_key: Option<[u8; 32]>,
    media_root_backup_key: Option<[u8; 32]>,
    aci_identity: Vec<u8>,
    pni_identity: Option<Vec<u8>>,
}

impl Drop for StoredAccount {
    fn drop(&mut self) {
        self.password.zeroize();
        self.profile_key.zeroize();
        self.master_key.zeroize();
        self.account_entropy_pool.zeroize();
        self.auth_credential_salt.zeroize();
        self.ephemeral_backup_key.zeroize();
        self.media_root_backup_key.zeroize();
        self.aci_identity.zeroize();
        self.pni_identity.zeroize();
    }
}

impl StoredAccount {
    fn new(data: &ProvisionData, keys: &LinkKeys, device_id: u32) -> Self {
        Self {
            aci: data.aci.service_id_string(),
            pni: data.pni.map(|p| p.service_id_string()),
            device_id,
            password: keys.password().to_owned(),
            number: data.number.clone(),
            registration_id: keys.registration_id,
            pni_registration_id: keys.pni_registration_id,
            profile_key: data.profile_key,
            master_key: data.master_key,
            account_entropy_pool: data.account_entropy_pool.clone(),
            read_receipts: data.read_receipts,
            auth_credential_salt: data.auth_credential_salt,
            ephemeral_backup_key: data.ephemeral_backup_key,
            media_root_backup_key: data.media_root_backup_key,
            aci_identity: data.aci_identity.serialize().to_vec(),
            pni_identity: data.pni_identity.map(|k| k.serialize().to_vec()),
        }
    }

    fn account(&self) -> Result<Account, CoreError> {
        let aci = Aci::parse_from_service_id_string(&self.aci)
            .ok_or_else(|| storage("stored ACI is invalid"))?;
        let pni = match &self.pni {
            Some(p) => Some(
                Pni::parse_from_service_id_string(p)
                    .ok_or_else(|| storage("stored PNI is invalid"))?,
            ),
            None => None,
        };
        Ok(Account {
            aci,
            pni,
            device_id: self.device_id,
            password: zeroize::Zeroizing::new(self.password.clone()),
            number: self.number.clone(),
            registration_id: self.registration_id,
            pni_registration_id: self.pni_registration_id,
            profile_key: self.profile_key,
            master_key: self.master_key,
            account_entropy_pool: self.account_entropy_pool.clone(),
            read_receipts: self.read_receipts,
            auth_credential_salt: self.auth_credential_salt,
            ephemeral_backup_key: self.ephemeral_backup_key,
            media_root_backup_key: self.media_root_backup_key,
        })
    }
}

fn identity(bytes: &[u8]) -> Result<IdentityKeyPair, CoreError> {
    IdentityKeyPair::try_from(bytes).map_err(|_| storage("stored identity key is invalid"))
}

/// Next one-time pre-key ids for one identity.
#[derive(Serialize, Deserialize, Clone, Copy)]
struct KeyIds {
    next_ec: u32,
    next_kyber: u32,
}

impl KeyIds {
    fn random() -> Self {
        Self {
            next_ec: account::random_key_id(&mut SystemRng),
            next_kyber: account::random_key_id(&mut SystemRng),
        }
    }
}

fn key_ids_slot(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::Aci => "keyids.aci",
        IdentityKind::Pni => "keyids.pni",
    }
}

fn kind_name(kind: IdentityKind) -> &'static str {
    match kind {
        IdentityKind::Aci => "aci",
        IdentityKind::Pni => "pni",
    }
}

/// The current authenticated chat, shared with the [`Sender`].
#[derive(Clone, Default)]
struct SharedChat(Rc<RefCell<Option<Chat>>>);

impl SharedChat {
    fn set(&self, chat: Option<Chat>) {
        *self.0.borrow_mut() = chat;
    }
}

#[async_trait(?Send)]
impl Requester for SharedChat {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<crate::chat::Response, CoreError> {
        let chat = self
            .0
            .borrow()
            .clone()
            .ok_or_else(|| CoreError::Network("not connected".into()))?;
        chat.request(verb, path, headers, body).await
    }
}

/// Everything bound to an unlocked, linked account.
struct Session<B: KvBackend + Clone> {
    store: Rc<EncryptedStore<B>>,
    account: Account,
    has_aep: bool,
    aci_identity: IdentityKeyPair,
    pni_identity: Option<IdentityKeyPair>,
    aci_stores: ProtocolStores<B>,
    pni_stores: Option<ProtocolStores<B>>,
    receiver: Rc<Receiver<B>>,
    sender: Sender<B, SharedChat>,
    /// Per identity (ACI, PNI): serializes pre-key uploads from reading the
    /// id counter to the server's answer, so concurrent uploads never reuse
    /// ids.
    upload_locks: [futures::lock::Mutex<()>; 2],
}

impl<B: KvBackend + Clone> Session<B> {
    fn new(
        store: Rc<EncryptedStore<B>>,
        stored: &StoredAccount,
        chat: SharedChat,
    ) -> Result<Self, CoreError> {
        let account = stored.account()?;
        let aci_identity = identity(&stored.aci_identity)?;
        let pni_identity = stored.pni_identity.as_deref().map(identity).transpose()?;
        let aci_stores = ProtocolStores::new(
            store.clone(),
            IdentityScope::Aci,
            aci_identity,
            account.registration_id,
        );
        let pni_stores = match (account.pni, pni_identity) {
            (Some(_), Some(id)) => Some(ProtocolStores::new(
                store.clone(),
                IdentityScope::Pni,
                id,
                account.pni_registration_id,
            )),
            _ => None,
        };
        let receiver = Rc::new(Receiver::from_account(
            store.clone(),
            &account,
            aci_stores.clone(),
            pni_stores.clone(),
        )?);
        let sender = Sender::new(
            receiver.clone(),
            aci_stores.clone(),
            account.aci,
            account.device_id,
            account.profile_key,
            chat,
        )?;
        Ok(Self {
            store,
            has_aep: account.account_entropy_pool.is_some(),
            account,
            aci_identity,
            pni_identity,
            aci_stores,
            pni_stores,
            receiver,
            sender,
            upload_locks: Default::default(),
        })
    }

    fn identity_for(
        &self,
        kind: IdentityKind,
    ) -> Option<(
        IdentityKeyPair,
        &ProtocolStores<B>,
        &futures::lock::Mutex<()>,
    )> {
        match kind {
            IdentityKind::Aci => Some((
                self.aci_identity,
                &self.aci_stores,
                self.receiver.aci_lock(),
            )),
            IdentityKind::Pni => Some((
                self.pni_identity?,
                self.pni_stores.as_ref()?,
                self.receiver.pni_lock(),
            )),
        }
    }
}

/// One-shot broadcast flag with async waiters.
#[derive(Default)]
struct Signal {
    set: Cell<bool>,
    wakers: RefCell<Vec<Waker>>,
}

impl Signal {
    fn fire(&self) {
        self.set.set(true);
        for w in self.wakers.borrow_mut().drain(..) {
            w.wake();
        }
    }

    fn is_set(&self) -> bool {
        self.set.get()
    }

    async fn wait(&self) {
        futures::future::poll_fn(|cx| {
            if self.set.get() {
                Poll::Ready(())
            } else {
                self.wakers.borrow_mut().push(cx.waker().clone());
                Poll::Pending
            }
        })
        .await;
    }
}

/// Race `fut` against `stop`; `None` if stopped first.
async fn unless_stopped<T>(fut: impl Future<Output = T>, stop: &Signal) -> Option<T> {
    let w = stop.wait();
    pin_mut!(fut, w);
    match select(fut, w).await {
        Either::Left((v, _)) => Some(v),
        Either::Right(_) => None,
    }
}

enum Conn {
    /// `lock()` was called.
    Stopped,
    /// The server rejected our credentials; the store is wiped.
    Unlinked,
    /// The connection failed or ended; `connected` = it was established.
    Dropped { connected: bool },
}

struct Running {
    stop: Rc<Signal>,
    done: Rc<Signal>,
}

/// The user's answer in the browser to "does the phone show this code?".
/// One decision per pairing; the first one wins.
#[derive(Default)]
struct SasCheck {
    /// The code has been reported (`on_sas`); deciding before that is refused.
    shown: Cell<bool>,
    /// `Some(true)`: "Codes match"; `Some(false)`: cancelled.
    decision: Cell<Option<bool>>,
    decided: Signal,
}

impl SasCheck {
    fn decide(&self, confirmed: bool) {
        if self.decision.get().is_none() {
            self.decision.set(Some(confirmed));
            self.decided.fire();
        }
    }

    /// Resolves once the user confirmed; never if they cancelled.
    async fn confirmed(&self) {
        self.decided.wait().await;
        if self.decision.get() != Some(true) {
            std::future::pending::<()>().await;
        }
    }

    /// Resolves once the user cancelled; never if they confirmed.
    async fn cancelled(&self) {
        self.decided.wait().await;
        if self.decision.get() != Some(false) {
            std::future::pending::<()>().await;
        }
    }
}

struct Inner<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> {
    factory: F,
    clock: C,
    store: RefCell<Option<Rc<EncryptedStore<B>>>>,
    session: RefCell<Option<Rc<Session<B>>>>,
    chat: SharedChat,
    sink: RefCell<Option<EventSink>>,
    running: RefCell<Option<Running>>,
    /// Set while [`Client::start_linking`] runs; fired by `lock()` (and by
    /// dropping the last handle) to abandon the link.
    link_stop: RefCell<Option<Rc<Signal>>>,
    /// The vault pairing/session task (see [`Client::pair`]); `None` for
    /// clients not paired with a vault.
    pair: RefCell<Option<Running>>,
    /// Milliseconds between vault keepalive pings (protocol: at most 30 s).
    ping_interval_ms: u64,
    /// The vault-backed backend while a session is active.
    remote: RefCell<Option<RemoteBackend>>,
    /// The local half of the two-sided SAS check (see [`Client::confirm_sas`]).
    sas_check: SasCheck,
    #[cfg(test)]
    roots: RefCell<Option<crate::net::tls::Roots>>,
}

impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Inner<B, F, C> {
    /// Abandon a link in progress (its provisioning socket closes and it
    /// releases its store handle).
    fn stop_linking(&self) {
        let stop = self.link_stop.borrow_mut().take();
        if let Some(s) = stop {
            s.fire();
        }
    }

    /// Drop every key-bearing handle (zeroized when the last one goes).
    fn teardown(&self) {
        self.chat.set(None);
        *self.session.borrow_mut() = None;
        *self.store.borrow_mut() = None;
        *self.sink.borrow_mut() = None;
    }
}

/// Cheap clonable handle (all clones share one state).
///
/// Call [`Client::lock`] before dropping the last handle: dropping it only
/// signals the connection loop to stop (it winds down asynchronously) and
/// releases this handle's references to the keys.
pub struct Client<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> {
    inner: Rc<Inner<B, F, C>>,
    /// Shared by all clones; its drop (the last handle going away) stops the
    /// connection loop, whose future holds `inner` but not this.
    _handle: Rc<Handle<B, F, C>>,
}

struct Handle<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone>(Rc<Inner<B, F, C>>);

impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Drop for Handle<B, F, C> {
    fn drop(&mut self) {
        let running = self.0.running.borrow_mut().take();
        if let Some(r) = running {
            r.stop.fire();
        }
        let pair = self.0.pair.borrow_mut().take();
        if let Some(p) = pair {
            p.stop.fire();
        }
        self.0.stop_linking();
        self.0.teardown();
    }
}

impl<B: KvBackend + Clone, F: TransportFactory, C: Clock + Clone> Clone for Client<B, F, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            _handle: self._handle.clone(),
        }
    }
}

/// Fires its signal when dropped (also when the owning future is dropped
/// without ever being polled).
struct FireOnDrop(Rc<Signal>);

impl Drop for FireOnDrop {
    fn drop(&mut self) {
        self.0.fire();
    }
}

fn emit(sink: &EventSink, e: &Event) {
    sink(serde_json::to_string(e).expect("events serialize"));
}

/// Value of `name` in `name:value` header lines (case-insensitive).
fn header_value<'a>(headers: &'a [String], name: &str) -> Option<&'a str> {
    headers.iter().find_map(|h| {
        let (n, v) = h.split_once(':')?;
        n.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn base_headers() -> Vec<(String, String)> {
    vec![("User-Agent".into(), USER_AGENT.into())]
}

/// libsignal-net's authenticated chat headers (`ChatHeaders::Auth` +
/// user agent); Desktop has stories disabled by default here.
fn auth_headers(account: &Account) -> zeroize::Zeroizing<Vec<(String, String)>> {
    zeroize::Zeroizing::new(vec![
        (
            "Authorization".into(),
            basic_auth_header(account).to_string(),
        ),
        ("X-Signal-Receive-Stories".into(), "false".into()),
        ("User-Agent".into(), USER_AGENT.into()),
    ])
}

/// Clears [`Inner::link_stop`] when linking ends (if it is still ours).
struct LinkingGuard<'a>(&'a RefCell<Option<Rc<Signal>>>, Rc<Signal>);

impl Drop for LinkingGuard<'_> {
    fn drop(&mut self) {
        let mut slot = self.0.borrow_mut();
        if slot.as_ref().is_some_and(|s| Rc::ptr_eq(s, &self.1)) {
            *slot = None;
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkResult {
    uuid: String,
    pni: Option<String>,
    device_id: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyCounts {
    count: u64,
    pq_count: u64,
}

impl<B, F, C> Client<B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    #[cfg(test)]
    fn with_store(factory: F, clock: C, store: Option<EncryptedStore<B>>) -> Self {
        Self::with_store_cfg(factory, clock, store, remote::PING_INTERVAL_MS)
    }

    fn with_store_cfg(
        factory: F,
        clock: C,
        store: Option<EncryptedStore<B>>,
        ping_interval_ms: u64,
    ) -> Self {
        let inner = Rc::new(Inner {
            factory,
            clock,
            store: RefCell::new(store.map(Rc::new)),
            session: RefCell::new(None),
            chat: SharedChat::default(),
            sink: RefCell::new(None),
            running: RefCell::new(None),
            link_stop: RefCell::new(None),
            pair: RefCell::new(None),
            ping_interval_ms,
            remote: RefCell::new(None),
            sas_check: SasCheck::default(),
            #[cfg(test)]
            roots: RefCell::new(None),
        });
        Self {
            _handle: Rc::new(Handle(inner.clone())),
            inner,
        }
    }

    /// Whether a store (header) exists in `backend`. Native tests only: the
    /// browser keeps no local store.
    #[cfg(test)]
    pub async fn is_initialized(backend: &B) -> Result<bool, CoreError> {
        EncryptedStore::is_initialized(backend).await
    }

    /// Create a new, empty passphrase-sealed store (native tests only).
    #[cfg(test)]
    pub async fn create(
        backend: B,
        factory: F,
        clock: C,
        passphrase: &str,
    ) -> Result<Self, CoreError> {
        let store = EncryptedStore::create(backend, passphrase).await?;
        Ok(Self::with_store(factory, clock, Some(store)))
    }

    #[cfg(test)]
    pub(crate) async fn create_with_params(
        backend: B,
        factory: F,
        clock: C,
        passphrase: &str,
        params: crate::store::crypto::KdfParams,
    ) -> Result<Self, CoreError> {
        let store = EncryptedStore::create_with(backend, passphrase, params).await?;
        Ok(Self::with_store(factory, clock, Some(store)))
    }

    #[cfg(test)]
    pub(crate) fn set_test_roots(&self, roots: crate::net::tls::Roots) {
        *self.inner.roots.borrow_mut() = Some(roots);
    }

    /// Unlock an existing sealed store; loads the account if one is linked
    /// (native tests only).
    #[cfg(test)]
    pub async fn unlock(
        backend: B,
        factory: F,
        clock: C,
        passphrase: &str,
    ) -> Result<Self, CoreError> {
        let store = EncryptedStore::unlock(backend, passphrase).await?;
        let client = Self::with_store(factory, clock, Some(store));
        let store = client.store()?;
        if let Some(stored) = store.get::<StoredAccount>(NS, K_ACCOUNT).await? {
            let session = Session::new(store, &stored, client.inner.chat.clone())?;
            *client.inner.session.borrow_mut() = Some(Rc::new(session));
        }
        Ok(client)
    }

    pub fn is_linked(&self) -> bool {
        self.inner.session.borrow().is_some()
    }

    fn store(&self) -> Result<Rc<EncryptedStore<B>>, CoreError> {
        self.inner.store.borrow().clone().ok_or_else(locked)
    }

    fn session(&self) -> Result<Rc<Session<B>>, CoreError> {
        if self.inner.store.borrow().is_none() {
            return Err(locked());
        }
        self.inner.session.borrow().clone().ok_or_else(not_linked)
    }

    /// Link this browser as a secondary device; `on_url` receives the
    /// `sgnl://linkdevice` URL to show as a QR code. Resolves once linked.
    ///
    /// [`Self::lock`] abandons it at any point (`Err`): the provisioning
    /// socket closes, so a later scan of the shown QR links nothing, and the
    /// store is only taken once the primary's envelope has arrived.
    pub async fn start_linking(
        &self,
        device_name: &str,
        on_url: &dyn Fn(&str),
    ) -> Result<(), CoreError> {
        if self.inner.store.borrow().is_none() {
            return Err(locked());
        }
        if self.is_linked() {
            return Err(perr("already linked"));
        }
        if self.inner.link_stop.borrow().is_some() {
            return Err(perr("linking already in progress"));
        }
        let stop = Rc::new(Signal::default());
        *self.inner.link_stop.borrow_mut() = Some(stop.clone());
        let _guard = LinkingGuard(&self.inner.link_stop, stop.clone());
        unless_stopped(self.link(device_name, on_url), &stop)
            .await
            .unwrap_or_else(|| Err(locked()))
    }

    async fn link(&self, device_name: &str, on_url: &dyn Fn(&str)) -> Result<(), CoreError> {
        let inner = &self.inner;
        let data = inner
            .with_chat(PROVISIONING_PATH, &base_headers(), |chat| {
                provision(chat, on_url)
            })
            .await?;
        // Only now: no store handle (DEK) is held while the QR is shown.
        let store = self.store()?;

        let mut rng = SystemRng;
        let keys = LinkKeys::generate(&data, &mut rng)?;
        let body = link_request_body(&data, &keys, device_name, &mut rng)?.to_string();
        let auth = link_basic_auth_header(&data.aci, &keys);
        let resp = inner
            .with_chat(CHAT_PATH, &base_headers(), |chat| async move {
                chat.request(
                    "PUT",
                    "/v1/devices/link",
                    vec![
                        format!("authorization:{}", auth.as_str()),
                        "content-type:application/json; charset=utf-8".into(),
                    ],
                    Some(body.into_bytes()),
                )
                .await
            })
            .await?;
        let device_id = check_link_response(&data, resp)?;

        let stored = StoredAccount::new(&data, &keys, device_id);
        persist_link(&store, &data, &keys, &stored).await?;
        let session = Rc::new(Session::new(store.clone(), &stored, inner.chat.clone())?);
        // `lock()` while linking: the link is stored, but stay locked. No
        // await between this check and the assignment, so a lock cannot
        // slip in and leave a live session behind.
        if !inner
            .store
            .borrow()
            .as_ref()
            .is_some_and(|s| Rc::ptr_eq(s, &store))
        {
            return Err(locked());
        }
        *inner.session.borrow_mut() = Some(session.clone());

        // Desktop `registerKeys` after linking; PNI failures are tolerated
        // there too. Not fatal: `connect` refills missing keys.
        let headers = auth_headers(&session.account);
        let s = session.clone();
        let _ = inner
            .with_chat(CHAT_PATH, &headers, |chat| async move {
                upload_prekeys(&s, &chat, IdentityKind::Aci, true, true).await?;
                if s.pni_stores.is_some() {
                    let _ = upload_prekeys(&s, &chat, IdentityKind::Pni, true, true).await;
                }
                Ok(())
            })
            .await;
        Ok(())
    }

    /// Start the authenticated connection loop. Returns the future that runs
    /// it (spawn it); it ends on [`Self::lock`] or when unlinked.
    pub fn connect(&self, on_event: EventSink) -> Result<LocalBoxFuture<'static, ()>, CoreError> {
        let session = self.session()?;
        if self.inner.running.borrow().is_some() {
            return Err(perr("already connected"));
        }
        let stop = Rc::new(Signal::default());
        let done = Rc::new(Signal::default());
        *self.inner.running.borrow_mut() = Some(Running {
            stop: stop.clone(),
            done: done.clone(),
        });
        *self.inner.sink.borrow_mut() = Some(on_event.clone());
        let inner = self.inner.clone();
        // `done` fires when the loop ends or the future is dropped, even
        // unpolled, so `lock()` never waits for a loop that cannot run.
        let done = FireOnDrop(done);
        Ok(async move {
            let _done = done;
            inner.run(&session, &stop, &on_event).await;
        }
        .boxed_local())
    }

    /// Conversations, newest first (JSON array of [`Conversation`]).
    pub async fn conversations(&self) -> Result<String, CoreError> {
        let store = self.store()?;
        let mut convs: Vec<Conversation> = store
            .list::<Conversation>(NS_CONV)
            .await?
            .into_iter()
            .map(|(_, c)| c)
            .collect();
        convs.sort_by(|a, b| b.last_ts.cmp(&a.last_ts).then_with(|| a.id.cmp(&b.id)));
        serde_json::to_string(&convs).map_err(storage)
    }

    /// Up to `limit` messages of `conv_id` sent before `before_ts`, oldest
    /// first (JSON array of [`Message`]).
    pub async fn messages(
        &self,
        conv_id: &str,
        before_ts: u64,
        limit: usize,
    ) -> Result<String, CoreError> {
        let store = self.store()?;
        let mut msgs: Vec<Message> = store
            .list::<Message>(&msg_ns(conv_id))
            .await?
            .into_iter()
            .map(|(_, m)| m)
            .filter(|m| m.ts < before_ts)
            .collect();
        msgs.sort_by(|a, b| b.ts.cmp(&a.ts).then_with(|| b.id.cmp(&a.id)));
        msgs.truncate(limit);
        msgs.reverse();
        serde_json::to_string(&msgs).map_err(storage)
    }

    /// Send a text; emits the resulting events to the `connect` sink and
    /// returns `{"message", "syncOk", "persistError"}`.
    pub async fn send_text(&self, conv_id: &str, text: &str) -> Result<String, CoreError> {
        let session = self.session()?;
        let mut out = session
            .sender
            .send_text(conv_id, text, self.inner.clock.now_ms())
            .await?;
        // Durable in the vault before success is reported. The message already
        // went out, so a failed commit is reported like a failed local write.
        if let Err(e) = session.receiver.commit().await {
            out.persist_error.get_or_insert_with(|| e.to_string());
        }
        let sink = self.inner.sink.borrow().clone();
        if let Some(sink) = sink
            && out.persist_error.is_none()
        {
            for e in &out.events {
                emit(&sink, e);
            }
        }
        Ok(serde_json::json!({
            "message": out.message,
            "syncOk": out.sync_ok,
            "persistError": out.persist_error,
        })
        .to_string())
    }

    /// Stop the connection loop (waits for it) and forget all keys.
    pub async fn lock(&self) {
        self.inner.stop_linking();
        // A vault session ends first (it says goodbye, drops the cache and
        // stops the connection loop itself).
        let pair = self.inner.pair.borrow_mut().take();
        if let Some(p) = pair {
            p.stop.fire();
            p.done.wait().await;
        }
        let running = self.inner.running.borrow_mut().take();
        if let Some(r) = running {
            r.stop.fire();
            r.done.wait().await;
        }
        self.inner.teardown();
    }
}

/// Feed provisioning-socket requests to a [`Provisioner`] until the
/// primary's envelope arrives.
async fn provision(chat: Chat, on_url: &dyn Fn(&str)) -> Result<Box<ProvisionData>, CoreError> {
    let mut incoming = chat
        .incoming()
        .ok_or_else(|| perr("provisioning stream taken"))?;
    let mut p = Provisioner::new(&mut SystemRng);
    while let Some(req) = incoming.next().await {
        let id = req.id;
        let ev = ChatEvent::Request {
            id,
            verb: req.verb,
            path: req.path,
            headers: req.headers,
            body: req.body,
        };
        match p.on_request(ev) {
            Ok((ProvisionStep::Url(url), status)) => {
                chat.respond(id, status).await?;
                on_url(&url);
            }
            Ok((ProvisionStep::Envelope(data), status)) => {
                chat.respond(id, status).await?;
                return Ok(data);
            }
            Err(e) => {
                let _ = chat.respond(id, 400).await;
                return Err(e);
            }
        }
    }
    Err(CoreError::Network("provisioning socket closed".into()))
}

/// Validate `PUT /v1/devices/link`'s answer; returns our device id.
fn check_link_response(
    data: &ProvisionData,
    resp: crate::chat::Response,
) -> Result<u32, CoreError> {
    match resp.status {
        200 => {}
        403 => return Err(perr("link rejected: verification code invalid or expired")),
        409 => return Err(perr("link rejected: missing capabilities")),
        411 => return Err(perr("link rejected: too many linked devices")),
        s => return Err(CoreError::Network(format!("link failed: HTTP {s}"))),
    }
    let r: LinkResult =
        serde_json::from_slice(&resp.body).map_err(|e| perr(format!("bad link response: {e}")))?;
    if Aci::parse_from_service_id_string(&r.uuid) != Some(data.aci) {
        return Err(perr("link response names another account"));
    }
    if let (Some(got), Some(ours)) = (&r.pni, data.pni)
        && !ours
            .service_id_string()
            .eq_ignore_ascii_case(&format!("PNI:{got}"))
    {
        return Err(perr("link response names another PNI"));
    }
    if !(2..=127).contains(&r.device_id) {
        return Err(perr(format!(
            "bad device id {} for a linked device",
            r.device_id
        )));
    }
    Ok(r.device_id)
}

/// Store the link-time keys, the key-id counters and finally the account.
async fn persist_link<B: KvBackend + Clone>(
    store: &Rc<EncryptedStore<B>>,
    data: &ProvisionData,
    keys: &LinkKeys,
    account: &StoredAccount,
) -> Result<(), CoreError> {
    let mut sets = vec![(
        IdentityScope::Aci,
        IdentityKind::Aci,
        data.aci_identity,
        keys.registration_id,
        &keys.aci,
    )];
    if let (Some(set), Some(id)) = (&keys.pni, data.pni_identity) {
        sets.push((
            IdentityScope::Pni,
            IdentityKind::Pni,
            id,
            keys.pni_registration_id,
            set,
        ));
    }
    for (scope, kind, identity, reg, set) in sets {
        let mut s = ProtocolStores::new(store.clone(), scope, identity, reg);
        let signed_id = set.signed_pre_key.id().map_err(storage)?;
        s.save_signed_pre_key(signed_id, &set.signed_pre_key)
            .await
            .map_err(storage)?;
        let kyber_id = set.kyber_last_resort.id().map_err(storage)?;
        s.save_last_resort_kyber_pre_key(kyber_id, &set.kyber_last_resort)
            .await
            .map_err(storage)?;
        store.put(NS, key_ids_slot(kind), &KeyIds::random()).await?;
    }
    store.put(NS, K_SYNC_PENDING, &true).await?;
    // Last: the account's presence means "linked".
    store.put(NS, K_ACCOUNT, account).await?;
    // Durable (vault commit) before the link counts as done.
    store.flush().await
}

/// Generate, store and upload a batch of one-time pre-keys (`ec` / `pq`
/// select the kinds). Keys are stored and the id counters advanced before
/// the upload, so an uploaded key is never missing locally.
async fn upload_prekeys<B: KvBackend + Clone, R: Requester>(
    s: &Session<B>,
    chat: &R,
    kind: IdentityKind,
    ec: bool,
    pq: bool,
) -> Result<(), CoreError> {
    let (identity, stores, lock) = s
        .identity_for(kind)
        .ok_or_else(|| perr("no PNI identity"))?;
    let slot_lock = match kind {
        IdentityKind::Aci => &s.upload_locks[0],
        IdentityKind::Pni => &s.upload_locks[1],
    };
    let _upload = slot_lock.lock().await;
    let slot = key_ids_slot(kind);
    let mut ids = s
        .store
        .get::<KeyIds>(NS, slot)
        .await?
        .unwrap_or_else(KeyIds::random);
    let (ecs, kys) = account::generate_prekeys(
        &identity,
        ids.next_ec,
        ids.next_kyber,
        PRE_KEY_BATCH,
        &mut SystemRng,
    )?;
    let ecs = if ec { ecs } else { vec![] };
    let kys = if pq { kys } else { vec![] };
    {
        let _g = lock.lock().await;
        if s.receiver.is_wiped() {
            return Err(storage("store wiped (unlinked)"));
        }
        let mut st = stores.clone();
        for r in &ecs {
            st.save_pre_key(r.id().map_err(storage)?, r)
                .await
                .map_err(storage)?;
        }
        for r in &kys {
            st.save_kyber_pre_key(r.id().map_err(storage)?, r)
                .await
                .map_err(storage)?;
        }
        let n = PRE_KEY_BATCH as u32;
        if ec {
            ids.next_ec = account::next_key_id(ids.next_ec, n);
        }
        if pq {
            ids.next_kyber = account::next_key_id(ids.next_kyber, n);
        }
        s.store.put(NS, slot, &ids).await?;
        // Committed before the upload: an uploaded key is never missing in the vault.
        s.receiver.commit().await?;
    }
    let mut body = account::prekey_upload_body(&ecs, &kys)?;
    if let Some(obj) = body.as_object_mut() {
        if ecs.is_empty() {
            obj.remove("preKeys");
        }
        if kys.is_empty() {
            obj.remove("pqPreKeys");
        }
    }
    let resp = chat
        .request(
            "PUT",
            kind.upload_path(),
            vec!["content-type:application/json; charset=utf-8".into()],
            Some(body.to_string().into_bytes()),
        )
        .await?;
    match resp.status {
        200 | 204 => Ok(()),
        st => Err(CoreError::Network(format!(
            "pre-key upload failed: HTTP {st}"
        ))),
    }
}

/// Desktop `maybeUpdateKeys` (one-time keys only): top up each kind below
/// [`PRE_KEY_MINIMUM`].
async fn refill_prekeys<B: KvBackend + Clone>(
    s: &Session<B>,
    chat: &Chat,
    kind: IdentityKind,
) -> Result<(), CoreError> {
    let resp = chat
        .request(
            "GET",
            &format!("/v2/keys?identity={}", kind_name(kind)),
            vec![],
            None,
        )
        .await?;
    if resp.status != 200 {
        return Err(CoreError::Network(format!(
            "pre-key count failed: HTTP {}",
            resp.status
        )));
    }
    let counts: KeyCounts =
        serde_json::from_slice(&resp.body).map_err(|e| perr(format!("bad pre-key count: {e}")))?;
    let ec = counts.count < PRE_KEY_MINIMUM;
    let pq = counts.pq_count < PRE_KEY_MINIMUM;
    if !ec && !pq {
        return Ok(());
    }
    upload_prekeys(s, chat, kind, ec, pq).await
}

impl<B, F, C> Inner<B, F, C>
where
    B: KvBackend + Clone + 'static,
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    async fn handshake(
        &self,
        t: F::Transport,
        path: &str,
        headers: &[(String, String)],
    ) -> Result<(Chat, ChatDriver<F::Transport, C>), CoreError> {
        #[cfg(test)]
        {
            let roots = self.roots.borrow().clone();
            if let Some(roots) = roots {
                return crate::chat::socket::connect_with_roots(
                    t,
                    self.clock.clone(),
                    CHAT_HOST,
                    path,
                    headers,
                    roots,
                )
                .await;
            }
        }
        crate::chat::connect(t, self.clock.clone(), CHAT_HOST, path, headers).await
    }

    /// Open a transport and complete the TLS + WebSocket handshake within
    /// [`HANDSHAKE_TIMEOUT_MS`].
    async fn open_chat(
        &self,
        path: &str,
        headers: &[(String, String)],
    ) -> Result<(Chat, ChatDriver<F::Transport, C>), CoreError> {
        let attempt = async {
            let t = self.factory.open(CHAT_HOST).await?;
            self.handshake(t, path, headers).await
        };
        let timeout = self.clock.sleep_ms(HANDSHAKE_TIMEOUT_MS);
        pin_mut!(attempt);
        match select(attempt, timeout).await {
            Either::Left((r, _)) => r,
            Either::Right(_) => Err(CoreError::Network("handshake timed out".into())),
        }
    }

    /// Run `body` on a fresh chat connection, then close it.
    async fn with_chat<T, Fut>(
        &self,
        path: &str,
        headers: &[(String, String)],
        body: impl FnOnce(Chat) -> Fut,
    ) -> Result<T, CoreError>
    where
        Fut: Future<Output = Result<T, CoreError>>,
    {
        let (chat, driver) = self.open_chat(path, headers).await?;
        let work = async {
            let r = body(chat.clone()).await;
            chat.close().await;
            r
        };
        let (r, _) = futures::future::join(work, driver.run()).await;
        r
    }

    async fn run(&self, s: &Rc<Session<B>>, stop: &Signal, sink: &EventSink) {
        let mut backoff = Backoff::new();
        loop {
            match self.connection(s, stop, sink).await {
                Conn::Stopped | Conn::Unlinked => return,
                Conn::Dropped { connected } => {
                    if connected {
                        backoff.reset();
                    }
                }
            }
            let delay = u64::try_from(backoff.next_delay().as_millis()).unwrap_or(60_000);
            if unless_stopped(self.clock.sleep_ms(delay), stop)
                .await
                .is_none()
            {
                return;
            }
        }
    }

    async fn connection(&self, s: &Rc<Session<B>>, stop: &Signal, sink: &EventSink) -> Conn {
        if stop.is_set() {
            return Conn::Stopped;
        }
        let headers = auth_headers(&s.account);
        let (chat, driver) = match unless_stopped(self.open_chat(CHAT_PATH, &headers), stop).await {
            None => return Conn::Stopped,
            Some(Err(CoreError::AuthFailed(_))) => {
                self.unlinked(s, sink).await;
                return Conn::Unlinked;
            }
            Some(Err(_)) => return Conn::Dropped { connected: false },
            Some(Ok(c)) => c,
        };
        let Some(incoming) = chat.incoming() else {
            return Conn::Dropped { connected: true };
        };
        self.chat.set(Some(chat.clone()));
        let finished = Signal::default();
        let tasks = async {
            futures::future::join(
                self.after_connect(s, &chat),
                self.serve(s, &chat, incoming, sink),
            )
            .await;
            finished.fire();
        };
        let closer = async {
            {
                let a = stop.wait();
                let b = finished.wait();
                pin_mut!(a, b);
                select(a, b).await;
            }
            self.chat.set(None);
            chat.close().await;
        };
        // The driver's own error only says why the connection ended.
        let _ = futures::future::join3(tasks, closer, driver.run()).await;
        if stop.is_set() {
            Conn::Stopped
        } else {
            Conn::Dropped { connected: true }
        }
    }

    async fn unlinked(&self, s: &Session<B>, sink: &EventSink) {
        self.chat.set(None);
        // Even if wiping fails the server no longer knows this device.
        let ev = s
            .receiver
            .on_auth_failure()
            .await
            .unwrap_or(Event::Unlinked);
        self.teardown();
        emit(sink, &ev);
    }

    /// Pre-key maintenance and pending sync requests.
    async fn after_connect(&self, s: &Session<B>, chat: &Chat) {
        let _ = refill_prekeys(s, chat, IdentityKind::Aci).await;
        if s.pni_stores.is_some() {
            let _ = refill_prekeys(s, chat, IdentityKind::Pni).await;
        }
        let _ = self.sync_requests(s).await;
    }

    /// Desktop `sendSyncRequests` (+ keys when no AEP was provisioned),
    /// until all went out once.
    async fn sync_requests(&self, s: &Session<B>) -> Result<(), CoreError> {
        use sp::sync_message::request::Type;
        if s.store.get::<bool>(NS, K_SYNC_PENDING).await? != Some(true) {
            return Ok(());
        }
        let mut kinds = vec![Type::Contacts, Type::Configuration, Type::Blocked];
        if !s.has_aep {
            kinds.push(Type::Keys);
        }
        for k in kinds {
            s.sender.request_sync(k, self.clock.now_ms()).await?;
        }
        s.store.put(NS, K_SYNC_PENDING, &false).await?;
        s.receiver.commit().await
    }

    /// Handle server pushes until the connection ends.
    ///
    /// Messages are handled in batches: after one arrives, the envelopes
    /// already queued (up to [`BATCH_MAX`], within [`BATCH_WINDOW_MS`]) are
    /// handled too, then one [`EncryptedStore::flush`] makes all of it durable
    /// (a vault commit), and only then are the events emitted and the
    /// envelopes acked. A failed flush acks nothing (the server redelivers).
    async fn serve(
        &self,
        s: &Session<B>,
        chat: &Chat,
        mut incoming: IncomingStream,
        sink: &EventSink,
    ) {
        let mut carry: Option<IncomingRequest> = None;
        loop {
            let req = match carry.take() {
                Some(r) => r,
                None => match incoming.next().await {
                    Some(r) => r,
                    None => return,
                },
            };
            if !is_message(&req) {
                self.other_push(chat, &req, sink).await;
                continue;
            }
            let started = self.clock.now_ms();
            let mut acks = Vec::new();
            let mut events = Vec::new();
            let mut ended = false;
            let mut cur = req;
            loop {
                let ts = header_value(&cur.headers, "x-signal-timestamp")
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| self.clock.now_ms());
                // Err: not persisted; no ack, so the server redelivers.
                if let Ok(evs) = s.receiver.handle(&cur.body, ts).await {
                    events.extend(evs);
                    acks.push(cur.id);
                }
                if acks.len() >= BATCH_MAX
                    || self.clock.now_ms().saturating_sub(started) >= BATCH_WINDOW_MS
                {
                    break;
                }
                match incoming.next().now_or_never() {
                    None => break,
                    Some(None) => {
                        ended = true;
                        break;
                    }
                    Some(Some(next)) if is_message(&next) => cur = next,
                    Some(Some(next)) => {
                        carry = Some(next);
                        break;
                    }
                }
            }
            if !acks.is_empty() {
                // Commit failed: nothing is acked or emitted; the session is dead
                // (the backend closed it) and the server redelivers.
                if s.receiver.commit().await.is_err() {
                    return;
                }
                for e in &events {
                    emit(sink, e);
                }
                for id in acks {
                    let _ = chat.respond(id, 200).await;
                }
            }
            if ended {
                return;
            }
        }
    }

    async fn other_push(&self, chat: &Chat, req: &IncomingRequest, sink: &EventSink) {
        match (req.verb.as_str(), req.path.as_str()) {
            ("PUT", "/api/v1/queue/empty") => {
                let _ = chat.respond(req.id, 200).await;
                sink(QUEUE_EMPTY.into());
            }
            _ => {
                let _ = chat.respond(req.id, 200).await;
            }
        }
    }
}

fn is_message(req: &IncomingRequest) -> bool {
    req.verb == "PUT" && req.path == "/api/v1/message"
}

/// At most this many envelopes are committed and acked together.
const BATCH_MAX: usize = 64;
/// Handling more queued envelopes into one batch stops after this long.
const BATCH_WINDOW_MS: u64 = 200;

/// State of the vault session, reported to the UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairState {
    /// The QR code is shown; waiting for the phone.
    Pairing,
    /// The SAS is shown; waiting for the user's approval on the phone.
    AwaitingApproval,
    /// The vault approved; the store is open.
    Active,
    /// The session ended (cache and buffered writes are gone) with this reason.
    Closed(String),
}

/// Callbacks of [`Client::pair`].
#[derive(Clone)]
pub struct PairCallbacks {
    /// The QR text (`signal-web-pair:v1:...`) to show.
    pub on_offer: Rc<dyn Fn(&str)>,
    /// The 6-digit code to compare with the phone's.
    pub on_sas: Rc<dyn Fn(&str)>,
    pub on_state: Rc<dyn Fn(PairState)>,
}

/// How long to wait for the phone to scan (the relay expires the mailbox after
/// 60 s; this only guards against a relay that never answers).
const PAIR_WAIT_MS: u64 = 75_000;
/// A ping unanswered for this long ends the session.
const PING_TIMEOUT_MS: u64 = 30_000;
/// A goodbye (`Close`) is not waited for longer than this.
const CLOSE_WAIT_MS: u64 = 2_000;

fn valid_device_name(name: &str) -> bool {
    name.len() <= vault_proto::msg::MAX_DEVICE_NAME && !name.chars().any(char::is_control)
}

/// Pairing with a vault; all persistence lives there.
impl<F, C> Client<RemoteBackend, F, C>
where
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    /// Pair this browser session with a vault through the relay at
    /// `relay_origin`. Returns the (not yet usable) client and the future that
    /// runs the whole session (spawn it): it reports the QR text, the SAS and
    /// the states [`PairState`]; once `Active`, the client works like an
    /// unlocked one ([`Self::is_linked`], [`Self::start_linking`],
    /// [`Self::connect`], ...). When the session ends (disconnect, the vault's
    /// `SessionTerminated`/`Locked`, a failed commit, [`Self::lock`]) the cache and
    /// buffered writes are dropped, the Signal loop stops and `Closed` is
    /// reported. A client pairs once; pair again with a new one.
    pub fn pair(
        factory: F,
        clock: C,
        relay_origin: &str,
        device_name: &str,
        callbacks: PairCallbacks,
    ) -> Result<(Self, LocalBoxFuture<'static, ()>), CoreError> {
        Self::pair_with(
            factory,
            clock,
            relay_origin,
            device_name,
            callbacks,
            remote::PING_INTERVAL_MS,
        )
    }

    /// [`Self::pair`] with a custom ping interval (tests; protocol maximum 30 s).
    pub(crate) fn pair_with(
        factory: F,
        clock: C,
        relay_origin: &str,
        device_name: &str,
        callbacks: PairCallbacks,
        ping_interval_ms: u64,
    ) -> Result<(Self, LocalBoxFuture<'static, ()>), CoreError> {
        if !valid_device_name(device_name) {
            return Err(perr("device name too long or with control characters"));
        }
        let origin = relay_origin.trim_end_matches('/').to_string();
        let mut id = [0u8; 16];
        rand_core09::RngCore::fill_bytes(&mut SystemRng, &mut id);
        let keys = vault_proto::noise::PairKeys::generate(origin.clone(), id)
            .map_err(|_| perr("cannot generate pairing keys"))?;
        let qr = keys
            .offer()
            .to_qr()
            .map_err(|e| perr(format!("relay url: {e}")))?;
        let url = remote::mailbox_url(&origin, &id)?;
        let client = Self::with_store_cfg(factory, clock, None, ping_interval_ms);
        let stop = Rc::new(Signal::default());
        let done = Rc::new(Signal::default());
        *client.inner.pair.borrow_mut() = Some(Running {
            stop: stop.clone(),
            done: done.clone(),
        });
        let inner = client.inner.clone();
        let done = FireOnDrop(done);
        let device = device_name.to_string();
        let fut = async move {
            let _done = done;
            inner
                .pair_session(keys, qr, url, device, callbacks, stop)
                .await;
        }
        .boxed_local();
        Ok((client, fut))
    }

    /// The user confirmed in the browser that the phone shows the same code
    /// (the "Codes match" button). The session becomes `Active` only once both
    /// this and the vault's `Approved` happened, in either order; until then no
    /// store request is sent and nothing can be linked or connected. Refused
    /// before the code was shown and after the pairing was cancelled or ended.
    pub fn confirm_sas(&self) -> Result<(), CoreError> {
        let check = &self.inner.sas_check;
        if self.inner.pair.borrow().is_none() {
            return Err(perr("no pairing in progress"));
        }
        if !check.shown.get() {
            return Err(perr("no code to confirm yet"));
        }
        match check.decision.get() {
            Some(false) => Err(perr("pairing was cancelled")),
            _ => {
                check.decide(true);
                Ok(())
            }
        }
    }

    /// The user cancelled the code comparison (or closed the dialog): the
    /// session ends with reason `denied` unless it is already `Active` (use
    /// [`Self::lock`] then). Idempotent.
    pub fn cancel_pairing(&self) {
        self.inner.sas_check.decide(false);
    }

    /// Test hook: the backend of the active session.
    #[cfg(test)]
    pub(crate) fn remote_backend(&self) -> Option<RemoteBackend> {
        self.inner.remote.borrow().clone()
    }
}

impl<F, C> Inner<RemoteBackend, F, C>
where
    F: TransportFactory + 'static,
    C: Clock + Clone + 'static,
{
    /// The whole vault session: handshake, approval, serving until it ends,
    /// then discard everything and report `Closed`.
    async fn pair_session(
        &self,
        keys: vault_proto::noise::PairKeys,
        qr: String,
        url: String,
        device: String,
        cb: PairCallbacks,
        stop: Rc<Signal>,
    ) {
        (cb.on_state)(PairState::Pairing);
        (cb.on_offer)(&qr);
        let reason = self.pair_run(keys, url, &device, &cb, &stop).await;
        // End of session: forget everything (the backend dies with its cache).
        let backend = self.remote.borrow_mut().take();
        if let Some(b) = backend {
            b.discard();
        }
        let running = self.running.borrow_mut().take();
        if let Some(r) = running {
            r.stop.fire();
            r.done.wait().await;
        }
        self.stop_linking();
        self.teardown();
        (cb.on_state)(PairState::Closed(reason));
    }

    async fn pair_run(
        &self,
        keys: vault_proto::noise::PairKeys,
        url: String,
        device: &str,
        cb: &PairCallbacks,
        stop: &Signal,
    ) -> String {
        let transport = match unless_stopped(self.factory.open_mailbox(&url), stop).await {
            None => return "cancelled".into(),
            Some(Err(e)) => return format!("relay unreachable: {e}"),
            Some(Ok(t)) => t,
        };
        let hs = remote::handshake(&transport, keys, self.clock.sleep_ms(PAIR_WAIT_MS));
        let noise = match unless_stopped(hs, stop).await {
            None => {
                transport.close();
                return "cancelled".into();
            }
            Some(Err(e)) => {
                transport.close();
                return format!("pairing failed: {e}");
            }
            Some(Ok(n)) => n,
        };
        let rpc = Rc::new(remote::rpc::Rpc::new(Box::new(transport), noise));
        (cb.on_sas)(&rpc.sas());
        self.sas_check.shown.set(true);
        (cb.on_state)(PairState::AwaitingApproval);

        let drive = rpc.drive().fuse();
        let main = self.vault_main(&rpc, device, cb).fuse();
        let ping = self.ping_loop(&rpc).fuse();
        let stopped = stop.wait().fuse();
        // Cancel counts only until Active (vault_main never returns after it).
        let cancelled = self.sas_check.cancelled().fuse();
        pin_mut!(drive, main, ping, stopped, cancelled);
        let (reason, goodbye) = futures::select_biased! {
            r = main => (r, false),
            r = drive => (r, false),
            r = ping => (r, false),
            () = stopped => ("locked".to_string(), true),
            () = cancelled => ("denied".to_string(), true),
        };
        if goodbye {
            // Our own goodbye; the vault ends the session.
            let bye = rpc.close();
            let wait = self.clock.sleep_ms(CLOSE_WAIT_MS);
            pin_mut!(bye, wait);
            select(bye, wait).await;
        }
        rpc.fail(&reason);
        reason
    }

    /// Approval, then the open store; returns only to report why it cannot go on.
    async fn vault_main(
        &self,
        rpc: &Rc<remote::rpc::Rpc>,
        device: &str,
        cb: &PairCallbacks,
    ) -> String {
        if let Err(e) = remote::open_session(rpc, device).await {
            return match e {
                CoreError::Protocol(m) if m == remote::DENIED => "denied".into(),
                e => format!("pairing failed: {e}"),
            };
        }
        // Two-sided check: the vault approved, now the user must confirm in
        // the browser too (or already did). Whoever holds the QR text could
        // have answered as the vault; only the user can tell that their phone
        // showed this code. Until then the channel stays closed for requests.
        self.sas_check.confirmed().await;
        if self.sas_check.decision.get() != Some(true) {
            return "denied".into();
        }
        rpc.set_approved();
        let backend = RemoteBackend::new(rpc.clone());
        *self.remote.borrow_mut() = Some(backend.clone());
        let store = Rc::new(EncryptedStore::transparent(backend));
        *self.store.borrow_mut() = Some(store.clone());
        match store.get::<StoredAccount>(NS, K_ACCOUNT).await {
            Ok(Some(stored)) => match Session::new(store, &stored, self.chat.clone()) {
                Ok(session) => *self.session.borrow_mut() = Some(Rc::new(session)),
                Err(e) => return format!("stored account unusable: {e}"),
            },
            Ok(None) => {}
            Err(e) => return format!("vault read failed: {e}"),
        }
        (cb.on_state)(PairState::Active);
        std::future::pending().await
    }

    /// Keepalive: a ping every `ping_interval_ms` (also while the approval is
    /// pending). Returns why the session ended.
    async fn ping_loop(&self, rpc: &Rc<remote::rpc::Rpc>) -> String {
        loop {
            self.clock.sleep_ms(self.ping_interval_ms).await;
            let call = rpc.call(vault_proto::RequestBody::Ping);
            let timeout = self.clock.sleep_ms(PING_TIMEOUT_MS);
            pin_mut!(call, timeout);
            match select(call, timeout).await {
                Either::Left((Ok(_), _)) => {}
                Either::Left((Err(e), _)) => return format!("keepalive failed: {e}"),
                Either::Right(_) => return "keepalive timed out".into(),
            }
        }
    }
}

#[cfg(test)]
mod tests;
