// SPDX-License-Identifier: AGPL-3.0-only

//! The unauthenticated chat socket and the unauthenticated pre-key fetch.
//!
//! [`UnauthChat`] is a second chat connection, one per unlocked account
//! (it lives on the client session). It carries no account credentials:
//! the WebSocket upgrade to `/v1/websocket/` on the chat host has no
//! `Authorization` (nor any other auth) header; each request carries its
//! own access header instead (an access key or a group send token, see
//! [`UnauthAccess`]). It connects on its first request and reuses the
//! socket while it is open.
//!
//! Retry rule (per request; every give-up is
//! `CoreError::Network("unauthenticated socket unavailable")`):
//! - Before reuse, the idle socket's driver is polled once; a socket that
//!   already ended (closed by the server while idle) is replaced by a fresh
//!   one. Nothing was written: this costs no retry.
//! - A failure before the request was written (the connect fails) gets one
//!   retry.
//! - A failure after the request was handed to the socket (it drops, the
//!   request fails or times out) may mean the server already has it: only
//!   a `GET` is sent again (once, on a fresh socket, if the retry is
//!   unused); any other verb fails at once, so a sealed `PUT` is never
//!   delivered twice. A repeated pre-key `GET` whose first answer was
//!   lost may consume an extra one-time pre-key: harmless, as Desktop.
//! - An HTTP answer, whatever its status, is not a connection failure: it
//!   is returned to the caller and the socket is kept.
//!
//! The socket is pumped only while a request runs: requests are serialized
//! (an async mutex held for the whole request, connect included), and the
//! request polls the connection's driver next to its own answer. An idle
//! socket the server closed in the meantime is noticed when the next
//! request polls its driver before use (see the retry rule); one that dies
//! unnoticed fails that request as above. Lock order: callers hold the ACI
//! lock (sends do) and never the commit gate, the read-sync or persist
//! lock: this lock is taken after the ACI lock and network runs under it.
//!
//! [`UnauthChat::close`] (called on lock, logout and unlink, from the
//! client's teardown) drops the idle socket, aborts a request in flight
//! and refuses every later request; the session that owns the chat is
//! discarded with it.
//!
//! [`fetch_prekeys_unauth`] is `GET /v2/keys/{sid}/{device|*}` with exactly
//! one access header and nothing else auth-related (fact sheet §2.6.11; the
//! server rejects a combination with other auth). Its answer goes through
//! the same strict parser as the authenticated fetch
//! ([`crate::send::parse_bundles`]). C1: callers never fall back to the
//! authenticated fetch for group members.
//!
//! Errors are fixed strings: no access key, token, service id or response
//! body in them. Headers carrying an access key are kept in [`Zeroizing`]
//! here; the copies handed to the chat layer ([`Requester`] takes plain
//! `String`s) are not wiped by it.

use crate::CoreError;
use crate::chat::Response;
use crate::sealed::access::UnauthAccess;
use crate::send::{Requester, parse_bundles};
use async_trait::async_trait;
use futures::channel::oneshot;
use futures::future::{Either, Fuse, FusedFuture, LocalBoxFuture, select};
use futures::{FutureExt, pin_mut};
use libsignal_core::ServiceId;
use libsignal_protocol::{DeviceId, PreKeyBundle};
use std::cell::{Cell, RefCell};
use zeroize::Zeroizing;

/// The one error of an unusable unauthenticated socket (also after
/// [`UnauthChat::close`]).
pub(crate) fn unavailable() -> CoreError {
    CoreError::Network("unauthenticated socket unavailable".into())
}

/// An open unauthenticated connection: the request handle and the future
/// that pumps it (it ends when the connection does).
pub(crate) struct UnauthConn {
    pub(crate) chat: Box<dyn Requester>,
    pub(crate) driver: Fuse<LocalBoxFuture<'static, ()>>,
}

/// Opens a fresh unauthenticated connection (production: the chat host,
/// `/v1/websocket/`, no auth header, within the handshake timeout).
pub(crate) type Connector = Box<dyn Fn() -> LocalBoxFuture<'static, Result<UnauthConn, CoreError>>>;

/// The lazily connected unauthenticated chat of a session (module docs).
pub(crate) struct UnauthChat {
    connect: Connector,
    /// One request at a time (it pumps the socket while it runs).
    one: futures::lock::Mutex<()>,
    /// The open socket between requests.
    idle: RefCell<Option<UnauthConn>>,
    /// Dropped by [`Self::close`]: aborts the request in flight.
    abort: RefCell<Option<oneshot::Sender<()>>>,
    closed: Cell<bool>,
}

impl UnauthChat {
    pub(crate) fn new(connect: Connector) -> Self {
        Self {
            connect,
            one: futures::lock::Mutex::new(()),
            idle: RefCell::new(None),
            abort: RefCell::new(None),
            closed: Cell::new(false),
        }
    }

    /// Drop the socket, abort a request in flight and refuse all later
    /// requests (lock, logout, unlink).
    pub(crate) fn close(&self) {
        self.closed.set(true);
        let idle = self.idle.borrow_mut().take();
        let abort = self.abort.borrow_mut().take();
        drop((idle, abort));
    }

    /// A socket is open and idle.
    #[cfg(test)]
    pub(crate) fn is_open(&self) -> bool {
        self.idle.borrow().is_some()
    }

    async fn send(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        // Access headers: the copy kept for a retry is wiped.
        let headers = Zeroizing::new(headers);
        let _one = self.one.lock().await;
        if self.closed.get() {
            return Err(unavailable());
        }
        let (tx, rx) = oneshot::channel::<()>();
        *self.abort.borrow_mut() = Some(tx);
        let work = self.attempts(verb, path, &headers, body);
        pin_mut!(work);
        let r = match select(work, rx).await {
            Either::Left((r, _)) => r,
            // `close()` dropped the sender: the attempt (and its socket)
            // is dropped here.
            Either::Right(_) => Err(unavailable()),
        };
        self.abort.borrow_mut().take();
        r
    }

    /// The request on the idle socket or a fresh one, by the retry rule of
    /// the module docs.
    async fn attempts(
        &self,
        verb: &str,
        path: &str,
        headers: &[String],
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        // The one retry of this request.
        let mut retried = false;
        loop {
            // An idle socket whose driver already ended (closed by the
            // server meanwhile) is replaced before anything is written;
            // that costs no retry.
            let idle = self.idle.borrow_mut().take();
            let live = idle.and_then(|mut c| {
                let ended = c.driver.is_terminated() || (&mut c.driver).now_or_never().is_some();
                (!ended).then_some(c)
            });
            let conn = match live {
                Some(c) => c,
                None => match (self.connect)().await {
                    Ok(c) => c,
                    // Nothing written yet: retry once.
                    Err(_) if !retried => {
                        retried = true;
                        continue;
                    }
                    Err(_) => return Err(unavailable()),
                },
            };
            if self.closed.get() {
                return Err(unavailable());
            }
            let UnauthConn { chat, mut driver } = conn;
            let req = chat.request(verb, path, headers.to_vec(), body.clone());
            let (r, alive) = match select(req, &mut driver).await {
                // `select` returns as soon as one side is ready, so the
                // driver had not ended when the answer came: keep the
                // socket. Should it end later while idle, the next
                // request's check before reuse replaces it.
                Either::Left((r, _)) => (r, true),
                // The connection ended: the request fails promptly (or
                // returns an answer that arrived just before).
                Either::Right(((), req)) => (req.await, false),
            };
            match r {
                Ok(resp) => {
                    if alive && !self.closed.get() {
                        *self.idle.borrow_mut() = Some(UnauthConn { chat, driver });
                    }
                    return Ok(resp);
                }
                // Failed after the request was handed to the socket: it may
                // have been delivered. Only a GET is sent again (once); a
                // PUT (a sealed send) must never arrive twice. A repeated
                // pre-key GET whose first answer was lost may consume one
                // more one-time pre-key on the server: harmless (Desktop's
                // retries do the same).
                Err(_) if verb == "GET" && !retried => {
                    retried = true;
                }
                Err(_) => return Err(unavailable()),
            }
        }
    }
}

#[async_trait(?Send)]
impl Requester for UnauthChat {
    async fn request(
        &self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        self.send(verb, path, headers, body).await
    }
}

/// `GET /v2/keys/{sid}/{which}` (`which`: `*` or a device id) on `chat`
/// with exactly the one access header of `access` (module docs).
///
/// 401 (wrong access key or token) is `CoreError::AuthFailed(401)`, not
/// retried here. 404 maps as in the authenticated fetch: an unknown
/// account is `Protocol("recipient not found")`, a single device that no
/// longer exists gives no bundle. Any other non-200 is a fixed
/// `Network` error.
pub(crate) async fn fetch_prekeys_unauth(
    chat: &(impl Requester + ?Sized),
    sid: &ServiceId,
    which: &str,
    access: &UnauthAccess,
) -> Result<Vec<PreKeyBundle>, CoreError> {
    let device = match which {
        "*" => None,
        d => Some(
            d.parse::<u32>()
                .ok()
                .filter(|d| DeviceId::try_from(*d).is_ok())
                .ok_or_else(|| CoreError::Protocol("bad pre-key device selector".into()))?,
        ),
    };
    let (name, value) = access.header();
    let header = Zeroizing::new(format!("{name}:{}", value.as_str()));
    let path = match device {
        Some(d) => format!("/v2/keys/{}/{d}", sid.service_id_string()),
        None => format!("/v2/keys/{}/*", sid.service_id_string()),
    };
    let resp = chat
        .request("GET", &path, vec![(*header).clone()], None)
        .await?;
    match resp.status {
        200 => {}
        401 => return Err(CoreError::AuthFailed(401)),
        404 if device.is_some() => return Ok(vec![]),
        404 => return Err(CoreError::Protocol("recipient not found".into())),
        _ => {
            return Err(CoreError::Network(
                "unauthenticated pre-key fetch failed".into(),
            ));
        }
    }
    parse_bundles(&resp.body, |d| Ok(device.is_none_or(|w| w == d)))
}

#[cfg(test)]
mod tests;
