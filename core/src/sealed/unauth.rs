// SPDX-License-Identifier: AGPL-3.0-only

//! The unauthenticated chat socket and the unauthenticated pre-key fetch.
//!
//! [`UnauthChat`] is a second chat connection, one per unlocked account
//! (it lives on the client session). It carries no account credentials:
//! the WebSocket upgrade to `/v1/websocket/` on the chat host has no
//! `Authorization` (nor any other auth) header; each request carries its
//! own access header instead (an access key or a group send token, see
//! [`UnauthAccess`]). It connects on its first request, reuses the socket
//! while it is open, and on a connection-level failure (the socket cannot
//! be opened, drops, or a request on it fails or times out) reconnects
//! once per request, then fails with
//! `CoreError::Network("unauthenticated socket unavailable")`. An HTTP
//! answer, whatever its status, is not a connection failure: it is
//! returned to the caller.
//!
//! The socket is pumped only while a request runs: requests are serialized
//! (an async mutex held for the whole request, connect included), and the
//! request polls the connection's driver next to its own answer. An idle
//! socket the server closed in the meantime is noticed by the next request
//! (the driver ends, the request fails) and counts as that request's
//! connection failure. Lock order: callers hold the ACI lock (sends do) and
//! never the commit gate, the read-sync or persist lock: this lock is taken
//! after the ACI lock and network runs under it.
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
use futures::pin_mut;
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

    /// The request on the idle socket or a fresh one; one reconnect after a
    /// connection-level failure.
    async fn attempts(
        &self,
        verb: &str,
        path: &str,
        headers: &[String],
        body: Option<Vec<u8>>,
    ) -> Result<Response, CoreError> {
        for _ in 0..2 {
            let idle = self.idle.borrow_mut().take();
            let conn = match idle {
                Some(c) => c,
                None => match (self.connect)().await {
                    Ok(c) => c,
                    Err(_) => continue,
                },
            };
            if self.closed.get() {
                return Err(unavailable());
            }
            let UnauthConn { chat, mut driver } = conn;
            let req = chat.request(verb, path, headers.to_vec(), body.clone());
            let (r, alive) = match select(req, &mut driver).await {
                Either::Left((r, _)) => (r, !driver.is_terminated()),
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
                // Connection-level: drop this socket.
                Err(_) => continue,
            }
        }
        Err(unavailable())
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
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) async fn fetch_prekeys_unauth(
    chat: &impl Requester,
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
