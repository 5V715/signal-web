// SPDX-License-Identifier: AGPL-3.0-only

//! Waiting for the phone's link-and-sync archive (fact sheet §2.4.4).
//!
//! `GET /v1/devices/transfer_archive?timeout=<s>` on an authenticated chat
//! socket, long polls of at most [`POLL_S`] seconds until a deadline: 200
//! `{cdn, key}` is the archive, 200 `{error}` is `RELINK_REQUESTED` or
//! `CONTINUE_WITHOUT_UPLOAD` (any other error code counts as no history),
//! 204 means "poll again", 404 means no history. 429 and 5xx are transient
//! ([`CoreError::Network`]: the caller backs off and polls again); any other
//! status (a 4xx such as 400/401/403) will not change by polling again and,
//! like a malformed locator, is [`TransferOutcome::Rejected`]. Any other
//! error (an unparseable answer, the socket, the vault) stays an error.
//!
//! The deadline is Signal server time, never the browser clock (running out
//! deletes the transfer key): [`WAIT_MS`] after the first fresh server time
//! of the wait. Every answer's `X-Signal-Timestamp` goes through
//! [`ServerTime`] (implausible values are ignored); while no fresh server
//! time is known the wait never ends on its own, and each poll asks for the
//! full [`POLL_S`] (the server bounds it). The local clock only times out a
//! single poll that gets no answer. When the deadline is first set, the
//! caller's `started` hook persists its start (`import/requested` V2), so a
//! wait restarted by a reload or a new session keeps the original deadline.
//!
//! The locator's key is held in [`Zeroizing`] buffers here (answer body,
//! decoded key); residual copies in the chat/TLS receive buffers and in
//! serde_json's scratch are accepted.

use std::cell::Cell;

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;
use crate::cdn::archive_location;
use crate::chat::{Chat, Clock};
use crate::client::{Signal, unless_stopped};
use crate::expiry::ServerTime;

/// Longest single poll (Desktop: 5 minutes).
pub const POLL_S: u64 = 300;
/// Longest total wait (server maximum, Desktop: 1 hour), in server time.
pub const WAIT_MS: u64 = 3_600_000;
/// Extra time for an answer after the server's own poll timeout.
const POLL_SLACK_MS: u64 = 30_000;

/// `PartialEq` only in test builds (a derived comparison of the locator key
/// would not be constant time).
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub enum TransferOutcome {
    /// The archive's locator (the key is wiped on drop).
    Archive { cdn: u32, key: Zeroizing<String> },
    /// No archive is coming (404, `CONTINUE_WITHOUT_UPLOAD`, the deadline
    /// passed by server time).
    NoHistory,
    /// The phone asks the user to link again.
    RelinkRequested,
    /// The user skipped the wait.
    Skipped,
    /// A permanent failure of this wait: a status other than 200/204/404,
    /// 429 and 5xx, or a malformed locator. Polling again soon would only
    /// get the same answer (the caller pauses the job for long).
    Rejected,
}

impl std::fmt::Debug for TransferOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Archive { cdn, .. } => f
                .debug_struct("Archive")
                .field("cdn", cdn)
                .field("key", &"<redacted>")
                .finish(),
            Self::NoHistory => f.write_str("NoHistory"),
            Self::RelinkRequested => f.write_str("RelinkRequested"),
            Self::Skipped => f.write_str("Skipped"),
            Self::Rejected => f.write_str("Rejected"),
        }
    }
}

#[derive(Deserialize)]
struct Answer {
    cdn: Option<u32>,
    key: Option<String>,
    error: Option<String>,
}

impl Drop for Answer {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

fn perr(msg: &str) -> CoreError {
    CoreError::Protocol(format!("transfer archive: {msg}"))
}

/// Poll until the archive's locator arrives, the phone gives up, the wait
/// `deadline` (Signal server time; set here to [`WAIT_MS`] after the first
/// fresh server time if still `None`, and kept by the caller across
/// sockets) passes by `server` time, or `skip` fires. When this sets the
/// deadline it first awaits `started(start)` (the caller persists the
/// start; its error ends the wait). Every answer's `X-Signal-Timestamp` is
/// observed into `server`. Transport failures, 429 and 5xx are
/// [`CoreError::Network`] (the caller may retry with a new socket); other
/// unexpected statuses and a malformed locator are
/// [`TransferOutcome::Rejected`]; an unparseable answer is a
/// [`CoreError::Protocol`].
pub(crate) async fn wait_for_archive<C: Clock>(
    chat: &Chat,
    clock: &C,
    server: &ServerTime,
    deadline: &Cell<Option<u64>>,
    started: impl AsyncFn(u64) -> Result<(), CoreError>,
    skip: &Signal,
) -> Result<TransferOutcome, CoreError> {
    loop {
        if skip.is_set() {
            return Ok(TransferOutcome::Skipped);
        }
        let now = server.fresh_now_ms(clock.now_ms());
        if deadline.get().is_none()
            && let Some(n) = now
        {
            started(n).await?;
            deadline.set(Some(n.saturating_add(WAIT_MS)));
        }
        let timeout_s = match (deadline.get(), now) {
            (Some(d), Some(n)) => {
                let left = d.saturating_sub(n);
                if left == 0 {
                    return Ok(TransferOutcome::NoHistory);
                }
                left.div_ceil(1000).clamp(1, POLL_S)
            }
            // No fresh server time (none yet, or the local clock jumped):
            // a full poll, whose answer brings it.
            _ => POLL_S,
        };
        let path = format!("/v1/devices/transfer_archive?timeout={timeout_s}");
        let poll =
            chat.request_with_timeout("GET", &path, vec![], None, timeout_s * 1000 + POLL_SLACK_MS);
        let Some(resp) = unless_stopped(poll, skip).await else {
            return Ok(TransferOutcome::Skipped);
        };
        let resp = resp?;
        server.observe_headers(&resp.headers, clock.now_ms());
        match resp.status {
            204 => continue,
            404 => return Ok(TransferOutcome::NoHistory),
            200 => {}
            // Rate limited or a server error: transient, back off.
            s @ (429 | 500..=599) => {
                return Err(CoreError::Network(format!("transfer archive: HTTP {s}")));
            }
            // Any other status will not change by polling again.
            _ => return Ok(TransferOutcome::Rejected),
        }
        let body = Zeroizing::new(resp.body);
        let mut a: Answer = serde_json::from_slice(&body).map_err(|_| perr("bad answer"))?;
        drop(body);
        if let Some(e) = a.error.as_deref() {
            return Ok(match e {
                "RELINK_REQUESTED" => TransferOutcome::RelinkRequested,
                // CONTINUE_WITHOUT_UPLOAD and unknown codes.
                _ => TransferOutcome::NoHistory,
            });
        }
        let (Some(cdn), Some(key)) = (a.cdn, a.key.take().map(Zeroizing::new)) else {
            return Ok(TransferOutcome::Rejected);
        };
        // The location (and its path copy) is only checked here.
        if archive_location(cdn, &key).is_err() {
            return Ok(TransferOutcome::Rejected);
        }
        return Ok(TransferOutcome::Archive { cdn, key });
    }
}
