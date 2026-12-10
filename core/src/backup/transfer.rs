// SPDX-License-Identifier: AGPL-3.0-only

//! Waiting for the phone's link-and-sync archive (fact sheet §2.4.4).
//!
//! `GET /v1/devices/transfer_archive?timeout=<s>` on an authenticated chat
//! socket, long polls of at most [`POLL_S`] seconds until a deadline (the
//! caller uses [`WAIT_MS`]): 200 `{cdn, key}` is the archive, 200 `{error}`
//! is `RELINK_REQUESTED` or `CONTINUE_WITHOUT_UPLOAD` (any other error code
//! counts as no history), 204 means "poll again", 404 means no history.
//! Every answer's `X-Signal-Timestamp` is reported as Signal server time.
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
use crate::client::{Signal, header_value, unless_stopped};

/// Longest single poll (Desktop: 5 minutes).
pub const POLL_S: u64 = 300;
/// Longest total wait (server maximum, Desktop: 1 hour).
pub const WAIT_MS: u64 = 3_600_000;
/// Extra time for an answer after the server's own poll timeout.
const POLL_SLACK_MS: u64 = 30_000;

#[derive(Clone, PartialEq, Eq)]
pub enum TransferOutcome {
    /// The archive's locator (the key is wiped on drop).
    Archive { cdn: u32, key: Zeroizing<String> },
    /// No archive is coming (404, `CONTINUE_WITHOUT_UPLOAD`, deadline).
    NoHistory,
    /// The phone asks the user to link again.
    RelinkRequested,
    /// The user skipped the wait.
    Skipped,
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

/// Poll until the archive's locator arrives, the phone gives up, `deadline_ms`
/// (on `clock`) passes, or `skip` fires. Transport failures and unexpected
/// statuses are errors (the caller may retry with a new socket); a malformed
/// locator is a [`CoreError::Protocol`]. `server_ms` gets the latest
/// `X-Signal-Timestamp`.
pub(crate) async fn wait_for_archive<C: Clock>(
    chat: &Chat,
    clock: &C,
    deadline_ms: u64,
    skip: &Signal,
    server_ms: &Cell<Option<u64>>,
) -> Result<TransferOutcome, CoreError> {
    loop {
        if skip.is_set() {
            return Ok(TransferOutcome::Skipped);
        }
        let left = deadline_ms.saturating_sub(clock.now_ms());
        if left == 0 {
            return Ok(TransferOutcome::NoHistory);
        }
        let timeout_s = left.div_ceil(1000).clamp(1, POLL_S);
        let path = format!("/v1/devices/transfer_archive?timeout={timeout_s}");
        let poll =
            chat.request_with_timeout("GET", &path, vec![], None, timeout_s * 1000 + POLL_SLACK_MS);
        let Some(resp) = unless_stopped(poll, skip).await else {
            return Ok(TransferOutcome::Skipped);
        };
        let resp = resp?;
        if let Some(ts) =
            header_value(&resp.headers, "x-signal-timestamp").and_then(|v| v.parse().ok())
        {
            server_ms.set(Some(ts));
        }
        match resp.status {
            204 => continue,
            404 => return Ok(TransferOutcome::NoHistory),
            200 => {}
            s => {
                return Err(CoreError::Network(format!("transfer archive: HTTP {s}")));
            }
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
            return Err(perr("answer without a locator"));
        };
        // The location (and its path copy) is only checked here.
        archive_location(cdn, &key)?;
        return Ok(TransferOutcome::Archive { cdn, key });
    }
}
