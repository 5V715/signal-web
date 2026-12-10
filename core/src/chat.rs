// SPDX-License-Identifier: AGPL-3.0-only

//! Signal chat-service protocol: protobuf `WebSocketMessage` request/response
//! multiplexing over a WebSocket. [`ChatConnection`] is sans-IO (decoded ws
//! frames in, ws frames out); [`socket`] composes it with TLS, HTTP upgrade and
//! the WS codec over an abstract [`Transport`].

use crate::net::ws::Frame;
use prost::Message;
use std::time::Duration;

pub mod socket;
pub use socket::{
    Chat, ChatDriver, Clock, IncomingRequest, IncomingStream, Response, Transport, connect,
};

#[allow(clippy::all, clippy::pedantic, unreachable_pub)]
pub(crate) mod proto {
    include!(concat!(env!("OUT_DIR"), "/signal.proto.chat_websocket.rs"));
}
use proto::{WebSocketMessage, WebSocketRequestMessage, WebSocketResponseMessage};

/// Interval between keepalive requests, and how long one may stay unanswered.
pub const KEEPALIVE_INTERVAL_MS: u64 = 30_000;
pub const KEEPALIVE_TIMEOUT_MS: u64 = 30_000;
const KEEPALIVE_PATH: &str = "/v1/keepalive";

/// What a received frame means to the chat layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatEvent {
    /// Answer to a request we sent (keepalive answers are
    /// [`Self::KeepaliveAnswered`]).
    Response {
        id: u64,
        status: u16,
        headers: Vec<String>,
        body: Vec<u8>,
    },
    /// Server-initiated request; must be answered with [`ChatConnection::respond`].
    Request {
        id: u64,
        verb: String,
        path: String,
        headers: Vec<String>,
        body: Vec<u8>,
    },
    /// Our keepalive was answered (consumed here); its headers carry
    /// Signal's `X-Signal-Timestamp`.
    KeepaliveAnswered { headers: Vec<String> },
    /// A binary frame that is not a well-formed `WebSocketMessage`.
    Malformed(String),
}

/// Sans-IO request multiplexer and keepalive scheduler.
#[derive(Debug)]
pub struct ChatConnection {
    next_id: u64,
    last_keepalive_ms: u64,
    /// (request id, send time) of the unanswered keepalive.
    keepalive: Option<(u64, u64)>,
}

fn encode(msg: WebSocketMessage) -> Frame {
    Frame::Binary(msg.encode_to_vec())
}

impl ChatConnection {
    /// `now_ms` is the connection time; the first keepalive is due 30 s later.
    pub fn new(now_ms: u64) -> Self {
        Self {
            next_id: 1,
            last_keepalive_ms: now_ms,
            keepalive: None,
        }
    }

    /// Build a request frame with a fresh id. Headers are `name:value` lines.
    pub fn send_request(
        &mut self,
        verb: &str,
        path: &str,
        headers: Vec<String>,
        body: Option<Vec<u8>>,
    ) -> (u64, Frame) {
        let id = self.next_id;
        self.next_id += 1;
        let frame = encode(WebSocketMessage {
            r#type: Some(proto::web_socket_message::Type::Request as i32),
            request: Some(WebSocketRequestMessage {
                verb: Some(verb.into()),
                path: Some(path.into()),
                body,
                headers,
                id: Some(id),
            }),
            response: None,
        });
        (id, frame)
    }

    /// Acknowledge a server request.
    pub fn respond(&mut self, id: u64, status: u16) -> Frame {
        encode(WebSocketMessage {
            r#type: Some(proto::web_socket_message::Type::Response as i32),
            request: None,
            response: Some(WebSocketResponseMessage {
                id: Some(id),
                status: Some(status.into()),
                message: Some(if status == 200 { "OK" } else { "" }.into()),
                headers: vec![],
                body: None,
            }),
        })
    }

    /// Interpret one received frame. Non-binary frames carry nothing for us.
    pub fn on_frame(&mut self, frame: Frame) -> Vec<ChatEvent> {
        let Frame::Binary(bytes) = frame else {
            return vec![];
        };
        let msg = match WebSocketMessage::decode(&bytes[..]) {
            Ok(m) => m,
            Err(e) => return vec![ChatEvent::Malformed(format!("bad protobuf: {e}"))],
        };
        if let Some(r) = msg.request {
            let (Some(id), Some(verb), Some(path)) = (r.id, r.verb, r.path) else {
                return vec![ChatEvent::Malformed("request missing id/verb/path".into())];
            };
            return vec![ChatEvent::Request {
                id,
                verb,
                path,
                headers: r.headers,
                body: r.body.unwrap_or_default(),
            }];
        }
        if let Some(r) = msg.response {
            let Some(id) = r.id else {
                return vec![ChatEvent::Malformed("response missing id".into())];
            };
            let Some(Ok(status)) = r.status.map(u16::try_from) else {
                return vec![ChatEvent::Malformed(
                    "response status missing or out of range".into(),
                )];
            };
            if self.keepalive.is_some_and(|(kid, _)| kid == id) {
                self.keepalive = None;
                return vec![ChatEvent::KeepaliveAnswered { headers: r.headers }];
            }
            return vec![ChatEvent::Response {
                id,
                status,
                headers: r.headers,
                body: r.body.unwrap_or_default(),
            }];
        }
        vec![ChatEvent::Malformed("neither request nor response".into())]
    }

    /// A keepalive request frame if one is due (30 s since the previous send)
    /// and none is outstanding.
    pub fn keepalive_due(&mut self, now_ms: u64) -> Option<Frame> {
        if self.keepalive.is_some()
            || now_ms.saturating_sub(self.last_keepalive_ms) < KEEPALIVE_INTERVAL_MS
        {
            return None;
        }
        let (id, frame) = self.send_request("GET", KEEPALIVE_PATH, vec![], None);
        self.last_keepalive_ms = now_ms;
        self.keepalive = Some((id, now_ms));
        Some(frame)
    }

    /// True if the outstanding keepalive has gone unanswered for 30 s.
    pub fn keepalive_timed_out(&self, now_ms: u64) -> bool {
        self.keepalive
            .is_some_and(|(_, sent)| now_ms.saturating_sub(sent) >= KEEPALIVE_TIMEOUT_MS)
    }

    /// Milliseconds until the next keepalive send or timeout check (at least 1).
    pub fn next_wakeup_ms(&self, now_ms: u64) -> u64 {
        let deadline = match self.keepalive {
            Some((_, sent)) => sent + KEEPALIVE_TIMEOUT_MS,
            None => self.last_keepalive_ms + KEEPALIVE_INTERVAL_MS,
        };
        deadline.saturating_sub(now_ms).max(1)
    }
}

/// Reconnect delay: 1 s, doubling, capped at 60 s.
#[derive(Debug, Default)]
pub struct Backoff {
    attempt: u32,
}

impl Backoff {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_delay(&mut self) -> Duration {
        let ms = (1_000u64 << self.attempt.min(6)).min(60_000);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_millis(ms)
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

#[cfg(test)]
mod tests;
