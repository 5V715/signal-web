// SPDX-License-Identifier: AGPL-3.0-only

//! Sans-IO HTTP/1.1 and WebSocket (RFC 6455) client framing. Nothing in here
//! touches a socket: callers feed received bytes in and write returned bytes out.
//! All input is treated as attacker-controlled.

pub mod http;
pub mod oneshot;
pub mod storage_host;
pub mod tls;
pub mod ws;
