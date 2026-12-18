// SPDX-License-Identifier: AGPL-3.0-only

//! Sealed sender: sending without revealing the sender to the server.
//!
//! - [`access`]: access keys (from a contact's profile key) and
//!   [`access::UnauthAccess`], the credential of an unauthenticated request.
//! - [`cert`]: our sender certificate (fetch, verify, vault record).
//! - [`unauth`]: the lazily connected unauthenticated chat socket and the
//!   unauthenticated pre-key fetch.

pub mod access;
pub mod cert;
pub mod unauth;
