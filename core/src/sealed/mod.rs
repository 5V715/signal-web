// SPDX-License-Identifier: AGPL-3.0-only

//! Sealed sender: sending without revealing the sender to the server.
//!
//! - [`access`]: access keys (from a contact's profile key) and
//!   [`access::UnauthAccess`], the credential of an unauthenticated request.

pub mod access;
