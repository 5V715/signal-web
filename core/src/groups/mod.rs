// SPDX-License-Identifier: AGPL-3.0-only

//! Groups v2 (fact sheet §2.3, §2.6): the pinned zkgroup server parameters
//! that every group credential and endorsement is verified against, group
//! auth credentials, and the group state fetch and decode.

pub mod auth;
pub(crate) mod change;
pub mod fetch;
pub mod params;
pub mod refresh;
pub mod senderkey;
pub mod state;
pub mod tokens;
