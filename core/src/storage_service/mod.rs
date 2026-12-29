// SPDX-License-Identifier: AGPL-3.0-only

//! Storage service reader (signal-facts §7.4; research §1) and its one
//! write, the pin list (§7.9): the phone's contact and group flags
//! (blocked, whitelisted, hidden) and, from the ACCOUNT record, the pinned
//! chats (§7.8) and the typing indicators setting (§11.3) only, from
//! `storage.signal.org`.
//!
//! - [`keys`]: the key chain (master key → storage key → manifest and item
//!   keys), AES-256-GCM opening, and the [`keys::KeysRecord`] a `Keys` sync
//!   leaves behind.
//! - [`http`]: storage credentials from the chat service, then
//!   `GET /v1/storage/manifest[/version/{v}]` and `PUT /v1/storage/read`
//!   (a read, despite the verb) on `storage.signal.org`.
//! - [`records`]: decrypting and decoding the manifest and the records.
//! - [`pinned`]: the pinned list's vault record ([`pinned::PinnedRecord`])
//!   and its safety bound.
//! - [`sync`]: one sync (network outside every lock, then the records
//!   applied in one commit) and Desktop's backoff for decrypt failures.
//! - [`typing`]: the typing indicators setting's vault record.
//! - [`wire`]: a strict protobuf wire reader, so the write copies every
//!   field it does not change byte for byte.
//! - [`write`]: the one write, the pin list: the ACCOUNT record's
//!   `pinnedConversations` (14) and the manifest rewritten at the wire
//!   level, sealed under a new ACCOUNT id into one `WriteOperation`.
//!
//! One write: the pin list. Nothing else is written to the storage
//! service: a pin write changes only `pinnedConversations` of the ACCOUNT
//! record and, in the manifest, the version, `sourceDevice` and that
//! record's id; it never creates or changes a master key, storage key or
//! `recordIkm`, and a missing manifest (404) is not created.
//!
//! Plaintexts are `Zeroizing` and dropped right after decoding; keys are
//! derived for each sync and zeroized on drop; credentials live in memory
//! only. Errors are fixed strings with at most an HTTP status, and every
//! type that holds an id or a key has a redacted `Debug`.

pub(crate) mod http;
pub(crate) mod keys;
pub(crate) mod pinned;
pub(crate) mod records;
pub(crate) mod sync;
pub(crate) mod typing;
// Until the storage job's pin write (pin from web Task 2) calls them.
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) mod wire;
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) mod write;

/// The trimmed `SignalStorage.proto` (package `signalstorage`), with the
/// redacted `Debug` of `build.rs`.
#[allow(dead_code, clippy::all, clippy::pedantic)]
pub(crate) mod proto {
    include!(concat!(env!("OUT_DIR"), "/signalstorage.rs"));
}

/// Unit tests; `varint` / `len_field` are shared with the client's
/// storage tests.
#[cfg(test)]
pub(crate) mod tests;
