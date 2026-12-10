// SPDX-License-Identifier: AGPL-3.0-only

pub mod account;
pub mod attachment;
pub mod backup;
pub mod cdn;
pub mod chat;
pub mod client;
pub mod expiry;
pub mod kept;
pub mod model;
pub mod names;
pub mod net;
pub mod provision;
pub mod receive;
pub mod send;
pub mod store;
pub mod stores;
#[cfg(test)]
mod testutil;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

/// Errors surfaced by the core library.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("bad passphrase")]
    BadPassphrase,
    #[error("storage error: {0}")]
    Storage(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("network error: {0}")]
    Network(String),
    /// The server rejected our credentials (HTTP 401/403 on the WebSocket
    /// upgrade): the device was unlinked or its password is wrong.
    #[error("authentication rejected (HTTP {0})")]
    AuthFailed(u16),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_display_readably() {
        assert_eq!(CoreError::BadPassphrase.to_string(), "bad passphrase");
        assert_eq!(
            CoreError::Storage("disk".into()).to_string(),
            "storage error: disk"
        );
    }
}
