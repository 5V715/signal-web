// SPDX-License-Identifier: AGPL-3.0-only

pub mod account;
pub mod chat;
pub mod model;
pub mod net;
pub mod provision;
pub mod receive;
pub mod send;
pub mod store;
pub mod stores;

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
