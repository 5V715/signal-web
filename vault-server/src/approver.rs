// SPDX-License-Identifier: AGPL-3.0-only
//! User approval of a new browser session.

use std::io::{BufRead, Write};

/// Asks the user whether a browser may open a session.
///
/// Implementations show `device_name` and the 6-digit `sas`, which the user must
/// compare with the code the browser shows, and return `true` only on an explicit
/// confirmation (biometric prompt on Android, a terminal prompt in development).
/// The server cancels the call (drops the future) after its approval timeout or
/// when the session ends; implementations must treat that as a denial.
///
/// `device_name` is browser-supplied text (at most 64 bytes, no control
/// characters, but possibly bidi or look-alike characters): display it as
/// untrusted.
#[async_trait::async_trait]
pub trait Approver: Send + Sync {
    async fn approve(&self, device_name: &str, sas: &str) -> bool;
}

/// Development approver: prompts on stderr and reads `y`/`n` from stdin.
///
/// The blocking stdin read runs on a blocking thread; if the server times the
/// approval out, that thread stays parked until the next line of input (which is
/// then ignored).
#[derive(Debug, Default, Clone, Copy)]
pub struct TerminalApprover;

#[async_trait::async_trait]
impl Approver for TerminalApprover {
    async fn approve(&self, device_name: &str, sas: &str) -> bool {
        let prompt = format!(
            "Allow \"{}\" to open a vault session?\nCode: {sas}  (must match the browser)\n[y/N] ",
            device_name.escape_debug()
        );
        tokio::task::spawn_blocking(move || {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(prompt.as_bytes());
            let _ = err.flush();
            let mut line = String::new();
            if std::io::stdin().lock().read_line(&mut line).is_err() {
                return false;
            }
            matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes")
        })
        .await
        .unwrap_or(false)
    }
}
