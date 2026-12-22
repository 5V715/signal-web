// SPDX-License-Identifier: AGPL-3.0-only

//! Opaque member handles for the mention picker (signal-facts 6.3).
//!
//! The renderer never sees an ACI: [`crate::client::Client::group_members`]
//! hands out, per member of a group, a handle of 16 random bytes (the
//! system RNG) as 32 lowercase hex characters, and a send names mentions
//! by handle. A handle is bound to its conversation; the map lives in the
//! session's memory only and is cleared on lock (a handle of an earlier
//! session is unknown). The same member of the same group keeps its handle
//! within a session. At most [`MAX_MEMBER_HANDLES`] are held: a listing
//! that would need more drops all of them first (the old ones go stale).

use crate::provision::SystemRng;
use libsignal_core::Aci;
use rand_core09::RngCore;
use std::collections::HashMap;
use std::fmt;

/// Most handles held at once.
pub(crate) const MAX_MEMBER_HANDLES: usize = 4096;

/// Length of a handle (hex characters).
pub(crate) const HANDLE_LEN: usize = 32;

#[derive(Default)]
pub(crate) struct MemberHandles {
    by_handle: HashMap<String, (String, Aci)>,
    by_member: HashMap<(String, Aci), String>,
}

impl fmt::Debug for MemberHandles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemberHandles")
            .field("len", &self.by_handle.len())
            .finish()
    }
}

fn fresh_handle() -> String {
    let mut b = [0u8; HANDLE_LEN / 2];
    SystemRng.fill_bytes(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl MemberHandles {
    /// Make room for `n` new handles (dropping all when they would not
    /// fit).
    pub(crate) fn reserve(&mut self, n: usize) {
        if self.by_handle.len().saturating_add(n) > MAX_MEMBER_HANDLES {
            self.clear();
        }
    }

    /// The handle of member `aci` of conversation `conv` (minted on first
    /// use).
    pub(crate) fn handle_for(&mut self, conv: &str, aci: Aci) -> String {
        let key = (conv.to_owned(), aci);
        if let Some(h) = self.by_member.get(&key) {
            return h.clone();
        }
        let mut h = fresh_handle();
        while self.by_handle.contains_key(&h) {
            h = fresh_handle();
        }
        self.by_handle.insert(h.clone(), key.clone());
        self.by_member.insert(key, h.clone());
        h
    }

    /// The member a handle of conversation `conv` names; `None` for a
    /// handle that is unknown or of another conversation.
    pub(crate) fn resolve(&self, conv: &str, handle: &str) -> Option<Aci> {
        if handle.len() != HANDLE_LEN {
            return None;
        }
        self.by_handle
            .get(handle)
            .filter(|(c, _)| c == conv)
            .map(|(_, a)| *a)
    }

    /// The handle member `aci` of `conv` already has, if any.
    pub(crate) fn resolve_member(&self, conv: &str, aci: Aci) -> Option<&str> {
        self.by_member
            .get(&(conv.to_owned(), aci))
            .map(String::as_str)
    }

    pub(crate) fn clear(&mut self) {
        self.by_handle.clear();
        self.by_member.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_drops_every_handle() {
        let mut h = MemberHandles::default();
        let first = Aci::from_uuid_bytes([1; 16]);
        let kept = h.handle_for("g:aa", first);
        for i in 1..MAX_MEMBER_HANDLES {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&(i as u64).to_le_bytes());
            b[15] = 0xee;
            h.handle_for("g:bb", Aci::from_uuid_bytes(b));
        }
        assert_eq!(h.by_handle.len(), MAX_MEMBER_HANDLES);
        // Room for what fits: nothing is dropped.
        h.reserve(0);
        assert_eq!(h.resolve("g:aa", &kept), Some(first));
        // One more would not fit: all go, the old ones are stale.
        h.reserve(1);
        assert_eq!(h.by_handle.len(), 0);
        assert_eq!(h.resolve("g:aa", &kept), None);
        let again = h.handle_for("g:aa", first);
        assert_ne!(again, kept);
        assert_eq!(h.resolve("g:aa", &again), Some(first));
        // A handle names only its own conversation.
        assert_eq!(h.resolve("g:bb", &again), None);
        assert!(!format!("{h:?}").contains(&again));
    }
}
