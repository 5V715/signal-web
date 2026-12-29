// SPDX-License-Identifier: AGPL-3.0-only

//! Call sends (signal-facts §12.7): what a linked Desktop sends when the
//! user declines a call, and nothing else (plan R5: no `Busy`, no
//! `NeedPermission`, no ring cancel is ever sent on its own).
//!
//! - [`Sender::send_call_message`]: one `Content { callMessage }`, as
//!   Desktop's `sendCallingMessage` (`ts/jobs/helpers/sendCallingMessage.
//!   preload.ts` L119-135 → `SendMessage.preload.ts` `sendCallingMessage`
//!   L2606-2640: `ContentHint.Default`, the given urgency). The ring's
//!   caller, ringer and group are checked again not blocked under the ACI
//!   lock, and the caller's follow-up (the line write) runs under the same
//!   lock. To a contact like [`Sender::send_typing_if`]'s direct half
//!   (`send/typing.rs`): the sealed inputs are read before the ACI lock and
//!   the message goes through [`Sender::deliver`] (sealed when possible,
//!   else identified). To our own ACI (a group ring's response):
//!   identified (Desktop `getSendOptions.preload.ts` L83-84), to our other
//!   devices only; having none is fine.
//! - [`Sender::send_call_event_sync`]: Desktop's `updateRemoteCallHistory`
//!   (CD L1410-1462): a padded `SyncMessage { callEvent }` to our own
//!   devices, `urgent: false`; having none is fine (Desktop skips the send
//!   then, `doWeHaveOtherDevices`).
//!
//! The timestamp is a fresh [`Sender::next_ts`]. Nothing is stored: no
//! message, queue entry or sync transcript. The errors name no id.

use libsignal_core::{Aci, ServiceId};

use super::{Requester, Sender, sync_padding};
use crate::CoreError;
use crate::accept;
use crate::provision::proto as sp;
use crate::store::{EncryptedStore, KvBackend};

/// The decline's refusal when nothing rings there (or the caller or group
/// is blocked).
pub(crate) const ERR_NO_CALL: &str = "no call";

/// Whether a ring of caller or ringer `peer` in group `group` is hidden by
/// the block lists `blocked` (signal-facts §12.5): the peer or the group
/// is blocked; a list or check that fails to read hides it too (never
/// shown wrongly, nothing sent).
pub(crate) async fn ring_hidden<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    blocked: &Result<accept::Blocked, CoreError>,
    peer: Option<Aci>,
    group: Option<[u8; 32]>,
) -> bool {
    let Ok(b) = blocked else {
        return true;
    };
    let by_peer = match peer {
        Some(aci) => accept::is_sender_blocked(store, b, &aci)
            .await
            .unwrap_or(true),
        None => false,
    };
    by_peer || group.is_some_and(|g| b.group_blocked(&g))
}

impl<B: KvBackend + Clone, R: Requester> Sender<B, R> {
    /// Send `cm` to `dest` (a contact, or our own ACI) at `now_ms`, with
    /// `urgent` (module docs), for the ring of caller or ringer `peer` in
    /// group `group`; then run `then` under the same ACI lock (the
    /// decline's line write: nothing is received between the send and it,
    /// so the order is Desktop's). The ring blocked by the time the ACI
    /// lock is held ([`ring_hidden`]): [`ERR_NO_CALL`], nothing sent and
    /// `then` not run. A failed send: its error, `then` not run.
    ///
    /// `then` runs while the ACI lock is held: it must not take that lock
    /// or send (the mutex is not re-entrant, so either would deadlock).
    pub(crate) async fn send_call_message<T>(
        &self,
        dest: &Aci,
        cm: sp::CallMessage,
        urgent: bool,
        now_ms: u64,
        (peer, group): (Option<Aci>, Option<[u8; 32]>),
        then: impl AsyncFnOnce() -> T,
    ) -> Result<T, CoreError> {
        let content = sp::Content {
            content: Some(sp::content::Content::CallMessage(cm)),
            ..Default::default()
        };
        let own = *dest == self.our_aci;
        let to = ServiceId::from(*dest);
        let to_str = to.service_id_string();
        // Before the ACI lock: the certificate fetch is a network call.
        let sealed = match self.unauth.as_deref() {
            Some(_) if !own => self.sealed_inputs(&to_str, now_ms).await,
            _ => None,
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err());
        }
        // Again right before it goes (a block sync meanwhile).
        let store = self.receiver.store();
        let blocked = accept::load_blocked(store).await;
        if ring_hidden(store, &blocked, peer, group).await {
            return Err(super::perr(ERR_NO_CALL));
        }
        let ts = self.next_ts(now_ms);
        {
            let _urgency = (!urgent).then(|| self.not_urgent());
            if own {
                self.send_to(&to_str, &content, ts, now_ms, true).await?;
            } else {
                self.deliver(&to, &to_str, &content, ts, now_ms, sealed)
                    .await?;
            }
        }
        Ok(then().await)
    }

    /// Tell our own devices of call event `ev` at `now_ms` (module docs).
    pub(crate) async fn send_call_event_sync(
        &self,
        ev: sp::sync_message::CallEvent,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        let content = sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(sp::sync_message::Content::CallEvent(ev)),
                padding: Some(sync_padding()),
                ..Default::default()
            })),
            ..Default::default()
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err());
        }
        let ts = self.next_ts(now_ms);
        let _urgency = self.not_urgent();
        let own = self.our_name();
        self.send_to(&own, &content, ts, now_ms, true).await
    }
}
