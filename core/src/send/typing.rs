// SPDX-License-Identifier: AGPL-3.0-only

//! Typing indicator sends (signal-facts §11.2): Desktop's
//! `sendTypingMessage` (conv L1497-1604). One `Content { typingMessage {
//! timestamp, action, groupId } }` (`SendMessage.preload.ts` L1150-1192),
//! the envelope timestamp equal to the typing timestamp, sent
//! `online: true` and `urgent: false` ([`Sender::online_only`]): the server
//! delivers it only to connected devices and queues nothing.
//!
//! - **Direct**: sealed when possible, else identified, as other 1:1 sends
//!   ([`Sender::deliver`], the access-key and certificate rules included).
//!   Not to ourselves (Note to Self), not to a chat the core does not have
//!   (stored, or a pinned placeholder), not to a message request (a chat
//!   we have not accepted), not to a blocked contact.
//! - **Group**: the stored group state only (never a refresh, DIFFERS), with
//!   our send rules ([`crate::model::send_state`] `Ok`), accepted (not a
//!   message request), endorsements still
//!   valid by server time (else skipped, DIFFERS), at least one other
//!   member, not a blocked group; then the group fan-out (distribution
//!   messages `online: false`, the multi-recipient or per-member payload
//!   `online: true`), under the group's send lock.
//! - A STARTED goes only while the typing setting is on; a STOPPED is never
//!   held back by it (Desktop's pause timeout does not check it, conv
//!   L1344-1349).
//!
//! A typing message and a message to the same chat never cross: the caller
//! passes `current`, asked under the ACI lock (which every message send
//! holds for its whole send) right before the typing message goes; once a
//! send cleared the chat it says no, so a STARTED never lands after the
//! message that ended it.
//!
//! Nothing is stored: no message, conversation, queue entry, `Failed`
//! record or sync transcript (Desktop sends none for typing). A failure is
//! returned and dropped by the caller (the next refresh tries again). The
//! errors name no id.

use libsignal_core::{Aci, ServiceId};

use super::{Requester, Sender};
use crate::CoreError;
use crate::model::ConversationKind;
use crate::provision::proto as sp;
use crate::store::KvBackend;

/// The typing `Content`: `started` (STARTED, else STOPPED) at `ts`, in the
/// group with zkgroup identifier `group_id` (none: a direct chat).
pub(super) fn typing_content(started: bool, ts: u64, group_id: Option<[u8; 32]>) -> sp::Content {
    use sp::typing_message::Action;
    let action = if started {
        Action::Started
    } else {
        Action::Stopped
    };
    sp::Content {
        content: Some(sp::content::Content::TypingMessage(sp::TypingMessage {
            timestamp: Some(ts),
            action: Some(action as i32),
            group_id: group_id.map(|g| g.to_vec()),
        })),
        ..Default::default()
    }
}

impl<B: KvBackend + Clone, R: Requester> Sender<B, R> {
    /// [`Self::send_typing_if`], always current (tests).
    #[cfg(test)]
    pub(crate) async fn send_typing(
        &self,
        conv_id: &str,
        started: bool,
        now_ms: u64,
    ) -> Result<bool, CoreError> {
        self.send_typing_if(conv_id, started, now_ms, &|| true)
            .await
    }

    /// Tell chat `conv_id` that we `started` (else stopped) typing, at
    /// `now_ms` (module docs), if `current()` still says so under the ACI
    /// lock. `Ok(true)`: it was sent; `Ok(false)`: it was skipped and no
    /// message went out.
    pub(crate) async fn send_typing_if(
        &self,
        conv_id: &str,
        started: bool,
        now_ms: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<bool, CoreError> {
        if conv_id.starts_with("g:") {
            return self
                .send_group_typing(conv_id, started, now_ms, current)
                .await;
        }
        self.send_direct_typing(conv_id, started, now_ms, current)
            .await
    }

    /// The kind of `conv_id` when we may type there
    /// ([`crate::receive::typing_chat`]: a chat we have and accepted), with
    /// the session's listing cache. Reads only.
    pub(super) async fn typing_chat(
        &self,
        conv_id: &str,
    ) -> Result<Option<ConversationKind>, CoreError> {
        crate::receive::typing_chat(
            self.receiver.store(),
            &self.our_name(),
            conv_id,
            Some(self.receiver.sent_listed()),
        )
        .await
    }

    /// Whether a typing message may go now: a STARTED only while the
    /// setting is on.
    pub(super) async fn typing_allowed(&self, started: bool) -> Result<bool, CoreError> {
        Ok(!started || self.receiver.typing_enabled().await?)
    }

    /// The direct half of [`Self::send_typing`].
    async fn send_direct_typing(
        &self,
        conv_id: &str,
        started: bool,
        now_ms: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<bool, CoreError> {
        let Some(aci) = Aci::parse_from_service_id_string(conv_id) else {
            return Ok(false);
        };
        let dest = ServiceId::from(aci);
        let dest_str = dest.service_id_string();
        // A canonical id of a stored direct chat that is not ourselves.
        if dest_str != conv_id || dest_str == self.our_name() {
            return Ok(false);
        }
        // A chat we have and accepted (never a message request).
        match self.typing_chat(conv_id).await {
            Ok(Some(ConversationKind::Direct)) => {}
            Ok(_) | Err(CoreError::Decode(_)) => return Ok(false),
            Err(e) => return Err(e),
        }
        if !self.typing_allowed(started).await? || self.receiver.is_blocked(&aci).await? {
            return Ok(false);
        }
        // Before the ACI lock: the certificate fetch is a network call.
        let sealed = match self.unauth.as_deref() {
            Some(_) => self.sealed_inputs(&dest_str, now_ms).await,
            None => None,
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err());
        }
        // Again right before it goes (a sync or a send meanwhile; store
        // reads only): still current, allowed, accepted and not blocked.
        if !current()
            || !self.typing_allowed(started).await?
            || self.typing_chat(conv_id).await? != Some(ConversationKind::Direct)
            || self.receiver.is_blocked(&aci).await?
        {
            return Ok(false);
        }
        let ts = self.next_ts(now_ms);
        let content = typing_content(started, ts, None);
        let _online = self.online_only();
        self.deliver(&dest, &dest_str, &content, ts, now_ms, sealed)
            .await?;
        Ok(true)
    }
}
