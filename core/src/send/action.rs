// SPDX-License-Identifier: AGPL-3.0-only

//! Sending our own reactions, edits and deletes for everyone
//! (`docs/protocol/signal-facts.md` 6.4-6.6), one queued entry
//! ([`ActionEntry`], [`super::queue`]) at a time, through the same 1:1
//! (sealed when possible) and group (sender key) paths as texts, followed
//! by the sync transcript to our own devices.
//!
//! What goes out is built from the store **under the ACI lock**, right
//! before it is encrypted ([`Sender::resolve`]): an entry holds references
//! only. A reaction or edit whose target is gone, deleted for everyone or
//! expired by Signal server time by then is not sent at all
//! ([`ActionSent::Cancelled`]); a delete always goes (it names a
//! timestamp only). The sender certificate and access key are read before
//! that lock, the group refresh under the group's send lock only, as for
//! texts. The delivery itself (encrypt, PUT, transcript) runs under the
//! ACI lock, by the send paths' existing convention (the protocol stores
//! allow one operation at a time); no other network call does.
//!
//! The wire shapes are Desktop's (`SendMessage.preload.ts`):
//!
//! - reaction: `DataMessage { reaction { emoji, remove, targetAuthorAciBinary,
//!   targetSentTimestamp }, timestamp, profileKey, expireTimer (+ version),
//!   groupV2, requiredProtocolVersion 0 }` (`jobs/helpers/sendReaction.preload.ts`
//!   L153-218, `SendMessage.preload.ts` L690-701, L734);
//! - delete: `DataMessage { delete { targetSentTimestamp }, timestamp,
//!   profileKey, groupV2, requiredProtocolVersion 0 }`, no timer
//!   (`jobs/helpers/sendDeleteForEveryone.preload.ts` L139-251);
//! - edit: `EditMessage { targetSentTimestamp: the version before this edit,
//!   dataMessage { body, bodyRanges, the original's attachments, the
//!   stored quote (wiped when its original is deleted or expired by now,
//!   [`compose::check_stored_quote`]), timestamp = the edit's, profileKey, expireTimer, groupV2,
//!   requiredProtocolVersion } }` (`SendMessage.preload.ts` L861-874,
//!   `util/sendEditedMessage.preload.ts` L101-176).
//!
//! The transcript (`SyncMessage.Sent`) carries the same `DataMessage`, or
//! the `EditMessage` as `editMessage`; Note to Self (and a group of only
//! us) sends the transcript only.

use super::compose::{self, Compose};
use super::group::WipedContent;
use super::queue::{ActionEntry, ActionKind};
use super::{Requester, Sender, perr, sync_padding};
use crate::CoreError;
use crate::model::{BodyRange, Message};
use crate::provision::proto as sp;
use crate::store::KvBackend;
use libsignal_core::{Aci, ServiceId};

/// How a send of an entry ended without an error. `Debug` shows counts
/// only (no member ids).
#[derive(PartialEq, Eq)]
pub(crate) enum ActionSent {
    /// It went out: `not_delivered` are the group members it did not reach
    /// (empty: done); `delivered_any`: somebody got it in this attempt;
    /// `delivered`: the group members that got it in this attempt;
    /// `sync`: whether the transcript to our own devices went (`None`: none
    /// was tried, nobody got it or nothing was owed).
    Sent {
        not_delivered: Vec<Aci>,
        delivered_any: bool,
        delivered: Vec<Aci>,
        sync: Option<bool>,
    },
    /// Its target is gone, deleted or expired: nothing was sent (the entry
    /// is dropped).
    Cancelled,
}

/// A failed send of an entry: the error, the group members still not
/// reached (`None`: nothing is known, all of them), whether somebody
/// got it in this attempt (and which group members did), and whether its
/// transcript went (as [`ActionSent::Sent`]). `Debug` shows counts only.
pub(crate) struct ActionFailure {
    pub(crate) error: CoreError,
    pub(crate) not_delivered: Option<Vec<Aci>>,
    pub(crate) delivered_any: bool,
    pub(crate) delivered: Vec<Aci>,
    pub(crate) sync: Option<bool>,
}

/// The kind of `e` only (its text may name a host or a status).
fn error_kind(e: &CoreError) -> &'static str {
    match e {
        CoreError::Network(_) => "Network",
        CoreError::Protocol(_) => "Protocol",
        CoreError::Storage(_) => "Storage",
        CoreError::Decode(_) => "Decode",
        CoreError::AuthFailed(_) => "AuthFailed",
        _ => "Other",
    }
}

impl std::fmt::Debug for ActionSent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sent {
                not_delivered,
                delivered_any,
                delivered,
                sync,
            } => f
                .debug_struct("Sent")
                .field("not_delivered", &not_delivered.len())
                .field("delivered_any", delivered_any)
                .field("delivered", &delivered.len())
                .field("sync", sync)
                .finish(),
            Self::Cancelled => f.write_str("Cancelled"),
        }
    }
}

impl std::fmt::Debug for ActionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActionFailure")
            .field("error", &error_kind(&self.error))
            .field("not_delivered", &self.not_delivered.as_ref().map(Vec::len))
            .field("delivered_any", &self.delivered_any)
            .field("delivered", &self.delivered.len())
            .field("sync", &self.sync)
            .finish()
    }
}

impl From<CoreError> for ActionFailure {
    fn from(error: CoreError) -> Self {
        Self {
            error,
            not_delivered: None,
            delivered_any: false,
            delivered: vec![],
            sync: None,
        }
    }
}

/// What the conversation puts on every action message: its timer (and
/// version, direct chats) and, for a group, its master key and revision.
pub(crate) struct Base {
    pub(crate) timer: Option<u32>,
    pub(crate) version: u32,
    pub(crate) group: Option<([u8; 32], u32)>,
}

/// A built action message.
pub(crate) enum Built {
    Data(sp::DataMessage),
    Edit(sp::EditMessage),
}

impl Built {
    /// The `Content` to send (key material wiped on drop).
    pub(super) fn content(&self) -> WipedContent {
        match self {
            Self::Data(dm) => WipedContent::data(dm.clone()),
            Self::Edit(em) => WipedContent(sp::Content {
                content: Some(sp::content::Content::EditMessage(em.clone())),
                ..Default::default()
            }),
        }
    }

    /// The `SyncMessage.Sent` of it (`dest`: a direct chat's peer).
    pub(crate) fn sent(
        &self,
        ts: u64,
        dest: Option<&str>,
        unidentified: Vec<sp::sync_message::sent::UnidentifiedDeliveryStatus>,
        recipient_update: bool,
    ) -> sp::sync_message::Sent {
        let (message, edit_message) = match self {
            Self::Data(dm) => (Some(dm.clone()), None),
            Self::Edit(em) => (None, Some(em.clone())),
        };
        sp::sync_message::Sent {
            destination_service_id: dest.map(str::to_owned),
            timestamp: Some(ts),
            message,
            edit_message,
            unidentified_status: unidentified,
            is_recipient_update: recipient_update.then_some(true),
            ..Default::default()
        }
    }
}

impl Drop for Built {
    fn drop(&mut self) {
        // Our profile key, the master key and attachment keys.
        let c = match self {
            Self::Data(dm) => WipedContent::data(std::mem::take(dm)),
            Self::Edit(em) => WipedContent(sp::Content {
                content: Some(sp::content::Content::EditMessage(std::mem::take(em))),
                ..Default::default()
            }),
        };
        drop(c);
    }
}

/// The new version of an edit to build ([`Sender::own_transcript`]).
pub(crate) struct EditInput<'a> {
    pub(crate) body: &'a str,
    pub(crate) ranges: &'a [BodyRange],
}

/// The sent timestamp of the newest version of `m` (Desktop
/// `getMessageSentTimestamp`).
pub(crate) fn newest_ts(m: &Message) -> u64 {
    m.edited_at.unwrap_or(m.ts)
}

impl<B: KvBackend + Clone, R: Requester> Sender<B, R> {
    /// A fresh strictly increasing sent timestamp (also used by the
    /// client for an action's own timestamp). Call with the ACI lock held.
    pub(crate) fn next_ts(&self, now_ms: u64) -> u64 {
        let ts = now_ms.max(self.last_ts.get() + 1);
        self.last_ts.set(ts);
        ts
    }

    /// The timer and group context of conversation `conv` (module docs).
    pub(crate) async fn action_base(&self, conv: &str) -> Result<Base, CoreError> {
        if conv.starts_with("g:") {
            let g = crate::receive::get_group(self.receiver.store(), conv)
                .await?
                .ok_or_else(|| perr("unknown group"))?;
            let state = g.state.as_ref();
            return Ok(Base {
                timer: state.and_then(|s| s.timer_secs).filter(|t| *t > 0),
                version: 0,
                group: Some((g.master_key, state.map_or(0, |s| s.revision))),
            });
        }
        let (timer, version) = self.receiver.expire_timer(conv).await?;
        Ok(Base {
            timer,
            version,
            group: None,
        })
    }

    fn action_data(&self, ts: u64, base: &Base, timer: bool) -> sp::DataMessage {
        let mut dm = sp::DataMessage {
            timestamp: Some(ts),
            profile_key: Some(self.profile_key.to_vec()),
            group_v2: base.group.map(|(key, revision)| sp::GroupContextV2 {
                master_key: Some(key.to_vec()),
                revision: Some(revision),
                group_change: None,
            }),
            ..Default::default()
        };
        if timer {
            dm.expire_timer = base.timer;
            dm.expire_timer_version = Some(base.version).filter(|v| *v > 0);
        }
        dm
    }

    /// The edit `edit_ts` of our message `m` with the new version `input`,
    /// naming `target_ts` (the version before it). Caller holds the ACI
    /// lock: the quote is checked against the store now.
    async fn edit_built(
        &self,
        m: &Message,
        input: &EditInput<'_>,
        edit_ts: u64,
        target_ts: u64,
        base: &Base,
        server_now: Option<u64>,
    ) -> Result<Built, CoreError> {
        // The quote stays as stored (Desktop: kept if unchanged; a wiped
        // one goes with its author and id only), unless its original was
        // deleted or expired by now: then wiped, as a resend's
        // ([`compose::fresh`]).
        let mut quote = m.quote.clone();
        if let Some(q) = quote.as_mut() {
            compose::check_stored_quote(self.receiver.store(), &m.conv_id, q, server_now).await?;
        }
        let mut dm = self.action_data(edit_ts, base, true);
        dm.body = Some(input.body.to_owned());
        dm.attachments = super::attachment::pointers(&m.attachments);
        Compose {
            quote,
            ranges: input.ranges.to_vec(),
        }
        .apply(&mut dm);
        Ok(Built::Edit(sp::EditMessage {
            target_sent_timestamp: Some(target_ts),
            data_message: Some(dm),
        }))
    }

    /// The message of `e` as it may go now, read from the store (caller
    /// holds the ACI lock), or `None` when it must not go (module docs).
    pub(crate) async fn resolve(
        &self,
        e: &ActionEntry,
        base: &Base,
        server_now: Option<u64>,
    ) -> Result<Option<Built>, CoreError> {
        let target = match &e.kind {
            ActionKind::Delete { target_ts, .. } => {
                let mut dm = self.action_data(e.ts, base, false);
                dm.delete = Some(sp::data_message::Delete {
                    target_sent_timestamp: Some(*target_ts),
                });
                Compose::default().apply(&mut dm);
                return Ok(Some(Built::Data(dm)));
            }
            ActionKind::Reaction { target, .. } | ActionKind::Edit { target } => target,
            ActionKind::Receipt { .. } => return Ok(None),
        };
        let m = match crate::receive::get_message(self.receiver.store(), &e.conv, target).await {
            Ok(Some(m)) => m,
            Ok(None) | Err(CoreError::Decode(_)) => return Ok(None),
            Err(err) => return Err(err),
        };
        if m.deleted || m.conv_id != e.conv || compose::expired(&m, server_now) {
            return Ok(None);
        }
        match &e.kind {
            ActionKind::Reaction {
                target_ts,
                emoji,
                remove,
                ..
            } => {
                let Some(author) = Aci::parse_from_service_id_string(&m.sender) else {
                    return Ok(None);
                };
                let mut dm = self.action_data(e.ts, base, true);
                dm.reaction = Some(sp::data_message::Reaction {
                    emoji: Some(emoji.clone()),
                    remove: Some(*remove),
                    target_author_aci_binary: Some(uuid::Uuid::from(author).as_bytes().to_vec()),
                    target_sent_timestamp: Some(*target_ts),
                    ..Default::default()
                });
                Compose::default().apply(&mut dm);
                Ok(Some(Built::Data(dm)))
            }
            ActionKind::Edit { .. } => {
                if !m.outgoing || m.sender != self.our_name() {
                    return Ok(None);
                }
                // The version this edit made (its body and ranges, also
                // when a later edit superseded it: Desktop's
                // `getPropForTimestamp`), and the one before it.
                let (body, ranges, prev) = if m.edited_at == Some(e.ts) {
                    let prev = m.revisions.last().map_or(m.ts, |r| r.ts);
                    (m.body.clone(), m.ranges.clone(), prev)
                } else {
                    let Some(i) = m
                        .revisions
                        .iter()
                        .position(|r| r.ts == e.ts && r.ts != m.ts)
                    else {
                        return Ok(None);
                    };
                    let Some(prev) = i.checked_sub(1).map(|p| m.revisions[p].ts) else {
                        return Ok(None);
                    };
                    (
                        m.revisions[i].body.clone(),
                        m.revisions[i].ranges.clone(),
                        prev,
                    )
                };
                let input = EditInput {
                    body: &body,
                    ranges: &ranges,
                };
                Ok(Some(
                    self.edit_built(&m, &input, e.ts, prev, base, server_now)
                        .await?,
                ))
            }
            ActionKind::Delete { .. } | ActionKind::Receipt { .. } => {
                unreachable!("returned above")
            }
        }
    }

    /// The transcript our other devices get for `e`, applied locally
    /// before the first send (the client calls it with the ACI lock held):
    /// for an edit, of the new version `edit` of the stored message (not
    /// yet applied), else as [`Self::resolve`] builds it. `None`: the
    /// target is gone (nothing is applied or queued then).
    pub(crate) async fn own_transcript(
        &self,
        e: &ActionEntry,
        edit: Option<EditInput<'_>>,
        now_ms: u64,
    ) -> Result<Option<sp::sync_message::Sent>, CoreError> {
        let base = self.action_base(&e.conv).await?;
        let dest = (!e.conv.starts_with("g:")).then_some(e.conv.as_str());
        let built = match (&e.kind, edit) {
            (ActionKind::Edit { target }, Some(input)) => {
                let Some(m) =
                    crate::receive::get_message(self.receiver.store(), &e.conv, target).await?
                else {
                    return Ok(None);
                };
                let target_ts = newest_ts(&m);
                let server_now = self.server_time.fresh_now_ms(now_ms);
                self.edit_built(&m, &input, e.ts, target_ts, &base, server_now)
                    .await?
            }
            _ => match self
                .resolve(e, &base, self.server_time.fresh_now_ms(now_ms))
                .await?
            {
                Some(b) => b,
                None => return Ok(None),
            },
        };
        Ok(Some(built.sent(e.ts, dest, vec![], false)))
    }

    /// Send the queued action `e` (module docs): 1:1 or group, then the
    /// transcript. A retry (`e.attempts > 0`) goes with the same
    /// timestamp; a group retry only to `e.pending` still in the group.
    /// An entry whose recipients all have it but whose transcript is owed
    /// ([`ActionEntry::sync_owed`]) sends the transcript alone, rebuilt
    /// from the store under the ACI lock as any send.
    pub(crate) async fn send_action(
        &self,
        e: &ActionEntry,
        now_ms: u64,
    ) -> Result<ActionSent, ActionFailure> {
        if let ActionKind::Receipt { sender, timestamps } = &e.kind {
            let sender = Aci::from_uuid_bytes(*sender);
            return self
                .send_read_receipt(e.ts, sender, timestamps, now_ms)
                .await;
        }
        if e.conv.starts_with("g:") {
            return self.send_group_action(e, now_ms).await;
        }
        let dest = ServiceId::parse_from_service_id_string(&e.conv)
            .ok_or_else(|| perr("bad conversation id"))?;
        let dest_str = dest.service_id_string();
        let note_to_self = dest_str == self.our_name();
        // The recipient has it (a transcript is only tried after it did):
        // our own devices alone are owed it.
        let sync_only = e.sync_owed && (note_to_self || e.reached);
        // Before the ACI lock: the certificate fetch is a network call.
        let sealed = match self.unauth.as_deref() {
            Some(_) if !note_to_self && !sync_only => self.sealed_inputs(&dest_str, now_ms).await,
            _ => None,
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err().into());
        }
        let base = self.action_base(&dest_str).await?;
        let server_now = self.server_time.fresh_now_ms(now_ms);
        let Some(built) = self.resolve(e, &base, server_now).await? else {
            return Ok(ActionSent::Cancelled);
        };
        let sealed = if note_to_self || sync_only {
            false
        } else {
            let content = built.content();
            self.deliver(&dest, &dest_str, &content.0, e.ts, now_ms, sealed)
                .await?
        };
        // (A transcript alone does not know how the first send went.)
        let unidentified = if note_to_self || sync_only {
            vec![]
        } else {
            vec![sp::sync_message::sent::UnidentifiedDeliveryStatus {
                destination_service_id: Some(dest_str.clone()),
                unidentified: Some(sealed),
                ..Default::default()
            }]
        };
        let sync = self.transcript(built.sent(e.ts, Some(&dest_str), unidentified, false));
        let own = self.our_name();
        let sync_ok = self
            .send_to(&own, &sync.0, e.ts, now_ms, true)
            .await
            .is_ok();
        Ok(ActionSent::Sent {
            not_delivered: vec![],
            delivered_any: !note_to_self && !sync_only,
            delivered: vec![],
            sync: Some(sync_ok),
        })
    }

    /// A queued read receipt (signal-facts 6.7): Desktop's
    /// `sendReceiptMessage` (`SendMessage.preload.ts` L2694-2730), one
    /// `ReceiptMessage { READ, timestamps }` 1:1 to `sender` (sealed when
    /// possible), also for a group's messages (no group state is read, so
    /// no C3 or membership check can refuse it: Desktop sends receipts for
    /// terminated groups too, `jobs/helpers/sendReceipts.preload.ts`),
    /// `urgent: false`, envelope timestamp `ts`, no sync transcript (our
    /// devices get the read sync). Not sent at all, and dropped from the
    /// queue, when the read receipt setting is off by now (Desktop checks
    /// it when the job runs, `util/sendReceipts.preload.ts` L53-56), the
    /// sender is our own account, or the sender is blocked by now (asked at
    /// send time, as there, L107-113).
    async fn send_read_receipt(
        &self,
        ts: u64,
        sender: Aci,
        timestamps: &[u64],
        now_ms: u64,
    ) -> Result<ActionSent, ActionFailure> {
        let dest = ServiceId::from(sender);
        let dest_str = dest.service_id_string();
        if dest_str == self.our_name() || !self.receiver.read_receipts().await? {
            return Ok(ActionSent::Cancelled);
        }
        // Before the ACI lock: the certificate fetch is a network call.
        let sealed = match self.unauth.as_deref() {
            Some(_) => self.sealed_inputs(&dest_str, now_ms).await,
            None => None,
        };
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err().into());
        }
        // Again right before it goes (a configuration sync meanwhile).
        if !self.receiver.read_receipts().await? {
            return Ok(ActionSent::Cancelled);
        }
        // Likewise a block meanwhile (store reads only).
        if self.receiver.is_blocked(&sender).await? {
            return Ok(ActionSent::Cancelled);
        }
        let content = sp::Content {
            content: Some(sp::content::Content::ReceiptMessage(sp::ReceiptMessage {
                r#type: Some(sp::receipt_message::Type::Read as i32),
                timestamp: timestamps.to_vec(),
            })),
            ..Default::default()
        };
        let _not_urgent = self.not_urgent();
        self.deliver(&dest, &dest_str, &content, ts, now_ms, sealed)
            .await?;
        Ok(ActionSent::Sent {
            not_delivered: vec![],
            delivered_any: true,
            delivered: vec![],
            sync: None,
        })
    }

    /// `sent` as a padded `SyncMessage` content (key material wiped on drop).
    pub(super) fn transcript(&self, sent: sp::sync_message::Sent) -> WipedContent {
        WipedContent(sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(sp::sync_message::Content::Sent(sent)),
                padding: Some(sync_padding()),
                ..Default::default()
            })),
            ..Default::default()
        })
    }
}
