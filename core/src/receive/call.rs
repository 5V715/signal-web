// SPDX-License-Identifier: AGPL-3.0-only

//! Receiving call notices (signal-facts §12.5), as Signal Desktop 8.42.0-alpha.1
//! and the RingRTC it pins (2.78.1) handle them, without any media.
//!
//! A `CallMessage` is classified by [`crate::calls::classify`] and leaves
//! call-history lines (a [`Message`] with [`Message::call`], indexed in
//! [`NS_CALLIDX`] by (conversation, call id)) and ring changes
//! ([`RingOp`], queued here and applied by the client after the batch's
//! commit). Blocked senders were dropped before
//! ([`Receiver::is_blocked_content`]); a blocked group is checked here.
//!
//! - **Message request** (Desktop `handleCallingMessage`, `calling.preload.ts`
//!   L3463-3526): an offer in a stored direct chat not accepted for calls
//!   ([`conversation_accepted_for_calls`]) is read raw, before anything
//!   else of the message: nothing at all when it came to our PNI, else one
//!   Missed line dated by the envelope's timestamp (the sent time), and
//!   nothing more is read. Nothing is sent (plan R5).
//! - **Offer** (RingRTC `handle_received_offer`): the sender's stored chat,
//!   or for a known contact a new one (plan R10; a stranger gets nothing).
//!   A call already indexed: nothing. Older than 60 s
//!   ([`calls::expired`]): a Missed line. Else a `Pending` line and a ring.
//! - **Hangup** (RingRTC `handle_received_hangup`, `call_fsm.rs` L636-709):
//!   one naming our own device (not `Normal`), or in a chat not accepted
//!   for calls (RingRTC never saw that offer), is ignored. Otherwise the
//!   line of (the sender's chat, call id) follows Desktop's transition and
//!   its ring ends (plan R8); with no index entry it is ignored.
//! - **Group ring** (Desktop `#handleGroupCallRingUpdate`, L3680-3824,
//!   RingRTC `call_manager.rs` L1977-2030): the group passes
//!   [`Receiver::call_group`]. A ring rings whatever line its call has
//!   (line event Ringing), unless its id was cancelled before (line event
//!   Started, no ring); a cancel or an expired ring notes the id
//!   cancelled, ends the ring and the line event is Missed. The event's
//!   ringer is the sender: Desktop's "ringerId must be same" (CD L673-678)
//!   leaves a line of another ringer as it is.
//! - **Group ring response** (RingRTC L2032-2088): only from our own ACI,
//!   with us as the ringer ([`Receiver::on_group_response`]).
//! - **`groupCallUpdate`** (Desktop `handleGroupCallUpdateMessage`,
//!   `handleDataMessage.preload.ts` L842-903): a "started" line, created
//!   only in an accepted group (admin in announcements-only); an existing
//!   line only takes an earlier call-history timestamp.
//!
//! Every line write raises the chat's `last_ts`, never `unread` (lines are
//! `Read`, plan R2), gives a new line the chat's timer (R6), stores a chat
//! not stored yet (R10) and emits `MessageAdded`/`MessageUpdated` and
//! `ConversationUpdated`. Removing a line removes its index entry
//! ([`drop_call_index_of`]); an entry without a readable line is left
//! alone (a tombstone).

use super::*;
use crate::calls::{self, CallEv, CallSignal, CallStatus, HangupKind, RingKind, RingOp};
use crate::groups::state::MembershipStatus;
use crate::model::{
    CallIndexRecord, CallLine, NS_CALLIDX, RingView, StoredGroupState, call_index_key,
};

/// Line ids tried for a new line: `ts`, then `ts + 1`, … (plan R7).
const LINE_ID_TRIES: u64 = 16;

/// The fixed fields of a line to create.
struct NewLine {
    /// Its id's sender part (plan R7).
    sender: String,
    /// The call's timestamp (the line's `ts`, unless that id is taken).
    ts: u64,
    group: bool,
    video: bool,
    incoming: bool,
    creator: Option<String>,
}

/// What [`Receiver::call_line`] did.
struct LineDone {
    events: Vec<Event>,
    /// The call had an index entry (a line or a tombstone) before.
    indexed: bool,
}

/// Whether `sender` passes the group gate typing and calls share (Desktop
/// `onTyping` bg L2503-2593; `#handleGroupCallRingUpdate` L3726-3751): we
/// are a full member, so is the sender, the group has not ended, and in an
/// announcement-only group the sender is an admin.
pub(super) fn group_gate(s: &StoredGroupState, sender: &Aci) -> bool {
    let Some(&(_, admin)) = s.members.iter().find(|(m, _)| m == sender) else {
        return false;
    };
    !s.terminated
        && matches!(s.our_status, MembershipStatus::Member { .. })
        && (!s.announcements_only || admin)
}

/// Delete the `callidx` entry of call line `m` (buffered), when it names
/// `m`: every removal of a line ([`expiry::remove`]: the disappearing
/// timer's sweep, a wipe, a later delete) takes its entry too, so no call
/// id, line id or call time outlives the line. Not a line: nothing.
pub(crate) async fn drop_call_index_of<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    let Some(line) = &m.call else {
        return Ok(());
    };
    let key = call_index_key(&m.conv_id, line.call_id);
    let names_it = match store
        .get_with(NS_CALLIDX, &key, CallIndexRecord::decode)
        .await
    {
        Ok(Some(CallIndexRecord::V1 { line_id, .. })) => line_id.as_deref() == Some(m.id.as_str()),
        Ok(None) => false,
        // Unreadable: it can name nothing else; it goes.
        Err(CoreError::Decode(_)) => true,
        Err(e) => return Err(e),
    };
    if names_it {
        store.delete(NS_CALLIDX, &key).await?;
    }
    Ok(())
}

impl<B: KvBackend + Clone> Receiver<B> {
    /// A decrypted `CallMessage` (module docs). The caller holds the
    /// persist lock; the lines are written in the envelope's commit and
    /// the ring changes queued ([`Self::take_call_ops`]).
    pub(super) async fn on_call_message(
        &self,
        d: &Decrypted,
        client_ts: u64,
        cm: &sp::CallMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(sender) = Aci::parse_from_service_id_string(&d.sender) else {
            return Ok(vec![]);
        };
        let own = sender == self.our_aci;
        if !own
            && let Some(offer) = &cm.offer
            && let Some(events) = self.offer_in_request(d, client_ts, offer).await?
        {
            return Ok(events);
        }
        let mut events = vec![];
        for signal in calls::classify(cm, u32::from(self.device)) {
            match signal {
                // From our own ACI only a ring response counts.
                CallSignal::GroupResponse {
                    group_id,
                    ring_id,
                    kind,
                } if own => {
                    events.extend(self.on_group_response(d, &group_id, ring_id, kind).await?);
                }
                _ if own => {}
                CallSignal::Offer { call_id, video } => {
                    events.extend(self.on_offer(d, &sender, call_id, video).await?);
                }
                CallSignal::Hangup {
                    call_id,
                    kind,
                    device_id,
                } => {
                    events.extend(self.on_hangup(d, call_id, kind, device_id).await?);
                }
                CallSignal::GroupRing {
                    group_id,
                    ring_id,
                    cancelled,
                } => {
                    events.extend(
                        self.on_group_ring(d, &sender, &group_id, ring_id, cancelled)
                            .await?,
                    );
                }
                // A ring response from anyone else (RingRTC L2036-2049).
                CallSignal::GroupResponse { .. } => {}
            }
        }
        Ok(events)
    }

    /// Desktop's message-request branch (`calling.preload.ts` L3463-3526):
    /// an offer (read raw: whatever its opaque, its device, its id's value)
    /// in a stored direct chat that is not accepted for calls. `None` when
    /// the chat is not such a request (the message is read on). Otherwise
    /// the message ends here: nothing when it came to our PNI; else one
    /// Missed line (Desktop `LocalCallEvent.Missed`) dated by the
    /// envelope's timestamp (the sender's: Desktop's too). An offer without
    /// an id leaves nothing (Desktop's `assertDev` only logs, then its
    /// call details most likely throw: INFERRED). DIFFERS: an envelope
    /// without a timestamp leaves nothing.
    async fn offer_in_request(
        &self,
        d: &Decrypted,
        client_ts: u64,
        offer: &sp::call_message::Offer,
    ) -> Result<Option<Vec<Event>>, CoreError> {
        let conv = match get_conversation(&self.store, &d.sender).await {
            Ok(Some(c)) if c.kind == ConversationKind::Direct => c,
            Ok(_) | Err(CoreError::Decode(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let own = self.our_aci_str();
        if conversation_accepted_for_calls(&self.store, Some(&own), &conv, Some(self.sent_listed()))
            .await?
        {
            return Ok(None);
        }
        let (Some(call_id), true, false) = (offer.id, client_ts != 0, d.to_pni) else {
            return Ok(Some(vec![]));
        };
        let video = offer.r#type == Some(sp::call_message::offer::Type::OfferVideoCall as i32);
        let new = NewLine {
            sender: d.sender.clone(),
            ts: client_ts,
            group: false,
            video,
            incoming: true,
            creator: None,
        };
        let done = self
            .call_line(
                (conv, None),
                (call_id, false, None),
                CallEv::LocalMissed,
                Some(client_ts),
                Some(new),
                d.received_ms,
            )
            .await?;
        Ok(Some(done.events))
    }

    /// A 1:1 offer from `sender` (module docs).
    async fn on_offer(
        &self,
        d: &Decrypted,
        sender: &Aci,
        call_id: u64,
        video: bool,
    ) -> Result<Vec<Event>, CoreError> {
        let target = Target::direct(d.sender.clone(), None);
        let (conv, names) = self.conversation_for(&target).await?;
        if conv.kind != ConversationKind::Direct {
            return Ok(vec![]);
        }
        // A stored chat that is a request was handled raw
        // (`offer_in_request`); a stranger's chat is never created (R10).
        let own = self.our_aci_str();
        if !conversation_accepted_for_calls(
            &self.store,
            Some(&own),
            &conv,
            Some(self.sent_listed()),
        )
        .await?
        {
            return Ok(vec![]);
        }
        if self.call_index(&conv.id, call_id).await?.is_some() {
            return Ok(vec![]);
        }
        let expired = calls::expired(d.age_ms);
        let ev = if expired {
            CallEv::LocalMissed
        } else {
            CallEv::LocalRinging
        };
        let conv_id = conv.id.clone();
        let new = NewLine {
            sender: d.sender.clone(),
            ts: d.received_ms,
            group: false,
            video,
            incoming: true,
            creator: None,
        };
        let done = self
            .call_line(
                (conv, names),
                (call_id, false, None),
                ev,
                Some(d.received_ms),
                Some(new),
                d.received_ms,
            )
            .await?;
        if !expired && !done.events.is_empty() {
            let kind = if video {
                RingKind::Video
            } else {
                RingKind::Audio
            };
            self.call_ops.borrow_mut().push(RingOp::Start(calls::Ring {
                conv_id,
                call_id,
                kind,
                peer: Some(*sender),
                group: None,
                view: RingView {
                    kind: if video { "video" } else { "audio" }.to_owned(),
                    ringer_name: None,
                    others: vec![],
                    others_count: 0,
                },
                deadline_ms: 0,
            }));
        }
        Ok(done.events)
    }

    /// A 1:1 hangup from the sender (module docs; plan R8).
    async fn on_hangup(
        &self,
        d: &Decrypted,
        call_id: u64,
        kind: HangupKind,
        device_id: u32,
    ) -> Result<Vec<Event>, CoreError> {
        // Propagated back to us from the caller: we sent it (`call_fsm.rs`
        // L640-646; a `Normal` hangup names no device).
        if kind != HangupKind::Normal && device_id == u32::from(self.device) {
            return Ok(vec![]);
        }
        let ev = match kind {
            // NeedPermission to a callee is "unexpected, mostly like
            // normal" (`call_fsm.rs` L697-701).
            HangupKind::Normal | HangupKind::NeedPermission => CallEv::LocalRemoteHangup,
            HangupKind::Accepted => CallEv::LocalAccepted,
            HangupKind::Declined | HangupKind::Busy => CallEv::LocalMissed,
        };
        let conv = match get_conversation(&self.store, &d.sender).await {
            Ok(Some(c)) if c.kind == ConversationKind::Direct => c,
            Ok(_) | Err(CoreError::Decode(_)) => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        // In a request chat RingRTC never saw the offer (Desktop handled it
        // raw, `offer_in_request`), so it knows no such call: the hangup is
        // ignored and its Missed line stays.
        let own = self.our_aci_str();
        if !conversation_accepted_for_calls(
            &self.store,
            Some(&own),
            &conv,
            Some(self.sent_listed()),
        )
        .await?
        {
            return Ok(vec![]);
        }
        let conv_id = conv.id.clone();
        let done = self
            .call_line(
                (conv, None),
                (call_id, false, None),
                ev,
                Some(d.received_ms),
                None,
                d.received_ms,
            )
            .await?;
        if done.indexed {
            self.call_ops
                .borrow_mut()
                .push(RingOp::End { conv_id, call_id });
        }
        Ok(done.events)
    }

    /// The conversation of the group `group_id` (its identifier) for a
    /// call from `ringer`, with its stored state, when Desktop's checks
    /// pass (`#handleGroupCallRingUpdate` L3697-3751): the group is
    /// stored (`groupidx`) with a state, passes [`group_gate`], is not
    /// blocked and is accepted for calls. Its stored conversation, or (none
    /// stored yet) a new one with its name record (R10). `None`: nothing
    /// may come of the call.
    async fn call_group(
        &self,
        group_id: &[u8; 32],
        ringer: &Aci,
    ) -> Result<Option<(Conversation, Option<Names>, StoredGroupState)>, CoreError> {
        let conv_id = match self.store.get::<String>(NS_GROUPIDX, &hex(group_id)).await {
            Ok(Some(c)) => c,
            Ok(None) | Err(CoreError::Decode(_)) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some(state) = self.group_state(&conv_id).await? else {
            return Ok(None);
        };
        if !group_gate(&state, ringer)
            || accept::load_blocked(&self.store)
                .await?
                .group_blocked(group_id)
        {
            return Ok(None);
        }
        let target = Target {
            id: conv_id,
            kind: ConversationKind::Group,
            e164: None,
        };
        let (conv, names) = self.group_conversation(&target, &state).await?;
        let own = self.our_aci_str();
        if !conversation_accepted_for_calls(
            &self.store,
            Some(&own),
            &conv,
            Some(self.sent_listed()),
        )
        .await?
        {
            return Ok(None);
        }
        Ok(Some((conv, names, state)))
    }

    /// [`Self::conversation_for`] of a group whose state is `state`: a new
    /// conversation takes the group's timer (as the group refresh applies
    /// it to a stored one, [`apply_group_timer`]), so its first line
    /// disappears as the group's messages do (R6).
    async fn group_conversation(
        &self,
        target: &Target,
        state: &StoredGroupState,
    ) -> Result<(Conversation, Option<Names>), CoreError> {
        let (mut conv, names) = self.conversation_for(target).await?;
        if names.is_some() {
            conv.expire_timer_s = state.timer_secs.filter(|s| *s > 0);
        }
        Ok((conv, names))
    }

    /// The stored state of group conversation `conv_id` (`None`: no group
    /// record, no state, or an unreadable one).
    async fn group_state(&self, conv_id: &str) -> Result<Option<StoredGroupState>, CoreError> {
        match get_group(&self.store, conv_id).await {
            Ok(Some(mut g)) => Ok(g.state.take()),
            Ok(None) | Err(CoreError::Decode(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// A group ring intention from `ringer` (module docs; Desktop
    /// L3753-3824).
    async fn on_group_ring(
        &self,
        d: &Decrypted,
        ringer: &Aci,
        group_id: &[u8; 32],
        ring_id: i64,
        cancelled: bool,
    ) -> Result<Vec<Event>, CoreError> {
        let Some((conv, names, state)) = self.call_group(group_id, ringer).await? else {
            return Ok(vec![]);
        };
        let call_id = calls::call_id_from_ring(ring_id);
        let conv_id = conv.id.clone();
        let new = NewLine {
            sender: d.sender.clone(),
            ts: d.received_ms,
            group: true,
            video: true,
            incoming: true,
            creator: Some(d.sender.clone()),
        };
        // RingRTC: an expired ring is `ExpiredRequest` (L1997-1999); a
        // cancel is `CancelledByRinger` (L2013-2020).
        if cancelled || calls::expired(d.age_ms) {
            self.cancelled_rings.borrow_mut().note(ring_id);
            let done = self
                .call_line(
                    (conv, names),
                    (call_id, true, Some(&d.sender)),
                    CallEv::LocalMissed,
                    Some(d.received_ms),
                    Some(new),
                    d.received_ms,
                )
                .await?;
            self.call_ops
                .borrow_mut()
                .push(RingOp::End { conv_id, call_id });
            return Ok(done.events);
        }
        // Cancelled before (`wasGroupCallRingPreviouslyCanceled`): no ring,
        // a "started" line.
        if self.cancelled_rings.borrow().contains(ring_id) {
            let done = self
                .call_line(
                    (conv, names),
                    (call_id, true, Some(&d.sender)),
                    CallEv::LocalStarted,
                    Some(d.received_ms),
                    Some(new),
                    d.received_ms,
                )
                .await?;
            return Ok(done.events);
        }
        // It rings, whatever line its call has (`shouldRing` looks only at
        // the cancelled ids, CS L3757-3801): a `groupCallUpdate` line
        // turns `Ringing`; a line of another ringer stays as it is.
        let view = self.group_ring_view(&state, ringer).await;
        let done = self
            .call_line(
                (conv, names),
                (call_id, true, Some(&d.sender)),
                CallEv::LocalRinging,
                Some(d.received_ms),
                Some(new),
                d.received_ms,
            )
            .await?;
        self.call_ops.borrow_mut().push(RingOp::Start(calls::Ring {
            conv_id,
            call_id,
            kind: RingKind::Group,
            peer: Some(*ringer),
            group: Some((*group_id, ring_id)),
            view,
            deadline_ms: 0,
        }));
        Ok(done.events)
    }

    /// What a group ring shows: the ringer's name and the first two other
    /// members' (member order, not the ringer, not us), and how many
    /// others there are (Desktop `IncomingCallBar` L105-200). A contact
    /// record that cannot be read counts as none.
    async fn group_ring_view(&self, state: &StoredGroupState, ringer: &Aci) -> RingView {
        let name = |aci: Aci| async move {
            let contact = get_contact(&self.store, &aci.service_id_string())
                .await
                .ok()
                .flatten();
            names::member_name(contact.as_ref())
        };
        let others: Vec<Aci> = state
            .members
            .iter()
            .map(|(m, _)| *m)
            .filter(|m| m != ringer && *m != self.our_aci)
            .collect();
        let mut shown = vec![];
        for m in others.iter().take(2) {
            shown.push(name(*m).await);
        }
        RingView {
            kind: "group".to_owned(),
            ringer_name: Some(name(*ringer).await),
            others: shown,
            others_count: u32::try_from(others.len()).unwrap_or(u32::MAX),
        }
    }

    /// A ring response from one of our own devices (RingRTC L2032-2088):
    /// the ring id is noted cancelled and the ring ends. RingRTC names
    /// *us* as the ringer (L2076-2082), and Desktop turns any update but a
    /// Missed one into `Started` (CS L3797-3810; `ringUpdateToEvent` CD
    /// L457-465): Accepted → `LocalStarted`, Declined and Busy →
    /// `LocalMissed`, with us as the ringer. So a line of another ringer
    /// stays as it is (CD "ringerId must be same", L673-678), a line with
    /// no creator turns ours (outgoing, L684-690), and with no line an
    /// outgoing line is created (CD `getCallDirectionFromRingerId`
    /// L509-520).
    async fn on_group_response(
        &self,
        d: &Decrypted,
        group_id: &[u8; 32],
        ring_id: i64,
        kind: calls::RingResponseKind,
    ) -> Result<Vec<Event>, CoreError> {
        let Some((conv, names, _)) = self.call_group(group_id, &self.our_aci).await? else {
            return Ok(vec![]);
        };
        self.cancelled_rings.borrow_mut().note(ring_id);
        let call_id = calls::call_id_from_ring(ring_id);
        let conv_id = conv.id.clone();
        let ev = match kind {
            calls::RingResponseKind::Accepted => CallEv::LocalStarted,
            calls::RingResponseKind::Declined | calls::RingResponseKind::Busy => {
                CallEv::LocalMissed
            }
        };
        let own = self.our_aci_str();
        let new = NewLine {
            sender: own.clone(),
            ts: d.received_ms,
            group: true,
            video: true,
            incoming: false,
            creator: None,
        };
        let done = self
            .call_line(
                (conv, names),
                (call_id, true, Some(&own)),
                ev,
                Some(d.received_ms),
                Some(new),
                d.received_ms,
            )
            .await?;
        self.call_ops
            .borrow_mut()
            .push(RingOp::End { conv_id, call_id });
        Ok(done.events)
    }

    /// A `DataMessage.groupCallUpdate` (Desktop `handleGroupCallUpdateMessage`,
    /// `handleDataMessage.preload.ts` L371-382, L842-903): handled instead
    /// of the message; nothing else of it is stored. Checked as a message
    /// is (timestamp, first delivery), in a group whose state is stored,
    /// that has not ended and has us and the sender as members (L336-349).
    /// With no line yet, a "started" line (`GenericGroupCall`, incoming,
    /// no creator, at the message's timestamp) only when the group is
    /// accepted for calls and, announcement-only, the sender is an admin;
    /// an existing line only takes an earlier call-history timestamp
    /// (`updateLocalHistoryFromGroupCallUpdateMessage` L1719-1793, its own
    /// timestamp and id unchanged, L1348).
    pub(super) async fn on_group_call_update(
        &self,
        d: &Decrypted,
        client_ts: u64,
        dm: &mut sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        // Nothing of it is stored (this also wipes any pointer key).
        let _ = Self::payload(dm, client_ts);
        let Some(sender) = Aci::parse_from_service_id_string(&d.sender) else {
            return Ok(vec![]);
        };
        let Some(target) = dm.group_v2.as_ref().and_then(Target::group) else {
            return Ok(vec![]);
        };
        if sender == self.our_aci || client_ts == 0 || dm.timestamp != Some(client_ts) {
            return Ok(vec![]);
        }
        if !self.first_delivery(d, client_ts).await? {
            return Ok(vec![]);
        }
        self.note_group_of(dm).await?;
        let Some(call_id) = dm
            .group_call_update
            .as_ref()
            .and_then(|u| u.era_id.as_deref())
            .and_then(calls::call_id_from_era)
        else {
            return Ok(vec![]);
        };
        let Some(state) = self.group_state(&target.id).await? else {
            return Ok(vec![]);
        };
        let member = |a: &Aci| state.members.iter().any(|(m, _)| m == a);
        if state.terminated
            || !matches!(state.our_status, MembershipStatus::Member { .. })
            || !member(&sender)
        {
            return Ok(vec![]);
        }
        match self.call_index(&target.id, call_id).await? {
            Some(CallIndexRecord::V1 {
                line_id: Some(line_id),
                ts,
                deleted: false,
            }) => {
                if client_ts < ts {
                    self.put_call_index(&target.id, call_id, Some(line_id), client_ts)
                        .await?;
                }
                return Ok(vec![]);
            }
            Some(_) => return Ok(vec![]),
            None => {}
        }
        let (conv, names) = self.group_conversation(&target, &state).await?;
        let own = self.our_aci_str();
        if !group_gate(&state, &sender)
            || !conversation_accepted_for_calls(
                &self.store,
                Some(&own),
                &conv,
                Some(self.sent_listed()),
            )
            .await?
        {
            return Ok(vec![]);
        }
        let new = NewLine {
            sender: d.sender.clone(),
            ts: client_ts,
            group: true,
            video: true,
            incoming: true,
            creator: None,
        };
        let done = self
            .call_line(
                (conv, names),
                (call_id, true, None),
                CallEv::LocalStarted,
                Some(client_ts),
                Some(new),
                d.received_ms,
            )
            .await?;
        Ok(done.events)
    }

    /// A ring of the client's timed out (RingRTC `TIME_OUT_PERIOD`,
    /// `INCOMING_GROUP_CALL_RING_TIME`): its line goes Missed (`Timeout`,
    /// `ExpiredRequest`; CD `endedReasonToEvent` L401-424,
    /// `ringUpdateToEvent` L457-465) and a group ring's id is noted
    /// cancelled. `server_now`: the Signal server time (the line's
    /// call-history timestamp moves to it; `None`: kept). Takes the
    /// persist lock; the caller holds the ACI lock and commits.
    pub(crate) async fn ring_timed_out(
        &self,
        ring: &calls::Ring,
        server_now: Option<u64>,
    ) -> Result<Vec<Event>, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        if let Some((_, ring_id)) = ring.group {
            self.cancelled_rings.borrow_mut().note(ring_id);
        }
        let conv = match get_conversation(&self.store, &ring.conv_id).await {
            Ok(Some(c)) => c,
            Ok(None) | Err(CoreError::Decode(_)) => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        let now = server_now.unwrap_or(0);
        let ringer = ring
            .peer
            .filter(|_| ring.kind == RingKind::Group)
            .map(|a| a.service_id_string());
        let done = self
            .call_line(
                (conv, None),
                (
                    ring.call_id,
                    ring.kind == RingKind::Group,
                    ringer.as_deref(),
                ),
                CallEv::LocalMissed,
                server_now,
                None,
                now,
            )
            .await?;
        Ok(done.events)
    }

    /// The index entry of call `call_id` in `conv_id` (`None`: none, or
    /// unreadable: dropped, never trusted).
    async fn call_index(
        &self,
        conv_id: &str,
        call_id: u64,
    ) -> Result<Option<CallIndexRecord>, CoreError> {
        let key = call_index_key(conv_id, call_id);
        match self
            .store
            .get_with(NS_CALLIDX, &key, CallIndexRecord::decode)
            .await
        {
            Ok(r) => Ok(r),
            // An unreadable entry counts as a tombstone.
            Err(CoreError::Decode(_)) => Ok(Some(CallIndexRecord::V1 {
                line_id: None,
                ts: 0,
                deleted: true,
            })),
            Err(e) => Err(e),
        }
    }

    async fn put_call_index(
        &self,
        conv_id: &str,
        call_id: u64,
        line_id: Option<String>,
        ts: u64,
    ) -> Result<(), CoreError> {
        let rec = CallIndexRecord::V1 {
            line_id,
            ts,
            deleted: false,
        };
        self.store
            .put_encoded(
                NS_CALLIDX,
                &call_index_key(conv_id, call_id),
                &rec.encode()?,
            )
            .await
    }

    /// Apply `ev` (at call-history time `ev_ts`; `None`: the stored one) to
    /// the line of `call` (call id, whether a group call, the event's
    /// ringer if known) in `conv` (with its name record when it is new,
    /// R10), as Desktop's `updateCallHistoryFromLocalEvent` does (CD
    /// `transitionCallHistory` L656-742, `saveCallHistory` L1218-1408).
    /// - A tombstone (an entry without a live line, or an unreadable one):
    ///   nothing (R4).
    /// - A line: Desktop's asserts first (L666-690; a failed one leaves
    ///   the line, L1090-1097): the same call and kind; for a group line,
    ///   the same ringer when both are known (an incoming line's creator,
    ///   us for an outgoing one), and the same direction (an event from us
    ///   is outgoing) unless the line is a "started" one of unknown
    ///   creator, which takes the event's. Then its status follows
    ///   [`calls::transition`], a missing creator becomes the ringer
    ///   (`nextRingerId`, L728) and the entry's timestamp
    ///   [`calls::transition_ts`]. Every save raises the chat's `last_ts`
    ///   to the call-history timestamp and un-hides it (L1390-1400).
    /// - No entry: `new`, if given and the transition from none gives a
    ///   status, becomes a line created at server time `received_ms` (R6
    ///   timer, R7 id).
    async fn call_line(
        &self,
        conv: (Conversation, Option<Names>),
        call: (u64, bool, Option<&str>),
        ev: CallEv,
        ev_ts: Option<u64>,
        new: Option<NewLine>,
        received_ms: u64,
    ) -> Result<LineDone, CoreError> {
        let (call_id, group, ringer) = call;
        let (mut conv, names) = conv;
        let skip = |indexed| LineDone {
            events: vec![],
            indexed,
        };
        let Some(idx) = self.call_index(&conv.id, call_id).await? else {
            let Some(new) = new else {
                return Ok(skip(false));
            };
            let events = self
                .create_line(&mut conv, names, call_id, ev, ev_ts, new, received_ms)
                .await?;
            return Ok(LineDone {
                events,
                indexed: false,
            });
        };
        let CallIndexRecord::V1 {
            line_id: Some(line_id),
            ts: idx_ts,
            deleted: false,
        } = idx
        else {
            return Ok(skip(true));
        };
        let mut m = match get_message(&self.store, &conv.id, &line_id).await {
            Ok(Some(m)) => m,
            // Gone (its timer ran out) or unreadable: a tombstone.
            Ok(None) | Err(CoreError::Decode(_)) => return Ok(skip(true)),
            Err(e) => return Err(e),
        };
        let own = self.our_aci_str();
        let Some(line) = m.call.as_mut() else {
            return Ok(skip(true));
        };
        if line.group != group || line.call_id != call_id {
            return Ok(skip(true));
        }
        let before = line.clone();
        if line.group
            && let Some(r) = ringer
        {
            let line_ringer = if line.incoming {
                line.creator.as_deref()
            } else {
                Some(own.as_str())
            };
            if line_ringer.is_some_and(|l| l != r) {
                return Ok(skip(true));
            }
            let incoming = r != own;
            if incoming != line.incoming {
                let unknown_creator = line.incoming
                    && line.creator.is_none()
                    && line.status == CallStatus::GenericGroupCall;
                if !unknown_creator {
                    return Ok(skip(true));
                }
                line.incoming = incoming;
            }
            if line.incoming && line.creator.is_none() {
                line.creator = Some(r.to_owned());
            }
        }
        let Some(status) = calls::transition(Some(before.status), ev, line.group, line.incoming)
        else {
            return Ok(skip(true));
        };
        line.status = status;
        let ts = calls::transition_ts(Some((before.status, idx_ts)), ev, ev_ts.unwrap_or(idx_ts));
        let changed = *line != before;
        if ts != idx_ts {
            self.put_call_index(&conv.id, call_id, Some(line_id), ts)
                .await?;
        }
        if changed {
            put_message(&self.store, &m).await?;
        }
        let conv_changed = self.save_conversation(&mut conv, ts).await?;
        let mut events = vec![];
        if changed {
            events.push(Event::MessageUpdated {
                message: with_member_names(
                    &self.store,
                    &m,
                    MessageView::from(&m),
                    &mut MemberNames::for_account(Some(&own)),
                )
                .await,
            });
        }
        if changed || conv_changed {
            events.push(Event::ConversationUpdated {
                conversation: self.titled_event(conv, None).await?,
            });
        }
        Ok(LineDone {
            events,
            indexed: true,
        })
    }

    /// Desktop's `saveCallHistory` for the chat (CD L1390-1400): `last_ts`
    /// raised to the call-history timestamp `call_ts`, and a chat deleted
    /// on the phone un-hidden ([`accept::note_new_message`]). Buffered;
    /// whether anything changed.
    async fn save_conversation(
        &self,
        conv: &mut Conversation,
        call_ts: u64,
    ) -> Result<bool, CoreError> {
        let hidden = accept::is_hidden(&self.store, &conv.id).await?;
        if hidden {
            accept::note_new_message(&self.store, &conv.id, false).await?;
        }
        let raised = call_ts > conv.last_ts;
        if raised {
            conv.last_ts = call_ts;
            put_conversation(&self.store, conv).await?;
        }
        Ok(hidden || raised)
    }

    /// [`Self::call_line`] for a call with no index entry: the line `new`
    /// with the status `ev` gives from none, if any.
    #[allow(clippy::too_many_arguments)]
    async fn create_line(
        &self,
        conv: &mut Conversation,
        names: Option<Names>,
        call_id: u64,
        ev: CallEv,
        ev_ts: Option<u64>,
        new: NewLine,
        received_ms: u64,
    ) -> Result<Vec<Event>, CoreError> {
        let Some(status) = calls::transition(None, ev, new.group, new.incoming) else {
            return Ok(vec![]);
        };
        // A direct call has no group status (and none of these comes from
        // a group event).
        if !new.group
            && !matches!(
                status,
                CallStatus::Pending
                    | CallStatus::Accepted
                    | CallStatus::Missed
                    | CallStatus::Declined
            )
        {
            return Ok(vec![]);
        }
        // Its id: the first of `<sender>.<ts>`, `<sender>.<ts + 1>`, … no
        // other message has (R7).
        let mut id = None;
        for i in 0..LINE_ID_TRIES {
            let Some(ts) = new.ts.checked_add(i) else {
                break;
            };
            let candidate = format!("{}.{ts}", new.sender);
            if self
                .store
                .get::<String>(NS_MSGIDX, &candidate)
                .await?
                .is_none()
                && matches!(
                    get_message(&self.store, &conv.id, &candidate).await,
                    Ok(None)
                )
            {
                id = Some((candidate, ts));
                break;
            }
        }
        let Some((id, ts)) = id else {
            return Ok(vec![]);
        };
        // The chat's timer, started now (R6: maximum security).
        let expires_in_ms = conv
            .expire_timer_s
            .filter(|s| *s > 0)
            .map(|s| u64::from(s) * 1000);
        let expires_at = expires_in_ms
            .filter(|_| received_ms > 0)
            .map(|t| received_ms.saturating_add(t));
        let m = Message {
            id: id.clone(),
            conv_id: conv.id.clone(),
            sender: new.sender,
            ts,
            body: String::new(),
            outgoing: false,
            status: MessageStatus::Read,
            received_ts: received_ms,
            attachments: vec![],
            expires_in_ms,
            expires_at,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: Some(CallLine {
                call_id,
                group: new.group,
                video: new.video,
                incoming: new.incoming,
                status,
                creator: new.creator,
            }),
            edit_failed: None,
        };
        let call_ts = calls::transition_ts(None, ev, ev_ts.unwrap_or(new.ts));
        // As `store_message`: the index and the chat first, the record last.
        self.store.put(NS_MSGIDX, &id, &conv.id).await?;
        conv.last_ts = conv.last_ts.max(call_ts);
        put_conversation(&self.store, conv).await?;
        expiry::track(&self.store, &m).await?;
        // A new line counts as a message (Desktop `incrementMessageCount`,
        // `incrementSentMessageCount`, CD L1374-1381).
        accept::note_new_message(&self.store, &conv.id, new.incoming).await?;
        if !new.incoming {
            note_sent_in(&self.store, &conv.id).await?;
        }
        self.put_call_index(&conv.id, call_id, Some(id), call_ts)
            .await?;
        put_message(&self.store, &m).await?;
        let own = self.our_aci_str();
        Ok(vec![
            Event::MessageAdded {
                message: with_member_names(
                    &self.store,
                    &m,
                    MessageView::from(&m),
                    &mut MemberNames::for_account(Some(&own)),
                )
                .await,
            },
            Event::ConversationUpdated {
                conversation: self.titled_event(conv.clone(), names).await?,
            },
        ])
    }

    /// Forget the call index of `conv_id` (its history was wiped): a later
    /// event for one of its calls finds nothing.
    pub(super) async fn drop_call_index(&self, conv_id: &str) -> Result<(), CoreError> {
        let prefix = format!("{conv_id}/");
        for (k, ()) in self.store.list_with_lenient(NS_CALLIDX, |_| Ok(())).await? {
            if k.starts_with(&prefix) {
                self.store.delete(NS_CALLIDX, &k).await?;
            }
        }
        Ok(())
    }
}
