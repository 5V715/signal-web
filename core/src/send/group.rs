// SPDX-License-Identifier: AGPL-3.0-only

//! Group text sends (spec §3, signal-facts §2.6.10, §2.6.11): always sealed,
//! never identified.
//!
//! [`Sender::send_group_text`]:
//!
//! 1. **Refusals (C3)**, from the stored state and again after each
//!    refresh, without contacting the server: `group ended` (terminated),
//!    `not a member`, `pending` (invited), `admins only` (announcements-only
//!    group and we are not an administrator).
//! 2. **Refresh** (`BeforeSend`, [`GroupStateRefresh`]). If the stored
//!    endorsements then expire within an hour of server time, one more
//!    refresh; still short: `group state unavailable`, nothing is sent.
//!    No fresh server time is `group state unavailable` too.
//! 3. **Sender certificate** (the 1:1 path's, with its 5-minute failure
//!    backoff); none, or no unauthenticated chat: `sealed sender
//!    unavailable`, nothing is sent.
//! 4. **Recipients**: the full members but our own ACI (our devices get
//!    the sync transcript, step 8). Devices come from existing sessions;
//!    a member without any gets its pre-keys from the unauthenticated
//!    `GET /v2/keys/{aci}/*` with that member's group send token (C1:
//!    never the authenticated fetch). A failure marks the member not
//!    delivered.
//! 5. **Sender key**: [`senderkey::prepare`] under commit gate → persist
//!    (no network), then a distribution message (`Content {
//!    senderKeyDistributionMessage }`) to each member with a device that
//!    lacks our current key, sealed 1:1 ([`Sender::send_sealed_to`]) with
//!    the member's token. A failure marks the member not delivered.
//! 6. **Multi-recipient send** (two or more eligible members):
//!    `group_encrypt` of the padded `Content { DataMessage }` (body,
//!    `groupV2 { masterKey, revision }`, the group state's timer, our
//!    profile key), `sealed_sender_multi_recipient_encrypt` for every
//!    eligible device, the ratchet and sender key committed, then
//!    `PUT /v1/messages/multi_recipient?ts=&online=false&urgent=true` on
//!    the unauthenticated socket with `Group-Send-Token` = the full token
//!    over exactly the payload's members. 200: members in `uuids404` are
//!    not delivered (a malformed answer: none counts as delivered). 409/410
//!    (strictly parsed): extra devices are archived and dropped, missing
//!    and stale devices get keys (unauthenticated, member token) and the
//!    member a distribution message, then the payload is rebuilt from the
//!    same sender key message and sent once more. A second 409/410: the
//!    members it names are not delivered and the rest go the per-member
//!    path. Fewer than two eligible members (then no sender key at all),
//!    401 or 404: the per-member path. Any other status fails the send.
//!    **Per-member path**: the padded `Content { DataMessage }` sealed 1:1
//!    ([`Sender::send_sealed_to`]) to each member, encrypted per device
//!    session, with that member's own token; a member without sessions
//!    gets its pre-keys from the unauthenticated fetch with that token.
//!    Any failure (401 included) marks the member not delivered: never an
//!    identified send.
//!    Before each payload, a member whose session identity is no longer
//!    trusted for sending is left out (not delivered, listed in
//!    [`GroupSendOutcome::identity_changed`]).
//! 7. [`senderkey::record_holders`] under gate → persist, after the
//!    network: devices that got this send's distribution message, and the
//!    devices of members a successful payload reached.
//! 8. **Sync transcript** (once anybody got it, or the group is only us):
//!    authenticated, to our other devices, `SyncMessage.Sent { timestamp,
//!    message (groupV2 set), no destinationServiceId, unidentifiedStatus:
//!    each delivered member with unidentified = true }`. Its failure is
//!    reported ([`GroupSendOutcome::sync_ok`]), the message stays.
//!
//! The message is stored `Sent` (`Failed` if no member got it, or on an
//! error after the send started), with the members that did not get it
//! (identity changes, also untrusted fetched keys, included; after an
//! error, every member not known to have got it) in
//! [`Message::not_delivered`].
//!
//! **Retry** ([`Sender::retry_group`]): the stored message (same timestamp
//! and body; timer and revision from the current state) to its
//! not-delivered members still in the group (members who left are dropped
//! from the list), through steps 1-8 (the sender key state keeps the full
//! member list); the list and status are updated (`Failed` becomes `Sent`
//! once anybody got it) and the transcript (`isRecipientUpdate`) lists the
//! newly delivered members.
//!
//! # Locks
//!
//! One send per group at a time (a per-conversation async mutex on the
//! [`Sender`], held from the first state read to `record_holders`, taken
//! with no other lock held; refreshes run under it with no store lock).
//! The rest runs under the ACI lock, as 1:1 sends do; vault writes of the
//! sender key state take the commit gate then the persist lock, with no
//! network in between. Order: group send → keep → aci → gate → read-sync →
//! persist.
//!
//! The send uses the group state read after its refresh, before the ACI
//! lock is taken. A state stored in that window (a `RevisionSeen` refresh
//! from an incoming message, which does not take the send lock) is not
//! seen by this send: a member removed then still gets this one message,
//! and the next send rotates the sender key (the same window as Desktop).
//!
//! Errors are fixed strings: no member ids, tokens, keys, titles.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::SystemTime;

use async_trait::async_trait;
use libsignal_core::{Aci, ServiceId};
use libsignal_protocol::{
    CiphertextMessageType, ContentHint, Direction, IdentityKey, IdentityKeyStore, ProtocolAddress,
    SenderCertificate, SessionRecord, SessionStore, UnidentifiedSenderMessageContent,
    create_sender_key_distribution_message, group_encrypt, sealed_sender_multi_recipient_encrypt,
};
use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

use super::{
    Mismatch, Requester, SendFailure, SendOutcome, Sender, device_id, padded_plaintext, perr,
    proto_err, store_err, systime, with_note,
};
use crate::CoreError;
use crate::expiry;
use crate::groups::refresh::{GroupRefresher, RefreshReason};
use crate::groups::senderkey;
use crate::groups::state::{Endorsements, MembershipStatus};
use crate::groups::tokens::{full_token, member_token};
use crate::model::{AttachmentRef, Event, GroupInfo, Message, MessageStatus, StoredGroupState};
use crate::provision::{SystemRng, proto as sp};
use crate::receive::get_group;
use crate::sealed::access::UnauthAccess;
use crate::sealed::unauth::fetch_prekeys_unauth;
use crate::store::KvBackend;

/// Endorsements must outlive server time by more than this to send.
const MIN_ENDORSEMENT_SECS: u64 = 3600;

/// `Content-Type` of a multi-recipient body.
const MRM_CONTENT_TYPE: &str = "application/vnd.signal-messenger.mrm";

/// The group state refresh a group send runs first (the session's
/// [`GroupRefresher`]; tests fake it).
#[async_trait(?Send)]
pub(crate) trait GroupStateRefresh {
    /// `refresh(conv_id, BeforeSend)`.
    async fn before_send(&self, conv_id: &str) -> Result<(), CoreError>;
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone + 'static> GroupStateRefresh for GroupRefresher<B> {
    async fn before_send(&self, conv_id: &str) -> Result<(), CoreError> {
        self.refresh(conv_id, RefreshReason::BeforeSend)
            .await
            .map(|_| ())
    }
}

/// Result of a [`Sender::send_group_text`] or [`Sender::retry_group`]
/// that reached the network.
/// `Debug` shows no member ids.
pub struct GroupSendOutcome {
    /// The sent timestamp (also the message id's suffix).
    pub ts: u64,
    /// Members that did not get the message (stored with it; a retry
    /// resends to them).
    pub not_delivered: Vec<Aci>,
    /// The members of `not_delivered` left out because their identity key
    /// changed (the UI shows the safety-number change).
    pub identity_changed: Vec<Aci>,
    /// The sync transcript to our devices went out (false when nobody got
    /// the message, so none was sent).
    pub sync_ok: bool,
    /// The stored message (`Sent`, or `Failed` when no member got it).
    pub message: Message,
    /// UI events of storing it (empty if that failed).
    pub events: Vec<Event>,
    /// Sent, but storing locally (or the sender key holders) failed.
    pub persist_error: Option<String>,
}

impl std::fmt::Debug for GroupSendOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupSendOutcome")
            .field("ts", &self.ts)
            .field(
                "not_delivered",
                &format_args!("<{} redacted>", self.not_delivered.len()),
            )
            .field(
                "identity_changed",
                &format_args!("<{} redacted>", self.identity_changed.len()),
            )
            .field("sync_ok", &self.sync_ok)
            .field("status", &self.message.status)
            .field("persist_error", &self.persist_error.is_some())
            .finish()
    }
}

impl From<GroupSendOutcome> for SendOutcome {
    fn from(o: GroupSendOutcome) -> Self {
        Self {
            message: o.message,
            sync_ok: o.sync_ok,
            events: o.events,
            persist_error: o.persist_error,
        }
    }
}

fn state_unavailable() -> CoreError {
    perr("group state unavailable")
}

fn sealed_unavailable() -> CoreError {
    perr("sealed sender unavailable")
}

/// C3: the states in which we may not send, as fixed errors.
fn check_c3(state: &StoredGroupState) -> Result<(), CoreError> {
    if state.terminated {
        return Err(perr("group ended"));
    }
    match state.our_status {
        MembershipStatus::NotMember => Err(perr("not a member")),
        MembershipStatus::Pending => Err(perr("pending")),
        MembershipStatus::Member { admin } if state.announcements_only && !admin => {
            Err(perr("admins only"))
        }
        MembershipStatus::Member { .. } => Ok(()),
    }
}

/// C3 for our reactions, edits and deletes: the group has not ended and
/// we are a full member. Announcement-only groups take them from every
/// member (Desktop checks `announcementsOnly` only in `canReply`).
pub(crate) fn check_c3_action(state: &StoredGroupState) -> Result<(), CoreError> {
    if state.terminated {
        return Err(perr("group ended"));
    }
    match state.our_status {
        MembershipStatus::NotMember => Err(perr("not a member")),
        MembershipStatus::Pending => Err(perr("pending")),
        MembershipStatus::Member { .. } => Ok(()),
    }
}

fn endorsements_ok(state: &StoredGroupState, now_secs: u64) -> bool {
    state
        .endorsements
        .as_ref()
        .is_some_and(|e| e.expiration_secs > now_secs.saturating_add(MIN_ENDORSEMENT_SECS))
}

/// Wipe the key material of a `Content` once it is encoded (the master
/// key, our profile key, attachment keys, digests and CDN keys, a distribution
/// message's chain key), also in a sync transcript's message.
fn wipe_content(c: &mut sp::Content) {
    fn wipe_data(dm: &mut sp::DataMessage) {
        if let Some(k) = dm.profile_key.as_mut() {
            k.zeroize();
        }
        if let Some(k) = dm.group_v2.as_mut().and_then(|g| g.master_key.as_mut()) {
            k.zeroize();
        }
        for a in &mut dm.attachments {
            super::attachment::wipe_pointer(a);
        }
    }
    if let Some(b) = c.sender_key_distribution_message.as_mut() {
        b.zeroize();
    }
    match c.content.as_mut() {
        Some(sp::content::Content::DataMessage(dm)) => wipe_data(dm),
        Some(sp::content::Content::EditMessage(em)) => {
            if let Some(dm) = em.data_message.as_mut() {
                wipe_data(dm);
            }
        }
        Some(sp::content::Content::SyncMessage(sm)) => {
            if let Some(sp::sync_message::Content::Sent(sent)) = sm.content.as_mut() {
                if let Some(dm) = sent.message.as_mut() {
                    wipe_data(dm);
                }
                if let Some(dm) = sent
                    .edit_message
                    .as_mut()
                    .and_then(|em| em.data_message.as_mut())
                {
                    wipe_data(dm);
                }
            }
        }
        _ => {}
    }
}

/// A `Content` whose key material is wiped when it is dropped, on every
/// path (also when the send fails before it is encrypted).
pub(super) struct WipedContent(pub(super) sp::Content);

impl Drop for WipedContent {
    fn drop(&mut self) {
        wipe_content(&mut self.0);
    }
}

impl WipedContent {
    pub(super) fn data(dm: sp::DataMessage) -> Self {
        Self(sp::Content {
            content: Some(sp::content::Content::DataMessage(dm)),
            ..Default::default()
        })
    }

    /// The `DataMessage` of a [`Self::data`] content.
    pub(super) fn data_message(&self) -> Option<&sp::DataMessage> {
        match self.0.content.as_ref() {
            Some(sp::content::Content::DataMessage(dm)) => Some(dm),
            _ => None,
        }
    }

    /// Encoded and padded ([`padded_plaintext`]).
    fn plaintext(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        padded_plaintext(&self.0)
    }
}

/// How the multi-recipient send ended.
enum Fanout {
    /// The payload was accepted; these members (with the payload's
    /// devices) got it.
    Sent { delivered: Vec<(Aci, Vec<u32>)> },
    /// Send to each of these members separately, sealed with its own
    /// token ([`Sender::send_per_member`]).
    PerMember { members: Vec<Aci> },
}

/// Who a group send (or retry) goes to.
struct GroupTarget<'a> {
    conv_id: &'a str,
    group: &'a GroupInfo,
    endorsements: &'a Endorsements,
    now_secs: u64,
    /// The full members but us (the sender key's member list).
    members: &'a [Aci],
    /// Who gets this message: `members` for a send, the not-delivered
    /// members still in the group for a retry.
    targets: &'a [Aci],
}

/// A group delivery that failed after it started: the error, and the
/// targets not known to have got the message.
struct DeliverError {
    error: CoreError,
    not_delivered: Vec<Aci>,
}

/// One group send's inputs and running results.
struct Ctx<'a> {
    conv_id: &'a str,
    master_key: &'a [u8; 32],
    endorsements: &'a Endorsements,
    now_secs: u64,
    unauth: &'a dyn Requester,
    cert: &'a SenderCertificate,
    /// The send's content hint (`Implicit` for typing, else `Default`).
    hint: ContentHint,
    /// Members that will not get the message.
    not_delivered: Vec<Aci>,
    /// Devices that got this send's distribution message, per member.
    skdm_got: HashMap<Aci, Vec<u32>>,
    /// Members (also in `not_delivered`) left out because a session's
    /// identity key (or a fetched one) is no longer trusted for sending.
    identity_changed: Vec<Aci>,
    /// Members known to have got the message (an accepted payload or
    /// per-member send): on an error, everybody else counts as not
    /// delivered.
    delivered: Vec<Aci>,
}

impl Ctx<'_> {
    fn failed(&self, m: &Aci) -> bool {
        self.not_delivered.contains(m)
    }

    fn fail(&mut self, m: Aci) {
        if !self.failed(&m) {
            self.not_delivered.push(m);
        }
    }

    /// `m` is not delivered, also listed as an identity change.
    fn identity_untrusted(&mut self, m: Aci) {
        self.fail(m);
        if !self.identity_changed.contains(&m) {
            self.identity_changed.push(m);
        }
    }

    /// `m` is not delivered because of `e` (an untrusted identity, also
    /// of fetched keys, is listed as an identity change).
    fn fail_on(&mut self, m: Aci, e: &CoreError) {
        if super::is_identity_changed(e) {
            self.identity_untrusted(m);
        } else {
            self.fail(m);
        }
    }

    /// The single-member token of `m` as the request credential.
    fn member_access(&self, m: Aci) -> Result<UnauthAccess, CoreError> {
        let t = member_token(self.master_key, self.endorsements, m, self.now_secs)?;
        Ok(UnauthAccess::GroupSendToken(t.into_zeroizing()))
    }
}

/// One entry of a multi-recipient 409/410 answer.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct MemberMismatch {
    uuid: String,
    devices: Mismatch,
}

/// Parse a multi-recipient 409/410 body strictly: a non-empty JSON array,
/// each member in `payload` at most once, device lists valid and of the
/// kind the status allows (409: missing/extra; 410: stale).
pub(super) fn parse_mismatches(
    status: u16,
    body: &[u8],
    payload: &[Aci],
) -> Result<Vec<(Aci, Mismatch)>, CoreError> {
    let bad = || perr("bad device mismatch response");
    // serde_json's text can quote the input: dropped.
    let entries: Vec<MemberMismatch> = serde_json::from_slice(body).map_err(|_| bad())?;
    if entries.is_empty() || entries.len() > payload.len() {
        return Err(bad());
    }
    let allowed: HashSet<&Aci> = payload.iter().collect();
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    for e in entries {
        let aci = Aci::parse_from_service_id_string(&e.uuid).ok_or_else(bad)?;
        if !allowed.contains(&aci) || !seen.insert(aci) {
            return Err(bad());
        }
        let m = e.devices.validated()?;
        let fits = match status {
            409 => {
                m.stale_devices.is_empty()
                    && !(m.missing_devices.is_empty() && m.extra_devices.is_empty())
            }
            _ => {
                m.missing_devices.is_empty()
                    && m.extra_devices.is_empty()
                    && !m.stale_devices.is_empty()
            }
        };
        if !fits {
            return Err(bad());
        }
        out.push((aci, m));
    }
    Ok(out)
}

#[derive(Deserialize)]
struct MultiRecipientOk {
    #[serde(default, rename = "uuids404")]
    uuids404: Vec<String>,
}

/// The payload members a multi-recipient 200 names in `uuids404` (strict:
/// each a member of `payload`, at most once; an empty body names none).
pub(super) fn parse_uuids404(body: &[u8], payload: &[Aci]) -> Result<Vec<Aci>, CoreError> {
    let bad = || perr("bad multi-recipient response");
    if body.is_empty() {
        return Ok(vec![]);
    }
    let ok: MultiRecipientOk = serde_json::from_slice(body).map_err(|_| bad())?;
    if ok.uuids404.len() > payload.len() {
        return Err(bad());
    }
    let allowed: HashSet<&Aci> = payload.iter().collect();
    let mut out = Vec::with_capacity(ok.uuids404.len());
    for s in &ok.uuids404 {
        let Some(ServiceId::Aci(aci)) = ServiceId::parse_from_service_id_string(s) else {
            return Err(bad());
        };
        if !allowed.contains(&aci) || out.contains(&aci) {
            return Err(bad());
        }
        out.push(aci);
    }
    Ok(out)
}

/// `unidentifiedStatus` of a group action's transcript: every member that
/// had it before (`before`, in order) and then those of this attempt
/// (`now`), each once, all sealed (sender key sends always are).
fn reached_status(
    before: &[Aci],
    now: &[Aci],
) -> Vec<sp::sync_message::sent::UnidentifiedDeliveryStatus> {
    let mut seen = HashSet::new();
    before
        .iter()
        .chain(now)
        .filter(|m| seen.insert(**m))
        .map(|m| sp::sync_message::sent::UnidentifiedDeliveryStatus {
            destination_service_id: Some(m.service_id_string()),
            unidentified: Some(true),
            ..Default::default()
        })
        .collect()
}

impl<B: KvBackend + Clone, R: Requester> Sender<B, R> {
    /// Send a text to group conversation `conv_id` (module docs). `now_ms`
    /// is the sent timestamp's clock reading and libsignal's clock; all
    /// expiry decisions use server time.
    ///
    /// Refusals (C3, no group state, short endorsements, no sealed sender)
    /// store nothing. Errors after the send started store the message
    /// `Failed`.
    pub async fn send_group_text(
        &self,
        conv_id: &str,
        text: &str,
        now_ms: u64,
    ) -> Result<GroupSendOutcome, CoreError> {
        self.send_group_composed(conv_id, text, &super::compose::Compose::default(), now_ms)
            .await
    }

    /// [`Self::send_group_text`] with a reply's quote and the body's
    /// ranges: the one entry point of group texts (the text checks live
    /// here, [`super::check_text`]).
    pub(crate) async fn send_group_composed(
        &self,
        conv_id: &str,
        text: &str,
        compose: &super::compose::Compose,
        now_ms: u64,
    ) -> Result<GroupSendOutcome, CoreError> {
        super::check_text(text)?;
        self.send_group_message(conv_id, text, vec![], compose, now_ms, None)
            .await
            .map_err(|f| f.error)
    }

    /// [`Self::send_group_text`] of `body` (may be empty) with
    /// `attachments` (pointers to uploaded blobs, sent as stored) and
    /// `compose` (quote and ranges). `retry`: the stored `Failed` message
    /// this send replaces, with its id and timestamp (an attachment message
    /// whose upload failed).
    pub(crate) async fn send_group_message(
        &self,
        conv_id: &str,
        body: &str,
        attachments: Vec<AttachmentRef>,
        compose: &super::compose::Compose,
        now_ms: u64,
        retry: Option<&Message>,
    ) -> Result<GroupSendOutcome, SendFailure> {
        let lock = self.group_lock(conv_id);
        let result = {
            let _one = lock.lock().await;
            self.send_group_serialized(conv_id, body, attachments, compose, now_ms, retry)
                .await
        };
        self.release_group_lock(conv_id, lock);
        result
    }

    /// C3 on the stored state of group `conv_id`, before an upload: the
    /// refusals a send would give without contacting the server.
    pub(crate) async fn group_precheck(&self, conv_id: &str) -> Result<(), CoreError> {
        if let Some(s) = &self.load_group(conv_id).await?.state {
            check_c3(s)?;
        }
        if self.groups.is_none() {
            return Err(state_unavailable());
        }
        Ok(())
    }

    /// The timer (seconds) of group `conv_id`'s stored state.
    pub(crate) async fn group_timer(&self, conv_id: &str) -> Result<Option<u32>, CoreError> {
        Ok(self
            .load_group(conv_id)
            .await?
            .state
            .as_ref()
            .and_then(|s| s.timer_secs)
            .filter(|t| *t > 0))
    }

    /// Resend the stored outgoing group message `message_id` of `conv_id`
    /// to its not-delivered members (module docs, "Retry"): the same
    /// message (timestamp, body), with the group's current timer and
    /// revision, to the not-delivered members still in the group (the
    /// others are dropped from the list), through the same rules as a send
    /// (C3, refresh, tokens, distribution messages, multi-recipient or
    /// per-member). The stored list and status are updated; the newly
    /// delivered members get a sync transcript to our devices.
    ///
    /// `nothing to retry` when there is no such outgoing message, its list
    /// is empty, or it expired by server time (all before any request), or
    /// when, after the refresh, none of its members is still in the group
    /// (the list is then cleared). Refusals leave the stored message as it
    /// was; an error after the send started removes only the members known
    /// to have got it from the list.
    pub async fn retry_group(
        &self,
        conv_id: &str,
        message_id: &str,
        now_ms: u64,
    ) -> Result<GroupSendOutcome, CoreError> {
        let lock = self.group_lock(conv_id);
        let result = {
            let _one = lock.lock().await;
            self.retry_group_serialized(conv_id, message_id, now_ms)
                .await
        };
        self.release_group_lock(conv_id, lock);
        result
    }

    /// The group half of [`Sender::send_typing`] (module `typing`): under
    /// the group's send lock, the stored state only (no refresh). Skipped
    /// (`Ok(false)`, no request) for a group not stored or without a
    /// state, a message request (not accepted), one we may not send to ([`crate::model::send_state`] not
    /// `Ok`), a blocked group, endorsements no longer valid by server time
    /// (or no fresh server time), no other member, or a STARTED with the
    /// setting off. `Ok(true)` once the fan-out ran (members it missed are
    /// not retried).
    pub(super) async fn send_group_typing(
        &self,
        conv_id: &str,
        started: bool,
        now_ms: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<bool, CoreError> {
        let lock = self.group_lock(conv_id);
        let result = {
            let _one = lock.lock().await;
            self.group_typing_serialized(conv_id, started, now_ms, current)
                .await
        };
        self.release_group_lock(conv_id, lock);
        result
    }

    /// [`Self::send_group_typing`] under the group's send lock.
    async fn group_typing_serialized(
        &self,
        conv_id: &str,
        started: bool,
        now_ms: u64,
        current: &dyn Fn() -> bool,
    ) -> Result<bool, CoreError> {
        let group = match get_group(self.receiver.store(), conv_id).await {
            Ok(Some(g)) => g,
            Ok(None) | Err(CoreError::Decode(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let Some(state) = group.state.as_ref() else {
            return Ok(false);
        };
        if crate::model::send_state(Some(state)) != crate::model::SendState::Ok {
            return Ok(false);
        }
        // Not a message request (a group we have not accepted).
        if self.typing_chat(conv_id).await? != Some(crate::model::ConversationKind::Group) {
            return Ok(false);
        }
        let group_id = crate::receive::group_identifier(&group.master_key);
        if crate::accept::load_blocked(self.receiver.store())
            .await?
            .group_blocked(&group_id)
        {
            return Ok(false);
        }
        let Some(server_now) = self.server_time.fresh_now_ms(now_ms) else {
            return Ok(false);
        };
        let now_secs = server_now / 1000;
        let Some(endorsements) = state
            .endorsements
            .as_ref()
            .filter(|e| e.expiration_secs > now_secs)
        else {
            return Ok(false);
        };
        let recipients = self.others(state);
        if recipients.is_empty() || !self.typing_allowed(started).await? {
            return Ok(false);
        }
        // The sender certificate before the ACI lock (a network call).
        let cert = self.group_cert(&recipients, now_ms).await?;
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err());
        }
        // Not after a message that cleared the chat (module `typing`), and
        // still allowed, accepted and not blocked (a sync meanwhile).
        if !current()
            || !self.typing_allowed(started).await?
            || self.typing_chat(conv_id).await? != Some(crate::model::ConversationKind::Group)
            || crate::accept::load_blocked(self.receiver.store())
                .await?
                .group_blocked(&group_id)
        {
            return Ok(false);
        }
        let ts = self.next_ts(now_ms);
        // Distribution messages get their own timestamp.
        let skdm_ts = self.next_ts(ts + 1);
        let data = WipedContent(super::typing::typing_content(started, ts, Some(group_id)));
        let target = GroupTarget {
            conv_id,
            group: &group,
            endorsements,
            now_secs,
            members: &recipients,
            targets: &recipients,
        };
        let _online = self.online_only();
        let (outcome, _holders_error) = self
            .deliver_group(&target, cert.as_ref(), &data, ts, skdm_ts, now_ms)
            .await;
        outcome.map_err(|f| f.error)?;
        Ok(true)
    }

    /// The send lock of group `conv_id` (taken with no other lock held).
    fn group_lock(&self, conv_id: &str) -> Rc<futures::lock::Mutex<()>> {
        self.group_send_locks
            .borrow_mut()
            .entry(conv_id.to_owned())
            .or_default()
            .clone()
    }

    /// Done with `lock`: unused (only the map holds it), it is gone.
    fn release_group_lock(&self, conv_id: &str, lock: Rc<futures::lock::Mutex<()>>) {
        drop(lock);
        let mut locks = self.group_send_locks.borrow_mut();
        if locks.get(conv_id).is_some_and(|l| Rc::strong_count(l) == 1) {
            locks.remove(conv_id);
        }
    }

    async fn load_group(&self, conv_id: &str) -> Result<GroupInfo, CoreError> {
        get_group(self.receiver.store(), conv_id)
            .await?
            .ok_or_else(|| perr("unknown group"))
    }

    /// Steps 1-2 of the module docs: C3 on the stored state, the
    /// `BeforeSend` refresh (twice if the endorsements are short), C3
    /// again. The refreshed group and server time (seconds).
    async fn ready_group(&self, conv_id: &str, now_ms: u64) -> Result<(GroupInfo, u64), CoreError> {
        self.ready_group_for(conv_id, now_ms, check_c3).await
    }

    /// [`Self::ready_group`] with the C3 check `c3` ([`check_c3`] for
    /// messages, [`check_c3_action`] for reactions, edits and deletes).
    async fn ready_group_for(
        &self,
        conv_id: &str,
        now_ms: u64,
        c3: fn(&StoredGroupState) -> Result<(), CoreError>,
    ) -> Result<(GroupInfo, u64), CoreError> {
        // C3 before any network, on what we know.
        if let Some(s) = &self.load_group(conv_id).await?.state {
            c3(s)?;
        }
        let groups = self.groups.clone().ok_or_else(state_unavailable)?;
        // BeforeSend, then once more if the endorsements are still short.
        let mut refreshes = 0;
        loop {
            groups.before_send(conv_id).await?;
            refreshes += 1;
            let group = self.load_group(conv_id).await?;
            let state = group.state.as_ref().ok_or_else(state_unavailable)?;
            c3(state)?;
            let now_secs = self
                .server_time
                .fresh_now_ms(now_ms)
                .ok_or_else(state_unavailable)?
                / 1000;
            if endorsements_ok(state, now_secs) {
                return Ok((group, now_secs));
            }
            if refreshes == 2 {
                return Err(state_unavailable());
            }
        }
    }

    /// The full members of `state` but us, each once.
    fn others(&self, state: &StoredGroupState) -> Vec<Aci> {
        let mut seen = HashSet::new();
        state
            .members
            .iter()
            .map(|(a, _)| *a)
            .filter(|a| *a != self.our_aci && seen.insert(*a))
            .collect()
    }

    /// Our sender certificate for a send to `recipients` (none needed for
    /// nobody). Called before the ACI lock: a fetch is a network call.
    async fn group_cert(
        &self,
        recipients: &[Aci],
        now_ms: u64,
    ) -> Result<Option<SenderCertificate>, CoreError> {
        if recipients.is_empty() {
            return Ok(None);
        }
        if self.unauth.is_none() {
            return Err(sealed_unavailable());
        }
        self.sender_cert(now_ms)
            .await
            .map(Some)
            .ok_or_else(sealed_unavailable)
    }

    /// The group `DataMessage` (body unless empty, the attachment pointers
    /// that have a CDN locator, sent timestamp, the group's timer, our
    /// profile key, `groupV2 { masterKey, revision }`, the quote and
    /// ranges of `compose`).
    #[allow(clippy::too_many_arguments)]
    fn group_data(
        &self,
        body: &str,
        ts: u64,
        timer: Option<u32>,
        group: &GroupInfo,
        revision: u32,
        attachments: &[AttachmentRef],
        compose: &super::compose::Compose,
    ) -> WipedContent {
        let mut dm = sp::DataMessage {
            body: Some(body.to_owned()).filter(|b| !b.is_empty()),
            attachments: super::attachment::pointers(attachments),
            profile_key: Some(self.profile_key.to_vec()),
            timestamp: Some(ts),
            expire_timer: timer,
            group_v2: Some(sp::GroupContextV2 {
                master_key: Some(group.master_key.to_vec()),
                revision: Some(revision),
                group_change: None,
            }),
            ..Default::default()
        };
        compose.apply(&mut dm);
        WipedContent::data(dm)
    }

    /// [`Self::send_group_text`] under the group's send lock.
    async fn send_group_serialized(
        &self,
        conv_id: &str,
        text: &str,
        attachments: Vec<AttachmentRef>,
        compose: &super::compose::Compose,
        now_ms: u64,
        retry: Option<&Message>,
    ) -> Result<GroupSendOutcome, SendFailure> {
        let (group, now_secs) = self.ready_group(conv_id, now_ms).await?;
        let state = group.state.as_ref().ok_or_else(state_unavailable)?;
        let endorsements = state.endorsements.as_ref().ok_or_else(state_unavailable)?;
        let recipients = self.others(state);
        let timer = state.timer_secs.filter(|t| *t > 0);

        // The sender certificate before the ACI lock: its fetch is a
        // network call (a stored one serves without a request).
        let cert = self.group_cert(&recipients, now_ms).await?;
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err().into());
        }
        // A resend of a record deleted for everyone or expired since is
        // never sent (one gone otherwise goes without a record,
        // [`super::resend_still_wanted`]).
        if let Some(r) = retry {
            let server_now = self.server_time.fresh_now_ms(now_ms);
            super::resend_still_wanted(self.receiver.store(), conv_id, r, true, server_now).await?;
        }

        let (ts, skdm_ts) = match retry {
            // The replaced message keeps its timestamp; the distribution
            // messages get a fresh one.
            Some(r) => {
                let skdm_ts = now_ms.max(self.last_ts.get() + 1);
                self.last_ts.set(skdm_ts);
                (r.ts, skdm_ts)
            }
            None => {
                let ts = now_ms.max(self.last_ts.get() + 1);
                // Distribution messages get their own timestamp.
                let skdm_ts = ts + 1;
                self.last_ts.set(skdm_ts);
                (ts, skdm_ts)
            }
        };
        // The quote as it may go now (module `compose`, `fresh`): read
        // under the ACI lock, before anything is built or sent.
        let compose = super::compose::fresh(
            self.receiver.store(),
            conv_id,
            compose,
            retry,
            self.server_time.fresh_now_ms(now_ms),
        )
        .await?;
        let data = self.group_data(
            text,
            ts,
            timer,
            &group,
            state.revision,
            &attachments,
            &compose,
        );
        let mut message = Message {
            id: format!("{}.{ts}", self.our_name()),
            conv_id: conv_id.to_owned(),
            sender: self.our_name(),
            ts,
            body: text.to_owned(),
            outgoing: true,
            status: MessageStatus::Sent,
            received_ts: ts,
            attachments,
            expires_in_ms: timer.map(|t| u64::from(t) * 1000),
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: compose.quote,
            ranges: compose.ranges,
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };

        let target = GroupTarget {
            conv_id,
            group: &group,
            endorsements,
            now_secs,
            members: &recipients,
            targets: &recipients,
        };
        let (outcome, holders_error) = self
            .deliver_group(&target, cert.as_ref(), &data, ts, skdm_ts, now_ms)
            .await;
        if let Some(at) = self.server_time.fresh_now_ms(now_ms) {
            expiry::start_timer(&mut message, at);
        }
        let (not_delivered, identity_changed) = match outcome {
            Ok(n) => n,
            Err(DeliverError {
                error: e,
                not_delivered,
            }) => {
                // Stored with everybody not known to have it: a retry can
                // reach them.
                message.status = MessageStatus::Failed;
                message.delivered_some =
                    Some(recipients.iter().any(|m| !not_delivered.contains(m)));
                message.not_delivered = not_delivered;
                let stored = self.persist_group_send(message, retry.is_some()).await;
                return Err(SendFailure::recorded(e, stored.map(|(_, ev)| ev)));
            }
        };
        let delivered: Vec<Aci> = recipients
            .iter()
            .filter(|m| !not_delivered.contains(m))
            .copied()
            .collect();
        if !recipients.is_empty() && delivered.is_empty() {
            message.status = MessageStatus::Failed;
        }
        message.delivered_some = Some(recipients.is_empty() || !delivered.is_empty());
        message.not_delivered = not_delivered.clone();
        // The transcript to our devices once anybody has it (or the group
        // is only us). Its failure leaves the message as it is.
        let sync_ok = if recipients.is_empty() || !delivered.is_empty() {
            self.group_sync(&data, &message, &delivered, false, now_ms)
                .await
        } else {
            false
        };
        drop(data);
        let (message, events, mut persist_error) = match self
            .persist_group_send(message.clone(), retry.is_some())
            .await
        {
            Ok((m, ev)) => (m, ev, None),
            Err(e) => (message, vec![], Some(e.to_string())),
        };
        if persist_error.is_none() {
            persist_error = holders_error;
        }
        Ok(GroupSendOutcome {
            ts,
            not_delivered,
            identity_changed,
            sync_ok,
            message,
            events,
            persist_error,
        })
    }

    /// Store a group send's message: new, or replacing the `Failed` one
    /// it resends (`replace`). The stored message and its events.
    async fn persist_group_send(
        &self,
        message: Message,
        replace: bool,
    ) -> Result<(Message, Vec<Event>), CoreError> {
        if replace {
            self.receiver.replace_outgoing(message).await
        } else {
            let events = self
                .receiver
                .persist_outgoing_group(message.clone())
                .await?;
            Ok((message, events))
        }
    }

    /// [`Self::retry_group`] under the group's send lock.
    async fn retry_group_serialized(
        &self,
        conv_id: &str,
        message_id: &str,
        now_ms: u64,
    ) -> Result<GroupSendOutcome, CoreError> {
        let nothing = || perr("nothing to retry");
        if !conv_id.starts_with("g:") {
            return Err(nothing());
        }
        let stored = crate::receive::get_message(self.receiver.store(), conv_id, message_id)
            .await?
            .ok_or_else(nothing)?;
        if !stored.outgoing || stored.sender != self.our_name() || stored.not_delivered.is_empty() {
            return Err(nothing());
        }
        // Expired (its disappearing timer ran out by server time): gone
        // for the recipients too, never resent.
        if let (Some(at), Some(now)) = (stored.expires_at, self.server_time.fresh_now_ms(now_ms))
            && at <= now
        {
            return Err(nothing());
        }
        let (group, now_secs) = self.ready_group(conv_id, now_ms).await?;
        let state = group.state.as_ref().ok_or_else(state_unavailable)?;
        let endorsements = state.endorsements.as_ref().ok_or_else(state_unavailable)?;
        let members = self.others(state);
        // Members who left since are dropped, not sent to.
        let mut seen = HashSet::new();
        let targets: Vec<Aci> = stored
            .not_delivered
            .iter()
            .filter(|m| members.contains(m) && seen.insert(**m))
            .copied()
            .collect();
        let timer = state.timer_secs.filter(|t| *t > 0);
        if targets.is_empty() {
            // Everybody left: nothing to send; the list is cleared.
            self.receiver
                .update_outgoing_group(conv_id, message_id, vec![], false, false)
                .await?;
            return Err(nothing());
        }

        // The sender certificate before the ACI lock (a network call).
        let cert = self.group_cert(&targets, now_ms).await?;
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err());
        }
        // The record as it is now, read again under the ACI lock: one
        // deleted for everyone, gone or expired (by server time) since is
        // never sent, and its body and attachments go as they are now.
        let server_now = self.server_time.fresh_now_ms(now_ms);
        let stored = match crate::receive::get_message(self.receiver.store(), conv_id, message_id)
            .await
        {
            Ok(Some(m))
                if !m.deleted && m.ts == stored.ts && !super::compose::expired(&m, server_now) =>
            {
                m
            }
            Ok(_) | Err(CoreError::Decode(_)) => return Err(nothing()),
            Err(e) => return Err(e),
        };
        let ts = stored.ts;
        // The distribution messages get a fresh timestamp.
        let skdm_ts = now_ms.max(self.last_ts.get() + 1);
        self.last_ts.set(skdm_ts);
        // Sent as stored now: read again under the ACI lock (a quote
        // wiped during the refresh goes without its content).
        let compose = super::compose::fresh(
            self.receiver.store(),
            conv_id,
            &super::compose::Compose::default(),
            Some(&stored),
            self.server_time.fresh_now_ms(now_ms),
        )
        .await?;
        // Whether it goes with the stored copy wiped (stored so after it).
        let wiped = compose
            .quote
            .as_ref()
            .is_some_and(|q| q.kind == crate::model::QuoteKind::Removed)
            && stored
                .quote
                .as_ref()
                .is_some_and(|q| q.kind != crate::model::QuoteKind::Removed);
        let data = self.group_data(
            &stored.body,
            ts,
            timer,
            &group,
            state.revision,
            &stored.attachments,
            &compose,
        );

        let target = GroupTarget {
            conv_id,
            group: &group,
            endorsements,
            now_secs,
            members: &members,
            targets: &targets,
        };
        let (outcome, holders_error) = self
            .deliver_group(&target, cert.as_ref(), &data, ts, skdm_ts, now_ms)
            .await;
        // An error leaves the stored message as it was, but for the
        // targets known to have got it by then.
        let (still, identity_changed) = match outcome {
            Ok(n) => n,
            Err(DeliverError {
                error,
                not_delivered,
            }) => {
                if not_delivered.len() < targets.len()
                    && let Err(pe) = self
                        .receiver
                        .update_outgoing_group(conv_id, message_id, not_delivered, true, wiped)
                        .await
                {
                    return Err(with_note(
                        error,
                        &format!("also failed to record status: {pe}"),
                    ));
                }
                return Err(error);
            }
        };
        let delivered: Vec<Aci> = targets
            .iter()
            .filter(|m| !still.contains(m))
            .copied()
            .collect();
        let mut message = stored;
        message.not_delivered = still.clone();
        if !delivered.is_empty() && message.status == MessageStatus::Failed {
            message.status = MessageStatus::Sent;
        }
        let sync_ok = if delivered.is_empty() {
            false
        } else {
            self.group_sync(&data, &message, &delivered, true, now_ms)
                .await
        };
        drop(data);
        let (message, events, mut persist_error) = match self
            .receiver
            .update_outgoing_group(
                conv_id,
                message_id,
                still.clone(),
                !delivered.is_empty(),
                wiped,
            )
            .await
        {
            Ok((m, ev)) => (m, ev, None),
            Err(e) => (message, vec![], Some(e.to_string())),
        };
        if persist_error.is_none() {
            persist_error = holders_error;
        }
        Ok(GroupSendOutcome {
            ts,
            not_delivered: still,
            identity_changed,
            sync_ok,
            message,
            events,
            persist_error,
        })
    }

    /// [`super::action`]: send the queued action `e` to group `e.conv`
    /// under the group's send lock (C3, refresh and endorsements as a
    /// text; the certificate before the ACI lock), built from the store
    /// under the ACI lock, to every member but us, or for a retry to the
    /// members of `e.pending` still in the group; then the transcript once
    /// anybody got it (or the group is only us). Nothing is stored here.
    pub(crate) async fn send_group_action(
        &self,
        e: &super::queue::ActionEntry,
        now_ms: u64,
    ) -> Result<super::action::ActionSent, super::action::ActionFailure> {
        let lock = self.group_lock(&e.conv);
        let result = {
            let _one = lock.lock().await;
            self.group_action_serialized(e, now_ms).await
        };
        self.release_group_lock(&e.conv, lock);
        result
    }

    async fn group_action_serialized(
        &self,
        e: &super::queue::ActionEntry,
        now_ms: u64,
    ) -> Result<super::action::ActionSent, super::action::ActionFailure> {
        use super::action::{ActionFailure, ActionSent, Base};
        let conv_id = e.conv.as_str();
        let (group, now_secs) = self
            .ready_group_for(conv_id, now_ms, check_c3_action)
            .await?;
        let state = group.state.as_ref().ok_or_else(state_unavailable)?;
        let endorsements = state.endorsements.as_ref().ok_or_else(state_unavailable)?;
        let members = self.others(state);
        let targets: Vec<Aci> = match &e.pending {
            None => members.clone(),
            Some(p) => {
                let mut seen = HashSet::new();
                p.iter()
                    .map(|b| Aci::from_uuid_bytes(*b))
                    .filter(|m| members.contains(m) && seen.insert(*m))
                    .collect()
            }
        };
        if e.pending.is_some() && targets.is_empty() {
            if e.sync_owed {
                // Every member has it (or left): our own devices alone
                // are owed its transcript.
                return self.group_action_sync_only(e, &group, state, now_ms).await;
            }
            // Everybody left it was still owed to: done.
            return Ok(ActionSent::Sent {
                not_delivered: vec![],
                delivered_any: false,
                delivered: vec![],
                sync: None,
            });
        }
        // The sender certificate before the ACI lock (a network call).
        let cert = self.group_cert(&targets, now_ms).await?;
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err().into());
        }
        let base = Base {
            timer: state.timer_secs.filter(|t| *t > 0),
            version: 0,
            group: Some((group.master_key, state.revision)),
        };
        let server_now = self.server_time.fresh_now_ms(now_ms);
        let Some(built) = self.resolve(e, &base, server_now).await? else {
            return Ok(ActionSent::Cancelled);
        };
        // The distribution messages get a fresh timestamp.
        let skdm_ts = self.next_ts(now_ms);
        let data = built.content();
        let target = GroupTarget {
            conv_id,
            group: &group,
            endorsements,
            now_secs,
            members: &members,
            targets: &targets,
        };
        let (outcome, _holders_error) = self
            .deliver_group(&target, cert.as_ref(), &data, e.ts, skdm_ts, now_ms)
            .await;
        drop(data);
        let (not_delivered, error) = match outcome {
            Ok((n, _)) => (n, None),
            Err(DeliverError {
                error,
                not_delivered,
            }) => (not_delivered, Some(error)),
        };
        let delivered: Vec<Aci> = targets
            .iter()
            .filter(|m| !not_delivered.contains(m))
            .copied()
            .collect();
        // The transcript once anybody has it (or the group is only us):
        // every member that has it so far, a recipient update once our
        // devices have one (Desktop `isUpdate = synced`,
        // `messages/send.preload.ts` L365-389).
        let sync = if targets.is_empty() || !delivered.is_empty() {
            let unidentified = reached_status(&e.delivered_members(), &delivered);
            let sync = self.transcript(built.sent(e.ts, None, unidentified, e.synced));
            let own = self.our_name();
            Some(
                self.send_to(&own, &sync.0, e.ts, now_ms, true)
                    .await
                    .is_ok(),
            )
        } else {
            None
        };
        match error {
            None => Ok(ActionSent::Sent {
                not_delivered,
                delivered_any: !delivered.is_empty(),
                delivered,
                sync,
            }),
            Some(error) => Err(ActionFailure {
                error,
                not_delivered: Some(not_delivered),
                delivered_any: !delivered.is_empty(),
                delivered,
                sync,
            }),
        }
    }

    /// The transcript of group action `e` alone, to our own devices (every
    /// member has it, [`super::queue::ActionEntry::sync_owed`]): built from
    /// the store and sent under the ACI lock, listing every member that has
    /// it ([`super::queue::ActionEntry::delivered`]); a full transcript when
    /// our devices never got one, else again the recipient update that
    /// failed ([`super::queue::ActionEntry::synced`]).
    async fn group_action_sync_only(
        &self,
        e: &super::queue::ActionEntry,
        group: &GroupInfo,
        state: &StoredGroupState,
        now_ms: u64,
    ) -> Result<super::action::ActionSent, super::action::ActionFailure> {
        use super::action::{ActionSent, Base};
        let _guard = self.receiver.aci_lock().lock().await;
        if self.receiver.is_wiped() {
            return Err(crate::receive::wiped_err().into());
        }
        let base = Base {
            timer: state.timer_secs.filter(|t| *t > 0),
            version: 0,
            group: Some((group.master_key, state.revision)),
        };
        let server_now = self.server_time.fresh_now_ms(now_ms);
        let Some(built) = self.resolve(e, &base, server_now).await? else {
            return Ok(ActionSent::Cancelled);
        };
        let unidentified = reached_status(&e.delivered_members(), &[]);
        let sync = self.transcript(built.sent(e.ts, None, unidentified, e.synced));
        let own = self.our_name();
        let ok = self
            .send_to(&own, &sync.0, e.ts, now_ms, true)
            .await
            .is_ok();
        Ok(ActionSent::Sent {
            not_delivered: vec![],
            delivered_any: false,
            delivered: vec![],
            sync: Some(ok),
        })
    }

    /// Send `data` (sent timestamp `ts`) to `t.targets`: steps 3-7 of the
    /// module docs, then the per-member path where it applies. The members
    /// that did not get it (with those whose identity changed), and the
    /// sender key holders' write error. On an error, the error with every
    /// target not known to have got it. Caller holds the ACI lock.
    async fn deliver_group(
        &self,
        t: &GroupTarget<'_>,
        cert: Option<&SenderCertificate>,
        data: &WipedContent,
        ts: u64,
        skdm_ts: u64,
        now_ms: u64,
    ) -> (Result<(Vec<Aci>, Vec<Aci>), DeliverError>, Option<String>) {
        let unauth = self.unauth.clone();
        let (Some(unauth), Some(cert)) = (unauth.as_deref(), cert) else {
            // Nobody to send to (only us in the group).
            return (Ok((vec![], vec![])), None);
        };
        let plain = match data.plaintext() {
            Ok(p) => p,
            Err(error) => {
                let not_delivered = t.targets.to_vec();
                return (
                    Err(DeliverError {
                        error,
                        not_delivered,
                    }),
                    None,
                );
            }
        };
        let mut ctx = Ctx {
            conv_id: t.conv_id,
            master_key: &t.group.master_key,
            endorsements: t.endorsements,
            now_secs: t.now_secs,
            unauth,
            cert,
            hint: self.content_hint(),
            not_delivered: vec![],
            skdm_got: HashMap::new(),
            identity_changed: vec![],
            delivered: vec![],
        };
        let r = self
            .fanout(&mut ctx, t.members, t.targets, &plain, ts, skdm_ts, now_ms)
            .await;
        let r = match r {
            Ok((Fanout::PerMember { members }, holders)) => self
                .send_per_member(&mut ctx, &members, &plain, ts, now_ms)
                .await
                .map(|()| holders),
            Ok((Fanout::Sent { .. }, holders)) => Ok(holders),
            Err(e) => Err(e),
        };
        match r {
            Ok(holders) => (Ok((ctx.not_delivered, ctx.identity_changed)), holders),
            Err(error) => {
                let not_delivered = t
                    .targets
                    .iter()
                    .filter(|m| !ctx.delivered.contains(m))
                    .copied()
                    .collect();
                (
                    Err(DeliverError {
                        error,
                        not_delivered,
                    }),
                    None,
                )
            }
        }
    }

    /// The authenticated sync transcript of `data` to our other devices:
    /// `SyncMessage.Sent { timestamp = ts, message (groupV2 set), no
    /// destination, unidentifiedStatus: each of `delivered` with
    /// unidentified = true }` (`isRecipientUpdate` for a retry). Whether
    /// it went out. Caller holds the ACI lock.
    async fn group_sync(
        &self,
        data: &WipedContent,
        message: &Message,
        delivered: &[Aci],
        recipient_update: bool,
        now_ms: u64,
    ) -> bool {
        let Some(sp::content::Content::DataMessage(dm)) = data.0.content.as_ref() else {
            return false;
        };
        let sync = WipedContent(sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                    destination_service_id: None,
                    timestamp: Some(message.ts),
                    message: Some(dm.clone()),
                    expiration_start_timestamp: message
                        .expires_at
                        .zip(message.expires_in_ms)
                        .map(|(at, t)| at.saturating_sub(t)),
                    unidentified_status: delivered
                        .iter()
                        .map(|m| sp::sync_message::sent::UnidentifiedDeliveryStatus {
                            destination_service_id: Some(m.service_id_string()),
                            unidentified: Some(true),
                            ..Default::default()
                        })
                        .collect(),
                    is_recipient_update: recipient_update.then_some(true),
                    ..Default::default()
                })),
                padding: Some(super::sync_padding()),
                ..Default::default()
            })),
            ..Default::default()
        });
        let own = self.our_name();
        self.send_to(&own, &sync.0, message.ts, now_ms, true)
            .await
            .is_ok()
    }

    /// Steps 4-7 of the module docs. Returns how the send ended and, when
    /// recording the sender key holders failed, that error's text.
    ///
    /// `members` are the group's (for the sender key state), `recipients`
    /// who gets this message (all of `members`, or a retry's subset);
    /// `plain` is the padded `Content { DataMessage }`. Fewer than two
    /// reachable recipients: the per-member path at once (no sender key).
    #[allow(clippy::too_many_arguments)]
    async fn fanout(
        &self,
        ctx: &mut Ctx<'_>,
        members: &[Aci],
        recipients: &[Aci],
        plain: &[u8],
        ts: u64,
        skdm_ts: u64,
        now_ms: u64,
    ) -> Result<(Fanout, Option<String>), CoreError> {
        let now = systime(now_ms);
        // Devices: sessions, else the unauthenticated fetch (member token).
        let known = self.member_devices(recipients, now).await?;
        for m in recipients {
            if !known.contains_key(m)
                && let Err(e) = self.fetch_member_keys(ctx, *m, None, now).await
            {
                ctx.fail_on(*m, &e);
            }
        }
        let devices = self.member_devices(recipients, now).await?;
        let planned: Vec<(Aci, Vec<u32>)> = recipients
            .iter()
            .filter(|m| !ctx.failed(m))
            .filter_map(|m| devices.get(m).map(|d| (*m, d.clone())))
            .collect();
        if planned.len() < 2 {
            // No multi-recipient send, so no sender key: the members
            // without devices are not delivered.
            for m in recipients {
                if !devices.contains_key(m) {
                    ctx.fail(*m);
                }
            }
            let members = planned.into_iter().map(|(m, _)| m).collect();
            return Ok((Fanout::PerMember { members }, None));
        }

        let plan = {
            let _gate = self.receiver.commit_gate().lock().await;
            let _p = self.receiver.persist_lock().lock().await;
            senderkey::prepare(
                &self.stores,
                ctx.conv_id,
                &self.local(),
                members,
                &planned,
                ctx.now_secs,
            )
            .await?
        };
        let result = self
            .fanout_planned(ctx, recipients, &plan, plain, ts, skdm_ts, now)
            .await;

        // Holders: whoever got the distribution message, and the devices of
        // members a successful payload reached (also after a failure).
        let mut holders = ctx.skdm_got.clone();
        if let Ok(Fanout::Sent { delivered }) = &result {
            for (m, ds) in delivered {
                let e = holders.entry(*m).or_default();
                for d in ds {
                    if !e.contains(d) {
                        e.push(*d);
                    }
                }
            }
        }
        let holders: Vec<(Aci, Vec<u32>)> = holders.into_iter().collect();
        #[cfg(test)]
        if self.fail_record_holders.get() {
            return result.map(|f| (f, Some("sender key holders not recorded".to_owned())));
        }
        let recorded = {
            let _gate = self.receiver.commit_gate().lock().await;
            let _p = self.receiver.persist_lock().lock().await;
            senderkey::record_holders(&self.stores, ctx.conv_id, &holders, members, plan.epoch)
                .await
        };
        let holders_error = recorded
            .err()
            .map(|_| "sender key holders not recorded".to_owned());
        result.map(|f| (f, holders_error))
    }

    #[allow(clippy::too_many_arguments)]
    async fn fanout_planned(
        &self,
        ctx: &mut Ctx<'_>,
        recipients: &[Aci],
        plan: &senderkey::SenderKeyPlan,
        plain: &[u8],
        ts: u64,
        skdm_ts: u64,
        now: SystemTime,
    ) -> Result<Fanout, CoreError> {
        // The distribution message of the current key, before the group
        // message advances it: one copy serves every member of this send.
        let skdm = create_sender_key_distribution_message(
            &self.local(),
            plan.distribution_id,
            &mut self.stores.clone(),
            &mut SystemRng,
        )
        .await
        .map_err(|e| proto_err("sender key", e))?;
        let skdm_plain = WipedContent(sp::Content {
            sender_key_distribution_message: Some(skdm.serialized().to_vec()),
            ..Default::default()
        })
        .plaintext()?;
        drop(skdm);
        for (m, _) in &plan.needs_key {
            if !ctx.failed(m)
                && let Err(e) = self.send_skdm(ctx, *m, &skdm_plain, skdm_ts, now).await
            {
                ctx.fail_on(*m, &e);
            }
        }

        // One sender key message; a retry re-wraps the same one.
        let skm = group_encrypt(
            &mut self.stores.clone(),
            &self.local(),
            plan.distribution_id,
            plain,
            &mut SystemRng,
        )
        .await
        .map_err(|e| proto_err("group encrypt", e))?;
        let group_id =
            GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*ctx.master_key))
                .get_group_identifier();
        let usmc = UnidentifiedSenderMessageContent::new(
            CiphertextMessageType::SenderKey,
            ctx.cert.clone(),
            skm.serialized().to_vec(),
            ctx.hint,
            Some(group_id.to_vec()),
        )
        .map_err(|_| perr("sealed encrypt failed"))?;

        for attempt in 0..2 {
            let devices = self.member_devices(recipients, now).await?;
            let mut eligible: Vec<(Aci, Vec<u32>)> = vec![];
            for m in recipients {
                if ctx.failed(m) {
                    continue;
                }
                match devices.get(m) {
                    Some(d) if !d.is_empty() => eligible.push((*m, d.clone())),
                    _ => ctx.fail(*m),
                }
            }
            // As 1:1 sends (and Desktop): a member whose session identity
            // is no longer trusted for sending is left out of the payload
            // (and so of the token).
            let mut trusted = Vec::with_capacity(eligible.len());
            for (m, ds) in eligible {
                if self.identity_trusted(m, &ds).await? {
                    trusted.push((m, ds));
                } else {
                    ctx.identity_untrusted(m);
                }
            }
            // A member the stored endorsements do not cover cannot be in
            // the token: not delivered (the rest still get it).
            let (endorsed, unendorsed): (Vec<_>, Vec<_>) = trusted
                .into_iter()
                .partition(|(m, _)| ctx.endorsements.per_member.iter().any(|(a, _)| a == m));
            for (m, _) in unendorsed {
                ctx.fail(m);
            }
            let eligible = endorsed;
            let members: Vec<Aci> = eligible.iter().map(|(m, _)| *m).collect();
            if members.len() < 2 {
                return Ok(Fanout::PerMember { members });
            }
            let body = self.multi_encrypt(&eligible, &usmc).await?;
            // Write-ahead: the advanced sender key (and any new session)
            // is durable before the ciphertext leaves.
            self.receiver.commit().await?;
            let resp = self.put_multi(ctx, &members, body, ts).await?;
            match resp.status {
                200 => {
                    let missing = match parse_uuids404(&resp.body, &members) {
                        Ok(m) => m,
                        // Malformed answer: unknown who got it, so,
                        // conservatively, none counts as delivered (a retry
                        // may then deliver a duplicate to members that did
                        // get it; same timestamp: the recipients' dedupe
                        // drops it).
                        Err(_) => members.clone(),
                    };
                    for m in &missing {
                        ctx.fail(*m);
                    }
                    let delivered: Vec<(Aci, Vec<u32>)> = eligible
                        .into_iter()
                        .filter(|(m, _)| !missing.contains(m))
                        .collect();
                    ctx.delivered.extend(delivered.iter().map(|(m, _)| *m));
                    return Ok(Fanout::Sent { delivered });
                }
                401 | 404 => return Ok(Fanout::PerMember { members }),
                409 | 410 if attempt == 0 => {
                    let fixes = parse_mismatches(resp.status, &resp.body, &members)?;
                    for (m, fix) in fixes {
                        if let Err(e) = self
                            .fix_member(ctx, m, resp.status, &fix, &skdm_plain, skdm_ts, now)
                            .await
                        {
                            ctx.fail_on(m, &e);
                        }
                    }
                }
                409 | 410 => {
                    let fixes = parse_mismatches(resp.status, &resp.body, &members)?;
                    for (m, _) in &fixes {
                        ctx.fail(*m);
                    }
                    let members = members.into_iter().filter(|m| !ctx.failed(m)).collect();
                    return Ok(Fanout::PerMember { members });
                }
                s => {
                    self.last_http_status.set(Some(s));
                    return Err(CoreError::Network(format!("group send failed: HTTP {s}")));
                }
            }
        }
        unreachable!("loop returns on the second attempt")
    }

    /// The per-member path: `plain` (the padded `Content { DataMessage }`,
    /// encrypted per device session) to each of `members`, sealed 1:1
    /// ([`Self::send_sealed_to`]) with that member's own token and the
    /// envelope timestamp `ts`. A member without sessions gets its
    /// pre-keys from the unauthenticated fetch with the same token. A
    /// member whose session identity is no longer trusted is left out
    /// (`identity_changed`); any failure (401 included) marks the member
    /// not delivered. Never an identified send.
    async fn send_per_member(
        &self,
        ctx: &mut Ctx<'_>,
        members: &[Aci],
        plain: &[u8],
        ts: u64,
        now_ms: u64,
    ) -> Result<(), CoreError> {
        let now = systime(now_ms);
        for m in members {
            if ctx.failed(m) {
                continue;
            }
            let devices = self
                .member_devices(&[*m], now)
                .await?
                .remove(m)
                .unwrap_or_default();
            if !devices.is_empty() && !self.identity_trusted(*m, &devices).await? {
                ctx.identity_untrusted(*m);
                continue;
            }
            let Ok(access) = ctx.member_access(*m) else {
                ctx.fail(*m);
                continue;
            };
            let sid = ServiceId::from(*m);
            match self
                .send_sealed_to(ctx.unauth, &sid, plain, &access, ctx.cert, ts, now_ms)
                .await
            {
                Ok(()) => ctx.delivered.push(*m),
                Err(e) => ctx.fail_on(*m, &e),
            }
        }
        Ok(())
    }

    /// Whether every session of `m` in `devices` has a remote identity we
    /// trust for sending (`is_trusted_identity`, `Direction::Sending`). A
    /// session without one counts as untrusted.
    async fn identity_trusted(&self, m: Aci, devices: &[u32]) -> Result<bool, CoreError> {
        let name = m.service_id_string();
        for d in devices {
            let addr = ProtocolAddress::new(name.clone(), device_id(*d)?);
            let Some(session) = self
                .stores
                .load_session(&addr)
                .await
                .map_err(store_err("session lookup"))?
            else {
                return Ok(false);
            };
            let Some(key) = session
                .remote_identity_key_bytes()
                .ok()
                .flatten()
                .and_then(|b| IdentityKey::decode(&b).ok())
            else {
                return Ok(false);
            };
            if !self
                .stores
                .is_trusted_identity(&addr, &key, Direction::Sending)
                .await
                .map_err(store_err("identity lookup"))?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Usable session devices of `members`, by member (members without
    /// any are absent).
    async fn member_devices(
        &self,
        members: &[Aci],
        now: SystemTime,
    ) -> Result<HashMap<Aci, Vec<u32>>, CoreError> {
        let names: HashSet<String> = members.iter().map(|m| m.service_id_string()).collect();
        let found = self
            .stores
            .usable_session_devices_of(&names, now)
            .await
            .map_err(store_err("session lookup"))?;
        Ok(members
            .iter()
            .filter_map(|m| {
                let ds = found.get(&m.service_id_string())?;
                Some((*m, ds.iter().map(|d| u32::from(*d)).collect()))
            })
            .collect())
    }

    /// Pre-keys of `m` (one device or all) through the unauthenticated
    /// fetch with `m`'s token, and sessions from them. Never the
    /// authenticated fetch (C1).
    async fn fetch_member_keys(
        &self,
        ctx: &Ctx<'_>,
        m: Aci,
        device: Option<u32>,
        now: SystemTime,
    ) -> Result<(), CoreError> {
        let access = ctx.member_access(m)?;
        let which = device.map_or("*".to_owned(), |d| d.to_string());
        let sid = ServiceId::from(m);
        let bundles = fetch_prekeys_unauth(ctx.unauth, &sid, &which, &access).await?;
        self.process_bundles(&m.service_id_string(), &bundles, now)
            .await
    }

    /// The distribution message (padded, `skdm_plain`) to every device of
    /// `m`, sealed with `m`'s token; the devices are then recorded as
    /// having got it. Always `online: false` (it must reach every device
    /// for the sender key to work; Desktop `sendToGroup` L449-461), and
    /// `urgent` as the send's.
    async fn send_skdm(
        &self,
        ctx: &mut Ctx<'_>,
        m: Aci,
        skdm_plain: &[u8],
        skdm_ts: u64,
        now: SystemTime,
    ) -> Result<(), CoreError> {
        let access = ctx.member_access(m)?;
        let sid = ServiceId::from(m);
        let online = self.online.replace(false);
        let sent = self
            .send_sealed_to(
                ctx.unauth, &sid, skdm_plain, &access, ctx.cert, skdm_ts, skdm_ts,
            )
            .await;
        self.online.set(online);
        sent?;
        let got = self
            .known_devices(&m.service_id_string(), None, now)
            .await?
            .into_iter()
            .map(u32::from)
            .collect();
        ctx.skdm_got.insert(m, got);
        Ok(())
    }

    /// Apply one member's 409/410 entry: archive extra devices (409) and
    /// stale ones (410), fetch keys for missing and stale devices, and send
    /// the member the distribution message when it has new devices.
    #[allow(clippy::too_many_arguments)]
    async fn fix_member(
        &self,
        ctx: &mut Ctx<'_>,
        m: Aci,
        status: u16,
        fix: &Mismatch,
        skdm_plain: &[u8],
        skdm_ts: u64,
        now: SystemTime,
    ) -> Result<(), CoreError> {
        let sid = m.service_id_string();
        let fetch: &[u32] = if status == 409 {
            for d in &fix.extra_devices {
                self.archive(&sid, *d).await?;
            }
            &fix.missing_devices
        } else {
            for d in &fix.stale_devices {
                self.archive(&sid, *d).await?;
            }
            &fix.stale_devices
        };
        for d in fetch {
            self.fetch_member_keys(ctx, m, Some(*d), now).await?;
        }
        if !fetch.is_empty() {
            self.send_skdm(ctx, m, skdm_plain, skdm_ts, now).await?;
        }
        Ok(())
    }

    /// `sealed_sender_multi_recipient_encrypt` of `usmc` for every device
    /// in `eligible` (sessions from the store; no excluded recipients).
    async fn multi_encrypt(
        &self,
        eligible: &[(Aci, Vec<u32>)],
        usmc: &UnidentifiedSenderMessageContent,
    ) -> Result<Vec<u8>, CoreError> {
        let mut addrs = vec![];
        let mut sessions = vec![];
        for (m, ds) in eligible {
            let name = m.service_id_string();
            for d in ds {
                let addr = ProtocolAddress::new(name.clone(), device_id(*d)?);
                let s = self
                    .stores
                    .load_session(&addr)
                    .await
                    .map_err(store_err("session lookup"))?
                    .ok_or_else(|| perr("session missing"))?;
                addrs.push(addr);
                sessions.push(s);
            }
        }
        let addr_refs: Vec<&ProtocolAddress> = addrs.iter().collect();
        let session_refs: Vec<&SessionRecord> = sessions.iter().collect();
        sealed_sender_multi_recipient_encrypt(
            &addr_refs,
            &session_refs,
            std::iter::empty::<ServiceId>(),
            usmc,
            &self.stores,
            &mut SystemRng,
        )
        .await
        // libsignal's text names addresses: dropped.
        .map_err(|_| perr("sealed encrypt failed"))
    }

    /// `PUT /v1/messages/multi_recipient` on the unauthenticated socket
    /// with the full token over exactly `members` (and no other auth).
    async fn put_multi(
        &self,
        ctx: &Ctx<'_>,
        members: &[Aci],
        body: Vec<u8>,
        ts: u64,
    ) -> Result<crate::chat::Response, CoreError> {
        let token = full_token(ctx.master_key, ctx.endorsements, members, ctx.now_secs)?;
        let access = UnauthAccess::GroupSendToken(token.into_zeroizing());
        let (name, value) = access.header();
        // Wiped here; the copy handed to the chat layer is not (see
        // `sealed::unauth`).
        let header = Zeroizing::new(format!("{name}:{}", value.as_str()));
        // The send's own flags ([`Sender::online_only`] for typing).
        let (online, urgent) = (self.online.get(), !self.not_urgent.get());
        ctx.unauth
            .request(
                "PUT",
                &format!("/v1/messages/multi_recipient?ts={ts}&online={online}&urgent={urgent}"),
                vec![
                    format!("content-type:{MRM_CONTENT_TYPE}"),
                    (*header).clone(),
                ],
                Some(body),
            )
            .await
    }
}

// Tests: `send/tests/group_tests.rs` (they share the send tests' fake
// server and remote accounts).
