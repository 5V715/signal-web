// SPDX-License-Identifier: AGPL-3.0-only

//! Call notices (signal-facts §12): what a `CallMessage` says, read as
//! RingRTC 2.78.1 reads it, and Desktop's call-history status and
//! timestamp transitions. Pure: no store, no clock, no network.
//!
//! [`classify`] turns one `CallMessage` into [`CallSignal`]s as Desktop's
//! `protoToCallingMessage` (`calling.preload.ts` L439-489) filters it and
//! RingRTC reads it, in RingRTC's order (offer, answer, ICE, hangup, busy,
//! opaque; `Service.ts` L1814-1955): a malformed field is skipped and the
//! rest is still read. Group rings come from the opaque
//! payload, decoded through the vendored subset of RingRTC's
//! `signaling.proto` (`core/proto/RingRtcSignaling.proto`). Every id is
//! redacted from `Debug`.
//!
//! [`transition`] and [`transition_ts`] are Desktop's
//! `transitionDirectCallStatus`, `transitionGroupCallStatus` and
//! `transitionTimestamp` (`ts/util/callDisposition.preload.ts`
//! L744-982), with Desktop's throws as `None`. Deletes are handled apart
//! (plan R4), so no `Deleted` status exists here.

// The receiver and the client use this module from call notices Task 3 on.
#![cfg_attr(not(test), expect(dead_code))]

use std::fmt;

use prost::Message as _;
use sha2::{Digest, Sha256};

use crate::provision::proto as sp;

/// RingRTC's `signaling` protos (only `CallMessage.RingIntention` and
/// `CallMessage.RingResponse`).
#[allow(dead_code, clippy::all, clippy::pedantic, unreachable_pub)]
pub(crate) mod rtc {
    include!(concat!(env!("OUT_DIR"), "/signaling.rs"));
}

/// An offer (or group ring) older than this is expired (RingRTC
/// `MAX_MESSAGE_AGE`, `call_manager.rs` L68; compared in whole seconds,
/// see [`expired`]).
pub(crate) const MAX_MESSAGE_AGE_MS: u64 = 60_000;

/// A 1:1 ring ends as Missed after this (RingRTC `TIME_OUT_PERIOD`,
/// `call_manager.rs` L69).
pub(crate) const RING_TIMEOUT_MS: u64 = 60_000;

/// A group ring ends as Missed after this (RingRTC
/// `INCOMING_GROUP_CALL_RING_TIME`, default `TIME_OUT_PERIOD`,
/// `call_manager.rs` L71-80).
pub(crate) const GROUP_RING_TIMEOUT_MS: u64 = 60_000;

/// Largest opaque payload decoded (signal-web bound; a ring intention or
/// response is under 60 bytes).
pub(crate) const MAX_OPAQUE_BYTES: usize = 4096;

/// Longest era id turned into a call id (signal-web bound; Desktop's era
/// ids are 16 hex digits).
pub(crate) const MAX_ERA_ID_BYTES: usize = 128;

/// Group ids are 32 bytes (v2 groups).
const GROUP_ID_LEN: usize = 32;

/// How long a message waited on the server, in ms: Desktop's
/// `#calculateMessageAge` (`MessageReceiver.preload.ts` L779-789), kept in
/// ms. `delivered_ms` is the delivery's `X-Signal-Timestamp`, `server_ts`
/// the envelope's server timestamp; 0 when either is missing or zero, or
/// when the delivery is not later.
pub(crate) fn message_age_ms(delivered_ms: Option<u64>, server_ts: Option<u64>) -> u64 {
    match (delivered_ms, server_ts) {
        (Some(d), Some(s)) if d > 0 && s > 0 && d > s => d - s,
        _ => 0,
    }
}

/// Whether a message of this age is too old to ring: Desktop floors the age
/// to whole seconds and RingRTC compares `age > 60 s`, so 60.9 s is not
/// expired.
pub(crate) fn expired(age_ms: u64) -> bool {
    age_ms / 1000 > MAX_MESSAGE_AGE_MS / 1000
}

/// `CallMessage.Hangup.Type` (proto values 0..=4). An absent or unknown
/// value is `Normal` (RingRTC `type || HangupType.Normal`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HangupKind {
    Normal,
    Accepted,
    Declined,
    Busy,
    NeedPermission,
}

impl HangupKind {
    fn from_proto(v: Option<i32>) -> Self {
        match v {
            Some(1) => Self::Accepted,
            Some(2) => Self::Declined,
            Some(3) => Self::Busy,
            Some(4) => Self::NeedPermission,
            _ => Self::Normal,
        }
    }
}

/// A group ring response from one of our own devices (`RINGING` is
/// dropped, as RingRTC does: `call_manager.rs` L2062-2064).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RingResponseKind {
    Accepted,
    Declined,
    Busy,
}

/// One thing a `CallMessage` says. `Debug` prints the variant and its
/// kind only: no call id, ring id, group id or device id.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum CallSignal {
    /// A 1:1 call offer.
    Offer { call_id: u64, video: bool },
    /// A 1:1 hangup; `device_id` 0 is "none" (RingRTC `deviceId || null`).
    Hangup {
        call_id: u64,
        kind: HangupKind,
        device_id: u32,
    },
    /// A group ring intention: a ring (`cancelled` false) or the ringer's
    /// cancel.
    GroupRing {
        group_id: [u8; 32],
        ring_id: i64,
        cancelled: bool,
    },
    /// A group ring response (counts only from our own ACI; checked by the
    /// receiver).
    GroupResponse {
        group_id: [u8; 32],
        ring_id: i64,
        kind: RingResponseKind,
    },
}

impl fmt::Debug for CallSignal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offer { video, .. } => f
                .debug_struct("Offer")
                .field("video", video)
                .finish_non_exhaustive(),
            Self::Hangup { kind, .. } => f
                .debug_struct("Hangup")
                .field("kind", kind)
                .finish_non_exhaustive(),
            Self::GroupRing { cancelled, .. } => f
                .debug_struct("GroupRing")
                .field("cancelled", cancelled)
                .finish_non_exhaustive(),
            Self::GroupResponse { kind, .. } => f
                .debug_struct("GroupResponse")
                .field("kind", kind)
                .finish_non_exhaustive(),
        }
    }
}

/// What `cm` says, for the device `our_device`, as Desktop's
/// `protoToCallingMessage` (`calling.preload.ts` L439-489) filters it and
/// RingRTC then reads it, in RingRTC's order (`Service.ts`
/// `handleCallingMessage` L1814-1955):
/// - nothing when `destinationDeviceId` is set (non-zero) and not ours;
/// - an offer with a non-zero `id` and a non-empty `opaque` (otherwise
///   Desktop leaves it out and the rest is still read);
/// - answers, ICE and busy produce nothing (Desktop keeps only answers
///   with an id and an opaque, and ICE candidates with both, so RingRTC's
///   early returns for them never fire);
/// - a hangup with a non-zero `id`;
/// - `opaque.data` (absent: stop) of at most [`MAX_OPAQUE_BYTES`], decoded
///   as RingRTC does (`call_manager.rs` L1977-2088): a ring intention if
///   present, else a ring response, each needing a 32-byte group id, a
///   known type and a ring id.
pub(crate) fn classify(cm: &sp::CallMessage, our_device: u32) -> Vec<CallSignal> {
    let mut out = Vec::new();
    if let Some(dest) = cm.destination_device_id
        && dest != 0
        && dest != our_device
    {
        return out;
    }
    if let Some(offer) = &cm.offer
        && let Some(call_id) = nonzero(offer.id)
        && offer.opaque.as_ref().is_some_and(|o| !o.is_empty())
    {
        out.push(CallSignal::Offer {
            call_id,
            video: offer.r#type == Some(sp::call_message::offer::Type::OfferVideoCall as i32),
        });
    }
    // Answers, ICE candidates and busy carry nothing shown here; Desktop
    // drops the malformed ones before RingRTC sees them, so none of
    // RingRTC's early returns for them can fire.
    if let Some(hangup) = &cm.hangup
        && let Some(call_id) = nonzero(hangup.id)
    {
        out.push(CallSignal::Hangup {
            call_id,
            kind: HangupKind::from_proto(hangup.r#type),
            device_id: hangup.device_id.unwrap_or(0),
        });
    }
    if let Some(opaque) = &cm.opaque {
        let Some(data) = &opaque.data else {
            return out;
        };
        if let Some(signal) = classify_opaque(data) {
            out.push(signal);
        }
    }
    out
}

fn nonzero(id: Option<u64>) -> Option<u64> {
    id.filter(|&i| i != 0)
}

fn group_id(id: Option<&Vec<u8>>) -> Option<[u8; 32]> {
    id.and_then(|g| <[u8; GROUP_ID_LEN]>::try_from(g.as_slice()).ok())
}

/// The group ring an opaque payload carries, if any.
fn classify_opaque(data: &[u8]) -> Option<CallSignal> {
    use rtc::call_message::{ring_intention, ring_response};
    if data.len() > MAX_OPAQUE_BYTES {
        return None;
    }
    let msg = rtc::CallMessage::decode(data).ok()?;
    if let Some(ri) = &msg.ring_intention {
        let group_id = group_id(ri.group_id.as_ref())?;
        let ty = ring_intention::Type::try_from(ri.r#type?).ok()?;
        let ring_id = ri.ring_id?;
        return Some(CallSignal::GroupRing {
            group_id,
            ring_id,
            cancelled: ty == ring_intention::Type::Cancelled,
        });
    }
    let rr = msg.ring_response.as_ref()?;
    let group_id = group_id(rr.group_id.as_ref())?;
    let kind = match ring_response::Type::try_from(rr.r#type?).ok()? {
        ring_response::Type::Ringing => return None,
        ring_response::Type::Accepted => RingResponseKind::Accepted,
        ring_response::Type::Declined => RingResponseKind::Declined,
        ring_response::Type::Busy => RingResponseKind::Busy,
    };
    Some(CallSignal::GroupResponse {
        group_id,
        ring_id: rr.ring_id?,
        kind,
    })
}

/// The call id of a group call from its era id: RingRTC's
/// `RingId::from_era_id` (`group_call.rs` L97-116) as `u64`
/// (`electron.rs` `callIdFromEra` L3347-3351). 16 hex digits give that
/// number (0 becomes −1, i.e. `u64::MAX`); anything else the first 8
/// bytes of its SHA-256, little-endian. `None` over [`MAX_ERA_ID_BYTES`].
pub(crate) fn call_id_from_era(era: &str) -> Option<u64> {
    if era.len() > MAX_ERA_ID_BYTES {
        return None;
    }
    if era.len() == 16
        && let Ok(i) = u64::from_str_radix(era, 16)
    {
        return Some(if i == 0 { u64::MAX } else { i });
    }
    let digest = Sha256::digest(era.as_bytes());
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest[..8]);
    Some(u64::from_le_bytes(first))
}

/// The call id of a group ring (RingRTC `callIdFromRingId`, `Service.ts`
/// L18-20: `BigInt.asUintN(64, ringId)`).
pub(crate) fn call_id_from_ring(ring_id: i64) -> u64 {
    ring_id as u64
}

/// Desktop's `DirectCallStatus` and `GroupCallStatus` (`ts/types/
/// CallDisposition.std.ts` L65-106), without `Deleted` (R4),
/// `MissedNotificationProfile` (never made locally) and `Unknown` (backup
/// only). `Pending` is direct only; `Ringing`, `GenericGroupCall`,
/// `OutgoingRing` and `Joined` are group only.
///
/// Stored in `MessageRecord::V10` by declaration order (postcard variant
/// index): new statuses go at the end, never between.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CallStatus {
    Pending,
    Accepted,
    Missed,
    Declined,
    Ringing,
    GenericGroupCall,
    OutgoingRing,
    Joined,
}

/// Desktop's `LocalCallEvent` and `RemoteCallEvent`, without the deletes
/// (R4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CallEv {
    LocalAccepted,
    LocalMissed,
    LocalDeclined,
    LocalHangup,
    LocalRemoteHangup,
    LocalStarted,
    LocalRinging,
    RemoteAccepted,
    RemoteNotAccepted,
    RemoteObserved,
}

/// The status after `ev`: Desktop's `transitionDirectCallStatus` (CD
/// L825-895) or, for a `group` call, `transitionGroupCallStatus` (CD
/// L897-982). `None` where Desktop throws (`RemoteObserved` for a direct
/// call; `RemoteNotAccepted` and `RemoteObserved` for a group call not yet
/// accepted; an accept on a status no group call has): the event is
/// ignored.
pub(crate) fn transition(
    prev: Option<CallStatus>,
    ev: CallEv,
    group: bool,
    incoming: bool,
) -> Option<CallStatus> {
    if group {
        transition_group(prev, ev, incoming)
    } else {
        transition_direct(prev, ev, incoming)
    }
}

fn transition_direct(prev: Option<CallStatus>, ev: CallEv, incoming: bool) -> Option<CallStatus> {
    use CallEv::*;
    use CallStatus::*;
    Some(match ev {
        RemoteAccepted | LocalAccepted => Accepted,
        _ if prev == Some(Accepted) => Accepted,
        RemoteNotAccepted if prev == Some(Declined) => Declined,
        RemoteNotAccepted => Missed,
        RemoteObserved => return None,
        LocalMissed => Missed,
        LocalDeclined => Declined,
        LocalHangup if incoming => Declined,
        LocalHangup => Missed,
        LocalRemoteHangup if incoming => Missed,
        LocalRemoteHangup => Declined,
        LocalStarted | LocalRinging => Pending,
    })
}

fn transition_group(prev: Option<CallStatus>, ev: CallEv, incoming: bool) -> Option<CallStatus> {
    use CallEv::*;
    use CallStatus::*;
    if prev == Some(Accepted) {
        return Some(Accepted);
    }
    Some(match ev {
        RemoteNotAccepted | RemoteObserved => return None,
        RemoteAccepted | LocalAccepted => match prev {
            None | Some(GenericGroupCall) => Joined,
            Some(Ringing | Missed | Declined) => Accepted,
            Some(s @ (Joined | OutgoingRing)) => s,
            // Desktop's `missingCaseError`: no group call has this status.
            Some(Pending | Accepted) => return None,
        },
        LocalStarted => GenericGroupCall,
        LocalRinging if incoming => Ringing,
        LocalRinging => OutgoingRing,
        LocalMissed => Missed,
        LocalDeclined => Declined,
        LocalHangup if incoming => Declined,
        LocalHangup => Missed,
        LocalRemoteHangup if incoming => Missed,
        LocalRemoteHangup => Declined,
    })
}

/// The call-history timestamp after `ev` with timestamp `ts`: Desktop's
/// `transitionTimestamp` (CD L744-823). With no history, `ts`. An
/// accepted, joined or outgoing-ring call moves only for a remote accept,
/// a declined one only for a remote not-accepted, and then to the later
/// of the two; pending, generic, ringing and missed calls always take the
/// later one.
pub(crate) fn transition_ts(prev: Option<(CallStatus, u64)>, ev: CallEv, ts: u64) -> u64 {
    use CallStatus::*;
    let Some((status, prev_ts)) = prev else {
        return ts;
    };
    let latest = ts.max(prev_ts);
    match status {
        Accepted | Joined | OutgoingRing if ev == CallEv::RemoteAccepted => latest,
        Declined if ev == CallEv::RemoteNotAccepted => latest,
        Accepted | Joined | OutgoingRing | Declined => prev_ts,
        Pending | GenericGroupCall | Ringing | Missed => latest,
    }
}

#[cfg(test)]
mod tests;
