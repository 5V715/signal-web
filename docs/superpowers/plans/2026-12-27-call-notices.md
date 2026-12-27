# Call notices Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Calls to the account leave a trace as in Signal Desktop, without any audio or video:
- an incoming call bar with Decline and "Answer on your phone";
- an anonymous "Incoming call" notification;
- a call marker in the chat list;
- call-history lines in the conversation, also for calls the phone placed or answered;
- Desktop's decline from a linked device. Group rings get the same bar and a group-call line.

**Architecture:**
- **Core:**
  - Decrypts `CallMessage` content like other content and classifies it in a pure module `core/src/calls.rs`. The outer `Offer`/`Hangup` fields are read there, and the group rings inside `opaque`, through a vendored subset of RingRTC's `signaling.proto`.
  - Rings live in memory only, end after RingRTC's timeouts, and are reported by two new events.
  - Call-history lines are timeline items: `Message` with a `CallLine` (new `MessageRecord::V10`), indexed by call id in a new `callidx` namespace. Desktop's status transitions are ported verbatim.
  - `SyncMessage.CallEvent` and `CallLogEvent` update them.
  - Decline sends what RingRTC sends (a `Hangup`, or a group `RingResponse` to our own devices) plus Desktop's `CallEvent` sync.
- **UI:**
  - The worker keeps the list of rings. The shell forwards it, shows the fixed notification, and lets only a ringing chat's Decline through.
  - The renderer draws the bar, the row marker and the lines from fixed strings. No call id ever reaches the UI.

**Tech Stack:** Rust core (prost, libsignal, zkgroup), TypeScript (worker, shell, renderer), CSS, Node tests (linkedom).

**Spec:** `docs/superpowers/specs/2026-12-27-calls-voice-styles-design.md` (owner-approved, binding), goal 1, the Calls constraints and the builder-check answers. **Depends on** the voice-notes plan (`2026-12-27-voice-notes.md`, `MessageRecord::V9`) being merged.

## Global Constraints

- **Security:** maximum security. No media path: no WebRTC, no RingRTC, no calling-server request, no new credential use (`webrtc 'block'` stays in both CSPs).
  - The renderer gets no new capability: only fixed-string data (ring kind, display names, call-line status) and one new action, `declineCall { convId }`, honoured only for a chat the shell knows is ringing.
  - Every new message is validated on both sides with `exactKeys`.
- **Writes to Signal servers:** only after a user's Decline (a `CallMessage` to the caller or to our own devices, and a `SyncMessage.CallEvent`). Nothing is sent automatically: no `Busy`, no `NeedPermission` (R5).
- **Persistent data** only in the encrypted vault on the phone. Lines and the `callidx` index are vault records; rings live in memory only. No IndexedDB, Cache API or files.
- **No signing keys or secrets** in CI, the repo, logs, arguments or env. No call id, ACI or name in errors, logs or `Debug` (redacted).
- **Desktop wins:** mirror Signal Desktop (`main` @ `2ad75a9d`, 8.42.0-alpha.1) and the RingRTC it pins (`signalapp/ringrtc` `v2.78.1`, `714bc2a4`). Signal Android for the phone layout. Facts go into `docs/protocol/signal-facts.md` §11 (new): CONFIRMED (file:line) / INFERRED / DIFFERS.
- **Desktop behaviour unchanged except where named:** the bar, the row marker, the lines, the call notification.
- **Notification:** exactly title "Signal", body "Incoming call". Never a name, number or call type, at every content level of the bell; only while notifications are on.
- **No ringtone or call sound** anywhere.
- **Untrusted input:** every field of a `CallMessage`, its opaque payload, a `CallEvent` and a `CallLogEvent` is bounded and checked. Malformed ones are dropped, never trusted for layout.
- **Record formats:** `MessageRecord::V10` and the new `CallIndexRecord::V1`, with full read compatibility (`V1`-`V9` and M1 keep decoding), documented in the `model.rs` version table.
- **Copy:** exactly Desktop's English strings with their icu keys in `texts.ts` comments (listed below). signal-web's own: "Answer on your phone" and "Incoming call" (spec).
- **Locks:** lock order keep → aci → gate → read-sync → persist; no network under a lock, except delivery under the ACI lock.
- **Tests:** node tests with `--test-concurrency=1` (8 GB machine); one Chrome at a time.
- **Commits:**
  - Test first, then commit by path (the controller pushes). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`
- **Checks (repo root), every task:**
  - `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked` (wasm32 checked by CI only: no `std::time`, threads or files in core code);
  - when `ui/` changed: `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh`;
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`.

### Researched values

| Value | Source |
|---|---|
| Offer older than **60 s** (`MAX_MESSAGE_AGE`) is expired: no ring, a Missed line | RingRTC `src/rust/src/core/call_manager.rs` L68, `validate_offer` L338; Desktop `ts/util/callDisposition.preload.ts` `endedReasonToEvent` L401-424 (`ReceivedOfferExpired` → Missed) |
| Message age = `floor((X-Signal-Timestamp of the delivery − envelope.serverTimestamp) / 1000)` s, **0** when either is missing or the delivery is not later | Desktop `ts/textsecure/MessageReceiver.preload.ts` `#calculateMessageAge` L779-789 |
| 1:1 ring timeout **60 s** (`TIME_OUT_PERIOD`) → Missed | RingRTC `call_manager.rs` L69, `start_timeout_timer` L1724; `Timeout` → Missed L401-424 |
| Group ring timeout **60 s** (`INCOMING_GROUP_CALL_RING_TIME`, default `TIME_OUT_PERIOD`) → `ExpiredRequest` → Missed | RingRTC `call_manager.rs` L71-80, L2154-2170; Desktop `ringUpdateToEvent` L457-465 |
| A `CallMessage` with `destinationDeviceId` set and not ours is dropped | RingRTC `src/node/ringrtc/Service.ts` L1814-1819 |
| An offer needs `id` and a non-empty `opaque`; type default audio | RingRTC `Service.ts` L1822-1834 |
| Hangup kinds as received by a callee: `NORMAL` → caller hung up → Missed; `ACCEPTED`(device) → Accepted; `DECLINED`(device) → Missed (`DeclinedOnAnotherDevice` → Missed); `BUSY`(device) → Missed; one naming our own device id is ignored | RingRTC `src/rust/src/core/call_fsm.rs` L640-702; Desktop `endedReasonToEvent` L401-424 |
| Linked-device **decline (1:1)**: `CallMessage.hangup { id: callId, type: HANGUP_NORMAL (0), deviceId: 0 }`, broadcast to all of the caller's devices (no `destinationDeviceId`), `urgent: false`. The caller then sends `HANGUP_DECLINED` with our device id to our other devices, which stops their ringing | RingRTC `call_manager.rs` `handle_hangup` L1560-1570; `signaling.rs` `Hangup::Normal => (Normal, None)` L357; `Service.ts` `deviceId \|\| 0` L966; `native.rs` "always broadcast" L641; `call_fsm.rs` "Caller gets Normal hangup: propagate it as Declined" L685-690; Desktop `ts/services/calling.preload.ts` `#handleOutgoingSignaling` urgent rule L3841-3844 |
| …then the local line becomes **Declined** (`Hangup` + incoming → Declined) and Desktop sends `SyncMessage.CallEvent { conversationId: peer ACI (16 bytes), callId, type AUDIO_CALL/VIDEO_CALL, direction INCOMING, event NOT_ACCEPTED, timestamp }` when we have other devices | Desktop `transitionDirectCallStatus` L825-895; `statusToProto` L317-335; `getProtoForCallHistory` L376-399; `getBytesForPeerId` L344-357; `updateRemoteCallHistory` L1410-1462 |
| **Group rings offer Decline** (`declineCall` for `CallMode.Group`) | Desktop `ts/components/IncomingCallBar.dom.tsx` L228-240, L271-273, L343-346; `ts/state/ducks/calling.preload.ts` L1435-1443 |
| Group decline: opaque `CallMessage { ring_response { group_id, ring_id, type DECLINED } }` to **our own ACI**, urgency `HANDLE_IMMEDIATELY` (so `urgent: true`); no history change and no `CallEvent` sync | RingRTC `call_manager.rs` `cancel_group_ring` L832-870; Desktop `declineGroupCall` L2588-2610 (no `LocalCallEvent.Declined` is ever emitted) |
| Group ring checks: the group is stored, accepted, not blocked, not ended; we and the ringer are members; announcements-only → the ringer is an admin; a cancelled ring id never rings again | Desktop `#handleGroupCallRingUpdate` L3680-3775 |
| Own-device ring responses (sender = our ACI only): `ACCEPTED` → Accepted, `DECLINED` → Missed, `BUSY` → Missed; `RINGING` ignored | RingRTC `call_manager.rs` L2035-2085; Desktop `ringUpdateToEvent` L457-465 |
| Group call id = `ring_id as u64`; from an era id: 16 hex digits → that `u64` (0 → `-1`), else the first 8 bytes of SHA-256(era) little-endian | RingRTC `Service.ts` `callIdFromRingId` L18-20; `group_call.rs` `RingId::from_era_id` L97-116; `electron.rs` `callIdFromEra` |
| `DataMessage.groupCallUpdate { eraId }` creates a group line (status `GenericGroupCall`, direction incoming, creator unknown) only when incoming, the group is accepted, and (announcements-only →) the sender is an admin; an existing line only moves to an earlier timestamp | Desktop `ts/messages/handleDataMessage.preload.ts` `handleGroupCallUpdateMessage` L842-905; `callDisposition.preload.ts` `getCallDetailsFromGroupCallUpdate` L596-614, `updateLocalHistoryFromGroupCallUpdateMessage` L1719-1793 |
| `CallEvent` sync: types AUDIO/VIDEO/GROUP/AD_HOC, events ACCEPTED/NOT_ACCEPTED/DELETE/OBSERVED; transitions as local events (`transitionDirectCallStatus`, `transitionGroupCallStatus`); DELETE removes the line for good | Desktop `getCallEventForProto` L207-279; L825-982 |
| `CallLogEvent`: `CLEAR` deletes every line with `timestamp <= ` the target's (target by callId+peer, else the newest call at or before `timestamp`); `MARKED_AS_READ*` only touch the calls tab; `CLEAR_IN_CONVERSATION` unsupported | Desktop `ts/util/onCallLogEventSync.preload.ts` L41-79; `ts/sql/Server.node.ts` `clearCallHistory` L4824-4904, `getCallHistoryForCallLogEventTarget` L5025-5065 |
| Lines are `readStatus: Read` (never in the unread count), and every new line raises `active_at` (moves the chat up) | Desktop `saveCallHistory` L1218-1400 (L1353, L1391-1394); `Server.node.ts` `getTotalUnreadForConversation` L4665-4692 |
| Disappearing lines are behind remote config `desktop.disappearingCalls.beta/prod` | `saveCallHistory` L1315-1330 |
| Calls notification: no name mode → title `"Signal"`, body "Incoming voice call"/"Incoming video call", `silent: true` | Desktop `notifyForCall` L4761-4816 |

Copy (`_locales/en/messages.json`):
- bar: "Incoming voice call" (`icu:incomingAudioCall` L5165), "Incoming video call" (`icu:incomingVideoCall` L5169), "Decline" (`icu:declineCall` L5113);
- group bar:
  - "{ringer} is calling you" (`icu:incomingGroupCall__ringing-you`);
  - "{ringer} is calling you and {otherMember}" (`…-1-other`);
  - "{ringer} is calling you, {first}, and {second}" (`…-2-others`);
  - "{ringer} is calling you, {first}, {second}, and 1 other" (`…-3-others`);
  - "{ringer} is calling you, {first}, {second}, and {remaining, plural, one {# other} other {# others}}" (`…-many`).
- direct lines:
  - "Incoming voice call" / "Incoming video call" (pending: `icu:incomingAudioCall`/`…Video…`; accepted: `icu:acceptedIncomingAudioCall` L5125 / `…Video…` L5129);
  - "Outgoing voice call" / "Outgoing video call" (`icu:outgoingAudioCall` L5173 / L5177; `icu:acceptedOutgoingAudioCall` L5141 / L5145);
  - "Declined voice call" / "Declined video call" (`icu:declinedIncomingAudioCall` L5117 / L5121);
  - "Missed voice call" / "Missed video call" (`icu:missedIncomingAudioCall` L5133 / L5137);
  - "Unanswered voice call" / "Unanswered video call" (`icu:missedOrDeclinedOutgoingAudioCall` L5149 / L5153).

  Mapping: Desktop `ts/util/callingNotification.std.ts` `getDirectCallNotificationText` L36-99.
- group lines:
  - "Missed video call" (`icu:CallHistory__DescriptionVideoCall--Missed` L12014);
  - "Declined video call" (`…--Declined` L12022);
  - "Incoming video call" / "Outgoing video call" (`icu:acceptedIncomingVideoCall` / `icu:acceptedOutgoingVideoCall`);
  - "{name} started a video call" (`icu:calling__call-notification__started` L5365);
  - "You started a video call" (`…started-by-you` L5361);
  - "A video call was started" (`…started-by-someone` L5357).

  Mapping: `getGroupCallNotificationText` L101-145 with R3.

### Rulings (decided here; see the report)

- **R1 "Group call started" is Desktop's copy.** Spec conflict: the spec names the line "Group call started". Desktop has no such string; it uses the `calling__call-notification__*` and `CallHistory__*` strings above. Copy must come from Desktop, so those are used.
- **R2 Unread and order, as Desktop (spec conflict).** The spec's builder-check says a missed call counts as unread and moves the chat up, and other lines do neither. Desktop stores every line as read and raises `active_at` for every new line. Desktop wins: no line changes `unread`; each new line raises `last_ts` (an update does not), and un-hides a chat cleared on the phone, as a message does.
- **R3 Group lines without peeking.** Desktop's text depends on a calling-server peek (`isGroupCallEnded`, `ts/state/selectors/message.preload.ts` L1840-1859), which the spec rules out. signal-web shows:
  - the "started" variant for `Ringing`, `GenericGroupCall`, `OutgoingRing` and `Joined`: "You started a video call" for outgoing, "{name} started a video call" with a known creator, else "A video call was started";
  - the ended variants for `Missed`, `Declined` and `Accepted`: "Missed video call", "Declined video call", "Incoming video call" / "Outgoing video call".

  DIFFERS: no "The video call has ended" (needs peek).
- **R4 Delete-for-me (spec conflict).** signal-web has no delete-for-me for anything. "Delete-for-me removes them" is implemented as Desktop's sync deletes: `CallEvent.DELETE` and `CallLogEvent.CLEAR` from the phone remove lines and leave a tombstone in `callidx`, so no later event recreates them. Lines cannot be quoted, reacted to, edited or deleted for everyone: the core refuses each with its existing fixed error, and the UI offers no action.
- **R5 Nothing is sent automatically.** Desktop's RingRTC sends `Busy` for an offer while another call rings, and `NeedPermission` for an offer from an unaccepted chat (`calling.preload.ts` L3462-3530). Desktop also cancels a group ring as `Busy` to our own devices while it is busy. signal-web cannot take calls, so it sends none of these: each would stop the phone ringing or tell the caller something false.
  - A second ring shows a second bar and marker.
  - An unaccepted chat gets a Missed line, with no bar and no notification, and is ignored entirely when it came to our PNI (Desktop L3462-3475).

  DIFFERS.
- **R6 Disappearing lines (UNCONFIRMED in Desktop's source: remote config).** Lines take the conversation's timer at creation, with `expires_at` = creation (server time) + timer: maximum security. Desktop, when its flag is on, starts the timer when the line is seen. Owner-correctable.
- **R7 Line identity:** a line's id is `"<sender>.<ts>"`, like any message. The sender is the peer (1:1 incoming), our ACI (outgoing), or the ringer, `groupCallUpdate` sender or `CallEvent` peer (groups). `ts` is the call's timestamp: the offer's envelope server time (`d.received_ms`), the ring's, or the sync's `timestamp`.
  - If that id is already taken by another message, `ts + 1` is tried, up to 16 times; then the event is dropped.
  - `callidx` maps `(conv id, call id)` to the line id, so a later event finds the line.
  - Desktop takes `Date.now()` at ringing (INFERRED, `calling.preload.ts` L3908). signal-web never stores browser-clock times.
- **R8 Rings without a ring entry are ignored** (as RingRTC ignores a hangup for an unknown call). A `Pending` line whose hangup came while signal-web was locked stays `Pending` ("Incoming voice call", Desktop's text for it) until a `CallEvent` sync says more.
- **R9 A `CallEvent` sync for a ringing call** (our phone answered or declined) ends the ring as well as updating the line. INFERRED: on Desktop, RingRTC's own hangups end it first.
- **R10 Lines are created only in stored conversations;** a `CallEvent` for an unknown peer or group is dropped. History imports keep skipping call items (unchanged).
- **R11 The notification closes when its ring ends** (answered elsewhere, declined, timed out, lock). It is never throttled by the message window: one per ring.
- **R12 Same phone:** no special case (spec).

## Review Focus

1. **An offer queued while offline arrives in a burst with its hangup** (age > 60 s): one Missed line, no bar, no marker, no notification (Task 3 `a_stale_offer_and_its_hangup_make_one_missed_line`).
2. **Duplicate or replayed messages:** the same offer twice (a retry or the unprocessed cache), the hangup twice, a hangup before its offer. One line, the final status follows Desktop's transitions, and an `Accepted` line never becomes `Missed` (Task 3 `replays_and_reordering_keep_one_line_with_desktops_status`).
3. **Decline pressed twice, or after the phone answered:** at most one hangup goes out, the line stays `Accepted`, and the second press answers "no call" (Task 5 `decline_twice_or_after_answer_sends_at_most_one_hangup`).
4. **Forged call signals:** a hangup for the ringing call id from another contact; a ring response from someone else's ACI; a group ring from a non-member, in a blocked or unaccepted group, or from a non-admin in an announcements-only group; an opaque payload of 1 MB or with garbage. Each is ignored with no line, no ring and no error event (Task 3 `forged_call_signals_are_ignored`).
5. **Lock or disconnect while ringing:** the bar and marker go, the notification closes, the line stays `Pending`, and nothing is sent (Task 6 `lock_while_ringing_clears_the_bar_and_the_notification`).

## File Structure

- Create:
  - `core/src/calls.rs` (pure: constants, classification, age, era id, Desktop's transitions, the `Rings` set) and `core/src/calls/tests.rs`;
  - `core/proto/RingRtcSignaling.proto`: only `CallMessage.RingIntention` and `CallMessage.RingResponse`, from RingRTC `protobuf/protobuf/signaling.proto` v2.78.1 L82-111, with field numbers kept and `group_call_message = 1` left out;
  - `core/src/client/tests/calls.rs`.
- Modify:
  - `core/build.rs` (`PROTOS`);
  - `core/src/lib.rs`;
  - `core/src/model.rs`: `CallLine`, `CallIndexRecord`, `MessageRecord::V10`, `MessageView.call`, `Event::{CallRinging, CallRingEnded}`, the version table;
  - `core/src/receive.rs`: `process_content`, `on_sync_message`, `on_data_payload` (`groupCallUpdate`), `Decrypted.age_ms`, `handle`;
  - `core/src/send.rs`: `send_call_message`, `send_call_event_sync`;
  - `core/src/client.rs`: the ring timer loop, `decline_call`;
  - `core/src/client/actions.rs` and the reply target check: refuse call lines;
  - `core/src/wasm/mod.rs`: `declineCall`;
  - `ui/src/core/signal_web_core.d.ts`, `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`, `ui/src/notifier.ts`;
  - `ui/src/renderer/{main.ts, render.ts, texts.ts, renderer.css}`;
  - `docs/protocol/signal-facts.md` §11.
- Test: `core/src/calls/tests.rs`, `core/src/model.rs` tests, `core/src/receive/tests.rs`, `core/src/client/tests/calls.rs`, `ui/test/{protocol,worker,shell,notifier,render}.test.mjs`.

---

### Task 1: Classifying call messages (pure)

**Files:**
- Create: `core/src/calls.rs`, `core/src/calls/tests.rs`, `core/proto/RingRtcSignaling.proto`
- Modify: `core/build.rs` (`PROTOS` L15-21), `core/src/lib.rs`, `docs/protocol/signal-facts.md` (§11.1-11.4: the Researched values with R5, R7 and R8)
- Test: `core/src/calls/tests.rs`

**Interfaces:**
- Produces in `core/src/calls.rs`:
  - `pub(crate) const MAX_MESSAGE_AGE_MS: u64 = 60_000; pub(crate) const RING_TIMEOUT_MS: u64 = 60_000; pub(crate) const GROUP_RING_TIMEOUT_MS: u64 = 60_000; pub(crate) const MAX_OPAQUE_BYTES: usize = 4096;`
  - `pub(crate) fn message_age_ms(delivered_ms: Option<u64>, server_ts: Option<u64>) -> u64`: Desktop's rule, kept in ms (`(delivered − server)` when both are `> 0` and `delivered > server`, else 0). The 60 s comparison is `age_ms > MAX_MESSAGE_AGE_MS`; Desktop floors to whole seconds first, so 60.9 s is not expired there. Compare `age_ms / 1000 > 60`.
  - `pub(crate) enum HangupKind { Normal, Accepted, Declined, Busy, NeedPermission }` (proto values 0..=4; unknown → `Normal`, as RingRTC's `|| Normal`).
  - `pub(crate) enum CallSignal`:
    - `Offer { call_id: u64, video: bool }`;
    - `Hangup { call_id: u64, kind: HangupKind, device_id: u32 }`;
    - `GroupRing { group_id: [u8; 32], ring_id: i64, cancelled: bool }`;
    - `GroupResponse { group_id: [u8; 32], ring_id: i64, kind: RingResponseKind }` with `RingResponseKind { Accepted, Declined, Busy }`.

    `Debug` redacts ids.
  - `pub(crate) fn classify(cm: &sp::CallMessage, our_device: u32) -> Vec<CallSignal>`. Nothing for `destination_device_id` set and `!= our_device`. Otherwise, in this order:
    - an offer with `id` and a non-empty `opaque`;
    - a hangup with `id`;
    - `opaque.data` of at most `MAX_OPAQUE_BYTES`, decoded as the RingRTC subset: a ring intention or a ring response with `group_id` of exactly 32 bytes, a type and a `ring_id`; `RINGING` dropped.

    Answer, ICE and busy produce nothing.
  - `pub(crate) fn call_id_from_era(era: &str) -> u64` (RingRTC's rule) and `pub(crate) fn call_id_from_ring(ring_id: i64) -> u64` (`as u64`).
  - Desktop's transitions, verbatim from `callDisposition.preload.ts` L825-982:
    - `pub(crate) enum CallStatus { Pending, Accepted, Missed, Declined, Ringing, GenericGroupCall, OutgoingRing, Joined }`;
    - `pub(crate) enum CallEv { LocalAccepted, LocalMissed, LocalDeclined, LocalHangup, LocalRemoteHangup, LocalStarted, LocalRinging, RemoteAccepted, RemoteNotAccepted, RemoteObserved }` (deletes are handled apart, R4);
    - `pub(crate) fn transition(prev: Option<CallStatus>, ev: CallEv, group: bool, incoming: bool) -> Option<CallStatus>`, where `None` stands for Desktop's throws (`Observed` for direct; `NotAccepted`/`Observed` for groups): the event is ignored.

- [ ] **Step 1: Write the failing tests** (`core/src/calls/tests.rs`)

```rust
#[test] fn age_follows_desktop() // (Some(100_000), Some(39_000)) → 61_000; (Some(1), Some(2)) → 0; (None, Some(5)) → 0; 60_999 ms is not expired, 61_000 is
#[test] fn classify_reads_offers_hangups_and_group_rings()
// offer{id 7, type VIDEO, opaque [1]} → Offer{7, video}; offer without opaque → nothing; hangup{id 7} → Hangup Normal device 0;
// hangup type 1 device 3 → Accepted 3; destination 2 with our 1 → nothing; opaque ring_intention RING (32-byte group, ring 9)
// → GroupRing{cancelled false}; CANCELLED → cancelled true; ring_response DECLINED → GroupResponse Declined; RINGING → nothing;
// group_id of 31 bytes, opaque of 4097 bytes, garbage bytes → nothing
#[test] fn era_and_ring_ids_match_ringrtc()
// "0000000000000001" → 1; "0000000000000000" → u64::MAX (−1); "ffffffffffffffff" → u64::MAX; "not-hex" → first 8 bytes of
// SHA-256 LE; call_id_from_ring(-1) == u64::MAX
#[test] fn transitions_are_desktops()
// table test over every (prev, ev, group, incoming) the Desktop functions name, e.g. direct: (None, LocalRinging) → Pending;
// (Pending, LocalHangup, incoming) → Declined; (Accepted, RemoteNotAccepted) → Accepted; (Declined, RemoteNotAccepted) → Declined;
// (Pending, RemoteNotAccepted) → Missed; (Pending, LocalRemoteHangup, incoming) → Missed; direct Observed → None;
// group: (None, LocalStarted) → GenericGroupCall; (None, RemoteAccepted) → Joined; (Ringing, RemoteAccepted) → Accepted;
// (Accepted, any) → Accepted; (None, LocalRinging, outgoing) → OutgoingRing; group RemoteNotAccepted → None
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core calls::`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: classify call messages and port Desktop's call status transitions`, with the trailers.

---

### Task 2: Call lines in the record and the view

**Files:**
- Modify: `core/src/model.rs` (`Message` L759: `call`; `MessageRecord::V10`; `encode_message`/`decode`; `CallIndexRecord`; `MessageView` L877: `call`; the version table L30), `core/src/client/actions.rs` and the reply check in `core/src/client.rs` (`reply_target`): refuse call lines; the expiry sweep keeps working for them
- Test: `core/src/model.rs` tests, `core/src/client/tests/actions.rs`, `core/src/client/tests/compose.rs`

**Interfaces:**
- Consumes: Task 1's `CallStatus`.
- Produces in `core/src/model.rs`:
  - `pub struct CallLine { pub call_id: u64, pub group: bool, pub video: bool, pub incoming: bool, pub status: CallStatus, pub creator: Option<String> }`. `creator` is the group creator's ACI string (≤ 64 bytes), only on incoming group lines. `Debug` redacts `call_id` and `creator`.
  - `Message` gains `#[serde(skip)] pub call: Option<CallLine>`.
  - `MessageRecord::V10(Message)`, `const V10: u8 = 10`: the `V9` payload unchanged, then `Option<CallLineV10>`.
    - Invariants, an error on write and read: a call line has an empty body and no attachments, revisions, quote, ranges, reactions, `edited_at` or `index_ts`; `outgoing == false`; `status` is consistent with `group` (direct: `Pending`/`Accepted`/`Missed`/`Declined`; group: any but `Pending`); `creator` only when `group && incoming`.
    - `V9` and older decode with `call: None`. `encode_message` writes `V10`.
  - `pub(crate) const NS_CALLIDX: &str = "callidx"`, key `"<conv id>/<call id decimal>"`, value `CallIndexRecord::V1 { line_id: Option<String>, ts: u64, deleted: bool }`. `deleted` is a tombstone (R4). Strict versioned record, no M1, unknown versions are errors.
  - `MessageView` gains `#[serde(skip_serializing_if = "Option::is_none")] pub call: Option<CallView>`, where `CallView { group: bool, video: bool, incoming: bool, status: "pending" | "accepted" | "missed" | "declined" | "ringing" | "started" | "joined", creator_name: Option<String> }` (camelCase). `GenericGroupCall` and `OutgoingRing` serialize as `"started"`. `creator_name` is filled by `with_member_names` (`names::member_name`, never an id). The view of a call line has no `canReact`/`canEdit`/`canDelete`.
- Refusals: a reply quoting a call line → `ERR_BAD_REPLY`; a reaction, an edit or a delete for everyone → `"bad target"` (`ACTION_ERRORS`).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn v10_roundtrips_call_lines_and_v9_reads_without_them()
// a direct missed video line and a group started line roundtrip; V9 fixture decodes call None; a call line with a body,
// an attachment, outgoing true, Pending on a group, or a creator on a direct line → error on write and read
#[test] fn call_index_record_is_strict()   // V1 roundtrip; unknown tag, trailing byte, M1 bytes → error
#[test] fn call_line_view_carries_only_fixed_fields() // JSON keys exactly group, video, incoming, status (+ creatorName); no callId anywhere
// actions.rs / compose.rs
#[test] fn call_lines_take_no_reply_reaction_edit_or_delete()
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core v10_roundtrips call_index_record call_line_view call_lines_take_no`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: call-history lines as timeline records (MessageRecord V10, callidx)`, with the trailers.

---

### Task 3: Receiving calls: rings and lines

**Files:**
- Modify: `core/src/receive.rs` (`Decrypted` L1341: `age_ms`; `handle` L2399: computes it from `server_timestamp_ms` and `env.server_timestamp`; `process_content` L2687: `C::CallMessage`; `on_data_payload` L2891: `group_call_update`), `core/src/calls.rs` (`Rings`), `core/src/model.rs` (`Event::CallRinging`, `Event::CallRingEnded`, `RingView`), `core/src/client.rs` (the ring timer loop beside `sweeper` L5986)
- Test: `core/src/receive/tests.rs`, `core/src/client/tests/calls.rs`

**Interfaces:**
- Consumes: Tasks 1-2.
- Produces in `core/src/calls.rs`:
  - `pub(crate) struct Ring { conv_id: String, call_id: u64, line_id: String, kind: RingKind, peer: Option<(Aci, u32)>, group: Option<([u8; 32], i64)>, deadline_ms: u64 }` (local clock); `pub(crate) enum RingKind { Audio, Video, Group }`;
  - `pub(crate) struct Rings`: at most `MAX_RINGS = 16`, the oldest dropped first. Methods:
    - `start(r) -> bool`: false when that call is already ringing;
    - `end(conv_id, call_id) -> Option<Ring>`;
    - `due(now_ms) -> Vec<Ring>`;
    - `clear()`;
    - `cancelled(ring_id) -> bool`, `note_cancelled(ring_id)`: the last 64, in memory.
- Produces in `core/src/model.rs`:
  - `Event::CallRinging { conv_id: String, ring: RingView }`, where `RingView { kind: "audio" | "video" | "group", ringer_name: Option<String>, others: Vec<String>, others_count: u32 }`. For groups: the ringer's name, the first two other members' names in member order (not the ringer, not us; `names::member_name`) and how many others there are in all.
  - `Event::CallRingEnded { conv_id: String }`.
- Receive rules (`Receiver::on_call_message(&self, d, cm) -> Result<Vec<Event>, CoreError>`), after the blocked check (Desktop drops blocked senders):
  - **Offer** from a contact. The line is direct, incoming, video from the offer type, at `ts = d.received_ms`.
    - Unaccepted chat: a Missed line, but nothing at all for our PNI (R5).
    - `age > 60 s`: a Missed line.
    - Else: a `Pending` line and a ring with deadline now + `RING_TIMEOUT_MS`, emitting `CallRinging`.
    - An offer whose call is already ringing or already has a line does nothing.
  - **Hangup** only for a ring of the same peer ACI and call id. The ring ends with `CallRingEnded`, and the line follows `transition`:
    - `Normal` → `LocalRemoteHangup`;
    - `Accepted` → `LocalAccepted`;
    - `Declined` → `LocalMissed`; when `device_id == our device` it is ignored without ending the ring;
    - `Busy` → `LocalMissed`;
    - `NeedPermission` → ignored.

    Otherwise ignored (R8).
  - **GroupRing** from a contact: the group is found through `NS_GROUPIDX` (hex of `group_id`). Desktop's checks apply (Researched values); a cancelled ring id is skipped.
    - Not cancelled, `age <= 60 s`: a `Ringing` line (group, incoming, creator = ringer) and a ring with `GROUP_RING_TIMEOUT_MS`.
    - Expired: a `Missed` line.
    - `cancelled: true` from the ringer: ends the ring, the line → `Missed`, `note_cancelled`.
  - **GroupResponse** only from our own ACI (another device): ends the ring. `Accepted` → `LocalAccepted`; `Declined` and `Busy` → `LocalMissed`.
  - **groupCallUpdate** in an incoming group `DataMessage` that passes the existing group receive checks. Its line comes from `call_id_from_era`:
    - with no line yet: created only when the group is accepted and (announcements-only →) the sender is an admin, as `GenericGroupCall`, incoming, creator `None`;
    - with a line: only an earlier `ts` replaces its timestamp.

    Nothing else of that message is stored.
  - Every new line raises the conversation's `last_ts` and leaves `unread` alone (R2). It gets the conversation's timer and `expires_at` (R6). A line update emits `MessageUpdated`, a new line `MessageAdded`, plus `ConversationUpdated`. Lines go through `put_message` and `callidx` in the envelope's commit.
- Produces in `core/src/client.rs`: `async fn ring_timer(&self, s: &Session<B>, ended: &Signal)`. While connected, it sleeps until the earliest ring deadline, or `RING_IDLE_MS = 5_000` with none, woken early when a ring starts. Then, under the persist lock, each due ring's line → `LocalMissed`, emitting `CallRingEnded`. `lock` and connection end call `rings.clear()` and emit `CallRingEnded` for each ring, leaving the lines as they are.

- [ ] **Step 1: Write the failing tests** (`receive/tests.rs` with the existing peer helpers; `client/tests/calls.rs` with the fake clock)

```rust
#[test] fn an_offer_rings_and_records_a_pending_line()   // CallRinging{kind video}; line Pending incoming video; conv last_ts raised, unread 0
#[test] fn a_stale_offer_and_its_hangup_make_one_missed_line()      // Review Focus 1 (age 61 s via header vs serverTimestamp)
#[test] fn hangups_end_the_ring_as_ringrtc_reports_them()
// Normal → Missed; Accepted(2) → Accepted; Declined(2) → Missed; Declined(our device) → still ringing; Busy(3) → Missed
#[test] fn replays_and_reordering_keep_one_line_with_desktops_status()   // Review Focus 2
#[test] fn forged_call_signals_are_ignored()                              // Review Focus 4
#[test] fn an_unaccepted_chat_gets_a_missed_line_and_no_ring_and_its_pni_offer_nothing()
#[test] fn group_rings_ring_once_and_end_by_cancel_response_or_timeout()
// ring → Ringing + RingView{ringer, others ≤ 2, count}; ringer cancel → Missed; own ACI response Accepted → Accepted;
// a ring id cancelled before → no ring; timeout after 60 s (fake clock) → Missed + CallRingEnded
#[test] fn group_call_update_creates_a_started_line_once()
// accepted group → line started, creator None; second update with a later ts → unchanged; earlier ts → moved; unaccepted → none
#[test] fn a_direct_ring_times_out_after_sixty_seconds()
#[test] fn lock_drops_rings_and_keeps_lines_pending()
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core an_offer_rings a_stale_offer hangups_end replays_and forged_call an_unaccepted group_rings group_call_update a_direct_ring lock_drops_rings`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: incoming call notices, rings and call-history lines`, with the trailers.

---

### Task 4: Calls from the phone: `CallEvent` and `CallLogEvent`

**Files:**
- Modify: `core/src/receive.rs` (`on_sync_message` L3025: `Content::CallEvent`, `Content::CallLogEvent`), `core/src/calls.rs` (`conv_of_call_peer`), `docs/protocol/signal-facts.md` (§11.5)
- Test: `core/src/receive/tests.rs`

**Interfaces:**
- Consumes: Tasks 1-3.
- Produces: `Receiver::on_call_event(&self, ev: &sp::sync_message::CallEvent, received_ms: u64)`. Accepted only from our own other devices (the existing sync rule).
  - Conversation:
    - `AUDIO_CALL`/`VIDEO_CALL`: `conversation_id` is 16 bytes, an ACI, a stored direct conversation;
    - `GROUP_CALL`: 32 bytes found in `NS_GROUPIDX`;
    - `AD_HOC_CALL`, `UNKNOWN_TYPE`, a missing `call_id` or an unknown conversation: dropped (R10).
  - Events: `ACCEPTED` → `RemoteAccepted`; `NOT_ACCEPTED` → `RemoteNotAccepted`; `OBSERVED` → `RemoteObserved`; `DELETE` removes the line (`MessageRemoved`) and writes the tombstone.
  - A tombstoned call id is never recreated.
  - A missing line is created with the event's `timestamp` (R7), `incoming` from `direction`, and the creator our ACI for an outgoing group call.
  - A ringing call ends (R9).
- Produces: `Receiver::on_call_log_event(&self, ev: &sp::sync_message::CallLogEvent)`.
  - `CLEAR` finds the target: with `call_id` and `conversation_id`, that call's `callidx` entry; else the entry with the newest `ts <= timestamp`.
  - It then deletes every non-tombstoned line in every conversation whose `callidx.ts <= ` the target's `ts` (a `list_with` over `NS_CALLIDX`). Each gets a tombstone and a `MessageRemoved`.
  - Other types are no-ops (Desktop's calls-tab and unsupported cases).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn call_events_from_the_phone_create_and_update_lines()
// outgoing VIDEO ACCEPTED, no line → "accepted" outgoing line at the event's timestamp; incoming AUDIO NOT_ACCEPTED on a
// Pending line → Missed; on a Declined line → Declined; GROUP ACCEPTED on Ringing → Accepted; GROUP NOT_ACCEPTED → ignored
#[test] fn a_call_event_for_a_ringing_call_ends_the_ring()
#[test] fn delete_removes_a_line_for_good()        // DELETE → MessageRemoved; a later ACCEPTED for that call → nothing
#[test] fn clear_removes_every_line_up_to_the_target()
// lines at ts 10, 20, 30 in two chats; CLEAR with timestamp 25 (no call id) → 10 and 20 removed, 30 kept; tombstones written;
// MARKED_AS_READ and CLEAR_IN_CONVERSATION change nothing
#[test] fn call_events_from_others_or_for_unknown_peers_are_dropped()
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core call_events_from a_call_event_for delete_removes clear_removes`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: call history from the phone's CallEvent and CallLogEvent syncs`, with the trailers.

---

### Task 5: Decline, as a linked Desktop declines

**Files:**
- Modify: `core/src/send.rs` (new `send_call_message`, `send_call_event_sync`, beside `request_sync` L874), `core/src/client.rs` (new `decline_call`), `core/src/wasm/mod.rs` (new `declineCall`), `docs/protocol/signal-facts.md` (§11.6)
- Test: `core/src/client/tests/calls.rs`

**Interfaces:**
- Consumes: Tasks 1-3 (`Rings::end`, the line transition).
- Produces in `core/src/send.rs`:
  - `pub(crate) async fn send_call_message(&self, dest: &ServiceId, cm: sp::CallMessage, urgent: bool, now_ms: u64) -> Result<(), CoreError>`. It delivers `Content { call_message }` through `deliver` (sealed when possible, else identified), or `send_to(own, …, true)` when `dest` is our ACI. Under `not_urgent()` unless `urgent`. Timestamp `now_ms.max(last_ts + 1)`. Nothing is stored and there is no sync transcript.
  - `pub(crate) async fn send_call_event_sync(&self, ev: sp::sync_message::CallEvent, now_ms: u64) -> Result<(), CoreError>`: a padded `SyncMessage { call_event }` to our own ACI, like `request_sync`. Having no other device is fine.
- Produces in `core/src/client.rs`: `pub async fn decline_call(&self, conv_id: &str) -> Result<(), CoreError>`. It takes the ring for `conv_id` (`Rings::end`) and emits `CallRingEnded`; with none it is `perr("no call")`.
  - **Direct:**
    - send `CallMessage { hangup: { id: call_id, type: HANGUP_NORMAL, device_id: 0 } }` to the peer, `urgent: false`;
    - then the line → `LocalHangup` (→ `Declined`), persisted;
    - then `send_call_event_sync(CallEvent { conversation_id: peer ACI bytes, call_id, timestamp: line ts, type: AUDIO_CALL | VIDEO_CALL, direction: INCOMING, event: NOT_ACCEPTED })`.
  - **Group:** send `CallMessage { opaque: { data: RingRTC CallMessage { ring_response: { group_id, ring_id, type: DECLINED } }, urgency: HANDLE_IMMEDIATELY } }` to our own ACI, `urgent: true`. The line is not changed and no sync is sent (Desktop).
  - A failed send leaves the line unchanged, and the ring stays ended: the bar does not come back. A failed sync after a sent hangup is not an error.
  - Errors are fixed strings only: `"no call"`, `"locked"`, `"send failed"`.
- Produces in `core/src/wasm/mod.rs`: `declineCall(convId) -> Promise`, resolving `null` or rejecting with exactly one of those three.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn declining_a_direct_call_sends_desktops_hangup_and_sync()
// the PUT to the peer decodes to Content{callMessage{hangup{id, type 0, deviceId 0}}}, no destinationDeviceId, urgent false;
// the line is Declined; the sync to our ACI decodes to CallEvent{16-byte peer, callId, AUDIO_CALL, INCOMING, NOT_ACCEPTED, ts}
#[test] fn declining_a_group_ring_tells_only_our_devices()
// one PUT to our own ACI: callMessage.opaque.data decodes (subset proto) to ring_response{group_id, ring_id, DECLINED},
// urgency HANDLE_IMMEDIATELY, urgent true; no PUT to group members; the line unchanged; no CallEvent
#[test] fn decline_twice_or_after_answer_sends_at_most_one_hangup()   // Review Focus 3
// second decline → "no call", no second PUT; Accepted hangup first, then decline → "no call", line Accepted
#[test] fn a_failed_hangup_keeps_the_line_and_ends_the_ring()
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core declining_ decline_twice a_failed_hangup`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: decline a call from this linked device as Desktop does`, with the trailers.

---

### Task 6: The UI: bar, marker, notification and lines

**Files:**
- Modify:
  - `ui/src/core/signal_web_core.d.ts`;
  - `ui/src/protocol.ts`: `CallView` in `Message`, `RingView`, ViewUpdate `ringing`, WorkerEvent `ringing`, RendererAction and ShellCommand `declineCall`;
  - `ui/src/worker-logic.ts`: core `CallRinging`/`CallRingEnded` → ring map → `ringing` event; `declineCall`;
  - `ui/src/shell-app.ts`: forwards only known ids on the chats screen. For each `ringing` list it calls `notifier.onCall` for every `convId` new since the last list and `notifier.endCall` for every one gone. `declineCall` passes only for a ringing chat. Lock teardown;
  - `ui/src/notifier.ts`: `onCall`, `endCall`;
  - `ui/src/renderer/main.ts`: the bar in the open pane, the row marker, call lines in the timeline, no actions on them;
  - `ui/src/renderer/render.ts`: `renderCallBar`, `renderCallLine`;
  - `ui/src/renderer/texts.ts`: `CALL_TEXT`, `callLineText`, `groupRingText`;
  - `ui/src/renderer/renderer.css`;
  - `docs/protocol/signal-facts.md` §11.7.
- Test: `ui/test/{protocol,worker,shell,notifier,render}.test.mjs`

**Interfaces:**
- Consumes: Tasks 2-5 (`CallView` JSON, the events, `declineCall`).
- Produces in `ui/src/protocol.ts`:
  - `export interface CallView { group: boolean; video: boolean; incoming: boolean; status: "pending" | "accepted" | "missed" | "declined" | "ringing" | "started" | "joined"; creatorName?: string }`, checked exactly. A message with `call` has an empty `body`, no attachments and no quote, ranges or reactions, else it is invalid.
  - `export interface RingView { convId: string; kind: "audio" | "video" | "group"; ringerName?: string; others?: string[]; othersCount?: number }`: names ≤ `LIMITS.memberName`, `others` ≤ 2; the group fields only with `kind: "group"`.
  - ViewUpdate and WorkerEvent `| { t: "ringing"; calls: RingView[] }`: the full list, ≤ 16, no duplicate `convId`.
  - RendererAction and ShellCommand `| { t: "declineCall"; convId: string }`.
  - WorkerEvent `| { t: "declineFailed"; convId: string; code: "no call" | "locked" | "send failed" }`, forwarded as a ViewUpdate.
- Produces in `ui/src/notifier.ts`:
  - `export const CALL_TEXT: NotifyText = Object.freeze({ title: "Signal", body: "Incoming call" })`;
  - `onCall(convId: string, openConv: string | null): void`: only when enabled, permission granted, and hidden or another chat open. It always uses `CALL_TEXT`, whatever the content level, outside the message window (R11);
  - `endCall(convId: string): void`: closes that ring's notification;
  - a click opens the chat, as a message notification does.
- Produces in `texts.ts`:
  - `CALL_TEXT_UI = { incomingVoice: "Incoming voice call", incomingVideo: "Incoming video call", decline: "Decline", answerOnPhone: "Answer on your phone", marker: "Incoming call" }`;
  - `export function callLineText(v: CallView): string`: Desktop's mapping (Researched values; R3 for groups);
  - `export function groupRingText(r: RingView): string`: the five `incomingGroupCall__ringing-*` strings by `othersCount` (0, 1, 2, 3, more), `remaining = othersCount − 2` with "1 other" / "# others".
- Produces in `render.ts`:
  - `renderCallBar(r: RingView, onDecline: () => void, doc): HTMLDivElement`: `div.call-bar` with `role="status"`, holding the text, `button.call-decline` "Decline" and the muted hint "Answer on your phone";
  - `renderCallLine(m: Message, now: number, doc): HTMLDivElement`: `div.call-line` with an icon (missed/declined: the missed variant; video or phone glyph, `aria-hidden`), `callLineText` and `formatTime(m.ts, now)`.
- main.ts:
  - The bar sits at the top of the open chat's pane while its `convId` is in the last `ringing` list. A Decline click sends `{ t: "declineCall", convId }` and disables the button until the next `ringing` update.
  - A chat row of a ringing chat gets `span.call-marker` (`aria-label` "Incoming call", a phone glyph).
  - A message with `call` renders `renderCallLine`, with no "…" menu, long-press sheet, swipe reply, reactions or quote. `actionsFor` gives `[]`.
  - A `declineFailed` shows `ACTION_TOAST.error`.

- [ ] **Step 1: Write the failing tests**

```js
// protocol.test.mjs
test("call_views_and_rings_are_exact", ...)
// a message with call and a body → null; status "busy" → null; ringing with 17 calls, a duplicate convId, others of 3,
// ringerName on an audio ring → null; declineCall with an extra key → null
// worker.test.mjs
test("ring_events_become_one_full_ringing_list", ...)  // CallRinging a, b → calls [a, b]; CallRingEnded a → [b]; lock → []
// notifier.test.mjs
test("a_call_notification_is_always_anonymous", ...)
// content "message" still shows { title "Signal", body "Incoming call" }; not while the chat is open and visible;
// endCall closes it; a message window in progress does not delay it
// shell.test.mjs
test("decline_passes_only_for_a_ringing_known_chat", ...)
test("lock_while_ringing_clears_the_bar_and_the_notification", ...)   // Review Focus 5: renderer gets ringing [], notification closed
// render.test.mjs
test("bar_shows_desktops_text_decline_and_the_hint_without_sound", ...)
// audio ring → "Incoming voice call", "Decline", "Answer on your phone"; no <audio> element anywhere; group ring with
// othersCount 4 → "Ann is calling you, Bo, Cy, and 2 others"; click → sent { t: "declineCall", convId }
test("ringing_rows_get_the_marker_and_lose_it_when_it_ends", ...)
test("call_lines_read_like_desktop_and_take_no_actions", ...)
// table: every CallView combination → callLineText per the Researched values; a line has no .msg-actions and long press does nothing
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/worker.test.mjs ui/test/notifier.test.mjs ui/test/shell.test.mjs ui/test/render.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Facts §11.7: the UI rulings R1 to R3 and R11, and the copy table.
- [ ] **Step 4: Run** the step 2 command and all checks. Expected: PASS.
- [ ] **Step 5: Commit** `ui: incoming call bar, chat marker, anonymous call notification and call-history lines`, with the trailers.
