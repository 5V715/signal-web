# Call notices Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

> **Revision 2026-12-29** (refreshed against `main` @ `ce0844f`; Desktop and RingRTC citations re-read at the pinned commits):
> - **Base:** voice notes are merged (`MessageRecord::V9`, `AudioMeta`), so the dependency note is gone. `V10` is still free. Every file and line reference was updated (`model.rs`, `receive.rs`, `client.rs` and `send.rs` all moved by 300 to 1,400 lines).
> - **Facts:** §11 is now typing, so call facts go in **§12** (new); it was §11.1-11.7.
> - **Where calls are dropped today:** the `_ => Ok(vec![])` arm of `process_content` (`core/src/receive.rs` L3035-3038).
> - **Rings follow the typing pattern** (Task 3). They live in `Session`, not in the `Receiver`. `handle` only queues ring ops. `serve` collects them in envelope order (`calls::Batch`, beside `typing::Batch`) and applies them after the batch's commit. The timer is a Pulse-woken worker like `typing_expiry`, joined with the other connection workers.
> - **Ring timeouts write the line the way `sweep_once` does** (ACI → persist lock, `commit_then`).
> - **A block in the batch now ends rings** (`drop_blocked_rings`, beside `drop_blocked_typers`). The 5 s `RING_IDLE_MS` poll is gone.
> - **Hangups resolve the line, not the ring (R8 changed).** A hangup updates the line it finds by (peer chat, call id), whether or not a ring is still up. So a hangup that arrives after an unlock still ends a `Pending` line as Missed.
> - **Acceptance for calls ignores empty direct chats.** Desktop asks `getAccepted({ ignoreEmptyConvo: true })` for offers, group rings and `groupCallUpdate` (`calling.preload.ts` L3465, L3722; `handleDataMessage.preload.ts` L891). The core's `conversation_accepted` treats an empty direct chat as accepted, so Task 3 adds an `ignore_empty_convo` input.
> - **Desktop details now covered:**
>   - Group rings: a ring that does not ring (an id cancelled before) still records a "started" line (L3757-3814).
>   - Group rings: every non-ringing ring update notes the ring id as cancelled.
>   - Call id 0 is dropped (RingRTC's `?.callId` truthiness).
>   - Call messages skip the unprocessed cache, as typing does (`MessageReceiver` L2851).
>   - An outgoing line sets the chat's `sentin` flag (Desktop `incrementSentMessageCount`, L1375-1376).
>   - A later `groupCallUpdate` moves only the call-history timestamp, never the line's id or `ts` (L1348).
>   - `last_ts` is raised on every save to `max(last_ts, call ts)` (L1390-1395).
>   - A `CallEvent` whose type or direction differs from the line is ignored (`transitionCallHistory` asserts, L671-696).
> - **Gaps the old plan left open, now closed:**
>   - Call lines must not trigger a message notification, a read receipt or read sync, or clear a typer.
>   - Lines are stored as `Read`, so `mark_conversation_read_here` skips them.
>   - `note_typing` skips them, because Desktop's call messages have no source (conv L1606-1624).
>   - `notification_outcome` returns `Nothing` for them, and the worker posts no incoming for them.
> - **The notification follows Desktop's visibility.**
>   - When: only while the page is hidden. Desktop `notifyForCall` returns while the window is active (L4766-4768).
>   - Tag: one fixed tag apart from messages (R11 changed).
> - **Fixes found in the self-review:**
>   - An outgoing group line has no creator; it was contradictory between Tasks 2 and 4.
>   - `actionsFor` returns an object, not `[]`.
>   - The direct-decline sync goes only if the line ends `Declined`.
>   - The CallMessage proto lives at `core/proto/RingRtcSignaling.proto`.
>   - Call sends go in a new `core/src/send/call.rs` (the `send/typing.rs` pattern).
> - **Also covered:** chats Desktop handles specially (muted, unverified) cannot occur here, and the Desktop "Enable incoming calls" setting has no counterpart. Both are listed under DIFFERS (R13).
> - **Owner answers (2026-12-29, second pass):**
>   - **One bar for the whole app,** as Desktop's `IncomingCallBar`: it shows whatever chat is open (or none), and the caller's row gets the marker too. Task 6 now places it at the renderer's top level, outside the panes:
>     - desktop and tablet: Desktop's look;
>     - phone: Android's heads-up incoming-call card.
>
>     The bar shows one ring, picked as Desktop's `getRingingCall` picks it.
>   - **No "Enable incoming calls" setting:** calls are always on (R13, unchanged).
>   - **Known contacts with no stored chat now ring (R10 changed).** An offer, group ring, `groupCallUpdate` or `CallEvent` creates the conversation the way an incoming message does, but only when the caller is accepted for calls (a known contact) or the group has a group record. Strangers get no chat and nothing else.
>
>     DIFFERS from Desktop's "no conversation, ignore", because signal-web stores fewer conversations than Desktop. Facts §12.5 records it. Tasks 3 and 4 have the new tests.

**Goal:** Calls to the account leave a trace as in Signal Desktop, without any audio or video:
- an incoming call bar with Decline and "Answer on your phone";
- an anonymous "Incoming call" notification;
- a call marker in the chat list;
- call-history lines in the conversation, also for calls the phone placed or answered;
- Desktop's decline from a linked device. Group rings get the same bar and a group-call line.

**Architecture:**
- **Core:**
  - `CallMessage` content is decrypted like other content. A pure module, `core/src/calls.rs`, classifies it. The outer `Offer`/`Hangup` fields are read there, and the group rings inside `opaque` through a vendored subset of RingRTC's `signaling.proto`.
  - Call-history lines are timeline items: a `Message` with a `CallLine` (new `MessageRecord::V10`), indexed by call id in a new `callidx` namespace. Desktop's status transitions are ported verbatim. `SyncMessage.CallEvent` and `CallLogEvent` update the lines.
  - Rings live in memory only, in the session. `handle` queues ring ops, and `serve` applies them after the batch's commit, as typing does. A worker ends rings after RingRTC's timeouts. Two new events report rings.
  - Decline sends what RingRTC sends (a `Hangup`, or a group `RingResponse` to our own devices), plus Desktop's `CallEvent` sync.
- **UI:**
  - The worker keeps the list of rings. The shell forwards it, shows the fixed notification, and lets only a ringing chat's Decline through.
  - The renderer draws the bar, the row marker and the lines from fixed strings. No call id ever reaches the UI.

**Tech Stack:** Rust core (prost, libsignal, zkgroup), TypeScript (worker, shell, renderer), CSS, Node tests (linkedom).

**Spec:** `docs/superpowers/specs/2026-12-27-calls-voice-styles-design.md` (owner-approved, binding): goal 1, the Calls constraints and the builder-check answers. The owner chose approach (a), notices only.

## Global Constraints

- **Security:** maximum security. No media path: no WebRTC, no RingRTC, no calling-server request (no peek) and no new credential use. `webrtc 'block'` stays in both CSPs (`ui/build.mjs` L102, `scripts/bundle-tools.mjs` L50).
  - The renderer gets no new capability and no new HTML sink. It receives only fixed-string data (ring kind, display names, call-line status) and gains one new action, `declineCall { convId }`, which is honoured only for a chat the shell knows is ringing.
  - Every new message is validated on both sides with `exactKeys`.
- **Writes to Signal servers:** only after a user's Decline (a `CallMessage` to the caller or to our own devices, and a `SyncMessage.CallEvent`). Nothing is sent automatically: no `Busy`, no `NeedPermission` and no ring cancel (R5).
- **Persistent data** only in the encrypted vault on the phone. Lines and the `callidx` index are vault records. Rings and cancelled ring ids live in memory only. No IndexedDB, Cache API or files.
- **No signing keys or secrets** in CI, the repo, logs, arguments or env. No call id, ring id, ACI or name in errors, logs or `Debug` (redacted; `Event` derives `Debug`, so `RingView` needs a redacted one).
- **Desktop wins:** mirror Signal Desktop (`main` @ `2ad75a9dd52da7ff64b042232400183c406ed4a3`, 8.42.0-alpha.1) and the RingRTC it pins (`@signalapp/ringrtc` `2.78.1`, `package.json` L136; tag `v2.78.1`). Signal Android for the phone layout. Facts go into `docs/protocol/signal-facts.md` **§12** (new, after §11 Typing indicators): CONFIRMED (file:line) / INFERRED / DIFFERS.
- **Desktop behaviour unchanged except where named:** the bar, the row marker, the lines, the call notification.
- **Notification:** exactly title "Signal", body "Incoming call". Never a name, number or call type, at every content level of the bell. Shown only while notifications are on and the page is hidden.
- **No ringtone or call sound** anywhere.
- **Untrusted input:** every field of a `CallMessage`, its opaque payload, a `groupCallUpdate`, a `CallEvent` and a `CallLogEvent` is bounded and checked. Malformed ones are dropped, never trusted for layout.
- **Record formats:** `MessageRecord::V10` and the new `CallIndexRecord::V1`, with full read compatibility (`V1`-`V9` and M1 keep decoding), documented in the `model.rs` version table (L28-48).
- **Copy:** exactly Desktop's English strings, with their icu keys in `texts.ts` comments (listed below). signal-web's own strings: "Answer on your phone" and "Incoming call" (spec).
- **Locks:** lock order keep → aci → gate → read-sync → persist. No network under a lock, except delivery under the ACI lock.
- **Tests:** node tests with `--test-concurrency=1` (8 GB machine); one Chrome at a time.
- **Commits:**
  - Test first, then commit by path (the controller pushes). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`
- **Checks (repo root), every task:**
  - `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked`. wasm32 is checked by CI only, so core code uses no `std::time`, threads or files.
  - When `ui/` changed: `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh`.
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`.

### Researched values

Re-read 2026-12-29. "RR" = RingRTC `v2.78.1`, "D" = Desktop @ `2ad75a9d`, "CD" = D `ts/util/callDisposition.preload.ts`, "CS" = D `ts/services/calling.preload.ts`.

| Value | Source |
|---|---|
| An offer older than **60 s** (`MAX_MESSAGE_AGE`; `age > 60 s`, whole seconds) is expired: no ring, and a Missed line | RR `src/rust/src/core/call_manager.rs` L68, `validate_offer` L338-345; CD `endedReasonToEvent` L401-424 (`ReceivedOfferExpired` → Missed); expired rejections are dated `Date.now() − age`, CS L4012 |
| Message age = `floor((X-Signal-Timestamp of the delivery − envelope.serverTimestamp) / 1000)` s, and **0** when either is missing or the delivery is not later | D `ts/textsecure/MessageReceiver.preload.ts` `#calculateMessageAge` L779-789, called with `request.timestamp` L438-441 |
| Call messages are removed from the unprocessed cache before they are handled; blocked senders are dropped | D `MessageReceiver` `#handleCallingMessage` L2845-2866 |
| 1:1 ring timeout **60 s** (`TIME_OUT_PERIOD`) → Missed | RR `call_manager.rs` L69, `start_timeout_timer` L1724; CD `Timeout` → Missed L401-424 |
| Group ring timeout **60 s** (`INCOMING_GROUP_CALL_RING_TIME`, default `TIME_OUT_PERIOD`) → `ExpiredRequest` → Missed | RR `call_manager.rs` L71-80, L2152-2171; CD `ringUpdateToEvent` L457-465 |
| A `CallMessage` with `destinationDeviceId` set and not ours is dropped | RR `src/node/ringrtc/Service.ts` L1814-1820 |
| Each field is handled on its own, in order: offer, answer, ICE, hangup, busy, opaque. An offer needs a non-zero `id` and an `opaque` (type default audio); a hangup needs a non-zero `id` (`?.callId` is falsy for 0) | RR `Service.ts` L1822-1835, L1915, L1927, L1935-1955. INFERRED: Desktop passes an empty `opaque` on, and RingRTC then fails to parse it; signal-web drops it at once |
| Hangup kinds as a callee receives them: `NORMAL` → caller hung up → Missed; `ACCEPTED`(device) → Accepted; `DECLINED`(device) → Missed; `BUSY`(device) → Missed; one naming our own device id is ignored | RR `src/rust/src/core/call_fsm.rs` L636-709; CD `endedReasonToEvent` L401-424 |
| Linked-device **decline (1:1)**: `CallMessage.hangup { id: callId, type: HANGUP_NORMAL (0), deviceId: 0 }`, broadcast to all of the caller's devices (no `destinationDeviceId`), `urgent: false`. The caller then sends `HANGUP_DECLINED` with our device id to our other devices, which stops their ringing | D `CS` `declineDirectCall` L2572-2586 → RR `Service.ts` `decline` L2051-2058, L2505-2507 → `call_manager.rs` `handle_hangup` L1560-1570; `signaling.rs` `Hangup::Normal => (Normal, None)` L357; `Service.ts` `deviceId \|\| 0` L966; `src/rust/src/native.rs` "always broadcast" L641; `call_fsm.rs` "Caller gets Normal hangup: propagate it as Declined" L685-690; CS `#handleOutgoingSignaling` urgent rule L3842-3844 |
| …then the local line becomes **Declined** (`Hangup` + incoming → Declined). When we have other devices, Desktop sends `SyncMessage.CallEvent { conversationId: peer ACI (16 bytes), callId, type AUDIO_CALL/VIDEO_CALL, direction INCOMING, event NOT_ACCEPTED, timestamp }`, `urgent: false`, padded. Only statuses with a proto event sync (Declined → NOT_ACCEPTED; Missed, Pending and Ringing none) | CD `transitionDirectCallStatus` L825-895; `statusToProto` L317-339; `getBytesForPeerId` L344-357; `getProtoForCallHistory` L376-399; `updateRemoteCallHistory` L1410-1462 |
| **Group rings offer Decline** (`declineCall` for `CallMode.Group`) | D `ts/components/IncomingCallBar.dom.tsx` L228-240, L271-273, L343-346; `ts/state/ducks/calling.preload.ts` L1435-1446 |
| Group decline: opaque `CallMessage { ring_response { group_id, ring_id, type DECLINED } }` to **our own ACI**, urgency `HANDLE_IMMEDIATELY` (so `urgent: true`); no history change and no `CallEvent` sync | RR `call_manager.rs` `cancel_group_ring` L832-876; CS `declineGroupCall` L2588-2610, `#handleSendCallMessage` L3591-3605 (no `LocalCallEvent.Declined` is ever emitted) |
| Group ring checks: the group is stored, not blocked, accepted (`ignoreEmptyConvo`), not left, we and the ringer are members, not terminated; announcements-only → the ringer is an admin. Failing any: nothing at all | CS `#handleGroupCallRingUpdate` L3680-3751 |
| Group ring outcome: `Requested` and not cancelled before → rings, line `Ringing`; `Requested` but cancelled before → no ring, line `Started` (→ `GenericGroupCall`); any other update → the ring id is noted cancelled, the ring ends, and the line follows `ringUpdateToEvent` | CS L3753-3824; D `processGroupCallRingCancellation` |
| Ring intention is matched before ring response. A ring response counts only from our own ACI: `ACCEPTED` → Accepted, `DECLINED` → Missed, `BUSY` → Missed, and `RINGING` is ignored. A ringer's `CANCELLED` → `CancelledByRinger` → Missed | RR `call_manager.rs` L1977-2088; CD `ringUpdateToEvent` L457-465 |
| Group call id = `ring_id as u64`. From an era id: 16 hex digits → that `u64` (0 → `-1`), else the first 8 bytes of SHA-256(era) little-endian | RR `Service.ts` `callIdFromRingId` L18-20; `group_call.rs` `RingId::from_era_id` L97-116; `electron.rs` `callIdFromEra` L3347-3351 |
| `DataMessage.groupCallUpdate { eraId }` is handled instead of the message (nothing else of it is stored). It creates a group line (status `GenericGroupCall`, direction incoming, creator unknown) only when incoming, the group is accepted (`ignoreEmptyConvo`), and (announcements-only →) the sender is an admin. An existing line only takes an **earlier** call timestamp. The line's message keeps its own timestamp | D `ts/messages/handleDataMessage.preload.ts` L371-382, `handleGroupCallUpdateMessage` L842-903; CD `getCallDetailsFromGroupCallUpdate` L596-614, `updateLocalHistoryFromGroupCallUpdateMessage` L1719-1793; `saveCallHistory` keeps `prevMessage.timestamp` L1348 |
| `CallEvent` sync: types AUDIO/VIDEO/GROUP/AD_HOC, events ACCEPTED/NOT_ACCEPTED/DELETE/OBSERVED; unknown values throw (ignored). Transitions as local events (`transitionDirectCallStatus`, `transitionGroupCallStatus`). DELETE removes the line for good. A stored line's type and direction must match (a group line with unknown creator may turn outgoing). No conversation → dropped | CD `getCallEventForProto` L207-279; `transitionCallHistory` L656-742; L825-982; D `ts/util/onCallEventSync.preload.ts` L20-32 |
| `CallLogEvent`: `CLEAR` deletes every line with call timestamp `<=` the target's. The target is by callId+peer, else the newest call of that peer (or of all, with no peer) at or before `timestamp`. `MARKED_AS_READ*` touch only the calls tab; `CLEAR_IN_CONVERSATION` is unsupported | D `ts/util/onCallLogEventSync.preload.ts` L41-79; `ts/sql/Server.node.ts` `clearCallHistory` L4824-4904, `getCallHistoryForCallLogEventTarget` L5025-5065 |
| Lines are `readStatus: Read` (never in the unread count). Every save raises `active_at` to `max(active_at, call timestamp)`. A new outgoing line counts as a sent message (acceptance), an incoming one as a message. No notification | CD `saveCallHistory` L1218-1408 (L1353, L1374-1381, L1390-1395); `Server.node.ts` `getTotalUnreadForConversation` L4665-4692; D `ts/util/isConversationAccepted.dom.ts` L42-80 |
| A call line has no source, so it clears no typer | CD L1344-1360 (no `sourceServiceId`); D `ts/models/conversations.preload.ts` `onNewMessage` L1606-1624 |
| Disappearing lines are behind remote config `desktop.disappearingCalls.beta/prod` | CD L1316-1340 |
| Call notification: none while the window is active; with no name: title `"Signal"`, body "Incoming voice call"/"Incoming video call", `silent: true` | CS `notifyForCall` L4761-4816 |
| Desktop-only branches: muted chat → Missed, no ring; an unverified safety number → Missed; "Enable incoming calls" off → offers and group rings dropped | CS L3421-3426, L3902-3925, L3927-3953, L3768-3778 |

Copy (D `_locales/en/messages.json`):
- bar: "Incoming voice call" (`icu:incomingAudioCall` L5165), "Incoming video call" (`icu:incomingVideoCall` L5169), "Decline" (`icu:declineCall` L5113);
- group bar (D `IncomingCallBar.dom.tsx` `GroupCallMessage` L105-200, first two names of `otherMembersRung`):
  - "{ringer} is calling you" (`icu:incomingGroupCall__ringing-you` L5181);
  - "{ringer} is calling you and {otherMember}" (`…-1-other` L5185);
  - "{ringer} is calling you, {first}, and {second}" (`…-2-others` L5189);
  - "{ringer} is calling you, {first}, {second}, and 1 other" (`…-3-others` L5193);
  - "{ringer} is calling you, {first}, {second}, and {remaining, plural, one {# other} other {# others}}" (`…-many` L5197).
- direct lines:
  - "Incoming voice call" / "Incoming video call" (pending: `icu:incomingAudioCall`/`…Video…`; accepted: `icu:acceptedIncomingAudioCall` L5125 / `…Video…` L5129);
  - "Outgoing voice call" / "Outgoing video call" (`icu:outgoingAudioCall` L5173 / L5177; `icu:acceptedOutgoingAudioCall` L5141 / L5145);
  - "Declined voice call" / "Declined video call" (`icu:declinedIncomingAudioCall` L5117 / L5121);
  - "Missed voice call" / "Missed video call" (`icu:missedIncomingAudioCall` L5133 / L5137);
  - "Unanswered voice call" / "Unanswered video call" (`icu:missedOrDeclinedOutgoingAudioCall` L5149 / L5153).

  Mapping: D `ts/util/callingNotification.std.ts` `getDirectCallNotificationText` L36-99.
- group lines:
  - "Missed video call" (`icu:CallHistory__DescriptionVideoCall--Missed` L12014);
  - "Declined video call" (`…--Declined` L12022);
  - "Incoming video call" / "Outgoing video call" (`icu:acceptedIncomingVideoCall` / `icu:acceptedOutgoingVideoCall`);
  - "{name} started a video call" (`icu:calling__call-notification__started` L5365);
  - "You started a video call" (`…started-by-you` L5361);
  - "A video call was started" (`…started-by-someone` L5357).

  Mapping: `getGroupCallNotificationText` L101-145, with R3.

### Rulings (decided here; see the report)

- **R1 "Group call started" is Desktop's copy.** Spec conflict: the spec names the line "Group call started". Desktop has no such string. It uses the `calling__call-notification__*` and `CallHistory__*` strings above. Copy must come from Desktop, so those are used.
- **R2 Unread and order, as Desktop (spec conflict).**
  - The spec's builder-check says a missed call counts as unread and moves the chat up, and other lines do neither. Desktop stores every line as read and raises `active_at` with every save. Desktop wins.
  - No line changes `unread`. Every line write raises `last_ts` to `max(last_ts, line ts)` and un-hides a chat cleared on the phone, as a message does.
  - Lines are stored with `status: Read`, so read marking, read receipts and read syncs never pick them up.
- **R3 Group lines without peeking.** Desktop's text depends on a calling-server peek (`isGroupCallEnded`, D `ts/state/selectors/message.preload.ts` L1840-1859), which the spec rules out. signal-web shows:
  - the "started" variant for `Ringing`, `GenericGroupCall`, `OutgoingRing` and `Joined`: "You started a video call" for outgoing, "{name} started a video call" with a known creator, else "A video call was started";
  - the ended variants for `Missed`, `Declined` and `Accepted`: "Missed video call", "Declined video call", "Incoming video call" / "Outgoing video call".

  DIFFERS: no "The video call has ended" (it needs a peek).
- **R4 Delete-for-me (spec conflict).**
  - signal-web has no delete-for-me for anything. "Delete-for-me removes them" is implemented as Desktop's sync deletes: `CallEvent.DELETE` and `CallLogEvent.CLEAR` from the phone remove lines and leave a tombstone in `callidx`, so no later event recreates them.
  - A line removed any other way (its disappearing timer, a wipe) takes its `callidx` entry with it (`expiry::remove` → `drop_call_index_of`, Task 3 ruling) and leaves no tombstone: a later event for that call can make a new line. The tombstone holds only the conversation and call id (its key), no line id and no time. (Corrected in Task 4.)
  - Lines cannot be quoted, reacted to, edited or deleted for everyone. The core refuses each with its existing fixed error, and the UI offers no action.
- **R5 Nothing is sent automatically.**
  - Desktop's RingRTC sends `Busy` for an offer while another call rings, and `NeedPermission` for an offer from an unaccepted chat (CS L3462-3530). Desktop also cancels a group ring as `Busy` to our own devices while it is busy, and re-cancels a previously cancelled ring (CS L3756-3759).
  - signal-web cannot take calls, so it sends none of these: each would stop the phone ringing or tell the caller something false. A second ring shows a second bar and marker.
  - An unaccepted chat (`ignore_empty_convo`) gets a Missed line, with no bar and no notification. An offer that came to our PNI is ignored entirely (CS L3463-3474).

  DIFFERS.
- **R6 Disappearing lines (UNCONFIRMED in Desktop's source: remote config).** Lines take the conversation's timer at creation, with `expires_at` = the line's received time + timer: the same received-time chain as every message (R7: `d.received_ms`, the local clock only as the receive path's last resort). Maximum security. (Reworded after the final re-review, M1 nit.) Desktop, when its flag is on, starts the timer when the line is seen. Owner-correctable.
- **R7 Line identity.**
  - A line's id is `"<sender>.<ts>"`, like any message. The sender is the peer (1:1 incoming), our ACI (outgoing), the ringer (group ring), the `groupCallUpdate` sender, or the `CallEvent` peer (direct) or our ACI (group).
  - `ts` is the call's timestamp:
    - the offer's or ring's envelope server time (`d.received_ms`);
    - the `groupCallUpdate`'s sent timestamp;
    - the sync's `timestamp`.
  - If that id is already taken by another message, `ts + 1` is tried, up to 16 times; then the event is dropped.
  - `callidx` maps `(conv id, call id)` to the line id and the call-history timestamp. That timestamp moves per `transitionTimestamp` (CD L744-823), which only keeps it or takes the later one, so a `CallEvent` never moves it earlier; only a `groupCallUpdate` can (CD L1773-1777). The line's own `ts` and id never change. (Corrected in Task 4 fix round 1.)
  - Desktop takes `Date.now()` at ringing (CS L3797, L3908, L4012). signal-web's call lines use the same received-time chain as every message (`d.received_ms`, also for the R6 timer start): the envelope's `serverTimestamp`, else the delivery's `X-Signal-Timestamp`, else the server-offset estimate. The local clock is the receive path's last resort only, as for every message. (Reworded in the final fix wave, M1.)
- **R8 Hangups resolve lines; rings follow (changed 2026-12-29).**
  - A hangup or ring update applies to the line found by (sender's chat, call id) through `callidx`, as Desktop's call history does. It ends the matching ring, if one is up, whether or not a line is found (the line may be gone by its timer; RingRTC drives the ring). (Corrected in Task 4.)
  - With no line the line part is ignored, and no line is created (RingRTC ignores a hangup for an unknown call).
  - A `Pending` line whose hangup never arrives stays `Pending` ("Incoming voice call", Desktop's text for it) until a `CallEvent` sync says more.
- **R9 A `CallEvent` sync for a ringing call** (our phone answered or declined) ends the ring as well as updating the line. INFERRED: on Desktop, RingRTC's own hangups end it first.
- **R10 Calls in chats signal-web has not stored yet (owner, 2026-12-29).**
  - **Desktop:** drops a call or sync when it has no conversation (CS L3457-3461, L3883-3889, L3697-3701; `onCallEventSync` L25-31). But Desktop has a conversation for every contact it learned of (contact sync, storage service). signal-web stores one only for a chat with messages, the history import, or a pin placeholder.
  - **signal-web:** when an offer, group ring, `groupCallUpdate` or `CallEvent` has no stored conversation, it takes one from `conversation_for` (the path an incoming message uses). It goes on only when:
    - **direct:** that chat is accepted for calls (`conversation_accepted_for_calls`). With no messages and `ignore_empty_convo`, that means a known contact: a system contact, profile sharing, or a message request response of ACCEPT;
    - **group:** its group record and state are stored and it passes the group gate.
  - **Then** the line write stores the conversation with `put_conversation` and emits `ConversationUpdated` (pinned placeholders included), as `store_message` does. The bar and the line appear.
  - **Strangers** (direct, not accepted for calls, no stored chat): no conversation is created and nothing is stored or shown.
  - **A stored chat that is a message request** keeps R5: a Missed line, no ring.
  - DIFFERS (facts §12.5). History imports keep skipping call items (unchanged).
- **R11 One call notification at a time (changed 2026-12-29).** It has its own fixed tag, `signal-web-call`, so it neither replaces nor is replaced by message notifications. It is raised again for each new ring and closed when no ring is left (answered elsewhere, declined, timed out, blocked, lock). It is never throttled by the message window.
- **R12 Same phone:** no special case (spec).
- **R13 Desktop branches with no input here (DIFFERS).** signal-web stores no mute state, no verified safety-number status and no "Enable incoming calls" setting. Those branches never apply: incoming calls behave as Desktop's defaults (unmuted, not unverified, setting on). The owner confirmed on 2026-12-29: no setting, calls always on.
- **R14 One app-wide bar (owner, 2026-12-29; replaces the spec's bar in the open chat).**
  - **Shown:** one bar at the renderer's top level, whatever chat is open (or none).
  - **Which ring:** the first ringing direct call, else the first group ring, in ring order, as Desktop's `getRingingCall` (D `ts/state/ducks/callingHelpers.std.ts` L30-95). Every ringing chat's row has the marker.
  - **DIFFERS:** Desktop shows a group ring only once a peek finds someone else in the call (`isAnybodyElseInGroupCall`, L93). signal-web does not peek (R3), so it shows the ring at once.
  - **Desktop and tablet:** Desktop's `IncomingCallBar` look (D `IncomingCallBar.dom.tsx` L311-374, `stylesheets/components/IncomingCallBar.scss` L7-184):
    - fixed 22 px from the top, centred, up to 600 px wide, 70 px high, 8 px corners, `#3b3b3b`;
    - a 48 px avatar, then the chat's title (bold, white) over the call text;
    - a 40 px round Decline button in `#f44336` with the phone-down glyph and the tooltip "Decline";
    - a 0.2 s slide-in, off under reduced motion;
    - Ctrl/Alt+Shift+D declines, even in the composer (L295-308).

    Desktop's accept buttons are replaced by the muted hint "Answer on your phone". Tablet keeps this look with 48 px touch targets.
  - **Phone:** Signal Android rings with a heads-up `CallStyle.forIncomingCall` notification (avatar and name, the call text, a red Decline action; Android `webrtc/CallNotificationBuilder.java` L113-131 @ `c05596c6`). Its full-screen intent does not apply, because signal-web cannot answer. So on phone the bar is a card at the top of the screen: 8 px inset, full width, the avatar, the title, the call text and a red "Decline" button labelled with text, with the hint.
    - The card's geometry is signal-web's own (INFERRED: `CallStyle` is drawn by the system).
    - Copy stays Desktop's.
    - It adds no back-chain level (facts §8.2).

## Review Focus

Cover each of these with a test in its owning task.
1. **Hostile call messages** (Task 3 `forged_call_signals_are_ignored`). Each of these is ignored with no line, no ring and no error event:
   - a hangup for the ringing call id from another contact;
   - a ring response from someone else's ACI;
   - an offer or hangup from our own ACI;
   - call id 0;
   - a `destinationDeviceId` that is not ours;
   - a 1 MB or garbage opaque payload;
   - a 31-byte group id;
   - an era id over `MAX_ERA_ID_BYTES`;
   - replays of the same offer or hangup.

   Replays and reordering keep one line with Desktop's final status, and an `Accepted` line never becomes `Missed` (`replays_and_reordering_keep_one_line_with_desktops_status`).
2. **Call notices in message requests** (Task 3 `a_message_request_gets_a_missed_line_and_no_ring`; Task 6 `decline_passes_only_for_a_ringing_known_chat`). An offer in an unaccepted chat, including an empty direct chat that the message rule would accept, behaves like this:
   - one Missed line, no bar, marker or notification;
   - the chat stays a message request;
   - nothing is sent;
   - a Decline for it is refused;
   - an offer to our PNI leaves nothing at all.

   A stranger with no stored chat gets nothing: no chat, no line (`a_stranger_without_a_chat_leaves_nothing`). A known contact with no stored chat gets the chat, the ring and the line (`a_known_contact_without_a_chat_rings_and_gets_the_chat`, R10).
3. **Blocked senders and groups** (Task 3 `blocked_callers_leave_nothing_and_a_block_ends_their_ring`; Task 5 `decline_after_a_block_sends_nothing`):
   - Calls from a blocked contact or in a blocked group leave no line, ring or event.
   - A block arriving in a later envelope of the same batch, or in a later batch, ends that ring at once: `CallRingEnded`, the notification closes, and the line stays as it is.
   - Decline then answers "no call" and sends nothing.
4. **Group calls** (Task 3 `group_rings_ring_once_and_end_by_cancel_response_or_timeout`, `a_cancelled_ring_id_records_a_started_line_and_never_rings`). Ring checks as Desktop, including non-member, left, terminated and non-admin in announcements-only groups:
   - a ring id cancelled before → a "started" line, no ring;
   - a ringer cancel, an own-device response or the 60 s timeout each end the ring;
   - group Decline tells only our own devices.
5. **Missed calls while locked, and notifications staying anonymous** (Task 3 `a_burst_after_unlock_gives_missed_lines_and_no_ring`, `lock_drops_rings_and_keeps_lines`; Task 6 `a_call_notification_is_always_anonymous`, `call_lines_never_notify_or_send_receipts`):
   - Offers queued while locked (age > 60 s) give Missed lines with no bar, marker or notification. A hangup arriving after the unlock turns a `Pending` line Missed.
   - Lock while ringing clears bar, marker and notification, and sends nothing.
   - The call notification is "Signal" / "Incoming call" at every content level and never shows while the page is visible.
   - A call line never raises a message notification, a read receipt or a read sync.

## File Structure

- Create:
  - `core/src/calls.rs`: pure. Constants, classification, age, era id, Desktop's transitions, `Rings` and `Batch`. With `core/src/calls/tests.rs` (the `typing.rs` / `typing/tests.rs` layout).
  - `core/proto/RingRtcSignaling.proto`: only `CallMessage.RingIntention` and `CallMessage.RingResponse` (package `signaling`), copied from RR `protobuf/protobuf/signaling.proto` L82-111 with field numbers kept. `group_call_message = 1` is left out, and so is its import.
  - `core/src/send/call.rs`: the call sends, modelled on `core/src/send/typing.rs`.
  - `core/src/client/tests/calls.rs`: registered in `core/src/client/tests.rs` L42-51.
- Modify:
  - `core/build.rs` (`PROTOS` L14-22);
  - `core/src/lib.rs` (`pub(crate) mod calls;` beside `typing`, L31);
  - `core/src/model.rs`: `CallLine`, `CallIndexRecord`, `MessageRecord::V10`, `MessageView.call`, `Event::{CallRinging, CallRingEnded}`, the version table;
  - `core/src/accept.rs`: `RuleInput.ignore_empty_convo`, `is_accepted_with`;
  - `core/src/receive.rs`: `Decrypted`, `handle`, `process_content`, the shared group gate (out of `on_typing`), `on_data_payload` (`groupCallUpdate`), `on_sync_message`, `notification_outcome`'s message check, `wipe_history`;
  - `core/src/send.rs` (`pub(crate) mod call;` beside `typing`, L1660);
  - `core/src/client.rs`: `Session` rings, `serve`, the ring worker, `drop_blocked_rings`, `note_typing`, `decline_call`, `notification_outcome`;
  - `core/src/client/actions.rs` and `reply_target` (`client.rs` L968): refuse call lines;
  - `core/src/wasm/mod.rs`: `declineCall`;
  - `ui/src/core/signal_web_core.d.ts`, `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`, `ui/src/notifier.ts`;
  - `ui/src/renderer/{main.ts, render.ts, texts.ts, renderer.css}`;
  - `docs/protocol/signal-facts.md` §12 (new).
- Test: `core/src/calls/tests.rs`, `core/src/model.rs` tests, `core/src/accept/tests.rs`, `core/src/receive/tests.rs`, `core/src/client/tests/{calls,actions,compose}.rs`, `ui/test/{protocol,worker,shell,notifier,render}.test.mjs`.

---

### Task 1: Classifying call messages (pure)

**Files:**
- Create: `core/src/calls.rs`, `core/src/calls/tests.rs`, `core/proto/RingRtcSignaling.proto`
- Modify: `core/build.rs` (`PROTOS` L14-22), `core/src/lib.rs`, `docs/protocol/signal-facts.md` (§12 intro with the pinned commits; §12.1-12.4: the Researched values with R5, R7, R8 and R13)
- Test: `core/src/calls/tests.rs`

**Interfaces:**
- Produces in `core/src/calls.rs`:
  - `pub(crate) const MAX_MESSAGE_AGE_MS: u64 = 60_000; pub(crate) const RING_TIMEOUT_MS: u64 = 60_000; pub(crate) const GROUP_RING_TIMEOUT_MS: u64 = 60_000; pub(crate) const MAX_OPAQUE_BYTES: usize = 4096; pub(crate) const MAX_ERA_ID_BYTES: usize = 128;`
  - `pub(crate) fn message_age_ms(delivered_ms: Option<u64>, server_ts: Option<u64>) -> u64`: Desktop's rule, kept in ms (`delivered − server` when both are `> 0` and `delivered > server`, else 0). `pub(crate) fn expired(age_ms: u64) -> bool` is `age_ms / 1000 > 60`: Desktop floors to whole seconds first, so 60.9 s is not expired.
  - `pub(crate) enum HangupKind { Normal, Accepted, Declined, Busy, NeedPermission }` (proto values 0..=4; unknown → `Normal`, as RingRTC's `|| Normal`).
  - `pub(crate) enum CallSignal`:
    - `Offer { call_id: u64, video: bool }`;
    - `Hangup { call_id: u64, kind: HangupKind, device_id: u32 }`;
    - `GroupRing { group_id: [u8; 32], ring_id: i64, cancelled: bool }`;
    - `GroupResponse { group_id: [u8; 32], ring_id: i64, kind: RingResponseKind }`, with `RingResponseKind { Accepted, Declined, Busy }`.

    `Debug` redacts ids.
  - `pub(crate) fn classify(cm: &sp::CallMessage, our_device: u32) -> Vec<CallSignal>`. Nothing for `destination_device_id` set and `!= our_device`. Otherwise, in RingRTC's order:
    - an offer with a non-zero `id` and a non-empty `opaque`;
    - a hangup with a non-zero `id`;
    - `opaque.data` of at most `MAX_OPAQUE_BYTES`, decoded as the RingRTC subset: a ring intention (checked first) or a ring response with `group_id` of exactly 32 bytes, a known type and a `ring_id`. `RINGING` is dropped.

    Answer, ICE and busy produce nothing.
  - `pub(crate) fn call_id_from_era(era: &str) -> Option<u64>`: RingRTC's rule, `None` over `MAX_ERA_ID_BYTES`. `pub(crate) fn call_id_from_ring(ring_id: i64) -> u64` is `as u64`.
  - Desktop's transitions, verbatim from CD L825-982:
    - `pub(crate) enum CallStatus { Pending, Accepted, Missed, Declined, Ringing, GenericGroupCall, OutgoingRing, Joined }`;
    - `pub(crate) enum CallEv { LocalAccepted, LocalMissed, LocalDeclined, LocalHangup, LocalRemoteHangup, LocalStarted, LocalRinging, RemoteAccepted, RemoteNotAccepted, RemoteObserved }` (deletes are handled apart, R4);
    - `pub(crate) fn transition(prev: Option<CallStatus>, ev: CallEv, group: bool, incoming: bool) -> Option<CallStatus>`. `None` stands for Desktop's throws (`Observed` for direct; `NotAccepted`/`Observed` for groups): the event is ignored.
    - `pub(crate) fn transition_ts(prev: Option<(CallStatus, u64)>, ev: CallEv, ts: u64) -> u64`: CD `transitionTimestamp` L744-823, for the `callidx` timestamp.

- [ ] **Step 1: Write the failing tests** (`core/src/calls/tests.rs`)

```rust
#[test] fn age_follows_desktop() // (Some(100_000), Some(39_000)) → 61_000; (Some(1), Some(2)) → 0; (None, Some(5)) → 0; expired(60_999) false, expired(61_000) true
#[test] fn classify_reads_offers_hangups_and_group_rings()
// offer{id 7, type VIDEO, opaque [1]} → Offer{7, video}; offer id 0 → nothing; offer without opaque → nothing;
// hangup{id 7} → Hangup Normal device 0; hangup id 0 → nothing; hangup type 1 device 3 → Accepted 3;
// offer + hangup in one message → [Offer, Hangup]; destination 2 with our 1 → nothing; opaque ring_intention RING
// (32-byte group, ring 9) → GroupRing{cancelled false}; CANCELLED → cancelled true; ring_response DECLINED →
// GroupResponse Declined; RINGING → nothing; group_id of 31 bytes, opaque of 4097 bytes, garbage bytes → nothing
#[test] fn era_and_ring_ids_match_ringrtc()
// "0000000000000001" → 1; "0000000000000000" → u64::MAX (−1); "ffffffffffffffff" → u64::MAX; "not-hex" → first 8 bytes of
// SHA-256 LE; 129 bytes → None; call_id_from_ring(-1) == u64::MAX
#[test] fn transitions_are_desktops()
// table over every (prev, ev, group, incoming) the Desktop functions name, e.g. direct: (None, LocalRinging) → Pending;
// (Pending, LocalHangup, incoming) → Declined; (Accepted, RemoteNotAccepted) → Accepted; (Declined, RemoteNotAccepted) → Declined;
// (Pending, RemoteNotAccepted) → Missed; (Pending, LocalRemoteHangup, incoming) → Missed; (Declined, LocalMissed) → Missed;
// direct Observed → None; group: (None, LocalStarted) → GenericGroupCall; (Missed, LocalStarted) → GenericGroupCall;
// (None, RemoteAccepted) → Joined; (Ringing, RemoteAccepted) → Accepted; (Accepted, any) → Accepted;
// (None, LocalRinging, outgoing) → OutgoingRing; group RemoteNotAccepted → None
#[test] fn call_timestamps_follow_transition_timestamp()
// none → ts; Accepted + RemoteAccepted → max; Accepted + LocalMissed → kept; Declined + RemoteNotAccepted → max; Pending → max
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core calls::`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: classify call messages and port Desktop's call status transitions`, with the trailers.

---

### Task 2: Call lines in the record and the view

**Files:**
- Modify:
  - `core/src/model.rs`:
    - `Message` L823: `call`;
    - `MessageRecord` L1913: `V10`; `const V9` L1951 → `V10`;
    - `encode_message` L2871 and the decoder L2941-3018;
    - `CallIndexRecord`;
    - `MessageView` L954 and its `From<&Message>` (`can_*` L1861-1869): `call`;
    - the version table L30.
  - `core/src/client/actions.rs` (`ERR_BAD_TARGET` L89) and `reply_target` (`core/src/client.rs` L968): refuse call lines.
  - `core/src/client.rs` `notification_outcome` L3739: `Nothing` for a call line.
- Test: `core/src/model.rs` tests, `core/src/client/tests/actions.rs`, `core/src/client/tests/compose.rs`, `core/src/client/tests/notify.rs`

**Interfaces:**
- Consumes: Task 1's `CallStatus`.
- Produces in `core/src/model.rs`:
  - `pub struct CallLine { pub call_id: u64, pub group: bool, pub video: bool, pub incoming: bool, pub status: CallStatus, pub creator: Option<String> }`. `creator` is the group creator's ACI string (≤ 64 bytes): the ringer, only on incoming group lines. `Debug` redacts `call_id` and `creator`.
  - `Message` gains `#[serde(skip)] pub call: Option<CallLine>`.
  - `MessageRecord::V10(Message)`, `const V10: u8 = 10`: the `V9` payload unchanged, then `Option<CallLineV10>`. The status is stored by declaration order.
    - Invariants, an error on write and read:
      - a call line has an empty body and no attachments (so no audio metadata), revisions, quote, ranges, reactions, `edited_at` or `index_ts`;
      - it is not deleted, and `outgoing == false`;
      - `status == MessageStatus::Read`;
      - `status` is consistent with `group` (direct: `Pending`/`Accepted`/`Missed`/`Declined`; group: any but `Pending`);
      - `creator` only when `group && incoming`.
    - `V9` and older decode with `call: None`. `encode_message` writes `V10`. The existing "V9 head is the V8 layout" test is kept, and a "V10 head is the V9 layout" test is added.
  - `pub(crate) const NS_CALLIDX: &str = "callidx"`. Key `"<conv id>/<call id decimal>"`. Value `CallIndexRecord::V1 { line_id: Option<String>, ts: u64, deleted: bool }`, where `ts` is the call-history timestamp (R7) and `deleted` is a tombstone (R4). A strict versioned record: no M1, and unknown versions are errors.
  - `MessageView` gains `#[serde(skip_serializing_if = "Option::is_none")] pub call: Option<CallView>`.
    - `CallView { group: bool, video: bool, incoming: bool, status: "pending" | "accepted" | "missed" | "declined" | "ringing" | "started" | "joined", creator_name: Option<String> }` (camelCase). `GenericGroupCall` and `OutgoingRing` serialize as `"started"`.
    - `creator_name` is filled by `with_member_names` (`receive.rs` L915; `names::member_name`, never an id).
    - The view of a call line has `can_react`, `can_edit` and `can_delete` false.
- Refusals:
  - a reply quoting a call line → `ERR_BAD_REPLY`;
  - a reaction, an edit or a delete for everyone → `ERR_BAD_TARGET` (`"bad target"`, in `ACTION_ERRORS` L159);
  - `notification_outcome` for a call line → `NotifyOutcome::Nothing`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn v10_roundtrips_call_lines_and_v9_reads_without_them()
// a direct missed video line and a group started line roundtrip; V9 fixture decodes call None; the V10 head is the V9
// layout; a call line with a body, an attachment, outgoing true, status Received, Pending on a group, or a creator on a
// direct line → error on write and read
#[test] fn call_index_record_is_strict()   // V1 roundtrip; unknown tag, trailing byte, M1 bytes → error
#[test] fn call_line_view_carries_only_fixed_fields() // JSON keys of `call` exactly group, video, incoming, status (+ creatorName); no callId anywhere; canReact/canEdit/canDelete false
// actions.rs / compose.rs / notify.rs
#[test] fn call_lines_take_no_reply_reaction_edit_or_delete()
#[test] fn call_lines_have_no_notification_text()   // notification_text(conv, line id, false) → None at every content level
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core v10_roundtrips call_index_record call_line_view call_lines_take_no call_lines_have_no`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: call-history lines as timeline records (MessageRecord V10, callidx)`, with the trailers.

---

### Task 3: Receiving calls: rings and lines

**Files:**
- Modify:
  - `core/src/accept.rs`: `RuleInput` L1119, `desktop_rule` L1139, `is_accepted` L1188.
  - `core/src/receive.rs`:
    - `Decrypted` L1603: `age_ms`, `to_pni`;
    - `handle` L2708: computes them; call messages skip `NS_UNPROCESSED` like typing (L2833-2846);
    - `process_content` L3008: `C::CallMessage` replaces the drop arm L3035-3038;
    - the group gate out of `on_typing` L3138-3176;
    - `on_data_payload` L3354: `group_call_update`;
    - `wipe_history` L3679: drops the chat's `callidx` entries;
    - a new `conversation_accepted_for_calls` beside `conversation_accepted` L314;
    - `conversation_for` L3971 (reused unchanged for chats not stored yet, R10);
    - `set_delivery_header_ms`, `take_call_ops`.
  - `core/src/calls.rs`: `Ring`, `Rings`, `RingOp`, `Batch`.
  - `core/src/model.rs`: `Event::CallRinging`, `Event::CallRingEnded`, `RingView`; `Event` is at L4108.
  - `core/src/client.rs`:
    - `Session` L1562: `rings`, `rings_wake`;
    - `serve` L7425-7560: the batch;
    - `note_typing` L7790: skips call lines;
    - `drop_blocked_rings` beside `drop_blocked_typers` L7600;
    - `ring_worker` beside `typing_expiry` L7683, joined in the worker `join5`s L7335-7349.
- Test: `core/src/accept/tests.rs`, `core/src/receive/tests.rs`, `core/src/client/tests/calls.rs`

**Interfaces:**
- Consumes: Tasks 1-2.
- Produces in `core/src/accept.rs`:
  - `RuleInput` gains `pub ignore_empty_convo: bool`. `desktop_rule` applies `isEmptyPrivateConvo` only when it is false (D `isConversationAccepted.dom.ts` L64-67).
  - `pub(crate) async fn is_accepted_with(store, me, conv_id, kind, sent, ignore_empty_convo: bool) -> Result<bool, CoreError>`. `is_accepted` = `is_accepted_with(.., false)`, unchanged for its callers.
  - In `receive.rs`: `pub(crate) async fn conversation_accepted_for_calls(store, me, conv, listed)`, the same as `conversation_accepted` with `ignore_empty_convo: true`.
- Produces in `core/src/calls.rs` (memory only; `Debug` prints counts):
  - `pub(crate) struct Ring { conv_id: String, call_id: u64, kind: RingKind, peer: Option<Aci>, group: Option<([u8; 32], i64)>, view: RingView, deadline_ms: u64 }` (local clock); `pub(crate) enum RingKind { Audio, Video, Group }`.
  - `pub(crate) enum RingOp { Start(Ring), End { conv_id: String, call_id: u64 } }`.
  - `pub(crate) struct Rings`: at most `MAX_RINGS = 16` (the oldest is dropped first and reported ended). Methods:
    - `apply(op, now_ms) -> Vec<Event>`: `Start` sets `deadline_ms = now + timeout` and emits `CallRinging`, unless that call already rings; `End` emits `CallRingEnded` only if it rang;
    - `due(now_ms) -> Vec<Ring>`, `next_due() -> Option<u64>`;
    - `take(conv_id) -> Option<Ring>`, `ringing() -> Vec<(String, Option<Aci>, Option<[u8; 32]>)>` (for the block check);
    - `clear_all() -> Vec<Event>`.
  - `pub(crate) struct Batch`: the ops of one receive batch, in envelope order. `apply(self, &mut Rings, now_ms) -> Vec<Event>`.
- Produces in `core/src/model.rs`:
  - `Event::CallRinging { conv_id: String, ring: RingView }`. `RingView { kind: "audio" | "video" | "group", ringer_name: Option<String>, others: Vec<String>, others_count: u32 }` (camelCase; `Debug` redacts names). For groups it holds the ringer's name, the first two other members' names in member order (not the ringer, not us; `names::member_name`), and how many others there are in all.
  - `Event::CallRingEnded { conv_id: String }`.
- Receiver plumbing:
  - `serve` calls `s.receiver.set_delivery_header_ms(header)` before each `handle`, with the parsed `X-Signal-Timestamp` only (not the fallback `ts`). `handle` sets `d.age_ms = calls::message_age_ms(header, env.server_timestamp)` and `d.to_pni = scope == Scope::Pni`.
  - `take_call_ops() -> Vec<RingOp>` is taken after each `handle`, as `take_typing_seen` is. It is dropped when `handle` fails.
- Receive rules (`Receiver::on_call_message(&self, d, cm) -> Result<Vec<Event>, CoreError>`). Blocked senders were dropped before (`is_blocked_content`). From our own ACI only `GroupResponse` counts.
  - **Offer** from a contact. Its chat is the stored one, or for a known contact the one `conversation_for` gives (R10). A stranger with no stored chat: nothing. The line is direct, incoming, video from the offer type, at `ts = d.received_ms`. If the call already has a `callidx` entry: nothing. Otherwise:
    - unaccepted (`conversation_accepted_for_calls`): a Missed line, but nothing at all when `d.to_pni` (R5);
    - `expired(d.age_ms)`: a Missed line;
    - else: a `Pending` line and `RingOp::Start` (`RING_TIMEOUT_MS`).
  - **Hangup** (R8): the line of (sender's chat, call id), if any.
    - `Declined` naming our device is ignored entirely.
    - Otherwise the line follows `transition`, and `RingOp::End` is queued:
      - `Normal` → `LocalRemoteHangup`;
      - `Accepted` → `LocalAccepted`;
      - `Declined` → `LocalMissed`;
      - `Busy` → `LocalMissed`;
      - `NeedPermission` → `LocalRemoteHangup`, as `Normal` (RR `call_fsm.rs` L697-701: "unexpected, mostly like normal"). (Corrected in Task 4.)
  - **GroupRing** from a contact. The group is found through `NS_GROUPIDX` (hex of `group_id`). It passes the gate shared with `on_typing` (stored state, member, ringer a member, not terminated, announcements-only → admin), plus not blocked (`blocked.group_blocked`) and accepted for calls. Its conversation is the stored one or `conversation_for`'s (R10; the group record is required by the gate). Failing any: nothing.
    - Not cancelled, not expired: `RingOp::Start` (`GROUP_RING_TIMEOUT_MS`) whatever line the call has (CS L3757-3801), and the line event `LocalRinging` (a new `Ringing` line: group, incoming, creator = ringer, `ts = d.received_ms`; a creator-less "started" line turns `Ringing` and takes the ringer). (Corrected in Task 3 fix round 1.)
    - Not cancelled but its id was cancelled before: no ring, the line event `LocalStarted`.
    - Cancelled or expired: `note_cancelled(ring_id)`, the line event `LocalMissed`, `RingOp::End`.
    - The cancelled ids are `Receiver` memory, the last 64.
  - **GroupResponse** only from our own ACI (another device): `note_cancelled`, `RingOp::End`. RingRTC names us as the ringer (RR `call_manager.rs` L2068-2082) and Desktop keeps only Missed (CS L3803-3810): `Accepted` → `LocalStarted`; `Declined` and `Busy` → `LocalMissed`, with us as the ringer. A line of another ringer stays as it is (CD "ringerId must be same", L673-678, caught at L1090-1097); a creator-less `GenericGroupCall` line turns outgoing (L684-690); with no line, an outgoing line from our ACI (no creator) is created: `GenericGroupCall` or `Missed`. Every group ring update carries its ringer (the sender), and one whose ringer differs from the line's known ringer leaves the line. (Corrected in Task 3 fix round 1.)
  - **groupCallUpdate** in an incoming group `DataMessage`, checked before `payload` (it is never stored as a message), after `first_delivery`. Its call id comes from `call_id_from_era`:
    - no line yet: created only when the group passes the gate, is accepted for calls, and (announcements-only →) the sender is an admin, in its stored or new conversation (R10). It is `GenericGroupCall`, incoming, creator `None`, `ts = dm.timestamp`;
    - with a line: only an earlier `ts` replaces the `callidx` timestamp.
  - Every line write:
    - raises the conversation's `last_ts` to `max(last_ts, line ts)`, leaves `unread` alone and un-hides it as a message does (R2);
    - gives a new line the conversation's timer and `expires_at` (R6);
    - for a new outgoing line, writes the `sentin` flag (acceptance);
    - stores a conversation that was not stored yet (R10), as `store_message` does;
    - emits `MessageUpdated` for an update or `MessageAdded` for a new line, plus `ConversationUpdated`;
    - goes through `put_message` and `callidx` in the envelope's commit.
- Produces in `core/src/client.rs`:
  - `serve` keeps a `calls::Batch` beside `typing::Batch`. After the commit and the event emits, it applies the batch to `s.rings`, emits the ring events, and bumps `s.rings_wake`. A block of the batch then calls `drop_blocked_rings`.
  - `note_typing` skips a `MessageAdded` whose message has `call`.
  - `async fn ring_worker(&self, s: &Session<B>, sink: &EventSink, ended: &Signal)`:
    - It waits for `next_due` or a `rings_wake` pulse, as `typing_wait` does.
    - For each due ring, under the ACI and then the persist lock (as `sweep_once` L6245-6300), its line goes `LocalMissed` (a group ring also `note_cancelled`). After `commit_then` it emits `MessageUpdated`, `ConversationUpdated` and `CallRingEnded`.
    - When `ended` fires (end of the connection, lock), `clear_all()` emits `CallRingEnded` for each ring and leaves the lines as they are.
  - `async fn drop_blocked_rings(&self, s, sink)`: ends the rings whose peer or group the stored block lists now hide. Reads only.

- [ ] **Step 1: Write the failing tests** (`accept/tests.rs`; `receive/tests.rs` with the existing peer helpers; `client/tests/calls.rs` with the fake clock and the `client/tests/typing.rs` harness)

```rust
#[test] fn empty_direct_chat_is_not_accepted_for_calls()   // is_accepted_with(.., true) false, is_accepted true; empty group with profile sharing true both ways
#[test] fn an_offer_rings_and_records_a_pending_line()   // CallRinging{kind video} after the commit; line Pending incoming video, status Read; conv last_ts raised, unread 0
#[test] fn a_burst_after_unlock_gives_missed_lines_and_no_ring()   // Review Focus 5: age 61 s (header vs serverTimestamp) → Missed, no CallRinging; its later hangup keeps Missed; a Pending line's hangup in a later batch → Missed
#[test] fn hangups_end_the_ring_as_ringrtc_reports_them()
// Normal → Missed; Accepted(2) → Accepted; Declined(2) → Missed; Declined(our device) → still ringing, Pending; Busy(3) → Missed
#[test] fn replays_and_reordering_keep_one_line_with_desktops_status()   // Review Focus 1: offer twice, hangup twice, hangup first, Accepted then Normal
#[test] fn forged_call_signals_are_ignored()                              // Review Focus 1
#[test] fn a_message_request_gets_a_missed_line_and_no_ring()            // Review Focus 2: stored unaccepted chat and stored empty direct chat → Missed, no ring, still a request; to our PNI → nothing
#[test] fn a_known_contact_without_a_chat_rings_and_gets_the_chat()       // Review Focus 2, R10: system contact / profile sharing, no conv record → ConversationUpdated (titled), Pending line, CallRinging
#[test] fn a_stranger_without_a_chat_leaves_nothing()                      // Review Focus 2, R10: no contact trust, no conv record → no conversation stored, no line, no event
#[test] fn a_group_ring_needs_the_group_record()                           // R10: a group with record and state but no conv record → chat stored, Ringing line; no group record → nothing
#[test] fn blocked_callers_leave_nothing_and_a_block_ends_their_ring()   // Review Focus 3: blocked sender / group → nothing; a block sync in the same batch after the offer → CallRingEnded
#[test] fn group_rings_ring_once_and_end_by_cancel_response_or_timeout()  // Review Focus 4
// ring → Ringing + RingView{ringer, others ≤ 2, count}; ringer cancel → Missed; own-ACI response Accepted → Accepted;
// another ACI's response → ignored; timeout after 60 s (fake clock) → Missed + CallRingEnded; non-member, left,
// terminated, non-admin in announcements-only, unaccepted → nothing
#[test] fn a_cancelled_ring_id_records_a_started_line_and_never_rings()  // Review Focus 4
#[test] fn group_call_update_creates_a_started_line_once()
// accepted group → line started, creator None, never a stored message; a later ts → unchanged; an earlier ts → callidx ts moved, line id kept; unaccepted → none
#[test] fn call_lines_clear_no_typer()   // a typer's STARTED, then a Missed line from the same sender in the batch → still typing
#[test] fn a_direct_ring_times_out_after_sixty_seconds()
#[test] fn lock_drops_rings_and_keeps_lines()   // Review Focus 5: CallRingEnded for each, line Pending, no PUT
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core empty_direct_chat_is_not an_offer_rings a_burst_after hangups_end replays_and forged_call a_message_request a_known_contact_without a_stranger_without a_group_ring_needs blocked_callers group_rings a_cancelled_ring group_call_update call_lines_clear a_direct_ring lock_drops_rings`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Facts §12.5: the receive rules, with R10 recorded as DIFFERS (Desktop: no conversation → ignored, CS L3457-3461, L3883-3889, L3697-3701; signal-web stores fewer conversations than Desktop, which has one for every contact it learned of, so a known contact's chat is created instead).
- [ ] **Step 4: Run** the step 2 command and the core checks; the existing typing tests must still pass. Expected: PASS.
- [ ] **Step 5: Commit** `core: incoming call notices, rings and call-history lines`, with the trailers.

---

### Task 4: Calls from the phone: `CallEvent` and `CallLogEvent`

**Files:**
- Modify: `core/src/receive.rs` (`on_sync_message` L3488: `Content::CallEvent`, `Content::CallLogEvent`; a new `conv_of_call_peer`, which reads the store and so stays out of the pure `calls.rs`), `docs/protocol/signal-facts.md` (§12.6)
- Test: `core/src/receive/tests.rs`

**Interfaces:**
- Consumes: Tasks 1-3 (`RingOp::End`, the line write rules).
- Produces: `Receiver::on_call_event(&self, ev: &sp::sync_message::CallEvent) -> Result<Vec<Event>, CoreError>`. It is accepted only from our own other devices (the existing check at the top of `on_sync_message`).
  - Conversation (`conv_of_call_peer`):
    - `AUDIO_CALL`/`VIDEO_CALL`: `conversation_id` is 16 bytes and an ACI that is not ours; its stored direct conversation, or for a known contact (accepted for calls) the one `conversation_for` gives (R10);
    - `GROUP_CALL`: 32 bytes found in `NS_GROUPIDX`, with a stored group record; its stored conversation or `conversation_for`'s (R10);
    - `AD_HOC_CALL`, `UNKNOWN_TYPE`, an unknown direction or event, a missing `call_id` or `timestamp`, a stranger, or a group with no record: dropped (R10).
  - Events: `ACCEPTED` → `RemoteAccepted`; `NOT_ACCEPTED` → `RemoteNotAccepted`; `OBSERVED` → `RemoteObserved`; `DELETE` removes the line (`MessageRemoved`) and writes the tombstone.
  - A tombstoned call id is never recreated.
  - A stored line whose `video`/`group` or `incoming` differs from the event is left alone, except a group line with no creator, which may turn outgoing.
  - A missing line is created with the event's `timestamp` (R7) and `incoming` from `direction`. An outgoing group line has no creator.
  - `callidx.ts` follows `transition_ts`.
  - A ringing call ends (`RingOp::End`, R9).
- Produces: `Receiver::on_call_log_event(&self, ev: &sp::sync_message::CallLogEvent) -> Result<Vec<Event>, CoreError>`.
  - `CLEAR` finds the target:
    - with `call_id` and `conversation_id`: that call's `callidx` entry;
    - with `conversation_id` only: that chat's entry with the newest `ts <= timestamp`;
    - else: any chat's entry with the newest `ts <= timestamp`.
    - No target: nothing.
  - It then deletes every non-tombstoned line in every conversation whose `callidx.ts <=` the target's `ts` (a `list_with` over `NS_CALLIDX`). Each gets a tombstone and a `MessageRemoved`.
  - Other types are no-ops (Desktop's calls-tab and unsupported cases).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn call_events_from_the_phone_create_and_update_lines()
// outgoing VIDEO ACCEPTED, no line → "accepted" outgoing line at the event's timestamp, sentin flag set; incoming AUDIO
// NOT_ACCEPTED on a Pending line → Missed; on a Declined line → Declined; GROUP ACCEPTED on Ringing → Accepted;
// GROUP NOT_ACCEPTED → ignored; VIDEO event on an audio line → ignored; outgoing GROUP on a groupCallUpdate line → turns outgoing
#[test] fn a_call_event_for_a_ringing_call_ends_the_ring()
#[test] fn delete_removes_a_line_for_good()        // DELETE → MessageRemoved; a later ACCEPTED, offer or hangup for that call → nothing
#[test] fn clear_removes_every_line_up_to_the_target()
// lines at ts 10, 20, 30 in two chats; CLEAR with timestamp 25 (no call id, no peer) → 10 and 20 removed, 30 kept;
// tombstones written; CLEAR with a peer only picks that chat's target; MARKED_AS_READ and CLEAR_IN_CONVERSATION change nothing
#[test] fn call_events_from_others_or_for_unknown_peers_are_dropped()   // from a contact, from this device, our own ACI as peer, AD_HOC, a stranger with no chat, a group with no record
#[test] fn a_call_event_for_a_known_contact_without_a_chat_creates_it()   // R10: outgoing AUDIO ACCEPTED to a system contact with no conv record → chat stored, outgoing line
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core call_events_from a_call_event_for delete_removes clear_removes`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: call history from the phone's CallEvent and CallLogEvent syncs`, with the trailers.

---

### Task 5: Decline, as a linked Desktop declines

**Files:**
- Create: `core/src/send/call.rs`
- Modify:
  - `core/src/send.rs`: `pub(crate) mod call;` at L1660;
  - `core/src/client.rs`: a new `decline_call`;
  - `core/src/wasm/mod.rs`: a new `declineCall`;
  - `docs/protocol/signal-facts.md` §12.7.
- Test: `core/src/client/tests/calls.rs`

**Interfaces:**
- Consumes: Tasks 1-3 (`Rings::take`, the line transition and write rules).
- Produces in `core/src/send/call.rs`:
  - `pub(crate) async fn send_call_message(&self, dest: &Aci, cm: sp::CallMessage, urgent: bool, now_ms: u64) -> Result<(), CoreError>`.
    - To a contact: like `send_direct_typing` (`send/typing.rs` L120-175). The sealed inputs are read before the ACI lock, and the message goes through `deliver` (`send.rs` L1105: sealed when possible, else identified), under `not_urgent()` (L900) unless `urgent`. The contact is re-checked not blocked under the lock.
    - To our own ACI: `send_to(own, …, true)` (L1045); having no other device is fine.
    - The timestamp is `next_ts(now_ms)`. Nothing is stored and there is no sync transcript.
  - `pub(crate) async fn send_call_event_sync(&self, ev: sp::sync_message::CallEvent, now_ms: u64) -> Result<(), CoreError>`: a padded `SyncMessage { call_event }` to our own ACI, like `request_sync` (L932), `urgent: false`. Having no other device is fine.
- Produces in `core/src/client.rs`: `pub async fn decline_call(&self, conv_id: &str) -> Result<(), CoreError>`.
  - It takes the ring for `conv_id` (`Rings::take`) and emits `CallRingEnded` at once. With none, it is `perr("no call")`. A peer or group that is now blocked also gives `"no call"`, with nothing sent.
  - **Direct:**
    - send `CallMessage { hangup: { id: call_id, type: HANGUP_NORMAL, device_id: 0 } }` to the peer, `urgent: false`;
    - then the line → `LocalHangup`, persisted and committed;
    - only if it is now `Declined` (an `Accepted` line stays `Accepted`): `send_call_event_sync(CallEvent { conversation_id: peer ACI bytes, call_id, timestamp: callidx ts, type: AUDIO_CALL | VIDEO_CALL, direction: INCOMING, event: NOT_ACCEPTED })`.
  - **Group:** send `CallMessage { opaque: { data: RingRTC CallMessage { ring_response: { group_id, ring_id, type: DECLINED } }, urgency: HANDLE_IMMEDIATELY } }` to our own ACI, `urgent: true`, and `note_cancelled(ring_id)`. The line is not changed and no sync is sent (Desktop).
  - A failed send leaves the line unchanged, and the ring stays ended: the bar does not come back. A failed sync after a sent hangup is not an error (DIFFERS: Desktop's job queue retries it).
  - Errors are fixed strings only: `"no call"`, `"locked"`, `"send failed"`.
- Produces in `core/src/wasm/mod.rs`: `#[wasm_bindgen(js_name = declineCall)]` taking `convId` and returning a `Promise`. It resolves `null` or rejects with exactly one of those three strings.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn declining_a_direct_call_sends_desktops_hangup_and_sync()
// the PUT to the peer decodes to Content{callMessage{hangup{id, type 0, deviceId 0}}}, no destinationDeviceId, urgent false;
// the line is Declined; the sync to our ACI decodes to CallEvent{16-byte peer, callId, AUDIO_CALL, INCOMING, NOT_ACCEPTED, ts}
#[test] fn declining_a_group_ring_tells_only_our_devices()
// one PUT to our own ACI: callMessage.opaque.data decodes (subset proto) to ring_response{group_id, ring_id, DECLINED},
// urgency HANDLE_IMMEDIATELY, urgent true; no PUT to group members; the line unchanged; no CallEvent; the same ring id never rings again
#[test] fn decline_twice_or_after_answer_sends_at_most_one_hangup()
// second decline → "no call", no second PUT; Accepted hangup first, then decline → "no call", line Accepted;
// Accepted hangup handled while the decline's PUT is in flight → line Accepted, no CallEvent sync
#[test] fn decline_after_a_block_sends_nothing()   // Review Focus 3
#[test] fn a_failed_hangup_keeps_the_line_and_ends_the_ring()
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core declining_ decline_twice decline_after_a_block a_failed_hangup`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the core checks. Expected: PASS.
- [ ] **Step 5: Commit** `core: decline a call from this linked device as Desktop does`, with the trailers.

---

### Task 6: The UI: bar, marker, notification and lines

**Files:**
- Modify:
  - `ui/src/core/signal_web_core.d.ts`: `declineCall`;
  - `ui/src/protocol.ts`: `CallView` in `Message`, `RingView`, `parseCoreCallRinging`/`parseCoreCallRingEnded` (beside `parseCoreTyping` L2435), ViewUpdate and WorkerEvent `ringing`, RendererAction and ShellCommand `declineCall`, WorkerEvent `declineFailed`;
  - `ui/src/worker-logic.ts` (`onCoreEvent` L820):
    - core `callRinging`/`callRingEnded` → ring map → `ringing` event;
    - no `postIncoming` for a message with `call` (L863);
    - `declineCall`;
    - the map is cleared with the generation;
  - `ui/src/shell-app.ts` (beside `typing` L1770):
    - forwards `ringing` with known ids only, on the chats screen;
    - hands each list to `notifier.setCalls`;
    - `declineCall` passes only for a chat in the last list;
    - lock teardown;
  - `ui/src/notifier.ts`: `CALL_TEXT`, `CALL_TAG`, `setCalls`;
  - `ui/src/renderer/main.ts`: the app-wide bar at the top level of the chats screen (R14), the row marker, the Ctrl/Alt+Shift+D shortcut, call lines in the timeline, no actions on them (`actionsFor` L3042);
  - `ui/src/renderer/render.ts`: `renderCallBar`, `renderCallLine`, and `renderConversationRow` L1563 gains `ringing`;
  - `ui/src/renderer/texts.ts`: `CALL_TEXT_UI`, `callLineText`, `groupRingText`;
  - `ui/src/renderer/renderer.css`: the desktop rules, plus `:root[data-layout="tablet"]` and `:root[data-layout="phone"]` rules (the phone-and-tablet block's prefix convention, L1003-1005);
  - `docs/protocol/signal-facts.md` §12.8.
- Test: `ui/test/{protocol,worker,shell,notifier,render,layout}.test.mjs`

**Interfaces:**
- Consumes: Tasks 2-5 (`CallView` JSON, the events, `declineCall`).
- Produces in `ui/src/protocol.ts`:
  - `export interface CallView { group: boolean; video: boolean; incoming: boolean; status: "pending" | "accepted" | "missed" | "declined" | "ringing" | "started" | "joined"; creatorName?: string }`, checked exactly. A message with `call` has an empty `body`, no attachments, quote, ranges or reactions, and is not deleted; otherwise it is invalid.
  - `export interface RingView { convId: string; kind: "audio" | "video" | "group"; ringerName?: string; others?: string[]; othersCount?: number }`. Names are ≤ `LIMITS.memberName` (L1057), `others` ≤ 2, and the group fields appear only with `kind: "group"`.
  - ViewUpdate and WorkerEvent `| { t: "ringing"; calls: RingView[] }`: the full list, ≤ 16, no duplicate `convId`.
  - RendererAction and ShellCommand `| { t: "declineCall"; convId: string }`.
  - WorkerEvent `| { t: "declineFailed"; convId: string; code: "no call" | "locked" | "send failed" }`, forwarded as a ViewUpdate.
- Produces in `ui/src/notifier.ts` (`Notifier` L137):
  - `export const CALL_TEXT: NotifyText = Object.freeze({ title: "Signal", body: "Incoming call" })`;
  - `export const CALL_TAG = "signal-web-call"`, apart from `NOTIFY_TAG` L14;
  - `setCalls(convIds: readonly string[]): void`. Only while enabled, with permission granted, and `env.hidden()` (Desktop shows none while active; focus is not tracked, as for messages):
    - it shows `CALL_TEXT` under `CALL_TAG` when an id is new since the last list, whatever the content level, outside the message window (R11);
    - it closes it when the list is empty;
    - a click opens the newest ringing chat, as a message notification does.
- Produces in `texts.ts`:
  - `CALL_TEXT_UI = { incomingVoice: "Incoming voice call", incomingVideo: "Incoming video call", decline: "Decline", answerOnPhone: "Answer on your phone", marker: "Incoming call" }`;
  - `export function callLineText(v: CallView): string`: Desktop's mapping (Researched values; R3 for groups);
  - `export function groupRingText(r: RingView): string`: the five `incomingGroupCall__ringing-*` strings by `othersCount` (0, 1, 2, 3, more), with `remaining = othersCount − 2` and "1 other" / "# others".
- Produces in `render.ts`:
  - `renderCallBar(r: RingView, c: Conversation, picture: string | null, onDecline: () => void, doc): HTMLDivElement`. Text nodes only. It builds Desktop's structure (R14):
    - `div.call-bar` with `role="status"`, holding `div.call-bar-inner`;
    - `renderAvatar` (48 px) of the ringing chat;
    - `span.call-title`: `conversationTitle(c)`;
    - `span.call-text`: `CALL_TEXT_UI.incomingVoice`/`incomingVideo`, or `groupRingText(r)`;
    - the muted hint `span.call-hint` "Answer on your phone";
    - `button.call-decline`: on desktop and tablet a round icon button (`aria-label` and `title` "Decline", phone-down glyph `aria-hidden`); on phone it also shows the text "Decline" (the CSS decides, the DOM is the same).
  - `pickRing(calls: readonly RingView[]): RingView | null`: the first direct ring, else the first group ring (Desktop `getRingingCall`).
  - `renderCallLine(m: Message, now: number, doc): HTMLDivElement`: `div.call-line` with an icon (missed/declined use the missed variant; a video or phone glyph, `aria-hidden`), `callLineText` and `formatTime(m.ts, now)` (L163).
  - `renderConversationRow(…, typing = false, ringing = false)`: with `ringing`, a `span.call-marker` (`aria-label` "Incoming call", a phone glyph) leads the second row, before the typing dots or the kind. In Note to Self it is never shown.
- main.ts:
  - One bar for the whole app (R14):
    - Where: a slot that is a direct child of the chats screen, outside `.side` and `.pane`, so it shows whatever chat is open (or none) and on the chat list in the phone layout.
    - What: `pickRing` of the last `ringing` list, or nothing; it is redrawn on each `ringing` update and on its chat's `conversations` update.
    - Decline: a click, or Ctrl/Alt+Shift+D (also with the composer focused, as Desktop; only while a bar is shown), sends `{ t: "declineCall", convId }` and disables the button until the next `ringing` update.
    - The bar adds no back-chain level and takes no focus when it appears.
  - Layout (`renderer.css`):
    - desktop: Desktop's `IncomingCallBar` values (R14): `position: fixed; top: 22px`, centred, `max-width: 600px`, `height: 70px`, `border-radius: 8px`, `#3b3b3b`, white text, a 40 px `#f44336` round Decline, and the 0.2 s slide-in (none under `prefers-reduced-motion`);
    - tablet: the same look, with 48 px touch targets;
    - phone: Android's heads-up call card, a top card inset 8 px, full width, with the Decline button labelled.

    The bar is sized in px or %, never by the viewport (`layout.test.mjs` `renderer_sizes_nothing_by_the_viewport`), and covers the top of the content without moving it.
  - A message with `call` renders `renderCallLine`, with no "…" menu, long-press sheet, swipe reply, reactions or quote. `entriesOf` gives `[]`, and `actionsFor` gives `{}`.
  - A `declineFailed` shows `ACTION_TOAST.error` (`texts.ts` L263).

- [ ] **Step 1: Write the failing tests**

```js
// protocol.test.mjs
test("call_views_and_rings_are_exact", ...)
// a message with call and a body → null; status "busy" → null; ringing with 17 calls, a duplicate convId, others of 3,
// ringerName on an audio ring → null; declineCall with an extra key → null; core callRinging with a callId key → null
// worker.test.mjs
test("ring_events_become_one_full_ringing_list", ...)  // callRinging a, b → calls [a, b]; callRingEnded a → [b]; lock → []
test("call_lines_never_notify_or_send_receipts", ...)  // Review Focus 5: messageAdded with call (incoming, missed) → no incoming post
// notifier.test.mjs
test("a_call_notification_is_always_anonymous", ...)   // Review Focus 5
// content "message" still shows { title "Signal", body "Incoming call" } with tag "signal-web-call"; none while visible;
// setCalls([]) closes it; a message window in progress does not delay it; a message notification does not replace it
// shell.test.mjs
test("decline_passes_only_for_a_ringing_known_chat", ...)   // Review Focus 2
test("lock_while_ringing_clears_the_bar_and_the_notification", ...)   // Review Focus 5: renderer gets ringing [], notification closed
// render.test.mjs
test("bar_shows_desktops_text_decline_and_the_hint_without_sound", ...)
// audio ring → title, "Incoming voice call", "Decline" (aria-label), "Answer on your phone"; the bar holds no <audio>/<video>;
// group ring with othersCount 4 → "Ann is calling you, Bo, Cy, and 2 others"; click → sent { t: "declineCall", convId }
test("one_bar_for_the_whole_app", ...)
// R14: a ring for chat B shows the bar with chat A open, with no chat open, and on the phone chat list; the bar is outside
// .side and .pane; rings [group g, direct d] → the bar shows d (pickRing); d ends → g; Ctrl+Shift+D with the composer
// focused → declineCall for the shown ring; no ring → Ctrl+Shift+D does nothing
// layout.test.mjs
test("call_bar_uses_desktops_geometry_and_androids_card_on_phone", ...)
// .call-bar: position fixed, top 22px; .call-bar-inner max-width 600px, height 70px, border-radius 8px;
// :root[data-layout="phone"] .call-bar: top 8px, the inner card full width; no vh/vw anywhere
test("ringing_rows_get_the_marker_and_lose_it_when_it_ends", ...)
test("call_lines_read_like_desktop_and_take_no_actions", ...)
// table: every CallView combination → callLineText per the Researched values; a line has no .msg-actions and long press does nothing
```

- [ ] **Step 2: Run** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/worker.test.mjs ui/test/notifier.test.mjs ui/test/shell.test.mjs ui/test/render.test.mjs ui/test/layout.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Facts §12.8: the UI rulings R1 to R3, R11 and R14, and the copy table.
- [ ] **Step 4: Run** the step 2 command and all checks, including `scripts/check-sinks.sh`. Expected: PASS.
- [ ] **Step 5: Commit** `ui: app-wide incoming call bar, chat marker, anonymous call notification and call-history lines`, with the trailers.
