# Typing indicators Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Signal-web shows when a contact or group member is typing, and tells chats when the owner types, as Signal Desktop does:
- an animated typing bubble at the bottom of the open chat, with the typers' avatars in groups;
- the typing animation in the chat-list row;
- sends STARTED/STOPPED as online-only messages with Desktop's timings;
- all of this only while the account's "Typing indicators" setting (AccountRecord `typingIndicators`) is on.

**Architecture:**
- **Core:** a new `core/src/typing.rs` holds two pure, clock-driven state machines, `Incoming` (who is typing where, with expiry) and `Outgoing` (Desktop's send throttle). Both live in memory in the `Session` and are never stored.
  - `Receiver` validates each `TypingMessage` (drop rules) and queues a `TypingSeen`. It does not write the plaintext to `unprocessed`, and it keeps no state of its own.
  - After the batch commit, `serve` applies the queued `TypingSeen`s to `Incoming`. It also clears a typer whose message just arrived. Changes come out as `Event::Typing`.
  - A new `typing_worker` per connection sleeps until the next deadline. It expires typers, and it sends `Outgoing`'s pending STARTED/STOPPED through `Sender::send_typing`. The send is online-only and `urgent: false`, sealed when possible. Groups use stored state only, through the existing sender-key fan-out.
- **Setting:** the trimmed storage proto gains `typingIndicators = 8`. The storage sync stores it as `client/storage-typing`, next to the pins and in the same commit. The existing Configuration sync handler also stores its `typingIndicators` (field 3) there when present. The last one received wins, as Desktop's single `typingIndicators` item. The default is off. Turning it off clears every incoming typer, and no STARTED goes any more. A STARTED already out still gets its one STOPPED at the pause, as Desktop.
- **UI:**
  - The worker forwards `typing` updates, strictly parsed. They never notify.
  - The shell passes them on for known chats only. Going the other way, it passes the renderer's `composing` report only for the open chat, and at most one every 300 ms.
  - The renderer draws the bubble and the row animation with `el` and text nodes only.

**Tech Stack:** Rust core (prost, libsignal, futures), TypeScript (worker, shell, renderer), CSS, Node tests (linkedom), headless Chrome e2e.

**Spec:** `docs/superpowers/specs/2026-12-28-typing-indicators-design.md` (approach 1, core-driven).

## Global Constraints

- **Security:** maximum security. The renderer gets no new HTML sink. The only new data it gets is `{t:"typing", convId, sender, on}`, and the only new thing it sends is `{t:"composing", convId, hasText}`. It never decides what is sent: the core owns every timer and every send. All new DOM goes through `el` and text nodes. `scripts/check-sinks.sh` stays green.
- **Nothing about typing is persisted.**
  - No typing plaintext goes to `unprocessed`.
  - Typing creates no conversation, message, action-queue entry, `Failed` record or sync transcript.
  - The only stored item is the setting: `client/storage-typing`, a `V1`-tagged `bool`, decoded strictly.
- **Bounds:**
  - `MAX_TYPING = 64` incoming entries (conversation, sender, device). When full, a new typer is ignored, and existing ones refresh as usual. Why 64: Desktop shows 3 avatars and "+N" (TypingBubble L19), so 64 covers any real chat. INFERRED.
  - At most `MAX_TYPING` queued `TypingSeen` per receive batch.
  - `MAX_TYPING_OUT = 8` chats in `Outgoing`.
  - Renderer: at most 32 typers per chat and 64 chats. Past that, a new typer is dropped.
- **Typing never notifies:** no `incoming` post, no badge, no unread change.
- **Timings (Desktop, exact):**
  - receive timeout `TYPING_TIMEOUT_MS = 15_000`;
  - send refresh `REFRESH_MS = 10_000`;
  - send pause `PAUSE_MS = 3_000`;
  - bump throttle `BUMP_THROTTLE_MS = 300`.
- **Flags (Desktop, exact):**
  - 1:1 `PUT /v1/messages/{sid}` with `"online": true, "urgent": false`;
  - group `PUT /v1/messages/multi_recipient?ts=…&online=true&urgent=false`;
  - a sender key distribution message sent for a typing send goes `online: false`, `urgent: false`.
- **Owner rulings (2026-12-28, "Desktop wins"):**
  - no STOPPED on send;
  - clearing the composer or leaving the chat sends no STOPPED at once; it comes at the 3 s pause;
  - the chat-list row shows the animated dots, no text;
  - the setting is read from the AccountRecord and from the Configuration sync (field 3);
  - setting turned off while our STARTED is out: that one STOPPED still goes at the pause, and nothing else is sent while it is off;
  - a `groupId` that is not 32 bytes is dropped, never shown in the 1:1 chat (security; DIFFERS).
- **Copy (Desktop `_locales/en/messages.json`, exact):**
  - `"Typing animation for this chat"` (`icu:typingAlt` L1305-1308), the title and `aria-label` of every animation;
  - `"{count} other is typing."` / `"{count} others are typing."` (`icu:TypingBubble__avatar--overflow-count` L12114-12117), the overflow avatar's `aria-label`;
  - `"+N"`, the overflow avatar's text (Android `ConversationTypingView__plus_d` L819).
- **Desktop wins:** Signal-Desktop `2ad75a9dd52da7ff64b042232400183c406ed4a3`; Signal-Android `c05596c69b6af86bd7383ff32c30090f6d80d0d2` for the phone layout. Facts go into `docs/protocol/signal-facts.md` as a new **§11 Typing indicators** (before "Design deltas"), marked CONFIRMED (file:line) / INFERRED / DIFFERS. §7.4 "Records read" is amended.
- **Locks:** typing state is in `RefCell`s and is never held across an `.await`. Sends take the ACI lock as other sends do, and a group's send lock. No network under the persist lock.
- **Redaction:** no ACI, conversation id or key appears in errors, logs or `Debug`. `TypingSeen`, `Incoming` and `Outgoing` print counts only.
- **Tests:** node tests run with `--test-concurrency=1`, one Chrome at a time. Rust client tests run `on_big_stack` like their neighbours, with `FakeClock::advance` for every timer.
- **Checks (repo root), every task:**
  - `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked`;
  - when `ui/` changed: `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh`;
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`.
- **Commits:**
  - Test first, then commit by path (never `git add -A`). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`

### Researched values

Desktop files are at `2ad75a9`, fetched from raw.githubusercontent.com on 2026-12-28. "conv" is `ts/models/conversations.preload.ts`; "bg" is `ts/background.preload.ts`; "MR" is `ts/textsecure/MessageReceiver.preload.ts`.

| Value | Source |
|---|---|
| signal-web drops typing today: `process_content` `_ => Ok(vec![])` ("Typing, calls, null, stories…") | `core/src/receive.rs` L2924-2926; test `typing_is_ignored` `core/src/receive/tests.rs` L680-698 |
| Pinned proto has it: `Content.typingMessage = 6`; `TypingMessage { optional uint64 timestamp = 1; optional Action action = 2 (STARTED 0, STOPPED 1); optional bytes groupId = 3 }` | `core/proto/SignalService.proto` L114, L476-485 |
| signal-web sends `"online": false`, `urgent` from `not_urgent`; group `online=false&urgent=true` | `core/src/send.rs` L1486-1488; `core/src/send/group.rs` L35, L1885 |
| `AccountRecord.typingIndicators = 8` (`bool`) | Desktop `protos/SignalStorage.proto` L198, L280 |
| Storage merge: `if (typeof typingIndicators === 'boolean') put('typingIndicators')`, which is always the case for a decoded record. Default `false` | `ts/services/storageRecordOps.preload.ts` L1946-1948; `ts/util/Settings.dom.ts` L9-11 |
| Also from the Configuration sync (field 3) when it is a boolean | bg L2470-2501 (L2494-2496); `SignalService.proto` L652 |
| signal-web already parses the Configuration sync (our own other devices only), storing `readReceipts` | `core/src/receive.rs` L3245-3261 |
| Receive: drop when the setting is off. Group: not found → drop; we are not a member → drop; sender not a member → drop. Terminated → drop; blocked conversation → drop; blocked sender → drop | bg `onTyping` L2503-2593 (L2509-2512, L2536-2559, L2562-2585) |
| Receive: typing timestamp ≠ envelope timestamp → drop. Sender must be an ACI with a device. A `groupId` that is not 32 bytes logs and falls back to the direct chat | MR L2699-2702, L2919-2973 (L2927-2938, L2950-2957) |
| `notifyTyping`: our own (`fromMe`) ignored. Unknown sender → ignored. Announcement-only group and sender not an admin → ignored; terminated → ignored. Token `senderId.senderDevice`; STARTED (re)arms a **15 s** timer; a change notifies only on state change | conv L6191-6267 (L6199-6202, L6214-6222, L6224, L6233-6249) |
| A message from the typer clears its token | conv `onNewMessage` L1606-1624 |
| UI keys typers by sender, ordered by the first STARTED | `ts/util/getConversation.preload.ts` L88-94 |
| Send: `throttledBumpTyping = throttle(bumpTyping, 300)`. `bumpTyping`: setting off → nothing. No refresh timer → send STARTED and arm the refresh timer (**10 s**). Always re-arm the pause timer (**3 s**). Refresh → STARTED again. Pause → STOPPED and clear | conv L555, L1305-1355 |
| Bumped only for a non-empty draft; clearing the composer sends nothing at once | `ts/state/ducks/composer.preload.ts` L1720-1722 |
| A send clears the timers (no STOPPED) | conv L4448; composer.preload L627 |
| `sendTypingMessage`: not to ourselves; not to a GV1 or reserved chat. Coalesced (`#lastIsTyping`, the last value wins). Group: no recipients or not a member → nothing. `online: true`, `urgent: false`; direct `sendMessageProtoAndWait`, group `sendContentMessageToGroup`. `ContentHint.Implicit` | conv L1497-1604 |
| Content: `typingMessage { groupId (GV2 id, 32 bytes) or null, action, timestamp }` | `ts/textsecure/SendMessage.preload.ts` L1150-1192 |
| Sealed: `getSendOptions` (sealed when possible, else identified); `online`/`urgent` go into both the sealed and the unsealed PUT | conv L1569-1572; `ts/textsecure/OutgoingMessage.preload.ts` L407-441 |
| A sender key distribution message (SKDM) inside a group send goes `online: false`; the multi-recipient send uses the send's `online` | `ts/util/sendToGroup.preload.ts` L449-461, L547-551 |
| Bubble: `module-message--incoming` with up to **3** avatars of **28 px**, drawn right to left and overlapping −4 px, then the overflow "+N". The bubble holds the animation in a 16 px high container. Outer height 44 px. Hidden when the only typer sent the last item after starting | `ts/components/conversation/TypingBubble.dom.tsx` L19, L55-67, L208-245, L247-279, L384-421; `stylesheets/_modules.scss` L1228-1279, L1532-1539 |
| Bubble only under the newest page | `ts/components/conversation/Timeline.dom.tsx` L1356 |
| Animation: 3 dots of 6 px, opacity .4. Keyframes 1600 ms ease infinite: 20 % scale 1.3 and opacity 1, 40 % back to .4. Delays 160 / 320 ms. Container 38 px wide (30 px in the bubble) and 8 px high. Dark theme white; light theme `$color-gray-60`. Left pane: opacity only (`typing-animation-bare`) | `ts/components/conversation/TypingAnimation.dom.tsx` L21-47; `_modules.scss` L2121-2210 |
| Chat-list row: when someone is typing, the message line is the `TypingAnimation`. Blocked and message-request lines come first | `ts/components/conversationList/ConversationListItem.dom.tsx` L109-110, L136-149 |
| Android send: refresh 10 s, pause 3 s; `onTypingStopped` (no STOPPED) / `onTypingStoppedWithNotify` | `components/TypingStatusSender.java` L20-21, L29-77 |
| Android receive: 15 s per (author, device), self ignored | `components/TypingStatusRepository.java` L31, L45-91 |
| Android dots: three dots of 10 dp with 2 dp margin, at rest alpha .4 and scale .75. Cycle 1500 ms, each dot 600 ms (300 ms in, 300 ms out), offsets 0 / 150 / 300 ms | `res/layout/typing_indicator_view.xml` L12-39; `components/TypingIndicatorView.java` L19-25, L75-117 |
| Android bubble: avatars 28 dp (`conversation_item_avatar_size`, `dimens.xml` L91), each next one 16 dp further, a "+N" pill, a card with 12 dp padding around the dots | `res/layout/conversation_typing_view.xml` L5-11, L15-109, L121-145 |
| Android row: dots in place of the summary, 4 dp top margin, tint `signal_icon_tint_secondary` | `res/layout/conversation_list_item_view.xml` L109-118; `conversationlist/ConversationListItem.java` L443-452 |

Android paths are under `app/src/main/` at `c05596c`.

## Review Focus

- **A STARTED storm:**
  - Thousands of STARTEDs from one sender emit one `typing on` and keep one entry. Only the deadline moves.
  - Distinct (sender, device) pairs stop at `MAX_TYPING`.
  - A `composing` flood from a hostile renderer sends at most one STARTED per 10 s per chat, and at most 8 chats are tracked.
  - (Task 1 `storm_of_started_emits_once_and_stays_bounded`, `incoming_ignores_new_typers_when_full`, `batch_queues_at_most_max_typing`; Task 2 `composing_flood_sends_one_started_per_refresh`, `outgoing_tracks_at_most_eight_chats`; Task 4 `shell_forwards_composing_for_the_open_chat_at_most_every_300ms`.)
- **A STARTED with no STOPPED:** the typer goes off 15 s after the last STARTED. A refresh at 10 s keeps them on. A connection end clears every typer at once. (Task 1 `started_without_stopped_expires_after_15s`, `client_typing_expires_on_the_fake_clock`, `connection_end_clears_all_typers`.)
- **Typing from a blocked contact, an unknown chat, or ourselves:**
  - All are dropped with no event, no state and no conversation created.
  - "Ourselves" includes a typing message from our own other device, which Desktop never sends but a hostile device could.
  - A blocked group is dropped too.
  - (Task 1 `typing_from_blocked_sender_is_ignored`, `typing_in_blocked_group_is_ignored`, `typing_for_unknown_direct_chat_is_ignored`, `typing_from_our_own_account_is_ignored`.)
- **A group typing message for a group we left:** dropped. So are those for an unknown group, from a non-member, in an ended group, from a non-admin in an announcement-only group, and with a `groupId` that is not 32 bytes. We never send typing to a group we left, either. (Task 1 `typing_for_a_group_we_left_is_ignored` and neighbours; Task 2 `typing_to_a_group_we_left_is_not_sent`.)
- **The setting turned off while someone is typing:**
  - At the commit that stores "off" (from a storage sync or a Configuration sync), every typer gets `typing off`.
  - Our refresh timers and any pending STARTED are dropped. A chat whose STARTED already went out gets exactly one STOPPED at its pause, as Desktop; a chat with no STARTED out gets nothing. After that, nothing is sent while the setting is off.
  - New incoming typing is ignored until the setting is on again.
  - (Task 2 `setting_off_keeps_one_stopped_at_the_pause`; Task 3 `setting_off_clears_typers_and_sends_one_stopped`, `configuration_sync_off_clears_typers`.)
- **A `groupId` that is not 32 bytes:** dropped, never shown in the sender's 1:1 chat (security; DIFFERS from Desktop's fallback). (Task 1 `typing_with_bad_group_id_length_is_ignored`, which also checks that the 1:1 chat with the sender gets no `typing` event.)
- **Leaving the chat while typing:**
  - The shell stops passing `composing` for a chat that is not open.
  - The core's pause timer sends one STOPPED 3 s after the last keystroke, as Desktop does.
  - The left chat's row keeps its incoming typing state; the bubble shows again on return.
  - (Task 2 `leaving_the_chat_sends_stopped_at_the_pause`; Task 4 `bubble_shows_again_on_return` and the shell test above.)
- **A send failure:**
  - A typing PUT that fails (5xx, 401, 428, network) is dropped: no event, no stored record, no retry queue.
  - The session goes on, and the next refresh tries again.
  - A 409/410 goes through the existing device fix-up once.
  - (Task 2 `typing_send_failure_is_dropped_and_retried_at_refresh`.)
- **Lock while typing:**
  - The lock drops the `Session` with both state machines. No PUT goes after the lock, and no STOPPED either (the receiver times out at 15 s, INFERRED: as an app quit on Desktop).
  - The worker's generation drops late events; the renderer clears its typers on leaving the chats screen.
  - (Task 2 `lock_while_typing_sends_nothing_more`; Task 4 `lock_clears_typing_in_the_renderer`, `worker_drops_typing_of_an_old_generation`.)

---

### Task 1: Core receive — validate, drop, bounded typing state with expiry, events

**Files:**
- Create: `core/src/typing.rs`, `core/src/typing/tests.rs`, `core/src/storage_service/typing.rs`, `core/src/client/tests/typing.rs`
- Modify: `core/src/lib.rs`, `core/src/model.rs`, `core/src/receive.rs`, `core/src/client.rs`, `core/src/client/tests.rs` (`mod typing;`), `core/src/storage_service/mod.rs`
- Test: `core/src/typing/tests.rs`, `core/src/receive/tests.rs`, `core/src/client/tests/typing.rs`
- Docs: `docs/protocol/signal-facts.md` (new §11, with §11.1 "Receive")

**Interfaces:**
- Produces (`model.rs`): `Event::Typing { conv_id: String, sender: String, on: bool }`, serialized `{"type":"typing","convId","sender","on"}`. `sender` is a canonical ACI string; for a direct chat it equals `conv_id`.
- Produces (`typing.rs`):
  - `pub(crate) const TYPING_TIMEOUT_MS: u64 = 15_000;` and `pub(crate) const MAX_TYPING: usize = 64;`
  - `pub(crate) struct TypingSeen { pub conv_id: String, pub sender: String, pub device: u32, pub started: bool }` (redacted `Debug`)
  - `pub(crate) struct Incoming` (`Default`, redacted `Debug`), with these methods. They emit an event only when a (conv, sender) pair turns on (its first device) or off (its last device):
    - `apply(&mut self, seen: TypingSeen, now_ms: u64) -> Option<Event>`
    - `message_from(&mut self, conv_id: &str, sender: &str) -> Option<Event>`: clears every device of that sender in that chat. Desktop clears only that device, DIFFERS: `MessageView` has no device.
    - `expire(&mut self, now_ms: u64) -> Vec<Event>`
    - `clear_all(&mut self) -> Vec<Event>`
    - `next_due(&self) -> Option<u64>`
    - `len(&self) -> usize`
- Produces (`storage_service/typing.rs`):
  - `pub(crate) const K_TYPING: &str = "storage-typing";` (namespace `crate::client::NS`)
  - `pub(crate) async fn load_typing<B>(store: &EncryptedStore<B>) -> Result<Option<bool>, CoreError>`: `None` when absent or undecodable. Decoded with `decode_setting` as `K_READ_RECEIPTS` is.
  - `pub(crate) async fn store_typing<B>(store: &EncryptedStore<B>, on: bool) -> Result<(), CoreError>`: buffered; the caller holds the persist lock and commits.
- Produces (`receive.rs`):
  - `pub(crate) async fn typing_enabled(&self) -> Result<bool, CoreError>`: `load_typing`, absent or undecodable → `false`, as Desktop's default.
  - `pub(crate) fn take_typing_seen(&self) -> Vec<TypingSeen>`
  - test seam `#[cfg(test)] pub(crate) async fn set_typing_enabled(&self, on: bool)`
- Produces (`client.rs`):
  - `Session` fields `typing_in: RefCell<typing::Incoming>` and `typing_wake: Pulse` (Task 2 adds `typing_out`)
  - `async fn typing_worker(&self, s: &Session<B>, sink: &EventSink, ended: &Signal)`, joined next to `picture_worker`

- [ ] **Step 1: Write the failing unit tests** in `core/src/typing/tests.rs` (pure, ms numbers):
  - `incoming_started_then_stopped`: one `on`, then one `off`; `len() == 0` afterwards.
  - `storm_of_started_emits_once_and_stays_bounded`: 10 000 STARTEDs from (c, a, 1), 1 ms apart → exactly one event; `len() == 1`; `next_due() == last + 15_000`.
  - `started_without_stopped_expires_after_15s`: `expire(t0 + 14_999)` is empty; `expire(t0 + 15_000)` is `[off]`.
  - `refresh_keeps_the_typer_on`: STARTED at 0 and at 10 000 → no `off` at 15 000; `off` at 25 000.
  - `devices_count_separately`: (a, 1) and (a, 2) start → one `on`. (a, 1) stops → nothing. (a, 2) stops → `off`.
  - `incoming_ignores_new_typers_when_full`: 64 distinct entries, then a 65th → `None` and `len() == 64`; a STARTED of an existing entry still refreshes it.
  - `stopped_of_an_unknown_typer_is_silent`; `message_from_clears_all_devices`; `clear_all_emits_off_per_pair`.
  - `debug_is_redacted`: neither the `Debug` of `TypingSeen` nor that of `Incoming` contains the ACI.
- [ ] **Step 2: Run and see them fail.** `cargo test -p signal-web-core --locked typing::tests` → compile errors (`Incoming` is not defined).
- [ ] **Step 3: Implement `typing.rs` and `Event::Typing`.** Use a `BTreeMap<(String, String, u32), u64>` of deadlines. Find the next deadline with `values().min()`; at 64 entries a linear scan is fine. Register `pub(crate) mod typing;` in `lib.rs`.
- [ ] **Step 4: Run the unit tests.** Same command → PASS.
- [ ] **Step 5: Write the failing receive tests** in `core/src/receive/tests.rs`. Replace `typing_is_ignored`. Use a helper `typing(ts, action: Option<i32>, group_id: Option<Vec<u8>>) -> sp::Content`. Each test checks `rx.handle(..)` events and `rx.take_typing_seen()`. All need `set_typing_enabled(true)` and a stored direct chat with Alice, unless the test says otherwise:
  - `typing_from_a_known_chat_is_queued`: `[TypingSeen { conv_id: alice, sender: alice, device: 1, started: true }]`, `handle` events empty, `us.conversations()` unchanged.
  - Each of these gives an empty queue, no events and no conversation created:
    - `typing_when_setting_off_is_ignored`
    - `typing_for_unknown_direct_chat_is_ignored`
    - `typing_from_blocked_sender_is_ignored`
    - `typing_from_our_own_account_is_ignored` (our own ACI on device 2)
    - `typing_with_mismatched_timestamp_is_ignored` (`timestamp = T0 + 1`)
    - `typing_without_action_is_ignored` and `typing_with_unknown_action_is_ignored` (`Some(7)`)
    - `typing_with_bad_group_id_length_is_ignored` (1, 31 and 33 bytes, from a sender who has a stored 1:1 chat: nothing is queued for that 1:1 chat either; DIFFERS from Desktop's fallback, a security ruling)
    - `typing_for_unknown_group_is_ignored`
    - `typing_for_a_group_we_left_is_ignored` (`our_status` not full member, or `state: None`)
    - `typing_from_a_non_member_is_ignored`
    - `typing_in_an_ended_group_is_ignored`
    - `typing_in_blocked_group_is_ignored`
    - `typing_in_announcement_group_from_non_admin_is_ignored` (an admin's is queued)
  - `group_typing_is_queued_under_the_group_id`: a 32-byte `group_identifier(master)` → `conv_id == group_conversation_id(master)`, `sender == alice`.
  - `typing_plaintext_never_reaches_unprocessed`: after `handle`, `NS_UNPROCESSED` is empty, and it was never written (use the test store's write log as in `credentials_and_keys_never_reach_the_vault_or_events`).
  - `batch_queues_at_most_max_typing`: 100 typing envelopes from 100 senders in one batch → `take_typing_seen().len() == 64`.
- [ ] **Step 6: Run and see them fail.** `cargo test -p signal-web-core --locked receive::tests::typing` → FAIL.
- [ ] **Step 7: Implement receive.**
  - In `Receiver::handle`, decode `sp::Content` *before* the `NS_UNPROCESSED` put. A Content that is a `TypingMessage` skips the put. The SKDM step still runs for it.
  - Add `Some(C::TypingMessage(tm)) => self.on_typing(d, client_ts, tm).await` to `process_content`. `is_blocked_content` already runs first, for blocked senders.
  - `on_typing` checks in this order: setting; own ACI; timestamp equal to `client_ts` when present; action STARTED/STOPPED; group or direct target as the tests say. It pushes into `typing_seen: RefCell<Vec<TypingSeen>>`, at most `MAX_TYPING` per batch.
  - Group lookup goes through `groupidx` (hex of the 32 bytes) → `get_group`.
  - Membership: `state.our_status` is a full member and `state.members` contains the sender. Admin: the member's `bool`.
  - Add `storage_service/typing.rs`.
- [ ] **Step 8: Run the receive tests.** Same command → PASS.
- [ ] **Step 9: Write the failing client tests** in `core/src/client/tests/typing.rs`. Run them `on_big_stack`, with `FakeClock`, a connected chat and a pushed envelope helper as in `receipts.rs`:
  - `client_typing_event_follows_the_commit`: a STARTED → the sink gets `{"type":"typing","convId":a,"sender":a,"on":true}` after the batch commit, and no other event.
  - `client_typing_expires_on_the_fake_clock`: `advance(14_999)` → nothing; `advance(1)` → `on:false`.
  - `message_from_the_typer_clears_it`: STARTED, then a text from Alice → `messageAdded`, then `typing … on:false`, in this order.
  - `connection_end_clears_all_typers`: two typers, then the connection drops → two `on:false`.
  - `typing_never_notifies`: 50 STARTEDs from 5 chats emit only `typing` events. No `reactionNotify` or `messageAdded`; the unread counts are unchanged.
- [ ] **Step 10: Run and see them fail.** `cargo test -p signal-web-core --locked client::tests::typing` → FAIL.
- [ ] **Step 11: Implement it in `client.rs`.**
  - After `s.receiver.commit()` in `serve`, apply `take_typing_seen()` to `s.typing_in` with `self.clock.now_ms()`.
  - Then call `message_from` for each incoming, non-outgoing `MessageAdded` in `events`.
  - Emit the resulting events after the batch's own events, then `s.typing_wake.bump()`.
  - `typing_worker` loops: select the sleep until `next_due`, `typing_wake` and `ended`. On a deadline it calls `expire`. On `ended` it calls `clear_all` and emits.
  - Join it with the other connection tasks (`join4` becomes `join5`).
- [ ] **Step 12: Run all core tests and checks** (Global Constraints) → PASS.
- [ ] **Step 13: Write facts §11.1 "Receive".** List each receive row of the Researched values as CONFIRMED.
  - DIFFERS:
    - a bad `groupId` is dropped, not shown in the 1:1 chat (owner ruling, security: a malformed group message must not show typing in a different chat);
    - a message clears every device of its sender;
    - our own typing from any of our devices is dropped (Desktop: `fromMe`);
    - a direct chat must already be stored (Desktop's `maybeMergeContacts` creates one).
  - INFERRED:
    - an absent or unknown action is dropped;
    - the bound of 64;
    - clearing at connection end.
- [ ] **Step 14: Commit.**

```bash
git add core/src/lib.rs core/src/model.rs core/src/typing.rs core/src/typing/tests.rs core/src/receive.rs \
  core/src/receive/tests.rs core/src/client.rs core/src/client/tests.rs core/src/client/tests/typing.rs \
  core/src/storage_service/mod.rs core/src/storage_service/typing.rs docs/protocol/signal-facts.md
git commit -m "core: receive typing indicators (bounded, expiring, never stored)"
```

### Task 2: Core send — online-only TypingMessage with Desktop's throttle

**Files:**
- Create: `core/src/send/typing.rs`, `core/src/send/tests/typing_tests.rs`
- Modify: `core/src/typing.rs`, `core/src/send.rs`, `core/src/send/group.rs`, `core/src/send/tests.rs` (`mod typing_tests;`), `core/src/client.rs`, `core/src/wasm/mod.rs`
- Test: `core/src/typing/tests.rs`, `core/src/send/tests/typing_tests.rs`, `core/src/client/tests/typing.rs`
- Docs: `docs/protocol/signal-facts.md` §11.2 "Send"

**Interfaces:**
- Consumes: `Receiver::typing_enabled`, and from Task 1 `Session::typing_wake` and `typing_worker`. This task adds `Session` field `typing_out: RefCell<typing::Outgoing>`.
- Produces (`typing.rs`):
  - constants `REFRESH_MS: u64 = 10_000`, `PAUSE_MS: u64 = 3_000`, `BUMP_THROTTLE_MS: u64 = 300` and `MAX_TYPING_OUT: usize = 8`;
  - `pub(crate) struct Outgoing` (redacted `Debug`), with:
    - `bump(&mut self, conv_id: &str, now_ms: u64) -> bool`: `true` when something new is pending;
    - `tick(&mut self, now_ms: u64)`;
    - `clear(&mut self, conv_id: &str)`: no STOPPED (Desktop's `clearTypingTimers`);
    - `clear_all(&mut self)`: connection end; no STOPPED (nothing can be sent);
    - `setting_off(&mut self)`: drops every refresh timer and pending STARTED. A chat whose STARTED went out keeps only its pause, so exactly one STOPPED follows at the pause (Desktop: `onTypingPauseTimeout` and `sendTypingMessage` do not check the setting, conv L1344-1349, L1497-1528). Other chats are removed;
    - `take_pending(&mut self) -> Vec<(String, bool)>`: `true` means STARTED; one coalesced value per chat, the last wins (Desktop's `#lastIsTyping`);
    - `next_due(&self) -> Option<u64>`.
- Produces (`send/typing.rs`): `pub(crate) async fn send_typing(&self, conv_id: &str, started: bool, now_ms: u64) -> Result<bool, CoreError>`, a `Sender` method. `Ok(false)` means it was skipped and nothing went out.
- Produces (`send.rs`): `online: Cell<bool>` and `pub(crate) fn online_only(&self) -> OnlineOnly<'_>`. The guard sets `online = true` and `not_urgent = true`, and resets both on drop. `put_on` writes `"online": self.online.get()`; `put_multi` writes `online={}&urgent={}` from the same cells; `send_skdm` always goes `online: false`.
- Produces (`client.rs`):
  - `pub async fn composing(&self, conv_id: &str, has_text: bool) -> Result<(), CoreError>`: with `has_text == false` it does nothing at once, as Desktop (owner ruling: clearing the composer sends its STOPPED at the 3 s pause); with the setting off it does nothing;
  - `send_text`, `send_edit` and `send_attachment` (voice notes included) call `typing_out.clear(conv_id)` when they start.
- Produces (`wasm/mod.rs`): `pub fn composing(&self, conv_id: String, has_text: bool) -> Promise` (resolves `undefined`).

- [ ] **Step 1: Write the failing `Outgoing` unit tests:**
  - `first_bump_sends_started_once`: `bump(c, 0)` → pending `[(c, true)]`.
  - `bumps_within_300ms_are_ignored`: `bump(c, 299)` → `false`.
  - `refresh_every_10s_while_typing`: bumps every 1 000 ms to 25 000 → STARTED at 0, 10 000 and 20 000 only.
  - `pause_3s_sends_stopped`: `bump(c, 0)`, `tick(2_999)` → nothing; `tick(3_000)` → `(c, false)`, and `next_due()` is `None`.
  - `clear_drops_pending_without_stopped`.
  - `setting_off_keeps_one_stopped_at_the_pause`: STARTED sent at 0, `setting_off()` at 1 000 → no refresh at 10 000, `(c, false)` at 3 000, then `next_due()` is `None`. A chat bumped but whose STARTED is still pending (not taken) → removed, nothing sent.
  - `no_stopped_on_send`: `bump(c, 0)`, `take_pending()`, `clear(c)` → nothing pending, ever (owner ruling 1).
  - `coalesces_to_the_last_value`: STARTED pending, then pause → `take_pending() == [(c, false)]` (Desktop conv L1511-1517, L1543-1561).
  - `outgoing_tracks_at_most_eight_chats`: the 9th chat's `bump` → `false`.
- [ ] **Step 2: Run and see them fail.** `cargo test -p signal-web-core --locked typing::tests` → FAIL.
- [ ] **Step 3: Implement `Outgoing`.** A `BTreeMap<String, Slot { refresh_due: Option<u64>, pause_due: u64, last_bump: u64, pending: Option<bool> }>`. `tick` handles the pause first, then the refresh.
- [ ] **Step 4: Run them.** → PASS.
- [ ] **Step 5: Write the failing send tests** in `core/src/send/tests/typing_tests.rs`, using the fake server of `send/tests.rs`:
  - `typing_direct_is_online_not_urgent_and_sealed`:
    - one PUT to Bob, sealed (the access header);
    - the body has `online == true`, `urgent == false`;
    - Bob decrypts a `Content` with only `typingMessage { action: STARTED, timestamp == envelope ts, groupId: None }`;
    - no own-device PUT (no transcript);
    - no message or conversation stored.
  - `typing_direct_falls_back_to_identified`: no certificate → an authenticated PUT, still `online: true`.
  - `typing_group_uses_multi_recipient_online` (`group_tests` fixtures):
    - the query ends `online=true&urgent=false`;
    - the decrypted content's `groupId == group_identifier(master)` (32 bytes);
    - no group refresh request (stored state only);
    - no transcript.
  - `typing_skdm_goes_online_false`: a member without our key gets the distribution message with `online: false` and `urgent: false`, then the multi-recipient send with `online=true`.
  - Each of these returns `Ok(false)` with zero PUTs:
    - `typing_to_note_to_self_is_never_sent`
    - `typing_to_blocked_contact_is_not_sent`
    - `typing_to_a_group_we_left_is_not_sent`
    - `typing_to_ended_group_is_not_sent`
    - `typing_with_expired_endorsements_is_not_sent`
    - `typing_to_unknown_chat_is_not_sent`
    - `typing_started_when_setting_off_is_not_sent` (a STOPPED with the setting off still goes: `typing_stopped_goes_with_the_setting_off`, one PUT, `action: STOPPED`)
  - `typing_send_failure_stores_nothing`: 500, 401 and 428 each → `Err`. The store's write log has no message, queue or `Failed` record.
  - `normal_sends_stay_offline_urgent`: a text after a typing send still has `online: false` and `urgent: true` (the guard reset).
- [ ] **Step 6: Run and see them fail.** `cargo test -p signal-web-core --locked send::tests::typing_tests` → FAIL.
- [ ] **Step 7: Implement `send_typing`.**
  - Direct: the same checks as `send_read_receipt` (`sealed_inputs` before the ACI lock; wiped; blocked), plus: the chat is stored, it is not Note to Self, and, for a STARTED only, the setting is on (a STOPPED is never gated by the setting). Then build `sp::Content { typingMessage }` and `deliver` under `online_only()`.
  - Group: under the group's send lock, `load_group` without a refresh. Skip unless `send_state(state) == SendState::Ok` and the endorsements are valid at `now`. Then `deliver_group` with the typing content under `online_only()`.
  - Make the multi-recipient query and the per-member sealed path read the cells, and have `send_skdm` force `online: false`.
- [ ] **Step 8: Run them.** → PASS.
- [ ] **Step 9: Write the failing client tests** in `core/src/client/tests/typing.rs`, with `FakeClock`:
  - `composing_drives_started_refresh_stopped`: `composing(bob, true)` at 0, 2 000, 4 000, 6 000, 8 000, 10 000 and 12 000 → STARTED PUTs at 0 and 10 000, then STOPPED at 15 000 (3 s after the last bump), and none after.
  - `composing_flood_sends_one_started_per_refresh`: 1 000 calls in 1 s → one PUT.
  - `composing_empty_sends_nothing_at_once`: `composing(bob, false)` → no PUT. The STOPPED still comes at the pause.
  - `sending_a_message_clears_typing_without_stopped`: composing, then `send_text` → the text PUT and no STOPPED, ever.
  - `leaving_the_chat_sends_stopped_at_the_pause`: composing at 0, then nothing → STOPPED at 3 000.
  - `typing_send_failure_is_dropped_and_retried_at_refresh`: the first PUT gets 500 → no event and the session is still up; the refresh at 10 000 sends STARTED again.
  - `lock_while_typing_sends_nothing_more`: composing, `lock()`, `advance(20_000)` → no PUT after the lock.
  - `setting_off_sends_nothing`: `composing` with the setting off → no PUT, at once or at any pause.
- [ ] **Step 10: Run and see them fail.** `cargo test -p signal-web-core --locked client::tests::typing` → FAIL on the new tests.
- [ ] **Step 11: Implement `composing` and the worker's send half.**
  - `composing` drops calls with no session and with the setting off. Otherwise it calls `bump`, and when that returns `true` it calls `typing_wake.bump()`.
  - `typing_worker` also calls `typing_out.tick(now)` at each deadline, then sends `take_pending()` one at a time through `send_typing`, ignoring the result.
  - On `ended` it also calls `typing_out.clear_all()`.
  - Add the wasm export and a `composing` row to the wasm API doc comment.
- [ ] **Step 12: Run all core tests and checks** → PASS.
- [ ] **Step 13: Write facts §11.2 "Send".** List the send rows as CONFIRMED.
  - DIFFERS:
    - a group typing send never refreshes the group state;
    - expired endorsements skip the send.
  - CONFIRMED (owner rulings, as Desktop): no STOPPED on send (conv L4448; composer.preload L627); none at once on clear or leave (composer.preload L1720-1722); after the setting goes off, the one STOPPED of a STARTED already out still goes at the pause (conv L1344-1349, L1497-1528).
  - INFERRED:
    - a leading-edge 300 ms throttle stands in for lodash `throttle`'s leading and trailing calls;
    - no STOPPED at lock.
- [ ] **Step 14: Commit.**

```bash
git add core/src/typing.rs core/src/typing/tests.rs core/src/send.rs core/src/send/typing.rs core/src/send/group.rs \
  core/src/send/tests.rs core/src/send/tests/typing_tests.rs core/src/client.rs core/src/client/tests/typing.rs \
  core/src/wasm/mod.rs docs/protocol/signal-facts.md
git commit -m "core: send online-only typing indicators with Desktop's throttle"
```

### Task 3: Setting — AccountRecord and Configuration sync `typingIndicators`, stored in the vault, gating send and show

**Files:**
- Modify: `core/proto/SignalStorage.proto` (field and header comment: add L280), `core/src/storage_service/{records.rs,sync.rs,mod.rs}`, `core/src/receive.rs` (the existing Configuration arm, L3253-3261), `core/src/client.rs`
- Test: `core/src/storage_service/tests.rs`, `core/src/receive/tests.rs`, `core/src/client/tests/storage.rs`, `core/src/client/tests/typing.rs`
- Docs: `docs/protocol/signal-facts.md` (§7.4 amended; §11.3 "Setting")

**Interfaces:**
- Consumes: `storage_service::typing::{K_TYPING, load_typing, store_typing}`, `Incoming::clear_all` and `Session::typing_in` (Task 1), and `Outgoing::setting_off` and `Session::typing_out` (Task 2).
- Produces:
  - `records::Decoded` gains `pub typing: Option<bool>`. It is `Some` exactly when `pinned` is `Some`: the batch held the ACCOUNT record and it decoded.
  - `sync::Fetched` gains `typing: Option<bool>`.
  - The account is "read" when `load_pinned(..).is_some() && load_typing(..).is_some()`. Otherwise the account-only fetch of the pinned plan runs, so an existing install reads the setting once.
  - The Configuration sync arm also calls `store_typing(on)` when `c.typing_indicators` is `Some(on)`. Absent leaves the stored value as it is (Desktop's `=== true || === false`, bg L2494-2496). It sets `typing_changed: Cell<bool>`; the client takes it after the envelope batch's commit with `pub(crate) fn take_typing_changed(&self) -> bool`. It is the same record as the storage sync's, so the last one received wins.
  - `async fn apply_typing_setting(&self, s: &Session<B>, sink: &EventSink)` (`client.rs`): reads `typing_enabled()`. When it is off, it calls `typing_in.clear_all()` (emitting the events) and `typing_out.setting_off()` (Task 2: the one STOPPED of a STARTED already out still goes at its pause). It is called after every storage sync that committed, and after a receive batch commit when `take_typing_changed()` is true.

- [ ] **Step 1: Write the failing unit tests** in `storage_service/tests.rs`:
  - `account_typing_indicators_decoded`: field 8 true → `Some(true)`, false → `Some(false)`, absent → `Some(false)` (proto3 default), no ACCOUNT → `None`, undecodable ACCOUNT → `None`.
  - `typing_record_round_trip_and_strict_decode`: V1 round-trips. An unknown tag, a non-bool byte and trailing bytes each make `load_typing` return `None`.
  - In `receive/tests.rs`, `configuration_sync_sets_typing`: a Configuration sync from our own device 2 with `typingIndicators: Some(true)` → `load_typing == Some(true)` after the commit and `take_typing_changed()` is true. `Some(false)` → `Some(false)`. `None` → unchanged, and `readReceipts` is still applied as before. The same message from another account, or from this very device, → unchanged (the existing gate).
- [ ] **Step 2: Run and see them fail.** `cargo test -p signal-web-core --locked storage_service::tests receive::tests::configuration_sync_sets_typing` → FAIL.
- [ ] **Step 3: Add `bool typingIndicators = 8;`** to `AccountRecord`. Field number exactly 8. Set `Decoded.typing` in the `(Record::Account(mut a), Some(Type::Account))` arm, and update the module docs: ACCOUNT is now read for the pins and this one flag. Extend the existing Configuration arm as in the Interfaces (no new handler), and update its comment.
- [ ] **Step 4: Run them.** → PASS.
- [ ] **Step 5: Write the failing sync tests** in `client/tests/storage.rs`. `Rec::Account` gains `typing: bool`; add a `Chat::typing() -> Option<bool>` helper.
  - `account_record_typing_setting_is_stored`: v3 Account typing true → `typing() == Some(true)`, in the same commit as the pins and the version.
  - `typing_setting_follows_the_phone`: v4 false → `Some(false)`.
  - `existing_install_reads_typing_once`:
    - set up a stored version 3 with pins, but no typing record;
    - the storage lines are `GET /v1/storage/manifest` (not `/version/3`) and one read of a single key;
    - afterwards the setting is stored, the version is still 3, and the next sync asks `/version/3`.
  - `no_typing_before_the_setting_is_read`: no record → a STARTED is ignored and `composing` sends nothing.
  - `configuration_sync_then_storage_last_wins`: a Configuration sync stores on; a later storage sync with v4 typing false → off. The reverse order → on.
  - Update `credentials_and_keys_never_reach_the_vault_or_events`: one more record is written (`K_TYPING`).
- [ ] **Step 6: Write the failing client tests** in `client/tests/typing.rs`:
  - `setting_off_clears_typers_and_sends_one_stopped`:
    - setting on, Alice typing, and our STARTED sent to Bob at 0;
    - a sync to v4 at 1 000 turns the setting off → `typing alice off` right after the sync's `conversationUpdated` events;
    - exactly one STOPPED PUT to Bob, at 3 000 (the pause), and no STARTED refresh at 10 000;
    - `composing(bob, true)` while off → no PUT, ever; a new STARTED from Alice is ignored;
    - v5 turns it on again → a later STARTED shows, and `composing` sends STARTED again.
  - `configuration_sync_off_clears_typers`: the same through a Configuration sync from our own device 2: `typing alice off` after that batch's commit, and the one STOPPED at the pause.
- [ ] **Step 7: Run and see them fail.** `cargo test -p signal-web-core --locked client::tests` → FAIL on the new tests.
- [ ] **Step 8: Implement `sync.rs` and `apply_typing_setting`.**
  - `fetch`: `account_read` replaces `pins_read`. Merge `Decoded.typing` with the first `Some`, as for the pins.
  - `apply`: prefetch `(NS, K_TYPING)` in the existing round. Under the persist lock, `store_typing(new)` when `Some(new) != old`.
  - After `run_sync` reports a commit, call `apply_typing_setting`. In `serve`, after the batch commit, call it when `take_typing_changed()` is true, before the batch's typing is applied (so typing that came in the same batch as an "off" is dropped by the gate already).
- [ ] **Step 9: Run all core tests and checks** → PASS.
- [ ] **Step 10: Facts.**
  - Amend §7.4: ACCOUNT now declares `typingIndicators` (8) too.
  - §11.3 "Setting":
    - CONFIRMED: the field, the merge and the `false` default;
    - CONFIRMED: the Configuration sync's `typingIndicators` is stored when it is a boolean (bg L2494-2496), through signal-web's existing Configuration arm (`receive.rs` L3253-3261); one item, the last write wins;
    - CONFIRMED (owner ruling, as Desktop): after "off", the one STOPPED of a STARTED already out still goes at the pause; nothing else is sent while off;
    - DIFFERS: incoming typers are cleared at once when it goes off (Desktop keeps them until their timers end; the spec says nothing is shown when off);
    - INFERRED: the one-time account-only read on upgrade.
- [ ] **Step 11: Commit.**

```bash
git add core/proto/SignalStorage.proto core/src/storage_service/records.rs core/src/storage_service/sync.rs \
  core/src/storage_service/mod.rs core/src/storage_service/tests.rs core/src/receive.rs core/src/receive/tests.rs \
  core/src/client.rs core/src/client/tests/storage.rs core/src/client/tests/typing.rs docs/protocol/signal-facts.md
git commit -m "core: read the typing indicators setting from storage and the configuration sync"
```

### Task 4: Worker, boundary, shell and renderer — bubble, row animation, composer report, e2e

**Files:**
- Modify: `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`, `ui/src/renderer/render.ts`, `ui/src/renderer/main.ts`, `ui/src/renderer/renderer.css`
- Test: `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs`, `ui/test/shell.test.mjs`, `ui/test/render.test.mjs`, `scripts/test/renderer-layout.test.mjs`
- Docs: `docs/protocol/signal-facts.md` §11.4 "View"

**Interfaces:**
- Consumes: the core event `{"type":"typing","convId","sender","on"}` (Task 1) and `CoreClient.composing(convId: string, hasText: boolean): Promise<void>` (Task 2's wasm export, added to the `CoreClient` interface).
- Produces (`protocol.ts`):
  - `export function parseCoreTyping(x: unknown): { convId: string; sender: string; on: boolean } | null`: exactly the keys `type`, `convId`, `sender` and `on`, all own data properties. `convId` is 1..`LIMITS.id`. `sender` is a lowercase canonical UUID (`/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/`). `on` is a boolean.
  - `ViewUpdate` and `Forwarded` gain `{ t: "typing"; convId: string; sender: string; on: boolean }`, validated the same way in `parseWorkerEvent` and `parseViewUpdate`.
  - `RendererAction` and `ShellCommand` gain `{ t: "composing"; convId: string; hasText: boolean }`: `exactKeys(o, ["convId", "hasText"])` in `parseRendererAction` and `parseShellCommand`.
    (The final review changed how the renderer reports, but the shape stays `{ t: "composing"; convId; hasText }`; see `docs/protocol/signal-facts.md` §11.2.)
  - `export const COMPOSING_MS = 300;`, `export const MAX_TYPERS_PER_CHAT = 32;`, `export const MAX_TYPING_CHATS = 64;`
- Produces (`render.ts`):
  - `export function renderTypingAnimation(variant: "bubble" | "row", doc?: Document): HTMLDivElement`: `div.typing-anim` (`typing-anim row` for the row), with `title` and `aria-label` set to the typingAlt text. Children: `.dot`, `.spacer`, `.dot.second`, `.spacer`, `.dot.third`.
  - `export function renderTypingBubble(kind: "direct" | "group", senders: readonly string[], names: ReadonlyMap<string, string>, doc?: Document): HTMLDivElement`: `div.msg.in.typing`. In groups it has up to 3 avatars, the newest 3 by arrival: `avatarClass(sender)`, with the initial of `names.get(sender)`, else blank. Past 3, an overflow `span.av.overflow` with text `+N`, its `aria-label` from the plural copy. Then `div.bubble > renderTypingAnimation("bubble")`.
  - `renderConversationRow(…, typing = false)`: with `typing`, the `.kind` span is replaced by `renderTypingAnimation("row")`, except in a blocked or message-request row, which keeps its line (Desktop L136-149).

- [ ] **Step 1: Write the failing protocol tests** in `protocol.test.mjs`:
  - `parse_core_typing_is_strict`: the valid form passes. Each of these is `null`: an extra key, `on: 1`, an uppercase `sender`, `"PNI:…"`, an empty `convId`, an over-long `convId`, an inherited property, a getter.
  - `typing_view_update_and_composing_action_are_strict`: likewise for both new messages (`hasText: "yes"` → `null`).
  - `xss_corpus_in_typing_fields_is_rejected`: every `xss-corpus.mjs` string as `sender` → `null`.
- [ ] **Step 2: Write the failing worker and shell tests:**
  - `worker_forwards_typing_and_never_notifies` (worker.test): a core `typing` event → exactly one `{t:"typing",…}` post and no `incoming`. A malformed one → nothing.
  - `worker_drops_typing_of_an_old_generation`: an event that arrives after `lock` → no post.
  - `worker_passes_composing_for_the_open_chat_only`: `openConversation a`, `composing a` → `c.composing("a", true)`; `composing b` → no call; after `closeConversation` → no call.
  - `shell_forwards_composing_for_the_open_chat_at_most_every_300ms` (shell.test): 10 `composing` in 100 ms → 1 forwarded. Another one at +300 ms is forwarded. `hasText: false` is forwarded once per change to empty. An unknown or non-open `convId`, or a screen other than chats → dropped.
  - `shell_forwards_typing_for_known_chats_only`: a known chat → forwarded; an unknown chat → dropped.
- [ ] **Step 3: Write the failing render tests** in `render.test.mjs`, with linkedom:
  - `typing_animation_has_three_dots_and_the_desktop_title`: `title === "Typing animation for this chat"`, and the children are in the order above.
  - `typing_bubble_group_shows_three_avatars_and_overflow`: 5 senders → 3 `.av` (the newest 3) and `+2` with `aria-label "2 others are typing."`. One extra → `"1 other is typing."`. A direct chat → no avatars.
  - `row_shows_the_animation_instead_of_the_kind`; `blocked_row_keeps_its_line`.
  - `typing_dom_has_no_html_sinks`: a sender and a name from the XSS corpus show only as text; no `innerHTML` (the sinks test covers the file).
- [ ] **Step 4: Run and see them fail.** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/worker.test.mjs ui/test/shell.test.mjs ui/test/render.test.mjs` → FAIL.
- [ ] **Step 5: Implement the boundary.**
  - `protocol.ts`: add the parsers and the types.
  - `worker-logic.ts`: in the event switch, `case "typing"` posts the parsed form only for the current generation, never `postIncoming`. `case "composing"` calls `c.composing` when `openConv?.id === cmd.convId && openConv.gen === generation`; it catches and drops errors.
  - `shell-app.ts`: `case "composing"` checks the chats screen and `convId === openConv`. It forwards `hasText: true` at most once per `COMPOSING_MS` (by `performance.now()`), and `hasText: false` only when the last value forwarded for that chat was `true`.
  - The shell forwards `typing` only for `known.has(convId)`.
- [ ] **Step 6: Implement the renderer.**
  - `main.ts` holds `typing: Map<convId, string[]>`, bounded by `MAX_TYPERS_PER_CHAT` and `MAX_TYPING_CHATS`.
  - `case "typing"` updates it and calls `refreshList()`. When the chat is open, it also redraws only the bubble node, the last child of the messages section, keeping scroll-to-bottom when already at the bottom.
  - The map is cleared on any `screen` update other than chats; this covers lock.
  - `names` is the latest `senderName` per sender from `st.msgs`.
  - The composer textarea's `input` listener (`composerFor`) sends `{t:"composing", convId, hasText}`. `hasText: true` goes at most once per `COMPOSING_MS` (leading edge), and only when not editing. `hasText: false` goes once when the text becomes empty. Neither goes for a non-`ok` send state.
  - CSS in `renderer.css`:
    - Desktop: dots 6 px, opacity .4, `@keyframes typing` (1600 ms ease infinite; 20 % `scale(1.3)` and opacity 1; 40 % opacity .4) with delays 160 / 320 ms; width 38 px, 30 px in the bubble, height 8 px; container 16 px high; colour `var(--muted)` in the row and the bubble's text colour in the bubble; avatars 28 px, overlapping −4 px.
    - The row uses `@keyframes typing-bare` (opacity only).
    - `[data-layout="phone"]` uses Android's: 10 px dots with 2 px margin; `@keyframes typing-android` (1500 ms linear infinite; each dot at rest alpha .4 and scale .75, rising to 1 over 300 ms and falling over 300 ms; offsets 0 / 150 / 300 ms); 12 px bubble padding; avatars 28 px, each 16 px further along; a 4 px top margin on the row dots.
    - `@media (prefers-reduced-motion: reduce)`: no animation. Dots stay at .4 (INFERRED).
- [ ] **Step 7: Run the ui tests.** Same command as step 4, plus `scripts/check-sinks.sh` → PASS.
- [ ] **Step 8: Write the e2e test** `typing_bubble_and_row_in_every_layout` in `scripts/test/renderer-layout.test.mjs`, in the style of `pinned_headers_and_order_in_every_layout`, at 1600 desktop, 1024 tablet and 380 phone:
  - post a direct chat "Ana", a group "Crew" with two messages from senders s1 and s2, and `typing` updates for Ana and for s1–s5 in Crew;
  - in the list, Ana's and Crew's rows show `.typing-anim.row` and no `.kind`, and the row height is unchanged (±0.5 px);
  - open Crew: the last child of the messages section is `.msg.in.typing` with 3 avatars and `+2`, inside the window, with no sideways scroll (`scrollWidth === clientWidth`);
  - the bubble's dot size is 6 px on desktop and tablet, and 10 px on phone;
  - with `TYPING_SHOT=<dir>`, it writes `<dir>/typing-<mode>.png` (`Page.captureScreenshot`);
  - post `on:false` for all → the bubble and the row animations are gone;
  - `bubble_shows_again_on_return`: open Ana, then the list, then Ana again while typing is on → the bubble is there;
  - `lock_clears_typing_in_the_renderer`: post `screen: "pair"`, then `screen: "chats"` → no `.typing-anim` anywhere.
- [ ] **Step 9: Run the e2e test.** `npm run --prefix ui build && TYPING_SHOT=/tmp/typing node --test --test-concurrency=1 scripts/test/renderer-layout.test.mjs` → PASS. Three PNGs are written; look at each.
- [ ] **Step 10: Facts §11.4 "View".**
  - CONFIRMED: the bubble, the animation, the row and the copy rows, and Android's phone values.
  - DIFFERS:
    - no react-spring entrance animation;
    - group avatars show a picture only when the renderer already holds one, otherwise the coloured initial.
  - CONFIRMED (owner ruling): the row shows the animated dots, no text (Desktop `ConversationListItem.dom.tsx` L148-149, Android `ConversationListItem.java` L443-452).
  - INFERRED: reduced motion; no typing while editing.
- [ ] **Step 11: Run every check** of the Global Constraints → PASS.
- [ ] **Step 12: Commit.**

```bash
git add ui/src/protocol.ts ui/src/worker-logic.ts ui/src/shell-app.ts ui/src/renderer/render.ts ui/src/renderer/main.ts \
  ui/src/renderer/renderer.css ui/test/protocol.test.mjs ui/test/worker.test.mjs ui/test/shell.test.mjs \
  ui/test/render.test.mjs scripts/test/renderer-layout.test.mjs docs/protocol/signal-facts.md
git commit -m "ui: typing bubble, chat-list animation and composer report"
```

---

## Self-review

- **Spec coverage:**
  - Receive: Task 1. Expiry and clearing on STOPPED or on a message: Task 1. Never stored: Task 1 `typing_plaintext_never_reaches_unprocessed`, and no record exists.
  - Send: Task 2, with the Desktop timings, online-only, groups.
  - Show: Task 4 (bubble, avatars, row, phone layout).
  - Setting (AccountRecord and Configuration sync), read-only, gating both directions: Task 3, with gates in Tasks 1 and 2.
  - Anti-goals:
    - "renderer gets only chat id, who, on/off": Task 4 parsers;
    - "renderer never decides what is sent": core timers, shell gate;
    - "bounded, never notifies": the bounds in Tasks 1, 2 and 4, plus `typing_never_notifies` and `worker_forwards_typing_and_never_notifies`.
  - Facts with CONFIRMED / INFERRED / DIFFERS: every task.
- **Owner rulings (2026-12-28):** the spec now matches Desktop on all six points (no STOPPED on send; STOPPED at the pause after clear or leave; dots in the row; the Configuration sync read too; one STOPPED at the pause after "off"; a bad `groupId` dropped). Each is reflected in the Global Constraints, Review Focus, tests and Interfaces:
  - no STOPPED on send: Task 2 `no_stopped_on_send`, `sending_a_message_clears_typing_without_stopped`;
  - clear or leave: Task 2 `composing_empty_sends_nothing_at_once`, `leaving_the_chat_sends_stopped_at_the_pause`;
  - row dots: Task 4 `row_shows_the_animation_instead_of_the_kind` and the e2e;
  - Configuration sync: Task 3 `configuration_sync_sets_typing`, `configuration_sync_off_clears_typers`, `configuration_sync_then_storage_last_wins`;
  - STOPPED after "off": Task 2 `setting_off_keeps_one_stopped_at_the_pause`, `typing_stopped_goes_with_the_setting_off`; Task 3 `setting_off_clears_typers_and_sends_one_stopped`;
  - bad `groupId`: Task 1 `typing_with_bad_group_id_length_is_ignored` (DIFFERS in §11.1).
- **Types:** these names are the same in every task: `TypingSeen`, `Incoming`, `Outgoing` (`clear`, `clear_all`, `setting_off`), `typing_enabled`, `take_typing_changed`, `apply_typing_setting`, `send_typing`, `composing`, `K_TYPING`, `Event::Typing` / `"typing"`, `parseCoreTyping`, `COMPOSING_MS`.
