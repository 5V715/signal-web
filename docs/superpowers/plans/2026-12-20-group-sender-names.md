# Sender Names on Group Messages Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Incoming group messages show the sender's display name above the first bubble of each run, and the open group chat refreshes those names when a sender's name changes.

**Architecture:** The core fills an optional `senderName` into each incoming group message view, the same way it fills `notDeliveredNames` (display text only, never ids), with a per-call name cache so a page costs one contact read per distinct sender. After a profile-name save changes a contact's name while a group chat is open, the core emits `SenderNamesChanged { convId }`; the worker answers it by reloading the open chat's latest page (the `historyImported` path). The renderer shows the name at the start of each run, through `safeText`, coloured with `avatarClass(sender)`.

**Tech Stack:** Rust core (serde, the encrypted store), wasm-bindgen, TypeScript worker/shell/renderer, node test runner.

**Spec:** `docs/superpowers/specs/2026-12-20-group-sender-names-design.md`

## Global Constraints

- Name text comes only from `names::member_name(contact)` (nickname > system > profile > phone, else `"Unknown member"`); never an id, ACI or service-id string.
- `senderName` is present only on incoming (`outgoing == false`) messages of `g:` conversations; absent otherwise (serde `skip_serializing_if = "Option::is_none"`).
- An unreadable contact record counts as absent ("Unknown member"); a name lookup never fails or blocks a view.
- `MessageView`'s `Debug` redacts `sender_name` (shows `<redacted>` or `None`).
- Protocol parsers stay strict: `senderName` is a string of 1..`LIMITS.memberName` (512) code units, allowed only when `outgoing === false` and `convId` starts with `"g:"`; anything else rejects the message.
- The renderer puts the name in the DOM only through `safeText` (bidi controls shown visibly), never `innerHTML`.
- Lock order keep → aci → gate → read-sync → persist; no network under a lock; alive/wiped checked under persist before every emit.
- No identifiers in errors, logs or `Debug`.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`.

## Review Focus

1. **A group page with 200 messages from 3 senders.** Exactly 3 contact reads, not 200 (cache), and every incoming bubble's view carries the right name.
2. **A sender with no contact record, or one whose record fails to decrypt.** `"Unknown member"`; the page still loads.
3. **A forged `senderName` on an outgoing message, a 1:1 message, an empty string or 513 code units.** The parser rejects the whole message.
4. **A name containing RLO/bidi controls or HTML.** Shown as text via `safeText`, controls visible, no markup.
5. **A name change while a different (1:1) chat or no chat is open.** No `SenderNamesChanged` event, no reload.

---

### Task 1: Core: sender names in views, refresh event

**Files:**
- Modify: `core/src/model.rs` (`MessageView`, its `Debug`, `Event`)
- Modify: `core/src/receive.rs` (`with_member_names`, new `MemberNames`)
- Modify: `core/src/client.rs` (callers at the `messages` page builder ~2488 and the send path ~3342), `core/src/kept.rs` (~247)
- Modify: `core/src/pictures.rs` (`report_name`)
- Test: `core/src/model.rs` tests, `core/src/receive.rs` tests (or its tests module), `core/src/pictures/tests.rs`, `core/src/client/tests/` (page test)

**Interfaces:**
- Produces: `MessageView.sender_name: Option<String>` → JSON `senderName` (absent when `None`).
- Produces: `pub(crate) struct MemberNames` (a `HashMap<String, String>` cache, `Default`) and `with_member_names(store, m, v, names: &mut MemberNames) -> MessageView`, which now fills both `not_delivered_names` and `sender_name`. Single-message callers pass `&mut MemberNames::default()`; the page builder shares one across the page.
- Produces: `Event::SenderNamesChanged { conv_id: String }` → JSON `{"type":"senderNamesChanged","convId":"g:…"}`.

- [ ] **Step 1: Write the failing tests**
  - `model.rs`: `sender_name_serializes_only_when_set` — a view with `sender_name: Some("Ann")` serializes `"senderName":"Ann"`; with `None` the key is absent; `format!("{v:?}")` does not contain `Ann`.
  - receive tests: `incoming_group_message_gets_sender_name` (contact with profile name "Ann" → `Some("Ann")`); `sender_without_contact_is_unknown_member` (→ `Some("Unknown member")`); `outgoing_and_direct_messages_get_no_sender_name` (both `None`); `member_names_cache_reads_each_sender_once` (3 senders × 10 messages through one `MemberNames` → 3 contact reads, counted with the test store's read counter or a wrapper backend).
  - client page test: `group_page_carries_sender_names` — a stored group with messages from two contacts; `Client::messages` JSON has the right `senderName` on each incoming item and none on outgoing.
  - pictures tests: `name_change_with_open_group_emits_sender_names_changed` — view set `[g:…, …]` with `open = true`, a fetched name change for a contact → events include `SenderNamesChanged { conv_id: "g:…" }` after the commit; `name_change_without_open_group_emits_no_sender_event` (open false, or ids[0] a 1:1) → none; `unchanged_name_emits_no_sender_event`; `no_sender_event_after_lock` (alive false before emit → none).

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd core && cargo test sender_name member_names group_page_carries sender_names_changed sender_event 2>&1 | tail -20`
  Expected: compile errors / FAIL (field, type and event do not exist).

- [ ] **Step 3: Implement**
  - `MessageView.sender_name` with `#[serde(default, skip_serializing_if = "Option::is_none")]`; `From<&Message>` leaves it `None`; `Debug` prints `<redacted>`/`None`.
  - `with_member_names`: when `!m.outgoing && m.conv_id.starts_with("g:")`, look up `m.sender` in `names` or else `get_contact(store, &m.sender).await.ok().flatten()` → `names::member_name(...)`, cache it, set `v.sender_name`. Also route the not-delivered lookups through the same cache.
  - Update the four callers; the page builder creates one `MemberNames` per call.
  - `report_name(id)`: after the existing `ConversationUpdated` emit, still under persist and after its alive/wiped check, if `self.state` has `view_open` set and `view()[0]` is a `g:` id, emit `Event::SenderNamesChanged { conv_id: view()[0].clone() }`. `report_name` only runs when the name changed, so no extra change check. Emit it even when `get_conversation(id)` is absent (a sender with no 1:1 chat), i.e. move the early returns so only the `ConversationUpdated` part is skipped.

- [ ] **Step 4: Run the tests and the suite**
  Run: `cd core && cargo test 2>&1 | grep -E '^test result|FAILED' ; cargo clippy --all-targets -- -D warnings && cargo fmt --check`
  Expected: all `test result: ok`, no FAILED, clippy and fmt clean.

- [ ] **Step 5: Commit**
  `git commit -m "core: sender names on incoming group message views; refresh event"` (with the trailers).

### Task 2: UI: parse, refresh and show sender names

**Files:**
- Modify: `ui/src/protocol.ts` (`Message` type, `MESSAGE_OPTIONAL`, the message parser; the core-event parser for `senderNamesChanged`)
- Modify: `ui/src/worker-logic.ts` (`onCoreEvent`: `senderNamesChanged` → `reloadOpen` when `openConv.id === convId` and `gen` matches)
- Modify: `ui/src/renderer/render.ts` (`renderMessage` gains `senderName?: string`), `ui/src/renderer/main.ts` (`refreshMessages` computes run starts), the renderer CSS (`.msg .sender`)
- Modify: `ui/README.md` (message fields, the new event)
- Test: `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs` (or the worker-logic test file), `ui/test/render.test.mjs` / renderer tests

**Interfaces:**
- Consumes: Task 1's JSON `senderName` and `{"type":"senderNamesChanged","convId"}`.
- Produces: `Message.senderName?: string`; `renderMessage(m, onOpenLink, doc, tile?, notDelivered?, failed?, senderName?)`.

- [ ] **Step 1: Write the failing tests**
  - protocol: `senderName accepted on an incoming g: message`; rejected (`null`) on an outgoing message, on a direct (non-`g:`) message, when `""`, when 513 code units, when not a string.
  - worker: `senderNamesChanged reloads the open group` (one `messages(convId, NaN, PAGE_SIZE)` call, posts `append: false`); `senderNamesChanged for another conversation does nothing`; a malformed event (extra key, non-string `convId`) does nothing.
  - renderer: `sender name shows at the start of each run` — messages A, A, B, A (incoming, group) → names on 1st, 3rd, 4th bubbles only; an outgoing message between two A messages starts a new run; the name element has `avatarClass(sender)` colour class; a name with `\u202E` and `<b>` renders as text with the control shown visibly (as `safeText` does) and no `<b>` element; no name element on 1:1 or outgoing messages.

- [ ] **Step 2: Run them to verify they fail**
  Run: `cd ui && npm run build && npm test 2>&1 | grep -E '^# (pass|fail)'`
  Expected: `# fail` > 0.

- [ ] **Step 3: Implement**
  - Parser: add `"senderName"` to `MESSAGE_OPTIONAL`; accept only per Global Constraints.
  - Worker: handle `senderNamesChanged` before the default flush logic like `historyImported` (strict shape: exactly `type` and `convId`, `convId` 1..`LIMITS.id`).
  - Renderer: in `refreshMessages`, a message starts a run when it is incoming, has `senderName`, and the previous rendered message is outgoing or has a different `sender`. Pass `senderName` only then. `renderMessage` puts a `div.sender` with `avatarClass(m.sender)`'s colour class (reuse its `c<N>` part) above the attachments/body, text via `safeText`.

- [ ] **Step 4: Run the tests and checks**
  Run: `cd ui && npm run build && npm test 2>&1 | grep -E '^# (pass|fail)' && cd .. && scripts/check-sinks.sh`
  Expected: `# fail 0`; check-sinks OK.

- [ ] **Step 5: Commit**
  `git commit -m "ui: show sender names on group messages; refresh on name change"` (with the trailers).
