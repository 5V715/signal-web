# Sending Replies, Mentions, Reactions, Edits, Deletes and Read Receipts Implementation Plan (PR 4 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** From the browser, the owner can reply to a message, @-mention group members while typing, react (Desktop's default six emoji), edit and delete-for-everyone their own messages within Desktop's limits, and — when the account's read-receipt setting is on — send read receipts for messages read in a visible chat (the read sync to own devices already exists).

**Architecture:** The core gains send APIs that build the same protobufs Desktop sends (quote, body ranges, `Reaction`, `Delete`, `EditMessage`, `ReceiptMessage`), send them through the existing 1:1 sealed-sender and group sender-key paths and the outgoing queue, send sync transcripts to our own devices, and apply the result locally through the same functions the receive path uses (so our own actions look exactly like received ones). The worker and shell gain strict commands; the renderer gains a message action menu, a reply bar, a reaction picker, an edit mode, a delete confirmation and a mention picker. Every rule comes from Desktop's send code, pinned first.

**Tech Stack:** Rust core (libsignal, prost, encrypted store, wasm-bindgen), TypeScript worker/shell/renderer, node tests.

**Spec:** `docs/superpowers/specs/2026-12-20-message-features-design.md`

## Global Constraints

- Mirror Signal Desktop's send side: quote construction (`ts/util/makeQuote.preload.ts`), edit sending and limits (`ts/util/sendEditedMessage.preload.ts`, `canEditMessage.dom.ts`: 24 h, 10 edits), delete sending (`sendDeleteForEveryoneMessage.preload.ts`, `canDeleteForEveryone.dom.ts`: 24 h, own messages, not Note to Self as Desktop says), reactions (`ts/reactions/enqueueReactionForSend.preload.ts`, `preferredReactionEmoji.std.ts` defaults), mentions in the composer (`ts/quill/` or the composer code, body ranges with U+FFFC), read receipts (`ts/util/sendReceipts`, the `read-receipt-setting` / `account.read_receipts`, batching and who gets them, groups vs 1:1) — pinned in `docs/protocol/signal-facts.md` (new section 6) with file and line before coding. Deliberate differences are marked DIFFERS.
- Own actions are applied locally by the same core code that applies received ones (edits, deletes, reactions, quotes, ranges), so stored state, views, indexes and wipes are identical; deletes wipe immediately on send (not on server ack), as Desktop.
- Every send goes through the existing send paths and the outgoing queue; no new network path; failures surface through the existing send-state machinery ("Not sent" with retry for replies and edits; a reaction or delete that fails is retried by the queue as Desktop does, and the UI shows the existing failed states where a bubble exists).
- Read receipts: only when `account.read_receipts` is on; only for incoming messages actually marked read on this device (`mark_conversation_read` / `mark_read`); never for our own messages; at most once per message; batched per sender as Desktop; group messages get receipts sent 1:1 to each sender (as Desktop). The read sync to our own devices stays as today.
- The UI never sends ids it did not receive from the core for that purpose: action targets are message ids from the view; mention targets are opaque member handles the core hands out in a member list (no ACIs in the renderer); the core resolves them.
- Parsers stay strict on every hop; new commands have exact shapes and bounds; text through `safeText`; no ids or content in errors, logs or `Debug`.
- Lock order keep → aci → gate → read-sync → persist; no network under a lock.
- New user-visible texts: exactly Desktop's English strings, listed in the PR for sign-off.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`.

## Review Focus

1. **Editing or deleting a message that is not ours, older than the limit, or past 10 edits:** refused by the core (not just hidden in the UI), nothing sent.
2. **Read receipts with the setting off, for our own messages, or twice for the same message:** never sent.
3. **A renderer that sends a forged target id or mention handle:** rejected or resolved to nothing; never sends to or names an unintended person.
4. **A delete sent while offline, then the app locks:** the local wipe already happened; the queued send survives in the vault queue as other sends do.
5. **A reply to a message that is later deleted for everyone before the reply is sent:** the reply's quote follows the received-quote rules (no deleted text survives).

---

### Task 1: Facts; core sending of replies and mentions

**Files:**
- Modify: `docs/protocol/signal-facts.md` (new section 6 "Sending")
- Modify: `core/src/client.rs` (`send_text`/`send_attachment` gain an optional reply target and mention list), the send builders, `core/src/wasm/mod.rs`, `ui/src/core.d.ts`
- Modify: `core/src/receive.rs` / `kept.rs` as needed to expose a member list with opaque handles for the open group
- Test: `core/src/client/tests.rs`

**Interfaces:**
- Produces: `send_text(conv_id, text, reply_to: Option<&str /* message id */>, mentions: &[MentionIn { start: u32, length: u32, member: String /* opaque handle */ }])`; the same for `send_attachment`; `group_members(conv_id) -> Vec<{handle, name}>` (handles are per-session opaque tokens, never ACIs).

- [ ] **Step 1: Pin the facts** (all send-side rules listed in Global Constraints, with file:line). Commit alone.
- [ ] **Step 2: Write the failing tests:** `reply_builds_quote_as_desktop` (author, id, text cut as Desktop, ranges, attachment summary); `reply_to_deleted_or_missing_message_as_desktop`; `mentions_become_body_ranges_with_placeholders`; `forged_or_stale_member_handle_is_rejected`; `reply_and_mentions_stored_locally_like_received`; `sync_transcript_carries_quote_and_ranges`; `group_members_list_has_no_ids`.
- [ ] **Step 3: Run** → FAIL. **Step 4: Implement.** **Step 5: Run** `cd core && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check`. **Step 6: Commit** `core: send replies and mentions`.

### Task 2: Core sending of reactions, edits and deletes

**Files:**
- Modify: `core/src/client.rs` (new `send_reaction`, `send_edit`, `send_delete`), the send builders, `core/src/wasm/mod.rs`, `ui/src/core.d.ts`
- Test: `core/src/client/tests.rs`

**Interfaces:**
- Produces: `send_reaction(msg_id, emoji: &str, remove: bool)`, `send_edit(msg_id, text, mentions)`, `send_delete(msg_id)`; each refuses per the facts (ownership, windows, edit count, `is_emoji`, Note to Self rules) with a fixed error and sends nothing.

- [ ] **Step 1: Write the failing tests:** `reaction_sent_and_applied_locally`; `reaction_removal_sent`; `invalid_emoji_refused`; `edit_own_message_within_limits`; `edit_refused_not_ours_too_old_or_too_many` (Review Focus 1); `delete_own_message_wipes_locally_and_sends`; `delete_refused_not_ours_or_too_old`; `delete_while_offline_survives_lock_in_queue` (Review Focus 4); `sync_transcripts_sent_for_each`; `group_sends_use_sender_keys`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full core checks. **Step 5: Commit** `core: send reactions, edits and deletes`.

### Task 3: Core read receipts

**Files:**
- Modify: `core/src/client.rs` (`mark_conversation_read` / `mark_read` queue receipts), the receipt sender, the outgoing queue
- Test: `core/src/client/tests.rs`

- [ ] **Step 1: Write the failing tests:** `read_receipts_sent_when_setting_on`; `no_receipts_when_setting_off`; `no_receipt_for_own_or_already_receipted` (Review Focus 2); `receipts_batched_per_sender`; `group_message_receipt_goes_to_sender_only`; `receipts_survive_lock_in_queue`; `read_sync_unchanged`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full core checks. **Step 5: Commit** `core: send read receipts`.

### Task 4: Worker, shell and protocol commands

**Files:**
- Modify: `ui/src/protocol.ts` (strict commands: `send` with `replyTo`/`mentions`, `react`, `edit`, `delete`, `members`), `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`, `ui/README.md`
- Test: `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs`, `ui/test/shell.test.mjs`

- [ ] **Step 1: Write the failing tests:** each command parses only in its exact shape and bounds on both hops; the shell forwards actions only for message ids it has shown in the open chat (as it does for attachments) and member handles it received; the worker maps each to the core call and reports failures with the existing fixed codes.
- [ ] **Step 2: Run** `cd ui && npm run build && npm test` → failures. **Step 3: Implement.** **Step 4: Run** the UI checks. **Step 5: Commit** `ui: commands for replies, reactions, edits and deletes`.

### Task 5: Renderer — actions, reply bar, picker, edit mode, delete confirm, mentions

**Files:**
- Modify: `ui/src/renderer/render.ts`, `ui/src/renderer/main.ts`, `ui/src/renderer/compose.ts`, `ui/src/renderer/texts.ts`, renderer CSS, `ui/README.md`
- Test: `ui/test/render.test.mjs`, `ui/test/contrast.test.mjs`

- [ ] **Step 1: Write the failing tests:** a per-message actions control (keyboard reachable) offers Reply, React, and — for our own messages within the limits the core reports — Edit and Delete for everyone; React shows Desktop's six default emoji and toggles ours; Reply shows a bar above the composer with the quoted author and excerpt and a cancel control; Edit puts the text in the composer with an "editing" bar; Delete asks with Desktop's confirmation text; typing `@` in a group opens a member list (names only) navigable by keyboard; contrast of every new element bound to measured pairs in both themes.
- [ ] **Step 2: Run** → failures. **Step 3: Implement.** **Step 4: Run** `cd ui && npm run build && npm test && cd .. && scripts/check-sinks.sh`. **Step 5: Commit** `ui: reply, react, edit, delete and mention from the browser`.
