# Edits and Delete for Everyone Implementation Plan (PR 1 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Edited messages show their newest version with "Edited", and messages deleted for everyone show "This message was deleted" with their content wiped from the vault — for live messages, phone sync transcripts and the history import.

**Architecture:** A new message record version `V5` adds `revisions` (earlier versions), `edited_at` and `deleted`. The receive path applies `EditMessage` and `DataMessage.delete` to the stored target found by its id `"{author ACI}.{sent ts}"` (`NS_MSGIDX`), under the existing locks, following Signal Desktop's rules pinned first in the facts file. A delete turns the record into a tombstone and wipes kept media and keep-queue entries; the tombstone keeps its expiry entry. The import maps backup `revisions` and `RemoteDeletedMessage` into the same fields. The view gains optional `edited` / `deleted` flags; the renderer shows them.

**Tech Stack:** Rust core (prost protos, postcard records, encrypted store), TypeScript worker/shell/renderer, node test runner.

**Spec:** `docs/superpowers/specs/2026-12-20-message-features-design.md`

## Global Constraints

- Mirror Signal Desktop: every rule (time windows, edit count limit, author checks, early-arriving modifiers) comes from Desktop's source and is pinned in `docs/protocol/signal-facts.md` with file and line references before it is coded. Where Desktop and the protocol differ, Desktop wins.
- Edits and deletes take effect only from the original author of the target, in the target's own conversation; our own (sync transcript) edits and deletes only for our own messages.
- V1–V4 records keep decoding unchanged; `V5` decodes strictly; all new lists and strings bounded; `Debug` redacts body and revision content.
- A delete removes body, attachment pointers, revisions and every other content field from the record, wipes kept media (`media::delete_for_message`), drops the message's keep-queue entries, and is not undoable. The tombstone keeps its disappearing timer (expiry entry), so it still disappears on schedule, as Desktop. A later edit of a deleted message is ignored.
- Early-arriving edits/deletes (target not stored yet): as Desktop. If Desktop holds them, hold them **in memory only**, bounded (count and age as Desktop), cleared on lock; never persisted outside the vault.
- No identifiers or content in errors, logs or `Debug`; lock order keep → aci → gate → read-sync → persist; alive/wiped checked under persist before writes and emits.
- New user-visible texts, exactly: `"Edited"` and `"This message was deleted"`.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`.

## Review Focus

1. **An edit or delete from someone other than the author** (another group member, or a 1:1 peer targeting our message): ignored, nothing written.
2. **A delete for a message with kept media and a disappearing timer:** afterwards no kept-media record and no keep-queue entry exist for it; the expiry entry stays, and the sweep later removes the tombstone on schedule.
3. **An edit arriving before its message**, and a delete before its message: handled exactly as Desktop (applied when the message arrives, or dropped), never stored outside the vault.
4. **The edit limit:** the edit past Desktop's maximum is ignored; revisions never exceed the bound.
5. **An edit of an already deleted message:** ignored; the tombstone stays empty.

---

### Task 1: Facts, V5 record and view flags

**Files:**
- Modify: `docs/protocol/signal-facts.md` (new section "Edits and delete for everyone")
- Modify: `core/src/model.rs` (`Message`, `MessageRecord`, encode/decode, `MessageView`, `Debug`)
- Test: `core/src/model.rs` tests

**Interfaces:**
- Produces: `Message.revisions: Vec<Revision>` (oldest first, at most `MAX_REVISIONS`), `Message.edited_at: Option<u64>` (sent ts of the newest edit), `Message.deleted: bool`.
- Produces: `pub struct Revision { pub ts: u64, pub body: String, pub attachments: Vec<AttachmentRef> }` with redacting `Debug`.
- Produces: `pub const MAX_REVISIONS: usize` = Desktop's edit limit (from the facts section).
- Produces: `MessageView.edited: bool` and `MessageView.deleted: bool`, each serialized only when true (`skip_serializing_if`), JSON `edited` / `deleted`. A deleted message's view has an empty body and no attachments regardless of the record.

- [ ] **Step 1: Pin the facts.** Read Signal Desktop's edit and delete handling (`ts/util/handleEditMessage.ts`, `ts/messageModifiers/Edits.ts`, `ts/messageModifiers/Deletes.ts`, `ts/util/deleteForEveryone.ts`, `ts/messages/handleDataMessage.ts` or their current equivalents) and write in the facts section: the edit time window and edit count limit, the delete time window, the author checks, what happens to early-arriving edits and deletes (held? where? how long? how many?), whether edits keep the original's expiry, and whether a delete of an outgoing message by sync is allowed. Cite file and line for each. Commit it alone.
- [ ] **Step 2: Write the failing tests:** `v5_roundtrip_with_revisions_and_flags`; `v4_and_older_decode_with_empty_revisions_and_flags_false`; `v5_rejects_more_than_max_revisions`; `v5_rejects_trailing_bytes`; `view_of_deleted_message_has_no_body_or_attachments`; `view_flags_serialize_only_when_true`; `revision_debug_is_redacted`.
- [ ] **Step 3: Run them:** `cd core && cargo test v5_ view_of_deleted view_flags revision_debug` → FAIL (types missing).
- [ ] **Step 4: Implement** `V5` as the V4 payload plus revisions, `edited_at`, `deleted`; writes always produce V5; strict decode with bounds on every list and string (reuse the existing attachment and body bounds).
- [ ] **Step 5: Run** `cd core && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check` → all pass.
- [ ] **Step 6: Commit** `core: V5 message record with revisions and delete flag`.

### Task 2: Receive edits

**Files:**
- Modify: `core/src/receive.rs` (content dispatch: `C::EditMessage`; sync `Sent` with `edit_message`; apply function)
- Test: `core/src/receive/tests.rs`

**Interfaces:**
- Consumes: Task 1's fields and `MAX_REVISIONS`; the facts section's rules.
- Produces: `async fn apply_edit(&self, target_conv: &Target, author: &str, edit: &sp::EditMessage, received_ms: u64) -> Result<Vec<Event>, CoreError>`; emits `Event::MessageUpdated` with the updated view (names filled as other views).

- [ ] **Step 1: Write the failing tests:** `edit_replaces_body_and_keeps_id_and_ts` (the previous version lands in `revisions`, `edited_at` set, view `edited: true`); `edit_from_other_sender_is_ignored`; `edit_in_other_conversation_is_ignored`; `edit_past_limit_is_ignored`; `edit_outside_window_is_ignored` (only if the facts pin a receive-side window); `edit_of_deleted_message_is_ignored`; `sync_transcript_edit_of_own_message_applies`; `early_edit_follows_desktop` (held in memory and applied when the target arrives, or dropped — per facts); `held_edits_cleared_on_lock`; `edit_keeps_expiry_as_desktop`.
- [ ] **Step 2: Run them** → FAIL.
- [ ] **Step 3: Implement** the dispatch and `apply_edit`: validate the inner `DataMessage` with the same rules as a new message (`text_body`, attachment validation), find the target by id, check author and conversation, apply under aci → persist, write once, emit after commit.
- [ ] **Step 4: Run** the full core checks as Task 1 Step 5.
- [ ] **Step 5: Commit** `core: receive and apply message edits`.

### Task 3: Receive delete for everyone

**Files:**
- Modify: `core/src/receive.rs` (`dm.delete` in data messages and sync transcripts)
- Modify (if needed): `core/src/media.rs`, `core/src/expiry.rs`
- Test: `core/src/receive/tests.rs`

**Interfaces:**
- Consumes: Task 1's `deleted`; `media::delete_for_message`; the expiry index API.
- Produces: `async fn apply_delete(&self, target_conv: &Target, author: &str, target_ts: u64, received_ms: u64) -> Result<Vec<Event>, CoreError>`; emits `Event::MessageUpdated` with the tombstone view.

- [ ] **Step 1: Write the failing tests:** `delete_turns_message_into_tombstone` (raw record: empty body, no attachments, no revisions, `deleted`); `delete_wipes_kept_media_and_keep_queue_and_keeps_expiry` (Review Focus 2: kept media and keep queue empty for that message, expiry entry kept, a later sweep removes the tombstone); `delete_from_other_sender_is_ignored`; `delete_outside_window_is_ignored` (per facts); `early_delete_follows_desktop`; `sync_transcript_delete_of_own_message_applies`; `delete_is_idempotent` (a second delete writes nothing).
- [ ] **Step 2: Run them** → FAIL.
- [ ] **Step 3: Implement** `apply_delete` under aci → persist: wipe media and keep-queue entries, keep the expiry entry, write the tombstone, commit, emit.
- [ ] **Step 4: Run** the full core checks.
- [ ] **Step 5: Commit** `core: delete for everyone wipes the message`.

### Task 4: History import of revisions and deleted messages

**Files:**
- Modify: `core/src/backup/import.rs` (standard messages with `revisions`; `RemoteDeletedMessage` items)
- Test: `core/src/backup/import` tests

**Interfaces:**
- Consumes: Task 1's fields.

- [ ] **Step 1: Write the failing tests:** `imported_edited_message_keeps_revisions` (latest at top level, earlier ones from `revisions`, oldest first, bounded by `MAX_REVISIONS` keeping the newest); `imported_remote_deleted_message_is_a_tombstone` (counted as imported, not skipped); `import_cutoff_still_uses_oldest_revision_time` (existing rule unchanged).
- [ ] **Step 2: Run them** → FAIL.
- [ ] **Step 3: Implement** the mapping; revisions' attachments become pointers like the top level's.
- [ ] **Step 4: Run** the full core checks.
- [ ] **Step 5: Commit** `core: import edit history and deleted messages`.

### Task 5: UI — show "Edited" and deleted messages

**Files:**
- Modify: `ui/src/protocol.ts` (message parser: optional `edited` and `deleted`, each only `true`; a deleted message must have `body === ""` and no attachments)
- Modify: `ui/src/renderer/render.ts`, renderer CSS, `ui/README.md`
- Test: `ui/test/protocol.test.mjs`, `ui/test/render.test.mjs`

**Interfaces:**
- Consumes: Task 1's JSON flags.
- Produces: `Message.edited?: true`, `Message.deleted?: true`.

- [ ] **Step 1: Write the failing tests:** parser accepts `edited: true` / `deleted: true`, rejects `false`, non-booleans, and a deleted message with a body or attachments; renderer shows `"Edited"` in the meta line (before the status), and a deleted message renders only `"This message was deleted"` (muted, italic) plus the time, with no body, attachments, not-delivered box or failed-send controls; sender names still show on deleted group messages.
- [ ] **Step 2: Run** `cd ui && npm run build && npm test` → failures.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cd ui && npm run build && npm test && cd .. && scripts/check-sinks.sh` → `# fail 0`, OK.
- [ ] **Step 5: Commit** `ui: show edited and deleted messages`.
