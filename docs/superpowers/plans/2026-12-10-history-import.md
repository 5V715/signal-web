# History Import (link-and-sync) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** When linking, signal-web can receive Signal's link-and-sync history archive, verify and import it into the phone vault (messages, chats, names, attachment references), honour disappearing timers for imported and live messages, and offer a "Reset signal-web data" action.

**Architecture:** A new `core/src/backup/` module verifies and decrypts the archive (HMAC first, then AES-CBC → gunzip → varint frames) and maps frames to the existing versioned records; the link flow adds the `backup5` capability, long-polls `transfer_archive`, downloads through the relay, and runs a resumable, batched import whose state lives only in the encrypted vault. A timer sweep driven by Signal server time deletes expired messages. The UI adds the checkbox, progress, reset, and computed display names.

**Tech Stack:** Rust (core, wasm32 via wasm-bindgen), prost 0.14, libsignal v0.108.1 (git tag), TypeScript UI (shell/worker/renderer).

**Spec:** `docs/superpowers/specs/2026-12-10-history-import-design.md` (addendum to `docs/superpowers/specs/2026-12-03-media-names-history-design.md`); protocol facts `docs/protocol/signal-facts.md` §2.4, D7, D8.

## Global Constraints

- Owner: maximum security. All persistent user data only in the phone vault (via `EncryptedStore`); nothing in IndexedDB, caches, `localStorage`, or logs with content.
- No byte of the archive is decrypted or parsed before the whole-file HMAC-SHA256 has verified.
- Archive layout (facts §2.4.5): IV(16) ‖ AES-256-CBC(gzip(varint-delimited `Frame`)) ‖ HMAC-SHA256(32) over everything before it; legacy layout (no `SBACKUP\x01` magic, no forward-secrecy metadata). Keys: `MessageBackupKey(ephemeralBackupKey, backupId = deriveBackupId(ownAci))`.
- `GET /v1/devices/transfer_archive?timeout=<1..3600>`: 200 `{cdn,key}` or `{error}`; 204 = poll again; errors `RELINK_REQUESTED`, `CONTINUE_WITHOUT_UPLOAD`; 404 = no history. Polls of 300 s, total wait up to 3600 s.
- QR capabilities: `nopni,nopni2,backup5` when "Transfer message history" is ticked (default on); `nopni,nopni2` otherwise.
- Archive download: `cdn{n}.signal.org/attachments/<key>`, no auth, through the relay, Signal root certificate only (existing CDN path).
- O1: `ephemeralBackupKey` and the `{cdn,key}` locator are stored only in the vault while an import is unfinished; deleted and zeroized on completion or cancel; the derived `MessageBackupKey` is never stored. CDN object gone on resume → "history no longer available", stored key deleted.
- O2: messages carry `expires_in_ms` and `expires_at` (set when the timer starts: archive `expireStartDate + expiresInMs`; live incoming: on read on any device; outgoing: at send time). Already expired at import → skipped and counted. Sweep uses Signal server time (`x-signal-timestamp` of the chat connection), never the browser clock.
- C1: name records `contact/<aci>` and `group/<groupId>` are versioned; conversation titles are computed at display time. Precedence: nickname > system name > profile name > phone number > shortened id; groups: title > shortened id. Group conversation id stays `g:` + hex(SHA-256(master key)) (`receive.rs` `Target::group`).
- C2: Reset deletes all signal-web namespaces and local account/session state only; UI tells the user to remove the old linked device on the phone and says data leaves the vault and replicas "at the vault's next compaction".
- Message identity: `<author service id>.<sent ts>` (existing `Message.id`); every import write is put-if-absent so live/imported/re-imported copies don't duplicate.
- Every new or changed persisted record gets an explicit version tag (`model.rs` "Record versions"); old versions stay decodable.
- Untrusted archive text goes through the UI's existing escaping/bidi path; every string and repeated field from the archive is length/count-bounded before storage.

## Review Focus

1. A corrupt, truncated or tampered archive (bad HMAC, short file, gzip bomb, oversized frame) → clean "history could not be verified" failure, nothing written, bounded memory. Tests in Task 1.
2. Reload/crash in the middle of the import → resume continues after the last committed batch, no duplicates, no lost batch. Test in Task 4.
3. A live message arrives for a chat while the import is writing the same chat (same message id) → one copy, live status/receipts not clobbered by the older archive copy. Test in Task 4.
4. Browser clock far in the future → timer sweep deletes nothing that Signal server time says is still valid. Test in Task 5.
5. Archive names with RTL overrides, zero-width or 10 000-character values → bounded and rendered escaped. Tests in Tasks 3 and 6.

---

### Task 1: Archive reader (spike + verified frame stream)

**Files:**
- Create: `core/src/backup/mod.rs`, `core/src/backup/reader.rs`, `core/src/backup/tests.rs`, `core/proto/Backup.proto` (pinned copy of libsignal v0.108.1 `rust/message-backup/src/proto/backup.proto`, only if approach B) 
- Modify: `core/Cargo.toml`, `core/build.rs`, `core/src/lib.rs`

**Interfaces:**
- Produces: `pub struct BackupKeys` (derived AES/HMAC keys, zeroized on drop) and `pub fn derive_keys(ephemeral_backup_key: &[u8; 32], own_aci: &Aci) -> Result<BackupKeys, BackupError>`; `pub fn verify_archive(ciphertext: &[u8], keys: &BackupKeys) -> Result<(), BackupError>`; `pub fn frames<'a>(ciphertext: &'a [u8], keys: &BackupKeys) -> Result<FrameIter<'a>, BackupError>` where `FrameIter: Iterator<Item = Result<(u64 /*frame index*/, Frame), BackupError>>` and only exists after `verify_archive` succeeded (call it inside `frames`); `pub enum BackupError { Mac, Format(&'static str), TooLarge, Crypto }` (no content in messages). `Frame` is the libsignal or prost type for `BackupInfo` + `Frame`.
- Limits (constants in `mod.rs`): `MAX_ARCHIVE_BYTES = 512 MiB` ciphertext, `MAX_FRAME_BYTES = 4 MiB`, `MAX_DECOMPRESSED_BYTES = 4 GiB`.

- [ ] **Step 1: Spike approach A.** Add `libsignal-message-backup` (same git tag) and try `cargo build -p signal-web-core --target wasm32-unknown-unknown --release`. Record in the report: builds yes/no, added wasm size (compare `web/` bundle size before/after with the existing build script), whether it can read the legacy layout from a byte slice and yield frames incrementally. Choose A only if it builds, adds ≤ 1.5 MiB, and reads the legacy layout; otherwise B (own crypto layer + prost on the pinned `Backup.proto`). Key derivation may come from libsignal (`libsignal-account-keys` `BackupKey`/`MessageBackupKey`) under either approach if it builds. Write the decision and numbers into the report.
- [ ] **Step 2: Write failing tests** in `core/src/backup/tests.rs` using a test helper `fn make_archive(keys: &BackupKeys, frames: &[Frame]) -> Vec<u8>` (writer for tests only): `roundtrip_frames_in_order`, `bad_mac_rejected_before_decrypt` (flip one byte of ciphertext → `Err(BackupError::Mac)`), `truncated_rejected` (cut to 47 bytes → error, no panic), `oversized_frame_rejected` (varint length > `MAX_FRAME_BYTES` → `Format`), `gzip_bomb_bounded` (decompresses past `MAX_DECOMPRESSED_BYTES` → `TooLarge`), `key_derivation_matches_vector` (if libsignal ships a backup-id/key test vector, assert it; otherwise assert against a vector computed with libsignal's own function in the test). If libsignal's repo has link-and-sync/legacy test archives, add one as `core/src/backup/testdata/*.binproto.encrypted` with its key and assert frame count.
- [ ] **Step 3: Run** `cargo test -p signal-web-core backup::` — Expected: FAIL (module missing).
- [ ] **Step 4: Implement** per the Interfaces; constant-time MAC compare; zeroize keys and plaintext buffers.
- [ ] **Step 5: Run** `cargo test -p signal-web-core backup::` and the wasm build — Expected: PASS, wasm builds.
- [ ] **Step 6: Commit** `core: verified link-and-sync archive reader`.

### Task 2: Link with history: capability, transfer_archive wait, download, import state

**Files:**
- Modify: `core/src/provision.rs` (capabilities), `core/src/client.rs` (`start_linking` gains `with_history: bool`; post-link wait), `core/src/wasm/mod.rs` (`startLinking(deviceName, withHistory, onUrl)`), `ui/src/core/signal_web_core.d.ts`
- Create: `core/src/backup/transfer.rs`, `core/src/backup/state.rs`

**Interfaces:**
- Consumes: Task 1 `derive_keys`, `verify_archive`.
- Produces:
  - `pub enum TransferOutcome { Archive { cdn: u32, key: String }, NoHistory, RelinkRequested, Skipped }`
  - `async fn wait_for_archive(chat, deadline_ms: u64, skip: &Signal) -> Result<TransferOutcome, CoreError>` (300 s polls, 204 → again, 404 → `NoHistory`, `CONTINUE_WITHOUT_UPLOAD` → `NoHistory`).
  - Vault record `import/state` (namespace `import`, key `state`), versioned: `ImportState { v: 1, ephemeral_backup_key: [u8;32] (zeroized), cdn: u32, cdn_key: String, archive_id: [u8;32] /* SHA-256 of cdn_key */, next_frame: u64, counters: ImportCounters }`; `ImportCounters { conversations, messages, skipped_expired, skipped_unsupported, skipped_invalid }` (all `u64`).
  - `async fn save_state/load_state/clear_state(store)`; `clear_state` deletes the record and also removes `ephemeral_backup_key` from `StoredAccount` (zeroize in memory).
  - `Client::history_status() -> HistoryStatus` and new `Event::HistoryProgress { phase: "waiting"|"downloading"|"verifying"|"importing"|"done"|"failed", done: u64, total: u64, detail: Option<String> }` (detail is a fixed code like `"no_history"`, `"relink"`, `"expired"`, `"unverified"`, never content).
  - `Client::skip_history()` (ends the wait → `Skipped`, clears state).
- [ ] **Step 1: Failing tests** (`core/src/client/tests.rs` with the existing fake chat/CDN): `qr_lists_backup5_only_with_history` (URL contains `capabilities=nopni%2Cnopni2%2Cbackup5` / without), `wait_polls_until_200` (204,204,200 → `Archive`), `wait_404_is_no_history`, `wait_continue_without_upload_is_no_history`, `wait_relink_requested`, `wait_skip_ends_early`, `state_persisted_before_download_and_cleared_on_skip` (after `Archive`: `import/state` exists with the locator; after skip: record gone and `StoredAccount` has no backup key), `resume_after_reload_uses_stored_locator` (new `Client` over the same store downloads the same `cdn_key` without a new poll), `cdn_404_on_resume_ends_expired` (detail `"expired"`, state cleared).
- [ ] **Step 2: Run** `cargo test -p signal-web-core` — Expected: the new tests FAIL.
- [ ] **Step 3: Implement.** After `persist_link`, if `with_history` and the provisioning message carried a key: emit `waiting`, `wait_for_archive`, on `Archive` save state (before downloading), download via the existing CDN path into worker memory with `MAX_ARCHIVE_BYTES`, emit `verifying`, `verify_archive`, then hand off to Task 4's importer (until Task 4 exists: a stub that clears state and emits `done`). Linking returns once linked; the history work runs as a spawned future that `lock()` cancels (state stays for resume) and `skip_history()` cancels (state cleared). On unlock, if `import/state` exists, resume automatically.
- [ ] **Step 4: Run** tests and `cargo build --target wasm32-unknown-unknown` — Expected: PASS.
- [ ] **Step 5: Commit** `core: link with history transfer (backup5, transfer_archive, resumable state)`.

### Task 3: Records: message timers, attachment integrity, name records, display names

**Files:**
- Modify: `core/src/model.rs`, `core/src/attachment.rs`, `core/src/receive.rs` (title lookup), `core/src/client.rs` (`conversations()` view)
- Create: `core/src/names.rs`

**Interfaces:**
- Produces:
  - `Message` gains `expires_in_ms: Option<u64>`, `expires_at: Option<u64>`; new record version for messages (old versions decode with both `None`).
  - `AttachmentRef.digest: Vec<u8>` becomes `integrity: Integrity` with `pub enum Integrity { EncryptedDigest(Vec<u8>), PlaintextHash(Vec<u8>) }` (new record version; old records map to `EncryptedDigest`). `decrypt_attachment` verifies SHA-256 of the blob for `EncryptedDigest` (as today) or SHA-256 of the decrypted plaintext for `PlaintextHash` (after MAC check, before returning bytes).
  - `contact/<aci>` record v1: `ContactNames { nickname_given, nickname_family, system_given, system_family, profile_given, profile_family: Option<String>, e164: Option<String>, profile_key: Option<[u8;32]> (zeroized) }`; legacy M1/M2a plain-string `contact` values decode as `system_given`.
  - `group/<groupId>` record v1: `GroupInfo { title: Option<String>, master_key: [u8;32] (zeroized) }`, keyed by the conversation id (`g:` + hex(SHA-256(master key))).
  - `names::display_name(contact: Option<&ContactNames>, service_id: &str) -> String` and `names::group_title(info: Option<&GroupInfo>, conv_id: &str) -> String`; `Conversation` view title is computed with them when listed, not stored.
  - `names::bound(s: &str) -> String`: trims to 256 chars, strips C0/C1 controls (bidi handled by the renderer as today).
- [ ] **Step 1: Failing tests:** `old_message_record_decodes_without_timers`, `message_record_roundtrip_with_timers`, `old_attachment_record_decodes_as_encrypted_digest`, `plaintext_hash_attachment_verifies` and `plaintext_hash_mismatch_rejected` (in `attachment/tests.rs`), `name_precedence` (table: nickname > system > profile > e164 > short id), `group_title_falls_back_to_short_id`, `legacy_contact_string_is_system_name`, `bound_trims_and_strips_controls` (10 000 chars → 256; `\u{202E}` kept for renderer, `\u{0007}` removed), `conversation_title_computed_from_contact_record` (store a contact record after the conversation exists → listed title changes, conversation record not rewritten).
- [ ] **Step 2: Run** `cargo test -p signal-web-core` — Expected: FAIL.
- [ ] **Step 3: Implement** with new version tags; keep `Debug` redaction for keys/hashes.
- [ ] **Step 4: Run** — Expected: PASS (all existing tests still pass).
- [ ] **Step 5: Commit** `core: versioned timers, attachment integrity, name records, computed titles`.

### Task 4: Importer: frames → records, batched, idempotent, resumable

**Files:**
- Create: `core/src/backup/import.rs`, `core/src/backup/import_tests.rs`
- Modify: `core/src/backup/mod.rs`, `core/src/client.rs` (replace Task 2 stub)

**Interfaces:**
- Consumes: Task 1 `frames`, Task 2 `ImportState`/`save_state`/`clear_state`/`Event::HistoryProgress`, Task 3 records and `names::bound`.
- Produces: `async fn import(store, account: &StoredAccount, frames: FrameIter, state: &mut ImportState, now_server_ms: u64, on_progress: &dyn Fn(u64, u64)) -> Result<ImportCounters, CoreError>`; constant `IMPORT_BATCH = 200` records per vault commit.
- Mapping (implementer writes the full table into the report): `Recipient.contact` → `contact/<aci>` (fields per Task 3, profile key); `Recipient.group` → `group/<conv id>` (title from `snapshot.title`, `masterKey`); `Chat` → `conv` (kind, id from recipient: ACI string or `g:` id); `ChatItem` standard message → `msg/<conv>` + `msgidx` (id `<author>.<dateSent>`, `received_ts` from incoming `dateReceived`/outgoing `dateSent`, status from outgoing send status, body bounded, attachments → `AttachmentRef` with transit locator and `Integrity`; no locator → attachment marked unavailable), `expiresInMs`/`expireStartDate` → timers; already expired (by `now_server_ms`) → `skipped_expired`; other item types → `skipped_unsupported`; invalid → `skipped_invalid`. Self recipient and release-notes chat are skipped silently.
- Idempotence: message/msgidx/conv writes are put-if-absent; an existing (live) message is never overwritten; contact/group records are merged field-wise (non-empty archive value fills an empty field, never replaces a non-empty one).
- Resume: `state.next_frame` and counters are saved in the same vault commit as each batch; frames below `next_frame` are skipped.
- [ ] **Step 1: Failing tests** (fixtures via Task 1's `make_archive`): `imports_contacts_groups_chats_messages`, `group_conv_id_matches_live_scheme` (same master key → same id as `Target::group`), `reimport_writes_nothing`, `live_message_not_overwritten` (Review Focus 3: pre-store a live message with status Read; import older copy → unchanged), `resume_after_interrupt_continues` (Review Focus 2: fail the vault after batch 2 of 5; rerun with saved state → every message once), `expired_skipped_and_counted`, `unsupported_items_counted`, `attachment_without_locator_is_unavailable`, `oversized_fields_bounded`, `progress_reported`.
- [ ] **Step 2: Run** `cargo test -p signal-web-core backup::` — Expected: FAIL.
- [ ] **Step 3: Implement**; on completion `clear_state` and emit `done` with counters in `detail`-free numeric fields (`done`=messages, `total`=messages+skipped).
- [ ] **Step 4: Run** full `cargo test -p signal-web-core` and wasm build — Expected: PASS.
- [ ] **Step 5: Commit** `core: history importer (batched, idempotent, resumable)`.

### Task 5: Disappearing timers and the sweep

**Files:**
- Create: `core/src/expiry.rs`, `core/src/expiry/tests.rs` (or inline tests module)
- Modify: `core/src/receive.rs` (incoming `expireTimer`, read/read-sync start), `core/src/send.rs` (outgoing timer from the conversation's current timer, start at send), `core/src/client.rs` (server time, sweep scheduling), `core/src/model.rs` (`Conversation.expire_timer_s: Option<u32>` with record version)

**Interfaces:**
- Consumes: Task 3 `Message.expires_*`.
- Produces: `async fn sweep(store, now_server_ms: u64) -> Result<Vec<Event>, CoreError>` deleting each expired message with its `msgidx`, attachment refs and kept media (`kept.rs` deletion), emitting `Event::MessageRemoved { conv_id, message_id }` (new variant) and a `ConversationUpdated`; `Client` tracks `server_offset_ms` from the latest `x-signal-timestamp` and runs `sweep` at session start (after the first server timestamp) and every 60 s while connected, plus once after each import batch.
- [ ] **Step 1: Failing tests:** `incoming_timer_starts_on_read`, `incoming_timer_starts_on_read_sync`, `outgoing_timer_starts_at_send`, `sweep_deletes_expired_with_index_and_kept_media`, `sweep_uses_server_time_not_browser_clock` (Review Focus 4: browser clock +10 years, server time now → nothing deleted), `sweep_waits_for_server_time` (no server timestamp yet → no sweep), `timer_change_message_updates_conversation_timer`.
- [ ] **Step 2: Run** — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** full tests + wasm build — Expected: PASS.
- [ ] **Step 5: Commit** `core: disappearing timers with a server-time sweep`.

### Task 6: UI: history option and progress, reset, names, unavailable media

**Files:**
- Modify: `ui/src/renderer/main.ts`, `ui/src/renderer/render.ts`, `ui/src/renderer/renderer.css`, `ui/src/shell-app.ts`, `ui/src/worker-logic.ts`, `ui/src/worker.ts`, `ui/src/protocol.ts` (strict parsers for the new events/requests), `core/src/client.rs` + `core/src/wasm/mod.rs` (`resetData(confirmText)`), UI tests next to the existing ones
- Docs: `README.md` (one line), `docs/protocol/signal-facts.md` (note: implemented)

**Interfaces:**
- Consumes: `startLinking(deviceName, withHistory, onUrl)`, `skipHistory()`, `Event::HistoryProgress`, `Event::MessageRemoved`, computed titles.
- Produces: `Client::reset_data(confirm: &str) -> Result<(), CoreError>` — only proceeds when `confirm == "RESET"`; deletes namespaces `conv`, `msg/*`, `msgidx`, `contact`, `group`, `kept`, `import`, `theme`, the account/session records, then locks; UI copy (exact): heading "Reset signal-web data", body "This deletes all signal-web messages, names and kept media from your vault. Old data leaves the vault and its replicas at the vault's next compaction. Afterwards, remove the old “signal-web” entry under Settings › Linked devices on your phone, then link again.", input label "Type RESET to confirm".
- Link screen: checkbox "Transfer message history" (checked by default) under the QR heading; progress panel texts: waiting "Waiting for your phone to send your history… (up to N min)" with button "Skip history"; downloading "Downloading history (X MB)"; verifying "Checking history"; importing "Importing messages (done / total)"; done "History imported: M messages. K items not shown."; failures: no_history "Your phone sent no history.", relink "Your phone asked to link again.", expired "History is no longer available.", unverified "History could not be verified and was not imported."
- Attachment without locator: "Not available in transferred history".
- [ ] **Step 1: Failing tests** (existing UI test setup): protocol parser accepts `HistoryProgress`/`MessageRemoved` with exact shapes and rejects extra/missing fields; renderer shows each progress text; reset requires exactly `RESET`; long/RTL names render escaped and bounded (Review Focus 5); core test `reset_requires_exact_confirm_and_deletes_all_namespaces`.
- [ ] **Step 2: Run** the UI test command and `cargo test` — Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** UI tests, `cargo test`, full web build (existing scripts) — Expected: PASS.
- [ ] **Step 5: Commit** `ui: history transfer, progress, reset, computed names`.
