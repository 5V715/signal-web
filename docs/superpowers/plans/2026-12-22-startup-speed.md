# Startup speed, loading indicators and pending messages Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Faster start, loading indicators while the app fills in, and outgoing text messages that show at once with a "Sending" status. Owner: "Build all that please", 2026-12-22.

**Architecture:**
- The relay gets three changes:
  - it serves a strong ETag and answers 304 on a matching If-None-Match;
  - it serves precompressed `.br`/`.gz` siblings, built into the image, when the client accepts them;
  - the release build gets LTO.
- The shell and renderer get a startup screen ("Loading...", then "Connecting...") and a "Loading messages" state while the first lists arrive.
- The renderer shows a sent text immediately as a pending bubble with "Sending". The core's stored message replaces it when it arrives; on failure it becomes the existing "Not sent".

**Tech Stack:** Rust relay (hyper), Rust core (wasm-pack), TypeScript shell, worker and renderer, the Dockerfile, scripts/bundle.sh.

**Spec:** this plan header, and the design the owner approved in chat (2026-12-22 12:49–12:55). Desktop strings come from `_locales/en/messages.json`:
- `icu:loading` "Loading..." (L442)
- `icu:connecting` "Connecting..." (L1130)
- `icu:AxoOutgoingStatus.Sending` "Sending" (L66)

Record them in facts §6 and in the strings table.

## Global Constraints

- Maximum security.
  - Compression applies only to public static bundle files, never to API or tunnel responses (no BREACH surface).
  - The signed-bundle verification must keep working. Hashes are over the decoded bytes; check how the shell, worker and service worker verify, and keep that intact.
  - `.br`/`.gz` siblings are generated deterministically, so the build stays reproducible. Each is served only when its decoded bytes equal the original; check this at build time.
  - Path resolution stays as strict as it is now. A request for `x.br` directly gets nothing new.
- **ETag:** a strong ETag from a hash of the file bytes, together with `cache-control: no-cache`. A 304 has no body. Signed headers from `.headers.json` still apply.
- The renderer stays untrusted.
  - A pending bubble holds only what the renderer itself typed. No ids from the core until the core answers.
  - DOM is built with textContent only, and the CSP is unchanged.
  - Pending text is zero-filled or dropped on lock and wipe, like the existing sending queue (`wipeSending`).
- Desktop's strings only, kept in texts.ts. Accessibility: status text is announced politely and is keyboard-reachable where it is interactive.
- Lock order, no ids in logs, test first, commit only (the controller pushes). Commit trailers:
  - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
  - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`

## Review Focus

1. **A browser that sends no Accept-Encoding, or only `identity`,** gets the plain file with the same headers and ETag rules.
2. **A second load with an unchanged bundle** gets 304 for every file, and the app still verifies and starts.
3. **Pressing Enter twice quickly, or sending while offline:** each message gets its own pending bubble, in order. None is lost or duplicated when the core's messages arrive.
4. **Locking, or switching chats, while a text is pending:** nothing stale stays on screen. The pending text is wiped on lock.
5. **A start that never connects** shows "Connecting..." and does not hang on "Loading..." forever.

---

### Task 1: Relay ETag, precompressed files, smaller build

**Files:** `relay/src/static_files.rs`, relay tests, `scripts/bundle.sh` (plus a small deterministic compressor, either `scripts/` or a relay build step), `Dockerfile`, `Cargo.toml` (`[profile.release] lto = true`, `codegen-units = 1`), README/docs.

- [ ] **Step 1: Write the failing tests:**
  - `etag_and_304`
  - `serves_br_or_gz_when_accepted_else_identity` (Review Focus 1)
  - `vary_accept_encoding_set`
  - `compressed_sibling_not_served_directly`
  - `headers_json_still_applied_to_compressed`
  - a bundle test: siblings are deterministic, and their decoded bytes equal the original
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.**
  - Measure the wasm size before and after LTO, and gzip and br sizes, and report them.
  - If `opt-level` changes, keep crypto speed in mind and justify the choice.
- [ ] **Step 4: Run** the relay tests, core checks, and scripts tests.
- [ ] **Step 5: Commit**

### Task 2: Loading indicators

**Files:** `ui/src/shell-app.ts`, `ui/src/worker-logic.ts` (only if a state is missing), `ui/src/protocol.ts`, `ui/src/renderer/{main,render,texts}.ts`, `renderer.css`, `ui/README.md`, facts.

Owner, 2026-12-22 13:23: "In the initial loading of the wasm show an indication of the loading state".

The first-load view covers the service worker install and update fetches, the core wasm download, and the compile and instantiate step.
- Show a determinate progress bar: bytes received of the manifest's known size. The signed manifest has sizes; otherwise use Content-Length.
- During compile/instantiate, show an indeterminate state.
- Use Desktop's "Loading..." (`icu:loading`) as the label.
- Use a native `<progress>` or role=progressbar with aria-valuenow.
- Show no ids, URLs or hashes.
- Progress must not bypass or weaken verification: the bytes are still hashed before use.

- [ ] **Step 1: Write the failing tests:**
  - `first_load_shows_wasm_download_progress`
  - `compile_step_shows_indeterminate_loading`
  - `startup_shows_loading_until_core_ready`
  - `connecting_shown_until_online` (Review Focus 5)
  - `chat_list_shows_loading_until_first_list`
  - `messages_show_loading_until_first_page`
  - `indicators_clear_on_lock`
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the ui tests, tsc and check-sinks. **Step 5: Commit**

### Task 3: Pending outgoing text messages

**Files:** `ui/src/renderer/{main,render,compose,texts}.ts`, `renderer.css`, plus shell/worker only if an answer id is needed to match pending to stored.

- [ ] **Step 1: Write the failing tests:**
  - `enter_shows_pending_bubble_with_sending`
  - `stored_message_replaces_pending`
  - `failure_turns_pending_into_not_sent`
  - `two_quick_sends_keep_order` (Review Focus 3)
  - `lock_or_switch_drops_pending` (Review Focus 4)
  - `reply_and_mentions_shown_in_pending`
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** Match a pending bubble to its stored message the way attachments' sending items already do (reuse `renderSending`/`updateSending` if they fit). **Step 4: Run** the ui tests, tsc and check-sinks. **Step 5: Commit**

### Task 4: Notification content setting

> Superseded 2026-12-22: the one-time OS warning was removed (owner ruling; facts 6.13).

Owner, 2026-12-22 13:04: "We should also allow if notification shows content or just new message".

Desktop's setting (`_locales/en/messages.json`):
- `icu:nameAndMessage` "Name, content, and actions" (L3084)
- `icu:nameOnly` "Name only" (L3092)
- `icu:noNameOrMessage` "No name or content" (L3088)

Desktop's notification texts: facts §5.11/§5.12 (`icu:notificationSenderInGroup`, `icu:notificationReactionMessage`, `icu:unknownContact`). Pin the message-body rules (attachments, spoilers, mentions, view-once, disappearing) from Desktop's notifications service and getNotificationTextForMessage, with cites.

Rules:
- **Default:** stays "No name or content", today's behaviour. It's the owner's earlier "Anonymous only" choice and the maximum-security default.
- **Storage:** the setting is stored in the vault (`settings/notify` record or beside it) and is off on lock.
- **Notification text:** built in the core or the worker from stored data. It never comes from the renderer.
- **What never reaches the OS:** spoiler text, view-once content, and anything the setting doesn't allow. Note this in facts.
- **"Actions":** signal-web has no reply/mark-read actions in notifications. Record this as DIFFERS, and still use Desktop's label.
- **OS persistence warning:** the settings UI explains, once, that the OS may keep notification text outside the vault. Use Desktop's wording if Desktop has one; otherwise note it in facts as an INFERRED string for owner sign-off.

- [ ] **Step 1: Write the failing tests:**
  - `default_is_no_name_or_content`
  - `name_only_shows_sender_and_group`
  - `name_and_content_shows_text_per_desktop_rules`
  - `spoiler_and_view_once_never_shown`
  - `setting_persists_in_vault_and_clears_on_lock`
  - `reaction_notifications_follow_the_setting`
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full core and ui checks. **Step 5: Commit**

### Task 5: Emoji `:shortcode` completion and emoji picker

Owner, 2026-12-22 13:57: "I'm missing the signal desktop way of writing emojis with :something and a picker".

Mirror Desktop. Pin the behaviour and strings with cites in a new facts section.

- **Sources:**
  - Desktop's fun picker: `ts/components/fun/*`, strings `icu:FunPicker__*` and `icu:FunPanelEmojis__*` (messages.json L4045 ff.).
  - The emoji completion in the composition input: Desktop's quill emoji completion. Pin its trigger (`:` plus a minimum length), matching, the number of results, keyboard handling, and how the chosen result is inserted.
  - Skin tones: Desktop's default skin tone setting and per-emoji choice.
- **Data:** names, keywords and categories for every emoji in core's table (core/tools/gen_emoji.py, pinned emoji-data commit 457ad4f, SHA-256 0f4bf05a…). Generate them from the same pinned source, deterministically, and ship them in the renderer bundle as public static data. No network fetch at runtime.
- **Picker:**
  - a composer button that opens it;
  - Desktop's categories and Recents, search, skin tones, arrow-key grid navigation, and Escape to close;
  - inserting at the caret, which keeps the mention ranges (`Mentions.sync`) correct.
- **Reactions:** the reaction menu gets Desktop's "more" entry, which opens the same picker. Any emoji in core's table is then allowed. This replaces the six-only limit; update the protocol's `react` validation to core's table and facts §6.6.
- **Recents and skin tone:** stored in the vault through the worker. They are owner settings, not renderer storage, and stay bounded.
- **Rendering:** emoji render as text (system font). Desktop's image sprites are not bundled; record this as DIFFERS.
- **Accessibility:** a labelled grid, roving focus, 44 px targets, and reduced motion.

- [ ] **Step 1: Write the failing tests:**
  - `colon_two_chars_opens_completion`
  - `enter_or_tab_inserts_emoji_and_keeps_mentions`
  - `picker_search_categories_recents`
  - `skin_tone_applies`
  - `reaction_more_opens_picker_any_table_emoji`
  - `protocol_rejects_non_table_emoji`
  - `recents_persist_in_vault`
  - `emoji_data_generation_is_deterministic`
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full ui, web and core checks. **Step 5: Commit**

### Task 6: ArrowUp edits the last message

Owner, 2026-12-22 15:38: "Pressing up should lead to editing the last message".

Mirror Desktop, `ts/components/CompositionArea.dom.tsx` L536-558 and L976-995:
- ArrowUp in the focused composer starts editing the last editable message (`lastEditableMessageId`). Pin how Desktop's selector picks it: the newest own message that passes canEditMessage.
- It does nothing when:
  - an overlay is open;
  - an IME composition is active (`event.isComposing`);
  - the composer isn't focused;
  - a draft exists (text, files or a quote);
  - there is no editable message.
- When it does nothing, it doesn't prevent the default (the caret moves as usual).
- Reuse PR 4's edit mode (`startEdit`) and its canEdit/editAnyTime flags. Add facts §6.9 cites.

- [ ] **Step 1: Write the failing tests:**
  - `arrow_up_in_empty_composer_edits_last_editable`
  - `arrow_up_with_draft_or_overlay_or_ime_does_nothing`
  - `arrow_up_skips_non_editable`
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the ui tests, tsc and check-sinks. **Step 5: Commit**

### Task 7: Every sent and received media item and file can be saved to disk

> Superseded 2026-12-22: Save all was removed; attachments are saved one at a time (owner ruling; facts 6.15).

Owner, 2026-12-22 17:01: "All media and files send/received should be exportable - download to disk".

Today attachment tiles have Save (`saveAttachment` → the shell's `confirmSave` dialog → `saveBytes`), and the bytes never reach the renderer. Close every gap against Desktop.

- **Audit every place media appears:**
  - received and sent images, video, voice, audio, files and stickers;
  - albums;
  - the full-screen viewer;
  - quotes' thumbnails;
  - our own sent attachments, including ones not kept and still in the send queue or failed;
  - attachments from history import.

  Each one must offer Save where Desktop does.
- **Desktop entry points** (pin with cites):
  - the message menu "Download" (`icu:MessageContextMenu__download`, L1633), which saves every attachment of the message;
  - the lightbox's save button (`icu:save` L2145 or the lightbox's own key);
  - `icu:downloadAttachment` (L1333);
  - view-once media and expired or deleted messages are never saveable, as in Desktop.
- **Sent attachments:**
  - Can the core open our own sent attachment from its CDN pointer, or from the kept vault copy? If a sent, not-kept attachment's bytes are gone and its pointer is ours, download and decrypt it from the CDN as for received ones.
  - Record any case that can't be saved as DIFFERS.
- **Security:**
  - Saving is the only path that writes outside the vault, and it always goes through the shell's confirm dialog. The dialog's click has user activation, and the renderer can't click it.
  - File names are sanitized (`saveFileName`), with no path from the sender.
  - Never auto-save.
  - "Save all" for a message asks once and saves each file through the same path, bounded in count and bytes.
- **Accessibility:** buttons are labelled, and the menu entry is keyboard-reachable.

- [ ] **Step 1: Write the failing tests:**
  - `every_attachment_kind_offers_save`
  - `sent_attachment_can_be_saved`
  - `viewer_has_save`
  - `message_menu_download_saves_all_after_one_confirm`
  - `view_once_and_deleted_cannot_be_saved`
  - `renderer_cannot_trigger_save_without_shell_confirm`
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full core, ui and web checks. **Step 5: Commit**
