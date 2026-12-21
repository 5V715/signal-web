# Replies, Mentions and Spoilers Implementation Plan (PR 2 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replies show a quote box (author, excerpt, attachment label, jump to the original), @-mentions show as highlighted "@Name", and spoiler ranges stay hidden until tapped — for live messages, sync transcripts, edits and the history import. Also: updates of a loaded message no longer yank the chat to the bottom.

**Architecture:** A new message record version `V6` (= V5 + `quote` + `ranges`) stores the quote (target ts, author ACI, bounded text, its own ranges, attachment summaries, flags) and the body's mention and spoiler ranges (mention ACIs stay in the vault). The core resolves every name (quote author, mentioned members) into the view, which carries display text plus ranges as offsets — never ids. The renderer applies ranges over `safeText` output by UTF-16 offset, dropping invalid ones.

**Tech Stack:** Rust core (prost, postcard, encrypted store), TypeScript worker/shell/renderer, node tests.

**Spec:** `docs/superpowers/specs/2026-12-20-message-features-design.md`

## Global Constraints

- Mirror Signal Desktop: quote handling (lookup of the original, "not found", what happens when the original is edited or deleted), body-range validation and limits, the mention placeholder, spoiler behaviour and every new English text come from Desktop's source (`/home/claude/ref/Signal-Desktop/ts`, `_locales/en/messages.json`, Desktop 8.42.0-alpha.1) and are pinned in `docs/protocol/signal-facts.md` with file and line before they are coded. Where Desktop and the protocol differ, Desktop wins; deliberate differences are marked DIFFERS.
- Text formatting other than spoilers (bold, italic, strikethrough, monospace) is ignored (non-goal), but its ranges never break mention or spoiler rendering.
- V1–V5 records keep decoding; `V6` decodes strictly; every new list and string bounded; record invariants extended (a tombstone has no quote and no ranges); `Debug` redacts quote text and range targets.
- Views and events never carry ACIs, service ids or phone-number ids: quote author and mention names come from `names::member_name`, never an id; unknown → `"Unknown member"`.
- Ranges in views: `{start, length, kind}` with `kind` one of `mention` (plus `name`) or `spoiler`, UTF-16 offsets validated against the text length, sorted, non-overlapping within a kind; invalid, overlapping or out-of-range ranges are dropped in the core and again in the UI parser (strict: reject the message on malformed shape, drop only semantically invalid ranges as Desktop does).
- The renderer puts every string into the DOM via `safeText`/`textContent`; spoiler text is not in the DOM's visible text until revealed (render it in an element whose content is set only on reveal, or as a blurred element with `aria-hidden` and no accessible name containing the text — pick the one that keeps the text out of screen-reader output until revealed and document it).
- A delete for everyone of a message also wipes its quote and ranges (Task 1 invariant). A quote of a deleted message in *another* message follows Desktop (pinned).
- No identifiers or content in errors, logs or `Debug`; lock order keep → aci → gate → read-sync → persist.
- New user-visible texts: exactly Desktop's English strings for the quote labels and states, listed in the PR for the owner's sign-off.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`.

## Review Focus

1. **A mention range pointing outside the body, overlapping another mention, or with a malformed ACI:** dropped; the body still shows; no id ever shown.
2. **A spoiler covering a mention:** the mention name stays hidden with the spoiler until revealed.
3. **A quote whose original is not stored, is in another conversation, or was deleted for everyone:** shows exactly as Desktop (text from the quote itself, "not found" state, or the deleted state); the jump does nothing outside the conversation.
4. **A quote text of 10,000 characters with bidi controls:** bounded as Desktop, shown via `safeText`.
5. **An edit that changes mentions:** the view's ranges follow the new body; old ranges never apply to the new text.

---

### Task 1: Facts, V6 record and views

**Files:**
- Modify: `docs/protocol/signal-facts.md` (new section "Replies, mentions and spoilers")
- Modify: `core/src/model.rs` (`Quote`, `BodyRange`, `Message`, record V6, invariants, `MessageView`, `Debug`)
- Modify: `core/src/receive.rs` (`with_member_names`: resolve quote author and mention names)
- Test: `core/src/model.rs` tests, `core/src/receive/tests.rs`

**Interfaces:**
- Produces: `Message.quote: Option<Quote>`, `Message.ranges: Vec<BodyRange>`.
- Produces: `pub struct Quote { pub target_ts: u64, pub author: String /* ACI */, pub text: String, pub ranges: Vec<BodyRange>, pub attachments: Vec<QuotedAttachment>, pub kind: QuoteKind }`, `pub struct QuotedAttachment { pub content_type: String, pub file_name: Option<String> }` (no thumbnail), `pub enum BodyRange { Mention { start: u32, length: u32, aci: String }, Style { start: u32, length: u32, style: Style } }` with `Style` = Desktop's set; bounds `MAX_RANGES`, `MAX_QUOTE_TEXT`, `MAX_QUOTED_ATTACHMENTS` from the facts.
- Produces: `MessageView.ranges: Vec<RangeView>` (absent when empty), `MessageView.quote: Option<QuoteView>` (absent when none), `RangeView { start, length, kind: "mention"|"spoiler", name?: String }`, `QuoteView { author_name: String, text: String, ranges: Vec<RangeView>, attachment: Option<"photo"|"video"|"gif"|"audio"|"file">, target_id: Option<String> /* message id, only if stored in this conversation and not deleted */, state: "normal"|"not_found"|"deleted"|… /* per facts */ }`. Style ranges other than spoiler are not put in views.

- [ ] **Step 1: Pin the facts** from Desktop: how a received quote is stored and validated (`ts/messages/handleDataMessage.preload.ts`, `ts/messages/copyQuote.preload.ts`, `ts/messages/quotes.dom.ts`, `ts/util/doubleCheckMissingQuoteReference.preload.ts`), what the quote shows when the original is missing, edited or deleted, body-range validation and limits (`ts/types/BodyRange.std.ts`), the mention placeholder character, how spoilers render and reveal (`ts/components/conversation/`), and the exact English strings (`_locales/en/messages.json`) for every quote label and state. Cite file and line. Commit alone.
- [ ] **Step 2: Write the failing tests:** `v6_roundtrip_with_quote_and_ranges`; `v5_and_older_decode_with_no_quote_or_ranges`; `v6_rejects_out_of_bounds_lists_and_strings`; `v6_tombstone_has_no_quote_or_ranges`; `view_resolves_quote_author_and_mention_names_never_ids`; `view_drops_invalid_and_overlapping_ranges`; `view_keeps_only_spoiler_styles`; `quote_view_target_only_when_stored_in_same_conversation`; `quote_debug_is_redacted`.
- [ ] **Step 3: Run them** → FAIL. **Step 4: Implement.** **Step 5: Run** `cd core && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check` → pass. **Step 6: Commit** `core: V6 record with quotes and body ranges`.

### Task 2: Receive quotes and ranges

**Files:**
- Modify: `core/src/receive.rs` (data messages, sync transcripts), `core/src/receive/edit.rs` (edits carry ranges; quotes as Desktop says for edits)
- Test: `core/src/receive/tests.rs`

**Interfaces:**
- Consumes: Task 1 types and the facts.

- [ ] **Step 1: Write the failing tests:** `incoming_reply_stores_quote`; `quote_with_bad_author_or_ts_follows_desktop`; `mentions_and_spoilers_stored_from_body_ranges`; `malformed_ranges_dropped_as_desktop`; `edit_replaces_ranges` (Review Focus 5); `sync_transcript_reply_stores_quote`; `delete_wipes_quote_and_ranges`; `quote_text_bounded` (Review Focus 4).
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full core checks. **Step 5: Commit** `core: receive replies, mentions and spoilers`.

### Task 3: History import of quotes and ranges

**Files:**
- Modify: `core/src/backup/import.rs`
- Test: `core/src/backup/import_tests.rs`

- [ ] **Step 1: Write the failing tests:** `imported_reply_keeps_quote` (Backup `Quote`: `targetSentTimestamp` may be null → as Desktop's "not found"); `imported_mentions_and_spoilers_kept`; `imported_ranges_validated_like_live`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full core checks. **Step 5: Commit** `core: import replies, mentions and spoilers`.

### Task 4: UI — quote box, mentions, spoilers; scroll on updates

**Files:**
- Modify: `ui/src/protocol.ts` (strict `quote` and `ranges`), `ui/src/renderer/render.ts`, `ui/src/renderer/main.ts`, `ui/src/renderer/texts.ts`, renderer CSS, `ui/README.md`
- Test: `ui/test/protocol.test.mjs`, `ui/test/render.test.mjs`, `ui/test/contrast.test.mjs`

**Interfaces:**
- Consumes: Task 1 JSON (`quote`, `ranges`).

- [ ] **Step 1: Write the failing tests:**
  - parser: accepts valid `quote`/`ranges`; rejects wrong shapes, unknown kinds, names on spoilers, missing names on mentions, non-integer offsets; a deleted message with a quote or ranges is rejected.
  - render: quote box shows author name, excerpt (with its mentions as "@Name" and spoilers hidden), the attachment label per Desktop's strings, and the "not found"/"deleted" states per facts; clicking it scrolls to and briefly highlights the original only when `target_id` is loaded, otherwise does nothing; mentions render as highlighted "@Name"; a spoiler (also one covering a mention, Review Focus 2) is hidden and not in `textContent` until clicked or Enter/Space on it; invalid ranges are ignored and the body still renders; contrast of the quote box, mention and spoiler cover in both themes on both bubble surfaces (bind the CSS rules to measured pairs).
  - scroll: an update (`update: true`) scrolls to the end only when the view was within 80 px of the bottom; an addition keeps today's behaviour.
- [ ] **Step 2: Run** `cd ui && npm run build && npm test` → failures. **Step 3: Implement.** **Step 4: Run** `cd ui && npm run build && npm test && cd .. && scripts/check-sinks.sh` → `# fail 0`, OK. **Step 5: Commit** `ui: replies, mentions and spoilers; no jump on updates`.
