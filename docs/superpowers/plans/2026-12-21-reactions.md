# Reactions Implementation Plan (PR 3 of 4)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Reactions show as emoji chips with counts under the bubble (one per person, newest wins, removal honoured); tapping the chips shows who reacted — for live messages, sync transcripts and the history import.

**Architecture:** A new message record version `V7` (= V6 + `reactions`) stores, inside the message record, one reaction per reactor (reactor ACI, emoji, sent ts, received order), bounded. The receive path applies `DataMessage.reaction` (add/replace/remove) to the target found by `"{author}.{ts}"` (msgidx, editidx as the facts say), with Desktop's validation and early-arrival handling; a delete for everyone wipes reactions (tombstone invariant). The core resolves reactor names (and "You") into the view, which carries chips `{emoji, count, mine}` and a reactor list `{name, emoji}` — never ids.

**Tech Stack:** Rust core (prost, postcard, encrypted store), TypeScript worker/shell/renderer, node tests.

**Spec:** `docs/superpowers/specs/2026-12-20-message-features-design.md`

## Global Constraints

- Mirror Signal Desktop: reaction validation (emoji validity, target lookup, who may react, group membership, 1:1 rules, removals, timestamps), ordering, early-arriving reactions, reactions on edited or deleted messages, sync transcripts, and every English string come from Desktop (`/home/claude/ref/Signal-Desktop`: `ts/messageModifiers/Reactions.preload.ts`, `ts/reactions/`, `ts/state/selectors`, `ts/components/conversation/`, `_locales/en/messages.json`, 8.42.0-alpha.1), pinned in `docs/protocol/signal-facts.md` (new section 5) with file and line before coding. Deliberate differences are marked DIFFERS.
- V1–V6 keep decoding; `V7` strict; reactions bounded (count per message and emoji length from the facts, else a pinned bound); invariant: a tombstone has no reactions; `Debug` redacts reactor ACIs and emoji.
- Early-arriving reactions (target not stored yet) are held **in memory only**, bounded, cleared on lock — the same pattern as held edits and deletes (PR 1). A reaction from a sender who is not a member of the target's group (as Desktop decides membership) is ignored.
- Views and events never carry ACIs: reactor names via `names::member_name` with `MemberNames` (`"You"` for us, `"Unknown member"` otherwise). Emoji are text, rendered via `safeText`, bounded.
- Removing a message (expiry, delete for everyone, import tombstone) removes its reactions in the same record write; no separate index survives.
- Lock order keep → aci → gate → read-sync → persist; no network under a lock; importer reads before writes; no identifiers or content in errors, logs or `Debug`.
- New user-visible texts: exactly Desktop's English strings, listed in the PR for sign-off.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`.

## Review Focus

1. **A reaction from someone not in the group, or to a message in another conversation:** ignored, nothing but the envelope dedupe entry written.
2. **The same person reacting twice, then removing:** one chip changes, then disappears; counts stay right; as Desktop, someone else's reaction replaces the stored one in arrival order (an older timestamp arriving later still replaces); an older reaction (lower ts) arriving late does not override a newer one **only for our own reactions from a sync transcript** (Desktop's `FromSync` rule, facts 5.4).
3. **A reaction to a message deleted for everyone, or a delete after reactions:** as Desktop (ignored / wiped), never stored on a tombstone.
4. **A 300-character or invalid emoji, or bidi controls in it:** rejected as Desktop; nothing breaks the bubble layout.
5. **A reaction arriving before its message:** held in memory, applied when the message arrives, lost on lock (documented).

---

### Task 1: Facts, V7 record and views

**Files:**
- Modify: `docs/protocol/signal-facts.md` (new section 5 "Reactions")
- Modify: `core/src/model.rs` (`Reaction`, `Message.reactions`, V7, invariants, `MessageView.reactions`, `Debug`)
- Modify: `core/src/receive.rs` (`with_member_names` fills reactor names)
- Modify: `core/src/receive/delete.rs` (a delete for everyone clears and zeroizes the reactions; added after review: the V7 tombstone invariant needs it)
- Create: `core/src/emoji.rs` (Desktop's emoji table, generated) and `core/tools/gen_emoji.py` (the generator, run by hand)
- Test: `core/src/model.rs` tests, `core/src/receive/tests.rs`

**Interfaces:**
- Produces: `pub struct Reaction { pub reactor: String /* canonical ACI */, pub emoji: String, pub sent_ts: u64 }` (list position is the arrival order), `Message.reactions: Vec<Reaction>`, bounds `MAX_REACTIONS`, `MAX_EMOJI_BYTES` (from facts).
- Produces: `MessageView.reactions: Option<ReactionsView>` (absent when none): `ReactionsView { chips: Vec<{emoji, count, mine, name?}>, by: Vec<{name, emoji, group}>, tabs: Vec<u32>, more: Option<{count, mine}> }`, ordered as Desktop orders them.

- [ ] **Step 1: Pin the facts** (Reactions.preload.ts, ts/reactions/*, the selectors and components that render reactions, `_locales/en` strings). Commit alone.
- [ ] **Step 2: Write the failing tests:** `v7_roundtrip_with_reactions`; `v6_and_older_decode_with_no_reactions`; `v7_rejects_out_of_bounds_and_duplicate_reactors`; `v7_tombstone_has_no_reactions`; `view_groups_chips_and_counts_as_desktop`; `view_names_reactors_never_ids_and_marks_mine`; `reaction_debug_is_redacted`.
- [ ] **Step 3: Run** → FAIL. **Step 4: Implement.** **Step 5: Run** `cd core && cargo test && cargo clippy --all-targets -- -D warnings && cargo fmt --check`. **Step 6: Commit** `core: V7 record with reactions`.

### Task 2: Receive reactions

**Files:**
- Modify: `core/src/receive.rs`, new `core/src/receive/reaction.rs`, `core/src/receive/delete.rs` (wipe), `core/src/client.rs` (teardown clears held reactions)
- Test: `core/src/receive/tests.rs`

- [ ] **Step 1: Write the failing tests:** `reaction_adds_a_chip`; `second_reaction_replaces_first`; `removal_removes_chip`; `older_reaction_does_not_override_newer` (as facts); `non_member_reaction_ignored`; `reaction_in_other_conversation_ignored`; `reaction_to_deleted_message_as_desktop`; `delete_wipes_reactions`; `invalid_emoji_rejected`; `early_reaction_held_and_applied`; `held_reactions_cleared_on_lock`; `sync_transcript_reaction_applies`; `reaction_targets_edited_message_as_desktop`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement** (emit `MessageUpdated` after commit; reactions do not create messages, notifications follow Desktop). **Step 4: Run** the full core checks. **Step 5: Commit** `core: receive reactions`.

### Task 3: History import of reactions

**Files:**
- Modify: `core/src/backup/import.rs`
- Test: `core/src/backup/import_tests.rs`

- [ ] **Step 1: Write the failing tests:** `imported_reactions_kept_and_ordered` (Backup `Reaction` with `authorId` → recipient ACI, `sortOrder`); `imported_reactions_validated_like_live`; `held_live_reaction_applies_to_imported_message`; `refresh_keeps_or_replaces_reactions_as_desktop`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full core checks. **Step 5: Commit** `core: import reactions`.

### Task 4: UI — reaction chips and reactor list

**Files:**
- Modify: `ui/src/protocol.ts` (strict `reactions`), `ui/src/renderer/render.ts`, `ui/src/renderer/main.ts`, `ui/src/renderer/texts.ts`, renderer CSS, `ui/README.md`
- Test: `ui/test/protocol.test.mjs`, `ui/test/render.test.mjs`, `ui/test/contrast.test.mjs`

- [ ] **Step 1: Write the failing tests:** parser strict (shape, bounds, counts ≥ 1, `mine` boolean, names present); chips render emoji and count via `safeText` under the bubble, ours highlighted; activating the chips (click or Enter/Space) opens an accessible list of reactors with names and emoji, closable with Escape; a deleted message never has reactions; contrast of chips and the list in both themes bound to measured pairs.
- [ ] **Step 2: Run** `cd ui && npm run build && npm test` → failures. **Step 3: Implement.** **Step 4: Run** `cd ui && npm run build && npm test && cd .. && scripts/check-sinks.sh`. **Step 5: Commit** `ui: reaction chips and reactor list`.
