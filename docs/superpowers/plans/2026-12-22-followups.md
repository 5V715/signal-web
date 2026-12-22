# Follow-ups after PR 4 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Notify for reactions to our messages (owner: "Yes on the notifications"), and fix the minors left open after PR 4 (owner: "please also fix the minors").

**Architecture:** The core emits a content-free event when a reaction counts for a notification under Desktop's rule (facts §5.11). The worker turns it into the existing `incoming` post, so the shell shows the same fixed "New message" notification it already shows for messages. The minors are core and CI fixes in the areas they name.

**Tech Stack:** Rust core (wasm-bindgen), TypeScript worker/shell, GitHub Actions.

**Spec:** docs/protocol/signal-facts.md §5.11 (reaction notifications) and the deferred items listed in PR #22's body. The owner's approval of the anonymous-only notification design ("Anonymous only (Recommended)") binds: nothing of the reaction (emoji, name, text, id) reaches the OS.

## Global Constraints

- Notifications stay content-free: the same `NOTIFY_TITLE`/`NOTIFY_BODY`/`NOTIFY_TAG`, the same rate window, and the same single on/off switch (`settings/notify`). No new strings.
- The notification rule follows Desktop (facts §5.11):
  - it fires only for an **added** reaction;
  - **from someone else** (not ours, not a sync of ours);
  - to **our outgoing**, non-deleted message;
  - never for history import, backup or early-replayed modifiers that are older than the session, if Desktop skips those;
  - Desktop's conversation, mute and notification-profile rules apply wherever signal-web has that state.
- Maximum security:
  - no ids or content in logs or errors;
  - lock order keep → aci → gate → read-sync → persist;
  - no network call under a lock, except delivery under the ACI lock;
  - an uncommitted write ends the session through `end_uncommitted`.
- Test first. Commit only (the controller pushes). Commit trailers:
  `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`.

## Review Focus

1. **A reaction removal, our own reaction, a reaction synced from our phone, or a reaction to someone else's message** never notifies.
2. **A reaction that arrives while notifications are off, or the tab is visible with that chat open** never shows a notification. This uses the same gates as for messages.
3. **A burst of reactions** gives at most one notification per window. It never piles up.
4. **A corrupt queue record written by a newer build, then read after a downgrade** is never destroyed. Its bytes survive.
5. **All quarantine slots full** fails closed. Actions are refused, nothing is lost, and nothing grows without bound.

---

### Task 1: Reaction notifications

**Files:**
- Modify: `core/src/receive/reaction.rs`, `core/src/client.rs` (event), `core/src/wasm/mod.rs`, `ui/src/core.d.ts` (or `ui/src/core/signal_web_core.d.ts`), `ui/src/worker-logic.ts`, `docs/protocol/signal-facts.md` §5.11, `ui/README.md`
- Test: core reaction tests, `ui/test/worker.test.*`

**Interfaces:**
- Produces: a core event `{ type: "reactionNotify", convId }`, content-free, fired after the commit that stored the reaction. The worker maps it to `post({ t: "incoming", convId })`.

- [ ] **Step 1: Write the failing tests:**
  - `added_reaction_to_our_message_notifies`
  - `removal_own_sync_or_others_message_never_notifies` (Review Focus 1)
  - `replayed_or_imported_reaction_never_notifies`
  - worker: `reaction_notify_posts_incoming`
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement.** Emit the event only after a successful commit, and only for an incoming envelope. Update facts §5.11 from DIFFERS to "signal-web: as Desktop, content-free".
- [ ] **Step 4: Run** the full core checks and the ui tests.
- [ ] **Step 5: Commit** `core, ui: notify for reactions to our messages`.

### Task 2: PR 4's open minors

**Files:** whatever each item names; tests next to the code.

- [ ] **Step 1: Write the failing tests for each item:**
  1. A group action whose transcript is owed and resent lists every member reached so far in `unidentified_status`. A failed recipient-update transcript is retried as an update.
  2. Quarantined queue bytes are dropped once their entries' 24 h life is over, which the record's timestamps tell. If the record can't be decoded, they are dropped 24 h after quarantine. A reset still wipes them.
  3. All 8 quarantine slots full fails closed (Review Focus 5).
  4. A reaction, and a group action, go through the full client retry path.
  5. A queue record of a version newer than this build is never quarantined or touched. Actions are refused with "send failed", so a downgrade can't lose a newer build's entries (Review Focus 4). Only a record that is truly damaged is quarantined.
  6. CI asserts the built wasm's stack size, from the initial `__stack_pointer` value, is ≥ 8 MiB.
  7. A resend of a message that is completely gone answers "nothing to retry", not a storage error.
  8. A `lock()` or `reset_data` while the connection loop is already ending waits for the vault's goodbye before wiping or reporting.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** the full core and ui checks.
- [ ] **Step 5: Commit** one commit per item or a few small groups: `core: PR 4 follow-up minors`.
