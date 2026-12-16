# History Window Selector Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Let the user choose how much history to import (default 45 days) and make the import faster with batched commit-gated writes.

**Architecture:** The window travels with the history request into the versioned import state; the importer skips out-of-window chat items in memory; message writes are staged per batch under the commit gate and committed once.

**Tech Stack:** Rust core (wasm32), TypeScript UI.

**Spec:** `docs/superpowers/specs/2026-12-16-history-window-design.md`

## Global Constraints
- Maximum security; vault-only persistence; no content in logs; versioned records (old import state and marker still decode; default window for old state = Everything, since that is what the user chose before this feature).
- Cutoff from Signal server time only (`wait_now_ms`/fresh), computed once and stored; resume reuses it.
- Presets exactly: 7, 45 (default), 365 days, Everything. Copy: label "History to import", note "To import more later you have to link again.", done line adds "N older messages not imported." only when N > 0.
- Crash safety unchanged: no duplicates, exact unread counts, resume after reload, live messages never overwritten; a live message waits at most one batch.
- Lock order: keep → aci → gate → read-sync → persist; never hold the gate across a relay round trip other than the batch's single commit.
- Strict parsers (`exactKeys`) for changed protocol messages.

## Review Focus
1. Resume after reload must use the stored cutoff, not recompute from a later server time.
2. An edited message whose original is older than the cutoff but latest revision is inside: decided by the original send time (the message id time) — document and test.
3. Crash at any write inside a batch: no duplicates, unread exact.
4. A live message for the same id during a batch: one copy, live status kept.
5. Old import state (pre-feature) resumes with no cutoff.

---

### Task 1: Core — window, cutoff, skip, batched writes
**Files:** core/src/backup/{state.rs,import.rs,transfer.rs}, core/src/client.rs, core/src/wasm/mod.rs, ui/src/core/signal_web_core.d.ts, model.rs versions table.
- [ ] `startLinking(deviceName, withHistory, windowDays: Option<u32>)` (None = Everything; validated 7/45/365); stored in the versioned marker/state; cutoff stored when the import starts.
- [ ] Importer skips chat items older than the cutoff (counter `skipped_out_of_window`), no writes.
- [ ] Batch staging under the commit gate with one commit per batch; adapt the crash/RF tests.
- [ ] Tests for Review Focus 1–5 and a measurable round-trip reduction (count commits/RPCs per batch in the test vault).
- [ ] cargo test, clippy, fmt; commit.

### Task 2: UI — selector and counts
**Files:** ui/src/protocol.ts, worker(-logic).ts, shell-app.ts, renderer/main.ts, render.ts, tests.
- [ ] Selector under the history checkbox (presets, default 45 days, disabled when the checkbox is off) with the note; strict parser for the new field; done line with the new count.
- [ ] UI build + tests; commit.
