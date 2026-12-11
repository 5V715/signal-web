# Media Picker Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Let the user keep recent history media in one go, choosing days back or total size with two linked sliders.

**Architecture:** A tiny versioned media index in the vault feeds a per-day table computed in the core with Signal server time; a bulk keep job (separate from auto-keep) works through the existing keep path; the renderer only sees the per-day table and progress.

**Tech Stack:** Rust core (wasm32), TypeScript UI.

**Spec:** `docs/superpowers/specs/2026-12-11-media-picker-design.md`

## Global Constraints

- Maximum security; all persistent data only in the vault; no content in logs; Debug redacted for new records.
- Server time only (`ServerTime` fresh value) for "inside the 45-day window"; never the browser clock.
- Every new record versioned; old data decodes; reset clears every new namespace.
- Never exceed `KEPT_CAP_BYTES`; kept files are never deleted by Stop.
- Strict protocol parsers (`exactKeys`) for every new message; texts through existing escaping; decimal byte rule (`ui/src/bytes.ts`).
- Lock order stays global: keep → aci → gate → read-sync → persist.
- Window constant: `MEDIA_WINDOW_DAYS = 45`.

## Review Focus

1. A message deleted by the disappearing-timer sweep or by reset must not leave a media index entry that the table still counts.
2. Server time unknown → the dialog shows waiting, never a table computed from the browser clock.
3. Stop during a bulk job must not cancel auto-keep work or delete kept files; reload resumes an unfinished job.
4. The cap is respected when the user picks a size above the remaining cap.
5. Hostile sizes (u32::MAX in a pointer) don't overflow the sums.

---

### Task 1: Media index (core)

**Files:** `core/src/media.rs` (new), `core/src/receive.rs`, `core/src/backup/import.rs`, `core/src/expiry.rs`, `core/src/model.rs` (versions table), `core/src/lib.rs`.

**Produces:** `media/<attachment id>` record `MediaEntry::V1 { upload_ts: u64, size: u64, available: bool }`; `media::put_for_message(store, &Message)`, `media::delete_for_message(store, &Message)`; backfill `media::backfill(store, progress)` that lists conversations and their messages once and writes missing entries, guarded by a versioned `media/_backfilled` marker.

- [ ] Tests: entry roundtrip + old-version decode policy; written in the same commit as the message for live, sent-sync and import; removed by the sweep with its message; reset clears it; backfill writes entries for existing messages once and is idempotent; unavailable (no locator / marked unavailable) stored with `available=false`; sizes summed in u64 (no overflow with u32::MAX sizes).
- [ ] Implement; run `cargo test --workspace --locked`, clippy, fmt; commit.

### Task 2: Backlog table and bulk keep job (core + wasm)

**Files:** `core/src/media.rs`, `core/src/client.rs`, `core/src/kept.rs` (if needed), `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`.

**Consumes:** Task 1 index. **Produces:** `Client::media_backlog() -> Result<MediaBacklog, CoreError>` (`MediaBacklog { days: Vec<DayBucket { days_back: u32, count: u32, bytes: u64 }>, remaining_cap_bytes: u64, max_days: u32 }`, or an error/`None` when server time is not fresh); `Client::load_media(days: u32, max_bytes: u64)`; `Client::stop_media_load()`; `Event::MediaLoadProgress { done, total, bytes_done, bytes_total, failed }` and `Event::MediaLoadDone { kept, failed }`; versioned `bulk-keep/job` record with ordered attachment ids and counters.

- [ ] Tests: table excludes kept, unavailable and out-of-window entries using server time; waits without fresh server time (Review Focus 2); selection newest-first, stops at `max_bytes` and at the remaining cap (Review Focus 4); job worked through the keep path on the connection; Stop deletes the job, keeps kept files and leaves `keepq` untouched (Review Focus 3); reload resumes the job; failed/expired attachments counted and skipped; lock order respected.
- [ ] Implement; tests, clippy, fmt; commit.

### Task 3: UI (dialog, card, settings, progress)

**Files:** `ui/src/protocol.ts`, `ui/src/worker.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`, `ui/src/renderer/main.ts`, `ui/src/renderer/render.ts`, `ui/src/renderer/renderer.css`, UI tests, `README.md`/docs one line.

- [ ] Dialog "Load media from your history": two linked sliders.
  - Days slider 1…max_days; shows "N attachments · X" for exactly that period.
  - Size slider 0…min(total for max_days, remaining cap); moving it snaps days to the furthest day whose cumulative total ≤ the chosen size and shows that exact total.
  - Note: "max 45 days — older media is no longer available".
  - Buttons "Not now" / "Load".
- [ ] Progress "done / total · bytes_done of bytes_total" with "Stop"; done line "Kept N attachments. K could not be loaded."; waiting state when server time is unknown.
- [ ] Card after history import done; settings entry opens the same dialog.
- [ ] Strict parsers + tests for every new request/event; renderer tests for slider linkage (days→size, size→days snapping, cap), progress, Stop.
- [ ] UI build + tests, cargo tests; commit.
