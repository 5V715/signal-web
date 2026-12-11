# signal-web: load history media by days and size (media picker)

Status: approved in chat by the owner (2026-12-10: "lets make the media download selectable in
size and days … as proposed", the two linked sliders, and the short design). Small change;
short design.

## Intent

After the history import, media is only fetched on demand (the base design's media-on-demand).
The owner wants a one-off way to keep the recent media permanently in the vault, choosing how far
back (days) or how much (size), seeing what that means before starting.

## Goals

- A "Load media from your history" dialog: two linked sliders.
  - Days back (1 … max, max = the transit window, 45 days): shows the attachment count and total
    size for exactly that period.
  - Size: moving it snaps the days to the furthest point back whose total still fits; the shown
    size is that exact total (≤ the chosen size).
  - Note under the sliders: "max 45 days — older media is no longer available".
- Counts only attachments that are not kept yet, still downloadable (inside the transit window
  by Signal server time, with a CDN locator), and not marked unavailable.
- Load: newest first, through the existing keep machinery (cap, cleanup, cancel); progress
  "87 / 214 · 0.6 of 1.3 GB" with a Stop button; what is already kept stays; failed or expired
  attachments are skipped and counted.
- Shown as a card after the history import finishes, and in settings at any time.
- Never exceeds the kept-media cap (`KEPT_CAP_BYTES`); the size slider's maximum is the remaining
  cap.

## Non-goals

- Ongoing retention or automatic deletion of kept media (belongs to the retention step).
- Fetching media older than the transit window.
- Per-chat selection (the existing per-chat "Keep automatically" stays as is).

## Anti-goals

- Reading every message record to build the preview (a full scan over the relay).
- Any plaintext or metadata outside the vault; the browser clock deciding "inside the window".
- Mixing the picker's queue with auto-keep so that Stop cancels the user's auto-keep work.

## Approaches

- **A. Small media index + per-day table (chosen).** Each stored attachment gets a tiny
  versioned record `media/<attachment id>` (upload time, size, state) written whenever a message
  with attachments is stored (live, sent-sync, import) and removed with the message. The core
  folds it into a per-day table (days back from server "today": count, bytes); the renderer's
  sliders work only on that table. Existing vaults get a one-time backfill (a listing of the
  conversations' messages, with progress) the first time the dialog opens.
- B. Scan all messages each time the dialog opens: simple, but a full read over the relay for a
  large history — rejected (anti-goal).
- C. Compute in the renderer from message views: would send every attachment's metadata to the
  untrusted renderer — rejected.

## Design

1. **Media index** (`core`): `media/<attachment id>` → versioned `MediaEntry { upload_ts, size,
   available }` (available = has a CDN locator and is not marked unavailable). Written in the
   same commit as the message (receive, sent-sync, import); deleted with the message (sweep,
   reset wipes it). `kept-index` decides "already kept".
2. **Table**: `Client::media_backlog() -> MediaBacklog { days: Vec<DayBucket { days_back, count,
   bytes }>, remaining_cap_bytes, max_days }` using fresh Signal server time (no browser clock;
   if none yet, the dialog waits). Only available, not-kept entries with
   `server_now - upload_ts < 45 days`.
3. **Load**: `Client::load_media(days, max_bytes)` selects newest-first within the period until
   `max_bytes` (and the remaining cap), writes a versioned bulk job (`bulk-keep/job`: the ordered
   attachment ids, done/failed counters) and works it with the existing keep path on the
   connection, separate from the auto-keep queue. Events: `MediaLoadProgress { done, total,
   bytes_done, bytes_total, failed }`; `Client::stop_media_load()` deletes the job (kept files
   stay). Resumes after reload while the job exists.
4. **UI**: the dialog (two linked sliders as above), the card after the import, the settings
   entry, progress and Stop. Strict parsers for the new messages; texts through the existing
   escaping; decimal bytes rule.

## Implementation calls

- **Settings entry point** (implementation call, Task 3): there is no separate settings
  screen, so the "in settings at any time" entry is a "Media" button in the chat-list
  header next to Theme/Reset/Lock (aria-label "Load media from your history"). It opens
  the same dialog as the card after the history import.

## Left to the builder

Backfill mechanics and batch size; exact slider step behaviour; layout within the existing style.
