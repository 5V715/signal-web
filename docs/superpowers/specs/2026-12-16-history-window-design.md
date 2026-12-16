# signal-web: history window selector + faster import

Status: approved in chat by the owner (2026-12-16, "Yes go on"). Small change; short design.

## Intent
Importing a long history (owner: 7 years) takes far too long. The owner wants to choose how much
history is restored, default 45 days, and the import itself should be faster. The download is not
the bottleneck (owner confirmed the import phase was slow).

## Goals
- Link screen, under "Transfer message history": "History to import" with presets 7 days,
  45 days (default), 1 year, Everything. Note: "To import more later you have to link again."
- Messages (chat items) older than the cutoff are decoded in memory and skipped without any vault
  write; counted and shown as "N older messages not imported". Cutoff = Signal server time −
  window; never the browser clock.
- Recipients, names, groups and chats are imported in full (cheap); chats without messages in
  the window appear empty.
- Faster import: instead of one commit-gated write per message (≈2–3 relay round trips each), the
  importer holds the commit gate for a whole batch (`IMPORT_BATCH`), stages the batch's messages,
  index and unread counts, and commits once. Crash safety stays: no live commit can flush half a
  batch; a live message waits at most one batch.

## Non-goals
- Filtering on the phone side or a smaller download (Signal's exporter sends everything).
- Topping up older history later (the transfer key is deleted after the import).

## Anti-goals
- Browser clock deciding the cutoff; storing the window choice outside the vault.
- Losing the per-message crash-safety guarantees of the history-import work (no duplicates, exact
  unread counts, resume after reload).

## Approaches
- Presets on the link screen (chosen): the archive has no index, so a preview of counts/size per
  period is impossible before reading it; fixed steps are honest and quick.
- Free slider: rejected (no meaningful preview).

## Design
1. The chosen window is part of the history request: stored in the versioned `import/requested`
   marker / `ImportState` (new version), so a resumed import uses the same cutoff.
2. Cutoff computed once from fresh server time when the import starts (resume reuses the stored
   cutoff), `cutoff_ms = server_now − window` (Everything = no cutoff).
3. Importer: a ChatItem whose effective sent time (original revision for edits) is older than the
   cutoff → `skipped_out_of_window` counter, no writes; expired/unsupported rules unchanged.
4. Batched commit-gated writes as above; the existing tests for crash-at-every-write, live
   message during a batch, idempotence and unread counts must keep passing (adapted to batches).
5. UI: the selector, strict parser for the new `startLinking` field, the new counter in the done
   line.
