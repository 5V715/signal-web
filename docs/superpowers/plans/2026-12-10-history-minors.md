# History Import Follow-ups (deferred minors) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development. Steps use checkbox (`- [ ]`) syntax.

**Goal:** Fix the minor findings deferred during the history-import work (PR #6), as the owner asked ("fix the smaller issues too").

**Architecture:** No new features; targeted fixes in the existing modules, each with a test that fails without it.

**Tech Stack:** Rust core (wasm32), TypeScript UI.

**Spec:** `docs/superpowers/specs/2026-12-10-history-import-design.md` (unchanged); findings list = the deferred-minor lines of the history-import review ledger, reproduced per task below.

## Global Constraints

- Same as the history-import plan's Global Constraints (maximum security; vault-only persistence; no content/keys in logs; server time only for deleting/skipping; strict protocol parsers; every new/changed record versioned).
- Each fix gets a test that fails without it (or, for pure refactors, an existing test that pins behaviour + a note).
- If a fix turns out impossible or harmful (e.g. a crate gives no zeroize hook), the implementer documents why in the report instead of forcing it; the controller rules.

## Review Focus

1. A fix that changes timing or ordering (read-sync retry, coalesced UI posts, expireTimerVersion) must not reintroduce duplicate messages or lost events.
2. Error-type split (decode vs I/O) must not turn a vault outage into silent fallback anywhere except display titles.
3. Redacted Debug must not break existing test assertions that relied on Debug output.

---

### Task 1: Archive & transfer robustness (core/src/backup/, core/src/net, client history job)

- Tests only: bad PKCS#7 padding with valid MAC → `BackupError::Crypto`; trailing bytes after the gzip member are accepted (libsignal parity); the `Err(_) if over` deadline branch in the transfer wait.
- gzip-bomb test: make it fast in debug (e.g. `[profile.test]`/`opt-level` for the decompressor crates, or a smaller cap injected for tests) without weakening the production cap.
- Permanent 4xx (other than 404/429) from `transfer_archive` ends as a protocol failure (state kept, not retried for an hour); 429 and 5xx keep backing off.
- `ImportState` `PartialEq`: test-only or constant-time on key material.
- A corrupt `import/requested` marker is cleared (with the stale key) instead of erroring every session.
- A restarted transfer wait keeps the original server-time deadline (persist the deadline start in the vault state, versioned) instead of a fresh 1 h.
- Zeroization: investigate HKDF PRK, HMAC pads (hmac/hkdf 0.12) and the sha2 plaintext-hash state; zeroize where the crates allow (e.g. `zeroize` feature, `reset`, wrapper), otherwise document the residual in code and report.

### Task 2: Importer mapping & efficiency (core/src/backup/import.rs)

- Outgoing `received_ts` uses `OutgoingMessageDetails.dateReceived` when non-zero.
- Unset `directionalDetails` counts as unsupported, not invalid.
- Runs of skipped items advance `next_frame`: commit state at least every 5000 frames even with < 200 records.
- `MAX_IDS` maps: compact representation (e.g. 16-byte hashes or packed ids) to cut the ~40 MB worst case; same semantics.
- Malformed frame mid-batch after the MAC: finish the batch (report touched conversations, raise `last_ts`) before ending as partial.
- Test: import writes first, then a live receipt/status update arrives for the same id → status updated, one copy.

### Task 3: Records, names, timers (core/src/model.rs, names.rs, receive.rs, expiry.rs, error type)

- Redact `ContactNames` Debug (names, e164) and `Frame`/proto Debug where it can reach error paths (or document there is no sink and add a lint/test that core has no `{:?}` of these).
- Split `CoreError::Storage` into decode vs I/O (or add a variant) so only title lookups degrade on decode errors; an I/O error still surfaces. Keep the wasm/UI error codes stable.
- Per-message title cost: reuse the name read in `store_message` when the conversation is new; avoid duplicate gets in listing where cheap.
- Disappearing-timer ordering: honour `expireTimerVersion` (DataMessage and archive) so an older timer change never overwrites a newer one; versioned record field.
- Timer adoption from incoming messages only for direct conversations; groups only via timer-update or archive.
- (UI side handled in Task 4.)

### Task 4: UI follow-ups (ui/src)

- Coalesce per-conversation `conversations` posts in the worker (one post per `historyImported`/batch) so the renderer rebuilds the list once per batch.
- Read sync retry: retry a failed read sync with backoff until it succeeds or the session ends (core queue or worker retry; no duplicates on the phone side beyond Signal's idempotence).
- Byte labels: show MB as decimal megabytes computed from bytes (or label MiB) consistently.
- Import progress text: total labelled "so far" (or show only the done count) while importing.
- Refused skip after the post-wait check: the panel returns to the correct phase (no stale "downloading" with no job).
- `displayTitle`: treat tag characters U+E0000–E007F, U+3164, U+115F, U+FFA0, U+2800 as invisible for the "Unknown" fallback.
