# signal-web M2a (verified facts + media on demand + keep) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Received images and files show up in signal-web as tiles that load, decrypt and display on demand from Signal's CDN, with an optional "keep" into the vault, after the Signal facts the whole M2/M3 design leans on are verified.

**Architecture:** The core worker persists each attachment's pointer inside its (now versioned) message record. On open, it fetches the ciphertext over the existing relay tunnel (TLS in WASM, Signal's pinned root for the CDN hosts), checks digest and MAC, decrypts, and hands the plaintext bytes (transferred, not copied) via the shell to the sandboxed renderer. The renderer makes a blob URL and revokes it when the view closes. Kept media are stored as chunked plaintext in the vault. A new `evict` in vault-client keeps those chunks out of the browser's RAM cache.

**Tech Stack:** existing: Rust core (libsignal v0.108.1, rustls, prost, `aes` 0.8 + `cbc`, `hmac`, `sha2`), wasm-bindgen, TypeScript UI (tsc only); vault crates pinned by git rev.

**Spec:** `docs/superpowers/specs/2026-12-03-media-names-history-design.md` (sections Media on demand, Constraints, Anti-goals, Decisions after the builder check: record versioning). This plan covers "Order of work" steps 1–2. Steps 3–5 (names, retention + `CompactWhenIdle`, reset + history) get their own plans after Task 1's fact sheet exists.

## Global Constraints

- License AGPL-3.0-only (signal-web), MIT (vault).
- Attachment key, digest, CDN id/key and CDN number **never leave the core worker**. The UI JSON carries a view type without them (`AttachmentView`). `model.rs` keeps its rule: "None of them carries key material" applies to everything serialized to the UI.
- No plaintext media in IndexedDB, Cache Storage, `localStorage`, service worker, logs, or blob URLs that outlive the view. Plaintext exists only in worker memory (bounded cache), in transit between compartments (transferred `ArrayBuffer`), in the renderer while shown, and in the vault when kept.
- Relay host allowlist is unchanged; TLS roots change per D1 (owner decision 2026-12-03): `cdn.signal.org`, `cdn2.signal.org`, `cdn3.signal.org` map to `Roots::Signal` (`core/src/net/tls.rs::roots_for_host`), and `Roots::Public` is removed. No new hosts in this plan; renderer CSP stays `img-src blob:` / `connect-src 'none'`.
- Image types decoded in the renderer: exactly `image/jpeg`, `image/png`, `image/gif`, `image/webp`. Everything else (including `image/svg+xml`, HEIC) is "Save" only.
- Limits (owner to confirm at plan review; constants, one place each):
  - `MAX_ATTACHMENT_BYTES = 50 * 1024 * 1024` (plaintext `size` from the pointer; larger → "too large", never downloaded);
  - `MAX_ATTACHMENTS_PER_MESSAGE = 32` (extra pointers ignored);
  - `OPEN_CACHE_BYTES = 32 * 1024 * 1024` (worker LRU of decrypted bytes);
  - `KEPT_CHUNK_BYTES = 1024 * 1024`; at most 8 chunks per vault flush (vault `MAX_MESSAGE` is 32 MiB);
  - `KEPT_CAP_BYTES = 1024 * 1024 * 1024` (default and only value in M2a; editable in the retention plan's settings screen).
- Errors shown per attachment: `gone` (CDN 403/404/410 → "No longer available"), `network` (retry), `damaged` (digest/MAC/size/padding mismatch, never rendered), `tooLarge`, `capReached`.
- Every persisted record written by this plan is versioned: postcard enum, `V1` = discriminant 1. Legacy M1 records (no version) still decode.
- Never force-push, never amend pushed commits; vault `main` and signal-web `main` are protected (PRs only). Merging a PR is the owner's call: stop and ask.

## Review Focus

- A message that has attachments but no body (the normal photo case) is stored and shown; before this plan it was dropped by `text_body`. Test: `receive::tests::attachment_only_message_is_stored` (Task 6).
- A digest, MAC, size or padding mismatch never yields bytes, and a truncated CDN body is `damaged`, not a short image. Tests: `attachment::tests::{wrong_digest_is_damaged, flipped_mac_is_damaged, size_larger_than_plaintext_is_damaged, truncated_ciphertext_is_damaged}` (Task 4).
- Kept chunks never stay in the browser's RAM cache, and nothing ever `list`s the `kept` namespace (that would load every kept file into memory). Tests: `client::tests::kept_read_evicts_chunks`, `client::tests::kept_namespace_is_never_listed` (Task 8).
- Legacy M1 message/conversation records still load after the format change, and the pilot keeps working until the reset in a later plan. Test: `model::tests::legacy_m1_records_decode` (Task 3).
- The renderer revokes every blob URL when the conversation changes, the image closes, or the vault locks, and an attachment response for a conversation that is no longer open is dropped. Test: `ui/test/render.test.mjs` "attachment blob URLs are revoked on close/switch/lock" (Task 10).

---

### Task 1: Verify the Signal facts (research, no product code)

**Files:** Create `docs/protocol/signal-facts.md`.

**Interfaces:** Produces the fact sheet that Tasks 4–6 and the later plans cite. Every fact gets a source: Signal-Desktop / Signal-Android / Signal-Server / libsignal file path at a named tag or commit, and a short quote (<15 words) or a line range.

- [ ] Attachments: CDN URL per `cdnNumber` (0 → `cdn.signal.org/attachments/<cdnId>`, 2/3 → `cdn{2,3}.signal.org/attachments/<cdnKey>` expected); request headers needed (none expected); encryption format (expected: 64-byte key = AES-256 key ‖ HMAC-SHA256 key; blob = IV(16) ‖ AES-CBC/PKCS7 ‖ MAC(32); `digest` = SHA-256 of the whole blob; plaintext padded, truncate to `size`); how `incrementalMac`/`chunkSize` relate (expected: optional, ignorable for whole-file download); CDN retention period and whether re-upload/backfill exists for linked devices (the "45 days" claim); TLS 1.3 support on all three CDN hosts (our TLS is 1.3-only; check Signal sources/Cloudflare/GCS docs, or a `curl --tlsv1.3 --tls-max 1.3` from the workspace if the network allows).
- [ ] For later plans: contact-sync blob format (`ContactDetails` varint-delimited stream); profile fetch endpoint + name decryption (versioned profile, `ProfileKey`); Groups v2 fetch (endpoint, auth credentials, which zkgroup crate/version matches libsignal v0.108.1); link-and-sync history transfer (provisioning fields, who uploads what, archive format, whether attachments in it are CDN-downloadable or backup-tier only); storage-service availability for linked devices (keys needed).
- [ ] End with "Design deltas": every point where a fact differs from the design doc, with impact. **If a delta changes what M2a builds** (e.g. different crypto, CDN unreachable via TLS 1.3), stop and ask the owner before Task 3.
- [ ] Commit `docs: verified Signal facts for M2/M3`.

Reviewer checks: each claim has a source; the sources are Signal's own repos at a version near libsignal v0.108.1 (late 2026); expected values above were confirmed, not copied.

### Task 2: vault-client `evict` (vault repo)

**Files (repo 5V715/vault, branch `client-evict`):** Modify `vault-client/src/backend.rs`; CHANGELOG/docs if the crate has them.

**Interfaces:** Produces `RemoteBackend::evict(&self, key: &[u8])`: drops the cache entry for `key` if it is clean (sent and committed); no-op if dirty, absent, or the session is closed. If `key` lies inside a prefix marked fully scanned, that prefix loses its "complete" mark (a later `scan_prefix` asks the vault again). Values dropped are zeroized (they are `Zeroizing`).

- [ ] Tests: `evict_drops_clean_entry_and_next_get_asks_vault`, `evict_keeps_dirty_entry`, `evict_inside_scanned_prefix_forgets_completeness`, `evict_after_close_is_noop`.
- [ ] Implement; `cargo test -p vault-client` and the workspace's clippy/fmt pass.
- [ ] Commit, push branch, open PR "vault-client: evict clean cache entries". **Stop: ask the owner to merge** (or to approve Claude merging). Tasks 3–7 do not depend on it and continue meanwhile; Task 8 waits for the merge commit.

### Task 3: Versioned records + attachment model

**Files:** Modify `core/src/model.rs`, `core/src/receive.rs` (store/load call sites), `core/src/client.rs` (`messages`, `conversations`), `core/src/send.rs` (outgoing persist), `ui/src/protocol.ts` (`Message` mirror only, no new messages yet).

**Interfaces:**
- Produces `struct AttachmentRef { cdn_number: u32, cdn_id: Option<u64>, cdn_key: Option<String>, key: [u8; 64] (zeroize on drop), digest: Vec<u8>, size: u32, content_type: String, file_name: Option<String>, width: u32, height: u32, blur_hash: Option<String>, caption: Option<String>, upload_ts: u64, flags: u32 }`. Persisted only, never serialized to JSON (no `Serialize` to JSON path; postcard via a separate derive or a wrapper; builder's choice, test pins it).
- `Message` gains `received_ts: u64` (live: `Decrypted::received_ms`; outgoing: send time) and `attachments: Vec<AttachmentRef>` (persisted). `Conversation` gains `auto_keep: bool` (default false).
- `struct AttachmentView { index: u32, content_type: String, file_name: Option<String>, size: u32, width: u32, height: u32, blur_hash: Option<String>, caption: Option<String>, kept: bool }` and a UI `MessageView` = `Message` JSON fields (unchanged names) + `attachments: Vec<AttachmentView>`; `Event::{MessageAdded, MessageUpdated}` and `Client::messages` emit `MessageView`. `Conversation` JSON gains `autoKeep`.
- Storage: `enum MessageRecord { V1(Message) = 1 }`, `enum ConversationRecord { V1(Conversation) = 1 }` (postcard discriminant 1). Decode: try the record enum; on failure decode the M1 struct and convert (`received_ts = ts`, `attachments = []`, `auto_keep = false`). M1 ids are always longer than one byte, so their first byte (a length varint) can never be discriminant 1; the tests pin it. Writes always use `V1`.

- [ ] Tests: `model::tests::legacy_m1_records_decode` (M1 bytes from a copy of the M1 structs → current types), `model::tests::v1_roundtrip`, `model::tests::view_json_has_no_key_material` (serialize a `MessageView` from a message with an attachment; the JSON text contains none of key/digest/cdnKey/cdnId/cdnNumber field names or the key bytes in base64/hex), and the existing `events_serialize_with_type_tag_and_camel_case` updated with `attachments: []`, `autoKeep: false`.
- [ ] Implement; all existing core tests pass (`cargo test -p signal-web-core`), wasm build (`scripts/` CI command used in `ci.yml`) passes.
- [ ] `ui/src/protocol.ts`: `Message.attachments: AttachmentView[]`, `Conversation.autoKeep: boolean`, parsers accept and bound them (`attachments` ≤ 32 items; strings bounded by existing `LIMITS.title`; numbers non-negative safe integers); `ui/test/protocol.test.mjs` cases for valid, oversized and junk attachment arrays.
- [ ] Commit.

### Task 4: Attachment decryption

**Files:** Create `core/src/attachment.rs` (+ `core/src/attachment/tests.rs`); `core/Cargo.toml` adds `cbc` (same RustCrypto generation as `aes` 0.8).

**Interfaces:** Produces `pub fn decrypt_attachment(blob: &[u8], key: &[u8; 64], digest: &[u8], size: u32) -> Result<Zeroizing<Vec<u8>>, AttachmentError>` and `pub enum AttachmentError { Damaged, TooLarge }`. Order: length sanity (≥ 16 + 16 + 32, multiple of 16 after IV/MAC split) → SHA-256(blob) == digest (constant-time) → HMAC-SHA256(mac key, IV ‖ ciphertext) == MAC (constant-time) → AES-256-CBC/PKCS7 decrypt → `size` ≤ plaintext length, truncate to `size` (padding bytes beyond `size` must be zero, as Signal's padding is zeros: verify against Task 1, else drop that check and ledger it). `size > MAX_ATTACHMENT_BYTES` → `TooLarge` before any work. Format exactly as confirmed in Task 1's fact sheet.

- [ ] Tests: `decrypts_known_vector` (a vector taken from Signal's own test data named in the fact sheet, or, if none exists, one produced by a `#[cfg(test)]` encryptor written from the fact sheet and cross-checked by the reviewer), `wrong_digest_is_damaged`, `flipped_mac_is_damaged`, `flipped_ciphertext_is_damaged`, `size_larger_than_plaintext_is_damaged`, `truncated_ciphertext_is_damaged`, `nonzero_padding_is_damaged`, `oversized_size_is_too_large`.
- [ ] Implement; tests pass. Commit.

### Task 5: CDN download over the tunnel

**Files:** Create `core/src/cdn.rs` (+ tests); reuse `net::{tls, http}` and `client::TransportFactory`.

**Interfaces:** Produces
- `pub fn cdn_location(r: &AttachmentRef) -> Result<(&'static str, String), CoreError>`: host + path per Task 1 (`cdn_number` 0 needs `cdn_id`, 2 and 3 need a `cdn_key` matching `^[A-Za-z0-9_-]{1,256}$`; anything else is an error, never a free-form host).
- `pub async fn download<F: TransportFactory>(factory: &F, host: &str, path: &str, max_bytes: u64) -> Result<Download, CoreError>` with `enum Download { Ok(Vec<u8>), Gone }`. One TLS connection via the existing roots (`roots_for_host`; unknown host → refuse), `GET` with `Host`, `User-Agent: client::USER_AGENT`, `Connection: close`; 200 → body; 403/404/410 → `Gone`; anything else, or a body over `max_bytes` (ciphertext bound = padded size + 64), → `CoreError::Network`. Uses `http::ResponseParser` (already handles chunked and the 100 MiB body cap); TLS close-notify/EOF handling as in `chat::socket`.
- `max_bytes` for a pointer is `size` padded to Signal's padding bucket (fact sheet) + IV + MAC; a body longer than that is refused while streaming, not after.

- [ ] Tests (test TLS server from `testutil` with `Roots::Custom`, as `chat::socket::connect_with_roots` does): `downloads_200_body`, `downloads_chunked_body`, `404_410_403_are_gone`, `500_is_network_error`, `body_over_limit_is_refused_early`, `unknown_host_is_refused`, `location_rejects_bad_cdn_key_and_unknown_cdn_number`.
- [ ] Implement; tests pass. Commit.

### Task 6: Persist attachment pointers on receive

**Files:** Modify `core/src/receive.rs` (+ `receive/tests.rs`).

**Interfaces:** Consumes `AttachmentRef`, `Message.received_ts` (Task 3). Data messages and sent-sync transcripts both: convert `dm.attachments` (first 32) into `AttachmentRef`s; a pointer without key (64 bytes), digest, or a valid location (`cdn::cdn_location`) is dropped. A message is stored when its body passes `text_body`'s checks **or** it has ≥ 1 valid attachment (the timestamp check still applies to both). `received_ts` = `d.received_ms` (live), send time from the transcript for sent-sync. `pending/contacts` handling unchanged.

- [ ] Tests: `attachment_only_message_is_stored`, `body_and_attachments_are_both_kept`, `attachments_over_32_are_truncated`, `pointer_without_key_or_digest_is_dropped`, `sent_sync_keeps_attachments`, `message_view_lists_attachment_metadata_only` (event JSON).
- [ ] Implement; core tests pass. Commit.

### Task 7: Open on demand (core API, cache, WASM)

**Files:** Modify `core/src/client.rs` (+ `client/tests.rs`), `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`.

**Interfaces:**
- `Client::open_attachment(&self, msg_id: &str, index: u32) -> Result<Opened, AttachmentFailure>` with `struct Opened { bytes: Rc<Zeroizing<Vec<u8>>>, content_type: String }` and `enum AttachmentFailure { Gone, Network, Damaged, TooLarge, NotFound }` (`NotFound`: no such message/index). Path: kept? (Task 8 hooks in here) → LRU cache (`OPEN_CACHE_BYTES`, by plaintext bytes, items over the cap are not cached) → `cdn::download` → `attachment::decrypt_attachment`. Concurrent opens of the same attachment share one download. Uses the client's `TransportFactory` (tunnel through the relay), independent of whether the chat socket is up. Lock/unlink clears the cache.
- WASM: `JsClient.openAttachment(msgId: string, index: number): Promise<{ bytes: Uint8Array, contentType: string }>`; rejects with an `Error` whose message is exactly one of `gone|network|damaged|tooLarge|notFound` (no core text crosses).

- [ ] Tests: `open_downloads_decrypts_and_caches` (second open does no network), `open_gone_maps_to_gone`, `open_damaged_never_returns_bytes`, `open_too_large_does_not_download`, `cache_evicts_by_bytes`, `lock_clears_cache`, `concurrent_opens_share_one_download`.
- [ ] Implement; core tests and the wasm build pass. Commit.

### Task 8: Keep, unkeep, auto-keep, cap

**Files:** Create `core/src/kept.rs` (+ tests); modify `core/src/store/{mod,kv,vault}.rs` (`evict`), `core/src/client.rs`, `core/src/receive.rs` (auto-keep queue), `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`, `Cargo.toml` (vault rev bump to the merge commit of Task 2's PR; **wait for that merge**).

**Interfaces:**
- `KvBackend::evict(&self, k: &[u8])` (default no-op; `VaultKv` → `RemoteBackend::evict`), `EncryptedStore::evict(ns, key)`.
- Namespaces: `kept/<attachment id>.<chunk n>` (n from 0; `attachment id` = `<message id>.<index>`), `kept-index/<attachment id>` → `KeptRecord::V1 { size: u64, chunks: u32, sha256: [u8; 32], content_type: String }`, `keepq/<attachment id>` → `()` (auto-keep queue). Total kept size = sum over `kept-index` (that namespace is small and may be listed; `kept` never is).
- `Client::keep_attachment(msg_id, index) -> Result<(), KeepFailure>` (`KeepFailure = AttachmentFailure + CapReached`): open (Task 7) → write chunks, flushing every ≤ 8 chunks and evicting written chunks after each flush → write the index entry last (its presence = complete; a partial keep without index is cleaned up on next keep/unkeep of that id) → emit `MessageUpdated` (view `kept: true`). `Client::unkeep_attachment(msg_id, index)`: delete chunks + index, flush, emit `MessageUpdated`. `Client::set_auto_keep(conv_id, bool)`: updates `Conversation.auto_keep`, emits `ConversationUpdated`.
- Open path: a kept attachment is read chunk by chunk (evict each after reading), SHA-256 checked against the index (mismatch → `Damaged`), no CDN.
- Auto-keep: on storing an incoming message in an `auto_keep` conversation, enqueue its attachments in `keepq`; while connected the client works the queue one at a time (after `queueEmpty`, then on each new enqueue); cap reached → drop the queue entry and emit `Event::KeepCapReached` once per session; `Gone`/`Damaged`/`TooLarge` → drop the entry; `Network` → keep the entry, retry on next connect.
- WASM: `keepAttachment`, `unkeepAttachment` (same rejection codes plus `capReached`), `setAutoKeep(convId, on)`; event JSON `{"type":"keepCapReached"}`.

- [ ] Tests: `keep_writes_chunks_then_index_and_reads_back`, `kept_read_evicts_chunks` (vault-backed test backend: cache entry count after open = 0 for `kept/` keys), `kept_namespace_is_never_listed` (a test backend that fails any `scan_prefix` of the `kept` namespace tag), `keep_over_cap_is_refused`, `unkeep_deletes_chunks_and_index`, `tampered_chunk_is_damaged`, `partial_keep_without_index_is_cleaned`, `auto_keep_queue_survives_reconnect`, `auto_keep_cap_emits_event_once`.
- [ ] Implement; core tests (including the native vault tests in `client/tests/vault.rs`) and the wasm build pass. Commit.

### Task 9: Worker, shell and protocol plumbing

**Files:** Modify `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`, `ui/src/worker.ts` if needed; tests `ui/test/{protocol,worker,shell}.test.mjs`.

**Interfaces:**
- `RendererAction` += `{ t: "openAttachment"; msgId; index }`, `{ t: "keepAttachment"; msgId; index }`, `{ t: "unkeepAttachment"; msgId; index }`, `{ t: "setAutoKeep"; convId; on: boolean }`, `{ t: "saveAttachment"; msgId; index }`.
- `ShellCommand` mirrors them (`saveAttachment` becomes `openAttachment` with `purpose: "save"`; the shell does the save).
- `WorkerEvent`/`ViewUpdate` += `{ t: "attachment"; msgId; index; contentType; bytes: ArrayBuffer }` (transferred at every hop, never structured-cloned twice), `{ t: "attachmentError"; msgId; index; code: "gone"|"network"|"damaged"|"tooLarge"|"notFound"|"capReached" }`, `{ t: "keepCapReached" }`.
- Parsers: `bytes` must be an `ArrayBuffer` of ≤ `MAX_ATTACHMENT_BYTES`; `contentType` ≤ 255 chars; ids bounded by `LIMITS.id`; unknown codes → null.
- Save: the shell (top page) creates a blob URL from the bytes, clicks a detached `<a download>` with the sanitized file name (strip path separators, control and bidi characters; fallback `attachment`), revokes the URL right after. Images to display go to the renderer only; saves never reach the renderer.

- [ ] Tests: parser cases (valid; `bytes` not an ArrayBuffer; oversized; unknown code), `worker forwards openAttachment and transfers the buffer` (transfer list checked), `shell save sanitizes file name and revokes the URL`, `attachment for a save never reaches the renderer`.
- [ ] Implement; `npm test` in `ui/` passes. Commit.

### Task 10: Renderer: tiles, show, keep

**Files:** Modify `ui/src/renderer/{main,render}.ts`, `ui/src/renderer/renderer.css`; create `ui/src/renderer/blurhash.ts`; tests `ui/test/render.test.mjs`, `ui/test/sinks.test.mjs` corpus additions.

**Interfaces:** Consumes Task 9's messages and `AttachmentView`.
- Tile per attachment: blurhash preview drawn to a `<canvas>` (decoder in `blurhash.ts`, bounded to 32×32 decode size and the blurhash spec's max components 9×9; invalid hash → plain box), dimensions, file name and caption as **text nodes** through the existing escaping/bidi helpers in `text.ts`, size formatted.
- Images (the four types): "Show" → `openAttachment` → on `attachment`, `URL.createObjectURL(new Blob([bytes], {type}))` → `<img>` within the tile (CSS max size). Other types: "Save". Error codes show fixed text (gone: "No longer available", network: "Couldn't load, retry", damaged: "Damaged attachment", tooLarge: "Too large to open here", capReached: "Kept media full (1 GB). Remove kept media to keep more.").
- "Keep"/"Kept ✓ (remove)" per tile; conversation header toggle "Keep media automatically". `keepCapReached` → one notice.
- Revoke every blob URL of the conversation on: switching conversation, closing the image, `screen` change, lock. An `attachment` update for a message not in the open conversation is dropped without creating a URL.

- [ ] Tests: `attachment tiles render names and captions as text` (XSS corpus through file name and caption), `show creates one blob URL and close revokes it`, `attachment blob URLs are revoked on close/switch/lock`, `late attachment for another conversation is dropped`, `non-image types offer Save only` (incl. `image/svg+xml`), `error codes show fixed text`, `blurhash decodes known hash` (vector from the blurhash reference repo) and `invalid blurhash falls back`.
- [ ] Implement; `npm test` and `scripts/check-sinks.sh` pass. Commit.

### Task 11: Docs and end-to-end check

**Files:** Modify `README.md` (features/limits), `docs/DEPLOY.md` (nothing new to deploy: state that), `ui/README.md` (compartment message list).

- [ ] Document: media load on demand, what is persisted (pointer + preview metadata), the CDN window from the fact sheet and "kept" as the only way past it, the kept cap, image types shown, size limit.
- [ ] Full CI-equivalent local run: core tests, wasm build, `ui` tests, `web` tests, bundle build (`scripts/bundle.sh`), as in `ci.yml`. Commit.
- [ ] Push the branch; open a PR into `main` (owner merges).

### Task 12: Dark mode (added 2026-12-04, owner: "Dark mode can go in 0.1.0")

**Spec:** `docs/superpowers/specs/2026-12-04-dark-mode-design.md`.

**Files:** `ui/src/renderer/renderer.css`, `ui/src/shell.css` (and `web/` page CSS if it has
colours), `ui/src/renderer/{main,render}.ts`, `ui/src/shell-app.ts`, `ui/src/protocol.ts`,
`ui/src/worker-logic.ts`, `core/src/model.rs` (ThemeRecord), `core/src/client.rs`,
`core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`; tests in `core/src/client/tests.rs`,
`ui/test/{protocol,render,shell,worker}.test.mjs`.

**Interfaces:**
- Core: `Client::theme() -> ThemeMode` (default System when absent), `Client::set_theme(mode)`
  persisting `settings/theme` as `ThemeRecord::V1`; WASM `getTheme(): Promise<"system"|"light"|"dark">`,
  `setTheme(mode)`.
- `RendererAction` += `{ t: "setTheme"; mode: "system"|"light"|"dark" }`; `ViewUpdate` +=
  `{ t: "theme"; mode: "light"|"dark"; setting: "system"|"light"|"dark" }`.
- Shell: computes the effective theme (setting, or `matchMedia('(prefers-color-scheme: dark)')`
  with a change listener), sets `data-theme` + `color-scheme` on its own `<html>` and sends
  `theme` to the renderer on mount and on every change; before unlock and after lock: system.

- [ ] Tests: core `theme_defaults_to_system`, `set_theme_persists_versioned_record`,
  `theme_record_rejects_unknown_version`; ui `system theme follows prefers-color-scheme changes`,
  `stored dark overrides a light system`, `lock falls back to system theme`,
  `renderer applies theme updates`, parser cases for the new messages; contrast check
  (a small test computing WCAG ratios for the main text/background pairs of both palettes).
- [ ] Implement; QR stays dark-on-light; `npm run build && npm test`, `scripts/check-sinks.sh`,
  core tests, clippy, fmt.
- [ ] Commit.
