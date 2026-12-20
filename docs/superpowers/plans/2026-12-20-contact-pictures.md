# Profile and group pictures Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Chats show the contact's Signal profile picture, or the group's picture, wherever the coloured initial is drawn today. Pictures are fetched and decrypted in the core and stored only in the vault.

**Architecture:**
- **Core.** It fetches a contact's profile (`GET /v1/profile/{aci}/{version}`), takes the avatar path from it, downloads the encrypted blob from `cdn.signal.org` through the existing CDN code, and decrypts it with the profile key. For groups it decrypts the group avatar blob (a `GroupAttributeBlob`) with the group's secret params. It keeps a small picture store in the vault (namespace `picture`) and a rate-limited, in-view-first fetch queue.
- **Worker, protocol and shell.** They carry a `pictures {ids}` request and `picture {convId, bytes|null}` answers.
- **Renderer.** It draws an `<img>` from a blob URL over the coloured initial.

**Tech Stack:** Rust core (wasm-bindgen, zkgroup, aes-gcm), TypeScript (strict, no deps), `node --test` with linkedom.

**Spec:** `docs/superpowers/specs/2026-12-20-contact-pictures-design.md`

## Global Constraints

- **Vault only.** Nothing is persisted outside the vault: no IndexedDB, Cache API or browser HTTP cache. Object URLs are revoked on re-render, lock, wipe and screen change.
- **What the renderer sees.** It never sees a CDN path, URL, profile key, group key or ACI-derived secret. It gets decoded picture bytes for display only.
- **Hosts.** Downloads go only to `cdn.signal.org` (cdn 0) through `cdn.rs`. Profile fetches go over the existing chat connections. No new hosts.
- **Limits:**
  - at most 2 MiB per downloaded encrypted blob;
  - at most 512 KiB of stored plaintext per picture;
  - 20 MiB total in the vault, oldest-fetched evicted first.
- **Format.** Only JPEG, PNG or WebP by magic bytes are stored or shown. The browser's type is not trusted.
- **Freshness.**
  - Profile: refetch when older than 24 h and in view, or when the contact's profile key changed.
  - Group: refetch when the stored group avatar path differs from the one the picture was made from.
  - A "none" result (no picture, failed download, failed decode) is stored and retried after 24 h.
  - A contact without a profile key is never fetched.
- **Rate limits.** At most 1 profile fetch per second and at most 30 per 10 minutes. Order: the open chat first, then list rows top-down. Ids that leave the view before their turn are dropped from the queue.
- **Groups.** No group-state fetch just for pictures. The avatar path is stored whenever group state is fetched anyway.
- **Records** are versioned, with strict decoding. `GroupInfo` V3 adds `avatar_path`; V2 and V1 still decode. The new `picture` record starts at V1.
- **Time.** Use ServerTime (`fresh_now_ms`), never the browser clock.
- **Lock order** is keep → aci → gate → read-sync → persist. No network under the gate.
- **No identifiers in errors, logs or Debug:** no ACI, path, key, version string or bytes.
- **Parsers.** Every new message has a strict parser: exactKeys, own data properties, fixed allowlists. Bytes cross as transferable `ArrayBuffer`s of 1..=524,288 bytes, brand-checked at every hop.
- **Images.** The `<img>` gets `alt=""` (the row already shows the name). The coloured initial stays as the fallback.
- **Process.** Never force-push or amend. Implementers commit only. CI is the wasm32 gate.

## Rulings made while planning

- **P1. Events stay JSON-only.** A background fetch that changes a stored picture emits `Event::PictureUpdated { conv_id }`, with no bytes. The worker then calls `getPictures([convId])` and posts the bytes. This keeps bytes out of the event channel.
- **P2. A picture record remembers its source as a tag:**
  - for profiles, the first 16 bytes of SHA-256 over the profile key;
  - for groups, the first 16 bytes of SHA-256 over the avatar path.
  A tag mismatch means stale. The tag lives only in the vault.
- **P3. Unauthenticated first.** The profile fetch uses the unauthenticated connection with the contact's access key (as `sealed/access.rs` derives it). 401, 403 or 404 count as "none" for 24 h, with no authenticated fallback. If the facts task finds that the official desktop app falls back to an authenticated fetch for contacts with a key, the plan stops for a decision.
- **P4. Which ids are allowed.** The renderer asks for the ids of the rows it has drawn plus the open chat, at most 50. The shell forwards a picture only for ids from the renderer's latest request, and only on the chats screen.

## Review Focus

1. **A contact with no picture, on a list of 200 chats.** Opening the app doesn't refetch them on every view. "None" is cached for 24 h, and no more than 30 fetches go out per 10 minutes.
2. **A contact changes their picture, or sends a new profile key.** The new picture shows after the next view once the key changed. The old picture is not shown under the new key.
3. **A malformed or oversize CDN response** (an HTML error page, 3 MB, a GIF, a valid AES-GCM blob that decrypts to junk). No picture is stored, the initial stays, and the "none" result is cached.
4. **Lock while picture fetches are queued or running.** Nothing is stored after the lock, no object URL survives, and the queue is empty after unlock.
5. **A group whose avatar is removed.** The stored group picture is dropped and the initial shows.

Each line has a test in its owning task, marked "Review Focus N".

---

### Task 1: Core: facts, profile avatar fetch and decryption, cdn-0 download

**Files:**
- Modify: `docs/protocol/signal-facts.md` (new §2.8), `core/src/cdn.rs`
- Create: `core/src/profile.rs`, `core/src/profile/tests.rs`
- Test: `core/src/cdn/tests.rs`, `core/src/profile/tests.rs`

**Interfaces:**
- Produces:
  - `pub(crate) async fn fetch_avatar_path(chat: &(impl Requester + ?Sized), aci: &Aci, profile_key: &[u8; 32]) -> Result<Option<String>, CoreError>`.
    - It sends `GET /v1/profile/{aci}/{version}` with `Unidentified-Access-Key`, per P3.
    - It returns `Some(path)` only if `path` passes `valid_avatar_path`.
    - 401, 403 and 404 give `Ok(None)`. Other statuses give a network error with fixed text. The body is capped at 64 KiB, parsed with serde, and never quoted in errors.
  - `pub(crate) fn valid_avatar_path(p: &str, prefix: &str) -> bool`:
    - `prefix` is `"profiles/"` or `"groups/"`;
    - the rest is 1..=128 characters of `[A-Za-z0-9_-]`;
    - no `/`, `.`, `%`, `?` or `#` after the prefix.
  - `pub(crate) fn decrypt_profile_avatar(blob: &[u8], profile_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, CoreError>`. AES-256-GCM, IV(12) ‖ ciphertext ‖ tag, as §2.8 confirms.
  - `pub(crate) fn picture_kind(bytes: &[u8]) -> Option<&'static str>` returns `"image/jpeg"`, `"image/png"` or `"image/webp"` by magic bytes, else `None`.
  - In `cdn.rs`: `pub async fn download_cdn0<F: TransportFactory, C: Clock>(factory: &F, clock: &C, path: &str, max_bytes: u64) -> Result<Download, CoreError>`. Host `cdn.signal.org`, Signal roots, deadline `attachment_deadline_ms(max_bytes)`. The caller validates the path.
  - Constants: `MAX_PICTURE_BLOB: u64 = 2 * 1024 * 1024` and `MAX_PICTURE_BYTES: usize = 512 * 1024`.

- [ ] **Step 1: Write §2.8 in signal-facts.md.**
  - Confirm and cite (Desktop, Android, server) each of these:
    - the profile JSON `avatar` field;
    - the avatar encryption;
    - whether the desktop app fetches a contact's profile unauthenticated with the access key, and whether it falls back;
    - that the group avatar is a CDN0 path whose content is a `GroupAttributeBlob { avatar }` encrypted like the title;
    - the `profiles/` and `groups/` prefixes;
    - that cdn0 needs no auth.
  - Mark DIFFERS where needed. If P3 or the host doesn't hold, stop and report NEEDS_CONTEXT.
- [ ] **Step 2: Write the failing tests:**
  - `avatar_path_from_profile_json`: path present gives Some; field missing or null gives None; a path with `../`, `%2f`, a query or the wrong prefix gives None.
  - `profile_fetch_statuses`: 401, 403 and 404 give None; 500 and 429 give an error; a body over 64 KiB gives an error; the error text has no ACI.
  - `profile_fetch_sends_access_key`: the request carries the access key derived from the profile key, and the path has the hex version.
  - `decrypt_profile_avatar_roundtrip`: a reference AES-GCM blob decrypts; a wrong key or a tampered tag gives an error.
  - `picture_kind_vectors`: JPEG, PNG and WebP are accepted; GIF, HTML and empty are rejected.
  - `download_cdn0_uses_cdn_signal_org` and `download_cdn0_caps_body` (Review Focus 3: a 3 MB body is refused at 2 MiB).
- [ ] **Step 3: Run** `cargo test -p signal-web-core profile cdn` in `core/`. Expected: FAIL.
- [ ] **Step 4: Implement** the functions above. Register `mod profile;` in `lib.rs`.
- [ ] **Step 5: Run** the full `cargo test`, then `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`. Expected: all pass.
- [ ] **Step 6: Commit** `core: profile avatar path, decryption and cdn-0 download; facts §2.8`.

### Task 2: Core: group avatar path in the group record

**Files:**
- Modify: `core/src/model.rs` (`StoredGroupState` and `GroupInfo` V3, codec docs table), `core/src/groups/state.rs` (decrypt `avatarUrl`), the group fetch/refresh code that builds `StoredGroupState`
- Test: `core/src/model.rs` tests, `core/src/groups/fetch/tests.rs`

**Interfaces:**
- Consumes: Task 1's `valid_avatar_path(p, "groups/")`.
- Produces:
  - `StoredGroupState.avatar_path: Option<String>`. It is set from the fetched group's `avatarUrl` when that passes `valid_avatar_path`, else `None`. It is redacted in Debug.
  - `GroupInfo` V3 encodes it; V2 and V1 decode with `avatar_path: None`.
  - `pub(crate) fn decrypt_group_avatar(blob: &[u8], secret: &GroupSecretParams) -> Option<Zeroizing<Vec<u8>>>`, in `groups/state.rs`. It decrypts the blob, decodes the `GroupAttributeBlob`, and takes the `avatar` variant. Any other variant, a failure, or more than `MAX_PICTURE_BYTES` gives `None`.

- [ ] **Step 1: Write the failing tests:**
  - `group_info_v3_roundtrip_with_avatar_path`;
  - `group_info_v2_and_v1_decode_without_avatar`;
  - `fetched_state_keeps_valid_avatar_path` (an invalid path, or an empty `avatarUrl`, gives None);
  - `decrypt_group_avatar_vectors`: the avatar variant gives Some, the title variant gives None, wrong params give None, oversize gives None;
  - `debug_redacts_avatar_path`.
- [ ] **Step 2: Run** `cargo test -p signal-web-core group`. Expected: FAIL.
- [ ] **Step 3: Implement.** Bump the record version and update the codec docs table in model.rs.
- [ ] **Step 4: Run** the full suite, clippy and fmt. Expected: pass.
- [ ] **Step 5: Commit** `core: store the group avatar path (GroupInfo V3); decrypt group avatars`.

### Task 3: Core: picture store, fetch queue and API

**Files:**
- Create: `core/src/pictures.rs`, `core/src/pictures/tests.rs`
- Modify: `core/src/client.rs` (fields, teardown, API), `core/src/model.rs` (`Event::PictureUpdated`), `core/src/receive.rs` (profile key change hook), `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`
- Test: `core/src/pictures/tests.rs`, `core/src/client/tests.rs`

**Interfaces:**
- Consumes: Task 1's `fetch_avatar_path`, `download_cdn0`, `decrypt_profile_avatar`, `picture_kind` and constants; Task 2's `avatar_path` and `decrypt_group_avatar`.
- Produces:
  - **The record.** `PictureRecord` V1 lives in namespace `picture`, keyed by conversation id. Fields:
    - `source_tag: [u8; 16]` (P2);
    - `fetched_at_secs: u64` (server time);
    - `bytes: Option<Vec<u8>>` (`None` means a cached "none"), zeroized on drop.
    It decodes strictly.
  - **Limits.** The total stored bytes are kept at or under 20 MiB by evicting the lowest `fetched_at_secs` first. "None" records cost 0 bytes, but are evicted too once older than 24 h.
  - **`Client::get_pictures(ids: &[String]) -> Result<Vec<(String, Option<Zeroizing<Vec<u8>>>)>>`.**
    - At most 50 ids; more gives "too many ids".
    - It returns the stored bytes for each id whose record is fresh and matches the current tag, else `None`.
    - It queues a fetch for each id that is stale or missing and has a source: a contact with a profile key, or a group with an `avatar_path`.
    - It makes no network call inline. Ids in this call replace the queue's priority order (P4), and ids no longer listed are dropped from the queue.
    - The first id given is the open chat.
  - **The queue** runs as one task. It respects the 1/s and 30-per-10-min limits, with no lock held during network calls. It writes results with aci → persist and then commits. It emits `Event::PictureUpdated { conv_id }` only when the stored bytes changed.
  - **Teardown and lock** cancel the queue and drop pending results. Nothing is written after teardown (Review Focus 4).
  - **Profile key change.** When `receive.rs` stores a new profile key for a contact, the stale record is deleted, or simply left stale through the tag.
  - **Group path change.** A group refresh that changes `avatar_path` to `None` deletes the stored picture and emits `PictureUpdated` (Review Focus 5).
  - **wasm:** `getPictures(ids: string[]): Promise<Array<{convId: string, bytes: Uint8Array | null}>>`. The `PictureUpdated` event JSON is `{"t":"pictureUpdated","convId":...}`.

- [ ] **Step 1: Write the failing tests:**
  - `picture_record_roundtrip_and_strict_decode`.
  - `get_pictures_serves_fresh_and_queues_stale`: a fresh record is returned; a stale one (25 h old) returns its old bytes, or None if the tag differs, and is queued.
  - `none_is_cached_for_24h` (Review Focus 1): a contact with no avatar is fetched once, then not again within 24 h across repeated `get_pictures` calls.
  - `rate_limit_30_per_10_minutes` (Review Focus 1): 200 ids in view produce at most 30 fetches in 10 simulated minutes, and at most 1 per second.
  - `open_chat_first_and_dropped_ids_leave_queue`.
  - `no_profile_key_never_fetched`.
  - `new_profile_key_makes_picture_stale` (Review Focus 2): after a key change, the old bytes are not returned for the new tag.
  - `bad_blob_is_cached_none` (Review Focus 3): HTML, a decrypt failure, or a GIF after decryption gives a stored none and no bytes.
  - `eviction_keeps_total_under_20_mib`.
  - `lock_cancels_queue_and_writes_nothing` (Review Focus 4).
  - `group_avatar_removed_drops_picture` (Review Focus 5).
  - `no_identifiers_in_errors`.
- [ ] **Step 2: Run** `cargo test -p signal-web-core pictures`. Expected: FAIL.
- [ ] **Step 3: Implement** to the Interfaces. Use the existing fake chat, fake CDN and test clock patterns from `client/tests.rs` and `cdn/tests.rs`.
- [ ] **Step 4: Run** the full suite, clippy and fmt. If the `.d.ts` changed, also run the UI build and tests. Expected: pass.
- [ ] **Step 5: Commit** `core: picture store with a rate-limited in-view fetch queue; getPictures`.

### Task 4: Worker, protocol and shell: pictures path

**Files:**
- Modify: `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`
- Test: `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs`, `ui/test/shell.test.mjs`

**Interfaces:**
- Consumes: Task 3's wasm `getPictures` and the `pictureUpdated` event.
- Produces:
  - **RendererAction** `{ t: "pictures"; ids: string[] }`: 0..=50 ids, each a conversation id within `LIMITS.id`, no duplicates. **ShellCommand** `{ t: "pictures"; ids: string[] }` is the same.
  - **WorkerEvent / ViewUpdate** `{ t: "picture"; convId: string; bytes: ArrayBuffer | null }`. When present, `bytes` is 1..=524,288 bytes and brand-checked. It is transferred at every hop.
  - **Worker:**
    - On `pictures` it calls `getPictures(ids)` and posts one `picture` per returned id that has bytes. It doesn't post for null on the first answer; the renderer already shows the initial.
    - On a `pictureUpdated` event it calls `getPictures([convId])` and posts `picture` with bytes or null.
    - Generation checks, as for the other async results.
  - **Shell:**
    - It forwards `pictures` only on the chats screen and only for ids in `known`. It remembers the latest requested set.
    - It forwards `picture` only on the chats screen and only for ids in that set.
    - It zero-fills and drops anything else.
    - `forgetSession` clears the set.

- [ ] **Step 1: Write the failing tests:**
  - protocol: valid and invalid `pictures` (51 ids, duplicates, a non-string, an extra key); valid and invalid `picture` (oversize, a typed array, a SharedArrayBuffer).
  - worker: `pictures_posts_bytes_with_transfer`; `picture_updated_refetches_one`; `late_results_after_lock_dropped`.
  - shell:
    - `picture_forwarded_only_for_requested_ids`: an unrequested id is wiped and not forwarded;
    - `pictures_request_filtered_to_known`;
    - `pictures_off_chats_dropped`.
- [ ] **Step 2: Run** `npm run build && npm test` in ui/. Expected: the new tests FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `npm run build && npm test`. Expected: pass.
- [ ] **Step 5: Commit** `ui: pictures request and picture updates through worker and shell`.

### Task 5: Renderer: draw pictures; docs

**Files:**
- Create: `ui/src/renderer/pictures.ts` (a small store: convId to blob URL, with revoke)
- Modify: `ui/src/renderer/main.ts`, `ui/src/renderer/render.ts` (`renderConversationRow` and the chat header avatar), `ui/src/renderer/renderer.css`, `ui/README.md`
- Test: `ui/test/render.test.mjs`, `ui/test/pictures.test.mjs`

**Interfaces:**
- Consumes: Task 4's `pictures` action and `picture` update.
- Produces:
  - A `Pictures` class:
    - `set(convId, bytes: ArrayBuffer | null)` checks the magic bytes (JPEG/PNG/WebP), creates `URL.createObjectURL(new Blob([bytes], {type}))`, revokes the previous URL for that id, and zero-fills `bytes` after the Blob is made. A null or bad-magic value removes the entry and revokes it.
    - `url(convId): string | null`.
    - `clear()` revokes everything.
  - **Rendering.** The avatar span keeps its coloured class and initial. When `url` exists, an `<img alt="" src=url>` is appended inside it, sized by CSS to cover the circle. An image `error` event removes the entry and the image.
  - **Requests.**
    - After each conversations render and each chat open, the renderer sends `pictures` with the open chat's id first, then the rendered rows' ids, at most 50 and deduped. A request is sent only when the set changed.
    - On a `picture` update the renderer re-renders only that row and the header, in place.
  - **Cleanup.** `clear()` runs on lock, on `wipe`, on a non-chats screen and on `pagehide`, the same places `wipeSending` runs.
  - **Docs.** ui/README.md documents the new messages and the vault-only rule.

- [ ] **Step 1: Write the failing tests:**
  - `Pictures`: set, then url; replace revokes the old URL; a bad magic value is not shown; clear revokes all; the input is zero-filled.
  - render:
    - a row with a picture shows an `img` with `alt=""` inside the avatar, and the initial is still present;
    - the header shows it too;
    - an image `error` falls back to the initial;
    - the `pictures` request has the open id first, at most 50 ids, and is not resent when unchanged;
    - Review Focus 4: a `wipe` or lock revokes every picture URL.
- [ ] **Step 2: Run** `npm run build && npm test`. Expected: FAIL.
- [ ] **Step 3: Implement.** Check that the renderer bundler accepts `pictures.ts` and that check-sinks passes.
- [ ] **Step 4: Run** `npm run build && npm test`. Expected: pass.
- [ ] **Step 5: Commit** `renderer: profile and group pictures in chat rows and header; docs`.
