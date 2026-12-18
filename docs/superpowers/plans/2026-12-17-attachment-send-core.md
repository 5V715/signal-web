# Attachment Sending: Core (PR 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The core can encrypt a file, upload it to Signal's CDN through the relay, and send it as a 1:1 attachment message (with a sync transcript and a kept own copy), exposed to the worker as a wasm API. Receiving and keeping also go up to 100 MiB.

**Architecture:** `attachment.rs` gains chunked encryption, mirroring the existing decryption. A new `core/src/upload.rs` gets an upload slot over the chat socket and uploads with cdn2 resumable or cdn3 TUS. It reuses the shared `net/oneshot` TLS loop (merged with group state). `send.rs` gains `send_attachment`, which builds the `AttachmentPointer`, sends, and stores the message. The client stores the plaintext as kept media. wasm/worker expose `sendAttachment` with progress and cancel.

**Tech Stack:** Rust (core, wasm32), aes/cbc/hmac/sha2 (already used for decryption), prost, TypeScript worker.

**Spec:** `docs/superpowers/specs/2026-12-17-attachment-send-design.md` (Goals 4–8, O1, C1, C3, C4, Constraints, Anti-goals).

## Global Constraints

- Maximum security; vault-only persistence; no key, digest, upload URL, file name or content in logs, errors or `Debug`; key material zeroized on drop.
- Limit (O1, refined after facts §2.7): receive/keep cap `MAX_ATTACHMENT_BYTES = 100 * 1024 * 1024` plaintext. **Send** cap: the *encrypted, padded* size must be ≤ 100 MiB (`MAX_UPLOAD_CIPHERTEXT_BYTES = 100 * 1024 * 1024`, as Desktop checks it), i.e. plaintext up to about 97.5 MiB; checked before encryption from `padded_len`. A 413 from the server maps to "too large". Kept total cap stays 1 GiB.
- Memory: a 100 MiB file needs at most about 3× its size at peak; encryption runs in chunks.
- Upload only to hosts in the relay allowlist. Per facts §2.7 (hosts inferred, enforced at run time): https, port 443, no userinfo; cdn2 uploads exactly to `cdn2.signal.org` (form URL, form `host` header, and the session `Location` resolved against the request URL); cdn3 exactly to `cdn3.signal.org`. Any other host rejects the send before a byte leaves.
- C4: if `GET /v4/attachments/form/upload` cannot go over the existing chat socket (authenticated or unauthenticated), **stop and report BLOCKED**. No new client gets built.
- Server time for `uploadTimestamp`; never the browser clock.
- Lock order keep → aci → gate → read-sync → persist; the upload is never done under the gate.
- Records versioned: any new stored message field means a new record version, with old records still decoding.
- Strict parsers for every new worker↔core message; the type is sniffed by magic bytes in the core, and the caller's MIME type is not trusted.
- Plaintext reaches the vault only after a successful upload (C1). Over the kept cap the own copy is not kept, and the message is flagged `not_kept` (C3); nothing is evicted.

## Review Focus

1. A connection drop in the middle of an upload: the upload resumes from the server's offset and the attachment is not corrupted (digest still matches).
2. An upload slot or a `Location` pointing at a host outside the allowlist (or plain http): the send fails before any byte leaves for that host.
3. Cancel during upload: no message is sent, the message is stored as `Failed`, no plaintext is kept, and no further network writes happen.
4. Send: the largest plaintext whose encrypted size is ≤ 100 MiB is accepted, one byte more is rejected before encryption; receive: exactly 100 MiB plaintext accepted, +1 rejected.
5. Our own device copy (sync transcript) carries the same pointer, and the stored sent message renders through the same path as a received attachment.

---

### Task 1: Protocol facts §2.7 (upload)

**Files:**
- Modify: `docs/protocol/signal-facts.md` (new §2.7 "Attachment upload")

**Interfaces:**
- Produces: confirmed facts used by Tasks 3–4. Those tasks treat §2.7 as binding.

- [ ] **Step 1:** Confirm against Signal-Server, Desktop and libsignal sources (cite file:line and commit, label each CONFIRMED or DIFFERS):
  - the form endpoint, and **which socket** answers it (authenticated chat, unauthenticated, or REST only);
  - the response JSON;
  - the hosts of `signedUploadLocation` for cdn2 and cdn3, and of the cdn2 session `Location`;
  - the cdn2 resumable protocol (start POST headers, chunk PUT `Content-Range`, offset query, status codes);
  - the cdn3 TUS protocol (creation POST, `Upload-Offset` PATCH, HEAD resume, required headers);
  - whether receivers need `incrementalMac`/`chunkSize`;
  - the pointer fields Desktop sets for a sent attachment;
  - the server's attachment size limit (§1.9).
- [ ] **Step 2:** If the form endpoint needs a client the core lacks, or any upload host is outside the relay allowlist, end the task with status **BLOCKED**, naming the fact. Otherwise commit the docs.

### Task 2: Raise the receive and keep cap to 100 MiB

**Files:**
- Modify: `core/src/attachment.rs` (`MAX_ATTACHMENT_BYTES`), `core/src/cdn.rs` (attachment deadline), the tests that hard-code 50 MiB assumptions

**Interfaces:**
- Produces: `MAX_ATTACHMENT_BYTES = 104_857_600`, and `cdn::attachment_deadline_ms(len: u64) -> u64` = `DOWNLOAD_TIMEOUT_MS.max(archive_deadline_ms(len))`, used by `download` in place of the fixed `DOWNLOAD_TIMEOUT_MS`.

- [ ] **Step 1: Tests:**
  - `attachment::tests::cap_is_100_mib`: `MAX_ATTACHMENT_BYTES == 100 * 1024 * 1024`.
  - `max_ciphertext_len` stays above size at the new cap.
  - `cdn::tests::attachment_deadline_scales`: 1 MiB gives 120 s, and 100 MiB gives ≥ `archive_deadline_ms(100 MiB)`.
  - The existing cap/over-cap tests keep passing with the new constant.
- [ ] **Step 2:** FAIL, then implement, then PASS. Full core suite, clippy, fmt. Commit.

### Task 3: Encryption and upload

**Files:**
- Modify: `core/src/attachment.rs` (encryption)
- Create: `core/src/upload.rs`, `core/src/upload/tests.rs`

**Interfaces:**
- Produces:
  - `attachment::encrypt_attachment(plaintext: &[u8], key: &[u8; 64], iv: [u8; 16]) -> Result<EncryptedAttachment, AttachmentError>`. `EncryptedAttachment { ciphertext: Vec<u8>, digest: [u8; 32] }`. The plaintext is padded with zeros to `padded_len(size)` (§1.4); the ciphertext is IV ‖ AES-256-CBC(PKCS#7) ‖ HMAC-SHA256(IV ‖ ct); the digest is SHA-256(ciphertext). It processes in chunks of at most 1 MiB, so no padded plaintext copy is ever made. `size > MAX_ATTACHMENT_BYTES` → error.
  - `upload::UploadForm { cdn: u32, key: String, headers: Vec<(String, String)>, location: String }`. `Debug` redacts `key`, `headers` and `location`.
  - `upload::request_form(chat: &impl Requester) -> Result<UploadForm, CoreError>`. It parses the response strictly and validates: `cdn ∈ {2, 3}`, `key` against `cdn::valid_cdn_key`, location `https://` with a host in the allowlist and equal to `cdn{n}.signal.org`. The socket follows §2.7.
  - `upload::upload<F: TransportFactory, C: Clock>(factory, clock, form: &UploadForm, ciphertext: &[u8], progress: &dyn Fn(u64), cancel: &dyn Fn() -> bool) -> Result<(), CoreError>`:
    - cdn2: start POST, then chunked PUTs with resume from the server offset, up to 10 attempts.
    - cdn3: TUS create, then PATCH with HEAD resume.
    - Every request host is re-checked against the form's host.
    - Errors are fixed strings.
  - TLS loop: use the shared `crate::net::oneshot` loop (already on main).

- [ ] **Step 1: Tests:**
  - `encrypt_roundtrips_through_decrypt`: sizes 0, 1, 15, 16, 1 MiB+3, 5 MiB with a random key; `decrypt_attachment` returns the plaintext, and the digest matches.
  - `encrypt_pads_to_bucket`: ciphertext length = 16 + `pkcs7(padded_len)` + 32.
  - `encrypt_rejects_over_cap`.
  - `form_parses_and_validates`, plus rejections: cdn 0, http, foreign host, bad key, missing field.
  - `cdn2_upload_happy`; `cdn2_resumes_after_drop` (a fake server cuts the connection mid-chunk and reports an offset; the bytes are identical); `cdn3_tus_happy`; `cdn3_resumes_after_drop`.
  - `location_to_foreign_host_rejected` (Review Focus 2).
  - `cancel_stops_writes` (Review Focus 3, upload part).
  - `progress_monotonic`.
- [ ] **Step 2:** FAIL, then implement, then PASS. Full suite, clippy, fmt. Commit.

### Task 4: Send an attachment (core)

**Files:**
- Modify: `core/src/send.rs`, `core/src/model.rs` (message record: new field `not_kept` on the attachment entry or the message, versioned), `core/src/client.rs`
- Create: `core/src/sniff.rs`

**Interfaces:**
- Consumes: Task 3, `keep` store (kept.rs, client `keep_attachment` internals).
- Produces:
  - `sniff::sniff(bytes: &[u8]) -> Option<&'static str>` maps magic bytes to `image/jpeg|png|webp|gif|heic|avif|tiff`, `video/mp4|quicktime|webm`, `application/pdf`; anything else gives `None` → `application/octet-stream`.
  - `OutgoingAttachment { bytes: Zeroizing<Vec<u8>>, file_name: Option<String>, width: u32, height: u32 }`. The content type is always sniffed. The file name is bounded to 255 bytes and has no path separators.
  - `Client::send_attachment(conv_id: &str, att: OutgoingAttachment, caption: Option<&str>, retry_of: Option<&str>, progress: impl Fn(u64), cancel: impl Fn() -> bool) -> Result<SendOutcome, CoreError>`. The flow:
    1. Size check.
    2. A fresh key and IV from the CSPRNG.
    3. Encrypt.
    4. `request_form`.
    5. `upload` (outside the gate).
    6. Build the pointer: `cdnNumber`, `cdnKey`, `key`, `digest`, `size`, `contentType`, `fileName`, `width`/`height`, `uploadTimestamp` = server time; the caption goes in the `DataMessage.body`.
    7. Send through the existing 1:1 path, plus the sync transcript with the same pointer.
    8. Store the message with its `AttachmentRef`, status `Sent`.
    9. Keep the plaintext as kept media `<msg id>.0`, or set `not_kept` when it is over the cap.

    Failure or cancel at any step → the message is stored with status `Failed`; no kept copy, nothing sent. `retry_of` re-uses that message id and timestamp and replaces its record.
  - **Groups (spec goal 8; group sending is on main):** for a group conversation id, the upload happens once, then the same DataMessage (with the pointer and the caption as body) goes through the existing hidden group send (`send_group_text`'s path, with the C3 checks, BeforeSend refresh, sender key and per-member fallback). The result carries `not_delivered`, and Retry uses the existing group retry, which resends the stored pointer (no new upload). 1:1 attachments go through the existing 1:1 path, sealed when the contact's profile key is known (step 2).

- [ ] **Step 1: Tests**, with a fake chat and fake CDN:
  - `sends_pointer_with_fields`: decode the sent `Content` and check each field; `uploadTimestamp` is server time.
  - `sync_transcript_same_pointer` (Review Focus 5).
  - `stored_message_renders_like_received`: the stored record decodes and the view JSON matches the received-attachment shape.
  - `kept_copy_stored`; `over_cap_sets_not_kept_and_evicts_nothing`.
  - `cancel_mid_upload_stores_failed_no_kept` (Review Focus 3).
  - `failed_upload_stores_failed`; `retry_reuses_id_and_timestamp`.
  - `exact_cap_ok_over_cap_rejected` (Review Focus 4).
  - `content_type_is_sniffed_not_trusted`.
  - `file_name_path_stripped_and_bounded`.
  - `upload_not_under_gate` (assert the gate is free during the fake upload).
  - `group_attachment_uploads_once_and_sends_hidden` (one upload, then the group send path; never identified), `group_retry_resends_same_pointer_without_upload`, `one_to_one_attachment_goes_sealed_with_profile_key`.
  - Old message records still decode.
- [ ] **Step 2:** FAIL, then implement, then PASS. Full suite, clippy, fmt. Commit.

### Task 5: wasm and worker API

**Files:**
- Modify: `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`, `ui/src/worker-logic.ts`, `ui/src/protocol.ts`, plus their tests

**Interfaces:**
- Consumes: `Client::send_attachment`.
- Produces:
  - wasm `sendAttachment(convId: string, bytes: Uint8Array, fileName: string | null, width: number, height: number, caption: string | null, retryOf: string | null, onProgress: (sent: number, total: number) => void): Promise<string>` resolves to the same JSON shape as `sendText`. The `Uint8Array` is copied into `Zeroizing` and the JS buffer zero-filled.
  - wasm `cancelAttachment(convId: string): void` cancels that conversation's running upload (at most one per conversation).
  - Worker commands `{t:"sendAttachment", convId, bytes: ArrayBuffer, fileName, width, height, caption, retryOf}` and `{t:"cancelAttachment", convId}`, with progress event `{t:"attachmentProgress", convId, sent, total}`. The parsers use exactKeys, the bytes must be an `ArrayBuffer` of at most 100 MiB, and width/height must be integers from 0 to 65535. The renderer does not use them yet (PR 2).
- [ ] **Step 1: Tests:**
  - The worker passes the arguments in order and forwards progress.
  - The parsers reject an oversized buffer, a non-ArrayBuffer, extra keys and a fractional width.
  - `cancelAttachment` reaches the core.
- [ ] **Step 2:** FAIL, then implement, then PASS. Core suite, clippy, fmt; `ui` build plus `npm test`. Commit.
