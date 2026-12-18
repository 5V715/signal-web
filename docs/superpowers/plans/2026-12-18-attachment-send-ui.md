# Attachment sending, PR 2 (UI) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let the user attach, paste or drop files and photos in a chat, preview them with a caption and a photo quality, send them with progress and cancel, and retry or remove a failed one. Photos are cleaned of metadata in the browser.

**Architecture:** The core API from PR 1 (#13) is extended a little: it reports the placeholder's message id, and a failed message can be removed. The worker, protocol and shell gain a renderer→shell→worker path for `sendAttachment`, `cancelAttachmentSend` and `removeFailedMessage`, plus the forwarded send events. Each buffer is transferred and checked again at every hop. The sandboxed renderer then gets four things:
- a pure cleaning module (`renderer/clean.ts`), with an injected codec over `createImageBitmap` and `OffscreenCanvas`;
- a pure draft and send-queue module (`renderer/compose.ts`);
- the composer and preview UI;
- the sending and failed-message views.

**Tech Stack:** Rust core (wasm-bindgen), TypeScript (strict, no deps), `node --test` with linkedom.

**Spec:** `docs/superpowers/specs/2026-12-17-attachment-send-design.md`. PR 1 is merged as 7647152. Its worker and core docs are in `ui/src/protocol.ts` (`sendAttachment`, `attachmentProgress`/`attachmentSendDone`/`attachmentSendFailed`) and in `core/src/client.rs` (`send_attachment`, `send_attachment_json`).

## Global Constraints

- **No plaintext of a draft or sent file outside the vault.** That means no IndexedDB, localStorage, Cache API, or object URLs that outlive the draft. Draft bytes live in memory only. They are dropped (zero-filled) on send success, removal, chat switch and lock.
- **The renderer never sees keys, digests, CDN keys or upload URLs.** It handles only the user's own bytes (preview, re-encode) and ids, numbers and fixed codes.
- **Strict parsers on every new message.** Use `exactKeys`, own data properties only, and fixed-string allowlists. Bytes cross as transferable `ArrayBuffer`s of 1..=`MAX_SEND_ATTACHMENT_BYTES` (102,224,512) and are brand-checked at every hop (renderer→shell, shell→worker). A refused message's buffer is zero-filled.
- **Photo cleaning levels** (spec goal 3, verbatim):
  - Standard: longest side at most 1600 px, JPEG quality 0.7, target 1 MiB or less.
  - High: longest side at most 4096 px, quality 0.75, target 3 MiB or less.
  - PNG/WebP that may have transparency are re-encoded as PNG, everything else as JPEG.
  - EXIF orientation is applied before re-encoding.
- **Unchanged files.** GIF, animated WebP and animated PNG (APNG) are sent unchanged, as are all non-image files. All of these show the note: "Sent unchanged. Files can contain hidden details, like location."
- **Undecodable images (C2).** A still image the browser cannot decode is blocked: "This photo format can't be cleaned. Save it as JPEG and try again." It is never sent unchanged.
- **Type is decided by magic bytes, never by the browser's MIME type or the file extension.** The core sniffs again.
- **Failed sends (C1).** Retry only while the bytes are in memory. Otherwise show "Attach the file again to resend." and **Remove**. A lock during an upload leaves the message "Not sent".
- **Own copy over the cap (C3):** "Not kept on this device (storage full). Available for about 45 days."
- **Several files picked, pasted or dropped at once** are sent as separate messages, in order (spec non-goal "Albums").
- **The renderer has no `<form>`**, because the sandbox lacks `allow-forms`. Use `type="button"` with click handlers.
- **All user-visible text is fixed English text, set via `textContent`.** Core text never reaches the UI.
- **Core invariants (Task 1):**
  - Lock order is keep → aci → gate → read-sync → persist, with no network under the gate.
  - Records are versioned and decoded strictly.
  - No ids or secrets in errors or Debug output.
  - The worker serialises nothing new: one upload per conversation is enforced by the core.
- **Process:** never force-push or amend; implementers commit only. CI is the wasm32 gate.

## Rulings made while planning (the spec leaves these open)

- **R1. Message id at start.** The core's placeholder events are held until the send ends. So the renderer shows its own "sending" bubble and learns the stored message id from a new `onStarted(messageId)` callback (Task 1). That id links a later failed message to the bytes kept for Retry, and lets a conversation reloaded mid-upload show the message as sending instead of "Not sent".
- **R2. Retry copy only up to 32 MiB.** The renderer must copy the bytes before transferring them. Keeping a copy for larger files would take the peak past the spec's ~3× memory rule. A failed send over 32 MiB therefore offers "Attach the file again to resend." The copy is zero-filled when it is dropped.
- **R3. Caption on the last message.** With several drafts, the caption goes with the last message sent, so the text appears under the batch.
- **R4. At most 10 drafts at a time.** More files are refused with "At most 10 files at a time."
- **R5. A paste with files attaches the files and pastes no text.** Browsers add text/html alongside a copied image. A paste without files is left to the textarea, as today.
- **R6. The send queue survives a chat switch** (the user already pressed Send). Unsent drafts and retry copies do not. A lock drops everything.
- **R7. The limit text uses the app's `formatSize`:** "Files up to 102.2 MB can be sent." An empty file gets "This file is empty."
- **R8. Belt and braces on cleaning.** After encoding, the cleaner refuses output that still carries metadata: JPEG APP1 "Exif"/XMP segments, or PNG `eXIf`/`tEXt`/`iTXt`/`zTXt` chunks. Such output is blocked with the C2 text.
- **R9. Transparency is decided from the header:**
  - PNG: IHDR colour type 4 or 6, or a `tRNS` chunk before IDAT.
  - WebP: the VP8X alpha flag, or a VP8L stream.
  This avoids reading back up to 64 MiB of pixels.
- **R10. Size ladder.**
  1. Encode at the level's longest side and quality.
  2. While the result is over the target and the longest side is above 256 px, multiply both sides by 0.8 (floor, at least 1 px) and encode again.
  3. If the result is still over the target, send the smallest one; a photo is never blocked for being large.
  4. Every attempt's buffer except the one chosen is zero-filled.

## Review Focus

1. **A 30 MB phone photo with GPS EXIF, pasted then sent.** The output has no EXIF or GPS, it is upright, it fits the level's target, and the preview's object URL is revoked once the photo is sent.
2. **Locking or switching chat with drafts, uploads and retry copies alive.** Every object URL is revoked and every byte copy is zero-filled. A running upload's message shows "Not sent" after unlocking.
3. **Three files dropped at once while one is still uploading.** They go out one at a time, in order. Nothing is refused with "upload in progress", and the caption lands on the last one.
4. **A malicious or confused renderer sends a `sendAttachment` with a typed array, an oversize buffer or an unknown conversation.** The shell refuses it, zero-fills a real ArrayBuffer and forwards nothing.
5. **A file whose extension says `.jpg` but whose bytes are a ZIP, and a HEIC on a browser that can't decode it.** The ZIP goes out as an unchanged file with the note. The HEIC is blocked with the C2 text.

Each line has a test in its owning task (marked "Review Focus N").

---

### Task 1: Core: message id at start, and removing a failed message

**Files:**
- Modify: `core/src/client.rs`, `core/src/send/attachment.rs`, `core/src/expiry.rs` (expose `remove`), `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`
- Test: `core/src/client/tests.rs`, `core/src/send/tests/attachment_tests.rs`

**Interfaces:**
- Produces:
  - `Client::send_attachment(..)` gains `started: &mut dyn FnMut(&str)`, called exactly once with the stored message id. For a new send it is called after the placeholder is committed and before the first upload byte. For `retry_of` it is called with that id, after the checks. It is never called when the send is refused first (too large, empty, upload/retry in progress, C3, bad id). The wasm `sendAttachment(convId, bytes, fileName, width, height, caption, retryOf, onProgress, onStarted)` calls `onStarted(messageId)`, ignoring a throw.
  - `Client::remove_failed_message(conv_id, msg_id) -> Result<()>` and wasm `removeFailedMessage(convId, messageId): Promise<void>`. It removes only an outgoing message whose status is Failed, and only when no upload of that conversation is running. It reuses `expiry::remove` (record, message index, keep queue, kept index, kept media), updates the conversation preview, commits, and emits `MessageRemoved` then `ConversationUpdated`. Rejections are fixed strings: "not removable" (missing, incoming, or not Failed) and "upload in progress". It makes no network call.

- PR 1's parked nits, in the same task (own commit): on cdn3, a cut-short 2xx creation must not set `confirmed`, so a 404 on the following HEAD still allows the one re-creation (test `cut_short_creation_then_404_recreates_once`). `early_successes_without_progress_still_end_within_the_budget` must assert the exact count, 1 + 2×`MAX_ATTEMPTS` on cdn2. Add `early_successes_with_tiny_progress_end_at_max_requests`.

- [ ] **Step 1: Write the failing tests:**
  - `started_reports_the_placeholder_before_upload`: the id equals the stored Failed record's id; the fake CDN has seen 0 bytes when it is called; it is called once.
  - `started_not_called_when_refused`: too-large, empty, and the second send while an upload runs.
  - `started_on_retry_is_the_retried_id`.
  - `remove_failed_message_deletes_it`: the record is gone, `MessageRemoved` and `ConversationUpdated` are emitted, the preview no longer shows it, and the removal survives a reopen.
  - `remove_refuses_sent_incoming_and_missing`: each returns "not removable" and nothing changes.
  - `remove_refuses_while_uploading`: "upload in progress".
- [ ] **Step 2: Run** `cargo test -p signal-web-core started_ remove_` from `core/`. Expected: FAIL (no such parameter or method).
- [ ] **Step 3: Implement** both, as specified under Interfaces. Update the wasm doc comments and the `.d.ts` entries.
- [ ] **Step 4: Run** the full `cargo test`, `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`. Expected: all pass.
- [ ] **Step 5: Commit** `core: sendAttachment reports its message id at start; removeFailedMessage`.

### Task 2: Worker, protocol and shell: the renderer path

**Files:**
- Modify: `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`, `ui/src/shell.ts`
- Test: `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs`, `ui/test/shell.test.mjs`

**Interfaces:**
- Consumes: Task 1's wasm `sendAttachment(…, onStarted)` and `removeFailedMessage`.
- Produces (protocol.ts):
  - **RendererAction:**
    - `{ t: "sendAttachment"; convId; bytes: ArrayBuffer; fileName: string | null; width: number; height: number; caption: string | null; retryOf: string | null }`, with the same field rules as the ShellCommand.
    - `{ t: "cancelAttachmentSend"; convId }`
    - `{ t: "removeFailedMessage"; convId; messageId }`
  - **ShellCommand:** adds `{ t: "removeFailedMessage"; convId; messageId }`.
  - **WorkerEvent:** adds `{ t: "attachmentSendStarted"; convId; messageId }`. The worker posts it from `onStarted`.
  - **ViewUpdate:** adds `attachmentSendStarted`, `attachmentProgress`, `attachmentSendDone` and `attachmentSendFailed`, each with exactly the WorkerEvent's fields. The shell forwards them for any known conversation.
  - **`WorkerPort.post(cmd, transfer?: Transferable[])`.** `shell.ts` passes `transfer` to `postMessage`.
  - **Renderer→shell:** the renderer's `send(a, transfer?)` transfers the buffer.
  - **Removal failures:** a worker `error` with `where: "send"` and fixed text: "This message can't be removed." or "Wait until the upload finishes."
- Rules:
  - The shell forwards `sendAttachment` and `cancelAttachmentSend` only on the chats screen, and only for a conversation in `known`.
  - On a refused or dropped `sendAttachment`, the shell zero-fills the buffer if it is a real ArrayBuffer (same own-property and brand check as the worker's `rejectedSendBuffer`).
  - The shell holds no reference after forwarding.

- [ ] **Step 1: Write the failing tests:**
  - protocol: `parseRendererAction` accepts the three new actions. It rejects a typed array, a DataView, a SharedArrayBuffer, 0 bytes, `MAX_SEND_ATTACHMENT_BYTES + 1`, an extra key, a getter-only `bytes`, a fractional or out-of-range width, a fileName over 255 UTF-8 bytes, a caption over `LIMITS.sendText` and an inherited field. `parseViewUpdate` accepts the four events and rejects an unknown error code.
  - shell: `renderer_send_attachment_is_forwarded_with_transfer`: the worker port gets the same buffer in its transfer list. `refused_renderer_send_is_wiped_and_not_forwarded` (Review Focus 4) covers an unknown conversation, the pair screen and an oversize buffer: the buffer is zeroed and nothing is posted. Also check that the four events are forwarded to the renderer and that `removeFailedMessage` is forwarded.
  - worker: `send_attachment_posts_started_before_progress`, plus `remove_failed_message_maps_errors_to_fixed_text` for both texts, including that hostile core text never crosses.
- [ ] **Step 2: Run** `npm run build && npm test` in `ui/`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement** to the Interfaces and Rules. Delete the "No renderer path for attachment sends yet: dropped" branch, and update the protocol doc comments that say "not forwarded … yet".
- [ ] **Step 4: Run** `npm run build && npm test`. Expected: all pass.
- [ ] **Step 5: Commit** `ui: renderer path for attachment sends; started event; removeFailedMessage`.

### Task 3: Renderer: photo cleaning

**Files:**
- Create: `ui/src/renderer/clean.ts`, `ui/test/clean.test.mjs`

**Interfaces:**
- Produces:
  - `type Quality = "standard" | "high"`.
  - `const LEVELS: { standard: { side: 1600, q: 0.7, target: 1048576 }, high: { side: 4096, q: 0.75, target: 3145728 } }`.
  - `type Kind = { kind: "photo"; alpha: boolean } | { kind: "unchanged"; image: boolean } | { kind: "file" }`.
  - `function classify(head: Uint8Array): Kind`. It looks at magic bytes only:
    - JPEG, PNG, WebP, HEIC/HEIF (`ftyp` heic/heix/mif1), AVIF (`ftyp` avif) and TIFF (II*/MM*) are photos. `alpha` follows R9.
    - GIF, animated WebP (VP8X animation flag) and APNG (`acTL` before IDAT) are `unchanged` with `image: true`.
    - Anything else is `file`.
    - `head` is at most the first 64 KiB.
  - `function scaledSize(w: number, h: number, side: number): { w: number; h: number }`. It keeps the aspect ratio, never upscales, and returns at least 1 px per side.
  - `function hasMetadata(out: Uint8Array): boolean` (R8).
  - `interface Codec { decode(bytes: ArrayBuffer): Promise<{ w: number; h: number; close(): void } | null>; encode(img, w: number, h: number, type: "image/jpeg" | "image/png", q: number): Promise<ArrayBuffer> }`. `decode` returns null when the image can't be decoded.
  - `async function cleanPhoto(bytes: ArrayBuffer, alpha: boolean, quality: Quality, codec: Codec): Promise<{ ok: true; bytes: ArrayBuffer; w: number; h: number } | { ok: false }>`. It follows the R10 ladder and R8, always calls `close()`, and zero-fills every buffer it doesn't return, including the input it was given.
  - `const browserCodec: Codec`: `createImageBitmap(new Blob([bytes]), { imageOrientation: "from-image" })`, then `OffscreenCanvas`, `drawImage` with high smoothing, and `convertToBlob({ type, quality })`. Only this part touches browser APIs, and it isn't tested in node.

- [ ] **Step 1: Write the failing tests (`clean.test.mjs`):**
  - `classify` vectors:
    - JPEG `FF D8 FF`;
    - PNG RGB versus RGBA (colour type 6) versus `tRNS`;
    - APNG (`acTL`);
    - WebP lossy, VP8X with the alpha bit, VP8X with the animation bit, VP8L;
    - GIF89a;
    - HEIC and AVIF `ftyp`;
    - TIFF;
    - a ZIP with a `.jpg` name: `file`, by the bytes alone (Review Focus 5);
    - a PDF;
    - 3 random bytes.
  - `scaledSize`: (4000, 3000, 1600) gives (1600, 1200); (3000, 4000, 1600) gives (1200, 1600); (800, 600, 1600) gives (800, 600); (100000, 1, 1600) gives (1600, 1).
  - `hasMetadata`: true for JPEG with APP1 "Exif\0\0" and with XMP, and for PNG with each of `eXIf`/`tEXt`/`iTXt`/`zTXt`; false for clean ones.
  - `cleanPhoto`, using a fake codec that records calls and returns sizes from a table:
    - Standard encodes JPEG at 1600 px and q 0.7, and alpha gives PNG.
    - A 30 MB 6000×4000 source on Standard ends at or under 1 MiB, or at the smallest attempt (Review Focus 1).
    - The ladder steps by 0.8 and stops at 256 px.
    - Undecodable input gives `{ ok: false }` (Review Focus 5, HEIC).
    - Encoder output with Exif gives `{ ok: false }`.
    - Every discarded buffer and the input are zero-filled; `close()` is called on every path.
- [ ] **Step 2: Run** `npm run build && node --test test/clean.test.mjs`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `clean.ts` to the Interfaces. It must stay dependency-free and use only the named imports the renderer bundler accepts. Check that `npm run build` still inlines it: the build prints the renderer script size.
- [ ] **Step 4: Run** `npm run build && npm test`. Expected: all pass.
- [ ] **Step 5: Commit** `renderer: photo cleaning (classify, size ladder, metadata guard)`.

### Task 4: Renderer: send queue, progress, cancel, retry and remove

**Files:**
- Create: `ui/src/renderer/compose.ts` (`SendQueue`; Task 5 adds `Drafts`)
- Modify: `ui/src/renderer/main.ts`, `ui/src/renderer/render.ts`, `ui/src/renderer/renderer.css`
- Test: `ui/test/compose.test.mjs`, `ui/test/render.test.mjs`

**Interfaces:**
- Consumes:
  - Task 2's actions and updates (`sendAttachment` with transfer, `cancelAttachmentSend`, `removeFailedMessage`, and `attachmentSendStarted`/`Progress`/`Done`/`Failed`);
  - `Message.status`, `Message.attachments` and `Message.notKept`.
- Produces (compose.ts):
  - `interface Outgoing { bytes: ArrayBuffer; fileName: string | null; w: number; h: number; caption: string | null; label: string; size: number }`. `label` and `size` are for the sending bubble only and never leave the renderer.
  - `class SendQueue`, built with `send(a: RendererAction, transfer: Transferable[]): void`.
  - `enqueue(convId, items: Outgoing[])`: sends the next item only when that conversation has no upload running (one at a time, in order). Review Focus 3.
  - **Before each send:** if the item is at most `RETRY_COPY_MAX` (32 MiB, R2), it keeps a copy (`bytes.slice(0)`); otherwise it keeps none. It then transfers the original.
  - `onStarted(convId, messageId)`: links the running item to `messageId`.
  - `onProgress(convId, sent, total)`.
  - `onDone(convId)`: zero-fills and drops the copy, then sends the next item.
  - `onFailed(convId, error)`:
    - "upload in progress": puts the item back at the head and waits for the running upload's done or failed. Nothing is shown.
    - "cancelled": the message becomes "Not sent" with Retry if a copy exists.
    - Any other code: the copy, if any, stays keyed by `messageId` for Retry. The queue then continues.
  - `retry(convId, messageId)`: sends the kept copy again with `retryOf: messageId`. Its copy is replaced by a fresh slice and the old copy is zeroed.
  - `canRetry(messageId)`.
  - `running(convId): { messageId: string | null; sent: number; total: number; label: string; size: number } | null`.
  - `dropCopies()` (on chat switch, R6) and `clearAll()` (on lock): both zero-fill.
- UI:
  - **While a conversation has a running item,** the open chat shows a "sending" bubble at the end. It shows the label (the photo thumbnail is not kept after `take`, so the label is "Photo" for photos and the file name for files), `formatSize(size)`, a `<progress>` with `max = total` and `value = sent`, and a "Cancel" button. Cancel is disabled once `sent === total` (cancel only acts during the upload) and sends `cancelAttachmentSend`.
  - **A stored message whose id equals `running(convId).messageId`** renders as that sending bubble, not as "Not sent" (R1).
  - **Failed outgoing message with attachments:**
    - If `canRetry`: "Not sent" plus the error text, with "Retry" and "Remove".
    - Otherwise: "Not sent. Attach the file again to resend." with "Remove".
    - Remove sends `removeFailedMessage`.
  - **Error texts** (fixed, keyed by code; anything else is "Couldn't send. Try again."):
    - `network`: "No connection. Try again."
    - `too-large`: "This file is too large to send."
    - `identity changed`: "Safety number changed. Check it, then try again."
    - `locked`: "Unlock to send."
    - `not-member` / `admins-only` / `pending` / `ended`: the composer's existing group-state texts.
  - **`notKept`:**
    - `full`: "Not kept on this device (storage full). Available for about 45 days." (C3)
    - `noCopy`: "Not kept on this device. Available for about 45 days."
    Either is shown as a small muted line under the attachment.
  - **Cleanup:** chat switch calls `dropCopies()`. Lock calls `clearAll()`.
- [ ] **Step 1: Write the failing tests:**
  - SendQueue:
    - Three items with one running are sent one at a time, in order (Review Focus 3).
    - "upload in progress" re-queues and nothing is lost.
    - A copy is kept at 32 MiB and none at 32 MiB + 1.
    - `onDone` zeroes the copy.
    - `retry` sends `retryOf` with a fresh buffer.
    - `dropCopies` and `clearAll` zero everything (Review Focus 2).
  - render:
    - The sending bubble shows the progress value and max, and Cancel is disabled at `sent === total`.
    - A stored Failed message with the running id renders as sending.
    - A failed message with a copy shows Retry and Remove; without a copy it shows the attach-again text and Remove.
    - Each error code shows its text verbatim.
    - `notKept` `full` and `noCopy` show their texts verbatim.
    - Remove posts `removeFailedMessage`.
- [ ] **Step 2: Run** `npm run build && npm test`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement** to the Interfaces and the UI notes, 
- [ ] **Step 4: Run** `npm run build && npm test`. Expected: all pass.
- [ ] **Step 5: Commit** `renderer: send queue with progress, cancel, retry and remove`.

### Task 5: Renderer: drafts and the composer; docs

**Files:**
- Modify: `ui/src/renderer/compose.ts` (add `Drafts`)
- Modify: `ui/src/renderer/main.ts` (`composerFor`, chat switch and lock cleanup), `ui/src/renderer/render.ts` (draft strip rendering), `ui/src/renderer/renderer.css`, `ui/README.md`, `docs/RELEASE.md`
- Test: `ui/test/compose.test.mjs`, `ui/test/render.test.mjs`

**Interfaces:**
- Consumes: Task 3's `classify`, `cleanPhoto`, `Codec`, `Quality` and `LEVELS`; Task 4's `Outgoing` and `SendQueue.enqueue`.
- Produces (compose.ts, pure apart from the injected `Codec` and `urls: { create(b: Blob): string; revoke(u: string): void }`):
  - `interface Draft { id: number; name: string; size: number; kind: Kind; quality: Quality; bytes: ArrayBuffer | null; url: string | null; w: number; h: number; state: "cleaning" | "ready" | "blocked" }`. `url` is set only for photos and for unchanged images that decoded. `bytes` holds the cleaned output for photos and the original for others.
  - `class Drafts`:
    - `add(convId, files: { name: string; size: number; read(): Promise<ArrayBuffer> }[]): Promise<string | null>` returns the refusal text or null. The checks run in order: count (R4), size over `MAX_SEND_ATTACHMENT_BYTES` (R7), empty (R7).
    - `remove(id)`.
    - `setQuality(id, q)`: re-cleans from the original, which is kept in memory only while the draft is a photo.
    - `list(convId)`.
    - `clear(convId)` and `clearAll()`: revoke every URL and zero-fill every buffer, originals included.
    - `take(convId, caption): Outgoing[]`: hands the ready drafts over in order, with the caption on the last (R3), revokes their URLs and empties the list. It returns `[]` while any draft is still `cleaning`, and blocked drafts are never taken.
  - `take` fills Task 4's `Outgoing`: `fileName` is null for photos and for unchanged images, and the name otherwise; `label` is "Photo" for photos and the name otherwise.
- UI (main.ts and render.ts):
  - **Composer controls:** an "Attach" icon button (`aria-label="Attach files"`) opening a hidden `<input type="file" multiple>`.
  - **Paste:** in the textarea, a paste with files is handled by R5.
  - **Drop:** `dragover` and `drop` on the chat pane take `dataTransfer.files`.
  - **Draft strip** above the textarea. Each draft shows:
    - a thumbnail (`img` with the blob URL, `alt=""`), or the file name and `formatSize`;
    - a "Remove" button;
    - for photos, a two-option choice "Standard"/"High" (`aria-pressed`);
    - for unchanged and file drafts, the unchanged note;
    - for blocked drafts, the C2 text.
    Refusal texts show in a `role="status"` line.
  - **Send** (button or Enter) with drafts present calls `take`, then hands the result to Task 4's `SendQueue.enqueue(convId, outgoing)`. Any typed text becomes the caption. With no drafts, sending behaves exactly as today.
  - **Cleanup:** chat switch calls `drafts.clear(previous)`. The lock and pair screens call `drafts.clearAll()`.

- Docs:
  - `ui/README.md`: the new messages and the cleaning rules.
  - `docs/RELEASE.md`:
    - Replace PR 1's "the UI cannot pick or paste a file yet" known limit.
    - Add the manual checks. (a) The file picker opens in the sandboxed renderer. (b) Send a phone photo with GPS EXIF, download it on another device, and run `exiftool`: no GPS or camera tags, and the photo is upright. (c) Lock during a 50 MB upload, then unlock: the message is "Not sent", with "Attach the file again to resend.". (d) Paste a screenshot, then paste text.

- [ ] **Step 1: Write the failing tests:**
  - compose:
    - The add order and refusal texts: 11 files gives "At most 10 files at a time." and adds none; a 0-byte file gives "This file is empty."; an oversize file gives "Files up to 102.2 MB can be sent."
    - A photo is cleaned with the fake codec, and `setQuality("high")` re-cleans at 4096 px.
    - A blocked HEIC is never taken.
    - `take` keeps the order, puts the caption on the last (R3), and sets `fileName` null for photos.
    - `take` while a draft is cleaning returns `[]`.
    - `clear` revokes every URL and zero-fills every buffer (Review Focus 2).
  - render (linkedom):
    - The draft strip shows the thumbnail, Remove and the quality buttons with `aria-pressed`, the unchanged note text verbatim, and the C2 text verbatim.
    - A paste event with a file in `clipboardData.files` calls `preventDefault` and adds a draft; a text-only paste does not call `preventDefault`.
    - Switching chats clears the drafts and revokes their URLs.
- [ ] **Step 2: Run** `npm run build && npm test`. Expected: the new tests FAIL.
- [ ] **Step 3: Implement** to the Interfaces. Pass the `browserCodec` and real `URL.createObjectURL`/`revokeObjectURL` in `main.ts`, and fakes in the tests.
- [ ] **Step 4: Run** `npm run build && npm test`. Expected: all pass.
- [ ] **Step 5: Commit** `renderer: attach, paste and drop drafts with preview, caption and quality; docs`.

