# signal-web: sending attachments, pasting images

Status: draft for owner approval; builder check done (owner decision O1, Claude's calls C1–C4). Request 2026-12-17: "Please create a plan for sending
attachment/media and support for pasting images as attachment".

## Intent

signal-web can show and save media it receives, but it sends text only. The owner wants
to send photos and files, including by pasting an image into the message box. The owner
demands maximum security: sending media must not leak more than the official apps do, and
photos must not carry hidden details (location, camera, time) out of the device.

## Goals

1. **Attach:** an attach button, drag and drop onto a chat, and **paste** in the message box.
   - An image on the clipboard becomes an attachment draft.
   - Text pastes as text, as today.
   - A pasted or dropped file that is not an image becomes a file draft.
2. **Preview before sending:** a thumbnail (images) or the file name and size (files), an
   optional caption (the message text), remove-draft, and for images a quality choice:
   **Standard** (default) or **High**.
3. **Photos are cleaned:** JPEG, PNG and WebP images are decoded and re-encoded in the
   browser before upload. That drops all metadata (EXIF/GPS, XMP, ICC comments, PNG text
   chunks).
   - Standard: longest side at most 1600 px, JPEG quality 0.7, target 1 MiB or less.
   - High: longest side at most 4096 px, quality 0.75, target 3 MiB or less.

   These are the official desktop app's levels (Desktop `scaleImageToLevel.dom.ts`
   L25-47). PNG/WebP with transparency are re-encoded as PNG, everything else as JPEG.
   The EXIF orientation is applied before re-encoding, so the photo stays upright.
4. **Other files** (video, PDF, GIF, anything else) are sent unchanged, up to **100 MiB**
   (O1). The preview shows: "Sent unchanged. Files can
   contain hidden details, like location."
5. **Upload:**
   - Encrypt the file in the core: AES-256-CBC + HMAC-SHA256 with a fresh 64-byte key, padded
     per signal-facts §1.4, digest = SHA-256 of the ciphertext.
   - Get an upload slot from Signal.
   - Upload to the CDN the slot names (cdn2 resumable or cdn3 TUS) in chunks that resume
     after a dropped connection.
   - Send the message with an `AttachmentPointer`.
   
   Progress is shown and can be cancelled.
6. **Own copy:** after sending, the plaintext is stored in the vault as *kept* media (the
   same store and cap as received media you keep). Your sent photo then shows without
   downloading it again. Over the cap it is not kept and loads from the CDN like received
   media.
7. **Own devices:** the sync transcript carries the same pointer, so the phone shows the
   attachment.
8. **Groups:** the pointer goes into group messages as soon as group sending exists. The
   upload is done once, and only the pointer is in the hidden group message. Whichever of
   the two features lands second wires this.

## Non-goals

- Voice messages, video thumbnails/transcoding, stickers, link previews, view-once.
- Albums: several attachments in one message. Several files picked or pasted at once are
  sent as separate messages, in order.
- "Send original photo" (unchanged image). Not offered, because it would carry metadata.
- Re-upload of expired media and forwarding.
- Blurhash on sent images (receivers show a plain placeholder until download).

## Anti-goals

- No plaintext of a draft or sent file outside the vault: no IndexedDB, localStorage, Cache
  API, or object URLs that outlive the draft. Draft bytes live in memory only and are
  dropped on send, cancel, chat switch or lock.
- No upload to a host outside the relay allowlist. If an upload slot names one (or a
  redirect would), the send fails. It never reaches another host.
- No key, digest, upload URL or file name in logs or error strings.
- The renderer never sees keys. It only handles the user's own file bytes for preview and
  re-encoding.

## Constraints

- Records versioned. If a sent message needs new stored fields, a new version, with old
  records still decoding.
- Server time for `uploadTimestamp`, never the browser clock.
- Lock order keep → aci → gate → read-sync → persist. The upload (a relay round trip) is
  never done under the gate.
- Strict parsers for every new renderer↔shell↔worker message. File bytes cross as
  transferable `ArrayBuffer`s with a size check at every hop. Type sniffing by magic bytes
  in the worker; the browser's MIME type is not trusted.
- Memory: a 100 MiB video must not need more than about 3× its size in memory at peak.
  Chunked encryption is preferred if the pipeline allows it.
- 1:1 messages are sent identified today. Attachments follow whatever the text path does
  (sealed once the group-sending step 2 lands).

## Protocol facts (to confirm in the plan's first task, as `signal-facts.md` §2.7)

Found in Signal Desktop v8.42.0-alpha.1 while designing. Still to confirm against the server,
including which socket is used:
- Upload slot: `GET /v4/attachments/form/upload` → `{cdn, key, headers, signedUploadLocation}`
  (Desktop `WebAPI.preload.ts` L832, type L1133-1138).
- cdn2: `POST signedUploadLocation` with the form headers → `Location` header = resumable
  session URL. Then `PUT` the ciphertext in ranges, resuming from the server's reported offset
  (Desktop `putEncryptedAttachment` L4571+, up to 10 retries).
- cdn3: TUS protocol (Desktop `ts/util/uploads/tusProtocol.node.ts`). Desktop asserts the
  upload origin equals the form's origin (L3568-3574).
- To find out: the exact hosts of `signedUploadLocation` and of the cdn2 session URL, and
  whether they are in the relay allowlist (cdn2/cdn3.signal.org are). If not, the plan
  stops for a decision.
- Pointer fields: `cdnNumber`, `cdnKey`, `key`, `digest`, `size`, `contentType`, `fileName`,
  `width`/`height`, `caption`, `uploadTimestamp`. `incrementalMac`/`chunkSize` are optional
  (Desktop sends them for video streaming). We omit them unless the facts say receivers need
  them.

## Decisions after the builder check

- **O1 (owner, 2026-12-17): limit 100 MiB, receive raised too.** Sending allows files up to
  100 MiB (plaintext). The receive, download and keep cap (`MAX_ATTACHMENT_BYTES`, today
  50 MiB) rises to 100 MiB as well, with deadlines and tests adjusted. Encryption runs in
  chunks, so a 100 MiB file stays within the memory rule. The kept store's total cap
  (1 GiB) is unchanged.

Claude's calls (owner can correct):


- **C1. Failed sends and reloads.** Plaintext never goes to the vault before the upload
  succeeds. A failed attachment message is stored as "Not sent". **Retry** works while the
  draft bytes are still in memory. After a reload, lock or chat switch the bytes are gone,
  so the message offers only **Remove** and says "Attach the file again to resend." A lock
  during an upload aborts it; the message becomes "Not sent".
- **C2. Images we can't clean.** Any still image the browser can decode is re-encoded
  (JPEG/PNG/WebP, plus HEIC/AVIF/TIFF where the browser supports them). A still-image type
  the browser cannot decode is **blocked** with "This photo format can't be cleaned. Save it
  as JPEG and try again." It is never sent with its metadata. Animated GIF/WebP/PNG are sent
  unchanged with the "Sent unchanged" note, because re-encoding would lose the animation.
- **C3. Own copy over the cap.** The message shows "Not kept on this device (storage full).
  Available for about 45 days." Nothing is evicted to make room.
- **C4. Upload-slot socket.** The facts task finds out which connection
  `GET /v4/attachments/form/upload` needs. If it isn't the chat socket the core already has
  (authenticated or unauthenticated), the plan stops and asks before building a new client.

## Approaches considered

- **A: re-encode photos (picked as my call, matches the official apps), files unchanged with
  a warning.** No metadata on photos. Slightly lower photo quality on Standard; High is there
  when it matters.
- **B: send everything unchanged.** Full quality, but photos would carry GPS and camera
  details to every recipient. Works against "maximum security".
- **C: strip metadata without re-encoding** (edit the JPEG/PNG containers). Keeps full
  quality, but needs format parsers for each type, and a missed field leaks. More code that
  handles untrusted structure, for a smaller gain than A.

## Design notes

- **Where things run:**
  - The renderer (sandboxed) handles paste, drop and the picker, previews via a revocable
    object URL, and re-encodes images with a canvas (`createImageBitmap` with orientation,
    `OffscreenCanvas.convertToBlob`).
  - It hands the result's bytes to the shell → worker, which sniffs the type and checks the
    size, then passes them to the core.
  - The core encrypts, uploads through the relay tunnel (as `cdn.rs` downloads, via the
    shared `net/oneshot` loop where it fits), builds the pointer and sends.
- **Draft state** lives in the renderer and the worker's memory, per chat, and is cleared on
  chat switch, lock and send.
- **Failure:** a failed upload leaves the message as "Not sent", with Retry and Remove. A
  retry re-uses the same ciphertext and key if still in memory, else it re-encrypts.
- **Message view:** sent attachments render like received ones (image inline, file row), with
  an upload progress bar while sending.

## Order of work

One feature, two PRs:
1. **Core:** facts §2.7, encryption, upload (cdn2 and cdn3), pointer, send with an attachment
   (1:1 and sync), kept own copy, wasm API. Tested with fake CDNs.
2. **UI:** attach button, drop, paste, preview with caption and quality, image cleaning,
   progress, cancel, retry.

## Left to the builder

- Module split, record layouts, chunk sizes, retry backoff.
- How progress events are throttled.
