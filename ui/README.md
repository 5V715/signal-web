# signal-web UI

Three compartments (see `docs/superpowers/specs/2026-11-18-signal-web-design.md`, "ui/"):

- `src/worker.ts`: a dedicated module Worker. It is the only code that loads the wasm core (keys, encrypted store, relay WebSocket).
- `src/shell.ts` / `src/shell-app.ts`: the top page. It boots the worker and the renderer, routes the validated message set (`src/protocol.ts`) between them, holds the Web Lock and runs the service-worker integrity watcher. It also confirms links. It never renders message content.
- `src/renderer/`: a sandboxed `srcdoc` iframe (`sandbox="allow-scripts"`, opaque origin) with a hashed CSP that sets `connect-src 'none'`. All untrusted text is rendered via `textContent`.

```
npm ci && npm run build   # tsc -> build/, then build.mjs (srcdoc + CSP hashes, index-app.html)
npm test                  # node --test against build/
../scripts/check-sinks.sh # no HTML sinks in src/
```

`build/renderer-csp.json` holds the renderer's script and style hashes and the Trusted Types policy name. The srcdoc document inherits the shell's CSP, so the shell's signed headers must allow both hashes and `trusted-types signal-web-srcdoc`.

## Message set for attachments (`src/protocol.ts`)

- Renderer to shell: `openAttachment`, `keepAttachment`, `unkeepAttachment`, `setAutoKeep` (per conversation), `saveAttachment`. The shell turns a save into `openAttachment` with purpose `save` for the worker (`ShellCommand` has no `saveAttachment`). Each names a message and an index; the renderer never sees keys, digests or CDN locations.
- Shell to worker: the same, with `openAttachment` carrying a purpose, `view` or `save`.
- Updates to the renderer: `attachment` (decrypted bytes, transferred, never copied, only for the open conversation), `attachmentError` (`gone`, `network`, `damaged`, `tooLarge`, `notFound`, `capReached`) and `keepCapReached` (auto-keep stopped at the vault's 1 GiB cap). `Conversation` has an `autoKeep` flag.
- The renderer shows images (JPEG, PNG, GIF, WebP; 100 MiB is the limit for every attachment) from a blob URL and revokes it when the image closes, the conversation changes or the vault locks. Anything else can only be saved, and images can be saved too: for a save the shell, not the renderer, asks for confirmation in a dialog and sanitizes the file name.

## Sending attachments

Messages (`src/protocol.ts`; every buffer is a transferred `ArrayBuffer` of 1..`MAX_SEND_ATTACHMENT_BYTES` (102,224,512) bytes, brand-checked by the shell and again by the worker, and zero-filled wherever a message is refused, also when a typed array or DataView came in its place):

- Renderer to shell to worker: `sendAttachment` (`convId`, `bytes`, `fileName` or null, `width`/`height` 0..65535 with 0 for unknown, `caption` or null, `retryOf`: null or a failed message to send again), `cancelAttachmentSend` (`convId`) and `removeFailedMessage` (`convId`, `messageId`). The shell forwards one send at a time across all conversations; a second one is answered `attachmentSendFailed` "upload in progress", one for a conversation it does not know "send failed". A removal it drops is answered as refused.
- Worker to shell to renderer: `attachmentSendStarted` (the stored message id), `attachmentProgress` (`sent`/`total`), `attachmentSendDone` and `attachmentSendFailed` (a fixed error code and `notSaved`), and `messageRemoved`. A refused removal is an `error` with `where: "remove"`, code `failed` and one of two fixed texts ("This message can't be removed.", "This message is busy. Try again in a moment."), shown as is. Errors are fixed codes shown as fixed English text; core text never reaches the UI.
- Shell to renderer: `wipe` (no fields; never from the worker). Before the shell removes a renderer (lock, a session ended from the vault, unlink, reset, another tab, integrity alert), it posts `wipe`, hides the frame, stops listening to it and destroys it a task later. On `wipe` the renderer zero-fills its send queue (waiting files and retry copies), its drafts and photo originals and revokes their preview URLs; it does the same on `pagehide` and on its Lock button (best effort: a frame killed before the task runs cannot wipe).

In the renderer (`src/renderer/compose.ts`, `src/renderer/clean.ts`):

- **Drafts.** The Attach button opens a hidden `<input type="file" multiple>`. A paste with files attaches them and pastes no text; a paste without files is the textarea's. Files dropped on the open chat are attached (not in a group that may not send). At most 10 drafts at a time ("At most 10 files at a time."); an empty file or one over the limit is refused ("This file is empty.", "Files up to 102.2 MB can be sent."). Drafts live in memory only: their bytes (and a photo's original) are zero-filled and their preview blob URLs revoked on Remove, chat switch, lock (through `wipe`, see above) and every screen change; a sent draft's URL is revoked when it is handed to the send queue. Drafts, queued files and retry copies share a memory budget of 2 × 102.2 MB (a photo being cleaned counts twice more): a batch adds the files that fit, in order, and refuses the rest ("Send or remove some files first." when something was held, else "These files are too large together. Add fewer at a time."). Send while a draft is being prepared says "Wait until the files are ready."; with only blocked drafts, "Remove the files that can't be sent first."; the typed text stays.
- **Send.** Each draft goes as its own message, in order, one at a time across all chats; the typed text is the caption of the last one. The queue survives a chat switch; a lock drops it, zero-filled. The running file has Cancel; "Cancel waiting files" (on "N files waiting to send" and on the sending bubble's "N more waiting") drops the chat's files that have not started, zero-filled. A copy for Retry is kept only for files up to 32 MiB and only until the chat is left (files still waiting get theirs again if the chat is opened again before they run) or the vault locks; otherwise a failed message offers "Attach the file again to resend." and Remove. A send that fails before its message was stored, in a chat that is not open, shows its note when that chat opens.
- **Cleaning.** The type is decided by magic bytes only, never by the MIME type or the extension (the core sniffs again). Photos (JPEG, PNG, still WebP, HEIC/HEIF/AVIF, TIFF) are decoded with `createImageBitmap` (EXIF orientation applied) and re-encoded on an `OffscreenCanvas`, so EXIF/GPS, XMP and text chunks do not survive:
  - Standard: longest side at most 1600 px, JPEG quality 0.7, target 1 MiB or less. High: longest side at most 4096 px, quality 0.75, target 3 MiB or less. While over the target, both sides shrink by 0.8 (down to 256 px); a photo is never blocked for its size.
  - PNG/WebP that may have transparency (decided from the header) are re-encoded as PNG, everything else as JPEG.
  - The output is checked once more: any JPEG APPn segment other than APP0/APP2/APP14, a COM segment, PNG `eXIf`/`tEXt`/`iTXt`/`zTXt`/`tIME`, or bytes after the end marker block it.
  - A still image the browser cannot decode, or whose output fails the check, is blocked: "This photo format can't be cleaned. Save it as JPEG and try again." It is never sent unchanged.
  - GIF, animated WebP, animated PNG and every other file are sent unchanged, with the note "Sent unchanged. Files can contain hidden details, like location." Photos are sent without a file name.

## Profile and group pictures

A chat shows the contact's Signal profile picture, or the group's picture, over its coloured initial (spec: `docs/superpowers/specs/2026-12-20-contact-pictures-design.md`).

- **Vault only.** The core fetches and decrypts pictures and keeps them in the vault only (namespace `picture`). Nothing is stored in IndexedDB, the Cache API or the browser's HTTP cache. Neither the shell nor the renderer ever sees a CDN path, URL, profile key or group key.
- **Renderer to shell to worker: `pictures`** (`ids`: 0..50 conversation ids, no duplicates). It lists the open chat first, then the list rows top-down (unfiltered by the search), deduped. The renderer sends it after a list render or a chat open, and only when the set of ids (or the open chat) changed. After a lock, `wipe` or screen change, the next list render asks again. The shell forwards only known ids (an empty list too), at most one request per 250 ms (the latest wins, filtered again when it is sent). Each request replaces the last one. After the Lock button nothing is asked until the next screen update.
- **Core view set and refresh.** The worker passes each request to the core as `getPictures(ids, true)`: the ids become the core's view set (an empty list clears it) and its missing or stale pictures are queued, replacing the previous queue. A `pictureUpdated` event is answered with `getPictures([convId], false)`, which only serves and never touches the view or the queue. While connected, the core looks at the view set again every 10 minutes and when a profile key or group avatar changes, so a failed or stale picture is fetched again without a new request. Every fetch is rate-limited (1 per second, 30 per 10 minutes). A search filter does not change the request: it is built from the unfiltered list order, so typing sends nothing and a hidden row keeps its picture.
- **Shared connection.** Profile fetches use the same unauthenticated connection as sealed sends, and its requests run one at a time, so a send can wait behind one profile request.
- **Worker to shell to renderer: `picture`** (`convId`, `bytes`: a transferred `ArrayBuffer` of 1..524,288 bytes, or null for "no picture"). Null is sent on every path, for a request's answer too, so a removed or changed picture never stays shown; a null for an id that shows nothing changes nothing. The shell passes it on only for an id of the renderer's latest request, and only on the chats screen. Anything else is zero-filled and dropped, and the renderer applies the same two checks again.
- **In the renderer** (`src/renderer/pictures.ts`):
  - Only JPEG (`FF D8 FF`), PNG (`89 50 4E 47 0D 0A 1A 0A`) or WebP (`RIFF????WEBP`) by magic bytes is shown, as a blob of the renderer's own type constant. The bytes are zero-filled once the Blob is made, and also when they are refused.
  - The picture is an `<img alt="" draggable="false">` inside the avatar span, covering the circle. The initial stays in the DOM as the fallback. It is drawn in the chat row and in the open chat's header, and an update repaints only those two avatars.
  - An image that fails to decode is dropped, and the initial shows.
  - Blob URLs are revoked when replaced or removed, when their id leaves the request, and on lock, `wipe`, `pagehide` and every screen change.

## Theme (`src/palette.css`)

- Colours are CSS custom properties in `src/palette.css`, dark in `:root` and light in `:root[data-theme="light"]` (with `color-scheme`). `build.mjs` prepends the file, as written, to `shell.css` and to the renderer's inlined style, so every document is dark from the first frame; nothing is generated and no system preference (`prefers-color-scheme`) is read. `test/contrast.test.mjs` checks WCAG contrast of the main pairs (text 4.5:1, UI 3:1). The QR code and the avatars use fixed colours; the QR code stays dark-on-light in both themes.
- The shell owns the theme in effect: dark before unlock, after a lock and when nothing is stored. While a vault session is open (link or chats screen), the worker reports the stored choice (`themeSetting`: `light`/`dark`, from the core's `getTheme`; the record `settings/theme` lives in the vault only, never in browser storage; a `system` stored by an earlier build reads as dark). The shell sets `data-theme` on its own `<html>` and sends `theme` (`mode`: `light`/`dark`) to the renderer on mount and on every change. The renderer only sets the attribute and shows one icon button in the chats header: a sun ("Switch to light") in dark, a moon ("Switch to dark") in light. A click sends `setTheme` with the other mode, renderer to shell to worker to core; the shell applies it once the worker reports it stored.

## Notifications (optional, off by default)

- **Content-free.** A notification is always the same: title `Signal`, body `New message`, tag `signal-web`, `silent: false` (the OS default sound), no `data`, no icon or image. No name, text, id or count reaches the operating system, because the OS notification centre, lock screen and paired devices are outside this app's trust boundary. One tag means a new notification replaces the shown one; they never pile up.
- **Who owns what.** The setting is the vault record `settings/notify` (a single bool, strict decode; never in browser storage). The shell (`src/notifier.ts`, `src/shell-app.ts`) owns the Notification API and permission; the renderer never calls it and never learns the permission.
- **Messages.** Renderer to shell: `setNotify` (`on`). Shell to renderer: `notifySetting` (`on`; after unlock and after every `setNotify` the shell has dealt with, including ignored ones), `notifyBlocked` (the browser denied permission) and `openChat` (`convId`, only for a known conversation). Every one has a strict parser.
- **The switch.** One icon button in the chats header, beside the theme button: a bell with a slash and "Turn on notifications" when off, a bell and "Turn off notifications" when on, with `aria-pressed`. It shows only the last `notifySetting` (off until one arrives). It does not flip on click and has no pending state: the shell may answer with nothing (the "Not now" button of its "Allow notifications?" dialog). `notifyBlocked` shows "Notifications are blocked in this browser." in a `role="status"` line in the header until notifications are reported on or the switch is clicked again.
- **When.** Only an incoming, live message (not a history import, not older pages, not our own sync transcript), and only when the tab is hidden or that chat is not the open one; at most one per 5 s (later ones replace it at the window's end). A click focuses the tab, closes the notification and sends `openChat` for the latest notified chat (kept in shell memory only). Lock, unlink, reset, another tab and the integrity alert close it, forget the chat and stop notifying until the next unlock reports the setting.
- **Permission.** Requested in the shell right after the click message. If the browser refuses for lack of a gesture, or answers "default", the shell shows "Allow notifications?" with "Allow" (asks again) and "Not now", once per click. If it answers "denied", the setting stays off.
- There is no service worker push subscription.

## Release-blocking browser checks (not covered by the node tests)

The tests run in node with linkedom. Before a release, check the following in current Firefox, Chrome and Safari:

1. **Renderer self-navigation exfiltration (Task 16).** A compromised renderer can still navigate its own frame (`location = "https://evil/?" + data`). CSP has no `navigate-to`, and the sandbox allows a frame to navigate itself. The shell's signed CSP must block this with `frame-src 'none'` (or the tightest value that still loads the `srcdoc` iframe).
   - Verify that the renderer loads.
   - Verify that `location.href = "https://example.org/"` run in the renderer's console is blocked and that no request leaves the browser (check the network panel).
2. The renderer CSP is enforced: inline script and style hashes match, `connect-src 'none'` and `webrtc 'block'` apply, and `require-trusted-types-for 'script'` holds (Chrome).
3. The shell's Trusted Types policy `signal-web-srcdoc` is allowed by the shell CSP, so the iframe mounts.
4. Port handover, the module Worker and the wasm load all work under COOP `same-origin` / COEP `require-corp`.
5. Pairing (QR, code comparison, waiting, disconnected/retry), Send (button click and Enter) and the link dialog work. The renderer must not use `<form>`, because the sandbox lacks `allow-forms`.
6. The Attach button opens the file picker in the sandboxed renderer, and a photo sent from each browser is not blocked (`docs/RELEASE.md`, checks 30 to 37).
7. A second tab shows "open in another tab". A tampered `sw.js` update shows the integrity alert and locks the client.
