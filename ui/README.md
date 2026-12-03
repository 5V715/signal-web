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
- The renderer shows images (JPEG, PNG, GIF, WebP; 50 MiB is the limit for every attachment) from a blob URL and revokes it when the image closes, the conversation changes or the vault locks. Anything else can only be saved, and images can be saved too: for a save the shell, not the renderer, asks for confirmation in a dialog and sanitizes the file name.

## Theme (`src/palette.css`)

- Colours are CSS custom properties in `src/palette.css`, light in `:root` and dark in `:root[data-theme="dark"]` (with `color-scheme`). `build.mjs` prepends the file to `shell.css` and to the renderer's inlined style, adding a generated copy of the dark block under `@media (prefers-color-scheme: dark)` for `:root:not([data-theme="light"])`, so a document without a theme yet (the renderer before its first `theme` update) follows a dark system from the first frame. `test/contrast.test.mjs` checks WCAG contrast of the main pairs (text 4.5:1, UI 3:1). The QR code and the avatars use fixed colours; the QR code stays dark-on-light in both themes.
- The shell owns the effective theme. Before unlock and after a lock it follows `prefers-color-scheme` (live). While a vault session is open (link or chats screen), the worker reports the stored setting (`themeSetting`, from the core's `getTheme`; the record `settings/theme` lives in the vault only, never in browser storage). The shell sets `data-theme` on its own `<html>` and sends `theme` (`mode`: `light`/`dark`, `setting`: `system`/`light`/`dark`) to the renderer on mount and on every change. The renderer only sets the attribute and shows the System / Light / Dark control on the chats screen; `setTheme` goes renderer to shell to worker to core (`setTheme`), and the shell applies it once the worker reports it stored.

## Release-blocking browser checks (not covered by the node tests)

The tests run in node with linkedom. Before a release, check the following in current Firefox, Chrome and Safari:

1. **Renderer self-navigation exfiltration (Task 16).** A compromised renderer can still navigate its own frame (`location = "https://evil/?" + data`). CSP has no `navigate-to`, and the sandbox allows a frame to navigate itself. The shell's signed CSP must block this with `frame-src 'none'` (or the tightest value that still loads the `srcdoc` iframe).
   - Verify that the renderer loads.
   - Verify that `location.href = "https://example.org/"` run in the renderer's console is blocked and that no request leaves the browser (check the network panel).
2. The renderer CSP is enforced: inline script and style hashes match, `connect-src 'none'` and `webrtc 'block'` apply, and `require-trusted-types-for 'script'` holds (Chrome).
3. The shell's Trusted Types policy `signal-web-srcdoc` is allowed by the shell CSP, so the iframe mounts.
4. Port handover, the module Worker and the wasm load all work under COOP `same-origin` / COEP `require-corp`.
5. Pairing (QR, code comparison, waiting, disconnected/retry), Send (button click and Enter) and the link dialog work. The renderer must not use `<form>`, because the sandbox lacks `allow-forms`.
6. A second tab shows "open in another tab". A tampered `sw.js` update shows the integrity alert and locks the client.
