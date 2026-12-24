# signal-web

A browser-based Signal client in the spirit of web.whatsapp.com. It links to an
existing Signal account as a *linked device*, like Signal Desktop. Everything
secret (identity keys, sessions, messages) is decrypted only in the browser;
nothing is stored there: the state lives in a vault on your phone (the vault app)
that the browser pairs with. The code the browser runs is
signed offline by the owner, and installed clients refuse builds that are not
signed by the pinned key.

**Status: M2a.** Link a device, receive messages, send 1:1 text, and open
received media (see "Media" below). M2 continues with group titles and sealed
sender. M3 adds history import. Nothing has been audited.
History import: tick "Transfer message history" when linking to import the phone's chats and names into the vault (progress, skip, stop for now, resume after unlock); "Reset" in the chat list deletes all signal-web data from the vault.

## Media (M2a)

- **Stored as pointers.** A received attachment is stored as a pointer inside the
  message record (versioned records). Its key, digest and CDN location stay in
  the core worker and never reach the UI. A message that contains only
  attachments is kept. A body over 2048 bytes that comes with an attachment is
  shortened and ends in "… [text shortened]".
- **Opened on demand.** Nothing is downloaded until you open it. The core
  fetches it from Signal's CDN through the relay tunnel; digest, MAC and
  decryption are checked in WASM. The CDN hosts are verified against Signal's own
  root only. A download times out after 120 s (longer for large attachments, scaled by size) or 30 s without data.
- **Shown or saved.** Images (JPEG, PNG, GIF, WebP) are shown in the chat; any
  file, images included, can be saved (each save asks for confirmation in the
  page itself, a shell dialog, and the file name is sanitized). Up to 100 MiB per
  attachment. At most 32 attachments per message are kept; more are dropped.
- **Cache.** Opened media are cached in memory (32 MiB). Locking clears the cache
  and cancels open downloads.
- **Keep.** "Keep" stores the plaintext in the vault on your phone, up to 1 GiB.
  Each conversation can also auto-keep incoming media (only while the client is
  connected and processing it).
- **Load media from your history.** A card after the history import, and "Media"
  in the chat list, open a dialog with two linked sliders (days back, up to 45, and
  size): the chosen media are kept newest first within the 1 GiB cap, with progress
  and Stop (what is already kept stays).
- **CDN window.** Signal's CDN holds attachments for about 45 days. Past that,
  media you did not keep show "No longer available". Keeping is the only way
  past the window for now: asking the phone to re-upload (Signal's
  `AttachmentBackfillRequest`) is not implemented yet.

## Security model, briefly

- **TLS to Signal terminates in the browser.** The Rust core (official
  libsignal, compiled to WebAssembly) speaks TLS 1.3 with Signal's pinned CA. The
  relay only pipes ciphertext bytes between a WebSocket and
  `chat.signal.org:443` (and Signal's CDN/storage hosts). It never sees
  credentials or messages.
- **Signed code.** `sw.js` pins an Ed25519 public key. It installs a release only
  if `manifest.json` verifies and every file matches its hash. It then serves
  every app response from that verified cache, with the response headers (CSP,
  COOP/COEP, Permissions-Policy) taken from the signed manifest. Updates must be
  signed by the same key and carry a higher version. Images CI builds from `main`
  are signed with a throwaway key and say so in the signed manifest (channel
  `ci-ephemeral`, version 0): the page shows an "UNRELEASED CI BUILD" banner,
  and a browser never switches between such a build, another one, or an owner
  release without clearing the site's data.
- **Compartments.** The keys, store and network live in a dedicated Worker
  (wasm). Untrusted message text is rendered only in a sandboxed `srcdoc` iframe
  with an opaque origin, `connect-src 'none'` and `textContent`-only rendering.
  The shell in between routes a small validated message set and confirms links.
- **Limits.** The first visit is trust-on-first-use. The browser re-fetches
  `sw.js` and a malicious server can replace it: this is detected and the app
  refuses to unlock, but it cannot be prevented. Shift+Reload bypasses the
  service worker. The relay sees metadata (IPs, timing, volume). Sends are
  not sealed-sender. Details: [docs/RELEASE.md](docs/RELEASE.md#5-known-limits).

## Architecture

```
 browser ──────────────────────────────────────────────────────────────┐
 │ sw.js  pinned Ed25519 key; verifies manifest.json/.sig; serves only   │
 │        verified files from Cache, with the signed headers             │
 │                                                                       │
 │ renderer iframe ◄─ MessagePort ─► shell (TS) ◄─ postMessage ─► Worker │
 │ (sandbox, srcdoc,                  Web Lock,                   core.wasm (Rust)
 │  no network)                       integrity watcher           ├ libsignal
 │                                                                ├ rustls (pinned CA)
 │                                                                ├ HTTP/1.1 + WebSocket
 │                                                                ├ Signal chat protocol
 │                                                                └ vault session (no local storage)
 │                       WebSocket (binary frames = raw TLS records)    │
 └───────────────────────────────┬───────────────────────────────────────┘
                                 ▼
   relay (Rust, static binary)   /tunnel?host=…&port=443 ── TCP ──► chat.signal.org:443
   also serves the signed bundle (same origin)                     cdn*.signal.org, storage.signal.org
```

| Path | What |
|---|---|
| `core/` | Rust crate `signal-web-core` (libsignal, TLS, chat protocol, store), wasm-bindgen API |
| `ui/` | TypeScript shell, worker and sandboxed renderer (`ui/README.md`) |
| `web/` | Bootstrap page, verifying service worker (`sw-src.mjs` → generated `sw.js`), verify/lock helpers |
| `relay/` | WebSocket-to-TCP relay and static file server |
| `tools/signer/` | Offline release signer: `keygen`, `manifest`, `sign`, `verify` |
| `tools/precompress/` | Image build step: deterministic `.br`/`.gz` siblings of the verified bundle, checked by decoding |
| `scripts/bundle.sh` | Assembles `dist/` and its manifest |
| `Dockerfile` | Multi-arch image (amd64, arm64, arm/v7): static relay + signed bundle, `FROM scratch` |

## Run it

On a Raspberry Pi or any Linux host with Docker. Images are built for amd64,
arm64 and arm/v7 (Raspberry Pi 2 to 5):

```sh
docker run -d -p 127.0.0.1:8080:8080 --restart unless-stopped \
  -e RELAY_TRUST_PROXY=true -e RELAY_ALLOWED_ORIGINS=https://signal.example.org \
  ghcr.io/5v715/signal-web:v1
```

`RELAY_ALLOWED_ORIGINS` is required: the page origin(s) you serve the app from
(comma-separated; `https://`, or `http://` only for `localhost`, `127.0.0.1`,
`[::1]`). Without it, or with an invalid entry, the relay refuses to start and
says why; browsers from any other origin cannot open a tunnel or a vault
mailbox. Put an HTTPS reverse proxy (e.g. Caddy) in front of it: browsers allow
service workers only on HTTPS origins and `localhost`. Then open the origin,
pair the page with your vault (the vault phone app), and scan the QR code with
Signal on your phone (*Settings → Linked devices*).
[docs/DEPLOY.md](docs/DEPLOY.md) has the image tags (release tags are
owner-signed; `main` builds are not), digest pinning, the reverse proxy
examples, every environment variable and the step-by-step pairing with the
vault app.

**Install on Android:** in Chrome, open the origin, then *⋮ menu → Install app*
(or *Add to Home screen*). The installed app opens full screen, with the phone
layout and Android back navigation; its manifest and icons are signed bundle
files like the rest of the app. It gets no notifications while it is closed or
in the background (no web push).

## Build locally

Requirements: Rust (stable, with the `wasm32-unknown-unknown` target), `wasm-pack`,
`protoc`, clang, node 22.

```sh
cargo test --workspace                       # core, relay, signer
node --test 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'
npm ci --prefix ui && npm run --prefix ui build && npm test --prefix ui
scripts/check-sinks.sh

cargo run -p signer -- keygen keys/release   # once; never commit keys/release.key
scripts/bundle.sh dist 1                     # build dist/ + manifest.json
cargo run -p signer -- sign dist keys/release.key
RELAY_STATIC_DIR=dist RELAY_ALLOWED_ORIGINS=http://localhost:8080 \
  cargo run -p relay                         # http://localhost:8080
```

Open exactly the origin you allowed: `http://127.0.0.1:8080` is a different
origin and the relay refuses its tunnels (list both if you use both).

The wasm core links with an 8 MiB stack (`-zstack-size=8388608`, set for
`wasm32-unknown-unknown` in `.cargo/config.toml`; rust-lld's default is 1 MiB,
too little for the send paths). Cargo ignores that file's `rustflags` when
`RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS` or
`CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS` is set, so `scripts/bundle.sh`
and the CI refuse to build wasm with any of them set; add extra flags to
`.cargo/config.toml` instead.

### Test vault

The browser stores nothing; it pairs with a vault (repository `5V715/vault`:
the phone app, see [docs/DEPLOY.md](docs/DEPLOY.md#use-it-with-the-vault-phone-app)).
For a test vault on your laptop, create a container bound to signal-web at the
origin you open the app from, then serve it with `vault-dev` and paste the
pairing text from the QR code:

```sh
vaultctl --dir ~/vault init --app signal-web --origin http://localhost:8080
vault-dev serve --dir ~/vault --pair "vault-pair:v1:..."
```

The origin must be exactly the page's origin (`https://host[:port]`;
`http://` only for `localhost`, `127.0.0.1`, `[::1]`), otherwise the browser
reports "This vault belongs to a different app or address." Vaults created
before vault v1 (with any signal-web before vault `d668f37` was pinned) cannot
be opened any more: create a new one. Details: [docs/vault/README.md](docs/vault/README.md).

Releases (tag → CI-built dist → offline signature → image) are described in
[docs/RELEASE.md](docs/RELEASE.md), including the browser checks that must pass
before a release.

## License

AGPL-3.0-only (see `LICENSE`). libsignal and Signal-Desktop, on which this
builds, are AGPL as well. Not affiliated with Signal Messenger LLC.
