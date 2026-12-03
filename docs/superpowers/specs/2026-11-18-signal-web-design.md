# signal-web — design

Status: approved in chat 2026-11-18 (relay made mandatory after the CORS discussion).

## Intent

A browser-based Signal client in the spirit of web.whatsapp.com: it links to an
existing Signal account as a *linked device* (like Signal Desktop), and
everything secret — identity keys, sessions, messages, media — is decrypted and
stored only on the client, encrypted at rest. The code that runs in the browser
is signed by the owner, and the browser refuses builds that are not signed by
the pinned key.

## Goals (in delivery order)

1. **M1 – Link & sync**: QR linking from the phone, registration as a linked
   device, receiving and decrypting messages (1:1, groups, sync transcripts of
   messages sent from the phone), contact sync, sending text, all persisted in
   encrypted IndexedDB, behind a signed and pinned bundle.
2. **M2 – Media**: download/decrypt/display attachments (images first), then
   send attachments. Group titles via Groups v2 state.
3. **M3 – History**: optional link-and-sync history import from the phone.

## Non-goals

- Calls (RingRTC), stories, payments, registering a *primary* account.
- Running against a self-hosted Signal-Server.

## Anti-goals (failure even if it "works")

- Any secret or plaintext leaving the browser, including to our own relay.
- The relay or the static host being able to read traffic or silently swap code
  without at least being detected.
- Our own hand-rolled cryptography where libsignal already provides it.

## Constraints

- Browsers give WASM no sockets: only `fetch` (CORS) and `WebSocket` (no custom
  headers). Signal's REST/CDN endpoints do not allow cross-origin browser use,
  and the authenticated chat socket needs an `Authorization` header. Signal also
  pins its own CA for `chat.signal.org`.
- Signal's server API is unversioned for third parties and changes without
  notice; mirror what Signal Desktop does (reference: Signal-Desktop
  `ts/textsecure/*`, libsignal `rust/net`).
- AGPL-3.0: libsignal and Signal-Desktop are AGPL, so this project is AGPL-3.0.
- Build sandbox cannot reach Maven Central or Signal; CI (GitHub Actions) is
  the source of truth for builds. CI pushes logs to the `ci-logs` branch.

## Approaches considered

| Area | Options | Picked |
|---|---|---|
| Reaching Signal | (a) direct browser fetch/WebSocket — blocked by CORS / headers / private CA; (b) HTTP-aware proxy — sees credentials and plaintext HTTP; (c) **byte tunnel + TLS inside WASM** — relay only pipes TLS ciphertext | **(c)** |
| Code integrity | (a) **signed manifest + service worker** (TOFU on first visit); (b) browser extension; (c) both | **(a)**, extension may follow |
| Crypto core | (a) **official libsignal Rust → WASM**; (b) Kotlin port | **(a)** |
| Verification | (a) **GitHub Actions, logs pushed to a branch**; (b) local builds | **(a)** |
| UI | (a) Kotlin/Wasm + Compose; (b) Kotlin/JS + DOM; (c) htmx; (d) **TypeScript + DOM in a sandboxed renderer** | **(d)** — smallest auditable surface |

## Architecture

```
 browser ─────────────────────────────────────────────────────────────┐
 │ sw.js  (pinned Ed25519 key; serves only verified files from Cache)  │
 │ renderer iframe (sandboxed, no network) ◄─postMessage─► shell (TS)  │
 │ shell ◄─postMessage─► Worker: core.wasm (Rust)                      │
 │                                           ├ libsignal-protocol      │
 │                                           ├ libsignal-provisioning  │
 │                                           ├ rustls (pinned CAs)     │
 │                                           ├ HTTP/1.1 + WebSocket    │
 │                                           ├ Signal chat protocol    │
 │                                           └ encrypted store ─► IndexedDB
 │            WebSocket (binary frames = raw TLS records)              │
 └──────────────────────────────┬──────────────────────────────────────┘
                                ▼
              relay (Rust)       /tunnel?host=…  ── TCP ──►  chat.signal.org:443
              also serves the static signed bundle          cdn*.signal.org:443
```

### `core/` — Rust crate `signal-web-core`

- Built as `rlib` (native tests) and `cdylib` via `wasm-bindgen` for the browser.
- Depends on libsignal (git, pinned tag) crates `libsignal-protocol`,
  `libsignal-provisioning`, `libsignal-core`; `zkgroup` from M2.
- **Transport**: `tls::TlsStream` wraps `rustls::ClientConnection` in a sans-IO
  shape; on wasm a driver binds it to a browser `WebSocket` to the relay. Root
  of trust: Signal's CA (`signal.cer` from libsignal) for `chat.signal.org`,
  and the same pinned Signal root for the CDN hosts (resolved 2026-12-03, signal-facts D1). TLS 1.3 only.
- **HTTP/WebSocket**: minimal HTTP/1.1 client (CDN downloads, upgrade
  handshake) and RFC 6455 framing — sans-IO, unit tested natively.
- **Chat protocol**: `WebSocketMessage` request/response multiplexing
  (`chat_websocket.proto`), keepalive `GET /v1/keepalive` every 30 s, REST
  calls carried over the authenticated socket.
- **Linking**: provisioning socket `/v1/websocket/provisioning/` → address →
  URL `sgnl://linkdevice?uuid=…&pub_key=…&capabilities=…` (QR) → envelope →
  decrypt with `libsignal-provisioning` → generate registration ids, signed
  pre-keys, Kyber last-resort keys → `PUT /v1/devices/link` → upload one-time
  EC and Kyber pre-keys → store account.
- **Receiving**: authenticated socket `/v1/websocket/` (Basic auth
  `aci.deviceId:password`), envelopes via `PUT /api/v1/message`, decrypt with
  `message_decrypt` / `sealed_sender_decrypt`, parse `Content`, ack 200; persist.
- **Sending text**: fetch pre-keys for recipients/own devices, encrypt per
  device, `PUT /v1/messages/{serviceId}`, handle 409/410 device mismatches, send
  a sync transcript to our own other devices.
- **Storage**: all values AES-256-GCM with a random data key (DEK); record keys
  are HMAC-SHA256(DEK-derived key, logical key) so IndexedDB reveals no ids.
  The DEK is wrapped by a key derived from the user's passphrase with
  Argon2id (m=64 MiB, t=3, p=1). Locked = DEK not in memory.
- **API to JS** (`wasm-bindgen`, promises, JSON strings in/out): `open`,
  `unlock`, `startLinking(name, onUrl)`, `connect(onEvent)`, `conversations()`,
  `messages(convId, before, limit)`, `sendText(convId, text)`, `lock()`.

### `ui/` — TypeScript + plain DOM, three compartments

Decided 2026-11-18 after comparing Compose for web (Beta, ~4 MB extra, C++
Skia rendering attacker text, runtime font downloads), Kotlin/JS and htmx
(needs a server that sees plaintext). Goal: smallest auditable attack surface.

- **Core worker** (`worker.ts` + `core.wasm`): the only compartment with keys,
  the encrypted store and network (relay WebSocket). Never renders anything.
- **Shell** (`shell.ts`, top page): boots worker and renderer, routes a small
  typed message set between them, shows no message content.
- **Renderer** (`renderer.ts`): iframe `sandbox="allow-scripts"` (no
  `allow-same-origin`) created from `srcdoc` by the shell, so its code comes
  from the verified shell and it has an opaque origin: no storage, no cookies.
  CSP inside: `default-src 'none'; script-src 'sha256-…'; style-src
  'sha256-…'; img-src blob:; connect-src 'none'; form-action 'none'`.
  A compromised renderer cannot read keys or exfiltrate data. It can only send
  validated UI actions (`openConversation`, `sendText`, `loadMore`,
  `openLink` → confirmed by the shell).
- **Content rules**: text only via `textContent`/`createTextNode`; HTML sinks
  banned by a CI check and blocked by Trusted Types
  (`require-trusted-types-for 'script'; trusted-types 'none'`); bidi control
  characters made visible and each message isolated with `dir="auto"`;
  combining-mark runs clamped; links inert until clicked, then shown in full
  (punycode) for confirmation and opened `noopener noreferrer`; no link
  previews; message length capped.
- **No runtime npm dependencies.** Build with `tsc` only (ES modules, no
  bundler); dev dependencies pinned with lockfile hashes.
- **Headers are signed too**: the service worker builds every response itself
  with the headers listed in the signed manifest (CSP, COOP
  `same-origin`, COEP `require-corp`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy` denying everything), so the server cannot weaken them.

### `relay/` — Rust (tokio + hyper)

Decided 2026-11-18: the deliverable is an OCI image that runs on a Raspberry
Pi, so the relay is a small static Rust binary instead of a JVM service
(low RAM, ~10 MB image, testable in the build sandbox).

- `GET /tunnel?host=H&port=443` upgrades to WebSocket and pipes binary frames
  to a TCP connection. Host allowlist: `chat.signal.org`, `cdn.signal.org`,
  `cdn2.signal.org`, `cdn3.signal.org`, `storage.signal.org`; port 443 only.
- Limits: max concurrent tunnels per IP, idle timeout, max frame size; no
  logging of payloads.
- Serves the signed static bundle from a directory (same origin, so no CORS).
- Ships as a multi-arch OCI image (`linux/arm64`, `linux/arm/v7`,
  `linux/amd64`) on `ghcr.io/5v715/signal-web`, `FROM scratch` with the
  static binary and the signed bundle; runs as non-root.

### Code signing and pinning

- `tools/signer` (Rust CLI): `keygen`, `manifest <dist>` (sha256 of every file
  + monotonically increasing version), `sign <manifest> <key>`, `verify`.
  The private key stays offline with the owner; CI never holds it.
- `sw.js` embeds the Ed25519 public key. On first install it fetches
  `manifest.json` + `manifest.sig`, verifies (WebCrypto Ed25519, vendored
  `@noble/ed25519` fallback), fetches every file, checks its hash, and stores
  the release in a versioned Cache. All app requests are served only from that
  cache. Updates: new manifest must verify and have a higher version; it is
  staged and activated on the next start.
- Release flow: CI builds the bundle and `manifest.json` on a tag; the owner
  signs it locally and commits `manifest.sig`; the relay image picks up the
  signed bundle.

**Known limits (stated to the owner):** first visit is trust-on-first-use;
browsers re-fetch `sw.js` itself at least every 24 h and a malicious server can
replace it — the running app detects a waiting service worker whose script hash
is not in the signed manifest, refuses to unlock, and warns, but cannot
prevent it; Shift+Reload bypasses the service worker. A browser extension is
the only way to close these gaps fully.

## Decisions left to the builder

- Exact libsignal tag (latest at build time; currently v0.108.1).
- UI look; keep it simple and Signal-like.
