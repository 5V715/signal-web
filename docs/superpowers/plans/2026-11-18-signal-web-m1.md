# signal-web M1 (link & sync) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A signed, pinned browser app that links to a Signal account as a linked device, receives and sends text messages, and stores everything encrypted in IndexedDB, reaching Signal through a ciphertext-only relay.

**Architecture:** Rust core (libsignal + rustls + sans-IO HTTP/WebSocket + Signal chat protocol + encrypted store) compiled to WASM; TypeScript + plain DOM UI split into a key-holding core Worker, a thin shell, and a sandboxed no-network renderer iframe; Rust relay that pipes TLS bytes over WebSocket to Signal and serves the signed bundle; a service worker that only serves files from a manifest signed with a pinned Ed25519 key.

**Tech Stack:** Rust (stable ≥ 1.93), libsignal v0.108.1 (git), rustls 0.23 + ring, wasm-bindgen, prost 0.14, argon2, aes-gcm, hmac; TypeScript (tsc only, no bundler, no runtime npm deps); relay in Rust (tokio, hyper 1, tokio-tungstenite); multi-arch OCI image via docker buildx; Node 22 for service-worker tests; GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-11-18-signal-web-design.md`

## Global Constraints

- License AGPL-3.0-only for all code.
- No plaintext, key, password or passphrase may be sent to the relay or logged anywhere; relay sees only TLS records.
- TLS 1.3 only; `chat.signal.org` trusts only libsignal's `signal.cer`.
- Argon2id parameters: m = 65536 KiB, t = 3, p = 1, 32-byte output; DEK 32 random bytes; AES-256-GCM with 12-byte random nonces.
- Relay host allowlist: `chat.signal.org`, `cdn.signal.org`, `cdn2.signal.org`, `cdn3.signal.org`, `storage.signal.org`; port 443 only.
- Signing key never in CI. Manifest version strictly increasing.
- Keepalive `GET /v1/keepalive` every 30 s on chat sockets.
- Envelope acked (200) only after it is persisted.
- Device capabilities sent at link time: `attachmentBackfill:false, spqr:true, usernameChangeSyncMessage:true, optionalPhoneNumber:<!hasE164>, storage:false`.

## Review Focus

- Relay or network drop mid-session → reconnect with exponential backoff (1 s → 60 s cap); un-acked envelopes are redelivered, never lost. Test: `chat::tests::reconnect_redelivers_unacked` (Task 10).
- Wrong passphrase → `CoreError::BadPassphrase`, store untouched. Test: `store::tests::wrong_passphrase_is_rejected_and_store_unchanged` (Task 3).
- Phone removes this device (401/403 on the auth socket) → event `{"type":"unlinked"}`, local store wiped. Test: `receive::tests::auth_failure_emits_unlinked_and_wipes` (Task 10).
- Same app open in two tabs → only one tab holds the connection (Web Locks `signal-web-connection`); the other shows "open in another tab". Test: `web/test/lock.test.mjs` (Task 13).
- Duplicate envelope delivery → stored once, keyed by (sender service id, sender device, timestamp). Test: `receive::tests::duplicate_envelope_stored_once` (Task 10).

---

## File Structure

```
Cargo.toml                       workspace: core, tools/signer, relay
core/Cargo.toml
core/build.rs                    prost-build for vendored protos
core/proto/                      SignalService.proto, DeviceName.proto (from Signal-Desktop), chat_websocket.proto (from libsignal)
core/res/signal.cer              from libsignal rust/net/res
core/src/lib.rs                  module wiring, CoreError
core/src/store/{mod,crypto,kv}.rs   encrypted KV over KvBackend
core/src/net/{http,ws,tls}.rs    sans-IO HTTP/1.1, RFC 6455 framing, rustls wrapper
core/src/chat.rs                 WebSocketMessage multiplexer + keepalive + reconnect policy
core/src/provision.rs            provisioning state machine
core/src/account.rs              key generation, link + prekey upload bodies, device name
core/src/stores.rs               libsignal store traits over encrypted store
core/src/receive.rs              envelope → Content → persisted messages
core/src/send.rs                 text sending + sync transcript
core/src/model.rs                Conversation, Message, Event (serde JSON)
core/src/wasm/{mod,transport,idb}.rs + core/js/idb.js   wasm-only drivers & bindings
tools/signer/src/main.rs         keygen | manifest | sign | verify
relay/                           Rust relay binary (tunnel + static files)
ui/src/{shell,worker,protocol}.ts   shell + core worker + typed message set
ui/src/renderer/{main,render,text}.ts sandboxed renderer (inlined into srcdoc at build)
ui/test/*.test.mjs               renderer/text-safety tests (node --test + linkedom)
web/sw.js web/index.html web/verify.mjs web/test/*.test.mjs
.github/workflows/ci.yml         build+test all, push logs to ci-logs
Dockerfile                       relay + signed bundle
```

---

### Task 1: Scaffold + CI with readable logs

**Files:** Create `Cargo.toml`, `core/Cargo.toml`, `core/src/lib.rs`, ``.github/workflows/ci.yml`, `LICENSE`, `README.md`, `.gitignore`.

**Interfaces:** Produces the `ci-logs` branch layout: `ci-logs/<sha>/{summary.txt,<job>.log}`.

- [ ] Workflow jobs: `rust` (fmt, clippy, `cargo test --workspace`), `wasm` (`rustup target add wasm32-unknown-unknown`, `wasm-pack build core --target web`), `web` (`node --test web/test`). Each job tees output to a log; a final `logs` job (always runs) commits logs to `ci-logs` with `GITHUB_TOKEN` (`contents: write`).
- [ ] Verify: push; `git fetch origin ci-logs` shows `summary.txt` with all jobs `success`.
- [ ] Commit.

### Task 2: Signer tool

**Files:** `tools/signer/src/main.rs`, `tools/signer/src/lib.rs`, tests in `lib.rs`.

**Interfaces:** Produces `manifest.json` = `{"files":{"<path>":"<sha256 hex>"},"headers":{"<header-name>":"<value>"},"version":u64}` (canonical JSON: keys sorted, no whitespace; `headers` read from `<dist>/.headers.json`, applied by the service worker to every response) and `manifest.sig` = raw 64-byte Ed25519 signature over the exact manifest bytes; public key file = 32 raw bytes, base64 in `sw.js`.

- [ ] Tests: `manifest_is_canonical_and_sorted`, `sign_then_verify_roundtrip`, `verify_rejects_tampered_manifest`, `manifest_excludes_manifest_and_sig_files`.
- [ ] Implement `build_manifest(dir:&Path, version:u64)->Vec<u8>`, `sign(manifest:&[u8], sk:&SigningKey)->[u8;64]`, `verify(manifest:&[u8], sig:&[u8;64], pk:&VerifyingKey)->bool`; CLI `signer keygen <out>`, `signer manifest <dist> --version N`, `signer sign <dist> <key>`, `signer verify <dist> <pub>`.
- [ ] `cargo test -p signer` passes. Commit.

### Task 3: Encrypted store

**Files:** `core/src/store/{mod,crypto,kv}.rs`.

**Interfaces:** Produces
`trait KvBackend { async fn get(&self, k:&[u8])->Result<Option<Vec<u8>>>; async fn put(&self, k:&[u8], v:&[u8])->Result<()>; async fn delete(&self,k:&[u8])->Result<()>; async fn scan_prefix(&self,p:&[u8])->Result<Vec<(Vec<u8>,Vec<u8>)>>; async fn clear(&self)->Result<()>; }` (`?Send` on wasm), `MemoryBackend`, and
`EncryptedStore::{create(backend, passphrase)->Result<Self>, unlock(backend, passphrase)->Result<Self>, is_initialized(backend)->Result<bool>, get<T:DeserializeOwned>(ns:&str,key:&str), put<T:Serialize>(ns,key,&T), delete(ns,key), list<T>(ns)->Vec<T>, wipe()}`.
Physical key = `ns_tag(16 bytes HMAC(ns)) || HMAC(ns||0x00||key)`; value = nonce‖AES-GCM(ct) with AAD = physical key; values serialized with `postcard`. Header record `b"hdr"` holds salt, Argon2 params, wrapped DEK.

- [ ] Tests: `put_get_roundtrip`, `keys_are_opaque_in_backend` (no plaintext key/value bytes appear in backend), `wrong_passphrase_is_rejected_and_store_unchanged`, `value_swapped_between_keys_fails_auth`, `list_returns_only_namespace`.
- [ ] Implement; Argon2 params from Global Constraints (tests may use a `#[cfg(test)]` cheap profile).
- [ ] `cargo test -p signal-web-core store::` passes. Commit.

### Task 4: Sans-IO HTTP/1.1 + WebSocket framing

**Files:** `core/src/net/{http,ws}.rs`.

**Interfaces:** Produces `http::Request{method,path,headers,body}::encode()->Vec<u8>`, `http::ResponseParser::push(&[u8])->Option<Response>` (Content-Length and chunked), `ws::client_handshake(host,path,headers)->(Vec<u8>, key)`, `ws::verify_accept(resp, key)->Result<()>`, `ws::Codec::{encode(Frame)->Vec<u8> (masked), push(&[u8]), next()->Option<Frame>}` with `Frame::{Binary(Vec<u8>),Text,Ping,Pong,Close(u16)}`, continuation reassembly.

- [ ] Tests: `parses_chunked_response`, `parses_response_split_across_pushes`, `accept_key_matches_rfc6455_example` (key `dGhlIHNhbXBsZSBub25jZQ==` → `s3pPLMBiTxaQ9kYGzzhZRbK+xOo=`), `client_frames_are_masked`, `reassembles_fragmented_binary`, `rejects_frame_over_16mib`.
- [ ] Implement. Tests pass. Commit.

### Task 5: TLS stream with pinned roots

**Files:** `core/src/net/tls.rs`, `core/res/signal.cer`.

**Interfaces:** Produces `TlsStream::new(host:&str, roots:Roots)->Result<Self>`, `Roots::{Signal, Public}` (M2a later removed `Public`; the CDN hosts use `Signal`), `feed_network(&mut self,&[u8])->Result<()>`, `take_network()->Vec<u8>`, `write_app(&[u8])`, `read_app()->Vec<u8>`, `is_handshaking()->bool`. `Roots::Public` uses `webpki-roots`.

- [ ] Tests (rustls test server with `rcgen` CA, in-memory pipe): `handshake_and_echo_with_trusted_ca`, `rejects_untrusted_ca`, `rejects_tls12_only_server`, `signal_root_parses`.
- [ ] Implement with `rustls::ClientConnection` (ring provider, TLS 1.3 only). Tests pass. Commit.

### Task 6: Chat protocol multiplexer

**Files:** `core/src/chat.rs`, `core/proto/chat_websocket.proto`, `core/build.rs`.

**Interfaces:** Produces `ChatConnection` (sans-IO over decoded ws frames):
`send_request(verb,path,headers,body)->(u64 id, Frame)`, `on_frame(Frame)->Vec<ChatEvent>` with `ChatEvent::{Response{id,status,headers,body}, Request{id,verb,path,body}}`, `respond(id,status)->Frame`, `keepalive_due(now_ms)->Option<Frame>`; `Backoff::next_delay()` 1 s doubling to 60 s, `reset()`.
Async wrapper `Chat<T: Transport>` used by later tasks: `async fn request(&self, verb, path, headers, body)->Result<Response>` and an incoming-request stream. `trait Transport { async fn send(&self,&[u8]); async fn recv(&self)->Option<Vec<u8>>; }` — the TLS+WS stack sits between.

- [ ] Tests: `request_ids_are_unique_and_matched`, `incoming_request_surfaced_and_ack_encoded`, `keepalive_every_30s`, `backoff_caps_at_60s`.
- [ ] Implement. Tests pass. Commit.

### Task 7: Provisioning state machine

**Files:** `core/src/provision.rs`.

**Interfaces:** Consumes `ChatEvent`. Produces `Provisioner::new(rng)`, `on_request(ChatEvent::Request)->ProvisionStep` with `ProvisionStep::{Url(String), Envelope(ProvisionData)}`; URL `sgnl://linkdevice?uuid=<addr>&pub_key=<url-encoded std base64 of 33-byte key>&capabilities=nopni,nopni2`. `ProvisionData{number:Option<String>, aci, pni:Option, aci_identity:IdentityKeyPair, pni_identity:Option, provisioning_code, profile_key:[u8;32], master_key:Option<[u8;32]>, account_entropy_pool:Option<String>, read_receipts:bool}`.

- [ ] Tests: `address_request_yields_link_url` (PUT `/v1/address`, body `ProvisioningAddress{address}`), `envelope_decrypts_with_matching_key` (encrypt via `libsignal_provisioning::encrypt_provision_message`), `envelope_before_address_is_error`.
- [ ] Implement with `libsignal_provisioning::RecvProvisionCiphertextState`. Tests pass. Commit.

### Task 8: Account creation (link request)

**Files:** `core/src/account.rs`, `core/proto/DeviceName.proto`.

**Interfaces:** Consumes `ProvisionData`. Produces `Account{aci, pni, device_id:u32, password:String, number, registration_id, pni_registration_id, profile_key, master_key...}`, `LinkKeys` (signed pre-key + Kyber last-resort for ACI and PNI), `link_request_body(&ProvisionData,&LinkKeys,device_name)->serde_json::Value` (shape as Signal-Desktop `linkDevice`, capabilities per Global Constraints), `encrypt_device_name(name, &IdentityKey)->Vec<u8>` (Desktop `encryptDeviceName` algorithm), `prekey_upload_body(kind, count=100)->Value` for `PUT /v2/keys?identity=aci|pni`, `basic_auth(&Account)->String` (`<aci>.<deviceId>:<password>`), link basic auth uses username = ACI.

- [ ] Tests: `link_body_has_expected_fields`, `signed_prekey_signature_verifies`, `device_name_roundtrip_decrypts`, `password_is_random_22_char_base64`.
- [ ] Implement. Tests pass. Commit.

### Task 9: libsignal stores

**Files:** `core/src/stores.rs`.

**Interfaces:** Consumes `EncryptedStore`. Produces `ProtocolStores` implementing `IdentityKeyStore, PreKeyStore, SignedPreKeyStore, KyberPreKeyStore, SessionStore, SenderKeyStore` for one identity (ACI or PNI); namespaces `aci.identity`, `aci.session`, … .

- [ ] Tests: `session_roundtrip_between_two_stores` (Alice/Bob prekey bundle → encrypt → decrypt through our stores), `kyber_prekey_marked_used`, `identity_change_is_detected`.
- [ ] Implement. Tests pass. Commit.

### Task 10: Receive pipeline

**Files:** `core/src/receive.rs`, `core/src/model.rs`, `core/proto/SignalService.proto`.

**Interfaces:** Consumes Tasks 3, 6, 9. Produces `model::{Conversation{id,kind:Direct|Group,title,last_ts,unread}, Message{id,conv_id,sender,ts,body,outgoing,status}, Event}` (serde JSON, `#[serde(tag="type", rename_all="camelCase")]`), `Receiver::handle(envelope_bytes)->Result<Vec<Event>>`: decrypt (ciphertext, prekey, sealed sender, plaintext content), handle `DataMessage` (text, group v2 id), `SyncMessage.sent` (outgoing from phone), `SyncMessage.contacts` (recorded for M2 download), `ReceiptMessage`, `TypingMessage` (ignored), then persist and return events. Auth failure path emits `Event::Unlinked` and wipes.

- [ ] Tests: `text_message_creates_conversation_and_message`, `sync_sent_is_stored_outgoing`, `sealed_sender_decrypts`, `duplicate_envelope_stored_once`, `auth_failure_emits_unlinked_and_wipes`, `reconnect_redelivers_unacked`.
- [ ] Implement. Tests pass. Commit.

### Task 11: Sending text

**Files:** `core/src/send.rs`.

**Interfaces:** Produces `Sender::send_text(conv_id, text)->Result<Message>`: for each destination service id (recipient, then own ACI for sync transcript) fetch `GET /v2/keys/{sid}/*` when no session, encrypt per device, `PUT /v1/messages/{sid}` JSON `{messages:[{type,destinationDeviceId,destinationRegistrationId,content}],timestamp,online:false,urgent:true}`; on 409 add/remove devices and retry once; on 410 drop stale sessions and retry once.

- [ ] Tests (fake `Chat`): `sends_to_recipient_and_sync_to_self`, `handles_409_missing_devices`, `handles_410_stale_devices`.
- [ ] Implement. Tests pass. Commit.

### Task 12: WASM bindings and browser drivers

**Files:** `core/src/wasm/{mod,transport,idb}.rs`, `core/js/idb.js`, `core/src/client.rs` (target-independent orchestration: open/unlock/link/connect/send).

**Interfaces:** Loaded only inside `ui/src/worker.ts` (a dedicated Worker). JS API (all async → Promise): `Client.create(relayUrl, passphrase)`, `Client.unlock(relayUrl, passphrase)`, `Client.isInitialized()`, `client.isLinked()`, `client.startLinking(deviceName, onUrl:(string)=>void)`, `client.connect(onEvent:(json:string)=>void)`, `client.conversations()->json`, `client.messages(convId, beforeTs, limit)->json`, `client.sendText(convId, text)->json`, `client.lock()`. Transport: `WebSocket(relayUrl + "/tunnel?host=…&port=443")`, `binaryType="arraybuffer"`.

- [ ] Native tests for `client.rs` with `MemoryBackend` + fake transport: `link_flow_end_to_end_with_fake_server`.
- [ ] CI `wasm` job builds `core/pkg`. Commit.

### Task 13: Service worker + bootstrap

**Files:** `web/index.html`, `web/sw.js`, `web/verify.mjs` (pure functions, shared with tests), `web/vendor/noble-ed25519.js`, `web/test/{verify,lock}.test.mjs`.

**Interfaces:** Consumes Task 2 formats. `verify.mjs` exports `verifyManifest(bytes, sig, pubKey)->Promise<boolean>`, `parseManifest(bytes)->{version, files}`, `checkFile(path, bytes, manifest)->Promise<boolean>`, `isUpgrade(current, next)->boolean`. `sw.js`: install verifies + caches release `release-<version>`; fetch serves only from it, building each `Response` with exactly the signed `headers` (404 otherwise, except `/tunnel`); update staged on next start. App-side integrity watcher: on `updatefound`, hash the new script, compare with `manifest.files["sw.js"]`, on mismatch post `{"type":"integrity-alert"}` and refuse unlock.

- [ ] Tests (`node --test`): `responses_carry_signed_headers_only`, `verify_accepts_signed_manifest`, `verify_rejects_wrong_key`, `checkFile_rejects_modified_bytes`, `downgrade_rejected`, `second_tab_does_not_get_lock`.
- [ ] Implement. Tests pass. Commit.

### Task 14: Relay

**Files:** `relay/Cargo.toml`, `relay/src/{main,tunnel,config,static_files}.rs`, tests in `relay/tests/tunnel.rs`.

**Interfaces:** `GET /tunnel?host&port` → WebSocket; static files from `RELAY_STATIC_DIR`; config env `RELAY_PORT` (8080), `RELAY_MAX_TUNNELS_PER_IP` (8), `RELAY_IDLE_TIMEOUT_S` (120), `RELAY_ALLOWED_ORIGINS` (optional, comma list). Security headers on static: `Content-Security-Policy: default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self' wss: ; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, `Cache-Control: no-cache` for `sw.js`.

- [ ] Tests (tokio, local TCP echo server, allowlist overridden via `Config`): `pipes_bytes_both_ways`, `rejects_host_not_in_allowlist`, `rejects_port_other_than_443`, `enforces_per_ip_limit`, `closes_idle_tunnel`.
- [ ] Implement. `cargo test -p relay` passes. Commit.

### Task 15: TypeScript UI (shell, worker, sandboxed renderer)

**Files:** `ui/package.json` (devDependencies only: `typescript`, `linkedom`), `ui/tsconfig.json`, `ui/src/protocol.ts`, `ui/src/worker.ts`, `ui/src/shell.ts`, `ui/src/renderer/{main,render,text}.ts`, `ui/test/{text,render,protocol}.test.mjs`, `scripts/check-sinks.sh`.

**Interfaces:** Consumes Task 12 JS API (inside the worker only). `protocol.ts` defines discriminated unions, validated by `parseRendererAction(x:unknown):RendererAction|null` and `parseWorkerEvent(x:unknown):WorkerEvent|null`:
`RendererAction = {t:"openConversation",id} | {t:"sendText",convId,text} | {t:"loadMore",convId,before} | {t:"openLink",url} | {t:"submitPassphrase",value} | {t:"startLinking"}`;
`ViewUpdate = {t:"screen",screen:"unlock"|"create"|"link"|"chats"|"otherTab"|"integrityAlert"} | {t:"qr",modules:boolean[][]} | {t:"conversations",items} | {t:"messages",convId,items,append}`.
QR is encoded in the worker (Rust `qrcode` crate) and sent as a module matrix; renderer draws `<div>` cells — no image decoding.
`text.ts`: `safeText(s:string):Node` (bidi controls U+202A–202E, U+2066–2069, U+200E/F rendered as visible `⟨U+XXXX⟩` spans; combining-mark runs > 4 truncated; max 64 KiB), `linkify(s):Node[]` (link = `<button>` with text, never `<a href>`).

- [ ] Tests: `bidi_override_is_made_visible`, `zalgo_is_clamped`, `script_payloads_render_as_text` (corpus of 30 XSS payloads → zero elements other than text/span/button), `links_are_buttons_not_anchors`, `invalid_actions_are_dropped`, `renderer_csp_has_connect_none`.
- [ ] `scripts/check-sinks.sh` fails CI on `innerHTML|outerHTML|insertAdjacentHTML|document.write|eval(|new Function|setAttribute("on` in `ui/src`.
- [ ] Shell builds renderer iframe from `srcdoc` (renderer JS + CSS inlined, CSP hashes computed at build), confirms `openLink` with a native `confirm`-free shell dialog showing punycode URL.
- [ ] Web Locks `signal-web-connection` in shell; second tab → `otherTab` screen.
- [ ] `npm test` passes in CI. Commit.

### Task 16: Release bundle + Docker + docs

**Files:** `scripts/bundle.sh`, `Dockerfile` (multi-stage; final `FROM scratch`, static musl binary, uid 65532), `README.md`, `docs/RELEASE.md`, `.github/workflows/release.yml`.

- [ ] `bundle.sh` assembles `dist/` (index.html, sw.js with pubkey injected from `keys/release.pub`, ui build output, core wasm/js) and runs `signer manifest`.
- [ ] Release workflow on tag `v*`: builds `dist` + `manifest.json`, pushes to branch `release-dist/<tag>`. Owner runs `signer sign` locally, commits `manifest.sig`; the `image` workflow builds `linux/arm64,linux/arm/v7,linux/amd64` with buildx and pushes `ghcr.io/5v715/signal-web:<tag>`, refusing a `dist` that fails `signer verify`.
- [ ] README: deploy on a Raspberry Pi (`docker run -p 8080:8080 ghcr.io/5v715/signal-web`), first link, security model and its limits. Commit.

---

M2 (media, group titles) and M3 (history import) get their own plans after M1 is running against a real account.
