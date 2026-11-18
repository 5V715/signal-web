# Vault V2a — pairing protocol, relay mailbox, vault session server, browser RemoteBackend

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The browser keeps no user data: it pairs per session with a vault over an end-to-end encrypted channel through the relay, and all Signal state is read/written in the vault's container. Everything except the Android UI (V2b) is built and tested here, end to end, natively.

**Architecture:** New crate `vault-proto` (no_std-friendly, wasm + native): message types, framing, Noise XX transport (`snow`), SAS. New crate `vault-server` (native, tokio): session server over `container::Container` with an `Approver` trait (biometric on Android later; CLI/test implementations now). Relay gains `/mailbox/<id>`. Core (wasm) gains `RemoteBackend: KvBackend` over the mailbox; IndexedDB + passphrase removed. UI gains pairing/SAS/approval screens.

**Tech Stack:** Rust (snow 0.9 with `default-resolver` features compatible with wasm: chacha20poly1305 + x25519-dalek + sha2), postcard, tokio, tokio-tungstenite (vault-server client side), existing relay (hyper), TypeScript UI.

**Spec:** `docs/superpowers/specs/2026-11-18-vault-design.md` (sections "Pairing and sessions (V2)", "Decisions taken with the owner", "V2 load notes").

## Global Constraints

- Noise pattern `Noise_XX_25519_ChaChaPoly_SHA256`; prologue `signal-web/vault/v1`; browser = initiator with a fresh static key per session (never persisted); vault = responder with a long-term static key.
- QR payload `signal-web-pair:v1:<base64url(postcard{relay_url, mailbox_id[16], browser_eph_pub[32]})>`; the browser's QR ephemeral key is bound into the Noise prologue extension (prologue = `signal-web/vault/v1` ‖ mailbox_id ‖ browser_eph_pub) so a relay can't swap QR contents unnoticed.
- SAS: 6 decimal digits = first 4 bytes (u32 BE) of HKDF-SHA256(handshake hash, info `signal-web/vault/v1/sas`) mod 1_000_000, zero-padded; shown on both sides; vault requires user confirmation + biometric (Approver) before any data request is served.
- Transport frames over relay WebSocket binary messages: one Noise transport message per WS frame, plaintext ≤ 60 KiB; application messages are chunked/reassembled (`msg_id`, `chunk`, `last`) with a max application message of 32 MiB.
- Exactly one active session per vault; a new approved session terminates the previous one (notice sent). Session ends on WS close, browser `Close`, vault lock, timeout (default 12 h), or revocation.
- Requests: `Get, Put, PutIfAbsent, Delete, ScanPrefix, Commit, Clear` mirroring `KvBackend` semantics (namespaced byte keys); `Commit` returns only after `Container::commit` succeeded; the browser's envelope ack waits for it.
- Mailbox: `GET /mailbox/<32 hex>` → WebSocket; pairs exactly the first two connections; unpaired expiry 60 s; binary only; same per-IP/total/idle limits as `/tunnel`; relay never inspects payload.
- Browser persists nothing user-specific: no IndexedDB, no passphrase; only the signed bundle + SW meta (spec).
- AGPL-3.0-only.

## Review Focus

- Relay or vault drops mid-session → browser shows "vault disconnected", no data written locally, pending writes are discarded (envelopes stay un-acked → Signal redelivers). Test: `drop_mid_session_discards_pending_and_redelivers` (Task 5).
- Malicious relay swaps the QR's mailbox or injects its own vault → SAS mismatch or prologue mismatch aborts. Test: `mitm_relay_detected` (Task 2).
- Replay of an old Noise transport frame or reordering → session aborted. Test: `replayed_frame_aborts` (Task 2).
- Browser sends data requests before approval → refused, nothing touched. Test: `requests_before_approval_refused` (Task 4).
- Second browser pairs while a session is active → first session terminated with a notice, its pending writes rejected. Test: `second_session_terminates_first` (Task 4).

---

### Task 1: Protocol doc + `vault-proto` message types

**Files:** `docs/protocol/vault.md`, `vault-proto/Cargo.toml`, `vault-proto/src/{lib,msg,frame}.rs`; workspace member.
**Interfaces:** `PairOffer{relay_url, mailbox_id, browser_eph_pub}` + `to_qr()/from_qr()`; `Request{id:u64, body: RequestBody}`, `RequestBody::{OpenSession{device_name}, Get{key}, Put{key,value}, PutIfAbsent{key,value}, Delete{key}, ScanPrefix{prefix}, Commit, Clear, Close}`; `Response{id, body: ResponseBody::{Ok, Value(Option<Vec<u8>>), Bool(bool), Entries(Vec<(Vec<u8>,Vec<u8>)>), Committed{seq}, Approved, Denied, Error{code,msg}}}`; `Notice::{SessionTerminated{reason}, Locked}`; chunker `Chunker::split(msg) -> Vec<Chunk>`, `Reassembler::push(Chunk) -> Option<Vec<u8>>` with 32 MiB cap.
- [ ] Tests: `qr_roundtrip_and_rejects_bad_prefix`, `messages_roundtrip`, `chunking_roundtrip_and_cap`, `reassembler_rejects_interleaved_or_gapped`.
- [ ] Doc: full wire protocol (states, messages, errors, limits, SAS, threat notes). Commit.

### Task 2: Noise transport + SAS

**Files:** `vault-proto/src/noise.rs`.
**Interfaces:** `Initiator::new(offer:&PairOffer, browser_eph_secret) -> (Self, first_msg)`, `Responder::new(vault_static, offer_scanned:&PairOffer)`, handshake step functions, `Session{send(&[u8])->Vec<u8>, recv(&[u8])->Result<Vec<u8>>, sas()->String, remote_static()->[u8;32]}`; nonces strictly sequential (snow enforces); any error poisons the session.
- [ ] Tests: `handshake_and_roundtrip`, `sas_matches_both_sides`, `mitm_relay_detected` (relay swaps eph key / mailbox → prologue mismatch or SAS differs), `replayed_frame_aborts`, `wasm_compatible` (CI cargo check wasm32 includes vault-proto).
- [ ] Commit.

### Task 3: Relay mailbox

**Files:** `relay/src/mailbox.rs`, wiring in `relay/src/lib.rs`, tests `relay/tests/mailbox.rs`.
- [ ] Tests: `pairs_two_and_pipes_both_ways`, `third_connection_rejected`, `unpaired_expires_after_60s`, `text_frames_rejected`, `limits_shared_with_tunnel`, `no_payload_logging`.
- [ ] Commit.

### Task 4: `vault-server` session server

**Files:** `vault-server/Cargo.toml`, `vault-server/src/{lib,session,approver,transport}.rs`.
**Interfaces:** `trait Approver: Send+Sync { async fn approve(&self, device_name:&str, sas:&str) -> bool; }`; `VaultServer::new(container: Arc<Mutex<Container<Arc<dyn ContainerBackend>>>>, static_key, approver, config{session_timeout})`; `serve_offer(offer: PairOffer) -> Result<SessionHandle>` (dials the relay mailbox via tokio-tungstenite + rustls, runs Noise responder, asks Approver, serves requests until close); `lock()` ends sessions and drops keys; session log `Vec<SessionRecord{device_name, started_at_ms, ended_at_ms, reason}>`.
- [ ] Tests (in-process relay from the relay crate + in-memory container): `requests_before_approval_refused`, `denied_approval_closes`, `crud_commit_roundtrip`, `second_session_terminates_first`, `lock_ends_session`, `timeout_ends_session`, `commit_failure_reported_as_error`.
- [ ] Commit.

### Task 5: Browser `RemoteBackend` + core integration

**Files:** `core/src/remote/{mod,client}.rs` (target-independent, uses `chat::Transport`-like trait for the mailbox WS), `core/src/client.rs` (switch to RemoteBackend), remove `core/src/wasm/idb.rs`, `core/js/idb.js`, passphrase/EncryptedStore usage in the browser path (EncryptedStore stays in core for native tests only if still used; otherwise delete).
**Interfaces:** `RemoteBackend: KvBackend` with a RAM write-back cache: reads hit cache then vault; writes buffered; `flush_commit()` sends batched Put/Delete then `Commit` and resolves after `Committed`; the Receiver's ack path calls `flush_commit()` before acking (batch window: commit per incoming envelope batch, i.e. drain queued envelopes, then one commit, then ack all). New JS API: `Client.pair(relayUrl, onOffer(qrText), onSas(sas), onState(state))` replaces create/unlock; `lock()` = close session + drop cache.
- [ ] Tests (native, in-process relay + vault-server + fake Signal server from client tests): `link_and_receive_through_vault`, `drop_mid_session_discards_pending_and_redelivers`, `ack_only_after_vault_commit`, `cache_dropped_on_lock`, `no_local_persistence` (assert no KvBackend other than RemoteBackend is constructed in the wasm path).
- [ ] CI wasm32 check green. Commit.

### Task 6: UI pairing flow

**Files:** `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`, `ui/src/renderer/*`, tests in `ui/test/`.
- [ ] Screens: "Connect to your vault" (QR of the pair offer + text "Open Signal Vault on your phone and scan"), "Compare code" (SAS shown large, "Confirm on your phone"), "Waiting for approval", "Vault disconnected" (retry → new QR), session-terminated notice; remove create/unlock passphrase screens and the unlink-notice passphrase flow (unlink notice stays).
- [ ] Tests: `pair_flow_screens_in_order`, `sas_rendered_as_text_only`, `disconnect_returns_to_pair_screen_and_clears_state`, `no_passphrase_screen_exists`.
- [ ] Commit.

### Task 7: vaultctl as a test vault

**Files:** `container/src/bin/vaultctl.rs` (or `vault-server/src/bin/vault-dev.rs`).
- [ ] `vault-dev serve --dir D --pair "<qr text>"`: opens the container (passphrase), runs VaultServer with a terminal Approver (prints device name + SAS, asks y/N) — lets the owner use the web app end to end with a laptop-hosted vault before the Android app exists. Test with piped stdin. Docs in docs/vault/README.md. Commit.
