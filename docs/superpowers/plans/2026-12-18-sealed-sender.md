# Sealed Sender (group sending, step 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** signal-web can send without revealing the sender: a verified sender certificate, an on-demand unauthenticated socket, pre-key fetches without account auth, and sealed 1:1 sends using the contact's access key. Step 3 (group sending) reuses the building blocks with group send tokens.

**Architecture:** The new module `core/src/sealed/` holds `access.rs` (access keys and the `UnauthAccess` enum), `cert.rs` (the sender certificate: fetch, verify, vault record) and `unauth.rs` (the lazily connected unauthenticated `Chat` and the unauthenticated `GET /v2/keys`). `send.rs` gains a sealed path next to the identified one: `send_text` picks sealed when the contact has a profile key. `receive.rs` learns profile keys from incoming data messages.

**Tech Stack:** Rust (core, wasm32), libsignal-protocol `sealed_sender_encrypt` / `SenderCertificate`, zkgroup `ProfileKey::derive_access_key`.

**Spec:** `docs/superpowers/specs/2026-12-17-group-send-design.md` (Design §2 "Sealed sender", C1, Anti-goals, Constraints). Facts: `docs/protocol/signal-facts.md` §2.6.9 (sender certificate, sealed 1:1 send) and §2.6.11 (unauthenticated pre-key fetch).

## Global Constraints

- Maximum security; vault-only persistence; no access keys, tokens, certificates, profile keys or ids in logs, errors or `Debug`; key material zeroized on drop.
- Sealed 1:1 only when the contact's profile key is known. Without one, the identified send is used, as today.
- **On 401 (wrong access key):** resend identified **once**, and mark that contact's access key stale for the session. This rule applies to 1:1 only and never to groups (spec §2).
- No silent identified fallback for any failure other than a 401. Network failures on the unauthenticated socket store the message as `Failed`, as identified sends do today.
- C1: the unauthenticated pre-key fetch takes `UnauthAccess` (access key or group send token). Its callers never fall back to the authenticated fetch for group members. For 1:1, an unauthenticated fetch rejected with 401 falls back to the authenticated fetch, which is today's behaviour, since 1:1 without an access key is already identified.
- Server time (`ServerTime`) for certificate expiry. Without fresh server time, use the identified send (never the browser clock).
- Sync transcripts to our own devices stay authenticated. `unidentified_status` reports what actually happened per recipient.
- Lock order keep → aci → gate → read-sync → persist. The send keeps holding the ACI lock as today. No new network under the gate.
- Records versioned (the sender certificate record is new, V1).
- Strict parsing of every server response: JSON fields typed, base64 lenient on padding.

## Review Focus

1. A contact's profile key is wrong or rotated, so the sealed send gets a 401. Expected: exactly one identified resend; later sends to that contact go identified for the session; no loop.
2. The sender certificate expires mid-session, or the stored one is for another device or account. Expected: refetch before use; a certificate that fails verification is never used.
3. The unauthenticated socket drops during a send. Expected: one reconnect attempt, then `Failed`; no identified resend.
4. A profile key in an incoming message: only accepted as the sender's own key, 32 bytes. A malformed one is ignored and doesn't drop the message.
5. No fresh server time: identified send, no certificate fetch decision on the browser clock.

---

### Task 1: Profile keys and access keys

**Files:**
- Create: `core/src/sealed/mod.rs`, `core/src/sealed/access.rs`
- Modify: `core/src/receive.rs` (learn profile keys), `core/src/lib.rs`

**Interfaces:**
- Produces:
  - `sealed::access::access_key(profile_key: &[u8; 32]) -> Zeroizing<[u8; 16]>`, using zkgroup `ProfileKey::create(*key).derive_access_key()`.
  - `sealed::access::UnauthAccess { AccessKey(Zeroizing<[u8; 16]>), GroupSendToken(Zeroizing<Vec<u8>>) }`. Its `header() -> (String, Zeroizing<String>)` returns `("Unidentified-Access-Key", base64)` or `("Group-Send-Token", base64)`. `Debug` is redacted.
  - Receive: a 1:1 or group `DataMessage.profileKey` of exactly 32 bytes from sender S is stored as S's `ContactNames.profile_key` when it differs. It is written in the same envelope commit, through the existing contact write path. Any other length is ignored, and the message is still handled.
- [ ] **Step 1: Tests:**
  - `access_key_matches_zkgroup_vector` (compare with zkgroup's own `derive_access_key` on a fixed key).
  - `header_names_and_base64`.
  - `debug_redacted`.
  - `profile_key_learned_from_data_message`.
  - `profile_key_wrong_length_ignored_message_kept` (Review Focus 4).
  - `profile_key_only_for_sender` (a message from S never changes another contact).
  - `unchanged_profile_key_no_write`.
- [ ] **Step 2:** FAIL, implement, PASS. Run the full core suite, clippy `-D warnings` and fmt. Commit.

### Task 2: Sender certificate

**Files:**
- Create: `core/src/sealed/cert.rs`
- Modify: `core/src/model.rs` (record `SenderCertRecord` V1, namespace `sendercert`, key `current`; "Record versions" row)

**Interfaces:**
- Consumes: `Requester`, `ServerTime`, `Clock`, `receive::production_trust_roots` (make it `pub(crate)` if needed).
- Produces: `sealed::cert::sender_certificate(store, chat: &impl Requester, time: &ServerTime, clock: &impl Clock, aci: Aci, device: DeviceId) -> Result<SenderCertificate, CoreError>`.
  - It returns the stored certificate while it is valid for more than 24 h (server time) and is ours.
  - Otherwise it fetches `GET /v1/certificate/delivery?includeE164=false` on the authenticated socket and parses `{certificate}` strictly.
  - It verifies with `SenderCertificate::validate` against the trust roots at server time, and checks that sender ACI = ours and sender device = ours.
  - It stores the verified certificate, then returns it.
  - Without fresh server time it returns `CoreError::Protocol("sealed sender: no server time")` and makes no request.
  - Any verification failure rejects the certificate, stores nothing, and returns a fixed-string error.
- [ ] **Step 1: Tests**, using a test trust root and server certificate issued with libsignal's `ServerCertificate::new` / `SenderCertificate::new`:
  - `fetches_when_missing`.
  - `reuses_while_valid_over_24h`.
  - `refetches_within_24h_of_expiry`.
  - `rejects_wrong_signer`.
  - `rejects_other_account_or_device` (Review Focus 2).
  - `rejects_expired`.
  - `no_server_time_no_request` (Review Focus 5).
  - `record_v1_roundtrip_trailing_rejected`.
  - `uses_server_time_not_local`.
- [ ] **Step 2:** FAIL, implement, PASS. Run the full core suite, clippy and fmt. Commit.

### Task 3: Unauthenticated socket and pre-key fetch

**Files:**
- Create: `core/src/sealed/unauth.rs`
- Modify: `core/src/client.rs` (the session owns the lazy unauthenticated chat; it is closed on lock), `core/src/send.rs` (split the bundle-to-session step out of `fetch_prekeys` so both fetches share it)

**Interfaces:**
- Produces:
  - `sealed::unauth::UnauthChat`, which connects on first use. It uses `chat::socket::connect` to the chat host, path `/v1/websocket/`, with no auth header, over the session's `TransportFactory`, and reuses the socket while it is open. On a connection error it reconnects once per request, then returns `CoreError::Network`. It implements `Requester`. It is dropped and closed on lock or logout.
  - `sealed::unauth::fetch_prekeys_unauth(chat: &impl Requester, sid: &ServiceId, which: &str, access: &UnauthAccess) -> Result<Vec<PreKeyBundle>, CoreError>`, which calls `GET /v2/keys/{sid}/{which}` with exactly one access header (§2.6.11). A 401 maps to `CoreError::AuthFailed` and is not retried here. The response is parsed with the same strict parser as the authenticated fetch.
- [ ] **Step 1: Tests:**
  - `unauth_connect_has_no_auth_header`.
  - `reuses_open_socket`.
  - `reconnects_once_then_fails` (Review Focus 3).
  - `closed_on_lock`.
  - `prekeys_unauth_sends_one_header`, once for each variant.
  - `prekeys_unauth_401_is_authfailed`.
  - `bundle_parsing_shared_with_authenticated_fetch`: the same fixture gives the same sessions.
- [ ] **Step 2:** FAIL, implement, PASS. Run the full core suite, clippy and fmt. Commit.

### Task 4: Sealed 1:1 send

**Files:**
- Modify: `core/src/send.rs`, `core/src/client.rs`

**Interfaces:**
- Consumes: Tasks 1–3.
- Produces:
  - The building block for step 3: `Sender::send_sealed_to(&self, unauth: &impl Requester, recipient: &ServiceId, content: &[u8] /* padded Content */, access: &UnauthAccess, cert: &SenderCertificate, now_ms: u64) -> Result<(), CoreError>`. Per device it calls `sealed_sender_encrypt`. It sends `PUT /v1/messages/{sid}` on the unauthenticated socket with the access header and envelope type 6 (UnidentifiedSender). It handles 409/410 like `send_to`: missing devices get keys through `fetch_prekeys_unauth` with the same `access`. A 401 returns `CoreError::AuthFailed`.
  - `send_text` to a 1:1 contact:
    - If the contact has a profile key, the access key isn't marked stale this session, and server time is fresh, it gets the certificate and calls `send_sealed_to` with the access key.
    - On `AuthFailed`, it marks the contact's access key stale for the session (an in-memory set on the session) and sends identified once.
    - In all other cases it uses the identified path, unchanged.
    - The sync transcript's `unidentified_status.unidentified` is true only when the sealed send succeeded.
  - No change to group conversations (they are still rejected until step 3).
- [ ] **Step 1: Tests**, with a fake authenticated chat and a fake unauthenticated chat:
  - `sealed_when_profile_key_known`: the request goes to the unauthenticated chat, with type 6 and the `Unidentified-Access-Key` header; the authenticated chat sees no `/v1/messages` for the recipient.
  - `identified_without_profile_key`.
  - `401_resends_identified_once_and_marks_stale` (Review Focus 1).
  - `stale_contact_goes_identified_next_time`.
  - `unauth_network_failure_stores_failed_no_identified` (Review Focus 3).
  - `sealed_409_fetches_keys_unauth_with_access_key`.
  - `no_server_time_goes_identified` (Review Focus 5).
  - `sync_transcript_reports_unidentified_truthfully`.
  - `recipient_decrypts_sealed_message`: decrypt with libsignal `sealed_sender_decrypt` on a test recipient store and check the sender ACI and device.
- [ ] **Step 2:** FAIL, implement, PASS. Run the full core suite, clippy and fmt; run the ui build and `npm test` if anything in ui changed. Commit.
