# Group Sending (step 3) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Text messages to a group are sent hidden: once with our sender key as a sealed multi-recipient message authorised by a group send token. Our sender key reaches each member device as a sealed 1:1 message. The UI gets a composer, the C3 "can't send" lines and "Not delivered to N" with Retry.

**Architecture:**
- `core/src/groups/tokens.rs` turns stored endorsements into group send tokens.
- `core/src/groups/senderkey.rs` keeps the per-group distribution id, rotation and the record of which member devices hold our key.
- `core/src/send/group.rs` does the send: C3 checks, BeforeSend refresh, key fetches and distribution messages (sealed 1:1 with member tokens), `group_encrypt` + `sealed_sender_multi_recipient_encrypt` + `PUT /v1/messages/multi_recipient`, the per-member sealed fallback, the sync transcript, and per-member delivery results stored with the message.
- wasm, worker and renderer expose it.

**Tech Stack:** Rust (core, wasm32), libsignal-protocol (`create_sender_key_distribution_message`, `group_encrypt`, `sealed_sender_multi_recipient_encrypt`), zkgroup (`GroupSendEndorsement`, `GroupSendFullToken`), TypeScript worker/shell/renderer.

**Spec:** `docs/superpowers/specs/2026-12-17-group-send-design.md` (Design §3 "Group sending", §4 "UI", C1, C3, Anti-goals). Facts: `docs/protocol/signal-facts.md` §2.6.7–2.6.11.

## Global Constraints

- **No identified sending to group members, ever.** A member that can't be reached sealed is "not delivered". Pre-keys for group members are fetched only unauthenticated with that member's group send token (C1). The 1:1 401 rule never applies to groups.
- Maximum security; vault-only persistence; no tokens, endorsements, sender keys, master keys, member ids or titles in logs, errors or `Debug`; key material zeroized on drop.
- C3 states, refused in core without contacting the server, each shown in place of the composer:
  - not a member: "You're not a member of this group."
  - announcements-only and we're not an admin: "Only admins can send messages."
  - pending (invited): "Accept the invite on your phone to send messages."
  - ended (`terminated`): "This group has ended."
- Before every send, run `refresh(conv, BeforeSend)`. If the endorsements then still expire within 1 h (server time), refresh once more. If they are still short, fail with "group state unavailable" and send nothing.
- Sender key: one distribution id per group, created with a server-time timestamp. Rotate (reset the key, keep the distribution id, like Desktop) when it is older than 90 days or a member left since our last send to the group.
- Multi-recipient: `PUT /v1/messages/multi_recipient?ts=&online=false&urgent=true`, `Content-Type: application/vnd.signal-messenger.mrm`, header `Group-Send-Token` = full token over **all recipients in the payload**. A 200 response may carry `uuids404`; those members are "not delivered". 409/410 is a JSON array of per-member device fixes, handled with one retry. A 401 falls back to per-member sends.
- Fewer than 2 eligible recipients, or a 401 from multi_recipient: send to each member separately, sealed, with that member's single-member token. Never identified.
- The message carries `GroupContextV2 { masterKey, revision }`, and its timer comes from the stored group state.
- The sync transcript to our own devices is authenticated, with `message.groupV2` set and no `destinationServiceId`. `unidentifiedStatus` lists each member that got the message, with `unidentified: true`.
- Retry resends the same message (same timestamp) to the not-delivered members only.
- Server time only; lock order keep → aci → gate → read-sync → persist; no network under the gate. Records versioned (new records V1; a changed message record gets a new version, and old ones still decode).
- Strict parsers for every changed core↔worker↔shell↔renderer message and every server response.

## Review Focus

1. A member removed between the last refresh and the send: the BeforeSend refresh (it fetches when the stored state is older than 5 minutes or a newer revision was seen, even if that revision's own fetch failed) drops them, and the sender key rotates, so the removed member's devices can't read new messages.
2. A member with a new device (409 on multi_recipient): the new device gets our sender key (a distribution message) and the message, in one retry. No duplicate to the old devices.
3. Endorsements expire during a long-open chat: the send refreshes and uses fresh tokens; a stale token is never sent.
4. Some members fail (an unauthenticated key fetch rejected, or `uuids404`): the message is "Not delivered to N". Retry reaches only those N, with the same timestamp, and the others get no duplicate.
5. Group with only us plus one other member (1 eligible recipient): per-member sealed send with a member token, never identified, never multi_recipient.

---

### Task 1: Group send tokens

**Files:**
- Create: `core/src/groups/tokens.rs`

**Interfaces:**
- Consumes: `StoredGroupState.endorsements` (`Endorsements { expiration_secs, per_member: Vec<(Aci, Zeroizing<Vec<u8>>)> }`), the master key in `GroupInfo`.
- Produces:
  - `groups::tokens::full_token(master_key: &[u8;32], endorsements: &Endorsements, recipients: &[Aci], now_secs: u64) -> Result<Zeroizing<Vec<u8>>, CoreError>` returns the serialized `GroupSendFullToken` for exactly `recipients`. It combines the recipients' endorsements, calls `to_token(&GroupSecretParams)`, then `into_full_token(expiration)`. Each recipient must be in `per_member`. Endorsements expiring at or before `now_secs + 3600` → error "group state unavailable".
  - `groups::tokens::member_token(master_key, endorsements, member: Aci, now_secs) -> Result<Zeroizing<Vec<u8>>, CoreError>` = `full_token` for one member.
- [ ] **Step 1: Tests**, with endorsements issued by a test `ServerSecretParams`:
  - `full_token_verifies_for_exactly_the_recipients` (server-side `GroupSendFullToken::verify` passes for the set and fails for set+1 and set−1).
  - `member_token_verifies_for_one`.
  - `unknown_recipient_errors`.
  - `expiring_within_1h_errors` (Review Focus 3).
  - `debug_and_errors_carry_no_ids`.
- [ ] **Step 2:** FAIL, then implement, then PASS. Full core suite, clippy, fmt. Commit.

### Task 2: Sender key state

**Files:**
- Create: `core/src/groups/senderkey.rs`
- Modify: `core/src/model.rs` (record `GroupSenderKeyRecord` V1, namespace `groupsk`, key = conv id; "Record versions" row)

**Interfaces:**
- Produces:
  - `GroupSenderKeyRecord { distribution_id: [u8;16], created_at_secs: u64, members_at_last_send: Vec<Aci>, holders: Vec<(Aci, Vec<u32>)> }`. `holders` lists the member devices that received our current key. `Debug` is redacted.
  - `groups::senderkey::prepare(store, conv_id, members: &[Aci], now_secs: u64) -> Result<SenderKeyPlan, CoreError>`. It creates the record on first use (random distribution id). It rotates when `now − created ≥ 90 days`, or when `members_at_last_send` contains someone not in `members`. A rotation deletes our sender key for `(our address, distribution_id)`, resets `created_at` and clears `holders`.
  - `SenderKeyPlan { distribution_id, needs_key: Vec<(Aci, Vec<u32>)> }`: the member devices (from known sessions plus any fetched devices) that aren't in `holders`.
  - `groups::senderkey::record_holders(store, conv_id, delivered: &[(Aci, Vec<u32>)], members: &[Aci])` adds the delivered devices to `holders` and sets `members_at_last_send`. It is called under gate → persist after the send.
- [ ] **Step 1: Tests:**
  - `first_use_creates_distribution_id`.
  - `rotates_after_90_days`.
  - `rotates_when_member_left` (Review Focus 1).
  - `new_device_needs_key_old_devices_dont` (Review Focus 2).
  - `rotation_clears_holders_and_deletes_key`.
  - `record_v1_roundtrip_trailing_rejected`.
  - `uses_server_time`.
- [ ] **Step 2:** FAIL, then implement, then PASS. Full core suite, clippy, fmt. Commit.

### Task 3: Multi-recipient send (core path)

**Files:**
- Create: `core/src/send/group.rs`
- Modify: `core/src/send.rs` (route group conversation ids here instead of "group send not supported"), `core/src/client.rs`

**Interfaces:**
- Consumes: Tasks 1–2; `refresh(conv, BeforeSend)`; `send_sealed_to`, `fetch_prekeys_unauth`, `UnauthAccess::GroupSendToken`, the sender certificate (step 2); `padded_plaintext`.
- Produces:
  - `Sender::send_group_text(conv_id, text, now_ms) -> Result<GroupSendOutcome, CoreError>`, with `GroupSendOutcome { ts: u64, not_delivered: Vec<Aci>, sync_ok: bool }`.
  - The flow:
    1. C3 checks, returning the fixed core errors `not a member` / `admins only` / `pending` / `group ended`.
    2. BeforeSend refresh, then the 1 h endorsement check.
    3. Recipients = full members minus us.
    4. Devices: members without sessions get bundles through `fetch_prekeys_unauth(…, member_token)`. A failure marks the member not delivered (no other path).
    5. `senderkey::prepare`.
    6. A distribution message to every `needs_key` device, through `send_sealed_to` with that member's token (Content = `senderKeyDistributionMessage`). A failure marks that member not delivered.
    7. With ≥ 2 eligible recipients: `group_encrypt` the padded Content (DataMessage with `groupV2 {masterKey, revision}`, body, timer), `sealed_sender_multi_recipient_encrypt` for all eligible devices, and `PUT /v1/messages/multi_recipient` on the unauthenticated socket with the full token over exactly those recipients. On 200, parse `uuids404` into not delivered. On 409/410, fix devices (unauthenticated fetch with member tokens), send distribution messages to new devices, and retry once. On 401, use the Task 4 per-member path.
    8. `record_holders` for the delivered devices.
  - The message is stored as in Task 4. This task stores `Sent`, with `not_delivered` kept in memory for Task 4.
- [ ] **Step 1: Tests**, with a fake unauthenticated chat that decodes the multi_recipient body with libsignal's server-side parser where available, or else checks the shape and recipient list:
  - `c3_states_refused_without_network` (4 cases).
  - `before_send_refresh_runs_and_short_endorsements_refresh_again`.
  - `multi_recipient_token_covers_exactly_payload_recipients`.
  - `skdm_sent_sealed_with_member_token_to_new_devices_only`.
  - `recipient_decrypts_group_message` (a test recipient processes the distribution message, then `group_decrypt` on its share of the payload).
  - `uuids404_marked_not_delivered`.
  - `409_new_device_gets_skdm_and_message_in_one_retry` (Review Focus 2).
  - `removed_member_rotation_on_send` (Review Focus 1).
  - `never_identified`: the authenticated chat sees no `/v1/messages` and no `/v2/keys` for members.
  - `upload_not_under_gate`.
- [ ] **Step 2:** FAIL, then implement, then PASS. Full core suite, clippy, fmt. Commit.

### Task 4: Per-member fallback, delivery results, retry, sync

**Files:**
- Modify: `core/src/send/group.rs`, `core/src/model.rs` (message record: `not_delivered: Vec<Aci>` for outgoing group messages, new version, old ones still decode), `core/src/client.rs`

**Interfaces:**
- Produces:
  - **Per-member path:** used with fewer than 2 eligible recipients, or after a 401 from multi_recipient. Each member gets `send_sealed_to` with its member token and the normally encrypted Content. A failure marks that member not delivered. Never identified.
  - **Stored message:** status `Sent` when `not_delivered` is empty, else `Sent` with `not_delivered` set. Status `Failed` only when nobody got it.
  - **Sync transcript:** authenticated, `groupV2` set, `unidentifiedStatus` for each delivered member with `unidentified: true`, sent after the group send.
  - **Retry:** `Sender::retry_group(conv_id, message_id, now_ms)` resends the stored message (same timestamp, same body) to `not_delivered` only, then updates the stored list. It goes through the same rules (C3, refresh, tokens, distribution messages, multi or per-member).
- [ ] **Step 1: Tests:**
  - `one_recipient_uses_member_token_never_multi_never_identified` (Review Focus 5).
  - `multi_401_falls_back_per_member_sealed`.
  - `partial_failure_stored_not_delivered`.
  - `retry_reaches_only_not_delivered_same_timestamp` (Review Focus 4).
  - `all_failed_is_failed`.
  - `sync_transcript_groupv2_and_unidentified_status`.
  - `old_message_records_decode`.
- [ ] **Step 2:** FAIL, then implement, then PASS. Full core suite, clippy, fmt. Commit.

### Task 5: wasm, worker and UI

**Files:**
- Modify: `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`, `ui/src/worker-logic.ts`, `ui/src/protocol.ts`, `ui/src/shell-app.ts`, `ui/src/renderer/main.ts`, `ui/src/renderer/render.ts`, plus their tests

**Interfaces:**
- Produces:
  - **Existing `sendText`:** for a group conversation it calls `send_group_text`. Its result JSON adds `notDelivered: number` (count only; no ids cross into the renderer). The C3 errors come back as fixed codes `not-member | admins-only | pending | ended` (exact).
  - **New `retryGroupSend(convId, messageId)`** returns the same shape.
  - **The view model** for a group conversation adds `sendState: "ok" | "loading" | "unavailable" | "not-member" | "admins-only" | "pending" | "ended"`, derived from the stored group state. A message view adds `notDelivered: number` and the names of not-delivered members, resolved in the worker; unknown members show as "Unknown member".
  - **Renderer:**
    - Composer enabled only when `sendState == "ok"`.
    - "Loading group…" while loading.
    - "Can't load this group" with a Retry that sends `refreshGroup` when unavailable.
    - The C3 lines (exact copy in Global Constraints) in place of the composer.
    - On a message: "Not delivered to N" plus a "Retry" button that sends `retryGroupSend`. Opening the status shows the names.
  - The old hint "Sending to groups arrives in a later version." is removed.
  - Strict parsers at every hop.
- [ ] **Step 1: Tests:**
  - Parsers accept and reject the new fields and commands.
  - Composer state for each `sendState`, with the exact copy.
  - "Not delivered to N" and Retry send the right command.
  - Names are resolved, with "Unknown member" as the fallback.
  - The old hint is gone.
- [ ] **Step 2:** FAIL, then implement, then PASS. Core suite, clippy, fmt; `ui` build plus `npm test`. Commit.
