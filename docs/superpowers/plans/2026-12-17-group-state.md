# Group State (group sending, step 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** signal-web fetches, verifies and stores each group's state (members, roles, our membership, title, timer, revision, send endorsements) from Signal's groups service, keeps it fresh, and uses its title and timer.

**Architecture:** A new `core/src/groups/` module. Group auth credentials come from the chat socket, are verified with zkgroup against pinned server public params and stored in the vault. `GET /v2/groups` goes to storage.signal.org as one HTTPS request through the relay tunnel, modelled on `cdn.rs`. It is decoded with `GroupSecretParams`, and endorsements are received with zkgroup. `GroupInfo` becomes record V2. The client refreshes on the design's triggers, with one fetch in flight per group.

**Tech Stack:** Rust (core, wasm32), zkgroup / libsignal v0.108.1, prost, TypeScript worker/shell/renderer.

**Spec:** `docs/superpowers/specs/2026-12-17-group-send-design.md` (sections "Group state", C3, Constraints, Anti-goals).

## Global Constraints

- Maximum security; vault-only persistence; no member ids, titles, keys or credentials in logs, errors or `Debug` (redacted); all key material zeroized on drop.
- Records versioned (model.rs "Record versions"): `GroupInfo` V1 still decodes, as a group without fetched state.
- Server time only (`ServerTime`) for credential redemption days, endorsement expiry and fetch age; never the browser clock.
- Lock order keep → aci → gate → read-sync → persist; no relay round trip under the gate except a commit.
- No unverified server material: auth credentials verified against the pinned `serverPublicParams` (Desktop `config/production.json`), endorsements via zkgroup `receive_with_service_ids`; a failed check rejects, never uses.
- Refresh triggers (spec): state older than 24 h on open, endorsements expiring in under 2 h, incoming group message with higher revision, before a send. One fetch in flight per group.
- Server title wins over archive/sync titles once fetched.
- Strict parsers (`exactKeys`) for every changed core↔worker↔shell↔renderer message.
- Groups up to 1000 members; full state via `GET /v2/groups`, no change logs.
- Size gate: report and stop if zkgroup grows the release wasm by more than 1.5 MiB uncompressed.

## Review Focus

1. Removed from a group or only requesting (403 from `GET /v2/groups`): state stored as `NotMember`, chat still readable, no retry storm (next try only on the next trigger).
2. Account without a PNI: credential receive impossible → group state "unavailable" error, nothing stored, no crash, receiving unaffected.
3. A history import (or receive path) writing a `GroupInfo` after state was fetched must not wipe the fetched state (members, revision, endorsements, server title).
4. An endorsement response that fails verification, or a member list that fails to decrypt: whole fetch rejected, previous state kept.
5. Two triggers at once for the same group (open + incoming revision bump): exactly one `GET /v2/groups`.

---

### Task 1: Protocol facts, protos, pinned params

**Files:**
- Modify: `docs/protocol/signal-facts.md` (new §2.6 "Group sending" and a §2.3 addendum)
- Create: `core/proto/Groups.proto` (subset of Desktop `protos/Groups.proto`: `Group`, `Member`, `MemberPendingProfileKey`, `MemberPendingAdminApproval`, `AccessControl`, `GroupAttributeBlob`, `GroupResponse`; field numbers verbatim)
- Modify: `core/build.rs` (add the proto), `core/Cargo.toml` (`zkgroup`, same git tag v0.108.1)
- Create: `core/src/groups/mod.rs`, `core/src/groups/params.rs`

**Interfaces:**
- Produces: `groups::params::server_public_params() -> &'static zkgroup::ServerPublicParams` (decoded once from the pinned base64 constant `SERVER_PUBLIC_PARAMS_B64`, copied from Desktop `config/production.json` `serverPublicParams`).

- [ ] **Step 1:** Confirm against Signal sources (Desktop, Server, libsignal, at the tags/commits you cite) and write §2.6 with file/line citations for each of these. Mark each CONFIRMED or DIFFERS:
  - the group auth credential response JSON shape (`credentials[].credential`, `credentials[].redemptionTime`, `pni`);
  - the `GET /v2/groups` 403 when not a member;
  - `Member.role` values;
  - `Group.disappearingMessagesTimer` blob (`GroupAttributeBlob.disappearingMessagesDuration`);
  - `announcementsOnly`;
  - endorsement expiry semantics;
  - plus every item the spec's "Protocol facts" section lists.
  
  DIFFERS items go in the report.
- [ ] **Step 2: Test** `params::tests::pinned_params_decode`: `server_public_params()` decodes, and `verify_signature` rejects a random signature.
- [ ] **Step 3:** Run `cargo test -p signal-web-core groups::params` (FAIL first), implement, then PASS.
- [ ] **Step 4:** Full `cargo test`, clippy `-D warnings`, `fmt --check`. Commit.

### Task 2: Group auth credentials

**Files:**
- Create: `core/src/groups/auth.rs`
- Modify: `core/src/model.rs` (new record `GroupAuthRecord` V1, namespace `groupauth`, key `current`; row in "Record versions")

**Interfaces:**
- Consumes: `server_public_params()`, `Requester` (send.rs), `ServerTime`.
- Produces:
  - `groups::auth::credential_for_today(store, chat: &impl Requester, time: &ServerTime, aci: Aci, pni: Option<Pni>) -> Result<AuthCredentialWithPni, CoreError>` returns today's verified credential. It fetches `GET /v1/certificate/auth/group?redemptionStartSeconds=<today 00:00 UTC>&redemptionEndSeconds=<today + 7 days>&zkcCredential=true` only when the stored set has no entry for today (server time day). It verifies each one with `AuthCredentialWithPniResponse::receive(aci, pni, redemption_time, params)` and stores only the verified ones (V1 record: `Vec<(redemption_day_secs: u64, credential_bytes)>`, zeroized). Entries older than today are dropped on store.
  - `pni == None` → `CoreError::Protocol("group state unavailable: no PNI")`.

- [ ] **Step 1: Tests**, with a fake `Requester` and a test `ServerSecretParams::generate` issuing real responses:
  - `fetches_once_per_week_window`: 2 calls on the same day give 1 request.
  - `refetches_when_today_missing`: day+8 gives a new request.
  - `rejects_credential_for_wrong_aci`: issued for another ACI, so nothing is stored and it errors.
  - `no_pni_is_unavailable`.
  - `uses_server_time_not_local`: a skewed local clock still picks the server day.
  - `record_v1_roundtrip_and_trailing_bytes_rejected`.
- [ ] **Step 2:** FAIL, implement, PASS (`cargo test -p signal-web-core groups::auth`).
- [ ] **Step 3:** Full suite, clippy, fmt. Commit.

### Task 3: Fetch and decode group state

**Files:**
- Create: `core/src/groups/fetch.rs` (HTTPS to `storage.signal.org` via `TransportFactory`, mirroring `cdn.rs` timeouts, roots from `roots_for_host`, `Connection: close`)
- Create: `core/src/groups/state.rs` (decode)

**Interfaces:**
- Consumes: `credential_for_today`, `server_public_params()`.
- Produces:
  - `groups::state::GroupState { revision: u32, title: Option<String>, timer_secs: Option<u32>, announcements_only: bool, terminated: bool, members: Vec<GroupMember>, our_status: MembershipStatus, endorsements: Option<Endorsements> }` (the `Debug` redacts members, title and endorsements).
  - `GroupMember { aci: Aci, admin: bool }` (full members only).
  - `MembershipStatus { Member { admin: bool }, Pending, NotMember }` (ruling after Task 1: the server answers 403 both to removed members and to requesters, so they are one status).
  - `Endorsements { expiration_secs: u64, per_member: Vec<(Aci, Vec<u8>)> }`, with each serialized `GroupSendEndorsement` (compressed) and our own entry excluded.
  - `groups::fetch::fetch_group<F: TransportFactory, C: Clock>(factory, clock, master_key: &[u8; 32], credential: &AuthCredentialWithPni, now_secs: u64, our_aci: Aci) -> Result<GroupState, CoreError>`. It sends Basic auth `hex(groupPublicParams):hex(presentation)` (spec §2.3). 403 → `Ok(GroupState{ our_status: NotMember, .. default })`. Any other non-200 → `CoreError::Network`. A body over 2 MiB → error.
  - Decode rules:
    - Title and timer come from `decrypt_blob_with_padding` → `GroupAttributeBlob`.
    - Members come from `decrypt_service_id` (a member that fails to decrypt rejects the whole state).
    - Our status: in `members` → Member, in `membersPendingProfileKey` → Pending (the server returns 200 without endorsements). `Group.terminated` (field 14) → `terminated`.
    - Endorsements: `GroupSendEndorsementsResponse::receive_with_service_ids` over the full members in member order. If verification fails, the whole fetch fails. If the response is absent, `None`.

- [ ] **Step 1: Tests**, with a fake transport serving a `GroupResponse` built by a test server (`ServerSecretParams`, `GroupSecretParams` encryption, `GroupSendEndorsementsResponse::issue`):
  - `decodes_members_title_timer_revision`.
  - `our_status_member_and_pending`: 2 fixtures, plus `terminated_flag_decoded`.
  - `forbidden_is_not_member` (403).
  - `bad_endorsements_reject_whole_fetch`.
  - `undecryptable_member_rejects`.
  - `oversized_body_rejected`.
  - `auth_header_shape`: the request has `Authorization: Basic …`, host `storage.signal.org`, path `/v2/groups`.
  - `thousand_members_decode`: 1000 members decode in one test, no timeout.
- [ ] **Step 2:** FAIL, implement, PASS (`cargo test -p signal-web-core groups::`).
- [ ] **Step 3:** Full suite, clippy, fmt. Commit.

### Task 4: Store, apply, refresh

**Files:**
- Modify: `core/src/model.rs` (`GroupInfo` V2; record table row)
- Modify: `core/src/receive.rs` (`put_group` keeps fetched state; revision-bump trigger)
- Modify: `core/src/backup/import.rs` (writes via the preserving `put_group`)
- Create: `core/src/groups/refresh.rs`
- Modify: `core/src/client.rs`, `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`, `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/renderer/main.ts` (open-chat trigger only), plus their tests

**Interfaces:**
- Consumes: Tasks 2–3.
- Produces:
  - **The V2 record:** `GroupInfo { title, master_key, state: Option<StoredGroupState> }` (V2). `StoredGroupState { revision, server_title: Option<String>, timer_secs, announcements_only, terminated, members: Vec<(Aci, bool)>, our_status, endorsements: Option<Endorsements>, fetched_at_secs: u64, timer_revision: u32 }`. V1 decodes as `state: None`.
  - **Preserving writes:** `put_group(store, g)` keeps an existing stored `state` when `g.state` is `None` (preserving write; Review Focus 3).
  - **Title rule:** the display title is `state.server_title` when the state exists, else `title`.
  - **Refresh:** `groups::refresh::GroupRefresher::refresh(&self, conv_id: &str, reason: RefreshReason) -> Result<RefreshOutcome, CoreError>`, with `RefreshReason { Opened, RevisionSeen(u32), BeforeSend }` and `RefreshOutcome { Fetched, Fresh, Joined /* awaited an in-flight fetch */ }`.
    - Staleness: `Opened`/`BeforeSend` fetch when the state is missing, `fetched_at` is ≥ 24 h ago (server time), or endorsements expire in < 2 h. `RevisionSeen(r)` fetches when `r > state.revision`.
    - One in flight per conv id: a second caller awaits the first (a shared future map).
    - The network runs outside gate and persist. The store write and commit happen under gate → persist, per lock order.
    - A failed fetch keeps the previous state.
  - **Timer:** when a fetch stores a state with `revision > timer_revision`, the conversation timer is set to `timer_secs` (`None` = off) and `timer_revision = revision`. This is a new path beside `set_expire_timer`, and it does not touch `expire_timer_version`.
  - **Receive:** a group DataMessage whose `GroupContextV2.revision` is greater than the stored revision schedules `RevisionSeen` after the envelope commits (never inside `handle`).
  - **wasm:** `refreshGroup(convId: string): Promise<string>` resolves `"fetched" | "fresh"`, or rejects with an error string without content. Worker command `{t:"refreshGroup", convId}` (strict). The renderer sends it on opening a group chat.
  - **Events:** after a fetch the conversation (title, timer) is re-emitted via the existing `ConversationUpdated`.

- [ ] **Step 1: Tests:**
  - `group_v1_decodes_without_state`.
  - `group_v2_roundtrip_trailing_rejected`.
  - `put_group_preserves_fetched_state` (import after fetch).
  - `server_title_wins`.
  - `timer_applied_once_per_revision`.
  - `refresh_opened_fresh_does_not_fetch`.
  - `refresh_stale_24h_fetches`.
  - `refresh_endorsements_expiring_fetches`.
  - `revision_seen_lower_does_not_fetch`.
  - `concurrent_refresh_single_fetch` (Review Focus 5).
  - `failed_fetch_keeps_state`.
  - `not_member_stored_and_chat_readable` (Review Focus 1).
  - `no_pni_unavailable_nothing_stored` (Review Focus 2).
  - `revision_bump_scheduled_after_commit`.
  - UI: the protocol parser accepts and rejects `refreshGroup`, and opening a group chat sends it once.
- [ ] **Step 2:** FAIL, implement, PASS.
- [ ] **Step 3:** Full core suite, clippy, fmt; `ui` build plus `npm test`. Commit.

### Task 5: Browser run and size gate

**Files:**
- Modify: `.github/workflows/ci.yml` (wasm job)
- Modify: `core/Cargo.toml` (dev-dep `wasm-bindgen-test` for wasm32 only)
- Create: `core/tests/wasm_zkgroup.rs`

**Interfaces:** none new.

- [ ] **Step 1:** Write `wasm_zkgroup.rs` (`#[wasm_bindgen_test]`, `run_in_browser`). It runs on a real test server params set: it derives `GroupSecretParams`, encrypts and decrypts a service id and a title blob, issues and receives an auth credential, presents it, and issues and receives endorsements for 3 members.
- [ ] **Step 2:** In the CI `wasm` job, after the build:
  - run `wasm-pack test --headless --chrome core --test wasm_zkgroup` (runner Chrome and chromedriver; pin the action/tool the way the job pins others);
  - log `stat -c %s` of `core/pkg/signal_web_core_bg.wasm` as `wasm-size: <bytes>`.
- [ ] **Step 3:** Push and confirm the job passes. Record the size, and the size from main's last `wasm` log (run for c4d8ae1), in the report. If the increase is > 1.5 MiB, report BLOCKED with both numbers.
- [ ] **Step 4:** Commit.
