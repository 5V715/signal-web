# Message acceptance like Signal Desktop Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The core decides "accepted / message request" exactly as Desktop's `isConversationAccepted`, from the phone's data (storage service, message-request and block syncs, who added us, the archive), drops blocked senders and groups, and wipes a chat deleted on the phone.

**Architecture:**
- A new `accept` module owns two new versioned records and the rule:
  - one acceptance record per chat id;
  - the block lists.
- Receive applies the phone's sync messages to them. A read-only storage-service reader (`storage_service`) fills them once per session, on `FetchLatest`, and after a `Keys` sync. Group state and the signed group change embedded in a message give the adder.
- `conversation_accepted`, `receipt_targets` and `direct_accepted` all ask the new rule. `titled` marks hidden chats; the worker turns those into a removal for the renderer.

**Tech Stack:** Rust core (prost, zkgroup, aes-gcm, hmac013/hkdf013/sha2_011), the one-shot TLS client of `core/src/groups/fetch.rs`, TypeScript worker and renderer, Node (test-vector generator only).

**Spec:** `docs/superpowers/specs/2026-12-23-message-acceptance-design.md`.
- Protocol facts with file:line come from `docs/protocol/acceptance-research-2026-12-23.md` (the "research").
- Desktop = `/home/claude/ref/Signal-Desktop` (2ad75a9, 2026-12-17).

## Global Constraints

- **Security and storage**
  - Maximum security.
  - Persistent data only in the encrypted vault.
  - No keys or secrets in CI, the repo, logs, arguments or env.
  - Plaintexts (manifest, records, group change actions) are `Zeroizing` and dropped right after decoding.
  - Storage keys are derived for each sync and zeroized.
  - Storage credentials stay in memory for one sync only.
  - The trimmed `SignalStorage.proto` declares only the fields in research §1.5.
- **Stored formats:** shipped formats are never changed in place. New data goes only into new versioned records (`*Record::V1`, `encode_tagged`/`record_layout`/`exact` as `NotifyContentRecord`). `ConversationRecord`, `GroupInfo` (`V3`), `StoredAccount` and `ActionQueue` layouts stay as they are.
- **Desktop wins:** mirror Signal Desktop except where the spec or a ruling below says DIFFERS. Each fact goes into `docs/protocol/signal-facts.md` §7 (new) as CONFIRMED (file:line) / INFERRED / DIFFERS.
- **Errors:** fixed strings plus status, never ids, keys or bodies. `Debug` of every new type with ids or keys is redacted.
- **Renderer:**
  - `textContent` only. It gets no ids or content beyond today's, and never sees `hidden`.
  - The CSP is unchanged.
- **Writes to Signal servers:** none, except:
  - the `Request{KEYS}` sync to our own devices;
  - read receipts as they are today.

  Never `PUT /v1/storage/`, never create a manifest on 404, never leave a group, never send a profile key.
- **Network:** `x-signal-timestamp` is required on every storage.signal.org answer with status < 500; without it the answer is a network error.
- **Locks:**
  - Lock order: keep → aci → gate → read-sync → persist.
  - No network under a lock, except delivery under the ACI lock.
  - A failure after writes are staged ends the session: `Inner::end_uncommitted` / `lock_if_uncommitted`.
- **Commits:**
  - Test first, then commit only (the controller pushes). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`
- **Checks (repo root), every task:**
  - `cargo fmt --check`
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`
  - `cargo test --workspace --locked`
  - When `ui/` changed: `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh`. The build runs tsc.
  - Web tests: `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`.
  - There is no local wasm32 target: the wasm build is checked by CI (`cargo check --target wasm32-unknown-unknown`), so no `std::time`, threads or files in new core code.

### Rulings (decided here; see the report)

- **R1 Held read receipts are not built (spec goal 6).** Desktop sends receipts on ACCEPT only for a local action:
  - `handleReadAndDownloadAttachments({ isLocalAction })`, conversations.preload.ts:2499-2521, called at :2747;
  - `isLocalAction = source === LOCAL`, :2611.

  A synced or storage ACCEPT sends none. Reads in a chat that is accepted later get receipts as usual. This is recorded as facts §7.1 CONFIRMED.
- **R2 No "requested to join" flag.** A requesting member gets 403 on `GET /v2/groups` (`MembershipStatus` doc, core/src/groups/state.rs:60-62), so the state cannot show it. Link-join and approval set `added_by` = our ACI from the verified embedded change (Task 6), which is trusted.
- **R3 AEP → master key** is implemented with the zeroizing `hkdf013` already in `[dependencies]` (`HKDF-SHA256`, salt none, info `"20240801_SIGNAL_SVR_MASTER_KEY"`). It is cross-checked against `libsignal-account-keys`, which stays a dev-dependency.
- **R4 Keys from a `Keys` sync** go into a new `client/account-keys` `KeysRecord::V1`, which overrides the account's keys. `StoredAccount` is not rewritten: the history job rewrites it without the persist lock, and it is a shipped format.
- **R5 "Empty" chat** (Desktop `messageCount === 0`) means one of:
  - no conversation record;
  - `last_ts == 0`;
  - the acceptance record's `cleared` (synced delete) is set.

  No listing is done.
- **R6 The storage proto** gets its own package `signalstorage` (module `crate::storage_service::proto`), so its names cannot clash in `signalservice`. Field numbers are Desktop's.
- **R7 A synced DELETE does not cancel an upload or retry already running** for that chat. The message it stores afterwards is a new message and un-hides the chat.
- **R8 Precedence:** storage, MRR sync and Blocked sync set `live = true` (acceptance) or `Blocked.live = true`. The archive import writes only records that are not `live`.
- **R9 Unreadable records:**
  - An acceptance record that does not decode counts as not accepted.
  - A block list that does not decode counts as empty (receiving never fails on it), and the next Blocked sync replaces it.
- **R10 Contact phone numbers:** storage and MRR block by ACI only (e164 is not decoded from storage). e164 entries come from the Blocked sync and the archive.

## Review Focus

1. **The phone rotated the account key:** the manifest no longer decrypts. No flag changes, a Keys request goes out with Desktop's backoff, and the next `Keys` sync makes the sync succeed (Task 5 `decrypt_failure_requests_keys_with_backoff_then_recovers`).
2. **A forged or unsigned `groupChange` claims a trusted contact added us:** the group stays a message request (Task 6 `unsigned_or_forged_group_change_sets_no_adder`).
3. **An MRR ACCEPT or a block names a group by its identifier before the group is known:** it applies when the first message makes the group known (Task 2 `group_response_before_group_known_applies_on_first_message`).
4. **DELETE while the chat is open and a reaction or receipt for it is queued:** the history goes, the open pane empties, and nothing queued for that chat is sent (Task 3 `synced_delete_drops_queued_actions_and_empties_open_chat` and the renderer's `conversation_removed_empties_open_chat`).
5. **A block lifted on the phone (Blocked sync without the contact):** messages arrive again and the chat counts as accepted, as Desktop's unblock → ACCEPT does (Task 2 `unblock_by_blocked_sync_accepts_and_receives_again`).

## File Structure

- Create `core/src/accept.rs` (+ `core/src/accept/tests.rs`):
  - `Acceptance`/`AcceptanceRecord` (namespace `accept`);
  - `Blocked`/`BlockedRecord` (`client/blocked`);
  - Desktop's rule (`desktop_rule`, `is_accepted`, `is_trusted_contact`);
  - `apply_response` (Desktop `applyMessageRequestResponse` for non-local sources).
- Create `core/src/storage_service/{mod.rs, keys.rs, http.rs, records.rs, sync.rs, tests.rs}`, `core/proto/SignalStorage.proto`, and `scripts/storage-vectors.mjs` (vector generator, not a test).
- Create `core/src/groups/change.rs`: verify the embedded change and find our adder.
- Modify:
  - `core/src/receive.rs`: rule callers, sync messages, blocked drop, wipe, new-message hooks, `put_group` adoption;
  - `core/src/client.rs`: session state, sync triggers, `conversations()` filter;
  - `core/src/model.rs`: `Conversation.hidden`, not persisted;
  - `core/src/send/queue.rs`: `drop_conversation`;
  - `core/src/groups/{state.rs,refresh.rs}`;
  - `core/proto/Groups.proto`;
  - `core/build.rs`;
  - `core/src/backup/import.rs`;
  - `ui/src/{worker-logic.ts,protocol.ts,renderer/main.ts}`;
  - `docs/protocol/signal-facts.md` (§7).

---

### Task 1: Acceptance record and Desktop's rule

**Files:**
- Create: `core/src/accept.rs`, `core/src/accept/tests.rs`
- Modify:
  - `core/src/lib.rs` (`pub(crate) mod accept;`);
  - `core/src/receive.rs`: `conversation_accepted` L313-350, `receipt_targets` L3342, `direct_accepted` L3386, and their docs;
  - `core/src/client/tests/notify.rs` and `core/src/client/tests/receipts.rs`: comments and expectations that cite the old "stricter" rule.
- Docs: `docs/protocol/signal-facts.md`:
  - new `## 7. Message acceptance (message requests)` before "Design deltas", with §7.1 (the rule, research §4, and R1 as CONFIRMED);
  - fix the DIFFERS lines in §6.7 and §6.13 that say no profile sharing, addedBy or MRR state is stored.

**Interfaces:**
- Produces (in `crate::accept`):
  - `pub(crate) const NS_ACCEPT: &str = "accept";`
    - Keys:
      - a direct chat's ACI service id string;
      - a group's `g:<hex sha256(master key)>`;
      - a group known only by its identifier: `gid:<hex group identifier>`.
  - `#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)] pub(crate) enum MrrType { Unknown, Accept, Delete, Block, BlockAndDelete, Spam, BlockAndSpam }`
    - Variant index = proto number.
    - `fn from_proto(v: Option<i32>) -> Self`: unknown → `Unknown`.
  - `pub(crate) enum RemovalStage { JustNotification, MessageRequest }` (serde, indices 0, 1).
  - The acceptance value:

    ```
    #[derive(Clone, Default, PartialEq, Eq)]
    pub(crate) struct Acceptance {
        response: Option<MrrType>,
        profile_sharing: bool,
        removal_stage: Option<RemovalStage>,
        reported: bool,
        added_by: Option<Aci>,
        cleared: bool,
        live: bool,
    }
    ```

    - All fields are `pub`. `Debug` is redacted: no `added_by`.
    - `added_by` is stored as `[u8; 16]`.
  - `pub(crate) enum AcceptanceRecord { V1(Acceptance) }`
    - `encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError>`: postcard discriminant 1, then the fields in declaration order.
    - `decode(&[u8]) -> Result<Self, CoreError>`: strict; an unknown tag, trailing bytes or the M1 layout is an error named "acceptance".
  - `pub(crate) async fn get_acceptance<B: KvBackend + Clone>(store: &EncryptedStore<B>, key: &str) -> Result<Option<Acceptance>, CoreError>`
  - `pub(crate) async fn put_acceptance<B: KvBackend + Clone>(store: &EncryptedStore<B>, key: &str, a: &Acceptance) -> Result<(), CoreError>`: deletes the record when `*a == Acceptance::default()`.
  - `pub(crate) struct RuleInput { pub is_me: bool, pub direct: bool, pub removed: bool, pub response_accept: bool, pub trusted: bool, pub sent: bool, pub empty: bool, pub profile_sharing: bool }`
  - `pub(crate) fn desktop_rule(i: &RuleInput) -> bool`: research §4, in its order. `trusted` is computed by the caller:
    - direct: system contact or profile sharing;
    - group: the adder is trusted.
  - `pub(crate) async fn is_trusted_contact<B>(store, me: &str, sid: &str) -> Result<bool, CoreError>`: `sid == me`, or a system contact (the existing `is_system_contact`, moved here as `pub(crate)`), or that ACI's acceptance has `profile_sharing`.
  - `pub(crate) async fn is_accepted<B>(store, me: &str, conv_id: &str, kind: ConversationKind, sent: bool) -> Result<bool, CoreError>`
    - Builds `RuleInput` from the acceptance record (R9), the conversation record ("empty", R5), and the adder's trust, checked now (spec "trust checked when asked").
- Changed callers in `crate::receive`:
  - `conversation_accepted` keeps its signature and delegates, `sent` computed as today.
  - `receipt_targets` uses `is_accepted(.., sent_any)` in place of `sent_any || system_contact`.
  - `direct_accepted(sid)` = `is_accepted(store, me, sid, Direct, self.sent_in(sid)?)`: no record is empty, so accepted, as today.

- [ ] **Step 1: Write the failing tests** in `core/src/accept/tests.rs`, plus two client tests

```rust
#[test]
fn desktop_rule_table() {
    let d = RuleInput { is_me: false, direct: true, removed: false, response_accept: false,
                        trusted: false, sent: false, empty: false, profile_sharing: false };
    assert!(desktop_rule(&RuleInput { is_me: true, removed: true, ..d }));
    assert!(!desktop_rule(&RuleInput { removed: true, response_accept: true, trusted: true, sent: true, ..d }));
    assert!(desktop_rule(&RuleInput { response_accept: true, ..d }));
    assert!(desktop_rule(&RuleInput { trusted: true, ..d }));
    assert!(desktop_rule(&RuleInput { sent: true, ..d }));
    assert!(desktop_rule(&RuleInput { empty: true, ..d }));           // isEmptyPrivateConvo
    assert!(!desktop_rule(&d));
    let g = RuleInput { direct: false, ..d };
    assert!(!desktop_rule(&RuleInput { empty: true, ..g }));
    assert!(desktop_rule(&RuleInput { empty: true, profile_sharing: true, ..g }));
    assert!(!desktop_rule(&RuleInput { profile_sharing: true, ..g })); // whitelisted, not empty
    assert!(desktop_rule(&RuleInput { trusted: true, ..g }));          // trusted adder
}
#[test] fn acceptance_record_round_trips_strictly()
// encode→decode equal; tag 2 → "unknown version"; one trailing byte → error; Debug has no ACI text
#[test] fn default_acceptance_deletes_the_record()
#[test] fn profile_sharing_contact_is_accepted()            // is_accepted(Direct, sent=false) == true
#[test] fn removal_stage_beats_sent_and_system_contact()    // is_accepted == false
#[test] fn group_adder_trust_is_checked_when_asked()
// added_by = bob; bob untrusted → false; then bob.profile_sharing = true → true (no rewrite of the group's record)
#[test] fn unreadable_acceptance_record_counts_not_accepted()
```

`client/tests/notify.rs` `a_whitelisted_contact_gets_message_text`: put `Acceptance { profile_sharing: true, .. }` for Bob, then `assert_eq!(text(..).body, "hi")`, where Bob is not a system contact.

`client/tests/receipts.rs` `group_receipt_needs_accepted_group_and_sender`:
- a group whose adder is a profile-sharing contact gets the receipt;
- the same group with the sender's 1:1 acceptance `removal_stage` set gets none.

The existing `a_group_we_never_posted_in_is_a_message_request` keeps its assertions: there is no adder and the group is not empty. Only its comment changes.

- [ ] **Step 2: Run** `cargo test -p signal-web-core accept:: a_whitelisted_contact_gets_message_text group_receipt_needs_accepted_group_and_sender`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** the Interfaces above. In `receipt_targets` and `direct_accepted`, an unreadable record is handled as R9, and the persist lock is held as today.
- [ ] **Step 4: Run** the step 2 command, then the full checks. Expected: PASS. No existing receipt or notify test changes except comments.
- [ ] **Step 5: Commit** with the message `core: Desktop's isConversationAccepted from a new acceptance record` and the trailers.

### Task 2: Message request, block and blocked-drop sync

**Files:**
- Modify:
  - `core/src/accept.rs`: `Blocked`, `apply_response`, `adopt_pending`;
  - `core/src/receive.rs`:
    - `on_sync_message` L2775: `MessageRequestResponse`, `Blocked`;
    - `process_content` L2505: the drop;
    - `put_group` L471: adoption when its `groupidx` entry is new;
    - `group_index_key` L495 → `pub(crate) fn group_identifier(master_key: &[u8; 32]) -> [u8; 32]`;
  - `docs/protocol/signal-facts.md` §7.2.
- Test: `core/src/receive/tests.rs`, `core/src/accept/tests.rs`

**Interfaces:**
- Consumes: Task 1's `Acceptance`, `get_acceptance`, `put_acceptance`, `NS_ACCEPT`.
- Produces:
  - The block lists:

    ```
    pub(crate) struct Blocked {
        pub acis: Vec<(Aci, Option<u64>)>,
        pub e164s: Vec<(String, Option<u64>)>,
        pub groups: Vec<([u8; 32], Option<u64>)>,
        pub live: bool,
    }
    ```

    - Each entry carries its `blockedAt` (ms).
    - `pub(crate) const MAX_BLOCKED: usize = 4096` per list (more → the excess is dropped on write).
    - `pub(crate) enum BlockedRecord { V1(Blocked) }` under client key `pub(crate) const K_BLOCKED: &str = "blocked"`. Strict decode; `Debug` redacted.
  - `pub(crate) async fn load_blocked<B>(store) -> Result<Blocked, CoreError>`: absent or unreadable → default (R9). `pub(crate) async fn store_blocked<B>(store, &Blocked) -> Result<(), CoreError>`.
  - `impl Blocked`:
    - `fn sender_blocked(&self, aci: &Aci, e164: Option<&str>) -> bool`
    - `fn group_blocked(&self, group_id: &[u8; 32]) -> bool`
    - `fn block_aci(&mut self, aci: Aci, at: Option<u64>)`
    - `fn unblock_aci(&mut self, aci: &Aci) -> bool`
    - `fn block_group(&mut self, id: [u8; 32], at: Option<u64>)`
    - `fn unblock_group(&mut self, id: &[u8; 32]) -> bool`
  - `pub(crate) enum Thread { Direct(Aci), Group { group_id: [u8; 32], conv_id: Option<String> } }`: `conv_id` is set when the master key is known (storage, import); MRR and Blocked sync pass `None`.
  - `pub(crate) enum ResponseSource { Storage, MrrSync, BlockSync, Import }`
  - `pub(crate) struct Applied { pub key: String, pub wipe: bool, pub list_changed: bool }`
  - `pub(crate) async fn apply_response<B>(store, blocked: &mut Blocked, thread: &Thread, response: MrrType, source: ResponseSource, blocked_at: Option<u64>) -> Result<Applied, CoreError>`
    - Desktop conversations.preload.ts:2682-2821 for a non-local source:
      - always sets `response`;
      - `live = true` unless the source is `Import`.
    - By response:
      - **ACCEPT:** unblock; clear `removal_stage` unless the source is `Storage`; `profile_sharing = true`.
      - **BLOCK:** block; `profile_sharing = false`.
      - **DELETE:** `profile_sharing = false`, `wipe = true`.
      - **BLOCK_AND_DELETE:** both.
      - **SPAM:** `reported = true`.
      - **BLOCK_AND_SPAM:** block and `reported`.
    - Group key: `conv_id` when set, else a `groupidx` lookup of the identifier → `g:…`, else `gid:<hex>`.
    - The caller stores `blocked`.
  - `pub(crate) async fn adopt_pending<B>(store, group_id_hex: &str, conv_id: &str) -> Result<(), CoreError>`: moves `accept/gid:<hex>` to `accept/<conv_id>` when the target is absent.
- Receive rules:
  - **MRR:**
    - Thread from `threadAciBinary` (16 bytes) else `threadAci`, or from `groupId`.
    - A non-empty `groupId` that is not 32 bytes drops the message (MessageReceiver.preload.ts:3342-3350).
    - `wipe` is a no-op until Task 3.
  - **Blocked sync** (MessageReceiver.preload.ts:4091-4290):
    - Use the modern fields when any is set or no legacy field is set; else the legacy `acis`/`acisBinary`/`numbers`/`groupIds`.
    - Removed ACIs and groups → `apply_response(ACCEPT, BlockSync)`. Added ones → `BLOCK` with their timestamp.
    - Then the lists are replaced; e164s are replaced as a list.
    - `live = true`.
  - **Drop:** in `process_content`, after decrypt:
    - any content from a sender (not us) who is `sender_blocked` (their stored `ContactNames.e164` is the e164) yields `Ok(vec![])`;
    - a `DataMessage` or `EditMessage` (not a sync transcript) whose `groupV2.masterKey` maps to a blocked group identifier is dropped the same way.

- [ ] **Step 1: Write the failing tests** (receive harness: `us()`, `alice()`, `phone()`, `sync()`, `send()`)

```rust
#[test] fn mrr_accept_makes_direct_chat_accepted_and_unblocks()
// blocked alice; phone MRR ACCEPT(threadAciBinary=alice) → !load_blocked().sender_blocked(alice); acceptance.response==Some(Accept), profile_sharing, live
#[test] fn mrr_block_drops_later_messages_receipts_and_notifications()
// MRR BLOCK alice; alice sends text → no MessageAdded, no conversation; her delivery receipt changes no status
#[test] fn mrr_group_id_must_be_32_bytes()                         // 31-byte groupId: nothing stored
#[test] fn spam_sets_reported_only()                              // reported && response==Some(Spam) && !blocked
#[test] fn group_response_before_group_known_applies_on_first_message()   // Review Focus 3
// MRR ACCEPT(groupId=id(K)) → accept/gid:<hex> exists; first group message with masterKey K →
// get_acceptance(group_conversation_id(&K)).response == Some(Accept) and accept/gid:<hex> is gone
#[test] fn unblock_by_blocked_sync_accepts_and_receives_again()          // Review Focus 5
// Blocked{blockedAcis:[alice]} → alice's text dropped; Blocked{} → alice's text stored, acceptance.response==Some(Accept)
#[test] fn blocked_e164_drops_sender_with_that_stored_number()
#[test] fn blocked_group_drops_incoming_but_keeps_own_transcripts()
#[test] fn legacy_blocked_fields_used_only_without_modern_ones()
#[test] fn blocked_record_strict_and_bounded()                      // in accept/tests.rs
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core mrr_ blocked_ group_response_before unblock_by spam_sets`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. Everything is written in the envelope's commit (the persist lock is already held in `on_sync_message`).
- [ ] **Step 4: Run** the step 2 command and the full checks. Expected: PASS.
- [ ] **Step 5: Commit** with the message `core: apply message request, block syncs; drop blocked senders and groups` and the trailers.

### Task 3: Synced DELETE wipe and hidden chats

**Files:**
- Modify:
  - `core/src/receive.rs`:
    - `Receiver::wipe_history`, called for `Applied.wipe`;
    - in `store_message`, for a new message: `cleared = false`; incoming with `JustNotification` → `MessageRequest`;
    - `titled`/`titled_with` set `hidden`;
  - `core/src/model.rs`: `Conversation.hidden`;
  - `core/src/client.rs`: `conversations()` L2964 filters hidden;
  - `core/src/send/queue.rs`;
  - `ui/src/worker-logic.ts`, `ui/src/protocol.ts`, `ui/src/renderer/main.ts`;
  - `docs/protocol/signal-facts.md` §7.3.
- Test: `core/src/receive/tests.rs`, `core/src/client/tests.rs`, `ui/test/worker.test.mjs`, `ui/test/render.test.mjs`, `ui/test/protocol.test.mjs`

**Interfaces:**
- Consumes: Task 2's `Applied { wipe }`, Task 1's `Acceptance.{cleared, removal_stage}`.
- Produces:
  - `pub hidden: Option<bool>` on `Conversation`:
    - `#[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]`;
    - `Some(true)` only when hidden (`removal_stage == Some(JustNotification)` or `cleared`);
    - never in any persist struct.
  - `pub(crate) async fn drop_conversation<B>(store: &EncryptedStore<B>, conv: &str) -> Result<usize, CoreError>` in `send::queue`.
    - It removes every `ActionEntry` with `conv == conv` from `client/action-queue`. Move `K_ACTIONS` here as `pub(crate) const K_ACTION_QUEUE`.
    - An unreadable queue is left alone (quarantine handles it).
  - `async fn wipe_history(&self, conv_id: &str) -> Result<(), CoreError>` (`Receiver`; the persist lock is held):
    - per message: `expiry::remove` + `expiry::untrack`, chunks and ids into `deleted_media`;
    - delete `sentin/<conv>`;
    - `drop_conversation`;
    - the conversation keeps its record with `unread = 0`, `last_ts = 0`;
    - acceptance `cleared = true`;
    - `GroupInfo` untouched.
    - Then it returns `ConversationUpdated` (titled, so `hidden: Some(true)`).
  - Worker → renderer: `{ t: "conversationRemoved"; convId: string }`.
    - The worker sends it when a core conversation carries `hidden: true`, and drops queued notifications of it.
    - `hidden` with any other value makes the object invalid. The key is removed before `parseConversation`, whose shape is unchanged.
    - The renderer drops the row. If that chat is open, it clears its messages and stays open with an empty timeline (Desktop does not close it for a synced delete, research §2.3).

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn synced_delete_wipes_messages_media_actions_and_sentin_keeps_group_info()
// group G with 2 messages (one ours, one with a kept attachment), queued reaction for G;
// MRR DELETE(groupId) → list_messages(G).is_empty(); kept/kept-index/media entries gone; sent_flag(G)==None;
// queued_actions() has no entry for G; get_group(G) unchanged (master key, state); conversation record exists
#[test] fn deleted_chat_hidden_until_new_message()
// after DELETE: conversations() JSON lacks G; titled(G).hidden==Some(true); next incoming → listed, hidden None
#[test] fn hidden_contact_hidden_until_incoming_then_message_request()
// removal_stage JustNotification → not listed; incoming → listed, stage MessageRequest, is_accepted false
#[test] fn synced_delete_drops_queued_actions_and_empties_open_chat()    // Review Focus 4 (client)
// open chat with a queued receipt; DELETE; action worker flush sends nothing for that chat; open cache has no G attachment
#[test] fn stored_conversation_record_never_carries_hidden()
// encode_conversation(&c with hidden Some(true)) == encode_conversation(&c with hidden None)
```

```js
test("hidden_conversation_update_posts_conversation_removed", ...) // core event {hidden:true} → post {t:"conversationRemoved",convId}; no "conversations" item
test("hidden_with_non_true_value_is_rejected", ...)
test("conversation_removed_drops_row", ...)                          // render.test.mjs
test("conversation_removed_empties_open_chat", ...)                  // Review Focus 4 (renderer): no message rows, header kept
test("conversationRemoved_parses_only_known_shape", ...)             // protocol.test.mjs
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core synced_delete deleted_chat hidden_contact stored_conversation_record_never` and `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs'`. Expected: FAIL.
- [ ] **Step 3: Implement.** The wipe runs in the MRR envelope's commit. Uploads already running are not cancelled (R7).
- [ ] **Step 4: Run** the step 2 commands, `scripts/check-sinks.sh` and the full checks. Expected: PASS.
- [ ] **Step 5: Commit** with the message `core, ui: synced delete wipes the chat; hidden chats leave the list` and the trailers.

### Task 4: Storage service reader (keys, proto, HTTP, decrypt)

**Files:**
- Create:
  - `core/proto/SignalStorage.proto`: package `signalstorage`; header naming Desktop 2ad75a9 and the copied lines. Only these, with Desktop's field numbers:
    - `StorageManifest`, `StorageItem`, `StorageItems`, `ReadOperation`;
    - `ManifestRecord` (1, 2, 4) and `Identifier` (+ its `Type` enum);
    - `StorageRecord` (oneof 1 contact, 3 groupV2);
    - `ContactRecord` (1 aci, 9 blocked, 10 whitelisted, 15 pni, 20 hidden, 25 aciBinary, 26 pniBinary, 27 blockedAtTimestamp);
    - `GroupV2Record` (1 masterKey, 2 blocked, 3 whitelisted, 13 blockedAtTimestamp);
  - `core/src/storage_service/{mod.rs, keys.rs, http.rs, records.rs, tests.rs}`;
  - `scripts/storage-vectors.mjs`.
- Modify: `core/build.rs` `PROTOS`; `core/src/lib.rs`; `docs/protocol/signal-facts.md` §7.4.

**Interfaces:**
- Produces:
  - `pub(crate) mod proto { include!(concat!(env!("OUT_DIR"), "/signalstorage.rs")); }` (redacted `Debug` from build.rs).
  - In `keys.rs`:
    - `pub(crate) fn master_from_aep(aep: &str) -> Option<Zeroizing<[u8; 32]>>`: exactly 64 of `[0-9a-z]`, else `None`; R3.
    - `pub(crate) struct StorageKey(Zeroizing<[u8; 32]>)`: no `Debug` derive, redacted.
      - `fn from_master(master: &[u8; 32]) -> Self`
      - `fn manifest_key(&self, version: u64) -> Zeroizing<[u8; 32]>`
      - `fn item_key(&self, raw: &[u8], record_ikm: Option<&[u8]>) -> Zeroizing<[u8; 32]>`
      - research §1.4: an empty `record_ikm` counts as absent; the legacy key uses standard base64 with padding.
    - `pub(crate) fn open(key: &[u8; 32], value: &[u8]) -> Result<Zeroizing<Vec<u8>>, Undecryptable>`: `iv(12) ‖ ct ‖ tag(16)`; length < 29 is `Undecryptable`.
    - `pub(crate) struct Undecryptable;`
  - `pub(crate) enum KeysRecord`, R4:
    - `V1 { master_key: Option<[u8; 32]>, aep: Option<String> }`;
    - zeroized on drop; client key `pub(crate) const K_ACCOUNT_KEYS: &str = "account-keys"`; strict decode.
  - `pub(crate) async fn effective_master<B>(store, account: &Account) -> Result<Option<Zeroizing<[u8; 32]>>, CoreError>`
    - With a `KeysRecord`: its master, else `master_from_aep(its aep)`. A record with neither → `None` (Desktop removes the key).
    - Without one: `account.master_key`, else `master_from_aep(account aep)`.
  - In `http.rs`:
    - `pub(crate) struct Credentials { username: Zeroizing<String>, password: Zeroizing<String> }`, `Debug` redacted.
    - `pub(crate) async fn credentials<R: Requester>(chat: &R) -> Result<Credentials, CoreError>`: `GET /v1/storage/auth`, JSON `{username, password}`, non-200 → `Network("storage: HTTP {s}")`.
    - `pub(crate) enum ManifestAnswer { Same, NoManifest, Found(proto::StorageManifest) }`
    - `pub(crate) async fn fetch_manifest<F: TransportFactory, C: Clock>(factory: &F, clock: &C, creds: &Credentials, after: u64) -> Result<ManifestAnswer, CoreError>`
      - `after == 0` → `GET /v1/storage/manifest`; else `GET /v1/storage/manifest/version/{after}`.
      - 204 → `Same`, 404 → `NoManifest`.
    - `pub(crate) async fn read_items<F, C>(factory, clock, creds, keys: &[Vec<u8>]) -> Result<Vec<proto::StorageItem>, CoreError>`: `PUT /v1/storage/read`, at most `pub(crate) const MAX_READ_KEYS: usize = 2500`.
    - Both use `_with(roots, ..)` test variants as `fetch_group_with`.
    - Request: `Host storage.signal.org`, `Authorization: Basic base64(username:password)` (zeroized), `Content-Type`/`Accept: application/x-protobuf`, `User-Agent`, `Connection: close`.
    - Caps: manifest body ≤ 4 MiB, read body ≤ 8 MiB, the same timeouts as `fetch.rs`.
    - Status < 500 without `x-signal-timestamp` → `Network("storage: no timestamp")`.
  - In `records.rs`:
    - `pub(crate) const MAX_STORAGE_RECORDS: usize = 50_000`
    - `pub(crate) struct Manifest { pub version: u64, pub wanted: Vec<(Vec<u8>, proto::manifest_record::identifier::Type)>, pub record_ikm: Option<Zeroizing<Vec<u8>>> }`: CONTACT and GROUPV2 only.
    - `pub(crate) fn decode_manifest(key: &StorageKey, m: &proto::StorageManifest, local: u64) -> Result<Manifest, ManifestError>`
      - `enum ManifestError { Undecryptable, Stale, Malformed }`.
      - `Stale`: `version <= local`, except 0/0 (storage.preload.ts:2940-2953).
      - `Malformed`: decoded version ≠ `m.version` or more than `MAX_STORAGE_RECORDS`.
    - `pub(crate) enum Remote { Contact { aci: Aci, blocked: bool, whitelisted: bool, hidden: bool, blocked_at: Option<u64> }, Group { master_key: Zeroizing<[u8; 32]>, blocked: bool, whitelisted: bool, blocked_at: Option<u64> } }`, `Debug` redacted.
    - `pub(crate) fn decode_items(key: &StorageKey, manifest: &Manifest, requested: &[Vec<u8>], items: Vec<proto::StorageItem>) -> Result<Vec<Remote>, Undecryptable>`
      - A missing key/value, an item that does not decrypt, or an unrequested key → `Undecryptable` (storage.preload.ts:2481-2525).
      - A contact without a valid ACI (binary preferred), ours, or of the wrong record kind is skipped.
      - A group without a 32-byte master key is skipped.

- [ ] **Step 1: Write the generator and the failing tests.**

`scripts/storage-vectors.mjs` uses only `node:crypto` (`createHmac`, `hkdfSync('sha256', ikm, Buffer.alloc(0), info, 32)`, `createCipheriv('aes-256-gcm')`). It prints Rust `const` hex lines for these fixed inputs:
- master `[0x2a; 32]`;
- version 7;
- raw `[0x01; 16]`;
- ikm `[0x03; 32]`;
- iv `[0x04; 12]`;
- plaintext = an encoded `StorageRecord{contact{aciBinary, blocked}}`.

The tests hold the printed constants (a comment says how they were made):

```rust
#[test] fn storage_key_matches_libsignal_known_answer()
// from_master(&[0x2a;32]) == hex 3f31b618172a9f8ad45e290788e6176736e6161d4ea0e8050f8553521f59c200 (account-keys lib.rs KAT)
#[test] fn storage_key_matches_libsignal_account_keys()  // == SvrKey::new(m).derive_storage_service_key() (dev-dep)
#[test] fn aep_master_matches_libsignal_account_keys()   // == AccountEntropyPool::from_str(aep).derive_svr_key(); "A"*64 / 63 chars → None
#[test] fn manifest_key_vector()  #[test] fn item_key_hkdf_vector()  #[test] fn item_key_legacy_vector()
#[test] fn empty_record_ikm_uses_legacy_key()
#[test] fn gcm_open_vector_and_tamper_fails()           // one flipped bit → Undecryptable; 28 bytes → Undecryptable
#[test] fn manifest_keeps_only_contact_and_groupv2()
#[test] fn stale_manifest_rejected()
#[test] fn contact_decode_ignores_profile_and_identity_keys()
// plaintext with fields 3 (profileKey) and 4 (identityKey) set decodes; Remote has no such data (trimmed proto)
#[test] fn contact_without_aci_or_ours_is_skipped()   #[test] fn binary_aci_preferred()
#[test] fn unrequested_or_undecryptable_item_fails_the_batch()
#[test] fn request_shape_and_basic_auth()               // fake transport sees path, verb, headers; no chat credentials
#[test] fn missing_timestamp_header_is_network_error()
#[test] fn manifest_204_same_404_no_manifest()
#[test] fn errors_and_debug_carry_no_ids_keys_or_bodies()
#[test] fn effective_master_prefers_keys_record()
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core storage_service::`. Expected: FAIL.
- [ ] **Step 3: Implement** with `hmac013`/`hkdf013`/`sha2_011` (zeroizing) and `aes-gcm 0.10`. The HTTP code copies `groups/fetch.rs`'s `exchange`/`encode_request` pattern, with its own `Labels { prefix: "storage" }`.
- [ ] **Step 4: Run** the step 2 command and the full checks. Expected: PASS.
- [ ] **Step 5: Commit** with the message `core: read-only storage service reader with test vectors` and the trailers.

### Task 5: Storage sync job, triggers, Keys sync and backoff

**Files:**
- Create: `core/src/storage_service/sync.rs`
- Modify:
  - `core/src/accept.rs`: `apply_remote`;
  - `core/src/receive.rs`: `on_sync_message` handles `Keys` and `FetchLatest`; `take_storage_wanted`;
  - `core/src/client.rs`:
    - `Session`: `storage_ran: Cell<bool>`, `storage_backoff: Cell<Backoff>`, `storage_key_dropped: Cell<bool>`;
    - the job is spawned with the connection like the read-sync worker;
    - `after_connect` and the post-commit hooks next to `take_revisions_seen` (client.rs:6943) trigger it;
  - `docs/protocol/signal-facts.md` §7.5.
- Test: `core/src/storage_service/tests.rs`, `core/src/client/tests.rs` (fake storage host in `Factory`)

**Interfaces:**
- Consumes: Task 4 (`credentials`, `fetch_manifest`, `read_items`, `decode_manifest`, `decode_items`, `effective_master`, `KeysRecord`), Task 2 (`apply_response`, `load_blocked`, `store_blocked`).
- Produces:
  - `pub(crate) enum StorageStateRecord { V1 { manifest_version: u64 } }`, client key `pub(crate) const K_STORAGE_STATE: &str = "storage-state"`.
  - `#[derive(Clone, Copy, Default)] pub(crate) struct Backoff { count: u8 }` (Desktop BackOff, ts/util/BackOff.std.ts, storage.preload.ts:162-168):
    - `fn delay_and_increment(&mut self) -> u64`: `[1_000, 5_000, 30_000, 120_000, 300_000][count]`; count += 1 unless full.
    - `fn is_full(self) -> bool`: count == 4.
    - `fn reset(&mut self)`.
  - `pub(crate) async fn apply_remote<B>(store, blocked: &mut Blocked, r: &Remote) -> Result<Option<String>, CoreError>`
    - research §1.6:
      - blocked → `BLOCK(blocked_at)`;
      - else whitelisted → `ACCEPT`;
      - else unblock only;
      - `!whitelisted` → `profile_sharing = false`.
    - Contact `hidden`:
      - set: if no stage yet, `removal_stage = JustNotification`, `profile_sharing = false`, `response = Unknown`;
      - clear: clear the stage.
    - `live = true`.
    - Returns the changed chat id (for `ConversationUpdated`).
    - Unknown chats keep their flags by id.
  - `pub(crate) enum SyncOutcome { Done, Same, NoManifest, NoKey, Undecryptable, Failed }`
  - `pub(crate) async fn run_sync<B, F, C, R: Requester>(s: &SyncEnv<'_, B, F, C, R>) -> SyncOutcome`
    - `SyncEnv` holds store, receiver, factory, clock, chat, account, `storage_key_dropped`, emit sink.
    - Steps:
      1. Read `effective_master`. If it is `None` or the key was dropped: `NoKey`.
      2. Get credentials, then the manifest after the stored version (`Same`/`NoManifest` → end).
      3. Read the wanted keys in sequential batches of `MAX_READ_KEYS`.
      4. Under `commit_gate` → persist lock: apply each `Remote`, store `Blocked`, store `StorageStateRecord`, commit. A failure after staging → `end_uncommitted`.
      5. After the commit: emit `ConversationUpdated` for the changed chats that exist.
    - Network only outside the locks. Credentials and the `StorageKey` are dropped when it returns.
  - Driver, in client:
    - one job at a time, debounced 500 ms;
    - triggered by:
      - the first `after_connect` of a session (`storage_ran`);
      - `Receiver::take_storage_wanted()` after an envelope commit, set by `FetchLatest{STORAGE_MANIFEST}` or a `Keys` sync.
    - Outcomes:
      - `NoKey`: `Backoff::reset`, then one `request_sync(Keys)`.
      - `Undecryptable`: sleep `delay_and_increment()` (no lock); set `storage_key_dropped`; if `!is_full()`, `request_sync(Keys)` (storage.preload.ts:1366-1394).
      - Others: nothing more (the next trigger retries).
  - `Keys` sync in receive, only from our phone (background.preload.ts:3815-3876):
    - `master` must be 32 bytes; `accountEntropyPool` must pass `master_from_aep`; otherwise that field is ignored.
    - Write `KeysRecord::V1`.
    - If the effective master changed, reset `StorageStateRecord` to 0.
    - Clear `storage_key_dropped` (the client does this when it takes the flag) and set `storage_wanted`.
    - `mediaRootBackupKey` is ignored.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn first_sync_applies_blocked_whitelisted_hidden()
// manifest v3 with contact A{whitelisted}, contact B{blocked}, contact C{hidden}, group G{whitelisted}:
// A.response==Accept, B blocked, C.removal_stage==JustNotification, G.response==Accept; storage-state v3
#[test] fn same_manifest_204_changes_nothing()
#[test] fn no_manifest_404_writes_nothing_and_uploads_nothing()   // fake host saw no PUT /v1/storage/ or /v1/storage/manifest write
#[test] fn unknown_contact_flags_kept_by_aci_and_used_on_first_message()
#[test] fn decrypt_failure_requests_keys_with_backoff_then_recovers()      // Review Focus 1
// manifest under another key: 1st failure → after 1 s a Keys request; 2nd → 5 s; 3rd → 30 s; 4th → 2 min, no request;
// no flag changed; then a Keys sync with the right master → next sync Done and flags applied
#[test] fn no_key_resets_backoff_and_requests_keys_once()
#[test] fn fetch_latest_storage_manifest_triggers_one_debounced_sync()      // two FetchLatest within 500 ms → one sync
#[test] fn keys_sync_with_new_master_resets_version_and_resyncs()
#[test] fn bad_keys_sync_fields_are_ignored()
#[test] fn sync_runs_once_per_session_not_per_reconnect()
#[test] fn credentials_and_keys_never_reach_the_vault_or_events()
// after a sync: no vault value and no emitted JSON contains the password, master, storage or record bytes
#[test] fn lock_during_sync_applies_nothing()
#[test] fn backoff_matches_desktop()   // 1000,5000,30000,120000,300000,300000; is_full after 4
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core storage_service:: fetch_latest keys_sync sync_runs_once credentials_and_keys lock_during_sync`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. The Keys request goes through `Sender::request_sync`, which takes the ACI lock itself.
- [ ] **Step 4: Run** the step 2 command and the full checks. Expected: PASS.
- [ ] **Step 5: Commit** with the message `core: storage sync at start, on FetchLatest and Keys; Keys request backoff` and the trailers.

### Task 6: Who added us

**Files:**
- Create: `core/src/groups/change.rs`
- Modify:
  - `core/proto/Groups.proto`: vendor from Desktop 2ad75a9 `GroupChange` (1 actions, 2 serverSignature, 3 changeEpoch) and `GroupChange.Actions`, declaring only:
    - 1 `sourceUserId`, 2 `version`;
    - 3 `addMembers` (`AddMemberAction` 1 added, 2 joinFromInviteLink);
    - 18 `promoteMembersPendingAdminApproval` (1 user_id).

    Update the header's line list.
  - `core/src/groups/state.rs`: `GroupState.invited_by: Option<Aci>`, from the `addedByUserId` of our own `membersPendingProfileKey` entry (ACI or PNI). Decrypted with `decrypt_service_id`; a non-ACI or failed decrypt → `None`, never a state error. `Debug` redacted.
  - `core/src/groups/refresh.rs` `fetch_and_store` L434:
    - Pending with `invited_by` → `added_by = invited_by`;
    - `NotMember` → `added_by = None` (Desktop clears it on leave, groups.preload.ts:6020-6023);
    - written in the same commit.
  - `core/src/receive.rs` `note_group` L1698: with `ctx.group_change` set and `ctx.revision` known, `adder_from_change` → store `added_by` (persist lock held).
  - `docs/protocol/signal-facts.md` §7.6.
- Test: `core/src/groups/change.rs` (`#[cfg(test)] mod tests`), `core/src/groups/refresh/tests.rs`, `core/src/receive/tests.rs`

**Interfaces:**
- Consumes: Task 1's `Acceptance.added_by`, `is_trusted_contact`.
- Produces: `pub(crate) fn adder_from_change(server: &ServerPublicParams, secret: &GroupSecretParams, change: &[u8], revision: u32, our_aci: Aci) -> Option<Aci>`
  - `proto::GroupChange` decode, then `server.verify_signature(&change.actions, serverSignature)` (64 bytes). Failure → `None` (groups.preload.ts:3766-3791).
  - Decode `Actions` (zeroized buffer). `version != revision` → `None`.
  - `AddMember` whose decrypted `added.userId == our_aci` → `sourceUserId` decrypted (an ACI). A `PromoteMemberPendingAdminApproval` for our ACI → `our_aci` (groups.preload.ts:5463-5467, 5941-5943).
  - Otherwise `None`. Called with `server_public_params()` and the group's secret params.

- [ ] **Step 1: Write the failing tests.** The test server params are `ServerSecretParams::generate([n; 32])`; changes are signed with `ServerSecretParams::sign`.

```rust
#[test] fn signed_change_adding_us_sets_adder()           // sourceUserId bob → Some(bob)
#[test] fn unsigned_or_forged_group_change_sets_no_adder()   // Review Focus 2: no signature / other server's / one flipped action byte → None;
// end to end: group message from a trusted contact's change with a bad signature → is_accepted(G) == false
#[test] fn link_join_or_approval_sets_ourselves()
#[test] fn change_with_other_version_or_not_about_us_is_ignored()
#[test] fn invite_adder_kept_from_state()                 // refresh: Pending, invited_by alice → added_by alice; alice trusted → accepted
#[test] fn bad_invite_adder_does_not_reject_state()
#[test] fn leaving_clears_adder()                         // 403 → added_by None
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core groups::change invite_adder bad_invite_adder leaving_clears_adder unsigned_or_forged`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces. `addedBy` is never read from an unverified change, and nothing is sent to the group server.
- [ ] **Step 4: Run** the step 2 command and the full checks. Expected: PASS.
- [ ] **Step 5: Commit** with the message `core: adder from invites and verified embedded group changes` and the trailers.

### Task 7: Backup import flags and precedence

**Files:**
- Modify:
  - `core/src/backup/import.rs`: `recipient` L515, `merge_contact`, `merge_group`;
  - `core/src/accept.rs`: `apply_import_contact`, `apply_import_group`;
  - `docs/protocol/signal-facts.md` §7.7.
- Test: `core/src/backup/import_tests.rs`

**Interfaces:**
- Consumes: Task 1's records, Task 2's `Blocked`.
- Produces:
  - `pub(crate) async fn apply_import_contact<B>(store, blocked: &mut Blocked, aci: Option<Aci>, e164: Option<&str>, c: &backup::proto::Contact) -> Result<bool, CoreError>`. Desktop import.preload.ts:1192-1285:
    - `profile_sharing = c.profileSharing`;
    - `visibility`: `HIDDEN` → `JustNotification`, `HIDDEN_MESSAGE_REQUEST` → `MessageRequest`, `VISIBLE` → none;
    - `blocked` → `block_aci` (with an ACI) and the e164 when there is one, `blockedAtTimestamp` (0 = unknown);
    - skipped when the record is `live` (R8). Block-list entries are skipped when `Blocked.live`.
  - `pub(crate) async fn apply_import_group<B>(store, blocked: &mut Blocked, conv_id: &str, group_id: [u8; 32], g: &backup::proto::Group) -> Result<bool, CoreError>`:
    - `profile_sharing = whitelisted`, `response = Some(Accept)` when whitelisted (import.preload.ts:1349-1352);
    - `blocked` → `block_group` (L1465-1471);
    - the same precedence.
  - Written under the importer's persist lock in the frame's batch.
  - A PNI- or phone-only contact with `blocked` and an e164 adds the e164 only.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn import_applies_contact_blocked_profile_sharing_visibility()
#[test] fn import_group_whitelisted_accepts_and_blocked_blocks()
#[test] fn blocked_phone_only_contact_blocks_its_number()
#[test] fn live_flags_win_over_import()          // MRR ACCEPT before import of the same contact with blocked=true → not blocked, Accept kept
#[test] fn storage_after_import_overrides()      // import whitelisted=false, then storage whitelisted → Accept
#[test] fn import_without_flags_writes_no_acceptance_record()
```

- [ ] **Step 2: Run** `cargo test -p signal-web-core import_applies import_group_whitelisted blocked_phone_only live_flags_win storage_after_import import_without_flags`. Expected: FAIL.
- [ ] **Step 3: Implement** the Interfaces.
- [ ] **Step 4: Run** the step 2 command and the full checks. Expected: PASS.
- [ ] **Step 5: Commit** with the message `core: archive import applies block, profile sharing and visibility` and the trailers.
