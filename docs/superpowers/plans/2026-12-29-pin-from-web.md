# Pin and unpin chats from signal-web Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Pin and unpin a chat from signal-web as Signal Desktop does (Android on the phone layout). The change is written to the storage service, so the phone and every linked device follow. The list-load race that made a phone pin "jump back down" is fixed too.

**Architecture:**
- **Core, pure (Task 1):** a wire-level protobuf rewriter.
  - In the ACCOUNT record it rewrites only the `pinnedConversations` (14) entries. Every other byte is copied verbatim and in order: unknown fields, e164-only, PNI, `legacyGroupId` and `releaseNotes` pins.
  - In the manifest it sets the version to v+1 and `sourceDevice` to our device id, and swaps only the ACCOUNT identifier. All other identifiers, fields and `recordIkm` are copied verbatim.
  - The new record is sealed under a new random 16-byte storage id, with the item key the read path derives. The manifest is sealed with the v+1 manifest key. The result is one encoded `WriteOperation`.
- **Core, storage job (Task 2):**
  - `Client::set_pinned` queues a pin job to the storage worker.
  - The worker runs a normal sync, then fetches the latest manifest (it must be the version just applied) and reads its ACCOUNT record. It applies the one change, checks the limit, and sends `PUT /v1/storage/`.
  - On 200 it commits v+1, the new ACCOUNT id and the new pins in one commit. It emits `conversationUpdated`, resets the backoff and sends `FetchLatest{STORAGE_MANIFEST}` to our devices.
  - On 409 it waits 1 s, then 5 s, and starts again from the sync: at most 3 attempts.
- **UI:**
  - The renderer can only ask `{t:"pinChat"|"unpinChat", convId}`.
  - The shell passes on only ids it knows, and the worker calls `setPinned`.
  - A pin shows once the core's `conversationUpdated` arrives (owner: "After it's saved"). A failure comes back as a fixed code and shows a toast.
  - The worker's list load stops undoing updates that arrived during its `await`.

**Tech Stack:** Rust core (prost 0.14, aes-gcm, hkdf/hmac, zeroize, getrandom 0.3), wasm-bindgen, TypeScript worker/shell/renderer, CSS, node tests (linkedom), headless Chrome e2e.

**Spec:** `docs/superpowers/specs/2026-12-29-pin-from-web-design.md`. It is owner-approved, including "Calls made after the builder check" and pin-after-save.

## Global Constraints

- **Security:** maximum security.
  - The renderer gets no new HTML sink. New DOM is built only with `el` / `svgEl` / text nodes; positions are set with `style.setProperty`. `scripts/check-sinks.sh` stays green.
  - Renderer → shell → worker actions are exactly `{t:"pinChat",convId}` and `{t:"unpinChat",convId}`, strictly parsed (`exactKeys`, `LIMITS.id`). The worker → shell → renderer answer is exactly `{t:"pinFailed",convId,pinned,code}`, with `code` from `PIN_ERRORS`.
- **What is written (spec goal 4, anti-goals):** a write changes only `AccountRecord.pinnedConversations` (field 14) of the ACCOUNT record.
  - Every other field of that record, and of the `StorageRecord` around it, keeps its bytes and its order.
  - The manifest keeps every identifier of every type, its `recordIkm` and every unknown field byte for byte. Only the version (→ v+1), `sourceDevice` (→ our device id) and the one ACCOUNT identifier's `raw` change.
  - The `WriteOperation` has exactly one `insertItem` (the new ACCOUNT record), exactly one `deleteKey` (the old ACCOUNT id) and `clearAll` false.
  - A write never creates or changes a master key, storage key or `recordIkm`. Without a manifest (404) or without an ACCOUNT record, nothing is written.
- **Secrets stay `Zeroizing`:** the master key, storage key, item and manifest keys, `recordIkm`, group master keys, credentials, every plaintext (record and manifest) and the encoded request. They are never logged, never in an error, never in `Debug`.
- **Persistent data only in the vault.** The only new persisted values are the existing `client/storage-state` (v+1, the new ACCOUNT id) and `client/storage-pinned`, staged in one commit. No pending-write queue is persisted (spec approach 3 rejected).
- **The core never writes** unless it holds the storage key and a manifest it read in this job. A pin job runs only inside the storage worker's serialized job, under its commit gate, persist lock and aborts: key changed, store wiped, connection ended.
- **Desktop wins:** Signal-Desktop `2ad75a9dd52da7ff64b042232400183c406ed4a3`; Signal-Android `c05596c69b6af86bd7383ff32c30090f6d80d0d2` on the phone layout. Facts go into `docs/protocol/signal-facts.md` as a new **§7.9 Pinning from signal-web**, marked CONFIRMED (file:line) / INFERRED / DIFFERS, and §7.4, §7.5 and §7.8 are amended ("read-only" / "never written" no longer hold).
- **Copy, exactly:**
  - Desktop and tablet: "Pin chat" (`icu:pinConversation`, `_locales/en/messages.json` L706-709) and "Unpin chat" (`icu:unpinConversation`, L710-713).
  - Limit toast: "You can only pin up to 4 chats" (`icu:pinnedConversations--max`, L714-717).
  - Failed write: "An error has occurred" (`icu:Toast--error`, L3415-3418, already `ACTION_TOAST.error`).
  - Desktop header trigger label: "More Info" (`icu:moreInfo`, L1597-1600).
  - Phone (Android `strings.xml`): "Pin" (`ConversationListFragment_pin`, L762) and "Unpin" (`ConversationListFragment_unpin`, L763). Limit: "You can only pin up to 4 chats" (`conversation_list__you_can_only_pin_up_to_d_chats`, L4074).
- **Limit:** `PIN_LIMIT = 4`, Desktop's `getPinnedConversationLimit` default (`ts/util/Conversation.preload.ts` L45-48). **DIFFERS:** signal-web reads no remote config, so `global.pinnedChatLimit` is not read. The limit counts listed pins only (spec).
- **Locks:** lock order keep → aci → gate → read-sync → persist. No network under a lock.
- **Tests:**
  - cargo tests run filtered (`cargo test -p signal-web-core --locked <filter>`). Rust client storage tests run `on_big_stack`, like their neighbours.
  - ui tests run with `--test-concurrency=1`, one Chrome at a time.
  - There is no local `wasm32` target: `core/src/wasm/mod.rs` is checked by CI's wasm job.
- **Checks (repo root), every task:**
  - `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings` plus that task's filtered `cargo test`.
  - When `ui/` changed: `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh`.
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`.
  - When the renderer layout changed: `npm run --prefix ui build && BUNDLE_E2E=1 node --test --test-concurrency=1 scripts/test/renderer-layout.test.mjs`.
- **Commits:** test first, then commit by path (never `git add -A`); never amend or force-push. Trailers:
  - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
  - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`

### Researched values (Desktop `2ad75a9d`, Android `c05596c6`, read 2026-12-29 from raw.githubusercontent.com)

| Value | Source |
|---|---|
| `WriteOperation { StorageManifest manifest = 1; repeated StorageItem insertItem = 2; repeated bytes deleteKey = 3; bool clearAll = 4; }` | `protos/SignalStorage.proto` L34-39 |
| `ManifestRecord.sourceDevice = 3` (uint32), declared between `version` 1 and `identifiers` 2 | `protos/SignalStorage.proto` L67 |
| Write call: `PUT` on `storageModify: 'v1/storage/'` (trailing slash), `application/x-protobuf`, storage credentials; "If we run into a conflict, the current manifest is returned" | `ts/textsecure/WebAPI.preload.ts` L871, L2264-2280 (comment L2276-2277) |
| A changed record goes under a **new** id, and the old id is deleted ("create it under a new key and delete the existing key"). Ids are 16 random bytes | `ts/services/storage.preload.ts` L262-285 (L282), `generateStorageID` L207-209 |
| Record sealing: item key from `storageKey` + `recordIkm` + id (`deriveStorageItemKey`). `encryptProfile` = random 12-byte iv ‖ AES-GCM | `storage.preload.ts` `encryptRecord` L176-205; `ts/Crypto.node.ts` L613-626 |
| `recordIkm` kept from the previous manifest; a new one only for a new manifest | `storage.preload.ts` L1176-1188 |
| Manifest: `version`, `sourceDevice: itemStorage.user.getDeviceId() ?? 0`, identifiers, `recordIkm`, sealed with the manifest key of `version` | `storage.preload.ts` `encryptManifest` L1244-1260 (L1246) |
| Upload: `WriteOperation{manifest, insertItem, deleteKey, clearAll}`. On 200: `manifestVersion = version`, `conflictBackOff.reset()`, `backOff.reset()`, then `FetchLatest` sync message when `doWeHaveOtherDevices()` | `storage.preload.ts` `uploadManifest` L1275-1352 (L1298-1305, L1345-1351) |
| `FetchLatest{type: STORAGE_MANIFEST}` in a padded sync message to our own ACI | `ts/textsecure/SendMessage.preload.ts` L1828-1850 |
| `upload()`: no storage key → `backOff.reset()` + `Request{KEYS}`, no write (L3007-3018). A **sync runs first** (L3040-3056). `version = manifestVersion + 1` (L3058). On 409: `sleep(conflictBackOff.getAndIncrement())`, then a sync job that uploads again (L3080-3090) | `storage.preload.ts` L2992-3100 |
| Conflict bound: `conflictBackOff = [1 s, 5 s, 30 s]`. `uploadManifest` gives up when `isFull()` (index 2), so there are at most 3 attempts, with waits of 1 s and 5 s | `storage.preload.ts` L170-174, L1325-1338; `ts/util/BackOff.std.ts` L66-73, L82-84 |
| Upload job debounced 500 ms, run in `storageJobQueue` (serialized with syncs) | `storage.preload.ts` L3264-3289 |
| Pin order: `pin()` adds the id to the end of `pinnedConversationIds` (a `Set`); `unpin()` deletes it, keeping the others' order | `ts/models/conversations.preload.ts` L6282-6330 |
| Limit: `setPinned(id, true)` with `pinnedConversationIds.length >= getPinnedConversationLimit()` → toast `PinnedConversationsFull`, nothing pinned; unpin always works | `ts/state/ducks/conversations.preload.ts` L1831-1861; `ts/components/ToastManager.dom.tsx` L847-857 |
| How Desktop writes pins: contact = `{serviceIdBinary, serviceId: null, e164}`; GV2 = `groupMasterKey`; GV1 = `legacyGroupId`; Signal chat = `releaseNotes: {}`. Unresolved ids are dropped | `ts/services/storageRecordOps.preload.ts` `toAccountRecord` L440, L498-557 |
| Header menu: Pin/Unpin (symbols `pin` / `pin-slash`) after "Mark as unread", before Archive, only in the `acceptedMessageRequest` branch. Trigger: `AxoIconButton symbol="more"`, label `icu:moreInfo` | `ts/components/conversation/ConversationHeader.dom.tsx` L402-411, L793, L827, L906-917 |
| Chat-list context menu (right-click on a row, `AxoContextMenu`): mark read/unread, then **Pin chat / Unpin chat**, then mute, folders, archive, delete. There is no acceptance or block check, so every listed row gets it | `ts/components/leftPane/LeftPaneConversationListItemContextMenu.dom.tsx` L161-191; `ts/state/smart/LeftPaneConversationListItemContextMenu.preload.tsx` L49-61, L99-100; `ts/components/conversationList/BaseConversationListItem.dom.tsx` L313-318; `ts/state/smart/LeftPane.preload.tsx` L139-142 |
| Android long press on a row: a **popup context menu** (`SignalContextMenu`, anchored to the row, offset 12 dp). It lists Mark read/unread, **Pin / Unpin** (`symbol_pin_24` / `symbol_pin_slash_24`), Mute, Select, folder, Archive, Delete. The selection action bar comes only after "Select" | `conversationlist/ConversationListFragment.java` L1418-1420, L1422-1455, L1488-1492; multi-select bar L1575-1600 |
| Android limit: `toPin.size() + pinnedCount > pinnedChatLimit` → snackbar, nothing pinned | `ConversationListFragment.java` L1283-1300 |
| Android's conversation ⋮ menu has no pin entry | `conversation/ConversationOptionsMenu.kt` (no "pin" at `c05596c6`) |

Not verified here, and needed by nobody: whether Desktop can reorder pins by dragging (a spec non-goal).

## Review Focus

- **The phone changed another ACCOUNT field between our read and our write:**
  - Example: the profile name or a setting changed on the phone.
  - The 409 retry must rebuild from the phone's new record, never resend our older copy. A later sync must show the phone's field and our pin together.
  - (Task 2 `conflict_keeps_the_phones_newer_account_fields`.)
- **Two quick requests, or pin then unpin of the same chat:**
  - They run one after another, in the order asked.
  - The account ends in the last request's state, with no pin lost and no second write for a request that is already true.
  - The worker drops a second request for a chat whose request is still in flight.
  - (Task 2 `queued_changes_run_in_order`, Task 3 `a_second_pin_request_while_one_runs_is_dropped`.)
- **The connection ends or the vault locks mid-write:**
  - The UI gets a failure, never a hang. Nothing local is committed.
  - A write the server took is picked up by the next sync.
  - (Task 2 `connection_end_during_the_write_fails_and_commits_nothing`, `lock_during_the_pin_job_answers_locked`; Task 3 `pin_answer_after_lock_is_dropped`.)
- **A record or manifest the rewriter cannot read exactly:**
  - Examples: groups wire types 3/4, a truncated varint, two `account` fields, no ACCOUNT identifier.
  - The write is refused and nothing is sent. It is never "fixed" by re-encoding.
  - (Task 1 `malformed_wire_is_refused`, Task 2 `no_account_record_refuses_without_writing`.)
- **A chat hidden during the list load:**
  - Example: deleted on the phone while the list is read.
  - It must not come back from the older list, just as a pin must not be undone.
  - (Task 4 `a_chat_hidden_during_the_list_load_stays_removed`.)

---

### Task 1: Core — wire-level rewrite of the ACCOUNT record and the manifest, and sealing

**Files:**
- Modify: `core/proto/SignalStorage.proto` (add `WriteOperation`, Desktop L34-39; update the header comment)
- Create: `core/src/storage_service/wire.rs`, `core/src/storage_service/write.rs`
- Modify: `core/src/storage_service/mod.rs` (modules, module docs: the one write), `core/src/storage_service/keys.rs` (`seal`), `core/src/storage_service/records.rs` (`aci_from` → `pub(super)`)
- Test: `core/src/storage_service/tests.rs`
- Docs: `docs/protocol/signal-facts.md` new §7.9, the "write format" bullets

**Interfaces:**
- Consumes: `StorageKey::{manifest_key, item_key}`, `records::{aci_from, is_reserved, MAX_STORAGE_RECORDS, ManifestError}`, `pinned::MAX_PINNED`, `receive::group_conversation_id`.
- Produces:
  - `keys::seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8>`: iv from `getrandom03::fill` (12 bytes) ‖ ct ‖ tag. Also `keys::seal_with_iv(key: &[u8; 32], iv: &[u8; 12], plain: &[u8]) -> Vec<u8>` (`pub(super)`, `seal`'s body and tests).
  - `wire::Field<'a> { number: u32, wire: u8, bytes: &'a [u8], payload: &'a [u8] }`. `bytes` is the whole field (tag included); `payload` is the value bytes (for LEN, without its length).
  - `wire::fields(buf: &[u8]) -> Result<Vec<Field<'_>>, WireError>`. Accepted: wire types 0, 1, 2 and 5. A varint has at most 10 bytes. Field numbers run 1..=536_870_911. A length must fit the buffer. Anything else is `WireError` (a unit struct).
  - `wire::varint_field(number: u32, v: u64) -> Vec<u8>`; `wire::len_field(number: u32, payload: &[u8]) -> Zeroizing<Vec<u8>>`.
  - `write::PIN_LIMIT: usize = 4`.
  - `write::WriteError { Malformed, NoAccount }` (`Debug, Clone, Copy, PartialEq, Eq`; it carries nothing).
  - `write::PinTarget { Contact(Aci), Group(Zeroizing<[u8; 32]>) }` with `fn conv_id(&self) -> String`. `Debug` is redacted.
  - `write::PinChange { Pin(PinTarget), Unpin(String) }` with `fn conv_id(&self) -> String`. `Debug` is redacted.
  - `write::record_pins(record: &[u8]) -> Result<Vec<String>, WriteError>`: `record` is the `StorageRecord` plaintext. The result is the ids in order, with the rules of `records::pinned_ids`: distinct, at most `MAX_PINNED`, keys wiped.
  - `write::rewrite_pins(record: &[u8], change: &PinChange) -> Result<Option<Zeroizing<Vec<u8>>>, WriteError>`: `None` when nothing changes.
  - `write::OpenedManifest { version: u64, plain: Zeroizing<Vec<u8>>, account: Option<Vec<u8>>, record_ikm: Option<Zeroizing<Vec<u8>>>, raws: BTreeSet<Vec<u8>> }` (redacted `Debug`).
  - `write::open_manifest(key: &StorageKey, m: &proto::StorageManifest) -> Result<OpenedManifest, ManifestError>`.
  - `write::rewrite_manifest(plain: &[u8], version: u64, old_account: &[u8], new_account: &[u8], source_device: u32) -> Result<Zeroizing<Vec<u8>>, WriteError>`.
  - `write::new_storage_id(taken: &BTreeSet<Vec<u8>>) -> Vec<u8>`.
  - `write::PreparedWrite { version: u64, new_account: Vec<u8>, record: Zeroizing<Vec<u8>>, body: Zeroizing<Vec<u8>> }` (redacted `Debug`).
  - `write::prepare_write(key: &StorageKey, m: &OpenedManifest, record: Zeroizing<Vec<u8>>, source_device: u32) -> Result<PreparedWrite, WriteError>`.

Rules the tests pin (each copied into the item's doc comment):
- **`rewrite_pins`:**
  - The `StorageRecord` must hold exactly one field 4 of wire type LEN, else `Malformed`. Its other fields are copied verbatim.
  - Inside the `AccountRecord`, every field other than 14 is copied verbatim, in order.
  - **Unpin X** removes, in place, every field-14 entry that resolves to X (both ACI spellings, duplicates). It is `None` when there is none.
  - **Pin X** is `None` when an entry already resolves to X. Otherwise one new entry goes right after the last existing field-14 entry, or at the end of the AccountRecord when there is none.
  - A new contact entry is `len_field(14, len_field(1, len_field(3, uuid16)))`: `serviceIdBinary` only. **DIFFERS:** Desktop also writes the contact's `e164` (storageRecordOps L515-527), which signal-web never knows.
  - A new group entry is `len_field(14, len_field(4, key32))`.
  - Entries that resolve to nothing (e164-only, PNI, `legacyGroupId`, `releaseNotes`, a bad key) are never touched. **DIFFERS:** Desktop rebuilds the list from its resolved ids (L498-557); signal-web cannot resolve them, so it keeps them.
  - The AccountRecord's length prefix and the StorageRecord are re-encoded around the copied bytes only.
- **`rewrite_manifest`:**
  - Field 1 (varint) must appear exactly once and is replaced in place by `varint_field(1, version)`.
  - Field 3 (sourceDevice, varint) is replaced in place when present (at most once). When absent, it is inserted right after field 1.
  - Of the field-2 identifiers, the first whose inner type (field 2) is 4 and whose `raw` (field 1) equals `old_account` gets its field 1 replaced by `new_account` in place; its other inner fields are kept. No such identifier → `NoAccount`.
  - Every other field, `recordIkm` (4) and unknown fields included, is copied verbatim.
- **`open_manifest`:**
  - Opening and version checks as `decode_manifest`, without the staleness check: inner version ≠ outer, or more than `MAX_STORAGE_RECORDS` identifiers → `Malformed`.
  - `account` is the first non-empty ACCOUNT raw.
  - `raws` holds every identifier's raw, for the collision check.
- **`new_storage_id`:** 16 bytes from `getrandom03::fill`, drawn again while in `taken`.
- **`prepare_write`:**
  - It needs `m.account` (else `NoAccount`).
  - Version = `m.version + 1` (`checked_add`, else `Malformed`).
  - It draws `new_account`, seals `record` with `key.item_key(&new_account, m.record_ikm)`, rewrites and seals the manifest with `key.manifest_key(version)`, and encodes `proto::WriteOperation { manifest: Some(StorageManifest{version, value}), insert_item: vec![item], delete_key: vec![old], clear_all: false }` into a `Zeroizing` buffer.

- [ ] **Step 1: Write the failing tests** in `core/src/storage_service/tests.rs`. Use the existing `varint` / `len_field` / `raw_pin` helpers. Build every fixture from hand-encoded parts, so the expected bytes are `parts` with entries removed or inserted.
  - **`account_round_trip_keeps_every_other_byte`.** The fixture `ACCOUNT_PARTS` is a `StorageRecord` = `len_field(4, account)` followed by an unknown wrapper field `len_field(9, b"w")`. `account` concatenates, in this order:
    - `len_field(1, [0x11; 32])` (profileKey);
    - `len_field(2, b"Given")`;
    - pin A as binary ACI;
    - `varint_field(8, 1)` (typingIndicators);
    - an e164-only pin `raw_pin(1, &len_field(2, b"+4915112345678"))`;
    - a PNI pin `raw_pin(1, &len_field(1, b"PNI:<uuid>"))`;
    - a `legacyGroupId` pin `raw_pin(3, &[0x22; 16])`;
    - a `releaseNotes` pin `raw_pin(5, &[])`;
    - pin A again as its string;
    - group pin G;
    - a fixed32 `[0x5d, 1, 2, 3, 4]` (field 11);
    - a fixed64 field 12;
    - an unknown `len_field(999, b"future")`.

    Assertions:
    - `record_pins` → `[A, G]`.
    - `rewrite_pins(Unpin(A))` → the same parts without both A entries, byte for byte.
    - `rewrite_pins(Pin(B))` → B's entry inserted right after G's entry, everything else identical.
    - `rewrite_pins(Pin(A))` and `rewrite_pins(Unpin(C))` → `None`.
    - Decoding the Pin(B) result with the trimmed proto gives `typing_indicators == true` and pins `[A, G, B]`.
  - **`account_without_pins_appends_at_the_end`:** a record with fields 1 and 8 only. Pin(G) appends the group entry after field 8. Unpin(anything) → `None`.
  - **`new_pin_entries_are_desktops_shape`:** the contact entry bytes equal `len_field(14, len_field(1, len_field(3, uuid16)))` (no serviceId string, no e164). The group entry is `len_field(14, len_field(4, key))`.
  - **`manifest_rewrite_keeps_all_identifiers_and_fields`.** The fixture manifest plaintext is:
    - `varint_field(1, 5)`;
    - `varint_field(3, 1)` (the phone's sourceDevice);
    - one identifier of every type 0..=11 plus type 99, as `len_field(2, len_field(1, raw) ‖ varint_field(2, ty))`;
    - the ACCOUNT identifier with an extra unknown inner field 7;
    - a second ACCOUNT identifier;
    - `len_field(4, IKM)`;
    - an unknown `len_field(15, b"x")`.

    `rewrite_manifest(plain, 6, old, new, 3)` equals the same bytes with the version varint 6, sourceDevice 3, and only the first ACCOUNT identifier's raw swapped (its field 7 kept).

    The same input without field 3 gets `varint_field(3, 3)` right after field 1. A wrong `old_account` → `Err(NoAccount)`.
  - **`malformed_wire_is_refused`:** `fields` and both rewriters return `Err` for:
    - a truncated varint;
    - an 11-byte varint;
    - a length past the end;
    - wire type 3, 4, 6 or 7;
    - field number 0;
    - a StorageRecord with two field-4 entries or none;
    - a manifest with two version fields.
  - **`seal_matches_the_node_vector_and_opens`:** `seal_with_iv(&unhex(ITEM_KEY_HKDF), &[0x04; 12], &unhex(RECORD_PLAINTEXT))` == `unhex(RECORD_SEALED)` (the `scripts/storage-vectors.mjs` vector, sealed with the HKDF item key and iv `[0x04; 12]`, L19 and L51-52). `open(key, &seal(key, p)) == p`, and two `seal`s differ.
  - **`prepare_write_builds_one_insert_one_delete`:**
    - The `WriteOperation` decodes to version v+1, one insert whose key is not in `raws` and is 16 bytes, `delete_key == [old]` and `clear_all == false`.
    - The insert opens with `item_key(new, ikm)` to exactly `record`.
    - The manifest opens with `manifest_key(v+1)` to exactly `rewrite_manifest(...)`.
    - Without `recordIkm` the legacy item key is used.
    - No ACCOUNT → `Err(NoAccount)`.
  - **`write_types_debug_and_errors_carry_no_secrets`:**
    - `format!("{:?}")` of `PinTarget`, `PinChange`, `OpenedManifest`, `PreparedWrite` and `WriteError` contains no hex or base64 of any key, id, raw or ACI used. This extends `errors_and_debug_carry_no_ids_keys_or_bodies`.
    - The group master key of a resolved, skipped or duplicate entry is not left in the decoded proto (`keys_wiped`-style check inside `record_pins`).
- [ ] **Step 2: Run them and see them fail.** `cargo test -p signal-web-core --locked storage_service::tests` → compile errors (`write` not defined).
- [ ] **Step 3: Implement** `wire.rs`, `write.rs`, `keys::seal` / `seal_with_iv` and the `WriteOperation` proto, with the signatures and rules above.
  - Resolve one entry by prost-decoding just that entry's payload as `PinnedConversation`, with the `pinned_ids` rule. Zeroize `groupMasterKey` in every decoded entry. Copy a 32-byte key through `Zeroizing<[u8; 32]>` only.
  - Build every output buffer as `Zeroizing<Vec<u8>>`.
  - Make `records::aci_from` `pub(super)`.
  - Update `mod.rs` docs: "one write: the pin list" instead of "Nothing here writes".
- [ ] **Step 4: Run them and see them pass.** Same command → PASS; then `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings`.
- [ ] **Step 5: Facts.** Add §7.9 "Pinning from signal-web" to `signal-facts.md` with the CONFIRMED rows for the proto, the new-id + delete rule, sealing, `recordIkm` kept, `sourceDevice` and `toAccountRecord`, plus the two DIFFERS above. Mark the wire rules (placement, refusal of unreadable wire) as INFERRED (signal-web's own, for byte fidelity).
- [ ] **Step 6: Commit.** `git add core/proto/SignalStorage.proto core/src/storage_service/{wire,write,keys,records,mod,tests}.rs docs/protocol/signal-facts.md && git commit` with the message `core: wire-level pin rewrite of the ACCOUNT record and manifest (pin from web Task 1)` and the trailers.

### Task 2: Core — the pin job in the storage worker, `PUT /v1/storage/`, 409 retry, local commit

**Files:**
- Modify: `core/src/storage_service/http.rs` (`write_items`), `core/src/storage_service/sync.rs` (`run_pin`), `core/src/client.rs` (Session fields, `set_pinned`, `storage_worker`, `PIN_ERRORS`, `pin_error_text`), `core/src/send.rs` (`send_fetch_latest`)
- Test: `core/src/client/tests.rs` (fake `PUT /v1/storage/`), `core/src/client/tests/storage.rs`, `core/src/storage_service/tests.rs` (HTTP shape)
- Docs: `signal-facts.md` §7.4 / §7.5 / §7.8 amendments, §7.9 job bullets; `core/src/storage_service/http.rs` module docs

**Interfaces:**
- Consumes: everything Task 1 produces; `sync::{run_sync, SyncEnv, SyncOutcome, emit_changed, Changed, store_state, load_state}`; `pinned::{load_pinned, store_pinned, pin_index}`; `receive::get_group`; `Sender::request_sync`.
- Produces:
  - `http::WRITE_PATH: &str = "/v1/storage/"` and `http::WriteAnswer { Written, Conflict }`.
  - `http::write_items(factory, clock, creds, body: &[u8]) -> Result<WriteAnswer, CoreError>` and `write_items_with(roots, ...)`:
    - 200 → `Written`. Verify in Task 2: what status range Desktop's `_ajax` treats as success (`WebAPI.preload.ts`). Accept exactly that range.
    - 409 → `Conflict`; its body (the current manifest) is read up to `MAX_MANIFEST_BYTES` and dropped.
    - Anything else → `Network("storage: HTTP {s}")`.
  - `sync::PIN_ATTEMPTS: usize = 3` and `sync::CONFLICT_WAIT_MS: [u64; 2] = [1_000, 5_000]`.
  - `sync::PinResult { Written, Unchanged, Full, Unavailable, Failed }`.
  - `sync::PinRun { sync: SyncOutcome, result: PinResult }`: `sync` is the last sync's outcome, for the worker's existing bookkeeping.
  - `sync::run_pin<B, F, C, R>(s: &SyncEnv<'_, B, F, C, R>, change: &PinChange, device_id: u32) -> PinRun`.
  - `Sender::send_fetch_latest(&self, kind: sp::sync_message::fetch_latest::Type, now_ms: u64) -> Result<(), CoreError>`: `request_sync`'s shape with `Content::FetchLatest`.
  - `client::PIN_ERRORS: [&str; 4] = ["full", "unavailable", "locked", "failed"]` and `client::pin_error_text(e: &CoreError) -> &'static str`.
  - `Client::set_pinned(&self, conv_id: &str, pinned: bool) -> Result<(), CoreError>`.

Behaviour:
- **`run_pin`:** for attempt in 0..`PIN_ATTEMPTS`:
  - It runs `run_sync`. `Done`/`Same` go on. `NoKey` → `Unavailable`. `NoManifest` → `Unavailable` (nothing is created). `Undecryptable` → `Failed`. `Failed` → `Failed`.
  - It loads the effective master key (none or dropped → `Unavailable`), fresh credentials, and the latest manifest (`fetch_manifest(…, 0)`), all under `unless_stopped(…, s.ended)`.
  - `open_manifest` (`Undecryptable` → a sync outcome `Undecryptable`, result `Failed`). Its version > the stored version → conflict. Its version < the stored version → `Failed`.
  - It reads `[account]` (none → `Unavailable`) and opens that one item. A missing item → `Unavailable`. An item that does not open → `Undecryptable`/`Failed`.
  - Limit: on Pin X when `record_pins` does not contain X, count the listed ids: every ACI, and a `g:` id only when `get_group` finds a record. A count ≥ `PIN_LIMIT` → `Full`.
  - `rewrite_pins` → `None` → `Unchanged`.
  - `prepare_write` → `write_items`. On `Conflict`, unless this is the last attempt, `sleep_ms(CONFLICT_WAIT_MS[attempt])` under `unless_stopped`, then start again. After the last attempt → `Failed` (Desktop gives up silently; signal-web shows the error toast).
  - On `Written`, under the gate and the persist lock: wiped, uncommitted or the master key changed → nothing local, `Written` anyway (the next sync applies v+1). Else stage `store_pinned(record_pins(&prepared.record))` when it changed, and `store_state(version, Some(&new_account))`, then `commit_held`. A failure after staging → `end_uncommitted`, `Failed`.
  - Then `emit_changed` for the chats whose index changed, with the old pins.
  - No step holds a lock across the network.
- **Session:**
  - New fields: `pin_jobs: RefCell<VecDeque<PinJob>>` (bounded by `PIN_QUEUE_MAX = 8`) and `storage_up: Cell<bool>`, true while `storage_worker` runs.
  - `PinJob { change: PinChange, reply: oneshot::Sender<Result<(), CoreError>> }`, with a redacted `Debug`.
- **`set_pinned`:**
  - `session()?` gives `locked`.
  - Pin target: `is_pin_id` ACI → `PinTarget::Contact`. A `g:` id needs a stored group record whose key gives this id → `PinTarget::Group(key)`. Anything else → `Failed`, with nothing queued.
  - Unpin takes any `is_pin_id`.
  - With no storage worker up (not connected) → `unavailable`; with the queue full → `failed`.
  - Otherwise it pushes the job, calls `want_storage()`, awaits the reply, and maps a dropped sender to `locked`.
- **`storage_worker`:**
  - A queued pin job runs at the next turn of the loop without the 500 ms debounce. Its first step is the sync, so it clears `storage_pending`.
  - Its `PinRun.sync` goes through the same outcome handling as a plain sync. Move the existing `match` into `fn after_sync(&self, s, sink, outcome, keys_seen, ended)`.
  - On `Written`: `storage_backoff.reset()`, then `send_fetch_latest(StorageManifest)` (a failure is dropped).
  - When the worker returns, every queued job is answered `Unavailable`, and `storage_up` is set false.
- **The fake storage host** (`client/tests.rs` `StorageWorld`):
  - New fields: `writes: RefCell<Vec<proto::WriteOperation>>` and `before_write: RefCell<Option<Box<dyn Fn(&World)>>>` (taken and run once, before answering: the phone writes in between).
  - Handler for `("PUT", "/v1/storage/")`: decode the op and log it. If `op.manifest.version != current + 1` → 409 with the current manifest. Else remove the `delete_key` items, insert the `insert_item`s and set the manifest → 200 with an empty body.

- [ ] **Step 1: Write the failing tests** in `core/src/client/tests/storage.rs`, each `on_big_stack`. They use `publish` with a new `Rec::RawAccount(Vec<u8>)` (the Task 1 `ACCOUNT_PARTS` plaintext) and `c.client.set_pinned` driven on `c.pool`.
  - **`pin_writes_v_plus_one_and_keeps_every_other_record`:**
    - Publish v5 with a contact, a group and the raw account.
    - `set_pinned(B, true)` → `Ok`. `storage_lines()` == `GET /v1/storage/manifest/version/5`, `GET /v1/storage/manifest`, `PUT /v1/storage/read`, `PUT /v1/storage/`.
    - The one write opens: version 6; identifiers = v5's with only the ACCOUNT raw swapped; `sourceDevice` = our `account.device_id`; `recordIkm` = IKM; the insert's plaintext = Task 1's expected Pin(B) bytes; `delete_key == [old]`.
    - Afterwards: `c.version() == Some(6)`, the stored pins end with B, one `ConversationUpdated` for B, and one `FetchLatest{STORAGE_MANIFEST}` sync to our own ACI.
  - **`unpin_removes_both_spellings_and_keeps_unresolved`:** `set_pinned(A, false)`. The insert equals Task 1's expected Unpin(A) bytes. A gets `ConversationUpdated` (placeholder `hidden` if it has no conversation).
  - **`conflict_keeps_the_phones_newer_account_fields`:**
    - `before_write` publishes v6, whose account changes field 2 (`b"Renamed"`) and pins Z. The first PUT answers 409.
    - After `CONFLICT_WAIT_MS[0]` on the `FakeClock`, the second attempt syncs v6 and writes v7.
    - The v7 insert holds `b"Renamed"`, Z and B. `c.version() == Some(7)`.
  - **`three_conflicts_give_up`:** `before_write` re-arms itself to bump the version each time. 3 PUTs, waits of 1 000 and 5 000 ms. `Err` with `pin_error_text == "failed"`. The version is what the last sync applied, and no pin is added.
  - **`pin_limit_counts_listed_pins_only`:**
    - 4 contact pins → `set_pinned(E, true)` is `"full"`, with no PUT.
    - 3 contact pins plus one `g:` pin with no group record → `Ok`.
    - Unpin with 4 pins → `Ok`.
  - **`already_pinned_or_not_pinned_writes_nothing`:** `Ok`, with no PUT and no version change.
  - **`no_key_or_no_manifest_refuses_without_writing`:**
    - No master key → `"unavailable"` and one `Request{KEYS}`.
    - Key dropped → `"unavailable"`.
    - 404 manifest → `"unavailable"`.
    - No PUT in any of them.
  - **`no_account_record_refuses_without_writing`:** a manifest without an ACCOUNT identifier, and one whose ACCOUNT item is missing → `"unavailable"`, no PUT.
  - **`queued_changes_run_in_order`:** `set_pinned(B, true)` and `set_pinned(B, false)` started together → two PUTs, in that order. The final stored pins have no B, and the version is +2.
  - **`connection_end_during_the_write_fails_and_commits_nothing`:** gate the PUT, then end the connection → `"unavailable"` or `"failed"` (assert one of these two). The vault ops count is unchanged.
  - **`lock_during_the_pin_job_answers_locked`:** lock while the read is gated → `"locked"`.
  - **`write_after_a_key_change_commits_nothing_locally`:** a `Keys` sync with a new master lands while the PUT is gated → `Ok`, the stored version is unchanged, and the next sync (new key) runs.
  - **`pin_success_resets_the_backoff`:** set one backoff step, pin → `storage_backoff` is reset.
  - **`pin_keys_never_reach_the_vault_or_events`:** extend `credentials_and_keys_never_reach_the_vault_or_events` with a pin, a group pin and a 409 round. No credentials, master/storage/item key, `recordIkm` or group master key bytes appear in any vault write, event JSON or error text.
  - In `storage_service/tests.rs`: **`write_request_shape`** checks `PUT /v1/storage/ HTTP/1.1`, Basic auth, protobuf content type, 200 → `Written`, 409 → `Conflict`, 500 → `Network("storage: HTTP 500")`, and a missing `x-signal-timestamp` → network error.
- [ ] **Step 2: Run them and see them fail.** `cargo test -p signal-web-core --locked client::tests::storage storage_service::tests::write_request_shape` → FAIL (compile errors).
- [ ] **Step 3: Implement** `write_items`, `run_pin`, `send_fetch_latest`, the Session fields, `set_pinned`, `PIN_ERRORS` / `pin_error_text` (`decline_error_text`'s pattern, fixed internal messages `"pin: full"` / `"pin: unavailable"`), the worker changes and the fake host, as specified above.
- [ ] **Step 4: Run them and see them pass.** Same filters → PASS. Then the neighbours: `cargo test -p signal-web-core --locked client::tests storage_service` → PASS. Then fmt and clippy.
- [ ] **Step 5: Facts and docs.**
  - §7.4: "Records read" also notes the raw ACCOUNT record read by a pin job.
  - §7.5: replace "Never written" with the write: one write kind, the pin list; the backoff is reset by a successful write (CONFIRMED L1345-1347).
  - §7.8: drop "read-only: signal-web never pins" and point to §7.9.
  - §7.9: add the job bullets: sync first; the latest manifest must equal the applied version; 409 → 1 s / 5 s, 3 attempts (**DIFFERS:** per job, where Desktop's `conflictBackOff` persists until a success, and a give-up shows the error toast); `FetchLatest` after success; no key → `Request{KEYS}`; 404 → nothing created.
  - Update the `http.rs` and `sync.rs` module docs.
- [ ] **Step 6: Commit** by path (`core/src/storage_service/{http,sync,tests}.rs core/src/client.rs core/src/client/tests.rs core/src/client/tests/storage.rs core/src/send.rs docs/protocol/signal-facts.md`) with the message `core: pin job in the storage worker, PUT /v1/storage/, 409 retry (pin from web Task 2)`.

### Task 3: wasm export and the worker / shell protocol

**Files:**
- Modify: `core/src/wasm/mod.rs`, `ui/src/core/signal_web_core.d.ts`, `ui/src/protocol.ts`, `ui/src/worker-logic.ts`, `ui/src/shell-app.ts`
- Test: `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs`, `ui/test/shell.test.mjs`

**Interfaces:**
- Consumes: `Client::set_pinned`, `pin_error_text`, `PIN_ERRORS` (Task 2).
- Produces:
  - wasm `#[wasm_bindgen(js_name = setPinned)] pub fn set_pinned(&self, conv_id: String, pinned: bool) -> Promise`. It resolves `null` and rejects `js_sys::Error::new(pin_error_text(&e))`. Its doc names the four strings.
  - d.ts: `setPinned(convId: string, pinned: boolean): Promise<null>`.
  - `protocol.ts`:
    - `export const PIN_ERRORS = ["full", "unavailable", "locked", "failed"] as const`, `export type PinError`, `export const PIN_LIMIT = 4`.
    - `RendererAction` and `ShellCommand` gain `{ t: "pinChat"; convId: string } | { t: "unpinChat"; convId: string }`, parsed by `pinOf(o)` (exactly `t`, `convId`).
    - `WorkerEvent` and `ViewUpdate` gain `{ t: "pinFailed"; convId: string; pinned: boolean; code: PinError }` (exact keys, `pinned` a boolean).
  - `worker-logic.ts`: `CoreClient.setPinned(convId: string, pinned: boolean): Promise<null>`, `pinError(e: unknown): PinError` (anything else → `"failed"`), and commands `pinChat` / `unpinChat`.

Behaviour:
- **Worker:**
  - No client → `pinFailed` `locked`.
  - A chat with a request in flight in this generation → dropped, with no post: `pinsInFlight: Set<string>`, cleared per generation.
  - Otherwise `await c.setPinned(convId, t === "pinChat")`. Success posts nothing (the core's `conversationUpdated` shows the pin). A failure posts `pinFailed` only if `gen === generation`.
- **Shell:** `pinChat` / `unpinChat` go to the worker only on the chats screen and for `known.has(convId)`. `pinFailed` goes to the renderer only on the chats screen for a known chat.

- [ ] **Step 1: Write the failing tests.**
  - `protocol.test.mjs` **`pin_actions_and_answers_are_strict`:**
    - `{t:"pinChat",convId:"a"}` and `unpinChat` parse as renderer actions and as shell commands.
    - Rejected: extra keys, a missing or over-long `convId`, `pinned` on an action.
    - `pinFailed` parses only with `pinned` a boolean and `code` in `PIN_ERRORS`; `{code:"busy"}` and `{pinned:1}` are rejected.
  - `worker.test.mjs`:
    - **`pin_goes_to_the_core_and_fails_with_fixed_codes`:** `fakeCore` gets `setPinned` recording calls. `pinChat` gives `setPinned("a", true)`; `unpinChat` gives `("a", false)`. Rejections `"full"`, `"unavailable"`, `"locked"` and `new Error("x")` become `pinFailed` with `full`/`unavailable`/`locked`/`failed` and the right `pinned`. Success posts nothing.
    - **`a_second_pin_request_while_one_runs_is_dropped`:** with an unanswered `setPinned`, a second `pinChat` "a" makes no second call. After it answers, the next one is called.
    - **`pin_answer_after_lock_is_dropped`:** lock before the answer → no `pinFailed` posted.
  - `shell.test.mjs` **`pin_actions_only_for_known_chats_on_the_chats_screen`:**
    - Known "a" → forwarded. A stranger → nothing; malformed → nothing; off the chats screen → nothing.
    - `pinFailed` for "a" → posted to the renderer; for a stranger → not.
- [ ] **Step 2: Run them and see them fail.** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/worker.test.mjs ui/test/shell.test.mjs` → FAIL. (`abcdd35`'s test also still fails; Task 4 fixes it.)
- [ ] **Step 3: Implement** the export, d.ts, parsers, worker and shell handling above, in `declineCall`'s style: protocol.ts L2370-2375, L2612-2617, L2811-2812, L3200-3201; shell-app.ts L1451-1454, L1798-1802; worker-logic.ts L1947-1962.
- [ ] **Step 4: Run them and see them pass.** Same command → the new tests PASS. Then the full ui command, `scripts/check-sinks.sh`, and web+scripts. `cargo clippy` (wasm is CI's).
- [ ] **Step 5: Commit** by path with the message `ui+wasm: setPinned, pinChat/unpinChat, pinFailed (pin from web Task 3)`.

### Task 4: The worker's list load keeps updates that arrive during it

**Files:**
- Modify: `ui/src/worker-logic.ts` (`loadConversations` L1131-1144, `onCoreEvent` L846-859)
- Test: `ui/test/worker.test.mjs` (the committed `a_conversation_update_during_the_list_load_is_not_undone_by_the_older_list`, plus one new test)

**Interfaces:**
- Consumes: nothing new.
- Produces: no new names outside the closure. Inside the closure: `listLoads: Set<{ gen: number; updated: Map<string, Conversation>; removed: Set<string> }>`.

Rule:
- `loadConversations` registers a tracker before `await c.conversations()` and removes it in a `finally`.
- While a tracker is registered:
  - a `conversationUpdated` records `shown(gen, c)` in `updated` (and deletes it from `removed`);
  - a hidden one records the id in `removed` (and deletes it from `updated`).
- After the await:
  - a listed item whose id is in `updated` is replaced by that copy;
  - an id in `removed` is left out of the list (and not added to `postedOf`);
  - an updated id the list lacks is left to the update already posted.

- [ ] **Step 1: Write the failing test** **`a_chat_hidden_during_the_list_load_stays_removed`.** Same shape as the committed test, but the event is `{ ...self, hidden: true }`. The last `conversations` post does not contain `aci:9`, and no later post brings it back.
- [ ] **Step 2: Run both and see them fail.** `npm run --prefix ui build && node --test --test-concurrency=1 --test-name-pattern="during_the_list_load" ui/test/worker.test.mjs` → 2 FAIL.
- [ ] **Step 3: Implement the rule above** in `loadConversations` / `onCoreEvent`.
- [ ] **Step 4: Run them and see them pass.** Same command → PASS. Then the full ui command and `scripts/check-sinks.sh`.
- [ ] **Step 5: Commit** by path with the message `ui: a list load no longer undoes updates that arrived during it (pin-bug, pin from web Task 4)`.

### Task 5: Renderer — header menu Pin chat / Unpin chat (desktop and tablet), limit and error toasts

**Files:**
- Modify: `ui/src/renderer/main.ts` (`refreshPane` L2117-2153, `refreshLayout` L3294-3307, `openOverflow` L3310-3356, the `pinFailed` update next to `declineFailed` L4978), `ui/src/renderer/texts.ts` (`PIN_TEXT`), `ui/src/renderer/render.ts` (`ActionEntry`)
- Test: `ui/test/render.test.mjs`

**Interfaces:**
- Consumes: `PIN_LIMIT`, `PinError`, the `pinChat` / `unpinChat` actions and the `pinFailed` update (Task 3); `setCallStatus` (the chats screen's visible toast region, `.call-status`); `ACTION_TOAST.error`.
- Produces:
  - `texts.ts` `PIN_TEXT = Object.freeze({ pin: "Pin chat", unpin: "Unpin chat", phonePin: "Pin", phoneUnpin: "Unpin", full: "You can only pin up to 4 chats", moreInfo: "More Info" })`, each with its `icu:` / Android key and line in a comment.
  - `main.ts` `function requestPin(convId: string): void`:
    - if `st.convs.get(convId)?.pinned` is an integer → `send({t:"unpinChat",convId})`;
    - else if the listed pinned count (`splitPinned([...st.convs.values()]).pinned.length`) is ≥ `PIN_LIMIT` → `setCallStatus(PIN_TEXT.full)`, nothing sent;
    - else → `send({t:"pinChat",convId})`.
  - `render.ts` `ActionEntry` gains an optional `icon?: () => SVGElement`, drawn before the label when present (used by Task 6).

Behaviour:
- **The chat header's menu button:**
  - It is shown in every layout.
  - On desktop it is labelled `PIN_TEXT.moreInfo` with the glyph "⋯" (Desktop's `symbol="more"`, ConversationHeader L402-411). On phone and tablet it keeps ⋮ and "More options".
  - `refreshLayout` no longer hides it on desktop and swaps the label and glyph.
- **Chat menu entries:**
  - desktop: `[Pin chat | Unpin chat]` (Keep media stays a header button);
  - tablet: `[Keep media automatically, Pin chat | Unpin chat]`;
  - phone: `[Keep media automatically]`, unchanged (Android's conversation menu has no pin).
  - The Keep media `menuitemcheckbox` is found by its label, not as the first item. This also fixes the `aria-checked` refresh at main.ts L2593-2595.
- **Pin is offered for every listed chat,** Note to Self and groups included. **DIFFERS:** Desktop's header hides it for chats not accepted (ConversationHeader L793 / L827). signal-web's UI has no acceptance flag and no message-request UI, so the header offers it as the list does. Record this in §7.9.
- **`pinFailed`:** for a known chat on the chats screen, `full` → `setCallStatus(PIN_TEXT.full)`; any other code → `setCallStatus(ACTION_TOAST.error)`.

- [ ] **Step 1: Write the failing tests** in `render.test.mjs` with the existing `phoneChat({layout})` / `navChat(mode)` helpers.
  - **`desktop_header_menu_pins_and_unpins`:**
    - Desktop, an unpinned open chat. The header has a visible button named "More Info".
    - Click → a `menu` with exactly `["Pin chat"]`; choosing it sends `{t:"pinChat",convId}` and closes the menu with focus back on the button.
    - After a `conversations` update with `pinned: 0` the entry reads "Unpin chat" and sends `unpinChat`.
  - **`tablet_header_menu_has_keep_media_then_pin`:** entries `["Keep media automatically", "Pin chat"]`. Keep media still toggles `setAutoKeep`, and its `aria-checked` follows `autoKeep`.
  - **`phone_header_menu_has_no_pin`:** entries `["Keep media automatically"]`.
  - **`pin_limit_toast_sends_nothing`:** 4 pinned chats listed, pin a fifth → no `pinChat` sent, and the call-status region reads "You can only pin up to 4 chats" after its tick. Unpinning one of the 4 sends `unpinChat`.
  - **`pin_failed_shows_a_toast`:** `pinFailed` `full` → the limit text. `failed`/`unavailable`/`locked` → "An error has occurred". Unknown chat → nothing.
  - **`pin_menu_is_built_without_sinks`:** the menu's DOM has no `innerHTML`-derived nodes. Covered by `check-sinks.sh`; the test asserts the labels are text nodes.
- [ ] **Step 2: Run them and see them fail.** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/render.test.mjs` → FAIL.
- [ ] **Step 3: Implement** `PIN_TEXT`, `requestPin`, the header button and menu changes, the `pinFailed` handling and the `ActionEntry.icon` option, as above.
- [ ] **Step 4: Run them and see them pass.** Same command → PASS. Then the full ui command, `scripts/check-sinks.sh`, and web+scripts.
- [ ] **Step 5: Commit** by path with the message `ui: header menu Pin chat / Unpin chat, limit and error toasts (pin from web Task 5)`.

### Task 6: Renderer — chat-list row menu (Desktop's context menu; Android's long-press popup on phone), CSS, e2e, facts

**Files:**
- Modify: `ui/src/renderer/main.ts` (`rowGestures` L3616-3636, `busy()` L3270, `revokeAll`, the list's refresh), `ui/src/renderer/render.ts` (`pinIcon`), `ui/src/renderer/renderer.css` (`.row-menu`)
- Test: `ui/test/render.test.mjs`, `ui/test/layout.test.mjs`, `scripts/test/renderer-layout.test.mjs`
- Docs: `signal-facts.md` §7.9 UI part

**Interfaces:**
- Consumes: `requestPin`, `PIN_TEXT`, `ActionEntry.icon` (Task 5); `renderActionMenu`, `modalKeys`, `armSwallow`, `LONG_PRESS_MS`.
- Produces:
  - `render.ts` `export function pinIcon(kind: "pin" | "unpin", doc: Document = document): SVGElement`: our own 24 px drawing, `svgEl` only, `aria-hidden`.
  - `main.ts` `function openRowMenu(convId: string, row: HTMLElement, at: { x: number; y: number } | null): void` and `function closeRowMenu(refocus: boolean): void`. The state is `rowMenu: { convId: string; node: HTMLElement; row: HTMLElement } | null`, and it counts in `busy()` and in the sheet-level checks.

Behaviour:
- **Triggers:**
  - A `contextmenu` event on a `.conv` row, in every layout: `preventDefault`. This covers right-click, the ContextMenu key and Shift+F10, which browsers deliver as `contextmenu`.
  - The touch long press of `rowGestures`, which today only swallows the click: it now also opens the menu, and keeps the swallow.
  - `at` is the pointer position; it is `null` for a keyboard `contextmenu` (`clientX == 0 && clientY == 0`, or `button === -1`). In that case the menu is anchored to the row's rect.
- **Look by layout:**
  - **Desktop and tablet:** one entry, `PIN_TEXT.pin` / `PIN_TEXT.unpin`, with Desktop's order. Only Pin exists in signal-web; mark read/unread, mute, archive and delete are not offered. The menu opens at the pointer, clamped inside the window via `--x` / `--y`.
  - **Phone:** Android's popup, anchored to the row offset 12 px / 12 px, with one entry `PIN_TEXT.phonePin` / `PIN_TEXT.phoneUnpin` and `pinIcon`. Verify in Task 6: Android's `SignalContextMenu` item metrics (`res/layout/signal_context_menu_item.xml` and its background/elevation at `c05596c6`); take height, padding, radius and icon size from there.
- **Choosing the entry** → `closeRowMenu(false)` and then `requestPin(convId)`.
- **Closing:**
  - Escape, a click outside, a screen change, lock (`revokeAll`), a layout change, and a list refresh that removes the row's chat all close it.
  - A user close puts focus back on the row (its current node after a redraw, found by conv id).
- **Rows:** every listed row gets the menu, search results included (Desktop and Android both offer pin there; Android's search rows omit only "Select" and the folder entries, L1468, L1478).

- [ ] **Step 1: Write the failing tests.**
  - `render.test.mjs` (`touchChat`, `chatsOnly` helpers):
    - **`desktop_row_right_click_opens_pin_chat_at_the_pointer`:**
      - `contextmenu` at (40, 60) on an unpinned row → a `menu` with exactly `["Pin chat"]`, whose `--x` / `--y` are 40px / 60px. The event is `defaultPrevented`.
      - Choosing it sends `pinChat`. Escape closes it and focuses the row.
      - On a pinned row → "Unpin chat" and `unpinChat`.
    - **`keyboard_context_menu_anchors_to_the_row`:** a `contextmenu` with `clientX: 0, clientY: 0` on a focused row → the menu is anchored to the row (its `--x` / `--y` come from the row rect in the fake layout).
    - **`phone_long_press_opens_androids_popup`:**
      - Phone, a touch press held `LONG_PRESS_MS` on a row → a popup with one item "Pin" carrying an `svg`. The release's click is swallowed, so the chat does not open.
      - Choosing it sends `pinChat`. On a pinned row → "Unpin".
      - A move past `MOVE_SLOP_PX` before the timer → no popup.
    - **`row_menu_limit_and_note_to_self`:** Note to Self and a group row both offer Pin. With 4 pinned → the limit toast and nothing sent.
    - **`row_menu_closes_on_lock_screen_change_and_row_removal`.**
  - `layout.test.mjs` **`row_menu_css_has_both_looks`:** `.row-menu` and the phone variant exist; the phone item's min height ≥ 48 px (Android touch target); both use theme variables only.
  - `scripts/test/renderer-layout.test.mjs` **`pin_menus_in_every_layout`:**
    - In desktop, tablet and phone, open the row menu (right-click; long press on phone) and the header menu (desktop and tablet).
    - Each menu box lies inside the window and nothing scrolls sideways. Write a PNG of each and look at it.
- [ ] **Step 2: Run them and see them fail.** `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/render.test.mjs ui/test/layout.test.mjs` → FAIL.
- [ ] **Step 3: Implement** `pinIcon`, `openRowMenu` / `closeRowMenu`, the trigger changes in `rowGestures` and the CSS, as above.
- [ ] **Step 4: Run them and see them pass.** Same command → PASS. Then the full ui command, `scripts/check-sinks.sh`, web+scripts, and `npm run --prefix ui build && BUNDLE_E2E=1 node --test --test-concurrency=1 scripts/test/renderer-layout.test.mjs` → PASS. Look at the PNGs.
- [ ] **Step 5: Facts.** §7.9 UI part with the CONFIRMED rows for Desktop's header and list context menus, Android's popup and strings, and the limit toasts. Add DIFFERS rows:
  - header Pin for unaccepted chats (no acceptance flag in the UI);
  - only the Pin entry in the menus;
  - the pin appears after the write is saved, with no optimistic update (owner 2026-12-29);
  - constant limit 4 (no remote config).
- [ ] **Step 6: Commit** by path with the message `ui: chat-list Pin menu, Desktop context menu and Android popup (pin from web Task 6)`.

---

## Self-review (done while writing)

- **Spec coverage:**
  - Goal 1 → Tasks 5 and 6. Goal 2, limit → Tasks 2, 5 and 6. Goal 3, order → Task 1 (append after the last entry; unpin in place). Goal 4 → Task 1 (and Task 2's end-to-end bytes). Goal 5 → Task 2. Goal 6 → Task 4.
  - Anti-goals: no other field (Task 1 round trip); no partial write (`prepare_write` has one insert and one delete, and the manifest swap must find the id); no key creation (`recordIkm` copied; Task 1 has no keygen); nothing new persisted (Task 2 stages only state + pins); the renderer cannot choose (Task 3: fixed shapes, known ids, core re-check).
  - "Calls made after the builder check": inside the storage job (Task 2); local state after the write, as a sync (Task 2 commit); no key or backoff → refused and reset (Task 2); manifest at the wire level with `sourceDevice` (Task 1); matching against the raw record (Tasks 1 and 2 limit count).
  - Left-to-builder items: verified above. Still to check in tasks: Desktop's `_ajax` success range (Task 2) and Android's context-menu metrics (Task 6).
- **Spec conflicts found (owner to note; the plan follows Desktop/Android):**
  - The phone long press opens Android's popup context menu, not the selection action bar.
  - Desktop's list context menu offers Pin for every row; only its header hides Pin for unaccepted chats. signal-web cannot tell, so the header shows it too (DIFFERS).
  - Desktop writes a contact pin with its e164 as well; signal-web writes `serviceIdBinary` only.
- **Types:** `PinChange` / `PinTarget` / `PinResult` / `PinRun` / `PIN_ERRORS` / `setPinned` / `pinFailed` / `PIN_TEXT` / `requestPin` are used with the same names in every task.
- **Review Focus:** each of the five lines has its test in Task 1, 2, 3 or 4.
