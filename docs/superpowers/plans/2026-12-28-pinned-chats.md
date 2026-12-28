# Pinned chats Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The chat list shows the chats pinned on the phone as Signal Desktop does. Under a "Pinned" header come the pinned chats in the account's order, then a "Chats" header and the rest. As in Desktop:
- a pinned contact with no chat yet still gets an empty row;
- a pinned chat deleted on the phone still shows;
- rows get no pin glyph.

The list follows pins and unpins from the phone at the next storage sync. signal-web never writes pins.

**Architecture:**
- **Core:**
  - The storage reader now also reads the one ACCOUNT record of the manifest. The trimmed proto declares only `pinnedConversations`, so prost skips every other account field.
  - The pins become a deduplicated list of conversation ids: a contact's ACI, our own ACI for Note to Self, or a group's `g:` id. The list has no Desktop cap; a safety bound of 32 applies. Group master keys are wiped after matching.
  - The list is stored in the vault as `client/storage-pinned` (`PinnedRecord::V1`), next to `client/storage-state`. Changed chats get a `ConversationUpdated`.
  - `receive::titled` sets `Conversation::pinned` (the index 0-31). It is display only and never persisted.
  - A pinned chat is never `hidden`.
  - A pinned id without a stored conversation is listed as a **placeholder**. It is built in memory like `Receiver::conversation_for`'s new conversation, titled by `titled`, and never stored. This applies to a contact always, and to a group only when its group record is known. Once a placeholder is unpinned, it is emitted with `hidden: true`, and the worker removes it as for a chat deleted on the phone.
- **UI:**
  - The worker/renderer boundary accepts `pinned` only as an integer from 0 to 31.
  - The renderer sorts and groups rows and draws the headers. It gets no new data from the account record.

**Tech Stack:** Rust core (prost, libsignal-core, zeroize), TypeScript (worker, renderer), CSS, Node tests (linkedom), headless Chrome e2e.

**Spec:** `docs/superpowers/specs/2026-12-28-pinned-chats-design.md` (approach A, approved).

## Global Constraints

- **Security:** maximum security.
  - The renderer gets no new HTML sink. Its only new data is `pinned` (an integer from 0 to 31) and placeholder conversations shaped exactly like any conversation. All new DOM is built through `el` / `svgEl` / text nodes. `scripts/check-sinks.sh` stays green.
- **Read-only:** no `PUT /v1/storage/` and no other write to the storage service. No pinning from signal-web (spec non-goal).
- **Persistent data:** only in the encrypted vault. Nothing is kept from the AccountRecord except the pinned list as conversation ids: no master key, no e164, no other account field (spec anti-goal).
- **AccountRecord secrets:**
  - Its plaintext is `Zeroizing` and dropped right after decoding.
  - The proto declares only `pinnedConversations` (14), `PinnedConversation.contact` (1, with `serviceId` 1 and `serviceIdBinary` 3) and `groupMasterKey` (4). The profile key, payment entropy, e164, `legacyGroupId` and `releaseNotes` are not declared.
  - Every decoded `groupMasterKey` is zeroized, including the ones that were skipped or fell past the cap.
  - The prost `Bytes` residual of facts §7.4 applies, and is documented.
- **Bounds:** there is no 4-pin cap; Desktop's merge has none. Instead, a safety bound `MAX_PINNED = 32` keeps the first 32 distinct valid pins in the record's order.
  - Why 32: eight times Desktop's and the phones' pin limit (`global.pinnedChatLimit`, default 4), so a raised remote limit still fits.
  - It keeps the vault record small (32 × 66 bytes at most), as well as the list work and the index in one byte.
  - INFERRED / DIFFERS against Desktop's uncapped merge.
  - A pin that does not parse is skipped. A record that does not decode never fails a sync and never changes stored pins.
- **Desktop wins:** Signal-Desktop `2ad75a9dd52da7ff64b042232400183c406ed4a3` (8.42.0-alpha.1, the commit `core/proto/SignalStorage.proto` is copied from). Signal-Android `c05596c69b6af86bd7383ff32c30090f6d80d0d2` for the phone layout. Facts go into `docs/protocol/signal-facts.md` as a new **§7.8 Pinned chats**, marked CONFIRMED (file:line) / INFERRED / DIFFERS. §7.4 "Records read" is amended.
- **Copy:** exactly "Pinned" (`icu:LeftPane--pinned`, `_locales/en/messages.json` L466-469; Android `conversation_list__pinned`, strings.xml L4071) and "Chats" (`icu:LeftPane--chats` L470-473; Android L4072).
- **Record formats:** a new `PinnedRecord::V1`, postcard behind discriminant 1, decoded strictly. `Conversation` record layouts are unchanged: `pinned` is `#[serde(skip_deserializing)]` and is never written (like `note_to_self`).
- **Placeholders are never stored.** No `put_conversation` for them, and no message, index or acceptance record. A placeholder becomes a stored conversation only the way any new chat does: its first message, in or out.
- **Locks:** lock order keep → aci → gate → read-sync → persist. No network under a lock. Pins are staged in the same commit as the records and the version.
- **Redaction:** no ACI, conversation id or key in errors, logs or `Debug`. `PinnedRecord`'s `Debug` prints the count only.
- **Tests:** node tests with `--test-concurrency=1`, one Chrome at a time. Rust storage client tests run `on_big_stack` like their neighbours.
- **Checks (repo root), every task:**
  - `cargo fmt --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked`;
  - when `ui/` changed: `npm run --prefix ui build && node --test --test-concurrency=1 'ui/test/*.test.mjs' && scripts/check-sinks.sh`;
  - `node --test --test-concurrency=1 'web/test/**/*.test.mjs' 'scripts/test/*.test.mjs'`.
- **Commits:**
  - Test first, then commit by path (never `git add -A`). Never amend or force-push.
  - Trailers:
    - `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`
    - `Claude-Session: https://claude.ai/code/session_019sALvTRSTdS4PZJbSXGRqj`

### Researched values

| Value | Source |
|---|---|
| `StorageRecord.account = 4`; `AccountRecord.pinnedConversations = 14` (repeated `PinnedConversation`); `PinnedConversation { Contact { string serviceId = 1; string e164 = 2; bytes serviceIdBinary = 3 } ; oneof identifier { Contact contact = 1; bytes legacyGroupId = 3; bytes groupMasterKey = 4; ReleaseNotes releaseNotes = 5; } }` | Desktop `protos/SignalStorage.proto` L73-87 (L78), L198, L212-227, L286 (raw.githubusercontent.com at `2ad75a9`, identical to `main` on 2026-12-28) |
| Merge: pins are resolved in order. A contact needs a serviceId or an e164 and is `lookupOrCreate`d (binary preferred). `releaseNotes` is the Signal chat, `legacyGroupId` a GV1 group, `groupMasterKey` → `deriveGroupFields(...).id`. An unresolved pin is skipped. Chats no longer in the list are unpinned, the others pinned (and unarchived). `pinnedConversationIds` is replaced by the new list. No count cap here | `ts/services/storageRecordOps.preload.ts` `mergeAccountRecord` L1870, L2025-2136 (L2068-2085, L2086-2098, L2100-2103, L2113-2135) |
| The 4-pin limit applies only when pinning locally (`setPinned` → toast `PinnedConversationsFull`); limit = remote config `global.pinnedChatLimit`, default **4** | `ts/state/ducks/conversations.preload.ts` L1831-1858; `ts/util/Conversation.preload.ts` L45-48 |
| Left pane: a pinned chat is listed even without `activeAt`. Pinned chats are sorted by the first index in `pinnedConversationIds`; each conversation once | `ts/state/selectors/conversations.dom.ts` `_getLeftPaneLists` L448-514 (L471-483, L508-512) |
| Headers: "Pinned" before the pinned rows when there is at least one; "Chats" only when there are also unpinned rows; no headers without pins. Inbox mode only (search has its own helper) | `ts/components/leftPane/LeftPaneInboxHelper.dom.tsx` L84-99, L222-262, L356-362 |
| Header row: 40 px (`HEADER_ROW_HEIGHT`), `font-body-1-bold` = 14 px / 20 px, weight 600, letter-spacing -0.08 px, bottom-aligned, `padding-bottom: 8px`, `padding-inline-start: 16px`, ellipsis; dark theme `$color-gray-05`; a `div` with `aria-label` | `ts/components/ConversationList.dom.tsx` L252, L569-580; `stylesheets/_modules.scss` L4532-4546; `stylesheets/_mixins.scss` L67-75 |
| **CONFIRMED, no pin glyph on rows:** Desktop's `isPinned` is "Passed for CI, not used for rendering". Android draws one only in its inline mode, which has no headers; its header mode draws none | `ts/components/conversationList/ConversationListItem.dom.tsx` L37-38; Android `components/FromTextView.java` L81-86 |
| A pinned contact is `lookupOrCreate`d (an empty conversation if new), and pinned chats are listed without `activeAt`, so it shows as an empty row. A group pin resolves only to a group Desktop knows (`ConversationController.get`) | `storageRecordOps.preload.ts` L2077-2095; `conversations.dom.ts` L471-483 |
| Android: "Pinned" / "Chats" headers only with pins, and "Chats" only with unpinned chats, unless remote config `inlinePinnedChats` is on; then there are no headers and a `symbol_pin_16` before the name, tinted `signal_colorOnSurface` | `conversationlist/ConversationListDataSource.java` L194-275; `ConversationListAdapter.java` L183-188; `components/FromTextView.java` L81-93 |
| Android header: `dsl_section_header` min height 48 dp, padding 16 dp top / 12 dp bottom, gutter 16 dp (`dsl_settings_gutter`), `Signal.Text.TitleSmall` (INFERRED: Material 3 TitleSmall 14 sp / 20 sp, weight 500) | `res/layout/dsl_section_header.xml`; `res/values/dimens.xml` L180 |

## Review Focus

- **A pin for a chat we do not have:**
  - A contact gets an empty placeholder row under "Pinned", titled from its contact record, else the fallback (shortened id). It is never stored. Its first message stores it as any chat, still pinned.
  - An unknown group (no group record) gets no row.
  - (Task 1 `pins_keep_unknown_chats`, Task 2 `pinned_contact_without_chat_is_a_placeholder` / `placeholder_is_never_stored` / `unknown_group_pin_has_no_row` / `first_message_stores_the_pinned_chat`, Task 3 `placeholder_row_is_listed_pinned`.)
- **A pinned chat deleted on the phone:** it still shows while pinned, and after the unpin it is hidden again. (Task 2 `hidden_pinned_chat_is_listed`.)
- **Duplicate pins:** the first occurrence counts and later ones take no slot. The binary and string spellings of one ACI, and one master key twice, are each the same chat. (Task 1 `duplicate_pins_count_once`.)
- **More than 4 pins:** all are kept, in order (5 pins → 5 rows). Past the safety bound of 32, the rest are ignored, and their master keys are still wiped. (Task 1 `more_than_four_pins_are_kept` / `pins_stop_at_the_safety_bound_and_wipe_every_key`, Task 3 `five_pins_are_all_listed`.)
- **An e164-only pin:** skipped. It is never matched by number, and the e164 is never decoded or stored. (Task 1 `e164_pni_legacy_and_release_notes_pins_are_skipped`.)
- **A pin on our own ACI:** pins Note to Self. It is not dropped, unlike our own contact record. (Task 1 `own_aci_pin_is_kept`, Task 2 `note_to_self_is_titled_pinned`, Task 3 e2e.)
- **A pin removed on the phone:** the next sync rewrites the list.
  - A stored chat gets a `conversationUpdated` without `pinned`.
  - A placeholder, or a chat hidden on the phone, gets one with `hidden: true`, and the worker drops it.
  - The headers go when no pin is left.
  - (Task 1 `pin_removed_on_phone_unpins`, Task 2 `unpinned_placeholder_is_removed`, Task 3 `unpin_update_removes_the_headers`.)
- **Group master keys:** every `groupMasterKey` in the decoded record is zeroized: matched, skipped, of the wrong length, or past the cap. Only the `g:` id (SHA-256) is stored. No key reaches the vault or an event. (Task 1 unit test plus `pinned_keys_never_reach_the_vault_or_events`.)
- **An existing install at a stored manifest version, with no pins read yet:** one sync fetches the latest manifest and reads only its ACCOUNT record. Contact and group flags are not re-applied, and the version is not lowered. (Task 1 `existing_install_reads_the_account_record_once`.)

---

### Task 1: Core — read, bound and store the pinned list

**Files:**
- Modify: `core/proto/SignalStorage.proto` (header comment: add the copied line ranges L78, L198, L212-227, L286 and the fields left out)
- Create: `core/src/storage_service/pinned.rs`
- Modify: `core/src/storage_service/{mod.rs,records.rs,sync.rs}`
- Test: `core/src/storage_service/tests.rs`, `core/src/client/tests/storage.rs`
- Docs: `docs/protocol/signal-facts.md` (§7.4 "Records read" amended; new §7.8 "Pinned chats", storage part)

**Interfaces:**
- Produces (`storage_service::pinned`):
  - `pub(crate) const MAX_PINNED: usize = 32;` (the safety bound; its doc comment gives the reason of the Global Constraints)
  - `pub(crate) const K_PINNED: &str = "storage-pinned";` (namespace `crate::client::NS`)
  - `pub(crate) enum PinnedRecord { V1 { ids: Vec<String> } }` with `encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError>` and `decode(&[u8]) -> Result<Self, CoreError>`. Decoding is strict: at most `MAX_PINNED` ids, each `is_pin_id`, no duplicates, no trailing bytes. A redacted `Debug` prints the count.
  - `pub(crate) fn is_pin_id(id: &str) -> bool`: either a canonical ACI string (`Aci::service_id_string()`, accepted by `is_valid_uuid`), or `g:` + 64 lowercase hex.
  - `pub(crate) async fn load_pinned<B: KvBackend + Clone>(store: &EncryptedStore<B>) -> Result<Option<Vec<String>>, CoreError>`: `None` when the record is absent or does not decode; a storage error is returned.
  - `pub(crate) async fn store_pinned<B: KvBackend + Clone>(store: &EncryptedStore<B>, ids: &[String]) -> Result<(), CoreError>` (staged; the caller holds the persist lock)
  - `pub(crate) fn pin_index(ids: &[String], conv_id: &str) -> Option<u8>` (exact match: both sides are canonical)
- Produces (`storage_service::records`):
  - `pub(crate) fn pinned_ids(account: &mut proto::AccountRecord) -> Vec<String>`
  - `pub(crate) struct Decoded { pub remotes: Vec<Remote>, pub pinned: Option<Vec<String>> }`. `decode_items` returns `Result<Decoded, ItemsError>`. `pinned` is `Some` (possibly empty) only when the batch held the ACCOUNT record and it decoded.
  - `Manifest::wanted` now also holds the first ACCOUNT identifier (at most one).

- [ ] **Step 1: Write the failing unit tests** in `core/src/storage_service/tests.rs`. Build `AccountRecord`s with the generated types. Write the undeclared identifiers (e164 = field 2 of `Contact`, `legacyGroupId` = 3, `releaseNotes` = 5) as hand-encoded protobuf bytes through a helper `raw_pin(field: u32, payload: &[u8]) -> Vec<u8>`. Tests:
  - `more_than_four_pins_are_kept`: 6 group pins with distinct valid keys, plus one 31-byte and one 33-byte key between them. The result is all 6 valid `group_conversation_id`s in order. Afterwards every `group_master_key` in `account.pinned_conversations` is empty or all zero.
  - `pins_stop_at_the_safety_bound_and_wipe_every_key`: 40 distinct valid pins (contacts and groups mixed) → the first 32. Every key is wiped, also those of pins 33 to 40.
  - `duplicate_pins_count_once`: [A (binary), A (string, uppercase), G, G, B] → `[a, g, b]`.
  - `own_aci_pin_is_kept`: a pin with our ACI → `[our_aci.service_id_string()]`. (`pinned_ids` takes no `our_aci`: nothing is excluded.)
  - `e164_pni_legacy_and_release_notes_pins_are_skipped`: these pins are skipped and the valid neighbour is kept:
    - an e164-only contact;
    - a 17-byte PNI binary;
    - a `"PNI:<uuid>"` string;
    - a UUID of version 1;
    - a reserved ACI (`RESERVED_ACIS`);
    - `legacyGroupId`;
    - `releaseNotes`;
    - an empty identifier.
  - `pins_keep_unknown_chats`: ids are returned whether or not any store knows them (pure function: `pinned_ids` reads no store).
  - `hostile_pin_list_is_linear_and_bounded`: 20 000 garbage pins, then 2 valid ones → the 2 valid ones, every key wiped.
  - `manifest_keeps_one_account_identifier`: two ACCOUNT identifiers → `wanted` holds the first, plus the CONTACT and GROUPV2 ones as before.
  - `account_record_decodes_to_pinned`:
    - with `decode_items`, an ACCOUNT item → `Decoded.pinned == Some(..)`;
    - with no ACCOUNT item → `None`;
    - an ACCOUNT item whose plaintext does not decode → `None`, and the batch still succeeds;
    - an ACCOUNT item under a CONTACT identifier → skipped.
  - `pinned_record_round_trip_and_strict_decode`, in the style of `storage_state_record_round_trip_and_strict_decode`:
    - V1 round-trips;
    - each of these is `Err`: 33 ids, a duplicate, `"g:XYZ"`, an uppercase ACI, an unknown tag, trailing bytes;
    - `load_pinned` gives `None` for an absent record and for an undecodable one.
- [ ] **Step 2: Run and see them fail.** Run `cargo test -p signal-web-core --locked storage_service::tests`. Expected: compile errors (`pinned_ids`, `Decoded`, `PinnedRecord` not defined).
- [ ] **Step 3: Extend the proto.** Add `AccountRecord account = 4;` to `StorageRecord`, and `message AccountRecord { message PinnedConversation { message Contact { string serviceId = 1; bytes serviceIdBinary = 3; } oneof identifier { Contact contact = 1; bytes groupMasterKey = 4; } } repeated PinnedConversation pinnedConversations = 14; }`. Field numbers must be exactly these.
- [ ] **Step 4: Implement `pinned.rs` and `pinned_ids`.**
  - Factor `contact_aci`'s body into `fn aci_from(binary: &[u8], string: &str) -> Option<Aci>` and use it from both places. A non-empty binary must be 16 bytes; else the string; then `is_valid_uuid`.
  - Skip reserved ACIs. Do not skip our own ACI.
  - Group pins: copy a 32-byte key into a `Zeroizing<[u8; 32]>`, then `group_conversation_id`.
  - Dedupe with a `BTreeSet` of ids. Stop collecting at `MAX_PINNED`, but keep iterating so that every `group_master_key` is zeroized.
  - `decode_manifest` keeps `Type::Account` (the first only).
  - `decode_items` matches `(Record::Account(mut a), Some(Type::Account))` → `pinned = Some(pinned_ids(&mut a))`. A mismatched `Record::Account` still gets its keys wiped (as mismatched groups are).
  - Update the module docs of `records.rs` and `mod.rs`: ACCOUNT is now read, for the pinned list only.
- [ ] **Step 5: Run the unit tests.** Run `cargo test -p signal-web-core --locked storage_service::tests`. Expected: PASS.
- [ ] **Step 6: Write the failing sync tests** in `core/src/client/tests/storage.rs`.
  - Add `Rec::Account { pins: Vec<Pin> }`, with `enum Pin { Aci(Aci), Group([u8; 32]) }`, and `Rec::GarbageAccount` (an undecodable plaintext under an ACCOUNT identifier) to `publish`.
  - Add a `Chat::pinned() -> Option<Vec<String>>` helper (`load_pinned`).
  - Tests:
    - `account_record_pins_are_stored_and_reported`: chats A and G exist. v3 has contact A, group G, and Account pins [G, our ACI, A, unknown C]. Then:
      - `pinned() == [g, me, a, c]`;
      - `conversationUpdated` is emitted for A and G (each once, even though their flags are unchanged);
      - version 3.
    - `pin_removed_on_phone_unpins`: v3 pins [A, B], v4 pins [B] → `[b]`. A gets an update. B gets one too (its index changed from 1 to 0).
    - `manifest_without_account_keeps_pins`: v3 pins [A]; v4 has no ACCOUNT → still `[a]`, no update for A.
    - `undecodable_account_record_keeps_pins`: v3 pins [A]; v4 has `GarbageAccount` → `[a]`, and the sync is `Done` (version 4).
    - `existing_install_reads_the_account_record_once`:
      - Stage `store_version(3)` with no pinned record, and change A's acceptance record locally.
      - The server has v3 with contact A (flags differing from the local record) and Account pins [A].
      - The storage lines are `GET /v1/storage/manifest` (not `/version/3`) and one `PUT /v1/storage/read` carrying a single key.
      - Afterwards `pinned() == [a]`, A's acceptance is unchanged and the version is still 3.
      - The next sync asks `/version/3` again.
    - `pinned_keys_never_reach_the_vault_or_events`: like `credentials_and_keys_never_reach_the_vault_or_events`, with a pinned group key and an e164-only pin (`"+4930123456"`). Neither the master key (raw, hex, base64) nor the e164 is in any value written or in the events.
  - Update `credentials_and_keys_never_reach_the_vault_or_events`: it now writes 5 records, `K_PINNED` among them (an empty list: the first applied manifest stores the record).
- [ ] **Step 7: Run and see them fail.** Run `cargo test -p signal-web-core --locked client::tests::storage`. Expected: the new tests FAIL (nothing stored); the old ones PASS except the write count.
- [ ] **Step 8: Implement this in `sync.rs`.**
  - `Fetched` gains `pinned: Option<Vec<String>>`.
  - `fetch` loads `load_pinned` with the version. With `None` (no pins read yet), it asks with `local = 0`. When the answer's version is at or below the stored one, it reads only the ACCOUNT identifier and keeps `version = stored`. Otherwise it is a normal sync.
  - Merge `Decoded.pinned` across batches (the first `Some` wins).
  - `apply`:
    - prefetch `(NS, K_PINNED)` in the existing round;
    - under the persist lock: `old = load_pinned(..)?`, and `new = pinned.or(old.clone()).unwrap_or_default()`;
    - when `old != Some(new)`, `store_pinned(new)`, and add to `changed` every id of old ∪ new whose `pin_index` differs.
- [ ] **Step 9: Run all core tests.** Run `cargo test --workspace --locked`. Expected: PASS. Then fmt and clippy, as in the Global Constraints.
- [ ] **Step 10: Write the facts.**
  - Amend §7.4 "Records read": ACCOUNT is now read, with only `pinnedConversations` declared.
  - New §7.8 "Pinned chats", storage part. Take each row of the Researched values for the merge and the limit, and mark it CONFIRMED with its lines.
  - Mark these DIFFERS:
    - Desktop's merge is uncapped; ours has the safety bound of 32 (INFERRED reason: hostile records);
    - e164-only, PNI, `legacyGroupId` and `releaseNotes` pins are skipped.
  - Mark these INFERRED:
    - an undecodable or missing ACCOUNT record keeps the stored pins;
    - the one-time ACCOUNT read on upgrade.
- [ ] **Step 11: Commit.**

```bash
git add core/proto/SignalStorage.proto core/src/storage_service/mod.rs core/src/storage_service/records.rs \
  core/src/storage_service/sync.rs core/src/storage_service/pinned.rs core/src/storage_service/tests.rs \
  core/src/client/tests/storage.rs docs/protocol/signal-facts.md
git commit -m "core: read pinned chats from the storage AccountRecord"   # + trailers
```

### Task 2: The conversation view carries the pin, lists placeholders and pinned hidden chats; the boundary checks it

**Files:**
- Modify: `core/src/model.rs` (`Conversation::pinned`, `Debug`, and `pinned: None` in every literal: `grep -rn "note_to_self: None" core/src`)
- Modify: `core/src/receive.rs` (`titled`, `titled_with`, `list_titled_conversations`, `titled_event`)
- Modify: `core/src/client.rs` (`Client::conversations`), `core/src/storage_service/sync.rs` (`emit_changed`)
- Modify: `ui/src/protocol.ts`
- Test: `core/src/receive/tests.rs`, `core/src/client/tests/storage.rs`, `ui/test/protocol.test.mjs`, `ui/test/worker.test.mjs`

**Interfaces:**
- Consumes: `load_pinned`, `pin_index`, `K_PINNED` (Task 1).
- Produces:
  - Core: `Conversation.pinned: Option<u8>` with `#[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]`. In JSON it is `"pinned": 0..=3`, or absent.
  - Core: `pub(crate) fn titled_with(c: Conversation, names: &Names, hidden: bool, own: &str, pins: &[String]) -> Conversation`, which sets `c.pinned = pin_index(pins, &c.id)`.
  - Core: `titled_with` sets `c.hidden = (hidden && c.pinned.is_none()).then_some(true)`, so a pinned chat deleted on the phone is listed.
  - Core: `pub(crate) fn placeholder(id: &str) -> Option<Conversation>` in `receive.rs`.
    - An ACI id gives `Direct`, a `g:` id gives `Group`; anything else gives `None`.
    - The fields are those of `conversation_for`'s new conversation: `title: ""`, `last_ts: 0`, `unread: 0`, `auto_keep: false`, no timer.
    - It is never stored.
  - Core: `pub(crate) async fn pinned_placeholders<B: KvBackend + Clone>(store: &EncryptedStore<B>, own: &str, listed: &BTreeSet<String>) -> Result<Vec<Conversation>, CoreError>`.
    - For each stored pin not in `listed`, the titled placeholder.
    - A group only when `get_group` has a record, as Desktop's `ConversationController.get`.
  - TS: `Conversation.pinned?: number` (an integer from 0 to 31) and `export const MAX_PINNED = 32` in `protocol.ts`.

- [ ] **Step 1: Write the failing core tests.**
  - `receive/tests.rs`:
    - `titled_sets_the_pin_index`: stored pins `[g, a]` → G has `pinned == Some(0)`, A has `Some(1)`, others `None`; the JSON has `"pinned":0`.
    - `note_to_self_is_titled_pinned`: pins `[me]` → our conversation has `note_to_self == Some(true)` and `pinned == Some(0)`.
    - `new_conversation_is_titled_pinned`: pins `[c]`; the first message from C emits `conversationUpdated` with `pinned: 0`.
    - `pinned_is_never_persisted`: the stored record bytes are the same with and without pins (as in the Note to Self test).
    - `undecodable_pinned_record_pins_nothing`: listing still works.
    - `hidden_pinned_chat_is_listed`: A is hidden (`removal_stage` set) and pinned → in `conversations()` without `hidden`. Unpinned → gone again.
  - `client/tests.rs`:
    - `pinned_contact_without_chat_is_a_placeholder`: pins `[c]`, no conversation for C, a contact record named "Cleo" → `conversations()` holds `{id: c, kind: "direct", title: "Cleo", lastTs: 0, unread: 0, pinned: 0}`. Without the contact record, the title is the fallback.
    - `placeholder_is_never_stored`: after listing, and after `messages(c, ..)` (which gives `[]`), there is no `conv`, message or acceptance record for C. The vault ops show no put.
    - `unknown_group_pin_has_no_row`: a `g:` pin without a group record gives no row. With a group record (no conversation), a group placeholder with `sendState` from `titled`.
    - `first_message_stores_the_pinned_chat`: a message from C stores its conversation, which lists once (no duplicate placeholder), still `pinned: 0`.
    - `send_in_placeholder_chat_creates_the_conversation`: `send_text` to C works as for any new direct chat, and C is then a stored conversation. If the send path refuses a chat it has not stored, report it as a finding and do not work around it.
  - `client/tests/storage.rs`:
    - Extend `account_record_pins_are_stored_and_reported`: A's update has `"pinned": 2` and G's `"pinned": 0`, and the unknown contact C gets a placeholder `conversationUpdated` with `"pinned": 3`.
    - Extend `pin_removed_on_phone_unpins`: A's update has no `pinned` key, and B's has `"pinned": 0`.
    - `unpinned_placeholder_is_removed`: v3 pins [C] (no chat), v4 pins [] → C's update has `"hidden": true`.
- [ ] **Step 2: Run and see them fail.** Run `cargo test -p signal-web-core --locked receive::tests client::tests`. Expected: compile errors (no field `pinned`, no `placeholder`).
- [ ] **Step 3: Implement.**
  - `titled` loads `load_pinned(store).await?.unwrap_or_default()`, which is answered from the vault cache.
  - `list_titled_conversations` adds `(crate::client::NS, K_PINNED)` to its prefetch.
  - `titled_event` loads the pins for its `titled_with` path.
  - `Client::conversations` appends `pinned_placeholders(store, own, &listed_ids)` before its sort and hidden filter. A pinned chat is never hidden, by `titled_with`. The renderer groups the rows.
  - `emit_changed` (sync.rs): for a changed id without a stored conversation, it emits the titled placeholder when the id is pinned now. Otherwise, when it was a placeholder before (its pin changed), it emits the placeholder with `hidden = Some(true)`. Prefetch the contact and group records of those ids in its existing round.
  - Placeholders must not reach `prefetch_remotes` or any write path.
- [ ] **Step 4: Run the core tests.** Run `cargo test --workspace --locked`. Expected: PASS.
- [ ] **Step 5: Write the failing UI tests.**
  - `protocol.test.mjs` `conversation_pinned_is_an_index_0_to_31`:
    - 0, 3 and 31 are accepted on direct, group and Note to Self conversations, and keep the key;
    - absent stays absent;
    - each of these gives `null`: `-1`, `32`, `1.5`, `"0"`, `null`, `true`, `NaN`, `Infinity`, `-0`, and a getter-defined `pinned`;
    - the `conversations` message rejects the whole list with one bad item.
  - `worker.test.mjs` `pinned_passes_through_and_unpin_drops_it`:
    - the core's `conversationUpdated` with `pinned: 1` reaches the renderer with `pinned: 1`;
    - a later update without it carries no `pinned` key;
    - an update with `hidden: true` for a placeholder removes the row;
    - `pinned: 40` from the core is dropped, as any malformed conversation is.
- [ ] **Step 6: Run and see them fail.** Run `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/protocol.test.mjs ui/test/worker.test.mjs`. Expected: FAIL (`pinned` is an unknown key, so the conversation is `null`).
- [ ] **Step 7: Implement in `protocol.ts`.**
  - Add `"pinned"` to `CONVERSATION_OPTIONAL`.
  - In `parseConversation`: when the key is present, it must be an own data property holding an integer with `Number.isInteger(v) && v >= 0 && v < MAX_PINNED && !Object.is(v, -0)`. Add it to the returned object for every kind.
  - Update the doc comment.
- [ ] **Step 8: Run the UI checks.** Run the `ui/` checks of the Global Constraints. Expected: PASS.
- [ ] **Step 9: Commit.**

```bash
git add core/src/model.rs core/src/receive.rs core/src/receive/tests.rs core/src/client.rs core/src/client/tests.rs \
  core/src/storage_service/sync.rs core/src/client/tests/storage.rs \
  ui/src/protocol.ts ui/test/protocol.test.mjs ui/test/worker.test.mjs
# plus, by path, each file changed only for `pinned: None` literals (list them with `git status --short core/src`)
git commit -m "core, ui: conversations carry their pin index; pinned placeholders"   # + trailers
```

### Task 3: Renderer — Pinned / Chats headers and pinned order (no row glyph)

**Files:**
- Modify: `ui/src/renderer/render.ts`, `ui/src/renderer/main.ts` (`refreshList`), `ui/src/renderer/texts.ts`, `ui/src/renderer/renderer.css`
- Test: `ui/test/render.test.mjs`, `scripts/test/renderer-layout.test.mjs`
- Docs: `docs/protocol/signal-facts.md` §7.8 (UI part)

**Interfaces:**
- Consumes: `Conversation.pinned` (Task 2).
- Produces (`render.ts`):
  - `export function splitPinned(convs: readonly Conversation[]): { pinned: Conversation[]; rest: Conversation[] }`: `pinned` holds those with `pinned !== undefined`, sorted by `pinned`, then by `id`. `rest` keeps the input order.
  - `export function renderListHead(text: string, doc?: Document): HTMLHeadingElement`: `<h2 class="list-head">` with the text as a text node.
- Produces (`texts.ts`): `export const LIST_HEAD_TEXT = Object.freeze({ pinned: "Pinned", chats: "Chats" })`, with the icu and Android keys in a comment.

- [ ] **Step 1: Write the failing render tests** in `render.test.mjs`. Use the `startRenderer` setup of `note_to_self_header_and_list_order`.
  - `pinned_headers_and_order`: CONV (lastTs 1, `pinned: 1`), CONV2 (lastTs 2), NTS (lastTs 3, `pinned: 0`), and a fourth chat. The children of `nav.list`, in order, are: `h2.list-head` "Pinned", Note to Self, Lena, `h2.list-head` "Chats", then the rest by time. No row contains a pin glyph (`[data-icon="pin"]`), and rows render exactly as before (CONFIRMED, Desktop and Android header mode).
  - `no_pins_no_headers`: the list looks exactly as before (no `.list-head`).
  - `all_pinned_no_chats_header`: only "Pinned".
  - `headers_count_only_listed_chats`: the only pinned chat is hidden or absent → no headers.
  - `search_shows_no_headers`: with a query, no `.list-head`, and the order is by time.
  - `placeholder_row_is_listed_pinned`: a conversation with `lastTs: 0`, `unread: 0` and `pinned: 0` is drawn under "Pinned" with no time text and no badge, and opens like any chat.
  - `five_pins_are_all_listed`: 5 pinned chats, all under "Pinned", in index order.
  - `unpin_update_removes_the_headers`: a `conversations` update without `pinned` for the last pinned chat → no headers, and the row is back in its time slot.
  - `duplicate_pin_index_is_stable`: two chats with `pinned: 0` are drawn ordered by id, with no throw.
  - `list_head_is_text`: a header holds a single text node (no markup), and `splitPinned` does not mutate its input.
- [ ] **Step 2: Run and see them fail.** Run `npm run --prefix ui build && node --test --test-concurrency=1 ui/test/render.test.mjs`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `refreshList`:
    - With no search query and a non-empty `splitPinned(convs).pinned`, the rows are: `renderListHead(LIST_HEAD_TEXT.pinned)`, the pinned rows, then, only if `rest` is non-empty, `renderListHead(LIST_HEAD_TEXT.chats)` and the rest rows.
    - Otherwise the rows are as today.
    - `requestPictures` gets the ids in display order (pinned first).
  - `renderConversationRow` is unchanged, except that `lastTs: 0` shows no time (a placeholder, as Desktop's empty conversation has none).
  - CSS:
    - Desktop and tablet: `.list-head { margin: 0; height: 40px; box-sizing: border-box; display: flex; align-items: flex-end; padding: 0 16px 8px; font-size: 14px; line-height: 20px; font-weight: 600; letter-spacing: -0.08px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }`.
    - Phone (Android): `:root[data-layout="phone"] .list-head { height: auto; min-height: 48px; padding: 16px 16px 12px; font-weight: 500; }`.
    - Colours come from the existing theme variables, light and dark.
- [ ] **Step 4: Run the render tests.** Run them again. Expected: PASS. Also run `scripts/check-sinks.sh`: PASS.
- [ ] **Step 5: Write the failing Chrome e2e** `pinned_headers_and_order_in_every_layout` in `renderer-layout.test.mjs`, built like `note_to_self_unread_badge_lines_up_with_the_others`.
  - Layouts: desktop 1600 (no touch), tablet 1024 (touch), phone 380 (touch).
  - Conversations: Note to Self `pinned: 0`, a group `pinned: 1` with unread 3, a placeholder contact `pinned: 2` (`lastTs: 0`), and 6 unpinned chats. Then in each layout:
    - The `nav.list` children are in the expected order.
    - Each header's `getBoundingClientRect().height` is 40 (desktop, tablet) or ≥ 48 (phone).
    - The header text's left edge is 16 px from the list's left edge.
    - No `[data-icon="pin"]` anywhere.
    - The row badges still line up with `.time`.
    - `app.scrollWidth === app.clientWidth`.
    - Post a `conversations` update unpinning both → no `.list-head`.
  - With `PIN_SHOT=<dir>` set, write `<dir>/pinned-<mode>.png` (`Page.captureScreenshot`) before the unpin.
- [ ] **Step 6: Run it and see it fail on the old build, then pass on the new.** Run `npm run --prefix ui build && BUNDLE_E2E=1 PIN_SHOT=/tmp/pin node --test --test-concurrency=1 --test-name-pattern pinned scripts/test/renderer-layout.test.mjs`. Expected: PASS after Step 3.
- [ ] **Step 7: Screenshot check.** Open `/tmp/pin/pinned-{desktop,tablet,phone}.png` with the Read tool and check:
  - "Pinned" sits above Note to Self and the group;
  - the empty placeholder row sits third under "Pinned";
  - "Chats" is above the rest;
  - the headers are bold, left-aligned with the names' gutter, and not clipped;
  - there is no horizontal scrollbar.
  
  Fix and re-run until all hold. Say in the report what was seen.
- [ ] **Step 8: Write the facts.** Add the UI part of §7.8, each item with its lines from the Researched values:
  - CONFIRMED: headers and copy, header metrics, and pinned-first order.
  - CONFIRMED: no row glyph (Desktop L37-38; Android only in its inline mode, without headers).
  - CONFIRMED: a pinned chat lists without activity or after deletion on the phone (`conversations.dom.ts` L471-483). A pinned contact without a chat is an empty row (`lookupOrCreate`). In signal-web it is an unstored placeholder (INFERRED equivalence).
  - INFERRED: Android's TitleSmall weight.
- [ ] **Step 9: Run every check** of the Global Constraints. Expected: PASS.
- [ ] **Step 10: Commit.**

```bash
git add ui/src/renderer/render.ts ui/src/renderer/main.ts ui/src/renderer/texts.ts ui/src/renderer/renderer.css \
  ui/test/render.test.mjs scripts/test/renderer-layout.test.mjs docs/protocol/signal-facts.md
git commit -m "ui: Pinned and Chats headers and pinned order"   # + trailers
```

## Self-review

- **Spec coverage:**
  - The AccountRecord read is Task 1.
  - The headers, the pinned order and "no headers without pins" are Task 3.
  - Note to Self is Tasks 1-3, matching by master key and by ACI is Task 1, the e164 skip is Task 1, and the uncapped merge with its safety bound is Task 1.
  - Following the phone with no reload is the `conversationUpdated` of changed ids (Tasks 1 and 2).
  - No glyph (Task 3 asserts there is none).
  - Placeholders and hidden pinned chats are Task 2; the uncapped merge with the 32 bound is Task 1.
  - Non-goals: there is no write path. Anti-goals: only conversation ids are stored, the renderer gets only the index and placeholders shaped like any conversation, and placeholders are never stored.
- **Types:**
  - `pinned_ids`, `Decoded`, `PinnedRecord`, `load_pinned`, `store_pinned`, `pin_index`, `MAX_PINNED` and `K_PINNED` are defined in Task 1 and used under the same names in Task 2.
  - `pinned` is `Option<u8>` in the core and an integer from 0 to 31 in TypeScript, with `MAX_PINNED = 32` on both sides.
  - `placeholder` and `pinned_placeholders` are defined in Task 2.
  - `splitPinned`, `renderListHead` and `LIST_HEAD_TEXT` are defined in Task 3 only.
- **Review Focus:** each line names its test in its owning task.
