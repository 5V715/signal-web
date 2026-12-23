# Conversation acceptance (message requests) like Signal Desktop: research

Read-only research for signal-web (linked device). Paths: Desktop = `/home/claude/ref/Signal-Desktop`,
Android = `/home/claude/ref/Signal-Android`, core = `/home/claude/signal-web/core`. Line numbers are from the
checked-out trees on 2026-12-23. Tags as in `docs/protocol/signal-facts.md`: CONFIRMED (file:line),
INFERRED (reasoning, not read in source), DIFFERS (Desktop vs signal-web, or the plan differs from Desktop
on purpose).

---

## 0. What the core has today

- **Master key / AEP are kept.** `ProvisionData.master_key: Option<[u8;32]>`, `account_entropy_pool: Option<String>`
  (core/src/provision.rs:106-107, zeroized on drop :119-120); copied into `Account.master_key` /
  `account_entropy_pool` (core/src/account.rs:194-195) and into the session (core/src/client.rs:1045-1046,
  1080-1081). CONFIRMED.
- **Desktop's rule for which key to use:** `masterKey` from provisioning if present, else
  `deriveMasterKey(aep)` = `AccountEntropyPool.deriveSvrKey(aep)` (Desktop ts/textsecure/AccountManager.preload.ts:1366-1374,
  ts/Crypto.node.ts:224-228). The same applies after a `SyncMessage.Keys` (ts/background.preload.ts:3830-3836, 3876).
  CONFIRMED.
  - DIFFERS: `libsignal-account-keys` is only a **dev-dependency** in core/Cargo.toml (section `[dev-dependencies]`
    starts at line 80, crate at line 89, "test vectors"). Deriving from the AEP at runtime needs it moved to
    `[dependencies]` (or the core implements `deriveSvrKey` itself). When the provisioned `masterKey` is present the
    dependency is not needed. CONFIRMED (Cargo.toml) / INFERRED (fix).
- **Keys sync.** The core asks for `Request.Type.Keys` only when no AEP was provisioned (core/src/client.rs:6848-6851),
  but it **does not handle** an incoming `SyncMessage.keys`, `fetchLatest`, `messageRequestResponse` or `blocked`:
  `on_sync_message` matches only `Sent`, `Configuration`, `Contacts`, `_ => {}` (core/src/receive.rs:2779-2806).
  CONFIRMED. The protos are already in core/proto/SignalService.proto (`Blocked` :595, `FetchLatest` :676,
  `Keys` :687, `MessageRequestResponse` :699). CONFIRMED.
- **HTTP to storage.signal.org exists**: `core/src/groups/fetch.rs` (`STORAGE_HOST` :51, one TLS 1.3 connection per
  request through the relay tunnel, Signal roots via `roots_for_host`, zeroized auth header, body cap, timeouts;
  module doc :1-27). `storage.signal.org` is in the TLS pin list (core/src/net/tls.rs:46). A storage-service
  client can reuse this one-shot pattern with a different path, verb, auth header and body. CONFIRMED / INFERRED (reuse).
- **Authenticated chat requests exist**: `chat.request(verb, path, headers, body)` (core/src/client.rs:1170-1181),
  usable for `GET /v1/storage/auth`. CONFIRMED.
- **Protobuf build**: prost via core/build.rs, `PROTOS` list :14-21 (Backup, chat_websocket, DeviceMessages,
  DeviceName, Groups, SignalService), with redacted `Debug` for every generated type (build.rs:1-10). There is **no
  storage proto**: a new `proto/SignalStorage.proto` must be added to `PROTOS`. CONFIRMED.
- **Crypto crates present**: `aes-gcm 0.10`, `hmac 0.12`, `sha2 0.10`, `hkdf 0.12` and zeroizing `hmac013`/`hkdf013`/
  `sha2_011` (core/Cargo.toml:19-36). Enough for every storage key and record. CONFIRMED.
- **Groups**: only `GET /v2/groups` (full state) is fetched (core/src/groups/fetch.rs:53). **No `/v2/groups/logs`,
  no `/v2/groups/joined_at_version`** anywhere in core/src (grep). `GroupState` has no `addedBy`, no invited-by,
  no requesting list (core/src/groups/state.rs:108-123); `membersPendingProfileKey` is decrypted but only to decide
  whether *we* are pending (state.rs module doc :11-13). `GroupContextV2.groupChange` (SignalService.proto:969) is
  not read: `note_group` uses only `masterKey` and `revision` (core/src/receive.rs:1698-1735). CONFIRMED.
- **Current acceptance rule**: `conversation_accepted` (core/src/receive.rs:313-350) = Note to Self, or a chat we sent
  in (`sentin` flag), or a direct chat with a system contact (contact-sync names, :300-311). Its doc says it is
  stricter than Desktop: no profile sharing, no MRR state stored, a group we never posted in is not accepted.
  CONFIRMED.
- **Capability**: we declare `"storage": false` (core/src/account.rs:381). The facts doc §2.5
  (docs/protocol/signal-facts.md:312-330) already notes reading needs no capability on our device (INFERRED there).

---

## 1. Storage service (read-only)

### 1.1 Credentials and hosts: CONFIRMED

- `GET v1/storage/auth` on the **chat service** (authenticated), answers JSON `{username, password}`
  (Desktop ts/textsecure/WebAPI.preload.ts:857 path, :1468-1471 schema, :2067-2075 call).
- The storage calls go to `storageUrl` with **Basic auth username:password** from that answer; the chat credentials
  are never sent there (WebAPI.preload.ts:1833-1849: `defaultUsername/Password` only for `chatService`; the storage
  call spreads `...credentials` = `{username,password}`).
- Host: `https://storage.signal.org` (Desktop config/production.json:3; staging `storage-staging.signal.org`,
  config/default.json:3). Same host as the groups server (WebAPI.preload.ts:863-873 lists `groupLog`, `groups`,
  `storageManifest`, `storageRead` together).
- Desktop fetches fresh credentials **every sync** (`fetchManifest` → `getStorageCredentials()`, storage.preload.ts:1630)
  and keeps them for the record reads of that sync (`itemStorage.put('storageCredentials')` :1631, read at :2448).
  signal-web: memory only for the sync's duration (INFERRED: no reason to persist; Desktop persists them in its item
  store but erases them on reset, storage.preload.ts:3165).
- Responses from storage.signal.org with status < 500 **must carry `x-signal-timestamp`**, else Desktop drops the
  response (a CDN in front has answered 403 itself; acting on it could be destructive) (WebAPI.preload.ts:544-567).
  Worth copying: treat a missing header as a network error. CONFIRMED.
- Content type `application/x-protobuf` for all three calls (WebAPI.preload.ts:2219-2262).

### 1.2 Manifest fetch: CONFIRMED

- `GET /v1/storage/manifest` when the local version is 0/absent; `GET /v1/storage/manifest/version/{v}` otherwise
  (only newer than `v`) (WebAPI.preload.ts:2219-2245: `urlParameters: greaterThanVersion ? '/version/${v}' : ''`;
  Android PushServiceSocket.java:466, 472).
- Answer: protobuf `StorageManifest { uint64 version = 1; bytes value = 2; }` (protos/SignalStorage.proto:20-23).
- **204** = no newer manifest (`sameManifest`), nothing to do (WebAPI.preload.ts:2233-2241 turns 204 into an error;
  storage.preload.ts:1652-1657; Android StorageServiceService.kt:102).
- **404** = the account has no manifest. Desktop then calls `createNewManifest()` and **uploads** one
  (storage.preload.ts:1659-1666, 1396+). DIFFERS for signal-web (read-only): on 404 do nothing, record "no storage
  data", treat all flags as unknown/false. Android maps 404 to `NotFoundError` (StorageServiceService.kt:72). INFERRED
  (our handling).
- A returned version `<=` the local one (except 0/0) is rejected as `versionMismatch` (storage.preload.ts:2940-2953).
- Decrypt: `ManifestRecord = AES-256-GCM-open(value, manifestKey(version))`, value = `iv(12) ‖ ciphertext ‖ tag(16)`
  (`decryptProfile`, ts/Crypto.node.ts:628-650; minimum length 12+16+1 :632; storage.preload.ts:1588-1607).
  Decrypt failure → `cannotDecrypt` (storage.preload.ts:1642-1648).
- `ManifestRecord { uint64 version = 1; repeated Identifier identifiers = 2; uint32 sourceDevice = 3; bytes recordIkm = 4; }`,
  `Identifier { bytes raw = 1; Type type = 2; }`, types UNKNOWN 0, CONTACT 1, GROUPV1 2, GROUPV2 3, ACCOUNT 4,
  STORY_DISTRIBUTION_LIST 5, STICKER_PACK 6, CALL_LINK 7, CHAT_FOLDER 8, NOTIFICATION_PROFILE 9,
  HIDDEN_STICKER_PACK 10, FAVORITE_STICKER_PACK 11 (SignalStorage.proto:45-71).

### 1.3 Reading records: CONFIRMED

- `PUT /v1/storage/read`, body `ReadOperation { repeated bytes readKey = 1; }`, answer
  `StorageItems { repeated StorageItem items = 1; }`, `StorageItem { bytes key = 1; bytes value = 2; }`
  (SignalStorage.proto:25-43; WebAPI.preload.ts:2247-2262; storage.preload.ts:2453-2468).
- Batches of at most **2500** keys (server limit 5120) (ts/services/storageConstants.std.ts:4-5), Desktop runs up to
  5 batches concurrently (storage.preload.ts:2449-2470). signal-web: sequential is fine (INFERRED).
- Desktop only fetches **remote-only** keys: storage IDs in the manifest that no local record carries
  (storage.preload.ts:1918-2061: `localVersions` from conversations' `storageID`, diff → `remoteOnlySet`,
  `fetchRemoteRecords`). So it stores a `storageID` per conversation. A key requested but missing in the answer is
  logged (`keysWithoutRecords`), not an error (:2474-2542).
- An item with no key or no value, or that fails to decrypt, throws `CannotDecryptError` for the whole sync
  (storage.preload.ts:2481-2510); an item whose key was not requested throws (:2516-2525).
- Plaintext: `StorageRecord { oneof record { ContactRecord contact = 1; GroupV1Record groupV1 = 2;
  GroupV2Record groupV2 = 3; AccountRecord account = 4; ... } }` (SignalStorage.proto:73-87).

### 1.4 Key derivation chain: CONFIRMED (ts/Crypto.node.ts)

```
masterKey (32)      = provisioned masterKey, else AccountEntropyPool.deriveSvrKey(aep)      :224-228
storageServiceKey   = HMAC-SHA256(masterKey, "Storage Service Encryption")                   :230-234
manifestKey(v)      = HMAC-SHA256(storageServiceKey, "Manifest_" + decimal(v))               :236-241
itemKey (recordIkm present, non-empty in ManifestRecord.recordIkm):
                    = HKDF-SHA256(ikm = recordIkm, salt = empty,
                                  info = "20240801_SIGNAL_STORAGE_SERVICE_ITEM_" ‖ rawKey, L = 32)  :243-271
itemKey (legacy, no recordIkm)
                    = HMAC-SHA256(storageServiceKey, "Item_" + base64(rawKey))                :258-261
record plaintext    = AES-256-GCM-open(item.value) with iv = first 12 bytes                    :628-650
```

- Note the libsignal `hkdf(outputLength, ikm, info, salt)` argument order (Crypto.node.ts:263-270: `recordIkm` is the
  IKM, the prefix ‖ key the info, salt empty). CONFIRMED.
- recordIkm is taken from the **manifest being processed** (storage.preload.ts:2056-2060) and empty counts as absent
  (`Bytes.isNotEmpty`). CONFIRMED.
- `maybeFixStorageKey` re-derives the storage key from the master key at every sync (storage.preload.ts:2837-2856,
  called :2902). signal-web can derive it per sync and drop it afterwards (INFERRED).

### 1.5 Protos needed (minimum): CONFIRMED field numbers, SignalStorage.proto

Transport: `StorageManifest` (1 version, 2 value), `ManifestRecord` (1 version, 2 identifiers, 4 recordIkm; 3
sourceDevice only for logs), `ManifestRecord.Identifier` (1 raw, 2 type), `ReadOperation` (1 readKey),
`StorageItems` (1 items), `StorageItem` (1 key, 2 value), `StorageRecord` oneof (1 contact, 3 groupV2; others may be
left out of the trimmed proto: prost skips unknown fields, INFERRED).

`ContactRecord` (:113-155) fields used for acceptance:
- `aci` 1 (string) / `aciBinary` 25 (16-byte UUID; Desktop prefers binary, storageRecordOps.preload.ts:1567-1572),
  `pni` 15 / `pniBinary` 26, `e164` 2: identify the conversation. A record without ACI/PNI is dropped; invalid ACI,
  our own id, reserved id: dropped (storageRecordOps.preload.ts:1588-1606).
- `blocked` 9, `whitelisted` 10 (= profileSharing), `blockedAtTimestamp` 27.
- `hidden` 20 → Desktop `removeContact` / `restoreContact` (sets/clears `removalStage`) (storageRecordOps.preload.ts:1822-1832).
- Optional for the trusted-contact rule: `systemGivenName` 17, `systemFamilyName` 18, `systemNickname` 19.
  On a linked device Desktop always takes the remote system names (`!weArePrimary || ...`, storageRecordOps.preload.ts:1700-1725).
  We already get system names from contact sync (receive.rs:300-311), so this is an optional second source.
- Not needed (do not declare in the trimmed proto): `profileKey` 3, `identityKey` 4, `identityState` 5, given/family
  name 6/7, `username` 8, `note` 23, `nickname` 22, `sharedName` 30, mute/archive/etc.

`GroupV2Record` (:167-191) fields used: `masterKey` 1 (identifies the group; required, Desktop throws without it,
storageRecordOps.preload.ts:1442-1444), `blocked` 2, `whitelisted` 3, `blockedAtTimestamp` 13.
Our conversation id is `g:` + hex(SHA-256(masterKey)) (core/src/receive.rs:446-453), so the record maps without
deriving group params. CONFIRMED.

`GroupV1Record` (:158-165): only an id, its flags are reserved; GV1 is ignored (INFERRED: we have no GV1).

`AccountRecord` (:198+): **nothing Desktop reads for acceptance of normal chats.** The only related field is
`releaseNotesChatBlocked` (applied as BLOCK/ACCEPT of the Signal release-notes chat, storageRecordOps.preload.ts:2460-2466).
Do **not** fetch ACCOUNT records: they hold the profile key (1), payments entropy (16), donor subscriber ids (21),
username-link entropy (`usernameLink` 35) and more (SignalStorage.proto:272, 288, 293, 311; `releaseNotesChatBlocked` 50 at :327). INFERRED (recommendation).

### 1.6 How Desktop applies blocked/whitelisted: CONFIRMED (storageRecordOps.preload.ts:1134-1179)

```
if blocked:            applyMessageRequestResponse(BLOCK,  source STORAGE_SERVICE, blockedAt=blockedAtTimestamp)
else if whitelisted:   applyMessageRequestResponse(ACCEPT, source STORAGE_SERVICE)   // also unblocks
else:                  unblock(viaStorageServiceSync)
if !whitelisted:       disableProfileSharing("storage record not whitelisted")
```
Called for contacts (:1802) and GV2 groups (:1513). With source STORAGE_SERVICE an ACCEPT adds a timeline notice only
when it unblocks (conversations.preload.ts:2641-2654). For contacts, `hidden` is applied afterwards (:1822-1832).
`removeContact` sets `removalStage: 'justNotification'`, disables profile sharing and sets the MRR type to UNKNOWN
(conversations.preload.ts:1131-1189); the first incoming message moves it to `'messageRequest'`
(conversations.preload.ts:1634-1643).

### 1.7 When Desktop syncs: CONFIRMED

- At startup after the first authenticated socket connect (or while post-registration syncs are incomplete):
  `enableStorageService({andSync: 'afterFirstAuthSocketConnect'})` (ts/background.preload.ts:2035-2056, helper :1504-1514).
- On `SyncMessage.FetchLatest{type: STORAGE_MANIFEST}` from the phone (background.preload.ts:3795-3797;
  MessageReceiver.preload.ts:3160-3161; proto SignalService.proto:675-684 `UNKNOWN 0, LOCAL_PROFILE 1,
  STORAGE_MANIFEST 2, SUBSCRIPTION_STATUS 3`).
- After a `SyncMessage.Keys` (new master key / AEP): `syncAfterNewKey` (background.preload.ts:3876;
  storage.preload.ts:3114-3142) erases local storage state if the key changed, then syncs.
- Other triggers not relevant here (upload conflicts, key transparency, backups, phone-number-sharing check:
  keyTransparency.preload.ts:247, usernameIntegrity.preload.ts:119, backups/index.preload.ts:1569).
- **No periodic interval** found: every caller is event-driven (grep of `runStorageServiceSyncJob`). The job is
  debounced 500 ms and serialized in a queue (storage.preload.ts:3298-3338). INFERRED (absence of a timer).

### 1.8 Errors and backoff: CONFIRMED

- Network/other errors: logged, sync ends, no retry loop (storage.preload.ts:3325-3327); the next trigger retries.
- `CannotDecryptError` (manifest or item) → `stopStorageServiceSync`: wait per `backOff` = 1 s, 5 s, 30 s, 2 min,
  5 min (storage.preload.ts:162-168, 1366-1369). On a **linked** device: remove `storageKey`, and if the backoff is
  not exhausted send a **Keys sync request** to the phone (:1383-1394). Primary devices re-key instead (:1371-1378).
  `sync()` without a storage key on a linked device also requests keys (:2888-2897).
  signal-web: same, but never re-key/upload (DIFFERS for primaries only, which we are not).
- Unknown record types (not in `validRecordTypes`, :147-161) are remembered in `storage-service-unknown-records`
  with their storageID/version (storage.preload.ts:2000-2008, 2730-2782) so they are not refetched each sync and can
  be reprocessed after an upgrade (`reprocessUnknownFields` :3200). Unknown *fields* are kept for re-upload
  (`addUnknownFieldsToConversation`, storageRecordOps.preload.ts:292-308). A read-only client has no reason to keep
  them (INFERRED): it never writes records back.

### 1.9 Read-only plan in one paragraph (INFERRED)

At start (once per session, after the socket is up) and on FetchLatest STORAGE_MANIFEST / Keys: `GET /v1/storage/auth`
→ `GET /v1/storage/manifest[/version/{last}]` → 204: done; 404: done ("no data"); 200: decrypt, collect CONTACT and
GROUPV2 identifiers only, fetch the ones not seen at that version (or all, simpler and stateless), decrypt each,
decode with a trimmed proto, apply blocked/whitelisted/hidden per §1.6 to known conversations (and keep flags for
unknown direct ids / group ids so the first message lands correctly). Never `PUT /v1/storage/` (modify), never
create a manifest.

---

## 2. SyncMessage.MessageRequestResponse

### 2.1 Proto: CONFIRMED (Desktop protos/SignalService.proto:698-714; core/proto/SignalService.proto:699+)

```
message MessageRequestResponse {
  enum Type { UNKNOWN 0; ACCEPT 1; DELETE 2; BLOCK 3; BLOCK_AND_DELETE 4; SPAM 5; BLOCK_AND_SPAM 6; }
  reserved 1;                 // threadE164
  optional string threadAci = 2;
  optional bytes  groupId   = 3;
  optional Type   type      = 4;
  optional bytes  threadAciBinary = 5;  // 16-byte UUID
}
```

### 2.2 Receive: CONFIRMED (ts/textsecure/MessageReceiver.preload.ts:3330-3375)

- `groupId`, when non-empty, must be **32 bytes** (GROUPV2_ID_LENGTH, :197); otherwise the message is dropped
  (:3342-3350). It is the GV2 group identifier (Desktop's `groupId`, base64), **not** the master key. INFERRED: in
  signal-web, match it against `GroupSecretParams::derive_from_master_key(k).get_group_identifier()` of each known
  group, because our conversation id is SHA-256(masterKey) (receive.rs:446).
- Thread: `threadAciBinary` preferred, else `threadAci` (:3355-3359). Unknown enum value → UNKNOWN (:3360-3365).
- Applied in `MessageRequests.onResponse` (ts/messageModifiers/MessageRequests.dom.ts:33-85): group by groupV2Id
  first, else `lookupOrCreate` the direct conversation by ACI (it **creates** the contact if unknown, :55-60);
  unknown → dropped (:62-67). Calls `applyMessageRequestResponse(type, {source: MRR_SYNC, timestamp: sentAt,
  blockedAt: sentAt, ...})` (:70-78).

### 2.3 applyMessageRequestResponse: CONFIRMED (ts/models/conversations.preload.ts:2603-2826)

- Always sets `messageRequestResponseType = response` (:2682-2684).
- Timeline notices when the response changed: ACCEPT notice (or UNBLOCK if it unblocked) unless it came from storage
  without unblocking (:2641-2654); BLOCK notice when block state changes (:2657-2665); SPAM notice (:2667-2675).
- **ACCEPT** (:2734-2810): `unblock`; `restoreContact` (clear `removalStage`) unless from storage; `enableProfileSharing`;
  if newly accepted, `handleReadAndDownloadAttachments` (sends the pending read receipts / downloads that were held
  back) and avatar fetch (:2745-2767). Only for a **local** action (our own click) does it send a profile key update
  (direct) or promote our pending membership in a group (:2769-2810). A synced ACCEPT never touches the group server.
- **BLOCK** (:2811): `block()` (adds ACI, e164 and/or groupId to the block lists, conversations.preload.ts:1012-1082)
  + `disableProfileSharing("block")`.
- **DELETE** (:2813): `disableProfileSharing("delete")` + `destroyMessages({source:'message-request'})` (local history
  wiped) (:2700-2712).
- **BLOCK_AND_DELETE**: both. **SPAM**: `isReported = true` only. **BLOCK_AND_SPAM**: block + reported (:2727-2731, 2815-2821).
- Leaving the group (`leaveGroupV2`) and closing the conversation happen **only for a local action** (:2715-2726).
  So a synced BLOCK/DELETE of a group does not leave it from this device; the phone does that. CONFIRMED.
- Groups vs direct differ only in: lookup (groupId vs ACI), and the local-only send side (profile key vs promote).
- Blocked-sync (`SyncMessage.Blocked`, lists of e164/ACI/group ids with timestamps) is a second, separate block
  source (MessageReceiver.preload.ts:3122-3123, handler from :4093). The core already *requests* it (client.rs:6847) but ignores
  the answer (receive.rs:2779-2806). INFERRED: handle it alongside MRR.

### 2.4 Effect on notifications and receipts: CONFIRMED

- Blocked sender: the envelope is **dropped after decryption** (no message, no notification, no receipt)
  (MessageReceiver.preload.ts:1653-1661, also on decrypt errors :2074-2078, calls :2856-2860); messages to a blocked
  group are dropped (:2268-2271, 2446-2451, 2572-2577; handleDataMessage.preload.ts:320-331).
- Delivery receipts only for accepted conversations (and sealed-sender, no errors)
  (ts/messages/handleDataMessage.preload.ts:396-423).
- Read receipts only for accepted conversations (ts/util/markConversationRead.preload.ts:263-270); on accept the held
  ones are sent via `handleReadAndDownloadAttachments` (conversations.preload.ts:2747).
- Notifications **are** shown for message requests, but with the generic text "Message Request"
  (`icu:message--getNotificationText--messageRequest`, ts/util/getNotificationTextForMessage.preload.ts:30-32).
  `maybeNotify` has no acceptance gate itself (ts/messages/maybeNotify.preload.ts:102-150, mute check in
  `isAllowedByConversation`). Blocked: never reaches it (dropped earlier).
- Attachments are auto-downloaded only when accepted or outgoing (ts/util/queueAttachmentDownloads.preload.ts:85);
  profile avatars likewise (conversations.preload.ts:5528-5544).

---

## 3. addedBy (who added us to a group)

### 3.1 Where Desktop gets it: CONFIRMED (ts/groups.preload.ts)

1. **Invited (pending) member**: `MemberPendingProfileKey.addedByUserId` (protos/Groups.proto:40-44) in the group
   **state**; Desktop takes it first: `pendingMembersV2.find(our ACI or PNI).addedByUserId || newAttributes.addedBy`
   (groups.preload.ts:3299-3304). Available from plain `GET /v2/groups`, no logs needed. The core decrypts this list
   already but discards everything except "are we pending" (core state.rs:11-13). CONFIRMED.
2. **Added as full member, via a group change**: `applyGroupChange`, AddMemberAction for our ACI →
   `addedBy = sourceServiceId` (the change's `Actions.sourceUserId`, Groups.proto:247, decrypted at
   groups.preload.ts:6640-6657), or our own ACI if we had requested to join (:5463-5467); approval of our join request →
   `addedBy = ourAci` (:5941-5943).
3. **Added, seen only through a full state** (first fetch / rejoin): `applyGroupState` sets
   `addedBy = sourceServiceId` if we were not a member before and `member.joinedAtVersion === version` of that state
   (groups.preload.ts:6266-6281); `sourceServiceId` is only passed for a first fetch or rejoin and comes from the
   accompanying change (groups.preload.ts:4713-4723). Without a change (state-only fetch) `addedBy` stays unset.
4. Leaving clears it (`result.left → addedBy = undefined`, :6020-6023).

### 3.2 How Desktop obtains the change: CONFIRMED

- **Single change in the message**: the `DataMessage.groupV2.groupChange` (signed, SignalService.proto field 3) is
  processed directly for the initial creation, while awaiting approval, or when exactly one version up
  (groups.preload.ts:3746-3760). An untrusted change must pass `verifyNotarySignature(serverPublicParams, actions,
  serverSignature)` or it is dropped (:3766-3791). This is the usual path for "X added you".
- **Logs**: `updateGroupViaLogs` (groups.preload.ts:4215-4310) → `getGroupLog` (WebAPI.preload.ts:5189-5270):
  if the start version is unknown (first fetch), `GET /v2/groups/joined_at_version` (protobuf `Member`, field 5
  `joinedAtVersion`) (:5206-5227), then `GET /v2/groups/logs/{start}?includeFirstState=true&includeLastState=true&
  maxSupportedChangeEpoch=N` with header `Cached-Send-Endorsements: <secs|0>` (:5229-5245). Auth: same group Basic
  auth as `/v2/groups` (:5193-5196). 206 = paginated, `Content-Range` parsed (:5250-5270). Body: `GroupChanges {
  repeated GroupChangeState { GroupChange groupChange = 1; Group groupState = 2; } groupChanges = 1;
  bytes group_send_endorsements_response = 2; }` (Groups.proto:299-307). `GroupChange { bytes actions = 1;
  bytes serverSignature = 2; uint32 changeEpoch = 3; }` (:281-283).
- Fallback on 403 log access denied / temporal auth failure: full state (`updateGroupViaState`) (groups.preload.ts:3831-3890),
  which yields no addedBy.

### 3.3 Minimal fetch for signal-web: INFERRED

- Invites: keep our entry's `addedByUserId` from the state we already fetch (decrypt as service id with the group
  secret params). Zero new requests.
- Full adds: cheapest is the `groupChange` embedded in the message that added us (verify the notary signature with the
  pinned server params, decrypt `Actions`, take `sourceUserId` if an AddMember/PromotePending action targets our ACI).
  Robust alternative: one `GET /v2/groups/joined_at_version`, then one `GET /v2/groups/logs/{joinedAt}?includeFirstState=true&includeLastState=false&maxSupportedChangeEpoch=…`
  and read only the **first** `GroupChangeState.groupChange` (the change at our join revision): its `sourceUserId`
  is the adder (or ourselves for link-join/approval). Pagination is not needed for that first entry.
  Changes are server-signed inside the authenticated TLS response; Desktop treats log changes as trusted
  (signature check only for `!isTrusted` message changes, groups.preload.ts:3766). INFERRED.
- Desktop extra effect worth noting: when just added, **added by a blocked contact → leave the group**; group itself
  blocked → leave; **added by a trusted contact → enableProfileSharing** (= the group becomes accepted)
  (groups.preload.ts:3299-3361). The auto-leave writes to the group server; for read-only, only the
  "trusted adder → accepted" part applies (DIFFERS by choice).

---

## 4. isConversationAccepted: full rule, CONFIRMED (ts/util/isConversationAccepted.dom.ts:21-122)

```
accepted(c) =
  isMe(c)                                             → true            :25-27
  c.removalStage !== undefined                        → false           :33-35
  c.messageRequestResponseType == ACCEPT              → true            :37-39
  hasRequestedToJoin (our ACI in pendingAdminApprovalV2) → true          :49-55
  otherwise any of:
    isFromOrAddedByTrustedContact(c)                                    :74, :103-122
       direct: isMe || isInSystemContacts || profileSharing             :85-101
       group : addedBy's conversation exists and isTrustedContact(it)
    sentMessageCount > 0                                                :57, :75
    messageCountBeforeMessageRequests > 0                               :58-60, :76
    isEmptyPrivateConvo  = messageCount==0 && direct && !ignoreEmptyConvo   :64-67
    isEmptyWhitelistedGroup = messageCount==0 && group && profileSharing    :68-71
```

- Note: for **groups**, `profileSharing` itself is only consulted when the group is empty; a non-empty whitelisted
  group is accepted through ACCEPT (storage whitelisted → ACCEPT, §1.6), sent messages, or the adder. CONFIRMED.
- `isInSystemContacts`: direct and (`name` set, or non-empty `systemGivenName`/`systemFamilyName`)
  (ts/util/isInSystemContacts.std.ts:4-19). The core's `is_system_contact` matches this (receive.rs:300-311).
- `profileSharing` gets set by: ACCEPT (any source), storage `whitelisted`, our own sent message carrying our profile
  key (`sourceServiceId === ourAci` → `profileSharing: true`, ts/messages/handleDataMessage.preload.ts:733-736),
  added to a group by a trusted contact (groups.preload.ts:3355-3360). Cleared by block/delete/remove and by storage
  `!whitelisted` (§1.6, §2.3).
- `messageCountBeforeMessageRequests`: a legacy migration counter; in the checked-out TS it is only ever reset to
  `undefined` (ts/util/cleanup.preload.ts:380, 471). For signal-web it is always 0 (INFERRED; SQL migrations not in
  the sparse checkout).
- `removalStage`: `'justNotification'` after a contact is removed/hidden (no MR UI until a message arrives),
  `'messageRequest'` after the next incoming message (conversations.preload.ts:1149, 1634-1643); either value makes
  the chat **not accepted**. Cleared by restoreContact / local ACCEPT.
- `hasRequestedToJoin`: we asked to join via link and await admin approval (`pendingAdminApprovalV2`); Desktop also
  sets ACCEPT locally on join-via-link (conversations.preload.ts:2900-2906).
- Blocked: `isBlocked` = ACI in blocked ACIs, or e164 in blocked numbers, or groupId in blocked groups
  (ts/util/isBlocked.std.ts:12-40). Not part of `isConversationAccepted`; its effect is that messages are dropped
  before they exist (§2.4). A BLOCK response sets `messageRequestResponseType` to BLOCK (not ACCEPT) and disables
  profile sharing, so a blocked chat that becomes unblocked without ACCEPT is a message request again.
- Uses of the rule: delivery receipts (§2.4), read receipts, notification text, attachment/avatar auto-download,
  link previews / group call creation (handleDataMessage.preload.ts:889-892), timeline loading
  (conversations.preload.ts:1754, 1890), and the UI's `acceptedMessageRequest` (ts/util/getConversation.preload.ts:159).

DIFFERS (current core, receive.rs:313-350): missing removalStage, MRR ACCEPT, hasRequestedToJoin, profileSharing
(direct and empty group), addedBy-trusted, and isEmptyPrivateConvo. Each missing input maps to one source above:
storage (whitelisted/blocked/hidden), MRR sync, Blocked sync, group state (`addedByUserId`, requesting list),
group change (`sourceUserId`), own sent messages (have).

---

## 5. Security notes (INFERRED unless cited)

**Decrypted:**
- Manifest: a list of opaque 16-byte storage IDs with types, version, recordIkm. Low sensitivity but recordIkm is key
  material.
- Records: if decoded with the full proto, a ContactRecord carries profile keys, identity keys, names, e164, notes,
  nicknames (SignalStorage.proto:125-155); AccountRecord carries our profile key, payments entropy, donor ids,
  username-link entropy, settings; GroupV2Record carries the group master key. Mitigation: fetch **only CONTACT and
  GROUPV2** IDs, and decode with a **trimmed** proto that declares only the fields in §1.5 (prost skips the rest
  during parsing, so profile/identity keys never become fields). The plaintext buffer itself still contains them:
  hold it in a `Zeroizing<Vec<u8>>` and drop it right after decode, as the core does for other secrets
  (fetch.rs doc :10-12; build.rs redacted Debug :1-10).
- Group logs / embedded change: decrypt only `sourceUserId` and the AddMember target; titles etc. are not needed.

**Memory only (never stored, never logged):**
- Storage credentials (`username`/`password` from `/v1/storage/auth`) — per sync.
- storageServiceKey, manifest keys, item keys, recordIkm — derive per sync from the stored master key and zeroize
  (hmac013/hkdf013 with zeroize are already dependencies, Cargo.toml:34-36).
- Decrypted manifest and record plaintexts.
- Group change actions / log bodies.
- Errors as fixed strings with status only (pattern of fetch.rs:26-27); no ids or bodies in logs. Desktop logs only
  redacted storage IDs (`redactStorageID`, ts/util/privacy.node.ts:38).

**Stored (minimum), in the encrypted store:**
- Per conversation: `blocked` (+ optional blockedAt), `profileSharing` (whitelisted), `removalStage` (from `hidden`),
  `messageRequestResponseType` (from MRR / storage), and for groups `addedBy` (an ACI) and "we requested to join".
- Optional for incremental sync: last manifest version and, per conversation, its storageID; otherwise refetch all
  CONTACT/GROUPV2 records each sync (stateless; a few thousand keys at most, 2500 per request).
- Flags for not-yet-known conversations keyed by our ids (`aci` string / `g:<sha256(masterKey)>`), so a first incoming
  message is classified correctly. Do not store group master keys from storage for groups we are not in unless the
  group feature needs them (Desktop creates conversations for them and fetches state, storageRecordOps.preload.ts:1433-1556;
  a read-only acceptance feature does not need to).
- Never: profile keys or identity keys from storage records (Desktop applies identity/verified from storage,
  storageRecordOps.preload.ts:1738-1785; skip, the core has its own identity store), AccountRecord contents.

**Writes to servers:** none. No `PUT /v1/storage/`, no manifest creation on 404, no group leave on synced BLOCK, no
profile-key send on synced ACCEPT (Desktop does the last two only for local actions, §2.3). The only outgoing
message the feature may add is a `Request{KEYS}` sync to our own devices on decrypt failure, as Desktop does
(storage.preload.ts:1383-1394).
