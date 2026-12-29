# Signal facts for M2 (media) and M3 (names, history)

Verified 2026-12-03 against Signal's own source. Every fact names repo, revision and
path (line numbers at that revision). Quotes are kept under 15 words; the rest is
paraphrase.

Status labels:

- **CONFIRMED**: seen in Signal source (or, where marked, in Signal's official blog).
- **INFERRED**: follows from source but is not stated directly; the reasoning is given.
- **UNVERIFIED**: could not be checked; treat as an assumption.

## Sources

| Short name | Repo | Revision |
|---|---|---|
| `libsignal` | signalapp/libsignal | tag `v0.108.1` (`8bb22ec0`, 2026-11-17), the version signal-web pins |
| `Desktop` | signalapp/Signal-Desktop | `main` @ `c1bd1e30` (2026-12-03), `8.40.0-alpha.1`, uses libsignal-client 0.108.8 |
| `Android` | signalapp/Signal-Android | `main` @ `309a6c54` (2026-12-02), tag `v8.38.1`, uses libsignal-client 0.108.8 |
| `Server` | signalapp/Signal-Server | `main` @ `82ca35c0` (2026-12-01), tag `v20261201.0.0` |
| `Blog` | signal.org/blog/a-synchronized-start-for-linked-devices | (official post on link-and-sync) |

Desktop and Android both use libsignal 0.108.8, the same minor line as our v0.108.1.

---

## 1. Attachments (M2a)

### 1.1 CDN location per `cdnNumber`: CONFIRMED (as expected, with one note)

- Hosts: `0 → https://cdn.signal.org`, `2 → https://cdn2.signal.org`,
  `3 → https://cdn3.signal.org` (Desktop `config/production.json` L4-8; Android
  `app/build.gradle.kts` L275-277). No cdn 1.
- Path: `/attachments/<id>` for every CDN. For cdn 0 the id is the `cdnId` (fixed64)
  printed in decimal; for cdn 2/3 it is the URL-encoded `cdnKey`.
  - Android `lib/libsignal-service/.../internal/push/PushServiceSocket.java` L150-151
    (`"attachments/%d"` for the id, `"attachments/%s"` for the key), L398-414.
  - Desktop `ts/textsecure/WebAPI.preload.ts` L4338-4358 (`/attachments/${encodeURIComponent(cdnKey)}`,
    `cdnNumber ?? 0`), L4377-4385 (unknown cdn number falls back to cdn 0 and the
    origin is asserted); `ts/textsecure/downloadAttachment.preload.ts` L68-72
    (`cdnId || cdnKey`); `ts/textsecure/processDataMessage.preload.ts` L125-138
    (missing `cdnNumber` means 0; `cdnId == 0` is treated as absent).
- Key format (CONFIRMED): the server generates `cdnKey` as URL-safe base64 of 15 random
  bytes, so 20 chars from `[A-Za-z0-9_-]` (Server `.../attachments/AttachmentUtil.java`
  L15-19). New uploads go only to cdn 2 or 3, picked by experiment
  (`.../controllers/AttachmentControllerV4.java` L128-132). cdn 0 is legacy only.
- Note for history import: a backup `FilePointer` has only a string `transitCdnKey`.
  Android writes its stored `remoteLocation` there for every cdn number (Android
  `app/.../backup/v2/util/ArchiveConverterExtensions.kt` L186-190). So a cdn-0
  pointer from an archive arrives as a **decimal string key**, not as `cdnId`
  (INFERRED from the shared `remoteLocation` column).

### 1.2 Request headers: CONFIRMED (none needed)

- Transit-tier downloads send no auth headers. Android passes an empty map
  (`SignalServiceMessageReceiver.java` L110, `Collections.emptyMap()`). Desktop's
  `getAttachment` passes no `headers` (WebAPI L4338-4358). Only backup-tier (paid
  media) downloads carry credential headers (Android L152/L194; Desktop L4360-4375).
- `Range` is used only to resume a download (Desktop L4434-4437).

### 1.3 Encryption format: CONFIRMED (as expected)

- Key = 64 bytes: AES-256 key (first 32) ‖ HMAC-SHA256 key (last 32). Desktop
  `ts/AttachmentCrypto.node.ts` L624-636 (`splitKeys`); `ts/types/Crypto.std.ts`
  L19-32 (`IV_LENGTH = 16`, `MAC_LENGTH = 32`, `KEY_SET_LENGTH = 64`).
- Blob = IV(16) ‖ AES-256-CBC ciphertext (PKCS#7, Node default) ‖ HMAC(32).
  - The IV is the first 16 bytes of the blob: Desktop `ts/util/decipherWithAesKey.node.ts`
    L30-40 (`aes-256-cbc` with that IV).
  - The MAC is HMAC-SHA256(mac key, **IV ‖ ciphertext**), i.e. over everything except
    the last 32 bytes: `ts/util/getMacAndUpdateHmac.node.ts` L14-50 (holds back the
    last `MAC_LENGTH` bytes); its place in the pipeline is AttachmentCrypto.node.ts L442-452.
  - Android does the same: `AttachmentCipherInputStream.kt` L237-297 (MAC check over
    `streamLength - macLength`, then CBC decrypt).
- `digest` = SHA-256 of the **whole downloaded blob** (IV ‖ CT ‖ MAC). Desktop hashes
  the stream before stripping the MAC (`peekAndUpdateHash(digest)` sits before
  `getMacAndUpdateHmac`, L446-449), compared in constant time in `checkIntegrity`
  (L680-700). Android `AttachmentCipherStreamUtil.kt` L36-50 says the digest
  "includes the IV prefix and HMAC suffix".
- Order: Android checks MAC and digest over the whole file before it decrypts
  (`verifyMacAndMaybeEncryptedDigest`, L277-280). Desktop streams and rejects at the end
  on a bad MAC, then a bad digest (L470-495), before it uses the output. Both truncate to
  `size`. Desktop `ts/util/trimPadding.node.ts` L10-31 drops everything
  after `size` bytes; Android `LimitedInputStream(decryptingStream, plaintextLength)`
  (L287).
- Plaintext padding is **zero bytes** up to the bucket size (Desktop
  `ts/util/logPadding.node.ts` L14-27, "zero-filled"; Android
  `internal/crypto/PaddingInputStream.java` L20-45, returns `0x00`). **Neither receiver
  checks** that the padding is zero: both just cut it off. iOS: UNVERIFIED (not checked).
- Alternative integrity check: a pointer can carry `plaintextHash` (SHA-256 of the
  unpadded plaintext) instead of `digest`. Desktop accepts either
  (downloadAttachment.preload.ts L139-145, L284-299). Live `AttachmentPointer`s carry
  `digest`. Backup/link-and-sync `FilePointer`s carry **either** `encryptedDigest`
  **or** `plaintextHash` (libsignal `rust/message-backup/src/proto/backup.proto`
  L821-828; Android ArchiveConverterExtensions.kt L192-201: `plaintextHash` for
  attachments archived to the paid media tier, `encryptedDigest` for transit-only ones).
- Known-answer test vectors: none found. Desktop `ts/test-electron/Crypto_test.preload.ts`
  L575+ and Android `AttachmentCipherTest.kt` only do round trips (random keys, a
  fixture file). Task 4 needs a `#[cfg(test)]` encryptor written from this section.

### 1.4 Padding bucket formula (bounds the download): CONFIRMED

- `padded(size) = max(541, floor(1.05 ^ ceil(log(size) / log(1.05))))`.
  - Desktop `ts/util/logPadSize.std.ts` L4-9; Android `PaddingInputStream.java` L58-60
    (same formula, `Math.pow`/`Math.log` in doubles).
- `ciphertext_len(p) = 16 + (floor(p / 16) + 1) * 16 + 32` (PKCS#7 always adds 1-16
  bytes). Desktop `ts/util/AttachmentCrypto.std.ts` L9-24; Android
  `AttachmentCipherStreamUtil.kt` L18-24.
- Expected transit blob length = `ciphertext_len(padded(size))`
  (`getAttachmentCiphertextSize`, AttachmentCrypto.std.ts L26-44).
- Desktop allows **5 % slack** over that before failing, and only logs when the body is
  between 100 % and 105 % (`checkSize`, downloadAttachment.preload.ts L384-390,
  L421-448, "TODO ... remove size buffer").
- `size == 0`: in JS/Java `log(0) = -inf`, which gives `padded = 541` (INFERRED from
  the float semantics; empty attachments are legal, backup.proto L830-832).
- Examples (computed with the formula): size 1000 → padded 1020 → blob 1072;
  1 000 000 → 1 041 743 → 1 041 792; 100 MiB → 107 335 738 → 107 335 792.
- Rust note (INFERRED): `f64::powf`/`ln` may differ from Java/JS in the last ulp, so an
  exact-bucket check can be off by one bucket at boundaries. Use the formula plus
  Desktop's 5 % slack as the **upper bound**, never as an exact-length check.

### 1.5 `incrementalMac` / `chunkSize`: CONFIRMED (optional, safe to ignore)

- Both are optional. Android: "If 0, incremental mac validation is disabled"
  (`AttachmentCipherInputStream.kt` L49, L76, L254). Desktop validates only when both
  are present (`AttachmentCrypto.node.ts` L428-440). The digest and the full MAC are
  still checked either way, so a whole-file download that checks digest and MAC can
  ignore them. They exist for streaming playback (verifying chunks before the end).

### 1.6 CDN retention ("45 days"): CONFIRMED by the Blog; the source has no fixed number

- Blog: attachments are deleted **45 days after upload**; link-and-sync carries "your
  last 45 days of media"; older media "cannot synchronize".
- Source (CONFIRMED): Desktop treats the transit tier as available for message-queue
  time + 5 days. The queue time comes from remote config `global.messageQueueTimeInSeconds`,
  with a floor of 30 days (`ts/util/mightStillBeOnTransitTier.std.ts` L11-37;
  `ts/util/getMessageQueueTime.std.ts` L8-19; `MONTH = DAY * 30` in
  `ts/util/durations/constants.std.ts` L9). Server code has no CDN lifecycle setting
  (it is infra config; nothing in `service/src/main` sets it).
- Expiry looks like this: **404** on cdn 2/3, **403** on cdn 0 ("CDN 0 can return 403
  which means the same as 404", Desktop `ts/util/downloadAttachment.preload.ts`
  L152-172). No 410 is seen in the source.
- `uploadTimestamp` on the pointer lets a client guess "probably expired" before
  downloading (Desktop mightStillBeOnTransitTier.std.ts L23-35).

### 1.7 Re-upload / backfill for linked devices: CONFIRMED, **it exists** (differs from the design)

- `SyncMessage.AttachmentBackfillRequest` (field 24) / `AttachmentBackfillResponse`
  (field 25): Android `lib/libsignal-service/src/main/protowire/SignalService.proto`
  L849-883, L909-910. Our `core/proto/SignalService.proto` already has them (L847-905).
- A **linked** device sends the request (a sync message to its own ACI) naming the
  message (`AddressableMessage`) and conversation (`ConversationIdentifier`). Desktop
  `ts/textsecure/SendMessage.preload.ts` L2122-2152; Android linked-device side
  `app/.../jobs/AttachmentBackfill.kt` L87+ ("if isPrimaryDevice return").
- The **primary** (phone) handles it: it finds the message, re-uploads every attachment
  it still has data for whose upload is older than 3 days, and answers with fresh
  `AttachmentPointer`s, or `PENDING` / `TERMINAL_ERROR` / `MESSAGE_NOT_FOUND`
  (Android `app/.../messages/SyncMessageProcessor.kt` L1747-1800;
  `MultiDeviceAttachmentBackfillUpdateJob.kt` L26, L41).
- Supported kinds: message attachments, long-text, stickers. Not supported: quotes,
  link previews, contact avatars, stories (Desktop
  `ts/jobs/helpers/attachmentBackfill.preload.ts` L360-398).
- Gate: the account capability `attachmentBackfill`, which follows the **primary**
  device (`PRIMARY_DEVICE`, visible to self). Server
  `.../storage/DeviceCapability.java` L18; Desktop checks it on our own conversation
  (attachmentBackfill.preload.ts L60-67). signal-web declaring `attachmentBackfill: false`
  for itself (core/src/account.rs L377) does not affect this.
- Desktop waits 10 s for a first response (attachmentBackfill.preload.ts L48).

### 1.8 TLS for the CDN hosts: **differs from our code** (roots), TLS 1.3 partly verified

- **Trust roots (CONFIRMED for Android direct, CONFIRMED for cdn.signal.org by a third
  party, INFERRED for cdn2/cdn3):** Signal's clients verify all three CDN hosts against
  **Signal's private root only**, not public roots.
  - Android direct config: cdn 0/2/3 use `serviceTrustStore`
    (`app/.../push/SignalServiceNetworkAccess.kt` L263-267), the same store as chat.
    That store (`app/src/main/res/raw/whisper.store`, 1601 bytes, password
    `whisper`) holds one certificate, `CN=Signal Messenger, O=Signal Messenger, LLC`,
    valid 2022-01-26 to 2032-01-24 (read from the file). It is loaded as the **only**
    trust anchors (`BlacklistingTrustManager.java` L92-99). If cdn2/cdn3 served public
    certificates, Android direct downloads would fail; hence INFERRED for those two.
  - Desktop passes `certificateAuthority` (the same Signal root, `config/default.json`
    L23) on every CDN request (WebAPI L4396, L4440).
  - Third party: an ImmuniWeb scan of cdn.signal.org (2024-09-24) lists the issuer as
    Signal Messenger, an "untrusted" certificate for browsers.
  - The Signal root in Desktop's config has SHA-256 `DD:B0:F9:2B:…:F6:5A`, the same as our
    `core/res/signal.cer` (checked with openssl).
- **TLS 1.3:** cdn.signal.org supported TLS 1.0-1.3 in the 2024 ImmuniWeb scan
  (third-party, not Signal source). cdn2/cdn3: **UNVERIFIED**. The workspace proxy
  refuses CONNECT to `*.signal.org` (HTTP 403), so no `curl --tlsv1.3` test was
  possible. Android uses OkHttp `MODERN_TLS`/`RESTRICTED_TLS` (TLS 1.2 + 1.3), so the
  Android source does not prove 1.3 support either.

### 1.9 Size limits (input for the builder's size cap): CONFIRMED

- Desktop: outgoing limit = remote config `global.attachments.maxBytes` (fallback
  100 MiB); incoming limit `global.attachments.maxReceiveBytes` (fallback 1.25 ×
  outgoing); auto-download fallback 200 MiB (`ts/types/AttachmentSize.std.ts` L38-79).

---

## 2. Facts for the later plans

### 2.1 Contact-sync blob: CONFIRMED, **no profile keys**

- The blob is an ordinary attachment (same encryption and padding). The phone uploads it
  through the normal attachment upload (Android `app/.../jobs/MultiDeviceContactUpdateJob.kt`
  L240).
- Decrypted content is a stream of records: varint length, `ContactDetails` protobuf,
  then `avatar.length` raw avatar bytes if an avatar is present (Desktop
  `ts/textsecure/ContactsParser.preload.ts` L192-216 writer, L260-272 reader with
  `getTrailerSize = avatar.length`).
- `ContactDetails` fields: `number`(1), `name`(2), `avatar`(3), `expireTimer`(8),
  `aci`(9), `inboxPosition`(10), `expireTimerVersion`(12), `aciBinary`(13, 16-byte
  UUID). **`profileKey` (6) is reserved, so the phone no longer sends it**; the same goes for
  blocked/verified/archived (Desktop `protos/SignalService.proto` L971-991; ours
  matches, `core/proto/SignalService.proto` L969-989).

### 2.2 Profile fetch and name decryption: CONFIRMED

- Endpoint (chat service, over the existing chat connection): `GET /v1/profile/{aci}/{version}`,
  where `version` = hex `ProfileKeyVersion` from zkgroup `ProfileKey::get_profile_key_version(aci)`.
  An optional `/{credentialRequest}?credentialType=expiringProfileKey` asks for a profile-key
  credential (needed for groups). Server `.../controllers/ProfileController.java` L107,
  L228-244, L263-284; Desktop WebAPI L2413-2436 (`getProfileUrl`), L2438-2457
  (authenticated), L2687-2722 (unidentified, with access key or group-send token).
- Name: base64 `name` → IV(12) ‖ AES-256-GCM ciphertext+tag, key = the 32-byte profile
  key; plaintext = given name, `0x00`, family name, zero padding (Desktop
  `ts/Crypto.node.ts` L628-700, `decryptProfile`/`decryptProfileName`).
  signal-web reads the name from the same anonymous (unauthenticated, access-key) fetch
  that gives the avatar path (`profile::fetch_profile`); no authenticated fetch is made.
- Profile keys come from: data messages (`DataMessage.profileKey`), storage-service
  `ContactRecord.profileKey` (2.5), and the link-and-sync archive `Contact.profileKey`
  (2.4). **Not from contact sync** (2.1).

### 2.3 Groups v2: CONFIRMED

- Auth credentials: `GET /v1/certificate/auth/group?redemptionStartSeconds=…&redemptionEndSeconds=…&zkcCredential=true`
  on the chat service (Server `.../controllers/CertificateController.java` L46, L100-104;
  Desktop WebAPI L835, L4760-4780; Desktop also sends `v101=true`).
- Group state: `GET /v2/groups` on **storage.signal.org** (Desktop routes `groups` to
  `storageService`, WebAPI L857, L5086-5103). Authorization: Basic
  base64(`hex(groupPublicParams):hex(authCredentialPresentation)`) (WebAPI L4751-4758).
  Response: protobuf `GroupResponse { Group group; bytes group_send_endorsements_response }`
  (Desktop `protos/Groups.proto` L290-293).
- Title: `Group.title` (bytes) → `GroupSecretParams` `decrypt_blob_with_padding` →
  `GroupAttributeBlob { oneof content { string title = 1; … } }` (Desktop
  `ts/groups.preload.ts` L7167-7180; Groups.proto L73-79, L93-100; libsignal
  `rust/zkgroup/src/api/groups/group_params.rs` L200-215).
- zkgroup crate: package `zkgroup` (crate version 0.9.0) in the libsignal workspace at
  tag **v0.108.1** (`rust/zkgroup/Cargo.toml` L7-8); depend on it via the same git tag
  as the other libsignal crates. Server public params (needed to verify credentials):
  Desktop `config/production.json` `serverPublicParams`. WASM build of zkgroup:
  UNVERIFIED.

### 2.4 Link-and-sync history transfer: CONFIRMED

1. **Opt-in by the linking device:** the QR/URL must list the capability `backup5`
   (`sgnl://linkdevice?uuid=…&pub_key=…&capabilities=…`). Desktop
   `ts/textsecure/Provisioner.preload.ts` L425-433, `ts/types/LinkedDevices.std.ts`
   L54-57 (`backup5 = 'backup5', // link'n'sync support`); Android
   `app/.../linkdevice/LinkDeviceViewModel.kt` L176-179, L433-436. signal-web currently
   sends only `nopni,nopni2` (`core/src/provision.rs` L233, L478).
2. **Key:** the phone puts a one-time 32-byte `ephemeralBackupKey` (a `BackupKey`) in the
   `ProvisionMessage` (field 14; Desktop `ts/util/assembleProvisioningEnvelope.preload.ts`
   L19-65; our `core/proto/DeviceMessages.proto` L43; Android `LinkDeviceRepository.kt`
   L223-260). The linked device derives `MessageBackupKey(backupKey, backupId =
   backupKey.deriveBackupId(ownAci))` (Desktop `ts/services/backups/crypto.preload.ts`
   L65-73).
3. **Who uploads what:** after the device is linked, the phone exports a backup-format
   archive (`BackupMode.LINK_SYNC`, no message cutoff: Android
   `app/.../backup/v2/BackupRepository.kt` L821-847), uploads it as a transit-tier
   attachment blob, then calls `PUT /v1/devices/transfer_archive` with
   `{destinationDeviceId, destinationDeviceRegistrationId, transferArchive: {cdn, key}}`
   or `{error: RELINK_REQUESTED | CONTINUE_WITHOUT_UPLOAD}` (Android
   `LinkDeviceRepository.kt` L351-434, L519-535; Desktop WebAPI L2570-2594).
4. **Linked device:** long-polls `GET /v1/devices/transfer_archive?timeout=<1..3600 s>`
   (200 = JSON `{cdn, key}` or `{error}`, 204 = poll again). Server
   `.../controllers/DeviceController.java` L517-562 (`@Min(1) @Max(3600)`); Desktop
   WebAPI L2596-2635 (5-minute polls up to 1 h). Then it downloads
   `cdn{cdn}/attachments/<key>` with no auth (Desktop WebAPI L3437-3453
   `getEphemeralBackupStream`; Android `SignalServiceMessageReceiver.java` L213-218).
   Error handling: `RELINK_REQUESTED` → relink; `CONTINUE_WITHOUT_UPLOAD` → proceed
   with no history; 404 → no history (Desktop `ts/services/backups/index.preload.ts`
   L1373-1420).
5. **Archive format:** this is **not** the attachment format. File = IV ‖ AES-256-CBC(gzip(
   varint-delimited `Frame` protobufs)) ‖ HMAC-SHA256, with keys from the
   `MessageBackupKey`. There is no padding bucket and no digest, and the HMAC covers
   everything before it. Desktop index.preload.ts L710-778 (MAC pass, then decrypt → gunzip →
   `DelimitedStream`); libsignal `rust/message-backup/src/frame.rs` (reader
   `FramesReader`: optional `"SBACKUP\x01"` magic + forward-secrecy metadata, otherwise
   the legacy layout). Link-and-sync uses the **legacy layout (no magic, no
   forward-secrecy metadata)**: Android `lib/archive/.../stream/EncryptedBackupWriter.kt`
   L94-118 (`createForLocalOrLinking`, `forwardSecrecyToken = null`). libsignal v0.108.1
   ships this reader and validator in crate `libsignal-message-backup`; whether it builds
   for wasm32 is UNVERIFIED.
6. **Content:** it includes all expiring messages and view-once attachments (Desktop
   `ts/services/backups/policy.std.ts` L63-70). Useful fields (libsignal backup.proto):
   `Contact` (L246+) has `aci`, `profileKey`(9), `profileGivenName`(11),
   `profileFamilyName`(12), `nickname`(16), `systemGivenName`(18); `Group` (L301+) has
   `masterKey`(1) and a `snapshot` with the **plaintext** `title` (L322-326);
   `ChatItem` (L484+) has `dateSent`, `expireStartDate`, `expiresInMs`, and
   incoming/outgoing receive times.
7. **Attachments in the archive:** `FilePointer.LocatorInfo` (backup.proto L813-870)
   carries `key`, `size`, `transitCdnKey`/`transitCdnNumber`/`transitTierUploadTimestamp`,
   and `encryptedDigest` or `plaintextHash`. Android fills the transit locator whenever
   it has one (`ArchiveConverterExtensions.kt` L172-205). These are **transit-tier,
   CDN-downloadable pointers, no auth**, valid until the 45-day transit expiry (Blog:
   pointers are used "to fetch and decrypt attachments on demand"). Older ones 404/403
   and can only come back through attachment backfill (1.7), or the paid backup tier
   (out of scope).

### 2.5 Storage service on linked devices: CONFIRMED (usable)

- Desktop, itself a linked device, reads it. Credentials: `GET /v1/storage/auth` (chat)
  → Basic auth for storage.signal.org; `GET /v1/storage/manifest`, `PUT /v1/storage/read`
  (Desktop WebAPI L845, L860-862, L2134-2340).
- Keys: master key = `AccountEntropyPool.deriveSvrKey(aep)` (ProvisionMessage
  `accountEntropyPool`, field 15; the legacy `masterKey` field 13 also exists);
  storage service key = HMAC-SHA256(master key, "Storage Service Encryption"); manifest
  key = HMAC(storageKey, "Manifest_<version>"); item key = HKDF over `recordIkm` with
  info `"20240801_SIGNAL_STORAGE_SERVICE_ITEM_" ‖ key`, or legacy HMAC "Item_<b64 id>"
  (Desktop `ts/Crypto.node.ts` L224-272).
- Records: `ContactRecord` (Desktop `protos/SignalStorage.proto` L113+) has `aci`,
  `e164`, `profileKey`(3), `givenName`(6)/`familyName`(7) (profile name),
  `systemGivenName`(17), `nickname`(22), `aciBinary`(25). `GroupV2Record` (L167+) has
  `masterKey`(1).
- signal-web declares `storage: false` (`core/src/account.rs` L381). The `storage`
  capability is `ANY_DEVICE` / server-only (Server DeviceCapability.java L16), so the
  phone's capability already covers the account (INFERRED: reading needs no capability
  on our device; Desktop reads regardless).

### 2.6 Group sending

Verified 2026-12-17 for the group-sending design
(`docs/superpowers/specs/2026-12-17-group-send-design.md`). Revisions used in this section
(newer than the table at the top; line numbers are at these revisions):

| Short name | Repo | Revision |
|---|---|---|
| `Desktop` | signalapp/Signal-Desktop | `main` @ `2ad75a9d` (2026-12-17), `8.42.0-alpha.1`, uses libsignal-client 0.109.3 |
| `Server` | signalapp/Signal-Server | `main` @ `31b8eca7` (2026-12-17), tag `v20261217.0.1` |
| `Storage` | signalapp/storage-service (serves storage.signal.org, incl. `/v2/groups`) | `main` @ `0073461a` (2026-12-16), tag `20261216.0.0` |
| `libsignal` | signalapp/libsignal | tag `v0.108.1` (`8bb22ec0`), as above |

#### 2.6.1 Server public params: CONFIRMED

- Desktop `config/production.json` L12 `serverPublicParams` (base64). Pinned verbatim in
  `core/src/groups/params.rs` (`SERVER_PUBLIC_PARAMS_B64`). It decodes as zkgroup
  `ServerPublicParams` at v0.108.1 (libsignal `rust/zkgroup/src/api/server_params.rs`
  L51-73; `zkgroup::deserialize` rejects trailing bytes, `common/serialization.rs` L22-36)
  and re-serializes to the same bytes (test `groups::params::tests::pinned_params_decode`).
- The same params verify group auth credentials (`receive`, below) and are the root key
  for endorsements (`AsRef<ServerRootPublicKey>`, server_params.rs L75-79).

#### 2.6.2 Group auth credential response: CONFIRMED, **DIFFERS in detail** (see also 2.6.12)

- Server `.../controllers/CertificateController.java` L98-144 returns
  `GroupCredentials(credentials, callLinkAuthCredentials, pni)` (Server
  `.../entities/GroupCredentials.java` L12-18): `credentials[]` =
  `{credential: byte[] (JSON base64), redemptionTime: long (epoch seconds)}`, one per day of
  the range.
- **DIFFERS:** `pni` is the raw UUID (no `PNI:` prefix) and **nullable** (account without a
  PNI; then the credential is issued with a salt-derived "false PNI", L128-133).
- Range rules (Server `.../auth/RedemptionRange.java` L21, L49-78): both bounds UTC-day
  aligned, start no earlier than yesterday, end no later than today + 8 days, span at most
  7 days; otherwise 400. Server time decides "today".
- Desktop: request today .. today + 6 days (`ts/services/groupCredentialFetcher.preload.ts`
  L337-361), read `pni`, `credentials[].credential` (base64), `credentials[].redemptionTime`
  (seconds) (L205-209; type `ts/textsecure/WebAPI.preload.ts` L941-944, L1066-1070);
  warns if `pni` differs from the local PNI (L211-221); picks the credential whose
  `redemptionTime` equals today (L124-136).
- Receive: `AuthCredentialWithPniResponse::new(bytes)` (only version byte 3 = Zkc exists)
  then `.receive(&server_public_params, aci, pni, redemption_time_seconds)`; without a PNI
  `.receive_without_pni(…, salt, …)` (libsignal
  `rust/zkgroup/src/api/auth/auth_credential_with_pni.rs` L29-111; `…/zkc.rs` L83-111).
  `present(public_params, group_secret_params, randomness)` (L56-70) gives the presentation
  used in the Basic auth of 2.6.3.

#### 2.6.3 `GET /v2/groups` access: CONFIRMED (403 when not a member), **DIFFERS in detail**

- Storage `.../auth/GroupUserAuthenticator.java` L35-55: Basic auth
  `hex(groupPublicParams):hex(presentation)`; a presentation that fails to decode or verify
  yields no user, so the request is rejected as unauthenticated (401; INFERRED from
  Dropwizard's default; Desktop treats 401 as "temporal credential failure",
  `ts/groups.preload.ts` L265, L3843-3847, L3890-3894).
- Storage `.../controllers/GroupsController.java` L142-164 (`getGroup`):
  - group does not exist: **404**;
  - **DIFFERS:** we are a full member **or a member pending profile key (invited)**: **200** with
    `GroupResponse.group`;
  - **DIFFERS:** `group_send_endorsements_response` is set **only for full members of a group that is
    not terminated** (L154-158); invited members get none;
  - **DIFFERS:** anyone else: **403**. This includes **members pending admin approval (requesting to
    join)**, not only removed members.
- **`x-signal-timestamp` required, CONFIRMED** (Desktop `textsecure/WebAPI.preload.ts` L544-567,
  every request to `storageUrl`, which serves the groups calls): an answer below 500 without it
  is dropped, since the CDN in front has answered 403 by itself. signal-web: the fetch fails
  with `Network("group state: no timestamp")`, so such a 403 is never read as "not a member"
  (`net::storage_host::call`, shared with the storage reader, §7.4).
- **DIFFERS:** requesting-to-join is visible only through `GET /v2/groups/join/` with an empty invite
  password: allowed for pending-admin-approval members (Storage GroupsController
  L166-200, returns `GroupJoinInfo`; 423 if terminated). Desktop on a 403 from the state
  fetch tries exactly that, and treats 403/404 there as "left the group"
  (`ts/groups.preload.ts` L3895-3920, `updateGroupViaPreJoinInfo` L3934-3990).
- Membership is matched by ACI **or PNI** ciphertext (Storage `.../groups/GroupAuth.java`
  L79-95, `GroupUser.isMember`).

#### 2.6.4 `Member.role`: CONFIRMED

- `UNKNOWN = 0; DEFAULT = 1; ADMINISTRATOR = 2` (Desktop `protos/Groups.proto` L24-28).
- Desktop accepts only DEFAULT and ADMINISTRATOR and fails the state decryption otherwise
  (`ts/groups.preload.ts` L6490-6494, L7640-7645).

#### 2.6.5 Disappearing timer: CONFIRMED

- `Group.disappearingMessagesTimer` (bytes, field 4; Groups.proto L80) decrypts with
  `GroupSecretParams::decrypt_blob_with_padding` to `GroupAttributeBlob` with
  `disappearingMessagesDuration` (uint32, field 3; Groups.proto L93-100), in **seconds**.
  Absent or empty bytes = no timer. Desktop `ts/groups.preload.ts` L7436-7452 (decrypt;
  on failure the timer is cleared, not fatal), L6232-6242 (seconds → `expireTimer`).
  Desktop's `decryptBlob` is the padding variant (libsignal
  `node/ts/zkgroup/groups/ClientZkGroupCipher.ts` L82-83 →
  `rust/bridge/shared/src/zkgroup.rs` L155-160 → `group_params.rs` L212-230).

#### 2.6.6 `announcementsOnly`: CONFIRMED, **DIFFERS in detail**

- `Group.announcements_only` (bool, field 12; Groups.proto L87). Enforced by clients only:
  Desktop hides the composer for non-admins (`ts/components/conversation/ConversationHeader.dom.tsx`
  L986) and **drops** incoming messages from non-admin senders in such groups
  (`ts/messages/handleDataMessage.preload.ts` L384-391). So a non-admin send would be
  discarded by recipients; refusing it locally (spec C3) matches.
- **DIFFERS** (new state): `Group.terminated` (bool, field 14; Groups.proto L89). Not in the spec:
  a terminated group returns state but no endorsements (2.6.3); Desktop skips the
  endorsement refresh for it (`ts/util/groupSendEndorsements.preload.ts` L398-403) and
  drops typing there (`ts/models/conversations.preload.ts` L6220-6222).

#### 2.6.7 Endorsement expiry: CONFIRMED

- Issued by Storage with expiration = (now + 1 day) truncated to a UTC day boundary,
  plus one more day if that leaves less than 6 h (Storage GroupsController L739-777;
  defaults `.../configuration/GroupConfiguration.java` L25-26). So endorsements live
  6 h to 30 h.
- Client validation on receive (libsignal `rust/zkgroup/src/api/endorsement_expiration.rs`
  L22-44, called from `group_send_endorsement.rs` L142-153): expiration must be
  day-aligned, at least 2 h and at most 7 days after `now`, else
  `ZkGroupVerificationFailure`.
- The chat server rejects a token once `now > expiration` (`group_send_endorsement.rs`
  L538-546).
- Desktop refreshes the group state when the stored endorsements expire within 2 h, or more
  than 2 days out (`ts/util/groupSendEndorsements.preload.ts` L121-156, L326-345, L363-410).
  The spec's "refresh under 2 h" matches.

#### 2.6.8 Endorsement API: CONFIRMED

- `GroupSendEndorsementsResponse` (deserialize) → `receive_with_service_ids(members, now,
  &group_secret_params, &server_public_params)`; the member list includes ourselves and the
  result keeps its order (libsignal `group_send_endorsement.rs` L208-228;
  `receive_with_service_ids_single_threaded` L160 avoids rayon). Then
  `GroupSendEndorsement::combine` (L421), `remove` (L451), `to_token(group_secret_params)`
  (L466), `into_full_token(expiration)` (L502).
- Desktop combines all members' endorsements except our own for the multi-recipient
  token, and builds a single-member token for key fetches
  (`ts/util/groupSendEndorsements.preload.ts` L35-120, L203-320).
- Storage issues endorsements over **all full members** (`Group.members`, Storage
  GroupsController L740-757).

#### 2.6.9 Sender certificate and sealed 1:1 send: CONFIRMED, **DIFFERS in detail**

- `GET /v1/certificate/delivery[?includeE164=false]`, authenticated, →
  `{certificate: base64}` (Server CertificateController L78-96, default
  `includeE164=true`; `.../entities/DeliveryCertificate.java` L13-17; Desktop
  WebAPI L843, L2052-2065).
- `PUT /v1/messages/{serviceId}` on the unauthenticated socket with `Unidentified-Access-Key`
  (base64 of 16 bytes) or `Group-Send-Token` (base64 of the serialized
  `GroupSendFullToken`), never both and never with a story (Server
  `.../controllers/MessageController.java` L163-215; libsignal `rust/net/chat/src/ws.rs`
  L36-62, `ws/messages.rs` L125-219; Desktop WebAPI L486-520, L4041-4092). Access key =
  `ProfileKey::derive_access_key` (libsignal `zkgroup/src/api/profiles/profile_key.rs`
  L67-80, `ACCESS_KEY_LEN = 16` constants.rs L51). Envelope type 6 (UnidentifiedSender).
  Responses: 401 bad/missing auth, 404 unknown recipient, 409/410 device mismatch.
- **DIFFERS** (minor): Desktop appends `?story=false`; libsignal omits the parameter
  (server default false). Both work.

#### 2.6.10 Multi-recipient send: CONFIRMED, **DIFFERS in detail**

- `PUT /v1/messages/multi_recipient?ts=&online=&urgent=` on the unauthenticated socket,
  `Content-Type: application/vnd.signal-messenger.mrm`, header `Group-Send-Token` (full
  token over **all recipients in the payload**), body from
  `sealed_sender_multi_recipient_encrypt` (libsignal `ws/messages.rs` L29-31, L85-98,
  L221-300; Server MessageController L434-552). Without a token (non-story): 401
  (L529-531); an access key is no longer accepted there.
- 409/410: JSON array of `{uuid, devices: {missingDevices, extraDevices | staleDevices}}`
  (libsignal `ws/messages.rs` L548-600).
- **DIFFERS:** with a token, unknown recipients do **not** give 404: the server answers 200 with
  `uuids404` listing them (Server MessageController L536-552;
  `.../entities/SendMultiRecipientMessageResponse.java` L17-21; Desktop marks them
  unregistered, `ts/util/sendToGroup.preload.ts` L552-566).

#### 2.6.11 Desktop group-send flow: CONFIRMED, **DIFFERS in detail**

`ts/util/sendToGroup.preload.ts`:
- sender key info created with a fresh distribution id, reset when older than the expire
  duration, at most **90 days** (L315-339, L861-882);
- reset when a member left (a removed device belongs to a non-member) (L427-438);
- distribution message (SKDM) to devices new to the sender key (L416-425, L440-490);
- fewer than 2 sender-key recipients → per-member sends (L410-414, fallback L208-228);
- 401 (`IncorrectSenderKeyAuthError`) or 404 (`UnknownRecipientError`) from
  multi_recipient → per-member sends (L89-92, L658-663, L885-897; with a token the 404
  no longer occurs, see 2.6.10); 409/410 → fix devices and retry (L665-676).
- Pre-keys of members: unauthenticated, access key first, then a single-member group send
  token (`fetchKeysForServiceId` L1386-1440; `ts/textsecure/getKeysForServiceId.preload.ts`
  L95-139).
- **DIFFERS:** Desktop then falls back to the authenticated fetch (L137) if both are
  rejected; signal-web's C1 deliberately does not.
- Server: `GET /v2/keys/{id}/{device}`
  accepts `Unidentified-Access-Key` or `Group-Send-Token` without account auth; the token
  must cover exactly the target, and combining it with other auth is a 400 (Server
  `.../controllers/KeysController.java` L326-372). libsignal v0.108.1 has no client for this
  endpoint (Desktop's 0.109.3 does).

#### 2.6.12 Addendum to §2.3: CONFIRMED, **DIFFERS in detail**

- **DIFFERS:** `zkcCredential=true` is **no longer read** by the server: it always issues Zkc
  credentials (Server CertificateController L98-140). Desktop still sends it with
  `v101=true` (WebAPI L4781-4800); `v101` affects only call-link credentials (L106-107,
  L138-140). Harmless; send neither or both.
- **DIFFERS** (citations only): line numbers in Desktop `protos/Groups.proto` moved: `Group` is L73-91 (adds
  `announcements_only` 12, `members_banned` 13, `terminated` 14), `GroupAttributeBlob`
  L93-100, `GroupResponse` L294-297. WebAPI: `getGroup` L5107-5125, auth string
  L4772-4779. Content unchanged.
- WASM build of zkgroup: builds for wasm32 in a throwaway spike (2026-12-17); CI is the
  gate. zkgroup uses rayon (`rust/zkgroup/Cargo.toml` L22, L36); prefer the
  `_single_threaded` receive in the browser.

### 2.7 Attachment upload

Verified 2026-12-18 for the attachment-sending design
(`docs/superpowers/specs/2026-12-17-attachment-send-design.md`, "Protocol facts", C4).
Revisions used in this section (line numbers are at these revisions):

| Short name | Repo | Revision |
|---|---|---|
| `Desktop` | signalapp/Signal-Desktop | `main` @ `2ad75a9d` (2026-12-17), `8.42.0-alpha.1` |
| `Server` | signalapp/Signal-Server | `main` @ `31b8eca7` (2026-12-17), tag `v20261217.0.1` |
| `Android` | signalapp/Signal-Android | `main` @ `a5642218` (2026-12-17), tag `v8.40.1` |
| `libsignal` | signalapp/libsignal | tag `v0.108.1` (`8bb22ec0`), as above |

Server paths are under `service/src/main/java/org/whispersystems/textsecuregcm/`; Android
`api/CdnApi.kt` and `rest/SignalRestClient.kt` are under `lib/network/src/main/java/org/signal/network/`.

#### 2.7.1 Upload form: which socket answers it: CONFIRMED, **DIFFERS in detail**

- `GET /v4/attachments/form/upload?uploadLength=<ciphertext bytes>`, **authenticated**
  (`@Auth AuthenticatedDevice`), answered over the **authenticated chat websocket**.
  - Server `controllers/AttachmentControllerV4.java` L48, L82-133. The controller is in
    `commonControllers` (`WhisperServerService.java` L1308-1313), which are registered on both
    the REST and the websocket Jersey environments (L1356-1359).
  - libsignal v0.108.1 `rust/net/chat/src/ws/messages.rs` L425-469: `get_upload_form` is a
    method of the **authenticated** chat API (`api/messages.rs` L215-218), sent as a websocket
    `GET` with no extra headers (test L1295-1320 expects exactly
    `/v4/attachments/form/upload?uploadLength=12345`). There is no unauthenticated variant
    for transit attachments (the unauthenticated `get_upload_form` in `ws/backups.rs` L46 is
    the backup-tier form, not this one).
  - Desktop `getAttachmentUploadForm` uses `socketManager.getAuthenticatedApi()` and
    libsignal's `chat.getUploadForm({uploadSize})` (WebAPI L4553-4569). Android does the same
    on its authenticated websocket (`api/AttachmentApi.kt` L23-35, `AuthMessagesService.getUploadForm`).
  - signal-web: the core's authenticated `Chat` already sends arbitrary websocket requests
    (`core/src/send.rs` `Requester::request`, used for `GET /v1/certificate/delivery`).
    **C4 is satisfied: no new client is needed.**
- **DIFFERS:** `uploadLength` is **required** (`@QueryParam("uploadLength") @Positive long`,
  L103-104); a missing or zero value is a 400. The design's description omitted it. Desktop
  passes the **ciphertext** size (`uploadAttachment.preload.ts` L267-269,
  `encrypted.ciphertextSize`).
- Responses: 200 with the form; 400 bad `uploadLength`; **413** when
  `uploadLength > maxAttachmentUploadSizeInBytes` (L95-96, L108-110; libsignal maps 413 to
  `UploadTooLarge`, messages.rs L448-455); 429 with `Retry-After` (count limiter, then a bytes
  limiter charged with `uploadLength`, L97-99, L112-121).
- **DIFFERS** (citations only): the design cited the Desktop path at WebAPI L832; that line
  is only the unused path table entry. The live call is L4553-4569 (through libsignal).

#### 2.7.2 Form response JSON: CONFIRMED

- `{"cdn": int, "key": string, "headers": {string: string}, "signedUploadLocation": string}`
  (Server `entities/AttachmentDescriptorV3.java` L11-24; libsignal `ws.rs` L66-82 parses
  exactly these four, `headers` as a JSON object; Desktop type WebAPI L1133-1138).
- `cdn` is **2 or 3** only, chosen per account by the `cdn3` experiment
  (AttachmentControllerV4 L76-79, L129-132; `attachments/AttachmentUtil.java` L15-19 for
  `key`: URL-safe base64 of 15 random bytes, see 1.1).
- cdn2 (`attachments/GcsAttachmentGenerator.java` L33-51; `gcp/CanonicalRequestGenerator.java`
  L38-67): `signedUploadLocation = "https://" + domain + pathPrefix + "/" + urlencode(key) +
  "?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Credential=…&X-Goog-Date=…&X-Goog-Expires=90000&X-Goog-SignedHeaders=host%3Bx-goog-content-length-range%3Bx-goog-resumable&X-Goog-Signature=…"`
  (a V4 signed URL valid 25 h). `headers = {host: domain, x-goog-content-length-range:
  "1,<uploadLength>", x-goog-resumable: "start"}`. All three headers are **signed**, so the
  request must carry them unchanged, and the `Host` must equal `domain`.
- cdn3 (`attachments/TusAttachmentGenerator.java` L31-42): `signedUploadLocation = tusUri +
  "/attachments"`; `headers = {Authorization: "Bearer <JWT>", Upload-Metadata: "filename
  <base64(key)>"}`. The JWT carries the key and a max-length claim = `uploadLength`, and is
  valid at least 7 days (`TusConfiguration.java` L16-30).

#### 2.7.3 Upload hosts: INFERRED inside the allowlist (production values are not in source)

- The production values of `gcpAttachments.domain` (cdn2) and `tus.uploadUri` (cdn3) are
  deployment config; the public sample has placeholders only (Server `service/config/sample.yml`
  L234-242; wired at `WhisperServerService.java` L948-952, L973). The server's code puts
  exactly that configured host into `signedUploadLocation` (2.7.2). So **no source states the
  production host**; it is inferred from the clients:
- **cdn2 `signedUploadLocation` → `cdn2.signal.org`** (INFERRED):
  - Android sends every request of a cdn2 upload to its configured CDN 2 base URL
    (`https://cdn2.signal.org`, see 1.1): for an absolute URL from the server it keeps only
    path and query and puts them on the pinned base host "so traffic stays on our
    cert-pinned endpoints" (`rest/SignalRestClient.kt` L410-418, L481-504; `CdnApi.kt`
    L72-76). It also drops the form's `host` header (`CdnApi.kt` L57, L444-446). Because
    `host` is a signed header (2.7.2), Android's direct uploads only verify if
    `domain == cdn2.signal.org`.
  - Desktop POSTs to `signedUploadLocation` as given, with the form headers, and with
    `ca: certificateAuthority` (WebAPI L4571-4594). Desktop's patched node-fetch passes `ca`
    to its TLS socket (`patches/node-fetch@3.3.2.patch`, `request.ca`;
    `ts/util/createHTTPSAgent.node.ts` L84-89), and Node's `ca` **replaces** the public
    roots. So the host must serve a certificate under Signal's private root (1.8), which a
    Google host (e.g. `storage.googleapis.com`) does not.
- **cdn2 resumable session `Location` → `cdn2.signal.org`** (INFERRED):
  - Desktop PUTs to the `Location` value as given, again with the Signal CA only (WebAPI
    L4597-4605, L4621-4639, L4650-4664). A Google-hosted session URL would fail Desktop's
    TLS check on every upload.
  - Android never connects to the `Location` host at all: it grafts the path and query
    (incl. `upload_id`) onto `cdn2.signal.org` (SignalRestClient L481-504; `CdnApi.kt`
    L178-186, L309-315). That this works shows `cdn2.signal.org` serves the session.
  - Not checked live: the workspace proxy refuses CONNECT to `*.signal.org` (see 1.8).
- **cdn3 `signedUploadLocation` → `cdn3.signal.org`** (INFERRED): Desktop asserts that every
  TUS request goes to the same origin as `signedUploadLocation` and uses the Signal CA
  (WebAPI L3562-3601, origin check L3568, L3575); Android grafts it onto its CDN 3 base URL,
  `https://cdn3.signal.org` (`CdnApi.kt` L116-121, L198-210, L331-337). The path shape
  `/upload/attachments` appears in Desktop's helper (`ts/util/uploads/uploads.node.ts` L37;
  that helper is not on the attachment path).
- **No host outside the relay allowlist** (`relay/src/config.rs` L8-14) is used by either
  client. Not BLOCKED. Because the hosts are inferred, the core must **enforce** them at run
  time (the design's anti-goal already says so): for cdn2 the URL host and the form's
  `host` header must both be `cdn2.signal.org`; for cdn3 the URL host must be
  `cdn3.signal.org`; scheme `https`, port 443 (or none), no userinfo; a `Location` must
  resolve (a relative reference against the request URL, RFC 3986) to
  `https://cdn2.signal.org/...`.
  Anything else fails the send before a byte goes out. Android's grafting is a possible
  fallback only if the owner wants it; it is not needed by the facts above.

#### 2.7.4 cdn2 (GCS resumable): CONFIRMED, **DIFFERS** between Desktop and Android

- Start: `POST signedUploadLocation` with the three form headers, empty body. Answer 2xx
  with `Location` = session URL (Desktop WebAPI L4580-4598; Android `CdnApi.kt` L56-90, which
  also sets `Content-Type: application/octet-stream`, `Content-Length: 0`; 400 invalid, 413
  too large, 429 rate limited).
- Upload: `PUT <Location>` with the ciphertext and `Content-Range`; **no** form headers on
  the PUTs (Desktop L4621-4639 sends only `Content-Range`; Android L178-186).
  - 200/201 = complete; **308** = accepted but incomplete, `Range: bytes=0-N` = persisted
    bytes (inclusive), absent = nothing persisted (Android L187-196, L360-374).
- Offset query (resume): `PUT <Location>` with `Content-Range: bytes */<total>` and an
  empty body → 308 with `Range` as above, or 2xx when already complete; **404/410** = the
  session is gone, restart with a new form (Android L309-328). Desktop sends the same query
  (WebAPI L4650-4675) but `strictAssert`s status 308 (L4666) and treats any other status as
  fatal.
- **DIFFERS:** Desktop sends `Content-Range: bytes <start>-*/<total>` (WebAPI L4633), an
  open-ended form; Android sends the standard `bytes <start>-<end>/<total>` (`CdnApi.kt`
  L185). Use Android's form.
- **DIFFERS:** from `Range: bytes=0-N` Desktop resumes at `N` (WebAPI L4669-4672), Android
  at `N + 1` (`CdnApi.kt` L362-374, "inclusive"). `N + 1` is the next unsent byte; use it.
- Desktop retries at most 10 times (L4607-4612, L4678); Android caps by job retries.

#### 2.7.5 cdn3 (TUS 1.0.0): CONFIRMED, **DIFFERS** between Desktop and Android

- Creation with upload: `POST signedUploadLocation` with the form headers
  (`Authorization`, `Upload-Metadata`) plus `Tus-Resumable: 1.0.0`, `Upload-Length: <total>`,
  `Content-Type: application/offset+octet-stream`, body = ciphertext. 2xx = done (Desktop
  `ts/util/uploads/tusProtocol.node.ts` L86-150, called from `uploadAttachment.preload.ts`
  L318-330 with `fileName = form.key`; Android `CdnApi.kt` L105-125, success carries
  `Upload-Offset`).
- Resume URL: `signedUploadLocation + "/" + key` (Desktop tusProtocol L182, L249; Android
  `CdnApi.kt` L93-97). No `Location` header is used.
- Offset: `HEAD <resume URL>` with the form headers and `Tus-Resumable: 1.0.0` →
  `Upload-Offset` (missing or non-numeric = error) (Desktop L163-208; Android L331-354:
  offset must be within `0..total`, 5xx retry, other 4xx = upload unusable).
- Resume: `PATCH <resume URL>` with the form headers, `Tus-Resumable: 1.0.0`,
  `Upload-Offset: <offset>`, `Content-Type: application/offset+octet-stream`, body from
  that offset; 2xx (Desktop L217-277; Android L198-210, L427-438). Errors (Android L416-425):
  400 invalid, 404/410 gone, 413 too large, 415 checksum mismatch, 429 rate limited.
- **DIFFERS:** Android also sends `Upload-Length` on the PATCH and may send
  `x-signal-checksum-sha256` (`CdnApi.kt` L43, L111-115, L204-207); Desktop sends neither for
  attachments. Both optional.
- **DIFFERS:** Desktop overrides the form's `Upload-Metadata` with its own `filename
  base64(key)` (tusProtocol L128-130), which is the same value the server put in the form.
  Send the form's value.
- Desktop: 3 resume attempts with Fibonacci back-off (tusProtocol L20, L344-414).

#### 2.7.6 `incrementalMac` / `chunkSize` for receivers: CONFIRMED (not needed)

- Desktop computes them only for `video/mp4` (`ts/types/MIME.std.ts` L55-57,
  `uploadAttachment.preload.ts` L89-95) and sets them to null otherwise (L215-216). Receivers
  validate them only when both are present (1.5). Omitting them is valid for every type.

#### 2.7.7 Pointer fields Desktop sets for a sent attachment: CONFIRMED, **DIFFERS in detail**

- Desktop `uploadAttachment.preload.ts` L154-234 (proto `protos/SignalService.proto`
  L925-963): `cdnKey` (= form `key`), `cdnNumber` (= form `cdn`), `key` (64 random bytes,
  L78), `size` (**plaintext** size), `digest`, `contentType`, `uploadTimestamp`, and when
  present `clientUuid`, `fileName`, `flags`, `width`, `height`, `caption`, `blurHash`,
  `audioWaveform`, `audioDurationSeconds`, `incrementalMac`/`chunkSize` (2.7.6);
  `thumbnail` null. (`plaintextHash` is Desktop-local, not a proto field.)
- `fileName` is **stripped for images and videos** (L188-203).
- **DIFFERS:** Desktop takes `uploadTimestamp` from the local clock (`Date.now()`, L79). Our
  constraint (server time) is stricter; receivers use the value only as an age hint.

#### 2.7.8 Attachment size limit: CONFIRMED, **DIFFERS** (limit is on ciphertext)

- Server: the form rejects `uploadLength > attachments.maxAttachmentUploadSizeInBytes` with
  413 (AttachmentControllerV4 L108-110; `configuration/AttachmentsConfiguration.java` L9-12).
  The production value is deployment config, not in source; GCS and TUS then enforce
  `uploadLength` itself (`x-goog-content-length-range: 1,<uploadLength>`, JWT max-length
  claim, 2.7.2).
- **DIFFERS:** Desktop applies `global.attachments.maxBytes` (fallback 100 MiB) to the
  **padded ciphertext** size, not the plaintext: `isAttachmentTooLarge` compares
  `getAttachmentCiphertextSize(plaintext)` with the limit (`ts/types/AttachmentSize.std.ts`
  L38-52, L99-126; caller `ts/util/processAttachment.preload.ts` L91-101; size formula
  `ts/util/AttachmentCrypto.std.ts` L9-41, `logPadSize.std.ts` L4-9). For videos Desktop
  uses `global.videoAttachments.transcodeTargetBytes` instead (fallback also 100 MiB,
  `getMaximumOutgoingVideoSize` L25-36, selected in `getAttachmentSizeLimit` L100-111), with
  the same ciphertext comparison.
- Consequence for O1: a 100 MiB plaintext pads to 107,335,738 bytes and encrypts to
  107,335,792 bytes (about 102.4 MiB). With a 100 MiB ciphertext limit the largest
  sendable plaintext is 102,224,512 bytes (about 97.5 MiB) (computed with Desktop's
  formula). If the server limit equals Desktop's fallback, **a 100 MiB plaintext gets 413**.
  The send check should compare the padded ciphertext size with the limit, and a 413 must
  surface as "too large". Receiving 100 MiB plaintext is unaffected (Desktop's receive
  limit is 1.25 × the send limit, 1.9).

### 2.8 Profile and group pictures

Verified 2026-12-20 for the pictures plan
(`docs/superpowers/plans/2026-12-20-contact-pictures.md`, rulings P2-P3).
Revisions used in this section (line numbers are at these revisions):

| Short name | Repo | Revision |
|---|---|---|
| `Desktop` | signalapp/Signal-Desktop | `main` @ `2ad75a9d` (2026-12-17) |
| `Server` | signalapp/Signal-Server | `main` @ `6bfe101c` (2026-12-18) |
| `Android` | signalapp/Signal-Android | `main` @ `c05596c6` (2026-12-18) |
| `Storage` | signalapp/storage-service | `main` @ `0073461a` (2026-12-16) (the groups server) |

Server paths are under `service/src/main/java/org/whispersystems/textsecuregcm/`; Storage
paths under `src/main/java/org/signal/storageservice/`; Android `ProfileApi.kt` under
`lib/network/src/main/java/org/signal/network/api/`, `PushServiceSocket.java`,
`SignalServiceMessageReceiver.java`, `ProfileCipherInputStream.java` and
`GroupsV2Operations.java` under `lib/libsignal-service/src/main/java/org/whispersystems/signalservice/`.

#### 2.8.1 Profile JSON `avatar` field: CONFIRMED

- `GET /v1/profile/{aci}/{version}` (2.2) answers a `VersionedProfileResponse` whose
  `avatar` is a plain string, "Avatar CDN path" (Server `entities/VersionedProfileResponse.java`
  L40-42). It is filled only from the **v1** profile record of that version, else `null`
  (`controllers/ProfileController.java` L474-502, L490). An unknown version is **not** a
  404: the answer is 200 with `name`/`avatar` null (same lines).
- Desktop types it `avatar?: string` (`ts/textsecure/WebAPI.preload.ts` L1017-1022).
- Unversioned `GET /v1/profile/{id}` (`BaseProfileResponse`) has no avatar field at all
  (`entities/BaseProfileResponse.java` L28-52).
- Profiles v2 (gRPC, behind Desktop's `desktop.profilesV2.*` flags,
  `ts/services/profiles.preload.ts` L1038-1043): the avatar is a **full URL** inside the
  encrypted v2 profile, validated by libsignal against the cdn0/cdn2/cdn3 prefixes
  (`ts/util/profileAvatarUrl.preload.ts` L12-18, L52-63; Server
  `grpc/ProfileGrpcHelper.java` L81-83). During the v1→v2 migration every v2 write must
  carry an embedded v1 request (`service/src/main/proto/org/signal/chat/profile.proto`
  L151-155, `[(require.present) = true]`), so the REST `avatar` stays filled for now.
  **Note:** once the migration ends, REST may stop returning avatars for v2-only profiles
  (INFERRED from the "Required during the v1 -> v2 migration period" comment, L148-152).

#### 2.8.2 Avatar path format and prefixes: CONFIRMED, **DIFFERS from the plan's `valid_avatar_path`**

- Profile: `"profiles/" + Base64.getUrlEncoder().encodeToString(16 random bytes)` (Server
  `util/ProfileHelper.java` L85-90). `java.util.Base64.getUrlEncoder()` **pads**, so the
  tail is 22 chars of `[A-Za-z0-9_-]` followed by `==` (24 chars). The server only ever
  keeps v1 avatars that start with `profiles/` (`ProfileHelper.java` L142-145;
  `grpc/ProfileGrpcService.java` L144-155).
- Group: `"groups/" + base64url(groupId) + "/" + base64url(16 random bytes)`, both with
  commons-codec `encodeBase64URLSafeString` (**no padding**): 43 + 22 chars, **one inner
  `/`** (Storage `controllers/GroupsController.java` L384-390). The groups server accepts a
  group's avatar only as exactly three `/`-separated parts with that group's id and a
  16-byte object (Storage `groups/GroupValidator.java` L450-466).
- **DIFFERS (resolved 2026-12-20: `valid_avatar_path` uses the exact formats below):**
  the plan's rule "1..=128 of `[A-Za-z0-9_-]`, no `/` after the prefix" rejected every
  real path: profile paths end in `==`, group paths contain one `/`. A rule
  matching the server: profiles `^profiles/[A-Za-z0-9_-]{22}==$`; groups
  `^groups/[A-Za-z0-9_-]{43}/[A-Za-z0-9_-]{22}$`. `=` has no special meaning in a URL path
  (RFC 3986 sub-delim), so neither needs encoding.
- Desktop sends the group key percent-encoded (`${cdn0}/${encodeURIComponent(key)}`, so the
  inner `/` goes out as `%2F`; WebAPI L4914-4926); Android sends the path raw
  (`PushServiceSocket.java` L525, `getUrl() + "/" + path`). Desktop sends a profile path
  raw (`profileAvatarUrl.preload.ts` L13-18). INFERRED: cdn0 accepts both forms for groups.

#### 2.8.3 Avatar encryption: CONFIRMED (as expected)

- Profile avatar blob = IV(12) ‖ AES-256-GCM ciphertext ‖ tag(16), key = the 32-byte
  profile key, no AAD; the same `decryptProfile` as the name (Desktop `ts/Crypto.node.ts`
  L628-652, inputs under 29 bytes rejected; used for the avatar in
  `ts/models/conversations.preload.ts` L5562-5578). Android: `ProfileCipherInputStream`
  reads a 12-byte nonce, `Aes256GcmDecryption(profileKey, nonce, no AAD)`, tag last
  (`api/crypto/ProfileCipherInputStream.java` L22-34, L52-58).
- Unlike the name, the avatar plaintext has no padding format: it is the image file
  (Desktop writes `decrypted` as the attachment, conversations L5578-5581).
- Group avatar: the CDN blob is `GroupSecretParams` blob ciphertext (as the title, 2.3)
  of `GroupAttributeBlob { bytes avatar = 2 }` (Desktop `ts/groups.preload.ts` L6039-6056,
  `decryptGroupBlob` = `clientZkGroupCipher.decryptBlob`, `ts/util/zkgroup.node.ts` L43-48;
  `protos/Groups.proto` L93-100; Android `api/groupsv2/GroupsV2Operations.java` L1023-1040,
  blobs under 29 bytes are empty). A blob whose content is not `avatar` is an error on
  Desktop (L6048-6053).

#### 2.8.4 Contact profile fetch: official clients try the access key, then **fall back to an authenticated fetch**; signal-web is **anonymous only** (deliberate DIFFERS, P3): CONFIRMED

- Desktop, first try: for a contact with a profile key (and so an access key), the
  versioned fetch goes over the unauthenticated socket with `Unidentified-Access-Key`
  (`ts/services/profiles.preload.ts` L483-500, `buildProfileFetchOptions`; L693-699 picks
  `getProfileUnauth`; WebAPI L2619-2657 with `unauthenticated: true`, header set at
  L514-520). With profiles v2 on, the same request goes to libsignal's unauthenticated
  `getProfile` with the access key (profiles L664-688; WebAPI L2973-2997).
- **Desktop fallback:** a 401 or 403 on the access-key fetch marks sealed sender disabled
  and **retries with `ignoreProfileKey: true`** (profiles L703-725; v2: L1292-1306). The
  retry has no access key (L502-523): with a `lastProfile` it is the versioned fetch for
  the **previous** key over the **authenticated** socket (`getProfile`, WebAPI L2370-2391;
  v2: `getAuthenticatedApi`, L2988-2990); without one it is a group send token
  (L544-560) or an unversioned **authenticated** fetch (L563-572). Desktop then decrypts
  the avatar with that previous key.
- **Android fallback:** `getVersionedProfile` and `getVersionedProfileAndCredential` send
  over the unauthenticated socket when a sealed-sender access is known and **fall back to
  the authenticated socket on 401** (`ProfileApi.kt` L126-143, L153-168).
- Server: an unauthenticated request with no or a wrong access key, or for an unknown
  account, is **401** (never 404, "would provide a free exists check"); authenticated
  requests are never 401, only 404 for an unknown account (Server `auth/OptionalAccess.java`
  L53-100; `ProfileController.java` L227-259).
- What the fallback can add for pictures: only the avatar of the **previous** profile key
  version (the unversioned answer has no avatar, 2.8.1). The cost: an authenticated
  fetch tells the server which account looks up which contact.
- **DIFFERS (deliberate, owner decision 2026-12-20):** signal-web fetches a contact's
  profile **anonymously only** (P3): no authenticated fallback; 401/403/404 → "none" for
  24 h. Reason: the server must not learn which account looks up which contact. The only
  picture this loses is the previous key's avatar, which must not be shown under a new
  key anyway.
- signal-web note: the profile fetch runs on the session's unauthenticated chat, the same
  socket as sealed sends, whose requests are serialized (`core/src/sealed/unauth.rs`): a
  send can wait behind one profile request (at most one per second, 30 per 10 minutes).

#### 2.8.5 Avatar host and auth: CONFIRMED (cdn0, no auth)

- Profile avatars come from cdn0 = `https://cdn.signal.org` (Desktop `config/production.json`
  L4-8; `getProfileAvatarUrl` prefixes a path with `cdnUrl0`, `profileAvatarUrl.preload.ts`
  L12-18). Desktop's `getAvatar` sends a plain `GET` with Signal's certificate authority and
  **no auth headers** (WebAPI L2716-2741, asserts a known CDN prefix). Android downloads
  `ProfileAvatarUrl.toCdn0Path(url)` from cdn 0 with an **empty header map**
  (`app/src/main/java/org/thoughtcrime/securesms/jobs/RetrieveProfileAvatarJob.java` L179; `PushServiceSocket.java` L445-453;
  `app/src/main/java/org/thoughtcrime/securesms/profiles/ProfileAvatarUrl.kt` L14-32).
- Group avatars: cdn0, no auth (Desktop WebAPI L4914-4926; Android
  `SignalServiceMessageReceiver.java` L84-89, the same `retrieveProfileAvatar` socket call).
- Both upload paths are S3 POST forms on the cdn0 bucket (Server `ProfileController.java`
  generate form L569-576, `ProfileGrpcHelper.java` L163-170; Storage GroupsController
  L391-399). D3 applies: cdn0 answers 403 for a missing object, which Desktop logs as
  "Profile avatar is missing" (profiles L1520-1521).
- **Note (profiles v2, 2.8.1):** a v2 avatar URL may point at cdn0, cdn2 or cdn3 (the
  client-side check accepts all three). Today every server-issued avatar form is cdn0;
  INFERRED that a v2-only future could move them.

#### 2.8.6 Sizes: CONFIRMED (input for the plan's caps)

- Server upload limits: profile avatar 10 MiB (`ProfileHelper.java` L37), group avatar
  3 MiB (Storage GroupsController L391, policy for `3 * 1024 * 1024`).
- Download fail-safes: Android 10 MiB for profile avatars (`app/src/main/java/org/thoughtcrime/securesms/profiles/AvatarHelper.java`
  L36), 5 MiB for group avatars (`app/src/main/java/org/thoughtcrime/securesms/jobs/AvatarGroupsV2DownloadJob.java` L42, L173-181).
- Android scales its own avatar to 640×640, at most 5 MiB (`app/src/main/java/org/thoughtcrime/securesms/profiles/ProfileMediaConstraints.java`
  L11-25). INFERRED: real avatars are far below the plan's 2 MiB blob / 512 KiB plaintext
  caps, but a valid avatar above them is possible.
- **DIFFERS (deliberate, controller ruling 2026-12-20):** signal-web keeps
  `MAX_PICTURE_BLOB` = 2 MiB and `MAX_PICTURE_BYTES` = 512 KiB, below the server limits
  above (10 MiB profile, 3 MiB group). A larger avatar shows the initial.

---

## 3. Edits and delete for everyone

Checked 2026-12-20 against the local Desktop checkout `/home/claude/ref/Signal-Desktop`
(`package.json` version `8.42.0-alpha.1`; the files `ts/messageModifiers/`, `ts/messages/`,
`ts/background.preload.ts` and `ts/util/cleanup.preload.ts` are from Signal-Desktop commit
`2ad75a9`). Paths below are relative to `ts/`. The envelope handlers that call
`Edits.onEdit` / `Deletes.onDelete` are in `background.preload.ts` (section 3.8). The local
Android checkout (`/home/claude/ref/Signal-Android`, `a564221`) holds no edit or
remote-delete code, so it gave no cross-check. Line numbers are as in these files.

Wire shapes (`protos/SignalService.proto`): `EditMessage { targetSentTimestamp = 1;
dataMessage = 2 }` (L1024-1027); `DataMessage.Delete { targetSentTimestamp = 1 }`
(L360-362); an `AdminDelete` message also exists (L424, field 29 at L456) and is out of
scope here. Neither carries an author: the author is the envelope sender.

### 3.1 Edit time windows

- **Receive side: CONFIRMED.** An incoming edit is dropped when
  `abs(editServerTimestamp - (target.serverTimestamp ?? target.sent_at ?? 0)) > 2 * DAY`
  (48 h). `util/isTooOldToEditMessage.std.ts` L12, `util/getMessageAge.std.ts` L10-11
  (age is an absolute difference), `util/handleEditMessage.preload.ts` L104-108.
  The check runs only if the edit has a `serverTimestamp` (falsy skips it) and the
  target is not Note to Self (`isMessageNoteToSelf`, L106). `DAY` = 86 400 000 ms
  (`util/durations/constants.std.ts` L7).
- **Send side: CONFIRMED.** `canEditMessage` requires the target to be our own outgoing
  message with a body, not deleted, not SMS, not a poll, and `sent_at > now - DAY`
  (24 h; `isMoreRecentThan`, `util/timestamp.std.ts` L10-11), or Note to Self
  (`util/canEditMessage.dom.ts` L12-23). `sendEditedMessage` refuses otherwise
  (`util/sendEditedMessage.preload.ts` L90-98).

### 3.2 Edit count limit

- **Send side: CONFIRMED.** `MESSAGE_MAX_EDIT_COUNT = 10` (`util/canEditMessage.dom.ts`
  L10); `isWithinMaxEdits` is `editHistory.length <= 10` (L25-31), Note to Self exempt.
  Desktop's `editHistory` holds the original plus every edit, newest first
  (`util/handleEditMessage.preload.ts` L119-135, L222). So a message can be edited while
  the history has at most 10 entries: at most **10 edits** in total, i.e. 11 history
  entries, i.e. 10 earlier versions besides the current one.
- **Receive side: CONFIRMED absent.** `handleEditMessage` never checks the count; it
  only has `RECURSION_LIMIT = 15` for re-applying pending edits (L40, L54-57).
- **DIFFERS (deliberate, controller ruling 2026-12-20: the vault needs a bound).**
  signal-web bounds revisions on receive too: `MAX_REVISIONS = 10` earlier versions (oldest first, current
  version not included). An edit that would need an 11th revision is **ignored**, nothing
  written. Peers that follow Desktop's send limit never exceed it.
- A second edit carrying a `sent` timestamp already in the history (the original's or an
  earlier edit's) is dropped as a duplicate (`util/handleEditMessage.preload.ts` L137-145).
  CONFIRMED.

### 3.3 Delete time windows

- **Receive side: CONFIRMED.** `canReceiveDeleteForEveryone` rejects when
  `abs(deleteServerTimestamp - (target.serverTimestamp ?? target.sent_at ?? 0)) >
  normalMax + grace`, with `normalMax` = `DAY` by default (`util/getDeleteMaxAgeMs.std.ts`
  L8, L20-22) and `grace = MESSAGE_SEND_GRACE_PERIOD = DAY`
  (`util/canDeleteForEveryone.dom.ts` L242, L261-269, L76-93). Effective default: **48 h**.
  `normalMax` is overridable by remote config `global.normalDeleteMaxAgeInSeconds`
  (value > 0, seconds); signal-web has no remote config, so it uses the default.
- **Send side: CONFIRMED.** `canSendDeleteForEveryone` uses
  `abs(Date.now() - (serverTimestamp ?? sent_at))` with no grace: **24 h**
  (`util/canDeleteForEveryone.dom.ts` L141-160, L76-93).
- Not deletable: Note to Self, reserved or terminated conversations, types other than
  incoming/outgoing/story, SMS, already deleted (L50-74; `checkCommon`).

### 3.4 Author checks

- **Delete, CONFIRMED.** The deleter (envelope sender ACI) must equal the target's
  author, else `not message author` (`util/canDeleteForEveryone.dom.ts` L76-90, caller
  L261-269). The author is `getSourceServiceId(message)`; for our own outgoing messages
  that is our ACI. A target with no ACI author is refused
  (`util/deleteForEveryone.preload.ts` L47-51). Group admins may delete others'
  messages via `AdminDelete` only: out of scope, so a plain `Delete` from a non-author
  is ignored.
- **Edit, CONFIRMED.** The sender's author id must equal the target's author id: both
  the early-edit match (`messageModifiers/Edits.preload.ts` L62-64: `targetSentTimestamp`,
  `conversationId`, `fromId === getAuthorId(messageAttributes)`) and the live lookup
  (L130-134, "Verify authorship": `edit.conversationId === m.conversationId`,
  `edit.fromId === getAuthorId(m)`) require it, and the edit must be in the target's
  conversation (L63, L133);
  `handleEditMessage` re-checks the conversation (`util/handleEditMessage.preload.ts`
  L61-64) and that the sender is an ACI (L66-73). `getAuthorId` is our own conversation
  for outgoing messages (`messages/sources.dom.ts` L48-67). signal-web: edit sender ACI ==
  target author ACI (our ACI for our own messages, which arrive as sync transcripts), same
  conversation, else ignored with nothing written. A non-author edit is never applied;
  Desktop leaves such an edit in its map unmatched.
- **Delete, lookup (CONFIRMED).** Desktop checks only **author plus sent timestamp**, not
  the conversation the delete arrived in. A live delete is queued with
  `targetAuthorAci = data.sourceAci` and `targetConversationId = fromConversation.id`, the
  *sender's own* conversation (`background.preload.ts` L3005-3010), and `Deletes` compares
  that field with `getAuthorId(message)` (`messageModifiers/Deletes.preload.ts` L43, L89),
  so it is an author id, not a chat. Already-deleted targets are skipped (L89).
  **signal-web DIFFERS (deliberate, stricter, Global Constraints):** the delete must also
  arrive in the target's own conversation, else it is ignored.
- **Edit, conversation (CONFIRMED).** Edits do compare the chat: `conversationId` is the
  chat the edit arrived in, `fromId` the sender (live, `background.preload.ts` L3029-3030).
- **Target timestamp (CONFIRMED).** A delete matches the message's `sent_at` **or any
  timestamp in its edit history** (`util/getMessageSentTimestampSet.std.ts` L6-17, used at
  `Deletes.preload.ts` L38, L44). An edit's `targetSentTimestamp` is compared with the
  message's *newest* version timestamp, `editMessageTimestamp ?? sent_at`
  (`Edits.preload.ts` L49, L62; `util/getMessageSentTimestamp.std.ts` L24-26), and the
  sender targets the version before the one it sends (`util/editHelpers.std.ts` L518-553;
  `util/sendEditedMessage.preload.ts` L102-107 passes the newest). So a chained edit names the
  previous version's timestamp, not the original's: the receiver resolves the target by
  the original's `ts`, any revision's `ts`, or `edited_at`.
- Refused edit targets: story, deleted for everyone, view-once, contact share, voice
  message (L75-100). signal-web has no stories or view-once; it refuses edits of deleted
  messages, voice messages and contact shares if it stores them.

### 3.5 Early-arriving edits and deletes

All CONFIRMED from `messageModifiers/Edits.preload.ts` and `Deletes.preload.ts`.

- **Held in memory.** A module-level `Map` per kind, keyed by `envelopeId`
  (`Edits.preload.ts` L30, L95; `Deletes.preload.ts` L28, L60). Nothing is written to the
  database by these modules. **But** each entry carries `removeFromMessageReceiverCache`
  (`Edits` L27, L33-35; `Deletes` L25, L30-32): the envelope stays in Desktop's persisted
  receiver cache until the modifier is applied or dropped, so Desktop re-processes it after a
  restart. signal-web must not persist outside the vault: **DIFFERS**: a held modifier is
  lost on lock or reload (the early edit or delete is then lost).
- **No count limit, no age limit.** Neither map is capped or pruned by time (no timer, no
  size check in either file). An entry leaves the map only when (a) a message arrives
  that matches (`forMessage` removes it, `Edits` L68-75, `Deletes` L48-56), (b) it is
  applied after a lookup finds the target (`Edits` L148, `Deletes` L104; the target's
  validation failing inside `handleEditMessage`/`receiveDeleteForEveryone` still removes
  it, since they return normally), (c) an error (`Edits` L152, `Deletes` L108). With no
  matching message it stays until the app restarts. **signal-web DIFFERS (deliberate,
  all-bounded rule):** at most **128 held per kind**, oldest dropped first; an entry older
  than **48 h** (the receive window of 3.1/3.3, after which validation would reject it)
  is dropped; a duplicate (same author, target timestamp and, for edits, edit timestamp)
  is held once; everything is cleared on lock.
- **Keyed/matched by:** edits by target timestamp (the target's newest version), conversation
  id and sender == author (`Edits` L62-64); deletes by author and sent timestamp or any
  edit-history timestamp (`Deletes` L38-46).
- **Validation is at apply time, not hold time.** The edit's 48 h window and checks run in
  `handleEditMessage` when the target is found (L104-108); the delete's author and window
  in `receiveDeleteForEveryone` -> `canReceiveDeleteForEveryone`
  (`util/deleteForEveryone.preload.ts` L58-76).
- **Order on arrival.** `modifyTargetMessage` runs twice for a new message: before save
  (`isFirstRun: true`, `messages/handleDataMessage.preload.ts` L824-830) and after save
  (`isFirstRun: false`, `messages/saveAndNotify.preload.ts` L40-48). Deletes are applied
  first (`util/modifyTargetMessage.preload.ts` L350-360); a delete that applies there makes
  the message `Deleted` and the rest is skipped; edits only run in the second run, after the
  save (L368-379). An edit of a deleted message is dropped
  (`util/handleEditMessage.preload.ts` L81-84). After an edit is applied, held edits for
  the new version are applied too (L338-349, `RECURSION_LIMIT = 15`, L40).
- **A delete naming an edit's timestamp** that arrived before the edit is applied when
  the edit is: after an applied edit `handleEditMessage` runs `modifyTargetMessage` again
  (`util/handleEditMessage.preload.ts` L327-331), whose `Deletes.forMessage` matches the
  message's whole sent-timestamp set (`util/getMessageSentTimestampSet.std.ts`). signal-web
  does the same (live, transcript and held edits), and then drops the held edits that name
  the deleted message.
- **Announcement (signal-web):** a held delete that applies when its target arrives
  replaces the content-bearing "message added" event by one carrying the tombstone, as
  Desktop deletes before saving; no event carries the deleted content.
- Desktop also postpones edits while its attachment download queue is busy
  (`Edits.preload.ts` L52-58, L99-105): not applicable.

### 3.6 What an edit changes, and expiry

- **CONFIRMED.** The edit replaces body, body ranges, preview and (drop-only) quote;
  attachments are **copied from the original**, not taken from the edit
  (`util/handleEditMessage.preload.ts` L200-218, L224-237). The earlier version (first
  edit: the original) is pushed into history (L119-135, L222). The edit's own sent
  timestamp becomes `editMessageTimestamp` (L232).
- **Expiry is untouched: CONFIRMED.** `handleEditMessage` sets none of `expireTimer`,
  `expirationStartTimestamp` (the `set` at L226-237 lists every changed field), so the
  edited message **keeps the original's disappearing-message timer and start**. An edit
  does not extend or restart expiry.
- An incoming edit marks the message unread again so a read receipt is sent for the
  new version (L297-302): receipts are out of scope for this PR.
- **Empty body: signal-web DIFFERS (deliberate).** Desktop has no body check on a
  received edit (`util/handleEditMessage.preload.ts` L200-237 copies whatever
  `upgradedEditedMessageData.body` is, and neither `MessageReceiver.preload.ts`
  L3220-3290 nor `background.preload.ts` L3017-3037 rejects an empty one), so an edit
  with no body empties the shown text. signal-web **ignores an edit whose body is
  empty** (nothing written): a message with neither text nor media has nothing to show,
  and the record invariants need a body or attachments.
- **Send state: signal-web DIFFERS (out of scope).** The edit carries
  `sendStateByConversationId` in Desktop's history entry (L204-209); signal-web does not
  refresh the send state of an edited outgoing message from an edit transcript.

### 3.7 Delete effects

- **CONFIRMED.** A delete sets `deletedForEveryone: true`, clears reactions, removes
  notifications, calls `eraseMessageContents`, then deletes and re-saves the row
  (`util/deleteForEveryone.preload.ts` L110-138). A second delete of a deleted message is
  a no-op (L97-99). It cannot be undone.
- `eraseMessageContents` (`util/cleanup.preload.ts` L63-102) resets all attributes except
  a preserve list (`types/Message.std.ts` L40-76 and the `erase` list after it) and then
  removes the attachment files and other references (`cleanupFilesAndReferencesToMessage`,
  L96, L227-244). Erased: `attachments`, `body`, `bodyAttachment`, `bodyRanges`,
  `editHistory`, `preview`, `quote`, `contact`, `sticker`, `reactions` (set `[]`), link
  data and the rest of the content fields. Preserved: id/source/sent and server
  timestamps, `readStatus`, `sendStateByConversationId`, `errors`, `editMessageTimestamp`.
- **Expiry:** Desktop **preserves** `expireTimer` and `expirationStartTimestamp`
  (`types/Message.std.ts`, preserve list), so its tombstone still disappears on schedule.
  **signal-web matches Desktop:** the tombstone keeps its timer fields and its expiry
  entry, and the sweep removes it on schedule (like any other message).
- **signal-web, what the tombstone keeps:** the record and its `msgidx` entry, sender,
  timestamps, direction and send/delivery state (`not_delivered`), and the expiry
  fields. Everything else is cleared: body, attachments, revisions, `edited_at`,
  `not_kept`; kept media (index entry, chunks, keep-queue entry), media-index entries
  and `editidx` entries are deleted. Note to Self cannot be deleted for everyone
  (`checkCommon`, 3.3), and a delete for a message of another conversation is ignored.

### 3.8 Envelope handlers (live and sent transcripts)

All CONFIRMED in `background.preload.ts` (checkout `8.42.0-alpha.1`, commit `2ad75a9`).

- **Live delete** (L2991-3012): `Delete` needs `targetSentTimestamp` (L2994-2997),
  **`serverTimestamp` (strictAssert, L2999)** and `sourceAci`; queued with
  `isAdminDelete: false`, `targetAuthorAci = data.sourceAci`, `targetConversationId =
  fromConversation.id`, `deleteServerTimestamp = data.serverTimestamp`,
  `deleteSentByAci = data.sourceAci` (L3005-3010), then `Deletes.onDelete` (L3012).
- **Live edit** (L3017-3037): needs `editedMessageTimestamp`; queued with `conversationId` =
  the chat, `fromId = fromConversation.id` (the sender), `fromDevice`,
  `targetSentTimestamp = editedMessageTimestamp` (L3027-3034), then `Edits.onEdit`.
- **Sent-transcript delete** (L3571-3593): needs `targetSentTimestamp` and
  **`serverTimestamp` (strictAssert, L3577)**; queued with `targetAuthorAci = ourAci`,
  `targetConversationId = our own conversation`, `deleteSentByAci = ourAci` (L3584-3590).
  `targetConversationId` is our own conversation id and `Deletes` matches it against the
  message author (3.4), so **only our own outgoing messages can match**: a sync delete of
  our own outgoing message is applied (validated with deleter = author = us and the 48 h
  window of 3.3); a sync delete aimed at someone else's message finds no target.
- **Sent-transcript edit** (L3597-3617): `conversationId` = the destination chat,
  `fromId = our own conversation`, `fromDevice` = our device (L3611), so the target
  must be authored by us. The `SyncMessage.Sent` is turned into the event by
  `textsecure/MessageReceiver.preload.ts` L3220-3290 (missing `targetSentTimestamp` or
  `dataMessage` drops it, L3235-3244).
- Note to Self is exempt from the edit windows (3.1) but delete is refused there (3.3).

### 3.8a Missing server timestamps

- **Delete: CONFIRMED.** A delete without a `serverTimestamp` is dropped
  (`strictAssert`, `background.preload.ts` L2999 live, L3577 sent).
- **Edit: CONFIRMED.** An edit without `serverTimestamp` **skips the 48 h window**
  (`util/handleEditMessage.preload.ts` L104-108: the check runs only `if (serverTimestamp
  && ...)`).
- **signal-web DIFFERS (controller ruling):** the window is never skipped. When an edit
  or delete has no server timestamp, the envelope's received time (`received_ms`) is used
  for the 48 h check. A delete without a server timestamp is still dropped, as in Desktop.

### 3.9 Summary for the implementer

| Rule | Value | Status |
|---|---|---|
| Edit window, receive | 48 h, `abs(edit server ts - (target server ts ?? sent ts))` | CONFIRMED |
| Edit window, send | 24 h from target sent ts | CONFIRMED |
| Edit count | send: 10 edits; receive: none in Desktop; signal-web `MAX_REVISIONS` = 10, extra edit ignored | CONFIRMED / DIFFERS |
| Delete window, receive | 48 h (24 h + 24 h grace) | CONFIRMED |
| Delete window, send | 24 h | CONFIRMED |
| Edit author | sender == target author, same conversation | CONFIRMED |
| Delete author | sender == target author, else ignored | CONFIRMED |
| Early edit/delete | held in memory by envelope id, no count or age limit, replayed when the target arrives (validated then), deletes before edits | CONFIRMED |
| Hold limits in signal-web | 128 per kind, 48 h, memory only, cleared on lock, dup held once | DIFFERS (deliberate) |
| Edit target timestamp | newest version's ts (chained edits), resolved via original ts / revisions / edited_at; delete: original or any version ts | CONFIRMED |
| Expiry on edit | unchanged | CONFIRMED |
| Edit of deleted | ignored | CONFIRMED |
| Duplicate edit timestamp | ignored | CONFIRMED |
| Sync delete of own outgoing | allowed (deleter = author = us); others' messages cannot match | CONFIRMED (`background.preload.ts` L3571-3593) |
| Delete conversation check | Desktop: author + sent ts only; signal-web also requires the target's own conversation | DIFFERS (stricter) |
| Missing server ts | delete dropped; edit skips window in Desktop; signal-web uses `received_ms` for both | CONFIRMED / DIFFERS |
| Expiry on delete | Desktop keeps the timer; signal-web too: the tombstone keeps its expiry entry and disappears on schedule | CONFIRMED (matches Desktop) |
| Edit with an empty body | Desktop applies it (the body becomes empty: no check in `handleEditMessage` or the receivers); signal-web ignores it | DIFFERS (deliberate, see 3.6) |
| Send state of an edited outgoing message | Desktop refreshes `sendStateByConversationId` from the edit; signal-web leaves it as is | DIFFERS (out of scope, see 3.6) |

---

### 3.10 History import: edited and deleted messages

- **CONFIRMED (Signal-Android `ChatItemArchiveExporter.kt`, `main`).** A message
  deleted for everyone (`record.deletedBy != null`, deleter is the author) is
  exported as `remoteDeletedMessage = RemoteDeletedMessage()` with the common
  `dateSent = record.dateSent`. For an edited message the head row (the newest
  version) carries that `dateSent`, so **the tombstone is under the newest
  edit's timestamp, not the original's**; its `revisions` are not exported
  (`repairRevisions` returns none for a non-standard item). Edit rows are
  filtered and attached to the head only (`previousEdits`).
- **signal-web:** an archive tombstone resolves its stored target as a live delete
  does (by id, else the `editidx` entry of an edit's timestamp), in the same
  conversation and from the same author, without the 48 h receive window (it
  carries no delete time), and wipes it with the live delete's code. If nothing is
  stored the tombstone is written under its own id. A stored tombstone stays.
- **signal-web, `editidx` from the import:** every revision timestamp of the
  archive item that maps to the message is indexed, those dropped by the
  `MAX_REVISIONS` bound or by filtering too, so a delete naming one resolves;
  at most 64 entries per message (`MAX_EDIT_INDEX`). The message's own id
  timestamp is not indexed (`msgidx` resolves it), as for live edits. Entries
  of dropped timestamps are remembered in the record (`index_ts`, V5, at most
  64, empty on a tombstone), so every `editidx` entry goes with the message
  (expiry sweep, live delete, import wipe).
- **signal-web, difference from Desktop: Note to Self.** A live delete for
  everyone of a Note to Self message is refused (as Desktop). An archive
  tombstone in Note to Self wipes the stored copy: the archive is our own
  phone's, it deleted our own note.
- **signal-web, early modifiers:** a delete or edit held in memory because its
  target was not stored (3.5) is applied when the import stores or updates the
  target, with the live rules (48 h window against the message's time, author,
  conversation); a delete may name the id's timestamp or any edit's, dropped
  ones included.
- **signal-web, stale stored copy:** if the archive's newest timestamp is greater
  than the stored copy's (`edited_at`, else the original's) and the copy is not
  deleted, the stored body and revisions become the archive's; attachments stay.

## 4. Replies, mentions and spoilers

Checked 2026-12-21 against the local Desktop checkout `/home/claude/ref/Signal-Desktop`
(`package.json` version `8.42.0-alpha.1`, commit `2ad75a9`). Paths are relative to `ts/`
unless they start with `_locales/`, `protos/` or `stylesheets/`. The first pass of this
section (commit `f0731d3`) was written without `ts/state/`, `ts/sql/` and `stylesheets/`;
they are in the checkout now and the items that were UNVERIFIED are resolved below (4.5,
4.6, 4.8). `ts/models/` and `MessageCache` are still not in it: how `findBySentAt` reaches
a message is still inferred (4.3). Line numbers are as in these files. Status labels as at the top of this file.

### 4.1 Wire shapes

- **CONFIRMED** (`protos/SignalService.proto`). `DataMessage.Quote { id = 1; authorAci = 5;
  text = 3; repeated QuotedAttachment attachments = 4 (contentType 1, fileName 2, thumbnail 3);
  repeated BodyRange bodyRanges = 6; type = 7 }`, `Type` = `NORMAL` 0, `GIFT_BADGE` 1,
  `POLL` 2 (L239-258). `BodyRange { start = 1; length = 2; oneof { mentionAci = 3;
  style = 4; mentionAciBinary = 5 } }`, `Style` = `NONE` 0, `BOLD` 1, `ITALIC` 2, `SPOILER` 3,
  `STRIKETHROUGH` 4, `MONOSPACE` 5 (L1029-1047). `start` and `length` count UTF-16 code
  units (comment at L1039-1040).
- **CONFIRMED.** Desktop sends `GIFT_BADGE` for a gift-badge quote and `NORMAL` for everything
  else, a poll quote included (`textsecure/SendMessage.preload.ts` L533-535); on receive an
  unknown type becomes `NORMAL` (`textsecure/processDataMessage.preload.ts` L255-257).
  signal-web: `QuoteKind` is `Normal` (also `POLL` and unknown types) or `GiftBadge`.
- **CONFIRMED.** A body with mentions holds one U+FFFC per mention
  (`types/Message.std.ts` L15-17 `getMentionsRegex`; `SendMessage.preload.ts` L399-410 counts
  them); the mention range sits over that character. The renderer does not check that the
  covered text *is* U+FFFC (`MessageTextRenderer.dom.tsx` L344-371 skips
  `start .. start + length` whatever it holds).

### 4.2 Receive: what is kept of a quote

- **Parsing, CONFIRMED** (`textsecure/processDataMessage.preload.ts` L224-259):
  `id` (0 if missing), author (`authorAciBinary`, else `authorAci`, via
  `fromAciUuidBytesOrString`), `groupId`, `text` (`''` if missing),
  **only the first attachment** (`.slice(0, 1)`, L245) with `contentType` (octet-stream if
  missing or invalid), `fileName` (`''` if missing) and a thumbnail, the body ranges
  (`filterAndClean`, below) and the type. Nothing bounds the text, the file name or the
  content-type string beyond the envelope size.
- **Group quotes (private replies), CONFIRMED** (`messages/handleDataMessage.preload.ts`
  L442-460): a quote that carries a `groupId` is dropped unless the message is in a direct
  conversation and the quote's author is us (for an incoming message) or the peer (for an
  outgoing one). The author's conversation is created (L463-469) and `copyFromQuotedMessage`
  runs (L471-476).
  **signal-web (fix round 1).** The record keeps the group: `Quote.group_id`
  (`Option<[u8; 32]>`, the quote's `groupId`, which is the zkgroup group identifier, not
  our `g:<hex>` conversation id; V6 layout). The view finds the stored group by deriving
  the identifier from each stored group's master key and looks the original up under that
  group's conversation id; see 4.5 for the states and the
  `group_name` suffix. The jump never leaves the current chat (`target_id` stays unset).
  signal-web does not drop a group quote for a wrong author the way Desktop does (L452-460);
  Task 2 applies that check on receive.
  **Wrong-length `groupId` (pinned for Task 2).** Desktop reads `groupId` as
  `Bytes.isNotEmpty(groupId) ? GroupId.decode(groupId) : null` (`processDataMessage.preload.ts`
  L241-243): an empty one is "no group". A non-empty one that is not 32 bytes must **not**
  become `None` (that would turn a private reply into an ordinary quote of the wrong
  conversation). What `GroupId.decode` (`@signalapp/types`, not in the checkout) does with
  it is UNVERIFIED. **signal-web decision: drop the quote, keep the body** (an
  unreadable group makes the original unfindable and the box would name nothing useful).
  **View-time guard:** a quote's `group_id` is honoured only when the quoting conversation is
  a direct one (Desktop's `isQuoteAMatch`, `quotes.dom.ts` L82-97, and the receive-side
  drop at `handleDataMessage.preload.ts` L442-460); in a group conversation the quote shows
  as not found, with no group name and no `group_missing`.
  **Group index (`groupidx`, final wave).** Finding a stored group by its zkgroup identifier
  uses the vault index `groupidx/<hex identifier>` -> `g:<hex>` conversation id: one entry
  per stored group, written by `put_group` with the group record (same buffered write), and
  removed with it (`delete_group`, test-only: no production path deletes a group record
  yet). Groups stored before the index existed are indexed **once per vault**, at unlock
  (and after linking, and before each connection until it has succeeded), by one scan of
  the group records (undecodable ones skipped) under the persist lock, then a commit; the
  persisted marker `client/groupidx-v1` (written in the same commit) keeps every later
  session from scanning again. Views and `Receiver::handle` never scan: a lookup is one
  `groupidx` read. An entry whose group record is gone (dangling) counts as group missing.
  **Mentions of us: DIFFERS (controller ruling, final wave).** A mention of our own ACI
  shows our contact record's name when that record has one; with no record (or one without
  a name) the view says **"You"** (`names::YOU`), never "Unknown member". Desktop shows our
  profile title there (`hydrateRanges`, `util/BodyRange.node.ts` L116-136); the core stores
  no profile name of our own, so "You" is the closest truthful label.
- **Layout, pinned now for Task 2:** `Quote` also carries `referenced_not_found: bool`
  (Desktop's `referencedMessageNotFound`, `copyQuote.preload.ts` L55-67, L81-84, L121-125).
  Task 2 sets it on receive and, when a flagged quote's original turns up later, re-copies
  the original's text, ranges and attachment as `doubleCheckMissingQuoteReference`
  (L55-77) does, then clears it. The view does not read it (it resolves the original at
  view time, 4.5).
- **No author: DIFFERS.** Desktop keeps a quote whose author ACI could not be read (the quote
  is then never matched, `quotes.dom.ts` L58-60); how its author is titled is in the
  missing selector (UNVERIFIED). signal-web drops such a quote (the body stays): an author
  it cannot name would have to be shown as an id or as nothing.
- **Edits, CONFIRMED** (`util/handleEditMessage.preload.ts` L194-208, L226-237). The
  message's `bodyRanges` become the edit's (the edit entry takes
  `upgradedEditedMessageData.bodyRanges`, L205, and the main message `editedMessage.bodyRanges`,
  L230), so old ranges never apply to the new body. The quote is
  kept if the edit message carries a quote at all, and then it is the **main message's
  original quote, not the edit's** ("quote can be removed but not modified", L207); if the
  edit has no quote the quote is dropped (L196-198). signal-web: same; the edit's own quote
  is never stored.

**Receive decisions (Task 2, signal-web).**
- **Target timestamp.** A quote with no `id` or `id` 0 is dropped (body kept). Desktop's
  `copyFromQuotedMessage` `strictAssert`s a non-zero id (`copyQuote.preload.ts` L53), which
  fails the whole message: DIFFERS, same reasoning as the missing author.
- **Author field.** `authorAciBinary` wins when non-empty (an invalid one is **not** retried
  with the string), else `authorAci` (`fromAciUuidBytesOrString`,
  `util/ServiceId.node.ts` L93-105); a PNI string is not an ACI. Stored canonical.
- **Strings.** A missing or invalid attachment content type is `application/octet-stream`
  (`getContentTypeOrOctetStream`, `util/getContentTypeOrOctetStream.std.ts` L14-45; the
  regexp is implemented as is); an empty file name is absent; a file name over 256 bytes is
  **cut** at a character boundary (a label, not an identity). The sender's thumbnail is
  never stored.
- **Edits.** "The edit carries a quote" is the *presence* of the proto (`processQuote`
  returns an object for any `Quote`, even an unusable one), not whether it would be
  stored. The edit's own quote is never stored; a quote kept by an edit keeps its
  `referenced_not_found` flag and index entry.
- **Gift badge.** When the original is found, `kind` becomes `Normal`: our messages are never
  gift badges (Desktop: `quote.isGiftBadge = isGiftBadge(original)`, L127-142).
- **Late original, bounded.** Desktop re-checks at render time; the core has no render step,
  so the vault index `quoteidx/<author>.<target ts>` -> reply ids (at most 32 per original,
  only for an original that is **absent**) is read when a message is stored or an edit
  gives a message a new timestamp (one read), and the replies are re-copied in that write.
  **Known limit (slot filling):** the first 32 replies to a missing original take the slots;
  later ones stay flagged and are never re-copied (the view does not read the flag, so
  they only keep the sender's text and the "not found" state resolves at view time).
  The entry goes with its reply (expiry, delete for everyone, an edit that drops the quote)
  and is deleted once the original is stored. The history import is 4.12.

### 4.3 Finding the original (`messages/quotes.dom.ts` `isQuoteAMatch`, L17-103)

- **CONFIRMED.** A candidate matches only if: the quoting message is `incoming` or
  `outgoing` (L41-43); its `sent_at` equals the quote's id **or any edit-history timestamp
  equals it** (L47-52, so a quote of an edited message that names an edit's timestamp finds
  the message); the quote has an author (L58-60) and the candidate's source ACI equals it
  (L62-64); and (no `groupId`) the candidate is in the quoting conversation (L101-102). The
  `groupId` branch (L66-99) is the private-reply case above.
- **signal-web:** the original is `"{author}.{target_ts}"` in `msgidx`, else the `editidx`
  entry of that key (an edit's timestamp), resolved to the stored message and required to be
  in the same conversation. Author equality is part of the key.
- **UNVERIFIED:** `MessageCache.findBySentAt` (the finder, not in the checkout): that it
  reaches messages by an edit-history timestamp is inferred from `isQuoteAMatch` accepting
  them, not seen.

### 4.4 Copying from the original on receive (`messages/copyQuote.preload.ts`)

- **CONFIRMED** L45-91. The quote starts as the sender's (id, author, text, attachments,
  ranges). If no matching message exists, `referencedMessageNotFound = true` and the sender's
  content stays (L81-84).
- **Original deleted for everyone, CONFIRMED** L121-125: `referencedMessageNotFound = true`
  and nothing is copied, so the quote shows the **sender's own text** with the "not found"
  warning. (A deleted original is not a separate state in Desktop.)
- **Original found, CONFIRMED** L149-156: `text` becomes `getQuoteBodyText` of the original
  and `bodyRanges` the original's **current** ranges. `getQuoteBodyText`
  (`util/getQuoteBodyText.std.ts` L8-43): if the quote's id equals an edit-history entry's
  timestamp and that entry has a body, that entry's body (L19-27); else the current body,
  else a contact's name, else the poll text, else a story reaction emoji (L42). So the
  copied text is the version the quote named, but the ranges are always the newest
  version's: a Desktop quirk (an old version's text with the new version's ranges).
- **Attachments, CONFIRMED** L158-200: if the quote has an attachment with a content type,
  the first attachment of the original replaces its `contentType` and `fileName` (when the
  original has attachments; thumbnails are out of scope here).
- **signal-web (the receive path in Task 2, pinned here):** when the original is found
  (4.3, not deleted) the quote text is copied from it as Desktop does (so a sender cannot
  make a quote say something the original never did), and the ranges are the original's
  current ranges **only when the copied text is the original's current body**; for an older
  version's text the quote carries no ranges. **DIFFERS** from the Desktop quirk, because
  ranges of another text would apply to the wrong characters. The attachment's content type
  and file name are copied from the original's first attachment. When the original is
  missing (or stored elsewhere), the sender's text, ranges and attachment are kept, as
  Desktop. **When it is deleted for everyone: DIFFERS (controller ruling, final wave)** —
  nothing of the sender's quote content is kept either (text, ranges, attachment summary
  wiped, `QuoteKind::Removed`, see 4.5): it claims to be the deleted text, and the owner's
  rule (deleted content and its traces must not survive) outranks phone parity.
- Not modelled: view-once (L101-114), gift-badge originals (L127-142: text and attachments
  are dropped; signal-web does so for `QuoteKind::GiftBadge` in the view), payments
  (L144-147). signal-web has no view-once or payments.

### 4.5 When the original is missing or changes later

- **CONFIRMED** (`util/doubleCheckMissingQuoteReference.preload.ts` L16-85, triggered by
  `Quote.dom.tsx` L198-211 through `shouldTryToCopyFromQuotedMessage`,
  `messages/helpers.std.ts` L55-78): a quote **flagged** not found is looked up again when
  it is rendered; if the original now exists and is not deleted (L55-58) the flag is cleared
  and the content copied (L62-77). A quote that was **not** flagged is never re-checked: an
  original that is edited or deleted after the reply arrived does not change the quote
  (no code in the checked files updates quotes on edit or delete; `util/cleanup.preload.ts`
  L384 and L473 only clear `quotedMessageId`, a different field). So the quote of a message
  deleted for everyone *later* keeps showing its stored text in Desktop.
- **signal-web (view time, DIFFERS in the mechanism, not in what is shown):** the record
  stores `referenced_not_found` (set on receive and import, cleared when a late original is
  copied, 4.2), but the view does not read it: it resolves the original each time:
  `state = normal` when it is stored in the same conversation and not deleted (and then
  `target_id` is its id); `not_found` when nothing is stored (or it is stored elsewhere);
  `deleted` when a tombstone is stored. **`not_found` and `deleted` are shown with the
  same text** (Desktop has one warning for both). DIFFERS from Desktop only in that a quote
  whose original was deleted *after* the reply arrived shows the warning (Desktop keeps
  showing it as a normal quote). A late-arriving original is handled on receive (Task 2,
  4.2 "Late original, bounded"): the reply's text, ranges and attachment summary are
  re-copied from it and the flag is cleared, as Desktop does. The view still resolves the
  original itself each time. The quote's own text is shown in the `normal` and
  `not_found` states, as Desktop; never in `deleted` (below).
- **Original deleted for everyone or expired later: DIFFERS (controller ruling, final
  wave).** Desktop keeps the copied text (no code touches quotes on
  `deleteForEveryone` or cleanup; `copyQuote` only flags at copy time). signal-web wipes it:
  the owner's rule — deleted content and its traces must not survive in the vault, in
  events or on screen — outranks phone parity. Cost: the browser shows "Original message
  not found" where the phone still shows the old text.
  **Mechanism.** The bounded reverse index `quotedby/<author>.<target ts>` -> reply ids (at
  most 32, `BoundedIds` decode, plus an overflow flag) is written whenever a reply's stored
  quote holds content copied from a stored original: live receive, sync transcripts, the
  import, and a late original's settle. A reply leaves the entry when it is removed or
  loses its quote (expiry, delete for everyone, an edit without a quote, an import refresh
  without one). When an original is deleted for everyone (`wipe_to_tombstone`, live and
  import tombstones) or removed (`expiry::remove`: the sweep, the removal of a failed
  message), in the same buffered write under the existing locks: every reply in its entry
  and in the entries of its edits' timestamps gets its quote's text, ranges (mention ACIs
  too), attachment summary and file name zeroized and cleared, the author and target kept,
  `kind = Removed` and `referenced_not_found` set; the entries are deleted. An entry that
  overflowed makes it scan the original's conversation for the other quotes of
  `(author, ts)`. A `MessageUpdated` per changed reply follows the commit (the UI drops
  the ones it has not loaded; the import reports them as changed messages).
  **Bounds.** Private replies (in 1:1 chats) beyond the 32 of an entry are not found by
  the scan (it covers the original's conversation only); for them, and for any reply
  stored before the index existed, the **view backstop** applies: whenever the original's
  lookup finds a tombstone the box shows no text, ranges, attachment or file name (author
  line and the warning only). An expired original leaves no tombstone, so only the index
  (and the overflow scan) covers expiry.
  **View of a removed quote.** The box stays (author and "Original message not found"),
  with state `not_found` (or `deleted` while the tombstone exists) and no jump target,
  although it has no text and no attachment (Desktop's `validateQuote` would hide an empty
  quote; here the warning is the point). The record invariant: a `Removed` quote holds no
  text, ranges or attachment and is flagged.
- **Jump, CONFIRMED** (`state/ducks/composer.preload.ts` `scrollToQuotedMessage`, L396-454;
  the click handler is `Message.dom.tsx` L2098-2128, active whenever scrolling is enabled,
  also for a quote flagged not found). The handler: (1) group missing
  (`isQuotedGroupMissing`) -> toast `OriginalMessageAndGroupNotFound`, stop (L412-421);
  (2) `getMessagesBySentAt(sentAt)` (`sql/Server.node.ts` L6289-6317: the `messages` rows
  with that `sent_at` **and** the rows whose `edited_messages.sentAt` matches, i.e. an
  edit's timestamp) and the first one in the quote's conversation whose author equals the
  quote author (L423-431); (3) none -> toast `OriginalMessageNotFound`, stop (L432-441);
  (4) if the selected chat changed meanwhile, stop (L442-444); (5) another chat ->
  `showConversation` there, same chat -> `scrollToMessage` (L446-453). **It does not check
  `deletedForEveryone`: Desktop jumps to a deleted original (the tombstone).** The finder
  includes edit timestamps (resolves the 4.3 inference).
  The two toasts' texts are not in the checkout (no toast component): the locale has exactly
  `icu:originalMessageNotFound` "Original message not found" (L1345-1348) and
  `icu:Quote__original-message-and-group-not-found` "Original message and group not found"
  (L12214-12217), which the toast types are named after; **using them for the toasts is an
  inference (INFERRED)**, pinned for Task 4.
  **signal-web, jump rule for Task 4:** with a `target_id` the UI scrolls to it (a
  tombstone is a legal target in Desktop; ours has `target_id` only when not deleted:
  DIFFERS, nothing useful to show), loading around it if needed; without one it shows
  the toast "Original message not found" (or the group variant, below) and does nothing else.
  The jump never switches chat. **A private reply whose original was found** (`state =
  normal`, `group_name` set, no `target_id`) **does nothing on click: no toast, no
  navigation.** (Desktop would open the group; ours never leaves the chat.) A private reply
  with `group_missing` shows the group toast "Original message and group not found".
  **Pinned (Task 4): a `target_id` that is not loaded does nothing (DIFFERS).** Desktop loads
  the page around the original (`scrollToMessage`); the renderer has no "load around" command
  (only "load older" from the oldest loaded message), so a click on a quote whose original
  is stored but not in the loaded pages does nothing: no toast (it is not "not found"), no
  request. Once the user has loaded the older pages that hold it, the click jumps.
  The two toast strings are INFERRED for the toasts (the toast component is not in the
  checkout) and certain for the quote box: `icu:originalMessageNotFound` "Original message
  not found" (`_locales/en/messages.json` L1345) and
  `icu:Quote__original-message-and-group-not-found` "Original message and group not found"
  (L12214).
- **Private reply states (signal-web, fix round 1; Desktop: `getPropsForQuote`,
  `state/selectors/message.preload.ts` L832-846, `Quote.dom.tsx` L472-489, L499-514).** For a
  quote with a `group_id`: if the group conversation is stored its title is `group_name`
  (the view shows " · <group_name>"); if not, the group is missing (Desktop: "Unknown group"
  and the warning "Original message and group not found"). The original is looked up as
  `"{author}.{ts}"` in `msgidx` and counts as found when its conversation is that group's
  id (`state = normal`, no `target_id`: the jump never leaves this chat; Desktop would open
  the group); otherwise `not_found` (`deleted` for a tombstone). Desktop also flattens a
  group quote's mentions to plain `@name` text (L809-816); signal-web's renderer does the
  same through the ranges.

### 4.6 The quote box (`components/conversation/Quote.dom.tsx`)

- **Hidden entirely, CONFIRMED** (`validateQuote`, L88-113 and L516-518): no box when the
  quote has no text, no attachment at all (the *raw* attachment is tested, L104-106, so a
  long-message attachment still makes the box show, with the author line only), is not a
  gift badge, and is not a story or payment case. signal-web: such a quote has no view
  (`quote` absent).
- **Author line, CONFIRMED** `Quote.dom.tsx` L466-497: the author's title, or "You" when
  the quote is ours (L467-471), where `isFromMe = authorId === ourConversationId`
  (`state/selectors/message.preload.ts` L825). signal-web: `author_name` is "You"
  (`names::YOU`) when the quote's canonical author ACI is our own, else
  `names::member_name` ("Unknown member" without a name). Only the quote author is
  compared for the author line: a *mention* of us shows our contact record's name
  (`hydrateRanges` uses the title, `util/BodyRange.node.ts` L116-136), or "You" when we
  have no named record of our own (DIFFERS, 4.2).
- **Body, CONFIRMED** L385-428: if there is text (and it is not a gift badge) the text is
  shown through `MessageBody` with the quote's ranges, links, big emoji and spoiler reveal
  **disabled** (L389-397: `disableLinks`, `disableJumbomoji`, an always-empty
  `isSpoilerExpanded`); otherwise the type label of the first attachment (below); a
  gift badge shows "Donation" (L407-408).
- **Generic file, CONFIRMED** L293-317: an attachment that is not a playable video, a
  supported image, a text attachment or audio shows its **file name** with a file icon, in
  addition to any text. A long-message attachment (`text/x-signal-plain`) is ignored
  everywhere (`getAttachment`, L116-122, `types/MIME.std.ts` L53-54 `isLongMessage`).
- **Type label, CONFIRMED** (`getTypeLabel`, L132-168, only used when there is no text):
  1. content type a *playable video* (`video/mp4`, `video/ogg`, `video/webm`,
     `util/GoogleChrome.std.ts` L31-35, `isVideoTypePlayable` L51-52): "Video";
  2. a *supported image* (`image/avif`, `bmp`, `gif`, `jpeg`, `webp`, `x-xbitmap`,
     `vnd.microsoft.icon`, `ico`, `icon`, `x-icon`, `apng`, `png`; `image/svg+xml` is
     **not**, `GoogleChrome.std.ts` L9-26, `isImageTypeSupported` L28-29): "GIF" when it is
     exactly `image/gif` (L153-155), else "Photo";
  3. audio (`value.startsWith('audio/') && !value.endsWith('aiff')`,
     `types/MIME.std.ts` L51-52): "Voice Message" if the attachment is a voice message
     (L163-165), else "Audio". `processQuoteAttachment` sets `isVoiceMessage` from
     `isVoiceMessage(attachment)` (`state/selectors/message.preload.ts` L2426-2431), which
     is true for the voice-message flag **or** for audio with no file name
     (`util/Attachment.std.ts` L525-545, the "legacy Android" rule). A quote's attachment has
     no flags, so for a received quote the rule is: audio with no (or empty) file name is a
     voice message;
  4. anything else: no label (the generic file name above).
  signal-web maps to `photo`, `video`, `gif`, `voice`, `audio` or `file` (matching is exact
  and case-sensitive, as Desktop's tables; `voice` is checked before `audio`). Whether the
  original's voice flag is copied into the quote is not needed: Task 2's copy of the
  original's content type and file name (4.4) gives the same answer in nearly all cases.
- **Warning, CONFIRMED** L499-514: when `referencedMessageNotFound` (not a story) a
  warning row with the text below is shown under the box.
- **Author label and group title** (`authorLabel`, L482-487; `quotedGroupTitle`, L472-489):
  member labels and group titles are out of scope.

### 4.7 Body ranges: parsing, limits, validation

- **Parsing, CONFIRMED** (`processDataMessage.preload.ts` L791-822, then
  `util/BodyRange.node.ts` `filterAndClean`, L29-114): a range without a value is dropped
  (L794-796). `start`/`length` default to 0. A range whose style is **non-zero**
  keeps it; an **unknown** enum value becomes style 0 and the range is **kept as a no-op
  style** (L797-807; in `filterAndClean` a style 0 range is then dropped as "unknown",
  `BodyRange.node.ts` L97, L110-111). Only an explicit `style = NONE` (0 on the wire) is
  falsy at L797, so it goes to the mention branch, where Desktop **asserts**
  `mentionAci != null` (L810-815) and fails the message. A mention's ACI is read from the
  binary or string field; one that is not a valid ACI is **dropped** (L80-84 of
  `BodyRange.node.ts`); a range that is neither mention nor style is dropped (L110-111).
  **Limit: 250 per type** (`MAX_PER_TYPE`, L26, applied at L86-89 for mentions and L97-101
  for each style; the 251st and later of a type are dropped, in list order). There is no
  total limit, no limit on `start`/`length` and no sorting on receive.
  **signal-web DIFFERS:** an explicit `NONE` range is dropped (no assertion, the message is
  kept), as is an unknown style; `MAX_RANGES` = 250 per kind (mention, and each of the five
  styles), counted **after** the ACI is validated, as Desktop does (`BodyRange.node.ts`
  L80-89: a malformed mention does not use up a slot).
- **Display validation, CONFIRMED** (`components/conversation/MessageTextRenderer.dom.tsx`
  L94-119 and `types/BodyRange.std.ts` `collapseRangesToDisplayNodes`, L209-335): ranges
  are not rejected, they are **clamped** to the text (L242-247; one that ends up empty is
  skipped, L244-246); a mention whose `start >= textLength` is skipped (L113); mentions are
  processed in start order and "can't have children" (L93-96, L284-286). Overlapping
  spoilers are not dropped: the later start replaces the current spoiler (L301-302).
  Formatting other than spoilers (bold, italic, strikethrough, monospace) only wraps the
  node (L274-282) and can never hide or break a mention or spoiler.
- **signal-web, view validation (fix round 1).**
  **Spoilers are clamped, as Desktop** (`BodyRange.std.ts` L242-247): a spoiler becomes
  `[min(start, len), min(start + length, len))` and is dropped only if that is empty, so a
  spoiler that runs past the text still hides all of its text (failing open would show it).
  **Mentions are strict** (DIFFERS from the clamp, same as Desktop's skip at
  `MessageTextRenderer.dom.tsx` L113): dropped when `length` is 0, when `start >= len`, or
  when `start + length > len`. A mention with a malformed ACI is dropped. A mention
  overlapping an earlier **kept** mention is dropped (sorted by start, ties by the longer
  first, then list order): a DIFFERS. **Overlapping spoilers merge into their union** (final
  fix wave ruling; core `valid_ranges` and the UI's `validRanges` alike; touching ones stay
  apart): Desktop leaves overlapping spoilers in the list and its "current spoiler"
  bookkeeping lets the later one replace the earlier (`BodyRange.std.ts` L301-302), which can
  leave text of the earlier one uncovered; signal-web never shows covered text uncovered
  (DIFFERS, stricter). Overlap between kinds is legal: a spoiler may cover a mention.
  **Every style reaches the view** (text styles plan, ruling R1; Desktop shows them): bold,
  italic, strikethrough and monospace are validated as spoilers are (clamped, dropped when
  empty, at most 250 per kind in list order, overlapping ranges of one style merged, touching
  ones apart) and shown as §9.1 says. A style covers a mention when it covers the mention's
  start. Notifications still replace only mentions and spoilers (the other styles leave the
  text alone).
- **Direct chats (DIFFERS, controller ruling).** Desktop drops mention ranges when the
  conversation is not a group (`state/selectors/message.preload.ts` L392-395 `processBodyRanges`,
  used at L869-871 for the body and L1027-1029 for the message), leaving the bare U+FFFC
  placeholder visible. signal-web keeps rendering `@Name` in direct chats: a visible
  placeholder is worse than a mention.
- **Renderer rule.** A renderer splits the original body at the view's offsets and inserts
  `@Name` per segment; it never edits the string before the ranges are applied (the
  offsets are UTF-16 offsets into the unmodified text).
- **Mention text, CONFIRMED:** the mention's replacement is `"@"` followed by the
  conversation title (`AtMention.dom.tsx` L25-30; `util/BodyRange.node.ts` `hydrateRanges`
  L116-136 uses the title of the mentioned conversation), shown in place of the covered
  characters (`MessageTextRenderer.dom.tsx` L344-371); inside a quote or where links are
  disabled it is a plain `<bdi>@name</bdi>` (L405-412). signal-web: the view's range
  carries the **name** only, `names::member_name` ("Unknown member" without a name, never
  an id); the UI renders `"@" + name` over the covered range.

### 4.8 Spoilers (`MessageTextRenderer.dom.tsx`)

- **CONFIRMED.** Each spoiler range gets an id by its order among the spoiler ranges
  (L98-111). A spoiler is hidden unless its id is in `isSpoilerExpanded` (L110, L183-184);
  contiguous nodes of one spoiler are grouped (L127; `types/BodyRange.std.ts`
  L337-374). A hidden spoiler is a
  `span[data-spoiler]` with `role=button`, `tabindex=0`, `aria-expanded=false` and
  **`aria-label` "Spoiler"** (L208-217), whose content is wrapped in an **`aria-hidden`**
  span (L258): the text is still in the DOM but out of the accessibility tree and hidden by
  the styling in "Look" below. Click, Enter or Space reveals **that spoiler only** (L228-256).
- **A mention inside a spoiler is hidden with it, CONFIRMED:** the spoiler's children are
  rendered with `isInvisible` (L185-198), which makes `AtMention` render a non-interactive
  invisible span (`AtMention.dom.tsx` L37-50) and the text invisible. Which node a
  mention belongs to is decided by its **start**: `collapseRangesToDisplayNodes` hands a
  mention to the node containing its `start` (`BodyRange.std.ts` L308-311), so the rule is
  **"a mention is hidden if its start lies inside a hidden spoiler"**.
- **Look, CONFIRMED** (`stylesheets/components/MessageTextRenderer.scss` L32-101): a hidden
  spoiler has `color: transparent`, `opacity: 50%`, `border-radius: 4px`, a pointer
  cursor and a **solid background colour per location** (gray-90/gray-05 in a quote and in
  an incoming bubble, translucent white in an outgoing one, other greys in the left pane).
  **There is no blur.** (Earlier text here said "blurred": wrong.) **Desktop draws no
  particles** either: no animation, keyframes or background image in that file, and no
  particle code in `MessageTextRenderer.dom.tsx` (checked 2026-12-28 on `main`).
- **Sparkle, DIFFERS from Desktop, follows Android** (Signal-Android
  `lib/ui-components/src/main/java/org/signal/uicomponents/spoiler/SpoilerPaint.kt`, drawn by
  `app/.../components/spoiler/SpoilerDrawable.kt` tinted with the text colour,
  `SpoilerRendererDelegate.kt` L49, L77-80; CONFIRMED there): a 100x40 dp tile repeated over
  the spoiler (L31-32), three layers of round 1.5 dp dots (L50-51, L62-67) at 90/70/50 % alpha,
  0.002 dots per physical pixel each (L33, so about 0.05 per square dp on a 3x screen), moving at
  16 dp/s times a per-axis direction of 0.1-1 (L59, L145-152) and each respawning at a random
  spot after 350-1100 ms (L128), redrawn at most every 48 ms (L87-91). One shared shader, so
  every spoiler on screen sparkles in step. iOS: not checked. signal-web (INFERRED as close as
  pure CSS allows, `renderer.css`): no fill; dots of 1.8 px (soft edge to 2.7 px): 128 always on
  per 128x32 px tile and 12 blinking per 56x20 px tile (about 0.031 + 0.011 dots per square
  px, so about 3/4 stay while the blinking layer is off), painted once on two
  pseudo-elements clipped by the spoiler; each layer drifts as a whole by `transform` (one
  tile per loop: 13.3 and 3.3 px/s, and 11.2 and 4 px/s, on the two axes) and the second
  blinks fully on/off by `opacity` (off for 0.33 s of every 1.1 s) instead of single dots
  respawning; compositor-only animations (no style recalc per frame). No alpha: bright dots
  in the bubble's text colour, dim ones in its muted colour (the tokens measured in
  `ui/test/contrast.test.mjs`); still dots under `prefers-reduced-motion: reduce`; a revealed
  spoiler has no dot layer. signal-web keeps the hidden text out of the accessible name as
  below.
- **Quotes, CONFIRMED:** spoilers in a quote are never revealable
  (`isSpoilerExpanded` always empty and `disableLinks`, `Quote.dom.tsx` L389-397, so the
  spoiler is non-interactive, `MessageTextRenderer.dom.tsx` L213, L224-226).
- **Persistence of a reveal, CONFIRMED:** Redux state only, never persisted
  (`state/ducks/conversations.preload.ts` L302 `isSpoilerExpanded` on the in-memory message,
  action `SHOW_SPOILER` L6364-6376, creator `showSpoiler` L3315-3325), and **reset when an
  edit arrives** (`isSpoilerExpanded: hasNewEdit ? undefined : ...`, L6316-6321). signal-web:
  view state only, lost on reload and cleared when the message is edited.
- **signal-web (document in the renderer task):** hidden spoiler text is kept out of the
  DOM's text until revealed (set on reveal only), or rendered with `aria-hidden` and no
  accessible name containing it, as Desktop does; the chosen one is documented there.
  **Chosen (Task 4): the text is set on reveal only.** A hidden spoiler is an empty span
  (role `button`, `aria-label` "Spoiler", `aria-expanded=false` in a body; role `img`,
  "Spoiler", never revealable, in a quote), sized by a few fixed width classes from its
  length. **Look, DIFFERS:** the cover is solid (no 50 % opacity): faded, it would miss 3:1
  against the outgoing bubble (measured in `ui/test/contrast.test.mjs`).

### 4.9 English strings (`_locales/en/messages.json`, Desktop 8.42.0-alpha.1)

Exactly these, for the owner's sign-off. "Used for" is signal-web's use.

| Key | Line | English | Used for |
|---|---|---|---|
| `icu:originalMessageNotFound` | 1345-1348 | `Original message not found` | the warning under a quote in state `not_found` or `deleted` |
| `icu:photo` | 1413-1416 | `Photo` | label of an image quote without text |
| `icu:video` | 1409-1412 | `Video` | label of a video quote without text |
| `icu:message--getDescription--gif` | 3717-3720 | `GIF` | label of an `image/gif` quote without text |
| `icu:audio` | 1405-1408 | `Audio` | label of an audio quote without text |
| `icu:quote--donation` | 3793-3796 | `Donation` | label of a gift-badge quote |
| `icu:MessageTextRenderer--spoiler--label` | 1609-1612 | `Spoiler` | accessible name of a hidden spoiler |
| `icu:you` | 1381-1384 | `You` | the author of a quote of our own message |
| `icu:voiceMessage` | 1019-1022 | `Voice Message` | label of an audio quote with no file name, no text |
| `icu:Quote__original-message-and-group-not-found` | 12214-12217 | `Original message and group not found` | warning when the private reply's group is missing (and, inferred, the jump toast) |
| `icu:Quote__unknown-group` | 12210-12213 | `Unknown group` | after the author when the private reply's group is missing |

The jump toasts of 4.5 use the same two "not found" strings (inferred). Not used by
signal-web: `icu:Quote__story` ("Story", L11546-11549) and the view-once labels
(L3705-3716): stories and view-once are not modelled. "Unknown member" is signal-web's existing `names::UNKNOWN_MEMBER`, not a Desktop
string.

### 4.10 signal-web limits (record and view)

| Constant | Value | Basis |
|---|---|---|
| `MAX_RANGES` | 250 per kind (mention, bold, italic, spoiler, strikethrough, monospace) | Desktop `MAX_PER_TYPE` (CONFIRMED); the record's list is therefore at most 1500 |
| `MAX_QUOTE_TEXT` | 2048 bytes (= `MAX_BODY_BYTES`) | **DIFFERS**: Desktop has no bound on a received quote's text; this is Desktop's body limit (`util/longAttachment.std.ts` L7 `MAX_MESSAGE_BODY_BYTE_LENGTH` = 2 KiB), a quote copies a body |
| `MAX_QUOTED_ATTACHMENTS` | 1 | Desktop keeps only the first (CONFIRMED, `processDataMessage.preload.ts` L245) |
| quoted attachment strings | 256 bytes each (content type, file name) | **DIFFERS**: Desktop has no bound |
| author / mention ACI string | 64 bytes (an ACI string is 36) | bound only; format is checked when the view is built |

A received quote text over the bound is **truncated** at a character boundary (Task 2);
the record refuses one over it. Range offsets are UTF-16 code units of the stored text,
validated when the view is built, not when stored.

### 4.11 Summary for the implementer

| Rule | Value | Status |
|---|---|---|
| Quote attachments kept | first only | CONFIRMED |
| Range limit | 250 per type, drop the rest in order | CONFIRMED (Desktop) |
| Range validation on receive | only ACI validity and type; no offset checks | CONFIRMED |
| Range validation in views | spoilers clamped to the text (dropped only if empty); mentions dropped when out of range or overlapping; overlapping spoilers merged into their union (never shown uncovered) | CONFIRMED (spoiler clamp) / DIFFERS (mentions, overlapping spoilers: stricter) |
| Mentions in direct chats | Desktop drops them (bare U+FFFC); signal-web shows `@Name` | DIFFERS |
| Mention hidden by a spoiler | when its start is inside a hidden spoiler | CONFIRMED |
| Spoiler look | Desktop: transparent text, 50 % opacity, solid background, no blur; signal-web: a solid cover without the 50 % opacity (contrast), no blur, the hidden text not in the DOM | CONFIRMED / DIFFERS (solid cover) |
| Spoiler reveal | Redux only, reset by an edit; signal-web: view state | CONFIRMED |
| Mention placeholder | U+FFFC covered by the range, replaced by `@name` | CONFIRMED |
| Spoiler | hidden until tapped, per spoiler; mention inside hides with it; never revealable in a quote | CONFIRMED |
| Original lookup | same conversation, author and (sent ts or any edit ts) | CONFIRMED |
| Original found | copy text (version named by the quote), attachment type and name | CONFIRMED; ranges only for the current body: DIFFERS |
| Original missing at receive | keep the sender's text, show "Original message not found" | CONFIRMED |
| Original deleted at receive | Desktop: keeps the sender's text, flagged; signal-web: quote content wiped (`Removed`), warning | DIFFERS (owner's rule) |
| Original deleted or expired later | Desktop: copied text unchanged; signal-web: copied text wiped in every indexed reply (`quotedby`, 32 per original, overflow scan of its conversation), view hides the content of any quote whose original is a tombstone | DIFFERS (owner's rule) |
| Late-arriving original | Desktop copies its text, ranges and attachment; signal-web does the same when the original is stored (bounded index, 32 replies per original; see 4.2) | CONFIRMED / bounded |
| Edit of the quoting message | ranges follow the edit; quote kept only if the edit has one, never replaced | CONFIRMED |
| Delete for everyone of the quoting message | quote and ranges wiped (record invariant) | signal-web rule |
| Quote with no text, no attachment, not gift badge | no box | CONFIRMED |
| Private reply (`groupId`) | kept with `group_id`; found if the original is in that group (no jump), group title suffix, "Unknown group" when missing | CONFIRMED (display) / DIFFERS (no jump) |
| Quote without a readable author | dropped | DIFFERS |
| Unknown style range | Desktop: no-op style 0, dropped by `filterAndClean`; signal-web: dropped | CONFIRMED |
| Explicit `NONE` style range | dropped (Desktop asserts and fails the message) | DIFFERS |
| Quote text bound | 2048 bytes | DIFFERS |
| "You" for own quotes | quote author == our ACI -> "You" | CONFIRMED |
| Mentions of us | our contact record's name; "You" without a named record of our own (Desktop: our profile title) | DIFFERS |
| Voice message label | audio with no file name | CONFIRMED |
| Jump to the original | Desktop: by sent ts or edit ts, author, conversation; toast if none; jumps to a tombstone too. signal-web: only with a `target_id` (not deleted), never switches chat | CONFIRMED / DIFFERS |
| Quote flagged not found | `referenced_not_found` in the record (Task 2 sets, re-copies later) | layout pinned |
| Archive quote without target | kept, flagged, target 0, never indexed | INFERRED (4.12) |
| Archive quote of an unknown author | quote dropped, body kept | DIFFERS |
| Archive version newer than the stored copy | ranges replaced; quote dropped if the version has none, else the stored one stays | CONFIRMED (edit rule) |

### 4.12 History import: quotes, mentions and spoilers (Task 3)

Desktop's backup import (`ts/services/backups/`) is **not in the checkout**, so what
Desktop does with an archive's quote is UNVERIFIED here; the archive's shape comes from
`core/proto/Backup.proto` (L880-910, libsignal v0.108.1) and the exporter from
Signal-Android's `ChatItemArchiveExporter.kt` (`main`, fetched 2026-12-21 for this
section: `toRemoteQuote` L1276-1337, `toRemoteBodyRanges` L1550-1600). Where the import
maps to the live receive, it uses the same helpers (`parse_ranges`, `bound_text`,
`copy_from`, the lookup of the original, the `quoteidx` index), never a copy of them.

- **CONFIRMED (Backup.proto, exporter).** `Quote { optional uint64 targetSentTimestamp = 1
  ("null if the target message could not be found at time of quote insert"); uint64
  authorId = 2 (a recipient id); optional Text text = 3; repeated QuotedAttachment
  attachments = 4; Type type = 5 (UNKNOWN, NORMAL, GIFT_BADGE, VIEW_ONCE, POLL) }`.
  Android exports `targetSentTimestamp` as null when the quote's original was missing
  (`quoteMissingState`, `QUOTE_TARGET_MISSING_ID`) and omits the whole quote for an
  empty one, a group author, or an author without ACI or e164 (L1277-1327, L1331).
  `Text { body; repeated BodyRange bodyRanges }`; `BodyRange { start; length;
  oneof { bytes mentionAci = 3; Style style = 4 } }`, `Style` = `NONE` 0 ("importers
  should ignore the body range without throwing an error"), `BOLD` 1, `ITALIC` 2,
  `SPOILER` 3, `STRIKETHROUGH` 4, `MONOSPACE` 5; `start` and `length` are UTF-16 code
  units and "may refer to offsets in a longText attachment". Android exports a mention
  as `mentionAci` (16 UUID bytes) and drops one whose recipient has no ACI (L1550-1558).
- **Body ranges.** The archive's list is mapped to the wire's shape (`mentionAci` bytes
  become `mentionAciBinary`; the five styles by name; `NONE`, an unknown style number or
  no value are dropped) and goes through `parse_ranges`: the same ACI validation (16
  bytes, else the range is dropped), the same 250-per-kind cap counted after that check,
  in list order, and no offset check (the views validate). A message without text keeps
  no ranges. Ranges stay as sent when the body is shortened (the live path does the
  same); the views drop what falls outside. A revision's own ranges are not kept (an
  older version has none, as `copy_from` does).
- **Quote.** The author is the recipient `authorId` resolves to: us (our ACI) or a
  contact with an ACI; any other (a group, a contact without ACI, an unknown id) **drops
  the quote and keeps the body** (the same reasoning as a live quote without a readable
  author, 4.2). `text` and its ranges pass `bound_text` (2048 bytes, spoilers clamped to
  the cut, mentions that do not fit dropped). Only the first attachment is kept (type
  through `getContentTypeOrOctetStream`, name cut at 256 bytes, no thumbnail). `type`
  `GIFT_BADGE` is `GiftBadge`; `NORMAL`, `UNKNOWN`, `VIEW_ONCE` and `POLL` are `Normal`
  (as live receive treats `POLL` and unknown types). The archive has no `groupId`, so
  there are no private replies: the newer exporter's private-reply fields
  (`privateReplyGroupRecipientId`, `unknownPrivateReply`, L1331-1337) are not in our
  `Backup.proto` and are ignored, so such a quote is an ordinary one, which will not match
  an original in the group (not found).
- **No target: DIFFERS in mechanism, same display.** A missing (or 0) `targetSentTimestamp`
  is Desktop's "not found at the time of the quote" (INFERRED: Desktop's
  `referencedMessageNotFound`): the quote is kept with `target_ts` 0, the sender's
  text, `referenced_not_found` set, and is **never indexed or looked up** (nothing can
  match 0). The view shows it as not found with the quote's own text.
- **Finding the original.** The same rules as live (4.3): the author's message with that
  sent or edit timestamp, in the **reply's conversation**, from the quoted author, not
  the reply itself, not deleted. Found: `copy_from`, and the reply is indexed under it in
  `quotedby` (4.5). Absent: the quote is flagged and indexed (`quoteidx`, at most 32 per
  original). Present but deleted (or wiped by the same batch's tombstone): the quote's
  content is wiped (`Removed`, 4.5), not indexed. Elsewhere or not a match: flagged, not
  indexed.
- **Deleted originals are never copied from, import tombstones included.** A stored
  message the same batch's tombstone is about to wipe (`Plan::Delete`) counts as deleted
  when the batch's quotes are settled, whatever the order of the items; a tombstone
  written into an empty slot is settled like any original (below), which finds it deleted,
  copies nothing, wipes the waiting replies' quote content (`Removed`, 4.5) and removes
  the index entry. An archive tombstone that wipes a stored original wipes its replies'
  copied quotes as a live delete does (4.5).
- **Late originals, both directions, one commit.** (1) A reply whose original is absent is
  flagged and indexed in the batch (the entries it changes are read before the first
  write and written after the messages). (2) After a batch's writes, `settle_stored`
  (`Receiver::settle_imported`, under the commit gate, then the persist lock, before the
  commit; after the tombstone wipes and the held deletes and edits) runs the live
  `settle_replies` step for every message the batch wrote or refreshed, by its timestamp
  and each of its edit timestamps (`StoredRef::stamps`): a reply stored earlier, or in the
  same archive, in an earlier or the same batch, is re-copied and unflagged (and indexed
  in `quotedby`), and reported as changed. Replies that a held early edit's timestamp
  settles there are reported as changed too (final wave). This is what makes a reply and
  its original in one archive come out copied whatever their order.
- **Cost, and what is read under the gate (final wave, stated exactly).** Before the gate
  (no lock held) the importer prefetches, per staged message, its `msgidx`, `msg` and
  `quoteidx` entries (3 keys per message in a large import of plain messages) and the
  `editidx` key of each edit; per staged quote, its `quoteidx` and `quotedby` entries and
  the chain to its original; for each key with replies waiting in `quoteidx`, the
  `quotedby` entry and the waiting replies' `msgidx` entries and records; for each archive
  tombstone, the target chain, its record, its kept-index, `editidx`, `quoteidx` and
  `quotedby` entries and the records of the replies those `quotedby` entries name. Under
  the gate every read of the batch's writes and of `settle_stored` is then answered from
  that cache, except: the reads of held early deletes and edits (rare; their targets'
  records are the batch's own buffered writes, other reads may ask the vault), the scan of
  an original's conversation when its `quotedby` entry overflowed (4.5), and any entry
  evicted between the prefetch and the locks after the last of `PREFETCH_TRIES` retries.
  Those reads are correct but go to the relay under the gate.
- **Stale stored copy (`refresh_of`).** An archive version newer than the stored copy
  replaces body, revisions and **ranges**. The quote follows Desktop's edit rule (4.2,
  `handleEditMessage` L194-208): a version without a quote drops the stored quote and its
  index entry; a version with one **keeps the stored quote as it is** (flag and index
  entry too: never replaced, never added). A tombstone that wipes a stored reply drops its
  `quoteidx` entry (`wipe_to_tombstone` calls `drop_quote_index`).

## 5. Reactions

Checked 2026-12-21 against the local Desktop checkout `/home/claude/ref/Signal-Desktop`
(`package.json` version `8.42.0-alpha.1`, commit `2ad75a9`). Paths are relative to `ts/`
unless they start with `_locales/`, `protos/` or `stylesheets/`. Line numbers are as in
these files. Status labels as at the top of this file.

**Not in the checkout, so UNVERIFIED here:** `models/` (`ConversationModel.hasMember`,
`isBlocked`, `MessageModel`), `services/notifications` (the notification service) and
`MessageCache`. `packages/emoji` (the emoji table behind `Emoji.isEmoji` and `Emoji.getParent`) **is**
in the checkout since the first pass of this section; 5.2 and 5.9 are CONFIRMED from it. Where a rule
below depends on a missing file it says so. Android (`/home/claude/ref/Signal-Android`) was not read
for this section.

### 5.1 Wire shape and where reactions are handled

- **CONFIRMED** (`protos/SignalService.proto` L351-358). `DataMessage.Reaction { emoji = 1
  (optional); remove = 2; targetAuthorAci = 4; targetSentTimestamp = 5; targetAuthorAciBinary
  = 6 (16 bytes) }`. `DataMessage.reaction` is field 16 (our `core/proto/SignalService.proto`
  L352 and L445). The reaction's own sent timestamp is the **`DataMessage.timestamp` of the
  reaction message** (`background.preload.ts` L2816 `const { reaction, timestamp } =
  data.message`, L3395 likewise); the target's is `targetSentTimestamp`.
- **CONFIRMED** (`textsecure/processDataMessage.preload.ts` L472-496). The author is
  `targetAuthorAciBinary`, else `targetAuthorAci` (`fromAciUuidBytesOrString`); `remove` is
  `Boolean(remove)`; a missing `targetSentTimestamp` becomes 0; a missing emoji stays unset.
- **CONFIRMED.** A data message that carries a reaction is **only** a reaction: the handler
  returns after queueing it and stores no message of its own (live: `background.preload.ts`
  L2806-2852; sync transcript: L3385-3428; both call `Reactions.onReaction` and return). signal-web:
  such a data message creates no message record, whatever else it carries.
- **CONFIRMED** (`background.preload.ts` L2807-2814, L2830-2833, L3386-3399). A reaction with
  no `targetAuthorAci` or a zero `targetSentTimestamp` fails a `strictAssert` (Desktop errors
  out of the handler). signal-web: ignored, nothing but the envelope dedupe entry.

### 5.2 Emoji validity and bound

`packages/emoji` is now in the checkout (`@signalapp/emoji`: `src/Emoji.std.ts`,
`src/_internal/emojiData.std.ts`, `scripts/generateEmojiData.mts`,
`data/emoji-datasource.json`). Paths in this subsection are relative to `packages/emoji/`.

- **CONFIRMED** (`background.preload.ts` L2818-2828 live, L3401-3411 sync). An unset emoji
  (`== null`) is dropped (`log.warn`, `confirm()`); a string for which `Emoji.isEmoji` is false is
  dropped. The check runs for **removals too** (the `remove` flag is read after it), so a removal
  with an invalid or missing emoji is dropped and removes nothing.
- **CONFIRMED** (`src/Emoji.std.ts` L80-90; `src/_internal/emojiData.std.ts` L29-31).
  `Emoji.isEmoji(s)` is `isParent(s) || isSkinToneVariant(s)`: an **exact** match of the whole
  string with a key of the `emojis` table (`Object.hasOwn(EMOJI_DATA.emojis, s)`) or of the `parents`
  table (`Object.hasOwn(EMOJI_DATA.parents, s)`). Nothing is normalised: `❤` (U+2764 alone) is not an
  emoji, `❤️` (U+2764 U+FE0F) is; text such as `lol`, a bidi control, a combining mark or a string with
  an emoji and something else is not.
- **CONFIRMED** (`src/Emoji.std.ts` L107-113). `Emoji.getParent(e)` is the table's `parents[e]` for a
  skin-tone variant, `e` itself for a parent, and an assertion failure for anything else.
- **CONFIRMED, how the table is made** (`scripts/generateEmojiData.mts`; the source
  `data/emoji-datasource.json` is the file the comment at L4-5 pins: greyson-signal/emoji-data commit
  `457ad4f7a09699ec940b149c8f4e76382bb0aadf`, `emoji.json`; SHA-256 of the file
  `0f4bf05a9ef24d24c5a9d1b67cc39993c20a024c2e20f20fb49463e465747be3`, asserted by `core/tools/gen_emoji.py`
  before it reads anything and recorded in the header of `core/src/emoji.rs`):
  every entry is read in `sort_order` (L142-144); `encodeUnified(unified)` is the entry's
  **fully qualified** code point sequence (L127-132, L178; `non_qualified` is never used); the
  category `Component` is dropped (L55, L165-168); an entry without `has_img_apple` is dropped
  (L170-176; the three known cases are FEMALE SIGN, MALE SIGN and MEDICAL SYMBOL, L73-77); the
  rest are **parents** (L240-243). Every `skin_variations[*].unified` (the five single tones and the
  combined two-person keys such as `1F3FB-1F3FC`) is a **variant** pointing to its entry
  (L207-237, `parents[variant] = emoji` at L236), each needing `has_img_apple`. The variants of a
  dropped entry are dropped with it.
- **CONFIRMED quirk, `isDeprecated`** (L79-110, L123-125, L181, L223, L235). `DEPRECATED_EMOJI`
  holds *names* (`FAMILY: MAN, BOY`, ...) but `isDeprecated` is called with the **encoded emoji**
  string, so it never matches and **nothing is dropped as deprecated**: the old family emoji stay in
  the table. signal-web's table follows the code, not the intent.
- **signal-web table.** The table is generated for signal-web from the same file with
  `core/tools/gen_emoji.py` (run by hand, never at build time; it applies the rules above) into
  `core/src/emoji.rs`, whose header pins the commit. The longest entry is within **64 bytes of UTF-8
  and 20 UTF-16 code units** (checked by a test), so `MAX_EMOJI_BYTES` = **64** is a record bound
  that no table entry reaches.
- **signal-web.** A received reaction's emoji is valid exactly when `emoji::is_emoji` (the table) says
  so: a 300-character string, a bidi control, `❤` alone are all rejected as Desktop does. The
  **record** invariant stays a bound only (1..=64 bytes, 5.8): table membership is not part of it, so a
  record never becomes unreadable when the table changes. When a view is built, a reaction whose emoji
  is not in the table is **skipped** (5.9).
- Desktop's only other length bound on an emoji string is `MAX_ITEM_LENGTH = 20` for stored preferred
  reaction emoji (`ts/reactions/preferredReactionEmoji.std.ts` L5-6, L50-55); it is not applied to a
  received reaction.

### 5.3 Target lookup

- **CONFIRMED** (`messageModifiers/Reactions.preload.ts` L103-140, L142-240;
  `util/getMessageSentTimestampSet.std.ts` L6-17). The target is a message whose `sent_at` **or
  any `editHistory` timestamp** equals `targetSentTimestamp`, and whose **author** is the reaction's
  `targetAuthorAci` (`getAuthor(message)`, L169-176). So a reaction may name the original's
  timestamp or any edit's, as edits and deletes do (3.4). signal-web: `msgidx` by
  `"{author}.{ts}"`, else `editidx` (`receive/edit.rs`).
- **CONFIRMED** (L131-137). More than one match only logs a warning and takes the first.
  signal-web: ids are unique per author and timestamp, so there is one.
- **CONFIRMED.** Desktop looks the target up by sent timestamp across **all** conversations and
  **does not use the conversation the reaction arrived in** (`getMessagesBySentAt`, L114;
  `fromId` is the sender's own conversation, `background.preload.ts` L2836-2838 for a live
  reaction, L3414-3416 for our own sync). The only conversation check is membership (5.4).
  **signal-web DIFFERS (deliberate, stricter: as for deletes, 3.4):** the reaction must arrive in the
  target's own conversation: a live reaction in the group named by its `groupV2`, or, with none, in the
  sender's direct conversation; a sent transcript in its destination conversation. A reaction that names
  a message of another conversation is ignored, nothing but the envelope dedupe entry written. (Desktop's group reactions carry
  `groupV2`: INFERRED, the same builder serves every data message, `textsecure/SendMessage.preload.ts`
  L664-681.)
- **CONFIRMED** (L209-213, `messageModifiers/helpers/isValidSenderAciForConversation.dom.ts`
  L8-19). **Who may react in a group:** the reactor's ACI is ours, or the conversation `hasMember`
  it. `hasMember` is not in the checkout: UNVERIFIED whether a pending (invited) member counts; **INFERRED
  and adopted by signal-web: full members only** (our stored group state's members; not pending, not
  banned). A reaction from a non-member is ignored, nothing but the envelope dedupe entry written (and, DIFFERS from Desktop which
  leaves it in its cache, 5.7, not held either), **except** when our stored group state cannot settle it
  (signal-web, controller ruling): the group has **no stored state**, or the reaction's `groupV2.revision` is
  **above the stored state's revision**, and the reactor is not a member. The reaction is then **held**
  (memory only, same bound as 5.7) and the group is noted for a refresh (`note_group`, as for messages);
  once the refresh has stored the state, the held reactions of that group are replayed under the normal
  locks, and a reactor who is **still not a member is dropped**.
- **CONFIRMED** (L178-181). When the reactor is **us** (a sync transcript), the lookup
  returns the message right after the author check: no membership check, no block check and no
  send-state check. signal-web keeps that (our own reaction needs no membership), within the conversation
  rule above.
- **UNVERIFIED for direct chats.** `hasMember` on a direct conversation is not readable here
  (`models/` is missing). The group guard of `handleDataMessage.preload.ts` L338-345 is explicitly
  `!isDirectConversation(...)`, so direct chats have no member rule there. **INFERRED and adopted:** in a
  direct conversation the reactor is the peer (the conversation's id) or us; anyone else is ignored.
- **CONFIRMED** (L191-196). Desktop ignores a reaction when the target's conversation or the
  reactor's conversation is **blocked**. signal-web drops a blocked sender's or group's
  messages, reactions with them, before this (7.2).
- **CONFIRMED** (L215-236). **A reaction to an outgoing message** needs the reactor to be in the
  message's `sendStateByConversationId` (for the timestamp named) with a status at least `Sent`
  (`messages/MessageSendState.std.ts` L83-84: `Sent`, `Delivered`, `Read`, `Viewed`; not `Pending`,
  `Failed`). **A reaction to an incoming message** needs nothing more (L238-239: incoming, or an incoming
  story). Only incoming and outgoing messages (and stories) can be reacted to. **signal-web
  (INFERRED mapping of the send state):** a reactor to our outgoing group message must be a member and
  not in `not_delivered`; a reactor to our outgoing direct message is the peer and the status is not
  `Failed`. **DIFFERS (known gap):** Desktop needs a `sendStateByConversationId` entry, i.e. the reactor was a
  recipient at send time; signal-web stores only `not_delivered`, not the recipients, so a member who joined
  after the send (and so is not in `not_delivered`) may react. Mirroring Desktop would need the recipient list
  in the record. The reactor to a message they themselves wrote (an incoming message of theirs): allowed,
  Desktop has no rule against it.
- **CONFIRMED** (L345-356). A message with errors is ignored when it is incoming, or when it is outgoing
  and its status is not `partial-sent`. signal-web (INFERRED mapping): an outgoing message with status
  `Failed` ignores reactions.
- Stories, polls and the generated story-reply messages (L306-317, L383-463): signal-web has none.

### 5.4 One reaction per reactor, and which one wins

All of this is CONFIRMED in `messageModifiers/Reactions.preload.ts` (`handleReaction`), and
signal-web follows it (controller ruling: mirror Desktop's precedence rules).

- **One per reactor** (`reactions/util.std.ts` L106-114). `isNewReactionReplacingPrevious` is
  `reaction.fromId === newReaction.fromId`: a reactor has at most one reaction per normal message,
  whatever the emoji (only stories allow more).
- **The new reaction is the one written** (L365-367, L373-381): its `timestamp` is the reaction
  message's `DataMessage.timestamp` (5.1) and is stored with it.
- **Someone else's reaction** (`FromSomeoneElse`, L479-545):
  - **Add** (L510-531): every earlier reaction of that reactor is removed and the new one is
    pushed at the **end** of the list (L530), **whatever its timestamp**: the **last arrival
    wins**, and an older timestamp arriving later replaces a newer one.
  - **Removal** (L492-509): every reaction of that reactor is removed (L505-508), **unconditionally**,
    **whatever its emoji** and timestamp. A removal when nothing is stored is a no-op (the filter
    removes nothing).
- **Our own reaction from a sync transcript** (`FromSync`, L498-503, L517-522):
  - **Add:** the new reaction and our stored ones are compared by `timestamp` (`maxBy` over
    `[new, ...stored]`, L518-522): the one with the **greater** `sent_ts` is kept, and on a **tie the
    new one** (it is first in the list). **The winner moves to the end even when it is the stored
    one:** every earlier reaction of the reactor is filtered out and the `maxBy` result is pushed
    (L527-530), so a sync add whose older timestamp loses leaves the stored reaction, re-pushed at the
    end of the list. Task 2 follows this.
  - **Removal:** our stored reaction is removed only when its `timestamp <= removal.timestamp`
    (L499-503: the filter keeps `re.timestamp > reaction.timestamp`); a newer stored one survives.
- The same message from this device (`FromThisDevice`, L468-478; `reactions/util.std.ts` L34-45)
  appends and replaces pending unsent reactions; signal-web does not send reactions in this PR.
- **CONFIRMED, defensive selector** (`state/selectors/message.preload.ts` L461-473): the view keeps,
  per reactor, the reaction with the highest `timestamp` (the first on a tie) and drops reactions
  without an emoji (L474-477). With the rules above the stored list never holds two of one reactor.
- **Record (signal-web):** `Reaction { reactor, emoji, sent_ts }`; at most one per reactor ACI
  (`v7_invariants_hold`); **list position is the arrival order**, as in Desktop (a written reaction goes
  to the end; a replaced one is removed from its place first). There is no separate arrival counter
  (controller ruling: V7 is unreleased). `sent_ts` is kept because chip ordering (5.9) and the sync
  rule above need it.

### 5.5 Reactions on edited, deleted, expired, view-once messages

- **Edited, CONFIRMED / INFERRED.** The target set includes every edit's timestamp (5.3), and a reaction
  is stored on the message, not on a version. `util/handleEditMessage.preload.ts` does not mention
  reactions (searched), so an edit leaves them in place: **INFERRED**. signal-web: an edit keeps the
  message's reactions.
- **Deleted for everyone, CONFIRMED.** A reaction to a message already `deletedForEveryone` is ignored
  (`Reactions.preload.ts` L341-343). Deleting wipes them: `reactions: []` is part of the erase
  (`util/deleteForEveryone.preload.ts` L118-121, L125). signal-web: a tombstone has **no reactions**
  (record invariant, V7); a reaction to a tombstone is ignored and not held (the target exists).
- **Removed or expired, signal-web (Global Constraints).** The reactions are fields of the message
  record: removing the record (expiry, delete for everyone, import tombstone) removes them in the
  same write. There is no reaction index. (Desktop keeps a `reactions` table, `sql/`: not in
  the checkout, UNVERIFIED; a foreign-key cascade is the likely mechanism, `util/deleteForEveryone.preload.ts`
  L127-131 comments on cascades.)
- **View-once, CONFIRMED absent.** `Reactions.preload.ts` has no view-once rule; signal-web has no
  view-once messages.
- **Unknown or reaction-only:** a reaction to a message that is not stored: held (5.7).

### 5.6 Sync transcripts and the history import

- **CONFIRMED** (`background.preload.ts` L3385-3428). A sent-sync transcript carrying a reaction is
  our **own reaction on another device**: `fromId` is our conversation, `source` is `FromSync`, the
  timestamp the transcript's `DataMessage.timestamp`. It follows 5.3 (no membership check for us) and the
  sync rules of 5.4. The transcript's destination is not used by Desktop; signal-web requires it to be
  the target's conversation (5.3).
- **UNVERIFIED.** What Desktop's backup import (`services/backups/`, not in the checkout) does with an
  archive's reactions. The rules below are signal-web's and **INFERRED** (from `Backup.proto`
  L924-931 and live receive's rules, 5.2-5.5), as is everything marked so.
- **History import (Backup.proto `StandardMessage.reactions`; `Reaction { emoji, authorId, sentTimestamp,
  sortOrder }`, "a higher sort order means that a reaction is more recent; some clients export 1, 2, 3,
  others timestamps").**
  - **Author, INFERRED.** `authorId` is a recipient id resolved as a quote's author is (4.12): us, or a
    contact with an ACI. Any other (a group, a contact without ACI, release notes, an unknown id)
    **drops that reaction**; the message and its other reactions stay.
  - **Reactor membership, INFERRED (the import applies the live rules, 5.3).** In a **direct** chat only
    us or the chat's peer may have reacted (live refuses any other reactor there): a third contact's
    reaction is dropped. In a **group** the import keeps every resolved reactor: live checks the stored
    group state, which the import does not read (the state is usually not fetched yet, and the importer
    reads before it writes), so a group's membership is not applied (not feasible; a former member's
    archive reaction may stay).
    The import also does not apply live's refusal on our outgoing messages (5.3): a non-sync reactor on a
    `Failed` message and, in groups, a reactor listed in `not_delivered` are kept.
  - **Emoji, INFERRED.** Exactly Desktop's table (`emoji::is_emoji`, 5.2), as live. An invalid or empty
    emoji **drops that reaction** (before the next rule: an invalid later reaction of a reactor does not
    displace an earlier valid one, as an ignored live reaction leaves the stored one). The record bound
    (1..=64 bytes) follows.
  - **Order, INFERRED.** Ascending by `sortOrder`, so the last is the most recent (list position is the
    arrival order, 5.4); a tie keeps the archive's order. Clients export `sortOrder` as 1, 2, 3 or as
    timestamps; only the order within one message's list is used, so either style sorts the same.
  - **Timestamp, INFERRED.** `sentTimestamp` is kept, **clamped to the import's time** (Signal server
    time), so a far-future value cannot make the sync rule of 5.4 refuse later changes of our own
    reactions; 0 is kept.
  - **Duplicate reactors, INFERRED.** One per reactor (the record invariant): the valid reaction with
    the highest `sortOrder` stays, at its place; the earlier ones are dropped and wiped.
  - **Bound, DIFFERS (5.8).** At most `MAX_REACTIONS`. Live refuses a new reactor when the list is full
    (5.3), so the import keeps the **first** `MAX_REACTIONS` by ascending `sortOrder` and drops the
    newest.
  - **Where, INFERRED.** Only the standard message's own (top-level) reactions; a revision's are
    dropped. A tombstone has none (the archive's remote-deleted item carries none, and the record
    refuses them). An imported **tombstone over a stored live copy** wipes the copy's reactions with the
    record (`wipe_to_tombstone`, 5.5).
  - **A stored copy's reactions always win, INFERRED (controller ruling).** Archive reactions apply only
    to messages the import **newly writes**. When a copy is already stored, the stored reactions stay
    whether the archive copy is newer (a refresh replaces body and revisions, 4.12, not reactions) or
    not (nothing is written). Reason: the archive is a snapshot taken at link time and every later
    change, removals included, arrives live, so the stored list is the fresher state; merging would
    bring removed reactions back. Residual case: a message imported earlier and then re-imported from a
    later archive keeps its earlier reactions (changes in between arrive live on a linked device).
  - **Held live reactions, signal-web.** A reaction held in memory for a message the import then stores
    or refreshes (5.7) is applied after the held deletes and edits, in arrival order, with the live rules
    (membership, tombstone, timestamps), so it follows the archive's reactions (the last arrival wins).
    The messages it changed are reported like those a held edit changed. A held reaction for a message
    the archive has as a tombstone is dropped (wiped), not kept.
- Unread-reaction bookkeeping (`ReactionReadStatus`, `types/Reactions.std.ts`; L554-570, L636) belongs
  to Desktop's badge and is not modelled.

### 5.7 Early-arriving reactions

- **CONFIRMED.** Held in a module-level `Map` keyed by `envelopeId` (`Reactions.preload.ts` L76,
  L245): set when the reaction arrives, removed when applied, dropped on error or when "no longer a
  match" (L292-298, L319-323). **No count limit, no age limit.** A reaction whose message never
  arrives stays until restart. The envelope stays in Desktop's persisted receiver cache until then
  (`removeFromMessageReceiverCache`, L64, L78-81), as for edits and deletes (3.5).
- **CONFIRMED.** On the target's arrival `findReactionsForMessage` (L83-101: same match rules, 5.3,
  removed from the map) feeds them to `handleReaction` (`util/modifyTargetMessage.preload.ts` L305-327),
  in map (arrival) order, with `shouldPersist: false` (saved with the message).
- **CONFIRMED.** A reaction that matches no stored message (a non-member sender, the wrong author, a
  message not yet there) is handled the same: it stays in the map (L256-263).
- **signal-web DIFFERS (deliberate, all-bounded rule; same pattern as held edits and deletes, 3.5):**
  held **in memory only**, never persisted, cleared on lock; at most **`MAX_HELD_REACTIONS` = 128**,
  oldest dropped first; no age bound (Desktop's reaction has no time window to expire it by).
  Only a reaction whose **target is absent** is held; one whose target exists but is refused (a
  non-member, a tombstone, another conversation) is ignored. Replayed in arrival order when the
  target is stored, with the rules of 5.4 (so the last arrival wins, as it would have live). Lost on lock
  or reload (documented).
  A held reaction is not duplicated (the same reactor, author, conversation, target, emoji, removal flag,
  timestamp and source are held once). A reaction naming an **edit timestamp that never arrives** (for
  instance an edit of a message that is deleted meanwhile) stays held until lock, the 128 bound or a wipe;
  it is never persisted. A reaction held for a group's state (5.3) is replayed after the group's refresh. A store error during a replay fails
  that refresh (nothing is stored, the held list is not restored); nothing is held for a wiped receiver. A
  reaction's envelope is deduplicated like a data message (`sender.device.timestamp`), so a replayed older
  reaction cannot replace a newer one; the group is noted for a refresh only when the reaction is held for
  its state, never for a dropped one (which leaves nothing but the envelope dedupe entry). A reaction held
  for its target that finds the target stored while the group's state is missing or older than its revision
  is noted for a refresh then (the group's record exists, as the target is stored; no key material is
  needed). A delete for everyone of the target (live, or the import's tombstone over a stored copy) drops
  the held reactions that name it (wiped), as it drops the held edits.
  The source is explicit: a sent transcript is our own reaction (sync rules, 5.4); a live reaction, even one
  whose sender is our own ACI, follows the rules for others. The reaction message's timestamp must equal the
  envelope's (live) or the transcript's `Sent.timestamp` (sync), as `processDataMessage` L671-682 requires.

### 5.8 What the record and the view keep

| Constant | Value | Basis |
|---|---|---|
| `MAX_REACTIONS` | 1001 per message (= `MAX_LIST_ENTRIES`, the group member bound) | one per reactor (5.4) and a reactor is a member of the conversation (5.3), so a group cannot exceed its member bound. **DIFFERS**: Desktop has no bound. |
| `MAX_EMOJI_BYTES` | 64 | record bound only; no table entry reaches it (5.2). **DIFFERS**: Desktop has no bound besides the table |
| reactor | a **canonical** ACI service id string (lowercase, hyphenated, 36 bytes): the record parses it and compares it with its canonical form, so one reactor has one spelling | signal-web rule; the receive path writes canonical ids |
| `MAX_HELD_REACTIONS` | 128, in memory | 5.7, **DIFFERS** |
| emoji in the record | 1..=64 bytes; **not** checked against the table | the table can change; the receive path validates (5.2) |
| arrival order | list position (no counter) | Desktop's list order (5.4) |

### 5.9 The chips under the bubble (`components/conversation/Message.dom.tsx`, `util/groupAndOrderReactions.std.ts`)

- **Grouping, CONFIRMED** (`util/groupAndOrderReactions.std.ts` L44-52; call at `Message.dom.tsx`
  L458 with `'parent'`). Reactions are grouped by the emoji's **parent** (`Emoji.getParent`, 5.2): one chip
  for every skin-tone variant of an emoji, including the two-person variants (`🫱🏻‍🫲🏼` -> `🤝`,
  `✌🏻` -> `✌️`). signal-web: `emoji::parent`.
- **Unknown emoji, CONFIRMED** (L27-42): a reaction whose emoji `getParent` cannot resolve (it throws) is
  **skipped** when the groups are built. signal-web: when a view is built a reaction whose emoji is not
  in the table is skipped (it is stored, not shown, and not counted).
- **Order within a group, CONFIRMED** (L47-51): the viewer's own reaction first, then newest `timestamp`
  first. Ties keep the input order, which is the list (arrival) order (`orderBy` is stable;
  `handleReaction` pushes new reactions last, 5.4). signal-web: list order.
- **Order of the groups, CONFIRMED** (L54-59): by **count** descending, then by the **first
  reaction's timestamp** descending (the first being "mine, else newest"). Ties: stable, input order
  (groups in order of first appearance, `Object.values(groupBy)`).
- **Chip content, CONFIRMED** (`Message.dom.tsx` L487-515, L594-606): the emoji of the **first**
  reaction of the group (so our own variant if we reacted, else the newest's), the **count**, shown only
  when it is above 1 (L560-562, L594); **mine** = any reactor in the group is us (L488).
- **Accessible name, CONFIRMED** (L494-513): "mine": `icu:Message__reaction-emoji-label--you`; else a
  count of 1: `icu:Message__reaction-emoji-label--single` with the **first reactor's title**
  (L497-501); else `--many` with the count. signal-web: the chip carries `name` (the first reactor's
  display name) **only when `count == 1` and not mine**.
- **At most three chips, CONFIRMED** (L487 `take(ordered, 3)`, L516-526): with more than three groups the
  **third chip is replaced by "+N"**, N = the number of reactors in the groups from the third on
  (`drop(ordered, 2)`, L519-523, rendered `+{maybeNotRenderedTotal}` L589: no string, a literal `+`).
  The "+N" chip is highlighted when any of those groups holds us (L524-526, L563). signal-web: the view
  keeps **every** chip and carries `more { count, mine }` when there are more than three groups:
  `count` = the sum of `chips[2..].count`, `mine` = any of `chips[2..].mine`; the shell shows
  `chips[0..2]` and the "+N" chip in place of the third.
- **"Mine" highlight, CONFIRMED** (L563-566; `stylesheets/_modules.scss` L1559-1630): the chip gets
  `module-message__reactions__reaction--is-me` (a different fill: light theme gray-25, dark theme gray-60,
  against gray-05 / gray-90; the count turns gray-15 in the dark theme, L1597-1601; the chip fill L1621-1630).
  Chip: 22 px high, min width 28 px (40 px with a count), border radius 33 px, 1 px border.
- **"+N" accessible name, DIFFERS** (owner's sign-off). Desktop gives the "+N" button the third
  group's own label (`aria-label={re.label}` of `toRender[2]`, L487-526, L548-549), which reads as one
  reactor. signal-web names it `+N` (the literal, as shown) followed by the Desktop labels above of the
  first three groups it stands for (`chips[2..5]`), joined with `", "`: e.g. `+2, Max reacted with 😂,
  Kai reacted with 🤝`. No new string beyond the separator.
- **Chip size, DIFFERS.** Each chip is a 44 px button (signal-web's touch-target rule) around a 28 px
  pill (Desktop's chip is 22 px); fill and border as signal-web's measured palette pairs.
- **signal-web view:** `MessageView.reactions: Option<ReactionsView>`, absent when none (or none
  with a known emoji): `chips` (every group, this order; `{emoji, count, mine, name?}`), `by`, `tabs` and
  `more` (5.10). No ids, no timestamps.

### 5.10 The reactor list (`components/conversation/ReactionViewer.dom.tsx`)

- **Opening, CONFIRMED** (`Message.dom.tsx` L528-533, L566-570, L611-624): clicking a chip toggles a popover
  anchored under the chips; Escape or an outside click closes it (`useEscapeHandling`, L168);
  `aria-label` `icu:ReactionViewer__Label` ("Reactions").
- **Tabs, CONFIRMED** (L135-161): "All · N" first (N = all reactors), then one tab per group (by parent)
  with its emoji (our variant if we reacted, else the newest) and count, ordered by the **position of the
  parent in a fixed list** `❤️ 👍 👎 😂 😮 😢 😡` (`DEFAULT_EMOJI_ORDER`, L57-65, `Infinity` when absent), and
  among the rest (and among equal positions) in the order the groups first appear in the reactions
  (`Object.entries` of the `groupBy`, a stable sort, L143-159). Different from the chip order. The
  selected tab falls back to "All" when its group disappears (L173-192). The tab text is `All` + thin
  space + middle dot + thin space + count (L229): `All · 3`.
- **Rows, CONFIRMED** (L121-133, L245-278): within **every** tab, newest `timestamp` first (no "mine
  first" in the viewer, unlike the chips; ties keep the list order); each row an avatar, the name and
  the emoji. The name is `icu:you` ("You") for us, else the contact's title (L264-270). signal-web has no
  avatars in this list.
- **signal-web view:** `by` is the "All" tab: `{name, emoji, group}`, `sent_ts` descending, ties in list
  order; `group` is the index into `chips` of the row's group (the shell filters a tab by it). `tabs` is
  the chip indices in the viewer's tab order (position in the fixed list, then first appearance, stable).
  The name is `"You"` for our own ACI, else `names::member_name` through `MemberNames` ("Unknown member"
  without a name; never an id). The shell builds "All · N" itself from `by.length`.
- **Modal dialog, DIFFERS.** signal-web shows the list in a centred modal dialog (`role="dialog"`,
  `aria-modal`, the rest inert, Tab trapped; Escape, a backdrop click or a Close button `icu:close`
  closes it, focus back to the chip), not a popover anchored under the chips: the message list is
  rebuilt on every update, and the renderer's other dialogs work the same way. Desktop has no Close
  button. The tabs follow WAI-ARIA tabs (roving tabindex, arrows, Home, End).
- **Selected tab after an update, DIFFERS.** Desktop keys the selected tab by the parent emoji; the view
  carries no parent, so signal-web keys it by the chip's shown emoji: when the group's shown variant
  changes (for example our skin-tone variant replaces the newest), it falls back to "All".

### 5.11 Notifications for reactions to our messages

- **CONFIRMED** (`Reactions.preload.ts` L533-542; `messages/maybeNotify.preload.ts` L112-116 dispatch, L243-255 the rule).
  Desktop notifies **only** for an **added** reaction (not a removal, not our own, not a sync's) **from
  someone else** to **our outgoing** message, when the setting `reaction-notification` is on (default
  **true**, `types/StorageKeys.std.ts` L675; settings text 5.12), and the usual conversation, mute and
  notification-profile rules allow it (L144-164), and the notification service is enabled
  (`notificationService.isEnabled`, the early return at L103-105). Replacing or removing a reaction first removes that
  reactor's earlier notification (`Reactions.preload.ts` L482-490, `notificationService.removeBy`);
  deleting for everyone removes the message's notifications (`util/deleteForEveryone.preload.ts` L114-115).
- **CONFIRMED.** The text (`util/getNotificationTextForMessage.preload.ts` is for the target; the
  notification itself is `type: Reaction` with the reactor as sender, `maybeNotify.preload.ts` L175-177,
  L208-240 `notificationService.add`): the title is the reactor's name, or `icu:unknownContact`
  ("Unknown contact", `_locales/en/messages.json` L214-217) without one (L199), and in a group
  `{sender} in {group}` (`icu:notificationSenderInGroup`, L202-205); body `icu:notificationReactionMessage`, "{sender} reacted {emoji} to:
  {message}" (applied in `services/notifications.dom.ts` L681-686, CONFIRMED: `{message}` is not
  truncated, 6.13).
- **CONFIRMED** (held reactions). Desktop keeps an early reaction (`reactionCache`, its envelope
  stays in the receiver cache, `Reactions.preload.ts` L76-80, L242-262) and replays it when the
  target is stored through the same `handleReaction` (`util/modifyTargetMessage.preload.ts`
  L305-327, `shouldPersist: false`), whose rule at L533-542 notifies: a replayed early reaction
  notifies like a live one. Desktop has no hold for a group's state; such a reaction would have
  been applied, and notified, on arrival. Desktop's backup import is not in the checkout:
  **UNVERIFIED** whether it notifies (signal-web never does, below).
- **signal-web: as Desktop, content-free by default** (the owner's "Anonymous only"; with
  the notification content setting, 6.13, its title and body follow Desktop's rules). The core emits
  `{"type":"reactionNotify","convId"}` (`receive/reaction.rs`) only for an **added** reaction from
  **someone else** (a live envelope, not a sync transcript, and not our own ACI) to **our outgoing**,
  non-deleted message, after its `messageUpdated`, and every caller emits it only after the commit
  that stored the reaction (the receive batch, the group refresh). Held reactions (memory only, this
  session, 5.13) notify when replayed: at the target's arrival (also an edit's), and after the
  group refresh for one held for the state; one replay gives at most one event, and a removal by
  the same reactor later in the same replay takes it back (Desktop's `removeBy` within the replay).
  Never: a removal, our own (sync or live), someone else's message, a deleted or failed target (the
  reaction is not applied, 5.3, 5.5), the history import (archive reactions, and held reactions the
  import applies: `settle_imported` keeps only the updates). The worker posts the existing
  `incoming` for it, so the shell shows its one fixed notification ("Signal" / "New Message", one
  tag) under the same switch (`settings/notify`), the same tab-hidden or other-chat rule, the same
  5 s window and the same "importing" pause as for messages. None of the 5.12 notification strings
  are used; nothing of the reaction (emoji, name, text, id) reaches the OS.
- **signal-web: DIFFERS.**
  - No `reaction-notification` setting: the one switch covers messages and reactions (the owner
    approved no new setting).
  - No mute and no notification profiles: signal-web stores neither, for messages either, so
    Desktop's `isAllowedByConversation` and profile checks (`maybeNotify.preload.ts` L144-164,
    L339-363) have nothing to apply to.
  - Blocked: Desktop drops a reaction from a blocked sender, or in a blocked conversation,
    before it is applied (`isMessageAMatchForReaction`, `Reactions.preload.ts` L191-196), so it never
    notifies; signal-web drops it on arrival (7.2).
  - A shown notification is never taken back: the shell has one fixed notification, not one per
    reactor or message. Within one receive batch (the envelopes committed together) the core does
    take it back before anything is emitted: a `reactionNotify` is dropped when a later envelope of
    the batch removes that reactor's reaction (Desktop `removeBy`, L482-490) or deletes the message
    for everyone (`deleteForEveryone.preload.ts` L114-115); a replacing add keeps it. Once emitted, a
    removal or delete in a later batch leaves it shown, as a message's notification stays after its
    delete.
  - Expiry (the same effect as Desktop, whose timer deletes the message on time): a target whose disappearing timer ran out by Signal server time (the expiry sweep's
    clock) is gone even before the sweep removes it, as for replies and send actions
    (`send::compose::expired`): the reaction is dropped, stored nowhere and never notifies, live,
    replayed, after a group refresh and in the import (each with its own server time).

### 5.12 English strings (`_locales/en/messages.json`, Desktop 8.42.0-alpha.1)

Exactly these, for the owner's sign-off. "Used for" is signal-web's use.

| Key | Line | English | Used for |
|---|---|---|---|
| `icu:ReactionsViewer--all` | 4757-4760 | `All` | first tab of the reactor list (`All · N`, thin space, middle dot, thin space, count) |
| `icu:ReactionViewer__Label` | 4761-4764 | `Reactions` | accessible name of the reactor list |
| `icu:Message__reaction-emoji-label--you` | 4345-4348 | `You reacted with {emoji}` | accessible name of a chip we are in |
| `icu:Message__reaction-emoji-label--single` | 4349-4352 | `{title} reacted with {emoji}` | accessible name of a chip of one other person (`{title}`: their name) |
| `icu:Message__reaction-emoji-label--many` | 4353-4356 | `{count, plural, one {# person} other {# people}} reacted with {emoji}` | accessible name of a chip of several (count is always above 1, so "N people reacted with {emoji}") |
| `icu:you` | 1381-1384 | `You` | our row in the reactor list |
| `icu:close` | 6409-6411 | `Close` | the reactor list's close button (signal-web only: Desktop's list has none; the image viewer already uses it) |
| `icu:Reactions--remove` | 4745-4748 | `Remove reaction` | the picker's title on our current emoji (only if a picker is built) |
| `icu:Reactions--more` | 4753-4756 | `More` | the picker's "more" button (only if a picker is built) |
| `icu:Reactions--error` | 4749-4752 | `Failed to send reaction. Please try again.` | a failed reaction send (only if sending is built) |
| `icu:notificationReactionMessage` | 3104-3106 | `{sender} reacted {emoji} to: {message}` | notification body under "Name, content, and actions" (6.13; content-free by default) |
| `icu:notificationSenderInGroup` | 3100-3103 | `{sender} in {group}` | notification title in a group, under "Name only" and above (6.13) |
| `icu:unknownContact` | 214-217 | `Unknown contact` | notification title without a sender name (6.13) |
| `icu:Preferences__reaction-notifications-title` | 8447-8450 | `Reaction notifications` | settings (not used: one switch, 5.11) |
| `icu:Preferences__reaction-notifications-description` | 8451-8454 | `Notify when someone reacts to your message` | settings (not used: one switch, 5.11) |

Not strings: the "+N" chip (a literal `+` and a number, `Message.dom.tsx` L589) and a chip's count.
"Unknown member" is signal-web's existing `names::UNKNOWN_MEMBER`, not a Desktop string; "You" is
`names::YOU` (= `icu:you`).

### 5.13 Summary for the implementer

| Rule | Value | Status |
|---|---|---|
| Reaction-only data message | stores no message | CONFIRMED |
| Emoji missing or invalid | dropped (removals too) | CONFIRMED |
| Emoji validity test | exact match with Desktop's table (`emoji::is_emoji`, generated from the pinned datasource); record bound only 1..=64 bytes | CONFIRMED (`Emoji.std.ts` L80-90, `emojiData.std.ts` L29-31, generator) |
| Missing target author or ts 0 | ignored | CONFIRMED (Desktop asserts) / DIFFERS |
| Target lookup | author + sent ts or any edit ts | CONFIRMED |
| Conversation of the reaction | must be the target's | DIFFERS (stricter) |
| Group reactor | full member of the group, or us | CONFIRMED (membership) / INFERRED (pending, banned: not members) |
| Direct reactor | the peer, or us | INFERRED |
| Reactor to our outgoing message | must have been sent it (group: member, not in `not_delivered`; direct: not `Failed`) | CONFIRMED / INFERRED mapping |
| Outgoing message that failed | ignored | CONFIRMED / INFERRED mapping |
| Blocked | ignored | CONFIRMED; dropped on arrival (7.2) |
| One reaction per reactor | by reactor ACI | CONFIRMED |
| Which wins | someone else: the last arrival, whatever `sent_ts`, its `sent_ts` stored; our sync reaction: the greater `sent_ts` (tie: the new one) | CONFIRMED (`Reactions.preload.ts` L479-531, L517-522) |
| Removal | someone else: removes the reactor's reaction unconditionally, emoji not compared, no-op with none stored; our sync removal: only when stored `sent_ts` <= the removal's | CONFIRMED (L498-508) |
| Edited target | reactions kept | INFERRED |
| Deleted target | ignored; delete wipes; tombstone has none | CONFIRMED |
| Expiry | reactions go with the record | signal-web rule |
| View-once | no rule | CONFIRMED absent; not applicable |
| Own sync reaction | reactor us, no membership check, timestamp rules | CONFIRMED |
| Early reactions | memory only, 128, oldest first, cleared on lock; only when the target is absent | DIFFERS (Desktop: unbounded, persisted envelope) |
| Replay order | arrival | CONFIRMED |
| Notifications | added reaction from someone else (live, not ours, not a sync) to our outgoing, non-deleted, unexpired message, also when a held one is replayed; never the import; after the commit; taken back within the batch by a later removal or delete; content-free `reactionNotify` → the existing `incoming` (one switch, no mute: none stored) | CONFIRMED / signal-web: as Desktop, content-free; DIFFERS (no own setting, no mute, not taken back after emission) |
| Chip groups | by parent emoji (skin tones merged, `emoji::parent`); unknown emoji skipped; count desc, then first's `sent_ts` desc | CONFIRMED |
| Chip emoji | mine first, else newest | CONFIRMED |
| Chip count | shown above 1 | CONFIRMED |
| Mine | any reactor in the group is us | CONFIRMED |
| Chips shown | three; with more, the third is "+N" (`more`) | CONFIRMED |
| Reactor list | `sent_ts` desc, name "You" / title | CONFIRMED |
| Tabs | "All · N", then the fixed default order (position of the parent), then first appearance; `tabs`, `by[].group` and `more` come from the core | CONFIRMED |
| Names in the view | `names::member_name` / "You" / "Unknown member"; never an id | signal-web rule |
| Bounds | 1001 reactions, 64 emoji bytes, 128 held, canonical reactor ACI | DIFFERS (bounds) |

---

## 6. Sending: replies, mentions, edits, deletes, reactions, read receipts

Checked 2026-12-21 against the local Desktop checkout `/home/claude/ref/Signal-Desktop`
(`package.json` version `8.42.0-alpha.1`, commit `2ad75a9`). For this section `ts/jobs/`,
`ts/quill/`, `ts/util/markConversationRead.preload.ts`, `ts/util/isPrivateReplySendEnabled.dom.ts`,
`ts/util/isMessageNoteToSelf.dom.ts`, `ts/components/CompositionArea.dom.tsx`,
`ts/components/CompositionInput.dom.tsx`, `ts/components/DeleteMessagesModal.dom.tsx`,
`ts/components/DeleteMessagesConfirmationDialog.dom.tsx` and `ts/components/ReactionPickerPicker.dom.tsx`
were added to it from the same commit (sparse checkout). Still **not** in it: `ts/models/`,
`ts/services/`, the toast components (`ToastManager`) and the `Axo` dialog components. Paths are
relative to `ts/` unless they start with `_locales/` or `protos/`. Status labels as at the top of
this file. The receive-side rules these sends must satisfy are sections 3-5; this section pins
what Desktop **sends** and when.

### 6.1 The send pipeline (all kinds)

- **CONFIRMED.** Every send in this section is applied to the local message **first** and then
  queued as a job of `conversationJobQueue` (`jobs/conversationJobQueue.preload.ts`): an edit
  (`util/sendEditedMessage.preload.ts` L187-194 apply, L199-221 queue), a delete
  (`util/sendDeleteForEveryoneMessage.preload.ts` L84-101 queue, L110-117 apply), a reaction
  (`reactions/enqueueReactionForSend.preload.ts` L128-142, `handleReaction` with source
  `FromThisDevice`, which queues the job), read receipts (`util/markConversationRead.preload.ts`
  L263-270).
- **Retry, CONFIRMED.** The queue retries a failing job with exponential backoff for at most
  `MAX_RETRY_TIME = DAY` (`conversationJobQueue.preload.ts` L349-350, L869, L892); on the final
  attempt the job's `markFailed` runs (per kind, below).
- **Sync transcripts, CONFIRMED.** A send that reached at least one recipient sends a
  `SyncMessage.Sent` to our own devices (`messages/send.preload.ts` L265-268); a send with no
  other recipient (Note to Self) sends the transcript only (`sendSyncMessageOnly`, L275-301), and
  nothing when we have no other devices (L343). The transcript carries the same `DataMessage`
  or, for an edit, the `EditMessage` (`textsecure/SendMessage.preload.ts` L1555-1572,
  `editMessage` at L1640).
- **signal-web (existing, DIFFERS in mechanism).** There is no job queue: a text or attachment
  send goes out at once through `Sender::send_direct` / `send_group_message` (1:1 sealed sender,
  groups sender key) and the sync transcript follows; a failed text, reply or attachment is stored
  `Failed` ("Not sent") and the user retries it (`retry_group_send`, `sendAttachment` with
  `retryOf`), as today. Read syncs have their own persisted queue (`client/read-sync`,
  `ReadSyncQueue`). **Controller ruling (2026-12-21):** deletes, edits, reactions and read
  receipts get a small **vault-backed retry queue** (bounded, an entry kept at most 24 h like
  Desktop's `MAX_RETRY_TIME`, retried on each connection), built in Tasks 2-3; it uses the
  existing send paths (no new network path). What each kind does on final failure is in its
  subsection.
- **signal-web queue (Task 2, built):** `client/action-queue` (`send/queue.rs`, `ActionQueue`
  `V4`; `V3`, `V2` (Task 3, receipts) and `V1` (Task 2) still read, strictly), at most **512** entries (Desktop has no count bound; 512 is far above a day of one
  person's offline actions; typical entries are a few hundred bytes, but a group entry may record up to
  1001 members between `pending` and `delivered` together, so the worst case is 8.43 MB (8 432 643 bytes), under
  a 10 MiB encode cap (`MAX_RECORD_BYTES`, fixed error, never written) and the vault's 16 MiB; a new
  action over it is refused, `send queue full`, before anything is stored). An entry holds
  references only (conversation, the action's own timestamp, target id and timestamp; a
  reaction's emoji and our reaction before it; a group send's members still owed), never
  content: what goes out is rebuilt from the store under the ACI lock when it is sent. Backoff
  is Desktop's `exponentialBackoffSleepTime` (0, 190 ms, then x1.9 up to 15 min;
  `util/exponentialBackoff.std.ts`); the connection's worker flushes on every (re)connect
  regardless of backoff, on each wake-up and when the earliest entry is due; one flush per
  conversation at a time, in order, a failing entry blocking the later ones of its
  conversation (Desktop's per-conversation queue). Gives up after 24 h by the local clock
  (Desktop `Date.now()`), or at once on a C3 refusal or an unknown group. A retry re-uses the
  action's timestamp. Lock order keep -> aci -> gate -> read-sync -> persist; the delivery
  (encrypt, PUT, transcript) runs under the ACI lock, by the send paths' existing convention,
  and no other lock; the certificate fetch and group refresh run before it, outside every lock.
- **signal-web, final fix wave (built):** a failed sync transcript keeps the entry
  (`sync_owed`, record `V3`; `V4` adds who has it), as Desktop fails the job when the sync message fails
  (`util/wrapWithSyncMessageSend.preload.ts` L83-97): once every recipient has it, the retry
  sends the transcript alone, same timestamp, rebuilt from the store under the ACI lock
  (stricter than Desktop, which resends to the recipients too; their dedupe makes that a
  no-op). As Desktop's `sendSyncMessage` (`messages/send.preload.ts` L365-389), every group
  transcript lists every member reached so far in `unidentifiedStatus` (the entry keeps them, record `V4`;
  `V3` still reads, as before, with none kept;
  `delivered`, at most 1001, as a group's member list), and is a recipient update once our devices have a transcript of
  it (`isUpdate = synced`; the entry's `synced`): a full transcript owed after a partial send
  lists them all, and a failed recipient update is retried as an update. The 24 h give-up applies as to any entry. A damaged queue record
  (a version this build knows, or none, that does not decode) no longer blocks every action:
  its bytes move unchanged to a quarantine key (`client/action-queue.quarantine.<n>`, at most
  8; with all taken it stays and actions are refused, `send failed`) and an empty queue starts
  (counted, `actions_quarantined`). The slot's bytes go once their entries' 24 h life is over,
  as the record's own `created_ms` tell (read leniently; the newest counts, never later than the
  quarantine), or 24 h after the quarantine when they tell nothing (its time is kept beside
  the slot, `.at`); the connection's worker drops them when due, and a reset wipes them. A record of a version newer than the build (a newer build's,
  read after a downgrade) is not damaged: it is never quarantined, rewritten or deleted, and
  actions are refused (`send failed`) while it is there, so a downgrade never loses its entries.

### 6.2 Replies: building the quote (`util/makeQuote.preload.ts`)

- **CONFIRMED** `makeQuote` L55-101: `authorAci` = the quoted message's author's ACI
  (`getAuthor`, `getCheckedAci`, L59-61, L86); `id` = `getMessageSentTimestamp(quoted)` (L72),
  i.e. **the newest version's timestamp**, `editMessageTimestamp ?? sent_at`
  (`util/getMessageSentTimestamp.std.ts` L24-30); `text` = `getQuoteBodyText` with that id
  (L79-83), which for the newest timestamp is the **current body** (`util/getQuoteBodyText.std.ts`
  L8-43); `bodyRanges` = the quoted message's own ranges, all of them (mentions and styles,
  L65, L91); `groupId` only when the quoted message is in another conversation (a private reply,
  L74-77, L31-53); `isGiftBadge`, `isViewOnce`, `isPoll`; `referencedMessageNotFound: false`.
- **Attachment summary, CONFIRMED** `getQuoteAttachment` L103-140: the **first** attachment only
  (`take(attachments, 1)`), with its `contentType` (`image/gif` when `isGIF`: a video with the
  GIF flag, `util/Attachment.std.ts` L291-302), `fileName` and `thumbnail`; with no attachment the
  first link-preview image (L142-165), else a sticker (L167-183), else none. View-once quotes say
  `image/jpeg` (L87-89).
- **Wire, CONFIRMED** `textsecure/SendMessage.preload.ts` L530-559: `Quote { type: GIFT_BADGE if
  gift badge else NORMAL; id; authorAciBinary = the 16 raw UUID bytes; authorAci = null; groupId;
  text (null if absent); attachments [{contentType, fileName, thumbnail}]; bodyRanges }`, ranges
  through `toBodyRange` (L3085-3106: mentions as `mentionAciBinary` = 16 raw UUID bytes, styles as
  `style`). A quote with ranges raises `requiredProtocolVersion` to `MENTIONS` (= 6,
  `protos/SignalService.proto` L383; L553-558).
- **Who can be replied to, CONFIRMED** `canReply` (`state/selectors/message.preload.ts`
  L2522-2544) -> `canReplyOrReact` (L2441-2520): not when the conversation is terminated, is an
  announcement-only group and we are not admin, needs a message request accepted, is blocked or
  reserved; never to a message **deleted for everyone** (L2483-2485) or SMS; an **outgoing** message
  only if it went to at least one recipient or is Note to Self (L2495-2504); any incoming one.
- **Retry, CONFIRMED.** The quote is stored on the outgoing message and the job sends the stored
  one (`jobs/helpers/sendNormalMessage.preload.ts` L851-939 `uploadMessageQuote`, read with
  `getPropForTimestamp`), uploading its thumbnail first; a failed send is "Not sent" with
  "Retry Send" (6.10).
- **Private replies (send): CONFIRMED gated.** Desktop sends a quote with a `groupId` only behind
  the remote flags `desktop.privateReply.send.beta/prod` (`util/isPrivateReplySendEnabled.dom.ts`
  L6-11, used at `sendEditedMessage.preload.ts` L120).
- **signal-web decisions (Task 1).**
  - The reply target is a **message id from the view** of the same conversation; a missing id,
    a message of another conversation, a tombstone (deleted for everyone), our own `Failed`
    message that reached nobody (fix round 1: a partly delivered group message, `delivered_some`,
    may be replied to, as `canReplyOrReact` L2494-2502), or a message we may not reply to otherwise is refused with one fixed error,
    nothing stored or sent. **No private replies** (no `groupId` on send): DIFFERS (Desktop: behind
    a flag).
  - The quote is built from the stored original **with the receive code** (`receive/quote.rs`
    `copy_from`): `target_ts` = `edited_at ?? ts` (the newest version, as `getMessageSentTimestamp`),
    author = the original's sender ACI, text = the current body cut at `MAX_QUOTE_TEXT` (2048 bytes)
    with the original's current ranges adjusted to the cut (`bound_text`), first attachment's content
    type (octet-stream if invalid) and file name (cut at 256 bytes), kind `Normal`. Because a quote is
    built exactly as a received one is copied, the stored outgoing reply equals what our phone's
    sync transcript of the same reply would store.
  - **No thumbnail is sent** (DIFFERS: signal-web uploads no thumbnails; received quote thumbnails
    are never stored either). **GIF: DIFFERS (deliberate, closest to Desktop).** Desktop's sender
    quotes a GIF-flagged playable video as `image/gif` (`getQuoteAttachment` L110-125, with a
    thumbnail), but a receiver that finds the original and has **no thumbnail** copies the
    original's raw content type (`messages/copyQuote.preload.ts` L189-195): `video/mp4`, "Video".
    signal-web stores and sends no thumbnails, so it uses the raw content type on both sides (the
    shared `copy_from`, unchanged): what a Desktop receiver of our thumbnail-less quote shows anyway.
    Quotes already stored are not rewritten (nothing to rewrite: the receive rule never changed). No
    preview or sticker summaries (not modelled).
  - The stored reply goes through `store_message`, so its quote is settled and indexed as a
    received one (`quotedby` for a copied quote): an original deleted for everyone later wipes the
    reply's quote (4.5).
  - **Re-checked under the ACI lock (fix round 1).** The quote is built without a lock (the
    client's reads) and an attachment's upload runs without one, so a delete can land in between.
    Every send therefore reads the quote again **under the ACI lock, right before the
    `DataMessage` is built** (`send::compose::fresh`, reads only, no network): a new reply looks
    its original up again (found: copied afresh; deleted, gone or unmatched: wiped,
    `QuoteKind::Removed`); an attachment send, a resend and a group retry re-read their stored
    record and send what it holds now (wiped through the `quotedby` index if the original was
    deleted meanwhile; a record that is gone or no longer decodes: wiped; a resend keeps its
    stored copy unless the original is deleted, expired or unreadable by now, and then the
    wiped quote is stored too, so the stored message equals what went out: the 1:1 resend's
    `replace_outgoing` and the group retry's `update_outgoing_group`). A wiped quote goes
    with its author and id only (no text, ranges or attachment) and is stored as sent (`Removed`,
    never re-copied). An original whose record no longer decodes wipes the quote and the send
    goes on (rot never blocks a send). Envelopes on our ACI are handled under the same lock, so a
    received delete for everyone is either seen by this check or handled after the send (and
    then wipes the stored reply).
  - **Expiry (fix round 2, controller ruling).** An original whose `expires_at` is at or before
    Signal server time (the sweep's clock, `ServerTime::fresh_now_ms`; unknown server time: the
    sweep does not run either, so not expired) counts as **gone** although not yet swept: the
    client refuses it as a reply target (`bad reply target`) and the send-time check wipes the
    quote. The sweep now takes the **ACI lock** between the keep lock and the persist lock
    (order keep -> aci -> persist; the opportunistic sweep only tries it and skips when held), so
    no original can be removed during the network part of a send that holds the ACI lock. With
    both, no deleted or expired content leaves the vault (Review Focus 5).
  - The wire quote: `id`, `authorAciBinary` (16 bytes), `text` (absent when empty), the attachment
    summary (`contentType`, `fileName`, no thumbnail), `bodyRanges` (as Desktop), `type NORMAL`;
    `requiredProtocolVersion` **always set**: 6 when the quote or the body has ranges, else 0, as
    Desktop (`SendMessage.preload.ts` L390 starts at 0, L553-558 and L578-583 raise it, L734 puts it
    on every `DataMessage`).

### 6.3 Mentions in the composer

- **Building the ranges, CONFIRMED** `quill/util.dom.ts` `getTextAndRangesFromOps` L143-250: each
  mention blot becomes one **U+FFFC** in the text and a range `{ start, length: 1, mentionAci,
  replacementText }` at that offset (L181-190); offsets are UTF-16 (JS string length). Then the text
  is **trimmed** (leading whitespace kept only for leading monospace, trailing removed, L198-208) and
  every range is shifted by what was trimmed, dropped when it starts at or after the end, and
  clipped to the text (L211-247).
- **The picker, CONFIRMED** `quill/mentions/completion.dom.tsx`: it opens on
  `/(?:^|\W)@([-+\p{L}\p{M}\p{N}]*)$/u` before the caret (L37, L150-158); with nothing after `@` it
  lists all members, else a Fuse search (L161-177) on `name`, `firstName`, `profileName`, `title`
  split into words, threshold 0, diacritics removed (`quill/memberRepository.std.ts` L42-70,
  L112-120); **we are left out** (`ourConversationId`, L166-176); members without an ACI are left
  out (L21-40). Each option shows the avatar and the member's title (L315-340); the list is a
  `listbox` (L309-313); **there is no text string in the picker**. The members are the
  conversation's `sortedGroupMembers` (`components/CompositionInput.dom.tsx` L806-815); when they
  change, mentions of members who left are removed from the draft (`removeStaleMentions`, L811-813).
  **CONFIRMED** (`util/getConversation.preload.ts` L134-139): `sortedGroupMembers` exists only for a
  GV2 group (`undefined` otherwise, so a direct chat has no member list), the members of
  `getConversationMembers` (`util/getConversationMembers.dom.ts` L12-40: `membersV2`, i.e. full
  members) sorted by `sortConversationTitles` (L69-78): `Intl.Collator(undefined, { sensitivity:
  'base' }).compare` of the titles, a stable sort, so equal titles keep the `membersV2` order.
- **Wire, CONFIRMED** `SendMessage.preload.ts` L3085-3106 (`mentionAciBinary`), L663
  (`bodyRanges` on the `DataMessage`), L578-583 (`requiredProtocolVersion` = `MENTIONS` when the
  body has ranges); L399-416 only logs the counts of mentions and placeholders (no check that they
  match). There is no send-side limit on the number of mentions beyond the body size.
- **signal-web decisions (Task 1).**
  - The renderer never sees an ACI. `group_members(conv_id)` lists the open group's **full members
    but us** as `{handle, name}`: `name` = `names::member_name` ("Unknown member" without a name);
    `handle` = 16 random bytes (the core's RNG) as 32 lowercase hex characters, minted per session,
    kept in memory (handle -> conversation and ACI) and **cleared on lock**; the same member of the
    same group keeps its handle within a session. **Order:** by name, compared lowercased, stable,
    so equal names keep the server's member order (as Desktop's stable sort; it reveals no ACI).
    **Blocked and unregistered members: DIFFERS.** Desktop leaves them out
    (`util/getConversationMembers.dom.ts` L35-40: `isUnregistered() || isBlocked()`); signal-web
    keeps a block list (7.2) but does not apply it here, and has no unregistered state, so nobody
    is left out on these grounds. The list and the mention check should drop such members.
    DIFFERS in detail: Desktop's ICU collator (`sensitivity: 'base'`) also ignores accents and uses
    the locale's order; the core has no collator (no ICU in the wasm core), so "Émile" sorts after
    "Eve" here. Handles are never derived from ACIs. A direct
    chat has no member list (refused). The map is bounded (`MAX_MEMBER_HANDLES` = 4096; when a
    listing would exceed it, the old handles are dropped first and become stale).
  - A send names mentions as `{start, length, member}` (UTF-16 offsets into the text as sent).
    Each must be: `length` 1, over a **U+FFFC** of the text, inside the text, not overlapping
    another mention, at most `MAX_RANGES` (250, Desktop's receive bound) of them, a handle of
    **this** conversation from this session, whose member is **still a full member** of the stored
    group state (Desktop drops stale mentions from the draft). Anything else is refused with one
    fixed error and **nothing is sent or stored** (a forged or stale handle never names anybody).
    Mentions in a direct chat are refused (no member list). DIFFERS from Desktop in strictness
    only: Desktop's composer cannot produce anything else.
  - The text is **not trimmed** by the core (the composer's job; the core sends what it is given,
    within `MAX_BODY_BYTES`).

### 6.4 Edits (send)

- **Who and when, CONFIRMED** (3.1, 3.2): `canEditMessage` (`util/canEditMessage.dom.ts` L12-23):
  our own outgoing message, not SMS, **not deleted**, not a poll, **with a body** (an attachment
  without caption cannot be edited), and `sent_at` within **24 h** (`isMoreRecentThan(sent_at,
  DAY)`) **or Note to Self**; `isWithinMaxEdits` (L25-32): `editHistory.length <= 10` (Note to
  Self exempt), i.e. **10 edits** at most. Refused edits throw with toast `CannotEditMessage`
  (`sendEditedMessage.preload.ts` L91-99).
- **What is sent, CONFIRMED** `sendEditedMessage.preload.ts` L101-221 and
  `jobs/helpers/sendNormalMessage.preload.ts` L300-320: a new `DataMessage` with `timestamp` =
  **now** (the edit's own timestamp, L101), the new `body` and `bodyRanges`, the **original's
  attachments** (L163, L171-176), the quote **kept if unchanged** or re-made (L113-139), wrapped in
  `EditMessage { targetSentTimestamp, dataMessage }` (`SendMessage.preload.ts` L861-874) where
  `targetSentTimestamp` is the version **before** this edit (`targetOfThisEditTimestamp`,
  `util/editHelpers.std.ts` L518-553; section 3.4). The sync transcript carries the
  `EditMessage` (6.1).
- **Local apply, CONFIRMED:** before the job, `handleEditMessage` applies it as a received edit
  (L187-194), so history, body and ranges change at once; the send state is reset to pending
  (L196-197).
- **Failure, CONFIRMED:** after the queue's retries the message is marked failed
  (`sendNormalMessage.preload.ts` L484-488, L1169-1170): "Not sent" on the bubble, retried with
  "Retry Send".
- **signal-web:** the core refuses (not only the UI) a target that is
  not ours, deleted, without body, older than 24 h by `ts` (Note to Self exempt), or with 10
  revisions already (`MAX_REVISIONS` = 10 earlier versions = 10 edits; Note to Self exempt from
  the window but **not** from the vault bound, DIFFERS); nothing is sent. The edit is applied
  locally through the receive edit code, then sent (1:1 / group), then the transcript. A failed
  edit send keeps the local edit applied and goes to the vault-backed retry queue (6.1, controller
  ruling: bounded, up to 24 h, retried on each connection); the edit is marked failed ("Not
  sent", "Retry Send"; `Message::edit_failed`, see below) only once the queue gives up, as
  Desktop's `markFailed` after its retries.
- **signal-web, Task 2 as built:** the rules are checked under the ACI lock with the target read
  there (so a delete or expiry handled meanwhile is seen); the local apply is the receive edit
  code fed the very transcript we send (`Receiver::apply_own_sent`). **DIFFERS:** our own
  message that reached nobody (`Failed`, and this device's send reached no recipient:
  `Message::delivered_some`) is
  refused (`not editable`; Desktop allows it, but no recipient could apply the edit: recipients
  hold an edit of an unknown target only in memory, Desktop too, and drop it). A partly
  delivered group message can be edited, as on Desktop. Each revision keeps its own body ranges
  (`MessageRecord` `V8`, as Desktop's `editHistory[].bodyRanges`), so an edit that a later edit
  superseded while both were queued goes with its own body and ranges
  (`getPropForTimestamp(..., 'bodyRanges', targetTimestamp)`, `sendNormalMessage.preload.ts`
  L729-733, `util/editHelpers.std.ts` L58-87); the history import keeps each revision's ranges
  too, bounded as live receive. The edit's `dataMessage` carries the stored quote
  (a wiped one as id and author only), wiped when its original was deleted or expired by then
  (`compose::check_stored_quote`, the resend's check, under the ACI lock; final fix wave), and
  the original's attachment pointers. The core refuses (`bad range`) an edit whose keeps do not
  carry over every stored spoiler of the newest version (final fix wave: backs the renderer's
  spoiler guard; Desktop's rich editor moves spoilers, ours cannot). Text styles plan,
  controller ruling: only for an edit without explicit `styles` (the older UI's path); an edit
  that sends its own `styles` (`[]` too) owns its spoilers, and the renderer's shadow guard
  (plan R7) is the fail-closed check, since the renderer writes the whole text anyway. An edit that gives
  up sets `Message::edit_failed` (V8, its timestamp), apart from the send state, which stays the
  original's (a failed original keeps its own "Not sent" and resend). "Retry Send" of that edit is
  `Client::retry_action`: the same edit timestamp again, the flag cleared, no window or count
  check (Desktop's `retryMessageSend`, `state/ducks/conversations.preload.ts` L2499-2598); it
  never touches a failed original. The flag is set only when the edit that gave up is the newest
  version (`edit_failed == edited_at`): an older edit that gave up under a newer one leaves no
  flag (retrying it would make receivers show the older version as current: Desktop's
  `handleEditMessage` unshifts a late edit as the newest). It is cleared when the newest edit
  goes (its entry completes, or `retry_action` queues it again) and whenever a newer edit is
  applied, ours from this device or synced from our phone (the receive edit code).

- **signal-web, Task 5 fix round 1:** `Client::send_edit_keeping` takes the UI's keeps
  (`[{start, from}]`, `client::parse_keeps`, strict; `bad range`, a new `ACTION_ERRORS` code) and
  the view's `editRanges` / `editAnyTime` (`model::edit_ranges`, filled in
  `receive::with_member_names`); the renderer's side is in 6.9 ("signal-web, Task 5").
- **signal-web, Task 5 fix round 2 (controller ruling):** `canEdit` (and so `editAnyTime`) only
  when the newest body has at most `model::MAX_EDIT_STARTS` (= `MAX_RANGES`, 250) distinct range
  starts, and the core refuses an edit of one with more (`not editable`): fails closed, so every
  range can be kept and `editRanges` (only with `canEdit`) stays within the UI parser's bound
  (the same constant, read by a drift test: at most 250 distinct starts, six kinds at each). The
  merged ranges are counted per kind (mentions and each style, `ranges_in_bounds`), as the store
  and Desktop do. A kept mention's member is compared as an ACI (canonical form) and stored
  canonical. The renderer never cuts keeps: more than 250 is refused locally, as the spoiler
  guard. **DIFFERS:** Desktop has no start bound (a message with more than 250 range starts is
  editable there; the receive bound of 250 per kind is Desktop's). The failed edit's
  `icu:editFailed` button shows whenever the edit failed, as Desktop (the retry still goes
  through the core's checks).
- **signal-web, Task 5 fix round 3 (controller ruling, fail closed):** ranges are not validated
  when stored (a sync from our other device can carry any), and `valid_ranges` shows an
  overrunning spoiler clamped, while an edit could not keep it. So a message whose newest
  version has any stored range that a keep could not carry (empty, past the body, or a mention
  not of length 1 over U+FFFC) gets no `canEdit`, no `editAnyTime` and no `editRanges`, and the
  core refuses its edit (`not editable`; `model::edit_starts_ok`); so does one with two
  mentions at one start (final fix wave). **Note:** an edit that keeps
  250 starts and adds mentions can end with more than 250 starts; that message cannot be
  edited again (also fail closed).

### 6.5 Delete for everyone (send)

- **Who and when, CONFIRMED** `canSendDeleteForEveryone` (`util/canDeleteForEveryone.dom.ts`
  L141-176, `checkCommon` L50-74, `canUseNormalDelete` L76-95): **our own message** (deleter ==
  author), age `abs(now - (serverTimestamp ?? sent_at)) <= 24 h` (no grace on send;
  `getNormalDeleteMaxAgeMs` default `DAY`, `util/getDeleteMaxAgeMs.std.ts` L8-22), not already
  deleted, not SMS, an incoming/outgoing/story type, and **not in Note to Self** (`isMe` ->
  "note to self conversation", L58-60), reserved or terminated conversations. Admin deletes of
  others' messages are out of scope.
- **What is sent, CONFIRMED** `DataMessage.delete { targetSentTimestamp }`
  (`SendMessage.preload.ts` L561-576), `targetSentTimestamp` = `getMessageSentTimestamp(message)`
  (`jobs/helpers/sendDeleteForEveryone.preload.ts` L74): the **newest version** (an edited
  message's last edit timestamp), not the original `sent_at` (corrected 2026-12-21, fix round 1;
  the UI's `sent_at` in `sendDeleteForEveryoneMessage.preload.ts` L37, L112 only finds the
  message). Receivers match an edit's timestamp too (3.4; signal-web through `editidx`).
- **Receive side matches the original too, CONFIRMED** (checked 2026-12-21, fix round 2):
  Desktop looks a delete up with `DataReader.getMessagesBySentAt(targetSentTimestamp)`
  (`messageModifiers/Deletes.preload.ts` L80-86), which is `edited_messages.sentAt = ?` UNION
  `messages.sent_at = ?` (`sql/Server.node.ts` L6289-6316), and an edit keeps the main message's
  `sent_at` (`util/handleEditMessage.preload.ts` L226-236: only `editMessageTimestamp` and the
  history change); early deletes match `getMessageSentTimestampSet` = `sent_at` plus every
  `editHistory` timestamp (`Deletes.preload.ts` L38-44, `util/getMessageSentTimestampSet.std.ts`
  L6-16). Android (`Signal-Android` `a564221`) looks it up by `DATE_SENT` and author
  (`DataMessageProcessor.kt` L592-596, `MessageTable.kt` `getMessageFor` L6252-6262); an edit is a
  new row, the original row keeps its `date_sent`, and `markAsRemoteDelete` deletes the latest
  revision and the earlier ones from the original (`MessageTable.kt` L2452-2472). So the
  original's timestamp matches on every holder, with or without the edits.
- **Receive windows, CONFIRMED:** Android accepts a delete while `deleteServerTimestamp -
  target.serverTimestamp < RECEIVE_THRESHOLD`, `RECEIVE_THRESHOLD = SEND_THRESHOLD + 1 day`
  (`SEND_THRESHOLD` = the remote config `regularDeleteThreshold`, key
  `global.normalDeleteMaxAgeInSeconds`, default `1.days.inWholeSeconds`, CONFIRMED in
  `lib/remote-config/src/main/java/org/signal/remoteconfig/RemoteConfig.kt` L1345-1350 at
  `a564221`; the server may set another value; `util/MessageConstraintsUtil.kt` L18-36), measured from the row it found: naming the original
  measures from the original's server time (as for a delete of an unedited message; naming the
  newest edit would measure from that edit's row). **Exception, CONFIRMED:** a delete our own
  device sent for our own outgoing message (a sync from our other device) has no receive window
  on Android: `isValidRemoteDeleteReceive` ends with `|| (selfIsDeleteSender &&
  targetMessage.isOutgoing)`, and in that case `messageTimestamp` is the target's `dateSent`
  instead of its `serverTimestamp` (`util/MessageConstraintsUtil.kt` L26-37 at `a564221`). So our
  phone applies a late delete transcript of ours whatever its age; the edge below concerns the
  recipients. signal-web's own receive window is 48 h from
  the target too (`receive/delete.rs` `DELETE_WINDOW_MS`, the delete receive rules). **Edge:** a delete is allowed up to 24 h after the original and the queue
  retries it up to 24 h after it was queued, so a late retry can arrive up to ~48 h after the
  original, at the edge of those windows; one that lands past them is dropped by that receiver
  (the local wipe stays). signal-web does not shorten the queue's 24 h for deletes.
- **Never-received messages, CONFIRMED** (`state/selectors/message.preload.ts` L2644-2654): an
  outgoing message is deletable for everyone only when `someSendStatus(isSent)`: somebody got
  it.
- **Local wipe at once, CONFIRMED:** after the job is queued, `applyDeleteForEveryone` wipes the
  message locally (L110-117) with `deleteServerTimestamp: Date.now()`, not on server ack.
- **Failure, CONFIRMED** `jobs/helpers/sendDeleteForEveryone.preload.ts` L330-341: the message
  (already a tombstone) gets `deletedForEveryoneFailed: true`; the menu then offers "Retry Delete
  for Everyone" (`canRetrySendDeleteForEveryone`, `canDeleteForEveryone.dom.ts` L189-230;
  `components/conversation/MessageContextMenu.dom.tsx` L195), and the toast
  `DeleteForEveryoneFailed` exists (`types/Toast.std.ts` L39); that it shows
  `icu:deleteForEveryoneFailed` is INFERRED (ToastManager not in the checkout). In Note to Self
  the job sends only a sync (`sendDeleteForEveryone.preload.ts` L149-160), unreachable from the UI
  since `checkCommon` refuses Note to Self.
- **signal-web:** refused in the core: not ours, older than 24 h by `ts`
  (signal-web has no server timestamp for our own messages: `ts`), already deleted, Note to Self;
  nothing sent. The wipe is the receive delete code (`wipe_to_tombstone`), committed **before** the
  send, so a lock or an offline send leaves the wipe done. A failed send goes to the vault-backed
  retry queue (6.1, controller ruling: bounded, up to 24 h, retried on each connection), as
  Desktop's queue; after it gives up, the "Retry Delete for Everyone" state applies.
- **signal-web, Task 2 as built:** **DIFFERS from Desktop's sender:** the delete names the
  original's timestamp (`ts`), not the newest version, so it matches at every holder also when an
  edit was cancelled, is still queued or reached only some members (the receive-side cites above;
  controller ruling, fix round 2). A message of
  ours that reached nobody (`Failed`, and this device's send reached no recipient) is refused
  (`not sent`); a partly delivered one is allowed.
  "Reached nobody" is what this device recorded at the send (`Message::delivered_some`, V8), not
  the current members (a member who joined later is not counted); a record without it falls back
  to "every current member still owed it".
  `deletedForEveryoneFailed` is `Message::delete_failed` (`MessageRecord` `V8`), apart from the
  send state: giving up sets it to the timestamp the delete named, receipts never touch a tombstone's send state, and a delete synced from
  our phone never sets it. `Client::retry_action` on such a tombstone within 24 h
  (`canRetrySendDeleteForEveryone`) queues a new delete (new timestamp, the stored target, no
  second wipe) and clears the flag (Desktop's `retryDeleteForEveryone`, `conversations.preload.ts`
  L2635-2687). A resend (attachment retry, group retry) of a message that a delete wiped
  meanwhile is refused under the ACI lock (`nothing to retry`): nothing of it goes out.

### 6.6 Reactions (send)

- **Picker emoji, CONFIRMED** `reactions/preferredReactionEmoji.std.ts` L9-16: the six
  defaults, in order **❤️ (U+2764 U+FE0F), 👍, 👎, 😂, 😮, 😢**, in the default skin tone (L18-26);
  a stored preferred list replaces them slot by slot (L28-44). signal-web stores no preferred
  list: the six defaults always (DIFFERS: no customising). The picker's "More" opens the full emoji
  picker (`ReactionPicker.dom.tsx` L128-140). **Startup-speed Task 5 (built, 6.14):** signal-web
  has it too: "More" (`icu:Reactions--more`) opens the emoji picker (closes on a pick, This
  Message first); any emoji of the table may be a new reaction, so the six-only rule below is
  replaced.
  **Task 4 (built):** the list is core `client::DEFAULT_REACTIONS`, mirrored by `ui/src/protocol.ts`
  `DEFAULT_REACTIONS` (a UI test reads the Rust source); the UI protocol takes a removal of any
  emoji (Desktop's picker shows our current non-default emoji in the "More" slot to remove it,
  L89-90, L118-126); the core checks the table and that a removal is ours. **Startup-speed Task 5:**
  a new reaction is any emoji of the core's table (`isTableEmoji`, `ui/src/emoji-set.ts`, made
  from the same pinned datasource; a UI test checks it holds exactly `core/src/emoji.rs`'s parents
  and variants), at both hops; the core checks `emoji::is_emoji` again.
- **Toggle and removal, CONFIRMED** `components/conversation/TimelineMessage.dom.tsx` L461-470:
  picking the emoji that is already ours sends `remove: true`; the selected emoji carries the
  title "Remove reaction" (`ReactionPicker.dom.tsx` L116-126). A removal sends the **removed
  emoji** with `remove: true` (`jobs/helpers/sendReaction.preload.ts` L153-171: `emoji: emoji ||
  emojiToRemove`, `remove: !emoji`).
- **What is sent, CONFIRMED** `sendReaction.preload.ts` L153-218: `DataMessage.reaction { emoji,
  remove, targetAuthorAci (the incoming message's sender, our ACI for our own), targetSentTimestamp
  }` with the message's own `timestamp` = the reaction's timestamp (`Date.now()` at enqueue,
  `reactions/enqueueReactionForSend.preload.ts` L61, L128-140), the conversation's timer, `groupV2`
  for a group, our profile key. `targetSentTimestamp` is `getMessageSentTimestamp` of the target:
  **the newest version** (`enqueueReactionForSend.preload.ts` L53-55). 1:1 to the peer or group
  fan-out, then the sync transcript; Note to Self or no other recipient: sync only
  (`jobs/helpers/sendReaction.preload.ts` L197-226).
- **Who can react, CONFIRMED** `canReact` (`state/selectors/message.preload.ts` L2579-2593) =
  `canReplyOrReact` (6.2: not deleted, outgoing only when sent to someone or Note to Self, ...).
  Checked again by the job (`jobs/helpers/sendReaction.preload.ts` L89-94).
- **Local apply first, CONFIRMED:** `handleReaction` with `FromThisDevice` adds it as pending
  (`reactions/util.std.ts` L34-45 `addOutgoingReaction`); when fully sent the previous reaction is
  replaced (L128-175 `markOutgoingReactionSent`).
- **Failure, CONFIRMED** `markOutgoingReactionFailed` (`reactions/util.std.ts` L116-125): a
  reaction that reached nobody, or any removal, is **dropped from the list** (the reaction shown
  goes back to the last sent state); one that reached some recipients stays without its pending
  marks. Toast text `icu:Reactions--error` (section 5.12; that it is shown here is INFERRED).
- **signal-web:** the core refuses a reaction to a deleted message, to our
  own `Failed` message, with an emoji not in Desktop's table (`emoji::is_emoji`), or a removal
  when we have none; applies it locally with the receive reaction code (our ACI as reactor, the
  send timestamp as `sent_ts`), sends, then the transcript. A failed send goes to the vault-backed
  retry queue (6.1, controller ruling); when it gives up, the local state goes back to what it was
  before (Desktop's revert). **Corrected (Task 5 fix round 1):** Desktop's final failure is silent:
  `markReactionFailed` (`jobs/helpers/sendReaction.preload.ts` L392-400) only reverts the
  reactions, with no toast; signal-web does the same (`icu:Reactions--error` is shown only when the
  core refuses a reaction at once).
- **signal-web, Task 2 as built:** the revert follows `markOutgoingReactionFailed`: a reaction
  that reached nobody, or a removal, gives way to our reaction before it (kept in the entry),
  only while the message still shows what that entry set; a group reaction that reached some
  members stays. A removal must name our current emoji (`no reaction` otherwise), and sends it
  with `remove: true`. A reaction to a target deleted or expired meanwhile is dropped unsent. Our
  own message takes reactions once somebody got it (`someRecipientSendStatus(isSent)`; a partly
  delivered group message too), not when it reached nobody.
- **Groups (all three actions), signal-web, Task 2 fix round 1:** refused up front with fixed
  codes, before anything is stored, when the stored group state has ended (`group ended`; Desktop
  `canReplyOrReact` L2479, the conversation selector L1097, `checkCommon` L61), or we are not a
  member (`not a member`) or only invited (`pending`) (controller ruling: stricter than Desktop,
  **DIFFERS**). Announcement-only groups take all three from every member: Desktop checks
  `announcementsOnly` only in `canReply`; the send path uses `check_c3_action` (no admins-only
  rule) for them.

### 6.7 Read receipts (send)

- **The setting, CONFIRMED.** Read (and viewed) receipts need `read-receipt-setting`
  (`util/sendReceipts.preload.ts` L32-57); delivery receipts do not. It comes from the provisioning
  message (`textsecure/ProvisioningCipher.node.ts` L105, `readReceipts ?? false`;
  `AccountManager.preload.ts` L1380), the configuration sync (`background.preload.ts` L2470-2482) and
  storage service. signal-web: `account.read_receipts` from the provisioning message
  (`provision.rs`: `msg.read_receipts.unwrap_or(false)`); the configuration sync is requested after
  linking but **not applied** yet, and the archive's `AccountData.readReceipts` is not read: today
  the setting is the one at link time. **Controller ruling:** the configuration sync's
  `readReceipts` is applied in **Task 3**.
- **Which messages, CONFIRMED** `util/markConversationRead.preload.ts`: the messages marked read now
  (`getUnreadByConversationAndMarkRead`: unseen, not stories, `received_at` up to the read message,
  `sql/Server.node.ts` L3810-3821; `type IS NOT 'outgoing'` in its expiry part, L3777) **plus**
  unread edits (`getUnreadEditedMessagesAndMarkRead`, L9795-9866: an edit's own `sentAt`), mapped to
  `{senderAci, timestamp: sent_at}` (L161-214); kept only with a sender, whose **original read
  status was Unread** (so never twice, and never our own), and **without errors** (L235-240).
  Sent only when `sendReadReceipts` (L251) and the conversation is **accepted** (message request,
  L263-270). An edited message gets a receipt for the **edit's timestamp** (the edit is unread
  again, 3.6).
- **When, CONFIRMED** `state/ducks/conversations.preload.ts` L1518-1545 `markMessageRead`: only
  while the window is active (`activeWindowService.isActive()`, L1528-1530) and not in a full-screen
  call; called with `sendReadReceipts: true`. The receipt job is queued at once (no delay).
- **Batching and who, CONFIRMED** `util/sendReceipts.preload.ts` L61-164: grouped by conversation
  and **sender**, chunks of **100** timestamps (`CHUNK_SIZE`, L21, L135), one
  `ReceiptMessage { type: READ, timestamp: [...] }` per chunk (`SendMessage.preload.ts`
  L2656-2730), always **1:1 to the sender** (`sendIndividualProto` to `senderAci`), for group
  messages too (`isDirectConversation` only adds a PNI signature, L2712-2720); `urgent: false`,
  content hint resendable. Senders that are reserved, or to whom we may not send
  (`shouldSendToDirectConversation`), are skipped (L109-119).
- **Read syncs, CONFIRMED:** separate from receipts (`readSyncJobQueue`, L251-261, only with other
  devices); signal-web keeps its existing read sync unchanged.
- **signal-web:** receipts only when `account.read_receipts`; only for
  incoming messages that `mark_conversation_read` / `mark_read` turned from unread to read on this
  device (never ours, at most once each: the unread->read transition is the guard), with a sender
  ACI; per sender, at most 100 timestamps per `ReceiptMessage`, 1:1 sealed to the sender (group
  messages too); queued with the read in the vault-backed retry queue (6.1, up to 24 h, retried on
  each connection).
- **Edits, CONFIRMED / DIFFERS:** Desktop saves each incoming edit as unread
  (`util/handleEditMessage.preload.ts` L297-313: "we mark the message as unread so that we're able
  to send a read receipt for the message"), and `markConversationRead` reads them back
  (`getUnreadEditedMessagesAndMarkRead`, `util/markConversationRead.preload.ts` L51-96, L149) and
  sends a read receipt naming the **edit's** timestamp. signal-web keeps no read state per edit (an
  edit applies to the stored message, which stays read): no receipt for an edit's timestamp
  (**DIFFERS**; the sender sees the original as read, not the edit). Not cheap here: it needs a
  per-version read state in the message record, a record bump and its own receipt path.
- **signal-web (Task 3, built):** receipts are `ActionKind::Receipt` entries of `client/action-queue`
  (record `V4` now; `V3`, `V2` and `V1` still read, `V1` never with a receipt), queued in the **read** conversation (Desktop's
  `Receipts` job of `conversationJobQueue`, `markConversationRead` L263-270), one per sender and chunk
  of 100, at most 128 receipt entries (receipts over it are not queued), committed with the read marks
  and read syncs; the unread -> read transition in the message record is the at-most-once marker. The
  setting is checked when queued (stricter than Desktop, which only checks at send) and again under the
  ACI lock right before sending (Desktop `sendReceipts` L53-56: off cancels queued receipts). The
  configuration sync's `readReceipts` is stored on every arrival, absent = off (`Boolean(readReceipts)`,
  `background.preload.ts` L2482), in its own record `client/read-receipts` that wins over the account
  record's provisioning value (DIFFERS in place only: no read-modify-write of the account record, which
  the history job rewrites). Sent 1:1 sealed when possible, `urgent: false`, no transcript, no group
  state read (Desktop sends receipts in terminated groups too, `jobs/helpers/sendReceipts.preload.ts`).
  "Accepted" is Desktop's rule (7.1); a group sender also needs an accepted 1:1 chat
  (`shouldSendToDirectConversation`). Blocked senders get none (7.2). No error state on incoming messages
  (Desktop's `hasErrors` filter has nothing to filter). The renderer marks read while the page is visible
  (`visibilityState`), Desktop while the window is focused (DIFFERS, UI).
- **signal-web (Task 3 fix round 1):** a receipt whose sender the server does not know (`recipient not
  found`, `recipient has no devices`, HTTP 404) gives up at once (Desktop marks them unregistered and ends
  the job, `util/handleMessageSend.dom.ts` L131-160; `shouldSendToConversation.dom.ts` L88-96). A receipt
  never blocks the entries behind it in its conversation (DIFFERS, ruling: Desktop's queue is strictly
  ordered): one not due or failing is passed over and rescheduled; deletes, edits and reactions keep their
  strict order among themselves. Receipts over the 128-entry cap are counted
  (`Client::receipts_dropped_full`). "We sent here" is a per-conversation flag (`sentin`, set with every
  message of ours, never lowered, as Desktop's `sentMessageCount`); a chat stored before it is listed once.
  A group sender's 1:1 chat that exists but has no message left counts as not empty (stricter). A read
  sync that comes before its message is held in memory (128, 48 h, cleared on lock and wipe) and applied
  when the message is stored: it arrives read, not counted unread, and gets no receipt
  (`messageModifiers/ReadSyncs.preload.ts` L50, L168). `mark_read` of one message queues its read sync too
  (Desktop always sends both).

### 6.8 Note to Self

- Replies and reactions: allowed (`canReplyOrReact`, L2495-2499), sync only (6.1).
- Edits: allowed with no 24 h window and no count limit in Desktop (6.4); signal-web keeps the
  `MAX_REVISIONS` vault bound.
- Delete for everyone: **refused** (6.5). Desktop offers "Delete for me" with a delete sync there
  (`DeleteMessagesModal.dom.tsx` L158-176, `icu:DeleteMessagesModal--noteToSelf--deleteSync`); not
  in this PR.
- **Difference 4 (Task 5 fix round 1, recorded).** signal-web builds no "Delete for me" (the core
  has no general local delete; only a failed message of ours can be removed) and no "Copy text"
  (writing the clipboard would widen the renderer's sandbox, `allow-clipboard-write`). Desktop
  always shows "Delete" in the menu (delete for me is always possible there); signal-web shows it
  only when delete for everyone is allowed, and its confirmation offers only "Delete for
  everyone".
- Edits in Note to Self (Task 5 fix round 1): the view's `editAnyTime` (with `canEdit`, only in
  Note to Self) lifts the renderer's 24 h window, as Desktop's `canEditMessage` and the core.

### 6.9 English strings (`_locales/en/messages.json`, Desktop 8.42.0-alpha.1)

Exactly these, for the owner's sign-off. "Used for" is signal-web's use.

| Key | Line | English | Used for |
|---|---|---|---|
| `icu:messageContextMenuButton` | 414-417 | `More actions` | accessible name of the message's action-menu button (`TimelineMessage.dom.tsx` L552) |
| `icu:MessageContextMenu__reply` | 1625-1628 | `Reply` | menu item (`MessageContextMenu.dom.tsx` L92) |
| `icu:MessageContextMenu__react` | 1629-1632 | `React` | menu item (L110) |
| `icu:edit` | 1463-1466 | `Edit` | menu item (L152) |
| `icu:copy` | 1601-1604 | `Copy text` | menu item (L162), if built |
| `icu:MessageContextMenu__deleteMessage` | 1637-1640 | `Delete` | menu item (L182) |
| `icu:retrySend` | 1613-1616 | `Retry Send` | menu item on a failed reply or edit (L187) |
| `icu:retryDeleteForEveryone` | 1617-1620 | `Retry Delete for Everyone` | menu item on a failed delete (L195) |
| `icu:reactToMessage` | 1337-1340 | `React to Message` | accessible name of the hover react button (`TimelineMessage.dom.tsx` L450, L587) |
| `icu:replyToMessage` | 1341-1344 | `Reply to Message` | accessible name of the hover reply button (L639) |
| `icu:close` | 6409-6411 | `Close` | the reply bar's close button (`Quote.dom.tsx` L452-460, compose mode) |
| `icu:CompositionInput__editing-message` | 6773-6776 | `Edit message` | the edit bar's header (`CompositionInput.dom.tsx` L1061-1065) |
| `icu:CompositionArea__edit-action--discard` | 6737-6740 | `Discard message` | edit bar: cancel the edit (`CompositionArea.dom.tsx` L877-882) |
| `icu:CompositionArea__edit-action--send` | 6741-6744 | `Send edited message` | edit bar: send (L883-889) |
| `icu:ToastManager__CannotEditMessage_24` | 3451-3454 | `Edits can only be applied within 24 hours from the time you sent this message.` | refused edit (toast `CannotEditMessage`; mapping INFERRED, ToastManager not in the checkout) |
| `icu:DeleteMessagesModal--title-2` | 7513-7516 | `Delete selected {count, plural, one {message} other {# messages}}?` | delete confirmation title; one message: `Delete selected message?` (`DeleteMessagesModal.dom.tsx` L152-156; opened from the menu with one id, `TimelineMessage.dom.tsx` L362-366) |
| `icu:DeleteMessagesModal--description` | 7517-7520 | `Who would you like to delete {count, plural, one {this message} other {these messages}} for?` | its text; one message: `Who would you like to delete this message for?` (L163-165) |
| `icu:DeleteMessagesModal--deleteForMe` | 7525-7528 | `Delete for me` | its button (L170-177), only if "delete for me" is built |
| `icu:DeleteMessagesModal--deleteForEveryone` | 7529-7532 | `Delete for everyone` | its button (L178-185), only when allowed (not Note to Self) |
| `icu:cancel` | 1448-1450 | `Cancel` | its cancel button (`AxoAlertDialog.Cancel`, L169: the component is not in the checkout, that it reads `icu:cancel` is INFERRED; the admin variant uses it explicitly, L240) |
| `icu:deleteForEveryoneFailed` | 7846-7849 | `Failed to delete message for everyone. Please retry later.` | failed delete (toast `DeleteForEveryoneFailed`, mapping INFERRED) |
| `icu:Reactions--remove` | 4745-4748 | `Remove reaction` | title of our current emoji in the picker |
| `icu:Reactions--more` | 4753-4756 | `More` | the picker's "more" button, if built |
| `icu:Reactions--error` | 4749-4752 | `Failed to send reaction. Please try again.` | failed reaction |
| `icu:editFailed` | 3159-3162 | `Edit failed, click for details` | a failed edit's metadata button (fix round 1) |
| `icu:ResendMessageEdit__body` | 11850-11853 | `This edit could not be sent. Check your connection and try again` | its confirmation |
| `icu:ResendMessageEdit__button` | 11854-11857 | `Send again` | its action (retries) |
| `icu:deleteFailedClickForDetails` | 3143-3146 | `Delete failed, click for details` | a failed delete's metadata button while a retry is possible |
| `icu:deleteFailed` | 3139-3142 | `Delete failed` | the same once no retry is possible |
| `icu:retryDeleteForEveryone--title` | 3147-3150 | `Retry failed delete?` | its alertdialog's title (screen readers only) |
| `icu:retryDeleteForEveryone--body` | 3151-3154 | `Message failed to delete. Check your connection and try again.` | its text |
| `icu:retryDeleteForEveryone--tryAgain` | 3155-3158 | `Try again` | its action (retries) |
| `icu:DiscardDraftDialog__title` | 7554-7557 | `Discard draft?` | editing over a draft |
| `icu:DiscardDraftDialog__description` | 7558-7561 | `This action can't be undone.` | its text |
| `icu:discard` | 1451-1453 | `Discard` | its action (INFERRED: the dialog component is not in the checkout) |
| `icu:Toast--error` | 3415-3418 | `An error has occurred` | any other failed action (Task 5: a refused edit that is not `CannotEditMessage`, a full queue, a bad mention, a rate-limited action); Desktop's general error toast (mapping INFERRED, ToastManager not in the checkout) |
| `icu:loading` | 442-445 | `Loading...` | startup-speed Task 2: the first-load install progress label, the shell and renderer until the core is ready, the chat list until it has loaded, an opened chat until its first page arrived (6.11) |
| `icu:connecting` | 1130-1133 | `Connecting...` | startup-speed Task 2: the chat list while the connection comes up (6.11) |
| `icu:AxoOutgoingStatus.Sending` | 66-69 | `Sending` | startup-speed Task 3: a text sent and not yet answered by the core, after the time where "Sent" goes (6.12; its use for this state INFERRED) |
| `icu:Preferences__Notifications__Show__Label` | 8987-8990 | `Show` | startup-speed Task 4: Desktop's label of the notification content select; signal-web has no select (6.13) |
| `icu:nameAndMessage` | 3084-3087 | `Name, content, and actions` | Task 4: Desktop's label of option `message`; not shown, the bell's hover text paraphrases it (DIFFERS, 6.13; signal-web has no actions) |
| `icu:nameOnly` | 3092-3095 | `Name only` | Task 4: Desktop's label of option `name`; not shown, paraphrased (DIFFERS, 6.13) |
| `icu:noNameOrMessage` | 3088-3091 | `No name or content` | Task 4: Desktop's label of option `count`, the default; not shown, paraphrased (DIFFERS, 6.13) |
| `icu:notificationSenderInGroup` | 3100-3103 | `{sender} in {group}` | Task 4: a group notification's title (core `notify::sender_in_group`) |
| `icu:notificationReactionMessage` | 3104-3106 | `{sender} reacted {emoji} to: {message}` | Task 4: a reaction's body under `message` |
| `icu:unknownContact` | 214-217 | `Unknown contact` | Task 4: a sender without a name |
| `icu:unknownGroup` | 226-229 | `Unknown group` | Task 4: a group without a title (the existing `names::UNKNOWN_GROUP`) |
| `icu:message--getNotificationText--messageRequest` | 3661-3664 | `Message Request` | Task 4: the body for a chat that is not accepted |
| `icu:message--getNotificationText--text-with-emoji` | 3697-3700 | `{emoji} {text}` | Task 4: an attachment's emoji before its label or caption |
| `icu:message--getNotificationText--photo` | 3669-3672 | `Photo` | Task 4: 📷 |
| `icu:message--getNotificationText--video` | 3673-3676 | `Video` | Task 4: 🎥 |
| `icu:message--getNotificationText--gif` | 3665-3668 | `GIF` | Task 4: 🎡 |
| `icu:message--getNotificationText--voice-message` | 3677-3680 | `Voice Message` | Task 4: 🎤 |
| `icu:message--getNotificationText--audio-message` | 3681-3684 | `Audio Message` | Task 4: 🔈 |
| `icu:message--getNotificationText--file` | 3685-3688 | `File` | Task 4: 📎 |
| `icu:mediaMessage` | 3183-3186 | `Media Message` | Task 4: 📎, a view-once message (no media type known) |
| (`SPOILER_REPLACEMENT`, `types/BodyRange.std.ts` L483) | - | `■■■■` | Task 4: each spoiler in a notification (a constant, not a string) |
| `icu:newMessage` | 3096-3099 | `New Message` | Task 4: used verbatim (`NOTIFY_BODY` and the core's `NEW_MESSAGE`: the fixed body, and the body under "Name only") |
| `icu:FunButton__Label--EmojiPicker` | 4333-4336 | `Add an Emoji` | Task 5 (6.14): the composer's emoji button, and the name of the picker it opens (DIFFERS: Desktop's composer button is the Fun picker's `icu:FunButton__Label--FunPicker` "Add an Emoji, Sticker, or GIF", L4329; no stickers or GIFs here; DIFFERS: the picker is a modal overlay, Desktop's an anchored FunPopover) |
| `icu:Reactions--more` | 4753-4756 | `More` | Task 5: the reaction picker's More button, and the name of the picker it opens |
| `icu:FunPanelEmojis__SearchLabel` | 4057-4060 | `Search emoji` | Task 5: the search field's label |
| `icu:FunPanelEmojis__SearchPlaceholder` | 4061-4064 | `Search emoji` | Task 5: its placeholder |
| `icu:FunPanelEmojis__SubNavLabel` | 4065-4068 | `Emoji Categories` | Task 5: the category bar (a listbox) |
| `icu:FunPanelEmojis__SubNavCategoryLabel--Recents` ... `--Flags` | 4069-4104 | `Recently Used`, `Smileys & People`, `Animals & Nature`, `Food & Drink`, `Activities`, `Travel & Places`, `Objects`, `Symbols`, `Flags` | Task 5: the bar's entries |
| `icu:FunPanelEmojis__SectionTitle--SearchResults` / `--ThisMessage` / `--Recents` | 4125-4136 | `Search Results`, `This Message`, `Recently Used` | Task 5: section titles |
| `icu:FunPanelEmojis__SectionTitle--SmileysAndPeople` ... `--Flags` | 4137-4168 | `Smileys & People`, `Animals & Nature`, `Food & Drink`, `Travel & Places`, `Activities`, `Objects`, `Symbols`, `Flags` | Task 5: section titles (each section's grid is labelled by its title) |
| `icu:FunPanelEmojis__SearchResults__EmptyHeading` | 4105-4108 | `No emoji found` | Task 5: no search result, followed by 🙁 (presentation) |
| `icu:FunPanelEmojis__SkinTonePicker__SelectSkinToneForSelectedEmoji` | 4109-4112 | `Select skin tone for {emojiName}` | Task 5: the per-emoji tone list's (hidden) title; `{emojiName}` is the short name, FSI/PDI-isolated as Desktop's i18n |
| `icu:FunPanelEmojis__ChangeSkinToneButtonLabel` | 4113-4116 | `Change Skin Tone Preference` | Task 5: the Smileys & People header's button |
| `icu:FunPanelEmojis__SkinTonePicker__LongPressAccessibilityDescription` | 4117-4120 | `Long press to select skin tone` | Task 5: `aria-description` of a cell (here only of one with skin tones: DIFFERS, Desktop sets it on every cell, where a long press on an emoji without tones does nothing, L635-639; it would tell a screen reader user of an action that is not there) |
| `icu:FunPanelEmojis__SkinTonePicker__ChooseDefaultLabel` | 4121-4124 | `Choose your default skintone` | Task 5: the default tone list's title |
| `icu:FunSkinTones__List` | 4301-4304 | `Skin tone` | Task 5: the tone list (a listbox) |
| `icu:FunSkinTones__ListItem--None` / `--Light` / `--MediumLight` / `--Medium` / `--MediumDark` / `--Dark` | 4305-4328 | `None`, `Light skin tone`, `Medium-light skin tone`, `Medium skin tone`, `Medium-dark skin tone`, `Dark skin tone` | Task 5: its options |
| `icu:MessageContextMenu__download` | 1633-1636 | `Download` | Task 7: message menu entry, first (`MessageContextMenu.dom.tsx` L77-82), for a message with exactly one attachment: saves it (6.15; Desktop also saves several, DIFFERS) |
| `icu:downloadAttachment` | 1333-1336 | `Download Attachment` | Desktop's hover download button (`TimelineMessage.dom.tsx` L617-627); not used: signal-web has no hover action row, the menu entry and each tile's Save stand in (6.15) |
| `icu:save` | 2145-2148 | `Save` | the viewer's save button (`Lightbox.dom.tsx` L754-761), each tile's Save and the shell's save buttons |
| `icu:dangerousFileType` | 1023-1026 | `Attachment type not allowed for security reasons` | the shell's notice for a file type Desktop never saves (`isFileDangerous`, 6.15) |

The reply bar has no header text: it is the quote box in compose mode (author, text, close),
using section 4.9's strings (`You`, `Photo`, ...). **The mention picker has no strings** (6.3):
member names only ("Unknown member" is signal-web's `names::UNKNOWN_MEMBER`). Read receipts have no
UI string.

**signal-web, Task 5 (renderer, as built).**
- One "More actions" button per message (Desktop: a hover toolbar with React and Reply plus that
  button; DIFFERS: only the button, always shown, a 44 px target) opens the menu as a centred
  dialog (DIFFERS: Desktop anchors a popover). Entries in Desktop's order: Reply, React, Edit,
  Delete, Retry Send, Retry Delete for Everyone, each only when Desktop offers it: from the
  core's view flags `canReact`, `canEdit`, `canDelete` (our own live message; every rule of
  `client::actions` but the clock) and the renderer's clock for the 24 h windows (edit: `now <
  ts + 24 h`; delete and retry delete: `|now - ts| <= 24 h`). Reply: a live message, not our own
  `Failed` one, while the composer shows. A group that may not send offers only what the core
  takes there: admins-only reactions, deletes and retries; nothing when ended, not a member,
  pending, loading or unavailable. Edit in Note to Self has no window (`editAnyTime`, fix round
  1). Reply to our own message once somebody got it, a partly delivered group message too
  (`canReact`; Desktop's `canReplyOrReact` L2494-2502; the core allows it since fix round 1).
  **DIFFERS:** an old record without `delivered_some` that failed counts as reaching nobody in
  the view (fewer actions, never more). No "Delete for me" and no "Copy text": Difference 4
  (6.8). A button whose entries lapsed (a 24 h window ended) goes when pressed.
- The reply bar is the quote box of the shown message (author "You", the group sender, or the
  chat's title; the current body cut to 2048 code units with its ranges, else the first
  attachment's type) with `icu:close`; it goes when its message is deleted, removed or unloaded.
  The edit bar says `icu:CompositionInput__editing-message` with a discard button; the send
  button is then named `icu:CompositionArea__edit-action--send`; no attachments while editing;
  Escape discards an edit or drops a reply. Both live in memory only and go on chat switch,
  lock and screen change (DIFFERS: Desktop keeps a draft's quote per conversation).
- **Edits keep the body's ranges (fix round 1; Desktop's `setMessageToEdit` keeps every body
  range through `processBodyRanges`, `state/ducks/conversations.preload.ts` ~L2080-2097).** The
  view lists `editRanges` (offsets and kinds of the newest body's stored ranges; a mention only
  of a member still in the group, none in a direct chat) and the edit sends `keep: [{start,
  from}]`. The core copies its own stored range(s) starting at `from` (kind, ACI or style,
  length) to `start`, refusing with `bad range` when none starts there, the new text does not
  hold the same text over it (a mention: its U+FFFC, a member still in the group), a `from` or
  `start` repeats, or there are more than 250; the same-kind bounds (250 each) hold after the
  merge. No ACI or handle reaches the renderer; new mentions still use handles. **Desktop
  checked:** a mention of a member who left is turned into plain "@Name" text when the edit
  opens (`CompositionInput.dom.tsx` `removeStaleMentions` on mount, `quill/util.dom.ts`
  `getDeltaToRemoveStaleMentions`), and a direct chat's draft drops mentions
  (`processBodyRanges`); signal-web does the same (not listed, a keep naming it is refused).
  The composer shows each mention as "@Name" (its U+FFFC without a name); a change inside a kept
  range drops it. **DIFFERS (privacy guard):** Desktop's composer moves a style over changed
  text; the plain textarea cannot, so an edit that changed the text under one of the message's
  spoilers is not sent (`icu:Toast--error`, the text and the edit stay); other styles whose text
  changed are dropped.
- **Dirty check (fix round 1, Desktop `CompositionInput.dom.tsx` L716-727, `CompositionArea`
  L402-416):** an edit whose text is the same after `trimEnd` and keeps every range at its place
  with no new mention is not sent (Enter does nothing; the edit stays). A sent edit stays in edit
  mode until the core answers: `actionDone` ends it, a refusal shows its toast and keeps the
  text. Starting an edit over a draft (text, files or a reply) asks Desktop's discard-draft
  question first (`TOGGLE_DISCARD_DRAFT_DIALOG`, ~L2032: `icu:DiscardDraftDialog__title`,
  `icu:DiscardDraftDialog__description`, Cancel and `icu:discard`, INFERRED as the button: the
  component is not in the checkout).
- Mention picker: Desktop's trigger regex; all members for an empty query, else those with a
  word of the name starting with the query, case and diacritics ignored (Desktop's Fuse search,
  threshold 0, location 0, on the name's words; ordering: the members' order, Fuse's ties).
  Up/Down (wrapping), Enter or Tab picks, Escape closes; the name and a space go in. A change
  inside a picked "@Name" turns it into plain text (Desktop deletes the whole blot). The
  members are asked once per chat open (the shell allows no more) and a failed answer keeps the
  list.
- Failures are fixed toasts in the pane's status region, never a retry state: a reaction
  `icu:Reactions--error`; a delete (and a retry of one) `icu:deleteForEveryoneFailed`; an edit
  refused for its rules (`too old`, `too many edits`, `not editable`, `not own message`,
  `bad target`) `icu:ToastManager__CannotEditMessage_24`; a refused group action the composer's
  C3 line; `locked` nothing; anything else `icu:Toast--error`. A delete that gave up (the view's
  `deleteFailed` appears) shows `icu:deleteForEveryoneFailed` once. **Failed states as Desktop
  (fix round 1, `MessageMetadata.dom.tsx` L141-154, L201-246; corrected: an earlier note here
  said the edit's bubble shows "Send failed", but that is `icu:sendFailed` for a failed *send*;
  an edited message shows `icu:editFailed`):** a failed edit's metadata is a button
  `icu:editFailed` opening a confirmation with `icu:ResendMessageEdit__body`, Cancel and
  `icu:ResendMessageEdit__button` ("Send again", which retries); a failed delete's tombstone
  shows the button `icu:deleteFailedClickForDetails` while a retry is possible (24 h, the chat
  may act), opening an alertdialog with the screen-reader title `icu:retryDeleteForEveryone--title`,
  `icu:retryDeleteForEveryone--body`, Cancel and `icu:retryDeleteForEveryone--tryAgain`, else the
  text `icu:deleteFailed`. The menu entries stay. A reaction the queue gave up on reverts in the
  view without a toast, as Desktop (`markReactionFailed`, `sendReaction.preload.ts` L392-400).
- Focus (fix round 1): every re-render of the message list puts focus back on the same control
  of the same message (by its class and position), or on the list when it is gone.
- Replies (fix round 1, controller ruling): a queued attachment reply whose original was deleted
  (or expired) meanwhile goes with the quote wiped (author and id only), as the send-time check
  does; a text reply to it is still refused (the composer drops its bar first).

**ArrowUp edits the last message** (startup speed, Task 6).

- **CONFIRMED keys:** a window-level `ArrowUp` binding (`CompositionArea.dom.tsx` L1010-1021)
  runs `onEditLastMessageShortcut` (L976-995): nothing with an overlay open, during an IME
  composition (`event.isComposing`) or with the composer not focused; only when an edit starts
  is the default prevented. `maybeEditMessage` (L536-558): nothing without a
  `lastEditableMessageId` or with a draft (`hasDraft`: text, attachments, quote); no discard
  dialog.
- **CONFIRMED which message:** `getLastEditableMessageId`
  (`state/selectors/conversations.dom.ts` L1603-1617): `findLast` over the conversation's loaded
  `messageIds` of `isOutgoing && canEditMessage`. It leaves out the edit count (its comment,
  L1603); `setMessageToEdit` (`state/ducks/conversations.preload.ts`, L2049) then shows
  `icu:MessageMaxEditsModal__Title` for a message over it.
- **signal-web:** `main.ts` `editLast`, in the composer's keydown after the emoji and mention
  lists (they take the arrows while open); no modifiers; only loaded messages, as Desktop. It
  picks by Desktop's predicate (ours, not deleted, with a body, within 24 h except in Note to
  Self) and edits that message only if the menu offers Edit for it (`editable`); else nothing
  happens. Note to Self is read off the view's flags: `editAnyTime`, or a message of the chat
  with `canReact` and no `canDelete` (the core's `MessageView` has that only there).
  - **DIFFERS:** where the picked message takes no edit (over 10 edits, Desktop's modal, not
    built; reached nobody, which Desktop edits; ranges an edit could not keep, 6.4), nothing
    happens. No older message is edited in its place.
  - **DIFFERS:** nothing happens while the chat has a pending bubble (also a failed one), an
    unanswered text, a new file queued, or a running file whose message is not listed yet (the
    core names it at the start and shows it after the upload): Desktop has stored it by then
    and would pick it. A retry, waiting or running (also of a message outside the loaded window), does not hold
    the key: it keeps its message's id and timestamp, so it never becomes the newest.
  - Nothing happens while an edit is open, so the arrow never replaces what was typed. A
    composer of blanks only counts as a draft (as the menu's Edit treats it).

### 6.10 Summary for the implementer

| Rule | Value | Status |
|---|---|---|
| Local apply | before the send, through the receive code | CONFIRMED |
| Quote id | newest version (`edited_at ?? ts`) | CONFIRMED |
| Quote text / ranges | current body / its ranges (signal-web: bounded as on receive) | CONFIRMED / bounds DIFFERS |
| Quote attachment | first only, raw type and name; no thumbnail in signal-web, so no `image/gif` for a GIF (as Desktop's receiver without a thumbnail) | CONFIRMED / DIFFERS (thumbnail, GIF) |
| Deleted, expired or corrupt original meanwhile | quote re-read under the ACI lock right before the `DataMessage` is built: wiped, author and id only, and stored as sent (new sends, resends, group retries); expired = `expires_at` <= server time; the sweep takes the ACI lock, so nothing expires during a send's network part | owner's rule (window closed) |
| `requiredProtocolVersion` | always set: 6 with ranges, else 0 | CONFIRMED |
| Reply target | same conversation, stored, not deleted, not our message that reached nobody (a partly delivered `Failed` one is allowed, Desktop `canReplyOrReact` `someRecipientSendStatus`); else fixed error, nothing sent | CONFIRMED (`canReply`) / signal-web rule |
| Private replies | Desktop: behind a flag; signal-web: none | DIFFERS |
| Retry of a reply | stored quote; a wiped (`Removed`) quote goes without text | CONFIRMED / owner's rule |
| Mention placeholder | U+FFFC, length 1, UTF-16 offsets | CONFIRMED |
| Mention wire | `mentionAciBinary`, protocol version 6 | CONFIRMED |
| Member list | GV2 groups only; full members but us, `{handle, name}`, random per-session handles, cleared on lock; sorted by name (lowercased, stable: equal names in server order) | CONFIRMED (GV2 only, picker omits us, stable title sort) / DIFFERS (no ICU collator) / signal-web rule |
| Mention check | handle of this conversation and session, still a member, over U+FFFC, in text, no overlap, <= 250; else fixed error, nothing sent | signal-web rule (stricter) |
| Edit | ours, not deleted, has body, 24 h (Note to Self exempt), 10 edits; `EditMessage` targets the previous version; original's attachments | CONFIRMED |
| Delete | ours, 24 h, not Note to Self, not deleted, somebody got it; wiped locally before the send; names the original `ts` (next rows) | CONFIRMED / DIFFERS (target ts) |
| Reaction emoji | ❤️ 👍 👎 😂 😮 😢 | CONFIRMED (no customising: DIFFERS) |
| Reaction removal | same emoji, `remove: true`; failure reverts | CONFIRMED |
| Reaction target ts | newest version | CONFIRMED |
| Read receipts | setting on; unread -> read now, incoming, no errors, accepted; per sender, 100 per message, 1:1 also for groups; at once while the window is active | CONFIRMED |
| Receipt failures | unknown sender (404, no devices): given up at once; a failing receipt never holds back later actions of its conversation | CONFIRMED (give-up) / DIFFERS (order, ruling) |
| Early read sync | held (128, 48 h, memory), message stored read, no receipt | CONFIRMED |
| Setting source | Desktop: provisioning, configuration sync, storage; signal-web: provisioning, then each configuration sync (`client/read-receipts`, absent = off); no storage service | CONFIRMED / DIFFERS (storage service) |
| Failure | Desktop: 24 h queue backoff, then "Not sent" / failed delete / reverted reaction; signal-web: replies and texts "Not sent" at once (user retry, as today); deletes, edits, reactions and receipts in a vault-backed retry queue (bounded, up to 24 h, each connection; Tasks 2-3), then the same failed states | CONFIRMED / ruling |
| Retry queue | `client/action-queue`, 512 entries, references only, Desktop's backoff, every (re)connect, in order per conversation, same timestamp on retry, 24 h local clock | signal-web rule (Task 2) |
| Delete target ts | Desktop: newest version (`getMessageSentTimestamp`); signal-web: the original `ts`, which Desktop's and Android's receive match even after edits | DIFFERS (sender) / CONFIRMED (receive) |
| Delete of a message nobody got | refused (`not sent`) | CONFIRMED (`someSendStatus(isSent)`) |
| Failed delete state | `Message::delete_failed` (V8, the timestamp it named), apart from the send state; `retry_action` retries | signal-web mapping of `deletedForEveryoneFailed` |
| Failed edit | `Message::edit_failed` (V8), send state untouched; `retry_action`: same edit timestamp, no window or count | CONFIRMED (`retryMessageSend`) / signal-web mapping |
| Edit of a message nobody got | refused | DIFFERS (Desktop allows) |
| Revision ranges | kept per revision (V8); a superseded queued edit sends its own | CONFIRMED |
| Group actions | ended, not a member, pending: refused up front; announcement-only: allowed | CONFIRMED (ended, announcement-only) / DIFFERS (not a member, pending: stricter) |


### 6.11 Loading indicators (startup speed, Task 2)

Desktop shows `icu:loading` "Loading..." on its loading screen "before we've loaded any
messages" (the key's description, L442-445) and `icu:connecting` "Connecting..." "when the
desktop client is currently connecting to the server" (L1130-1133). Desktop has **no string of
its own for loading a chat's messages** (`_locales/en/messages.json` searched for
"loading", any case: `icu:loading`, `icu:loadingPreview` "Loading Preview...", the Axo
components' accessibility labels `icu:AxoLoadingIndicator.Loading` and
`icu:AxoProgressIndicator.Loading` "Loading", `icu:FunPanelGifs__SearchResults__LoadingLabel`
"Loading GIFs", and descriptions of other keys; none is about messages), so signal-web uses
`icu:loading` there too.

signal-web, as built:
- **First load** (`web/index.html`, `web/bootstrap.js`): while the service worker installs the
  signed bundle, a native `<progress>` labelled "Loading..." shows the decoded bytes received of
  the files' announced sizes (Content-Length for a plain body, the relay's `X-Decoded-Length`
  for an encoded one; the signed manifest has hashes, not sizes). It is indeterminate while a
  size is unknown, and then not shown under `prefers-reduced-motion` (the label stays). The
  worker posts numbers only (`install-progress`: `received`, `total`); every file is still
  hashed in full before it is cached, whatever is reported.
- **Core load**: the shell shows "Loading..." until the renderer is mounted, the renderer until
  the shell reports the first screen (the worker compiles and instantiates the wasm first). An
  indeterminate bar (`role="progressbar"` without `aria-valuenow`, named by the text) in a
  polite `role="status"`.
- **Chat list**: "Connecting..." while the connection is `connecting` (the worker loads the
  stored list after the connect, so a start that never connects keeps saying so), then
  "Loading..." until the list's `complete` chunk (also after a failed load); "No chats yet."
  only after it. A reconnect later shows nothing new in the list (the pill says it).
- **A chat**: "Loading..." in the messages until its first page (marked `first`, posted even
  when empty or failed); a live message arriving before it does not end it.
- **A core that cannot load** (wasm `init()` rejects, the worker cannot be created or its
  script fails, or no state within 60 s): the fixed "could not load the core" replaces the
  startup "Loading..." (a late state recovers). A worker error after the first screen shows
  `icu:Toast--error` "An error has occurred" (6.9) on any screen; nothing is locked by it.
- The bar is named by its text (`aria-labelledby`) and sits in one live region only; while
  the list loads, the connection pill is silenced so the list line alone announces (a pill
  change missed meanwhile is said once afterwards).
- signal-web rule (fix round 3, not Desktop): the locked screen is shown only once the core's
  lock succeeded; a lock that fails, hangs past 2 s or follows a core failure terminates the
  worker instead (the vault ends a session on disconnect: vault protocol, state table "Active").
- A lock, unlink or reset starts over (nothing stays shown). DIFFERS: Desktop's full-window
  loading screen is not copied (no spinner art, no "Optimizing application...").

### 6.12 Pending outgoing texts (startup speed, Task 3)

Desktop shows a new outgoing message at once, with status `sending`
(`MessageMetadata.dom.tsx`: after the timestamp, a bare `<div>` of class
`module-message__metadata__status-icon--sending` with no label of its own). The string
`icu:AxoOutgoingStatus.Sending` "Sending" (_locales/en/messages.json L66-69, "Generic
accessibility label for a message that is still being sent") belongs to the Axo outgoing
status component, which is not in the checkout: that it is the label shown for this state is
INFERRED. A failed one shows `icu:sendFailed` "Send failed" in place of the time.

signal-web, as built:
- On Enter the renderer shows the text at once as a pending bubble, built as the stored message
  will be (the reply's quote as the reply bar showed it, each mention as "@" + the member's
  name), with "Sending" after the time where "Sent" goes (DIFFERS: text, not an icon; the
  messages section is the polite live region that announces it). Pending bubbles come after
  every stored message, in the order sent.
- Matching: the renderer sends a `token` with `sendText` (32 lowercase hex, 128 random bits,
  its own choice; strictly parsed by the shell and the worker, never passed to the core,
  stored, sent or logged). The worker answers exactly once: `textSendDone` carrying the stored
  message inside it (`message`, when it is still there to show), or `textSendFailed` (the fixed code and text an `error` where "send"
  would carry, in its place). The shell forwards only the answer for a token it forwarded, for
  its chat, once; at most 32 tokens are in flight (renderer and shell); the worker sends texts to
  the core one at a time per chat, in the order they came (a slow send in one chat never holds up
  another).
- Failed: the bubble shows the existing "Not sent" with the fixed reason, Retry (the same
  text, reply and mentions under a new token) and Remove (drops it; nothing is sent). DIFFERS:
  Desktop's "Send failed". Refusals the shell makes itself (rate limit, a bad reply or mention,
  a group that may not send, a chat no longer open) answer the same way.
- A chat switch, the Lock button, the shell's `wipe` and every screen change drop the pending
  texts; a failure answered after a switch says "Message not sent: ..." in that chat (no text).
- One render swaps them: while a text send with a token runs, the worker holds the core's
  `messageAdded` of what could be its record (ours, live, sent or failed, no attachments, the
  sent text as body), by id, and every later event of a held id (the newest copy wins), at
  most 32 (the oldest is passed on to make room). It sends the stored message inside
  `textSendDone` (`message`, the newest copy), so the bubble and its stored message are never
  shown together; the other held ones go out just before the answer. Residual delay: a sync
  transcript from the phone of the same text, in the same chat, waits until the send's
  answer (seconds, up to the send's network timeout); anything else passes at once.
- A failure names its record by id; one passed on already (overflow) is answered with
  `recordShown`, and the bubble just goes (one message).
- A text that fails after the network attempt (fix round): the core commits its `Failed`
  record and emits it before the error (as an attachment send does; a failed commit is noted
  on the error, emits nothing and ends the session uncommitted, N1). Its rejection names the record (`recordId` on the Error,
  the same opaque id its message view carries; the text stays fixed) and the worker takes
  exactly that held event, so two identical texts never swap records. The answer
  `textSendFailed` carries it (`record`) and it
  replaces the bubble: "Not sent" with Retry (the same message sent again in place,
  `retryGroupSend` on a direct chat: same id and timestamp) and Remove. One message either way.

### 6.13 Notification content (startup speed, Task 4)

Owner 2026-12-22 13:04: "We should also allow if notification shows content or just new
message". Desktop (Signal-Desktop checkout; `services/notifications.dom.ts`,
`messages/maybeNotify.preload.ts`, `util/getNotificationTextForMessage.preload.ts`,
`util/getNotificationDataForMessage.preload.ts`, `types/BodyRange.std.ts`,
`components/Preferences.dom.tsx`):

- **Setting, CONFIRMED.** `NotificationSetting` (`notifications.dom.ts` L125-130): `off`,
  `count` (No name or content), `name` (Name only), `message` (Name, content, and actions);
  Desktop's default is `message` (L132-135). Preferences > Notifications: the switch
  "Enable notifications", then the select "Show"
  (`icu:Preferences__Notifications__Show__Label`), disabled while notifications are off, its
  options in the order Name, content, and actions / Name only / No name or content
  (`Preferences.dom.tsx` L1534-1561). Desktop has no warning that the OS keeps notification
  text.
- **Title and body, CONFIRMED** (`redactMessageNotificationContent`, L645-713): `count`:
  "Signal" and `icu:newMessage`; `name`: the sender title and `icu:newMessage`; `message`: the
  sender title and the message text, or for a reaction `icu:notificationReactionMessage`
  (`sender` is the sender title, so `{sender} in {group}` in a group; `emoji`; the
  reacted-to message's text; L681-686). A disappearing message's body is
  `icu:newMessage` on Windows and macOS before 12 (`shouldHideExpiringMessageBody`,
  `types/Settings.std.ts` L70-73). Sender title (`maybeNotify.preload.ts` L199-205): the
  sender's (a reaction: the reactor's) title, `icu:unknownContact` without one; in a group
  `icu:notificationSenderInGroup` with the group's title. Icon: the avatar (not used here).
- **Message text, CONFIRMED** (`getNotificationTextForMessage` L16-90 and
  `getNotificationDataForMessage` L83-587, in that order, for what signal-web stores):
  a conversation not accepted: `icu:message--getNotificationText--messageRequest`;
  view-once (tap-to-view, L253-275): the photo / video labels by the media type, with no
  image or video known `icu:mediaMessage` and 📎; attachments, by the first (L372-429): GIF
  (`image/gif` or the GIF flag 8 on a playable video) 🎡, a supported image (`GoogleChrome`
  list, not SVG) 📷 Photo, a playable video (mp4, ogg, webm) 🎥 Video, a voice message (flag 1,
  or audio without a file name) 🎤 Voice Message, audio (not aiff) 🔈 Audio Message, else 📎
  File; the trimmed body with its ranges in place of the label when there is one, as
  `{emoji} {text}`; a sticker: `icu:message--getNotificationText--stickers`; otherwise the
  trimmed body. Ranges: `applyRangesToText(..., {replaceMentions, replaceSpoilers})`
  (`BodyRange.std.ts` L662-693): every spoiler becomes `■■■■` (L483), latest first, then every
  mention `@` + the contact's title; other ranges are moved or dropped
  (`snapSpanToEdgesOfReplacement`, L511-567). Quotes are not part of the text. No truncation
  (the OS cuts). Edits never notify (no `maybeNotify` on an edit); a delete for everyone removes
  the message's notification (`util/deleteForEveryone.preload.ts` L114-115, `removeBy`).
- **Bidi isolation, CONFIRMED.** Desktop's i18n wraps every string substitution in FSI ...
  PDI with its direction controls balanced (`util/setupI18nMain.std.ts` L86-92 via
  `util/setupI18n.dom.tsx` L29-38; `util/unicodeBidi.std.ts` L136-224 `bidiIsolate`: a PDF or
  PDI without its opener is dropped, every opener left open is closed at the end, PDFs then
  PDIs). So `{sender}`, `{group}`, `{emoji}`, `{message}` and `{text}` are each isolated; a
  direct chat's title (the name alone) and a plain text body are not (no i18n). signal-web
  does the same (`notify::bidi_isolate`): an RLO in a name or group title cannot reorder the
  rest of the notification. A text cut at the bound is balanced again (and cut shorter if the
  closers would not fit), so a cut never leaves an isolate open.
- **"Actions", DIFFERS.** Desktop's notifications carry reply and mark-read actions
  (Windows toasts); signal-web's carry none (title, body, the one tag). The label is kept.

signal-web, as built:
- **Stored** in the vault as `settings/notify-content` beside `settings/notify`
  (`NotifyContentRecord` V1: one byte 0/1/2; missing = `count`; a damaged record is an error,
  read by the worker as `count`). Default `count`: today's fixed "Signal" / "New Message"
  (DIFFERS from Desktop's default `message`: the owner's earlier "Anonymous only" and the
  maximum-security choice). It stays stored across a lock; notifications stop with the session.
- **Built in the core** (`core/src/notify.rs`, `Client::notification_text`) from the vault
  only: the stored message (or, for a reaction, our message and the last reaction from
  someone else to arrive: the list keeps arrival order, a `sent_ts` is the reactor's claim), the contact names (`names::contact_name`, else `Unknown contact`), the
  group's title (`names::group_name`, else `Unknown group`), the mention names of the views
  (`with_member_names`; `Unknown member` without one, DIFFERS from Desktop's contact title).
  Read only (no lock, no write). The renderer never sends text and never receives any.
- **Path:** the worker asks the core (`notificationText(convId, msgId, reaction)`) only while
  notifications are on and the setting is not `count`, one at a time in arrival order (a
  fixed-text notification waits behind one still being built; while one is built only the
  newest of each chat waits, as Desktop keeps one `notificationData`, so a burst costs a
  bounded number of builds; a lock drops the queue). The core builds only what is shown
  (`name` or a disappearing message: no message text), and a chat without a sent flag is
  listed at most once per session for its acceptance (kept in session memory). It drops an answer that comes after the
  session ended, and drops the notification when the core answers `false` (nothing to notify
  for: deleted or gone meanwhile, ours, no reaction left; `null` is the fixed text); it posts `incoming {convId, msgId, title?, body?}` (bounded: title 1024,
  body 4096 UTF-16 units; the core cuts at a character boundary, DIFFERS: Desktop does not
  cut). The core's `reactionNotify` now names our message (`messageId`, never the reactor).
  The shell enforces the setting again on every text (`count`: the fixed text; `name`: the
  title and "New Message"; `message`: both), so nothing the setting does not allow reaches the
  OS. The text lives in the shell's notifier memory only until it is shown, replaced, taken
  back or the session ends (`clear()` on lock drops it).
- **Never shown:** spoiler text (each spoiler becomes `■■■■`; DIFFERS: the ranges are applied
  to the stored body before trimming, so a spoiler always covers its own text, where Desktop
  applies untrimmed offsets to the trimmed body); a view-once message's text (stored as its
  marker, with or without the real caption: always `📎 Media Message`, DIFFERS: signal-web
  keeps no media type); a disappearing message's text (always `New Message`, DIFFERS: Desktop
  only on Windows and old macOS; a browser cannot tell, and the OS may keep it past the
  timer); a message request's text (`Message Request`; accepted as for read receipts, 6.7:
  Desktop's rule, 7.1, `receive::conversation_accepted`); quotes; anything of our own messages.
- **Acceptance.** Desktop's rule (7.1), read from the acceptance record. Where nothing has
  stored a chat's state (no message-request response, profile sharing or adder), it is decided by
  what remains: a group we never posted in, with messages and no known trusted adder, shows
  `Message Request` as its body.
- **Not applicable:** stickers (signal-web stores no sticker-only message), gift badges,
  payments, polls, calls, group updates, story replies, end-session and incoming-error
  messages (none notify here); Desktop's all-attachments-too-big text
  (`icu:message--attachmentTooBig--one`, L378-386 of `getNotificationDataForMessage`):
  signal-web stores no too-big attachment.
- **Emoji, DIFFERS:** always shown (Desktop drops it on Linux, L79-87). Linux markup escaping
  (`filterNotificationBody`, L621-626) is not applied: the browser passes the body as text
  (UNVERIFIED for every Linux notification daemon).
- **Take-back:** a message deleted for everyone (`messages` update with `deleted`) or removed
  (`messageRemoved`) closes its shown notification or drops it if pending (Desktop's
  `removeBy`). A reaction removed later is still not taken back (5.11).
- **Body without content:** Desktop's `icu:newMessage`, `New Message`, verbatim (the shell's
  `NOTIFY_BODY` and the core's `NEW_MESSAGE`).
- **UI, DIFFERS** (Desktop: the "Show" dropdown under the switch; owner ruling 2026-12-22):
  one bell button in the chats header, no dropdown. A click cycles off → No name or content →
  Name only → Name, content, and actions → off; turning on always starts at `count`
  (`setNotifyContent count`, then `setNotify on`; the worker switches on only once that content
  is stored, not at all if storing it failed), and turning off leaves the stored content. A
  declined switch-on ("Not now", cooldown, denied, unsupported) has still stored `count`.
  Each state has its own icon, a hover text (also the `aria-label`) that says what the mode does
  and that the OS can see and store what is shown, and the accent colour when on. After a click
  that changed the state the same text shows for 2 s in a `role="status"` line overlaid under
  the header buttons, letting clicks through (touch has no hover). Not optimistic (the bell shows what the shell last
  reported); clicks are ignored until the session's first report and then until the click's
  answers are in (answers carry no request id, so an unrelated report of the same kind can end
  that wait early; the bell still shows only what was reported). The renderer sends only the value, parsed strictly at every
  hop (`count` / `name` / `message`). Choosing one applies it, with no warning dialog (same as
  Desktop): what the OS is shown is the user's choice, and "No name or content" is the private
  one (owner ruling 2026-12-22).

### 6.14 Emoji: the `:shortcode` completion and the emoji picker (startup speed, Task 5)

Owner 2026-12-22 13:57: "I'm missing the signal desktop way of writing emojis with :something
and a picker". Desktop (Signal-Desktop 8.42.0-alpha.1 checkout, commit 2ad75a9;
`ts/quill/emoji/completion.dom.tsx`, `ts/components/CompositionInput.dom.tsx`,
`ts/components/CompositionArea.dom.tsx`, `ts/components/fun/*`,
`ts/components/conversation/ReactionPicker.dom.tsx`, `packages/emoji/src/*`,
`ts/state/ducks/emojis.dom.ts`, `ts/state/selectors/items.dom.ts`; strings in 6.9).

**Data.**
- **CONFIRMED** Desktop's names, emoticons, categories and skin tones come from the same file as
  the table (`packages/emoji/scripts/generateEmojiData.mts` L185-243): `shortName` =
  `short_name`, `shortNameAlts` = the other `short_names`, `emoticon` = `text`, `emoticonAlts` =
  the other `texts`, `skinTones` = the five one-tone variants (`skin_variations[t] ??
  skin_variations[t-t]`), categories in the `categories` object's order (L146-155:
  Smileys & People (Smileys & Emotion and People & Body merged), Animals & Nature, Food & Drink,
  Travel & Places, Activities, Objects, Symbols, Flags), each in `sort_order`. A parent's default
  rank is its position in that order (`_internal/emojiData.std.ts` L37-45).
- **signal-web:** `core/tools/gen_emoji.py --table` / `--names` write `ui/src/emoji-table.ts`
  (each parent's code points and its tone templates; the generator asserts that they expand to
  exactly the core's variants) and `ui/src/renderer/emoji-names.ts` from the pinned datasource
  (commit `457ad4f7a09699ec940b149c8f4e76382bb0aadf`, SHA-256 `0f4bf05a…747be3`, checked first),
  ASCII only, deterministic (a UI test runs the generator twice and compares with the checked-in
  files when `EMOJI_DATASOURCE` points at the file; skipped otherwise, as in CI, which has no
  Desktop checkout: a release check, `ui/README.md`). Static data in the signed bundle; nothing
  is fetched. The table module is shared by the shell, the worker and the renderer (protocol
  checks); the names are inlined in the renderer only. Size added to the shipped UI files
  (measured on the built `ui/build`, against 17f88ac): +145 KB raw, +40 KB gzip, +31 KB brotli
  (the renderer bundle +112 KB / +31 KB / +24 KB of that).
- **DIFFERS, localized names:** Desktop also loads `emoji-index-<locale>.json` (tags and ranks)
  as an optional downloaded resource (`ts/services/localizedEmojiListLoader.dom.ts` L6-17,
  `ts/windows/context.sandbox.ts` L81-95, `getOptionalResourceData`); without it Desktop uses
  the datasource's names (`_internal/emojiLocale.std.ts` L117-127). signal-web fetches nothing:
  the datasource's English names always.
- **DIFFERS, rendering:** Desktop draws emoji from its Apple image sprites (`FunStaticEmoji`);
  signal-web shows them as text in the system's emoji font. No sprite is bundled.

**Search** (`packages/emoji/src/EmojiSearch.std.ts` L84-142, `_internal/completion.std.ts` L5-36).
- **CONFIRMED** The query is trimmed; empty gives nothing. Names are compared lower-cased, with
  `/(?<!^)[\s,_-]+/g` as a space, and also without diacritics (NFD, `\p{Diacritic}` removed). The
  score (lower first, a stable sort): the primary name starts with the query (with diacritics,
  `1 - q/len`), the same without diacritics (`2 - …`), another name starts with it (`3 - …`,
  `4 - …`), else Fuse's match of the names and emoticons (`4 + score + rank/size`; threshold 0.2,
  exact under two characters). The picker shows up to 200 results (L86).
- **DIFFERS:** no Fuse.js: the last tier is "the query occurs in a name or an emoticon" (at its
  start for a one-character query), ordered by rank. No typo tolerance.

**`:shortcode` completion** (`quill/emoji/completion.dom.tsx`).
- **CONFIRMED trigger** (L140-217): the text before the caret matches
  `(?<=^|\s):([-+0-9\p{Alpha}_]*)(:?)$` (Unicode, case ignored): ":" at the start or after
  white space. A closing ":" (or ":" typed now: the key bindings L82-96) on a name that is some
  emoji's **primary** short name (`Emoji.matchShortName`, `Emoji.std.ts` L92-99: the primary
  name only, so `:thumbsup:` is not 👍) replaces ":name:" (or ":name", the typed ":" not
  inserted) by the emoji in the default skin tone, no space after it (L165-177, L259-296). The
  caret inside ":na|me:" with the rest matching `^([-+0-9\p{Alpha}_]*):` does the same for the
  whole token (L182-196). Otherwise **two or more** name characters (L198-201) show up to **10**
  results (`EmojiSearch.search(leftTokenText, 10)`, L203), keeping the selected index where it
  fits (L207).
- **CONFIRMED keys:** ArrowUp / ArrowDown move the selection, wrapping (L69-80, L117-120);
  ArrowLeft / ArrowRight close the list (L79-81); Enter (no Shift) and Tab pick
  (`CompositionInput.dom.tsx` L503-533, L535-559: the emoji list before the mention list);
  Escape closes it (L561-585); any other caret move closes it (L135-138). A click on a result
  picks it (L394-397).
- **CONFIRMED insertion** (`completeEmoji`, L228-257): ":token" before the caret is replaced by
  the selected result in the default skin tone **and a space**, the caret after the space. Every
  insertion counts as a use for the recents (`onSelectEmoji`, L291-293).
- **CONFIRMED list:** a `listbox` of `option` rows (L374-413), each the emoji (presentation) and
  `:label:` (`Emoji.getCompletionLabel`: the short name lower-cased, separators as `_`); the
  editor keeps focus and points at the selected option (`setActiveCompletionOption`).
- **signal-web:** the same rules on the textarea (`renderer/emoji.ts` `emojiAction`,
  `completionRange`; `main.ts` `emojiKey`); the replacement goes through `Mentions.replace`, so
  mention ranges after it move by the emoji's UTF-16 length, one it touches becomes plain text,
  and an edit's kept ranges (`keep: [{start, from}]`) follow. **DIFFERS:** no 100 ms debounce
  (L98-104): the list follows each `input` event; a caret move closes it when the caret leaves
  the place the list was made for (`selectionchange`), and on click, Home, End, PageUp, PageDown
  and blur.

**Picker** (`components/fun/panels/FunPanelEmojis.dom.tsx`; `FunEmojiPicker.dom.tsx`;
`FunPicker.dom.tsx`; `base/FunPopover.dom.tsx`; `base/FunGrid.dom.tsx`;
`keyboard/GridKeyboardDelegate.dom.tsx`).
- **CONFIRMED layout:** a search field (autofocused, `base/FunSearch.dom.tsx` L35-56), the
  category bar (a single-select listbox, hidden while searching, L357-435), then the sections:
  This Message (only for a message's reactions), Recently Used (if any), then
  `FunEmojisSectionOrder` (`constants.dom.tsx` L66-79: Smileys & People, Animals & Nature, Food &
  Drink, **Activities, Travel & Places**, Objects, Symbols, Flags). A search shows one section,
  Search Results, or "No emoji found 🙁" (L443-454). The initial bar entry is Recently Used when
  there are recents, else Smileys & People (L131-143); a bar entry clears the search and scrolls
  to its section (L276-287); scrolling and keyboard focus move the bar's selection (L289-306).
  The scroll rule is `FunScroller.dom.tsx` L64-96: an IntersectionObserver on the sections with
  root margin -20 px (the section gap, L108) top and bottom; the bar shows the section that
  entered that view last (the first of those entering together), reported only when it changes.
  signal-web measures the same on each scroll event. The grid is 8 x 40 px in a 352 px panel,
  with a thin, stable scrollbar gutter (`FunConstants.scss` L10, `FunScroller.scss` L58-59);
  signal-web's 44 px cells make the picker as wide as 8 x 44 px plus that gutter (nothing
  overflows or is clipped above ~420 px of window; below that the body scrolls sideways and a key
  move also brings the focused cell fully into view horizontally, which Desktop's always-fitting
  panel never needs), and the bar keeps its height (no shrinking). The bar has no scrollbar and the
  wheel scrolls it sideways by deltaX + deltaY (`FunSubNav.scss` L81, `FunSubNav.dom.tsx` L72-83);
  the selected entry is scrolled into view inline "nearest" within the 100 px scroll padding
  (L230-240, `FunSubNav.scss` L82), done on the bar alone (`nav.scrollTo`), behavior `smooth` as
  Desktop's (`instant` under `prefers-reduced-motion: reduce`), at CSSOM's "nearest" position for
  the padding-inset region, which matches Chrome's `scrollIntoView` also on a bar narrower than
  the padding (measured in headless Chrome at 120 to 300 px).
  Recents and This Message do not change while the picker is open (L182-184). 8 columns
  (L104). Each section is its own `grid` labelled by its title (`FunGrid.dom.tsx` L197-215),
  `row`s and `gridcell`s with their indexes; the tab stops are the focused cell, else each
  section's first cell (L552-555). A cell is a button named by the short name, with a `:label:`
  tooltip (L673-700). The popover is labelled by the button that opened it (`FunPopover.dom.tsx` L80-84)
  and Escape closes it without reaching the composer (L66-69).
- **CONFIRMED keys** (`keyboard/FunKeyboard.dom.tsx` L137-148, `GridKeyboardDelegate.dom.tsx`
  L76-256): ArrowLeft / ArrowRight the previous / next cell in reading order across rows and
  sections; ArrowUp / ArrowDown the same column in the previous / next row, else in the
  previous section's last / next section's first row with that column; Home / End the row's
  first / last; Ctrl(Cmd)+Home / End the first / last cell; PageUp / PageDown by a viewport.
- **CONFIRMED pick** (L308-318, L619-633): the picked emoji goes to the caller and counts as a
  use. The composer's picker stays open after a click (`FunPicker.dom.tsx` L146-151,
  `closeOnSelect={false}`) and closes after a keyboard pick without Ctrl/Cmd; then the composer
  is focused (`CompositionArea.dom.tsx` L706-714). It inserts at the selection it had (replacing
  it), the caret after the emoji, no space (`CompositionInput.dom.tsx` L317-341).
- **signal-web:** `renderer/picker.ts`, opened by the composer's button (`icu:FunButton__Label--EmojiPicker`)
  in a modal overlay (the rest inert, Tab kept inside, Escape or a click on the backdrop close
  it, focus back in the composer; **DIFFERS:** Desktop's FunPopover is a popover anchored at its
  button (`FunPopover.dom.tsx` L80-101), not a full-window overlay; ours is centred low on the
  screen like the other renderer dialogs, which are rebuilt with the message list and have no
  anchor to keep), inserting at the selection the composer had when it opened,
  then after each inserted emoji, through `Mentions.replace` as above. 44 px targets
  (Desktop 40 px), the focus ring `--accent`, colours from the measured palette pairs; the only
  motion (a 120 ms hover fade) is off under `prefers-reduced-motion`. PageUp / PageDown follow
  Desktop's `onPageUp` / `onPageDown` (`GridKeyboardDelegate.dom.tsx` L158-210) on the real layout:
  from the scroll position, in pixels (section headers count), with its 25% margin (L16) and 20 px
  scroll paddings (`useFunVirtualGrid.dom.tsx` L455-456). A cell not within 25% of the viewport's
  bottom (top) first goes to the last (first) cell of its column in the viewport; one already near
  that edge moves a viewport on (back), in the same column, across sections. Every key move
  (arrows, Home/End, pages) focuses the cell without the browser's scrolling and then scrolls as
  Desktop's `scrollToState` (`GridKeyboardDelegate.dom.tsx` L53-58: `scrollToIndex`, align
  "auto", the 20 px paddings): a row past the bottom edge ends 20 px above it, one past the top
  starts 20 px below it, a row in view does not scroll; so pages stay whole. **DIFFERS:** no
  virtualisation (all ~1,900 cells are built; `content-visibility` was tried and removed: a
  skipped section's placeholder height made PageUp jump categories in Chrome); the bar shows an emoji per entry where Desktop draws icons (hidden from screen
  readers; the entries are named by Desktop's labels); no sticker or GIF tabs (and so the composer's button is the emoji
  picker's, not the Fun picker's); no "Customize reactions" button (signal-web stores no
  preferred reactions, 6.6); the search field takes at most 64 characters.

**Skin tones.**
- **CONFIRMED default:** `emojiSkinToneDefault` is unset (`null`) until chosen
  (`state/selectors/items.dom.ts` L118-121); the completion and the picker use it, `None` while
  unset (completion L266, FunPanelEmojis L199). Choosing a tone stores it
  (`state/ducks/items.preload.ts` L95-99).
- **CONFIRMED per emoji:** with no default, a click on an emoji that has skin tones opens its
  tone list ("Select skin tone for {emojiName}", six options from None to Dark) instead of
  picking (L619-627); a long press or a right click opens it too (L635-650). Picking a tone there
  **sets the default** and picks that variant, closing the picker (L652-663). The Smileys &
  People header's "Change Skin Tone Preference" opens "Choose your default skintone" with ✋ in
  each tone (L775-810): it sets the default only. There is no separate per-emoji memory.
- **signal-web:** the same, but the long-press hint (`aria-description`) is set only on cells
  with skin tones (DIFFERS: Desktop sets it on every cell, where a long press on an emoji without
  tones does nothing, L635-639, so the hint would announce an action that is not there); a click
  outside an open tone list or Escape closes it (focus back on
  what opened it). Long press is the browser's `contextmenu` (touch browsers raise it on a long
  press; UNVERIFIED on every browser).

**Recents.**
- **CONFIRMED** (`state/ducks/emojis.dom.ts` L38-85, `services/recentEmojisLoader.dom.ts` L10,
  `sql/Server.node.ts` L8010-8033): every use stores the emoji's **parent** with the time; the
  list is the most recent first, each once, **32** at most; the reducer moves a used parent to
  the front.
- **signal-web:** the vault record `settings/emoji` (`EmojiRecord::V1`, beside
  `settings/notify`): `Option<SkinTone>` and at most 32 parents, most recent first, each once.
  `Client::use_emoji` (any emoji of the table; its parent goes first), `set_emoji_skin_tone`,
  `get_emoji_prefs`, and `update_emoji` (several uses in order and a tone as one write); wasm
  `useEmoji` / `setEmojiSkinTone` / `updateEmoji` / `getEmojiPrefs` answer JSON
  `{skinTone, recents}`. Bounds are strict on read and write; a recent that is no parent of the
  table is an error on write and left out on read (as reactions, 5.2); a record that does not
  decode reads as none and the next write replaces it. Protocol: `useEmoji {emoji}` and
  `setSkinTone {tone: 0..5}` (renderer -> shell -> worker, chats screen only, strictly parsed)
  and `emojiPrefs {skinTone: null | 0..5, recents}` (worker -> shell -> renderer, recents parents
  of the table, each once, at most 32). The worker reads the record at unlock, posts it with the
  other settings and writes at most once per 250 ms (`EMOJI_WRITE_MS`): the uses of a window,
  in order and each once (at most 32), and its newest tone go as one `updateEmoji`, one at a
  time; at most 32 writes wait for it (the cap is on writes waiting, not per session); the shell keeps the last report for a remount and
  forgets it on lock; the renderer holds it in memory only and drops it on lock. **DIFFERS:** no
  use time is stored (the order is the record).

**Reactions.**
- **CONFIRMED** (`ReactionPicker.dom.tsx` L79-84, L89-143): after the six, the last slot is
  either our current reaction when it is not one of them (its title "Remove reaction") or "More"
  (`icu:Reactions--more`), which opens the emoji picker with `closeOnSelect` and This Message
  (the message's reactions by variant, `TimelineMessage.dom.tsx` L310-316); a pick reacts with it
  (picking ours takes it back, 6.6). Escape closes only the emoji picker while it is open
  (L55-67).
- **signal-web:** the same; the emoji picker takes the reaction picker's place in its overlay and
  Escape brings the six back. A pick also counts as a use.

### 6.15 Saving attachments to disk (startup speed, Task 7)

Owner 2026-12-22 17:01: "All media and files send/received should be exportable - download to
disk". Desktop: Signal-Desktop 8.42.0-alpha.1 checkout (commit 2ad75a9); strings in 6.9.

**Desktop's entry points.**
- **CONFIRMED** The message menu's `icu:MessageContextMenu__download` "Download" is its first
  entry (`MessageContextMenu.dom.tsx` L77-82), shown with `shouldShowAdditional` (a narrow
  window or an overflowing body, `TimelineMessage.dom.tsx` L247-248); otherwise the same action
  is the hover button named `icu:downloadAttachment` (L617-627). Both call
  `openGenericAttachment` (L203-241): one attachment goes to `saveAttachment` (a save dialog),
  several to `saveAttachments` (`state/ducks/conversations.preload.ts` L4189-4268): one folder
  dialog (`icu:SaveMultiDialog__title`, button `icu:save`, L4168-4180), then each file saved
  into it in order with a unique name (`util/attachments.preload.ts` L131-185).
- **CONFIRMED** The lightbox's save button (`Lightbox.dom.tsx` L754-761, `icu:save`) and
  `$mod+S` (L298-315) save the shown item (`handleSave`, L243-259); neither exists for
  view-once media.
- **CONFIRMED** What Desktop never saves: `canDownload` (`state/selectors/message.preload.ts`
  L2823-2848) is false for an incoming message of an unaccepted message request, a sticker,
  view-once (`isTapToView`) and a message whose attachments are not all on disk (still
  downloading, or not downloaded); `saveAttachmentFromMessage` refuses view-once again
  (`conversations.preload.ts` L4300-4303). A message deleted for everyone has no attachments
  left and an expired one is gone, so neither offers it. `saveAttachment` and
  `saveAttachments` refuse any file whose name `isFileDangerous`
  (`util/isFileDangerous.std.ts`: .exe, .bat, .js, .scr, ... with trailing dots or spaces) with
  the toast `icu:dangerousFileType` (L4130-4146, L4198-4213), nothing saved.

**signal-web.**
- Every tile has Save (`saveAttachment`); for a message with exactly one attachment the menu
  has Download first, whatever the chat may send; the viewer has Save and Ctrl/Cmd+S. Each
  saves one attachment. The renderer only asks: the shell checks the message is shown, refuses dangerous
  names (Desktop's regular expression, on the sender's name and on the sanitized one) with
  `icu:dangerousFileType`, fetches the bytes from the worker (`openAttachment`, purpose `save`)
  and asks in its own dialog, outside the renderer's iframe, with Save enabled after
  `LINK_OPEN_DELAY_MS`. The bytes and blob URLs never reach the renderer; names are sanitized
  (`saveFileName`).
- **DIFFERS:** Desktop's multi-attachment save (every attachment of a message, into one
  folder) does not exist: the menu of a message with several attachments has no Download, and
  each is saved from its tile or the viewer (owner ruling 2026-12-22: per-attachment saving
  only).
- One save at a time. A lock, a failure or opening another conversation wipes its bytes or
  drops it; a dropped save keeps its slot of `MAX_ATTACHMENTS_IN_FLIGHT` until the worker
  answers it, which tags an open's failure with its purpose so a keep's failure frees none, and
  echoes the shell's request number `seq` in every open's answer, so the answer of a dropped
  request never counts for a later request of the same key; keeps and unkeeps are counted the
  same way, at most `MAX_ATTACHMENTS_IN_FLIGHT`, until the worker's `keepDone`. After a notice
  closes, none opens again for `SAVE_NOTICE_COOLDOWN_MS` (1.5 s), so a renderer cannot keep
  one up.
- Our own sent attachments open like received ones: the kept copy, else our own CDN pointer,
  downloaded and decrypted (`Client::open_attachment`; core test
  `sent_attachment_can_be_saved`). A sync transcript from our phone stores the same pointer.
- **DIFFERS:** no folder or file choice (a browser saves to its downloads folder, and renames
  on a clash). A save's blob URL lives for `SAVE_REVOKE_MS` (1 s) after the click, and a lock
  revokes it at once. A browser may ask whether the site may download several files, or block
  later ones (Chrome's automatic-downloads setting; INFERRED, not testable here).
- **DIFFERS:** a file still in the send queue or uploading shows as the sending bubble, with
  no Save; one "Not sent" before its upload finished has no stored file (the core's placeholder
  has no locator, and the renderer's retry copy never goes to the shell, which saves only what
  the core decrypted), so its Save says "No longer available" (not the history import's "Not
  available in transferred history"). Desktop saves both from disk. The user picked that file
  from their own disk.
- **DIFFERS:** the view does not say whether a message came from the history import, so our
  own imported "Not sent" message with an unavailable attachment also reads "No longer
  available" (true, but not "Not available in transferred history").
- **DIFFERS:** "No longer available" also for a sent attachment not kept once the CDN no
  longer holds our upload ("gone"); Desktop keeps its own copy on disk. Keep (or the kept media
  cap) is the way to hold it.
- **DIFFERS:** saving does not ask the message-request state (7.1), so incoming messages of an
  unaccepted request are saveable here.
- **Same as Desktop:** view-once media (the core stores no pointers), stickers (not stored),
  quote thumbnails (not stored, section 4), tombstones and expired messages have nothing to save.

### 6.16 Note to Self (our own conversation)

Owner report 2026-12-28: our own conversation showed in the chat list as its shortened id
("ed83051d") with "Direct chat". Desktop: Signal-Desktop 8.42.0-alpha.1 (commit 2ad75a9);
`ts/components/...` and `_locales/en/messages.json` read from GitHub at that commit (they are
not in the local sparse checkout).

**Desktop.**
- **CONFIRMED** Which conversation: `isMe` (`ts/util/whatTypeOfConversation.dom.ts` L29-38),
  our own ACI (or our own number) on a direct conversation.
- **CONFIRMED** Its title is `icu:noteToSelf` "Note to Self" (`_locales/en/messages.json`
  L3371-3374) in place of the contact's title: the chat list row
  (`ts/components/conversationList/ConversationListItem.dom.tsx` L113-118), the contact and
  picker lists (`ContactListItem.dom.tsx` L89-93), the conversation header
  (`ts/components/conversation/ConversationHeader.dom.tsx` `HeaderInfoTitle` L93-100) and search
  (`searchableTitle`, `ts/util/getConversation.preload.ts` L262-264, searched by
  `ts/util/filterAndSortConversations.std.ts` L41; `ts/state/selectors/search.preload.ts`
  L104). `getTitle` itself (`ts/util/getTitle.dom.ts`) has no case for it.
- **CONFIRMED** The avatar: `noteToSelf` (`BaseConversationListItem.dom.tsx` L117, L191;
  header L552; `ContactListItem.dom.tsx` L255) draws the `module-Avatar__icon--note-to-self`
  icon (`ts/components/Avatar.dom.tsx` L225-233; `stylesheets/components/Avatar.scss` L96-120:
  `images/icons/v3/note/note.svg` as a mask at 62.5 % in the avatar's foreground colour on its
  colour), never our profile picture (`hasLocalImage = !noteToSelf && ...`, L167) and no badge
  (L304).
- **CONFIRMED** After the name an "official chat" badge, `OfficialChatInlineBadge` (a filled
  seal with a check, decorative: `label={null}`), in the list (`ContactName.dom.tsx` L104-109,
  for `isSignalConversation || isMe`) and the header (L93-100). The header's subtitle is
  `icu:ConversationHero--signal-official-chat-title` "Official chat" (`isOfficialChat`,
  L565-586; `messages.json` L5061-5064).
- **CONFIRMED** The row's second line is the last message preview as for any chat
  (ConversationListItem L132-230: blocked, message request, typing, draft, deleted, or the
  last message with its status icon; else `null`, with no Note to Self or "Official chat"
  case). An empty chat has no second line at all: `BaseConversationListItem.dom.tsx` L221-232
  renders the message line only for `messageText || isUnread`. Sorting is the same as for any
  chat.
- **CONFIRMED** Pickers and contact lists (`ContactListItem.dom.tsx`): the title "Note to
  Self" through `ContactName isMe`, so with the official-chat badge (L89-93); no About text for
  `isMe` (L104); the call, remove and block buttons hidden for it (L128-152); the
  `noteToSelf` avatar (L255). signal-web has no picker (no forward, no contact list).

**signal-web.**
- The core flags the conversation whose id is our ACI (`receive::is_note_to_self`, both ids
  parsed; never a group or a `PNI:` id; no account known: none) with `noteToSelf: true` and the
  title `names::NOTE_TO_SELF`, where every conversation the UI gets is titled
  (`receive::titled_with`; `own`, a required argument of `titled`, `list_titled_conversations`
  and `expiry::sweep_with`, from the session's receiver). Display only: never persisted, never
  read back (serde skip), the stored record byte for byte the same. Core tests
  `own_conversation_is_note_to_self`, `stored_conversation_record_never_carries_note_to_self`,
  `sweep_update_of_our_own_conversation_is_note_to_self`,
  `link_flow_end_to_end_with_fake_server`.
- `parseConversation` accepts `noteToSelf` only as exactly `true` and only on a direct chat;
  the renderer shows "Note to Self" for a flagged chat whatever its title (`conversationTitle`),
  in the row, the header, the reply bar's author fallback and the list search (which finds it as
  "note", not by its id).
- The avatar: our own notepad drawing (`noteIcon`, the line-icon style, white on the chat's
  colour, 62.5 % as Desktop), no initial, never our picture. The badge: our own drawing of the
  seal-check shape (`officialBadge`: ten rounded scallops in the accent colour, a white check),
  decorative. No Desktop asset is copied.
- **DIFFERS** signal-web shows no message previews; the row's second line of other chats is
  our kind stand-in ("Direct chat" / "Group"). Note to Self shows Desktop's empty-chat state
  instead: no second line, only the unread badge when there is one (render test
  `note_to_self_row_shows_desktops_title_icon_and_badge_never_the_id`). "Official chat" is
  only in the header, as Desktop.
- Our own picture is never asked for: the renderer leaves Note to Self out of its pictures
  request (open chat and rows), and the core drops our own ACI from any request
  (`Client::get_pictures`; tests `note_to_self_is_never_in_a_pictures_request`,
  `own_aci_is_never_a_picture`). Builds before 6.16 did ask for it (the chat was listed under
  our ACI, and our own contact record can carry a profile key), so a record of our own picture
  may be in the vault, counted against `TOTAL_BYTES` and never served: each connection deletes
  it before the picture worker starts (`forget_own_picture`; test
  `own_picture_from_an_earlier_build_is_dropped`). If signal-web ever shows our own picture
  (as Desktop's settings do), it must not be stored under our ACI in the `picture` namespace:
  each connection would delete it.
- An unread badge alone on Note to Self's second line keeps to the right edge, lined up with
  the other rows' badges (e2e `note_to_self_unread_badge_lines_up_with_the_others`).
- Notifications are unchanged (`core/src/notify.rs` and the notifier do not use the
  conversation's title or flag); a quote of our own message is "You" as before (`names::YOU`).

---

## 7. Message acceptance (message requests)

Desktop = 2ad75a9 (2026-12-17); research: `acceptance-research-2026-12-23.md` §4.

### 7.1 When a chat counts as accepted

- **The rule, CONFIRMED** (`util/isConversationAccepted.dom.ts` L21-122), in this order:
  Note to Self: accepted. `removalStage` set: not accepted. Message request response ACCEPT:
  accepted. Otherwise any of: a trusted direct contact (system contact or profile sharing); a
  group whose `addedBy` is a trusted contact (ourselves, a system contact or profile sharing);
  a message of ours in it; an empty direct chat; an empty group with profile sharing. For a group
  that is not empty, profile sharing alone does not count. signal-web: `accept::desktop_rule`,
  from the record `accept/<chat>` (`accept::Acceptance`).
- **The adder's trust is checked when asked, CONFIRMED** (same file, L103-122): the adder is
  stored, not the verdict, so it follows later changes.
- **DIFFERS: no "requested to join" input** (`hasRequestedToJoin`, L49-55). A requesting member
  gets 403 on `GET /v2/groups`, so the group state cannot show it.
- **INFERRED: `messageCountBeforeMessageRequests` is 0** (L58-60): a legacy migration counter
  that the checked-out Desktop only resets.
- **DIFFERS (place only): "empty"** (`messageCount === 0`) is: no conversation record, no
  message time (`last_ts == 0`), or deleted on the phone (`cleared`). No listing is done, so a
  chat whose messages are all gone otherwise counts as not empty.
- **signal-web:** an acceptance record that does not decode counts as not accepted.
- **No read receipts held back for a later ACCEPT, CONFIRMED.** Desktop sends receipts on ACCEPT
  only for a local action (`handleReadAndDownloadAttachments({ isLocalAction })`,
  `models/conversations.preload.ts` L2499-2521, called at L2747; `isLocalAction = source ===
  LOCAL`, L2611). A synced or storage ACCEPT sends none. signal-web has no local accept, so it
  holds none; reads in a chat accepted later get receipts as usual.

### 7.2 Message request responses, block lists and the blocked drop

- **The response, CONFIRMED** (`textsecure/MessageReceiver.preload.ts` L3330-3375): the thread
  is `threadAciBinary`, else `threadAci`, or `groupId` (the zkgroup group identifier). A
  `groupId` that is set and not 32 bytes drops the message.
- **What each type does, CONFIRMED** (`models/conversations.preload.ts` L2682-2821, for a
  synced action): the type is always recorded. ACCEPT unblocks (the ACI and its stored number,
  or the group), restores a removed contact (not from storage) and turns profile sharing on.
  BLOCK blocks and turns profile sharing off; DELETE turns it off and deletes the local
  history; BLOCK_AND_DELETE does both; SPAM marks reported; BLOCK_AND_SPAM blocks, turns
  profile sharing off (every block does, L2707-2712) and marks reported. Nothing is sent and no
  group is left. signal-web: `accept::apply_response`; the history is deleted as in 7.3.
- **A group not known yet:** Desktop drops the response (`MessageRequests.dom.ts` L62-67).
  **DIFFERS:** signal-web keeps it as `accept/gid:<hex identifier>` and moves it to the group's
  record when a message, a refresh, the archive or the `groupidx` backfill makes the group known
  (`accept::adopt_pending`). Of a record already there and the pending one, the one from the
  phone's live data wins; when both are, the pending one; when neither is, the one already
  there. A `wiped` of either is kept. This keeps Desktop's order (the last writer wins): storage
  writes only the `g:` id and deletes the group's pending record when it does (keeping its
  `wiped`), so a pending record that is still there came after the last storage sync.
- **DIFFERS: a `groupId` of an unknown group does not fall back to `threadAci`** (Desktop does,
  `messageModifiers/MessageRequests.dom.ts` L50-60): the response is about the group and is kept
  for it as above, so it must not be applied to a contact's chat. The thread ACI counts only
  without a `groupId`.
- **DIFFERS: a block by response adds the ACI or group only**, not the contact's phone number
  (`block`, L1062-1066, adds it too). Numbers come from the Blocked sync.
- **Blocked sync, CONFIRMED** (`MessageReceiver.preload.ts` L4091-4420): the timed fields when
  any is set or no legacy one is; else `numbers`, `acisBinary` (else `acis`) and `groupIds`,
  where kept entries keep their times and ACIs stay if neither ACI field is set. A new ACI or
  group gets BLOCK, a removed one ACCEPT; then the lists are replaced. Group ids that are not
  32 bytes are skipped. Note to Self is never blocked (`block`, L1019).
- **DIFFERS (plan-mandated): a number added or removed gets no BLOCK or ACCEPT.** Desktop also
  applies them to that number's chat (L4135-4163, legacy L4344-4349); signal-web only replaces
  the number list, so a chat blocked and unblocked by number alone keeps its acceptance record.
- **signal-web:** each list holds at most 4096 entries, the oldest (by `blockedAt`, none
  counting as oldest) going first. Unreadable block lists count as empty, and the next Blocked
  sync replaces them.
- **The drop, CONFIRMED** (`MessageReceiver.preload.ts` L1653-1661, L2268-2271, L2446-2451,
  L2572-2577): after decryption, everything from a blocked sender (by ACI or stored number),
  and messages and edits of a blocked group, are dropped: no message, notification or receipt.
  Our own transcripts are kept.
- **A blocked sender's sender key distribution is still processed, CONFIRMED** (L1554-1570,
  inside decryption, before the drop).
- **A blocked sender's server delivery receipt is still applied, CONFIRMED** (L1475-1481,
  dispatched before decryption; `background.preload.ts` L4170-4215 asks no block list).
- **No read receipt to a blocked sender, CONFIRMED** (`util/sendReceipts.preload.ts`,
  `shouldSendToDirectConversation`), asked when the send job runs (L107-113): signal-web asks
  when it queues the receipt and again when it sends it, so one queued before the block is
  dropped.

### 7.3 A chat deleted on the phone; hidden chats

- **DELETE wipes the local history, CONFIRMED** (`models/conversations.preload.ts` L2709-2712,
  `destroyMessages({ source: 'message-request' })` L5810-5876): every message goes, and the
  conversation's `GENERIC_CLEANUP_FIELDS` are cleared (`util/cleanup.preload.ts` L358-400:
  `messageCount`, `sentMessageCount`, `unreadCount`, `active_at` among them). A group's state is
  kept (its own cleanup fields only for a group we left). signal-web
  (`Receiver::wipe_history`, in the sync message's commit): each message with its media, kept
  chunks, keep-queue, media, edit, quote and expiry entries (as the sweep removes one), its
  `sentin` flag (`sentMessageCount`) with the session's remembered "we sent" answer of a chat
  that has none stored, its queued actions (reactions, edits, deletes, read receipts); the conversation record stays with `unread` 0 and `last_ts` 0, and its acceptance
  record gets `cleared` (counts as empty, 7.1 R5) and `wiped` (for good; see the import below).
  The stored group is untouched.
- **Nothing queued for the chat is sent afterwards, INFERRED** (Desktop's queued jobs find their
  messages gone). **DIFFERS:** a send or retry already running is not cancelled; what it stores
  afterwards is a new message (R7).
- **The chat leaves the list until its next message, CONFIRMED** (`active_at` cleared above; the
  left pane lists chats with `active_at`, `state/selectors/conversations.dom.ts` L485-489). A new
  message, incoming or ours, brings it back (`cleared` goes). signal-web: the core marks it
  `hidden` where the UI gets it, `conversations()` leaves it out, and the worker turns it into a
  `conversationRemoved` for the renderer (only for a chat posted to it this session; the shell
  forwards it only for a known one), which never sees the flag.
- **The open chat stays open, CONFIRMED** (L2714-2721: only a local action closes it): the
  renderer empties its timeline and keeps its header and composer.
- **A removed (hidden) contact stays listed, CONFIRMED.** `removeContact`
  (`models/conversations.preload.ts` L1130-1188, from the storage service's `hidden`, research
  §1.5-1.6) sets `removalStage` `justNotification` and turns profile sharing off; it deletes
  nothing and leaves `active_at`. The left pane (`_getLeftPaneLists`,
  `state/selectors/conversations.dom.ts` L448-500) asks only `activeAt`; `removalStage` filters
  only the compose and search lists (L724, L739). So the stage affects acceptance only (7.1):
  signal-web's `hidden` is `cleared` alone. The first incoming message makes it
  `messageRequest` (L1634-1643, CONFIRMED); our own message does not change the stage (Desktop
  checks `isIncoming`).
- **DIFFERS: a shown notification of the deleted chat is taken back** (Desktop leaves it until
  read); the notifier closes it and drops a pending one.
- **DIFFERS: drafts are kept.** Desktop clears the draft fields (`GENERIC_CLEANUP_FIELDS`
  `draft*`, `safeCleanupDraftFiles` L5846); the renderer keeps the open chat's composer text
  (drafts of other chats are cleared on a chat switch anyway).
- **The history archive never brings a deleted chat back, CONFIRMED** (Desktop imports the
  link-and-sync backup before it processes any queued envelope, `background.preload.ts`
  L2023-2031: step 4 `maybeDownloadAndImportBackup`, step 5 `startProcessingQueue`; so a DELETE
  always wipes the imported history). signal-web: the wipe marks the acceptance record `wiped`,
  which nothing clears (not a new message, not an ACCEPT; an adopted group identifier's wipe is
  kept). Chat items of a `wiped` chat are skipped and counted with the expired items, also when
  the DELETE lands while their batch is staged (asked again under the persist lock; the staged
  items move from `messages` to `skipped_expired`).

### 7.4 The storage service reader

Research §1.1-§1.5, §1.8; signal-web: `core/src/storage_service/` (`keys`, `http`, `records`),
proto `core/proto/SignalStorage.proto` (package `signalstorage`, a trimmed copy). The reader's
one write, the pin list, is §7.9.

- **Credentials, CONFIRMED** (`textsecure/WebAPI.preload.ts` L857, L1468-1471, L2067-2075):
  `GET /v1/storage/auth` on the chat service answers JSON `{username, password}`; the storage
  calls use `Basic base64(username:password)` and never the chat credentials (L1833-1849).
  Desktop fetches them every sync (`services/storage.preload.ts` L1630). signal-web: fresh per
  sync, memory only, zeroized (`http::Credentials`). **INFERRED:** a username with `:` or an
  empty field is rejected (Basic auth could not carry it).
- **Host and headers, CONFIRMED** (`config/production.json` L3; WebAPI.preload.ts L2219-2262):
  `storage.signal.org`, `application/x-protobuf` for all its calls. signal-web sends it as
  `Content-Type` and `Accept`, one TLS connection per call with `Connection: close`, and the
  timeouts of the group state fetch.
- **`x-signal-timestamp` is required, CONFIRMED** (WebAPI.preload.ts L544-567): an answer from
  the storage host with a status below 500 and without it is dropped (a CDN in front may answer
  403 by itself). Desktop applies it to every `storageUrl` request, the group calls included.
  signal-web: one shared call for the host (`net::storage_host::call`) used by the storage
  reader and the group state fetch: `Network("storage: no timestamp")` /
  `Network("group state: no timestamp")`.
- **Manifest, CONFIRMED** (WebAPI.preload.ts L2219-2245; storage.preload.ts L1652-1666):
  `GET /v1/storage/manifest` for the latest, `.../version/{v}` for one newer than `v`; 204 = no
  newer one. **DIFFERS: 404** (no manifest): Desktop creates and uploads one; signal-web does
  nothing (`ManifestAnswer::NoManifest`): it never creates a manifest, and a pin from
  signal-web is refused without one (§7.9).
- **Version check, CONFIRMED** (storage.preload.ts L2940-2953): a version `<=` the local one is
  rejected, except 0/0 (`ManifestError::Stale`). **INFERRED:** a plaintext `ManifestRecord`
  whose version differs from the answer's, or listing more than 50 000 identifiers, is
  `Malformed`.
- **Key chain, CONFIRMED** (`Crypto.node.ts` L224-271): storage key = HMAC-SHA256(master,
  "Storage Service Encryption"); manifest key = HMAC(storage key, "Manifest_" ‖ decimal
  version); item key = HKDF-SHA256(recordIkm, no salt, "20240801_SIGNAL_STORAGE_SERVICE_ITEM_"
  ‖ raw id) when the manifest's `recordIkm` is not empty (storage.preload.ts L2056-2060), else
  HMAC(storage key, "Item_" ‖ padded standard base64(raw id)). Master key from an AEP:
  HKDF-SHA256(AEP, no salt, "20240801_SIGNAL_SVR_MASTER_KEY") (libsignal account-keys lib.rs
  L45-51), only for exactly 64 of `[0-9a-z]` (L174-195). Checked against libsignal
  (`SvrKey::derive_storage_service_key`, `AccountEntropyPool::derive_svr_key`, the
  `[0x2a; 32]` known answer) and against an independent node:crypto generator
  (`scripts/storage-vectors.mjs`).
- **Opening, CONFIRMED** (`decryptProfile`, Crypto.node.ts L628-650): AES-256-GCM, value =
  iv(12) ‖ ct ‖ tag(16), at least 29 bytes.
- **Records read, signal-web choice (DIFFERS: Desktop reads and merges every record type,
  the whole ACCOUNT record included):** CONTACT and GROUPV2 identifiers are read, and the first
  ACCOUNT identifier (a manifest has one), for the pinned chats (7.8) and the typing indicators
  setting (11.3) only: of `AccountRecord` the trimmed proto declares only `typingIndicators` (8,
  Desktop `protos/SignalStorage.proto` L280) and `pinnedConversations` (14), so the profile
  key, payment entropy, e164 and every other account field are skipped by prost and never
  become fields in memory. A pin job (§7.9) also reads the ACCOUNT record of the latest
  manifest by itself, as raw `StorageRecord` bytes that it rewrites at the wire level (only
  `pinnedConversations` changes); those bytes are `Zeroizing` and dropped after the write.
- **Reading, CONFIRMED** (research §1.5): `PUT /v1/storage/read` takes at most
  2500 keys (`storageConstants.std.ts` L4-5). A requested key without an item is no error
  (L2474-2542). The whole batch fails, in Desktop's order (storage.preload.ts L2481-2525): an
  item without key or value, or that does not open, is `CannotDecryptError` (signal-web
  `ItemsError::Undecryptable`, which asks the phone for keys, §1.8); one that opens but was not
  requested is a plain `Error` (L2510-2518: the sync fails, no keys asked for; signal-web
  `ItemsError::Unrequested`).
- **Contacts, CONFIRMED** (`storageRecordOps.preload.ts` L1567-1606): `aciBinary` is preferred
  to `aci`; a record with our own id or a reserved one (`types/ReservedConversations.std.ts`
  L6-21) is dropped. So is one whose ACI fails `isAciString` (L1592-1594) = `isValidUuid`
  (`util/isAciString.std.ts` L7-9, `util/isValidUuid.std.ts` L4-19): accepted are version 4
  or 7 with variant 8-b, in any case, and the zero UUID; a binary ACI is turned into its string
  first (`util/ServiceId.node.ts` L66-73), so the same holds for it. **DIFFERS (ruling R10):**
  a contact without an ACI (PNI only) is skipped, as blocks and acceptance are by ACI. Groups
  without a 32-byte master key are dropped (L1442-1444).
- **DIFFERS: a record whose authenticated plaintext does not decode** is skipped; Desktop's
  `StorageRecord.decode` throws and fails the sync, which would fail every later sync too.
- **Trimmed proto, INFERRED:** fields not declared (profile and identity keys, names, notes)
  are skipped by prost while decoding and never become fields in memory. Residual: prost
  decodes a declared `bytes` field through a temporary `Bytes` that is freed unwiped, so one
  copy of a group master key (of a group record or of a pinned group) and of `recordIkm` per
  decode is left in freed memory.
- **The keys of a `Keys` sync** are stored in `client/account-keys` (`KeysRecord::V1`,
  ruling R4) and override the provisioned ones; a record with neither key means no key
  (Desktop removes it). **INFERRED:** a record that does not decode also means no key (so the
  phone is asked again), never the provisioned keys.

### 7.5 The storage sync: when, how it applies, Keys and backoff

Research §1.6-§1.8; signal-web: `core/src/storage_service/sync.rs`, `accept::apply_remote`,
the client's storage worker.

- **Triggers, CONFIRMED** (research §1.7): after the first authenticated connection
  (`background.preload.ts` L2052, `afterFirstAuthSocketConnect`), on
  `FetchLatest{STORAGE_MANIFEST}` from our phone (L3795-3797; other types do nothing here) and
  after a `Keys` sync (L3876, `syncAfterNewKey`). No timer. signal-web: once per session (not
  per reconnect), and after the commit of the envelope that asked; a sync cut off by the
  connection's end runs on the next connection.
- **Debounced and one at a time, CONFIRMED** (`services/storage.preload.ts` L3298-3338): 500 ms
  without a new trigger, then one job; triggers during a job give one more job.
- **Applying a record, CONFIRMED** (`storageRecordOps.preload.ts` L1134-1179, L1822-1832):
  blocked → BLOCK at `blockedAtTimestamp` (0: unknown); else whitelisted → ACCEPT (which
  unblocks; from storage it does not restore a removed contact); else only unblocked (the ACI
  and its stored number, or the group, `unblock` `models/conversations.preload.ts`
  L1084-1125); not whitelisted → profile sharing off. Then a contact's `hidden`: set and no
  removal stage yet → `justNotification`, profile sharing off, response UNKNOWN
  (`removeContact` L1131-1189); clear → no stage (`restoreContact` L1191-1222). signal-web
  marks every record it writes `live` (R8). A chat not known yet keeps its flags under its id
  (ACI, or the group's `g:` conversation id), used when it appears. A GroupV2Record stores a
  group record only for a pinned group not known yet (7.8).
- **INFERRED: a record the reader skipped is no information.** Only the records decoded are
  applied; no chat's flags are reset because its record is missing or skipped.
- **The manifest version, CONFIRMED** (`manifestVersion`, storage.preload.ts L2940-2953): kept in
  `client/storage-state` (`StorageStateRecord::V1`, unreadable = 0); the next sync asks for a
  newer one. It is written in the sync's commit with the records.
- **Locks (signal-web):** credentials, manifest and records are fetched with no lock held; the
  connection's end cancels that part. The records are applied under the commit gate and the
  persist lock, nothing applied when the store was wiped or the effective key changed meanwhile
  (a `Keys` sync; its own sync follows). What the apply reads (the block lists, each record's
  acceptance record and, only while a number is blocked, each contact's stored number) is
  asked of the vault in one prefetch before the gate, and the changed chats' records before
  the emit's persist lock, so no vault round trip holds off receiving (a full refetch touches
  every record). A failure after staging ends the session uncommitted.
  The credentials and the storage key are dropped when the sync returns, never stored or
  emitted. After the commit, each changed chat that has a conversation gets a
  `ConversationUpdated`.
- **Keys sync, CONFIRMED** (`onKeysSync`, `background.preload.ts` L3814-3876;
  `MessageReceiver.preload.ts` L3394-3412): `master` (when not empty) is preferred to the
  master key of `accountEntropyPool`; `mediaRootBackupKey` is not used here. signal-web: from our
  own account only (as every sync message), stored as `KeysRecord::V1`. When the effective key
  changed, the manifest version goes back to 0 (`syncAfterNewKey` erases the storage state,
  storage.preload.ts L3114-3142), and a dropped key is restored.
- **DIFFERS: the `Keys` fields are checked.** Desktop takes any non-empty `master` and throws
  on a pool `deriveMasterKey` cannot read. signal-web counts `master` only with exactly 32 bytes
  and the pool only when valid (64 of `[0-9a-z]`); a field that is not counts as absent.
- **DIFFERS: a `Keys` sync that leaves no key starts no sync.** Desktop syncs anyway, which can
  only end "missing key" and ask the phone for keys again.
- **Decrypt failure, CONFIRMED** (`runStopStorageServiceSync`, storage.preload.ts L1366-1394;
  `BackOff` L162-168, `util/BackOff.std.ts`): only a manifest or record that does not decrypt
  (`CannotDecryptError`); a stale or malformed manifest or an unrequested record is a plain
  failure (no Keys request). Wait 1 s, 5 s, 30 s, 2 min, then 5 min (each failure one step;
  full after the fourth), then drop the storage key and, unless full, send `Request{KEYS}` to
  our devices. Nothing is applied.
- **The wait is not a sync, CONFIRMED** (the stop runs detached, `drop(stopStorageServiceSync)`
  L3324, deduplicated by `TaskDeduplicator` L1355-1358): syncs wanted during the wait run at
  once with the key; one that fails again joins the stop in progress (no second backoff step or
  Keys request). signal-web: the same, from the storage worker, with no lock held; the stop
  belongs to the session, so a reconnect during the wait keeps it (the request goes out on the
  connection that is up when it is due).
- **DIFFERS: a stop that has become moot is skipped.** Desktop drops `storageKey` and asks for
  keys when the wait ends, whatever happened meanwhile. signal-web cancels the stop when a
  `Keys` sync arrives during the failed sync or the wait (its own sync, with the new key, runs
  after its debounce) or when a sync meanwhile applied a manifest (the key works).
- **No key, CONFIRMED** (storage.preload.ts L2888-2897): a sync without a storage key resets the
  backoff and sends one `Request{KEYS}`.
- **One write kind, the pin list (DIFFERS from Desktop's uploads of every record type):** the
  only `PUT /v1/storage/` is a pin job's (§7.9), which changes `pinnedConversations` of the
  ACCOUNT record only; no manifest is created on 404, nothing is re-keyed. The backoff is reset
  by a sync without a key and, **CONFIRMED** (`uploadManifest` L1345-1347), by a successful
  write.

### 7.6 Who added us to a group

Research §3; signal-web: `groups::change::adder_from_change`, `groups::state` (`invited_by`,
`our_joined_at`), `groups::refresh`, `Receiver::note_group` / `hold_adder`. Stored as the group's
`accept/<g:…>` `added_by`; its trust is asked when the rule runs (7.1).

- **DIFFERS (mechanism): invite.** In Desktop the `addedByUserId` of our own
  `membersPendingProfileKey` entry (L3299-3304) only feeds the auto-leave and, for a trusted
  inviter, `enableProfileSharing` (L3354-3359): trust is snapshotted into the group's profile
  sharing at add time. Its state path does not keep `addedBy` for an invite: `result.left = true`
  unless we are a full member (L6257-6258), and `left` clears `addedBy` (L6474-6476). signal-web
  (plan): the inviter is stored as `added_by` and its trust is asked each time, so the net effect is
  close (a pending group is empty; Desktop accepts it via `isEmptyWhitelistedGroup`), but an
  inviter who stops being trusted later turns the group back into a request. INFERRED: that
  difference is the only visible one. Decrypted with `decrypt_service_id`; not an ACI or not
  decryptable is unknown and never rejects the state. Written with the fetched state in one
  commit; a pending state without an adder keeps the known one.
- **Leaving clears it, CONFIRMED:** change path L6020-6023, state path L6257-6258 with
  L6474-6476. signal-web: a `NotMember` state (403) clears `added_by` in the refresh's commit.
- **Embedded change, CONFIRMED** (L3746-3811): a change in the message (`GroupContextV2
  .groupChange`, not trusted) is used only after `verifyNotarySignature(serverPublicParams,
  actions, serverSignature)` (L3766-3791) and only when the signed `Actions.group_id` is this
  group's (L3795-3811); a change epoch above 7 (`SUPPORTED_CHANGE_EPOCH`, L268) is not read
  (L3757-3760). signal-web: checked against the pinned production `serverPublicParams`
  (`groups::params`); a missing, short or wrong signature, another group, an unsupported epoch,
  or an `Actions.version` other than the message's revision gives no adder. Nothing is sent to
  the group server.
- **The adder, CONFIRMED:** an `AddMemberAction` adding our ACI → the change's `sourceUserId`
  (L5463-5467; decrypted at L6640-6657); a link join is signed with us as the source, so the
  adder is ourselves. A `PromoteMemberPendingAdminApprovalAction` for our ACI (join request
  approved) → ourselves (L5941-5943). signal-web: a source that is not an ACI gives no adder.
- **DIFFERS: an embedded change's adder waits for the state.** Desktop applies a single change
  only when it is one version up, the creation, or while awaiting approval (L3743-3753), else
  reads the logs, and applies changes in order (a later `left` clears an earlier adder). Its
  state path trusts a source only when our `member.joinedAtVersion === version` (L6266-6281).
  signal-web has neither order nor logs, so it uses the state rule: the adder of a verified
  change is held in memory (at most 64, the oldest dropped; cleared on lock and wipe) and
  committed by the next successful refresh only when the fetched state shows us a full member
  with `joinedAtVersion` equal to the change's version. A state at or above the change's version
  decides it either way (a pending state drops it); a later one stays held. A `NotMember` state
  (403, which carries no revision) drops every held adder of the group. So a
  genuine but stale add (an earlier membership while offline, a replay with no state yet) never
  stands, and an adder held when the session ends is lost (fail closed: the group stays a request
  unless something else accepts it). A change at or below the stored revision is held too, and
  decided by the next fetch (opening the chat, before a send, or the 24 h rule).
- **INFERRED: a member state with no confirmed adder keeps the stored one**, except when the
  stored state had us as a member and the fetched `joinedAtVersion` is above its revision (we were
  removed and re-added meanwhile, as Desktop's `left` would show): then none. Known gap: after a
  pending (invite) state, a re-add seen only through the state keeps the inviter, since accepting
  the invite and a remove-and-re-add look the same without logs (StoredGroupState `V3`, shipped,
  keeps no `joinedAtVersion`).
- **DIFFERS: no group change logs.** `GET /v2/groups/logs` and `joined_at_version` are not
  fetched; without an invite or an embedded change, who added us stays unknown, as Desktop's
  state-only path (research §3.1 item 3).
- **DIFFERS: no auto-leave.** Desktop leaves a group a blocked contact added us to
  (L3299-3361); signal-web never writes to the group server.
- **signal-web: a group update with no content** (a group context with a change, no body or
  attachments) is only noted for its group after the receive checks (timestamp, first delivery,
  blocked drop): the group becomes known, its revision is fetched, and the adder is held. Nothing
  is shown and no chat is made. The same holds for our phone's sent transcript of one (a link join
  or an approval done on the phone: the adder held is ourselves); a transcript with a body was
  already noted.

### 7.7 The history archive's flags

signal-web: `accept::apply_import_contact` / `apply_import_group`, called by
`backup::import` (`merge_contact`, `merge_group`, `block_number`) under the persist lock, in the
frame's batch.

- **Contact, CONFIRMED** (`services/backups/import.preload.ts` L1192-1285): `profileSharing` is
  the profile sharing; `visibility` `HIDDEN` → `removalStage` `justNotification`,
  `HIDDEN_MESSAGE_REQUEST` → `messageRequest`, `VISIBLE` → none; `blocked` adds the ACI (only an
  ACI service id) and the `+<e164>` to the block lists, each at `blockedAtTimestamp` (0: unknown).
  A PNI- or phone-only contact therefore blocks its number only; signal-web makes no chat and no
  acceptance record for it.
- **Group, CONFIRMED:** `profileSharing = whitelisted` and `messageRequestResponseType = ACCEPT`
  when whitelisted (L1349-1352); `blocked` adds the group identifier at `blockedAtTimestamp`
  (L1465-1471).
- **DIFFERS: the archive never overrides the phone's live data (R8).** Desktop imports into an
  empty database, before any sync. signal-web may get the storage service, message request and
  Blocked syncs first: a record they set (`live`) is left whole, and so are the block lists for
  that contact or group (an MRR ACCEPT that changed no list leaves `Blocked.live` unset, so the
  record's own mark is what keeps the archive's `blocked` out); once a sync set the lists
  (`Blocked.live`), the archive adds no entry at all. An acceptance record that does not decode
  is left too, with the block entries of its contact or group, and so are block lists that do not
  decode: the archive adds no entry and never stores over them (R9: the next Blocked sync
  replaces them).
  The storage sync after the import overrides what the archive set (7.5).
- **INFERRED: only the archive's fields change.** A group not whitelisted has no response, as in
  Desktop (also over an ACCEPT an earlier import set). The rest of a record that is not live (a
  group's adder, 7.6) stays; a recipient without flags writes no record, and a second import of
  the same archive writes nothing.

### 7.8 Pinned chats

Spec: `docs/superpowers/specs/2026-12-28-pinned-chats-design.md`; signal-web:
`storage_service::records::pinned_ids`, `storage_service::pinned` (`PinnedRecord`), the storage
sync (7.5). Desktop at `2ad75a9dd52da7ff64b042232400183c406ed4a3`. Storage part: how the
phone's pins are read and stored. signal-web's own pins are written to the storage service and
stored after the server took them: §7.9.

- **The record, CONFIRMED** (`protos/SignalStorage.proto` L73-87 (L78), `AccountRecord`
  L198-338, L212-227, L286):
  `StorageRecord.account = 4`; `AccountRecord.pinnedConversations = 14`, a repeated
  `PinnedConversation { oneof identifier { Contact contact = 1; bytes legacyGroupId = 3; bytes
  groupMasterKey = 4; ReleaseNotes releaseNotes = 5; } }` with `Contact { string serviceId = 1;
  string e164 = 2; bytes serviceIdBinary = 3 }`. signal-web declares only `contact` (with
  `serviceId` and `serviceIdBinary`) and `groupMasterKey`.
- **The merge, CONFIRMED** (`ts/services/storageRecordOps.preload.ts` `mergeAccountRecord`
  L1870, L2025-2136): the pins are resolved in order (`map`, L2058-2107). A contact needs a
  serviceId or an e164 (L2068-2076) and is `lookupOrCreate`d (L2077-2085), the binary form
  preferred (`fromServiceIdBinaryOrString`, `ts/util/ServiceId.node.ts` L46-58), so a pinned
  contact without a chat gets an empty one; `releaseNotes` is the Signal chat (L2086-2087),
  `legacyGroupId` a GV1 group (L2088-2090), `groupMasterKey` → `deriveGroupFields(...).id`
  (L2091-2095), a group resolving only to a group Desktop has (`ConversationController.get`).
  Desktop has every group the account's storage holds: `mergeGroupV2Record` calls
  `getGroupV2Conversation` (L1433, L1447), which `ensureGroup`s a group it does not have yet
  (L1386-1431, no `active_at`), and then fetches it in the background (`waitThenMaybeUpdateGroup`,
  L1533-1547). An unresolved pin is skipped (L2100-2103). Chats no longer in the list are unpinned, the
  others pinned (and unarchived) (L2113-2130), and `pinnedConversationIds` is replaced by the
  new list (L2132-2135). There is no count cap and no dedupe here.
  signal-web: the pins become conversation ids in the record's order: a contact's ACI
  (`aciBinary` rule of 7.4: a non-empty binary must be 16 bytes, else the string; an
  `isValidUuid` UUID; not a reserved one), our own ACI for Note to Self (not dropped, unlike our
  own contact record), or a group's `g:` id (SHA-256 of a 32-byte master key). No store is
  read: a chat nobody knows is kept.
- **DIFFERS: stricter contact pins and a dedupe at merge.** Desktop applies no `isAciString` or
  reserved-id check to a pin (it `lookupOrCreate`s any service id); signal-web keeps only an
  `isValidUuid` ACI that is not reserved, as for contact records (7.4). Desktop keeps
  duplicates in `pinnedConversationIds` (its left pane lists each conversation once); signal-web
  counts each id once at merge, the first occurrence (the binary and string spellings of one
  ACI, one master key twice, are each one chat), so a duplicate takes no slot of the bound.
- **The limit, CONFIRMED** (`ts/state/ducks/conversations.preload.ts` L1831-1858;
  `ts/util/Conversation.preload.ts` L45-48): the pin limit applies only when pinning locally
  (`setPinned` → toast `PinnedConversationsFull`); it is the remote config
  `global.pinnedChatLimit`, default 4.
- **DIFFERS: a safety bound of 32** (`MAX_PINNED`): the first 32 distinct valid pins are kept,
  the rest ignored, where Desktop's merge is uncapped. **INFERRED reason:** a hostile record
  could list any number; 32 is eight times the default limit (a raised remote limit still fits),
  keeps the vault record at most 32 × 66 bytes and an index in one byte.
- **DIFFERS: e164-only, PNI, `legacyGroupId` and `releaseNotes` pins are skipped.** A chat is
  never matched by number (the e164 is not declared, so never decoded or stored); a PNI is no
  ACI (blocks and acceptance are by ACI, ruling R10); signal-web has no GV1 groups and no Signal
  release-notes chat. A key of another length than 32 and an empty identifier are skipped too.
- **Secrets:** every decoded `groupMasterKey` is zeroized, matched, skipped, of the wrong length
  or past the bound, also in an ACCOUNT record under another identifier type; the account
  plaintext is `Zeroizing` and dropped right after decoding. Only the `g:` id is stored. The
  prost `Bytes` residual of 7.4 applies.
- **Stored:** `client/storage-pinned` (`PinnedRecord::V1`: postcard discriminant 1, the ids),
  next to `client/storage-state`, staged in the same commit as the records and the version.
  Decoding is strict (at most 32 ids, each a canonical, valid, not reserved ACI string or `g:`
  + 64 lowercase hex, none twice, no trailing bytes); one that does not decode counts as none.
  Each chat whose pin index changed (pinned, unpinned, moved) gets a `ConversationUpdated`: a
  stored chat as itself; one without a conversation as its placeholder while pinned (below), and,
  once unpinned, as that placeholder with `hidden: true`, so the UI drops its row. A placeholder
  also follows every other change the UI is told of for a chat without a conversation
  (`receive::titled_or_placeholder`): a fetched group state (an opened pinned group leaves
  "Loading group…"), a history import batch that merges its contact or group record, and a saved
  profile name. Nothing of a placeholder is stored.
- **A pinned group known only from storage, CONFIRMED as Desktop, with three DIFFERS.**
  When a sync's GroupV2Record matches a pinned `g:` id with no group record, signal-web stores
  the group record with the key only (no title, no state), as a first group message stores an
  unknown group (`receive::learn_group`, used by `Receiver::note_group`), in the same commit; the
  group is then listed as its placeholder ("Loading group…") and reported. Only the GroupV2Record
  supplies the key; the pin's own key is never kept (Global Constraints: nothing but the ids is
  kept of the ACCOUNT record). **DIFFERS:** (a) only pinned groups get a record (no other group
  is shown, so no other is stored); (b) the state is fetched when the chat is opened (the
  existing `Opened` refresh), not in the background as `waitThenMaybeUpdateGroup`; (c) an
  install that read its group records before pins were read gets no record from the one-time
  ACCOUNT-only read (below): such a pinned group shows at the next newer manifest (every
  sync but that read re-reads all GroupV2Records, `records::decode_manifest`), or once the
  history import or a first group message stores it.
- **INFERRED: an undecodable or missing ACCOUNT record keeps the stored pins.** Without a list
  read there is no information, as for a skipped contact record (7.5); the first applied
  manifest stores an empty list when it has none.
- **INFERRED: the one-time ACCOUNT read on upgrade.** An install that applied a manifest before
  pins were read (a stored version, no pin record) asks once for the latest manifest; when it is
  not newer than the stored version, only its ACCOUNT record is read, the contact and group
  flags are not re-applied and the version is kept (never lowered). A newer one is a normal
  sync. The same holds with no typing setting stored (11.3).

UI part. signal-web: `render.ts` `splitPinned` / `renderListHead`, `main.ts` `refreshList`,
`texts.ts` `LIST_HEAD_TEXT`, `renderer.css` `.list-head`. Android at
`c05596c69b6af86bd7383ff32c30090f6d80d0d2` for the phone layout.

- **Headers and copy, CONFIRMED** (`ts/components/leftPane/LeftPaneInboxHelper.dom.tsx` L84-99,
  L222-262, L356-362; `_locales/en/messages.json` L466-473): "Pinned" (`icu:LeftPane--pinned`)
  before the pinned rows when there is at least one; "Chats" (`icu:LeftPane--chats`) only when
  there are also unpinned rows; no headers without pins. Inbox only: search has its own helper,
  so a query shows no headers and the matches by time. Android the same
  (`conversationlist/ConversationListDataSource.java` L194-275; `conversation_list__pinned` /
  `conversation_list__chats`, strings.xml L4071-4072) unless its remote config
  `inlinePinnedChats` is on. signal-web counts only listed chats: a removed one (also the open
  chat removed on the phone, which stays open but leaves the list) brings no header.
- **Pinned-first order, CONFIRMED** (`ts/state/selectors/conversations.dom.ts`
  `_getLeftPaneLists` L448-514, L508-512): the pinned chats by their first index in
  `pinnedConversationIds`, each conversation once; the rest by activity as before. signal-web
  sorts by `pinned`, then by id (one index twice, which the core never sends, stays stable).
- **Header metrics, CONFIRMED** (`ts/components/ConversationList.dom.tsx` L252 `HEADER_ROW_HEIGHT`
  40, L569-580; `stylesheets/_modules.scss` L4532-4546; `stylesheets/_mixins.scss` L67-75):
  a 40 px row, `font-body-1-bold` 14 px / 20 px, weight 600, letter-spacing -0.08 px,
  bottom-aligned with `padding-bottom: 8px`, `padding-inline-start: 16px`, ellipsis; dark theme
  `$color-gray-05` (signal-web: the theme's `--text`). Phone, Android
  (`res/layout/dsl_section_header.xml`; `res/values/dimens.xml` L180): min height 48 dp,
  padding 16 dp top / 12 dp bottom, gutter 16 dp, `Signal.Text.TitleSmall`.
- **DIFFERS: an `h2`, not a `div` with `aria-label`.** Desktop draws the header as a plain
  `div` whose `aria-label` repeats its visible text (`ts/components/ConversationList.dom.tsx`
  L570-579). ARIA 1.2 prohibits `aria-label` on a generic `div`, and the label adds nothing to
  the text. signal-web draws an `h2` (its text in an inner span that carries the ellipsis) under
  the list's `h1`: the same name, and screen-reader users can jump between the sections by
  heading.
- **INFERRED: Android's TitleSmall** is Material 3 TitleSmall, 14 sp / 20 sp, weight 500 (the
  phone header's weight in signal-web).
- **No pin glyph on rows, CONFIRMED** (`ts/components/conversationList/ConversationListItem.dom.tsx`
  L37-38: `isPinned` is "Passed for CI, not used for rendering"). Android draws `symbol_pin_16`
  before the name only in its inline mode, which has no headers (`ConversationListAdapter.java`
  L183-188; `components/FromTextView.java` L81-93); its header mode draws none. A pinned row is
  drawn exactly as unpinned.
- **A pinned chat without activity, or deleted on the phone, is listed, CONFIRMED**
  (`conversations.dom.ts` L471-483: pinned chats are listed without `activeAt`). A pinned contact
  without a chat is `lookupOrCreate`d (`storageRecordOps.preload.ts` L2077-2085), so Desktop
  shows an empty row. **INFERRED equivalence:** signal-web lists an unstored placeholder
  conversation instead (`lastTs` 0, no unread): the row shows no time (Desktop's empty
  conversation has none) and opens like any chat.
- **A blocked pinned chat is listed, CONFIRMED** (`conversations.dom.ts` `_getLeftPaneLists`
  L448-514: no `isBlocked` filter, a pinned chat is listed whatever its state;
  `ts/models/conversations.preload.ts` `block` L1012-1081 does not unpin, only archiving does,
  `setArchived` L4919-4934). signal-web the same: blocking hides nothing, so a blocked pinned
  contact (with a chat or a placeholder) or group is listed under "Pinned".

### 7.9 Pinning from signal-web

Spec: `docs/superpowers/specs/2026-12-29-pin-from-web-design.md`; signal-web:
`storage_service::wire`, `storage_service::write` (`rewrite_pins`, `rewrite_manifest`,
`open_manifest`, `prepare_write`), `storage_service::keys::seal`. Desktop at
`2ad75a9dd52da7ff64b042232400183c406ed4a3`. Write format part: the one write signal-web makes to
the storage service, the pin list. (The storage job that sends it follows below; the UI and
the copy follow in their own bullets.)

- **The request, CONFIRMED** (`protos/SignalStorage.proto` L34-39, L67):
  `WriteOperation { StorageManifest manifest = 1; repeated StorageItem insertItem = 2; repeated
  bytes deleteKey = 3; bool clearAll = 4; }`; `ManifestRecord.sourceDevice = 3` (uint32),
  declared between `version` 1 and `identifiers` 2. signal-web declares `WriteOperation`; it
  still does not declare `sourceDevice`, which the write sets at the wire level (below).
- **A changed record goes under a new id, CONFIRMED** (`ts/services/storage.preload.ts`
  L262-285 (L282), `generateStorageID` L207-209): "create it under a new key and delete the
  existing key"; ids are 16 random bytes. signal-web: the new ACCOUNT id is 16 bytes from
  `getrandom03::fill`, drawn again while it equals any raw of the manifest; the request has
  exactly one `insertItem` (the new ACCOUNT record), exactly one `deleteKey` (the old ACCOUNT
  id) and `clearAll` false.
- **Sealing, CONFIRMED** (`storage.preload.ts` `encryptRecord` L176-205; `ts/Crypto.node.ts`
  `encryptProfile` L613-626): the record is sealed with the item key of its new id
  (`deriveStorageItemKey`: storage key, `recordIkm` and id, the chain of 7.4), as random 12-byte
  iv ‖ AES-256-GCM ciphertext ‖ tag. signal-web's `seal` matches the node vector of
  `scripts/storage-vectors.mjs` (iv `[0x04; 12]`) byte for byte.
- **`recordIkm` kept, CONFIRMED** (`storage.preload.ts` L1176-1188): the previous manifest's
  `recordIkm` is kept; a new one is made only for a new manifest. signal-web never makes a
  manifest (a 404 is not created, 7.4), so it never creates or changes a master key, storage key
  or `recordIkm`; without a `recordIkm` the legacy item key is used, as when reading.
- **The manifest, CONFIRMED** (`storage.preload.ts` `encryptManifest` L1244-1260 (L1246)):
  `version`, `sourceDevice: itemStorage.user.getDeviceId() ?? 0`, the identifiers and
  `recordIkm`, sealed with the manifest key of `version`. signal-web: version v+1 (the manifest
  just read, plus one), `sourceDevice` our device id, sealed with the key of v+1.
- **How Desktop writes pins, CONFIRMED** (`ts/services/storageRecordOps.preload.ts`
  `toAccountRecord` L440, L498-557): a contact is `{serviceIdBinary, serviceId: null, e164}`, a
  GV2 group `groupMasterKey`, a GV1 group `legacyGroupId`, the Signal chat `releaseNotes: {}`;
  ids it cannot resolve are dropped.
- **DIFFERS: a new contact pin is `serviceIdBinary` only.** Desktop also writes the contact's
  `e164` (L515-527), which signal-web never knows. The new entry is
  `pinnedConversations { contact { serviceIdBinary = uuid16 } }`; a group's is
  `pinnedConversations { groupMasterKey = key32 }`. Desktop reads the binary form first
  (`fromServiceIdBinaryOrString`, 7.8).
- **DIFFERS: pins signal-web cannot resolve are kept.** Desktop rebuilds the list from its
  resolved ids (L498-557); signal-web cannot resolve e164-only, PNI, `legacyGroupId` and
  `releaseNotes` pins or a key of another length (7.8), so it never touches them: an unpin
  removes only the entries that resolve to the chat, and a pin adds one entry.
- **DIFFERS: the limit is a constant 4** (`PIN_LIMIT`, Desktop's `getPinnedConversationLimit`
  default, `ts/util/Conversation.preload.ts` L45-48): signal-web reads no remote config, so
  `global.pinnedChatLimit` is not read.
- **INFERRED: a wire-level rewrite, for byte fidelity** (signal-web's own rule). The trimmed proto
  declares few fields (7.4), so a decode and re-encode would drop the rest of the account. The
  write therefore never re-encodes a decoded record or manifest:
  - ACCOUNT record: the `StorageRecord` must hold one field only, field 4 (LEN); inside the
    `AccountRecord` every field but 14 is copied verbatim and in order (unknown fields, the
    profile key, settings, unresolvable pins). An unpin removes, in place, every field-14 entry
    that resolves to the chat (both ACI spellings, duplicates, also past the 32 bound); a pin
    that is already there changes nothing; a new entry goes right after the last field-14 entry,
    or at the end of the `AccountRecord` when there is none. Only the `AccountRecord`'s length
    prefix and the `StorageRecord`'s account field around it are re-encoded.
  - Manifest: the version (field 1, exactly once) is replaced in place; `sourceDevice` (field 3,
    at most once) is replaced in place, or inserted right after field 1 (the order Desktop's
    encoder writes); of the identifiers the ACCOUNT one whose raw is the record read gets its
    raw swapped, its other inner fields kept. Every other identifier of every type,
    `recordIkm` and unknown fields are copied byte for byte.
- **INFERRED: what cannot be read exactly is refused, never "fixed"** (signal-web's own rule).
  Wire types 3, 4, 6 and 7, a varint over 10 bytes or past `u64::MAX`, a field number outside
  1..=536 870 911, a length past the end, two or no account fields, any other `StorageRecord`
  field beside it, a pin entry that is not LEN or does not decode, two or no manifest versions,
  two `sourceDevice`s, an identifier with two raws or two types, the old ACCOUNT raw named by
  more than one identifier of any type (the new manifest would still name the id the write
  deletes): nothing is written. A manifest without the ACCOUNT identifier read, or
  without an ACCOUNT record, writes nothing either. A pin of a contact whose entry would not
  read back as it (a reserved or not `isValidUuid` ACI, 7.8) is refused too: it could never be
  found again, so each pin would add one more entry.
- **Secrets:** every plaintext (record and manifest) and the encoded request are `Zeroizing`;
  every decoded `groupMasterKey` is wiped (resolved, skipped or a duplicate, also when its entry
  fails to decode); the sealing buffer is allocated at its final size and encrypted in place.
  The write's types print no id, key or raw in `Debug`, and its errors carry nothing. The
  prost `Bytes` residual of 7.4 applies to each decoded pin entry.

The pin job (`storage_service::sync::run_pin`, `http::write_items`, the client's storage
worker, `Client::set_pinned`, `Sender::send_fetch_latest`):

- **A sync first, CONFIRMED** (`storage.preload.ts` `upload` L3040-3056): the job runs a
  normal sync (7.5), then reads the latest manifest. `version = manifestVersion + 1` (L3058).
  signal-web: the latest manifest must be the version just applied; a newer one (the phone
  wrote in between) counts as a conflict, an older one fails the job, nothing written.
  **INFERRED:** Desktop rebuilds from its own merged state; signal-web rebuilds from the
  server's ACCOUNT record of that manifest, so a write never carries an older copy of a field
  the phone changed.
- **The ACCOUNT record must read as an account** (signal-web's own rule): its bytes must
  decode with prost as a `StorageRecord` holding `account`, else nothing is written; the wire
  rewriter alone would accept a record whose account field prost cannot read. Desktop's
  `StorageRecord` (`protos/SignalStorage.proto` L73-87 @ 2ad75a9d) is only a oneof of members
  1-11, of which the trimmed proto declares 1, 3 and 4; a reader takes the last member present,
  and prost skips a member it does not declare. So the wire rewriter also refuses any field but
  the one field 4: with both checks, the record written is one that Desktop, Android and the
  read path all read as this account.
- **The request, CONFIRMED** (`WebAPI.preload.ts` L871, L2264-2280): `PUT /v1/storage/`
  (trailing slash), `application/x-protobuf`, the storage credentials. Success is `_ajax`'s
  `isSuccess`, `0 <= status < 400` (L394-396, L642-651), after fetch followed any redirect.
  **DIFFERS:** signal-web follows no redirect, so it takes only 2xx as written; a 3xx took
  nothing and fails the job (committing v+1 for it would hide the phone's v+1). 409 returns
  the current manifest (L2276-2277), which signal-web reads up to the manifest cap and drops.
  Every other status is a failure. `x-signal-timestamp` is required below 500, as for every
  storage call.
- **On success, CONFIRMED** (`uploadManifest` L1345-1351): `manifestVersion = version`, both
  backoffs reset, then `FetchLatest{STORAGE_MANIFEST}` to our own devices
  (`SendMessage.preload.ts` L1828-1850; signal-web sends it to our own ACI, where having no
  other device is no error). signal-web commits v+1, the new ACCOUNT id and the new pins in one
  commit, under the commit gate and the persist lock, then reports each chat whose pin index
  changed (`ConversationUpdated`). When the store was wiped, the session ended or the effective
  key changed meanwhile, nothing is committed locally; the next sync applies the write.
- **Conflicts, CONFIRMED** (`storage.preload.ts` L3080-3090; `conflictBackOff` L170-174,
  L1325-1338; `BackOff.std.ts` L66-73, L82-84): on 409 Desktop sleeps 1 s, 5 s, then gives up
  when the backoff is full: at most 3 attempts. **DIFFERS:** signal-web's waits are per job
  (`PIN_ATTEMPTS`, `CONFLICT_WAIT_MS`), where Desktop's `conflictBackOff` persists until a
  success; and a job that gives up shows the error toast, where Desktop gives up silently.
  Each attempt starts again from the sync.
- **No key, CONFIRMED** (`upload` L3007-3018): no storage key → backoff reset and one
  `Request{KEYS}`, nothing written (signal-web: the job's sync ends `NoKey`, the worker's usual
  handling, and the pin answers `unavailable`).
- **404, signal-web:** no manifest → nothing is created and the pin answers `unavailable`
  (Desktop creates one, 7.4).
- **Serialized, CONFIRMED** (`storage.preload.ts` L3264-3289: the upload runs in
  `storageJobQueue` with the syncs). signal-web: pin jobs queue in the storage worker (at most
  8), run one at a time in the order asked, without the 500 ms debounce. No lock is held across
  the network; the connection's end cuts the job (nothing committed; the next connection
  syncs, so a write the server took is picked up), and a lock answers `locked`; jobs still
  queued then are answered `unavailable`. A sync inside the job that applied a manifest gets the
  usual handling (7.5) at once, also before a retry. A write the server took but the vault did
  not commit (key changed, stored version moved, a vault failure) leaves a sync wanted.
- **The limit, signal-web:** only a pin of a chat not yet in the record's list is checked:
  with `PIN_LIMIT` listed pins (every ACI, and a `g:` id only when its group record is stored)
  the pin answers `full` and nothing is written. An unpin always runs.
- **The target, signal-web:** a pin takes an ACI that the pins can name (`isValidUuid`, not
  reserved, canonical) or a `g:` id whose group record is stored (its master key is written);
  anything else is refused before anything is queued (`failed`). So the rewriter's refusal of a
  target that would not read back (above) cannot come from the UI.
- **DIFFERS: an e164-only pin of a chat survives our unpin.** signal-web never knows a contact's
  e164, so an entry the phone wrote with only the e164 of X does not resolve to X and is kept
  when signal-web unpins X; the phone may still show X pinned. Modern clients write the ACI, so
  this is rare; unpinning X on the phone removes it.
- **Errors, signal-web:** `Client::set_pinned` fails only with `full`, `unavailable`, `locked` or
  `failed` (`PIN_ERRORS`, `pin_error_text`); none carries anything of the record, the manifest,
  the credentials or the keys.

The header menu (renderer `main.ts` `openOverflow`, `requestPin`, `PIN_TEXT`):

- **Desktop's header menu, CONFIRMED** (`ts/components/conversation/ConversationHeader.dom.tsx`
  L402-411, L906-917): the trigger is `AxoIconButton symbol="more"` labelled `icu:moreInfo`
  "More Info" (`_locales/en/messages.json` L1597-1600); its menu holds "Pin chat"
  (`icu:pinConversation`, L706-709) or "Unpin chat" (`icu:unpinConversation`, L710-713).
  signal-web: on desktop the header's "⋯" button "More Info" opens a menu with exactly that
  entry (Keep media stays a header button); on tablet the ⋮ "More options" menu holds Keep media
  automatically, then the entry; on the phone it holds only Keep media (Android's
  `ConversationOptionsMenu.kt` has no pin at `c05596c6`). **DIFFERS:** Desktop's menu is a
  dropdown at the button; signal-web's is the message menu's dialog (desktop) or bottom sheet
  (tablet).
- **DIFFERS: the header offers pin for every listed chat.** Desktop shows it only in the
  `acceptedMessageRequest` branch (ConversationHeader L793, L827). signal-web's UI has no
  acceptance flag and no message-request UI, so the header offers it as the chat list does
  (Note to Self and groups included).
- **The limit toast, CONFIRMED** (`ts/state/ducks/conversations.preload.ts` L1831-1861;
  `ToastManager.dom.tsx` L847-857): a pin with `PIN_LIMIT` listed pins says "You can only pin up
  to 4 chats" (`icu:pinnedConversations--max`, L714-717) and sends nothing; an unpin always
  runs. signal-web counts the renderer's listed pins and says it in the chats screen's status
  region; the core checks again (`full`, same text).
- **After it's saved** (the owner's choice): the menu sends the request and the chat shows
  pinned only when the core's conversation update comes. While a request of a chat is in flight
  its entry is disabled and muted (the worker drops a second one); a core update whose pin
  state (pinned or not, not the index) is the one asked for, `pinFailed`, or `pinDone` ends that,
  and a lock, a wipe or a screen change clears it (no answer comes after a lock). `pinDone`
  (signal-web's own) is the worker's fixed `{t:"pinDone",convId}`, posted when `setPinned`
  resolves in the same session: it carries no pin state and only ends the wait, because the
  update may never come (the removed open chat's is dropped, as it stays removed; an account
  that already said so sends none while the renderer's copy is stale). The limit counts
  listed chats only; the removed chat that stays open is offered Unpin chat but not Pin chat,
  and on desktop, where its menu would then be empty, an unpinned one shows no "More Info"
  button. `pinFailed` says the limit text for `full` and "An error has occurred"
  (`icu:Toast--error`, L3415-3418) for `failed`, `unavailable` and `locked`. The status
  region is a body child after the app root, so a dialog that makes the root inert does not
  take an answer out of the accessibility tree; it is drawn where it was (fixed, bottom
  centre).

The chat list's row menu (renderer `main.ts` `rowGestures`, `openRowMenu`, `closeRowMenu`,
`refreshRowMenu`; `render.ts` `pinIcon`; `renderer.css` `.row-menu`). Android at
`c05596c69b6af86bd7383ff32c30090f6d80d0d2`, paths under `app/src/main/`:

- **Desktop's chat-list context menu, CONFIRMED**
  (`ts/components/leftPane/LeftPaneConversationListItemContextMenu.dom.tsx` L161-191, an
  `AxoContextMenu` around the row; `ts/state/smart/LeftPaneConversationListItemContextMenu.preload.tsx`
  L49-61, L99-100; `BaseConversationListItem.dom.tsx` L313-318; `LeftPane.preload.tsx`
  L139-142): mark read or unread, then "Pin chat" (`icu:pinConversation`, symbol `pin`) or
  "Unpin chat" (`icu:unpinConversation`, symbol `pin-slash`), then mute, folders, archive and
  delete. No acceptance or block check: every listed row has it. signal-web: on desktop and
  tablet a `contextmenu` on a row (a right click, the ContextMenu key, Shift+F10) opens a menu
  with that one entry at the pointer, clamped inside the window; a keyboard menu (no pointer:
  (0, 0) or button −1) opens under the row (signal-web's own rule). A touch long press on tablet
  opens the same menu at the finger.
- **Android's long-press popup, CONFIRMED** (`conversationlist/ConversationListFragment.java`
  L1418-1420, L1422-1455, L1492-1494): a long press on a row opens a `SignalContextMenu` anchored
  to the row, offset 12 dp / 12 dp; it lists Mark read or unread, "Pin"
  (`ConversationListFragment_pin`, `res/values/strings.xml` L762, `symbol_pin_24`) or "Unpin"
  (`ConversationListFragment_unpin`, L763, `symbol_pin_slash_24`), Mute, Select, folder,
  Archive, Delete; the selection bar comes only after Select. Search rows (L2020,
  `isFromSearch`) omit only Select and the folder entries (L1468, L1478). signal-web: on the
  phone the long press (`LONG_PRESS_MS`, cancelled by a move past `MOVE_SLOP_PX`, so a scroll
  opens nothing) opens a popup with the one entry and our own 24 px pin or pin-slash drawing,
  12 px in from the row's start and 12 px under it; the release's click is swallowed, so the
  chat does not open. Android's own `contextmenu` during the press opens it at once (one popup).
- **The popup's metrics, CONFIRMED** (`components/menu/SignalContextMenu.kt` L43, L52, L57-111;
  `res/layout/signal_context_menu.xml` L9; `res/layout/signal_context_menu_item.xml` L11-14,
  L18-19, L27-29; `res/drawable/signal_context_menu_background.xml`; `res/values/dimens.xml`
  L200): at least 200 dp wide, corners 18 dp on `signal_colorSurface2`, elevation 20; each item
  padded 16 dp sideways and 13 dp up and down, a 24 dp icon and the title 16 dp after it in
  `Signal.Text.BodyLarge` (`core/ui/src/main/res/values/text_styles.xml` L36-38, parent
  Material 3 BodyLarge: 16 sp, INFERRED from Material, not in the repo), so 13 + 24 + 13 = 50 dp tall. Below the row, else
  above it, else centred on it (`show`). The row is drawn selected while the popup shows (L1438
  `view.setSelected(true)`, cleared on dismiss). signal-web: the same numbers in px on the
  palette's raised `--menu-surface` with `--menu-shadow` (both themes; Desktop's context menu box
  uses them too) and a `--border` line; the row gets `data-menu-open`, drawn on `--subtle`, kept
  across a redraw and removed when the popup closes. The shadow and surface colours are
  signal-web's own (INFERRED stand-ins for `signal_colorSurface2` and elevation 20).
- **The limit, CONFIRMED** (Desktop as for the header; Android `ConversationListFragment.java`
  L1283-1300: `toPin.size() + pinnedCount > pinnedChatLimit` → the snackbar "You can only pin up
  to %1$d chats", `conversation_list__you_can_only_pin_up_to_d_chats`, L4074, nothing pinned).
  signal-web: the row menu runs the header's `requestPin`, so the same listed-pins count (a
  pinned chat removed while open does not count), the same toast in the status region, and the
  same in-flight map: while a request of the chat runs its entry is disabled and muted.
- **Closing, signal-web:** Escape, a click outside (on desktop, without touch, a right click
  outside too, as Desktop's Radix menu closes on an outside press; with touch the layer's
  `contextmenu` closes nothing, since Android's own long-press event lands there right after the
  popup opened), a back gesture on phone and tablet (`navLevel` below the sheet level), choosing
  the entry, a lock, a wipe, a screen change, a layout change and a list redraw without the row
  (the chat removed, or filtered out by the search) close it. A window resize places it again,
  clamped to the new size. A user close puts focus back on the row (its current
  node after a redraw); choosing the entry does too. A redraw that keeps the row keeps the menu
  open and updates its entry (label, icon, disabled).
- **DIFFERS: only the Pin entry.** Desktop's menu and Android's popup also hold read or unread,
  mute, archive, delete (Android: Select, folders); signal-web offers none of those yet, so each
  menu has the one entry.
- **The entries' icons, CONFIRMED** (`LeftPaneConversationListItemContextMenu.dom.tsx` L180-189
  `AxoContextMenu.Item symbol="pin"` / `"pin-slash"`; `ConversationHeader.dom.tsx` L906-917;
  `packages/axo/src/menus/_AxoBaseMenu.dom.tsx` L191-192 `ItemSymbol`: `AxoSymbol.Icon
  size={16}`): Desktop's row and header entries show a 16 px pin or pin-slash symbol before the
  label. signal-web: `pinIcon` (our own drawing) at 16 px, 8 px before the label (the gap is
  signal-web's own), on desktop and tablet in the row menu and the header menu; 24 px in the
  phone's popup (Android's `symbol_pin_24` / `symbol_pin_slash_24`). The icon follows the pin
  state while a menu is open.
- **DIFFERS: the header offers Pin for chats Desktop calls unaccepted** (above): signal-web's UI
  has no acceptance flag, so both menus offer it for every listed chat.
- **DIFFERS: no optimistic pin** (the owner, 2026-12-29). Desktop and Android show a pin at
  once; signal-web shows it after the write is saved, when the core's conversation update comes.
- **DIFFERS: a constant limit of 4** (`PIN_LIMIT`): neither Desktop's `global.pinnedChatLimit` nor
  Android's `RemoteConfig.pinnedChatLimit()` is read, as signal-web reads no remote config.

## 8. Phone layout and installed app

Spec: `docs/superpowers/specs/2026-12-23-mobile-pwa-design.md`; plan rulings R4-R6.
signal-web: `ui/src/nav.ts` (`NavHistory`), `web/manifest.webmanifest`, `web/icons/`.

### 8.1 Notifications while closed

- **DIFFERS: no notifications while the app is closed or in the background.** Signal Android
  wakes on FCM; signal-web has no web push. Messages arrive only while the app is open (the
  installed app is the same page, signed bundle and service worker included).

### 8.2 The back chain

- **Mirrors Signal Android (spec goal 2):** back (system gesture, button or ←) steps one level:
  sheet/menu/picker → viewer → conversation → chat list → leaves the app. The shell owns
  `history`; a state is only `{ nav, n }`, with no chat id, name or content.
- **Levels (R4):** `chat` < `viewer` < `sheet` (renderer), `dialog` (shell, on top). `sheet` is
  every renderer overlay but the viewer; the inline mention list and the `:emoji` completion are
  not levels; a second chat opened over one adds no entry.
- **Unknown entries (R5)** (before a reload, a forward step onto a popped entry, after a lock)
  are the chat list and are replaced by a base state; they never reopen anything. Cost: after a
  reload mid-chat, leaving the app can take one extra back.
- **Known limits** (the `NavHistory` doc comment in `ui/src/nav.ts`): a renderer report that
  crosses a shell message in flight can leave the history one entry off, so one back does
  nothing or closes two levels. A user back within milliseconds of a lock can land first; the
  lock's step back to the base entry is relative (`go(-d)`), so it then steps past the base
  entry and the browser leaves the app (or closes the installed one). Nothing leaks: the lock
  still holds. A traversal the browser dropped waits for the user's next back. Nothing ever
  reopens.

### 8.3 The message actions on touch

- **No "Copy" or "Info" action (R6).** Neither exists in signal-web; Copy would need clipboard
  access for the renderer. The long-press sheet offers the "…" menu's entries, with React
  replaced by the reaction row.
- **Touch accessibility:** on touch the message "…" is visually hidden but focusable (shown on
  focus), and a contextmenu or accessibility long-click on a message opens the action sheet.
- **DIFFERS: text selection is off on touch** (no Copy, R6). Signal Android offers copy.

## 9. Text styles

Spec: `docs/superpowers/specs/2026-12-27-calls-voice-styles-design.md` (goal 3). Desktop
`signalapp/Signal-Desktop` `main` @ `2ad75a9d` (8.42.0-alpha.1).

### 9.1 Received styles

- **Look, CONFIRMED** (`ts/components/conversation/MessageTextRenderer.dom.tsx` L274-282):
  bold is `<strong>`, italic `<em>`, strikethrough `<s>`, monospace a span of class
  `MessageTextRenderer__formatting--monospace` in the monospace font
  (`stylesheets/components/MessageTextRenderer.scss` L13-15). Links stay links inside
  formatting (L292-306). signal-web: the same elements, monospace as `span.mono` in the
  monospace stack of `renderer.css`.
- **Nesting, INFERRED** (signal-web's own rule, `render.ts` `styledNodes`): one piece with
  several styles nests `span.mono > s > em > strong` (strong innermost, the order of
  Desktop's wraps at L274-282), and a style shared by consecutive pieces wraps them once, so a
  range inside another nests in it as in Desktop's node tree. A style that partly overlaps
  another, a link or a spoiler edge is split into one wrapper per side (the look is the same).
- **Links across formatting, INFERRED** (`render.ts` `linkedNodes`): links are found in the
  text between mentions before any style cut, so a style never shortens or splits a link: one
  link button holds the styled parts and opens the full URL. Links are found in the text as it
  is shown (the byte budget and the combining-mark cut applied first), so a link opens exactly
  what an unstyled text's link opens, and the scan is linear in the shown text.
- **A URL crossing a spoiler's edge, DIFFERS (controller ruling, `render.ts` `tiedNodes`):**
  while any spoiler it overlaps is hidden, the URL is no link at all (plain text and the hidden
  cover), so neither its visible part nor the confirm dialog shows the hidden text. Once every
  such spoiler is revealed, it is one link button opening the full URL. The tie is per URL:
  a URL links as soon as the spoilers it overlaps itself are revealed, even when a spoiler it
  shares with a neighbouring URL leaves that one waiting for another. Desktop keeps the link
  around the spoiler. A URL wholly inside one spoiler is hidden with it and is a link inside the
  revealed spoiler (§4.8, as before).
- **Shown in bodies and quotes (CONFIRMED, `RenderLocation.Quote`)**, and in the reply bar
  (`replyQuoteOf` keeps the body's ranges and `renderReplyBar` renders them through
  `renderQuote`/`renderRich`; test `the_reply_bar_shows_the_styles`).
  A hidden spoiler hides styled text with it (no children until revealed, §4.8); revealed, its
  pieces carry their styles.
- **Validation (INFERRED from §4.7, ruling R1):** as spoilers, see §4.7.

### 9.2 Composer styles (`compose.ts` `StyleSpans`)

- **Typing at a run's edge, DIFFERS (plan R3):** an insertion joins a style run only strictly
  inside it (`start < p < end`); at its start or end it is plain. Desktop's quill continues the
  style at a run's end and can toggle a style at a collapsed caret; signal-web has no caret
  formats. A replaced selection is a deletion, then an insertion at its start: typing over a
  selection that starts at a run's start, or composing a whole new word over a bold word, gives
  plain text, where Desktop keeps the replaced text's format.
- **Spoilers in an edit, DIFFERS (fix round 1 ruling):** the edited message's spoiler text is a
  shadow. Shadow text deleted by anything but a Spoiler toggle-off leaves a gap, and text
  inserted at a gap (retyping, undo, a paste or an IME commit over it, at once or later) is a
  spoiler too, as quill keeps a replaced selection's format and undo restores it. The gap then
  moves to the end of that text, so a word retyped letter by letter stays hidden; that moved gap
  ends at the next change anywhere else. A gap left by a deletion is never consumed (fix round
  2): it stays for the whole edit, so step-by-step undo of several deletions, also after other
  changes, is hidden too. A deletion that swallows such gaps keeps them, and putting the deleted
  text back puts them back. Any gap goes on a Spoiler toggle-off there.
  `build` also refuses (the error toast) an edit whose text holds the whole text of one of the
  message's spoilers anywhere not under a spoiler or toggled off by the user (e.g. the hidden
  word cut and pasted elsewhere). Text the user toggled off ("freed") follows the text but never
  grows over an insertion: text typed or pasted into freed text splits it and is not freed (final
  re-review); only a paste of the composer's own clip of freed text is freed again. Desktop has no
  such check (its editor moves spoilers with the text).
  - **Accepted, fail-closed:** the check is by text, so a very short spoiler (one character, or
    only a mention's U+FFFC) refuses an edit that shows the same text anywhere else, unless the
    user toggled that spot out of a spoiler.
  - **Diff check (fix round 3 ruling), the history-free guard:** `build` aligns the message's
    text with the text to send (Myers' shortest edit script over code points, so halves of two
    different emoji never match; mentions as their U+FFFC on both sides). Every original spoiler
    character the alignment keeps unchanged must be under a spoiler or in text the user toggled
    out of one; else the edit is refused (error toast). It does not depend on how the text got
    there (undo order, a caret the browser leaves elsewhere, nested deletions), so the shadow and
    its gaps are only a UX aid that keeps retyped and restored hidden text hidden.
    - Fail-closed: while original hidden text may still be in the text (the shadow holds some, a
      deletion left a gap, or hidden text ever left the shadow other than by the user's Spoiler
      toggle-off: sticky, fix round 5), an edit that changes hidden text and is more than 2000
      changes away from the message is refused. Only a Spoiler toggle-off with no hidden text
      ever deleted lifts that bound. Hidden text
      only in the unchanged start or end needs no alignment.
    - Cost: O((N+M)·D) with D ≤ 2000; at the 64 Ki limit the worst measured inputs (periodic text
      with about 2000 scattered changes) take up to about 0.5 s, on the user's own Send only.
    - Accepted residual: hidden letters retyped one key at a time away from their gap, and
      alignment-ambiguous single letters (a hidden letter the alignment explains as deleted,
      with an equal letter typed elsewhere instead). The content check still refuses a spoiler's
      whole text.
- **Styles travel with cut, copy, paste and drag inside the composer, INFERRED (Desktop's
  quill keeps formats on its own clipboard and drag, fix round 4):** a cut, copy or dragstart
  keeps the selected text and its runs (and text the user toggled out of a spoiler) in renderer
  memory, relative to the selection. A paste or drop whose own text/plain (CRLF as LF) equals
  that text gets the runs back at the insertion point; spoiler runs also join the shadow. Other
  text is plain. The system clipboard is never read beyond the event's own data. A cut or
  drag-move of spoiler text leaves a gap at the source, as a deletion does.
- **A paste that misses the clip, INFERRED (fix round 5 ruling, final review C1):** when the
  edit starts, the composer takes the edited message's original spoiler text (each spoiler run's
  text as the composer shows it, as its adjacent code-point pairs, in memory, for this edit only;
  nothing outside an edit, and it never grows). Any one input that inserts 2 or more code points
  (a paste, drop, IME commit, autocorrect, an X11 middle-click, clipboard history, a redo without
  a paste event; not one key) has each run of 2 or more of them that equals a part of that text
  hidden (spoiler and shadow). So hidden text deleted key by key or in pieces and put back, or
  copied without a copy event (X11 PRIMARY) and pasted, is hidden. Text the user freed by a
  Spoiler toggle-off is exempt, also when it is cut or copied and pasted back through the clip
  (the clip's runs and freed text go on first). An unrelated insertion that shares a pair with
  the original spoiler text (e.g. "re", "ec" in "the record" while editing "secret") gets that
  pair hidden too (fail-closed; the user can toggle it off).
  - **Bound, fail-closed:** at most `LIMITS_SPOILER_SOURCE` (= `LIMITS.sendText`, 64 Ki) code
    points of original spoiler text; past it (only from a view past the core's bound) every edit
    of that message is refused (error toast).
  - **Accepted residuals:** hidden letters retyped one key at a time away from their gap, and
    alignment-ambiguous single letters (see the diff check above); the content check still
    refuses a spoiler's whole text.
- **Styles on a mention, INFERRED (Desktop's mention is one atomic embed, final review I1):** a
  toggle (toolbar or shortcut) on a selection that reaches into a mention snaps outward to the
  whole "@Name", so a style shown as on is the style sent (R6 maps only the "@" to the mention's
  U+FFFC). In the mirror the mention's own fill gives way to a spoiler's grey or the monospace
  stand-in's fill (its text in the mirror's colour).
- **Where a change was (`Mentions.sync`, final review M1):** an insertion that the textarea
  leaves selected (undo re-selects the text it restores) is placed at that selection; else one
  ending at the caret (typing), else one starting at it; else between the common prefix and
  suffix.
- **At most 250 runs of a style (`LIMITS.ranges`, the core's `MAX_RANGES`), INFERRED:** a
  toggle-on that would make a 251st run does nothing. A toggle-off may split a run once at the
  cap (251 runs, so a part can always be un-spoilered); a further split past 251 does nothing,
  and a text with 251 runs is not sent (error toast) until one goes. Desktop has no cap in the
  editor (its sender drops ranges past `MAX_PER_TYPE`). The toolbar and the shortcuts give no
  feedback for a refused toggle: the button's `aria-pressed` stays as it was, and a refused
  shortcut on a usable selection is still `preventDefault`ed (fix round 1), so the browser's own
  key (Ctrl+E search, Ctrl+Shift+B bookmarks bar) does not run instead.
- **Shortcuts, CONFIRMED** (`ts/quill/formatting/menu.dom.tsx` L109-115): `$mod+B` bold,
  `$mod+I` italic, `$mod+E` monospace, `$mod+Shift+X` strikethrough, `$mod+Shift+B` spoiler,
  `$mod` being ⌘ on macOS and Ctrl elsewhere, bound through tinykeys
  (`createKeybindingsHandler`). tinykeys' `matchKeybindingPress` compares a key name
  case-insensitively with `KeyboardEvent.key` (or exactly with `.code`, which "B" never equals),
  and rejects any modifier among Shift, Meta, Alt and Control that the binding does not list. So
  Desktop matches the typed letter: on Dvorak, Ctrl+C (physical `KeyI`) stays copy and Ctrl+X
  (physical `KeyB`) stays cut. signal-web (`main.ts` `formatKey`, first in the composer's
  keydown) does the same (fix round 1 ruling): `e.key` upper-cased equals the letter, Shift must
  match, never with Alt, never with ⌘ and Ctrl together, and on macOS Ctrl alone is not `$mod`.
  No `e.code` fallback: on a layout without Latin letters (e.g. Cyrillic, `e.key` "и") the
  shortcuts do nothing, as in Desktop. macOS is `/Mac|iPhone|iPad/` on `navigator.platform`
  (plan R10, read from the renderer's own window).
- **Shortcuts with no selection, DIFFERS (plan R4):** with a collapsed caret or a newline-only
  selection a shortcut does nothing and is not `preventDefault`ed, so the browser's own key (e.g.
  Ctrl+E, Ctrl+I) still runs. Desktop toggles a format at a collapsed caret (quill's caret
  formats); signal-web has none (R3).
- **Toolbar, CONFIRMED** (`menu.dom.tsx` L157-186, L345-387, `formatShortcut` L40-54):
  shown while the editor has focus and a non-empty selection that is not newline-only; buttons
  Bold, Italic, Strikethrough, Monospace, Spoiler, each with its guide and shortcut (macOS `⌘B`,
  `⌘⇧X`; else `Ctrl+B`, `Ctrl+Shift+X`). Strings exactly Desktop's (`texts.ts` `FORMAT_TEXT`,
  icu keys there). A style shows as pressed when the whole selection has it
  (`isStyleEnabledInSelection`, L260-266); a press sets it on the whole selection when it is off
  anywhere, else removes it (`toggleForStyle`, L268-270). signal-web (`render.ts`
  `renderFormatToolbar`): a `div.format-toolbar` `role="toolbar"` of `button`s with
  `aria-pressed`, `title` "Bold Ctrl+B" etc. and an `aria-hidden` glyph (B, I, S, M, ▓); roving
  tabindex with ←/→ (Home, End). `pointerdown` and `mousedown` anywhere on the bar (its buttons,
  padding and gaps) are `preventDefault`ed, so the textarea keeps focus and its selection (also
  on a tap; headless Chrome e2e `touch_selection_shows_the_toolbar_inside_the_window`).
- **Toolbar focus, INFERRED:** it shows again when the textarea regains focus with a usable
  selection (Desktop's `onEditorChange` runs on focus). It is hidden on the textarea's blur unless
  focus moved into the toolbar (Tab from the textarea reaches it; a keyboard press keeps focus on
  the same button), when focus leaves the toolbar for anything but the textarea, and when the
  selection collapses or becomes newline-only.
- **Escape, DIFFERS (fix round 1 ruling):** Desktop's format menu has no Escape binding
  (`menu.dom.tsx`), and the composer's `onEscape` (`CompositionInput.dom.tsx`) closes the emoji
  completion, then the mention completion, then lets the key propagate. signal-web keeps that
  order: Escape goes to the emoji or member list, an edit (left) or a reply (dropped) as before,
  one Escape each, the toolbar going with the text or staying while the selection does. Only
  when none of them is open does Escape in the textarea hide the toolbar (signal-web's own
  addition). Escape with focus inside the toolbar always hides it, also during an edit or a reply
  (which it leaves as they are), and focus goes back to the textarea. Either way the toolbar stays
  hidden until the selection changes.
- **Toolbar placement, DIFFERS (plan R9):** Desktop centres the menu above the selection
  (`side="top"`). signal-web: centred over the selection's first line, measured from a `Range`
  over the mirror's text (the textarea has no selection rects), 8 px above it; below the line
  when the window has less than the toolbar's height plus 8 px above the line. Its x is clamped
  inside the composer's box; its y is not (the plan's "clamped inside the composer's box" read
  with R9): on a one-line composer there is no room above the line inside it, so the toolbar
  lies over the message list (`z-index: 2`, not clipped), as Desktop's popover lies over the
  timeline. Not checked: whether Android's own selection bar (Cut, Copy, Paste) overlaps it on a
  real phone; the e2e uses touch emulation and a programmatic selection. Placed by CSSOM `--fmt-x`/`--fmt-y` (px from `div.compose-input`),
  re-placed on the textarea's scroll. Nothing new crosses the port.

### 9.3 Encoding on send (`compose.ts` `StyleSpans.list`, core `style_ranges`)

- **Runs, CONFIRMED** (`ts/quill/util.dom.ts` `getTextAndRangesFromOps` L143-250,
  `extractAllFormats` L97-141): each style is tracked on its own, one range per maximal run of
  that style, closed when the style ends; styles overlap freely; a newline-only op neither
  breaks nor ends a run (L159-162); a mention's placeholder inside a run is covered by it.
  signal-web keeps one sorted, non-overlapping, non-touching list of runs per style, so each run
  is one range.
- **Order, DIFFERS (plan R2):** signal-web sends ranges sorted by `(start, style)`, style order
  bold, italic, spoiler, strikethrough, monospace (the core's `Style` order); Desktop emits them
  in closing order. Receivers do not depend on the order (Desktop does not sort, §4.7).
- **Mentions, INFERRED (plan R6):** a style covers a mention's U+FFFC when it covers the
  mention's first composer character ("@").
- **Limits, INFERRED:** at most 250 ranges per style (`LIMITS.ranges`), see §9.2.
- **Typing at a run's edge, DIFFERS (plan R3):** see §9.2; the sent ranges follow the runs.

### 9.4 The composer's styled mirror (`render.ts` `renderDraftMirror`, `measureStyleLook`, `lookSamples`)

- **Composer look, CONFIRMED** (`stylesheets/components/CompositionInput.scss` L523-537):
  spoiler text stays visible on a grey background, monospace in the monospace font. Desktop's
  composer is a rich-text editor (quill) that draws the styles itself.
- **A mirror behind the textarea, DIFFERS (plan R5):** signal-web keeps its plain `<textarea>`
  (the untrusted renderer gains no editable HTML). Its glyphs are transparent
  (`caret-color: var(--text)`) over `div.compose-mirror` (`aria-hidden`, `inert`, no pointer
  events), which draws the same text from text nodes in spans with a class only. The textarea's
  own box is as before (fix round 1 ruling: line height `normal`, no scrollbar gutter, the same
  width). The mirror copies it: the same border width, padding, font size and wrapping, the
  textarea's computed line height, and a right padding grown by the textarea's scrollbar width
  while one shows (`ta.offsetWidth - ta.clientWidth` minus the borders, set by CSSOM in
  `refreshMirror`); it follows the textarea's scroll. A trailing newline gets a zero-width space
  so the last line keeps its height. With no styles, the composer's text and geometry are
  pixel-identical to before at 1600 and 380 px (one-off headless Chrome comparison against the
  previous build); only the anti-aliasing of the 12 px rounded corners differs slightly (the
  mirror's background and the textarea's border are two layers there).
- **Grapheme clusters, INFERRED (accepted):** style edges are widened to whole surrogate pairs,
  not to grapheme clusters. A ZWJ emoji sequence (or a base with combining marks) split by a
  style edge is drawn as separate text nodes in the mirror, so its shaping may differ from the
  textarea's (the caret can drift within that line). Snapping to clusters would need
  `Intl.Segmenter`; not done.
- **Metric-neutral looks, DIFFERS (plan R5):** every mirror style must keep each character's
  advance width, or the caret drifts from the drawn text. Strikethrough (a decoration) and
  spoiler (a background) always do. Bold, italic and monospace use their real look only when
  `measureStyleLook` (on every mirror redraw, in a hidden `span.look-probe` in the mirror) finds
  that it keeps the widths of the probe `"Wjil0Oa mM"` (each look alone) and of the draft's own
  text in that look (`lookSamples`: each piece in its looks together, so bold italic is measured
  as such): every line whole within 0.5 px (kerning, ligatures) and each of its characters alone
  within one layout unit (1/64 px). A sum alone is not enough: on the CI runner (DejaVu Sans,
  DejaVu Sans Mono) the monospace probe was 0.11 px from the plain one while each glyph differed
  by up to 5.8 px, and the caret drifted 5.4 px (CI fix, 2026-12-28). A failing piece makes each
  of its looks the stand-in, and the rest is measured again. Else bold is a 0.035em text stroke,
  italic a dotted underline, monospace a `var(--subtle)` background. With the system UI font of
  headless Chrome on the dev machine all three are the stand-ins; with DejaVu Sans, italic (an
  oblique of the same widths) is real. Widths are measured in batches (one hidden span per
  width, appended together, one layout per batch; at most one more batch per look made neutral).
  The probe's plain width is measured on every redraw, even with no styles: one forced layout
  of a short span per keystroke (review round 2: accepted; it detects font and zoom changes).
  Only the probe's and single characters' widths are kept between redraws (`LookWidths`, an LRU
  of at most 16384 entries and 2 MiB of keys; a zero width is a known 0); whole lines are
  measured again on each redraw, never kept. Work per redraw is bounded: past
  `LOOK_SAMPLE_CAP` (4096 code units of bold, italic or monospace text in all) those looks are the
  stand-ins, unmeasured. The cache is cleared on a composer build, when `document.fonts`
  finishes loading, and when the probe's own width changes.
  The measure fails closed: zero or non-finite widths (a mirror not laid out) or a throwing
  measure give the stand-ins. The sent ranges are the same either way.
- **Mentions in the mirror, INFERRED:** the "@Name" keeps the mention colours but neither the
  bubble's 2 px padding nor its bidi isolate (both would move the glyphs).
- **Spoiler grey, DIFFERS (dark):** Desktop's `$color-gray-25` (`#b9b9b9`, light) and
  `$color-gray-45` (`#848484`, dark; `stylesheets/_variables.scss` L28/L30). Light keeps
  `#b9b9b9` (text 8.6:1). Dark `#848484` gives the text 3.0:1, so it is darkened to `#686868`
  (4.5:1, `test/contrast.test.mjs`).
- **Selection, INFERRED:** the textarea's `::selection` is see-through (`--draft-selection`,
  the accent at 28 % dark / 25 % light), as the textarea lies above the mirror: an opaque one
  (`var(--primary-soft)`) hid the selected text. While selected, the text keeps 4.5:1 on the
  surface (dark 6.55, light 9.34), the monospace stand-in's subtle fill (5.59 / 8.04) and a
  mention (`--primary-soft-text` on `--primary-soft`: 4.68 / 4.81). **Named exception:** spoiler
  text on the dark spoiler grey drops to about **2.98:1** while selected (4.54:1 unselected;
  light 5.31:1); any accent tint on that mid grey lowers it, and a darker grey no longer reads as a
  spoiler. Asserted as such in `test/contrast.test.mjs` (`SELECTED_SPOILER_MIN`); owner sign-off
  in the PR.

## 10. Voice notes

Spec: `docs/superpowers/specs/2026-12-27-calls-voice-styles-design.md` (goal 2). Desktop
`signalapp/Signal-Desktop` `main` @ `2ad75a9d` (8.42.0-alpha.1).

### 10.1 Desktop's voice-note format

- **Content type, CONFIRMED** (`ts/state/ducks/audioRecorder.preload.ts` L191,
  `ts/types/MIME.std.ts` L24): `audio/mpeg` (`AUDIO_MPEG`).
- **Container and codec, CONFIRMED** (`ts/services/audioRecorder.dom.ts` L22, L79,
  `packages/lame/wrapper.c` `lame_set_mode(gf, MONO)`): MP3 (LAME, MPEG audio Layer III), mono.
- **Encoder settings, CONFIRMED** (`ts/workers/mp3Encoder.std.ts` L13-14, L21-25,
  `packages/lame/wrapper.c` `wrapper_init`): VBR `vbr_mtrh`, VBR quality `q = 7`, max bitrate
  90 kbps.
- **Sample rate, CONFIRMED** (`audioRecorder.dom.ts` L21, `mp3Encoder.std.ts` L23): the
  `AudioContext`'s (`globalThis.sampleRate`); the context is made without options, so it is the
  device's rate (typically 48 000 Hz).
- **Input, CONFIRMED** (`audioRecorder.dom.ts` L114-118, `mp3Encoder.std.ts` L73):
  `getUserMedia({ audio: { channelCount: { ideal: 1 } } })`, first channel only.
- **VBR header, CONFIRMED** (`audioRecorder.dom.ts` L97-99): the LAME tag frame is written over
  the first frame after the flush.
- **Attachment flag, CONFIRMED** (`audioRecorder.preload.ts` L194, `protos/SignalService.proto`
  L926-931): `AttachmentPointer.Flags.VOICE_MESSAGE` = 1.
- **Waveform, CONFIRMED** (`ts/util/waveformBuilder.std.ts` L5-86, proto L957-959):
  `audioWaveform` (field 21), at most 100 bytes, 0 silence … 255 loudest: the RMS per bucket,
  `toPeak` = `round(max(0, 10·log10(ms) + 60) / 60 · 255)`.
- **Duration, CONFIRMED** (`mp3Encoder.std.ts` L54-56, `ts/util/uploadAttachment.preload.ts`
  L226-229): `audioDurationSeconds` (field 22, float) = samples / sample rate.
- **Live level, CONFIRMED** (`mp3Encoder.std.ts` L17-18, L100-116, `audioRecorder.preload.ts`
  L25): a peak every 100 ms (`PEAK_EVERY_S = 0.1`), mean square → `toPeak`; the strip keeps the
  last 400 (`MAX_PEAKS`).
- **Maximum length, CONFIRMED** (`ts/components/CompositionRecording.dom.tsx` L73-104): one hour
  (`DurationInSeconds.HOUR`), then "Voice message recording stopped because the maximum time
  limit was reached." with Discard / Send anyway.
- **Switching apps, CONFIRMED** (`CompositionRecording.dom.tsx` L45-51): the recording stops into
  a draft on window `blur`.
- **Voice or plain audio, CONFIRMED** (`ts/util/Attachment.std.ts` `isVoiceMessage`, facts 4.6):
  the `VOICE_MESSAGE` flag, or audio with no file name (the legacy Android rule). signal-web:
  `AttachmentView.voice` (core `MessageView::from`), with an empty file name counted as none,
  as for quotes.
- **Audio test, CONFIRMED** (`ts/util/Attachment.std.ts` L190-197, `ts/types/MIME.std.ts`
  L51-52): the type starts with `audio/` and does not end with `aiff`. signal-web: core
  `model::is_audio`, shared with the quote kind (facts 4.6).

### 10.2 Receive bounds

- **Desktop, CONFIRMED** (`ts/textsecure/processDataMessage.preload.ts` L78, L153-158,
  `ts/util/isValidDuration.std.ts` L4-6): the waveform is cut to 100 bytes; the duration is
  kept only if it is a finite number `>= 0`.
- **signal-web (core `receive::attachment_ref`, kept in `MessageRecord::V9`):** the waveform is
  cut to 100 bytes (`MAX_WAVEFORM`); the duration is kept only when finite and within
  `0 ..= 86_400` s (`MAX_AUDIO_DURATION_MS`), stored in whole ms (rounded). A pointer left with
  an empty waveform and no duration keeps no audio metadata. Test
  `hostile_audio_metadata_is_bounded_or_dropped`.
  - **DIFFERS: an upper bound of 24 h** on the duration (Desktop has none). Desktop's own
    recordings stop at one hour, so no Desktop voice note is affected.
  - **DIFFERS (R10): audio metadata only on audio types.** Desktop keeps a waveform on any
    attachment; signal-web keeps waveform and duration only where `is_audio` holds (a smaller
    surface; nothing but audio shows them).
  - Revisions of an edited message keep no audio metadata (edits keep the original's
    attachments, facts 3.6; the current list carries it).

### 10.3 Sending

Desktop's sent fields are the ones in 10.1: `audio/mpeg`, `VOICE_MESSAGE`, `audioWaveform`
and `audioDurationSeconds`. The core sends them the same way (`send::attachment`,
`client::parse_voice`; tests `a_voice_note_goes_out_as_desktop_sends_it`,
`a_voice_note_that_is_not_mp3_or_has_a_caption_is_refused`,
`a_voice_note_out_of_bounds_from_rust_is_refused`). signal-web adds its own checks on the send
side:

- **DIFFERS: duration bounds.** The duration must be finite, at most 3601 s
  (`MAX_VOICE_SECONDS`: Desktop's one-hour stop plus a second for the encoder flush), and at
  least 1 ms once rounded to whole ms, as it is stored and sent. The waveform is at most 100
  bytes. Desktop checks nothing on send; its recorder never produces anything outside these
  bounds. Anything else is `bad voice note`, both from the shell's JSON and on the Rust path.
- **INFERRED: no caption, file name, mentions or styles.** Desktop's recorder sends a voice
  note with none of these (`audioRecorder.preload.ts` L191-194 builds the attachment from the
  recording only). signal-web refuses a voice note that has any of them, with `bad voice note`,
  before anything is stored or uploaded. A reply is allowed (R6).
- **The MP3 sniff rule (core `sniff`).** Bytes count as `audio/mpeg` when they start with an
  ID3v2 tag (`ID3`, major version 2..=4, syncsafe size). They also count when they start with an
  MPEG audio Layer III frame header and, if the file is longer than that frame, a second valid
  header follows at the frame's length. A voice note must sniff as `audio/mpeg`.
  - **Side effect:** ordinary `.mp3` files are now sent as `audio/mpeg` instead of
    `application/octet-stream`. They keep their file name and carry no flag. Desktop sends the
    file's real MIME type too, so this moves signal-web closer to Desktop.

### 10.4 The player

The renderer's player (`renderAudioPlayer`, `ui/src/renderer/render.ts`) follows Desktop's
`MessageAudio`. Tests: `player_has_desktops_controls_and_labels`,
`first_play_fetches_and_plays_from_a_blob_url`, `a_rejected_play_after_download_returns_to_play`.

- **Bars, CONFIRMED** (`ts/components/conversation/MessageAudio.dom.tsx` L83-86,
  `ts/hooks/useComputePeaks.dom.ts` `waveformToPeaks`,
  `ts/components/conversation/Waveform.dom.tsx`):
  47 bars (`BAR_COUNT`), each the mean of its stride of the waveform / 255. Heights are
  `max(4, 20 · value)` px (2 px before the download); bars before the position are played, and
  the bar at the position is drawn full height. signal-web: `AUDIO_BARS`, `waveformBars`.
- **Rates, CONFIRMED** (`ts/components/PlaybackRateButton.dom.tsx` L85-123,
  `stylesheets/components/PlaybackRateButton.scss` L52-53): `1, 1.5, 2, 0.5`, cycled; the texts are
  "1", "1.5", "2", ".5" with a CSS "×". signal-web: `PLAYBACK_RATES`, `nextRate`.
- **Rate button only while playing, CONFIRMED** (`MessageAudio.dom.tsx` L368-377): it is
  shown while the player plays and acts only on a loaded player (`if (active)`); Desktop scales
  it to 0 in place. signal-web does the same (`transform: scale(0)`): it stays focusable, so
  focus on it is kept when a note ends, and its slot stays.
  - **DIFFERS (a11y): no hidden tab stop.** Desktop's button is always `tabIndex 0`, so the
    scaled-away button is an invisible tab stop that screen readers announce. signal-web gives
    the hidden button `tabindex="-1"` and `aria-hidden="true"`, and removes both when it shows. A
    button that has focus when it hides keeps it, and gets both once focus has moved on (a
    window blur keeps it the active element, so it stays as it is); a focused button never has
    them. Test `a_hidden_rate_button_is_no_tab_stop_or_announcement_unless_it_has_focus`.
- **Time, CONFIRMED** (`MessageAudio.dom.tsx` L341-348, `ts/util/durationToPlaybackText.std.ts`
  L9-27): the file size until the bytes are downloaded, or when the duration is under 1 s or not
  valid; otherwise the countdown (duration − current time), as `m:ss` or `h:mm:ss`. signal-web:
  `playbackText` (`ui/src/playback.ts`) and `formatSize`.
- **Seek keys, CONFIRMED** (`ts/components/conversation/WaveformScrubber.dom.tsx` L35-36,
  L86-93): ArrowUp and the arrow towards the end +1 s, ArrowDown and the arrow towards the start
  −1 s, PageUp +5 s, PageDown −5 s. The player is left-to-right, so ArrowRight is forward.
  Moving the position plays a paused player (`MessageAudio.dom.tsx` `updatePosition`). Test
  `seek_keys_move_by_desktops_steps`.
- **Labels, CONFIRMED** (`_locales/en/messages.json` L7646, L7650, L7662): "Play audio
  attachment", "Pause audio attachment", "Playback time of audio attachment".
- **One at a time, CONFIRMED** (`ts/services/globalMessageAudio.std.ts`, one global `Audio`):
  starting a player pauses the one that plays.
- **DIFFERS (R9): no computed waveform.** Desktop decodes audio without a waveform
  (`computeWaveform`) to draw its bars; signal-web draws a plain seek bar instead, so untrusted
  bytes are never decoded by WebAudio in the renderer.
- **signal-web only: memory.** The bytes come from `openAttachment` ("view") and play from a
  `blob:` URL (renderer CSP `media-src blob:`) on an `<audio>` element that is never in the DOM
  (`ui/src/renderer/audio.ts`). A chat switch, lock, screen change or the shell's `wipe` (lock,
  stop, unlink) pauses it and revokes the URL (`revokeAll`). Bytes no player waits for are
  zero-filled, and so are an image tile's that nothing waits for. Taken bytes (a player's or an
  image tile's) are zero-filled right after `new Blob()` copied them (it copies at once).
  INFERRED: the `Blob`'s own copy is the browser's and cannot be zero-filled (as for the shell's
  preview and saves, 10.6); it is released when its URL is revoked and nothing references it.
  Tests `unclaimed_image_bytes_and_blob_copied_bytes_are_zero_filled`,
  `audio_bytes_a_player_takes_are_zero_filled_after_the_blob_copy`. A `play()` refused after a
  slow download (the click's activation expired; `autoplay=()` stays) returns the button to
  Play with the bytes kept, and the next click plays at once.
  - **Play while loading asks again**, as an image tile's Show does: the shell de-duplicates a
    request in flight, so a request it dropped (Play right after Cancel, before the worker's
    "cancelled" answer) never leaves the tile loading for good (test
    `play_cancel_play_recovers_when_the_cancelled_answer_comes`).

### 10.5 Encoding in the shell

The trusted shell records and encodes (`ui/src/voice.ts` `VoiceRecorder`, the AudioWorklet
`ui/src/voice-worklet.ts`). Tests: `ui/test/voice.test.mjs`, `scripts/test/voice-record.test.mjs`.

- **R1: Desktop's own encoder, CONFIRMED** (`ts/workers/mp3Encoder.std.ts`,
  `ts/services/audioRecorder.dom.ts`, `packages/lame`): Desktop encodes in an AudioWorklet with
  its `@signalapp/lame` build. signal-web vendors that package unmodified
  (`web/vendor/lame/`, pinned by sha256 in `web/vendor/README.md`, test
  `vendored_lame_matches_its_pinned_hashes`): emscripten `-sWASM=0 -sDYNAMIC_EXECUTION=0`, so
  plain JS (264 KB, loaded only when a recording starts) that needs no `wasm-unsafe-eval` and
  no `eval`. Browsers cannot make MP3 with MediaRecorder or WebCodecs; the spec's AAC/M4A
  starting point is replaced by the format Desktop sends.
- **The worklet, CONFIRMED** (`mp3Encoder.std.ts` L13-119): `new Encoder({ q: 7, sampleRate,
  bitRate: 90 })`, the first input channel only, a copy of every encoded chunk posted, a level
  (`toPeak` of the mean square) every `round(sampleRate · 0.1)` samples, and on "stop" the flush,
  the LAME tag frame, Desktop's waveform and samples / sample rate. signal-web's
  `signal-web-mp3` processor is the same; it imports only the encoder, so `toPeak` and
  `WaveformBuilder` are repeated from `voice.ts` (the node test runs the built worklet with the
  real encoder and checks both agree).
  - **DIFFERS: out-of-order messages change nothing.** Desktop's processor throws on a second
    "stop" or another message; signal-web's ignores them.
- **The recorder, CONFIRMED** (`audioRecorder.dom.ts` L20-147): the context first, then the
  worklet module and node (`numberOfInputs: 1, numberOfOutputs: 0`), then `getUserMedia` (the
  permission prompt comes when record is pressed), the source connected to the node. Stop posts
  "stop", stops the tracks at once and disconnects the source; the chunks and the final frame are
  joined and the LAME tag frame is written over the start.
  - **DIFFERS: one context per recording, closed afterwards.** Desktop keeps one global
    `AudioContext` (`warmup`). signal-web makes it inside the click (the page has
    `autoplay=()`) and closes it, with the node's port, when the recording ends, fails or is
    cancelled; the chunks are zero-filled once joined, and a cancelled recording's bytes (or the
    last result, on Discard) are zero-filled. Nothing is stored.
  - **DIFFERS: refusals.** Desktop asks its own permission flow first
    (`requestMicrophonePermissions`). signal-web maps a refused `getUserMedia`
    (`NotAllowedError`, `SecurityError`) to "denied" (R7's text) and anything else, such as a
    busy device (`NotReadableError`), to "error" (Desktop's `icu:voiceNoteError`), and leaves no
    track, node or context running (test `denied_or_busy_microphone_leaves_nothing_running`).
  - **The hour, CONFIRMED** (`CompositionRecording.dom.tsx` L73-104): at one hour the recorder
    stops by itself and reports it (`onLimit`); the recording up to then is kept for "Send
    anyway". signal-web checks it on every worklet message and on a clock timer, so a
    suspended context (no messages) still stops at the hour.
  - **signal-web only: failures.** A worklet `processorerror`, or a message outside Desktop's
    shapes and ranges (levels and waveform bytes are integers 0..255, at most 100 waveform
    bytes, a finite duration >= 0), ends the attempt: everything is released and zero-filled. During
    `start` it resolves "error" (also when it happens while the permission prompt is open);
    once recording it calls `onError`, and `stop()` gives null. While stopping, the node's
    port drains for a moment so a "complete" in flight is zero-filled.
  - **signal-web only: bounded stop.** `stop()` waits at most 3 s (`STOP_WAIT_MS`) for the
    worklet's "complete" (a hung worklet, or a suspended context after the hour timer), then
    ends as a failure: null, everything zero-filled and closed. `stop()` during `start` (the
    permission prompt) is `cancel()`: no recording starts and the late stream is stopped.
- **Output sample rate, CONFIRMED by running Desktop's build:** `wrapper.c` sets no output rate,
  so LAME picks it: at VBR quality 7 an input of 32 kHz or more (a 44.1 or 48 kHz context) gives
  **32 kHz** mono MPEG-1 Layer III frames (observed up to 96 kbps on white noise: MPEG-1 has
  no 90 kbps rate, 96 is the next one above the cap). A 16-24 kHz context gives MPEG-2 and
  8 kHz MPEG-2.5 frames; the core's sniff accepts all three (10.3). The context's own rate is
  the encoder's input rate and the duration's divisor, as Desktop. The core's tests sniff and
  send the vendored encoder's real output (`core/src/testdata/voice-lame.mp3`, 0.3 s of a tone
  at 48 kHz, made by `scripts/make-voice-fixture.mjs`; tests
  `sniffs_the_vendored_lame_encoders_output`,
  `a_voice_note_from_the_vendored_lame_encoder_is_sent_as_a_voice_note`).
- **R2: support check.** Recording is offered when `isSecureContext`,
  `navigator.mediaDevices.getUserMedia`, `AudioContext` and `AudioWorkletNode` exist
  (`browserVoiceEnv.supported`); otherwise the mic button says "Your browser can't record voice
  messages" (Task 5).
- **The worklet URL.** The shell's one script-URL policy (`signal-web-script-url`,
  `ui/src/script-url.ts` `scriptUrl`) allows exactly `./worker.js` and `./voice-worklet.js`.
  INFERRED from Chrome 158: `audioWorklet.addModule` is not a Trusted Types sink (a plain string
  loads), so the allowlist is the shell's own rule; the CSP's `script-src 'self'` still refuses
  a `data:` or `blob:` worklet (e2e `chrome_records_a_desktop_format_mp3_in_the_shell`).
- **Headers.** `Permissions-Policy: microphone=(self)` (every other feature stays `=()`,
  `autoplay=()` included) and the renderer iframe has `allow="microphone 'none'"` on top of its
  opaque-origin sandbox: in Chrome the iframe's `allowsFeature("microphone")` is false and its
  `getUserMedia` fails (`SecurityError`), while the top document records (e2e
  `the_renderer_iframe_has_no_microphone`, and on the shell's real frame,
  `the_real_renderer_frame_has_no_microphone_while_the_shell_records`). The shell CSP gains
  `media-src blob:` (the preview plays in the shell; the renderer's srcdoc is bound by the
  shell's CSP as well as its own).

### 10.6 Recording UI

The shell draws and runs every recording control (`ui/src/voice-strip.ts`, the controller
`ui/src/voice-controller.ts` with the shell's hooks injected by `ui/src/shell-app.ts`); the
renderer only offers its Send slot. The plan calls this 10.4; 10.4 is the
player (Task 3), so it is 10.6 here. Tests: `ui/test/shell.test.mjs` (the voice-note tests),
`renderer_offers_the_slot_only_for_an_empty_composer`, e2e
`the_shell_mic_slot_covers_the_renderers_send_button`.

- **The mic replaces Send in an empty composer, INFERRED** (Desktop's composer shows its mic
  in place of Send while there is no draft; spec "Desktop behaviour unchanged except where
  named"): signal-web offers the slot when the
  composer is empty, with no drafts and no edit, no renderer overlay open, and a chat that may
  send. The renderer's Send button keeps its box (`.send.slot`, `visibility: hidden`), so the
  composer does not move.
- **R3: shell UI at a fixed place.** `button.voice-mic` is in the top document at
  `MIC_SLOT_PX[layout]` (desktop and tablet 24 / 20 px from the frame's right and bottom, phone
  12 / 20; 44 px) plus the safe-area insets the frame is inset by. A renderer can only show or
  hide it (`voiceSlot`), never move it. It shows on the chats screen for the open chat only, while
  no shell dialog is open.
  - **DIFFERS: no mic in desktop's narrow window.** Below about 840 px the desktop layout wraps
    the chat under the list and the chats screen scrolls, so the Send button has no fixed place.
    The renderer offers no slot there (its Send button stays as it was) and offers it again when
    the window widens (`sendSlotFixed`, e2e at 800 px).
- **Label, CONFIRMED** (`_locales/en/messages.json` L1349): "Start recording voice message".
- **R2: unsupported browsers.** The mic is `aria-disabled` with `title` and name "Your browser
  can't record voice messages" (signal-web's own text, spec).
- **R12: one send at a time.** The voice send takes the shell's `sendingConv` gate; while any
  attachment send is in flight the mic is `aria-disabled`. The worker's `attachmentSend*` events
  for the shell's own voice send are not posted to the renderer (its queue never asked); the
  message arrives with the normal message events.
- **Only a trusted click.** The mic and every strip button act on `event.isTrusted` clicks
  only (a click, or Enter / Space on the focused button); Escape too. No renderer message
  starts, stops or sends a recording; `sendAttachment.voice` is refused from the renderer, and
  so is its `cancelAttachmentSend` of the shell's own voice upload. A `voiceSlot` off the chats
  screen or for a chat the worker did not announce is dropped.
  - **signal-web only: input protection.** A click on the mic in the first 500 ms after it
    appeared, and on the strip's Send in the first 500 ms of a phase that shows it
    (`VOICE_INPUT_GUARD_MS`), does nothing: the renderer decides when the slot shows, so it
    could flip the mic in under a click meant for its own Send. The strip names no chat (as
    Desktop's).
- **R4: the strip is a shell dialog docked at the bottom, INFERRED** (from Desktop's
  `ts/components/CompositionRecording.dom.tsx`, not checked line by line): it replaces the
  composer while recording, with Cancel, the timer (`m:ss`, `h:mm:ss` from an hour,
  `durationToPlaybackText`), the live level (the last 400 levels, newest on the right) and
  Send.
  - **signal-web only: Stop** ("Stop", name "Stop recording"; the spec's button, Desktop has
    none): stops into the preview.
  - **signal-web only: no Stop or Send before the microphone records.** While the permission
    prompt may show, the strip offers Cancel only.
  - **The hint, CONFIRMED** (L1357): "Voice messages are limited to one hour. Recording will stop
    if you switch to another app."
  - **Escape is Cancel / Discard / OK, CONFIRMED** (`useEscapeHandling(onCancel)`); on phone
    and tablet a back is too (the strip has its own history entry, as every shell dialog).
    While "sending" both do nothing (the voice note already left; as Desktop, no cancel once
    sent): after a back the browser steps forward to the strip's own entry again
    (`NavHistory.keepDialog`, `history.go(1)`).
  - **signal-web only: no push from popstate.** Chrome's history-manipulation intervention
    marks the entry a page pushes from without user activation as one its back button skips,
    and a back gives the page no activation. Pushing the strip's entry again inside `popstate`
    would so have a later back skip the chat's entry (closing two levels at once, or leaving
    the app). Stepping forward to the existing entry adds none. e2e
    `a_back_while_sending_keeps_the_strip_and_its_own_history_entry_in_chrome` (phone layout,
    the real shell and `browserHistoryEnv`; the back is the mouse's back button): the strip
    stays on its own entry (same state, no new entry) over two backs. INFERRED: CDP gives no
    back that applies the intervention (neither the mouse's back button nor
    `Page.navigateToHistoryEntry` skipped even entries pushed at load without activation), so
    the e2e checks that nothing is pushed, not Chrome's skipping itself. Known limit: the
    browser may drop the `go(1)` (its flooding guard), or another back may race it; the strip is
    then left without an entry, so the next back closes the chat under it (nothing leaves the
    app, nothing reopens; `ui/src/nav.ts`'s known limits).
  - **signal-web only: a worker failure while sending** (its error event) shows the error with
    "OK": no answer will come (test `a_worker_failure_while_sending_shows_the_error_and_ok_closes`).
    The worker may still run after an error event, so with a voice note the core has not stored
    waiting, the shell terminates it: it can never store the note behind the error (no
    duplicate when the user records again). The strip stays modal with the error, so the
    renderer cannot queue new requests to the dead core; closing it (OK, Escape or a back)
    shows the locked view (`forceLock`), which clears every pending set (text sends, group
    retries, views, saves, keeps), and the next unlock starts a fresh worker (test
    `a_worker_failure_while_a_voice_note_waits_terminates_the_worker`). What the shell still
    waited for at the termination is answered as failed first, as the worker does with no
    session. INFERRED: a worker's `message` and its `error` event are separate tasks, in an
    order neither the spec nor the code fixes, so `attachmentSendStarted` may be posted but not
    yet handled when the error arrives. The shell then terminates a worker whose core already
    stored the note: the upload never runs (no duplicate is delivered), and the note is left as
    a lock-grace `forceLock` mid-upload leaves one.
    The worker answers every voice send it drops: none without a session ("locked"), and a
    lock or unlink answers the one running ("locked", before the new state, so no late answer
    reaches a new session). There is no time limit on "sending" (a large upload on a slow link
    can take long; Desktop has none).
  - **Reset** still asks a worker that was slow to start or reported an error (test
    `a_slow_or_erroring_worker_still_gets_the_reset`). With no worker (`worker === null`) the
    dialog would not open and its click would send nothing, the locked view saying the reset
    failed; that is a defensive check no path reaches (with chats shown and no dialog open the
    worker is never null), so no test covers it.
  - While it is open the renderer is inert (as for every shell dialog). That also covers the
    spec's non-goal "recording while switching chats".
- **Switching apps, CONFIRMED** (`CompositionRecording.dom.tsx` L45-51): a window `blur`, and a
  tab hidden (`visibilitychange`), stop the recording into the preview (the encoder flushes;
  the clip keeps its LAME tag). During the permission prompt a blur is not acted on, and
  focus is not checked when the microphone opens (the recording was started by the user's
  trusted click). A tab hidden by then ends the attempt: nothing was recorded, nothing is
  kept, and the strip shows the error (never a silent close).
- **The hour, CONFIRMED** (L73-104): "Voice message recording stopped because the maximum time
  limit was reached." with "Discard" and "Send anyway".
- **Errors.** "There was an error with the voice recorder." (L1365) for a failed or busy
  device, a worklet failure while recording (`onError`), a stop that gives nothing (the worklet
  did not answer within 3 s, or its result was unusable), a tab hidden when the microphone
  opens and a worker failure while sending: never a silent end. These come with "OK"; refused
  sends are under "Sending". A refused permission shows R7's text: "To send voice messages,
  allow Signal Web to access your microphone." (DIFFERS: Desktop's says "Signal Desktop").
  Both with "OK".
- **R5: the preview plays in the shell, INFERRED** (from Desktop's `CompositionRecordingDraft`):
  play / pause (Desktop's audio labels, L7646, L7650), the time (the countdown while it plays, as
  the player), "Discard" and "Send". It plays from a `blob:` URL made on the first Play and
  revoked when the strip closes; the clip never reaches the renderer.
- **Sending (signal-web only).** Send moves a copy of the clip to the worker and the strip shows
  "sending" (the time, Send waiting) until the core stored the message (`attachmentSendStarted`);
  then it closes as sent and the shell's clip is zero-filled. A refusal before that which may
  pass later (`cancelled`, `upload in progress`, `retry in progress`, `network`, `locked`,
  `send failed`; with or without `notSaved`), and a shell refusal that may
  pass later (a send in flight), shows Desktop's error text with "Discard" and "Send" (send
  again); the clip is kept until then and zero-filled on Discard. A refusal that would come
  again with the same clip, chat and reply shows the same text with "Discard" only: the core's
  C3 codes (`not-member`, `admins-only`, `pending`, `ended`), `too-large`, `bad voice note`,
  `identity changed` (signal-web has no accept-safety-number action: a retry fails the same
  until a new message from the contact brings its new key) and the other malformed-send codes
  (`VOICE_REFUSAL`, every code classified; test
  `core_refusals_that_would_come_again_offer_discard_only`), and the shell's own (a reply this
  chat never showed, an unknown chat, bad metadata; tests
  `a_chat_no_longer_known_is_refused_with_discard_only`,
  `bad_metadata_is_refused_with_discard_only`). A failure after the
  message was stored shows on the stored message; one whose failed state could not be saved
  (`notSaved`) is told to the renderer as a fixed send error (`sendErrorText`).
- **No Retry for a failed voice note.** The renderer never had the clip (R5), and the core's
  resend needs the file again, so a stored failed voice note offers Remove only (the renderer's
  "again" mode; test `a_failed_voice_note_offers_remove_and_no_retry`).
- **The strip's history entry** (phone, tablet) never takes from the renderer's nav budget: the
  user opened it on a shell control, so a back always reaches it.
- **The slot follows the chat.** A take-back (`voiceSlot show: false`) always counts, also with no
  chat open; the shell drops its slot when the open chat changes or closes, so a reopened chat
  shows the mic only once the renderer offers it again.
- **R6: a voice note may quote, CONFIRMED** (`ts/state/ducks/composer.preload.ts` L758,
  L770-778): the renderer's `voiceSlot` carries the reply; the shell checks it with `replyOk`.
  After the send the renderer is told (`voiceState idle, sent: true`) and drops its reply bar.
- **Memory.** Send transfers a copy of the clip to the worker; the shell keeps its own until the
  core stored the message (then it is zero-filled), so a refusal before that can be sent again.
  Cancel, Discard, OK after a failed send, a lock, unlink, reset, a remount and a stop zero-fill
  it, close the context and the worklet's port and stop the tracks. INFERRED: the preview's
  `Blob` is the browser's own copy (as for saves); it is released when its URL is revoked and
  nothing references it. The preview's `<audio>` is paused, its `src` removed and `load()`
  called, so it lets go of its media.
- **R11: no Ctrl/⌘+Shift+Y.** Desktop's shortcut ("Begin recording voice note",
  `ts/components/conversation/AudioCapture.dom.tsx` L42-52) would need the renderer to start
  recordings. DIFFERS.

## 11. Typing indicators

Spec: `docs/superpowers/specs/2026-12-28-typing-indicators-design.md` (approach 1,
core-driven). Desktop `signalapp/Signal-Desktop` @ `2ad75a9dd52da7ff64b042232400183c406ed4a3`;
Android `signalapp/Signal-Android` @ `c05596c69b6af86bd7383ff32c30090f6d80d0d2` (paths under
`app/src/main/`). "conv" is `ts/models/conversations.preload.ts`, "bg"
`ts/background.preload.ts`, "MR" `ts/textsecure/MessageReceiver.preload.ts`. Nothing about
typing is stored: the state is in memory (`core/src/typing.rs`), the only vault record is the
setting (`client/storage-typing`, a `V1`-tagged `bool`).

### 11.1 Receive

- **Before, signal-web dropped typing**: `process_content` ended in `_ => Ok(vec![])`
  (`core/src/receive.rs` at `a22c59c`, L2924-2926; test `typing_is_ignored`, now replaced).
- **Wire format, CONFIRMED** (`core/proto/SignalService.proto` L114, L476-485):
  `Content.typingMessage = 6`; `TypingMessage { optional uint64 timestamp = 1; optional Action
  action = 2 (STARTED 0, STOPPED 1); optional bytes groupId = 3 }`.
- **Setting, CONFIRMED** (bg `onTyping` L2509-2512; `ts/util/Settings.dom.ts` L9-11): typing
  is dropped while the account's `typingIndicators` is off; the default is off. signal-web
  reads `client/storage-typing` (absent or undecodable: off; test
  `typing_setting_defaults_to_off_and_reads_strictly`).
- **Drop rules, CONFIRMED** (bg L2536-2559, L2562-2585): for a group, an unknown group, a group
  we are not a member of and a sender who is not a member are dropped; an ended (terminated)
  group, a blocked conversation (direct or group) and a blocked sender are dropped. signal-web:
  "member" is a full member (`our_status` `Member`; `Pending` and `NotMember` drop), and a
  group without a fetched state is dropped too (membership unknown). Tests
  `typing_for_unknown_group_is_ignored`, `typing_for_a_group_we_left_is_ignored`,
  `typing_from_a_non_member_is_ignored`, `typing_in_an_ended_group_is_ignored`,
  `typing_in_blocked_group_is_ignored`, `typing_from_blocked_sender_is_ignored`.
- **A block hides its typers at once, CONFIRMED for the row** (`ConversationListItem.dom.tsx`
  L136-151 at `2ad75a9`: `isBlocked` comes first, so the row shows "Blocked", not the dots, from
  the moment of the block). After a receive batch whose Blocked sync (or message request
  response) changed the block lists, and after each storage sync, the client drops every typer
  whose sender is blocked or whose group is blocked, with a `typing off` each; others stay
  (tests `a_blocked_sync_clears_that_senders_typers_at_once`,
  `a_blocked_group_clears_its_typers_at_once`,
  `a_storage_sync_block_clears_that_senders_typers_at_once`,
  `drop_pairs_turns_only_those_pairs_off`). A check that cannot read hides the typer.
- **Envelope checks, CONFIRMED** (MR L2699-2702, L2919-2973, L2927-2938): a typing timestamp
  that is not the envelope's is dropped, compared only when both are truthy
  (`if (envelope.timestamp && typingMessage.timestamp)`, L2927): an absent or zero typing
  timestamp is not checked. The sender is an ACI with a device. Tests
  `typing_with_mismatched_timestamp_is_ignored`, `typing_with_zero_timestamp_is_not_compared`.
- **Action, CONFIRMED** (MR L2966-2968; bg L2507, L2587-2592): `started` is
  `action === STARTED`, so an absent or unknown action is a STOP (it only ever clears) (tests
  `typing_without_action_is_stopped`, `typing_with_unknown_action_is_stopped`).
- **An empty `groupId` is a direct chat, CONFIRMED** (MR L2951, `if (groupId?.byteLength)`):
  absent and empty mean the same (test `typing_with_an_empty_group_id_is_direct`).
- **`notifyTyping`, CONFIRMED** (conv L6191-6267: L6199-6202, L6214-6222, L6224, L6233-6249):
  an announcement-only group drops a non-admin's typing; one token per `senderId.senderDevice`;
  a STARTED (re)arms a **15 s** timer (`TYPING_TIMEOUT_MS = 15_000`), a STOPPED clears it; a
  change is reported only when the state changes (signal-web: a (chat, sender) pair turns on
  with its first device, off with its last). Android agrees: 15 s per (author, device), self
  ignored (`components/TypingStatusRepository.java` L31, L45-91). Tests
  `typing_in_announcement_group_from_non_admin_is_ignored`,
  `storm_of_started_emits_once_and_stays_bounded`, `started_without_stopped_expires_after_15s`,
  `refresh_keeps_the_typer_on`, `devices_count_separately`.
- **A message clears its typer, CONFIRMED** (conv `onNewMessage` L1606-1624): applied after the
  batch commit, the `typing off` after the batch's `messageAdded`, in groups too (tests
  `message_from_the_typer_clears_it`, `group_message_clears_its_typer`).
- **Envelope order, CONFIRMED** (Desktop handles each envelope in turn: `onTyping`, then
  `onNewMessage`): the client notes each envelope's clears and typing messages in the batch's
  order and applies them in that order after the commit, so a batch of [text from A, STARTED
  from A] ends with A typing and the reverse ends with A off (tests
  `batch_keeps_envelope_order`, `batch_applies_in_envelope_order`).
- **UI keys typers by sender, CONFIRMED** (`ts/util/getConversation.preload.ts` L88-94): the
  event is `{"type":"typing","convId","sender","on"}`, `sender` a canonical ACI (in a direct
  chat equal to `convId`).
- **Never stored, signal-web rule:** a decrypted typing message skips the `unprocessed` record
  (a typing message lost to a crash is not redelivered); it creates no conversation, message
  or other record, and its events never notify (tests
  `typing_plaintext_never_reaches_unprocessed`, `typing_never_notifies`). The state is applied
  after the batch commit (test `client_typing_event_follows_the_commit`). A typing record an
  older build left in `unprocessed` (it stored every plaintext before processing) is deleted
  when its envelope is redelivered and replayed (test
  `replayed_typing_left_in_unprocessed_is_deleted`).
- **DIFFERS: a `groupId` that is not 32 bytes is dropped** (owner ruling 2026-12-28, security).
  Desktop logs and falls back to the direct chat (MR L2950-2957); signal-web never shows a
  malformed group message's typing in a different chat (test
  `typing_with_bad_group_id_length_is_ignored`, which also checks the 1:1 chat). Only a
  non-empty `groupId` of another length is dropped; an empty one is a direct chat, as Desktop
  (above).
- **DIFFERS: a message clears every device of its sender** in that chat; Desktop clears that
  device's token only. A stored message (`MessageView`) has no device.
- **DIFFERS: our own typing from any of our devices is dropped.** Desktop ignores `fromMe`
  (conv L6199-6202) and never sends typing to itself; a typing message from our own other
  device (which a hostile device could send) is dropped (test
  `typing_from_our_own_account_is_ignored`).
- **DIFFERS: a direct chat must already be stored.** Desktop's `maybeMergeContacts` creates one;
  signal-web never creates a conversation for typing (test
  `typing_for_unknown_direct_chat_is_ignored`).
- **No typing from a chat we have not accepted** (final ruling 2026-12-28). A direct message
  request, a group we have not accepted (empty and not whitelisted, §7.1) and an invite are
  dropped in `on_typing` by `conversation_accepted`, the rule and listing cache our own sends
  use (§11.2). **The row: CONFIRMED, as Desktop.** `ConversationListItem.dom.tsx` L136-151
  checks `isBlocked`, then `!acceptedMessageRequest && removalStage !== 'justNotification'`
  ("Message request"), and only then `isSomeoneTyping`, so its row never shows the dots there.
  **The in-chat bubble: DIFFERS** (stricter than Desktop, flagged to the owner). Desktop still
  draws the bubble in such a chat's timeline. signal-web hides it too, under maximum security:
  an unknown sender's activity is not surfaced. Tests `typing_in_a_message_request_is_ignored`
  (direct, group, invite) and `typing_is_shown_once_the_request_is_accepted`.
- **INFERRED: the bound of 64** (`MAX_TYPING`): at most 64 (chat, sender, device) entries; a
  new typer past that is ignored, an existing one still refreshes. A receive batch takes typing
  messages of at most 64 distinct (chat, sender) pairs, so one sender's flood never crowds out
  the others. Desktop shows 3 avatars and "+N"
  (`ts/components/conversation/TypingBubble.dom.tsx` L19), so 64 covers any real chat (tests
  `incoming_ignores_new_typers_when_full`, `batch_queues_at_most_max_typing`,
  `typing_queue_cap_counts_distinct_pairs`, `batch_cap_counts_distinct_pairs`).
- **INFERRED: clearing at connection end.** When the chat connection ends, every typer goes off
  at once: no STOPPED can arrive until the next connection (test
  `connection_end_clears_all_typers`).
- **Redaction:** `TypingSeen`, `Incoming`, `Batch` and the event's `TypingChange` print no id
  in `Debug` (tests `debug_is_redacted`, `event_debug_is_redacted`).

### 11.2 Send

- **Before, signal-web sent `"online": false`** on every 1:1 PUT, `urgent` from `not_urgent`, and
  the group multi-recipient PUT with `online=false&urgent=true` (`core/src/send.rs` L1486-1488;
  `core/src/send/group.rs` L35, L1885, at `cff6761`).
- **Throttle, CONFIRMED** (conv L555, L1305-1355): `throttledBumpTyping = throttle(bumpTyping,
  300)`; `bumpTyping` does nothing while the setting is off; with no refresh timer it sends a
  STARTED and arms the refresh timer (**10 s**, `REFRESH_MS`); it always re-arms the pause timer
  (**3 s**, `PAUSE_MS`); each refresh sends STARTED again and re-arms itself; the pause sends
  STOPPED and clears both timers. Android agrees: refresh 10 s, pause 3 s
  (`components/TypingStatusSender.java` L20-21, L29-77). signal-web: `typing::Outgoing`, ticked by
  the connection's typing worker on the fake clock (tests `first_bump_sends_started_once`,
  `refresh_every_10s_while_typing`, `pause_3s_sends_stopped`,
  `composing_drives_started_refresh_stopped`, `composing_flood_sends_one_started_per_refresh`).
- **The throttle has a trailing call, CONFIRMED** (conv L4 `import lodash from 'lodash'`, L304
  `const { …, throttle, … } = lodash`, L555; Desktop `package.json` L280 `"lodash": "4.18.1"`;
  lodash 4.18.1 `throttle.js` L52-53 `leading = true, trailing = true`, from the npm package). A
  bump within 300 ms of the last one that ran makes one more run at the end of that window,
  which re-arms the pause from there; the window restarts at that run (lodash's
  `lastInvokeTime`). signal-web's core throttle does the same (`Outgoing::bump`, `tick`), and
  a send (`clear`) or the setting going off drops a pending trailing run (tests
  `a_bump_within_300ms_runs_at_the_trailing_edge`,
  `the_throttle_window_restarts_at_the_trailing_run`,
  `clear_and_setting_off_drop_the_trailing_run`,
  `composing_within_300ms_runs_at_the_trailing_edge`). Desktop's trailing run survives
  `clearTypingTimers` (it clears only the two timers and never calls lodash's `cancel`, conv L1351-1356). signal-web drops it, so
  nothing re-arms a chat after its message (the rule below).
- **The trigger is the 100 ms debounced draft path, CONFIRMED.**
  - The editor reports each change (`ts/components/CompositionInput.dom.tsx` L693-710
    `onEditorStateChange`, after a `setTimeout` 0).
  - `onEditorStateChange` calls `debouncedSaveDraft` (`ts/state/ducks/composer.preload.ts`
    L1331). That is `debounce(saveDraft, 100)` (L1682), shared by all chats. lodash's
    `debounce` is trailing only, with no `maxWait` (4.18.1 `debounce.js` L74-76), and runs with
    the last call's arguments.
  - `saveDraft` bumps (`throttledBumpTyping`) only when the settled text differs from the saved
    draft and is not empty (L1707-1722). A draft that settles empty bumps nothing (L1697-1705).
  - So Desktop's STARTED goes 100 ms after the typing pauses, and continuous typing with gaps
    under 100 ms postpones it.
  - **The renderer's raw compare is Desktop's saveDraft check, CONFIRMED**
    (`composer.preload.ts` @2ad75a9 L1697-1722).
    - A report goes when the raw (untrimmed) draft differs from the last one the renderer saw,
      as `messageText !== conversation.get('draft')` (L1707-1708).
    - Whitespace-only text counts as empty (`hasText: false`, L1697-1705) and is reported only
      once, on the change to empty.
    - The renderer's last-seen draft follows every programmatic write to the composer: a send's
      clear, an edit's text, an emoji or a mention. So the next keystroke is compared with what
      the composer shows, and the same short text typed again after a send is reported.
    - The comparison happens in the renderer; nothing derived from the text leaves it.
  - **The boundary:** renderer → shell and shell → worker are both exactly `{t: "composing",
    convId, hasText}`, own data properties only (`exactKeys`); a `rev`, `fp` or `text` key is
    rejected. Earlier versions in this review that sent more were dropped:
    - a salted FNV-1a fingerprint, which the shell could invert character by character (final
      re-review 2);
    - a revision counter, whose trimmed compare showed which keystrokes were whitespace and so
      word lengths (final re-review 3), and which added nothing once the renderer compared the
      raw text (final re-review 4).
  - The shell restarts a `COMPOSING_DEBOUNCE_MS` (100 ms) timer on each report. When the draft
    settles:
    - A non-empty one goes to the worker through the shell's `COMPOSING_MS` (300 ms) throttle,
      which is also lodash-style with a trailing call.
    - An empty one goes once after a forwarded "has text".
  - The core's throttle then sees forwards at least 300 ms apart, as Desktop's
    `throttledBumpTyping` would pass them.
  - DIFFERS (timing only): three exact Desktop details are not copied.
    - Desktop compares the body ranges too (`isEqual(bodyRanges, draftBodyRanges)`, L1709); a
      style-only change fires no input event here.
    - Desktop bumps for a first whitespace-only draft when none was saved (L1707-1722); the
      ruling counts whitespace as empty.
    - Desktop compares the settled text with the saved draft; signal-web compares each change
      with the previous one. So after a burst that returns to the saved text (typing a letter
      and deleting it), signal-web bumps where Desktop would not.
  - Tests: `composer_reports_each_change_and_only_where_it_may_send`,
    `composer_reports_raw_changes_as_desktops_draft_check`,
    `the_same_text_after_a_send_is_reported_again`,
    `a_change_after_an_emoji_insert_is_reported`,
    `composing_reports_carry_nothing_derived_from_the_text`,
    `shell_forwards_composing_after_desktops_draft_debounce_and_throttle`,
    `shell_bounds_composing_to_one_has_text_per_300ms`,
    `typing_view_update_and_composing_action_are_strict`.
- **signal-web rule: only the open chat's draft goes.** The shell checks its gates (the open,
  known chat on the chats screen whose composer may send) on each report and again when the
  draft settles or the trailing call runs; a draft of a chat closed or left within those 100 ms
  is dropped. Desktop's shared debounce still bumps the chat just left. This is stricter and
  only skips a send.
- **Bumped only for a non-empty draft, CONFIRMED** (`ts/state/ducks/composer.preload.ts`
  L1720-1722): `composing(convId, false)` does nothing at once; the STOPPED comes at the pause
  (owner ruling 2026-12-28; tests `composing_empty_sends_nothing_at_once`,
  `leaving_the_chat_sends_stopped_at_the_pause`).
- **Typing while editing our message sends typing, CONFIRMED.**
  `ts/components/CompositionArea.dom.tsx` L1415 passes `onEditorStateChange` to the input
  whether or not it edits (`draftEditMessage`, L1407). The draft path above checks no edit
  state. So signal-web's composer reports while it edits too (final ruling 2026-12-28; test
  `composer_reports_each_change_and_only_where_it_may_send`).
- **No STOPPED on send, CONFIRMED** (conv L4448; composer.preload L627; owner ruling): a text,
  edit or attachment (a voice note too) clears the chat's timers and sends nothing (tests
  `no_stopped_on_send`, `clear_drops_pending_without_stopped`,
  `sending_a_message_clears_typing_without_stopped`,
  `sending_an_attachment_or_edit_clears_typing_without_stopped`).
- **Coalesced, CONFIRMED** (conv L1497-1604: L1511-1517, L1543-1561, `#lastIsTyping`): one value
  per chat is queued, the last wins (test `coalesces_to_the_last_value`).
- **Setting off, CONFIRMED** (conv L1344-1349, L1497-1528; owner ruling): neither the pause
  timeout nor `sendTypingMessage` checks the setting, so a chat whose STARTED went out still gets
  its one STOPPED at the pause; refreshes and pending STARTEDs are dropped and nothing else is
  sent while it is off. `send_typing` refuses a STARTED with the setting off and never holds back
  a STOPPED (tests `setting_off_keeps_one_stopped_at_the_pause`,
  `typing_started_when_setting_off_is_not_sent`, `typing_stopped_goes_with_the_setting_off`,
  `setting_off_sends_nothing`). A STARTED already on the wire when the setting goes off (taken,
  its answer not back) may reach the peer. Its chat keeps its pause until the answer comes: a
  success owes the one STOPPED, and a failure or skip forgets the chat, so nothing goes (tests
  `setting_off_while_a_started_is_in_flight_keeps_its_stopped`,
  `setting_off_while_a_started_is_in_flight_then_fails_sends_nothing`,
  `a_failed_started_with_the_setting_on_keeps_the_chat`). A bump means the setting is on again
  and ends that wait, so a later failure of the old STARTED leaves the new tracking alone (test
  `a_bump_after_the_setting_is_back_keeps_the_chat_when_the_old_started_fails`).
- **Recipients, CONFIRMED** (conv L1497-1604): never to ourselves (Note to Self); a group with no
  other member or that we are not a member of gets nothing (tests
  `typing_to_note_to_self_is_never_sent`, `typing_to_a_group_we_left_is_not_sent`).
- **DIFFERS: signal-web's own skips** (signal-web rule). Desktop's `sendTypingMessage` checks none
  of these; its composer is simply absent there. signal-web also skips a chat the core does not
  have (not stored and not in the stored pins, §7.8), a blocked contact or group, an ended group,
  one we may not send to (`send_state` not `Ok`), and, in `composing`, any id that is no chat it
  has, so junk ids never take one of the 8 tracked chats (tests
  `typing_to_unknown_chat_is_not_sent`, `typing_to_a_pinned_chat_without_a_record_is_sent`,
  `typing_to_blocked_contact_is_not_sent`, `typing_to_blocked_group_is_not_sent`,
  `typing_to_ended_group_is_not_sent`, `composing_ignores_chats_the_core_does_not_have`).
- **DIFFERS: no captcha-challenge drop.** Desktop drops typing while a captcha challenge is
  registered and sealed sending is off (conv L1522-1527). signal-web has no challenge handler: a
  challenged send fails (428) and the typing message is dropped like any failure (below); the
  next refresh tries again.
- **Content, CONFIRMED** (`ts/textsecure/SendMessage.preload.ts` L1150-1192): `Content {
  typingMessage { timestamp, action, groupId } }`, `groupId` the GV2 identifier (32 bytes) or
  absent; the envelope timestamp is the typing timestamp. No sync transcript and nothing stored
  (tests `typing_direct_is_online_not_urgent_and_sealed`,
  `typing_group_uses_multi_recipient_online`, `typing_send_failure_stores_nothing`).
- **Flags, CONFIRMED** (conv L1569-1572; `ts/textsecure/OutgoingMessage.preload.ts` L407-441):
  `online: true`, `urgent: false`, sealed when possible (else identified), in the sealed and the
  unsealed PUT alike; the group PUT is `multi_recipient?ts=…&online=true&urgent=false`. Other
  sends keep `online: false` (the `online_only` guard resets) (tests
  `typing_direct_falls_back_to_identified`, `normal_sends_stay_offline_urgent`).
- **Distribution messages, CONFIRMED** (`ts/util/sendToGroup.preload.ts` L449-461, L547-551): a
  sender key distribution message inside a typing send goes `online: false` (and `urgent: false`,
  the send's), the multi-recipient payload the send's `online` (test
  `typing_skdm_goes_online_false`).
- **A failed send is dropped, signal-web rule:** a typing PUT that fails (5xx, 401, 428,
  network) returns its error to the worker, which drops it: no event, record or retry queue;
  the next refresh tries again. 409/410 take the usual device fix-up once (tests
  `typing_send_failure_stores_nothing`, `typing_send_failure_is_dropped_and_retried_at_refresh`).
- **DIFFERS: a group typing send never refreshes the group state.** It uses the stored state
  only, under the group's send lock; signal-web's other group sends run the `BeforeSend`
  refresh first (test `typing_group_uses_multi_recipient_online` checks no refresh ran).
- **DIFFERS: expired endorsements skip the send.** With no endorsements valid at server time (or
  no fresh server time), the typing message is not sent (test
  `typing_with_expired_endorsements_is_not_sent`).
- **Content hint, CONFIRMED** (conv L1553, L1566; `ts/jobs/helpers/sendResendRequest.preload.ts`
  L129-160): typing goes `ContentHint.Implicit`, so a recipient that cannot decrypt it adds no
  timeline item (a `Default` message would show a delivery issue). signal-web seals the 1:1 send
  through `message_encrypt`, a `UnidentifiedSenderMessageContent` with the hint and
  `sealed_sender_encrypt_from_usmc`; the group fan-out takes the hint for its sender key payload,
  and its distribution messages carry the send's hint too (`sendToGroupViaSenderKey` passes its
  `contentHint` to `sendSenderKeyDistributionMessage`). Every other send stays `Default`
  (tests `typing_direct_is_online_not_urgent_and_sealed`, `normal_sends_stay_offline_urgent`,
  `typing_group_uses_multi_recipient_online`, `typing_skdm_goes_online_false`).
- **DIFFERS: a typing message never lands after the message that cleared it** (signal-web rule).
  Desktop does not guarantee this order: typing goes through the conversation's `queueJob`
  (`this.queueJob('sendTypingMessage', …)`, conv L1528), a message through
  `conversationJobQueue.add(…)` (conv L4586, after `clearTypingTimers()` at L4448), two separate
  queues. signal-web checks a STARTED taken before a send cleared the chat under the ACI lock,
  which every message send holds for its whole send, and drops it once the chat's tracking ended
  (tests `a_started_in_flight_is_dropped_when_a_send_clears_the_chat`,
  `clear_ends_the_generation`); a late success of an ended tracking marks nothing (test
  `a_late_sent_does_not_mark_a_newer_tracking`).
- **signal-web rule: no typing in a message request** (owner ruling 2026-12-28: Desktop replaces
  the composer of a chat we have not accepted with the message request actions, so it never types
  there; its `sendTypingMessage` itself has no such check, conv L1497-1527). signal-web gates `composing`
  and `send_typing` on the chat's acceptance (§7.1, `conversation_accepted`); an invited
  (pending) group gets none either (`send_state` not `Ok`). Once accepted, typing goes (tests
  `typing_to_a_message_request_is_not_sent`, `typing_to_a_group_message_request_is_not_sent`,
  `typing_to_a_group_invite_is_not_sent`,
  `composing_in_a_message_request_sends_nothing_until_accepted`). Each send asks again under the
  ACI lock, right before it goes (with the group block), so a chat un-accepted or blocked
  meanwhile gets nothing, and a chat un-accepted while we type gets no further STARTED and no
  STOPPED (the recipient times it out after 15 s) (tests
  `typing_unaccepted_while_waiting_for_the_lock_is_not_sent`,
  `group_typing_unaccepted_or_blocked_while_waiting_for_the_lock_is_not_sent`,
  `typing_stops_without_a_stopped_when_the_chat_is_unaccepted`). The acceptance check uses the
  session's listing cache, so a chat without a `sentin` flag is listed once, not on each report
  (test `composing_in_a_message_request_lists_the_chat_once`).
- **DIFFERS: a chat we removed ourselves (`removalStage` `justNotification`) gets no typing.**
  Desktop keeps the composer there (`!acceptedMessageRequest && removalStage !==
  'justNotification'`, `ts/components/CompositionArea.dom.tsx` L1098-1102, with
  `acceptedMessageRequest` from `isConversationAccepted`, `ts/util/getConversation.preload.ts`
  L159), so it types there; signal-web counts any removal stage as not accepted (§7.1) and sends
  none until the chat is accepted again (owner ruling 2026-12-28, maximum security).
- **signal-web rule: incoming expiry never waits for a send.** The typing worker expires incoming
  typers in its own loop, apart from our sends (test `incoming_expiry_runs_while_a_send_waits`).
- **signal-web rule: only a STARTED that went out, or is on the wire, owes a STOPPED** after the
  setting goes off; a skipped or failed one told nobody (tests
  `started_out_only_after_a_successful_send`,
  `setting_off_while_a_started_is_in_flight_then_fails_sends_nothing`).
- **INFERRED: no STOPPED at lock.** The lock drops the session with its timers; no PUT goes after
  it, and the recipients time the STARTED out after 15 s, as after an app quit on Desktop (test
  `lock_while_typing_sends_nothing_more`).
- **INFERRED: at most 8 chats** (`MAX_TYPING_OUT`) are tracked; a new chat past that is ignored
  until one's pause ends (test `outgoing_tracks_at_most_eight_chats`). `composing` ignores an id
  longer than 66 bytes.
- **Redaction:** `Outgoing` prints its count only (test `outgoing_debug_is_redacted`).

### 11.3 Setting

- **CONFIRMED: the field.** `AccountRecord.typingIndicators = 8`, a `bool` (Desktop
  `protos/SignalStorage.proto` L198, L280); signal-web's trimmed proto declares it
  (`core/proto/SignalStorage.proto`), and `decode_items` keeps it as `Decoded::typing`, `Some`
  exactly when the batch held the ACCOUNT record and it decoded (test
  `account_typing_indicators_decoded`).
- **CONFIRMED: the merge and the default.** Desktop's `mergeAccountRecord` puts
  `typingIndicators` whenever it is a boolean (`ts/services/storageRecordOps.preload.ts`
  L1946-1948), which a decoded proto3 record always is: an absent field is `false`. The
  default is off (`ts/util/Settings.dom.ts` L9-11). signal-web stores it as `client/storage-typing`
  (a `V1`-tagged `bool`, decoded strictly; absent or undecodable reads as off) in the sync's
  one commit with the pins and the version, and writes it only when it changed. A manifest
  without an ACCOUNT record that decodes leaves the stored value (tests
  `account_record_typing_setting_is_stored`, `typing_setting_follows_the_phone`,
  `typing_record_round_trip_and_strict_decode`, `manifest_without_account_keeps_pins`).
- **CONFIRMED: only a new ACCOUNT record is merged.** Desktop fetches and merges only the
  records whose storage id is not known locally (`ts/services/storage.preload.ts` L2012-2017
  `remoteOnlySet`, L2449), so an unchanged ACCOUNT record in a newer manifest does not undo a
  later Configuration sync. signal-web keeps the storage id of the ACCOUNT record last applied
  in the storage state record (`client/storage-state` `V2`, with the manifest version; a `Keys`
  sync's reset forgets it) and applies `typingIndicators` only from a record with another id
  (test `unchanged_account_record_keeps_the_configuration_setting`). The pins are still
  re-applied from every ACCOUNT record read: an unchanged record holds the same pins and
  nothing else writes them, so the result is the same.
- **INFERRED: none yet, off is stored; equivalent to Desktop's unset item.** With no ACCOUNT
  record and no Configuration sync, Desktop's `typingIndicators` item stays unset and reads as
  `false` (`getTypingIndicatorSetting`, `get('typingIndicators', false)`, `Settings.dom.ts`
  L9-11; bg L2510). signal-web stores `false` at the first applied manifest, as it stores an
  empty pin list; it behaves the same, and it ends the one-time account read (below) on an
  account without an ACCOUNT record (tests `manifest_without_account_stores_typing_off`,
  `no_typing_before_the_setting_is_read`).
- **CONFIRMED: the Configuration sync.** Desktop's `onConfiguration` stores
  `typingIndicators` only when it is a boolean (`=== true || === false`, bg L2470-2501,
  L2494-2496; `SignalService.proto` L652, field 3). signal-web's existing Configuration arm
  (`Receiver::on_sync_message`, `core/src/receive.rs`, from our own other devices only) stores
  it in the envelope's commit when present and leaves it when absent; the read receipt setting
  is handled as before. Both syncs write the same record, Desktop's single `typingIndicators`
  item, so the last one applied wins: a Configuration sync, or a storage sync with a new
  ACCOUNT record (above) (tests `configuration_sync_sets_typing`,
  `configuration_sync_then_storage_last_wins`). A STARTED later in the same receive batch
  reads the value the sync staged and is dropped (test
  `configuration_off_gates_typing_later_in_the_batch`).
- **CONFIRMED (owner ruling 2026-12-28, as Desktop): turned off while our STARTED is out.**
  After the commit that stores "off", our refresh timers and any pending STARTED are dropped;
  a chat whose STARTED went out gets exactly one STOPPED at its pause (Desktop's pause timeout
  and `sendTypingMessage` do not check the setting, conv L1344-1349, L1497-1528); nothing else
  is sent while it is off: `composing` and every STARTED check it (tests
  `setting_off_clears_typers_and_sends_one_stopped`, `configuration_sync_off_clears_typers`,
  `setting_off_keeps_one_stopped_at_the_pause`). A STARTED on the wire at that moment gets its
  STOPPED too, once it succeeded (11.2; test
  `setting_off_while_a_started_is_in_flight_keeps_its_stopped`).
- **DIFFERS: incoming typers are cleared at once when it goes off.** Desktop drops new typing
  while off (bg L2509-2512) but keeps the typers it shows until their timers end; signal-web
  sends `typing off` for every typer right after the commit (after a storage sync's
  `conversationUpdated` events, or after the receive batch's events), so nothing is shown while
  the setting is off, as the spec says. No STARTED of the receive batch whose Configuration
  sync turns it off is shown, before or after the sync (tests
  `typing_in_the_batch_that_turns_it_off_is_not_shown`,
  `typing_after_the_configuration_off_in_one_batch_is_not_shown`). While it stays off, a
  later sync does no typing work (test `storage_sync_while_off_does_no_typing_work`); after a
  failed storage sync the next "off" does it in full, as the failed commit may have left its
  staged value (test `off_after_a_failed_storage_commit_clears_the_typers`).
- **INFERRED: the one-time account-only read on upgrade.** The account counts as read when
  both the pins and the setting are stored. An install that synced before the setting was read
  asks for the latest manifest once; when that is not newer than the stored version, only its
  ACCOUNT record is read and the version is kept (as for the pins, 7.8) (test
  `existing_install_reads_typing_once`).

### 11.4 View

Desktop files under `ts/components/`; Android under `app/src/main/res/` and
`app/src/main/java/org/thoughtcrime/securesms/`. signal-web: `ui/src/renderer/render.ts`
(`renderTypingAnimation`, `renderTypingBubble`, `renderConversationRow`), `main.ts`,
`renderer.css`; the boundary in `ui/src/protocol.ts`, `worker-logic.ts`, `shell-app.ts`.

- **CONFIRMED: the bubble** (`conversation/TypingBubble.dom.tsx` L19, L55-67, L206-245,
  L247-279, L384-421; `stylesheets/_modules.scss` L316-329, L1218-1279, L1532-1539;
  `_variables.scss` L313): an incoming message row (`.msg.in.typing`) under the newest messages
  (Timeline L1356; signal-web always holds the newest page, so the bubble is the messages
  section's last child). In a group, Desktop's DOM in a `row-reverse` box with an 8 px end
  margin: a spacer (`flex: 0 1 24px`), the "+N" (past **3** typers), then the avatars of the
  newest 3 typers in arrival order, **28 px** each with a 3 px ring in the conversation's
  background, each but the last DOM child 4 px under its neighbour. On screen: the newest
  avatar leftmost (painted on top), the older ones, "+N" next to the bubble. A direct chat has
  none. The "+N": `$color-gray-75` / `$color-gray-25` (#3b3b3b / #b9b9b9) in the dark theme,
  `$color-gray-05` / `$color-gray-60` (#e9e9e9 / #5e5e5e) in the light one, caption bold
  (11 px / 14 px, 600). The bubble pads 8 px (`$message-padding-vertical`; 7 px plus its 1 px
  border) around the 16 px animation container: **32 px**. Desktop's 44 px is the outer row
  (the 32 px bubble and its 6 px margins, TypingBubble L249-252).
- **CONFIRMED: the spacer lays out at 0 px** (reproduced with Desktop's markup and CSS in
  Chromium). An empty `flex: 0 1 24px` item adds nothing to its box's max-content width, so it
  shrinks to 0 and "+N" sits 8 px (the box's margin) from the bubble. The e2e test measures 8 px.
- **DIFFERS (place only): the outer row.** signal-web's messages are 10 px apart (the section's
  gap), not 6 px margins, so the typing row is the bubble's 32 px plus that gap.
- **CONFIRMED: the animation** (`conversation/TypingAnimation.dom.tsx` L21-47; `_modules.scss`
  L2121-2210): three 6 px dots at opacity .4 with growing spacers, `@keyframes typing` 1600 ms
  ease infinite (20 %: `scale(1.3)`, opacity 1; 40 %: opacity .4 only, so the scale eases back
  over the rest of the cycle), delays 160 / 320 ms; 38 px wide (30 px in the bubble) with 1 px
  inline padding, 8 px high: 15 px from dot to dot (11 px in the bubble). The chat list's
  (`typing-animation-bare`; signal-web's class `typing-anim bare`) animates opacity only. Colour,
  in the row and the bubble alike: white in the dark theme, `$color-gray-60` (#5e5e5e) in the
  light one (L2141-2146, L2166-2172). The phone uses Android's tints instead (below).
- **CONFIRMED: the copy** (`_locales/en/messages.json`): `icu:typingAlt` "Typing animation for
  this chat" (L1305-1308) is the `title` and `aria-label` of every animation (signal-web adds
  `role="img"`, as the element has no text); the overflow avatar is labelled
  `icu:TypingBubble__avatar--overflow-count` "{count} other is typing." / "{count} others are
  typing." (L12114-12117) and shows "+N" (Android `ConversationTypingView__plus_d`,
  `values/strings.xml` L819). In code: `TYPING_TEXT` (`ui/src/renderer/texts.ts`).
- **CONFIRMED (owner ruling 2026-12-28): the row shows the animated dots, no text**
  (`conversationList/ConversationListItem.dom.tsx` L109-110, L136-149, L148-149; Android
  `conversationlist/ConversationListItem.java` L443-452): the second line's "Direct chat" /
  "Group" is replaced by the animation; the unread badge stays. Lines Desktop puts first keep
  theirs: of those the renderer knows only a group invite (`sendState` "pending", Desktop's
  message request line). Message requests (direct, groups, invites) get no `typing` from the core
  (11.1), and a block drops that sender's or group's typers at once (11.1). So their rows keep
  Desktop's "Message request" / "Blocked" line, and the renderer needs no flag for them. Note to
  Self never shows typing.
- **CONFIRMED: Android's phone values** (`layout/typing_indicator_view.xml` L12-39;
  `components/TypingIndicatorView.java` L19-25, L75-117; `layout/conversation_typing_view.xml`
  L5-11, L15-109, L121-145; `values/dimens.xml` L91; `layout/conversation_list_item_view.xml`
  L109-118): in `[data-layout="phone"]` the dots are 10 px with 2 px margins, at rest alpha .4
  and scale .75, each rising to full over 300 ms and falling over 300 ms of a 1500 ms linear
  cycle (`@keyframes typing-android`), offsets 0 / 150 / 300 ms; the bubble's card pads 12 px;
  avatars 28 px, each the next 16 px further along; the row's dots 4 px down. Dot to dot: 14 px.
- **CONFIRMED: Android's dot colours on the phone.** `TypingIndicatorView.java` L55-65 multiplies
  each white dot by the view's tint.
  - The bubble's tint is `conversation_typing_indicator_foreground_tint_normal`, set without a
    wallpaper (`ConversationTypingView.java` L78). That is `signal_colorOnSurfaceVariant`
    (`values-night/dark_colors.xml` L103, `values/light_colors.xml` L102), which is
    `signal_dark_colorOnSurfaceVariant` **#BEBFC5** dark and `signal_light_colorOnSurfaceVariant`
    **#545863** light (`core/ui/src/main/res/values-night/material3_colors.xml` L19,
    `values/material3_colors.xml` L19, `values/material3_colors_dark.xml` L18,
    `values/material3_colors_light.xml` L18).
  - The row's tint is `signal_icon_tint_secondary` (`layout/conversation_list_item_view.xml`
    L117). Dark, that is `core_grey_25` **#b9b9b9** (`values-night/dark_colors.xml` L31;
    `core/ui/src/main/res/values/core_colors.xml` L26). Light, it is
    `signal_colorOnSurfaceVariant` **#545863** (`values/light_colors.xml` L29).
  - signal-web applies these under `[data-layout="phone"]`; desktop and tablet keep Desktop's
    white / #5e5e5e. The e2e test checks all four. (Paths under `app/src/main/res/` unless
    given.)
- **CONFIRMED: the phone's avatars follow Android** (`layout/conversation_typing_view.xml`, the
  `typing_count` block; `ConversationTypingView.java` L88-110). No ring around them. Past 3
  typers, 2 avatars and the count "+(n−2)" in slot 3, 16 px after the second avatar (12 px over
  it) and drawn on top of it (later in the XML); desktop and tablet keep Desktop's 3 avatars and
  "+(n−3)". CSS only, on `data-layout`: the renderer builds both counts (`typing-more` and
  `typing-more phone`) and marks the third avatar `not-phone`; each layout hides the other's.
  The avatars are laid out left to right, each later one in the XML drawn over the one before
  it, so the right-hand avatar is on top. The phone's z-index rises from the box's last DOM child
  (the leftmost in the `row-reverse` box), with or without the count, and the count sits above
  all of them. The e2e test checks 2 avatars, "+3" for five typers, the 12 px overlap, that the
  count is the element at its centre and, via `elementFromPoint` at the middle of the two
  avatars' overlap, that the right-hand avatar is on top (desktop and tablet: the left, newest,
  as Desktop).
- **DIFFERS (place only): which two avatars on the phone.** Android shows its list's first two
  typists (L89-97); signal-web keeps Desktop's choice and order, the newest two, newest leftmost.
- **The boundary.** The worker forwards the core's `typing` event strictly parsed
  (`parseCoreTyping`: exactly `type`, `convId`, `sender`, `on`, own data properties; `sender`
  a lowercase canonical UUID) and never as `incoming` (no notification, badge or unread
  change); a late event of a locked session is dropped by the worker's generation. The shell
  passes it on for known chats on the chats screen only. The renderer keeps at most 32 typers
  in each of at most 64 chats (`MAX_TYPERS_PER_CHAT`, `MAX_TYPING_CHATS`; a new one past that
  is dropped) and clears them on leaving the chats screen (a lock) and with a removed chat. The
  composer reports exactly `{t: "composing", convId, hasText}` on each change of the raw draft
  ("empty" once after a reported "has text"; whitespace only is empty; Desktop's saveDraft check,
  11.2), while editing too. The shell's command to the worker is the same shape. The shell takes it only for the open, known
  chat on the chats screen, where the composer may send (a group "ok"). It runs Desktop's
  100 ms draft debounce, then forwards at most one "has text" per 300 ms (`COMPOSING_MS`, with a
  trailing call) (11.2). The worker calls `composing` only for the chat the shell opened in this
  session. The core owns every timer and send (11.2).
- **DIFFERS: no entrance animation.** Desktop's bubble enters and leaves with react-spring
  (TypingBubble L208-245); signal-web shows and removes it at once.
- **DIFFERS: group avatars are the coloured initial.** Desktop draws each typer's avatar
  picture; the renderer holds pictures per chat only, so a typer shows Desktop's coloured
  circle with the initial of the name from the loaded messages, blank when no loaded message
  names them.
- **DIFFERS (place only): two class names.** The overflow avatar is `av typing-more` (the
  plan's `overflow` is the ⋮ button's class, styled in phone and tablet); the row animation is
  `typing-anim bare` (the plan's `row` also matched the list row's `.conv .row`, whose 8 px gap
  and `space-between` spread the dots to a 22 px pitch).
- **DIFFERS (place only): "hidden when the only typer sent the last item".** Desktop hides the
  bubble when its only typer's message came after the STARTED (TypingBubble L384-421); the core
  clears a typer whose message arrives (11.1), so the renderer needs no check of its own.
- **INFERRED: reduced motion.** With `prefers-reduced-motion: reduce` the dots stand still at
  rest (opacity .4; on the phone also scale .75). Neither Desktop nor Android checks it.
- **CONFIRMED: typing while editing.** The composer reports while it edits our message, as
  Desktop does (11.2, `CompositionArea.dom.tsx` L1415).
- **signal-web rule: an error note goes before the bubble.** Who types is always the messages
  section's last child: a "Message not sent" or other error note of the open chat is inserted
  before the bubble (test `error_notes_go_before_the_typing_bubble`).

## 12. Call notices

Spec: `docs/superpowers/specs/2026-12-27-calls-voice-styles-design.md` (goal 1, approach (a):
notices only, no audio or video). Plan: `docs/superpowers/plans/2026-12-27-call-notices.md`.
Desktop `signalapp/Signal-Desktop` @ `2ad75a9dd52da7ff64b042232400183c406ed4a3`
(8.42.0-alpha.1), which pins `@signalapp/ringrtc` `2.78.1` (`package.json` L136); RingRTC
`signalapp/ringrtc` tag `v2.78.1`; Android `signalapp/Signal-Android` @
`c05596c69b6af86bd7383ff32c30090f6d80d0d2`. Short names: "RR" is RingRTC, "CD" Desktop's
`ts/util/callDisposition.preload.ts`, "CS" Desktop's `ts/services/calling.preload.ts`, "MR"
Desktop's `ts/textsecure/MessageReceiver.preload.ts`. The pure part (classification, age, call
ids, status and timestamp transitions) is `core/src/calls.rs`, tests in
`core/src/calls/tests.rs`.

### 12.1 Call messages: wire format and classification

- **Before, signal-web dropped calls**: `process_content` ended in `_ => Ok(vec![])`
  (`core/src/receive.rs` at `927e288`, L3035-3038).
- **Wire format, CONFIRMED** (`core/proto/SignalService.proto` L111, L124-187):
  `Content.callMessage = 3`; `CallMessage { offer 1 { id, type (AUDIO 0, VIDEO 1), opaque },
  answer 2, iceUpdate 3, busy 5, hangup 7 { id, type (NORMAL 0, ACCEPTED 1, DECLINED 2, BUSY 3,
  NEED_PERMISSION 4), deviceId }, destinationDeviceId 9, opaque 10 { data, urgency } }`.
- **Group rings ride in `opaque.data`, CONFIRMED** (RR `protobuf/protobuf/signaling.proto`
  L82-111): a RingRTC `signaling.CallMessage { ring_intention 2 { group_id, type (RING 0,
  CANCELLED 1), ring_id sfixed64 }, ring_response 3 { group_id, type (RINGING 0, ACCEPTED 1,
  DECLINED 2, BUSY 3), ring_id } }`. signal-web vendors only these two messages
  (`core/proto/RingRtcSignaling.proto`); `group_call_message = 1` and its import are left out.
  INFERRED (no effect on rings): RingRTC fails the whole decode on a malformed
  `group_call_message`, signal-web skips that field, so such a payload with a well-formed ring
  in it still rings here.
- **Destination device, CONFIRMED** (RR `src/node/ringrtc/Service.ts` L1814-1820): a message
  whose `destinationDeviceId` is set (truthy, so not 0) and not ours is dropped (test
  `classify_reads_offers_hangups_and_group_rings`).
- **Desktop filters the fields first, CONFIRMED** (CS `protoToCallingMessage` L439-489, called
  at L3537): an offer or answer counts only with a truthy `id` and a truthy `opaque`, an ICE
  candidate only with both, busy and hangup only with a truthy `id`; anything else is left out
  and the rest is still read. Ids are truthy-checked, so call id 0 is no offer and no hangup.
  An unknown offer type is audio, video only for `OFFER_VIDEO_CALL` (L397-413); an unknown
  hangup type is `Normal` (L415-437); the hangup device is `deviceId || 0`. So RingRTC's early
  returns for an offer or answer without `opaque`, or ICE without candidates or id (RR
  `Service.ts` L1822-1906), never fire from Desktop: an offer without `opaque` plus a hangup
  gives the hangup (test `classify_reads_offers_hangups_and_group_rings`).
- **Field order, CONFIRMED** (RR `Service.ts` L1822-1955): offer, answer, ICE, hangup, busy,
  opaque, each on its own; an `opaque` without `data` is dropped (it is the last field).
  Answers, ICE and busy carry nothing signal-web shows.
- **signal-web rule: an empty offer `opaque` drops the offer.** INFERRED: Desktop's truthiness
  check passes an empty `Uint8Array` on, and RingRTC then fails to parse it; signal-web drops
  that offer at once and reads the other fields.
- **Opaque decode, CONFIRMED** (RR `src/rust/src/core/call_manager.rs`
  `handle_received_call_message` L1977-2088): a ring intention is matched first (a malformed
  one hides any ring response in the same payload); it needs a group id, a known type and a
  ring id. A ring response needs the same, counts only from our own ACI (L2039-2050, checked
  by the receiver), and `RINGING` is ignored (L2062-2064). signal-web bound: `opaque.data` of
  at most 4096 bytes (`MAX_OPAQUE_BYTES`); a longer payload, and garbage, gives nothing
  (INFERRED: a ring payload is under 60 bytes).
- **signal-web rule: a group id is exactly 32 bytes.** RingRTC takes any group id; a ring
  intention or response whose group id is not 32 bytes (the length of a v2 group id) gives
  nothing (tests with 31 and 33 bytes in `classify_reads_offers_hangups_and_group_rings`).
- **Call ids of group calls, CONFIRMED**: a ring's call id is `ring_id` as `u64` (RR
  `Service.ts` `callIdFromRingId` L18-20, `BigInt.asUintN(64, …)`). From an era id: 16 hex
  digits (Rust `u64::from_str_radix`) give that number, 0 becoming −1 (`u64::MAX`); anything
  else gives the first 8 bytes of SHA-256(era), little-endian (RR `src/rust/src/core/
  group_call.rs` `RingId::from_era_id` L97-116; `src/rust/src/electron.rs` `callIdFromEra`
  L3347-3351). signal-web refuses era ids over 128 bytes (`MAX_ERA_ID_BYTES`; test
  `era_and_ring_ids_match_ringrtc`).
- **Redaction**: the classified signals' `Debug` prints the variant and its kind only, never a
  call id, ring id, group id or device id (test `signals_debug_hides_ids`).

### 12.2 Age, timeouts and hangups

- **Message age, CONFIRMED** (MR `#calculateMessageAge` L779-789, called with
  `request.timestamp` L436-441): `floor((X-Signal-Timestamp − envelope.serverTimestamp) / 1000)`
  s, and 0 when either is missing or zero or the delivery is not later. signal-web keeps it in
  ms and floors only for the expiry check (`message_age_ms`, `expired`; test
  `age_follows_desktop`).
- **Expired offers, CONFIRMED** (RR `call_manager.rs` `MAX_MESSAGE_AGE` L68, `validate_offer`
  L338-345: `age > 60 s`; CD `endedReasonToEvent` L401-424, `ReceivedOfferExpired` → Missed): an
  offer 61 s old or more (60.9 s floors to 60 and is not) rings nowhere and leaves a Missed
  line; Desktop dates it `Date.now() − age` (CS L4010-4013). A group ring that old is
  `ExpiredRequest` (RR L1993-1994) → Missed (CD `ringUpdateToEvent` L457-465).
- **Ring timeouts, CONFIRMED**: 1:1 rings end after 60 s (RR `TIME_OUT_PERIOD` L69,
  `start_timeout_timer` L1724; `Timeout` → Missed), group rings after 60 s
  (`INCOMING_GROUP_CALL_RING_TIME`, default `TIME_OUT_PERIOD`, L71-80) → `ExpiredRequest` →
  Missed.
- **Cache and blocks, CONFIRMED** (MR `#handleCallingMessage` L2845-2866): call messages leave
  the unprocessed cache before they are handled; a blocked sender's are dropped.
- **Hangups a callee receives, CONFIRMED** (RR `src/rust/src/core/call_fsm.rs` L636-711; CD
  L401-424): `NORMAL` (the caller hung up) → `RemoteHangup` → Missed; `ACCEPTED` with a device
  → Accepted; `DECLINED` with a device → Missed; `BUSY` with a device → Missed. A hangup naming
  our own device id is ignored (L641-647). `NEED_PERMISSION` to a callee is "unexpected" and
  handled like `NORMAL` (L703-706).
- **Group ring updates, CONFIRMED** (RR `call_manager.rs` L1977-2088; CD `ringUpdateToEvent`
  L457-465; CS L3797-3814): `Requested` → Ringing (or, cancelled before, Started); the
  `CANCELLED` of the sender (`CancelledByRinger`), `ExpiredRequest` and our own device's
  `DECLINED`/`BUSY` → Missed; our own device's `ACCEPTED` → `Started` (CS L3803-3810 keeps only
  Missed from `ringUpdateToEvent`, anything else not ringing is `Started`). The event's ringer
  is the message's sender: the canceller, and for a response **us** (RR L2076-2082 passes the
  sender), so its direction is outgoing (CD `getCallDirectionFromRingerId` L509-520). (Corrects
  the plan's "own `ACCEPTED` → Accepted".)
- **"ringerId must be same", CONFIRMED** (CD `transitionCallHistory` L666-690, the throw
  caught at L1090-1097: the line is left as it is): an update whose ringer differs from a known
  ringer of the line (an incoming line's creator; us for an outgoing one), or whose direction
  differs, changes nothing, unless the line is an incoming `GenericGroupCall` with no ringer
  (`isGroupCallHistoryWithUnknownCreator`, L588-595), which takes the event's direction and
  ringer (`nextRingerId`, L728). The ring still ends and the id is still noted.
- **Group ring checks, CONFIRMED** (CS `#handleGroupCallRingUpdate` L3680-3751): the group is
  stored, not blocked, accepted (`ignoreEmptyConvo`), not left, we and the ringer are members,
  not terminated; announcements-only → the ringer is an admin. Failing any: nothing at all.
  Outcome (CS L3753-3824): `Requested` and not cancelled before → rings, whatever line the
  call has (`shouldRing` looks only at the cancelled ids, busy, mute and the setting), line
  event Ringing; `Requested` but cancelled before → no ring, line event Started; any other
  update notes the ring id as cancelled, ends the ring, and the line event is as above.
- **DIFFERS, nothing is sent automatically (plan R5).** Desktop's RingRTC answers an offer
  while another call rings with `Busy`, and one from an unaccepted chat with `NeedPermission`
  (CS L3462-3530); Desktop cancels a group ring as `Busy` while busy and re-cancels a ring
  cancelled before (CS L3756-3759). signal-web cannot take calls and sends none of these: each
  would stop the phone ringing or tell the caller something false. A second ring shows a second
  bar and marker. An unaccepted chat (`ignoreEmptyConvo`) gets a Missed line and no bar or
  notification; an offer to our PNI is ignored entirely (CS L3463-3474).
- **DIFFERS, Desktop branches with no input here (plan R13).** Desktop: a muted chat → Missed
  and no ring; an unverified safety number → Missed; "Enable incoming calls" off → offers and
  group rings dropped (CS L3421-3426, L3768-3778, L3902-3925, L3927-3953). signal-web stores no
  mute state, no verified status and no such setting, so incoming calls behave as Desktop's
  defaults (unmuted, not unverified, setting on). The owner confirmed on 2026-12-29: no
  setting, calls always on.

### 12.3 Call history: lines, statuses and timestamps

- **Status transitions, CONFIRMED** (CD `transitionDirectCallStatus` L825-895,
  `transitionGroupCallStatus` L897-982), ported verbatim as `calls::transition` (test
  `transitions_are_desktops`):
  - direct: an accept → Accepted; Accepted stays; `NOT_ACCEPTED` → Declined if Declined, else
    Missed; `OBSERVED` throws; Missed → Missed; Declined → Declined; our hangup → Declined
    (incoming) or Missed (outgoing); the remote's hangup → Missed (incoming) or Declined
    (outgoing); started or ringing → Pending;
  - group: Accepted stays; `NOT_ACCEPTED` and `OBSERVED` throw; an accept → Joined (from none
    or GenericGroupCall), Accepted (from Ringing, Missed or Declined), unchanged (Joined,
    OutgoingRing); started → GenericGroupCall; ringing → Ringing (incoming) or OutgoingRing;
    then as direct for missed, declined and the two hangups.

  A throw is `None` in signal-web: the event is ignored. `Deleted` is handled apart (plan R4);
  `MissedNotificationProfile` is never made locally (`ts/types/CallDisposition.std.ts`
  L69-70) and `Unknown` is backup only, so neither exists here.
- **Timestamps, CONFIRMED** (CD `transitionTimestamp` L744-823), ported as
  `calls::transition_ts` (test `call_timestamps_follow_transition_timestamp`): with no history
  the event's; Accepted, Joined and OutgoingRing move only for a remote accept, Declined only
  for a remote not-accepted, each to the later of the two; Pending, GenericGroupCall, Ringing
  and Missed always take the later one.
- **A mismatching event is ignored, CONFIRMED** (CD `transitionCallHistory` L656-742): a stored
  line's call id, peer, type and mode must match, and its direction too, except that a group
  line with an unknown creator (incoming, `GenericGroupCall`, no ringer:
  `isGroupCallHistoryWithUnknownCreator` L585-594) may turn outgoing. A failed assert leaves the
  history as it is (`updateLocalCallHistory` L1089-1099). signal-web checks the type only where
  the event names one (a `CallEvent`; a hangup carries none); the direction is the `CallEvent`'s,
  or for a group ring update its ringer's (ours: outgoing) (`receive::call::fits`).
- **Line identity (plan R7).** A line's id is `"<sender>.<ts>"`, like any message. The sender is
  the peer (1:1 incoming), our ACI (outgoing), the ringer (group ring), the `groupCallUpdate`
  sender, or the `CallEvent` peer (direct) or our ACI (group). `ts` is the call's timestamp: the
  offer's or ring's envelope server time, the `groupCallUpdate`'s sent timestamp, or the sync's
  `timestamp`. If that id is taken by another message, `ts + 1` is tried, up to 16 times; then
  the event is dropped. `callidx` maps (conversation, call id) to the line id and the
  call-history timestamp; that timestamp moves per `transitionTimestamp` (a `CallEvent` can
  only keep it or move it later), and only a `groupCallUpdate` can move it earlier (CD
  `updateLocalHistoryFromGroupCallUpdateMessage` L1773-1777 ignores a later one); the line's own
  `ts` and id never change (CD `saveCallHistory` keeps `prevMessage.timestamp`, L1348).
  DIFFERS: Desktop takes `Date.now()` at ringing (CS L3797, L3908, L4012); signal-web dates a
  line, and starts its disappearing timer, with the same received time as every message takes
  (`d.received_ms`): the envelope's `serverTimestamp`, else the delivery's `X-Signal-Timestamp`,
  else the server-offset estimate, and the local clock only as the receive path's last resort,
  as for every message (final review M1).
- **Hangups resolve lines, rings follow (plan R8).** A hangup or ring update applies to the line
  found by (sender's chat, call id) through `callidx`, as Desktop's call history does, then
  ends the matching ring if one is up. With no line it is ignored and none is created (INFERRED
  from RingRTC ignoring a hangup for an unknown call). A `Pending` line whose hangup never
  arrives stays `Pending` ("Incoming voice call", Desktop's text for it) until a `CallEvent`
  sync says more.
- **Saving a line, CONFIRMED** (CD `saveCallHistory` L1218-1408): lines are
  `readStatus: Read` (L1353; never in the unread count, `ts/sql/Server.node.ts`
  `getTotalUnreadForConversation` L4665-4692); every save raises `active_at` to
  `max(active_at, call timestamp)` (L1390-1395); a new outgoing line counts as a sent message
  (`incrementSentMessageCount`, L1374-1381; acceptance, `ts/util/isConversationAccepted.dom.ts`
  L42-80), an incoming one as a message; no notification. A line has no source, so it clears
  no typer (L1344-1360; `ts/models/conversations.preload.ts` `onNewMessage` L1606-1624).
- **UNCONFIRMED, disappearing lines**: behind remote config `desktop.disappearingCalls.beta`/
  `.prod` (CD L1316-1340).

### 12.4 Syncs, decline and the notification (Desktop's values)

- **`groupCallUpdate`, CONFIRMED** (`ts/messages/handleDataMessage.preload.ts` L371-382,
  `handleGroupCallUpdateMessage` L842-903; CD `getCallDetailsFromGroupCallUpdate` L596-614,
  `updateLocalHistoryFromGroupCallUpdateMessage` L1719-1793): `DataMessage.groupCallUpdate
  { eraId }` is handled instead of the message (nothing else of it is stored). It creates a
  group line (GenericGroupCall, incoming, creator unknown) only when incoming, the group is
  accepted (`ignoreEmptyConvo`), and (announcements-only →) the sender is an admin. An existing
  line only takes an earlier call timestamp; its message keeps its own (L1348).
- **`CallEvent` sync, CONFIRMED** (CD `getCallEventForProto` L207-279; L656-742, L825-982;
  `ts/util/onCallEventSync.preload.ts` L20-32): types AUDIO, VIDEO, GROUP, AD_HOC; directions
  INCOMING, OUTGOING; events ACCEPTED, NOT_ACCEPTED, DELETE, OBSERVED; an unknown value throws
  (ignored). Transitions as local events; DELETE removes the line for good. No conversation →
  dropped.
- **`CallLogEvent`, CONFIRMED** (`ts/util/onCallLogEventSync.preload.ts` L41-79;
  `ts/sql/Server.node.ts` `clearCallHistory` L4824-4908, `getCallHistoryForCallLogEventTarget`
  L5025-5099): `CLEAR` deletes every line with a call timestamp `<=` the target's; the target is
  by call id and peer, else the newest call of that peer (or of all, with no peer) at or before
  `timestamp`. `MARKED_AS_READ*` touch only the calls tab; `CLEAR_IN_CONVERSATION` is
  unsupported.
- **Decline a 1:1 call, CONFIRMED** (CS `declineDirectCall` L2572-2586 → RR `Service.ts`
  `decline` L2051-2058, L2505-2507 → `call_manager.rs` `handle_hangup` L1560-1570;
  `signaling.rs` `Hangup::Normal => (Normal, None)` L357; `Service.ts` `deviceId || 0` L966;
  `src/rust/src/native.rs` "always broadcast" L641; CS `#handleOutgoingSignaling` urgent rule
  L3842-3844): `CallMessage.hangup { id, type HANGUP_NORMAL, deviceId 0 }` to all the caller's
  devices (no `destinationDeviceId`), `urgent: false`. The caller then sends `HANGUP_DECLINED`
  with our device id to our other devices, which stops their ringing (`call_fsm.rs` L685-690).
  The local line becomes Declined (our hangup, incoming). With other devices, Desktop sends
  `SyncMessage.CallEvent { conversationId: peer ACI (16 bytes), callId, type AUDIO_CALL or
  VIDEO_CALL, direction INCOMING, event NOT_ACCEPTED, timestamp }`, `urgent: false`, padded;
  only statuses with a proto event sync (Declined → NOT_ACCEPTED; Missed, Pending, Ringing
  none) (CD `transitionDirectCallStatus` L825-895, `statusToProto` L317-339,
  `getBytesForPeerId` L344-357, `getProtoForCallHistory` L376-399, `updateRemoteCallHistory`
  L1410-1462).
- **Decline a group ring, CONFIRMED** (`ts/components/IncomingCallBar.dom.tsx` L228-240,
  L271-273, L343-346; `ts/state/ducks/calling.preload.ts` L1435-1446; CS `declineGroupCall`
  L2588-2610, `#handleSendCallMessage` L3591-3605; RR `call_manager.rs` `cancel_group_ring`
  L832-876): group rings offer Decline; it sends the opaque `CallMessage { ring_response
  { group_id, ring_id, type DECLINED } }` to our own ACI with urgency `HANDLE_IMMEDIATELY`
  (`urgent: true`), and changes no history and syncs no `CallEvent` (no
  `LocalCallEvent.Declined` is ever emitted).
- **Call notification, CONFIRMED** (CS `notifyForCall` L4761-4816): none while the window is
  active; with no name, title "Signal", body "Incoming voice call" or "Incoming video call",
  `silent: true`. signal-web's own body is "Incoming call" (spec).

### 12.5 Receiving calls in signal-web: rings and lines

The receiver's part is `core/src/receive/call.rs`; the rings are `calls::Rings` in the
session, applied by the client's `serve` after the batch's commit (as typing, §11). Tests:
`core/src/client/tests/calls.rs`, `core/src/receive/tests.rs`
(`a_request_offer_to_our_pni_leaves_nothing`, `call_plaintext_never_reaches_unprocessed`),
`core/src/accept/tests.rs` (`empty_direct_chat_is_not_accepted_for_calls`),
`core/src/calls/tests.rs`.

- **Acceptance for calls, CONFIRMED** (`ts/util/isConversationAccepted.dom.ts` L64-67; asked
  with `ignoreEmptyConvo: true` at CS L3465, L3722 and `handleDataMessage.preload.ts` L891): an
  empty direct chat is not accepted for that alone; an empty whitelisted group still is
  (`accept::is_accepted_with`, `receive::conversation_accepted_for_calls`).
- **Cache, CONFIRMED** (MR L2851): call messages never reach `unprocessed`; one lost to a
  failure before its commit is not redelivered (as typing).
- **Message requests, CONFIRMED** (CS `handleCallingMessage` L3463-3526): Desktop acts on the
  raw proto offer, before RingRTC sees the message: in a chat not accepted for calls, an offer
  that came to our PNI is ignored (L3467-3473); any other offer, whatever its opaque, its
  `destinationDeviceId` or its id's value, records one Missed line (`LocalCallEvent.Missed`,
  L3507) dated `envelope.timestamp`, the sent time (L3499), and the message ends there (L3526:
  nothing else of it, a hangup beside the offer included, is read). Desktop also sends
  `NeedPermission` here; signal-web does not (R5). signal-web mirrors this for a stored direct
  chat (test `a_message_request_gets_a_missed_line_and_no_ring`); the chat stays a request (its
  line is now a message: no longer empty). The line takes the sender's timestamp, as Desktop's
  history does (`eventTimestamp = envelope.timestamp`), so a requester can date it, and raise
  the chat's `last_ts`, as it likes; every other line takes the received time every message
  takes (R7: server time, the local clock only as the receive path's last resort). INFERRED, no
  DIFFERS: an offer without an id leaves nothing; Desktop's `assertDev` (L3481) only logs in a
  release build, but `getCallDetailsFromEndedDirectCall` then calls `callId.toString()` (CD
  L555) and `parseStrict` checks the details, so it most likely throws and records nothing
  too. DIFFERS: an envelope without a timestamp (0) leaves nothing; Desktop would date the line
  0.
- **Offers.** A contact's offer goes to its stored chat, or (R10) to a new one. A call already
  indexed leaves nothing (one line per call). Older than 60 s (§12.2):
  a Missed line, no ring. Otherwise a `Pending` line at the envelope's server time and a ring
  for 60 s. From our own ACI, only a group ring response counts (offers, hangups and rings
  are ignored).
- **Hangups (R8).** One naming our own device id with a type other than `NORMAL` is ignored
  (RR `call_fsm.rs` L640-646: propagated back to us); otherwise the line of (the sender's chat,
  call id) follows `NORMAL`/`NEED_PERMISSION` → `LocalRemoteHangup`, `ACCEPTED` →
  `LocalAccepted`, `DECLINED`/`BUSY` → `LocalMissed`, and its ring ends. With no index entry
  the line part is ignored, and the ring still ends (RingRTC drives it; the line may be gone by
  its timer). A hangup from anyone else names their own chat, never another's ring.
  INFERRED: in a chat not accepted for calls a hangup is ignored, so a request's Missed line
  stays Missed (Desktop handled the offer raw and never gave it to RingRTC, which ignores a
  hangup for a call it does not know).
- **Group rings** follow §12.2 (checks, outcomes, the ringer rule). **DIFFERS, cancelled ring
  ids stay in memory only** (the newest 64, cleared on lock and wipe), for minimal stored data:
  Desktop persists them (`processGroupCallRingCancellation`,
  `wasGroupCallRingPreviouslyCanceled`). So after a re-lock, a ring id re-sent within its 60 s
  age rings again, even for a call already answered on the phone; within a session it makes no
  difference. A ring rings even when its call already has a line:
  the era id and the ring id give the same call id (RR `group_call.rs` `RingId::from_era_id`),
  and the caller's `groupCallUpdate` often comes first; its "started" line turns `Ringing` and
  takes the ringer as its creator. The same ring again while it rings shows no second bar. A
  member's cancel of another member's ring ends the ring and notes the id, and leaves that
  ringer's line as it is. Our own device's response ends the ring and notes the id; a line of
  another ringer stays (`Ringing`); a "started" line with no creator turns outgoing; with no
  line, an outgoing line (from our ACI, no creator: an outgoing line has none) is created:
  `GenericGroupCall` for an accept, Missed for a decline or busy. The bar's names: the ringer's,
  then the first two other members in member order (not the ringer, not us), and the count of
  the others (Desktop `IncomingCallBar` L105-200).
- **`groupCallUpdate`** (§12.4): checked as a message (timestamp, first delivery), in a group
  whose state is stored, that has not ended, with us and the sender as members
  (`handleDataMessage.preload.ts` L336-349, L866-871); creating needs the full group gate and
  acceptance for calls. Its line's id is the sender's sent timestamp.
- **Lines are never targets** (plan R4, a signal-web rule). A reaction, an edit or a delete
  for everyone naming a line, a delivery or read receipt for one and a read sync for one are
  skipped without an error or a write (`locate_target`, the edit lookup, `apply_receipts`,
  `read_one`), so no failed write makes the server redeliver; a reply quoting a line is stored
  with its quote not found. Test `call_lines_are_never_targets`, with a hostile group member
  aiming at its own `groupCallUpdate` line (its id is the member's sent timestamp).
- **Wipes.** A chat wiped on the phone (§7.3) loses its lines with its messages and its
  `callidx` entries: a later event for one of its calls finds nothing (test
  `wiping_a_chat_forgets_its_calls`).
- **Rings end** by a hangup, the ringer's cancel, our own device's response or a `CallEvent`
  (Task 4), a block (a Blocked sync, a message request response or a storage sync: the ring of a
  blocked caller or ringer, or in a blocked group, ends after that commit, its line stays), the
  60 s timeout (the line goes Missed under the ACI and persist locks, committed before
  `callRingEnded`), or the end of the session (lock or unlink: every ring ends, lines stay,
  nothing is sent). A reconnect is not an end: as on Desktop, whose RingRTC ring does not depend
  on the chat websocket, the rings and their 60 s timeouts run on through it (the ring worker
  lives as long as the session, final review M2; test `a_reconnect_keeps_the_ring`). At most 16
  rings are kept; the oldest goes first.
- **DIFFERS, calls in chats not stored yet (R10, owner 2026-12-29).** Desktop drops a call when
  it has no conversation (CS L3457-3461, L3697-3701, L3883-3889; `onCallEventSync` L25-31), but
  it has a conversation for every contact it learned of (contact sync, storage service);
  signal-web stores one only for a chat with messages, the history import or a pin
  placeholder. So an offer from a known contact (accepted for calls: a system contact, profile
  sharing or an accepted request) or a group ring or `groupCallUpdate` in a group whose record
  and state are stored creates the conversation as an incoming message does (a new group chat
  takes the group's timer). A stranger (direct, not accepted for calls, no stored chat) gets
  nothing: no conversation, no line, no event.
- **Lines and timers (R6, UNCONFIRMED in Desktop: remote config).** A new line takes its chat's
  timer, started at its received time: the same received-time chain as every message (§12.3,
  `d.received_ms`; the local clock only as the receive path's last resort). Maximum security
  (owner ruling, Task 3 fix round 1): every removal of a line (its timer, a wipe, a delete from
  the phone; `expiry::remove` → `receive::drop_call_index_of`) deletes its `callidx` entry too,
  so no call id, line id or call time outlives the line. A line gone by its timer or a wipe
  leaves nothing, and a later event for that call can make a new line. Only a delete from the
  phone leaves a tombstone, which holds nothing but its key and its expiry day (§12.6).
- **Saving a line** (CD `saveCallHistory` L1390-1400): every save, an update too, raises the
  chat's `last_ts` to the call-history timestamp and un-hides a chat deleted on the phone.
- **The 16-ring bound**: a ring dropped past it ends as its timeout would: its line goes Missed
  (`calls::Rings`, the ring worker). A wipe of the chat ends its rings in envelope order
  (`RingOp::EndConv` in the batch): a call after the wipe in the same batch still rings.

### 12.6 Calls from the phone: `CallEvent` and `CallLogEvent`

The receiver's part is `Receiver::on_call_event` and `on_call_log_event` in
`core/src/receive/call.rs`, reached from `on_sync_message`, so only from our own ACI and never
from this device (Desktop accepts sync messages only from our own account). Tests:
`core/src/client/tests/calls.rs` (`call_events_from_the_phone_create_and_update_lines`,
`a_creator_less_line_that_is_not_started_keeps_its_direction`,
`a_call_event_for_a_ringing_call_ends_the_ring`, `delete_removes_a_line_for_good`,
`only_a_delete_from_the_phone_leaves_a_tombstone`, `clear_removes_every_line_up_to_the_target`,
`call_events_from_others_or_for_unknown_peers_are_dropped`,
`a_call_event_for_a_known_contact_without_a_chat_creates_it`,
`a_tombstone_blocks_its_call_until_it_expires`), `core/src/receive/tests.rs`
(`call_syncs_count_only_from_our_other_devices`,
`a_delete_without_a_server_time_writes_no_tombstone`), `core/src/expiry/tests.rs`
(`a_tombstone_only_sweep_is_not_empty`, `tombstones_expire_once_per_server_day`) and
`core/src/model.rs` (`call_index_record_is_strict`).

- **Parsing, CONFIRMED** (CD `getCallEventForProto` L207-279; `ts/types/CallDisposition.std.ts`
  `callEventNormalizeSchema` L285-307, `conversationPeerIdInBytesSchema` L262-275): types
  AUDIO_CALL, VIDEO_CALL, GROUP_CALL and AD_HOC_CALL, directions INCOMING and OUTGOING, events
  ACCEPTED, NOT_ACCEPTED, DELETE and OBSERVED; any other value throws (the event is ignored). A
  direct peer is the 16-byte ACI, a group one the group id. The synced history has no ringer and
  no starter (`ringerId: null`, `startedById: null`, L268-269).
  - signal-web drops AD_HOC_CALL (no call links here), a missing call id, timestamp, type,
    direction, event or peer, a direct peer that is not 16 bytes or is our own ACI, and a group
    peer that is not 32 bytes. DIFFERS: a call id or timestamp of 0 is dropped too (Desktop's
    `longToStringSchema` takes 0; RingRTC never makes a 1:1 call id 0, §12.1).
- **Conversation (R10, DIFFERS as §12.5).** Desktop drops an event without a conversation
  (`ts/util/onCallEventSync.preload.ts` L20-32). signal-web takes the stored chat; with none
  stored, a new one only for a known contact (accepted for calls) or for a group whose record is
  stored (a new group chat takes the group's timer). A stranger or a group without a record gets
  nothing. Like Desktop, a stored chat needs no acceptance and no block check here (the phone
  says what happened).
- **ACCEPTED, NOT_ACCEPTED, OBSERVED, CONFIRMED** (`updateCallHistoryFromRemoteEvent` CD
  L1464-1479 → `updateLocalCallHistory` L1050-1115): `RemoteAccepted`, `RemoteNotAccepted`,
  `RemoteObserved` through Desktop's asserts (§12.3) and transitions (`calls::transition`; a
  direct OBSERVED and a group NOT_ACCEPTED or OBSERVED throw: ignored). The call-history
  timestamp follows `transitionTimestamp`. A missing line is created at the event's `timestamp`
  (R7: id `<peer>.<ts>` for an incoming 1:1 call, else `<our ACI>.<ts>`), with the event's
  direction and type and no creator: a synced outgoing group line has no ringer, as on Desktop,
  so it shows "You started a video call" (R3), and a member's later ring for that call leaves
  it ours (the direction assert). A new outgoing line counts as sent in (§12.3).
- **The ring ends (plan R9, INFERRED).** An event that applied (not ignored by an assert or a
  throwing transition, and not for a tombstoned call) ends the call's ring, if one is up. On
  Desktop RingRTC's own hangups end it first.
- **DELETE, CONFIRMED** (CD `transitionDirectCallStatus`/`transitionGroupCallStatus` → Deleted,
  L831-839, L904-912; `saveCallHistory` removes the message, L1238-1282): through the same
  asserts (a delete of another type or direction leaves the line), the line is removed as the
  sweep removes
  a message (`expiry::remove`, `MessageRemoved`, `ConversationUpdated`) and a tombstone takes its
  `callidx` entry. With no line, only the tombstone is written (Desktop saves a Deleted history
  row) and no chat is stored. Desktop never transitions a Deleted call again; until its
  tombstone expires, nothing makes a line for the call again (offer, hangup, ring,
  `groupCallUpdate`, `CallEvent`, ring timeout). A group ring for it still rings, as on Desktop
  (`shouldRing` looks only at cancelled ring ids, CS L3757-3801).
- **The tombstone (plan R4, signal-web's record; expiry: owner ruling, Task 4 fix round 1).**
  `CallIndexRecord::Tombstone` holds nothing but its key (conversation id, call id) and its
  expiry day: the day (server time) of the sync that deleted the call + 45 days, Signal's
  server retention for queued messages, after which no older sync about the call can still
  arrive. Never the call's time, never a line id. The decoder accepts only it (day
  1..=`MAX_TOMBSTONE_DAY`) and the live shape (`call_index_record_is_strict`), and `Debug`
  shows only that it is one. The sweep (`expiry::sweep_with`) removes a tombstone once its
  expiry day is over, so each is kept at least 45 days and then forgotten (test
  `a_tombstone_blocks_its_call_until_it_expires`). It looks at the tombstones at most once per
  server day, on that day's first sweep, not every 60 s (`expire_tombstones_daily`, test
  `tombstones_expire_once_per_server_day`). Only a real server time dates a tombstone: a DELETE
  or CLEAR whose envelope has no server timestamp (its time is then the request header's or the
  browser clock) still removes the lines but writes none, as `receive/delete.rs` asserts a
  server timestamp (test `a_delete_without_a_server_time_writes_no_tombstone`).
  Only a DELETE or a CLEAR writes one; a wipe drops a chat's tombstones with its other entries
  (§12.5). DIFFERS: Desktop keeps the whole history row with the status Deleted for good (a
  CLEAR sets its timestamp to `Date.now()`, `Server.node.ts` L4877-4887; `markCallHistoryDeleted`
  L4910-4919). Cost: a deleted call's sync arriving after 45 days would make a line again.
- **`CallLogEvent`, CONFIRMED** (`ts/util/onCallLogEventSync.preload.ts`: CLEAR L41-56,
  MARKED_AS_READ and MARKED_AS_READ_IN_CONVERSATION L57-72, CLEAR_IN_CONVERSATION L73-75;
  `Server.node.ts` `clearCallHistory` L4824-4908, `getCallHistoryForCallLogEventTarget` L5025-5099;
  `CallDisposition.std.ts` `callLogEventNormalizeSchema` L330-337): only CLEAR changes history.
  Its target is the call named by peer and call id; else the newest call of the peer (with a
  peer) or of all (without one; a call id without a peer counts as none) at or before
  `timestamp`. No target: nothing. Then every call of every chat whose call-history timestamp is
  at or before the target's is deleted: its line removed (`MessageRemoved`, one
  `ConversationUpdated` per chat) and a tombstone written. MARKED_AS_READ and
  MARKED_AS_READ_IN_CONVERSATION touch only Desktop's calls tab (none here; lines are already
  read, R2); CLEAR_IN_CONVERSATION is unsupported (L73-75): nothing.
  - The peer is the 16-byte ACI's chat or the 32-byte group's; any other peer is a call link's
    room id, which signal-web has none of: nothing.
  - DIFFERS: a tombstoned call is never a target, because it keeps no time. On Desktop a
    Deleted row keeps its deletion time (`Date.now()`, `Server.node.ts` L4877-4887, L4910-4919)
    and counts as a call. So a CLEAR naming a deleted call clears every line up to its deletion
    there and nothing here, and a CLEAR with a peer only can pick that peer's deleted row as the
    newest at or before `timestamp`, which widens the clear to other chats' lines up to the
    deletion time. signal-web picks only live lines, so it clears less in those cases.
  - CONFIRMED: a missing type or timestamp does nothing: `callLogEventNormalizeSchema`
    (`CallDisposition.std.ts` L330-337) has a non-nullable `type` and `targetTimestamp`, so
    Desktop's parse throws.
  - A CLEAR does not end a ring, as on Desktop (it does not touch RingRTC); a ring of a cleared
    call times out with no line.

### 12.7 Declining a call here

`Client::decline_call` (`core/src/client.rs`), the sends in `core/src/send/call.rs`, the line
write `Receiver::ring_declined` (`core/src/receive/call.rs`); wasm `declineCall`. Tests:
`core/src/client/tests/calls.rs` (`declining_*`, `decline_*`, `a_failed_*`, `a_block_while_*`).

- **Which ring, CONFIRMED** (CS `declineDirectCall` L2572-2586, `declineGroupCall` L2588-2610):
  Desktop declines the call of the chat. signal-web takes the chat's newest ring
  (`calls::Rings::take`) and ends it at once (`CallRingEnded`, or `CallRinging` with the chat's
  next ring). Nothing rings there: `"no call"`, nothing sent. A caller, ringer or group blocked by
  then (a block the batch did not see): `"no call"`, nothing sent; the caller, ringer and group
  are checked again under the ACI lock right before the hangup or the ring response goes (as
  typing sends, §11.2).
- **1:1, CONFIRMED** (§12.4; RR `Service.ts` `onSendHangup` L957-972 `deviceId || 0`,
  `sendSignaling` L994-1022: `destinationDeviceId` only when not broadcast, L1001-1004;
  `call_manager.rs` `handle_hangup` L1560-1570; D `ts/util/callingMessageToProto.node.ts` hangup
  L76-83, no `opaque` without an urgency L25-39; `ts/jobs/helpers/sendCallingMessage.preload.ts`
  L119-135 → `SendMessage.preload.ts` `sendCallingMessage` L2606-2640, `ContentHint.Default`):
  `Content { callMessage { hangup { id, type HANGUP_NORMAL, deviceId 0 } } }` to every device of
  the caller, sealed when possible else identified, `urgent: false`, `online: false`. Then the line
  takes Desktop's local `Hangup` event (CD `endedReasonToEvent` L401-424, `LocalHangup` →
  `Hangup`; CS L4099-4118): an incoming line goes Declined, an Accepted one stays Accepted. Its
  call-history time moves per `transitionTimestamp` to the decline's time (Desktop `Date.now()`,
  CS L4105; here Signal server time, R7, kept when not known). Only a line that is now Declined
  is synced: `SyncMessage.CallEvent { conversationId: the caller's 16-byte ACI, callId,
  timestamp: the call-history time, type AUDIO_CALL or VIDEO_CALL, direction INCOMING, event
  NOT_ACCEPTED }`, padded, `urgent: false` (CD `updateRemoteCallHistory` L1410-1462, L1454), to our
  own other devices; none, nothing sent (Desktop `doWeHaveOtherDevices`, L1420-1425).
- **Order: Desktop's, CONFIRMED** (CD `transitionDirectCallStatus` L846-852, L867-871): the
  ACI lock the hangup is sent under is held through the line write and its commit, so no
  envelope is handled between the two. The line goes Declined and the NOT_ACCEPTED sync goes,
  as on Desktop at the decline. A caller's `ACCEPTED` hangup (the call taken on the phone) that
  arrived meanwhile is handled after, and turns the line Accepted (Accepted always wins, R8);
  the phone keeps its Accepted line on our NOT_ACCEPTED sync (the same transition).
- **Group, CONFIRMED** (§12.4; RR `call_manager.rs` `cancel_group_ring` L832-876; CS
  `#handleSendCallMessage` L3591-3605, `#handleOutgoingSignaling` L3842-3844;
  `callingMessageToProto.node.ts` L34-39): `Content { callMessage { opaque { data: RingRTC
  CallMessage { ringResponse { groupId, ringId, type DECLINED } }, urgency HANDLE_IMMEDIATELY } } }`
  to our own ACI (our other devices only), `urgent: true`. No line change, no `CallEvent`.
- **Own devices identified, CONFIRMED** (`ts/util/getSendOptions.preload.ts` L83-84: "We never
  send sync messages or to our own account as sealed sender"): the group response and the sync
  go identified, so no content hint travels (it rides only inside a sealed-sender envelope).
- **Errors**: exactly `"no call"`, `"locked"` (locked, unlinked, wiped, an uncommitted session,
  rejected credentials) or `"send failed"` (`client::DECLINE_ERRORS`); the wasm promise resolves
  `null` or rejects with one of them. Once the hangup went out, a line write that fails for any
  other reason is not an error (the caller has the decline; a retry would find no ring): the
  decline resolves, the line stays as it was and no sync goes.
- **DIFFERS: a declined group ring never rings again.** Desktop's decline records no
  cancellation (ducks `ts/state/ducks/calling.preload.ts` L1435-1446 only dispatches
  `CANCEL_INCOMING_GROUP_CALL_RING`; `processGroupCallRingCancellation` runs only at CS L3776),
  and RingRTC's `cancel_group_ring` only removes the outstanding ring, so a later ring intention
  with that id rings again (`call_manager.rs` L1990-2010, `start_group_ring`). signal-web notes the
  ring id cancelled (memory only, plan): a replay of it records the "started" status on its line
  (as any ring id cancelled before, CS L3757-3814) and does not ring.
- **DIFFERS: a failed send changes no line.** On Desktop RingRTC ends the call locally at the
  decline, so the line goes Declined whatever the send's outcome. Here a hangup that did not go
  out leaves the line as it was (Pending: "Incoming voice call"), so it never claims a decline the
  caller did not get. The ring stays ended either way (the bar does not come back).
- **DIFFERS: the hangup is not retried.** Desktop sends it through `conversationJobQueue` (CS
  L3851-3856; `sendCallingMessage.preload.ts` L136-152, `handleMultipleSendErrors` with
  `isFinalAttempt`/`timeRemaining`), which retries until `OUTGOING_SIGNALING_WAIT`. Here one
  attempt is made; a failure is `"send failed"`.
- **DIFFERS: the sync is not retried.** Desktop queues it in its job queue
  (`singleProtoJobQueue`, CD L1440-1455), which retries. A failed sync here is dropped and the
  decline still succeeds (the hangup went out, the line is written).
- **DIFFERS: no PNI signature.** No `pniSignatureMessage` is added to the hangup (Desktop
  `addPniSignatureMessageToProto`, `SendMessage.preload.ts` L2625-2629), as for every 1:1 send
  here.

### 12.8 The UI: bar, marker, notification and lines

The worker's ring list (`ui/src/worker-logic.ts`), the shell's forwarding and Decline gate
(`ui/src/shell-app.ts`), the call notification (`ui/src/notifier.ts`), the renderer's bar,
marker and lines (`ui/src/renderer/{main,render,texts}.ts`, `renderer.css`). Messages:
`ui/src/protocol.ts` (`CallView`, `RingView`, `ringing`, `declineCall`, `declineFailed`). Tests:
`ui/test/{protocol,worker,notifier,shell,render,layout}.test.mjs` (the call notices sections).

- **What crosses, signal-web's own.** The core's `callRinging`/`callRingEnded` become one
  `ringing` list: the full list each time, in ring order, at most 16, one per chat; `[]` after a
  lock. A ring carries the chat and its kind; a group ring also the ringer's name, the first two
  other members' names and how many others there are. Never a call id, ring id or ACI (every
  parser is exact, both sides). The shell forwards only known chats, on the chats screen, and
  passes a renderer's `declineCall` only for a chat of the list it last forwarded; the worker
  answers a failure with `declineFailed` and one of the core's three codes.
- **One bar for the whole app, CONFIRMED as Desktop with R14** (D `IncomingCallBar.dom.tsx`
  L311-374; `stylesheets/components/IncomingCallBar.scss` L7-184;
  `ts/state/ducks/callingHelpers.std.ts` `getRingingCall` L30-95): the bar is drawn at the
  renderer's top level, outside the list and the pane, whatever chat is open. It shows the first
  ringing direct call, else the first group ring.
  Desktop look on desktop and tablet: fixed 22 px from the top, centred, at most 600 px wide,
  70 px high, 8 px corners, `#3b3b3b`; a 48 px avatar, the chat's title (bold, white) over the
  call text (white, up to 2 lines, scss L60-68); a 40 px round `#f44336` Decline with a 24 px
  phone-down glyph (L165-168) and the tooltip "Decline"; a 0.2 s slide-in from 100 px above
  (L174-183), off under reduced motion. The shortcut is Control+Shift+D on macOS and
  Alt+Shift+D elsewhere, with exactly those modifiers (`getControlOrAltKey`,
  `ts/hooks/useKeyboardShortcuts.dom.tsx` L11-13, through tinykeys), also in the composer
  (L295-308). Stacking: Desktop's `$z-index-calling` (101) is below its modal host (102) and
  context menu (125) (`stylesheets/_variables.scss` L147-152), so here every renderer modal, sheet
  and menu covers the bar. Tablet: 48 px touch targets.
  - **DIFFERS: no accept buttons.** Desktop's are replaced by the muted hint "Answer on your
    phone" (signal-web cannot take calls).
  - **DIFFERS: a group ring shows at once.** Desktop shows it only once a peek finds someone else
    in the call (`isAnybodyElseInGroupCall`, L93); signal-web does not peek (R3).
  - **Phone, INFERRED geometry:** Android rings with a heads-up `CallStyle.forIncomingCall`
    notification (avatar and name, the call text, a red Decline action; Android
    `webrtc/CallNotificationBuilder.java` L113-131), which the system draws. signal-web draws it
    as a card at the top, 8 px inset, full width, with the avatar, the title, the call text, the
    hint and a red Decline button labelled "Decline". It adds no back level (§8.2).
  - **Phone: the card can be put away, as Android's heads-up can be swiped away while it rings
    (owner ruling, final review M5).** A swipe up on the card (at least 32 px, more up than
    sideways, not starting on a button) or its close control (top right, 48 px, `icu:close`
    "Close") hides the card only: the ring, its row marker and the notification stay, nothing is
    sent and no back level is taken. That ring stays hidden while it rings; a new ring (another
    chat's, or the same chat's next ring) shows the card again; an older ring of the chat
    ending leaves it hidden (the core emits nothing then: the chat's ring did not change). The
    card and the Decline shortcut then take the next ring not hidden, or none: a hidden ring
    has no Decline until it ends (DIFFERS: Android keeps one in the shade). A Close hands the
    focus to the next card's Close, never its Decline; with no card left, to the ring's row (the
    search field if it is not listed), or with a chat open to its ←. Desktop and tablet are
    unchanged: no close control, no swipe, and a card hidden on phone shows there.
  - The bar takes no focus and plays no sound. The Decline is disabled once pressed, while its
    chat still rings that same ring (another chat's ring changing does not re-enable it), until
    its failure. Each ring of the worker's `ringing` list carries `seq`, the worker's own opaque
    number for it (1, 2, … per session, one per `callRinging`; never the call id or anything of
    it; checked strictly at the boundary: a positive safe integer, unique in the list). After a
    Decline the core rings the chat's older ring (`Rings::after_end`), which the worker numbers
    anew, so that second ring can be declined at once (final review M3).
  - **DIFFERS: a decline error.** Desktop shows none (RingRTC ends the call locally and retries
    the send, §12.7). signal-web says a failed Decline with `icu:Toast--error` "An error has
    occurred" in a live status region of the chats screen (beside the bar's slot, outside the
    panes, present from the start), for any known chat whether or not it still rings: the core
    ends the ring before it sends (§12.7), so the bar is gone when a send fails. It shows with no
    chat open and on the phone list, clears after the toast's time and on the next Decline. The
    bar itself carries no error line. A `no call` failure (the caller hung up before the core
    took the ring) says nothing: the call is over, as on Desktop (final review M4). On the phone
    the toast sits 56 px from the bottom, above the release line (`.side-foot`), never over it
    (final review M6).
- **Row marker, signal-web's own:** every ringing chat's row leads its second line with a
  handset named "Incoming call", before the typing dots or the kind; never in Note to Self.
- **Call notification.** CONFIRMED as Desktop (CS `notifyForCall` L4761-4816, §12.4): none while
  the page is visible (Desktop: while its window is active; focus is not tracked, as for
  messages), only with notifications on and permitted, silent, and a click opens the chat of
  the ring that raised it (Desktop passes that ring's `conversationId`, L4803-4814).
  DIFFERS (R11, signal-web's own):
  - the text is always title "Signal", body "Incoming call", at every content level (Desktop
    shows the caller's name from its NameOnly level up, and the body "Incoming voice call" /
    "Incoming video call");
  - it has its own tag `signal-web-call`, so it neither replaces nor is replaced by a message
    notification, and is never held by the message window;
  - it is raised for every ring new since the last list (Desktop notifies once, from the shown
    bar, `IncomingCallBar.dom.tsx` L245-250) and closed when no ring is left (a lock too).
- **Lines never notify, CONFIRMED** (CD `saveCallHistory` L1218-1408): a call line arrives as
  `messageAdded` but the worker posts no `incoming` for it at any content level (at "count" it
  would not ask the core).
- **Line texts, CONFIRMED** (D `ts/util/callingNotification.std.ts`
  `getDirectCallNotificationText` L36-99, `getGroupCallNotificationText` L101-145, with R3;
  `_locales/en/messages.json`):

  | Line | Text (icu key) |
  |---|---|
  | direct, incoming, pending or accepted | "Incoming voice call" / "Incoming video call" (`icu:incomingAudioCall` L5165, `icu:acceptedIncomingAudioCall` L5125; video L5169, L5129) |
  | direct, outgoing, pending or accepted | "Outgoing voice call" / "Outgoing video call" (`icu:outgoingAudioCall` L5173, `icu:acceptedOutgoingAudioCall` L5141; video L5177, L5145) |
  | direct, incoming, declined | "Declined voice call" / "Declined video call" (`icu:declinedIncomingAudioCall` L5117 / L5121) |
  | direct, incoming, missed | "Missed voice call" / "Missed video call" (`icu:missedIncomingAudioCall` L5133 / L5137) |
  | direct, outgoing, missed or declined | "Unanswered voice call" / "Unanswered video call" (`icu:missedOrDeclinedOutgoingAudioCall` L5149 / L5153) |
  | group, ringing, started or joined | "You started a video call" (outgoing, `…started-by-you` L5361); "{name} started a video call" (a known creator, `icu:calling__call-notification__started` L5365); else "A video call was started" (`…started-by-someone` L5357) |
  | group, missed / declined | "Missed video call" (`icu:CallHistory__DescriptionVideoCall--Missed` L12014) / "Declined video call" (`…--Declined` L12022) |
  | group, accepted | "Incoming video call" / "Outgoing video call" (`icu:acceptedIncomingVideoCall` / `icu:acceptedOutgoingVideoCall`) |

  The direction is the line's `incoming`, never its sender (a synced incoming group line has our
  ACI as its sender). R1: Desktop has no "Group call started"; its strings are used. DIFFERS
  (R3): no "The video call has ended" (it needs a peek).
- **Bar texts, CONFIRMED** (D `IncomingCallBar.dom.tsx` `GroupCallMessage` L105-200): "Incoming
  voice call" / "Incoming video call" for a direct ring; for a group ring by the other members
  it rings: "{ringer} is calling you" (`icu:incomingGroupCall__ringing-you` L5181), "… you and
  {otherMember}" (L5185), "… you, {first}, and {second}" (L5189), "… you, {first}, {second}, and
  1 other" (L5193), "… you, {first}, {second}, and {remaining} others" (L5197, remaining = others
  − 2). "Decline" is `icu:declineCall` (L5113).
- **No actions on lines (R4):** the renderer offers none itself (no "…" menu, long-press sheet,
  swipe reply, reaction or quote), though it offers a reaction on every other incoming live
  message; the core refuses each too.
  - **DIFFERS: no call button.** Desktop's line has a "Call back", "Call again" or "Join" button
    (`ts/components/conversation/CallingNotification.dom.tsx` `renderCallingNotificationButton`);
    signal-web cannot place or join calls, so it has none. Nor does it draw Desktop's " · "
    separator before the time: the time stands on its own, as in signal-web's other rows.
- **Lines are read and order the chat (R2), CONFIRMED** (CD `saveCallHistory` L1353, L1374-1381,
  L1390-1395): a line is stored read, so it never counts as unread, gets no read receipt or read
  sync and never shows a badge; every line write raises the chat's `last_ts` (its place in the
  list), as a message does. The UI adds nothing: the row's order and badge come from the core's
  conversation as for any message.

---

## Design deltas

Each entry lists the fact, what the design or plan assumed, and the impact.

### D1. CDN TLS roots are Signal's private root, not public roots. **Changes M2a**

- Fact (1.8): Signal's clients verify cdn/cdn2/cdn3 against the Signal Messenger root
  only. cdn.signal.org serves a certificate that browsers do not trust.
- Plan assumed: `core/src/net/tls.rs::roots_for_host` maps the CDN hosts to
  `Roots::Public`, and that stays unchanged (plan "Global constraints", Architecture).
- Impact: Task 5 downloads would fail the handshake with `Roots::Public`. Fix: map the
  three CDN hosts to `Roots::Signal` (the root is already embedded as `core/res/signal.cer`),
  update the tls.rs doc comment and the plan text. It also confirms the design's
  tunnel approach: a direct browser `fetch()` to the CDN could never work, so the
  CSP `connect-src` for CDN hosts in the design is moot (the renderer stays
  `connect-src 'none'`; only the relay tunnel is used).
- **Resolved 2026-12-03: owner chose Signal's root.** `roots_for_host` maps the CDN hosts to `Roots::Signal`; `Roots::Public` and the `webpki-roots` dependency were removed from core.
- **Per the brief: stop and ask the owner before Task 3.** The change is small (one match
  arm plus a test) but it contradicts a stated plan constraint.

### D2. TLS 1.3 on cdn2/cdn3 is unverified (resolved 2026-12-03). **May change M2a**

- Fact: TLS 1.3 is confirmed only for cdn.signal.org (third-party scan, 2024), and that host
  is legacy-only. No live test was possible from the workspace.
- Impact: if cdn2/cdn3 refuse TLS 1.3, our 1.3-only TLS cannot download any current
  attachment. Owner action: one test from the relay host (or any machine),
  `curl -v --tlsv1.3 --tls-max 1.3 https://cdn2.signal.org/` and the same for cdn3. A
  certificate error is expected there (Signal root); the point is the negotiated
  version. Task 5's tests should give a clear error message for a handshake failure.
- Resolved 2026-12-03: the owner ran openssl -tls1_3 from the relay host; cdn, cdn2 and cdn3 all negotiated TLSv1.3.

### D3. Expiry status codes: 403 on cdn 0, 404 on cdn 2/3, no 410

- Design said "404/410 → no longer available". The plan already maps 403/404/410 → `Gone`,
  which is correct. No change, but treating 403 as gone is right only because of cdn 0. Keep
  403 = gone for all CDNs, as the plan does (Desktop does it only for cdn 0; harmless).

### D4. Re-upload/backfill exists for linked devices. **Design non-goal and the "lost" UX are outdated**

- Fact (1.7): a linked device can ask the phone to re-upload a message's attachments
  (`AttachmentBackfillRequest` sync message). The phone re-uploads anything it still
  stores, at any age.
- Design: "Non-goals: re-uploading or re-fetching media older than Signal's CDN
  retention", and "media past the CDN window is lost unless kept (accepted)".
- Impact on M2a: none required. `Gone` stays the outcome. A later plan can add a
  "Request from phone" action on `Gone` tiles: send the sync request, handle the
  response by replacing the pointer(s), and time out after ~10 s for the first answer.
  Needs: sending a sync message to self (M1 can send), the `ConversationIdentifier` /
  `AddressableMessage` of the original message (store author ACI + sent timestamp in
  the record; Task 3's `AttachmentRef`/message record should keep the **author ACI and
  sent timestamp**, which they likely already do), and the account's
  `attachmentBackfill` capability. Owner decision: adopt it in a later plan or keep
  the non-goal.

### D5. Contact sync carries no profile keys

- Design: "write `contact` (ACI → name, plus profile key and number where given)" and
  "Profile keys arrive in contact sync".
- Fact (2.1): `ContactDetails.profileKey` is reserved and no longer sent.
- Impact (names plan): profile keys come from data messages, the storage service
  (2.5), and the history archive (2.4). Without the storage service, a contact who
  never messaged since linking has no profile name until they do.

### D6. Storage service is usable and the richest source of names and keys

- Fact (2.5): with `accountEntropyPool` from provisioning (already parsed), signal-web
  can read `ContactRecord` (profile key, profile name, system name, nickname) and
  `GroupV2Record` (group master keys). The design made this conditional ("if the
  verification step shows that sync is usable; then it is the preferred source").
- Impact (names plan): the condition is met, so the storage service becomes the
  preferred source. Precedence to settle with the owner: nickname / system name
  (address book) > profile name > number > short id, which matches the design
  ("contact-sync name" = system name). Needs `storage.signal.org` (already in the
  relay allowlist and Signal roots) and the storage auth call.

### D7. Link-and-sync needs the `backup5` capability in our QR URL

- Fact (2.4.1): the phone offers history transfer only if the URL lists `backup5`.
  signal-web sends `nopni,nopni2`.
- Impact (history plan): add `backup5` when the user picks "Transfer message history"
  (and only if the import is implemented, otherwise the phone uploads for nothing),
  then the `transfer_archive` long-poll and the error cases.
- **Implemented** (history import, 2026-12-10): the link screen's "Transfer message
  history" checkbox (on by default) adds `backup5`; the `transfer_archive` wait,
  download, verification and import run in the core with progress in the UI.

### D8. History archive: own format, media references are transit pointers (not text-only)

- Fact (2.4.5-7): the archive is a backup-format file (gzip + varint frames in
  AES-CBC + HMAC with `MessageBackupKey` keys; legacy layout, no magic), not an
  attachment blob. Its attachments are ordinary transit-tier pointers, downloadable
  without auth for about 45 days, with `encryptedDigest` **or** `plaintextHash`.
- Design's fallback ("if media only in backup tier → text-only") does not apply. Media
  younger than ~45 days imports as working references; older ones are `Gone` (plus
  backfill per D4).
- Impact (history plan): (a) decryption needs a variant that verifies `plaintextHash`
  (SHA-256 of the unpadded plaintext) when there is no digest, so Task 4's
  `decrypt_attachment(…, digest, …)` will need an integrity-check enum later (M2a can
  keep digest-only); (b) cdn-0 archive pointers arrive as a decimal string key (1.1),
  so the later `cdn_location` must accept a digit string for cdn 0; (c) consider
  `libsignal-message-backup` (v0.108.1) for parsing/validation if it builds for wasm32
  (UNVERIFIED); (d) the archive also gives names, profile keys, group master keys and
  plaintext group titles (2.4.6), so the import can fill `contact`/`profile`/`group`
  directly; (e) `ChatItem.expireStartDate`/`expiresInMs` feed the retention watermark and
  disappearing timers as the design wants.
- **Implemented** (history import, 2026-12-10): archive reader, importer (names, groups,
  messages, timers) and transit pointers; archive media without a locator open as
  "Not available in transferred history" (code `unavailable`), distinct from expired (`gone`).

### D9. Padding: zero-padding check and exact-size bound

- Fact (1.3, 1.4): Android and Desktop pad with zeros, but **no receiver checks** the
  padding bytes, and iOS was not checked. Desktop allows 5 % over the computed ciphertext
  size.
- Plan Task 4 adds `nonzero_padding_is_damaged`. Recommendation: **drop the zero check**
  (ledger it). A non-zero-padding sender (iOS unknown) would make valid images "damaged",
  and the MAC and digest already authenticate the bytes.
- Plan Task 5: `max_bytes` = `ciphertext_len(padded(size))`. Recommendation: use that
  times 1.05 (rounded up), as Desktop does, so float differences or a sender's bucket
  rounding never refuse a valid blob. It stays a tight bound (≤ ~10 % over plaintext for
  sizes over 1 KiB).

### D10. Confirmed as expected (no delta)

- URL scheme per cdn number (1.1, with the cdn-0 string note for archives), no
  headers (1.2), 64-byte key split, IV ‖ CBC ‖ HMAC(IV ‖ CT) layout, digest over the
  whole blob, truncate to `size` (1.3), `incrementalMac`/`chunkSize` optional and
  ignorable (1.5), 45-day retention (1.6, Blog; source uses remote config ≥ 30 + 5 days).
- The `cdnKey` regex in Task 5 (`^[A-Za-z0-9_-]{1,256}$`) matches server-generated keys
  (20 chars). Allowing longer is fine.
