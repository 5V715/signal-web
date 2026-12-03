# signal-web: media on demand, contact names, history import, message retention

Status: draft for owner approval (2026-12-03), builder check done and answered. Builds on the M1 design
(`2026-11-18-signal-web-design.md`, goals M2 "Media" and M3 "History") and on the
vault as signal-web's only persistence (phone vault over the relay).

## Intent

The pilot works: linking, receiving, sending text, all persisted in the phone
vault. Daily use now needs three things the M1 client lacks:

1. **See media** people send, without turning the phone vault into a photo archive
   that every image has to travel to over the relay.
2. **See names** instead of service ids: contacts, people not in the address book,
   and groups.
3. **Bring the existing conversation history** into signal-web when linking, so it
   is not empty on day one.

Plus one owner requirement for long-term use: **messages are kept indefinitely by
default, with an option to delete messages older than a chosen age**, and deleted
must mean gone (also on disk and in replicas, as far as signal-web and the vault
control it).

## Goals

- Media on demand: images (first), then other attachment types are shown by
  downloading and decrypting them in the browser **when opened**; nothing is
  persisted by default except the attachment reference (pointer) and the sender's
  preview (blurhash/thumbnail if present).
- "Keep": per attachment, the user can store the decrypted file in the vault;
  optionally per chat "keep media automatically"; a total size cap for kept media.
- Names: contact-sync names, profile names (decrypted with the profile key), group
  titles (Groups v2), shown everywhere a service id is shown today.
- History import at link time (Signal's link-and-sync history transfer), with
  attachment references only; media from the import loads on demand like any other.
- Retention: off by default (keep forever); options "delete messages older than"
  30 days, 90 days, 1 year, custom (days). Deleting a message also deletes its
  attachment references and any kept media of it. After a sweep the vault compacts
  and replicates, so old segments are removed from the phone and from replicas.
- Signal's disappearing-message timers are honoured with the same deletion path.

## Non-goals

- Sending attachments (M2 part 2, separate design; this one covers receiving).
- Signal's paid "secure backups" media tier (separate protocol, later if ever).
- Re-uploading or re-fetching media older than Signal's CDN retention.
- Video streaming/transcoding; large files are downloaded whole, with a size limit.
- Retention enforced while signal-web is not connected (that is approach B, rejected).

## Anti-goals (failure even if it works)

- Media or names leaking out of the encrypted paths: no plaintext media in the
  service worker cache, IndexedDB, `localStorage`, blob URLs that outlive the view,
  or logs.
- "Deleted" messages that are still readable from the vault's segments or replicas
  after the next successful compaction + replication.
- A history import that silently drops messages or duplicates them on re-import.
- Untrusted text (names, captions, file names, group titles) rendered without the
  same escaping/bidi protection the UI already applies to message bodies.

## Constraints

- All persistence goes through the vault (phone), one session, over the relay.
  Every byte persisted travels phone-ward over the relay once and counts against the
  phone's storage and replica traffic. Keep persisted data small by default.
- The vault stays a generic key-value store; it learns nothing Signal-specific.
- Strict CSP: new network destinations (Signal CDNs, profile/group endpoints) must be
  added explicitly to `connect-src`, nothing broader.
- Signed, pinned bundle: no new remote code; any new decoder (images, protobuf)
  ships inside the signed bundle.
- Signal's CDN keeps attachment ciphertext for a limited time. Community reports say
  45 days and no re-upload afterwards; **verify in Signal's source/server docs before
  relying on the number** (builder task, see below). The UI must handle "no longer
  available" for every attachment.
- Untrusted input: all strings from the network go through the existing escaping;
  image decoding happens on decrypted bytes only after the digest check.

## Approaches

### Media

- **Chosen: on demand, references persisted, optional keep.** Smallest vault and
  relay footprint; matches how official clients treat the CDN; media past the CDN
  window is lost unless kept (accepted by the owner).
- Rejected: keep everything in the vault. Every image crosses the relay and fills
  the phone; years of group media make the vault huge.
- Rejected: keep only recent N days automatically. Same traffic for recent media,
  complexity of eviction; the explicit keep covers the need.

### Retention (owner picked A)

- **A (chosen): signal-web deletes old messages while connected, then asks the vault
  to compact and replicate.** The vault only gets a generic "compaction wanted" hint.
  Cost: deletion happens only while signal-web is connected; a vault not opened for
  months keeps old messages until the next connection.
- B (rejected): per-entry TTL in the vault (container format, FFI, app, replication
  changes; the vault learns expiry metadata; works without a browser).

### Names

- Chosen: all three sources (contact sync, profile names, Groups v2 titles), cached
  in the vault, refreshed on events (profile key change, group change) and at most
  daily otherwise.

### History

- Chosen: Signal's link-and-sync history transfer at link time, imported into the
  same namespaces as live messages, attachments as references.
- Rejected: building a history format of our own (no source for it; Signal offers
  history only through its transfer).

## Design (decided parts)

### Media on demand

- Persist per attachment, inside the message record (no new namespace needed for the
  pointer): CDN number and key/id, decryption key, digest, plaintext size, content
  type, file name, width/height, blurhash, optional caption, upload timestamp.
- Opening an attachment: download ciphertext from the CDN (`connect-src` for the
  Signal CDN hosts only), verify digest, decrypt in WASM, check size against the
  pointer, render from a short-lived blob URL that is revoked when the view closes.
  Nothing written to disk or caches. In-memory cache of the last few opened items
  (bounded by bytes).
- Errors: 404/410 → "no longer available" (keep the preview); network → retry
  button; digest/size mismatch → "damaged", never rendered.
- Keep: `kept/<attachment id>` namespace holds the decrypted bytes in chunks (the
  vault's value size limits apply; chunking parameters are the builder's), plus a
  `kept-index` with sizes for the cap. "Keep automatically" is a per-conversation
  setting; kept media are fetched in the background when the message arrives (only
  while connected). Cap reached → no new auto-keeps, a notice; manual keep asks to
  free space.
- Limits: maximum attachment size for on-demand display (builder proposes, owner
  confirms); image types decoded in the browser's own image decoder from the
  decrypted blob (no new decoder for images); other types offered as "save to
  device" (download of the decrypted file, the user's explicit action).
- View-once media: no attachment pointer is stored (so nothing to open, keep, save or
  auto-keep); the message keeps its text, if any, and the line "View-once media —
  open it on your phone".

### Contact sync (needs the attachment download above)

- On link and on request (`SyncMessage.Request{CONTACTS}`), download the contact-sync
  blob from the pointer already stored under `pending/contacts`, parse
  `ContactDetails` records, write `contact` (ACI → name, plus profile key and
  number where given). Delete the pending pointer afterwards.

### Profile names

- Profile keys arrive in contact sync, in data messages and in profile-key updates;
  store them per ACI (`profilekey`). Fetch the versioned profile, decrypt the name
  (given/family) with the profile key, store `profile/<ACI>` with fetch time.
  Refresh on profile-key change, on first display, and at most once a day per
  contact otherwise. Network endpoint added to `connect-src`.

### Group titles (Groups v2)

- Add zkgroup (already planned for M2 in the M1 design); fetch group state with auth
  credentials, decrypt title (and later avatar, out of scope), store `group/<id>`;
  refresh on group-change messages.

### Name precedence

- Contact-sync name > profile name > phone number (if known) > shortened service id.
  The same order everywhere (list, header, notifications, mentions).

### History import (M3)

- At link time the UI offers "Transfer message history" (the phone confirms on its
  side). Builder verifies the mechanism against Signal-Desktop/Signal-Android source
  first: as far as known, the provisioning message carries an ephemeral key, the
  phone uploads an encrypted backup-format archive and tells the linked device
  where; the linked device downloads, decrypts and imports it.
- Import: stream-parse the archive, map chats/recipients/messages into `conv`,
  `msg/<conv>`, `msgidx`, `contact`/`profile`, attachments as references; idempotent
  by message id so a re-import does not duplicate. Progress UI; the import can be
  cancelled and resumed (builder decides granularity) and commits in batches to the
  vault (bounded batch size so a slow relay is not overwhelmed).
- The retention setting applies to imported messages too (applied after import).

### Retention (approach A)

- Setting stored in the vault (`settings/retention`): off (default) or a duration.
- Sweep: on each connection and then at most once a day while connected, delete
  messages whose sent/received time is older than the limit: message records,
  `msgidx` entries, attachment references, kept media and their index entries.
  Conversations without messages stay (with their name/settings).
- Disappearing messages: expire timers from Signal are applied with the same delete
  path (per message `expires_at`).
- After a sweep that deleted anything: ask the vault for compaction at the end of the
  session (see vault change below); the vault then compacts and replicates as it
  already does after compaction.
- Docs state the limits honestly: deletion happens while connected; replicas on
  WebDAV/S3 may keep old segment files in their own trash/versioning (Nextcloud
  trash bin and file versions, S3 bucket versioning) — the deploy/vault docs tell the
  owner to disable or purge those for vault replicas.

### Vault change (small, generic)

- vault-proto: new request `CompactWhenIdle` appended at the end of `RequestBody`
  (older variant tags stay stable); answered `Ok`; records "forced compaction wanted"
  for this vault. vault-server runs a forced compaction (then the existing
  replication-after-compaction policy) when the session ends; vault-dev and the
  Android app both honour it. Older vaults that don't know the request answer with an
  error the client treats as "not supported" (retention still deletes; compaction then
  happens by policy only, and the UI says so).

## Decisions after the builder check

Owner decisions:

- **Pilot data: relink and start fresh.** History arrives only when linking, so the
  pilot is unlinked and linked again with the history transfer; signal-web's existing
  data in the vault is wiped first (a deliberate, confirmed "reset signal-web data"
  action). No migration of pilot records is needed: the new record formats start
  clean. Anything that exists only in the pilot and not on the phone is lost
  (accepted).
- **If the history archive carries no downloadable media references** (media only in
  Signal's backup tier): history import ships **text-only**; old media show
  "not available in transferred history".

Builder-check calls (made by Claude, owner can override):

- **Re-import vs. deletion:** no tombstones (they would keep ids and times of deleted
  messages). Instead a **retention watermark**: the import skips messages older than
  the current retention limit and messages whose disappearing timer has already run
  out, before anything is written. Re-imports happen only on a new link, so this
  covers them.
- **Retention clock:** each message stores both its sent time and the time it was
  received (server receive time for live messages, the archive's time for imported
  ones). Retention uses the **later** of the two, and the "now" it compares against is
  Signal's server time from the chat connection, not the browser clock (a wrong local
  clock must not wipe the vault). Turning retention on or shortening it first shows
  how many messages will be deleted and needs a confirmation.
- **Disappearing timers follow Signal's rule:** the timer starts when the message is
  read on any device (own read, or read sync from the phone); outgoing messages start
  at send time. Stored as `expires_at` once known.
- **Record versioning:** every persisted record type gets an explicit format version
  from now on, so future fields don't break old records (no migration of pilot data,
  see above, but the next change must not need a reset).
- **Group titles:** the group master key is persisted from now on. Groups that exist
  before that show the shortened id until their next message (or until the phone's
  storage-service sync provides the key, if the verification step shows that sync is
  usable; then it is the preferred source for names and group keys too).
- **CompactWhenIdle timing:** the hint is sent and acknowledged **before** the sweep's
  deletes are committed, and the vault persists it, so an abnormal session end still
  leads to compaction at the next idle moment. The UI says "old data will be removed
  from the vault and replicas at the next compaction", not "gone", until the vault
  reports a completed compaction (the existing stats include the last compaction /
  replication time).

## Order of work

1. Verify the facts this design leans on (CDN retention, link-and-sync history
   mechanism, endpoints) against Signal sources; adjust the design if they differ.
2. Attachment download + on-demand view + keep (media foundation).
3. Contact sync, profile names, Groups v2 titles, name precedence.
4. Retention + disappearing messages + vault `CompactWhenIdle`.
5. Reset signal-web data, relink with history import (text-only if step 1 says so).

Each step ships on its own with tests and review.

## Left to the builder

- Exact CDN/profile/group endpoints and their `connect-src` entries (from Signal
  sources); attachment size limit proposal; chunk size for kept media; in-memory
  cache size; batch sizes for the history import; resumability granularity; the
  retention sweep's schedule details; UI layout of keep/retention settings within the
  existing UI style.
