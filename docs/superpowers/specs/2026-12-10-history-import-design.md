# signal-web: history import at link time (M3 history)

Status: approved in chat by the owner (2026-12-10, "go on"); builder check done and
answered (owner decisions O1, O2; Claude's calls C1, C2).
Addendum to `2026-12-03-media-names-history-design.md` (sections "History", "History
import (M3)", "Decisions after the builder check", "Order of work" step 5). Where this
document is more specific, it wins; everything else there still holds. Protocol facts:
`docs/protocol/signal-facts.md` §2.4 and D7/D8 (all CONFIRMED against Signal sources).

## Intent

After linking, signal-web should show the conversations the owner already has on the
phone, not an empty list. Signal offers this only through its link-and-sync transfer,
so that is what we build. The owner wants it now, before storage-service names and
retention.

## Goals

- At link time the user can tick **"Transfer message history"**. Then the QR URL lists
  the `backup5` capability, the phone offers the transfer, and signal-web imports the
  archive into the vault.
- Everything the archive has that signal-web already models is imported into the same
  records live messages use: conversations (1:1 and groups), messages with their sent
  and received times, quotes/replies only as far as the live path supports them,
  attachments **as references** (transit pointers, loaded on demand like live media,
  ~45-day transit expiry → older media show "not available in transferred history").
- **Names come with it:** `Contact` profile given/family name, nickname, system name
  and group `snapshot.title` + `masterKey` from the archive fill the contact/profile
  and group records, so existing chats show names from day one. (Storage-service sync
  stays a later step and will become the preferred source; precedence per the base
  design.)
- Progress UI: "waiting for your phone" (with the remaining long-poll time),
  "downloading" (bytes), "checking", "importing" (conversations / messages). The import
  can be cancelled and resumes after a reload without duplicating anything.
- A deliberate, confirmed **"Reset signal-web data"** action (owner decision: the pilot
  is wiped and linked again with history).

## Non-goals

- Storage-service names and retention (later steps; retention is off by default, so the
  base design's retention watermark is implemented with retention, not here).
  Disappearing timers ARE in scope now (see "Decisions after the builder check").
- Chat items signal-web cannot render today (calls, payments, stickers, polls, story
  replies, group-change updates beyond a plain notice): they are skipped and counted
  ("N items not shown"). Builder lists the mapping.
- Re-fetching expired media; Signal's paid backup tier.
- Exporting history from signal-web.

## Anti-goals

- Any plaintext of the archive outside the worker's memory: no IndexedDB, no cache,
  no `localStorage`, no log lines with content. The archive is never persisted
  encrypted or plaintext outside the vault records it becomes.
- Importing anything before the **whole-file HMAC** has verified.
- Silent loss or duplication (anti-goal of the base design): every skipped item is
  counted and shown, and re-running the import on the same archive writes nothing new.
- Untrusted archive text (names, titles, bodies, file names) reaching the DOM without
  the existing escaping/bidi protection; oversized fields not bounded.
- A hostile or corrupt archive crashing the worker or exhausting memory unbounded.

## Constraints

- Owner: maximum security; all persistent user data only in the phone vault; the
  relay only forwards (archive download goes through it to `cdn*.signal.org` with
  Signal's own root certificate only, as for media).
- Archive crypto (facts §2.4.5): IV ‖ AES-256-CBC(gzip(varint-delimited `Frame`s)) ‖
  HMAC-SHA256, keys from `MessageBackupKey(ephemeralBackupKey, backupId(ownAci))`;
  legacy layout (no `SBACKUP\x01` magic, no forward-secrecy metadata). The ephemeral
  key already arrives in our `ProvisionMessage` parsing (`core/src/provision.rs`); it is
  used for this one import and then zeroized.
- `transfer_archive` long-poll: `GET /v1/devices/transfer_archive?timeout=1..3600`
  (200 `{cdn,key}` or `{error}`, 204 again); errors `RELINK_REQUESTED`,
  `CONTINUE_WITHOUT_UPLOAD`, 404 → no history (facts §2.4.4).
- Records: versioned record format (`core/src/model.rs`), namespaces `conv`,
  `msg/<conv>`, `msgidx`, `contact`, `kept`; message identity = the live path's id
  scheme so live and imported copies of the same message collide (idempotence).
- Vault writes go over the relay in batches; batch size bounded (builder proposes).

## Approaches

**Reader (the only real choice):**
- **A. libsignal's `libsignal-message-backup` crate on wasm32** (chosen if it builds):
  Signal's own reader and validator, tracks the proto. Unknown: wasm32 build, binary
  size, whether it streams.
- **B. Own reader**: HMAC pass, AES-CBC + gunzip streaming, varint frames decoded with
  `prost` from libsignal's `backup.proto` (pinned copy). Small, streams, but we own the
  parser and must keep up with proto changes.
- Decision: **spike A first** (build for wasm32, run libsignal's test archives, measure
  size); fall back to B if A doesn't build, is too large (>~1.5 MB added wasm, builder
  measures) or can't stream. Either way the frames are bounded and validated.

**Order vs. the base design (Claude's call, owner approved):** history now, before
names and retention; names from the archive cover existing chats.

## Design

1. **Link screen:** a "Transfer message history" checkbox (default on). On →
   `capabilities=nopni,nopni2,backup5`; off → today's URL.
2. **After linking**, if the provisioning message carried an `ephemeralBackupKey` and
   the box was ticked: long-poll `transfer_archive` (5-minute polls, up to 60 minutes,
   UI shows waiting state and "Skip history"). Errors as in facts §2.4.4; "Skip" and
   `CONTINUE_WITHOUT_UPLOAD` lead to the normal empty start.
3. **Download + verify:** fetch `cdn{n}/attachments/<key>` through the relay. Two
   passes are needed (HMAC over the whole file before any decryption): either hold the
   ciphertext in worker memory with a hard cap, or download twice (MAC pass, then
   decrypt pass) — builder measures realistic archive sizes and picks, documenting the
   cap. Nothing touches disk.
4. **Parse + map** (reader per Approaches), frame by frame: `AccountData` (own profile,
   ignore settings we don't model), `Recipient` (contacts, groups, self), `Chat`,
   `ChatItem`. Bounds on field lengths and counts; unknown/unsupported items counted.
5. **Write** in bounded batches; a small `import` progress record in the vault (archive
   id = hash of the transfer key, last committed frame index, counters) makes resume
   possible and lets a re-run skip what is done. Message writes are put-if-absent by id.
   The progress record is deleted when the import completes.
6. **Media:** archive `FilePointer` → existing `AttachmentRef` with the transit locator,
   digest **or** plaintext hash (the live download path must accept the plaintext-hash
   variant: facts D8). No pointer → "not available in transferred history".
7. **Reset signal-web data:** settings action with typed confirmation; deletes all
   signal-web namespaces in the vault (and the session), then compaction is requested
   as in the base design; the user then links again.
8. **Key hygiene:** see decision O1 below (kept only in the encrypted vault while an
   import is unfinished; zeroized and deleted on completion or cancel).

## Decisions after the builder check

Owner decisions (2026-12-10):

- **O1. Resume keeps the transfer key in the vault until done.** The
  `ephemeralBackupKey` (already stored today in the encrypted account record,
  `core/src/client.rs` `StoredAccount`) and the archive locator `{cdn, key}` from
  `transfer_archive` are stored **only in the encrypted phone vault** while an import is
  unfinished, so a reload resumes (re-download, re-verify HMAC, continue after the last
  committed frame). On completion or cancel both are deleted from the vault and zeroized
  in memory; the derived `MessageBackupKey` is never stored. If the CDN object is gone
  (transit expiry) on resume, the import ends with "history no longer available" and the
  stored key is deleted.
- **O2. Disappearing messages: import them and build the timer sweep now.** Messages
  get `expires_in_ms` and, once the timer has started, `expires_at` (archive
  `expireStartDate` + `expiresInMs`; live: start on read on any device / own read sync,
  outgoing at send time, per the base design). Already expired at import → skipped and
  counted. A sweep deletes expired messages (live and imported) together with their
  `msgidx` entry, attachment references and kept media, using **Signal server time** from
  the chat connection, not the browser clock, as the base design requires for retention.
  Runs at session start and on a timer while connected. The "deleted" wording in the UI
  follows the base design (gone from the vault and replicas after the next compaction).

Claude's calls (owner can override):

- **C1. Name records are defined now, versioned, for reuse by the later names step:**
  `contact/<aci>` (nickname given/family, system given/family name, profile given/family
  name, `profileKey`), `group/<groupId>` (title, `masterKey`, member count if cheap).
  Conversation titles are **computed when shown**, not stored, so imported, live and
  later storage-service updates all show up without rewriting conversations.
  Precedence (Signal's own order): nickname > system name > profile name > phone number
  > shortened id; groups: title > shortened id. Archive values are written; the later
  storage-service step overwrites with newer data. The existing plain-string `contact`
  records from M1/M2a are read as a legacy layout (record versioning already supports
  this) and are gone after the owner's reset anyway.
- **C2. Reset is local only:** it deletes all signal-web namespaces in the vault and the
  local session/account state; it does not call Signal to remove the device. The UI then
  tells the user to remove the old "signal-web" entry under Linked devices on the phone.
  No `CompactWhenIdle` in this step (that vault-wide change stays with retention): the
  UI says old data leaves the vault and replicas "at the vault's next compaction".
  Same wording for the timer sweep.

## Left to the builder

Spike result and reader choice; archive size measurements, memory cap or two-pass
download; batch size; exact ChatItem → model mapping table and the skipped list; UI
layout within the existing style; test archives (libsignal test cases plus our own
generated fixtures, including hostile ones: bad HMAC, truncated, oversized fields,
duplicate ids).
