# signal-web: history import at link time (M3 history)

Status: approved in chat by the owner (2026-12-10, "go on"); builder check pending.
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

- Storage-service names, retention, disappearing-timer sweeps (later steps; retention is
  off by default, so the base design's retention watermark is implemented with
  retention, not here. Messages whose disappearing timer has already run out at import
  time are skipped now, since that needs no retention setting).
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
8. **Key hygiene:** `ephemeralBackupKey` and derived keys zeroized after the import or
   on cancel; never persisted.

## Left to the builder

Spike result and reader choice; archive size measurements, memory cap or two-pass
download; batch size; exact ChatItem → model mapping table and the skipped list; UI
layout within the existing style; test archives (libsignal test cases plus our own
generated fixtures, including hostile ones: bad HMAC, truncated, oversized fields,
duplicate ids).
