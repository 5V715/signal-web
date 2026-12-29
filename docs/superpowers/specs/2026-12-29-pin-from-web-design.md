# Pin and unpin chats from signal-web — design

Owner request, 2026-12-29: "please allow pinning/unpinning from signal web", then "investigate
and then start the work as described" — approving the design below as described in the chat.
Builds on the read-only pinned chats (`2026-12-28-pinned-chats-design.md`, facts §7.8).

## Intent and why
signal-web shows the chats pinned on the phone but cannot change them; the owner has to reach for
the phone. Desktop pins and unpins from its own UI and writes the change to the storage service,
so the phone and every linked device follow. signal-web should do the same.

The same work fixes the bug the owner hit (investigation 2026-12-29, `pin-bug` test `abcdd35`):
Note to Self showed as pinned for a moment, then "jumped back down". The worker's chat-list load
posts its list after an `await`; a `conversationUpdated` that arrived meanwhile (the pin from the
storage sync) is overwritten by the older list copy until that chat's next update.

## Goals
1. **Pin / unpin in the UI, as Desktop** (Desktop wins; Android on the phone layout):
   - Desktop and tablet layouts: the chat's header menu and the chat-list row's context menu
     (right-click, and the keyboard context-menu key / Shift+F10) offer **Pin chat** or
     **Unpin chat**, with Desktop's strings and placement (verify at the Desktop commit facts
     §7.8 pins).
   - Phone layout: long-press a chat row → Android's selection action bar with a pin / unpin
     action (Android's strings and icon).
   - Any chat in the list can be pinned, Note to Self and groups included. Message requests and
     blocked chats get no pin action (Desktop shows none for them — verify).
2. **Limit as Desktop:** pinning beyond the pin limit (default 4, Desktop's
   `global.pinnedChatLimit`) is refused locally with Desktop's toast text
   ("You can only pin up to 4 chats", `icu:pinnedConversationsFull` — verify). Unpin always works.
   Pins already on the account beyond the limit (set elsewhere) stay shown, as today (up to the
   safety bound 32).
3. **Order as Desktop:** a new pin goes to the end of the pinned list; unpin removes it and keeps
   the others' order.
4. **Write to the storage service, keeping everything else exactly:** a pin change rewrites only
   `AccountRecord.pinnedConversations` (field 14). Every other field of the ACCOUNT record —
   including fields signal-web does not declare and unknown fields — is kept byte for byte. All
   other records of the manifest are untouched.
5. **Conflicts as Desktop:** if the phone (or another device) wrote in between, the server answers
   409 with the current manifest; signal-web re-reads the latest ACCOUNT record, re-applies the
   one change (pin X / unpin X) to the pins it now holds, and retries, a bounded number of times.
6. **Fix the list-load race:** a chat updated while the list loads keeps its newer state (the
   failing test `a_conversation_update_during_the_list_load_is_not_undone_by_the_older_list`).

## Non-goals
- Reordering pins by drag and drop (Desktop has none in the list — verify).
- Archive, mark unread, delete chat or any other storage-service write.
- Retrying a failed storage sync (Desktop does not; separate decision).
- e164-only / PNI / legacyGroupId / releaseNotes pins: still skipped on read (facts §7.8 DIFFERS);
  a write must still **keep** them in the record (goal 4), never drop them.

## Anti-goals (failure even if it "works")
- Any write that loses or alters an account field other than the pin list: profile, settings,
  payments, keys, unknown fields. This is the owner's real account.
- A partial write: a manifest that names a record id the write did not insert, or drops one it
  should keep.
- Creating or changing the account's master key, storage key or `recordIkm`.
- Persisting anything new outside the vault, or persisting secrets that are memory-only today.
- The untrusted renderer choosing what is written: it may only ask "pin conversation X" /
  "unpin conversation X" for a conversation id the worker already lists.

## Constraints
- Maximum security; persistent data only in the vault; no keys in CI; Desktop wins.
- The renderer gains no HTML sink; new menus and the action bar are built with `el` / `svgEl`.
- Renderer → shell → worker actions are fixed shapes, strictly parsed: `{t:"pinChat",convId}`,
  `{t:"unpinChat",convId}`.
- The core never writes unless it has the storage key and a manifest it read in this session.
- Secrets (master key, storage key, recordIkm, group master keys) stay `Zeroizing` and are
  never logged, as in §7.4/§7.8.

## Approaches
1. **Read-modify-write of the ACCOUNT record at the wire level (chosen; owner approved).** At pin
   time, fetch the latest manifest and its ACCOUNT record, decrypt, rewrite only field 14 in the
   raw protobuf bytes (copying every other field's bytes verbatim, in order), encrypt under a new
   random record id, and PUT a WriteOperation with manifest version + 1, the new item inserted
   and the old ACCOUNT id deleted. 409 → re-read and re-apply. Exact fidelity without declaring
   the whole AccountRecord.
2. Declare the full AccountRecord in our proto and re-encode it. Rejected: unknown fields and
   future fields would be dropped, and it pulls secrets (payments entropy, e164, profile key)
   into decoded memory.
3. Optimistic local pin first, upload later with a persisted pending-write queue (Desktop's
   shape). Rejected for now: it needs a new persisted queue in the vault and a retry loop; the
   synchronous write is simpler and never shows a pin the account doesn't have. **DIFFERS** from
   Desktop's optimistic update: the pin appears once the write succeeds (a short delay), and a
   failed write shows an error toast instead of a later retry. Owner flag.

## Decided how
- Wire-level rewrite as in approach 1; the rest of the manifest (all other ids, `recordIkm`,
  sourceDevice if any) is kept as read. The new record's key derives as the read path derives
  record keys (recordIkm if present, else the legacy storage-key derivation) — the writer
  never creates a recordIkm.
- After a successful write, the local state is updated from what was written (version, pins), as
  a sync that applied that manifest would, and `conversationUpdated` goes out for the changed
  chats; no extra fetch.
- The worker forwards only ids it lists; the core re-checks that the id is a pin-able
  conversation id (an ACI or a `g:` group id it knows) before writing.

## Left to the builder (verify against Desktop at the facts §7.8 commit)
- Desktop's exact write path: `storage.preload.ts` upload (new manifest version, record id
  generation, WriteOperation shape, `deleteKey`, the 409 handling and its attempt bound), and
  the HTTP endpoint (`PUT /v1/storage`) and status codes.
- Desktop's menu strings, the context-menu entry point in the chat list, and which chats get no
  pin action; Android's action-bar pin icon and strings.
- Whether Desktop also sends a `FetchLatest{STORAGE_MANIFEST}` sync message to our own devices
  after an upload (it does in `storageServiceUploadJob` → `sendFetchManifestSyncMessage` —
  verify); if so, do the same.
- The toast and error copy for a failed write (Desktop has none for this path — pick a plain one).
- Test fixtures: a recorded-shape ACCOUNT record with unknown fields, e164-only pins and a
  `legacyGroupId` pin, proving the round trip keeps them byte for byte.
