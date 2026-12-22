# Conversation acceptance like Signal Desktop (design)

Owner request 2026-12-22: "Groups like desktop behavior". Approach A was chosen 2026-12-23
("Go with a"): all four of Desktop's inputs, read-only. Research with file:line references:
`docs/protocol/acceptance-research-2026-12-23.md` (the "research" below). It is the authority for
protocol details.

## Intent
Today the browser counts a chat as accepted only if we sent a message in it, or if it is a direct chat
with a system contact (`core/src/receive.rs` `conversation_accepted`). Groups we only read are
therefore treated as message requests. Their notifications say "Message Request" instead of the text,
and read receipts are held back. Desktop gets this right from data the phone already keeps. The
browser should decide exactly as Desktop's `isConversationAccepted` does, and it should drop messages
from blocked senders and blocked groups as Desktop does.

## Goals
1. **Desktop's rule** (research §4): Note to Self; `removalStage` set → not accepted; message request
   response ACCEPT; we requested to join; or any of these:
   - a trusted direct contact (system contact or profile sharing);
   - a group whose adder is a trusted contact;
   - we sent a message;
   - an empty direct chat;
   - an empty group with profile sharing.
   It replaces `conversation_accepted`, and every current caller (notification text, read receipts,
   `direct_accepted`) uses it.
2. **Inputs, all read-only:**
   - **Storage service** (research §1):
     - `GET /v1/storage/auth`, then the manifest, then the CONTACT and GROUPV2 records only.
     - Decrypted with keys derived from the master key.
     - The fields Desktop uses are applied as in §1.6: `blocked`, `whitelisted` and `hidden`.
     - Runs once per session after the socket is up, on `FetchLatest{STORAGE_MANIFEST}`, and after a
       `Keys` sync.
   - **`SyncMessage.MessageRequestResponse`** (research §2): every type applied as in Desktop's
     `applyMessageRequestResponse` for a non-local source.
   - **`SyncMessage.Blocked`**: the block lists.
   - **`SyncMessage.Keys`**: store a new master key or AEP. A storage decrypt failure sends one Keys
     request, with Desktop's backoff of 1 s, 5 s, 30 s, 2 min and 5 min (research §1.8).
   - **Who added us** (research §3):
     - From an invite: `addedByUserId` of our pending entry in the group state we already fetch.
     - From a full add: the `groupChange` embedded in the group message, after checking the notary
       signature against the pinned server params, taking `sourceUserId` when it adds or promotes us.
     - Joining by link, or being approved: requested-to-join / ourselves, as Desktop.
3. **Blocked** (research §2.4): messages from a blocked sender or to a blocked group are dropped after
   decryption. No message, notification or receipt is produced.
4. **DELETE and BLOCK_AND_DELETE** from the phone wipe that chat's local history, as Desktop does.
   SPAM sets a stored reported flag, which nothing shows yet.
   - **Wiped:** messages, their attachments, pending outgoing sends, and the `sentin` flag (Desktop's
     sent count goes back to 0).
   - **Kept:** the conversation record and, for a group, `GroupInfo` (master key, state, endorsements,
     sender keys), because Desktop does not leave the group on a synced delete.
5. **Chat list** (Desktop): a chat that was deleted, or whose contact is `hidden` (`removalStage`), is
   left out of the list the worker gives the renderer until a new message arrives in it. Blocked chats
   produce no new messages, so they appear only if they already have history.
6. **Held read receipts** (Desktop `handleReadAndDownloadAttachments`): read receipts held back while a
   chat is not accepted are kept in a new versioned record. They are sent when the chat becomes
   accepted, subject to the read-receipt setting. They go only to the senders of those messages, as
   Desktop does.
7. **Backup import** (link-and-sync, Desktop): `Contact.blocked`, `profileSharing`, `visibility`
   (hidden) and `blockedAtTimestamp`, and `Group.whitelisted` and `blocked`, are applied on import. A
   later storage sync overrides them, because storage is newer.

## Non-goals
- **No writes to Signal's servers.** That means:
  - no storage upload;
  - no manifest creation on 404;
  - no leaving a group on a synced block;
  - no profile key send on a synced accept.

  The only new outgoing messages are the Keys request to our own devices and the held read receipts
  (goal 6), which Desktop sends.
- **No accept/block/delete buttons** in the browser, and no message-request screen. The phone stays
  the place to decide. This can be a later feature.
- **AccountRecord**, and every storage field not listed above, are never decoded.
- **Group change logs** (`/v2/groups/logs`, `joined_at_version`) are not fetched. Without an embedded
  change, "who added us" stays unknown, as Desktop's state-only path does.

## Anti-goals (a failure even if it works)
- Any key, storage credential, decrypted manifest or record, or profile or identity key from a storage
  record reaching the vault, a log, an error string or the renderer.
- A chat becoming accepted on unverified data: an unsigned or badly signed group change, or a record
  that fails to decrypt.
- Breaking shipped stored formats. New data goes into new versioned records; existing records stay as
  they are.

## Constraints
- Owner: maximum security; persistent data only in the encrypted vault; no keys in CI; mirror Desktop.
- The lock order and the "no network under a lock" rules of the core apply.
- Errors are fixed strings plus a status code, never ids or bodies.
- A trimmed `SignalStorage.proto` declares only the fields in research §1.5, so prost skips profile and
  identity keys. Plaintext buffers are `Zeroizing` and dropped right after decoding.
- Keys are derived for each sync and zeroized. Storage credentials are kept in memory for one sync only.
- A response from storage.signal.org without `x-signal-timestamp` counts as a network error (Desktop).
- `libsignal-account-keys` moves to `[dependencies]` only if the AEP path is needed: when there is no
  provisioned master key.

## Approaches considered
- **A (picked by the owner):** all four inputs, read-only, as above.
- **B:** storage plus the phone's sync messages, without "who added us". A new group from a contact
  would stay a request until it is touched on the phone.
- **C:** sync messages plus "who added us", without storage. Old read-only groups would stay requests.

## Decided by me, open to the owner's correction
- Builder-check questions 1-3 (delete scope, chat list, held receipts, backup import): answered by
  mirroring Desktop, in goals 4-7.
- **Full refetch on change:** a sync fetches every CONTACT and GROUPV2 record when the manifest version
  changes, and stores only the last manifest version. There are no per-chat storage IDs; that is
  simpler, at a cost of a few thousand keys per change.
- **Flags for chats we don't know yet** are kept by our ids (ACI, or `g:` + SHA-256(master key)). A
  message request response that names a group by its group identifier is matched against the known
  groups. When it matches none, it is kept by identifier until the group becomes known.
- **The adder's trust is checked when the question is asked**, not when the adder is stored, so it
  follows later changes, as Desktop does.

## Left to the builder
- Record layout and namespaces.
- How the sync job is scheduled inside the worker, with no network under a lock.
- Test doubles for the storage server.
