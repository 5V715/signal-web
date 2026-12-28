# Pinned chats (from the phone) — design

## Intent
The owner pins chats on the phone, and Signal Android shows them in a **Pinned** section at the top of
the chat list, with the other chats under **Chats**. signal-web should show the same list, in the
same order, and follow pin and unpin changes made on the phone. Signal Desktop does the same
("Pinned" / "Chats" headers whenever at least one chat is pinned).

## Goals
- Read the pinned list from the account's storage-service record (AccountRecord
  `pinnedConversations`), which every linked device syncs. This is the same encrypted storage sync
  signal-web already does for contacts and groups.
- Chat list: with at least one pin, a "Pinned" header, the pinned chats in the account's order,
  then a "Chats" header and the rest (sorted as today). With no pins there are no headers, and the
  list looks as it does today.
- A pin on our own ACI is Note to Self. Group pins are matched by master key; contact pins by ACI
  (an e164-only pin with no known ACI is skipped). At most 4, as Desktop and the phones enforce;
  extras are ignored.
- The list changes when the phone pins or unpins (the next storage sync), with no reload.
- Pinned rows show the pin as Desktop does: a pin glyph in the row (our own drawing).

## Non-goals
- Pinning or unpinning from signal-web: it would mean writing the AccountRecord back to the storage
  service. That is a separate, carefully reviewed piece later (option B).
- Archived chats and other AccountRecord fields.

## Anti-goals
- No pin data stored outside the vault; no account fields beyond the pinned list decoded or kept.
- No new trust given to the renderer: it gets a pinned order (an index per conversation id it
  already has), nothing else from the account record.

## Constraints
- Owner rules: maximum security, persistent data only in the encrypted vault, mirror Signal Desktop
  (Android for the phone layout).
- The AccountRecord is decrypted with the existing storage keys; secrets in it are not kept.
  Decode only the pinned list (and zeroize group master keys from it after matching, as group
  records already do).
- Bounded input: a hostile or malformed record must not break sync (skip what doesn't parse, cap
  the list).

## Approaches
1. **Read-only pins from the storage-service AccountRecord (chosen; owner picked "A").** Small, no
   writes, follows the phone.
2. Read and write (Desktop parity for pinning in the app). Needs a safe storage-service write path
   (manifest version, conflict retry), a first for signal-web; deferred.
3. Local-only pins in the vault. Diverges from the phone and other devices; rejected.

## Left to the builder
- Where the pinned order lives in the core (a stored field on the storage-sync state in the vault,
  next to the existing synced contact and group state) and how it reaches the conversation list
  view (for example `pinned: 0..3` on a conversation).
- The exact header text and styling, matched to Desktop's (and Android's on the phone layout).
