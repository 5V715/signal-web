# Edits, deletes, replies, mentions, reactions and read receipts — design

Approved by the owner on 2026-12-20 ("Do all these now", then "Go on" to the
proposed design).

## Intent

The browser shows chats differently from the owner's phone: edited messages
keep their old text, messages deleted for everyone stay visible, replies lose
the message they answer, @-mentions lose the name, reactions are missing, and
messages read in the browser never count as read for the sender or on the
phone. This work brings the browser to parity with Signal Desktop for these six
features, for live messages and for the history import, and then lets the owner
do the same things from the browser.

## Goals

**Showing (others' actions, live and imported):**
- **Edits:** the newest text (and attachments, as Desktop) with an "Edited" marker
  next to the time. Earlier revisions are kept in the vault, not shown.
- **Delete for everyone:** the bubble becomes "This message was deleted"; its
  text, quote, reactions, ranges and attachment pointers are removed from the
  record and its kept media are wiped from the vault (the existing
  `media::delete_for_message`). Not undoable.
- **Replies:** a quote box above the body: the quoted author's display name, a
  short excerpt of the quoted text (or "Photo"/"File"-style label for an
  attachment-only quote, no thumbnail), and a jump to the original when it is
  loaded. A quote whose original is not stored still shows from the quote's own
  text.
- **Mentions:** in body, quote and edit text, mention ranges show as "@Name",
  highlighted, name resolved by the usual precedence (`names::member_name`),
  never an id.
- **Reactions:** emoji chips with counts under the bubble (one reaction per
  person per message, newest wins, "remove" honoured); tapping shows who reacted
  (names, never ids).
- Our own sends from the phone (sync transcripts) of edits, deletes, reactions
  and replies are shown the same way.

**Doing (from the browser):**
- Reply to a message (quote with author, id, a bounded text excerpt and ranges).
- React with a fixed set of six emoji, change it, or remove it.
- Edit own messages and delete own messages for everyone, within the same time
  and count limits Signal Desktop enforces.
- In groups, insert @-mentions from a member picker while typing.
- Read receipts: when an open, visible chat shows new incoming messages, send
  read receipts to their senders **only if the account's read-receipt setting
  (already synced from the phone, `account.read_receipts`) is on**, and always
  send a read sync to our own devices so the phone marks them read too.
- Every send above also goes to our other devices as a sync transcript, as for
  normal messages.

## Non-goals

- Text formatting (bold, italic, strikethrough, monospace). Exception, because
  ignoring it would leak: **spoiler** ranges are shown hidden (blurred block,
  tap to reveal), never as plain text.
- Showing earlier edit revisions; editing or deleting others' messages; "delete
  for me" sync from the phone (separate feature).
- Custom emoji picker, sticker reactions, viewed (media) receipts, typing
  indicators.
- Calls, stories, payments (original non-goals).

## Anti-goals

- An id, ACI or phone-number-shaped id string shown as a name anywhere (quote
  author, mention, reactor).
- A deleted message's content (text, media, quote excerpt in *other* messages'
  quote boxes excepted, as on the phone) surviving in the vault after the
  delete is applied.
- A forged edit, delete or reaction taking effect: edits and deletes only from
  the original author of that message in the same conversation; reactions only
  from a member of the conversation; everything bounded.
- Read receipts sent while the setting is off, for messages not actually shown
  in a visible window, or for our own messages.
- Breaking existing stored messages: V1–V4 records keep decoding.

## Constraints

- **Storage:** a new message record version `V5` (= V4 + the new fields), strict
  decode, all lists and strings bounded, `Debug` redacts content. Reactions,
  quotes, ranges and revisions live inside the message record (one record per
  message, so a delete wipes everything at once). Earlier revisions are bounded
  in count; if Desktop has a limit, use it.
- **Targets** are found by (author ACI, sent timestamp) within the conversation,
  as Signal does. An edit, delete or reaction whose target is not stored yet:
  follow Desktop. If Desktop keeps it for a later-arriving target, keep it in
  the vault, bounded in count and age; otherwise drop it after ack.
- **Validation** mirrors Desktop's (`ts/messageModifiers`, `processDataMessage`,
  edit and delete handlers): time windows, edit count limit, author checks,
  emoji validity, quote and range bounds. Where Desktop and the protocol differ,
  Desktop wins (project rule: mirror Desktop).
- **Views** stay display-only and id-free: the core resolves every name (quote
  author, mentions, reactors) into the message view, like `senderName`; the
  renderer gets text, ranges as offsets plus display names, and counts. Parsers
  on every hop stay strict.
- **Rendering:** all user text through `safeText`; mention and spoiler ranges
  are applied over the text by offset (UTF-16, as Signal), validated against the
  body length; overlapping or out-of-range ranges are dropped, never rendered
  half.
- **Sending** reuses the existing 1:1 (sealed sender) and group (sender key)
  send paths and the outgoing queue; failures show the existing "Not sent"
  states where a bubble exists (edit, delete, reply), and a small retryable
  error for reactions and receipts. Read receipts are batched per sender and
  sent at most once per message.
- **History import:** quotes, reactions, mention ranges, spoiler ranges, edit
  revisions and "deleted for everyone" items from the backup are imported into
  the same V5 fields instead of being dropped.
- Lock order, session checks, "no identifiers in errors/logs/Debug", rate
  limits and vault-only persistence as everywhere.
- Every user-visible new text is listed in the PR for the owner's sign-off.

## Approaches

1. **Everything inside the message record (chosen).** One record per message
   holds its revisions, quote, ranges and reactions. A delete rewrites one
   record; views come from one read. Cost: a reaction rewrites the whole record.
2. Separate namespaces for reactions and revisions. Smaller writes, but a
   delete must find and wipe several records, and every page read joins them.
   Rejected: more places for deleted content to survive.
3. Showing only, no sending. Rejected by the owner ("also do it yourself").

## Delivery order (owner's choice of the proposed order)

Four PRs, each merged when CI is green, in this order:
1. Edits and delete for everyone (show; live and import).
2. Replies and mentions, plus spoiler hiding (show; live and import).
3. Reactions (show; live and import).
4. Doing: reply, react, edit, delete, @-mention picker, read receipts and read
   sync.

## Left to the builder

Exact record layout and bounds (within Desktop's limits), the jump-to-quote
behaviour when the original is not loaded (load around it or just do nothing),
how the six reaction emoji are chosen (Desktop's defaults), UI placement of the
reply/react/edit/delete actions, and how early-arriving modifiers are queued if
Desktop queues them.
