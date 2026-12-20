# Sender names on group messages — design (short)

Approved by the owner on 2026-12-20 ("Go on" to the proposed design).

## Intent
Group chats show who wrote each incoming message, so the names learned in the
background (profile names, PR #17) are visible where they matter.

## Goals
- Incoming group messages show the sender's display name above the first bubble
  of each run of consecutive messages from the same sender.
- The name uses the same colour class as that sender's initial circle
  (`avatarClass` of the sender id: a hash, never the id).
- Name precedence is unchanged: nickname > system > profile > phone, via
  `names::member_name`; without a contact record or name: "Unknown member".
  Never an id.
- When a sender's stored name changes while their group chat is open, the open
  chat's loaded messages get the new name in place (no scroll jump).

## Non-goals
- No sender pictures beside messages (they stay out of the chat screen, as PR
  #17 decided). Possible later.
- No sender names on 1:1 messages or on our own outgoing messages.
- No change to how names are fetched or stored.

## Anti-goals
- An id, phone-number-like id string or ACI shown as a "name".
- A name that can spoof the UI: names stay bounded (`names::bound`) and are
  rendered with `safeText`, bidi controls visible.
- Extra work per message that slows opening a large group.

## Constraints
- Names are filled by the core into the message view, like
  `not_delivered_names` (`receive::with_member_names`): display only, an
  unreadable contact record counts as absent, never blocks a view, no ids added.
- The JSON field is optional and absent on 1:1, outgoing and non-group messages;
  the protocol parsers stay strict (bounded string, only on incoming messages of
  `g:` conversations).
- Lock order, session checks and "no identifiers in errors/logs/Debug" as
  everywhere; `Debug` of the view redacts the name.
- Refresh: after a name save that changed a contact's name, if the core's open
  view set is a group (the `open` flag from PR #17) the core emits an event the
  worker answers by reloading the open chat's latest page (same path as
  `historyImported`); the renderer merges by message id, so older loaded pages
  keep their (old) names until reopened — accepted.

## Approaches
1. **Core fills `senderName` into the view (chosen).** Same pattern as
   not-delivered names; the renderer gets display text only, no lookup logic.
2. Renderer maps sender ids to 1:1 conversation titles. Rejected: senders
   without a 1:1 chat have no title, and the renderer would need more ids.
3. Worker resolves names via a new core call per sender. Rejected: more
   boundary surface for the same result.

## Left to the builder
Event name and shape for the refresh, the exact run-break rule (same sender and
no day separator in between), CSS for the name line, and per-page name caching
inside one view build.
