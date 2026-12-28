# Typing indicators — design

## Intent
Show when a contact (or group member) is typing, and tell them when the owner types, the way
Signal Desktop does. The owner asked for it after voice notes and pinned chats.

## Goals
- **Receive:** keep the `TypingMessage` (STARTED / STOPPED, timestamp, optional groupId) that the
  core currently drops. Turn it into a view event "who is typing in which chat". It is never stored.
  It expires after Desktop's timeout with no refresh, and clears when that sender's message arrives
  or on STOPPED.
- **Send:** as Desktop: STARTED on the first keystroke in a non-empty composer, repeated while typing
  at Desktop's interval, STOPPED after Desktop's idle pause (3 s after the last keystroke). As
  Desktop: no STOPPED on send (the message itself clears the other side's bubble), and clearing
  the composer or leaving the chat sends nothing at once; the STOPPED comes at the pause. Sent as
  an "online only" message (the server drops it when the recipient is offline, so it is never
  queued). Groups use the existing group send path, also online only.
- **Show:** Desktop's animated typing bubble at the bottom of the conversation (with the typer's
  avatar in groups) and Desktop's animated dots in the chat-list row (no text, as Desktop and
  Android); matched to Android on the phone layout.
- **Setting:** follow the account's "Typing indicators" setting, as Desktop: the AccountRecord
  `typingIndicators` (read from the storage service like the pinned list) and the Configuration
  sync's `typingIndicators` (field 3, which signal-web already parses for read receipts), the
  last one received wins. When it is off, nothing is shown and no STARTED is sent; a STARTED
  already out still gets its one STOPPED at the pause, as Desktop (it clears a stale bubble on
  the other side and reveals nothing new). signal-web cannot change the setting (read-only, like
  pins).

## Non-goals
- Changing the typing-indicator setting from signal-web (a storage-service write, later with pins).
- Read receipts or other "presence" signals.

## Anti-goals
- Nothing about typing is persisted. The only stored piece is the boolean setting in the vault.
- The renderer gets only "chat id, who (an id it already knows), typing on/off" and it reports
  only "composer has text / is empty" for the open chat. It never decides what is sent.
- Hostile or flooding typing messages (bad groupId, unknown sender, a STARTED storm) cannot grow
  memory or produce notifications. Bounded state, typing never notifies.

## Constraints
- Owner rules: maximum security; persistent data only in the encrypted vault; mirror Signal
  Desktop (timings, texts, bubble); Android for the phone layout.
- Timing values, texts and the sealed-sender / online flags are taken from Desktop's source and
  cited in docs/protocol/signal-facts.md (CONFIRMED / INFERRED / DIFFERS).
- A typing message from a blocked contact, from a group we are not in, or for a chat that does not
  exist is ignored, as Desktop does.
- A typing message whose groupId is not 32 bytes is dropped. Desktop falls back to the sender's
  1:1 chat; signal-web does not (security: a malformed group message must not show typing in a
  different chat). Recorded as DIFFERS.

## Approaches
1. **Core-driven, as Desktop's model (chosen).** The core owns the receive timers and the send
   throttle; the worker forwards events; the renderer only draws and reports composer state. This
   keeps the logic testable in Rust and the renderer dumb.
2. Renderer-driven sending (the renderer decides when to send STARTED/STOPPED). Simpler wiring but
   gives the untrusted renderer control over outgoing traffic; rejected.
3. Receive only (no sending). Half the parity; rejected since the owner asked for the feature as on
   the phone.

## Left to the builder
- The exact split of the receive expiry timer between the core and the worker (the event shape
  stays "typing on/off per sender per chat").
- How the composer-state report is throttled at the boundary.
