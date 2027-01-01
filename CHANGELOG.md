# Changelog

Owner-signed releases of signal-web. A tag `vX.Y.Z` sets the manifest version
(`X*1000000 + Y*1000 + Z`); installed clients accept only a higher one
([docs/RELEASE.md](docs/RELEASE.md)). Numbers in brackets are pull requests.

## v0.2.1 - 2027-01-01

The conversation view catches up with Signal Desktop: formatted text, voice
notes, typing indicators, incoming-call notices and pinned chats.

### Added

- **Text formatting.** Bold, italic, strikethrough, monospace and spoiler, in
  bubbles, quotes and the reply bar, received and sent. A link that touches a
  hidden spoiler is clickable only once the spoiler is revealed, and received
  links are scanned linearly and clamped, so a huge styled message cannot
  freeze the renderer (#31). Hidden spoilers sparkle as in Signal's apps, in
  pure CSS and still for reduced motion (#33).
- **Voice notes.** Received audio gets Desktop's player: waveform, play/pause,
  seek and the speed button; the bytes play from memory and are zero-filled
  afterwards. Recording, preview and send live in a shell-owned strip over the
  composer, through an AudioWorklet into MP3 with the vendored
  `@signalapp/lame` (sha256-pinned, in the signed manifest). Only the trusted
  shell may use the microphone (#34).
- **Typing indicators,** as Desktop: validated and bounded on receive, online
  only and never stored, with Desktop's throttle on send and Android's look on
  the phone layout (#38).
- **Call notices.** An app-wide incoming-call bar (a heads-up card on phones),
  decline by button or Ctrl/Alt+Shift+D, a marker on the ringing chat, call
  lines in the conversation and an anonymous notification while the tab is
  hidden. signal-web still places and answers no calls (#39).
- **Pinned chats.** Pinned / Chats sections follow the phone's order, read from
  the storage-service account record (#37). Pinning and unpinning from
  signal-web writes that record back, so the phone and every linked device
  follow: right-click or the chat header menu on desktop and tablet, long-press
  on phones, at most 4 pins, and the pin appears once the write is saved (#41).
- **Note to Self** is titled as Desktop titles it, instead of the raw
  conversation id (#35).
- **Load new build,** a one-click switch for CI installs, where each build is
  signed with its own throwaway key. Release installs keep the unchanged
  warning and never get the button (#40).

### Fixed

- A revealed spoiler in an outgoing bubble kept its cover, so the text was
  unreadable in both themes (#32).
- A conversation list load that straddled an update undid it: a chat pinned by
  a storage sync showed as pinned, then jumped back down (#41).
- CI: the bundle test and the Chrome end-to-end files raced over `ui/build`
  (#36).

## v0.2.0 - 2026-12-27

signal-web can now take part in conversations, not only 1:1 text: groups,
attachments, replies, reactions, edits and deletes, in both directions, with a
phone and tablet layout.

### Added

- **Group sending.** Group state is fetched, verified and stored (#10); 1:1
  messages are sent sealed (#11); group messages are sent hidden with sender
  keys, never identified (#12). Group messages show the sender's name (#18).
- **Attachment sending.** Core upload and send API (#13); attach, paste and
  drop, photo cleaning, progress and retry in the UI (#14).
- **Receiving and showing more of a conversation.** Edits and delete for
  everyone (#19); replies, mentions and spoilers (#20); reactions (#21).
- **Sending them from the browser.** Replies, mentions, reactions, edits,
  deletes and read receipts (#22). ArrowUp edits the last message (#24).
- **Names and pictures.** Profile and group pictures (#15); profile names from
  Signal (#17).
- **Notifications,** optional and off by default (#16). A setting chooses what
  they show; the default is no name and no content (#24). Reactions can notify
  too (#23). One bell button replaces the dropdown (#26).
- **Message acceptance like Signal Desktop.** The phone's message-request,
  block and delete syncs are applied, messages from blocked senders are
  dropped, and the storage service is read (read-only) (#28).
- **Phone and tablet layout, installable app.** One pane on phones, two on
  tablets, back button and gesture, long press and swipe to reply; the web app
  manifest and icons are signed bundle files (#29).
- **Save to disk** for attachments (#24), one at a time (#25).
- Emoji input, loading and connecting states, an install progress bar, and
  "Sending" bubbles for pending outgoing texts (#24).

### Changed

- **Faster startup.** The relay answers with ETags and 304, serves precompressed
  bundle files and is built with LTO; the core wasm shrank from 10.1 MB to
  6.46 MB (1.40 MB with brotli). Bundle verification is unchanged (#24).
- The notification OS warning is gone (#25).

### Fixed

- The page could be scrolled below the UI (reaction labels, CI banner) (#27).

## v0.1.1 - 2026-12-16

### Added

- **History import at link time** (link-and-sync): the phone's message history
  is transferred, verified and imported, resumable across locks; it can be
  skipped or stopped (#6, #7).
- **History window:** choose how much history to import, 45 days by default
  (#9).
- **Disappearing message timers,** run by Signal server time (#6).
- **Reset** of this browser's signal-web data, and read sync when a
  conversation is opened (#6).
- **Media picker:** load history media by days or by size (#8). Media opens
  and keeps can be cancelled (#6).

### Fixed

- The QR code is drawn in whole device pixels; Firefox showed uneven modules
  (#5).

## v0.1.0 - 2026-12-05

First owner-signed release.

- Linked-device client for Signal in the browser: link by QR code, receive
  (sealed sender, sync, receipts) and send 1:1 text.
- Keys and messages live in the vault phone app, paired by QR code (#1, #4).
- Signed-release service worker: the browser runs only a bundle signed with
  the release key; sandboxed renderer under a strict CSP with Trusted Types.
- Relay: WebSocket-to-TCP tunnel and static bundle server, published as a
  multi-arch OCI image.
- Media on demand, keep, dark mode (#2); full-screen images and a sun/moon
  toggle, dark by default (#3).
