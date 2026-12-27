# Changelog

Owner-signed releases of signal-web. A tag `vX.Y.Z` sets the manifest version
(`X*1000000 + Y*1000 + Z`); installed clients accept only a higher one
([docs/RELEASE.md](docs/RELEASE.md)). Numbers in brackets are pull requests.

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
