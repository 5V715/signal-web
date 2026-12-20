# signal-web: profile and group pictures

Status: draft for owner approval. Request 2026-12-20: "Please start on profile and group images".
The owner approved this shape on 2026-12-20 ("Please go on").

## Intent

Today every chat shows a coloured circle with an initial (`renderer/render.ts` `avatarClass`,
`initialOf`). The owner wants the real pictures, as the phone shows them: the picture a person set
in their Signal profile, and a group's picture. The owner's standing rules apply: maximum security,
and all persisted data lives only in the encrypted vault.

## Goals

1. **Profile pictures.** Show a contact's own Signal profile picture for 1:1 chats. There is no
   group member list with avatars today, so none is added.
2. **Group pictures.** Show a group's picture for group chats.
3. **Where they show:** the chat list rows and the open chat's header, wherever the coloured
   initial is drawn today.
4. **Fallback:** no picture, no profile key, a failed download, or a picture that can't be
   decoded all mean the coloured initial stays, exactly as today.
5. **Freshness:**
   - A profile picture is refetched when it is older than 24 h and its chat is shown, or when a
     message brings a new profile key.
   - A group picture is refetched when the group state the app already refreshes names a
     different picture.

## Non-goals

- Setting or changing our own picture, or showing it anywhere.
- Profile names from the profile fetch. Names stay as they are today (`names.rs`). Using the
  fetched name is a possible follow-up.
- The pictures in the phone's contact sync (`ContactDetails.avatar`). They are address-book
  photos, not Signal profiles.
- Animated pictures. Stories. Badges.

## Anti-goals

- **Nothing persisted outside the vault.** No IndexedDB, no Cache API, no browser HTTP cache. No
  object URLs that outlive the picture on screen; they are revoked on chat-list re-render, lock
  and screen change.
- **No network from the renderer.** The renderer never sees a CDN path, URL, profile key or group
  key. It gets decoded picture bytes for display only, as it does for received images.
- **No new hosts.** Downloads go to `cdn.signal.org` through the existing relay allowlist and
  `cdn.rs` path. Profile fetches go over the existing chat connection.
- **No fetch storms.** Profile fetches are rate-limited and run only for chats that are shown,
  never for every contact at unlock.
- **No identifier in errors or logs:** no ACI, path, key or version string.

## Constraints

- Records are versioned and decoded strictly. A new vault namespace for pictures has its own
  version byte.
- Use ServerTime (`fresh_now_ms`) for freshness, never the browser clock.
- Lock order: keep → aci → gate → read-sync → persist. No network under the gate.
- Strict parsers for every new worker↔shell↔renderer message. Picture bytes are transferred as
  `ArrayBuffer`s, size-checked at every hop.
- **Picture limits:**
  - at most 2 MiB per downloaded encrypted blob;
  - at most 512 KiB of stored plaintext per picture;
  - 20 MiB in total in the vault.
  - Over the total, the oldest-fetched pictures are evicted. Pictures are re-fetchable, unlike
    kept media.
- Decoded pictures are shown only if their magic bytes are JPEG, PNG or WebP. The browser's
  type is not trusted.

## Protocol facts (to confirm in the first task, as `signal-facts.md` §2.8)

Already confirmed (§2.2): `GET /v1/profile/{aci}/{version}` over the chat connection, with
`version` = hex `ProfileKeyVersion`. The name is AES-256-GCM with the profile key.

To confirm and cite (Desktop, Android, server):
- The profile JSON field that carries the avatar CDN path (`avatar`), and how the avatar is
  encrypted. Expected: AES-256-GCM with the profile key, IV(12) ‖ ciphertext ‖ tag, as the name.
- Whether the fetch must use the unidentified path (access key from the profile key) or the
  authenticated path. Default: whatever the official desktop app uses for a contact whose key it
  has.
- The group avatar:
  - `DecryptedGroup.avatar` / `Group.avatarUrl` is a CDN0 path.
  - The blob is a `GroupAttributeBlob { avatar }` encrypted with the group's secret params, as
    title and description already are (`groups/state.rs`).
- That `cdn.signal.org` serves both paths with no auth header, and whether the paths are
  `profiles/…` and `groups/…`.

If any fact contradicts this design (another host, auth that needs a new credential), the plan
stops for a decision.

## Approaches considered

- **A: the core fetches, decrypts and stores; the renderer only displays (picked).** It matches
  received attachments: keys and paths never leave the core, and there is one storage path (the
  vault) and one network path (relay).
- **B: the renderer loads pictures from a URL.** This is impossible under the renderer CSP
  (`connect-src 'none'`), and it would expose paths and keys.
- **C: fetch everything at unlock.** Simpler freshness, but it causes a fetch storm on large
  accounts and tells the server about every contact at once. Rejected.

## Design notes

- **Where things run:**
  - Core: profile fetch (chat connection), CDN download (`cdn.rs`), decryption, magic-byte
    check, storage in the vault (namespace `picture`, key = conversation id), freshness and
    eviction.
  - Worker: forwards picture bytes.
  - Shell: forwards them for known conversations on the chats screen only.
  - Renderer: makes a blob URL per shown avatar, draws an `<img>` over the coloured circle, and
    revokes the URL.
- **When fetching happens:**
  - The renderer already tells the shell which chat is open, and the chat list is known.
  - The core is asked for the pictures of the conversations currently in view (a bounded list,
    at most 50 ids). It serves stored pictures at once and schedules refetches for stale ones.
  - Rate limits: at most 1 profile fetch per second and at most 30 per 10 minutes.
- **"No picture" is remembered (Claude's call).** A fetch that finds no picture, or a picture that
  fails to download or decode, is stored as "none, fetched at T". It is retried after the same
  24 h. A contact with no profile key is never fetched until a key arrives.
- **Order under the rate limit (Claude's call):** the open chat comes first, then the list rows
  from the top down. Ids that scroll out of view before their turn are dropped from the queue.
- **Group picture paths (Claude's call):**
  - The group record stores the decrypted avatar path whenever the app fetches group state
    anyway: opening the group, refreshing before a send, or a revision change. This needs a new
    group record version, and old records still decode.
  - There is no extra group-state fetch just for list rows, so a group shows its picture once it
    has been opened or sent to since this update. Until then it shows the initial.
  - The owner can ask for background group fetches instead, under their own rate limit.
- **Profile key change** (a new key from a message): the stored picture is dropped and refetched
  the next time it's in view.
- **Group refresh:** when the refreshed group names a new avatar path, the stored group picture
  is dropped and refetched.
- **Message shape:**
  - The renderer asks for pictures with a `pictures {ids}` request.
  - It gets back `picture {convId, bytes|null}` updates. `null` means use the initial.
  - Bytes cross only for conversations the renderer asked for.
- **Accessibility:** the `<img>` gets `alt=""`, because the row already has the name.

## Left to the builder

The module split; the record layout; exact rate-limit and eviction mechanics; how the request
for in-view ids is batched.
