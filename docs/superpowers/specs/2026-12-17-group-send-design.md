# signal-web: sending group messages (hidden sending)

Status: draft for owner approval; builder check done (Claude's calls C1–C3). Owner choice 2026-12-17: option **B**, hidden sending
like the official apps ("Go on" to the recommendation), built in steps. Spike
2026-12-17 (branch `spike/zkgroup-wasm`, throwaway): `zkgroup` from libsignal v0.108.1
builds for wasm32 in CI and round-trips service-id and blob encryption natively.
Running in a browser and the bundle-size cost are not yet measured.

## Intent

signal-web shows group chats but cannot send to them (core: `send.rs` rejects group ids;
UI: "Sending to groups arrives in a later version."). The owner wants to write in groups.
The owner demands maximum security, so a group message must leak no more to Signal's
server than the official apps leak: the server must not learn who sent a group message,
and must not see a per-member fan-out from our account.

## Goals

1. **Group state from Signal.** signal-web fetches each group's state from the groups
   service (storage.signal.org): members, revision, title, disappearing timer and access
   endorsements. It is stored only in the vault and refreshed when it goes stale.
   This also gives server-side group titles and group disappearing timers (open item from
   earlier work).
2. **Sealed sender.** The machinery for sending without revealing the sender: a sender
   certificate, the unauthenticated chat socket, `sealed_sender_encrypt`, plus
   unidentified-access keys and group send tokens. 1:1 messages also go sealed when
   the contact's profile key is known (today: identified only). Without a profile key a
   1:1 message is sent identified, as now. That is the same rule the official apps follow.
3. **Group sending with sender keys.** Text messages to a group are encrypted once with
   our sender key (`group_encrypt`) and sent as one sealed multi-recipient message
   (`PUT /v1/messages/multi_recipient`, authorised by a group send token). Our sender key
   reaches each member device once, as a sealed 1:1 sender-key distribution message.
   Our own other devices get a sync transcript, so the phone shows the message.
4. **UI.** Group chats get the composer. A message shows "sent", or "not delivered to N"
   when some members could not be reached. There is a retry for those members.

## Non-goals

- Attachments, replies/quotes, reactions, edits, deletes in groups (1:1 is text only today;
  groups match it).
- Changing a group: no creating groups, adding/removing members, renaming, accepting
  invites, or changing the timer from signal-web. Read-only group state.
- Stories, distribution lists, call links.
- Groups V1 (gone from Signal).
- Pending or requesting members: they receive nothing, as in the official apps.

## Anti-goals

- **No identified sending to group members, ever.** If a member cannot be reached sealed
  (no endorsement, a sealed send rejected), that member is reported "not delivered". We
  never fall back to an identified send. This is stricter than the official apps, which do
  fall back. My call: it matches "maximum security", and with endorsements every full member
  is normally reachable sealed.
- No group or member data outside the vault: no member ids, titles or keys in logs,
  localStorage, IndexedDB outside the vault, or error strings.
- No unverified server material: auth credentials are checked against the pinned server
  public params, the sender certificate against our trust roots, and endorsements with
  zkgroup's `receive`. Anything that fails a check is rejected, never used.

## Constraints

- Records versioned as everywhere (model.rs "Record versions"). `GroupInfo` V1 still
  decodes, as a group without fetched state.
- Lock order keep → aci → gate → read-sync → persist. No relay round trip under the gate
  except a commit.
- Server time (`ServerTime`) only for credential redemption windows, endorsement and
  sender-certificate expiry. The browser clock is never used.
- All key material (master keys, auth credentials, sender certificate private parts,
  sender keys, access keys, tokens) zeroized on drop, `Debug` redacted.
- Strict parsers for every new protocol message between core, worker, shell and renderer.
- Group sizes up to Signal's maximum (1000 members). Group state is fetched in full
  (`GET /v2/groups`), not via group-change logs.

## Protocol facts (to confirm in the first plan's first task, as `signal-facts.md` §2.6)

Already confirmed: §2.3 (auth credentials, `GET /v2/groups`, title decryption, zkgroup crate).
Found in Signal sources during design (Desktop v8.42.0-alpha.1, libsignal v0.108.1),
still to write up and check against the server:
- Sender certificate: `GET /v1/certificate/delivery` (chat, authenticated) → `{certificate}`
  (Desktop `WebAPI.preload.ts` `getSenderCertificate`; `?includeE164=false` option).
- Sealed 1:1 send: `PUT /v1/messages/{serviceId}?story=false` on the **unauthenticated**
  socket, header `Unidentified-Access-Key` (base64, 16 bytes derived from the profile key)
  or `Group-Send-Token` (Desktop `sendMessagesUnauthLegacy`; libsignal
  `rust/net/chat/src/ws/messages.rs`).
- Multi-recipient: `PUT /v1/messages/multi_recipient?ts=&online=&urgent=` on the
  unauthenticated socket, `Content-Type: application/vnd.signal-messenger.mrm`, header
  `Group-Send-Token` (full token); body from `sealed_sender_multi_recipient_encrypt`;
  409/410 carry mismatched/stale devices per recipient (libsignal `ws/messages.rs` L238+).
- Endorsements: `GroupResponse.group_send_endorsements_response` →
  `GroupSendEndorsementsResponse::receive_with_service_ids` → combine minus ourselves →
  `to_token` → `into_full_token(expiration)` (libsignal
  `zkgroup/src/api/groups/group_send_endorsement.rs`).
- Desktop's flow (`ts/util/sendToGroup.preload.ts`): sender key rotated after 90 days at
  most; reset when a member leaves; distribution message to new members or devices;
  fewer than 2 eligible recipients → per-member sends; a 401/404 from multi_recipient →
  per-member sends.
- Server public params: Desktop `config/production.json` `serverPublicParams`.

- Pre-key fetch for group members: Desktop fetches a member's keys **unauthenticated**,
  with the member's group send token (or access key) (`sendToGroup.preload.ts`
  `fetchKeysForServiceId` → `getKeysForServiceId` with `groupSendToken`). Today signal-web
  fetches `GET /v2/keys/{sid}/*` on the authenticated socket (`send.rs` ~L683).

## Decisions after the builder check (Claude's calls; owner can correct)

- **C1. Group members' pre-keys are fetched unauthenticated**, with that member's group
  send token. They are never fetched on the authenticated socket, because that would show
  the server our account looking up every member. A rejected unauthenticated fetch makes
  that member "not delivered". The unauthenticated key fetch (with access key or group send
  token) is part of the sealed-sender step (PR 2). 1:1 sends without an access key keep the
  authenticated fetch, as today.
- **C2. No storage-service reading in this work.** Profile keys come from what we already
  have: data messages and the history archive. So sealed 1:1 covers only contacts whose
  profile key we have, and the rest stay identified, as today. Groups don't depend on this:
  group send tokens need no profile keys. Storage-service sync stays its own later item
  (already on the 0.2.0 list).
- **C3. States where sending is impossible**, enforced in core and shown in the UI in place
  of the composer:
  - not a member (fetch answers 403; per signal-facts §2.6 that covers both removed
    members and requesters): "You're not a member of this group." The chat stays readable.
  - announcement-only group and we are not an admin: "Only admins can send messages."
  - pending (invited, not joined): "Accept the invite on your phone to send messages."
  - the group was ended by an admin (`Group.terminated`): "This group has ended."
  The core rejects a send in any of these states without contacting the server.

## Approaches considered

- **A: fan-out, identified** (each member separately, like 1:1 today). Least work. The
  server sees our account message every member, every time. Rejected by the owner.
- **B: hidden sending: sealed sender + sender keys + endorsements** (picked by the owner).
  Same exposure as the official apps. Roughly double A's work and more key-handling code.
- **C: A now, B later.** Ships sooner, but leaks for a while. Not picked.

## Design

### 1. Group state (first plan / first PR)

- **Credentials:** fetch group auth credentials (`/v1/certificate/auth/group`, about a week
  of redemption days, server time) and verify them against the pinned server public params.
  Store them in a new versioned vault record. Refetch when the current day is missing.
- **Fetch:** for a group, build the `AuthCredentialWithPni` presentation and call
  `GET /v2/groups` on storage.signal.org through the relay (it already allows that host),
  with Basic auth `hex(groupPublicParams):hex(presentation)`. Decrypt the members'
  service ids (full members only for sending), the title, the disappearing timer and the
  revision. Receive and verify endorsements.
- **Store:** `GroupInfo` V2 holds the master key, title, revision, members (ACIs),
  timer, the endorsements with their expiration, and the last fetch time (server time).
  The conversation id stays `g:` + hex(SHA-256(master key)). No migration. The real group
  id is derived from the master key where the wire needs it.
- **Refresh:** on opening a group chat when the state is older than 24 h, when the
  endorsements expire in under 2 h, when an incoming group message carries a higher
  revision, or before a send if any of those applies. One fetch in flight per group.
- **Shown:** server title wins over archive or sync titles. The group timer from the state
  applies to sends and to the timer sweep (with the existing version rules).
- **Measured in this step:** zkgroup running in the browser, and the bundle-size increase.
  If the increase is large (my bar: more than 1.5 MiB uncompressed wasm), report it before
  continuing.

### 2. Sealed sender (second plan / second PR)

- Sender certificate: fetched on the authenticated socket, validated with the existing
  trust roots, and stored in the vault until about 1 day before it expires (server time).
  It is refetched then.
- An unauthenticated chat socket, opened on demand through the relay (the code already
  opens one for linking).
- `sealed_sender_encrypt` for 1:1 with `Unidentified-Access-Key` when the contact's profile
  key is known (from data messages, the archive or the storage service). On 401 the
  access key is wrong: resend identified once and mark the key stale. This is the
  official apps' rule. It is 1:1 only, never for groups.
- Sync transcripts to our own devices stay authenticated (they are our own account).
- `unidentified_status` in the sync transcript reports what actually happened.

### 3. Group sending (third plan / third PR)

- **Sender key per group:** a distribution id (random UUID) plus a created-at server time,
  stored per group (versioned). It is rotated when older than 90 days or when a member
  left since the last send. A rotation keeps the distribution id and resets the key, as
  Desktop does.
- **Member devices:** the known devices per member, kept from sessions. We record which
  member devices hold our current sender key.
- **Send:**
  1. Refresh state if stale (rules above).
  2. Send the distribution message, sealed 1:1 with each member's group send token, to
     every member device that lacks our key.
  3. `group_encrypt` once, `sealed_sender_multi_recipient_encrypt` for all member devices,
     and one `PUT /v1/messages/multi_recipient` with the full group send token.
  4. On 409/410, update the devices (fetch prekeys for new ones and send them the key) and
     retry once.
  5. Members that still fail are reported "not delivered".
- **Fewer than 2 eligible recipients, or multi_recipient rejected with 401/404:** send to
  each member separately, sealed, with their own group send token. Never identified.
- The message carries `GroupContextV2 { masterKey, revision }`. The timer comes from the
  group state.
- **Sync transcript** to our devices, with the group as destination
  (`Sent.destinationServiceId` empty, `message.groupV2` set) and
  `unidentifiedStatus` per member.
- **Retry:** "not delivered to N" offers a retry that resends the same message (same
  timestamp) to just those members.

### 4. UI

- The composer is enabled in group chats once the group state has been fetched. Until
  then it shows "Loading group…", and on failure "Can't load this group" with a retry.
- Message status adds "Not delivered to N" plus a "Retry" action. Names of the failed
  members show when the status is opened (names only where known, else "Unknown member").
- No new settings.

## Order of work

1. **Group state:** protocol facts (§2.6) first, then credentials, fetch, store, refresh,
   titles and timers, and the size measurement. Its own PR.
2. **Sealed sender:** certificate, unauthenticated socket, sealed 1:1. Its own PR.
3. **Group sending + UI:** sender keys, distribution messages, multi-recipient,
   per-member fallback, sync transcript, composer and status. Its own PR.

Each step gets its own plan when the previous one is merged, and each runs the full
review flow.

## Left to the builder

- Record layouts and names, module split (a `groups` module is expected).
- Exact refresh-trigger plumbing and how "one fetch in flight" is enforced.
- Test vectors: libsignal's own zkgroup and sealed-sender tests where usable.
