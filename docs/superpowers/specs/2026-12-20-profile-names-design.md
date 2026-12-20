# signal-web: profile names from Signal

Status: short design, approved in conversation on 2026-12-20 (owner chose option (a), "Go on with a").

## Intent

Contacts whose first message arrived after linking have no profile name, so they show a number or a short id. The owner wants the name each person set in their Signal profile, the way the phone shows it. The standing rules apply: maximum security, and everything persisted lives only in the vault.

## Goals

- **Where the name comes from.** The anonymous profile fetch that already runs for pictures (`profile.rs`, facts §2.2, §2.8) also reads the encrypted `name` field. It decrypts it with the contact's profile key: IV(12) ‖ AES-256-GCM ‖ tag, giving the given name, then `0x00`, then the family name, then zero padding.
- **Where it is stored.** The name goes into the contact record (`profile_given` / `profile_family`), passed through `names::bound`. It is written only when it changed, and a `ConversationUpdated` is emitted so chat titles and group sender names refresh. A 200 answer without a `name` clears the stored profile name only when the same answer carries an avatar path; when name and avatar are both null (also the answer to an unknown profile key version, facts §2.8.1), the stored name stays (controller ruling, Task 2 fix round 1).
- **Ranking is unchanged** (`names.rs`): nickname, then system name, then profile name, then phone number.
- **Freshness.** The name follows the picture's schedule: refetched when the record is older than 24 h, or when the profile key changed. It uses the same rate limit: 1 per second, and 30 per 10 minutes, shared with pictures.
- **Group senders (owner choice (a)).** While a group chat is open, the members who sent messages in its loaded messages are queued after the visible chats, under the same limit. Only members with a known profile key are queued. This adds no new request type.

## Non-goals

Our own profile name, the "about" text and emoji, badges, and profile names for people with no profile key.

## Anti-goals

- No name in errors, logs or Debug output.
- No new host or connection.
- No authenticated fallback (the P3 decision stands).
- A missing, empty or undecryptable name never erases a stored name. A fetch that answers 401, 403 or 404 leaves the stored name as it is. A 200 response with no `name` field but with an avatar path clears the profile name, because the person removed it; with neither, the name stays.

## Constraints

Records are versioned. If the contact record needs no new field, no version change is needed. The plaintext name is zeroized after it is bounded. Lock order is unchanged. ServerTime is used for freshness.

## Approaches

- **A: extend the picture fetch (picked).** One request gives both the picture and the name, and the existing queue, limiter and lock handling are reused.
- **B: a separate name fetch.** That doubles the requests to Signal and duplicates the queue. Rejected.

## Left to the builder

- Whether the name freshness shares the picture record's timestamp or has its own small record.
- How sender ids of the open group are collected and passed to the queue.
