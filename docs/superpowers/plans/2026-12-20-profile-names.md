# Profile names Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Contacts get the name they set in their Signal profile. It is read from the same anonymous profile fetch that already loads pictures, stored in the contact's vault record, and used by the existing name precedence.

**Architecture:**
- **Profile fetch.** `profile.rs` returns the avatar path and the encrypted `name` from one fetch, and gains a name decryptor.
- **Saving.** The picture queue's profile fetch saves the decrypted, bounded name into the contact record. When the name changed, it emits `ConversationUpdated` for that contact's conversation and for open groups the contact is in, through the existing conversation-refresh path.
- **Group senders.** When the open chat in a view request is a group, the core queues the senders of that group's latest stored messages after the visible ids. Their ids are their 1:1 conversation ids, as `source_of` already accepts.

**Tech Stack:** Rust core (aes-gcm, zkgroup). No UI change is expected beyond titles that refresh on their own.

**Spec:** `docs/superpowers/specs/2026-12-20-profile-names-design.md`

## Global Constraints

- **Amended spec rules apply** where this plan differs: "absent name clears only with an avatar path" and "senders only when the open flag is set".
- **Name format.** The name is decrypted as IV(12) ‖ AES-256-GCM ‖ tag(16) under the 32-byte profile key, with no AAD (facts §2.2). The plaintext is the given name, then `0x00`, then the family name, then zero padding; trailing NUL padding is stripped. Each part goes through `names::bound`. The plaintext is held in `Zeroizing`.
- **Which answers change the stored name:**
  - A 200 response with a `name` that decrypts to a non-empty given name is stored.
  - A 200 response with a missing or null `name` clears `profile_given` and `profile_family`.
  - A 401, 403 or 404, a network error, or an undecryptable or malformed `name` leaves the stored name unchanged.
- **Precedence is unchanged:** nickname, then system name, then profile name, then phone (`names.rs`).
- **Writes.** The contact record is written only when the name actually changed, and then the conversation update events are emitted. No record version change; the fields already exist.
- **Freshness and rate limit.** These follow the picture record (24 h, the key-change tag) and the same limiter: 1 per second, and 30 per 10 minutes, shared.
- **Group senders.** For a view request whose first id is a group, take the distinct sender ACIs of that group's latest 200 stored messages. Exclude our own ACI, and include only contacts with a profile key. Queue them after the view ids. At most 50 are added, and the existing per-id freshness applies.
- **No new host or connection, and no authenticated fallback** (P3 stands).
- **No name, ACI or path in errors, logs or Debug output.** Lock order is keep → aci → gate → read-sync → persist; network calls are never made under a lock.
- **Process.** Never force-push or amend. Implementers commit only. CI is the gate for wasm32.

## Review Focus

1. **A contact removes their profile name.** The next fetch clears it, and the title falls back to the phone number or short id.
2. **A garbled or undecryptable `name`, or a 401, after a good name.** The good name stays.
3. **A name with control characters, RTL overrides or 10,000 characters.** It is stored bounded and stripped, exactly as names from the history import are.
4. **An open group with 300 senders.** At most 50 extra ids are queued, all under the shared limiter, and our own id is never queued.
5. **The same name fetched again.** Nothing is written and no event is emitted.

---

### Task 1: Core: profile fetch returns the name; name decryption

**Files:**
- Modify: `core/src/profile.rs`, `core/src/pictures.rs` (the `avatar_path` net trait method becomes `profile`), `core/src/client.rs` (`ClientPictureNet`)
- Test: `core/src/profile/tests.rs`, `core/src/pictures/tests.rs`

**Interfaces:**
- **Produces:**
  - `pub(crate) struct ProfileAnswer { pub avatar: Option<Zeroizing<String>>, pub name: NameField }`
  - `pub(crate) enum NameField { Absent, Cipher(Zeroizing<Vec<u8>>) }`. Absent means the field was missing or null. A field that is present but not a base64 string is a malformed profile.
  - `pub(crate) async fn fetch_profile(chat, aci, profile_key) -> Result<Option<ProfileAnswer>, CoreError>` replaces `fetch_avatar_path`. It keeps the same statuses (401, 403 and 404 give `Ok(None)`), the same 64 KiB cap and the same strict JSON. Base64 `name` is capped at 1 KiB decoded.
  - `pub(crate) fn decrypt_profile_name(blob: &[u8], key: &[u8; 32]) -> Result<(String, Option<String>), CoreError>`:
    - It returns (given, family) after splitting at the first `0x00` and stripping trailing NUL padding.
    - Both parts go through `names::bound`. An empty family part becomes `None`.
    - An empty given name, a decryption failure or invalid UTF-8 is an error with fixed text.
  - The picture `Net` trait method becomes `async fn profile(&self, aci, key) -> Result<Option<ProfileAnswer>, CoreError>`. The picture worker uses `answer.avatar` exactly as before.

- [ ] **Step 1: Write the failing tests.**
  - `profile_answer_has_name_and_avatar`: name present, name absent, name null, name not a string (an error), base64 over 1 KiB (an error).
  - `decrypt_profile_name_vectors`. Use reference vectors from Python `cryptography` AES-GCM, as Task 1 of pictures did:
    - "Ada\0Lovelace\0\0\0" gives ("Ada", Some("Lovelace"));
    - "Ada\0\0\0" gives ("Ada", None);
    - "\0Lovelace" is an error;
    - a wrong key is an error;
    - invalid UTF-8 is an error;
    - control characters and RTL overrides are stripped, and the result is bounded (Review Focus 3).
  - The existing pictures tests still pass with the renamed trait method.
- [ ] **Step 2: Run** `cargo test -p signal-web-core profile pictures`. Expected: FAIL.
- [ ] **Step 3: Implement.** Update the §2.2 facts line to say the name is read from the same anonymous fetch.
- [ ] **Step 4: Run** the full `cargo test`, clippy with `-D warnings`, and fmt. Expected: pass.
- [ ] **Step 5: Commit:** `core: profile fetch returns the encrypted name; decrypt_profile_name`.

### Task 2: Core: save names, refresh titles, queue group senders

**Files:**
- Modify: `core/src/pictures.rs` (save the name alongside the picture result), `core/src/client.rs` (write the contact, emit `ConversationUpdated`, collect group senders in `get_pictures`), `core/src/receive.rs` (only if a `put_contact` helper for the name is needed), `ui/README.md` (one line)
- Test: `core/src/pictures/tests.rs`, `core/src/client/tests/pictures.rs`

**Interfaces:**
- **Consumes:** Task 1's `ProfileAnswer`, `NameField` and `decrypt_profile_name`.
- **Produces:**
  - **When the name is saved.** After a profile fetch that returns `Some(answer)`, the worker saves the name in the same save step as the picture, under the existing aci → persist locks and the session check:
    - `NameField::Absent` clears both parts;
    - a cipher that decrypts sets both parts;
    - a cipher that fails to decrypt changes nothing.
  - **Which events go out.** Only when `profile_given` or `profile_family` actually changed, emit `ConversationUpdated` for the contact's 1:1 conversation, if one exists, and for the currently open group if the contact is a member. Use the existing conversation-view builder. A `PictureUpdated` still goes out only when the picture changed.
  - **Group senders in `get_pictures`.** With queue=true and a first id of the form `g:…`:
    - read that group's latest 200 messages through the existing message index and take their senders;
    - drop our own ACI, duplicates and ids already in the view;
    - keep only contacts with a profile key, at most 50;
    - append them to the queue after the view ids.
    They are not part of the view the renderer gets pictures for, but their picture records may be stored, since they share the 20 MiB budget.

- [ ] **Step 1: Write the failing tests.**
  - `name_is_saved_and_title_refreshes`: a fetch with a name sets `profile_given` and emits `ConversationUpdated`, and the conversation title shows the name.
  - `removed_name_clears` (Review Focus 1).
  - `bad_name_or_401_keeps_the_old_name` (Review Focus 2).
  - `same_name_writes_nothing` (Review Focus 5): no put, no event.
  - `nickname_still_wins`.
  - `open_group_queues_its_senders` (Review Focus 4): 300 senders give at most 50 extra, our own id is never queued, contacts without a key are skipped, and the senders come after the view ids.
  - `lock_during_name_save_writes_nothing`.
- [ ] **Step 2: Run** `cargo test -p signal-web-core pictures names`. Expected: FAIL.
- [ ] **Step 3: Implement.** Add one line to the pictures section of ui/README.md saying that the same anonymous fetch also brings profile names.
- [ ] **Step 4: Run** the full `cargo test`, clippy and fmt, then the ui `npm run build && npm test`. Expected: pass.
- [ ] **Step 5: Commit:** `core: save profile names from the picture fetch; queue open-group senders`.
