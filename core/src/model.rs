// SPDX-License-Identifier: AGPL-3.0-only

//! Persisted conversation/message model and the events handed to the UI.
//!
//! [`Conversation`] is stored (postcard, inside the encrypted store) and
//! serialized to JSON for the UI as is; it carries no key material.
//! [`Message`] and [`AttachmentRef`] hold attachment keys, digests and CDN
//! locations and do not implement `Serialize` at all: the only way to encode
//! them is [`encode_message`] (postcard bytes for the store, through a
//! private mirror type), so no serializer (JSON, serde-wasm-bindgen, CBOR,
//! ...) can be handed one by mistake: such code does not compile. The UI
//! gets a [`MessageView`].
//!
//! # Record versions
//!
//! Every structured record written from M2a on starts with a version tag:
//! `V1` is postcard discriminant 1 (the byte `0x01`), `V2` the byte `0x02`.
//! M1 wrote the bare structs, whose first byte is the length varint of the
//! id; M1 ids are service ids (36+ bytes), `g:<hex>` or `<service id>.<ts>`,
//! so that byte is always >= 36. The rule (`record_layout`): first byte in
//! `1..=31` is a version tag and the record is decoded strictly as that
//! version (unknown tags are an error, never an M1 fallback); any other first
//! byte means an M1 record. Trailing bytes are an error in all layouts.
//! Older versions are decoded into the current structs; stored records are
//! never migrated in place (they are rewritten in the current version only
//! when they are written anyway).
//!
//! | record | written | still decoded |
//! |---|---|---|
//! | [`MessageRecord`] (`msg/<conv id>`) | `V10`: the `V9` payload unchanged, then `Option<`[`CallLine`]`>` (a call-history line, signal-facts §12: call id `u64`, `group`, `video`, `incoming` (strict bools), [`CallStatus`] by declaration order, `creator` (`Option<String>`, 1..=[`MAX_CALL_CREATOR_BYTES`] bytes)). Invariants, an error on write and read, on top of `V9`'s: a call line has an empty body and no attachments (so no audio metadata), revisions, `edited_at`, `index_ts`, quote, ranges, reactions, `not_delivered` or `not_kept`; it is not deleted, not outgoing and `Read`; its status fits the kind (direct: `Pending`, `Accepted`, `Missed`, `Declined`; group: any but `Pending`); a creator only on an incoming group line | `V9` (no call line): the `V8` payload unchanged, then `Vec<Option<`[`AudioMeta`]`>>` with exactly one entry per current attachment, in order (revisions keep none): the waveform (at most [`MAX_WAVEFORM`] bytes) and `Option<u32>` duration in ms (at most [`MAX_AUDIO_DURATION_MS`]). Invariants, an error on write and read, on top of `V8`'s: the list length is the attachment count; each entry within bounds; an entry only on an attachment whose content type is audio (`is_audio`, Desktop's `MIME.isAudio`); a tombstone has none (it has no attachments) | `V8` (no audio metadata): the `V7` payload unchanged, then each revision's body ranges (one list per revision, in order, each within the [`MAX_RANGES`] bounds; they belong to that version, as Desktop's `editHistory[].bodyRanges`) `delete_failed` (`Option<u64>`: our delete for everyone of this tombstone gave up, naming that timestamp; only on our own tombstones), `edit_failed` (`Option<u64>`: our edit of that timestamp gave up; only on our own edited, live messages) and `delivered_some` (`Option<bool>`: whether our send reached anybody; only outgoing). Invariants on top of `V7`'s: one list per revision, within bounds; the three flags only where stated; `V7` (no revision ranges, no failed delete): the `V6` payload unchanged, then `reactions` (the reactions to the message, one per reactor, in arrival order: each the reactor's ACI as a canonical service id string (parsed and compared with its canonical form on write and read), the emoji (1..=[`MAX_EMOJI_BYTES`] bytes; not checked against Desktop's table) and the reaction's sent ts; list position is the arrival order; at most [`MAX_REACTIONS`], one reaction per reactor). Invariants, an error on write and read, on top of `V6`'s: reactions within these bounds; a deleted record has no reactions. Strict: no tail (not even an empty list), or bytes after it, is an error; `V6` (no reactions): the `V5` payload unchanged, then `quote` (`Option<`[`Quote`]`>`: sent ts of the quoted message or of one of its edits, the author's ACI string (1..=64 bytes), text of at most [`MAX_QUOTE_TEXT`] bytes, its own [`BodyRange`]s, at most [`MAX_QUOTED_ATTACHMENTS`] attachment summaries (content type, optional file name, each at most 256 bytes; no thumbnail), a [`QuoteKind`] byte (0 normal, 1 gift badge, 2 removed: the original was deleted or removed and the quote holds no text, ranges or attachment and is flagged), `group_id` (`Option<[u8; 32]>`, a private reply's zkgroup group identifier) and `referenced_not_found` (a strict bool)) and `ranges` (the body's [`BodyRange`]s: a mention (`start`, `length`, ACI string of at most 64 bytes) or a style (`start`, `length`, [`Style`]); UTF-16 offsets, not validated when stored; at most [`MAX_RANGES`] of each kind). Invariants, an error on write and read, on top of `V5`'s: quote and ranges within these bounds; a deleted record has no quote and no ranges. Enum variants are stored by declaration order, `V5`: the `V4` payload + `revisions` (earlier versions of an edited message, oldest first, at most [`MAX_REVISIONS`]; each: sent ts, body of at most [`MAX_BODY_BYTES`](crate::receive), at most [`MAX_ATTACHMENTS_PER_MESSAGE`] attachments in the `V2` attachment layout) + `edited_at` (`Option<u64>`: sent ts of the newest edit) + `deleted` (a strict bool: the message was deleted for everyone) + `index_ts` (sent timestamps of edits indexed in `editidx` but not kept as revisions or `edited_at`: revisions + `edited_at` + `index_ts` at most [`MAX_EDIT_INDEX`](crate::receive) in all, no duplicates, none equal to the message's own timestamp, a revision's or `edited_at`). Invariants: `edited_at` is set exactly when there are revisions; `index_ts` is within its bounds; a deleted record has an empty body, no attachments, no revisions, no `edited_at`, no `index_ts` and no `not_kept` (`not_delivered` is kept). Inner strings of attachments, revisions included, are bounded only by the record size limit, as in `V2`-`V4`; no quote, no ranges), `V4` (the `V2` payload + `not_delivered` (16-byte ACIs, at most [`MAX_LIST_ENTRIES`]) + `not_kept` (reason byte: 0 none, 1 storage full, 2 no local copy; anything else is an error); no revisions, not edited, not deleted), `V3` (`not_kept` none), `V2` (+ `expires_in_ms`, `expires_at`; attachments carry an [`Integrity`]; `not_delivered` empty), `V1` (timers `None`, attachment digest = [`Integrity::EncryptedDigest`]), M1 |
//! | [`ConversationRecord`] (`conv`) | `V3`: + `expire_timer_version` | `V2` (version 0), `V1` (timer `None`, version 0), M1 |
//! | [`ContactNames`] (namespace `contact`, key = ACI) | `V1` | legacy plain string (M1/M2a), read as `system_given` |
//! | [`GroupInfo`] (namespace `group`, key = conversation id `g:<hex>`) | `V3`: the `V2` layout with the state extended by `avatar_path` (the group avatar's CDN path; a path not in the server's format is not written, and reads as none) | `V2` (+ `state`, [`StoredGroupState`], the fetched group state, or none; read with `avatar_path: None`), `V1` (`state: None`: a group without fetched state) |
//! | [`ThemeRecord`] (`settings/theme`) | `V1` | none |
//! | [`NotifyRecord`] (`settings/notify`) | `V1` (one bool: notifications on) | none |
//! | [`NotifyContentRecord`] (`settings/notify-content`) | `V1` (one [`NotifyContent`] byte: 0 no name or content, 1 name only, 2 name, content, and actions) | none |
//! | [`EmojiRecord`] (`settings/emoji`) | `V1` (`Option<`[`SkinTone`]`>`: the default skin tone, 0..=5, or none chosen; then the recent emoji: parents of the table, most recent first, each once, each 1..=[`MAX_EMOJI_BYTES`] bytes, at most [`MAX_EMOJI_RECENTS`]; one no longer in the table is left out on read) | none |
//! | `ImportState` (`import/state`, [`crate::backup::state`]) | `V3` (adds the history window, its cutoff, `skipped_out_of_window`) | `V2` (window: everything), `V1` (`records_written = next_frame > 0`; window: everything) |
//! | `BlockedRecord` (`client/blocked`, `accept` module) | `V1` (ACI, number and group block entries with their times, `live`) | none |
//! | `KeysRecord` (`client/account-keys`, `storage_service::keys`) | `V1` (`Option<[u8; 32]>` master key, `Option<String>` account entropy pool of exactly 64 `[0-9a-z]`; the keys of the latest `Keys` sync) | none (unknown versions, an invalid pool and trailing bytes are errors) |
//! | [`CallIndexRecord`] (namespace `callidx`, key `<conv id>/<call id decimal>`) | `V1` (`Option<String>` line id, `u64` (a line's call-history timestamp, a tombstone's expiry day), `deleted` (a strict bool)), in exactly two shapes: a line `(Some(id), ts, false)` (id 1..=[`MAX_CALL_LINE_ID`] bytes) or a tombstone `(None, expiry day, true)` (its key and its expiry day, 1..=[`MAX_TOMBSTONE_DAY`]; swept once over) | none (no M1 layout; unknown versions, trailing bytes and any other shape are errors) |
//! | [`ReadSyncQueue`] (`client/read-sync`) | `V1` | none |
//! | [`ActionQueue`](crate::send::queue::ActionQueue) (`client/action-queue`) | `V4`: the `V3` entries + `delivered` (group members that have it) and `synced` (our devices have a transcript) | `V3` (the `V2` entries + `sync_owed`, a transcript to our own devices is still owed; read with no members, synced when reached and not owed), `V2` (+ read receipt entries), `V1` (entries: conversation, own timestamp, kind with target id and timestamp, a reaction's emoji and previous reaction, created / due times, attempts, pending member ACIs, reached), both read as not owed (unknown versions are errors; a damaged record of a known version is moved unchanged to `client/action-queue.quarantine.<n>` (its time in `<n>.at`, dropped when its entries' 24 h are over) and an empty queue starts; a newer version's record is never touched) |
//! | [`GroupAuthRecord`] (namespace `groupauth`, key `current`) | `V1` (verified credentials: redemption day secs + credential response bytes) | none (unknown versions are errors; the credentials are refetched) |
//! | [`SenderCertRecord`] (namespace `sendercert`, key `current`) | `V1` (the verified serialized sender certificate) | none (unknown versions are errors; the certificate is refetched) |
//! | `HistoryMarker` (`import/requested`) | `V3`: the byte 3, the window (days u32 BE, 0 = everything) at link time; + wait start (server ms, u64 BE) once the wait starts | `V2` (the byte 2 + wait start), `V1` (the byte 1), both window everything; anything else (also a window that is no preset) reads as `Corrupt` and is cleared with the stale key |
//! | [`GroupSenderKeyRecord`] (namespace `groupsk`, key = conversation id `g:<hex>`) | `V1` (distribution id, key creation time, key epoch, rotate-pending flag, members at last send, devices holding the current key) | none (unknown versions are errors; an undecodable record is replaced by a fresh one with a new distribution id) |
//! | [`MediaEntry`](crate::media::MediaEntry) (namespace `media`, key = attachment id) | `V1` (`upload_ts`, `size`, `available`) | none (no M1 layout; unknown versions are errors) |
//! | `BackfillMarker` (`media/_backfilled`, [`crate::media`]) | `V1` (the byte 1) | none; anything else counts as "not backfilled" (the backfill is idempotent and runs again) |
//! | [`BulkJob`](crate::media::BulkJob) (`bulk-keep/job`) | `V1` (`job_id`, items: attachment id + size, newest first) | none (unknown versions are errors; the job is not worked until stopped) |
//! | [`BulkCursor`](crate::media::BulkCursor) (`bulk-keep/cursor`) | `V1` (`job_id`, `next`, `kept`, `failed`, `bytes_done`, `attempts`) | none; a missing or undecodable one, or one of another `job_id`, reads as the job's start (kept items are then skipped without a download) |
//!
//! The legacy `contact` value is a postcard `String` (length varint, then
//! that many UTF-8 bytes), so its first byte can be a version tag. It is
//! told apart by length ([`decode_contact`]): a value that decodes exactly
//! as a `String` is legacy. A `V1` contact record never does: its first byte
//! 1 would be a 1-byte string (2 bytes in all), but `V1` is at least 9 bytes
//! (tag + 8 `Option` tags). A later contact version must keep that property.

use crate::CoreError;
pub use crate::calls::CallStatus;
use crate::groups::state::{Endorsements, MAX_LIST_ENTRIES, MembershipStatus};
use libsignal_core::Aci;
use serde::{Deserialize, Serialize, Serializer};
use std::fmt;
use zeroize::Zeroize;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ConversationKind {
    Direct,
    Group,
}

/// `Debug` redacts the title (a name or phone number).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Conversation {
    /// Direct: the peer's ACI service id string. Group (M1): `g:` + hex of
    /// SHA-256(master key).
    pub id: String,
    pub kind: ConversationKind,
    pub title: String,
    /// Sent timestamp (ms) of the newest message.
    pub last_ts: u64,
    pub unread: u32,
    /// Keep this conversation's media automatically (M2a; M1 records: false).
    pub auto_keep: bool,
    /// Signal's disappearing-message timer of this conversation (seconds),
    /// set by timer-change messages; `None`: off (also for `V1` and M1
    /// records). New outgoing messages carry it.
    pub expire_timer_s: Option<u32>,
    /// Signal's `expireTimerVersion` of `expire_timer_s` (direct
    /// conversations; 0: unknown, also for `V2` and older records and for
    /// groups). A timer change with a lower version never replaces a higher
    /// one ([`crate::receive`] "Disappearing timers"). Persisted only in
    /// the record (`V3`); the UI never sees it.
    #[serde(skip)]
    pub expire_timer_version: u32,
    /// Groups: whether we may send ([`send_state`] of the stored group
    /// state), set where the UI gets the conversation (with its title,
    /// [`crate::receive::titled`]); `None` for direct conversations and in
    /// the stored record. Never persisted (no record layout carries it).
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub send_state: Option<SendState>,
    /// `Some(true)` only for a chat that leaves the list: deleted on our
    /// phone (`cleared`) until its next message (signal-facts 7.3). Set
    /// where the UI gets the conversation ([`crate::receive::titled`]);
    /// `None` otherwise and in the stored record. Never persisted (no
    /// record layout carries it), never read from outside.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// `Some(true)` only for our own conversation (our ACI), which the UI
    /// shows as Desktop's "Note to Self" (signal-facts 6.16), with the
    /// title [`crate::names::NOTE_TO_SELF`]. Set where the UI gets the
    /// conversation ([`crate::receive::titled`]); `None` otherwise and in
    /// the stored record. Never persisted (no record layout carries it),
    /// never read from outside.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub note_to_self: Option<bool>,
    /// The index (0 to 31) of this conversation in the pinned chats the
    /// phone set (signal-facts §7.8, [`crate::storage_service::pinned`]);
    /// `None`: not pinned, and in the stored record. Set where the UI gets
    /// the conversation ([`crate::receive::titled`]). Display only: never
    /// persisted (no record layout carries it), never read from outside.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<u8>,
}

/// Whether the composer of a group conversation may send (constraint C3,
/// the same rules [`crate::send`] enforces before contacting the server).
/// `unavailable` (the state could not be fetched) is the worker's own
/// state: the core shows `loading` until a state exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SendState {
    Ok,
    Loading,
    NotMember,
    AdminsOnly,
    Pending,
    Ended,
}

/// The [`SendState`] of a group from its stored state (`None`: not fetched
/// yet). Precedence: ended > not a member > pending > admins only > ok.
pub fn send_state(state: Option<&StoredGroupState>) -> SendState {
    let Some(s) = state else {
        return SendState::Loading;
    };
    if s.terminated {
        return SendState::Ended;
    }
    match s.our_status {
        MembershipStatus::NotMember => SendState::NotMember,
        MembershipStatus::Pending => SendState::Pending,
        MembershipStatus::Member { admin } if s.announcements_only && !admin => {
            SendState::AdminsOnly
        }
        MembershipStatus::Member { .. } => SendState::Ok,
    }
}

/// Delivery state. Incoming: `Received` -> `Read`. Outgoing: `Sent` ->
/// `Delivered` -> `Read`; an outgoing send that could not be delivered is
/// `Failed`. Never moves backwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MessageStatus {
    Received,
    Sent,
    Delivered,
    Read,
    Failed,
}

impl MessageStatus {
    fn rank(self) -> u8 {
        match self {
            Self::Received | Self::Sent | Self::Failed => 0,
            Self::Delivered => 1,
            Self::Read => 2,
        }
    }

    /// Whether moving to `next` is an upgrade.
    pub fn is_upgrade(self, next: Self) -> bool {
        next.rank() > self.rank()
    }
}

/// The 64-byte attachment key as postcard bytes.
mod key64 {
    use serde::{Deserializer, Serializer, de};
    use std::fmt;

    pub fn serialize<S: Serializer>(key: &&[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&key[..])
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        struct V;
        impl de::Visitor<'_> for V {
            type Value = [u8; 64];
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("64 key bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<[u8; 64], E> {
                v.try_into()
                    .map_err(|_| E::invalid_length(v.len(), &"64 bytes"))
            }
        }
        d.deserialize_bytes(V)
    }
}

/// At most this many attachment pointers are kept per message and listed in
/// a [`MessageView`]. On receive the cap is applied before validation: only
/// the first 32 pointers are looked at, the rest are ignored, and invalid
/// ones among those 32 are dropped without being replaced by later ones.
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 32;

/// At most this many earlier versions are kept of an edited message (the
/// current version is not counted). Desktop's `MESSAGE_MAX_EDIT_COUNT` is
/// 10 edits (`docs/protocol/signal-facts.md` section 3.2); an edit that
/// would need one more is ignored.
pub const MAX_REVISIONS: usize = 10;

/// An earlier version of an edited message. Persisted only (no
/// `Serialize`, see the module docs); `Debug` redacts body and attachments'
/// content.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Revision {
    /// Sent timestamp (ms) of this version: the message's own for the
    /// original, the edit's for an edited one.
    pub ts: u64,
    pub body: String,
    /// Edits keep the original's attachments (signal-facts 3.6), so this is
    /// the attachment list at the time of this version.
    pub attachments: Vec<AttachmentRef>,
    /// The body ranges of this version (Desktop keeps them per version:
    /// `editHistory[].bodyRanges`); empty for records older than `V8`.
    /// Not part of the `V5` layout: the `V8` record appends them.
    #[serde(skip)]
    pub ranges: Vec<BodyRange>,
}

impl fmt::Debug for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Revision")
            .field("ts", &self.ts)
            .field("body", &"<redacted>")
            .field(
                "attachments",
                &format_args!("<{} redacted>", self.attachments.len()),
            )
            .field("ranges", &self.ranges.len())
            .finish()
    }
}

/// At most this many body ranges of each kind (mention, and each of the
/// five styles) are kept in a message or a quote. Desktop's `MAX_PER_TYPE`
/// (`docs/protocol/signal-facts.md` section 4.7).
pub const MAX_RANGES: usize = 250;

/// Most distinct range starts the newest body of a message we may edit has
/// (Task 5 fix round 2, controller ruling): every one can be kept by an
/// edit (at most [`MAX_RANGES`] keeps), and the view's
/// [`MessageView::edit_ranges`] stays within the UI parser's bound. A body
/// with more takes no edit (fails closed).
pub const MAX_EDIT_STARTS: usize = MAX_RANGES;

/// The newest body's ranges start at no more than [`MAX_EDIT_STARTS`]
/// distinct offsets, and each could be kept by an edit (no two mentions
/// share a start).
pub(crate) fn edit_starts_ok(m: &Message) -> bool {
    let mut starts: Vec<u32> = m
        .ranges
        .iter()
        .map(|r| match r {
            BodyRange::Mention { start, .. } | BodyRange::Style { start, .. } => *start,
        })
        .collect();
    starts.sort_unstable();
    starts.dedup();
    if starts.len() > MAX_EDIT_STARTS {
        return false;
    }
    // Fix round 3 (fail closed): every stored range passes the checks an edit's keeps get
    // (`edit_ranges`, `client::actions::kept_ranges`): not empty, inside the body, a mention
    // of length 1 over U+FFFC. A range that does not (stored unvalidated, e.g. from our
    // other device) could not be kept, so an edit would drop it: a spoiler shown clamped
    // would go uncovered. Such a message takes no edit.
    // Two mentions at one start could not both be kept (one U+FFFC holds
    // one mention): no edit.
    let mut mention_starts = std::collections::HashSet::new();
    let units: Vec<u16> = m.body.encode_utf16().collect();
    m.ranges.iter().all(|r| {
        if let BodyRange::Mention { start, .. } = r
            && !mention_starts.insert(*start)
        {
            return false;
        }
        let (start, length) = match r {
            BodyRange::Mention { start, length, .. } | BodyRange::Style { start, length, .. } => {
                (*start as usize, *length as usize)
            }
        };
        let inside = length > 0 && start.checked_add(length).is_some_and(|e| e <= units.len());
        inside
            && match r {
                BodyRange::Mention { .. } => length == 1 && units[start] == 0xFFFC,
                BodyRange::Style { .. } => true,
            }
    })
}

/// At most this many bytes of quote text are kept (the body limit,
/// [`crate::receive`]'s `MAX_BODY_BYTES`). Desktop has no bound on received
/// quote text; signal-web needs one (facts 4.10).
pub const MAX_QUOTE_TEXT: usize = 2048;

/// At most this many attachment summaries are kept in a quote: Desktop keeps
/// only the first (`processQuote`, facts 4.2).
pub const MAX_QUOTED_ATTACHMENTS: usize = 1;

/// Bound on a quoted attachment's content type and file name (bytes each).
pub(crate) const MAX_QUOTED_STRING: usize = 256;

/// Bound on an ACI string in a quote or a mention (an ACI string is 36
/// bytes; the format is checked when a view is built).
const MAX_ACI_STRING: usize = 64;

/// Desktop's text styles (`BodyRange.Style` without `NONE`). The declaration
/// order is the stored layout (postcard variant index): never reorder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Style {
    Bold,
    Italic,
    Spoiler,
    Strikethrough,
    Monospace,
}

/// A range of a body or quote text, in UTF-16 code units of that text
/// (`start`, `length`: as Signal sends them, not validated when stored).
/// Persisted only, through [`encode_message`] (no `Serialize`: a mention
/// holds an ACI); `Debug` redacts the mentioned ACI. The declaration order
/// is the stored layout.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub enum BodyRange {
    /// A mention of the member with this ACI (service id string); the text
    /// holds a placeholder (U+FFFC) over the range.
    Mention {
        start: u32,
        length: u32,
        aci: String,
    },
    Style {
        start: u32,
        length: u32,
        style: Style,
    },
}

impl BodyRange {
    pub(crate) fn kind_index(&self) -> usize {
        match self {
            Self::Mention { .. } => 0,
            Self::Style { style, .. } => 1 + *style as usize,
        }
    }
}

impl fmt::Debug for BodyRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mention { start, length, .. } => f
                .debug_struct("Mention")
                .field("start", start)
                .field("length", length)
                .field("aci", &"<redacted>")
                .finish(),
            Self::Style {
                start,
                length,
                style,
            } => f
                .debug_struct("Style")
                .field("start", start)
                .field("length", length)
                .field("style", style)
                .finish(),
        }
    }
}

/// What a quote stands for (`DataMessage.Quote.Type`; `POLL` and unknown
/// types are `Normal`, as Desktop treats them). The declaration order is
/// the stored layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuoteKind {
    Normal,
    GiftBadge,
    /// The original was deleted for everyone or removed (expired): the
    /// content the quote held of it is wiped (text, ranges and attachment
    /// summary empty, [`Quote::referenced_not_found`] set; author and
    /// target kept). The view shows the box with "Original message not
    /// found" (signal-facts 4.5, DIFFERS: Desktop keeps the copied text).
    Removed,
}

/// The first attachment of a quoted message, without thumbnail (the UI
/// shows a label, not a picture). `Debug` redacts the file name.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct QuotedAttachment {
    pub content_type: String,
    pub file_name: Option<String>,
}

impl fmt::Debug for QuotedAttachment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuotedAttachment")
            .field("content_type", &self.content_type)
            .field("file_name", &presence(&self.file_name))
            .finish()
    }
}

/// The quote of a reply: what the sender said it replies to. Persisted only
/// (no `Serialize`, it holds an ACI); the UI gets a [`QuoteView`]. `Debug`
/// redacts the author, the text and the ranges' targets.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Quote {
    /// Sent timestamp (ms) of the quoted message, or of one of its edits.
    pub target_ts: u64,
    /// The quoted message's author (ACI service id string).
    pub author: String,
    /// At most [`MAX_QUOTE_TEXT`] bytes.
    pub text: String,
    /// Ranges of [`Self::text`]; at most [`MAX_RANGES`] of each kind.
    pub ranges: Vec<BodyRange>,
    /// At most [`MAX_QUOTED_ATTACHMENTS`].
    pub attachments: Vec<QuotedAttachment>,
    pub kind: QuoteKind,
    /// A private reply: the quoted message is in this group (the quote's
    /// `groupId`, the zkgroup group identifier), not in the conversation of
    /// the reply. `None` for an ordinary quote.
    pub group_id: Option<[u8; 32]>,
    /// Desktop's `referencedMessageNotFound`: the original was not found
    /// (or was deleted) when the reply arrived. Set on receive; a later
    /// receive-side pass re-copies the original's content once it turns up
    /// (facts 4.2). The views do not read it: they look the original up
    /// each time.
    pub referenced_not_found: bool,
}

impl fmt::Debug for Quote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Quote")
            .field("target_ts", &self.target_ts)
            .field("author", &"<redacted>")
            .field("text", &"<redacted>")
            .field("ranges", &self.ranges)
            .field("attachments", &self.attachments)
            .field("kind", &self.kind)
            .field("group_id", &presence(&self.group_id))
            .field("referenced_not_found", &self.referenced_not_found)
            .finish()
    }
}

/// At most this many reactions are kept on a message: one per reactor
/// (facts 5.4) and a reactor is a member of the conversation (5.3), so a
/// group cannot exceed its member bound. Desktop has no bound (**DIFFERS**,
/// facts 5.8).
pub const MAX_REACTIONS: usize = MAX_LIST_ENTRIES;

/// Bound on a reaction's emoji, in bytes of UTF-8 (facts 5.2: the longest
/// emoji sequences are about 35 bytes; Desktop's own bound on an emoji
/// string is 20 UTF-16 code units). A bound, not the validity test:
/// the receive path validates the emoji.
pub const MAX_EMOJI_BYTES: usize = 64;

/// One reactor's reaction to a message (facts section 5). Part of the
/// message record (`V7`): removing the record removes its reactions.
/// `Debug` redacts the reactor and the emoji.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Reaction {
    /// The reactor's ACI as a canonical service id string (lowercase,
    /// hyphenated: the record checks it). At most one reaction per reactor
    /// in a message.
    pub reactor: String,
    /// The emoji (1..=[`MAX_EMOJI_BYTES`] bytes), text. Whether it is in
    /// Desktop's table ([`crate::emoji`]) is the receive path's check and
    /// the view's filter, not the record's.
    pub emoji: String,
    /// The reaction message's sent timestamp (ms): chip order and the
    /// sync rule of facts 5.4 need it.
    pub sent_ts: u64,
}

impl fmt::Debug for Reaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reaction")
            .field("reactor", &"<redacted>")
            .field("emoji", &"<redacted>")
            .field("sent_ts", &self.sent_ts)
            .finish()
    }
}

/// Reactions within their bounds: at most [`MAX_REACTIONS`], the reactor a
/// canonical ACI string (parsed and compared with its canonical form, so
/// one reactor has one spelling), the emoji 1..=[`MAX_EMOJI_BYTES`] bytes,
/// one reaction per reactor. Table membership is not checked (facts 5.2).
pub(crate) fn reactions_in_bounds(reactions: &[Reaction]) -> bool {
    if reactions.len() > MAX_REACTIONS {
        return false;
    }
    let mut seen = std::collections::HashSet::with_capacity(reactions.len());
    reactions.iter().all(|r| {
        (1..=MAX_EMOJI_BYTES).contains(&r.emoji.len())
            && r.reactor.len() <= MAX_ACI_STRING
            && Aci::parse_from_service_id_string(&r.reactor)
                .is_some_and(|a| a.service_id_string() == r.reactor)
            && seen.insert(r.reactor.as_str())
    })
}

/// Ranges within their bounds: at most [`MAX_RANGES`] of each kind, ACI
/// strings of at most [`MAX_ACI_STRING`] bytes.
pub(crate) fn ranges_in_bounds(ranges: &[BodyRange]) -> bool {
    let mut counts = [0usize; 6];
    ranges.iter().all(|r| {
        counts[r.kind_index()] += 1;
        counts[r.kind_index()] <= MAX_RANGES
            && match r {
                BodyRange::Mention { aci, .. } => aci.len() <= MAX_ACI_STRING,
                BodyRange::Style { .. } => true,
            }
    })
}

/// A quote within its bounds (text, ranges, attachments and their strings,
/// a non-empty author of at most [`MAX_ACI_STRING`] bytes); a
/// [`QuoteKind::Removed`] one holds no content and is flagged.
pub(crate) fn quote_in_bounds(q: &Quote) -> bool {
    (q.kind != QuoteKind::Removed
        || (q.text.is_empty()
            && q.ranges.is_empty()
            && q.attachments.is_empty()
            && q.referenced_not_found))
        && !q.author.is_empty()
        && q.author.len() <= MAX_ACI_STRING
        && q.text.len() <= MAX_QUOTE_TEXT
        && ranges_in_bounds(&q.ranges)
        && q.attachments.len() <= MAX_QUOTED_ATTACHMENTS
        && q.attachments.iter().all(|a| {
            a.content_type.len() <= MAX_QUOTED_STRING
                && a.file_name
                    .as_ref()
                    .is_none_or(|n| n.len() <= MAX_QUOTED_STRING)
        })
}

/// How a downloaded attachment is checked before its plaintext is used.
/// Persisted only (no `Serialize`, see the module docs); `Debug` redacts the
/// hash.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub enum Integrity {
    /// SHA-256 of the encrypted blob (`AttachmentPointer.digest`), checked
    /// before the MAC.
    EncryptedDigest(Vec<u8>),
    /// SHA-256 of the plaintext (backup archive `plaintextHash`), checked
    /// after the MAC and decryption, before any plaintext is returned.
    PlaintextHash(Vec<u8>),
}

impl fmt::Debug for Integrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EncryptedDigest(_) => f.write_str("EncryptedDigest(<redacted>)"),
            Self::PlaintextHash(_) => f.write_str("PlaintextHash(<redacted>)"),
        }
    }
}

/// A received attachment pointer: where the encrypted blob lives on the CDN
/// and how to decrypt and verify it, plus the preview metadata the UI shows.
/// Persisted only; the UI sees an [`AttachmentView`].
///
/// No `Serialize` on purpose: only [`encode_message`] can encode it (see the
/// module docs), so key material cannot reach JSON or any other format.
///
/// The key is zeroized when this value is dropped. That does not cover
/// copies made elsewhere: clones (each zeroizes its own copy on drop),
/// moves and `Vec` reallocations (the old buffer is freed, not wiped), or
/// the postcard input it was decoded from. `PartialEq` compares the key in
/// variable time; it exists for tests, never compare keys with it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct AttachmentRef {
    pub cdn_number: u32,
    /// CDN 0 locator (legacy numeric id).
    pub cdn_id: Option<u64>,
    /// CDN 2/3 locator. Zeroized on drop.
    pub cdn_key: Option<String>,
    /// AES-256 key ‖ HMAC-SHA256 key. Zeroized on drop.
    #[serde(deserialize_with = "key64::deserialize")]
    pub key: [u8; 64],
    /// What the downloaded blob is checked against.
    pub integrity: Integrity,
    /// Plaintext size (bytes).
    pub size: u32,
    pub content_type: String,
    pub file_name: Option<String>,
    pub width: u32,
    pub height: u32,
    pub blur_hash: Option<String>,
    pub caption: Option<String>,
    /// Upload time (ms) reported by the sender.
    pub upload_ts: u64,
    /// `AttachmentPointer.flags`.
    pub flags: u32,
    /// The audio waveform and duration the sender gave, only on an
    /// [`is_audio`] attachment; `None` when it gave neither, and for
    /// records older than `V9`. Not part of the `V2` attachment layout:
    /// the `V9` record appends it (current attachments only; revisions
    /// keep none).
    #[serde(skip)]
    pub audio: Option<AudioMeta>,
}

/// Most waveform bytes kept (`AttachmentPointer.audioWaveform`: "at most
/// 100 bytes/bars"); a longer one is cut.
pub const MAX_WAVEFORM: usize = 100;

/// Longest audio duration kept (24 h, in ms); a longer one is dropped.
pub const MAX_AUDIO_DURATION_MS: u32 = 86_400_000;

/// A received audio attachment's metadata (`audioWaveform`,
/// `audioDurationSeconds`), within bounds: at most [`MAX_WAVEFORM`] bytes
/// (0 silence … 255 loudest) and at most [`MAX_AUDIO_DURATION_MS`]; never
/// empty (no waveform and no duration is no meta).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct AudioMeta {
    pub waveform: Vec<u8>,
    pub duration_ms: Option<u32>,
}

impl AudioMeta {
    /// Within the bounds, and not empty: a meta with no waveform and no
    /// duration is `None` (one form, as receive gives it).
    fn in_bounds(&self) -> bool {
        (!self.waveform.is_empty() || self.duration_ms.is_some())
            && self.waveform.len() <= MAX_WAVEFORM
            && self.duration_ms.is_none_or(|d| d <= MAX_AUDIO_DURATION_MS)
    }
}

/// Desktop's `MIME.isAudio`: `audio/…`, but not AIFF.
pub(crate) fn is_audio(content_type: &str) -> bool {
    content_type.starts_with("audio/") && !content_type.ends_with("aiff")
}

/// `AttachmentPointer.Flags.VOICE_MESSAGE`.
pub(crate) const VOICE_MESSAGE_FLAG: u32 = 1;

impl Drop for AttachmentRef {
    fn drop(&mut self) {
        self.key.zeroize();
        if let Some(k) = self.cdn_key.as_mut() {
            k.zeroize();
        }
    }
}

impl AttachmentRef {
    /// Whether the pointer has no CDN locator at all: an attachment from a
    /// transferred history whose media were not available (no transit
    /// locator in the archive). Opening one fails with "gone", without a
    /// download. Live pointers always have a locator.
    pub fn is_unavailable(&self) -> bool {
        self.cdn_id.is_none() && self.cdn_key.is_none()
    }
}

impl fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentRef")
            .field("cdn_number", &self.cdn_number)
            .field("cdn_id", &"<redacted>")
            .field("cdn_key", &"<redacted>")
            .field("key", &"<redacted>")
            .field("integrity", &self.integrity)
            .field("size", &self.size)
            .field("content_type", &self.content_type)
            .field("file_name", &presence(&self.file_name))
            .field("width", &self.width)
            .field("height", &self.height)
            .field("blur_hash", &presence(&self.blur_hash))
            .field("caption", &presence(&self.caption))
            .field("upload_ts", &self.upload_ts)
            .field("flags", &self.flags)
            .field("audio", &self.audio.is_some())
            .finish()
    }
}

impl fmt::Debug for Conversation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conversation")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("title", &"<redacted>")
            .field("last_ts", &self.last_ts)
            .field("unread", &self.unread)
            .field("auto_keep", &self.auto_keep)
            .field("expire_timer_s", &self.expire_timer_s)
            .field("expire_timer_version", &self.expire_timer_version)
            .field("send_state", &self.send_state)
            .field("hidden", &self.hidden)
            .field("note_to_self", &self.note_to_self)
            .field("pinned", &self.pinned)
            .finish()
    }
}

impl fmt::Debug for Message {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("id", &self.id)
            .field("conv_id", &self.conv_id)
            .field("sender", &self.sender)
            .field("ts", &self.ts)
            .field("body", &"<redacted>")
            .field("outgoing", &self.outgoing)
            .field("status", &self.status)
            .field("received_ts", &self.received_ts)
            .field("attachments", &self.attachments)
            .field("expires_in_ms", &self.expires_in_ms)
            .field("expires_at", &self.expires_at)
            .field(
                "not_delivered",
                &format_args!("<{} redacted>", self.not_delivered.len()),
            )
            .field("not_kept", &self.not_kept)
            .field("revisions", &self.revisions)
            .field("edited_at", &self.edited_at)
            .field("index_ts", &self.index_ts.len())
            .field("deleted", &self.deleted)
            .field("quote", &self.quote)
            .field("ranges", &self.ranges)
            .field("reactions", &self.reactions)
            .field("delete_failed", &self.delete_failed.is_some())
            .field("edit_failed", &self.edit_failed.is_some())
            .field("delivered_some", &self.delivered_some)
            .field("call", &self.call)
            .finish()
    }
}

impl fmt::Debug for AttachmentView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentView")
            .field("index", &self.index)
            .field("content_type", &self.content_type)
            .field("file_name", &presence(&self.file_name))
            .field("size", &self.size)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("blur_hash", &presence(&self.blur_hash))
            .field("caption", &presence(&self.caption))
            .field("kept", &self.kept)
            .field("voice", &self.voice)
            .field("waveform", &self.waveform.as_ref().map(Vec::len))
            .field("duration_ms", &self.duration_ms)
            .finish()
    }
}

impl fmt::Debug for MessageView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MessageView")
            .field("id", &self.id)
            .field("conv_id", &self.conv_id)
            .field("sender", &self.sender)
            .field("ts", &self.ts)
            .field("body", &"<redacted>")
            .field("outgoing", &self.outgoing)
            .field("status", &self.status)
            .field("attachments", &self.attachments)
            .field("not_delivered", &self.not_delivered)
            .field(
                "not_delivered_names",
                &format_args!("<{} redacted>", self.not_delivered_names.len()),
            )
            .field(
                "sender_name",
                &self.sender_name.as_ref().map(|_| "<redacted>"),
            )
            .field("not_kept", &self.not_kept)
            .field("edited", &self.edited)
            .field("deleted", &self.deleted)
            .field("delete_failed", &self.delete_failed)
            .field("edit_failed", &self.edit_failed)
            .field("can_react", &self.can_react)
            .field("can_edit", &self.can_edit)
            .field("can_delete", &self.can_delete)
            .field("edit_any_time", &self.edit_any_time)
            .field("edit_ranges", &self.edit_ranges)
            .field("ranges", &self.ranges)
            .field("quote", &self.quote)
            .field("reactions", &self.reactions)
            .field("call", &self.call)
            .finish()
    }
}

/// A stored message. Persisted only, through [`encode_message`]; the UI gets
/// a [`MessageView`]. No `Serialize` on purpose (see the module docs).
/// `Debug` redacts the body (and the attachments' names, captions and
/// blur hashes, see [`AttachmentRef`]).
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct Message {
    /// `<author service id>.<sent timestamp>` (Signal identifies messages by
    /// author and sent timestamp; receipts and read syncs reference them so).
    pub id: String,
    pub conv_id: String,
    /// Author's service id string.
    pub sender: String,
    /// Sent timestamp (ms).
    pub ts: u64,
    pub body: String,
    pub outgoing: bool,
    pub status: MessageStatus,
    /// When this device got the message (ms): server receipt time for live
    /// messages, the send time for outgoing ones and sent-sync transcripts;
    /// `ts` for M1 records.
    pub received_ts: u64,
    pub attachments: Vec<AttachmentRef>,
    /// Disappearing-message timer (ms); `None`: the message does not
    /// disappear (also for `V1` and M1 records).
    pub expires_in_ms: Option<u64>,
    /// When the message expires (ms, Signal server time); `None` until the
    /// timer has started.
    pub expires_at: Option<u64>,
    /// Outgoing group messages: the members that did not get it (a retry
    /// resends to them), at most [`MAX_LIST_ENTRIES`]. Empty otherwise
    /// (and for records older than `V3`). Not part of the `V2` layout:
    /// skipped by `Message`'s `Deserialize`, the `V3` record appends it.
    #[serde(skip)]
    pub not_delivered: Vec<Aci>,
    /// Outgoing attachment messages: why our own copy of the attachment
    /// is not kept ([`NotKept`]); `None` otherwise (and for records older
    /// than `V4`). Not part of the `V2` layout: the `V4` record appends it
    /// as a reason byte.
    #[serde(skip)]
    pub not_kept: Option<NotKept>,
    /// Earlier versions of an edited message, oldest first (the first is
    /// the original), at most [`MAX_REVISIONS`]; the message's own fields
    /// are the newest version. Empty for records older than `V5`.
    #[serde(skip)]
    pub revisions: Vec<Revision>,
    /// Sent timestamp (ms) of the newest edit; `None`: never edited (also
    /// for records older than `V5`).
    #[serde(skip)]
    pub edited_at: Option<u64>,
    /// Sent timestamps of edits that are indexed (`editidx`) but not kept
    /// in [`Self::revisions`] or [`Self::edited_at`]: the history import
    /// indexes the archive's revisions it dropped, so every index entry is
    /// known and goes with the message. At most `MAX_EDIT_INDEX`, no
    /// duplicates, none of the others; empty on a tombstone and for
    /// records older than `V5`.
    #[serde(skip)]
    pub index_ts: Vec<u64>,
    /// Deleted for everyone: a tombstone. Body, attachments, revisions and
    /// the other content fields are empty, and it is not undoable. `false`
    /// for records older than `V5`.
    #[serde(skip)]
    pub deleted: bool,
    /// The message this one replies to ([`Quote`]); `None` for records
    /// older than `V6`. A tombstone has none.
    #[serde(skip)]
    pub quote: Option<Quote>,
    /// Mention and style ranges of [`Self::body`] (UTF-16 offsets), at most
    /// [`MAX_RANGES`] of each kind; empty for records older than `V6`. They
    /// belong to the current body: an edit replaces them with the edit's.
    /// A tombstone has none.
    #[serde(skip)]
    pub ranges: Vec<BodyRange>,
    /// The reactions to this message, one per reactor, in arrival order (list
    /// position, as in Desktop), at most [`MAX_REACTIONS`];
    /// empty for records older than `V7`. A tombstone has none.
    #[serde(skip)]
    pub reactions: Vec<Reaction>,
    /// Our delete for everyone of this message failed for good (Desktop's
    /// `deletedForEveryoneFailed`): the sent timestamp it named (the
    /// version it targeted), so "Retry Delete for Everyone" names it again.
    /// Kept apart from [`Self::status`] (receipts never touch it). Only on
    /// our own tombstones; `None` for records older than `V8`.
    #[serde(skip)]
    pub delete_failed: Option<u64>,
    /// Our edit with this sent timestamp gave up (Desktop marks the
    /// message failed after the edit's retries): "Retry Send" sends that
    /// edit again. Apart from [`Self::status`], which stays the original's.
    /// Only on our own, edited, not deleted messages; `None` for records
    /// older than `V8`.
    #[serde(skip)]
    pub edit_failed: Option<u64>,
    /// Our own message reached somebody (`Some(true)`) or nobody
    /// (`Some(false)`) when this device sent it; `None`: not known (sent
    /// elsewhere, imported, or a record older than `V8`). Only on outgoing
    /// messages.
    #[serde(skip)]
    pub delivered_some: Option<bool>,
    /// A call-history line ([`CallLine`]): a timeline item that is no
    /// message (signal-facts §12). `None` for every other message and for
    /// records older than `V10`. A line has no content and takes no reply,
    /// reaction, edit or delete (see [`call_line_valid`]).
    #[serde(skip)]
    pub call: Option<CallLine>,
}

/// Longest group call creator a [`CallLine`] holds (an ACI service id
/// string is 36 bytes).
pub const MAX_CALL_CREATOR_BYTES: usize = 64;

/// A call-history line, as Desktop's call history keeps it (signal-facts
/// §12): the call's id (a 1:1 call id, or a group ring's or era's call
/// id), whether it is a group call, a video call (a group call always
/// is) and incoming, its status ([`CallStatus`], Desktop's transitions)
/// and, for an incoming group call, the ACI string of the member who
/// started it (at most [`MAX_CALL_CREATOR_BYTES`] bytes), if known.
/// `Debug` redacts the call id and the creator. Stored only in a `V10`
/// message record ([`encode_message`]).
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub struct CallLine {
    pub call_id: u64,
    pub group: bool,
    pub video: bool,
    pub incoming: bool,
    pub status: CallStatus,
    pub creator: Option<String>,
}

impl fmt::Debug for CallLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallLine")
            .field("call_id", &"<redacted>")
            .field("group", &self.group)
            .field("video", &self.video)
            .field("incoming", &self.incoming)
            .field("status", &self.status)
            .field("creator", &presence(&self.creator))
            .finish()
    }
}

/// What the UI sees of a call line ([`MessageView::call`], JSON
/// camelCase): fixed fields only, never the call id or an ACI.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallView {
    pub group: bool,
    pub video: bool,
    pub incoming: bool,
    pub status: CallViewStatus,
    /// An incoming group line's creator, by display name, as a quote's
    /// author is named (`receive::quote_author_name`, through
    /// [`crate::names::member_name`]): the contact's name, "Unknown member"
    /// without one or for a creator that is no ACI, and "You" for our own
    /// ACI (which a valid line never names: a creator is only on incoming
    /// lines); never an id. [`MessageView::from`] leaves it `None`; the views the
    /// UI gets fill it ([`crate::receive::with_member_names`]). Left out of
    /// the JSON when `None`. `Debug` redacts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_name: Option<String>,
}

impl fmt::Debug for CallView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallView")
            .field("group", &self.group)
            .field("video", &self.video)
            .field("incoming", &self.incoming)
            .field("status", &self.status)
            .field("creator_name", &presence(&self.creator_name))
            .finish()
    }
}

/// A [`CallStatus`] as the UI sees it: Desktop's `GenericGroupCall` and
/// `OutgoingRing` are both `"started"` (plan R3: the "started" text).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CallViewStatus {
    Pending,
    Accepted,
    Missed,
    Declined,
    Ringing,
    Started,
    Joined,
}

impl From<CallStatus> for CallViewStatus {
    fn from(s: CallStatus) -> Self {
        match s {
            CallStatus::Pending => Self::Pending,
            CallStatus::Accepted => Self::Accepted,
            CallStatus::Missed => Self::Missed,
            CallStatus::Declined => Self::Declined,
            CallStatus::Ringing => Self::Ringing,
            CallStatus::GenericGroupCall | CallStatus::OutgoingRing => Self::Started,
            CallStatus::Joined => Self::Joined,
        }
    }
}

impl From<&CallLine> for CallView {
    fn from(c: &CallLine) -> Self {
        Self {
            group: c.group,
            video: c.video,
            incoming: c.incoming,
            status: c.status.into(),
            creator_name: None,
        }
    }
}

/// What the UI sees of an attachment: preview metadata, no key, digest or
/// CDN location. `index` is its position in [`Message::attachments`].
/// `Debug` redacts file name, caption and blur hash.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AttachmentView {
    pub index: u32,
    pub content_type: String,
    pub file_name: Option<String>,
    pub size: u32,
    pub width: u32,
    pub height: u32,
    pub blur_hash: Option<String>,
    pub caption: Option<String>,
    /// Whether the decrypted bytes are kept in the vault (its `kept-index`
    /// entry exists, see [`crate::kept`]). [`MessageView::from`] leaves it
    /// false; the views the UI gets set it.
    pub kept: bool,
    /// A voice message: flagged `VOICE_MESSAGE`, or audio with no (or an
    /// empty) file name (the legacy rule of [`QuoteAttachmentKind::Voice`]).
    /// Left out of the JSON when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub voice: bool,
    /// The audio waveform ([`AudioMeta::waveform`], at most
    /// [`MAX_WAVEFORM`] bytes); left out of the JSON when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub waveform: Option<Vec<u8>>,
    /// The audio duration ([`AudioMeta::duration_ms`]); left out of the
    /// JSON when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u32>,
}

/// A [`Message`] as the UI sees it (JSON, camelCase): the M1 fields plus
/// attachment views. `Debug` redacts the body.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MessageView {
    pub id: String,
    pub conv_id: String,
    pub sender: String,
    pub ts: u64,
    pub body: String,
    pub outgoing: bool,
    pub status: MessageStatus,
    pub attachments: Vec<AttachmentView>,
    /// Outgoing group messages: how many members did not get it
    /// ([`Message::not_delivered`]); left out of the JSON when 0.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub not_delivered: u32,
    /// Display names of the first [`MAX_NOT_DELIVERED_NAMES`] of them, in
    /// order ([`crate::names::member_name`]: "Unknown member" without a
    /// name; never ids). [`MessageView::from`] leaves it empty; the views
    /// the UI gets fill it ([`crate::receive::with_member_names`]). Left out
    /// of the JSON when empty. `Debug` shows only the count.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_delivered_names: Vec<String>,
    /// Incoming group messages: the sender's display name
    /// ([`crate::names::member_name`]: "Unknown member" without a name;
    /// never an id). [`MessageView::from`] leaves it `None`; the views the
    /// UI gets fill it ([`crate::receive::with_member_names`]). Left out of
    /// the JSON when `None`. `Debug` redacts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_name: Option<String>,
    /// Why our own copy of a sent attachment is not kept
    /// ([`Message::not_kept`]: `"full"` or `"noCopy"`); left out of the
    /// JSON when it is kept or there is none to keep.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_kept: Option<NotKept>,
    /// The message was edited ([`Message::edited_at`]); left out of the
    /// JSON when false. Never set for a deleted message.
    #[serde(default, skip_serializing_if = "is_false")]
    pub edited: bool,
    /// The message was deleted for everyone ([`Message::deleted`]); its
    /// body is empty and it has no attachments. Left out of the JSON when
    /// false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub deleted: bool,
    /// Our delete for everyone of this tombstone gave up
    /// ([`Message::delete_failed`]: "Retry Delete for Everyone"); only on
    /// our own tombstones. A boolean, never the timestamp; left out of the
    /// JSON when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub delete_failed: bool,
    /// Our newest edit of this message gave up ([`Message::edit_failed`]
    /// naming [`Message::edited_at`]: the edit's "Not sent" and "Retry
    /// Send"); only on our own edited, live messages. A boolean, never the
    /// timestamp; left out of the JSON when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub edit_failed: bool,
    /// Our own live message takes a reaction (and a reply's menu entry
    /// follows Desktop's `canReact`): this device's send reached somebody
    /// ([`reached_nobody`] is false). Only on our own live messages; an
    /// incoming live message always does (the UI's rule). Left out of the
    /// JSON when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_react: bool,
    /// Our own message passes every rule of an edit but the 24 h window,
    /// which the UI applies with its clock from [`Self::ts`] (Desktop's
    /// `canEditMessage` and `isWithinMaxEdits`, as `client::actions`
    /// checks them: live, with a body, fewer than [`MAX_REVISIONS`]
    /// revisions, reached somebody). Left out of the JSON when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_edit: bool,
    /// Our own message passes every rule of a delete for everyone but the
    /// 24 h window (the UI's clock, from [`Self::ts`]): live, not in Note
    /// to Self, reached somebody (Desktop's `canSendDeleteForEveryone`
    /// and the menu's `someSendStatus(isSent)`). Left out of the JSON when
    /// false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub can_delete: bool,
    /// With [`Self::can_edit`] only, in Note to Self: the 24 h window does
    /// not apply (Desktop's `canEditMessage`, `isNoteToSelf`). Left out of
    /// the JSON when false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub edit_any_time: bool,
    /// With [`Self::can_edit`] only: where the newest body's stored ranges
    /// are and what kind each is, so the UI can ask an edit to keep them
    /// (`KeepIn`; offsets and kinds only, never an ACI). A mention is
    /// listed only in a group and only for a member still in it (Desktop
    /// turns the others into plain text in the edit draft). Filled for the
    /// UI's views ([`crate::receive::with_member_names`]); left out of the
    /// JSON when empty.
    /// Boxed: a view travels through many (large, debug-built) futures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edit_ranges: Option<Box<Vec<EditRangeView>>>,
    /// Mention and style ranges of [`Self::body`], validated, sorted and
    /// without overlaps within a kind ([`valid_ranges`]).
    /// [`MessageView::from`] names every mention "Unknown member"; the views
    /// the UI gets fill the names ([`crate::receive::with_member_names`]).
    /// Left out of the JSON when empty. `Debug` redacts the names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<RangeView>,
    /// The quote of a reply ([`QuoteView`]); left out of the JSON when
    /// there is none (or nothing to show). Never set for a deleted message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quote: Option<QuoteView>,
    /// The reactions as chips and a reactor list ([`ReactionsView`]); left
    /// out of the JSON when there are none. Never set for a deleted message.
    /// [`MessageView::from`] names every reactor "Unknown member" and marks
    /// nobody as us; the views the UI gets fill the names and "You"
    /// ([`crate::receive::with_member_names`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reactions: Option<ReactionsView>,
    /// A call-history line ([`Message::call`] as a [`CallView`]); left out
    /// of the JSON for every other message. A line has an empty body, no
    /// attachments and `can_react`, `can_edit` and `can_delete` false.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call: Option<CallView>,
}

/// One emoji chip under a message (Desktop's `module-message__reactions`,
/// facts 5.9): the emoji shown, how many reactors it stands for (skin tones
/// merged), whether we are one of them and, for one other person, their
/// name (the accessible label). `Debug` redacts the emoji and the name.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReactionChip {
    pub emoji: String,
    pub count: u32,
    pub mine: bool,
    /// The display name of the one reactor, set only when `count == 1` and
    /// not `mine` (`icu:Message__reaction-emoji-label--single`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl fmt::Debug for ReactionChip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReactionChip")
            .field("emoji", &"<redacted>")
            .field("count", &self.count)
            .field("mine", &self.mine)
            .field("name", &presence(&self.name))
            .finish()
    }
}

/// One row of the reactor list (facts 5.10): who reacted with what, and the
/// index into `chips` of its group (the viewer's tab). The name is "You" for
/// us, a display name, or "Unknown member": never an id. `Debug` redacts
/// the name and the emoji.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReactionBy {
    pub name: String,
    pub emoji: String,
    pub group: u32,
}

impl fmt::Debug for ReactionBy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReactionBy")
            .field("name", &"<redacted>")
            .field("emoji", &"<redacted>")
            .field("group", &self.group)
            .finish()
    }
}

/// The "+N" chip that replaces the third chip when there are more than three
/// groups: the reactors of `chips[2..]` and whether we are one of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReactionMore {
    pub count: u32,
    pub mine: bool,
}

/// The reactions of a message as the UI shows them: `chips`, every group in
/// Desktop's order (most reactors first, then the newest); `by`, every
/// reactor, newest first (Desktop's "All" tab); `tabs`, the chip indices in
/// the viewer's tab order; `more`, the "+N" chip when there are more than
/// three groups (the shell shows `chips[0..2]` and `more`). No ids, no
/// timestamps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReactionsView {
    pub chips: Vec<ReactionChip>,
    pub by: Vec<ReactionBy>,
    pub tabs: Vec<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub more: Option<ReactionMore>,
}

/// The viewer's fixed tab order (`DEFAULT_EMOJI_ORDER`,
/// `ReactionViewer.dom.tsx` L57-65), as parents.
const TAB_ORDER: [&str; 7] = [
    "\u{2764}\u{fe0f}",
    "\u{1f44d}",
    "\u{1f44e}",
    "\u{1f602}",
    "\u{1f62e}",
    "\u{1f622}",
    "\u{1f621}",
];

/// One group of reactions of one parent emoji, while a view is built.
struct Group<'a> {
    parent: &'static str,
    /// (is us, the reaction), ours first, then the newest.
    rs: Vec<(bool, &'a Reaction)>,
}

impl ReactionsView {
    /// The view of `reactions` (`None` when none has an emoji of Desktop's
    /// table: the others are skipped as Desktop skips them), in Desktop's
    /// order (facts 5.9, 5.10). `reactions` is in arrival order (the list
    /// order); `is_me` says whether a reactor is us, `name` names any other
    /// (display only, never the id).
    pub(crate) fn build(
        reactions: &[Reaction],
        is_me: impl Fn(&str) -> bool,
        name: impl Fn(&str) -> String,
    ) -> Option<Self> {
        // Groups by parent, in order of first appearance.
        let mut groups: Vec<Group<'_>> = Vec::new();
        let mut known: Vec<(bool, &Reaction)> = Vec::with_capacity(reactions.len());
        for r in reactions {
            let Some(parent) = crate::emoji::parent(&r.emoji) else {
                continue;
            };
            let me = is_me(&r.reactor);
            known.push((me, r));
            match groups.iter_mut().find(|g| g.parent == parent) {
                Some(g) => g.rs.push((me, r)),
                None => groups.push(Group {
                    parent,
                    rs: vec![(me, r)],
                }),
            }
        }
        if groups.is_empty() {
            return None;
        }
        for g in &mut groups {
            // Ours first, then the newest (Desktop: `orderBy` is stable).
            g.rs.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.sent_ts.cmp(&a.1.sent_ts)));
        }
        // Chip order: most reactors, then the newest first reaction; stable,
        // so ties keep the order of first appearance.
        let mut chip_order: Vec<usize> = (0..groups.len()).collect();
        chip_order.sort_by(|&a, &b| {
            groups[b]
                .rs
                .len()
                .cmp(&groups[a].rs.len())
                .then(groups[b].rs[0].1.sent_ts.cmp(&groups[a].rs[0].1.sent_ts))
        });
        // appearance index -> chip index
        let mut chip_of = vec![0u32; groups.len()];
        for (chip, &g) in chip_order.iter().enumerate() {
            chip_of[g] = u32::try_from(chip).unwrap_or(u32::MAX);
        }
        let chips: Vec<ReactionChip> = chip_order
            .iter()
            .map(|&g| {
                let (first_me, first) = groups[g].rs[0];
                let count = groups[g].rs.len();
                let mine = groups[g].rs.iter().any(|(m, _)| *m);
                ReactionChip {
                    emoji: first.emoji.clone(),
                    count: u32::try_from(count).unwrap_or(u32::MAX),
                    mine,
                    name: (count == 1 && !first_me).then(|| name(&first.reactor)),
                }
            })
            .collect();
        // Tabs: the viewer's fixed order, then first appearance (stable).
        let mut tab_groups: Vec<usize> = (0..groups.len()).collect();
        tab_groups.sort_by_key(|&g| {
            TAB_ORDER
                .iter()
                .position(|p| *p == groups[g].parent)
                .unwrap_or(usize::MAX)
        });
        let tabs = tab_groups.iter().map(|&g| chip_of[g]).collect();
        // The reactor list: newest first, ties in list order.
        let mut rows = known;
        rows.sort_by_key(|(_, r)| std::cmp::Reverse(r.sent_ts));
        let by = rows
            .into_iter()
            .map(|(me, r)| {
                let parent = crate::emoji::parent(&r.emoji).unwrap_or_default();
                let g = groups.iter().position(|g| g.parent == parent).unwrap_or(0);
                ReactionBy {
                    name: if me {
                        crate::names::YOU.to_owned()
                    } else {
                        name(&r.reactor)
                    },
                    emoji: r.emoji.clone(),
                    group: chip_of[g],
                }
            })
            .collect();
        let more = (chips.len() > 3).then(|| ReactionMore {
            count: chips[2..].iter().map(|c| c.count).sum(),
            mine: chips[2..].iter().any(|c| c.mine),
        });
        Some(Self {
            chips,
            by,
            tabs,
            more,
        })
    }
}

/// What a range is shown as.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RangeKind {
    /// "@" + [`RangeView::name`] replaces the covered text.
    Mention,
    /// The covered text is hidden until revealed.
    Spoiler,
    /// The covered text is bold (Desktop `<strong>`).
    Bold,
    /// The covered text is italic (Desktop `<em>`).
    Italic,
    /// The covered text is struck through (Desktop `<s>`).
    Strikethrough,
    /// The covered text is in the monospace font.
    Monospace,
}

/// A validated range of a displayed text: UTF-16 `start` and `length`
/// within the text. `name` is the mentioned member's display name
/// ([`crate::names::member_name`], never an id) of a mention.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeView {
    pub start: u32,
    pub length: u32,
    pub kind: RangeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl fmt::Debug for RangeView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RangeView")
            .field("start", &self.start)
            .field("length", &self.length)
            .field("kind", &self.kind)
            .field("name", &presence(&self.name))
            .finish()
    }
}

/// What an edit can keep of a stored body range ([`EditRangeView`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EditRangeKind {
    Mention,
    Bold,
    Italic,
    Spoiler,
    Strikethrough,
    Monospace,
}

/// A stored range of the newest body, for an edit to keep: UTF-16 `start`
/// and `length` within the body, and its kind. No ACI, no name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditRangeView {
    pub start: u32,
    pub length: u32,
    pub kind: EditRangeKind,
}

/// The ranges of `m`'s newest body an edit can keep ([`MessageView::edit_ranges`]):
/// those inside the body, a mention only when `member` says its ACI is
/// still a full member; sorted by start, then kind.
pub(crate) fn edit_ranges(m: &Message, member: impl Fn(&str) -> bool) -> Vec<EditRangeView> {
    let len = m.body.encode_utf16().count();
    let mut out: Vec<EditRangeView> = m
        .ranges
        .iter()
        .filter_map(|r| {
            let (start, length, kind) = match r {
                BodyRange::Mention { start, length, aci } => {
                    if !member(aci) {
                        return None;
                    }
                    (*start, *length, EditRangeKind::Mention)
                }
                BodyRange::Style {
                    start,
                    length,
                    style,
                } => (
                    *start,
                    *length,
                    match style {
                        Style::Bold => EditRangeKind::Bold,
                        Style::Italic => EditRangeKind::Italic,
                        Style::Spoiler => EditRangeKind::Spoiler,
                        Style::Strikethrough => EditRangeKind::Strikethrough,
                        Style::Monospace => EditRangeKind::Monospace,
                    },
                ),
            };
            let end = (start as usize).checked_add(length as usize)?;
            (length > 0 && end <= len).then_some(EditRangeView {
                start,
                length,
                kind,
            })
        })
        .collect();
    out.sort_by_key(|r| (r.start, r.kind as u8));
    out.dedup();
    out
}

/// The label of a quote's attachment (Desktop's `getTypeLabel`, facts 4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuoteAttachmentKind {
    Photo,
    Video,
    Gif,
    /// Audio without a file name (Desktop's legacy voice-message rule).
    Voice,
    Audio,
    /// Anything else: shown with its file name.
    File,
}

/// Where a quote's original stands (facts 4.5). The UI shows `NotFound`
/// and `Deleted` alike ("Original message not found").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuoteState {
    /// The original is stored here and not deleted, or nothing was looked
    /// up ([`MessageView::from`]).
    Normal,
    /// The original is not stored in this conversation.
    NotFound,
    /// The original is stored as a tombstone (deleted for everyone).
    Deleted,
}

/// The quote box of a reply, display only (JSON, camelCase). `Debug`
/// redacts the author name, the text and the file name.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuoteView {
    /// The quoted author's display name ([`crate::names::member_name`]:
    /// "Unknown member" without a name; never an id).
    pub author_name: String,
    /// The quote's own text (empty for a gift badge), at most
    /// [`MAX_QUOTE_TEXT`] bytes.
    pub text: String,
    /// Validated ranges of [`Self::text`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ranges: Vec<RangeView>,
    /// The label of the quoted attachment, if it has one that is shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<QuoteAttachmentKind>,
    /// The quoted attachment's file name, for `file` only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    /// A gift-badge quote: the UI shows the "Donation" label, no text.
    #[serde(default, skip_serializing_if = "is_false")]
    pub gift_badge: bool,
    /// The original's message id, only when it is stored in this
    /// conversation and not deleted: the jump target. Never set for a
    /// private reply (its original is in another conversation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    pub state: QuoteState,
    /// A private reply: the display name of the group the original is in
    /// (shown after the author); `None` for an ordinary quote or a group
    /// that is not stored ([`Self::group_missing`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    /// A private reply whose group is not stored: "Unknown group" and the
    /// warning "Original message and group not found".
    #[serde(default, skip_serializing_if = "is_false")]
    pub group_missing: bool,
}

/// What the lookup of a quote's original found ([`QuoteView`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QuoteLookup {
    pub state: QuoteState,
    pub target_id: Option<String>,
    pub group_name: Option<String>,
    pub group_missing: bool,
}

impl QuoteLookup {
    /// Nothing looked up ([`MessageView::from`]): shown as found, no jump.
    pub fn unresolved() -> Self {
        Self::state_only(QuoteState::Normal)
    }

    pub fn state_only(state: QuoteState) -> Self {
        Self {
            state,
            target_id: None,
            group_name: None,
            group_missing: false,
        }
    }
}

impl fmt::Debug for QuoteView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuoteView")
            .field("author_name", &"<redacted>")
            .field("text", &"<redacted>")
            .field("ranges", &self.ranges)
            .field("attachment", &self.attachment)
            .field("file_name", &presence(&self.file_name))
            .field("gift_badge", &self.gift_badge)
            .field("target_id", &presence(&self.target_id))
            .field("state", &self.state)
            .field("group_name", &presence(&self.group_name))
            .field("group_missing", &self.group_missing)
            .finish()
    }
}

/// A range that passed [`valid_ranges`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidRange {
    pub start: u32,
    pub length: u32,
    pub kind: RangeKind,
    /// A mention's ACI, as the canonical service id string; `None` for a
    /// style.
    pub mention: Option<String>,
}

/// The ranges of `text` that are shown (facts 4.7): every style (spoiler,
/// bold, italic, strikethrough, monospace), and mentions of a well-formed
/// ACI.
///
/// - A **style** is clamped to the text, as Desktop does
///   (`[min(start, len), min(start + length, len))`, UTF-16 units) and is
///   dropped only if that is empty: a spoiler running past the end still
///   hides all of its text.
/// - A **mention** is strict: dropped when it is empty, starts at or after
///   the end, or ends past it.
/// - The cap of [`MAX_RANGES`] per kind counts the ranges in list order
///   after the ACI check, as Desktop's `filterAndClean`.
/// - A mention overlapping an earlier **kept** one is dropped (sorted by
///   start, a longer range first on a tie, then list order), as Desktop.
///   Overlapping ranges of one **style** merge into their union (final
///   ruling for spoilers, stricter than Desktop, which drops the later one:
///   no covered text is ever shown uncovered; the other styles follow it);
///   touching ones stay apart. A style may cover a mention, and ranges of
///   different styles overlap freely.
///
/// The result is sorted by start (same tie rule).
pub(crate) fn valid_ranges(text: &str, ranges: &[BodyRange]) -> Vec<ValidRange> {
    struct Cand {
        start: u64,
        length: u64,
        idx: usize,
        /// [`BodyRange::kind_index`] of the range.
        idx_kind: usize,
        range: ValidRange,
    }
    let len = text.encode_utf16().count() as u64;
    let mut seen = [0usize; 6];
    let mut cands: Vec<Cand> = Vec::new();
    for (idx, r) in ranges.iter().enumerate() {
        let (start, length, kind, mention) = match r {
            BodyRange::Mention { start, length, aci } => {
                let Some(aci) = Aci::parse_from_service_id_string(aci) else {
                    continue;
                };
                (
                    *start,
                    *length,
                    RangeKind::Mention,
                    Some(aci.service_id_string()),
                )
            }
            BodyRange::Style {
                start,
                length,
                style,
            } => {
                let kind = match style {
                    Style::Bold => RangeKind::Bold,
                    Style::Italic => RangeKind::Italic,
                    Style::Spoiler => RangeKind::Spoiler,
                    Style::Strikethrough => RangeKind::Strikethrough,
                    Style::Monospace => RangeKind::Monospace,
                };
                (*start, *length, kind, None)
            }
        };
        // Desktop's `MAX_PER_TYPE`: the later ranges of a kind are dropped.
        seen[r.kind_index()] += 1;
        if seen[r.kind_index()] > MAX_RANGES {
            continue;
        }
        let (start, end) = (u64::from(start), u64::from(start) + u64::from(length));
        let (start, end) = if mention.is_some() {
            if start >= len || end > len || start == end {
                continue;
            }
            (start, end)
        } else {
            (start.min(len), end.min(len))
        };
        if end <= start {
            continue;
        }
        cands.push(Cand {
            start,
            length: end - start,
            idx,
            idx_kind: r.kind_index(),
            range: ValidRange {
                // Both fit: they are at most the text's length, which is
                // within the original `u32` range after the clamp.
                start: u32::try_from(start).unwrap_or(u32::MAX),
                length: u32::try_from(end - start).unwrap_or(u32::MAX),
                kind,
                mention,
            },
        });
    }
    cands.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then(b.length.cmp(&a.length))
            .then(a.idx.cmp(&b.idx))
    });
    // The end of the last kept mention; per style (by `kind_index`), the
    // last kept range (its index in `out` and end).
    let mut mention_end = 0u64;
    let mut styles: [Option<(usize, u64)>; 6] = [None; 6];
    let mut out: Vec<ValidRange> = Vec::with_capacity(cands.len());
    for c in cands {
        let end = c.start + c.length;
        if c.range.mention.is_some() {
            if c.start < mention_end {
                continue;
            }
            mention_end = end;
        } else {
            let slot = &mut styles[c.idx_kind];
            if let Some((i, last)) = slot.as_mut()
                && c.start < *last
            {
                // Overlapping ranges of one style merge into their union.
                if end > *last {
                    *last = end;
                    out[*i].length =
                        u32::try_from(end - u64::from(out[*i].start)).unwrap_or(u32::MAX);
                }
                continue;
            }
            *slot = Some((out.len(), end));
        }
        out.push(c.range);
    }
    out
}

/// [`valid_ranges`] as views, each mention named by `name_of` (given its
/// canonical ACI string).
pub(crate) fn range_views(
    valid: &[ValidRange],
    mut name_of: impl FnMut(&str) -> String,
) -> Vec<RangeView> {
    valid
        .iter()
        .map(|r| RangeView {
            start: r.start,
            length: r.length,
            kind: r.kind,
            name: r.mention.as_deref().map(&mut name_of),
        })
        .collect()
}

/// How Desktop labels a quoted attachment (facts 4.6; exact, case-sensitive
/// content-type matches): `None` for a long-message attachment, which is
/// never shown. Audio with no (or an empty) file name is a voice message
/// (`isVoiceMessage`, the legacy Android rule), checked before audio.
fn quote_attachment_kind(
    content_type: &str,
    file_name: Option<&str>,
) -> Option<QuoteAttachmentKind> {
    use QuoteAttachmentKind::*;
    match content_type {
        "text/x-signal-plain" => None,
        "video/mp4" | "video/ogg" | "video/webm" => Some(Video),
        "image/gif" => Some(Gif),
        "image/avif"
        | "image/bmp"
        | "image/jpeg"
        | "image/webp"
        | "image/x-xbitmap"
        | "image/vnd.microsoft.icon"
        | "image/ico"
        | "image/icon"
        | "image/x-icon"
        | "image/apng"
        | "image/png" => Some(Photo),
        c if is_audio(c) => {
            if file_name.is_none_or(str::is_empty) {
                Some(Voice)
            } else {
                Some(Audio)
            }
        }
        _ => Some(File),
    }
}

impl QuoteView {
    /// Whether the view of `q` shows none of its content: its original was
    /// removed ([`QuoteKind::Removed`]) or the lookup found a tombstone.
    pub(crate) fn hides_content(q: &Quote, lookup: &QuoteLookup) -> bool {
        q.kind == QuoteKind::Removed || lookup.state == QuoteState::Deleted
    }

    /// The view of `q`, or `None` when Desktop shows no box: no text, no
    /// attachment and not a gift badge. `mention_name` names the mentions
    /// of the quote's ranges; `lookup` is the lookup of the original.
    ///
    /// Nothing of the original's content is shown when the original is gone
    /// ([`Self::hides_content`]): a [`QuoteKind::Removed`] quote, or a
    /// lookup that found a tombstone (the backstop for a reply that still
    /// holds copied text, e.g. one beyond the `quotedby` bound). Then the
    /// box has the author only, with the "not found" warning.
    pub(crate) fn build(
        q: &Quote,
        author_name: String,
        mention_name: impl FnMut(&str) -> String,
        lookup: QuoteLookup,
    ) -> Option<Self> {
        if Self::hides_content(q, &lookup) {
            let shown = q.kind == QuoteKind::Removed
                || q.kind == QuoteKind::GiftBadge
                || !q.text.is_empty()
                || !q.attachments.is_empty();
            return shown.then(|| Self {
                author_name,
                text: String::new(),
                ranges: vec![],
                attachment: None,
                file_name: None,
                gift_badge: false,
                target_id: None,
                state: match lookup.state {
                    QuoteState::Normal => QuoteState::NotFound,
                    s => s,
                },
                group_name: lookup.group_name,
                group_missing: lookup.group_missing,
            });
        }
        let gift_badge = q.kind == QuoteKind::GiftBadge;
        if !gift_badge && q.text.is_empty() && q.attachments.is_empty() {
            return None;
        }
        let text = if gift_badge { "" } else { &q.text };
        let ranges = if gift_badge {
            vec![]
        } else {
            range_views(&valid_ranges(text, &q.ranges), mention_name)
        };
        let first = q.attachments.first().filter(|_| !gift_badge);
        let attachment =
            first.and_then(|a| quote_attachment_kind(&a.content_type, a.file_name.as_deref()));
        let file_name = match (attachment, first) {
            (Some(QuoteAttachmentKind::File), Some(a)) => {
                a.file_name.clone().filter(|n| !n.is_empty())
            }
            _ => None,
        };
        Some(Self {
            author_name,
            text: text.to_owned(),
            ranges,
            attachment,
            file_name,
            gift_badge,
            target_id: lookup.target_id,
            state: lookup.state,
            group_name: lookup.group_name,
            group_missing: lookup.group_missing,
        })
    }
}

/// Most not-delivered member names a [`MessageView`] carries; the UI shows
/// the rest as a count.
pub const MAX_NOT_DELIVERED_NAMES: usize = 50;

fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Why the own copy of a sent attachment is not kept on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum NotKept {
    /// The kept media cap was reached (C3: nothing is evicted). The UI
    /// says "Not kept on this device (storage full)".
    Full,
    /// No local copy: a group retry resent the stored pointer without the
    /// bytes, or the keep failed for another reason.
    NoCopy,
}

impl NotKept {
    /// The `V4` reason byte (0 = kept, or nothing to keep).
    fn to_byte(r: Option<Self>) -> u8 {
        match r {
            None => 0,
            Some(Self::Full) => 1,
            Some(Self::NoCopy) => 2,
        }
    }

    /// The reason of a `V4` byte; any other value is `Err`.
    fn from_byte(b: u8) -> Result<Option<Self>, ()> {
        match b {
            0 => Ok(None),
            1 => Ok(Some(Self::Full)),
            2 => Ok(Some(Self::NoCopy)),
            _ => Err(()),
        }
    }
}

/// Our own message that this device's send reached nobody, as far as the
/// record says ([`Message::delivered_some`]; `client::actions`'
/// `never_reached` without the group state): `Failed` and recorded as
/// reaching nobody, or `Failed` with no record of it (a record from before
/// `V8`; the group state that would decide it is not read for a view, so
/// the view offers less, never more, than the core allows).
fn reached_nobody(m: &Message) -> bool {
    m.status == MessageStatus::Failed && !m.delivered_some.unwrap_or(false)
}

impl From<&Message> for MessageView {
    fn from(m: &Message) -> Self {
        // Our own message, live and no call line: the actions' common rule.
        let ours_live = m.outgoing && !m.deleted && m.call.is_none();
        // A tombstone shows no content, whatever the record still holds.
        let attachments = if m.deleted {
            &[][..]
        } else {
            &m.attachments[..]
        };
        Self {
            id: m.id.clone(),
            conv_id: m.conv_id.clone(),
            sender: m.sender.clone(),
            ts: m.ts,
            body: if m.deleted {
                String::new()
            } else {
                m.body.clone()
            },
            outgoing: m.outgoing,
            status: m.status,
            attachments: attachments
                .iter()
                .take(MAX_ATTACHMENTS_PER_MESSAGE)
                .zip(0u32..)
                .map(|(a, index)| AttachmentView {
                    index,
                    content_type: a.content_type.clone(),
                    file_name: a.file_name.clone(),
                    size: a.size,
                    width: a.width,
                    height: a.height,
                    blur_hash: a.blur_hash.clone(),
                    caption: a.caption.clone(),
                    kept: false,
                    voice: a.flags & VOICE_MESSAGE_FLAG != 0
                        || (is_audio(&a.content_type)
                            && a.file_name.as_deref().is_none_or(str::is_empty)),
                    waveform: a
                        .audio
                        .as_ref()
                        .filter(|m| !m.waveform.is_empty())
                        .map(|m| m.waveform.clone()),
                    duration_ms: a.audio.as_ref().and_then(|m| m.duration_ms),
                })
                .collect(),
            not_delivered: u32::try_from(m.not_delivered.len()).unwrap_or(u32::MAX),
            not_delivered_names: vec![],
            sender_name: None,
            not_kept: m.not_kept,
            edited: m.edited_at.is_some() && !m.deleted,
            deleted: m.deleted,
            delete_failed: m.delete_failed.is_some() && m.deleted && m.outgoing,
            edit_failed: m.edit_failed.is_some()
                && m.edit_failed == m.edited_at
                && m.outgoing
                && !m.deleted,
            // A call line is never outgoing (`call_line_valid`); checked
            // here too, so no view ever offers an action on one.
            can_react: ours_live && !reached_nobody(m),
            can_edit: ours_live
                && !m.body.is_empty()
                && m.revisions.len() < MAX_REVISIONS
                && !reached_nobody(m)
                && edit_starts_ok(m),
            // Note to Self: the conversation is our own ACI, the sender of
            // our own messages (`client::actions`: `conv_id == me`).
            can_delete: ours_live && m.conv_id != m.sender && !reached_nobody(m),
            edit_any_time: ours_live
                && !m.body.is_empty()
                && m.revisions.len() < MAX_REVISIONS
                && !reached_nobody(m)
                && edit_starts_ok(m)
                && m.conv_id == m.sender,
            edit_ranges: None,
            // Names are unknown here, never ids; a spoiler needs none, so
            // hiding does not depend on the names being filled in.
            ranges: if m.deleted {
                vec![]
            } else {
                range_views(&valid_ranges(&m.body, &m.ranges), |_| {
                    crate::names::UNKNOWN_MEMBER.to_owned()
                })
            },
            quote: m.quote.as_ref().filter(|_| !m.deleted).and_then(|q| {
                QuoteView::build(
                    q,
                    crate::names::UNKNOWN_MEMBER.to_owned(),
                    |_| crate::names::UNKNOWN_MEMBER.to_owned(),
                    QuoteLookup::unresolved(),
                )
            }),
            reactions: if m.deleted {
                None
            } else {
                ReactionsView::build(
                    &m.reactions,
                    |_| false,
                    |_| crate::names::UNKNOWN_MEMBER.to_owned(),
                )
            },
            call: m.call.as_ref().map(CallView::from),
        }
    }
}

/// A decoded [`Message`] record (`msg/<conv id>` namespace), by the version
/// it was stored in. Older versions are converted to the current
/// [`Message`]: M1 and `V1` records decode as `V1`, with no timers and
/// [`Integrity::EncryptedDigest`] attachments (see the module docs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageRecord {
    V1(Message),
    V2(Message),
    V3(Message),
    V4(Message),
    V5(Message),
    V6(Message),
    V7(Message),
    V8(Message),
    V9(Message),
    V10(Message),
}

/// A decoded [`Conversation`] record (`conv` namespace); `V1` and M1
/// records decode as `V1` (no timer), `V2` without a timer version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConversationRecord {
    V1(Conversation),
    V2(Conversation),
    V3(Conversation),
}

/// Version tag of `V1` records (postcard discriminant 1).
pub(crate) const V1: u8 = 1;
/// Version tag of `V2` records (postcard discriminant 2).
pub(crate) const V2: u8 = 2;
/// Version tag of `V3` records (postcard discriminant 3).
pub(crate) const V3: u8 = 3;
/// Version tag of `V4` records (postcard discriminant 4).
pub(crate) const V4: u8 = 4;
/// Version tag of `V5` records (postcard discriminant 5).
const V5: u8 = 5;
/// Version tag of `V6` records (postcard discriminant 6).
const V6: u8 = 6;
/// Version tag of `V7` records (postcard discriminant 7).
const V7: u8 = 7;
/// Version tag of `V8` records (postcard discriminant 8).
const V8: u8 = 8;
/// Version tag of `V9` records (postcard discriminant 9).
const V9: u8 = 9;
/// Version tag of `V10` records (postcard discriminant 10).
const V10: u8 = 10;
/// First bytes reserved for version tags. M1 records start with their id's
/// length varint, which is >= 36.
const VERSION_TAGS: std::ops::RangeInclusive<u8> = 1..=31;

/// How a stored record is laid out, by its first byte.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    /// A version-tagged record (the tag).
    Version(u8),
    /// M1: a bare struct.
    M1,
}

/// The one place that decides between versioned and M1 records.
pub(crate) fn record_layout(bytes: &[u8]) -> Layout {
    match bytes.first() {
        Some(&b) if VERSION_TAGS.contains(&b) => Layout::Version(b),
        _ => Layout::M1,
    }
}

/// A record that does not decode ([`CoreError::Decode`]).
pub(crate) fn record_err(what: &str, e: impl fmt::Display) -> CoreError {
    CoreError::Decode(format!("{what} record: {e}"))
}

pub(crate) fn unknown_version(what: &str, tag: u8) -> CoreError {
    record_err(what, format!("unknown record version {tag}"))
}

/// Postcard-decode all of `bytes` (trailing bytes are an error).
pub(crate) fn exact<'a, T: Deserialize<'a>>(what: &str, bytes: &'a [u8]) -> Result<T, CoreError> {
    let (v, rest) = postcard::take_from_bytes(bytes).map_err(|e| record_err(what, e))?;
    if !rest.is_empty() {
        return Err(record_err(what, "trailing bytes"));
    }
    Ok(v)
}

/// Version `tag` + `value` as postcard bytes, in an exact-size zeroizing
/// buffer.
pub(crate) fn encode_tagged<T: Serialize>(
    what: &str,
    tag: u8,
    value: &T,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    struct Tagged<'a, T>(u8, &'a T);
    impl<T: Serialize> Serialize for Tagged<'_, T> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_newtype_variant("Record", self.0.into(), "V", self.1)
        }
    }
    let v = Tagged(tag, value);
    let encode_err = |e: postcard::Error| CoreError::Storage(format!("{what} record: {e}"));
    let n = postcard::experimental::serialized_size(&v).map_err(encode_err)?;
    let mut out = Zeroizing::new(vec![0u8; n]);
    postcard::to_slice(&v, &mut out).map_err(encode_err)?;
    Ok(out)
}

/// The private serializable mirrors of [`Message`] / [`AttachmentRef`] /
/// [`ContactNames`] / [`GroupInfo`]: the only `Serialize` implementations
/// for them, reachable only through the `encode_*` functions. Field order =
/// the `Deserialize` layout of the real types (pinned by the roundtrip
/// tests).
mod persist {
    use super::{
        Aci, AttachmentRef, ContactNames, Conversation, ConversationKind, Endorsements,
        GroupAuthEntry, GroupInfo, Integrity, MembershipStatus, Message, MessageStatus,
        StoredGroupState, Zeroizing, key64,
    };
    use serde::{Deserialize, Serialize};

    /// `V3` conversation layout (written). Field order = [`ConversationV3`].
    #[derive(Serialize)]
    pub struct ConversationV3Out<'a> {
        id: &'a str,
        kind: ConversationKind,
        title: &'a str,
        last_ts: u64,
        unread: u32,
        auto_keep: bool,
        expire_timer_s: Option<u32>,
        expire_timer_version: u32,
    }

    impl<'a> From<&'a Conversation> for ConversationV3Out<'a> {
        fn from(c: &'a Conversation) -> Self {
            Self {
                id: &c.id,
                kind: c.kind,
                title: &c.title,
                last_ts: c.last_ts,
                unread: c.unread,
                auto_keep: c.auto_keep,
                expire_timer_s: c.expire_timer_s,
                expire_timer_version: c.expire_timer_version,
            }
        }
    }

    /// `V3` conversation layout (read).
    #[derive(Deserialize)]
    pub struct ConversationV3 {
        id: String,
        kind: ConversationKind,
        title: String,
        last_ts: u64,
        unread: u32,
        auto_keep: bool,
        expire_timer_s: Option<u32>,
        expire_timer_version: u32,
    }

    impl From<ConversationV3> for Conversation {
        fn from(c: ConversationV3) -> Self {
            Self {
                id: c.id,
                kind: c.kind,
                title: c.title,
                last_ts: c.last_ts,
                unread: c.unread,
                auto_keep: c.auto_keep,
                expire_timer_s: c.expire_timer_s,
                expire_timer_version: c.expire_timer_version,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            }
        }
    }

    #[derive(Serialize)]
    pub struct MessageV2<'a> {
        id: &'a str,
        conv_id: &'a str,
        sender: &'a str,
        ts: u64,
        body: &'a str,
        outgoing: bool,
        status: MessageStatus,
        received_ts: u64,
        attachments: Vec<AttachmentV2<'a>>,
        expires_in_ms: Option<u64>,
        expires_at: Option<u64>,
    }

    #[derive(Serialize)]
    enum IntegrityV2<'a> {
        EncryptedDigest(&'a [u8]),
        PlaintextHash(&'a [u8]),
    }

    #[derive(Serialize)]
    struct AttachmentV2<'a> {
        cdn_number: u32,
        cdn_id: Option<u64>,
        cdn_key: Option<&'a str>,
        #[serde(serialize_with = "key64::serialize")]
        key: &'a [u8; 64],
        integrity: IntegrityV2<'a>,
        size: u32,
        content_type: &'a str,
        file_name: Option<&'a str>,
        width: u32,
        height: u32,
        blur_hash: Option<&'a str>,
        caption: Option<&'a str>,
        upload_ts: u64,
        flags: u32,
    }

    impl<'a> From<&'a AttachmentRef> for AttachmentV2<'a> {
        fn from(a: &'a AttachmentRef) -> Self {
            Self {
                cdn_number: a.cdn_number,
                cdn_id: a.cdn_id,
                cdn_key: a.cdn_key.as_deref(),
                key: &a.key,
                integrity: match &a.integrity {
                    Integrity::EncryptedDigest(d) => IntegrityV2::EncryptedDigest(d),
                    Integrity::PlaintextHash(h) => IntegrityV2::PlaintextHash(h),
                },
                size: a.size,
                content_type: &a.content_type,
                file_name: a.file_name.as_deref(),
                width: a.width,
                height: a.height,
                blur_hash: a.blur_hash.as_deref(),
                caption: a.caption.as_deref(),
                upload_ts: a.upload_ts,
                flags: a.flags,
            }
        }
    }

    /// An [`AudioMeta`](super::AudioMeta) as written in a `V9` record.
    #[derive(Serialize)]
    pub struct AudioMetaV9<'a> {
        waveform: &'a [u8],
        duration_ms: Option<u32>,
    }

    impl<'a> From<&'a super::AudioMeta> for AudioMetaV9<'a> {
        fn from(m: &'a super::AudioMeta) -> Self {
            Self {
                waveform: &m.waveform,
                duration_ms: m.duration_ms,
            }
        }
    }

    /// A [`CallLine`](super::CallLine) as written in a `V10` record (the
    /// field order of its `Deserialize`).
    #[derive(Serialize)]
    pub struct CallLineV10<'a> {
        call_id: u64,
        group: bool,
        video: bool,
        incoming: bool,
        status: super::CallStatus,
        creator: Option<&'a str>,
    }

    impl<'a> From<&'a super::CallLine> for CallLineV10<'a> {
        fn from(c: &'a super::CallLine) -> Self {
            Self {
                call_id: c.call_id,
                group: c.group,
                video: c.video,
                incoming: c.incoming,
                status: c.status,
                creator: c.creator.as_deref(),
            }
        }
    }

    /// A [`Revision`](super::Revision) as written in a `V5` record.
    #[derive(Serialize)]
    pub struct RevisionV5<'a> {
        ts: u64,
        body: &'a str,
        attachments: Vec<AttachmentV2<'a>>,
    }

    impl<'a> From<&'a super::Revision> for RevisionV5<'a> {
        fn from(r: &'a super::Revision) -> Self {
            Self {
                ts: r.ts,
                body: &r.body,
                attachments: r.attachments.iter().map(Into::into).collect(),
            }
        }
    }

    /// A [`BodyRange`](super::BodyRange) as written in a `V6` record (the
    /// same layout the public type decodes).
    #[derive(Serialize)]
    pub enum RangeV6<'a> {
        Mention {
            start: u32,
            length: u32,
            aci: &'a str,
        },
        Style {
            start: u32,
            length: u32,
            style: super::Style,
        },
    }

    impl<'a> From<&'a super::BodyRange> for RangeV6<'a> {
        fn from(r: &'a super::BodyRange) -> Self {
            match r {
                super::BodyRange::Mention { start, length, aci } => Self::Mention {
                    start: *start,
                    length: *length,
                    aci,
                },
                super::BodyRange::Style {
                    start,
                    length,
                    style,
                } => Self::Style {
                    start: *start,
                    length: *length,
                    style: *style,
                },
            }
        }
    }

    /// A [`Reaction`](super::Reaction) as written in a `V7` record (the same
    /// layout the public type decodes).
    #[derive(Serialize)]
    pub struct ReactionV7<'a> {
        reactor: &'a str,
        emoji: &'a str,
        sent_ts: u64,
    }

    impl<'a> From<&'a super::Reaction> for ReactionV7<'a> {
        fn from(r: &'a super::Reaction) -> Self {
            Self {
                reactor: &r.reactor,
                emoji: &r.emoji,
                sent_ts: r.sent_ts,
            }
        }
    }

    #[derive(Serialize)]
    struct QuotedAttachmentV6<'a> {
        content_type: &'a str,
        file_name: Option<&'a str>,
    }

    /// A [`Quote`](super::Quote) as written in a `V6` record.
    #[derive(Serialize)]
    pub struct QuoteV6<'a> {
        target_ts: u64,
        author: &'a str,
        text: &'a str,
        ranges: Vec<RangeV6<'a>>,
        attachments: Vec<QuotedAttachmentV6<'a>>,
        kind: super::QuoteKind,
        group_id: Option<[u8; 32]>,
        referenced_not_found: bool,
    }

    impl<'a> From<&'a super::Quote> for QuoteV6<'a> {
        fn from(q: &'a super::Quote) -> Self {
            Self {
                target_ts: q.target_ts,
                author: &q.author,
                text: &q.text,
                ranges: q.ranges.iter().map(Into::into).collect(),
                attachments: q
                    .attachments
                    .iter()
                    .map(|a| QuotedAttachmentV6 {
                        content_type: &a.content_type,
                        file_name: a.file_name.as_deref(),
                    })
                    .collect(),
                kind: q.kind,
                group_id: q.group_id,
                referenced_not_found: q.referenced_not_found,
            }
        }
    }

    impl<'a> From<&'a Message> for MessageV2<'a> {
        fn from(m: &'a Message) -> Self {
            Self {
                id: &m.id,
                conv_id: &m.conv_id,
                sender: &m.sender,
                ts: m.ts,
                body: &m.body,
                outgoing: m.outgoing,
                status: m.status,
                received_ts: m.received_ts,
                attachments: m.attachments.iter().map(Into::into).collect(),
                expires_in_ms: m.expires_in_ms,
                expires_at: m.expires_at,
            }
        }
    }

    #[derive(Serialize)]
    pub struct ContactV1<'a> {
        nickname_given: Option<&'a str>,
        nickname_family: Option<&'a str>,
        system_given: Option<&'a str>,
        system_family: Option<&'a str>,
        profile_given: Option<&'a str>,
        profile_family: Option<&'a str>,
        e164: Option<&'a str>,
        profile_key: Option<&'a [u8; 32]>,
    }

    impl<'a> From<&'a ContactNames> for ContactV1<'a> {
        fn from(c: &'a ContactNames) -> Self {
            Self {
                nickname_given: c.nickname_given.as_deref(),
                nickname_family: c.nickname_family.as_deref(),
                system_given: c.system_given.as_deref(),
                system_family: c.system_family.as_deref(),
                profile_given: c.profile_given.as_deref(),
                profile_family: c.profile_family.as_deref(),
                e164: c.e164.as_deref(),
                profile_key: c.profile_key.as_ref(),
            }
        }
    }

    #[derive(Serialize)]
    pub struct GroupAuthEntryV1<'a> {
        redemption_day_secs: u64,
        credential: &'a [u8],
    }

    impl<'a> From<&'a GroupAuthEntry> for GroupAuthEntryV1<'a> {
        fn from(e: &'a GroupAuthEntry) -> Self {
            Self {
                redemption_day_secs: e.redemption_day_secs,
                credential: &e.credential,
            }
        }
    }

    /// `V1` group layout (read only; earlier builds wrote it).
    #[derive(Deserialize)]
    pub struct GroupV1In {
        title: Option<String>,
        master_key: [u8; 32],
    }

    impl Drop for GroupV1In {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.master_key);
        }
    }

    impl From<GroupV1In> for GroupInfo {
        fn from(mut g: GroupV1In) -> Self {
            Self {
                title: g.title.take(),
                master_key: g.master_key,
                state: None,
            }
        }
    }

    /// Our standing, as stored (field order and variants pinned).
    #[derive(Serialize, Deserialize)]
    enum StatusV1 {
        Member { admin: bool },
        Pending,
        NotMember,
    }

    impl From<MembershipStatus> for StatusV1 {
        fn from(s: MembershipStatus) -> Self {
            match s {
                MembershipStatus::Member { admin } => Self::Member { admin },
                MembershipStatus::Pending => Self::Pending,
                MembershipStatus::NotMember => Self::NotMember,
            }
        }
    }

    impl From<StatusV1> for MembershipStatus {
        fn from(s: StatusV1) -> Self {
            match s {
                StatusV1::Member { admin } => Self::Member { admin },
                StatusV1::Pending => Self::Pending,
                StatusV1::NotMember => Self::NotMember,
            }
        }
    }

    fn aci_bytes(aci: &Aci) -> [u8; 16] {
        uuid::Uuid::from(*aci).into_bytes()
    }

    /// `V3` group layout (written). Field order = [`GroupV3In`].
    #[derive(Serialize)]
    pub struct GroupV3<'a> {
        title: Option<&'a str>,
        master_key: &'a [u8; 32],
        state: Option<StateV2<'a>>,
    }

    /// `V3` state: the `V1` state fields, then the avatar path (postcard
    /// adds no framing for a nested struct: the layout is the flat field
    /// list).
    #[derive(Serialize)]
    struct StateV2<'a> {
        base: StateV1<'a>,
        avatar_path: Option<&'a str>,
    }

    #[derive(Serialize)]
    struct StateV1<'a> {
        revision: u32,
        server_title: Option<&'a str>,
        timer_secs: Option<u32>,
        announcements_only: bool,
        terminated: bool,
        members: Vec<([u8; 16], bool)>,
        our_status: StatusV1,
        endorsements: Option<EndorsementsV1<'a>>,
        fetched_at_secs: u64,
        timer_revision: u32,
    }

    #[derive(Serialize)]
    struct EndorsementsV1<'a> {
        expiration_secs: u64,
        per_member: Vec<([u8; 16], &'a [u8])>,
    }

    impl<'a> From<&'a GroupInfo> for GroupV3<'a> {
        fn from(g: &'a GroupInfo) -> Self {
            Self {
                title: g.title.as_deref(),
                master_key: &g.master_key,
                state: g.state.as_ref().map(|s| StateV2 {
                    base: StateV1 {
                        revision: s.revision,
                        server_title: s.server_title.as_deref(),
                        timer_secs: s.timer_secs,
                        announcements_only: s.announcements_only,
                        terminated: s.terminated,
                        members: s
                            .members
                            .iter()
                            .map(|(a, admin)| (aci_bytes(a), *admin))
                            .collect(),
                        our_status: s.our_status.into(),
                        endorsements: s.endorsements.as_ref().map(|e| EndorsementsV1 {
                            expiration_secs: e.expiration_secs,
                            per_member: e
                                .per_member
                                .iter()
                                .map(|(a, b)| (aci_bytes(a), &b[..]))
                                .collect(),
                        }),
                        fetched_at_secs: s.fetched_at_secs,
                        timer_revision: s.timer_revision,
                    },
                    avatar_path: s.avatar_path.as_deref(),
                }),
            }
        }
    }

    /// Bytes that are zeroized on drop, also when decoding fails midway.
    struct SecretBytes(Zeroizing<Vec<u8>>);

    impl<'de> Deserialize<'de> for SecretBytes {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            Vec::<u8>::deserialize(d).map(|v| Self(Zeroizing::new(v)))
        }
    }

    /// `V2` group layout (read only; earlier builds wrote it).
    #[derive(Deserialize)]
    pub struct GroupV2In {
        title: Option<String>,
        master_key: [u8; 32],
        state: Option<StateV1In>,
    }

    impl Drop for GroupV2In {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.master_key);
        }
    }

    #[derive(Deserialize)]
    struct StateV1In {
        revision: u32,
        server_title: Option<String>,
        timer_secs: Option<u32>,
        announcements_only: bool,
        terminated: bool,
        members: Vec<([u8; 16], bool)>,
        our_status: StatusV1,
        endorsements: Option<EndorsementsV1In>,
        fetched_at_secs: u64,
        timer_revision: u32,
    }

    #[derive(Deserialize)]
    struct EndorsementsV1In {
        expiration_secs: u64,
        per_member: Vec<([u8; 16], SecretBytes)>,
    }

    /// `V3` group layout (read). Field order = [`GroupV3`].
    #[derive(Deserialize)]
    pub struct GroupV3In {
        title: Option<String>,
        master_key: [u8; 32],
        state: Option<StateV2In>,
    }

    impl Drop for GroupV3In {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.master_key);
        }
    }

    #[derive(Deserialize)]
    struct StateV2In {
        base: StateV1In,
        avatar_path: Option<String>,
    }

    impl From<GroupV3In> for GroupInfo {
        fn from(mut g: GroupV3In) -> Self {
            Self {
                title: g.title.take(),
                master_key: g.master_key,
                state: g.state.take().map(|s| {
                    let path = s.avatar_path.filter(|p| super::valid_group_avatar(p));
                    stored_state(s.base, path)
                }),
            }
        }
    }

    impl From<GroupV2In> for GroupInfo {
        fn from(mut g: GroupV2In) -> Self {
            Self {
                title: g.title.take(),
                master_key: g.master_key,
                state: g.state.take().map(|s| stored_state(s, None)),
            }
        }
    }

    /// The stored state of a decoded `V1` state with `avatar_path`.
    fn stored_state(s: StateV1In, avatar_path: Option<String>) -> StoredGroupState {
        StoredGroupState {
            revision: s.revision,
            server_title: s.server_title,
            timer_secs: s.timer_secs,
            announcements_only: s.announcements_only,
            terminated: s.terminated,
            members: s
                .members
                .into_iter()
                .map(|(a, admin)| (Aci::from_uuid_bytes(a), admin))
                .collect(),
            our_status: s.our_status.into(),
            endorsements: s.endorsements.map(|e| Endorsements {
                expiration_secs: e.expiration_secs,
                per_member: e
                    .per_member
                    .into_iter()
                    .map(|(a, b)| (Aci::from_uuid_bytes(a), b.0))
                    .collect(),
            }),
            fetched_at_secs: s.fetched_at_secs,
            timer_revision: s.timer_revision,
            avatar_path,
        }
    }
}

/// `V1` message and conversation layouts (M2a .. history import), decode
/// only.
mod v1 {
    use super::{AttachmentRef, ConversationKind, Integrity, MessageStatus, key64};
    use serde::Deserialize;
    use zeroize::Zeroize;

    #[derive(Deserialize)]
    pub struct Conversation {
        id: String,
        kind: ConversationKind,
        title: String,
        last_ts: u64,
        unread: u32,
        auto_keep: bool,
    }

    impl From<Conversation> for super::Conversation {
        fn from(c: Conversation) -> Self {
            Self {
                id: c.id,
                kind: c.kind,
                title: c.title,
                last_ts: c.last_ts,
                unread: c.unread,
                auto_keep: c.auto_keep,
                expire_timer_s: None,
                expire_timer_version: 0,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            }
        }
    }

    #[derive(Deserialize)]
    pub struct Message {
        id: String,
        conv_id: String,
        sender: String,
        ts: u64,
        body: String,
        outgoing: bool,
        status: MessageStatus,
        received_ts: u64,
        attachments: Vec<Attachment>,
    }

    #[derive(Deserialize)]
    struct Attachment {
        cdn_number: u32,
        cdn_id: Option<u64>,
        cdn_key: Option<String>,
        #[serde(deserialize_with = "key64::deserialize")]
        key: [u8; 64],
        digest: Vec<u8>,
        size: u32,
        content_type: String,
        file_name: Option<String>,
        width: u32,
        height: u32,
        blur_hash: Option<String>,
        caption: Option<String>,
        upload_ts: u64,
        flags: u32,
    }

    impl Drop for Attachment {
        fn drop(&mut self) {
            self.key.zeroize();
        }
    }

    impl Attachment {
        /// The current form; `self`'s key copy is zeroized when it drops.
        fn into_ref(mut self) -> AttachmentRef {
            AttachmentRef {
                cdn_number: self.cdn_number,
                cdn_id: self.cdn_id,
                cdn_key: self.cdn_key.take(),
                key: self.key,
                integrity: Integrity::EncryptedDigest(std::mem::take(&mut self.digest)),
                size: self.size,
                content_type: std::mem::take(&mut self.content_type),
                file_name: self.file_name.take(),
                width: self.width,
                height: self.height,
                blur_hash: self.blur_hash.take(),
                caption: self.caption.take(),
                upload_ts: self.upload_ts,
                flags: self.flags,
                audio: None,
            }
        }
    }

    impl From<Message> for super::Message {
        fn from(m: Message) -> Self {
            Self {
                id: m.id,
                conv_id: m.conv_id,
                sender: m.sender,
                ts: m.ts,
                body: m.body,
                outgoing: m.outgoing,
                status: m.status,
                received_ts: m.received_ts,
                attachments: m
                    .attachments
                    .into_iter()
                    .map(Attachment::into_ref)
                    .collect(),
                expires_in_ms: None,
                expires_at: None,
                not_delivered: vec![],
                not_kept: None,
                revisions: vec![],
                edited_at: None,
                index_ts: vec![],
                quote: None,
                ranges: vec![],
                reactions: vec![],
                deleted: false,
                delete_failed: None,
                delivered_some: None,
                call: None,
                edit_failed: None,
            }
        }
    }
}

/// M1 layouts (unversioned structs), decode only.
mod m1 {
    use super::{ConversationKind, MessageStatus};
    use serde::Deserialize;

    #[derive(Deserialize)]
    pub struct Conversation {
        pub id: String,
        pub kind: ConversationKind,
        pub title: String,
        pub last_ts: u64,
        pub unread: u32,
    }

    #[derive(Deserialize)]
    pub struct Message {
        pub id: String,
        pub conv_id: String,
        pub sender: String,
        pub ts: u64,
        pub body: String,
        pub outgoing: bool,
        pub status: MessageStatus,
    }
}

/// A revision list within the `V5` bounds (count, each body and attachment
/// list).
fn revisions_in_bounds(revs: &[Revision]) -> bool {
    revs.len() <= MAX_REVISIONS
        && revs.iter().all(|r| {
            r.body.len() <= crate::receive::MAX_BODY_BYTES
                && r.attachments.len() <= MAX_ATTACHMENTS_PER_MESSAGE
        })
}

/// [`Message::index_ts`]: with the revisions and `edited_at`, at most
/// `MAX_EDIT_INDEX` keys in all, no duplicates, none
/// that is the message's own timestamp, a revision's or `edited_at`.
fn index_ts_valid(m: &Message) -> bool {
    // Every `editidx` key of the message (revisions, `edited_at`,
    // `index_ts`) together stay within the cap.
    m.revisions.len() + usize::from(m.edited_at.is_some()) + m.index_ts.len()
        <= crate::receive::MAX_EDIT_INDEX
        && m.index_ts.iter().enumerate().all(|(i, t)| {
            *t != m.ts
                && Some(*t) != m.edited_at
                && !m.revisions.iter().any(|r| r.ts == *t)
                && !m.index_ts[..i].contains(t)
        })
}

/// The part of a `V5`/`V6` payload after the `V2` message: postcard has no
/// framing, so a struct reads the same bytes as the flat tuple of its fields.
#[derive(Deserialize)]
struct V5Tail {
    not_delivered: Vec<[u8; 16]>,
    not_kept: u8,
    revisions: Vec<Revision>,
    edited_at: Option<u64>,
    deleted: bool,
    index_ts: Vec<u64>,
}

impl V5Tail {
    /// Bounds-check this tail and set its fields on `m`.
    fn apply(self, m: &mut Message) -> Result<(), CoreError> {
        const WHAT: &str = "message";
        if self.not_delivered.len() > MAX_LIST_ENTRIES
            || !revisions_in_bounds(&self.revisions)
            || self.index_ts.len() > crate::receive::MAX_EDIT_INDEX
        {
            return Err(record_err(WHAT, "too many entries"));
        }
        m.not_delivered = self
            .not_delivered
            .into_iter()
            .map(Aci::from_uuid_bytes)
            .collect();
        m.not_kept = NotKept::from_byte(self.not_kept)
            .map_err(|()| record_err(WHAT, "bad not-kept reason"))?;
        m.revisions = self.revisions;
        m.edited_at = self.edited_at;
        m.deleted = self.deleted;
        m.index_ts = self.index_ts;
        Ok(())
    }
}

/// The `V6` invariants between the fields (`V5`'s, plus the quote and the
/// ranges): `edited_at` is set exactly when there are revisions; the quote
/// and the ranges are within their bounds ([`quote_in_bounds`],
/// [`ranges_in_bounds`]); a tombstone (`deleted`) has no body, attachments,
/// revisions, `edited_at`, `not_kept`, quote or ranges. (`not_delivered`
/// stays: it is delivery state, not content.)
fn v6_invariants_hold(m: &Message) -> bool {
    m.edited_at.is_some() == !m.revisions.is_empty()
        && index_ts_valid(m)
        && m.quote.as_ref().is_none_or(quote_in_bounds)
        && ranges_in_bounds(&m.ranges)
        && (!m.deleted
            || (m.index_ts.is_empty()
                && m.body.is_empty()
                && m.attachments.is_empty()
                && m.revisions.is_empty()
                && m.edited_at.is_none()
                && m.not_kept.is_none()
                && m.quote.is_none()
                && m.ranges.is_empty()))
}

/// The `V7` invariants between the fields: `V6`'s, the reactions within
/// their bounds ([`reactions_in_bounds`]), and a tombstone has none.
fn v7_invariants_hold(m: &Message) -> bool {
    v6_invariants_hold(m)
        && reactions_in_bounds(&m.reactions)
        && (!m.deleted || m.reactions.is_empty())
}

/// The `V8` invariants: `V7`'s, each revision's ranges within their bounds,
/// and a failed delete only on our own tombstone.
fn v8_invariants_hold(m: &Message) -> bool {
    v7_invariants_hold(m)
        && m.revisions.iter().all(|r| ranges_in_bounds(&r.ranges))
        && (m.delete_failed.is_none() || (m.deleted && m.outgoing))
        && (m.edit_failed.is_none() || (m.outgoing && !m.deleted && m.edited_at.is_some()))
        && (m.delivered_some.is_none() || m.outgoing)
}

/// Audio metadata as a `V9` record holds it: within bounds, and only on
/// an [`is_audio`] attachment. (A tombstone has no attachments, so none.)
fn audio_meta_valid(a: &AttachmentRef) -> bool {
    a.audio
        .as_ref()
        .is_none_or(|m| m.in_bounds() && is_audio(&a.content_type))
}

/// The `V9` invariants: `V8`'s, and each current attachment's audio
/// metadata valid ([`audio_meta_valid`]). Revisions' audio is not stored.
fn v9_invariants_hold(m: &Message) -> bool {
    v8_invariants_hold(m) && m.attachments.iter().all(audio_meta_valid)
}

/// A call line ([`Message::call`]) as a `V10` record holds it: `m` has no
/// content (an empty body; no attachments, so no audio metadata; no
/// revisions, `edited_at`, `index_ts`, quote, ranges or reactions), is not
/// deleted, not outgoing (the line's own direction is
/// [`CallLine::incoming`]), has no `not_delivered` or `not_kept`, and is
/// `Read` (plan R2: never unread, never in a read receipt or sync). The
/// status fits the kind (direct: `Pending`, `Accepted`, `Missed` or
/// `Declined`; group: any but `Pending`), and a creator (1..=
/// [`MAX_CALL_CREATOR_BYTES`] bytes) is only on an incoming group line.
pub(crate) fn call_line_valid(m: &Message, c: &CallLine) -> bool {
    let status_fits = if c.group {
        c.status != CallStatus::Pending
    } else {
        matches!(
            c.status,
            CallStatus::Pending | CallStatus::Accepted | CallStatus::Missed | CallStatus::Declined
        )
    };
    m.body.is_empty()
        && m.attachments.is_empty()
        && m.revisions.is_empty()
        && m.edited_at.is_none()
        && m.index_ts.is_empty()
        && m.quote.is_none()
        && m.ranges.is_empty()
        && m.reactions.is_empty()
        && !m.deleted
        && !m.outgoing
        && m.not_delivered.is_empty()
        && m.not_kept.is_none()
        && m.status == MessageStatus::Read
        && status_fits
        && c.creator.as_ref().is_none_or(|a| {
            c.group && c.incoming && (1..=MAX_CALL_CREATOR_BYTES).contains(&a.len())
        })
}

/// The `V10` invariants: `V9`'s, and a call line valid
/// ([`call_line_valid`]).
fn v10_invariants_hold(m: &Message) -> bool {
    v9_invariants_hold(m) && m.call.as_ref().is_none_or(|c| call_line_valid(m, c))
}

/// `MessageRecord::V10(m)` as stored bytes (postcard): the `V9` payload
/// (below), then the call line (`Option<`[`CallLine`]`>`: call id, group,
/// video, incoming, status by declaration order, creator).
///
/// The `V9` payload: the `V8` payload
/// (below), then one `Option<AudioMeta>` per current attachment, in order
/// (revisions keep none: their attachments' audio is not written).
///
/// The `V8` payload: the `V7` payload (below), then each revision's body
/// ranges (one list per revision, in order), `delete_failed`,
/// `edit_failed` and `delivered_some`.
///
/// The `V7` payload: the `V2` payload,
/// then `not_delivered` as 16-byte ACIs, then `not_kept`, then the
/// revisions, `edited_at`, `deleted` and `index_ts` (the `V5` tuple), then
/// the quote (`Option`), the body ranges (the `V6` tuple) and the reactions.
/// More than [`MAX_LIST_ENTRIES`] ACIs, or revisions, quote, ranges or
/// reactions out of bounds, is an error.
pub fn encode_message(m: &Message) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if m.not_delivered.len() > MAX_LIST_ENTRIES || !revisions_in_bounds(&m.revisions) {
        return Err(CoreError::Storage(
            "message record: too many entries".into(),
        ));
    }
    if !v10_invariants_hold(m) {
        return Err(CoreError::Storage("message record: inconsistent".into()));
    }
    let call: Option<persist::CallLineV10<'_>> = m.call.as_ref().map(Into::into);
    // Postcard has no tuple framing: the nested tuple is the flat `V9`
    // payload followed by the call line (pinned by the V10 test's bytes).
    encode_tagged("message", V10, &(v9_payload(m), call))
}

/// The `V9` payload of `m` (unchecked; see [`encode_message`]): the `V8`
/// payload, then the audio list. Shared by the writer and the tests' `V9`
/// writer, so the head of a `V10` record is the `V9` layout by
/// construction.
fn v9_payload(m: &Message) -> (V8Out<'_>, Vec<Option<persist::AudioMetaV9<'_>>>) {
    let audio = m
        .attachments
        .iter()
        .map(|a| a.audio.as_ref().map(Into::into))
        .collect();
    (v8_payload(m), audio)
}

/// The `V8` payload of `m` (unchecked; see [`encode_message`]).
type V8Out<'a> = (
    persist::MessageV2<'a>,
    Vec<[u8; 16]>,
    u8,
    Vec<persist::RevisionV5<'a>>,
    Option<u64>,
    bool,
    &'a [u64],
    Option<persist::QuoteV6<'a>>,
    Vec<persist::RangeV6<'a>>,
    Vec<persist::ReactionV7<'a>>,
    Vec<Vec<persist::RangeV6<'a>>>,
    Option<u64>,
    Option<u64>,
    Option<bool>,
);

/// `m` as the `V8` payload tuple: shared by the writer and the tests' `V8`
/// writer, so the head of a `V9` record is the `V8` layout by construction.
fn v8_payload(m: &Message) -> V8Out<'_> {
    (
        persist::MessageV2::from(m),
        m.not_delivered
            .iter()
            .map(|a| uuid::Uuid::from(*a).into_bytes())
            .collect(),
        NotKept::to_byte(m.not_kept),
        m.revisions.iter().map(Into::into).collect(),
        m.edited_at,
        m.deleted,
        &m.index_ts,
        m.quote.as_ref().map(Into::into),
        m.ranges.iter().map(Into::into).collect(),
        m.reactions.iter().map(Into::into).collect(),
        m.revisions
            .iter()
            .map(|r| r.ranges.iter().map(Into::into).collect())
            .collect(),
        m.delete_failed,
        m.edit_failed,
        m.delivered_some,
    )
}

/// `ConversationRecord::V3(c)` as stored bytes (postcard).
pub fn encode_conversation(c: &Conversation) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    encode_tagged("conversation", V3, &persist::ConversationV3Out::from(c))
}

impl MessageRecord {
    /// Decode a stored message record (`V10`; `V9` with no call line; `V8`
    /// with no audio metadata;
    /// `V7` with no revision ranges and no failed delete; `V6` with no
    /// reactions; `V5` with no quote and no ranges; `V4` with no revisions,
    /// not edited and not deleted; `V3` with `not_kept` false;
    /// `V2` with no `not_delivered` either; `V1` and M1 converted, as
    /// `V1`). A `V3`/`V4` list over [`MAX_LIST_ENTRIES`] is an error.
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        const WHAT: &str = "message";
        match record_layout(bytes) {
            Layout::Version(tag @ (V8 | V9 | V10)) => {
                type V8Payload = (
                    Message,
                    V5Tail,
                    Option<Quote>,
                    Vec<BodyRange>,
                    Vec<Reaction>,
                    Vec<Vec<BodyRange>>,
                    Option<u64>,
                    Option<u64>,
                    Option<bool>,
                );
                type V9Payload = (
                    Message,
                    V5Tail,
                    Option<Quote>,
                    Vec<BodyRange>,
                    Vec<Reaction>,
                    Vec<Vec<BodyRange>>,
                    Option<u64>,
                    Option<u64>,
                    Option<bool>,
                    Vec<Option<AudioMeta>>,
                );
                type V10Payload = (
                    Message,
                    V5Tail,
                    Option<Quote>,
                    Vec<BodyRange>,
                    Vec<Reaction>,
                    Vec<Vec<BodyRange>>,
                    Option<u64>,
                    Option<u64>,
                    Option<bool>,
                    Vec<Option<AudioMeta>>,
                    Option<CallLine>,
                );
                let (
                    mut m,
                    v5,
                    quote,
                    ranges,
                    reactions,
                    revision_ranges,
                    delete_failed,
                    edit_failed,
                    delivered_some,
                    audio,
                    call,
                ) = match tag {
                    V10 => exact::<V10Payload>(WHAT, &bytes[1..])?,
                    V9 => {
                        let (m, v5, q, r, re, rr, df, ef, ds, au) =
                            exact::<V9Payload>(WHAT, &bytes[1..])?;
                        (m, v5, q, r, re, rr, df, ef, ds, au, None)
                    }
                    _ => {
                        let (m, v5, q, r, re, rr, df, ef, ds) =
                            exact::<V8Payload>(WHAT, &bytes[1..])?;
                        let none = vec![None; m.attachments.len()];
                        (m, v5, q, r, re, rr, df, ef, ds, none, None)
                    }
                };
                // Bounds before anything is built from the lists.
                if !ranges_in_bounds(&ranges)
                    || !quote.as_ref().is_none_or(quote_in_bounds)
                    || !reactions_in_bounds(&reactions)
                    || revision_ranges.len() != v5.revisions.len()
                    || !revision_ranges.iter().all(|r| ranges_in_bounds(r))
                    || audio.len() != m.attachments.len()
                {
                    return Err(record_err(WHAT, "too many entries"));
                }
                v5.apply(&mut m)?;
                for (r, rr) in m.revisions.iter_mut().zip(revision_ranges) {
                    r.ranges = rr;
                }
                for (a, meta) in m.attachments.iter_mut().zip(audio) {
                    a.audio = meta;
                }
                m.quote = quote;
                m.ranges = ranges;
                m.reactions = reactions;
                m.delete_failed = delete_failed;
                m.edit_failed = edit_failed;
                m.delivered_some = delivered_some;
                m.call = call;
                if !v10_invariants_hold(&m) {
                    return Err(record_err(WHAT, "inconsistent"));
                }
                Ok(match tag {
                    V10 => Self::V10(m),
                    V9 => Self::V9(m),
                    _ => Self::V8(m),
                })
            }
            Layout::Version(V7) => {
                let (mut m, v5, quote, ranges, reactions) = exact::<(
                    Message,
                    V5Tail,
                    Option<Quote>,
                    Vec<BodyRange>,
                    Vec<Reaction>,
                )>(WHAT, &bytes[1..])?;
                // Bounds before anything is built from the lists.
                if !ranges_in_bounds(&ranges)
                    || !quote.as_ref().is_none_or(quote_in_bounds)
                    || !reactions_in_bounds(&reactions)
                {
                    return Err(record_err(WHAT, "too many entries"));
                }
                v5.apply(&mut m)?;
                m.quote = quote;
                m.ranges = ranges;
                m.reactions = reactions;
                if !v7_invariants_hold(&m) {
                    return Err(record_err(WHAT, "inconsistent"));
                }
                Ok(Self::V7(m))
            }
            Layout::Version(V6) => {
                let (mut m, v5, quote, ranges) =
                    exact::<(Message, V5Tail, Option<Quote>, Vec<BodyRange>)>(WHAT, &bytes[1..])?;
                // Bounds before anything is built from the lists.
                if !ranges_in_bounds(&ranges) || !quote.as_ref().is_none_or(quote_in_bounds) {
                    return Err(record_err(WHAT, "too many entries"));
                }
                v5.apply(&mut m)?;
                m.quote = quote;
                m.ranges = ranges;
                if !v6_invariants_hold(&m) {
                    return Err(record_err(WHAT, "inconsistent"));
                }
                Ok(Self::V6(m))
            }
            Layout::Version(V5) => {
                let (mut m, v5) = exact::<(Message, V5Tail)>(WHAT, &bytes[1..])?;
                v5.apply(&mut m)?;
                if !v6_invariants_hold(&m) {
                    return Err(record_err(WHAT, "inconsistent"));
                }
                Ok(Self::V5(m))
            }
            Layout::Version(V4) => {
                let (mut m, nd, not_kept) =
                    exact::<(Message, Vec<[u8; 16]>, u8)>(WHAT, &bytes[1..])?;
                if nd.len() > MAX_LIST_ENTRIES {
                    return Err(record_err(WHAT, "too many entries"));
                }
                m.not_delivered = nd.into_iter().map(Aci::from_uuid_bytes).collect();
                m.not_kept = NotKept::from_byte(not_kept)
                    .map_err(|()| record_err(WHAT, "bad not-kept reason"))?;
                Ok(Self::V4(m))
            }
            Layout::Version(V3) => {
                let (mut m, nd) = exact::<(Message, Vec<[u8; 16]>)>(WHAT, &bytes[1..])?;
                if nd.len() > MAX_LIST_ENTRIES {
                    return Err(record_err(WHAT, "too many entries"));
                }
                m.not_delivered = nd.into_iter().map(Aci::from_uuid_bytes).collect();
                Ok(Self::V3(m))
            }
            Layout::Version(V2) => exact(WHAT, &bytes[1..]).map(Self::V2),
            Layout::Version(V1) => {
                exact::<v1::Message>(WHAT, &bytes[1..]).map(|m| Self::V1(m.into()))
            }
            Layout::Version(tag) => Err(unknown_version(WHAT, tag)),
            Layout::M1 => exact::<m1::Message>(WHAT, bytes).map(|m| {
                Self::V1(Message {
                    received_ts: m.ts,
                    id: m.id,
                    conv_id: m.conv_id,
                    sender: m.sender,
                    ts: m.ts,
                    body: m.body,
                    outgoing: m.outgoing,
                    status: m.status,
                    attachments: vec![],
                    expires_in_ms: None,
                    expires_at: None,
                    not_delivered: vec![],
                    not_kept: None,
                    revisions: vec![],
                    edited_at: None,
                    index_ts: vec![],
                    quote: None,
                    ranges: vec![],
                    reactions: vec![],
                    deleted: false,
                    delete_failed: None,
                    delivered_some: None,
                    call: None,
                    edit_failed: None,
                })
            }),
        }
    }

    /// The message, in the current form.
    pub fn into_message(self) -> Message {
        match self {
            Self::V1(m)
            | Self::V2(m)
            | Self::V3(m)
            | Self::V4(m)
            | Self::V5(m)
            | Self::V6(m)
            | Self::V7(m)
            | Self::V8(m)
            | Self::V9(m)
            | Self::V10(m) => m,
        }
    }
}

impl ConversationRecord {
    /// Decode a stored conversation record (`V3`; `V2` with version 0; `V1`
    /// and M1 converted, as `V1`).
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        const WHAT: &str = "conversation";
        match record_layout(bytes) {
            Layout::Version(V3) => {
                exact::<persist::ConversationV3>(WHAT, &bytes[1..]).map(|c| Self::V3(c.into()))
            }
            // `V2` is `Conversation`'s own serde layout (the version is
            // `serde(skip)`: 0).
            Layout::Version(V2) => exact(WHAT, &bytes[1..]).map(Self::V2),
            Layout::Version(V1) => exact::<v1::Conversation>(WHAT, &bytes[1..])
                .map(|c| Self::V1(Conversation::from(c))),
            Layout::Version(tag) => Err(unknown_version(WHAT, tag)),
            Layout::M1 => exact::<m1::Conversation>(WHAT, bytes).map(|c| {
                Self::V1(Conversation {
                    id: c.id,
                    kind: c.kind,
                    title: c.title,
                    last_ts: c.last_ts,
                    unread: c.unread,
                    auto_keep: false,
                    expire_timer_s: None,
                    expire_timer_version: 0,
                    send_state: None,
                    hidden: None,
                    note_to_self: None,
                    pinned: None,
                })
            }),
        }
    }

    /// The conversation, in the current form.
    pub fn into_conversation(self) -> Conversation {
        match self {
            Self::V1(c) | Self::V2(c) | Self::V3(c) => c,
        }
    }
}

/// Decode a stored message to the current [`Message`].
pub fn decode_message(bytes: &[u8]) -> Result<Message, CoreError> {
    MessageRecord::decode(bytes).map(MessageRecord::into_message)
}

/// Decode a stored conversation to the current [`Conversation`].
pub fn decode_conversation(bytes: &[u8]) -> Result<Conversation, CoreError> {
    ConversationRecord::decode(bytes).map(ConversationRecord::into_conversation)
}

/// The names Signal knows for a contact (`contact` namespace, key = ACI;
/// record `V1`). Titles are computed from it when shown
/// ([`crate::names::display_name`]); nothing here is shown as is.
/// Strings are bounded ([`crate::names::bound`]) by whoever writes them.
///
/// No `Serialize` (only [`encode_contact`]); the profile key is zeroized on
/// drop (same caveats as [`AttachmentRef`]). `Debug` shows only which fields
/// are set (no names, number or key). `Drop` rules out struct-update
/// syntax: start from `default()` and assign.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ContactNames {
    pub nickname_given: Option<String>,
    pub nickname_family: Option<String>,
    pub system_given: Option<String>,
    pub system_family: Option<String>,
    pub profile_given: Option<String>,
    pub profile_family: Option<String>,
    pub e164: Option<String>,
    pub profile_key: Option<[u8; 32]>,
}

impl Drop for ContactNames {
    fn drop(&mut self) {
        if let Some(k) = self.profile_key.as_mut() {
            k.zeroize();
        }
    }
}

/// `Some("<redacted>")` / `None`: whether a field is set, never its value.
fn presence<T>(v: &Option<T>) -> Option<&'static str> {
    v.as_ref().map(|_| "<redacted>")
}

/// Names, phone number and profile key are redacted: only which fields are
/// set shows.
impl fmt::Debug for ContactNames {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContactNames")
            .field("nickname_given", &presence(&self.nickname_given))
            .field("nickname_family", &presence(&self.nickname_family))
            .field("system_given", &presence(&self.system_given))
            .field("system_family", &presence(&self.system_family))
            .field("profile_given", &presence(&self.profile_given))
            .field("profile_family", &presence(&self.profile_family))
            .field("e164", &presence(&self.e164))
            .field("profile_key", &presence(&self.profile_key))
            .finish()
    }
}

/// A group's name and key (`group` namespace, key = the conversation id
/// `g:` + hex(SHA-256(master key)); record `V2`, `V1` still decoded as
/// `state: None`; no legacy layout).
///
/// `title` comes from the archive (or sync); `state` from the storage
/// service ([`crate::groups::refresh`]). The shown title is the server's
/// once fetched ([`crate::names::group_name`]).
///
/// No `Serialize` (only [`encode_group`]); the master key is zeroized on
/// drop (same caveats as [`AttachmentRef`]); key, title and state are
/// redacted in `Debug`. No `PartialEq` outside tests (key and endorsement
/// bytes are never compared in production).
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct GroupInfo {
    pub title: Option<String>,
    pub master_key: [u8; 32],
    pub state: Option<StoredGroupState>,
}

impl Drop for GroupInfo {
    fn drop(&mut self) {
        self.master_key.zeroize();
    }
}

impl fmt::Debug for GroupInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupInfo")
            .field("title", &presence(&self.title))
            .field("master_key", &"<redacted>")
            .field("state", &self.state)
            .finish()
    }
}

/// Longest stored endorsement (a compressed `GroupSendEndorsement` is a few
/// dozen bytes).
pub const MAX_ENDORSEMENT_BYTES: usize = 256;

/// The group state fetched from the storage service, as stored in
/// [`GroupInfo`] (`V3`). Times are Signal server time (seconds), never the
/// browser clock. A `NotMember` state has no members and no endorsements
/// (the chat stays readable).
///
/// Member ids, title, endorsements and the avatar path are redacted in
/// `Debug`; the endorsement bytes are zeroized on drop ([`Endorsements`]).
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct StoredGroupState {
    /// `Group.version` of the fetched state.
    pub revision: u32,
    /// The decrypted server title (bounded, [`crate::names::bound`]).
    pub server_title: Option<String>,
    /// The group's disappearing timer (seconds); `None` = off.
    pub timer_secs: Option<u32>,
    pub announcements_only: bool,
    pub terminated: bool,
    /// Full members (ACI, administrator), in the server's order.
    pub members: Vec<(Aci, bool)>,
    pub our_status: MembershipStatus,
    pub endorsements: Option<Endorsements>,
    /// When it was fetched (server time, seconds).
    pub fetched_at_secs: u64,
    /// The revision whose timer was last applied to the conversation.
    pub timer_revision: u32,
    /// The group avatar's CDN path (`Group.avatarUrl`), only in the
    /// server's format ([`crate::profile::valid_avatar_path`] under
    /// `groups/`); `None`: no avatar, not known (`V2` records), or a
    /// stored path not in that format.
    pub avatar_path: Option<String>,
}

/// Whether `p` is a group avatar path in the server's format.
fn valid_group_avatar(p: &str) -> bool {
    crate::profile::valid_avatar_path(p, crate::groups::state::GROUP_AVATAR_PREFIX)
}

impl StoredGroupState {
    fn in_bounds(&self) -> bool {
        self.members.len() <= MAX_LIST_ENTRIES
            && self.endorsements.as_ref().is_none_or(|e| {
                e.per_member.len() <= MAX_LIST_ENTRIES
                    && e.per_member
                        .iter()
                        .all(|(_, b)| !b.is_empty() && b.len() <= MAX_ENDORSEMENT_BYTES)
            })
    }
}

impl fmt::Debug for StoredGroupState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredGroupState")
            .field("revision", &self.revision)
            .field("server_title", &presence(&self.server_title))
            .field("timer_secs", &self.timer_secs)
            .field("announcements_only", &self.announcements_only)
            .field("terminated", &self.terminated)
            .field(
                "members",
                &format_args!("<{} redacted>", self.members.len()),
            )
            .field("our_status", &self.our_status)
            .field("endorsements", &self.endorsements)
            .field("fetched_at_secs", &self.fetched_at_secs)
            .field("timer_revision", &self.timer_revision)
            .field("avatar_path", &presence(&self.avatar_path))
            .finish()
    }
}

/// `ContactNames` record `V1` as stored bytes (postcard).
pub fn encode_contact(c: &ContactNames) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    encode_tagged("contact", V1, &persist::ContactV1::from(c))
}

/// Decode a stored `contact` value: a `V1` record, or the legacy plain
/// string (M1/M2a), read as the system given name (empty: no name). See the
/// module docs for how the two are told apart.
pub fn decode_contact(bytes: &[u8]) -> Result<ContactNames, CoreError> {
    const WHAT: &str = "contact";
    if let Ok(name) = exact::<String>(WHAT, bytes) {
        let mut c = ContactNames::default();
        c.system_given = Some(name).filter(|n| !n.is_empty());
        return Ok(c);
    }
    match record_layout(bytes) {
        Layout::Version(V1) => exact(WHAT, &bytes[1..]),
        Layout::Version(tag) => Err(unknown_version(WHAT, tag)),
        Layout::M1 => Err(record_err(WHAT, "not a contact record")),
    }
}

/// `GroupInfo` record `V3` as stored bytes (postcard). A state out of
/// bounds (too many members or endorsements, an empty or oversized
/// endorsement, an avatar path not in the server's format) is an error.
pub fn encode_group(g: &GroupInfo) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if g.state.as_ref().is_some_and(|s| {
        !s.in_bounds()
            || s.avatar_path
                .as_deref()
                .is_some_and(|p| !valid_group_avatar(p))
    }) {
        return Err(CoreError::Storage("group record: out of bounds".into()));
    }
    encode_tagged("group", V3, &persist::GroupV3::from(g))
}

/// Decode a stored `group` record (`V3`; `V2` as `avatar_path: None`; `V1`
/// as `state: None`). Trailing bytes, unknown versions and a state out of
/// bounds are errors. A `V3` avatar path not in the server's format reads
/// as `None`, not as an error: a group must never lose sending or refresh
/// over its picture, and the next fetch rewrites the record.
pub fn decode_group(bytes: &[u8]) -> Result<GroupInfo, CoreError> {
    const WHAT: &str = "group";
    let g: GroupInfo = match record_layout(bytes) {
        Layout::Version(V3) => exact::<persist::GroupV3In>(WHAT, &bytes[1..])?.into(),
        Layout::Version(V2) => exact::<persist::GroupV2In>(WHAT, &bytes[1..])?.into(),
        Layout::Version(V1) => exact::<persist::GroupV1In>(WHAT, &bytes[1..])?.into(),
        Layout::Version(tag) => return Err(unknown_version(WHAT, tag)),
        Layout::M1 => return Err(record_err(WHAT, "not a versioned record")),
    };
    if g.state.as_ref().is_some_and(|s| !s.in_bounds()) {
        return Err(record_err(WHAT, "out of bounds"));
    }
    Ok(g)
}

/// The UI theme setting (`settings/theme`, [`ThemeRecord`]). Holds no
/// secret, but like everything persisted it lives only in the vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    /// Followed the operating system in earlier builds. Kept so that such a
    /// stored record still decodes; it reads as [`Self::Dark`] and can no
    /// longer be stored or named by the UI.
    System,
    Light,
    Dark,
}

impl ThemeMode {
    /// The fixed string the UI sees.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }

    /// The mode the UI may choose: `"light"` or `"dark"`; anything else
    /// (including `"system"`) is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "light" => Some(Self::Light),
            "dark" => Some(Self::Dark),
            _ => None,
        }
    }
}

/// The stored theme setting (`settings/theme`). `V1` is postcard
/// discriminant 1 followed by the [`ThemeMode`] discriminant (System 0,
/// Light 1, Dark 2). There is no M1 layout: any first byte other than a
/// known version tag, an unknown mode and trailing bytes are errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThemeRecord {
    V1 { mode: ThemeMode },
}

impl ThemeRecord {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 { mode } = self;
        encode_tagged("theme", V1, mode)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => exact("theme", &bytes[1..]).map(|mode| Self::V1 { mode }),
            Layout::Version(tag) => Err(unknown_version("theme", tag)),
            Layout::M1 => Err(record_err("theme", "not a versioned record")),
        }
    }

    pub fn mode(self) -> ThemeMode {
        let Self::V1 { mode } = self;
        mode
    }
}

/// The stored notifications setting (`settings/notify`). `V1` is postcard
/// discriminant 1 followed by one bool (0 off, 1 on). A missing record means
/// off. There is no M1 layout: any first byte other than a known version
/// tag, a byte that is not a bool and trailing bytes are errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotifyRecord {
    V1 { on: bool },
}

impl NotifyRecord {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 { on } = self;
        encode_tagged("notify", V1, on)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => exact("notify", &bytes[1..]).map(|on| Self::V1 { on }),
            Layout::Version(tag) => Err(unknown_version("notify", tag)),
            Layout::M1 => Err(record_err("notify", "not a versioned record")),
        }
    }

    pub fn on(self) -> bool {
        let Self::V1 { on } = self;
        on
    }
}

/// What a notification shows (`settings/notify-content`,
/// [`NotifyContentRecord`]; Desktop's `NotificationSetting`,
/// `services/notifications.dom.ts` L125-130, without `Off`, which is the
/// separate switch [`NotifyRecord`]). The UI names each by Desktop's stored
/// value ([`Self::as_str`]). Holds no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotifyContent {
    /// "No name or content" (`count`): the fixed text only. The default.
    NoNameOrMessage,
    /// "Name only" (`name`): the sender (and group) as the title.
    NameOnly,
    /// "Name, content, and actions" (`message`): the title and the
    /// message's text by Desktop's rules ([`crate::notify`]).
    NameAndMessage,
}

impl NotifyContent {
    /// Desktop's stored value (`NotificationSetting`): what the UI sees.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NoNameOrMessage => "count",
            Self::NameOnly => "name",
            Self::NameAndMessage => "message",
        }
    }

    /// Exactly `"count"`, `"name"` or `"message"`; anything else is `None`.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "count" => Some(Self::NoNameOrMessage),
            "name" => Some(Self::NameOnly),
            "message" => Some(Self::NameAndMessage),
            _ => None,
        }
    }
}

/// The stored notification content setting (`settings/notify-content`).
/// `V1` is postcard discriminant 1 followed by the [`NotifyContent`]
/// variant index (0, 1 or 2). A missing record means
/// [`NotifyContent::NoNameOrMessage`]. There is no M1 layout: any other
/// first byte, an unknown variant and trailing bytes are errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotifyContentRecord {
    V1 { content: NotifyContent },
}

impl NotifyContentRecord {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 { content } = self;
        encode_tagged("notify content", V1, content)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => {
                exact("notify content", &bytes[1..]).map(|content| Self::V1 { content })
            }
            Layout::Version(tag) => Err(unknown_version("notify content", tag)),
            Layout::M1 => Err(record_err("notify content", "not a versioned record")),
        }
    }

    pub fn content(self) -> NotifyContent {
        let Self::V1 { content } = self;
        content
    }
}

/// Most recent emoji [`EmojiRecord`] keeps: Desktop's reducer keeps 32
/// (`state/ducks/emojis.dom.ts` L76-81) and loads 32
/// (`services/recentEmojisLoader.dom.ts` L10).
pub const MAX_EMOJI_RECENTS: usize = 32;

/// A skin tone (Desktop's `Emoji.SkinTone`, `packages/emoji/src/Emoji.std.ts`
/// L44-51), stored by its index in `SKIN_TONE_ORDER` (L176-183): None, then
/// U+1F3FB..U+1F3FF. Holds no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SkinTone {
    None,
    Type1,
    Type2,
    Type3,
    Type4,
    Type5,
}

impl SkinTone {
    /// The index in Desktop's `SKIN_TONE_ORDER` (0 None .. 5 Type5): what the UI sees.
    pub fn index(self) -> u8 {
        self as u8
    }

    /// 0..=5; anything else is `None`.
    pub fn from_index(i: u8) -> Option<Self> {
        Some(match i {
            0 => Self::None,
            1 => Self::Type1,
            2 => Self::Type2,
            3 => Self::Type3,
            4 => Self::Type4,
            5 => Self::Type5,
            _ => return None,
        })
    }
}

/// The stored emoji settings (`settings/emoji`, signal-facts 6.14):
/// Desktop's default skin tone (`emojiSkinToneDefault`, `None` until one is
/// chosen) and its recent emoji (`recentEmojis`: parents of the table, most
/// recent first, each once, at most [`MAX_EMOJI_RECENTS`]). `V1` is postcard
/// discriminant 1, then `Option<SkinTone>` (0, or 1 and the tone index),
/// then the list (its length, then each string's length and UTF-8 bytes). A
/// missing record means no tone and no recents. There is no M1 layout: any
/// other first byte, a bad tone, a string that is empty, longer than
/// [`MAX_EMOJI_BYTES`] or not UTF-8, a repeat, too many and trailing bytes
/// are errors; a string that is not a parent of [`crate::emoji`]'s table is
/// an error on write and left out on read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EmojiRecord {
    V1 {
        skin_tone: Option<SkinTone>,
        recents: Vec<String>,
    },
}

impl EmojiRecord {
    /// The bounds: at most [`MAX_EMOJI_RECENTS`], each 1..=[`MAX_EMOJI_BYTES`] bytes, each once.
    fn check_bounds(&self) -> Result<(), CoreError> {
        let Self::V1 { recents, .. } = self;
        if recents.len() > MAX_EMOJI_RECENTS {
            return Err(record_err("emoji", "too many recents"));
        }
        for (i, e) in recents.iter().enumerate() {
            if e.is_empty() || e.len() > MAX_EMOJI_BYTES {
                return Err(record_err("emoji", "recent out of bounds"));
            }
            if recents[..i].contains(e) {
                return Err(record_err("emoji", "repeated"));
            }
        }
        Ok(())
    }

    /// Written: within the bounds, and every recent a parent of the table.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        self.check_bounds()?;
        let Self::V1 { skin_tone, recents } = self;
        if recents
            .iter()
            .any(|e| crate::emoji::parent(e) != Some(e.as_str()))
        {
            return Err(record_err("emoji", "not a parent emoji"));
        }
        encode_tagged("emoji", V1, &(skin_tone, recents))
    }

    /// Read strictly within the bounds; a recent that is no parent of the
    /// table (now) is left out, so a record stays readable when the table
    /// changes (as reactions, signal-facts 5.2).
    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut r = match record_layout(bytes) {
            Layout::Version(V1) => exact::<(Option<SkinTone>, Vec<String>)>("emoji", &bytes[1..])
                .map(|(skin_tone, recents)| Self::V1 { skin_tone, recents })?,
            Layout::Version(tag) => return Err(unknown_version("emoji", tag)),
            Layout::M1 => return Err(record_err("emoji", "not a versioned record")),
        };
        r.check_bounds()?;
        let Self::V1 { recents, .. } = &mut r;
        recents.retain(|e| crate::emoji::parent(e) == Some(e.as_str()));
        Ok(r)
    }

    pub fn skin_tone(&self) -> Option<SkinTone> {
        let Self::V1 { skin_tone, .. } = self;
        *skin_tone
    }

    pub fn recents(&self) -> &[String] {
        let Self::V1 { recents, .. } = self;
        recents
    }
}

/// Most read syncs [`ReadSyncQueue`] holds; when full, the oldest are
/// dropped (the phone then starts those timers only when it reads them
/// itself).
pub const MAX_PENDING_READ_SYNCS: usize = 2_000;
/// Longest author service id a [`ReadSyncQueue`] entry may hold (an ACI
/// service id string is 36 characters).
pub const MAX_READ_SYNC_AUTHOR: usize = 64;

/// One read sync still to send to our own devices: the author's ACI service
/// id string and the message's sent timestamp. `Debug` redacts the author.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSyncEntry {
    pub author: String,
    pub ts: u64,
}

impl fmt::Debug for ReadSyncEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadSyncEntry")
            .field("author", &"<redacted>")
            .field("ts", &self.ts)
            .finish()
    }
}

/// Read syncs not yet delivered (`client/read-sync`), oldest first. `V1`
/// is postcard discriminant 1 followed by the entry list. There is no M1
/// layout: any other first byte, an unknown version, trailing bytes, more
/// than [`MAX_PENDING_READ_SYNCS`] entries or an author longer than
/// [`MAX_READ_SYNC_AUTHOR`] are errors.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReadSyncQueue {
    pub entries: Vec<ReadSyncEntry>,
}

impl ReadSyncQueue {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        encode_tagged("read sync", V1, &self.entries)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let entries: Vec<ReadSyncEntry> = match record_layout(bytes) {
            Layout::Version(V1) => exact("read sync", &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version("read sync", tag)),
            Layout::M1 => return Err(record_err("read sync", "not a versioned record")),
        };
        if entries.len() > MAX_PENDING_READ_SYNCS
            || entries
                .iter()
                .any(|e| e.author.is_empty() || e.author.len() > MAX_READ_SYNC_AUTHOR)
        {
            return Err(record_err("read sync", "out of bounds"));
        }
        Ok(Self { entries })
    }

    /// Append `add` (entries already queued are not added twice), then drop
    /// the oldest entries over [`MAX_PENDING_READ_SYNCS`]; returns how many
    /// were dropped. Entries with an empty or too long author are ignored.
    pub fn push(&mut self, add: impl IntoIterator<Item = ReadSyncEntry>) -> usize {
        for e in add {
            if e.author.is_empty() || e.author.len() > MAX_READ_SYNC_AUTHOR {
                continue;
            }
            if !self.entries.contains(&e) {
                self.entries.push(e);
            }
        }
        let over = self.entries.len().saturating_sub(MAX_PENDING_READ_SYNCS);
        self.entries.drain(..over);
        over
    }

    /// Remove every entry in `sent`.
    pub fn remove(&mut self, sent: &[ReadSyncEntry]) {
        self.entries.retain(|e| !sent.contains(e));
    }
}

/// Most group auth credentials a [`GroupAuthRecord`] holds: one per day of
/// the requested range (today .. today + 6 days).
pub const MAX_GROUP_AUTH_ENTRIES: usize = 7;
/// Longest stored group auth credential response (a Zkc
/// `AuthCredentialWithPniResponse` is a few hundred bytes).
pub const MAX_GROUP_AUTH_CREDENTIAL: usize = 2048;
/// Seconds per UTC day: redemption times are day-aligned.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// One verified group auth credential (`GroupAuthRecord`): its redemption
/// day (epoch seconds, UTC-day aligned) and the serialized
/// `AuthCredentialWithPniResponse` it came as. The bytes are zeroized on
/// drop and redacted in `Debug`; no `Serialize` (only
/// [`GroupAuthRecord::encode`]).
/// No `PartialEq` outside tests: credential bytes are never compared in
/// production (that comparison would not be constant-time).
#[derive(Clone, Deserialize)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct GroupAuthEntry {
    pub redemption_day_secs: u64,
    pub credential: Vec<u8>,
}

impl Drop for GroupAuthEntry {
    fn drop(&mut self) {
        self.credential.zeroize();
    }
}

impl fmt::Debug for GroupAuthEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupAuthEntry")
            .field("redemption_day_secs", &self.redemption_day_secs)
            .field("credential", &"<redacted>")
            .finish()
    }
}

/// The verified group auth credentials (namespace `groupauth`, key
/// `current`), by ascending redemption day. `V1` is postcard discriminant 1
/// followed by the entry list. There is no M1 layout: any other first
/// byte, an unknown version, trailing bytes, more than
/// [`MAX_GROUP_AUTH_ENTRIES`] entries, days that are not UTC-day aligned or
/// not strictly ascending, and empty or longer than
/// [`MAX_GROUP_AUTH_CREDENTIAL`] credentials are errors.
#[derive(Clone, Debug, Default)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct GroupAuthRecord {
    pub entries: Vec<GroupAuthEntry>,
}

impl GroupAuthRecord {
    const WHAT: &str = "group auth";

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if !self.in_bounds() {
            return Err(CoreError::Storage(format!(
                "{} record: out of bounds",
                Self::WHAT
            )));
        }
        let v: Vec<persist::GroupAuthEntryV1<'_>> = self.entries.iter().map(Into::into).collect();
        encode_tagged(Self::WHAT, V1, &v)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let entries: Vec<GroupAuthEntry> = match record_layout(bytes) {
            Layout::Version(V1) => exact(Self::WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(Self::WHAT, tag)),
            Layout::M1 => return Err(record_err(Self::WHAT, "not a versioned record")),
        };
        let r = Self { entries };
        if !r.in_bounds() {
            return Err(record_err(Self::WHAT, "out of bounds"));
        }
        Ok(r)
    }

    fn in_bounds(&self) -> bool {
        self.entries.len() <= MAX_GROUP_AUTH_ENTRIES
            && self.entries.iter().all(|e| {
                e.redemption_day_secs % SECONDS_PER_DAY == 0
                    && !e.credential.is_empty()
                    && e.credential.len() <= MAX_GROUP_AUTH_CREDENTIAL
            })
            && self
                .entries
                .windows(2)
                .all(|w| w[0].redemption_day_secs < w[1].redemption_day_secs)
    }

    /// The entry for the UTC day starting at `day_secs`, if any.
    pub fn for_day(&self, day_secs: u64) -> Option<&GroupAuthEntry> {
        self.entries
            .iter()
            .find(|e| e.redemption_day_secs == day_secs)
    }
}

/// Longest stored sender certificate (a serialized libsignal
/// `SenderCertificate` with its embedded server certificate is a few
/// hundred bytes).
pub const MAX_SENDER_CERTIFICATE: usize = 4096;

/// Our verified sender certificate (namespace `sendercert`, key `current`):
/// the serialized `SenderCertificate` as the server sent it. `V1` is
/// postcard discriminant 1 followed by the bytes (length varint + bytes).
/// There is no M1 layout: any other first byte, an unknown version,
/// trailing bytes and empty or longer than [`MAX_SENDER_CERTIFICATE`]
/// certificates are errors. The bytes are zeroized on drop and redacted in
/// `Debug`; no `Serialize` (only [`SenderCertRecord::encode`]). The record
/// is only a cache: its certificate is verified again on every use.
/// No `PartialEq` outside tests (no non-constant-time comparison of the
/// bytes in production).
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct SenderCertRecord {
    pub certificate: Vec<u8>,
}

impl Drop for SenderCertRecord {
    fn drop(&mut self) {
        self.certificate.zeroize();
    }
}

impl fmt::Debug for SenderCertRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SenderCertRecord")
            .field("certificate", &"<redacted>")
            .finish()
    }
}

impl SenderCertRecord {
    const WHAT: &str = "sender certificate";

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if !self.in_bounds() {
            return Err(CoreError::Storage(format!(
                "{} record: out of bounds",
                Self::WHAT
            )));
        }
        encode_tagged(Self::WHAT, V1, &self.certificate.as_slice())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let certificate: Vec<u8> = match record_layout(bytes) {
            Layout::Version(V1) => exact(Self::WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(Self::WHAT, tag)),
            Layout::M1 => return Err(record_err(Self::WHAT, "not a versioned record")),
        };
        let r = Self { certificate };
        if !r.in_bounds() {
            return Err(record_err(Self::WHAT, "out of bounds"));
        }
        Ok(r)
    }

    fn in_bounds(&self) -> bool {
        !self.certificate.is_empty() && self.certificate.len() <= MAX_SENDER_CERTIFICATE
    }
}

/// The call index (plan R7): key [`call_index_key`] (conversation id,
/// call id), value a [`CallIndexRecord`].
pub(crate) const NS_CALLIDX: &str = "callidx";

/// Longest line id a [`CallIndexRecord`] names (ours are `<aci>.<ts>`, as
/// a reply may name, `client::MAX_REPLY_ID`).
pub const MAX_CALL_LINE_ID: usize = 128;

/// The [`NS_CALLIDX`] key of call `call_id` in conversation `conv_id`:
/// `<conv id>/<call id in decimal>`.
pub(crate) fn call_index_key(conv_id: &str, call_id: u64) -> String {
    format!("{conv_id}/{call_id}")
}

/// Days a [`CallIndexRecord::Tombstone`] is kept after its deletion's day:
/// Signal's server retention for queued messages (owner ruling, Task 4),
/// after which no older sync about the call can still arrive.
pub const TOMBSTONE_DAYS: u32 = 45;

/// The last expiry day a tombstone may name (9999-12-31, days since the
/// Unix epoch).
pub const MAX_TOMBSTONE_DAY: u32 = 2_932_896;

const DAY_MS: u64 = 86_400_000;

/// One call of a conversation in the call index (namespace
/// [`NS_CALLIDX`], key [`call_index_key`]: the conversation and the call
/// id). Exactly one of two fixed shapes:
/// - [`Self::Line`]: the id of the call's call-history line (a
///   [`Message`] with [`Message::call`], 1..=[`MAX_CALL_LINE_ID`] bytes)
///   and the call-history timestamp (ms; it can move earlier, while the
///   line's own `ts` and id never change: plan R7). It goes with its line
///   (every removal, `expiry::remove`).
/// - [`Self::Tombstone`]: the call was deleted from our phone (a
///   `CallEvent` DELETE or a `CallLogEvent` CLEAR, plan R4): no later
///   event recreates it until it expires. It holds nothing but its key
///   and its expiry day (days since the Unix epoch, server time:
///   the deletion's day + [`TOMBSTONE_DAYS`], 1..=[`MAX_TOMBSTONE_DAY`]);
///   never the call's time. Only a real server time dates it (an
///   envelope without a server timestamp writes none). The sweep removes
///   it once that day is over ([`Self::tombstone_expired`]; looked at once
///   per server day).
///
/// Both are version `V1`: postcard discriminant 1 followed by
/// `(Option<line id>, u64, deleted (bool byte 0/1))`, a line as
/// `(Some(id), ts, false)`, a tombstone as exactly `(None, expiry day,
/// true)`. There is no M1 layout: any other first byte, an unknown
/// version, trailing bytes, a line id or day out of bounds and any other
/// combination are errors. `Debug` redacts the line id and the day.
#[derive(Clone, PartialEq, Eq)]
pub enum CallIndexRecord {
    Line { line_id: String, ts: u64 },
    Tombstone { expires_day: u32 },
}

impl fmt::Debug for CallIndexRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line { ts, .. } => f
                .debug_struct("CallIndexRecord::Line")
                .field("line_id", &"<redacted>")
                .field("ts", ts)
                .finish(),
            Self::Tombstone { .. } => f.write_str("CallIndexRecord::Tombstone"),
        }
    }
}

impl CallIndexRecord {
    const WHAT: &str = "call index";

    /// The tombstone of a call deleted at server time `deleted_ms`
    /// (expiring [`TOMBSTONE_DAYS`] after its day). `None` without a time
    /// (0) or past [`MAX_TOMBSTONE_DAY`].
    pub fn tombstone_for(deleted_ms: u64) -> Option<Self> {
        if deleted_ms == 0 {
            return None;
        }
        let day = u32::try_from(deleted_ms / DAY_MS)
            .ok()?
            .checked_add(TOMBSTONE_DAYS)?;
        (day <= MAX_TOMBSTONE_DAY).then_some(Self::Tombstone { expires_day: day })
    }

    /// Whether this is a tombstone whose expiry day is over at server time
    /// `now_ms` (so it was kept at least [`TOMBSTONE_DAYS`] days).
    pub fn tombstone_expired(&self, now_ms: u64) -> bool {
        matches!(self, Self::Tombstone { expires_day } if now_ms / DAY_MS > u64::from(*expires_day))
    }

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let wire = match self {
            Self::Line { line_id, ts } if line_id_in_bounds(line_id) => {
                (Some(line_id.as_str()), *ts, false)
            }
            Self::Tombstone { expires_day } if tombstone_day_in_bounds(*expires_day) => {
                (None, u64::from(*expires_day), true)
            }
            _ => {
                return Err(CoreError::Storage(format!(
                    "{} record: out of bounds",
                    Self::WHAT
                )));
            }
        };
        encode_tagged(Self::WHAT, V1, &wire)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let wire: (Option<String>, u64, bool) = match record_layout(bytes) {
            Layout::Version(V1) => exact(Self::WHAT, &bytes[1..])?,
            Layout::Version(tag) => return Err(unknown_version(Self::WHAT, tag)),
            Layout::M1 => return Err(record_err(Self::WHAT, "not a versioned record")),
        };
        match wire {
            (Some(line_id), ts, false) if line_id_in_bounds(&line_id) => {
                Ok(Self::Line { line_id, ts })
            }
            (None, day, true) => match u32::try_from(day) {
                Ok(d) if tombstone_day_in_bounds(d) => Ok(Self::Tombstone { expires_day: d }),
                _ => Err(record_err(Self::WHAT, "out of bounds")),
            },
            _ => Err(record_err(Self::WHAT, "out of bounds")),
        }
    }
}

fn tombstone_day_in_bounds(day: u32) -> bool {
    (1..=MAX_TOMBSTONE_DAY).contains(&day)
}

/// Whether `id` fits a [`CallIndexRecord::Line`] (1..=[`MAX_CALL_LINE_ID`]
/// bytes).
fn line_id_in_bounds(id: &str) -> bool {
    (1..=MAX_CALL_LINE_ID).contains(&id.len())
}

/// Most devices per member a [`GroupSenderKeyRecord`] lists as holders.
pub const MAX_SENDER_KEY_DEVICES: usize = 128;
/// Highest valid device id (libsignal `DeviceId`: 1..=127).
pub const MAX_DEVICE_ID: u32 = 127;

/// Our sender key state for one group (namespace `groupsk`, key = the
/// conversation id `g:<hex>`): the group's distribution id (a random v4
/// UUID, kept across rotations), when the current key was created (server
/// time, seconds), the key epoch (changes on every rotation), the members
/// at our last send to the group (plus members that left since, until the
/// next rotation), and the member devices (ACI, device ids) that received
/// the current key.
///
/// `V1` is postcard discriminant 1 followed by `(distribution id bytes,
/// created_at_secs, key_epoch, rotate_pending (bool byte 0/1), [member
/// ACI bytes], [(holder ACI bytes, [device id])])`.
/// There is no M1 layout: any other first byte, an unknown version,
/// trailing bytes, a distribution id that is not a v4 UUID, more than
/// [`MAX_LIST_ENTRIES`] members or holders, duplicate members, holders or
/// devices, a holder that is not in the members, a holder with no or more
/// than [`MAX_SENDER_KEY_DEVICES`] devices and device ids outside
/// `1..=`[`MAX_DEVICE_ID`] are errors.
///
/// Member ids and the distribution id are redacted in `Debug`; the
/// distribution id is zeroized on drop. No `Serialize` (only
/// [`GroupSenderKeyRecord::encode`]); no `PartialEq` outside tests.
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct GroupSenderKeyRecord {
    pub distribution_id: [u8; 16],
    pub created_at_secs: u64,
    pub key_epoch: u64,
    /// The members could not all be listed (departed + current over the
    /// bound): the next send resets the key regardless.
    pub rotate_pending: bool,
    pub members_at_last_send: Vec<Aci>,
    pub holders: Vec<(Aci, Vec<u32>)>,
}

impl Drop for GroupSenderKeyRecord {
    fn drop(&mut self) {
        self.distribution_id.zeroize();
    }
}

impl fmt::Debug for GroupSenderKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupSenderKeyRecord")
            .field("distribution_id", &"<redacted>")
            .field("created_at_secs", &self.created_at_secs)
            .field("key_epoch", &self.key_epoch)
            .field("rotate_pending", &self.rotate_pending)
            .field(
                "members_at_last_send",
                &format_args!("<{} redacted>", self.members_at_last_send.len()),
            )
            .field(
                "holders",
                &format_args!("<{} redacted>", self.holders.len()),
            )
            .finish()
    }
}

type GroupSenderKeyV1In = (
    [u8; 16],
    u64,
    u64,
    bool,
    Vec<[u8; 16]>,
    Vec<([u8; 16], Vec<u32>)>,
);

impl GroupSenderKeyRecord {
    const WHAT: &str = "group sender key";

    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if !self.in_bounds() {
            return Err(CoreError::Storage(format!(
                "{} record: out of bounds",
                Self::WHAT
            )));
        }
        let aci = |a: &Aci| uuid::Uuid::from(*a).into_bytes();
        let members: Vec<[u8; 16]> = self.members_at_last_send.iter().map(aci).collect();
        let holders: Vec<([u8; 16], &[u32])> = self
            .holders
            .iter()
            .map(|(a, d)| (aci(a), d.as_slice()))
            .collect();
        let v = (
            &self.distribution_id,
            self.created_at_secs,
            self.key_epoch,
            self.rotate_pending,
            members,
            holders,
        );
        encode_tagged(Self::WHAT, V1, &v)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        let (mut distribution_id, created_at_secs, key_epoch, rotate_pending, members, holders): GroupSenderKeyV1In =
            match record_layout(bytes) {
                Layout::Version(V1) => exact(Self::WHAT, &bytes[1..])?,
                Layout::Version(tag) => return Err(unknown_version(Self::WHAT, tag)),
                Layout::M1 => return Err(record_err(Self::WHAT, "not a versioned record")),
            };
        let r = Self {
            distribution_id,
            created_at_secs,
            key_epoch,
            rotate_pending,
            members_at_last_send: members.into_iter().map(Aci::from_uuid_bytes).collect(),
            holders: holders
                .into_iter()
                .map(|(a, d)| (Aci::from_uuid_bytes(a), d))
                .collect(),
        };
        distribution_id.zeroize();
        if !r.in_bounds() {
            return Err(record_err(Self::WHAT, "out of bounds"));
        }
        Ok(r)
    }

    fn in_bounds(&self) -> bool {
        use std::collections::HashSet;
        let id = &self.distribution_id;
        let v4 = id[6] >> 4 == 4 && id[8] & 0xC0 == 0x80;
        if !v4
            || self.members_at_last_send.len() > MAX_LIST_ENTRIES
            || self.holders.len() > MAX_LIST_ENTRIES
        {
            return false;
        }
        let members: HashSet<&Aci> = self.members_at_last_send.iter().collect();
        if members.len() != self.members_at_last_send.len() {
            return false;
        }
        let mut seen = HashSet::with_capacity(self.holders.len());
        self.holders.iter().all(|(aci, devices)| {
            let mut ids = HashSet::with_capacity(devices.len());
            members.contains(aci)
                && seen.insert(aci)
                && !devices.is_empty()
                && devices.len() <= MAX_SENDER_KEY_DEVICES
                && devices
                    .iter()
                    .all(|&d| (1..=MAX_DEVICE_ID).contains(&d) && ids.insert(d))
        })
    }
}

/// What a ringing call shows ([`Event::CallRinging`], signal-facts §12):
/// fixed fields only, never a call id, ring id or ACI. `kind` is `"audio"`,
/// `"video"` or `"group"`. For a group ring, the ringer's display name,
/// the first two other members' names in member order (not the ringer, not
/// us; [`crate::names::member_name`]) and how many other members there are
/// in all (Desktop `IncomingCallBar` `GroupCallMessage` L105-200); empty
/// for a 1:1 call (the UI shows the chat's title). `Debug` redacts the
/// names.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RingView {
    pub kind: String,
    pub ringer_name: Option<String>,
    pub others: Vec<String>,
    pub others_count: u32,
}

impl fmt::Debug for RingView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RingView")
            .field("kind", &self.kind)
            .field("ringer_name", &presence(&self.ringer_name))
            .field("others", &self.others.len())
            .field("others_count", &self.others_count)
            .finish()
    }
}

/// [`Event::Typing`]: `sender` (a canonical ACI; equal to `conv_id` in a
/// direct chat) started (`on`) or stopped typing in conversation
/// `conv_id`. Serialized flat into the event (`convId`, `sender`, `on`);
/// `Debug` prints `on` only.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TypingChange {
    pub conv_id: String,
    pub sender: String,
    pub on: bool,
}

impl fmt::Debug for TypingChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TypingChange")
            .field("on", &self.on)
            .finish_non_exhaustive()
    }
}

/// What the receive pipeline reports to the UI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Event {
    ConversationUpdated {
        conversation: Conversation,
    },
    MessageAdded {
        message: MessageView,
    },
    MessageUpdated {
        message: MessageView,
    },
    /// A message was deleted (its disappearing timer ran out); it is gone
    /// from the vault with its attachments' kept media.
    MessageRemoved {
        conv_id: String,
        message_id: String,
    },
    /// A sender's displayed name changed while group `conv_id` is the open
    /// chat: its messages' sender names are stale and should be reloaded.
    SenderNamesChanged {
        conv_id: String,
    },
    /// A contact's identity key changed (safety number change).
    IdentityChanged {
        conv_id: String,
    },
    /// An envelope could not be decrypted or was invalid; nothing was stored.
    /// `sender` is the service id when known (absent for sealed sender).
    DecryptionError {
        sender: Option<String>,
    },
    /// The server rejected our credentials; the local store was wiped.
    Unlinked,
    /// The auto-keep queue dropped an attachment because the kept media
    /// reached their cap (once per session).
    KeepCapReached,
    /// Progress of the link-and-sync history transfer. `detail` is only ever
    /// one of the fixed [`HistoryDetail`] codes, never content. `done` /
    /// `total` by phase: waiting 0 / the longest wait (ms); downloading the
    /// bytes received / 0 while it runs (then the archive size twice);
    /// importing and done the messages / messages + skipped items. `older`
    /// (done only): chat items of any kind (also ones that would otherwise
    /// count as unsupported or invalid) sent before the chosen window's
    /// cutoff, not imported and not in `total`; the key is present only
    /// when > 0.
    HistoryProgress {
        phase: HistoryPhase,
        done: u64,
        total: u64,
        #[serde(skip_serializing_if = "is_zero")]
        older: u64,
        detail: Option<HistoryDetail>,
    },
    /// A history import batch was committed and changed these conversations
    /// (each also reported by a [`Event::ConversationUpdated`] just before):
    /// a view showing one of them reloads its messages.
    HistoryImported {
        conv_ids: Vec<String>,
    },
    /// Progress of the one-time media index backfill run by
    /// `Client::media_backlog` (counts only).
    MediaBackfillProgress {
        conversations_done: u64,
        conversations_total: u64,
        messages_done: u64,
    },
    /// Progress of the bulk media load (`Client::load_media`): attachments
    /// done (kept or failed) of `total`, their declared bytes, and how many
    /// failed so far.
    MediaLoadProgress {
        done: u32,
        total: u32,
        bytes_done: u64,
        bytes_total: u64,
        failed: u32,
    },
    /// The bulk media load finished (its job is deleted): `kept` attachments
    /// are in the vault (also those that already were), `failed` could not
    /// be loaded (expired, gone, damaged, over the cap, deleted meanwhile).
    MediaLoadDone {
        kept: u32,
        failed: u32,
    },
    /// The picture the core serves for conversation `conv_id` changed (a
    /// new picture, or none any more): the UI asks for it again
    /// (`Client::get_pictures`). Carries no bytes (ruling P1).
    PictureUpdated {
        conv_id: String,
    },
    /// A typer started or stopped ([`TypingChange`], [`crate::typing`]).
    /// Memory only: never stored, never notifies. `Debug` shows no id.
    Typing(TypingChange),
    /// A call rings in `conv_id` (signal-facts §12): emitted after the
    /// commit of the batch that recorded its line. Memory only; the ring
    /// ends with [`Event::CallRingEnded`].
    CallRinging {
        conv_id: String,
        ring: RingView,
    },
    /// The ring in `conv_id` ended (answered or declined elsewhere, hung
    /// up, timed out, blocked, or the connection ended).
    CallRingEnded {
        conv_id: String,
    },
    /// Someone else added a reaction to our outgoing message in `conv_id`
    /// (facts 5.11: live, or held and replayed in this session; never a
    /// removal, our own, a sync transcript or the history import), after
    /// the commit that stored it. Content-free: the UI shows the same fixed
    /// notification as for a new message. `keys` (core only, never
    /// serialized) lets a later event of the same receive batch take it
    /// back ([`crate::receive::drop_taken_back`]).
    ReactionNotify {
        conv_id: String,
        /// The message reacted to (the newest of `keys`): the worker asks
        /// the core for the notification's text by it
        /// ([`crate::client::Client::notification_text`]). An id the UI
        /// already has; never the reactor.
        message_id: String,
        #[serde(skip)]
        keys: NotifyKeys,
    },
    /// Core only, never emitted (dropped by
    /// [`crate::receive::drop_taken_back`] and by the client's `emit`): these
    /// reactors' reactions to our messages were removed, so an earlier
    /// [`Event::ReactionNotify`] of the same batch for them is taken back
    /// (Desktop `notificationService.removeBy`).
    #[serde(skip)]
    ReactionTakenBack {
        keys: NotifyKeys,
    },
}

/// The (message id, reactor ACI) pairs a reaction notification stands for.
/// Core only: never serialized, redacted in `Debug`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct NotifyKeys(pub Vec<(String, String)>);

impl fmt::Debug for NotifyKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} redacted>", self.0.len())
    }
}

/// Phase of the history transfer ([`Event::HistoryProgress`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HistoryPhase {
    Waiting,
    Downloading,
    Verifying,
    Importing,
    Done,
    Failed,
}

/// Why the history transfer ended without an import (the fixed codes the
/// UI sees).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryDetail {
    /// No archive: 404, `CONTINUE_WITHOUT_UPLOAD`, the wait ran out, or the
    /// phone sent no transfer key.
    NoHistory,
    /// The phone asked to link again (`RELINK_REQUESTED`).
    Relink,
    /// The archive is no longer on the CDN (transit expiry).
    Expired,
    /// The archive failed its MAC or bounds check.
    Unverified,
    /// The archive is over the size this browser takes
    /// ([`crate::backup::MAX_ARCHIVE_BYTES`]); refused before its body.
    TooLarge,
    /// The archive's frame stream broke (past its MAC) after part of it was
    /// imported: what was imported stays, the rest could not be read.
    Partial,
}

/// One [`Event::HistoryProgress`] (also kept as [`HistoryStatus::progress`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct HistoryProgress {
    pub phase: HistoryPhase,
    pub done: u64,
    pub total: u64,
    /// See [`Event::HistoryProgress`] (serialized only when > 0).
    #[serde(skip_serializing_if = "is_zero")]
    pub older: u64,
    pub detail: Option<HistoryDetail>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

impl HistoryProgress {
    pub fn event(self) -> Event {
        Event::HistoryProgress {
            phase: self.phase,
            done: self.done,
            total: self.total,
            older: self.older,
            detail: self.detail,
        }
    }
}

/// What `Client::history_status` reports: whether a transfer job runs now,
/// and the last progress of this session (`None`: nothing happened yet).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct HistoryStatus {
    pub running: bool,
    pub progress: Option<HistoryProgress>,
}

#[cfg(test)]
mod tests {
    /// The `V7` writer (before `V8`): the record as it was written then,
    /// with the same checks. The tests of the older layouts build on it.
    fn encode_v7(m: &Message) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if !v7_invariants_hold(m)
            || m.not_delivered.len() > MAX_LIST_ENTRIES
            || !revisions_in_bounds(&m.revisions)
        {
            return Err(CoreError::Storage("message record: inconsistent".into()));
        }
        let revisions: Vec<persist::RevisionV5<'_>> = m.revisions.iter().map(Into::into).collect();
        let quote: Option<persist::QuoteV6<'_>> = m.quote.as_ref().map(Into::into);
        let ranges: Vec<persist::RangeV6<'_>> = m.ranges.iter().map(Into::into).collect();
        let reactions: Vec<persist::ReactionV7<'_>> = m.reactions.iter().map(Into::into).collect();
        let not_delivered: Vec<[u8; 16]> = m
            .not_delivered
            .iter()
            .map(|a| uuid::Uuid::from(*a).into_bytes())
            .collect();
        encode_tagged(
            "message",
            V7,
            &(
                persist::MessageV2::from(m),
                not_delivered,
                NotKept::to_byte(m.not_kept),
                revisions,
                m.edited_at,
                m.deleted,
                &m.index_ts,
                quote,
                ranges,
                reactions,
            ),
        )
    }

    /// The `V8` writer (before `V9`): the record as it was written then,
    /// with the same checks (audio metadata is not written).
    fn encode_v8(m: &Message) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if !v8_invariants_hold(m)
            || m.not_delivered.len() > MAX_LIST_ENTRIES
            || !revisions_in_bounds(&m.revisions)
        {
            return Err(CoreError::Storage("message record: inconsistent".into()));
        }
        encode_tagged("message", V8, &v8_payload(m))
    }

    /// The `V9` writer (before `V10`): the record as it was written then,
    /// with the same checks (a call line is not written).
    fn encode_v9(m: &Message) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        if !v9_invariants_hold(m)
            || m.call.is_some()
            || m.not_delivered.len() > MAX_LIST_ENTRIES
            || !revisions_in_bounds(&m.revisions)
        {
            return Err(CoreError::Storage("message record: inconsistent".into()));
        }
        encode_tagged("message", V9, &v9_payload(m))
    }

    /// A `V10` record of `m` with no checks at all: forged bytes for the
    /// read-side checks.
    fn encode_v10_unchecked(m: &Message) -> Vec<u8> {
        let call: Option<persist::CallLineV10<'_>> = m.call.as_ref().map(Into::into);
        encode_tagged("message", V10, &(v9_payload(m), call))
            .unwrap()
            .to_vec()
    }

    use super::*;
    use base64::Engine as _;
    use serde_json::{Value, json};

    fn jv<T: Serialize>(v: &T) -> Value {
        serde_json::to_value(v).unwrap()
    }

    fn j(e: &Event) -> Value {
        serde_json::to_value(e).unwrap()
    }

    fn attachment(seed: u8) -> AttachmentRef {
        let mut key = [0u8; 64];
        for (i, b) in key.iter_mut().enumerate() {
            *b = seed.wrapping_add(i as u8).wrapping_mul(7) | 1;
        }
        AttachmentRef {
            cdn_number: 3,
            cdn_id: Some(987_654_321),
            cdn_key: Some(format!("cdnkeyvalue{seed}")),
            key,
            integrity: Integrity::EncryptedDigest(vec![seed ^ 0x5a; 32]),
            size: 12_345,
            content_type: "image/jpeg".into(),
            file_name: Some("photo.jpg".into()),
            width: 640,
            height: 480,
            blur_hash: Some("LEHV6nWB2yk8".into()),
            caption: Some("look".into()),
            upload_ts: 1_700_000_000_000,
            flags: 4,
            audio: None,
        }
    }

    fn message(attachments: Vec<AttachmentRef>) -> Message {
        Message {
            id: "11111111-2222-4333-8444-555555555555.1700000000000".into(),
            conv_id: "11111111-2222-4333-8444-555555555555".into(),
            sender: "11111111-2222-4333-8444-555555555555".into(),
            ts: 1_700_000_000_000,
            body: "hi".into(),
            outgoing: false,
            status: MessageStatus::Received,
            received_ts: 1_700_000_000_123,
            attachments,
            expires_in_ms: None,
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        }
    }

    #[test]
    fn send_state_precedence() {
        use crate::testutil::sample_group_state;
        assert_eq!(send_state(None), SendState::Loading);
        let mut s = sample_group_state();
        s.our_status = MembershipStatus::Member { admin: false };
        s.announcements_only = false;
        s.terminated = false;
        assert_eq!(send_state(Some(&s)), SendState::Ok);
        s.announcements_only = true;
        assert_eq!(send_state(Some(&s)), SendState::AdminsOnly);
        s.our_status = MembershipStatus::Member { admin: true };
        assert_eq!(send_state(Some(&s)), SendState::Ok);
        s.our_status = MembershipStatus::Pending;
        assert_eq!(send_state(Some(&s)), SendState::Pending);
        s.our_status = MembershipStatus::NotMember;
        assert_eq!(send_state(Some(&s)), SendState::NotMember);
        // Ended wins over everything.
        s.terminated = true;
        assert_eq!(send_state(Some(&s)), SendState::Ended);
        s.our_status = MembershipStatus::Member { admin: false };
        assert_eq!(send_state(Some(&s)), SendState::Ended);
        // Not a member wins over pending's neighbours (announcements).
        s.terminated = false;
        s.our_status = MembershipStatus::NotMember;
        assert_eq!(send_state(Some(&s)), SendState::NotMember);
        s.our_status = MembershipStatus::Pending;
        assert_eq!(send_state(Some(&s)), SendState::Pending);
        let codes: Vec<serde_json::Value> = [
            SendState::Ok,
            SendState::Loading,
            SendState::NotMember,
            SendState::AdminsOnly,
            SendState::Pending,
            SendState::Ended,
        ]
        .iter()
        .map(|s| serde_json::to_value(s).unwrap())
        .collect();
        assert_eq!(
            codes,
            vec![
                json!("ok"),
                json!("loading"),
                json!("not-member"),
                json!("admins-only"),
                json!("pending"),
                json!("ended")
            ]
        );
    }

    #[test]
    fn conversation_json_send_state_only_when_set() {
        let mut c = Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: Some(SendState::AdminsOnly),
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        assert_eq!(jv(&c)["sendState"], json!("admins-only"));
        // Never read back from JSON (display only).
        let back: Conversation = serde_json::from_value(jv(&c)).unwrap();
        assert_eq!(back.send_state, None);
        c.send_state = None;
        assert!(jv(&c).get("sendState").is_none());
        // Not part of any record.
        let mut stored = c.clone();
        stored.send_state = Some(SendState::Ok);
        let decoded = decode_conversation(&encode_conversation(&stored).unwrap()).unwrap();
        assert_eq!(decoded.send_state, None);
    }

    #[test]
    fn sender_name_serializes_only_when_set() {
        let m = Message {
            id: "a.1".into(),
            conv_id: "g:00".into(),
            sender: "a".into(),
            ts: 1,
            body: "hi".into(),
            outgoing: false,
            status: MessageStatus::Received,
            received_ts: 1,
            attachments: vec![],
            expires_in_ms: None,
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        let mut v = MessageView::from(&m);
        assert_eq!(v.sender_name, None);
        assert!(jv(&v).get("senderName").is_none());
        assert!(format!("{v:?}").contains("sender_name: None"));
        v.sender_name = Some("Ann".into());
        assert_eq!(jv(&v)["senderName"], json!("Ann"));
        let dbg = format!("{v:?}");
        assert!(!dbg.contains("Ann"), "{dbg}");
        assert!(dbg.contains("<redacted>"), "{dbg}");
    }

    #[test]
    fn sender_names_changed_event_json() {
        assert_eq!(
            j(&Event::SenderNamesChanged {
                conv_id: "g:00".into()
            }),
            json!({"type": "senderNamesChanged", "convId": "g:00"})
        );
    }

    #[test]
    fn reaction_notify_event_json_is_content_free() {
        assert_eq!(
            j(&Event::ReactionNotify {
                conv_id: "g:00".into(),
                message_id: "a.1".into(),
                keys: NotifyKeys(vec![("a.1".into(), "secret-reactor".into())]),
            }),
            json!({"type": "reactionNotify", "convId": "g:00", "messageId": "a.1"})
        );
        let dbg = format!(
            "{:?}",
            Event::ReactionNotify {
                conv_id: "g:00".into(),
                message_id: "a.1".into(),
                keys: NotifyKeys(vec![("a.1".into(), "secret-reactor".into())]),
            }
        );
        assert!(!dbg.contains("secret-reactor"), "{dbg}");
    }

    #[test]
    fn message_view_not_delivered_count_and_redacted_names() {
        let aci = Aci::from_uuid_bytes([0x42; 16]);
        let m = Message {
            id: "a.1".into(),
            conv_id: "g:00".into(),
            sender: "a".into(),
            ts: 1,
            body: "hi".into(),
            outgoing: true,
            status: MessageStatus::Sent,
            received_ts: 1,
            attachments: vec![],
            expires_in_ms: None,
            expires_at: None,
            not_delivered: vec![aci, aci],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        let mut v = MessageView::from(&m);
        assert_eq!(v.not_delivered, 2);
        assert!(v.not_delivered_names.is_empty());
        v.not_delivered_names = vec!["Secret Name".into(), "Unknown member".into()];
        let out = jv(&v);
        assert_eq!(out["notDelivered"], json!(2));
        assert_eq!(
            out["notDeliveredNames"],
            json!(["Secret Name", "Unknown member"])
        );
        // No ids cross.
        assert!(!out.to_string().contains(&aci.service_id_string()));
        let dbg = format!("{v:?}");
        assert!(!dbg.contains("Secret Name"), "{dbg}");
        assert!(dbg.contains("<2 redacted>"), "{dbg}");
        // Nothing to report: both left out.
        let mut none = m.clone();
        none.not_delivered.clear();
        let out = jv(&MessageView::from(&none));
        assert!(out.get("notDelivered").is_none());
        assert!(out.get("notDeliveredNames").is_none());
    }

    #[test]
    fn events_serialize_with_type_tag_and_camel_case() {
        let message = Message {
            id: "a.1".into(),
            conv_id: "c".into(),
            sender: "a".into(),
            ts: 1,
            body: "hi".into(),
            outgoing: false,
            status: MessageStatus::Received,
            received_ts: 9,
            attachments: vec![],
            expires_in_ms: None,
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        assert_eq!(
            j(&Event::MessageAdded {
                message: MessageView::from(&message)
            }),
            json!({"type": "messageAdded", "message": {"id": "a.1", "convId": "c",
                "sender": "a", "ts": 1, "body": "hi", "outgoing": false, "status": "received",
                "attachments": []}})
        );
        let conversation = Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        assert_eq!(
            j(&Event::ConversationUpdated { conversation }),
            json!({"type": "conversationUpdated", "conversation": {"id": "g:00",
                "kind": "group", "title": "t", "lastTs": 5, "unread": 2, "autoKeep": false,
                "expireTimerS": null}})
        );
        assert_eq!(
            j(&Event::MessageRemoved {
                conv_id: "c".into(),
                message_id: "a.1".into(),
            }),
            json!({"type": "messageRemoved", "convId": "c", "messageId": "a.1"})
        );
        assert_eq!(
            j(&Event::IdentityChanged {
                conv_id: "x".into()
            }),
            json!({"type": "identityChanged", "convId": "x"})
        );
        assert_eq!(
            j(&Event::DecryptionError { sender: None }),
            json!({"type": "decryptionError", "sender": null})
        );
        assert_eq!(j(&Event::Unlinked), json!({"type": "unlinked"}));
        assert_eq!(j(&Event::KeepCapReached), json!({"type": "keepCapReached"}));
        assert_eq!(
            j(&Event::MediaBackfillProgress {
                conversations_done: 1,
                conversations_total: 2,
                messages_done: 3
            }),
            json!({"type": "mediaBackfillProgress", "conversationsDone": 1,
                   "conversationsTotal": 2, "messagesDone": 3})
        );
        assert_eq!(
            j(&Event::MediaLoadProgress {
                done: 1,
                total: 2,
                bytes_done: 3,
                bytes_total: 4,
                failed: 5
            }),
            json!({"type": "mediaLoadProgress", "done": 1, "total": 2,
                   "bytesDone": 3, "bytesTotal": 4, "failed": 5})
        );
        assert_eq!(
            j(&Event::MediaLoadDone { kept: 7, failed: 2 }),
            json!({"type": "mediaLoadDone", "kept": 7, "failed": 2})
        );
        assert_eq!(
            j(&Event::HistoryImported {
                conv_ids: vec!["a".into(), "g:b".into()]
            }),
            json!({"type": "historyImported", "convIds": ["a", "g:b"]})
        );
        assert_eq!(
            j(&Event::HistoryProgress {
                phase: HistoryPhase::Failed,
                done: 1,
                total: 2,
                older: 0,
                detail: Some(HistoryDetail::NoHistory),
            }),
            json!({"type": "historyProgress", "phase": "failed", "done": 1, "total": 2, "detail": "no_history"})
        );
        assert_eq!(
            j(&Event::HistoryProgress {
                phase: HistoryPhase::Done,
                done: 1,
                total: 2,
                older: 7,
                detail: None,
            }),
            json!({"type": "historyProgress", "phase": "done", "done": 1, "total": 2, "older": 7, "detail": null})
        );
        for (d, s) in [
            (HistoryDetail::NoHistory, "no_history"),
            (HistoryDetail::Relink, "relink"),
            (HistoryDetail::Expired, "expired"),
            (HistoryDetail::Unverified, "unverified"),
            (HistoryDetail::TooLarge, "too_large"),
            (HistoryDetail::Partial, "partial"),
        ] {
            assert_eq!(serde_json::to_value(d).unwrap(), json!(s));
        }
        for (p, s) in [
            (HistoryPhase::Waiting, "waiting"),
            (HistoryPhase::Downloading, "downloading"),
            (HistoryPhase::Verifying, "verifying"),
            (HistoryPhase::Importing, "importing"),
            (HistoryPhase::Done, "done"),
            (HistoryPhase::Failed, "failed"),
        ] {
            assert_eq!(serde_json::to_value(p).unwrap(), json!(s));
        }
    }

    #[test]
    fn status_never_moves_backwards() {
        use MessageStatus::*;
        assert!(Sent.is_upgrade(Delivered));
        assert!(Delivered.is_upgrade(Read));
        assert!(Received.is_upgrade(Read));
        assert!(!Read.is_upgrade(Delivered));
        assert!(!Delivered.is_upgrade(Delivered));
    }

    /// Verbatim copies of the M1 (unversioned) records as they were stored.
    mod m1 {
        use super::super::{ConversationKind, MessageStatus};
        use serde::Serialize;

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        pub struct Conversation {
            pub id: String,
            pub kind: ConversationKind,
            pub title: String,
            pub last_ts: u64,
            pub unread: u32,
        }

        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        pub struct Message {
            pub id: String,
            pub conv_id: String,
            pub sender: String,
            pub ts: u64,
            pub body: String,
            pub outgoing: bool,
            pub status: MessageStatus,
        }
    }

    /// Verbatim copy of the `V1` message layout (M2a .. history import).
    mod v1 {
        use super::super::{MessageStatus, key64};
        use serde::Serialize;

        #[derive(Serialize)]
        pub struct Message {
            pub id: String,
            pub conv_id: String,
            pub sender: String,
            pub ts: u64,
            pub body: String,
            pub outgoing: bool,
            pub status: MessageStatus,
            pub received_ts: u64,
            pub attachments: Vec<Attachment>,
        }

        #[derive(Serialize)]
        pub struct Attachment {
            pub cdn_number: u32,
            pub cdn_id: Option<u64>,
            pub cdn_key: Option<String>,
            #[serde(serialize_with = "key64::serialize")]
            pub key: &'static [u8; 64],
            pub digest: Vec<u8>,
            pub size: u32,
            pub content_type: String,
            pub file_name: Option<String>,
            pub width: u32,
            pub height: u32,
            pub blur_hash: Option<String>,
            pub caption: Option<String>,
            pub upload_ts: u64,
            pub flags: u32,
        }
    }

    /// A `V1` record as M2a wrote it: tag 1 + the `V1` fields.
    fn v1_bytes(m: &v1::Message) -> Vec<u8> {
        let mut b = vec![1u8];
        b.extend(postcard::to_allocvec(m).unwrap());
        b
    }

    const V1_KEY: [u8; 64] = [0x33; 64];

    fn v1_message(attachments: Vec<v1::Attachment>) -> v1::Message {
        v1::Message {
            id: "11111111-2222-4333-8444-555555555555.1700000000000".into(),
            conv_id: "11111111-2222-4333-8444-555555555555".into(),
            sender: "11111111-2222-4333-8444-555555555555".into(),
            ts: 1_700_000_000_000,
            body: "old".into(),
            outgoing: false,
            status: MessageStatus::Read,
            received_ts: 1_700_000_000_123,
            attachments,
        }
    }

    fn v1_attachment() -> v1::Attachment {
        v1::Attachment {
            cdn_number: 3,
            cdn_id: None,
            cdn_key: Some("cdnkeyvalue".into()),
            key: &V1_KEY,
            digest: vec![0xd1; 32],
            size: 1000,
            content_type: "image/png".into(),
            file_name: Some("a.png".into()),
            width: 10,
            height: 20,
            blur_hash: None,
            caption: Some("c".into()),
            upload_ts: 5,
            flags: 4,
        }
    }

    #[test]
    fn old_message_record_decodes_without_timers() {
        let bytes = v1_bytes(&v1_message(vec![]));
        let MessageRecord::V1(m) = MessageRecord::decode(&bytes).unwrap() else {
            panic!("a V1 record decodes as V1");
        };
        assert_eq!((m.expires_in_ms, m.expires_at), (None, None));
        assert_eq!(
            (m.body.as_str(), m.status, m.received_ts),
            ("old", MessageStatus::Read, 1_700_000_000_123)
        );
        assert_eq!(decode_message(&bytes).unwrap(), m);
        // Rewriting it gives a V7 record with the same content.
        let again = encode_v7(&m).unwrap();
        assert_eq!(again[0], 7);
        assert_eq!(decode_message(&again).unwrap(), m);
        // Corrupt V1 records still fail.
        assert!(decode_message(&bytes[..bytes.len() - 1]).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_message(&trailing).is_err());
    }

    #[test]
    fn old_attachment_record_decodes_as_encrypted_digest() {
        let bytes = v1_bytes(&v1_message(vec![v1_attachment(), v1_attachment()]));
        let m = decode_message(&bytes).unwrap();
        assert_eq!(m.attachments.len(), 2);
        let a = &m.attachments[0];
        assert_eq!(a.integrity, Integrity::EncryptedDigest(vec![0xd1; 32]));
        assert_eq!(a.key, V1_KEY);
        assert_eq!(
            (
                a.cdn_number,
                a.cdn_key.as_deref(),
                a.size,
                a.content_type.as_str(),
                a.file_name.as_deref(),
                a.caption.as_deref(),
                a.upload_ts,
                a.flags,
                a.width,
                a.height
            ),
            (
                3,
                Some("cdnkeyvalue"),
                1000,
                "image/png",
                Some("a.png"),
                Some("c"),
                5,
                4,
                10,
                20
            )
        );
    }

    #[test]
    fn message_record_roundtrip_with_timers() {
        let mut plain = attachment(7);
        plain.integrity = Integrity::PlaintextHash(vec![0xee; 32]);
        let mut m = message(vec![attachment(6), plain]);
        m.expires_in_ms = Some(86_400_000);
        m.expires_at = Some(1_700_086_400_000);
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(bytes[0], 7, "V7 tag");
        assert_eq!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V7(m.clone())
        );
        // Timer started or not, both directions.
        m.expires_at = None;
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(decode_message(&bytes).unwrap(), m);
        m.expires_in_ms = None;
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(decode_message(&bytes).unwrap(), m);
        let mut cut = bytes.to_vec();
        cut.pop();
        assert!(decode_message(&cut).is_err());
    }

    #[test]
    fn old_message_records_decode() {
        let mut m = message(vec![attachment(3)]);
        m.outgoing = true;
        m.status = MessageStatus::Sent;
        m.expires_in_ms = Some(600_000);
        // A V2 record (before group sends): decodes with no
        // `not_delivered`.
        let v2 = encode_tagged("message", V2, &persist::MessageV2::from(&m)).unwrap();
        assert_eq!(
            MessageRecord::decode(&v2).unwrap(),
            MessageRecord::V2(m.clone())
        );
        // V1 and M1 records too (covered above): `not_delivered` empty.
        assert!(
            decode_message(&v1_bytes(&v1_message(vec![])))
                .unwrap()
                .not_delivered
                .is_empty()
        );

        // V3 = the V2 payload + the list (still decoded, `not_kept`
        // none).
        let a = Aci::from_uuid_bytes([0xa1; 16]);
        let b = Aci::from_uuid_bytes([0xb2; 16]);
        m.not_delivered = vec![a, b];
        let nd: Vec<[u8; 16]> = vec![[0xa1; 16], [0xb2; 16]];
        let v3 = encode_tagged("message", V3, &(persist::MessageV2::from(&m), nd)).unwrap();
        assert_eq!(&v3[1..v2.len()], &v2[1..], "V2 payload first");
        assert_eq!(
            MessageRecord::decode(&v3).unwrap(),
            MessageRecord::V3(m.clone())
        );
        let mut cut = v3.to_vec();
        cut.pop();
        assert!(decode_message(&cut).is_err());
        // V4 = the V3 payload + `not_kept` (no longer written).
        let v4 = v4_bytes(&m);
        assert_eq!(v4[0], 4, "V4 tag");
        assert_eq!(&v4[1..v3.len()], &v3[1..], "V3 payload first");
        assert_eq!(v4.len(), v3.len() + 1);
        assert_eq!(
            MessageRecord::decode(&v4).unwrap(),
            MessageRecord::V4(m.clone())
        );
        assert_eq!(*v4.last().unwrap(), 0);
        for (reason, byte, json) in [(NotKept::Full, 1, "full"), (NotKept::NoCopy, 2, "noCopy")] {
            m.not_kept = Some(reason);
            let b = v4_bytes(&m);
            assert_eq!(*b.last().unwrap(), byte);
            assert_eq!(decode_message(&b).unwrap(), m);
            let view = serde_json::to_value(MessageView::from(&m)).unwrap();
            assert_eq!(view["notKept"], json);
            let mut bad = b.to_vec();
            for wrong in [3u8, 0x80, 0xff] {
                *bad.last_mut().unwrap() = wrong;
                assert!(decode_message(&bad).is_err(), "strict reason {wrong}");
            }
        }
        assert!(format!("{m:?}").contains("not_kept: Some(NoCopy)"));
        m.not_kept = None;
        let view = serde_json::to_value(MessageView::from(&m)).unwrap();
        assert!(view.get("notKept").is_none());
        let v3 = v4;
        let mut cut = v3.to_vec();
        cut.pop();
        assert!(decode_message(&cut).is_err());
        let mut trailing = v3.to_vec();
        trailing.push(0);
        assert!(decode_message(&trailing).is_err());
        // Rewriting a V2 record gives V7 with an empty list.
        let old = decode_message(&v2).unwrap();
        let again = encode_v7(&old).unwrap();
        assert_eq!(again[0], 7);
        assert!(decode_message(&again).unwrap().not_delivered.is_empty());

        // Bounded: at most MAX_LIST_ENTRIES, written or read.
        m.not_delivered = vec![a; MAX_LIST_ENTRIES + 1];
        assert!(encode_v7(&m).is_err());
        let over: Vec<[u8; 16]> = vec![[0xa1; 16]; MAX_LIST_ENTRIES + 1];
        m.not_delivered.clear();
        let big =
            encode_tagged("message", V3, &(persist::MessageV2::from(&m), over.clone())).unwrap();
        assert!(decode_message(&big).is_err());
        let big = encode_tagged("message", V4, &(persist::MessageV2::from(&m), over, 0u8)).unwrap();
        assert!(decode_message(&big).is_err());
        m.not_delivered = vec![a; MAX_LIST_ENTRIES];
        assert_eq!(decode_message(&encode_v7(&m).unwrap()).unwrap(), m);

        // Debug shows a count, never the ids.
        m.not_delivered = vec![a, b];
        let dbg = format!("{m:?}");
        assert!(dbg.contains("not_delivered: <2 redacted>"), "{dbg}");
        assert!(!dbg.contains(&a.service_id_string()), "{dbg}");
    }

    /// `m` as a `V4` record (the version before revisions).
    fn v4_bytes(m: &Message) -> Zeroizing<Vec<u8>> {
        let nd: Vec<[u8; 16]> = m
            .not_delivered
            .iter()
            .map(|a| uuid::Uuid::from(*a).into_bytes())
            .collect();
        encode_tagged(
            "message",
            V4,
            &(
                persist::MessageV2::from(m),
                nd,
                NotKept::to_byte(m.not_kept),
            ),
        )
        .unwrap()
    }

    fn revision(ts: u64, body: &str, attachments: Vec<AttachmentRef>) -> Revision {
        Revision {
            ts,
            body: body.into(),
            attachments,
            ranges: vec![],
        }
    }

    /// The `V5` tuple as stored (after the tag), with the given revisions.
    fn v5_bytes(m: &Message, revs: &[Revision]) -> Zeroizing<Vec<u8>> {
        let revs: Vec<persist::RevisionV5<'_>> = revs.iter().map(Into::into).collect();
        encode_tagged(
            "message",
            V5,
            &(
                persist::MessageV2::from(m),
                Vec::<[u8; 16]>::new(),
                NotKept::to_byte(m.not_kept),
                revs,
                m.edited_at,
                m.deleted,
                &m.index_ts,
            ),
        )
        .unwrap()
    }

    #[test]
    fn v5_roundtrip_with_revisions_and_flags() {
        let mut m = message(vec![attachment(1)]);
        m.body = "third".into();
        m.revisions = vec![
            revision(1_700_000_000_000, "first", vec![attachment(1)]),
            revision(1_700_000_100_000, "second", vec![attachment(1)]),
        ];
        m.edited_at = Some(1_700_000_200_000);
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(bytes[0], 7, "V7 tag");
        assert_eq!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V7(m.clone())
        );
        m.deleted = true;
        m.body.clear();
        m.attachments.clear();
        m.revisions.clear();
        m.edited_at = None;
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(decode_message(&bytes).unwrap(), m);
        // Exactly MAX_REVISIONS is fine.
        m.deleted = false;
        m.revisions = (0..MAX_REVISIONS as u64)
            .map(|i| revision(1_700_000_000_000 + i, "r", vec![]))
            .collect();
        m.edited_at = Some(1_700_000_300_000);
        assert_eq!(decode_message(&encode_v7(&m).unwrap()).unwrap(), m);
        assert_eq!(MAX_REVISIONS, 10, "Desktop MESSAGE_MAX_EDIT_COUNT");
    }

    #[test]
    fn v4_and_older_decode_with_empty_revisions_and_flags_false() {
        let m = message(vec![attachment(2)]);
        let v2 = encode_tagged("message", V2, &persist::MessageV2::from(&m)).unwrap();
        let v3 = encode_tagged(
            "message",
            V3,
            &(persist::MessageV2::from(&m), Vec::<[u8; 16]>::new()),
        )
        .unwrap();
        let v4 = encode_tagged(
            "message",
            V4,
            &(persist::MessageV2::from(&m), Vec::<[u8; 16]>::new(), 0u8),
        )
        .unwrap();
        for bytes in [&v2, &v3, &v4, &v1_bytes(&v1_message(vec![]))] {
            let d = decode_message(bytes).unwrap();
            assert!(d.revisions.is_empty());
            assert_eq!(d.edited_at, None);
            assert!(!d.deleted);
        }
        assert_eq!(
            MessageRecord::decode(&v4).unwrap(),
            MessageRecord::V4(m.clone())
        );
        // Rewriting gives V7.
        assert_eq!(encode_v7(&decode_message(&v4).unwrap()).unwrap()[0], 7);
    }

    #[test]
    fn v5_rejects_more_than_max_revisions() {
        let mut m = message(vec![]);
        let revs: Vec<Revision> = (0..=MAX_REVISIONS as u64)
            .map(|i| revision(1_700_000_000_000 + i, "r", vec![]))
            .collect();
        // Written: an error.
        m.revisions = revs.clone();
        assert!(encode_v7(&m).is_err());
        // Read: an error.
        m.revisions.clear();
        m.edited_at = Some(1_700_000_300_000);
        let bytes = v5_bytes(&m, &revs);
        assert!(decode_message(&bytes).is_err());
        // One fewer decodes.
        let bytes = v5_bytes(&m, &revs[..MAX_REVISIONS]);
        assert_eq!(
            decode_message(&bytes).unwrap().revisions.len(),
            MAX_REVISIONS
        );
        // A revision with too many attachments or too long a body: error.
        let many = vec![attachment(1); MAX_ATTACHMENTS_PER_MESSAGE + 1];
        let bad = [revision(1, "r", many)];
        assert!(decode_message(&v5_bytes(&m, &bad)).is_err());
        m.revisions = bad.to_vec();
        assert!(encode_v7(&m).is_err());
        let long = "x".repeat(crate::receive::MAX_BODY_BYTES + 1);
        let bad = [revision(1, &long, vec![])];
        assert!(decode_message(&v5_bytes(&m, &bad)).is_err());
        m.revisions = bad.to_vec();
        assert!(encode_v7(&m).is_err());
    }

    // ---------------------------------------------------- V6: quote, ranges

    const ACI_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const ACI_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    fn quote(text: &str) -> Quote {
        Quote {
            target_ts: 1_699_999_999_000,
            author: ACI_A.into(),
            text: text.into(),
            ranges: vec![],
            attachments: vec![],
            kind: QuoteKind::Normal,
            group_id: None,
            referenced_not_found: false,
        }
    }

    fn mention(start: u32, length: u32, aci: &str) -> BodyRange {
        BodyRange::Mention {
            start,
            length,
            aci: aci.into(),
        }
    }

    fn style(start: u32, length: u32, style: Style) -> BodyRange {
        BodyRange::Style {
            start,
            length,
            style,
        }
    }

    /// `m` as a `V6` record without any check (to test the read side).
    fn v6_bytes(m: &Message) -> Zeroizing<Vec<u8>> {
        let revs: Vec<persist::RevisionV5<'_>> = m.revisions.iter().map(Into::into).collect();
        let quote: Option<persist::QuoteV6<'_>> = m.quote.as_ref().map(Into::into);
        let ranges: Vec<persist::RangeV6<'_>> = m.ranges.iter().map(Into::into).collect();
        encode_tagged(
            "message",
            V6,
            &(
                persist::MessageV2::from(m),
                Vec::<[u8; 16]>::new(),
                NotKept::to_byte(m.not_kept),
                revs,
                m.edited_at,
                m.deleted,
                &m.index_ts,
                quote,
                ranges,
            ),
        )
        .unwrap()
    }

    fn full_v6_message() -> Message {
        let mut m = message(vec![attachment(1)]);
        m.body = "hi \u{fffc} and \u{fffc} spoiler".into();
        m.ranges = vec![
            mention(3, 1, ACI_A),
            mention(9, 1, ACI_B),
            style(11, 7, Style::Spoiler),
            style(0, 2, Style::Bold),
            style(0, 2, Style::Italic),
            style(0, 2, Style::Strikethrough),
            style(0, 2, Style::Monospace),
        ];
        let mut q = quote("quoted \u{fffc} text");
        q.ranges = vec![mention(7, 1, ACI_B), style(0, 6, Style::Spoiler)];
        q.attachments = vec![QuotedAttachment {
            content_type: "image/png".into(),
            file_name: Some("a.png".into()),
        }];
        m.quote = Some(q);
        m
    }

    #[test]
    fn v6_roundtrip_with_quote_and_ranges() {
        let mut m = full_v6_message();
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(bytes[0], 7, "V7 tag");
        assert_eq!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V7(m.clone())
        );
        // The V5 layout stays: a V6 payload is the V5 tuple plus the quote
        // and the ranges.
        let mut plain = m.clone();
        plain.quote = None;
        plain.ranges.clear();
        let v5 = v5_bytes(&plain, &[]);
        let v6 = encode_v7(&plain).unwrap();
        assert_eq!(&v6[1..=v5.len() - 1], &v5[1..]);
        assert_eq!(
            &v6[v5.len()..],
            &[0u8, 0u8, 0u8],
            "no quote, no ranges, no reactions"
        );
        // Gift badge kind and an absent file name roundtrip too.
        let q = m.quote.as_mut().unwrap();
        q.kind = QuoteKind::GiftBadge;
        q.attachments[0].file_name = None;
        assert_eq!(decode_message(&encode_v7(&m).unwrap()).unwrap(), m);
        // Strict: trailing bytes, a cut record, a bad enum value, a bad
        // `Option` tag.
        let bytes = encode_v7(&m).unwrap();
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(decode_message(&trailing).is_err());
        let mut cut = bytes.to_vec();
        cut.pop();
        assert!(decode_message(&cut).is_err());
        let mut p = plain.clone();
        p.ranges = vec![style(0, 1, Style::Bold)];
        let mut bad = encode_v7(&p).unwrap().to_vec();
        *bad.last_mut().unwrap() = 5; // Style has five variants (0..=4)
        assert!(decode_message(&bad).is_err(), "unknown style");
        let mut bad = encode_v7(&plain).unwrap().to_vec();
        let n = bad.len();
        bad[n - 2] = 2; // Option tag is 0 or 1
        assert!(decode_message(&bad).is_err(), "bad option tag");
    }

    #[test]
    fn v5_and_older_decode_with_no_quote_or_ranges() {
        let m = message(vec![attachment(2)]);
        let v2 = encode_tagged("message", V2, &persist::MessageV2::from(&m)).unwrap();
        let v3 = encode_tagged(
            "message",
            V3,
            &(persist::MessageV2::from(&m), Vec::<[u8; 16]>::new()),
        )
        .unwrap();
        let v4 = v4_bytes(&m);
        let v5 = v5_bytes(&m, &[]);
        for bytes in [&v2, &v3, &v4, &v5, &v1_bytes(&v1_message(vec![]))] {
            let d = decode_message(bytes).unwrap();
            assert_eq!(d.quote, None);
            assert!(d.ranges.is_empty());
        }
        assert_eq!(
            MessageRecord::decode(&v5).unwrap(),
            MessageRecord::V5(m.clone())
        );
        // Rewriting gives V7.
        assert_eq!(encode_v7(&decode_message(&v5).unwrap()).unwrap()[0], 7);
        // V5 stays strict: a V5 payload with the V6 tail is trailing bytes.
        let mut long = v5.to_vec();
        long.extend_from_slice(&[0, 0]);
        assert!(decode_message(&long).is_err());
    }

    #[test]
    fn v6_rejects_out_of_bounds_lists_and_strings() {
        assert_eq!(MAX_RANGES, 250, "Desktop MAX_PER_TYPE, per kind");
        assert_eq!(MAX_QUOTED_ATTACHMENTS, 1);
        // `m` is refused when written and when read.
        let refused = |m: &Message, why: &str| {
            assert!(encode_v7(m).is_err(), "write: {why}");
            assert!(decode_message(&v6_bytes(m)).is_err(), "read: {why}");
        };
        let accepted = |m: &Message, why: &str| {
            assert_eq!(decode_message(&encode_v7(m).unwrap()).unwrap(), *m, "{why}");
            assert_eq!(decode_message(&v6_bytes(m)).unwrap(), *m, "{why}");
        };
        let many = |n: usize, f: fn(u32) -> BodyRange| -> Vec<BodyRange> {
            (0..n as u32).map(f).collect()
        };
        let mentions = |i| mention(i, 1, ACI_A);
        let spoilers = |i| style(i, 1, Style::Spoiler);
        let bolds = |i| style(i, 1, Style::Bold);

        // The range list: at most MAX_RANGES of each kind.
        let mut m = message(vec![]);
        let mut all = many(MAX_RANGES, mentions);
        all.extend(many(MAX_RANGES, spoilers));
        all.extend(many(MAX_RANGES, bolds));
        m.ranges = all;
        accepted(&m, "250 of each of three kinds");
        for f in [mentions, spoilers, bolds] {
            m.ranges = many(MAX_RANGES + 1, f);
            refused(&m, "251 of one kind");
        }
        // The same limits inside the quote.
        let mut m = message(vec![]);
        let mut q = quote("q");
        q.ranges = many(MAX_RANGES, spoilers);
        m.quote = Some(q.clone());
        accepted(&m, "250 quote ranges");
        q.ranges = many(MAX_RANGES + 1, spoilers);
        m.quote = Some(q);
        refused(&m, "251 quote ranges");

        // Strings.
        let mut m = message(vec![]);
        let with = |f: &dyn Fn(&mut Quote)| {
            let mut m = message(vec![]);
            let mut q = quote("q");
            f(&mut q);
            m.quote = Some(q);
            m
        };
        accepted(
            &with(&|q| q.text = "x".repeat(MAX_QUOTE_TEXT)),
            "text at the bound",
        );
        refused(
            &with(&|q| q.text = "x".repeat(MAX_QUOTE_TEXT + 1)),
            "text over the bound",
        );
        // The bound is in bytes: 683 three-byte characters are 2049 bytes.
        refused(
            &with(&|q| q.text = "€".repeat(MAX_QUOTE_TEXT / 3 + 1)),
            "multi-byte text over the bound",
        );
        refused(&with(&|q| q.author = String::new()), "empty author");
        refused(&with(&|q| q.author = "a".repeat(65)), "long author");
        refused(
            &with(&|q| q.ranges = vec![mention(0, 1, &"a".repeat(65))]),
            "long mention aci in the quote",
        );
        let att = |ct: &str, name: Option<&str>| QuotedAttachment {
            content_type: ct.into(),
            file_name: name.map(Into::into),
        };
        accepted(
            &with(&|q| q.attachments = vec![att(&"c".repeat(256), Some(&"f".repeat(256)))]),
            "attachment strings at the bound",
        );
        refused(
            &with(&|q| q.attachments = vec![att(&"c".repeat(257), None)]),
            "long content type",
        );
        refused(
            &with(&|q| q.attachments = vec![att("image/png", Some(&"f".repeat(257)))]),
            "long file name",
        );
        refused(
            &with(&|q| q.attachments = vec![att("a/b", None), att("a/b", None)]),
            "two quoted attachments",
        );
        m.ranges = vec![mention(0, 1, &"a".repeat(65))];
        refused(&m, "long mention aci in the body");
    }

    #[test]
    fn v6_tombstone_has_no_quote_or_ranges() {
        let tomb = || {
            let mut t = message(vec![]);
            t.body.clear();
            t.deleted = true;
            t
        };
        assert_eq!(
            decode_message(&encode_v7(&tomb()).unwrap()).unwrap(),
            tomb()
        );
        let mut with_quote = tomb();
        with_quote.quote = Some(quote("q"));
        let mut with_ranges = tomb();
        with_ranges.ranges = vec![style(0, 1, Style::Spoiler)];
        for t in [&with_quote, &with_ranges] {
            assert!(encode_v7(t).is_err());
            assert!(decode_message(&v6_bytes(t)).is_err());
        }
        // A live message with both is fine (the invariant is the tombstone's).
        let live = full_v6_message();
        assert!(encode_v7(&live).is_ok());
        // The view of a tombstone shows neither, whatever the record holds.
        let mut v = MessageView::from(&with_quote);
        assert!(v.quote.is_none() && v.ranges.is_empty());
        v = MessageView::from(&with_ranges);
        assert!(v.quote.is_none() && v.ranges.is_empty());
    }

    fn range_summary(v: &MessageView) -> Vec<(u32, u32, &'static str)> {
        v.ranges
            .iter()
            .map(|r| {
                (
                    r.start,
                    r.length,
                    match r.kind {
                        RangeKind::Mention => "mention",
                        RangeKind::Spoiler => "spoiler",
                        RangeKind::Bold => "bold",
                        RangeKind::Italic => "italic",
                        RangeKind::Strikethrough => "strikethrough",
                        RangeKind::Monospace => "monospace",
                    },
                )
            })
            .collect()
    }

    #[test]
    fn view_drops_invalid_and_overlapping_ranges() {
        // UTF-16: the emoji is two code units, so the body is 3 long.
        let mut m = message(vec![]);
        m.body = "😀\u{fffc}".into();
        m.ranges = vec![mention(2, 1, ACI_A)];
        assert_eq!(range_summary(&MessageView::from(&m)), [(2, 1, "mention")]);
        m.ranges = vec![mention(3, 1, ACI_A)];
        assert!(MessageView::from(&m).ranges.is_empty(), "starts at the end");
        m.ranges = vec![mention(2, 2, ACI_A)];
        assert!(MessageView::from(&m).ranges.is_empty(), "ends past the end");

        m.body = "a\u{fffc}b\u{fffc}c spoiler text here".into();
        m.ranges = vec![
            mention(1, 1, ACI_A),
            mention(1, 1, ACI_B),        // overlaps the first: dropped
            mention(3, 1, "not-an-aci"), // malformed ACI: dropped
            mention(3, 1, &format!("PNI:{ACI_B}")), // not an ACI: dropped
            mention(100, 1, ACI_A),      // outside the body: dropped
            mention(4, 0, ACI_A),        // empty: dropped
            mention(u32::MAX, 5, ACI_A), // overflows: dropped
            style(5, 7, Style::Spoiler),
            style(8, 3, Style::Spoiler),   // inside the spoiler: merged
            style(30, 20, Style::Spoiler), // out of range: dropped
            style(0, 3, Style::Spoiler),   // covers the first mention: kept
        ];
        let v = MessageView::from(&m);
        assert_eq!(
            range_summary(&v),
            [(0, 3, "spoiler"), (1, 1, "mention"), (5, 7, "spoiler")]
        );
        assert!(
            v.ranges
                .iter()
                .all(|r| (r.kind == RangeKind::Mention) == r.name.is_some()),
            "a mention has a name, a spoiler none"
        );
        // From alone cannot know names: never the id.
        assert_eq!(v.ranges[1].name.as_deref(), Some("Unknown member"));
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains(ACI_A) && !json.contains(ACI_B), "{json}");
        // The same rules hold in the quote, against the quote's text.
        let mut q = quote("ab");
        q.ranges = vec![style(0, 2, Style::Spoiler), style(1, 5, Style::Spoiler)];
        m.quote = Some(q);
        let qv = MessageView::from(&m).quote.unwrap();
        assert_eq!(qv.ranges.len(), 1);
        assert_eq!((qv.ranges[0].start, qv.ranges[0].length), (0, 2));
    }

    #[test]
    fn view_shows_every_style() {
        let mut m = message(vec![]);
        m.body = "bold italic strike mono spoiler".into();
        m.ranges = vec![
            style(0, 4, Style::Bold),
            style(5, 6, Style::Italic),
            style(12, 6, Style::Strikethrough),
            style(19, 4, Style::Monospace),
            style(24, 7, Style::Spoiler),
        ];
        let v = MessageView::from(&m);
        assert_eq!(
            range_summary(&v),
            [
                (0, 4, "bold"),
                (5, 6, "italic"),
                (12, 6, "strikethrough"),
                (19, 4, "monospace"),
                (24, 7, "spoiler")
            ]
        );
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(
            json["ranges"],
            json!([
                {"start": 0, "length": 4, "kind": "bold"},
                {"start": 5, "length": 6, "kind": "italic"},
                {"start": 12, "length": 6, "kind": "strikethrough"},
                {"start": 19, "length": 4, "kind": "monospace"},
                {"start": 24, "length": 7, "kind": "spoiler"}
            ])
        );
        // Nothing to show: the keys are absent.
        m.ranges = vec![];
        let json = serde_json::to_value(MessageView::from(&m)).unwrap();
        assert!(json.get("ranges").is_none());
        assert!(json.get("quote").is_none());
        // The quote shows them too.
        let mut q = quote("ab cd");
        q.ranges = vec![style(0, 5, Style::Bold), style(3, 2, Style::Italic)];
        m.quote = Some(q);
        let qv = MessageView::from(&m).quote.unwrap();
        let kinds: Vec<_> = qv
            .ranges
            .iter()
            .map(|r| (r.start, r.length, r.kind))
            .collect();
        assert_eq!(kinds, [(0, 5, RangeKind::Bold), (3, 2, RangeKind::Italic)]);
    }

    #[test]
    fn received_styles_are_clamped_merged_and_bounded() {
        let mut m = message(vec![]);
        // Past the end: clamped to the text.
        m.body = "hello".into();
        m.ranges = vec![
            style(2, 100, Style::Bold),
            style(3, u32::MAX, Style::Italic),
        ];
        assert_eq!(
            range_summary(&MessageView::from(&m)),
            [(2, 3, "bold"), (3, 2, "italic")]
        );
        // Starting at or past the end, or empty: dropped.
        m.ranges = vec![
            style(5, 2, Style::Bold),
            style(u32::MAX, u32::MAX, Style::Monospace),
            style(1, 0, Style::Strikethrough),
        ];
        assert!(MessageView::from(&m).ranges.is_empty());
        // Overlapping ranges of one style: one union; touching ones stay
        // apart; other styles overlap freely and keep their own extent.
        m.body = "0123456789".into();
        m.ranges = vec![
            style(0, 4, Style::Bold),
            style(2, 4, Style::Bold),   // overlaps: merged into [0, 6)
            style(3, 1, Style::Bold),   // inside: merged
            style(6, 2, Style::Bold),   // touches: apart
            style(1, 8, Style::Italic), // overlaps the bolds: kept as is
            style(4, 2, Style::Italic), // inside the italic: merged
        ];
        assert_eq!(
            range_summary(&MessageView::from(&m)),
            [(0, 6, "bold"), (1, 8, "italic"), (6, 2, "bold")]
        );
        // The 251st of a kind is dropped, in list order; the cap is per
        // kind.
        m.body = "x".repeat(600);
        m.ranges = (0..=MAX_RANGES as u32)
            .map(|i| style(i * 2, 1, Style::Bold))
            .chain((0..MAX_RANGES as u32).map(|i| style(i * 2, 1, Style::Monospace)))
            .collect();
        let v = MessageView::from(&m);
        let count = |k| v.ranges.iter().filter(|r| r.kind == k).count();
        assert_eq!(count(RangeKind::Bold), MAX_RANGES);
        assert_eq!(count(RangeKind::Monospace), MAX_RANGES);
        assert!(
            v.ranges
                .iter()
                .filter(|r| r.kind == RangeKind::Bold)
                .all(|r| r.start < 2 * MAX_RANGES as u32),
            "the last bold is the one dropped"
        );
        // A bold over half a mention: both kept, the mention intact; a
        // style carries no name.
        m.body = "hi \u{fffc}\u{fffc} there".into();
        m.ranges = vec![mention(3, 2, ACI_A), style(1, 3, Style::Bold)];
        let v = MessageView::from(&m);
        assert_eq!(range_summary(&v), [(1, 3, "bold"), (3, 2, "mention")]);
        assert!(v.ranges[0].name.is_none());
        assert_eq!(v.ranges[1].name.as_deref(), Some("Unknown member"));
        // Nothing lies outside the text.
        let len = m.body.encode_utf16().count() as u32;
        assert!(v.ranges.iter().all(|r| r.start + r.length <= len));
    }

    #[test]
    fn a_removed_quote_roundtrips_and_holds_nothing() {
        let mut m = message(vec![]);
        let mut q = quote("secret");
        crate::receive::wipe_quote(&mut q);
        assert_eq!(q.kind, QuoteKind::Removed);
        assert!(q.text.is_empty() && q.ranges.is_empty() && q.attachments.is_empty());
        assert!(q.referenced_not_found);
        m.quote = Some(q.clone());
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(decode_message(&bytes).unwrap().quote, Some(q.clone()));
        // Any content with `Removed` breaks the invariant (write and read).
        for bad in [
            Quote {
                text: "x".into(),
                ..q.clone()
            },
            Quote {
                ranges: vec![style(0, 1, Style::Bold)],
                ..q.clone()
            },
            Quote {
                attachments: vec![QuotedAttachment {
                    content_type: "image/png".into(),
                    file_name: None,
                }],
                ..q.clone()
            },
            Quote {
                referenced_not_found: false,
                ..q.clone()
            },
        ] {
            m.quote = Some(bad);
            assert!(encode_v7(&m).is_err());
        }
    }

    #[test]
    fn a_removed_or_deleted_original_shows_the_not_found_box_without_content() {
        let mut q = quote("SECRET");
        q.ranges = vec![style(0, 3, Style::Spoiler)];
        q.attachments = vec![QuotedAttachment {
            content_type: "application/pdf".into(),
            file_name: Some("SECRET.pdf".into()),
        }];
        let lookup = |state| QuoteLookup {
            state,
            target_id: (state == QuoteState::Normal).then(|| "t".into()),
            group_name: None,
            group_missing: false,
        };
        let build = |q: &Quote, state| {
            QuoteView::build(q, "Ann".into(), |_| "n".into(), lookup(state)).unwrap()
        };
        // The backstop: the original is a tombstone.
        let v = build(&q, QuoteState::Deleted);
        assert_eq!(v.author_name, "Ann");
        assert!(v.text.is_empty() && v.ranges.is_empty());
        assert!(v.attachment.is_none() && v.file_name.is_none() && !v.gift_badge);
        assert_eq!(
            (v.state, v.target_id.as_deref()),
            (QuoteState::Deleted, None)
        );
        assert!(!serde_json::to_string(&v).unwrap().contains("SECRET"));
        // A removed quote: the box with the warning, whatever the lookup.
        crate::receive::wipe_quote(&mut q);
        for state in [
            QuoteState::Normal,
            QuoteState::NotFound,
            QuoteState::Deleted,
        ] {
            let v = build(&q, state);
            assert!(v.text.is_empty() && v.target_id.is_none());
            assert_ne!(v.state, QuoteState::Normal);
        }
        // Not looked up (`MessageView::from`): not found as well.
        let mut m = message(vec![]);
        m.quote = Some(q);
        let v = MessageView::from(&m).quote.unwrap();
        assert_eq!(v.state, QuoteState::NotFound);
    }

    #[test]
    fn quote_view_labels_and_visibility() {
        let view = |text: &str, atts: Vec<QuotedAttachment>, kind: QuoteKind| {
            let mut m = message(vec![]);
            let mut q = quote(text);
            q.attachments = atts;
            q.kind = kind;
            m.quote = Some(q);
            MessageView::from(&m).quote
        };
        let att = |ct: &str, n: Option<&str>| QuotedAttachment {
            content_type: ct.into(),
            file_name: n.map(Into::into),
        };
        let label = |ct: &str| {
            view("", vec![att(ct, Some("n.bin"))], QuoteKind::Normal)
                .map(|q| (q.attachment, q.file_name))
        };
        use QuoteAttachmentKind::*;
        // Desktop's tables (signal-facts 4.6), exact match.
        for ct in ["video/mp4", "video/ogg", "video/webm"] {
            assert_eq!(label(ct), Some((Some(Video), None)), "{ct}");
        }
        for ct in [
            "image/jpeg",
            "image/png",
            "image/webp",
            "image/avif",
            "image/apng",
        ] {
            assert_eq!(label(ct), Some((Some(Photo), None)), "{ct}");
        }
        assert_eq!(label("image/gif"), Some((Some(Gif), None)));
        for ct in ["audio/aac", "audio/mpeg", "audio/ogg"] {
            assert_eq!(label(ct), Some((Some(Audio), None)), "{ct}");
        }
        // Audio without a file name is a voice message (Desktop's legacy
        // rule, `isVoiceMessage`), checked before audio; aiff never is.
        let voice = |ct: &str, n: Option<&str>| {
            view("", vec![att(ct, n)], QuoteKind::Normal).map(|q| (q.attachment, q.file_name))
        };
        assert_eq!(voice("audio/aac", None), Some((Some(Voice), None)));
        assert_eq!(voice("audio/ogg", Some("")), Some((Some(Voice), None)));
        assert_eq!(voice("audio/aac", Some("a.aac")), Some((Some(Audio), None)));
        assert_eq!(voice("audio/aiff", None), Some((Some(File), None)));
        assert_eq!(voice("image/png", None), Some((Some(Photo), None)));
        // Not playable, not supported, aiff, svg, other: a file with its name.
        for ct in [
            "video/quicktime",
            "image/svg+xml",
            "audio/aiff",
            "audio/x-aiff",
            "application/pdf",
            "IMAGE/PNG",
            "",
        ] {
            assert_eq!(
                label(ct),
                Some((Some(File), Some("n.bin".to_owned()))),
                "{ct}"
            );
        }
        // A long-message attachment is never labelled; with no text the box
        // still shows (Desktop's `validateQuote` looks at the raw attachment),
        // with the author line only.
        let q = view(
            "",
            vec![att("text/x-signal-plain", None)],
            QuoteKind::Normal,
        )
        .unwrap();
        assert_eq!(
            (q.attachment, q.file_name, q.text.as_str()),
            (None, None, "")
        );
        let q = view(
            "t",
            vec![att("text/x-signal-plain", None)],
            QuoteKind::Normal,
        )
        .unwrap();
        assert_eq!(q.attachment, None);
        // Nothing to show: no box. Text alone, or an attachment alone, shows.
        assert_eq!(view("", vec![], QuoteKind::Normal), None);
        assert!(view("t", vec![], QuoteKind::Normal).is_some());
        // Text and attachment: both are in the view (the UI shows the text).
        let q = view("t", vec![att("image/png", None)], QuoteKind::Normal).unwrap();
        assert_eq!((q.text.as_str(), q.attachment), ("t", Some(Photo)));
        // A gift badge: no text, no ranges, no attachment; always a box.
        let mut m = message(vec![]);
        let mut gq = quote("secret text");
        gq.kind = QuoteKind::GiftBadge;
        gq.ranges = vec![style(0, 3, Style::Spoiler)];
        gq.attachments = vec![att("image/png", None)];
        m.quote = Some(gq);
        let q = MessageView::from(&m).quote.unwrap();
        assert!(q.gift_badge && q.text.is_empty() && q.ranges.is_empty());
        assert_eq!(q.attachment, None);
        // JSON: camelCase, absent when empty, state in snake_case.
        let mut m = message(vec![]);
        let mut jq = quote("hi");
        jq.attachments = vec![att("application/pdf", Some("a.pdf"))];
        m.quote = Some(jq);
        let json = serde_json::to_value(MessageView::from(&m)).unwrap();
        assert_eq!(
            json["quote"],
            json!({
                "authorName": "Unknown member",
                "text": "hi",
                "attachment": "file",
                "fileName": "a.pdf",
                "state": "normal"
            })
        );
        let mut qv = MessageView::from(&m).quote.unwrap();
        qv.state = QuoteState::NotFound;
        assert_eq!(serde_json::to_value(&qv).unwrap()["state"], "not_found");
        qv.state = QuoteState::Deleted;
        assert_eq!(serde_json::to_value(&qv).unwrap()["state"], "deleted");
    }

    #[test]
    fn quote_debug_is_redacted() {
        let mut m = full_v6_message();
        m.body = "BODY-SECRET".into();
        let q = m.quote.as_mut().unwrap();
        q.text = "QUOTE-SECRET".into();
        q.attachments[0].file_name = Some("FILE-SECRET.png".into());
        let all = [
            format!("{m:?}"),
            format!("{:?}", m.quote.as_ref().unwrap()),
            format!("{:?}", m.ranges),
            format!("{:?}", m.quote.as_ref().unwrap().ranges),
            format!("{:?}", m.quote.as_ref().unwrap().attachments),
            format!("{:?}", MessageRecord::V6(m.clone())),
            format!("{:?}", MessageRecord::V7(m.clone())),
        ];
        for d in &all {
            for secret in [
                "QUOTE-SECRET",
                "BODY-SECRET",
                "FILE-SECRET",
                ACI_A,
                ACI_B,
                "aaaaaaaa",
                "bbbbbbbb",
            ] {
                assert!(!d.contains(secret), "{secret} in {d}");
            }
        }
        // Counts and offsets are not secrets.
        assert!(all[0].contains("quote: Some"), "{}", all[0]);
        let r = format!("{:?}", mention(3, 1, ACI_A));
        assert!(r.contains("Mention") && r.contains('3'), "{r}");
        // The views redact text and names too.
        let mut v = MessageView::from(&m);
        v.quote.as_mut().unwrap().author_name = "NAME-SECRET".into();
        v.ranges[0].name = Some("MENTION-SECRET".into());
        v.quote.as_mut().unwrap().target_id = Some("TARGET-SECRET".into());
        v.quote.as_mut().unwrap().group_name = Some("GROUP-SECRET".into());
        let d = format!("{v:?}");
        for secret in [
            "QUOTE-SECRET",
            "NAME-SECRET",
            "MENTION-SECRET",
            "FILE-SECRET",
            "TARGET-SECRET",
            "GROUP-SECRET",
        ] {
            assert!(!d.contains(secret), "{secret} in {d}");
        }
        assert!(d.contains("target_id: Some(\"<redacted>\")"), "{d}");
        // The quote's group id is redacted in the record's Debug too.
        let mut q = quote("x");
        q.group_id = Some([0xab; 32]);
        let d = format!("{q:?}");
        assert!(!d.contains("171") && !d.contains("ab"), "{d}");
    }

    #[test]
    fn v6_quote_group_id_and_flag_roundtrip() {
        let mut m = message(vec![]);
        let mut q = quote("private reply");
        q.group_id = Some([0x5a; 32]);
        q.referenced_not_found = true;
        m.quote = Some(q);
        let bytes = encode_v7(&m).unwrap();
        let d = decode_message(&bytes).unwrap();
        assert_eq!(d, m);
        let q = d.quote.unwrap();
        assert_eq!(
            (q.group_id, q.referenced_not_found),
            (Some([0x5a; 32]), true)
        );
        // Layout: ... kind, group id (Some tag + 32 bytes), flag, ranges,
        // then the (empty) reactions list.
        let n = bytes.len() - 1;
        assert_eq!(
            &bytes[n - 35..n - 2],
            &[&[1u8][..], &[0x5a; 32]].concat()[..]
        );
        assert_eq!(&bytes[n - 2..n], &[1, 0], "the flag, then no ranges");
        // The flag is a strict bool, the group id's tag a strict option tag.
        let mut bad = bytes.to_vec();
        bad[n - 2] = 2;
        assert!(decode_message(&bad).is_err());
        let mut bad = bytes.to_vec();
        bad[n - 35] = 2;
        assert!(decode_message(&bad).is_err());
    }

    #[test]
    fn v6_rejects_unknown_tags_and_invalid_utf8() {
        let ok = |m: &Message| encode_v7(m).unwrap().to_vec();
        // An unknown BodyRange variant (0 mention, 1 style).
        let mut m = message(vec![]);
        m.ranges = vec![style(0, 1, Style::Bold)];
        let bytes = ok(&m);
        // ... the Style variant, ..., then the (empty) reactions list.
        let n = bytes.len() - 1;
        assert_eq!(bytes[n - 4], 1, "the Style variant");
        let mut bad = bytes.clone();
        bad[n - 4] = 2;
        assert!(decode_message(&bad).is_err(), "unknown range variant");
        // An unknown QuoteKind (0 normal, 1 gift badge).
        let mut m = message(vec![]);
        let mut q = quote("q");
        q.kind = QuoteKind::GiftBadge;
        m.quote = Some(q);
        let bytes = ok(&m);
        let n = bytes.len() - 1;
        // ... kind, group id None, flag false, ranges (empty), reactions.
        assert_eq!(&bytes[n - 4..n], &[1, 0, 0, 0]);
        let mut bad = bytes.clone();
        bad[n - 4] = 3;
        assert!(decode_message(&bad).is_err(), "unknown quote kind");
        // 2 is `Removed`: only valid without content and flagged.
        let mut bad = bytes.clone();
        bad[n - 4] = 2;
        assert!(
            decode_message(&bad).is_err(),
            "a removed quote holds content"
        );
        // Invalid UTF-8 in the quote text, the author, a quote mention's
        // ACI, a body mention's ACI and a quoted attachment's strings.
        let corrupt = |m: &Message, needle: &str| {
            let mut bytes = ok(m);
            let at = bytes
                .windows(needle.len())
                .position(|w| w == needle.as_bytes())
                .expect("needle in the record");
            decode_message(&bytes).unwrap();
            bytes[at] = 0xff;
            assert!(decode_message(&bytes).is_err(), "invalid UTF-8 in {needle}");
        };
        let mut m = message(vec![]);
        m.body = "BODYTEXT".into();
        let mut q = quote("QUOTETEXT");
        q.ranges = vec![mention(0, 1, ACI_B)];
        q.attachments = vec![QuotedAttachment {
            content_type: "image/xyz".into(),
            file_name: Some("FILENAME.png".into()),
        }];
        m.quote = Some(q);
        m.ranges = vec![mention(0, 1, "cccccccc-cccc-4ccc-8ccc-cccccccccccc")];
        for needle in [
            "QUOTETEXT",
            ACI_A,
            ACI_B,
            "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            "image/xyz",
            "FILENAME.png",
        ] {
            corrupt(&m, needle);
        }
    }

    #[test]
    fn view_clamps_spoilers_and_keeps_mentions_strict() {
        let mut m = message(vec![]);
        m.body = "0123456789".into(); // 10 UTF-16 units
        // A spoiler crossing the end hides everything up to the end.
        m.ranges = vec![style(8, 5, Style::Spoiler)];
        assert_eq!(range_summary(&MessageView::from(&m)), [(8, 2, "spoiler")]);
        m.ranges = vec![style(0, 1000, Style::Spoiler)];
        assert_eq!(range_summary(&MessageView::from(&m)), [(0, 10, "spoiler")]);
        // Empty after clamping: dropped.
        for (start, len) in [(10, 3), (100, 5), (3, 0), (u32::MAX, u32::MAX)] {
            m.ranges = vec![style(start, len, Style::Spoiler)];
            assert!(MessageView::from(&m).ranges.is_empty(), "{start}+{len}");
        }
        // The clamp counts UTF-16 units, not bytes or chars.
        m.body = "😀😀".into(); // 4 units, 8 bytes
        m.ranges = vec![style(2, 9, Style::Spoiler)];
        assert_eq!(range_summary(&MessageView::from(&m)), [(2, 2, "spoiler")]);
        // Mentions stay strict: out of range, or starting at the end, drop.
        m.body = "0123456789".into();
        m.ranges = vec![
            mention(9, 2, ACI_A),
            mention(10, 1, ACI_A),
            mention(8, 2, ACI_B),
        ];
        assert_eq!(range_summary(&MessageView::from(&m)), [(8, 2, "mention")]);
        // A clamped spoiler is an ordinary one for the overlap rule (a
        // merge into the union).
        m.ranges = vec![style(2, 3, Style::Spoiler), style(4, 100, Style::Spoiler)];
        assert_eq!(range_summary(&MessageView::from(&m)), [(2, 8, "spoiler")]);
        // The quote's text is the stored (cut) text: a spoiler that ran
        // past its end is clamped to it, never shown in full.
        let mut q = quote("abcd");
        q.ranges = vec![style(1, 4096, Style::Spoiler)];
        m.quote = Some(q);
        let qv = MessageView::from(&m).quote.unwrap();
        assert_eq!((qv.ranges[0].start, qv.ranges[0].length), (1, 3));
    }

    #[test]
    fn overlapping_spoilers_merge_into_their_union() {
        // Final ruling (stricter than Desktop, which drops the later one):
        // no text a spoiler covers is ever shown uncovered.
        let mut m = message(vec![]);
        m.body = "0123456789".into();
        m.ranges = vec![style(0, 5, Style::Spoiler), style(3, 5, Style::Spoiler)];
        assert_eq!(range_summary(&MessageView::from(&m)), [(0, 8, "spoiler")]);
        // A chain, out of order, one inside another.
        m.ranges = vec![
            style(2, 2, Style::Spoiler),
            style(0, 3, Style::Spoiler),
            style(3, 3, Style::Spoiler),
            style(1, 1, Style::Spoiler),
        ];
        assert_eq!(range_summary(&MessageView::from(&m)), [(0, 6, "spoiler")]);
        // Touching ones stay apart; a clamped one merges as any.
        m.ranges = vec![style(0, 3, Style::Spoiler), style(3, 2, Style::Spoiler)];
        assert_eq!(
            range_summary(&MessageView::from(&m)),
            [(0, 3, "spoiler"), (3, 2, "spoiler")]
        );
        m.ranges = vec![style(2, 3, Style::Spoiler), style(4, 100, Style::Spoiler)];
        assert_eq!(range_summary(&MessageView::from(&m)), [(2, 8, "spoiler")]);
        // Mentions keep Desktop's rule (a later overlapping one drops); a
        // spoiler still covers them.
        m.body = "\u{fffc}\u{fffc} secret".into();
        m.ranges = vec![
            mention(0, 1, ACI_A),
            mention(0, 1, ACI_B),
            style(0, 4, Style::Spoiler),
            style(3, 6, Style::Spoiler),
        ];
        assert_eq!(
            range_summary(&MessageView::from(&m)),
            [(0, 9, "spoiler"), (0, 1, "mention")]
        );
    }

    #[test]
    fn range_cap_counts_only_ranges_with_a_valid_aci() {
        let text = "x".repeat(2000);
        // 300 malformed mentions do not use up the 250 slots.
        let mut ranges: Vec<BodyRange> = (0..300).map(|i| mention(i, 1, "garbage")).collect();
        ranges.push(mention(1000, 1, ACI_A));
        let v = valid_ranges(&text, &ranges);
        assert_eq!(v.len(), 1);
        // 251 valid ones: the 251st (in list order) is dropped.
        let ranges: Vec<BodyRange> = (0..251).map(|i| mention(i * 2, 1, ACI_A)).collect();
        let v = valid_ranges(&text, &ranges);
        assert_eq!(v.len(), 250);
        assert_eq!(v.last().unwrap().start, 498);
        // Spoilers: the cap is per kind.
        let ranges: Vec<BodyRange> = (0..251).map(|i| style(i * 2, 1, Style::Spoiler)).collect();
        assert_eq!(valid_ranges(&text, &ranges).len(), 250);
    }

    #[test]
    fn v5_rejects_trailing_bytes() {
        let mut m = message(vec![]);
        m.revisions = vec![revision(1, "a", vec![])];
        m.edited_at = Some(2);
        let bytes = encode_v7(&m).unwrap();
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(decode_message(&trailing).is_err());
        let mut cut = bytes.to_vec();
        cut.pop();
        assert!(decode_message(&cut).is_err());
        // The deleted flag is a strict bool.
        let mut bad = bytes.to_vec();
        *bad.last_mut().unwrap() = 2;
        assert!(decode_message(&bad).is_err());
    }

    #[test]
    fn v5_enforces_record_invariants_on_encode_and_decode() {
        let rev = revision(1, "old", vec![]);
        // edited_at <=> revisions.
        let mut m = message(vec![]);
        m.edited_at = Some(5);
        assert!(encode_v7(&m).is_err(), "edited_at without revisions");
        assert!(decode_message(&v5_bytes(&m, &[])).is_err());
        let mut m = message(vec![]);
        m.revisions = vec![rev.clone()];
        assert!(encode_v7(&m).is_err(), "revisions without edited_at");
        assert!(decode_message(&v5_bytes(&m, std::slice::from_ref(&rev))).is_err());
        m.edited_at = Some(5);
        assert_eq!(decode_message(&encode_v7(&m).unwrap()).unwrap(), m);

        // A tombstone is empty.
        let tomb = || {
            let mut t = message(vec![]);
            t.body.clear();
            t.deleted = true;
            t
        };
        assert_eq!(
            decode_message(&encode_v7(&tomb()).unwrap()).unwrap(),
            tomb()
        );
        let mut bad: Vec<Message> = vec![];
        let mut t = tomb();
        t.body = "x".into();
        bad.push(t);
        let mut t = tomb();
        t.attachments = vec![attachment(1)];
        bad.push(t);
        let mut t = tomb();
        t.revisions = vec![rev.clone()];
        t.edited_at = Some(5);
        bad.push(t);
        let mut t = tomb();
        t.edited_at = Some(5);
        bad.push(t);
        let mut t = tomb();
        t.not_kept = Some(NotKept::Full);
        bad.push(t);
        for t in &bad {
            assert!(encode_v7(t).is_err());
            let revs = t.revisions.clone();
            assert!(decode_message(&v5_bytes(t, &revs)).is_err());
        }
        // not_delivered is delivery state, not content: a tombstone keeps it.
        let mut t = tomb();
        t.not_delivered = vec![Aci::from_uuid_bytes([7; 16])];
        assert_eq!(decode_message(&encode_v7(&t).unwrap()).unwrap(), t);
    }

    #[test]
    fn v5_index_ts_is_bounded_unique_and_empty_on_a_tombstone() {
        let max = crate::receive::MAX_EDIT_INDEX as u64;
        let mut m = message(vec![]);
        let base = m.ts + 1_000;
        m.index_ts = (0..max).map(|i| base + i).collect();
        assert_eq!(decode_message(&encode_v7(&m).unwrap()).unwrap(), m);
        // One over: an error on write and on read.
        m.index_ts.push(base + max);
        assert!(encode_v7(&m).is_err());
        assert!(decode_message(&v5_bytes(&m, &[])).is_err());
        // Duplicates.
        m.index_ts = vec![base, base];
        assert!(encode_v7(&m).is_err());
        assert!(decode_message(&v5_bytes(&m, &[])).is_err());
        // The message's own timestamp, a revision's, edited_at.
        m.index_ts = vec![m.ts];
        assert!(encode_v7(&m).is_err());
        let rev = revision(base, "old", vec![]);
        m.revisions = vec![rev.clone()];
        m.edited_at = Some(base + 1);
        m.index_ts = vec![base];
        assert!(encode_v7(&m).is_err());
        m.index_ts = vec![base + 1];
        assert!(encode_v7(&m).is_err());
        m.index_ts = vec![base + 2];
        assert_eq!(decode_message(&encode_v7(&m).unwrap()).unwrap(), m);
        // A tombstone has none.
        let mut t = message(vec![]);
        t.body.clear();
        t.deleted = true;
        t.index_ts = vec![base];
        assert!(encode_v7(&t).is_err());
        assert!(decode_message(&v5_bytes(&t, &[])).is_err());
    }

    #[test]
    fn v5_rejects_bad_edited_at_option_tag() {
        let mut m = message(vec![]);
        m.revisions = vec![revision(1, "a", vec![])];
        m.edited_at = Some(2);
        // As a V5 record, and as a V7 one (its tail: the absent quote, the
        // empty ranges and the empty reactions, 3 bytes more).
        let v5 = v5_bytes(&m, &m.revisions).to_vec();
        let v6 = encode_v7(&m).unwrap().to_vec();
        for (bytes, tail) in [(v5, 0), (v6, 3)] {
            // ... Some(2) = [1, 2], then the deleted byte and the (empty)
            // `index_ts` list.
            let n = bytes.len() - tail;
            assert_eq!(&bytes[n - 4..n], &[1, 2, 0, 0]);
            let mut bad = bytes.clone();
            bad[n - 4] = 2;
            assert!(decode_message(&bad).is_err());
            bad[n - 4] = 0xff;
            assert!(decode_message(&bad).is_err());
        }
    }

    #[test]
    fn v5_rejects_bad_deleted_bool_byte() {
        let mut t = message(vec![]);
        t.body.clear();
        t.deleted = true;
        let v5 = v5_bytes(&t, &[]).to_vec();
        let v6 = encode_v7(&t).unwrap().to_vec();
        for (bytes, tail) in [(v5, 0), (v6, 3)] {
            // ... `edited_at` None = [0], `deleted` = [1], the (empty)
            // `index_ts` list = [0] (then, in V7, the quote, the ranges and
            // the reactions).
            let n = bytes.len() - tail;
            assert_eq!(&bytes[n - 3..n], &[0, 1, 0]);
            decode_message(&bytes).unwrap();
            let mut bad = bytes.clone();
            bad[n - 2] = 2;
            assert!(decode_message(&bad).is_err());
            bad[n - 2] = 0xff;
            assert!(decode_message(&bad).is_err());
        }
    }

    #[test]
    fn v5_bounds_all_edit_index_keys_of_a_message() {
        let max = crate::receive::MAX_EDIT_INDEX as u64;
        let mut m = message(vec![]);
        let base = m.ts + 1_000;
        // Revisions + `edited_at` + `index_ts` = exactly the cap.
        m.revisions = vec![revision(base, "a", vec![]), revision(base + 1, "b", vec![])];
        m.edited_at = Some(base + 2);
        m.index_ts = (0..max - 3).map(|i| base + 10 + i).collect();
        assert_eq!(decode_message(&encode_v7(&m).unwrap()).unwrap(), m);
        // One more key: an error on write and on read, though each list is
        // within its own bound.
        m.index_ts.push(base + 10 + max);
        assert!(m.index_ts.len() <= crate::receive::MAX_EDIT_INDEX);
        assert!(encode_v7(&m).is_err());
        let revs = m.revisions.clone();
        assert!(decode_message(&v5_bytes(&m, &revs)).is_err());
    }

    #[test]
    fn revision_with_exactly_max_attachments_is_accepted() {
        let mut m = message(vec![]);
        m.revisions = vec![revision(
            1,
            "a",
            (0..MAX_ATTACHMENTS_PER_MESSAGE as u8)
                .map(attachment)
                .collect(),
        )];
        m.edited_at = Some(2);
        assert_eq!(decode_message(&encode_v7(&m).unwrap()).unwrap(), m);
        assert_eq!(m.revisions[0].attachments.len(), 32);
    }

    #[test]
    fn view_of_deleted_message_has_no_body_or_attachments() {
        let mut m = message(vec![attachment(1)]);
        m.body = "secret".into();
        m.revisions = vec![revision(1, "older secret", vec![attachment(1)])];
        m.edited_at = Some(5);
        let v = MessageView::from(&m);
        assert!(v.edited && !v.deleted);
        assert_eq!(v.body, "secret");
        assert_eq!(v.attachments.len(), 1);
        // A record that (wrongly) still has content: the view hides it.
        m.deleted = true;
        let v = MessageView::from(&m);
        assert!(v.deleted && !v.edited);
        assert!(v.body.is_empty());
        assert!(v.attachments.is_empty());
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains("secret"), "{json}");
    }

    #[test]
    fn view_failed_flags_are_booleans_only_where_they_apply() {
        // Our own edit that gave up: "editFailed" (a boolean, never the timestamp).
        let mut m = message(vec![]);
        m.outgoing = true;
        m.edited_at = Some(9);
        m.edit_failed = Some(9);
        let v = MessageView::from(&m);
        assert!(v.edit_failed && !v.delete_failed);
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["editFailed"], true);
        assert!(j.get("deleteFailed").is_none() && j.get("edit_failed").is_none());
        // Not the newest version, not ours, or deleted: no flag.
        m.edit_failed = Some(8);
        assert!(!MessageView::from(&m).edit_failed);
        m.edit_failed = Some(9);
        m.outgoing = false;
        assert!(!MessageView::from(&m).edit_failed);
        m.outgoing = true;
        m.deleted = true;
        assert!(!MessageView::from(&m).edit_failed);
        // Our delete for everyone that gave up: "deleteFailed" on our tombstone only.
        let mut t = message(vec![]);
        t.outgoing = true;
        t.deleted = true;
        t.delete_failed = Some(1);
        let v = MessageView::from(&t);
        assert!(v.delete_failed && !v.edit_failed);
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(j["deleteFailed"], true);
        assert!(j.get("editFailed").is_none());
        t.deleted = false;
        assert!(!MessageView::from(&t).delete_failed);
        t.deleted = true;
        t.outgoing = false;
        assert!(!MessageView::from(&t).delete_failed);
        // Neither: both keys left out, and missing keys read as false.
        let j = serde_json::to_value(MessageView::from(&message(vec![]))).unwrap();
        assert!(j.get("editFailed").is_none() && j.get("deleteFailed").is_none());
        let back: MessageView = serde_json::from_value(serde_json::json!({
            "id": "a", "convId": "b", "sender": "c", "ts": 1, "body": "",
            "outgoing": false, "status": "received", "attachments": []
        }))
        .unwrap();
        assert!(!back.edit_failed && !back.delete_failed);
        // Debug shows the flags (no ids or content in them).
        assert!(format!("{v:?}").contains("delete_failed: true"));
    }

    #[test]
    fn view_action_flags_follow_the_core_rules_but_the_clock() {
        // Our own sent message in a direct chat: react, edit and delete (the 24 h
        // window is the UI's, from `ts`).
        let mut m = message(vec![]);
        m.outgoing = true;
        m.conv_id = "aaaaaaaa-2222-4333-8444-555555555555".into();
        m.status = MessageStatus::Sent;
        let v = MessageView::from(&m);
        assert!(v.can_react && v.can_edit && v.can_delete);
        let j = serde_json::to_value(&v).unwrap();
        assert_eq!(
            (
                j["canReact"].clone(),
                j["canEdit"].clone(),
                j["canDelete"].clone()
            ),
            (
                serde_json::json!(true),
                serde_json::json!(true),
                serde_json::json!(true)
            )
        );
        // Incoming: none of the flags (the UI's own rule for reactions).
        let mut inc = m.clone();
        inc.outgoing = false;
        let j = serde_json::to_value(MessageView::from(&inc)).unwrap();
        assert!(
            j.get("canReact").is_none()
                && j.get("canEdit").is_none()
                && j.get("canDelete").is_none()
        );
        // Reached nobody (Failed, recorded or unknown): none.
        for d in [Some(false), None] {
            let mut f = m.clone();
            f.status = MessageStatus::Failed;
            f.delivered_some = d;
            let v = MessageView::from(&f);
            assert!(!v.can_react && !v.can_edit && !v.can_delete, "{d:?}");
        }
        // A partly delivered group message takes all three.
        let mut p = m.clone();
        p.status = MessageStatus::Failed;
        p.delivered_some = Some(true);
        let v = MessageView::from(&p);
        assert!(v.can_react && v.can_edit && v.can_delete);
        // No body: no edit; ten edits: no edit; the others stay.
        let mut e = m.clone();
        e.body = String::new();
        let v = MessageView::from(&e);
        assert!(v.can_react && !v.can_edit && v.can_delete);
        let mut e = m.clone();
        e.revisions = (0..MAX_REVISIONS as u64)
            .map(|i| revision(i + 1, "old", vec![]))
            .collect();
        e.edited_at = Some(99);
        let v = MessageView::from(&e);
        assert!(!v.can_edit && v.can_delete);
        e.revisions.pop();
        assert!(MessageView::from(&e).can_edit, "nine edits: one more");
        // Note to Self (the conversation is our own ACI): no delete for everyone.
        let mut n = m.clone();
        n.conv_id = n.sender.clone();
        let v = MessageView::from(&n);
        assert!(v.can_react && v.can_edit && !v.can_delete);
        // A tombstone: none.
        let mut t = m.clone();
        t.deleted = true;
        t.body = String::new();
        let v = MessageView::from(&t);
        assert!(!v.can_react && !v.can_edit && !v.can_delete);
        // Missing keys read as false; Debug shows the booleans only.
        let back: MessageView = serde_json::from_value(serde_json::json!({
            "id": "a", "convId": "b", "sender": "c", "ts": 1, "body": "",
            "outgoing": true, "status": "sent", "attachments": []
        }))
        .unwrap();
        assert!(!back.can_react && !back.can_edit && !back.can_delete);
        assert!(format!("{:?}", MessageView::from(&m)).contains("can_delete: true"));
    }

    #[test]
    fn edit_any_time_only_with_can_edit_in_note_to_self() {
        let mut m = message(vec![]);
        m.outgoing = true;
        m.status = MessageStatus::Sent;
        // Note to Self: the conversation is the sender (our ACI).
        let v = MessageView::from(&m);
        assert!(v.can_edit && v.edit_any_time);
        assert_eq!(serde_json::to_value(&v).unwrap()["editAnyTime"], true);
        m.conv_id = "aaaaaaaa-2222-4333-8444-555555555555".into();
        let v = MessageView::from(&m);
        assert!(v.can_edit && !v.edit_any_time);
        assert!(
            serde_json::to_value(&v)
                .unwrap()
                .get("editAnyTime")
                .is_none()
        );
        let mut n = message(vec![]);
        n.outgoing = true;
        n.body = String::new();
        assert!(
            !MessageView::from(&n).edit_any_time,
            "no edit: no window to skip"
        );
    }

    #[test]
    fn edit_ranges_list_offsets_and_kinds_without_ids() {
        let mut m = message(vec![]);
        m.body = "hi \u{FFFC} bold".into();
        let aci = "11111111-2222-4333-8444-555555555555";
        m.ranges = vec![
            BodyRange::Style {
                start: 5,
                length: 4,
                style: Style::Bold,
            },
            BodyRange::Mention {
                start: 3,
                length: 1,
                aci: aci.into(),
            },
            BodyRange::Style {
                start: 5,
                length: 4,
                style: Style::Spoiler,
            },
            BodyRange::Style {
                start: 8,
                length: 9,
                style: Style::Italic,
            }, // past the end
        ];
        let all = edit_ranges(&m, |_| true);
        assert_eq!(
            all,
            vec![
                EditRangeView {
                    start: 3,
                    length: 1,
                    kind: EditRangeKind::Mention
                },
                EditRangeView {
                    start: 5,
                    length: 4,
                    kind: EditRangeKind::Bold
                },
                EditRangeView {
                    start: 5,
                    length: 4,
                    kind: EditRangeKind::Spoiler
                },
            ]
        );
        assert_eq!(
            edit_ranges(&m, |_| false).len(),
            2,
            "a mention of nobody in the group: not listed"
        );
        let j = serde_json::to_string(&all).unwrap();
        assert!(!j.contains(aci), "{j}");
        assert!(
            j.contains("\"kind\":\"mention\"") && j.contains("\"kind\":\"spoiler\""),
            "{j}"
        );
    }

    #[test]
    fn view_flags_serialize_only_when_true() {
        let mut m = message(vec![]);
        let v = serde_json::to_value(MessageView::from(&m)).unwrap();
        assert!(v.get("edited").is_none() && v.get("deleted").is_none());
        m.edited_at = Some(9);
        let v = serde_json::to_value(MessageView::from(&m)).unwrap();
        assert_eq!(v["edited"], true);
        assert!(v.get("deleted").is_none());
        m.deleted = true;
        let v = serde_json::to_value(MessageView::from(&m)).unwrap();
        assert_eq!(v["deleted"], true);
        assert!(v.get("edited").is_none());
        // Missing keys read as false.
        let back: MessageView = serde_json::from_value(serde_json::json!({
            "id": "a", "convId": "b", "sender": "c", "ts": 1, "body": "",
            "outgoing": false, "status": "received", "attachments": []
        }))
        .unwrap();
        assert!(!back.edited && !back.deleted);
    }

    #[test]
    fn revision_debug_is_redacted() {
        let r = revision(77, "very secret words", vec![attachment(3)]);
        let dbg = format!("{r:?}");
        assert!(dbg.contains("ts: 77"), "{dbg}");
        assert!(!dbg.contains("very secret"), "{dbg}");
        assert!(!dbg.contains("photo.jpg") && !dbg.contains("look"), "{dbg}");
        let mut m = message(vec![]);
        m.revisions = vec![r];
        m.deleted = true;
        let dbg = format!("{m:?}");
        assert!(!dbg.contains("very secret"), "{dbg}");
        assert!(dbg.contains("deleted: true"), "{dbg}");
        let v = format!("{:?}", MessageView::from(&m));
        assert!(v.contains("deleted: true"), "{v}");
    }

    #[test]
    fn integrity_debug_is_redacted() {
        let mut a = attachment(8);
        let dbg = format!("{a:?}");
        assert!(dbg.contains("EncryptedDigest(<redacted>)"), "{dbg}");
        a.integrity = Integrity::PlaintextHash(vec![0xee; 32]);
        let dbg = format!("{a:?}");
        assert!(dbg.contains("PlaintextHash(<redacted>)"), "{dbg}");
        assert!(!dbg.contains("238"), "{dbg}");
    }

    fn contact() -> ContactNames {
        let mut c = ContactNames::default();
        c.nickname_given = Some("Nick".into());
        c.system_given = Some("Sys".into());
        c.system_family = Some("Tem".into());
        c.profile_given = Some("Pro".into());
        c.e164 = Some("+4930123456".into());
        c.profile_key = Some([0x9c; 32]);
        c
    }

    #[test]
    fn contact_record_roundtrip() {
        for c in [contact(), ContactNames::default()] {
            let bytes = encode_contact(&c).unwrap();
            assert_eq!(bytes[0], 1, "V1 tag");
            assert!(bytes.len() >= 9);
            assert_eq!(decode_contact(&bytes).unwrap(), c);
            let mut b = bytes.to_vec();
            b.push(0);
            assert!(decode_contact(&b).is_err(), "trailing byte");
        }
        // Unknown tags are errors. (Re-tagging the 9-byte all-`None` record
        // to 8 would make a whole legacy string; `contact()` is longer than
        // any tag + 1.)
        let bytes = encode_contact(&contact()).unwrap();
        assert!(bytes.len() > 32);
        for tag in 2..=31u8 {
            let mut b = bytes.to_vec();
            b[0] = tag;
            let e = decode_contact(&b).unwrap_err().to_string();
            assert!(e.contains("unknown record version"), "{tag}: {e}");
        }
        let dbg = format!("{:?}", contact());
        assert!(dbg.contains("profile_key: Some(\"<redacted>\")"), "{dbg}");
        assert!(!dbg.contains("156"), "{dbg}");
    }

    #[test]
    fn name_records_debug_hides_names_and_numbers() {
        let mut c = contact();
        c.nickname_family = Some("Fam".into());
        c.profile_family = Some("File".into());
        let dbg = format!("{c:?} {c:#?}");
        for secret in ["Nick", "Fam", "Sys", "Tem", "Pro", "File", "4930123456"] {
            assert!(!dbg.contains(secret), "{secret} in {dbg}");
        }
        // Presence stays visible; absent fields stay `None`.
        assert!(dbg.contains("e164: Some(\"<redacted>\")"), "{dbg}");
        let empty = format!("{:?}", ContactNames::default());
        assert!(empty.contains("nickname_given: None"), "{empty}");
        assert!(!empty.contains("redacted"), "{empty}");

        let g = GroupInfo {
            title: Some("Secret Team".into()),
            master_key: [3; 32],
            state: None,
        };
        let dbg = format!("{g:?}");
        assert!(!dbg.contains("Secret"), "{dbg}");
        assert!(dbg.contains("title: Some(\"<redacted>\")"), "{dbg}");
    }

    #[test]
    fn legacy_contact_string_decodes_at_any_length() {
        // M1/M2a stored a plain postcard String. Its first byte is the
        // length varint, which for short names is a version tag value.
        for len in 0..=300usize {
            let name = "n".repeat(len);
            let bytes = postcard::to_allocvec(&name).unwrap();
            let c = decode_contact(&bytes).unwrap();
            let mut expected = ContactNames::default();
            expected.system_given = Some(name).filter(|n| !n.is_empty());
            assert_eq!(c, expected, "length {len}");
        }
        let bytes = postcard::to_allocvec(&"Bob Example".to_string()).unwrap();
        assert_eq!(
            decode_contact(&bytes).unwrap().system_given.as_deref(),
            Some("Bob Example")
        );
        assert!(decode_contact(&[]).is_err());
        assert!(decode_contact(&[5, b'a']).is_err(), "short string");
    }

    #[test]
    fn contact_key_is_zeroized_on_drop() {
        let mut slot = std::mem::ManuallyDrop::new(contact());
        let p: *mut ContactNames = &mut *slot;
        // SAFETY: as in `attachment_key_is_zeroized_on_drop`.
        let key = unsafe {
            std::ptr::drop_in_place(p);
            std::ptr::addr_of!((*p).profile_key).read()
        };
        assert_eq!(key, Some([0u8; 32]));
    }

    use crate::testutil::sample_group_state as sample_state;

    /// `V1` group bytes as earlier builds wrote them: tag 1, title, key.
    fn group_v1_bytes(title: Option<&str>, key: [u8; 32]) -> Vec<u8> {
        let mut b = vec![1u8];
        b.extend(postcard::to_allocvec(&(title, key)).unwrap());
        b
    }

    #[test]
    fn group_v1_decodes_without_state() {
        for title in [Some("Family"), None] {
            let bytes = group_v1_bytes(title, [0xa7; 32]);
            let g = decode_group(&bytes).unwrap();
            assert_eq!(g.title.as_deref(), title);
            assert_eq!(g.master_key, [0xa7; 32]);
            assert!(g.state.is_none());
            // Strict: trailing or missing bytes are errors.
            let mut long = bytes.clone();
            long.push(0);
            assert!(decode_group(&long).is_err());
            assert!(decode_group(&bytes[..bytes.len() - 1]).is_err());
        }
    }

    #[test]
    fn group_roundtrip_trailing_rejected() {
        for state in [Some(sample_state()), None] {
            for title in [Some("Family".to_string()), None] {
                let g = GroupInfo {
                    title,
                    master_key: [0xa7; 32],
                    state: state.clone(),
                };
                let bytes = encode_group(&g).unwrap();
                assert_eq!(bytes[0], 3, "written as V3");
                assert_eq!(decode_group(&bytes).unwrap(), g);
                let mut b = bytes.to_vec();
                b.push(0);
                assert!(decode_group(&b).is_err(), "trailing byte");
                assert!(decode_group(&bytes[..bytes.len() - 1]).is_err());
                b = bytes.to_vec();
                b[0] = 4;
                assert!(decode_group(&b).is_err(), "unknown version");
                let dbg = format!("{g:?}");
                assert!(dbg.contains("master_key: \"<redacted>\""), "{dbg}");
                for secret in ["167", "Family", "Server Secret", "1111", "94"] {
                    assert!(!dbg.contains(secret), "{secret} in {dbg}");
                }
            }
        }
        assert!(decode_group(&[]).is_err());
        // Every state variant survives.
        for status in [
            MembershipStatus::Member { admin: false },
            MembershipStatus::Pending,
            MembershipStatus::NotMember,
        ] {
            let mut s = sample_state();
            s.our_status = status;
            s.endorsements = None;
            s.server_title = None;
            s.timer_secs = None;
            let g = GroupInfo {
                title: None,
                master_key: [1; 32],
                state: Some(s),
            };
            assert_eq!(decode_group(&encode_group(&g).unwrap()).unwrap(), g);
        }
        // Out of bounds: an empty endorsement is neither written nor read.
        let mut s = sample_state();
        s.endorsements.as_mut().unwrap().per_member[0].1 = Zeroizing::new(vec![]);
        let g = GroupInfo {
            title: None,
            master_key: [1; 32],
            state: Some(s),
        };
        assert!(encode_group(&g).is_err());
    }

    /// A group avatar path in the server's format (§2.8.2).
    const AVATAR: &str =
        "groups/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBB";

    /// `V2` bytes written by the `V2` encoder (before `V3`): title
    /// "Family", key `0xa7`, [`sample_state`] (`avatar_path: None`).
    const GROUP_V2_GOLDEN: &str = "02010646616d696c79a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a70107011353657276657220536563726574205469746c6501901c0100021111111111111111111111111111111101222222222222222222222222222222220000010180c7acda060122222222222222222222222222222222215e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e80a4a7da0607";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn group_info_v3_roundtrip_with_avatar_path() {
        for avatar in [Some(AVATAR.to_string()), None] {
            let mut s = sample_state();
            s.avatar_path = avatar.clone();
            let g = GroupInfo {
                title: Some("Family".into()),
                master_key: [0xa7; 32],
                state: Some(s),
            };
            let bytes = encode_group(&g).unwrap();
            assert_eq!(bytes[0], 3, "written as V3");
            let back = decode_group(&bytes).unwrap();
            assert_eq!(back, g);
            assert_eq!(back.state.as_ref().unwrap().avatar_path, avatar);
            // Strict: trailing, missing bytes and unknown versions fail.
            let mut b = bytes.to_vec();
            b.push(0);
            assert!(decode_group(&b).is_err(), "trailing byte");
            assert!(decode_group(&bytes[..bytes.len() - 1]).is_err());
            b = bytes.to_vec();
            b[0] = 4;
            assert!(decode_group(&b).is_err(), "unknown version");
        }
        // A malformed path is never written. Read, it is `None`: the record
        // still decodes (a group must never lose sending or refresh over
        // its picture), and nothing names the path.
        for bad in [
            "",
            "profiles/AAAAAAAAAAAAAAAAAAAAAA",
            "groups/AAAA/BBBB",
            &format!("{AVATAR}/x"),
            &format!("{AVATAR}\n"),
        ] {
            let mut s = sample_state();
            s.avatar_path = Some(bad.to_string());
            let g = GroupInfo {
                title: None,
                master_key: [1; 32],
                state: Some(s),
            };
            assert!(encode_group(&g).is_err(), "encoded {bad:?}");
            let forged = crate::testutil::group_record_with_path([1; 32], sample_state(), bad);
            let back = decode_group(&forged).expect("decodes");
            let st = back.state.as_ref().unwrap();
            assert_eq!(st.avatar_path, None, "{bad:?}");
            let mut expected = sample_state();
            expected.avatar_path = None;
            assert_eq!(st, &expected);
            let dbg = format!("{back:?} {back:#?}");
            assert!(!dbg.contains("AAAA") && !dbg.contains("profiles/"), "{dbg}");
            // Layout strictness stays: trailing and truncated bytes fail.
            let mut long = forged.clone();
            long.push(0);
            assert!(decode_group(&long).is_err(), "trailing byte");
            assert!(decode_group(&forged[..forged.len() - 1]).is_err());
        }
    }

    #[test]
    fn group_info_v2_and_v1_decode_without_avatar() {
        let v2 = unhex(GROUP_V2_GOLDEN);
        let g = decode_group(&v2).unwrap();
        assert_eq!(
            g,
            GroupInfo {
                title: Some("Family".into()),
                master_key: [0xa7; 32],
                state: Some(sample_state()),
            }
        );
        assert_eq!(g.state.as_ref().unwrap().avatar_path, None);
        // V2 stays strict.
        let mut long = v2.clone();
        long.push(0);
        assert!(decode_group(&long).is_err(), "trailing byte");
        assert!(decode_group(&v2[..v2.len() - 1]).is_err());
        // Re-encoding writes V3.
        assert_eq!(encode_group(&g).unwrap()[0], 3);
        // V1: no state at all.
        let g = decode_group(&group_v1_bytes(Some("Family"), [0xa7; 32])).unwrap();
        assert!(g.state.is_none());
    }

    #[test]
    fn debug_redacts_avatar_path() {
        let mut s = sample_state();
        s.avatar_path = Some(AVATAR.to_string());
        let g = GroupInfo {
            title: None,
            master_key: [1; 32],
            state: Some(s.clone()),
        };
        let dbg = format!("{g:?} {g:#?} {s:?} {s:#?}");
        assert!(!dbg.contains("groups/"), "{dbg}");
        assert!(!dbg.contains("AAAA"), "{dbg}");
        assert!(!dbg.contains("BBBB"), "{dbg}");
        assert!(dbg.contains("avatar_path: Some(\"<redacted>\")"), "{dbg}");
        s.avatar_path = None;
        assert!(format!("{s:?}").contains("avatar_path: None"));
    }

    #[test]
    fn group_record_key_zeroized() {
        let mut slot = std::mem::ManuallyDrop::new(GroupInfo {
            title: None,
            master_key: [0xa7; 32],
            state: None,
        });
        let p: *mut GroupInfo = &mut *slot;
        // SAFETY: as in `attachment_key_is_zeroized_on_drop`.
        let key = unsafe {
            std::ptr::drop_in_place(p);
            std::ptr::addr_of!((*p).master_key).read()
        };
        assert_eq!(key, [0u8; 32]);
    }

    #[test]
    fn legacy_m1_records_decode() {
        let aci = "11111111-2222-4333-8444-555555555555";
        let old = m1::Message {
            id: format!("{aci}.1700000000000"),
            conv_id: aci.into(),
            sender: aci.into(),
            ts: 1_700_000_000_000,
            body: "hello".into(),
            outgoing: true,
            status: MessageStatus::Delivered,
        };
        let bytes = postcard::to_allocvec(&old).unwrap();
        assert_ne!(bytes[0], 1, "an M1 record never starts with discriminant 1");
        assert_eq!(
            decode_message(&bytes).unwrap(),
            Message {
                id: old.id.clone(),
                conv_id: aci.into(),
                sender: aci.into(),
                ts: 1_700_000_000_000,
                body: "hello".into(),
                outgoing: true,
                status: MessageStatus::Delivered,
                received_ts: 1_700_000_000_000,
                attachments: vec![],
                expires_in_ms: None,
                expires_at: None,
                not_delivered: vec![],
                not_kept: None,
                revisions: vec![],
                edited_at: None,
                index_ts: vec![],
                quote: None,
                ranges: vec![],
                reactions: vec![],
                deleted: false,
                delete_failed: None,
                delivered_some: None,
                call: None,
                edit_failed: None,
            }
        );

        for (id, kind) in [
            (aci.to_owned(), ConversationKind::Direct),
            (format!("g:{}", "ab".repeat(32)), ConversationKind::Group),
        ] {
            let old = m1::Conversation {
                id: id.clone(),
                kind,
                title: "T".into(),
                last_ts: 7,
                unread: 3,
            };
            let bytes = postcard::to_allocvec(&old).unwrap();
            assert_ne!(bytes[0], 1);
            assert_eq!(
                decode_conversation(&bytes).unwrap(),
                Conversation {
                    id,
                    kind,
                    title: "T".into(),
                    last_ts: 7,
                    unread: 3,
                    auto_keep: false,
                    expire_timer_s: None,
                    expire_timer_version: 0,
                    send_state: None,
                    hidden: None,
                    note_to_self: None,
                    pinned: None,
                }
            );
        }

        // The first byte of an M1 record is the id's length varint. M1 ids
        // are service ids (36 bytes), `g:<hex>` or `<service id>.<ts>`, so it
        // is >= 36, outside the version tags 1..=31; ids of 32+ bytes (first
        // byte 32..=127, or a multi-byte varint from 128) decode as M1.
        for len in 32..=400 {
            let old = m1::Conversation {
                id: "x".repeat(len),
                kind: ConversationKind::Direct,
                title: String::new(),
                last_ts: 0,
                unread: 0,
            };
            let bytes = postcard::to_allocvec(&old).unwrap();
            assert!(!VERSION_TAGS.contains(&bytes[0]), "id length {len}");
            assert_eq!(record_layout(&bytes), Layout::M1, "id length {len}");
            assert!(decode_conversation(&bytes).is_ok(), "id length {len}");
        }
    }

    #[test]
    fn v1_roundtrip() {
        let m = message(vec![attachment(1), attachment(2)]);
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(bytes[0], 7, "postcard discriminant of V7");
        assert_eq!(record_layout(&bytes), Layout::Version(7));
        assert_eq!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V7(m.clone())
        );
        assert_eq!(decode_message(&bytes).unwrap(), m);
        // V5 = tag + the fields in declaration order (the private mirror
        // writes what `Message`'s Deserialize reads) + an empty list +
        // `not_kept` + no revisions + not edited + not deleted + no `index_ts`.
        assert_eq!(
            exact::<(
                Message,
                Vec<[u8; 16]>,
                u8,
                Vec<Revision>,
                Option<u64>,
                bool,
                Vec<u64>
            )>("message", &v5_bytes(&m, &[])[1..])
            .unwrap(),
            (m.clone(), vec![], 0, vec![], None, false, vec![]),
            "payload is a plain Message, the list, the reason byte and the V5 fields"
        );
        assert_eq!(
            &bytes[bytes.len() - 2..],
            &[0, 0],
            "V6: no quote, no ranges"
        );

        let c = Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: true,
            expire_timer_s: Some(86_400),
            expire_timer_version: 7,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        let bytes = encode_conversation(&c).unwrap();
        assert_eq!(bytes[0], 3, "V3");
        // V3 = the V2 payload + the version (a u32 varint).
        let v2_payload = postcard::to_allocvec(&c).unwrap();
        assert_eq!(&bytes[1..=v2_payload.len()], &v2_payload[..]);
        assert_eq!(&bytes[v2_payload.len() + 1..], &[7]);
        assert_eq!(
            ConversationRecord::decode(&bytes).unwrap(),
            ConversationRecord::V3(c.clone())
        );
        assert_eq!(decode_conversation(&bytes).unwrap(), c);
        let mut cut = bytes.to_vec();
        cut.pop();
        assert!(decode_conversation(&cut).is_err());
        let mut trailing = bytes.to_vec();
        trailing.push(0);
        assert!(decode_conversation(&trailing).is_err());

        // A V2 record (history import .. task 3) decodes with version 0.
        let mut v2 = vec![2u8];
        v2.extend(&v2_payload);
        let mut expected = c.clone();
        expected.expire_timer_version = 0;
        assert_eq!(
            ConversationRecord::decode(&v2).unwrap(),
            ConversationRecord::V2(expected)
        );
        // The UI never sees the version.
        let json = serde_json::to_value(&c).unwrap();
        assert!(json.get("expireTimerVersion").is_none(), "{json}");
        assert_eq!(json["expireTimerS"], 86_400);
    }

    /// Verbatim copy of the `V1` conversation layout (M2a .. history
    /// import).
    #[derive(Serialize)]
    struct ConversationV1 {
        id: String,
        kind: ConversationKind,
        title: String,
        last_ts: u64,
        unread: u32,
        auto_keep: bool,
    }

    #[test]
    fn old_conversation_record_decodes_without_timer() {
        let old = ConversationV1 {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: true,
        };
        let mut bytes = vec![1u8];
        bytes.extend(postcard::to_allocvec(&old).unwrap());
        let expected = Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: true,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        assert_eq!(
            ConversationRecord::decode(&bytes).unwrap(),
            ConversationRecord::V1(expected.clone())
        );
        // Rewritten as V3 with the same content.
        let again = encode_conversation(&expected).unwrap();
        assert_eq!(again[0], 3);
        assert_eq!(decode_conversation(&again).unwrap(), expected);
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(decode_conversation(&trailing).is_err());
    }

    #[test]
    fn v1_record_never_falls_back_to_m1() {
        // An M1-shaped record whose first byte is 1 (a one-byte id) is read
        // as V1 and refused, never as M1.
        let m1_shaped = postcard::to_allocvec(&m1::Message {
            id: "x".into(),
            conv_id: "c".repeat(36),
            sender: "s".repeat(36),
            ts: 1,
            body: "b".into(),
            outgoing: false,
            status: MessageStatus::Received,
        })
        .unwrap();
        assert_eq!(m1_shaped[0], 1);
        assert!(decode_message(&m1_shaped).is_err());
        let m1_conv = postcard::to_allocvec(&m1::Conversation {
            id: "x".into(),
            kind: ConversationKind::Direct,
            title: String::new(),
            last_ts: 0,
            unread: 0,
        })
        .unwrap();
        assert!(decode_conversation(&m1_conv).is_err());

        // Corrupted V1 bytes: truncated, trailing garbage, bad field.
        let good = encode_v7(&message(vec![attachment(1)])).unwrap();
        assert!(decode_message(&good).is_ok());
        for cut in [1, 2, good.len() / 2, good.len() - 1] {
            assert!(decode_message(&good[..cut]).is_err(), "cut at {cut}");
        }
        let mut trailing = good.to_vec();
        trailing.push(0);
        assert!(decode_message(&trailing).is_err(), "trailing byte");
        let mut bad_len = good.to_vec();
        bad_len[1] = 0xff; // id length varint runs past the end
        assert!(decode_message(&bad_len).is_err());
    }

    #[test]
    fn notify_record_roundtrip_and_strict_decode() {
        for on in [false, true] {
            let r = NotifyRecord::V1 { on };
            let bytes = r.encode().unwrap();
            assert_eq!(*bytes, vec![1, u8::from(on)], "V1, then the bool");
            let back = NotifyRecord::decode(&bytes).unwrap();
            assert_eq!(back, r);
            assert_eq!(back.on(), on);
        }
        for bad in [
            &[2u8, 1][..], // unknown version
            &[31, 0],
            &[0, 1],    // not a version tag
            &[1, 2],    // not a bool
            &[1, 0, 0], // trailing bytes
            &[1],
            &[],
        ] {
            assert!(NotifyRecord::decode(bad).is_err(), "{bad:?}");
        }
        let e = NotifyRecord::decode(&[2, 1]).unwrap_err().to_string();
        assert!(e.contains("unknown record version 2"), "{e}");
    }

    #[test]
    fn unknown_version_tag_is_an_error() {
        let m = encode_v7(&message(vec![])).unwrap();
        let c = encode_conversation(&Conversation {
            id: "g:00".into(),
            kind: ConversationKind::Group,
            title: "t".into(),
            last_ts: 5,
            unread: 2,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        })
        .unwrap();
        for tag in 2..=31u8 {
            if tag > 10 {
                let mut b = m.to_vec();
                b[0] = tag;
                let e = decode_message(&b).unwrap_err().to_string();
                assert!(e.contains("unknown record version"), "{tag}: {e}");
            }
            if tag > 3 {
                let mut b = c.to_vec();
                b[0] = tag;
                let e = decode_conversation(&b).unwrap_err().to_string();
                assert!(e.contains("unknown record version"), "{tag}: {e}");
            }
        }
    }

    #[test]
    fn view_json_has_no_key_material() {
        let a = attachment(9);
        let key = a.key;
        let Integrity::EncryptedDigest(digest) = a.integrity.clone() else {
            unreachable!()
        };
        let m = message(vec![a, attachment(10)]);
        let view = MessageView::from(&m);
        assert_eq!(view.attachments.len(), 2);
        assert_eq!(
            view.attachments[1],
            AttachmentView {
                index: 1,
                content_type: "image/jpeg".into(),
                file_name: Some("photo.jpg".into()),
                size: 12_345,
                width: 640,
                height: 480,
                blur_hash: Some("LEHV6nWB2yk8".into()),
                caption: Some("look".into()),
                kept: false,
                voice: false,
                waveform: None,
                duration_ms: None,
            }
        );
        let text = serde_json::to_string(&Event::MessageAdded { message: view }).unwrap();
        for name in [
            "\"key\"",
            "digest",
            "cdnKey",
            "cdn_key",
            "cdnId",
            "cdn_id",
            "cdnNumber",
            "cdn_number",
            "uploadTs",
            "flags",
            "cdnkeyvalue",
            "987654321",
        ] {
            assert!(!text.contains(name), "{name} in {text}");
        }
        use base64::engine::general_purpose::{
            STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD,
        };
        for secret in [&key[..], &digest[..]] {
            let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
            let mut forms = vec![hex.clone(), hex.to_uppercase()];
            for e in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
                forms.push(e.encode(secret));
            }
            // A JSON byte array, as serde would write a `Vec<u8>`.
            forms.push(serde_json::to_string(secret).unwrap());
            for f in forms {
                assert!(!text.contains(&f[..f.len().min(16)]), "{f} in {text}");
            }
        }
    }

    #[test]
    fn attachment_debug_redacts_key() {
        // (`Message`/`AttachmentRef` have no `Serialize`, so
        // `serde_json::to_string(&message)` does not compile; there is no
        // compile-fail harness in this repo to pin that.)
        let a = attachment(3);
        let dbg = format!("{:?}", message(vec![a.clone()]));
        let first: Vec<String> = a.key[..4].iter().map(|b| b.to_string()).collect();
        assert!(!dbg.contains(&first.join(", ")), "{dbg}");
        assert!(dbg.contains("key: \"<redacted>\""), "{dbg}");
        for secret in ["cdnkeyvalue", "987654321", "digest: ["] {
            assert!(!dbg.contains(secret), "{secret} in {dbg}");
        }
    }

    #[test]
    fn content_debug_is_redacted() {
        // Message (body, attachment file names, captions, blur hashes),
        // its UI view, and Conversation (title: a name or phone number).
        let mut m = message(vec![attachment(3)]);
        m.body = "secret body".into();
        let view = MessageView::from(&m);
        let conv = Conversation {
            id: "11111111-2222-4333-8444-555555555555".into(),
            kind: ConversationKind::Direct,
            title: "+4930123456 Secret Name".into(),
            last_ts: 1,
            unread: 2,
            auto_keep: false,
            expire_timer_s: Some(60),
            expire_timer_version: 3,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        let ev = Event::ConversationUpdated {
            conversation: conv.clone(),
        };
        let added = Event::MessageAdded {
            message: view.clone(),
        };
        let dbg = format!("{m:?} {m:#?} {view:?} {conv:?} {conv:#?} {ev:?} {added:?}");
        for secret in [
            "secret body",
            "photo.jpg",
            "look",
            "LEHV6nWB2yk8",
            "4930123456",
            "Secret Name",
        ] {
            assert!(!dbg.contains(secret), "{secret} in {dbg}");
        }
        // Ids, kinds, counters and timers stay (they carry no content).
        for kept in [
            "11111111-2222-4333-8444-555555555555",
            "unread: 2",
            "expire_timer_s: Some(60)",
            "expire_timer_version: 3",
            "file_name: Some(\"<redacted>\")",
            "content_type: \"image/jpeg\"",
        ] {
            assert!(dbg.contains(kept), "{kept} missing in {dbg}");
        }
    }

    #[test]
    fn attachment_key_is_zeroized_on_drop() {
        let mut slot = std::mem::ManuallyDrop::new(attachment(5));
        assert!(slot.key.iter().any(|b| *b != 0));
        let p: *mut AttachmentRef = &mut *slot;
        // SAFETY: `slot` is never used or dropped again; only the plain
        // byte array is read back from its (still allocated) storage.
        let key = unsafe {
            std::ptr::drop_in_place(p);
            std::ptr::addr_of!((*p).key).read()
        };
        assert_eq!(key, [0u8; 64]);
    }

    fn rs(author: &str, ts: u64) -> ReadSyncEntry {
        ReadSyncEntry {
            author: author.into(),
            ts,
        }
    }

    #[test]
    fn read_sync_queue_roundtrips_as_v1() {
        let q = ReadSyncQueue {
            entries: vec![rs("a", 1), rs("b", 2)],
        };
        let bytes = q.encode().unwrap();
        assert_eq!(bytes[0], V1);
        assert_eq!(ReadSyncQueue::decode(&bytes).unwrap(), q);
        let empty = ReadSyncQueue::default().encode().unwrap();
        assert_eq!(&empty[..], &[V1, 0]);
        assert_eq!(
            ReadSyncQueue::decode(&empty).unwrap(),
            ReadSyncQueue::default()
        );
    }

    #[test]
    fn read_sync_queue_rejects_other_layouts_and_out_of_bounds() {
        let good = ReadSyncQueue {
            entries: vec![rs("a", 1)],
        }
        .encode()
        .unwrap();
        let mut v2 = good.to_vec();
        v2[0] = V2;
        assert!(matches!(
            ReadSyncQueue::decode(&v2),
            Err(CoreError::Decode(_))
        ));
        let mut trailing = good.to_vec();
        trailing.push(0);
        assert!(ReadSyncQueue::decode(&trailing).is_err());
        assert!(ReadSyncQueue::decode(&[40, 0]).is_err(), "no M1 layout");
        assert!(ReadSyncQueue::decode(&[]).is_err());
        let long =
            encode_tagged("t", V1, &vec![rs(&"x".repeat(MAX_READ_SYNC_AUTHOR + 1), 1)]).unwrap();
        assert!(ReadSyncQueue::decode(&long).is_err());
        let empty_author = encode_tagged("t", V1, &vec![rs("", 1)]).unwrap();
        assert!(ReadSyncQueue::decode(&empty_author).is_err());
        let many: Vec<_> = (0..=MAX_PENDING_READ_SYNCS as u64)
            .map(|i| rs("a", i))
            .collect();
        assert!(ReadSyncQueue::decode(&encode_tagged("t", V1, &many).unwrap()).is_err());
    }

    #[test]
    fn read_sync_queue_push_dedups_caps_and_drops_oldest() {
        let mut q = ReadSyncQueue::default();
        assert_eq!(
            q.push([rs("a", 1), rs("a", 1), rs("", 2), rs(&"x".repeat(65), 3)]),
            0
        );
        assert_eq!(q.entries, vec![rs("a", 1)]);
        assert_eq!(
            q.push((2..=MAX_PENDING_READ_SYNCS as u64 + 1).map(|i| rs("a", i))),
            1,
            "one dropped"
        );
        assert_eq!(q.entries.len(), MAX_PENDING_READ_SYNCS);
        assert_eq!(q.entries[0], rs("a", 2), "the oldest went");
        assert_eq!(
            q.entries.last(),
            Some(&rs("a", MAX_PENDING_READ_SYNCS as u64 + 1))
        );
        q.remove(&[rs("a", 2), rs("zz", 9)]);
        assert_eq!(q.entries[0], rs("a", 3));
    }

    #[test]
    fn read_sync_entry_debug_redacts_author() {
        let d = format!("{:?}", rs("PNI:secret", 7));
        assert!(!d.contains("secret"));
        assert!(d.contains('7'));
    }

    // ----------------------------------------------------- V7: reactions

    const ACI_C: &str = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";

    fn reaction(reactor: &str, emoji: &str, sent_ts: u64) -> Reaction {
        Reaction {
            reactor: reactor.into(),
            emoji: emoji.into(),
            sent_ts,
        }
    }

    /// The `n`th canonical ACI string.
    fn aci_n(n: u32) -> String {
        let mut b = [0x11u8; 16];
        b[12..].copy_from_slice(&n.to_be_bytes());
        Aci::from_uuid_bytes(b).service_id_string()
    }

    /// `m` as a `V7` record without any check (to test the read side).
    fn v7_bytes(m: &Message) -> Zeroizing<Vec<u8>> {
        let revs: Vec<persist::RevisionV5<'_>> = m.revisions.iter().map(Into::into).collect();
        let quote: Option<persist::QuoteV6<'_>> = m.quote.as_ref().map(Into::into);
        let ranges: Vec<persist::RangeV6<'_>> = m.ranges.iter().map(Into::into).collect();
        let reactions: Vec<persist::ReactionV7<'_>> = m.reactions.iter().map(Into::into).collect();
        encode_tagged(
            "message",
            V7,
            &(
                persist::MessageV2::from(m),
                Vec::<[u8; 16]>::new(),
                NotKept::to_byte(m.not_kept),
                revs,
                m.edited_at,
                m.deleted,
                &m.index_ts,
                quote,
                ranges,
                reactions,
            ),
        )
        .unwrap()
    }

    fn full_v7_message() -> Message {
        let mut m = full_v6_message();
        m.reactions = vec![
            reaction(ACI_A, "\u{1F44D}", 1_700_000_000_500),
            reaction(ACI_B, "\u{2764}\u{FE0F}", 1_700_000_000_400),
            reaction(ACI_C, "\u{1F602}", 5),
        ];
        m
    }

    #[test]
    fn v7_roundtrip_with_reactions() {
        let m = full_v7_message();
        let bytes = encode_v7(&m).unwrap();
        assert_eq!(bytes[0], 7, "V7 tag");
        assert_eq!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V7(m.clone())
        );
        assert_eq!(decode_message(&bytes).unwrap(), m);
        // The V6 layout stays: a V7 payload is the V6 tuple plus the list.
        let v6 = v6_bytes(&m);
        assert!(bytes[1..].starts_with(&v6[1..]), "V6 payload unchanged");
        // The list is its length, then (reactor, emoji, sent ts) each: no
        // arrival counter, list position is the arrival order.
        let tail = &bytes[v6.len()..];
        assert_eq!(tail[0], 3, "three reactions");
        assert_eq!(tail[1], 36, "the reactor's length, then its bytes");
        assert_eq!(&tail[2..38], ACI_A.as_bytes());
        assert_eq!(tail[38], 4, "the emoji's length");
        // No reactions: the list is one length byte (0).
        let mut none = m.clone();
        none.reactions.clear();
        let bytes = encode_v7(&none).unwrap();
        assert_eq!(bytes[0], 7);
        assert_eq!(bytes.len(), v6.len() + 1);
        assert_eq!(decode_message(&bytes).unwrap(), none);
        // V7 is strict: no tail, or bytes after it, is an error.
        let v7 = v7_bytes(&m);
        assert_eq!(&v7[..], &encode_v7(&m).unwrap()[..]);
        assert!(decode_message(&v7[..v7.len() - 1]).is_err(), "truncated");
        let mut long = v7.to_vec();
        long.push(0);
        assert!(decode_message(&long).is_err(), "trailing byte");
        // A V6 payload with the V7 tail is trailing bytes; and the reverse.
        let mut v6_long = v6.to_vec();
        v6_long.extend_from_slice(&v7[v6.len()..]);
        assert!(decode_message(&v6_long).is_err());
        let mut as_v7 = v6.to_vec();
        as_v7[0] = 7;
        assert!(decode_message(&as_v7).is_err(), "V7 needs its list");
    }

    #[test]
    fn v6_and_older_decode_with_no_reactions() {
        let mut m = full_v6_message();
        let v6 = v6_bytes(&m);
        assert_eq!(
            MessageRecord::decode(&v6).unwrap(),
            MessageRecord::V6(m.clone())
        );
        assert!(decode_message(&v6).unwrap().reactions.is_empty());
        m.quote = None;
        m.ranges.clear();
        let v5 = v5_bytes(&m, &[]);
        assert!(matches!(
            MessageRecord::decode(&v5).unwrap(),
            MessageRecord::V5(_)
        ));
        assert!(decode_message(&v5).unwrap().reactions.is_empty());
        // Rewriting gives V7 with the same content.
        let rewritten = encode_v7(&decode_message(&v5).unwrap()).unwrap();
        assert_eq!(rewritten[0], 7);
        assert_eq!(decode_message(&rewritten).unwrap(), m);
    }

    #[test]
    fn v7_rejects_out_of_bounds_and_duplicate_reactors() {
        assert_eq!(MAX_REACTIONS, MAX_LIST_ENTRIES, "one per group member");
        assert_eq!(MAX_REACTIONS, 1001);
        assert_eq!(MAX_EMOJI_BYTES, 64);
        let refused = |m: &Message, why: &str| {
            assert!(encode_v7(m).is_err(), "write: {why}");
            assert!(decode_message(&v7_bytes(m)).is_err(), "read: {why}");
        };
        let accepted = |m: &Message, why: &str| {
            assert_eq!(decode_message(&encode_v7(m).unwrap()).unwrap(), *m, "{why}");
            assert_eq!(decode_message(&v7_bytes(m)).unwrap(), *m, "{why}");
        };
        let with = |rs: Vec<Reaction>| {
            let mut m = message(vec![]);
            m.reactions = rs;
            m
        };
        let many = |n: usize| -> Vec<Reaction> {
            (0..n as u32)
                .map(|i| reaction(&aci_n(i), "\u{1F44D}", u64::from(i)))
                .collect()
        };
        accepted(&with(many(MAX_REACTIONS)), "exactly the bound");
        refused(&with(many(MAX_REACTIONS + 1)), "one over the bound");
        // Emoji: 1..=MAX_EMOJI_BYTES bytes; table membership is NOT part of
        // the record (facts 5.2), so any text of that size is storable.
        accepted(
            &with(vec![reaction(ACI_A, &"e".repeat(MAX_EMOJI_BYTES), 1)]),
            "emoji at the bound",
        );
        refused(
            &with(vec![reaction(ACI_A, &"e".repeat(MAX_EMOJI_BYTES + 1), 1)]),
            "emoji over the bound",
        );
        refused(&with(vec![reaction(ACI_A, &"x".repeat(300), 1)]), "300");
        refused(&with(vec![reaction(ACI_A, "", 1)]), "empty emoji");
        accepted(
            &with(vec![reaction(ACI_A, "\u{2764}", 1)]),
            "not in the table",
        );
        // The reactor is a canonical ACI string: lowercase and hyphenated.
        refused(&with(vec![reaction("", "\u{1F44D}", 1)]), "no reactor");
        refused(&with(vec![reaction("r1", "\u{1F44D}", 1)]), "not an ACI");
        refused(
            &with(vec![reaction(&"a".repeat(65), "\u{1F44D}", 1)]),
            "reactor over the bound",
        );
        refused(
            &with(vec![reaction(&ACI_A.to_uppercase(), "\u{1F44D}", 1)]),
            "capitals are not canonical",
        );
        refused(
            &with(vec![reaction(&ACI_A.replace('-', ""), "\u{1F44D}", 1)]),
            "unhyphenated is not canonical",
        );
        refused(
            &with(vec![reaction(&format!("PNI:{ACI_A}"), "\u{1F44D}", 1)]),
            "a PNI is not an ACI",
        );
        // One per reactor, whatever the emoji or the timestamp.
        refused(
            &with(vec![
                reaction(ACI_A, "\u{1F44D}", 1),
                reaction(ACI_A, "\u{2764}\u{FE0F}", 2),
            ]),
            "the same reactor twice",
        );
        // Equal timestamps are fine (they are not an identity).
        accepted(
            &with(vec![
                reaction(ACI_A, "\u{1F44D}", 9),
                reaction(ACI_B, "\u{1F44D}", 9),
            ]),
            "equal timestamps",
        );
    }

    #[test]
    fn v7_rejects_invalid_utf8_and_an_oversized_list_length() {
        let two = || {
            let mut m = message(vec![]);
            m.reactions = vec![
                reaction(ACI_A, "\u{1F44D}", 1),
                reaction(ACI_B, "\u{1F602}", 2),
            ];
            m
        };
        let ok = encode_v7(&two()).unwrap().to_vec();
        decode_message(&ok).unwrap();
        // Invalid UTF-8 in a reactor and in an emoji, in the first and the
        // last reaction of the list.
        for needle in [
            ACI_A.as_bytes(),
            ACI_B.as_bytes(),
            "\u{1F44D}".as_bytes(),
            "\u{1F602}".as_bytes(),
        ] {
            let at = ok
                .windows(needle.len())
                .rposition(|w| w == needle)
                .expect("needle in the record");
            let mut bad = ok.clone();
            bad[at] = 0xff;
            assert!(decode_message(&bad).is_err(), "invalid UTF-8 at {at}");
        }
        // A list length far beyond the bound (a varint of 2^32) with nothing
        // after it: an error, not an allocation.
        let none = encode_v7(&message(vec![])).unwrap().to_vec();
        assert_eq!(*none.last().unwrap(), 0, "the empty list");
        let mut huge = none[..none.len() - 1].to_vec();
        huge.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x10]);
        assert!(decode_message(&huge).is_err(), "huge length, no data");
        // Just over the bound, with the data cut short: also an error.
        let mut over = none[..none.len() - 1].to_vec();
        over.extend_from_slice(&[0xea, 0x07]); // 1002
        over.extend_from_slice(&[0u8; 64]);
        assert!(decode_message(&over).is_err(), "1002 entries claimed");
    }

    #[test]
    fn v7_tombstone_has_no_reactions() {
        let tomb = || {
            let mut t = message(vec![]);
            t.body.clear();
            t.deleted = true;
            t
        };
        assert_eq!(
            decode_message(&encode_v7(&tomb()).unwrap()).unwrap(),
            tomb()
        );
        let mut t = tomb();
        t.reactions = vec![reaction(ACI_A, "\u{1F44D}", 1)];
        assert!(encode_v7(&t).is_err());
        assert!(decode_message(&v7_bytes(&t)).is_err());
        // A live message with the same list is fine.
        t.deleted = false;
        t.body = "hi".into();
        assert!(encode_v7(&t).is_ok());
        // The view of a tombstone shows none, whatever the record holds.
        let mut t = tomb();
        t.reactions = vec![reaction(ACI_A, "\u{1F44D}", 1)];
        assert!(MessageView::from(&t).reactions.is_none());
    }

    const THUMB: &str = "\u{1F44D}";
    const THUMB_TONE: &str = "\u{1F44D}\u{1F3FD}";
    const THUMB_DOWN: &str = "\u{1F44E}";
    const HEART: &str = "\u{2764}\u{FE0F}";
    const JOY: &str = "\u{1F602}";
    const WOW: &str = "\u{1F62E}";
    const CRY: &str = "\u{1F622}";
    const ANGRY: &str = "\u{1F621}";
    const UNICORN: &str = "\u{1F984}";
    const FIRE: &str = "\u{1F525}";

    /// Names by a table, nobody is us unless `me` says so.
    fn view_of(rs: &[Reaction], me: &[&str]) -> Option<ReactionsView> {
        ReactionsView::build(
            rs,
            |aci| me.contains(&aci),
            |aci| format!("name-{}", &aci[..2]),
        )
    }

    fn chips(v: &ReactionsView) -> Vec<(&str, u32, bool)> {
        v.chips
            .iter()
            .map(|c| (c.emoji.as_str(), c.count, c.mine))
            .collect()
    }

    #[test]
    fn view_groups_chips_and_counts_as_desktop() {
        assert!(view_of(&[], &[]).is_none(), "none: absent");
        // Groups by count, then by the newest first reaction; one chip for
        // every skin tone of an emoji (facts 5.9).
        let rs = [
            reaction("a1", THUMB, 100),
            reaction("b2", HEART, 300),
            reaction("c3", THUMB_TONE, 200),
            reaction("d4", JOY, 900),
            reaction("e5", HEART, 50),
            reaction("f6", THUMB, 10),
        ];
        let v = view_of(&rs, &[]).unwrap();
        assert_eq!(
            chips(&v),
            vec![(THUMB_TONE, 3, false), (HEART, 2, false), (JOY, 1, false)],
            "the chip shows the newest reactor's variant"
        );
        // Equal counts: the group whose first reaction is newer comes first.
        let rs = [
            reaction("a1", THUMB, 100),
            reaction("b2", HEART, 300),
            reaction("c3", JOY, 200),
        ];
        let v = view_of(&rs, &[]).unwrap();
        assert_eq!(
            chips(&v),
            vec![(HEART, 1, false), (JOY, 1, false), (THUMB, 1, false)]
        );
        // Full ties keep the list order (the arrival order).
        let rs = [
            reaction("c3", JOY, 7),
            reaction("a1", THUMB, 7),
            reaction("b2", HEART, 7),
        ];
        let v = view_of(&rs, &[]).unwrap();
        assert_eq!(
            chips(&v),
            vec![(JOY, 1, false), (THUMB, 1, false), (HEART, 1, false)]
        );
        // Two-person skin tones and text-style emoji group under the parent.
        let rs = [
            reaction("a1", "\u{270C}\u{1F3FB}", 1),
            reaction("b2", "\u{270C}\u{FE0F}", 2),
            reaction("c3", "\u{1FAF1}\u{1F3FB}\u{200D}\u{1FAF2}\u{1F3FC}", 3),
            reaction("d4", "\u{1F91D}", 4),
        ];
        let v = view_of(&rs, &[]).unwrap();
        assert_eq!(v.chips.len(), 2);
        assert_eq!(v.chips[0].count, 2);
        // Mine: any reactor in the group; the chip shows our variant even
        // when someone reacted later; the count includes us.
        let rs = [
            reaction("a1", THUMB, 100),
            reaction("b2", THUMB_TONE, 900),
            reaction("c3", HEART, 50),
        ];
        let v = view_of(&rs, &["a1"]).unwrap();
        assert_eq!(chips(&v), vec![(THUMB, 2, true), (HEART, 1, false)]);
        // The reactor list: newest first, ties in list order; every reactor
        // once, with the index of its chip.
        let rs = [
            reaction("a1", THUMB, 100),
            reaction("b2", HEART, 300),
            reaction("c3", JOY, 100),
            reaction("d4", THUMB_TONE, 200),
        ];
        let v = view_of(&rs, &["c3"]).unwrap();
        let by: Vec<(&str, &str, u32)> =
            v.by.iter()
                .map(|r| (r.name.as_str(), r.emoji.as_str(), r.group))
                .collect();
        assert_eq!(
            by,
            vec![
                ("name-b2", HEART, 1),
                ("name-d4", THUMB_TONE, 0),
                ("name-a1", THUMB, 0),
                ("You", JOY, 2),
            ],
            "not mine first in the list: Desktop's All tab is by time"
        );
        assert_eq!(chips(&v)[0], (THUMB_TONE, 2, false));
        // JSON: camelCase fields, no timestamps, no ids; the name only when
        // one other person is the whole chip.
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(
            json["chips"][0],
            serde_json::json!({"emoji": THUMB_TONE, "count": 2, "mine": false})
        );
        assert_eq!(
            json["chips"][1],
            serde_json::json!({"emoji": HEART, "count": 1, "mine": false, "name": "name-b2"})
        );
        assert_eq!(
            json["chips"][2],
            serde_json::json!({"emoji": JOY, "count": 1, "mine": true})
        );
        assert_eq!(
            json["by"][0],
            serde_json::json!({"name": "name-b2", "emoji": HEART, "group": 1})
        );
        assert!(json.get("more").is_none(), "three groups: no more");
        assert_eq!(json["tabs"], serde_json::json!([1, 0, 2]));
    }

    #[test]
    fn view_skips_emoji_outside_the_table() {
        // Desktop skips what `getParent` cannot resolve (facts 5.9).
        let rs = [
            reaction("a1", "\u{2764}", 3),
            reaction("b2", "lol", 2),
            reaction("c3", THUMB, 1),
            reaction("d4", "\u{202E}", 4),
        ];
        let v = view_of(&rs, &[]).unwrap();
        assert_eq!(chips(&v), vec![(THUMB, 1, false)]);
        assert_eq!(v.by.len(), 1);
        assert_eq!(v.by[0].name, "name-c3");
        // Nothing known: no view at all.
        assert!(view_of(&rs[..2], &[]).is_none());
    }

    #[test]
    fn view_tabs_follow_the_viewers_order_and_more_sums_the_rest() {
        // Tab order: the position in ❤️ 👍 👎 😂 😮 😢 😡, then the others in
        // order of first appearance (ReactionViewer.dom.tsx L57-65, L143-159).
        let rs = [
            reaction("a1", UNICORN, 10),
            reaction("b2", ANGRY, 20),
            reaction("c3", FIRE, 30),
            reaction("d4", CRY, 40),
            reaction("e5", HEART, 50),
            reaction("f6", THUMB_DOWN, 60),
            reaction("g7", WOW, 70),
            reaction("h8", JOY, 80),
            reaction("i9", THUMB, 90),
            reaction("j0", THUMB, 95),
        ];
        let v = view_of(&rs, &[]).unwrap();
        let tab_emoji: Vec<&str> = v
            .tabs
            .iter()
            .map(|i| v.chips[*i as usize].emoji.as_str())
            .collect();
        assert_eq!(
            tab_emoji,
            vec![
                HEART, THUMB, THUMB_DOWN, JOY, WOW, CRY, ANGRY, UNICORN, FIRE
            ]
        );
        let mut sorted = v.tabs.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..9).collect::<Vec<u32>>(), "each chip once");
        // More: more than three groups; the sum and "mine" of chips[2..].
        assert_eq!(v.chips.len(), 9);
        let more = v.more.as_ref().unwrap();
        let rest: u32 = v.chips[2..].iter().map(|c| c.count).sum();
        assert_eq!((more.count, more.mine), (rest, false));
        assert_eq!(
            more.count, 7,
            "10 reactors minus the first two chips (2 + 1)"
        );
        let mine = view_of(&rs, &["h8"]).unwrap();
        let mine_chip = mine.chips.iter().position(|c| c.mine).unwrap();
        assert_eq!(mine.more.as_ref().unwrap().mine, mine_chip >= 2);
        // Ours in the first two chips: not in "more".
        let rs = [
            reaction("a1", THUMB, 1),
            reaction("b2", THUMB, 2),
            reaction("c3", HEART, 3),
            reaction("c4", HEART, 4),
            reaction("d4", JOY, 5),
            reaction("e5", CRY, 6),
        ];
        let v = view_of(&rs, &["a1"]).unwrap();
        assert!(v.chips[..2].iter().any(|c| c.mine) && !v.more.as_ref().unwrap().mine);
        assert_eq!(v.more.as_ref().unwrap().count, 2);
        let json = serde_json::to_value(&v).unwrap();
        assert_eq!(json["more"], serde_json::json!({"count": 2, "mine": false}));
        // Three groups or fewer: none.
        assert!(view_of(&rs[..5], &[]).unwrap().more.is_none());
    }

    #[test]
    fn view_from_a_record_names_nobody_and_shows_no_ids() {
        // The record-only view has no names and no account: every reactor
        // is "Unknown member", nobody is us, and no id is in the JSON.
        let mut m = message(vec![]);
        m.reactions = vec![reaction(ACI_A, THUMB, 2), reaction(ACI_B, THUMB, 1)];
        let v = MessageView::from(&m);
        let rv = v.reactions.as_ref().unwrap();
        assert_eq!(chips(rv), vec![(THUMB, 2, false)]);
        assert!(rv.by.iter().all(|r| r.name == crate::names::UNKNOWN_MEMBER));
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains("aaaaaaaa") && !json.contains("bbbbbbbb"));
        // No reactions: the field is left out of the JSON.
        let none = MessageView::from(&message(vec![]));
        assert!(none.reactions.is_none());
        assert!(
            serde_json::to_value(&none)
                .unwrap()
                .get("reactions")
                .is_none()
        );
    }

    #[test]
    fn reaction_debug_is_redacted() {
        let r = reaction(ACI_A, UNICORN, 12345);
        let mut m = full_v7_message();
        m.reactions.push(reaction(&aci_n(9), UNICORN, 1));
        let v = view_of(&m.reactions, &[]).unwrap();
        let mut mv = MessageView::from(&m);
        mv.reactions = Some(v.clone());
        let all = [
            format!("{r:?}"),
            format!("{:?}", m.reactions),
            format!("{m:?}"),
            format!("{:?}", MessageRecord::V7(m.clone())),
            format!("{v:?}"),
            format!("{:?}", v.chips),
            format!("{:?}", v.by),
            format!("{:?}", v.more),
            format!("{mv:?}"),
        ];
        for d in &all {
            for secret in [UNICORN, "aaaaaaaa", "bbbbbbbb", "cccccccc", "name-"] {
                assert!(!d.contains(secret), "{secret} in {d}");
            }
        }
        // What may show: counts, the groups and the timestamp.
        assert!(all[0].contains("12345"));
        assert!(all[4].contains("mine"));
    }

    // ------------------------------------- V8: revision ranges, failed delete

    #[test]
    fn v8_keeps_revision_ranges_and_a_failed_delete_and_reads_v7() {
        let mut m = full_v7_message();
        m.revisions = vec![Revision {
            ts: m.ts,
            body: "first".into(),
            attachments: vec![],
            ranges: vec![BodyRange::Style {
                start: 0,
                length: 1,
                style: Style::Bold,
            }],
        }];
        m.edited_at = Some(m.ts + 1);
        let bytes = encode_v8(&m).unwrap();
        assert_eq!(bytes[0], 8, "V8 tag");
        assert_eq!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V8(m.clone())
        );
        // The V7 payload stays the head of V8.
        let v7 = v7_bytes(&m);
        assert!(bytes[1..].starts_with(&v7[1..]), "V7 payload unchanged");
        // V7 still reads: no revision ranges, no failed delete.
        let old = decode_message(&v7).unwrap();
        assert!(old.revisions.iter().all(|r| r.ranges.is_empty()));
        assert_eq!(old.delete_failed, None);
        // A failed delete only on our own tombstone.
        let mut t = m.clone();
        t.delete_failed = Some(5);
        assert!(encode_message(&t).is_err(), "not a tombstone");
        // Revision ranges out of bounds, or one list too few, are errors.
        let mut many = m.clone();
        many.revisions[0].ranges = (0..=MAX_RANGES as u32)
            .map(|i| BodyRange::Style {
                start: i,
                length: 1,
                style: Style::Bold,
            })
            .collect();
        assert!(encode_message(&many).is_err());
        let mut short = bytes.to_vec();
        // Drop the last three option bytes and the last list: truncated.
        short.truncate(short.len() - 4);
        assert!(decode_message(&short).is_err());
    }

    /// The `V8` layout pinned byte for byte, independent of
    /// [`v8_payload`] (which the `V9` writer shares): a stored `V8` record
    /// must keep decoding, and the head of `V9` must stay this layout.
    #[test]
    fn v8_record_bytes_are_pinned() {
        let mut m = message(vec![]);
        m.revisions = vec![Revision {
            ts: m.ts - 1,
            body: "h".into(),
            attachments: vec![],
            ranges: vec![BodyRange::Style {
                start: 0,
                length: 1,
                style: Style::Bold,
            }],
        }];
        m.edited_at = Some(m.ts + 1);
        let bytes = encode_v8(&m).unwrap();
        let str_ = |s: &str| [&[s.len() as u8][..], s.as_bytes()].concat();
        // Postcard varints of 1_700_000_000_000, + 123, - 1, + 1.
        let ts = [128, 208, 149, 255, 188, 49];
        let received = [251, 208, 149, 255, 188, 49];
        let earlier = [255, 207, 149, 255, 188, 49];
        let later = [129, 208, 149, 255, 188, 49];
        let want = [
            &[8][..], // tag V8
            // The V2 payload: id, conv id, sender, ts, body, outgoing,
            // status (received), received ts, no attachments, no timers.
            &str_("11111111-2222-4333-8444-555555555555.1700000000000"),
            &str_("11111111-2222-4333-8444-555555555555"),
            &str_("11111111-2222-4333-8444-555555555555"),
            &ts,
            &str_("hi"),
            &[0, 0],
            &received,
            &[0, 0, 0],
            // V4: no not_delivered, not_kept none.
            &[0, 0],
            // V5: one revision (ts, body, no attachments), edited_at,
            // not deleted, no index_ts.
            &[1],
            &earlier,
            &str_("h"),
            &[0],
            &[1],
            &later,
            &[0, 0],
            // V6: no quote, no ranges; V7: no reactions.
            &[0, 0, 0],
            // V8: one list of revision ranges with one style (variant 1,
            // start 0, length 1, bold), no delete_failed, no edit_failed,
            // no delivered_some.
            &[1, 1, 1, 0, 1, 0],
            &[0, 0, 0],
        ]
        .concat();
        assert_eq!(&bytes[..], &want[..]);
        assert_eq!(
            MessageRecord::decode(&want).unwrap(),
            MessageRecord::V8(m.clone())
        );
        // The V9 head is the V8 layout: tag 9, the same payload, then the
        // (empty) audio list.
        let v9 = encode_v9(&m).unwrap();
        assert_eq!(v9[0], 9);
        assert_eq!(&v9[1..v9.len() - 1], &bytes[1..]);
        assert_eq!(v9[v9.len() - 1], 0, "no attachments: an empty list");
        // Stored V9 and V10 records of these literal bytes keep decoding:
        // V9 = tag 9, the V8 payload, an empty audio list; V10 = tag 10,
        // the V9 payload, no call line.
        let lit_v9 = [&[9][..], &want[1..], &[0]].concat();
        assert_eq!(
            MessageRecord::decode(&lit_v9).unwrap(),
            MessageRecord::V9(m.clone())
        );
        let lit_v10 = [&[10][..], &want[1..], &[0, 0]].concat();
        assert_eq!(
            MessageRecord::decode(&lit_v10).unwrap(),
            MessageRecord::V10(m.clone())
        );
        // The writer writes V10, byte for byte those.
        assert_eq!(&encode_message(&m).unwrap()[..], &lit_v10[..]);
    }

    // ------------------------------------------------- V9: audio metadata

    fn audio_attachment(seed: u8, content_type: &str, audio: Option<AudioMeta>) -> AttachmentRef {
        let mut a = attachment(seed);
        a.content_type = content_type.into();
        a.file_name = None;
        a.audio = audio;
        a
    }

    fn meta(waveform: &[u8], duration_ms: Option<u32>) -> Option<AudioMeta> {
        Some(AudioMeta {
            waveform: waveform.to_vec(),
            duration_ms,
        })
    }

    #[test]
    fn v9_roundtrips_audio_meta_and_v8_reads_without_it() {
        let mut m = full_v7_message();
        m.attachments = vec![
            audio_attachment(1, "audio/mpeg", meta(&[0, 128, 255], Some(1500))),
            attachment(2),
        ];
        let bytes = encode_v9(&m).unwrap();
        assert_eq!(bytes[0], 9, "V9 tag");
        assert_eq!(
            MessageRecord::decode(&bytes).unwrap(),
            MessageRecord::V9(m.clone())
        );
        // The writer (V10) keeps the V9 payload as its head.
        let v10 = encode_message(&m).unwrap();
        assert_eq!(v10[0], 10, "V10 tag");
        assert_eq!(&v10[1..], &[&bytes[1..], &[0]].concat()[..]);
        // The V8 payload stays the head of V9; the tail is one entry per
        // attachment: Some(waveform [0, 128, 255], Some(1500)), None.
        let v8 = encode_v8(&m).unwrap();
        assert!(bytes[1..].starts_with(&v8[1..]), "V8 payload unchanged");
        assert_eq!(
            &bytes[v8.len()..],
            &[2, 1, 3, 0, 128, 255, 1, 0xdc, 0x0b, 0][..]
        );
        // A stored V8 reads with no audio metadata.
        let old = MessageRecord::decode(&v8).unwrap();
        let MessageRecord::V8(old) = old else {
            panic!("V8 expected")
        };
        assert!(old.attachments.iter().all(|a| a.audio.is_none()));
        let mut bare = m.clone();
        bare.attachments[0].audio = None;
        assert_eq!(old, bare);
        // The list must have one entry per attachment.
        let mut short = v8.to_vec();
        short[0] = V9;
        short.extend_from_slice(&[1, 0]);
        assert!(decode_message(&short).is_err(), "one entry too few");
        let mut long = v8.to_vec();
        long[0] = V9;
        long.extend_from_slice(&[3, 0, 0, 0]);
        assert!(decode_message(&long).is_err(), "one entry too many");
        let mut missing = v8.to_vec();
        missing[0] = V9;
        assert!(decode_message(&missing).is_err(), "V9 needs its list");
        // Metadata on a non-audio type is an error on write and read.
        let mut png = m.clone();
        png.attachments[1].audio = meta(&[1], None);
        assert!(encode_message(&png).is_err());
        let mut forged = v8.to_vec();
        forged[0] = V9;
        forged.extend_from_slice(&[2, 0, 1, 1, 1, 0]);
        assert!(decode_message(&forged).is_err(), "meta on image/jpeg");
        let mut ok = v8.to_vec();
        ok[0] = V9;
        ok.extend_from_slice(&[2, 1, 1, 7, 0, 0]);
        assert_eq!(
            decode_message(&ok).unwrap().attachments[0].audio,
            meta(&[7], None)
        );
        // Out of bounds: an error on write and read.
        for bad in [
            meta(&[0; MAX_WAVEFORM + 1], None),
            meta(&[], Some(MAX_AUDIO_DURATION_MS + 1)),
            // Empty: no waveform and no duration is `None`, not a meta.
            meta(&[], None),
        ] {
            let mut b = m.clone();
            b.attachments[0].audio = bad.clone();
            assert!(encode_message(&b).is_err(), "{bad:?}");
            let mut raw = v8.to_vec();
            raw[0] = V9;
            raw.push(2);
            let a = persist::AudioMetaV9::from(bad.as_ref().unwrap());
            raw.extend_from_slice(&postcard::to_allocvec(&Some(a)).unwrap());
            raw.push(0);
            assert!(decode_message(&raw).is_err(), "{bad:?}");
        }
        // The edges are kept.
        let mut edge = m.clone();
        edge.attachments[0].audio = meta(&[9; MAX_WAVEFORM], Some(MAX_AUDIO_DURATION_MS));
        assert_eq!(
            decode_message(&encode_message(&edge).unwrap()).unwrap(),
            edge
        );
        // Revisions keep none: their attachments' audio is not written.
        let mut edited = m.clone();
        edited.revisions = vec![Revision {
            ts: m.ts,
            body: "first".into(),
            attachments: m.attachments.clone(),
            ranges: vec![],
        }];
        edited.edited_at = Some(m.ts + 1);
        let back = decode_message(&encode_message(&edited).unwrap()).unwrap();
        assert_eq!(back.attachments, edited.attachments);
        assert!(
            back.revisions[0]
                .attachments
                .iter()
                .all(|a| a.audio.is_none())
        );
    }

    #[test]
    fn view_marks_voice_notes_and_carries_their_waveform() {
        let mut flagged = audio_attachment(1, "audio/mpeg", meta(&[0, 128, 255], Some(1500)));
        flagged.flags = 1;
        flagged.file_name = Some("x.mp3".into());
        let legacy = audio_attachment(2, "audio/aac", None);
        let mut empty_name = audio_attachment(3, "audio/aac", meta(&[], Some(10)));
        empty_name.file_name = Some(String::new());
        let mut song = audio_attachment(4, "audio/mpeg", None);
        song.flags = 0;
        song.file_name = Some("song.mp3".into());
        let aiff = audio_attachment(5, "audio/aiff", None);
        let m = message(vec![flagged, legacy, empty_name, song, aiff]);
        let view = MessageView::from(&m);
        let v = jv(&view);
        let a = &v["attachments"];
        assert_eq!(a[0]["voice"], json!(true));
        assert_eq!(a[0]["waveform"], json!([0, 128, 255]));
        assert_eq!(a[0]["durationMs"], json!(1500));
        assert_eq!(a[1]["voice"], json!(true), "audio without a file name");
        assert!(a[1].get("waveform").is_none());
        assert!(a[1].get("durationMs").is_none());
        assert_eq!(a[2]["voice"], json!(true), "an empty file name");
        assert!(a[2].get("waveform").is_none(), "an empty waveform is none");
        assert_eq!(a[2]["durationMs"], json!(10));
        assert!(a[3].get("voice").is_none(), "a named song is no voice note");
        assert!(a[4].get("voice").is_none(), "AIFF is not audio (Desktop)");
        assert_eq!(view.attachments[0].waveform, Some(vec![0, 128, 255]));
        // The JSON reads back.
        let back: MessageView = serde_json::from_value(v).unwrap();
        assert_eq!(back, view);
    }

    // ------------------------------------------------- V10: call lines

    /// An incoming call line of `status` (call id 1234; a group line in a
    /// `g:` chat), with `creator`.
    fn call_line(group: bool, status: CallStatus, creator: Option<&str>) -> Message {
        let mut m = message(vec![]);
        m.body = String::new();
        m.status = MessageStatus::Read;
        if group {
            m.conv_id = format!("g:{}", "ab".repeat(32));
        }
        m.call = Some(CallLine {
            call_id: 1234,
            group,
            video: true,
            incoming: true,
            status,
            creator: creator.map(Into::into),
        });
        m
    }

    #[test]
    fn v10_roundtrips_call_lines_and_v9_reads_without_them() {
        let direct = call_line(false, CallStatus::Missed, None);
        let mut group = call_line(true, CallStatus::GenericGroupCall, Some(ACI_A));
        group.call.as_mut().unwrap().call_id = u64::MAX;
        group.expires_in_ms = Some(60_000);
        group.expires_at = Some(1_700_000_060_000);
        for m in [&direct, &group] {
            let bytes = encode_message(m).unwrap();
            assert_eq!(bytes[0], 10, "V10 tag");
            assert_eq!(
                MessageRecord::decode(&bytes).unwrap(),
                MessageRecord::V10(m.clone())
            );
            // The V10 head is the V9 layout: the line's message without
            // its call, as V9 wrote it, then the call line.
            let mut bare = m.clone();
            bare.call = None;
            let v9 = encode_v9(&bare).unwrap();
            assert!(bytes[1..].starts_with(&v9[1..]), "V9 payload unchanged");
            // A V9 record reads with no call line.
            assert_eq!(MessageRecord::decode(&v9).unwrap(), MessageRecord::V9(bare));
        }
        // The tails, byte for byte: Some, call id varint, group, video,
        // incoming, status by declaration order, creator.
        let bytes = encode_message(&direct).unwrap();
        let mut bare = direct.clone();
        bare.call = None;
        let v9 = encode_v9(&bare).unwrap();
        assert_eq!(&bytes[v9.len()..], &[1, 0xd2, 0x09, 0, 1, 1, 2, 0][..]);
        let bytes = encode_message(&group).unwrap();
        let tail = [
            &[1][..],
            &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            &[1, 1, 1, 5, 1, ACI_A.len() as u8],
            ACI_A.as_bytes(),
        ]
        .concat();
        assert!(bytes.ends_with(&tail), "group tail");
        // Every status roundtrips in a kind it fits.
        for (group, status) in [
            (false, CallStatus::Pending),
            (false, CallStatus::Accepted),
            (false, CallStatus::Declined),
            (true, CallStatus::Accepted),
            (true, CallStatus::Missed),
            (true, CallStatus::Declined),
            (true, CallStatus::Ringing),
            (true, CallStatus::OutgoingRing),
            (true, CallStatus::Joined),
        ] {
            let mut m = call_line(group, status, None);
            m.call.as_mut().unwrap().incoming = status != CallStatus::OutgoingRing;
            m.call.as_mut().unwrap().video = group;
            assert_eq!(
                decode_message(&encode_message(&m).unwrap()).unwrap(),
                m,
                "{status:?}"
            );
        }
        // A call line with content, ours, unread, deleted, a status of the
        // other kind or a creator where none goes: an error on write and
        // read.
        let mut bad: Vec<(&str, Message)> = vec![];
        let mut b = direct.clone();
        b.body = "x".into();
        bad.push(("a body", b));
        let mut b = direct.clone();
        b.attachments = vec![attachment(1)];
        bad.push(("an attachment", b));
        let mut b = direct.clone();
        b.outgoing = true;
        bad.push(("outgoing", b));
        let mut b = direct.clone();
        b.status = MessageStatus::Received;
        bad.push(("not read", b));
        let mut b = direct.clone();
        b.deleted = true;
        bad.push(("deleted", b));
        let mut b = direct.clone();
        b.revisions = vec![Revision {
            ts: b.ts - 1,
            body: String::new(),
            attachments: vec![],
            ranges: vec![],
        }];
        b.edited_at = Some(b.ts + 1);
        bad.push(("revisions", b));
        let mut b = direct.clone();
        b.index_ts = vec![b.ts + 5];
        bad.push(("index ts", b));
        let mut b = direct.clone();
        b.reactions = vec![reaction(ACI_A, "\u{1F44D}", 5)];
        bad.push(("a reaction", b));
        let mut b = direct.clone();
        b.ranges = vec![BodyRange::Style {
            start: 0,
            length: 0,
            style: Style::Bold,
        }];
        bad.push(("ranges", b));
        let mut b = direct.clone();
        b.quote = full_v6_message().quote;
        assert!(b.quote.is_some());
        bad.push(("a quote", b));
        let mut b = direct.clone();
        b.not_delivered = vec![Aci::from_uuid_bytes([7; 16])];
        bad.push(("not delivered", b));
        let mut b = direct.clone();
        b.not_kept = Some(NotKept::Full);
        bad.push(("not kept", b));
        bad.push(("pending group", call_line(true, CallStatus::Pending, None)));
        for status in [
            CallStatus::Ringing,
            CallStatus::GenericGroupCall,
            CallStatus::OutgoingRing,
            CallStatus::Joined,
        ] {
            bad.push(("group status on direct", call_line(false, status, None)));
        }
        bad.push((
            "creator on direct",
            call_line(false, CallStatus::Missed, Some(ACI_A)),
        ));
        let mut b = call_line(true, CallStatus::GenericGroupCall, Some(ACI_A));
        b.call.as_mut().unwrap().incoming = false;
        bad.push(("creator on outgoing group", b));
        bad.push((
            "empty creator",
            call_line(true, CallStatus::GenericGroupCall, Some("")),
        ));
        let long = "a".repeat(MAX_CALL_CREATOR_BYTES + 1);
        bad.push((
            "long creator",
            call_line(true, CallStatus::GenericGroupCall, Some(&long)),
        ));
        for (what, m) in &bad {
            assert!(encode_message(m).is_err(), "write: {what}");
            assert!(
                decode_message(&encode_v10_unchecked(m)).is_err(),
                "read: {what}"
            );
            // The control: the same record without its call line is valid,
            // so the call line's own check is what refuses it.
            let mut plain = m.clone();
            plain.call = None;
            assert!(encode_message(&plain).is_ok(), "control write: {what}");
            assert_eq!(
                decode_message(&encode_v10_unchecked(&plain)).unwrap(),
                plain,
                "control read: {what}"
            );
        }
        // The edges are kept.
        let edge = "a".repeat(MAX_CALL_CREATOR_BYTES);
        let m = call_line(true, CallStatus::Ringing, Some(&edge));
        assert_eq!(decode_message(&encode_message(&m).unwrap()).unwrap(), m);
        // An unknown status, a non-bool flag or a missing tail: errors.
        let ok = encode_message(&direct).unwrap().to_vec();
        let n = ok.len();
        let mut status = ok.clone();
        status[n - 2] = 8;
        assert!(decode_message(&status).is_err(), "unknown status");
        let mut flag = ok.clone();
        flag[n - 5] = 2;
        assert!(decode_message(&flag).is_err(), "group flag 2");
        assert!(decode_message(&ok[..n - 1]).is_err(), "truncated");
        assert!(decode_message(&v9[..]).is_ok());
        let mut missing = v9.to_vec();
        missing[0] = V10;
        assert!(decode_message(&missing).is_err(), "V10 needs its call");
        let mut trailing = ok.clone();
        trailing.push(0);
        assert!(decode_message(&trailing).is_err(), "trailing byte");
        // `Debug` shows neither the call id nor the creator.
        let dbg = format!("{:?}", group);
        assert!(!dbg.contains(ACI_A) && !dbg.contains(&u64::MAX.to_string()));
        let dbg = format!("{:?}", direct.call.unwrap());
        assert!(!dbg.contains("1234"), "{dbg}");
    }

    /// Each status's stored byte (postcard variant index): a reorder of
    /// [`CallStatus`] would silently change stored lines.
    #[test]
    fn call_status_bytes_are_pinned() {
        for (status, byte) in [
            (CallStatus::Pending, 0u8),
            (CallStatus::Accepted, 1),
            (CallStatus::Missed, 2),
            (CallStatus::Declined, 3),
            (CallStatus::Ringing, 4),
            (CallStatus::GenericGroupCall, 5),
            (CallStatus::OutgoingRing, 6),
            (CallStatus::Joined, 7),
        ] {
            assert_eq!(
                postcard::to_allocvec(&status).unwrap(),
                [byte],
                "{status:?}"
            );
            assert_eq!(postcard::from_bytes::<CallStatus>(&[byte]).unwrap(), status);
        }
        assert!(postcard::from_bytes::<CallStatus>(&[8]).is_err());
    }

    #[test]
    fn call_index_record_is_strict() {
        let line = CallIndexRecord::Line {
            line_id: "a.7".into(),
            ts: 300,
        };
        let tomb = CallIndexRecord::Tombstone {
            expires_day: 20_045,
        };
        for r in [line.clone(), tomb.clone()] {
            let b = r.encode().unwrap();
            assert_eq!(CallIndexRecord::decode(&b).unwrap(), r);
        }
        let b = line.encode().unwrap();
        // Tag 1, Some, "a.7", ts varint 300, not deleted.
        assert_eq!(&b[..], &[1, 1, 3, b'a', b'.', b'7', 0xac, 0x02, 0][..]);
        // A tombstone: tag 1, no line id, its expiry day (varint 20045),
        // deleted. Nothing else.
        let t = tomb.encode().unwrap();
        assert_eq!(&t[..], &[1, 0, 0xcd, 0x9c, 0x01, 1][..]);
        let mut unknown = b.to_vec();
        unknown[0] = 2;
        assert!(CallIndexRecord::decode(&unknown).is_err(), "unknown tag");
        let mut trailing = b.to_vec();
        trailing.push(0);
        assert!(CallIndexRecord::decode(&trailing).is_err(), "trailing");
        let mut trailing = t.to_vec();
        trailing.push(0);
        assert!(
            CallIndexRecord::decode(&trailing).is_err(),
            "tombstone trailing"
        );
        assert!(CallIndexRecord::decode(&b[..b.len() - 1]).is_err(), "short");
        assert!(CallIndexRecord::decode(&[]).is_err(), "empty");
        let mut flag = b.to_vec();
        *flag.last_mut().unwrap() = 2;
        assert!(CallIndexRecord::decode(&flag).is_err(), "deleted 2");
        // Only the two fixed shapes: a tombstone never holds a line id and
        // its day is bounded; a line is never deleted and always names its
        // line.
        let raw = |id: Option<&str>, ts: u64, deleted: bool| {
            encode_tagged("call index", V1, &(id, ts, deleted)).unwrap()
        };
        for (what, bytes) in [
            ("tombstone without a day", raw(None, 0, true)),
            (
                "tombstone past the last day",
                raw(None, u64::from(MAX_TOMBSTONE_DAY) + 1, true),
            ),
            ("tombstone with a line id", raw(Some("a.7"), 20_045, true)),
            ("deleted line", raw(Some("a.7"), 300, true)),
            ("line without an id", raw(None, 300, false)),
            ("nothing", raw(None, 0, false)),
        ] {
            assert!(CallIndexRecord::decode(&bytes).is_err(), "{what}");
        }
        for day in [0, MAX_TOMBSTONE_DAY + 1] {
            assert!(
                CallIndexRecord::Tombstone { expires_day: day }
                    .encode()
                    .is_err(),
                "{day}"
            );
        }
        let last = CallIndexRecord::Tombstone {
            expires_day: MAX_TOMBSTONE_DAY,
        };
        assert_eq!(
            CallIndexRecord::decode(&last.encode().unwrap()).unwrap(),
            last
        );
        // The expiry day: the deletion's day (server time) + 45; none
        // without a time or past the last day.
        let day = 86_400_000;
        assert_eq!(
            CallIndexRecord::tombstone_for(20_000 * day + day - 1),
            Some(tomb.clone())
        );
        assert_eq!(CallIndexRecord::tombstone_for(0), None);
        assert_eq!(CallIndexRecord::tombstone_for(u64::MAX), None);
        // Expired only once the expiry day is over: at least 45 days.
        assert!(!tomb.tombstone_expired(20_045 * day + day - 1));
        assert!(tomb.tombstone_expired(20_046 * day));
        assert!(!line.tombstone_expired(u64::MAX), "a line never");
        // No M1 layout: a first byte >= 32 is no record.
        let mut m1 = vec![40u8];
        m1.extend_from_slice(&b[1..]);
        assert!(CallIndexRecord::decode(&m1).is_err(), "M1 bytes");
        // The line id is bounded on write and read.
        for id in [String::new(), "a".repeat(MAX_CALL_LINE_ID + 1)] {
            let r = CallIndexRecord::Line {
                line_id: id.clone(),
                ts: 1,
            };
            assert!(r.encode().is_err(), "{}", id.len());
            assert!(
                CallIndexRecord::decode(&raw(Some(id.as_str()), 1, false)).is_err(),
                "{}",
                id.len()
            );
        }
        let edge = CallIndexRecord::Line {
            line_id: "a".repeat(MAX_CALL_LINE_ID),
            ts: u64::MAX,
        };
        assert_eq!(
            CallIndexRecord::decode(&edge.encode().unwrap()).unwrap(),
            edge
        );
        // `Debug` redacts the line id; a tombstone shows only that it is
        // one (no day).
        assert!(!format!("{line:?}").contains("a.7"));
        assert_eq!(format!("{tomb:?}"), "CallIndexRecord::Tombstone");
        assert_eq!(NS_CALLIDX, "callidx");
        assert_eq!(call_index_key("g:ab", 1234), "g:ab/1234");
    }

    /// The UI's cross-check (plan Task 6 fix round 1): the call events and
    /// line views exactly as the core serializes them, kept in
    /// `ui/test/fixtures/core-call-events.json`, which `ui/test/protocol.test.mjs`
    /// parses with the UI's exact parsers. A serde change that renames or
    /// drops a key fails here until the fixture is regenerated
    /// (`UPDATE_FIXTURES=1 cargo test -p signal-web-core --lib core_call_events_fixture`), and
    /// then fails the UI test if the UI no longer reads it.
    #[test]
    fn core_call_events_fixture_matches_the_serialization() {
        let ring = |kind: &str, name: Option<&str>, others: &[&str], count: u32| RingView {
            kind: kind.into(),
            ringer_name: name.map(Into::into),
            others: others.iter().map(|s| (*s).to_owned()).collect(),
            others_count: count,
        };
        let direct = MessageView::from(&call_line(false, CallStatus::Missed, None));
        let mut group =
            MessageView::from(&call_line(true, CallStatus::GenericGroupCall, Some(ACI_A)));
        group.sender_name = Some("Ann".into());
        group.call.as_mut().unwrap().creator_name = Some("Ann".into());
        let gid = format!("g:{}", "ab".repeat(32));
        let events = vec![
            Event::CallRinging {
                conv_id: "11111111-2222-4333-8444-555555555555".into(),
                ring: ring("audio", None, &[], 0),
            },
            Event::CallRinging {
                conv_id: "11111111-2222-4333-8444-555555555555".into(),
                ring: ring("video", None, &[], 0),
            },
            Event::CallRinging {
                conv_id: gid.clone(),
                ring: ring("group", Some("Ann"), &["Bo", "Cy"], 4),
            },
            Event::CallRinging {
                conv_id: gid.clone(),
                ring: ring("group", Some("Ann"), &[], 0),
            },
            Event::CallRingEnded { conv_id: gid },
            Event::MessageAdded { message: direct },
            Event::MessageAdded { message: group },
        ];
        let text = serde_json::to_string_pretty(&events).unwrap() + "\n";
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../ui/test/fixtures/core-call-events.json");
        if std::env::var_os("UPDATE_FIXTURES").is_some() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        let stored = std::fs::read_to_string(&path).expect("the UI fixture exists");
        assert_eq!(
            stored, text,
            "regenerate with UPDATE_FIXTURES=1 and re-run the UI tests"
        );
    }

    #[test]
    fn call_line_view_carries_only_fixed_fields() {
        let mut group = call_line(true, CallStatus::GenericGroupCall, Some(ACI_A));
        group.call.as_mut().unwrap().call_id = 987_654_321;
        let view = MessageView::from(&group);
        let v = jv(&view);
        let call = v["call"].as_object().unwrap();
        let keys: Vec<&str> = call.keys().map(String::as_str).collect();
        assert_eq!(keys, ["group", "incoming", "status", "video"]);
        assert_eq!(
            v["call"],
            json!({"group": true, "video": true, "incoming": true, "status": "started"})
        );
        // No call id, no creator ACI anywhere in the JSON.
        let text = v.to_string();
        assert!(
            !text.contains("987654321") && !text.contains(ACI_A),
            "{text}"
        );
        assert!(!text.to_lowercase().contains("callid"), "{text}");
        for k in ["canReact", "canEdit", "canDelete", "editAnyTime"] {
            assert!(v.get(k).is_none(), "{k}");
        }
        assert!(!view.can_react && !view.can_edit && !view.can_delete);
        assert_eq!(v["body"], json!(""));
        assert_eq!(v["attachments"], json!([]));
        // A filled creator name is the only other key.
        let mut named = view.clone();
        named.call.as_mut().unwrap().creator_name = Some("Alice".into());
        let v = jv(&named);
        assert_eq!(v["call"]["creatorName"], json!("Alice"));
        assert_eq!(v["call"].as_object().unwrap().len(), 5);
        let back: MessageView = serde_json::from_value(v).unwrap();
        assert_eq!(back, named);
        assert!(!format!("{named:?}").contains("Alice"));
        // Each status as the UI sees it.
        for (status, want) in [
            (CallStatus::Pending, "pending"),
            (CallStatus::Accepted, "accepted"),
            (CallStatus::Missed, "missed"),
            (CallStatus::Declined, "declined"),
            (CallStatus::Ringing, "ringing"),
            (CallStatus::GenericGroupCall, "started"),
            (CallStatus::OutgoingRing, "started"),
            (CallStatus::Joined, "joined"),
        ] {
            assert_eq!(jv(&CallViewStatus::from(status)), json!(want));
        }
        // Even a forged view source that is ours offers no action.
        let mut ours = call_line(false, CallStatus::Accepted, None);
        ours.outgoing = true;
        ours.status = MessageStatus::Sent;
        ours.body = "x".into();
        let view = MessageView::from(&ours);
        assert!(!view.can_react && !view.can_edit && !view.can_delete && !view.edit_any_time);
        // Every other message has no `call` key.
        assert!(
            jv(&MessageView::from(&message(vec![])))
                .get("call")
                .is_none()
        );
    }
}
