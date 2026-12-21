// SPDX-License-Identifier: AGPL-3.0-only

//! Receiving quotes (replies) and body ranges (mentions, spoilers), following
//! Signal Desktop 8.42.0-alpha.1 (`docs/protocol/signal-facts.md`, section 4).
//!
//! # Body ranges
//!
//! [`parse_ranges`] is Desktop's `processBodyRange` + `filterAndClean`: a
//! range without a value, an explicit `NONE` style (Desktop asserts; we keep
//! the message) or an unknown style is dropped; a mention keeps only a valid
//! ACI (binary form first, else the string; stored canonical); at most
//! [`MAX_RANGES`] of each kind are kept, counted **after** the ACI check, in
//! list order. Offsets are not validated here (the views do that). A body
//! without text keeps no ranges.
//!
//! # Quotes
//!
//! [`parse_quote`] keeps what the sender said, bounded: the author ACI and
//! the target timestamp must be valid (else the quote is dropped and the body
//! stays, DIFFERS), the text is cut at [`MAX_QUOTE_TEXT`] bytes (spoilers
//! clamped to the cut), only the first attachment is kept, as a summary
//! without thumbnail, and a `groupId` that is not 32 bytes drops the quote.
//!
//! [`Receiver::settle_quote`] then runs as the message is stored, as Desktop's
//! `handleDataMessage` + `copyFromQuotedMessage` do: a quote with a `groupId`
//! is dropped unless the message is in a direct conversation and the quoted
//! author is us (incoming) or the peer (outgoing). The original is looked up
//! as `isQuoteAMatch` does (author, sent or edit timestamp, the quoting
//! conversation, or for a private reply the group's). Found: the quote's text
//! is the version of the original it names, its ranges the original's own
//! only when that is the current body, its attachment's type and name those
//! of the original's first one. Not found, in another conversation or
//! deleted: the sender's content stays and
//! [`Quote::referenced_not_found`] is set.
//!
//! # Late originals: the `quoteidx` namespace
//!
//! Desktop re-checks a flagged quote when it is rendered
//! (`doubleCheckMissingQuoteReference`). We have no render step in the core,
//! so the check happens when the original is stored: `quoteidx` maps
//! `<author>.<target ts>` of a quote whose original is **absent** to the ids
//! of the replies that point at it, at most [`MAX_QUOTE_REPLIES`] per key
//! (later replies stay flagged and are never re-copied). When a message is
//! stored, or an edit gives it a new timestamp, [`Receiver::settle_replies`]
//! reads the entry of that timestamp (one read), re-copies the content into
//! each flagged reply that now matches, writes the replies and deletes the
//! entry, all in the same buffered batch as the original. An entry is removed
//! with its reply ([`drop_quote_index`]: expiry, delete for everyone, an
//! edit that drops the quote). A reply whose original exists but does not
//! match (another conversation, deleted) is flagged but not indexed: that
//! can never change. A damaged entry reads as empty.
//!
//! # Deleted or removed originals: the `quotedby` namespace
//!
//! The owner's rule (deleted content and its traces must not survive)
//! outranks Desktop here, which keeps the copied text (signal-facts 4.5,
//! DIFFERS). Every reply whose stored quote holds content copied from a
//! stored original (live receive, transcripts, the import, a late
//! original's settle) is indexed under `quotedby/<author>.<target ts>`
//! ([`note_quoted_by`]); the entry loses it with its reply or its quote
//! ([`drop_quote_index`]). When the original is deleted for everyone
//! (`wipe_to_tombstone`, live and import) or removed (`expiry::remove`),
//! [`clear_quotes_of`] wipes the quotes of the replies in the entries of
//! its timestamp and of each of its edits' ([`wipe_quote`]: text, ranges,
//! attachment summary and file name zeroized and cleared, author and target
//! kept, [`QuoteKind::Removed`], shown as "Original message not found"),
//! and deletes the entries, in the same buffered write. An entry that
//! overflowed (more than [`MAX_QUOTE_REPLIES`] replies) makes it scan the
//! original's conversation for the rest; private replies (in direct chats)
//! beyond the bound are covered by the view, which never shows a quote's
//! content when its original is a tombstone. A reply whose original is
//! found deleted when the reply is stored or settled keeps none of the
//! sender's text either.

use super::*;
use crate::backup::proto as bp;
use crate::model::{
    BodyRange, MAX_QUOTE_TEXT, MAX_QUOTED_STRING, MAX_RANGES, Quote, QuoteKind, QuotedAttachment,
    Style, quote_in_bounds, ranges_in_bounds,
};
use std::collections::HashSet;

/// `quoteidx`: `<author>.<target ts>` -> ids of the replies whose quote of
/// it is flagged not found (at most [`MAX_QUOTE_REPLIES`]).
pub(crate) const NS_QUOTEIDX: &str = "quoteidx";

/// `quotedby`: `<author>.<target ts>` of a **stored** original (or of one
/// of its edits) -> ids of the replies whose quote holds content copied
/// from it (at most [`MAX_QUOTE_REPLIES`]), and whether more replies were
/// left out (overflow). Read when the original is deleted for everyone or
/// removed ([`clear_quotes_of`]).
pub(crate) const NS_QUOTEDBY: &str = "quotedby";

/// Most replies indexed under one original.
pub(crate) const MAX_QUOTE_REPLIES: usize = 32;

/// A valid ACI from its binary (preferred) or string form, as the canonical
/// service id string (Desktop `fromAciUuidBytesOrString`; PNIs are not ACIs).
fn parse_aci(binary: Option<&[u8]>, string: Option<&str>) -> Option<String> {
    match binary.filter(|b| !b.is_empty()) {
        Some(b) => {
            let bytes: [u8; 16] = b.try_into().ok()?;
            Some(Aci::from_uuid_bytes(bytes).service_id_string())
        }
        None => string
            .filter(|s| !s.is_empty())
            .and_then(Aci::parse_from_service_id_string)
            .map(|a| a.service_id_string()),
    }
}

/// The ranges of a body or quote text as stored (module docs).
pub(crate) fn parse_ranges(list: &[sp::BodyRange]) -> Vec<BodyRange> {
    use sp::body_range::{AssociatedValue as V, Style as S};
    let mut counts = [0usize; 6];
    let mut out = Vec::new();
    for r in list {
        let (start, length) = (r.start.unwrap_or(0), r.length.unwrap_or(0));
        let range = match &r.associated_value {
            None => continue,
            Some(V::Style(s)) => {
                let style = match S::try_from(*s) {
                    Ok(S::Bold) => Style::Bold,
                    Ok(S::Italic) => Style::Italic,
                    Ok(S::Spoiler) => Style::Spoiler,
                    Ok(S::Strikethrough) => Style::Strikethrough,
                    Ok(S::Monospace) => Style::Monospace,
                    Ok(S::None) | Err(_) => continue,
                };
                BodyRange::Style {
                    start,
                    length,
                    style,
                }
            }
            Some(V::MentionAci(s)) => {
                let Some(aci) = parse_aci(None, Some(s)) else {
                    continue;
                };
                BodyRange::Mention { start, length, aci }
            }
            Some(V::MentionAciBinary(b)) => {
                let Some(aci) = parse_aci(Some(b), None) else {
                    continue;
                };
                BodyRange::Mention { start, length, aci }
            }
        };
        let k = range.kind_index();
        if counts[k] >= MAX_RANGES {
            continue;
        }
        counts[k] += 1;
        out.push(range);
    }
    out
}

/// The ranges of `dm`'s body; none when it has no text (the body of such a
/// message is a placeholder or empty).
pub(super) fn body_ranges(dm: &sp::DataMessage) -> Vec<BodyRange> {
    if dm.body.as_deref().is_none_or(str::is_empty) {
        return vec![];
    }
    parse_ranges(&dm.body_ranges)
}

/// Desktop's `isValidContentType`: `type/subtype` of RFC 6838 name
/// characters, no parameters.
fn valid_content_type(s: &str) -> bool {
    fn name(p: &str) -> bool {
        let b = p.as_bytes();
        (1..=127).contains(&b.len())
            && b[0].is_ascii_alphanumeric()
            && b[1..]
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(c))
    }
    s.split_once('/').is_some_and(|(t, st)| name(t) && name(st))
}

/// `getContentTypeOrOctetStream`: a missing or invalid type is octet-stream.
fn content_type_or_octet(s: Option<&str>) -> String {
    match s {
        Some(t) if valid_content_type(t) => t.to_owned(),
        _ => APPLICATION_OCTET_STREAM.to_owned(),
    }
}

/// A file name for a quote's summary: empty is absent, longer than
/// [`MAX_QUOTED_STRING`] bytes is cut at a character boundary.
fn bounded_name(s: Option<&str>) -> Option<String> {
    let s = s.filter(|s| !s.is_empty())?;
    let mut cut = s.len().min(MAX_QUOTED_STRING);
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    Some(s[..cut].to_owned())
}

/// `text` cut at a character boundary within [`MAX_QUOTE_TEXT`] bytes, and
/// `ranges` (UTF-16 offsets of the old text) adjusted to the cut: a range
/// starting at or after the cut goes, a spoiler or other style running past
/// it is clamped to it (so it still hides every kept character), a mention
/// that does not fit whole goes. A text within the bound is returned as is.
fn bound_text(mut text: String, ranges: Vec<BodyRange>) -> (String, Vec<BodyRange>) {
    if text.len() <= MAX_QUOTE_TEXT {
        return (text, ranges);
    }
    let mut cut = MAX_QUOTE_TEXT;
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text.truncate(cut);
    let len = text.encode_utf16().count() as u64;
    let ranges = ranges
        .into_iter()
        .filter_map(|r| match r {
            BodyRange::Mention { start, length, aci } => {
                let end = u64::from(start) + u64::from(length);
                (u64::from(start) < len && end <= len).then_some(BodyRange::Mention {
                    start,
                    length,
                    aci,
                })
            }
            BodyRange::Style {
                start,
                length,
                style,
            } => {
                if u64::from(start) >= len {
                    return None;
                }
                let end = (u64::from(start) + u64::from(length)).min(len);
                Some(BodyRange::Style {
                    start,
                    length: u32::try_from(end - u64::from(start)).unwrap_or(u32::MAX),
                    style,
                })
            }
        })
        .collect();
    (text, ranges)
}

/// The quote of `dm` as the sender sent it, bounded (module docs); `None` if
/// there is none or it is unusable. Not yet matched with the original.
pub(super) fn parse_quote(dm: &sp::DataMessage) -> Option<Quote> {
    let q = dm.quote.as_ref()?;
    let author = parse_aci(q.author_aci_binary.as_deref(), q.author_aci.as_deref())?;
    let target_ts = q.id.filter(|t| *t > 0)?;
    // Empty is "no group"; anything else must be a 32-byte identifier. A
    // quote of an unreadable group is dropped, never made ordinary.
    let group_id = match q.group_id.as_deref().filter(|g| !g.is_empty()) {
        None => None,
        Some(g) => Some(<[u8; 32]>::try_from(g).ok()?),
    };
    let (text, ranges) = bound_text(
        q.text.clone().unwrap_or_default(),
        parse_ranges(&q.body_ranges),
    );
    let attachments = q
        .attachments
        .first()
        .map(|a| QuotedAttachment {
            content_type: content_type_or_octet(a.content_type.as_deref()),
            file_name: bounded_name(a.file_name.as_deref()),
        })
        .into_iter()
        .collect();
    let kind = match q
        .r#type
        .and_then(|t| sp::data_message::quote::Type::try_from(t).ok())
    {
        Some(sp::data_message::quote::Type::GiftBadge) => QuoteKind::GiftBadge,
        _ => QuoteKind::Normal,
    };
    Some(Quote {
        target_ts,
        author,
        text,
        ranges,
        attachments,
        kind,
        group_id,
        referenced_not_found: false,
    })
}

/// The ranges of an archive text (`Text.bodyRanges`, also a quote's), as
/// [`parse_ranges`] keeps those of a live message: they are mapped to the
/// wire's shape and go through the same validation (a `NONE`, unknown or
/// missing style, or a mention whose `mentionAci` is not 16 bytes, is
/// dropped; at most [`MAX_RANGES`] of each kind, counted after that check;
/// offsets are not checked here).
pub(crate) fn import_ranges(list: &[bp::BodyRange]) -> Vec<BodyRange> {
    use bp::body_range::{AssociatedValue as V, Style as S};
    let live: Vec<sp::BodyRange> = list
        .iter()
        .filter_map(|r| {
            let value = match r.associated_value.as_ref()? {
                V::MentionAci(b) => sp::body_range::AssociatedValue::MentionAciBinary(b.clone()),
                V::Style(s) => {
                    let style = match S::try_from(*s).ok()? {
                        S::Bold => sp::body_range::Style::Bold,
                        S::Italic => sp::body_range::Style::Italic,
                        S::Spoiler => sp::body_range::Style::Spoiler,
                        S::Strikethrough => sp::body_range::Style::Strikethrough,
                        S::Monospace => sp::body_range::Style::Monospace,
                        S::None => return None,
                    };
                    sp::body_range::AssociatedValue::Style(style as i32)
                }
            };
            Some(sp::BodyRange {
                start: Some(r.start),
                length: Some(r.length),
                associated_value: Some(value),
            })
        })
        .collect();
    parse_ranges(&live)
}

/// The quote of an archive message as stored, bounded like a live one
/// ([`parse_quote`]); `author` is the ACI string of the quote's `authorId`
/// recipient, which the caller resolves (an author it cannot name drops the
/// quote, so it is not asked here). A missing (or 0) `targetSentTimestamp`
/// is Desktop's "not found at the time the quote was made": target 0, the
/// sender's text kept, flagged (never indexed, nothing can match 0). The
/// archive has no `groupId`, so there are no private replies.
pub(crate) fn import_quote(q: &bp::Quote, author: String) -> Option<Quote> {
    let target = q.target_sent_timestamp.filter(|t| *t > 0);
    let (body, ranges) = match &q.text {
        Some(t) => (t.body.clone(), import_ranges(&t.body_ranges)),
        None => Default::default(),
    };
    let (text, ranges) = bound_text(body, ranges);
    let attachments = q
        .attachments
        .first()
        .map(|a| QuotedAttachment {
            content_type: content_type_or_octet(a.content_type.as_deref()),
            file_name: bounded_name(a.file_name.as_deref()),
        })
        .into_iter()
        .collect();
    let kind = match bp::quote::Type::try_from(q.r#type) {
        Ok(bp::quote::Type::GiftBadge) => QuoteKind::GiftBadge,
        _ => QuoteKind::Normal,
    };
    Some(Quote {
        target_ts: target.unwrap_or(0),
        author,
        text,
        ranges,
        attachments,
        kind,
        group_id: None,
        referenced_not_found: target.is_none(),
    })
}

/// How a settled quote is indexed when its reply is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settle {
    /// Not at all (no quote, no target, or nothing more can change).
    Unindexed,
    /// Flagged, its original absent: `quoteidx` ([`put_quote_index`]).
    Missing,
    /// Copied from a stored original: `quotedby` ([`note_quoted_by`]).
    Copied,
}

/// Wipe the content `q` holds of its original (zeroized, then cleared):
/// text, ranges (mention ACIs included), the attachment summary and its
/// file name. The author and the target stay; the quote becomes
/// [`QuoteKind::Removed`] and flagged not found.
pub(crate) fn wipe_quote(q: &mut Quote) {
    q.text.zeroize();
    q.text.clear();
    for r in &mut q.ranges {
        if let BodyRange::Mention { aci, .. } = r {
            aci.zeroize();
        }
    }
    q.ranges.clear();
    for a in &mut q.attachments {
        a.content_type.zeroize();
        if let Some(n) = a.file_name.as_mut() {
            n.zeroize();
        }
    }
    q.attachments.clear();
    q.kind = QuoteKind::Removed;
    q.referenced_not_found = true;
}

/// What the lookup of a quote's original found.
pub(crate) enum Original {
    /// Nothing is stored under the quote's author and timestamp.
    Missing,
    /// Something is stored, but it is not a match (another conversation or
    /// author, the reply itself, an unusable index entry).
    Unmatched,
    /// A match, deleted for everyone.
    Deleted,
    Found(Box<Message>),
}

/// `AttachmentPointer.Flags.GIF`.
const FLAG_GIF: u32 = 8;

/// The content type a quote shows for the original's attachment `o`:
/// `image/gif` for a GIF (a playable video with the GIF flag, Desktop's
/// `isGIF`, `getQuoteAttachment` L110-125), else its own (octet-stream if
/// invalid).
fn quoted_content_type(o: &crate::model::AttachmentRef) -> String {
    let playable = ["video/mp4", "video/ogg", "video/webm"];
    if o.flags & FLAG_GIF != 0 && playable.contains(&o.content_type.as_str()) {
        "image/gif".to_owned()
    } else {
        content_type_or_octet(Some(&o.content_type))
    }
}

/// The quote of a reply we send to `orig` (Desktop's `makeQuote`,
/// signal-facts 6.2): the newest version's timestamp, the original's
/// author, and its content copied as a received quote is
/// ([`copy_from`]: current body and ranges, bounded; first attachment's
/// type and name). `None` when the author is not an ACI. The caller
/// checks that `orig` may be replied to.
pub(crate) fn reply_quote(orig: &Message) -> Option<Quote> {
    let author = parse_aci(None, Some(&orig.sender))?;
    let mut q = Quote {
        target_ts: orig.edited_at.unwrap_or(orig.ts),
        author,
        text: String::new(),
        ranges: vec![],
        attachments: orig
            .attachments
            .first()
            .map(|_| QuotedAttachment {
                content_type: String::new(),
                file_name: None,
            })
            .into_iter()
            .collect(),
        kind: QuoteKind::Normal,
        group_id: None,
        referenced_not_found: false,
    };
    copy_from(&mut q, orig);
    quote_in_bounds(&q).then_some(q)
}

/// Copy the original's content into `q` (module docs), and clear the flag.
pub(crate) fn copy_from(q: &mut Quote, orig: &Message) {
    // The version the quote names: an older one has no ranges (DIFFERS from
    // Desktop's old text with the new ranges).
    // An older version without a body falls back to the current one, as
    // `getQuoteBodyText` (L19-27) does.
    let (text, current) = match orig
        .revisions
        .iter()
        .find(|r| r.ts == q.target_ts && !r.body.is_empty())
    {
        Some(r) => (r.body.clone(), false),
        None => (orig.body.clone(), true),
    };
    let (text, ranges) = bound_text(text, if current { orig.ranges.clone() } else { vec![] });
    q.text.zeroize();
    q.text = text;
    q.ranges = ranges;
    // Our messages are never gift badges: a quote claiming one is not.
    q.kind = QuoteKind::Normal;
    if let (Some(a), Some(o)) = (q.attachments.first_mut(), orig.attachments.first()) {
        // The sender's strings are overwritten: wiped first.
        a.content_type.zeroize();
        a.content_type = quoted_content_type(o);
        if let Some(n) = a.file_name.as_mut() {
            n.zeroize();
        }
        a.file_name = bounded_name(o.file_name.as_deref());
    }
    q.referenced_not_found = false;
}

/// Settle the quote of an imported message about to be stored in the
/// conversation it carries (reads only, nothing is written): as
/// [`Receiver::settle_quote`] does for a live one, find the original in
/// that conversation and copy from it, else keep the sender's text flagged.
/// `wiped` holds the ids of stored messages the same batch's tombstones are
/// about to wipe; they count as deleted already, so nothing of them is
/// copied. Returns how the caller indexes the quote ([`Settle`]): flagged
/// because the original is **absent** ([`put_quote_index`]), or copied
/// ([`note_quoted_by`]); an original that exists elsewhere can never
/// change, one that is deleted (or about to be wiped) leaves none of the
/// sender's content ([`wipe_quote`]), and a quote without a target is never
/// looked for.
pub(crate) async fn settle_imported_quote<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    message: &mut Message,
    wiped: &HashSet<String>,
) -> Result<Settle, CoreError> {
    if !ranges_in_bounds(&message.ranges) {
        message.ranges.clear();
    }
    let Some(mut q) = message.quote.take() else {
        return Ok(Settle::Unindexed);
    };
    let mut settle = Settle::Unindexed;
    if q.target_ts == 0 {
        q.referenced_not_found = true;
    } else {
        match lookup_original(store, &message.id, &q, &message.conv_id).await? {
            Original::Found(orig) if !wiped.contains(&orig.id) => {
                copy_from(&mut q, &orig);
                settle = Settle::Copied;
            }
            Original::Missing => {
                q.referenced_not_found = true;
                settle = Settle::Missing;
            }
            Original::Found(_) | Original::Deleted => wipe_quote(&mut q),
            Original::Unmatched => q.referenced_not_found = true,
        }
    }
    if !quote_in_bounds(&q) {
        wipe_quote(&mut q);
        return Ok(Settle::Unindexed);
    }
    message.quote = Some(q);
    Ok(settle)
}

pub(crate) fn quote_key(q: &Quote) -> String {
    format!("{}.{}", q.author, q.target_ts)
}

/// The `quoteidx` key `m`'s quote is indexed under: only a flagged quote
/// with a target is (one without, an import's "not found", is never looked
/// for).
pub(crate) fn index_key_of(m: &Message) -> Option<String> {
    m.quote
        .as_ref()
        .filter(|q| q.referenced_not_found && q.target_ts > 0)
        .map(quote_key)
}

/// The ids of one `quoteidx` entry: decoding rejects more than
/// [`MAX_QUOTE_REPLIES`] of them as it goes (no allocation from a length
/// prefix, no truncating afterwards).
struct BoundedIds(Vec<String>);

impl<'de> serde::Deserialize<'de> for BoundedIds {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = BoundedIds;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a short list of ids")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<BoundedIds, A::Error> {
                let mut ids = Vec::new();
                while let Some(id) = seq.next_element::<String>()? {
                    if ids.len() >= MAX_QUOTE_REPLIES {
                        return Err(serde::de::Error::custom("too many entries"));
                    }
                    ids.push(id);
                }
                Ok(BoundedIds(ids))
            }
        }
        d.deserialize_seq(V)
    }
}

/// The ids under a `quoteidx` key. A damaged entry, or one with more than
/// [`MAX_QUOTE_REPLIES`] ids (never written by us), reads as empty.
pub(crate) async fn read_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
) -> Result<Vec<String>, CoreError> {
    Ok(store
        .get_with(NS_QUOTEIDX, key, |v| {
            Ok(postcard::from_bytes::<BoundedIds>(v)
                .map(|b| b.0)
                .unwrap_or_default())
        })
        .await?
        .unwrap_or_default())
}

/// Index `m`'s flagged quote under its original (buffered): kept if there is
/// room, at most [`MAX_QUOTE_REPLIES`] per original.
pub(crate) async fn put_quote_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    let Some(key) = index_key_of(m) else {
        return Ok(());
    };
    let mut ids = read_index(store, &key).await?;
    if ids.len() >= MAX_QUOTE_REPLIES || ids.contains(&m.id) {
        return Ok(());
    }
    ids.push(m.id.clone());
    store.put(NS_QUOTEIDX, &key, &ids).await
}

/// Remove `m`'s entry from the index of its quote's original (buffered; the
/// entry goes when it is empty): `quoteidx` for a flagged quote, `quotedby`
/// for a copied one. Call it before the quote is cleared or `m` is removed.
/// Other quotes are not indexed and cost nothing.
pub(crate) async fn drop_quote_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    if let Some(key) = quoted_by_key_of(m) {
        let mut e = read_quoted_by(store, &key).await?;
        if let Some(i) = e.ids.iter().position(|id| *id == m.id) {
            e.ids.remove(i);
            write_quoted_by(store, &key, &e).await?;
        }
    }
    let Some(key) = index_key_of(m) else {
        return Ok(());
    };
    let mut ids = read_index(store, &key).await?;
    let Some(i) = ids.iter().position(|id| *id == m.id) else {
        return Ok(());
    };
    ids.remove(i);
    if ids.is_empty() {
        store.delete(NS_QUOTEIDX, &key).await
    } else {
        store.put(NS_QUOTEIDX, &key, &ids).await
    }
}

/// The `quotedby` key `m`'s quote is indexed under: only a quote that holds
/// copied content (not flagged, not removed, with a target).
pub(crate) fn quoted_by_key_of(m: &Message) -> Option<String> {
    m.quote
        .as_ref()
        .filter(|q| !q.referenced_not_found && q.kind != QuoteKind::Removed && q.target_ts > 0)
        .map(quote_key)
}

/// One `quotedby` entry: the replies (at most [`MAX_QUOTE_REPLIES`]) and
/// whether more were left out.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct QuotedBy {
    pub ids: Vec<String>,
    pub overflow: bool,
}

impl QuotedBy {
    /// Add reply `id`: kept if there is room, else the entry overflows.
    /// Whether it changed.
    pub(crate) fn add(&mut self, id: &str) -> bool {
        if self.ids.iter().any(|i| i == id) {
            return false;
        }
        if self.ids.len() >= MAX_QUOTE_REPLIES {
            return !std::mem::replace(&mut self.overflow, true);
        }
        self.ids.push(id.to_owned());
        true
    }
}

/// The `quotedby` entry under `key` (empty when absent). A damaged entry,
/// or one with more than [`MAX_QUOTE_REPLIES`] ids, reads as an empty one
/// that overflowed: whatever it named is found by the scan.
pub(crate) async fn read_quoted_by<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
) -> Result<QuotedBy, CoreError> {
    Ok(stored_quoted_by(store, key).await?.unwrap_or_default())
}

/// [`read_quoted_by`], `None` when no entry is stored.
async fn stored_quoted_by<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
) -> Result<Option<QuotedBy>, CoreError> {
    store
        .get_with(NS_QUOTEDBY, key, |v| {
            Ok(postcard::from_bytes::<(BoundedIds, bool)>(v)
                .map(|(ids, overflow)| QuotedBy {
                    ids: ids.0,
                    overflow,
                })
                .unwrap_or(QuotedBy {
                    ids: vec![],
                    overflow: true,
                }))
        })
        .await
}

/// Write `e` under `key` (buffered); an empty entry that never overflowed
/// is deleted.
pub(crate) async fn write_quoted_by<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &str,
    e: &QuotedBy,
) -> Result<(), CoreError> {
    if e.ids.is_empty() && !e.overflow {
        store.delete(NS_QUOTEDBY, key).await
    } else {
        store.put(NS_QUOTEDBY, key, &(&e.ids, e.overflow)).await
    }
}

/// Index reply `m`, whose quote holds content copied from its stored
/// original, under that original (buffered, one read).
pub(crate) async fn note_quoted_by<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    let Some(key) = quoted_by_key_of(m) else {
        return Ok(());
    };
    let mut e = read_quoted_by(store, &key).await?;
    if e.add(&m.id) {
        write_quoted_by(store, &key, &e).await?;
    }
    Ok(())
}

/// The `quotedby` keys of `orig`: its own id and each of its edits'
/// `<author>.<ts>` (a reply may name any version).
pub(crate) fn quoted_by_keys(orig: &Message) -> Vec<String> {
    let mut keys = vec![orig.id.clone()];
    for k in edit_index_keys(orig) {
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    keys
}

/// Wipe the quote of `r` if it holds content of the original named by one
/// of `keys` ([`wipe_quote`]); whether it did.
fn wipe_if_quoting(r: &mut Message, keys: &[String]) -> bool {
    if r.deleted {
        return false;
    }
    match r.quote.as_mut() {
        Some(q) if q.kind != QuoteKind::Removed && keys.contains(&quote_key(q)) => {
            wipe_quote(q);
            true
        }
        _ => false,
    }
}

/// `orig` is about to be deleted for everyone or removed (module docs):
/// wipe the copied quotes of the replies in its `quotedby` entries (and,
/// for an entry that overflowed, of every reply in its conversation that
/// quotes it), write them and delete the entries (buffered, the caller's
/// write; the caller holds the persist lock). Call it before `orig`'s
/// fields or index entries are cleared. Returns the replies changed (their
/// records as written), for a `MessageUpdated` each after the commit. A
/// reply record that cannot be decoded is skipped; a storage error is
/// returned.
pub(crate) async fn clear_quotes_of<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    orig: &Message,
) -> Result<Vec<Message>, CoreError> {
    let keys = quoted_by_keys(orig);
    let mut changed: Vec<Message> = vec![];
    let mut overflow = false;
    // The entries in one round, then the replies' `msgidx` entries and
    // records in one round each (not one read after the other per reply).
    let ks: Vec<(&str, &str)> = keys.iter().map(|k| (NS_QUOTEDBY, k.as_str())).collect();
    store.prefetch(&ks).await?;
    let mut stored = vec![];
    let mut ids: Vec<String> = vec![];
    for key in &keys {
        if let Some(e) = stored_quoted_by(store, key).await? {
            overflow |= e.overflow;
            ids.extend(
                e.ids
                    .iter()
                    .filter(|i| !ids.contains(i))
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            stored.push(key);
        }
    }
    if !ids.is_empty() {
        let ks: Vec<(&str, &str)> = ids.iter().map(|i| (NS_MSGIDX, i.as_str())).collect();
        store.prefetch(&ks).await?;
        let mut at: Vec<(String, &str)> = vec![];
        for id in &ids {
            if let Some(conv) = store.get::<String>(NS_MSGIDX, id).await? {
                at.push((msg_ns(&conv), id));
            }
        }
        let ks: Vec<(&str, &str)> = at.iter().map(|(ns, id)| (ns.as_str(), *id)).collect();
        store.prefetch(&ks).await?;
    }
    for id in &ids {
        let mut r = match find_message(store, id).await {
            Ok(Some(m)) => m,
            Ok(None) | Err(CoreError::Decode(_)) => continue,
            Err(e) => return Err(e),
        };
        if wipe_if_quoting(&mut r, &keys) {
            put_message(store, &r).await?;
            changed.push(r);
        }
    }
    for key in stored {
        store.delete(NS_QUOTEDBY, key).await?;
    }
    if overflow {
        for (_, mut r) in store
            .list_with_lenient(&msg_ns(&orig.conv_id), decode_message)
            .await?
        {
            if r.id == orig.id || changed.iter().any(|m| m.id == r.id) {
                continue;
            }
            if wipe_if_quoting(&mut r, &keys) {
                put_message(store, &r).await?;
                changed.push(r);
            }
        }
    }
    Ok(changed)
}

/// The first step of looking up the original of `q`, the quote of message
/// `reply_id`: what is stored under the quote's author and timestamp (an
/// edit's too). `Err` is the final answer when nothing usable is there.
async fn locate_original<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    reply_id: &str,
    q: &Quote,
) -> Result<Result<Box<Message>, Original>, CoreError> {
    if quote_key(q) == reply_id {
        return Ok(Err(Original::Unmatched));
    }
    Ok(match locate_target(store, &q.author, q.target_ts).await? {
        Located::Missing => Err(Original::Missing),
        Located::Dropped => Err(Original::Unmatched),
        Located::Found(m) => Ok(m),
    })
}

/// The second step: a stored `orig` is a match only if it is in
/// conversation `want` (the reply's own, or a private reply's group; `None`:
/// nowhere) and from the quoted author (`isQuoteAMatch`, module docs).
fn classify_original(
    orig: Box<Message>,
    reply_id: &str,
    q: &Quote,
    want: Option<&str>,
) -> Original {
    if want != Some(orig.conv_id.as_str()) || orig.sender != q.author || orig.id == reply_id {
        Original::Unmatched
    } else if orig.deleted {
        Original::Deleted
    } else {
        Original::Found(orig)
    }
}

/// Look up the original of `q`, the quote of message `reply_id`, which
/// must be in conversation `want` (the history import: no private replies).
pub(crate) async fn lookup_original<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    reply_id: &str,
    q: &Quote,
    want: &str,
) -> Result<Original, CoreError> {
    Ok(match locate_original(store, reply_id, q).await? {
        Ok(orig) => classify_original(orig, reply_id, q, Some(want)),
        Err(o) => o,
    })
}

impl<B: KvBackend + Clone> Receiver<B> {
    /// The conversation of the stored group with zkgroup identifier `gid`
    /// (one `groupidx` read). Groups saved before the index existed got
    /// their entry at unlock ([`Self::ensure_group_index`]), so nothing is
    /// scanned here.
    async fn group_conv_of(&self, gid: &[u8; 32]) -> Result<Option<String>, CoreError> {
        self.store.get::<String>(NS_GROUPIDX, &hex(gid)).await
    }

    /// Look up the original of `q`, the quote of message `reply_id` in
    /// conversation `conv_id` (`isQuoteAMatch`, module docs).
    async fn find_original(
        &self,
        conv_id: &str,
        reply_id: &str,
        q: &Quote,
    ) -> Result<Original, CoreError> {
        let orig = match locate_original(&self.store, reply_id, q).await? {
            Ok(orig) => orig,
            Err(o) => return Ok(o),
        };
        // A private reply looks in its group, never from a group chat.
        let want = match &q.group_id {
            None => Some(conv_id.to_owned()),
            Some(_) if conv_id.starts_with("g:") => None,
            Some(gid) => self.group_conv_of(gid).await?,
        };
        Ok(classify_original(orig, reply_id, q, want.as_deref()))
    }

    /// Settle the quote `message` carries, as sent (module docs): drop it by
    /// Desktop's group rules, find the original and copy from it, or flag it
    /// (an original found deleted leaves none of the sender's content,
    /// [`wipe_quote`]). Returns how the caller indexes the quote when it
    /// stores `message` ([`Settle`]).
    pub(super) async fn settle_quote(&self, message: &mut Message) -> Result<Settle, CoreError> {
        if !ranges_in_bounds(&message.ranges) {
            // Built within the bounds; a record that would not encode must
            // never poison the envelope.
            message.ranges.clear();
        }
        let Some(mut q) = message.quote.take() else {
            return Ok(Settle::Unindexed);
        };
        if q.group_id.is_some() {
            // The private-reply rules (`handleDataMessage` L442-460).
            let expected = if message.outgoing {
                message.conv_id.clone()
            } else {
                self.our_aci_str()
            };
            if message.conv_id.starts_with("g:") || q.author != expected {
                wipe_quote(&mut q);
                return Ok(Settle::Unindexed);
            }
        }
        let settle = match self
            .find_original(&message.conv_id, &message.id, &q)
            .await?
        {
            Original::Found(orig) => {
                copy_from(&mut q, &orig);
                Settle::Copied
            }
            Original::Missing => {
                q.referenced_not_found = true;
                Settle::Missing
            }
            Original::Unmatched => {
                q.referenced_not_found = true;
                Settle::Unindexed
            }
            // The original was deleted for everyone: nothing of it is kept
            // (owner's rule; Desktop keeps the sender's text, DIFFERS).
            Original::Deleted => {
                wipe_quote(&mut q);
                Settle::Unindexed
            }
        };
        if !quote_in_bounds(&q) {
            // Built within the bounds; a record that would not encode must
            // never poison the envelope.
            wipe_quote(&mut q);
            return Ok(Settle::Unindexed);
        }
        message.quote = Some(q);
        Ok(settle)
    }

    /// The message `ts` of `author` (or an edit with that timestamp) was just
    /// stored: re-copy it into the flagged replies waiting for it (module
    /// docs). One [`Event::MessageUpdated`] per changed reply. Buffered; the
    /// caller holds the persist lock.
    pub(super) async fn settle_replies(
        &self,
        author: &str,
        ts: u64,
    ) -> Result<Vec<Event>, CoreError> {
        let mut events = vec![];
        for reply in self.resettle_replies(author, ts).await? {
            events.push(self.updated_event(&reply).await?);
        }
        Ok(events)
    }

    /// [`Self::settle_replies`] without the events: the replies it changed
    /// (and wrote). A reply copied now is indexed in `quotedby`; one whose
    /// original turns out deleted (an import tombstone in an empty slot)
    /// keeps none of the sender's content ([`wipe_quote`]).
    pub(super) async fn resettle_replies(
        &self,
        author: &str,
        ts: u64,
    ) -> Result<Vec<Message>, CoreError> {
        let key = format!("{author}.{ts}");
        let ids = read_index(&self.store, &key).await?;
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let mut changed = vec![];
        let mut copied: Vec<String> = vec![];
        for id in ids {
            // A reply record that cannot be decoded is skipped; any other
            // error (storage) is returned and keeps the entry.
            let mut reply = match find_message(&self.store, &id).await {
                Ok(Some(m)) => m,
                Ok(None) | Err(CoreError::Decode(_)) => continue,
                Err(e) => return Err(e),
            };
            let Some(mut q) = reply.quote.clone() else {
                continue;
            };
            if reply.deleted || !q.referenced_not_found || q.author != author || q.target_ts != ts {
                continue;
            }
            match self.find_original(&reply.conv_id, &reply.id, &q).await? {
                Original::Found(orig) => {
                    copy_from(&mut q, &orig);
                    if !quote_in_bounds(&q) {
                        continue;
                    }
                    copied.push(reply.id.clone());
                }
                Original::Deleted => wipe_quote(&mut q),
                Original::Missing | Original::Unmatched => continue,
            }
            reply.quote = Some(q);
            put_message(&self.store, &reply).await?;
            changed.push(reply);
        }
        // Whatever did not match now never will (the original is stored).
        self.store.delete(NS_QUOTEIDX, &key).await?;
        if !copied.is_empty() {
            let mut e = read_quoted_by(&self.store, &key).await?;
            let mut dirty = false;
            for id in &copied {
                dirty |= e.add(id);
            }
            if dirty {
                write_quoted_by(&self.store, &key, &e).await?;
            }
        }
        Ok(changed)
    }
}
