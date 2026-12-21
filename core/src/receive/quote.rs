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

use super::*;
use crate::model::{
    BodyRange, MAX_QUOTE_TEXT, MAX_QUOTED_STRING, MAX_RANGES, Quote, QuoteKind, QuotedAttachment,
    Style, quote_in_bounds, ranges_in_bounds,
};

/// `quoteidx`: `<author>.<target ts>` -> ids of the replies whose quote of
/// it is flagged not found (at most [`MAX_QUOTE_REPLIES`]).
pub(crate) const NS_QUOTEIDX: &str = "quoteidx";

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
pub(super) fn parse_ranges(list: &[sp::BodyRange]) -> Vec<BodyRange> {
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

/// What the lookup of a quote's original found.
enum Original {
    /// Nothing is stored under the quote's author and timestamp.
    Missing,
    /// Something is stored, but it is not a match (another conversation or
    /// author, the reply itself, an unusable index entry).
    Unmatched,
    /// A match, deleted for everyone.
    Deleted,
    Found(Box<Message>),
}

/// Copy the original's content into `q` (module docs), and clear the flag.
fn copy_from(q: &mut Quote, orig: &Message) {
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
        a.content_type = content_type_or_octet(Some(&o.content_type));
        a.file_name = bounded_name(o.file_name.as_deref());
    }
    q.referenced_not_found = false;
}

fn quote_key(q: &Quote) -> String {
    format!("{}.{}", q.author, q.target_ts)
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
async fn read_index<B: KvBackend + Clone>(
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
    let Some(q) = m.quote.as_ref().filter(|q| q.referenced_not_found) else {
        return Ok(());
    };
    let key = quote_key(q);
    let mut ids = read_index(store, &key).await?;
    if ids.len() >= MAX_QUOTE_REPLIES || ids.contains(&m.id) {
        return Ok(());
    }
    ids.push(m.id.clone());
    store.put(NS_QUOTEIDX, &key, &ids).await
}

/// Remove `m`'s entry from the index of its quote's original (buffered; the
/// entry goes when it is empty). Call it before the quote is cleared or `m`
/// is removed. Only flagged quotes are indexed, so others cost nothing.
pub(crate) async fn drop_quote_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    let Some(q) = m.quote.as_ref().filter(|q| q.referenced_not_found) else {
        return Ok(());
    };
    let key = quote_key(q);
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

impl<B: KvBackend + Clone> Receiver<B> {
    /// The conversation of the stored group with zkgroup identifier `gid`.
    /// Groups saved before the `groupidx` index existed are indexed first
    /// (once per session, buffered under the persist lock the caller holds,
    /// committed with the envelope): see [`Self::ensure_group_index`], which
    /// cannot run inside [`Self::handle`] (it commits).
    async fn group_conv_of(&self, gid: &[u8; 32]) -> Result<Option<String>, CoreError> {
        if !self.group_index_ready.get() && !self.group_index_scanned.get() {
            backfill_group_index(&self.store).await?;
            self.group_index_scanned.set(true);
        }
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
        if quote_key(q) == reply_id {
            return Ok(Original::Unmatched);
        }
        let orig = match locate_target(&self.store, &q.author, q.target_ts).await? {
            Located::Missing => return Ok(Original::Missing),
            Located::Dropped => return Ok(Original::Unmatched),
            Located::Found(m) => m,
        };
        // A private reply looks in its group, never from a group chat.
        let want = match &q.group_id {
            None => Some(conv_id.to_owned()),
            Some(_) if conv_id.starts_with("g:") => None,
            Some(gid) => self.group_conv_of(gid).await?,
        };
        if want.as_deref() != Some(orig.conv_id.as_str())
            || orig.sender != q.author
            || orig.id == reply_id
        {
            return Ok(Original::Unmatched);
        }
        Ok(if orig.deleted {
            Original::Deleted
        } else {
            Original::Found(orig)
        })
    }

    /// Settle the quote `message` carries, as sent (module docs): drop it by
    /// Desktop's group rules, find the original and copy from it, or flag it.
    /// Returns `true` when the quote is flagged and its original is absent:
    /// the caller indexes it ([`put_quote_index`]) when it stores `message`.
    pub(super) async fn settle_quote(&self, message: &mut Message) -> Result<bool, CoreError> {
        if !ranges_in_bounds(&message.ranges) {
            // Built within the bounds; a record that would not encode must
            // never poison the envelope.
            message.ranges.clear();
        }
        let Some(mut q) = message.quote.take() else {
            return Ok(false);
        };
        if q.group_id.is_some() {
            // The private-reply rules (`handleDataMessage` L442-460).
            let expected = if message.outgoing {
                message.conv_id.clone()
            } else {
                self.our_aci_str()
            };
            if message.conv_id.starts_with("g:") || q.author != expected {
                q.text.zeroize();
                return Ok(false);
            }
        }
        let missing = match self
            .find_original(&message.conv_id, &message.id, &q)
            .await?
        {
            Original::Found(orig) => {
                copy_from(&mut q, &orig);
                false
            }
            Original::Missing => {
                q.referenced_not_found = true;
                true
            }
            Original::Unmatched | Original::Deleted => {
                q.referenced_not_found = true;
                false
            }
        };
        if !quote_in_bounds(&q) {
            // Built within the bounds; a record that would not encode must
            // never poison the envelope.
            q.text.zeroize();
            return Ok(false);
        }
        message.quote = Some(q);
        Ok(missing)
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
        let key = format!("{author}.{ts}");
        let ids = read_index(&self.store, &key).await?;
        if ids.is_empty() {
            return Ok(vec![]);
        }
        let mut events = vec![];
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
            let Original::Found(orig) = self.find_original(&reply.conv_id, &reply.id, &q).await?
            else {
                continue;
            };
            copy_from(&mut q, &orig);
            if !quote_in_bounds(&q) {
                continue;
            }
            reply.quote = Some(q);
            put_message(&self.store, &reply).await?;
            events.push(self.updated_event(&reply).await?);
        }
        // Whatever did not match now never will (the original is stored).
        self.store.delete(NS_QUOTEIDX, &key).await?;
        Ok(events)
    }
}
