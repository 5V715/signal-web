// SPDX-License-Identifier: AGPL-3.0-only

//! What a send carries besides its body and attachments: the quote of a
//! reply and the body's ranges (mentions), as Desktop sends them
//! (`docs/protocol/signal-facts.md` 6.2, 6.3).
//!
//! [`Compose`] holds them in the record's own shapes ([`Quote`],
//! [`BodyRange`]), so the stored outgoing message gets exactly what a
//! received one would; [`Compose::apply`] puts them on the `DataMessage`:
//! `Quote { id, authorAciBinary (16 bytes), text (absent when empty), the
//! attachment summary (content type and file name, never a thumbnail),
//! bodyRanges, type NORMAL }` and `bodyRanges` (mentions as
//! `mentionAciBinary`, styles as `style`), with `requiredProtocolVersion`
//! `MENTIONS` (6) when the body or the quote has ranges, else 0 (always
//! set, as Desktop)
//! (`SendMessage.preload.ts` L530-559, L578-583, L3085-3106). A quote whose
//! content was wiped ([`QuoteKind::Removed`]) goes with its author and id
//! only. Building the quote of a reply is the client's (it reads the
//! stored original); this module only maps.

use crate::CoreError;
use crate::model::{BodyRange, Message, Quote, QuoteKind, Style};
use crate::provision::proto as sp;
use crate::receive::{Original, copy_from, lookup_original, wipe_quote};
use crate::store::{EncryptedStore, KvBackend};
use libsignal_core::Aci;

/// `DataMessage.ProtocolVersion.MENTIONS` (`SignalService.proto` L384).
const PROTOCOL_MENTIONS: u32 = 6;

/// The quote and body ranges of an outgoing message (both empty for a
/// plain send).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Compose {
    pub(crate) quote: Option<Quote>,
    pub(crate) ranges: Vec<BodyRange>,
}

impl Compose {
    /// What the stored message `m` carries (a resend sends it as stored).
    pub(crate) fn of(m: &Message) -> Self {
        Self {
            quote: m.quote.clone(),
            ranges: m.ranges.clone(),
        }
    }

    /// Put the quote and ranges on `dm` (module docs).
    pub(crate) fn apply(&self, dm: &mut sp::DataMessage) {
        dm.body_ranges = wire_ranges(&self.ranges);
        dm.quote = self.quote.as_ref().map(wire_quote);
        let quote_ranges = dm.quote.as_ref().is_some_and(|q| !q.body_ranges.is_empty());
        // Desktop always sets it, 0 unless a feature needs more
        // (`SendMessage.preload.ts` L390, L553-558, L578-583, L734).
        dm.required_protocol_version = Some(if !dm.body_ranges.is_empty() || quote_ranges {
            PROTOCOL_MENTIONS
        } else {
            0
        });
    }
}

/// `compose` as it may be sent now, read again from `store` by a send
/// that holds the ACI lock, right before the `DataMessage` is built (a
/// delete for everyone handled since the quote was built must not let the
/// deleted content go out). A resend of the stored message `retry` sends
/// what that record holds now (its quote settled and, if its original was
/// deleted meanwhile, wiped); a record that is gone sends its quote wiped.
/// A new reply looks its original up again in `conv` ([`lookup_original`]):
/// found, its content is copied afresh; deleted, gone, unmatched or
/// expired by `server_now` ([`expired`], not yet swept), the quote is wiped
/// ([`wipe_quote`]). Reads only.
pub(crate) async fn fresh<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
    compose: &Compose,
    retry: Option<&Message>,
    server_now: Option<u64>,
) -> Result<Compose, CoreError> {
    if let Some(r) = retry {
        // The record as it is now (a quote wiped meanwhile stays wiped);
        // one that is gone or no longer decodes goes without its quote.
        let mut c = match crate::receive::get_message(store, conv, &r.id).await {
            Ok(Some(m)) => Compose::of(&m),
            Ok(None) | Err(CoreError::Decode(_)) => {
                let mut c = Compose::of(r);
                if let Some(q) = c.quote.as_mut() {
                    wipe_quote(q);
                }
                return Ok(c);
            }
            Err(e) => return Err(e),
        };
        // Its stored copy stays (Desktop resends the stored quote) unless
        // the original is deleted or expired by now (or unreadable).
        if let Some(q) = c.quote.as_mut() {
            check_stored_quote(store, conv, q, server_now).await?;
        }
        return Ok(c);
    }
    let mut c = compose.clone();
    if let Some(q) = c.quote.as_mut()
        && q.kind != QuoteKind::Removed
    {
        // An original that no longer decodes is wiped too: rot never
        // blocks a send, and wiping is the safe side.
        match lookup_original(store, "", q, conv).await {
            Ok(Original::Found(orig)) if !expired(&orig, server_now) => copy_from(q, &orig),
            Ok(_) | Err(CoreError::Decode(_)) => wipe_quote(q),
            Err(e) => return Err(e),
        }
    }
    Ok(c)
}

/// A stored quote `q` of conversation `conv` as it may be sent again now
/// (a resend, an edit; the caller holds the ACI lock): the stored copy
/// stays (Desktop sends the stored quote) unless its original is deleted
/// for everyone, expired by `server_now` ([`expired`]) or unreadable: then
/// it is wiped ([`wipe_quote`]). Reads only.
pub(crate) async fn check_stored_quote<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
    q: &mut Quote,
    server_now: Option<u64>,
) -> Result<(), CoreError> {
    if q.kind == QuoteKind::Removed {
        return Ok(());
    }
    match lookup_original(store, "", q, conv).await {
        Ok(Original::Found(o)) if expired(&o, server_now) => wipe_quote(q),
        Ok(Original::Deleted) | Err(CoreError::Decode(_)) => wipe_quote(q),
        Ok(_) => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Whether `m`'s disappearing timer ran out by Signal server time
/// `server_now` (the sweep's clock; unknown: the sweep would not run
/// either, so not expired): it counts as gone even before the sweep.
pub(crate) fn expired(m: &Message, server_now: Option<u64>) -> bool {
    matches!((m.expires_at, server_now), (Some(at), Some(now)) if at <= now)
}

/// The 16 raw UUID bytes of an ACI service id string; `None` if it is not
/// one (never sent then).
fn aci_bytes(s: &str) -> Option<Vec<u8>> {
    Aci::parse_from_service_id_string(s).map(|a| uuid::Uuid::from(a).as_bytes().to_vec())
}

/// `toBodyRange`: mentions as `mentionAciBinary`, styles as `style`. A
/// mention whose ACI does not parse is left out.
pub(crate) fn wire_ranges(ranges: &[BodyRange]) -> Vec<sp::BodyRange> {
    use sp::body_range::{AssociatedValue as V, Style as S};
    ranges
        .iter()
        .filter_map(|r| {
            let (start, length, value) = match r {
                BodyRange::Mention { start, length, aci } => {
                    (*start, *length, V::MentionAciBinary(aci_bytes(aci)?))
                }
                BodyRange::Style {
                    start,
                    length,
                    style,
                } => {
                    let s = match style {
                        Style::Bold => S::Bold,
                        Style::Italic => S::Italic,
                        Style::Spoiler => S::Spoiler,
                        Style::Strikethrough => S::Strikethrough,
                        Style::Monospace => S::Monospace,
                    };
                    (*start, *length, V::Style(s as i32))
                }
            };
            Some(sp::BodyRange {
                start: Some(start),
                length: Some(length),
                associated_value: Some(value),
            })
        })
        .collect()
}

/// The wire `Quote` of a stored one (module docs).
pub(crate) fn wire_quote(q: &Quote) -> sp::data_message::Quote {
    let removed = q.kind == QuoteKind::Removed;
    sp::data_message::Quote {
        id: Some(q.target_ts),
        author_aci_binary: aci_bytes(&q.author),
        text: Some(q.text.clone()).filter(|t| !t.is_empty() && !removed),
        attachments: if removed {
            vec![]
        } else {
            q.attachments
                .iter()
                .map(|a| sp::data_message::quote::QuotedAttachment {
                    content_type: Some(a.content_type.clone()),
                    file_name: a.file_name.clone(),
                    thumbnail: None,
                })
                .collect()
        },
        body_ranges: if removed {
            vec![]
        } else {
            wire_ranges(&q.ranges)
        },
        r#type: Some(match q.kind {
            QuoteKind::GiftBadge => sp::data_message::quote::Type::GiftBadge,
            _ => sp::data_message::quote::Type::Normal,
        } as i32),
        ..Default::default()
    }
}
