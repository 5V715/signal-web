// SPDX-License-Identifier: AGPL-3.0-only

//! The text a notification shows (signal-facts 6.13), by Desktop's rules,
//! from stored data only. The UI (shell) shows it; the renderer never sees
//! it.
//!
//! - **Title and body by the setting** ([`NotifyContent`];
//!   `services/notifications.dom.ts` L645-713 `redactMessageNotificationContent`):
//!   no name or content gives none here (the shell's fixed text); name only
//!   gives the sender title and [`NEW_MESSAGE`]; name and content gives the
//!   sender title and the message's text, a reaction's sentence, or
//!   [`NEW_MESSAGE`] for a disappearing message.
//! - **Sender title** (`messages/maybeNotify.preload.ts` L199-205): the
//!   sender's name, or [`UNKNOWN_CONTACT`]; in a group
//!   [`sender_in_group`].
//! - **Message text** (`util/getNotificationTextForMessage.preload.ts`,
//!   `util/getNotificationDataForMessage.preload.ts`): [`message_text`].

use crate::model::{AttachmentRef, NotifyContent, RangeKind, RangeView};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

/// Longest title, in UTF-16 units (a cut at a character boundary; Desktop
/// does not cut).
pub const MAX_TITLE_UNITS: usize = 1024;
/// Longest body, in UTF-16 units (as [`MAX_TITLE_UNITS`]).
pub const MAX_BODY_UNITS: usize = 4096;

/// The body without content: Desktop's `icu:newMessage`
/// (`_locales/en/messages.json` L3096-3099), the same text as the shell's
/// `NOTIFY_BODY`.
pub const NEW_MESSAGE: &str = "New Message";
/// `icu:unknownContact` (L214-217).
pub const UNKNOWN_CONTACT: &str = "Unknown contact";
/// `icu:unknownGroup` (L226-229); the same text as
/// [`crate::names::UNKNOWN_GROUP`].
pub const UNKNOWN_GROUP: &str = crate::names::UNKNOWN_GROUP;
/// `icu:message--getNotificationText--messageRequest` (L3661-3664).
pub const MESSAGE_REQUEST: &str = "Message Request";
/// `icu:message--getNotificationText--photo` (L3669-3672).
pub const PHOTO: &str = "Photo";
/// `icu:message--getNotificationText--video` (L3673-3676).
pub const VIDEO: &str = "Video";
/// `icu:message--getNotificationText--gif` (L3665-3668).
pub const GIF: &str = "GIF";
/// `icu:message--getNotificationText--voice-message` (L3677-3680).
pub const VOICE_MESSAGE: &str = "Voice Message";
/// `icu:message--getNotificationText--audio-message` (L3681-3684).
pub const AUDIO_MESSAGE: &str = "Audio Message";
/// `icu:message--getNotificationText--file` (L3685-3688).
pub const FILE: &str = "File";
/// `icu:mediaMessage` (L3183-3186): a view-once message whose media type
/// is not known (Desktop's tap-to-view fallback).
pub const MEDIA_MESSAGE: &str = "Media Message";
/// What each spoiler becomes (`types/BodyRange.std.ts` L483
/// `SPOILER_REPLACEMENT`).
pub const SPOILER: &str = "■■■■";

const CAMERA: &str = "📷";
const MOVIE_CAMERA: &str = "🎥";
const PAPERCLIP: &str = "📎";
const FERRIS_WHEEL: &str = "🎡";
const MICROPHONE: &str = "🎤";
const SPEAKER: &str = "🔈";

/// `AttachmentPointer.Flags.VOICE_MESSAGE` (`SignalService.proto` L927).
const FLAG_VOICE_MESSAGE: u32 = 1;
/// `AttachmentPointer.Flags.GIF` (L930).
const FLAG_GIF: u32 = 8;

const LRE: char = '\u{202A}';
const RLE: char = '\u{202B}';
const PDF: char = '\u{202C}';
const LRO: char = '\u{202D}';
const RLO: char = '\u{202E}';
const LRI: char = '\u{2066}';
const RLI: char = '\u{2067}';
const FSI: char = '\u{2068}';
const PDI: char = '\u{2069}';

/// Desktop's `balanceUnicodeDirControlChars` (`util/unicodeBidi.std.ts`
/// L136-196): a closing control without its opener is dropped, and every
/// opener left open is closed at the end (PDFs, then PDIs). Wiped on drop
/// (review T4); sized up front, so no grown copy is left behind.
fn balance_bidi(input: &str) -> Zeroizing<String> {
    let (mut formatting, mut isolates) = (0usize, 0usize);
    for c in input.chars() {
        match c {
            LRE | RLE | LRO | RLO => formatting += 1,
            PDF if formatting > 0 => formatting -= 1,
            LRI | RLI | FSI => isolates += 1,
            PDI if isolates > 0 => isolates -= 1,
            _ => {}
        }
    }
    let closers = formatting * PDF.len_utf8() + isolates * PDI.len_utf8();
    let mut out = Zeroizing::new(String::with_capacity(input.len() + closers));
    let (mut formatting, mut isolates) = (0usize, 0usize);
    for c in input.chars() {
        match c {
            LRE | RLE | LRO | RLO => {
                formatting += 1;
                out.push(c);
            }
            PDF if formatting > 0 => {
                formatting -= 1;
                out.push(c);
            }
            LRI | RLI | FSI => {
                isolates += 1;
                out.push(c);
            }
            PDI if isolates > 0 => {
                isolates -= 1;
                out.push(c);
            }
            PDF | PDI => {}
            _ => out.push(c),
        }
    }
    out.extend(std::iter::repeat_n(PDF, formatting));
    out.extend(std::iter::repeat_n(PDI, isolates));
    out
}

/// `parts` joined into one string of exactly their length, wiped on drop
/// (no `format!`: its growth leaves copies behind).
fn join(parts: &[&str]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len()).sum()));
    for p in parts {
        out.push_str(p);
    }
    out
}

/// Desktop's `bidiIsolate` (`util/unicodeBidi.std.ts` L202-224), which its
/// i18n applies to every string substitution (`util/setupI18nMain.std.ts`
/// L86-92): FSI, the balanced text, PDI. A name or title with direction
/// controls cannot reorder the rest of the notification.
pub fn bidi_isolate(text: &str) -> Zeroizing<String> {
    let balanced = balance_bidi(text);
    let (mut fsi, mut pdi) = ([0u8; 4], [0u8; 4]);
    join(&[
        FSI.encode_utf8(&mut fsi),
        &balanced,
        PDI.encode_utf8(&mut pdi),
    ])
}

/// `icu:notificationSenderInGroup` (L3100-3103): `{sender} in {group}`,
/// each isolated.
pub fn sender_in_group(sender: &str, group: &str) -> Zeroizing<String> {
    join(&[&bidi_isolate(sender), " in ", &bidi_isolate(group)])
}

/// `icu:notificationReactionMessage` (L3104-3106):
/// `{sender} reacted {emoji} to: {message}`, each isolated.
pub fn reaction_message(sender: &str, emoji: &str, message: &str) -> Zeroizing<String> {
    join(&[
        &bidi_isolate(sender),
        " reacted ",
        &bidi_isolate(emoji),
        " to: ",
        &bidi_isolate(message),
    ])
}

/// `icu:message--getNotificationText--text-with-emoji` (L3697-3700):
/// `{emoji} {text}`, each isolated.
fn with_emoji(emoji: &str, text: &str) -> Zeroizing<String> {
    join(&[&bidi_isolate(emoji), " ", &bidi_isolate(text)])
}

/// A notification's title and body. `Debug` redacts both; both are wiped
/// on drop.
#[derive(Clone, PartialEq, Eq, serde::Serialize)]
pub struct NotificationText {
    pub title: String,
    pub body: String,
}

impl fmt::Debug for NotificationText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NotificationText(<redacted>)")
    }
}

impl Drop for NotificationText {
    fn drop(&mut self) {
        self.title.zeroize();
        self.body.zeroize();
    }
}

/// What a notification for one message is to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotifyOutcome {
    /// The setting is "No name or content" (or unreadable): the shell's
    /// fixed text.
    Fixed,
    /// Nothing to notify for (the message is gone, deleted or ours; for a
    /// reaction, none from someone else is left): no notification at all.
    Nothing,
    /// The text to show.
    Text(NotificationText),
}

/// `s` cut to at most `max` UTF-16 units, at a character boundary.
fn cut(mut s: String, max: usize) -> String {
    let mut units = 0;
    let mut end = s.len();
    for (i, c) in s.char_indices() {
        if units + c.len_utf16() > max {
            end = i;
            break;
        }
        units += c.len_utf16();
    }
    // Wipe what is cut off before it is freed with the rest.
    if end < s.len() {
        let mut tail = s.split_off(end);
        tail.zeroize();
    }
    s
}

/// `s` within `max` UTF-16 units ([`cut`]); a cut one is balanced again
/// ([`balance_bidi`]), so a cut never leaves an isolate open, and cut
/// shorter if the closers would not fit.
fn fit(s: String, max: usize) -> String {
    if s.encode_utf16().count() <= max {
        return s;
    }
    let mut limit = max;
    let mut s = s;
    loop {
        let mut short = cut(s.clone(), limit);
        let mut balanced = balance_bidi(&short);
        short.zeroize();
        let units = balanced.encode_utf16().count();
        if units <= max || limit == 0 {
            s.zeroize();
            return std::mem::take(&mut *balanced);
        }
        limit = limit.saturating_sub(units - max);
    }
}

/// Everything a notification is built from (all of it stored data).
pub(crate) struct Notice<'a> {
    pub content: NotifyContent,
    /// The sender's (or reactor's) name, `None` without one.
    pub sender: Option<&'a str>,
    /// A group conversation's title (`Some(None)`: a group without one).
    pub group: Option<Option<&'a str>>,
    /// The message's text ([`message_text`]): the message itself, or the
    /// one reacted to.
    pub text: &'a str,
    /// The reaction's emoji, for a reaction notification.
    pub reaction: Option<&'a str>,
    /// The message (or, for a reaction, the one reacted to) disappears.
    pub expiring: bool,
}

/// The notification for `n` (Desktop's `redactMessageNotificationContent`),
/// `None` for [`NotifyContent::NoNameOrMessage`] (the shell's fixed text).
///
/// DIFFERS: a disappearing message's body is always [`NEW_MESSAGE`]
/// (Desktop: on Windows and macOS before 12 only,
/// `types/Settings.std.ts` L70-73; a browser cannot tell, and the OS may
/// keep the text past the message's timer).
pub(crate) fn build(n: &Notice<'_>) -> Option<NotificationText> {
    let sender = n.sender.unwrap_or(UNKNOWN_CONTACT);
    let title = match n.group {
        None => sender.to_owned(),
        Some(group) => std::mem::take(&mut *sender_in_group(
            sender,
            group.unwrap_or(UNKNOWN_GROUP),
        )),
    };
    let body = match n.content {
        NotifyContent::NoNameOrMessage => return None,
        NotifyContent::NameOnly => NEW_MESSAGE.to_owned(),
        NotifyContent::NameAndMessage if n.expiring => NEW_MESSAGE.to_owned(),
        NotifyContent::NameAndMessage => match n.reaction {
            // Desktop passes the title (`senderTitle`, so "X in G" in a
            // group) as `{sender}` (L681-686).
            Some(emoji) => std::mem::take(&mut *reaction_message(&title, emoji, n.text)),
            None => n.text.to_owned(),
        },
    };
    Some(NotificationText {
        title: fit(title, MAX_TITLE_UNITS),
        body: fit(body, MAX_BODY_UNITS),
    })
}

/// What a stored message is, for its text.
pub(crate) struct Source<'a> {
    /// The conversation is accepted (not a message request).
    pub accepted: bool,
    /// The newest body as the views show it.
    pub body: &'a str,
    /// Its validated ranges, mentions named ([`crate::model::valid_ranges`]:
    /// sorted, each style merged); only mentions and spoilers change the
    /// text.
    pub ranges: &'a [RangeView],
    pub attachments: &'a [AttachmentRef],
    /// A view-once message (stored without media).
    pub view_once: bool,
}

/// Desktop's `getNotificationTextForMessage` for what signal-web stores:
///
/// - not accepted: [`MESSAGE_REQUEST`] (L30-32);
/// - view-once: 📎 [`MEDIA_MESSAGE`] (`getNotificationDataForMessage`
///   L253-275 with no media type known: signal-web keeps no pointers);
/// - with attachments, by the first (L372-429): 🎡 GIF (`image/gif`, or the
///   GIF flag on a playable video), 📷 Photo (Desktop's supported images),
///   🎥 Video (`video/mp4`, `video/ogg`, `video/webm`), 🎤 Voice Message
///   (the voice flag, or audio without a file name), 🔈 Audio Message
///   (`audio/*` but `*aiff`), else 📎 File; the trimmed body, with its
///   ranges applied, in place of the label when there is one;
/// - else the trimmed body with its ranges applied (L579-586).
///
/// Ranges (`applyRangesToText` with `replaceMentions` and `replaceSpoilers`,
/// `types/BodyRange.std.ts` L662-693): spoilers first, each becomes
/// [`SPOILER`]; then each mention becomes `@` + the name. DIFFERS: Desktop
/// applies the ranges after trimming, with the untrimmed offsets; here
/// they are applied to the stored body and the result is trimmed, so a
/// spoiler always covers exactly its own text. The emoji is always shown
/// (DIFFERS: Desktop leaves it out on Linux, L79-87).
pub(crate) fn message_text(s: &Source<'_>) -> String {
    if !s.accepted {
        return MESSAGE_REQUEST.to_owned();
    }
    if s.view_once {
        return std::mem::take(&mut *with_emoji(PAPERCLIP, MEDIA_MESSAGE));
    }
    let has_body = !s.body.trim().is_empty();
    let text = || {
        let applied = Zeroizing::new(apply_ranges(s.body, s.ranges));
        applied.trim().to_owned()
    };
    let first = s
        .attachments
        .iter()
        .find(|a| a.content_type != "text/x-signal-plain");
    let Some(a) = first else {
        return if has_body { text() } else { String::new() };
    };
    let (emoji, label) = attachment_label(a);
    let shown = Zeroizing::new(if has_body { text() } else { label.to_owned() });
    std::mem::take(&mut *with_emoji(emoji, &shown))
}

/// Desktop's attachment rules for a notification (L388-428).
fn attachment_label(a: &AttachmentRef) -> (&'static str, &'static str) {
    let ct = a.content_type.as_str();
    let playable = matches!(ct, "video/mp4" | "video/ogg" | "video/webm");
    if ct == "image/gif" || (a.flags & FLAG_GIF == FLAG_GIF && playable) {
        return (FERRIS_WHEEL, GIF);
    }
    // `GoogleChrome.std.ts` L9-29 (SVG is not supported).
    let image = matches!(
        ct,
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
            | "image/png"
    );
    if image {
        return (CAMERA, PHOTO);
    }
    if playable {
        return (MOVIE_CAMERA, VIDEO);
    }
    let audio = ct.starts_with("audio/") && !ct.ends_with("aiff");
    let no_name = a.file_name.as_deref().is_none_or(str::is_empty);
    if a.flags & FLAG_VOICE_MESSAGE == FLAG_VOICE_MESSAGE || (audio && no_name) {
        return (MICROPHONE, VOICE_MESSAGE);
    }
    if audio {
        return (SPEAKER, AUDIO_MESSAGE);
    }
    (PAPERCLIP, FILE)
}

/// A range during [`apply_ranges`]: UTF-16 `start..end`.
#[derive(Clone)]
struct Span<'a> {
    start: usize,
    end: usize,
    /// The mention's name; `None` for a spoiler.
    name: Option<&'a str>,
}

/// Desktop's `snapSpanToEdgesOfReplacement` (L511-567): where another range
/// lies once `rep` is replaced; `None` when it is empty or inside `rep`.
fn snap(start: usize, end: usize, rep: (usize, usize)) -> Option<(usize, usize)> {
    let (rs, re) = rep;
    if start >= end {
        return None;
    }
    if (start > rs && end <= re) || (start >= rs && end < re) {
        return None;
    }
    let s = if start < rs {
        start
    } else if start < re {
        rs
    } else {
        start
    };
    let e = if end <= rs {
        end
    } else if end <= re {
        re
    } else {
        end
    };
    (s != e).then_some((s, e))
}

/// Desktop's `applyRangeToText` (L575-638): `rep` replaced by `insert`,
/// the other ranges moved or dropped.
fn apply_one<'a>(
    body: &mut Vec<u16>,
    others: Vec<Span<'a>>,
    rep: &Span<'a>,
    insert: &[u16],
) -> Vec<Span<'a>> {
    let (rs, re) = (rep.start.min(body.len()), rep.end.min(body.len()));
    body.splice(rs..re, insert.iter().copied());
    let grow = insert.len() as isize - (re - rs) as isize;
    let shift = |p: usize| -> usize {
        if p >= re {
            p.saturating_add_signed(grow)
        } else {
            p
        }
    };
    others
        .into_iter()
        .filter_map(|o| {
            let (s, e) = snap(o.start, o.end, (rs, re))?;
            Some(Span {
                start: shift(s),
                end: shift(e),
                name: o.name,
            })
        })
        .collect()
}

/// Desktop's `applyRangesToText` with mentions and spoilers replaced
/// (L662-693): every spoiler (latest first), then every mention.
fn apply_ranges(body: &str, ranges: &[RangeView]) -> String {
    if ranges.is_empty() {
        return body.to_owned();
    }
    let mut units: Vec<u16> = body.encode_utf16().collect();
    // Formatting other than spoilers does not change the text (Desktop
    // replaces only spoilers and mentions).
    let spans: Vec<Span<'_>> = ranges
        .iter()
        .filter_map(|r| {
            let name = match r.kind {
                RangeKind::Mention => {
                    Some(r.name.as_deref().unwrap_or(crate::names::UNKNOWN_MEMBER))
                }
                RangeKind::Spoiler => None,
                RangeKind::Bold
                | RangeKind::Italic
                | RangeKind::Strikethrough
                | RangeKind::Monospace => return None,
            };
            Some(Span {
                start: r.start as usize,
                end: r.start as usize + r.length as usize,
                name,
            })
        })
        .collect();
    let spoiler: Vec<u16> = SPOILER.encode_utf16().collect();
    let (spoilers, rest): (Vec<_>, Vec<_>) = spans.into_iter().partition(|s| s.name.is_none());
    let rest = apply_kind(&mut units, spoilers, rest, |_| spoiler.clone());
    let left = apply_kind(&mut units, rest, vec![], |s| {
        format!("@{}", s.name.unwrap_or_default())
            .encode_utf16()
            .collect()
    });
    debug_assert!(left.is_empty());
    let out = String::from_utf16_lossy(&units);
    units.zeroize();
    out
}

/// Desktop's `_applyRangeOfType` (L640-656): the `matched` ranges, latest
/// start first, each against the ranges left so far.
fn apply_kind<'a>(
    units: &mut Vec<u16>,
    mut matched: Vec<Span<'a>>,
    others: Vec<Span<'a>>,
    insert: impl Fn(&Span<'a>) -> Vec<u16>,
) -> Vec<Span<'a>> {
    matched.sort_by_key(|s| std::cmp::Reverse(s.start));
    matched.into_iter().fold(others, |others, rep| {
        let ins = insert(&rep);
        apply_one(units, others, &rep, &ins)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spoiler(start: u32, length: u32) -> RangeView {
        RangeView {
            start,
            length,
            kind: RangeKind::Spoiler,
            name: None,
        }
    }

    fn mention(start: u32, length: u32, name: &str) -> RangeView {
        RangeView {
            start,
            length,
            kind: RangeKind::Mention,
            name: Some(name.into()),
        }
    }

    #[test]
    fn ranges_as_desktop() {
        assert_eq!(apply_ranges("hello world", &[spoiler(6, 5)]), "hello ■■■■");
        assert_eq!(
            apply_ranges(
                "a \u{FFFC} b \u{FFFC}",
                &[mention(2, 1, "X"), mention(6, 1, "Yy")]
            ),
            "a @X b @Yy"
        );
        // A mention partly over a spoiler snaps to it and replaces both
        // (Desktop L520-567): nothing of the spoiler is shown.
        assert_eq!(
            apply_ranges("abcdefgh", &[spoiler(0, 4), mention(3, 3, "M")]),
            "@Mgh"
        );
        // A mention wholly inside: dropped with the spoiler.
        assert_eq!(
            apply_ranges("ab\u{FFFC}cd", &[spoiler(0, 5), mention(2, 1, "M")]),
            "■■■■"
        );
        // Astral characters count two units.
        assert_eq!(apply_ranges("😀 secret", &[spoiler(3, 6)]), "😀 ■■■■");
    }

    #[test]
    fn formatting_leaves_the_notification_text_alone() {
        let style = |start, length, kind| RangeView {
            start,
            length,
            kind,
            name: None,
        };
        let ranges = [
            style(0, 4, RangeKind::Bold),
            style(2, 6, RangeKind::Italic),
            style(5, 3, RangeKind::Strikethrough),
            style(9, 3, RangeKind::Monospace),
            mention(10, 1, "X"),
        ];
        assert_eq!(
            apply_ranges("bold ital \u{FFFC}xy", &ranges),
            "bold ital @Xxy"
        );
    }

    #[test]
    fn bidi_as_desktop() {
        // `unicodeBidi.std.ts` L136-224, the cases of Desktop's own tests.
        assert_eq!(bidi_isolate("Hello").as_str(), "\u{2068}Hello\u{2069}");
        assert_eq!(bidi_isolate("").as_str(), "\u{2068}\u{2069}");
        assert_eq!(balance_bidi("a\u{202E}b").as_str(), "a\u{202E}b\u{202C}");
        assert_eq!(balance_bidi("a\u{202C}\u{2069}b").as_str(), "ab");
        assert_eq!(
            balance_bidi("\u{2067}\u{202B}x").as_str(),
            "\u{2067}\u{202B}x\u{202C}\u{2069}"
        );
        assert_eq!(
            balance_bidi("\u{2066}x\u{2069}\u{2069}").as_str(),
            "\u{2066}x\u{2069}"
        );
    }

    #[test]
    fn a_cut_keeps_the_isolates_balanced() {
        let mut long = reaction_message("Bob", "👍", &"x".repeat(MAX_BODY_UNITS));
        let got = fit(std::mem::take(&mut *long), MAX_BODY_UNITS);
        assert!(got.encode_utf16().count() <= MAX_BODY_UNITS);
        assert_eq!(got, *balance_bidi(&got), "balanced");
        assert!(got.ends_with('\u{2069}'), "the open isolate is closed");
        // Uncut text is left as it is (Desktop does not balance a body).
        assert_eq!(fit("a\u{202E}b".into(), 10), "a\u{202E}b");
        // Many openers: still within the bound.
        let opens = "\u{2068}".repeat(MAX_TITLE_UNITS + 5);
        let got = fit(opens, MAX_TITLE_UNITS);
        assert!(got.encode_utf16().count() <= MAX_TITLE_UNITS);
        assert_eq!(got, *balance_bidi(&got));
    }

    #[test]
    fn built_strings_are_sized_up_front() {
        // Review T4: no grown copy of a name or text is left freed but
        // unwiped (each is one allocation of its final size).
        let b = balance_bidi("\u{2068}\u{2067}\u{202E}x\u{2069}");
        assert_eq!(b.capacity(), b.len());
        let r = reaction_message("\u{2068}Bob", "👍", "\u{202E}hi");
        assert_eq!(r.capacity(), r.len());
        let g = sender_in_group("Bob", "Team");
        assert_eq!(g.capacity(), g.len());
        let e = with_emoji("📷", "Photo");
        assert_eq!(e.capacity(), e.len());
    }

    #[test]
    fn cut_at_char_boundary() {
        assert_eq!(cut("ab😀".into(), 3), "ab");
        assert_eq!(cut("ab😀".into(), 4), "ab😀");
        assert_eq!(cut(String::new(), 0), "");
    }

    #[test]
    fn debug_redacts() {
        let t = NotificationText {
            title: "Bob".into(),
            body: "secret".into(),
        };
        let d = format!("{t:?}");
        assert!(!d.contains("Bob") && !d.contains("secret"), "{d}");
    }
}
