// SPDX-License-Identifier: AGPL-3.0-only

//! Display names, computed when shown from the name records
//! ([`ContactNames`], [`GroupInfo`]); conversation titles are never
//! rewritten in the stored conversation (its `title` is the fallback).
//!
//! Precedence (Signal's own): nickname > system name > profile name > phone
//! number > shortened id; groups: title > shortened id. Every name that
//! comes out of here went through [`bound`]; bidi and zero-width characters
//! are left to the renderer, which escapes and isolates them as before.

use crate::model::{ContactNames, Conversation, ConversationKind, GroupInfo};

/// Longest name kept or shown, in chars.
pub const MAX_NAME_CHARS: usize = 256;
/// Chars of a service id / group id hash in a shortened id.
const SHORT_ID_CHARS: usize = 8;

/// `s` without C0/C1 control characters (and DEL), cut to
/// [`MAX_NAME_CHARS`] chars. Bidi overrides and zero-width characters are
/// kept (the renderer handles them).
pub fn bound(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect()
}

/// Bounded given + family name, joined by a space; `None` if both are
/// absent or blank.
fn full_name(given: Option<&str>, family: Option<&str>) -> Option<String> {
    let parts: Vec<String> = [given, family]
        .into_iter()
        .flatten()
        .map(|p| bound(p).trim().to_owned())
        .filter(|p| !p.is_empty())
        .collect();
    (!parts.is_empty()).then(|| bound(&parts.join(" ")))
}

/// The best name `c` has (nickname, system, profile name, phone number), or
/// `None` if it has none.
pub fn contact_name(c: &ContactNames) -> Option<String> {
    full_name(c.nickname_given.as_deref(), c.nickname_family.as_deref())
        .or_else(|| full_name(c.system_given.as_deref(), c.system_family.as_deref()))
        .or_else(|| full_name(c.profile_given.as_deref(), c.profile_family.as_deref()))
        .or_else(|| full_name(c.e164.as_deref(), None))
}

/// The group's title, or `None` if it has none: the server's title once
/// the group state was fetched and has one (it wins over archive and sync
/// titles), else the stored `title`.
pub fn group_name(g: &GroupInfo) -> Option<String> {
    g.state
        .as_ref()
        .and_then(|s| full_name(s.server_title.as_deref(), None))
        .or_else(|| full_name(g.title.as_deref(), None))
}

/// The first [`SHORT_ID_CHARS`] chars of `id` after `prefix` (or of `id`).
fn short(id: &str, prefix: &str) -> String {
    bound(id.strip_prefix(prefix).unwrap_or(id))
        .chars()
        .take(SHORT_ID_CHARS)
        .collect()
}

/// Display name of the contact `service_id`: [`contact_name`], else its
/// shortened id (first 8 chars, without a `PNI:` prefix).
pub fn display_name(contact: Option<&ContactNames>, service_id: &str) -> String {
    contact
        .and_then(contact_name)
        .unwrap_or_else(|| short(service_id, "PNI:"))
}

/// What the author of a quote of our own message is shown as (Desktop's
/// `icu:you`, `_locales/en/messages.json` L1381-1384).
pub const YOU: &str = "You";

/// What our own conversation is called everywhere the UI shows its
/// title (Desktop's `icu:noteToSelf`, `_locales/en/messages.json`
/// L3371-3374; signal-facts 6.16). Never our own name or id.
pub const NOTE_TO_SELF: &str = "Note to Self";

/// What a group without a title is called where no id may be shown (a
/// private reply's group, Desktop's `icu:Quote__unknown-group`).
pub const UNKNOWN_GROUP: &str = "Unknown group";

/// What a group member without a name is shown as (never its id).
pub const UNKNOWN_MEMBER: &str = "Unknown member";

/// Display name of a group member: [`contact_name`] of its record, else
/// [`UNKNOWN_MEMBER`] (no shortened id: member ids never reach the UI).
pub fn member_name(contact: Option<&ContactNames>) -> String {
    contact
        .and_then(contact_name)
        .unwrap_or_else(|| UNKNOWN_MEMBER.to_owned())
}

/// Title of group conversation `conv_id` (`g:<hex>`): [`group_name`], else
/// `Group ` + the first 8 hex chars (as stored titles of new groups read).
pub fn group_title(info: Option<&GroupInfo>, conv_id: &str) -> String {
    info.and_then(group_name)
        .unwrap_or_else(|| format!("Group {}", short(conv_id, "g:")))
}

/// The title shown for `c`: the name from its record (`contact` for direct,
/// `group` for group conversations), else the stored title (bounded) unless
/// it is just the conversation id (stored for a direct chat with no name and
/// no phone number), else the shortened id.
pub fn conversation_title(
    c: &Conversation,
    contact: Option<&ContactNames>,
    group: Option<&GroupInfo>,
) -> String {
    let named = match c.kind {
        ConversationKind::Direct => contact.and_then(contact_name),
        ConversationKind::Group => group.and_then(group_name),
    };
    named
        .or_else(|| full_name(Some(&c.title), None).filter(|t| *t != c.id))
        .unwrap_or_else(|| match c.kind {
            ConversationKind::Direct => display_name(None, &c.id),
            ConversationKind::Group => group_title(None, &c.id),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_names_never_show_ids() {
        assert_eq!(member_name(None), UNKNOWN_MEMBER);
        assert_eq!(UNKNOWN_MEMBER, "Unknown member");
        // A record without any name: unknown, not a shortened id.
        assert_eq!(member_name(Some(&ContactNames::default())), UNKNOWN_MEMBER);
        let c = names([None, None, None, None, Some("Pro"), None, None]);
        assert_eq!(member_name(Some(&c)), "Pro");
        let c = names([Some("Nick"), None, None, None, Some("Pro"), None, None]);
        assert_eq!(member_name(Some(&c)), "Nick");
    }

    const ACI: &str = "11111111-2222-4333-8444-555555555555";

    fn names(fields: [Option<&str>; 7]) -> ContactNames {
        let s = |i: usize| fields[i].map(str::to_owned);
        let mut c = ContactNames::default();
        c.nickname_given = s(0);
        c.nickname_family = s(1);
        c.system_given = s(2);
        c.system_family = s(3);
        c.profile_given = s(4);
        c.profile_family = s(5);
        c.e164 = s(6);
        c
    }

    #[test]
    fn name_precedence() {
        let n = Some("Nick");
        let nf = Some("Name");
        let sg = Some("Sys");
        let sf = Some("Tem");
        let pg = Some("Pro");
        let pf = Some("File");
        let e = Some("+4930123456");
        let blank = Some("  ");
        let cases: &[([Option<&str>; 7], &str)] = &[
            ([n, nf, sg, sf, pg, pf, e], "Nick Name"),
            ([n, None, sg, sf, pg, pf, e], "Nick"),
            ([None, nf, sg, sf, pg, pf, e], "Name"),
            ([None, None, sg, sf, pg, pf, e], "Sys Tem"),
            ([blank, blank, sg, None, pg, pf, e], "Sys"),
            ([None, None, None, sf, pg, pf, e], "Tem"),
            ([None, None, None, None, pg, pf, e], "Pro File"),
            ([None, None, Some(""), None, None, pf, e], "File"),
            ([None, None, None, None, None, None, e], "+4930123456"),
            ([None, None, None, None, None, None, None], "11111111"),
            (
                [blank, Some(""), blank, None, blank, None, blank],
                "11111111",
            ),
            (
                [Some(" Ann "), Some(" Lee "), None, None, None, None, None],
                "Ann Lee",
            ),
        ];
        for (fields, want) in cases {
            assert_eq!(
                display_name(Some(&names(*fields)), ACI),
                *want,
                "{fields:?}"
            );
        }
        assert_eq!(display_name(None, ACI), "11111111");
        assert_eq!(display_name(None, &format!("PNI:{ACI}")), "11111111");
        assert_eq!(display_name(None, "abc"), "abc");
    }

    #[test]
    fn group_title_falls_back_to_short_id() {
        let id = format!("g:{}", "ab12".repeat(16));
        assert_eq!(group_title(None, &id), "Group ab12ab12");
        for title in [None, Some(""), Some(" \u{0007} ")] {
            let g = GroupInfo {
                title: title.map(str::to_owned),
                master_key: [1; 32],
                state: None,
            };
            assert_eq!(group_title(Some(&g), &id), "Group ab12ab12", "{title:?}");
        }
        let g = GroupInfo {
            title: Some("Family".into()),
            master_key: [1; 32],
            state: None,
        };
        assert_eq!(group_title(Some(&g), &id), "Family");
    }

    #[test]
    fn legacy_contact_string_is_system_name() {
        // A legacy `contact` value decodes as the system given name and is
        // shown as such (nickname and profile come only from V1 records).
        let bytes = postcard::to_allocvec(&"Bob".to_string()).unwrap();
        let c = crate::model::decode_contact(&bytes).unwrap();
        assert_eq!(c.system_given.as_deref(), Some("Bob"));
        assert_eq!(display_name(Some(&c), ACI), "Bob");
        let empty = crate::model::decode_contact(&[0]).unwrap();
        assert_eq!(display_name(Some(&empty), ACI), "11111111");
    }

    #[test]
    fn bound_trims_and_strips_controls() {
        let long = "x".repeat(10_000);
        assert_eq!(bound(&long).chars().count(), MAX_NAME_CHARS);
        // Chars, not bytes: multi-byte chars are never split.
        let wide = "ä".repeat(10_000);
        let b = bound(&wide);
        assert_eq!(b.chars().count(), 256);
        assert!(b.chars().all(|c| c == 'ä'));
        // Bidi override kept (the renderer isolates it); BEL, C0, DEL and C1
        // removed.
        assert_eq!(
            bound("a\u{202E}b\u{0007}c\u{0000}\n\t\u{007F}\u{0085}\u{009B}d\u{200B}"),
            "a\u{202E}bcd\u{200B}"
        );
        // Controls do not count towards the limit.
        let mixed: String = "\u{0007}y".repeat(10_000);
        assert_eq!(bound(&mixed), "y".repeat(256));
        // Names from records are bounded too.
        let mut c = ContactNames::default();
        c.nickname_given = Some(format!("\u{0007}{long}"));
        c.nickname_family = Some("Fam".into());
        let shown = display_name(Some(&c), ACI);
        assert_eq!(shown.chars().count(), 256);
        assert!(!shown.contains('\u{0007}'));
    }

    #[test]
    fn conversation_title_prefers_records_then_stored_title() {
        let mut conv = Conversation {
            id: ACI.into(),
            kind: ConversationKind::Direct,
            title: "+4930123456".into(),
            last_ts: 0,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        assert_eq!(conversation_title(&conv, None, None), "+4930123456");
        let mut c = ContactNames::default();
        assert_eq!(conversation_title(&conv, Some(&c), None), "+4930123456");
        c.profile_given = Some("Pro".into());
        assert_eq!(conversation_title(&conv, Some(&c), None), "Pro");
        conv.title = "\u{0007}".into();
        assert_eq!(conversation_title(&conv, None, None), "11111111");
        // A stored title that is just the id (no name, no phone number at
        // creation) loses to the shortened id.
        conv.title = ACI.into();
        assert_eq!(conversation_title(&conv, None, None), "11111111");
        let pni = format!("PNI:{ACI}");
        conv.id = pni.clone();
        conv.title = pni;
        assert_eq!(conversation_title(&conv, None, None), "11111111");
        conv.id = ACI.into();

        let gid = format!("g:{}", "cd".repeat(32));
        let mut g = Conversation {
            id: gid.clone(),
            kind: ConversationKind::Group,
            title: "Group cdcdcdcd".into(),
            last_ts: 0,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        let info = GroupInfo {
            title: Some("Team".into()),
            master_key: [2; 32],
            state: None,
        };
        assert_eq!(conversation_title(&g, Some(&c), None), "Group cdcdcdcd");
        assert_eq!(conversation_title(&g, None, Some(&info)), "Team");
        g.title = String::new();
        assert_eq!(conversation_title(&g, None, None), "Group cdcdcdcd");
    }
}
