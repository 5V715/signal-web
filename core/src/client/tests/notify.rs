// SPDX-License-Identifier: AGPL-3.0-only

//! The notification content setting and the text a notification shows
//! (signal-facts 6.13): Desktop's three choices, the text built from the
//! vault by Desktop's rules (`services/notifications.dom.ts`,
//! `messages/maybeNotify.preload.ts`, `util/getNotificationTextForMessage`
//! and `util/getNotificationDataForMessage`), and never a spoiler's or a
//! view-once message's content.

use super::compose::{call_line, image, msg, put_group_with, put_msg};
use super::*;
use crate::model::{
    BodyRange, ContactNames, ConversationKind, NotifyContent, NotifyContentRecord, Reaction, Style,
};
use crate::notify::NotificationText;

const K_NOTIFY_CONTENT: &str = "notify-content";

/// Desktop's `bidiIsolate` of one substitution (FSI ... PDI).
fn i(s: &str) -> String {
    format!("\u{2068}{s}\u{2069}")
}

/// `{emoji} {text}`, both isolated.
fn emo(e: &str, t: &str) -> String {
    format!("{} {}", i(e), i(t))
}

/// `{sender} in {group}`, both isolated.
fn sig(sender: &str, group: &str) -> String {
    format!("{} in {}", i(sender), i(group))
}

fn raw_content(pool: &mut LocalPool, client: &C) -> Option<Vec<u8>> {
    let store = client.store().unwrap();
    pool.run_until(store.get_with(NS_SETTINGS, K_NOTIFY_CONTENT, |b| Ok(b.to_vec())))
        .unwrap()
}

fn set(pool: &mut LocalPool, client: &C, c: NotifyContent) {
    pool.run_until(client.set_notify_content(c)).unwrap();
}

fn text(pool: &mut LocalPool, client: &C, m: &Message, reaction: bool) -> Option<NotificationText> {
    pool.run_until(client.notification_text(&m.conv_id, &m.id, reaction))
        .unwrap()
}

fn shown(pool: &mut LocalPool, client: &C, m: &Message) -> Option<(String, String)> {
    text(pool, client, m, false).map(|t| (t.title.clone(), t.body.clone()))
}

fn name(pool: &mut LocalPool, client: &C, aci: &str, given: &str) {
    let store = client.store().unwrap();
    let mut c = ContactNames::default();
    c.profile_given = Some(given.into());
    pool.run_until(async {
        crate::receive::put_contact(&store, aci, &c).await.unwrap();
        store.flush().await.unwrap();
    });
}

/// Give group `gid` the server title `title` (`None`: no title at all).
fn retitle(pool: &mut LocalPool, client: &C, gid: &str, title: Option<&str>) {
    let store = client.store().unwrap();
    pool.run_until(async {
        let mut info = crate::receive::get_group(&store, gid)
            .await
            .unwrap()
            .unwrap();
        info.title = None;
        if let Some(st) = info.state.as_mut() {
            st.server_title = title.map(Into::into);
        }
        crate::receive::put_group(&store, &info).await.unwrap();
        store.flush().await.unwrap();
    });
}

/// A direct chat with `peer` that counts as accepted (we sent in it).
fn accepted_direct(pool: &mut LocalPool, client: &C, peer: &str, me: &str) {
    let ours = msg(peer, me, T0 - 50_000, "hi", true);
    put_msg(pool, client, &ours, ConversationKind::Direct);
}

#[test]
fn default_is_no_name_or_content() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    let bob = random_aci().service_id_string();
    assert_eq!(
        pool.run_until(client.get_notify_content()).unwrap(),
        NotifyContent::NoNameOrMessage
    );
    assert_eq!(
        raw_content(&mut pool, &client),
        None,
        "reading writes nothing"
    );
    name(&mut pool, &client, &bob, "Bob");
    accepted_direct(&mut pool, &client, &bob, &me);
    let m = msg(&bob, &bob, T0 - 1_000, "secret plans", false);
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    assert!(
        text(&mut pool, &client, &m, false).is_none(),
        "the default shows the fixed text only: the core gives none"
    );
    // Stored explicitly: the same.
    set(&mut pool, &client, NotifyContent::NoNameOrMessage);
    assert_eq!(raw_content(&mut pool, &client), Some(vec![1, 0]));
    assert!(text(&mut pool, &client, &m, false).is_none());
    pool.run_until(client.lock());
}

#[test]
fn name_only_shows_sender_and_group() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    set(&mut pool, &client, NotifyContent::NameOnly);
    let bob = random_aci();
    let bob_id = bob.service_id_string();
    name(&mut pool, &client, &bob_id, "Bob");
    accepted_direct(&mut pool, &client, &bob_id, &me);
    let m = msg(&bob_id, &bob_id, T0 - 1_000, "secret plans", false);
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    assert_eq!(
        shown(&mut pool, &client, &m),
        Some(("Bob".into(), "New Message".into())),
        "the name, never the text"
    );
    // A direct chat with nobody named: Desktop's "Unknown contact", no id.
    let anon = random_aci().service_id_string();
    let m2 = msg(&anon, &anon, T0 - 900, "x", false);
    put_msg(&mut pool, &client, &m2, ConversationKind::Direct);
    let (title, body) = shown(&mut pool, &client, &m2).unwrap();
    assert_eq!(
        (title.as_str(), body.as_str()),
        ("Unknown contact", "New Message")
    );
    // A group: "{sender} in {group}"; an unnamed member is "Unknown contact".
    let carol = random_aci();
    let gid = put_group_with(
        &mut pool,
        &client,
        [5; 32],
        phone.aci,
        &[bob, carol],
        &[Some("Bob"), None],
    );
    retitle(&mut pool, &client, &gid, None);
    let g = msg(&gid, &bob_id, T0 - 800, "group secret", false);
    put_msg(&mut pool, &client, &g, ConversationKind::Group);
    // The group has no title yet: Desktop's "Unknown group".
    assert_eq!(
        shown(&mut pool, &client, &g),
        Some((sig("Bob", "Unknown group"), "New Message".into()))
    );
    retitle(&mut pool, &client, &gid, Some("Book club"));
    assert_eq!(
        shown(&mut pool, &client, &g),
        Some((sig("Bob", "Book club"), "New Message".into()))
    );
    let g2 = msg(&gid, &carol.service_id_string(), T0 - 700, "y", false);
    put_msg(&mut pool, &client, &g2, ConversationKind::Group);
    assert_eq!(
        shown(&mut pool, &client, &g2).unwrap().0,
        sig("Unknown contact", "Book club")
    );
    // Never for our own messages, deleted ones or unknown ids.
    let ours = msg(&bob_id, &me, T0 - 600, "mine", true);
    put_msg(&mut pool, &client, &ours, ConversationKind::Direct);
    assert!(text(&mut pool, &client, &ours, false).is_none());
    let mut gone = msg(&bob_id, &bob_id, T0 - 500, "", false);
    gone.deleted = true;
    put_msg(&mut pool, &client, &gone, ConversationKind::Direct);
    assert!(text(&mut pool, &client, &gone, false).is_none());
    assert!(
        pool.run_until(client.notification_text(&bob_id, "nope.1", false))
            .unwrap()
            .is_none()
    );
    pool.run_until(client.lock());
}

#[test]
fn name_and_content_shows_text_per_desktop_rules() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let bob = random_aci().service_id_string();
    let carol = random_aci().service_id_string();
    name(&mut pool, &client, &bob, "Bob");
    name(&mut pool, &client, &carol, "Carol");
    accepted_direct(&mut pool, &client, &bob, &me);
    let mut ts = T0 - 40_000;
    let mut body_of = |pool: &mut LocalPool, edit: &dyn Fn(&mut Message)| -> String {
        ts += 1;
        let mut m = msg(&bob, &bob, ts, "", false);
        edit(&mut m);
        put_msg(pool, &client, &m, ConversationKind::Direct);
        let t = text(pool, &client, &m, false).expect("a text");
        assert_eq!(t.title, "Bob");
        t.body.clone()
    };
    // Text, trimmed (getNotificationDataForMessage L369-370).
    assert_eq!(
        body_of(&mut pool, &|m| m.body = "  hello there \n".into()),
        "hello there"
    );
    // Attachments: the first one's kind, Desktop's emoji + label, or the
    // caption body in its place (L372-429).
    let one = |ct: &str, name: Option<&str>, flags: u32| {
        let mut a = image(ct, name);
        a.flags = flags;
        a
    };
    let cases: Vec<(crate::model::AttachmentRef, (&str, &str))> = vec![
        (one("image/jpeg", None, 0), ("📷", "Photo")),
        (one("image/png", Some("p.png"), 0), ("📷", "Photo")),
        (one("image/gif", None, 0), ("🎡", "GIF")),
        (one("video/mp4", None, 8), ("🎡", "GIF")),
        (one("video/mp4", None, 0), ("🎥", "Video")),
        (one("video/quicktime", None, 0), ("📎", "File")),
        (one("audio/aac", None, 0), ("🎤", "Voice Message")),
        (
            one("audio/mpeg", Some("song.mp3"), 1),
            ("🎤", "Voice Message"),
        ),
        (
            one("audio/mpeg", Some("song.mp3"), 0),
            ("🔈", "Audio Message"),
        ),
        (one("audio/aiff", Some("a.aiff"), 0), ("📎", "File")),
        (one("application/pdf", Some("x.pdf"), 0), ("📎", "File")),
        (one("image/svg+xml", Some("x.svg"), 0), ("📎", "File")),
    ];
    for (a, want) in cases {
        let ct = a.content_type.clone();
        let got = body_of(&mut pool, &|m| m.attachments = vec![a.clone()]);
        assert_eq!(got, emo(want.0, want.1), "{ct}");
    }
    let photo = one("image/jpeg", None, 0);
    assert_eq!(
        body_of(&mut pool, &|m| {
            m.body = "look at this".into();
            m.attachments = vec![photo.clone()];
        }),
        emo("📷", "look at this")
    );
    // Mentions as @Name (applyRangesToText, replaceMentions).
    let carol_c = carol.clone();
    assert_eq!(
        body_of(&mut pool, &|m| {
            m.body = "hi \u{FFFC}, ok".into();
            m.ranges = vec![BodyRange::Mention {
                start: 3,
                length: 1,
                aci: carol_c.clone(),
            }];
        }),
        "hi @Carol, ok"
    );
    // A reply shows its own text only, never the quote.
    let quoted = msg(&bob, &me, T0 - 45_000, "the quoted secret", true);
    put_msg(&mut pool, &client, &quoted, ConversationKind::Direct);
    assert_eq!(
        body_of(&mut pool, &|m| {
            m.body = "sure".into();
            m.quote = Some(crate::model::Quote {
                target_ts: quoted.ts,
                author: me.clone(),
                text: "the quoted secret".into(),
                ranges: vec![],
                attachments: vec![],
                kind: crate::model::QuoteKind::Normal,
                group_id: None,
                referenced_not_found: false,
            });
        }),
        "sure"
    );
    // An edited message: its newest text.
    assert_eq!(
        body_of(&mut pool, &|m| {
            m.body = "newest".into();
            m.edited_at = Some(m.ts + 5);
            m.revisions = vec![crate::model::Revision {
                ts: m.ts,
                body: "oldest".into(),
                attachments: vec![],
                ranges: vec![],
            }];
        }),
        "newest"
    );
    // A disappearing message: "New Message" (Desktop on Windows, always here).
    assert_eq!(
        body_of(&mut pool, &|m| {
            m.body = "gone soon".into();
            m.expires_in_ms = Some(60_000);
        }),
        "New Message"
    );
    // A long text: cut to the bound at a character boundary, no marker.
    let long = format!("{}{}", "a".repeat(crate::notify::MAX_BODY_UNITS - 1), "😀b");
    let got = body_of(&mut pool, &|m| m.body = long.clone());
    assert_eq!(
        got.encode_utf16().count(),
        crate::notify::MAX_BODY_UNITS - 1
    );
    assert!(got.chars().all(|c| c == 'a'));
    // A message request (we never sent here, no system contact): Desktop's
    // "Message Request", never the text.
    let stranger = random_aci().service_id_string();
    let s = msg(&stranger, &stranger, T0 - 1, "buy now", false);
    put_msg(&mut pool, &client, &s, ConversationKind::Direct);
    let t = text(&mut pool, &client, &s, false).unwrap();
    assert_eq!(
        (t.title.as_str(), t.body.as_str()),
        ("Unknown contact", "Message Request")
    );
    pool.run_until(client.lock());
}

#[test]
fn a_whitelisted_contact_gets_message_text() {
    // Profile sharing (the phone's whitelist) accepts a 1:1 chat we never
    // wrote in.
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let bob = random_aci().service_id_string();
    name(&mut pool, &client, &bob, "Bob");
    let m = msg(&bob, &bob, T0 - 100, "hi", false);
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    assert_eq!(
        text(&mut pool, &client, &m, false).unwrap().body,
        "Message Request"
    );
    let store = client.store().unwrap();
    pool.run_until(async {
        let a = crate::accept::Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&store, &bob, &a)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    assert_eq!(text(&mut pool, &client, &m, false).unwrap().body, "hi");
    pool.run_until(client.lock());
}

#[test]
fn spoiler_and_view_once_never_shown() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let bob = random_aci().service_id_string();
    let carol = random_aci().service_id_string();
    name(&mut pool, &client, &bob, "Bob");
    name(&mut pool, &client, &carol, "Carol");
    accepted_direct(&mut pool, &client, &bob, &me);
    let put = |pool: &mut LocalPool, ts: u64, body: &str, ranges: Vec<BodyRange>| {
        let mut m = msg(&bob, &bob, ts, body, false);
        m.ranges = ranges;
        put_msg(pool, &client, &m, ConversationKind::Direct);
        text(pool, &client, &m, false).unwrap().body.clone()
    };
    let spoiler = |start, length| BodyRange::Style {
        start,
        length,
        style: Style::Spoiler,
    };
    // Desktop's "■■■■" for each spoiler (BodyRange.std.ts L483, L580-586).
    assert_eq!(
        put(
            &mut pool,
            T0 - 10,
            "the code is 1234 ok",
            vec![spoiler(12, 4)]
        ),
        "the code is ■■■■ ok"
    );
    // Two spoilers, one running past the end (clamped, still hidden).
    let got = put(
        &mut pool,
        T0 - 9,
        "ab secret cd hidden",
        vec![spoiler(3, 6), spoiler(13, 99)],
    );
    assert_eq!(got, "ab ■■■■ cd ■■■■");
    // Overlapping spoilers: their union is hidden.
    let got = put(
        &mut pool,
        T0 - 8,
        "xx secretword yy",
        vec![spoiler(3, 6), spoiler(6, 7)],
    );
    assert_eq!(got, "xx ■■■■ yy");
    // A mention inside a spoiler: the spoiler wins (applied first).
    let got = put(
        &mut pool,
        T0 - 7,
        "hey \u{FFFC} secret!",
        vec![
            spoiler(4, 8),
            BodyRange::Mention {
                start: 4,
                length: 1,
                aci: carol.clone(),
            },
        ],
    );
    assert_eq!(got, "hey ■■■■!");
    assert!(!got.contains("Carol") && !got.contains("secret"));
    // Formatting other than spoilers changes nothing.
    let got = put(
        &mut pool,
        T0 - 6,
        "bold",
        vec![BodyRange::Style {
            start: 0,
            length: 4,
            style: Style::Bold,
        }],
    );
    assert_eq!(got, "bold");
    // A spoiler with an attachment's caption.
    let mut m = msg(&bob, &bob, T0 - 5, "pin 9876", false);
    m.ranges = vec![spoiler(4, 4)];
    m.attachments = vec![image("image/jpeg", None)];
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    assert_eq!(
        text(&mut pool, &client, &m, false).unwrap().body,
        emo("📷", "pin ■■■■")
    );
    // View-once (stored as its marker, with or without the real text): never
    // the text; Desktop's tap-to-view fallback with no known media type.
    for body in [
        crate::receive::VIEW_ONCE_MARKER.to_string(),
        format!("my secret caption\n{}", crate::receive::VIEW_ONCE_MARKER),
    ] {
        let mut v = msg(&bob, &bob, T0 - 4 + body.len() as u64, &body, false);
        v.ranges = vec![];
        put_msg(&mut pool, &client, &v, ConversationKind::Direct);
        let t = text(&mut pool, &client, &v, false).unwrap();
        assert_eq!(t.body, emo("📎", "Media Message"), "{body}");
        assert!(!t.body.contains("secret") && !t.title.contains("secret"));
    }
    // Name only: no text at all, spoiler or not.
    set(&mut pool, &client, NotifyContent::NameOnly);
    assert_eq!(
        text(&mut pool, &client, &m, false).unwrap().body,
        "New Message"
    );
    pool.run_until(client.lock());
}

#[test]
fn setting_persists_in_vault_and_clears_on_lock() {
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    e.backend.ops.borrow_mut().clear();
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let key = kept_key(&client, NS_SETTINGS, K_NOTIFY_CONTENT);
    assert_eq!(
        *e.backend.ops.borrow(),
        vec![("put", key), ("flush", vec![])],
        "written, then committed"
    );
    assert_eq!(raw_content(&mut pool, &client), Some(vec![1, 2]));
    assert_eq!(
        pool.run_until(client.get_notify_content()).unwrap(),
        NotifyContent::NameAndMessage
    );
    set(&mut pool, &client, NotifyContent::NameOnly);
    assert_eq!(raw_content(&mut pool, &client), Some(vec![1, 1]));
    // Beside the switch, not in it.
    assert!(!pool.run_until(client.get_notify()).unwrap());
    // Locked: nothing can be read, set or built (the session is gone).
    pool.run_until(client.lock());
    assert!(
        pool.run_until(client.get_notify_content()).is_err(),
        "locked"
    );
    assert!(
        pool.run_until(client.set_notify_content(NotifyContent::NoNameOrMessage))
            .is_err()
    );
    assert!(
        pool.run_until(client.notification_text("x", "y", false))
            .is_err()
    );
    // Stored in the vault: back after unlocking.
    let again = pool
        .run_until(Client::unlock(
            e.backend.clone(),
            e.factory.clone(),
            e.clock.clone(),
            PASS,
        ))
        .unwrap();
    assert_eq!(
        pool.run_until(again.get_notify_content()).unwrap(),
        NotifyContent::NameOnly
    );
    // A damaged record is an error, never read as a choice.
    let store = again.store().unwrap();
    for bad in [&[2u8, 1][..], &[1, 3], &[1, 1, 0], &[1], &[], &[0, 1]] {
        pool.run_until(store.put_encoded(NS_SETTINGS, K_NOTIFY_CONTENT, bad))
            .unwrap();
        assert!(
            pool.run_until(again.get_notify_content()).is_err(),
            "{bad:?}"
        );
    }
    for c in [
        NotifyContent::NoNameOrMessage,
        NotifyContent::NameOnly,
        NotifyContent::NameAndMessage,
    ] {
        let r = NotifyContentRecord::V1 { content: c };
        assert_eq!(
            NotifyContentRecord::decode(&r.encode().unwrap()).unwrap(),
            r
        );
        assert_eq!(NotifyContent::parse(c.as_str()), Some(c));
    }
    for bad in ["", "Count", "message ", "off", "nameAndMessage"] {
        assert_eq!(NotifyContent::parse(bad), None, "{bad}");
    }
}

#[test]
fn reaction_notifications_follow_the_setting() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    let bob = random_aci();
    let bob_id = bob.service_id_string();
    name(&mut pool, &client, &bob_id, "Bob");
    let react = |who: &str, emoji: &str, ts: u64| Reaction {
        reactor: who.to_owned(),
        emoji: emoji.to_owned(),
        sent_ts: ts,
    };
    let mut ours = msg(&bob_id, &me, T0 - 5_000, "lunch \u{FFFC}?", true);
    ours.ranges = vec![BodyRange::Style {
        start: 6,
        length: 1,
        style: Style::Spoiler,
    }];
    ours.reactions = vec![
        react(&bob_id, "👍", T0 - 4_000),
        react(&me, "❤️", T0 - 3_000),
    ];
    put_msg(&mut pool, &client, &ours, ConversationKind::Direct);
    // Off by default: the fixed text.
    assert!(text(&mut pool, &client, &ours, true).is_none());
    set(&mut pool, &client, NotifyContent::NameOnly);
    let t = text(&mut pool, &client, &ours, true).unwrap();
    assert_eq!((t.title.as_str(), t.body.as_str()), ("Bob", "New Message"));
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    // The newest reaction from someone else (ours is never notified), on
    // our message's text by the same rules (the spoiler hidden).
    let t = text(&mut pool, &client, &ours, true).unwrap();
    assert_eq!(
        (t.title.as_str(), t.body.as_str()),
        (
            "Bob",
            format!("{} reacted {} to: {}", i("Bob"), i("👍"), i("lunch ■■■■?")).as_str()
        )
    );
    // In a group: "{sender} in {group}" as the title, and the same title as
    // the reaction's `{sender}` (Desktop passes `senderTitle`,
    // `services/notifications.dom.ts` L681-686).
    let gid = put_group_with(
        &mut pool,
        &client,
        [6; 32],
        phone.aci,
        &[bob],
        &[Some("Bob")],
    );
    retitle(&mut pool, &client, &gid, Some("Team"));
    let mut gm = msg(&gid, &me, T0 - 2_000, "", true);
    gm.attachments = vec![image("image/jpeg", None)];
    gm.reactions = vec![react(&bob_id, "😂", T0 - 1_000)];
    put_msg(&mut pool, &client, &gm, ConversationKind::Group);
    let t = text(&mut pool, &client, &gm, true).unwrap();
    assert_eq!(
        (t.title.as_str(), t.body.as_str()),
        (
            sig("Bob", "Team").as_str(),
            format!(
                "{} reacted {} to: {}",
                i(&sig("Bob", "Team")),
                i("😂"),
                i(&emo("📷", "Photo"))
            )
            .as_str()
        )
    );
    // A disappearing target: "New Message".
    let mut exp = msg(&bob_id, &me, T0 - 900, "soon gone", true);
    exp.expires_in_ms = Some(10_000);
    exp.reactions = vec![react(&bob_id, "👍", T0 - 800)];
    put_msg(&mut pool, &client, &exp, ConversationKind::Direct);
    assert_eq!(
        text(&mut pool, &client, &exp, true).unwrap().body,
        "New Message"
    );
    // Only our own reaction left, or someone else's message: none.
    let mut only_mine = msg(&bob_id, &me, T0 - 700, "x", true);
    only_mine.reactions = vec![react(&me, "👍", T0 - 600)];
    put_msg(&mut pool, &client, &only_mine, ConversationKind::Direct);
    assert!(text(&mut pool, &client, &only_mine, true).is_none());
    let mut theirs = msg(&bob_id, &bob_id, T0 - 500, "x", false);
    theirs.reactions = vec![react(&me, "👍", T0 - 400)];
    put_msg(&mut pool, &client, &theirs, ConversationKind::Direct);
    assert!(text(&mut pool, &client, &theirs, true).is_none());
    // Back to the default: none again.
    set(&mut pool, &client, NotifyContent::NoNameOrMessage);
    assert!(text(&mut pool, &client, &ours, true).is_none());
    pool.run_until(client.lock());
}

#[test]
fn names_are_bidi_isolated_as_desktop() {
    // Desktop's i18n wraps every string substitution in FSI ... PDI, its
    // direction controls balanced (`util/setupI18nMain.std.ts` L86-92,
    // `util/unicodeBidi.std.ts` L136-224): an RLO in a name or a group title
    // cannot reverse the rest of the notification.
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let eve = random_aci();
    let eve_id = eve.service_id_string();
    name(&mut pool, &client, &eve_id, "Eve\u{202E}gnp.exe");
    let gid = put_group_with(
        &mut pool,
        &client,
        [7; 32],
        phone.aci,
        &[eve],
        &[Some("Eve\u{202E}gnp.exe")],
    );
    retitle(
        &mut pool,
        &client,
        &gid,
        Some("\u{202E}Team\u{2069}\u{2069}"),
    );
    let g = msg(&gid, &eve_id, T0 - 100, "hello", false);
    put_msg(&mut pool, &client, &g, ConversationKind::Group);
    let t = text(&mut pool, &client, &g, false).unwrap();
    // The RLO is closed with a PDF inside its isolate; a stray PDI is dropped.
    assert_eq!(
        t.title,
        "\u{2068}Eve\u{202E}gnp.exe\u{202C}\u{2069} in \u{2068}\u{202E}Team\u{202C}\u{2069}"
    );
    // A direct chat's title is the name alone (no i18n in Desktop).
    let me = phone.aci.service_id_string();
    accepted_direct(&mut pool, &client, &eve_id, &me);
    let d = msg(&eve_id, &eve_id, T0 - 50, "hi", false);
    put_msg(&mut pool, &client, &d, ConversationKind::Direct);
    assert_eq!(
        text(&mut pool, &client, &d, false).unwrap().title,
        "Eve\u{202E}gnp.exe"
    );
    pool.run_until(client.lock());
}

#[test]
fn the_newest_reaction_is_the_last_to_arrive() {
    // The list keeps arrival order (a reactor's new one goes to the end,
    // `receive/reaction.rs`); `sent_ts` is the reactor's own claim and may lie.
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let bob = random_aci().service_id_string();
    let carol = random_aci().service_id_string();
    name(&mut pool, &client, &bob, "Bob");
    name(&mut pool, &client, &carol, "Carol");
    let mut ours = msg(&bob, &me, T0 - 5_000, "x", true);
    ours.reactions = vec![
        Reaction {
            reactor: bob.clone(),
            emoji: "👍".into(),
            sent_ts: T0 + 9_999_999, // claims to be far newer
        },
        Reaction {
            reactor: carol.clone(),
            emoji: "😂".into(),
            sent_ts: T0 - 4_000,
        },
        Reaction {
            reactor: me.clone(),
            emoji: "❤️".into(),
            sent_ts: T0,
        },
    ];
    put_msg(&mut pool, &client, &ours, ConversationKind::Direct);
    let t = text(&mut pool, &client, &ours, true).unwrap();
    assert_eq!(
        t.body,
        format!("{} reacted {} to: {}", i("Carol"), i("😂"), i("x"))
    );
    pool.run_until(client.lock());
}

#[test]
fn nothing_to_notify_is_told_apart_from_the_fixed_text() {
    use crate::notify::NotifyOutcome;
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    let bob = random_aci().service_id_string();
    accepted_direct(&mut pool, &client, &bob, &me);
    let m = msg(&bob, &bob, T0 - 1_000, "hi", false);
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    let out = |pool: &mut LocalPool, conv: &str, id: &str, reaction: bool| {
        pool.run_until(client.notification_outcome(conv, id, reaction))
            .unwrap()
    };
    // The default: the fixed text, without looking at the message.
    assert!(matches!(
        out(&mut pool, &bob, "nope.1", false),
        NotifyOutcome::Fixed
    ));
    set(&mut pool, &client, NotifyContent::NameOnly);
    assert!(matches!(
        out(&mut pool, &bob, &m.id, false),
        NotifyOutcome::Text(_)
    ));
    // Gone, deleted, ours, or a reaction no longer there: nothing at all.
    assert!(matches!(
        out(&mut pool, &bob, "nope.1", false),
        NotifyOutcome::Nothing
    ));
    let mut gone = m.clone();
    gone.deleted = true;
    gone.body = String::new();
    put_msg(&mut pool, &client, &gone, ConversationKind::Direct);
    assert!(matches!(
        out(&mut pool, &bob, &m.id, false),
        NotifyOutcome::Nothing
    ));
    let ours = msg(&bob, &me, T0 - 900, "mine", true);
    put_msg(&mut pool, &client, &ours, ConversationKind::Direct);
    assert!(matches!(
        out(&mut pool, &bob, &ours.id, false),
        NotifyOutcome::Nothing
    ));
    assert!(matches!(
        out(&mut pool, &bob, &ours.id, true),
        NotifyOutcome::Nothing
    ));
    pool.run_until(client.lock());
}

#[test]
fn a_spoiler_partly_over_a_mention_shows_the_name_not_the_spoiler() {
    // Desktop's `snapSpanToEdgesOfReplacement` (`BodyRange.std.ts` L511-567):
    // the mention, partly over the replaced spoiler, snaps to its edge and
    // replaces it too: the name is shown, the spoiler's text never.
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let bob = random_aci().service_id_string();
    let carol = random_aci().service_id_string();
    name(&mut pool, &client, &bob, "Bob");
    name(&mut pool, &client, &carol, "Carol");
    accepted_direct(&mut pool, &client, &bob, &me);
    let mut m = msg(&bob, &bob, T0 - 10, "abcdefgh", false);
    m.ranges = vec![
        BodyRange::Style {
            start: 0,
            length: 4,
            style: Style::Spoiler,
        },
        BodyRange::Mention {
            start: 3,
            length: 3,
            aci: carol.clone(),
        },
    ];
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    let body = text(&mut pool, &client, &m, false).unwrap().body.clone();
    assert_eq!(body, "@Carolgh");
    assert!(!body.contains("abc") && !body.contains('■'));
    pool.run_until(client.lock());
}

#[test]
fn a_group_we_never_posted_in_is_a_message_request() {
    // Desktop's rule (facts 7.1): no trusted adder is known, we sent
    // nothing there, and the group is not empty.
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let bob = random_aci();
    let bob_id = bob.service_id_string();
    name(&mut pool, &client, &bob_id, "Bob");
    let gid = put_group_with(
        &mut pool,
        &client,
        [8; 32],
        phone.aci,
        &[bob],
        &[Some("Bob")],
    );
    retitle(&mut pool, &client, &gid, Some("Team"));
    let g = msg(&gid, &bob_id, T0 - 100, "secret", false);
    put_msg(&mut pool, &client, &g, ConversationKind::Group);
    assert_eq!(
        text(&mut pool, &client, &g, false).unwrap().body,
        "Message Request"
    );
    // Once we posted there: the text.
    let ours = msg(&gid, &me, T0 - 90, "hi", true);
    put_msg(&mut pool, &client, &ours, ConversationKind::Group);
    let g2 = msg(&gid, &bob_id, T0 - 80, "now shown", false);
    put_msg(&mut pool, &client, &g2, ConversationKind::Group);
    assert_eq!(
        text(&mut pool, &client, &g2, false).unwrap().body,
        "now shown"
    );
    pool.run_until(client.lock());
}

/// Listings of a whole chat for its sent flag ([`crate::receive`]'s test
/// counter), from now.
fn listings() -> usize {
    crate::receive::SENT_LISTINGS.with(std::cell::Cell::get)
}

#[test]
fn a_chat_is_listed_at_most_once_per_session_for_its_text() {
    // Review I1: the text's acceptance must not decrypt the whole chat for
    // every notification.
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let bob = random_aci().service_id_string();
    name(&mut pool, &client, &bob, "Bob");
    let mut last = None;
    for k in 0..5u64 {
        let m = msg(&bob, &bob, T0 - 1_000 + k, "hello", false);
        put_msg(&mut pool, &client, &m, ConversationKind::Direct);
        last = Some(m);
    }
    let m = last.unwrap();
    let before = listings();
    for _ in 0..4 {
        assert_eq!(
            text(&mut pool, &client, &m, false).unwrap().body,
            "Message Request"
        );
    }
    assert_eq!(listings() - before, 1, "listed once, then remembered");
    // Once we post there the stored flag wins over the remembered answer.
    let ours = msg(&bob, &me, T0 - 10, "hi", true);
    put_msg(&mut pool, &client, &ours, ConversationKind::Direct);
    assert_eq!(text(&mut pool, &client, &m, false).unwrap().body, "hello");
    assert_eq!(listings() - before, 1);
    pool.run_until(client.lock());
}

#[test]
fn name_only_builds_no_message_text() {
    // Review I1(c): under "Name only" the body is fixed, so neither the
    // acceptance nor the text is worked out.
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    set(&mut pool, &client, NotifyContent::NameOnly);
    let bob = random_aci().service_id_string();
    name(&mut pool, &client, &bob, "Bob");
    let m = msg(&bob, &bob, T0 - 1_000, "hello", false);
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    let before = listings();
    assert_eq!(
        shown(&mut pool, &client, &m),
        Some(("Bob".into(), "New Message".into()))
    );
    assert_eq!(listings(), before, "no listing for a fixed body");
    pool.run_until(client.lock());
}

#[test]
fn reset_data_wipes_the_notify_content_setting() {
    // Review M7: settings/notify-content goes with a reset like the other settings.
    let (mut pool, e) = env();
    let client = pool.run_until(e.create());
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    let key = kept_key(&client, NS_SETTINGS, K_NOTIFY_CONTENT);
    assert!(raw_has(&e, &key), "stored before the reset");
    pool.run_until(client.reset_data(crate::client::RESET_CONFIRM))
        .unwrap();
    assert!(!raw_has(&e, &key), "gone with the reset");
    let fresh = pool.run_until(e.create());
    assert_eq!(
        pool.run_until(fresh.get_notify_content()).unwrap(),
        NotifyContent::NoNameOrMessage
    );
}

/// A call-history line is no message: it has no notification of its own at
/// any content level (the call's notification is the fixed one, plan R11).
#[test]
fn call_lines_have_no_notification_text() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    let bob = random_aci();
    let bob_id = bob.service_id_string();
    name(&mut pool, &client, &bob_id, "Bob");
    accepted_direct(&mut pool, &client, &bob_id, &me);
    let direct = call_line(&bob_id, &bob_id, T0 - 1_000, None);
    put_msg(&mut pool, &client, &direct, ConversationKind::Direct);
    let gid = put_group_with(
        &mut pool,
        &client,
        [6; 32],
        phone.aci,
        &[bob],
        &[Some("Bob")],
    );
    let group = call_line(&gid, &bob_id, T0 - 900, Some(&bob_id));
    put_msg(&mut pool, &client, &group, ConversationKind::Group);
    // A message beside them still notifies (the control).
    let m = msg(&bob_id, &bob_id, T0 - 800, "hello", false);
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    for content in [
        NotifyContent::NoNameOrMessage,
        NotifyContent::NameOnly,
        NotifyContent::NameAndMessage,
    ] {
        set(&mut pool, &client, content);
        for line in [&direct, &group] {
            for reaction in [false, true] {
                assert!(
                    text(&mut pool, &client, line, reaction).is_none(),
                    "{content:?}"
                );
                assert_eq!(
                    pool.run_until(client.notification_outcome(&line.conv_id, &line.id, reaction))
                        .unwrap(),
                    crate::notify::NotifyOutcome::Nothing,
                    "{content:?}"
                );
            }
        }
        let want = if content == NotifyContent::NoNameOrMessage {
            None
        } else {
            Some(())
        };
        assert_eq!(
            text(&mut pool, &client, &m, false).map(|_| ()),
            want,
            "{content:?}"
        );
    }
    pool.run_until(client.lock());
}

/// At "No name or content" a record that cannot be read is an error, as at
/// the other levels (never "not a line" by default); the error names no id
/// and no content, and the worker shows the fixed text for it.
#[test]
fn unreadable_record_is_an_error_at_every_content_level() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let me = phone.aci.service_id_string();
    let bob = random_aci().service_id_string();
    accepted_direct(&mut pool, &client, &bob, &me);
    let m = msg(&bob, &bob, T0 - 1_000, "secret plans", false);
    put_msg(&mut pool, &client, &m, ConversationKind::Direct);
    let store = client.store().unwrap();
    pool.run_until(async {
        store
            .put_encoded(&crate::receive::msg_ns(&bob), &m.id, &[10, 0xff])
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    for content in [
        NotifyContent::NoNameOrMessage,
        NotifyContent::NameOnly,
        NotifyContent::NameAndMessage,
    ] {
        set(&mut pool, &client, content);
        let r = pool.run_until(client.notification_outcome(&bob, &m.id, false));
        let Err(err) = r else {
            panic!("{content:?}: {r:?}")
        };
        let text = err.to_string();
        assert!(
            !text.contains(&bob) && !text.contains("secret") && !text.contains("1799"),
            "{content:?}: {text}"
        );
        assert!(
            pool.run_until(client.notification_text(&bob, &m.id, false))
                .is_err(),
            "{content:?}"
        );
    }
    pool.run_until(client.lock());
}
