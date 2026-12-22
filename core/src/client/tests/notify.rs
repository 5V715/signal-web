// SPDX-License-Identifier: AGPL-3.0-only

//! The notification content setting and the text a notification shows
//! (signal-facts 6.13): Desktop's three choices, the text built from the
//! vault by Desktop's rules (`services/notifications.dom.ts`,
//! `messages/maybeNotify.preload.ts`, `util/getNotificationTextForMessage`
//! and `util/getNotificationDataForMessage`), and never a spoiler's or a
//! view-once message's content.

use super::compose::{image, msg, put_group_with, put_msg};
use super::*;
use crate::model::{
    BodyRange, ContactNames, ConversationKind, NotifyContent, NotifyContentRecord, Reaction, Style,
};
use crate::notify::NotificationText;

const K_NOTIFY_CONTENT: &str = "notify-content";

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
        Some(("Bob".into(), "New message".into())),
        "the name, never the text"
    );
    // A direct chat with nobody named: Desktop's "Unknown contact", no id.
    let anon = random_aci().service_id_string();
    let m2 = msg(&anon, &anon, T0 - 900, "x", false);
    put_msg(&mut pool, &client, &m2, ConversationKind::Direct);
    let (title, body) = shown(&mut pool, &client, &m2).unwrap();
    assert_eq!(
        (title.as_str(), body.as_str()),
        ("Unknown contact", "New message")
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
        Some(("Bob in Unknown group".into(), "New message".into()))
    );
    retitle(&mut pool, &client, &gid, Some("Book club"));
    assert_eq!(
        shown(&mut pool, &client, &g),
        Some(("Bob in Book club".into(), "New message".into()))
    );
    let g2 = msg(&gid, &carol.service_id_string(), T0 - 700, "y", false);
    put_msg(&mut pool, &client, &g2, ConversationKind::Group);
    assert_eq!(
        shown(&mut pool, &client, &g2).unwrap().0,
        "Unknown contact in Book club"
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
    let cases: Vec<(crate::model::AttachmentRef, &str)> = vec![
        (one("image/jpeg", None, 0), "📷 Photo"),
        (one("image/png", Some("p.png"), 0), "📷 Photo"),
        (one("image/gif", None, 0), "🎡 GIF"),
        (one("video/mp4", None, 8), "🎡 GIF"),
        (one("video/mp4", None, 0), "🎥 Video"),
        (one("video/quicktime", None, 0), "📎 File"),
        (one("audio/aac", None, 0), "🎤 Voice Message"),
        (one("audio/mpeg", Some("song.mp3"), 1), "🎤 Voice Message"),
        (one("audio/mpeg", Some("song.mp3"), 0), "🔈 Audio Message"),
        (one("audio/aiff", Some("a.aiff"), 0), "📎 File"),
        (one("application/pdf", Some("x.pdf"), 0), "📎 File"),
        (one("image/svg+xml", Some("x.svg"), 0), "📎 File"),
    ];
    for (a, want) in cases {
        let ct = a.content_type.clone();
        let got = body_of(&mut pool, &|m| m.attachments = vec![a.clone()]);
        assert_eq!(got, want, "{ct}");
    }
    let photo = one("image/jpeg", None, 0);
    assert_eq!(
        body_of(&mut pool, &|m| {
            m.body = "look at this".into();
            m.attachments = vec![photo.clone()];
        }),
        "📷 look at this"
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
    // A disappearing message: "New message" (Desktop on Windows, always here).
    assert_eq!(
        body_of(&mut pool, &|m| {
            m.body = "gone soon".into();
            m.expires_in_ms = Some(60_000);
        }),
        "New message"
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
        "📷 pin ■■■■"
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
        assert_eq!(t.body, "📎 Media Message", "{body}");
        assert!(!t.body.contains("secret") && !t.title.contains("secret"));
    }
    // Name only: no text at all, spoiler or not.
    set(&mut pool, &client, NotifyContent::NameOnly);
    assert_eq!(
        text(&mut pool, &client, &m, false).unwrap().body,
        "New message"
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
    assert_eq!((t.title.as_str(), t.body.as_str()), ("Bob", "New message"));
    set(&mut pool, &client, NotifyContent::NameAndMessage);
    // The newest reaction from someone else (ours is never notified), on
    // our message's text by the same rules (the spoiler hidden).
    let t = text(&mut pool, &client, &ours, true).unwrap();
    assert_eq!(
        (t.title.as_str(), t.body.as_str()),
        ("Bob", "Bob reacted 👍 to: lunch ■■■■?")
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
        ("Bob in Team", "Bob in Team reacted 😂 to: 📷 Photo")
    );
    // A disappearing target: "New message".
    let mut exp = msg(&bob_id, &me, T0 - 900, "soon gone", true);
    exp.expires_in_ms = Some(10_000);
    exp.reactions = vec![react(&bob_id, "👍", T0 - 800)];
    put_msg(&mut pool, &client, &exp, ConversationKind::Direct);
    assert_eq!(
        text(&mut pool, &client, &exp, true).unwrap().body,
        "New message"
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
