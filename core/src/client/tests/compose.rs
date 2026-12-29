// SPDX-License-Identifier: AGPL-3.0-only

//! Sending replies and mentions through the client (signal-facts 6.2, 6.3):
//! the reply target is resolved from the vault, mentions name opaque
//! per-session member handles, and anything forged or stale is refused
//! before anything is stored or sent.

use super::*;
use crate::model::{
    BodyRange, ContactNames, ConversationKind, GroupInfo, Message, MessageStatus, Quote, QuoteKind,
    QuotedAttachment, Style,
};
use crate::send::compose::Compose;

pub(super) fn msg(conv: &str, sender: &str, ts: u64, body: &str, outgoing: bool) -> Message {
    Message {
        id: format!("{sender}.{ts}"),
        conv_id: conv.to_owned(),
        sender: sender.to_owned(),
        ts,
        body: body.to_owned(),
        outgoing,
        status: if outgoing {
            MessageStatus::Sent
        } else {
            MessageStatus::Received
        },
        received_ts: ts,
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
}

pub(super) fn conv_record(id: &str, kind: ConversationKind) -> Conversation {
    let mut c = group_conv(id);
    c.kind = kind;
    c
}

/// Store `m` (and its conversation, `kind`) as the receive path would.
/// A call-history line in `conv` from `sender` at `ts` (direct: Missed;
/// group: started by `creator`), as the receiver stores one.
pub(super) fn call_line(conv: &str, sender: &str, ts: u64, creator: Option<&str>) -> Message {
    let group = conv.starts_with("g:");
    let mut m = msg(conv, sender, ts, "", false);
    m.status = MessageStatus::Read;
    m.call = Some(crate::model::CallLine {
        call_id: 4242,
        group,
        video: true,
        incoming: true,
        status: if group {
            crate::model::CallStatus::GenericGroupCall
        } else {
            crate::model::CallStatus::Missed
        },
        creator: creator.map(Into::into),
    });
    m
}

pub(super) fn put_msg(pool: &mut LocalPool, client: &C, m: &Message, kind: ConversationKind) {
    let store = client.store().unwrap();
    pool.run_until(async {
        crate::receive::put_conversation(&store, &conv_record(&m.conv_id, kind))
            .await
            .unwrap();
        store
            .put(crate::receive::NS_MSGIDX, &m.id, &m.conv_id)
            .await
            .unwrap();
        crate::receive::put_message(&store, m).await.unwrap();
        store.flush().await.unwrap();
    });
}

pub(super) fn image(content_type: &str, name: Option<&str>) -> crate::model::AttachmentRef {
    crate::model::AttachmentRef {
        cdn_number: 2,
        cdn_id: None,
        cdn_key: Some("k".into()),
        key: [7; 64],
        integrity: crate::model::Integrity::EncryptedDigest(vec![1; 32]),
        size: 10,
        content_type: content_type.into(),
        file_name: name.map(Into::into),
        width: 1,
        height: 1,
        blur_hash: None,
        caption: None,
        upload_ts: 1,
        flags: 0,
        audio: None,
    }
}

/// A group `g:…` with us and `others` as full members, its conversation,
/// and a name for each of `others` (`names[i]`, `None`: no record).
pub(super) fn put_group_with(
    pool: &mut LocalPool,
    client: &C,
    key: [u8; 32],
    us: Aci,
    others: &[Aci],
    names: &[Option<&str>],
) -> String {
    let store = client.store().unwrap();
    let gid = crate::receive::group_conversation_id(&key);
    let mut s = crate::testutil::sample_group_state();
    s.members = std::iter::once(us)
        .chain(others.iter().copied())
        .map(|a| (a, false))
        .collect();
    pool.run_until(async {
        crate::receive::put_group(
            &store,
            &GroupInfo {
                title: None,
                master_key: key,
                state: Some(s),
            },
        )
        .await
        .unwrap();
        crate::receive::put_conversation(&store, &group_conv(&gid))
            .await
            .unwrap();
        for (a, n) in others.iter().zip(names) {
            if let Some(n) = n {
                let mut c = ContactNames::default();
                c.profile_given = Some((*n).to_owned());
                crate::receive::put_contact(&store, &a.service_id_string(), &c)
                    .await
                    .unwrap();
            }
        }
        store.flush().await.unwrap();
    });
    gid
}

/// The member list of `gid`: (handle, name) in order.
pub(super) fn members(pool: &mut LocalPool, client: &C, gid: &str) -> Vec<(String, String)> {
    let v: Value =
        serde_json::from_str(&pool.run_until(client.group_members(gid)).unwrap()).unwrap();
    v.as_array()
        .unwrap()
        .iter()
        .map(|m| {
            let o = m.as_object().unwrap();
            assert_eq!(o.len(), 2, "only handle and name: {m}");
            (
                m["handle"].as_str().unwrap().to_owned(),
                m["name"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub(super) fn mention(start: u32, member: &str) -> MentionIn {
    MentionIn {
        start,
        length: 1,
        member: member.to_owned(),
    }
}

pub(super) fn is_err(r: &Result<impl std::fmt::Debug, CoreError>, want: &str) -> bool {
    matches!(r, Err(CoreError::Protocol(m)) if m == want)
}

pub(super) fn message_puts(w: &World) -> usize {
    w.requests
        .borrow()
        .iter()
        .filter(|r| r.0 == "PUT" && r.1.starts_with("/v1/messages"))
        .count()
}

pub(super) fn stored_count(pool: &mut LocalPool, client: &C, conv: &str) -> usize {
    let store = client.store().unwrap();
    pool.run_until(crate::receive::list_messages(&store, conv))
        .unwrap()
        .len()
}

#[test]
fn reply_builds_quote_as_desktop() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let bob = random_aci().service_id_string();
    let carol = random_aci().service_id_string();
    // An edited original from Bob with a mention, a spoiler and a photo:
    // the quote names the newest version, with its text and ranges.
    let mut orig = msg(&bob, &bob, T0 - 1000, "hey \u{FFFC} look", false);
    orig.edited_at = Some(T0 - 500);
    orig.revisions = vec![crate::model::Revision {
        ts: T0 - 1000,
        body: "old text".into(),
        attachments: vec![],
        ranges: vec![],
    }];
    orig.ranges = vec![
        BodyRange::Mention {
            start: 4,
            length: 1,
            aci: carol.clone(),
        },
        BodyRange::Style {
            start: 6,
            length: 4,
            style: Style::Spoiler,
        },
    ];
    orig.attachments = vec![image("image/jpeg", Some("p.jpg")), image("video/mp4", None)];
    put_msg(&mut pool, &client, &orig, ConversationKind::Direct);
    let c = pool
        .run_until(client.compose_for(&bob, "yes", Some(&orig.id), &[], &[]))
        .unwrap();
    assert_eq!(
        c,
        Compose {
            quote: Some(Quote {
                target_ts: T0 - 500,
                author: bob.clone(),
                text: "hey \u{FFFC} look".into(),
                ranges: orig.ranges.clone(),
                attachments: vec![QuotedAttachment {
                    content_type: "image/jpeg".into(),
                    file_name: Some("p.jpg".into()),
                }],
                kind: QuoteKind::Normal,
                group_id: None,
                referenced_not_found: false,
            }),
            ranges: vec![],
        }
    );

    // A long body is cut as on receive; a text-only original has no
    // summary; an invalid content type becomes octet-stream.
    let mut long = msg(&bob, &bob, T0 - 400, &"é".repeat(1500), false);
    long.attachments = vec![image("not a type", None)];
    put_msg(&mut pool, &client, &long, ConversationKind::Direct);
    let q = pool
        .run_until(client.compose_for(&bob, "x", Some(&long.id), &[], &[]))
        .unwrap()
        .quote
        .unwrap();
    assert_eq!(q.target_ts, T0 - 400);
    assert_eq!(q.text, "é".repeat(1024));
    assert_eq!(q.attachments[0].content_type, "application/octet-stream");
    assert_eq!(q.attachments[0].file_name, None);

    // A GIF (a playable video with the GIF flag) keeps its raw type, as
    // Desktop's `copyQuote` does without a thumbnail (signal-facts 6.2).
    let mut gif = msg(&bob, &bob, T0 - 350, "", false);
    let mut a = image("video/mp4", Some("g.mp4"));
    a.flags = 8;
    gif.attachments = vec![a];
    put_msg(&mut pool, &client, &gif, ConversationKind::Direct);
    let q = pool
        .run_until(client.compose_for(&bob, "x", Some(&gif.id), &[], &[]))
        .unwrap()
        .quote
        .unwrap();
    assert_eq!(q.text, "");
    assert_eq!(q.attachments[0].content_type, "video/mp4");
    assert_eq!(q.attachments[0].file_name.as_deref(), Some("g.mp4"));

    // Our own sent message: author is us.
    let me = phone.aci.service_id_string();
    let mine = msg(&bob, &me, T0 - 300, "mine", true);
    put_msg(&mut pool, &client, &mine, ConversationKind::Direct);
    let q = pool
        .run_until(client.compose_for(&bob, "x", Some(&mine.id), &[], &[]))
        .unwrap()
        .quote
        .unwrap();
    assert_eq!((q.author.as_str(), q.text.as_str()), (me.as_str(), "mine"));
    assert!(q.attachments.is_empty() && q.ranges.is_empty());

    // No reply target: nothing to compose.
    assert_eq!(
        pool.run_until(client.compose_for(&bob, "x", None, &[], &[]))
            .unwrap(),
        Compose::default()
    );
}

#[test]
fn reply_to_deleted_or_missing_message_as_desktop() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let bob = random_aci().service_id_string();
    let mut deleted = msg(&me, &me, T0 - 900, "", true);
    deleted.deleted = true;
    put_msg(&mut pool, &client, &deleted, ConversationKind::Direct);
    let mut failed = msg(&me, &me, T0 - 800, "not sent", true);
    failed.status = MessageStatus::Failed;
    put_msg(&mut pool, &client, &failed, ConversationKind::Direct);
    let elsewhere = msg(&bob, &bob, T0 - 700, "in another chat", false);
    put_msg(&mut pool, &client, &elsewhere, ConversationKind::Direct);
    let before = (
        message_puts(&e.world),
        stored_count(&mut pool, &client, &me),
    );
    for target in [
        format!("{me}.{}", T0 - 1),
        deleted.id.clone(),
        failed.id.clone(),
        elsewhere.id.clone(),
        String::new(),
        "x".repeat(300),
    ] {
        let r = pool.run_until(client.send_text(&me, "reply", Some(&target), &[], &[]));
        assert!(is_err(&r, ERR_BAD_REPLY), "{r:?}");
    }
    // Nothing was stored or sent.
    assert_eq!(
        (
            message_puts(&e.world),
            stored_count(&mut pool, &client, &me)
        ),
        before
    );
    pool.run_until(client.lock());
}

#[test]
fn reply_and_mentions_stored_locally_like_received() {
    let (mut pool, e) = env();
    let (client, phone, _tx, events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let carol = random_aci().service_id_string();
    // A note of ours with a mention: replied to in Note to Self.
    let mut orig = msg(&me, &me, T0 - 1000, "ask \u{FFFC}", true);
    orig.ranges = vec![BodyRange::Mention {
        start: 4,
        length: 1,
        aci: carol.clone(),
    }];
    put_msg(&mut pool, &client, &orig, ConversationKind::Direct);
    let sent: Value = serde_json::from_str(
        &pool
            .run_until(client.send_text(&me, "done", Some(&orig.id), &[], &[]))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sent["message"]["status"], "sent");
    let id = sent["message"]["id"].as_str().unwrap().to_owned();
    // The view shows the quote as for a received reply: found, jumpable.
    let q = &sent["message"]["quote"];
    assert_eq!(q["text"], "ask \u{FFFC}");
    assert_eq!(q["state"], "normal");
    assert_eq!(q["targetId"], json!(orig.id));
    assert_eq!(q["authorName"], "You");
    assert!(
        events
            .borrow()
            .iter()
            .any(|e| e["type"] == "messageAdded" && e["message"]["id"] == json!(id))
    );
    // Stored with the copied quote and indexed under the original, as the
    // receive path stores a reply.
    let store = client.store().unwrap();
    let stored = pool
        .run_until(crate::receive::get_message(&store, &me, &id))
        .unwrap()
        .unwrap();
    let q = stored.quote.clone().unwrap();
    assert_eq!(
        (q.target_ts, q.author.as_str(), q.text.as_str()),
        (T0 - 1000, me.as_str(), "ask \u{FFFC}")
    );
    assert_eq!(q.ranges, orig.ranges);
    assert!(!q.referenced_not_found);
    let by = pool
        .run_until(crate::receive::read_quoted_by(&store, &orig.id))
        .unwrap();
    assert_eq!(by.ids, vec![id.clone()]);

    // The original is deleted for everyone: the reply loses the copy, as
    // a received reply does (signal-facts 4.5).
    let mut o = pool
        .run_until(crate::receive::get_message(&store, &me, &orig.id))
        .unwrap()
        .unwrap();
    let (mut evict, mut cleared) = (vec![], vec![]);
    pool.run_until(async {
        crate::receive::wipe_to_tombstone(&store, &mut o, CHUNK, &mut evict, &mut cleared)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    assert_eq!(cleared.len(), 1);
    let stored = pool
        .run_until(crate::receive::get_message(&store, &me, &id))
        .unwrap()
        .unwrap();
    let q = stored.quote.unwrap();
    assert_eq!(q.kind, QuoteKind::Removed);
    assert!(q.text.is_empty() && q.ranges.is_empty());
    // Replying to it now is refused.
    let r = pool.run_until(client.send_text(&me, "again", Some(&orig.id), &[], &[]));
    assert!(is_err(&r, ERR_BAD_REPLY), "{r:?}");
    pool.run_until(client.lock());
}

#[test]
fn mentions_become_body_ranges_with_placeholders() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let (bob, carol) = (random_aci(), random_aci());
    let gid = put_group_with(
        &mut pool,
        &client,
        [0x31; 32],
        phone.aci,
        &[bob, carol],
        &[Some("Bob"), Some("Carol")],
    );
    let list = members(&mut pool, &client, &gid);
    let handle = |name: &str| list.iter().find(|(_, n)| n == name).unwrap().0.clone();
    // UTF-16 offsets: the emoji before the first mention counts two.
    let text = "\u{1F600} \u{FFFC} and \u{FFFC}!";
    let c = pool
        .run_until(client.compose_for(
            &gid,
            text,
            None,
            &[mention(9, &handle("Carol")), mention(3, &handle("Bob"))],
            &[],
        ))
        .unwrap();
    assert_eq!(
        c,
        Compose {
            quote: None,
            ranges: vec![
                BodyRange::Mention {
                    start: 3,
                    length: 1,
                    aci: bob.service_id_string(),
                },
                BodyRange::Mention {
                    start: 9,
                    length: 1,
                    aci: carol.service_id_string(),
                },
            ],
        }
    );
    // The same member may be mentioned twice; 250 is the bound.
    let many = "\u{FFFC}".repeat(250);
    let all: Vec<MentionIn> = (0..250).map(|i| mention(i, &handle("Bob"))).collect();
    let c = pool
        .run_until(client.compose_for(&gid, &many, None, &all, &[]))
        .unwrap();
    assert_eq!(c.ranges.len(), 250);
}

#[test]
fn forged_or_stale_member_handle_is_rejected() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let (bob, carol, dave) = (random_aci(), random_aci(), random_aci());
    let gid = put_group_with(
        &mut pool,
        &client,
        [0x41; 32],
        phone.aci,
        &[bob, carol],
        &[Some("Bob"), None],
    );
    let other = put_group_with(
        &mut pool,
        &client,
        [0x42; 32],
        phone.aci,
        &[dave],
        &[Some("Dave")],
    );
    let list = members(&mut pool, &client, &gid);
    let bob_h = list.iter().find(|(_, n)| n == "Bob").unwrap().0.clone();
    let dave_h = members(&mut pool, &client, &other)[0].0.clone();
    let me = phone.aci.service_id_string();
    let text = "hi \u{FFFC} x";
    let bad: Vec<(String, &str, Vec<MentionIn>)> = vec![
        // Forged: random, an ACI, its hex, empty, too long.
        (gid.clone(), text, vec![mention(3, &"ab".repeat(16))]),
        (
            gid.clone(),
            text,
            vec![mention(3, &bob.service_id_string())],
        ),
        (
            gid.clone(),
            text,
            vec![mention(3, &hex_of(uuid::Uuid::from(bob).as_bytes()))],
        ),
        (gid.clone(), text, vec![mention(3, "")]),
        (gid.clone(), text, vec![mention(3, &"a".repeat(4096))]),
        // A handle of another group.
        (gid.clone(), text, vec![mention(3, &dave_h)]),
        // Not over a placeholder, past the end, length other than 1.
        (gid.clone(), text, vec![mention(0, &bob_h)]),
        (gid.clone(), text, vec![mention(9, &bob_h)]),
        (gid.clone(), text, vec![mention(u32::MAX, &bob_h)]),
        (
            gid.clone(),
            text,
            vec![MentionIn {
                start: 3,
                length: 2,
                member: bob_h.clone(),
            }],
        ),
        (
            gid.clone(),
            text,
            vec![MentionIn {
                start: 3,
                length: 0,
                member: bob_h.clone(),
            }],
        ),
        // Twice on one placeholder.
        (
            gid.clone(),
            text,
            vec![mention(3, &bob_h), mention(3, &bob_h)],
        ),
        // Over the bound.
        (
            gid.clone(),
            "",
            (0..251).map(|i| mention(i, &bob_h)).collect(),
        ),
        // A direct chat has no members to mention.
        (me.clone(), text, vec![mention(3, &bob_h)]),
    ];
    let before = (
        message_puts(&e.world),
        stored_count(&mut pool, &client, &gid),
        stored_count(&mut pool, &client, &me),
    );
    for (conv, t, ms) in &bad {
        let r = pool.run_until(client.send_text(conv, t, None, ms, &[]));
        assert!(is_err(&r, ERR_BAD_MENTION), "{r:?}");
    }
    // A member who left: stale.
    let store = client.store().unwrap();
    pool.run_until(async {
        let mut g = crate::receive::get_group(&store, &gid)
            .await
            .unwrap()
            .unwrap();
        g.state.as_mut().unwrap().members.retain(|(a, _)| *a != bob);
        crate::receive::put_group(&store, &g).await.unwrap();
        store.flush().await.unwrap();
    });
    let r = pool.run_until(client.send_text(&gid, text, None, &[mention(3, &bob_h)], &[]));
    assert!(is_err(&r, ERR_BAD_MENTION), "{r:?}");
    // Nothing was stored or sent.
    assert_eq!(
        (
            message_puts(&e.world),
            stored_count(&mut pool, &client, &gid),
            stored_count(&mut pool, &client, &me),
        ),
        before
    );

    // After a lock, the session's handles are gone.
    let carol_h = list
        .iter()
        .find(|(_, n)| n == "Unknown member")
        .unwrap()
        .0
        .clone();
    pool.run_until(client.lock());
    let client = reopen(&mut pool, &e);
    let r = pool.run_until(client.compose_for(&gid, text, None, &[mention(3, &carol_h)], &[]));
    assert!(is_err(&r, ERR_BAD_MENTION), "{r:?}");
    let _ = carol;
}

#[test]
fn group_members_list_has_no_ids() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let (bob, carol) = (random_aci(), random_aci());
    let gid = put_group_with(
        &mut pool,
        &client,
        [0x51; 32],
        phone.aci,
        &[bob, carol],
        &[Some("Bob"), None],
    );
    let json = pool.run_until(client.group_members(&gid)).unwrap();
    // Us left out; names only ("Unknown member" without one).
    let list = members(&mut pool, &client, &gid);
    let mut names: Vec<&str> = list.iter().map(|(_, n)| n.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["Bob", "Unknown member"]);
    for a in [bob, carol, phone.aci] {
        let sid = a.service_id_string();
        let raw = hex_of(uuid::Uuid::from(a).as_bytes());
        for needle in [sid.as_str(), &sid.replace('-', ""), raw.as_str()] {
            assert!(!json.contains(needle), "{json}");
        }
    }
    for (h, _) in &list {
        assert_eq!(h.len(), 32);
        assert!(
            h.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
    }
    // Stable within the session.
    assert_eq!(members(&mut pool, &client, &gid), list);
    // A direct chat or an unknown group has no list.
    for conv in [
        phone.aci.service_id_string(),
        "g:00".to_owned(),
        "nope".into(),
    ] {
        let r = pool.run_until(client.group_members(&conv));
        assert!(is_err(&r, ERR_NO_MEMBERS), "{r:?}");
    }
    // A new session hands out new handles.
    pool.run_until(client.lock());
    let client = reopen(&mut pool, &e);
    let again = members(&mut pool, &client, &gid);
    for (h, _) in &again {
        assert!(list.iter().all(|(old, _)| old != h));
    }
    pool.run_until(client.lock());
    assert!(pool.run_until(client.group_members(&gid)).is_err());
}

#[test]
fn attachment_reply_carries_the_quote_and_a_bad_target_uploads_nothing() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let orig = msg(&me, &me, T0 - 1000, "the plan", true);
    put_msg(&mut pool, &client, &orig, ConversationKind::Direct);
    // A bad target: refused before anything is stored or uploaded.
    let uploads = e.world.upload_log.borrow().len();
    let before = stored_count(&mut pool, &client, &me);
    let r = pool.run_until(client.send_attachment_json(
        &me,
        outgoing(png_file(950, 3)),
        Some("pic"),
        Some("nope.1"),
        &[],
        &[],
        None,
        None,
        |_, _| {},
        &mut |_| {},
    ));
    assert!(is_err(&r, ERR_BAD_REPLY), "{r:?}");
    assert_eq!(e.world.upload_log.borrow().len(), uploads);
    assert_eq!(stored_count(&mut pool, &client, &me), before);
    // A reply with a photo: stored and shown with the copied quote.
    let json = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(950, 4)),
            Some("pic"),
            Some(&orig.id),
            &[],
            &[],
            None,
            None,
            |_, _| {},
            &mut |_| {},
        ))
        .unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["message"]["status"], "sent");
    assert_eq!(v["message"]["quote"]["text"], "the plan");
    assert_eq!(v["message"]["quote"]["state"], "normal");
    let id = v["message"]["id"].as_str().unwrap();
    let store = client.store().unwrap();
    let stored = pool
        .run_until(crate::receive::get_message(&store, &me, id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.quote.unwrap().text, "the plan");
    let by = pool
        .run_until(crate::receive::read_quoted_by(&store, &orig.id))
        .unwrap();
    assert_eq!(by.ids, vec![id.to_owned()]);
    pool.run_until(client.lock());
}

#[test]
fn mentions_json_is_parsed_strictly() {
    let ok = parse_mentions(r#"[{"start":3,"length":1,"member":"ab"}]"#).unwrap();
    assert_eq!(ok, vec![mention(3, "ab")]);
    assert_eq!(parse_mentions("[]").unwrap(), vec![]);
    let long = format!(
        r#"[{{"start":0,"length":1,"member":"{}"}}]"#,
        "a".repeat(65)
    );
    let many = format!(
        "[{}]",
        vec![r#"{"start":0,"length":1,"member":""}"#; 252].join(",")
    );
    for bad in [
        "",
        "{}",
        "null",
        r#"[{"start":3,"length":1}]"#,
        r#"[{"start":3,"length":1,"member":"ab","aci":"x"}]"#,
        r#"[{"start":-1,"length":1,"member":"ab"}]"#,
        r#"[{"start":4294967296,"length":1,"member":"ab"}]"#,
        r#"[{"start":1.5,"length":1,"member":"ab"}]"#,
        r#"[{"start":"1","length":1,"member":"ab"}]"#,
        r#"[{"start":1,"length":1,"member":7}]"#,
        long.as_str(),
        many.as_str(),
    ] {
        let r = parse_mentions(bad);
        assert!(is_err(&r, ERR_BAD_MENTION), "{bad}: {r:?}");
    }
    // The refusals cross to the UI as their fixed texts.
    for code in [ERR_BAD_REPLY, ERR_BAD_MENTION] {
        let t = attachment_send_error_text(&CoreError::Protocol(code.into()));
        assert_eq!(t, code);
        assert!(ATTACHMENT_SEND_ERRORS.contains(&t.as_str()));
    }
    // `Debug` of a mention shows no handle.
    let d = format!("{:?}", mention(3, "secrethandle"));
    assert!(!d.contains("secrethandle"), "{d}");
}

#[test]
fn a_bad_conversation_id_is_reported_first() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    for conv in ["not-a-conversation", ""] {
        let r = pool.run_until(client.send_text(conv, "x", Some("a.1"), &[], &[]));
        assert!(is_err(&r, "bad conversation id"), "{r:?}");
        let r =
            pool.run_until(client.send_text(conv, "x \u{FFFC}", None, &[mention(2, "ab")], &[]));
        assert!(is_err(&r, "bad conversation id"), "{r:?}");
    }
}

#[test]
fn group_members_are_ordered_by_name_then_server_order() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let (sam1, carol, alice, sam2, nameless) = (
        random_aci(),
        random_aci(),
        random_aci(),
        random_aci(),
        random_aci(),
    );
    let gid = put_group_with(
        &mut pool,
        &client,
        [0x61; 32],
        phone.aci,
        &[sam1, carol, alice, sam2, nameless],
        &[Some("Sam"), Some("carol"), Some("Alice"), Some("Sam"), None],
    );
    let list = members(&mut pool, &client, &gid);
    let names: Vec<&str> = list.iter().map(|(_, n)| n.as_str()).collect();
    // Case-insensitive by name; equal names keep the server's order.
    assert_eq!(names, ["Alice", "carol", "Sam", "Sam", "Unknown member"]);
    let mut who = |h: &str| {
        let text = "\u{FFFC}";
        let c = pool_compose(&mut pool, &client, &gid, text, h);
        match &c[0] {
            BodyRange::Mention { aci, .. } => aci.clone(),
            BodyRange::Style { .. } => unreachable!(),
        }
    };
    assert_eq!(who(&list[2].0), sam1.service_id_string());
    assert_eq!(who(&list[3].0), sam2.service_id_string());
}

fn pool_compose(
    pool: &mut LocalPool,
    client: &C,
    gid: &str,
    text: &str,
    h: &str,
) -> Vec<BodyRange> {
    pool.run_until(client.compose_for(gid, text, None, &[mention(0, h)], &[]))
        .unwrap()
        .ranges
}

#[test]
fn an_expired_original_cannot_be_replied_to() {
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let bob = random_aci().service_id_string();
    let mut orig = msg(&bob, &bob, SERVER_NOW - 100, "gone soon", false);
    orig.expires_in_ms = Some(60_000);
    orig.expires_at = Some(SERVER_NOW);
    put_msg(&mut pool, &client, &orig, ConversationKind::Direct);
    // Without server time nobody can tell: the sweep would not run either.
    assert!(
        pool.run_until(client.compose_for(&bob, "x", Some(&orig.id), &[], &[]))
            .is_ok()
    );
    // At (or after) its expiry by server time it counts as gone.
    server_time(&client, &e, SERVER_NOW);
    let r = pool.run_until(client.compose_for(&bob, "x", Some(&orig.id), &[], &[]));
    assert!(is_err(&r, ERR_BAD_REPLY), "{r:?}");
}

#[test]
fn the_sweep_waits_for_a_send_holding_the_aci_lock() {
    use futures::FutureExt as _;
    let (mut pool, e) = env();
    let (client, _phone) = pool.run_until(link(&e));
    let bob = random_aci().service_id_string();
    let mut orig = msg(&bob, &bob, SERVER_NOW - 100, "expiring", false);
    orig.expires_in_ms = Some(60_000);
    orig.expires_at = Some(SERVER_NOW - 1);
    put_msg(&mut pool, &client, &orig, ConversationKind::Direct);
    let store = client.store().unwrap();
    pool.run_until(async {
        crate::expiry::track(&store, &orig).await.unwrap();
        store.flush().await.unwrap();
    });
    server_time(&client, &e, SERVER_NOW);
    let s = client.session().unwrap();
    let stored = |pool: &mut LocalPool| {
        pool.run_until(crate::receive::get_message(&store, &bob, &orig.id))
            .unwrap()
            .is_some()
    };
    // A send holds the ACI lock (its network part): the sweep removes
    // nothing until it is released (lock order keep -> aci -> persist).
    let held = pool.run_until(s.receiver.aci_lock().lock());
    // The opportunistic sweep does not wait.
    assert!(!pool.run_until(client.inner.sweep_once(&s, false)).unwrap());
    let mut sweep = Box::pin(client.inner.sweep_once(&s, true));
    assert!((&mut sweep).now_or_never().is_none());
    pool.run_until_stalled();
    assert!(stored(&mut pool), "not removed under a held ACI lock");
    drop(held);
    assert!(pool.run_until(sweep).unwrap());
    assert!(!stored(&mut pool), "removed once the lock is free");
}

#[test]
fn a_queued_attachment_reply_to_a_message_deleted_meanwhile_goes_with_a_wiped_quote() {
    // Task 5 fix round 1, controller ruling: as the send-time check (`fresh`) does.
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let mut orig = msg(&me, &me, T0 - 1000, "", true);
    orig.deleted = true;
    put_msg(&mut pool, &client, &orig, ConversationKind::Direct);
    let json = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(950, 5)),
            Some("pic"),
            Some(&orig.id),
            &[],
            &[],
            None,
            None,
            |_, _| {},
            &mut |_| {},
        ))
        .unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_ne!(v["message"]["quote"]["state"], "normal", "{v}");
    assert_eq!(v["message"]["quote"]["text"], "");
    let id = v["message"]["id"].as_str().unwrap();
    let store = client.store().unwrap();
    let q = pool
        .run_until(crate::receive::get_message(&store, &me, id))
        .unwrap()
        .unwrap()
        .quote
        .unwrap();
    assert_eq!(q.kind, QuoteKind::Removed);
    assert!(q.text.is_empty() && q.ranges.is_empty() && q.attachments.is_empty());
    assert_eq!(q.target_ts, orig.ts);
    // A text reply to it is still refused (the composer never offers one).
    let r = pool.run_until(client.send_text(&me, "re", Some(&orig.id), &[], &[]));
    assert!(is_err(&r, ERR_BAD_REPLY), "{r:?}");
    pool.run_until(client.lock());
}

pub(super) fn style_in(start: u32, length: u32, style: Style) -> StyleIn {
    StyleIn {
        start,
        length,
        style,
    }
}

fn style_range(start: u32, length: u32, style: Style) -> BodyRange {
    BodyRange::Style {
        start,
        length,
        style,
    }
}

#[test]
fn styles_become_body_ranges_merged_with_mentions() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let bob = random_aci();
    let gid = put_group_with(
        &mut pool,
        &client,
        [0x51; 32],
        phone.aci,
        &[bob],
        &[Some("Bob")],
    );
    let list = members(&mut pool, &client, &gid);
    // UTF-16: the placeholder, " hi there" (10 units in all).
    let text = "\u{FFFC} hi there";
    let c = pool
        .run_until(client.compose_for(
            &gid,
            text,
            None,
            &[mention(0, &list[0].0)],
            // Given out of order: sorted by (start, kind).
            &[style_in(2, 8, Style::Italic), style_in(2, 2, Style::Bold)],
        ))
        .unwrap();
    assert_eq!(
        c.ranges,
        vec![
            BodyRange::Mention {
                start: 0,
                length: 1,
                aci: bob.service_id_string(),
            },
            style_range(2, 2, Style::Bold),
            style_range(2, 8, Style::Italic),
        ]
    );
    // On the wire: the three ranges, with the protocol version that ranges need.
    let mut dm = crate::provision::proto::DataMessage::default();
    c.apply(&mut dm);
    use crate::provision::proto::body_range::{AssociatedValue as V, Style as S};
    let wire: Vec<_> = dm
        .body_ranges
        .iter()
        .map(|r| (r.start, r.length, r.associated_value.clone()))
        .collect();
    assert_eq!(
        wire,
        vec![
            (
                Some(0),
                Some(1),
                Some(V::MentionAciBinary(
                    uuid::Uuid::from(bob).as_bytes().to_vec()
                ))
            ),
            (Some(2), Some(2), Some(V::Style(S::Bold as i32))),
            (Some(2), Some(8), Some(V::Style(S::Italic as i32))),
        ]
    );
    assert_eq!(dm.required_protocol_version, Some(6));
    // Styles alone (no mention) in a direct chat; different styles may overlap,
    // ranges of one style may touch; 250 of a style is the bound.
    let me = phone.aci.service_id_string();
    let c = pool
        .run_until(client.compose_for(
            &me,
            "abcdef",
            None,
            &[],
            &[
                style_in(3, 3, Style::Bold),
                style_in(0, 3, Style::Bold),
                style_in(1, 4, Style::Spoiler),
            ],
        ))
        .unwrap();
    assert_eq!(
        c.ranges,
        vec![
            style_range(0, 3, Style::Bold),
            style_range(1, 4, Style::Spoiler),
            style_range(3, 3, Style::Bold),
        ]
    );
    let long = "x".repeat(250);
    let all: Vec<StyleIn> = (0..250).map(|i| style_in(i, 1, Style::Monospace)).collect();
    let c = pool
        .run_until(client.compose_for(&me, &long, None, &[], &all))
        .unwrap();
    assert_eq!(c.ranges.len(), 250);
}

#[test]
fn bad_styles_send_and_store_nothing() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let bold = |s, l| style_in(s, l, Style::Bold);
    let italic = |s, l| style_in(s, l, Style::Italic);
    // "a😀b": 4 UTF-16 units, the emoji at 1..3.
    let emoji = "a\u{1F600}b";
    let many = "x".repeat(251);
    let bad: Vec<(&str, Vec<StyleIn>)> = vec![
        ("hello", vec![bold(1, 0)]),
        ("hello", vec![bold(3, 3)]),
        ("hello", vec![bold(5, 1)]),
        ("hello", vec![bold(u32::MAX, 2)]),
        ("hello", vec![bold(1, u32::MAX)]),
        (&many, (0..251).map(|i| bold(i, 1)).collect()),
        ("hello", vec![italic(0, 3), italic(2, 2)]),
        ("hello", vec![italic(0, 5), italic(1, 1)]),
        (emoji, vec![bold(0, 2)]),
        (emoji, vec![bold(2, 2)]),
        // A caption-less style.
        ("", vec![bold(0, 1)]),
    ];
    let before = (
        message_puts(&e.world),
        stored_count(&mut pool, &client, &me),
    );
    for (t, ss) in &bad {
        let r = pool.run_until(client.send_text(&me, t, None, &[], ss));
        assert!(is_err(&r, ERR_BAD_RANGE), "{t:?} {ss:?}: {r:?}");
    }
    assert_eq!(
        (
            message_puts(&e.world),
            stored_count(&mut pool, &client, &me)
        ),
        before,
        "nothing stored or sent"
    );
    // A whole emoji is fine.
    let c = pool
        .run_until(client.compose_for(&me, emoji, None, &[], &[bold(1, 2)]))
        .unwrap();
    assert_eq!(c.ranges, vec![style_range(1, 2, Style::Bold)]);
    // A bad mention is reported before a bad style.
    let gid = put_group_with(
        &mut pool,
        &client,
        [0x52; 32],
        phone.aci,
        &[random_aci()],
        &[None],
    );
    let r = pool.run_until(client.send_text(
        &gid,
        "hi \u{FFFC}",
        None,
        &[mention(0, "ab")],
        &[bold(0, 0)],
    ));
    assert!(is_err(&r, ERR_BAD_MENTION), "{r:?}");

    // The JSON is parsed strictly: exact keys, the five lowercase names. An unknown
    // style or an extra key is checked here, at `parse_styles`, and not through a
    // send: the wasm layer (`sendText`, `sendEdit`, `sendAttachment`) parses the
    // JSON before any core call, so a refusal there stores and sends nothing.
    assert_eq!(
        parse_styles(
            r#"[{"start":0,"length":2,"style":"bold"},{"start":1,"length":1,"style":"italic"},{"start":2,"length":3,"style":"spoiler"},{"start":3,"length":4,"style":"strikethrough"},{"start":4,"length":5,"style":"monospace"}]"#
        )
        .unwrap(),
        vec![
            bold(0, 2),
            italic(1, 1),
            style_in(2, 3, Style::Spoiler),
            style_in(3, 4, Style::Strikethrough),
            style_in(4, 5, Style::Monospace),
        ]
    );
    assert_eq!(parse_styles("[]").unwrap(), vec![]);
    let entry = r#"{"start":0,"length":1,"style":"bold"}"#;
    let most = format!("[{}]", vec![entry; 5 * MAX_RANGES + 1].join(","));
    assert_eq!(parse_styles(&most).unwrap().len(), 5 * MAX_RANGES + 1);
    let too_many = format!("[{}]", vec![entry; 5 * MAX_RANGES + 2].join(","));
    let too_long = format!("[{}{}]", entry, " ".repeat((5 * MAX_RANGES + 1) * 56));
    for j in [
        "",
        "{}",
        "null",
        r#"[{"start":0,"length":1}]"#,
        r#"[{"start":0,"length":1,"style":"bold","x":1}]"#,
        r#"[{"start":0,"length":1,"style":"Bold"}]"#,
        r#"[{"start":0,"length":1,"style":"underline"}]"#,
        r#"[{"start":0,"length":1,"style":"none"}]"#,
        r#"[{"start":0,"length":1,"style":3}]"#,
        r#"[{"start":-1,"length":1,"style":"bold"}]"#,
        r#"[{"start":0,"length":4294967296,"style":"bold"}]"#,
        r#"[{"start":0.5,"length":1,"style":"bold"}]"#,
        too_many.as_str(),
        too_long.as_str(),
    ] {
        let r = parse_styles(j);
        assert!(is_err(&r, ERR_BAD_RANGE), "{j:.80}: {r:?}");
        // Nothing of the input is echoed: the error is exactly the fixed text.
        assert_eq!(
            format!("{:?}", r.unwrap_err()),
            format!("{:?}", CoreError::Protocol(ERR_BAD_RANGE.into()))
        );
    }
    // The refusal crosses to the UI as its fixed text.
    let t = attachment_send_error_text(&CoreError::Protocol(ERR_BAD_RANGE.into()));
    assert_eq!(t, ERR_BAD_RANGE);
    assert!(ATTACHMENT_SEND_ERRORS.contains(&t.as_str()));
    assert_eq!(ATTACHMENT_SEND_ERRORS.len(), 20);
    pool.run_until(client.lock());
}

#[test]
fn a_caption_carries_its_styles_and_a_bad_one_uploads_nothing() {
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let uploads = e.world.upload_log.borrow().len();
    let before = stored_count(&mut pool, &client, &me);
    // Past the caption's end, and a style without a caption: refused first.
    for caption in [Some("pic"), None] {
        let r = pool.run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(950, 3)),
            caption,
            None,
            &[],
            &[style_in(0, 4, Style::Bold)],
            None,
            None,
            |_, _| {},
            &mut |_| {},
        ));
        assert!(is_err(&r, ERR_BAD_RANGE), "{r:?}");
        assert_eq!(attachment_send_error_text(&r.unwrap_err()), ERR_BAD_RANGE);
    }
    assert_eq!(e.world.upload_log.borrow().len(), uploads);
    assert_eq!(stored_count(&mut pool, &client, &me), before);
    let json = pool
        .run_until(client.send_attachment_json(
            &me,
            outgoing(png_file(950, 4)),
            Some("pic"),
            None,
            &[],
            &[style_in(0, 3, Style::Italic)],
            None,
            None,
            |_, _| {},
            &mut |_| {},
        ))
        .unwrap();
    let v: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["message"]["status"], "sent");
    let id = v["message"]["id"].as_str().unwrap();
    let store = client.store().unwrap();
    let stored = pool
        .run_until(crate::receive::get_message(&store, &me, id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.ranges, vec![style_range(0, 3, Style::Italic)]);
    pool.run_until(client.lock());
}

#[test]
fn call_line_views_name_the_creator_never_an_id() {
    let (mut pool, e) = env();
    let (client, phone) = pool.run_until(link(&e));
    let (bob, carol) = (random_aci(), random_aci());
    let (bob_id, carol_id) = (bob.service_id_string(), carol.service_id_string());
    let gid = put_group_with(
        &mut pool,
        &client,
        [9; 32],
        phone.aci,
        &[bob, carol],
        &[Some("Bob"), None],
    );
    let named = call_line(&gid, &bob_id, T0 - 300, Some(&bob_id));
    let unnamed = call_line(&gid, &carol_id, T0 - 200, Some(&carol_id));
    let forged = call_line(&gid, &carol_id, T0 - 150, Some("not an aci"));
    let unknown = call_line(&gid, &bob_id, T0 - 100, None);
    for m in [&named, &unnamed, &forged, &unknown] {
        put_msg(&mut pool, &client, m, ConversationKind::Group);
    }
    let page = pool.run_until(client.messages(&gid, u64::MAX, 10)).unwrap();
    let v: Value = serde_json::from_str(&page).unwrap();
    let calls: Vec<&Value> = v.as_array().unwrap().iter().map(|m| &m["call"]).collect();
    assert_eq!(calls[0]["creatorName"], json!("Bob"));
    assert_eq!(calls[1]["creatorName"], json!("Unknown member"));
    assert_eq!(calls[2]["creatorName"], json!("Unknown member"));
    assert!(calls[3].get("creatorName").is_none(), "no creator: no name");
    for c in &calls {
        assert_eq!(c["status"], json!("started"));
        let s = c.to_string();
        assert!(
            !s.contains(&bob_id) && !s.contains(&carol_id) && !s.contains("4242"),
            "{s}"
        );
    }
    // A direct line has neither.
    let direct = call_line(&bob_id, &bob_id, T0 - 50, None);
    put_msg(&mut pool, &client, &direct, ConversationKind::Direct);
    let v: Value = serde_json::from_str(
        &pool
            .run_until(client.messages(&bob_id, u64::MAX, 10))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        v[0]["call"],
        json!({"group": false, "video": true, "incoming": true, "status": "missed"})
    );
    pool.run_until(client.lock());
}
