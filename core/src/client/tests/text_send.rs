// SPDX-License-Identifier: AGPL-3.0-only

//! A text that fails at the network step (startup-speed Task 3): its `Failed` record is
//! committed and emitted before the error is reported (as an attachment send's is), and a
//! retry sends that record again in place (one message).

use super::actions::connected;
use super::*;

fn failed_events(events: &Rc<RefCell<Vec<Value>>>, from: usize) -> Vec<Value> {
    events.borrow()[from..]
        .iter()
        .filter(|e| e["type"] == "messageAdded" && e["message"]["status"] == "failed")
        .cloned()
        .collect()
}

#[test]
fn a_direct_text_failed_at_the_network_is_committed_and_emitted() {
    let mut c = connected();
    c.e.world.unregistered.borrow_mut().insert(c.bob.clone());
    let before = c.events.borrow().len();
    let flushes = c.e.backend.flushes.get();
    let err = c
        .pool
        .run_until(c.client.send_text(&c.bob, "offline", None, &[], &[]))
        .unwrap_err();
    assert!(!err.to_string().contains("could not be saved"), "{err}");
    let ev = failed_events(&c.events, before);
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0]["message"]["body"], "offline");
    assert!(
        c.e.backend.flushes.get() > flushes,
        "committed before the error"
    );
    let msgs: Value = serde_json::from_str(
        &c.pool
            .run_until(c.client.messages(&c.bob, u64::MAX, 10))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(msgs.as_array().unwrap().len(), 1);
    assert_eq!(msgs[0]["status"], "failed");
    c.pool.run_until(c.client.lock());
}

#[test]
fn a_failed_commit_of_the_record_is_noted_and_emits_nothing() {
    let mut c = connected();
    c.e.world.unregistered.borrow_mut().insert(c.bob.clone());
    c.e.backend.fail_flush.set(true);
    let before = c.events.borrow().len();
    let err = c
        .pool
        .run_until(c.client.send_text(&c.bob, "offline", None, &[], &[]))
        .unwrap_err();
    c.e.backend.fail_flush.set(false);
    assert!(err.to_string().contains(NOTE_NOT_SAVED), "{err}");
    assert!(
        failed_events(&c.events, before).is_empty(),
        "no event claims a stored record"
    );
    // Written halfway: the session ends uncommitted, so no later commit makes the record
    // durable without its event (N1).
    assert!(c.client.session().is_err(), "the session ended");
    let flushes = c.e.backend.flushes.get();
    assert!(
        c.pool
            .run_until(c.client.send_text(&c.bob, "later", None, &[], &[]))
            .is_err()
    );
    assert_eq!(
        c.e.backend.flushes.get(),
        flushes,
        "nothing committed after"
    );
}

#[test]
fn a_retry_of_a_failed_direct_text_sends_the_same_message_again() {
    let mut c = connected();
    c.e.world.unregistered.borrow_mut().insert(c.bob.clone());
    c.pool
        .run_until(c.client.send_text(&c.bob, "offline", None, &[], &[]))
        .unwrap_err();
    let msgs: Value = serde_json::from_str(
        &c.pool
            .run_until(c.client.messages(&c.bob, u64::MAX, 10))
            .unwrap(),
    )
    .unwrap();
    let id = msgs[0]["id"].as_str().unwrap().to_owned();
    c.e.world.unregistered.borrow_mut().clear();
    let sends = c.sends();
    let out: Value = serde_json::from_str(
        &c.pool
            .run_until(c.client.retry_group_send(&c.bob, &id))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(out["message"]["id"], id.as_str());
    assert_eq!(out["message"]["status"], "sent");
    assert_eq!(c.sends(), sends + 1, "sent to Bob");
    let msgs: Value = serde_json::from_str(
        &c.pool
            .run_until(c.client.messages(&c.bob, u64::MAX, 10))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(msgs.as_array().unwrap().len(), 1, "one message: {msgs}");
    assert_eq!(msgs[0]["status"], "sent");
    assert_eq!(msgs[0]["body"], "offline");
    // A message that is not failed is not sent again.
    let again = c.pool.run_until(c.client.retry_group_send(&c.bob, &id));
    assert!(again.is_err());
    c.pool.run_until(c.client.lock());
}

/// Two identical texts sent quickly, both failing: each error names its own stored record
/// (the same opaque id its message view carries), never the other's.
#[test]
fn each_failed_text_names_its_own_record() {
    let mut c = connected();
    c.e.world.unregistered.borrow_mut().insert(c.bob.clone());
    let before = c.events.borrow().len();
    let a = c
        .pool
        .run_until(
            c.client
                .send_text_with_record(&c.bob, "same", None, &[], &[]),
        )
        .unwrap_err();
    let mid = c.events.borrow().len();
    let b = c
        .pool
        .run_until(
            c.client
                .send_text_with_record(&c.bob, "same", None, &[], &[]),
        )
        .unwrap_err();
    let ida = a.record_id.clone().expect("first record");
    let idb = b.record_id.clone().expect("second record");
    assert_ne!(ida, idb);
    assert_eq!(
        failed_events(&c.events, before)[0]["message"]["id"],
        ida.as_str()
    );
    assert_eq!(
        failed_events(&c.events, mid)[0]["message"]["id"],
        idb.as_str()
    );
    // The fixed error text is unchanged and carries no id.
    assert!(!a.error.to_string().contains(&ida), "{}", a.error);
    // A refusal stores nothing and names nothing.
    let r = c
        .pool
        .run_until(c.client.send_text_with_record(&c.bob, "", None, &[], &[]))
        .unwrap_err();
    assert!(r.record_id.is_none());
    // A failed commit emits nothing, so it names nothing either.
    c.e.backend.fail_flush.set(true);
    let f = c
        .pool
        .run_until(
            c.client
                .send_text_with_record(&c.bob, "same", None, &[], &[]),
        )
        .unwrap_err();
    c.e.backend.fail_flush.set(false);
    assert!(f.record_id.is_none());
}

#[test]
fn a_styled_text_is_stored_and_sent_with_its_ranges() {
    use super::compose::style_in;
    use crate::model::{BodyRange, Style};
    use crate::provision::proto::body_range::{AssociatedValue as V, Style as S};
    let mut c = connected();
    let me = c.me();
    let carol = random_aci().service_id_string();
    let remote = c.pool.run_until(crate::send::tests::Remote::new(&[1]));
    c.e.world
        .recipients
        .borrow_mut()
        .insert(carol.clone(), remote.keys_json(None));
    let sent: Value = serde_json::from_str(
        &c.pool
            .run_until(c.client.send_text(
                &carol,
                "bold and secret",
                None,
                &[],
                &[
                    style_in(9, 6, Style::Spoiler),
                    style_in(0, 4, Style::Bold),
                    style_in(0, 15, Style::Italic),
                ],
            ))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sent["message"]["status"], "sent");
    let want = vec![
        BodyRange::Style {
            start: 0,
            length: 4,
            style: Style::Bold,
        },
        BodyRange::Style {
            start: 0,
            length: 15,
            style: Style::Italic,
        },
        BodyRange::Style {
            start: 9,
            length: 6,
            style: Style::Spoiler,
        },
    ];
    // Stored as sent.
    let id = sent["message"]["id"].as_str().unwrap();
    let store = c.client.store().unwrap();
    let stored = c
        .pool
        .run_until(crate::receive::get_message(&store, &carol, id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.ranges, want);
    // The view shows them (Task 1).
    assert_eq!(
        sent["message"]["ranges"],
        json!([
            {"start": 0, "length": 15, "kind": "italic"},
            {"start": 0, "length": 4, "kind": "bold"},
            {"start": 9, "length": 6, "kind": "spoiler"},
        ])
    );
    // On the wire: the same ranges, in the same order.
    let puts =
        c.e.world
            .requests_to("PUT", &format!("/v1/messages/{carol}"));
    assert_eq!(puts.len(), 1);
    let body: Value = serde_json::from_slice(&puts[0].1).unwrap();
    let from = libsignal_protocol::ProtocolAddress::new(
        me.clone(),
        libsignal_protocol::DeviceId::try_from(OUR_DEVICE).unwrap(),
    );
    let content = c.pool.run_until(remote.open_put(&from, &carol, 1, &body));
    let Some(crate::provision::proto::content::Content::DataMessage(dm)) = content.content else {
        panic!("not a DataMessage");
    };
    assert_eq!(dm.body.as_deref(), Some("bold and secret"));
    let wire: Vec<_> = dm
        .body_ranges
        .iter()
        .map(|r| (r.start, r.length, r.associated_value.clone()))
        .collect();
    assert_eq!(
        wire,
        vec![
            (Some(0), Some(4), Some(V::Style(S::Bold as i32))),
            (Some(0), Some(15), Some(V::Style(S::Italic as i32))),
            (Some(9), Some(6), Some(V::Style(S::Spoiler as i32))),
        ]
    );
    assert_eq!(dm.required_protocol_version, Some(6));
    c.pool.run_until(c.client.lock());
}

/// `frames` MPEG-1 Layer III frames (192 bytes each): sniffed as MP3.
fn mp3_file(frames: usize, seed: u8) -> Vec<u8> {
    let mut v = sample(192 * frames, seed);
    for f in v.chunks_mut(192) {
        f[..4].copy_from_slice(&[0xFF, 0xFB, 0x54, 0xC4]);
    }
    v
}

fn voice_file(bytes: Vec<u8>) -> OutgoingAttachment {
    OutgoingAttachment {
        bytes: Zeroizing::new(bytes),
        file_name: None,
        width: 0,
        height: 0,
        voice: None,
    }
}

#[test]
fn a_voice_note_from_the_shell_goes_out_with_its_reply_and_refuses_ranges() {
    use super::compose::{is_err, mention, msg, put_msg, stored_count, style_in};
    use crate::model::Style;
    let (mut pool, e) = env();
    let (client, phone, _tx, _events) = send_setup(&mut pool, &e, KEPT_CAP_BYTES);
    let me = phone.aci.service_id_string();
    let orig = msg(&me, &me, T0 - 1000, "the plan", true);
    put_msg(&mut pool, &client, &orig, ConversationKind::Direct);
    let v = parse_voice(r#"{"waveform":[1,2,3],"durationS":2.5}"#).unwrap();
    // With styles or mentions: refused before anything is stored or uploaded.
    let uploads = e.world.upload_log.borrow().len();
    let before = stored_count(&mut pool, &client, &me);
    let styles = [style_in(0, 1, Style::Bold)];
    let mentions = [mention(0, "x")];
    for (m, s) in [(&[][..], &styles[..]), (&mentions[..], &[][..])] {
        let r = pool.run_until(client.send_attachment_json(
            &me,
            voice_file(mp3_file(8, 1)),
            None,
            None,
            m,
            s,
            Some(&v),
            None,
            |_, _| {},
            &mut |_| {},
        ));
        assert!(is_err(&r, "bad voice note"), "{r:?}");
        assert_eq!(
            attachment_send_error_text(&r.unwrap_err()),
            "bad voice note"
        );
    }
    // Not MP3: refused the same way.
    let r = pool.run_until(client.send_attachment_json(
        &me,
        voice_file(png_file(950, 2)),
        None,
        None,
        &[],
        &[],
        Some(&v),
        None,
        |_, _| {},
        &mut |_| {},
    ));
    assert!(is_err(&r, "bad voice note"), "{r:?}");
    assert_eq!(e.world.upload_log.borrow().len(), uploads);
    assert_eq!(stored_count(&mut pool, &client, &me), before);
    // A voice note may quote (R6): sent with the quote and its metadata.
    let json = pool
        .run_until(client.send_attachment_json(
            &me,
            voice_file(mp3_file(8, 3)),
            None,
            Some(&orig.id),
            &[],
            &[],
            Some(&v),
            None,
            |_, _| {},
            &mut |_| {},
        ))
        .unwrap();
    let out: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(out["message"]["status"], "sent");
    assert_eq!(out["message"]["quote"]["text"], "the plan");
    let a = &out["message"]["attachments"][0];
    assert_eq!(a["contentType"], "audio/mpeg");
    assert_eq!(a["voice"], true);
    assert_eq!(a["waveform"], json!([1, 2, 3]));
    assert_eq!(a["durationMs"], 2500);
    assert!(a.get("fileName").is_none_or(Value::is_null), "{a}");
    let id = out["message"]["id"].as_str().unwrap();
    let store = client.store().unwrap();
    let stored = pool
        .run_until(crate::receive::get_message(&store, &me, id))
        .unwrap()
        .unwrap();
    assert_eq!(stored.attachments[0].flags, 1);
    assert_eq!(
        stored.attachments[0].audio,
        Some(crate::model::AudioMeta {
            waveform: vec![1, 2, 3],
            duration_ms: Some(2500),
        })
    );
    pool.run_until(client.lock());
}
