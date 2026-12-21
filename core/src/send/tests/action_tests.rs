// SPDX-License-Identifier: AGPL-3.0-only

//! Sending queued reactions, edits and deletes 1:1 (signal-facts 6.4-6.6):
//! the wire shapes, the transcript to our own devices, the re-check under
//! the ACI lock, and the carried rule that a resend of a message deleted
//! meanwhile sends nothing.

use super::*;
use crate::send::action::ActionSent;
use crate::send::compose::Compose;
use crate::send::queue::{ActionEntry, ActionKind};

const THUMBS: &str = "\u{1F44D}";

fn entry(conv: &str, ts: u64, kind: ActionKind) -> ActionEntry {
    ActionEntry {
        conv: conv.to_owned(),
        ts,
        kind,
        created_ms: ts,
        attempts: 0,
        due_ms: 0,
        pending: None,
        reached: false,
    }
}

fn reaction(conv: &str, target: &Message, ts: u64, remove: bool) -> ActionEntry {
    entry(
        conv,
        ts,
        ActionKind::Reaction {
            target: target.id.clone(),
            target_ts: target.edited_at.unwrap_or(target.ts),
            emoji: THUMBS.into(),
            remove,
            prev: None,
        },
    )
}

/// Our message to `bob` at `ts`, sent (a copy of [`original`]).
fn ours(us: &Us, bob: &str, ts: u64) -> Message {
    let mut m = original(bob, &us.aci_str(), ts);
    m.outgoing = true;
    m.status = MessageStatus::Sent;
    m
}

fn reaction_of(c: &sp::Content) -> sp::data_message::Reaction {
    data_of(c).reaction.expect("reaction")
}

/// `us` with our phone and Bob (one device); Bob's message to us at `T0 -
/// 1000` stored.
async fn setup() -> (Us, String, Message) {
    let us = us().await;
    with_phone(&us).await;
    let bob = bob_name();
    us.server.add(&bob, Remote::new(&[1]).await);
    let m = original(&bob, &bob, T0 - 1000);
    put_original(&us.store, &m).await;
    (us, bob, m)
}

#[test]
fn sync_transcripts_sent_for_each() {
    block_on(async {
        let (us, bob, theirs) = setup().await;
        // A reaction to Bob's message: to Bob, then the same message to
        // our phone as a transcript naming Bob.
        let r = us
            .sender
            .send_action(&reaction(&bob, &theirs, T0, false), T0)
            .await
            .unwrap();
        assert!(
            matches!(r, ActionSent::Sent { ref not_delivered, delivered_any: true, sync_ok: true } if not_delivered.is_empty())
        );
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 2);
        assert_eq!(puts[0].sid, bob);
        assert_eq!(puts[0].body["timestamp"], T0);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[0]).await;
        let dm = data_of(&c);
        assert_eq!(dm.timestamp, Some(T0));
        assert_eq!(dm.profile_key.as_deref(), Some(&PROFILE_KEY[..]));
        assert_eq!(dm.required_protocol_version, Some(0));
        assert!(dm.body.is_none() && dm.attachments.is_empty() && dm.quote.is_none());
        let wire = dm.reaction.clone().unwrap();
        assert_eq!(wire.emoji.as_deref(), Some(THUMBS));
        assert_eq!(wire.remove, Some(false));
        assert_eq!(wire.target_author_aci_binary, Some(uuid_bytes(&bob)));
        assert_eq!(wire.target_author_aci, None);
        assert_eq!(wire.target_sent_timestamp, Some(T0 - 1000));
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &puts[1]).await;
        let sent = sent_of(&c);
        assert_eq!(sent.destination_service_id.as_deref(), Some(bob.as_str()));
        assert_eq!(sent.timestamp, Some(T0));
        assert_eq!(sent.message.as_ref(), Some(&dm));
        assert!(sent.edit_message.is_none());
        drop(remotes);

        // A delete for everyone of our message: no timer, no content.
        let mine = ours(&us, &bob, T0 - 500);
        put_original(&us.store, &mine).await;
        let del = entry(
            &bob,
            T0 + 1,
            ActionKind::Delete {
                target: mine.id.clone(),
                target_ts: mine.ts,
            },
        );
        us.sender.send_action(&del, T0 + 1).await.unwrap();
        let puts = us.server.accepted();
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[2]).await;
        let dm = data_of(&c);
        assert_eq!(
            dm.delete,
            Some(sp::data_message::Delete {
                target_sent_timestamp: Some(T0 - 500)
            })
        );
        assert_eq!(dm.timestamp, Some(T0 + 1));
        assert_eq!(dm.expire_timer, None);
        assert!(dm.reaction.is_none() && dm.body.is_none());
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &puts[3]).await;
        assert_eq!(sent_of(&c).message, Some(dm));
        drop(remotes);

        // An edit of our message (applied locally first: the stored
        // message is the edited one): the `EditMessage` names the version
        // before it and keeps the original's attachment.
        let mut edited = ours(&us, &bob, T0 - 400);
        edited.revisions = vec![crate::model::Revision {
            ts: T0 - 400,
            body: "first".into(),
            attachments: edited.attachments.clone(),
            ranges: vec![],
        }];
        edited.body = "second".into();
        edited.ranges = vec![];
        edited.edited_at = Some(T0 + 2);
        put_original(&us.store, &edited).await;
        let ed = entry(
            &bob,
            T0 + 2,
            ActionKind::Edit {
                target: edited.id.clone(),
            },
        );
        us.sender.send_action(&ed, T0 + 2).await.unwrap();
        let puts = us.server.accepted();
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[4]).await;
        let Some(sp::content::Content::EditMessage(em)) = c.content.clone() else {
            panic!("not an edit");
        };
        assert_eq!(em.target_sent_timestamp, Some(T0 - 400));
        let dm = em.data_message.clone().unwrap();
        assert_eq!(dm.body.as_deref(), Some("second"));
        assert_eq!(dm.timestamp, Some(T0 + 2));
        assert_eq!(dm.attachments.len(), 1, "the original's attachment");
        assert_eq!(dm.required_protocol_version, Some(0));
        let (_, c) = open(&us, &remotes[&us.aci_str()], 1, &puts[5]).await;
        let sent = sent_of(&c);
        assert_eq!(sent.timestamp, Some(T0 + 2));
        assert!(sent.message.is_none());
        assert_eq!(sent.edit_message, Some(em));
    });
}

#[test]
fn reaction_removal_sends_the_removed_emoji() {
    block_on(async {
        let (us, bob, theirs) = setup().await;
        us.sender
            .send_action(&reaction(&bob, &theirs, T0, true), T0)
            .await
            .unwrap();
        let puts = us.server.accepted();
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[0]).await;
        let r = reaction_of(&c);
        assert_eq!((r.emoji.as_deref(), r.remove), (Some(THUMBS), Some(true)));
    });
}

#[test]
fn a_retry_reuses_the_action_timestamp() {
    block_on(async {
        let (us, bob, theirs) = setup().await;
        let mut e = reaction(&bob, &theirs, T0, false);
        us.sender.send_action(&e, T0).await.unwrap();
        e.attempts = 1;
        us.sender.send_action(&e, T0 + 60_000).await.unwrap();
        let puts = auth_puts_to(&us, &bob);
        assert_eq!(puts.len(), 2);
        let remotes = us.server.remotes.borrow();
        for p in &puts {
            assert_eq!(p.body["timestamp"], T0);
            let (_, c) = open(&us, &remotes[&bob], 1, p).await;
            assert_eq!(data_of(&c).timestamp, Some(T0));
        }
    });
}

#[test]
fn a_target_deleted_or_gone_meanwhile_cancels_a_reaction_or_edit() {
    block_on(async {
        let (us, bob, theirs) = setup().await;
        let mine = ours(&us, &bob, T0 - 500);
        put_original(&us.store, &mine).await;
        wipe_original(&us.store, &bob, &theirs.id).await;
        wipe_original(&us.store, &bob, &mine.id).await;
        let r = reaction(&bob, &theirs, T0, false);
        assert_eq!(
            us.sender.send_action(&r, T0).await.unwrap(),
            ActionSent::Cancelled
        );
        let e = entry(
            &bob,
            T0 + 1,
            ActionKind::Edit {
                target: mine.id.clone(),
            },
        );
        assert_eq!(
            us.sender.send_action(&e, T0 + 1).await.unwrap(),
            ActionSent::Cancelled
        );
        let gone = entry(
            &bob,
            T0 + 2,
            ActionKind::Edit {
                target: format!("{}.{}", us.aci_str(), T0 - 1),
            },
        );
        assert_eq!(
            us.sender.send_action(&gone, T0 + 2).await.unwrap(),
            ActionSent::Cancelled
        );
        assert!(us.server.accepted().is_empty(), "nothing went out");
    });
}

#[test]
fn note_to_self_actions_send_the_transcript_only() {
    block_on(async {
        let us = us().await;
        with_phone(&us).await;
        let me = us.aci_str();
        let mut note = original(&me, &me, T0 - 100);
        note.outgoing = true;
        note.status = MessageStatus::Sent;
        put_original(&us.store, &note).await;
        let r = us
            .sender
            .send_action(&reaction(&me, &note, T0, false), T0)
            .await
            .unwrap();
        assert!(matches!(
            r,
            ActionSent::Sent {
                delivered_any: false,
                ..
            }
        ));
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 1);
        assert_eq!(puts[0].sid, me);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&me], 1, &puts[0]).await;
        assert!(sent_of(&c).message.unwrap().reaction.is_some());
    });
}

#[test]
fn a_resend_of_a_message_deleted_meanwhile_sends_nothing() {
    block_on(async {
        let (us, bob, _) = setup().await;
        // A failed attachment message of ours, resent with its upload;
        // deleted for everyone before the resend takes the ACI lock.
        let mut pending = ours(&us, &bob, T0 - 300);
        pending.status = MessageStatus::Failed;
        put_original(&us.store, &pending).await;
        let att = pending.attachments.clone();
        wipe_original(&us.store, &bob, &pending.id).await;
        let r = us
            .sender
            .send_direct(
                &bob,
                &pending.body,
                att,
                &Compose::of(&pending),
                T0,
                Some(&pending),
            )
            .await;
        let e = r.unwrap_err();
        assert!(
            matches!(&e.error, CoreError::Protocol(m) if m == "nothing to retry"),
            "{:?}",
            e.error
        );
        assert!(!e.recorded, "nothing stored");
        assert!(us.server.accepted().is_empty(), "nothing went out");
        let stored = crate::receive::get_message(&us.store, &bob, &pending.id)
            .await
            .unwrap()
            .unwrap();
        assert!(
            stored.deleted && stored.body.is_empty(),
            "still a tombstone"
        );
    });
}

#[test]
fn outcomes_debug_shows_no_member_ids() {
    use crate::send::action::ActionFailure;
    let a = random_aci();
    let id = a.service_id_string();
    let sent = ActionSent::Sent {
        not_delivered: vec![a],
        delivered_any: true,
        sync_ok: true,
    };
    let fail = ActionFailure {
        error: CoreError::Network("network".into()),
        not_delivered: Some(vec![a]),
        delivered_any: false,
    };
    for d in [format!("{sent:?}"), format!("{fail:?}")] {
        assert!(!d.contains(&id) && !d.contains(&id[..8]), "{d}");
    }
}

#[test]
fn a_direct_send_records_whether_it_reached_anybody() {
    block_on(async {
        let (us, bob, _) = setup().await;
        let out = us.sender.send_text(&bob, "hi", T0).await.unwrap();
        let stored = crate::receive::get_message(&us.store, &bob, &out.message.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.delivered_some, Some(true));
        us.server.script(500, json!({}));
        us.sender
            .send_text(&bob, "lost", T0 + 10)
            .await
            .unwrap_err();
        let lost = crate::receive::list_messages(&us.store, &bob)
            .await
            .unwrap()
            .into_iter()
            .find(|m| m.body == "lost")
            .unwrap();
        assert_eq!(lost.status, MessageStatus::Failed);
        assert_eq!(lost.delivered_some, Some(false));
    });
}

#[test]
fn a_resend_never_replaces_a_tombstone() {
    block_on(async {
        let (us, bob, _) = setup().await;
        // Our `Failed` message, deleted for everyone since (a partly
        // delivered group message keeps `Failed`; so may a phone's delete).
        let mut old = ours(&us, &bob, T0 - 300);
        old.status = MessageStatus::Failed;
        put_original(&us.store, &old).await;
        let mut live = old.clone();
        live.status = MessageStatus::Sent;
        wipe_original(&us.store, &bob, &old.id).await;
        let tomb = crate::receive::get_message(&us.store, &bob, &old.id)
            .await
            .unwrap()
            .unwrap();
        assert!(tomb.deleted && tomb.status == MessageStatus::Failed);
        let r = us.sender.receiver.replace_outgoing(live).await;
        assert!(r.is_err(), "{r:?}");
        let again = crate::receive::get_message(&us.store, &bob, &old.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again, tomb, "the tombstone stays");
    });
}

#[test]
fn replacing_a_failed_record_keeps_what_hangs_off_it() {
    use crate::model::{Reaction, Revision};
    block_on(async {
        let (us, bob, _) = setup().await;
        // The stored `Failed` record, with state of its own (today a resend
        // never meets these; the replace must not drop them if it ever
        // does).
        let mut old = ours(&us, &bob, T0 - 300);
        old.status = MessageStatus::Failed;
        old.revisions = vec![Revision {
            ts: old.ts,
            body: "before".into(),
            attachments: vec![],
            ranges: vec![],
        }];
        old.edited_at = Some(T0 - 200);
        old.edit_failed = Some(T0 - 200);
        old.reactions = vec![Reaction {
            reactor: bob.clone(),
            emoji: THUMBS.into(),
            sent_ts: T0 - 100,
        }];
        old.delivered_some = Some(false);
        put_original(&us.store, &old).await;
        let mut new = old.clone();
        new.status = MessageStatus::Sent;
        new.revisions.clear();
        new.edited_at = None;
        new.edit_failed = None;
        new.reactions.clear();
        new.delivered_some = Some(true);
        let (stored, _) = us.sender.receiver.replace_outgoing(new).await.unwrap();
        assert_eq!(stored.revisions, old.revisions);
        assert_eq!(stored.edited_at, old.edited_at);
        assert_eq!(stored.edit_failed, old.edit_failed);
        assert_eq!(stored.reactions, old.reactions);
        assert_eq!(stored.delivered_some, Some(true), "the new send's own");
        assert_eq!(stored.status, MessageStatus::Sent);
        let again = crate::receive::get_message(&us.store, &bob, &old.id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(again, stored);
    });
}

fn receipt(conv: &str, sender: &str, ts: u64, timestamps: &[u64]) -> ActionEntry {
    entry(
        conv,
        ts,
        ActionKind::Receipt {
            sender: uuid::Uuid::from(Aci::parse_from_service_id_string(sender).unwrap())
                .into_bytes(),
            timestamps: timestamps.to_vec(),
        },
    )
}

/// A queued read receipt goes as Desktop's `sendReceiptMessage`: one
/// `ReceiptMessage { READ, timestamps }` 1:1 to the sender (also for a
/// group's message), the entry's timestamp, `urgent: false`, and no sync
/// transcript. With the setting off at send time, or to ourselves,
/// nothing goes.
#[test]
fn read_receipt_goes_one_to_one_without_transcript() {
    block_on(async {
        let (us, bob, _) = setup().await;
        us.sender.receiver.set_read_receipts(true);
        let r = us
            .sender
            .send_action(&receipt(&bob, &bob, T0, &[T0 - 1000, T0 - 900]), T0)
            .await
            .unwrap();
        assert!(
            matches!(r, ActionSent::Sent { ref not_delivered, delivered_any: true, .. } if not_delivered.is_empty())
        );
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 1, "no transcript");
        assert_eq!(puts[0].sid, bob);
        assert_eq!(puts[0].body["timestamp"], T0);
        assert_eq!(puts[0].body["urgent"], false);
        let remotes = us.server.remotes.borrow();
        let (_, c) = open(&us, &remotes[&bob], 1, &puts[0]).await;
        assert_eq!(
            c.content,
            Some(sp::content::Content::ReceiptMessage(sp::ReceiptMessage {
                r#type: Some(sp::receipt_message::Type::Read as i32),
                timestamp: vec![T0 - 1000, T0 - 900],
            }))
        );
        drop(remotes);

        // A group's message: still 1:1 to its sender, no group state read
        // (none is stored here).
        let gid = format!("g:{}", "ab".repeat(32));
        us.sender
            .send_action(&receipt(&gid, &bob, T0 + 1, &[T0 - 800]), T0 + 1)
            .await
            .unwrap();
        let puts = us.server.accepted();
        assert_eq!(puts.len(), 2);
        assert_eq!(puts[1].sid, bob);
        // Other sends stay urgent.
        us.sender.send_text(&bob, "hi", T0 + 2).await.unwrap();
        assert_eq!(us.server.accepted()[2].body["urgent"], true);

        // Off at send time: dropped, nothing sent.
        us.sender.receiver.set_read_receipts(false);
        let r = us
            .sender
            .send_action(&receipt(&bob, &bob, T0 + 3, &[T0 - 700]), T0 + 3)
            .await
            .unwrap();
        assert_eq!(r, ActionSent::Cancelled);
        // To ourselves: never.
        us.sender.receiver.set_read_receipts(true);
        let me = us.aci_str();
        let r = us
            .sender
            .send_action(&receipt(&me, &me, T0 + 4, &[T0 - 600]), T0 + 4)
            .await
            .unwrap();
        assert_eq!(r, ActionSent::Cancelled);
        // (The text and its transcript, then nothing.)
        assert_eq!(us.server.accepted().len(), 4);
    });
}
