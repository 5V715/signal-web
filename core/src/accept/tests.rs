// SPDX-License-Identifier: AGPL-3.0-only

use super::*;
use crate::model::{ContactNames, Conversation};
use crate::receive::{put_contact, put_conversation};
use crate::store::MemoryBackend;
use futures::executor::block_on;

const ME: &str = "11111111-1111-4111-8111-111111111111";
const BOB: &str = "22222222-2222-4222-8222-222222222222";
const CAROL: &str = "33333333-3333-4333-8333-333333333333";
const GROUP: &str = "g:00";

fn store() -> EncryptedStore<MemoryBackend> {
    EncryptedStore::transparent(MemoryBackend::new())
}

fn aci(s: &str) -> Aci {
    Aci::parse_from_service_id_string(s).unwrap()
}

async fn chat(store: &EncryptedStore<MemoryBackend>, id: &str, kind: ConversationKind) {
    let c = Conversation {
        id: id.into(),
        kind,
        title: "t".into(),
        last_ts: 1,
        unread: 0,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    };
    put_conversation(store, &c).await.unwrap();
}

async fn system_contact(store: &EncryptedStore<MemoryBackend>, sid: &str) {
    let mut c = ContactNames::default();
    c.system_given = Some("Sys".into());
    put_contact(store, sid, &c).await.unwrap();
}

async fn accepted(
    store: &EncryptedStore<MemoryBackend>,
    id: &str,
    kind: ConversationKind,
    sent: bool,
) -> bool {
    is_accepted(store, ME, id, kind, sent).await.unwrap()
}

#[test]
fn desktop_rule_table() {
    let d = RuleInput {
        is_me: false,
        direct: true,
        removed: false,
        response_accept: false,
        trusted: false,
        sent: false,
        empty: false,
        profile_sharing: false,
        ignore_empty_convo: false,
    };
    assert!(desktop_rule(&RuleInput {
        is_me: true,
        removed: true,
        ..d
    }));
    assert!(!desktop_rule(&RuleInput {
        removed: true,
        response_accept: true,
        trusted: true,
        sent: true,
        ..d
    }));
    assert!(desktop_rule(&RuleInput {
        response_accept: true,
        ..d
    }));
    assert!(desktop_rule(&RuleInput { trusted: true, ..d }));
    assert!(desktop_rule(&RuleInput { sent: true, ..d }));
    assert!(desktop_rule(&RuleInput { empty: true, ..d })); // isEmptyPrivateConvo
    assert!(!desktop_rule(&d));
    let g = RuleInput { direct: false, ..d };
    assert!(!desktop_rule(&RuleInput { empty: true, ..g }));
    assert!(desktop_rule(&RuleInput {
        empty: true,
        profile_sharing: true,
        ..g
    }));
    // Whitelisted, not empty.
    assert!(!desktop_rule(&RuleInput {
        profile_sharing: true,
        ..g
    }));
    assert!(desktop_rule(&RuleInput { trusted: true, ..g })); // trusted adder
}

#[test]
fn mrr_type_from_proto() {
    use MrrType::*;
    let all = [
        Unknown,
        Accept,
        Delete,
        Block,
        BlockAndDelete,
        Spam,
        BlockAndSpam,
    ];
    for (n, t) in all.into_iter().enumerate() {
        assert_eq!(MrrType::from_proto(Some(n as i32)), t);
    }
    for v in [None, Some(-1), Some(7)] {
        assert_eq!(MrrType::from_proto(v), Unknown);
    }
}

#[test]
fn acceptance_record_round_trips_strictly() {
    let a = Acceptance {
        response: Some(MrrType::Accept),
        profile_sharing: true,
        removal_stage: Some(RemovalStage::MessageRequest),
        reported: false,
        added_by: Some(aci(BOB)),
        cleared: false,
        wiped: true,
        live: true,
    };
    let r = AcceptanceRecord::V1(a.clone());
    let bytes = r.encode().unwrap();
    // Tag 1, then the fields in declaration order.
    let mut want = vec![1, 1, 1, 1, 1, 1, 0, 1];
    want.extend_from_slice(&aci(BOB).service_id_binary());
    // cleared, wiped, live.
    want.extend_from_slice(&[0, 1, 1]);
    assert_eq!(*bytes, want);
    assert_eq!(AcceptanceRecord::decode(&bytes).unwrap(), r);
    let mut v2 = bytes.to_vec();
    v2[0] = 2;
    let err = AcceptanceRecord::decode(&v2).unwrap_err().to_string();
    assert!(err.contains("acceptance") && err.contains("unknown record version 2"));
    let mut tail = bytes.to_vec();
    tail.push(0);
    let err = AcceptanceRecord::decode(&tail).unwrap_err().to_string();
    assert!(err.contains("acceptance"), "{err}");
    let m1 = AcceptanceRecord::decode(&[36, 0]).unwrap_err().to_string();
    assert!(m1.contains("acceptance"), "{m1}");
    let text = format!("{r:?} {r:#?} {a:?}");
    assert!(text.contains("<redacted>"), "{text}");
    assert!(!text.contains("2222"), "{text}");
}

#[test]
fn default_acceptance_deletes_the_record() {
    block_on(async {
        let s = store();
        let a = Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        put_acceptance(&s, BOB, &a).await.unwrap();
        assert!(get_acceptance(&s, BOB).await.unwrap() == Some(a));
        put_acceptance(&s, BOB, &Acceptance::default())
            .await
            .unwrap();
        assert!(get_acceptance(&s, BOB).await.unwrap().is_none());
    });
}

#[test]
fn profile_sharing_contact_is_accepted() {
    block_on(async {
        let s = store();
        chat(&s, BOB, ConversationKind::Direct).await;
        assert!(!accepted(&s, BOB, ConversationKind::Direct, false).await);
        let a = Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        put_acceptance(&s, BOB, &a).await.unwrap();
        assert!(accepted(&s, BOB, ConversationKind::Direct, false).await);
    });
}

#[test]
fn an_empty_or_cleared_direct_chat_is_accepted() {
    block_on(async {
        let s = store();
        // No conversation record, then one without any message time.
        assert!(accepted(&s, BOB, ConversationKind::Direct, false).await);
        chat(&s, BOB, ConversationKind::Direct).await;
        assert!(!accepted(&s, BOB, ConversationKind::Direct, false).await);
        let mut c = crate::receive::get_conversation(&s, BOB)
            .await
            .unwrap()
            .unwrap();
        c.last_ts = 0;
        put_conversation(&s, &c).await.unwrap();
        assert!(accepted(&s, BOB, ConversationKind::Direct, false).await);
        // A synced delete.
        chat(&s, BOB, ConversationKind::Direct).await;
        let a = Acceptance {
            cleared: true,
            ..Default::default()
        };
        put_acceptance(&s, BOB, &a).await.unwrap();
        assert!(accepted(&s, BOB, ConversationKind::Direct, false).await);
    });
}

/// Desktop `isConversationAccepted` L64-67: calls ask with
/// `ignoreEmptyConvo`, so an empty direct chat is no reason to ring; an
/// empty whitelisted group still is.
#[test]
fn empty_direct_chat_is_not_accepted_for_calls() {
    block_on(async {
        let s = store();
        let calls = |s, id, kind| async move {
            is_accepted_with(s, ME, id, kind, false, true)
                .await
                .unwrap()
        };
        // No record, then one without a message time: empty.
        assert!(accepted(&s, BOB, ConversationKind::Direct, false).await);
        assert!(!calls(&s, BOB, ConversationKind::Direct).await);
        chat(&s, BOB, ConversationKind::Direct).await;
        let mut c = crate::receive::get_conversation(&s, BOB)
            .await
            .unwrap()
            .unwrap();
        c.last_ts = 0;
        put_conversation(&s, &c).await.unwrap();
        assert!(accepted(&s, BOB, ConversationKind::Direct, false).await);
        assert!(!calls(&s, BOB, ConversationKind::Direct).await);
        // A known contact, a sent message or an accepted request still is.
        system_contact(&s, BOB).await;
        assert!(calls(&s, BOB, ConversationKind::Direct).await);
        assert!(
            is_accepted_with(&s, ME, CAROL, ConversationKind::Direct, true, true)
                .await
                .unwrap()
        );
        let a = Acceptance {
            response: Some(MrrType::Accept),
            ..Default::default()
        };
        put_acceptance(&s, CAROL, &a).await.unwrap();
        assert!(calls(&s, CAROL, ConversationKind::Direct).await);
        // Note to Self.
        assert!(calls(&s, ME, ConversationKind::Direct).await);
        // An empty group with profile sharing: accepted both ways; without
        // it, neither.
        assert!(!accepted(&s, GROUP, ConversationKind::Group, false).await);
        assert!(!calls(&s, GROUP, ConversationKind::Group).await);
        let a = Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        put_acceptance(&s, GROUP, &a).await.unwrap();
        assert!(accepted(&s, GROUP, ConversationKind::Group, false).await);
        assert!(calls(&s, GROUP, ConversationKind::Group).await);
        // The rule itself.
        let d = RuleInput {
            is_me: false,
            direct: true,
            removed: false,
            response_accept: false,
            trusted: false,
            sent: false,
            empty: true,
            profile_sharing: false,
            ignore_empty_convo: true,
        };
        assert!(!desktop_rule(&d));
        assert!(desktop_rule(&RuleInput {
            ignore_empty_convo: false,
            ..d
        }));
    });
}

#[test]
fn removal_stage_beats_sent_and_system_contact() {
    block_on(async {
        let s = store();
        chat(&s, BOB, ConversationKind::Direct).await;
        system_contact(&s, BOB).await;
        assert!(accepted(&s, BOB, ConversationKind::Direct, false).await);
        for stage in [RemovalStage::JustNotification, RemovalStage::MessageRequest] {
            let a = Acceptance {
                removal_stage: Some(stage),
                response: Some(MrrType::Accept),
                ..Default::default()
            };
            put_acceptance(&s, BOB, &a).await.unwrap();
            assert!(!accepted(&s, BOB, ConversationKind::Direct, true).await);
        }
        // Note to Self stays accepted.
        assert!(accepted(&s, ME, ConversationKind::Direct, false).await);
    });
}

#[test]
fn group_adder_trust_is_checked_when_asked() {
    block_on(async {
        let s = store();
        chat(&s, GROUP, ConversationKind::Group).await;
        let group = Acceptance {
            added_by: Some(aci(BOB)),
            ..Default::default()
        };
        put_acceptance(&s, GROUP, &group).await.unwrap();
        assert!(!accepted(&s, GROUP, ConversationKind::Group, false).await);
        let bob = Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        put_acceptance(&s, BOB, &bob).await.unwrap();
        assert!(accepted(&s, GROUP, ConversationKind::Group, false).await);
        // A system contact, and ourselves, are trusted adders too.
        for (adder, trusted) in [(CAROL, false), (ME, true)] {
            let group = Acceptance {
                added_by: Some(aci(adder)),
                ..Default::default()
            };
            put_acceptance(&s, GROUP, &group).await.unwrap();
            assert_eq!(
                accepted(&s, GROUP, ConversationKind::Group, false).await,
                trusted
            );
        }
        system_contact(&s, CAROL).await;
        let group = Acceptance {
            added_by: Some(aci(CAROL)),
            ..Default::default()
        };
        put_acceptance(&s, GROUP, &group).await.unwrap();
        assert!(accepted(&s, GROUP, ConversationKind::Group, false).await);
    });
}

#[test]
fn unreadable_acceptance_record_counts_not_accepted() {
    block_on(async {
        let s = store();
        system_contact(&s, BOB).await;
        s.put_encoded(NS_ACCEPT, BOB, &[9, 9]).await.unwrap();
        assert!(get_acceptance(&s, BOB).await.is_err());
        // Even for an empty chat, a system contact and a chat we sent in.
        assert!(!accepted(&s, BOB, ConversationKind::Direct, true).await);
        // The system name still makes an adder trusted; the record adds
        // nothing.
        assert!(is_trusted_contact(&s, ME, BOB).await.unwrap());
        s.put_encoded(NS_ACCEPT, CAROL, &[9, 9]).await.unwrap();
        assert!(!is_trusted_contact(&s, ME, CAROL).await.unwrap());
    });
}

#[test]
fn blocked_record_strict_and_bounded() {
    block_on(async {
        let s = store();
        assert!(load_blocked(&s).await.unwrap() == Blocked::default());
        let mut b = Blocked {
            live: true,
            ..Default::default()
        };
        b.block_aci(aci(BOB), Some(5));
        b.block_aci(aci(BOB), Some(9));
        b.block_group([4; 32], None);
        b.e164s.push(("+4930111".into(), None));
        assert_eq!(b.acis, vec![(aci(BOB), Some(5))]);
        assert!(b.sender_blocked(&aci(BOB), None));
        assert!(b.sender_blocked(&aci(CAROL), Some("+4930111")));
        assert!(!b.sender_blocked(&aci(CAROL), Some("+4930112")));
        assert!(b.group_blocked(&[4; 32]) && !b.group_blocked(&[5; 32]));
        store_blocked(&s, &b).await.unwrap();
        assert!(load_blocked(&s).await.unwrap() == b);

        let bytes = BlockedRecord::V1(b.clone()).encode().unwrap();
        assert_eq!(bytes[0], 1);
        let mut v2 = bytes.to_vec();
        v2[0] = 2;
        let err = BlockedRecord::decode(&v2).unwrap_err().to_string();
        assert!(err.contains("blocked") && err.contains("unknown record version 2"));
        let mut tail = bytes.to_vec();
        tail.push(0);
        assert!(BlockedRecord::decode(&tail).is_err());
        let text = format!("{b:?} {:?}", BlockedRecord::V1(b.clone()));
        assert!(
            !text.contains("2222") && !text.contains("4930111"),
            "{text}"
        );

        assert!(b.unblock_aci(&aci(BOB)) && !b.unblock_aci(&aci(BOB)));
        assert!(b.unblock_group(&[4; 32]) && !b.unblock_group(&[4; 32]));

        // Each list is cut to the bound when written.
        for i in 0..MAX_BLOCKED + 3 {
            let mut id = [0; 32];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            b.groups.push((id, None));
            b.e164s.push((format!("+{i}"), None));
            b.acis
                .push((Aci::from_uuid_bytes(id[..16].try_into().unwrap()), None));
        }
        store_blocked(&s, &b).await.unwrap();
        let got = load_blocked(&s).await.unwrap();
        assert_eq!(got.acis.len(), MAX_BLOCKED);
        assert_eq!(got.e164s.len(), MAX_BLOCKED);
        assert_eq!(got.groups.len(), MAX_BLOCKED);

        // Unreadable: empty.
        s.put_encoded(crate::client::NS, K_BLOCKED, &[9, 9])
            .await
            .unwrap();
        assert!(load_blocked(&s).await.unwrap() == Blocked::default());
    });
}

#[test]
fn apply_response_by_type_and_source() {
    block_on(async {
        let s = store();
        let bob = Thread::Direct(aci(BOB));
        let mut blocked = Blocked::default();
        let start = Acceptance {
            profile_sharing: true,
            removal_stage: Some(RemovalStage::JustNotification),
            ..Default::default()
        };
        // (response, blocked, wipe, reported, profile sharing kept)
        for (response, blocks, wipe, reported, shared) in [
            (MrrType::Unknown, false, false, false, true),
            (MrrType::Delete, false, true, false, false),
            (MrrType::Block, true, false, false, false),
            (MrrType::BlockAndDelete, true, true, false, false),
            (MrrType::Spam, false, false, true, true),
            (MrrType::BlockAndSpam, true, false, true, false),
        ] {
            put_acceptance(&s, BOB, &start).await.unwrap();
            blocked = Blocked::default();
            let source = ResponseSource::MrrSync;
            let got = apply_response(&s, &mut blocked, &bob, response, source, Some(3))
                .await
                .unwrap();
            assert_eq!(got.key, BOB);
            assert_eq!(got.wipe, wipe, "{response:?}");
            assert!(got.changed);
            assert_eq!(blocked.sender_blocked(&aci(BOB), None), blocks);
            assert_eq!(blocked.live, blocks);
            let a = get_acceptance(&s, BOB).await.unwrap().unwrap();
            assert_eq!(a.response, Some(response));
            assert_eq!(a.reported, reported, "{response:?}");
            assert_eq!(a.profile_sharing, shared, "{response:?}");
            assert!(a.live && a.removal_stage.is_some());
        }

        // Storage unblocks but does not restore a removed contact; a
        // message request sync does. Both are live.
        for (source, removed) in [
            (ResponseSource::Storage, true),
            (ResponseSource::MrrSync, false),
        ] {
            blocked.block_aci(aci(BOB), None);
            put_acceptance(&s, BOB, &start).await.unwrap();
            apply_response(&s, &mut blocked, &bob, MrrType::Accept, source, None)
                .await
                .unwrap();
            let a = get_acceptance(&s, BOB).await.unwrap().unwrap();
            assert_eq!(a.removal_stage.is_some(), removed);
            assert!(a.live);
            assert!(!blocked.sender_blocked(&aci(BOB), None));
        }

        // Nothing new: not a change.
        let source = ResponseSource::MrrSync;
        let got = apply_response(&s, &mut blocked, &bob, MrrType::Accept, source, None)
            .await
            .unwrap();
        assert!(!got.changed && !got.wipe);

        // A group whose conversation the caller knows.
        let group = Thread::Group {
            group_id: [4; 32],
            conv_id: Some(GROUP.into()),
        };
        let got = apply_response(&s, &mut blocked, &group, MrrType::Block, source, None)
            .await
            .unwrap();
        assert_eq!(got.key, GROUP);
        assert!(blocked.group_blocked(&[4; 32]));
    });
}

#[test]
fn a_full_block_list_evicts_its_oldest_entry() {
    let id = |i: usize| {
        let mut id = [0xAA; 32];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        id
    };
    let who = |i: usize| Aci::from_uuid_bytes(id(i)[..16].try_into().unwrap());
    let mut b = Blocked::default();
    for i in 0..MAX_BLOCKED {
        // Entry 7 has no time: it counts as the oldest; then entry 9.
        let at = match i {
            7 => None,
            9 => Some(1),
            _ => Some(100),
        };
        b.acis.push((who(i), at));
        b.groups.push((id(i), at));
    }
    for (new, gone) in [(MAX_BLOCKED, 7), (MAX_BLOCKED + 1, 9)] {
        b.block_aci(who(new), Some(200));
        b.block_group(id(new), Some(200));
        assert_eq!(b.acis.len(), MAX_BLOCKED);
        assert_eq!(b.groups.len(), MAX_BLOCKED);
        assert!(b.sender_blocked(&who(new), None) && b.group_blocked(&id(new)));
        assert!(!b.sender_blocked(&who(gone), None) && !b.group_blocked(&id(gone)));
    }

    // A list that is over the bound when written loses its oldest too.
    b.acis.push((who(MAX_BLOCKED + 2), Some(300)));
    b.e164s = (0..MAX_BLOCKED)
        .map(|i| (format!("+{i}"), Some(100)))
        .collect();
    b.e164s[3].1 = None;
    b.e164s.push(("+new".into(), Some(300)));
    let bytes = BlockedRecord::V1(b).encode().unwrap();
    let BlockedRecord::V1(got) = BlockedRecord::decode(&bytes).unwrap();
    assert_eq!(got.acis.len(), MAX_BLOCKED);
    assert!(got.sender_blocked(&who(MAX_BLOCKED + 2), Some("+new")));
    assert!(!got.e164s.iter().any(|(n, _)| n == "+3"));
}

#[test]
fn a_block_on_a_full_list_is_a_change() {
    block_on(async {
        let s = store();
        let mut blocked = Blocked::default();
        for i in 0..MAX_BLOCKED {
            let mut id = [0xAA; 16];
            id[..8].copy_from_slice(&(i as u64).to_le_bytes());
            blocked.acis.push((Aci::from_uuid_bytes(id), Some(1)));
        }
        let bob = Thread::Direct(aci(BOB));
        let source = ResponseSource::MrrSync;
        apply_response(&s, &mut blocked, &bob, MrrType::Block, source, Some(2))
            .await
            .unwrap();
        assert!(blocked.sender_blocked(&aci(BOB), None));
        assert!(blocked.live);
    });
}

/// Final review M2: when both are live the pending record wins: storage
/// never writes `gid:`, so it came from a later MRR or Blocked sync.
#[test]
fn adopting_a_pending_record_keeps_the_live_one() {
    block_on(async {
        let of = |response, live| Acceptance {
            response: Some(response),
            live,
            ..Default::default()
        };
        // (pending live, target live, pending wins)
        for (pending, target, wins) in [
            (true, false, true),
            (false, true, false),
            (true, true, true),
            (false, false, false),
        ] {
            let s = store();
            let p = of(MrrType::Block, pending);
            put_acceptance(&s, "gid:ab", &p).await.unwrap();
            let t = of(MrrType::Accept, target);
            put_acceptance(&s, GROUP, &t).await.unwrap();
            adopt_pending(&s, "ab", GROUP).await.unwrap();
            let got = get_acceptance(&s, GROUP).await.unwrap().unwrap();
            assert!(got == if wins { p } else { t }, "{pending} {target}");
            assert!(get_acceptance(&s, "gid:ab").await.unwrap().is_none());
        }
    });
}

/// Fix round 2: a wipe recorded under a group's identifier keeps the
/// history import out of the group even when the group's own record wins
/// the adoption.
#[test]
fn adopting_keeps_a_pending_wipe() {
    block_on(async {
        let s = store();
        let p = Acceptance {
            response: Some(MrrType::Delete),
            cleared: true,
            wiped: true,
            // Not live (a live one wins whole since final review M2).
            live: false,
            ..Default::default()
        };
        put_acceptance(&s, "gid:ab", &p).await.unwrap();
        let t = Acceptance {
            response: Some(MrrType::Accept),
            live: true,
            ..Default::default()
        };
        put_acceptance(&s, GROUP, &t).await.unwrap();
        adopt_pending(&s, "ab", GROUP).await.unwrap();
        let got = get_acceptance(&s, GROUP).await.unwrap().unwrap();
        assert_eq!(
            got.response,
            Some(MrrType::Accept),
            "the group's own record wins"
        );
        assert!(got.wiped && !got.cleared);
        assert!(deleted_on_phone(&s, GROUP).await.unwrap());
    });
}

/// Final review M2: a pending record that wins does not drop the group's
/// own wipe (the OR rule holds both ways).
#[test]
fn a_winning_pending_record_keeps_the_groups_wipe() {
    block_on(async {
        let s = store();
        let p = Acceptance {
            response: Some(MrrType::Accept),
            live: true,
            ..Default::default()
        };
        put_acceptance(&s, "gid:ab", &p).await.unwrap();
        let t = Acceptance {
            response: Some(MrrType::Delete),
            cleared: true,
            wiped: true,
            live: true,
            ..Default::default()
        };
        put_acceptance(&s, GROUP, &t).await.unwrap();
        adopt_pending(&s, "ab", GROUP).await.unwrap();
        let got = get_acceptance(&s, GROUP).await.unwrap().unwrap();
        assert_eq!(got.response, Some(MrrType::Accept), "the newer one wins");
        assert!(got.wiped, "the wipe is kept");
        assert!(deleted_on_phone(&s, GROUP).await.unwrap());
        assert!(get_acceptance(&s, "gid:ab").await.unwrap().is_none());
    });
}
