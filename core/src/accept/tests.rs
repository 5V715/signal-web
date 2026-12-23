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
        live: true,
    };
    let r = AcceptanceRecord::V1(a.clone());
    let bytes = r.encode().unwrap();
    // Tag 1, then the fields in declaration order.
    let mut want = vec![1, 1, 1, 1, 1, 1, 0, 1];
    want.extend_from_slice(&aci(BOB).service_id_binary());
    want.extend_from_slice(&[0, 1]);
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
