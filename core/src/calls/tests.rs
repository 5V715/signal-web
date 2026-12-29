// SPDX-License-Identifier: AGPL-3.0-only

use prost::Message as _;

use super::*;
use crate::provision::proto as sp;

const G: [u8; 32] = [7; 32];

fn offer(id: Option<u64>, video: bool, opaque: Option<Vec<u8>>) -> sp::call_message::Offer {
    sp::call_message::Offer {
        id,
        r#type: Some(if video { 1 } else { 0 }),
        opaque,
    }
}

fn hangup(id: Option<u64>, ty: Option<i32>, device: Option<u32>) -> sp::call_message::Hangup {
    sp::call_message::Hangup {
        id,
        r#type: ty,
        device_id: device,
    }
}

fn with_opaque(data: Vec<u8>) -> sp::CallMessage {
    sp::CallMessage {
        opaque: Some(sp::call_message::Opaque {
            data: Some(data),
            urgency: None,
        }),
        ..Default::default()
    }
}

fn intention(group_id: &[u8], ty: i32, ring_id: Option<i64>) -> Vec<u8> {
    rtc::CallMessage {
        ring_intention: Some(rtc::call_message::RingIntention {
            group_id: Some(group_id.to_vec()),
            r#type: Some(ty),
            ring_id,
        }),
        ring_response: None,
    }
    .encode_to_vec()
}

fn response(group_id: &[u8], ty: i32, ring_id: Option<i64>) -> Vec<u8> {
    rtc::CallMessage {
        ring_intention: None,
        ring_response: Some(rtc::call_message::RingResponse {
            group_id: Some(group_id.to_vec()),
            r#type: Some(ty),
            ring_id,
        }),
    }
    .encode_to_vec()
}

fn cm_with(f: impl FnOnce(&mut sp::CallMessage)) -> Vec<CallSignal> {
    let mut m = sp::CallMessage::default();
    f(&mut m);
    classify(&m, 1)
}

#[test]
fn bounds_are_ringrtcs() {
    assert_eq!(MAX_MESSAGE_AGE_MS, 60_000);
    assert_eq!(RING_TIMEOUT_MS, 60_000);
    assert_eq!(GROUP_RING_TIMEOUT_MS, 60_000);
    assert_eq!(MAX_OPAQUE_BYTES, 4096);
    assert_eq!(MAX_ERA_ID_BYTES, 128);
}

#[test]
fn age_follows_desktop() {
    assert_eq!(message_age_ms(Some(100_000), Some(39_000)), 61_000);
    assert_eq!(message_age_ms(Some(1), Some(2)), 0);
    assert_eq!(message_age_ms(Some(5), Some(5)), 0);
    assert_eq!(message_age_ms(None, Some(5)), 0);
    assert_eq!(message_age_ms(Some(5), None), 0);
    assert_eq!(message_age_ms(Some(5), Some(0)), 0);
    assert_eq!(message_age_ms(Some(0), Some(0)), 0);
    assert!(!expired(0));
    assert!(!expired(60_000));
    assert!(!expired(60_999));
    assert!(expired(61_000));
}

#[test]
fn classify_reads_offers_hangups_and_group_rings() {
    // Offers.
    assert_eq!(
        cm_with(|m| m.offer = Some(offer(Some(7), true, Some(vec![1])))),
        vec![CallSignal::Offer {
            call_id: 7,
            video: true
        }]
    );
    assert_eq!(
        cm_with(|m| m.offer = Some(offer(Some(7), false, Some(vec![1])))),
        vec![CallSignal::Offer {
            call_id: 7,
            video: false
        }]
    );
    // No type is audio (`type || AudioCall`); an unknown type is not video.
    assert_eq!(
        cm_with(|m| {
            let mut o = offer(Some(7), false, Some(vec![1]));
            o.r#type = None;
            m.offer = Some(o);
        }),
        vec![CallSignal::Offer {
            call_id: 7,
            video: false
        }]
    );
    assert_eq!(
        cm_with(|m| {
            let mut o = offer(Some(7), false, Some(vec![1]));
            o.r#type = Some(2);
            m.offer = Some(o);
        }),
        vec![CallSignal::Offer {
            call_id: 7,
            video: false
        }]
    );
    assert_eq!(
        cm_with(|m| m.offer = Some(offer(Some(0), true, Some(vec![1])))),
        vec![]
    );
    assert_eq!(
        cm_with(|m| m.offer = Some(offer(None, true, Some(vec![1])))),
        vec![]
    );
    assert_eq!(
        cm_with(|m| m.offer = Some(offer(Some(7), true, None))),
        vec![]
    );
    assert_eq!(
        cm_with(|m| m.offer = Some(offer(Some(7), true, Some(vec![])))),
        vec![]
    );

    // Hangups.
    assert_eq!(
        cm_with(|m| m.hangup = Some(hangup(Some(7), None, None))),
        vec![CallSignal::Hangup {
            call_id: 7,
            kind: HangupKind::Normal,
            device_id: 0
        }]
    );
    assert_eq!(
        cm_with(|m| m.hangup = Some(hangup(Some(0), None, None))),
        vec![]
    );
    assert_eq!(
        cm_with(|m| m.hangup = Some(hangup(None, Some(1), Some(3)))),
        vec![]
    );
    assert_eq!(
        cm_with(|m| m.hangup = Some(hangup(Some(7), Some(1), Some(3)))),
        vec![CallSignal::Hangup {
            call_id: 7,
            kind: HangupKind::Accepted,
            device_id: 3
        }]
    );
    for (ty, kind) in [
        (0, HangupKind::Normal),
        (2, HangupKind::Declined),
        (3, HangupKind::Busy),
        (4, HangupKind::NeedPermission),
        (99, HangupKind::Normal),
    ] {
        let m = sp::CallMessage {
            hangup: Some(hangup(Some(8), Some(ty), Some(2))),
            ..Default::default()
        };
        assert_eq!(
            classify(&m, 1),
            vec![CallSignal::Hangup {
                call_id: 8,
                kind,
                device_id: 2
            }],
            "hangup type {ty}"
        );
    }

    // Both in one message, in RingRTC's order.
    assert_eq!(
        cm_with(|m| {
            m.hangup = Some(hangup(Some(8), None, None));
            m.offer = Some(offer(Some(7), false, Some(vec![1])));
        }),
        vec![
            CallSignal::Offer {
                call_id: 7,
                video: false
            },
            CallSignal::Hangup {
                call_id: 8,
                kind: HangupKind::Normal,
                device_id: 0
            }
        ]
    );

    // Desktop's `protoToCallingMessage` (CS L439-489) skips an offer or
    // answer without an id and a non-empty opaque, and ICE candidates
    // without both, and reads on: RingRTC's early returns never fire.
    let h8 = CallSignal::Hangup {
        call_id: 8,
        kind: HangupKind::Normal,
        device_id: 0,
    };
    for opaque in [None, Some(vec![])] {
        assert_eq!(
            cm_with(|m| {
                m.offer = Some(offer(Some(7), false, opaque.clone()));
                m.hangup = Some(hangup(Some(8), None, None));
            }),
            vec![h8.clone()]
        );
        assert_eq!(
            cm_with(|m| {
                m.offer = Some(offer(Some(7), false, Some(vec![1])));
                m.answer = Some(sp::call_message::Answer {
                    id: Some(7),
                    opaque: opaque.clone(),
                });
                m.hangup = Some(hangup(Some(8), None, None));
            }),
            vec![
                CallSignal::Offer {
                    call_id: 7,
                    video: false
                },
                h8.clone()
            ]
        );
    }
    for (id, opaque) in [
        (Some(7), None),
        (Some(0), Some(vec![1])),
        (None, Some(vec![1])),
    ] {
        assert_eq!(
            cm_with(|m| {
                m.ice_update = vec![sp::call_message::IceUpdate {
                    id,
                    opaque: opaque.clone(),
                }];
                m.hangup = Some(hangup(Some(8), None, None));
            }),
            vec![h8.clone()]
        );
    }
    // An opaque without data stops the reading, but the hangup before it
    // (in RingRTC's order) was already read.
    assert_eq!(
        cm_with(|m| {
            m.opaque = Some(sp::call_message::Opaque {
                data: None,
                urgency: None,
            });
            m.hangup = Some(hangup(Some(8), None, None));
        }),
        vec![h8.clone()]
    );
    // Answer, ICE and busy produce nothing.
    assert_eq!(
        cm_with(|m| {
            m.answer = Some(sp::call_message::Answer {
                id: Some(7),
                opaque: Some(vec![1]),
            });
            m.ice_update = vec![sp::call_message::IceUpdate {
                id: Some(7),
                opaque: Some(vec![1]),
            }];
            m.busy = Some(sp::call_message::Busy { id: Some(7) });
        }),
        vec![]
    );

    // Destination device.
    let mut m = sp::CallMessage {
        offer: Some(offer(Some(7), false, Some(vec![1]))),
        destination_device_id: Some(2),
        ..Default::default()
    };
    assert_eq!(classify(&m, 1), vec![]);
    m.destination_device_id = Some(1);
    assert_eq!(classify(&m, 1).len(), 1);
    m.destination_device_id = Some(0);
    assert_eq!(classify(&m, 1).len(), 1);

    // Group rings.
    assert_eq!(
        classify(&with_opaque(intention(&G, 0, Some(9))), 1),
        vec![CallSignal::GroupRing {
            group_id: G,
            ring_id: 9,
            cancelled: false
        }]
    );
    assert_eq!(
        classify(&with_opaque(intention(&G, 1, Some(-9))), 1),
        vec![CallSignal::GroupRing {
            group_id: G,
            ring_id: -9,
            cancelled: true
        }]
    );
    for (ty, kind) in [
        (1, RingResponseKind::Accepted),
        (2, RingResponseKind::Declined),
        (3, RingResponseKind::Busy),
    ] {
        assert_eq!(
            classify(&with_opaque(response(&G, ty, Some(9))), 1),
            vec![CallSignal::GroupResponse {
                group_id: G,
                ring_id: 9,
                kind
            }]
        );
    }
    assert_eq!(classify(&with_opaque(response(&G, 0, Some(9))), 1), vec![]);
    assert_eq!(classify(&with_opaque(response(&G, 9, Some(9))), 1), vec![]);
    assert_eq!(classify(&with_opaque(intention(&G, 9, Some(9))), 1), vec![]);
    assert_eq!(classify(&with_opaque(intention(&G, 0, None)), 1), vec![]);
    assert_eq!(classify(&with_opaque(response(&G, 2, None)), 1), vec![]);
    assert_eq!(
        classify(&with_opaque(intention(&[7; 31], 0, Some(9))), 1),
        vec![]
    );
    assert_eq!(
        classify(&with_opaque(intention(&[7; 33], 0, Some(9))), 1),
        vec![]
    );
    assert_eq!(
        classify(&with_opaque(response(&[7; 31], 2, Some(9))), 1),
        vec![]
    );
    // A ring intention is matched first: a malformed one hides the response.
    let both = rtc::CallMessage {
        ring_intention: Some(rtc::call_message::RingIntention {
            group_id: Some(G.to_vec()),
            r#type: Some(0),
            ring_id: None,
        }),
        ring_response: Some(rtc::call_message::RingResponse {
            group_id: Some(G.to_vec()),
            r#type: Some(2),
            ring_id: Some(9),
        }),
    }
    .encode_to_vec();
    assert_eq!(classify(&with_opaque(both), 1), vec![]);
    // Oversized, garbage, empty and missing payloads.
    let mut big = intention(&G, 0, Some(9));
    big.extend(std::iter::repeat_n(0u8, MAX_OPAQUE_BYTES + 1 - big.len()));
    assert_eq!(big.len(), 4097);
    assert_eq!(classify(&with_opaque(big), 1), vec![]);
    assert_eq!(classify(&with_opaque(vec![0xff; 40]), 1), vec![]);
    assert_eq!(classify(&with_opaque(vec![]), 1), vec![]);
    let no_data = sp::CallMessage {
        opaque: Some(sp::call_message::Opaque {
            data: None,
            urgency: Some(1),
        }),
        ..Default::default()
    };
    assert_eq!(classify(&no_data, 1), vec![]);
    // A group ring and a hangup in one message: both, in order.
    let mut m = with_opaque(intention(&G, 0, Some(9)));
    m.hangup = Some(hangup(Some(8), None, None));
    assert_eq!(classify(&m, 1).len(), 2);
    assert!(matches!(classify(&m, 1)[1], CallSignal::GroupRing { .. }));
}

#[test]
fn signals_debug_hides_ids() {
    let all = [
        CallSignal::Offer {
            call_id: 123_456_789,
            video: true,
        },
        CallSignal::Hangup {
            call_id: 123_456_789,
            kind: HangupKind::Declined,
            device_id: 987_654,
        },
        CallSignal::GroupRing {
            group_id: [0xab; 32],
            ring_id: 123_456_789,
            cancelled: false,
        },
        CallSignal::GroupResponse {
            group_id: [0xab; 32],
            ring_id: 123_456_789,
            kind: RingResponseKind::Busy,
        },
    ];
    for s in all {
        let d = format!("{s:?}");
        assert!(!d.contains("123456789"), "{d}");
        assert!(!d.contains("987654"), "{d}");
        assert!(!d.contains("171"), "{d}");
        assert!(!d.contains("ab"), "{d}");
    }
}

#[test]
fn era_and_ring_ids_match_ringrtc() {
    assert_eq!(call_id_from_era("0000000000000001"), Some(1));
    assert_eq!(call_id_from_era("0000000000000000"), Some(u64::MAX));
    assert_eq!(call_id_from_era("ffffffffffffffff"), Some(u64::MAX));
    assert_eq!(call_id_from_era("8000000000000000"), Some(1 << 63));
    // Not 16 hex digits: the first 8 bytes of SHA-256, little-endian.
    assert_eq!(call_id_from_era("not-hex"), Some(408_688_274_761_594_005));
    assert_eq!(
        call_id_from_era("000000000000001"),
        Some(16_179_877_156_096_096_679)
    );
    let long = "a".repeat(MAX_ERA_ID_BYTES);
    assert_eq!(call_id_from_era(&long), Some(16_789_635_714_312_517_224));
    assert_eq!(call_id_from_era(&"a".repeat(MAX_ERA_ID_BYTES + 1)), None);
    assert_eq!(call_id_from_ring(-1), u64::MAX);
    assert_eq!(call_id_from_ring(9), 9);
    assert_eq!(call_id_from_ring(i64::MIN), 1 << 63);
}

#[test]
fn transitions_are_desktops() {
    use CallEv::*;
    use CallStatus::*;
    const IN: bool = true;
    const OUT: bool = false;
    // (prev, event, incoming, expected) for direct calls (CD L825-895).
    let direct: &[(Option<CallStatus>, CallEv, bool, Option<CallStatus>)] = &[
        (None, LocalRinging, IN, Some(Pending)),
        (None, LocalStarted, OUT, Some(Pending)),
        (None, LocalAccepted, IN, Some(Accepted)),
        (Some(Missed), RemoteAccepted, IN, Some(Accepted)),
        (Some(Declined), LocalAccepted, IN, Some(Accepted)),
        (Some(Pending), LocalHangup, IN, Some(Declined)),
        (Some(Pending), LocalHangup, OUT, Some(Missed)),
        (Some(Pending), LocalRemoteHangup, IN, Some(Missed)),
        (Some(Pending), LocalRemoteHangup, OUT, Some(Declined)),
        (Some(Accepted), RemoteNotAccepted, IN, Some(Accepted)),
        (Some(Accepted), LocalMissed, IN, Some(Accepted)),
        (Some(Accepted), LocalDeclined, IN, Some(Accepted)),
        (Some(Accepted), LocalHangup, IN, Some(Accepted)),
        (Some(Accepted), LocalRemoteHangup, IN, Some(Accepted)),
        (Some(Accepted), LocalRinging, IN, Some(Accepted)),
        (Some(Accepted), RemoteObserved, IN, Some(Accepted)),
        (Some(Declined), RemoteNotAccepted, IN, Some(Declined)),
        (Some(Pending), RemoteNotAccepted, IN, Some(Missed)),
        (None, RemoteNotAccepted, IN, Some(Missed)),
        (Some(Missed), RemoteNotAccepted, IN, Some(Missed)),
        (Some(Declined), LocalMissed, IN, Some(Missed)),
        (Some(Missed), LocalDeclined, IN, Some(Declined)),
        (Some(Missed), LocalRinging, IN, Some(Pending)),
        (None, RemoteObserved, IN, None),
        (Some(Pending), RemoteObserved, OUT, None),
    ];
    for &(prev, ev, incoming, want) in direct {
        assert_eq!(
            transition(prev, ev, false, incoming),
            want,
            "direct {prev:?} {ev:?} incoming {incoming}"
        );
    }
    // Group calls (CD L897-982).
    let group: &[(Option<CallStatus>, CallEv, bool, Option<CallStatus>)] = &[
        (None, LocalStarted, IN, Some(GenericGroupCall)),
        (Some(Missed), LocalStarted, IN, Some(GenericGroupCall)),
        (Some(Ringing), LocalStarted, IN, Some(GenericGroupCall)),
        (None, LocalRinging, IN, Some(Ringing)),
        (None, LocalRinging, OUT, Some(OutgoingRing)),
        (Some(GenericGroupCall), LocalRinging, IN, Some(Ringing)),
        (None, RemoteAccepted, IN, Some(Joined)),
        (None, LocalAccepted, OUT, Some(Joined)),
        (Some(Ringing), RemoteAccepted, IN, Some(Accepted)),
        (Some(Missed), LocalAccepted, IN, Some(Accepted)),
        (Some(Declined), RemoteAccepted, IN, Some(Accepted)),
        (Some(GenericGroupCall), RemoteAccepted, IN, Some(Joined)),
        (Some(Joined), RemoteAccepted, IN, Some(Joined)),
        (Some(OutgoingRing), LocalAccepted, OUT, Some(OutgoingRing)),
        (Some(Pending), RemoteAccepted, IN, None),
        (Some(Ringing), LocalMissed, IN, Some(Missed)),
        (Some(Ringing), LocalDeclined, IN, Some(Declined)),
        (Some(Ringing), LocalHangup, IN, Some(Declined)),
        (Some(OutgoingRing), LocalHangup, OUT, Some(Missed)),
        (Some(Ringing), LocalRemoteHangup, IN, Some(Missed)),
        (Some(OutgoingRing), LocalRemoteHangup, OUT, Some(Declined)),
        (Some(Joined), LocalMissed, IN, Some(Missed)),
        (None, RemoteNotAccepted, IN, None),
        (Some(Ringing), RemoteNotAccepted, IN, None),
        (None, RemoteObserved, IN, None),
    ];
    for &(prev, ev, incoming, want) in group {
        assert_eq!(
            transition(prev, ev, true, incoming),
            want,
            "group {prev:?} {ev:?} incoming {incoming}"
        );
    }
    // An accepted group call stays accepted, whatever comes (even the
    // events that would otherwise be refused).
    for ev in ALL_EVENTS {
        for incoming in [IN, OUT] {
            assert_eq!(
                transition(Some(Accepted), ev, true, incoming),
                Some(Accepted),
                "{ev:?}"
            );
        }
    }
}

const ALL_EVENTS: [CallEv; 10] = [
    CallEv::LocalAccepted,
    CallEv::LocalMissed,
    CallEv::LocalDeclined,
    CallEv::LocalHangup,
    CallEv::LocalRemoteHangup,
    CallEv::LocalStarted,
    CallEv::LocalRinging,
    CallEv::RemoteAccepted,
    CallEv::RemoteNotAccepted,
    CallEv::RemoteObserved,
];

#[test]
fn call_timestamps_follow_transition_timestamp() {
    use CallEv::*;
    use CallStatus::*;
    // No history: the event's timestamp, earlier or later.
    assert_eq!(transition_ts(None, LocalRinging, 50), 50);
    // Accepted, Joined and OutgoingRing move only for a remote accept.
    for s in [Accepted, Joined, OutgoingRing] {
        assert_eq!(transition_ts(Some((s, 100)), RemoteAccepted, 200), 200);
        assert_eq!(transition_ts(Some((s, 100)), RemoteAccepted, 50), 100);
        for ev in ALL_EVENTS.into_iter().filter(|e| *e != RemoteAccepted) {
            assert_eq!(transition_ts(Some((s, 100)), ev, 200), 100, "{s:?} {ev:?}");
        }
    }
    // Declined moves only for a remote not-accepted.
    assert_eq!(
        transition_ts(Some((Declined, 100)), RemoteNotAccepted, 200),
        200
    );
    assert_eq!(
        transition_ts(Some((Declined, 100)), RemoteNotAccepted, 50),
        100
    );
    for ev in ALL_EVENTS.into_iter().filter(|e| *e != RemoteNotAccepted) {
        assert_eq!(transition_ts(Some((Declined, 100)), ev, 200), 100, "{ev:?}");
    }
    // Pending, GenericGroupCall, Ringing and Missed take the later one.
    for s in [Pending, GenericGroupCall, Ringing, Missed] {
        for ev in ALL_EVENTS {
            assert_eq!(transition_ts(Some((s, 100)), ev, 200), 200, "{s:?} {ev:?}");
            assert_eq!(transition_ts(Some((s, 100)), ev, 50), 100, "{s:?} {ev:?}");
        }
    }
}

fn ring(conv: &str, call_id: u64, kind: RingKind) -> Ring {
    Ring {
        conv_id: conv.into(),
        call_id,
        kind,
        peer: None,
        group: (kind == RingKind::Group).then_some((G, call_id as i64)),
        view: RingView {
            kind: "audio".into(),
            ringer_name: Some("Secret Name".into()),
            others: vec!["Other Name".into()],
            others_count: 3,
        },
        deadline_ms: 0,
        order: 0,
    }
}

fn ringing(conv: &str) -> Event {
    Event::CallRinging {
        conv_id: conv.into(),
        ring: ring(conv, 0, RingKind::Audio).view,
    }
}

fn ended(conv: &str) -> Event {
    Event::CallRingEnded {
        conv_id: conv.into(),
    }
}

#[test]
fn rings_start_once_end_and_time_out() {
    let mut r = Rings::default();
    assert_eq!(
        r.apply(RingOp::Start(ring("a", 1, RingKind::Video)), 1000),
        vec![ringing("a")]
    );
    // The same call again: nothing.
    assert!(
        r.apply(RingOp::Start(ring("a", 1, RingKind::Video)), 2000)
            .is_empty()
    );
    assert_eq!(r.next_due(), Some(1000 + RING_TIMEOUT_MS));
    // An end of a call that does not ring: nothing.
    assert!(
        r.apply(
            RingOp::End {
                conv_id: "a".into(),
                call_id: 2
            },
            0
        )
        .is_empty()
    );
    assert!(
        r.apply(
            RingOp::End {
                conv_id: "b".into(),
                call_id: 1
            },
            0
        )
        .is_empty()
    );
    assert_eq!(
        r.apply(
            RingOp::End {
                conv_id: "a".into(),
                call_id: 1
            },
            0
        ),
        vec![ended("a")]
    );
    assert_eq!(r.next_due(), None);
    // Deadlines on the local clock, RingRTC's timeouts.
    r.apply(RingOp::Start(ring("a", 1, RingKind::Audio)), 0);
    r.apply(RingOp::Start(ring("g", 2, RingKind::Group)), 10);
    assert!(r.due(RING_TIMEOUT_MS - 1).is_empty());
    let due = r.due(RING_TIMEOUT_MS);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].call_id, 1);
    assert_eq!(due[0].deadline_ms, RING_TIMEOUT_MS);
    assert_eq!(r.ended(&due[0], &due), Some(ended("a")));
    assert_eq!(r.next_due(), Some(10 + GROUP_RING_TIMEOUT_MS));
    assert_eq!(
        r.ringing(),
        vec![("g".to_owned(), None, Some(G))],
        "conversation, peer, group identifier"
    );
    assert_eq!(r.clear_all(), vec![ended("g")]);
    assert_eq!(r.len(), 0);
}

#[test]
fn a_chat_with_two_rings_ends_with_its_last() {
    let mut r = Rings::default();
    r.apply(RingOp::Start(ring("a", 1, RingKind::Audio)), 0);
    r.apply(RingOp::Start(ring("a", 2, RingKind::Audio)), 0);
    assert_eq!(r.len(), 2);
    // The older ends: the chat's newest ring did not change, nothing
    // (final re-review NB1).
    assert!(
        r.apply(
            RingOp::End {
                conv_id: "a".into(),
                call_id: 1
            },
            0
        )
        .is_empty()
    );
    assert_eq!(r.take("a").map(|x| x.call_id), Some(2));
    assert_eq!(r.take("a"), None);
    // The newest ends: the chat shows its older one.
    r.apply(RingOp::Start(ring("a", 1, RingKind::Audio)), 0);
    r.apply(RingOp::Start(ring("a", 2, RingKind::Audio)), 0);
    assert_eq!(
        r.apply(
            RingOp::End {
                conv_id: "a".into(),
                call_id: 2
            },
            0
        ),
        vec![ringing("a")]
    );
    // A Decline takes the newest, so its chat shows the older one (M3).
    r.apply(RingOp::Start(ring("a", 3, RingKind::Audio)), 0);
    let taken = r.take("a").unwrap();
    assert_eq!(taken.call_id, 3);
    assert_eq!(r.ended(&taken, &[]), Some(ringing("a")));
    assert_eq!(r.take("a").map(|x| x.call_id), Some(1));
    // A block hides every ring of the chat, once.
    r.apply(RingOp::Start(ring("a", 1, RingKind::Audio)), 0);
    r.apply(RingOp::Start(ring("a", 2, RingKind::Audio)), 0);
    r.apply(RingOp::Start(ring("b", 3, RingKind::Audio)), 0);
    let gone: std::collections::BTreeSet<String> = ["a".to_owned()].into();
    assert_eq!(r.drop_convs(&gone), vec![ended("a")]);
    assert_eq!(r.len(), 1);
}

/// NB1 on the timeout path: an older ring's timeout leaves the chat's
/// ring as it is, also when a newer ring of it is due in the same pass or
/// began while the older one's line was written.
#[test]
fn an_older_rings_timeout_leaves_the_chats_ring() {
    let mut r = Rings::default();
    r.apply(RingOp::Start(ring("a", 1, RingKind::Audio)), 0);
    r.apply(RingOp::Start(ring("a", 2, RingKind::Audio)), 10);
    r.apply(RingOp::Start(ring("b", 3, RingKind::Audio)), 10);
    let due = r.due(RING_TIMEOUT_MS);
    assert_eq!(due.len(), 1);
    assert_eq!(r.ended(&due[0], &due), None, "a's newest still rings");
    let due = r.due(RING_TIMEOUT_MS + 10);
    assert_eq!(due.len(), 2);
    assert_eq!(r.ended(&due[0], &due), Some(ended("a")));
    assert_eq!(r.ended(&due[1], &due), Some(ended("b")));
    // Both of a chat due at once: only the newest ends it.
    r.apply(RingOp::Start(ring("a", 4, RingKind::Audio)), 0);
    r.apply(RingOp::Start(ring("a", 5, RingKind::Audio)), 0);
    let due = r.due(RING_TIMEOUT_MS);
    assert_eq!(due.len(), 2);
    assert_eq!(r.ended(&due[0], &due), None);
    assert_eq!(r.ended(&due[1], &due), Some(ended("a")));
    // A ring that began after the due one was taken: it shows already.
    r.apply(RingOp::Start(ring("a", 6, RingKind::Audio)), 0);
    let due = r.due(RING_TIMEOUT_MS);
    r.apply(RingOp::Start(ring("a", 7, RingKind::Audio)), 1);
    assert_eq!(r.ended(&due[0], &due), None);
    // An evicted ring is the oldest: its chat's newer ring stays.
    let mut r = Rings::default();
    r.apply(RingOp::Start(ring("a", 1, RingKind::Audio)), 0);
    r.apply(RingOp::Start(ring("a", 2, RingKind::Audio)), 0);
    for i in 0..MAX_RINGS as u64 - 1 {
        r.apply(
            RingOp::Start(ring(&format!("c{i}"), 10 + i, RingKind::Audio)),
            0,
        );
    }
    let due = r.due(0);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].call_id, 1);
    assert_eq!(r.ended(&due[0], &due), None);
}

#[test]
fn rings_are_bounded_oldest_first() {
    let mut r = Rings::default();
    for i in 0..MAX_RINGS as u64 {
        r.apply(RingOp::Start(ring(&format!("c{i}"), i, RingKind::Audio)), 0);
    }
    let evs = r.apply(RingOp::Start(ring("new", 99, RingKind::Audio)), 0);
    // The oldest is not ended here: the worker takes it at once and ends
    // it as a timeout (its line goes Missed).
    assert_eq!(evs, vec![ringing("new")]);
    assert_eq!(r.len(), MAX_RINGS);
    assert_eq!(r.next_due(), Some(0));
    assert!(r.ringing().iter().all(|(c, _, _)| c != "c0"));
    let due = r.due(0);
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].conv_id, "c0");
    assert_eq!(r.ended(&due[0], &due), Some(ended("c0")));
    assert_eq!(r.next_due(), Some(RING_TIMEOUT_MS));
    // An evicted ring still ends with the session.
    r.apply(RingOp::Start(ring("newer", 100, RingKind::Audio)), 0);
    let all = r.clear_all();
    assert_eq!(all.len(), MAX_RINGS + 1, "c1 evicted, then every chat");
    assert!(all.contains(&ended("c1")));
}

#[test]
fn batch_applies_in_envelope_order() {
    let mut r = Rings::default();
    let mut b = Batch::default();
    assert!(b.is_empty());
    b.extend(vec![RingOp::Start(ring("a", 1, RingKind::Audio))]);
    b.extend(vec![
        RingOp::End {
            conv_id: "a".into(),
            call_id: 1,
        },
        RingOp::Start(ring("b", 2, RingKind::Audio)),
    ]);
    assert_eq!(
        b.apply(&mut r, 0),
        vec![ringing("a"), ended("a"), ringing("b")]
    );
    assert_eq!(r.len(), 1);
    // A wipe's end applies in order: a ring after it stays on.
    let mut b = Batch::default();
    b.extend(vec![
        RingOp::EndConv {
            conv_id: "b".into(),
        },
        RingOp::Start(ring("b", 3, RingKind::Audio)),
        RingOp::EndConv {
            conv_id: "none".into(),
        },
    ]);
    assert_eq!(b.apply(&mut r, 0), vec![ended("b"), ringing("b")]);
    assert_eq!(r.len(), 1);
}

#[test]
fn cancelled_ring_ids_keep_the_newest() {
    let mut c = Cancelled::default();
    for i in 0..MAX_CANCELLED_RINGS as i64 {
        c.note(i);
    }
    c.note(5);
    assert!(c.contains(0));
    c.note(-1);
    assert!(!c.contains(0), "the oldest went");
    assert!(c.contains(1) && c.contains(-1));
    c.clear();
    assert!(!c.contains(1));
}

#[test]
fn ring_debug_shows_no_ids_or_names() {
    let r = ring("conv-secret", 0x1234_5678, RingKind::Group);
    let s = format!(
        "{:?} {:?} {:?} {:?}",
        r,
        RingOp::Start(r.clone()),
        RingOp::End {
            conv_id: "conv-secret".into(),
            call_id: 0x1234_5678
        },
        r.view
    );
    for leak in ["conv-secret", "305419896", "Secret Name", "Other Name"] {
        assert!(!s.contains(leak), "{leak}: {s}");
    }
    let mut rings = Rings::default();
    rings.apply(RingOp::Start(r), 0);
    assert!(!format!("{rings:?}").contains("conv-secret"));
}
