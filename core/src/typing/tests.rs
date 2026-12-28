// SPDX-License-Identifier: AGPL-3.0-only

use super::*;

const C: &str = "conv-c";
const A: &str = "9d0652a3-dcc3-4d11-975f-74d61598733f";
const B: &str = "4ad5f5e2-07b6-46d5-9a7b-9c4e3a1b2c3d";

fn seen(conv: &str, sender: &str, device: u32, started: bool) -> TypingSeen {
    TypingSeen {
        conv_id: conv.into(),
        sender: sender.into(),
        device,
        started,
    }
}

fn ev(conv: &str, sender: &str, on: bool) -> Event {
    Event::Typing(crate::model::TypingChange {
        conv_id: conv.into(),
        sender: sender.into(),
        on,
    })
}

#[test]
fn incoming_started_then_stopped() {
    let mut inc = Incoming::default();
    assert_eq!(inc.apply(seen(C, A, 1, true), 100), Some(ev(C, A, true)));
    assert_eq!(inc.len(), 1);
    assert_eq!(inc.apply(seen(C, A, 1, false), 200), Some(ev(C, A, false)));
    assert_eq!(inc.len(), 0);
    assert_eq!(inc.next_due(), None);
}

#[test]
fn storm_of_started_emits_once_and_stays_bounded() {
    let mut inc = Incoming::default();
    let mut events = vec![];
    let mut last = 0;
    for i in 0..10_000u64 {
        last = 1_000 + i;
        events.extend(inc.apply(seen(C, A, 1, true), last));
    }
    assert_eq!(events, vec![ev(C, A, true)]);
    assert_eq!(inc.len(), 1);
    assert_eq!(inc.next_due(), Some(last + TYPING_TIMEOUT_MS));
}

#[test]
fn started_without_stopped_expires_after_15s() {
    let mut inc = Incoming::default();
    let t0 = 5_000;
    inc.apply(seen(C, A, 1, true), t0);
    assert!(inc.expire(t0 + 14_999).is_empty());
    assert_eq!(inc.len(), 1);
    assert_eq!(inc.expire(t0 + 15_000), vec![ev(C, A, false)]);
    assert_eq!(inc.len(), 0);
    assert_eq!(inc.next_due(), None);
}

#[test]
fn refresh_keeps_the_typer_on() {
    let mut inc = Incoming::default();
    assert!(inc.apply(seen(C, A, 1, true), 0).is_some());
    assert_eq!(inc.apply(seen(C, A, 1, true), 10_000), None);
    assert!(inc.expire(15_000).is_empty());
    assert!(inc.expire(24_999).is_empty());
    assert_eq!(inc.expire(25_000), vec![ev(C, A, false)]);
}

#[test]
fn devices_count_separately() {
    let mut inc = Incoming::default();
    assert_eq!(inc.apply(seen(C, A, 1, true), 0), Some(ev(C, A, true)));
    assert_eq!(inc.apply(seen(C, A, 2, true), 1), None);
    assert_eq!(inc.len(), 2);
    assert_eq!(inc.apply(seen(C, A, 1, false), 2), None);
    assert_eq!(inc.apply(seen(C, A, 2, false), 3), Some(ev(C, A, false)));
    assert_eq!(inc.len(), 0);
}

#[test]
fn devices_expire_separately() {
    let mut inc = Incoming::default();
    inc.apply(seen(C, A, 1, true), 0);
    inc.apply(seen(C, A, 2, true), 5_000);
    assert!(inc.expire(15_000).is_empty(), "device 2 still types");
    assert_eq!(inc.len(), 1);
    assert_eq!(inc.expire(20_000), vec![ev(C, A, false)]);
}

#[test]
fn incoming_ignores_new_typers_when_full() {
    let mut inc = Incoming::default();
    for d in 1..=MAX_TYPING as u32 {
        assert!(inc.apply(seen(C, A, d, true), 0).is_some() == (d == 1));
    }
    assert_eq!(inc.len(), MAX_TYPING);
    assert_eq!(inc.apply(seen(C, B, 1, true), 1), None);
    assert_eq!(inc.len(), MAX_TYPING);
    // An existing entry still refreshes.
    assert_eq!(inc.apply(seen(C, A, 1, true), 10_000), None);
    assert_eq!(inc.len(), MAX_TYPING);
    let mut off = inc.expire(15_000);
    assert!(off.is_empty(), "device 1 was refreshed: {off:?}");
    assert_eq!(inc.len(), 1);
    off = inc.expire(25_000);
    assert_eq!(off, vec![ev(C, A, false)]);
    // Room again: B is taken now.
    assert_eq!(inc.apply(seen(C, B, 1, true), 25_001), Some(ev(C, B, true)));
}

#[test]
fn stopped_of_an_unknown_typer_is_silent() {
    let mut inc = Incoming::default();
    assert_eq!(inc.apply(seen(C, A, 1, false), 0), None);
    inc.apply(seen(C, A, 1, true), 0);
    assert_eq!(inc.apply(seen(C, A, 2, false), 1), None);
    assert_eq!(inc.apply(seen("other", A, 1, false), 1), None);
    assert_eq!(inc.len(), 1);
}

#[test]
fn message_from_clears_all_devices() {
    let mut inc = Incoming::default();
    inc.apply(seen(C, A, 1, true), 0);
    inc.apply(seen(C, A, 2, true), 0);
    inc.apply(seen(C, B, 1, true), 0);
    inc.apply(seen("other", A, 1, true), 0);
    assert_eq!(inc.message_from(C, A), Some(ev(C, A, false)));
    assert_eq!(inc.len(), 2);
    assert_eq!(inc.message_from(C, A), None);
    assert_eq!(inc.message_from("nowhere", B), None);
}

#[test]
fn clear_all_emits_off_per_pair() {
    let mut inc = Incoming::default();
    inc.apply(seen(C, A, 1, true), 0);
    inc.apply(seen(C, A, 2, true), 0);
    inc.apply(seen(C, B, 1, true), 0);
    let mut off = inc.clear_all();
    off.sort_by_key(|e| serde_json::to_string(e).unwrap());
    let mut want = vec![ev(C, A, false), ev(C, B, false)];
    want.sort_by_key(|e| serde_json::to_string(e).unwrap());
    assert_eq!(off, want);
    assert_eq!(inc.len(), 0);
    assert!(inc.clear_all().is_empty());
}

#[test]
fn next_due_is_the_earliest_deadline() {
    let mut inc = Incoming::default();
    assert_eq!(inc.next_due(), None);
    inc.apply(seen(C, A, 1, true), 3_000);
    inc.apply(seen(C, B, 1, true), 1_000);
    assert_eq!(inc.next_due(), Some(1_000 + TYPING_TIMEOUT_MS));
}

#[test]
fn debug_is_redacted() {
    let s = format!("{:?}", seen(C, A, 1, true));
    assert!(!s.contains(A) && !s.contains(C), "{s}");
    let mut inc = Incoming::default();
    inc.apply(seen(C, A, 1, true), 0);
    let s = format!("{inc:?}");
    assert!(!s.contains(A) && !s.contains(C), "{s}");
    assert!(s.contains('1'), "{s}");
}

#[test]
fn event_debug_is_redacted() {
    let s = format!("{:?}", ev(C, A, true));
    assert!(!s.contains(A) && !s.contains(C), "{s}");
    assert!(s.contains("Typing") && s.contains("true"), "{s}");
}

#[test]
fn event_serializes_as_the_ui_expects() {
    let v = serde_json::to_value(ev(C, A, true)).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"type": "typing", "convId": C, "sender": A, "on": true})
    );
    let back: Event = serde_json::from_value(v).unwrap();
    assert_eq!(back, ev(C, A, true));
}

#[test]
fn batch_applies_in_envelope_order() {
    // [text from A, STARTED from A]: A ends on.
    let mut inc = Incoming::default();
    let mut b = Batch::default();
    b.message_from(C, A);
    b.seen(seen(C, A, 1, true));
    assert_eq!(b.apply(&mut inc, 0), vec![ev(C, A, true)]);
    assert_eq!(inc.len(), 1);
    // [STARTED from B, text from B]: B ends off.
    let mut b = Batch::default();
    b.seen(seen(C, B, 1, true));
    b.message_from(C, B);
    assert_eq!(b.apply(&mut inc, 1), vec![ev(C, B, true), ev(C, B, false)]);
    assert_eq!(inc.len(), 1);
    assert!(Batch::default().apply(&mut inc, 2).is_empty());
}

#[test]
fn batch_cap_counts_distinct_pairs() {
    let mut b = Batch::default();
    // One sender's flood takes one slot only.
    for _ in 0..500 {
        b.seen(seen(C, A, 1, true));
    }
    for i in 1..MAX_TYPING {
        b.seen(seen(&format!("c{i}"), B, 1, true));
    }
    // Full: a new pair is dropped, a known one still goes.
    b.seen(seen("late", B, 1, true));
    b.seen(seen(C, A, 1, false));
    let mut inc = Incoming::default();
    let evs = b.apply(&mut inc, 0);
    assert_eq!(evs.len(), MAX_TYPING + 1, "one `on` per pair, A's `off`");
    assert!(!evs.contains(&ev("late", B, true)));
    assert_eq!(
        evs.last(),
        Some(&ev(C, A, false)),
        "the known pair's STOPPED went"
    );
    assert_eq!(inc.len(), MAX_TYPING - 1);
}
