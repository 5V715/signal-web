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

// ---- Outgoing: Desktop's send throttle (conv L555, L1305-1355) ----

const D: &str = "conv-d";

/// Run `out` on the clock from `from` to `to` (inclusive) in steps of
/// `step` ms, bumping `chat` at each step (when `bump`) after the tick;
/// the values taken, with the time each was taken.
fn drive(
    out: &mut Outgoing,
    chat: &str,
    from: u64,
    to: u64,
    step: u64,
    bump: bool,
) -> Vec<(u64, String, bool)> {
    let mut sent = vec![];
    let mut t = from;
    while t <= to {
        out.tick(t);
        if bump {
            out.bump(chat, t);
        }
        sent.extend(out.take_pending().into_iter().map(|(c, v)| (t, c, v)));
        t += step;
    }
    sent
}

#[test]
fn first_bump_sends_started_once() {
    let mut out = Outgoing::default();
    assert!(out.bump(C, 0));
    assert_eq!(out.take_pending(), vec![(C.to_owned(), true)]);
    assert!(out.take_pending().is_empty(), "taken once");
    // Another bump while the refresh timer runs queues nothing new.
    assert!(!out.bump(C, 1_000));
    assert!(out.take_pending().is_empty());
}

/// Final review M4: Desktop's `throttle(bumpTyping, 300)` is lodash's
/// (conv L4, L304, L555), whose `trailing` defaults to `true` (lodash
/// 4.18.1 `throttle.js` L52-53): bumps within 300 ms of the last one that
/// ran make one more run at its end, which re-arms the pause from there.
#[test]
fn a_bump_within_300ms_runs_at_the_trailing_edge() {
    let mut out = Outgoing::default();
    assert!(out.bump(C, 0));
    out.take_pending();
    assert!(out.bump(C, 100), "the worker wakes for the trailing run");
    assert!(!out.bump(C, BUMP_THROTTLE_MS - 1), "one trailing run");
    assert_eq!(out.next_due(), Some(BUMP_THROTTLE_MS));
    out.tick(BUMP_THROTTLE_MS);
    assert!(out.take_pending().is_empty(), "its refresh timer runs");
    // The pause now ends 3 s after the trailing run, not after 0.
    assert_eq!(out.next_due(), Some(BUMP_THROTTLE_MS + PAUSE_MS));
    out.tick(PAUSE_MS);
    assert!(out.take_pending().is_empty());
    out.tick(BUMP_THROTTLE_MS + PAUSE_MS);
    assert_eq!(out.take_pending(), vec![(C.to_owned(), false)]);
    assert_eq!(out.next_due(), None);
}

/// Final review M4: the window restarts at the trailing run (lodash's
/// `lastInvokeTime`): a bump 100 ms after it runs 300 ms after it.
#[test]
fn the_throttle_window_restarts_at_the_trailing_run() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    out.take_pending();
    out.bump(C, 100);
    out.tick(300);
    assert!(out.bump(C, 400));
    assert_eq!(out.next_due(), Some(600));
    // A bump 300 ms or more after the last run counts at once.
    out.tick(600);
    assert!(!out.bump(C, 900));
    assert_eq!(out.next_due(), Some(900 + PAUSE_MS));
}

/// Final review M4: a send (clear) or the setting going off drops a
/// trailing run: nothing re-arms the chat after its message, and nothing
/// bumps while the setting is off.
#[test]
fn clear_and_setting_off_drop_the_trailing_run() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    out.take_pending();
    out.bump(C, 100);
    out.clear(C);
    assert_eq!(out.next_due(), None);
    out.tick(BUMP_THROTTLE_MS);
    assert!(out.take_pending().is_empty());
    assert!(!out.tracks(C));
    // Setting off: only the pause from 1 000 is left.
    out.bump(C, 1_000);
    let g = out.generation(C);
    out.take_pending();
    out.sent(C, true, g);
    out.bump(C, 1_100);
    out.setting_off();
    assert_eq!(out.next_due(), Some(1_000 + PAUSE_MS));
    let sent = drive(&mut out, C, 1_100, 4 * REFRESH_MS, 100, false);
    assert_eq!(sent, vec![(1_000 + PAUSE_MS, C.to_owned(), false)]);
}

#[test]
fn refresh_every_10s_while_typing() {
    let mut out = Outgoing::default();
    let sent = drive(&mut out, C, 0, 25_000, 1_000, true);
    let started: Vec<u64> = sent.iter().filter(|s| s.2).map(|s| s.0).collect();
    assert_eq!(started, vec![0, REFRESH_MS, 2 * REFRESH_MS]);
    assert!(sent.iter().all(|s| s.2), "no STOPPED while typing");
}

#[test]
fn pause_3s_sends_stopped() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    out.take_pending();
    out.tick(PAUSE_MS - 1);
    assert!(out.take_pending().is_empty());
    assert_eq!(out.next_due(), Some(PAUSE_MS));
    out.tick(PAUSE_MS);
    assert_eq!(out.take_pending(), vec![(C.to_owned(), false)]);
    assert_eq!(out.next_due(), None);
    // Nothing more, ever.
    out.tick(REFRESH_MS * 3);
    assert!(out.take_pending().is_empty());
}

#[test]
fn clear_drops_pending_without_stopped() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    out.clear(C);
    assert!(out.take_pending().is_empty());
    assert_eq!(out.next_due(), None);
    out.tick(REFRESH_MS * 3);
    assert!(out.take_pending().is_empty());
    // Bumped again later, it starts anew.
    assert!(out.bump(C, 100));
    assert_eq!(out.take_pending(), vec![(C.to_owned(), true)]);
}

#[test]
fn setting_off_keeps_one_stopped_at_the_pause() {
    let mut out = Outgoing::default();
    // C: its STARTED went out at 0.
    out.bump(C, 0);
    let g = out.generation(C);
    assert_eq!(out.take_pending(), vec![(C.to_owned(), true)]);
    out.sent(C, true, g);
    // D: bumped, its STARTED still pending (not taken).
    out.bump(D, 1_000);
    out.setting_off();
    assert!(out.take_pending().is_empty(), "D's STARTED is dropped");
    assert_eq!(out.next_due(), Some(PAUSE_MS), "only C's pause is left");
    let sent = drive(&mut out, C, 1_000, 4 * REFRESH_MS, 500, false);
    assert_eq!(sent, vec![(PAUSE_MS, C.to_owned(), false)]);
    assert_eq!(out.next_due(), None);
}

#[test]
fn no_stopped_on_send() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    out.take_pending();
    out.clear(C);
    let sent = drive(&mut out, C, 0, 4 * REFRESH_MS, 500, false);
    assert!(sent.is_empty(), "{sent:?}");
    assert_eq!(out.next_due(), None);
}

#[test]
fn coalesces_to_the_last_value() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    // The STARTED is not taken before the pause: only the last value goes.
    out.tick(PAUSE_MS);
    assert_eq!(out.take_pending(), vec![(C.to_owned(), false)]);
    assert_eq!(out.next_due(), None);
}

#[test]
fn outgoing_tracks_at_most_eight_chats() {
    let mut out = Outgoing::default();
    for i in 0..MAX_TYPING_OUT {
        assert!(out.bump(&format!("chat-{i}"), 0), "{i}");
    }
    assert!(!out.bump("chat-9th", 0));
    let pending = out.take_pending();
    assert_eq!(pending.len(), MAX_TYPING_OUT);
    assert!(pending.iter().all(|(c, _)| c != "chat-9th"));
    // A tracked chat still bumps.
    assert!(!out.bump("chat-0", BUMP_THROTTLE_MS), "refresh timer runs");
    // Once their pauses ended, there is room again.
    out.tick(PAUSE_MS + BUMP_THROTTLE_MS);
    out.take_pending();
    assert!(out.bump("chat-9th", PAUSE_MS + BUMP_THROTTLE_MS));
}

#[test]
fn outgoing_debug_is_redacted() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    let s = format!("{out:?}");
    assert!(!s.contains(C), "{s}");
    assert!(s.contains("count"), "{s}");
}

#[test]
fn started_out_only_after_a_successful_send() {
    let mut out = Outgoing::default();
    // C's STARTED was taken but did not go (skipped or failed).
    out.bump(C, 0);
    let gc = out.generation(C);
    assert_eq!(out.take_pending(), vec![(C.to_owned(), true)]);
    out.send_failed(C, gc);
    // D's went.
    out.bump(D, 0);
    let g = out.generation(D);
    assert_eq!(out.take_pending(), vec![(D.to_owned(), true)]);
    out.sent(D, true, g);
    out.setting_off();
    // Only D owes a STOPPED: C never told anybody it typed.
    let mut sent = vec![];
    for t in (0..=PAUSE_MS).step_by(500) {
        out.tick(t);
        sent.extend(out.take_pending());
    }
    assert_eq!(sent, vec![(D.to_owned(), false)]);
    assert_eq!(out.next_due(), None);
}

#[test]
fn clear_ends_the_generation() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    let g = out.generation(C).unwrap();
    assert_eq!(out.generation(C), Some(g), "stable while tracked");
    out.take_pending();
    out.clear(C);
    assert_eq!(out.generation(C), None);
    // Typed again after the send: a new generation, so a STARTED taken
    // before the clear is not current any more.
    out.bump(C, 1);
    assert_ne!(out.generation(C), Some(g));
    assert!(out.generation(C).is_some());
}

#[test]
fn a_late_sent_does_not_mark_a_newer_tracking() {
    let mut out = Outgoing::default();
    // A STARTED is taken and its send is in flight.
    out.bump(C, 0);
    let old = out.generation(C);
    out.take_pending();
    // A message is sent (clear), and we type again before the old send
    // returns: a new tracking, whose own STARTED is still pending.
    out.clear(C);
    out.bump(C, 100);
    assert_ne!(out.generation(C), old);
    // The old send's late success says nothing about the new tracking.
    out.sent(C, true, old);
    out.setting_off();
    assert!(out.take_pending().is_empty());
    assert_eq!(out.next_due(), None, "the new tracking owes no STOPPED");
}

/// Final review M3: the setting goes off while our first STARTED is on the
/// wire (taken, its answer not back yet). It reaches the peer, so its one
/// STOPPED still goes at the pause (owner ruling; Desktop's pause timer
/// does not check the setting, conv L1344-1349).
#[test]
fn setting_off_while_a_started_is_in_flight_keeps_its_stopped() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    let g = out.generation(C);
    assert_eq!(out.take_pending(), vec![(C.to_owned(), true)]);
    out.setting_off();
    assert_eq!(out.next_due(), Some(PAUSE_MS), "its pause is kept");
    out.sent(C, true, g);
    let sent = drive(&mut out, C, 500, 4 * REFRESH_MS, 500, false);
    assert_eq!(sent, vec![(PAUSE_MS, C.to_owned(), false)]);
    assert_eq!(out.next_due(), None);
}

/// Final review M3: the same, but that STARTED failed (or was skipped):
/// nobody was told, so nothing goes while the setting is off.
#[test]
fn setting_off_while_a_started_is_in_flight_then_fails_sends_nothing() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    let g = out.generation(C);
    assert_eq!(out.take_pending(), vec![(C.to_owned(), true)]);
    out.setting_off();
    out.send_failed(C, g);
    assert_eq!(out.next_due(), None);
    assert!(!out.tracks(C));
    let sent = drive(&mut out, C, 500, 4 * REFRESH_MS, 500, false);
    assert!(sent.is_empty(), "{sent:?}");
}

/// Final review M3: a failed STARTED with the setting on leaves the chat
/// tracked as before (the next refresh tries again).
#[test]
fn a_failed_started_with_the_setting_on_keeps_the_chat() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    let g = out.generation(C);
    out.take_pending();
    out.send_failed(C, g);
    assert!(out.tracks(C));
    let sent = drive(&mut out, C, 500, REFRESH_MS, 500, true);
    assert_eq!(sent, vec![(REFRESH_MS, C.to_owned(), true)], "the refresh");
}

/// Final review M7: a block drops the named pairs (every device), with one
/// `off` each; other typers stay.
#[test]
fn drop_pairs_turns_only_those_pairs_off() {
    let mut inc = Incoming::default();
    inc.apply(seen(C, A, 1, true), 0);
    inc.apply(seen(C, A, 2, true), 0);
    inc.apply(seen(C, B, 1, true), 0);
    let gone: BTreeSet<(String, String)> =
        [(C.to_owned(), A.to_owned()), ("other".into(), B.into())]
            .into_iter()
            .collect();
    assert_eq!(inc.drop_pairs(&gone), vec![ev(C, A, false)]);
    assert_eq!(inc.len(), 1);
    assert_eq!(
        inc.pairs(),
        [(C.to_owned(), B.to_owned())].into_iter().collect()
    );
    assert!(inc.drop_pairs(&BTreeSet::new()).is_empty());
}

/// Final re-review nit: a bump means the setting is on again, so it ends
/// `draining`. Off while a STARTED is in flight, on again, we type, then
/// that STARTED fails: the new STARTED still goes and the chat stays.
#[test]
fn a_bump_after_the_setting_is_back_keeps_the_chat_when_the_old_started_fails() {
    let mut out = Outgoing::default();
    out.bump(C, 0);
    let g = out.generation(C);
    assert_eq!(out.take_pending(), vec![(C.to_owned(), true)]);
    out.setting_off();
    // On again (nothing to do in `Outgoing`), and we type.
    assert!(out.bump(C, 1_000), "a new STARTED is queued");
    out.send_failed(C, g);
    assert!(out.tracks(C), "the chat is not forgotten");
    assert_eq!(out.take_pending(), vec![(C.to_owned(), true)]);
    assert_eq!(out.next_due(), Some(1_000 + PAUSE_MS));
}
