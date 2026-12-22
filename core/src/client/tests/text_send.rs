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
        .run_until(c.client.send_text(&c.bob, "offline", None, &[]))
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
        .run_until(c.client.send_text(&c.bob, "offline", None, &[]))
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
            .run_until(c.client.send_text(&c.bob, "later", None, &[]))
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
        .run_until(c.client.send_text(&c.bob, "offline", None, &[]))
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
        .run_until(c.client.send_text_with_record(&c.bob, "same", None, &[]))
        .unwrap_err();
    let mid = c.events.borrow().len();
    let b = c
        .pool
        .run_until(c.client.send_text_with_record(&c.bob, "same", None, &[]))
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
        .run_until(c.client.send_text_with_record(&c.bob, "", None, &[]))
        .unwrap_err();
    assert!(r.record_id.is_none());
    // A failed commit emits nothing, so it names nothing either.
    c.e.backend.fail_flush.set(true);
    let f = c
        .pool
        .run_until(c.client.send_text_with_record(&c.bob, "same", None, &[]))
        .unwrap_err();
    c.e.backend.fail_flush.set(false);
    assert!(f.record_id.is_none());
}
