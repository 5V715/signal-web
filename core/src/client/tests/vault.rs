// SPDX-License-Identifier: AGPL-3.0-only

//! The client over the vault protocol (`vault-client`): signal-web's relay
//! with the mounted `vault-mailbox` and a `vault-server` in process (tokio
//! worker threads), the fake Signal server from the parent module, and the
//! single-threaded client on a `LocalPool` with real time.
//!
//! These are the vault tests that need Signal (linking, receiving, sending,
//! the commit gate). The Signal-free pairing tests live in `vault-client`
//! (`tests/session.rs` in 5V715/vault).

use super::vaultkit::{
    ACTIVATION, Stack, TEST_ORIGIN, TestMailboxes, TokioClock, eventually, run, sever_all,
};
use super::*;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex as StdMutex};
use vault_server::EndReason;

type VC = Client<VaultKv, Factory, TokioClock>;

struct V {
    pool: LocalPool,
    e: Env,
    st: Stack,
}

fn venv() -> V {
    let (pool, e) = env();
    V {
        pool,
        e,
        st: Stack::new(),
    }
}

/// What one paired client reported.
#[derive(Clone, Default)]
struct Seen {
    states: Rc<RefCell<Vec<PairState>>>,
    sas: Rc<RefCell<Vec<String>>>,
    offers: Rc<RefCell<Vec<String>>>,
    /// How the vault's side of this session ended (set once it finished,
    /// including the compaction that may follow).
    vault_ended: Arc<StdMutex<Option<EndReason>>>,
}

impl Seen {
    fn has(&self, s: &PairState) -> bool {
        self.states.borrow().contains(s)
    }
    fn vault_end(&self) -> Option<EndReason> {
        *self.vault_ended.lock().unwrap()
    }
    fn closed(&self) -> Option<String> {
        self.states.borrow().iter().find_map(|s| match s {
            PairState::Closed(r) => Some(r.clone()),
            _ => None,
        })
    }
}

impl V {
    fn new_client(&mut self, ping_ms: u64) -> (VC, Seen) {
        let seen = Seen::default();
        let st_url = self.st.origin();
        let scan = {
            let rt = self.st.rt.handle().clone();
            let server = self.st.server.clone();
            let ended = seen.vault_ended.clone();
            move |qr: &str| {
                let offer = vault_proto::PairOffer::from_qr(qr).unwrap();
                let server = server.clone();
                let ended = ended.clone();
                rt.spawn(async move {
                    let reason = match server.serve_offer(offer).await {
                        Ok(h) => h.finished().await,
                        Err(_) => EndReason::Internal,
                    };
                    *ended.lock().unwrap() = Some(reason);
                });
            }
        };
        let cb = PairCallbacks {
            on_offer: {
                let o = seen.offers.clone();
                Rc::new(move |qr: &str| {
                    o.borrow_mut().push(qr.to_string());
                    scan(qr);
                })
            },
            on_sas: {
                let o = seen.sas.clone();
                Rc::new(move |s: &str| o.borrow_mut().push(s.to_string()))
            },
            on_state: {
                let o = seen.states.clone();
                Rc::new(move |s| o.borrow_mut().push(s))
            },
        };
        let (client, fut) = Client::pair_with(
            self.e.factory.clone(),
            TestMailboxes,
            TokioClock,
            &st_url,
            TEST_ORIGIN,
            "My Browser",
            cb,
            ping_ms,
        )
        .unwrap();
        client.set_test_roots(self.e.roots());
        self.pool.spawner().spawn_local(fut).unwrap();
        (client, seen)
    }

    /// Pair, confirm the code locally once shown, and wait for Active.
    fn pair(&mut self) -> (VC, Seen) {
        let (c, seen) = self.new_client(vault_client::PING_INTERVAL_MS);
        self.confirm_and_wait_active(&c, &seen);
        (c, seen)
    }

    /// The user clicks "Codes match" once the code is shown; wait for Active.
    fn confirm_and_wait_active(&mut self, c: &VC, seen: &Seen) {
        let s = seen.clone();
        run(
            &mut self.pool,
            &self.st,
            eventually("sas shown", move || !s.sas.borrow().is_empty()),
        );
        c.confirm_sas().unwrap();
        let s = seen.clone();
        run(
            &mut self.pool,
            &self.st,
            eventually("active", move || s.has(&PairState::Active)),
        );
    }
}

/// The link flow of `link()` over an already active vault client.
async fn link_vault(e: &Env, client: &VC) -> Phone {
    let phone = Phone::new();
    *e.world.our_identity.borrow_mut() =
        Some(STANDARD_NO_PAD.encode(phone.aci_identity.identity_key().serialize()));
    *e.world.link_answer.borrow_mut() = Some((
        200,
        json!({"uuid": phone.aci.service_id_string(),
               "pni": uuid::Uuid::from_bytes(phone.pni_bytes).to_string(),
               "deviceId": OUR_DEVICE}),
    ));
    let (tx, rx) = mpsc::unbounded();
    *e.world.envelopes.borrow_mut() = Some(rx);
    assert!(!client.is_linked());
    let on_url = |u: &str| {
        tx.unbounded_send(phone.envelope_for(u)).unwrap();
    };
    client
        .start_linking("My Browser", false, None, &on_url)
        .await
        .unwrap();
    phone
}

type Connected = (
    mpsc::UnboundedSender<WebSocketRequestMessage>,
    Rc<RefCell<Vec<Value>>>,
    Rc<Cell<bool>>,
);

/// Connect the Signal loop with a push channel; returns (push sender, events, done).
fn connect_vault(v: &mut V, client: &VC) -> Connected {
    let (push_tx, push_rx) = mpsc::unbounded();
    *v.e.world.pushes.borrow_mut() = Some(push_rx);
    let (sink, events) = events_sink();
    let done = spawn_run(&v.pool, client.connect(sink).unwrap());
    (push_tx, events, done)
}

fn push_msg(tx: &mpsc::UnboundedSender<WebSocketRequestMessage>, id: u64, body: Vec<u8>) {
    tx.unbounded_send(WebSocketRequestMessage {
        verb: Some("PUT".into()),
        path: Some("/api/v1/message".into()),
        body: Some(body),
        headers: vec![format!("X-Signal-Timestamp:{}", T0 + 20)],
        id: Some(id),
    })
    .unwrap();
}

fn added(events: &Rc<RefCell<Vec<Value>>>, body: &str) -> bool {
    events
        .borrow()
        .iter()
        .any(|e| e["type"] == "messageAdded" && e["message"]["body"] == body)
}

#[test]
fn link_and_receive_through_vault() {
    let mut v = venv();
    let w = v.e.world.clone();
    let (c1, seen) = v.pair();
    assert_eq!(
        *seen.states.borrow(),
        vec![
            PairState::Pairing,
            PairState::AwaitingApproval,
            PairState::Active
        ]
    );
    // The phone was shown the same SAS and the device name.
    let calls = v.st.approver.calls.lock().unwrap().clone();
    assert_eq!(
        calls,
        vec![("My Browser".to_string(), seen.sas.borrow()[0].clone())]
    );
    assert_eq!(
        *v.st.approver.bindings.lock().unwrap(),
        vec![(APP_ID.to_string(), TEST_ORIGIN.to_string())],
        "the vault was asked for signal-web at the page origin"
    );
    assert!(seen.offers.borrow()[0].starts_with("vault-pair:v1:"));

    let phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    assert!(c1.is_linked());
    // Next session: the account is in the vault, nothing local.
    run(&mut v.pool, &v.st, c1.lock());
    assert_eq!(seen.closed().as_deref(), Some("locked"));

    let (c2, _s2) = v.pair();
    assert!(c2.is_linked(), "account loaded from the vault");
    let (push, events, done) = connect_vault(&mut v, &c2);
    let alice = run(&mut v.pool, &v.st, Alice::new());
    let env_bytes = run(
        &mut v.pool,
        &v.st,
        alice.message_to(&w, &phone, "hello via vault", T0 + 10),
    );
    push_msg(&push, 4242, env_bytes);
    let (w2, ev2) = (w.clone(), events.clone());
    run(
        &mut v.pool,
        &v.st,
        eventually("ack + event", move || {
            !w2.acks.borrow().is_empty() && added(&ev2, "hello via vault")
        }),
    );
    assert_eq!(*w.acks.borrow(), vec![(4242, 200)]);

    // Everything is in the vault: a third session sees the conversation.
    run(&mut v.pool, &v.st, c2.lock());
    assert!(
        done.get() || {
            v.pool.run_until_stalled();
            done.get()
        }
    );
    let (c3, _s3) = v.pair();
    let alice_id = alice.aci.service_id_string();
    let msgs: Value = serde_json::from_str(
        &run(&mut v.pool, &v.st, c3.messages(&alice_id, u64::MAX, 10)).unwrap(),
    )
    .unwrap();
    assert_eq!(msgs[0]["body"], "hello via vault");
}

#[test]
fn ack_only_after_vault_commit() {
    let mut v = venv();
    let w = v.e.world.clone();
    let (c1, _s) = v.pair();
    let phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let (push, events, _done) = connect_vault(&mut v, &c1);
    let alice = run(&mut v.pool, &v.st, Alice::new());
    let env_bytes = run(
        &mut v.pool,
        &v.st,
        alice.message_to(&w, &phone, "held", T0 + 10),
    );
    let started = v.st.knobs.writes_started.load(Ordering::SeqCst);
    v.st.knobs.hold.store(true, Ordering::SeqCst);
    push_msg(&push, 7, env_bytes);
    let knobs = v.st.knobs.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("commit reached the vault", move || {
            knobs.writes_started.load(Ordering::SeqCst) > started
        }),
    );
    // The commit is stuck: no ack, no event, however long we wait.
    run(&mut v.pool, &v.st, async {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    });
    assert!(
        w.acks.borrow().is_empty(),
        "acked before the vault committed"
    );
    assert!(!added(&events, "held"));
    v.st.knobs.hold.store(false, Ordering::SeqCst);
    let w2 = w.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("ack after commit", move || !w2.acks.borrow().is_empty()),
    );
    assert_eq!(*w.acks.borrow(), vec![(7, 200)]);
    assert!(added(&events, "held"));
}

#[test]
fn drop_mid_session_discards_pending_and_redelivers() {
    let mut v = venv();
    let w = v.e.world.clone();
    let (c1, seen1) = v.pair();
    let phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let (push, events, _done) = connect_vault(&mut v, &c1);
    let alice = run(&mut v.pool, &v.st, Alice::new());
    let env_bytes = run(
        &mut v.pool,
        &v.st,
        alice.message_to(&w, &phone, "redeliver me", T0 + 10),
    );
    let backend = c1.remote_backend().unwrap();
    let started = v.st.knobs.writes_started.load(Ordering::SeqCst);
    v.st.knobs.hold.store(true, Ordering::SeqCst);
    push_msg(&push, 9, env_bytes.clone());
    let knobs = v.st.knobs.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("commit started", move || {
            knobs.writes_started.load(Ordering::SeqCst) > started
        }),
    );
    // The network drops mid-commit; the vault's commit then fails, so
    // nothing of this message is durable anywhere.
    sever_all();
    let s = seen1.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("closed", move || s.closed().is_some()),
    );
    v.st.knobs.fail.store(true, Ordering::SeqCst);
    v.st.knobs.hold.store(false, Ordering::SeqCst);
    assert_eq!(seen1.closed().as_deref(), Some("disconnected"));
    assert!(w.acks.borrow().is_empty());
    assert!(!added(&events, "redeliver me"));
    assert_eq!(backend.sizes(), (0, 0), "cache and pending writes dropped");
    assert!(run(&mut v.pool, &v.st, backend.get(b"anything")).is_err());
    assert!(run(&mut v.pool, &v.st, c1.conversations()).is_err());
    // Give the vault time to run (and fail) the held commit.
    run(&mut v.pool, &v.st, async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    });
    v.st.knobs.fail.store(false, Ordering::SeqCst);

    // A new session; the server redelivers the unacked envelope.
    let (c2, _s2) = v.pair();
    assert!(c2.is_linked());
    let (push2, events2, _done2) = connect_vault(&mut v, &c2);
    push_msg(&push2, 10, env_bytes);
    let (w2, ev2) = (w.clone(), events2.clone());
    run(
        &mut v.pool,
        &v.st,
        eventually("redelivery handled", move || {
            !w2.acks.borrow().is_empty() && added(&ev2, "redeliver me")
        }),
    );
    assert_eq!(*w.acks.borrow(), vec![(10, 200)]);
}

#[test]
fn cache_dropped_on_lock() {
    let mut v = venv();
    let (c1, seen) = v.pair();
    let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let backend = c1.remote_backend().unwrap();
    assert!(backend.sizes().0 > 0, "linking filled the cache");
    let (_push, _events, done) = connect_vault(&mut v, &c1);
    run(&mut v.pool, &v.st, c1.lock());
    v.pool.run_until_stalled();
    assert!(done.get(), "Signal loop stopped");
    assert_eq!(seen.closed().as_deref(), Some("locked"));
    assert_eq!(backend.sizes(), (0, 0));
    assert!(run(&mut v.pool, &v.st, backend.get(b"k")).is_err());
    assert!(run(&mut v.pool, &v.st, c1.conversations()).is_err());
    assert!(c1.connect(Rc::new(|_| {})).is_err());
}

#[test]
fn no_local_persistence() {
    // The browser build only knows the vault-backed backend: no IndexedDB, no
    // in-memory store, no passphrase in its API.
    let wasm = [
        include_str!("../../wasm/mod.rs"),
        include_str!("../../wasm/transport.rs"),
        include_str!("../../store/vault.rs"),
    ]
    .concat();
    for banned in [
        "IdbBackend",
        "MemoryBackend",
        "indexedDB",
        "localStorage",
        "sessionStorage",
        "passphrase",
        "Passphrase",
    ] {
        assert!(!wasm.contains(banned), "wasm layer mentions {banned}");
    }
    assert!(wasm.contains("Client<VaultKv, WsFactory, WebClock>"));
    assert!(wasm.contains("vault_client::wasm::WsFactory"));
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(!dir.join("js/idb.js").exists());
    assert!(!dir.join("src/wasm/idb.rs").exists());
    // The only constructors of a Client for the browser path are `pair`.
    let client = include_str!("../../client.rs");
    let prod = client.split("#[cfg(test)]\nmod tests;").next().unwrap();
    for ctor in ["pub async fn create(", "pub async fn unlock("] {
        let at = prod.find(ctor).expect("constructor exists");
        assert!(
            prod[..at].trim_end().ends_with("#[cfg(test)]"),
            "{ctor} must be test-only"
        );
    }
}

#[test]
fn commit_failure_prevents_send() {
    use crate::send::tests::Remote;
    let mut v = venv();
    let w = v.e.world.clone();
    let (c1, seen1) = v.pair();
    let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let (_push, _events, _done) = connect_vault(&mut v, &c1);
    let bob = random_aci().service_id_string();
    let remote = run(&mut v.pool, &v.st, Remote::new(&[1]));
    w.recipients
        .borrow_mut()
        .insert(bob.clone(), remote.keys_json(None));
    let sends = |w: &World| w.requests_to("PUT", &format!("/v1/messages/{bob}")).len();
    let connected = |w: Rc<World>, n: usize| {
        eventually("signal connected", move || {
            w.requests_to("GET", "/v2/keys?identity=aci").len() >= n
        })
    };
    run(&mut v.pool, &v.st, connected(w.clone(), 1));

    // The vault cannot commit: the ratchet step is not durable, so nothing
    // may leave the device.
    v.st.knobs.fail.store(true, Ordering::SeqCst);
    let r = run(
        &mut v.pool,
        &v.st,
        c1.send_text(&bob, "lost?", None, &[], &[]),
    );
    assert!(r.is_err(), "send must fail when the commit fails: {r:?}");
    assert_eq!(sends(&w), 0, "no ciphertext reached Signal");
    let s = seen1.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("closed", move || s.closed().is_some()),
    );

    // A fresh session starts from the committed state and sends fine.
    v.st.knobs.fail.store(false, Ordering::SeqCst);
    let (c2, _s2) = v.pair();
    let (_p2, _e2, _d2) = connect_vault(&mut v, &c2);
    run(&mut v.pool, &v.st, connected(w.clone(), 2));
    let out: Value = serde_json::from_str(
        &run(
            &mut v.pool,
            &v.st,
            c2.send_text(&bob, "second try", None, &[], &[]),
        )
        .unwrap(),
    )
    .unwrap();
    assert!(out["persistError"].is_null(), "{out}");
    assert_eq!(sends(&w), 1);
}

/// N1 over the vault: a change written halfway on the connection's worker
/// (`Inner::end_uncommitted`, as a give-up or completion that fails
/// partway calls it) ends the vault session from the loop's own end, and
/// the shell hears what a failed commit says: `Closed("commit failed")`.
/// Nothing more is sent; a new session works.
#[test]
fn a_session_ended_uncommitted_closes_as_a_failed_commit() {
    use crate::send::tests::Remote;
    let mut v = venv();
    let w = v.e.world.clone();
    let (c1, seen1) = v.pair();
    let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let (_push, _events, done) = connect_vault(&mut v, &c1);
    let bob = random_aci().service_id_string();
    let remote = run(&mut v.pool, &v.st, Remote::new(&[1]));
    w.recipients
        .borrow_mut()
        .insert(bob.clone(), remote.keys_json(None));
    let sends = |w: &World| w.requests_to("PUT", &format!("/v1/messages/{bob}")).len();
    let connected = |w: Rc<World>, n: usize| {
        eventually("signal connected", move || {
            w.requests_to("GET", "/v2/keys?identity=aci").len() >= n
        })
    };
    run(&mut v.pool, &v.st, connected(w.clone(), 1));

    let session = c1.session().unwrap();
    c1.inner.end_uncommitted(&session);
    drop(session);
    let r = run(
        &mut v.pool,
        &v.st,
        c1.send_text(&bob, "lost?", None, &[], &[]),
    );
    assert!(
        matches!(&r, Err(CoreError::Storage(m)) if m == "locked"),
        "{r:?}"
    );
    let s = seen1.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("closed", move || s.closed().is_some()),
    );
    assert_eq!(seen1.closed().as_deref(), Some("commit failed"));
    let d = done.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("loop ended", move || d.get()),
    );
    assert!(!c1.is_linked(), "torn down");
    assert!(c1.store().is_err());
    assert_eq!(sends(&w), 0, "no ciphertext reached Signal");

    // A fresh session starts from the committed state and sends fine.
    let (c2, _s2) = v.pair();
    let (_p2, _e2, _d2) = connect_vault(&mut v, &c2);
    run(&mut v.pool, &v.st, connected(w.clone(), 2));
    let r = run(
        &mut v.pool,
        &v.st,
        c2.send_text(&bob, "second try", None, &[], &[]),
    );
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(sends(&w), 1);
}

impl Seen {
    fn closed_count(&self) -> usize {
        self.states
            .borrow()
            .iter()
            .filter(|s| matches!(s, PairState::Closed(_)))
            .count()
    }
}

/// How the session of `c1` ends after it ended uncommitted, by `end` (run
/// with the loop connected): `wanted` is the one `Closed` reason. Then the
/// keys are gone, and a new pairing connects and sends.
fn ends_once_then_works(end: impl FnOnce(&mut V, &VC), wanted: &str) {
    use crate::send::tests::Remote;
    let mut v = venv();
    let w = v.e.world.clone();
    let (c1, seen1) = v.pair();
    let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let (_push, _events, done) = connect_vault(&mut v, &c1);
    let bob = random_aci().service_id_string();
    let remote = run(&mut v.pool, &v.st, Remote::new(&[1]));
    w.recipients
        .borrow_mut()
        .insert(bob.clone(), remote.keys_json(None));
    let connected = |w: Rc<World>, n: usize| {
        eventually("signal connected", move || {
            w.requests_to("GET", "/v2/keys?identity=aci").len() >= n
        })
    };
    run(&mut v.pool, &v.st, connected(w.clone(), 1));
    // A buffered write the half-written change left behind.
    let store = c1.store().unwrap();
    run(&mut v.pool, &v.st, store.put("client", "left-behind", &1u8)).unwrap();
    drop(store);

    // Every write that reached the vault's storage so far: none may follow
    // once the session ended uncommitted (its buffered writes are dropped,
    // never committed), whoever ends it. Settle first: an earlier commit's
    // writes and its garbage collection may still be landing (counted until
    // they stop; bounded, so a vault that never goes quiet fails).
    let mut written = v.st.knobs.mutations();
    let mut settled = false;
    for _ in 0..40 {
        run(&mut v.pool, &v.st, async {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        });
        let now = v.st.knobs.mutations();
        if now == written {
            settled = true;
            break;
        }
        written = now;
    }
    assert!(
        settled,
        "vault storage never went quiet (6 s): cannot pin the flush count"
    );
    end(&mut v, &c1);
    // Bounded: `eventually` panics after 10 s (a hang).
    let (s, d) = (seen1.clone(), done.clone());
    run(
        &mut v.pool,
        &v.st,
        eventually("closed and loop ended", move || {
            s.closed().is_some() && d.get()
        }),
    );
    run(&mut v.pool, &v.st, async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    });
    assert_eq!(seen1.closed_count(), 1, "one Closed");
    assert_eq!(seen1.closed().as_deref(), Some(wanted));
    assert_eq!(
        v.st.knobs.mutations(),
        written,
        "no commit after the half-write"
    );
    assert!(c1.inner.session.borrow().is_none(), "keys torn down");
    assert!(c1.inner.store.borrow().is_none());
    assert!(c1.remote_backend().is_none(), "no vault backend");
    assert!(c1.inner.running.borrow().is_none());
    let sends = w.requests_to("PUT", &format!("/v1/messages/{bob}")).len();
    assert_eq!(sends, 0, "no ciphertext reached Signal");

    let (c2, _s2) = v.pair();
    let (_p2, _e2, _d2) = connect_vault(&mut v, &c2);
    run(&mut v.pool, &v.st, connected(w.clone(), 2));
    let r = run(
        &mut v.pool,
        &v.st,
        c2.send_text(&bob, "next", None, &[], &[]),
    );
    assert!(r.is_ok(), "{r:?}");
}

/// The vault session ends on its own (here: the network drops) while a
/// give-up on the loop fails halfway: the vault's `deactivate` owns the
/// loop's end, the loop must not wait for the vault in turn. Its own
/// reason stands.
#[test]
fn a_vault_end_during_a_half_written_give_up_does_not_hang() {
    ends_once_then_works(
        |v, c1| {
            // The give-up's write failed: uncommitted, but the loop's stop
            // is not fired yet when the vault's end takes it.
            let s = c1.session().unwrap();
            s.receiver.end_uncommitted();
            c1.inner.ended_uncommitted.set(true);
            // A commit racing the end (another task's) is refused: the
            // flush count stays pinned (checked by the caller).
            let r = run(&mut v.pool, &v.st, s.receiver.commit());
            assert!(r.is_err(), "{r:?}");
            drop(s);
            sever_all();
        },
        "disconnected",
    );
}

/// A user lock right after the half-write, before the loop ended.
#[test]
fn a_lock_during_a_half_written_give_up_does_not_hang() {
    ends_once_then_works(
        |v, c1| {
            let s = c1.session().unwrap();
            c1.inner.end_uncommitted(&s);
            drop(s);
            run(&mut v.pool, &v.st, c1.lock());
        },
        "commit failed",
    );
}

/// The loop's end owns the teardown (nobody else ends the session).
#[test]
fn a_half_written_give_up_alone_ends_the_session_once() {
    ends_once_then_works(
        |_, c1| {
            let s = c1.session().unwrap();
            c1.inner.end_uncommitted(&s);
        },
        "commit failed",
    );
}

/// Task 2 (item 8): the loop's end owns the session (it took the pair and
/// is locking the vault; its close is held here, before `Closed`) when the
/// user locks or resets. Neither tears down, wipes or answers before the
/// vault said goodbye and closed; the reset wipes nothing against the
/// closing vault and reports `locked`. Neither hangs once the close goes
/// on (`eventually` bounds every wait).
#[test]
fn a_lock_or_reset_while_the_loop_ends_waits_for_the_vault_goodbye() {
    use super::vaultkit::DEACTIVATION;
    for reset in [false, true] {
        let mut v = venv();
        let (c1, seen1) = v.pair();
        let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
        let (_push, _events, done) = connect_vault(&mut v, &c1);
        let w = v.e.world.clone();
        run(
            &mut v.pool,
            &v.st,
            eventually("signal connected", move || {
                !w.requests_to("GET", "/v2/keys?identity=aci").is_empty()
            }),
        );
        DEACTIVATION.with(|d| {
            d.entered.set(false);
            d.hold.set(true);
        });
        let s = c1.session().unwrap();
        c1.inner.end_uncommitted(&s);
        drop(s);
        // The loop's end took the pair and the vault's close is under way.
        run(
            &mut v.pool,
            &v.st,
            eventually("the vault is closing", || {
                DEACTIVATION.with(|d| d.entered.get())
            }),
        );
        assert!(c1.inner.pair.borrow().is_none() && c1.inner.running.borrow().is_none());
        assert!(seen1.closed().is_none());
        let written = v.st.knobs.mutations();
        let answer: Rc<RefCell<Option<Result<(), CoreError>>>> = Rc::default();
        {
            let (c, a) = (c1.clone(), answer.clone());
            v.pool
                .spawner()
                .spawn_local(async move {
                    let r = if reset {
                        c.reset_data(crate::client::RESET_CONFIRM).await
                    } else {
                        c.lock().await;
                        Ok(())
                    };
                    *a.borrow_mut() = Some(r);
                })
                .unwrap();
        }
        run(&mut v.pool, &v.st, async {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        assert!(
            answer.borrow().is_none(),
            "answered before the vault closed"
        );
        assert_eq!(v.st.knobs.mutations(), written, "nothing wiped meanwhile");
        DEACTIVATION.with(|d| d.hold.set(false));
        let a = answer.clone();
        run(
            &mut v.pool,
            &v.st,
            eventually("answered", move || a.borrow().is_some()),
        );
        assert!(seen1.closed().is_some(), "answered after the close");
        let r = answer.borrow_mut().take().unwrap();
        if reset {
            assert!(
                matches!(&r, Err(CoreError::Storage(m)) if m == "locked"),
                "{r:?}"
            );
        } else {
            assert!(r.is_ok());
        }
        assert_eq!(v.st.knobs.mutations(), written, "nothing wiped");
        assert_eq!(seen1.closed().as_deref(), Some("commit failed"));
        assert!(c1.inner.session.borrow().is_none(), "keys torn down");
        assert!(c1.inner.store.borrow().is_none());
        let d = done.clone();
        run(
            &mut v.pool,
            &v.st,
            eventually("loop ended", move || d.get()),
        );
        assert_eq!(seen1.closed_count(), 1, "one Closed");
    }
}

/// A flush from another task must not commit a half-handled envelope: while an
/// envelope is being handled (here: held inside the store), commits wait.
#[test]
fn concurrent_send_during_receive_does_not_commit_partial_envelope() {
    let (mut pool, e) = env();
    let w = e.world.clone();
    let (client, phone) = pool.run_until(link(&e));
    let (push_tx, push_rx) = mpsc::unbounded();
    *w.pushes.borrow_mut() = Some(push_rx);
    let (sink, _events) = events_sink();
    let _done = spawn_run(&pool, client.connect(sink).unwrap());
    pool.run_until_stalled();

    let alice = pool.run_until(Alice::new());
    let env_bytes = pool.run_until(alice.message_to(&w, &phone, "half", T0 + 10));
    // Hold the `unprocessed` plaintext record of that envelope: the ratchet has
    // advanced, the record is not written yet.
    let key = format!("{}.1.{}", alice.aci.service_id_string(), T0 + 10);
    let phys = client
        .store()
        .unwrap()
        .physical_key_for_test(crate::receive::NS_UNPROCESSED, &key);
    *e.backend.gate.watch.borrow_mut() = Some((phys, 0));
    let flushes_before = e.backend.flushes.get();
    push_tx
        .unbounded_send(WebSocketRequestMessage {
            verb: Some("PUT".into()),
            path: Some("/api/v1/message".into()),
            body: Some(env_bytes),
            headers: vec![format!("X-Signal-Timestamp:{}", T0 + 20)],
            id: Some(55),
        })
        .unwrap();
    pool.run_until_stalled();
    assert!(e.backend.gate.held.get(), "envelope handling is suspended");

    // Another task commits meanwhile (e.g. a send finishing, a PNI pre-key
    // upload): it holds no identity lock, so only the commit gate stops it.
    let sent: Rc<RefCell<Option<Result<(), CoreError>>>> = Rc::default();
    let (session, s2) = (client.session().unwrap(), sent.clone());
    pool.spawner()
        .spawn_local(async move { *s2.borrow_mut() = Some(session.receiver.commit().await) })
        .unwrap();
    pool.run_until_stalled();
    assert!(sent.borrow().is_none(), "commit waits for the envelope");
    assert_eq!(
        e.backend.flushes.get(),
        flushes_before,
        "no commit while an envelope is half handled"
    );
    assert!(w.acks.borrow().is_empty());

    e.backend.gate.release();
    pool.run_until_stalled();
    assert!(matches!(&*sent.borrow(), Some(Ok(_))));
    assert!(e.backend.flushes.get() > flushes_before);
    assert_eq!(*w.acks.borrow(), vec![(55, 200)]);
}

impl V {
    /// Wait until the vault's side of `seen`'s session ended (after any
    /// compaction), and return how.
    fn wait_vault_end(&mut self, seen: &Seen) -> EndReason {
        let s = seen.clone();
        run(
            &mut self.pool,
            &self.st,
            eventually("vault session ended", move || s.vault_end().is_some()),
        );
        seen.vault_end().unwrap()
    }

    /// A linked account in the vault, its session ended on both sides.
    fn linked_vault(&mut self) {
        let (c1, s1) = self.pair();
        let _phone = run(&mut self.pool, &self.st, link_vault(&self.e, &c1));
        run(&mut self.pool, &self.st, c1.lock());
        assert_eq!(s1.closed().as_deref(), Some("locked"));
        self.wait_vault_end(&s1);
    }

    /// (storage writes and deletes so far, high-water mark of the vault).
    fn vault_snapshot(&mut self) -> (usize, Option<vault_container::engine::HighWater>) {
        let server = self.st.server.clone();
        let hw = self
            .st
            .rt
            .block_on(async move { server.high_water().await });
        (self.st.knobs.mutations(), hw)
    }
}

#[test]
fn wrong_app_maps_to_closed_reason() {
    assert_eq!(
        pair_state(SessionState::Closed(vault_client::CloseReason::WrongApp)),
        PairState::Closed("wrong app".into()),
        "the text the worker maps to `wrongApp`"
    );
    // A vault created for another app, and one for signal-web at another origin.
    for st in [
        Stack::bound_to("other-app", TEST_ORIGIN),
        Stack::bound_to(APP_ID, "https://other.example"),
    ] {
        let (pool, e) = env();
        let mut v = V { pool, e, st };
        let before = v.vault_snapshot();
        let (c, seen) = v.new_client(vault_client::PING_INTERVAL_MS);
        let s = seen.clone();
        run(
            &mut v.pool,
            &v.st,
            eventually("closed", move || s.closed().is_some()),
        );
        assert_eq!(seen.closed().as_deref(), Some("wrong app"));
        assert!(!seen.has(&PairState::Active));
        assert_eq!(v.wait_vault_end(&seen), EndReason::WrongApp);
        assert!(
            v.st.approver.calls.lock().unwrap().is_empty(),
            "nobody was asked"
        );
        assert!(c.remote_backend().is_none());
        assert!(!c.is_linked());
        assert!(c.cancel_pairing().is_err(), "nothing left to cancel");
        assert_eq!(v.vault_snapshot(), before, "the vault did no work");
    }
}

#[test]
fn on_activate_is_read_only() {
    let mut v = venv();
    v.linked_vault();
    let before = v.vault_snapshot();
    let (c2, s2) = v.new_client(vault_client::PING_INTERVAL_MS);
    v.confirm_and_wait_active(&c2, &s2);
    assert!(c2.is_linked(), "the account was loaded during activation");
    assert_eq!(
        c2.remote_backend().unwrap().sizes().1,
        0,
        "activation buffered no write"
    );
    assert_eq!(
        v.vault_snapshot(),
        before,
        "activation wrote or committed nothing"
    );
}

#[test]
fn cancel_during_activation_leaves_no_new_data() {
    let mut v = venv();
    v.linked_vault();
    let before = v.vault_snapshot();
    ACTIVATION.with(|a| {
        a.entered.set(false);
        a.hold.set(true);
    });
    let (c2, s2) = v.new_client(vault_client::PING_INTERVAL_MS);
    let s = s2.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("sas shown", move || !s.sas.borrow().is_empty()),
    );
    c2.confirm_sas().unwrap();
    run(
        &mut v.pool,
        &v.st,
        eventually("activation running", || {
            ACTIVATION.with(|a| a.entered.get())
        }),
    );
    // Both sides approved, the account is loaded, Active is not reported yet.
    assert!(!s2.has(&PairState::Active));
    c2.cancel_pairing().unwrap();
    ACTIVATION.with(|a| a.hold.set(false));
    let s = s2.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("closed", move || s.closed().is_some()),
    );
    assert_eq!(s2.closed().as_deref(), Some("denied"));
    assert!(!s2.has(&PairState::Active), "cancel won");
    v.wait_vault_end(&s2);
    assert!(!c2.is_linked(), "the loaded account was dropped");
    assert!(c2.remote_backend().is_none());
    // A cancel after the close is refused (vault-client: Err once Closed) and
    // changes nothing.
    assert!(c2.cancel_pairing().is_err(), "nothing left to cancel");
    assert_eq!(
        s2.states.borrow().last(),
        Some(&PairState::Closed("denied".into()))
    );
    assert_eq!(v.vault_snapshot(), before, "no new data in the vault");
    // The vault still serves the account.
    let (c3, _s3) = v.pair();
    assert!(c3.is_linked());
}

#[test]
fn kept_read_evicts_chunks() {
    let mut v = venv();
    let (c, _seen) = v.pair();
    c.set_kept_limits(KEPT_CAP_BYTES, 100);
    c.set_open_cache_cap(0);
    let plain = sample(950, 1); // 10 chunks, two commits
    let (id, _) = run(
        &mut v.pool,
        &v.st,
        store_with_attachments(&v.e, &c, 5, &[&plain]),
    );
    let backend = c.remote_backend().unwrap();
    let before = backend.sizes().0;

    run(&mut v.pool, &v.st, c.keep_attachment(&id, 0)).unwrap();
    // Committed; of the keep only its index entry stays cached.
    assert_eq!(backend.sizes(), (before + 1, 0));

    // Reading it back asks the vault for each chunk and evicts it again.
    v.e.world.cdn.borrow_mut().clear();
    for _ in 0..2 {
        let o = run(&mut v.pool, &v.st, c.open_attachment(&id, 0)).unwrap();
        assert_eq!(&**o.bytes, &plain[..]);
        assert_eq!(backend.sizes(), (before + 1, 0), "no kept/ key cached");
    }
    assert_eq!(cdn_opens(&v.e.world), 1);

    // Unkeep: the deleted chunks do not stay cached either.
    run(&mut v.pool, &v.st, c.unkeep_attachment(&id, 0)).unwrap();
    assert_eq!(backend.sizes(), (before + 1, 0));
}

#[test]
fn eviction_blocked_by_staged_writes_is_retried_after_the_commit() {
    let mut v = venv();
    let (c, _seen) = v.pair();
    let backend = c.remote_backend().unwrap();
    let kv = VaultKv::new(backend.clone());
    run(&mut v.pool, &v.st, kv.put(b"t\0a", b"1")).unwrap();
    run(&mut v.pool, &v.st, kv.flush()).unwrap();
    let clean = backend.sizes().0;
    // Unknown key: the vault decides and stages the write until the commit;
    // meanwhile vault-client cannot evict anything.
    assert!(run(&mut v.pool, &v.st, kv.put_if_absent(b"t\0b", b"2")).unwrap());
    let staged = backend.sizes().0;
    assert_eq!(staged, clean + 1);
    kv.evict(b"t\0a");
    assert_eq!(backend.sizes().0, staged, "no-op while staged");
    run(&mut v.pool, &v.st, kv.flush()).unwrap();
    assert_eq!(backend.sizes().0, staged - 1, "evicted after the commit");
    assert_eq!(
        run(&mut v.pool, &v.st, kv.get(b"t\0a")).unwrap().as_deref(),
        Some(&b"1"[..])
    );
}

/// `VaultKv::prefetch` over the real vault: the answers (values and
/// absences) land in vault-client's cache, so a later `put_if_absent` of a
/// prefetched key is answered locally (buffered as a dirty write, not
/// staged at the vault) and reads see the values.
#[test]
fn prefetch_fills_the_cache_for_local_answers() {
    let mut v = venv();
    let (c, _seen) = v.pair();
    let backend = c.remote_backend().unwrap();
    let kv = VaultKv::new(backend.clone());
    run(&mut v.pool, &v.st, kv.put(b"t\0a", b"1")).unwrap();
    run(&mut v.pool, &v.st, kv.put(b"t\0b", b"2")).unwrap();
    run(&mut v.pool, &v.st, kv.flush()).unwrap();
    kv.evict(b"t\0a");
    kv.evict(b"t\0b");
    let (cached, dirty) = backend.sizes();
    let keys = [b"t\0a".to_vec(), b"t\0b".to_vec(), b"t\0c".to_vec()];
    run(&mut v.pool, &v.st, kv.prefetch(&keys)).unwrap();
    assert_eq!(
        backend.sizes(),
        (cached + 3, dirty),
        "two values, one absence"
    );
    // Known absent: written locally (dirty), no vault-side staging.
    assert!(run(&mut v.pool, &v.st, kv.put_if_absent(b"t\0c", b"3")).unwrap());
    assert_eq!(backend.sizes(), (cached + 3, dirty + 1));
    // Known present: refused locally.
    assert!(!run(&mut v.pool, &v.st, kv.put_if_absent(b"t\0a", b"x")).unwrap());
    assert_eq!(
        run(&mut v.pool, &v.st, kv.get(b"t\0b")).unwrap().as_deref(),
        Some(&b"2"[..])
    );
    run(&mut v.pool, &v.st, kv.flush()).unwrap();
    assert_eq!(
        run(&mut v.pool, &v.st, kv.get(b"t\0c")).unwrap().as_deref(),
        Some(&b"3"[..])
    );
}

/// More keys than `PREFETCH_IN_FLIGHT`: all are answered and cached; each
/// `evict` and the re-evictions after a commit are counted.
#[test]
fn prefetch_bounded_in_flight_and_evictions_counted() {
    let mut v = venv();
    let (c, _seen) = v.pair();
    let backend = c.remote_backend().unwrap();
    let kv = VaultKv::new(backend.clone());
    let keys: Vec<Vec<u8>> = (0..150).map(|i| format!("p\0{i}").into_bytes()).collect();
    assert!(keys.len() > crate::store::PREFETCH_IN_FLIGHT * 2);
    let (cached, _) = backend.sizes();
    run(&mut v.pool, &v.st, kv.prefetch(&keys)).unwrap();
    assert_eq!(backend.sizes().0, cached + 150);
    assert_eq!(kv.evictions(), 0);
    kv.evict(b"p\x000");
    assert_eq!(kv.evictions(), 1);
    run(&mut v.pool, &v.st, kv.put(b"p\x00x", b"1")).unwrap();
    run(&mut v.pool, &v.st, kv.flush()).unwrap();
    assert_eq!(kv.evictions(), 2, "re-evicted after the commit");
}

/// N2 (startup-speed Task 3, fix round 2): a send whose failed-send commit fails ends the
/// session uncommitted, and with no connection loop running (never connected) the send's own
/// entry point tears it down: the store is gone and the vault reports `commit failed`.
#[test]
fn a_failed_send_commit_without_a_loop_tears_the_session_down() {
    let mut v = venv();
    let (c1, seen1) = v.pair();
    let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let bob = random_aci().service_id_string();
    assert!(c1.inner.running.borrow().is_none(), "no loop");
    v.st.knobs.fail.store(true, Ordering::SeqCst);
    // Bob is unknown to the server: the text fails, its Failed record is staged, and its
    // commit fails.
    let r = run(
        &mut v.pool,
        &v.st,
        c1.send_text_with_record(&bob, "x", None, &[], &[]),
    );
    let e = r.unwrap_err();
    assert!(e.record_id.is_none(), "{:?}", e.error);
    assert!(e.error.to_string().contains(NOTE_NOT_SAVED), "{}", e.error);
    v.st.knobs.fail.store(false, Ordering::SeqCst);
    assert!(c1.store().is_err(), "torn down: the store is gone");
    let s = seen1.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("closed", move || s.closed().is_some()),
    );
    assert_eq!(seen1.closed().as_deref(), Some("commit failed"));
}

/// Wait for the vault to report how the session ended; assert `commit failed`.
fn torn_down(v: &mut V, c1: &VC, seen1: &Seen) {
    assert!(c1.store().is_err(), "torn down: the store is gone");
    let s = seen1.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("closed", move || s.closed().is_some()),
    );
    assert_eq!(seen1.closed().as_deref(), Some("commit failed"));
}

/// T3 (final review): the direct-text retry's failed-send commit failing ends the session
/// and, with no loop running, the retry tears it down itself (N2).
#[test]
fn a_failed_direct_retry_commit_without_a_loop_tears_the_session_down() {
    let mut v = venv();
    let (c1, seen1) = v.pair();
    let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let bob = random_aci().service_id_string();
    assert!(c1.inner.running.borrow().is_none(), "no loop");
    // A first send that fails and is stored as Failed (its commit works).
    run(
        &mut v.pool,
        &v.st,
        c1.send_text_with_record(&bob, "x", None, &[], &[]),
    )
    .unwrap_err();
    // No sink (never connected): the record is named by the store only.
    let store = c1.store().unwrap();
    let msgs = run(
        &mut v.pool,
        &v.st,
        crate::receive::list_messages(&store, &bob),
    )
    .unwrap();
    let failed = msgs.iter().find(|m| m.outgoing).expect("the Failed record");
    assert_eq!(failed.status, MessageStatus::Failed);
    let id = failed.id.clone();
    v.st.knobs.fail.store(true, Ordering::SeqCst);
    let r = run(&mut v.pool, &v.st, c1.retry_group_send(&bob, &id));
    assert!(r.is_err());
    v.st.knobs.fail.store(false, Ordering::SeqCst);
    torn_down(&mut v, &c1, &seen1);
}

/// T3 (final review): an attachment send ([`Client::send_attachment`]) whose failed-send commit
/// fails tears the session down with no loop running.
#[test]
fn a_failed_attachment_commit_without_a_loop_tears_the_session_down() {
    let mut v = venv();
    let (c1, seen1) = v.pair();
    let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let bob = random_aci().service_id_string();
    assert!(c1.inner.running.borrow().is_none(), "no loop");
    v.st.knobs.fail.store(true, Ordering::SeqCst);
    let r = run(
        &mut v.pool,
        &v.st,
        c1.send_attachment(
            &bob,
            outgoing(png_file(300, 3)),
            None,
            None,
            |_| {},
            || false,
            &mut |_| {},
        ),
    );
    assert!(r.is_err());
    v.st.knobs.fail.store(false, Ordering::SeqCst);
    torn_down(&mut v, &c1, &seen1);
}

/// T3 (final review): the same through the JS API's [`Client::send_attachment_json`].
#[test]
fn a_failed_attachment_json_commit_without_a_loop_tears_the_session_down() {
    let mut v = venv();
    let (c1, seen1) = v.pair();
    let _phone = run(&mut v.pool, &v.st, link_vault(&v.e, &c1));
    let bob = random_aci().service_id_string();
    assert!(c1.inner.running.borrow().is_none(), "no loop");
    v.st.knobs.fail.store(true, Ordering::SeqCst);
    let r = run(
        &mut v.pool,
        &v.st,
        c1.send_attachment_json(
            &bob,
            outgoing(png_file(300, 4)),
            None,
            None,
            &[],
            &[],
            None,
            None,
            |_, _| {},
            &mut |_| {},
        ),
    );
    assert!(r.is_err());
    v.st.knobs.fail.store(false, Ordering::SeqCst);
    torn_down(&mut v, &c1, &seen1);
}
