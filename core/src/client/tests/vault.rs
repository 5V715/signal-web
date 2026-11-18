// SPDX-License-Identifier: AGPL-3.0-only

//! The client over the vault protocol: an in-process relay and vault server
//! (tokio worker threads), the fake Signal server from the parent module, and
//! the single-threaded client on a `LocalPool` with real time.

use super::*;
use crate::remote::testkit::{Stack, TokioClock, eventually, sever_all};
use crate::remote::tests::run;
use std::sync::atomic::Ordering;

type VC = Client<RemoteBackend, Factory, TokioClock>;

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
}

impl Seen {
    fn has(&self, s: &PairState) -> bool {
        self.states.borrow().contains(s)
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
            move |qr: &str| {
                let offer = vault_proto::PairOffer::from_qr(qr).unwrap();
                let server = server.clone();
                rt.spawn(async move {
                    if let Ok(h) = server.serve_offer(offer).await {
                        let _ = h.finished().await;
                    }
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
            TokioClock,
            &st_url,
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
        let (c, seen) = self.new_client(crate::remote::PING_INTERVAL_MS);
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

/// Sleep (real time) on the pool.
fn settle(v: &mut V, ms: u64) {
    run(&mut v.pool, &v.st, async move {
        tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    });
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
    client.start_linking("My Browser", &on_url).await.unwrap();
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
    assert!(seen.offers.borrow()[0].starts_with("signal-web-pair:v1:"));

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
fn nothing_is_accepted_before_approval_and_denial_closes() {
    let mut v = venv();
    v.st.approver.hold.store(true, Ordering::SeqCst);
    let (c, seen) = v.new_client(crate::remote::PING_INTERVAL_MS);
    let st = v.st.approver.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("prompt", move || !st.calls.lock().unwrap().is_empty()),
    );
    assert!(seen.has(&PairState::AwaitingApproval));
    assert!(!seen.has(&PairState::Active));
    assert!(run(&mut v.pool, &v.st, c.conversations()).is_err());
    assert!(!c.is_linked());
    v.st.approver.answer.store(false, Ordering::SeqCst);
    v.st.approver.hold.store(false, Ordering::SeqCst);
    let s = seen.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("closed", move || s.closed().is_some()),
    );
    assert_eq!(seen.closed().as_deref(), Some("denied"));
}

#[test]
fn active_requires_local_sas_confirmation() {
    let mut v = venv();
    let (c, seen) = v.new_client(crate::remote::PING_INTERVAL_MS);
    let st = v.st.approver.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("vault approved", move || {
            !st.calls.lock().unwrap().is_empty()
        }),
    );
    let sent = crate::remote::testkit::frames_sent();
    // The vault answered Approved; without the local "Codes match" nothing
    // opens: no Active, no store, no data request on the wire.
    settle(&mut v, 400);
    assert!(seen.has(&PairState::AwaitingApproval));
    assert!(!seen.has(&PairState::Active));
    assert_eq!(crate::remote::testkit::frames_sent(), sent, "nothing sent");
    assert!(c.remote_backend().is_none());
    assert!(run(&mut v.pool, &v.st, c.conversations()).is_err());
    assert!(c.connect(Rc::new(|_| {})).is_err());
    // Confirming opens the session.
    c.confirm_sas().unwrap();
    let s = seen.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("active", move || s.has(&PairState::Active)),
    );
    assert!(crate::remote::testkit::frames_sent() > sent);
    assert!(run(&mut v.pool, &v.st, c.conversations()).is_ok());
}

#[test]
fn confirmation_before_vault_approval_also_works() {
    let mut v = venv();
    v.st.approver.hold.store(true, Ordering::SeqCst);
    let (c, seen) = v.new_client(crate::remote::PING_INTERVAL_MS);
    let s = seen.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("sas shown", move || !s.sas.borrow().is_empty()),
    );
    c.confirm_sas().unwrap();
    settle(&mut v, 200);
    assert!(
        !seen.has(&PairState::Active),
        "the vault has not approved yet"
    );
    v.st.approver.hold.store(false, Ordering::SeqCst);
    let s = seen.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("active", move || s.has(&PairState::Active)),
    );
}

#[test]
fn confirm_before_code_shown_is_refused() {
    let mut v = venv();
    let seen = Seen::default();
    let cb = PairCallbacks {
        on_offer: Rc::new(|_| {}),
        on_sas: Rc::new(|_| {}),
        on_state: {
            let o = seen.states.clone();
            Rc::new(move |s| o.borrow_mut().push(s))
        },
    };
    let (c, fut) = Client::pair_with(
        v.e.factory.clone(),
        TokioClock,
        &v.st.origin(),
        "My Browser",
        cb,
        crate::remote::PING_INTERVAL_MS,
    )
    .unwrap();
    v.pool.spawner().spawn_local(fut).unwrap();
    // Nobody scans: no handshake, no code.
    assert!(c.confirm_sas().is_err());
    run(&mut v.pool, &v.st, c.lock());
}

#[test]
fn cancel_aborts_with_denied() {
    for vault_approved_first in [true, false] {
        let mut v = venv();
        v.st.approver
            .hold
            .store(!vault_approved_first, Ordering::SeqCst);
        let (c, seen) = v.new_client(crate::remote::PING_INTERVAL_MS);
        let st = v.st.approver.clone();
        run(
            &mut v.pool,
            &v.st,
            eventually("prompt", move || !st.calls.lock().unwrap().is_empty()),
        );
        let sent = crate::remote::testkit::frames_sent();
        c.cancel_pairing();
        let s = seen.clone();
        run(
            &mut v.pool,
            &v.st,
            eventually("closed", move || s.closed().is_some()),
        );
        assert_eq!(seen.closed().as_deref(), Some("denied"));
        assert!(!seen.has(&PairState::Active));
        // At most the goodbye went out; never a data request.
        assert!(crate::remote::testkit::frames_sent() <= sent + 1);
        assert!(
            c.confirm_sas().is_err(),
            "a cancelled session stays cancelled"
        );
        v.st.approver.hold.store(false, Ordering::SeqCst);
        let server = v.st.server.clone();
        run(
            &mut v.pool,
            &v.st,
            eventually("vault ended the session", move || {
                server.active_session().is_none() && !server.session_log().is_empty()
            }),
        );
    }
}

#[test]
fn impostor_vault_with_qr_text_cannot_reach_active_without_confirmation() {
    use crate::remote::testkit::TestApprover;
    use container::backend::MemoryBackend;
    use container::engine::Container;
    use std::sync::Arc;
    use vault_server::{ServerConfig, SharedBackend, VaultServer};
    let mut v = venv();
    // The attacker read the QR text and runs its own vault, which approves
    // itself. The user's real vault never gets the mailbox.
    let impostor_approver = Arc::new(TestApprover::new(true));
    let impostor = {
        let appr = impostor_approver.clone();
        v.st.rt.block_on(async move {
            let backend: SharedBackend = Arc::new(MemoryBackend::default());
            let (c, _rk) = Container::create(backend).await.unwrap();
            VaultServer::new(
                c,
                zeroize::Zeroizing::new([7u8; 32]),
                appr,
                ServerConfig::default(),
            )
            .unwrap()
        })
    };
    let seen = Seen::default();
    let cb = PairCallbacks {
        on_offer: {
            let rt = v.st.rt.handle().clone();
            let impostor = impostor.clone();
            Rc::new(move |qr: &str| {
                let offer = vault_proto::PairOffer::from_qr(qr).unwrap();
                let impostor = impostor.clone();
                rt.spawn(async move {
                    if let Ok(h) = impostor.serve_offer(offer).await {
                        let _ = h.finished().await;
                    }
                });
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
    let (c, fut) = Client::pair_with(
        v.e.factory.clone(),
        TokioClock,
        &v.st.origin(),
        "My Browser",
        cb,
        crate::remote::PING_INTERVAL_MS,
    )
    .unwrap();
    c.set_test_roots(v.e.roots());
    v.pool.spawner().spawn_local(fut).unwrap();
    let a = impostor_approver.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("impostor approved", move || {
            !a.calls.lock().unwrap().is_empty()
        }),
    );
    let sent = crate::remote::testkit::frames_sent();
    settle(&mut v, 400);
    // The browser shows the impostor's code but goes nowhere without the user.
    assert!(!seen.has(&PairState::Active));
    assert_eq!(crate::remote::testkit::frames_sent(), sent);
    assert!(!c.is_linked());
    assert!(c.remote_backend().is_none());
    assert!(c.connect(Rc::new(|_| {})).is_err());
    assert!(run(&mut v.pool, &v.st, c.conversations()).is_err());
    // The user's phone showed no code, so the user cancels.
    c.cancel_pairing();
    let s = seen.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("closed", move || s.closed().is_some()),
    );
    assert_eq!(seen.closed().as_deref(), Some("denied"));
    assert!(!seen.has(&PairState::Active));
}

#[test]
fn ping_keeps_session_alive() {
    // The relay closes mailboxes idle for 1 s; pings every 300 ms keep ours open.
    let (pool, e) = env();
    let mut v = V {
        pool,
        e,
        st: Stack::with_idle(std::time::Duration::from_secs(1)),
    };
    let (c, seen) = v.new_client(300);
    v.confirm_and_wait_active(&c, &seen);
    run(&mut v.pool, &v.st, async {
        tokio::time::sleep(std::time::Duration::from_millis(2600)).await;
    });
    assert_eq!(seen.closed(), None, "session survived 2.6 s idle");
    assert!(run(&mut v.pool, &v.st, c.conversations()).is_ok());

    // Control: without pings the same relay ends the session.
    let (c2, seen2) = v.new_client(60_000);
    v.confirm_and_wait_active(&c2, &seen2);
    let s = seen2.clone();
    run(
        &mut v.pool,
        &v.st,
        eventually("idle close", move || s.closed().is_some()),
    );
    assert_eq!(seen2.closed().as_deref(), Some("disconnected"));
}

#[test]
fn no_local_persistence() {
    // The browser build only knows the vault-backed backend: no IndexedDB, no
    // in-memory store, no passphrase in its API.
    let wasm = [
        include_str!("../../wasm/mod.rs"),
        include_str!("../../wasm/transport.rs"),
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
    assert!(wasm.contains("Client<RemoteBackend, WsFactory, WebClock>"));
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
    let r = run(&mut v.pool, &v.st, c1.send_text(&bob, "lost?"));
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
    let out: Value =
        serde_json::from_str(&run(&mut v.pool, &v.st, c2.send_text(&bob, "second try")).unwrap())
            .unwrap();
    assert!(out["persistError"].is_null(), "{out}");
    assert_eq!(sends(&w), 1);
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
