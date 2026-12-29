// SPDX-License-Identifier: AGPL-3.0-only

//! Call notices through the client (signal-facts §12.5-12.7): a
//! `CallMessage` leaves call-history lines in the batch's commit and rings
//! that the session keeps in memory, applied after that commit; rings end
//! by a hangup, a cancel, our own device's response, a block, RingRTC's
//! 60 s timeout, the end of the session (lock, unlink; not a reconnect)
//! or a Decline here. Nothing is sent except a Decline's hangup or ring
//! response and its sync.

use super::actions::{Chat, offline};
use super::*;
use crate::calls::rtc;
use crate::calls::{GROUP_RING_TIMEOUT_MS, RING_TIMEOUT_MS};
use crate::model::CallStatus;

/// Run `f` on a thread with 8 MiB of stack: the debug build's receive
/// futures need more than the test thread's 2 MiB.
fn on_big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

type Push = mpsc::UnboundedSender<WebSocketRequestMessage>;

/// The delivery header of envelope `id` (`X-Signal-Timestamp`).
fn header(id: u64) -> u64 {
    SERVER_NOW + id
}

/// A sent timestamp for envelope `id` that makes it `age_ms` old on
/// arrival (the envelope's server time is the sent one + 5).
fn aged(id: u64, age_ms: u64) -> u64 {
    header(id) - age_ms - 5
}

/// A fresh sent timestamp for envelope `id` (1 s old).
fn fresh(id: u64) -> u64 {
    aged(id, 995)
}

/// The envelope's server time (its line's `ts`) for a sent `ts`.
fn server(ts: u64) -> u64 {
    ts + 5
}

fn call(cm: sp::CallMessage) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::CallMessage(cm)),
        ..Default::default()
    }
}

fn offer(id: u64, video: bool) -> sp::Content {
    call(sp::CallMessage {
        offer: Some(sp::call_message::Offer {
            id: Some(id),
            r#type: Some(i32::from(video)),
            opaque: Some(vec![1, 2, 3]),
        }),
        ..Default::default()
    })
}

fn hangup(id: u64, ty: i32, device: Option<u32>) -> sp::Content {
    call(sp::CallMessage {
        hangup: Some(sp::call_message::Hangup {
            id: Some(id),
            r#type: Some(ty),
            device_id: device,
        }),
        ..Default::default()
    })
}

fn opaque(data: Vec<u8>) -> sp::Content {
    call(sp::CallMessage {
        opaque: Some(sp::call_message::Opaque {
            data: Some(data),
            urgency: None,
        }),
        ..Default::default()
    })
}

/// A group ring (`cancel`: the ringer's cancel) for group identifier `g`.
fn ring(g: &[u8], ring_id: i64, cancel: bool) -> sp::Content {
    opaque(
        rtc::CallMessage {
            ring_intention: Some(rtc::call_message::RingIntention {
                group_id: Some(g.to_vec()),
                r#type: Some(i32::from(cancel)),
                ring_id: Some(ring_id),
            }),
            ring_response: None,
        }
        .encode_to_vec(),
    )
}

/// A ring response (1 accepted, 2 declined, 3 busy).
fn response(g: &[u8], ring_id: i64, ty: i32) -> sp::Content {
    opaque(
        rtc::CallMessage {
            ring_intention: None,
            ring_response: Some(rtc::call_message::RingResponse {
                group_id: Some(g.to_vec()),
                r#type: Some(ty),
                ring_id: Some(ring_id),
            }),
        }
        .encode_to_vec(),
    )
}

fn text(body: &str, ts: u64) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            body: Some(body.into()),
            timestamp: Some(ts),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn group_ctx(key: [u8; 32]) -> Option<sp::GroupContextV2> {
    Some(sp::GroupContextV2 {
        master_key: Some(key.to_vec()),
        revision: Some(7),
        group_change: None,
    })
}

fn group_call_update(key: [u8; 32], era: &str, ts: u64) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            group_call_update: Some(sp::data_message::GroupCallUpdate {
                era_id: Some(era.into()),
            }),
            body: Some("hidden".into()),
            timestamp: Some(ts),
            group_v2: group_ctx(key),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn ringing_json(conv: &str, kind: &str) -> Value {
    json!({"type": "callRinging", "convId": conv,
           "ring": {"kind": kind, "ringerName": null, "others": [], "othersCount": 0}})
}

fn ended_json(conv: &str) -> Value {
    json!({"type": "callRingEnded", "convId": conv})
}

/// The ring events among `evs`.
fn ring_events(evs: &[Value]) -> Vec<Value> {
    evs.iter()
        .filter(|e| e["type"] == "callRinging" || e["type"] == "callRingEnded")
        .cloned()
        .collect()
}

/// The events among `evs` about a message with a `call`.
fn line_events(evs: &[Value]) -> Vec<Value> {
    evs.iter()
        .filter(|e| !e["message"]["call"].is_null())
        .cloned()
        .collect()
}

fn conversation(id: &str, kind: ConversationKind, last_ts: u64) -> Conversation {
    Conversation {
        id: id.into(),
        kind,
        title: "t".into(),
        last_ts,
        unread: 0,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    }
}

/// The group key of the tests' groups.
const KEY: [u8; 32] = [0x5c; 32];

struct Calls {
    c: Chat,
    tx: Push,
    /// The vault commits done when each event was emitted.
    commits: Rc<RefCell<Vec<usize>>>,
}

impl Calls {
    /// Connected, with the push channel kept open; the events so far
    /// taken.
    fn new() -> Self {
        let c = offline();
        let (tx, _) = mpsc::unbounded();
        let mut s = Self {
            c,
            tx,
            commits: Rc::default(),
        };
        s.connect();
        s
    }

    /// Connect (again) with a new push channel and sink.
    fn connect(&mut self) {
        let (tx, rx) = mpsc::unbounded();
        *self.c.e.world.pushes.borrow_mut() = Some(rx);
        let (inner, events) = events_sink();
        self.c.events = events;
        let (seen, flushes) = (self.commits.clone(), self.c.e.backend.flushes.clone());
        let sink: EventSink = Rc::new(move |s: String| {
            seen.borrow_mut().push(flushes.get());
            inner(s);
        });
        let _done = spawn_run(&self.c.pool, self.c.client.connect(sink).unwrap());
        self.c.pool.run_until_stalled();
        push_timestamp(&tx, SERVER_NOW);
        self.c.pool.run_until_stalled();
        self.tx = tx;
        self.take();
    }

    /// The server drops the connection; the loop reconnects after its
    /// 1 s backoff with a new push channel. The events so far are kept.
    fn reconnect(&mut self) {
        let w = self.c.e.world.clone();
        let opens = w.opens.borrow().len();
        let (tx, rx) = mpsc::unbounded();
        w.close_on_push_end.set(true);
        let old = std::mem::replace(&mut self.tx, tx);
        drop(old);
        self.c.pool.run_until_stalled();
        *w.pushes.borrow_mut() = Some(rx);
        w.close_on_push_end.set(false);
        self.pass(1000);
        assert!(w.opens.borrow().len() > opens, "reconnected");
        push_timestamp(&self.tx, SERVER_NOW);
        self.c.pool.run_until_stalled();
    }

    /// Lock, unlock and connect again.
    fn relock(&mut self) {
        self.c.relock_and_connect();
        self.connect();
    }

    fn store(&self) -> Rc<EncryptedStore<TestBackend>> {
        self.c.client.store().unwrap()
    }

    /// Run `f` on the store, then flush.
    fn with_store<F, Fut>(&mut self, f: F)
    where
        F: FnOnce(Rc<EncryptedStore<TestBackend>>) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let store = self.store();
        self.c.pool.run_until(async {
            f(store.clone()).await;
            store.flush().await.unwrap();
        });
    }

    /// The events since the last call.
    fn take(&mut self) -> Vec<Value> {
        self.commits.borrow_mut().clear();
        std::mem::take(&mut *self.c.events.borrow_mut())
    }

    fn alice(&mut self) -> Alice {
        self.c.pool.run_until(Alice::new())
    }

    fn own_phone(&mut self) -> Alice {
        self.c.pool.run_until(Alice::own_phone(&self.c.phone))
    }

    /// `content` from `from` (one-time pre-keys at `at`) sent at `ts`, not
    /// pushed.
    fn envelope(&mut self, from: &Alice, at: usize, content: &sp::Content, ts: u64) -> Vec<u8> {
        self.c
            .pool
            .run_until(from.content_to_at(&self.c.e.world, &self.c.phone, content, ts, at))
    }

    /// Push `bytes` as envelope `id` (with its delivery header) and run
    /// until it is acked.
    fn push(&mut self, id: u64, bytes: Vec<u8>) {
        self.push_batch(vec![(id, bytes)]);
    }

    /// Push `envs` (id, bytes) together, so `serve` takes them in one
    /// batch, and run until all are acked.
    fn push_batch(&mut self, envs: Vec<(u64, Vec<u8>)>) {
        let ids: Vec<u64> = envs.iter().map(|(id, _)| *id).collect();
        for (id, bytes) in envs {
            self.tx
                .unbounded_send(WebSocketRequestMessage {
                    verb: Some("PUT".into()),
                    path: Some("/api/v1/message".into()),
                    body: Some(bytes),
                    headers: vec![format!("X-Signal-Timestamp:{}", header(id))],
                    id: Some(id),
                })
                .unwrap();
        }
        self.c.pool.run_until_stalled();
        for id in ids {
            assert!(
                self.c.e.world.acks.borrow().contains(&(id, 200)),
                "acked {id}"
            );
        }
    }

    /// `content` from `from` as envelope `id`, sent at `ts`.
    fn send(&mut self, from: &Alice, at: usize, id: u64, content: &sp::Content, ts: u64) {
        let bytes = self.envelope(from, at, content, ts);
        self.push(id, bytes);
    }

    /// `content` as a sync message from our phone `own` (envelope `id`,
    /// its one-time pre-keys at [`PHONE_AT`]).
    fn sync(&mut self, own: &Alice, id: u64, content: sp::sync_message::Content) {
        let c = sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(content),
                ..Default::default()
            })),
            ..Default::default()
        };
        self.send(own, PHONE_AT, id, &c, fresh(id));
    }

    /// A stored chat `id` (last message at `last_ts`), accepted when
    /// `accepted`.
    fn chat(&mut self, id: &str, kind: ConversationKind, last_ts: u64, accepted: bool) {
        let c = conversation(id, kind, last_ts);
        let id = id.to_owned();
        self.with_store(|store| async move {
            crate::receive::put_conversation(&store, &c).await.unwrap();
            if accepted {
                let a = crate::accept::Acceptance {
                    response: Some(crate::accept::MrrType::Accept),
                    ..Default::default()
                };
                crate::accept::put_acceptance(&store, &id, &a)
                    .await
                    .unwrap();
            }
        });
    }

    /// A contact with a stored, accepted direct chat.
    fn contact(&mut self) -> (Alice, String) {
        let a = self.alice();
        let id = a.aci.service_id_string();
        self.chat(&id, ConversationKind::Direct, T0 - 1000, true);
        (a, id)
    }

    /// Name `aci` as a system contact `given`.
    fn name(&mut self, aci: &Aci, given: &str) {
        let (id, given) = (aci.service_id_string(), given.to_owned());
        self.with_store(|store| async move {
            let mut n = crate::model::ContactNames::default();
            n.system_given = Some(given);
            crate::receive::put_contact(&store, &id, &n).await.unwrap();
        });
    }

    /// The group of [`KEY`] with `members` (ACI, admin) after us, its state
    /// as `edit` leaves it; its conversation stored and accepted when
    /// `stored`. Its conversation id.
    fn group(
        &mut self,
        members: &[(Aci, bool)],
        stored: bool,
        edit: impl FnOnce(&mut crate::model::StoredGroupState),
    ) -> String {
        let me = self.c.phone.aci;
        let mut s = crate::testutil::sample_group_state();
        s.announcements_only = false;
        s.timer_secs = None;
        s.our_status = crate::groups::state::MembershipStatus::Member { admin: false };
        s.members = std::iter::once((me, false))
            .chain(members.iter().copied())
            .collect();
        s.endorsements = None;
        edit(&mut s);
        self.with_store(|store| async move {
            crate::receive::put_group(
                &store,
                &crate::model::GroupInfo {
                    title: Some("Hikers".into()),
                    master_key: KEY,
                    state: Some(s),
                },
            )
            .await
            .unwrap();
        });
        let gid = crate::receive::group_conversation_id(&KEY);
        if stored {
            self.chat(&gid, ConversationKind::Group, T0 - 1000, true);
        }
        gid
    }

    fn conv(&mut self, id: &str) -> Option<Conversation> {
        let store = self.store();
        self.c
            .pool
            .run_until(crate::receive::get_conversation(&store, id))
            .unwrap()
    }

    /// Every stored message of `conv`, oldest first.
    fn messages(&mut self, conv: &str) -> Vec<Message> {
        let store = self.store();
        let mut v = self
            .c
            .pool
            .run_until(crate::receive::list_messages(&store, conv))
            .unwrap();
        v.sort_by_key(|m| m.ts);
        v
    }

    /// The call lines of `conv`, oldest first.
    fn lines(&mut self, conv: &str) -> Vec<Message> {
        self.messages(conv)
            .into_iter()
            .filter(|m| m.call.is_some())
            .collect()
    }

    /// The statuses of `conv`'s lines, oldest first.
    fn statuses(&mut self, conv: &str) -> Vec<CallStatus> {
        self.lines(conv)
            .iter()
            .map(|m| m.call.as_ref().unwrap().status)
            .collect()
    }

    /// The status of call `call_id`'s line in `conv`.
    fn status_of(&mut self, conv: &str, call_id: u64) -> Option<CallStatus> {
        self.lines(conv)
            .iter()
            .filter_map(|m| m.call.as_ref())
            .find(|l| l.call_id == call_id)
            .map(|l| l.status)
    }

    /// The index entry of `call_id` in `conv`.
    fn index(&mut self, conv: &str, call_id: u64) -> Option<crate::model::CallIndexRecord> {
        let store = self.store();
        let key = crate::model::call_index_key(conv, call_id);
        self.c
            .pool
            .run_until(store.get_with(
                crate::model::NS_CALLIDX,
                &key,
                crate::model::CallIndexRecord::decode,
            ))
            .unwrap()
    }

    /// Whether `conv` counts as accepted (the message rule).
    fn accepted(&mut self, conv: &str) -> bool {
        let store = self.store();
        let me = self.c.phone.aci.service_id_string();
        let c = self.conv(conv).unwrap();
        self.c
            .pool
            .run_until(crate::receive::conversation_accepted(
                &store,
                Some(&me),
                &c,
                None,
            ))
            .unwrap()
    }

    fn pass(&mut self, ms: u64) {
        self.c.e.clock.advance(ms);
        self.c.pool.run_until_stalled();
    }

    /// Chat sends of messages so far.
    fn puts(&self) -> usize {
        message_puts(&self.c.e.world)
    }

    fn lock(&mut self) {
        self.c.pool.run_until(self.c.client.lock());
    }
}

/// Our phone's first envelope takes the one-time pre-keys here, apart
/// from the contacts'.
const PHONE_AT: usize = 20;

// ---- 1:1 calls ----

/// Facts §12.5: an offer from a contact gives a `Pending` line in the
/// envelope's commit and a ring after it; the line is read, raises the
/// chat's `last_ts` and leaves `unread` alone. Nothing is sent or cached.
#[test]
fn an_offer_rings_and_records_a_pending_line() {
    on_big_stack(an_offer_rings_and_records_a_pending_line_run);
}

fn an_offer_rings_and_records_a_pending_line_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    let before = k.c.e.backend.flushes.get();
    let ts = fresh(1);
    k.send(&a, 0, 1, &offer(77, true), ts);
    let commits = k.commits.borrow().clone();
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ringing_json(&id, "video")]);
    let added = evs
        .iter()
        .position(|e| e["type"] == "messageAdded")
        .expect("messageAdded");
    let rang = evs.iter().position(|e| e["type"] == "callRinging").unwrap();
    assert!(added < rang, "{evs:?}");
    assert!(commits[rang] > before, "the ring follows the commit");
    assert_eq!(
        evs[added]["message"]["call"],
        json!({"group": false, "video": true, "incoming": true, "status": "pending"})
    );
    let lines = k.lines(&id);
    assert_eq!(lines.len(), 1);
    let m = &lines[0];
    assert_eq!(m.id, format!("{id}.{}", server(ts)));
    assert_eq!(
        (m.ts, m.status, m.outgoing),
        (server(ts), MessageStatus::Read, false)
    );
    let line = m.call.as_ref().unwrap();
    assert_eq!((line.call_id, line.status), (77, CallStatus::Pending));
    assert!(line.video && line.incoming && !line.group && line.creator.is_none());
    let conv = k.conv(&id).unwrap();
    assert_eq!((conv.last_ts, conv.unread), (server(ts), 0));
    assert_eq!(
        k.index(&id, 77),
        Some(crate::model::CallIndexRecord::Line {
            line_id: m.id.clone(),
            ts: server(ts),
        })
    );
    // An audio offer rings as audio; in a chat deleted on the phone, its
    // line brings the chat back as a message does (R2).
    let cid = id.clone();
    k.with_store(|store| async move {
        let a = crate::accept::Acceptance {
            response: Some(crate::accept::MrrType::Accept),
            cleared: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&store, &cid, &a)
            .await
            .unwrap();
    });
    k.send(&a, 0, 2, &offer(78, false), fresh(2));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&id, "audio")]);
    let store = k.store();
    let acc =
        k.c.pool
            .run_until(crate::accept::get_acceptance(&store, &id))
            .unwrap()
            .unwrap();
    assert!(!acc.cleared, "no longer cleared");
    // Nothing went out; nothing waits in the unprocessed cache.
    assert_eq!(k.puts(), 0);
    let store = k.store();
    let cached =
        k.c.pool
            .run_until(store.list::<Vec<u8>>(crate::receive::NS_UNPROCESSED))
            .unwrap();
    assert!(cached.is_empty());
    k.lock();
}

/// Review Focus 5: offers that waited on the server over 60 s (the
/// delivery header against the envelope's server time, whole seconds) are
/// Missed and do not ring; their later hangup keeps Missed. A `Pending`
/// line's hangup in a later batch, even after a relock ended its ring,
/// turns it Missed.
#[test]
fn a_burst_after_unlock_gives_missed_lines_and_no_ring() {
    on_big_stack(a_burst_after_unlock_gives_missed_lines_and_no_ring_run);
}

fn a_burst_after_unlock_gives_missed_lines_and_no_ring_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    let old = k.envelope(&a, 0, &offer(1, false), aged(1, 61_000));
    let edge = k.envelope(&a, 0, &offer(2, false), aged(2, 60_999));
    let gone = k.envelope(&a, 0, &hangup(1, 0, None), aged(3, 61_000));
    k.push_batch(vec![(1, old), (2, edge), (3, gone)]);
    let evs = k.take();
    assert_eq!(
        ring_events(&evs),
        vec![ringing_json(&id, "audio")],
        "only the 60.999 s one"
    );
    assert_eq!(
        k.statuses(&id),
        vec![CallStatus::Missed, CallStatus::Pending]
    );
    // The hangup in a later batch: its ring ends, Missed.
    k.send(&a, 0, 4, &hangup(2, 0, None), fresh(4));
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&id)]);
    assert_eq!(
        k.statuses(&id),
        vec![CallStatus::Missed, CallStatus::Missed]
    );
    let updated = line_events(&evs);
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0]["type"], "messageUpdated");
    assert_eq!(updated[0]["message"]["call"]["status"], "missed");
    // Rings, then a relock: the ring ends, the line stays Pending; its
    // hangup after the unlock turns it Missed.
    k.send(&a, 0, 5, &offer(3, false), fresh(5));
    k.take();
    k.relock();
    assert_eq!(k.statuses(&id)[2], CallStatus::Pending);
    k.send(&a, 0, 6, &hangup(3, 0, None), fresh(6));
    let evs = k.take();
    assert!(ring_events(&evs).is_empty(), "{evs:?}");
    assert_eq!(line_events(&evs).len(), 1);
    assert_eq!(k.statuses(&id), vec![CallStatus::Missed; 3]);
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// RingRTC `handle_received_hangup` (`call_fsm.rs` L636-709) and Desktop
/// `endedReasonToEvent`: Normal → Missed; Accepted (another device) →
/// Accepted; Declined → Missed; Busy → Missed; NeedPermission is "mostly
/// like normal" → Missed; one naming our own device is ignored (the ring
/// goes on).
#[test]
fn hangups_end_the_ring_as_ringrtc_reports_them() {
    on_big_stack(hangups_end_the_ring_as_ringrtc_reports_them_run);
}

fn hangups_end_the_ring_as_ringrtc_reports_them_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    let cases: [(i32, Option<u32>, CallStatus); 5] = [
        (0, None, CallStatus::Missed),
        (1, Some(2 + 1), CallStatus::Accepted),
        (2, Some(3), CallStatus::Missed),
        (3, Some(3), CallStatus::Missed),
        (4, Some(3), CallStatus::Missed),
    ];
    let mut env = 1;
    for (n, (ty, device, want)) in cases.into_iter().enumerate() {
        let call_id = 100 + n as u64;
        k.send(&a, 0, env, &offer(call_id, false), fresh(env));
        k.send(&a, 0, env + 1, &hangup(call_id, ty, device), fresh(env + 1));
        env += 2;
        let evs = k.take();
        assert_eq!(
            ring_events(&evs),
            vec![ringing_json(&id, "audio"), ended_json(&id)],
            "type {ty}"
        );
        assert_eq!(*k.statuses(&id).last().unwrap(), want, "type {ty}");
    }
    // Declined (or any typed hangup) naming our own device: it was ours,
    // propagated back by the caller. Ignored: still ringing, Pending.
    for ty in [1, 2, 3, 4] {
        let call_id = 200 + ty as u64;
        k.send(&a, 0, env, &offer(call_id, false), fresh(env));
        k.send(
            &a,
            0,
            env + 1,
            &hangup(call_id, ty, Some(OUR_DEVICE)),
            fresh(env + 1),
        );
        env += 2;
        let evs = k.take();
        assert_eq!(
            ring_events(&evs),
            vec![ringing_json(&id, "audio")],
            "type {ty}"
        );
        assert_eq!(*k.statuses(&id).last().unwrap(), CallStatus::Pending);
    }
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// Review Focus 1: one line per call whatever the order; Desktop's final
/// status (an Accepted line never turns Missed).
#[test]
fn replays_and_reordering_keep_one_line_with_desktops_status() {
    on_big_stack(replays_and_reordering_keep_one_line_with_desktops_status_run);
}

fn replays_and_reordering_keep_one_line_with_desktops_status_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    // The offer twice: one line, one ring.
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.send(&a, 0, 2, &offer(1, false), fresh(2));
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ringing_json(&id, "audio")]);
    assert_eq!(line_events(&evs).len(), 1);
    // The hangup twice: Missed once.
    k.send(&a, 0, 3, &hangup(1, 0, None), fresh(3));
    k.send(&a, 0, 4, &hangup(1, 0, None), fresh(4));
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&id)]);
    assert_eq!(line_events(&evs).len(), 1, "{evs:?}");
    assert_eq!(k.statuses(&id), vec![CallStatus::Missed]);
    // The hangup first: ignored (no line); the late offer then rings.
    k.send(&a, 0, 5, &hangup(2, 0, None), fresh(5));
    assert!(k.take().is_empty());
    assert_eq!(k.lines(&id).len(), 1);
    k.send(&a, 0, 6, &offer(2, false), fresh(6));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&id, "audio")]);
    // Accepted elsewhere, then the caller's Normal hangup: still Accepted.
    k.send(&a, 0, 7, &hangup(2, 1, Some(3)), fresh(7));
    k.send(&a, 0, 8, &hangup(2, 0, None), fresh(8));
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&id)]);
    assert_eq!(
        k.statuses(&id),
        vec![CallStatus::Missed, CallStatus::Accepted]
    );
    // And a replayed offer for it changes nothing.
    k.send(&a, 0, 9, &offer(2, false), fresh(9));
    assert!(k.take().is_empty());
    assert_eq!(k.lines(&id).len(), 2);
    k.lock();
}

/// Review Focus 1: hostile call messages leave no line, no ring and no
/// error event.
#[test]
fn forged_call_signals_are_ignored() {
    on_big_stack(forged_call_signals_are_ignored_run);
}

fn forged_call_signals_are_ignored_run() {
    let mut k = Calls::new();
    let (a, aid) = k.contact();
    let (m, mid) = k.contact();
    let own = k.own_phone();
    let me = k.c.phone.aci.service_id_string();
    let g = crate::receive::group_identifier(&KEY);
    let gid = k.group(&[(a.aci, false), (m.aci, false)], true, |_| {});
    k.send(&a, 0, 1, &offer(5, false), fresh(1));
    k.send(&a, 0, 2, &ring(&g, 9, false), fresh(2));
    assert_eq!(ring_events(&k.take()).len(), 2);
    let quiet = |k: &mut Calls, what: &str| {
        let evs = k.take();
        assert!(evs.is_empty(), "{what}: {evs:?}");
    };
    // A hangup for the ringing call id from another contact.
    k.send(&m, 1, 3, &hangup(5, 0, None), fresh(3));
    quiet(&mut k, "another contact's hangup");
    // A ring response from someone else's ACI.
    k.send(&m, 1, 4, &response(&g, 9, 1), fresh(4));
    quiet(&mut k, "another ACI's response");
    // An offer, a hangup and a ring from our own ACI.
    k.sync_raw(&own, 5, &offer(6, false));
    k.sync_raw(&own, 6, &hangup(5, 0, None));
    k.sync_raw(&own, 7, &ring(&g, 10, false));
    quiet(&mut k, "our own ACI");
    // Call id 0.
    k.send(&m, 1, 8, &offer(0, false), fresh(8));
    k.send(&a, 0, 9, &hangup(0, 0, None), fresh(9));
    quiet(&mut k, "call id 0");
    // Another device's message.
    let mut cm = offer(7, false);
    if let Some(sp::content::Content::CallMessage(c)) = cm.content.as_mut() {
        c.destination_device_id = Some(OUR_DEVICE + 1);
    }
    k.send(&m, 1, 10, &cm, fresh(10));
    quiet(&mut k, "destination device");
    // A 1 MB and a garbage opaque payload, a 31-byte group id.
    k.send(&m, 1, 11, &opaque(vec![0x0a; 1 << 20]), fresh(11));
    k.send(&m, 1, 12, &opaque(vec![0xff, 0x01, 0x07]), fresh(12));
    k.send(&m, 1, 13, &ring(&g[..31], 11, false), fresh(13));
    quiet(&mut k, "bad opaque");
    // An era id over the bound.
    let era = "e".repeat(crate::calls::MAX_ERA_ID_BYTES + 1);
    k.send(
        &m,
        1,
        14,
        &group_call_update(KEY, &era, fresh(14)),
        fresh(14),
    );
    quiet(&mut k, "long era id");
    assert!(k.lines(&mid).is_empty());
    assert!(k.lines(&me).is_empty());
    assert_eq!(k.statuses(&aid), vec![CallStatus::Pending]);
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    // Both still ring: nothing above ended them.
    k.pass(RING_TIMEOUT_MS - 1);
    assert!(ring_events(&k.take()).is_empty());
    assert_eq!(k.puts(), 0);
    k.lock();
}

impl Calls {
    /// `content` from our own phone `own` as envelope `id` (not a sync).
    fn sync_raw(&mut self, own: &Alice, id: u64, content: &sp::Content) {
        self.send(own, PHONE_AT, id, content, fresh(id));
    }
}

// ---- Message requests, known contacts and strangers (R5, R10) ----

/// Review Focus 2 and Desktop's message-request branch (`calling.preload.ts`
/// L3463-3526): an offer in a stored chat not accepted for calls (also an
/// empty one the message rule accepts) is read raw: one Missed line dated
/// by the envelope's timestamp, whatever its opaque, no ring, nothing
/// sent; the chat stays a request. To our PNI: nothing at all.
#[test]
fn a_message_request_gets_a_missed_line_and_no_ring() {
    on_big_stack(a_message_request_gets_a_missed_line_and_no_ring_run);
}

fn a_message_request_gets_a_missed_line_and_no_ring_run() {
    let mut k = Calls::new();
    // A stored request (a message, not accepted).
    let r = k.alice();
    let rid = r.aci.service_id_string();
    k.chat(&rid, ConversationKind::Direct, T0 - 1000, false);
    assert!(!k.accepted(&rid));
    let ts = fresh(1);
    k.send(&r, 0, 1, &offer(3, true), ts);
    let evs = k.take();
    assert!(ring_events(&evs).is_empty(), "{evs:?}");
    let lines = k.lines(&rid);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0].ts, ts, "the envelope's (sent) timestamp");
    assert_eq!(lines[0].id, format!("{rid}.{ts}"));
    let line = lines[0].call.as_ref().unwrap();
    assert_eq!((line.status, line.video), (CallStatus::Missed, true));
    assert!(!k.accepted(&rid), "still a request");
    assert_eq!(k.conv(&rid).unwrap().unread, 0);
    // Raw: an offer without an opaque, with call id 0, for another device,
    // with a hangup beside it: Missed lines, and the hangup is not read.
    let mut cm = offer(0, false);
    if let Some(sp::content::Content::CallMessage(c)) = cm.content.as_mut() {
        c.offer.as_mut().unwrap().opaque = None;
        c.destination_device_id = Some(OUR_DEVICE + 1);
        c.hangup = Some(sp::call_message::Hangup {
            id: Some(3),
            r#type: Some(1),
            device_id: Some(3),
        });
    }
    k.send(&r, 0, 2, &cm, fresh(2));
    assert!(ring_events(&k.take()).is_empty());
    assert_eq!(
        k.statuses(&rid),
        vec![CallStatus::Missed, CallStatus::Missed]
    );
    // A hangup alone: RingRTC never saw these calls; the lines stay Missed.
    k.send(&r, 0, 3, &hangup(3, 1, Some(3)), fresh(3));
    assert!(k.take().is_empty());
    assert_eq!(
        k.statuses(&rid),
        vec![CallStatus::Missed, CallStatus::Missed]
    );
    // An empty stored chat that the message rule accepts: a request for
    // calls (`ignoreEmptyConvo`).
    let e = k.alice();
    let eid = e.aci.service_id_string();
    k.chat(&eid, ConversationKind::Direct, 0, false);
    assert!(k.accepted(&eid));
    k.send(&e, 1, 4, &offer(4, false), fresh(4));
    assert!(ring_events(&k.take()).is_empty());
    assert_eq!(k.statuses(&eid), vec![CallStatus::Missed]);
    assert!(!k.accepted(&eid), "a request now");
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// R10: a known contact (a system contact, or profile sharing) with no
/// stored chat rings, and the chat is stored with its title.
#[test]
fn a_known_contact_without_a_chat_rings_and_gets_the_chat() {
    on_big_stack(a_known_contact_without_a_chat_rings_and_gets_the_chat_run);
}

fn a_known_contact_without_a_chat_rings_and_gets_the_chat_run() {
    let mut k = Calls::new();
    let a = k.alice();
    let aid = a.aci.service_id_string();
    k.name(&a.aci, "Ada");
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    let evs = k.take();
    let conv = evs
        .iter()
        .find(|e| e["type"] == "conversationUpdated")
        .expect("conversationUpdated");
    assert_eq!(conv["conversation"]["id"], aid);
    assert_eq!(conv["conversation"]["title"], "Ada");
    assert_eq!(ring_events(&evs), vec![ringing_json(&aid, "audio")]);
    assert_eq!(k.statuses(&aid), vec![CallStatus::Pending]);
    assert!(k.conv(&aid).is_some());
    // Profile sharing.
    let b = k.alice();
    let bid = b.aci.service_id_string();
    let id = bid.clone();
    k.with_store(|store| async move {
        let a = crate::accept::Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&store, &id, &a)
            .await
            .unwrap();
    });
    k.send(&b, 1, 2, &offer(2, true), fresh(2));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&bid, "video")]);
    assert!(k.conv(&bid).is_some());
    k.lock();
}

/// R10: a stranger with no stored chat leaves nothing: no chat, no line,
/// no event.
#[test]
fn a_stranger_without_a_chat_leaves_nothing() {
    on_big_stack(a_stranger_without_a_chat_leaves_nothing_run);
}

fn a_stranger_without_a_chat_leaves_nothing_run() {
    let mut k = Calls::new();
    let s = k.alice();
    let sid = s.aci.service_id_string();
    k.send(&s, 0, 1, &offer(1, false), fresh(1));
    k.send(&s, 0, 2, &hangup(1, 0, None), fresh(2));
    assert!(k.take().is_empty());
    assert!(k.conv(&sid).is_none());
    assert!(k.messages(&sid).is_empty());
    assert!(k.index(&sid, 1).is_none());
    k.lock();
}

// ---- Groups ----

/// R10: a group with its record and state but no stored chat rings and
/// gets its chat; without the group record nothing comes of a ring.
#[test]
fn a_group_ring_needs_the_group_record() {
    on_big_stack(a_group_ring_needs_the_group_record_run);
}

fn a_group_ring_needs_the_group_record_run() {
    let mut k = Calls::new();
    let a = k.alice();
    let g = crate::receive::group_identifier(&KEY);
    // No group record: nothing.
    k.send(&a, 0, 1, &ring(&g, 1, false), fresh(1));
    assert!(k.take().is_empty());
    // The record and state, no chat; accepted (profile sharing, as the
    // phone whitelists a group).
    let gid = k.group(&[(a.aci, false)], false, |_| {});
    let id = gid.clone();
    k.with_store(|store| async move {
        let a = crate::accept::Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&store, &id, &a)
            .await
            .unwrap();
    });
    assert!(k.conv(&gid).is_none());
    k.send(&a, 0, 2, &ring(&g, 2, false), fresh(2));
    let evs = k.take();
    assert!(
        evs.iter()
            .any(|e| e["type"] == "conversationUpdated" && e["conversation"]["id"] == gid)
    );
    assert_eq!(ring_events(&evs).len(), 1);
    assert!(k.conv(&gid).is_some());
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    k.lock();
}

/// Review Focus 3: a blocked caller or group leaves nothing; a block in a
/// later envelope of the same batch, in a later batch or by a storage
/// sync ends the ring at once and leaves the line.
#[test]
fn blocked_callers_leave_nothing_and_a_block_ends_their_ring() {
    on_big_stack(blocked_callers_leave_nothing_and_a_block_ends_their_ring_run);
}

/// A Blocked sync naming `acis` and the groups `groups` (identifiers).
fn blocked_sync(acis: &[Aci], groups: &[[u8; 32]]) -> sp::sync_message::Content {
    use sp::sync_message::blocked::{BlockedAci, BlockedGroup};
    sp::sync_message::Content::Blocked(sp::sync_message::Blocked {
        blocked_acis: acis
            .iter()
            .map(|a| BlockedAci {
                aci_binary: Some(a.service_id_binary()),
                timestamp: Some(T0),
            })
            .collect(),
        blocked_groups: groups
            .iter()
            .map(|g| BlockedGroup {
                group_id: Some(g.to_vec()),
                timestamp: Some(T0),
            })
            .collect(),
        ..Default::default()
    })
}

fn blocked_callers_leave_nothing_and_a_block_ends_their_ring_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let (b, bid) = k.contact();
    let g = crate::receive::group_identifier(&KEY);
    let gid = k.group(&[(a.aci, false), (b.aci, false)], true, |_| {});
    // A blocked sender: nothing, in the 1:1 chat or the group.
    k.sync(&own, 1, blocked_sync(&[a.aci], &[]));
    k.take();
    k.send(&a, 0, 2, &offer(1, false), fresh(2));
    k.send(&a, 0, 3, &ring(&g, 1, false), fresh(3));
    assert!(k.take().is_empty());
    assert!(k.lines(&aid).is_empty() && k.lines(&gid).is_empty());
    // A blocked group: nothing from anyone in it; Bob's own chat rings.
    k.sync(&own, 4, blocked_sync(&[], &[g]));
    k.take();
    k.send(&b, 1, 5, &ring(&g, 2, false), fresh(5));
    assert!(k.take().is_empty());
    assert!(k.lines(&gid).is_empty());
    k.send(&b, 1, 50, &offer(50, false), fresh(50));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&bid, "audio")]);
    k.send(&b, 1, 51, &hangup(50, 0, None), fresh(51));
    assert_eq!(ring_events(&k.take()), vec![ended_json(&bid)]);
    // Unblock all; Bob's offer, then his block in the same batch: the ring
    // ends at once, the line stays Pending.
    k.sync(&own, 6, blocked_sync(&[], &[]));
    k.take();
    let offer_env = k.envelope(&b, 1, &offer(3, false), fresh(7));
    let block_env = k.sync_envelope(&own, 8, blocked_sync(&[b.aci], &[]));
    k.push_batch(vec![(7, offer_env), (8, block_env)]);
    assert_eq!(
        ring_events(&k.take()),
        vec![ringing_json(&bid, "audio"), ended_json(&bid)]
    );
    assert_eq!(k.status_of(&bid, 3), Some(CallStatus::Pending));
    // A group ring, then the group's block in a later batch.
    k.sync(&own, 9, blocked_sync(&[], &[]));
    k.take();
    k.send(&b, 1, 10, &ring(&g, 3, false), fresh(10));
    assert_eq!(ring_events(&k.take()).len(), 1);
    k.sync(&own, 11, blocked_sync(&[], &[g]));
    assert_eq!(ring_events(&k.take()), vec![ended_json(&gid)]);
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    // Ended for good: the timeout finds nothing.
    k.pass(GROUP_RING_TIMEOUT_MS);
    assert!(ring_events(&k.take()).is_empty());
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    // A group on the block list whose chat is still accepted (a block list
    // written apart from the acceptance record): still nothing (Desktop
    // checks `isBlocked` first, L3717-3720).
    k.sync(&own, 12, blocked_sync(&[], &[]));
    k.chat(&gid, ConversationKind::Group, T0 - 1000, true);
    k.with_store(|store| async move {
        let mut b = crate::accept::load_blocked(&store).await.unwrap();
        b.block_group(g, Some(T0));
        crate::accept::store_blocked(&store, &b).await.unwrap();
    });
    k.take();
    k.send(&b, 1, 13, &ring(&g, 4, false), fresh(13));
    assert!(k.take().is_empty());
    assert_eq!(k.lines(&gid).len(), 1);
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// A contact blocked by a storage sync: its ring ends after the sync's
/// commit (as its typers do).
#[test]
fn a_storage_sync_block_ends_that_callers_ring() {
    on_big_stack(a_storage_sync_block_ends_that_callers_ring_run);
}

fn a_storage_sync_block_ends_that_callers_ring_run() {
    use super::storage::{MASTER, Rec, fetch_latest, publish};
    let c = offline();
    c.e.world.storage.on.set(true);
    publish(
        &c.e.world,
        &MASTER,
        3,
        &[Rec::Account {
            typing: false,
            pins: vec![],
        }],
    );
    let (tx, _) = mpsc::unbounded();
    let mut k = Calls {
        c,
        tx,
        commits: Rc::default(),
    };
    k.connect();
    k.c.sync();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&aid, "audio")]);
    publish(
        &k.c.e.world,
        &MASTER,
        4,
        &[
            Rec::Account {
                typing: false,
                pins: vec![],
            },
            Rec::Contact {
                aci: a.aci,
                blocked: true,
                whitelisted: true,
                hidden: false,
                blocked_at: T0,
            },
        ],
    );
    k.sync(&own, 2, fetch_latest());
    k.c.sync();
    assert!(k.c.blocked().sender_blocked(&a.aci, None), "stored");
    assert_eq!(ring_events(&k.take()), vec![ended_json(&aid)], "at once");
    assert_eq!(k.statuses(&aid), vec![CallStatus::Pending]);
    k.lock();
}

impl Calls {
    /// The envelope of [`Self::sync`], not pushed.
    fn sync_envelope(
        &mut self,
        own: &Alice,
        id: u64,
        content: sp::sync_message::Content,
    ) -> Vec<u8> {
        let c = sp::Content {
            content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
                content: Some(content),
                ..Default::default()
            })),
            ..Default::default()
        };
        self.envelope(own, PHONE_AT, &c, fresh(id))
    }
}

/// Review Focus 4 (Desktop `#handleGroupCallRingUpdate` L3680-3824):
/// a ring rings once with the ringer's and the first two others' names;
/// the ringer's cancel, our own device's response or the 60 s timeout end
/// it; another ACI's response is ignored; Desktop's group checks leave
/// nothing.
#[test]
fn group_rings_ring_once_and_end_by_cancel_response_or_timeout() {
    on_big_stack(group_rings_ring_once_and_end_by_cancel_response_or_timeout_run);
}

fn group_rings_ring_once_and_end_by_cancel_response_or_timeout_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let a = k.alice();
    let b = k.alice();
    let c = k.alice();
    let d = k.alice();
    k.name(&a.aci, "Ada");
    k.name(&b.aci, "Bea");
    k.name(&c.aci, "Cy");
    let g = crate::receive::group_identifier(&KEY);
    let members = [
        (b.aci, false),
        (a.aci, false),
        (c.aci, false),
        (d.aci, false),
    ];
    let gid = k.group(&members, true, |_| {});
    let aid = a.aci.service_id_string();
    // A ring: Ringing line (creator Ada), the bar's names.
    k.send(&a, 0, 1, &ring(&g, 1, false), fresh(1));
    let evs = k.take();
    let ring_json = json!({"type": "callRinging", "convId": gid,
        "ring": {"kind": "group", "ringerName": "Ada", "others": ["Bea", "Cy"], "othersCount": 3}});
    assert_eq!(ring_events(&evs), vec![ring_json.clone()]);
    let lines = k.lines(&gid);
    let line = lines[0].call.as_ref().unwrap();
    assert_eq!(line.status, CallStatus::Ringing);
    assert!(line.group && line.video && line.incoming);
    assert_eq!(line.creator.as_deref(), Some(aid.as_str()));
    assert_eq!(line.call_id, 1);
    // The same ring again while it rings: no second bar, the line as it
    // is (only its call-history time moves, and the chat with it).
    k.send(&a, 0, 2, &ring(&g, 1, false), fresh(2));
    let evs = k.take();
    assert!(ring_events(&evs).is_empty(), "{evs:?}");
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    // Another ACI's response: ignored.
    k.send(&b, 1, 3, &response(&g, 1, 1), fresh(3));
    assert!(k.take().is_empty());
    // The ringer's cancel: ended, Missed.
    k.send(&a, 0, 4, &ring(&g, 1, true), fresh(4));
    assert_eq!(ring_events(&k.take()), vec![ended_json(&gid)]);
    assert_eq!(k.statuses(&gid), vec![CallStatus::Missed]);
    // Our own device accepts: ended; the line stays Ringing (RingRTC names
    // us as the ringer, L2068-2082, so Desktop's "ringerId must be same"
    // throws and the line is left, CD L673-678, L1090-1097).
    k.send(&a, 0, 5, &ring(&g, 2, false), fresh(5));
    k.take();
    k.sync_raw(&own, 6, &response(&g, 2, 1));
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&gid)]);
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    assert_eq!(k.status_of(&gid, 2), Some(CallStatus::Ringing));
    // Our own device declines (busy alike): ended, the line stays too.
    k.send(&a, 0, 7, &ring(&g, 3, false), fresh(7));
    k.take();
    k.sync_raw(&own, 8, &response(&g, 3, 2));
    assert_eq!(ring_events(&k.take()), vec![ended_json(&gid)]);
    assert_eq!(k.status_of(&gid, 3), Some(CallStatus::Ringing));
    // The 60 s timeout (fake clock): Missed, ended.
    k.send(&a, 0, 9, &ring(&g, 4, false), fresh(9));
    k.take();
    k.pass(GROUP_RING_TIMEOUT_MS - 1);
    assert!(ring_events(&k.take()).is_empty());
    k.pass(1);
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&gid)]);
    assert_eq!(line_events(&evs).len(), 1);
    assert_eq!(k.status_of(&gid, 4), Some(CallStatus::Missed));
    let before = k.lines(&gid).len();
    // Desktop's checks: each leaves nothing.
    type Edit = fn(&mut crate::model::StoredGroupState, Aci);
    let checks: [(&str, Edit); 5] = [
        ("not a member", |s, a| s.members.retain(|(m, _)| *m != a)),
        ("we left", |s, _| {
            s.our_status = crate::groups::state::MembershipStatus::NotMember
        }),
        ("terminated", |s, _| s.terminated = true),
        ("announcements, no admin", |s, _| {
            s.announcements_only = true
        }),
        ("pending", |s, _| {
            s.our_status = crate::groups::state::MembershipStatus::Pending
        }),
    ];
    let mut env = 10;
    for (what, edit) in checks {
        let ringer = a.aci;
        k.group(&members, true, |s| edit(s, ringer));
        k.send(&a, 0, env, &ring(&g, 100 + env as i64, false), fresh(env));
        env += 1;
        assert!(k.take().is_empty(), "{what}");
    }
    // An admin rings in an announcement-only group.
    let admins = [
        (b.aci, false),
        (a.aci, true),
        (c.aci, false),
        (d.aci, false),
    ];
    k.group(&admins, true, |s| s.announcements_only = true);
    k.send(&a, 0, env, &ring(&g, 200, false), fresh(env));
    env += 1;
    assert_eq!(ring_events(&k.take()).len(), 1);
    // Not accepted (a request: no response, no trusted adder).
    k.group(&members, true, |_| {});
    let gid3 = gid.clone();
    k.with_store(|store| async move {
        crate::accept::put_acceptance(&store, &gid3, &crate::accept::Acceptance::default())
            .await
            .unwrap();
    });
    k.send(&a, 0, env, &ring(&g, 300, false), fresh(env));
    assert!(ring_events(&k.take()).is_empty(), "unaccepted");
    assert_eq!(k.lines(&gid).len(), before + 1, "only the admin's ring");
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// Review Focus 4 (Desktop `wasGroupCallRingPreviouslyCanceled`, L3757-3814):
/// a ring whose id was cancelled before (here by an expired ring) records a
/// "started" line and never rings.
#[test]
fn a_cancelled_ring_id_records_a_started_line_and_never_rings() {
    on_big_stack(a_cancelled_ring_id_records_a_started_line_and_never_rings_run);
}

fn a_cancelled_ring_id_records_a_started_line_and_never_rings_run() {
    let mut k = Calls::new();
    let a = k.alice();
    let own = k.own_phone();
    let g = crate::receive::group_identifier(&KEY);
    let gid = k.group(&[(a.aci, false)], true, |_| {});
    let started = |k: &mut Calls, evs: &[Value], call_id: u64| {
        assert!(ring_events(evs).is_empty(), "{evs:?}");
        let lines = line_events(evs);
        assert_eq!(lines.len(), 1, "{evs:?}");
        assert_eq!(lines[0]["message"]["call"]["status"], "started");
        assert_eq!(
            k.status_of(&gid, call_id),
            Some(CallStatus::GenericGroupCall)
        );
    };
    // The ringer's cancel before its ring: a Missed line, the id noted;
    // the ring then does not ring, its line turns "started" (Desktop's
    // `LocalCallEvent.Started`, `transitionGroupCallStatus`).
    k.send(&a, 0, 1, &ring(&g, 7, true), fresh(1));
    assert!(ring_events(&k.take()).is_empty());
    assert_eq!(k.statuses(&gid), vec![CallStatus::Missed]);
    k.send(&a, 0, 2, &ring(&g, 7, false), fresh(2));
    let evs = k.take();
    started(&mut k, &evs, 7);
    // An expired ring (RingRTC `ExpiredRequest`): Missed and noted; the
    // same id fresh again does not ring.
    k.send(&a, 0, 3, &ring(&g, 8, false), aged(3, 61_000));
    assert!(ring_events(&k.take()).is_empty());
    assert_eq!(k.status_of(&gid, 8), Some(CallStatus::Missed));
    k.send(&a, 0, 4, &ring(&g, 8, false), fresh(4));
    let evs = k.take();
    started(&mut k, &evs, 8);
    // Our own device's accept with no line yet: Desktop's outgoing
    // "started" line with us as the ringer (CS L3797-3810, CD L509-520),
    // the id noted. Ada's ring for it then neither rings nor changes that
    // line (its ringer is not ours).
    let me = k.c.phone.aci.service_id_string();
    k.sync_raw(&own, 5, &response(&g, 9, 1));
    let evs = k.take();
    assert!(ring_events(&evs).is_empty());
    let lines = line_events(&evs);
    assert_eq!(lines.len(), 1, "{evs:?}");
    assert_eq!(
        lines[0]["message"]["call"],
        json!({"group": true, "video": true, "incoming": false, "status": "started"})
    );
    let m = k
        .lines(&gid)
        .into_iter()
        .find(|m| m.call.as_ref().unwrap().call_id == 9)
        .unwrap();
    assert_eq!(m.sender, me);
    assert!(m.id.starts_with(&format!("{me}.")));
    let line = m.call.clone().unwrap();
    assert!(!line.incoming && line.creator.is_none());
    k.send(&a, 0, 6, &ring(&g, 9, false), fresh(6));
    let evs = k.take();
    assert!(evs.is_empty(), "{evs:?}");
    assert_eq!(k.lines(&gid).len(), 3);
    assert_eq!(k.status_of(&gid, 9), Some(CallStatus::GenericGroupCall));
    // Our own device's decline with no line: an outgoing Missed line.
    k.sync_raw(&own, 7, &response(&g, 10, 2));
    let line = k
        .lines(&gid)
        .into_iter()
        .find_map(|m| m.call.filter(|c| c.call_id == 10))
        .unwrap();
    assert_eq!((line.status, line.incoming), (CallStatus::Missed, false));
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// Desktop `handleGroupCallUpdateMessage` (L842-903) and
/// `updateLocalHistoryFromGroupCallUpdateMessage` (CD L1719-1793): a
/// "started" line once, with no creator, never a stored message; a later
/// timestamp changes nothing, an earlier one moves the call-history
/// timestamp only; an unaccepted group gets none.
#[test]
fn group_call_update_creates_a_started_line_once() {
    on_big_stack(group_call_update_creates_a_started_line_once_run);
}

fn group_call_update_creates_a_started_line_once_run() {
    let mut k = Calls::new();
    let a = k.alice();
    let gid = k.group(&[(a.aci, false)], true, |_| {});
    let aid = a.aci.service_id_string();
    let era = "0123456789abcdef";
    let call_id = crate::calls::call_id_from_era(era).unwrap();
    let ts = fresh(1);
    k.send(&a, 0, 1, &group_call_update(KEY, era, ts), ts);
    let evs = k.take();
    assert!(ring_events(&evs).is_empty());
    let msgs = k.messages(&gid);
    assert_eq!(msgs.len(), 1, "the line only, never the message");
    let m = &msgs[0];
    assert_eq!(
        (m.id.clone(), m.ts, m.body.as_str()),
        (format!("{aid}.{ts}"), ts, "")
    );
    let line = m.call.as_ref().unwrap();
    assert_eq!(line.status, CallStatus::GenericGroupCall);
    assert!(line.group && line.incoming && line.creator.is_none());
    assert_eq!(line.call_id, call_id);
    let idx_ts = |k: &mut Calls| match k.index(&gid, call_id) {
        Some(crate::model::CallIndexRecord::Line { ts, .. }) => ts,
        _ => panic!("no entry"),
    };
    assert_eq!(idx_ts(&mut k), ts);
    // A later one: nothing.
    k.send(&a, 0, 2, &group_call_update(KEY, era, ts + 50), ts + 50);
    assert!(k.take().is_empty());
    assert_eq!(idx_ts(&mut k), ts);
    // An earlier one: the call-history timestamp moves, the line stays.
    k.send(&a, 0, 3, &group_call_update(KEY, era, ts - 50), ts - 50);
    assert!(k.take().is_empty());
    assert_eq!(idx_ts(&mut k), ts - 50);
    let msgs = k.messages(&gid);
    assert_eq!(
        (msgs.len(), msgs[0].id.clone(), msgs[0].ts),
        (1, m.id.clone(), ts)
    );
    // Unaccepted: none for a new call.
    let id = gid.clone();
    k.with_store(|store| async move {
        crate::accept::put_acceptance(&store, &id, &crate::accept::Acceptance::default())
            .await
            .unwrap();
    });
    k.send(
        &a,
        0,
        4,
        &group_call_update(KEY, "another era", fresh(4)),
        fresh(4),
    );
    assert!(k.take().is_empty());
    assert_eq!(k.messages(&gid).len(), 1);
    k.lock();
}

// ---- Typers, timeouts, lock ----

/// A call line has no source: a typer's dots stay (Desktop
/// `saveCallHistory`, conv L1606-1624).
#[test]
fn call_lines_clear_no_typer() {
    on_big_stack(call_lines_clear_no_typer_run);
}

fn call_lines_clear_no_typer_run() {
    let mut k = Calls::new();
    let store = k.store();
    k.c.pool.run_until(async {
        crate::storage_service::typing::store_typing(&store, true)
            .await
            .unwrap();
        store.flush().await.unwrap();
    });
    let (a, aid) = k.contact();
    let started = sp::Content {
        content: Some(sp::content::Content::TypingMessage(sp::TypingMessage {
            timestamp: Some(fresh(1)),
            action: Some(0),
            group_id: None,
        })),
        ..Default::default()
    };
    let typing_env = k.envelope(&a, 0, &started, fresh(1));
    let missed = k.envelope(&a, 0, &offer(1, false), aged(2, 61_000));
    k.push_batch(vec![(1, typing_env), (2, missed)]);
    let evs = k.take();
    let typing: Vec<&Value> = evs.iter().filter(|e| e["type"] == "typing").collect();
    assert_eq!(
        typing,
        vec![&json!({"type": "typing", "convId": aid, "sender": aid, "on": true})]
    );
    assert_eq!(k.statuses(&aid), vec![CallStatus::Missed]);
    // A text from the typer still clears it.
    k.send(&a, 0, 3, &text("hi", fresh(3)), fresh(3));
    let evs = k.take();
    assert!(
        evs.iter()
            .any(|e| e["type"] == "typing" && e["on"] == false)
    );
    k.lock();
}

/// RingRTC `TIME_OUT_PERIOD`: a 1:1 ring ends Missed after 60 s on the
/// fake clock, its line written and committed before `callRingEnded`.
#[test]
fn a_direct_ring_times_out_after_sixty_seconds() {
    on_big_stack(a_direct_ring_times_out_after_sixty_seconds_run);
}

fn a_direct_ring_times_out_after_sixty_seconds_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    k.send(&a, 0, 1, &offer(1, true), fresh(1));
    k.take();
    k.pass(RING_TIMEOUT_MS - 1);
    assert!(k.take().is_empty());
    let before = k.c.e.backend.flushes.get();
    k.pass(1);
    let commits = k.commits.borrow().clone();
    let evs = k.take();
    let kinds: Vec<&str> = evs.iter().map(|e| e["type"].as_str().unwrap()).collect();
    assert_eq!(
        kinds,
        vec!["messageUpdated", "conversationUpdated", "callRingEnded"]
    );
    assert!(commits[0] > before, "after the commit");
    assert_eq!(evs[0]["message"]["call"]["status"], "missed");
    assert_eq!(k.statuses(&id), vec![CallStatus::Missed]);
    // Once.
    k.pass(RING_TIMEOUT_MS);
    assert!(k.take().is_empty());
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// Review Focus 5: a lock while ringing ends every ring, the lines stay
/// as they are, and nothing is sent.
#[test]
fn lock_drops_rings_and_keeps_lines() {
    on_big_stack(lock_drops_rings_and_keeps_lines_run);
}

fn lock_drops_rings_and_keeps_lines_run() {
    let mut k = Calls::new();
    let (a, aid) = k.contact();
    let b = k.alice();
    let g = crate::receive::group_identifier(&KEY);
    let gid = k.group(&[(a.aci, false), (b.aci, false)], true, |_| {});
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.send(&b, 1, 2, &ring(&g, 1, false), fresh(2));
    assert_eq!(ring_events(&k.take()).len(), 2);
    k.lock();
    let evs = k.take();
    let mut ended = ring_events(&evs);
    ended.sort_by_key(|e| e["convId"].as_str().unwrap().to_owned());
    let mut want = vec![ended_json(&aid), ended_json(&gid)];
    want.sort_by_key(|e| e["convId"].as_str().unwrap().to_owned());
    assert_eq!(ended, want);
    assert!(line_events(&evs).is_empty());
    assert_eq!(k.puts(), 0);
    k.c.relock_and_connect();
    assert_eq!(k.statuses(&aid), vec![CallStatus::Pending]);
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    k.lock();
}

/// Final review M2: a reconnect is not the end of the session. As on
/// Desktop (RingRTC's ring is independent of the chat websocket), the
/// rings survive it: no `callRingEnded`, the timeout still runs from the
/// offer, and a Decline after it still finds the ring.
#[test]
fn a_reconnect_keeps_the_ring() {
    on_big_stack(a_reconnect_keeps_the_ring_run);
}

fn a_reconnect_keeps_the_ring_run() {
    let mut k = Calls::new();
    let (a, aid) = k.contact();
    let (b, bid) = k.contact();
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.send(&b, 1, 2, &offer(2, false), fresh(2));
    assert_eq!(ring_events(&k.take()).len(), 2);
    k.reconnect();
    assert!(ring_events(&k.take()).is_empty(), "rings kept");
    // The Decline still finds a's ring after the reconnect.
    k.c.pool.run_until(k.c.client.decline_call(&aid)).unwrap();
    assert_eq!(ring_events(&k.take()), vec![ended_json(&aid)]);
    // b's ring still times out 60 s after it began (1 s passed).
    k.pass(RING_TIMEOUT_MS - 1000 - 1);
    assert!(ring_events(&k.take()).is_empty());
    k.pass(1);
    assert_eq!(ring_events(&k.take()), vec![ended_json(&bid)]);
    assert_eq!(k.statuses(&bid), vec![CallStatus::Missed]);
    k.lock();
}

/// Final re-review NB1: a chat shows its newest ring, so when an older
/// ring of it ends (a hangup) nothing is emitted: the chat's ring did not
/// change, and a repeated `CallRinging` would bring back a card the user
/// dismissed on phone. The newest ending shows the next one or ends.
#[test]
fn an_older_rings_hangup_leaves_the_chats_ring_as_it_is() {
    on_big_stack(an_older_rings_hangup_leaves_the_chats_ring_as_it_is_run);
}

fn an_older_rings_hangup_leaves_the_chats_ring_as_it_is_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.send(&a, 0, 2, &offer(2, false), fresh(2));
    k.send(&a, 0, 3, &offer(3, false), fresh(3));
    assert_eq!(ring_events(&k.take()).len(), 3);
    // The oldest and then the middle one hang up: call 3 still shows.
    k.send(&a, 0, 4, &hangup(1, 0, None), fresh(4));
    let evs = k.take();
    assert!(ring_events(&evs).is_empty(), "{evs:?}");
    assert_eq!(k.status_of(&id, 1), Some(CallStatus::Missed));
    k.send(&a, 0, 5, &hangup(2, 0, None), fresh(5));
    assert!(ring_events(&k.take()).is_empty());
    // A new ring, then the newest hangs up: the chat shows call 3 again.
    k.send(&a, 0, 6, &offer(4, false), fresh(6));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&id, "audio")]);
    k.send(&a, 0, 7, &hangup(4, 0, None), fresh(7));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&id, "audio")]);
    // The last one: ended.
    k.send(&a, 0, 8, &hangup(3, 0, None), fresh(8));
    assert_eq!(ring_events(&k.take()), vec![ended_json(&id)]);
    k.lock();
}

/// NB1 on the timeout path: the older ring times out first (it began
/// first); its line goes Missed and the chat's ring is left as it is.
/// Two rings of a chat due at once end it once.
#[test]
fn an_older_rings_timeout_leaves_the_chats_ring_as_it_is() {
    on_big_stack(an_older_rings_timeout_leaves_the_chats_ring_as_it_is_run);
}

fn an_older_rings_timeout_leaves_the_chats_ring_as_it_is_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.take();
    k.pass(1000);
    k.send(&a, 0, 2, &offer(2, false), fresh(2));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&id, "audio")]);
    k.pass(RING_TIMEOUT_MS - 1000);
    let evs = k.take();
    assert!(ring_events(&evs).is_empty(), "{evs:?}");
    assert_eq!(line_events(&evs).len(), 1);
    assert_eq!(k.status_of(&id, 1), Some(CallStatus::Missed));
    assert_eq!(k.status_of(&id, 2), Some(CallStatus::Pending));
    k.pass(1000);
    assert_eq!(ring_events(&k.take()), vec![ended_json(&id)]);
    assert_eq!(k.status_of(&id, 2), Some(CallStatus::Missed));
    // Two rings due together: both lines Missed, one end.
    k.send(&a, 0, 3, &offer(3, false), fresh(3));
    k.send(&a, 0, 4, &offer(4, false), fresh(4));
    k.take();
    k.pass(RING_TIMEOUT_MS);
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&id)]);
    assert_eq!(line_events(&evs).len(), 2);
    k.lock();
}

/// NB1 leaves Decline as it was: it takes the chat's newest ring, so the
/// chat shows its older one (a real change: the bar's Decline comes back
/// for it, M3), and that one still times out.
#[test]
fn a_decline_shows_the_chats_older_ring() {
    on_big_stack(a_decline_shows_the_chats_older_ring_run);
}

fn a_decline_shows_the_chats_older_ring_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.send(&a, 0, 2, &offer(2, false), fresh(2));
    k.take();
    k.c.pool.run_until(k.c.client.decline_call(&id)).unwrap();
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&id, "audio")]);
    assert_eq!(k.status_of(&id, 2), Some(CallStatus::Declined));
    assert_eq!(k.status_of(&id, 1), Some(CallStatus::Pending));
    k.pass(RING_TIMEOUT_MS);
    assert_eq!(ring_events(&k.take()), vec![ended_json(&id)]);
    assert_eq!(k.status_of(&id, 1), Some(CallStatus::Missed));
    k.lock();
}

// ---- Call lines are never targets (plan R4; Task 2 review) ----

fn group_data(key: [u8; 32], ts: u64, f: impl FnOnce(&mut sp::DataMessage)) -> sp::Content {
    let mut dm = sp::DataMessage {
        timestamp: Some(ts),
        group_v2: group_ctx(key),
        ..Default::default()
    };
    f(&mut dm);
    sp::Content {
        content: Some(sp::content::Content::DataMessage(dm)),
        ..Default::default()
    }
}

/// A hostile group member aims at the line its own `groupCallUpdate`
/// made (its id is the member's sent timestamp) with a reaction, an edit,
/// a delete for everyone and a quote; a contact sends delivery and read
/// receipts for an outgoing line; our phone a read sync for the line.
/// Each is skipped without an error, a failed write or a redelivery: the
/// envelope is acked and the line stays as it was.
#[test]
fn call_lines_are_never_targets() {
    on_big_stack(call_lines_are_never_targets_run);
}

fn call_lines_are_never_targets_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (b, _bid) = k.contact();
    let m = k.alice();
    let mid = m.aci.service_id_string();
    let gid = k.group(&[(m.aci, false), (b.aci, false)], true, |_| {});
    let t = fresh(1);
    k.send(&m, 0, 1, &group_call_update(KEY, "0123456789abcdef", t), t);
    k.take();
    let line_id = format!("{mid}.{t}");
    let before = k.messages(&gid);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].id, line_id);
    // A reaction to it.
    let reaction = group_data(KEY, fresh(2), |dm| {
        dm.reaction = Some(sp::data_message::Reaction {
            emoji: Some("\u{1f44d}".into()),
            remove: Some(false),
            target_author_aci: Some(mid.clone()),
            target_sent_timestamp: Some(t),
            ..Default::default()
        });
    });
    // An edit of it.
    let edit = sp::Content {
        content: Some(sp::content::Content::EditMessage(sp::EditMessage {
            target_sent_timestamp: Some(t),
            data_message: Some(sp::DataMessage {
                body: Some("edited".into()),
                timestamp: Some(fresh(3)),
                group_v2: group_ctx(KEY),
                ..Default::default()
            }),
        })),
        ..Default::default()
    };
    // A delete for everyone of it.
    let delete = group_data(KEY, fresh(4), |dm| {
        dm.delete = Some(sp::data_message::Delete {
            target_sent_timestamp: Some(t),
        });
    });
    // A reply quoting it.
    let quote = group_data(KEY, fresh(5), |dm| {
        dm.body = Some("re".into());
        dm.quote = Some(sp::data_message::Quote {
            id: Some(t),
            author_aci: Some(mid.clone()),
            text: Some("forged".into()),
            ..Default::default()
        });
    });
    k.send(&m, 0, 2, &reaction, fresh(2));
    k.send(&m, 0, 3, &edit, fresh(3));
    k.send(&m, 0, 4, &delete, fresh(4));
    k.send(&m, 0, 5, &quote, fresh(5));
    let evs = k.take();
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    for e in &evs {
        assert_ne!(e["type"], "decryptionError", "{evs:?}");
        assert_ne!(e["type"], "reactionNotify", "{evs:?}");
        assert_ne!(e["message"]["id"], line_id, "{evs:?}");
    }
    let after = k.messages(&gid);
    assert_eq!(after[0], before[0], "the line is untouched");
    let reply = after
        .iter()
        .find(|x| x.body == "re")
        .expect("the reply is stored");
    let q = reply.quote.as_ref().expect("its quote");
    assert!(q.referenced_not_found, "never matched with the line");
    assert!(q.text.is_empty() || q.text == "forged");
    // Receipts and a read sync for a genuinely outgoing line of ours (we
    // are its ringer: our own device declined a ring we had no line for,
    // so Desktop's outgoing Missed line is written, CS L3797-3810).
    let me = k.c.phone.aci.service_id_string();
    let g = crate::receive::group_identifier(&KEY);
    let rts = fresh(6);
    k.sync_raw(&own, 6, &response(&g, 77, 2));
    k.take();
    let ts = server(rts);
    let ours = k
        .messages(&gid)
        .into_iter()
        .find(|x| x.call.as_ref().is_some_and(|c| c.call_id == 77))
        .expect("our outgoing line");
    assert_eq!(
        (ours.sender.clone(), ours.id.clone()),
        (me.clone(), format!("{me}.{ts}"))
    );
    assert!(!ours.call.as_ref().unwrap().incoming);
    let receipt = |ty: sp::receipt_message::Type| sp::Content {
        content: Some(sp::content::Content::ReceiptMessage(sp::ReceiptMessage {
            r#type: Some(ty as i32),
            timestamp: vec![ts],
        })),
        ..Default::default()
    };
    k.send(
        &b,
        1,
        7,
        &receipt(sp::receipt_message::Type::Delivery),
        fresh(7),
    );
    k.send(
        &b,
        1,
        8,
        &receipt(sp::receipt_message::Type::Read),
        fresh(8),
    );
    // A read sync for the group line, and one for our line.
    let read = |sender: &str, ts: u64| sp::sync_message::Read {
        sender_aci: Some(sender.to_owned()),
        timestamp: Some(ts),
        ..Default::default()
    };
    let sync = sp::Content {
        content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
            read: vec![read(&mid, t), read(&me, ts)],
            ..Default::default()
        })),
        ..Default::default()
    };
    k.send(&own, PHONE_AT, 9, &sync, fresh(9));
    let evs = k.take();
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    assert!(
        !evs.iter().any(|e| e["type"] == "decryptionError"),
        "{evs:?}"
    );
    assert_eq!(k.messages(&gid)[0], before[0]);
    let mine = k
        .messages(&gid)
        .into_iter()
        .find(|x| x.id == ours.id)
        .unwrap();
    assert_eq!(mine, ours, "no receipt or read sync changed it");
    assert_eq!(k.puts(), 0, "no receipt or sync went out");
    k.lock();
}

/// A chat wiped on the phone (signal-facts 7.3) forgets its calls: the
/// lines and their index entries go, so a later hangup finds nothing.
#[test]
fn wiping_a_chat_forgets_its_calls() {
    on_big_stack(wiping_a_chat_forgets_its_calls_run);
}

fn wiping_a_chat_forgets_its_calls_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let (b, bid) = k.contact();
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.send(&b, 1, 2, &offer(2, false), fresh(2));
    k.take();
    assert!(k.index(&aid, 1).is_some());
    use sp::sync_message::message_request_response::Type;
    k.sync(
        &own,
        3,
        sp::sync_message::Content::MessageRequestResponse(
            sp::sync_message::MessageRequestResponse {
                thread_aci: Some(aid.clone()),
                r#type: Some(Type::Delete as i32),
                ..Default::default()
            },
        ),
    );
    k.take();
    assert!(k.lines(&aid).is_empty());
    assert!(k.index(&aid, 1).is_none(), "its index entry went");
    assert!(k.index(&bid, 2).is_some(), "another chat's stays");
    k.send(&a, 0, 4, &hangup(1, 0, None), fresh(4));
    let evs = k.take();
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    k.lock();
}

/// Plan R6: a new line takes its chat's timer, started at its creation
/// (server time); a group chat stored only now takes the group's.
#[test]
fn call_lines_take_the_chats_timer() {
    on_big_stack(call_lines_take_the_chats_timer_run);
}

fn call_lines_take_the_chats_timer_run() {
    let mut k = Calls::new();
    let (a, aid) = k.contact();
    let id = aid.clone();
    k.with_store(|store| async move {
        let mut c = crate::receive::get_conversation(&store, &id)
            .await
            .unwrap()
            .unwrap();
        c.expire_timer_s = Some(300);
        crate::receive::put_conversation(&store, &c).await.unwrap();
    });
    let ts = fresh(1);
    k.send(&a, 0, 1, &offer(1, false), ts);
    let m = &k.lines(&aid)[0];
    assert_eq!(m.expires_in_ms, Some(300_000));
    assert_eq!(m.expires_at, Some(server(ts) + 300_000));
    // A group with a timer and no stored chat, accepted by profile
    // sharing.
    let gid = k.group(&[(a.aci, false)], false, |s| s.timer_secs = Some(60));
    let id = gid.clone();
    k.with_store(|store| async move {
        let a = crate::accept::Acceptance {
            profile_sharing: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&store, &id, &a)
            .await
            .unwrap();
    });
    let g = crate::receive::group_identifier(&KEY);
    let ts = fresh(2);
    k.send(&a, 0, 2, &ring(&g, 5, false), ts);
    let m = &k.lines(&gid)[0];
    assert_eq!(m.expires_at, Some(server(ts) + 60_000));
    assert_eq!(k.conv(&gid).unwrap().expire_timer_s, Some(60));
    // Its timer runs out: the line goes, and so does its index entry
    // (maximum security: nothing of the call outlives its line).
    k.pass(GROUP_RING_TIMEOUT_MS + 1000);
    k.pass(1000);
    assert!(k.lines(&gid).is_empty(), "swept");
    assert!(k.index(&gid, 5).is_none(), "its index entry went with it");
    assert!(
        k.index(&aid, 1).is_some(),
        "an unexpired line keeps its entry"
    );
    k.lock();
}

// ---- Fix round 1: Desktop's ring and ringer rules ----

/// Review I1 (CS L3757-3801: `shouldRing` does not look at the history):
/// a ring rings whatever line its call has. The era id and the ring id
/// give the same call id (RR `group_call.rs` `RingId::from_era_id`), so the
/// caller's `groupCallUpdate` often comes first; both orders ring, and the
/// line is `Ringing` with the ringer as its creator (`nextRingerId`, CD
/// L728).
#[test]
fn a_group_ring_rings_whatever_line_its_call_has() {
    on_big_stack(a_group_ring_rings_whatever_line_its_call_has_run);
}

fn a_group_ring_rings_whatever_line_its_call_has_run() {
    let mut k = Calls::new();
    let a = k.alice();
    let aid = a.aci.service_id_string();
    let gid = k.group(&[(a.aci, false)], true, |_| {});
    let g = crate::receive::group_identifier(&KEY);
    // The update first, then the ring.
    let era = "0123456789abcdef";
    let call_id = crate::calls::call_id_from_era(era).unwrap();
    k.send(&a, 0, 1, &group_call_update(KEY, era, fresh(1)), fresh(1));
    assert_eq!(
        k.status_of(&gid, call_id),
        Some(CallStatus::GenericGroupCall)
    );
    k.take();
    k.send(&a, 0, 2, &ring(&g, call_id as i64, false), fresh(2));
    let evs = k.take();
    assert_eq!(ring_events(&evs).len(), 1, "{evs:?}");
    assert_eq!(ring_events(&evs)[0]["type"], "callRinging");
    let lines = k.lines(&gid);
    assert_eq!(lines.len(), 1, "one line");
    let line = lines[0].call.as_ref().unwrap();
    assert_eq!(line.status, CallStatus::Ringing);
    assert_eq!(line.creator.as_deref(), Some(aid.as_str()));
    assert_eq!(line_events(&evs)[0]["type"], "messageUpdated");
    // The ring first, then the update: still ringing, one Ringing line.
    let era2 = "00000000000000aa";
    let call2 = crate::calls::call_id_from_era(era2).unwrap();
    k.send(&a, 0, 3, &ring(&g, call2 as i64, false), fresh(3));
    assert_eq!(ring_events(&k.take()).len(), 1);
    k.send(&a, 0, 4, &group_call_update(KEY, era2, fresh(4)), fresh(4));
    assert!(ring_events(&k.take()).is_empty());
    assert_eq!(k.status_of(&gid, call2), Some(CallStatus::Ringing));
    assert_eq!(k.lines(&gid).len(), 2);
    // Both still ring until their timeout.
    k.pass(GROUP_RING_TIMEOUT_MS);
    assert_eq!(k.status_of(&gid, call_id), Some(CallStatus::Missed));
    assert_eq!(k.status_of(&gid, call2), Some(CallStatus::Missed));
    k.lock();
}

/// Review I2 (CD `transitionCallHistory` "ringerId must be same",
/// L673-678, caught at L1090-1097): a ring update whose ringer is not the
/// line's leaves the line. A hostile member's cancel of another member's
/// ring ends the ring and notes the id (CS L3774-3814) but the line stays
/// `Ringing`.
#[test]
fn a_cancel_from_another_member_leaves_the_ringers_line() {
    on_big_stack(a_cancel_from_another_member_leaves_the_ringers_line_run);
}

fn a_cancel_from_another_member_leaves_the_ringers_line_run() {
    let mut k = Calls::new();
    let a = k.alice();
    let m = k.alice();
    let gid = k.group(&[(a.aci, false), (m.aci, false)], true, |_| {});
    let g = crate::receive::group_identifier(&KEY);
    k.send(&a, 0, 1, &ring(&g, 5, false), fresh(1));
    k.take();
    k.send(&m, 1, 2, &ring(&g, 5, true), fresh(2));
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&gid)]);
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    assert_eq!(
        k.lines(&gid)[0].call.as_ref().unwrap().creator,
        Some(a.aci.service_id_string())
    );
    // Its id is noted: the hostile member's own ring with it neither rings
    // nor touches the line.
    k.send(&m, 1, 3, &ring(&g, 5, false), fresh(3));
    assert!(k.take().is_empty());
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    k.lock();
}

/// Review I2 (CD `isGroupCallHistoryWithUnknownCreator` L588-595, L684-690):
/// our own device's response to a call whose line has no creator (a
/// `groupCallUpdate` line) turns that line outgoing with us as its ringer.
#[test]
fn an_own_response_takes_over_a_line_with_no_creator() {
    on_big_stack(an_own_response_takes_over_a_line_with_no_creator_run);
}

fn an_own_response_takes_over_a_line_with_no_creator_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let a = k.alice();
    let gid = k.group(&[(a.aci, false)], true, |_| {});
    let g = crate::receive::group_identifier(&KEY);
    let era = "00000000000000bb";
    let call_id = crate::calls::call_id_from_era(era).unwrap();
    k.send(&a, 0, 1, &group_call_update(KEY, era, fresh(1)), fresh(1));
    k.take();
    k.sync_raw(&own, 2, &response(&g, call_id as i64, 1));
    let line = k.lines(&gid)[0].call.clone().unwrap();
    assert_eq!(line.status, CallStatus::GenericGroupCall);
    assert!(!line.incoming && line.creator.is_none(), "{line:?}");
    k.lock();
}

/// Review M2 (CD `saveCallHistory` L1390-1400): every save of a line
/// raises the chat's `last_ts` to the call-history timestamp and un-hides
/// the chat, an update too.
#[test]
fn a_line_update_raises_the_chat_and_unhides_it() {
    on_big_stack(a_line_update_raises_the_chat_and_unhides_it_run);
}

fn a_line_update_raises_the_chat_and_unhides_it_run() {
    let mut k = Calls::new();
    let (a, aid) = k.contact();
    let ts = fresh(1);
    k.send(&a, 0, 1, &offer(1, false), ts);
    assert_eq!(k.conv(&aid).unwrap().last_ts, server(ts));
    let id = aid.clone();
    k.with_store(|store| async move {
        let a = crate::accept::Acceptance {
            response: Some(crate::accept::MrrType::Accept),
            cleared: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&store, &id, &a)
            .await
            .unwrap();
    });
    k.take();
    let hts = fresh(2);
    k.send(&a, 0, 2, &hangup(1, 0, None), hts);
    let evs = k.take();
    let conv = evs
        .iter()
        .find(|e| e["type"] == "conversationUpdated")
        .expect("conversationUpdated");
    assert_ne!(conv["conversation"]["hidden"], json!(true), "{conv}");
    // The call-history timestamp moved to the hangup's server time
    // (`transitionTimestamp`), and so did the chat.
    match k.index(&aid, 1) {
        Some(crate::model::CallIndexRecord::Line { ts, .. }) => assert_eq!(ts, server(hts)),
        _ => panic!("no entry"),
    }
    assert_eq!(k.conv(&aid).unwrap().last_ts, server(hts));
    let store = k.store();
    let acc =
        k.c.pool
            .run_until(crate::accept::get_acceptance(&store, &aid))
            .unwrap()
            .unwrap();
    assert!(!acc.cleared, "un-hidden by the update");
    k.lock();
}

/// Review M3: a ring dropped past [`crate::calls::MAX_RINGS`] ends as its
/// timeout would: its line goes Missed.
#[test]
fn a_ring_dropped_past_the_bound_is_missed() {
    on_big_stack(a_ring_dropped_past_the_bound_is_missed_run);
}

fn a_ring_dropped_past_the_bound_is_missed_run() {
    let mut k = Calls::new();
    let (a, aid) = k.contact();
    for i in 0..=crate::calls::MAX_RINGS as u64 {
        k.send(&a, 0, 1 + i, &offer(100 + i, false), fresh(1 + i));
    }
    let evs = k.take();
    assert_eq!(k.status_of(&aid, 100), Some(CallStatus::Missed));
    assert_eq!(k.status_of(&aid, 101), Some(CallStatus::Pending));
    let missed = line_events(&evs)
        .into_iter()
        .filter(|e| e["type"] == "messageUpdated")
        .count();
    assert_eq!(missed, 1, "{evs:?}");
    k.lock();
}

/// Review M4: a chat wiped on the phone ends its ring at once.
#[test]
fn a_wipe_ends_that_chats_ring() {
    on_big_stack(a_wipe_ends_that_chats_ring_run);
}

fn a_wipe_ends_that_chats_ring_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let (b, bid) = k.contact();
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.send(&b, 1, 2, &offer(2, false), fresh(2));
    k.take();
    use sp::sync_message::message_request_response::Type;
    k.sync(
        &own,
        3,
        sp::sync_message::Content::MessageRequestResponse(
            sp::sync_message::MessageRequestResponse {
                thread_aci: Some(aid.clone()),
                r#type: Some(Type::Delete as i32),
                ..Default::default()
            },
        ),
    );
    assert_eq!(ring_events(&k.take()), vec![ended_json(&aid)]);
    // The other chat still rings until its timeout.
    k.pass(RING_TIMEOUT_MS);
    assert_eq!(ring_events(&k.take()), vec![ended_json(&bid)]);
    k.lock();
}

// ---- Fix round 2 ----

/// Re-review NB1: a hangup ends its ring even when the line (and so its
/// index entry) is already gone by its disappearing timer: RingRTC drives
/// the ring, whatever the call history holds.
#[test]
fn a_hangup_ends_the_ring_after_its_line_expired() {
    on_big_stack(a_hangup_ends_the_ring_after_its_line_expired_run);
}

fn a_hangup_ends_the_ring_after_its_line_expired_run() {
    let mut k = Calls::new();
    let (a, aid) = k.contact();
    let id = aid.clone();
    k.with_store(|store| async move {
        let mut c = crate::receive::get_conversation(&store, &id)
            .await
            .unwrap()
            .unwrap();
        c.expire_timer_s = Some(5);
        crate::receive::put_conversation(&store, &c).await.unwrap();
    });
    // The sweep runs every 60 s from the connection: ring 30 s into it,
    // so the line is swept (at 60 s) while it still rings (until 90 s).
    k.pass(30_000);
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&aid, "audio")]);
    k.pass(30_000);
    k.pass(1_000);
    assert!(k.lines(&aid).is_empty(), "swept");
    assert!(k.index(&aid, 1).is_none());
    k.take();
    k.send(&a, 0, 2, &hangup(1, 0, None), fresh(2));
    assert_eq!(ring_events(&k.take()), vec![ended_json(&aid)]);
    k.lock();
}

/// Re-review NB2: a wipe ends the rings in envelope order: an offer after
/// the phone's DELETE in the same batch still rings.
#[test]
fn a_wipe_ends_only_the_rings_before_it_in_the_batch() {
    on_big_stack(a_wipe_ends_only_the_rings_before_it_in_the_batch_run);
}

fn a_wipe_ends_only_the_rings_before_it_in_the_batch_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    // A known contact: the chat stays accepted for calls after the wipe.
    k.name(&a.aci, "Ada");
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&aid, "audio")]);
    use sp::sync_message::message_request_response::Type;
    let delete = k.sync_envelope(
        &own,
        2,
        sp::sync_message::Content::MessageRequestResponse(
            sp::sync_message::MessageRequestResponse {
                thread_aci: Some(aid.clone()),
                r#type: Some(Type::Delete as i32),
                ..Default::default()
            },
        ),
    );
    let call = k.envelope(&a, 0, &offer(2, false), fresh(3));
    k.push_batch(vec![(2, delete), (3, call)]);
    // The old ring ends with the wipe; the new one rings after it.
    assert_eq!(
        ring_events(&k.take()),
        vec![ended_json(&aid), ringing_json(&aid, "audio")]
    );
    assert_eq!(k.status_of(&aid, 2), Some(CallStatus::Pending));
    // Still on: only its timeout ends it, as Missed.
    k.pass(RING_TIMEOUT_MS);
    assert_eq!(ring_events(&k.take()), vec![ended_json(&aid)]);
    assert_eq!(k.status_of(&aid, 2), Some(CallStatus::Missed));
    k.lock();
}

// ---- Task 4: calls from the phone (`CallEvent`, `CallLogEvent`) ----

use sp::sync_message::call_event::{Direction as Dir, Event as CeEvent, Type as CeType};
use sp::sync_message::call_log_event::Type as LogType;

/// A `CallEvent` sync about call `call_id` with peer bytes `peer`.
fn call_event(
    peer: &[u8],
    call_id: u64,
    ts: u64,
    ty: CeType,
    dir: Dir,
    ev: CeEvent,
) -> sp::sync_message::Content {
    sp::sync_message::Content::CallEvent(sp::sync_message::CallEvent {
        conversation_id: Some(peer.to_vec()),
        call_id: Some(call_id),
        timestamp: Some(ts),
        r#type: Some(ty as i32),
        direction: Some(dir as i32),
        event: Some(ev as i32),
    })
}

/// A `CallLogEvent` sync.
fn call_log(
    ty: LogType,
    ts: u64,
    peer: Option<&[u8]>,
    call_id: Option<u64>,
) -> sp::sync_message::Content {
    sp::sync_message::Content::CallLogEvent(sp::sync_message::CallLogEvent {
        r#type: Some(ty as i32),
        timestamp: Some(ts),
        conversation_id: peer.map(<[u8]>::to_vec),
        call_id,
    })
}

/// The 16 bytes of `aci` (a `CallEvent`'s direct peer).
fn aci_bytes(aci: &Aci) -> Vec<u8> {
    uuid::Uuid::from(*aci).into_bytes().to_vec()
}

impl Calls {
    /// A line planted in `conv` as a production write leaves it (record,
    /// message index, call index at `ts`).
    fn plant(&mut self, conv: &str, sender: &str, ts: u64, line: crate::model::CallLine) {
        let call_id = line.call_id;
        let m = Message {
            id: format!("{sender}.{ts}"),
            conv_id: conv.into(),
            sender: sender.into(),
            ts,
            body: String::new(),
            outgoing: false,
            status: MessageStatus::Read,
            received_ts: ts,
            attachments: vec![],
            expires_in_ms: None,
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: None,
            ranges: vec![],
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: Some(line),
            edit_failed: None,
        };
        self.with_store(|store| async move {
            store
                .put(crate::receive::NS_MSGIDX, &m.id, &m.conv_id)
                .await
                .unwrap();
            let rec = crate::model::CallIndexRecord::Line {
                line_id: m.id.clone(),
                ts,
            };
            store
                .put_encoded(
                    crate::model::NS_CALLIDX,
                    &crate::model::call_index_key(&m.conv_id, call_id),
                    &rec.encode().unwrap(),
                )
                .await
                .unwrap();
            crate::receive::put_message(&store, &m).await.unwrap();
        });
    }

    /// The line of call `call_id` in `conv`.
    fn line_of(&mut self, conv: &str, call_id: u64) -> Option<Message> {
        self.lines(conv)
            .into_iter()
            .find(|m| m.call.as_ref().unwrap().call_id == call_id)
    }

    fn sent_flag(&mut self, conv: &str) -> Option<bool> {
        let store = self.store();
        self.c
            .pool
            .run_until(crate::receive::sent_flag(&store, conv))
            .unwrap()
    }
}

fn is_tombstone(r: Option<crate::model::CallIndexRecord>) -> bool {
    matches!(r, Some(crate::model::CallIndexRecord::Tombstone { .. }))
}

fn removed_json(conv: &str, id: &str) -> Value {
    json!({"type": "messageRemoved", "convId": conv, "messageId": id})
}

fn direct_line(
    call_id: u64,
    video: bool,
    incoming: bool,
    status: CallStatus,
) -> crate::model::CallLine {
    crate::model::CallLine {
        call_id,
        group: false,
        video,
        incoming,
        status,
        creator: None,
    }
}

/// Facts §12.6: our phone's `CallEvent`s create and update lines as
/// Desktop's `updateCallHistoryFromRemoteEvent` does (CD L656-742,
/// L825-982): the event's type and direction must match a stored line,
/// except a group line of unknown creator, which may turn outgoing; a
/// synced line has no ringer (`getCallEventForProto` `ringerId: null`).
#[test]
fn call_events_from_the_phone_create_and_update_lines() {
    on_big_stack(call_events_from_the_phone_create_and_update_lines_run);
}

fn call_events_from_the_phone_create_and_update_lines_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let me = k.c.phone.aci.service_id_string();
    let (a, aid) = k.contact();
    let peer = aci_bytes(&a.aci);
    // Outgoing VIDEO ACCEPTED with no line: an accepted outgoing line at
    // the event's timestamp, from our ACI; the chat counts as sent in.
    let t = T0 + 500;
    k.sync(
        &own,
        1,
        call_event(
            &peer,
            10,
            t,
            CeType::VideoCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    let evs = k.take();
    let added: Vec<_> = evs.iter().filter(|e| e["type"] == "messageAdded").collect();
    assert_eq!(added.len(), 1, "{evs:?}");
    assert_eq!(
        added[0]["message"]["call"],
        json!({"group": false, "video": true, "incoming": false, "status": "accepted"})
    );
    let m = k.line_of(&aid, 10).unwrap();
    assert_eq!(
        (m.id.clone(), m.ts, m.sender.clone()),
        (format!("{me}.{t}"), t, me.clone())
    );
    assert_eq!(
        k.index(&aid, 10),
        Some(crate::model::CallIndexRecord::Line {
            line_id: m.id.clone(),
            ts: t
        })
    );
    assert_eq!(k.sent_flag(&aid), Some(true));
    assert_eq!(k.conv(&aid).unwrap().last_ts, t);
    // Incoming AUDIO NOT_ACCEPTED on a Pending line: Missed.
    k.send(&a, 0, 2, &offer(11, false), fresh(2));
    k.take();
    k.sync(
        &own,
        3,
        call_event(
            &peer,
            11,
            fresh(3),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::NotAccepted,
        ),
    );
    assert_eq!(k.status_of(&aid, 11), Some(CallStatus::Missed));
    // On a Declined line: Declined (and the call-history time moves on).
    k.plant(
        &aid,
        &aid,
        T0 + 600,
        direct_line(12, false, true, CallStatus::Declined),
    );
    k.sync(
        &own,
        4,
        call_event(
            &peer,
            12,
            T0 + 700,
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::NotAccepted,
        ),
    );
    assert_eq!(k.status_of(&aid, 12), Some(CallStatus::Declined));
    match k.index(&aid, 12) {
        Some(crate::model::CallIndexRecord::Line { ts, .. }) => assert_eq!(ts, T0 + 700),
        other => panic!("{other:?}"),
    }
    // A VIDEO event on an audio line, or the other direction: ignored.
    k.send(&a, 0, 5, &offer(13, false), fresh(5));
    k.take();
    k.sync(
        &own,
        6,
        call_event(
            &peer,
            13,
            fresh(6),
            CeType::VideoCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    k.sync(
        &own,
        7,
        call_event(
            &peer,
            13,
            fresh(7),
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    assert!(line_events(&k.take()).is_empty());
    assert_eq!(k.status_of(&aid, 13), Some(CallStatus::Pending));
    // OBSERVED for a direct call: Desktop throws; ignored.
    k.sync(
        &own,
        8,
        call_event(
            &peer,
            13,
            fresh(8),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::Observed,
        ),
    );
    assert_eq!(k.status_of(&aid, 13), Some(CallStatus::Pending));
    // The matching one: Accepted.
    k.sync(
        &own,
        9,
        call_event(
            &peer,
            13,
            fresh(9),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    assert_eq!(k.status_of(&aid, 13), Some(CallStatus::Accepted));
    // Groups: ACCEPTED on a Ringing line → Accepted; NOT_ACCEPTED → ignored.
    let gid = k.group(&[(a.aci, false)], true, |_| {});
    let g = crate::receive::group_identifier(&KEY);
    k.send(&a, 0, 10, &ring(&g, 5, false), fresh(10));
    k.send(&a, 0, 11, &ring(&g, 6, false), fresh(11));
    k.take();
    k.sync(
        &own,
        12,
        call_event(
            &g,
            5,
            fresh(12),
            CeType::GroupCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    k.sync(
        &own,
        13,
        call_event(
            &g,
            6,
            fresh(13),
            CeType::GroupCall,
            Dir::Incoming,
            CeEvent::NotAccepted,
        ),
    );
    assert_eq!(k.status_of(&gid, 5), Some(CallStatus::Accepted));
    assert_eq!(k.status_of(&gid, 6), Some(CallStatus::Ringing));
    // A GROUP event for a direct call id, or a direct one for a group
    // call: another kind, ignored.
    k.sync(
        &own,
        14,
        call_event(
            &peer,
            11,
            fresh(14),
            CeType::GroupCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    assert_eq!(k.status_of(&aid, 11), Some(CallStatus::Missed));
    // Outgoing GROUP on a `groupCallUpdate` line: it turns outgoing and
    // keeps no creator (Desktop's synced line has no ringer).
    let era = "00000000000000aa";
    let call_id = crate::calls::call_id_from_era(era).unwrap();
    let ts = fresh(15);
    k.send(&a, 0, 15, &group_call_update(KEY, era, ts), ts);
    k.take();
    k.sync(
        &own,
        16,
        call_event(
            &g,
            call_id,
            fresh(16),
            CeType::GroupCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    let line = k.line_of(&gid, call_id).unwrap().call.unwrap();
    assert_eq!(
        (line.status, line.incoming, line.creator),
        (CallStatus::Joined, false, None)
    );
    // An outgoing group line created by a sync has no creator either, and
    // a member's ring for that call leaves it ours.
    k.sync(
        &own,
        17,
        call_event(
            &g,
            9,
            T0 + 800,
            CeType::GroupCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    let m = k.line_of(&gid, 9).unwrap();
    assert_eq!(m.sender, me);
    let line = m.call.unwrap();
    assert_eq!(
        (line.status, line.incoming, line.creator),
        (CallStatus::Joined, false, None)
    );
    k.send(&a, 0, 18, &ring(&g, 9, false), fresh(18));
    let line = k.line_of(&gid, 9).unwrap().call.unwrap();
    assert_eq!(
        (line.status, line.incoming, line.creator),
        (CallStatus::Joined, false, None)
    );
    assert_eq!(k.puts(), 0, "nothing is sent");
    k.lock();
}

/// Carry from Task 3 (CD L686-690): a line with no creator that is not a
/// "started" one keeps its direction; an event of the other direction
/// leaves it as it is (an own-device ring response, a `CallEvent`).
#[test]
fn a_creator_less_line_that_is_not_started_keeps_its_direction() {
    on_big_stack(a_creator_less_line_that_is_not_started_keeps_its_direction_run);
}

fn a_creator_less_line_that_is_not_started_keeps_its_direction_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let a = k.alice();
    let gid = k.group(&[(a.aci, false)], true, |_| {});
    let g = crate::receive::group_identifier(&KEY);
    // An incoming group ACCEPTED with no line: Joined, incoming, no
    // creator (not `GenericGroupCall`).
    k.sync(
        &own,
        1,
        call_event(
            &g,
            7,
            fresh(1),
            CeType::GroupCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    let line = k.line_of(&gid, 7).unwrap().call.unwrap();
    assert_eq!(
        (line.status, line.incoming, line.creator),
        (CallStatus::Joined, true, None)
    );
    k.take();
    // Our own device declines ring 7 (us as ringer: outgoing): left.
    k.send(&own, PHONE_AT, 2, &response(&g, 7, 2), fresh(2));
    // An outgoing CallEvent: left.
    k.sync(
        &own,
        3,
        call_event(
            &g,
            7,
            fresh(3),
            CeType::GroupCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    assert!(line_events(&k.take()).is_empty());
    let line = k.line_of(&gid, 7).unwrap().call.unwrap();
    assert_eq!(
        (line.status, line.incoming, line.creator),
        (CallStatus::Joined, true, None)
    );
    k.lock();
}

/// Plan R9: a `CallEvent` for a ringing call (our phone answered or
/// declined it) ends the ring as it updates the line.
#[test]
fn a_call_event_for_a_ringing_call_ends_the_ring() {
    on_big_stack(a_call_event_for_a_ringing_call_ends_the_ring_run);
}

fn a_call_event_for_a_ringing_call_ends_the_ring_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let peer = aci_bytes(&a.aci);
    k.send(&a, 0, 1, &offer(1, true), fresh(1));
    assert_eq!(ring_events(&k.take()), vec![ringing_json(&aid, "video")]);
    k.sync(
        &own,
        2,
        call_event(
            &peer,
            1,
            fresh(2),
            CeType::VideoCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&aid)]);
    assert_eq!(k.status_of(&aid, 1), Some(CallStatus::Accepted));
    // Declined on the phone (NOT_ACCEPTED): Missed here, the ring ends.
    k.send(&a, 0, 3, &offer(2, false), fresh(3));
    k.take();
    k.sync(
        &own,
        4,
        call_event(
            &peer,
            2,
            fresh(4),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::NotAccepted,
        ),
    );
    assert_eq!(ring_events(&k.take()), vec![ended_json(&aid)]);
    assert_eq!(k.status_of(&aid, 2), Some(CallStatus::Missed));
    // A group ring.
    let gid = k.group(&[(a.aci, false)], true, |_| {});
    let g = crate::receive::group_identifier(&KEY);
    k.send(&a, 0, 5, &ring(&g, 3, false), fresh(5));
    assert_eq!(ring_events(&k.take()).len(), 1);
    k.sync(
        &own,
        6,
        call_event(
            &g,
            3,
            fresh(6),
            CeType::GroupCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    assert_eq!(ring_events(&k.take()), vec![ended_json(&gid)]);
    assert_eq!(k.status_of(&gid, 3), Some(CallStatus::Accepted));
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// Plan R4 (corrected in Task 4): a DELETE from our phone removes the line
/// and leaves a tombstone (nothing but its key), so no later event for
/// that call makes a line again; with no line it leaves the tombstone
/// alone. A delete of another type or direction is left (Desktop's
/// asserts, CD L686-694).
#[test]
fn delete_removes_a_line_for_good() {
    on_big_stack(delete_removes_a_line_for_good_run);
}

fn delete_removes_a_line_for_good_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let peer = aci_bytes(&a.aci);
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.take();
    let m = k.line_of(&aid, 1).unwrap();
    // Another type: left.
    k.sync(
        &own,
        2,
        call_event(
            &peer,
            1,
            fresh(2),
            CeType::VideoCall,
            Dir::Incoming,
            CeEvent::Delete,
        ),
    );
    assert!(k.line_of(&aid, 1).is_some());
    k.take();
    k.sync(
        &own,
        3,
        call_event(
            &peer,
            1,
            fresh(3),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::Delete,
        ),
    );
    let evs = k.take();
    assert!(evs.contains(&removed_json(&aid, &m.id)), "{evs:?}");
    assert_eq!(ring_events(&evs), vec![ended_json(&aid)]);
    assert!(k.line_of(&aid, 1).is_none());
    assert!(is_tombstone(k.index(&aid, 1)));
    let store = k.store();
    let idx =
        k.c.pool
            .run_until(store.get::<String>(crate::receive::NS_MSGIDX, &m.id))
            .unwrap();
    assert!(idx.is_none(), "its message index entry went");
    // Nothing brings it back: an ACCEPTED, the offer again, a hangup.
    k.sync(
        &own,
        4,
        call_event(
            &peer,
            1,
            fresh(4),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    k.send(&a, 0, 5, &offer(1, false), fresh(5));
    k.send(&a, 0, 6, &hangup(1, 0, None), fresh(6));
    let evs = k.take();
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    assert!(ring_events(&evs).iter().all(|e| e["type"] != "callRinging"));
    assert!(k.lines(&aid).is_empty());
    assert!(is_tombstone(k.index(&aid, 1)));
    // A delete with no line: a tombstone; the offer then leaves nothing.
    k.sync(
        &own,
        7,
        call_event(
            &peer,
            2,
            fresh(7),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::Delete,
        ),
    );
    assert!(is_tombstone(k.index(&aid, 2)));
    k.send(&a, 0, 8, &offer(2, false), fresh(8));
    assert!(ring_events(&k.take()).is_empty());
    assert!(k.lines(&aid).is_empty());
    k.lock();
}

/// The Task 3 ruling with plan R4: only a delete from our phone leaves a
/// tombstone. A line removed by its disappearing timer or by a wipe takes
/// its index entry with it, and a later event for that call makes a new
/// line.
#[test]
fn only_a_delete_from_the_phone_leaves_a_tombstone() {
    on_big_stack(only_a_delete_from_the_phone_leaves_a_tombstone_run);
}

fn only_a_delete_from_the_phone_leaves_a_tombstone_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let peer = aci_bytes(&a.aci);
    // The timer.
    let id = aid.clone();
    k.with_store(|store| async move {
        let mut c = crate::receive::get_conversation(&store, &id)
            .await
            .unwrap()
            .unwrap();
        c.expire_timer_s = Some(120);
        crate::receive::put_conversation(&store, &c).await.unwrap();
    });
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.pass(RING_TIMEOUT_MS + 1000);
    assert_eq!(k.status_of(&aid, 1), Some(CallStatus::Missed));
    // Fresh server time for the sweep (`expiry::FRESH_MS`).
    push_timestamp(&k.tx, SERVER_NOW + RING_TIMEOUT_MS + 1000);
    k.pass(0);
    k.pass(60_000);
    k.pass(1000);
    assert!(k.lines(&aid).is_empty(), "swept");
    assert_eq!(k.index(&aid, 1), None, "no tombstone");
    k.take();
    k.sync(
        &own,
        2,
        call_event(
            &peer,
            1,
            fresh(2),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    assert_eq!(
        k.status_of(&aid, 1),
        Some(CallStatus::Accepted),
        "a new line"
    );
    // A wipe on the phone.
    let (b, bid) = k.contact();
    let peer_b = aci_bytes(&b.aci);
    k.send(&b, 1, 3, &offer(2, false), fresh(3));
    use sp::sync_message::message_request_response::Type;
    k.sync(
        &own,
        4,
        sp::sync_message::Content::MessageRequestResponse(
            sp::sync_message::MessageRequestResponse {
                thread_aci: Some(bid.clone()),
                r#type: Some(Type::Delete as i32),
                ..Default::default()
            },
        ),
    );
    assert!(k.lines(&bid).is_empty());
    assert_eq!(k.index(&bid, 2), None, "no tombstone");
    k.take();
    k.sync(
        &own,
        5,
        call_event(
            &peer_b,
            2,
            fresh(5),
            CeType::AudioCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    assert_eq!(
        k.status_of(&bid, 2),
        Some(CallStatus::Accepted),
        "a new line"
    );
    k.lock();
}

/// Facts §12.6 (`onCallLogEventSync` CLEAR L41-56, the others L57-75; `clearCallHistory`
/// L4824-4908, `getCallHistoryForCallLogEventTarget` L5025-5099): CLEAR
/// removes every line, in every chat, whose call-history timestamp is at
/// or before the target's, each leaving a tombstone. The target is the
/// call named (peer and call id), else the newest call of the peer (or of
/// all) at or before the timestamp. The other types change nothing.
#[test]
fn clear_removes_every_line_up_to_the_target() {
    on_big_stack(clear_removes_every_line_up_to_the_target_run);
}

fn clear_removes_every_line_up_to_the_target_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let (b, bid) = k.contact();
    let (pa, pb) = (aci_bytes(&a.aci), aci_bytes(&b.aci));
    let out = |peer: &[u8], id: u64, ts: u64| {
        call_event(
            peer,
            id,
            ts,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        )
    };
    // a: 10, 30, 40; b: 20, 50.
    k.sync(&own, 1, out(&pa, 1, 10));
    k.sync(&own, 2, out(&pb, 2, 20));
    k.sync(&own, 3, out(&pa, 3, 30));
    k.sync(&own, 4, out(&pa, 4, 40));
    k.sync(&own, 5, out(&pb, 5, 50));
    k.take();
    let ids = |k: &mut Calls, conv: &str| -> Vec<u64> {
        k.lines(conv)
            .iter()
            .map(|m| m.call.as_ref().unwrap().call_id)
            .collect()
    };
    // The other types, and a CLEAR before every call: nothing.
    k.sync(&own, 6, call_log(LogType::MarkedAsRead, 1000, None, None));
    k.sync(
        &own,
        7,
        call_log(LogType::MarkedAsReadInConversation, 1000, Some(&pa), None),
    );
    k.sync(
        &own,
        8,
        call_log(LogType::ClearInConversation, 1000, Some(&pa), None),
    );
    k.sync(&own, 9, call_log(LogType::Clear, 5, None, None));
    assert!(k.take().is_empty());
    assert_eq!(
        (ids(&mut k, &aid), ids(&mut k, &bid)),
        (vec![1, 3, 4], vec![2, 5])
    );
    // CLEAR at 25, no peer, no call id: 10 and 20 go, in both chats.
    let (m1, m2) = (k.line_of(&aid, 1).unwrap(), k.line_of(&bid, 2).unwrap());
    k.sync(&own, 10, call_log(LogType::Clear, 25, None, None));
    let evs = k.take();
    assert!(evs.contains(&removed_json(&aid, &m1.id)), "{evs:?}");
    assert!(evs.contains(&removed_json(&bid, &m2.id)), "{evs:?}");
    assert_eq!(
        (ids(&mut k, &aid), ids(&mut k, &bid)),
        (vec![3, 4], vec![5])
    );
    assert!(is_tombstone(k.index(&aid, 1)));
    assert!(is_tombstone(k.index(&bid, 2)));
    // A cleared call never comes back.
    k.sync(&own, 11, out(&pa, 1, 60));
    assert!(k.line_of(&aid, 1).is_none());
    // A peer with nothing at or before the time (a's 40 is not b's):
    // nothing.
    k.sync(&own, 12, call_log(LogType::Clear, 45, Some(&pb), None));
    assert_eq!(
        (ids(&mut k, &aid), ids(&mut k, &bid)),
        (vec![3, 4], vec![5])
    );
    // A peer only: that chat's newest call at or before 45 (a's 40) is
    // the target; every line up to it goes, b's 50 stays.
    k.sync(&own, 13, call_log(LogType::Clear, 45, Some(&pa), None));
    assert_eq!((ids(&mut k, &aid), ids(&mut k, &bid)), (vec![], vec![5]));
    // A tombstoned call is no target.
    k.sync(&own, 14, call_log(LogType::Clear, 1000, Some(&pb), Some(2)));
    assert_eq!(ids(&mut k, &bid), vec![5]);
    // The call named, whatever the time.
    k.sync(&own, 15, call_log(LogType::Clear, 1, Some(&pb), Some(5)));
    assert!(ids(&mut k, &bid).is_empty());
    assert!(is_tombstone(k.index(&bid, 5)));
    k.lock();
}

/// `CallEvent`s and `CallLogEvent`s count only from our own other
/// devices (Desktop: sync messages); a `CallEvent` needs a known peer: a
/// direct one that is not us and has a stored chat or is a known contact,
/// a group with a record. Ad-hoc calls, unknown values and missing fields
/// are dropped (`getCallEventForProto` throws).
#[test]
fn call_events_from_others_or_for_unknown_peers_are_dropped() {
    on_big_stack(call_events_from_others_or_for_unknown_peers_are_dropped_run);
}

fn call_events_from_others_or_for_unknown_peers_are_dropped_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let me = k.c.phone.aci.service_id_string();
    let (a, aid) = k.contact();
    let peer = aci_bytes(&a.aci);
    let accepted = || {
        call_event(
            &peer,
            1,
            T0,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        )
    };
    // From a contact.
    let c = sp::Content {
        content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
            content: Some(accepted()),
            ..Default::default()
        })),
        ..Default::default()
    };
    k.send(&a, 0, 1, &c, fresh(1));
    // (From this device: `receive::tests::call_syncs_count_only_from_our_other_devices`;
    // the harness cannot deliver an envelope from our own device.)
    // Our own ACI as the peer (Note to Self stored).
    k.chat(&me, ConversationKind::Direct, T0 - 1000, true);
    let mine = aci_bytes(&k.c.phone.aci);
    k.sync(
        &own,
        2,
        call_event(
            &mine,
            1,
            T0,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    // Ad hoc, unknown type, direction or event, missing fields, a bad
    // peer length.
    let mut n = 3;
    let mut bad = vec![
        call_event(
            &peer,
            1,
            T0,
            CeType::AdHocCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
        call_event(
            &peer,
            1,
            T0,
            CeType::UnknownType,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
        call_event(
            &peer,
            1,
            T0,
            CeType::AudioCall,
            Dir::UnknownDirection,
            CeEvent::Accepted,
        ),
        call_event(
            &peer,
            1,
            T0,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::UnknownEvent,
        ),
        call_event(
            &peer[..15],
            1,
            T0,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
        call_event(
            &[0x77; 32],
            1,
            T0,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    ];
    let edits: [fn(&mut sp::sync_message::CallEvent); 6] = [
        |e: &mut sp::sync_message::CallEvent| e.call_id = None,
        |e: &mut sp::sync_message::CallEvent| e.timestamp = None,
        |e: &mut sp::sync_message::CallEvent| e.conversation_id = None,
        |e: &mut sp::sync_message::CallEvent| e.r#type = Some(99),
        |e: &mut sp::sync_message::CallEvent| e.direction = None,
        |e: &mut sp::sync_message::CallEvent| e.event = Some(99),
    ];
    for f in edits {
        let sp::sync_message::Content::CallEvent(mut e) = accepted() else {
            unreachable!()
        };
        f(&mut e);
        bad.push(sp::sync_message::Content::CallEvent(e));
    }
    for ev in bad {
        k.sync(&own, n, ev);
        n += 1;
    }
    // Nothing so far left a line or an index entry (checked before the
    // control line below, which would hide one).
    assert!(line_events(&k.take()).is_empty());
    assert!(k.lines(&aid).is_empty());
    assert!(k.index(&aid, 1).is_none());
    // A stranger with no chat; a group with no record.
    let s = k.alice();
    let sid = s.aci.service_id_string();
    k.sync(
        &own,
        n,
        call_event(
            &aci_bytes(&s.aci),
            1,
            T0,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    // (Its index entry, without the record: defensive, a production
    // write stores both.)
    let g = crate::receive::group_identifier(&KEY);
    let gid = crate::receive::group_conversation_id(&KEY);
    let (gx, id) = (crate::receive::hex(&g), gid.clone());
    k.with_store(|store| async move {
        store
            .put(crate::receive::NS_GROUPIDX, &gx, &id)
            .await
            .unwrap();
    });
    k.sync(
        &own,
        n + 1,
        call_event(
            &g,
            1,
            T0,
            CeType::GroupCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    // A CallLogEvent from a contact clears nothing.
    k.sync(&own, n + 2, accepted());
    let m = k.line_of(&aid, 1).expect("the control line");
    k.take();
    let c = sp::Content {
        content: Some(sp::content::Content::SyncMessage(sp::SyncMessage {
            content: Some(call_log(LogType::Clear, u64::MAX, None, None)),
            ..Default::default()
        })),
        ..Default::default()
    };
    k.send(&a, 0, n + 3, &c, fresh(n + 3));
    assert!(k.take().is_empty());
    assert_eq!(k.lines(&aid), vec![m], "only the control line");
    assert!(k.lines(&me).is_empty());
    assert!(k.index(&me, 1).is_none());
    assert!(k.conv(&sid).is_none());
    assert!(k.index(&sid, 1).is_none());
    assert!(k.conv(&gid).is_none());
    assert!(k.index(&gid, 1).is_none());
    k.lock();
}

/// R10 (owner, every call line): a `CallEvent` for a known contact with no
/// stored chat creates the chat as an incoming message does; so does one
/// for a group with its record. A delete stores no chat.
#[test]
fn a_call_event_for_a_known_contact_without_a_chat_creates_it() {
    on_big_stack(a_call_event_for_a_known_contact_without_a_chat_creates_it_run);
}

fn a_call_event_for_a_known_contact_without_a_chat_creates_it_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let a = k.alice();
    let aid = a.aci.service_id_string();
    k.name(&a.aci, "Ada");
    assert!(k.conv(&aid).is_none());
    // A delete first: a tombstone, no chat.
    k.sync(
        &own,
        1,
        call_event(
            &aci_bytes(&a.aci),
            2,
            T0,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Delete,
        ),
    );
    assert!(k.conv(&aid).is_none());
    assert!(is_tombstone(k.index(&aid, 2)));
    k.take();
    k.sync(
        &own,
        2,
        call_event(
            &aci_bytes(&a.aci),
            1,
            T0,
            CeType::AudioCall,
            Dir::Outgoing,
            CeEvent::Accepted,
        ),
    );
    let evs = k.take();
    let conv = evs
        .iter()
        .find(|e| e["type"] == "conversationUpdated")
        .expect("conversationUpdated");
    assert_eq!(conv["conversation"]["id"], aid);
    assert_eq!(conv["conversation"]["title"], "Ada");
    assert!(k.conv(&aid).is_some());
    let line = k.line_of(&aid, 1).unwrap().call.unwrap();
    assert_eq!((line.status, line.incoming), (CallStatus::Accepted, false));
    // A group with its record and no chat.
    let gid = k.group(&[(a.aci, false)], false, |s| s.timer_secs = Some(60));
    let g = crate::receive::group_identifier(&KEY);
    assert!(k.conv(&gid).is_none());
    k.sync(
        &own,
        3,
        call_event(
            &g,
            4,
            T0,
            CeType::GroupCall,
            Dir::Incoming,
            CeEvent::Accepted,
        ),
    );
    assert!(k.conv(&gid).is_some());
    assert_eq!(k.conv(&gid).unwrap().expire_timer_s, Some(60));
    assert_eq!(k.status_of(&gid, 4), Some(CallStatus::Joined));
    k.lock();
}

/// Review M6 (owner ruling): a tombstone keeps only its expiry day, the
/// deletion's day (server time) + 45 days (Signal's server retention for
/// queued messages: no older sync can arrive later). Until then it blocks
/// the call; once that day is over the sweep removes it, and a later event
/// makes a new line.
#[test]
fn a_tombstone_blocks_its_call_until_it_expires() {
    on_big_stack(a_tombstone_blocks_its_call_until_it_expires_run);
}

fn a_tombstone_blocks_its_call_until_it_expires_run() {
    const DAY: u64 = 86_400_000;
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let peer = aci_bytes(&a.aci);
    let ev = |e: CeEvent, ts: u64| call_event(&peer, 1, ts, CeType::AudioCall, Dir::Incoming, e);
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    let deleted = server(fresh(2));
    k.sync(&own, 2, ev(CeEvent::Delete, fresh(2)));
    assert_eq!(
        k.index(&aid, 1),
        Some(crate::model::CallIndexRecord::Tombstone {
            expires_day: u32::try_from(deleted / DAY + 45).unwrap()
        })
    );
    // 44 days on: swept, but kept; the call stays deleted.
    push_timestamp(&k.tx, deleted + 44 * DAY);
    k.pass(0);
    k.pass(crate::expiry::SWEEP_INTERVAL_MS + 1000);
    assert!(is_tombstone(k.index(&aid, 1)));
    k.sync(&own, 3, ev(CeEvent::Accepted, fresh(3)));
    assert!(k.lines(&aid).is_empty());
    // 46 days on: the sweep removes it.
    push_timestamp(&k.tx, deleted + 46 * DAY);
    k.pass(0);
    k.pass(crate::expiry::SWEEP_INTERVAL_MS + 1000);
    assert_eq!(k.index(&aid, 1), None);
    k.take();
    k.sync(&own, 4, ev(CeEvent::Accepted, fresh(4)));
    assert_eq!(k.status_of(&aid, 1), Some(CallStatus::Accepted));
    k.lock();
}

// ---- Decline (Task 5, facts §12.7) ----

/// The ACI service id path of `PUT /v1/messages/…` for `sid`.
fn messages_path(sid: &str) -> String {
    format!("/v1/messages/{sid}")
}

impl Calls {
    /// Our own other device (device 1, our account's identity) on the fake
    /// server: what we send our own ACI can be opened. Its first message
    /// takes a fresh session (no envelope from [`Self::own_phone`] before).
    fn own_device(&mut self) -> crate::send::tests::Remote {
        let dev = self
            .c
            .pool
            .run_until(crate::send::tests::Remote::with_identity(
                &[1],
                self.c.phone.aci_identity,
            ));
        let own = self.c.phone.aci.service_id_string();
        self.c
            .e
            .world
            .recipients
            .borrow_mut()
            .insert(own, dev.keys_json(None));
        dev
    }

    /// This device's protocol address (what we send comes from it).
    fn our_address(&self) -> libsignal_protocol::ProtocolAddress {
        libsignal_protocol::ProtocolAddress::new(
            self.c.phone.aci.service_id_string(),
            libsignal_protocol::DeviceId::try_from(OUR_DEVICE).unwrap(),
        )
    }

    /// The JSON bodies of every `PUT /v1/messages/{sid}` so far.
    fn puts_to(&self, sid: &str) -> Vec<Value> {
        self.c
            .e
            .world
            .requests_to("PUT", &messages_path(sid))
            .into_iter()
            .map(|(_, b)| serde_json::from_slice(&b).unwrap())
            .collect()
    }

    /// The `n`th PUT to our own ACI, opened by our device 1 `dev`.
    fn open_own(&mut self, dev: &crate::send::tests::Remote, n: usize) -> (Value, sp::Content) {
        let own = self.c.phone.aci.service_id_string();
        let body = self.puts_to(&own)[n].clone();
        let from = self.our_address();
        let c = self.c.pool.run_until(dev.open_put(&from, &own, 1, &body));
        (body, c)
    }

    /// The `n`th PUT to `peer`, opened by `peer`'s device 1.
    fn open_peer(&mut self, peer: &Alice, n: usize) -> (Value, sp::Content) {
        let body = self.puts_to(&peer.aci.service_id_string())[n].clone();
        let from = self.our_address();
        let c = self.c.pool.run_until(peer.open_put(&from, &body));
        (body, c)
    }

    /// Decline in `conv`, then run until stalled; the error's text.
    fn decline(&mut self, conv: &str) -> Result<(), &'static str> {
        let r = self.c.pool.run_until(self.c.client.decline_call(conv));
        self.c.pool.run_until_stalled();
        r.map_err(|e| crate::client::decline_error_text(&e))
    }
}

/// The `CallMessage` of `c`.
fn call_message(c: sp::Content) -> sp::CallMessage {
    match c.content {
        Some(sp::content::Content::CallMessage(cm)) => cm,
        other => panic!("not a call message: {other:?}"),
    }
}

/// The `CallEvent` sync of `c`, and whether it is padded.
fn call_event_sync(c: sp::Content) -> (sp::sync_message::CallEvent, bool) {
    match c.content {
        Some(sp::content::Content::SyncMessage(sm)) => {
            let padded = sm.padding.as_ref().is_some_and(|p| !p.is_empty());
            match sm.content {
                Some(sp::sync_message::Content::CallEvent(e)) => (e, padded),
                other => panic!("not a call event: {other:?}"),
            }
        }
        other => panic!("not a sync message: {other:?}"),
    }
}

/// Facts §12.4/§12.7 (CS `declineDirectCall` L2572-2586 → RingRTC
/// `handle_hangup`; CD `transitionDirectCallStatus`, `updateRemoteCallHistory`):
/// a 1:1 decline sends `hangup { id, NORMAL, deviceId 0 }` to the caller,
/// broadcast and not urgent; the ring ends at once; the line goes Declined;
/// then our own devices get the padded `CallEvent` NOT_ACCEPTED sync.
#[test]
fn declining_a_direct_call_sends_desktops_hangup_and_sync() {
    on_big_stack(declining_a_direct_call_sends_desktops_hangup_and_sync_run);
}

fn declining_a_direct_call_sends_desktops_hangup_and_sync_run() {
    use sp::call_message::hangup::Type as HangupType;
    let mut k = Calls::new();
    let dev = k.own_device();
    let (a, id) = k.contact();
    let own = k.c.phone.aci.service_id_string();
    for (n, (call_id, video)) in [(77u64, false), (78, true)].into_iter().enumerate() {
        let env = n as u64 + 1;
        k.send(&a, 0, env, &offer(call_id, video), fresh(env));
        k.take();
        assert_eq!(k.decline(&id), Ok(()));
        let evs = k.take();
        assert_eq!(ring_events(&evs), vec![ended_json(&id)], "{call_id}");
        let lines = line_events(&evs);
        assert_eq!(lines.len(), 1, "{evs:?}");
        assert_eq!(k.status_of(&id, call_id), Some(CallStatus::Declined));
        // The hangup: one PUT to the caller.
        assert_eq!(k.puts_to(&a.aci.service_id_string()).len(), n + 1);
        let (body, c) = k.open_peer(&a, n);
        assert_eq!(body["urgent"], json!(false));
        assert_eq!(body["online"], json!(false));
        let cm = call_message(c);
        assert_eq!(
            cm,
            sp::CallMessage {
                hangup: Some(sp::call_message::Hangup {
                    id: Some(call_id),
                    r#type: Some(HangupType::HangupNormal as i32),
                    device_id: Some(0),
                }),
                ..Default::default()
            }
        );
        assert_eq!(cm.destination_device_id, None);
        // The sync: one PUT to our own devices.
        assert_eq!(k.puts_to(&own).len(), n + 1);
        let (body, c) = k.open_own(&dev, n);
        assert_eq!(body["urgent"], json!(false));
        let (ev, padded) = call_event_sync(c);
        assert!(padded);
        let Some(crate::model::CallIndexRecord::Line { ts, .. }) = k.index(&id, call_id) else {
            panic!("indexed");
        };
        assert!(ts >= server(fresh(env)));
        let ty = if video {
            CeType::VideoCall
        } else {
            CeType::AudioCall
        };
        assert_eq!(
            ev,
            sp::sync_message::CallEvent {
                conversation_id: Some(aci_bytes(&a.aci)),
                call_id: Some(call_id),
                timestamp: Some(ts),
                r#type: Some(ty as i32),
                direction: Some(Dir::Incoming as i32),
                event: Some(CeEvent::NotAccepted as i32),
            }
        );
    }
    // Locked: refused, nothing sent.
    let before = k.puts();
    k.lock();
    assert_eq!(k.decline(&id), Err("locked"));
    assert_eq!(k.puts(), before);
}

/// Facts §12.4/§12.7 (CS `declineGroupCall` L2588-2610 → RingRTC
/// `cancel_group_ring` L832-876): a group decline sends the opaque ring
/// response DECLINED to our own ACI only, `HANDLE_IMMEDIATELY` (urgent);
/// the line stays as it is, no `CallEvent`; the ring id is cancelled, so
/// it never rings again.
#[test]
fn declining_a_group_ring_tells_only_our_devices() {
    on_big_stack(declining_a_group_ring_tells_only_our_devices_run);
}

fn declining_a_group_ring_tells_only_our_devices_run() {
    use rtc::call_message::ring_response::Type as RespType;
    use sp::call_message::opaque::Urgency;
    let mut k = Calls::new();
    let dev = k.own_device();
    let a = k.alice();
    let b = k.alice();
    let g = crate::receive::group_identifier(&KEY);
    let gid = k.group(&[(a.aci, false), (b.aci, false)], true, |_| {});
    k.send(&a, 0, 1, &ring(&g, 5, false), fresh(1));
    k.take();
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    let before = k.lines(&gid);
    assert_eq!(k.decline(&gid), Ok(()));
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&gid)]);
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    assert_eq!(k.lines(&gid), before, "the line as it was");
    // One PUT, to our own ACI.
    assert_eq!(k.puts(), 1);
    let (body, c) = k.open_own(&dev, 0);
    assert_eq!(body["urgent"], json!(true));
    let cm = call_message(c);
    let opaque = cm.opaque.clone().expect("opaque");
    assert_eq!(opaque.urgency, Some(Urgency::HandleImmediately as i32));
    assert_eq!(
        cm,
        sp::CallMessage {
            opaque: Some(opaque.clone()),
            ..Default::default()
        }
    );
    let inner = rtc::CallMessage::decode(opaque.data.unwrap().as_slice()).unwrap();
    assert_eq!(
        inner,
        rtc::CallMessage {
            ring_intention: None,
            ring_response: Some(rtc::call_message::RingResponse {
                group_id: Some(g.to_vec()),
                ring_id: Some(5),
                r#type: Some(RespType::Declined as i32),
            }),
        }
    );
    // The same ring again: it never rings; as a ring id cancelled before
    // (Desktop's "started" event for it, CS L3757-3814), the line goes to
    // the "started" status.
    k.send(&a, 0, 2, &ring(&g, 5, false), fresh(2));
    assert!(ring_events(&k.take()).is_empty());
    assert_eq!(k.statuses(&gid), vec![CallStatus::GenericGroupCall]);
    assert_eq!(k.puts(), 1, "nothing more sent");
    k.lock();
}

/// A decline goes once: a second one, or one after the call was answered
/// elsewhere, is "no call" and sends nothing; an Accepted hangup that
/// arrives while the decline's PUT is in flight is handled after the
/// decline's line write (Desktop's order: Declined and its NOT_ACCEPTED
/// sync, then Accepted wins).
#[test]
fn decline_twice_or_after_answer_sends_at_most_one_hangup() {
    on_big_stack(decline_twice_or_after_answer_sends_at_most_one_hangup_run);
}

fn decline_twice_or_after_answer_sends_at_most_one_hangup_run() {
    let mut k = Calls::new();
    let _dev = k.own_device();
    let (a, id) = k.contact();
    let (aid, own) = (a.aci.service_id_string(), k.c.phone.aci.service_id_string());
    // Twice.
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    assert_eq!(k.decline(&id), Ok(()));
    assert_eq!(k.decline(&id), Err("no call"));
    assert_eq!(k.puts_to(&aid).len(), 1);
    assert_eq!(k.puts_to(&own).len(), 1, "one sync");
    // Answered on the phone first.
    k.send(&a, 0, 2, &offer(2, false), fresh(2));
    k.send(&a, 0, 3, &hangup(2, 1, Some(1)), fresh(3));
    k.take();
    assert_eq!(k.decline(&id), Err("no call"));
    assert_eq!(k.status_of(&id, 2), Some(CallStatus::Accepted));
    assert_eq!(k.puts_to(&aid).len(), 1);
    // Answered on the phone while our hangup is on its way: the caller's
    // ACCEPTED hangup waits for the ACI lock the decline holds through its
    // line write (Desktop's order: Declined and the NOT_ACCEPTED sync
    // first), then turns the line Accepted.
    k.send(&a, 0, 4, &offer(3, false), fresh(4));
    k.take();
    k.hold(&aid);
    let result = k.spawn_decline(&id);
    assert_eq!(k.c.e.world.held.borrow().len(), 1, "the hangup in flight");
    let accepted = k.envelope(&a, 0, &hangup(3, 1, Some(1)), fresh(5));
    k.push_unacked(5, accepted);
    assert!(result.borrow().is_none());
    k.release();
    assert_eq!(*result.borrow(), Some(Ok(())));
    assert!(k.c.e.world.acks.borrow().contains(&(5, 200)));
    let statuses: Vec<Value> = line_events(&k.take())
        .iter()
        .map(|e| e["message"]["call"]["status"].clone())
        .collect();
    assert_eq!(statuses, vec![json!("declined"), json!("accepted")]);
    assert_eq!(k.status_of(&id, 3), Some(CallStatus::Accepted));
    assert_eq!(k.puts_to(&aid).len(), 2, "one hangup per decline");
    assert_eq!(k.puts_to(&own).len(), 2, "the decline's NOT_ACCEPTED sync");
    k.lock();
}

impl Calls {
    /// Hold every `PUT /v1/messages/{sid}` unanswered until [`Self::release`].
    fn hold(&mut self, sid: &str) {
        *self.c.e.world.hold_path.borrow_mut() = Some(messages_path(sid));
    }

    /// Answer the held requests (at the socket's next event: a push) and
    /// run until stalled.
    fn release(&mut self) {
        *self.c.e.world.hold_path.borrow_mut() = None;
        push_timestamp(&self.tx, SERVER_NOW);
        self.c.pool.run_until_stalled();
    }

    /// Decline in `conv` in a task of its own, run until stalled; its
    /// result once it ends.
    fn spawn_decline(&mut self, conv: &str) -> Rc<RefCell<Option<Result<(), &'static str>>>> {
        let result: Rc<RefCell<Option<Result<(), &'static str>>>> = Rc::default();
        let (client, out, conv) = (self.c.client.clone(), result.clone(), conv.to_owned());
        self.c
            .pool
            .spawner()
            .spawn_local(async move {
                let r = client.decline_call(&conv).await;
                *out.borrow_mut() = Some(r.map_err(|e| crate::client::decline_error_text(&e)));
            })
            .unwrap();
        self.c.pool.run_until_stalled();
        result
    }

    /// Push `bytes` as envelope `id`, run until stalled; not asserted acked.
    fn push_unacked(&mut self, id: u64, bytes: Vec<u8>) {
        self.tx
            .unbounded_send(WebSocketRequestMessage {
                verb: Some("PUT".into()),
                path: Some("/api/v1/message".into()),
                body: Some(bytes),
                headers: vec![format!("X-Signal-Timestamp:{}", header(id))],
                id: Some(id),
            })
            .unwrap();
        self.c.pool.run_until_stalled();
    }
}

/// Review M2: once the hangup went out, a line write that fails for any
/// reason but a gone vault is not an error (the caller has the decline; a
/// retry would only find no call); one that fails because the session
/// ended uncommitted is `locked`. No sync goes in either case.
#[test]
fn a_failed_line_write_after_the_hangup_is_not_an_error() {
    on_big_stack(a_failed_line_write_after_the_hangup_is_not_an_error_run);
}

fn a_failed_line_write_after_the_hangup_is_not_an_error_run() {
    let mut k = Calls::new();
    let _dev = k.own_device();
    let (a, id) = k.contact();
    let (aid, own) = (a.aci.service_id_string(), k.c.phone.aci.service_id_string());
    // The commit fails (a storage error, not the lock).
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.take();
    k.hold(&aid);
    let result = k.spawn_decline(&id);
    k.c.e.backend.fail_flush.set(true);
    k.release();
    k.c.e.backend.fail_flush.set(false);
    assert_eq!(*result.borrow(), Some(Ok(())));
    assert_eq!(k.puts_to(&aid).len(), 1, "the hangup went out");
    assert!(k.puts_to(&own).is_empty(), "no sync");
    assert!(line_events(&k.take()).is_empty());
    // The session ended uncommitted meanwhile: locked.
    k.send(&a, 0, 2, &offer(2, false), fresh(2));
    k.take();
    let s = k.c.client.session().unwrap();
    k.hold(&aid);
    let result = k.spawn_decline(&id);
    s.receiver.end_uncommitted();
    k.release();
    assert_eq!(*result.borrow(), Some(Err("locked")));
    assert_eq!(k.puts_to(&aid).len(), 2, "the hangup went out");
    assert!(k.puts_to(&own).is_empty(), "no sync");
    drop(s);
    k.lock();
}

/// Review M3/M5: a block stored while the decline waits for the ACI lock
/// (here held by the test) is seen under the lock: `no call`, nothing
/// sent, for the caller and for the group alike.
#[test]
fn a_block_while_the_decline_waits_for_the_lock_sends_nothing() {
    on_big_stack(a_block_while_the_decline_waits_for_the_lock_sends_nothing_run);
}

fn a_block_while_the_decline_waits_for_the_lock_sends_nothing_run() {
    let mut k = Calls::new();
    let _dev = k.own_device();
    let (a, aid) = k.contact();
    let b = k.alice();
    let g = crate::receive::group_identifier(&KEY);
    let gid = k.group(&[(a.aci, false), (b.aci, false)], true, |_| {});
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.send(&b, 1, 2, &ring(&g, 7, false), fresh(2));
    k.take();
    let s = k.c.client.session().unwrap();
    for (conv, block_aci) in [(aid.clone(), true), (gid.clone(), false)] {
        let guard = k.c.pool.run_until(s.receiver.aci_lock().lock());
        let result = k.spawn_decline(&conv);
        assert!(result.borrow().is_none(), "waits for the lock");
        let aci = a.aci;
        k.with_store(|store| async move {
            let mut l = crate::accept::load_blocked(&store).await.unwrap();
            if block_aci {
                l.block_aci(aci, Some(T0));
            } else {
                l.block_group(g, Some(T0));
            }
            crate::accept::store_blocked(&store, &l).await.unwrap();
        });
        drop(guard);
        k.c.pool.run_until_stalled();
        assert_eq!(*result.borrow(), Some(Err("no call")), "{conv}");
        assert_eq!(ring_events(&k.take()), vec![ended_json(&conv)]);
    }
    assert_eq!(k.puts(), 0);
    assert_eq!(k.status_of(&aid, 1), Some(CallStatus::Pending));
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    drop(s);
    k.lock();
}

/// Review Focus 3: a block ends the ring, and Decline then answers "no
/// call" and sends nothing; a block stored while the ring is still up (no
/// batch saw it) is checked by the decline itself.
#[test]
fn decline_after_a_block_sends_nothing() {
    on_big_stack(decline_after_a_block_sends_nothing_run);
}

fn decline_after_a_block_sends_nothing_run() {
    let mut k = Calls::new();
    let own = k.own_phone();
    let (a, aid) = k.contact();
    let (b, bid) = k.contact();
    let g = crate::receive::group_identifier(&KEY);
    let gid = k.group(&[(a.aci, false), (b.aci, false)], true, |_| {});
    // Blocked by a sync: the ring ended already.
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.take();
    k.sync(&own, 2, blocked_sync(&[a.aci], &[]));
    assert_eq!(ring_events(&k.take()), vec![ended_json(&aid)]);
    assert_eq!(k.decline(&aid), Err("no call"));
    // Blocked behind the batch's back while ringing: the decline ends the
    // ring and sends nothing.
    k.send(&b, 1, 3, &offer(2, false), fresh(3));
    k.send(&b, 1, 4, &ring(&g, 9, false), fresh(4));
    k.take();
    let bb = b.aci;
    k.with_store(|store| async move {
        let mut l = crate::accept::load_blocked(&store).await.unwrap();
        l.block_aci(bb, Some(T0));
        l.block_group(g, Some(T0));
        crate::accept::store_blocked(&store, &l).await.unwrap();
    });
    assert_eq!(k.decline(&bid), Err("no call"));
    assert_eq!(k.decline(&gid), Err("no call"));
    assert_eq!(
        ring_events(&k.take()),
        vec![ended_json(&bid), ended_json(&gid)]
    );
    assert_eq!(k.status_of(&bid, 2), Some(CallStatus::Pending));
    assert_eq!(k.statuses(&gid), vec![CallStatus::Ringing]);
    assert_eq!(k.puts(), 0);
    k.lock();
}

/// A hangup that does not go out leaves the line as it was and the ring
/// ended (the bar does not come back); a sync that fails after the
/// hangup went out is not an error (DIFFERS: Desktop's job queue retries
/// it).
#[test]
fn a_failed_hangup_keeps_the_line_and_ends_the_ring() {
    on_big_stack(a_failed_hangup_keeps_the_line_and_ends_the_ring_run);
}

fn a_failed_hangup_keeps_the_line_and_ends_the_ring_run() {
    let mut k = Calls::new();
    let (a, id) = k.contact();
    let g = crate::receive::group_identifier(&KEY);
    let gid = k.group(&[(a.aci, false)], true, |_| {});
    // The hangup fails (every not-urgent PUT answers 500).
    k.send(&a, 0, 1, &offer(1, false), fresh(1));
    k.take();
    k.c.e.world.fail_not_urgent.set(Some(500));
    assert_eq!(k.decline(&id), Err("send failed"));
    k.c.e.world.fail_not_urgent.set(None);
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&id)]);
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    assert_eq!(k.status_of(&id, 1), Some(CallStatus::Pending));
    k.pass(RING_TIMEOUT_MS);
    assert!(ring_events(&k.take()).is_empty(), "never rings again");
    assert_eq!(k.status_of(&id, 1), Some(CallStatus::Pending));
    // The group response fails (our own keys answer 500).
    k.send(&a, 0, 2, &ring(&g, 4, false), fresh(2));
    k.take();
    k.c.e.world.own_keys_status.set(Some(500));
    assert_eq!(k.decline(&gid), Err("send failed"));
    let evs = k.take();
    assert_eq!(ring_events(&evs), vec![ended_json(&gid)]);
    assert!(line_events(&evs).is_empty(), "{evs:?}");
    // The hangup goes out, the sync fails: declined all the same.
    k.send(&a, 0, 3, &offer(3, false), fresh(3));
    k.take();
    assert_eq!(k.decline(&id), Ok(()));
    k.c.e.world.own_keys_status.set(None);
    assert_eq!(k.status_of(&id, 3), Some(CallStatus::Declined));
    assert_eq!(ring_events(&k.take()), vec![ended_json(&id)]);
    k.lock();
}
