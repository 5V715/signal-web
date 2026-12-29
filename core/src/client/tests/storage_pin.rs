// SPDX-License-Identifier: AGPL-3.0-only

//! Pinning from signal-web through the client (pin from web Task 2,
//! signal-facts §7.9): `Client::set_pinned`, the storage worker's pin job
//! and `PUT /v1/storage/` against the fake `storage.signal.org` of
//! [`storage_server`].

use super::*;
use crate::client::pin_error_text;
use crate::storage_service::sync::CONFLICT_WAIT_MS;
use crate::storage_service::tests::{AccountFixture, account_fixture, bin_entry, storage_record};

/// The `n`th write the fake host saw, opened with `master`.
struct OpenedWrite {
    version: u64,
    /// The manifest plaintext, decoded (identifiers, `recordIkm`).
    manifest: proto::ManifestRecord,
    /// The manifest plaintext's `sourceDevice` (field 3), read at the wire
    /// level (the trimmed proto does not declare it).
    source_device: Option<u64>,
    insert_key: Vec<u8>,
    insert_plain: Vec<u8>,
    delete_key: Vec<Vec<u8>>,
    clear_all: bool,
}

fn opened_write(c: &Chat, master: &[u8; 32], n: usize) -> OpenedWrite {
    use crate::storage_service::keys::open;
    let op = c.e.world.storage.writes.borrow()[n].clone();
    let k = StorageKey::from_master(master);
    let m = op.manifest.unwrap();
    let plain = open(&k.manifest_key(m.version), &m.value).unwrap();
    let source_device = crate::storage_service::wire::fields(&plain)
        .unwrap()
        .iter()
        .rfind(|f| f.number == 3)
        .map(|f| f.varint().unwrap());
    let manifest = proto::ManifestRecord::decode(&plain[..]).unwrap();
    assert_eq!(op.insert_item.len(), 1, "one insert");
    let item = &op.insert_item[0];
    let insert_plain = open(&k.item_key(&item.key, Some(&IKM)), &item.value)
        .unwrap()
        .to_vec();
    OpenedWrite {
        version: m.version,
        manifest,
        source_device,
        insert_key: item.key.clone(),
        insert_plain,
        delete_key: op.delete_key,
        clear_all: op.clear_all,
    }
}

impl Chat {
    /// Start `set_pinned(id, pinned)`; its answer (as its
    /// [`pin_error_text`]) lands in the cell once it resolved.
    fn start_pin(&self, id: &str, pinned: bool) -> Rc<RefCell<Option<Result<(), &'static str>>>> {
        let client = self.client.clone();
        let id = id.to_owned();
        let out = Rc::new(RefCell::new(None));
        let o = out.clone();
        self.pool
            .spawner()
            .spawn_local(async move {
                let r = client.set_pinned(&id, pinned).await;
                *o.borrow_mut() = Some(r.map_err(|e| pin_error_text(&e)));
            })
            .unwrap();
        out
    }

    /// `set_pinned(id, pinned)`, run until stalled; its answer.
    fn pin(&mut self, id: &str, pinned: bool) -> Result<(), &'static str> {
        let r = self.start_pin(id, pinned);
        self.pool.run_until_stalled();
        r.borrow_mut().take().expect("answered")
    }

    fn writes(&self) -> usize {
        self.e.world.storage.writes.borrow().len()
    }

    /// Our own other device (device 1, our account's identity) on the
    /// fake server: what we send our own ACI can be opened.
    fn own_device(&mut self) -> crate::send::tests::Remote {
        let dev = self
            .pool
            .run_until(crate::send::tests::Remote::with_identity(
                &[1],
                self.phone.aci_identity,
            ));
        let own = self.phone.aci.service_id_string();
        self.e
            .world
            .recipients
            .borrow_mut()
            .insert(own, dev.keys_json(None));
        dev
    }

    /// Every sync message sent to our own ACI so far, opened in order by
    /// `dev` (each body once).
    fn own_syncs(&mut self, dev: &crate::send::tests::Remote) -> Vec<sp::SyncMessage> {
        let own = self.phone.aci.service_id_string();
        let from = libsignal_protocol::ProtocolAddress::new(
            own.clone(),
            libsignal_protocol::DeviceId::try_from(OUR_DEVICE).unwrap(),
        );
        let bodies: Vec<Value> = self
            .e
            .world
            .requests_to("PUT", &format!("/v1/messages/{own}"))
            .into_iter()
            .map(|(_, b)| serde_json::from_slice(&b).unwrap())
            .collect();
        let mut out = vec![];
        for body in bodies {
            let content = self.pool.run_until(dev.open_put(&from, &own, 1, &body));
            if let Some(sp::content::Content::SyncMessage(m)) = content.content {
                out.push(m);
            }
        }
        out
    }

    fn clear_storage_log(&self) {
        self.e.world.storage.log.borrow_mut().clear();
    }
}

/// The FetchLatest type of a sync message, if it is one.
fn fetch_latest_type(m: &sp::SyncMessage) -> Option<i32> {
    match &m.content {
        Some(sp::sync_message::Content::FetchLatest(f)) => f.r#type,
        _ => None,
    }
}

/// `f`'s account as the phone publishes it at `version`, after a contact
/// and a group record.
fn publish_fixture(c: &Chat, f: &AccountFixture, version: u64, g: [u8; 32]) -> Published {
    publish(
        &c.e.world,
        &MASTER,
        version,
        &[
            contact(f.c, false, true, false),
            Rec::Group {
                master_key: g,
                blocked: false,
                whitelisted: true,
            },
            Rec::RawAccount(storage_record(&f.parts)),
        ],
    )
}

#[test]
fn pin_writes_v_plus_one_and_keeps_every_other_record() {
    on_big_stack(pin_writes_v_plus_one_and_keeps_every_other_record_run);
}

fn pin_writes_v_plus_one_and_keeps_every_other_record_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    let published = publish_fixture(&c, &f, 5, [0x44; 32]);
    let dev = c.own_device();
    let _tx = c.connect_pushing();
    c.sync();
    assert_eq!(c.version(), Some(5));
    let a_id = f.a.service_id_string();
    let g_id = group_id(&f.g);
    assert_eq!(c.pinned(), Some(vec![a_id.clone(), g_id.clone()]));
    c.clear_storage_log();
    let from = c.events.borrow().len();
    let b_id = f.b.service_id_string();

    assert_eq!(c.pin(&b_id, true), Ok(()));
    assert_eq!(
        c.storage_lines(),
        [
            "GET /v1/storage/manifest/version/5 HTTP/1.1",
            "GET /v1/storage/manifest HTTP/1.1",
            "PUT /v1/storage/read HTTP/1.1",
            "PUT /v1/storage/ HTTP/1.1",
        ]
    );
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    assert_eq!(w.version, 6);
    assert_eq!(w.manifest.version, 6);
    assert_eq!(
        w.source_device,
        Some(u64::from(c.client.session().unwrap().account.device_id))
    );
    assert_eq!(w.manifest.record_ikm, IKM);
    // v5's identifiers, in order, with only the ACCOUNT raw swapped.
    let want: Vec<(Vec<u8>, i32)> = published
        .raws
        .iter()
        .zip([Type::Contact, Type::Groupv2, Type::Account])
        .map(|(raw, ty)| {
            let raw = if ty == Type::Account {
                w.insert_key.clone()
            } else {
                raw.to_vec()
            };
            (raw, ty as i32)
        })
        .collect();
    let got: Vec<(Vec<u8>, i32)> = w
        .manifest
        .identifiers
        .iter()
        .map(|i| (i.raw.clone(), i.r#type))
        .collect();
    assert_eq!(got, want);
    assert_eq!(w.insert_key.len(), 16);
    assert_ne!(&w.insert_key[..], &published.raws[2][..]);
    assert_eq!(w.delete_key, [published.raws[2].to_vec()]);
    assert!(!w.clear_all);
    // Task 1's Pin(B): B's entry right after G's, every other byte kept.
    let mut parts = f.parts.clone();
    parts.insert(11, bin_entry(f.b));
    assert_eq!(w.insert_plain, storage_record(&parts));

    // Committed: v6, the new ACCOUNT id, B last.
    assert_eq!(c.version(), Some(6));
    assert_eq!(
        c.pinned(),
        Some(vec![a_id.clone(), g_id.clone(), b_id.clone()])
    );
    assert_eq!(c.updated_since(from), std::slice::from_ref(&b_id));
    assert_eq!(c.update_since(from, &b_id)["pinned"], 2);
    // The fake host took it: the next sync finds nothing newer.
    let state = futures::executor::block_on(crate::storage_service::sync::load_state(
        &c.client.store().unwrap(),
    ))
    .unwrap();
    assert_eq!(state, (6, Some(w.insert_key.clone())));
    // One FetchLatest{STORAGE_MANIFEST} to our own devices.
    let fetches: Vec<i32> = c
        .own_syncs(&dev)
        .iter()
        .filter_map(fetch_latest_type)
        .collect();
    assert_eq!(
        fetches,
        [sp::sync_message::fetch_latest::Type::StorageManifest as i32]
    );
    // The next sync: nothing newer than our write.
    c.clear_storage_log();
    let own = c.own_phone();
    c.phone_sends(&own, &_tx, 1, fetch_latest());
    c.sync();
    assert_eq!(
        c.storage_lines(),
        ["GET /v1/storage/manifest/version/6 HTTP/1.1"]
    );
    c.pool.run_until(c.client.lock());
}

#[test]
fn unpin_removes_both_spellings_and_keeps_unresolved() {
    on_big_stack(unpin_removes_both_spellings_and_keeps_unresolved_run);
}

fn unpin_removes_both_spellings_and_keeps_unresolved_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let from = c.events.borrow().len();
    let a_id = f.a.service_id_string();
    assert_eq!(c.pin(&a_id, false), Ok(()));
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    // Task 1's Unpin(A): all three spellings go, the e164-only, PNI,
    // legacy and release-notes pins and every other byte stay.
    let mut parts = f.parts.clone();
    parts.remove(9);
    parts.remove(8);
    parts.remove(2);
    assert_eq!(w.insert_plain, storage_record(&parts));
    assert_eq!(c.pinned(), Some(vec![group_id(&f.g)]));
    // A has no conversation: its placeholder, hidden.
    let a = c.update_since(from, &a_id);
    assert_eq!(a["hidden"], true);
    assert_eq!(c.version(), Some(6));
    c.pool.run_until(c.client.lock());
}

/// The phone's v6 for the conflict test: field 2 renamed and Z pinned
/// after G.
fn renamed_parts(f: &AccountFixture, z: Aci) -> Vec<Vec<u8>> {
    let mut parts = f.parts.clone();
    parts[1] = len_field(2, b"Renamed");
    parts.insert(11, bin_entry(z));
    parts
}

#[test]
fn conflict_keeps_the_phones_newer_account_fields() {
    on_big_stack(conflict_keeps_the_phones_newer_account_fields_run);
}

fn conflict_keeps_the_phones_newer_account_fields_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let z = v4_aci();
    let v6 = renamed_parts(&f, z);
    let plain = storage_record(&v6);
    let other = f.c;
    // The phone writes v6 between our read and our write.
    *c.e.world.storage.before_write.borrow_mut() = Some(Box::new(move |w: &World| {
        publish(
            w,
            &MASTER,
            6,
            &[
                contact(other, false, true, false),
                Rec::RawAccount(plain.clone()),
            ],
        );
    }));
    let b_id = f.b.service_id_string();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 1, "the first PUT: 409");
    assert!(answer.borrow().is_none(), "waiting");
    c.wait(CONFLICT_WAIT_MS[0] - 1);
    assert_eq!(c.writes(), 1);
    c.wait(1);
    assert_eq!(c.writes(), 2, "again after the wait");
    assert_eq!(*answer.borrow(), Some(Ok(())));
    let w = opened_write(&c, &MASTER, 1);
    assert_eq!(w.version, 7);
    // Rebuilt from the phone's v6: its name, Z, then B.
    let mut want = v6.clone();
    want.insert(12, bin_entry(f.b));
    assert_eq!(w.insert_plain, storage_record(&want));
    assert_eq!(c.version(), Some(7));
    assert_eq!(
        c.pinned(),
        Some(vec![
            f.a.service_id_string(),
            group_id(&f.g),
            z.service_id_string(),
            b_id
        ])
    );
    c.pool.run_until(c.client.lock());
}

/// The phone writes after our sync, before we read the latest manifest:
/// a conflict too (it must be the version just applied). The job waits,
/// syncs the phone's version and writes on top of it.
#[test]
fn manifest_newer_than_the_sync_is_a_conflict() {
    on_big_stack(manifest_newer_than_the_sync_is_a_conflict_run);
}

fn manifest_newer_than_the_sync_is_a_conflict_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    c.clear_storage_log();
    let z = v4_aci();
    let plain = storage_record(&renamed_parts(&f, z));
    *c.e.world.storage.before_latest.borrow_mut() = Some(Box::new(move |w: &World| {
        publish(w, &MASTER, 6, &[Rec::RawAccount(plain.clone())]);
    }));
    let answer = c.start_pin(&f.b.service_id_string(), true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 0, "nothing written over v6");
    assert_eq!(
        c.storage_lines(),
        [
            "GET /v1/storage/manifest/version/5 HTTP/1.1",
            "GET /v1/storage/manifest HTTP/1.1",
        ]
    );
    c.wait(CONFLICT_WAIT_MS[0]);
    assert_eq!(*answer.borrow(), Some(Ok(())));
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    assert_eq!(w.version, 7);
    let mut want = renamed_parts(&f, z);
    want.insert(12, bin_entry(f.b));
    assert_eq!(w.insert_plain, storage_record(&want));
    c.pool.run_until(c.client.lock());
}

/// The server's latest manifest is older than the one applied: nothing is
/// written over it.
#[test]
fn server_behind_the_applied_version_writes_nothing() {
    on_big_stack(server_behind_the_applied_version_writes_nothing_run);
}

fn server_behind_the_applied_version_writes_nothing_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    publish_fixture(&c, &f, 4, [0x44; 32]);
    assert_eq!(c.pin(&f.b.service_id_string(), true), Err("failed"));
    assert_eq!(c.writes(), 0);
    assert_eq!(c.version(), Some(5));
    c.pool.run_until(c.client.lock());
}

/// A phone that writes again before every write of ours (re-armed each
/// time), from `plain`'s account.
fn bump_before_every_write(plain: Rc<Vec<u8>>) -> StorageHook {
    Box::new(move |w: &World| {
        let v = w.storage.manifest.borrow().as_ref().unwrap().version;
        publish(w, &MASTER, v + 1, &[Rec::RawAccount((*plain).clone())]);
        *w.storage.before_write.borrow_mut() = Some(bump_before_every_write(plain.clone()));
    })
}

#[test]
fn three_conflicts_give_up() {
    on_big_stack(three_conflicts_give_up_run);
}

fn three_conflicts_give_up_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let plain = Rc::new(storage_record(&f.parts));
    *c.e.world.storage.before_write.borrow_mut() = Some(bump_before_every_write(plain));
    let b_id = f.b.service_id_string();
    let s = c.client.session().unwrap();
    let handled = s.after_done_runs.get();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 1);
    c.wait(999);
    assert_eq!(c.writes(), 1);
    c.wait(1);
    assert_eq!(c.writes(), 2);
    c.wait(4_999);
    assert_eq!(c.writes(), 2);
    c.wait(1);
    assert_eq!(c.writes(), 3);
    assert_eq!(*answer.borrow(), Some(Err("failed")));
    // Final review 4 (M9): the second and third attempts' syncs applied
    // v6 and v7, each handled once (the last one not again at the end).
    assert_eq!(s.after_done_runs.get() - handled, 2);
    drop(s);
    c.wait(60_000);
    assert_eq!(c.writes(), 3, "given up");
    // What the last sync applied (v7; the phone's v8 came with the third
    // write), and no pin added.
    assert_eq!(c.version(), Some(7));
    assert!(!c.pinned().unwrap().contains(&b_id));
    c.e.world.storage.before_write.borrow_mut().take();
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_limit_counts_listed_pins_only() {
    on_big_stack(pin_limit_counts_listed_pins_only_run);
}

fn pin_limit_counts_listed_pins_only_run() {
    let mut c = storage_chat();
    let four: Vec<Aci> = (0..4).map(|_| v4_aci()).collect();
    let pins = |acis: &[Aci], extra: Option<[u8; 32]>| {
        let mut p: Vec<Pin> = acis.iter().map(|a| Pin::Aci(*a)).collect();
        p.extend(extra.map(Pin::Group));
        p
    };
    publish(
        &c.e.world,
        &MASTER,
        5,
        &[Rec::Account {
            typing: false,
            pins: pins(&four, None),
        }],
    );
    let _tx = c.connect_pushing();
    c.sync();
    let e = v4_aci().service_id_string();
    // Four contacts: full, nothing written.
    assert_eq!(c.pin(&e, true), Err("full"));
    assert_eq!(c.writes(), 0);
    assert!(
        c.storage_lines()
            .iter()
            .all(|l| !l.starts_with("PUT /v1/storage/ "))
    );
    // Unpinning always works.
    assert_eq!(c.pin(&four[0].service_id_string(), false), Ok(()));
    assert_eq!(c.writes(), 1);
    // Three contacts and a group nobody has a record of: three listed.
    let unknown = [0x66; 32];
    publish(
        &c.e.world,
        &MASTER,
        7,
        &[Rec::Account {
            typing: false,
            pins: pins(&four[1..], Some(unknown)),
        }],
    );
    // A group pin needs its group record; a contact pin does not.
    assert_eq!(c.pin(&e, true), Ok(()));
    assert_eq!(c.writes(), 2);
    let w = opened_write(&c, &MASTER, 1);
    assert_eq!(w.version, 8);
    assert_eq!(c.pinned().unwrap().len(), 5);
    c.pool.run_until(c.client.lock());
}

#[test]
fn already_pinned_or_not_pinned_writes_nothing() {
    on_big_stack(already_pinned_or_not_pinned_writes_nothing_run);
}

fn already_pinned_or_not_pinned_writes_nothing_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let from = c.events.borrow().len();
    // A is pinned already, C is not pinned: nothing written.
    assert_eq!(c.pin(&f.a.service_id_string(), true), Ok(()));
    assert_eq!(c.pin(&f.c.service_id_string(), false), Ok(()));
    assert_eq!(c.writes(), 0);
    assert_eq!(c.version(), Some(5));
    assert!(c.updated_since(from).is_empty());
    // G's unpin is a change (the one write).
    assert_eq!(c.pin(&group_id(&f.g), false), Ok(()));
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    let mut parts = f.parts.clone();
    parts.remove(10);
    assert_eq!(w.insert_plain, storage_record(&parts));
    assert_eq!(c.version(), Some(6));
    assert_eq!(c.updated_since(from), [group_id(&f.g)]);
    c.pool.run_until(c.client.lock());
}

#[test]
fn no_key_or_no_manifest_refuses_without_writing() {
    on_big_stack(no_key_or_no_manifest_refuses_without_writing_run);
}

fn no_key_or_no_manifest_refuses_without_writing_run() {
    let b = v4_aci().service_id_string();
    // No master key (a Keys sync left none): one Request{KEYS}.
    {
        let mut c = storage_chat();
        publish(&c.e.world, &MASTER, 5, &[]);
        let tx = c.connect_pushing();
        let own = c.own_phone();
        c.sync();
        c.phone_sends(&own, &tx, 1, keys(Some(vec![2; 33]), None));
        let base = c.own_sends();
        let syncs = c.syncs();
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.own_sends(), base + 1, "one Keys request");
        assert_eq!(c.syncs(), syncs, "no storage call");
        assert_eq!(c.writes(), 0);
        c.pool.run_until(c.client.lock());
    }
    // The key dropped after a decrypt failure.
    {
        let mut c = storage_chat();
        publish(&c.e.world, &OTHER, 5, &[]);
        let _tx = c.connect_pushing();
        c.sync();
        c.wait(1_000);
        assert!(c.client.session().unwrap().storage_key_dropped.get());
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.writes(), 0);
        c.pool.run_until(c.client.lock());
    }
    // No manifest (404): none is created.
    {
        let mut c = storage_chat();
        let _tx = c.connect_pushing();
        c.sync();
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.pin(&b, false), Err("unavailable"));
        assert_eq!(c.writes(), 0);
        assert!(c.e.world.storage.manifest.borrow().is_none());
        c.pool.run_until(c.client.lock());
    }
}

#[test]
fn no_account_record_refuses_without_writing() {
    on_big_stack(no_account_record_refuses_without_writing_run);
}

fn no_account_record_refuses_without_writing_run() {
    let b = v4_aci().service_id_string();
    // A manifest without an ACCOUNT identifier.
    {
        let mut c = storage_chat();
        publish(
            &c.e.world,
            &MASTER,
            5,
            &[contact(v4_aci(), false, true, false)],
        );
        let _tx = c.connect_pushing();
        c.sync();
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.writes(), 0);
        c.pool.run_until(c.client.lock());
    }
    // One whose ACCOUNT record is not on the host.
    {
        let mut c = storage_chat();
        let f = account_fixture();
        let published = publish_fixture(&c, &f, 5, [0x44; 32]);
        let _tx = c.connect_pushing();
        c.sync();
        c.e.world
            .storage
            .items
            .borrow_mut()
            .remove(&published.raws[2].to_vec());
        assert_eq!(c.pin(&b, true), Err("unavailable"));
        assert_eq!(c.writes(), 0);
        assert_eq!(c.version(), Some(5));
        c.pool.run_until(c.client.lock());
    }
}

/// Task 1 review M1+M2: the rewriter edits field 4 only when prost, as
/// Desktop and the read path, reads the record as an account. A later
/// contact member (field 1), or an account field prost cannot read (field
/// 8 as LEN): refused, nothing written. Final review 1: so is a oneof
/// member the trimmed proto does not declare (field 5, a story
/// distribution list in Desktop's), after the account or before it.
#[test]
fn account_record_prost_does_not_read_as_account_is_refused() {
    on_big_stack(account_record_prost_does_not_read_as_account_is_refused_run);
}

fn account_record_prost_does_not_read_as_account_is_refused_run() {
    let f = account_fixture();
    let mut contact_after = storage_record(&f.parts);
    contact_after.extend(len_field(1, &len_field(1, b"x")));
    let mut bad_typing = f.parts.clone();
    bad_typing[3] = len_field(8, b"on");
    let mut list_after = storage_record(&f.parts);
    list_after.extend(len_field(5, &len_field(1, b"x")));
    let list_before = [len_field(5, &len_field(1, b"x")), storage_record(&f.parts)].concat();
    for plain in [
        contact_after,
        storage_record(&bad_typing),
        list_after,
        list_before,
    ] {
        let mut c = storage_chat();
        publish(&c.e.world, &MASTER, 5, &[Rec::RawAccount(plain)]);
        let _tx = c.connect_pushing();
        c.sync();
        assert_eq!(c.pin(&f.b.service_id_string(), true), Err("failed"));
        assert_eq!(c.pin(&f.a.service_id_string(), false), Err("failed"));
        assert_eq!(c.writes(), 0);
        c.pool.run_until(c.client.lock());
    }
}

/// Task 1 review M4: a chat Desktop's pins cannot name, or a group whose
/// record is not stored, is refused before anything is queued.
#[test]
fn chat_that_cannot_be_pinned_is_refused_at_once() {
    on_big_stack(chat_that_cannot_be_pinned_is_refused_at_once_run);
}

fn chat_that_cannot_be_pinned_is_refused_at_once_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    put_group_chat(&mut c, &[0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    c.clear_storage_log();
    let v6 = uuid::Uuid::from_u128(0x11111111_1111_6111_8111_111111111111).to_string();
    for id in [
        "11111111-1111-4111-8111-111111111111",
        v6.as_str(),
        &f.a.service_id_string().to_uppercase(),
        "PNI:11111111-1111-4111-8111-111111111112",
        "g:00",
        &group_id(&[0x77; 32]),
        "",
    ] {
        assert_eq!(c.pin(id, true), Err("failed"), "{id}");
    }
    // A stored group is pinned by its record's key.
    assert_eq!(c.pin(&group_id(&[0x44; 32]), true), Ok(()));
    assert_eq!(c.writes(), 1);
    let w = opened_write(&c, &MASTER, 0);
    let mut parts = f.parts.clone();
    parts.insert(11, len_field(14, &len_field(4, &[0x44; 32])));
    assert_eq!(w.insert_plain, storage_record(&parts));
    c.pool.run_until(c.client.lock());
}

#[test]
fn queued_changes_run_in_order() {
    on_big_stack(queued_changes_run_in_order_run);
}

fn queued_changes_run_in_order_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let b_id = f.b.service_id_string();
    let first = c.start_pin(&b_id, true);
    let second = c.start_pin(&b_id, false);
    c.pool.run_until_stalled();
    assert_eq!(*first.borrow(), Some(Ok(())));
    assert_eq!(*second.borrow(), Some(Ok(())));
    assert_eq!(c.writes(), 2);
    let (w1, w2) = (opened_write(&c, &MASTER, 0), opened_write(&c, &MASTER, 1));
    assert_eq!((w1.version, w2.version), (6, 7));
    let mut pinned = f.parts.clone();
    pinned.insert(11, bin_entry(f.b));
    assert_eq!(w1.insert_plain, storage_record(&pinned));
    assert_eq!(w2.insert_plain, storage_record(&f.parts));
    assert_eq!(w2.delete_key, std::slice::from_ref(&w1.insert_key));
    assert!(!c.pinned().unwrap().contains(&b_id));
    assert_eq!(c.version(), Some(7));
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_while_not_connected_or_queue_full() {
    on_big_stack(pin_while_not_connected_or_queue_full_run);
}

fn pin_while_not_connected_or_queue_full_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let b_id = f.b.service_id_string();
    // Not connected: no storage worker.
    assert_eq!(c.pin(&b_id, true), Err("unavailable"));
    let _tx = c.connect_pushing();
    c.sync();
    // Eight wait while the first one's read is held; the ninth is refused.
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_reads_only.set(true);
    let running = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    let queued: Vec<_> = (0..8).map(|i| c.start_pin(&b_id, i % 2 == 1)).collect();
    c.pool.run_until_stalled();
    assert_eq!(c.pin(&b_id, true), Err("failed"), "the queue is full");
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(*running.borrow(), Some(Ok(())));
    for q in &queued {
        assert_eq!(*q.borrow(), Some(Ok(())));
    }
    c.pool.run_until(c.client.lock());
    assert_eq!(c.pin(&b_id, true), Err("locked"));
}

#[test]
fn connection_end_during_the_write_fails_and_commits_nothing() {
    on_big_stack(connection_end_during_the_write_fails_and_commits_nothing_run);
}

fn connection_end_during_the_write_fails_and_commits_nothing_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    c.e.world.close_on_push_end.set(true);
    let tx = c.connect_pushing();
    c.sync();
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_writes_only.set(true);
    let b_id = f.b.service_id_string();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "PUT /v1/storage/ HTTP/1.1"
    );
    let store = c.client.store().unwrap();
    let state_keys = [
        store.physical_key_for_test(NS, K_STORAGE_STATE),
        store.physical_key_for_test(NS, K_PINNED),
    ];
    drop(store);
    let from = c.e.backend.ops.borrow().len();
    let flushes = c.e.backend.flushes.get();
    // The connection ends while the write is held.
    let (tx2, rx2) = mpsc::unbounded();
    *c.e.world.pushes.borrow_mut() = Some(rx2);
    drop(tx);
    c.pool.run_until_stalled();
    let got = answer.borrow_mut().take().expect("answered, not hung");
    assert!(matches!(got, Err("unavailable" | "failed")), "{got:?}");
    assert!(
        c.e.backend.ops.borrow()[from..]
            .iter()
            .all(|(op, k)| *op != "put" || !state_keys.contains(k)),
        "nothing of the pin staged"
    );
    assert_eq!(c.e.backend.flushes.get(), flushes, "nothing committed");
    assert_eq!(c.version(), Some(5));
    // The server took it after all: the next connection's sync applies it.
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    c.wait(1_000);
    c.sync();
    assert_eq!(c.version(), Some(6));
    assert!(c.pinned().unwrap().contains(&b_id));
    drop(tx2);
    c.pool.run_until(c.client.lock());
}

#[test]
fn lock_during_the_pin_job_answers_locked() {
    on_big_stack(lock_during_the_pin_job_answers_locked_run);
}

fn lock_during_the_pin_job_answers_locked_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_reads_only.set(true);
    let answer = c.start_pin(&f.b.service_id_string(), true);
    let queued = c.start_pin(&f.c.service_id_string(), true);
    c.pool.run_until_stalled();
    assert_eq!(
        c.storage_lines().last().unwrap(),
        "PUT /v1/storage/read HTTP/1.1"
    );
    c.pool.run_until(c.client.lock());
    assert_eq!(*answer.borrow(), Some(Err("locked")));
    // Queued, not started: answered when the worker ends.
    assert_eq!(*queued.borrow(), Some(Err("unavailable")));
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 0);
}

#[test]
fn write_after_a_key_change_commits_nothing_locally() {
    on_big_stack(write_after_a_key_change_commits_nothing_locally_run);
}

fn write_after_a_key_change_commits_nothing_locally_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_writes_only.set(true);
    let b_id = f.b.service_id_string();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 0, "held");
    // A Keys sync with a new master lands while the write is held.
    c.phone_sends(&own, &tx, 1, keys(Some(OTHER.to_vec()), None));
    assert_eq!(c.version(), Some(0), "reset by the new key");
    let syncs = c.syncs();
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(*answer.borrow(), Some(Ok(())), "written");
    assert_eq!(c.writes(), 1);
    assert_eq!(c.version(), Some(0), "nothing committed locally");
    assert!(!c.pinned().unwrap().contains(&b_id));
    // The phone re-uploads under its new key; the next sync uses it.
    publish(
        &c.e.world,
        &OTHER,
        9,
        &[Rec::RawAccount(storage_record(&f.parts))],
    );
    c.sync();
    assert_eq!(c.syncs(), syncs + 1);
    assert_eq!(c.version(), Some(9));
    c.pool.run_until(c.client.lock());
}

/// Final review 5 (Task 2's M2 guard): `Keys` syncs A→B→A while the
/// write is held. The effective key is A again at the commit, so only
/// `stored + 1 == written` (the version reset to 0 by B) stops a commit:
/// `Written`, nothing committed, a sync wanted, which then applies the
/// server's v6.
#[test]
fn keys_a_b_a_while_the_write_is_held_commits_nothing() {
    on_big_stack(keys_a_b_a_while_the_write_is_held_commits_nothing_run);
}

fn keys_a_b_a_while_the_write_is_held_commits_nothing_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let tx = c.connect_pushing();
    let own = c.own_phone();
    c.sync();
    let gate = Rc::new(Gate::default());
    *c.e.world.storage.gate.borrow_mut() = Some(gate.clone());
    c.e.world.storage.gate_writes_only.set(true);
    let b_id = f.b.service_id_string();
    let answer = c.start_pin(&b_id, true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 0, "held");
    c.phone_sends(&own, &tx, 1, keys(Some(OTHER.to_vec()), None));
    c.phone_sends(&own, &tx, 2, keys(Some(MASTER.to_vec()), None));
    assert_eq!(c.version(), Some(0), "reset by the key changes");
    c.e.world.storage.gate.borrow_mut().take();
    gate.release();
    c.pool.run_until_stalled();
    assert_eq!(*answer.borrow(), Some(Ok(())), "written");
    assert_eq!(c.writes(), 1);
    assert_eq!(c.version(), Some(0), "nothing committed locally");
    assert!(!c.pinned().unwrap().contains(&b_id));
    let s = c.client.session().unwrap();
    assert!(s.storage_pending.get(), "a sync wanted");
    drop(s);
    // The wanted sync applies what the server took.
    c.sync();
    assert_eq!(c.version(), Some(6));
    assert!(c.pinned().unwrap().contains(&b_id));
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_success_resets_the_backoff() {
    on_big_stack(pin_success_resets_the_backoff_run);
}

fn pin_success_resets_the_backoff_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let s = c.client.session().unwrap();
    let mut b = s.storage_backoff.get();
    b.delay_and_increment();
    s.storage_backoff.set(b);
    assert_ne!(s.storage_backoff.get(), Default::default());
    assert_eq!(c.pin(&f.b.service_id_string(), true), Ok(()));
    assert_eq!(s.storage_backoff.get(), Default::default());
    drop(s);
    c.pool.run_until(c.client.lock());
}

#[test]
fn pin_keys_never_reach_the_vault_or_events() {
    on_big_stack(pin_keys_never_reach_the_vault_or_events_run);
}

fn pin_keys_never_reach_the_vault_or_events_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    let g = [0x44; 32];
    publish_fixture(&c, &f, 5, g);
    put_group_chat(&mut c, &g);
    let _tx = c.connect_pushing();
    c.sync();
    let from_ops = c.e.backend.ops.borrow().len();
    let from_events = c.events.borrow().len();
    // A contact pin after a 409 round, a group pin, a refused pin.
    let plain = storage_record(&f.parts);
    let other = f.c;
    *c.e.world.storage.before_write.borrow_mut() = Some(Box::new(move |w: &World| {
        publish(
            w,
            &MASTER,
            6,
            &[
                contact(other, false, true, false),
                Rec::Group {
                    master_key: [0x44; 32],
                    blocked: false,
                    whitelisted: true,
                },
                Rec::RawAccount(plain.clone()),
            ],
        );
    }));
    let answer = c.start_pin(&f.b.service_id_string(), true);
    c.pool.run_until_stalled();
    c.wait(CONFLICT_WAIT_MS[0]);
    assert_eq!(*answer.borrow(), Some(Ok(())));
    assert_eq!(c.pin(&group_id(&g), true), Ok(()));
    // A group with no stored record cannot be pinned.
    let errors = [c.pin(&group_id(&[0x77; 32]), true)];
    assert_eq!(errors, [Err("failed")]);
    assert_eq!(c.writes(), 3);
    assert_eq!(c.version(), Some(8));

    let store = c.client.store().unwrap();
    // What the pin jobs wrote: the version and ACCOUNT id, the pins, and
    // what their syncs apply.
    let allowed = [
        store.physical_key_for_test(NS, K_STORAGE_STATE),
        store.physical_key_for_test(NS, K_PINNED),
        store.physical_key_for_test(NS, K_TYPING),
        store.physical_key_for_test(NS, crate::accept::K_BLOCKED),
        store.physical_key_for_test(NS_ACCEPT, &f.c.service_id_string()),
        store.physical_key_for_test(NS_ACCEPT, &group_id(&g)),
    ];
    let written: Vec<Vec<u8>> = c.e.backend.ops.borrow()[from_ops..]
        .iter()
        .filter(|(op, _)| *op == "put")
        .map(|(_, k)| k.clone())
        .collect();
    assert!(!written.is_empty());
    assert!(written.iter().all(|k| allowed.contains(k)), "{written:?}");
    let k = StorageKey::from_master(&MASTER);
    let mut secrets: Vec<Vec<u8>> = vec![
        STORAGE_USER.as_bytes().to_vec(),
        STORAGE_PASSWORD.as_bytes().to_vec(),
        MASTER.to_vec(),
        k.bytes().to_vec(),
        IKM.to_vec(),
        g.to_vec(),
        f.g.to_vec(),
    ];
    for v in 5..=8 {
        secrets.push(k.manifest_key(v).to_vec());
    }
    for n in 0..c.writes() {
        let w = opened_write(&c, &MASTER, n);
        secrets.push(k.item_key(&w.insert_key, Some(&IKM)).to_vec());
        secrets.push(w.insert_plain.clone());
    }
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    // Every key written since the pins started, its plaintext scanned.
    let (c_id, g_id) = (f.c.service_id_string(), group_id(&g));
    let named = [
        (NS, K_STORAGE_STATE),
        (NS, K_PINNED),
        (NS, K_TYPING),
        (NS, crate::accept::K_BLOCKED),
        (NS_ACCEPT, c_id.as_str()),
        (NS_ACCEPT, g_id.as_str()),
    ];
    let mut scanned = 0;
    for (ns, key) in named {
        if !written.contains(&store.physical_key_for_test(ns, key)) {
            continue;
        }
        scanned += 1;
        let v = futures::executor::block_on(store.get_with(ns, key, |v| Ok(v.to_vec())))
            .unwrap()
            .unwrap();
        for s in &secrets {
            assert!(!contains(&v, s), "{ns}/{key}");
        }
    }
    assert!(scanned >= 2, "the state and the pins at least");
    let ev = serde_json::to_string(&c.events.borrow()[from_events..]).unwrap();
    assert!(ev.contains("conversationUpdated"), "{ev}");
    for s in &secrets {
        for text in [STANDARD.encode(s), crate::receive::hex(s)] {
            assert!(!ev.contains(&text));
        }
    }
    for s in [STORAGE_USER, STORAGE_PASSWORD] {
        assert!(!ev.contains(s));
    }
    // The error texts are fixed.
    for e in errors {
        assert!(crate::client::PIN_ERRORS.contains(&e.unwrap_err()));
    }
    drop(store);
    c.pool.run_until(c.client.lock());
}

/// Review M4: a sync inside the retry loop that applied a manifest gets
/// its usual handling at once (the stop cancelled, the typing setting
/// applied), not only when the job ends.
#[test]
fn intermediate_sync_is_handled_before_the_retry() {
    on_big_stack(intermediate_sync_is_handled_before_the_retry_run);
}

fn intermediate_sync_is_handled_before_the_retry_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let plain = Rc::new(storage_record(&f.parts));
    *c.e.world.storage.before_write.borrow_mut() = Some(bump_before_every_write(plain));
    let answer = c.start_pin(&f.b.service_id_string(), true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 1);
    // A stop in progress and a typing cache to fill, seen by the next
    // sync that applies a manifest (the second attempt's, v6).
    let s = c.client.session().unwrap();
    let keys_seen = s.storage_keys_seen.get();
    s.storage_stop.set(Some((u64::MAX, keys_seen)));
    s.typing_applied.set(None);
    c.wait(CONFLICT_WAIT_MS[0]);
    assert_eq!(c.writes(), 2, "the second attempt: 409 again");
    assert!(answer.borrow().is_none(), "waiting 5 s");
    assert_eq!(c.version(), Some(6));
    assert_eq!(s.storage_stop.get(), None, "cancelled by the applied sync");
    assert_eq!(s.typing_applied.get(), Some(true), "applied at once");
    drop(s);
    c.wait(CONFLICT_WAIT_MS[1]);
    assert_eq!(*answer.borrow(), Some(Err("failed")));
    c.e.world.storage.before_write.borrow_mut().take();
    c.pool.run_until(c.client.lock());
}

/// Review M5: a pin while a decrypt stop is pending: the job's sync fails
/// again, nothing is written, and the stop in progress stays as it was.
#[test]
fn pin_while_a_decrypt_stop_is_pending_writes_nothing() {
    on_big_stack(pin_while_a_decrypt_stop_is_pending_writes_nothing_run);
}

fn pin_while_a_decrypt_stop_is_pending_writes_nothing_run() {
    let mut c = storage_chat();
    publish(&c.e.world, &OTHER, 5, &[]);
    let _tx = c.connect_pushing();
    c.sync();
    let s = c.client.session().unwrap();
    let stop = s.storage_stop.get();
    assert!(stop.is_some(), "a stop is pending");
    let backoff = s.storage_backoff.get();
    assert_eq!(c.pin(&v4_aci().service_id_string(), true), Err("failed"));
    assert_eq!(c.writes(), 0);
    assert_eq!(s.storage_stop.get(), stop, "unchanged");
    assert_eq!(s.storage_backoff.get(), backoff, "no second step");
    assert!(!s.storage_key_dropped.get());
    drop(s);
    c.pool.run_until(c.client.lock());
}

/// Review M5: a 5xx from the write: `failed`, nothing committed.
#[test]
fn server_error_on_the_write_commits_nothing() {
    on_big_stack(server_error_on_the_write_commits_nothing_run);
}

fn server_error_on_the_write_commits_nothing_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    c.e.world.storage.write_status.set(Some(503));
    let b_id = f.b.service_id_string();
    let flushes = c.e.backend.flushes.get();
    assert_eq!(c.pin(&b_id, true), Err("failed"));
    assert_eq!(c.writes(), 1, "one PUT, no retry");
    assert_eq!(c.e.backend.flushes.get(), flushes, "nothing committed");
    assert_eq!(c.version(), Some(5));
    assert!(!c.pinned().unwrap().contains(&b_id));
    c.wait(60_000);
    assert_eq!(c.writes(), 1);
    c.pool.run_until(c.client.lock());
}

/// Review M5: the connection ends during the wait after a 409: the job
/// answers at once, nothing more is sent or committed.
#[test]
fn connection_end_during_the_conflict_wait_answers_at_once() {
    on_big_stack(connection_end_during_the_conflict_wait_answers_at_once_run);
}

fn connection_end_during_the_conflict_wait_answers_at_once_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    c.e.world.close_on_push_end.set(true);
    let tx = c.connect_pushing();
    c.sync();
    let plain = storage_record(&f.parts);
    *c.e.world.storage.before_write.borrow_mut() = Some(Box::new(move |w: &World| {
        publish(w, &MASTER, 6, &[Rec::RawAccount(plain.clone())]);
    }));
    let answer = c.start_pin(&f.b.service_id_string(), true);
    c.pool.run_until_stalled();
    assert_eq!(c.writes(), 1, "409");
    assert!(answer.borrow().is_none(), "waiting");
    let flushes = c.e.backend.flushes.get();
    let (tx2, rx2) = mpsc::unbounded();
    *c.e.world.pushes.borrow_mut() = Some(rx2);
    drop(tx);
    c.pool.run_until_stalled();
    let got = answer
        .borrow_mut()
        .take()
        .expect("answered before the wait ended");
    assert!(matches!(got, Err("unavailable" | "failed")), "{got:?}");
    assert_eq!(c.e.backend.flushes.get(), flushes, "nothing committed");
    assert_eq!(c.version(), Some(5));
    assert_eq!(c.writes(), 1, "no second write");
    drop(tx2);
    c.pool.run_until(c.client.lock());
}

/// Review M1: a vault read that fails while committing the write: not
/// `Ok`, and a sync stays wanted, which applies the write the server took.
#[test]
fn vault_failure_at_the_commit_answers_failed_and_wants_a_sync() {
    on_big_stack(vault_failure_at_the_commit_answers_failed_and_wants_a_sync_run);
}

fn vault_failure_at_the_commit_answers_failed_and_wants_a_sync_run() {
    let mut c = storage_chat();
    let f = account_fixture();
    publish_fixture(&c, &f, 5, [0x44; 32]);
    let _tx = c.connect_pushing();
    c.sync();
    let store = c.client.store().unwrap();
    let pinned_key = store.physical_key_for_test(NS, K_PINNED);
    drop(store);
    // The pins cannot be read once the server took the write.
    let fail = c.e.backend.fail_get.clone();
    *c.e.world.storage.before_write.borrow_mut() = Some(Box::new(move |_: &World| {
        *fail.borrow_mut() = Some(pinned_key.clone());
    }));
    let b_id = f.b.service_id_string();
    assert_eq!(c.pin(&b_id, true), Err("failed"));
    assert_eq!(c.writes(), 1);
    assert!(
        c.client.session().unwrap().storage_pending.get(),
        "a sync is wanted"
    );
    c.e.backend.fail_get.borrow_mut().take();
    c.sync();
    assert_eq!(c.version(), Some(6));
    assert!(c.pinned().unwrap().contains(&b_id));
    c.pool.run_until(c.client.lock());
}
