// SPDX-License-Identifier: AGPL-3.0-only

use std::rc::Rc;

use futures::executor::block_on;
use libsignal_protocol::{
    DeviceId, IdentityKeyPair, SenderKeyStore, create_sender_key_distribution_message,
};

use super::*;
use crate::store::crypto::TEST_PARAMS;
use crate::store::{EncryptedStore, MemoryBackend};
use crate::stores::IdentityScope;

const CONV: &str = "g:00112233";
const DAY: u64 = 86_400;
/// A server time far from the browser clock (1970 + ~11.5 days).
const T0: u64 = 1_000_000;

fn aci(n: u8) -> Aci {
    Aci::from_uuid_bytes([n; 16])
}

fn our() -> ProtocolAddress {
    ProtocolAddress::new(aci(0xAA).service_id_string(), DeviceId::new(1).unwrap())
}

async fn stores() -> ProtocolStores<MemoryBackend> {
    let es = Rc::new(
        EncryptedStore::create_with(MemoryBackend::new(), "pw", TEST_PARAMS)
            .await
            .unwrap(),
    );
    ProtocolStores::new(
        es,
        IdentityScope::Aci,
        IdentityKeyPair::generate(&mut SystemRng),
        42,
    )
}

async fn record(s: &ProtocolStores<MemoryBackend>) -> GroupSenderKeyRecord {
    s.vault()
        .get_with(NS_GROUP_SENDER_KEY, CONV, GroupSenderKeyRecord::decode)
        .await
        .unwrap()
        .unwrap()
}

/// Create our libsignal sender key for `id` (as the send would).
async fn create_key(s: &ProtocolStores<MemoryBackend>, id: Uuid) {
    let mut s = s.clone();
    create_sender_key_distribution_message(&our(), id, &mut s, &mut SystemRng)
        .await
        .unwrap();
}

async fn has_key(s: &ProtocolStores<MemoryBackend>, id: Uuid) -> bool {
    let mut s = s.clone();
    s.load_sender_key(&our(), id).await.unwrap().is_some()
}

#[test]
fn first_use_creates_distribution_id() {
    block_on(async {
        let s = stores().await;
        let members = [aci(1), aci(2)];
        let devices = vec![(aci(1), vec![1, 2]), (aci(2), vec![1])];
        let plan = prepare(&s, CONV, &our(), &members, &devices, T0)
            .await
            .unwrap();
        assert_eq!(plan.distribution_id.get_version_num(), 4);
        assert_eq!(plan.needs_key, devices);
        let r = record(&s).await;
        assert_eq!(r.distribution_id, *plan.distribution_id.as_bytes());
        assert_eq!(r.created_at_secs, T0);
        assert!(r.holders.is_empty());

        // Stable on the next prepare; another group gets another id.
        let again = prepare(&s, CONV, &our(), &members, &devices, T0 + 1)
            .await
            .unwrap();
        assert_eq!(again.distribution_id, plan.distribution_id);
        let other = prepare(&s, "g:ff", &our(), &members, &devices, T0)
            .await
            .unwrap();
        assert_ne!(other.distribution_id, plan.distribution_id);
    });
}

#[test]
fn rotates_after_90_days() {
    block_on(async {
        let s = stores().await;
        let m = [aci(1)];
        let d = vec![(aci(1), vec![1])];
        let plan = prepare(&s, CONV, &our(), &m, &d, T0).await.unwrap();
        let id = plan.distribution_id;
        create_key(&s, id).await;
        record_holders(&s, CONV, &d, &m).await.unwrap();

        // One second short of 90 days: kept.
        let p = prepare(&s, CONV, &our(), &m, &d, T0 + 90 * DAY - 1)
            .await
            .unwrap();
        assert!(p.needs_key.is_empty());
        assert!(has_key(&s, id).await);
        assert_eq!(record(&s).await.created_at_secs, T0);

        // 90 days: reset, same distribution id.
        let p = prepare(&s, CONV, &our(), &m, &d, T0 + 90 * DAY)
            .await
            .unwrap();
        assert_eq!(p.distribution_id, id);
        assert_eq!(p.needs_key, d);
        assert!(!has_key(&s, id).await);
        assert_eq!(record(&s).await.created_at_secs, T0 + 90 * DAY);
    });
}

#[test]
fn rotates_when_member_left() {
    block_on(async {
        let s = stores().await;
        let all = [aci(1), aci(2), aci(3)];
        let d = vec![(aci(1), vec![1]), (aci(2), vec![1]), (aci(3), vec![1])];
        let id = prepare(&s, CONV, &our(), &all, &d, T0)
            .await
            .unwrap()
            .distribution_id;
        create_key(&s, id).await;
        record_holders(&s, CONV, &d, &all).await.unwrap();

        // A member joining does not reset: only the new member needs the key.
        let joined = [aci(1), aci(2), aci(3), aci(4)];
        let mut d4 = d.clone();
        d4.push((aci(4), vec![1]));
        let p = prepare(&s, CONV, &our(), &joined, &d4, T0 + 1)
            .await
            .unwrap();
        assert_eq!(p.needs_key, vec![(aci(4), vec![1])]);
        assert!(has_key(&s, id).await);
        record_holders(&s, CONV, &p.needs_key, &joined)
            .await
            .unwrap();

        // aci(2) left: reset; every remaining member device needs the new key.
        let left = [aci(1), aci(3), aci(4)];
        let d_left = vec![(aci(1), vec![1]), (aci(3), vec![1]), (aci(4), vec![1])];
        let p = prepare(&s, CONV, &our(), &left, &d_left, T0 + 2)
            .await
            .unwrap();
        assert_eq!(p.distribution_id, id);
        assert_eq!(p.needs_key, d_left);
        assert!(!has_key(&s, id).await);
        assert_eq!(record(&s).await.created_at_secs, T0 + 2);

        // Nobody left since the reset send: no second reset.
        create_key(&s, id).await;
        record_holders(&s, CONV, &d_left, &left).await.unwrap();
        let p = prepare(&s, CONV, &our(), &left, &d_left, T0 + 3)
            .await
            .unwrap();
        assert!(p.needs_key.is_empty());
        assert!(has_key(&s, id).await);
    });
}

#[test]
fn new_device_needs_key_old_devices_dont() {
    block_on(async {
        let s = stores().await;
        let m = [aci(1), aci(2)];
        let d = vec![(aci(1), vec![1]), (aci(2), vec![1, 3])];
        prepare(&s, CONV, &our(), &m, &d, T0).await.unwrap();
        record_holders(&s, CONV, &d, &m).await.unwrap();

        // aci(1) linked device 2; a non-member's devices are ignored;
        // duplicate devices are listed once.
        let d2 = vec![
            (aci(1), vec![1, 2, 2]),
            (aci(2), vec![3, 1]),
            (aci(9), vec![1]),
        ];
        let p = prepare(&s, CONV, &our(), &m, &d2, T0 + 1).await.unwrap();
        assert_eq!(p.needs_key, vec![(aci(1), vec![2])]);

        // Only delivered devices become holders.
        record_holders(&s, CONV, &[(aci(1), vec![2])], &m)
            .await
            .unwrap();
        let p = prepare(&s, CONV, &our(), &m, &d2, T0 + 2).await.unwrap();
        assert!(p.needs_key.is_empty());
        let r = record(&s).await;
        assert_eq!(r.holders, vec![(aci(1), vec![1, 2]), (aci(2), vec![1, 3])]);
    });
}

#[test]
fn rotation_clears_holders_and_deletes_key() {
    block_on(async {
        let s = stores().await;
        let m = [aci(1), aci(2)];
        let d = vec![(aci(1), vec![1]), (aci(2), vec![1])];
        let id = prepare(&s, CONV, &our(), &m, &d, T0)
            .await
            .unwrap()
            .distribution_id;
        create_key(&s, id).await;
        record_holders(&s, CONV, &d, &m).await.unwrap();
        assert_eq!(record(&s).await.holders.len(), 2);

        let p = prepare(&s, CONV, &our(), &m, &d, T0 + 100 * DAY)
            .await
            .unwrap();
        assert_eq!(p.needs_key, d);
        let r = record(&s).await;
        assert!(r.holders.is_empty());
        assert_eq!(r.members_at_last_send, m.to_vec());
        assert!(!has_key(&s, id).await);

        // The next distribution message carries a fresh key.
        create_key(&s, id).await;
        assert!(has_key(&s, id).await);

        // record_holders drops holders that left, without needing a reset
        // first (prepare resets on the next send).
        record_holders(&s, CONV, &d, &[aci(1)]).await.unwrap();
        let r = record(&s).await;
        assert_eq!(r.holders, vec![(aci(1), vec![1])]);
        assert_eq!(r.members_at_last_send, vec![aci(1)]);
    });
}

#[test]
fn record_v1_roundtrip_trailing_rejected() {
    let rec = GroupSenderKeyRecord {
        distribution_id: new_distribution_id(),
        created_at_secs: T0,
        members_at_last_send: vec![aci(1), aci(2)],
        holders: vec![(aci(1), vec![1, 2])],
    };
    let bytes = rec.encode().unwrap();
    assert_eq!(bytes[0], 1);
    assert_eq!(GroupSenderKeyRecord::decode(&bytes).unwrap(), rec);

    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert!(GroupSenderKeyRecord::decode(&trailing).is_err());
    let mut v2 = bytes.to_vec();
    v2[0] = 2;
    assert!(GroupSenderKeyRecord::decode(&v2).is_err());
    assert!(GroupSenderKeyRecord::decode(&[0x40]).is_err());
    assert!(GroupSenderKeyRecord::decode(&[]).is_err());
    for n in 1..bytes.len() {
        assert!(GroupSenderKeyRecord::decode(&bytes[..n]).is_err());
    }

    // Out of bounds: rejected on encode and decode.
    let bad = |f: &dyn Fn(&mut GroupSenderKeyRecord)| {
        let mut r = rec.clone();
        f(&mut r);
        assert!(r.encode().is_err());
    };
    bad(&|r| r.distribution_id[6] = 0x1f); // not v4
    bad(&|r| r.members_at_last_send.push(aci(1))); // duplicate member
    bad(&|r| r.holders.push((aci(3), vec![1]))); // holder not a member
    bad(&|r| r.holders.push((aci(1), vec![3]))); // duplicate holder
    bad(&|r| r.holders[0].1 = vec![]);
    bad(&|r| r.holders[0].1 = vec![0]);
    bad(&|r| r.holders[0].1 = vec![128]);
    bad(&|r| r.holders[0].1 = vec![2, 2]);
    bad(&|r| r.members_at_last_send = (0..1002u32).map(big_aci).collect());

    // A record with too many members decodes as an error.
    let raw = crate::model::encode_tagged(
        "t",
        1,
        &(
            rec.distribution_id,
            T0,
            (0..1002u32)
                .map(|i| uuid::Uuid::from(big_aci(i)).into_bytes())
                .collect::<Vec<_>>(),
            Vec::<([u8; 16], Vec<u32>)>::new(),
        ),
    )
    .unwrap();
    assert!(GroupSenderKeyRecord::decode(&raw).is_err());
    let raw = crate::model::encode_tagged(
        "t",
        1,
        &(
            rec.distribution_id,
            T0,
            vec![[1u8; 16]],
            vec![([1u8; 16], (1..=129u32).collect::<Vec<_>>())],
        ),
    )
    .unwrap();
    assert!(GroupSenderKeyRecord::decode(&raw).is_err());

    // Debug carries no ids.
    let dbg = format!("{rec:?}");
    assert!(!dbg.contains(&aci(1).service_id_string()));
    assert!(!dbg.contains(&Uuid::from_bytes(rec.distribution_id).to_string()));
    let plan = SenderKeyPlan {
        distribution_id: Uuid::from_bytes(rec.distribution_id),
        needs_key: vec![(aci(1), vec![1])],
    };
    let dbg = format!("{plan:?}");
    assert!(!dbg.contains(&plan.distribution_id.to_string()));
    assert!(!dbg.contains(&aci(1).service_id_string()));
}

fn big_aci(i: u32) -> Aci {
    let mut b = [0u8; 16];
    b[..4].copy_from_slice(&i.to_be_bytes());
    Aci::from_uuid_bytes(b)
}

#[test]
fn uses_server_time() {
    block_on(async {
        // The browser clock is decades past T0: a browser-clock age would
        // reset the key on every send. Only the supplied server time counts.
        let s = stores().await;
        let m = [aci(1)];
        let d = vec![(aci(1), vec![1])];
        let id = prepare(&s, CONV, &our(), &m, &d, T0)
            .await
            .unwrap()
            .distribution_id;
        create_key(&s, id).await;
        record_holders(&s, CONV, &d, &m).await.unwrap();
        let p = prepare(&s, CONV, &our(), &m, &d, T0 + 89 * DAY)
            .await
            .unwrap();
        assert!(p.needs_key.is_empty());
        assert!(has_key(&s, id).await);
        assert_eq!(record(&s).await.created_at_secs, T0);

        // A key created more than a day after server now is reset.
        let p = prepare(&s, CONV, &our(), &m, &d, T0 - 2 * DAY)
            .await
            .unwrap();
        assert_eq!(p.needs_key, d);
        assert!(!has_key(&s, id).await);
        assert_eq!(record(&s).await.created_at_secs, T0 - 2 * DAY);
    });
}

#[test]
fn damaged_record_gets_fresh_distribution_id() {
    block_on(async {
        let s = stores().await;
        let m = [aci(1)];
        let d = vec![(aci(1), vec![1])];
        let id = prepare(&s, CONV, &our(), &m, &d, T0)
            .await
            .unwrap()
            .distribution_id;
        s.vault()
            .put_encoded(NS_GROUP_SENDER_KEY, CONV, &[9])
            .await
            .unwrap();
        let p = prepare(&s, CONV, &our(), &m, &d, T0).await.unwrap();
        assert_ne!(p.distribution_id, id);
        assert_eq!(p.needs_key, d);
    });
}

#[test]
fn invalid_input_rejected() {
    block_on(async {
        let s = stores().await;
        let m = [aci(1)];
        for bad in [vec![0u32], vec![128]] {
            let d = vec![(aci(1), bad)];
            assert!(prepare(&s, CONV, &our(), &m, &d, T0).await.is_err());
        }
        let many: Vec<Aci> = (0..1002u32).map(big_aci).collect();
        assert!(prepare(&s, CONV, &our(), &many, &[], T0).await.is_err());
        // record_holders needs the state prepare creates.
        assert!(record_holders(&s, CONV, &[], &m).await.is_err());
    });
}
