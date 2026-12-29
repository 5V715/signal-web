// SPDX-License-Identifier: AGPL-3.0-only

//! Receive pipeline tests: a fake "Alice" (and our own phone) with in-memory
//! [`ProtocolStores`] build real libsignal sessions against the receiver's
//! stores, so every envelope here is real ciphertext.

use super::*;
use crate::account::generate_prekeys;
use crate::model::{
    AttachmentRef, ContactNames, Conversation, ConversationKind, GroupInfo,
    MAX_ATTACHMENTS_PER_MESSAGE, Message, MessageStatus, MessageView,
};
use crate::provision::{SystemRng, proto as sp};
use crate::store::{MemoryBackend, crypto::TEST_PARAMS};
use crate::stores::IdentityScope;
use crate::testutil::FailKey;
use futures::executor::block_on;
use libsignal_protocol::{
    CiphertextMessage, DeviceId, GenericSignedPreKey, IdentityKeyPair, IdentityKeyStore, KeyPair,
    KyberPreKeyRecord, PreKeyBundle, PreKeyRecord, PreKeyStore, ProtocolAddress, SenderCertificate,
    ServerCertificate, SessionStore, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
    Timestamp, message_decrypt, message_encrypt, process_prekey_bundle, sealed_sender_encrypt,
};
use rand_core09::RngCore;
use sha2::{Digest, Sha256};
use std::cell::Cell;
use std::time::SystemTime;

type S = ProtocolStores<MemoryBackend>;

const OUR_DEVICE: u32 = 2;
/// Message timestamps used by the tests (ms).
const T0: u64 = 1_800_000_000_000;

/// A random ACI that Desktop's `isAciString` accepts (version 4), so it
/// can be pinned ([`crate::storage_service::pinned::is_pin_id`]).
fn random_aci() -> Aci {
    let mut b = [0u8; 16];
    SystemRng.fill_bytes(&mut b);
    Aci::from(uuid::Builder::from_random_bytes(b).into_uuid())
}

async fn new_store(backend: MemoryBackend) -> Rc<EncryptedStore<MemoryBackend>> {
    Rc::new(
        EncryptedStore::create_with(backend, "pw", TEST_PARAMS)
            .await
            .unwrap(),
    )
}

/// The linked device under test (our receiver's side).
struct Us {
    backend: MemoryBackend,
    store: Rc<EncryptedStore<MemoryBackend>>,
    stores: S,
    aci: Aci,
    identity: IdentityKeyPair,
    signed: SignedPreKeyRecord,
    kyber: KyberPreKeyRecord,
    ecs: Vec<PreKeyRecord>,
    root: KeyPair,
}

impl Us {
    fn aci_str(&self) -> String {
        self.aci.service_id_string()
    }

    fn addr(&self) -> ProtocolAddress {
        ProtocolAddress::new(self.aci_str(), DeviceId::try_from(OUR_DEVICE).unwrap())
    }

    fn receiver(&self) -> Receiver<MemoryBackend> {
        Receiver::new(
            self.store.clone(),
            self.aci,
            OUR_DEVICE,
            self.stores.clone(),
            None,
        )
        .unwrap()
        .with_trust_roots(vec![self.root.public_key])
    }

    /// Bundle using one-time EC pre-key `i` and the last-resort Kyber key.
    fn bundle(&self, i: usize) -> PreKeyBundle {
        let ec = &self.ecs[i];
        PreKeyBundle::new(
            1234,
            DeviceId::try_from(OUR_DEVICE).unwrap(),
            Some((ec.id().unwrap(), ec.public_key().unwrap())),
            self.signed.id().unwrap(),
            self.signed.public_key().unwrap(),
            self.signed.signature().unwrap(),
            self.kyber.id().unwrap(),
            self.kyber.public_key().unwrap(),
            self.kyber.signature().unwrap(),
            *self.identity.identity_key(),
        )
        .unwrap()
    }

    async fn messages(&self, conv: &str) -> Vec<Message> {
        list_messages(&self.store, conv).await.unwrap()
    }

    async fn conversation(&self, id: &str) -> Option<Conversation> {
        get_conversation(&self.store, id).await.unwrap()
    }

    async fn conversations(&self) -> Vec<Conversation> {
        self.store
            .list::<Conversation>("conv")
            .await
            .unwrap()
            .into_iter()
            .map(|(_, c)| c)
            .collect()
    }
}

async fn us() -> Us {
    let mut rng = SystemRng;
    let backend = MemoryBackend::new();
    let store = new_store(backend.clone()).await;
    let identity = IdentityKeyPair::generate(&mut rng);
    let mut stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, identity, 1234);
    let kp = KeyPair::generate(&mut rng);
    let sig = identity
        .private_key()
        .calculate_signature(&kp.public_key.serialize(), &mut rng)
        .unwrap();
    let signed = SignedPreKeyRecord::new(
        SignedPreKeyId::from(7),
        Timestamp::from_epoch_millis(1),
        &kp,
        &sig,
    );
    stores
        .save_signed_pre_key(signed.id().unwrap(), &signed)
        .await
        .unwrap();
    let (ecs, kys) = generate_prekeys(&identity, 100, 200, 6, &mut rng).unwrap();
    for ec in &ecs {
        stores.save_pre_key(ec.id().unwrap(), ec).await.unwrap();
    }
    let kyber = kys[0].clone();
    stores
        .save_last_resort_kyber_pre_key(kyber.id().unwrap(), &kyber)
        .await
        .unwrap();
    Us {
        backend,
        store,
        stores,
        aci: random_aci(),
        identity,
        signed,
        kyber,
        ecs,
        root: KeyPair::generate(&mut rng),
    }
}

/// A remote device (a contact, or our own phone).
struct Peer {
    stores: S,
    addr: ProtocolAddress,
    identity: IdentityKeyPair,
}

impl Peer {
    fn aci(&self) -> String {
        self.addr.name().to_owned()
    }
}

async fn peer_with(aci: String, device: u32, identity: IdentityKeyPair) -> Peer {
    let store = new_store(MemoryBackend::new()).await;
    Peer {
        stores: ProtocolStores::new(store, IdentityScope::Aci, identity, 77),
        addr: ProtocolAddress::new(aci, DeviceId::try_from(device).unwrap()),
        identity,
    }
}

async fn alice() -> Peer {
    peer_with(
        random_aci().service_id_string(),
        1,
        IdentityKeyPair::generate(&mut SystemRng),
    )
    .await
}

/// Our own primary phone: same ACI and identity key, device 1.
async fn phone(us: &Us) -> Peer {
    peer_with(us.aci_str(), 1, us.identity).await
}

async fn establish(p: &Peer, us: &Us, prekey: usize) {
    process_prekey_bundle(
        &us.addr(),
        &p.addr,
        &mut p.stores.clone(),
        &mut p.stores.clone(),
        &us.bundle(prekey),
        SystemTime::now(),
        &mut SystemRng,
    )
    .await
    .unwrap();
}

/// Desktop/Android padding: 0x80 then zeros up to a multiple of 80 bytes.
fn pad(mut v: Vec<u8>) -> Vec<u8> {
    v.push(0x80);
    while !v.len().is_multiple_of(80) {
        v.push(0);
    }
    v
}

/// Encrypt `content` from `p` to us: (envelope type, ciphertext bytes).
async fn encrypt(p: &Peer, us: &Us, content: &sp::Content) -> (i32, Vec<u8>) {
    let m = message_encrypt(
        &pad(content.encode_to_vec()),
        &us.addr(),
        &p.addr,
        &mut p.stores.clone(),
        &mut p.stores.clone(),
        SystemTime::now(),
        &mut SystemRng,
    )
    .await
    .unwrap();
    let ty = match m {
        CiphertextMessage::PreKeySignalMessage(_) => sp::envelope::Type::PrekeyMessage,
        CiphertextMessage::SignalMessage(_) => sp::envelope::Type::DoubleRatchet,
        _ => unreachable!(),
    };
    (ty as i32, m.serialize().to_vec())
}

fn envelope(from: Option<&Peer>, us: &Us, ty: i32, content: Vec<u8>, ts: u64) -> Vec<u8> {
    sp::Envelope {
        r#type: Some(ty),
        source_service_id: from.map(Peer::aci),
        source_device_id: from.map(|p| p.addr.device_id().into()),
        destination_service_id: Some(us.aci_str()),
        client_timestamp: Some(ts),
        content: Some(content),
        server_timestamp: Some(ts + 5),
        ..Default::default()
    }
    .encode_to_vec()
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

fn sync(c: sp::SyncMessage) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::SyncMessage(c)),
        ..Default::default()
    }
}

fn receipt(ty: sp::receipt_message::Type, ts: &[u64]) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::ReceiptMessage(sp::ReceiptMessage {
            r#type: Some(ty as i32),
            timestamp: ts.to_vec(),
        })),
        ..Default::default()
    }
}

/// Encrypt and wrap in an envelope in one go.
async fn send(p: &Peer, us: &Us, content: &sp::Content, ts: u64) -> Vec<u8> {
    let (ty, ct) = encrypt(p, us, content).await;
    envelope(Some(p), us, ty, ct, ts)
}

fn added(events: &[Event]) -> Vec<MessageView> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::MessageAdded { message } => Some(message.clone()),
            _ => None,
        })
        .collect()
}

fn updated(events: &[Event]) -> Vec<MessageView> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::MessageUpdated { message } => Some(message.clone()),
            _ => None,
        })
        .collect()
}

fn conv_updates(events: &[Event]) -> Vec<Conversation> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::ConversationUpdated { conversation } => Some(conversation.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn text_message_creates_conversation_and_message() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;

        let env = send(&a, &us, &text("hello", T0), T0).await;
        let ev = rx.handle(&env, T0 + 10).await.unwrap();

        let m = added(&ev);
        assert_eq!(m.len(), 1, "{ev:?}");
        let expected = Message {
            id: format!("{}.{T0}", a.aci()),
            conv_id: a.aci(),
            sender: a.aci(),
            ts: T0,
            body: "hello".into(),
            outgoing: false,
            status: MessageStatus::Received,
            // Server time of receipt (the envelope's serverTimestamp).
            received_ts: T0 + 5,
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
            call: None,
            edit_failed: None,
        };
        assert_eq!(m[0], MessageView::from(&expected));
        let conv = Conversation {
            id: a.aci(),
            kind: ConversationKind::Direct,
            title: a.aci(),
            last_ts: T0,
            unread: 1,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        // Stored with the id as fallback title; shown as the shortened id.
        let mut shown = conv.clone();
        shown.title = a.aci().chars().take(8).collect();
        assert_eq!(conv_updates(&ev), vec![shown]);
        assert_eq!(us.conversation(&a.aci()).await, Some(conv));
        assert_eq!(us.messages(&a.aci()).await, vec![expected]);

        // Reply from us so Alice's next message is a plain DOUBLE_RATCHET one.
        let reply = message_encrypt(
            b"ack",
            &a.addr,
            &us.addr(),
            &mut us.stores.clone(),
            &mut us.stores.clone(),
            SystemTime::now(),
            &mut SystemRng,
        )
        .await
        .unwrap();
        message_decrypt(
            &reply,
            &us.addr(),
            &a.addr,
            &mut a.stores.clone(),
            &mut a.stores.clone(),
            &mut a.stores.clone(),
            &a.stores.clone(),
            &mut a.stores.clone(),
            &mut SystemRng,
        )
        .await
        .unwrap();
        let (ty, ct) = encrypt(&a, &us, &text("second", T0 + 1)).await;
        assert_eq!(ty, sp::envelope::Type::DoubleRatchet as i32);
        let ev = rx
            .handle(&envelope(Some(&a), &us, ty, ct, T0 + 1), T0 + 10)
            .await
            .unwrap();
        assert_eq!(added(&ev)[0].body, "second");
        assert_eq!(us.conversation(&a.aci()).await.unwrap().unread, 2);
        assert_eq!(us.conversation(&a.aci()).await.unwrap().last_ts, T0 + 1);
        assert_eq!(us.messages(&a.aci()).await.len(), 2);
    });
}

#[test]
fn group_message_goes_to_group_conversation() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mk = [9u8; 32];
        let mut c = text("hi group", T0);
        if let Some(sp::content::Content::DataMessage(dm)) = &mut c.content {
            dm.group_v2 = Some(sp::GroupContextV2 {
                master_key: Some(mk.to_vec()),
                revision: Some(1),
                group_change: None,
            });
        }
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let gid: String = Sha256::digest(mk)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let conv_id = format!("g:{gid}");
        let m = added(&ev);
        assert_eq!(m[0].conv_id, conv_id);
        assert_eq!(m[0].sender, a.aci());
        let conv = us.conversation(&conv_id).await.unwrap();
        assert_eq!(conv.kind, ConversationKind::Group);
        assert_eq!(conv.unread, 1);
        assert!(us.conversation(&a.aci()).await.is_none());
    });
}

#[test]
fn sync_sent_is_stored_outgoing() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let bob = random_aci().service_id_string();
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(bob.clone()),
                destination_e164: Some("+4930123456".into()),
                timestamp: Some(T0),
                message: Some(sp::DataMessage {
                    body: Some("from my phone".into()),
                    timestamp: Some(T0),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        let ev = rx.handle(&send(&ph, &us, &c, T0).await, T0).await.unwrap();
        let expected = Message {
            id: format!("{}.{T0}", us.aci_str()),
            conv_id: bob.clone(),
            sender: us.aci_str(),
            ts: T0,
            body: "from my phone".into(),
            outgoing: true,
            status: MessageStatus::Sent,
            // Sent-sync transcript: the send time.
            received_ts: T0,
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
            call: None,
            edit_failed: None,
        };
        assert_eq!(added(&ev), vec![MessageView::from(&expected)]);
        let conv = us.conversation(&bob).await.unwrap();
        assert_eq!(conv.unread, 0);
        assert_eq!(conv.last_ts, T0);
        assert_eq!(conv.kind, ConversationKind::Direct);
        assert_eq!(
            conv.title, "+4930123456",
            "phone number when no contact name"
        );
        assert_eq!(us.messages(&bob).await, vec![expected]);
    });
}

#[test]
fn receipts_upgrade_outgoing_status_only_from_the_recipient() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let b = alice().await; // "Bob", the recipient of our phone's message
        establish(&b, &us, 1).await;
        let mallory = alice().await;
        establish(&mallory, &us, 2).await;
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(b.aci()),
                timestamp: Some(T0),
                message: Some(sp::DataMessage {
                    body: Some("hi bob".into()),
                    timestamp: Some(T0),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        rx.handle(&send(&ph, &us, &c, T0).await, T0).await.unwrap();
        let status = || async { us.messages(&b.aci()).await[0].status };

        use sp::receipt_message::Type as R;
        // A third party cannot mark our message to Bob as read.
        let ev = rx
            .handle(
                &send(&mallory, &us, &receipt(R::Read, &[T0]), T0 + 1).await,
                T0,
            )
            .await
            .unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(status().await, MessageStatus::Sent);

        // Server delivery receipt (unencrypted, type 5) from Bob.
        let env = envelope(
            Some(&b),
            &us,
            sp::envelope::Type::ServerDeliveryReceipt as i32,
            vec![],
            T0,
        );
        let ev = rx.handle(&env, T0).await.unwrap();
        assert_eq!(updated(&ev)[0].status, MessageStatus::Delivered);
        assert_eq!(status().await, MessageStatus::Delivered);

        let ev = rx
            .handle(&send(&b, &us, &receipt(R::Read, &[T0]), T0 + 2).await, T0)
            .await
            .unwrap();
        assert_eq!(updated(&ev)[0].status, MessageStatus::Read);
        // A late delivery receipt never downgrades.
        let ev = rx
            .handle(
                &send(&b, &us, &receipt(R::Delivery, &[T0]), T0 + 3).await,
                T0,
            )
            .await
            .unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(status().await, MessageStatus::Read);
    });
}

#[test]
fn sync_from_another_account_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(a.aci()),
                timestamp: Some(T0),
                message: Some(sp::DataMessage {
                    body: Some("forged".into()),
                    timestamp: Some(T0),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert!(us.conversations().await.is_empty());
    });
}

#[test]
fn read_sync_marks_incoming_read() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        rx.handle(&send(&a, &us, &text("unread", T0), T0).await, T0)
            .await
            .unwrap();
        assert_eq!(us.conversation(&a.aci()).await.unwrap().unread, 1);
        let c = sync(sp::SyncMessage {
            read: vec![sp::sync_message::Read {
                sender_aci: Some(a.aci()),
                timestamp: Some(T0),
                ..Default::default()
            }],
            ..Default::default()
        });
        let ev = rx
            .handle(&send(&ph, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(updated(&ev)[0].status, MessageStatus::Read);
        assert_eq!(conv_updates(&ev)[0].unread, 0);
        assert_eq!(us.conversation(&a.aci()).await.unwrap().unread, 0);
        assert_eq!(us.messages(&a.aci()).await[0].status, MessageStatus::Read);
    });
}

#[test]
fn contacts_sync_pointer_is_kept_for_later_download() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let blob = sp::AttachmentPointer {
            attachment_identifier: Some(sp::attachment_pointer::AttachmentIdentifier::CdnKey(
                "abc".into(),
            )),
            key: Some(vec![1; 64]),
            size: Some(10),
            ..Default::default()
        };
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Contacts(
                sp::sync_message::Contacts {
                    blob: Some(blob.clone()),
                    complete: Some(true),
                },
            )),
            ..Default::default()
        });
        let ev = rx.handle(&send(&ph, &us, &c, T0).await, T0).await.unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        let stored = us
            .store
            .get::<Vec<u8>>("pending", "contacts")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sp::AttachmentPointer::decode(&stored[..]).unwrap(), blob);
    });
}

fn certs(signing_root: &KeyPair, sender: &Peer, expires: u64) -> SenderCertificate {
    let mut rng = SystemRng;
    let server = KeyPair::generate(&mut rng);
    let server_cert =
        ServerCertificate::new(1, server.public_key, &signing_root.private_key, &mut rng).unwrap();
    SenderCertificate::new(
        sender.aci(),
        None,
        *sender.identity.public_key(),
        sender.addr.device_id(),
        Timestamp::from_epoch_millis(expires),
        server_cert,
        &server.private_key,
        &mut rng,
    )
    .unwrap()
}

async fn sealed(p: &Peer, us: &Us, cert: &SenderCertificate, content: &sp::Content) -> Vec<u8> {
    sealed_sender_encrypt(
        &us.addr(),
        cert,
        &pad(content.encode_to_vec()),
        &mut p.stores.clone(),
        &mut p.stores.clone(),
        SystemTime::now(),
        &mut SystemRng,
    )
    .await
    .unwrap()
}

#[test]
fn sealed_sender_decrypts() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let cert = certs(&us.root, &a, T0 + 86_400_000);
        let ct = sealed(&a, &us, &cert, &text("sealed hi", T0)).await;
        let env = envelope(
            None,
            &us,
            sp::envelope::Type::UnidentifiedSender as i32,
            ct,
            T0,
        );
        let ev = rx.handle(&env, T0).await.unwrap();
        let m = added(&ev);
        assert_eq!(m.len(), 1, "{ev:?}");
        assert_eq!(m[0].sender, a.aci());
        assert_eq!(m[0].conv_id, a.aci());
        assert_eq!(m[0].body, "sealed hi");
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
    });
}

#[test]
fn sealed_sender_with_untrusted_or_expired_certificate_is_rejected() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let rogue = KeyPair::generate(&mut SystemRng);
        let bad_root = certs(&rogue, &a, T0 + 86_400_000);
        let expired = certs(&us.root, &a, T0 - 1);
        for (i, cert) in [bad_root, expired].iter().enumerate() {
            let ct = sealed(&a, &us, cert, &text("x", T0 + i as u64)).await;
            let env = envelope(
                None,
                &us,
                sp::envelope::Type::UnidentifiedSender as i32,
                ct,
                T0,
            );
            let ev = rx.handle(&env, T0).await.unwrap();
            assert_eq!(
                ev,
                vec![Event::DecryptionError { sender: None }],
                "case {i}"
            );
        }
        assert!(us.conversations().await.is_empty());
    });
}

#[test]
fn duplicate_envelope_stored_once() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // Same message (sender, device, timestamp) encrypted twice: two distinct
        // ciphertexts that both decrypt; the second is a duplicate.
        let first = send(&a, &us, &text("once", T0), T0).await;
        let second = send(&a, &us, &text("once", T0), T0).await;
        assert_ne!(first, second);
        assert_eq!(added(&rx.handle(&first, T0).await.unwrap()).len(), 1);
        let ev = rx.handle(&second, T0).await.unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
        assert_eq!(us.conversation(&a.aci()).await.unwrap().unread, 1);
    });
}

#[test]
fn reconnect_redelivers_unacked() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let env = send(&a, &us, &text("redelivered", T0), T0).await;
        assert_eq!(added(&rx.handle(&env, T0).await.unwrap()).len(), 1);
        // The ack was lost; after reconnecting the server sends the same bytes.
        let ev = rx.handle(&env, T0).await.unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
        assert_eq!(us.conversation(&a.aci()).await.unwrap().unread, 1);
    });
}

#[test]
fn auth_failure_emits_unlinked_and_wipes() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        rx.handle(&send(&a, &us, &text("hi", T0), T0).await, T0)
            .await
            .unwrap();
        assert!(!us.backend.raw_entries().is_empty());
        assert_eq!(rx.on_auth_failure().await.unwrap(), Event::Unlinked);
        assert!(us.backend.raw_entries().is_empty());
        assert!(!EncryptedStore::is_initialized(&us.backend).await.unwrap());
        // The pipeline refuses to write anything after the wipe.
        let env = send(&a, &us, &text("late", T0 + 1), T0 + 1).await;
        assert!(rx.handle(&env, T0).await.is_err());
        assert!(us.backend.raw_entries().is_empty());
    });
}

#[test]
fn undecryptable_envelopes_emit_decryption_error_and_store_nothing() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        // No session: garbage ciphertext of each encrypted type.
        for ty in [
            sp::envelope::Type::DoubleRatchet,
            sp::envelope::Type::PrekeyMessage,
        ] {
            let env = envelope(Some(&a), &us, ty as i32, vec![3, 1, 2, 3], T0);
            assert_eq!(
                rx.handle(&env, T0).await.unwrap(),
                vec![Event::DecryptionError {
                    sender: Some(a.aci())
                }]
            );
        }
        // Unknown envelope type.
        let env = envelope(Some(&a), &us, 7, vec![1], T0);
        assert_eq!(
            rx.handle(&env, T0).await.unwrap(),
            vec![Event::DecryptionError {
                sender: Some(a.aci())
            }]
        );
        // Not an envelope at all.
        assert_eq!(
            rx.handle(&[0xff, 0xff, 0xff], T0).await.unwrap(),
            vec![Event::DecryptionError { sender: None }]
        );
        assert!(us.conversations().await.is_empty());
    });
}

#[test]
fn plaintext_content_cannot_carry_messages() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        // PLAINTEXT_CONTENT is only for decryption-error receipts: a data
        // message smuggled in it must not be stored.
        let mut body = vec![0xC0u8]; // PlaintextContent marker byte
        body.extend(pad(text("unencrypted", T0).encode_to_vec()));
        let env = envelope(
            Some(&a),
            &us,
            sp::envelope::Type::PlaintextContent as i32,
            body,
            T0,
        );
        let ev = rx.handle(&env, T0).await.unwrap();
        assert!(added(&ev).is_empty(), "{ev:?}");
        assert!(us.conversations().await.is_empty());
    });
}

#[test]
fn identity_change_emits_event_and_archives_sibling_sessions() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a1 = alice().await;
        let a2 = peer_with(a1.aci(), 2, a1.identity).await;
        establish(&a1, &us, 0).await;
        establish(&a2, &us, 1).await;
        rx.handle(&send(&a1, &us, &text("1", T0), T0).await, T0)
            .await
            .unwrap();
        rx.handle(&send(&a2, &us, &text("2", T0 + 1), T0 + 1).await, T0)
            .await
            .unwrap();
        let archived = |addr: ProtocolAddress| {
            let s = us.stores.clone();
            async move {
                s.load_session(&addr)
                    .await
                    .unwrap()
                    .unwrap()
                    .archived_session_count()
            }
        };
        assert_eq!(archived(a2.addr.clone()).await, 0);

        // Alice reinstalls: same ACI and device 1, new identity key.
        let a1new = peer_with(a1.aci(), 1, IdentityKeyPair::generate(&mut SystemRng)).await;
        establish(&a1new, &us, 2).await;
        let ev = rx
            .handle(&send(&a1new, &us, &text("new", T0 + 2), T0 + 2).await, T0)
            .await
            .unwrap();
        assert_eq!(
            ev.first(),
            Some(&Event::IdentityChanged { conv_id: a1.aci() }),
            "{ev:?}"
        );
        assert_eq!(added(&ev)[0].body, "new");
        assert_eq!(
            archived(a2.addr.clone()).await,
            1,
            "sibling session archived"
        );
        assert_eq!(
            us.stores.get_identity(&a1.addr).await.unwrap(),
            Some(*a1new.identity.identity_key())
        );
    });
}

#[test]
fn production_trust_roots_decode() {
    let roots = production_trust_roots().unwrap();
    assert_eq!(roots.len(), 2);
    for r in roots {
        assert_eq!(r.serialize().len(), 33);
    }
}

#[test]
fn events_json_carries_no_key_material() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ev = rx
            .handle(&send(&a, &us, &text("hello", T0), T0).await, T0)
            .await
            .unwrap();
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("\"type\":\"messageAdded\""), "{json}");
        let id_pub: String = a
            .identity
            .public_key()
            .serialize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert!(!json.contains(&id_pub));
    });
}

#[test]
fn new_device_with_different_identity_fires_identity_changed() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a1 = alice().await;
        establish(&a1, &us, 0).await;
        rx.handle(&send(&a1, &us, &text("1", T0), T0).await, T0)
            .await
            .unwrap();
        // Device 2 of the same account shows up with a different identity key.
        let a2 = peer_with(a1.aci(), 2, IdentityKeyPair::generate(&mut SystemRng)).await;
        establish(&a2, &us, 1).await;
        let ev = rx
            .handle(&send(&a2, &us, &text("2", T0 + 1), T0 + 1).await, T0)
            .await
            .unwrap();
        assert_eq!(
            ev.first(),
            Some(&Event::IdentityChanged { conv_id: a1.aci() }),
            "{ev:?}"
        );
        let rec = us.stores.load_session(&a1.addr).await.unwrap().unwrap();
        assert_eq!(rec.archived_session_count(), 1, "device 1 session archived");
    });
}

/// Backend that, once armed, fails the first `put` that follows a
/// `put_if_absent` (i.e. persisting the message right after the dedupe insert).
#[derive(Clone)]
struct Flaky {
    inner: MemoryBackend,
    /// 0 off, 1 armed, 2 fail next put, 3 done.
    state: Rc<Cell<u8>>,
}

#[async_trait(?Send)]
impl KvBackend for Flaky {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.inner.get(k).await
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        if self.state.get() == 2 {
            self.state.set(3);
            return Err(CoreError::Storage("injected failure".into()));
        }
        self.inner.put(k, v).await
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        if self.state.get() == 1 {
            self.state.set(2);
        }
        self.inner.put_if_absent(k, v).await
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.inner.delete(k).await
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.inner.scan_prefix(p).await
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.inner.clear().await
    }
}

#[test]
fn persist_failure_after_decrypt_loses_nothing_on_redelivery() {
    block_on(async {
        let us = us().await;
        let flaky = Flaky {
            inner: us.backend.clone(),
            state: Rc::new(Cell::new(0)),
        };
        let fstore = Rc::new(EncryptedStore::unlock(flaky.clone(), "pw").await.unwrap());
        let fstores = ProtocolStores::new(fstore.clone(), IdentityScope::Aci, us.identity, 1234);
        let rx = Receiver::new(fstore, us.aci, OUR_DEVICE, fstores, None)
            .unwrap()
            .with_trust_roots(vec![us.root.public_key]);
        let a = alice().await;
        establish(&a, &us, 0).await;
        rx.handle(&send(&a, &us, &text("first", T0), T0).await, T0)
            .await
            .unwrap();
        // Ack our session so Alice's next message is DOUBLE_RATCHET (no
        // put_if_absent during decrypt).
        let reply = message_encrypt(
            b"ack",
            &a.addr,
            &us.addr(),
            &mut us.stores.clone(),
            &mut us.stores.clone(),
            SystemTime::now(),
            &mut SystemRng,
        )
        .await
        .unwrap();
        message_decrypt(
            &reply,
            &us.addr(),
            &a.addr,
            &mut a.stores.clone(),
            &mut a.stores.clone(),
            &mut a.stores.clone(),
            &a.stores.clone(),
            &mut a.stores.clone(),
            &mut SystemRng,
        )
        .await
        .unwrap();
        let env = send(&a, &us, &text("fragile", T0 + 1), T0 + 1).await;

        flaky.state.set(1);
        assert!(rx.handle(&env, T0 + 1).await.is_err(), "no ack");
        assert_eq!(flaky.state.get(), 3, "failure was injected");
        assert_eq!(us.messages(&a.aci()).await.len(), 1);

        // Redelivery: the ratchet keys are spent, the cached plaintext is used.
        let ev = rx.handle(&env, T0 + 1).await.unwrap();
        assert_eq!(added(&ev).len(), 1, "{ev:?}");
        assert_eq!(added(&ev)[0].body, "fragile");
        let ev = rx.handle(&env, T0 + 1).await.unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(us.messages(&a.aci()).await.len(), 2);
        assert!(
            us.store
                .list::<Vec<u8>>("unprocessed")
                .await
                .unwrap()
                .is_empty()
        );
    });
}

#[test]
fn legacy_m1_records_are_read_and_rewritten_as_v1() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let b = alice().await;
        establish(&b, &us, 0).await;
        let me = us.aci_str();
        let id = format!("{me}.{T0}");
        // M1 wrote the bare structs; postcard encodes a struct as the tuple
        // of its fields: Conversation {id, kind, title, last_ts, unread},
        // Message {id, conv_id, sender, ts, body, outgoing, status}.
        let conv = (b.aci(), ConversationKind::Direct, "Bob", T0, 0u32);
        us.store.put("conv", &b.aci(), &conv).await.unwrap();
        let m1 = (&id, b.aci(), &me, T0, "old", true, MessageStatus::Sent);
        us.store
            .put(&format!("msg/{}", b.aci()), &id, &m1)
            .await
            .unwrap();
        us.store.put("msgidx", &id, &b.aci()).await.unwrap();

        let r = receipt(sp::receipt_message::Type::Delivery, &[T0]);
        let ev = rx
            .handle(&send(&b, &us, &r, T0 + 50).await, T0 + 50)
            .await
            .unwrap();
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert_eq!(up[0].body, "old");
        assert_eq!(up[0].status, MessageStatus::Delivered);
        assert!(up[0].attachments.is_empty());

        // Rewritten as the current MessageRecord::V10 (M1 fields kept,
        // received_ts = ts, no timers, no call line).
        let raw = us
            .store
            .get_with(&format!("msg/{}", b.aci()), &id, |v| Ok(v.to_vec()))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(raw[0], 10, "V10 tag");
        let crate::model::MessageRecord::V10(m) =
            crate::model::MessageRecord::decode(&raw).unwrap()
        else {
            panic!("rewritten as V10");
        };
        assert!(m.not_delivered.is_empty());
        assert_eq!((m.expires_in_ms, m.expires_at), (None, None));
        assert_eq!(
            (m.ts, m.received_ts, m.status, m.outgoing),
            (T0, T0, MessageStatus::Delivered, true)
        );
        // The untouched M1 conversation still decodes.
        assert_eq!(
            us.conversation(&b.aci()).await,
            Some(Conversation {
                id: b.aci(),
                kind: ConversationKind::Direct,
                title: "Bob".into(),
                last_ts: T0,
                unread: 0,
                auto_keep: false,
                expire_timer_s: None,
                expire_timer_version: 0,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            })
        );
    });
}

#[test]
fn receipt_timestamps_are_capped_per_envelope() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let b = alice().await;
        establish(&b, &us, 0).await;
        let me = us.aci_str();
        let conv = Conversation {
            id: b.aci(),
            kind: ConversationKind::Direct,
            title: b.aci(),
            last_ts: T0,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        put_conversation(&us.store, &conv).await.unwrap();
        let ts: Vec<u64> = (0..150).map(|i| T0 + i).collect();
        for t in &ts {
            let m = Message {
                id: format!("{me}.{t}"),
                conv_id: b.aci(),
                sender: me.clone(),
                ts: *t,
                body: "x".into(),
                outgoing: true,
                status: MessageStatus::Sent,
                received_ts: *t,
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
                call: None,
                edit_failed: None,
            };
            put_message(&us.store, &m).await.unwrap();
            us.store.put("msgidx", &m.id, &b.aci()).await.unwrap();
        }
        let r = receipt(sp::receipt_message::Type::Read, &ts);
        let ev = rx
            .handle(&send(&b, &us, &r, T0 + 500).await, T0 + 500)
            .await
            .unwrap();
        assert_eq!(updated(&ev).len(), 100);
    });
}

#[test]
fn old_dedupe_entries_are_pruned_at_most_hourly() {
    block_on(async {
        const DAY: u64 = 86_400_000;
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let keys = || async {
            let mut k: Vec<String> = us
                .store
                .list::<u64>("dedupe")
                .await
                .unwrap()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            k.sort();
            k
        };
        rx.handle(&send(&a, &us, &text("old", T0), T0).await, T0)
            .await
            .unwrap();
        assert_eq!(keys().await.len(), 1);

        // 31 days later (server time): the old entry goes.
        let t1 = T0 + 31 * DAY;
        rx.handle(&send(&a, &us, &text("new", t1), t1).await, t1)
            .await
            .unwrap();
        assert_eq!(keys().await, vec![format!("{}.1.{t1}", a.aci())]);

        // An ancient entry appearing now survives until an hour has passed.
        us.store.put("dedupe", "stale", &0u64).await.unwrap();
        let t2 = t1 + 10 * 60_000;
        rx.handle(&send(&a, &us, &text("soon", t2), t2).await, t2)
            .await
            .unwrap();
        assert!(keys().await.contains(&"stale".to_string()));
        let t3 = t1 + 61 * 60_000;
        rx.handle(&send(&a, &us, &text("later", t3), t3).await, t3)
            .await
            .unwrap();
        assert!(!keys().await.contains(&"stale".to_string()));
        assert_eq!(keys().await.len(), 3);
    });
}

// --- Attachment pointers (M2a Task 6) ---

/// A valid pointer on CDN 3; `seed` varies key, digest, cdn key and upload ts.
fn pointer(seed: u8) -> sp::AttachmentPointer {
    sp::AttachmentPointer {
        attachment_identifier: Some(sp::attachment_pointer::AttachmentIdentifier::CdnKey(
            format!("key_{seed}-x"),
        )),
        content_type: Some("image/jpeg".into()),
        key: Some(vec![seed | 1; 64]),
        size: Some(1000 + u32::from(seed)),
        digest: Some(vec![seed ^ 0x5a; 32]),
        file_name: Some(format!("p{seed}.jpg")),
        flags: Some(8),
        width: Some(640),
        height: Some(480),
        caption: Some("cap".into()),
        blur_hash: Some("LEHV6nWB2yk8".into()),
        upload_timestamp: Some(T0 - 1000 + u64::from(seed)),
        cdn_number: Some(3),
        ..Default::default()
    }
}

/// What [`pointer`] becomes once stored.
fn stored_ref(seed: u8) -> AttachmentRef {
    AttachmentRef {
        cdn_number: 3,
        cdn_id: None,
        cdn_key: Some(format!("key_{seed}-x")),
        key: [seed | 1; 64],
        integrity: crate::model::Integrity::EncryptedDigest(vec![seed ^ 0x5a; 32]),
        size: 1000 + u32::from(seed),
        content_type: "image/jpeg".into(),
        file_name: Some(format!("p{seed}.jpg")),
        width: 640,
        height: 480,
        blur_hash: Some("LEHV6nWB2yk8".into()),
        caption: Some("cap".into()),
        upload_ts: T0 - 1000 + u64::from(seed),
        flags: 8,
        audio: None,
    }
}

fn data(body: Option<&str>, ts: u64, attachments: Vec<sp::AttachmentPointer>) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            body: body.map(Into::into),
            timestamp: Some(ts),
            attachments,
            ..Default::default()
        })),
        ..Default::default()
    }
}

#[test]
fn attachment_only_message_is_stored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;

        // The timestamp check still applies: a mismatched DataMessage
        // timestamp drops the message even with a valid attachment.
        let bad = data(None, T0 + 7, vec![pointer(9)]);
        let ev = rx.handle(&send(&a, &us, &bad, T0).await, T0).await.unwrap();
        assert!(added(&ev).is_empty(), "{ev:?}");

        let c = data(None, T0 + 1, vec![pointer(1)]);
        let ev = rx
            .handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        let expected = Message {
            id: format!("{}.{}", a.aci(), T0 + 1),
            conv_id: a.aci(),
            sender: a.aci(),
            ts: T0 + 1,
            body: String::new(),
            outgoing: false,
            status: MessageStatus::Received,
            received_ts: T0 + 6,
            attachments: vec![stored_ref(1)],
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
            call: None,
            edit_failed: None,
        };
        assert_eq!(added(&ev), vec![MessageView::from(&expected)]);
        assert_eq!(us.messages(&a.aci()).await, vec![expected]);
        assert_eq!(us.conversation(&a.aci()).await.unwrap().unread, 1);
    });
}

#[test]
fn body_and_attachments_are_both_kept() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // CDN 0 (numeric id, cdnNumber absent = 0) and CDN 2.
        let mut p0 = pointer(2);
        p0.attachment_identifier = Some(sp::attachment_pointer::AttachmentIdentifier::CdnId(77));
        p0.cdn_number = None;
        let mut p2 = pointer(3);
        p2.cdn_number = Some(2);
        let c = data(Some("look"), T0, vec![p0, p2]);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();

        let mut r0 = stored_ref(2);
        r0.cdn_number = 0;
        r0.cdn_id = Some(77);
        r0.cdn_key = None;
        let mut r2 = stored_ref(3);
        r2.cdn_number = 2;
        let stored = us.messages(&a.aci()).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].body, "look");
        assert_eq!(stored[0].attachments, vec![r0, r2]);
        let view = &added(&ev)[0];
        assert_eq!(view.body, "look");
        assert_eq!(view.attachments.len(), 2);
        assert_eq!(view.attachments[1].index, 1);
    });
}

#[test]
fn attachments_over_32_are_truncated() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let pointers: Vec<_> = (0..40u8).map(pointer).collect();
        let c = data(None, T0, pointers);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let stored = us.messages(&a.aci()).await;
        let expected: Vec<_> = (0..32u8).map(stored_ref).collect();
        assert_eq!(MAX_ATTACHMENTS_PER_MESSAGE, 32);
        assert_eq!(stored[0].attachments, expected, "the first 32, in order");
        assert_eq!(added(&ev)[0].attachments.len(), 32);

        // Views never list more than the cap, whatever the record holds.
        let mut m = stored[0].clone();
        m.attachments.extend((32..40u8).map(stored_ref));
        assert_eq!(MessageView::from(&m).attachments.len(), 32);
    });
}

#[test]
fn pointer_without_key_or_digest_is_dropped() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        use sp::attachment_pointer::AttachmentIdentifier as Id;
        let bad: Vec<sp::AttachmentPointer> = vec![
            sp::AttachmentPointer {
                key: None,
                ..pointer(10)
            },
            sp::AttachmentPointer {
                key: Some(vec![1; 32]),
                ..pointer(11)
            },
            sp::AttachmentPointer {
                key: Some(vec![1; 65]),
                ..pointer(12)
            },
            sp::AttachmentPointer {
                digest: None,
                ..pointer(13)
            },
            sp::AttachmentPointer {
                digest: Some(vec![]),
                ..pointer(14)
            },
            sp::AttachmentPointer {
                digest: Some(vec![1; 31]),
                ..pointer(15)
            },
            // Invalid locations.
            sp::AttachmentPointer {
                attachment_identifier: None,
                ..pointer(16)
            },
            sp::AttachmentPointer {
                attachment_identifier: Some(Id::CdnId(0)),
                cdn_number: Some(0),
                ..pointer(17)
            },
            sp::AttachmentPointer {
                attachment_identifier: Some(Id::CdnKey("../etc".into())),
                ..pointer(18)
            },
            sp::AttachmentPointer {
                cdn_number: Some(1),
                ..pointer(19)
            },
            // content type over 255 bytes
            sp::AttachmentPointer {
                content_type: Some("a".repeat(256)),
                ..pointer(20)
            },
        ];

        // Only invalid pointers and no body: nothing is stored.
        let c = data(None, T0, bad.clone());
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        assert!(added(&ev).is_empty(), "{ev:?}");
        assert!(us.messages(&a.aci()).await.is_empty());

        // Mixed in with a valid one: only that one is kept, the message too.
        let mut mixed = bad;
        mixed.insert(3, pointer(5));
        let c = data(None, T0 + 1, mixed);
        rx.handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        let stored = us.messages(&a.aci()).await;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].attachments, vec![stored_ref(5)]);
    });
}

#[test]
fn pointer_strings_are_bounded() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let edge = sp::AttachmentPointer {
            content_type: Some("a".repeat(255)),
            file_name: Some("f".repeat(MAX_BODY_BYTES)),
            caption: Some("c".repeat(MAX_BODY_BYTES)),
            blur_hash: Some("b".repeat(64)),
            ..pointer(1)
        };
        let over = sp::AttachmentPointer {
            content_type: None,
            file_name: Some("f".repeat(MAX_BODY_BYTES + 1)),
            caption: Some("c".repeat(MAX_BODY_BYTES + 1)),
            blur_hash: Some("b".repeat(65)),
            // Oversized blobs are kept (shown as "too large" when opened).
            size: Some(crate::attachment::MAX_ATTACHMENT_BYTES + 1),
            ..pointer(2)
        };
        let empty = sp::AttachmentPointer {
            content_type: Some(String::new()),
            file_name: Some(String::new()),
            caption: Some(String::new()),
            blur_hash: Some(String::new()),
            ..pointer(3)
        };
        let c = data(None, T0, vec![edge, over, empty]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let s = &us.messages(&a.aci()).await[0].attachments;
        assert_eq!(s.len(), 3);
        assert_eq!(s[0].content_type.len(), 255);
        assert_eq!(
            s[0].file_name.as_deref().map(str::len),
            Some(MAX_BODY_BYTES)
        );
        assert_eq!(s[0].caption.as_deref().map(str::len), Some(MAX_BODY_BYTES));
        assert_eq!(s[0].blur_hash.as_deref().map(str::len), Some(64));
        assert_eq!(s[1].content_type, "application/octet-stream");
        assert_eq!(s[1].file_name, None);
        assert_eq!(s[1].caption, None);
        assert_eq!(s[1].blur_hash, None);
        assert_eq!(s[1].size, crate::attachment::MAX_ATTACHMENT_BYTES + 1);
        assert_eq!(s[2].content_type, "application/octet-stream");
        assert_eq!(s[2].file_name, None);
        assert_eq!(s[2].caption, None);
        assert_eq!(s[2].blur_hash, None);
    });
}

#[test]
fn sent_sync_keeps_attachments() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let bob = random_aci().service_id_string();
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(bob.clone()),
                timestamp: Some(T0),
                message: Some(sp::DataMessage {
                    timestamp: Some(T0),
                    attachments: vec![pointer(4)],
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        let ev = rx
            .handle(&send(&ph, &us, &c, T0 + 50).await, T0 + 50)
            .await
            .unwrap();
        let expected = Message {
            id: format!("{}.{T0}", us.aci_str()),
            conv_id: bob.clone(),
            sender: us.aci_str(),
            ts: T0,
            body: String::new(),
            outgoing: true,
            status: MessageStatus::Sent,
            // Sent-sync transcript: the send time, not the envelope's.
            received_ts: T0,
            attachments: vec![stored_ref(4)],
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
            call: None,
            edit_failed: None,
        };
        assert_eq!(added(&ev), vec![MessageView::from(&expected)]);
        assert_eq!(us.messages(&bob).await, vec![expected]);
    });
}

/// The media index entries of `m`'s attachments, as stored.
async fn media_entries(us: &Us, m: &Message) -> Vec<Option<crate::media::MediaEntry>> {
    let mut out = vec![];
    for i in (0u32..).take(m.attachments.len()) {
        out.push(
            crate::media::get_entry(&us.store, &attachment_id(&m.id, i))
                .await
                .unwrap(),
        );
    }
    out
}

/// Live messages and sent-sync transcripts are indexed while the envelope
/// is handled, under the commit gate, with no commit in between: the
/// caller's one commit makes message and entries durable together.
#[test]
fn stored_attachments_are_indexed_in_the_message_commit() {
    use crate::media::MediaEntry;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;

        let mut no_ts = pointer(2);
        no_ts.upload_timestamp = None;
        let c = data(Some("x"), T0 + 1, vec![pointer(1), no_ts]);
        let env = send(&a, &us, &c, T0 + 1).await;
        let flushes = us.backend.flush_count();
        rx.handle(&env, T0 + 1).await.unwrap();
        assert_eq!(us.backend.flush_count(), flushes, "no commit in between");
        let m = &us.messages(&a.aci()).await[0];
        assert_eq!(
            media_entries(&us, m).await,
            vec![
                Some(MediaEntry::V1 {
                    upload_ts: T0 - 1000 + 1,
                    size: 1001,
                    available: true,
                }),
                // No upload time: the receipt time.
                Some(MediaEntry::V1 {
                    upload_ts: m.received_ts,
                    size: 1002,
                    available: true,
                }),
            ]
        );
        // A message without attachments has none.
        rx.handle(&send(&a, &us, &text("t", T0 + 2), T0 + 2).await, T0 + 2)
            .await
            .unwrap();
        assert!(
            crate::media::get_entry(
                &us.store,
                &attachment_id(&format!("{}.{}", a.aci(), T0 + 2), 0)
            )
            .await
            .unwrap()
            .is_none()
        );

        // Sent-sync transcript.
        let bob = random_aci().service_id_string();
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(bob.clone()),
                timestamp: Some(T0),
                message: Some(sp::DataMessage {
                    timestamp: Some(T0),
                    attachments: vec![pointer(4)],
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        let env = send(&ph, &us, &c, T0 + 50).await;
        let flushes = us.backend.flush_count();
        rx.handle(&env, T0 + 50).await.unwrap();
        assert_eq!(us.backend.flush_count(), flushes, "no commit in between");
        let m = &us.messages(&bob).await[0];
        assert_eq!(
            media_entries(&us, m).await,
            vec![Some(MediaEntry::V1 {
                upload_ts: T0 - 1000 + 4,
                size: 1004,
                available: true,
            })]
        );
    });
}

#[test]
fn message_view_lists_attachment_metadata_only() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut p = pointer(6);
        p.key = Some((0..64u8).collect());
        p.digest = Some((100..132u8).collect());
        p.attachment_identifier = Some(sp::attachment_pointer::AttachmentIdentifier::CdnKey(
            "SecretCdnKey_123".into(),
        ));
        let c = data(Some("hi"), T0, vec![p]);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let json = serde_json::to_value(&ev).unwrap();
        let added = json
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["type"] == "messageAdded")
            .unwrap();
        assert_eq!(
            added["message"]["attachments"],
            serde_json::json!([{
                "index": 0,
                "contentType": "image/jpeg",
                "fileName": "p6.jpg",
                "size": 1006,
                "width": 640,
                "height": 480,
                "blurHash": "LEHV6nWB2yk8",
                "caption": "cap",
                "kept": false,
            }])
        );
        let text = json.to_string();
        let hexs = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
        for needle in [
            "SecretCdnKey_123".to_string(),
            hexs(&(0..64u8).collect::<Vec<_>>()),
            hexs(&(100..132u8).collect::<Vec<_>>()),
            STANDARD.encode((0..64u8).collect::<Vec<_>>()),
            STANDARD.encode((100..132u8).collect::<Vec<_>>()),
            "cdnNumber".into(),
            "cdnKey".into(),
            "digest".into(),
            "uploadTs".into(),
            "\"key\"".into(),
        ] {
            assert!(!text.contains(&needle), "{needle} in {text}");
        }
        // Byte arrays as JSON number lists: the key's first bytes must not appear.
        assert!(!text.contains("[0,1,2,3,4,5"), "{text}");
    });
}

#[test]
fn long_body_with_attachment_is_truncated_with_marker() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // "a" + 3-byte chars: the byte limit for the prefix falls inside a char.
        let long = format!("a{}", "€".repeat(700));
        assert!(long.len() > MAX_BODY_BYTES);
        let room = MAX_BODY_BYTES - TRUNCATED_MARKER.len();
        assert!(!long.is_char_boundary(room), "cut point must split a char");

        // Text only: still dropped.
        let c = data(Some(&long), T0, vec![]);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        assert!(added(&ev).is_empty(), "{ev:?}");

        // With a valid attachment: shortened at a char boundary + marker.
        let c = data(Some(&long), T0 + 1, vec![pointer(1)]);
        rx.handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        let stored = us.messages(&a.aci()).await;
        assert_eq!(stored.len(), 1);
        let body = &stored[0].body;
        let expected = format!("a{}{TRUNCATED_MARKER}", "€".repeat((room - 1) / 3));
        assert_eq!(body, &expected);
        assert!(body.len() <= MAX_BODY_BYTES);
        assert_eq!(TRUNCATED_MARKER, "… [text shortened]");
        assert_eq!(stored[0].attachments, vec![stored_ref(1)]);
    });
}

#[test]
fn payload_wipes_pointer_keys_on_every_exit() {
    let mut dm = sp::DataMessage {
        timestamp: Some(T0 + 1),
        attachments: vec![pointer(1)],
        ..Default::default()
    };
    // Timestamp mismatch: early exit.
    assert!(Receiver::<MemoryBackend>::payload(&mut dm, T0).is_none());
    assert!(
        dm.attachments[0]
            .key
            .as_deref()
            .unwrap_or_default()
            .iter()
            .all(|b| *b == 0)
    );
    let mut dm = sp::DataMessage {
        timestamp: Some(T0),
        attachments: vec![pointer(1)],
        ..Default::default()
    };
    assert!(Receiver::<MemoryBackend>::payload(&mut dm, T0).is_some());
    assert!(
        dm.attachments[0]
            .key
            .as_deref()
            .unwrap_or_default()
            .iter()
            .all(|b| *b == 0)
    );
}

#[test]
fn auto_keep_enqueues_incoming_attachments() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let queued = || async {
            let mut q: Vec<String> = us
                .store
                .list::<()>(crate::kept::NS_KEEPQ)
                .await
                .unwrap()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            q.sort();
            q
        };
        // Off (the default): nothing is queued.
        let c = data(None, T0, vec![pointer(1)]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        assert!(queued().await.is_empty());
        assert!(!rx.take_keep_enqueued());

        // On: every attachment of an incoming message is queued.
        let conv = rx.set_auto_keep(&a.aci(), true).await.unwrap().unwrap();
        assert!(conv.auto_keep);
        assert!(us.conversation(&a.aci()).await.unwrap().auto_keep);
        let c = data(Some("two"), T0 + 1, vec![pointer(2), pointer(3)]);
        let ev = rx
            .handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(added(&ev).len(), 1);
        let id = format!("{}.{}", a.aci(), T0 + 1);
        assert_eq!(queued().await, vec![format!("{id}.0"), format!("{id}.1")]);
        assert!(rx.take_keep_enqueued());
        assert!(!rx.take_keep_enqueued(), "taken once");
        // A text-only message queues nothing.
        let c = text("plain", T0 + 2);
        rx.handle(&send(&a, &us, &c, T0 + 2).await, T0 + 2)
            .await
            .unwrap();
        assert!(!rx.take_keep_enqueued());
        // No such conversation.
        assert_eq!(rx.set_auto_keep("nobody", true).await.unwrap(), None);
    });
}

#[test]
fn message_updated_carries_kept_flags() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let p = phone(&us).await;
        establish(&p, &us, 1).await;
        // An incoming message with two attachments, the second one kept.
        let c = data(None, T0, vec![pointer(1), pointer(2)]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let id = format!("{}.{}", a.aci(), T0);
        let rec = crate::kept::KeptRecord::V1 {
            size: 1,
            chunks: 1,
            sha256: [0; 32],
            content_type: "image/png".into(),
        };
        us.store
            .put_encoded(
                crate::kept::NS_KEPT_INDEX,
                &crate::kept::attachment_id(&id, 1),
                &rec.encode().unwrap(),
            )
            .await
            .unwrap();
        // Our phone read it: the update reports what is kept.
        let read = sync(sp::SyncMessage {
            read: vec![sp::sync_message::Read {
                sender_aci: Some(a.aci()),
                timestamp: Some(T0),
                ..Default::default()
            }],
            ..Default::default()
        });
        let ev = rx
            .handle(&send(&p, &us, &read, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        let kept: Vec<bool> = up[0].attachments.iter().map(|a| a.kept).collect();
        assert_eq!(kept, vec![false, true]);
    });
}

fn view_once(body: Option<&str>, ts: u64, attachments: Vec<sp::AttachmentPointer>) -> sp::Content {
    let mut c = data(body, ts, attachments);
    if let Some(sp::content::Content::DataMessage(dm)) = c.content.as_mut() {
        dm.is_view_once = Some(true);
    }
    c
}

#[test]
fn view_once_media_stores_no_pointers() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let at = |s: &[Message], ts: u64| s.iter().find(|m| m.ts == ts).unwrap().body.clone();
        // No body: the marker alone.
        let c = view_once(None, T0, vec![pointer(1)]);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let views = added(&ev);
        assert_eq!(views.len(), 1);
        assert!(views[0].attachments.is_empty(), "{ev:?}");
        assert_eq!(views[0].body, VIEW_ONCE_MARKER);
        assert_eq!(VIEW_ONCE_MARKER, "View-once media — open it on your phone");
        // A real body is kept, the marker on its own line.
        let c = view_once(Some("look"), T0 + 1, vec![pointer(2)]);
        rx.handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        let stored = us.messages(&a.aci()).await;
        assert_eq!(stored.len(), 2);
        assert!(stored.iter().all(|m| m.attachments.is_empty()));
        assert_eq!(at(&stored, T0), VIEW_ONCE_MARKER);
        assert_eq!(at(&stored, T0 + 1), format!("look\n{VIEW_ONCE_MARKER}"));
        // A long body still fits with the marker.
        let long = "x".repeat(MAX_BODY_BYTES + 10);
        let c = view_once(Some(&long), T0 + 2, vec![pointer(3)]);
        rx.handle(&send(&a, &us, &c, T0 + 2).await, T0 + 2)
            .await
            .unwrap();
        let stored = us.messages(&a.aci()).await;
        assert_eq!(stored.len(), 3);
        assert!(at(&stored, T0 + 2).len() <= MAX_BODY_BYTES);
        assert!(at(&stored, T0 + 2).ends_with(&format!(
            "{TRUNCATED_MARKER}
{VIEW_ONCE_MARKER}"
        )));
        // The pointer key bytes are wiped as for any payload.
        let mut dm = sp::DataMessage {
            timestamp: Some(T0),
            is_view_once: Some(true),
            attachments: vec![pointer(1)],
            ..Default::default()
        };
        let (_, refs) = Receiver::<MemoryBackend>::payload(&mut dm, T0).unwrap();
        assert!(refs.is_empty());
        assert!(
            dm.attachments[0]
                .key
                .as_deref()
                .unwrap()
                .iter()
                .all(|b| *b == 0)
        );
    });
}

#[test]
fn view_once_is_never_kept() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // A first message creates the conversation; then auto-keep is on.
        rx.handle(&send(&a, &us, &text("hi", T0), T0).await, T0)
            .await
            .unwrap();
        rx.set_auto_keep(&a.aci(), true).await.unwrap().unwrap();
        let c = view_once(None, T0 + 1, vec![pointer(1), pointer(2)]);
        let ev = rx
            .handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(added(&ev).len(), 1);
        assert!(!rx.take_keep_enqueued());
        assert!(
            us.store
                .list::<()>(crate::kept::NS_KEEPQ)
                .await
                .unwrap()
                .is_empty()
        );
    });
}

#[test]
fn view_once_sent_sync_stores_no_pointers() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let bob = random_aci().service_id_string();
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(bob.clone()),
                timestamp: Some(T0),
                message: Some(sp::DataMessage {
                    timestamp: Some(T0),
                    is_view_once: Some(true),
                    attachments: vec![pointer(4)],
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        let ev = rx
            .handle(&send(&ph, &us, &c, T0 + 50).await, T0 + 50)
            .await
            .unwrap();
        let views = added(&ev);
        assert_eq!(views.len(), 1);
        assert!(views[0].attachments.is_empty());
        assert_eq!(views[0].body, VIEW_ONCE_MARKER);
        let stored = us.messages(&bob).await;
        assert_eq!(stored.len(), 1);
        assert!(stored[0].attachments.is_empty());
        assert!(stored[0].outgoing);
    });
}

#[test]
fn decrypted_plaintext_is_zeroized_on_drop() {
    // The plaintext carries attachment keys: it lives in `Zeroizing`,
    // also through unpadding (a rejected padding drops it wiped too).
    fn zeroizing(_: &zeroize::Zeroizing<Vec<u8>>) {}
    let mut padded = b"key bytes".to_vec();
    padded.extend_from_slice(&[0x80, 0, 0]);
    let v = unpad(zeroize::Zeroizing::new(padded)).unwrap();
    zeroizing(&v);
    assert_eq!(&v[..], b"key bytes");
    assert!(unpad(zeroize::Zeroizing::new(vec![1, 2, 3])).is_none());
    let d = Decrypted {
        sender: String::new(),
        device: DeviceId::try_from(1u32).unwrap(),
        plaintext: v,
        was_encrypted: true,
        received_ms: 0,
        has_server_ts: false,
        age_ms: 0,
        to_pni: false,
        replay: false,
    };
    zeroizing(&d.plaintext);
}

#[test]
fn auto_keep_off_drops_the_conversations_queue_entries() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        rx.handle(&send(&a, &us, &text("hi", T0), T0).await, T0)
            .await
            .unwrap();
        rx.set_auto_keep(&a.aci(), true).await.unwrap().unwrap();
        let c = data(None, T0 + 1, vec![pointer(1), pointer(2)]);
        rx.handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        // Another conversation's entry stays.
        us.store
            .put(NS_MSGIDX, "other.5", &"g:other".to_string())
            .await
            .unwrap();
        us.store
            .put(crate::kept::NS_KEEPQ, &attachment_id("other.5", 0), &())
            .await
            .unwrap();
        let queued = || async {
            let mut q: Vec<String> = us
                .store
                .list::<()>(crate::kept::NS_KEEPQ)
                .await
                .unwrap()
                .into_iter()
                .map(|(k, _)| k)
                .collect();
            q.sort();
            q
        };
        assert_eq!(queued().await.len(), 3);
        let conv = rx.set_auto_keep(&a.aci(), false).await.unwrap().unwrap();
        assert!(!conv.auto_keep);
        assert_eq!(queued().await, vec![attachment_id("other.5", 0)]);
    });
}

#[test]
fn conversation_title_computed_from_contact_record() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let aci = random_aci().service_id_string();
        let conv = Conversation {
            id: aci.clone(),
            kind: ConversationKind::Direct,
            title: "+4930123456".into(),
            last_ts: T0,
            unread: 1,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        put_conversation(&store, &conv).await.unwrap();
        let raw = |store: Rc<EncryptedStore<MemoryBackend>>, id: String| async move {
            store
                .get_with(NS_CONV, &id, |v| Ok(v.to_vec()))
                .await
                .unwrap()
                .unwrap()
        };
        let before = raw(store.clone(), aci.clone()).await;
        // No name record: the stored title.
        let listed = list_titled_conversations(&store, "").await.unwrap();
        assert_eq!(listed, vec![conv.clone()]);

        // A contact record written after the conversation exists.
        let mut names = ContactNames::default();
        names.profile_given = Some("Pro".into());
        names.system_given = Some("Alice".into());
        names.system_family = Some("Example".into());
        put_contact(&store, &aci, &names).await.unwrap();
        let listed = list_titled_conversations(&store, "").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].title, "Alice Example");
        assert_eq!(
            (listed[0].id.as_str(), listed[0].last_ts, listed[0].unread),
            (aci.as_str(), T0, 1)
        );
        // The conversation record is not rewritten.
        assert_eq!(raw(store.clone(), aci.clone()).await, before);
        assert_eq!(get_conversation(&store, &aci).await.unwrap(), Some(conv));

        // A newer record wins at the next listing (nickname first).
        names.nickname_given = Some("Ally".into());
        put_contact(&store, &aci, &names).await.unwrap();
        assert_eq!(
            list_titled_conversations(&store, "").await.unwrap()[0].title,
            "Ally"
        );
        assert_eq!(get_contact(&store, &aci).await.unwrap(), Some(names));

        // Groups: keyed by the conversation id of the master key.
        let mk = [0x42u8; 32];
        let gid = group_conversation_id(&mk);
        assert_eq!(gid, format!("g:{}", hex(&Sha256::digest(mk))));
        let group = Conversation {
            id: gid.clone(),
            kind: ConversationKind::Group,
            title: format!("Group {}", &gid[2..10]),
            last_ts: T0 - 1,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        put_conversation(&store, &group).await.unwrap();
        let before = raw(store.clone(), gid.clone()).await;
        let info = GroupInfo {
            title: Some("Book club".into()),
            master_key: mk,
            state: None,
        };
        put_group(&store, &info).await.unwrap();
        assert_eq!(get_group(&store, &gid).await.unwrap(), Some(info));
        let mut listed = list_titled_conversations(&store, "").await.unwrap();
        listed.sort_by_key(|c| c.last_ts);
        assert_eq!(listed[0].title, "Book club");
        assert_eq!(raw(store.clone(), gid.clone()).await, before);
    });
}

#[test]
fn own_conversation_is_note_to_self() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let me = random_aci().service_id_string();
        let other = random_aci().service_id_string();
        let direct = |id: &str, title: &str, last_ts: u64| Conversation {
            id: id.into(),
            kind: ConversationKind::Direct,
            title: title.into(),
            last_ts,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        // Stored with the id as its title (no name, no phone number), and
        // with our own profile name in a contact record: neither is shown.
        let mine = direct(&me, &me, T0);
        put_conversation(&store, &mine).await.unwrap();
        put_conversation(&store, &direct(&other, "+4930123456", T0 - 1))
            .await
            .unwrap();
        let mut names = ContactNames::default();
        names.profile_given = Some("Our Name".into());
        put_contact(&store, &me, &names).await.unwrap();

        let mut listed = list_titled_conversations(&store, &me).await.unwrap();
        listed.sort_by_key(|c| std::cmp::Reverse(c.last_ts));
        assert_eq!(listed[0].id, me);
        assert_eq!(listed[0].title, crate::names::NOTE_TO_SELF);
        assert_eq!(listed[0].title, "Note to Self");
        assert_eq!(listed[0].note_to_self, Some(true));
        assert_eq!(listed[1].title, "+4930123456");
        assert_eq!(listed[1].note_to_self, None);
        // The UI's JSON: the flag only on our own conversation.
        let j = serde_json::to_value(&listed).unwrap();
        assert_eq!(j[0]["noteToSelf"], true);
        assert!(j[1].get("noteToSelf").is_none(), "{j}");
        // Display only: the stored record keeps its title, no flag.
        assert_eq!(
            get_conversation(&store, &me).await.unwrap(),
            Some(mine.clone())
        );
        // A record never carries the flag in (skipped when read).
        let mut back: Conversation = serde_json::from_value(j[0].clone()).unwrap();
        assert_eq!(back.note_to_self, None);
        back.note_to_self = Some(true);
        assert_eq!(titled(&store, "", back).await.unwrap().note_to_self, None);

        // Without a known account (or under another one) nobody is Note to
        // Self: the usual name.
        let c = titled(&store, "", mine.clone()).await.unwrap();
        assert_eq!((c.title.as_str(), c.note_to_self), ("Our Name", None));
        let c = titled(&store, &other, mine.clone()).await.unwrap();
        assert_eq!((c.title.as_str(), c.note_to_self), ("Our Name", None));
        // Our id in another spelling (upper case) is still us; our PNI is
        // not a Note to Self conversation id.
        let c = titled(&store, &me.to_uppercase(), mine.clone())
            .await
            .unwrap();
        assert_eq!(c.note_to_self, Some(true));
        let pni = direct(&format!("PNI:{me}"), "+4930999", T0);
        let c = titled(&store, &me, pni).await.unwrap();
        assert_eq!(c.note_to_self, None);
        // A group is never Note to Self.
        let gid = group_conversation_id(&[7; 32]);
        let mut g = direct(&gid, "Group x", T0);
        g.kind = ConversationKind::Group;
        let c = titled(&store, &me, g).await.unwrap();
        assert_eq!(c.note_to_self, None);
    });
}

#[test]
fn new_conversation_title_and_events_use_name_records() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // A legacy (M1/M2a) plain-string contact value still names the
        // conversation.
        us.store
            .put(NS_CONTACT, &a.aci(), &"Legacy Name".to_string())
            .await
            .unwrap();
        let c = text("hi", T0);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let conv = us.conversation(&a.aci()).await.unwrap();
        assert_eq!(conv.title, "Legacy Name", "stored fallback title");
        // A V1 record written later: the event carries the computed title,
        // the stored title stays.
        let mut names = ContactNames::default();
        names.nickname_given = Some("Nick".into());
        put_contact(&us.store, &a.aci(), &names).await.unwrap();
        let ev2 = rx
            .handle(&send(&a, &us, &text("again", T0 + 1), T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        let titles = |ev: &[Event]| -> Vec<String> {
            ev.iter()
                .filter_map(|e| match e {
                    Event::ConversationUpdated { conversation } => Some(conversation.title.clone()),
                    _ => None,
                })
                .collect()
        };
        assert_eq!(titles(&ev), vec!["Legacy Name".to_string()]);
        assert_eq!(titles(&ev2), vec!["Nick".to_string()]);
        assert_eq!(
            us.conversation(&a.aci()).await.unwrap().title,
            "Legacy Name"
        );
    });
}

#[test]
fn bad_name_records_fall_back_and_never_block() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let gid = group_conversation_id(&[0x42; 32]);
        put_conversation(
            &us.store,
            &Conversation {
                id: gid.clone(),
                kind: ConversationKind::Group,
                title: format!("Group {}", &gid[2..10]),
                last_ts: 1,
                unread: 0,
                auto_keep: false,
                expire_timer_s: None,
                expire_timer_version: 0,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            },
        )
        .await
        .unwrap();
        // Garbage, then a valid-looking record with an unknown version tag.
        let mut v1 = ContactNames::default();
        v1.system_given = Some("Alice".into());
        let mut tag2 = crate::model::encode_contact(&v1).unwrap().to_vec();
        tag2[0] = 2;
        let g = GroupInfo {
            title: Some("Team".into()),
            master_key: [0x42; 32],
            state: None,
        };
        let mut gtag2 = crate::model::encode_group(&g).unwrap().to_vec();
        gtag2[0] = 4;
        let bad: [(Vec<u8>, Vec<u8>); 2] = [(vec![0xff; 40], vec![0xff; 40]), (tag2, gtag2)];
        for (i, (contact, group)) in bad.into_iter().enumerate() {
            us.store
                .put_encoded(NS_CONTACT, &a.aci(), &contact)
                .await
                .unwrap();
            us.store.put_encoded(NS_GROUP, &gid, &group).await.unwrap();
            assert!(get_contact(&us.store, &a.aci()).await.is_err());
            assert!(get_group(&us.store, &gid).await.is_err());

            let ts = T0 + i as u64;
            let ev = rx
                .handle(&send(&a, &us, &text("hi", ts), ts).await, ts)
                .await
                .expect("a bad name record does not block receiving");
            let conv = ev
                .iter()
                .find_map(|e| match e {
                    Event::ConversationUpdated { conversation } => Some(conversation.clone()),
                    _ => None,
                })
                .expect("conversation event");
            let short: String = a.aci().chars().take(8).collect();
            assert_eq!(conv.title, short, "fallback: shortened id");
            assert_eq!(us.messages(&a.aci()).await.len(), i + 1);

            let mut listed = list_titled_conversations(&us.store, "")
                .await
                .expect("a bad name record does not block listing");
            listed.sort_by_key(|c| c.last_ts);
            assert_eq!(listed[0].title, format!("Group {}", &gid[2..10]));
            assert_eq!(listed[1].title, short);
        }
    });
}

/// `us`'s receiver over a [`FailKey`] view of its backend.
async fn fail_key_receiver(us: &Us) -> (FailKey, Rc<EncryptedStore<FailKey>>, Receiver<FailKey>) {
    let fk = FailKey::new(us.backend.clone());
    let store = Rc::new(EncryptedStore::unlock(fk.clone(), "pw").await.unwrap());
    let stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, us.identity, 1234);
    let rx = Receiver::new(store.clone(), us.aci, OUR_DEVICE, stores, None)
        .unwrap()
        .with_trust_roots(vec![us.root.public_key]);
    (fk, store, rx)
}

#[test]
fn name_lookup_io_errors_surface() {
    // Only an undecodable name record counts as absent
    // (`bad_name_records_fall_back_and_never_block`); a storage outage
    // while reading one is an error, in titles too.
    block_on(async {
        let us = us().await;
        let (fk, store, rx) = fail_key_receiver(&us).await;
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut names = ContactNames::default();
        names.nickname_given = Some("Nick".into());
        fk.capture_next_put();
        put_contact(&store, &a.aci(), &names).await.unwrap();
        assert!(matches!(
            get_contact(&store, &a.aci()).await,
            Err(CoreError::Storage(_))
        ));

        // New conversation: its stored title needs the record.
        let r = rx
            .handle(&send(&a, &us, &text("hi", T0), T0).await, T0)
            .await;
        assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");
        assert!(us.conversation(&a.aci()).await.is_none());

        // Existing conversation: listing and titling fail too.
        put_conversation(
            &store,
            &Conversation {
                id: a.aci(),
                kind: ConversationKind::Direct,
                title: "stored".into(),
                last_ts: 1,
                unread: 0,
                auto_keep: false,
                expire_timer_s: None,
                expire_timer_version: 0,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            },
        )
        .await
        .unwrap();
        let r = list_titled_conversations(&store, "").await;
        assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");
        let conv = get_conversation(&store, &a.aci()).await.unwrap().unwrap();
        assert!(matches!(
            titled(&store, "", conv).await,
            Err(CoreError::Storage(_))
        ));

        // Group records alike.
        let gid = group_conversation_id(&[0x42; 32]);
        fk.capture_next_put();
        put_group(
            &store,
            &GroupInfo {
                title: Some("Team".into()),
                master_key: [0x42; 32],
                state: None,
            },
        )
        .await
        .unwrap();
        let g = Conversation {
            id: gid,
            kind: ConversationKind::Group,
            title: "Group".into(),
            last_ts: 1,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        assert!(matches!(
            titled(&store, "", g).await,
            Err(CoreError::Storage(_))
        ));
    });
}

#[test]
fn name_record_read_once_per_message() {
    block_on(async {
        let us = us().await;
        let (fk, store, rx) = fail_key_receiver(&us).await;
        fk.fail.set(false);
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut names = ContactNames::default();
        names.nickname_given = Some("Nick".into());
        fk.capture_next_put();
        put_contact(&store, &a.aci(), &names).await.unwrap();
        // New conversation: the record names both the stored fallback and
        // the event's title, from one read.
        let ev = rx
            .handle(&send(&a, &us, &text("hi", T0), T0).await, T0)
            .await
            .unwrap();
        assert_eq!(conv_updates(&ev)[0].title, "Nick");
        assert_eq!(us.conversation(&a.aci()).await.unwrap().title, "Nick");
        assert_eq!(fk.key_gets.get(), 1, "new conversation");
        // Existing conversation: one read for the event's title.
        rx.handle(&send(&a, &us, &text("2", T0 + 1), T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(fk.key_gets.get(), 2, "existing conversation");
        // A timer change creating a conversation reads it once too.
        let b = peer_with(
            random_aci().service_id_string(),
            1,
            IdentityKeyPair::generate(&mut SystemRng),
        )
        .await;
        establish(&b, &us, 1).await;
        fk.capture_next_put();
        put_contact(&store, &b.aci(), &names).await.unwrap();
        fk.key_gets.set(0);
        rx.handle(&send(&b, &us, &timer_update(T0, 60), T0).await, T0)
            .await
            .unwrap();
        assert_eq!(fk.key_gets.get(), 1, "timer change, new conversation");
    });
}

#[test]
fn name_record_decode_errors_are_decode_not_storage() {
    block_on(async {
        let us = us().await;
        us.store
            .put_encoded(NS_CONTACT, "x", &[0xff; 40])
            .await
            .unwrap();
        assert!(matches!(
            get_contact(&us.store, "x").await,
            Err(CoreError::Decode(_))
        ));
        let e = get_contact(&us.store, "x").await.unwrap_err();
        assert!(e.to_string().starts_with("storage error: "), "{e}");
    });
}

#[test]
fn name_records_are_bounded_when_stored() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let long = format!("\u{0007}{}", "x".repeat(10_000));
        let mut c = ContactNames::default();
        c.nickname_given = Some(long.clone());
        c.nickname_family = Some(long.clone());
        c.system_given = Some(long.clone());
        c.system_family = Some(long.clone());
        c.profile_given = Some(long.clone());
        c.profile_family = Some(long.clone());
        c.e164 = Some(long.clone());
        c.profile_key = Some([7; 32]);
        put_contact(&store, "aci", &c).await.unwrap();
        let got = get_contact(&store, "aci").await.unwrap().unwrap();
        let bounded = Some("x".repeat(256));
        for f in [
            &got.nickname_given,
            &got.nickname_family,
            &got.system_given,
            &got.system_family,
            &got.profile_given,
            &got.profile_family,
            &got.e164,
        ] {
            assert_eq!(f, &bounded);
        }
        assert_eq!(got.profile_key, Some([7; 32]));

        let g = GroupInfo {
            title: Some(long),
            master_key: [9; 32],
            state: None,
        };
        put_group(&store, &g).await.unwrap();
        let got = get_group(&store, &group_conversation_id(&[9; 32]))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.title, bounded);
        assert_eq!(got.master_key, [9; 32]);
    });
}

fn timed_text(body: &str, ts: u64, timer_s: u32) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            body: Some(body.into()),
            timestamp: Some(ts),
            expire_timer: Some(timer_s),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn timer_update(ts: u64, timer_s: u32) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            timestamp: Some(ts),
            flags: Some(2),
            expire_timer: Some(timer_s),
            ..Default::default()
        })),
        ..Default::default()
    }
}

async fn expiry_keys(us: &Us) -> Vec<String> {
    us.store
        .list::<String>(crate::expiry::NS_EXPIRY)
        .await
        .unwrap()
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

#[test]
fn incoming_timer_starts_on_read() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        rx.handle(&send(&a, &us, &timed_text("poof", T0, 60), T0).await, T0)
            .await
            .unwrap();
        // Unread: the timer has not started.
        let m = us.messages(&a.aci()).await.remove(0);
        assert_eq!((m.expires_in_ms, m.expires_at), (Some(60_000), None));
        assert!(expiry_keys(&us).await.is_empty());

        // Read here at server time T0 + 500.
        let id = format!("{}.{T0}", a.aci());
        let ev = rx
            .mark_read_here(&id, Some(T0 + 500), false)
            .await
            .unwrap()
            .events;
        assert_eq!(updated(&ev)[0].status, MessageStatus::Read);
        assert_eq!(conv_updates(&ev)[0].unread, 0);
        let m = us.messages(&a.aci()).await.remove(0);
        assert_eq!(m.expires_at, Some(T0 + 500 + 60_000));
        assert_eq!(
            expiry_keys(&us).await,
            vec![format!("{:020}.{id}", T0 + 60_500)]
        );
        // Reading again changes nothing.
        assert!(
            rx.mark_read_here(&id, Some(T0 + 9_000), false)
                .await
                .unwrap()
                .events
                .is_empty()
        );
        assert_eq!(us.messages(&a.aci()).await[0].expires_at, Some(T0 + 60_500));

        // Read before server time is known: pending, started by the sweep.
        rx.handle(
            &send(&a, &us, &timed_text("later", T0 + 1, 60), T0 + 1).await,
            T0 + 1,
        )
        .await
        .unwrap();
        let id2 = format!("{}.{}", a.aci(), T0 + 1);
        rx.mark_read_here(&id2, None, false).await.unwrap();
        let m = get_message(&us.store, &a.aci(), &id2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!((m.status, m.expires_at), (MessageStatus::Read, None));
        assert!(expiry_keys(&us).await.contains(&format!("p.{id2}")));
    });
}

#[test]
fn incoming_timer_starts_on_read_sync() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        rx.handle(&send(&a, &us, &timed_text("poof", T0, 3_600), T0).await, T0)
            .await
            .unwrap();
        assert_eq!(us.messages(&a.aci()).await[0].expires_at, None);
        let c = sync(sp::SyncMessage {
            read: vec![sp::sync_message::Read {
                sender_aci: Some(a.aci()),
                timestamp: Some(T0),
                ..Default::default()
            }],
            ..Default::default()
        });
        // The read sync's server time (`envelope`: client ts + 5) starts it.
        rx.handle(&send(&ph, &us, &c, T0 + 1_000).await, T0 + 1_000)
            .await
            .unwrap();
        let m = us.messages(&a.aci()).await.remove(0);
        assert_eq!(m.status, MessageStatus::Read);
        assert_eq!(m.expires_at, Some(T0 + 1_005 + 3_600_000));
        assert_eq!(
            expiry_keys(&us).await,
            vec![format!("{:020}.{}", T0 + 1_005 + 3_600_000, m.id)]
        );
    });
}

#[test]
fn timer_change_message_updates_conversation_timer() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ev = rx
            .handle(&send(&a, &us, &timer_update(T0, 86_400), T0).await, T0)
            .await
            .unwrap();
        let conv = us.conversation(&a.aci()).await.unwrap();
        assert_eq!(conv.expire_timer_s, Some(86_400));
        assert_eq!(conv_updates(&ev)[0].expire_timer_s, Some(86_400));
        // No message is stored for it.
        assert!(added(&ev).is_empty());
        assert!(us.messages(&a.aci()).await.is_empty());
        assert_eq!(conv.unread, 0);
        // Repeated (same value): nothing changes.
        let ev = rx
            .handle(
                &send(&a, &us, &timer_update(T0 + 1, 86_400), T0 + 1).await,
                T0 + 1,
            )
            .await
            .unwrap();
        assert!(ev.is_empty());

        // Our phone turns it off (sent-sync transcript of the change).
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let update = match timer_update(T0 + 2, 0).content {
            Some(sp::content::Content::DataMessage(d)) => d,
            _ => unreachable!(),
        };
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(a.aci()),
                timestamp: Some(T0 + 2),
                message: Some(update),
                ..Default::default()
            })),
            ..Default::default()
        });
        let ev = rx
            .handle(&send(&ph, &us, &c, T0 + 2).await, T0 + 2)
            .await
            .unwrap();
        assert_eq!(conv_updates(&ev)[0].expire_timer_s, None);
        assert_eq!(
            us.conversation(&a.aci()).await.unwrap().expire_timer_s,
            None
        );
        assert!(us.messages(&a.aci()).await.is_empty());
    });
}

#[test]
fn sent_sync_timer_starts_at_send() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let bob = random_aci().service_id_string();
        let dm = match timed_text("bye", T0, 60).content {
            Some(sp::content::Content::DataMessage(d)) => d,
            _ => unreachable!(),
        };
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(bob.clone()),
                timestamp: Some(T0),
                message: Some(dm),
                expiration_start_timestamp: Some(T0 + 7),
                ..Default::default()
            })),
            ..Default::default()
        });
        rx.handle(&send(&ph, &us, &c, T0 + 50).await, T0 + 50)
            .await
            .unwrap();
        let m = us.messages(&bob).await.remove(0);
        assert!(m.outgoing);
        assert_eq!(
            (m.expires_in_ms, m.expires_at),
            (Some(60_000), Some(T0 + 60_007))
        );
        assert_eq!(
            expiry_keys(&us).await,
            vec![format!("{:020}.{}", T0 + 60_007, m.id)]
        );
    });
}

#[test]
fn message_timer_adopted_when_conversation_has_none() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // The conversation exists without a timer (created before linking
        // or by an earlier message).
        rx.handle(&send(&a, &us, &text("plain", T0), T0).await, T0)
            .await
            .unwrap();
        assert_eq!(
            us.conversation(&a.aci()).await.unwrap().expire_timer_s,
            None
        );
        let ev = rx
            .handle(
                &send(&a, &us, &timed_text("poof", T0 + 1, 600), T0 + 1).await,
                T0 + 1,
            )
            .await
            .unwrap();
        assert_eq!(conv_updates(&ev)[0].expire_timer_s, Some(600));
        assert_eq!(
            us.conversation(&a.aci()).await.unwrap().expire_timer_s,
            Some(600)
        );
        // A known timer is not replaced by a message's.
        rx.handle(
            &send(&a, &us, &timed_text("x", T0 + 2, 5), T0 + 2).await,
            T0 + 2,
        )
        .await
        .unwrap();
        assert_eq!(
            us.conversation(&a.aci()).await.unwrap().expire_timer_s,
            Some(600)
        );

        // Sent-sync transcript into a conversation without a timer.
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let bob = random_aci().service_id_string();
        let dm = match timed_text("bye", T0 + 3, 60).content {
            Some(sp::content::Content::DataMessage(d)) => d,
            _ => unreachable!(),
        };
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(bob.clone()),
                timestamp: Some(T0 + 3),
                message: Some(dm),
                ..Default::default()
            })),
            ..Default::default()
        });
        rx.handle(&send(&ph, &us, &c, T0 + 3).await, T0 + 3)
            .await
            .unwrap();
        assert_eq!(
            us.conversation(&bob).await.unwrap().expire_timer_s,
            Some(60)
        );
    });
}

/// The history importer writing through this receiver: its store, locks
/// and commit, as the live client wires it.
struct ImportVia<'a>(&'a Receiver<MemoryBackend>, RefCell<Vec<String>>);

impl<'a> ImportVia<'a> {
    fn new(rx: &'a Receiver<MemoryBackend>) -> Self {
        Self(rx, RefCell::default())
    }
}

#[async_trait::async_trait(?Send)]
impl crate::backup::import::ImportVault for ImportVia<'_> {
    type Backend = MemoryBackend;
    fn store(&self) -> &EncryptedStore<MemoryBackend> {
        &self.0.store
    }
    fn persist_lock(&self) -> &Mutex<()> {
        self.0.persist_lock()
    }
    fn commit_gate(&self) -> &Mutex<()> {
        self.0.commit_gate()
    }
    async fn commit(&self) -> Result<(), CoreError> {
        self.0.commit().await
    }
    async fn commit_held(&self, gate: &futures::lock::MutexGuard<'_, ()>) -> Result<(), CoreError> {
        self.0.commit_held(gate).await
    }
    async fn pause(&self) {}
    async fn after_batch(&self, _touched: &[String], changed: &[String], _last: bool) {
        self.1.borrow_mut().extend_from_slice(changed);
    }
    async fn settle_stored(
        &self,
        deletes: &[crate::backup::import::StoredRef],
        written: &[crate::backup::import::StoredRef],
        now_server_ms: u64,
    ) -> Result<crate::backup::import::Settled, CoreError> {
        self.0
            .settle_imported(deletes, written, now_server_ms)
            .await
    }
}

/// Import first, then live updates for the same ids: a read receipt from
/// the recipient upgrades the imported outgoing message, and our phone's
/// read sync marks the imported unread incoming one read (unread back to
/// 0). Each stays one copy, under its archive id.
#[test]
fn live_receipt_and_read_sync_update_imported_messages() {
    use crate::backup::import::tests as fx;
    use crate::backup::proto as bp;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let b = alice().await;
        establish(&b, &us, 1).await;
        let bob = b.aci();
        let bob_uuid =
            uuid::Uuid::from(Aci::parse_from_service_id_string(&bob).unwrap()).into_bytes();

        // The archive: Bob's chat with our message at T0 (sent, not yet
        // delivered) and his unread reply at T0 + 10.
        let sent =
            bp::chat_item::DirectionalDetails::Outgoing(bp::chat_item::OutgoingMessageDetails {
                send_status: vec![bp::SendStatus {
                    recipient_id: fx::R_BOB,
                    timestamp: 0,
                    delivery_status: Some(bp::send_status::DeliveryStatus::Sent(
                        bp::send_status::Sent::default(),
                    )),
                }],
                date_received: 0,
            });
        let frames = vec![
            crate::backup::tests::info(),
            fx::recipient(
                fx::R_SELF,
                bp::recipient::Destination::Self_(bp::Self_::default()),
            ),
            fx::contact(fx::R_BOB, bob_uuid, bp::Contact::default()),
            fx::chat(fx::C_BOB, fx::R_BOB),
            fx::item_frame(fx::chat_item(
                fx::C_BOB,
                fx::R_SELF,
                T0,
                sent,
                bp::chat_item::Item::StandardMessage(fx::text("hi bob")),
            )),
            fx::item_frame(fx::chat_item(
                fx::C_BOB,
                fx::R_BOB,
                T0 + 10,
                fx::incoming(T0 + 11, false),
                bp::chat_item::Item::StandardMessage(fx::text("hi back")),
            )),
        ];
        let keys = crate::backup::derive_keys(&[7u8; 32], &us.aci).unwrap();
        let archive = crate::backup::tests::make_archive(&keys, &frames);
        let mut state = crate::backup::state::ImportState::new(
            &[7u8; 32],
            2,
            zeroize::Zeroizing::new("archive".into()),
            crate::backup::state::HistoryWindow::Everything,
        );
        let it = crate::backup::frames(&archive, &keys).unwrap();
        let c = crate::backup::import::import(
            &ImportVia::new(&rx),
            &us.aci,
            it,
            &mut state,
            T0 + 100,
            &|_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(c.messages, 2);
        let out_id = format!("{}.{T0}", us.aci_str());
        let in_id = format!("{bob}.{}", T0 + 10);
        let status = |id: String| {
            let us = &us;
            let bob = bob.clone();
            async move {
                let msgs = us.messages(&bob).await;
                assert_eq!(msgs.len(), 2, "one copy each");
                msgs.into_iter().find(|m| m.id == id).unwrap().status
            }
        };
        assert_eq!(status(out_id.clone()).await, MessageStatus::Sent);
        assert_eq!(status(in_id.clone()).await, MessageStatus::Received);
        assert_eq!(us.conversation(&bob).await.unwrap().unread, 1);

        use sp::receipt_message::Type as R;
        let ev = rx
            .handle(
                &send(&b, &us, &receipt(R::Read, &[T0]), T0 + 200).await,
                T0 + 200,
            )
            .await
            .unwrap();
        assert_eq!(updated(&ev)[0].id, out_id);
        assert_eq!(status(out_id.clone()).await, MessageStatus::Read);

        let c = sync(sp::SyncMessage {
            read: vec![sp::sync_message::Read {
                sender_aci: Some(bob.clone()),
                timestamp: Some(T0 + 10),
                ..Default::default()
            }],
            ..Default::default()
        });
        let ev = rx
            .handle(&send(&ph, &us, &c, T0 + 300).await, T0 + 300)
            .await
            .unwrap();
        assert_eq!(updated(&ev)[0].id, in_id);
        assert_eq!(status(in_id.clone()).await, MessageStatus::Read);
        assert_eq!(us.conversation(&bob).await.unwrap().unread, 0);
        assert_eq!(
            rx.store.get::<String>(NS_MSGIDX, &out_id).await.unwrap(),
            Some(bob.clone())
        );
    });
}

/// The history import's tombstone of an edited message (the archive names
/// the newest version's timestamp) wipes the live copy through the
/// receiver: the same wipe as a live delete, its wiped media reported for
/// the client's caches.
#[test]
fn imported_tombstone_wipes_live_copy_through_the_receiver() {
    use crate::backup::import::tests as fx;
    use crate::backup::proto as bp;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let hi = data(Some("v1"), T0, vec![pointer(1)]);
        rx.handle(&send(&a, &us, &hi, T0).await, T0).await.unwrap();
        let e = T0 + 500;
        let em = edit_content(edit_message(T0, "v2", e));
        rx.handle(&send(&a, &us, &em, e).await, e).await.unwrap();
        let id = format!("{}.{T0}", a.aci());
        let aid = attachment_id(&id, 0);
        us.store.put(NS_KEEPQ, &aid, &()).await.unwrap();
        assert!(has_key(&us, NS_EDITIDX, &format!("{}.{e}", a.aci())).await);
        let uuid =
            uuid::Uuid::from(Aci::parse_from_service_id_string(&a.aci()).unwrap()).into_bytes();

        let frames = vec![
            crate::backup::tests::info(),
            fx::recipient(
                fx::R_SELF,
                bp::recipient::Destination::Self_(bp::Self_::default()),
            ),
            fx::contact(fx::R_BOB, uuid, bp::Contact::default()),
            fx::chat(fx::C_BOB, fx::R_BOB),
            fx::item_frame(fx::chat_item(
                fx::C_BOB,
                fx::R_BOB,
                e,
                fx::incoming(e + 1, true),
                bp::chat_item::Item::RemoteDeletedMessage(bp::RemoteDeletedMessage {}),
            )),
        ];
        let keys = crate::backup::derive_keys(&[7u8; 32], &us.aci).unwrap();
        let archive = crate::backup::tests::make_archive(&keys, &frames);
        let mut state = crate::backup::state::ImportState::new(
            &[7u8; 32],
            2,
            zeroize::Zeroizing::new("archive".into()),
            crate::backup::state::HistoryWindow::Everything,
        );
        let it = crate::backup::frames(&archive, &keys).unwrap();
        let c = crate::backup::import::import(
            &ImportVia::new(&rx),
            &us.aci,
            it,
            &mut state,
            e + 100,
            &|_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(c.messages, 1);
        let msgs = us.messages(&a.aci()).await;
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert!(m.deleted && m.body.is_empty() && m.attachments.is_empty());
        assert!(m.revisions.is_empty() && m.edited_at.is_none());
        assert!(!has_key(&us, NS_EDITIDX, &format!("{}.{e}", a.aci())).await);
        assert!(!has_key(&us, NS_KEEPQ, &aid).await);
        let gone = rx.take_deleted_media();
        assert_eq!(gone.messages, vec![id]);
    });
}

/// Import `items` (Bob's chat; Bob is `a`) through the receiver at server
/// time `now`.
async fn import_items(
    us: &Us,
    rx: &Receiver<MemoryBackend>,
    a: &Peer,
    items: Vec<crate::backup::Frame>,
    now: u64,
) -> Vec<String> {
    use crate::backup::import::tests as fx;
    use crate::backup::proto as bp;
    let uuid = uuid::Uuid::from(Aci::parse_from_service_id_string(&a.aci()).unwrap()).into_bytes();
    let mut frames = vec![
        crate::backup::tests::info(),
        fx::recipient(
            fx::R_SELF,
            bp::recipient::Destination::Self_(bp::Self_::default()),
        ),
        fx::contact(fx::R_BOB, uuid, bp::Contact::default()),
        fx::chat(fx::C_BOB, fx::R_BOB),
    ];
    frames.extend(items);
    let keys = crate::backup::derive_keys(&[7u8; 32], &us.aci).unwrap();
    let archive = crate::backup::tests::make_archive(&keys, &frames);
    let mut state = crate::backup::state::ImportState::new(
        &[7u8; 32],
        2,
        zeroize::Zeroizing::new("archive".into()),
        crate::backup::state::HistoryWindow::Everything,
    );
    let it = crate::backup::frames(&archive, &keys).unwrap();
    let vault = ImportVia::new(rx);
    crate::backup::import::import(&vault, &us.aci, it, &mut state, now, &|_, _| {})
        .await
        .unwrap();
    vault.1.take()
}

/// A delete for everyone that arrived before its target was stored (held
/// in memory) is applied when the history import stores the target: the
/// vault ends with a tombstone and no content, whether the delete names
/// the message, an edit's timestamp that the import keeps, or one it
/// dropped.
#[test]
fn held_delete_is_applied_to_an_imported_message() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let (plain, edited, many) = (T0 - 9_000, T0 - 8_000, T0 - 7_000);
        let d = T0 + 1_000;
        // The latest edit of the second; a revision the bound drops of the third.
        let latest = T0 - 500;
        for target in [plain, latest, many + 1] {
            rx.handle(&send(&a, &us, &delete_of(target, d), d).await, d)
                .await
                .unwrap();
        }
        assert_eq!(rx.held_delete_count(), 3);
        let items = vec![
            fx::from_bob(plain, "secret one"),
            fx::item_frame(fx::many_revisions(edited, 2, latest)),
            fx::item_frame(fx::many_revisions(many, 15, T0 - 400)),
        ];
        let changed = import_items(&us, &rx, &a, items, T0 + 2_000).await;
        assert_eq!(rx.held_delete_count(), 0, "taken");
        // Each wiped message is reported, for the screen to drop its content.
        let mut ids: Vec<String> = [plain, edited, many]
            .iter()
            .map(|t| format!("{}.{t}", a.aci()))
            .collect();
        ids.sort();
        let mut got = changed.clone();
        got.sort();
        assert_eq!(got, ids);
        let msgs = us.messages(&a.aci()).await;
        assert_eq!(msgs.len(), 3);
        for m in &msgs {
            let held = m.ts == plain || m.ts == edited || m.ts == many;
            assert!(held);
            // The third's delete named a dropped revision; the held delete
            // of `latest` named the second's.
            assert!(m.deleted, "{}", m.ts);
            assert!(m.body.is_empty() && m.attachments.is_empty());
            assert!(m.revisions.is_empty() && m.edited_at.is_none() && m.index_ts.is_empty());
        }
        assert!(
            rx.store
                .list_with("editidx", |_| Ok(()))
                .await
                .unwrap()
                .is_empty()
        );
    });
}

/// An early edit of an imported message is applied too (as live): the
/// browser ends where the phone is.
#[test]
fn held_edit_is_applied_to_an_imported_message() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ts = T0 - 9_000;
        let e = ts + 3_000;
        rx.handle(&send(&a, &us, &edit_of(ts, "late edit", e), e).await, e)
            .await
            .unwrap();
        assert_eq!(rx.held_edit_count(), 1);
        let changed = import_items(&us, &rx, &a, vec![fx::from_bob(ts, "original")], T0).await;
        assert_eq!(changed, vec![format!("{}.{ts}", a.aci())], "reported");
        assert_eq!(rx.held_edit_count(), 0);
        let m = stored(&us, &a.aci(), &a.aci(), ts).await;
        assert!(!m.deleted);
        assert_eq!(m.body, "late edit");
        assert_eq!(m.edited_at, Some(e));
        assert_eq!(m.revisions.len(), 1);
        assert_eq!(m.revisions[0].body, "original");
        assert!(has_key(&us, NS_EDITIDX, &format!("{}.{e}", a.aci())).await);
    });
}

/// With no tombstone targets and nothing held, settling reads nothing of
/// the written messages: even a record that cannot be decoded is not
/// touched (and a damaged record is no reason to fail the batch).
#[test]
fn settling_with_nothing_held_does_not_reread_the_written_messages() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hi", T0).await;
        let id = format!("{}.{T0}", a.aci());
        us.store
            .put_encoded(&msg_ns(&a.aci()), &id, b"not a record")
            .await
            .unwrap();
        let written = [crate::backup::import::StoredRef {
            conv_id: a.aci(),
            author: a.aci(),
            ts: T0,
            stamps: vec![],
        }];
        let settled = rx.settle_imported(&[], &written, T0).await.unwrap();
        assert!(settled.conversations.is_empty() && settled.messages.is_empty());
        // Once something is held, the written messages are read again.
        let d = T0 + 1_000;
        rx.handle(&send(&a, &us, &delete_of(T0 - 5, d), d).await, d)
            .await
            .unwrap();
        assert_eq!(rx.held_delete_count(), 1);
        assert!(rx.settle_imported(&[], &written, T0).await.is_err());
    });
}

/// `content`'s DataMessage with `expireTimerVersion` `v` (`None`: absent).
fn versioned(mut content: sp::Content, v: Option<u32>) -> sp::Content {
    if let Some(sp::content::Content::DataMessage(dm)) = &mut content.content {
        dm.expire_timer_version = v;
    }
    content
}

/// `content`'s DataMessage as a sent-sync transcript to `dest` at `ts`.
fn sent_to(dest: &str, ts: u64, content: sp::Content) -> sp::Content {
    let dm = match content.content {
        Some(sp::content::Content::DataMessage(d)) => d,
        _ => unreachable!(),
    };
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
            destination_service_id: Some(dest.to_owned()),
            timestamp: Some(ts),
            message: Some(dm),
            ..Default::default()
        })),
        ..Default::default()
    })
}

#[test]
fn timer_changes_ordered_by_version() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let timer = |c: Option<Conversation>| {
            let c = c.unwrap();
            (c.expire_timer_s, c.expire_timer_version)
        };
        let mut ts = T0;
        let mut next = || {
            ts += 1;
            ts
        };

        // Version 2 sets the timer.
        let t = next();
        rx.handle(
            &send(&a, &us, &versioned(timer_update(t, 60), Some(2)), t).await,
            t,
        )
        .await
        .unwrap();
        assert_eq!(timer(us.conversation(&a.aci()).await), (Some(60), 2));

        // Older, equal, and unversioned changes are ignored: timer-change
        // messages, ordinary messages, and sent-sync transcripts.
        let stale = [
            versioned(timer_update(0, 600), Some(1)),
            versioned(timer_update(0, 5), None),
            versioned(timer_update(0, 0), Some(1)),
            versioned(timed_text("old", 0, 9), Some(1)),
            versioned(text("no timer, old", 0), Some(1)),
            versioned(text("no timer, no version", 0), None),
        ];
        for (i, c) in stale.into_iter().enumerate() {
            let t = next();
            let mut c = c;
            if let Some(sp::content::Content::DataMessage(dm)) = &mut c.content {
                dm.timestamp = Some(t);
            }
            let from_phone = i % 2 == 1;
            let env = if from_phone {
                send(&ph, &us, &sent_to(&a.aci(), t, c), t).await
            } else {
                send(&a, &us, &c, t).await
            };
            let ev = rx.handle(&env, t).await.unwrap();
            assert_eq!(
                timer(us.conversation(&a.aci()).await),
                (Some(60), 2),
                "stale change {i}"
            );
            for cv in conv_updates(&ev) {
                assert_eq!(cv.expire_timer_s, Some(60), "stale change {i}");
            }
        }

        // An equal version applies the incoming value (Desktop's "expire
        // version glare"): timer-change message, then ordinary message.
        let t = next();
        let ev = rx
            .handle(
                &send(&a, &us, &versioned(timer_update(t, 3_600), Some(2)), t).await,
                t,
            )
            .await
            .unwrap();
        assert_eq!(conv_updates(&ev)[0].expire_timer_s, Some(3_600));
        assert_eq!(timer(us.conversation(&a.aci()).await), (Some(3_600), 2));
        let t = next();
        rx.handle(
            &send(&a, &us, &versioned(timed_text("same", t, 90), Some(2)), t).await,
            t,
        )
        .await
        .unwrap();
        assert_eq!(timer(us.conversation(&a.aci()).await), (Some(90), 2));
        // The same value again at the same version writes nothing.
        let t = next();
        let ev = rx
            .handle(
                &send(&a, &us, &versioned(timer_update(t, 90), Some(2)), t).await,
                t,
            )
            .await
            .unwrap();
        assert!(conv_updates(&ev).is_empty(), "{ev:?}");

        // A newer ordinary message (sent-sync) replaces the timer, also with
        // "off".
        let t = next();
        rx.handle(
            &send(
                &ph,
                &us,
                &sent_to(&a.aci(), t, versioned(timed_text("new", t, 120), Some(4))),
                t,
            )
            .await,
            t,
        )
        .await
        .unwrap();
        assert_eq!(timer(us.conversation(&a.aci()).await), (Some(120), 4));
        let t = next();
        rx.handle(
            &send(&a, &us, &versioned(text("off", t), Some(5)), t).await,
            t,
        )
        .await
        .unwrap();
        assert_eq!(timer(us.conversation(&a.aci()).await), (None, 5));
        // Version 5 "off" holds against an older "on".
        let t = next();
        rx.handle(
            &send(&a, &us, &versioned(timer_update(t, 30), Some(4)), t).await,
            t,
        )
        .await
        .unwrap();
        assert_eq!(timer(us.conversation(&a.aci()).await), (None, 5));
        // A newer timer-change message applies.
        let t = next();
        let ev = rx
            .handle(
                &send(&a, &us, &versioned(timer_update(t, 30), Some(6)), t).await,
                t,
            )
            .await
            .unwrap();
        assert_eq!(conv_updates(&ev)[0].expire_timer_s, Some(30));
        assert_eq!(timer(us.conversation(&a.aci()).await), (Some(30), 6));

        // A versioned "off" for a conversation not stored yet keeps its
        // version: an older "on" arriving later is ignored.
        let b = random_aci().service_id_string();
        let t = next();
        rx.handle(
            &send(
                &ph,
                &us,
                &sent_to(&b, t, versioned(timer_update(t, 0), Some(3))),
                t,
            )
            .await,
            t,
        )
        .await
        .unwrap();
        assert_eq!(timer(us.conversation(&b).await), (None, 3));
        let t = next();
        rx.handle(
            &send(
                &ph,
                &us,
                &sent_to(&b, t, versioned(timed_text("old", t, 60), Some(2))),
                t,
            )
            .await,
            t,
        )
        .await
        .unwrap();
        assert_eq!(timer(us.conversation(&b).await), (None, 3));
    });
}

#[test]
fn group_timer_not_adopted_from_messages() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let group = |mut c: sp::Content| {
            if let Some(sp::content::Content::DataMessage(dm)) = &mut c.content {
                dm.group_v2 = Some(sp::GroupContextV2 {
                    master_key: Some(vec![9; 32]),
                    revision: Some(1),
                    group_change: None,
                });
            }
            c
        };
        let gid = group_conversation_id(&[9; 32]);
        // An ordinary group message with a timer (versioned or not) does
        // not set the group's timer.
        rx.handle(
            &send(&a, &us, &group(timed_text("poof", T0, 600)), T0).await,
            T0,
        )
        .await
        .unwrap();
        let t = T0 + 1;
        rx.handle(
            &send(
                &a,
                &us,
                &group(versioned(timed_text("poof", t, 600), Some(9))),
                t,
            )
            .await,
            t,
        )
        .await
        .unwrap();
        let conv = us.conversation(&gid).await.unwrap();
        assert_eq!((conv.expire_timer_s, conv.expire_timer_version), (None, 0));
        // The message itself still disappears.
        assert!(
            us.messages(&gid)
                .await
                .iter()
                .all(|m| m.expires_in_ms == Some(600_000))
        );
        // Group timer-change messages are ignored, received or sent-sync,
        // versioned or not (Desktop `handleDataMessage`: no timer handling
        // with a GroupV2 context); group timers come from the archive.
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        for (i, (v, secs)) in [(Some(5), 60), (Some(1), 120), (None, 0), (None, 30)]
            .into_iter()
            .enumerate()
        {
            let t = T0 + 10 + i as u64;
            let c = group(versioned(timer_update(t, secs), v));
            let env = if i % 2 == 0 {
                send(&a, &us, &c, t).await
            } else {
                send(&ph, &us, &sent_to(&a.aci(), t, c), t).await
            };
            let ev = rx.handle(&env, t).await.unwrap();
            assert!(ev.is_empty(), "change {i}: {ev:?}");
            let conv = us.conversation(&gid).await.unwrap();
            assert_eq!(
                (conv.expire_timer_s, conv.expire_timer_version),
                (None, 0),
                "change {i}"
            );
        }
        // Nor do they create a group conversation.
        let other = group_conversation_id(&[8; 32]);
        let mut c = timer_update(T0 + 20, 60);
        if let Some(sp::content::Content::DataMessage(dm)) = &mut c.content {
            dm.group_v2 = Some(sp::GroupContextV2 {
                master_key: Some(vec![8; 32]),
                revision: Some(1),
                group_change: None,
            });
        }
        rx.handle(&send(&a, &us, &c, T0 + 20).await, T0 + 20)
            .await
            .unwrap();
        assert!(us.conversation(&other).await.is_none());
    });
}

#[test]
fn put_group_preserves_fetched_state() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let key = [0x31; 32];
        let gid = group_conversation_id(&key);
        let fetched = GroupInfo {
            title: None,
            master_key: key,
            state: Some(crate::testutil::sample_group_state()),
        };
        put_group(&store, &fetched).await.unwrap();
        // A write without state (the archive, a received message) keeps it.
        put_group(
            &store,
            &GroupInfo {
                title: Some("Archive title".into()),
                master_key: key,
                state: None,
            },
        )
        .await
        .unwrap();
        let got = get_group(&store, &gid).await.unwrap().unwrap();
        assert_eq!(got.title.as_deref(), Some("Archive title"));
        assert_eq!(got.state, fetched.state);
        // A write with state replaces it.
        let mut newer = crate::testutil::sample_group_state();
        newer.revision = 9;
        put_group(
            &store,
            &GroupInfo {
                title: None,
                master_key: key,
                state: Some(newer.clone()),
            },
        )
        .await
        .unwrap();
        let got = get_group(&store, &gid).await.unwrap().unwrap();
        assert_eq!(got.state, Some(newer));
        assert_eq!(got.title, None);
    });
}

#[test]
fn server_title_wins() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let key = [0x32; 32];
        let gid = group_conversation_id(&key);
        put_conversation(
            &store,
            &Conversation {
                id: gid.clone(),
                kind: ConversationKind::Group,
                title: "Stored".into(),
                last_ts: 1,
                unread: 0,
                auto_keep: false,
                expire_timer_s: None,
                expire_timer_version: 0,
                send_state: None,
                hidden: None,
                note_to_self: None,
                pinned: None,
            },
        )
        .await
        .unwrap();
        let title = |store: Rc<EncryptedStore<MemoryBackend>>| async move {
            list_titled_conversations(&store, "").await.unwrap()[0]
                .title
                .clone()
        };
        put_group(
            &store,
            &GroupInfo {
                title: Some("Archive".into()),
                master_key: key,
                state: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(title(store.clone()).await, "Archive");
        // Fetched with a server title: it wins.
        let mut state = crate::testutil::sample_group_state();
        state.server_title = Some("Server".into());
        put_group(
            &store,
            &GroupInfo {
                title: Some("Archive".into()),
                master_key: key,
                state: Some(state.clone()),
            },
        )
        .await
        .unwrap();
        assert_eq!(title(store.clone()).await, "Server");
        // A later archive title does not replace it.
        put_group(
            &store,
            &GroupInfo {
                title: Some("Sync".into()),
                master_key: key,
                state: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(title(store.clone()).await, "Server");
        // Fetched without a server title: the archive title stays.
        state.server_title = None;
        put_group(
            &store,
            &GroupInfo {
                title: Some("Archive".into()),
                master_key: key,
                state: Some(state),
            },
        )
        .await
        .unwrap();
        assert_eq!(title(store.clone()).await, "Archive");
    });
}

/// `c` as a message of the group with `key` at `revision`.
fn in_group(mut c: sp::Content, key: [u8; 32], revision: u32) -> sp::Content {
    if let Some(sp::content::Content::DataMessage(dm)) = &mut c.content {
        dm.group_v2 = Some(sp::GroupContextV2 {
            master_key: Some(key.to_vec()),
            revision: Some(revision),
            group_change: None,
        });
    }
    c
}

#[test]
fn revision_bump_scheduled_after_commit() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let key = [0x33; 32];
        let gid = group_conversation_id(&key);
        assert!(rx.take_revisions_seen().is_empty());

        // An unknown group: its record is created (key only) and the
        // revision noted; nothing is fetched inside `handle`.
        rx.handle(
            &send(&a, &us, &in_group(text("a", T0), key, 3), T0).await,
            T0,
        )
        .await
        .unwrap();
        let g = get_group(&us.store, &gid).await.unwrap().unwrap();
        assert_eq!((g.title.as_deref(), g.state.is_none()), (None, true));
        assert_eq!(g.master_key, key);
        assert_eq!(rx.take_revisions_seen(), vec![(gid.clone(), 3)]);
        // Drained.
        assert!(rx.take_revisions_seen().is_empty());

        // With fetched state at revision 7: lower or equal revisions are
        // not noted, a higher one is (once per conversation, the highest).
        let mut state = crate::testutil::sample_group_state();
        state.revision = 7;
        put_group(
            &us.store,
            &GroupInfo {
                title: Some("Kept".into()),
                master_key: key,
                state: Some(state.clone()),
            },
        )
        .await
        .unwrap();
        for (i, rev) in [5u32, 7].into_iter().enumerate() {
            let t = T0 + 1 + i as u64;
            rx.handle(
                &send(&a, &us, &in_group(text("b", t), key, rev), t).await,
                t,
            )
            .await
            .unwrap();
        }
        assert!(rx.take_revisions_seen().is_empty());
        for (i, rev) in [8u32, 9, 8].into_iter().enumerate() {
            let t = T0 + 10 + i as u64;
            rx.handle(
                &send(&a, &us, &in_group(text("c", t), key, rev), t).await,
                t,
            )
            .await
            .unwrap();
        }
        assert_eq!(rx.take_revisions_seen(), vec![(gid.clone(), 9)]);
        // The stored record (title, state) is untouched by receiving.
        let g = get_group(&us.store, &gid).await.unwrap().unwrap();
        assert_eq!(g.title.as_deref(), Some("Kept"));
        assert_eq!(g.state, Some(state));

        // Group changes without a body (timer updates) count too.
        let t = T0 + 20;
        rx.handle(
            &send(&a, &us, &in_group(timer_update(t, 60), key, 12), t).await,
            t,
        )
        .await
        .unwrap();
        assert_eq!(rx.take_revisions_seen(), vec![(gid, 12)]);
    });
}

#[test]
fn dropped_group_message_notes_nothing() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let key = [0x34; 32];
        let gid = group_conversation_id(&key);
        // A timer update whose timestamps do not match is dropped: no
        // record, no revision note.
        let t = T0 + 5;
        rx.handle(
            &send(&a, &us, &in_group(timer_update(t + 1, 60), key, 3), t).await,
            t,
        )
        .await
        .unwrap();
        assert!(get_group(&us.store, &gid).await.unwrap().is_none());
        assert!(rx.take_revisions_seen().is_empty());
        // A redelivered (duplicate) message notes nothing either.
        let t = T0 + 6;
        let env = send(&a, &us, &in_group(text("x", t), key, 4), t).await;
        rx.handle(&env, t).await.unwrap();
        assert_eq!(rx.take_revisions_seen(), vec![(gid.clone(), 4)]);
        rx.handle(&env, t).await.unwrap();
        assert!(rx.take_revisions_seen().is_empty());
    });
}

/// `c` (a data message) carrying `key` as its `profileKey`.
fn with_profile_key(mut c: sp::Content, key: &[u8]) -> sp::Content {
    if let Some(sp::content::Content::DataMessage(dm)) = &mut c.content {
        dm.profile_key = Some(key.to_vec());
    }
    c
}

async fn stored_profile_key(us: &Us, aci: &str) -> Option<[u8; 32]> {
    get_contact(&us.store, aci)
        .await
        .unwrap()
        .and_then(|c| c.profile_key)
}

#[test]
fn profile_key_learned_from_data_message() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut names = ContactNames::default();
        names.nickname_given = Some("Nick".into());
        put_contact(&us.store, &a.aci(), &names).await.unwrap();

        // 1:1.
        let c = with_profile_key(text("hi", T0), &[7; 32]);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        assert_eq!(added(&ev).len(), 1, "message still stored");
        let stored = get_contact(&us.store, &a.aci()).await.unwrap().unwrap();
        assert_eq!(stored.profile_key, Some([7; 32]));
        assert_eq!(stored.nickname_given.as_deref(), Some("Nick"), "names kept");

        // Group: a rotated key replaces the stored one.
        let c = with_profile_key(in_group(text("g", T0 + 1), [9; 32], 1), &[8; 32]);
        let ev = rx
            .handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(added(&ev).len(), 1);
        assert_eq!(stored_profile_key(&us, &a.aci()).await, Some([8; 32]));

        // A profile key update (no body) from a contact without a record.
        let b = peer_with(
            random_aci().service_id_string(),
            1,
            IdentityKeyPair::generate(&mut SystemRng),
        )
        .await;
        establish(&b, &us, 1).await;
        let c = with_profile_key(data(None, T0 + 2, vec![]), &[6; 32]);
        rx.handle(&send(&b, &us, &c, T0 + 2).await, T0 + 2)
            .await
            .unwrap();
        assert_eq!(stored_profile_key(&us, &b.aci()).await, Some([6; 32]));
    });
}

#[test]
fn profile_key_learned_from_sealed_sender() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let cert = certs(&us.root, &a, T0 + 1_000_000);
        let c = with_profile_key(text("sealed", T0), &[5; 32]);
        let ct = sealed(&a, &us, &cert, &c).await;
        let ty = sp::envelope::Type::UnidentifiedSender as i32;
        let ev = rx
            .handle(&envelope(None, &us, ty, ct, T0), T0)
            .await
            .unwrap();
        assert_eq!(added(&ev).len(), 1);
        assert_eq!(stored_profile_key(&us, &a.aci()).await, Some([5; 32]));
    });
}

#[test]
fn profile_key_wrong_length_ignored_message_kept() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        for (i, len) in [0usize, 16, 31, 33, 64].into_iter().enumerate() {
            let ts = T0 + i as u64;
            let c = with_profile_key(text("hi", ts), &vec![7; len]);
            let ev = rx.handle(&send(&a, &us, &c, ts).await, ts).await.unwrap();
            assert_eq!(added(&ev).len(), 1, "message kept ({len} bytes)");
            assert!(
                !ev.iter()
                    .any(|e| matches!(e, Event::DecryptionError { .. })),
                "no error ({len} bytes)"
            );
            assert!(
                get_contact(&us.store, &a.aci()).await.unwrap().is_none(),
                "nothing written ({len} bytes)"
            );
        }
        assert_eq!(us.messages(&a.aci()).await.len(), 5);

        // A stored key is not touched by a malformed one.
        let mut names = ContactNames::default();
        names.profile_key = Some([1; 32]);
        put_contact(&us.store, &a.aci(), &names).await.unwrap();
        let c = with_profile_key(text("x", T0 + 10), &[2; 31]);
        rx.handle(&send(&a, &us, &c, T0 + 10).await, T0 + 10)
            .await
            .unwrap();
        assert_eq!(stored_profile_key(&us, &a.aci()).await, Some([1; 32]));
    });
}

#[test]
fn profile_key_only_for_sender() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let bob = random_aci().service_id_string();
        let mut names = ContactNames::default();
        names.profile_key = Some([1; 32]);
        put_contact(&us.store, &bob, &names).await.unwrap();

        // From Alice, in a 1:1 and a group: only Alice's record changes.
        let c = with_profile_key(text("hi", T0), &[7; 32]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let c = with_profile_key(in_group(text("g", T0 + 1), [9; 32], 1), &[8; 32]);
        rx.handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(stored_profile_key(&us, &bob).await, Some([1; 32]));
        assert_eq!(stored_profile_key(&us, &a.aci()).await, Some([8; 32]));

        // Our own key (from our phone: a data message, and a sent transcript
        // to Bob) is never stored, for us or for the transcript's recipient.
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let c = with_profile_key(text("self", T0 + 2), &[3; 32]);
        rx.handle(&send(&ph, &us, &c, T0 + 2).await, T0 + 2)
            .await
            .unwrap();
        let c = sent_to(
            &bob,
            T0 + 3,
            with_profile_key(text("to bob", T0 + 3), &[3; 32]),
        );
        let ev = rx
            .handle(&send(&ph, &us, &c, T0 + 3).await, T0 + 3)
            .await
            .unwrap();
        assert_eq!(added(&ev).len(), 1, "transcript still stored");
        assert!(
            get_contact(&us.store, &us.aci_str())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(stored_profile_key(&us, &bob).await, Some([1; 32]));
        assert_eq!(stored_profile_key(&us, &a.aci()).await, Some([8; 32]));
    });
}

#[test]
fn unchanged_profile_key_no_write() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut names = ContactNames::default();
        names.system_given = Some("Al".into());
        names.profile_key = Some([7; 32]);
        put_contact(&us.store, &a.aci(), &names).await.unwrap();
        let pk = us.store.physical_key_for_test("contact", &a.aci());
        let raw = || async { us.backend.get(&pk).await.unwrap().unwrap() };
        let before = raw().await;

        let c = with_profile_key(text("hi", T0), &[7; 32]);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        assert_eq!(added(&ev).len(), 1);
        assert_eq!(raw().await, before, "same key: no write");

        let c = with_profile_key(text("hi", T0 + 1), &[4; 32]);
        rx.handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_ne!(raw().await, before, "new key: written");
        let stored = get_contact(&us.store, &a.aci()).await.unwrap().unwrap();
        assert_eq!(stored.profile_key, Some([4; 32]));
        assert_eq!(stored.system_given.as_deref(), Some("Al"));
    });
}

#[test]
fn profile_key_is_taken_into_zeroizing() {
    fn zeroizing(_: &zeroize::Zeroizing<Vec<u8>>) {}
    let mut dm = sp::DataMessage {
        profile_key: Some(vec![3; 32]),
        ..Default::default()
    };
    let key = take_profile_key(&mut dm).unwrap();
    zeroizing(&key);
    assert_eq!(&key[..], &[3; 32]);
    assert!(
        dm.profile_key.is_none(),
        "no plain copy left in the message"
    );
    assert!(take_profile_key(&mut dm).is_none());
}

#[test]
fn changed_profile_key_reports_the_picture() {
    // I2 (c): a contact with a stored picture sends a new profile key: the
    // picture made from the old key is no longer served, so the UI is told
    // (it drops the shown image until the new one is fetched).
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let picture_events = |ev: &[Event]| {
            ev.iter()
                .filter(|e| matches!(e, Event::PictureUpdated { conv_id } if *conv_id == a.aci()))
                .count()
        };
        // No picture record yet: a first key reports nothing.
        let c = with_profile_key(text("hi", T0), &[7; 32]);
        let ev = rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        assert_eq!(picture_events(&ev), 0);
        let mut jpeg = b"\xff\xd8\xff\xe0\0\x10JFIF".to_vec();
        jpeg.resize(100, 1);
        let record = crate::pictures::PictureRecord {
            source_tag: crate::pictures::profile_tag(&[7; 32]),
            fetched_at_secs: 1_000,
            bytes: Some(zeroize::Zeroizing::new(jpeg)),
        };
        crate::pictures::store_record(&us.store, &a.aci(), &record, 1_000)
            .await
            .unwrap();
        // The same key again: nothing changed.
        let c = with_profile_key(text("again", T0 + 1), &[7; 32]);
        let ev = rx
            .handle(&send(&a, &us, &c, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(picture_events(&ev), 0);
        // A new key, also on a profile-key-only message (no body).
        let c = with_profile_key(data(None, T0 + 2, vec![]), &[8; 32]);
        let ev = rx
            .handle(&send(&a, &us, &c, T0 + 2).await, T0 + 2)
            .await
            .unwrap();
        assert_eq!(picture_events(&ev), 1);
        let c = with_profile_key(text("new", T0 + 3), &[9; 32]);
        let ev = rx
            .handle(&send(&a, &us, &c, T0 + 3).await, T0 + 3)
            .await
            .unwrap();
        assert_eq!(picture_events(&ev), 1);
        assert_eq!(added(&ev).len(), 1, "the message is still stored");
    });
}

// ------------------------------------------------------ group sender names

fn sender_test_message(conv: &str, sender: &str, ts: u64, outgoing: bool) -> Message {
    Message {
        id: format!("{sender}.{ts}"),
        conv_id: conv.to_owned(),
        sender: sender.to_owned(),
        ts,
        body: "hi".into(),
        outgoing,
        status: if outgoing {
            MessageStatus::Sent
        } else {
            MessageStatus::Received
        },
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
        call: None,
        edit_failed: None,
    }
}

async fn named_view<B: crate::store::KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
    names: &mut MemberNames,
) -> MessageView {
    with_member_names(store, m, MessageView::from(m), names).await
}

#[test]
fn incoming_group_message_gets_sender_name() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let sender = random_aci().service_id_string();
        let mut c = ContactNames::default();
        c.profile_given = Some("Ann".into());
        put_contact(&store, &sender, &c).await.unwrap();
        let m = sender_test_message("g:00", &sender, 1, false);
        let v = named_view(&store, &m, &mut MemberNames::default()).await;
        assert_eq!(v.sender_name.as_deref(), Some("Ann"));
    });
}

#[test]
fn sender_without_contact_is_unknown_member() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let sender = random_aci().service_id_string();
        let m = sender_test_message("g:00", &sender, 1, false);
        let v = named_view(&store, &m, &mut MemberNames::default()).await;
        assert_eq!(v.sender_name.as_deref(), Some("Unknown member"));
    });
}

#[test]
fn sender_with_unreadable_contact_is_unknown_member() {
    block_on(async {
        let backend = MemoryBackend::new();
        let store = new_store(backend.clone()).await;
        let sender = random_aci().service_id_string();
        let mut c = ContactNames::default();
        c.profile_given = Some("Ann".into());
        put_contact(&store, &sender, &c).await.unwrap();
        // Damage the stored record: it no longer decrypts.
        let key = store.physical_key_for_test(NS_CONTACT, &sender);
        backend.put(&key, b"garbage").await.unwrap();
        let m = sender_test_message("g:00", &sender, 1, false);
        let v = named_view(&store, &m, &mut MemberNames::default()).await;
        assert_eq!(v.sender_name.as_deref(), Some("Unknown member"));
    });
}

#[test]
fn outgoing_and_direct_messages_get_no_sender_name() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let sender = random_aci().service_id_string();
        let mut c = ContactNames::default();
        c.profile_given = Some("Ann".into());
        put_contact(&store, &sender, &c).await.unwrap();
        let mut names = MemberNames::default();
        let out = sender_test_message("g:00", &sender, 1, true);
        assert_eq!(named_view(&store, &out, &mut names).await.sender_name, None);
        let direct = sender_test_message(&sender, &sender, 2, false);
        assert_eq!(
            named_view(&store, &direct, &mut names).await.sender_name,
            None
        );
    });
}

// ------------------------------------------------- quote and range names

fn named_contact(name: &str) -> ContactNames {
    let mut c = ContactNames::default();
    c.profile_given = Some(name.into());
    c
}

fn q_mention(start: u32, length: u32, aci: &str) -> crate::model::BodyRange {
    crate::model::BodyRange::Mention {
        start,
        length,
        aci: aci.into(),
    }
}

fn q_spoiler(start: u32, length: u32) -> crate::model::BodyRange {
    crate::model::BodyRange::Style {
        start,
        length,
        style: crate::model::Style::Spoiler,
    }
}

fn quote_of(author: &str, target_ts: u64, text: &str) -> crate::model::Quote {
    crate::model::Quote {
        target_ts,
        author: author.into(),
        text: text.into(),
        ranges: vec![],
        attachments: vec![],
        kind: crate::model::QuoteKind::Normal,
        group_id: None,
        referenced_not_found: false,
    }
}

#[test]
fn view_resolves_quote_author_and_mention_names_never_ids() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let sender = random_aci().service_id_string();
        let author = random_aci().service_id_string();
        let bob = random_aci().service_id_string();
        let carol = random_aci().service_id_string();
        let nameless = random_aci().service_id_string();
        put_contact(&store, &author, &named_contact("Ann"))
            .await
            .unwrap();
        put_contact(&store, &bob, &named_contact("Bob"))
            .await
            .unwrap();
        put_contact(&store, &carol, &named_contact("Carol"))
            .await
            .unwrap();

        let mut m = sender_test_message("g:00", &sender, 10, false);
        m.body = "hey \u{fffc} and \u{fffc} and \u{fffc}".into();
        m.ranges = vec![
            q_mention(4, 1, &bob),
            q_mention(10, 1, &nameless),
            q_mention(16, 1, "not-an-aci"),
        ];
        let mut q = quote_of(&author, 5, "quoted \u{fffc}!");
        q.ranges = vec![q_mention(7, 1, &carol), q_spoiler(0, 6)];
        m.quote = Some(q);

        let mut names = MemberNames::default();
        let v = named_view(&store, &m, &mut names).await;
        let names_of = |r: &[crate::model::RangeView]| -> Vec<Option<String>> {
            r.iter().map(|r| r.name.clone()).collect()
        };
        // The body: names by `member_name`; a malformed ACI is dropped.
        assert_eq!(
            names_of(&v.ranges),
            [Some("Bob".into()), Some("Unknown member".into())]
        );
        let qv = v.quote.as_ref().unwrap();
        assert_eq!(qv.author_name, "Ann");
        assert_eq!(qv.text, "quoted \u{fffc}!");
        // The quote's ranges, sorted: spoiler (no name), mention.
        assert_eq!(names_of(&qv.ranges), [None, Some("Carol".into())]);
        // No id anywhere in what the UI gets, except the message's own
        // (id, sender): the author, the mentioned members and the garbage.
        let json = serde_json::to_string(&v).unwrap();
        for id in [&author, &bob, &carol, &nameless] {
            assert!(!json.contains(id.as_str()), "{json}");
        }
        assert!(!json.contains("not-an-aci"), "{json}");

        // An unreadable author (no contact): "Unknown member", not the id.
        let mut m2 = sender_test_message("g:00", &sender, 11, false);
        m2.quote = Some(quote_of(&nameless, 5, "x"));
        let v2 = named_view(&store, &m2, &mut names).await;
        assert_eq!(v2.quote.unwrap().author_name, "Unknown member");
        // A malformed author string is never looked up and never shown.
        let mut m3 = sender_test_message("g:00", &sender, 12, false);
        m3.quote = Some(quote_of("garbage-author", 5, "x"));
        let v3 = named_view(&store, &m3, &mut names).await;
        assert_eq!(v3.quote.as_ref().unwrap().author_name, "Unknown member");
        assert!(!serde_json::to_string(&v3).unwrap().contains("garbage"));
    });
}

#[test]
fn view_names_follow_the_current_contact_records() {
    // An edit that changes mentions: the view's ranges follow the new body
    // and ranges only (the old ones are gone from the record).
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let sender = random_aci().service_id_string();
        let bob = random_aci().service_id_string();
        let carol = random_aci().service_id_string();
        put_contact(&store, &bob, &named_contact("Bob"))
            .await
            .unwrap();
        put_contact(&store, &carol, &named_contact("Carol"))
            .await
            .unwrap();
        let mut m = sender_test_message("g:00", &sender, 10, false);
        m.body = "\u{fffc} first".into();
        m.ranges = vec![q_mention(0, 1, &bob)];
        let v = named_view(&store, &m, &mut MemberNames::default()).await;
        assert_eq!(v.ranges[0].name.as_deref(), Some("Bob"));
        m.body = "second \u{fffc}".into();
        m.ranges = vec![q_mention(7, 1, &carol)];
        let v = named_view(&store, &m, &mut MemberNames::default()).await;
        assert_eq!(v.ranges.len(), 1);
        assert_eq!(
            (v.ranges[0].start, v.ranges[0].name.as_deref()),
            (7, Some("Carol"))
        );
    });
}

#[test]
fn quote_of_our_own_message_is_you_and_a_mention_of_us_is_our_name() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let sender = random_aci().service_id_string();
        let own = random_aci().service_id_string();
        let other = random_aci().service_id_string();
        put_contact(&store, &own, &named_contact("Silas"))
            .await
            .unwrap();
        put_contact(&store, &other, &named_contact("Ann"))
            .await
            .unwrap();
        let mut m = sender_test_message("g:00", &sender, 10, false);
        m.body = "hi \u{fffc}".into();
        m.ranges = vec![q_mention(3, 1, &own)];
        let mut q = quote_of(&own, 5, "mine \u{fffc}");
        q.ranges = vec![q_mention(5, 1, &own)];
        m.quote = Some(q);
        let mut names = MemberNames::for_account(Some(&own));
        let v = named_view(&store, &m, &mut names).await;
        let qv = v.quote.as_ref().unwrap();
        assert_eq!(qv.author_name, "You");
        // A mention of us (body and quote) is our name, as Desktop.
        assert_eq!(v.ranges[0].name.as_deref(), Some("Silas"));
        assert_eq!(qv.ranges[0].name.as_deref(), Some("Silas"));
        assert!(!serde_json::to_string(&v).unwrap().contains(&own));
        // The comparison is on the canonical ACI, not on the string.
        let mut m2 = m.clone();
        m2.quote = Some(quote_of(&own.to_uppercase(), 5, "x"));
        let v2 = named_view(&store, &m2, &mut names).await;
        assert_eq!(v2.quote.unwrap().author_name, "You");
        // Someone else is named; without an account nobody is "You".
        let mut m3 = m.clone();
        m3.quote = Some(quote_of(&other, 5, "x"));
        let v3 = named_view(&store, &m3, &mut names).await;
        assert_eq!(v3.quote.unwrap().author_name, "Ann");
        let v4 = named_view(&store, &m, &mut MemberNames::default()).await;
        assert_eq!(v4.quote.unwrap().author_name, "Silas");
    });
}

#[test]
fn a_mention_of_us_without_our_own_contact_record_is_you() {
    // Controller ruling (DIFFERS: Desktop shows our profile title, which the
    // core does not store): never "Unknown member" for ourselves.
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let sender = random_aci().service_id_string();
        let own = random_aci().service_id_string();
        let nameless = random_aci().service_id_string();
        let mut m = sender_test_message("g:00", &sender, 10, false);
        m.body = "hi \u{fffc} \u{fffc}".into();
        m.ranges = vec![q_mention(3, 1, &own), q_mention(5, 1, &nameless)];
        let mut q = quote_of(&sender, 5, "to \u{fffc}");
        q.ranges = vec![q_mention(3, 1, &own.to_uppercase())];
        m.quote = Some(q);
        let mut names = MemberNames::for_account(Some(&own));
        let v = named_view(&store, &m, &mut names).await;
        assert_eq!(v.ranges[0].name.as_deref(), Some("You"));
        assert_eq!(v.ranges[1].name.as_deref(), Some("Unknown member"));
        let qv = v.quote.as_ref().unwrap();
        assert_eq!(qv.ranges[0].name.as_deref(), Some("You"));
        assert!(!serde_json::to_string(&v).unwrap().contains(&own));
        // Without an account nobody is "You".
        let v = named_view(&store, &m, &mut MemberNames::default()).await;
        assert_eq!(v.ranges[0].name.as_deref(), Some("Unknown member"));
    });
}

fn a_reaction(reactor: &str, emoji: &str, sent_ts: u64) -> crate::model::Reaction {
    crate::model::Reaction {
        reactor: reactor.into(),
        emoji: emoji.into(),
        sent_ts,
    }
}

#[test]
fn view_names_reactors_never_ids_and_marks_mine() {
    // The record now refuses non-canonical reactors (capitals, junk), so a
    // stored list never holds them: this is a defensive test of the view,
    // which must still name nobody by id if one ever got through.
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let sender = random_aci().service_id_string();
        let own = random_aci().service_id_string();
        let ann = random_aci().service_id_string();
        let nameless = random_aci().service_id_string();
        put_contact(&store, &ann, &named_contact("Ann"))
            .await
            .unwrap();
        // Our own contact record, if any, does not rename us: "You".
        put_contact(&store, &own, &named_contact("Silas"))
            .await
            .unwrap();
        let mut m = sender_test_message("g:00", &sender, 10, false);
        m.reactions = vec![
            a_reaction(&ann, "\u{1F44D}", 100),
            // Our id in capitals is still us (canonical comparison).
            a_reaction(&own.to_uppercase(), "\u{1F44D}\u{1F3FD}", 300),
            a_reaction(&nameless, "\u{2764}\u{FE0F}", 200),
            a_reaction("not-an-aci", "\u{1F602}", 50),
        ];
        let mut names = MemberNames::for_account(Some(&own));
        let v = named_view(&store, &m, &mut names).await;
        let r = v.reactions.as_ref().unwrap();
        // One chip for both thumbs (skin tones merged), ours shown and
        // marked; then the heart, then the laugh.
        let chips: Vec<(&str, u32, bool)> = r
            .chips
            .iter()
            .map(|c| (c.emoji.as_str(), c.count, c.mine))
            .collect();
        assert_eq!(
            chips,
            vec![
                ("\u{1F44D}\u{1F3FD}", 2, true),
                ("\u{2764}\u{FE0F}", 1, false),
                ("\u{1F602}", 1, false)
            ]
        );
        let by: Vec<(&str, &str)> =
            r.by.iter()
                .map(|b| (b.name.as_str(), b.emoji.as_str()))
                .collect();
        assert_eq!(
            by,
            vec![
                ("You", "\u{1F44D}\u{1F3FD}"),
                ("Unknown member", "\u{2764}\u{FE0F}"),
                ("Ann", "\u{1F44D}"),
                ("Unknown member", "\u{1F602}"),
            ]
        );
        // The chip name is for one other person only: "Unknown member" for a
        // reactor without a name; none for ours or a chip of two.
        assert_eq!(
            r.chips
                .iter()
                .map(|c| c.name.as_deref())
                .collect::<Vec<_>>(),
            vec![None, Some("Unknown member"), Some("Unknown member")]
        );
        assert_eq!(
            r.by.iter().map(|b| b.group).collect::<Vec<_>>(),
            vec![0, 1, 0, 2]
        );
        assert_eq!(
            r.tabs,
            vec![1, 0, 2],
            "heart, thumbs, laugh: the viewer's order"
        );
        // No id anywhere in what the UI gets.
        let json = serde_json::to_string(&v).unwrap();
        for id in [&ann, &own, &own.to_uppercase(), &nameless] {
            assert!(!json.contains(id.as_str()), "an id in the view");
        }
        assert!(!json.contains("not-an-aci"));
        // Without an account nobody is "You": we are named by our record.
        let v = named_view(&store, &m, &mut MemberNames::default()).await;
        let by = &v.reactions.as_ref().unwrap().by;
        assert_eq!(by[0].name, "Silas");
        assert!(v.reactions.as_ref().unwrap().chips.iter().all(|c| !c.mine));
        // A tombstone shows none.
        let mut t = m.clone();
        t.reactions.clear();
        t.deleted = true;
        t.body.clear();
        assert!(named_view(&store, &t, &mut names).await.reactions.is_none());
    });
}

#[test]
fn mentions_in_a_direct_chat_are_named() {
    // Desktop drops them there (a bare U+FFFC); signal-web shows @Name.
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let peer = random_aci().service_id_string();
        let bob = random_aci().service_id_string();
        put_contact(&store, &bob, &named_contact("Bob"))
            .await
            .unwrap();
        let mut m = sender_test_message(&peer, &peer, 10, false);
        m.body = "\u{fffc}!".into();
        m.ranges = vec![q_mention(0, 1, &bob)];
        let v = named_view(&store, &m, &mut MemberNames::default()).await;
        assert_eq!(v.ranges.len(), 1);
        assert_eq!(v.ranges[0].name.as_deref(), Some("Bob"));
    });
}

#[test]
fn private_reply_view_finds_the_original_in_its_group_without_a_jump() {
    use crate::model::QuoteState;
    use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let me = random_aci().service_id_string();
        let author = random_aci().service_id_string();
        let master = [7u8; 32];
        let gid: [u8; 32] = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master))
            .get_group_identifier();
        let group_conv = crate::receive::group_conversation_id(&master);
        let reply = |gid: Option<[u8; 32]>, ts: u64| {
            let mut m = sender_test_message(&me, &me, 100, false);
            let mut q = quote_of(&author, ts, "from the group");
            q.group_id = gid;
            m.quote = Some(q);
            m
        };
        let result = |v: MessageView| {
            let q = v.quote.unwrap();
            (q.state, q.target_id, q.group_name, q.group_missing)
        };
        let view = |m: Message| {
            let store = &store;
            async move { named_view(store, &m, &mut MemberNames::default()).await }
        };
        // The group is unknown: "Unknown group", original not found.
        let v = view(reply(Some(gid), 50)).await;
        assert_eq!(result(v), (QuoteState::NotFound, None, None, true));
        // Known group, original not stored: not found, with the title.
        put_group(
            &store,
            &GroupInfo {
                title: Some("Book club".into()),
                master_key: master,
                state: None,
            },
        )
        .await
        .unwrap();
        let group = || Some("Book club".to_owned());
        let v = view(reply(Some(gid), 50)).await;
        assert_eq!(result(v), (QuoteState::NotFound, None, group(), false));
        // The original is stored in that group: found, but no jump target.
        let original = sender_test_message(&group_conv, &author, 50, false);
        store_with_index(&store, &original).await;
        let v = view(reply(Some(gid), 50)).await;
        assert_eq!(result(v), (QuoteState::Normal, None, group(), false));
        // In another conversation: not found. A deleted original: deleted.
        let elsewhere = sender_test_message("g:ff", &author, 60, false);
        store_with_index(&store, &elsewhere).await;
        let v = view(reply(Some(gid), 60)).await;
        assert_eq!(result(v), (QuoteState::NotFound, None, group(), false));
        let mut gone = sender_test_message(&group_conv, &author, 70, false);
        gone.body.clear();
        gone.deleted = true;
        store_with_index(&store, &gone).await;
        let v = view(reply(Some(gid), 70)).await;
        assert_eq!(result(v), (QuoteState::Deleted, None, group(), false));
        // Without a group id the group conversation is not searched.
        let v = view(reply(None, 50)).await;
        assert_eq!(result(v), (QuoteState::NotFound, None, None, false));
        // No id of the group or the author in the JSON.
        let json = serde_json::to_string(&view(reply(Some(gid), 50)).await).unwrap();
        assert!(
            !json.contains(&group_conv) && !json.contains(&author),
            "{json}"
        );
    });
}

fn group_identifier_of(master: &[u8; 32]) -> [u8; 32] {
    use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*master)).get_group_identifier()
}

fn index_key(gid: &[u8; 32]) -> String {
    gid.iter().map(|b| format!("{b:02x}")).collect()
}

async fn put_titled_group<B: crate::store::KvBackend + Clone>(
    store: &EncryptedStore<B>,
    master: [u8; 32],
    title: &str,
) {
    put_group(
        store,
        &GroupInfo {
            title: Some(title.into()),
            master_key: master,
            state: None,
        },
    )
    .await
    .unwrap();
}

fn private_reply_in(conv: &str, author: &str, gid: [u8; 32], ts: u64) -> Message {
    let mut m = sender_test_message(conv, conv, 100 + ts, false);
    let mut q = quote_of(author, ts, "from the group");
    q.group_id = Some(gid);
    m.quote = Some(q);
    m
}

#[test]
fn group_index_is_written_with_the_group_and_removed_with_it() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let master = [3u8; 32];
        let gid = group_identifier_of(&master);
        let conv = crate::receive::group_conversation_id(&master);
        put_titled_group(&store, master, "Club").await;
        let stored: Option<String> = store
            .get(crate::receive::NS_GROUPIDX, &index_key(&gid))
            .await
            .unwrap();
        assert_eq!(stored.as_deref(), Some(conv.as_str()));
        // Deleting the group removes the record and its index entry.
        crate::receive::delete_group(&store, &conv).await.unwrap();
        assert!(get_group(&store, &conv).await.unwrap().is_none());
        let stored: Option<String> = store
            .get(crate::receive::NS_GROUPIDX, &index_key(&gid))
            .await
            .unwrap();
        assert_eq!(stored, None);
        // Deleting an unknown group is not an error.
        crate::receive::delete_group(&store, "g:00").await.unwrap();
    });
}

#[test]
fn private_replies_read_one_index_entry_per_group_and_never_scan() {
    block_on(async {
        let backend = CountReads::default();
        let store = EncryptedStore::create_with(backend.clone(), "pw", TEST_PARAMS)
            .await
            .unwrap();
        let author = random_aci().service_id_string();
        let me = random_aci().service_id_string();
        let masters: Vec<[u8; 32]> = (1..=3u8).map(|i| [i; 32]).collect();
        for (i, m) in masters.iter().enumerate() {
            put_titled_group(&store, *m, &format!("Group {i}")).await;
        }
        // Groups stored before the index existed: no entries, then the
        // backfill (one scan) writes them.
        for m in &masters {
            let k = index_key(&group_identifier_of(m));
            store.delete(crate::receive::NS_GROUPIDX, &k).await.unwrap();
        }
        crate::receive::backfill_group_index(&store).await.unwrap();
        assert_eq!(backend.scans.get(), 1, "the backfill is one scan");
        let keys: Vec<Vec<u8>> = masters
            .iter()
            .map(|m| {
                let k = index_key(&group_identifier_of(m));
                store.physical_key_for_test(crate::receive::NS_GROUPIDX, &k)
            })
            .collect();
        backend.reads.borrow_mut().clear();
        backend.scans.set(0);
        // A page: 9 private replies over 3 groups, one cache.
        let mut names = MemberNames::default();
        for n in 0..9u64 {
            let g = (n % 3) as usize;
            let m = private_reply_in(&me, &author, group_identifier_of(&masters[g]), 10 + n);
            let v = named_view(&store, &m, &mut names).await;
            let q = v.quote.unwrap();
            assert_eq!(q.group_name, Some(format!("Group {g}")));
            assert!(!q.group_missing);
        }
        for k in &keys {
            let n = backend.reads.borrow().iter().filter(|r| *r == k).count();
            assert_eq!(n, 1, "one index read per distinct group");
        }
        assert_eq!(backend.scans.get(), 0, "no scan after the backfill");
    });
}

#[test]
fn a_damaged_group_record_does_not_break_other_lookups() {
    block_on(async {
        let backend = MemoryBackend::new();
        let store = new_store(backend.clone()).await;
        let author = random_aci().service_id_string();
        let me = random_aci().service_id_string();
        let (good, bad) = ([1u8; 32], [2u8; 32]);
        put_titled_group(&store, good, "Good").await;
        put_titled_group(&store, bad, "Bad").await;
        for m in [good, bad] {
            let k = index_key(&group_identifier_of(&m));
            store.delete(crate::receive::NS_GROUPIDX, &k).await.unwrap();
        }
        let bad_conv = crate::receive::group_conversation_id(&bad);
        let key = store.physical_key_for_test(NS_GROUP, &bad_conv);
        backend.put(&key, b"garbage").await.unwrap();
        crate::receive::backfill_group_index(&store).await.unwrap();
        let mut names = MemberNames::default();
        let m = private_reply_in(&me, &author, group_identifier_of(&good), 5);
        let q = named_view(&store, &m, &mut names).await.quote.unwrap();
        assert_eq!(q.group_name.as_deref(), Some("Good"));
        // The damaged one is unresolved (group missing), not an error.
        let m = private_reply_in(&me, &author, group_identifier_of(&bad), 6);
        let q = named_view(&store, &m, &mut names).await.quote.unwrap();
        assert!(q.group_missing && q.group_name.is_none());
    });
}

#[test]
fn a_dangling_group_index_entry_is_group_missing_and_an_untitled_group_is_unknown() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let author = random_aci().service_id_string();
        let me = random_aci().service_id_string();
        // An entry whose group record is gone: group missing.
        let gone = [7u8; 32];
        put_titled_group(&store, gone, "Gone").await;
        store
            .delete(NS_GROUP, &crate::receive::group_conversation_id(&gone))
            .await
            .unwrap();
        let mut names = MemberNames::default();
        let m = private_reply_in(&me, &author, group_identifier_of(&gone), 5);
        let q = named_view(&store, &m, &mut names).await.quote.unwrap();
        assert!(q.group_missing && q.group_name.is_none(), "{q:?}");
        // A stored group without a title: "Unknown group", never an id.
        let untitled = [8u8; 32];
        put_group(
            &store,
            &GroupInfo {
                title: None,
                master_key: untitled,
                state: None,
            },
        )
        .await
        .unwrap();
        let conv = crate::receive::group_conversation_id(&untitled);
        let m = private_reply_in(&me, &author, group_identifier_of(&untitled), 6);
        let v = named_view(&store, &m, &mut names).await;
        let q = v.quote.as_ref().unwrap();
        assert_eq!(q.group_name.as_deref(), Some("Unknown group"));
        assert!(!q.group_missing);
        let json = serde_json::to_string(&v).unwrap();
        assert!(!json.contains(&conv[2..10]), "{json}");
    });
}

#[test]
fn ensure_group_index_backfills_once_under_the_locks() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let master = [9u8; 32];
        put_titled_group(&us.store, master, "Old").await;
        let k = index_key(&group_identifier_of(&master));
        // An old vault: the group without its entry, no marker.
        us.store
            .delete(crate::receive::NS_GROUPIDX, &k)
            .await
            .unwrap();
        rx.ensure_group_index().await.unwrap();
        let conv = crate::receive::group_conversation_id(&master);
        let stored: Option<String> = us.store.get(crate::receive::NS_GROUPIDX, &k).await.unwrap();
        assert_eq!(stored, Some(conv));
        let marker: Option<()> = us
            .store
            .get(crate::client::NS, crate::receive::K_GROUPIDX_MARKER)
            .await
            .unwrap();
        assert!(marker.is_some(), "the persisted marker");
        // Durable: committed (the memory backend keeps what was flushed).
        // A second call (and a new session, below) writes nothing, even if
        // the entry is gone again.
        us.store
            .delete(crate::receive::NS_GROUPIDX, &k)
            .await
            .unwrap();
        rx.ensure_group_index().await.unwrap();
        let stored: Option<String> = us.store.get(crate::receive::NS_GROUPIDX, &k).await.unwrap();
        assert_eq!(stored, None);
    });
}

/// Final review M3: a response recorded under a stored legacy group's
/// identifier (`gid:`, no `groupidx` entry yet) moves to the group when the
/// backfill writes the entry.
#[test]
fn the_group_index_backfill_adopts_a_pending_record() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let master = [0x5bu8; 32];
        put_titled_group(&us.store, master, "Old").await;
        let gid = index_key(&group_identifier_of(&master));
        us.store
            .delete(crate::receive::NS_GROUPIDX, &gid)
            .await
            .unwrap();
        let pending = crate::accept::Acceptance {
            response: Some(crate::accept::MrrType::Accept),
            live: true,
            ..Default::default()
        };
        crate::accept::put_acceptance(&us.store, &format!("gid:{gid}"), &pending)
            .await
            .unwrap();
        rx.ensure_group_index().await.unwrap();
        let conv = crate::receive::group_conversation_id(&master);
        let got = crate::accept::get_acceptance(&us.store, &conv)
            .await
            .unwrap();
        assert_eq!(got, Some(pending), "adopted");
        assert!(
            crate::accept::get_acceptance(&us.store, &format!("gid:{gid}"))
                .await
                .unwrap()
                .is_none()
        );
    });
}

/// Final re-review N2: on a cold vault cache the backfill's adoption reads
/// nothing one by one (under the persist lock): the pending records, then
/// the groups' own records of those that have one, in one round each.
#[test]
fn the_group_index_backfill_adopts_without_single_round_trips() {
    use crate::backup::import::tests::Staged;
    block_on(async {
        let backend = Staged::default();
        let store = EncryptedStore::create_with(backend.clone(), "pw", TEST_PARAMS)
            .await
            .unwrap();
        let live = crate::accept::Acceptance {
            response: Some(crate::accept::MrrType::Accept),
            live: true,
            ..Default::default()
        };
        for n in 0..5u8 {
            let master = [0x60 + n; 32];
            put_titled_group(&store, master, "Old").await;
            let gid = index_key(&group_identifier_of(&master));
            store
                .delete(crate::receive::NS_GROUPIDX, &gid)
                .await
                .unwrap();
            let conv = crate::receive::group_conversation_id(&master);
            // Every group has its own record; the odd ones a pending one too.
            crate::accept::put_acceptance(&store, &conv, &Default::default())
                .await
                .unwrap();
            if n % 2 == 1 {
                crate::accept::put_acceptance(&store, &format!("gid:{gid}"), &live)
                    .await
                    .unwrap();
            }
        }
        store.flush().await.unwrap();
        *backend.cache.borrow_mut() = Some(Default::default());
        backfill_group_index(&store).await.unwrap();
        assert_eq!(backend.rpcs.get(), 0, "no single round trip");
        assert_eq!(backend.prefetch_rounds.get(), 2);
        for n in [1u8, 3] {
            let conv = crate::receive::group_conversation_id(&[0x60 + n; 32]);
            let got = crate::accept::get_acceptance(&store, &conv).await.unwrap();
            assert_eq!(got.as_ref(), Some(&live), "adopted");
        }
    });
}

#[test]
fn the_group_index_marker_prevents_a_second_scan_in_a_new_session() {
    block_on(async {
        let backend = CountReads::default();
        let store = Rc::new(
            EncryptedStore::create_with(backend.clone(), "pw", TEST_PARAMS)
                .await
                .unwrap(),
        );
        let identity = IdentityKeyPair::generate(&mut SystemRng);
        let aci = random_aci();
        let session = |store: Rc<EncryptedStore<CountReads>>| {
            let stores = ProtocolStores::new(store.clone(), IdentityScope::Aci, identity, 1234);
            Receiver::new(store, aci, OUR_DEVICE, stores, None).unwrap()
        };
        put_titled_group(&store, [4u8; 32], "Club").await;
        let rx = session(store.clone());
        backend.scans.set(0);
        rx.ensure_group_index().await.unwrap();
        assert_eq!(backend.scans.get(), 1, "one scan of the group records");
        // The next session (unlock) finds the marker: no scan.
        let rx = session(store.clone());
        backend.scans.set(0);
        rx.ensure_group_index().await.unwrap();
        assert_eq!(backend.scans.get(), 0, "the marker prevents a second scan");
    });
}

#[test]
fn ensure_group_index_refuses_a_wiped_store() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        rx.wipe().await.unwrap();
        assert!(rx.ensure_group_index().await.is_err());
    });
}

#[test]
fn group_id_is_honoured_only_in_a_direct_conversation() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let author = random_aci().service_id_string();
        let master = [4u8; 32];
        let gid = group_identifier_of(&master);
        let conv = crate::receive::group_conversation_id(&master);
        put_titled_group(&store, master, "Club").await;
        store_with_index(&store, &sender_test_message(&conv, &author, 50, false)).await;
        // In a direct chat the original is found...
        let direct = private_reply_in(&random_aci().service_id_string(), &author, gid, 50);
        let q = named_view(&store, &direct, &mut MemberNames::default())
            .await
            .quote
            .unwrap();
        assert_eq!(q.state, crate::model::QuoteState::Normal);
        // ...in a group conversation the quote is simply not found.
        let in_group = private_reply_in("g:ff", &author, gid, 50);
        let q = named_view(&store, &in_group, &mut MemberNames::default())
            .await
            .quote
            .unwrap();
        assert_eq!(q.state, crate::model::QuoteState::NotFound);
        assert_eq!(
            (q.group_name, q.group_missing, q.target_id),
            (None, false, None)
        );
    });
}

/// Stores `m` and its `msgidx` entry, as receiving does.
async fn store_with_index<B: crate::store::KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) {
    put_message(store, m).await.unwrap();
    store
        .put(NS_MSGIDX, &m.id, &m.conv_id.to_string())
        .await
        .unwrap();
}

#[test]
fn quote_view_target_only_when_stored_in_same_conversation() {
    // By reads, and from a page's listing of the conversation (finding 2):
    // the same answers.
    quote_view_target_case(false);
    quote_view_target_case(true);
}

/// `MemberNames` for one view of conversation `conv`: plain (reads), or
/// with the listing of the conversation as a page has it.
async fn page_names<B: crate::store::KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
    listed: bool,
) -> MemberNames {
    let names = MemberNames::default();
    if !listed {
        return names;
    }
    let all = crate::receive::list_messages(store, conv).await.unwrap();
    names.with_conversation(conv, &all)
}

fn quote_view_target_case(listed: bool) {
    use crate::model::QuoteState;
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let me = random_aci().service_id_string();
        let author = random_aci().service_id_string();
        let conv = "g:00";
        let view_of = |target_ts: u64| {
            let mut q = sender_test_message(conv, &me, 100, false);
            q.quote = Some(quote_of(&author, target_ts, "text"));
            q
        };
        let state_of = |v: MessageView| {
            let q = v.quote.unwrap();
            (q.state, q.target_id)
        };

        // Not stored: not found, nothing to jump to.
        let m = view_of(50);
        let v = named_view(&store, &m, &mut page_names(&store, conv, listed).await).await;
        assert_eq!(state_of(v), (QuoteState::NotFound, None));

        // Stored in this conversation: found, with its id.
        let original = sender_test_message(conv, &author, 50, false);
        store_with_index(&store, &original).await;
        let v = named_view(&store, &m, &mut page_names(&store, conv, listed).await).await;
        assert_eq!(state_of(v), (QuoteState::Normal, Some(original.id.clone())));

        // A different author with the same timestamp is another message.
        let other = view_of(51);
        let v = named_view(&store, &other, &mut page_names(&store, conv, listed).await).await;
        assert_eq!(state_of(v), (QuoteState::NotFound, None));

        // Stored, but in another conversation: not found.
        let elsewhere = sender_test_message("g:ff", &author, 60, false);
        store_with_index(&store, &elsewhere).await;
        let v = named_view(
            &store,
            &view_of(60),
            &mut page_names(&store, conv, listed).await,
        )
        .await;
        assert_eq!(state_of(v), (QuoteState::NotFound, None));

        // Deleted for everyone: the deleted state, no target.
        let mut gone = sender_test_message(conv, &author, 70, false);
        gone.body.clear();
        gone.deleted = true;
        store_with_index(&store, &gone).await;
        let v = named_view(
            &store,
            &view_of(70),
            &mut page_names(&store, conv, listed).await,
        )
        .await;
        assert_eq!(state_of(v), (QuoteState::Deleted, None));

        // An edit's timestamp finds the edited message (`editidx`).
        let mut edited = sender_test_message(conv, &author, 80, false);
        edited.revisions = vec![crate::model::Revision {
            ts: 80,
            body: "old".into(),
            attachments: vec![],
            ranges: vec![],
        }];
        edited.edited_at = Some(85);
        store_with_index(&store, &edited).await;
        store
            .put(NS_EDITIDX, &format!("{author}.85"), &edited.id)
            .await
            .unwrap();
        let v = named_view(
            &store,
            &view_of(85),
            &mut page_names(&store, conv, listed).await,
        )
        .await;
        assert_eq!(state_of(v), (QuoteState::Normal, Some(edited.id.clone())));
        let v = named_view(
            &store,
            &view_of(80),
            &mut page_names(&store, conv, listed).await,
        )
        .await;
        assert_eq!(state_of(v), (QuoteState::Normal, Some(edited.id.clone())));

        // An `editidx` entry that points into another conversation: not found.
        store
            .put(NS_EDITIDX, &format!("{author}.61"), &elsewhere.id)
            .await
            .unwrap();
        let v = named_view(
            &store,
            &view_of(61),
            &mut page_names(&store, conv, listed).await,
        )
        .await;
        assert_eq!(state_of(v), (QuoteState::NotFound, None));

        // A quote of the message itself has no target.
        let mut me_q = sender_test_message(conv, &author, 90, false);
        me_q.quote = Some(quote_of(&author, 90, "self"));
        store_with_index(&store, &me_q).await;
        let v = named_view(&store, &me_q, &mut page_names(&store, conv, listed).await).await;
        assert_eq!(state_of(v), (QuoteState::NotFound, None));

        // A tombstone has no quote view at all.
        let mut t = view_of(50);
        t.deleted = true;
        t.body.clear();
        let v = named_view(&store, &t, &mut page_names(&store, conv, listed).await).await;
        assert!(v.quote.is_none() && v.ranges.is_empty());
    });
}

/// Counts the reads of one physical key.
#[derive(Clone, Default)]
struct CountReads {
    inner: MemoryBackend,
    reads: Rc<RefCell<Vec<Vec<u8>>>>,
    /// How many prefix scans ran.
    scans: Rc<Cell<usize>>,
}

#[async_trait::async_trait(?Send)]
impl crate::store::KvBackend for CountReads {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.reads.borrow_mut().push(k.to_vec());
        self.inner.get(k).await
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        self.inner.put(k, v).await
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        self.inner.put_if_absent(k, v).await
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.inner.delete(k).await
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.scans.set(self.scans.get() + 1);
        self.inner.scan_prefix(p).await
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.inner.clear().await
    }
}

#[test]
fn member_names_cache_reads_each_sender_once() {
    block_on(async {
        let backend = CountReads::default();
        let store = EncryptedStore::create_with(backend.clone(), "pw", TEST_PARAMS)
            .await
            .unwrap();
        let senders: Vec<String> = (0..3).map(|_| random_aci().service_id_string()).collect();
        for (i, s) in senders.iter().enumerate() {
            let mut c = ContactNames::default();
            c.profile_given = Some(format!("Name{i}"));
            put_contact(&store, s, &c).await.unwrap();
        }
        let keys: Vec<Vec<u8>> = senders
            .iter()
            .map(|s| store.physical_key_for_test(NS_CONTACT, s))
            .collect();
        backend.reads.borrow_mut().clear();
        let mut names = MemberNames::default();
        for ts in 0..10u64 {
            for (i, s) in senders.iter().enumerate() {
                let m = sender_test_message("g:00", s, ts, false);
                let v = named_view(&store, &m, &mut names).await;
                assert_eq!(v.sender_name, Some(format!("Name{i}")));
            }
        }
        let contact_reads = backend
            .reads
            .borrow()
            .iter()
            .filter(|k| keys.contains(k))
            .count();
        assert_eq!(contact_reads, 3);
    });
}

// ---- Receiving edits (signal-facts section 3) ----

const DAY: u64 = 86_400_000;

fn edit_message(target: u64, body: &str, edit_ts: u64) -> sp::EditMessage {
    sp::EditMessage {
        target_sent_timestamp: Some(target),
        data_message: Some(sp::DataMessage {
            body: Some(body.into()),
            timestamp: Some(edit_ts),
            ..Default::default()
        }),
    }
}

fn edit_content(em: sp::EditMessage) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::EditMessage(em)),
        ..Default::default()
    }
}

/// A live edit: the envelope's client timestamp is the edit's.
fn edit_of(target: u64, body: &str, edit_ts: u64) -> sp::Content {
    edit_content(edit_message(target, body, edit_ts))
}

fn edit_in(mut em: sp::EditMessage, key: [u8; 32]) -> sp::EditMessage {
    if let Some(dm) = em.data_message.as_mut() {
        dm.group_v2 = Some(sp::GroupContextV2 {
            master_key: Some(key.to_vec()),
            revision: Some(1),
            group_change: None,
        });
    }
    em
}

/// Our phone's transcript of an edit it sent to `dest`.
fn sync_edit(dest: &str, em: sp::EditMessage, start: Option<u64>) -> sp::Content {
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
            destination_service_id: Some(dest.into()),
            timestamp: em.data_message.as_ref().and_then(|d| d.timestamp),
            expiration_start_timestamp: start,
            edit_message: Some(em),
            ..Default::default()
        })),
        ..Default::default()
    })
}

fn sync_text(dest: &str, body: &str, ts: u64, timer_s: Option<u32>) -> sp::Content {
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
            destination_service_id: Some(dest.into()),
            timestamp: Some(ts),
            message: Some(sp::DataMessage {
                body: Some(body.into()),
                timestamp: Some(ts),
                expire_timer: timer_s,
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    })
}

/// `send` with the envelope's server timestamp replaced.
async fn send_server(
    p: &Peer,
    us: &Us,
    content: &sp::Content,
    ts: u64,
    server: Option<u64>,
) -> Vec<u8> {
    let bytes = send(p, us, content, ts).await;
    let mut env = sp::Envelope::decode(&bytes[..]).unwrap();
    env.server_timestamp = server;
    env.encode_to_vec()
}

async fn stored(us: &Us, conv: &str, author: &str, ts: u64) -> Message {
    get_message(&us.store, conv, &format!("{author}.{ts}"))
        .await
        .unwrap()
        .unwrap()
}

/// Alice's text `body` at `ts` arrives.
async fn alice_says(rx: &Receiver<MemoryBackend>, us: &Us, a: &Peer, body: &str, ts: u64) {
    rx.handle(&send(a, us, &text(body, ts), ts).await, ts)
        .await
        .unwrap();
}

#[test]
fn edit_replaces_body_and_keeps_id_and_ts() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;

        let e1 = T0 + 1_000;
        let ev = rx
            .handle(
                &send(&a, &us, &edit_of(T0, "hello world", e1), e1).await,
                e1,
            )
            .await
            .unwrap();
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert!(added(&ev).is_empty());
        assert_eq!(up[0].body, "hello world");
        assert!(up[0].edited);
        assert_eq!(up[0].id, format!("{}.{T0}", a.aci()));
        assert_eq!(up[0].ts, T0);

        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.body, "hello world");
        assert_eq!(m.ts, T0);
        assert_eq!(m.edited_at, Some(e1));
        assert_eq!(
            m.revisions,
            vec![crate::model::Revision {
                ts: T0,
                body: "hello".into(),
                attachments: vec![],
                ranges: vec![],
            }]
        );
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
        // An edit is not a new unread message.
        assert_eq!(us.conversation(&a.aci()).await.unwrap().unread, 1);
        assert_eq!(us.conversation(&a.aci()).await.unwrap().last_ts, T0);

        // A chained edit names the previous version's timestamp.
        let e2 = T0 + 2_000;
        let ev = rx
            .handle(&send(&a, &us, &edit_of(e1, "third", e2), e2).await, e2)
            .await
            .unwrap();
        assert_eq!(updated(&ev)[0].body, "third");
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.edited_at, Some(e2));
        assert_eq!(
            m.revisions
                .iter()
                .map(|r| (r.ts, r.body.as_str()))
                .collect::<Vec<_>>(),
            vec![(T0, "hello"), (e1, "hello world")]
        );

        // An edit naming the original again (a stale version) is ignored.
        let e3 = T0 + 3_000;
        let ev = rx
            .handle(&send(&a, &us, &edit_of(T0, "stale", e3), e3).await, e3)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.body, "third");
        assert_eq!(rx.held_edit_count(), 0, "a stale version is not held");
    });
}

#[test]
fn edit_from_other_sender_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        let key = [4u8; 32];
        let gid = group_conversation_id(&key);
        let mut hi = text("from alice", T0);
        if let Some(sp::content::Content::DataMessage(dm)) = &mut hi.content {
            dm.group_v2 = Some(sp::GroupContextV2 {
                master_key: Some(key.to_vec()),
                revision: Some(1),
                group_change: None,
            });
        }
        rx.handle(&send(&a, &us, &hi, T0).await, T0).await.unwrap();

        // Bob edits Alice's message (same group, Alice's timestamp).
        let e = T0 + 1_000;
        let em = edit_in(edit_message(T0, "hacked", e), key);
        let ev = rx
            .handle(&send(&b, &us, &edit_content(em), e).await, e)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        let m = stored(&us, &gid, &a.aci(), T0).await;
        assert_eq!((m.body.as_str(), m.edited_at), ("from alice", None));
        assert!(m.revisions.is_empty());

        // Alice "edits" our own outgoing message (1:1): no match either.
        let ph = phone(&us).await;
        establish(&ph, &us, 2).await;
        let c = sync_text(&a.aci(), "mine", T0 + 5, None);
        rx.handle(&send(&ph, &us, &c, T0 + 5).await, T0 + 5)
            .await
            .unwrap();
        let e = T0 + 2_000;
        // Alice names our message's timestamp: her own id does not exist.
        let ev = rx
            .handle(&send(&a, &us, &edit_of(T0 + 5, "forged", e), e).await, e)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        let m = stored(&us, &a.aci(), &us.aci_str(), T0 + 5).await;
        assert_eq!((m.body.as_str(), m.edited_at), ("mine", None));
    });
}

#[test]
fn edit_in_other_conversation_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "direct", T0).await;
        let e = T0 + 1_000;
        let em = edit_in(edit_message(T0, "moved", e), [6u8; 32]);
        let ev = rx
            .handle(&send(&a, &us, &edit_content(em), e).await, e)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!((m.body.as_str(), m.edited_at), ("direct", None));
        assert_eq!(
            rx.held_edit_count(),
            0,
            "an existing target is not waited for"
        );
    });
}

#[test]
fn edit_past_limit_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "v0", T0).await;
        let mut prev = T0;
        for i in 1..=crate::model::MAX_REVISIONS as u64 {
            let e = T0 + i * 1_000;
            let body = format!("v{i}");
            let ev = rx
                .handle(&send(&a, &us, &edit_of(prev, &body, e), e).await, e)
                .await
                .unwrap();
            assert_eq!(updated(&ev).len(), 1, "edit {i}");
            prev = e;
        }
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.revisions.len(), crate::model::MAX_REVISIONS);
        assert_eq!(m.body, "v10");
        // The 11th edit.
        let e = T0 + 11_000;
        let ev = rx
            .handle(&send(&a, &us, &edit_of(prev, "v11", e), e).await, e)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.revisions.len(), crate::model::MAX_REVISIONS);
        assert_eq!((m.body.as_str(), m.edited_at), ("v10", Some(prev)));
    });
}

#[test]
fn edit_outside_window_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // Target's server time is T0 + 5.
        alice_says(&rx, &us, &a, "old", T0).await;

        // Just outside 48 h of the target's server time.
        let e = T0 + 1_000;
        let late = T0 + 5 + 2 * DAY + 1;
        let c = edit_of(T0, "too late", e);
        let ev = rx
            .handle(&send_server(&a, &us, &c, e, Some(late)).await, late)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.body, "old");

        // No server timestamp in the envelope: the received time is used,
        // the check is never skipped.
        let e = T0 + 2_000;
        let c = edit_of(T0, "no server ts", e);
        let ev = rx
            .handle(&send_server(&a, &us, &c, e, None).await, late)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.body, "old");

        // Exactly 48 h is inside the window.
        let e = T0 + 3_000;
        let edge = T0 + 5 + 2 * DAY;
        let c = edit_of(T0, "on time", e);
        let ev = rx
            .handle(&send_server(&a, &us, &c, e, Some(edge)).await, edge)
            .await
            .unwrap();
        assert_eq!(updated(&ev).len(), 1);
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.body, "on time");
    });
}

#[test]
fn note_to_self_edit_ignores_the_window() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let me = us.aci_str();
        let c = sync_text(&me, "note", T0, None);
        rx.handle(&send(&ph, &us, &c, T0).await, T0).await.unwrap();
        let e = T0 + 10 * DAY;
        let c = sync_edit(&me, edit_message(T0, "note 2", e), None);
        let ev = rx.handle(&send(&ph, &us, &c, e).await, e).await.unwrap();
        assert_eq!(updated(&ev).len(), 1, "{ev:?}");
        assert_eq!(stored(&us, &me, &me, T0).await.body, "note 2");
    });
}

#[test]
fn edit_of_deleted_message_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "bye", T0).await;
        let mut m = stored(&us, &a.aci(), &a.aci(), T0).await;
        m.body.clear();
        m.deleted = true;
        put_message(&us.store, &m).await.unwrap();

        let e = T0 + 1_000;
        let ev = rx
            .handle(&send(&a, &us, &edit_of(T0, "back", e), e).await, e)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(m.deleted && m.body.is_empty() && m.revisions.is_empty());
        assert_eq!(m.edited_at, None);
    });
}

#[test]
fn sync_transcript_edit_of_own_message_applies() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let bob = random_aci().service_id_string();
        let me = us.aci_str();
        let c = sync_text(&bob, "typo", T0, None);
        rx.handle(&send(&ph, &us, &c, T0).await, T0).await.unwrap();

        let e = T0 + 1_000;
        let c = sync_edit(&bob, edit_message(T0, "fixed", e), None);
        let ev = rx.handle(&send(&ph, &us, &c, e).await, e).await.unwrap();
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert_eq!((up[0].body.as_str(), up[0].edited), ("fixed", true));
        let m = stored(&us, &bob, &me, T0).await;
        assert_eq!((m.body.as_str(), m.edited_at), ("fixed", Some(e)));
        assert_eq!(m.revisions.len(), 1);
        assert!(m.outgoing);
        assert_eq!(m.status, MessageStatus::Sent);

        // A transcript edit naming someone else's message finds no target.
        let a = alice().await;
        establish(&a, &us, 1).await;
        alice_says(&rx, &us, &a, "hers", T0 + 7).await;
        let e = T0 + 2_000;
        let c = sync_edit(&a.aci(), edit_message(T0 + 7, "mine now", e), None);
        let ev = rx.handle(&send(&ph, &us, &c, e).await, e).await.unwrap();
        assert!(updated(&ev).is_empty());
        let m = stored(&us, &a.aci(), &a.aci(), T0 + 7).await;
        assert_eq!((m.body.as_str(), m.edited_at), ("hers", None));
    });
}

#[test]
fn early_edit_follows_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let e1 = T0 + 1_000;
        let e2 = T0 + 2_000;
        // Both edits arrive before the message, the later one first.
        for (t, body, e) in [(e1, "third", e2), (T0, "second", e1)] {
            let ev = rx
                .handle(&send(&a, &us, &edit_of(t, body, e), e).await, e)
                .await
                .unwrap();
            assert!(ev.is_empty(), "{ev:?}");
        }
        assert_eq!(rx.held_edit_count(), 2);
        assert!(us.messages(&a.aci()).await.is_empty());

        // The target arrives: stored, then every held edit is applied.
        let ev = rx
            .handle(&send(&a, &us, &text("first", T0), T0).await, T0 + 2_500)
            .await
            .unwrap();
        assert_eq!(added(&ev).len(), 1);
        assert_eq!(
            added(&ev)[0].body,
            "first",
            "the arrival event is the original"
        );
        let up = updated(&ev);
        assert_eq!(up.len(), 2, "{ev:?}");
        assert_eq!(up[1].body, "third");
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!((m.body.as_str(), m.edited_at), ("third", Some(e2)));
        assert_eq!(
            m.revisions
                .iter()
                .map(|r| r.body.as_str())
                .collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        assert_eq!(rx.held_edit_count(), 0);
    });
}

#[test]
fn early_edits_are_bounded_deduplicated_and_aged() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // The same edit twice (different envelopes, same author, target and
        // edit timestamp): held once.
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let bob = random_aci().service_id_string();
        let em = edit_message(T0 + 77, "dup", T0 + 78);
        for client in [T0 + 100, T0 + 101] {
            let c = sync_edit(&bob, em.clone(), None);
            rx.handle(&send(&ph, &us, &c, client).await, client)
                .await
                .unwrap();
        }
        assert_eq!(rx.held_edit_count(), 1);

        // More than 128: the oldest go.
        for i in 0..130u64 {
            let e = T0 + 1_000 + i;
            rx.handle(&send(&a, &us, &edit_of(T0 + 500 + i, "x", e), e).await, e)
                .await
                .unwrap();
        }
        assert_eq!(rx.held_edit_count(), 128);

        // An entry older than 48 h (by server time) is dropped when the
        // next one is held.
        let e = T0 + 3 * DAY;
        rx.handle(&send(&a, &us, &edit_of(T0 + 900, "y", e), e).await, e)
            .await
            .unwrap();
        assert_eq!(rx.held_edit_count(), 1);
    });
}

#[test]
fn held_edits_cleared_on_lock() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let e = T0 + 1_000;
        rx.handle(&send(&a, &us, &edit_of(T0, "early", e), e).await, e)
            .await
            .unwrap();
        assert_eq!(rx.held_edit_count(), 1);
        // The client's teardown (lock, logout, unlink) and a wipe both
        // clear them.
        rx.clear_held_state();
        assert_eq!(rx.held_edit_count(), 0);

        rx.handle(
            &send(&a, &us, &edit_of(T0, "early", e + 1), e + 1).await,
            e + 1,
        )
        .await
        .unwrap();
        assert_eq!(rx.held_edit_count(), 1);
        rx.wipe().await.unwrap();
        assert_eq!(rx.held_edit_count(), 0);
    });
}

#[test]
fn edit_keeps_expiry_as_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let bob = random_aci().service_id_string();
        let me = us.aci_str();
        let c = sync_text(&bob, "poof", T0, Some(60));
        rx.handle(&send(&ph, &us, &c, T0).await, T0).await.unwrap();
        let before = stored(&us, &bob, &me, T0).await;
        assert!(before.expires_at.is_some());
        let keys = expiry_keys(&us).await;
        assert_eq!(keys.len(), 1);

        let e = T0 + 30_000;
        let c = sync_edit(&bob, edit_message(T0, "poof!", e), Some(e));
        rx.handle(&send(&ph, &us, &c, e).await, e).await.unwrap();
        let after = stored(&us, &bob, &me, T0).await;
        assert_eq!(after.body, "poof!");
        assert_eq!(after.expires_in_ms, before.expires_in_ms);
        assert_eq!(after.expires_at, before.expires_at);
        assert_eq!(expiry_keys(&us).await, keys);

        // An incoming unread timed message keeps its pending timer too.
        let a = alice().await;
        establish(&a, &us, 1).await;
        rx.handle(
            &send(&a, &us, &timed_text("t", T0 + 1, 60), T0 + 1).await,
            T0 + 1,
        )
        .await
        .unwrap();
        let e = T0 + 2_000;
        rx.handle(&send(&a, &us, &edit_of(T0 + 1, "t2", e), e).await, e)
            .await
            .unwrap();
        let m = stored(&us, &a.aci(), &a.aci(), T0 + 1).await;
        assert_eq!(
            (m.body.as_str(), m.expires_in_ms, m.expires_at),
            ("t2", Some(60_000), None)
        );
        assert_eq!(expiry_keys(&us).await, keys);
    });
}

/// A malformed edit of kind `kind`, sent at `e`.
fn bad_edit(kind: usize, e: u64, target: u64) -> sp::EditMessage {
    let mut em = edit_message(target, "bad", e);
    let dm = em.data_message.as_mut().unwrap();
    match kind {
        0 => dm.timestamp = Some(e + 1),
        1 => dm.is_view_once = Some(true),
        2 => em.data_message = None,
        3 => dm.body = None,
        4 => em.target_sent_timestamp = None,
        5 => dm.body = Some("x".repeat(crate::receive::MAX_BODY_BYTES + 1)),
        6 => dm.body = Some(String::new()),
        _ => em.target_sent_timestamp = Some(0),
    }
    em
}

#[test]
fn edit_payload_is_validated_like_a_new_message() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "orig", T0).await;
        for kind in 0..8usize {
            let e = T0 + 1_000 + kind as u64;
            let em = bad_edit(kind, e, T0);
            let ev = rx
                .handle(&send(&a, &us, &edit_content(em), e).await, e)
                .await
                .unwrap();
            assert!(ev.is_empty(), "kind {kind}: {ev:?}");
            let m = stored(&us, &a.aci(), &a.aci(), T0).await;
            assert_eq!(
                (m.body.as_str(), m.edited_at),
                ("orig", None),
                "kind {kind}"
            );
        }
        assert_eq!(rx.held_edit_count(), 0);
    });
}

#[test]
fn duplicate_edit_timestamp_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let bob = random_aci().service_id_string();
        let me = us.aci_str();
        let c = sync_text(&bob, "one", T0, None);
        rx.handle(&send(&ph, &us, &c, T0).await, T0).await.unwrap();
        let e1 = T0 + 1_000;
        // Distinct envelopes (so the delivery dedupe does not decide it).
        let c = sync_edit(&bob, edit_message(T0, "two", e1), None);
        rx.handle(&send(&ph, &us, &c, e1).await, e1).await.unwrap();
        // The newest version's timestamp again, and the original's.
        for (client, target, edit_ts) in [(e1 + 1, e1, e1), (e1 + 2, e1, T0)] {
            let mut em = edit_message(target, "three", edit_ts);
            em.data_message.as_mut().unwrap().timestamp = Some(edit_ts);
            let c = sync_edit(&bob, em, None);
            let ev = rx
                .handle(&send(&ph, &us, &c, client).await, client)
                .await
                .unwrap();
            assert!(updated(&ev).is_empty(), "{ev:?}");
        }
        let m = stored(&us, &bob, &me, T0).await;
        assert_eq!((m.body.as_str(), m.revisions.len()), ("two", 1));
    });
}

/// An edit timestamp the message remembers only in `index_ts` (an imported
/// edit that was not kept as a revision) is a known one: the edit is a
/// duplicate and dropped, the record stays valid.
#[test]
fn edit_naming_an_indexed_timestamp_is_a_duplicate() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "orig", T0).await;
        let e = T0 + 1_000;
        let mut m = stored(&us, &a.aci(), &a.aci(), T0).await;
        m.index_ts = vec![e];
        put_message(&us.store, &m).await.unwrap();
        put_edit_index(&us.store, &m).await.unwrap();
        rx.commit().await.unwrap();

        let em = edit_message(T0, "again", e);
        let ev = rx
            .handle(&send(&a, &us, &edit_content(em), e).await, e)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty(), "{ev:?}");
        let after = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(after, m, "unchanged");
    });
}

#[test]
fn edit_keeps_attachments_as_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let c = data(Some("pic"), T0, vec![pointer(1)]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let before = stored(&us, &a.aci(), &a.aci(), T0).await;
        let media_before = media_entries(&us, &before).await;

        // The edit carries other pointers: they are not taken over.
        let e = T0 + 1_000;
        let mut em = edit_message(T0, "pic edited", e);
        em.data_message.as_mut().unwrap().attachments = vec![pointer(2), pointer(3)];
        let ev = rx
            .handle(&send(&a, &us, &edit_content(em), e).await, e)
            .await
            .unwrap();
        assert_eq!(updated(&ev).len(), 1);
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.body, "pic edited");
        assert_eq!(m.attachments, vec![stored_ref(1)]);
        assert_eq!(m.revisions.len(), 1);
        assert_eq!(m.revisions[0].attachments, vec![stored_ref(1)]);
        assert_eq!(media_entries(&us, &m).await, media_before);
        assert_eq!(updated(&ev)[0].attachments.len(), 1);
    });
}

#[test]
fn edit_of_voice_message_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut p = pointer(1);
        p.flags = Some(1); // VOICE_MESSAGE
        let c = data(Some("v"), T0, vec![p]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let e = T0 + 1_000;
        let ev = rx
            .handle(&send(&a, &us, &edit_of(T0, "edited", e), e).await, e)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.body, "v");
    });
}

#[test]
fn edit_index_is_wiped_with_the_message() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "a", T0).await;
        let mut prev = T0;
        for i in 1..=3u64 {
            let e = T0 + i * 1_000;
            rx.handle(&send(&a, &us, &edit_of(prev, "b", e), e).await, e)
                .await
                .unwrap();
            prev = e;
        }
        let keys = |us: &Us| {
            let store = us.store.clone();
            async move {
                store
                    .list::<String>(crate::receive::NS_EDITIDX)
                    .await
                    .unwrap()
                    .len()
            }
        };
        assert_eq!(keys(&us).await, 3);
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        let mut out = crate::expiry::Swept::default();
        crate::expiry::remove(&us.store, &m, 1024, &mut out)
            .await
            .unwrap();
        assert_eq!(keys(&us).await, 0);
    });
}

#[test]
fn edit_event_carries_member_names() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut c = ContactNames::default();
        c.profile_given = Some("Alice".into());
        put_contact(&us.store, &a.aci(), &c).await.unwrap();
        let key = [8u8; 32];
        let mut hi = text("hi", T0);
        if let Some(sp::content::Content::DataMessage(dm)) = &mut hi.content {
            dm.group_v2 = Some(sp::GroupContextV2 {
                master_key: Some(key.to_vec()),
                revision: Some(1),
                group_change: None,
            });
        }
        rx.handle(&send(&a, &us, &hi, T0).await, T0).await.unwrap();
        let e = T0 + 1_000;
        let em = edit_in(edit_message(T0, "hi!", e), key);
        let ev = rx
            .handle(&send(&a, &us, &edit_content(em), e).await, e)
            .await
            .unwrap();
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert_eq!(up[0].sender_name.as_deref(), Some("Alice"));
    });
}

#[test]
fn edit_of_view_once_message_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let c = view_once(Some("peek"), T0, vec![pointer(1)]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let before = stored(&us, &a.aci(), &a.aci(), T0).await;
        let e = T0 + 1_000;
        let ev = rx
            .handle(&send(&a, &us, &edit_of(T0, "edited", e), e).await, e)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await, before);
    });
}

// ---- Receiving deletes for everyone (signal-facts section 3) ----

/// A live delete (`DataMessage.delete`), sent at `ts`.
fn delete_of(target: u64, ts: u64) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(sp::DataMessage {
            timestamp: Some(ts),
            delete: Some(sp::data_message::Delete {
                target_sent_timestamp: Some(target),
            }),
            ..Default::default()
        })),
        ..Default::default()
    }
}

/// Our phone's transcript of a delete it sent to `dest`.
fn sync_delete(dest: &str, target: u64, ts: u64) -> sp::Content {
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
            destination_service_id: Some(dest.into()),
            timestamp: Some(ts),
            message: Some(sp::DataMessage {
                timestamp: Some(ts),
                delete: Some(sp::data_message::Delete {
                    target_sent_timestamp: Some(target),
                }),
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    })
}

async fn has_key(us: &Us, ns: &str, key: &str) -> bool {
    us.store
        .get_with(ns, key, |_| Ok(()))
        .await
        .unwrap()
        .is_some()
}

#[test]
fn delete_turns_message_into_tombstone() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let e1 = T0 + 1_000;
        rx.handle(
            &send(&a, &us, &edit_of(T0, "hello world", e1), e1).await,
            e1,
        )
        .await
        .unwrap();
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.edited_at, Some(e1));
        let edit_key = format!("{}.{e1}", a.aci());
        assert!(has_key(&us, crate::receive::NS_EDITIDX, &edit_key).await);

        let d = T0 + 2_000;
        let ev = rx
            .handle(&send(&a, &us, &delete_of(T0, d), d).await, d)
            .await
            .unwrap();
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert!(up[0].deleted && up[0].body.is_empty() && !up[0].edited);
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(m.deleted);
        assert!(m.body.is_empty() && m.attachments.is_empty() && m.revisions.is_empty());
        assert_eq!((m.edited_at, m.not_kept), (None, None));
        assert!(
            !has_key(&us, crate::receive::NS_EDITIDX, &edit_key).await,
            "the edit index goes with the content"
        );
        assert!(has_key(&us, NS_MSGIDX, &m.id).await, "the entry stays");
        assert_eq!(us.messages(&a.aci()).await.len(), 1);

        // A delete naming an edit's timestamp matches too.
        alice_says(&rx, &us, &a, "second", T0 + 10).await;
        let f = T0 + 11_000;
        rx.handle(&send(&a, &us, &edit_of(T0 + 10, "second!", f), f).await, f)
            .await
            .unwrap();
        let g = T0 + 12_000;
        let ev = rx
            .handle(&send(&a, &us, &delete_of(f, g), g).await, g)
            .await
            .unwrap();
        assert_eq!(updated(&ev).len(), 1, "{ev:?}");
        assert!(stored(&us, &a.aci(), &a.aci(), T0 + 10).await.deleted);
    });
}

#[test]
fn delete_and_edit_clear_quote_and_ranges() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let with_extras = |mut m: Message| {
            m.body = "hi \u{fffc}".into();
            m.ranges = vec![q_mention(3, 1, &random_aci().service_id_string())];
            m.quote = Some(quote_of(&random_aci().service_id_string(), 5, "SECRET"));
            m
        };
        // An edit replaces the body: the old ranges never apply to it (the
        // quote stays when the edit carries one: it is not modified by an
        // edit; without one it goes, see
        // `edit_keeps_the_original_quote_only_if_the_edit_has_one`).
        alice_says(&rx, &us, &a, "hello", T0).await;
        let m = with_extras(stored(&us, &a.aci(), &a.aci(), T0).await);
        put_message(&us.store, &m).await.unwrap();
        let e1 = T0 + 1_000;
        let mut em = edit_message(T0, "hello world", e1);
        em.data_message.as_mut().unwrap().quote = Some(quote_proto(5, &a.aci(), "other"));
        rx.handle(&send(&a, &us, &edit_content(em), e1).await, e1)
            .await
            .unwrap();
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.body, "hello world");
        assert!(
            m.ranges.is_empty(),
            "old ranges do not apply to the new body"
        );
        assert!(m.quote.is_some());
        // A delete for everyone wipes both.
        let d = T0 + 2_000;
        let ev = rx
            .handle(&send(&a, &us, &delete_of(T0, d), d).await, d)
            .await
            .unwrap();
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert!(up[0].deleted && up[0].quote.is_none() && up[0].ranges.is_empty());
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(m.deleted && m.quote.is_none() && m.ranges.is_empty());
        // The stored record decodes (the tombstone invariant holds).
        assert!(has_key(&us, NS_MSGIDX, &m.id).await);
    });
}

#[test]
fn delete_wipes_kept_media_and_keep_queue_and_keeps_expiry() {
    use crate::kept::{KeptRecord, NS_KEPT, NS_KEPT_INDEX, chunk_key};
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        let a = alice().await;
        establish(&ph, &us, 0).await;
        establish(&a, &us, 1).await;
        // Alice's message with two attachments and a 60 s timer; the
        // timer starts once it is read (our read sync).
        let mut c = data(Some("pics"), T0, vec![pointer(1), pointer(2)]);
        if let Some(sp::content::Content::DataMessage(dm)) = &mut c.content {
            dm.expire_timer = Some(60);
        }
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.attachments.len(), 2);
        rx.mark_read(&a.aci(), T0, Some(T0 + 100), T0 + 100)
            .await
            .unwrap();
        let before = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(before.expires_at, Some(T0 + 100 + 60_000));
        let keys = expiry_keys(&us).await;
        assert_eq!(keys.len(), 1);

        // Attachment 0 is kept, attachment 1 is queued.
        let id0 = attachment_id(&m.id, 0);
        let id1 = attachment_id(&m.id, 1);
        for k in 0..2 {
            us.store
                .put(NS_KEPT, &chunk_key(&id0, k), &vec![9u8; 16])
                .await
                .unwrap();
        }
        let rec = KeptRecord::V1 {
            size: 32,
            chunks: 2,
            sha256: [0; 32],
            content_type: "image/png".into(),
        };
        us.store
            .put_encoded(NS_KEPT_INDEX, &id0, &rec.encode().unwrap())
            .await
            .unwrap();
        us.store.put(NS_KEEPQ, &id1, &()).await.unwrap();
        // Another message's queue entry stays.
        let other = attachment_id("someone.5", 0);
        us.store.put(NS_KEEPQ, &other, &()).await.unwrap();
        assert!(media_entries(&us, &m).await.iter().all(Option::is_some));

        let d = T0 + 1_000;
        let ev = rx
            .handle(&send(&a, &us, &delete_of(T0, d), d).await, d)
            .await
            .unwrap();
        assert_eq!(updated(&ev).len(), 1, "{ev:?}");
        assert!(!has_key(&us, NS_KEPT_INDEX, &id0).await);
        for k in 0..2 {
            assert!(!has_key(&us, NS_KEPT, &chunk_key(&id0, k)).await);
        }
        assert!(!has_key(&us, NS_KEEPQ, &id0).await);
        assert!(!has_key(&us, NS_KEEPQ, &id1).await);
        assert!(has_key(&us, NS_KEEPQ, &other).await);
        assert!(
            media_entries(&us, &m).await.iter().all(Option::is_none),
            "the media index goes"
        );
        // The chunk keys are handed to the client for eviction.
        let gone = rx.take_deleted_media();
        for k in 0..2 {
            assert!(gone.chunks.contains(&chunk_key(&id0, k)));
        }
        assert_eq!(gone.messages, vec![m.id.clone()]);
        assert!(rx.take_deleted_media().messages.is_empty());

        // The tombstone keeps its timer and its entry...
        let t = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(t.deleted);
        assert_eq!(
            (t.expires_in_ms, t.expires_at),
            (before.expires_in_ms, before.expires_at)
        );
        assert_eq!(expiry_keys(&us).await, keys);
        // ...so the sweep removes it on schedule.
        let at = before.expires_at.unwrap();
        let swept = crate::expiry::sweep(&us.store, at - 1).await.unwrap();
        assert!(swept.removed.is_empty());
        let swept = crate::expiry::sweep(&us.store, at).await.unwrap();
        assert_eq!(swept.removed, vec![m.id.clone()]);
        assert!(us.messages(&a.aci()).await.is_empty());
        assert!(expiry_keys(&us).await.is_empty());
    });
}

#[test]
fn delete_from_other_sender_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        let key = [4u8; 32];
        let gid = group_conversation_id(&key);
        let hi = in_group(data(Some("from alice"), T0, vec![pointer(1)]), key, 1);
        rx.handle(&send(&a, &us, &hi, T0).await, T0).await.unwrap();
        let e = T0 + 500;
        let em = edit_in(edit_message(T0, "from alice v2", e), key);
        rx.handle(&send(&a, &us, &edit_content(em), e).await, e)
            .await
            .unwrap();
        let aid = attachment_id(&format!("{}.{T0}", a.aci()), 0);
        us.store.put(NS_KEEPQ, &aid, &()).await.unwrap();
        let before = delete_state(&us, &gid).await;
        assert!(before.iter().any(|(ns, _, _)| ns == "media"));
        assert!(before.iter().any(|(ns, _, _)| ns == "editidx"));

        // Bob deletes Alice's message (same group, Alice's timestamp).
        let d = T0 + 1_000;
        let c = in_group(delete_of(T0, d), key, 1);
        let ev = rx.handle(&send(&b, &us, &c, d).await, d).await.unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(delete_state(&us, &gid).await, before);
        let m = stored(&us, &gid, &a.aci(), T0).await;
        assert!(!m.deleted && m.body == "from alice v2");

        // Alice "deletes" our own outgoing message (1:1): her id does not
        // exist, and ours is not hers to delete.
        let ph = phone(&us).await;
        establish(&ph, &us, 2).await;
        let c = sync_text(&a.aci(), "mine", T0 + 5, None);
        rx.handle(&send(&ph, &us, &c, T0 + 5).await, T0 + 5)
            .await
            .unwrap();
        let d = T0 + 2_000;
        let before = delete_state(&us, &a.aci()).await;
        let ev = rx
            .handle(&send(&a, &us, &delete_of(T0 + 5, d), d).await, d)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(delete_state(&us, &a.aci()).await, before);
        let m = stored(&us, &a.aci(), &us.aci_str(), T0 + 5).await;
        assert!(!m.deleted && m.body == "mine");
    });
}

#[test]
fn delete_in_other_conversation_or_note_to_self_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let c = data(Some("direct"), T0, vec![pointer(1)]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let e = T0 + 500;
        rx.handle(&send(&a, &us, &edit_of(T0, "direct v2", e), e).await, e)
            .await
            .unwrap();
        let aid = attachment_id(&format!("{}.{T0}", a.aci()), 0);
        us.store.put(NS_KEEPQ, &aid, &()).await.unwrap();
        let before = delete_state(&us, &a.aci()).await;
        let d = T0 + 1_000;
        let c = in_group(delete_of(T0, d), [6u8; 32], 1);
        let ev = rx.handle(&send(&a, &us, &c, d).await, d).await.unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(delete_state(&us, &a.aci()).await, before);
        assert!(!stored(&us, &a.aci(), &a.aci(), T0).await.deleted);
        assert_eq!(
            rx.held_delete_count(),
            0,
            "an existing target is not waited for"
        );

        // Note to Self cannot be deleted for everyone.
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let me = us.aci_str();
        let c = sync_text(&me, "note", T0 + 7, None);
        rx.handle(&send(&ph, &us, &c, T0 + 7).await, T0 + 7)
            .await
            .unwrap();
        let before = delete_state(&us, &me).await;
        let c = sync_delete(&me, T0 + 7, d);
        let ev = rx.handle(&send(&ph, &us, &c, d).await, d).await.unwrap();
        assert!(updated(&ev).is_empty());
        assert_eq!(delete_state(&us, &me).await, before);
        assert!(!stored(&us, &me, &me, T0 + 7).await.deleted);
    });
}

#[test]
fn delete_outside_window_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // The target's server time is T0 + 5.
        alice_says(&rx, &us, &a, "old", T0).await;

        let d = T0 + 1_000;
        let late = T0 + 5 + 2 * DAY + 1;
        let c = delete_of(T0, d);
        let ev = rx
            .handle(&send_server(&a, &us, &c, d, Some(late)).await, late)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert!(!stored(&us, &a.aci(), &a.aci(), T0).await.deleted);

        // No server timestamp in the envelope: dropped, as Desktop.
        let ok = T0 + 60_000;
        let ev = rx
            .handle(&send_server(&a, &us, &c, d, None).await, ok)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert!(!stored(&us, &a.aci(), &a.aci(), T0).await.deleted);
        assert_eq!(rx.held_delete_count(), 0, "dropped, not held");

        // Exactly 48 h is inside the window.
        let edge = T0 + 5 + 2 * DAY;
        let ev = rx
            .handle(&send_server(&a, &us, &c, d, Some(edge)).await, edge)
            .await
            .unwrap();
        assert_eq!(updated(&ev).len(), 1);
        assert!(stored(&us, &a.aci(), &a.aci(), T0).await.deleted);
    });
}

#[test]
fn early_delete_follows_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let d = T0 + 1_000;
        let ev = rx
            .handle(&send(&a, &us, &delete_of(T0, d), d).await, d)
            .await
            .unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(rx.held_delete_count(), 1);
        // An early edit of the same target is held too.
        let e = T0 + 2_000;
        rx.handle(&send(&a, &us, &edit_of(T0, "late edit", e), e).await, e)
            .await
            .unwrap();
        assert_eq!(rx.held_edit_count(), 1);
        assert!(us.messages(&a.aci()).await.is_empty());

        // The target arrives: stored, then deleted first; the held edit
        // finds a deleted message and is dropped.
        let ev = rx
            .handle(&send(&a, &us, &text("first", T0), T0).await, T0 + 2_500)
            .await
            .unwrap();
        // The arrival is announced as the tombstone: no event carries the
        // content (the UI would notify with it).
        let add = added(&ev);
        assert_eq!(add.len(), 1, "{ev:?}");
        assert!(add[0].deleted && add[0].body.is_empty());
        assert!(updated(&ev).is_empty(), "{ev:?}");
        let json = serde_json::to_string(&ev).unwrap();
        assert!(
            !json.contains("first") && !json.contains("late edit"),
            "{json}"
        );
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(m.deleted && m.body.is_empty() && m.revisions.is_empty());
        assert_eq!((rx.held_delete_count(), rx.held_edit_count()), (0, 0));

        // An early delete whose validation fails when the target arrives
        // (outside 48 h) is dropped, not applied.
        let d = T0 + 3 * DAY;
        rx.handle(&send(&a, &us, &delete_of(T0 + 50, d), d).await, d)
            .await
            .unwrap();
        assert_eq!(rx.held_delete_count(), 1);
        rx.handle(
            &send_server(&a, &us, &text("old", T0 + 50), T0 + 50, Some(T0 + 55)).await,
            d,
        )
        .await
        .unwrap();
        assert_eq!(rx.held_delete_count(), 0);
        assert!(!stored(&us, &a.aci(), &a.aci(), T0 + 50).await.deleted);
    });
}

#[test]
fn early_deletes_are_bounded_deduplicated_and_aged() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // The same delete twice: held once.
        for client in [T0 + 100, T0 + 101] {
            rx.handle(
                &send(&a, &us, &delete_of(T0 + 77, client), client).await,
                client,
            )
            .await
            .unwrap();
        }
        assert_eq!(rx.held_delete_count(), 1);
        // More than 128: the oldest go.
        for i in 0..130u64 {
            let d = T0 + 1_000 + i;
            rx.handle(&send(&a, &us, &delete_of(T0 + 500 + i, d), d).await, d)
                .await
                .unwrap();
        }
        assert_eq!(rx.held_delete_count(), 128);
        // An entry older than 48 h (server time) is dropped when the next
        // one is held.
        let d = T0 + 3 * DAY;
        rx.handle(&send(&a, &us, &delete_of(T0 + 900, d), d).await, d)
            .await
            .unwrap();
        assert_eq!(rx.held_delete_count(), 1);
    });
}

#[test]
fn held_deletes_cleared_on_lock() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let d = T0 + 1_000;
        rx.handle(&send(&a, &us, &delete_of(T0, d), d).await, d)
            .await
            .unwrap();
        assert_eq!(rx.held_delete_count(), 1);
        // The client's teardown (lock, logout, unlink) and a wipe.
        rx.clear_held_state();
        assert_eq!(rx.held_delete_count(), 0);
        rx.handle(&send(&a, &us, &delete_of(T0, d + 1), d + 1).await, d + 1)
            .await
            .unwrap();
        assert_eq!(rx.held_delete_count(), 1);
        rx.wipe().await.unwrap();
        assert_eq!(rx.held_delete_count(), 0);
    });
}

#[test]
fn sync_transcript_delete_of_own_message_applies() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let bob = random_aci().service_id_string();
        let me = us.aci_str();
        let c = sync_text(&bob, "oops", T0, None);
        rx.handle(&send(&ph, &us, &c, T0).await, T0).await.unwrap();

        let d = T0 + 1_000;
        let c = sync_delete(&bob, T0, d);
        let ev = rx.handle(&send(&ph, &us, &c, d).await, d).await.unwrap();
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert!(up[0].deleted && up[0].outgoing);
        let m = stored(&us, &bob, &me, T0).await;
        assert!(m.deleted && m.body.is_empty() && m.outgoing);
        assert_eq!(m.status, MessageStatus::Sent);

        // A transcript delete naming someone else's message finds no target.
        let a = alice().await;
        establish(&a, &us, 1).await;
        alice_says(&rx, &us, &a, "hers", T0 + 7).await;
        let c = sync_delete(&a.aci(), T0 + 7, d + 1);
        let ev = rx
            .handle(&send(&ph, &us, &c, d + 1).await, d + 1)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert!(!stored(&us, &a.aci(), &a.aci(), T0 + 7).await.deleted);
        // And without a server timestamp nothing is applied either.
        alice_says(&rx, &us, &a, "mine", T0 + 8).await;
        let c = sync_text(&bob, "again", T0 + 9, None);
        rx.handle(&send(&ph, &us, &c, T0 + 9).await, T0 + 9)
            .await
            .unwrap();
        let c = sync_delete(&bob, T0 + 9, d + 2);
        let ev = rx
            .handle(&send_server(&ph, &us, &c, d + 2, None).await, d + 2)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty());
        assert!(!stored(&us, &bob, &me, T0 + 9).await.deleted);
    });
}

#[test]
fn delete_is_idempotent() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let c = data(Some("bye"), T0, vec![pointer(1)]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let e = T0 + 500;
        rx.handle(&send(&a, &us, &edit_of(T0, "bye v2", e), e).await, e)
            .await
            .unwrap();
        let d = T0 + 1_000;
        let ev = rx
            .handle(&send(&a, &us, &delete_of(T0, d), d).await, d)
            .await
            .unwrap();
        assert_eq!(updated(&ev).len(), 1);
        rx.commit().await.unwrap();
        let first = stored(&us, &a.aci(), &a.aci(), T0).await;
        let state = delete_state(&us, &a.aci()).await;
        let _ = rx.take_deleted_media();

        let d2 = T0 + 2_000;
        let ev = rx
            .handle(&send(&a, &us, &delete_of(T0, d2), d2).await, d2)
            .await
            .unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await, first);
        assert_eq!(delete_state(&us, &a.aci()).await, state);
        assert_eq!(
            rx.held_delete_count(),
            0,
            "a deleted target is not waited for"
        );
        let gone = rx.take_deleted_media();
        assert!(gone.chunks.is_empty() && gone.messages.is_empty());
    });
}

#[test]
fn early_delete_naming_an_edit_applies_when_the_edit_does() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let e = T0 + 1_000;
        // The delete names the edit's timestamp and comes first.
        let d = T0 + 2_000;
        rx.handle(&send(&a, &us, &delete_of(e, d), d).await, d)
            .await
            .unwrap();
        assert_eq!(rx.held_delete_count(), 1);
        // The original arrives (the delete does not name it), then the edit.
        alice_says(&rx, &us, &a, "first", T0).await;
        assert_eq!(rx.held_delete_count(), 1);
        let ev = rx
            .handle(&send(&a, &us, &edit_of(T0, "second", e), e).await, d + 1)
            .await
            .unwrap();
        // One event, the tombstone: the edit's text is never announced.
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert!(up[0].deleted && up[0].body.is_empty());
        assert!(!serde_json::to_string(&ev).unwrap().contains("second"));
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(m.deleted && m.body.is_empty() && m.revisions.is_empty());
        assert_eq!(m.edited_at, None);
        assert_eq!(rx.held_delete_count(), 0);
        assert!(!has_key(&us, crate::receive::NS_EDITIDX, &format!("{}.{e}", a.aci())).await);

        // The same with the edit held before the original, and a later
        // held edit of that edit: all of them end in the tombstone, and
        // nothing stays held.
        let t = T0 + 10;
        let e1 = t + 1_000;
        let e2 = t + 2_000;
        let d = t + 3_000;
        rx.handle(&send(&a, &us, &delete_of(e1, d), d).await, d)
            .await
            .unwrap();
        rx.handle(&send(&a, &us, &edit_of(t, "v1", e1), e1).await, e1)
            .await
            .unwrap();
        rx.handle(&send(&a, &us, &edit_of(e1, "v2", e2), e2).await, e2)
            .await
            .unwrap();
        assert_eq!((rx.held_delete_count(), rx.held_edit_count()), (1, 2));
        let ev = rx
            .handle(&send(&a, &us, &text("v0", t), t).await, d + 1)
            .await
            .unwrap();
        // The arrival, the edits and the delete merge into one tombstone
        // announcement.
        assert_eq!((added(&ev).len(), updated(&ev).len()), (1, 0), "{ev:?}");
        assert!(added(&ev)[0].deleted);
        let json = serde_json::to_string(&ev).unwrap();
        assert!(!json.contains("v0") && !json.contains("v1") && !json.contains("v2"));
        let m = stored(&us, &a.aci(), &a.aci(), t).await;
        assert!(m.deleted && m.body.is_empty() && m.revisions.is_empty());
        assert_eq!((rx.held_delete_count(), rx.held_edit_count()), (0, 0));
    });
}

/// Everything a delete may touch for `conv`, raw.
async fn delete_state(us: &Us, conv: &str) -> Vec<(String, String, Vec<u8>)> {
    let mut out = vec![];
    let msgs = msg_ns(conv);
    for ns in [
        "media",
        "keepq",
        "kept",
        "kept-index",
        "editidx",
        "msgidx",
        "expiry",
        msgs.as_str(),
    ] {
        for (k, v) in us.store.list_with(ns, |b| Ok(b.to_vec())).await.unwrap() {
            out.push((ns.to_owned(), k, v));
        }
    }
    out.sort();
    out
}

#[test]
fn clearing_held_state_forgets_deleted_media_too() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let c = data(Some("x"), T0, vec![pointer(1)]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let d = T0 + 1_000;
        rx.handle(&send(&a, &us, &delete_of(T0, d), d).await, d)
            .await
            .unwrap();
        rx.clear_held_state();
        let gone = rx.take_deleted_media();
        assert!(gone.chunks.is_empty() && gone.messages.is_empty());
    });
}

#[test]
fn live_edit_then_held_delete_announces_only_the_tombstone() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "orig", T0).await;
        let e = T0 + 1_000;
        let d = T0 + 2_000;
        rx.handle(&send(&a, &us, &delete_of(e, d), d).await, d)
            .await
            .unwrap();
        // The edit that the delete names arrives: it is applied, then
        // deleted, within one envelope.
        let ev = rx
            .handle(
                &send(&a, &us, &edit_of(T0, "secret edit", e), e).await,
                d + 1,
            )
            .await
            .unwrap();
        assert_eq!(updated(&ev).len(), 1, "{ev:?}");
        assert!(updated(&ev)[0].deleted);
        assert!(!serde_json::to_string(&ev).unwrap().contains("secret"));
        assert!(stored(&us, &a.aci(), &a.aci(), T0).await.deleted);
    });
}

#[test]
fn held_edit_chain_of_a_deleted_message_is_dropped() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // E1 names the message, E2 names E1, E3 names E2: all held.
        let (e1, e2, e3) = (T0 + 1_000, T0 + 2_000, T0 + 3_000);
        for (target, body, e) in [(T0, "one", e1), (e1, "two", e2), (e2, "three", e3)] {
            rx.handle(&send(&a, &us, &edit_of(target, body, e), e).await, e)
                .await
                .unwrap();
        }
        // An unrelated held edit stays.
        let other = T0 + 4_000;
        rx.handle(
            &send(&a, &us, &edit_of(T0 + 99, "other", other), other).await,
            other,
        )
        .await
        .unwrap();
        assert_eq!(rx.held_edit_count(), 4);
        let d = T0 + 5_000;
        rx.handle(&send(&a, &us, &delete_of(T0, d), d).await, d)
            .await
            .unwrap();
        let ev = rx
            .handle(&send(&a, &us, &text("first", T0), T0).await, d + 1)
            .await
            .unwrap();
        assert_eq!(rx.held_edit_count(), 1, "only the unrelated edit stays");
        assert_eq!(rx.held_delete_count(), 0);
        assert!(!serde_json::to_string(&ev).unwrap().contains("first"));
        assert!(stored(&us, &a.aci(), &a.aci(), T0).await.deleted);
    });
}

// ---- Receiving quotes and body ranges (signal-facts section 4) ----

use crate::model::{BodyRange, Quote, QuoteKind, QuotedAttachment, Style};

fn quote_proto(target: u64, author: &str, text: &str) -> sp::data_message::Quote {
    sp::data_message::Quote {
        id: Some(target),
        author_aci: Some(author.into()),
        text: Some(text.into()),
        ..Default::default()
    }
}

fn aci_bytes(aci: &str) -> Vec<u8> {
    uuid::Uuid::parse_str(aci).unwrap().into_bytes().to_vec()
}

fn range_style(start: u32, length: u32, style: i32) -> sp::BodyRange {
    sp::BodyRange {
        start: Some(start),
        length: Some(length),
        associated_value: Some(sp::body_range::AssociatedValue::Style(style)),
    }
}

fn range_mention(start: u32, length: u32, aci: &str) -> sp::BodyRange {
    sp::BodyRange {
        start: Some(start),
        length: Some(length),
        associated_value: Some(sp::body_range::AssociatedValue::MentionAci(aci.into())),
    }
}

const SPOILER: i32 = sp::body_range::Style::Spoiler as i32;
const BOLD: i32 = sp::body_range::Style::Bold as i32;

fn dm_mut(c: &mut sp::Content) -> &mut sp::DataMessage {
    match &mut c.content {
        Some(sp::content::Content::DataMessage(dm)) => dm,
        _ => panic!("not a data message"),
    }
}

fn reply_content(body: &str, ts: u64, q: sp::data_message::Quote) -> sp::Content {
    let mut c = text(body, ts);
    dm_mut(&mut c).quote = Some(q);
    c
}

fn with_ranges(mut c: sp::Content, r: Vec<sp::BodyRange>) -> sp::Content {
    dm_mut(&mut c).body_ranges = r;
    c
}

async fn deliver(
    rx: &Receiver<MemoryBackend>,
    us: &Us,
    p: &Peer,
    c: &sp::Content,
    ts: u64,
) -> Vec<Event> {
    rx.handle(&send(p, us, c, ts).await, ts).await.unwrap()
}

async fn quote_index(us: &Us, author: &str, ts: u64) -> Vec<String> {
    us.store
        .get::<Vec<String>>("quoteidx", &format!("{author}.{ts}"))
        .await
        .unwrap()
        .unwrap_or_default()
}

async fn stored_quote(us: &Us, conv: &str, author: &str, ts: u64) -> Option<Quote> {
    stored(us, conv, author, ts).await.quote
}

#[test]
fn incoming_reply_stores_quote() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "the original", T0).await;

        let t1 = T0 + 100;
        let mut q = quote_proto(T0, &a.aci(), "forged text");
        q.attachments
            .push(sp::data_message::quote::QuotedAttachment {
                content_type: Some("image/png".into()),
                file_name: Some("x.png".into()),
                thumbnail: Some(pointer(1)),
            });
        q.attachments
            .push(sp::data_message::quote::QuotedAttachment {
                content_type: Some("audio/aac".into()),
                ..Default::default()
            });
        let ev = deliver(&rx, &us, &a, &reply_content("answer", t1, q), t1).await;
        let m = stored(&us, &a.aci(), &a.aci(), t1).await;
        // The text comes from the original, not from the sender; the
        // attachment summary (first one only, no thumbnail) stays as sent
        // when the original has none.
        assert_eq!(
            m.quote,
            Some(Quote {
                target_ts: T0,
                author: a.aci(),
                text: "the original".into(),
                ranges: vec![],
                attachments: vec![QuotedAttachment {
                    content_type: "image/png".into(),
                    file_name: Some("x.png".into()),
                }],
                kind: QuoteKind::Normal,
                group_id: None,
                referenced_not_found: false,
            })
        );
        assert!(m.ranges.is_empty());
        let v = &added(&ev)[0];
        assert_eq!(v.body, "answer");
        let qv = v.quote.as_ref().unwrap();
        assert_eq!(qv.text, "the original");
        assert_eq!(qv.target_id.as_deref(), Some(&*format!("{}.{T0}", a.aci())));
        assert!(quote_index(&us, &a.aci(), T0).await.is_empty());
    });
}

#[test]
fn reply_to_an_unknown_original_keeps_the_senders_text_and_is_flagged() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut q = quote_proto(T0, &us.aci_str(), "what I said");
        q.attachments
            .push(sp::data_message::quote::QuotedAttachment {
                content_type: None,
                file_name: Some("f".repeat(400)),
                thumbnail: None,
            });
        q.r#type = Some(1);
        let t1 = T0 + 100;
        deliver(&rx, &us, &a, &reply_content("answer", t1, q), t1).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert_eq!(q.text, "what I said");
        assert_eq!(q.author, us.aci_str());
        assert!(q.referenced_not_found);
        assert_eq!(q.kind, QuoteKind::GiftBadge);
        // A missing content type is octet-stream; the file name is bounded.
        assert_eq!(q.attachments[0].content_type, "application/octet-stream");
        assert_eq!(q.attachments[0].file_name, Some("f".repeat(256)));
        // Indexed for a late original, under the reply's id.
        assert_eq!(
            quote_index(&us, &us.aci_str(), T0).await,
            vec![format!("{}.{t1}", a.aci())]
        );
    });
}

#[test]
fn quote_with_bad_author_or_ts_follows_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let good = random_aci().service_id_string();
        let mut n = 0u64;
        let mut quote_after = |q: sp::data_message::Quote| {
            n += 1;
            (T0 + n * 10, reply_content("body", T0 + n * 10, q))
        };
        let mut cases: Vec<(&str, sp::data_message::Quote, bool)> = vec![];
        let mut q = quote_proto(T0, &good, "t");
        q.author_aci = None;
        cases.push(("no author", q, false));
        cases.push(("garbage author", quote_proto(T0, "not-an-aci", "t"), false));
        cases.push((
            "PNI author",
            quote_proto(
                T0,
                &format!("PNI:{}", random_aci().service_id_string()),
                "t",
            ),
            false,
        ));
        let mut q = quote_proto(T0, &good, "t");
        q.author_aci_binary = Some(vec![1; 15]);
        cases.push(("short binary author", q, false));
        // The binary form wins over the string; an invalid string next to a
        // valid binary is fine.
        let mut q = quote_proto(T0, "garbage", "t");
        q.author_aci_binary = Some(aci_bytes(&good));
        cases.push(("binary author", q, true));
        cases.push(("zero target", quote_proto(0, &good, "t"), false));
        let mut q = quote_proto(T0, &good, "t");
        q.id = None;
        cases.push(("no target", q, false));
        cases.push(("valid", quote_proto(T0, &good.to_uppercase(), "t"), true));
        let mut q = quote_proto(T0, &good, "t");
        q.group_id = Some(vec![7; 31]);
        cases.push(("short group id", q, false));
        let mut q = quote_proto(T0, &good, "t");
        q.group_id = Some(vec![7; 33]);
        cases.push(("long group id", q, false));
        let mut q = quote_proto(T0, &good, "t");
        q.group_id = Some(vec![]);
        cases.push(("empty group id is none", q, true));
        let mut q = quote_proto(T0, &good, "t");
        q.r#type = Some(2);
        cases.push(("poll is normal", q, true));
        let mut q = quote_proto(T0, &good, "t");
        q.r#type = Some(77);
        cases.push(("unknown type is normal", q, true));
        for (name, q, kept) in cases {
            let (ts, c) = quote_after(q);
            deliver(&rx, &us, &a, &c, ts).await;
            let m = stored(&us, &a.aci(), &a.aci(), ts).await;
            assert_eq!(m.body, "body", "{name}: the body always stays");
            assert_eq!(m.quote.is_some(), kept, "{name}");
            if let Some(q) = m.quote {
                assert_eq!(q.author, good, "{name}: canonical author");
                assert_eq!(q.group_id, None, "{name}");
                assert_eq!(q.kind, QuoteKind::Normal, "{name}");
            }
        }
    });
}

#[test]
fn group_quotes_follow_desktops_author_and_conversation_rules() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let master = [5u8; 32];
        let gid = group_identifier_of(&master);
        let other = random_aci().service_id_string();

        // Incoming in a direct chat: the quoted author must be us.
        let mut ok = quote_proto(T0, &us.aci_str(), "in the group");
        ok.group_id = Some(gid.to_vec());
        let mut wrong = quote_proto(T0, &other, "in the group");
        wrong.group_id = Some(gid.to_vec());
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("ok", T0 + 1, ok.clone()),
            T0 + 1,
        )
        .await;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("wrong", T0 + 2, wrong.clone()),
            T0 + 2,
        )
        .await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 1).await.unwrap();
        assert_eq!(q.group_id, Some(gid));
        assert_eq!(q.author, us.aci_str());
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0 + 2).await.quote, None);
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0 + 2).await.body, "wrong");

        // In a group conversation a group quote is dropped.
        let mut c = reply_content("g", T0 + 3, ok.clone());
        dm_mut(&mut c).group_v2 = Some(sp::GroupContextV2 {
            master_key: Some(master.to_vec()),
            revision: Some(1),
            group_change: None,
        });
        deliver(&rx, &us, &a, &c, T0 + 3).await;
        let g = crate::receive::group_conversation_id(&master);
        assert_eq!(stored(&us, &g, &a.aci(), T0 + 3).await.quote, None);

        // Outgoing (transcript) in a direct chat: the quoted author must be
        // the peer (the destination).
        let mut peer_q = quote_proto(T0, &a.aci(), "theirs");
        peer_q.group_id = Some(gid.to_vec());
        let mut own_q = quote_proto(T0, &us.aci_str(), "mine");
        own_q.group_id = Some(gid.to_vec());
        for (i, q) in [peer_q, own_q].into_iter().enumerate() {
            let ts = T0 + 10 + i as u64;
            let c = sync(sp::SyncMessage {
                content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                    destination_service_id: Some(a.aci()),
                    timestamp: Some(ts),
                    message: Some(sp::DataMessage {
                        body: Some("r".into()),
                        timestamp: Some(ts),
                        quote: Some(q),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            });
            deliver(&rx, &us, &ph, &c, ts).await;
        }
        assert!(
            stored_quote(&us, &a.aci(), &us.aci_str(), T0 + 10)
                .await
                .is_some()
        );
        assert!(
            stored_quote(&us, &a.aci(), &us.aci_str(), T0 + 11)
                .await
                .is_none()
        );
    });
}

#[test]
fn private_reply_copies_from_an_original_in_that_group_only() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let master = [6u8; 32];
        let gid = group_identifier_of(&master);
        put_titled_group(&us.store, master, "G").await;
        let g = crate::receive::group_conversation_id(&master);
        let mut m = sender_test_message(&g, &us.aci_str(), T0, true);
        m.body = "said in the group".into();
        put_message(&us.store, &m).await.unwrap();
        us.store.put(NS_MSGIDX, &m.id, &g).await.unwrap();
        // The group's original matches (a group stored before the index,
        // indexed by the unlock-time backfill); the direct-chat twin is
        // `private_reply_ignores_an_original_in_the_direct_chat`.
        us.store
            .delete(crate::receive::NS_GROUPIDX, &index_key(&gid))
            .await
            .unwrap();
        rx.ensure_group_index().await.unwrap();
        let mut q = quote_proto(T0, &us.aci_str(), "forged");
        q.group_id = Some(gid.to_vec());
        deliver(&rx, &us, &a, &reply_content("r", T0 + 1, q), T0 + 1).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 1).await.unwrap();
        assert_eq!(q.text, "said in the group");
        assert!(!q.referenced_not_found);
        assert_eq!(q.group_id, Some(gid));
    });
}

#[test]
fn mentions_and_spoilers_stored_from_body_ranges() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let bob = random_aci().service_id_string();
        let carol = random_aci().service_id_string();
        let body = "\u{FFFC} and \u{FFFC} secret bold";
        let mut by_binary = sp::BodyRange {
            start: Some(6),
            length: Some(1),
            associated_value: Some(sp::body_range::AssociatedValue::MentionAciBinary(
                aci_bytes(&carol),
            )),
        };
        by_binary.length = Some(1);
        let c = with_ranges(
            text(body, T0),
            vec![
                range_mention(0, 1, &bob.to_uppercase()),
                by_binary,
                range_style(8, 6, SPOILER),
                range_style(15, 4, BOLD),
                range_style(0, 2, sp::body_range::Style::Monospace as i32),
            ],
        );
        let ev = deliver(&rx, &us, &a, &c, T0).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(
            m.ranges,
            vec![
                BodyRange::Mention {
                    start: 0,
                    length: 1,
                    aci: bob.clone()
                },
                BodyRange::Mention {
                    start: 6,
                    length: 1,
                    aci: carol.clone()
                },
                BodyRange::Style {
                    start: 8,
                    length: 6,
                    style: Style::Spoiler
                },
                BodyRange::Style {
                    start: 15,
                    length: 4,
                    style: Style::Bold
                },
                BodyRange::Style {
                    start: 0,
                    length: 2,
                    style: Style::Monospace
                },
            ]
        );
        // The view carries every range (styles too), never an id.
        let v = &added(&ev)[0];
        assert_eq!(v.ranges.len(), 5);
        assert!(!format!("{ev:?}").contains(&bob));
    });
}

#[test]
fn malformed_ranges_dropped_as_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let bob = random_aci().service_id_string();
        let mut ranges = vec![
            // No value: dropped.
            sp::BodyRange {
                start: Some(0),
                length: Some(1),
                associated_value: None,
            },
            // An explicit NONE style and an unknown style: dropped (the
            // message is kept, DIFFERS from Desktop's assert for NONE).
            range_style(0, 1, 0),
            range_style(0, 1, 99),
            // Malformed ACIs, string and binary: dropped, and they do not
            // use up a slot of the cap.
            range_mention(0, 1, "not-an-aci"),
            range_mention(0, 1, &format!("PNI:{bob}")),
            sp::BodyRange {
                start: Some(0),
                length: Some(1),
                associated_value: Some(sp::body_range::AssociatedValue::MentionAciBinary(vec![
                    3;
                    17
                ])),
            },
            // Offsets are not validated on receive.
            range_style(1_000_000, 5, SPOILER),
            sp::BodyRange {
                start: None,
                length: None,
                associated_value: Some(sp::body_range::AssociatedValue::Style(BOLD)),
            },
        ];
        // 251 valid mentions: the 251st is dropped, in list order.
        for i in 0..251u32 {
            ranges.push(range_mention(i, 1, &bob));
        }
        let c = with_ranges(text("x", T0), ranges);
        deliver(&rx, &us, &a, &c, T0).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        let styles: Vec<_> = m
            .ranges
            .iter()
            .filter(|r| matches!(r, BodyRange::Style { .. }))
            .cloned()
            .collect();
        assert_eq!(
            styles,
            vec![
                BodyRange::Style {
                    start: 1_000_000,
                    length: 5,
                    style: Style::Spoiler
                },
                BodyRange::Style {
                    start: 0,
                    length: 0,
                    style: Style::Bold
                },
            ]
        );
        let mentions: Vec<u32> = m
            .ranges
            .iter()
            .filter_map(|r| match r {
                BodyRange::Mention { start, .. } => Some(*start),
                _ => None,
            })
            .collect();
        assert_eq!(mentions, (0..250).collect::<Vec<u32>>());
    });
}

#[test]
fn ranges_without_a_body_are_not_stored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut c = data(None, T0, vec![pointer(2)]);
        dm_mut(&mut c).body_ranges = vec![range_style(0, 1, SPOILER)];
        deliver(&rx, &us, &a, &c, T0).await;
        assert!(stored(&us, &a.aci(), &a.aci(), T0).await.ranges.is_empty());
    });
}

#[test]
fn quote_text_bounded() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let bob = random_aci().service_id_string();
        // 10,000 characters with bidi controls, 2 bytes each after the
        // first: the cut must land on a character boundary.
        let long: String = format!("\u{202E}{}\u{2067}", "é".repeat(10_000));
        let mut q = quote_proto(T0, &bob, &long);
        q.body_ranges = vec![
            // Runs past the cut: clamped, still hides every kept character.
            range_style(0, 20_000, SPOILER),
            // Starts after the cut: dropped.
            range_style(5_000, 5, SPOILER),
            // A mention inside the kept text stays; one lying after the cut
            // is dropped.
            range_mention(1_000, 1, &bob),
            range_mention(5_000, 1, &bob),
        ];
        let t1 = T0 + 1;
        deliver(&rx, &us, &a, &reply_content("r", t1, q), t1).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert!(q.text.len() <= 2048 && q.text.len() > 2040);
        assert!(long.starts_with(&q.text));
        let len16 = q.text.encode_utf16().count() as u32;
        assert_eq!(
            q.ranges,
            vec![
                BodyRange::Style {
                    start: 0,
                    length: len16,
                    style: Style::Spoiler
                },
                BodyRange::Mention {
                    start: 1_000,
                    length: 1,
                    aci: bob.clone()
                },
            ]
        );
        // A text within the bound is not touched, even at the limit.
        let exact = "a".repeat(2048);
        let t2 = T0 + 2;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", t2, quote_proto(T0, &bob, &exact)),
            t2,
        )
        .await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t2).await.unwrap();
        assert_eq!(q.text, exact);
    });
}

#[test]
fn sync_transcript_reply_stores_quote() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let a = alice().await;
        establish(&a, &us, 1).await;
        alice_says(&rx, &us, &a, "hi from alice", T0).await;
        let bob = random_aci().service_id_string();
        let t1 = T0 + 500;
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(a.aci()),
                timestamp: Some(t1),
                message: Some(sp::DataMessage {
                    body: Some("\u{FFFC} sure".into()),
                    timestamp: Some(t1),
                    quote: Some(quote_proto(T0, &a.aci(), "whatever")),
                    body_ranges: vec![range_mention(0, 1, &bob), range_style(2, 4, SPOILER)],
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        let ev = deliver(&rx, &us, &ph, &c, t1).await;
        let m = stored(&us, &a.aci(), &us.aci_str(), t1).await;
        let q = m.quote.unwrap();
        assert_eq!(q.text, "hi from alice");
        assert_eq!(q.author, a.aci());
        assert!(!q.referenced_not_found);
        assert_eq!(m.ranges.len(), 2);
        assert_eq!(added(&ev)[0].quote.as_ref().unwrap().text, "hi from alice");

        // A transcript reply to an original we do not have: flagged.
        let t2 = T0 + 600;
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(a.aci()),
                timestamp: Some(t2),
                message: Some(sp::DataMessage {
                    body: Some("again".into()),
                    timestamp: Some(t2),
                    quote: Some(quote_proto(T0 - 5, &a.aci(), "old")),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        deliver(&rx, &us, &ph, &c, t2).await;
        let q = stored_quote(&us, &a.aci(), &us.aci_str(), t2)
            .await
            .unwrap();
        assert!(q.referenced_not_found && q.text == "old");
    });
}

#[test]
fn quote_copies_the_version_it_names_and_ranges_only_of_the_current_body() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let c = with_ranges(text("v1 text", T0), vec![range_style(0, 2, SPOILER)]);
        deliver(&rx, &us, &a, &c, T0).await;
        let e1 = T0 + 1_000;
        let mut ed = edit_message(T0, "v2 text", e1);
        ed.data_message.as_mut().unwrap().body_ranges = vec![range_style(3, 4, SPOILER)];
        deliver(&rx, &us, &a, &edit_content(ed), e1).await;
        for (i, (target, text_, ranges)) in [
            (T0, "v1 text", vec![]),
            (
                e1,
                "v2 text",
                vec![BodyRange::Style {
                    start: 3,
                    length: 4,
                    style: Style::Spoiler,
                }],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let ts = T0 + 5_000 + i as u64;
            deliver(
                &rx,
                &us,
                &a,
                &reply_content("r", ts, quote_proto(target, &a.aci(), "forged")),
                ts,
            )
            .await;
            let q = stored_quote(&us, &a.aci(), &a.aci(), ts).await.unwrap();
            assert_eq!((q.text.as_str(), &q.ranges), (text_, &ranges));
            assert!(!q.referenced_not_found);
        }
    });
}

#[test]
fn quote_attachment_summary_is_copied_from_the_original() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        deliver(&rx, &us, &a, &data(Some("pic"), T0, vec![pointer(4)]), T0).await;
        let mut q = quote_proto(T0, &a.aci(), "pic");
        q.attachments
            .push(sp::data_message::quote::QuotedAttachment {
                content_type: Some("application/pdf".into()),
                file_name: Some("fake.pdf".into()),
                thumbnail: None,
            });
        deliver(&rx, &us, &a, &reply_content("r", T0 + 1, q), T0 + 1).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 1).await.unwrap();
        assert_eq!(
            q.attachments,
            vec![QuotedAttachment {
                content_type: "image/jpeg".into(),
                file_name: Some("p4.jpg".into()),
            }]
        );
        // No attachment in the quote: none is added.
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", T0 + 2, quote_proto(T0, &a.aci(), "pic")),
            T0 + 2,
        )
        .await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 2).await.unwrap();
        assert!(q.attachments.is_empty());
    });
}

#[test]
fn original_deleted_or_elsewhere_is_flagged_and_not_indexed() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // Deleted for everyone before the reply arrives.
        alice_says(&rx, &us, &a, "gone soon", T0).await;
        deliver(&rx, &us, &a, &delete_of(T0, T0 + 10), T0 + 10).await;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r1", T0 + 20, quote_proto(T0, &a.aci(), "sender text")),
            T0 + 20,
        )
        .await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 20)
            .await
            .unwrap();
        // Nothing is copied from a tombstone, and the sender's text of a
        // deleted original is not kept either (final wave, DIFFERS).
        assert_wiped(&q, &a.aci(), T0);
        assert!(quote_index(&us, &a.aci(), T0).await.is_empty());

        // The original lives in a group; the reply is in the direct chat.
        let mut g = text("in group", T0 + 100);
        dm_mut(&mut g).group_v2 = Some(sp::GroupContextV2 {
            master_key: Some([8u8; 32].to_vec()),
            revision: Some(1),
            group_change: None,
        });
        deliver(&rx, &us, &a, &g, T0 + 100).await;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r2", T0 + 110, quote_proto(T0 + 100, &a.aci(), "claimed")),
            T0 + 110,
        )
        .await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 110)
            .await
            .unwrap();
        assert!(q.referenced_not_found);
        assert_eq!(q.text, "claimed");
        assert!(quote_index(&us, &a.aci(), T0 + 100).await.is_empty());

        // Quoting itself finds nothing and is not indexed.
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r3", T0 + 120, quote_proto(T0 + 120, &a.aci(), "me")),
            T0 + 120,
        )
        .await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 120)
            .await
            .unwrap();
        assert!(q.referenced_not_found);
        assert!(quote_index(&us, &a.aci(), T0 + 120).await.is_empty());
    });
}

#[test]
fn late_original_fills_in_flagged_replies_in_the_same_write() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let mut q = quote_proto(T0, &a.aci(), "sender text");
        q.attachments
            .push(sp::data_message::quote::QuotedAttachment {
                content_type: Some("application/octet-stream".into()),
                file_name: None,
                thumbnail: None,
            });
        let t1 = T0 + 100;
        let ev = deliver(&rx, &us, &a, &reply_content("r", t1, q), t1).await;
        let reply_id = format!("{}.{t1}", a.aci());
        assert!(added(&ev)[0].quote.as_ref().unwrap().target_id.is_none());
        assert_eq!(quote_index(&us, &a.aci(), T0).await, vec![reply_id.clone()]);

        // The original turns up, with a spoiler and an attachment.
        let mut c = data(Some("real text"), T0, vec![pointer(9)]);
        dm_mut(&mut c).body_ranges = vec![range_style(0, 4, SPOILER)];
        let ev = deliver(&rx, &us, &a, &c, T0).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert!(!q.referenced_not_found);
        assert_eq!(q.text, "real text");
        assert_eq!(
            q.ranges,
            vec![BodyRange::Style {
                start: 0,
                length: 4,
                style: Style::Spoiler
            }]
        );
        assert_eq!(q.attachments[0].content_type, "image/jpeg");
        assert_eq!(q.attachments[0].file_name.as_deref(), Some("p9.jpg"));
        assert!(quote_index(&us, &a.aci(), T0).await.is_empty());
        // The UI is told about both the new message and the changed reply.
        assert_eq!(added(&ev).len(), 1);
        let up = updated(&ev);
        assert_eq!(up.len(), 1);
        assert_eq!(up[0].id, reply_id);
        assert_eq!(up[0].quote.as_ref().unwrap().text, "real text");
        assert_eq!(
            up[0].quote.as_ref().unwrap().target_id.as_deref(),
            Some(&*format!("{}.{T0}", a.aci()))
        );
    });
}

#[test]
fn late_original_arriving_as_an_edit_fills_in_replies_naming_that_edit() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "first", T0).await;
        let e1 = T0 + 1_000;
        // A reply to the edited version arrives before the edit.
        let t1 = T0 + 1_100;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", t1, quote_proto(e1, &a.aci(), "claimed")),
            t1,
        )
        .await;
        assert!(
            stored_quote(&us, &a.aci(), &a.aci(), t1)
                .await
                .unwrap()
                .referenced_not_found
        );
        let mut ed = edit_message(T0, "second", e1);
        ed.data_message.as_mut().unwrap().body_ranges = vec![range_style(0, 3, SPOILER)];
        let ev = deliver(&rx, &us, &a, &edit_content(ed), e1).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert!(!q.referenced_not_found);
        assert_eq!(q.text, "second");
        assert_eq!(q.ranges.len(), 1);
        assert_eq!(updated(&ev).len(), 2, "the edit and the reply");
        assert!(quote_index(&us, &a.aci(), e1).await.is_empty());
    });
}

#[test]
fn quote_index_is_bounded_per_original() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let n = crate::receive::MAX_QUOTE_REPLIES as u64;
        for i in 0..=n {
            let ts = T0 + 10 + i;
            deliver(
                &rx,
                &us,
                &a,
                &reply_content("r", ts, quote_proto(T0, &a.aci(), "x")),
                ts,
            )
            .await;
        }
        assert_eq!(quote_index(&us, &a.aci(), T0).await.len() as u64, n);
        deliver(&rx, &us, &a, &text("orig", T0), T0).await;
        let mut fixed = 0;
        let mut flagged = 0;
        for i in 0..=n {
            let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 10 + i)
                .await
                .unwrap();
            if q.referenced_not_found {
                flagged += 1;
            } else {
                fixed += 1;
            }
        }
        assert_eq!((fixed, flagged), (n, 1), "only the indexed ones are fixed");
        assert!(quote_index(&us, &a.aci(), T0).await.is_empty());
    });
}

#[test]
fn damaged_quote_index_entry_never_blocks_receiving() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let key = format!("{}.{T0}", a.aci());
        // Authentic but not a list of ids.
        us.store
            .put("quoteidx", &key, &vec![0xFFu8; 20])
            .await
            .unwrap();
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", T0 + 5, quote_proto(T0, &a.aci(), "x")),
            T0 + 5,
        )
        .await;
        assert_eq!(quote_index(&us, &a.aci(), T0).await.len(), 1);
        deliver(&rx, &us, &a, &text("o", T0), T0).await;
        assert!(
            !stored_quote(&us, &a.aci(), &a.aci(), T0 + 5)
                .await
                .unwrap()
                .referenced_not_found
        );
    });
}

#[test]
fn delete_wipes_quote_and_ranges() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let t1 = T0 + 100;
        let c = with_ranges(
            reply_content("secret reply", t1, quote_proto(T0, &a.aci(), "q")),
            vec![range_style(0, 3, SPOILER)],
        );
        deliver(&rx, &us, &a, &c, t1).await;
        assert_eq!(quote_index(&us, &a.aci(), T0).await.len(), 1);
        let t2 = T0 + 200;
        deliver(&rx, &us, &a, &delete_of(t1, t2), t2).await;
        let m = stored(&us, &a.aci(), &a.aci(), t1).await;
        assert!(m.deleted && m.quote.is_none() && m.ranges.is_empty());
        assert!(
            quote_index(&us, &a.aci(), T0).await.is_empty(),
            "the index entry goes with the quote"
        );
    });
}

#[test]
fn delete_wipes_reactions_in_the_same_write() {
    // Facts 5.5: a tombstone has no reactions (the V7 record refuses one).
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let mut m = stored(&us, &a.aci(), &a.aci(), T0).await;
        m.reactions = vec![
            a_reaction(&a.aci(), "\u{1F44D}", T0 + 5),
            a_reaction(
                &random_aci().service_id_string(),
                "\u{2764}\u{FE0F}",
                T0 + 6,
            ),
        ];
        put_message(&us.store, &m).await.unwrap();
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.reactions.len(), 2);
        let t2 = T0 + 200;
        deliver(&rx, &us, &a, &delete_of(T0, t2), t2).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(m.deleted && m.reactions.is_empty());
    });
}

#[test]
fn removing_a_reply_removes_its_index_entry_and_only_its_own() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        for i in 0..2u64 {
            let ts = T0 + 10 + i;
            deliver(
                &rx,
                &us,
                &a,
                &reply_content("r", ts, quote_proto(T0, &a.aci(), "x")),
                ts,
            )
            .await;
        }
        assert_eq!(quote_index(&us, &a.aci(), T0).await.len(), 2);
        let m = stored(&us, &a.aci(), &a.aci(), T0 + 10).await;
        let mut swept = expiry::Swept::default();
        expiry::remove(&us.store, &m, 1 << 20, &mut swept)
            .await
            .unwrap();
        assert_eq!(
            quote_index(&us, &a.aci(), T0).await,
            vec![format!("{}.{}", a.aci(), T0 + 11)]
        );
        let m = stored(&us, &a.aci(), &a.aci(), T0 + 11).await;
        expiry::remove(&us.store, &m, 1 << 20, &mut swept)
            .await
            .unwrap();
        let raw: Option<Vec<String>> = us
            .store
            .get("quoteidx", &format!("{}.{T0}", a.aci()))
            .await
            .unwrap();
        assert_eq!(raw, None, "an empty entry is deleted");
    });
}

#[test]
fn edit_replaces_ranges() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let bob = random_aci().service_id_string();
        let c = with_ranges(
            text("\u{FFFC} hello", T0),
            vec![range_mention(0, 1, &bob), range_style(2, 5, SPOILER)],
        );
        deliver(&rx, &us, &a, &c, T0).await;
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.ranges.len(), 2);

        // The edit's own ranges replace them; the old ones never apply.
        let e1 = T0 + 1_000;
        let mut ed = edit_message(T0, "hello there", e1);
        ed.data_message.as_mut().unwrap().body_ranges = vec![range_style(6, 5, SPOILER)];
        let ev = deliver(&rx, &us, &a, &edit_content(ed), e1).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(
            m.ranges,
            vec![BodyRange::Style {
                start: 6,
                length: 5,
                style: Style::Spoiler
            }]
        );
        assert_eq!(updated(&ev)[0].ranges.len(), 1);

        // An edit with no ranges leaves none; a held (early) edit carries
        // its ranges too.
        let e2 = T0 + 2_000;
        deliver(&rx, &us, &a, &edit_of(e1, "plain", e2), e2).await;
        assert!(stored(&us, &a.aci(), &a.aci(), T0).await.ranges.is_empty());

        let early_target = T0 + 5_000;
        let e3 = early_target + 1_000;
        let mut ed = edit_message(early_target, "early edit", e3);
        ed.data_message.as_mut().unwrap().body_ranges = vec![range_style(0, 5, SPOILER)];
        deliver(&rx, &us, &a, &edit_content(ed), e3).await;
        assert_eq!(rx.held_edit_count(), 1);
        alice_says(&rx, &us, &a, "orig", early_target).await;
        let m = stored(&us, &a.aci(), &a.aci(), early_target).await;
        assert_eq!(m.body, "early edit");
        assert_eq!(m.ranges.len(), 1);
    });
}

#[test]
fn edit_keeps_the_original_quote_only_if_the_edit_has_one() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "orig", T0).await;
        for (i, edit_has_quote) in [true, false].into_iter().enumerate() {
            let ts = T0 + 100 + 1_000 * i as u64;
            deliver(
                &rx,
                &us,
                &a,
                &reply_content("r", ts, quote_proto(T0, &a.aci(), "x")),
                ts,
            )
            .await;
            let before = stored_quote(&us, &a.aci(), &a.aci(), ts).await.unwrap();
            assert_eq!(before.text, "orig");
            let e = ts + 500;
            let mut ed = edit_message(ts, "edited reply", e);
            if edit_has_quote {
                // Not stored: a quote cannot be modified by an edit.
                ed.data_message.as_mut().unwrap().quote =
                    Some(quote_proto(T0 + 1, &a.aci(), "changed"));
            }
            deliver(&rx, &us, &a, &edit_content(ed), e).await;
            let m = stored(&us, &a.aci(), &a.aci(), ts).await;
            assert_eq!(m.body, "edited reply");
            if edit_has_quote {
                assert_eq!(m.quote, Some(before));
            } else {
                assert_eq!(m.quote, None);
            }
        }
    });
}

#[test]
fn edit_dropping_a_flagged_quote_removes_its_index_entry() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ts = T0 + 100;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", ts, quote_proto(T0, &a.aci(), "x")),
            ts,
        )
        .await;
        assert_eq!(quote_index(&us, &a.aci(), T0).await.len(), 1);
        deliver(&rx, &us, &a, &edit_of(ts, "no quote now", ts + 10), ts + 10).await;
        assert_eq!(stored(&us, &a.aci(), &a.aci(), ts).await.quote, None);
        assert!(quote_index(&us, &a.aci(), T0).await.is_empty());
    });
}

#[test]
fn debug_of_received_quotes_leaks_nothing() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let bob = random_aci().service_id_string();
        let mut q = quote_proto(T0, &bob, "very secret quote");
        q.body_ranges = vec![range_mention(0, 1, &bob)];
        deliver(&rx, &us, &a, &reply_content("r", T0 + 1, q), T0 + 1).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0 + 1).await;
        let dbg = format!("{m:?}");
        assert!(!dbg.contains(&bob) && !dbg.contains("very secret"));
    });
}

// ---- Fix round 1 ----

fn group_dm(mut c: sp::Content, master: [u8; 32]) -> sp::Content {
    dm_mut(&mut c).group_v2 = Some(sp::GroupContextV2 {
        master_key: Some(master.to_vec()),
        revision: Some(1),
        group_change: None,
    });
    c
}

#[test]
fn held_delete_of_a_held_edit_keeps_a_waiting_reply_from_copying() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let e1 = T0 + 1;
        // R quotes the edit's timestamp before anything of it is known.
        let t1 = T0 + 100;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", t1, quote_proto(e1, &a.aci(), "sender text")),
            t1,
        )
        .await;
        assert_eq!(quote_index(&us, &a.aci(), e1).await.len(), 1);
        // A held edit E(T+1) and a held delete naming it, then O(T).
        deliver(&rx, &us, &a, &edit_of(T0, "edited", e1), e1).await;
        deliver(&rx, &us, &a, &delete_of(e1, T0 + 2), T0 + 2).await;
        assert_eq!((rx.held_edit_count(), rx.held_delete_count()), (1, 1));
        let ev = deliver(&rx, &us, &a, &text("orig", T0), T0).await;
        assert!(stored(&us, &a.aci(), &a.aci(), T0).await.deleted);
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert!(q.referenced_not_found);
        assert_eq!(
            q.text, "sender text",
            "nothing is copied from a deleted original"
        );
        assert!(
            !updated(&ev).iter().any(|v| v.id.ends_with(&t1.to_string())),
            "the reply was not changed"
        );
        assert!(quote_index(&us, &a.aci(), e1).await.is_empty());
    });
}

#[test]
fn late_original_in_another_conversation_does_not_refresh_a_reply() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        let t1 = T0 + 100;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", t1, quote_proto(T0, &b.aci(), "sender text")),
            t1,
        )
        .await;
        assert_eq!(quote_index(&us, &b.aci(), T0).await.len(), 1);
        // The original turns up, but in the other contact's chat.
        deliver(&rx, &us, &b, &text("real", T0), T0).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert!(q.referenced_not_found);
        assert_eq!(q.text, "sender text");
        assert!(quote_index(&us, &b.aci(), T0).await.is_empty());
    });
}

#[test]
fn late_group_original_does_not_refresh_a_private_reply_naming_another_group() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let a = alice().await;
        establish(&a, &us, 1).await;
        let (m1, m2) = ([11u8; 32], [12u8; 32]);
        put_titled_group(&us.store, m1, "One").await;
        let mut q = quote_proto(T0, &us.aci_str(), "sender text");
        q.group_id = Some(group_identifier_of(&m1).to_vec());
        let t1 = T0 + 100;
        deliver(&rx, &us, &a, &reply_content("r", t1, q), t1).await;
        assert_eq!(quote_index(&us, &us.aci_str(), T0).await.len(), 1);
        // Our message at T arrives, in group two.
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                timestamp: Some(T0),
                message: Some(match group_dm(text("in two", T0), m2).content {
                    Some(sp::content::Content::DataMessage(dm)) => dm,
                    _ => unreachable!(),
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        deliver(&rx, &us, &ph, &c, T0).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert!(q.referenced_not_found);
        assert_eq!(q.text, "sender text");
        assert!(quote_index(&us, &us.aci_str(), T0).await.is_empty());
    });
}

#[test]
fn private_reply_ignores_an_original_in_the_direct_chat() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let master = [13u8; 32];
        put_titled_group(&us.store, master, "G").await;
        let mut m = sender_test_message(&a.aci(), &us.aci_str(), T0, true);
        m.body = "said in the direct chat".into();
        put_message(&us.store, &m).await.unwrap();
        us.store.put(NS_MSGIDX, &m.id, &a.aci()).await.unwrap();
        let mut q = quote_proto(T0, &us.aci_str(), "forged");
        q.group_id = Some(group_identifier_of(&master).to_vec());
        deliver(&rx, &us, &a, &reply_content("r", T0 + 1, q), T0 + 1).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 1).await.unwrap();
        assert!(q.referenced_not_found);
        assert_eq!(q.text, "forged");
    });
}

#[test]
fn settling_replies_propagates_storage_errors_and_keeps_the_entry() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let t1 = T0 + 100;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", t1, quote_proto(T0, &a.aci(), "x")),
            t1,
        )
        .await;
        let (fk, store, rx2) = fail_key_receiver(&us).await;
        fk.capture_next_put();
        let reply = stored(&us, &a.aci(), &a.aci(), t1).await;
        put_message(&store, &reply).await.unwrap();
        let r = rx2.settle_replies(&a.aci(), T0).await;
        assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");
        assert_eq!(quote_index(&us, &a.aci(), T0).await.len(), 1);
    });
}

#[test]
fn undecodable_reply_record_is_skipped_when_settling() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        for i in 0..2u64 {
            let ts = T0 + 100 + i;
            deliver(
                &rx,
                &us,
                &a,
                &reply_content("r", ts, quote_proto(T0, &a.aci(), "x")),
                ts,
            )
            .await;
        }
        us.store
            .put_encoded(
                &msg_ns(&a.aci()),
                &format!("{}.{}", a.aci(), T0 + 100),
                b"junk",
            )
            .await
            .unwrap();
        deliver(&rx, &us, &a, &text("orig", T0), T0).await;
        assert!(
            !stored_quote(&us, &a.aci(), &a.aci(), T0 + 101)
                .await
                .unwrap()
                .referenced_not_found
        );
        assert!(quote_index(&us, &a.aci(), T0).await.is_empty());
    });
}

#[test]
fn quote_index_entry_over_the_bound_reads_as_damaged() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let many: Vec<String> = (0..1000).map(|i| format!("x.{i}")).collect();
        us.store
            .put("quoteidx", &format!("{}.{T0}", a.aci()), &many)
            .await
            .unwrap();
        let t1 = T0 + 5;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", t1, quote_proto(T0, &a.aci(), "x")),
            t1,
        )
        .await;
        assert_eq!(
            quote_index(&us, &a.aci(), T0).await,
            vec![format!("{}.{t1}", a.aci())],
            "rejected whole, not truncated"
        );
    });
}

#[test]
fn empty_named_revision_falls_back_to_the_current_body() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        deliver(&rx, &us, &a, &data(None, T0, vec![pointer(3)]), T0).await;
        let e1 = T0 + 1_000;
        deliver(&rx, &us, &a, &edit_of(T0, "now with text", e1), e1).await;
        let t1 = T0 + 2_000;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", t1, quote_proto(T0, &a.aci(), "forged")),
            t1,
        )
        .await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert_eq!(q.text, "now with text");
    });
}

// --- History import and flagged replies (Task 3) ---

/// A live reply flagged because its original is not stored yet is settled
/// when the history import stores the original: the reply's quote is
/// re-copied in the import's commit, its index entry goes, and the reply
/// is reported as changed (so a screen replaces it).
#[test]
fn imported_original_settles_a_stored_flagged_reply() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let t1 = T0 + 100;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", t1, quote_proto(T0, &a.aci(), "sender text")),
            t1,
        )
        .await;
        let reply_id = format!("{}.{t1}", a.aci());
        assert_eq!(quote_index(&us, &a.aci(), T0).await, vec![reply_id.clone()]);
        let changed =
            import_items(&us, &rx, &a, vec![fx::from_bob(T0, "real text")], T0 + 500).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), t1).await.unwrap();
        assert!(!q.referenced_not_found);
        assert_eq!(q.text, "real text");
        assert!(quote_index(&us, &a.aci(), T0).await.is_empty());
        assert_eq!(changed, vec![reply_id]);
    });
}

/// A reply and its original in one archive are settled as live receive
/// settles them, whatever their order and the batch they fall in: the
/// reply is copied from the original, no index entry is left.
#[test]
fn replies_and_originals_of_one_archive_are_copied_in_any_order() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let (early, late) = (T0 - 100_000, T0 - 90_000);
        // A reply before its original, and one after; each with 250 other
        // messages between (a batch is 200).
        let r_before = T0 - 80_000;
        let r_after = T0 - 70_000;
        let mut items = vec![];
        items.push(fx::item_frame(fx::reply_item(
            r_before,
            fx::bquote(Some(early), fx::R_BOB, "excerpt"),
            "reply before",
        )));
        items.push(fx::from_bob(early, "first original"));
        items.extend((0..250u64).map(|i| fx::from_bob(T0 - 50_000 + i, "filler")));
        items.push(fx::from_bob(late, "second original"));
        items.extend((0..250u64).map(|i| fx::from_bob(T0 - 40_000 + i, "filler")));
        items.push(fx::item_frame(fx::reply_item(
            r_after,
            fx::bquote(Some(late), fx::R_BOB, "excerpt"),
            "reply after",
        )));
        // The same batch, reply first.
        let (near, r_near) = (T0 - 30_000, T0 - 31_000);
        items.push(fx::item_frame(fx::reply_item(
            r_near,
            fx::bquote(Some(near), fx::R_BOB, "excerpt"),
            "reply near",
        )));
        items.push(fx::from_bob(near, "near original"));
        let changed = import_items(&us, &rx, &a, items, T0).await;
        for (reply, want) in [
            (r_before, "first original"),
            (r_after, "second original"),
            (r_near, "near original"),
        ] {
            let q = stored_quote(&us, &a.aci(), &a.aci(), reply).await.unwrap();
            assert_eq!(q.text, want, "{reply}");
            assert!(!q.referenced_not_found, "{reply}");
        }
        assert!(
            us.store
                .list_with("quoteidx", |_| Ok(()))
                .await
                .unwrap()
                .is_empty()
        );
        // The settled replies are reported, a reply written after its
        // original is not (it was never shown stale).
        let id = |t: u64| format!("{}.{t}", a.aci());
        assert!(changed.contains(&id(r_before)));
        assert!(changed.contains(&id(r_near)));
    });
}

/// A quote that names an edit's timestamp (the newest, or an older
/// version's) is settled when the import stores the edited message: the
/// text is the version named.
#[test]
fn imported_edited_original_settles_replies_naming_its_versions() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let (base, latest) = (T0 - 9_000, T0 - 500);
        for (i, target) in [latest, base + 1].into_iter().enumerate() {
            let ts = T0 + 100 + i as u64;
            deliver(
                &rx,
                &us,
                &a,
                &reply_content("r", ts, quote_proto(target, &a.aci(), "sender text")),
                ts,
            )
            .await;
            assert_eq!(
                quote_index(&us, &a.aci(), target).await,
                vec![format!("{}.{ts}", a.aci())]
            );
        }
        import_items(
            &us,
            &rx,
            &a,
            vec![fx::item_frame(fx::many_revisions(base, 2, latest))],
            T0 + 1_000,
        )
        .await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 100)
            .await
            .unwrap();
        assert_eq!(q.text, "latest revision");
        let q = stored_quote(&us, &a.aci(), &a.aci(), T0 + 101)
            .await
            .unwrap();
        assert_eq!(q.text, "rev 1");
        assert!(
            us.store
                .list_with("quoteidx", |_| Ok(()))
                .await
                .unwrap()
                .is_empty()
        );
    });
}

/// A delete for everyone that arrived before the original (held) is applied
/// when the import stores it, and only then are waiting replies settled: no
/// reply is copied from the deleted original, and the entry is cleaned.
#[test]
fn held_delete_keeps_a_deleted_original_from_being_copied() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let (orig, reply) = (T0 - 9_000, T0 - 8_000);
        let d = T0 + 1_000;
        rx.handle(&send(&a, &us, &delete_of(orig, d), d).await, d)
            .await
            .unwrap();
        assert_eq!(rx.held_delete_count(), 1);
        import_items(
            &us,
            &rx,
            &a,
            vec![
                fx::item_frame(fx::reply_item(
                    reply,
                    fx::bquote(Some(orig), fx::R_BOB, "sender excerpt"),
                    "r",
                )),
                fx::from_bob(orig, "secret"),
            ],
            T0 + 2_000,
        )
        .await;
        assert!(stored(&us, &a.aci(), &a.aci(), orig).await.deleted);
        let q = stored_quote(&us, &a.aci(), &a.aci(), reply).await.unwrap();
        // Nothing of a deleted original, not even the sender's excerpt.
        assert_wiped(&q, &a.aci(), orig);
        assert!(
            us.store
                .list_with("quoteidx", |_| Ok(()))
                .await
                .unwrap()
                .is_empty()
        );
    });
}

/// An original that the same archive has as deleted for everyone, written
/// into an empty slot, is never copied from: the reply (before or after it)
/// keeps none of the sender's text either (final wave) and leaves no index
/// entry.
#[test]
fn imported_tombstone_in_an_empty_slot_is_not_copied_from() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let (orig, before, after) = (T0 - 9_000, T0 - 8_000, T0 - 7_000);
        let q = || fx::bquote(Some(orig), fx::R_BOB, "sender excerpt");
        import_items(
            &us,
            &rx,
            &a,
            vec![
                fx::item_frame(fx::reply_item(before, q(), "r1")),
                fx::item_frame(fx::remote_deleted(
                    orig,
                    fx::incoming(orig + 1, true),
                    fx::R_BOB,
                )),
                fx::item_frame(fx::reply_item(after, q(), "r2")),
            ],
            T0,
        )
        .await;
        assert!(stored(&us, &a.aci(), &a.aci(), orig).await.deleted);
        for ts in [before, after] {
            let q = stored_quote(&us, &a.aci(), &a.aci(), ts).await.unwrap();
            assert_wiped(&q, &a.aci(), orig);
        }
        assert!(
            us.store
                .list_with("quotedby", |_| Ok(()))
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            us.store
                .list_with("quoteidx", |_| Ok(()))
                .await
                .unwrap()
                .is_empty()
        );
    });
}

// ------------------------------------------------ final wave: `quotedby`

/// The `quotedby` entry under `<author>.<ts>`: (reply ids, overflowed).
async fn quoted_by(us: &Us, author: &str, ts: u64) -> Option<(Vec<String>, bool)> {
    us.store
        .get::<(Vec<String>, bool)>("quotedby", &format!("{author}.{ts}"))
        .await
        .unwrap()
}

/// A quote whose copied content is gone: author and target kept, text,
/// ranges and attachment summary cleared, flagged not found.
fn assert_wiped(q: &Quote, author: &str, target_ts: u64) {
    assert_eq!((q.author.as_str(), q.target_ts), (author, target_ts));
    assert!(q.text.is_empty(), "text wiped");
    assert!(q.ranges.is_empty(), "ranges wiped");
    assert!(q.attachments.is_empty(), "attachment summary wiped");
    assert!(q.referenced_not_found, "shown as not found");
}

/// The quote box a page shows for `m`: Desktop's not-found state, nothing
/// of the original's content.
async fn assert_not_found_view(us: &Us, m: &Message) {
    let v = named_view(&us.store, m, &mut MemberNames::default()).await;
    let q = v.quote.expect("the box stays (author and warning)");
    assert!(q.text.is_empty() && q.ranges.is_empty());
    assert!(q.attachment.is_none() && q.file_name.is_none());
    assert_ne!(q.state, crate::model::QuoteState::Normal);
    assert!(q.target_id.is_none());
}

fn group_ctx(master: [u8; 32]) -> sp::GroupContextV2 {
    sp::GroupContextV2 {
        master_key: Some(master.to_vec()),
        revision: Some(1),
        group_change: None,
    }
}

fn quote_with_file(target: u64, author: &str, text: &str) -> sp::data_message::Quote {
    let mut q = quote_proto(target, author, text);
    q.attachments = vec![sp::data_message::quote::QuotedAttachment {
        content_type: Some("application/pdf".into()),
        file_name: Some("SECRET-plan.pdf".into()),
        thumbnail: None,
    }];
    q
}

#[test]
fn deleting_an_original_wipes_the_copied_quotes_of_its_replies() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let master = [5u8; 32];
        let gid = group_identifier_of(&master);
        put_titled_group(&us.store, master, "Club").await;
        let g = crate::receive::group_conversation_id(&master);
        // Our message in the group, edited once (a reply may name either
        // version), with a spoiler.
        let me = us.aci_str();
        let e1 = T0 + 50;
        let mut orig = sender_test_message(&g, &me, T0, true);
        orig.body = "SECRET now".into();
        orig.ranges = vec![q_spoiler(0, 6)];
        orig.revisions = vec![crate::model::Revision {
            ts: T0,
            body: "SECRET before".into(),
            attachments: vec![],
            ranges: vec![],
        }];
        orig.edited_at = Some(e1);
        store_with_index(&us.store, &orig).await;
        crate::receive::put_edit_index(&us.store, &orig)
            .await
            .unwrap();
        // Alice in the group, Alice privately (1:1), Alice naming the edit.
        let mut c = reply_content("r1", T0 + 100, quote_with_file(T0, &me, "x"));
        dm_mut(&mut c).group_v2 = Some(group_ctx(master));
        deliver(&rx, &us, &a, &c, T0 + 100).await;
        let mut pq = quote_with_file(T0, &me, "x");
        pq.group_id = Some(gid.to_vec());
        deliver(&rx, &us, &a, &reply_content("r2", T0 + 101, pq), T0 + 101).await;
        let mut c = reply_content("r3", T0 + 102, quote_proto(e1, &me, "x"));
        dm_mut(&mut c).group_v2 = Some(group_ctx(master));
        deliver(&rx, &us, &a, &c, T0 + 102).await;
        let replies = [
            (g.clone(), T0 + 100, T0),
            (a.aci(), T0 + 101, T0),
            (g.clone(), T0 + 102, e1),
        ];
        for (conv, ts, _) in &replies {
            let q = stored_quote(&us, conv, &a.aci(), *ts).await.unwrap();
            assert!(q.text.starts_with("SECRET"), "copied from the original");
        }
        let ids =
            |ts: &[u64]| -> Vec<String> { ts.iter().map(|t| format!("{}.{t}", a.aci())).collect() };
        assert_eq!(
            quoted_by(&us, &me, T0).await,
            Some((ids(&[T0 + 100, T0 + 101]), false))
        );
        assert_eq!(
            quoted_by(&us, &me, e1).await,
            Some((ids(&[T0 + 102]), false))
        );

        // Our phone deletes it for everyone.
        let d = T0 + 2_000;
        let mut del = sync_delete(&g, T0, d);
        if let Some(sp::content::Content::SyncMessage(sm)) = &mut del.content
            && let Some(sp::sync_message::Content::Sent(s)) = &mut sm.content
        {
            s.message.as_mut().unwrap().group_v2 = Some(group_ctx(master));
        }
        let ev = deliver(&rx, &us, &ph, &del, d).await;
        assert!(stored(&us, &g, &me, T0).await.deleted);
        for (conv, ts, target) in &replies {
            let m = stored(&us, conv, &a.aci(), *ts).await;
            assert_wiped(m.quote.as_ref().unwrap(), &me, *target);
            assert_not_found_view(&us, &m).await;
        }
        // One MessageUpdated per reply (and the tombstone); nothing of the
        // deleted text anywhere in the events.
        let up = updated(&ev);
        assert_eq!(up.len(), 4, "{ev:?}");
        let json = serde_json::to_string(&ev).unwrap();
        assert!(!json.contains("SECRET"), "{json}");
        assert_eq!(quoted_by(&us, &me, T0).await, None, "entry gone");
        assert_eq!(quoted_by(&us, &me, e1).await, None, "edit's entry gone");
    });
}

#[test]
fn an_expired_original_wipes_the_copied_quotes_of_its_replies() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        alice_says(&rx, &us, &a, "SECRET original", T0).await;
        let mut orig = stored(&us, &a.aci(), &a.aci(), T0).await;
        // Alice's reply and our own (a transcript from the phone).
        let q = || quote_with_file(T0, &a.aci(), "x");
        deliver(&rx, &us, &a, &reply_content("r1", T0 + 1, q()), T0 + 1).await;
        let mut c = sync_text(&a.aci(), "r2", T0 + 2, None);
        if let Some(sp::content::Content::SyncMessage(sm)) = &mut c.content
            && let Some(sp::sync_message::Content::Sent(s)) = &mut sm.content
        {
            s.message.as_mut().unwrap().quote = Some(q());
        }
        deliver(&rx, &us, &ph, &c, T0 + 2).await;
        let r1 = format!("{}.{}", a.aci(), T0 + 1);
        let r2 = format!("{}.{}", us.aci_str(), T0 + 2);
        assert_eq!(
            quoted_by(&us, &a.aci(), T0).await,
            Some((vec![r1.clone(), r2.clone()], false))
        );
        // The original's timer runs out.
        orig.expires_in_ms = Some(1_000);
        orig.expires_at = Some(T0 + 10);
        put_message(&us.store, &orig).await.unwrap();
        crate::expiry::track(&us.store, &orig).await.unwrap();
        let out =
            crate::expiry::sweep_with(&us.store, T0 + 20, 1024, "", &std::cell::Cell::default())
                .await
                .unwrap();
        assert_eq!(out.removed, vec![orig.id.clone()]);
        for (author, ts) in [(a.aci(), T0 + 1), (us.aci_str(), T0 + 2)] {
            let m = stored(&us, &a.aci(), &author, ts).await;
            assert_wiped(m.quote.as_ref().unwrap(), &a.aci(), T0);
            assert_not_found_view(&us, &m).await;
        }
        let mut cleared: Vec<String> = out.cleared.iter().map(|m| m.id.clone()).collect();
        cleared.sort();
        let mut want = vec![r1, r2];
        want.sort();
        assert_eq!(cleared, want, "the client emits MessageUpdated for these");
        assert!(
            out.cleared
                .iter()
                .all(|m| m.quote.as_ref().unwrap().text.is_empty())
        );
        assert!(
            !serde_json::to_string(&out.events)
                .unwrap()
                .contains("SECRET")
        );
        assert_eq!(quoted_by(&us, &a.aci(), T0).await, None, "entry gone");
    });
}

#[test]
fn an_import_tombstone_wipes_the_copied_quotes_of_stored_replies() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let t = T0 - 9_000;
        alice_says(&rx, &us, &a, "SECRET original", t).await;
        let q = || quote_with_file(t, &a.aci(), "x");
        deliver(&rx, &us, &a, &reply_content("r1", T0 + 1, q()), T0 + 1).await;
        let mut c = sync_text(&a.aci(), "r2", T0 + 2, None);
        if let Some(sp::content::Content::SyncMessage(sm)) = &mut c.content
            && let Some(sp::sync_message::Content::Sent(s)) = &mut sm.content
        {
            s.message.as_mut().unwrap().quote = Some(q());
        }
        deliver(&rx, &us, &ph, &c, T0 + 2).await;
        let r1 = format!("{}.{}", a.aci(), T0 + 1);
        let r2 = format!("{}.{}", us.aci_str(), T0 + 2);
        assert_eq!(
            quoted_by(&us, &a.aci(), t).await,
            Some((vec![r1.clone(), r2.clone()], false))
        );
        // The archive has the original as deleted for everyone.
        let changed = import_items(
            &us,
            &rx,
            &a,
            vec![fx::item_frame(fx::remote_deleted(
                t,
                fx::incoming(t + 1, true),
                fx::R_BOB,
            ))],
            T0 + 500,
        )
        .await;
        assert!(stored(&us, &a.aci(), &a.aci(), t).await.deleted);
        for (author, ts) in [(a.aci(), T0 + 1), (us.aci_str(), T0 + 2)] {
            let m = stored(&us, &a.aci(), &author, ts).await;
            assert_wiped(m.quote.as_ref().unwrap(), &a.aci(), t);
            assert_not_found_view(&us, &m).await;
        }
        // Reported as changed: the client replaces what a screen shows.
        for id in [&r1, &r2] {
            assert!(changed.contains(id), "{changed:?}");
        }
        assert_eq!(quoted_by(&us, &a.aci(), t).await, None, "entry gone");
    });
}

#[test]
fn an_overflowed_quotedby_entry_scans_the_originals_conversation() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "SECRET original", T0).await;
        let n = crate::receive::MAX_QUOTE_REPLIES as u64 + 3;
        for i in 0..n {
            let ts = T0 + 1 + i;
            let c = reply_content("r", ts, quote_proto(T0, &a.aci(), "x"));
            deliver(&rx, &us, &a, &c, ts).await;
        }
        let (ids, overflow) = quoted_by(&us, &a.aci(), T0).await.unwrap();
        assert_eq!(ids.len(), crate::receive::MAX_QUOTE_REPLIES);
        assert!(overflow, "the entry records that replies were left out");
        let d = T0 + 2_000;
        let ev = deliver(&rx, &us, &a, &delete_of(T0, d), d).await;
        for i in 0..n {
            let m = stored(&us, &a.aci(), &a.aci(), T0 + 1 + i).await;
            assert_wiped(m.quote.as_ref().unwrap(), &a.aci(), T0);
        }
        assert_eq!(
            updated(&ev).len() as u64,
            n + 1,
            "every reply, and the tombstone"
        );
        assert!(!serde_json::to_string(&ev).unwrap().contains("SECRET"));
        assert_eq!(quoted_by(&us, &a.aci(), T0).await, None);
    });
}

#[test]
fn the_view_hides_a_quote_whose_original_is_a_tombstone() {
    // The backstop: a reply that kept the original's text (stored before
    // the index, or beyond its bound) shows nothing of it once the original
    // is a tombstone.
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let author = random_aci().service_id_string();
        let me = random_aci().service_id_string();
        let conv = "g:00";
        let mut gone = sender_test_message(conv, &author, 70, false);
        gone.body.clear();
        gone.deleted = true;
        store_with_index(&store, &gone).await;
        let mut r = sender_test_message(conv, &me, 100, false);
        let mut q = quote_of(&author, 70, "SECRET \u{fffc}");
        q.ranges = vec![q_spoiler(0, 6), q_mention(7, 1, &me)];
        q.attachments = vec![crate::model::QuotedAttachment {
            content_type: "application/pdf".into(),
            file_name: Some("SECRET.pdf".into()),
        }];
        r.quote = Some(q);
        for listed in [false, true] {
            let mut names = page_names(&store, conv, listed).await;
            let v = named_view(&store, &r, &mut names).await;
            let qv = v.quote.as_ref().expect("the box with its warning");
            assert_eq!(qv.state, crate::model::QuoteState::Deleted);
            assert!(qv.text.is_empty() && qv.ranges.is_empty());
            assert!(qv.attachment.is_none() && qv.file_name.is_none());
            assert!(!serde_json::to_string(&v).unwrap().contains("SECRET"));
        }
    });
}

/// Minor 4 (final wave): a reply that a held edit's timestamp settles when
/// the import stores the edited original is reported as changed.
#[test]
fn import_reports_replies_settled_by_a_held_edit() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let (orig, e) = (T0 - 9_000, T0 - 8_000);
        // The edit arrives before its original (held), then a reply naming
        // the edit's timestamp (flagged, indexed under it).
        deliver(&rx, &us, &a, &edit_of(orig, "edited text", e), e).await;
        assert_eq!(rx.held_edit_count(), 1);
        let r = T0 + 10;
        deliver(
            &rx,
            &us,
            &a,
            &reply_content("r", r, quote_proto(e, &a.aci(), "x")),
            r,
        )
        .await;
        let reply_id = format!("{}.{r}", a.aci());
        assert_eq!(quote_index(&us, &a.aci(), e).await, vec![reply_id.clone()]);
        let changed = import_items(&us, &rx, &a, vec![fx::from_bob(orig, "first")], T0 + 500).await;
        let q = stored_quote(&us, &a.aci(), &a.aci(), r).await.unwrap();
        assert_eq!(q.text, "edited text", "settled by the held edit");
        assert!(changed.contains(&reply_id), "{changed:?}");
        // Copied now: indexed under the edit's timestamp.
        assert_eq!(
            quoted_by(&us, &a.aci(), e).await,
            Some((vec![reply_id], false))
        );
    });
}

/// A reply leaves its original's `quotedby` entry with it (delete, expiry)
/// or with its quote (an edit without one); an empty entry is deleted.
#[test]
fn a_reply_leaves_the_quotedby_entry_when_it_or_its_quote_goes() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "original", T0).await;
        for i in 0..3u64 {
            let ts = T0 + 10 + i;
            let c = reply_content("r", ts, quote_proto(T0, &a.aci(), "x"));
            deliver(&rx, &us, &a, &c, ts).await;
        }
        let id = |i: u64| format!("{}.{}", a.aci(), T0 + 10 + i);
        assert_eq!(
            quoted_by(&us, &a.aci(), T0).await,
            Some((vec![id(0), id(1), id(2)], false))
        );
        // Deleted for everyone.
        let d = T0 + 1_000;
        deliver(&rx, &us, &a, &delete_of(T0 + 10, d), d).await;
        assert_eq!(
            quoted_by(&us, &a.aci(), T0).await,
            Some((vec![id(1), id(2)], false))
        );
        // Expired.
        let m = stored(&us, &a.aci(), &a.aci(), T0 + 11).await;
        let mut swept = expiry::Swept::default();
        expiry::remove(&us.store, &m, 1 << 20, &mut swept)
            .await
            .unwrap();
        assert!(
            swept.cleared.is_empty(),
            "a reply's removal wipes no other quote"
        );
        assert_eq!(
            quoted_by(&us, &a.aci(), T0).await,
            Some((vec![id(2)], false))
        );
        // Edited without a quote.
        let e = T0 + 2_000;
        deliver(&rx, &us, &a, &edit_of(T0 + 12, "no quote now", e), e).await;
        assert_eq!(stored_quote(&us, &a.aci(), &a.aci(), T0 + 12).await, None);
        assert_eq!(quoted_by(&us, &a.aci(), T0).await, None, "empty: deleted");
    });
}

// ---- Receiving reactions (signal-facts section 5) ----

const THUMB: &str = "\u{1F44D}";
const HEART: &str = "\u{2764}\u{FE0F}";
const LAUGH: &str = "\u{1F602}";

fn reaction_proto(
    author: &str,
    target: u64,
    emoji: Option<&str>,
    remove: bool,
    ts: u64,
) -> sp::DataMessage {
    sp::DataMessage {
        timestamp: Some(ts),
        reaction: Some(sp::data_message::Reaction {
            emoji: emoji.map(Into::into),
            remove: Some(remove),
            target_author_aci: Some(author.into()),
            target_sent_timestamp: Some(target),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// A live reaction of the sender to `author`'s message `target`, sent at `ts`.
fn react(author: &str, target: u64, emoji: &str, ts: u64) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(reaction_proto(
            author,
            target,
            Some(emoji),
            false,
            ts,
        ))),
        ..Default::default()
    }
}

fn unreact(author: &str, target: u64, emoji: &str, ts: u64) -> sp::Content {
    let mut c = react(author, target, emoji, ts);
    dm_mut(&mut c).reaction.as_mut().unwrap().remove = Some(true);
    c
}

/// Our phone's transcript of its reaction, sent to `dest`.
fn sync_react(
    dest: &str,
    author: &str,
    target: u64,
    emoji: &str,
    remove: bool,
    ts: u64,
) -> sp::Content {
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
            destination_service_id: Some(dest.into()),
            timestamp: Some(ts),
            message: Some(reaction_proto(author, target, Some(emoji), remove, ts)),
            ..Default::default()
        })),
        ..Default::default()
    })
}

fn pairs(m: &Message) -> Vec<(String, String, u64)> {
    m.reactions
        .iter()
        .map(|r| (r.reactor.clone(), r.emoji.clone(), r.sent_ts))
        .collect()
}

/// Give group `key` a fetched state whose members are `members`.
async fn set_members(us: &Us, key: [u8; 32], members: &[String]) {
    let members = members
        .iter()
        .map(|s| match ServiceId::parse_from_service_id_string(s) {
            Some(ServiceId::Aci(a)) => (a, false),
            _ => panic!("not an aci"),
        })
        .collect();
    let state = crate::model::StoredGroupState {
        revision: 1,
        server_title: None,
        timer_secs: None,
        announcements_only: false,
        terminated: false,
        members,
        our_status: crate::groups::state::MembershipStatus::Member { admin: false },
        endorsements: None,
        fetched_at_secs: 0,
        timer_revision: 1,
        avatar_path: None,
    };
    let info = GroupInfo {
        title: None,
        master_key: key,
        state: Some(state),
    };
    put_group(&us.store, &info).await.unwrap();
}

/// Alice's "hello" at T0 in a 1:1 chat; returns (rx).
#[test]
fn reaction_adds_a_chip() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let t = T0 + 100;
        let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert!(ev.iter().all(|e| !matches!(e, Event::MessageAdded { .. })));
        let chips = up[0].reactions.as_ref().unwrap().chips.clone();
        assert_eq!(
            (chips.len(), chips[0].emoji.as_str(), chips[0].count),
            (1, THUMB, 1)
        );
        assert!(!chips[0].mine);
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(a.aci(), THUMB.into(), t)]);
        assert_eq!(
            us.messages(&a.aci()).await.len(),
            1,
            "no message of its own"
        );
    });
}

#[test]
fn second_reaction_replaces_first() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let t = T0 + 100;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        let t2 = t + 100;
        let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0, HEART, t2), t2).await;
        assert_eq!(updated(&ev).len(), 1);
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(a.aci(), HEART.into(), t2)]);
        // As Desktop: the last arrival wins, an older timestamp too.
        let t3 = t - 50;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, LAUGH, t3), t3).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(a.aci(), LAUGH.into(), t3)]);
    });
}

#[test]
fn removal_removes_chip() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let t = T0 + 100;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        // Unconditional: the emoji and timestamp are not compared.
        let t2 = t - 10;
        let ev = deliver(&rx, &us, &a, &unreact(&a.aci(), T0, HEART, t2), t2).await;
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert!(up[0].reactions.is_none());
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
        // Nothing stored: a no-op, no event.
        let ev = deliver(&rx, &us, &a, &unreact(&a.aci(), T0, HEART, t2 + 1), t2 + 1).await;
        assert!(updated(&ev).is_empty());
    });
}

#[test]
fn older_reaction_does_not_override_newer() {
    // Facts 5.4: only our own reaction from a sync transcript.
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let me = us.aci_str();
        let react_at = |emoji: &str, remove: bool, ts: u64| {
            sync_react(&a.aci(), &a.aci(), T0, emoji, remove, ts)
        };
        let t = T0 + 1_000;
        deliver(&rx, &us, &ph, &react_at(HEART, false, t), t).await;
        // An older add arrives late: the stored one stays.
        let ev = deliver(&rx, &us, &ph, &react_at(LAUGH, false, t - 500), t + 1).await;
        assert!(updated(&ev).is_empty(), "nothing changed");
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(me.clone(), HEART.into(), t)]);
        // A tie goes to the new one.
        deliver(&rx, &us, &ph, &react_at(LAUGH, false, t), t + 2).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(me.clone(), LAUGH.into(), t)]);
        // An older removal does not remove; a removal at the stored ts does.
        deliver(&rx, &us, &ph, &react_at(LAUGH, true, t - 1), t + 3).await;
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.reactions.len(), 1);
        let ev = deliver(&rx, &us, &ph, &react_at(LAUGH, true, t), t + 4).await;
        assert_eq!(updated(&ev).len(), 1);
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
    });
}

#[test]
fn winner_moves_to_the_end_even_when_stored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let me = us.aci_str();
        let t = T0 + 1_000;
        deliver(
            &rx,
            &us,
            &ph,
            &sync_react(&a.aci(), &a.aci(), T0, HEART, false, t),
            t,
        )
        .await;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t + 5), t + 5).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.reactions[0].reactor, me);
        // Our older add loses, the stored one is re-pushed at the end.
        let ev = deliver(
            &rx,
            &us,
            &ph,
            &sync_react(&a.aci(), &a.aci(), T0, LAUGH, false, t - 1),
            t + 6,
        )
        .await;
        assert_eq!(updated(&ev).len(), 1);
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(
            pairs(&m),
            vec![(a.aci(), THUMB.into(), t + 5), (me, HEART.into(), t)]
        );
    });
}

#[test]
fn non_member_reaction_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        let c = alice().await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        establish(&c, &us, 2).await;
        let key = [7u8; 32];
        let gid = group_conversation_id(&key);
        let hi = in_group(text("from alice", T0), key, 1);
        deliver(&rx, &us, &a, &hi, T0).await;
        set_members(&us, key, &[a.aci(), b.aci()]).await;
        let t = T0 + 10;
        let ev = deliver(
            &rx,
            &us,
            &c,
            &in_group(react(&a.aci(), T0, THUMB, t), key, 1),
            t,
        )
        .await;
        assert!(updated(&ev).is_empty());
        assert_eq!(
            rx.held_reaction_count(),
            0,
            "refused with the target present: not held"
        );
        assert!(stored(&us, &gid, &a.aci(), T0).await.reactions.is_empty());
        let ev = deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&a.aci(), T0, THUMB, t), key, 1),
            t,
        )
        .await;
        assert_eq!(updated(&ev).len(), 1);
        // A group whose state is not fetched: held until it is (below).
        let key2 = [8u8; 32];
        let gid2 = group_conversation_id(&key2);
        deliver(
            &rx,
            &us,
            &a,
            &in_group(text("again", T0 + 20), key2, 1),
            T0 + 20,
        )
        .await;
        let ev = deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&a.aci(), T0 + 20, THUMB, t), key2, 1),
            t,
        )
        .await;
        assert!(updated(&ev).is_empty());
        assert!(
            stored(&us, &gid2, &a.aci(), T0 + 20)
                .await
                .reactions
                .is_empty()
        );
    });
}

#[test]
fn reaction_in_other_conversation_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let key = [9u8; 32];
        set_members(&us, key, &[a.aci(), b.aci()]).await;
        let t = T0 + 10;
        // Bob names Alice's 1:1 message from direct chat with Bob.
        let ev = deliver(&rx, &us, &b, &react(&a.aci(), T0, THUMB, t), t).await;
        assert!(updated(&ev).is_empty());
        // Alice names it from a group.
        let ev = deliver(
            &rx,
            &us,
            &a,
            &in_group(react(&a.aci(), T0, THUMB, t), key, 1),
            t + 1,
        )
        .await;
        assert!(updated(&ev).is_empty());
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
        assert_eq!(rx.held_reaction_count(), 0);
    });
}

#[test]
fn reaction_to_deleted_message_as_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let d = T0 + 50;
        deliver(&rx, &us, &a, &delete_of(T0, d), d).await;
        let t = T0 + 100;
        let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        assert!(updated(&ev).is_empty());
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
        assert_eq!(
            rx.held_reaction_count(),
            0,
            "the target exists: ignored, not held"
        );
    });
}

#[test]
fn delete_wipes_reactions() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let t = T0 + 100;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.reactions.len(), 1);
        let d = T0 + 200;
        let ev = deliver(&rx, &us, &a, &delete_of(T0, d), d).await;
        let up = updated(&ev);
        assert!(up[0].deleted && up[0].reactions.is_none());
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(m.deleted && m.reactions.is_empty());
    });
}

#[test]
fn invalid_emoji_rejected() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let long = THUMB.repeat(100);
        let bad = [
            "lol",
            "\u{2764}",
            "\u{202E}\u{1F44D}",
            "\u{1F44D}\u{1F44D}",
            "\u{1F44D} ",
            "",
            long.as_str(),
        ];
        for (i, e) in bad.iter().enumerate() {
            let t = T0 + 100 + i as u64;
            let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0, e, t), t).await;
            assert!(updated(&ev).is_empty(), "{i}");
        }
        // No emoji at all.
        let c = sp::Content {
            content: Some(sp::content::Content::DataMessage(reaction_proto(
                &a.aci(),
                T0,
                None,
                false,
                T0 + 500,
            ))),
            ..Default::default()
        };
        assert!(updated(&deliver(&rx, &us, &a, &c, T0 + 500).await).is_empty());
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
        // A removal with an invalid emoji removes nothing.
        let t = T0 + 600;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        deliver(&rx, &us, &a, &unreact(&a.aci(), T0, "lol", t + 1), t + 1).await;
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.reactions.len(), 1);
        // Missing target timestamp or author: ignored.
        let mut c = react(&a.aci(), 0, THUMB, t + 2);
        assert!(updated(&deliver(&rx, &us, &a, &c, t + 2).await).is_empty());
        dm_mut(&mut c).reaction.as_mut().unwrap().target_author_aci = None;
        dm_mut(&mut c)
            .reaction
            .as_mut()
            .unwrap()
            .target_sent_timestamp = Some(T0);
        assert!(updated(&deliver(&rx, &us, &a, &c, t + 3).await).is_empty());
        assert_eq!(rx.held_reaction_count(), 0);
    });
}

#[test]
fn early_reaction_held_and_applied() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let t = T0 + 100;
        let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        assert!(ev.is_empty());
        assert_eq!(rx.held_reaction_count(), 1);
        let t2 = t + 5;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, HEART, t2), t2).await;
        assert_eq!(rx.held_reaction_count(), 2);
        let ev = deliver(&rx, &us, &a, &text("hello", T0), T0).await;
        assert_eq!(rx.held_reaction_count(), 0);
        // Replayed in arrival order: the last arrival wins.
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(a.aci(), HEART.into(), t2)]);
        let up = updated(&ev);
        assert_eq!(
            up.last().unwrap().reactions.as_ref().unwrap().chips[0].emoji,
            HEART
        );
        // A held delete wins.
        let t3 = T0 + 1_000;
        deliver(&rx, &us, &a, &react(&a.aci(), t3, THUMB, t3 + 1), t3 + 1).await;
        deliver(&rx, &us, &a, &delete_of(t3, t3 + 2), t3 + 2).await;
        deliver(&rx, &us, &a, &text("late", t3), t3).await;
        let m = stored(&us, &a.aci(), &a.aci(), t3).await;
        assert!(m.deleted && m.reactions.is_empty());
        assert_eq!(rx.held_reaction_count(), 0);
    });
}

/// A reaction that arrived before its target was stored (held in memory) is
/// applied when the history import stores the target, after the archive's
/// own reactions and as a live arrival would be (the last arrival wins;
/// for others a removal is unconditional): the changed message is reported.
/// A held delete still wins. A held reaction for a message the archive has
/// as deleted for everyone is dropped, not kept.
#[test]
fn held_live_reaction_applies_to_imported_message() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let (plain, deleted, nobody) = (T0 - 9_000, T0 - 8_000, T0 - 7_000);
        let t = T0 + 100;
        // Alice reacts twice to the first, once to the second, which she
        // also deletes; a third has no reaction held.
        deliver(&rx, &us, &a, &react(&a.aci(), plain, THUMB, t), t).await;
        deliver(&rx, &us, &a, &react(&a.aci(), plain, HEART, t + 1), t + 1).await;
        deliver(&rx, &us, &a, &react(&a.aci(), deleted, THUMB, t + 2), t + 2).await;
        deliver(&rx, &us, &a, &delete_of(deleted, t + 3), t + 3).await;
        // And one for a message the archive has as a tombstone.
        let gone = T0 - 6_000;
        deliver(&rx, &us, &a, &react(&a.aci(), gone, THUMB, t + 4), t + 4).await;
        assert_eq!(rx.held_reaction_count(), 4);
        let changed = import_items(
            &us,
            &rx,
            &a,
            vec![
                fx::bob_with_reactions(plain, vec![fx::breaction("\u{1f602}", fx::R_SELF, 50, 1)]),
                fx::from_bob(deleted, "to be deleted"),
                fx::from_bob(nobody, "quiet"),
                fx::item_frame(fx::chat_item(
                    fx::C_BOB,
                    fx::R_BOB,
                    gone,
                    fx::incoming(gone + 1, true),
                    crate::backup::proto::chat_item::Item::RemoteDeletedMessage(
                        crate::backup::proto::RemoteDeletedMessage {},
                    ),
                )),
            ],
            T0,
        )
        .await;
        assert_eq!(rx.held_reaction_count(), 0, "applied or dropped, none left");
        let mut want = vec![
            format!("{}.{plain}", a.aci()),
            format!("{}.{deleted}", a.aci()),
        ];
        want.sort();
        let mut got = changed.clone();
        got.sort();
        got.dedup();
        assert_eq!(got, want, "reported, the quiet one not");
        // The archive's reaction first, then the held ones in arrival order:
        // Alice's last arrival replaced nothing of ours and is the newest.
        let m = stored(&us, &a.aci(), &a.aci(), plain).await;
        assert_eq!(
            pairs(&m),
            vec![
                (us.aci.service_id_string(), "\u{1f602}".into(), 50),
                (a.aci(), HEART.into(), t + 1),
            ]
        );
        let m = stored(&us, &a.aci(), &a.aci(), deleted).await;
        assert!(m.deleted && m.reactions.is_empty(), "the held delete wins");
        let m = stored(&us, &a.aci(), &a.aci(), nobody).await;
        assert!(m.reactions.is_empty());
        let m = stored(&us, &a.aci(), &a.aci(), gone).await;
        assert!(m.deleted && m.reactions.is_empty());
    });
}

#[test]
fn held_reactions_are_bounded_and_cleared_on_lock() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        for i in 0..130u64 {
            let t = T0 + 1_000 + i;
            deliver(&rx, &us, &a, &react(&a.aci(), T0 + i, THUMB, t), t).await;
        }
        assert_eq!(rx.held_reaction_count(), 128);
        // The oldest were dropped: T0 gets nothing, T0 + 129 gets its own.
        alice_says(&rx, &us, &a, "first", T0).await;
        alice_says(&rx, &us, &a, "last", T0 + 129).await;
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
        assert_eq!(
            stored(&us, &a.aci(), &a.aci(), T0 + 129)
                .await
                .reactions
                .len(),
            1
        );
        assert_eq!(rx.held_reaction_count(), 127);
        rx.clear_held_state();
        assert_eq!(rx.held_reaction_count(), 0);
        deliver(
            &rx,
            &us,
            &a,
            &react(&a.aci(), T0 + 500, THUMB, T0 + 5_000),
            T0 + 5_000,
        )
        .await;
        assert_eq!(rx.held_reaction_count(), 1);
        rx.wipe().await.unwrap();
        assert_eq!(rx.held_reaction_count(), 0);
    });
}

#[test]
fn sync_transcript_reaction_applies() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let t = T0 + 100;
        let c = sync_react(&a.aci(), &a.aci(), T0, THUMB, false, t);
        let ev = deliver(&rx, &us, &ph, &c, t).await;
        let up = updated(&ev);
        assert_eq!(up.len(), 1, "{ev:?}");
        assert!(up[0].reactions.as_ref().unwrap().chips[0].mine);
        // Only from our own account.
        let ev = deliver(&rx, &us, &a, &c, t + 1).await;
        assert!(updated(&ev).is_empty());
        // Into another conversation: ignored.
        let b = alice().await;
        let c = sync_react(&b.aci(), &a.aci(), T0, HEART, false, t + 2);
        assert!(updated(&deliver(&rx, &us, &ph, &c, t + 2).await).is_empty());
        assert_eq!(rx.held_reaction_count(), 0);
        // Remove ours.
        let c = sync_react(&a.aci(), &a.aci(), T0, THUMB, true, t + 3);
        assert_eq!(updated(&deliver(&rx, &us, &ph, &c, t + 3).await).len(), 1);
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
    });
}

#[test]
fn reaction_to_our_outgoing_message() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        deliver(&rx, &us, &ph, &sync_text(&a.aci(), "mine", T0, None), T0).await;
        let t = T0 + 100;
        let ev = deliver(&rx, &us, &a, &react(&us.aci_str(), T0, THUMB, t), t).await;
        assert_eq!(updated(&ev).len(), 1, "{ev:?}");
        let m = stored(&us, &a.aci(), &us.aci_str(), T0).await;
        assert_eq!(pairs(&m), vec![(a.aci(), THUMB.into(), t)]);
        // The update, then the content-free notification (facts 5.11).
        assert!(
            matches!(
                ev.as_slice(),
                [Event::MessageUpdated { .. }, Event::ReactionNotify { conv_id, .. }] if *conv_id == a.aci()
            ),
            "{ev:?}"
        );
        // A failed outgoing message ignores reactions.
        let mut m = m;
        m.reactions.clear();
        m.status = MessageStatus::Failed;
        put_message(&us.store, &m).await.unwrap();
        let ev = deliver(&rx, &us, &a, &react(&us.aci_str(), T0, HEART, t + 1), t + 1).await;
        assert!(updated(&ev).is_empty());
    });
}

#[test]
fn reaction_targets_edited_message_as_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let e = T0 + 1_000;
        deliver(&rx, &us, &a, &edit_of(T0, "hello!", e), e).await;
        // Naming the original's timestamp, then the edit's.
        let t = e + 10;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        assert_eq!(
            pairs(&stored(&us, &a.aci(), &a.aci(), T0).await),
            vec![(a.aci(), THUMB.into(), t)]
        );
        let t2 = t + 10;
        deliver(&rx, &us, &a, &react(&a.aci(), e, HEART, t2), t2).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(a.aci(), HEART.into(), t2)]);
        // A later edit keeps them.
        let e2 = t2 + 10;
        deliver(&rx, &us, &a, &edit_of(e, "hello!!", e2), e2).await;
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!((m.body.as_str(), m.reactions.len()), ("hello!!", 1));
        // Held: a reaction naming an edit that is not there yet.
        let t3 = e2 + 10;
        let e3 = e2 + 20;
        deliver(&rx, &us, &a, &react(&a.aci(), e3, LAUGH, t3), t3).await;
        assert_eq!(rx.held_reaction_count(), 1);
        deliver(&rx, &us, &a, &edit_of(e2, "hello!!!", e3), e3).await;
        assert_eq!(rx.held_reaction_count(), 0);
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(a.aci(), LAUGH.into(), t3)]);
    });
}

fn no_key(p: &sp::AttachmentPointer) -> bool {
    // `Vec::zeroize` zeroes and empties.
    p.key.as_ref().is_none_or(|k| k.iter().all(|b| *b == 0))
}

fn decrypted_from(sender: &str) -> Decrypted {
    Decrypted {
        sender: sender.into(),
        device: DeviceId::try_from(1u32).unwrap(),
        plaintext: zeroize::Zeroizing::new(vec![]),
        was_encrypted: true,
        received_ms: T0,
        has_server_ts: true,
        age_ms: 0,
        to_pni: false,
        replay: false,
    }
}

#[test]
fn reaction_paths_wipe_pointer_keys() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let t = T0 + 5;
        // Live.
        let mut dm = reaction_proto(&a.aci(), T0, Some(THUMB), false, t);
        dm.attachments.push(pointer(3));
        assert!(!no_key(&dm.attachments[0]), "the pointer carries a key");
        rx.on_reaction(&decrypted_from(&a.aci()), t, &mut dm)
            .await
            .unwrap();
        assert!(no_key(&dm.attachments[0]));
        // Also when it is refused for its timestamp.
        let mut dm = reaction_proto(&a.aci(), T0, Some(THUMB), false, t);
        dm.attachments.push(pointer(3));
        rx.on_reaction(&decrypted_from(&a.aci()), t + 1, &mut dm)
            .await
            .unwrap();
        assert!(no_key(&dm.attachments[0]));
        // Sync.
        let mut dm = reaction_proto(&a.aci(), T0, Some(THUMB), false, t);
        dm.attachments.push(pointer(3));
        let mut sent = sp::sync_message::Sent {
            destination_service_id: Some(a.aci()),
            timestamp: Some(t),
            message: Some(dm),
            ..Default::default()
        };
        rx.on_sent_reaction(&decrypted_from(&us.aci_str()), t, &mut sent)
            .await
            .unwrap();
        assert!(no_key(&sent.message.as_ref().unwrap().attachments[0]));
        let mut dm = reaction_proto(&a.aci(), T0, Some(THUMB), false, t);
        dm.attachments.push(pointer(3));
        let mut sent = sp::sync_message::Sent {
            destination_service_id: Some(a.aci()),
            timestamp: Some(t + 1),
            message: Some(dm),
            ..Default::default()
        };
        rx.on_sent_reaction(&decrypted_from(&us.aci_str()), t, &mut sent)
            .await
            .unwrap();
        assert!(no_key(&sent.message.as_ref().unwrap().attachments[0]));
    });
}

#[test]
fn reaction_timestamp_must_match_as_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let t = T0 + 100;
        // Live: missing, zero, and not the envelope's.
        for dm_ts in [None, Some(0), Some(t + 1)] {
            let mut c = react(&a.aci(), T0, THUMB, t);
            dm_mut(&mut c).timestamp = dm_ts;
            let ev = deliver(&rx, &us, &a, &c, t).await;
            assert!(updated(&ev).is_empty(), "{dm_ts:?}");
        }
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
        // Sync: the transcript's timestamp must be the message's.
        for (sent_ts, dm_ts) in [
            (Some(t), None),
            (Some(t), Some(0)),
            (Some(t), Some(t + 1)),
            (None, Some(t)),
            (Some(0), Some(0)),
        ] {
            let mut c = sync_react(&a.aci(), &a.aci(), T0, THUMB, false, t);
            if let Some(sp::sync_message::Content::Sent(s)) = &mut sync_content_mut(&mut c) {
                s.timestamp = sent_ts;
                s.message.as_mut().unwrap().timestamp = dm_ts;
            }
            let ev = deliver(&rx, &us, &ph, &c, t).await;
            assert!(updated(&ev).is_empty(), "{sent_ts:?} {dm_ts:?}");
        }
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
        // The right ones apply.
        deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.reactions.len(), 1);
    });
}

fn sync_content_mut(c: &mut sp::Content) -> Option<&mut sp::sync_message::Content> {
    match &mut c.content {
        Some(sp::content::Content::SyncMessage(s)) => s.content.as_mut(),
        _ => None,
    }
}

#[test]
fn group_without_state_holds_and_newer_revision_is_noted() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        let key = [0x31u8; 32];
        let gid = group_conversation_id(&key);
        deliver(&rx, &us, &a, &in_group(text("hi", T0), key, 1), T0).await;
        let _ = rx.take_revisions_seen();
        // No state: held, and the group is noted for a refresh.
        let t = T0 + 10;
        let ev = deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&a.aci(), T0, THUMB, t), key, 4),
            t,
        )
        .await;
        assert!(ev.is_empty());
        assert_eq!(rx.held_reaction_count(), 1);
        assert_eq!(rx.take_revisions_seen(), vec![(gid.clone(), 4)]);
        assert!(stored(&us, &gid, &a.aci(), T0).await.reactions.is_empty());
        // The same one again: held once.
        deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&a.aci(), T0, THUMB, t), key, 4),
            t,
        )
        .await;
        assert_eq!(rx.held_reaction_count(), 1);
        // A stored state at revision 2 without Bob: a reaction naming
        // revision 5 is held, one naming revision 2 is ignored; a member
        // is never held.
        set_members(&us, key, &[a.aci()]).await;
        let mut g = get_group(&us.store, &gid).await.unwrap().unwrap();
        g.state.as_mut().unwrap().revision = 2;
        put_group(&us.store, &g).await.unwrap();
        let t2 = T0 + 20;
        deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&a.aci(), T0, HEART, t2), key, 5),
            t2,
        )
        .await;
        assert_eq!(rx.held_reaction_count(), 2);
        assert_eq!(rx.take_revisions_seen(), vec![(gid.clone(), 5)]);
        let t3 = T0 + 30;
        deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&a.aci(), T0, LAUGH, t3), key, 2),
            t3,
        )
        .await;
        assert_eq!(rx.held_reaction_count(), 2, "revision known: ignored");
        let t4 = T0 + 40;
        let ev = deliver(
            &rx,
            &us,
            &a,
            &in_group(react(&a.aci(), T0, LAUGH, t4), key, 9),
            t4,
        )
        .await;
        assert_eq!(updated(&ev).len(), 1);
        assert_eq!(rx.held_reaction_count(), 2);
    });
}

/// A reaction held for its target that finds the target stored but the
/// group's state missing is held for the state, and the group is noted for
/// a refresh then (the record exists since the target is stored): nothing
/// else would ever schedule one.
#[test]
fn reaction_held_for_its_target_schedules_a_refresh_when_the_target_arrives() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        let key = [0x43u8; 32];
        let gid = group_conversation_id(&key);
        // Bob's reaction comes first: the target is missing, so it is held
        // and nothing is noted.
        let t = T0 + 10;
        deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&a.aci(), T0, THUMB, t), key, 4),
            t,
        )
        .await;
        assert_eq!(rx.held_reaction_count(), 1);
        assert!(rx.take_revisions_seen().is_empty());
        // The target arrives without a revision of its own.
        let mut c = in_group(text("hi", T0), key, 0);
        if let Some(sp::content::Content::DataMessage(dm)) = &mut c.content {
            dm.group_v2.as_mut().unwrap().revision = None;
        }
        deliver(&rx, &us, &a, &c, T0).await;
        assert_eq!(rx.held_reaction_count(), 1, "held for the state now");
        assert_eq!(rx.take_revisions_seen(), vec![(gid.clone(), 4)]);
        assert!(stored(&us, &gid, &a.aci(), T0).await.reactions.is_empty());
    });
}

/// An incoming message costs no read for its reactions when nothing held
/// names it (the held list is checked before the record is read).
#[test]
fn settling_without_a_matching_held_reaction_reads_nothing() {
    block_on(async {
        let us = us().await;
        let (fk, store, rx) = fail_key_receiver(&us).await;
        let a = alice().await;
        establish(&a, &us, 0).await;
        rx.handle(&send(&a, &us, &text("hello", T0), T0).await, T0)
            .await
            .unwrap();
        // Held for another message.
        let t = T0 + 100;
        let held = send(&a, &us, &react(&a.aci(), T0 + 99, THUMB, t), t).await;
        rx.handle(&held, t).await.unwrap();
        assert_eq!(rx.held_reaction_count(), 1);
        // From now on, a read of the message's record fails and is counted.
        let m = stored_in(&store, &a.aci(), &a.aci(), T0).await;
        fk.capture_next_put();
        put_message(&store, &m).await.unwrap();
        let mut events = vec![];
        rx.settle_held(&mut events, &a.aci(), &a.aci(), T0, t)
            .await
            .expect("no read of the record");
        assert_eq!(fk.key_gets.get(), 0);
        assert!(events.is_empty());
        assert_eq!(rx.held_reaction_count(), 1);
    });
}

async fn stored_in<B: crate::store::KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
    author: &str,
    ts: u64,
) -> Message {
    get_message(store, conv, &format!("{author}.{ts}"))
        .await
        .unwrap()
        .unwrap()
}

/// A reaction held for a group's state (its target is stored) does not
/// survive a delete for everyone of its target (facts 5.5, 5.7).
#[test]
fn held_reaction_is_dropped_by_a_live_delete_of_its_target() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        let key = [0x41u8; 32];
        let gid = group_conversation_id(&key);
        deliver(&rx, &us, &a, &in_group(text("hi", T0), key, 1), T0).await;
        let t = T0 + 10;
        deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&a.aci(), T0, THUMB, t), key, 4),
            t,
        )
        .await;
        assert_eq!(rx.held_reaction_count(), 1, "held for the group's state");
        let d = T0 + 20;
        deliver(&rx, &us, &a, &in_group(delete_of(T0, d), key, 1), d).await;
        assert!(stored(&us, &gid, &a.aci(), T0).await.deleted);
        assert_eq!(rx.held_reaction_count(), 0, "gone with its target");
    });
}

/// The same for the history import's tombstone over a stored copy.
#[test]
fn held_reaction_is_dropped_by_an_import_tombstone_of_its_target() {
    use crate::backup::import::tests as fx;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        // Names an edit timestamp that never arrived: held.
        let e = T0 + 500;
        let t = T0 + 600;
        deliver(&rx, &us, &a, &react(&a.aci(), e, THUMB, t), t).await;
        assert_eq!(rx.held_reaction_count(), 1);
        let mut m = stored(&us, &a.aci(), &a.aci(), T0).await;
        m.index_ts.push(e);
        put_message(&us.store, &m).await.unwrap();
        import_items(
            &us,
            &rx,
            &a,
            vec![fx::item_frame(fx::remote_deleted(
                T0,
                fx::incoming(T0 + 1, true),
                fx::R_BOB,
            ))],
            T0 + 1_000,
        )
        .await;
        assert!(stored(&us, &a.aci(), &a.aci(), T0).await.deleted);
        assert_eq!(rx.held_reaction_count(), 0, "gone with its target");
    });
}

#[test]
fn live_reaction_from_our_own_aci_follows_the_rules_for_others() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let me = us.aci_str();
        let dm = reaction_proto(&a.aci(), T0, Some(THUMB), false, T0 + 5);
        let ev = rx.react_for_test(&a.aci(), false, &me, dm).await.unwrap();
        assert!(ev.is_empty(), "not the peer of the chat");
        assert!(
            stored(&us, &a.aci(), &a.aci(), T0)
                .await
                .reactions
                .is_empty()
        );
    });
}

#[test]
fn group_outgoing_message_refuses_reactor_not_delivered() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let b = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&b, &us, 1).await;
        establish(&ph, &us, 2).await;
        let key = [0x32u8; 32];
        let gid = group_conversation_id(&key);
        set_members(&us, key, &[a.aci(), b.aci()]).await;
        let mut c = sync_text(&a.aci(), "ours", T0, None);
        if let Some(sp::sync_message::Content::Sent(s)) = sync_content_mut(&mut c) {
            s.destination_service_id = None;
            let dm = s.message.as_mut().unwrap();
            dm.group_v2 = Some(sp::GroupContextV2 {
                master_key: Some(key.to_vec()),
                revision: Some(1),
                group_change: None,
            });
        }
        deliver(&rx, &us, &ph, &c, T0).await;
        let mut m = stored(&us, &gid, &us.aci_str(), T0).await;
        let bob = match ServiceId::parse_from_service_id_string(&b.aci()) {
            Some(ServiceId::Aci(x)) => x,
            _ => panic!(),
        };
        m.not_delivered = vec![bob];
        put_message(&us.store, &m).await.unwrap();
        let t = T0 + 10;
        let ev = deliver(
            &rx,
            &us,
            &b,
            &in_group(react(&us.aci_str(), T0, THUMB, t), key, 1),
            t,
        )
        .await;
        assert!(updated(&ev).is_empty());
        let ev = deliver(
            &rx,
            &us,
            &a,
            &in_group(react(&us.aci_str(), T0, THUMB, t), key, 1),
            t,
        )
        .await;
        assert_eq!(updated(&ev).len(), 1, "a member it was delivered to");
        assert_eq!(rx.held_reaction_count(), 0);
    });
}

#[test]
fn full_reaction_list_refuses_a_new_reactor_but_replaces_an_old_one() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let mut m = stored(&us, &a.aci(), &a.aci(), T0).await;
        m.reactions = (0..crate::model::MAX_REACTIONS - 1)
            .map(|_| a_reaction(&random_aci().service_id_string(), THUMB, T0 + 1))
            .collect();
        m.reactions.push(a_reaction(&a.aci(), HEART, T0 + 2));
        put_message(&us.store, &m).await.unwrap();
        // Alice replaces hers: the list stays at the bound.
        let t = T0 + 50;
        let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0, LAUGH, t), t).await;
        assert_eq!(updated(&ev).len(), 1);
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(m.reactions.len(), crate::model::MAX_REACTIONS);
        // One more reactor than the bound (not possible in a 1:1, so the
        // list is made full of others and Alice is the newcomer).
        let mut m = m;
        m.reactions.retain(|r| r.reactor != a.aci());
        m.reactions
            .push(a_reaction(&random_aci().service_id_string(), THUMB, T0 + 3));
        put_message(&us.store, &m).await.unwrap();
        let t2 = T0 + 60;
        let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0, HEART, t2), t2).await;
        assert!(updated(&ev).is_empty());
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert!(m.reactions.iter().all(|r| r.reactor != a.aci()));
        assert_eq!(m.reactions.len(), crate::model::MAX_REACTIONS);
    });
}

#[test]
fn dropped_reaction_with_unknown_group_writes_no_group_record() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let key = [0x55u8; 32];
        let gid = group_conversation_id(&key);
        let t = T0 + 10;
        // Names Alice's 1:1 message from a group nobody knows.
        let ev = deliver(
            &rx,
            &us,
            &a,
            &in_group(react(&a.aci(), T0, THUMB, t), key, 7),
            t,
        )
        .await;
        assert!(updated(&ev).is_empty());
        assert!(get_group(&us.store, &gid).await.unwrap().is_none());
        assert!(rx.take_revisions_seen().is_empty());
        assert_eq!(rx.held_reaction_count(), 0);
    });
}

#[test]
fn edit_paths_take_the_inner_profile_key() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let e = T0 + 100;
        let mut em = edit_message(T0, "hello!", e);
        em.data_message.as_mut().unwrap().profile_key = Some(vec![9; 32]);
        rx.on_edit(&decrypted_from(&a.aci()), e, &mut em)
            .await
            .unwrap();
        assert!(em.data_message.as_ref().unwrap().profile_key.is_none());
        // Sync.
        let mut em = edit_message(T0, "hello!!", e + 1);
        em.data_message.as_mut().unwrap().profile_key = Some(vec![9; 32]);
        let mut sent = sp::sync_message::Sent {
            destination_service_id: Some(a.aci()),
            timestamp: Some(e + 1),
            edit_message: Some(em),
            ..Default::default()
        };
        rx.on_sent_edit(&decrypted_from(&us.aci_str()), &mut sent)
            .await
            .unwrap();
        let em = sent.edit_message.as_ref().unwrap();
        assert!(em.data_message.as_ref().unwrap().profile_key.is_none());
    });
}

#[test]
fn replayed_reaction_timestamp_cannot_replace_a_newer_one() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        alice_says(&rx, &us, &a, "hello", T0).await;
        let t = T0 + 100;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        deliver(&rx, &us, &a, &react(&a.aci(), T0, HEART, t + 1), t + 1).await;
        // The first one comes again in a fresh envelope.
        let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0, THUMB, t), t).await;
        assert!(updated(&ev).is_empty());
        let m = stored(&us, &a.aci(), &a.aci(), T0).await;
        assert_eq!(pairs(&m), vec![(a.aci(), HEART.into(), t + 1)]);
        // Sync: the same.
        let c = sync_react(&a.aci(), &a.aci(), T0, THUMB, false, t + 5);
        assert_eq!(updated(&deliver(&rx, &us, &ph, &c, t + 5).await).len(), 1);
        let c = sync_react(&a.aci(), &a.aci(), T0, THUMB, true, t + 5);
        assert!(updated(&deliver(&rx, &us, &ph, &c, t + 5).await).is_empty());
        assert_eq!(stored(&us, &a.aci(), &a.aci(), T0).await.reactions.len(), 2);
    });
}

#[test]
fn nothing_is_held_after_a_wipe() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        rx.wipe().await.unwrap();
        let dm = reaction_proto(&a.aci(), T0, Some(THUMB), false, T0 + 5);
        let _ = rx.react_for_test(&a.aci(), false, &a.aci(), dm).await;
        assert_eq!(rx.held_reaction_count(), 0);
    });
}

/// Our message to Bob from the phone at `T0`, stored by a sent transcript.
async fn sent_to_bob(us: &Us, rx: &Receiver<MemoryBackend>, ph: &Peer, b: &Peer) {
    let c = sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
            destination_service_id: Some(b.aci()),
            timestamp: Some(T0),
            message: Some(sp::DataMessage {
                body: Some("hi bob".into()),
                timestamp: Some(T0),
                ..Default::default()
            }),
            ..Default::default()
        })),
        ..Default::default()
    });
    rx.handle(&send(ph, us, &c, T0).await, T0).await.unwrap();
}

#[test]
fn a_receipt_never_touches_a_failed_delete() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let b = alice().await;
        establish(&b, &us, 1).await;
        sent_to_bob(&us, &rx, &ph, &b).await;
        // Our delete of it gave up: a tombstone whose delete failed.
        let mut m = us.messages(&b.aci()).await.remove(0);
        m.deleted = true;
        m.body.clear();
        m.delete_failed = Some(T0);
        put_message(&us.store, &m).await.unwrap();
        use sp::receipt_message::Type as R;
        let ev = rx
            .handle(&send(&b, &us, &receipt(R::Read, &[T0]), T0 + 2).await, T0)
            .await
            .unwrap();
        assert!(updated(&ev).is_empty(), "{ev:?}");
        let after = us.messages(&b.aci()).await.remove(0);
        assert_eq!(after.delete_failed, Some(T0), "still a failed delete");
        assert_eq!(
            after.status,
            MessageStatus::Sent,
            "a tombstone's send state stays"
        );
    });
}

#[test]
fn a_phone_delete_of_our_failed_message_is_not_a_failed_delete() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let b = alice().await;
        establish(&b, &us, 1).await;
        sent_to_bob(&us, &rx, &ph, &b).await;
        let mut m = us.messages(&b.aci()).await.remove(0);
        m.status = MessageStatus::Failed;
        put_message(&us.store, &m).await.unwrap();
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(b.aci()),
                timestamp: Some(T0 + 5),
                message: Some(sp::DataMessage {
                    delete: Some(sp::data_message::Delete {
                        target_sent_timestamp: Some(T0),
                    }),
                    timestamp: Some(T0 + 5),
                    ..Default::default()
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        rx.handle(&send(&ph, &us, &c, T0 + 5).await, T0 + 5)
            .await
            .unwrap();
        let after = us.messages(&b.aci()).await.remove(0);
        assert!(after.deleted);
        assert_eq!(after.delete_failed, None);
    });
}

#[test]
fn an_edit_keeps_the_ranges_of_the_version_it_replaces() {
    use crate::model::{BodyRange, Style};
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let b = alice().await;
        let spoiler = |start| sp::BodyRange {
            start: Some(start),
            length: Some(2),
            associated_value: Some(sp::body_range::AssociatedValue::Style(
                sp::body_range::Style::Spoiler as i32,
            )),
        };
        let sent = |ts: u64, dm: sp::DataMessage, edit: Option<u64>| {
            sync(sp::SyncMessage {
                content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                    destination_service_id: Some(b.aci()),
                    timestamp: Some(ts),
                    message: edit.is_none().then(|| dm.clone()),
                    edit_message: edit.map(|t| sp::EditMessage {
                        target_sent_timestamp: Some(t),
                        data_message: Some(dm.clone()),
                    }),
                    ..Default::default()
                })),
                ..Default::default()
            })
        };
        let dm = |ts: u64, body: &str, at: u32| sp::DataMessage {
            body: Some(body.into()),
            body_ranges: vec![spoiler(at)],
            timestamp: Some(ts),
            ..Default::default()
        };
        rx.handle(
            &send(&ph, &us, &sent(T0, dm(T0, "one two", 0), None), T0).await,
            T0,
        )
        .await
        .unwrap();
        rx.handle(
            &send(
                &ph,
                &us,
                &sent(T0 + 1, dm(T0 + 1, "three four", 6), Some(T0)),
                T0 + 1,
            )
            .await,
            T0 + 1,
        )
        .await
        .unwrap();
        let m = us.messages(&b.aci()).await.remove(0);
        assert_eq!(m.body, "three four");
        assert_eq!(
            m.revisions[0].ranges,
            vec![BodyRange::Style {
                start: 0,
                length: 2,
                style: Style::Spoiler
            }],
            "the original's ranges stay with it"
        );
        // And they survive the record (V10).
        let bytes = crate::model::encode_message(&m).unwrap();
        assert_eq!(bytes[0], 10, "V10 tag");
        assert_eq!(crate::model::decode_message(&bytes).unwrap(), m);
    });
}

#[test]
fn an_edit_synced_from_our_phone_clears_a_failed_edit() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let ph = phone(&us).await;
        establish(&ph, &us, 0).await;
        let b = alice().await;
        establish(&b, &us, 1).await;
        sent_to_bob(&us, &rx, &ph, &b).await;
        // Our edit from this device (T0 + 1) gave up.
        let mut m = us.messages(&b.aci()).await.remove(0);
        m.revisions = vec![crate::model::Revision {
            ts: T0,
            body: "hi bob".into(),
            attachments: vec![],
            ranges: vec![],
        }];
        m.body = "hi bob!".into();
        m.edited_at = Some(T0 + 1);
        m.edit_failed = Some(T0 + 1);
        put_message(&us.store, &m).await.unwrap();
        // Indexed as the edit code indexes it.
        us.store
            .put(
                crate::receive::edit::NS_EDITIDX,
                &format!("{}.{}", m.sender, T0 + 1),
                &m.id,
            )
            .await
            .unwrap();
        // The phone edits it again: the newest version went out from there.
        let dm = sp::DataMessage {
            body: Some("hi Bob".into()),
            timestamp: Some(T0 + 2),
            ..Default::default()
        };
        let c = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
                destination_service_id: Some(b.aci()),
                timestamp: Some(T0 + 2),
                edit_message: Some(sp::EditMessage {
                    target_sent_timestamp: Some(T0 + 1),
                    data_message: Some(dm),
                }),
                ..Default::default()
            })),
            ..Default::default()
        });
        rx.handle(&send(&ph, &us, &c, T0 + 2).await, T0 + 2)
            .await
            .unwrap();
        let after = us.messages(&b.aci()).await.remove(0);
        assert_eq!(after.body, "hi Bob");
        assert_eq!(after.edit_failed, None);
    });
}

/// A read sync from our phone that comes before its message (Desktop
/// `messageModifiers/ReadSyncs.preload.ts` L50, L168): held in memory
/// (at most 128, 48 h, cleared on lock), applied when the message is
/// stored: it arrives read (not counted unread, its timer started at the
/// read time) and so is owed no read receipt.
#[test]
fn early_read_sync_marks_the_message_read_when_it_arrives() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let read_sync = |ts: u64| {
            sync(sp::SyncMessage {
                read: vec![sp::sync_message::Read {
                    sender_aci: Some(a.aci()),
                    timestamp: Some(ts),
                    ..Default::default()
                }],
                ..Default::default()
            })
        };
        rx.handle(&send(&ph, &us, &read_sync(T0), T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(rx.held_read_count(), 1);
        rx.handle(
            &send(&a, &us, &timed_text("early", T0, 60), T0).await,
            T0 + 2,
        )
        .await
        .unwrap();
        assert_eq!(rx.held_read_count(), 0, "applied");
        let m = us.messages(&a.aci()).await.remove(0);
        assert_eq!(m.status, MessageStatus::Read);
        // Its timer started at the read: the sync's server receipt time.
        assert_eq!(m.expires_at, Some(T0 + 1 + 5 + 60_000));
        // And indexed for the sweep under that time, in the same write.
        assert_eq!(
            expiry_keys(&us).await,
            vec![format!("{:020}.{}", T0 + 1 + 5 + 60_000, m.id)]
        );
        let conv = us.conversation(&a.aci()).await.unwrap();
        assert_eq!(conv.unread, 0);
        // Already read: nothing to mark, no receipt.
        let r = rx
            .mark_conversation_read_here(&a.aci(), Some(T0 + 3), true)
            .await
            .unwrap();
        assert!(r.receipts.is_empty() && r.events.is_empty());

        // Bounded: 128 held, the oldest dropped first; a duplicate once.
        for i in 0..130u64 {
            rx.handle(
                &send(&ph, &us, &read_sync(T0 + 100 + i), T0 + 10 + i).await,
                T0 + 10 + i,
            )
            .await
            .unwrap();
        }
        assert_eq!(rx.held_read_count(), 128);
        // Older than 48 h: dropped.
        rx.handle(
            &send(&ph, &us, &read_sync(T0 + 999), T0 + 49 * 3_600_000).await,
            T0 + 49 * 3_600_000,
        )
        .await
        .unwrap();
        assert_eq!(rx.held_read_count(), 1);
        rx.clear_held_state();
        assert_eq!(rx.held_read_count(), 0);
    });
}

// ------------------------------------------------------- final fix wave

/// Our outgoing message `ts` in `conv`, replying to `author`'s message at
/// `T0 - 5` with a copied quote, stored and indexed in `quotedby`.
async fn our_reply<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: &str,
    conv: &str,
    author: &str,
    ts: u64,
    status: MessageStatus,
) -> Message {
    let m = Message {
        id: format!("{me}.{ts}"),
        conv_id: conv.to_owned(),
        sender: me.to_owned(),
        ts,
        body: "reply".into(),
        outgoing: true,
        status,
        received_ts: ts,
        attachments: vec![],
        expires_in_ms: None,
        expires_at: None,
        not_delivered: vec![],
        not_kept: None,
        revisions: vec![],
        edited_at: None,
        index_ts: vec![],
        quote: Some(quote_of(author, T0 - 5, "the secret")),
        ranges: vec![],
        reactions: vec![],
        deleted: false,
        delete_failed: None,
        delivered_some: None,
        call: None,
        edit_failed: None,
    };
    put_message(store, &m).await.unwrap();
    quote::note_quoted_by(store, &m).await.unwrap();
    m
}

async fn quoted_by_in<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    author: &str,
    ts: u64,
) -> Vec<String> {
    quote::read_quoted_by(store, &format!("{author}.{ts}"))
        .await
        .unwrap()
        .ids
}

#[test]
fn a_failed_quote_wipe_write_keeps_the_quote_index() {
    // M2: the message (its quote wiped) is written before its index entry
    // goes; a failed message write leaves the entry, so a later delete of
    // the original still finds the copy and wipes it.
    block_on(async {
        let us = us().await;
        let (fk, store, rx) = fail_key_receiver(&us).await;
        let me = us.aci_str();
        let author = random_aci().service_id_string();
        let gid = format!("g:{}", "ab".repeat(32));
        let m = our_reply(&store, &me, &gid, &author, T0, MessageStatus::Failed).await;
        assert_eq!(
            quoted_by_in(&store, &author, T0 - 5).await,
            vec![m.id.clone()]
        );
        *fk.fail_put.borrow_mut() = Some(store.physical_key_for_test(&msg_ns(&gid), &m.id));
        let r = rx
            .update_outgoing_group(&gid, &m.id, vec![], true, true)
            .await;
        assert!(r.is_err(), "{r:?}");
        assert_eq!(
            quoted_by_in(&store, &author, T0 - 5).await,
            vec![m.id.clone()],
            "index entry kept"
        );

        // A resend that wipes the quote: the same order.
        let bob = random_aci().service_id_string();
        let old = our_reply(&store, &me, &bob, &author, T0 + 1, MessageStatus::Failed).await;
        let mut new = old.clone();
        new.status = MessageStatus::Sent;
        quote::wipe_quote(new.quote.as_mut().unwrap());
        new.quote.as_mut().unwrap().kind = crate::model::QuoteKind::Removed;
        *fk.fail_put.borrow_mut() = Some(store.physical_key_for_test(&msg_ns(&bob), &old.id));
        let r = rx.replace_outgoing(new).await;
        assert!(r.is_err(), "{r:?}");
        assert!(
            quoted_by_in(&store, &author, T0 - 5)
                .await
                .contains(&old.id),
            "index entry kept"
        );
    });
}

#[test]
fn a_held_read_stays_held_when_its_message_write_fails() {
    // M6: the held read sync is taken only once the message is stored.
    block_on(async {
        let us = us().await;
        let (fk, store, rx) = fail_key_receiver(&us).await;
        let a = alice().await;
        establish(&a, &us, 0).await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let read = sync(sp::SyncMessage {
            read: vec![sp::sync_message::Read {
                sender_aci: Some(a.aci()),
                timestamp: Some(T0),
                ..Default::default()
            }],
            ..Default::default()
        });
        rx.handle(&send(&ph, &us, &read, T0 + 1).await, T0 + 1)
            .await
            .unwrap();
        assert_eq!(rx.held_read_count(), 1);
        let id = format!("{}.{T0}", a.aci());
        *fk.fail_put.borrow_mut() = Some(store.physical_key_for_test(&msg_ns(&a.aci()), &id));
        let r = rx
            .handle(&send(&a, &us, &text("early", T0), T0).await, T0 + 2)
            .await;
        assert!(r.is_err(), "{r:?}");
        assert_eq!(rx.held_read_count(), 1, "still held for the redelivery");
    });
}

#[test]
fn a_damaged_sent_flag_is_labelled_as_such() {
    // Triage: the `sentin` record's decode error names that record, not
    // the read receipt setting.
    let e = decode_sent_flag(&[9, 1]).unwrap_err();
    assert!(e.to_string().contains("sent flag"), "{e}");
    assert!(!e.to_string().contains("read receipts"), "{e}");
    let e = decode_setting(&[9, 1]).unwrap_err();
    assert!(e.to_string().contains("read receipts"), "{e}");
}

#[test]
fn a_failed_edit_write_keeps_the_quote_index() {
    // Residual (as M2): an edit without a quote drops the stored quote; its
    // index entry goes only after the message is written, so a failed write
    // leaves the copy indexed for a later delete of its original.
    block_on(async {
        let us = us().await;
        let (fk, store, rx) = fail_key_receiver(&us).await;
        let a = alice().await;
        establish(&a, &us, 0).await;
        rx.handle(
            &send(&a, &us, &text("first", T0 - 10), T0 - 10).await,
            T0 - 10,
        )
        .await
        .unwrap();
        let author = random_aci().service_id_string();
        let mut m = get_message(&store, &a.aci(), &format!("{}.{}", a.aci(), T0 - 10))
            .await
            .unwrap()
            .unwrap();
        m.quote = Some(quote_of(&author, T0 - 50, "the secret"));
        put_message(&store, &m).await.unwrap();
        quote::note_quoted_by(&store, &m).await.unwrap();
        assert_eq!(
            quoted_by_in(&store, &author, T0 - 50).await,
            vec![m.id.clone()]
        );
        *fk.fail_put.borrow_mut() = Some(store.physical_key_for_test(&msg_ns(&a.aci()), &m.id));
        let r = rx
            .handle(
                &send(&a, &us, &edit_of(T0 - 10, "second", T0), T0).await,
                T0,
            )
            .await;
        assert!(r.is_err(), "{r:?}");
        assert_eq!(
            quoted_by_in(&store, &author, T0 - 50).await,
            vec![m.id.clone()],
            "index entry kept"
        );
    });
}

// ---- Reaction notifications (facts 5.11) ----

/// The conversations of the `ReactionNotify` events in `ev`.
fn notifies(ev: &[Event]) -> Vec<String> {
    ev.iter()
        .filter_map(|e| match e {
            Event::ReactionNotify { conv_id, .. } => Some(conv_id.clone()),
            _ => None,
        })
        .collect()
}

/// Our message "mine" at `ts` in group `key` (revision 1), from the phone.
async fn ours_in_group(rx: &Receiver<MemoryBackend>, us: &Us, ph: &Peer, key: [u8; 32], ts: u64) {
    let mut c = sync_text("", "mine", ts, None);
    if let Some(sp::sync_message::Content::Sent(s)) = sync_content_mut(&mut c) {
        s.destination_service_id = None;
        s.message.as_mut().unwrap().group_v2 = Some(sp::GroupContextV2 {
            master_key: Some(key.to_vec()),
            revision: Some(1),
            group_change: None,
        });
    }
    deliver(rx, us, ph, &c, ts).await;
}

/// Desktop (`Reactions.preload.ts` L533-542, `maybeNotify.preload.ts`
/// L243-255): an added reaction from someone else to our outgoing message
/// notifies, a replacing one too; in a direct chat and in a group. The
/// event names only the conversation and comes after the update.
#[test]
fn added_reaction_to_our_message_notifies() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        deliver(&rx, &us, &ph, &sync_text(&a.aci(), "mine", T0, None), T0).await;
        let t = T0 + 100;
        let ev = deliver(&rx, &us, &a, &react(&us.aci_str(), T0, THUMB, t), t).await;
        assert_eq!(notifies(&ev), vec![a.aci()], "{ev:?}");
        assert!(
            matches!(
                ev.as_slice(),
                [Event::MessageUpdated { .. }, Event::ReactionNotify { .. }]
            ),
            "{ev:?}"
        );
        // A replacing add notifies again.
        let ev = deliver(&rx, &us, &a, &react(&us.aci_str(), T0, HEART, t + 1), t + 1).await;
        assert_eq!(notifies(&ev), vec![a.aci()], "{ev:?}");
        // In a group.
        let key = [0x51u8; 32];
        let gid = group_conversation_id(&key);
        set_members(&us, key, &[a.aci(), us.aci_str()]).await;
        let g = T0 + 1_000;
        ours_in_group(&rx, &us, &ph, key, g).await;
        let ev = deliver(
            &rx,
            &us,
            &a,
            &in_group(react(&us.aci_str(), g, THUMB, g + 1), key, 1),
            g + 1,
        )
        .await;
        assert_eq!(notifies(&ev), vec![gid], "{ev:?}");
    });
}

/// Review Focus 1: a removal, our own reaction (a sync transcript, or a
/// live one from our ACI), a reaction to someone else's message and one to
/// our deleted message never notify. The first add is the control.
#[test]
fn removal_own_sync_or_others_message_never_notifies() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        let me = us.aci_str();
        deliver(&rx, &us, &ph, &sync_text(&a.aci(), "mine", T0, None), T0).await;
        alice_says(&rx, &us, &a, "hers", T0 + 1).await;
        let t = T0 + 100;
        let ev = deliver(&rx, &us, &a, &react(&me, T0, THUMB, t), t).await;
        assert_eq!(notifies(&ev).len(), 1, "control: {ev:?}");
        // Her removal.
        let ev = deliver(&rx, &us, &a, &unreact(&me, T0, THUMB, t + 1), t + 1).await;
        assert_eq!(updated(&ev).len(), 1, "{ev:?}");
        assert!(notifies(&ev).is_empty(), "{ev:?}");
        // Our phone's reaction to our message, and its removal.
        for (remove, at) in [(false, t + 2), (true, t + 3)] {
            let c = sync_react(&a.aci(), &me, T0, THUMB, remove, at);
            let ev = deliver(&rx, &us, &ph, &c, at).await;
            assert_eq!(updated(&ev).len(), 1, "{ev:?}");
            assert!(notifies(&ev).is_empty(), "{ev:?}");
        }
        // Her reaction to her own message.
        let ev = deliver(&rx, &us, &a, &react(&a.aci(), T0 + 1, THUMB, t + 4), t + 4).await;
        assert_eq!(updated(&ev).len(), 1, "{ev:?}");
        assert!(notifies(&ev).is_empty(), "{ev:?}");
        // A live reaction from our own ACI in a group we are a member of.
        let key = [0x52u8; 32];
        let gid = group_conversation_id(&key);
        set_members(&us, key, &[a.aci(), me.clone()]).await;
        let g = T0 + 1_000;
        ours_in_group(&rx, &us, &ph, key, g).await;
        let dm = reaction_proto(&me, g, Some(THUMB), false, g + 1);
        let ev = rx.react_for_test(&gid, true, &me, dm).await.unwrap();
        assert_eq!(updated(&ev).len(), 1, "{ev:?}");
        assert!(notifies(&ev).is_empty(), "{ev:?}");
        // Our deleted message.
        let mut m = stored(&us, &a.aci(), &me, T0).await;
        m.deleted = true;
        m.body.clear();
        m.reactions.clear();
        put_message(&us.store, &m).await.unwrap();
        let ev = deliver(&rx, &us, &a, &react(&me, T0, LAUGH, t + 5), t + 5).await;
        assert!(ev.is_empty(), "{ev:?}");
    });
}

/// Desktop replays an early reaction through the same `handleReaction`
/// (`modifyTargetMessage.preload.ts` L305-327, `shouldPersist: false`),
/// which notifies at L533-542: a held reaction (memory only, this session)
/// to our message notifies when the target is stored. A held removal does
/// not.
#[test]
fn held_reaction_replay_notifies_as_desktop() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        let me = us.aci_str();
        let t = T0 + 100;
        assert!(
            deliver(&rx, &us, &a, &react(&me, T0, THUMB, t), t)
                .await
                .is_empty()
        );
        assert_eq!(rx.held_reaction_count(), 1);
        let ev = deliver(&rx, &us, &ph, &sync_text(&a.aci(), "mine", T0, None), T0).await;
        assert_eq!(rx.held_reaction_count(), 0);
        assert_eq!(notifies(&ev), vec![a.aci()], "{ev:?}");
        // The notification follows the update.
        let n = ev
            .iter()
            .position(|e| matches!(e, Event::ReactionNotify { .. }))
            .unwrap();
        assert!(
            ev[..n]
                .iter()
                .any(|e| matches!(e, Event::MessageUpdated { .. })),
            "{ev:?}"
        );
        // A held removal of it.
        let t2 = T0 + 2_000;
        deliver(&rx, &us, &a, &react(&me, t2, THUMB, t2 + 1), t2 + 1).await;
        deliver(&rx, &us, &a, &unreact(&me, t2, THUMB, t2 + 2), t2 + 2).await;
        assert_eq!(rx.held_reaction_count(), 2);
        let ev = deliver(&rx, &us, &ph, &sync_text(&a.aci(), "later", t2, None), t2).await;
        assert_eq!(rx.held_reaction_count(), 0);
        assert!(stored(&us, &a.aci(), &me, t2).await.reactions.is_empty());
        // Desktop notifies for the add, then the removal takes that
        // reactor's notification away (`Reactions.preload.ts` L482-490):
        // nothing is left to show.
        assert!(notifies(&ev).is_empty(), "{ev:?}");
        // Two held adds of hers: one notification.
        let t3 = T0 + 3_000;
        deliver(&rx, &us, &a, &react(&me, t3, THUMB, t3 + 1), t3 + 1).await;
        deliver(&rx, &us, &a, &react(&me, t3, HEART, t3 + 2), t3 + 2).await;
        let ev = deliver(&rx, &us, &ph, &sync_text(&a.aci(), "third", t3, None), t3).await;
        assert_eq!(notifies(&ev), vec![a.aci()], "{ev:?}");
    });
}

/// Fix round 1: our outgoing message whose timer ran out by server time
/// (the sweep's clock) is gone, even before the sweep: a reaction to it is
/// refused (not stored, no notification), live and replayed. The control:
/// the same message before its expiry takes it and notifies.
#[test]
fn expired_target_takes_no_reaction_and_never_notifies() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        let me = us.aci_str();
        deliver(&rx, &us, &ph, &sync_text(&a.aci(), "mine", T0, None), T0).await;
        let mut m = stored(&us, &a.aci(), &me, T0).await;
        m.expires_in_ms = Some(1_000);
        m.expires_at = Some(T0 + 1_000);
        put_message(&us.store, &m).await.unwrap();
        // Live, before the expiry: the control.
        rx.set_server_now(Some(T0 + 999));
        let ev = deliver(&rx, &us, &a, &react(&me, T0, THUMB, T0 + 10), T0 + 10).await;
        assert_eq!(notifies(&ev), vec![a.aci()], "control: {ev:?}");
        // Live, expired: refused.
        rx.set_server_now(Some(T0 + 1_000));
        let ev = deliver(&rx, &us, &a, &react(&me, T0, HEART, T0 + 20), T0 + 20).await;
        assert!(ev.is_empty(), "{ev:?}");
        let got = stored(&us, &a.aci(), &me, T0).await;
        assert_eq!(pairs(&got), vec![(a.aci(), THUMB.into(), T0 + 10)]);
        // Replayed: held before our message arrives, already expired then.
        let t2 = T0 + 5_000;
        rx.set_server_now(Some(t2 + 60_000));
        deliver(&rx, &us, &a, &react(&me, t2, THUMB, t2 + 1), t2 + 1).await;
        assert_eq!(rx.held_reaction_count(), 1);
        let ev = deliver(
            &rx,
            &us,
            &ph,
            &sync_text(&a.aci(), "brief", t2, Some(1)),
            t2,
        )
        .await;
        assert!(notifies(&ev).is_empty(), "{ev:?}");
        assert!(updated(&ev).is_empty(), "{ev:?}");
        assert_eq!(rx.held_reaction_count(), 0, "dropped, not held");
        assert!(stored(&us, &a.aci(), &me, t2).await.reactions.is_empty());
    });
}

/// Task 2 (carried minor 1): the history import's replay judges expiry by
/// the import's own server time, passed in, never through the receiver's
/// shared live clock. A live envelope whose clock `serve` sets while the
/// import is suspended keeps that clock (it is not put back to the value
/// from before the import), and the import's replay is not judged by it.
#[test]
fn the_import_clock_never_clobbers_the_live_one() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        let me = us.aci_str();
        // Ours, live: expires at T0 + 1000.
        deliver(&rx, &us, &ph, &sync_text(&a.aci(), "mine", T0, None), T0).await;
        let mut m = stored(&us, &a.aci(), &me, T0).await;
        m.expires_in_ms = Some(1_000);
        m.expires_at = Some(T0 + 1_000);
        put_message(&us.store, &m).await.unwrap();
        // A held reaction to an imported one of ours (expires at T0 + 1500).
        let t2 = T0 + 5;
        rx.set_server_now(Some(T0 + 10));
        deliver(&rx, &us, &a, &react(&me, t2, THUMB, T0 + 20), T0 + 20).await;
        assert_eq!(rx.held_reaction_count(), 1);
        let mut m2 = m.clone();
        m2.id = format!("{me}.{t2}");
        m2.ts = t2;
        m2.expires_at = Some(T0 + 1_500);
        put_message(&us.store, &m2).await.unwrap();
        us.store
            .put(NS_MSGIDX, &m2.id, &m2.conv_id.to_string())
            .await
            .unwrap();
        // The live clock before the import: nothing expired yet.
        rx.set_server_now(Some(T0 + 500));
        let gone = [crate::backup::import::StoredRef {
            conv_id: a.aci(),
            author: me.clone(),
            ts: T0 + 7,
            stamps: vec![],
        }];
        let written = [crate::backup::import::StoredRef {
            conv_id: a.aci(),
            author: me.clone(),
            ts: t2,
            stamps: vec![],
        }];
        let envelope = send(&a, &us, &react(&me, T0, HEART, T0 + 30), T0 + 30).await;
        // The import suspends at its first read (after it took the persist
        // lock); meanwhile `serve` sets the live clock (both messages
        // expired by it) and handles a reaction to the first.
        us.backend.yield_next_gets(1);
        let import = rx.settle_imported(&gone, &written, T0 + 100);
        let live = async {
            rx.set_server_now(Some(T0 + 2_000));
            rx.handle(&envelope, T0 + 30).await.unwrap()
        };
        let (settled, live_ev) = futures::join!(import, live);
        settled.unwrap();
        // The live reaction was judged by the live clock: refused.
        assert!(live_ev.is_empty(), "{live_ev:?}");
        assert!(stored(&us, &a.aci(), &me, T0).await.reactions.is_empty());
        // The import's replay by its own time: applied.
        assert_eq!(
            pairs(&stored(&us, &a.aci(), &me, t2).await),
            vec![(a.aci(), THUMB.into(), T0 + 20)]
        );
        assert_eq!(rx.held_reaction_count(), 0);
    });
}

/// Task 2 (carried minor 2): a held reaction to one of our edits notifies
/// when it is replayed, but a later held edit and a held delete for
/// everyone of that message end it deleted within the same envelope.
/// `finalize_deleted` puts the tombstone where the message's first event
/// was, ahead of the notification; the batch filter still drops it (the
/// deleted ids of the whole batch count, not only the later ones).
#[test]
fn a_notify_dropped_by_a_tombstone_placed_ahead_of_it() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        let ph = phone(&us).await;
        establish(&a, &us, 0).await;
        establish(&ph, &us, 1).await;
        let me = us.aci_str();
        let (e1, e2) = (T0 + 10, T0 + 20);
        // Held, before our message: her reaction to our first edit, our
        // phone's two edits and its delete for everyone of the second.
        deliver(&rx, &us, &a, &react(&me, e1, THUMB, T0 + 30), T0 + 30).await;
        deliver(
            &rx,
            &us,
            &ph,
            &sync_edit(&a.aci(), edit_message(T0, "one", e1), None),
            e1,
        )
        .await;
        deliver(
            &rx,
            &us,
            &ph,
            &sync_edit(&a.aci(), edit_message(e1, "two", e2), None),
            e2,
        )
        .await;
        deliver(&rx, &us, &ph, &sync_delete(&a.aci(), e2, T0 + 40), T0 + 40).await;
        let mut ev = deliver(&rx, &us, &ph, &sync_text(&a.aci(), "zero", T0, None), T0).await;
        assert!(stored(&us, &a.aci(), &me, T0).await.deleted, "{ev:?}");
        let tomb = ev.iter().position(|e| {
            matches!(e, Event::MessageAdded { message } | Event::MessageUpdated { message } if message.deleted)
        });
        let notify = ev
            .iter()
            .position(|e| matches!(e, Event::ReactionNotify { .. }));
        assert!(
            matches!((tomb, notify), (Some(t), Some(n)) if t < n),
            "the scenario: tombstone ahead of the notify: {ev:?}"
        );
        crate::receive::drop_taken_back(&mut ev);
        assert!(notifies(&ev).is_empty(), "{ev:?}");
    });
}

/// Fix round 1 (minor 2): the batch filter drops a notification when a
/// *later* event takes all its reactions back (an add after the take-back
/// stays), or when a tombstone of its message stands anywhere in the batch
/// (`finalize_deleted` may put it first); take-backs are never left.
#[test]
fn drop_taken_back_follows_the_batch_order() {
    use crate::model::NotifyKeys;
    let n = |m: &str, r: &str| Event::ReactionNotify {
        conv_id: "c".into(),
        message_id: m.into(),
        keys: NotifyKeys(vec![(m.into(), r.into())]),
    };
    let back = |m: &str, r: &str| Event::ReactionTakenBack {
        keys: NotifyKeys(vec![(m.into(), r.into())]),
    };
    let only = |mut ev: Vec<Event>| {
        crate::receive::drop_taken_back(&mut ev);
        assert!(
            ev.iter()
                .all(|e| !matches!(e, Event::ReactionTakenBack { .. }))
        );
        ev.len()
    };
    assert_eq!(only(vec![n("a.1", "x"), back("a.1", "x")]), 0);
    assert_eq!(
        only(vec![back("a.1", "x"), n("a.1", "x")]),
        1,
        "re-added after"
    );
    assert_eq!(
        only(vec![n("a.1", "x"), back("a.1", "y")]),
        1,
        "another reactor"
    );
    assert_eq!(
        only(vec![n("a.1", "x"), back("a.2", "x")]),
        1,
        "another message"
    );
    let two = Event::ReactionNotify {
        conv_id: "c".into(),
        message_id: "a.1".into(),
        keys: NotifyKeys(vec![("a.1".into(), "x".into()), ("a.1".into(), "y".into())]),
    };
    // The newest reaction taken back: the event names the one still standing.
    let mut ev = vec![
        Event::ReactionNotify {
            conv_id: "c".into(),
            message_id: "a.2".into(),
            keys: NotifyKeys(vec![("a.1".into(), "x".into()), ("a.2".into(), "y".into())]),
        },
        back("a.2", "y"),
    ];
    crate::receive::drop_taken_back(&mut ev);
    assert!(
        matches!(&ev[..], [Event::ReactionNotify { message_id, .. }] if message_id == "a.1"),
        "{ev:?}"
    );
    assert_eq!(
        only(vec![two.clone(), back("a.1", "x")]),
        1,
        "y still counts"
    );
    assert_eq!(only(vec![two, back("a.1", "x"), back("a.1", "y")]), 0);
}

// Message request responses, the block lists and the blocked drop
// (signal-facts 7.2).

fn sid_bytes(sid: &str) -> Vec<u8> {
    Aci::parse_from_service_id_string(sid)
        .unwrap()
        .service_id_binary()
}

fn mrr(
    ty: sp::sync_message::message_request_response::Type,
    aci: Option<&str>,
    group_id: Option<Vec<u8>>,
) -> sp::Content {
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::MessageRequestResponse(
            sp::sync_message::MessageRequestResponse {
                thread_aci: None,
                group_id,
                r#type: Some(ty as i32),
                thread_aci_binary: aci.map(aci_bytes),
            },
        )),
        ..Default::default()
    })
}

fn blocked_sync(b: sp::sync_message::Blocked) -> sp::Content {
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Blocked(b)),
        ..Default::default()
    })
}

fn blocked_aci(sid: &str) -> sp::sync_message::blocked::BlockedAci {
    sp::sync_message::blocked::BlockedAci {
        aci_binary: Some(sid_bytes(sid)),
        timestamp: Some(T0),
    }
}

fn group_data(body: &str, ts: u64, mk: [u8; 32]) -> sp::Content {
    let mut c = text(body, ts);
    dm_mut(&mut c).group_v2 = Some(sp::GroupContextV2 {
        master_key: Some(mk.to_vec()),
        revision: Some(1),
        group_change: None,
    });
    c
}

/// A transcript from our phone of a text to `dest` (`group`: its master key).
fn transcript(dest: Option<&str>, group: Option<[u8; 32]>, ts: u64) -> sp::Content {
    let message = match group {
        Some(mk) => group_data("own", ts, mk),
        None => text("own", ts),
    };
    let Some(sp::content::Content::DataMessage(dm)) = message.content else {
        unreachable!()
    };
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
            destination_service_id: dest.map(str::to_owned),
            timestamp: Some(ts),
            message: Some(dm),
            ..Default::default()
        })),
        ..Default::default()
    })
}

/// Alice and our phone, both with a session to us.
async fn alice_and_phone(us: &Us) -> (Peer, Peer) {
    let a = alice().await;
    establish(&a, us, 0).await;
    let ph = phone(us).await;
    establish(&ph, us, 1).await;
    (a, ph)
}

async fn take(
    rx: &Receiver<MemoryBackend>,
    p: &Peer,
    us: &Us,
    c: sp::Content,
    ts: u64,
) -> Vec<Event> {
    rx.handle(&send(p, us, &c, ts).await, ts).await.unwrap()
}

async fn acceptance(us: &Us, key: &str) -> Option<accept::Acceptance> {
    accept::get_acceptance(&us.store, key).await.unwrap()
}

async fn blocks(us: &Us) -> accept::Blocked {
    accept::load_blocked(&us.store).await.unwrap()
}

fn parsed(sid: &str) -> Aci {
    Aci::parse_from_service_id_string(sid).unwrap()
}

#[test]
fn mrr_accept_makes_direct_chat_accepted_and_unblocks() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let mut names = ContactNames::default();
        names.e164 = Some("+4930111".into());
        put_contact(&us.store, &a.aci(), &names).await.unwrap();
        // Blocked by ACI and by number; with a removal stage.
        let b = sp::sync_message::Blocked {
            blocked_acis: vec![blocked_aci(&a.aci())],
            blocked_e164s: vec![sp::sync_message::blocked::BlockedE164 {
                e164: Some("+4930111".into()),
                timestamp: Some(T0),
            }],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0).await;
        let mut before = acceptance(&us, &a.aci()).await.unwrap();
        before.removal_stage = Some(accept::RemovalStage::MessageRequest);
        accept::put_acceptance(&us.store, &a.aci(), &before)
            .await
            .unwrap();
        assert!(blocks(&us).await.sender_blocked(&parsed(&a.aci()), None));
        let c = mrr(Type::Accept, Some(&a.aci()), None);
        take(&rx, &ph, &us, c, T0 + 1).await;
        let b = blocks(&us).await;
        assert!(!b.sender_blocked(&parsed(&a.aci()), Some("+4930111")));
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert_eq!(got.response, Some(accept::MrrType::Accept));
        assert!(got.profile_sharing && got.live);
        assert!(got.removal_stage.is_none());
    });
}

#[test]
fn mrr_block_drops_later_messages_receipts_and_notifications() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        take(&rx, &ph, &us, mrr(Type::Block, Some(&a.aci()), None), T0).await;
        let b = blocks(&us).await;
        assert!(b.live && b.sender_blocked(&parsed(&a.aci()), None));
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert_eq!(got.response, Some(accept::MrrType::Block));
        assert!(!got.profile_sharing && got.live);

        let ev = take(&rx, &a, &us, text("hi", T0 + 1), T0 + 1).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert!(us.conversation(&a.aci()).await.is_none());
        assert!(
            us.store
                .list::<Vec<u8>>(NS_UNPROCESSED)
                .await
                .unwrap()
                .is_empty()
        );

        // Our own message to her is stored; her receipt changes nothing.
        take(
            &rx,
            &ph,
            &us,
            transcript(Some(&a.aci()), None, T0 + 2),
            T0 + 2,
        )
        .await;
        let r = receipt(sp::receipt_message::Type::Delivery, &[T0 + 2]);
        let ev = take(&rx, &a, &us, r, T0 + 3).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(us.messages(&a.aci()).await[0].status, MessageStatus::Sent);
    });
}

#[test]
fn mrr_group_id_must_be_32_bytes() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        // Even with a thread ACI beside it, the message is dropped.
        let c = mrr(Type::Block, Some(&a.aci()), Some(vec![7; 31]));
        take(&rx, &ph, &us, c, T0).await;
        assert!(acceptance(&us, &a.aci()).await.is_none());
        let none = us.store.list::<Vec<u8>>(accept::NS_ACCEPT).await.unwrap();
        assert!(none.is_empty());
        assert!(blocks(&us).await == accept::Blocked::default());
    });
}

#[test]
fn spam_sets_reported_only() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        take(&rx, &ph, &us, mrr(Type::Spam, Some(&a.aci()), None), T0).await;
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert!(got.reported);
        assert_eq!(got.response, Some(accept::MrrType::Spam));
        assert!(!blocks(&us).await.sender_blocked(&parsed(&a.aci()), None));
    });
}

#[test]
fn group_response_before_group_known_applies_on_first_message() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let mk = [9u8; 32];
        let id = group_identifier(&mk);
        let c = mrr(Type::Accept, None, Some(id.to_vec()));
        take(&rx, &ph, &us, c, T0).await;
        let pending = format!("gid:{}", hex(&id));
        assert!(acceptance(&us, &pending).await.is_some());

        take(&rx, &a, &us, group_data("hi", T0 + 1, mk), T0 + 1).await;
        let conv = group_conversation_id(&mk);
        let got = acceptance(&us, &conv).await.unwrap();
        assert_eq!(got.response, Some(accept::MrrType::Accept));
        assert!(acceptance(&us, &pending).await.is_none());

        // A response for a group already known goes to its record.
        let c = mrr(Type::Spam, None, Some(id.to_vec()));
        take(&rx, &ph, &us, c, T0 + 2).await;
        assert!(acceptance(&us, &conv).await.unwrap().reported);
        assert!(acceptance(&us, &pending).await.is_none());
    });
}

#[test]
fn unblock_by_blocked_sync_accepts_and_receives_again() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let b = sp::sync_message::Blocked {
            blocked_acis: vec![blocked_aci(&a.aci())],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0).await;
        assert_eq!(blocks(&us).await.acis, vec![(parsed(&a.aci()), Some(T0))]);
        assert!(blocks(&us).await.live);
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert_eq!(got.response, Some(accept::MrrType::Block));
        take(&rx, &a, &us, text("dropped", T0 + 1), T0 + 1).await;
        assert!(us.messages(&a.aci()).await.is_empty());

        take(&rx, &ph, &us, blocked_sync(Default::default()), T0 + 2).await;
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert_eq!(got.response, Some(accept::MrrType::Accept));
        take(&rx, &a, &us, text("back", T0 + 3), T0 + 3).await;
        assert_eq!(us.messages(&a.aci()).await[0].body, "back");
    });
}

#[test]
fn blocked_e164_drops_sender_with_that_stored_number() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let b = sp::sync_message::Blocked {
            blocked_e164s: vec![sp::sync_message::blocked::BlockedE164 {
                e164: Some("+4930111".into()),
                timestamp: None,
            }],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0).await;
        // No stored number: not blocked.
        take(&rx, &a, &us, text("one", T0 + 1), T0 + 1).await;
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
        let mut names = ContactNames::default();
        names.e164 = Some("+4930111".into());
        put_contact(&us.store, &a.aci(), &names).await.unwrap();
        take(&rx, &a, &us, text("two", T0 + 2), T0 + 2).await;
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
    });
}

#[test]
fn blocked_group_drops_incoming_but_keeps_own_transcripts() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let mk = [9u8; 32];
        let conv = group_conversation_id(&mk);
        let b = sp::sync_message::Blocked {
            blocked_groups: vec![
                sp::sync_message::blocked::BlockedGroup {
                    group_id: Some(group_identifier(&mk).to_vec()),
                    timestamp: Some(T0),
                },
                // Wrong length: skipped.
                sp::sync_message::blocked::BlockedGroup {
                    group_id: Some(vec![1; 31]),
                    timestamp: Some(T0),
                },
            ],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0).await;
        assert_eq!(blocks(&us).await.groups.len(), 1);
        let ev = take(&rx, &a, &us, group_data("hi", T0 + 1, mk), T0 + 1).await;
        assert!(ev.is_empty(), "{ev:?}");
        // An edit of a message of the group is dropped too.
        let em = edit_content(sp::EditMessage {
            target_sent_timestamp: Some(T0 + 1),
            data_message: match group_data("edited", T0 + 2, mk).content {
                Some(sp::content::Content::DataMessage(dm)) => Some(dm),
                _ => None,
            },
        });
        let ev = take(&rx, &a, &us, em, T0 + 2).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert!(us.conversation(&conv).await.is_none());
        // The sender's direct messages still arrive.
        take(&rx, &a, &us, text("direct", T0 + 3), T0 + 3).await;
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
        take(&rx, &ph, &us, transcript(None, Some(mk), T0 + 4), T0 + 4).await;
        assert_eq!(us.messages(&conv).await.len(), 1);
    });
}

#[test]
fn legacy_blocked_fields_used_only_without_modern_ones() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let bob = random_aci().service_id_string();
        let gid = [3u8; 32];
        // Modern fields present: the legacy ones are ignored.
        let b = sp::sync_message::Blocked {
            blocked_acis: vec![blocked_aci(&a.aci())],
            acis: vec![bob.clone()],
            numbers: vec!["+1".into()],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0).await;
        let got = blocks(&us).await;
        assert_eq!(got.acis, vec![(parsed(&a.aci()), Some(T0))]);
        assert!(got.e164s.is_empty() && got.groups.is_empty());

        // Legacy only: binary ACIs are preferred; a kept entry keeps its
        // time.
        let b = sp::sync_message::Blocked {
            acis_binary: vec![sid_bytes(&a.aci()), sid_bytes(&bob)],
            numbers: vec!["+1".into()],
            group_ids: vec![gid.to_vec(), vec![1; 31]],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0 + 1).await;
        let got = blocks(&us).await;
        assert_eq!(
            got.acis,
            vec![(parsed(&a.aci()), Some(T0)), (parsed(&bob), None)]
        );
        assert_eq!(got.e164s, vec![("+1".to_string(), None)]);
        assert_eq!(got.groups, vec![(gid, None)]);
        let r = acceptance(&us, &bob).await.unwrap().response;
        assert_eq!(r, Some(accept::MrrType::Block));

        // Legacy without ACI fields leaves the ACIs (Desktop), and replaces
        // the numbers and groups.
        let b = sp::sync_message::Blocked {
            numbers: vec!["+2".into()],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0 + 2).await;
        let got = blocks(&us).await;
        assert_eq!(got.acis.len(), 2);
        assert_eq!(got.e164s, vec![("+2".to_string(), None)]);
        assert!(got.groups.is_empty());

        // The string ACIs, without binary ones.
        let b = sp::sync_message::Blocked {
            acis: vec![bob.clone()],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0 + 3).await;
        assert_eq!(blocks(&us).await.acis, vec![(parsed(&bob), None)]);
        let r = acceptance(&us, &a.aci()).await.unwrap().response;
        assert_eq!(r, Some(accept::MrrType::Accept));
    });
}

#[test]
fn blocked_sender_gets_no_read_receipt() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        rx.store_read_receipts(true).await.unwrap();
        // A system contact stays accepted when blocked by number.
        let mut names = ContactNames::default();
        names.system_given = Some("Alice".into());
        names.e164 = Some("+4930111".into());
        put_contact(&us.store, &a.aci(), &names).await.unwrap();
        take(&rx, &a, &us, text("hi", T0), T0).await;
        let conv = us.conversation(&a.aci()).await.unwrap();
        let reads = [(a.aci(), T0)];
        let got = rx.receipt_targets(&conv, false, &reads).await.unwrap();
        assert_eq!(got, vec![(parsed(&a.aci()), T0)]);
        let b = sp::sync_message::Blocked {
            numbers: vec!["+4930111".into()],
            ..Default::default()
        };
        take(&rx, &ph, &us, blocked_sync(b), T0 + 1).await;
        let mut a_record = acceptance(&us, &a.aci()).await.unwrap_or_default();
        a_record.response = Some(accept::MrrType::Accept);
        accept::put_acceptance(&us.store, &a.aci(), &a_record)
            .await
            .unwrap();
        let got = rx.receipt_targets(&conv, false, &reads).await.unwrap();
        assert!(got.is_empty());
    });
}

// A synced DELETE wipes the chat's history; hidden chats (signal-facts
// 7.3).

/// A queued action of `conv` (`ts`: its own timestamp).
fn queued_reaction(conv: &str, ts: u64) -> crate::send::queue::ActionEntry {
    crate::send::queue::ActionEntry {
        conv: conv.into(),
        ts,
        kind: crate::send::queue::ActionKind::Reaction {
            target: "x.1".into(),
            target_ts: 1,
            emoji: "\u{1F44D}".into(),
            remove: false,
            prev: None,
        },
        created_ms: 1,
        attempts: 0,
        due_ms: 0,
        pending: None,
        reached: false,
        sync_owed: false,
        delivered: vec![],
        synced: false,
    }
}

async fn put_queue(us: &Us, entries: Vec<crate::send::queue::ActionEntry>) {
    let q = crate::send::queue::ActionQueue { entries };
    us.store
        .put_encoded(
            crate::client::NS,
            crate::send::queue::K_ACTION_QUEUE,
            &q.encode().unwrap(),
        )
        .await
        .unwrap();
}

async fn queued_convs(us: &Us) -> Vec<String> {
    us.store
        .get_with(
            crate::client::NS,
            crate::send::queue::K_ACTION_QUEUE,
            crate::send::queue::ActionQueue::decode,
        )
        .await
        .unwrap()
        .map(|q| q.entries.iter().map(|e| e.conv.clone()).collect())
        .unwrap_or_default()
}

#[test]
fn synced_delete_wipes_messages_media_actions_and_sentin_keeps_group_info() {
    use crate::kept::{KeptRecord, NS_KEPT, NS_KEPT_INDEX, chunk_key};
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let mk = [9u8; 32];
        let g = group_conversation_id(&mk);
        // Alice's message with an attachment, and ours.
        let mut c = data(Some("pics"), T0, vec![pointer(1)]);
        dm_mut(&mut c).group_v2 = Some(sp::GroupContextV2 {
            master_key: Some(mk.to_vec()),
            revision: Some(1),
            group_change: None,
        });
        take(&rx, &a, &us, c, T0).await;
        take(&rx, &ph, &us, transcript(None, Some(mk), T0 + 1), T0 + 1).await;
        // A direct chat of hers stays as it is.
        take(&rx, &a, &us, text("direct", T0 + 2), T0 + 2).await;
        let msgs = us.messages(&g).await;
        assert_eq!(msgs.len(), 2);
        assert_eq!(sent_flag(&us.store, &g).await.unwrap(), Some(true));
        let theirs = stored(&us, &g, &a.aci(), T0).await;
        let id0 = attachment_id(&theirs.id, 0);
        us.store
            .put(NS_KEPT, &chunk_key(&id0, 0), &vec![9u8; 16])
            .await
            .unwrap();
        let rec = KeptRecord::V1 {
            size: 16,
            chunks: 1,
            sha256: [0; 32],
            content_type: "image/png".into(),
        };
        us.store
            .put_encoded(NS_KEPT_INDEX, &id0, &rec.encode().unwrap())
            .await
            .unwrap();
        assert!(
            media_entries(&us, &theirs)
                .await
                .iter()
                .all(Option::is_some)
        );
        put_queue(
            &us,
            vec![queued_reaction(&g, 50), queued_reaction(&a.aci(), 51)],
        )
        .await;
        let group_before = get_group(&us.store, &g).await.unwrap().unwrap();
        let _ = rx.take_deleted_media();

        let id = group_identifier(&mk);
        let ev = take(
            &rx,
            &ph,
            &us,
            mrr(Type::Delete, None, Some(id.to_vec())),
            T0 + 3,
        )
        .await;
        assert!(us.messages(&g).await.is_empty());
        for m in &msgs {
            assert!(!has_key(&us, NS_MSGIDX, &m.id).await);
        }
        assert!(!has_key(&us, NS_KEPT_INDEX, &id0).await);
        assert!(!has_key(&us, NS_KEPT, &chunk_key(&id0, 0)).await);
        assert!(
            media_entries(&us, &theirs)
                .await
                .iter()
                .all(Option::is_none)
        );
        let gone = rx.take_deleted_media();
        assert!(gone.chunks.contains(&chunk_key(&id0, 0)));
        for m in &msgs {
            assert!(gone.messages.contains(&m.id));
        }
        assert_eq!(sent_flag(&us.store, &g).await.unwrap(), None);
        assert_eq!(queued_convs(&us).await, vec![a.aci()]);
        let group_after = get_group(&us.store, &g).await.unwrap().unwrap();
        assert!(group_after == group_before, "group info untouched");
        let conv = us.conversation(&g).await.expect("the record stays");
        assert_eq!((conv.last_ts, conv.unread), (0, 0));
        let got = acceptance(&us, &g).await.unwrap();
        assert!(got.cleared && !got.profile_sharing);
        assert_eq!(got.response, Some(accept::MrrType::Delete));
        // One update, of a hidden chat; the direct chat is untouched.
        let updates = conv_updates(&ev);
        assert_eq!(updates.len(), 1, "{ev:?}");
        assert_eq!(
            (updates[0].id.as_str(), updates[0].hidden),
            (g.as_str(), Some(true))
        );
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
    });
}

#[test]
fn deleted_chat_hidden_until_new_message() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        take(&rx, &a, &us, text("one", T0), T0).await;
        let c = us.conversation(&a.aci()).await.unwrap();
        assert_eq!(titled(&us.store, "", c).await.unwrap().hidden, None);
        take(
            &rx,
            &ph,
            &us,
            mrr(Type::Delete, Some(&a.aci()), None),
            T0 + 1,
        )
        .await;
        let c = us.conversation(&a.aci()).await.unwrap();
        assert_eq!(titled(&us.store, "", c).await.unwrap().hidden, Some(true));
        // Desktop: an empty direct chat counts as accepted.
        let c = us.conversation(&a.aci()).await.unwrap();
        let me = us.aci_str();
        assert!(
            conversation_accepted(&us.store, Some(&me), &c, None)
                .await
                .unwrap()
        );

        let ev = take(&rx, &a, &us, text("two", T0 + 2), T0 + 2).await;
        let updates = conv_updates(&ev);
        assert_eq!(updates.len(), 1, "{ev:?}");
        assert_eq!(updates[0].hidden, None);
        assert!(!acceptance(&us, &a.aci()).await.unwrap().cleared);
        let c = us.conversation(&a.aci()).await.unwrap();
        assert_eq!(titled(&us.store, "", c).await.unwrap().hidden, None);
        assert_eq!(us.messages(&a.aci()).await.len(), 1);
    });
}

/// Fix I2 (Desktop wins): a removed contact (`removalStage`
/// `justNotification`, Desktop `removeContact`) stays listed, as Desktop's
/// left pane asks only `activeAt` (`state/selectors/conversations.dom.ts`
/// L448-500); the stage only makes it not accepted, and its first incoming
/// message (not ours) makes it `messageRequest`.
#[test]
fn removed_contact_stays_listed_and_incoming_makes_it_a_message_request() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        take(&rx, &a, &us, text("one", T0), T0).await;
        let removed = accept::Acceptance {
            removal_stage: Some(accept::RemovalStage::JustNotification),
            live: true,
            ..Default::default()
        };
        accept::put_acceptance(&us.store, &a.aci(), &removed)
            .await
            .unwrap();
        let me = us.aci_str();
        let c = us.conversation(&a.aci()).await.unwrap();
        assert!(
            !conversation_accepted(&us.store, Some(&me), &c, None)
                .await
                .unwrap()
        );
        assert_eq!(
            titled(&us.store, "", c).await.unwrap().hidden,
            None,
            "listed"
        );
        // Our own message from the phone leaves the stage.
        let ev = take(
            &rx,
            &ph,
            &us,
            transcript(Some(&a.aci()), None, T0 + 1),
            T0 + 1,
        )
        .await;
        assert_eq!(conv_updates(&ev)[0].hidden, None);
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert_eq!(
            got.removal_stage,
            Some(accept::RemovalStage::JustNotification)
        );

        let ev = take(&rx, &a, &us, text("two", T0 + 2), T0 + 2).await;
        assert_eq!(conv_updates(&ev)[0].hidden, None);
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert_eq!(
            got.removal_stage,
            Some(accept::RemovalStage::MessageRequest)
        );
        assert!(got.live);
        let c = us.conversation(&a.aci()).await.unwrap();
        assert!(
            !conversation_accepted(&us.store, Some(&me), &c, None)
                .await
                .unwrap()
        );
        assert_eq!(titled(&us.store, "", c).await.unwrap().hidden, None);
    });
}

#[test]
fn stored_conversation_record_never_carries_hidden() {
    let mut c = Conversation {
        id: "c".into(),
        kind: ConversationKind::Direct,
        title: "t".into(),
        last_ts: 1,
        unread: 2,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    };
    let plain = crate::model::encode_conversation(&c).unwrap();
    c.hidden = Some(true);
    assert_eq!(crate::model::encode_conversation(&c).unwrap(), plain);
    // Shown to the UI, never read from it.
    let json = serde_json::to_value(&c).unwrap();
    assert_eq!(json["hidden"], serde_json::json!(true));
    let mut back = json.clone();
    back["hidden"] = serde_json::json!(true);
    let read: Conversation = serde_json::from_value(back).unwrap();
    assert_eq!(read.hidden, None);
}

/// Note to Self (signal-facts 6.16) is display only: a conversation with
/// the flag is stored byte for byte as without it, and never read back.
#[test]
fn stored_conversation_record_never_carries_note_to_self() {
    let mut c = Conversation {
        id: "c".into(),
        kind: ConversationKind::Direct,
        title: "t".into(),
        last_ts: 1,
        unread: 2,
        auto_keep: false,
        expire_timer_s: Some(60),
        expire_timer_version: 3,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    };
    let plain = crate::model::encode_conversation(&c).unwrap();
    c.note_to_self = Some(true);
    let flagged = crate::model::encode_conversation(&c).unwrap();
    assert_eq!(flagged, plain);
    assert_eq!(
        crate::model::decode_conversation(&flagged)
            .unwrap()
            .note_to_self,
        None
    );
    let json = serde_json::to_value(&c).unwrap();
    assert_eq!(json["noteToSelf"], serde_json::json!(true));
    let read: Conversation = serde_json::from_value(json).unwrap();
    assert_eq!(read.note_to_self, None);
}

/// Fix M2: a wiped message's copied quote goes from a private reply in
/// another chat (its `MessageUpdated` is emitted), and a reply inside the
/// wiped chat that quotes a wiped message goes with the chat (no event,
/// no record, no index entry).
#[test]
fn synced_delete_clears_quotes_in_other_chats_and_wipes_replies_inside() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let mk = [9u8; 32];
        let g = group_conversation_id(&mk);
        let gid = group_identifier(&mk);
        let me = us.aci_str();
        // Our message in the group (its text: "own").
        take(&rx, &ph, &us, transcript(None, Some(mk), T0), T0).await;
        // Her reply inside the group, quoting it.
        let mut inside = group_data("inside reply", T0 + 1, mk);
        dm_mut(&mut inside).quote = Some(quote_proto(T0, &me, "own"));
        take(&rx, &a, &us, inside, T0 + 1).await;
        let inside_id = format!("{}.{}", a.aci(), T0 + 1);
        assert!(stored_quote(&us, &g, &a.aci(), T0 + 1).await.is_some());
        // Her private reply in the direct chat.
        let mut q = quote_proto(T0, &me, "forged");
        q.group_id = Some(gid.to_vec());
        take(&rx, &a, &us, reply_content("private", T0 + 2, q), T0 + 2).await;
        let before = stored_quote(&us, &a.aci(), &a.aci(), T0 + 2).await.unwrap();
        assert_eq!(before.text, "own");

        let ev = take(
            &rx,
            &ph,
            &us,
            mrr(Type::Delete, None, Some(gid.to_vec())),
            T0 + 3,
        )
        .await;
        let reply_id = format!("{}.{}", a.aci(), T0 + 2);
        let views = updated(&ev);
        assert_eq!(views.len(), 1, "{ev:?}");
        assert_eq!(views[0].id, reply_id);
        let after = stored_quote(&us, &a.aci(), &a.aci(), T0 + 2).await.unwrap();
        assert!(after.text.is_empty(), "the copied text went");
        assert_eq!(
            stored(&us, &a.aci(), &a.aci(), T0 + 2).await.body,
            "private"
        );
        assert!(us.messages(&g).await.is_empty());
        assert!(!has_key(&us, NS_MSGIDX, &inside_id).await);
        assert!(
            get_message(&us.store, &g, &inside_id)
                .await
                .unwrap()
                .is_none()
        );
    });
}

/// Fix M1: a wipe that fails halfway still hands the messages it already
/// removed to the client's caches (their removals stand with the batch,
/// and the replay lists only the rest).
#[test]
fn a_wipe_failing_halfway_still_reports_what_it_removed() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let (fk, store, rx) = fail_key_receiver(&us).await;
        let (a, ph) = alice_and_phone(&us).await;
        for (body, ts) in [("first", T0), ("second", T0 + 1)] {
            rx.handle(&send(&a, &us, &text(body, ts), ts).await, ts)
                .await
                .unwrap();
        }
        // The wipe removes them in listing order: the second one's read
        // fails (a vault outage).
        let listed = list_messages(&store, &a.aci()).await.unwrap();
        let (first, second) = (listed[0].id.clone(), listed[1].id.clone());
        *fk.key.borrow_mut() =
            Some(store.physical_key_for_test(super::quote::NS_QUOTEDBY, &second));
        let _ = rx.take_deleted_media();
        let c = mrr(Type::Delete, Some(&a.aci()), None);
        let r = rx.handle(&send(&ph, &us, &c, T0 + 3).await, T0 + 3).await;
        assert!(matches!(r, Err(CoreError::Storage(_))), "{r:?}");
        let gone = rx.take_deleted_media();
        // The one removed before the failure; the failing one too (its
        // removal may have gone partway, so its cached bytes go as well).
        assert!(gone.messages.contains(&first), "{:?}", gone.messages);
        assert!(
            get_message(&store, &a.aci(), &first)
                .await
                .unwrap()
                .is_none()
        );
    });
}

/// Fix round 2 (New-1): the wipe marks the chat `wiped` for good; neither a
/// new message nor an ACCEPT clears it (the history import reads it).
#[test]
fn a_wiped_chat_stays_marked_wiped() {
    use sp::sync_message::message_request_response::Type;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        take(&rx, &a, &us, text("one", T0), T0).await;
        assert!(!acceptance(&us, &a.aci()).await.unwrap_or_default().wiped);
        take(
            &rx,
            &ph,
            &us,
            mrr(Type::Delete, Some(&a.aci()), None),
            T0 + 1,
        )
        .await;
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert!(got.cleared && got.wiped && got.live);
        take(&rx, &a, &us, text("two", T0 + 2), T0 + 2).await;
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert!(!got.cleared && got.wiped);
        take(
            &rx,
            &ph,
            &us,
            mrr(Type::Accept, Some(&a.aci()), None),
            T0 + 3,
        )
        .await;
        let got = acceptance(&us, &a.aci()).await.unwrap();
        assert_eq!(got.response, Some(accept::MrrType::Accept));
        assert!(got.wiped);
    });
}

// Who added us (Task 6, signal-facts 7.6).

/// The test group of the "who added us" tests.
const ADDED_MK: [u8; 32] = [0x5b; 32];

/// A group message of [`ADDED_MK`] at `revision` with the embedded
/// `change`; a group update (no body) unless `body` is given.
fn group_update(
    body: Option<&str>,
    revision: u32,
    change: Option<Vec<u8>>,
    ts: u64,
) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::DataMessage(update_dm(
            body, revision, change, ts,
        ))),
        ..Default::default()
    }
}

fn update_dm(
    body: Option<&str>,
    revision: u32,
    change: Option<Vec<u8>>,
    ts: u64,
) -> sp::DataMessage {
    sp::DataMessage {
        body: body.map(Into::into),
        timestamp: Some(ts),
        group_v2: Some(sp::GroupContextV2 {
            master_key: Some(ADDED_MK.to_vec()),
            revision: Some(revision),
            group_change: change,
        }),
        ..Default::default()
    }
}

/// Our phone's transcript of a group update (no body) it sent.
fn sent_update(revision: u32, change: Vec<u8>, ts: u64) -> sp::Content {
    sync(sp::SyncMessage {
        content: Some(sp::sync_message::Content::Sent(sp::sync_message::Sent {
            timestamp: Some(ts),
            message: Some(update_dm(None, revision, Some(change), ts)),
            ..Default::default()
        })),
        ..Default::default()
    })
}

/// Alice is a trusted contact (we share our profile with her).
async fn trust(us: &Us, p: &Peer) {
    let a = accept::Acceptance {
        profile_sharing: true,
        ..Default::default()
    };
    accept::put_acceptance(&us.store, &p.aci(), &a)
        .await
        .unwrap();
}

async fn group_accepted(us: &Us) -> bool {
    let me = us.aci_str();
    let g = group_conversation_id(&ADDED_MK);
    accept::is_accepted(&us.store, &me, &g, ConversationKind::Group, false)
        .await
        .unwrap()
}

fn aci_of(p: &Peer) -> Aci {
    Aci::parse_from_service_id_string(&p.aci()).unwrap()
}

/// A verified change is held for the state (review I1), never stored at
/// once; the update shows nothing (review M4).
#[test]
fn signed_embedded_change_is_held_for_the_state() {
    use crate::groups::change::tests::TestChange;
    block_on(async {
        let us = us().await;
        let t = TestChange::new(1, ADDED_MK);
        let rx = us
            .receiver()
            .with_group_server(t.server.get_public_params());
        let a = alice().await;
        establish(&a, &us, 0).await;
        trust(&us, &a).await;
        let g = group_conversation_id(&ADDED_MK);
        // Alice adds us at revision 3: the update message carries no body.
        let change = t.signed(&t.add(3, aci_of(&a), us.aci, false));
        let ev = take(&rx, &a, &us, group_update(None, 3, Some(change), T0), T0).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(rx.held_adders(), [(g.clone(), aci_of(&a), 3)]);
        assert!(
            acceptance(&us, &g).await.is_none(),
            "not stored before the state"
        );
        assert!(!group_accepted(&us).await);
        // The group became known (to be fetched), but no chat was made.
        assert!(get_group(&us.store, &g).await.unwrap().is_some());
        assert!(us.conversation(&g).await.is_none());
        assert!(us.conversations().await.is_empty());
        assert_eq!(rx.take_revisions_seen(), [(g.clone(), 3)]);
        // A change at or below a stored revision is held too (the state
        // decides it), and a duplicate is held once.
        let change = t.signed(&t.add(3, aci_of(&a), us.aci, false));
        take(
            &rx,
            &a,
            &us,
            group_update(Some("hi"), 3, Some(change), T0 + 1),
            T0 + 1,
        )
        .await;
        assert_eq!(rx.held_adders(), [(g.clone(), aci_of(&a), 3)]);
        // Cleared with the rest of the held state.
        rx.clear_held_state();
        assert!(rx.held_adders().is_empty());
    });
}

#[test]
fn held_adders_are_bounded() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = random_aci();
        for v in 0..(MAX_HELD_ADDERS as u32 + 5) {
            rx.hold_adder("g:x", a, v);
        }
        let held = rx.held_adders();
        assert_eq!(held.len(), MAX_HELD_ADDERS);
        assert_eq!(held[0].2, 5, "the oldest went");
    });
}

#[test]
fn unsigned_or_forged_group_change_sets_no_adder() {
    use crate::groups::change::tests::TestChange;
    block_on(async {
        let us = us().await;
        let t = TestChange::new(1, ADDED_MK);
        let a = alice().await;
        establish(&a, &us, 0).await;
        trust(&us, &a).await;
        let g = group_conversation_id(&ADDED_MK);
        let actions = t.add(3, aci_of(&a), us.aci, false);
        let good = t.signed(&actions);
        let mut flipped = sp_group_change(&good);
        let last = flipped.actions.len() - 1;
        flipped.actions[last] ^= 1;
        let mut unsigned = sp_group_change(&good);
        unsigned.server_signature.clear();
        let other = zkgroup::ServerSecretParams::generate([2; 32]);
        let mut ts = T0;
        // Checked against the test server: every forgery is refused.
        let rx = us
            .receiver()
            .with_group_server(t.server.get_public_params());
        for bad in [
            unsigned.encode_to_vec(),
            t.signed_by(&other, &actions),
            flipped.encode_to_vec(),
        ] {
            take(
                &rx,
                &a,
                &us,
                group_update(None, 3, Some(bad.clone()), ts),
                ts,
            )
            .await;
            ts += 1;
            take(&rx, &a, &us, group_update(Some("hi"), 3, Some(bad), ts), ts).await;
            ts += 1;
            assert!(rx.held_adders().is_empty());
            assert!(
                acceptance(&us, &g)
                    .await
                    .is_none_or(|a| a.added_by.is_none())
            );
            assert!(!group_accepted(&us).await);
        }
        // The production receiver checks the pinned params: a change signed
        // by any other server sets nothing.
        let rx = us.receiver();
        take(
            &rx,
            &a,
            &us,
            group_update(Some("hi"), 3, Some(good), ts),
            ts,
        )
        .await;
        assert!(rx.held_adders().is_empty());
        assert!(!group_accepted(&us).await);
        let c = us.conversation(&g).await.unwrap();
        let me = us.aci_str();
        assert!(
            !conversation_accepted(&us.store, Some(&me), &c, None)
                .await
                .unwrap()
        );
    });
}

/// Review M2: a link join or approval done on our phone reaches us as a
/// bodyless transcript; its verified change holds ourselves as the adder.
#[test]
fn phone_transcript_of_link_join_holds_us() {
    use crate::groups::change::tests::TestChange;
    block_on(async {
        let us = us().await;
        let t = TestChange::new(1, ADDED_MK);
        let rx = us
            .receiver()
            .with_group_server(t.server.get_public_params());
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let g = group_conversation_id(&ADDED_MK);
        let mut forged = sp_group_change(&t.signed(&t.add(4, us.aci, us.aci, true)));
        forged.server_signature[0] ^= 1;
        let ev = take(
            &rx,
            &ph,
            &us,
            sent_update(4, forged.encode_to_vec(), T0),
            T0,
        )
        .await;
        assert!(ev.is_empty());
        assert!(rx.held_adders().is_empty());
        let join = t.signed(&t.add(4, us.aci, us.aci, true));
        let ev = take(&rx, &ph, &us, sent_update(4, join, T0 + 1), T0 + 1).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(rx.held_adders(), [(g.clone(), us.aci, 4)]);
        assert!(us.conversation(&g).await.is_none());
    });
}

/// Review M4: a bodyless update from a blocked sender or of a blocked
/// group does nothing.
#[test]
fn bodyless_update_blocked_does_nothing() {
    use crate::groups::change::tests::TestChange;
    block_on(async {
        let us = us().await;
        let t = TestChange::new(1, ADDED_MK);
        let rx = us
            .receiver()
            .with_group_server(t.server.get_public_params());
        let a = alice().await;
        establish(&a, &us, 0).await;
        let g = group_conversation_id(&ADDED_MK);
        let mut blocked = accept::Blocked::default();
        blocked.block_aci(aci_of(&a), None);
        accept::store_blocked(&us.store, &blocked).await.unwrap();
        let change = t.signed(&t.add(3, aci_of(&a), us.aci, false));
        take(
            &rx,
            &a,
            &us,
            group_update(None, 3, Some(change.clone()), T0),
            T0,
        )
        .await;
        assert!(rx.held_adders().is_empty());
        assert!(get_group(&us.store, &g).await.unwrap().is_none());
        assert!(rx.take_revisions_seen().is_empty());

        let mut blocked = accept::Blocked::default();
        blocked.block_group(group_identifier(&ADDED_MK), None);
        accept::store_blocked(&us.store, &blocked).await.unwrap();
        take(
            &rx,
            &a,
            &us,
            group_update(None, 3, Some(change), T0 + 1),
            T0 + 1,
        )
        .await;
        assert!(rx.held_adders().is_empty());
        assert!(get_group(&us.store, &g).await.unwrap().is_none());
        assert!(rx.take_revisions_seen().is_empty());
        assert!(us.conversations().await.is_empty());
    });
}

fn sp_group_change(bytes: &[u8]) -> sp::GroupChange {
    sp::GroupChange::decode(bytes).unwrap()
}

/// The storage service of [`added_end_to_end`]: one canned state.
struct OneState(RefCell<Option<crate::groups::state::GroupState>>);

#[async_trait::async_trait(?Send)]
impl crate::groups::refresh::GroupEnv<MemoryBackend> for OneState {
    fn server_now_ms(&self) -> Option<u64> {
        Some(T0)
    }

    async fn fetch(
        &self,
        _: &EncryptedStore<MemoryBackend>,
        _: Aci,
        _: Option<Pni>,
        _: &[u8; 32],
        _: u64,
    ) -> Result<crate::groups::state::GroupState, CoreError> {
        Ok(self.0.borrow_mut().take().expect("one fetch"))
    }

    fn emit(&self, _: &Event) {}

    fn title_failed(&self) {}
}

/// The notification text of the newest message of chat `conv_id`.
async fn notification_text(us: &Us, conv_id: &str) -> String {
    let me = us.aci_str();
    let c = us.conversation(conv_id).await.unwrap();
    let accepted = conversation_accepted(&us.store, Some(&me), &c, None)
        .await
        .unwrap();
    let m = us.messages(conv_id).await.pop().unwrap();
    crate::notify::message_text(&crate::notify::Source {
        accepted,
        body: &m.body,
        ranges: &[],
        attachments: &m.attachments,
        view_once: false,
    })
}

/// One receiver end to end: a bodyless signed update from trusted Alice
/// is held, the refresh's state (we joined at its version) confirms it,
/// and the group is accepted: its notification shows the text.
#[test]
fn added_end_to_end() {
    use crate::groups::change::tests::TestChange;
    use crate::groups::refresh::{GroupRefresher, RefreshReason};
    use crate::groups::state::{GroupMember, GroupState, MembershipStatus};
    block_on(async {
        let us = us().await;
        let t = TestChange::new(1, ADDED_MK);
        let rx = Rc::new(
            us.receiver()
                .with_group_server(t.server.get_public_params()),
        );
        let a = alice().await;
        establish(&a, &us, 0).await;
        trust(&us, &a).await;
        let g = group_conversation_id(&ADDED_MK);
        let change = t.signed(&t.add(3, aci_of(&a), us.aci, false));
        take(&rx, &a, &us, group_update(None, 3, Some(change), T0), T0).await;
        take(
            &rx,
            &a,
            &us,
            group_update(Some("hello"), 3, None, T0 + 1),
            T0 + 1,
        )
        .await;
        assert_eq!(
            notification_text(&us, &g).await,
            crate::notify::MESSAGE_REQUEST
        );

        let state = GroupState {
            revision: 3,
            members: vec![
                GroupMember {
                    aci: aci_of(&a),
                    admin: true,
                },
                GroupMember {
                    aci: us.aci,
                    admin: false,
                },
            ],
            our_status: MembershipStatus::Member { admin: false },
            our_joined_at: Some(3),
            ..Default::default()
        };
        let env = Rc::new(OneState(RefCell::new(Some(state))));
        let groups = GroupRefresher::new(us.store.clone(), rx.clone(), env, us.aci, None);
        let seen = rx.take_revisions_seen();
        assert_eq!(seen, [(g.clone(), 3)]);
        groups
            .refresh(&g, RefreshReason::RevisionSeen(3))
            .await
            .unwrap();
        assert_eq!(
            acceptance(&us, &g).await.unwrap().added_by,
            Some(aci_of(&a))
        );
        assert!(rx.held_adders().is_empty());
        assert!(group_accepted(&us).await);
        assert_eq!(notification_text(&us, &g).await, "hello");
    });
}

// --- Audio metadata (voice notes Task 1) ---

#[test]
fn hostile_audio_metadata_is_bounded_or_dropped() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        let audio =
            |seed: u8, waveform: Option<Vec<u8>>, secs: Option<f32>| sp::AttachmentPointer {
                content_type: Some("audio/mpeg".into()),
                audio_waveform: waveform,
                audio_duration_seconds: secs,
                ..pointer(seed)
            };
        let c = data(
            None,
            T0,
            vec![
                audio(1, Some(vec![7; 1000]), Some(1.5)),
                audio(2, Some(vec![1]), Some(f32::NAN)),
                audio(3, Some(vec![1]), Some(-1.0)),
                audio(4, Some(vec![1]), Some(f32::INFINITY)),
                audio(5, Some(vec![1]), Some(1e12)),
                sp::AttachmentPointer {
                    content_type: Some("image/png".into()),
                    audio_waveform: Some(vec![1, 2, 3]),
                    audio_duration_seconds: Some(2.0),
                    ..pointer(6)
                },
                audio(7, Some(vec![]), None),
                audio(8, None, Some(86_400.0)),
                audio(9, None, Some(0.0)),
                sp::AttachmentPointer {
                    content_type: Some("audio/x-aiff".into()),
                    ..audio(10, Some(vec![1]), Some(1.0))
                },
            ],
        );
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let s = &us.messages(&a.aci()).await[0].attachments;
        assert_eq!(s.len(), 10);
        let meta = |w: &[u8], d: Option<u32>| {
            Some(AudioMeta {
                waveform: w.to_vec(),
                duration_ms: d,
            })
        };
        assert_eq!(
            s[0].audio,
            meta(&[7; MAX_WAVEFORM], Some(1500)),
            "cut to 100"
        );
        for (i, att) in s[1..5].iter().enumerate() {
            assert_eq!(att.audio, meta(&[1], None), "duration {i} dropped");
        }
        assert_eq!(s[5].audio, None, "not audio: ignored");
        assert_eq!(s[6].audio, None, "nothing left");
        assert_eq!(
            s[7].audio,
            meta(&[], Some(MAX_AUDIO_DURATION_MS)),
            "the edge"
        );
        assert_eq!(s[8].audio, meta(&[], Some(0)));
        assert_eq!(s[9].audio, None, "AIFF is not audio (Desktop)");
        // The view carries only the bounded values.
        let v = MessageView::from(&us.messages(&a.aci()).await[0]);
        assert_eq!(
            v.attachments[0].waveform.as_ref().map(Vec::len),
            Some(MAX_WAVEFORM)
        );
        assert_eq!(v.attachments[1].duration_ms, None);
    });
}

#[test]
fn an_edit_of_received_audio_keeps_its_meta_on_the_message_only() {
    use super::edit::Outcome;
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        // Plain audio (flags 0): an edit of a flagged voice note is dropped
        // (Desktop's rule), so this is the audio an edit can reach.
        let song = sp::AttachmentPointer {
            content_type: Some("audio/mpeg".into()),
            file_name: Some("song.mp3".into()),
            flags: Some(0),
            audio_waveform: Some(vec![0, 128, 255]),
            audio_duration_seconds: Some(1.5),
            ..pointer(1)
        };
        let c = data(Some("one"), T0, vec![song]);
        rx.handle(&send(&a, &us, &c, T0).await, T0).await.unwrap();
        let edit = sp::EditMessage {
            target_sent_timestamp: Some(T0),
            data_message: Some(sp::DataMessage {
                body: Some("two".into()),
                timestamp: Some(T0 + 1),
                ..Default::default()
            }),
        };
        let e = Receiver::<MemoryBackend>::held_edit(&a.aci(), &a.aci(), &edit, T0 + 1).unwrap();
        let Outcome::Applied(m) = rx.try_apply(&e).await.unwrap() else {
            panic!("the edit applies");
        };
        let meta = Some(AudioMeta {
            waveform: vec![0, 128, 255],
            duration_ms: Some(1500),
        });
        assert_eq!(m.body, "two");
        assert_eq!(
            m.attachments[0].audio, meta,
            "the current attachment keeps it"
        );
        assert_eq!(
            m.revisions[0].attachments[0].audio, None,
            "the revision has none"
        );
        // What is stored is exactly the message in memory.
        let stored = us.messages(&a.aci()).await.remove(0);
        assert_eq!(stored, *m);
    });
}

// ---------------------------------------------------------------------------
// Pinned chats (signal-facts §7.8): the index the UI sees

/// Store `ids` as the pins the phone set.
async fn pin(store: &EncryptedStore<MemoryBackend>, ids: &[String]) {
    crate::storage_service::pinned::store_pinned(store, ids)
        .await
        .unwrap();
    store.flush().await.unwrap();
}

fn stored_conv(id: &str, kind: ConversationKind, last_ts: u64) -> Conversation {
    Conversation {
        id: id.into(),
        kind,
        title: id.into(),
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

#[test]
fn titled_sets_the_pin_index() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let a = random_aci().service_id_string();
        let other = random_aci().service_id_string();
        let g = group_conversation_id(&[0x31; 32]);
        for c in [
            stored_conv(&a, ConversationKind::Direct, T0),
            stored_conv(&other, ConversationKind::Direct, T0 - 1),
            stored_conv(&g, ConversationKind::Group, T0 - 2),
        ] {
            put_conversation(&store, &c).await.unwrap();
        }
        pin(&store, &[g.clone(), a.clone()]).await;
        let mut listed = list_titled_conversations(&store, "").await.unwrap();
        listed.sort_by_key(|c| std::cmp::Reverse(c.last_ts));
        let pins: Vec<(&str, Option<u8>)> =
            listed.iter().map(|c| (c.id.as_str(), c.pinned)).collect();
        assert_eq!(
            pins,
            vec![
                (a.as_str(), Some(1)),
                (other.as_str(), None),
                (g.as_str(), Some(0))
            ]
        );
        let j = serde_json::to_value(&listed).unwrap();
        assert_eq!(j[0]["pinned"], 1);
        assert_eq!(j[2]["pinned"], 0);
        assert!(j[1].get("pinned").is_none(), "{j}");
        // One conversation on its own too.
        let c = get_conversation(&store, &g).await.unwrap().unwrap();
        assert_eq!(titled(&store, "", c).await.unwrap().pinned, Some(0));
        // Display only: the stored record has no index.
        assert_eq!(
            get_conversation(&store, &a).await.unwrap().unwrap().pinned,
            None
        );
    });
}

#[test]
fn note_to_self_is_titled_pinned() {
    block_on(async {
        let us = us().await;
        let me = us.aci_str();
        put_conversation(&us.store, &stored_conv(&me, ConversationKind::Direct, T0))
            .await
            .unwrap();
        pin(&us.store, std::slice::from_ref(&me)).await;
        let listed = list_titled_conversations(&us.store, &me).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].note_to_self, Some(true));
        assert_eq!(listed[0].pinned, Some(0));
    });
}

#[test]
fn new_conversation_is_titled_pinned() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = alice().await;
        establish(&a, &us, 0).await;
        pin(&us.store, &[a.aci()]).await;
        let ev = rx
            .handle(&send(&a, &us, &text("hi", T0), T0).await, T0)
            .await
            .unwrap();
        let updates = conv_updates(&ev);
        assert_eq!(updates.len(), 1, "{ev:?}");
        assert_eq!(updates[0].id, a.aci());
        assert_eq!(updates[0].pinned, Some(0));
        let j = serde_json::to_value(&updates[0]).unwrap();
        assert_eq!(j["pinned"], 0);
        // Stored as any new chat, without the index.
        let stored = us.conversation(&a.aci()).await.unwrap();
        assert_eq!(stored.pinned, None);
        assert_eq!(stored.last_ts, T0);
    });
}

/// The pin index is display only: a conversation with one is stored byte
/// for byte as without it, and never read back (as Note to Self).
#[test]
fn pinned_is_never_persisted() {
    let mut c = stored_conv("c", ConversationKind::Direct, 1);
    c.expire_timer_s = Some(60);
    c.expire_timer_version = 3;
    let plain = crate::model::encode_conversation(&c).unwrap();
    c.pinned = Some(3);
    let flagged = crate::model::encode_conversation(&c).unwrap();
    assert_eq!(flagged, plain);
    assert_eq!(
        crate::model::decode_conversation(&flagged).unwrap().pinned,
        None
    );
    let json = serde_json::to_value(&c).unwrap();
    assert_eq!(json["pinned"], serde_json::json!(3));
    let read: Conversation = serde_json::from_value(json).unwrap();
    assert_eq!(read.pinned, None);
    assert!(format!("{c:?}").contains("pinned: Some(3)"));
}

#[test]
fn undecodable_pinned_record_pins_nothing() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let a = random_aci().service_id_string();
        put_conversation(&store, &stored_conv(&a, ConversationKind::Direct, T0))
            .await
            .unwrap();
        // An unknown version, then a V1 with trailing garbage.
        for bad in [&[9u8, 1, 2][..], &[1u8, 0, 7][..]] {
            store
                .put_encoded(
                    crate::client::NS,
                    crate::storage_service::pinned::K_PINNED,
                    bad,
                )
                .await
                .unwrap();
            let listed = list_titled_conversations(&store, "").await.unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].pinned, None);
        }
    });
}

/// Desktop lists a pinned chat whatever its `activeAt`
/// (conversations.dom.ts L471-483): a chat deleted on our phone stays
/// listed while pinned, and leaves the list again once unpinned.
#[test]
fn hidden_pinned_chat_is_listed() {
    block_on(async {
        let store = new_store(MemoryBackend::new()).await;
        let a = random_aci().service_id_string();
        put_conversation(&store, &stored_conv(&a, ConversationKind::Direct, T0))
            .await
            .unwrap();
        let deleted = accept::Acceptance {
            cleared: true,
            ..Default::default()
        };
        accept::put_acceptance(&store, &a, &deleted).await.unwrap();
        let shown = |store: Rc<EncryptedStore<MemoryBackend>>| async move {
            list_titled_conversations(&store, "")
                .await
                .unwrap()
                .into_iter()
                .filter(|c| c.hidden != Some(true))
                .collect::<Vec<_>>()
        };
        assert!(shown(store.clone()).await.is_empty(), "hidden unpinned");
        pin(&store, std::slice::from_ref(&a)).await;
        let listed = shown(store.clone()).await;
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].hidden, listed[0].pinned), (None, Some(0)));
        pin(&store, &[]).await;
        assert!(
            shown(store.clone()).await.is_empty(),
            "unpinned: gone again"
        );
    });
}

#[test]
fn conversation_kind_and_names_namespace_follow_the_id() {
    let g = group_conversation_id(&[0x31; 32]);
    let a = random_aci().service_id_string();
    assert_eq!(kind_of(&g), ConversationKind::Group);
    assert_eq!(kind_of(&a), ConversationKind::Direct);
    assert_eq!(names_ns(&g), NS_GROUP);
    assert_eq!(names_ns(&a), NS_CONTACT);
    assert_eq!(placeholder(&g).unwrap().kind, ConversationKind::Group);
    assert_eq!(placeholder(&a).unwrap().kind, ConversationKind::Direct);
    assert!(placeholder("g:00").is_none());
    assert!(placeholder("PNI:x").is_none());
}

// Typing indicators (signal-facts §11.1): validated, queued for the
// client, never stored.

fn typing(ts: Option<u64>, action: Option<i32>, group_id: Option<Vec<u8>>) -> sp::Content {
    sp::Content {
        content: Some(sp::content::Content::TypingMessage(sp::TypingMessage {
            timestamp: ts,
            action,
            group_id,
        })),
        ..Default::default()
    }
}

/// The stored conversations, by id.
async fn typing_convs(us: &Us) -> Vec<Conversation> {
    let mut c = list_conversations(&us.store).await.unwrap();
    c.sort_by(|a, b| a.id.cmp(&b.id));
    c
}

const STARTED: Option<i32> = Some(0);
const STOPPED: Option<i32> = Some(1);
const TYPING_GROUP: [u8; 32] = [0x7a; 32];

/// Us with the setting on, and Alice with a stored direct chat (her text
/// at `T0 - 1000`).
async fn typing_setup() -> (Us, Receiver<MemoryBackend>, Peer) {
    let us = us().await;
    let rx = us.receiver();
    rx.set_typing_enabled(true).await;
    let a = alice().await;
    establish(&a, &us, 0).await;
    take(&rx, &a, &us, text("hi", T0 - 1000), T0 - 1000).await;
    assert!(rx.take_typing_seen().is_empty());
    // Accepted: typing from a message request is dropped
    // (`typing_in_a_message_request_is_ignored`).
    accept_typing_chat(&us, &a.aci()).await;
    (us, rx, a)
}

/// Accept chat `id` (as tapping "Accept" would).
async fn accept_typing_chat(us: &Us, id: &str) {
    let a = accept::Acceptance {
        response: Some(accept::MrrType::Accept),
        ..Default::default()
    };
    accept::put_acceptance(&us.store, id, &a).await.unwrap();
}

/// A group state with `members` (ACI, admin) and us as a full member.
fn typing_group_state(members: Vec<(Aci, bool)>) -> crate::model::StoredGroupState {
    let mut s = crate::testutil::sample_group_state();
    s.announcements_only = false;
    s.terminated = false;
    s.our_status = crate::groups::state::MembershipStatus::Member { admin: false };
    s.members = members;
    s.endorsements = None;
    s
}

async fn put_typing_group(us: &Us, state: Option<crate::model::StoredGroupState>) {
    put_group(
        &us.store,
        &GroupInfo {
            title: None,
            master_key: TYPING_GROUP,
            state,
        },
    )
    .await
    .unwrap();
    // Accepted, unless a test takes it back (`typing_in_a_message_request_is_ignored`).
    accept_typing_chat(us, &group_conversation_id(&TYPING_GROUP)).await;
}

fn typing_gid() -> Vec<u8> {
    group_identifier(&TYPING_GROUP).to_vec()
}

/// `c` from `p` at `T0`: nothing queued, no event, no conversation added.
async fn assert_typing_dropped(us: &Us, rx: &Receiver<MemoryBackend>, p: &Peer, c: sp::Content) {
    let before = typing_convs(us).await.len();
    let ev = take(rx, p, us, c, T0).await;
    assert!(ev.is_empty(), "{ev:?}");
    assert!(rx.take_typing_seen().is_empty());
    assert_eq!(typing_convs(us).await.len(), before);
}

#[test]
fn typing_from_a_known_chat_is_queued() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        let convs = typing_convs(&us).await;
        let ev = take(&rx, &a, &us, typing(Some(T0), STARTED, None), T0).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(
            rx.take_typing_seen(),
            vec![crate::typing::TypingSeen {
                conv_id: a.aci(),
                sender: a.aci(),
                device: 1,
                started: true,
            }]
        );
        assert!(rx.take_typing_seen().is_empty(), "taken");
        assert_eq!(typing_convs(&us).await, convs);
        // A STOPPED is queued as such; a typing message without its
        // timestamp is taken (only a timestamp that is set is compared,
        // INFERRED).
        take(&rx, &a, &us, typing(None, STOPPED, None), T0 + 1).await;
        let seen = rx.take_typing_seen();
        assert_eq!(seen.len(), 1);
        assert!(!seen[0].started);
    });
}

#[test]
fn typing_when_setting_off_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        rx.set_typing_enabled(false).await;
        assert!(!rx.typing_enabled().await.unwrap());
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, None)).await;
    });
}

#[test]
fn typing_setting_defaults_to_off_and_reads_strictly() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        assert!(!rx.typing_enabled().await.unwrap(), "absent: off");
        rx.set_typing_enabled(true).await;
        assert!(rx.typing_enabled().await.unwrap());
        // An undecodable record counts as off.
        us.store
            .put_encoded(
                crate::client::NS,
                crate::storage_service::typing::K_TYPING,
                &[1, 1, 0],
            )
            .await
            .unwrap();
        assert!(!rx.typing_enabled().await.unwrap());
        us.store
            .put_encoded(
                crate::client::NS,
                crate::storage_service::typing::K_TYPING,
                &[9, 1],
            )
            .await
            .unwrap();
        assert_eq!(
            crate::storage_service::typing::load_typing(&us.store)
                .await
                .unwrap(),
            None
        );
    });
}

#[test]
fn typing_for_unknown_direct_chat_is_ignored() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        rx.set_typing_enabled(true).await;
        let a = alice().await;
        establish(&a, &us, 0).await;
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, None)).await;
        assert!(typing_convs(&us).await.is_empty());
    });
}

#[test]
fn typing_from_blocked_sender_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        let mut b = accept::Blocked::default();
        b.block_aci(parsed(&a.aci()), Some(T0));
        accept::store_blocked(&us.store, &b).await.unwrap();
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, None)).await;
    });
}

#[test]
fn typing_from_our_own_account_is_ignored() {
    block_on(async {
        let (us, rx, _a) = typing_setup().await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        // Our own conversation (Note to Self) exists too.
        take(
            &rx,
            &ph,
            &us,
            transcript(Some(&us.aci_str()), None, T0 - 10),
            T0 - 10,
        )
        .await;
        assert_typing_dropped(&us, &rx, &ph, typing(Some(T0), STARTED, None)).await;
        // Also aimed at a group we are in.
        put_typing_group(&us, Some(typing_group_state(vec![(us.aci, false)]))).await;
        take(
            &rx,
            &ph,
            &us,
            typing(Some(T0 + 1), STARTED, Some(typing_gid())),
            T0 + 1,
        )
        .await;
        assert!(rx.take_typing_seen().is_empty());
    });
}

#[test]
fn typing_with_mismatched_timestamp_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0 + 1), STARTED, None)).await;
    });
}

/// `c` from Alice at `T0` is queued for her direct chat, as `started`.
async fn assert_typing_direct(
    us: &Us,
    rx: &Receiver<MemoryBackend>,
    a: &Peer,
    c: sp::Content,
    started: bool,
) {
    let ev = take(rx, a, us, c, T0).await;
    assert!(ev.is_empty(), "{ev:?}");
    assert_eq!(
        rx.take_typing_seen(),
        vec![crate::typing::TypingSeen {
            conv_id: a.aci(),
            sender: a.aci(),
            device: 1,
            started,
        }]
    );
}

/// Desktop MR L2927 compares only when both timestamps are truthy.
#[test]
fn typing_with_zero_timestamp_is_not_compared() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        assert_typing_direct(&us, &rx, &a, typing(Some(0), STARTED, None), true).await;
    });
}

/// Desktop MR L2966-2968: `started` is `action === STARTED`, so anything
/// else stops.
#[test]
fn typing_without_action_is_stopped() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        assert_typing_direct(&us, &rx, &a, typing(Some(T0), None, None), false).await;
    });
}

#[test]
fn typing_with_unknown_action_is_stopped() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        assert_typing_direct(&us, &rx, &a, typing(Some(T0), Some(7), None), false).await;
    });
}

#[test]
fn typing_with_bad_group_id_length_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        let aci = parsed(&a.aci());
        put_typing_group(&us, Some(typing_group_state(vec![(aci, false)]))).await;
        for (i, len) in [1usize, 31, 33].into_iter().enumerate() {
            let mut gid = typing_gid();
            gid.resize(len, 0x7a);
            let ts = T0 + i as u64;
            let ev = take(&rx, &a, &us, typing(Some(ts), STARTED, Some(gid)), ts).await;
            assert!(ev.is_empty(), "{ev:?}");
            // Nothing for the group, nor for the 1:1 chat with Alice.
            assert!(rx.take_typing_seen().is_empty(), "{len} bytes");
        }
    });
}

/// Desktop MR L2951 (`groupId?.byteLength`): an empty one is absent.
#[test]
fn typing_with_an_empty_group_id_is_direct() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        assert_typing_direct(&us, &rx, &a, typing(Some(T0), STARTED, Some(vec![])), true).await;
    });
}

#[test]
fn typing_for_unknown_group_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, Some(typing_gid()))).await;
    });
}

#[test]
fn typing_for_a_group_we_left_is_ignored() {
    use crate::groups::state::MembershipStatus;
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        let aci = parsed(&a.aci());
        for status in [MembershipStatus::NotMember, MembershipStatus::Pending] {
            let mut s = typing_group_state(vec![(aci, false)]);
            s.our_status = status;
            put_typing_group(&us, Some(s)).await;
            // No event, nothing queued, no conversation created.
            assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, Some(typing_gid())))
                .await;
        }
        // No fetched state: not known to be a member.
        let store = &us.store;
        delete_group(store, &group_conversation_id(&TYPING_GROUP))
            .await
            .unwrap();
        put_typing_group(&us, None).await;
        assert!(
            get_group(store, &group_conversation_id(&TYPING_GROUP))
                .await
                .unwrap()
                .unwrap()
                .state
                .is_none()
        );
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, Some(typing_gid()))).await;
    });
}

#[test]
fn typing_from_a_non_member_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        put_typing_group(&us, Some(typing_group_state(vec![(random_aci(), false)]))).await;
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, Some(typing_gid()))).await;
    });
}

#[test]
fn typing_in_an_ended_group_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        let mut s = typing_group_state(vec![(parsed(&a.aci()), true)]);
        s.terminated = true;
        put_typing_group(&us, Some(s)).await;
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, Some(typing_gid()))).await;
    });
}

#[test]
fn typing_in_blocked_group_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        put_typing_group(
            &us,
            Some(typing_group_state(vec![(parsed(&a.aci()), false)])),
        )
        .await;
        let mut b = accept::Blocked::default();
        b.block_group(group_identifier(&TYPING_GROUP), Some(T0));
        accept::store_blocked(&us.store, &b).await.unwrap();
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, Some(typing_gid()))).await;
    });
}

#[test]
fn typing_in_announcement_group_from_non_admin_is_ignored() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        let aci = parsed(&a.aci());
        let mut s = typing_group_state(vec![(aci, false)]);
        s.announcements_only = true;
        put_typing_group(&us, Some(s.clone())).await;
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, Some(typing_gid()))).await;
        // An admin's is queued.
        s.members = vec![(aci, true)];
        put_typing_group(&us, Some(s)).await;
        take(
            &rx,
            &a,
            &us,
            typing(Some(T0 + 1), STARTED, Some(typing_gid())),
            T0 + 1,
        )
        .await;
        assert_eq!(rx.take_typing_seen().len(), 1);
    });
}

#[test]
fn group_typing_is_queued_under_the_group_id() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        put_typing_group(
            &us,
            Some(typing_group_state(vec![
                (parsed(&a.aci()), false),
                (us.aci, false),
            ])),
        )
        .await;
        let convs = typing_convs(&us).await;
        let ev = take(
            &rx,
            &a,
            &us,
            typing(Some(T0), STARTED, Some(typing_gid())),
            T0,
        )
        .await;
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(
            rx.take_typing_seen(),
            vec![crate::typing::TypingSeen {
                conv_id: group_conversation_id(&TYPING_GROUP),
                sender: a.aci(),
                device: 1,
                started: true,
            }]
        );
        assert_eq!(typing_convs(&us).await, convs, "no group chat created");
    });
}

/// Final review I1: typing in a chat we have not accepted (a direct
/// message request, a group not accepted, an invite) is dropped, so the
/// row keeps Desktop's "Message request" line (ConversationListItem
/// L136-151) and no bubble shows (stricter than Desktop, DIFFERS).
#[test]
fn typing_in_a_message_request_is_ignored() {
    block_on(async {
        // A direct message request: a stranger's first text made the chat.
        let us = us().await;
        let rx = us.receiver();
        rx.set_typing_enabled(true).await;
        let a = alice().await;
        establish(&a, &us, 0).await;
        take(&rx, &a, &us, text("hi", T0 - 1000), T0 - 1000).await;
        assert_eq!(typing_convs(&us).await.len(), 1, "the request is stored");
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, None)).await;
        // A group we are a full member of but have not accepted (empty and
        // not whitelisted: a request, signal-facts 7.1).
        put_typing_group(
            &us,
            Some(typing_group_state(vec![
                (parsed(&a.aci()), false),
                (us.aci, false),
            ])),
        )
        .await;
        accept::put_acceptance(
            &us.store,
            &group_conversation_id(&TYPING_GROUP),
            &Default::default(),
        )
        .await
        .unwrap();
        let g = typing(Some(T0 + 1), STARTED, Some(typing_gid()));
        let ev = take(&rx, &a, &us, g, T0 + 1).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert!(rx.take_typing_seen().is_empty(), "unaccepted group");
        // An invite (pending), not accepted either.
        let mut s = typing_group_state(vec![(parsed(&a.aci()), false)]);
        s.our_status = crate::groups::state::MembershipStatus::Pending;
        put_typing_group(&us, Some(s)).await;
        accept::put_acceptance(
            &us.store,
            &group_conversation_id(&TYPING_GROUP),
            &Default::default(),
        )
        .await
        .unwrap();
        let g = typing(Some(T0 + 2), STARTED, Some(typing_gid()));
        take(&rx, &a, &us, g, T0 + 2).await;
        assert!(rx.take_typing_seen().is_empty(), "invite");
    });
}

/// Final review I1: the same typing is shown once the chat is accepted.
#[test]
fn typing_is_shown_once_the_request_is_accepted() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        rx.set_typing_enabled(true).await;
        let a = alice().await;
        establish(&a, &us, 0).await;
        take(&rx, &a, &us, text("hi", T0 - 1000), T0 - 1000).await;
        assert_typing_dropped(&us, &rx, &a, typing(Some(T0), STARTED, None)).await;
        accept_typing_chat(&us, &a.aci()).await;
        take(&rx, &a, &us, typing(Some(T0 + 1), STARTED, None), T0 + 1).await;
        assert_eq!(rx.take_typing_seen().len(), 1, "direct, accepted");
        // A group: once accepted, its typing is queued.
        let gs = typing_group_state(vec![(parsed(&a.aci()), false), (us.aci, false)]);
        put_typing_group(&us, Some(gs)).await;
        let gconv = group_conversation_id(&TYPING_GROUP);
        accept::put_acceptance(&us.store, &gconv, &Default::default())
            .await
            .unwrap();
        take(
            &rx,
            &a,
            &us,
            typing(Some(T0 + 2), STARTED, Some(typing_gid())),
            T0 + 2,
        )
        .await;
        assert!(rx.take_typing_seen().is_empty(), "group, not yet");
        accept_typing_chat(&us, &gconv).await;
        take(
            &rx,
            &a,
            &us,
            typing(Some(T0 + 3), STARTED, Some(typing_gid())),
            T0 + 3,
        )
        .await;
        let seen = rx.take_typing_seen();
        assert_eq!(seen.len(), 1, "group, accepted");
        assert_eq!(seen[0].conv_id, gconv);
    });
}

/// Records the physical key of every `put` and `put_if_absent`.
#[derive(Clone)]
struct PutLog {
    inner: MemoryBackend,
    puts: Rc<RefCell<Vec<Vec<u8>>>>,
}

#[async_trait(?Send)]
impl KvBackend for PutLog {
    async fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, CoreError> {
        self.inner.get(k).await
    }
    async fn put(&self, k: &[u8], v: &[u8]) -> Result<(), CoreError> {
        self.puts.borrow_mut().push(k.to_vec());
        self.inner.put(k, v).await
    }
    async fn put_if_absent(&self, k: &[u8], v: &[u8]) -> Result<bool, CoreError> {
        self.puts.borrow_mut().push(k.to_vec());
        self.inner.put_if_absent(k, v).await
    }
    async fn delete(&self, k: &[u8]) -> Result<(), CoreError> {
        self.inner.delete(k).await
    }
    async fn scan_prefix(&self, p: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, CoreError> {
        self.inner.scan_prefix(p).await
    }
    async fn clear(&self) -> Result<(), CoreError> {
        self.inner.clear().await
    }
}

#[test]
fn typing_plaintext_never_reaches_unprocessed() {
    block_on(async {
        let us = us().await;
        let log = PutLog {
            inner: us.backend.clone(),
            puts: Rc::default(),
        };
        let lstore = Rc::new(EncryptedStore::unlock(log.clone(), "pw").await.unwrap());
        let lstores = ProtocolStores::new(lstore.clone(), IdentityScope::Aci, us.identity, 1234);
        let rx = Receiver::new(lstore.clone(), us.aci, OUR_DEVICE, lstores, None)
            .unwrap()
            .with_trust_roots(vec![us.root.public_key]);
        rx.set_typing_enabled(true).await;
        let a = alice().await;
        establish(&a, &us, 0).await;
        take_from(&rx, &a, &us, text("hi", T0 - 1000), T0 - 1000).await;
        let acc = accept::Acceptance {
            response: Some(accept::MrrType::Accept),
            ..Default::default()
        };
        accept::put_acceptance(&lstore, &a.aci(), &acc)
            .await
            .unwrap();
        // A text does go through `unprocessed` (the check below sees it).
        let text_key =
            lstore.physical_key_for_test(NS_UNPROCESSED, &format!("{}.1.{}", a.aci(), T0 - 1000));
        assert!(log.puts.borrow().contains(&text_key));

        let from = log.puts.borrow().len();
        let ev = take_from(&rx, &a, &us, typing(Some(T0), STARTED, None), T0).await;
        assert!(ev.is_empty(), "{ev:?}");
        assert_eq!(rx.take_typing_seen().len(), 1);
        let key = lstore.physical_key_for_test(NS_UNPROCESSED, &format!("{}.1.{T0}", a.aci()));
        assert!(!log.puts.borrow()[from..].contains(&key), "never written");
        assert!(
            lstore
                .list::<Vec<u8>>(NS_UNPROCESSED)
                .await
                .unwrap()
                .is_empty()
        );
    });
}

/// Final review M2: a typing plaintext an older build left in
/// `unprocessed` (it stored every plaintext before processing) is deleted
/// when the server redelivers its envelope (the replay path), so nothing
/// about typing stays in the vault.
#[test]
fn replayed_typing_left_in_unprocessed_is_deleted() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        let c = typing(Some(T0), STARTED, None);
        let env = send(&a, &us, &c, T0).await;
        rx.handle(&env, T0).await.unwrap();
        assert_eq!(rx.take_typing_seen().len(), 1);
        // As an older build would have left it after a crash.
        let key = format!("{}.1.{T0}", a.aci());
        us.store
            .put(NS_UNPROCESSED, &key, &c.encode_to_vec())
            .await
            .unwrap();
        // Redelivered: the duplicate replays the stored plaintext.
        let ev = rx.handle(&env, T0).await.unwrap();
        assert!(ev.is_empty(), "{ev:?}");
        assert!(
            us.store
                .list::<Vec<u8>>(NS_UNPROCESSED)
                .await
                .unwrap()
                .is_empty(),
            "deleted on replay"
        );
    });
}

async fn take_from<B: KvBackend + Clone>(
    rx: &Receiver<B>,
    p: &Peer,
    us: &Us,
    c: sp::Content,
    ts: u64,
) -> Vec<Event> {
    rx.handle(&send(p, us, &c, ts).await, ts).await.unwrap()
}

/// [`establish`] without a one-time pre-key (the signed and last-resort
/// keys can be used by any number of peers).
async fn establish_last_resort(p: &Peer, us: &Us) {
    let bundle = PreKeyBundle::new(
        1234,
        DeviceId::try_from(OUR_DEVICE).unwrap(),
        None,
        us.signed.id().unwrap(),
        us.signed.public_key().unwrap(),
        us.signed.signature().unwrap(),
        us.kyber.id().unwrap(),
        us.kyber.public_key().unwrap(),
        us.kyber.signature().unwrap(),
        *us.identity.identity_key(),
    )
    .unwrap();
    process_prekey_bundle(
        &us.addr(),
        &p.addr,
        &mut p.stores.clone(),
        &mut p.stores.clone(),
        &bundle,
        SystemTime::now(),
        &mut SystemRng,
    )
    .await
    .unwrap();
}

#[test]
fn batch_queues_at_most_max_typing() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        rx.set_typing_enabled(true).await;
        let mut peers = vec![];
        for _ in 0..100 {
            let p = alice().await;
            establish_last_resort(&p, &us).await;
            take(&rx, &p, &us, text("hi", T0 - 1000), T0 - 1000).await;
            accept_typing_chat(&us, &p.aci()).await;
            peers.push(p);
        }
        assert!(rx.take_typing_seen().is_empty());
        for p in &peers {
            take(&rx, p, &us, typing(Some(T0), STARTED, None), T0).await;
        }
        assert_eq!(rx.take_typing_seen().len(), crate::typing::MAX_TYPING);
        assert!(rx.take_typing_seen().is_empty());
    });
}

/// The queue's cap counts (conversation, sender) pairs: one sender's
/// flood keeps one entry per device and never crowds out another.
#[test]
fn typing_queue_cap_counts_distinct_pairs() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        for i in 0..(crate::typing::MAX_TYPING as u64 + 10) {
            let ts = T0 + i;
            take(&rx, &a, &us, typing(Some(ts), STARTED, None), ts).await;
        }
        let b = alice().await;
        establish_last_resort(&b, &us).await;
        take(&rx, &b, &us, text("hi", T0 - 500), T0 - 500).await;
        accept_typing_chat(&us, &b.aci()).await;
        take(
            &rx,
            &b,
            &us,
            typing(Some(T0 + 100), STARTED, None),
            T0 + 100,
        )
        .await;
        let seen = rx.take_typing_seen();
        let who: Vec<String> = seen.iter().map(|s| s.sender.clone()).collect();
        assert_eq!(who, vec![a.aci(), b.aci()]);
    });
}

#[test]
fn configuration_sync_sets_typing() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let (a, ph) = alice_and_phone(&us).await;
        let config = |typing: Option<bool>, read: Option<bool>| {
            sync(sp::SyncMessage {
                content: Some(sp::sync_message::Content::Configuration(
                    sp::sync_message::Configuration {
                        read_receipts: read,
                        typing_indicators: typing,
                        ..Default::default()
                    },
                )),
                ..Default::default()
            })
        };
        let stored = || async { crate::storage_service::typing::load_typing(&us.store).await };
        assert!(!rx.take_typing_changed());
        // From our phone: stored, and the client is told after the commit.
        let mut ts = T0;
        for on in [true, false] {
            ts += 1;
            let ev = rx
                .handle(&send(&ph, &us, &config(Some(on), None), ts).await, ts)
                .await
                .unwrap();
            assert!(ev.is_empty(), "{ev:?}");
            rx.commit().await.unwrap();
            assert_eq!(stored().await.unwrap(), Some(on));
            assert!(rx.take_typing_changed());
            assert!(!rx.take_typing_changed(), "taken once");
        }
        // Absent: the setting stays, the read receipts are applied as before.
        rx.set_typing_enabled(true).await;
        ts += 1;
        rx.handle(&send(&ph, &us, &config(None, Some(true)), ts).await, ts)
            .await
            .unwrap();
        rx.commit().await.unwrap();
        assert_eq!(stored().await.unwrap(), Some(true));
        assert!(!rx.take_typing_changed());
        assert!(rx.read_receipts().await.unwrap());
        // From another account: nothing.
        ts += 1;
        rx.handle(&send(&a, &us, &config(Some(false), None), ts).await, ts)
            .await
            .unwrap();
        rx.commit().await.unwrap();
        assert_eq!(stored().await.unwrap(), Some(true));
        assert!(!rx.take_typing_changed());
        // From this very device: nothing.
        let me = peer_with(us.aci_str(), OUR_DEVICE, us.identity).await;
        establish(&me, &us, 2).await;
        ts += 1;
        // (Dropped either way; whether as an error does not matter here.)
        let _ = rx
            .handle(&send(&me, &us, &config(Some(false), None), ts).await, ts)
            .await;
        rx.commit().await.unwrap();
        assert_eq!(stored().await.unwrap(), Some(true));
        assert!(!rx.take_typing_changed());
    });
}

/// The gate reads the setting a Configuration sync staged earlier in the
/// same batch (not committed yet): a later STARTED is dropped.
#[test]
fn configuration_off_gates_typing_later_in_the_batch() {
    block_on(async {
        let (us, rx, a) = typing_setup().await;
        let ph = phone(&us).await;
        establish(&ph, &us, 1).await;
        let off = sync(sp::SyncMessage {
            content: Some(sp::sync_message::Content::Configuration(
                sp::sync_message::Configuration {
                    typing_indicators: Some(false),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
        rx.handle(&send(&ph, &us, &off, T0).await, T0)
            .await
            .unwrap();
        let ts = T0 + 1;
        rx.handle(
            &send(&a, &us, &typing(Some(ts), STARTED, None), ts).await,
            ts,
        )
        .await
        .unwrap();
        assert!(rx.take_typing_seen().is_empty());
        rx.commit().await.unwrap();
        assert!(rx.take_typing_changed());
    });
}

/// Plan R5, Desktop `handleCallingMessage` L3463-3474: an offer in a
/// request chat that came to our PNI leaves nothing at all (the same offer
/// to our ACI leaves a Missed line).
#[test]
fn a_request_offer_to_our_pni_leaves_nothing() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = random_aci().service_id_string();
        let c = Conversation {
            id: a.clone(),
            kind: ConversationKind::Direct,
            title: "t".into(),
            last_ts: T0 - 1000,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        put_conversation(&us.store, &c).await.unwrap();
        let cm = sp::CallMessage {
            offer: Some(sp::call_message::Offer {
                id: Some(3),
                r#type: Some(0),
                opaque: Some(vec![1]),
            }),
            ..Default::default()
        };
        let mut d = decrypted_from(&a);
        d.to_pni = true;
        assert!(rx.on_call_message(&d, T0, &cm).await.unwrap().is_empty());
        assert!(rx.take_call_ops().is_empty());
        assert!(us.messages(&a).await.is_empty());
        d.to_pni = false;
        let evs = rx.on_call_message(&d, T0, &cm).await.unwrap();
        assert_eq!(added(&evs).len(), 1);
        assert!(rx.take_call_ops().is_empty(), "no ring");
        let m = us.messages(&a).await;
        assert_eq!(m.len(), 1);
        assert_eq!(
            m[0].call.as_ref().unwrap().status,
            crate::calls::CallStatus::Missed
        );
    });
}

/// Facts §12.6: a `CallEvent` or `CallLogEvent` counts only as a sync
/// from one of our own other devices (`on_sync_message`'s gate): not from
/// a contact, not from this device.
#[test]
fn call_syncs_count_only_from_our_other_devices() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = random_aci();
        let aid = a.service_id_string();
        let c = Conversation {
            id: aid.clone(),
            kind: ConversationKind::Direct,
            title: "t".into(),
            last_ts: T0 - 1000,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        put_conversation(&us.store, &c).await.unwrap();
        use sp::sync_message::call_event::{Direction, Event as E, Type};
        let sync = || sp::SyncMessage {
            content: Some(sp::sync_message::Content::CallEvent(
                sp::sync_message::CallEvent {
                    conversation_id: Some(uuid::Uuid::from(a).into_bytes().to_vec()),
                    call_id: Some(1),
                    timestamp: Some(T0),
                    r#type: Some(Type::AudioCall as i32),
                    direction: Some(Direction::Outgoing as i32),
                    event: Some(E::Accepted as i32),
                },
            )),
            ..Default::default()
        };
        let me = us.aci.service_id_string();
        // From a contact; from this device.
        let from_contact = decrypted_from(&aid);
        let mut this_device = decrypted_from(&me);
        this_device.device = DeviceId::try_from(OUR_DEVICE).unwrap();
        for d in [from_contact, this_device] {
            assert!(rx.on_sync_message(&d, T0, sync()).await.unwrap().is_empty());
            assert!(us.messages(&aid).await.is_empty());
            assert!(rx.take_call_ops().is_empty());
        }
        // From our other device (1): the line.
        let evs = rx
            .on_sync_message(&decrypted_from(&me), T0, sync())
            .await
            .unwrap();
        assert_eq!(added(&evs).len(), 1);
        assert_eq!(us.messages(&aid).await.len(), 1);
    });
}

/// Review N1: a tombstone is dated only by a real server time. A DELETE
/// or CLEAR whose envelope has no server timestamp (`received_ms` is then
/// the header's time or the browser clock) removes the line and writes no
/// tombstone; with one, the tombstone expires 45 days after its day.
#[test]
fn a_delete_without_a_server_time_writes_no_tombstone() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = random_aci();
        let aid = a.service_id_string();
        let c = Conversation {
            id: aid.clone(),
            kind: ConversationKind::Direct,
            title: "t".into(),
            last_ts: T0 - 1000,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        put_conversation(&us.store, &c).await.unwrap();
        use sp::sync_message::call_event::{Direction, Event as E, Type};
        let ev = |call_id: u64, e: E| sp::SyncMessage {
            content: Some(sp::sync_message::Content::CallEvent(
                sp::sync_message::CallEvent {
                    conversation_id: Some(uuid::Uuid::from(a).into_bytes().to_vec()),
                    call_id: Some(call_id),
                    timestamp: Some(T0 + call_id),
                    r#type: Some(Type::AudioCall as i32),
                    direction: Some(Direction::Outgoing as i32),
                    event: Some(e as i32),
                },
            )),
            ..Default::default()
        };
        let clear = sp::SyncMessage {
            content: Some(sp::sync_message::Content::CallLogEvent(
                sp::sync_message::CallLogEvent {
                    r#type: Some(sp::sync_message::call_log_event::Type::Clear as i32),
                    timestamp: Some(T0 + 2),
                    conversation_id: None,
                    call_id: None,
                },
            )),
            ..Default::default()
        };
        let me = us.aci.service_id_string();
        let index = |id: u64| {
            let key = crate::model::call_index_key(&aid, id);
            let store = us.store.clone();
            async move {
                store
                    .get_with(
                        crate::model::NS_CALLIDX,
                        &key,
                        crate::model::CallIndexRecord::decode,
                    )
                    .await
                    .unwrap()
            }
        };
        let with_ts = decrypted_from(&me);
        let mut no_ts = decrypted_from(&me);
        no_ts.has_server_ts = false;
        for id in [1, 2, 3] {
            rx.on_sync_message(&with_ts, T0, ev(id, E::Accepted))
                .await
                .unwrap();
        }
        assert_eq!(us.messages(&aid).await.len(), 3);
        // DELETE without a server time: the line goes, no tombstone.
        let evs = rx
            .on_sync_message(&no_ts, T0, ev(1, E::Delete))
            .await
            .unwrap();
        assert!(
            evs.iter()
                .any(|e| matches!(e, Event::MessageRemoved { .. }))
        );
        assert_eq!(index(1).await, None);
        // CLEAR without one (up to call 2): its lines go, no tombstones.
        rx.on_sync_message(&no_ts, T0, clear.clone()).await.unwrap();
        assert_eq!(us.messages(&aid).await.len(), 1);
        assert_eq!(index(2).await, None);
        // With a server time: a tombstone dated by it.
        rx.on_sync_message(&with_ts, T0, ev(3, E::Delete))
            .await
            .unwrap();
        assert_eq!(
            index(3).await,
            crate::model::CallIndexRecord::tombstone_for(with_ts.received_ms)
        );
        assert!(us.messages(&aid).await.is_empty());
    });
}

/// Desktop removes a call message from its cache before handling it
/// (`MessageReceiver` L2851): its plaintext never reaches `unprocessed`.
#[test]
fn call_plaintext_never_reaches_unprocessed() {
    block_on(async {
        let us = us().await;
        let log = PutLog {
            inner: us.backend.clone(),
            puts: Rc::default(),
        };
        let lstore = Rc::new(EncryptedStore::unlock(log.clone(), "pw").await.unwrap());
        let lstores = ProtocolStores::new(lstore.clone(), IdentityScope::Aci, us.identity, 1234);
        let rx = Receiver::new(lstore.clone(), us.aci, OUR_DEVICE, lstores, None)
            .unwrap()
            .with_trust_roots(vec![us.root.public_key]);
        let a = alice().await;
        establish(&a, &us, 0).await;
        take_from(&rx, &a, &us, text("hi", T0 - 1000), T0 - 1000).await;
        let acc = accept::Acceptance {
            response: Some(accept::MrrType::Accept),
            ..Default::default()
        };
        accept::put_acceptance(&lstore, &a.aci(), &acc)
            .await
            .unwrap();
        let from = log.puts.borrow().len();
        let offer = sp::Content {
            content: Some(sp::content::Content::CallMessage(sp::CallMessage {
                offer: Some(sp::call_message::Offer {
                    id: Some(4),
                    r#type: Some(0),
                    opaque: Some(vec![1]),
                }),
                ..Default::default()
            })),
            ..Default::default()
        };
        let ev = take_from(&rx, &a, &us, offer, T0).await;
        assert_eq!(added(&ev).len(), 1, "{ev:?}");
        assert_eq!(rx.take_call_ops().len(), 1, "a ring queued");
        let key = lstore.physical_key_for_test(NS_UNPROCESSED, &format!("{}.1.{T0}", a.aci()));
        assert!(!log.puts.borrow()[from..].contains(&key), "never written");
    });
}

/// Maximum security (Task 3 fix round 1): removing a call line by the
/// shared removal path (`expiry::remove`: the disappearing timer's sweep,
/// a wipe, and every later delete of a line) deletes its `callidx` entry
/// too, so nothing of the call outlives its line.
#[test]
fn removing_a_call_line_deletes_its_index_entry() {
    block_on(async {
        let us = us().await;
        let rx = us.receiver();
        let a = random_aci().service_id_string();
        let acc = accept::Acceptance {
            response: Some(accept::MrrType::Accept),
            ..Default::default()
        };
        accept::put_acceptance(&us.store, &a, &acc).await.unwrap();
        let cm = sp::CallMessage {
            offer: Some(sp::call_message::Offer {
                id: Some(3),
                r#type: Some(0),
                opaque: Some(vec![1]),
            }),
            ..Default::default()
        };
        rx.on_call_message(&decrypted_from(&a), T0, &cm)
            .await
            .unwrap();
        let key = crate::model::call_index_key(&a, 3);
        let idx = |s: Rc<EncryptedStore<MemoryBackend>>| {
            let key = key.clone();
            async move {
                s.get_with(
                    crate::model::NS_CALLIDX,
                    &key,
                    crate::model::CallIndexRecord::decode,
                )
                .await
                .unwrap()
            }
        };
        assert!(idx(us.store.clone()).await.is_some());
        let m = us.messages(&a).await.pop().unwrap();
        let mut swept = expiry::Swept::default();
        expiry::remove(&us.store, &m, 1024, &mut swept)
            .await
            .unwrap();
        assert!(us.messages(&a).await.is_empty());
        assert!(idx(us.store.clone()).await.is_none());
    });
}
