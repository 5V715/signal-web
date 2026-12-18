// SPDX-License-Identifier: AGPL-3.0-only

//! libsignal store implementations backed by the [`EncryptedStore`].
//!
//! One [`ProtocolStores`] serves one identity (ACI or PNI); records live in
//! namespaces `<prefix>.identity`, `.prekey`, `.signed`, `.kyber`,
//! `.kyberseen`, `.session`, `.senderkey`. libsignal's own serialized record
//! bytes are the stored values.
//!
//! libsignal's decrypt entry points take several `&mut dyn Store` arguments at
//! once, so `ProtocolStores` is a cheap `Clone` (shared `Rc` handle): pass a
//! clone for each argument.
//!
//! Identity keys are stored per service-id name, not per device: all devices
//! of a Signal account share one identity key (Desktop keys identities by
//! service id), so a device presenting a different key replaces it.
//!
//! Trust policy (mirrors Signal Desktop): receiving is always trusted; sending
//! is trusted on first use or when the stored key matches. `save_identity`
//! overwrites on change and reports `ReplacedExisting`; callers (Task 10)
//! surface key-change events from that return value.
//!
//! `Direction::Receiving` is always trusted (as in Desktop), so a changed
//! identity on an incoming message is only surfaced if the caller acts on the
//! `ReplacedExisting` return of `save_identity`.
//!
//! Concurrency: all encrypt/decrypt operations for one identity must be
//! serialized by the caller (Task 10 enforces this with a queue). Only the
//! Kyber replay check is additionally atomic (`put_if_absent`).
//!
//! Kyber: one-time keys are deleted when used. Last-resort keys (saved with
//! [`ProtocolStores::save_last_resort_kyber_pre_key`]) are kept, and every
//! `(kyber id, signed pre-key id, base key)` is recorded so a replay of the
//! same pre-key message is rejected. Each triple is its own record in the
//! `kyberseen` namespace; [`ProtocolStores::prune_kyber_seen`] drops them on
//! key rotation.

use crate::CoreError;
use crate::store::{EncryptedStore, KvBackend};
use async_trait::async_trait;
use libsignal_protocol::{
    CiphertextMessageType, DeviceId, Direction, GenericSignedPreKey, IdentityChange, IdentityKey,
    IdentityKeyPair, IdentityKeyStore, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore,
    PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, PublicKey, SenderKeyRecord,
    SenderKeyStore, SessionRecord, SessionStore, SessionUsabilityRequirements, SignalProtocolError,
    SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
};
use serde::{Deserialize, Serialize};
use std::rc::Rc;
use std::time::SystemTime;
use uuid::Uuid;

type Result<T> = std::result::Result<T, SignalProtocolError>;

/// Which identity a [`ProtocolStores`] serves; selects the namespace prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityScope {
    Aci,
    Pni,
}

impl IdentityScope {
    fn prefix(self) -> &'static str {
        match self {
            Self::Aci => "aci",
            Self::Pni => "pni",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct KyberEntry {
    record: Vec<u8>,
    last_resort: bool,
}

pub struct ProtocolStores<B: KvBackend + Clone> {
    store: Rc<EncryptedStore<B>>,
    scope: IdentityScope,
    identity: IdentityKeyPair,
    registration_id: u32,
}

impl<B: KvBackend + Clone> Clone for ProtocolStores<B> {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            scope: self.scope,
            identity: self.identity,
            registration_id: self.registration_id,
        }
    }
}

/// Map a storage failure to a protocol error. `CoreError` messages never carry
/// key material (store keys are hashed, values encrypted).
fn st(e: CoreError) -> SignalProtocolError {
    SignalProtocolError::InvalidState("store", e.to_string())
}

fn bad(what: &'static str) -> SignalProtocolError {
    SignalProtocolError::InvalidState("store", format!("{what}: corrupt record"))
}

impl<B: KvBackend + Clone> ProtocolStores<B> {
    pub fn new(
        store: Rc<EncryptedStore<B>>,
        scope: IdentityScope,
        identity: IdentityKeyPair,
        registration_id: u32,
    ) -> Self {
        Self {
            store,
            scope,
            identity,
            registration_id,
        }
    }

    fn ns(&self, kind: &str) -> String {
        format!("{}.{kind}", self.scope.prefix())
    }

    async fn get_bytes(&self, kind: &str, key: &str) -> Result<Option<Vec<u8>>> {
        self.store
            .get::<Vec<u8>>(&self.ns(kind), key)
            .await
            .map_err(st)
    }

    async fn put_bytes(&self, kind: &str, key: &str, v: &Vec<u8>) -> Result<()> {
        self.store.put(&self.ns(kind), key, v).await.map_err(st)
    }

    /// The vault this identity's records live in (for records next to the
    /// protocol stores, e.g. the group sender key state).
    pub(crate) fn vault(&self) -> &EncryptedStore<B> {
        &self.store
    }

    /// Delete the sender key record of `sender` for `distribution_id` (a
    /// rotation: libsignal creates a fresh key on the next
    /// `create_sender_key_distribution_message`). Deleting an absent record
    /// is not an error.
    pub(crate) async fn delete_sender_key(
        &self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> std::result::Result<(), CoreError> {
        self.store
            .delete(
                &self.ns("senderkey"),
                &format!("{sender}.{distribution_id}"),
            )
            .await
    }

    /// Drop the recorded replay-detection entries for a Kyber key (call when
    /// the key is rotated out).
    pub async fn prune_kyber_seen(&self, id: KyberPreKeyId) -> Result<()> {
        let ns = self.ns("kyberseen");
        let prefix = format!("{id}.");
        for (k, _) in self.store.list::<u8>(&ns).await.map_err(st)? {
            if k.starts_with(&prefix) {
                self.store.delete(&ns, &k).await.map_err(st)?;
            }
        }
        Ok(())
    }

    /// Archive the current session of every *other* device of `address`'s
    /// name (Desktop `archiveSiblingSessions`, run when an identity key is
    /// replaced). The session for `address` itself is left alone.
    pub async fn archive_sibling_sessions(&self, address: &ProtocolAddress) -> Result<()> {
        let ns = self.ns("session");
        let own = address.to_string();
        for (k, bytes) in self.store.list::<Vec<u8>>(&ns).await.map_err(st)? {
            // Keys are `<name>.<device>`; the device part has no dots.
            let Some((name, device)) = k.rsplit_once('.') else {
                continue;
            };
            if k == own || name != address.name() || device.is_empty() {
                continue;
            }
            let mut record = SessionRecord::deserialize(&bytes).map_err(|_| bad("session"))?;
            record.archive_current_state()?;
            self.store
                .put(&ns, &k, &record.serialize()?)
                .await
                .map_err(st)?;
        }
        Ok(())
    }

    /// Devices of `name` with a session that can encrypt right now (has a
    /// current state, is not a stale unacknowledged pre-key session), sorted.
    /// `now` is explicit: wasm32 has no `SystemTime::now`.
    pub async fn usable_session_devices(
        &self,
        name: &str,
        now: SystemTime,
    ) -> Result<Vec<DeviceId>> {
        let mut out = vec![];
        for (k, bytes) in self
            .store
            .list::<Vec<u8>>(&self.ns("session"))
            .await
            .map_err(st)?
        {
            let Some((n, device)) = k.rsplit_once('.') else {
                continue;
            };
            let Some(id) = device
                .parse::<u32>()
                .ok()
                .and_then(|d| DeviceId::try_from(d).ok())
            else {
                continue;
            };
            if n != name {
                continue;
            }
            let record = SessionRecord::deserialize(&bytes).map_err(|_| bad("session"))?;
            if record.has_usable_sender_chain(now, SessionUsabilityRequirements::all())? {
                out.push(id);
            }
        }
        out.sort_by_key(|d| u32::from(*d));
        Ok(out)
    }

    /// [`Self::usable_session_devices`] for every name in `names` with one
    /// listing of the sessions (a group send asks for many members).
    /// Names without a usable session are absent from the map.
    pub(crate) async fn usable_session_devices_of(
        &self,
        names: &std::collections::HashSet<String>,
        now: SystemTime,
    ) -> Result<std::collections::HashMap<String, Vec<DeviceId>>> {
        let mut out: std::collections::HashMap<String, Vec<DeviceId>> = Default::default();
        for (k, bytes) in self
            .store
            .list::<Vec<u8>>(&self.ns("session"))
            .await
            .map_err(st)?
        {
            let Some((n, device)) = k.rsplit_once('.') else {
                continue;
            };
            if !names.contains(n) {
                continue;
            }
            let Some(id) = device
                .parse::<u32>()
                .ok()
                .and_then(|d| DeviceId::try_from(d).ok())
            else {
                continue;
            };
            let record = SessionRecord::deserialize(&bytes).map_err(|_| bad("session"))?;
            if record.has_usable_sender_chain(now, SessionUsabilityRequirements::all())? {
                out.entry(n.to_owned()).or_default().push(id);
            }
        }
        for v in out.values_mut() {
            v.sort_by_key(|d| u32::from(*d));
        }
        Ok(out)
    }

    /// The remote registration id recorded in the session with `address`.
    pub async fn load_session_registration_id(&self, address: &ProtocolAddress) -> Result<u32> {
        self.load_session(address)
            .await?
            .ok_or_else(|| bad("session"))?
            .remote_registration_id()
    }

    /// Archive the current session with `address` (server reported the
    /// device gone or its registration stale). No-op without a session.
    pub async fn archive_session(&self, address: &ProtocolAddress) -> Result<()> {
        if let Some(mut record) = self.load_session(address).await? {
            record.archive_current_state()?;
            self.put_bytes("session", &address.to_string(), &record.serialize()?)
                .await?;
        }
        Ok(())
    }

    /// Save a last-resort Kyber pre-key: it is never deleted on use; replays
    /// are detected instead.
    pub async fn save_last_resort_kyber_pre_key(
        &self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        self.put_kyber(id, record, true).await
    }

    async fn put_kyber(
        &self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
        last_resort: bool,
    ) -> Result<()> {
        // Never downgrade an existing last-resort key to one-time.
        let existing_lr = self
            .store
            .get::<KyberEntry>(&self.ns("kyber"), &id.to_string())
            .await
            .map_err(st)?
            .is_some_and(|e| e.last_resort);
        let entry = KyberEntry {
            record: record.serialize()?,
            last_resort: last_resort || existing_lr,
        };
        self.store
            .put(&self.ns("kyber"), &id.to_string(), &entry)
            .await
            .map_err(st)
    }
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone> IdentityKeyStore for ProtocolStores<B> {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair> {
        Ok(self.identity)
    }

    async fn get_local_registration_id(&self) -> Result<u32> {
        Ok(self.registration_id)
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange> {
        let key = address.name();
        let new = identity.serialize().to_vec();
        let old = self.get_bytes("identity", key).await?;
        match old {
            Some(o) if o == new => Ok(IdentityChange::NewOrUnchanged),
            other => {
                self.put_bytes("identity", key, &new).await?;
                Ok(IdentityChange::from_changed(other.is_some()))
            }
        }
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool> {
        if direction == Direction::Receiving {
            return Ok(true);
        }
        match self.get_bytes("identity", address.name()).await? {
            None => Ok(true),
            Some(stored) => Ok(stored == identity.serialize().as_ref()),
        }
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> Result<Option<IdentityKey>> {
        match self.get_bytes("identity", address.name()).await? {
            None => Ok(None),
            Some(b) => Ok(Some(IdentityKey::decode(&b)?)),
        }
    }
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone> PreKeyStore for ProtocolStores<B> {
    async fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord> {
        match self.get_bytes("prekey", &id.to_string()).await? {
            Some(b) => PreKeyRecord::deserialize(&b),
            None => Err(SignalProtocolError::InvalidPreKeyId),
        }
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> Result<()> {
        self.put_bytes("prekey", &id.to_string(), &record.serialize()?)
            .await
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> Result<()> {
        self.store
            .delete(&self.ns("prekey"), &id.to_string())
            .await
            .map_err(st)
    }
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone> SignedPreKeyStore for ProtocolStores<B> {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> Result<SignedPreKeyRecord> {
        match self.get_bytes("signed", &id.to_string()).await? {
            Some(b) => SignedPreKeyRecord::deserialize(&b),
            None => Err(SignalProtocolError::InvalidSignedPreKeyId),
        }
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<()> {
        self.put_bytes("signed", &id.to_string(), &record.serialize()?)
            .await
    }
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone> KyberPreKeyStore for ProtocolStores<B> {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> Result<KyberPreKeyRecord> {
        match self
            .store
            .get::<KyberEntry>(&self.ns("kyber"), &id.to_string())
            .await
            .map_err(st)?
        {
            Some(e) => KyberPreKeyRecord::deserialize(&e.record),
            None => Err(SignalProtocolError::InvalidKyberPreKeyId),
        }
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<()> {
        self.put_kyber(id, record, false).await
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        ec_id: SignedPreKeyId,
        base_key: &PublicKey,
    ) -> Result<()> {
        let kid = id.to_string();
        let entry = self
            .store
            .get::<KyberEntry>(&self.ns("kyber"), &kid)
            .await
            .map_err(st)?
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        if !entry.last_resort {
            return self.store.delete(&self.ns("kyber"), &kid).await.map_err(st);
        }
        let hex: String = base_key
            .serialize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let seen_key = format!("{kid}.{ec_id}.{hex}");
        let fresh = self
            .store
            .put_if_absent(&self.ns("kyberseen"), &seen_key, &1u8)
            .await
            .map_err(st)?;
        if !fresh {
            return Err(SignalProtocolError::InvalidMessage(
                CiphertextMessageType::PreKey,
                "reused base key".to_owned(),
            ));
        }
        Ok(())
    }
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone> SessionStore for ProtocolStores<B> {
    async fn load_session(&self, address: &ProtocolAddress) -> Result<Option<SessionRecord>> {
        match self.get_bytes("session", &address.to_string()).await? {
            Some(b) => Ok(Some(
                SessionRecord::deserialize(&b).map_err(|_| bad("session"))?,
            )),
            None => Ok(None),
        }
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<()> {
        self.put_bytes("session", &address.to_string(), &record.serialize()?)
            .await
    }
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone> SenderKeyStore for ProtocolStores<B> {
    async fn store_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
        record: &SenderKeyRecord,
    ) -> Result<()> {
        self.put_bytes(
            "senderkey",
            &format!("{sender}.{distribution_id}"),
            &record.serialize()?,
        )
        .await
    }

    async fn load_sender_key(
        &mut self,
        sender: &ProtocolAddress,
        distribution_id: Uuid,
    ) -> Result<Option<SenderKeyRecord>> {
        match self
            .get_bytes("senderkey", &format!("{sender}.{distribution_id}"))
            .await?
        {
            Some(b) => Ok(Some(
                SenderKeyRecord::deserialize(&b).map_err(|_| bad("sender key"))?,
            )),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::generate_prekeys;
    use crate::provision::SystemRng;
    use crate::store::{MemoryBackend, crypto::TEST_PARAMS};
    use futures::executor::block_on;
    use libsignal_protocol::{
        CiphertextMessage, DeviceId, KeyPair, PreKeyBundle, Timestamp, message_decrypt,
        message_encrypt, process_prekey_bundle,
    };
    use std::time::SystemTime;

    type Stores = ProtocolStores<MemoryBackend>;

    struct Party {
        stores: Stores,
        idk: IdentityKeyPair,
        addr: ProtocolAddress,
        backend: MemoryBackend,
        signed: SignedPreKeyRecord,
        ec: PreKeyRecord,
        kyber: KyberPreKeyRecord,
    }

    fn addr(name: &str) -> ProtocolAddress {
        ProtocolAddress::new(name.into(), DeviceId::try_from(1u32).unwrap())
    }

    async fn party_with(name: &str, scope: IdentityScope, backend: MemoryBackend) -> Party {
        let identity = IdentityKeyPair::generate(&mut SystemRng);
        party_with_identity(name, scope, backend, identity).await
    }

    async fn party_with_identity(
        name: &str,
        scope: IdentityScope,
        backend: MemoryBackend,
        identity: IdentityKeyPair,
    ) -> Party {
        let mut rng = SystemRng;
        let es = Rc::new(
            EncryptedStore::create_with(backend.clone(), "pw", TEST_PARAMS)
                .await
                .unwrap(),
        );
        let mut stores = ProtocolStores::new(es, scope, identity, 42);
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
        let (ecs, kys) = generate_prekeys(&identity, 100, 200, 1, &mut rng).unwrap();
        let (ec, kyber) = (ecs[0].clone(), kys[0].clone());
        stores
            .save_signed_pre_key(signed.id().unwrap(), &signed)
            .await
            .unwrap();
        stores.save_pre_key(ec.id().unwrap(), &ec).await.unwrap();
        stores
            .save_kyber_pre_key(kyber.id().unwrap(), &kyber)
            .await
            .unwrap();
        Party {
            stores,
            idk: identity,
            addr: addr(name),
            backend,
            signed,
            ec,
            kyber,
        }
    }

    async fn party(name: &str) -> Party {
        party_with(name, IdentityScope::Aci, MemoryBackend::new()).await
    }

    fn bundle(p: &Party) -> PreKeyBundle {
        let idk = p.idk;
        PreKeyBundle::new(
            42,
            p.addr.device_id(),
            Some((p.ec.id().unwrap(), p.ec.public_key().unwrap())),
            p.signed.id().unwrap(),
            p.signed.public_key().unwrap(),
            p.signed.signature().unwrap(),
            p.kyber.id().unwrap(),
            p.kyber.public_key().unwrap(),
            p.kyber.signature().unwrap(),
            *idk.identity_key(),
        )
        .unwrap()
    }

    async fn decrypt(me: &Party, from: &ProtocolAddress, m: &CiphertextMessage) -> Result<Vec<u8>> {
        message_decrypt(
            m,
            from,
            &me.addr,
            &mut me.stores.clone(),
            &mut me.stores.clone(),
            &mut me.stores.clone(),
            &me.stores.clone(),
            &mut me.stores.clone(),
            &mut SystemRng,
        )
        .await
    }

    async fn encrypt(me: &Party, to: &ProtocolAddress, text: &[u8]) -> CiphertextMessage {
        message_encrypt(
            text,
            to,
            &me.addr,
            &mut me.stores.clone(),
            &mut me.stores.clone(),
            SystemTime::now(),
            &mut SystemRng,
        )
        .await
        .unwrap()
    }

    async fn establish(alice: &Party, bob: &Party) {
        process_prekey_bundle(
            &bob.addr,
            &alice.addr,
            &mut alice.stores.clone(),
            &mut alice.stores.clone(),
            &bundle(bob),
            SystemTime::now(),
            &mut SystemRng,
        )
        .await
        .unwrap();
    }

    #[test]
    fn session_roundtrip_between_two_stores() {
        block_on(async {
            let alice = party("alice").await;
            let bob = party("bob").await;
            establish(&alice, &bob).await;
            let m = encrypt(&alice, &bob.addr, b"hello bob").await;
            assert!(matches!(m, CiphertextMessage::PreKeySignalMessage(_)));
            assert_eq!(decrypt(&bob, &alice.addr, &m).await.unwrap(), b"hello bob");
            // One-time keys were consumed.
            assert!(bob.stores.get_pre_key(bob.ec.id().unwrap()).await.is_err());
            assert!(
                bob.stores
                    .get_kyber_pre_key(bob.kyber.id().unwrap())
                    .await
                    .is_err()
            );
            // Reply flows back through the persisted session.
            let r = encrypt(&bob, &alice.addr, b"hi alice").await;
            assert_eq!(decrypt(&alice, &bob.addr, &r).await.unwrap(), b"hi alice");
            assert!(
                bob.stores
                    .load_session(&alice.addr)
                    .await
                    .unwrap()
                    .is_some()
            );
        });
    }

    #[test]
    fn kyber_prekey_marked_used() {
        block_on(async {
            let mut p = party("bob").await;
            let id = p.kyber.id().unwrap();
            let base = KeyPair::generate(&mut SystemRng).public_key;
            p.stores
                .mark_kyber_pre_key_used(id, p.signed.id().unwrap(), &base)
                .await
                .unwrap();
            assert!(matches!(
                p.stores.get_kyber_pre_key(id).await,
                Err(SignalProtocolError::InvalidKyberPreKeyId)
            ));
            // Unknown key id is an error, not a silent success.
            assert!(
                p.stores
                    .mark_kyber_pre_key_used(id, p.signed.id().unwrap(), &base)
                    .await
                    .is_err()
            );
        });
    }

    #[test]
    fn last_resort_kyber_survives_use_and_rejects_replay() {
        block_on(async {
            let mut p = party("bob").await;
            let id = p.kyber.id().unwrap();
            let sid = p.signed.id().unwrap();
            p.stores
                .save_last_resort_kyber_pre_key(id, &p.kyber)
                .await
                .unwrap();
            let b1 = KeyPair::generate(&mut SystemRng).public_key;
            let b2 = KeyPair::generate(&mut SystemRng).public_key;
            p.stores
                .mark_kyber_pre_key_used(id, sid, &b1)
                .await
                .unwrap();
            assert!(p.stores.get_kyber_pre_key(id).await.is_ok());
            assert!(matches!(
                p.stores.mark_kyber_pre_key_used(id, sid, &b1).await,
                Err(SignalProtocolError::InvalidMessage(..))
            ));
            // A different base key is fine.
            p.stores
                .mark_kyber_pre_key_used(id, sid, &b2)
                .await
                .unwrap();
        });
    }

    #[test]
    fn identity_is_shared_by_all_devices_of_a_name() {
        block_on(async {
            let mut p = party("me").await;
            let d1 = addr("peer");
            let d2 = ProtocolAddress::new("peer".into(), DeviceId::try_from(2u32).unwrap());
            let k1 = *IdentityKeyPair::generate(&mut SystemRng).identity_key();
            let k2 = *IdentityKeyPair::generate(&mut SystemRng).identity_key();
            assert_eq!(
                p.stores.save_identity(&d1, &k1).await.unwrap(),
                IdentityChange::NewOrUnchanged
            );
            assert_eq!(p.stores.get_identity(&d2).await.unwrap(), Some(k1));
            assert_eq!(
                p.stores.save_identity(&d2, &k1).await.unwrap(),
                IdentityChange::NewOrUnchanged
            );
            assert_eq!(
                p.stores.save_identity(&d2, &k2).await.unwrap(),
                IdentityChange::ReplacedExisting
            );
            assert_eq!(p.stores.get_identity(&d1).await.unwrap(), Some(k2));
            assert!(
                !p.stores
                    .is_trusted_identity(&d1, &k1, Direction::Sending)
                    .await
                    .unwrap()
            );
        });
    }

    #[test]
    fn identity_change_is_detected() {
        block_on(async {
            let mut p = party("me").await;
            let peer = addr("peer");
            let k1 = *IdentityKeyPair::generate(&mut SystemRng).identity_key();
            let k2 = *IdentityKeyPair::generate(&mut SystemRng).identity_key();
            // TOFU: unknown is trusted.
            assert!(
                p.stores
                    .is_trusted_identity(&peer, &k1, Direction::Sending)
                    .await
                    .unwrap()
            );
            assert_eq!(
                p.stores.save_identity(&peer, &k1).await.unwrap(),
                IdentityChange::NewOrUnchanged
            );
            assert_eq!(
                p.stores.save_identity(&peer, &k1).await.unwrap(),
                IdentityChange::NewOrUnchanged
            );
            assert!(
                p.stores
                    .is_trusted_identity(&peer, &k1, Direction::Sending)
                    .await
                    .unwrap()
            );
            assert!(
                !p.stores
                    .is_trusted_identity(&peer, &k2, Direction::Sending)
                    .await
                    .unwrap()
            );
            // Incoming messages are accepted (Desktop semantics).
            assert!(
                p.stores
                    .is_trusted_identity(&peer, &k2, Direction::Receiving)
                    .await
                    .unwrap()
            );
            assert_eq!(
                p.stores.save_identity(&peer, &k2).await.unwrap(),
                IdentityChange::ReplacedExisting
            );
            assert_eq!(p.stores.get_identity(&peer).await.unwrap(), Some(k2));
        });
    }

    #[test]
    fn pni_and_aci_namespaces_are_separate() {
        block_on(async {
            let backend = MemoryBackend::new();
            let aci = party_with("me", IdentityScope::Aci, backend.clone()).await;
            let es = aci.stores.store.clone();
            let mut pni = ProtocolStores::new(
                es,
                IdentityScope::Pni,
                IdentityKeyPair::generate(&mut SystemRng),
                43,
            );
            let id = aci.ec.id().unwrap();
            assert!(aci.stores.get_pre_key(id).await.is_ok());
            assert!(pni.get_pre_key(id).await.is_err());
            let peer = addr("peer");
            let k = *IdentityKeyPair::generate(&mut SystemRng).identity_key();
            pni.save_identity(&peer, &k).await.unwrap();
            assert_eq!(aci.stores.get_identity(&peer).await.unwrap(), None);
            assert_eq!(pni.get_identity(&peer).await.unwrap(), Some(k));
        });
    }

    #[test]
    fn store_survives_lock_and_unlock() {
        block_on(async {
            let alice = party("alice").await;
            let bob = party("bob").await;
            establish(&alice, &bob).await;
            let m = encrypt(&alice, &bob.addr, b"one").await;
            assert_eq!(decrypt(&bob, &alice.addr, &m).await.unwrap(), b"one");

            // Lock (drop) and re-open both with the same backend + passphrase.
            let reopen = |p: &Party| {
                let backend = p.backend.clone();
                let idk = p.idk;
                async move {
                    let es = Rc::new(EncryptedStore::unlock(backend, "pw").await.unwrap());
                    ProtocolStores::new(es, IdentityScope::Aci, idk, 42)
                }
            };
            let alice2 = Party {
                stores: reopen(&alice).await,
                ..alice
            };
            let bob2 = Party {
                stores: reopen(&bob).await,
                ..bob
            };
            let m = encrypt(&alice2, &bob2.addr, b"two").await;
            assert_eq!(decrypt(&bob2, &alice2.addr, &m).await.unwrap(), b"two");
            let r = encrypt(&bob2, &alice2.addr, b"three").await;
            assert_eq!(decrypt(&alice2, &bob2.addr, &r).await.unwrap(), b"three");
        });
    }

    #[test]
    fn kyber_seen_is_per_triple_and_prunable() {
        block_on(async {
            let mut p = party("bob").await;
            let (id, sid) = (p.kyber.id().unwrap(), p.signed.id().unwrap());
            p.stores
                .save_last_resort_kyber_pre_key(id, &p.kyber)
                .await
                .unwrap();
            let b = KeyPair::generate(&mut SystemRng).public_key;
            p.stores.mark_kyber_pre_key_used(id, sid, &b).await.unwrap();
            // Same base key under a different signed pre-key id is a different triple.
            p.stores
                .mark_kyber_pre_key_used(id, SignedPreKeyId::from(99), &b)
                .await
                .unwrap();
            p.stores.prune_kyber_seen(id).await.unwrap();
            p.stores.mark_kyber_pre_key_used(id, sid, &b).await.unwrap();
        });
    }

    #[test]
    fn concurrent_replays_cannot_both_pass() {
        block_on(async {
            let p = party("bob").await;
            let (id, sid) = (p.kyber.id().unwrap(), p.signed.id().unwrap());
            p.stores
                .save_last_resort_kyber_pre_key(id, &p.kyber)
                .await
                .unwrap();
            let b = KeyPair::generate(&mut SystemRng).public_key;
            let (mut s1, mut s2) = (p.stores.clone(), p.stores.clone());
            let (r1, r2) = futures::join!(
                s1.mark_kyber_pre_key_used(id, sid, &b),
                s2.mark_kyber_pre_key_used(id, sid, &b)
            );
            assert_eq!(r1.is_ok() as u8 + r2.is_ok() as u8, 1);
        });
    }

    #[test]
    fn save_kyber_pre_key_never_downgrades_last_resort() {
        block_on(async {
            let mut p = party("bob").await;
            let (id, sid) = (p.kyber.id().unwrap(), p.signed.id().unwrap());
            p.stores
                .save_last_resort_kyber_pre_key(id, &p.kyber)
                .await
                .unwrap();
            p.stores.save_kyber_pre_key(id, &p.kyber).await.unwrap();
            let b = KeyPair::generate(&mut SystemRng).public_key;
            p.stores.mark_kyber_pre_key_used(id, sid, &b).await.unwrap();
            assert!(p.stores.get_kyber_pre_key(id).await.is_ok());
        });
    }

    #[test]
    fn last_resort_prekey_message_replay_rejected_end_to_end() {
        block_on(async {
            let alice = party("alice").await;
            let bob = party("bob").await;
            bob.stores
                .save_last_resort_kyber_pre_key(bob.kyber.id().unwrap(), &bob.kyber)
                .await
                .unwrap();
            // Bundle without a one-time EC pre-key.
            let b = PreKeyBundle::new(
                42,
                bob.addr.device_id(),
                None,
                bob.signed.id().unwrap(),
                bob.signed.public_key().unwrap(),
                bob.signed.signature().unwrap(),
                bob.kyber.id().unwrap(),
                bob.kyber.public_key().unwrap(),
                bob.kyber.signature().unwrap(),
                *bob.idk.identity_key(),
            )
            .unwrap();
            process_prekey_bundle(
                &bob.addr,
                &alice.addr,
                &mut alice.stores.clone(),
                &mut alice.stores.clone(),
                &b,
                SystemTime::now(),
                &mut SystemRng,
            )
            .await
            .unwrap();
            let m = encrypt(&alice, &bob.addr, b"once").await;
            assert_eq!(decrypt(&bob, &alice.addr, &m).await.unwrap(), b"once");
            assert!(decrypt(&bob, &alice.addr, &m).await.is_err());
        });
    }

    #[test]
    fn archive_sibling_sessions_archives_other_devices_only() {
        block_on(async {
            let alice = party("alice").await;
            let bob1 = party("bob").await;
            // All devices of an account share one identity key.
            let bob2 =
                party_with_identity("bob", IdentityScope::Aci, MemoryBackend::new(), bob1.idk)
                    .await;
            let bob2_addr = ProtocolAddress::new("bob".into(), DeviceId::try_from(2u32).unwrap());
            let carol = party("carol").await;
            establish(&alice, &bob1).await;
            let mut b2 = bundle(&bob2);
            b2 = PreKeyBundle::new(
                42,
                bob2_addr.device_id(),
                Some((bob2.ec.id().unwrap(), bob2.ec.public_key().unwrap())),
                b2.signed_pre_key_id().unwrap(),
                b2.signed_pre_key_public().unwrap(),
                b2.signed_pre_key_signature().unwrap().to_vec(),
                b2.kyber_pre_key_id().unwrap(),
                b2.kyber_pre_key_public().unwrap().clone(),
                b2.kyber_pre_key_signature().unwrap().to_vec(),
                *bob2.idk.identity_key(),
            )
            .unwrap();
            process_prekey_bundle(
                &bob2_addr,
                &alice.addr,
                &mut alice.stores.clone(),
                &mut alice.stores.clone(),
                &b2,
                SystemTime::now(),
                &mut SystemRng,
            )
            .await
            .unwrap();
            establish(&alice, &carol).await;

            alice
                .stores
                .archive_sibling_sessions(&bob1.addr)
                .await
                .unwrap();

            let count = |a: ProtocolAddress| {
                let s = alice.stores.clone();
                async move {
                    s.load_session(&a)
                        .await
                        .unwrap()
                        .unwrap()
                        .archived_session_count()
                }
            };
            assert_eq!(
                count(bob1.addr.clone()).await,
                0,
                "the named device is kept"
            );
            assert_eq!(count(bob2_addr.clone()).await, 1, "sibling archived");
            assert_eq!(count(carol.addr.clone()).await, 0, "other names untouched");
        });
    }
}
