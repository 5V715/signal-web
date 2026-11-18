// SPDX-License-Identifier: AGPL-3.0-only
//! Linked-device account creation: the `PUT /v1/devices/link` request, pre-key
//! generation and upload bodies, and device-name encryption.
//!
//! Pure functions and data only (no networking). Wire formats mirror
//! Signal-Desktop (`AccountManager.preload.ts`, `WebAPI.preload.ts`,
//! `Crypto.node.ts`).

use std::fmt;

use aes::Aes256;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use ctr::Ctr128BE;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use libsignal_core::{Aci, Pni};
use libsignal_protocol::{
    GenericSignedPreKey, IdentityKey, IdentityKeyPair, KeyPair, KyberPreKeyId, KyberPreKeyRecord,
    PreKeyId, PreKeyRecord, PrivateKey, SignedPreKeyId, SignedPreKeyRecord, Timestamp, kem,
};
use prost::Message;
use rand_core09::CryptoRng;
use serde_json::{Value, json};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;
use crate::provision::{ProvisionData, proto};

/// Number of one-time pre-keys per batch (Desktop `PRE_KEY_GEN_BATCH_SIZE`).
pub const PRE_KEY_BATCH: usize = 100;

fn perr(msg: impl Into<String>) -> CoreError {
    CoreError::Protocol(msg.into())
}

fn sperr(e: impl fmt::Display) -> CoreError {
    CoreError::Protocol(e.to_string())
}

/// Which identity a pre-key upload belongs to (`?identity=aci|pni`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityKind {
    Aci,
    Pni,
}

impl IdentityKind {
    /// Path and query for `PUT` pre-key upload.
    pub fn upload_path(self) -> &'static str {
        match self {
            IdentityKind::Aci => "/v2/keys?identity=aci",
            IdentityKind::Pni => "/v2/keys?identity=pni",
        }
    }
}

/// Uniform integer in `1..=16383` (Desktop `generateRegistrationId`, inclusive
/// bounds via `randomInt`), by rejection sampling.
pub fn generate_registration_id(rng: &mut impl CryptoRng) -> u32 {
    // Draw 16 bits and reject the top 3 values so `% 16383` is unbiased.
    loop {
        let r = rng.next_u32() & 0xffff;
        if r < 4 * 16383 {
            return r % 16383 + 1;
        }
    }
}

/// Random starting key id (Desktop `getNextKeyId`: random 32 bits `& 0xffffff`).
pub fn random_key_id(rng: &mut impl CryptoRng) -> u32 {
    rng.next_u32() & 0xff_ffff
}

/// Next id after consuming `count` ids (Desktop `max(1, wrappingAdd24(id, count))`).
pub fn next_key_id(id: u32, count: u32) -> u32 {
    (id.wrapping_add(count) & 0xff_ffff).max(1)
}

fn now_millis() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// Signed EC pre-key plus Kyber last-resort key for one identity.
#[derive(Clone)]
pub struct KeySet {
    pub signed_pre_key: SignedPreKeyRecord,
    pub kyber_last_resort: KyberPreKeyRecord,
}

impl KeySet {
    fn generate(identity: &IdentityKeyPair, rng: &mut impl CryptoRng) -> Result<Self, CoreError> {
        // Desktop generates the last-resort Kyber key first, then the signed
        // pre-key; each with its own random 24-bit id.
        let kyber_id = random_key_id(rng);
        let kyber_last_resort = generate_kyber(identity, kyber_id, rng)?;
        let signed_id = random_key_id(rng);
        let kp = KeyPair::generate(rng);
        let signature = identity
            .private_key()
            .calculate_signature(&kp.public_key.serialize(), rng)
            .map_err(sperr)?;
        let signed_pre_key = SignedPreKeyRecord::new(
            SignedPreKeyId::from(signed_id),
            Timestamp::from_epoch_millis(now_millis()),
            &kp,
            &signature,
        );
        Ok(Self {
            signed_pre_key,
            kyber_last_resort,
        })
    }
}

/// Key material and credentials generated for one link attempt. The caller
/// must persist the records (they contain private keys).
pub struct LinkKeys {
    pub aci: KeySet,
    /// Present iff the account has a phone number (Desktop `hasE164`).
    pub pni: Option<KeySet>,
    pub registration_id: u32,
    pub pni_registration_id: u32,
    password: Zeroizing<String>,
}

impl LinkKeys {
    /// Generate registration ids, the device password and the key sets.
    pub fn generate(data: &ProvisionData, rng: &mut impl CryptoRng) -> Result<Self, CoreError> {
        let mut pw = Zeroizing::new([0u8; 16]);
        rng.fill_bytes(&mut pw[..]);
        // Desktop: base64(16 bytes) minus the trailing "==" = unpadded, 22 chars.
        let password = Zeroizing::new(STANDARD_NO_PAD.encode(&pw[..]));
        let registration_id = generate_registration_id(rng);
        let pni_registration_id = generate_registration_id(rng);
        let aci = KeySet::generate(&data.aci_identity, rng)?;
        let pni = if data.number.is_some() {
            let id = data
                .pni_identity
                .as_ref()
                .ok_or_else(|| perr("number present but no PNI identity"))?;
            Some(KeySet::generate(id, rng)?)
        } else {
            None
        };
        Ok(Self {
            aci,
            pni,
            registration_id,
            pni_registration_id,
            password,
        })
    }

    /// The device password (22 base64 chars, unpadded).
    pub fn password(&self) -> &str {
        &self.password
    }
}

impl fmt::Debug for LinkKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkKeys")
            .field("aci", &"<redacted>")
            .field("pni", &self.pni.as_ref().map(|_| "<redacted>"))
            .field("registration_id", &self.registration_id)
            .field("pni_registration_id", &self.pni_registration_id)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// The registered account, built after the server accepted the link request.
pub struct Account {
    pub aci: Aci,
    pub pni: Option<Pni>,
    pub device_id: u32,
    pub password: Zeroizing<String>,
    pub number: Option<String>,
    pub registration_id: u32,
    pub pni_registration_id: u32,
    pub profile_key: [u8; 32],
    pub master_key: Option<[u8; 32]>,
    pub account_entropy_pool: Option<String>,
    pub read_receipts: bool,
    pub auth_credential_salt: Option<[u8; 16]>,
    pub ephemeral_backup_key: Option<[u8; 32]>,
    pub media_root_backup_key: Option<[u8; 32]>,
}

impl Account {
    /// Assemble the account from provisioning data, the link-time credentials
    /// and the `deviceId` returned by `PUT /v1/devices/link`.
    pub fn new(data: &ProvisionData, keys: &LinkKeys, device_id: u32) -> Self {
        Self {
            aci: data.aci,
            pni: data.pni,
            device_id,
            password: keys.password.clone(),
            number: data.number.clone(),
            registration_id: keys.registration_id,
            pni_registration_id: keys.pni_registration_id,
            profile_key: data.profile_key,
            master_key: data.master_key,
            account_entropy_pool: data.account_entropy_pool.clone(),
            read_receipts: data.read_receipts,
            auth_credential_salt: data.auth_credential_salt,
            ephemeral_backup_key: data.ephemeral_backup_key,
            media_root_backup_key: data.media_root_backup_key,
        }
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.profile_key.zeroize();
        self.master_key.zeroize();
        self.account_entropy_pool.zeroize();
        self.auth_credential_salt.zeroize();
        self.ephemeral_backup_key.zeroize();
        self.media_root_backup_key.zeroize();
    }
}

impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Account")
            .field("aci", &self.aci)
            .field("pni", &self.pni)
            .field("device_id", &self.device_id)
            .field("number", &self.number)
            .field("registration_id", &self.registration_id)
            .field("pni_registration_id", &self.pni_registration_id)
            .field("secrets", &"<redacted>")
            .finish()
    }
}

/// `<aci>.<deviceId>:<password>` (plain, before base64).
pub fn basic_auth(account: &Account) -> Zeroizing<String> {
    Zeroizing::new(format!(
        "{}.{}:{}",
        account.aci.service_id_string(),
        account.device_id,
        account.password.as_str()
    ))
}

/// `Authorization` header value for an established account.
pub fn basic_auth_header(account: &Account) -> Zeroizing<String> {
    let raw = basic_auth(account);
    Zeroizing::new(format!("Basic {}", STANDARD.encode(raw.as_bytes())))
}

/// `Authorization` header value for the `PUT /v1/devices/link` call. Desktop
/// uses the bare ACI as username (no device id) -- `linkDevice` in
/// WebAPI.preload.ts.
pub fn link_basic_auth_header(aci: &Aci, keys: &LinkKeys) -> Zeroizing<String> {
    let raw = Zeroizing::new(format!("{}:{}", aci.service_id_string(), keys.password()));
    Zeroizing::new(format!("Basic {}", STANDARD.encode(raw.as_bytes())))
}

fn hmac(key: &[u8], data: &[u8]) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac accepts any key length");
    m.update(data);
    m
}

fn hmac32(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hmac(key, data).finalize().into_bytes());
    out
}

fn ctr_apply(cipher_key: &[u8; 32], data: &mut [u8]) {
    let mut c = Ctr128BE::<Aes256>::new(cipher_key.into(), &[0u8; 16].into());
    c.apply_keystream(data);
}

fn cipher_key(master: &[u8], iv: &[u8]) -> Zeroizing<[u8; 32]> {
    let key2 = hmac32(master, b"cipher");
    hmac32(&key2[..], iv)
}

/// Desktop `encryptDeviceName` + `DeviceName` proto encoding (`Crypto.node.ts`,
/// `AccountManager.encryptDeviceName`). Returns the protobuf bytes.
pub fn encrypt_device_name(
    name: &str,
    identity: &IdentityKey,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, CoreError> {
    let plaintext = name.as_bytes();
    let eph = KeyPair::generate(rng);
    let master = Zeroizing::new(
        eph.private_key
            .calculate_agreement(identity.public_key())
            .map_err(sperr)?,
    );
    let key1 = hmac32(&master, b"auth");
    let iv = hmac32(&key1[..], plaintext);
    let iv = &iv[..16];
    let ck = cipher_key(&master, iv);
    let mut ct = plaintext.to_vec();
    ctr_apply(&ck, &mut ct);
    Ok(proto::DeviceName {
        ephemeral_public: Some(eph.public_key.serialize().to_vec()),
        synthetic_iv: Some(iv.to_vec()),
        ciphertext: Some(ct),
    }
    .encode_to_vec())
}

/// Desktop `decryptDeviceName`: inverse of [`encrypt_device_name`].
pub fn decrypt_device_name(
    encoded: &[u8],
    identity_private: &PrivateKey,
) -> Result<String, CoreError> {
    let dn = proto::DeviceName::decode(encoded).map_err(sperr)?;
    let (Some(eph), Some(iv), Some(ct)) = (dn.ephemeral_public, dn.synthetic_iv, dn.ciphertext)
    else {
        return Err(perr("incomplete DeviceName"));
    };
    let eph = libsignal_protocol::PublicKey::deserialize(&eph).map_err(sperr)?;
    let master = Zeroizing::new(identity_private.calculate_agreement(&eph).map_err(sperr)?);
    let ck = cipher_key(&master, &iv);
    let mut pt = ct;
    ctr_apply(&ck, &mut pt);
    let key1 = hmac32(&master, b"auth");
    // Constant-time comparison of the synthetic IV.
    if hmac(&key1[..], &pt).verify_truncated_left(&iv).is_err() || iv.len() != 16 {
        return Err(perr("device name: synthetic IV mismatch"));
    }
    String::from_utf8(pt).map_err(sperr)
}

fn signed_json(id: u32, public: &[u8], signature: &[u8]) -> Value {
    // Desktop `serializeSignedPreKey`: base64 (standard, padded) of the
    // serialized (type-prefixed) public key.
    json!({
        "keyId": id,
        "publicKey": STANDARD.encode(public),
        "signature": STANDARD.encode(signature),
    })
}

fn signed_ec_json(r: &SignedPreKeyRecord) -> Result<Value, CoreError> {
    Ok(signed_json(
        u32::from(r.id().map_err(sperr)?),
        &r.public_key().map_err(sperr)?.serialize(),
        &r.signature().map_err(sperr)?,
    ))
}

fn kyber_json(r: &KyberPreKeyRecord) -> Result<Value, CoreError> {
    Ok(signed_json(
        u32::from(r.id().map_err(sperr)?),
        &r.public_key().map_err(sperr)?.serialize(),
        &r.signature().map_err(sperr)?,
    ))
}

/// Capabilities as sent by Desktop's `getCapabilities` (getCapabilities.std.ts)
/// with `hasPin = false`.
fn capabilities(has_e164: bool) -> Value {
    json!({
        "attachmentBackfill": false,
        "spqr": true,
        "usernameChangeSyncMessage": true,
        "optionalPhoneNumber": !has_e164,
        "storage": false,
    })
}

/// Body of `PUT /v1/devices/link` (Desktop `linkDevice`, WebAPI.preload.ts).
/// An empty `device_name` omits `name` (Desktop's `encryptDeviceName` returns
/// `undefined` for it).
pub fn link_request_body(
    data: &ProvisionData,
    keys: &LinkKeys,
    device_name: &str,
    rng: &mut impl CryptoRng,
) -> Result<Value, CoreError> {
    let has_e164 = data.number.is_some();
    let mut attrs = serde_json::Map::new();
    attrs.insert("fetchesMessages".into(), json!(true));
    if !device_name.is_empty() {
        let enc = encrypt_device_name(device_name, data.aci_identity.identity_key(), rng)?;
        attrs.insert("name".into(), json!(STANDARD.encode(enc)));
    }
    attrs.insert("registrationId".into(), json!(keys.registration_id));
    if has_e164 {
        attrs.insert("pniRegistrationId".into(), json!(keys.pni_registration_id));
    }
    attrs.insert("capabilities".into(), capabilities(has_e164));

    let mut body = serde_json::Map::new();
    body.insert("verificationCode".into(), json!(data.provisioning_code));
    body.insert("accountAttributes".into(), Value::Object(attrs));
    body.insert(
        "aciSignedPreKey".into(),
        signed_ec_json(&keys.aci.signed_pre_key)?,
    );
    body.insert(
        "aciPqLastResortPreKey".into(),
        kyber_json(&keys.aci.kyber_last_resort)?,
    );
    if has_e164 {
        let pni = keys.pni.as_ref().ok_or_else(|| perr("missing PNI keys"))?;
        body.insert(
            "pniSignedPreKey".into(),
            signed_ec_json(&pni.signed_pre_key)?,
        );
        body.insert(
            "pniPqLastResortPreKey".into(),
            kyber_json(&pni.kyber_last_resort)?,
        );
    }
    Ok(Value::Object(body))
}

fn generate_kyber(
    identity: &IdentityKeyPair,
    id: u32,
    rng: &mut impl CryptoRng,
) -> Result<KyberPreKeyRecord, CoreError> {
    // Not `KyberPreKeyRecord::generate`: it uses OS RNG and `SystemTime`
    // internally (unavailable on wasm32), so build the record ourselves.
    let kp = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
    let signature = identity
        .private_key()
        .calculate_signature(&kp.public_key.serialize(), rng)
        .map_err(sperr)?;
    Ok(KyberPreKeyRecord::new(
        KyberPreKeyId::from(id),
        Timestamp::from_epoch_millis(now_millis()),
        &kp,
        &signature,
    ))
}

/// Generate `count` one-time EC and Kyber pre-keys with consecutive ids
/// (Desktop `generateNewPreKeys` / `generateNewKyberPreKeys`).
pub fn generate_prekeys(
    identity: &IdentityKeyPair,
    start_ec_id: u32,
    start_kyber_id: u32,
    count: usize,
    rng: &mut impl CryptoRng,
) -> Result<(Vec<PreKeyRecord>, Vec<KyberPreKeyRecord>), CoreError> {
    let mut ec = Vec::with_capacity(count);
    let mut kyber = Vec::with_capacity(count);
    for i in 0..count as u32 {
        ec.push(PreKeyRecord::new(
            PreKeyId::from(start_ec_id + i),
            &KeyPair::generate(rng),
        ));
        kyber.push(generate_kyber(identity, start_kyber_id + i, rng)?);
    }
    Ok((ec, kyber))
}

/// Body for `PUT /v2/keys?identity=aci|pni` (see [`IdentityKind::upload_path`]).
///
/// Note: current Desktop uploads via libsignal-net gRPC services; the REST
/// body is the server's `SetKeysRequest` JSON (`preKeys`, `pqPreKeys`).
pub fn prekey_upload_body(
    ec: &[PreKeyRecord],
    kyber: &[KyberPreKeyRecord],
) -> Result<Value, CoreError> {
    let pre_keys = ec
        .iter()
        .map(|r| {
            Ok(json!({
                "keyId": u32::from(r.id().map_err(sperr)?),
                "publicKey": STANDARD.encode(r.public_key().map_err(sperr)?.serialize()),
            }))
        })
        .collect::<Result<Vec<_>, CoreError>>()?;
    let pq = kyber
        .iter()
        .map(kyber_json)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(json!({ "preKeys": pre_keys, "pqPreKeys": pq }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provision::SystemRng;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use libsignal_protocol::GenericSignedPreKey;
    use prost::Message;
    use serde_json::{Value, json};

    fn data(number: Option<&str>) -> ProvisionData {
        let mut rng = SystemRng;
        ProvisionData {
            number: number.map(String::from),
            aci: Aci::from_uuid_bytes([0x11; 16]),
            pni: number.map(|_| Pni::from_uuid_bytes([0x22; 16])),
            aci_identity: IdentityKeyPair::generate(&mut rng),
            pni_identity: number.map(|_| IdentityKeyPair::generate(&mut rng)),
            provisioning_code: "code-123".into(),
            profile_key: [7; 32],
            master_key: Some([8; 32]),
            account_entropy_pool: None,
            read_receipts: true,
            auth_credential_salt: None,
            ephemeral_backup_key: None,
            media_root_backup_key: None,
            user_agent: None,
        }
    }

    fn keys_of(v: &Value) -> Vec<&str> {
        let mut k: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        k.sort();
        k
    }

    #[test]
    fn link_body_has_expected_fields() {
        let d = data(Some("+4915112345678"));
        let k = LinkKeys::generate(&d, &mut SystemRng).unwrap();
        let b = link_request_body(&d, &k, "My Browser", &mut SystemRng).unwrap();
        assert_eq!(b["verificationCode"], "code-123");
        assert_eq!(b["accountAttributes"]["fetchesMessages"], true);
        assert!(b["accountAttributes"]["name"].is_string());
        let rid = b["accountAttributes"]["registrationId"].as_u64().unwrap();
        assert!((1..=16383).contains(&rid));
        assert!(b["pniSignedPreKey"].is_object());
    }

    /// Fixture derived from Desktop `linkDevice` (WebAPI.preload.ts:2948) with
    /// hasE164 = true / false; `undefined` members are omitted from JSON.
    #[test]
    fn link_body_matches_desktop_shape() {
        let d = data(Some("+4915112345678"));
        let k = LinkKeys::generate(&d, &mut SystemRng).unwrap();
        let b = link_request_body(&d, &k, "x", &mut SystemRng).unwrap();
        assert_eq!(
            keys_of(&b),
            [
                "accountAttributes",
                "aciPqLastResortPreKey",
                "aciSignedPreKey",
                "pniPqLastResortPreKey",
                "pniSignedPreKey",
                "verificationCode"
            ]
        );
        assert_eq!(
            keys_of(&b["accountAttributes"]),
            [
                "capabilities",
                "fetchesMessages",
                "name",
                "pniRegistrationId",
                "registrationId"
            ]
        );
        assert_eq!(
            keys_of(&b["accountAttributes"]["capabilities"]),
            [
                "attachmentBackfill",
                "optionalPhoneNumber",
                "spqr",
                "storage",
                "usernameChangeSyncMessage"
            ]
        );
        for f in [
            "aciSignedPreKey",
            "aciPqLastResortPreKey",
            "pniSignedPreKey",
            "pniPqLastResortPreKey",
        ] {
            assert_eq!(keys_of(&b[f]), ["keyId", "publicKey", "signature"]);
            assert!(b[f]["keyId"].is_u64());
            let pk = STANDARD
                .decode(b[f]["publicKey"].as_str().unwrap())
                .unwrap();
            assert_eq!(pk[0], if f.contains("Pq") { 0x08 } else { 0x05 });
            STANDARD
                .decode(b[f]["signature"].as_str().unwrap())
                .unwrap();
        }
        // No number: PNI members and pniRegistrationId are omitted; empty name omitted.
        let d = data(None);
        let k = LinkKeys::generate(&d, &mut SystemRng).unwrap();
        let b = link_request_body(&d, &k, "", &mut SystemRng).unwrap();
        assert_eq!(
            keys_of(&b),
            [
                "accountAttributes",
                "aciPqLastResortPreKey",
                "aciSignedPreKey",
                "verificationCode"
            ]
        );
        assert_eq!(
            keys_of(&b["accountAttributes"]),
            ["capabilities", "fetchesMessages", "registrationId"]
        );
    }

    #[test]
    fn capabilities_reflect_e164() {
        for (num, optional) in [(Some("+4915112345678"), false), (None, true)] {
            let d = data(num);
            let k = LinkKeys::generate(&d, &mut SystemRng).unwrap();
            let b = link_request_body(&d, &k, "n", &mut SystemRng).unwrap();
            assert_eq!(
                b["accountAttributes"]["capabilities"],
                json!({"attachmentBackfill": false, "spqr": true, "usernameChangeSyncMessage": true,
                       "optionalPhoneNumber": optional, "storage": false})
            );
        }
    }

    #[test]
    fn signed_prekey_signature_verifies() {
        let d = data(Some("+4915112345678"));
        let k = LinkKeys::generate(&d, &mut SystemRng).unwrap();
        let spk = &k.aci.signed_pre_key;
        assert!(d.aci_identity.identity_key().public_key().verify_signature(
            &spk.public_key().unwrap().serialize(),
            &spk.signature().unwrap()
        ));
        let pni = k.pni.as_ref().unwrap();
        let pid = d.pni_identity.as_ref().unwrap();
        assert!(pid.identity_key().public_key().verify_signature(
            &pni.signed_pre_key.public_key().unwrap().serialize(),
            &pni.signed_pre_key.signature().unwrap()
        ));
    }

    #[test]
    fn kyber_last_resort_signature_verifies() {
        let d = data(Some("+4915112345678"));
        let k = LinkKeys::generate(&d, &mut SystemRng).unwrap();
        let lr = &k.aci.kyber_last_resort;
        assert!(d.aci_identity.identity_key().public_key().verify_signature(
            &lr.public_key().unwrap().serialize(),
            &lr.signature().unwrap()
        ));
        assert_eq!(
            lr.public_key().unwrap().key_type(),
            libsignal_protocol::kem::KeyType::Kyber1024
        );
    }

    #[test]
    fn device_name_roundtrip_decrypts() {
        let pair = IdentityKeyPair::generate(&mut SystemRng);
        let enc = encrypt_device_name("Signal Web (Firefox)", pair.identity_key(), &mut SystemRng)
            .unwrap();
        let dn = crate::provision::proto::DeviceName::decode(&enc[..]).unwrap();
        assert_eq!(dn.synthetic_iv.as_ref().unwrap().len(), 16);
        assert_eq!(dn.ephemeral_public.as_ref().unwrap().len(), 33);
        assert_eq!(
            decrypt_device_name(&enc, pair.private_key()).unwrap(),
            "Signal Web (Firefox)"
        );
        let other = IdentityKeyPair::generate(&mut SystemRng);
        assert!(decrypt_device_name(&enc, other.private_key()).is_err());
    }

    #[test]
    fn password_is_random_22_char_base64() {
        let a = LinkKeys::generate(&data(None), &mut SystemRng).unwrap();
        let b = LinkKeys::generate(&data(None), &mut SystemRng).unwrap();
        assert_eq!(a.password().len(), 22);
        assert_ne!(a.password(), b.password());
        assert_eq!(STANDARD_NO_PAD.decode(a.password()).unwrap().len(), 16);
    }

    #[test]
    fn prekey_upload_body_shape_and_ids() {
        let id = IdentityKeyPair::generate(&mut SystemRng);
        let (ec, kyber) = generate_prekeys(&id, 100, 5000, 100, &mut SystemRng).unwrap();
        assert_eq!((ec.len(), kyber.len()), (100, 100));
        assert_eq!(u32::from(ec[0].id().unwrap()), 100);
        assert_eq!(u32::from(kyber[99].id().unwrap()), 5099);
        let b = prekey_upload_body(&ec, &kyber).unwrap();
        assert_eq!(keys_of(&b), ["pqPreKeys", "preKeys"]);
        assert_eq!(keys_of(&b["preKeys"][0]), ["keyId", "publicKey"]);
        assert_eq!(
            keys_of(&b["pqPreKeys"][0]),
            ["keyId", "publicKey", "signature"]
        );
        let sig = STANDARD
            .decode(b["pqPreKeys"][3]["signature"].as_str().unwrap())
            .unwrap();
        let pk = STANDARD
            .decode(b["pqPreKeys"][3]["publicKey"].as_str().unwrap())
            .unwrap();
        assert!(id.identity_key().public_key().verify_signature(&pk, &sig));
    }

    #[test]
    fn registration_ids_in_desktop_range_and_basic_auth_format() {
        for _ in 0..2000 {
            assert!((1..=16383).contains(&generate_registration_id(&mut SystemRng)));
        }
        let d = data(None);
        let k = LinkKeys::generate(&d, &mut SystemRng).unwrap();
        let acct = Account::new(&d, &k, 3);
        let aci = d.aci.service_id_string();
        assert_eq!(*basic_auth(&acct), format!("{aci}.3:{}", k.password()));
        let h = link_basic_auth_header(&d.aci, &k);
        let raw = STANDARD.decode(h.strip_prefix("Basic ").unwrap()).unwrap();
        assert_eq!(raw, format!("{aci}:{}", k.password()).into_bytes());
        assert!(!format!("{acct:?}").contains(k.password()));
    }

    #[test]
    fn debug_hides_secrets() {
        let k = LinkKeys::generate(&data(None), &mut SystemRng).unwrap();
        let s = format!("{k:?}");
        assert!(!s.contains(k.password()));
        assert!(s.contains("redacted"));
    }
}
