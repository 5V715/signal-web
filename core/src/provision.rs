// SPDX-License-Identifier: AGPL-3.0-only

//! Sans-IO device-linking (provisioning) state machine.
//!
//! Feed every server-initiated [`ChatEvent::Request`] received on the
//! provisioning WebSocket to [`Provisioner::on_request`]:
//!
//! 1. `PUT /v1/address` (body `ProvisioningAddress`) -> [`ProvisionStep::Url`], the
//!    `sgnl://linkdevice?...` URL to render as a QR code.
//! 2. `PUT /v1/message` (body `ProvisionEnvelope`) -> [`ProvisionStep::Envelope`],
//!    the decrypted and validated account data.
//!
//! `on_request` returns `(step, ack_status)`: the caller must answer the request
//! with that HTTP status (always 200 on success). On `Err` the caller should
//! answer 400 and abort linking.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use libsignal_core::{Aci, Pni};
use libsignal_protocol::{IdentityKey, IdentityKeyPair, PrivateKey, PublicKey};
use libsignal_provisioning::RecvProvisionCiphertextState;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use prost::Message;
use rand_core09::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::CoreError;
use crate::chat::ChatEvent;

/// `signalservice` protos (DeviceMessages, DeviceName, SignalService).
#[allow(dead_code, clippy::all, clippy::pedantic)]
pub(crate) mod proto {
    include!(concat!(env!("OUT_DIR"), "/signalservice.rs"));
}

/// `application/x-www-form-urlencoded` (URLSearchParams) leaves only
/// ASCII alphanumerics and `*-._` unescaped; space becomes `+` (n/a here).
const FORM_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'*')
    .remove(b'-')
    .remove(b'.')
    .remove(b'_');

const CAPABILITIES: &str = "nopni,nopni2";
/// With "Transfer message history": `backup5` asks the phone for the
/// link-and-sync transfer (fact sheet §2.4.1).
const CAPABILITIES_HISTORY: &str = "nopni,nopni2,backup5";

fn perr(msg: impl Into<String>) -> CoreError {
    CoreError::Protocol(msg.into())
}

fn form_encode(s: &str) -> String {
    utf8_percent_encode(s, FORM_ENCODE)
        .to_string()
        .replace("%20", "+")
}

/// OS-backed RNG implementing rand_core 0.9's `CryptoRng`, for [`Provisioner::new`].
///
/// Uses getrandom 0.3, which on wasm32-unknown-unknown calls
/// `crypto.getRandomValues` (the `wasm_js` feature is enabled in Cargo.toml), so the
/// wasm bindings can simply call `Provisioner::new(&mut SystemRng)`.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRng;

impl RngCore for SystemRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // An RNG failure must never yield predictable keys.
        getrandom03::fill(dest).expect("system RNG unavailable");
    }
}
impl CryptoRng for SystemRng {}

/// Result of feeding a request to the [`Provisioner`].
#[derive(Debug)]
pub enum ProvisionStep {
    /// Show this URL as a QR code.
    Url(String),
    /// Linking data delivered by the primary device.
    Envelope(Box<ProvisionData>),
}

/// Validated account data from the primary device.
pub struct ProvisionData {
    pub number: Option<String>,
    pub aci: Aci,
    pub pni: Option<Pni>,
    /// Note: libsignal key types do not implement `Zeroize`.
    pub aci_identity: IdentityKeyPair,
    pub pni_identity: Option<IdentityKeyPair>,
    pub provisioning_code: String,
    pub profile_key: [u8; 32],
    pub master_key: Option<[u8; 32]>,
    pub account_entropy_pool: Option<String>,
    pub read_receipts: bool,
    pub auth_credential_salt: Option<[u8; 16]>,
    pub ephemeral_backup_key: Option<[u8; 32]>,
    pub media_root_backup_key: Option<[u8; 32]>,
    pub user_agent: Option<String>,
}

impl Drop for ProvisionData {
    fn drop(&mut self) {
        self.provisioning_code.zeroize();
        self.profile_key.zeroize();
        self.master_key.zeroize();
        self.account_entropy_pool.zeroize();
        self.ephemeral_backup_key.zeroize();
        self.media_root_backup_key.zeroize();
        self.auth_credential_salt.zeroize();
    }
}

impl fmt::Debug for ProvisionData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const R: &str = "<redacted>";
        f.debug_struct("ProvisionData")
            .field("number", &self.number)
            .field("aci", &self.aci)
            .field("pni", &self.pni)
            .field("aci_identity", &R)
            .field("pni_identity", &self.pni_identity.as_ref().map(|_| R))
            .field("provisioning_code", &R)
            .field("profile_key", &R)
            .field("master_key", &self.master_key.as_ref().map(|_| R))
            .field(
                "account_entropy_pool",
                &self.account_entropy_pool.as_ref().map(|_| R),
            )
            .field("read_receipts", &self.read_receipts)
            .field(
                "auth_credential_salt",
                &self.auth_credential_salt.map(|_| R),
            )
            .field(
                "ephemeral_backup_key",
                &self.ephemeral_backup_key.map(|_| R),
            )
            .field(
                "media_root_backup_key",
                &self.media_root_backup_key.map(|_| R),
            )
            .field("user_agent", &self.user_agent)
            .finish()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    AwaitingAddress,
    AwaitingEnvelope,
    Done,
}

/// Provisioning state machine; one instance per provisioning socket.
pub struct Provisioner {
    keys: RecvProvisionCiphertextState,
    state: State,
    capabilities: &'static str,
}

impl fmt::Debug for Provisioner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provisioner")
            .field("state", &self.state)
            .field("capabilities", &self.capabilities)
            .finish_non_exhaustive()
    }
}

impl Provisioner {
    pub fn new<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        Self {
            keys: RecvProvisionCiphertextState::generate(rng),
            state: State::AwaitingAddress,
            capabilities: CAPABILITIES,
        }
    }

    /// Whether the link URL offers the history transfer (`backup5`).
    #[must_use]
    pub fn with_history(mut self, on: bool) -> Self {
        self.capabilities = if on {
            CAPABILITIES_HISTORY
        } else {
            CAPABILITIES
        };
        self
    }

    /// Handle one server request. Returns the step plus the HTTP status to ack with.
    ///
    /// After an `Err` the state is unchanged, but the caller must abort the
    /// provisioning socket and not retry on it (the session cannot be trusted).
    pub fn on_request(&mut self, event: ChatEvent) -> Result<(ProvisionStep, u16), CoreError> {
        let ChatEvent::Request {
            verb, path, body, ..
        } = event
        else {
            return Err(perr("expected a server request"));
        };
        match (verb.as_str(), path.as_str()) {
            ("PUT", "/v1/address") => {
                if self.state != State::AwaitingAddress {
                    return Err(perr("unexpected provisioning address"));
                }
                let msg = proto::ProvisioningAddress::decode(&body[..])
                    .map_err(|e| perr(format!("bad ProvisioningAddress: {e}")))?;
                let address = msg
                    .address
                    .filter(|a| !a.is_empty())
                    .ok_or_else(|| perr("provisioning address missing"))?;
                self.state = State::AwaitingEnvelope;
                Ok((ProvisionStep::Url(self.link_url(&address)), 200))
            }
            ("PUT", "/v1/message") => {
                match self.state {
                    State::AwaitingAddress => {
                        return Err(perr("provision envelope before address"));
                    }
                    State::Done => return Err(perr("duplicate provision envelope")),
                    State::AwaitingEnvelope => {}
                }
                let data = self.decode_envelope(&body)?;
                self.state = State::Done;
                Ok((ProvisionStep::Envelope(Box::new(data)), 200))
            }
            _ => Err(perr(format!(
                "unexpected provisioning request {verb} {path}"
            ))),
        }
    }

    fn link_url(&self, address: &str) -> String {
        let pub_key = STANDARD.encode(self.keys.public_key());
        format!(
            "sgnl://linkdevice?uuid={}&pub_key={}&capabilities={}",
            form_encode(address),
            form_encode(&pub_key),
            form_encode(self.capabilities),
        )
    }

    fn decode_envelope(&self, envelope: &[u8]) -> Result<ProvisionData, CoreError> {
        let mut plain = self
            .keys
            .decrypt_envelope(envelope)
            .map_err(|e| perr(format!("envelope decryption failed: {e}")))?;
        let decoded = proto::ProvisionMessage::decode(&plain[..]);
        plain.zeroize();
        let mut msg = decoded.map_err(|e| perr(format!("bad ProvisionMessage: {e}")))?;
        let out = build_data(&mut msg);
        // Wipe the secret fields of the intermediate message.
        for v in [
            &mut msg.aci_identity_key_private,
            &mut msg.pni_identity_key_private,
            &mut msg.profile_key,
            &mut msg.master_key,
            &mut msg.ephemeral_backup_key,
            &mut msg.media_root_backup_key,
        ] {
            v.zeroize();
        }
        msg.account_entropy_pool.zeroize();
        msg.provisioning_code.zeroize();
        out
    }
}

fn fixed<const N: usize>(v: &[u8], what: &str) -> Result<[u8; N], CoreError> {
    v.try_into()
        .map_err(|_| perr(format!("{what} must be {N} bytes, got {}", v.len())))
}

fn opt_fixed<const N: usize>(
    v: &Option<Vec<u8>>,
    what: &str,
) -> Result<Option<[u8; N]>, CoreError> {
    v.as_deref().map(|b| fixed(b, what)).transpose()
}

fn parse_aci(binary: &Option<Vec<u8>>, string: &Option<String>) -> Result<Option<Aci>, CoreError> {
    if let Some(b) = binary.as_deref().filter(|b| !b.is_empty()) {
        return Ok(Some(Aci::from_uuid_bytes(fixed(b, "aciBinary")?)));
    }
    string
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(|s| Aci::parse_from_service_id_string(s).ok_or_else(|| perr("invalid aci")))
        .transpose()
}

fn parse_pni(binary: &Option<Vec<u8>>, string: &Option<String>) -> Result<Option<Pni>, CoreError> {
    if let Some(b) = binary.as_deref().filter(|b| !b.is_empty()) {
        return Ok(Some(Pni::from_uuid_bytes(fixed(b, "pniBinary")?)));
    }
    let Some(s) = string.as_deref().filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    // The string form is a bare UUID (some senders add a "PNI:" prefix).
    let bare = s.strip_prefix("PNI:").unwrap_or(s);
    let as_aci = Aci::parse_from_service_id_string(bare).ok_or_else(|| perr("invalid pni"))?;
    let bytes: [u8; 16] = fixed(&as_aci.service_id_binary(), "pni")?;
    Ok(Some(Pni::from_uuid_bytes(bytes)))
}

fn identity_pair(
    public: &Option<Vec<u8>>,
    private: &Option<Vec<u8>>,
    what: &str,
) -> Result<Option<IdentityKeyPair>, CoreError> {
    let (Some(public), Some(private)) = (public.as_deref(), private.as_deref()) else {
        if public.is_some() || private.is_some() {
            return Err(perr(format!("{what} identity key pair is incomplete")));
        }
        return Ok(None);
    };
    let public = PublicKey::deserialize(public)
        .map_err(|e| perr(format!("{what} identity public key invalid: {e}")))?;
    let private = PrivateKey::deserialize(private)
        .map_err(|e| perr(format!("{what} identity private key invalid: {e}")))?;
    let derived = private
        .public_key()
        .map_err(|e| perr(format!("{what} identity private key invalid: {e}")))?;
    if derived != public {
        return Err(perr(format!(
            "{what} identity public key does not match private key"
        )));
    }
    Ok(Some(IdentityKeyPair::new(
        IdentityKey::new(public),
        private,
    )))
}

fn build_data(msg: &mut proto::ProvisionMessage) -> Result<ProvisionData, CoreError> {
    let aci = parse_aci(&msg.aci_binary, &msg.aci)?.ok_or_else(|| perr("aci missing"))?;
    let pni = parse_pni(&msg.pni_binary, &msg.pni)?;
    let aci_identity = identity_pair(
        &msg.aci_identity_key_public,
        &msg.aci_identity_key_private,
        "aci",
    )?
    .ok_or_else(|| perr("aci identity key pair missing"))?;
    let pni_identity = identity_pair(
        &msg.pni_identity_key_public,
        &msg.pni_identity_key_private,
        "pni",
    )?;
    if pni.is_some() != pni_identity.is_some() {
        return Err(perr(
            "pni and pni identity key pair must be present together",
        ));
    }
    // Secrets stay in Zeroizing wrappers until the very end so every early
    // return wipes them.
    let provisioning_code = Zeroizing::new(
        msg.provisioning_code
            .clone()
            .filter(|c| !c.is_empty())
            .ok_or_else(|| perr("provisioning code missing"))?,
    );
    let profile_key = Zeroizing::new(fixed::<32>(
        msg.profile_key.as_deref().unwrap_or_default(),
        "profileKey",
    )?);
    let master_key = Zeroizing::new(opt_fixed::<32>(&msg.master_key, "masterKey")?);
    let account_entropy_pool =
        Zeroizing::new(msg.account_entropy_pool.clone().filter(|s| !s.is_empty()));
    if master_key.is_none() && account_entropy_pool.is_none() {
        return Err(perr("neither masterKey nor accountEntropyPool present"));
    }
    let ephemeral_backup_key = Zeroizing::new(opt_fixed::<32>(
        &msg.ephemeral_backup_key,
        "ephemeralBackupKey",
    )?);
    let media_root_backup_key = Zeroizing::new(opt_fixed::<32>(
        &msg.media_root_backup_key,
        "mediaRootBackupKey",
    )?);
    let auth_credential_salt = opt_fixed(&msg.auth_credential_salt, "authCredentialSalt")?;
    // Infallible from here on.
    let (mut provisioning_code, mut account_entropy_pool) =
        (provisioning_code, account_entropy_pool);
    Ok(ProvisionData {
        number: msg.number.clone().filter(|s| !s.is_empty()),
        aci,
        pni,
        aci_identity,
        pni_identity,
        provisioning_code: std::mem::take(&mut *provisioning_code),
        profile_key: *profile_key,
        master_key: *master_key,
        account_entropy_pool: account_entropy_pool.take(),
        read_receipts: msg.read_receipts.unwrap_or(false),
        auth_credential_salt,
        ephemeral_backup_key: *ephemeral_backup_key,
        media_root_backup_key: *media_root_backup_key,
        user_agent: msg.user_agent.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(path: &str, body: Vec<u8>) -> ChatEvent {
        ChatEvent::Request {
            id: 1,
            verb: "PUT".into(),
            path: path.into(),
            headers: vec![],
            body,
        }
    }

    fn address_body(a: &str) -> Vec<u8> {
        proto::ProvisioningAddress {
            address: Some(a.into()),
        }
        .encode_to_vec()
    }

    const ACI: [u8; 16] = [0x11; 16];
    const PNI: [u8; 16] = [0x22; 16];

    fn message(with_pni: bool) -> proto::ProvisionMessage {
        let mut rng = rand09::rng();
        let aci = IdentityKeyPair::generate(&mut rng);
        let mut m = proto::ProvisionMessage {
            aci_identity_key_public: Some(aci.public_key().serialize().to_vec()),
            aci_identity_key_private: Some(aci.private_key().serialize()),
            aci_binary: Some(ACI.to_vec()),
            number: Some("+4915112345678".into()),
            provisioning_code: Some("code-123".into()),
            user_agent: Some("Signal-Android".into()),
            profile_key: Some(vec![7; 32]),
            read_receipts: Some(true),
            master_key: Some(vec![9; 32]),
            account_entropy_pool: Some("aep".into()),
            auth_credential_salt: Some(vec![5; 16]),
            ..Default::default()
        };
        if with_pni {
            let pni = IdentityKeyPair::generate(&mut rng);
            m.pni_identity_key_public = Some(pni.public_key().serialize().to_vec());
            m.pni_identity_key_private = Some(pni.private_key().serialize());
            m.pni_binary = Some(PNI.to_vec());
        }
        m
    }

    fn ready(msg: &proto::ProvisionMessage) -> (Provisioner, Vec<u8>) {
        let mut rng = rand09::rng();
        let mut p = Provisioner::new(&mut rng);
        p.on_request(req("/v1/address", address_body("addr")))
            .unwrap();
        let env = libsignal_provisioning::encrypt_provision_message(
            &mut rng,
            &p.keys.public_key(),
            &msg.encode_to_vec(),
        )
        .unwrap();
        (p, env)
    }

    #[test]
    fn address_request_yields_link_url() {
        let mut rng = rand09::rng();
        let mut p = Provisioner::new(&mut rng);
        let (step, ack) = p
            .on_request(req("/v1/address", address_body("abc/def+1")))
            .unwrap();
        assert_eq!(ack, 200);
        let ProvisionStep::Url(url) = step else {
            panic!("expected url")
        };
        let expected_key = form_encode(&STANDARD.encode(p.keys.public_key()));
        assert_eq!(
            url,
            format!(
                "sgnl://linkdevice?uuid=abc%2Fdef%2B1&pub_key={expected_key}&capabilities=nopni%2Cnopni2"
            )
        );
    }

    #[test]
    fn history_adds_backup5_capability() {
        let mut rng = rand09::rng();
        for (on, caps) in [
            (true, "nopni%2Cnopni2%2Cbackup5"),
            (false, "nopni%2Cnopni2"),
        ] {
            let mut p = Provisioner::new(&mut rng).with_history(on);
            let (ProvisionStep::Url(url), _) =
                p.on_request(req("/v1/address", address_body("a"))).unwrap()
            else {
                panic!("expected url")
            };
            assert!(url.ends_with(&format!("&capabilities={caps}")), "{url}");
        }
    }

    #[test]
    fn url_matches_urlsearchparams_encoding() {
        // Expected strings produced by Node's URLSearchParams.
        let mut key = [0xfbu8; 33];
        key[0] = 5;
        let b64 = STANDARD.encode(key);
        assert_eq!(b64, "Bfv7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7+/v7");
        assert_eq!(
            form_encode(&b64),
            "Bfv7%2B%2Fv7%2B%2Fv7%2B%2Fv7%2B%2Fv7%2B%2Fv7%2B%2Fv7%2B%2Fv7%2B%2Fv7%2B%2Fv7%2B%2Fv7"
        );
        assert_eq!(
            form_encode("ab c/d+e~f*g-h_i.j"),
            "ab+c%2Fd%2Be%7Ef*g-h_i.j"
        );
        assert_eq!(form_encode("a=b"), "a%3Db");
        assert_eq!(form_encode(CAPABILITIES), "nopni%2Cnopni2");
    }

    #[test]
    fn envelope_decrypts_with_matching_key() {
        let msg = message(true);
        let (mut p, env) = ready(&msg);
        let (step, ack) = p.on_request(req("/v1/message", env.clone())).unwrap();
        assert_eq!(ack, 200);
        let ProvisionStep::Envelope(d) = step else {
            panic!("expected envelope")
        };
        assert_eq!(d.number.as_deref(), Some("+4915112345678"));
        assert_eq!(d.aci, Aci::from_uuid_bytes(ACI));
        assert_eq!(d.pni, Some(Pni::from_uuid_bytes(PNI)));
        assert_eq!(d.profile_key, [7; 32]);
        assert_eq!(d.master_key, Some([9; 32]));
        assert_eq!(d.account_entropy_pool.as_deref(), Some("aep"));
        assert_eq!(d.provisioning_code, "code-123");
        assert!(d.read_receipts);
        assert_eq!(d.auth_credential_salt, Some([5; 16]));
        assert_eq!(d.user_agent.as_deref(), Some("Signal-Android"));
        assert_eq!(
            d.aci_identity.private_key().serialize(),
            msg.aci_identity_key_private.clone().unwrap()
        );
        assert!(d.pni_identity.is_some());
        // A second envelope after completion is an error.
        assert!(p.on_request(req("/v1/message", env)).is_err());
        assert!(p.on_request(req("/v1/address", address_body("x"))).is_err());
    }

    #[test]
    fn envelope_without_pni_is_accepted() {
        let (mut p, env) = ready(&message(false));
        let (step, _) = p.on_request(req("/v1/message", env)).unwrap();
        let ProvisionStep::Envelope(d) = step else {
            panic!()
        };
        assert!(d.pni.is_none() && d.pni_identity.is_none());
    }

    #[test]
    fn aci_string_is_used_when_binary_absent() {
        let mut m = message(false);
        m.aci_binary = None;
        m.aci = Some("11111111-1111-1111-1111-111111111111".into());
        let (mut p, env) = ready(&m);
        let (ProvisionStep::Envelope(d), _) = p.on_request(req("/v1/message", env)).unwrap() else {
            panic!()
        };
        assert_eq!(d.aci, Aci::from_uuid_bytes(ACI));
    }

    #[test]
    fn envelope_before_address_is_error() {
        let mut rng = rand09::rng();
        let mut p = Provisioner::new(&mut rng);
        assert!(p.on_request(req("/v1/message", vec![1, 2, 3])).is_err());
    }

    #[test]
    fn unknown_path_and_non_request_are_errors() {
        let mut rng = rand09::rng();
        let mut p = Provisioner::new(&mut rng);
        assert!(p.on_request(req("/v1/other", vec![])).is_err());
        assert!(p.on_request(ChatEvent::Malformed("x".into())).is_err());
    }

    #[test]
    fn mismatched_identity_key_is_rejected() {
        let mut m = message(false);
        let other = IdentityKeyPair::generate(&mut rand09::rng());
        m.aci_identity_key_public = Some(other.public_key().serialize().to_vec());
        let (mut p, env) = ready(&m);
        assert!(matches!(
            p.on_request(req("/v1/message", env)),
            Err(CoreError::Protocol(_))
        ));
    }

    #[test]
    fn mismatched_pni_identity_key_is_rejected() {
        let mut m = message(true);
        let other = IdentityKeyPair::generate(&mut rand09::rng());
        m.pni_identity_key_public = Some(other.public_key().serialize().to_vec());
        let (mut p, env) = ready(&m);
        assert!(matches!(
            p.on_request(req("/v1/message", env)),
            Err(CoreError::Protocol(_))
        ));
    }

    #[test]
    fn system_rng_fills_bytes() {
        let mut p = Provisioner::new(&mut SystemRng);
        assert!(matches!(
            p.on_request(req("/v1/address", address_body("a"))),
            Ok((ProvisionStep::Url(_), 200))
        ));
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        SystemRng.fill_bytes(&mut a);
        SystemRng.fill_bytes(&mut b);
        assert_ne!(a, b);
    }

    #[test]
    fn invalid_fields_are_rejected() {
        type Mutator = Box<dyn Fn(&mut proto::ProvisionMessage)>;
        let cases: Vec<Mutator> = vec![
            Box::new(|m| m.provisioning_code = Some(String::new())),
            Box::new(|m| m.profile_key = Some(vec![1; 31])),
            Box::new(|m| m.master_key = Some(vec![1; 31])),
            Box::new(|m| {
                m.master_key = None;
                m.account_entropy_pool = None;
            }),
            Box::new(|m| m.pni_binary = Some(PNI.to_vec())),
        ];
        for (i, mutate) in cases.iter().enumerate() {
            let mut m = message(false);
            mutate(&mut m);
            let (mut p, env) = ready(&m);
            assert!(p.on_request(req("/v1/message", env)).is_err(), "case {i}");
        }
    }

    #[test]
    fn debug_does_not_print_secrets() {
        let (mut p, env) = ready(&message(true));
        let (ProvisionStep::Envelope(d), _) = p.on_request(req("/v1/message", env)).unwrap() else {
            panic!()
        };
        let s = format!("{d:?}");
        assert!(s.contains("redacted"));
        for secret in ["code-123", "aep", "[7, 7", "[9, 9", "profile_key: ["] {
            assert!(!s.contains(secret), "leaked {secret}: {s}");
        }
        assert!(!s.contains("PrivateKey"));
    }
}
