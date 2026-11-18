//! Application messages and the QR pair offer.

use crate::ProtoError;
use alloc_prelude::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

mod alloc_prelude {
    extern crate alloc;
    pub use alloc::{string::String, vec::Vec};
}

/// Prefix of the QR payload.
pub const QR_PREFIX: &str = "signal-web-pair:v1:";
/// Maximum relay URL length in bytes.
pub const MAX_RELAY_URL: usize = 512;

/// What the browser shows as a QR code and the vault scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairOffer {
    pub relay_url: String,
    pub mailbox_id: [u8; 16],
    pub browser_eph_pub: [u8; 32],
}

impl PairOffer {
    /// Validate and encode as `signal-web-pair:v1:<base64url(postcard)>`.
    pub fn to_qr(&self) -> Result<String, ProtoError> {
        validate_relay_url(&self.relay_url)?;
        let bytes = postcard::to_allocvec(self).map_err(|_| ProtoError::Malformed)?;
        let mut s = String::from(QR_PREFIX);
        s.push_str(&URL_SAFE_NO_PAD.encode(bytes));
        Ok(s)
    }

    /// Parse and validate a scanned QR payload.
    pub fn from_qr(s: &str) -> Result<Self, ProtoError> {
        let b64 = s.strip_prefix(QR_PREFIX).ok_or(ProtoError::BadQrPrefix)?;
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|_| ProtoError::BadQrEncoding)?;
        let offer: PairOffer = postcard::from_bytes(&bytes).map_err(|_| ProtoError::Malformed)?;
        validate_relay_url(&offer.relay_url)?;
        Ok(offer)
    }
}

/// https/wss anywhere; http/ws only for loopback hosts. At most 512 bytes.
pub fn validate_relay_url(url: &str) -> Result<(), ProtoError> {
    if url.len() > MAX_RELAY_URL {
        return Err(ProtoError::BadRelayUrl("too long"));
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or(ProtoError::BadRelayUrl("missing scheme"))?;
    let secure = match scheme {
        "https" | "wss" => true,
        "http" | "ws" => false,
        _ => return Err(ProtoError::BadRelayUrl("unsupported scheme")),
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') || authority.bytes().any(|b| b <= b' ') {
        return Err(ProtoError::BadRelayUrl("bad authority"));
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        let (h, tail) = v6
            .split_once(']')
            .ok_or(ProtoError::BadRelayUrl("bad authority"))?;
        if !(tail.is_empty() || tail.starts_with(':')) {
            return Err(ProtoError::BadRelayUrl("bad authority"));
        }
        h
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err(ProtoError::BadRelayUrl("empty host"));
    }
    if !secure && !is_loopback(host) {
        return Err(ProtoError::BadRelayUrl(
            "insecure scheme for non-loopback host",
        ));
    }
    Ok(())
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

/// Error codes carried by `ResponseBody::Error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    NotApproved,
    Conflict,
    Storage,
    TooLarge,
    BadRequest,
    Locked,
    Internal,
}

/// Browser to vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    pub id: u64,
    pub body: RequestBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestBody {
    OpenSession { device_name: String },
    Get { key: Vec<u8> },
    Put { key: Vec<u8>, value: Vec<u8> },
    PutIfAbsent { key: Vec<u8>, value: Vec<u8> },
    Delete { key: Vec<u8> },
    ScanPrefix { prefix: Vec<u8> },
    Commit,
    Clear,
    Close,
}

/// Vault to browser, answering the request with the same `id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    pub body: ResponseBody,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResponseBody {
    Ok,
    Value(Option<Vec<u8>>),
    Bool(bool),
    Entries(Vec<(Vec<u8>, Vec<u8>)>),
    Committed { seq: u64 },
    Approved,
    Denied,
    Error { code: ErrorCode, msg: String },
}

/// Unsolicited vault to browser messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Notice {
    SessionTerminated { reason: String },
    Locked,
}

/// Top-level frame content, vault to browser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VaultMessage {
    Response(Response),
    Notice(Notice),
}

macro_rules! codec {
    ($t:ty) => {
        impl $t {
            pub fn encode(&self) -> Vec<u8> {
                postcard::to_allocvec(self).expect("postcard encoding to Vec cannot fail")
            }
            pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
                postcard::from_bytes(bytes).map_err(|_| ProtoError::Malformed)
            }
        }
    };
}
codec!(Request);
codec!(Response);
codec!(Notice);
codec!(VaultMessage);

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(url: &str) -> PairOffer {
        PairOffer {
            relay_url: url.into(),
            mailbox_id: [7; 16],
            browser_eph_pub: [9; 32],
        }
    }

    #[test]
    fn qr_roundtrip_and_rejects_bad_prefix() {
        let o = offer("wss://relay.example/mailbox");
        let qr = o.to_qr().unwrap();
        assert!(qr.starts_with("signal-web-pair:v1:"));
        assert_eq!(PairOffer::from_qr(&qr).unwrap(), o);
        let bad = qr.replacen("v1", "v2", 1);
        assert_eq!(PairOffer::from_qr(&bad), Err(ProtoError::BadQrPrefix));
        assert_eq!(PairOffer::from_qr("hello"), Err(ProtoError::BadQrPrefix));
        assert_eq!(
            PairOffer::from_qr("signal-web-pair:v1:!!!"),
            Err(ProtoError::BadQrEncoding)
        );
        assert_eq!(
            PairOffer::from_qr("signal-web-pair:v1:AAAA"),
            Err(ProtoError::Malformed)
        );
    }

    #[test]
    fn relay_url_validation() {
        for ok in [
            "https://r.example",
            "wss://r.example:8443/x",
            "ws://localhost:8080",
            "http://127.0.0.1:3000",
            "ws://[::1]:3000",
        ] {
            assert!(validate_relay_url(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://r.example",
            "ws://192.168.1.2",
            "ftp://r.example",
            "r.example",
            "https://",
            "https://user@r.example",
            "http://localhost.evil.example",
        ] {
            assert!(validate_relay_url(bad).is_err(), "{bad}");
        }
        let long = alloc_prelude::String::from("https://") + &"a".repeat(MAX_RELAY_URL);
        assert!(validate_relay_url(&long).is_err());
        assert!(offer("http://r.example").to_qr().is_err());
        // a tampered url inside a well-formed payload is rejected on parse
        let raw = postcard::to_allocvec(&offer("http://r.example")).unwrap();
        let qr = alloc_prelude::String::from(QR_PREFIX) + &URL_SAFE_NO_PAD.encode(raw);
        assert!(PairOffer::from_qr(&qr).is_err());
    }

    #[test]
    fn messages_roundtrip() {
        let reqs = [
            RequestBody::OpenSession {
                device_name: "Firefox".into(),
            },
            RequestBody::Get { key: vec![1] },
            RequestBody::Put {
                key: vec![1],
                value: vec![2, 3],
            },
            RequestBody::PutIfAbsent {
                key: vec![],
                value: vec![],
            },
            RequestBody::Delete { key: vec![4] },
            RequestBody::ScanPrefix { prefix: vec![5] },
            RequestBody::Commit,
            RequestBody::Clear,
            RequestBody::Close,
        ];
        for (i, body) in reqs.into_iter().enumerate() {
            let r = Request {
                id: i as u64 * 1_000_000_007,
                body,
            };
            assert_eq!(Request::decode(&r.encode()).unwrap(), r);
        }
        let resps = [
            ResponseBody::Ok,
            ResponseBody::Value(None),
            ResponseBody::Value(Some(vec![1, 2])),
            ResponseBody::Bool(true),
            ResponseBody::Entries(vec![(vec![1], vec![2]), (vec![], vec![])]),
            ResponseBody::Committed { seq: u64::MAX },
            ResponseBody::Approved,
            ResponseBody::Denied,
            ResponseBody::Error {
                code: ErrorCode::Conflict,
                msg: "x".into(),
            },
        ];
        for (i, body) in resps.into_iter().enumerate() {
            let r = Response { id: i as u64, body };
            assert_eq!(Response::decode(&r.encode()).unwrap(), r);
            let m = VaultMessage::Response(r);
            assert_eq!(VaultMessage::decode(&m.encode()).unwrap(), m);
        }
        for n in [
            Notice::Locked,
            Notice::SessionTerminated {
                reason: "replaced".into(),
            },
        ] {
            assert_eq!(Notice::decode(&n.encode()).unwrap(), n);
            let m = VaultMessage::Notice(n);
            assert_eq!(VaultMessage::decode(&m.encode()).unwrap(), m);
        }
        assert!(Request::decode(&[0xff, 0xff]).is_err());
    }
}
