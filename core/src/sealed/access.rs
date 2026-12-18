// SPDX-License-Identifier: AGPL-3.0-only

//! Access keys and the credential of an unauthenticated request.
//!
//! A contact's access key is `ProfileKey::derive_access_key` of their
//! 32-byte profile key (16 bytes; signal-facts §2.6.9). A sealed send to
//! them carries it base64 in `Unidentified-Access-Key`; a group send carries
//! a group send token in `Group-Send-Token` instead (never both).
//!
//! Key material is wiped on drop and never shown: [`UnauthAccess`]'s
//! `Debug` names only the variant, and its header value is a
//! [`Zeroizing`] string.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};
use zkgroup::profiles::ProfileKey;

/// Length of an access key (zkgroup `ACCESS_KEY_LEN`).
pub(crate) const ACCESS_KEY_LEN: usize = 16;

/// The access key of `profile_key` (zkgroup
/// `ProfileKey::create(key).derive_access_key()`). The zkgroup copy of the
/// profile key (a `Copy` type without zeroize) is wiped before returning.
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) fn access_key(profile_key: &[u8; 32]) -> Zeroizing<[u8; ACCESS_KEY_LEN]> {
    // `create` takes the bytes by value: that temporary copy may remain on
    // the stack, which zkgroup's API makes unavoidable. The struct's copy
    // is wiped below.
    let mut pk = ProfileKey::create(*profile_key);
    let key = Zeroizing::new(pk.derive_access_key());
    pk.bytes.zeroize();
    key
}

/// The credential of an unauthenticated request: a contact's access key
/// (1:1) or a serialized group send token (`GroupSendFullToken`; groups).
#[cfg_attr(not(test), expect(dead_code))]
pub(crate) enum UnauthAccess {
    AccessKey(Zeroizing<[u8; ACCESS_KEY_LEN]>),
    GroupSendToken(Zeroizing<Vec<u8>>),
}

#[cfg_attr(not(test), expect(dead_code))]
impl UnauthAccess {
    /// The request header: `("Unidentified-Access-Key", base64)` or
    /// `("Group-Send-Token", base64)` (standard alphabet, padded).
    pub(crate) fn header(&self) -> (String, Zeroizing<String>) {
        let (name, bytes): (&str, &[u8]) = match self {
            Self::AccessKey(k) => ("Unidentified-Access-Key", &k[..]),
            Self::GroupSendToken(t) => ("Group-Send-Token", &t[..]),
        };
        // Sized up front so the encoder never reallocates (a reallocation
        // would leave an unwiped copy behind).
        let mut value = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(3) * 4));
        STANDARD.encode_string(bytes, &mut value);
        (name.to_owned(), value)
    }
}

/// Only the variant shows, never the key or token.
impl fmt::Debug for UnauthAccess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AccessKey(_) => f.write_str("UnauthAccess::AccessKey(<redacted>)"),
            Self::GroupSendToken(_) => f.write_str("UnauthAccess::GroupSendToken(<redacted>)"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// zkgroup's own known-answer vector (`profile_key.rs` `access_key_kat`).
    const KAT_PROFILE_KEY: [u8; 32] = [
        0xb9, 0x50, 0x42, 0xa2, 0xc2, 0xd9, 0xe5, 0xb3, 0xbb, 0x09, 0x30, 0x0e, 0xe4, 0x08, 0xa1,
        0x72, 0xfa, 0xcd, 0x96, 0xe9, 0x1b, 0x50, 0x4e, 0x04, 0x3a, 0x5a, 0x02, 0x3d, 0xc4, 0xcf,
        0xf3, 0x59,
    ];
    const KAT_ACCESS_KEY: [u8; 16] = [
        0x24, 0xfb, 0x96, 0xd4, 0xa5, 0xe3, 0x33, 0xe9, 0xd4, 0x45, 0x12, 0x05, 0xb9, 0xe2, 0xfa,
        0xed,
    ];

    #[test]
    fn access_key_matches_zkgroup_vector() {
        assert_eq!(*access_key(&KAT_PROFILE_KEY), KAT_ACCESS_KEY);
        let other = [0x42u8; 32];
        assert_eq!(
            *access_key(&other),
            ProfileKey::create(other).derive_access_key()
        );
    }

    #[test]
    fn header_names_and_base64() {
        let (name, value) = UnauthAccess::AccessKey(Zeroizing::new(KAT_ACCESS_KEY)).header();
        assert_eq!(name, "Unidentified-Access-Key");
        assert_eq!(*value, STANDARD.encode(KAT_ACCESS_KEY));
        assert_eq!(value.len(), 24, "16 bytes, padded");
        assert!(value.ends_with("=="));

        let token = vec![0xfbu8, 0xff, 0x00, 0x01, 0x02];
        let (name, value) = UnauthAccess::GroupSendToken(Zeroizing::new(token.clone())).header();
        assert_eq!(name, "Group-Send-Token");
        assert_eq!(*value, STANDARD.encode(&token));
        assert_eq!(*value, "+/8AAQI=", "standard alphabet, padded");

        let (_, empty) = UnauthAccess::GroupSendToken(Zeroizing::new(vec![])).header();
        assert_eq!(*empty, "");
    }

    #[test]
    fn debug_redacted() {
        let key = UnauthAccess::AccessKey(Zeroizing::new(KAT_ACCESS_KEY));
        let token = UnauthAccess::GroupSendToken(Zeroizing::new(vec![0xab; 40]));
        for (access, variant) in [(&key, "AccessKey"), (&token, "GroupSendToken")] {
            let (_, b64) = access.header();
            for shown in [format!("{access:?}"), format!("{access:#?}")] {
                assert!(shown.contains(variant), "{shown}");
                assert!(shown.contains("<redacted>"), "{shown}");
                assert!(!shown.contains(b64.as_str()), "no base64 value");
                for hex in ["24", "fb", "ab", "36"] {
                    assert!(!shown.to_lowercase().contains(hex), "no bytes: {shown}");
                }
                assert!(!shown.contains('['), "no byte list: {shown}");
            }
        }
    }
}
