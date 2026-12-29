// SPDX-License-Identifier: AGPL-3.0-only

//! Decrypting and decoding the manifest and the records (research §1.2,
//! §1.3, §1.5).
//!
//! [`decode_manifest`] opens a `StorageManifest` with the manifest key of
//! its version and keeps the CONTACT and GROUPV2 identifiers and the first
//! ACCOUNT one. [`decode_items`] opens the records read for those
//! identifiers and keeps what acceptance needs ([`Remote`]) and, of the
//! ACCOUNT record, the pinned list ([`pinned_ids`]) and the typing
//! indicators setting only: the trimmed proto declares no other account
//! field (profile key, payment entropy, e164, other settings), so prost
//! skips them. Plaintexts are `Zeroizing` and dropped right after
//! decoding; a group's master key and the manifest's `recordIkm` are moved
//! into `Zeroizing` buffers and their decoded copies wiped, and every
//! pinned group's master key is wiped once its id is derived.
//!
//! Accepted residual, inside prost: decoding a `bytes` field from a slice
//! (`prost::encoding::bytes::merge`, `copy_to_bytes`) allocates a temporary
//! `Bytes` holding the field, copied into the `Vec` and freed unwiped. So
//! one heap copy each of a group's master key (of a group record or of a
//! pinned group) and of `recordIkm` is left in freed memory per decode;
//! prost offers no hook to wipe it. The same holds for every prost decode
//! in this crate.

use libsignal_core::Aci;
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

use super::keys::{StorageKey, Undecryptable, open};
use super::pinned::MAX_PINNED;
use super::proto;
use super::proto::account_record::pinned_conversation::Identifier as Pin;
use super::proto::manifest_record::identifier::Type;
use super::proto::storage_record::Record;

/// Most identifiers a manifest may list.
pub(crate) const MAX_STORAGE_RECORDS: usize = 50_000;

/// Desktop's reserved service ids (`types/ReservedConversations.std.ts`
/// L6-21): the release-notes chat and the deleted-account placeholder. A
/// contact record naming one is dropped (storageRecordOps.preload.ts
/// L1603-1606).
const RESERVED_ACIS: [uuid::Uuid; 2] = [
    uuid::Uuid::from_u128(0x11111111_1111_4111_8111_111111111111),
    uuid::Uuid::from_u128(0xde1e7ed0_0000_4000_8000_000000000000),
];

/// A decrypted manifest: its version, the storage ids to read (CONTACT and
/// GROUPV2, and the first ACCOUNT one; each once, in manifest order) and
/// its `recordIkm` (none when absent or empty). `Debug` prints the version
/// and the count only.
pub(crate) struct Manifest {
    pub version: u64,
    pub wanted: Vec<(Vec<u8>, Type)>,
    pub record_ikm: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("version", &self.version)
            .field("wanted", &self.wanted.len())
            .finish_non_exhaustive()
    }
}

/// Why a manifest is not used. Carries nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ManifestError {
    /// It does not open with the key of its version (the phone may have
    /// rotated the account keys).
    Undecryptable,
    /// Not newer than the local version (storage.preload.ts L2940-2953).
    Stale,
    /// Its plaintext does not decode, names another version than the
    /// answer, or lists more than [`MAX_STORAGE_RECORDS`] identifiers.
    Malformed,
}

/// Decrypt and decode `m` (see the module docs). Rejected as
/// [`ManifestError::Stale`] when its version is not above `local`, except
/// both 0 (Desktop's `versionMismatch`, storage.preload.ts L2940-2953).
pub(crate) fn decode_manifest(
    key: &StorageKey,
    m: &proto::StorageManifest,
    local: u64,
) -> Result<Manifest, ManifestError> {
    if m.version <= local && (m.version != 0 || local != 0) {
        return Err(ManifestError::Stale);
    }
    let plain =
        open(&key.manifest_key(m.version), &m.value).map_err(|_| ManifestError::Undecryptable)?;
    let mut record =
        proto::ManifestRecord::decode(&plain[..]).map_err(|_| ManifestError::Malformed)?;
    drop(plain);
    let record_ikm = Zeroizing::new(std::mem::take(&mut record.record_ikm));
    if record.version != m.version || record.identifiers.len() > MAX_STORAGE_RECORDS {
        return Err(ManifestError::Malformed);
    }
    let mut seen = BTreeSet::new();
    let mut wanted = Vec::new();
    let mut account = false;
    for id in record.identifiers {
        // An unknown type number reads as UNKNOWN (skipped).
        let ty = Type::try_from(id.r#type).unwrap_or(Type::Unknown);
        let read = match ty {
            Type::Contact | Type::Groupv2 => true,
            // A manifest has one; any later one is left out.
            Type::Account => !account,
            _ => false,
        };
        if read && !id.raw.is_empty() && seen.insert(id.raw.clone()) {
            account |= ty == Type::Account;
            wanted.push((id.raw, ty));
        }
    }
    Ok(Manifest {
        version: m.version,
        wanted,
        record_ikm: (!record_ikm.is_empty()).then_some(record_ikm),
    })
}

/// Why a batch of records is not used ([`decode_items`]). Carries nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ItemsError {
    /// An item without key or value, or that does not open: the keys may
    /// have changed.
    Undecryptable,
    /// An item that opens but was not asked for.
    Unrequested,
}

impl From<Undecryptable> for ItemsError {
    fn from(_: Undecryptable) -> Self {
        Self::Undecryptable
    }
}

/// What [`decode_items`] keeps of a batch: the records acceptance takes
/// and, when the batch held the ACCOUNT record and it decoded, its pinned
/// list (possibly empty) and its `typingIndicators` (absent: `false`, the
/// proto3 default) and its storage id. `typing` and `account_id` are
/// `Some` exactly when `pinned` is. `Debug` prints counts and the flag
/// only.
pub(crate) struct Decoded {
    pub remotes: Vec<Remote>,
    pub pinned: Option<Vec<String>>,
    pub typing: Option<bool>,
    pub account_id: Option<Vec<u8>>,
}

impl fmt::Debug for Decoded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decoded")
            .field("remotes", &self.remotes.len())
            .field("pinned", &self.pinned.as_ref().map(Vec::len))
            .field("typing_indicators", &self.typing)
            .field("account_id", &self.account_id.is_some())
            .finish()
    }
}

/// What acceptance takes from one record (research §1.5-§1.6). `Debug`
/// prints the flags only: no ACI, no master key.
pub(crate) enum Remote {
    Contact {
        aci: Aci,
        blocked: bool,
        whitelisted: bool,
        hidden: bool,
        /// `blockedAtTimestamp`; 0 (unknown) is `None`.
        blocked_at: Option<u64>,
    },
    Group {
        master_key: Zeroizing<[u8; 32]>,
        blocked: bool,
        whitelisted: bool,
        /// `blockedAtTimestamp`; 0 (unknown) is `None`.
        blocked_at: Option<u64>,
    },
}

impl fmt::Debug for Remote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contact {
                blocked,
                whitelisted,
                hidden,
                blocked_at,
                ..
            } => f
                .debug_struct("Contact")
                .field("blocked", blocked)
                .field("whitelisted", whitelisted)
                .field("hidden", hidden)
                .field("blocked_at", blocked_at)
                .finish_non_exhaustive(),
            Self::Group {
                blocked,
                whitelisted,
                blocked_at,
                ..
            } => f
                .debug_struct("Group")
                .field("blocked", blocked)
                .field("whitelisted", whitelisted)
                .field("blocked_at", blocked_at)
                .finish_non_exhaustive(),
        }
    }
}

/// Desktop's `isValidUuid` (util/isValidUuid.std.ts L4-19), which
/// `isAciString` is (util/isAciString.std.ts L7-9): the zero UUID, or
/// version 4 or 7 with variant 8-b (RFC 4122).
pub(super) fn is_valid_uuid(u: uuid::Uuid) -> bool {
    let b = u.as_bytes();
    u.is_nil() || (matches!(b[6] >> 4, 4 | 7) && (0x8..=0xb).contains(&(b[8] >> 4)))
}

/// The ACI of a contact record: `aciBinary` when not empty (16 bytes, else
/// none), else the `aci` string (a hyphenated UUID without prefix, any
/// case) (`fromAciUuidBytesOrString`, util/ServiceId.node.ts L93-105); in
/// both cases only a UUID Desktop's `isAciString` accepts
/// (storageRecordOps.preload.ts L1592-1594).
fn contact_aci(c: &proto::ContactRecord) -> Option<Aci> {
    aci_from(&c.aci_binary, &c.aci)
}

/// [`contact_aci`]'s rule for a `binary` and a `string` spelling: a
/// non-empty `binary` must be 16 bytes, else `string`; then
/// [`is_valid_uuid`]. Also the pin write's rule
/// ([`super::write::entry_id`]).
pub(super) fn aci_from(binary: &[u8], string: &str) -> Option<Aci> {
    let aci = if !binary.is_empty() {
        let bytes: [u8; 16] = binary.try_into().ok()?;
        Aci::from_uuid_bytes(bytes)
    } else if string.is_empty() {
        return None;
    } else {
        Aci::parse_from_service_id_string(string)?
    };
    is_valid_uuid(aci.into()).then_some(aci)
}

/// One of [`RESERVED_ACIS`].
pub(super) fn is_reserved(aci: Aci) -> bool {
    RESERVED_ACIS.contains(&uuid::Uuid::from(aci))
}

/// The conversation ids `account` pins, in its order (Desktop's
/// `mergeAccountRecord`, storageRecordOps.preload.ts L2025-2136):
/// - a contact by its ACI, `serviceIdBinary` preferred over `serviceId`,
///   only one [`is_valid_uuid`] accepts and not a reserved one. Our own
///   ACI is kept: it pins Note to Self;
/// - a group by its 32-byte `groupMasterKey`, as
///   [`crate::receive::group_conversation_id`];
/// - each id once, the first occurrence counting, and at most
///   [`MAX_PINNED`] (the rest are ignored).
///
/// Skipped: an e164-only contact (the e164 is not declared, so never
/// decoded), a PNI, `legacyGroupId` and `releaseNotes` (not declared), a
/// key of another length, an empty identifier. No store is read: a chat
/// nobody knows is kept.
///
/// Every `groupMasterKey` in `account` is zeroized, also the ones skipped
/// or past the bound.
pub(crate) fn pinned_ids(account: &mut proto::AccountRecord) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for pin in &mut account.pinned_conversations {
        let full = out.len() >= MAX_PINNED;
        let id = match &mut pin.identifier {
            Some(Pin::Contact(c)) if !full => aci_from(&c.service_id_binary, &c.service_id)
                .filter(|aci| !is_reserved(*aci))
                .map(|aci| aci.service_id_string()),
            Some(Pin::GroupMasterKey(k)) => {
                let id = (!full && k.len() == 32).then(|| {
                    let mut master = Zeroizing::new([0u8; 32]);
                    master.copy_from_slice(k);
                    crate::receive::group_conversation_id(&master)
                });
                k.zeroize();
                id
            }
            _ => None,
        };
        if let Some(id) = id
            && seen.insert(id.clone())
        {
            out.push(id);
        }
    }
    out
}

/// Wipe every pinned group's master key of an ACCOUNT record not read.
pub(super) fn wipe_pinned_keys(account: &mut proto::AccountRecord) {
    for pin in &mut account.pinned_conversations {
        if let Some(Pin::GroupMasterKey(k)) = &mut pin.identifier {
            k.zeroize();
        }
    }
}

/// Decrypt and decode the records `items` read for `requested` storage ids
/// of `manifest`, as `our_aci`.
///
/// The whole batch fails, in Desktop's order (storage.preload.ts
/// L2481-2525):
/// - [`ItemsError::Undecryptable`] when an item has no key or no value, or
///   does not open with its item key (Desktop's `CannotDecryptError`,
///   which asks the phone for keys);
/// - then [`ItemsError::Unrequested`] when it opens but its key was not
///   requested (Desktop throws a plain `Error`: the sync fails, no keys
///   are asked for).
///
/// Skipped, the rest kept:
/// - a record whose plaintext does not decode (DIFFERS: Desktop fails the
///   sync; an authenticated record we cannot parse would fail every sync);
/// - a record of another kind than its manifest identifier, or of a kind
///   not read (only CONTACT, GROUPV2 and ACCOUNT);
/// - a contact without a valid ACI, with ours or a reserved one
///   (storageRecordOps.preload.ts L1588-1606; a PNI-only contact has no
///   ACI and is skipped: blocks are by ACI, ruling R10);
/// - a group whose master key is not 32 bytes (storageRecordOps.preload.ts
///   L1442-1444).
///
/// Of the ACCOUNT record only the pinned list ([`pinned_ids`]) and
/// `typingIndicators` are kept; one that does not decode leaves
/// [`Decoded::pinned`] and [`Decoded::typing`] `None`.
pub(crate) fn decode_items(
    key: &StorageKey,
    manifest: &Manifest,
    requested: &[Vec<u8>],
    items: Vec<proto::StorageItem>,
    our_aci: Aci,
) -> Result<Decoded, ItemsError> {
    let kinds: BTreeMap<&[u8], Type> = manifest
        .wanted
        .iter()
        .map(|(raw, ty)| (raw.as_slice(), *ty))
        .collect();
    let requested: BTreeSet<&[u8]> = requested.iter().map(Vec::as_slice).collect();
    let ikm = manifest.record_ikm.as_ref().map(|v| v.as_slice());
    let mut out = Vec::new();
    let mut pinned = None;
    let mut typing = None;
    let mut account_id = None;
    for item in items {
        if item.key.is_empty() || item.value.is_empty() {
            return Err(ItemsError::Undecryptable);
        }
        let plain = open(&key.item_key(&item.key, ikm), &item.value)?;
        if !requested.contains(&item.key[..]) {
            return Err(ItemsError::Unrequested);
        }
        let decoded = proto::StorageRecord::decode(&plain[..]);
        drop(plain);
        let Ok(record) = decoded else { continue };
        let kind = kinds.get(&item.key[..]).copied();
        match (record.record, kind) {
            (Some(Record::Contact(c)), Some(Type::Contact)) => {
                let Some(aci) = contact_aci(&c) else { continue };
                if aci == our_aci || is_reserved(aci) {
                    continue;
                }
                out.push(Remote::Contact {
                    aci,
                    blocked: c.blocked,
                    whitelisted: c.whitelisted,
                    hidden: c.hidden,
                    blocked_at: (c.blocked_at_timestamp != 0).then_some(c.blocked_at_timestamp),
                });
            }
            (Some(Record::GroupV2(mut g)), Some(Type::Groupv2)) => {
                let master: Option<[u8; 32]> = g.master_key.as_slice().try_into().ok();
                g.master_key.zeroize();
                let Some(mut master) = master else { continue };
                let master_key = Zeroizing::new(master);
                master.zeroize();
                out.push(Remote::Group {
                    master_key,
                    blocked: g.blocked,
                    whitelisted: g.whitelisted,
                    blocked_at: (g.blocked_at_timestamp != 0).then_some(g.blocked_at_timestamp),
                });
            }
            (Some(Record::GroupV2(mut g)), _) => g.master_key.zeroize(),
            (Some(Record::Account(mut a)), Some(Type::Account)) if pinned.is_none() => {
                pinned = Some(pinned_ids(&mut a));
                typing = Some(a.typing_indicators);
                account_id = Some(item.key.clone());
            }
            (Some(Record::Account(mut a)), _) => wipe_pinned_keys(&mut a),
            _ => {}
        }
    }
    Ok(Decoded {
        remotes: out,
        pinned,
        typing,
        account_id,
    })
}
