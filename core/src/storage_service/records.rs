// SPDX-License-Identifier: AGPL-3.0-only

//! Decrypting and decoding the manifest and the records (research §1.2,
//! §1.3, §1.5).
//!
//! [`decode_manifest`] opens a `StorageManifest` with the manifest key of
//! its version and keeps the CONTACT and GROUPV2 identifiers only (ACCOUNT
//! records hold the profile key and payment entropy and are never read).
//! [`decode_items`] opens the records read for those identifiers and keeps
//! what acceptance needs ([`Remote`]). Plaintexts are `Zeroizing` and
//! dropped right after decoding; a group's master key is moved into a
//! `Zeroizing` array and its decoded copy wiped.

use libsignal_core::Aci;
use prost::Message;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

use super::keys::{StorageKey, Undecryptable, open};
use super::proto;
use super::proto::manifest_record::identifier::Type;
use super::proto::storage_record::Record;

/// Most identifiers a manifest may list.
pub(crate) const MAX_STORAGE_RECORDS: usize = 50_000;

/// Desktop's reserved service ids (`types/ReservedConversations.std.ts`
/// L6-21): the release-notes chat and the deleted-account placeholder. A
/// contact record naming one is dropped (storageRecordOps.preload.ts
/// L1603-1606).
const RESERVED_ACIS: [&str; 2] = [
    "11111111-1111-4111-8111-111111111111",
    "de1e7ed0-0000-4000-8000-000000000000",
];

/// A decrypted manifest: its version, the storage ids to read (CONTACT and
/// GROUPV2 only, each once, in manifest order) and its `recordIkm` (none
/// when absent or empty). `Debug` prints the version and the count only.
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
    for id in record.identifiers {
        // An unknown type number reads as UNKNOWN (skipped).
        let ty = Type::try_from(id.r#type).unwrap_or(Type::Unknown);
        if matches!(ty, Type::Contact | Type::Groupv2)
            && !id.raw.is_empty()
            && seen.insert(id.raw.clone())
        {
            wanted.push((id.raw, ty));
        }
    }
    Ok(Manifest {
        version: m.version,
        wanted,
        record_ikm: (!record_ikm.is_empty()).then_some(record_ikm),
    })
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

/// The ACI of a contact record: `aciBinary` when not empty (16 bytes, else
/// none), else the `aci` string (a hyphenated UUID without prefix)
/// (`fromAciUuidBytesOrString`, util/ServiceId.node.ts L93-105).
fn contact_aci(c: &proto::ContactRecord) -> Option<Aci> {
    if !c.aci_binary.is_empty() {
        let bytes: [u8; 16] = c.aci_binary.as_slice().try_into().ok()?;
        return Some(Aci::from_uuid_bytes(bytes));
    }
    if c.aci.is_empty() {
        return None;
    }
    Aci::parse_from_service_id_string(&c.aci)
}

fn is_reserved(aci: Aci) -> bool {
    let u = uuid::Uuid::from(aci);
    RESERVED_ACIS
        .iter()
        .any(|r| uuid::Uuid::try_parse(r).is_ok_and(|r| r == u))
}

/// Decrypt and decode the records `items` read for `requested` storage ids
/// of `manifest`, as `our_aci`.
///
/// The whole batch is [`Undecryptable`] when an item has no key or no
/// value, names a key that was not requested, or does not open with its
/// item key (storage.preload.ts L2481-2525). Skipped, the rest kept:
/// - a record whose plaintext does not decode (DIFFERS: Desktop fails the
///   sync; an authenticated record we cannot parse would fail every sync);
/// - a record of another kind than its manifest identifier, or of a kind
///   not read (only CONTACT and GROUPV2);
/// - a contact without a valid ACI, with ours or a reserved one
///   (storageRecordOps.preload.ts L1588-1606; a PNI-only contact has no
///   ACI and is skipped: blocks are by ACI, ruling R10);
/// - a group whose master key is not 32 bytes (storageRecordOps.preload.ts
///   L1442-1444).
pub(crate) fn decode_items(
    key: &StorageKey,
    manifest: &Manifest,
    requested: &[Vec<u8>],
    items: Vec<proto::StorageItem>,
    our_aci: Aci,
) -> Result<Vec<Remote>, Undecryptable> {
    let kinds: BTreeMap<&[u8], Type> = manifest
        .wanted
        .iter()
        .map(|(raw, ty)| (raw.as_slice(), *ty))
        .collect();
    let requested: BTreeSet<&[u8]> = requested.iter().map(Vec::as_slice).collect();
    let ikm = manifest.record_ikm.as_ref().map(|v| v.as_slice());
    let mut out = Vec::new();
    for item in items {
        if item.key.is_empty() || item.value.is_empty() || !requested.contains(&item.key[..]) {
            return Err(Undecryptable);
        }
        let plain = open(&key.item_key(&item.key, ikm), &item.value)?;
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
            _ => {}
        }
    }
    Ok(out)
}
