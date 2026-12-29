// SPDX-License-Identifier: AGPL-3.0-only

//! The one write to the storage service: the pin list (signal-facts §7.9).
//!
//! A pin or unpin changes only `AccountRecord.pinnedConversations` (14) of
//! the ACCOUNT record. The record and the manifest are never decoded and
//! re-encoded: [`rewrite_pins`] and [`rewrite_manifest`] work on their wire
//! bytes ([`super::wire`]), so every field the trimmed proto does not
//! declare (the profile key, names, settings, e164-only, PNI,
//! `legacyGroupId` and `releaseNotes` pins, unknown fields) is copied byte
//! for byte and in its order. A record or manifest they cannot read exactly
//! is refused ([`WriteError::Malformed`]), never "fixed" by re-encoding.
//!
//! [`prepare_write`] then seals the new record under a new random storage id
//! (Desktop: a changed record goes under a new key and the old key is
//! deleted, storage.preload.ts L262-285) with the item key the read path
//! derives, seals the manifest at v+1 with its key, and encodes one
//! `WriteOperation`: one `insertItem`, one `deleteKey`, `clearAll` false.
//! No master key, storage key or `recordIkm` is created or changed.
//!
//! Every plaintext and the encoded request are `Zeroizing`; every decoded
//! `groupMasterKey` is wiped; every type that holds an id or a key has a
//! redacted `Debug`, and [`WriteError`] carries nothing. The prost `Bytes`
//! residual of [`super::records`] applies to each decoded pin entry.

use libsignal_core::Aci;
use prost::Message;
use std::collections::BTreeSet;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

use super::keys::{StorageKey, open, seal};
use super::pinned::MAX_PINNED;
use super::proto;
use super::proto::account_record::PinnedConversation;
use super::proto::account_record::pinned_conversation::Identifier as Pin;
use super::proto::manifest_record::identifier::Type;
use super::records::{MAX_STORAGE_RECORDS, ManifestError, aci_from, is_reserved, is_valid_uuid};
use super::wire::{self, Field, WireError};

/// Most chats one may pin: Desktop's `getPinnedConversationLimit` default
/// (`ts/util/Conversation.preload.ts` L45-48). DIFFERS: signal-web reads
/// no remote config, so `global.pinnedChatLimit` is not read.
pub(crate) const PIN_LIMIT: usize = 4;

/// `StorageRecord.account` (SignalStorage.proto L78).
const RECORD_ACCOUNT: u32 = 4;
/// `AccountRecord.pinnedConversations` (L286).
const ACCOUNT_PINS: u32 = 14;
/// `PinnedConversation.contact` and `.groupMasterKey` (L212-227).
const PIN_CONTACT: u32 = 1;
const PIN_GROUP: u32 = 4;
/// `PinnedConversation.Contact.serviceIdBinary`.
const CONTACT_BINARY: u32 = 3;
/// `ManifestRecord.version`, `.identifiers`, `.sourceDevice` (L45-71).
const MANIFEST_VERSION: u32 = 1;
const MANIFEST_IDENTIFIERS: u32 = 2;
const MANIFEST_SOURCE_DEVICE: u32 = 3;
/// `ManifestRecord.Identifier.raw` and `.type`.
const IDENT_RAW: u32 = 1;
const IDENT_TYPE: u32 = 2;
const WIRE_VARINT: u8 = 0;
const WIRE_LEN: u8 = 2;
/// A storage id: 16 random bytes (Desktop `generateStorageID`,
/// storage.preload.ts L207-209).
const STORAGE_ID_LEN: usize = 16;

/// Why nothing is written. Carries nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteError {
    /// The record or manifest is not read exactly (its wire, the fields the
    /// write needs, or a version that would overflow).
    Malformed,
    /// No ACCOUNT record to change: the manifest has no ACCOUNT identifier
    /// (or not the one given).
    NoAccount,
}

impl From<WireError> for WriteError {
    fn from(_: WireError) -> Self {
        Self::Malformed
    }
}

/// A chat to pin. `Debug` prints the variant only.
pub(crate) enum PinTarget {
    Contact(Aci),
    Group(Zeroizing<[u8; 32]>),
}

impl fmt::Debug for PinTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Contact(_) => "PinTarget::Contact(..)",
            Self::Group(_) => "PinTarget::Group(..)",
        })
    }
}

impl PinTarget {
    /// Its conversation id: the ACI string, or the group's `g:` id
    /// ([`crate::receive::group_conversation_id`]).
    pub(crate) fn conv_id(&self) -> String {
        match self {
            Self::Contact(aci) => aci.service_id_string(),
            Self::Group(key) => crate::receive::group_conversation_id(key),
        }
    }

    /// Whether its entry reads back as it ([`entry_id`]): a group always;
    /// a contact only with an `isValidUuid` ACI that is not reserved.
    fn resolves(&self) -> bool {
        match self {
            Self::Contact(aci) => is_valid_uuid((*aci).into()) && !is_reserved(*aci),
            Self::Group(_) => true,
        }
    }

    /// Its new `pinnedConversations` entry, as Desktop's `toAccountRecord`
    /// writes it (storageRecordOps.preload.ts L498-557): a contact is
    /// `len_field(14, len_field(1, len_field(3, uuid16)))`, `serviceIdBinary`
    /// only (DIFFERS: Desktop also writes the contact's `e164`, L515-527,
    /// which signal-web never knows); a group is
    /// `len_field(14, len_field(4, key32))`.
    fn entry(&self) -> Zeroizing<Vec<u8>> {
        let inner = match self {
            Self::Contact(aci) => wire::len_field(
                PIN_CONTACT,
                &wire::len_field(CONTACT_BINARY, uuid::Uuid::from(*aci).as_bytes()),
            ),
            Self::Group(key) => wire::len_field(PIN_GROUP, &key[..]),
        };
        wire::len_field(ACCOUNT_PINS, &inner)
    }
}

/// One change to the pin list. `Debug` prints the variant only.
pub(crate) enum PinChange {
    Pin(PinTarget),
    /// Unpin the chat with this conversation id.
    Unpin(String),
}

impl fmt::Debug for PinChange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Pin(_) => "PinChange::Pin(..)",
            Self::Unpin(_) => "PinChange::Unpin(..)",
        })
    }
}

impl PinChange {
    /// The conversation id it pins or unpins.
    pub(crate) fn conv_id(&self) -> String {
        match self {
            Self::Pin(t) => t.conv_id(),
            Self::Unpin(id) => id.clone(),
        }
    }
}

/// The conversation id one decoded pin entry names, by the rule of
/// [`super::records::pinned_ids`]: a contact by its ACI
/// ([`aci_from`]: `serviceIdBinary` preferred, an `isValidUuid` UUID, not
/// reserved; ours is kept), a group by its 32-byte master key; anything
/// else (e164-only, PNI, `legacyGroupId`, `releaseNotes`, a key of another
/// length, an empty identifier) names nothing. Its `groupMasterKey` is
/// always zeroized.
pub(super) fn entry_id(pin: &mut PinnedConversation) -> Option<String> {
    match &mut pin.identifier {
        Some(Pin::Contact(c)) => aci_from(&c.service_id_binary, &c.service_id)
            .filter(|aci| !is_reserved(*aci))
            .map(|aci| aci.service_id_string()),
        Some(Pin::GroupMasterKey(k)) => {
            let id = (k.len() == 32).then(|| {
                let mut master = Zeroizing::new([0u8; 32]);
                master.copy_from_slice(k);
                crate::receive::group_conversation_id(&master)
            });
            k.zeroize();
            id
        }
        None => None,
    }
}

/// The id of one field-14 field: it must be LEN and its payload must
/// decode as a `PinnedConversation` (else [`WriteError::Malformed`]). The
/// entry is merged into a message owned here, so a key decoded before a
/// failure is wiped too.
fn resolve(f: &Field<'_>) -> Result<Option<String>, WriteError> {
    if f.wire != WIRE_LEN {
        return Err(WriteError::Malformed);
    }
    let mut pin = PinnedConversation::default();
    let merged = pin.merge(f.payload);
    let id = entry_id(&mut pin);
    #[cfg(test)]
    tests::note_entry(&pin);
    merged.map_err(|_| WriteError::Malformed)?;
    Ok(id)
}

/// A `StorageRecord` split for the pin write: the account's fields, each
/// pin entry with its id ([`resolve`]; `None` for every other field), and
/// the account payload's length.
struct SplitRecord<'a> {
    account_len: usize,
    account: Vec<(Field<'a>, Option<String>)>,
}

/// Split `record`: it must hold exactly one field, field 4 of wire type
/// LEN, and every pin entry must resolve ([`resolve`]); else
/// [`WriteError::Malformed`]. `StorageRecord` is only its oneof, and
/// Desktop and Android read its last member, so any other field (one the
/// trimmed proto does not declare included) could make them read a
/// non-account where prost reads ours.
fn split_record(record: &[u8]) -> Result<SplitRecord<'_>, WriteError> {
    let payload = match wire::fields(record)?.as_slice() {
        [f] if f.number == RECORD_ACCOUNT && f.wire == WIRE_LEN => f.payload,
        _ => return Err(WriteError::Malformed),
    };
    let mut account = Vec::new();
    for f in wire::fields(payload)? {
        let id = if f.number == ACCOUNT_PINS {
            resolve(&f)?
        } else {
            None
        };
        account.push((f, id));
    }
    Ok(SplitRecord {
        account_len: payload.len(),
        account,
    })
}

/// The pinned conversation ids of `record` (a `StorageRecord` plaintext
/// holding the ACCOUNT record), in order, with the rules of
/// [`super::records::pinned_ids`]: each id once (the first occurrence),
/// at most [`MAX_PINNED`], every decoded key wiped. A record
/// [`rewrite_pins`] refuses is [`WriteError::Malformed`] here too.
pub(crate) fn record_pins(record: &[u8]) -> Result<Vec<String>, WriteError> {
    let split = split_record(record)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (_, id) in split.account {
        if out.len() >= MAX_PINNED {
            break;
        }
        if let Some(id) = id
            && seen.insert(id.clone())
        {
            out.push(id);
        }
    }
    Ok(out)
}

/// `record` (a `StorageRecord` plaintext) with `change` applied to its
/// pin list; `None` when nothing changes.
///
/// - The `StorageRecord` must hold one field only, field 4 of wire type
///   LEN, else [`WriteError::Malformed`] ([`split_record`]).
/// - Inside the `AccountRecord`, every field other than 14 is copied
///   verbatim, in order.
/// - **Unpin X** removes, in place, every field-14 entry that resolves to
///   X (both ACI spellings, duplicates). It is `None` when there is none.
/// - **Pin X** is `None` when an entry already resolves to X. Otherwise
///   one new entry ([`PinTarget`]'s shape: `serviceIdBinary` only, or the
///   group master key) goes right after the last existing field-14 entry,
///   or at the end of the AccountRecord when there is none.
/// - Entries that resolve to nothing (e164-only, PNI, `legacyGroupId`,
///   `releaseNotes`, a bad key) are never touched. DIFFERS: Desktop
///   rebuilds the list from its resolved ids (storageRecordOps.preload.ts
///   L498-557); signal-web cannot resolve them, so it keeps them.
/// - A target whose entry would not read back as it (a reserved or not
///   `isValidUuid` ACI) is [`WriteError::Malformed`]: it could never be
///   found again, so every pin would add one more entry.
/// - Resolving ignores [`MAX_PINNED`]: an entry past the bound still
///   counts, so it is unpinned and not pinned twice.
/// - The AccountRecord's length prefix and the StorageRecord's account
///   field are re-encoded around the copied bytes only.
///
/// The limit ([`PIN_LIMIT`]) is not checked here.
pub(crate) fn rewrite_pins(
    record: &[u8],
    change: &PinChange,
) -> Result<Option<Zeroizing<Vec<u8>>>, WriteError> {
    let split = split_record(record)?;
    let target = change.conv_id();
    let names_target = |id: &Option<String>| id.as_deref() == Some(target.as_str());
    let present = split.account.iter().any(|(_, id)| names_target(id));
    let old_len = split.account_len;
    let mut account = Zeroizing::new(Vec::new());
    match change {
        PinChange::Unpin(_) => {
            if !present {
                return Ok(None);
            }
            account.reserve_exact(old_len);
            for (f, id) in &split.account {
                if !names_target(id) {
                    account.extend_from_slice(f.bytes);
                }
            }
        }
        PinChange::Pin(t) => {
            if !t.resolves() {
                return Err(WriteError::Malformed);
            }
            if present {
                return Ok(None);
            }
            let entry = t.entry();
            account.reserve_exact(old_len + entry.len());
            let last = split
                .account
                .iter()
                .rposition(|(f, _)| f.number == ACCOUNT_PINS);
            for (i, (f, _)) in split.account.iter().enumerate() {
                account.extend_from_slice(f.bytes);
                if last == Some(i) {
                    account.extend_from_slice(&entry);
                }
            }
            if last.is_none() {
                account.extend_from_slice(&entry);
            }
        }
    }
    // The record is its one account field ([`split_record`]).
    Ok(Some(wire::len_field(RECORD_ACCOUNT, &account)))
}

/// A manifest opened for the write: its version, its plaintext (rewritten
/// by [`rewrite_manifest`]), its first non-empty ACCOUNT raw, its
/// `recordIkm` (none when absent or empty) and every identifier's raw (for
/// [`new_storage_id`]). `Debug` prints the version and counts only.
pub(crate) struct OpenedManifest {
    pub version: u64,
    pub plain: Zeroizing<Vec<u8>>,
    pub account: Option<Vec<u8>>,
    pub record_ikm: Option<Zeroizing<Vec<u8>>>,
    pub raws: BTreeSet<Vec<u8>>,
}

impl fmt::Debug for OpenedManifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedManifest")
            .field("version", &self.version)
            .field("raws", &self.raws.len())
            .field("account", &self.account.is_some())
            .field("record_ikm", &self.record_ikm.is_some())
            .finish_non_exhaustive()
    }
}

/// Open `m` for the write. Opening and version checks as
/// [`super::records::decode_manifest`], without the staleness check: it
/// does not open with the key of its version →
/// [`ManifestError::Undecryptable`]; it does not decode, its inner version
/// is not the outer one, or it lists more than [`MAX_STORAGE_RECORDS`]
/// identifiers → [`ManifestError::Malformed`]. `account` is the first
/// non-empty ACCOUNT raw; `raws` holds every identifier's raw.
pub(crate) fn open_manifest(
    key: &StorageKey,
    m: &proto::StorageManifest,
) -> Result<OpenedManifest, ManifestError> {
    let plain =
        open(&key.manifest_key(m.version), &m.value).map_err(|_| ManifestError::Undecryptable)?;
    let mut record =
        proto::ManifestRecord::decode(&plain[..]).map_err(|_| ManifestError::Malformed)?;
    let record_ikm = Zeroizing::new(std::mem::take(&mut record.record_ikm));
    if record.version != m.version || record.identifiers.len() > MAX_STORAGE_RECORDS {
        return Err(ManifestError::Malformed);
    }
    let account = record
        .identifiers
        .iter()
        .find(|id| id.r#type == Type::Account as i32 && !id.raw.is_empty())
        .map(|id| id.raw.clone());
    let raws = record.identifiers.into_iter().map(|id| id.raw).collect();
    Ok(OpenedManifest {
        version: m.version,
        plain,
        account,
        record_ikm: (!record_ikm.is_empty()).then_some(record_ikm),
        raws,
    })
}

/// One identifier's `raw` (absent: empty) and `type` (absent: 0; read as
/// prost reads an enum, the varint truncated to `i32`). Its field 1 must
/// be LEN and its field 2 a varint, each at most once, else
/// [`WriteError::Malformed`].
fn identifier(payload: &[u8]) -> Result<(&[u8], i32), WriteError> {
    let mut raw = None;
    let mut ty = None;
    for f in wire::fields(payload)? {
        match f.number {
            IDENT_RAW if f.wire == WIRE_LEN && raw.is_none() => raw = Some(f.payload),
            IDENT_TYPE if f.wire == WIRE_VARINT && ty.is_none() => ty = Some(f.varint()? as i32),
            IDENT_RAW | IDENT_TYPE => return Err(WriteError::Malformed),
            _ => {}
        }
    }
    Ok((raw.unwrap_or_default(), ty.unwrap_or_default()))
}

/// The manifest plaintext `plain` at `version`, from `source_device`, with
/// its ACCOUNT identifier `old_account` swapped for `new_account`.
///
/// - Field 1 (varint) must appear exactly once and is replaced in place by
///   `varint_field(1, version)`.
/// - Field 3 (sourceDevice, varint) is replaced in place when present (at
///   most once). When absent, it is inserted right after field 1.
/// - Of the field-2 identifiers (each LEN, with at most one raw and one
///   type), the one whose inner type (field 2) is 4 and whose `raw`
///   (field 1) equals `old_account` gets its field 1 replaced by
///   `new_account` in place; its other inner fields are kept. No such
///   identifier (or an empty `old_account`) → [`WriteError::NoAccount`].
///   `old_account` named by more than one identifier, of any type →
///   [`WriteError::Malformed`] (the write deletes it).
/// - Every other field, `recordIkm` (4) and unknown fields included, is
///   copied verbatim.
///
/// Anything else not read exactly → [`WriteError::Malformed`].
pub(crate) fn rewrite_manifest(
    plain: &[u8],
    version: u64,
    old_account: &[u8],
    new_account: &[u8],
    source_device: u32,
) -> Result<Zeroizing<Vec<u8>>, WriteError> {
    let fields = wire::fields(plain)?;
    let mut version_at = None;
    let mut source_at = None;
    let mut account_at = None;
    let mut named_old = false;
    for (i, f) in fields.iter().enumerate() {
        let slot = match f.number {
            MANIFEST_VERSION => &mut version_at,
            MANIFEST_SOURCE_DEVICE => &mut source_at,
            MANIFEST_IDENTIFIERS => {
                if f.wire != WIRE_LEN {
                    return Err(WriteError::Malformed);
                }
                let (raw, ty) = identifier(f.payload)?;
                if !old_account.is_empty() && raw == old_account {
                    // Named twice, of any type: the written manifest
                    // would still name the id this write deletes.
                    if named_old {
                        return Err(WriteError::Malformed);
                    }
                    named_old = true;
                    if ty == Type::Account as i32 {
                        account_at = Some(i);
                    }
                }
                continue;
            }
            _ => continue,
        };
        if f.wire != WIRE_VARINT || slot.is_some() {
            return Err(WriteError::Malformed);
        }
        *slot = Some(i);
    }
    let version_at = version_at.ok_or(WriteError::Malformed)?;
    let account_at = account_at.ok_or(WriteError::NoAccount)?;
    let version_field = wire::varint_field(MANIFEST_VERSION, version);
    let source_field = wire::varint_field(MANIFEST_SOURCE_DEVICE, u64::from(source_device));
    let mut out = Zeroizing::new(Vec::with_capacity(
        plain.len() + version_field.len() + source_field.len() + new_account.len() + 8,
    ));
    for (i, f) in fields.iter().enumerate() {
        if i == version_at {
            out.extend_from_slice(&version_field);
            if source_at.is_none() {
                out.extend_from_slice(&source_field);
            }
        } else if Some(i) == source_at {
            out.extend_from_slice(&source_field);
        } else if i == account_at {
            let mut inner = Zeroizing::new(Vec::with_capacity(f.payload.len() + new_account.len()));
            for g in wire::fields(f.payload)? {
                if g.number == IDENT_RAW {
                    inner.extend_from_slice(&wire::len_field(IDENT_RAW, new_account));
                } else {
                    inner.extend_from_slice(g.bytes);
                }
            }
            out.extend_from_slice(&wire::len_field(MANIFEST_IDENTIFIERS, &inner));
        } else {
            out.extend_from_slice(f.bytes);
        }
    }
    Ok(out)
}

/// A new storage id: 16 bytes from `getrandom03::fill`, drawn again while
/// in `taken`.
pub(crate) fn new_storage_id(taken: &BTreeSet<Vec<u8>>) -> Vec<u8> {
    loop {
        let mut id = vec![0u8; STORAGE_ID_LEN];
        getrandom03::fill(&mut id).expect("system RNG unavailable");
        if !taken.contains(&id) {
            return id;
        }
    }
}

/// A write ready to send: the manifest version it creates, the new ACCOUNT
/// storage id, the new record's plaintext and the encoded
/// `WriteOperation` (`PUT /v1/storage/`'s body). `Debug` prints the
/// version only.
pub(crate) struct PreparedWrite {
    pub version: u64,
    pub new_account: Vec<u8>,
    pub record: Zeroizing<Vec<u8>>,
    pub body: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for PreparedWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedWrite")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// The write of `record` (the new ACCOUNT `StorageRecord` plaintext) over
/// `m`, as Desktop's `upload` / `encryptManifest` / `uploadManifest`
/// (storage.preload.ts L176-205, L1244-1260, L1275-1352):
///
/// - it needs `m.account` (else [`WriteError::NoAccount`]);
/// - version = `m.version + 1` (`checked_add`, else
///   [`WriteError::Malformed`]);
/// - it draws `new_account` ([`new_storage_id`] outside `m.raws`), seals
///   `record` with `key.item_key(&new_account, m.record_ikm)` (the
///   `recordIkm` kept, storage.preload.ts L1176-1188), rewrites the
///   manifest ([`rewrite_manifest`], `source_device` our device id) and
///   seals it with `key.manifest_key(version)`;
/// - it encodes `WriteOperation { manifest: StorageManifest { version,
///   value }, insertItem: [the new record], deleteKey: [old id],
///   clearAll: false }` into a `Zeroizing` buffer.
pub(crate) fn prepare_write(
    key: &StorageKey,
    m: &OpenedManifest,
    record: Zeroizing<Vec<u8>>,
    source_device: u32,
) -> Result<PreparedWrite, WriteError> {
    let old = m.account.as_ref().ok_or(WriteError::NoAccount)?;
    let version = m.version.checked_add(1).ok_or(WriteError::Malformed)?;
    let new_account = new_storage_id(&m.raws);
    let manifest_plain = rewrite_manifest(&m.plain, version, old, &new_account, source_device)?;
    let ikm = m.record_ikm.as_ref().map(|v| v.as_slice());
    let item = proto::StorageItem {
        key: new_account.clone(),
        value: seal(&key.item_key(&new_account, ikm), &record),
    };
    let op = proto::WriteOperation {
        manifest: Some(proto::StorageManifest {
            version,
            value: seal(&key.manifest_key(version), &manifest_plain),
        }),
        insert_item: vec![item],
        delete_key: vec![old.clone()],
        clear_all: false,
    };
    drop(manifest_plain);
    let mut body = Zeroizing::new(Vec::with_capacity(op.encoded_len()));
    op.encode(&mut *body)
        .expect("a Vec grows to any encoded length");
    Ok(PreparedWrite {
        version,
        new_account,
        record,
        body,
    })
}

/// What the wipe test sees of [`resolve`]: for each entry it decoded,
/// whether a `groupMasterKey` was left in the decoded message.
#[cfg(test)]
pub(super) mod tests {
    use super::{Pin, PinnedConversation};
    use std::cell::RefCell;

    thread_local! {
        /// One flag per resolved entry: `true` when its decoded message
        /// still held a non-zero `groupMasterKey` byte.
        pub(in crate::storage_service) static KEY_LEFT: RefCell<Vec<bool>> =
            const { RefCell::new(Vec::new()) };
    }

    pub(in crate::storage_service) fn note_entry(pin: &PinnedConversation) {
        let left = matches!(&pin.identifier,
            Some(Pin::GroupMasterKey(k)) if k.iter().any(|b| *b != 0));
        KEY_LEFT.with(|l| l.borrow_mut().push(left));
    }
}
