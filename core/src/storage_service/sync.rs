// SPDX-License-Identifier: AGPL-3.0-only

//! One read-only storage service sync (research §1.6-§1.8, signal-facts
//! §7.5, §7.8): [`run_sync`] reads the phone's contact and group flags and
//! applies them to the acceptance records and the block lists, and stores
//! the ACCOUNT record's pinned list ([`super::pinned`]) and typing
//! indicators setting ([`super::typing`]). A pinned group
//! known only from its GroupV2Record gets its group record, key only
//! ([`crate::receive::learn_group`]), so it is listed as Desktop lists it.
//!
//! The network work (credentials, manifest, records) runs with no lock
//! held. Only then are the commit gate and the persist lock taken (lock
//! order keep → aci → gate → read-sync → persist), the records applied
//! ([`crate::accept::apply_remote`]), the block lists, the pins
//! ([`super::pinned::PinnedRecord`]), the typing setting and the manifest
//! version ([`StorageStateRecord`]) staged and committed. A failure after
//! the first staged write ends the session uncommitted
//! (`SyncEnv::end_uncommitted`). The credentials and the [`StorageKey`]
//! are dropped (zeroized) when [`run_sync`] returns; neither is stored or
//! emitted.
//!
//! [`Backoff`] is Desktop's `BackOff` of `stopStorageServiceSync`; the
//! client's driver uses it after an [`SyncOutcome::Undecryptable`].

use std::cell::Cell;
use std::collections::BTreeSet;
use zeroize::Zeroizing;

use super::http::{
    Credentials, MAX_READ_KEYS, ManifestAnswer, credentials, fetch_manifest, fetch_manifest_with,
    read_items, read_items_with,
};
use super::keys::{StorageKey, effective_master};
use super::pinned::{K_PINNED, load_pinned, pin_index, store_pinned};
use super::proto::manifest_record::identifier::Type;
use super::records::{ItemsError, ManifestError, Remote, decode_items, decode_manifest};
use super::typing::{K_TYPING, load_typing, store_typing};
use crate::CoreError;
use crate::account::Account;
use crate::chat::Clock;
use crate::client::{Signal, TransportFactory, unless_stopped};
use crate::model::{
    Event, Layout, V1, encode_tagged, exact, record_err, record_layout, unknown_version,
};
use crate::net::tls::Roots;
use crate::receive::{
    NS_CONV, NS_GROUP, NS_GROUPIDX, Receiver, get_conversation, group_conversation_id, names_ns,
    placeholder, titled, titled_or_placeholder,
};
use crate::send::Requester;
use crate::store::{EncryptedStore, KvBackend};

/// Client key (namespace [`crate::client::NS`]) of the
/// [`StorageStateRecord`].
pub(crate) const K_STORAGE_STATE: &str = "storage-state";

const STATE_WHAT: &str = "storage state";

/// The version of the last manifest applied (Desktop `manifestVersion`):
/// the next sync asks only for a newer one. `V1` is postcard discriminant
/// 1 followed by the version; there is no M1 layout, unknown versions and
/// trailing bytes are errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageStateRecord {
    V1 { manifest_version: u64 },
}

impl StorageStateRecord {
    pub(crate) fn encode(&self) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        let Self::V1 { manifest_version } = self;
        encode_tagged(STATE_WHAT, V1, manifest_version)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        match record_layout(bytes) {
            Layout::Version(V1) => Ok(Self::V1 {
                manifest_version: exact(STATE_WHAT, &bytes[1..])?,
            }),
            Layout::Version(tag) => Err(unknown_version(STATE_WHAT, tag)),
            Layout::M1 => Err(record_err(STATE_WHAT, "not a versioned record")),
        }
    }
}

/// The stored manifest version; none, or a record that does not decode:
/// 0 (the next sync reads the latest manifest).
pub(crate) async fn load_version<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<u64, CoreError> {
    match store
        .get_with(
            crate::client::NS,
            K_STORAGE_STATE,
            StorageStateRecord::decode,
        )
        .await
    {
        Ok(Some(StorageStateRecord::V1 { manifest_version })) => Ok(manifest_version),
        Ok(None) | Err(CoreError::Decode(_)) => Ok(0),
        Err(e) => Err(e),
    }
}

/// Stage `version` as the stored manifest version (buffered; the caller
/// holds the persist lock and commits).
pub(crate) async fn store_version<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    version: u64,
) -> Result<(), CoreError> {
    let bytes = StorageStateRecord::V1 {
        manifest_version: version,
    }
    .encode()?;
    store
        .put_encoded(crate::client::NS, K_STORAGE_STATE, &bytes)
        .await
}

/// Desktop's waits after a manifest or record that does not decrypt
/// (storage.preload.ts L162-168).
const BACKOFF_MS: [u64; 5] = [1_000, 5_000, 30_000, 120_000, 300_000];

/// Desktop `BackOff` (ts/util/BackOff.std.ts) over [`BACKOFF_MS`], without
/// jitter (Desktop's is 0 here).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct Backoff {
    count: u8,
}

impl Backoff {
    /// The wait at the current step; the step advances unless it is the
    /// last (`getAndIncrement`).
    pub(crate) fn delay_and_increment(&mut self) -> u64 {
        let ms = BACKOFF_MS[usize::from(self.count)];
        if !self.is_full() {
            self.count += 1;
        }
        ms
    }

    /// At the last step (`isFull`): no more Keys requests.
    pub(crate) fn is_full(self) -> bool {
        usize::from(self.count) == BACKOFF_MS.len() - 1
    }

    pub(crate) fn reset(&mut self) {
        self.count = 0;
    }
}

/// How one sync ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SyncOutcome {
    /// A newer manifest was applied and committed.
    Done,
    /// 204: no manifest newer than the stored version.
    Same,
    /// 404: the account has none (none is created).
    NoManifest,
    /// No master key, or it was dropped after a decrypt failure.
    NoKey,
    /// The manifest or a record does not decrypt (the keys may have
    /// changed): the caller backs off and asks the phone for keys.
    Undecryptable,
    /// Anything else (network, storage, a stale or malformed manifest, an
    /// unrequested record); the next trigger tries again.
    Failed,
}

/// What [`run_sync`] works with, all borrowed from the client's session.
pub(crate) struct SyncEnv<'a, B: KvBackend + Clone, F, C, R> {
    pub store: &'a EncryptedStore<B>,
    pub receiver: &'a Receiver<B>,
    pub factory: &'a F,
    pub clock: &'a C,
    /// TLS roots of `storage.signal.org`; `None`: Signal's (production;
    /// tests use their own).
    pub roots: Option<Roots>,
    /// The chat service (storage credentials).
    pub chat: &'a R,
    pub account: &'a Account,
    /// Set after a decrypt failure (Desktop removes `storageKey`): no sync
    /// until the next `Keys` sync clears it.
    pub storage_key_dropped: &'a Cell<bool>,
    /// Reports an event to the UI.
    pub emit: &'a dyn Fn(&Event),
    /// Ends the session uncommitted (a failure after staging).
    pub end_uncommitted: &'a dyn Fn(),
    /// The connection's end: it cancels the network part (a lock does not
    /// wait for the storage host).
    pub ended: &'a Signal,
}

/// One storage sync (see the module docs):
///
/// 1. The effective master key; none, or dropped: [`SyncOutcome::NoKey`].
/// 2. Fresh credentials, then the manifest newer than the stored version
///    (204 [`SyncOutcome::Same`], 404 [`SyncOutcome::NoManifest`]). With
///    the account not read yet (no pins or no typing setting stored: an
///    install that synced before they were read), the latest manifest;
///    when it is not newer than the stored version, only its ACCOUNT
///    record is read and the version is kept (INFERRED, signal-facts
///    §7.8, §11.3).
/// 3. The CONTACT and GROUPV2 records and the ACCOUNT one, in sequential
///    batches of [`MAX_READ_KEYS`]. The connection's end
///    (`SyncEnv::ended`) cancels steps 2-3: [`SyncOutcome::Failed`].
/// 4. What the apply reads prefetched in one round, then under the commit
///    gate and the persist lock: each record applied, the block lists,
///    the group record of each pinned group not known yet whose
///    GroupV2Record the batch holds (key only, as a first group message
///    stores it; Desktop's `ensureGroup`, signal-facts §7.8), the pins,
///    the typing setting and the version staged, then committed. Without
///    an ACCOUNT record that decodes the stored pins and setting stay
///    (none stored yet: an empty list and off, Desktop's default). The
///    caller applies the setting after the commit (the client's
///    `apply_typing_setting`). Nothing is applied when
///    the effective key changed meanwhile (a `Keys` sync; its own sync
///    follows) or the store was wiped.
/// 5. After the commit: `ConversationUpdated` for each changed chat
///    (changed flags, a changed pin index, or a pinned group just
///    learned) that has a conversation, or is or was a pinned placeholder
///    ([`emit_changed`]).
///
/// Only a manifest or record that does not decrypt is
/// [`SyncOutcome::Undecryptable`]; a stale or malformed manifest and an
/// unrequested record are plain failures (Desktop asks for keys only on
/// `CannotDecryptError`).
pub(crate) async fn run_sync<B, F, C, R>(s: &SyncEnv<'_, B, F, C, R>) -> SyncOutcome
where
    B: KvBackend + Clone,
    F: TransportFactory,
    C: Clock,
    R: Requester,
{
    let master = match effective_master(s.store, s.account).await {
        Ok(Some(m)) if !s.storage_key_dropped.get() => m,
        Ok(_) => return SyncOutcome::NoKey,
        Err(_) => return SyncOutcome::Failed,
    };
    // The network part, which the connection's end cancels (nothing is
    // staged yet). The credentials and the key go with it.
    let fetched = match unless_stopped(fetch(s, &master), s.ended).await {
        Some(Ok(f)) => f,
        Some(Err(outcome)) => return outcome,
        None => return SyncOutcome::Failed,
    };
    let changed = apply(s, &master, &fetched).await;
    drop(fetched);
    drop(master);
    match changed {
        Some(changed) => {
            emit_changed(s, &changed).await;
            SyncOutcome::Done
        }
        None => SyncOutcome::Failed,
    }
}

/// What steps 2-3 of [`run_sync`] read: the version to store, the
/// records, the pinned list and the typing setting (both `None`: no
/// ACCOUNT record that decodes).
struct Fetched {
    version: u64,
    remotes: Vec<Remote>,
    pinned: Option<Vec<String>>,
    typing: Option<bool>,
}

/// Steps 2-3 of [`run_sync`] with the storage key of `master`; the
/// outcome to end with otherwise.
async fn fetch<B, F, C, R>(
    s: &SyncEnv<'_, B, F, C, R>,
    master: &[u8; 32],
) -> Result<Fetched, SyncOutcome>
where
    B: KvBackend + Clone,
    F: TransportFactory,
    C: Clock,
    R: Requester,
{
    let key = StorageKey::from_master(master);
    let stored = load_version(s.store)
        .await
        .map_err(|_| SyncOutcome::Failed)?;
    let account_read = load_pinned(s.store)
        .await
        .map_err(|_| SyncOutcome::Failed)?
        .is_some()
        && load_typing(s.store)
            .await
            .map_err(|_| SyncOutcome::Failed)?
            .is_some();
    // The account not read yet: the latest manifest, for its ACCOUNT
    // record.
    let local = if account_read { stored } else { 0 };
    let creds = credentials(s.chat).await.map_err(|_| SyncOutcome::Failed)?;
    let answer = match &s.roots {
        Some(r) => fetch_manifest_with(r.clone(), s.factory, s.clock, &creds, local).await,
        None => fetch_manifest(s.factory, s.clock, &creds, local).await,
    };
    let sealed = match answer {
        Ok(ManifestAnswer::Found(m)) => m,
        Ok(ManifestAnswer::Same) => return Err(SyncOutcome::Same),
        Ok(ManifestAnswer::NoManifest) => return Err(SyncOutcome::NoManifest),
        Err(_) => return Err(SyncOutcome::Failed),
    };
    let manifest = match decode_manifest(&key, &sealed, local) {
        Ok(m) => m,
        Err(ManifestError::Undecryptable) => return Err(SyncOutcome::Undecryptable),
        Err(ManifestError::Stale | ManifestError::Malformed) => return Err(SyncOutcome::Failed),
    };
    drop(sealed);
    // Not newer than what was applied: its flags are, only the account's
    // pins and setting are new (the version is kept, never lowered).
    let account_only = !account_read && stored > 0 && manifest.version <= stored;
    let ids: Vec<Vec<u8>> = manifest
        .wanted
        .iter()
        .filter(|(_, ty)| !account_only || *ty == Type::Account)
        .map(|(raw, _)| raw.clone())
        .collect();
    let mut remotes = Vec::new();
    let mut pinned = None;
    let mut typing = None;
    for batch in ids.chunks(MAX_READ_KEYS) {
        let items = read(s, &creds, batch)
            .await
            .map_err(|_| SyncOutcome::Failed)?;
        match decode_items(&key, &manifest, batch, items, s.account.aci) {
            Ok(d) => {
                remotes.extend(d.remotes);
                // The manifest names one ACCOUNT record: the first wins.
                if pinned.is_none() {
                    pinned = d.pinned;
                }
                if typing.is_none() {
                    typing = d.typing;
                }
            }
            Err(ItemsError::Undecryptable) => return Err(SyncOutcome::Undecryptable),
            Err(ItemsError::Unrequested) => return Err(SyncOutcome::Failed),
        }
    }
    Ok(Fetched {
        version: if account_only {
            stored
        } else {
            manifest.version
        },
        remotes,
        pinned,
        typing,
    })
}

/// The records `keys` through [`SyncEnv::roots`].
async fn read<B: KvBackend + Clone, F: TransportFactory, C: Clock, R>(
    s: &SyncEnv<'_, B, F, C, R>,
    creds: &Credentials,
    keys: &[Vec<u8>],
) -> Result<Vec<super::proto::StorageItem>, CoreError> {
    match &s.roots {
        Some(r) => read_items_with(r.clone(), s.factory, s.clock, creds, keys).await,
        None => read_items(s.factory, s.clock, creds, keys).await,
    }
}

/// What a committed sync changed: the chats to report.
struct Changed {
    /// Chats with changed flags or a changed pin index, and pinned groups
    /// whose group record was just stored.
    ids: BTreeSet<String>,
    /// The pins before the sync: a chat in it without a conversation was
    /// listed as a placeholder.
    old_pins: Vec<String>,
}

/// Step 4 of [`run_sync`]: the changed chats, or `None` when nothing was
/// committed.
async fn apply<B, F, C, R>(
    s: &SyncEnv<'_, B, F, C, R>,
    master: &[u8; 32],
    fetched: &Fetched,
) -> Option<Changed>
where
    B: KvBackend + Clone,
{
    let Fetched {
        version,
        remotes,
        pinned,
        typing,
    } = fetched;
    // One round for the reads under the locks, before the gate: a read
    // there would hold off receiving for a round trip each. Nothing is
    // staged yet. With them, what `learn_group` reads of the pinned groups
    // this batch has a record of: the pins as they will be, as far as known
    // here (pins changed meanwhile only mean a slower read under the lock;
    // a storage error reading them ends the apply, nothing staged, as the
    // same read under the lock would).
    let pins_now = match pinned {
        Some(p) => p.clone(),
        None => load_pinned(s.store).await.ok()?.unwrap_or_default(),
    };
    let learnable: Vec<(String, String)> = remotes
        .iter()
        .filter_map(|r| match r {
            Remote::Group { master_key, .. } => {
                let id = group_conversation_id(master_key);
                pin_index(&pins_now, &id).is_some().then(|| {
                    (
                        id,
                        crate::receive::hex(&crate::receive::group_identifier(master_key)),
                    )
                })
            }
            Remote::Contact { .. } => None,
        })
        .collect();
    let mut extra = vec![(crate::client::NS, K_PINNED), (crate::client::NS, K_TYPING)];
    for (id, gid) in &learnable {
        extra.push((NS_GROUP, id.as_str()));
        extra.push((NS_GROUPIDX, gid.as_str()));
    }
    crate::accept::prefetch_remotes(s.store, remotes, &extra)
        .await
        .ok()?;
    let gate = s.receiver.commit_gate().lock().await;
    let staged = {
        let _p = s.receiver.persist_lock().lock().await;
        if s.receiver.is_wiped() || s.receiver.is_uncommitted() {
            return None;
        }
        // Read only so far: a failure ends nothing.
        match effective_master(s.store, s.account).await {
            Ok(Some(now)) if *now == *master => {}
            _ => return None,
        }
        let Ok(mut blocked) = crate::accept::load_blocked(s.store).await else {
            return None;
        };
        let before = blocked.clone();
        let Ok(old_pins) = load_pinned(s.store).await else {
            return None;
        };
        let Ok(old_typing) = load_typing(s.store).await else {
            return None;
        };
        // No ACCOUNT record that decodes: the stored pins and setting stay.
        let new_pins = pinned
            .clone()
            .or_else(|| old_pins.clone())
            .unwrap_or_default();
        let new_typing = typing.or(old_typing).unwrap_or(false);
        let written = async {
            let mut changed = BTreeSet::new();
            for r in remotes {
                if let Some(id) = crate::accept::apply_remote(s.store, &mut blocked, r).await? {
                    changed.insert(id);
                }
            }
            if blocked != before {
                crate::accept::store_blocked(s.store, &blocked).await?;
            }
            // A pinned group known only from its GroupV2Record gets its group
            // record, as Desktop's `mergeGroupV2Record` → `ensureGroup`
            // (signal-facts §7.8), so it is listed (its placeholder) and
            // fetched when opened. Only pinned groups: no other is shown.
            for r in remotes {
                if let Remote::Group { master_key, .. } = r {
                    let id = group_conversation_id(master_key);
                    if pin_index(&new_pins, &id).is_some()
                        && crate::receive::learn_group(s.store, master_key).await?
                    {
                        changed.insert(id);
                    }
                }
            }
            if old_pins.as_ref() != Some(&new_pins) {
                store_pinned(s.store, &new_pins).await?;
                // Each chat whose index changed (pinned, unpinned, moved).
                let old_pins = old_pins.as_deref().unwrap_or_default();
                for id in old_pins.iter().chain(&new_pins) {
                    if pin_index(old_pins, id) != pin_index(&new_pins, id) {
                        changed.insert(id.clone());
                    }
                }
            }
            // One item with the Configuration sync's: the last received
            // wins (signal-facts §11.3).
            if old_typing != Some(new_typing) {
                store_typing(s.store, new_typing).await?;
            }
            store_version(s.store, *version).await?;
            Ok::<_, CoreError>(Changed {
                ids: changed,
                old_pins: old_pins.unwrap_or_default(),
            })
        }
        .await;
        match written {
            Ok(c) => c,
            Err(_) => {
                // Staged writes cannot be taken back.
                (s.end_uncommitted)();
                return None;
            }
        }
    };
    s.receiver.commit_held(&gate).await.ok()?;
    Some(staged)
}

/// Step 5 of [`run_sync`], after the commit: the chats read and emitted
/// under the persist lock (a live update lands before or after, never in
/// between). A chat that cannot be read is skipped. A changed chat
/// without a conversation is reported as its placeholder
/// ([`crate::receive::titled_or_placeholder`]) while pinned, and, once
/// unpinned, as that placeholder with `hidden`, so the UI drops its row
/// (as for a chat deleted on the phone). Nothing of a placeholder is
/// stored.
async fn emit_changed<B: KvBackend + Clone, F, C, R>(
    s: &SyncEnv<'_, B, F, C, R>,
    changed: &Changed,
) {
    let Changed { ids, old_pins } = changed;
    // What is read under the lock, asked for before it: each chat's
    // conversation and the pins (one round), then for those that exist or
    // are or were pinned their name and acceptance records (`titled`; one
    // more). Most changed chats of a first sync have neither. A failure
    // only means slower reads.
    let convs: Vec<(&str, &str)> = ids
        .iter()
        .map(|id| (NS_CONV, id.as_str()))
        .chain([(crate::client::NS, K_PINNED)])
        .collect();
    if s.store.prefetch(&convs).await.is_ok() {
        let pins = load_pinned(s.store)
            .await
            .ok()
            .flatten()
            .unwrap_or_default();
        let mut shown = vec![];
        for id in ids {
            let pinned_or_was = pin_index(&pins, id).is_some() || old_pins.contains(id);
            if pinned_or_was || matches!(get_conversation(s.store, id).await, Ok(Some(_))) {
                shown.push(id.as_str());
            }
        }
        let keys: Vec<(&str, &str)> = shown
            .iter()
            .flat_map(|id| [(names_ns(id), *id), (crate::accept::NS_ACCEPT, *id)])
            .collect();
        let _ = s.store.prefetch(&keys).await;
    }
    let _p = s.receiver.persist_lock().lock().await;
    let own = s.receiver.our_aci_str();
    // Unreadable pins: no placeholder is reported (a stored chat's
    // `titled` fails the same way and is skipped).
    let pins = load_pinned(s.store).await.map(Option::unwrap_or_default);
    for id in ids {
        let c = match (titled_or_placeholder(s.store, &own, id).await, &pins) {
            (Ok(Some(c)), _) => Ok(Some(c)),
            (Ok(None), Ok(pins)) if pin_index(pins, id).is_none() && old_pins.contains(id) => {
                match placeholder(id) {
                    Some(c) => titled(s.store, &own, c).await.map(|mut c| {
                        c.hidden = Some(true);
                        Some(c)
                    }),
                    None => Ok(None),
                }
            }
            _ => continue,
        };
        if let Ok(Some(conversation)) = c {
            (s.emit)(&Event::ConversationUpdated { conversation });
        }
    }
}
