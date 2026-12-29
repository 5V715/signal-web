// SPDX-License-Identifier: AGPL-3.0-only

//! History importer: the verified archive's frames → the records live
//! messages use (`contact`, `group`, `conv`, `msg/<conv>`, `msgidx`).
//!
//! # Batches and resume
//!
//! Records are written in batches of [`IMPORT_BATCH`]; each batch ends with
//! the conversations' `last_ts` updates and `import/state` (`next_frame` =
//! the first frame after the batch, and the counters), then one vault
//! commit. A batch also ends after [`COMMIT_FRAMES`] frames, so that long
//! runs of skipped items (which write no record) still move `next_frame`
//! and a resume does not redo them. A reload re-reads the archive and skips the writes of every
//! frame below `next_frame`; those frames are still read to rebuild the
//! archive's id maps (recipient id → contact/group, chat id →
//! conversation), which later frames refer to. The last batch commits
//! together with [`clear_state`].
//!
//! Name records and conversations are written as their frames are read;
//! the live receiver may commit while they are half written (its commit
//! flushes everything buffered). That is harmless: those writes are
//! idempotent (below), and the counters live in `import/state`, which is
//! only ever written together with its `next_frame`, so a redone batch
//! counts exactly as the first try did.
//!
//! # Messages: staged, then written under the commit gate
//!
//! A batch's messages are only decoded and kept in memory while its frames
//! are read. At the end of the batch the importer first loads every record
//! the batch's writes will read (`msgidx` and `msg` entries, the
//! conversations, at the end the account) into the vault client's cache,
//! the reads pipelined ([`EncryptedStore::prefetch`]), holding no lock. Then it takes the receiver's commit gate
//! and, without another relay round trip, writes each message (index,
//! expiry entries, the record, its media index entries), the unread counts,
//! `last_ts`, and `import/state`, and commits once
//! ([`ImportVault::commit_held`]) before it lets go of the gate. No commit,
//! live or ours, can flush part of a batch's messages, and a live envelope
//! waits at most for one batch. Before, every message took the gate on its
//! own and two relay round trips under it (`msgidx` put-if-absent, `msg`
//! read); a batch now takes a few prefetch round trips (at most
//! [`crate::store::PREFETCH_IN_FLIGHT`] reads in flight) and its commit.
//! An eviction counted between the prefetch and the moment the gate and
//! then the persist lock are both held (either wait can yield) makes the
//! importer let both go and prefetch again before it writes; should an
//! entry still be gone, the read under the gate asks the vault: slower,
//! still correct. Under the gate every read that decides what the batch
//! writes (each message's `msgidx`, record and edit-index entries, the
//! target of an archive tombstone) comes before the batch's first write, so
//! a read that fails leaves nothing of the batch buffered for a live
//! commit. What the wipes of stored copies and the held early deletes and
//! edits read after those writes (still under the gate, before the commit,
//! [`ImportVault::settle_stored`]) is prefetched for tombstones (the target
//! chain, its record and kept-index entries); held early modifiers are rare
//! and their reads may ask the vault.
//!
//! # Replies, mentions and spoilers
//!
//! A message keeps its text's ranges and its quote (facts 4.12), mapped and
//! validated by the live receive's helpers. A new message's quote is settled
//! while the batch's reads are done: the original is looked up in the
//! reply's conversation and copied from; an absent one flags the quote and
//! the reply is indexed in `quoteidx` (its entry is read with the other
//! reads and written after the messages); a stored original the same batch's
//! tombstone wipes counts as deleted. After the batch's writes
//! [`ImportVault::settle_stored`] settles the replies waiting for the
//! messages the batch wrote, as the live receiver does. A newer version of
//! a stored message replaces its ranges, and drops its quote (and index
//! entry) if the version has none.
//!
//! # Unread counts
//!
//! An imported unread message and its `+1` on the conversation's `unread`
//! are written under the receiver's commit gate (as the live receiver
//! handles one envelope) and committed with the batch, so no commit can
//! make the message durable without its count, or the count without the
//! message. A redone batch finds the message stored and never counts it
//! again: after a crash at any point, `unread` matches the stored unread
//! messages, as on the live path.
//!
//! # History window
//!
//! `import/state` carries the window the user chose and its cutoff, fixed
//! from Signal server time when the import starts and stored before the
//! first frame ([`ImportState::begin`]); a resume reuses it. A chat item
//! sent before the cutoff is decoded in memory and counted as
//! `skipped_out_of_window`, with no write. "Sent" is a standard message's
//! original send time (for an edited message the oldest revision's, which
//! is also its id), so an old message edited recently stays out, like the
//! live copy would be dated; for any other item its own `dateSent`. The
//! window is judged before anything else about the item: an old item of a
//! type we do not show, in a chat that is unknown or not addressable, or
//! malformed, is out of window, not unsupported or invalid (and an old
//! message is out of window before it could count as expired). Only items
//! without a send time (0) are classified as before, whatever the window;
//! release notes stay silent. Recipients, names, groups and chats are
//! imported whatever their age; a chat without messages in the window
//! stays empty.
//!
//! # Events
//!
//! After every committed batch the vault is told which conversations the
//! batch touched (created, new messages, names or timer changed), so the
//! client can show them at once ([`ImportVault::after_batch`]).
//!
//! # Malformed frames
//!
//! A frame that cannot be read (past the MAC) ends the import with
//! `CoreError::Protocol`, but first the current batch, if it has records,
//! is finished like any other (`last_ts`, `import/state`, commit,
//! [`ImportVault::after_batch`] with `last`), so what it wrote is shown and
//! stays consistent with its counters. `records_written` in the state says
//! whether any record (name, conversation, message) was written at all: the
//! caller reports "partly imported" then, "unverified" otherwise.
//!
//! # Id maps
//!
//! The recipient and chat maps hold up to [`MAX_IDS`] entries each, so their
//! values are compact and fixed-size ([`Peer`], 32 bytes per entry with its
//! key): a contact is its full 16-byte ACI; a group the full SHA-256 of its
//! master key (from which its conversation id `g:<hex>` is spelled), one
//! 32-byte allocation shared by the recipient and its chat. Keys are the
//! archive's full `u64` ids. Nothing is truncated: two different ids, ACIs
//! or group keys never share an entry. Worst case at [`MAX_IDS`] per map:
//! about 17 MB of map slots, plus about 48 bytes per group.
//!
//! # Idempotence
//!
//! Messages, `msgidx` entries and conversations are put-if-absent: a message
//! that already exists (stored live, or by an earlier run) is never
//! overwritten, so live status and receipts win over the older archive
//! copy. Name records are merged field by field: an archive value fills an
//! empty field and never replaces a non-empty one; nothing is written when
//! nothing changes. A conversation's `last_ts` only grows. Re-importing the
//! same archive writes no data record.
//!
//! # What is imported
//!
//! See the mapping table in the module's tests and the task report. In
//! short: contacts with an ACI, groups (title, master key), their chats,
//! and standard messages (text, attachments, quotes, body ranges and
//! reactions; link previews are dropped), an edited message's earlier
//! versions (`revisions`: the newest `MAX_REVISIONS`, bodies and attachment
//! pointers bounded as the top level's; the `editidx` entries of its edits
//! are written with it, as live edits do) and messages deleted for everyone
//! (tombstones: no content, the timer kept; also in Note to Self, which a live
//! delete refuses). A message already stored is
//! not replaced, with two exceptions: the archive's tombstone wipes a
//! stored live copy (found by id, else through `editidx`, as Signal-Android
//! exports a deleted edited message under its newest version's timestamp;
//! the wipe is the live delete's, run under the batch's gate and commit by
//! [`ImportVault::settle_stored`]), and a newer archive version of an
//! edited message replaces the stored body and revisions (its attachments
//! stay). A stored tombstone always stays. Other chat items are counted as
//! unsupported, malformed ones as invalid, already expired ones (Signal
//! server time) as expired; any chat item sent before the window's cutoff
//! counts as out of window instead. The self recipient, release notes and
//! frames that are not chat items (settings, sticker packs, call log,
//! notification profiles, chat folders) are skipped without a count.
//!
//! A recipient's acceptance flags (profile sharing, a contact's visibility,
//! a group's `whitelisted`) and its `blocked` go into the acceptance record
//! and the block lists in the recipient's lock and batch
//! ([`accept::apply_import_contact`], [`accept::apply_import_group`]; a
//! blocked contact without an ACI blocks its number). The phone's live data
//! wins (R8, signal-facts 7.7): a record it set is left whole, with its
//! block-list entries, and no entry is added once a sync set the lists.
//!
//! Every string from the archive is bounded before it is stored (names by
//! [`names::bound`] in `put_contact` / `put_group`, bodies and attachment
//! fields as on the live receive path). Nothing here logs, and no error
//! carries archive content.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::rc::Rc;

use async_trait::async_trait;
use futures::lock::{Mutex, MutexGuard};
use libsignal_core::Aci;
use sha2::{Digest, Sha256};

use super::proto;
use super::state::{ImportCounters, ImportState, clear_state, save_state};
use super::{BackupError, Frame, FrameIter};
use crate::CoreError;
use crate::accept::{self, Blocked};
use crate::cdn::cdn_location;
use crate::client::{K_ACCOUNT, NS as NS_CLIENT};
use crate::expiry;
use crate::media;
use crate::model::{
    AttachmentRef, ContactNames, Conversation, ConversationKind, GroupInfo, Integrity,
    MAX_ATTACHMENTS_PER_MESSAGE, MAX_REVISIONS, Message, MessageStatus, Revision,
    encode_conversation, encode_message,
};
use crate::names;
use crate::receive::{
    APPLICATION_OCTET_STREAM, DIGEST_LEN, Located, MAX_BLUR_HASH_CHARS, MAX_BODY_BYTES,
    MAX_CONTENT_TYPE_BYTES, MAX_EDIT_INDEX, MAX_QUOTE_REPLIES, NS_CONV, NS_EDITIDX, NS_MSGIDX,
    NS_QUOTEDBY, NS_QUOTEIDX, Names, QuotedBy, Settle, TimerOrder, edit_index_keys, get_contact,
    get_conversation, get_group, get_message, group_conversation_id_of, group_identifier,
    import_quote, import_ranges, import_reactions, index_key_of, locate_target, msg_ns, names_of,
    put_contact, put_conversation, put_edit_index, put_group, put_message, quote_key,
    quoted_by_key_of, quoted_by_keys, read_quote_index, read_quoted_by, settle_imported_quote,
    shorten, timer_order, wipe_reactions, write_quoted_by,
};
use crate::store::{EncryptedStore, KvBackend};

/// Records (contacts, groups, conversations, messages) per vault commit.
pub const IMPORT_BATCH: usize = 200;
/// Frames per vault commit at most, also when they write fewer than
/// [`IMPORT_BATCH`] records (runs of skipped items).
pub const COMMIT_FRAMES: u64 = 5000;
/// Prefetch rounds per batch at most when evictions keep interleaving
/// ([`Importer::prefetch_then_lock`]).
const PREFETCH_TRIES: u32 = 3;
/// Recipients and chats the importer keeps in its id maps; an archive with
/// more is cut off there (later ones count as invalid).
pub const MAX_IDS: usize = 200_000;

/// Where the importer writes, and how it shares the vault with the live
/// receiver.
#[async_trait(?Send)]
pub trait ImportVault {
    type Backend: KvBackend + Clone;
    fn store(&self) -> &EncryptedStore<Self::Backend>;
    /// The receiver's lock around read-modify-write of shared records; held
    /// only around such updates, never across [`Self::commit`].
    fn persist_lock(&self) -> &Mutex<()>;
    /// The receiver's commit gate: while it is held no commit can start, so
    /// writes made under it become durable together. Taken before
    /// [`Self::persist_lock`], never across [`Self::commit`].
    fn commit_gate(&self) -> &Mutex<()>;
    /// Make the buffered writes durable (a vault commit, through the
    /// receiver's commit gate).
    async fn commit(&self) -> Result<(), CoreError>;
    /// [`Self::commit`] while the caller holds the commit gate (`gate` is
    /// its guard): the batch's writes and their commit form one unit. Never
    /// called under [`Self::persist_lock`].
    async fn commit_held(&self, gate: &MutexGuard<'_, ()>) -> Result<(), CoreError>;
    /// Called once per frame: lets a single-threaded executor run other
    /// work now and then (the implementation decides how often).
    async fn pause(&self);
    /// Called after each committed batch (`last`: the final one) with the
    /// conversations the batch touched and the ids of the stored messages it
    /// changed in place (wiped by a tombstone, refreshed to a newer version,
    /// changed by a held edit or delete; a screen may still show their old
    /// content): the live client reports them to the UI and sweeps expired
    /// messages here.
    async fn after_batch(&self, _touched: &[String], _changed: &[String], _last: bool) {}
    /// After the batch's messages are written, what the live receiver's
    /// state decides (buffered, in the batch's commit): `deletes`, stored
    /// messages the archive has as deleted for everyone, become tombstones
    /// as a live delete does it (wiped kept media, edit index, held
    /// edits); for `written`, the messages the batch stored or updated,
    /// early deletes and edits held in memory are applied, then the replies
    /// flagged for want of one of them are settled (`StoredRef::stamps`).
    /// Called with the
    /// commit gate held, never under [`Self::persist_lock`] (it takes that
    /// lock itself, after the gate, as the receiver does), and before the
    /// commit. `now_server_ms` is Signal server time. Returns the
    /// conversations and messages changed ([`Settled`]).
    async fn settle_stored(
        &self,
        deletes: &[StoredRef],
        written: &[StoredRef],
        now_server_ms: u64,
    ) -> Result<Settled, CoreError>;
    /// Whether the store was wiped (reset or unlinked): nothing may be
    /// written any more. Checked under [`Self::persist_lock`], which a wipe
    /// holds, by the media index backfill ([`crate::media::backfill`]).
    fn wiped(&self) -> bool {
        false
    }
}

/// What [`ImportVault::settle_stored`] changed: the conversations and the ids
/// of the stored messages (wiped, or changed by a held delete or edit).
#[derive(Default)]
pub struct Settled {
    pub conversations: Vec<String>,
    pub messages: Vec<String>,
}

/// A stored message the importer hands to the receiver ([`ImportVault::settle_stored`]):
/// a message the archive has as deleted for everyone, while a copy of it is
/// stored (`ts` is the archive item's sent timestamp, which may be the last
/// edit's: Signal-Android exports a deleted edited message under the
/// timestamp of its newest version, so the target is found as a live
/// delete finds it, by id, else through `editidx`); or a message the batch
/// wrote (`ts` is its id's).
pub struct StoredRef {
    pub conv_id: String,
    pub author: String,
    pub ts: u64,
    /// For a message the batch wrote: the other timestamps a quote may name
    /// it by (its edits', as `editidx` indexes them), so replies waiting
    /// for them are settled. Empty for the archive's tombstones.
    pub stamps: Vec<u64>,
}

/// What an archive recipient id stands for; a chat id stands for its
/// recipient's (taken when the chat is read). Compact, as the id maps hold
/// up to [`MAX_IDS`] of them (module docs): 24 bytes; no allocation for
/// contacts; one shared 32-byte digest per group. Ids are kept whole,
/// never truncated.
#[derive(PartialEq, Eq)]
enum Peer {
    /// Ourselves (outgoing author, "Note to Self").
    Me,
    /// A contact with an ACI: its full 16 UUID bytes.
    Contact([u8; 16]),
    /// A group: the full SHA-256 of its master key, which its conversation
    /// id (`g:<hex>`) spells out; shared by the recipient and chat maps.
    Group(Rc<[u8; 32]>),
    /// Release notes: skipped silently.
    ReleaseNotes,
    /// Anything we cannot address: contacts without an ACI, distribution
    /// lists, call links.
    Unsupported,
}

/// The service id string of the ACI with `uuid`.
fn aci_string(uuid: [u8; 16]) -> String {
    Aci::from_uuid_bytes(uuid).service_id_string()
}

enum Outcome {
    /// A name record (contact, group) written or found up to date.
    Name,
    /// A conversation written or found present.
    Conversation,
    /// A message staged for the batch (written, or found present, when the
    /// batch is committed).
    Message,
    /// Nothing to write, nothing to count.
    Silent,
    Expired,
    Unsupported,
    Invalid,
    /// Sent before the window's cutoff.
    OutOfWindow,
}

struct Importer<'a, V: ImportVault> {
    vault: &'a V,
    me: String,
    /// Our ACI's UUID bytes (the peer of "Note to Self").
    me_uuid: [u8; 16],
    now_server_ms: u64,
    /// Chat items sent before this (Signal server time) are skipped.
    cutoff_ms: Option<u64>,
    peers: HashMap<u64, Peer>,
    chats: HashMap<u64, Peer>,
    /// The current batch's messages, written when it is committed.
    staged: Vec<Message>,
    /// Newest message ts per conversation in the current batch.
    last_ts: HashMap<String, u64>,
    /// Conversations the current batch created or changed (messages, names,
    /// timer).
    touched: BTreeSet<String>,
    /// Ids of the stored messages the current batch changed in place.
    changed: BTreeSet<String>,
    /// Whether our phone deleted each conversation the current batch's
    /// chat items name ([`crate::accept::deleted_on_phone`]), as read
    /// when its first item came; asked again under the lock when the
    /// batch is written.
    deleted: HashMap<String, bool>,
}

fn archive_err(e: BackupError) -> CoreError {
    // Content-free (see `BackupError`); a terminal "unverified" failure.
    CoreError::Protocol(e.to_string())
}

/// Import `frames` (a verified archive) into the vault, continuing after
/// `state.next_frame`, with `now_server_ms` (Signal server time) deciding
/// what has already expired and, when the import starts, the window's
/// cutoff ([`ImportState::begin`]: stored and committed before the first
/// frame; a resumed state keeps its cutoff). After each committed batch but
/// the last, `on_progress(done, total)` reports [`progress`] (messages
/// imported so far; those plus the skipped items). On success
/// `import/state` and the transfer key are deleted in the last commit and
/// the final counters returned (the caller reports them as `done`).
///
/// Errors: a malformed archive (past its MAC) is `CoreError::Protocol` (end
/// the transfer), after the frames read so far were committed as a last
/// batch (module docs); storage errors are returned as they are (the state of the
/// last committed batch stays for a resume).
pub async fn import<V: ImportVault>(
    vault: &V,
    own_aci: &Aci,
    frames: FrameIter<'_>,
    state: &mut ImportState,
    now_server_ms: u64,
    on_progress: &dyn Fn(u64, u64),
) -> Result<ImportCounters, CoreError> {
    if state.begin(now_server_ms) {
        // Durable before any frame: a resume uses this cutoff.
        save_state(vault.store(), state).await?;
        vault.commit().await?;
    }
    let mut im = Importer {
        vault,
        me: own_aci.service_id_string(),
        me_uuid: uuid::Uuid::from(*own_aci).into_bytes(),
        now_server_ms,
        cutoff_ms: state.cutoff_ms,
        peers: HashMap::new(),
        chats: HashMap::new(),
        staged: Vec::new(),
        last_ts: HashMap::new(),
        touched: BTreeSet::new(),
        changed: BTreeSet::new(),
        deleted: HashMap::new(),
    };
    let mut pending = 0usize;
    // Frames read (at or past `next_frame`) since the last commit.
    let mut since_commit = 0u64;
    // The first frame not yet handled by this run.
    let mut next_index = state.next_frame;
    for next in frames {
        vault.pause().await;
        let (index, frame) = match next {
            Ok(f) => f,
            Err(e) => {
                // Malformed past the MAC: finish this batch's records
                // (module docs), then end.
                if pending > 0 {
                    state.next_frame = next_index;
                    let (touched, changed) = im.commit_batch(state, End::Save).await?;
                    vault.after_batch(&touched, &changed, true).await;
                }
                return Err(archive_err(e));
            }
        };
        let write = index >= state.next_frame;
        let outcome = match frame {
            Frame::Item(frame) => match frame.item {
                Some(item) => im.frame(item, write).await?,
                None => Outcome::Silent,
            },
            Frame::Info(_) => Outcome::Silent,
        };
        if !write {
            continue;
        }
        next_index = index + 1;
        since_commit += 1;
        if matches!(
            outcome,
            Outcome::Name | Outcome::Conversation | Outcome::Message
        ) {
            state.records_written = true;
        }
        let c = &mut state.counters;
        match outcome {
            Outcome::Name => pending += 1,
            Outcome::Conversation => {
                pending += 1;
                c.conversations += 1;
            }
            Outcome::Message => {
                pending += 1;
                c.messages += 1;
            }
            Outcome::Silent => {}
            Outcome::Expired => c.skipped_expired += 1,
            Outcome::Unsupported => c.skipped_unsupported += 1,
            Outcome::Invalid => c.skipped_invalid += 1,
            Outcome::OutOfWindow => c.skipped_out_of_window += 1,
        }
        if pending >= IMPORT_BATCH || since_commit >= COMMIT_FRAMES {
            state.next_frame = next_index;
            let (touched, changed) = im.commit_batch(state, End::Save).await?;
            pending = 0;
            since_commit = 0;
            let (done, total) = progress(&state.counters);
            on_progress(done, total);
            vault.after_batch(&touched, &changed, false).await;
        }
    }
    let (touched, changed) = im.commit_batch(state, End::Clear).await?;
    vault.after_batch(&touched, &changed, true).await;
    Ok(state.counters)
}

/// How a batch ends: `import/state` saved (more to come) or deleted with
/// the transfer key (the last batch).
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Save,
    Clear,
}

/// `(messages, messages + skipped)`. Items outside the window are not in
/// the total (the user chose not to import them; see
/// [`ImportCounters::skipped_out_of_window`]).
pub fn progress(c: &ImportCounters) -> (u64, u64) {
    let skipped = c.skipped_expired + c.skipped_unsupported + c.skipped_invalid;
    (c.messages, c.messages.saturating_add(skipped))
}

impl<'a, V: ImportVault> Importer<'a, V> {
    fn store(&self) -> &EncryptedStore<V::Backend> {
        self.vault.store()
    }

    /// Map one frame; write its records only if `write` (frames of
    /// committed batches only refill the id maps). Counters are the
    /// caller's.
    async fn frame(&mut self, item: proto::frame::Item, write: bool) -> Result<Outcome, CoreError> {
        use proto::frame::Item;
        match item {
            Item::Recipient(r) => self.recipient(r, write).await,
            Item::Chat(c) => self.chat(&c, write).await,
            Item::ChatItem(ci) if write => self.chat_item(ci).await,
            Item::ChatItem(_) => Ok(Outcome::Silent),
            // Account settings, sticker packs, call log, notification
            // profiles, chat folders: nothing signal-web models.
            Item::Account(_)
            | Item::InstalledStickerPack(_)
            | Item::AdHocCall(_)
            | Item::NotificationProfile(_)
            | Item::ChatFolder(_)
            | Item::HiddenStickerPack(_)
            | Item::FavoriteStickerList(_) => Ok(Outcome::Silent),
        }
    }

    async fn recipient(&mut self, r: proto::Recipient, write: bool) -> Result<Outcome, CoreError> {
        use proto::recipient::Destination;
        if self.peers.len() >= MAX_IDS && !self.peers.contains_key(&r.id) {
            return Ok(Outcome::Invalid);
        }
        let (peer, outcome) = match r.destination {
            Some(Destination::Self_(_)) => (Peer::Me, Outcome::Silent),
            Some(Destination::ReleaseNotes(_)) => (Peer::ReleaseNotes, Outcome::Silent),
            Some(Destination::Contact(c)) => match aci_of(&c) {
                Some(uuid) => {
                    if write && self.merge_contact(uuid, &c).await? {
                        self.touched.insert(aci_string(uuid));
                    }
                    (Peer::Contact(uuid), Outcome::Name)
                }
                // PNI- or phone-number-only contacts: no conversation id
                // the live path would use; only a block of the number.
                None => {
                    let outcome = if write && c.blocked && self.block_number(&c).await? {
                        Outcome::Name
                    } else {
                        Outcome::Silent
                    };
                    (Peer::Unsupported, outcome)
                }
            },
            Some(Destination::Group(g)) => {
                let Ok(master_key) = <[u8; 32]>::try_from(g.master_key.as_slice()) else {
                    self.peers.insert(r.id, Peer::Unsupported);
                    return Ok(Outcome::Invalid);
                };
                let digest: [u8; 32] = Sha256::digest(master_key).into();
                if write {
                    let id = group_conversation_id_of(&digest);
                    if self.merge_group(&id, master_key, &g).await? {
                        self.touched.insert(id);
                    }
                }
                (Peer::Group(Rc::new(digest)), Outcome::Name)
            }
            Some(Destination::DistributionList(_) | Destination::CallLink(_)) | None => {
                (Peer::Unsupported, Outcome::Silent)
            }
        };
        self.peers.insert(r.id, peer);
        Ok(outcome)
    }

    /// Merge the archive's names into `contact/<aci>` and its flags into
    /// the acceptance record and the block lists
    /// ([`accept::apply_import_contact`]); `true` if the names or the
    /// acceptance record were written.
    async fn merge_contact(&self, uuid: [u8; 16], c: &proto::Contact) -> Result<bool, CoreError> {
        let _p = self.vault.persist_lock().lock().await;
        let aci = Aci::from_uuid_bytes(uuid);
        let names = self.merge_names(&aci.service_id_string(), c).await?;
        let (flags, _) = self.contact_flags(Some(aci), c).await?;
        Ok(names || flags)
    }

    /// A blocked contact without an ACI: its number is blocked
    /// ([`accept::apply_import_contact`]); `true` if the lists changed.
    async fn block_number(&self, c: &proto::Contact) -> Result<bool, CoreError> {
        let _p = self.vault.persist_lock().lock().await;
        Ok(self.contact_flags(None, c).await?.1)
    }

    /// [`accept::apply_import_contact`] over the stored block lists, which
    /// are read only for a blocked contact (else the lists stay untouched)
    /// and written only when changed: whether the acceptance record and
    /// whether the lists changed. The caller holds the persist lock.
    async fn contact_flags(
        &self,
        aci: Option<Aci>,
        c: &proto::Contact,
    ) -> Result<(bool, bool), CoreError> {
        let mut blocked = self.blocked_for(c.blocked).await?;
        let before = blocked.clone();
        let e164 = e164_of(c);
        let record =
            accept::apply_import_contact(self.store(), &mut blocked, aci, e164.as_deref(), c)
                .await?;
        Ok((record, self.store_if_changed(&before, &blocked).await?))
    }

    /// The stored block lists when the recipient is `blocked` (they may
    /// change), else empty ones, which the import leaves alone. Lists that
    /// do not decode (perhaps newer, perhaps the phone's) count as live
    /// empty ones: the import adds no entry, so they are never stored over.
    async fn blocked_for(&self, blocked: bool) -> Result<Blocked, CoreError> {
        if !blocked {
            return Ok(Blocked::default());
        }
        match accept::read_blocked(self.store()).await {
            Err(CoreError::Decode(_)) => Ok(Blocked {
                live: true,
                ..Blocked::default()
            }),
            r => r,
        }
    }

    /// Store `blocked` if it is not `before`; whether it was stored.
    async fn store_if_changed(
        &self,
        before: &Blocked,
        blocked: &Blocked,
    ) -> Result<bool, CoreError> {
        if blocked == before {
            return Ok(false);
        }
        accept::store_blocked(self.store(), blocked).await?;
        Ok(true)
    }

    /// Merge the archive's names into `contact/<aci>`; `true` if written.
    /// The caller holds the persist lock.
    async fn merge_names(&self, aci: &str, c: &proto::Contact) -> Result<bool, CoreError> {
        // A record that does not decode (newer version, damaged) is left
        // alone, as titles treat it: names never block the import. A
        // storage error is an error.
        let existing = match get_contact(self.store(), aci).await {
            Err(CoreError::Decode(_)) => return Ok(false),
            r => r?,
        };
        let mut merged = existing.clone().unwrap_or_default();
        let nickname = c.nickname.as_ref();
        fill(
            &mut merged.nickname_given,
            nickname.map(|n| n.given.as_str()),
        );
        fill(
            &mut merged.nickname_family,
            nickname.map(|n| n.family.as_str()),
        );
        fill(&mut merged.system_given, Some(&c.system_given_name));
        fill(&mut merged.system_family, Some(&c.system_family_name));
        fill(&mut merged.profile_given, c.profile_given_name.as_deref());
        fill(&mut merged.profile_family, c.profile_family_name.as_deref());
        if merged.e164.as_deref().is_none_or(str::is_empty)
            && let Some(n) = e164_of(c)
        {
            merged.e164 = Some(n);
        }
        if merged.profile_key.is_none()
            && let Some(k) = c
                .profile_key
                .as_deref()
                .and_then(|k| <[u8; 32]>::try_from(k).ok())
        {
            merged.profile_key = Some(k);
        }
        // Bounded as `put_contact` stores it, so an unchanged record (also
        // one with oversized archive values) is not rewritten.
        if existing.as_ref().map(bounded_contact) != Some(bounded_contact(&merged)) {
            put_contact(self.store(), aci, &merged).await?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Merge the archive's title and key into `group/<id>` and its flags
    /// into the acceptance record and the block lists
    /// ([`accept::apply_import_group`]); `true` if the group or the
    /// acceptance record were written.
    async fn merge_group(
        &self,
        id: &str,
        master_key: [u8; 32],
        g: &proto::Group,
    ) -> Result<bool, CoreError> {
        let _p = self.vault.persist_lock().lock().await;
        // First the group: storing it adopts what was known by its
        // identifier alone.
        let names = self.merge_title(id, master_key, group_title(g)).await?;
        let mut blocked = self.blocked_for(g.blocked).await?;
        let before = blocked.clone();
        let group_id = group_identifier(&master_key);
        let record =
            accept::apply_import_group(self.store(), &mut blocked, id, group_id, g).await?;
        self.store_if_changed(&before, &blocked).await?;
        Ok(names || record)
    }

    /// Merge the archive's title and key into `group/<id>`; `true` if
    /// written. The caller holds the persist lock.
    async fn merge_title(
        &self,
        id: &str,
        master_key: [u8; 32],
        title: Option<&str>,
    ) -> Result<bool, CoreError> {
        let existing = match get_group(self.store(), id).await {
            Err(CoreError::Decode(_)) => return Ok(false),
            r => r?,
        };
        let mut merged = existing.clone().unwrap_or(GroupInfo {
            title: None,
            master_key,
            state: None,
        });
        fill(&mut merged.title, title);
        let bounded = |g: &GroupInfo| g.title.as_deref().map(names::bound);
        if existing.as_ref().map(bounded) != Some(bounded(&merged)) {
            put_group(self.store(), &merged).await?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn chat(&mut self, c: &proto::Chat, write: bool) -> Result<Outcome, CoreError> {
        if self.chats.len() >= MAX_IDS && !self.chats.contains_key(&c.id) {
            return Ok(Outcome::Invalid);
        }
        let target = match self.peers.get(&c.recipient_id) {
            Some(Peer::Me) => Peer::Me,
            Some(Peer::Contact(uuid)) => Peer::Contact(*uuid),
            // The same digest, not a copy.
            Some(Peer::Group(digest)) => Peer::Group(Rc::clone(digest)),
            Some(Peer::ReleaseNotes) => Peer::ReleaseNotes,
            Some(Peer::Unsupported) => Peer::Unsupported,
            None => {
                self.chats.insert(c.id, Peer::Unsupported);
                return Ok(Outcome::Invalid);
            }
        };
        let outcome = match self.conversation_of(&target) {
            Some((id, kind, _)) => {
                if write
                    && self
                        .create_conversation(
                            &id,
                            kind,
                            c.expiration_timer_ms,
                            c.expire_timer_version,
                        )
                        .await?
                {
                    self.touched.insert(id);
                }
                Outcome::Conversation
            }
            None => Outcome::Silent,
        };
        self.chats.insert(c.id, target);
        Ok(outcome)
    }

    /// The conversation a chat with `target` writes to: its id, kind and,
    /// for a direct chat, the peer's UUID (the only author of its incoming
    /// items). `None` for release notes and unsupported chats.
    fn conversation_of(
        &self,
        target: &Peer,
    ) -> Option<(String, ConversationKind, Option<[u8; 16]>)> {
        match target {
            Peer::Me => Some((
                self.me.clone(),
                ConversationKind::Direct,
                Some(self.me_uuid),
            )),
            Peer::Contact(uuid) => Some((aci_string(*uuid), ConversationKind::Direct, Some(*uuid))),
            Peer::Group(digest) => Some((
                group_conversation_id_of(digest),
                ConversationKind::Group,
                None,
            )),
            Peer::ReleaseNotes | Peer::Unsupported => None,
        }
    }

    /// Store the conversation if it does not exist yet (its `title` is the
    /// fallback; the UI computes the shown one from the name records), with
    /// the chat's disappearing timer (`expirationTimerMs`, whole seconds)
    /// and, for a direct chat, its `expireTimerVersion`. An existing
    /// conversation takes the archive's timer by the rules of
    /// [`crate::receive`] "Disappearing timers" ([`timer_order`]): a newer
    /// or equal version replaces it; unversioned, it is adopted only when
    /// the conversation knows none. `true` if the conversation was created or
    /// its timer changed (what the UI shows).
    async fn create_conversation(
        &self,
        id: &str,
        kind: ConversationKind,
        expiration_timer_ms: Option<u64>,
        expire_timer_version: u32,
    ) -> Result<bool, CoreError> {
        let expire_timer_s = expiration_timer_ms
            .map(|ms| u32::try_from(ms / 1000).unwrap_or(u32::MAX))
            .filter(|s| *s > 0);
        // Group timers are not versioned (module docs of `receive`).
        let version = match kind {
            ConversationKind::Direct => expire_timer_version,
            ConversationKind::Group => 0,
        };
        // An undecodable name record counts as absent; a storage error is
        // returned.
        let title = match names_of(self.store(), kind, id).await? {
            Names::Contact(contact) => contact
                .as_ref()
                .and_then(names::contact_name)
                .unwrap_or_else(|| id.to_owned()),
            Names::Group(group) => names::group_title(group.as_ref(), id),
        };
        let c = Conversation {
            id: id.to_owned(),
            kind,
            title,
            last_ts: 0,
            unread: 0,
            auto_keep: false,
            expire_timer_s,
            expire_timer_version: version,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        let written = self
            .store()
            .put_encoded_if_absent(NS_CONV, id, &encode_conversation(&c)?)
            .await?;
        if written {
            return Ok(true);
        }
        // Already there (a live message came first).
        let _p = self.vault.persist_lock().lock().await;
        let Some(mut conv) = get_conversation(self.store(), id).await? else {
            return Ok(false);
        };
        let changed = match timer_order(conv.kind, conv.expire_timer_version, version) {
            TimerOrder::Newer => {
                let changed = conv.expire_timer_s != expire_timer_s;
                conv.expire_timer_s = expire_timer_s;
                conv.expire_timer_version = version;
                // The version alone is written too, but touches nothing
                // the UI shows.
                put_conversation(self.store(), &conv).await?;
                changed
            }
            TimerOrder::Unversioned
                if conv.expire_timer_s.is_none() && expire_timer_s.is_some() =>
            {
                conv.expire_timer_s = expire_timer_s;
                put_conversation(self.store(), &conv).await?;
                true
            }
            TimerOrder::Unversioned | TimerOrder::Stale => false,
        };
        Ok(changed)
    }

    async fn chat_item(&mut self, ci: proto::ChatItem) -> Result<Outcome, CoreError> {
        use proto::chat_item::{DirectionalDetails, Item};
        let target = self.chats.get(&ci.chat_id);
        if matches!(target, Some(Peer::ReleaseNotes)) {
            return Ok(Outcome::Silent);
        }
        // The window comes first (module docs): an item with a send time
        // before the cutoff is out of window whatever else it is (type
        // not shown, chat unknown or not addressable, malformed). Its send
        // time: for a standard message the original's (an edited one's
        // oldest revision, see below), else its own. No write.
        let standard = matches!(ci.item, Some(Item::StandardMessage(_)));
        let original = ci
            .revisions
            .first()
            .filter(|r| standard && r.date_sent != 0);
        let sent_ts = original.map_or(ci.date_sent, |r| r.date_sent);
        if sent_ts != 0 && self.cutoff_ms.is_some_and(|cutoff| sent_ts < cutoff) {
            return Ok(Outcome::OutOfWindow);
        }
        let Some(target) = target else {
            return Ok(Outcome::Invalid);
        };
        let (conv_id, kind, peer) = match target {
            Peer::ReleaseNotes => return Ok(Outcome::Silent),
            Peer::Unsupported => return Ok(Outcome::Unsupported),
            target => match self.conversation_of(target) {
                Some(c) => c,
                None => return Ok(Outcome::Unsupported),
            },
        };
        // Deleted on our phone (a synced DELETE): its old history never
        // comes back (signal-facts 7.3). Counted with the expired items:
        // gone on the phone.
        if self.deleted_chat(&conv_id).await? {
            return Ok(Outcome::Expired);
        }
        let (mut sm, deleted) = match ci.item {
            Some(Item::StandardMessage(sm)) => (Some(sm), false),
            // Deleted for everyone: a tombstone (below).
            Some(Item::RemoteDeletedMessage(_)) => (None, true),
            // Everything else (and unknown future item types) is not shown.
            _ => return Ok(Outcome::Unsupported),
        };
        if ci.date_sent == 0 {
            return Ok(Outcome::Invalid);
        }
        // An edited message: Signal's exporters put the latest version at
        // the top level (its `dateSent` is the last edit's) and the earlier
        // versions in `revisions`, oldest first (backup.proto field 6;
        // libsignal v0.108.1 test case
        // `valid/incoming-message-with-edits.jsonproto`: top level 3000
        // "Latest revision", revisions 1000 "Original message", 2000).
        // Signal identifies the message by its original send time (edits,
        // receipts and deletes refer to it, and the live copy carries it),
        // so id and ts come from the oldest revision (`original` and
        // `sent_ts` above); the body is the latest. Its `dateReceived`
        // likewise.
        let original_received = original
            .and_then(|r| date_received(r.directional_details.as_ref()))
            .filter(|t| *t != 0);
        let received = |own: u64| original_received.unwrap_or(if own == 0 { sent_ts } else { own });
        let (outgoing, sender, status, received_ts) = match &ci.directional_details {
            Some(DirectionalDetails::Incoming(d)) => {
                let Some(Peer::Contact(author)) = self.peers.get(&ci.author_id) else {
                    return Ok(Outcome::Invalid);
                };
                // A direct chat's incoming messages come from its peer.
                if kind == ConversationKind::Direct && peer != Some(*author) {
                    return Ok(Outcome::Invalid);
                }
                let status = if d.read {
                    MessageStatus::Read
                } else {
                    MessageStatus::Received
                };
                (
                    false,
                    aci_string(*author),
                    status,
                    received(d.date_received),
                )
            }
            Some(DirectionalDetails::Outgoing(d)) => {
                if !matches!(self.peers.get(&ci.author_id), Some(Peer::Me)) {
                    return Ok(Outcome::Invalid);
                }
                // `dateReceived`: when the phone got it (a sync message from
                // another device of ours); backup.proto: "may be different
                // from dateSent for sync messages".
                let status = send_status(&d.send_status);
                (true, self.me.clone(), status, received(d.date_received))
            }
            // Standard messages always have a direction.
            Some(DirectionalDetails::Directionless(_)) => return Ok(Outcome::Invalid),
            // Unset: a direction this version does not know (a newer
            // exporter's oneof case decodes as unset).
            None => return Ok(Outcome::Unsupported),
        };
        let expires_in_ms = ci.expires_in_ms.filter(|t| *t > 0);
        let expires_at = match (expires_in_ms, ci.expire_start_date.filter(|s| *s > 0)) {
            (Some(t), Some(start)) => Some(start.saturating_add(t)),
            _ => None,
        };
        if expires_at.is_some_and(|at| at <= self.now_server_ms) {
            return Ok(Outcome::Expired);
        }
        // The quote and the text's ranges (they are not part of the
        // payload); a tombstone has neither.
        let (quote_in, ranges_in, reactions_in) = match sm.as_mut() {
            Some(sm) => (
                sm.quote.take(),
                sm.text
                    .as_mut()
                    .map(|t| std::mem::take(&mut t.body_ranges))
                    .unwrap_or_default(),
                std::mem::take(&mut sm.reactions),
            ),
            None => (None, vec![], vec![]),
        };
        // A tombstone has no content, whatever the item carries.
        let (body, attachments) = match sm {
            Some(sm) => match payload(sm) {
                Some(p) => p,
                None => return Ok(Outcome::Invalid),
            },
            None => (String::new(), vec![]),
        };
        // The earlier versions of an edited message (`ci.revisions` of a
        // standard message, oldest first): the newest [`MAX_REVISIONS`]
        // that are well formed (a send time, some content), bodies and
        // attachments as bounded as the top level's. The top level is the
        // newest version; its send time is the last edit's.
        // Every revision's timestamp is indexed (`editidx`), kept or not, so
        // a delete naming a dropped one still finds the message.
        let stamps: Vec<u64> = if deleted {
            vec![]
        } else {
            ci.revisions
                .iter()
                .map(|r| r.date_sent)
                .filter(|t| *t != 0 && *t != sent_ts)
                .collect()
        };
        let revisions = if deleted {
            vec![]
        } else {
            revisions_of(ci.revisions)
        };
        // Set only if a revision survived the filtering (the record's
        // invariant: `edited_at` exactly when there are revisions).
        let edited_at = (!revisions.is_empty()).then_some(ci.date_sent);
        // The archive's other revision timestamps, newest first, so that
        // there are at most [`MAX_EDIT_INDEX`] index entries in all.
        let room = MAX_EDIT_INDEX.saturating_sub(revisions.len() + 1);
        let mut index_ts: Vec<u64> = Vec::new();
        for t in stamps.into_iter().rev() {
            if index_ts.len() < room
                && Some(t) != edited_at
                && !revisions.iter().any(|r| r.ts == t)
                && !index_ts.contains(&t)
            {
                index_ts.push(t);
            }
        }
        // The quote's author is the archive recipient it names: us, or a
        // contact with an ACI; any other author drops the quote (and keeps
        // the body), as live receive does for an author it cannot read.
        let quote = quote_in.and_then(|q| {
            let author = match self.peers.get(&q.author_id)? {
                Peer::Me => self.me.clone(),
                Peer::Contact(u) => aci_string(*u),
                _ => return None,
            };
            import_quote(&q, author)
        });
        // The reactions: authors resolve as quotes' do (us, or a contact
        // with an ACI), the rest as live receive validates them (facts 5.6).
        // In a direct chat only us or the peer may have reacted, as live
        // receive refuses any other reactor; a group's membership is not
        // known to the import (facts 5.6).
        let reactions = import_reactions(reactions_in, self.now_server_ms, |id| {
            match self.peers.get(&id)? {
                Peer::Me => Some(self.me.clone()),
                Peer::Contact(u) if kind == ConversationKind::Direct && peer != Some(*u) => None,
                Peer::Contact(u) => Some(aci_string(*u)),
                _ => None,
            }
        });
        let ranges = if body.is_empty() {
            vec![]
        } else {
            import_ranges(&ranges_in)
        };
        let message = Message {
            id: format!("{sender}.{}", sent_ts),
            conv_id: conv_id.clone(),
            sender,
            ts: sent_ts,
            body,
            outgoing,
            status,
            received_ts,
            attachments,
            expires_in_ms,
            expires_at,
            not_delivered: vec![],
            not_kept: None,
            revisions,
            edited_at,
            index_ts,
            deleted,
            quote,
            ranges,
            reactions,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        let ts = self.last_ts.entry(conv_id).or_insert(0);
        *ts = (*ts).max(message.ts);
        // Written with its batch ([`Self::commit_batch`]).
        self.staged.push(message);
        Ok(Outcome::Message)
    }

    /// End the batch: prefetch what its writes read (no lock held), then
    /// under the commit gate write the staged messages, the unread counts,
    /// `last_ts` and `import/state` (or delete it, `End::Clear`), and
    /// commit once before the gate is let go (module docs). Returns the
    /// conversations the batch touched and the messages it changed in place
    /// (both sorted) and starts the next batch.
    /// Whether our phone deleted conversation `conv_id`, read once per
    /// batch ([`Self::deleted`]).
    async fn deleted_chat(&mut self, conv_id: &str) -> Result<bool, CoreError> {
        if let Some(d) = self.deleted.get(conv_id) {
            return Ok(*d);
        }
        let d = crate::accept::deleted_on_phone(self.store(), conv_id).await?;
        self.deleted.insert(conv_id.to_owned(), d);
        Ok(d)
    }

    async fn commit_batch(
        &mut self,
        state: &mut ImportState,
        end: End,
    ) -> Result<(Vec<String>, Vec<String>), CoreError> {
        // A DELETE from the phone may land before the next batch.
        self.deleted.clear();
        let mut staged = std::mem::take(&mut self.staged);
        let (gate, persist) = self.prefetch_then_lock(&staged, end).await?;
        let (deletes, written, gone) = self.write_batch(&mut staged, end, persist).await?;
        // Staged messages of a chat our phone deleted meanwhile were not
        // written: counted as skipped (gone on the phone), not imported,
        // in the state this commit saves.
        let c = &mut state.counters;
        c.messages = c.messages.saturating_sub(gone);
        c.skipped_expired = c.skipped_expired.saturating_add(gone);
        // What was skipped, replaced or written is no longer needed here.
        staged
            .iter_mut()
            .for_each(|m| wipe_reactions(&mut m.reactions));
        // Stored copies the archive has as deleted: wiped in the batch's
        // commit, under the gate (the persist lock is taken again inside,
        // gate first as the receiver does), so a crash never leaves the
        // batch done and the copy alive.
        if !deletes.is_empty() || !written.is_empty() {
            let now = self.now_server_ms;
            let settled = self.vault.settle_stored(&deletes, &written, now).await?;
            self.touched.extend(settled.conversations);
            self.changed.extend(settled.messages);
        }
        match end {
            End::Save => save_state(self.store(), state).await?,
            End::Clear => clear_state(self.store()).await?,
        }
        self.vault.commit_held(&gate).await?;
        drop(gate);
        Ok((
            std::mem::take(&mut self.touched).into_iter().collect(),
            std::mem::take(&mut self.changed).into_iter().collect(),
        ))
    }

    /// Prefetch, then take the commit gate and the persist lock (in that
    /// order) for [`Self::write_batch`]. Waiting for either lock yields,
    /// so a prefetched entry may have been evicted meanwhile: the
    /// backend's eviction count is taken before the prefetch and compared
    /// once both locks are held; if it moved, both are let go and the keys
    /// prefetched again (entries still cached are answered locally, the
    /// evicted ones in one round) before trying again, at most
    /// [`PREFETCH_TRIES`] times. After that the batch goes on: a read under
    /// the gate then asks the vault, slower but correct. No relay round
    /// trip is made while either lock is held here.
    async fn prefetch_then_lock(
        &self,
        staged: &[Message],
        end: End,
    ) -> Result<(MutexGuard<'a, ()>, MutexGuard<'a, ()>), CoreError> {
        let vault: &'a V = self.vault;
        let mut tries = 1;
        loop {
            let before = self.store().evictions();
            self.prefetch(staged, end).await?;
            let gate = vault.commit_gate().lock().await;
            let persist = vault.persist_lock().lock().await;
            if self.store().evictions() == before || tries >= PREFETCH_TRIES {
                return Ok((gate, persist));
            }
            drop(persist);
            drop(gate);
            tries += 1;
        }
    }

    /// Load every record [`Self::write_batch`] reads into the vault
    /// client's cache, in one go: each staged message's `msgidx` and `msg`
    /// entries, the conversations of the batch and, for the last batch,
    /// the account (whose transfer key [`clear_state`] deletes).
    async fn prefetch(&self, staged: &[Message], end: End) -> Result<(), CoreError> {
        let ns: Vec<String> = staged.iter().map(|m| msg_ns(&m.conv_id)).collect();
        let mut keys: BTreeSet<(&str, &str)> = BTreeSet::new();
        for (m, ns) in staged.iter().zip(&ns) {
            keys.insert((NS_MSGIDX, &m.id));
            keys.insert((ns, &m.id));
        }
        let edit_keys: Vec<String> = staged
            .iter()
            .flat_map(edit_index_keys)
            .chain(staged.iter().filter(|m| m.deleted).map(|m| m.id.clone()))
            .collect();
        for k in &edit_keys {
            keys.insert((NS_EDITIDX, k));
        }
        // The replies waiting for a message of the batch, by any of its
        // timestamps (the settle step after the batch reads one entry
        // each), and the entry a flagged quote of the batch is indexed
        // under.
        let quotes: Vec<String> = staged
            .iter()
            .filter_map(|m| m.quote.as_ref().filter(|q| q.target_ts > 0))
            .map(quote_key)
            .collect();
        for k in &quotes {
            // Flagged (absent original) or copied (stored original).
            keys.insert((NS_QUOTEIDX, k));
            keys.insert((NS_QUOTEDBY, k));
        }
        let waiting: Vec<String> = staged
            .iter()
            .flat_map(|m| std::iter::once(m.id.clone()).chain(edit_index_keys(m)))
            .collect();
        for k in &waiting {
            keys.insert((NS_QUOTEIDX, k));
        }
        for id in self.last_ts.keys() {
            keys.insert((NS_CONV, id));
            // Whether our phone deleted it, asked again under the lock.
            keys.insert((crate::accept::NS_ACCEPT, id));
        }
        if end == End::Clear {
            keys.insert((NS_CLIENT, K_ACCOUNT));
        }
        if keys.is_empty() {
            return Ok(());
        }
        let keys: Vec<(&str, &str)> = keys.into_iter().collect();
        self.store().prefetch(&keys).await?;
        self.prefetch_stored_edit_keys(staged).await?;
        let tombs: Vec<String> = staged
            .iter()
            .filter(|m| m.deleted)
            .map(|m| m.id.clone())
            .collect();
        self.prefetch_chains(&tombs, true).await?;
        // The replies the settle step re-copies (their `msgidx` entries and
        // records), read under the gate after the batch's writes, and the
        // `quotedby` entry it indexes the copied ones under: only where
        // replies wait.
        let mut replies: Vec<String> = vec![];
        let mut copied_keys: Vec<&str> = vec![];
        for k in &waiting {
            let ids = read_quote_index(self.store(), k).await?;
            if !ids.is_empty() {
                copied_keys.push(k);
                replies.extend(ids);
            }
        }
        if !copied_keys.is_empty() {
            let keys: Vec<(&str, &str)> = copied_keys.iter().map(|k| (NS_QUOTEDBY, *k)).collect();
            self.store().prefetch(&keys).await?;
        }
        self.prefetch_records(&replies).await?;
        // The originals the batch's quotes look for.
        self.prefetch_chains(&quotes, false).await
    }

    /// The `msgidx` entries of the messages `ids`, then their records: two
    /// rounds, no lock held.
    async fn prefetch_records(&self, ids: &[String]) -> Result<(), CoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        let keys: Vec<(&str, &str)> = ids.iter().map(|id| (NS_MSGIDX, id.as_str())).collect();
        self.store().prefetch(&keys).await?;
        let mut records: Vec<(String, &str)> = vec![];
        for id in ids {
            if let Some(conv) = self.store().get::<String>(NS_MSGIDX, id).await? {
                records.push((msg_ns(&conv), id));
            }
        }
        let keys: Vec<(&str, &str)> = records.iter().map(|(ns, id)| (ns.as_str(), *id)).collect();
        self.store().prefetch(&keys).await
    }

    /// The `editidx` entries of the stored copies of the staged messages (a
    /// refresh drops the keys the new version lacks, and only those that
    /// name the copy: one read per key), and the `quoteidx` entry of a
    /// stored copy's flagged quote (a refresh without a quote drops it).
    async fn prefetch_stored_edit_keys(&self, staged: &[Message]) -> Result<(), CoreError> {
        let mut edit_keys: Vec<String> = vec![];
        let mut quote_keys: Vec<String> = vec![];
        let mut quoted_keys: Vec<String> = vec![];
        for m in staged {
            if let Some(s) = get_message(self.store(), &m.conv_id, &m.id).await? {
                edit_keys.extend(edit_index_keys(&s));
                quote_keys.extend(index_key_of(&s));
                quoted_keys.extend(quoted_by_key_of(&s));
            }
        }
        let keys: Vec<(&str, &str)> = edit_keys
            .iter()
            .map(|k| (NS_EDITIDX, k.as_str()))
            .chain(quote_keys.iter().map(|k| (NS_QUOTEIDX, k.as_str())))
            .chain(quoted_keys.iter().map(|k| (NS_QUOTEDBY, k.as_str())))
            .collect();
        self.store().prefetch(&keys).await
    }

    /// What looking up the messages `ids` (`<author>.<ts>`) reads: first
    /// the chain [`locate_target`] follows (`msgidx` of the id, else `editidx`
    /// and the original's `msgidx`), then the record found. For the
    /// archive's tombstones (`wipe`) also what the later wipe reads: the
    /// kept-index entries of the record's attachments, its `editidx` keys
    /// and the `quoteidx` entry of its flagged quote. Rounds of one level
    /// each, no lock held.
    async fn prefetch_chains(&self, ids: &[String], wipe: bool) -> Result<(), CoreError> {
        if ids.is_empty() {
            return Ok(());
        }
        // Level 0: the ids' own entries.
        let keys: Vec<(&str, &str)> = ids
            .iter()
            .flat_map(|m| [(NS_MSGIDX, m.as_str()), (NS_EDITIDX, m.as_str())])
            .collect();
        self.store().prefetch(&keys).await?;
        // Level 1: the original's `msgidx`.
        let mut originals: Vec<String> = vec![];
        for id in ids {
            if self.store().get::<String>(NS_MSGIDX, id).await?.is_none()
                && let Some(orig) = self.store().get::<String>(NS_EDITIDX, id).await?
            {
                originals.push(orig);
            }
        }
        let keys: Vec<(&str, &str)> = originals.iter().map(|o| (NS_MSGIDX, o.as_str())).collect();
        self.store().prefetch(&keys).await?;
        // Level 2: the records.
        let mut targets: Vec<(String, String)> = vec![];
        for id in ids {
            if let Some(conv) = self.store().get::<String>(NS_MSGIDX, id).await? {
                targets.push((conv, id.clone()));
            }
        }
        for o in &originals {
            if let Some(conv) = self.store().get::<String>(NS_MSGIDX, o).await? {
                targets.push((conv, o.clone()));
            }
        }
        let nss: Vec<String> = targets.iter().map(|(c, _)| msg_ns(c)).collect();
        let keys: Vec<(&str, &str)> = nss
            .iter()
            .zip(&targets)
            .map(|(ns, (_, id))| (ns.as_str(), id.as_str()))
            .collect();
        self.store().prefetch(&keys).await?;
        if !wipe {
            return Ok(());
        }
        // Level 3: what wiping each record reads.
        let mut kept: Vec<String> = vec![];
        let mut edit_keys: Vec<String> = vec![];
        let mut quote_keys: Vec<String> = vec![];
        let mut quoted_keys: Vec<String> = vec![];
        let mut own_keys: Vec<String> = vec![];
        for (conv, id) in &targets {
            if let Some(m) = get_message(self.store(), conv, id).await? {
                // The wipe reads each `editidx` key to delete its own only.
                edit_keys.extend(edit_index_keys(&m));
                quote_keys.extend(index_key_of(&m));
                // Its replies' entries, and its own as a reply.
                quoted_keys.extend(quoted_by_keys(&m));
                own_keys.extend(quoted_by_key_of(&m));
                kept.extend(
                    (0u32..)
                        .take(m.attachments.len().min(MAX_ATTACHMENTS_PER_MESSAGE))
                        .map(|i| crate::kept::attachment_id(&m.id, i)),
                );
            }
        }
        let keys: Vec<(&str, &str)> = kept
            .iter()
            .map(|k| (crate::kept::NS_KEPT_INDEX, k.as_str()))
            .chain(edit_keys.iter().map(|k| (NS_EDITIDX, k.as_str())))
            .chain(quote_keys.iter().map(|k| (NS_QUOTEIDX, k.as_str())))
            .chain(quoted_keys.iter().map(|k| (NS_QUOTEDBY, k.as_str())))
            .chain(own_keys.iter().map(|k| (NS_QUOTEDBY, k.as_str())))
            .collect();
        self.store().prefetch(&keys).await?;
        // Levels 4 and 5: the replies whose copied quotes the wipe clears.
        let mut replies: Vec<String> = vec![];
        for k in &quoted_keys {
            replies.extend(read_quoted_by(self.store(), k).await?.ids);
        }
        self.prefetch_records(&replies).await
    }

    /// Write the staged messages, their unread counts and `last_ts` (the
    /// caller holds the commit gate and hands over the persist lock,
    /// `persist`, for the conversations' read-modify-write; it is let go
    /// on return, before `import/state` and the commit).
    ///
    /// Every read comes first, every write after: after the prefetch the
    /// reads are answered from the cache, but should one have to ask the
    /// vault and fail, nothing of the batch is buffered yet for a later
    /// live commit to flush. The writes then only fail with the session
    /// (which commits nothing more).
    ///
    /// As the live path: index first, message last (its presence means
    /// "stored"); both put-if-absent, so a stored message (live, or an
    /// earlier run) is never replaced, and an archive duplicate is written
    /// once. An unread incoming message raises its conversation's `unread`,
    /// once per message written here. A conversation's `last_ts` only
    /// grows; each changed conversation is written once.
    async fn write_batch(
        &mut self,
        staged: &mut [Message],
        end: End,
        persist: MutexGuard<'a, ()>,
    ) -> Result<(Vec<StoredRef>, Vec<StoredRef>, u64), CoreError> {
        let _p = persist;
        // Reads. Chats our phone deleted while the batch was staged: none
        // of their staged messages is written (the receiver's wipe holds
        // this lock, so it either came before these reads or comes after
        // the batch's commit, which a DELETE then wipes).
        let mut deleted_chats: HashSet<String> = HashSet::new();
        for id in staged.iter().map(|m| &m.conv_id).chain(self.last_ts.keys()) {
            if !deleted_chats.contains(id)
                && crate::accept::deleted_on_phone(self.store(), id).await?
            {
                deleted_chats.insert(id.clone());
            }
        }
        let mut plans = Vec::with_capacity(staged.len());
        for m in staged.iter() {
            self.store().get_with(NS_MSGIDX, &m.id, |_| Ok(())).await?;
            let stored = get_message(self.store(), &m.conv_id, &m.id).await?;
            for k in edit_index_keys(m) {
                self.store().get_with(NS_EDITIDX, &k, |_| Ok(())).await?;
            }
            plans.push(if m.deleted {
                self.plan_tombstone(m, stored).await?
            } else {
                match stored {
                    None => Plan::Write,
                    Some(s) => match refresh_of(m, s) {
                        None => Plan::Skip,
                        Some(newer) => {
                            // The stored copy's keys the new version lacks go,
                            // but only those that name the copy (another
                            // message may own an entry of the same timestamp):
                            // the owners are read now, before any write.
                            let new_keys = edit_index_keys(&newer.1);
                            let mut drop = vec![];
                            for k in edit_index_keys(&newer.0) {
                                if new_keys.contains(&k) {
                                    continue;
                                }
                                let owner = self.store().get::<String>(NS_EDITIDX, &k).await?;
                                if owner.as_deref() == Some(newer.0.id.as_str()) {
                                    drop.push(k);
                                }
                            }
                            Plan::Refresh(newer, drop)
                        }
                    },
                }
            });
        }
        // The quotes: stored messages the batch's tombstones are about to
        // wipe count as deleted already, so no reply copies from them (the
        // wipes come after the writes, in `settle_stored`). Each new
        // message's quote is settled against what is stored now (a reply
        // whose original is in the archive too is flagged and indexed, and
        // settled after the batch's writes); the `quoteidx` entries the
        // batch changes are read here, written after the messages.
        let wiped: HashSet<String> = plans
            .iter()
            .filter_map(|p| match p {
                Plan::Delete(id) => Some(id.clone()),
                _ => None,
            })
            .collect();
        let mut index = QuoteIndexEdits::default();
        let mut quoted = QuotedByEdits::default();
        let mut to_index = vec![Settle::Unindexed; staged.len()];
        for (i, m) in staged.iter_mut().enumerate() {
            match &plans[i] {
                Plan::Write if m.quote.is_some() => {
                    to_index[i] = settle_imported_quote(self.store(), m, &wiped).await?;
                    match to_index[i] {
                        Settle::Missing => {
                            if let Some(k) = index_key_of(m) {
                                index.load(self.store(), &k).await?;
                            }
                        }
                        Settle::Copied => {
                            if let Some(k) = quoted_by_key_of(m) {
                                quoted.load(self.store(), &k).await?;
                            }
                        }
                        Settle::Unindexed => {}
                    }
                }
                // A version without a quote drops the stored one, and its
                // entry.
                Plan::Refresh(newer, _) if newer.1.quote.is_none() => {
                    if let Some(k) = index_key_of(&newer.0) {
                        index.load(self.store(), &k).await?;
                    }
                    if let Some(k) = quoted_by_key_of(&newer.0) {
                        quoted.load(self.store(), &k).await?;
                    }
                }
                _ => {}
            }
        }
        let staged: &[Message] = staged;
        let mut convs: HashMap<String, Conversation> = HashMap::new();
        for id in self.last_ts.keys() {
            if let Some(c) = get_conversation(self.store(), id).await? {
                convs.insert(id.clone(), c);
            }
        }
        if end == End::Clear {
            // Read by `clear_state` after this.
            self.store()
                .get_with(NS_CLIENT, K_ACCOUNT, |_| Ok(()))
                .await?;
        }
        // Writes.
        let mut changed: BTreeSet<String> = BTreeSet::new();
        let mut deletes: Vec<StoredRef> = vec![];
        // The messages written or updated here: early deletes and edits
        // held by the receiver are applied to them afterwards.
        let mut written_refs: Vec<StoredRef> = vec![];
        let written_ref = |m: &Message| StoredRef {
            conv_id: m.conv_id.clone(),
            author: m.sender.clone(),
            ts: m.ts,
            stamps: stamps_of(m),
        };
        // An id the archive carries twice in this batch: the first copy is
        // written, the repeat is skipped (no second expiry entry, no
        // second count), as a repeat in a later batch finds it stored.
        let mut handled: HashSet<&str> = HashSet::new();
        // Staged messages not written because our phone deleted their chat.
        let mut gone: u64 = 0;
        for (i, (message, plan)) in staged.iter().zip(plans).enumerate() {
            let conv_id = &message.conv_id;
            if deleted_chats.contains(conv_id) {
                gone += 1;
                continue;
            }
            if !handled.insert(&message.id) {
                continue;
            }
            // The archive's tombstone of a message stored under another
            // timestamp (an edit's) or alive: nothing of it is written
            // (no second record, no index entry); the stored one is wiped.
            if let Plan::Delete(_) = plan {
                deletes.push(StoredRef {
                    conv_id: conv_id.clone(),
                    author: message.sender.clone(),
                    ts: message.ts,
                    stamps: vec![],
                });
                continue;
            }
            self.store()
                .put_if_absent(NS_MSGIDX, &message.id, conv_id)
                .await?;
            // A stored copy (live) wins and keeps its own timer entries,
            // a tombstone stays one. Else the timer is indexed before the
            // message is written; the gate keeps a live copy from landing
            // in between.
            match plan {
                Plan::Skip => continue,
                Plan::Refresh(newer, drop) => {
                    // The archive has a newer version of the stored copy:
                    // its body and revisions replace the stored ones (its
                    // attachments stay, as edits keep them). The old index
                    // entries the new set lacks go (`drop`, read above).
                    for k in &drop {
                        self.store().delete(NS_EDITIDX, k).await?;
                    }
                    put_edit_index(self.store(), &newer.1).await?;
                    put_message(self.store(), &newer.1).await?;
                    if newer.1.quote.is_none() {
                        if let Some(k) = index_key_of(&newer.0) {
                            index.remove(&k, &newer.1.id);
                        }
                        if let Some(k) = quoted_by_key_of(&newer.0) {
                            quoted.remove(&k, &newer.1.id);
                        }
                    }
                    written_refs.push(written_ref(message));
                    self.touched.insert(conv_id.clone());
                    // A screen may still show the stale copy.
                    self.changed.insert(newer.1.id.clone());
                    continue;
                }
                Plan::Write => {}
                Plan::Delete(_) => unreachable!("handled above"),
            }
            expiry::track_new(self.store(), message).await?;
            let written = self
                .store()
                .put_encoded_if_absent(&msg_ns(conv_id), &message.id, &encode_message(message)?)
                .await?;
            if !written {
                continue;
            }
            // We wrote in this chat (`sentin`, as live sends note it).
            if message.outgoing {
                crate::receive::note_sent_in(self.store(), conv_id).await?;
            }
            // A flagged reply to a message not stored (yet) is indexed under
            // it, a copied one under its original, as live receive does.
            match to_index[i] {
                Settle::Missing => {
                    if let Some(k) = index_key_of(message) {
                        index.add(&k, &message.id);
                    }
                }
                Settle::Copied => {
                    if let Some(k) = quoted_by_key_of(message) {
                        quoted.add(&k, &message.id);
                    }
                }
                Settle::Unindexed => {}
            }
            // The edits' index, as live edits write it (only for the copy
            // written here: a stored copy keeps its own, and nothing of
            // imported content comes back with it).
            put_edit_index(self.store(), message).await?;
            written_refs.push(written_ref(message));
            // Unread on the phone: counted, so opening the chat marks it
            // read here (and syncs that). Read ones are imported as Read.
            if !message.outgoing
                && !message.deleted
                && message.status == MessageStatus::Received
                && let Some(c) = convs.get_mut(conv_id)
            {
                c.unread = c.unread.saturating_add(1);
                changed.insert(conv_id.clone());
            }
            // The media index entries, in the message's commit. Only for
            // the copy written here: a stored copy has its own.
            media::put_for_message(self.store(), message).await?;
            self.touched.insert(conv_id.clone());
        }
        index.flush(self.store()).await?;
        quoted.flush(self.store()).await?;
        for (id, ts) in self.last_ts.drain() {
            if deleted_chats.contains(&id) {
                continue;
            }
            if let Some(c) = convs.get_mut(&id)
                && c.last_ts < ts
            {
                c.last_ts = ts;
                changed.insert(id.clone());
                self.touched.insert(id);
            }
        }
        for id in changed {
            put_conversation(self.store(), &convs[&id]).await?;
        }
        Ok((deletes, written_refs, gone))
    }

    /// What to do with the archive's tombstone `m`, given the copy stored
    /// under its own id (if any): a stored tombstone stays; a stored live
    /// copy, found by id or through `editidx` (the archive's timestamp may
    /// be the last edit's), is wiped by the caller; else `m` is written.
    async fn plan_tombstone(
        &self,
        m: &Message,
        stored: Option<Message>,
    ) -> Result<Plan, CoreError> {
        let found = match stored {
            Some(s) => Some(s),
            None => match locate_target(self.store(), &m.sender, m.ts).await? {
                Located::Found(s) => Some(*s),
                _ => None,
            },
        };
        Ok(match found {
            None => Plan::Write,
            Some(s) if s.deleted => Plan::Skip,
            Some(s) if s.conv_id == m.conv_id && s.sender == m.sender => Plan::Delete(s.id),
            // Not that conversation's or author's: as any other id clash,
            // the first write wins.
            Some(_) => Plan::Write,
        })
    }
}

/// What the batch does with one staged message.
enum Plan {
    /// Not stored: written.
    Write,
    /// Stored (a live copy, or a tombstone): left as it is.
    Skip,
    /// The archive's tombstone of a stored live message (this id): that one
    /// is wiped.
    Delete(String),
    /// Stored and older than the archive's version: (stored, updated).
    /// And the `editidx` keys of the stored copy to delete (its own, which the
    /// new version lacks).
    Refresh(Box<(Message, Message)>, Vec<String>),
}

/// The timestamps other than its own that `m` may be named by (an edit's,
/// as `editidx` indexes them): `edited_at`, the revisions' and `index_ts`,
/// deduplicated.
fn stamps_of(m: &Message) -> Vec<u64> {
    let mut out: Vec<u64> = vec![];
    for ts in m
        .revisions
        .iter()
        .map(|r| r.ts)
        .chain(m.edited_at)
        .chain(m.index_ts.iter().copied())
        .filter(|ts| *ts != m.ts)
    {
        if !out.contains(&ts) {
            out.push(ts);
        }
    }
    out
}

/// The `quoteidx` entries a batch changes: each is read (before the batch's
/// first write) into memory, changed there, and written once at the end.
/// An entry holds at most [`MAX_QUOTE_REPLIES`] ids, as live receive keeps
/// it.
#[derive(Default)]
struct QuoteIndexEdits {
    ids: HashMap<String, Vec<String>>,
    dirty: BTreeSet<String>,
}

impl QuoteIndexEdits {
    /// Read the entry `key` (once).
    async fn load<B: KvBackend + Clone>(
        &mut self,
        store: &EncryptedStore<B>,
        key: &str,
    ) -> Result<(), CoreError> {
        if !self.ids.contains_key(key) {
            self.ids
                .insert(key.to_owned(), read_quote_index(store, key).await?);
        }
        Ok(())
    }

    /// Add `id` under the loaded entry `key`, if there is room.
    fn add(&mut self, key: &str, id: &str) {
        let Some(ids) = self.ids.get_mut(key) else {
            return;
        };
        if ids.len() >= MAX_QUOTE_REPLIES || ids.iter().any(|i| i == id) {
            return;
        }
        ids.push(id.to_owned());
        self.dirty.insert(key.to_owned());
    }

    /// Take `id` out of the loaded entry `key`.
    fn remove(&mut self, key: &str, id: &str) {
        let Some(ids) = self.ids.get_mut(key) else {
            return;
        };
        if let Some(i) = ids.iter().position(|i| i == id) {
            ids.remove(i);
            self.dirty.insert(key.to_owned());
        }
    }

    /// Write the changed entries (buffered); an empty one is deleted.
    async fn flush<B: KvBackend + Clone>(self, store: &EncryptedStore<B>) -> Result<(), CoreError> {
        for key in &self.dirty {
            let ids = &self.ids[key];
            if ids.is_empty() {
                store.delete(NS_QUOTEIDX, key).await?;
            } else {
                store.put(NS_QUOTEIDX, key, ids).await?;
            }
        }
        Ok(())
    }
}

/// The `quotedby` entries a batch changes, as [`QuoteIndexEdits`] does for
/// `quoteidx`: read before the batch's first write, changed in memory,
/// written once at the end ([`QuotedBy`]: at most [`MAX_QUOTE_REPLIES`]
/// ids, then the entry overflows).
#[derive(Default)]
struct QuotedByEdits {
    entries: HashMap<String, QuotedBy>,
    dirty: BTreeSet<String>,
}

impl QuotedByEdits {
    /// Read the entry `key` (once).
    async fn load<B: KvBackend + Clone>(
        &mut self,
        store: &EncryptedStore<B>,
        key: &str,
    ) -> Result<(), CoreError> {
        if !self.entries.contains_key(key) {
            self.entries
                .insert(key.to_owned(), read_quoted_by(store, key).await?);
        }
        Ok(())
    }

    /// Add `id` under the loaded entry `key`.
    fn add(&mut self, key: &str, id: &str) {
        if let Some(e) = self.entries.get_mut(key)
            && e.add(id)
        {
            self.dirty.insert(key.to_owned());
        }
    }

    /// Take `id` out of the loaded entry `key`.
    fn remove(&mut self, key: &str, id: &str) {
        let Some(e) = self.entries.get_mut(key) else {
            return;
        };
        if let Some(i) = e.ids.iter().position(|i| i == id) {
            e.ids.remove(i);
            self.dirty.insert(key.to_owned());
        }
    }

    /// Write the changed entries (buffered).
    async fn flush<B: KvBackend + Clone>(self, store: &EncryptedStore<B>) -> Result<(), CoreError> {
        for key in &self.dirty {
            write_quoted_by(store, key, &self.entries[key]).await?;
        }
        Ok(())
    }
}

/// The stored copy `s` with the archive's newer version `m`'s body,
/// revisions and `edited_at`, if `m` is newer (its newest timestamp is
/// greater than the stored one's) and `s` is not deleted. `(s, updated)`.
fn refresh_of(m: &Message, s: Message) -> Option<Box<(Message, Message)>> {
    let newest = |m: &Message| m.edited_at.unwrap_or(m.ts);
    if s.deleted || newest(m) <= newest(&s) {
        return None;
    }
    let mut updated = s.clone();
    // The ranges belong to the body they came with. The quote follows an
    // edit's rule (`handleEditMessage` L194-208): a version without one
    // drops it; with one, the stored quote stays (it is never replaced, and
    // never added).
    updated.ranges = m.ranges.clone();
    // The stored copy's reactions stay: they are the fresher state (facts
    // 5.6), and `updated` is its clone.
    if m.quote.is_none()
        && let Some(mut q) = updated.quote.take()
    {
        // The copy's strings are dropped: wiped first.
        crate::receive::wipe_quote(&mut q);
    }
    let mut old_body = std::mem::take(&mut updated.body);
    zeroize::Zeroize::zeroize(&mut old_body);
    updated.body = m.body.clone();
    updated.revisions = m.revisions.clone();
    updated.edited_at = m.edited_at;
    updated.index_ts = m.index_ts.clone();
    Some(Box::new((s, updated)))
}

/// The UUID bytes of the contact's ACI, if it has a valid one.
fn aci_of(c: &proto::Contact) -> Option<[u8; 16]> {
    c.aci.as_deref()?.try_into().ok()
}

/// A contact's phone number as stored (`+<digits>`); 0 is none.
fn e164_of(c: &proto::Contact) -> Option<String> {
    c.e164.filter(|n| *n != 0).map(|n| format!("+{n}"))
}

/// `dateReceived` of an incoming or outgoing item (0: unset).
fn date_received(d: Option<&proto::chat_item::DirectionalDetails>) -> Option<u64> {
    use proto::chat_item::DirectionalDetails as D;
    match d? {
        D::Incoming(d) => Some(d.date_received),
        D::Outgoing(d) => Some(d.date_received),
        D::Directionless(_) => None,
    }
}

/// `snapshot.title` of a group.
fn group_title(g: &proto::Group) -> Option<&str> {
    use proto::group::group_attribute_blob::Content;
    match g.snapshot.as_ref()?.title.as_ref()?.content.as_ref()? {
        Content::Title(t) => Some(t),
        _ => None,
    }
}

/// Fill an empty `dst` with a non-blank `src`; never replace a value.
fn fill(dst: &mut Option<String>, src: Option<&str>) {
    if dst.as_deref().is_some_and(|d| !d.trim().is_empty()) {
        return;
    }
    if let Some(s) = src.filter(|s| !s.trim().is_empty()) {
        *dst = Some(s.to_owned());
    }
}

/// The name fields as `put_contact` stores them, and the profile key.
fn bounded_contact(c: &ContactNames) -> (Vec<Option<String>>, Option<[u8; 32]>) {
    let f = |v: &Option<String>| v.as_deref().map(names::bound);
    (
        vec![
            f(&c.nickname_given),
            f(&c.nickname_family),
            f(&c.system_given),
            f(&c.system_family),
            f(&c.profile_given),
            f(&c.profile_family),
            f(&c.e164),
        ],
        c.profile_key,
    )
}

/// The best delivery state over all recipients: read (or viewed) >
/// delivered > sent. With none of those: failed if any recipient failed or
/// is still pending (an unset status counts as pending, per backup.proto):
/// this device will never send it. Only skipped recipients, or none at all
/// (Note to Self) → sent.
fn send_status(statuses: &[proto::SendStatus]) -> MessageStatus {
    use proto::send_status::DeliveryStatus as D;
    let mut best: Option<MessageStatus> = None;
    let mut failed = false;
    let mut pending = false;
    for s in statuses {
        let st = match s.delivery_status {
            Some(D::Read(_) | D::Viewed(_)) => MessageStatus::Read,
            Some(D::Delivered(_)) => MessageStatus::Delivered,
            Some(D::Sent(_)) => MessageStatus::Sent,
            Some(D::Failed(_)) => {
                failed = true;
                continue;
            }
            Some(D::Pending(_)) | None => {
                pending = true;
                continue;
            }
            Some(D::Skipped(_)) => continue,
        };
        best = Some(match best {
            Some(b) if !b.is_upgrade(st) => b,
            _ => st,
        });
    }
    match best {
        Some(b) => b,
        None if failed || pending => MessageStatus::Failed,
        None => MessageStatus::Sent,
    }
}

/// Body and attachments of a standard message, or `None` if it has neither.
/// The body is bounded like a live one (over [`MAX_BODY_BYTES`]: shortened
/// with the "text shortened" marker; the full text is the `longText`
/// attachment, kept as an attachment like the live path does). At most
/// [`MAX_ATTACHMENTS_PER_MESSAGE`] attachments; link previews
/// are dropped. The quote, the reactions and the body ranges are taken from
/// the item by the caller, a revision's are dropped (an older version has none, as
/// when live receive copies a version).
fn payload(sm: proto::StandardMessage) -> Option<(String, Vec<AttachmentRef>)> {
    let body = sm.text.map(|t| t.body).unwrap_or_default();
    let body = if body.len() > MAX_BODY_BYTES {
        shorten(&body)
    } else {
        body
    };
    let pointers = sm
        .attachments
        .iter()
        .filter_map(|a| a.pointer.as_ref().map(|p| (p, flags(a.flag))))
        .chain(sm.long_text.as_ref().map(|p| (p, 0)));
    let attachments: Vec<AttachmentRef> = pointers
        .take(MAX_ATTACHMENTS_PER_MESSAGE)
        .map(|(p, f)| attachment(p, f))
        .collect();
    if body.is_empty() && attachments.is_empty() {
        return None;
    }
    Some((body, attachments))
}

/// The revisions of an edited standard message from the archive's
/// `revisions` (oldest first): the newest [`MAX_REVISIONS`] of those with a
/// send time and a standard message with a body or attachments (payload
/// rules of the top level).
fn revisions_of(items: Vec<proto::ChatItem>) -> Vec<Revision> {
    // From the newest, stopping at the bound.
    let mut revs: Vec<Revision> = items
        .into_iter()
        .rev()
        .filter(|r| r.date_sent != 0)
        .filter_map(|r| match r.item {
            Some(proto::chat_item::Item::StandardMessage(mut sm)) => {
                // Its own ranges, bounded as live receive bounds them (none
                // without text, as the top level).
                let ranges_in = sm
                    .text
                    .as_mut()
                    .map(|t| std::mem::take(&mut t.body_ranges))
                    .unwrap_or_default();
                payload(sm).map(|(body, attachments)| Revision {
                    ts: r.date_sent,
                    ranges: if body.is_empty() {
                        vec![]
                    } else {
                        import_ranges(&ranges_in)
                    },
                    body,
                    attachments,
                })
            }
            _ => None,
        })
        .take(MAX_REVISIONS)
        .collect();
    revs.reverse();
    revs
}

/// `MessageAttachment.Flag` → `AttachmentPointer.flags` bits (voice 1,
/// borderless 2, gif 8).
fn flags(flag: i32) -> u32 {
    use proto::message_attachment::Flag;
    match Flag::try_from(flag) {
        Ok(Flag::VoiceMessage) => 1,
        Ok(Flag::Borderless) => 2,
        Ok(Flag::Gif) => 8,
        _ => 0,
    }
}

/// An archive `FilePointer` as an [`AttachmentRef`]. With a usable transit
/// locator (64-byte key, CDN 0/2/3 locator, 32-byte plaintext hash or
/// encrypted digest) it can be opened like a live one; otherwise it is
/// kept without a locator ([`AttachmentRef::is_unavailable`]): shown, not
/// downloadable. Strings are bounded as on the live path.
fn attachment(p: &proto::FilePointer, flags: u32) -> AttachmentRef {
    let mut r = AttachmentRef {
        cdn_number: 0,
        cdn_id: None,
        cdn_key: None,
        key: [0; 64],
        integrity: Integrity::EncryptedDigest(vec![]),
        size: p.locator_info.as_ref().map_or(0, |l| l.size),
        content_type: match p.content_type.as_deref() {
            Some(t) if !t.is_empty() && t.len() <= MAX_CONTENT_TYPE_BYTES => t.to_owned(),
            _ => APPLICATION_OCTET_STREAM.into(),
        },
        file_name: bounded(p.file_name.as_deref()),
        width: p.width.unwrap_or(0),
        height: p.height.unwrap_or(0),
        blur_hash: p
            .blur_hash
            .as_ref()
            .filter(|s| !s.is_empty() && s.chars().count() <= MAX_BLUR_HASH_CHARS)
            .cloned(),
        caption: bounded(p.caption.as_deref()),
        upload_ts: 0,
        flags,
        audio: None,
    };
    if let Some(l) = &p.locator_info {
        locate(&mut r, l);
    }
    r
}

fn bounded(s: Option<&str>) -> Option<String> {
    s.filter(|s| !s.is_empty() && s.len() <= MAX_BODY_BYTES)
        .map(str::to_owned)
}

/// Set the transit locator, key and integrity of `r` from `l`, all or
/// nothing.
fn locate(r: &mut AttachmentRef, l: &proto::file_pointer::LocatorInfo) {
    use proto::file_pointer::locator_info::IntegrityCheck;
    let (Some(cdn_key), Some(cdn_number)) = (l.transit_cdn_key.as_deref(), l.transit_cdn_number)
    else {
        return;
    };
    let Ok(key) = <[u8; 64]>::try_from(l.key.as_slice()) else {
        return;
    };
    let integrity = match &l.integrity_check {
        Some(IntegrityCheck::PlaintextHash(h)) if h.len() == DIGEST_LEN => {
            Integrity::PlaintextHash(h.clone())
        }
        Some(IntegrityCheck::EncryptedDigest(d)) if d.len() == DIGEST_LEN => {
            Integrity::EncryptedDigest(d.clone())
        }
        _ => return,
    };
    let mut located = AttachmentRef {
        cdn_number,
        cdn_id: None,
        cdn_key: None,
        key,
        integrity,
        size: r.size,
        content_type: std::mem::take(&mut r.content_type),
        file_name: r.file_name.take(),
        width: r.width,
        height: r.height,
        blur_hash: r.blur_hash.take(),
        caption: r.caption.take(),
        upload_ts: l.transit_tier_upload_timestamp.unwrap_or(0),
        flags: r.flags,
        audio: None,
    };
    // CDN 0 locators are numeric ids, CDN 2/3 ones keys.
    if cdn_number == 0 {
        located.cdn_id = cdn_key.parse().ok();
    } else {
        located.cdn_key = Some(cdn_key.to_owned());
    }
    if cdn_location(&located).is_ok() {
        *r = located;
    } else {
        // Give the metadata back; stay without a locator.
        r.content_type = std::mem::take(&mut located.content_type);
        r.file_name = located.file_name.take();
        r.blur_hash = located.blur_hash.take();
        r.caption = located.caption.take();
    }
}

#[cfg(test)]
#[path = "import_tests.rs"]
pub(crate) mod tests;
