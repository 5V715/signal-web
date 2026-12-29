// SPDX-License-Identifier: AGPL-3.0-only

//! Receive pipeline: decrypt envelopes pushed by the server
//! (`PUT /api/v1/message` on the authenticated chat socket), parse `Content`,
//! persist conversations/messages in the encrypted store and report [`Event`]s.
//!
//! Mirrors Signal-Desktop `MessageReceiver.preload.ts` (decrypt flow, sealed
//! sender validation, sync messages, identity-change session archiving) and
//! `processDataMessage.preload.ts` (timestamp check, body limit).
//!
//! # Ack contract
//!
//! [`Receiver::handle`] returns `Ok` once everything worth keeping is
//! persisted; the caller then acks the request with 200. That includes
//! envelopes that were dropped or failed to decrypt (Desktop acks those too and
//! records an error): they come back as [`Event::DecryptionError`] or no events.
//! `Err` means local storage failed (or the store was wiped): do not ack, the
//! server will redeliver. Redelivered envelopes are recognised (libsignal's
//! duplicate detection, plus the `dedupe` namespace) and yield no events.
//!
//! # Concurrency
//!
//! One envelope is decrypted and persisted at a time per identity (ACI, PNI):
//! each holds its own lock across decrypt + persist, as `ProtocolStores`
//! requires. A separate persist lock (always taken after the identity lock)
//! serializes the read-modify-write updates of shared conversation records.
//!
//! # Disappearing timers
//!
//! A conversation's timer (`Conversation.expire_timer_s`) changes through
//! timer-change messages (`EXPIRATION_TIMER_UPDATE`, received or sent-sync),
//! through the timer of a received or sent-sync message, and through the
//! archive's `Chat.expirationTimerMs` ([`crate::backup::import`]).
//!
//! Ordering uses Signal's `expireTimerVersion`, stored with the timer
//! (`Conversation.expire_timer_version`, record `V3`). Sources: the fields
//! `DataMessage.expireTimerVersion` (23) next to `expireTimer`
//! (`core/proto/SignalService.proto`) and `Chat.expireTimerVersion` (10)
//! next to `expirationTimerMs` (`core/proto/Backup.proto`). libsignal's
//! backup validator (`rust/message-backup/src/backup/chat.rs`,
//! `MissingExpireTimerVersion`) rejects a chat that has a timer but version
//! 0, so 0 means "no version". The comparison follows Signal-Desktop
//! (`ts/models/conversations.preload.ts` `updateExpirationTimer`, at
//! 9ba3cfac): a lower version than the local one is ignored; an equal one
//! applies the incoming value ("expire version glare"); a higher one
//! replaces timer and version ([`timer_order`]). Project rulings
//! (history-minors task 3) on top: a missing version (old clients, 0)
//! never beats a known one (Desktop applies it); with no version on either
//! side the unversioned rules apply (a timer-change message sets the timer;
//! a message's or the archive's timer is adopted only when none is known).
//! Outgoing messages carry the stored version when known.
//!
//! Group timers live in the group state, not in messages: a message with a
//! group context never changes the conversation's timer, timer-change
//! messages (`EXPIRATION_TIMER_UPDATE`) included (Desktop
//! `ts/messages/handleDataMessage.preload.ts`, at 9ba3cfac, handles timers
//! only `if (!hasGroupV2Prop && ...)`). Group timers come from the
//! archive, unversioned (adopted when none is known), and from the fetched
//! group state (`apply_group_timer`, once per group revision,
//! [`crate::groups::refresh`]); `expire_timer_version` is never changed by
//! the latter. `Backup.proto`
//! likewise separates `ExpirationTimerChatUpdate` ("For 1:1 chat updates
//! only") from `GroupExpirationTimerUpdate`.
//!
//! # Storage (encrypted store namespaces)
//!
//! - `conv`: [`ConversationRecord`] by conversation id. Its `title` is set
//!   once at creation and is only the fallback: the title the UI sees is
//!   computed from the name records when listed or reported
//!   (`titled`, [`crate::names`]).
//! - `msg/<conv id>`: [`MessageRecord`] by message id (`<author>.<sent ts>`).
//!   Written as the current version; older versions (and M1 bare structs)
//!   still decode, see [`crate::model`]. Use the record helpers
//!   (`get_message`, `put_message`, ...) rather than `get`/`put` on these
//!   namespaces.
//! - `msgidx`: message id -> conversation id (receipts and read syncs only
//!   name the author and timestamp).
//! - `quoteidx`: `<author>.<target ts>` of an original that is **not stored**
//!   -> ids of the replies whose quote of it is flagged not found (at most
//!   `MAX_QUOTE_REPLIES`). Read when an original (or an edit of one) is
//!   stored, which re-copies its content into those replies; removed with
//!   the reply. See the `quote` module docs.
//! - `quotedby`: `<author>.<target ts>` of a **stored** original (or of one
//!   of its edits) -> ids of the replies whose quote holds content copied
//!   from it (at most `MAX_QUOTE_REPLIES`) and an overflow flag. Read when
//!   the original is deleted for everyone or removed, which wipes those
//!   quotes in the same write; the reply leaves it when it or its quote
//!   goes. See the `quote` module docs.
//! - `groupidx`: lowercase hex of a group's zkgroup identifier -> its
//!   conversation id (`g:<hex>`), written with the group record
//!   ([`put_group`]); groups stored before it were indexed once per vault at
//!   unlock ([`Receiver::ensure_group_index`], marker
//!   `client/groupidx-v1`). Lets a private reply find its group with one
//!   read.
//! - `media`: the media index, one entry per stored attachment, written
//!   with its message ([`crate::media`]).
//! - `expiry`: disappearing-message timers ([`crate::expiry`]). Incoming
//!   messages carry their `expireTimer` and start it when read (read sync:
//!   at the sync's server time); sent-sync transcripts start at the phone's
//!   `expirationStartTimestamp`; timer-change messages
//!   (`EXPIRATION_TIMER_UPDATE`) set `Conversation.expire_timer_s` and
//!   store no message.
//! - `dedupe`: `<sender service id>.<device>.<envelope timestamp>` -> server
//!   time of receipt (ms), inserted with `put_if_absent` before a message is
//!   persisted. Entries older than 30 days (server time) are pruned during
//!   `handle`, at most once per hour of server time; the server does not keep
//!   undelivered envelopes that long.
//! - `unprocessed`: same key -> decrypted `Content` bytes, written right after
//!   a successful decrypt and deleted once the content is persisted. If
//!   persisting fails the envelope is not acked; its redelivery can no longer
//!   be decrypted (libsignal `DuplicatedMessage`), so it is processed from
//!   here instead (Desktop's unprocessed cache plays the same role).
//! - `pending`/`contacts`: the contact-sync `AttachmentPointer` (protobuf
//!   bytes; carries the attachment key) for download in M2.
//! - `contact`: ACI -> [`ContactNames`] (`V1`, or the legacy plain-string
//!   display name of M1/M2a; [`get_contact`] / [`put_contact`]). A data
//!   message's 32-byte `profileKey` is stored as its authenticated sender's
//!   `profile_key` when it differs (never ours, never another contact's).
//! - `group`: group conversation id (`g:` + hex(SHA-256(master key)),
//!   [`group_conversation_id`]) -> [`GroupInfo`] ([`get_group`] /
//!   [`put_group`], a preserving write: the fetched state survives writes
//!   without one). A message of an unknown group stores its record (key
//!   only); a message whose `GroupContextV2.revision` is above the stored
//!   state's (or of a group without state) is noted in memory
//!   (`Receiver::take_revisions_seen`) and refreshed by the client after
//!   the envelope's commit, never inside `handle`. Such a message's
//!   embedded `groupChange`, once its server signature verifies, gives who
//!   added us (`accept` `added_by`, [`crate::groups::change`],
//!   signal-facts 7.6), held in memory until the group's fetched state
//!   confirms it; a group update with no content (also our phone's
//!   transcript of one) is noted the same way and shows nothing.

use crate::CoreError;
use crate::accept;
use crate::account::Account;
use crate::cdn::cdn_location;
use crate::expiry;
use crate::kept::{NS_KEEPQ, attachment_id, message_view};
use crate::media;
use crate::model::{
    AttachmentRef, AudioMeta, ContactNames, Conversation, ConversationKind, Event, GroupInfo,
    Integrity, MAX_ATTACHMENTS_PER_MESSAGE, MAX_AUDIO_DURATION_MS, MAX_WAVEFORM, Message,
    MessageStatus, MessageView, decode_contact, decode_conversation, decode_group, decode_message,
    encode_contact, encode_conversation, encode_group, encode_message, is_audio,
};
#[cfg(doc)]
use crate::model::{ConversationRecord, MessageRecord};
use crate::names;
use crate::provision::{SystemRng, proto as sp};
use crate::storage_service::pinned;
use crate::store::{EncryptedStore, KvBackend};
use crate::stores::ProtocolStores;
use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use futures::lock::{Mutex, MutexGuard};
use libsignal_core::{Aci, Pni, ServiceId};
use libsignal_protocol::{
    CiphertextMessageType, DeviceId, Direction, IdentityChange, IdentityKey, IdentityKeyPair,
    IdentityKeyStore, PlaintextContent, PreKeySignalMessage, ProtocolAddress, PublicKey,
    SenderKeyDistributionMessage, SignalMessage, SignalProtocolError, Timestamp, group_decrypt,
    message_decrypt_prekey, message_decrypt_signal, process_sender_key_distribution_message,
    sealed_sender_decrypt_to_usmc,
};
use prost::Message as _;
use sha2::{Digest, Sha256};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;
use zeroize::{Zeroize, Zeroizing};

/// Signal production sealed-sender trust roots (Signal-Desktop
/// `config/production.json` `serverTrustRoots`; base64 33-byte DJB keys).
pub const SERVER_TRUST_ROOTS: [&str; 2] = [
    "BXu6QIKVz5MA8gstzfOgRQGqyLqOwNKHL6INkv3IHWMF",
    "BUkY0I+9+oPgDCn4+Ac6Iu813yvqkDr/ga8DzLxFxuk6",
];

/// Receipt / read-sync timestamps processed per envelope; the rest are ignored.
const MAX_RECEIPTS_PER_ENVELOPE: usize = 100;
const DEDUPE_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const DEDUPE_PRUNE_INTERVAL_MS: u64 = 60 * 60 * 1000;

/// Desktop `MAX_MESSAGE_BODY_BYTE_LENGTH`: longer bodies are dropped
/// (`isBodyTooLong`), or shortened when the message has a valid attachment
/// (see [`TRUNCATED_MARKER`]); long text arrives as an attachment.
pub(crate) const MAX_BODY_BYTES: usize = 2048;

/// Appended to a body over [`MAX_BODY_BYTES`] that arrives with a valid
/// attachment; the shortened body including it stays within the limit.
const TRUNCATED_MARKER: &str = "… [text shortened]";
/// Body of a view-once message (after any real body, on its own line): its
/// media is never stored, so it can only be opened on the phone.
pub(crate) const VIEW_ONCE_MARKER: &str = "View-once media — open it on your phone";

/// Attachment pointer strings: a longer content type drops the pointer; a
/// longer blur hash is ignored. File name and caption share the body limit
/// ([`MAX_BODY_BYTES`]) and are dropped (not truncated) when longer.
pub(crate) const MAX_CONTENT_TYPE_BYTES: usize = 255;
/// See [`MAX_CONTENT_TYPE_BYTES`].
pub(crate) const MAX_BLUR_HASH_CHARS: usize = 64;
/// Content type of a pointer without one (Desktop `processAttachment`).
pub(crate) const APPLICATION_OCTET_STREAM: &str = "application/octet-stream";
/// SHA-256 of the encrypted blob (signal-facts §1.3).
pub(crate) const DIGEST_LEN: usize = 32;

pub(crate) const NS_CONV: &str = "conv";
pub(crate) const NS_MSGIDX: &str = "msgidx";
const NS_DEDUPE: &str = "dedupe";
const NS_PENDING: &str = "pending";
pub(crate) const NS_UNPROCESSED: &str = "unprocessed";
pub(crate) const NS_CONTACT: &str = "contact";
pub(crate) const NS_GROUP: &str = "group";
/// `groupidx`: lowercase hex of a group's zkgroup identifier -> its
/// conversation id (`g:<hex>`). Lets a private reply's `groupId` find the
/// stored group with one read. Written by [`put_group`], removed by
/// `delete_group` (test-only), backfilled once per vault by
/// [`backfill_group_index`] ([`Receiver::ensure_group_index`]).
pub(crate) const NS_GROUPIDX: &str = "groupidx";
/// Key (in the `client` namespace) of the persisted marker: every group
/// stored before `groupidx` existed has its entry
/// ([`Receiver::ensure_group_index`]).
pub(crate) const K_GROUPIDX_MARKER: &str = "groupidx-v1";

pub(crate) fn msg_ns(conv_id: &str) -> String {
    format!("msg/{conv_id}")
}

/// The stored message `id` of conversation `conv_id`.
pub(crate) async fn get_message<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
    id: &str,
) -> Result<Option<Message>, CoreError> {
    store.get_with(&msg_ns(conv_id), id, decode_message).await
}

/// The stored message `id`, wherever it is (through the message index).
pub(crate) async fn find_message<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<Message>, CoreError> {
    let Some(conv_id) = store.get::<String>(NS_MSGIDX, id).await? else {
        return Ok(None);
    };
    get_message(store, &conv_id, id).await
}

/// Store `m` (as `MessageRecord::V1`) under its conversation and id.
pub(crate) async fn put_message<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
) -> Result<(), CoreError> {
    if m.outgoing {
        note_sent_in(store, &m.conv_id).await?;
    }
    store
        .put_encoded(&msg_ns(&m.conv_id), &m.id, &encode_message(m)?)
        .await
}

/// `sentin`: conversation id -> whether we ever stored a message of ours
/// in it (Desktop `sentMessageCount > 0`, never lowered: an expired or
/// deleted message of ours still counts), a `V1`-tagged `bool`. Written
/// `true` with each message of ours ([`put_message`], the history
/// import); `false` only by [`Receiver::sent_in`] after it listed a chat
/// that has no flag yet (stored before the flag existed), so each chat is
/// listed at most once.
pub(crate) const NS_SENTIN: &str = "sentin";

/// The `sentin` flag of `conv` (`None`: none, or unreadable).
pub(crate) async fn sent_flag<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
) -> Result<Option<bool>, CoreError> {
    match store.get_with(NS_SENTIN, conv, decode_sent_flag).await {
        Ok(v) => Ok(v),
        Err(CoreError::Decode(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Whether we sent a message in `conv`: its [`NS_SENTIN`] flag, else from
/// a listing; `None` when neither can be read (the caller decides). Reads
/// only: [`Receiver::sent_in`] stores the listed answer.
async fn sent_in_read<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
) -> Result<Option<bool>, CoreError> {
    if let Some(v) = sent_flag(store, conv).await? {
        return Ok(Some(v));
    }
    #[cfg(test)]
    SENT_LISTINGS.with(|n| n.set(n.get() + 1));
    match list_messages(store, conv).await {
        Ok(msgs) => Ok(Some(msgs.iter().any(|m| m.outgoing))),
        Err(CoreError::Decode(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
thread_local! {
    /// Test builds: how many times [`sent_in_read`] listed a whole chat.
    pub(crate) static SENT_LISTINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Whether `conv` counts as accepted (not a message request): Desktop's
/// rule ([`accept::is_accepted`], signal-facts 7.1), as read receipts and
/// notification text ask it. Reads the store only; a chat it had to list
/// (no `sentin` flag) has its answer kept in `listed`, so it is listed at
/// most once while `listed` lives (the stored flag, written `true` with
/// each message of ours, is read first and wins).
pub(crate) async fn conversation_accepted<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: Option<&str>,
    conv: &Conversation,
    listed: Option<&SentListed>,
) -> Result<bool, CoreError> {
    accepted_as(store, me, conv, listed, false).await
}

/// [`conversation_accepted`] as calls ask it: Desktop's
/// `getAccepted({ ignoreEmptyConvo: true })` (`calling.preload.ts` L3465,
/// L3722; `handleDataMessage.preload.ts` L891): an empty direct chat is not
/// accepted for that alone.
pub(crate) async fn conversation_accepted_for_calls<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: Option<&str>,
    conv: &Conversation,
    listed: Option<&SentListed>,
) -> Result<bool, CoreError> {
    accepted_as(store, me, conv, listed, true).await
}

/// [`conversation_accepted`], with Desktop's `ignoreEmptyConvo` when
/// `ignore_empty_convo` ([`accept::is_accepted_with`]).
async fn accepted_as<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: Option<&str>,
    conv: &Conversation,
    listed: Option<&SentListed>,
    ignore_empty_convo: bool,
) -> Result<bool, CoreError> {
    if me == Some(conv.id.as_str()) {
        return Ok(true);
    }
    let sent = match sent_flag(store, &conv.id).await? {
        Some(v) => v,
        None => match listed.and_then(|l| l.0.borrow().get(&conv.id).copied()) {
            Some(v) => v,
            None => {
                let read = sent_in_read(store, &conv.id).await?;
                // Unreadable listing: not kept, asked again next time.
                if let (Some(v), Some(l)) = (read, listed) {
                    l.0.borrow_mut().insert(conv.id.clone(), v);
                }
                read.unwrap_or(false)
            }
        },
    };
    accept::is_accepted_with(
        store,
        me.unwrap_or_default(),
        &conv.id,
        conv.kind,
        sent,
        ignore_empty_convo,
    )
    .await
}

/// Whether we sent in each chat without a `sentin` flag, as one listing
/// found ([`conversation_accepted`]): memory only. Only a chat without the
/// flag is looked up here, and the flag turns `true` with each message of
/// ours, which is read first; it goes only with a wipe
/// ([`Receiver::wipe_history`]), which forgets the chat here too.
#[derive(Default)]
pub(crate) struct SentListed(std::cell::RefCell<std::collections::HashMap<String, bool>>);

impl SentListed {
    /// Forget the answer for `conv_id` (its history was wiped).
    pub(crate) fn forget(&self, conv_id: &str) {
        self.0.borrow_mut().remove(conv_id);
    }
}

async fn put_sent_flag<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
    sent: bool,
) -> Result<(), CoreError> {
    let bytes = crate::model::encode_tagged("sent flag", crate::model::V1, &sent)?;
    store.put_encoded(NS_SENTIN, conv, &bytes).await
}

/// Set `conv`'s `sentin` flag (buffered), unless it is set already.
pub(crate) async fn note_sent_in<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv: &str,
) -> Result<(), CoreError> {
    if sent_flag(store, conv).await? == Some(true) {
        return Ok(());
    }
    put_sent_flag(store, conv, true).await
}

/// All stored messages of `conv_id` (unordered).
pub(crate) async fn list_messages<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
) -> Result<Vec<Message>, CoreError> {
    Ok(store
        .list_with(&msg_ns(conv_id), decode_message)
        .await?
        .into_iter()
        .map(|(_, m)| m)
        .collect())
}

pub(crate) async fn get_conversation<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<Conversation>, CoreError> {
    store.get_with(NS_CONV, id, decode_conversation).await
}

/// Store `c` (as `ConversationRecord::V1`) under its id.
pub(crate) async fn put_conversation<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    c: &Conversation,
) -> Result<(), CoreError> {
    store
        .put_encoded(NS_CONV, &c.id, &encode_conversation(c)?)
        .await
}

/// The names stored for contact `aci` (service id string).
pub async fn get_contact<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    aci: &str,
) -> Result<Option<ContactNames>, CoreError> {
    store.get_with(NS_CONTACT, aci, decode_contact).await
}

/// Store `c` (as `V1`) for contact `aci`, every name field bounded
/// ([`names::bound`]) first.
pub async fn put_contact<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    aci: &str,
    c: &ContactNames,
) -> Result<(), CoreError> {
    let mut b = c.clone();
    for f in [
        &mut b.nickname_given,
        &mut b.nickname_family,
        &mut b.system_given,
        &mut b.system_family,
        &mut b.profile_given,
        &mut b.profile_family,
        &mut b.e164,
    ] {
        if let Some(v) = f.as_mut() {
            *v = names::bound(v);
        }
    }
    store
        .put_encoded(NS_CONTACT, aci, &encode_contact(&b)?)
        .await
}

/// The conversation id of the group with `master_key`: `g:` +
/// hex(SHA-256(master key)) (M1; not the zkgroup group id).
pub fn group_conversation_id(master_key: &[u8; 32]) -> String {
    group_conversation_id_of(&Sha256::digest(master_key).into())
}

/// [`group_conversation_id`] from the master key's SHA-256 `digest`.
pub(crate) fn group_conversation_id_of(digest: &[u8; 32]) -> String {
    format!("g:{}", hex(digest))
}

/// The stored [`GroupInfo`] of group conversation `conv_id`.
pub async fn get_group<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
) -> Result<Option<GroupInfo>, CoreError> {
    store.get_with(NS_GROUP, conv_id, decode_group).await
}

/// Store `g` (as `V3`) under its conversation id
/// ([`group_conversation_id`] of its master key), the titles bounded
/// ([`names::bound`]) first.
///
/// A preserving write: when `g.state` is `None` (the archive, a received
/// message), the state already stored is kept, so a write that knows
/// nothing of the fetched state never drops it. A stored record that does
/// not decode is replaced. Callers hold the persist lock (read-modify-write).
pub async fn put_group<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    g: &GroupInfo,
) -> Result<(), CoreError> {
    let id = group_conversation_id(&g.master_key);
    let mut b = g.clone();
    if b.state.is_none() {
        b.state = absent_if_undecodable(get_group(store, &id).await)?
            .and_then(|mut old| old.state.take());
    }
    if let Some(t) = b.title.as_mut() {
        *t = names::bound(t);
    }
    if let Some(t) = b.state.as_mut().and_then(|s| s.server_title.as_mut()) {
        *t = names::bound(t);
    }
    store.put_encoded(NS_GROUP, &id, &encode_group(&b)?).await?;
    let gid = hex(&group_identifier(&b.master_key));
    let known = store.get::<String>(NS_GROUPIDX, &gid).await;
    let new = absent_if_undecodable(known)?.is_none();
    store.put(NS_GROUPIDX, &gid, &id).await?;
    if new {
        // A response or block that named the group before it was known.
        accept::adopt_pending(store, &gid, &id).await?;
    }
    Ok(())
}

/// Store the record of a group learned from its master key `key` alone:
/// the key only (no title, no state), so the group can be fetched
/// ([`crate::groups::refresh`]) and listed. As a first group message
/// stores an unknown group ([`Receiver::note_group`]). Callers hold the
/// persist lock and have checked that no record is stored.
async fn store_group_key<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &[u8; 32],
) -> Result<(), CoreError> {
    put_group(
        store,
        &GroupInfo {
            title: None,
            master_key: *key,
            state: None,
        },
    )
    .await
}

/// [`store_group_key`] of `key` when no record of its group is stored;
/// `true` when written. A stored record that does not decode is left (as
/// [`Receiver::note_group`] leaves it). The caller holds the persist lock.
pub(crate) async fn learn_group<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    key: &[u8; 32],
) -> Result<bool, CoreError> {
    match get_group(store, &group_conversation_id(key)).await {
        Ok(None) => {
            store_group_key(store, key).await?;
            Ok(true)
        }
        Ok(Some(_)) | Err(CoreError::Decode(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The zkgroup identifier of the group with `master_key` (one
/// derivation); its hex is the `groupidx` key.
pub(crate) fn group_identifier(master_key: &[u8; 32]) -> [u8; 32] {
    use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*master_key))
        .get_group_identifier()
}

/// Remove group conversation `conv_id`'s record and its `groupidx` entries
/// (every entry that points at it, so a record that no longer decodes
/// leaves none behind). Not an error if it is not stored. Callers hold the
/// persist lock and commit. Test-only: no production path deletes a group
/// record yet; one that does must remove the index entries this way.
#[cfg(test)]
pub async fn delete_group<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
) -> Result<(), CoreError> {
    let entries = store
        .list_with_lenient(NS_GROUPIDX, |v| {
            postcard::from_bytes::<String>(v).map_err(|e| CoreError::Storage(e.to_string()))
        })
        .await?;
    for (key, target) in entries {
        if target == conv_id {
            store.delete(NS_GROUPIDX, &key).await?;
        }
    }
    store.delete(NS_GROUP, conv_id).await
}

/// Write the `groupidx` entry of every stored group (once per vault, see
/// [`Receiver::ensure_group_index`]): one scan of the group records, those
/// that cannot be read skipped, so one damaged record never hides the
/// others. Each group adopts its pending `gid:` record
/// ([`accept::adopt_pending`]), as [`put_group`] does; what that reads is
/// asked for in two rounds first (the pending records, then the groups'
/// own records of those that have one). Buffered; the caller holds the
/// persist lock and commits.
pub(crate) async fn backfill_group_index<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<(), CoreError> {
    let groups = store.list_with_lenient(NS_GROUP, decode_group).await?;
    let entries: Vec<(String, String)> = groups
        .iter()
        .map(|(_, g)| {
            (
                hex(&group_identifier(&g.master_key)),
                group_conversation_id(&g.master_key),
            )
        })
        .collect();
    let pending: Vec<String> = entries
        .iter()
        .map(|(gid, _)| format!("gid:{gid}"))
        .collect();
    let keys: Vec<(&str, &str)> = pending
        .iter()
        .map(|k| (accept::NS_ACCEPT, k.as_str()))
        .collect();
    store.prefetch(&keys).await?;
    // Answered from the cache now: which groups have a pending record.
    let mut targets: Vec<(&str, &str)> = vec![];
    for (p, (_, id)) in pending.iter().zip(&entries) {
        if let Ok(Some(_)) = accept::get_acceptance(store, p).await {
            targets.push((accept::NS_ACCEPT, id.as_str()));
        }
    }
    store.prefetch(&targets).await?;
    for (gid, id) in &entries {
        store.put(NS_GROUPIDX, gid, id).await?;
        // A response or block that named the group before it was indexed.
        accept::adopt_pending(store, gid, id).await?;
    }
    Ok(())
}

/// Whether the `groupidx` backfill marker ([`K_GROUPIDX_MARKER`]) is
/// stored (any value: only its presence counts).
async fn group_index_marked<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<bool, CoreError> {
    Ok(store
        .get_with(crate::client::NS, K_GROUPIDX_MARKER, |_| Ok(()))
        .await?
        .is_some())
}

/// Apply a fetched group timer (`secs`; `None` = off) to the stored
/// conversation `conv_id`, beside [`Receiver::set_expire_timer`]: group
/// timers come from the group state, so `expire_timer_version` is left as
/// it is. No conversation is created. `true` if the timer is now in effect
/// (the group conversation exists; written only when it changed; buffered,
/// the caller holds the persist lock and commits), `false` if there is no
/// such group conversation.
pub(crate) async fn apply_group_timer<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    conv_id: &str,
    secs: Option<u32>,
) -> Result<bool, CoreError> {
    let Some(mut conv) = get_conversation(store, conv_id).await? else {
        return Ok(false);
    };
    if conv.kind != ConversationKind::Group {
        return Ok(false);
    }
    let timer = secs.filter(|s| *s > 0);
    if conv.expire_timer_s != timer {
        conv.expire_timer_s = timer;
        put_conversation(store, &conv).await?;
    }
    Ok(true)
}

/// `r` with an undecodable record ([`CoreError::Decode`]: damaged,
/// unknown version) read as absent. For name records only: names are
/// display-only and must never block receiving, listing or importing. Any
/// other error (a storage outage) is returned.
pub(crate) fn absent_if_undecodable<T>(
    r: Result<Option<T>, CoreError>,
) -> Result<Option<T>, CoreError> {
    match r {
        Err(CoreError::Decode(_)) => Ok(None),
        r => r,
    }
}

/// The name record of a conversation, read once ([`names_of`]).
pub(crate) enum Names {
    Contact(Option<ContactNames>),
    Group(Option<GroupInfo>),
}

/// The kind of conversation `id`: a group for a `g:` id
/// ([`group_conversation_id`]), else direct.
pub(crate) fn kind_of(id: &str) -> ConversationKind {
    if id.starts_with("g:") {
        ConversationKind::Group
    } else {
        ConversationKind::Direct
    }
}

/// The namespace of the name record of conversation `id` ([`names_of`]):
/// [`NS_GROUP`] for a group, else [`NS_CONTACT`] ([`kind_of`]).
pub(crate) fn names_ns(id: &str) -> &'static str {
    match kind_of(id) {
        ConversationKind::Group => NS_GROUP,
        ConversationKind::Direct => NS_CONTACT,
    }
}

/// The name record of conversation `id` of `kind` (`contact/<id>` or
/// `group/<id>`); an undecodable record counts as absent
/// ([`absent_if_undecodable`]), a storage error is returned.
pub(crate) async fn names_of<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    kind: ConversationKind,
    id: &str,
) -> Result<Names, CoreError> {
    Ok(match kind {
        ConversationKind::Direct => {
            Names::Contact(absent_if_undecodable(get_contact(store, id).await)?)
        }
        ConversationKind::Group => Names::Group(absent_if_undecodable(get_group(store, id).await)?),
    })
}

/// `c` with the title the UI sees, from its already read name record, and
/// for a group its [`SendState`](crate::model::SendState) from the stored
/// group state ([`crate::model::send_state`]; no record or no state yet:
/// loading), and `hidden` ([`accept::is_hidden`]) as
/// [`Conversation::hidden`]. Our own conversation (`own`: our ACI, see
/// [`is_note_to_self`]) is titled [`names::NOTE_TO_SELF`] and flagged
/// [`Conversation::note_to_self`], whatever its name record says. `pins`:
/// the stored pinned chats ([`pinned::load_pinned`]), which give
/// [`Conversation::pinned`]; a pinned chat is never hidden (Desktop lists
/// a pinned chat whatever its `activeAt`, signal-facts §7.8). Every
/// conversation the UI gets passes here.
pub(crate) fn titled_with(
    mut c: Conversation,
    names: &Names,
    hidden: bool,
    own: &str,
    pins: &[String],
) -> Conversation {
    c.pinned = pinned::pin_index(pins, &c.id);
    c.hidden = (hidden && c.pinned.is_none()).then_some(true);
    c.note_to_self = None;
    match names {
        Names::Contact(contact) => {
            c.title = names::conversation_title(&c, contact.as_ref(), None);
            c.send_state = None;
        }
        Names::Group(group) => {
            c.title = names::conversation_title(&c, None, group.as_ref());
            c.send_state = (c.kind == ConversationKind::Group)
                .then(|| crate::model::send_state(group.as_ref().and_then(|g| g.state.as_ref())));
        }
    }
    if is_note_to_self(&c, Some(own)) {
        c.title = names::NOTE_TO_SELF.to_owned();
        c.note_to_self = Some(true);
    }
    c
}

/// Whether `c` is our own conversation, Desktop's Note to Self (signal-facts
/// 6.16): a direct conversation whose id is the ACI `own` (both parsed, so
/// the spelling of either does not matter). `None` (no account known), a
/// group or a PNI id: never.
pub(crate) fn is_note_to_self(c: &Conversation, own: Option<&str>) -> bool {
    let Some(own) = own.and_then(Aci::parse_from_service_id_string) else {
        return false;
    };
    c.kind == ConversationKind::Direct
        && !c.id.starts_with("PNI:")
        && Aci::parse_from_service_id_string(&c.id) == Some(own)
}

/// Display names looked up so far while building views (by contact id), so
/// one page costs one contact read per distinct member. Display text only.
#[derive(Default)]
pub(crate) struct MemberNames {
    /// Our own ACI (canonical service id string), if known: the quote of
    /// our own message is shown as "You", not under our name.
    own: Option<String>,
    cache: HashMap<String, String>,
    /// Resolved private-reply group identifiers (negative results too):
    /// conversation id and display name, so one page reads each distinct
    /// group once.
    groups: HashMap<[u8; 32], Option<(String, String)>>,
    /// The whole conversation of the page, when the caller listed it
    /// ([`Self::with_conversation`]): quotes of an original in that
    /// conversation are answered from it, with no read.
    conv: Option<ConvIndex>,
    /// Full members (canonical service id strings) of each group read for
    /// an edit's kept mentions ([`crate::model::edit_ranges`]); `None`:
    /// no stored state.
    members: HashMap<String, Option<std::collections::HashSet<String>>>,
}

/// What [`quote_target`] needs to know of every stored message of one
/// conversation: by id, whether it is deleted; by `editidx` key (an
/// edit's `<author>.<ts>`), the id of the message it names.
struct ConvIndex {
    conv_id: String,
    deleted: HashMap<String, bool>,
    edits: HashMap<String, String>,
}

impl MemberNames {
    /// A cache for the views of the account `own_aci` (a service id string;
    /// `None` or one that does not parse: nobody is "You").
    pub(crate) fn for_account(own_aci: Option<&str>) -> Self {
        Self {
            own: own_aci
                .and_then(Aci::parse_from_service_id_string)
                .map(|a| a.service_id_string()),
            cache: HashMap::new(),
            groups: HashMap::new(),
            conv: None,
            members: HashMap::new(),
        }
    }

    /// The full members of group `conv_id` as stored (none for a direct
    /// chat, a group without state or a failed read), once per build.
    async fn full_members<B: KvBackend + Clone>(
        &mut self,
        store: &EncryptedStore<B>,
        conv_id: &str,
    ) -> Option<&std::collections::HashSet<String>> {
        if !conv_id.starts_with("g:") {
            return None;
        }
        if !self.members.contains_key(conv_id) {
            let set = match get_group(store, conv_id).await {
                Ok(Some(g)) => g.state.as_ref().map(|s| {
                    s.members
                        .iter()
                        .map(|(a, _)| a.service_id_string())
                        .collect()
                }),
                _ => None,
            };
            self.members.insert(conv_id.to_owned(), set);
        }
        self.members.get(conv_id).and_then(Option::as_ref)
    }

    /// Answer the quotes of an original in conversation `conv_id` from
    /// `all`, every message stored there (the caller's listing), instead of
    /// one or more reads per reply.
    pub(crate) fn with_conversation(mut self, conv_id: &str, all: &[Message]) -> Self {
        let mut deleted = HashMap::with_capacity(all.len());
        let mut edits = HashMap::new();
        for m in all.iter().filter(|m| m.conv_id == conv_id) {
            deleted.insert(m.id.clone(), m.deleted);
            for k in edit_index_keys(m) {
                edits.entry(k).or_insert_with(|| m.id.clone());
            }
        }
        self.conv = Some(ConvIndex {
            conv_id: conv_id.to_owned(),
            deleted,
            edits,
        });
        self
    }

    /// The stored group whose zkgroup identifier is `gid` (a private reply's
    /// `groupId`): its conversation id and display name. One `groupidx`
    /// read plus one group read, once per distinct identifier per build; no
    /// scan (the index is filled by [`put_group`] and, for groups stored
    /// before it, [`Receiver::ensure_group_index`] at unlock). `None` (group
    /// missing) when the index has no entry, when the entry dangles (its
    /// group record is gone: `Ok(None)`), or when a read fails. A record
    /// that is stored but does not decode still resolves. The name is the
    /// group's own ([`names::group_name`]), else "Unknown group": never
    /// derived from an id.
    async fn group<B: KvBackend + Clone>(
        &mut self,
        store: &EncryptedStore<B>,
        gid: &[u8; 32],
    ) -> Option<(String, String)> {
        if let Some(r) = self.groups.get(gid) {
            return r.clone();
        }
        let r = match store.get::<String>(NS_GROUPIDX, &hex(gid)).await {
            Ok(Some(conv)) => match get_group(store, &conv).await {
                Ok(Some(info)) => {
                    let name =
                        names::group_name(&info).unwrap_or_else(|| names::UNKNOWN_GROUP.to_owned());
                    Some((conv, name))
                }
                Err(CoreError::Decode(_)) => Some((conv, names::UNKNOWN_GROUP.to_owned())),
                Ok(None) | Err(_) => None,
            },
            _ => None,
        };
        self.groups.insert(*gid, r.clone());
        r
    }

    /// The display name of contact `id` ([`names::member_name`]): a record
    /// that cannot be read counts as absent ("Unknown member"), so a lookup
    /// never fails or blocks a view.
    ///
    /// A failed read (decode or storage error) is cached as "Unknown member"
    /// for the rest of this one view build only; the next page or reload
    /// reads again. This is intentional: no hard error, no cross-page cache.
    ///
    /// Our own ACI without a contact record of our own (or one without a
    /// name) is "You" (controller ruling, DIFFERS: Desktop shows our
    /// profile title, which the core does not store); with a named record
    /// it is that name, as Desktop's `hydrateRanges`.
    async fn name<B: KvBackend + Clone>(&mut self, store: &EncryptedStore<B>, id: &str) -> String {
        if let Some(n) = self.cache.get(id) {
            return n.clone();
        }
        let contact = get_contact(store, id).await.ok().flatten();
        let named = contact.as_ref().and_then(names::contact_name);
        let ours = || {
            Aci::parse_from_service_id_string(id).map(|a| a.service_id_string()) == self.own
                && self.own.is_some()
        };
        let name = match named {
            Some(n) => n,
            None if ours() => names::YOU.to_owned(),
            None => names::member_name(None),
        };
        self.cache.insert(id.to_owned(), name.clone());
        name
    }
}

/// `v` (the view of `m`) with the display names of the first
/// [`MAX_NOT_DELIVERED_NAMES`](crate::model::MAX_NOT_DELIVERED_NAMES)
/// members that did not get `m` ([`names::member_name`]), and, for an
/// incoming group message, its sender's. Display only: a contact record
/// that cannot be read counts as absent ("Unknown member"), so it never
/// blocks a view. No ids are put in the view. `names` caches the lookups
/// (share one across a page).
pub(crate) async fn with_member_names<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
    mut v: MessageView,
    names: &mut MemberNames,
) -> MessageView {
    let mut out = Vec::with_capacity(
        m.not_delivered
            .len()
            .min(crate::model::MAX_NOT_DELIVERED_NAMES),
    );
    for aci in m
        .not_delivered
        .iter()
        .take(crate::model::MAX_NOT_DELIVERED_NAMES)
    {
        out.push(names.name(store, &aci.service_id_string()).await);
    }
    v.not_delivered_names = out;
    if !m.outgoing && m.conv_id.starts_with("g:") {
        v.sender_name = Some(names.name(store, &m.sender).await);
    }
    // An incoming group call line's creator, by name, as a quote's author:
    // `MemberNames::name` (`names::member_name`, with its cache), "Unknown
    // member" for one that does not parse (no lookup then), "You" for our
    // own ACI.
    if let Some(creator) = m.call.as_ref().and_then(|c| c.creator.as_deref()) {
        // Boxed: kept off the stack of the (large) receive futures.
        let name = Box::pin(quote_author_name(store, creator, names)).await;
        if let Some(c) = v.call.as_mut() {
            c.creator_name = Some(name);
        }
    }
    if !m.deleted {
        let (body, quote) = (&m.body, m.quote.as_ref());
        v.ranges = named_ranges(store, body, &m.ranges, names).await;
        v.quote = match quote {
            Some(q) => quote_view(store, m, q, names).await,
            None => None,
        };
        v.reactions = reactions_view(store, &m.reactions, names).await;
        if v.can_edit {
            let has_mention = m
                .ranges
                .iter()
                .any(|r| matches!(r, crate::model::BodyRange::Mention { .. }));
            let members = if has_mention {
                // Boxed: kept off the stack of the (large) receive futures.
                Box::pin(names.full_members(store, &m.conv_id))
                    .await
                    .cloned()
            } else {
                None
            };
            let list = crate::model::edit_ranges(m, |aci| {
                members.as_ref().is_some_and(|s| {
                    Aci::parse_from_service_id_string(aci)
                        .is_some_and(|a| s.contains(&a.service_id_string()))
                })
            });
            v.edit_ranges = (!list.is_empty()).then(|| Box::new(list));
        }
    }
    v
}

/// The reactions of a message as chips and a reactor list
/// ([`crate::model::ReactionsView`]): "You" for our own ACI (compared
/// canonically), a display name for any other reactor ([`names::member_name`]),
/// "Unknown member" for one without a name or whose id does not parse (no
/// lookup then). Display only, never an id.
async fn reactions_view<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    reactions: &[crate::model::Reaction],
    names: &mut MemberNames,
) -> Option<crate::model::ReactionsView> {
    // Reactor (as stored) -> (is us, display name); one lookup per reactor.
    let mut who: HashMap<&str, (bool, String)> = HashMap::with_capacity(reactions.len());
    for r in reactions {
        let entry = match Aci::parse_from_service_id_string(&r.reactor) {
            Some(a) => {
                let id = a.service_id_string();
                if names.own.as_deref() == Some(id.as_str()) {
                    (true, names::YOU.to_owned())
                } else {
                    (false, names.name(store, &id).await)
                }
            }
            None => (false, names::UNKNOWN_MEMBER.to_owned()),
        };
        who.insert(r.reactor.as_str(), entry);
    }
    crate::model::ReactionsView::build(
        reactions,
        |reactor| who.get(reactor).is_some_and(|(me, _)| *me),
        |reactor| {
            who.get(reactor)
                .map_or_else(|| names::UNKNOWN_MEMBER.to_owned(), |(_, n)| n.clone())
        },
    )
}

/// The display name of the author of a quote, ACI string `aci`: "You" when
/// it is our own ACI (compared canonically; only quote authors, a mention
/// of us shows our name as Desktop's `hydrateRanges` does); an ACI that does
/// not parse is never looked up and is "Unknown member" ([`MemberNames::name`]
/// otherwise). Display only, never the id.
async fn quote_author_name<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    aci: &str,
    names: &mut MemberNames,
) -> String {
    match Aci::parse_from_service_id_string(aci) {
        Some(a) => {
            let id = a.service_id_string();
            if names.own.as_deref() == Some(id.as_str()) {
                names::YOU.to_owned()
            } else {
                names.name(store, &id).await
            }
        }
        None => names::UNKNOWN_MEMBER.to_owned(),
    }
}

/// The validated ranges of `text` ([`crate::model::valid_ranges`]) with each
/// mention named ([`names::member_name`]; "Unknown member" without a name).
async fn named_ranges<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    text: &str,
    ranges: &[crate::model::BodyRange],
    names: &mut MemberNames,
) -> Vec<crate::model::RangeView> {
    let valid = crate::model::valid_ranges(text, ranges);
    let resolved = mention_names(store, &valid, names).await;
    crate::model::range_views(&valid, |aci| name_in(&resolved, aci))
}

/// The names of the members mentioned by `valid` (by canonical ACI string).
async fn mention_names<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    valid: &[crate::model::ValidRange],
    names: &mut MemberNames,
) -> HashMap<String, String> {
    let mut resolved: HashMap<String, String> = HashMap::new();
    for aci in valid.iter().filter_map(|r| r.mention.as_deref()) {
        if !resolved.contains_key(aci) {
            let name = names.name(store, aci).await;
            resolved.insert(aci.to_owned(), name);
        }
    }
    resolved
}

fn name_in(resolved: &HashMap<String, String>, aci: &str) -> String {
    resolved
        .get(aci)
        .cloned()
        .unwrap_or_else(|| names::UNKNOWN_MEMBER.to_owned())
}

/// Where the original of quote `q` (of message `m`) stands: stored in the
/// conversation it should be in and not deleted (`Normal`, with its id as
/// the jump target), stored as a tombstone (`Deleted`), or anything else
/// (`NotFound`: nothing stored, an original in another conversation, the
/// message itself). That conversation is `m`'s own, or for a private reply
/// (`group_id`) the group's: then the group's name is given, there is **no**
/// jump target (the jump never leaves this chat), and a group that is not
/// stored is `group_missing`. The lookup is by `"{author}.{target_ts}"` in
/// `msgidx`, else in `editidx` (a quote may name an edit's timestamp,
/// signal-facts 4.3); when `names` carries the listing of that
/// conversation ([`MemberNames::with_conversation`], a page) it is answered
/// from there without a read. A read error counts as not found: a view
/// never fails.
async fn quote_target<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
    q: &crate::model::Quote,
    names: &mut MemberNames,
) -> crate::model::QuoteLookup {
    use crate::model::QuoteLookup;
    use crate::model::QuoteState::{Deleted, Normal, NotFound};
    // A group id is honoured only in a direct conversation (Desktop
    // `isQuoteAMatch`): in a group chat the quote is looked up nowhere else.
    if q.group_id.is_some() && m.conv_id.starts_with("g:") {
        return QuoteLookup::state_only(NotFound);
    }
    let (conv, group_name) = match &q.group_id {
        None => (m.conv_id.clone(), None),
        Some(gid) => match names.group(store, gid).await {
            Some((conv, name)) => (conv, Some(name)),
            None => {
                return QuoteLookup {
                    group_missing: true,
                    ..QuoteLookup::state_only(NotFound)
                };
            }
        },
    };
    let found = |state: crate::model::QuoteState, target_id: Option<String>| QuoteLookup {
        state,
        target_id: target_id.filter(|_| q.group_id.is_none()),
        group_name: group_name.clone(),
        group_missing: false,
    };
    let Some(author) = Aci::parse_from_service_id_string(&q.author) else {
        return found(NotFound, None);
    };
    let key = format!("{}.{}", author.service_id_string(), q.target_ts);
    // The page's own conversation: answered from its listing, no read. An
    // original that is not in it is not found, wherever else it is stored.
    if let Some(local) = names.conv.as_ref().filter(|c| c.conv_id == conv) {
        let id = if local.deleted.contains_key(&key) {
            Some(key)
        } else {
            local.edits.get(&key).cloned()
        };
        return match id {
            Some(id) if id != m.id => match local.deleted.get(&id) {
                Some(true) => found(Deleted, None),
                Some(false) => found(Normal, Some(id)),
                None => found(NotFound, None),
            },
            _ => found(NotFound, None),
        };
    }
    // Elsewhere (a private reply's group): by `msgidx`, else `editidx`
    // and the owner's `msgidx` (prefetched for a page, [`prefetch_page`]).
    let (id, in_conv) = match store.get::<String>(NS_MSGIDX, &key).await.ok().flatten() {
        Some(c) => (key, c),
        None => {
            let Some(owner) = store.get::<String>(NS_EDITIDX, &key).await.ok().flatten() else {
                return found(NotFound, None);
            };
            match store.get::<String>(NS_MSGIDX, &owner).await.ok().flatten() {
                Some(c) => (owner, c),
                None => return found(NotFound, None),
            }
        }
    };
    if id == m.id || in_conv != conv {
        return found(NotFound, None);
    }
    match get_message(store, &conv, &id).await {
        Ok(Some(t)) if t.deleted => found(Deleted, None),
        Ok(Some(_)) => found(Normal, Some(id)),
        _ => found(NotFound, None),
    }
}

/// The contact records whose names the views of `page` show (senders of a
/// group, not-delivered members, mentions, quote authors), and for each
/// private reply the group index entry, the group record and the chain to
/// the original ([`quote_target`]), loaded into the backend's cache in a
/// few prefetch rounds for the whole page (one when there is no private
/// reply), so building the views reads nothing one by one. Best effort: a
/// failed prefetch only makes those reads ask the vault.
pub(crate) async fn prefetch_page<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    page: &[&Message],
) {
    let canonical = |s: &str| Aci::parse_from_service_id_string(s).map(|a| a.service_id_string());
    let mut contacts: std::collections::BTreeSet<String> = Default::default();
    let mut groups: std::collections::BTreeSet<String> = Default::default();
    let mut originals: std::collections::BTreeSet<String> = Default::default();
    for m in page {
        for a in m
            .not_delivered
            .iter()
            .take(crate::model::MAX_NOT_DELIVERED_NAMES)
        {
            contacts.insert(a.service_id_string());
        }
        if !m.outgoing && m.conv_id.starts_with("g:") {
            contacts.insert(m.sender.clone());
        }
        if m.deleted {
            continue;
        }
        let quote_ranges = m.quote.iter().flat_map(|q| q.ranges.iter());
        for r in m.ranges.iter().chain(quote_ranges) {
            if let crate::model::BodyRange::Mention { aci, .. } = r {
                contacts.extend(canonical(aci));
            }
        }
        if let Some(q) = &m.quote {
            contacts.extend(canonical(&q.author));
            if let (Some(gid), false, Some(a)) = (
                &q.group_id,
                m.conv_id.starts_with("g:"),
                canonical(&q.author),
            ) {
                groups.insert(hex(gid));
                originals.insert(format!("{a}.{}", q.target_ts));
            }
        }
    }
    let mut keys: Vec<(&str, &str)> = contacts.iter().map(|c| (NS_CONTACT, c.as_str())).collect();
    keys.extend(groups.iter().map(|g| (NS_GROUPIDX, g.as_str())));
    for o in &originals {
        keys.push((NS_MSGIDX, o.as_str()));
        keys.push((NS_EDITIDX, o.as_str()));
    }
    if keys.is_empty() || store.prefetch(&keys).await.is_err() || groups.is_empty() {
        return;
    }
    // Private replies: the next links of the chain, from the cache.
    let mut group_convs = vec![];
    for g in &groups {
        if let Ok(Some(c)) = store.get::<String>(NS_GROUPIDX, g).await {
            group_convs.push(c);
        }
    }
    let mut records: Vec<(String, String)> = vec![];
    let mut owners = vec![];
    for o in &originals {
        match store.get::<String>(NS_MSGIDX, o).await {
            Ok(Some(c)) => records.push((msg_ns(&c), o.clone())),
            Ok(None) => {
                if let Ok(Some(owner)) = store.get::<String>(NS_EDITIDX, o).await {
                    owners.push(owner);
                }
            }
            Err(_) => {}
        }
    }
    let mut keys: Vec<(&str, &str)> = group_convs.iter().map(|c| (NS_GROUP, c.as_str())).collect();
    keys.extend(records.iter().map(|(ns, id)| (ns.as_str(), id.as_str())));
    keys.extend(owners.iter().map(|o| (NS_MSGIDX, o.as_str())));
    if keys.is_empty() || store.prefetch(&keys).await.is_err() || owners.is_empty() {
        return;
    }
    let mut records: Vec<(String, String)> = vec![];
    for o in &owners {
        if let Ok(Some(c)) = store.get::<String>(NS_MSGIDX, o).await {
            records.push((msg_ns(&c), o.clone()));
        }
    }
    let keys: Vec<(&str, &str)> = records
        .iter()
        .map(|(ns, id)| (ns.as_str(), id.as_str()))
        .collect();
    let _ = store.prefetch(&keys).await;
}

/// The quote box of `m`: the author's ("You" for us) and the mentioned
/// members' names ([`names::member_name`]), the validated ranges and the
/// lookup of the original ([`quote_target`]); `None` when there is nothing
/// to show.
async fn quote_view<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    m: &Message,
    q: &crate::model::Quote,
    names: &mut MemberNames,
) -> Option<crate::model::QuoteView> {
    let author_name = quote_author_name(store, &q.author, names).await;
    let lookup = quote_target(store, m, q, names).await;
    // The mentions' names, by the validated ranges of the shown text (none
    // when the original is gone: nothing of it is shown).
    let resolved = if crate::model::QuoteView::hides_content(q, &lookup) {
        HashMap::new()
    } else {
        let valid = crate::model::valid_ranges(&q.text, &q.ranges);
        mention_names(store, &valid, names).await
    };
    crate::model::QuoteView::build(q, author_name, |aci| name_in(&resolved, aci), lookup)
}

/// `c` with the title the UI sees ([`names::conversation_title`] from its
/// name record) and whether it is hidden ([`accept::is_hidden`]). The
/// stored conversation is not touched. Titles are display only: a name
/// record that does not decode (damaged, unknown version) counts as
/// absent, so it never blocks receiving or listing (an unreadable
/// acceptance record hides nothing); a storage error reading either is
/// returned. `own`: our ACI (Note to Self, [`titled_with`]); required, so
/// no caller can leave it out (a string that is not an ACI: nobody).
///
/// The pins are read too (an undecodable record pins nothing,
/// [`pinned::load_pinned`]).
pub(crate) async fn titled<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    own: &str,
    c: Conversation,
) -> Result<Conversation, CoreError> {
    let pins = stored_pins(store).await?;
    titled_pinned(store, own, &pins, c).await
}

/// The stored pinned chats; none when none were read yet or the record
/// does not decode.
async fn stored_pins<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Vec<String>, CoreError> {
    Ok(pinned::load_pinned(store).await?.unwrap_or_default())
}

/// [`titled`] with the pins already read.
async fn titled_pinned<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    own: &str,
    pins: &[String],
    c: Conversation,
) -> Result<Conversation, CoreError> {
    let names = names_of(store, c.kind, &c.id).await?;
    let hidden = accept::is_hidden(store, &c.id).await?;
    Ok(titled_with(c, &names, hidden, own, pins))
}

/// All stored conversations (unordered) with the titles the UI sees
/// ([`titled`]). Their acceptance records (whether each is hidden) and
/// the pins are asked of the vault in one round first.
pub(crate) async fn list_titled_conversations<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    own: &str,
) -> Result<Vec<Conversation>, CoreError> {
    let convs = list_conversations(store).await?;
    let keys: Vec<(&str, &str)> = convs
        .iter()
        .map(|c| (accept::NS_ACCEPT, c.id.as_str()))
        .chain([(crate::client::NS, pinned::K_PINNED)])
        .collect();
    store.prefetch(&keys).await?;
    let pins = stored_pins(store).await?;
    let mut out = vec![];
    for c in convs {
        out.push(titled_pinned(store, own, &pins, c).await?);
    }
    Ok(out)
}

/// The conversation listed for pinned chat `id` while it has no stored
/// one (a **placeholder**, signal-facts §7.8): as
/// [`Receiver::conversation_for`]'s new conversation, empty (no title of
/// its own, no message, no timer). An ACI gives a direct conversation, a
/// `g:` id a group; anything else ([`pinned::is_pin_id`]) none. Display
/// only: never stored. Its first message stores the conversation as for
/// any new chat.
pub(crate) fn placeholder(id: &str) -> Option<Conversation> {
    if !pinned::is_pin_id(id) {
        return None;
    }
    Some(Conversation {
        id: id.to_owned(),
        kind: kind_of(id),
        title: String::new(),
        last_ts: 0,
        unread: 0,
        auto_keep: false,
        expire_timer_s: None,
        expire_timer_version: 0,
        send_state: None,
        hidden: None,
        note_to_self: None,
        pinned: None,
    })
}

/// The titled [`placeholder`] of `id` (with `pins`, the stored pins), or
/// `None` when `id` is no conversation id, or a group whose group record
/// is not stored: Desktop resolves a group pin only to a group it knows
/// (`ConversationController.get`, storageRecordOps.preload.ts
/// L2086-2098). Reads only.
pub(crate) async fn titled_placeholder<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    own: &str,
    pins: &[String],
    id: &str,
) -> Result<Option<Conversation>, CoreError> {
    let Some(c) = placeholder(id) else {
        return Ok(None);
    };
    let names = names_of(store, c.kind, &c.id).await?;
    if matches!(names, Names::Group(None)) {
        return Ok(None);
    }
    let hidden = accept::is_hidden(store, &c.id).await?;
    Ok(Some(titled_with(c, &names, hidden, own, pins)))
}

/// The conversation the UI sees for `id`: the stored one, titled
/// ([`titled`]), else its titled pinned [`placeholder`] while `id` is
/// pinned ([`titled_placeholder`]: a group only with its group record),
/// else `None` (nothing to show). Every `ConversationUpdated` for a chat
/// that may have no stored conversation goes through here, so a pinned
/// row follows names, group states and imports as a stored one does
/// (signal-facts §7.8). Reads only: nothing of a placeholder is stored.
/// Boxed: kept off the callers' futures (the import and connection paths
/// run on deep stacks).
pub(crate) async fn titled_or_placeholder<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    own: &str,
    id: &str,
) -> Result<Option<Conversation>, CoreError> {
    Box::pin(async {
        if let Some(c) = get_conversation(store, id).await? {
            return titled(store, own, c).await.map(Some);
        }
        let pins = stored_pins(store).await?;
        if pinned::pin_index(&pins, id).is_none() {
            return Ok(None);
        }
        titled_placeholder(store, own, &pins, id).await
    })
    .await
}

/// The chat `id` as the core has it, cheaply: its stored conversation, or
/// its untitled [`placeholder`] while `id` is in the stored pins; `None`
/// otherwise (an unreadable record counts as none). Reads only.
pub(crate) async fn known_chat<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    id: &str,
) -> Result<Option<Conversation>, CoreError> {
    match get_conversation(store, id).await {
        Ok(Some(c)) => return Ok(Some(c)),
        Ok(None) | Err(CoreError::Decode(_)) => {}
        Err(e) => return Err(e),
    }
    let pins = stored_pins(store).await?;
    if pinned::pin_index(&pins, id).is_none() {
        return Ok(None);
    }
    Ok(placeholder(id))
}

/// The kind of chat `id` when we may type there (signal-facts §11.2): a
/// chat the core has ([`known_chat`]) that we accepted
/// ([`conversation_accepted`]): never a message request (Desktop replaces
/// its composer there, so it never types). `me`: our ACI service id
/// string; `listed`: the session's listing cache
/// ([`Receiver::sent_listed`]), so a chat without a `sentin` flag is
/// listed once, not on each check. Reads only.
pub(crate) async fn typing_chat<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    me: &str,
    id: &str,
    listed: Option<&SentListed>,
) -> Result<Option<ConversationKind>, CoreError> {
    let Some(c) = known_chat(store, id).await? else {
        return Ok(None);
    };
    if !conversation_accepted(store, Some(me), &c, listed).await? {
        return Ok(None);
    }
    Ok(Some(c.kind))
}

/// The placeholders of the stored pins not in `listed` (the stored
/// conversations), in pin order ([`titled_placeholder`]). Reads only:
/// nothing of them is stored.
pub(crate) async fn pinned_placeholders<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
    own: &str,
    listed: &BTreeSet<String>,
) -> Result<Vec<Conversation>, CoreError> {
    let pins = stored_pins(store).await?;
    let missing: Vec<&String> = pins.iter().filter(|id| !listed.contains(*id)).collect();
    // One round for their name and acceptance records.
    let keys: Vec<(&str, &str)> = missing
        .iter()
        .flat_map(|id| {
            [
                (names_ns(id), id.as_str()),
                (accept::NS_ACCEPT, id.as_str()),
            ]
        })
        .collect();
    store.prefetch(&keys).await?;
    let mut out = vec![];
    for id in missing {
        if let Some(c) = titled_placeholder(store, own, &pins, id).await? {
            out.push(c);
        }
    }
    Ok(out)
}

/// All stored conversations (unordered).
pub(crate) async fn list_conversations<B: KvBackend + Clone>(
    store: &EncryptedStore<B>,
) -> Result<Vec<Conversation>, CoreError> {
    Ok(store
        .list_with(NS_CONV, decode_conversation)
        .await?
        .into_iter()
        .map(|(_, c)| c)
        .collect())
}

pub(crate) fn production_trust_roots() -> Result<Vec<PublicKey>, CoreError> {
    SERVER_TRUST_ROOTS
        .iter()
        .map(|b| {
            let raw = STANDARD
                .decode(b)
                .map_err(|e| CoreError::Protocol(format!("trust root: {e}")))?;
            PublicKey::deserialize(&raw)
                .map_err(|e| CoreError::Protocol(format!("trust root: {e}")))
        })
        .collect()
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Prefer the binary form, fall back to the string (Desktop
/// `fromServiceIdBinaryOrString`).
fn parse_service_id(binary: Option<&[u8]>, string: Option<&str>) -> Option<ServiceId> {
    binary
        .filter(|b| !b.is_empty())
        .and_then(ServiceId::parse_from_service_id_binary)
        .or_else(|| string.and_then(ServiceId::parse_from_service_id_string))
}

/// Strip Signal message padding (Desktop `#unpad`): the last non-zero byte
/// must be 0x80; no 0x80 at all means no padding.
fn unpad(mut v: Zeroizing<Vec<u8>>) -> Option<Zeroizing<Vec<u8>>> {
    for i in (0..v.len()).rev() {
        match v[i] {
            0x80 => {
                v.truncate(i);
                return Some(v);
            }
            0x00 => {}
            _ => return None,
        }
    }
    Some(v)
}

/// Identity store wrapper that reacts to replaced identities like Desktop's
/// `saveIdentity`: archive the sibling sessions and remember the change so
/// the pipeline can emit [`Event::IdentityChanged`]. libsignal drops the
/// `IdentityChange` it gets back, so this is the only place to observe it.
struct TrackingIdentity<B: KvBackend + Clone> {
    inner: ProtocolStores<B>,
    our_aci: String,
    changed: RefCell<Vec<String>>,
}

#[async_trait(?Send)]
impl<B: KvBackend + Clone> IdentityKeyStore for TrackingIdentity<B> {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair, SignalProtocolError> {
        self.inner.get_identity_key_pair().await
    }

    async fn get_local_registration_id(&self) -> Result<u32, SignalProtocolError> {
        self.inner.get_local_registration_id().await
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange, SignalProtocolError> {
        let change = self.inner.save_identity(address, identity).await?;
        // Desktop ignores identity changes for our own service id.
        if change == IdentityChange::ReplacedExisting && address.name() != self.our_aci {
            self.inner.archive_sibling_sessions(address).await?;
            self.changed.borrow_mut().push(address.name().to_owned());
        }
        Ok(change)
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        direction: Direction,
    ) -> Result<bool, SignalProtocolError> {
        self.inner
            .is_trusted_identity(address, identity, direction)
            .await
    }

    async fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<IdentityKey>, SignalProtocolError> {
        self.inner.get_identity(address).await
    }

    async fn record_received_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<(), SignalProtocolError> {
        self.inner.record_received_identity(address, identity).await
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Aci,
    Pni,
}

/// A decrypted envelope.
struct Decrypted {
    /// Sender ACI service id string.
    sender: String,
    device: DeviceId,
    /// Wiped on drop: it carries attachment keys.
    plaintext: Zeroizing<Vec<u8>>,
    /// False for `PlaintextContent` (decryption-error receipts only).
    was_encrypted: bool,
    /// Server time of receipt (ms), recorded with the dedupe entry.
    received_ms: u64,
    /// The envelope carried a `serverTimestamp` (else `received_ms` is the
    /// request header's time or the local clock).
    has_server_ts: bool,
    /// How long it waited on the server (ms; [`crate::calls::message_age_ms`]
    /// of the delivery's `X-Signal-Timestamp` and the envelope's
    /// `serverTimestamp`; 0 when either is missing).
    age_ms: u64,
    /// It came to our PNI.
    to_pni: bool,
    /// Processing a cached plaintext after a failed attempt: the dedupe
    /// entry may already exist and must not block it.
    replay: bool,
}

impl Decrypted {
    fn key(&self, client_ts: u64) -> String {
        format!("{}.{}.{client_ts}", self.sender, self.device)
    }
}

enum Decrypt {
    Ok(Decrypted),
    /// Already decrypted before (redelivery): process the cached plaintext
    /// if a previous attempt failed to persist it, else ack without events.
    Duplicate {
        sender: String,
        device: DeviceId,
    },
    /// Ack without events (Desktop drops these silently).
    Drop,
    /// Ack and report [`Event::DecryptionError`].
    Failed(Option<String>),
}

/// Target conversation of a message.
struct Target {
    id: String,
    kind: ConversationKind,
    /// Phone number to use as title when no contact name is known.
    e164: Option<String>,
}

impl Target {
    fn direct(id: String, e164: Option<String>) -> Self {
        Self {
            id,
            kind: ConversationKind::Direct,
            e164: e164.filter(|s| !s.is_empty()),
        }
    }

    /// M1: `g:` + hex(SHA-256(master key)) instead of the real (zkgroup)
    /// group id; `None` for a malformed master key.
    fn group(ctx: &sp::GroupContextV2) -> Option<Self> {
        let mk: &[u8; 32] = ctx.master_key.as_deref()?.try_into().ok()?;
        Some(Self {
            id: group_conversation_id(mk),
            kind: ConversationKind::Group,
            e164: None,
        })
    }
}

/// Most adders held at once ([`Receiver::hold_adder`]); the oldest goes.
pub(crate) const MAX_HELD_ADDERS: usize = 64;

/// An adder from a verified embedded change, not yet confirmed.
struct HeldAdder {
    conv_id: String,
    adder: Aci,
    version: u32,
}

pub struct Receiver<B: KvBackend + Clone> {
    store: Rc<EncryptedStore<B>>,
    aci: ProtocolStores<B>,
    pni: Option<(Pni, ProtocolStores<B>)>,
    our_aci: Aci,
    /// Whether this session knows the `groupidx` backfill is done (its
    /// persisted marker was read or written, [`Self::ensure_group_index`]).
    group_index_ready: Cell<bool>,
    device: DeviceId,
    trust_roots: Vec<PublicKey>,
    /// Test-only: the group server params embedded group changes are
    /// checked against instead of the pinned production ones.
    #[cfg(test)]
    group_server: Option<zkgroup::ServerPublicParams>,
    aci_lock: Mutex<()>,
    pni_lock: Mutex<()>,
    persist_lock: Mutex<()>,
    /// Held by [`Self::handle`] for its whole run (taken after the identity
    /// lock) and by [`Self::commit`]: a vault commit never lands between a
    /// ratchet advance and the `unprocessed` plaintext record of one envelope.
    commit_gate: Mutex<()>,
    /// The session's listed "we sent" answers ([`SentListed`]), here so a
    /// wipe forgets its chat's.
    sent_listed: SentListed,
    wiped: Cell<bool>,
    /// A write of this session failed halfway ([`Self::end_uncommitted`]):
    /// every later commit is refused, so its buffered writes never become
    /// durable; the client ends the session.
    uncommitted: Cell<bool>,
    /// Server time of the last `dedupe` prune.
    last_prune_ms: Cell<Option<u64>>,
    /// An attachment was queued for auto-keep since the last
    /// [`Self::take_keep_enqueued`].
    keep_enqueued: Cell<bool>,
    /// Group conversations whose messages carried a revision above the
    /// stored state's (or that have no state yet), with the highest such
    /// revision, since the last [`Self::take_revisions_seen`]. In memory
    /// only; the client refreshes them after the envelopes' commit.
    revisions_seen: RefCell<Vec<(String, u32)>>,
    /// Adders read from verified embedded group changes, waiting for the
    /// group's state to confirm them ([`Self::hold_adder`]); in memory
    /// only, cleared on lock and wipe.
    held_adders: RefCell<Vec<HeldAdder>>,
    /// Early edits waiting for their target; in memory only, cleared on
    /// lock and wipe (`edit` module docs).
    held_edits: RefCell<Vec<edit::HeldEdit>>,
    /// Early deletes waiting for their target; in memory only, cleared on
    /// lock and wipe (`delete` module docs).
    held_deletes: RefCell<Vec<delete::HeldDelete>>,
    /// Early reactions waiting for their target; in memory only, cleared
    /// on lock and wipe (`reaction` module docs).
    held_reactions: RefCell<Vec<reaction::HeldReaction>>,
    /// Early read syncs waiting for their message ([`HeldRead`]); in
    /// memory only, cleared on lock and wipe.
    held_reads: RefCell<Vec<HeldRead>>,
    /// Kept chunks and messages wiped by deletes since the last
    /// [`Self::take_deleted_media`], for the client's caches.
    deleted_media: RefCell<delete::DeletedMedia>,
    /// Plaintext bytes per kept chunk, as the client's (set before each
    /// envelope); sizes the chunks a delete wipes.
    kept_chunk: Cell<usize>,
    /// Fresh Signal server time, the expiry sweep's clock (set by the
    /// client before each envelope); `None`: unknown, nothing counts as
    /// expired ([`crate::send::compose::expired`]).
    server_now: Cell<Option<u64>>,
    /// The stored account's read receipt setting (provisioning): what
    /// [`Self::read_receipts`] answers until a configuration sync stored
    /// its own (`client/read-receipts`).
    read_receipts: Cell<bool>,
    /// The account's provisioned master key
    /// ([`crate::storage_service::keys::provisioned_master`]): what a
    /// `Keys` sync compares the new effective key with. Memory only.
    provisioned_master: Option<Zeroizing<[u8; 32]>>,
    /// A storage sync was asked for since the last
    /// [`Self::take_storage_wanted`] (a `FetchLatest` or a `Keys` sync).
    storage_wanted: Cell<Option<StorageWanted>>,
    /// Validated typing messages, the newest per (conversation, sender,
    /// device), of at most [`crate::typing::MAX_TYPING`] (conversation,
    /// sender) pairs; drained per envelope by the client's `serve`
    /// ([`Self::take_typing_seen`]), which applies them after the batch's
    /// commit. Memory only, never stored.
    typing_seen: RefCell<Vec<crate::typing::TypingSeen>>,
    /// A Configuration sync staged the typing setting since the last
    /// [`Self::take_typing_changed`]; the client applies it after the
    /// batch's commit.
    typing_changed: Cell<bool>,
    /// A Blocked sync or a message request response staged a change of
    /// the block lists since the last [`Self::take_blocked_changed`]; the
    /// client then drops the typers it hides.
    blocked_changed: Cell<bool>,
    /// The ring changes of the envelope being handled
    /// ([`crate::calls::RingOp`]); drained per envelope by the client's
    /// `serve` ([`Self::take_call_ops`]), which applies them after the
    /// batch's commit. Memory only.
    call_ops: RefCell<Vec<crate::calls::RingOp>>,
    /// Group ring ids noted as cancelled ([`crate::calls::Cancelled`]).
    /// Memory only, cleared on lock and wipe.
    cancelled_rings: RefCell<crate::calls::Cancelled>,
    /// The `X-Signal-Timestamp` of the delivery being handled (set by the
    /// client before each envelope; `None`: none), for the message age.
    delivery_header_ms: Cell<Option<u64>>,
}

/// Why a storage sync is wanted ([`Receiver::take_storage_wanted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StorageWanted {
    /// `FetchLatest{STORAGE_MANIFEST}`.
    Manifest,
    /// A `Keys` sync was stored: the client clears its dropped key.
    NewKeys,
}

/// Key of the read receipt setting set by the configuration sync, in the
/// client namespace: its own record (a tagged `bool`), so no
/// read-modify-write of the account record (the history job rewrites that
/// without the persist lock) can lose it.
pub(crate) const K_READ_RECEIPTS: &str = "read-receipts";

/// A `sentin` flag: a `V1`-tagged `bool`, strictly (errors name it).
fn decode_sent_flag(bytes: &[u8]) -> Result<bool, CoreError> {
    decode_flag("sent flag", bytes)
}

/// A `V1`-tagged `bool` (the read receipt setting), strictly.
fn decode_setting(bytes: &[u8]) -> Result<bool, CoreError> {
    decode_flag("read receipts", bytes)
}

/// A `V1`-tagged `bool` record named `what` in its errors, strictly.
pub(crate) fn decode_flag(what: &str, bytes: &[u8]) -> Result<bool, CoreError> {
    match crate::model::record_layout(bytes) {
        crate::model::Layout::Version(crate::model::V1) => crate::model::exact(what, &bytes[1..]),
        crate::model::Layout::Version(tag) => Err(crate::model::unknown_version(what, tag)),
        crate::model::Layout::M1 => Err(crate::model::record_err(what, "not a versioned record")),
    }
}

pub(crate) fn wiped_err() -> CoreError {
    CoreError::Storage("store wiped (unlinked)".into())
}

fn finish(
    res: Result<(Vec<u8>, bool), SignalProtocolError>,
    sender: String,
    device: DeviceId,
) -> Decrypt {
    match res {
        Ok((plaintext, was_encrypted)) => match unpad(Zeroizing::new(plaintext)) {
            Some(plaintext) => Decrypt::Ok(Decrypted {
                sender,
                device,
                plaintext,
                was_encrypted,
                received_ms: 0,
                has_server_ts: false,
                age_ms: 0,
                to_pni: false,
                replay: false,
            }),
            None => Decrypt::Failed(Some(sender)),
        },
        // A redelivered envelope whose keys are already used (Desktop acks
        // these without an error).
        Err(SignalProtocolError::DuplicatedMessage(..)) => Decrypt::Duplicate { sender, device },
        Err(_) => Decrypt::Failed(Some(sender)),
    }
}

impl<B: KvBackend + Clone> Receiver<B> {
    /// `pni` pairs our PNI with its protocol stores (absent for accounts
    /// without a phone number). Sealed sender is validated against the
    /// production trust roots, which cannot be replaced at runtime.
    pub fn new(
        store: Rc<EncryptedStore<B>>,
        aci: Aci,
        device_id: u32,
        aci_stores: ProtocolStores<B>,
        pni: Option<(Pni, ProtocolStores<B>)>,
    ) -> Result<Self, CoreError> {
        let device = DeviceId::try_from(device_id)
            .map_err(|_| CoreError::Protocol(format!("bad device id {device_id}")))?;
        Ok(Self {
            store,
            aci: aci_stores,
            pni,
            our_aci: aci,
            group_index_ready: Cell::new(false),
            device,
            trust_roots: production_trust_roots()?,
            #[cfg(test)]
            group_server: None,
            aci_lock: Mutex::new(()),
            pni_lock: Mutex::new(()),
            persist_lock: Mutex::new(()),
            commit_gate: Mutex::new(()),
            sent_listed: SentListed::default(),
            wiped: Cell::new(false),
            uncommitted: Cell::new(false),
            last_prune_ms: Cell::new(None),
            keep_enqueued: Cell::new(false),
            revisions_seen: RefCell::new(vec![]),
            held_adders: RefCell::new(vec![]),
            held_edits: RefCell::new(vec![]),
            held_deletes: RefCell::new(vec![]),
            held_reactions: RefCell::new(vec![]),
            held_reads: RefCell::new(vec![]),
            deleted_media: RefCell::default(),
            kept_chunk: Cell::new(crate::kept::KEPT_CHUNK_BYTES),
            server_now: Cell::new(None),
            read_receipts: Cell::new(false),
            provisioned_master: None,
            storage_wanted: Cell::new(None),
            typing_seen: RefCell::new(vec![]),
            typing_changed: Cell::new(false),
            blocked_changed: Cell::new(false),
            call_ops: RefCell::new(vec![]),
            cancelled_rings: RefCell::default(),
            delivery_header_ms: Cell::new(None),
        })
    }

    pub fn from_account(
        store: Rc<EncryptedStore<B>>,
        account: &Account,
        aci_stores: ProtocolStores<B>,
        pni_stores: Option<ProtocolStores<B>>,
    ) -> Result<Self, CoreError> {
        let pni = account.pni.zip(pni_stores);
        let mut r = Self::new(store, account.aci, account.device_id, aci_stores, pni)?;
        r.provisioned_master = crate::storage_service::keys::provisioned_master(account);
        // The stored account's setting (provisioning, then each
        // configuration sync).
        r.read_receipts.set(account.read_receipts);
        Ok(r)
    }

    /// Test-only: replace the sealed-sender trust roots.
    #[cfg(test)]
    pub(crate) fn with_trust_roots(mut self, roots: Vec<PublicKey>) -> Self {
        self.trust_roots = roots;
        self
    }

    /// Test-only: check embedded group changes against `params` (a test
    /// server's) instead of the pinned production params.
    #[cfg(test)]
    pub(crate) fn with_group_server(mut self, params: zkgroup::ServerPublicParams) -> Self {
        self.group_server = Some(params);
        self
    }

    /// The server params embedded group changes are verified against: the
    /// pinned production ones ([`crate::groups::params::server_public_params`]).
    fn group_server(&self) -> &zkgroup::ServerPublicParams {
        #[cfg(test)]
        if let Some(p) = &self.group_server {
            return p;
        }
        crate::groups::params::server_public_params()
    }

    /// The sealed-sender trust roots: incoming certificates are validated
    /// against them, and so is our own sender certificate before a sealed
    /// send uses it.
    pub(crate) fn trust_roots(&self) -> &[PublicKey] {
        &self.trust_roots
    }

    /// The account's encrypted store (the sealed send reads contacts and
    /// the sender certificate record from it).
    pub(crate) fn store(&self) -> &EncryptedStore<B> {
        &self.store
    }

    pub(crate) fn our_aci_str(&self) -> String {
        self.our_aci.service_id_string()
    }

    /// The ACI identity lock. [`crate::send::Sender`] holds it across encrypt +
    /// network + persist so sends and receives never interleave on the stores.
    pub(crate) fn aci_lock(&self) -> &Mutex<()> {
        &self.aci_lock
    }

    /// The PNI identity lock (pre-key maintenance writes the PNI stores).
    pub(crate) fn pni_lock(&self) -> &Mutex<()> {
        &self.pni_lock
    }

    /// The lock around read-modify-write updates of shared records
    /// (conversations); the history importer takes it too. Never hold it
    /// across [`Self::commit`].
    pub(crate) fn persist_lock(&self) -> &Mutex<()> {
        &self.persist_lock
    }

    /// The gate every commit takes (see [`Self::commit`]): writes made while
    /// holding it become durable together. Taken before the persist lock.
    pub(crate) fn commit_gate(&self) -> &Mutex<()> {
        &self.commit_gate
    }

    /// The session's listed "we sent" answers ([`conversation_accepted`]).
    pub(crate) fn sent_listed(&self) -> &SentListed {
        &self.sent_listed
    }

    /// Make sure every stored group has its `groupidx` entry (groups saved
    /// before the index existed): once per vault, gated by the persisted
    /// marker [`K_GROUPIDX_MARKER`]. The client runs it at unlock (and after
    /// linking, and before each connection while it has not succeeded), so
    /// views and [`Self::handle`] never scan. Without the marker: one scan
    /// of the group records ([`backfill_group_index`], damaged ones
    /// skipped) and the marker, written under the persist lock (after a
    /// wiped check) and committed after it is released (the lock order:
    /// never commit under it). The in-memory flag is set only on success,
    /// so a failure is retried by the next call.
    pub(crate) async fn ensure_group_index(&self) -> Result<(), CoreError> {
        if self.group_index_ready.get() {
            return Ok(());
        }
        if !group_index_marked(&self.store).await? {
            {
                let _p = self.persist_lock.lock().await;
                if self.wiped.get() {
                    return Err(wiped_err());
                }
                // Read again under the lock (answered from the cache).
                if !group_index_marked(&self.store).await? {
                    backfill_group_index(&self.store).await?;
                    self.store
                        .put(crate::client::NS, K_GROUPIDX_MARKER, &())
                        .await?;
                }
            }
            self.commit().await?;
        } else if self.wiped.get() {
            return Err(wiped_err());
        }
        self.group_index_ready.set(true);
        Ok(())
    }

    /// Make all buffered writes durable (a vault commit), waiting for any
    /// envelope being handled so that a commit never holds half of one.
    /// Callers may hold the identity locks, never the persist lock.
    pub(crate) async fn commit(&self) -> Result<(), CoreError> {
        let _gate = self.commit_gate.lock().await;
        self.refuse_if_uncommitted()?;
        self.store.flush().await
    }

    /// A buffered change failed halfway and cannot be taken back: refuse
    /// every later commit of this session (its buffered writes are dropped
    /// with the session, as after a failed vault commit). The caller ends
    /// the session.
    pub(crate) fn end_uncommitted(&self) {
        self.uncommitted.set(true);
    }

    /// Whether [`Self::end_uncommitted`] ended this session.
    pub(crate) fn is_uncommitted(&self) -> bool {
        self.uncommitted.get()
    }

    fn refuse_if_uncommitted(&self) -> Result<(), CoreError> {
        if self.uncommitted.get() {
            return Err(CoreError::Storage("locked".into()));
        }
        Ok(())
    }

    /// [`Self::commit`] for a caller that already holds the commit gate
    /// (`_gate`: its guard; the history importer's batch, whose writes and
    /// commit form one unit). Never under the persist lock.
    pub(crate) async fn commit_held(&self, _gate: &MutexGuard<'_, ()>) -> Result<(), CoreError> {
        self.refuse_if_uncommitted()?;
        self.store.flush().await
    }

    /// [`Self::commit`], then `after` while still holding the commit gate
    /// (no other commit can start in between; used to evict what the commit
    /// made durable from the vault client's cache).
    pub(crate) async fn commit_then(&self, after: impl FnOnce()) -> Result<(), CoreError> {
        let _gate = self.commit_gate.lock().await;
        self.refuse_if_uncommitted()?;
        self.store.flush().await?;
        after();
        Ok(())
    }

    /// Whether an incoming message queued attachments for auto-keep since
    /// the last call (the flag is cleared).
    pub(crate) fn take_keep_enqueued(&self) -> bool {
        self.keep_enqueued.replace(false)
    }

    /// The group conversations to refresh because a message carried a
    /// higher revision (see `revisions_seen`); the list is cleared. Call
    /// after the envelopes' commit: no network work runs inside
    /// [`Self::handle`].
    pub(crate) fn take_revisions_seen(&self) -> Vec<(String, u32)> {
        std::mem::take(&mut *self.revisions_seen.borrow_mut())
    }

    /// The typing messages validated since the last call (the newest per
    /// typer and device, of at most [`crate::typing::MAX_TYPING`]
    /// (conversation, sender) pairs); the queue is cleared. `serve` drains
    /// it after each envelope and applies the batch after its commit.
    pub(crate) fn take_typing_seen(&self) -> Vec<crate::typing::TypingSeen> {
        std::mem::take(&mut *self.typing_seen.borrow_mut())
    }

    /// The ring changes queued since the last call (cleared). `serve`
    /// drains them after each envelope (and drops them when it failed) and
    /// applies the batch's after its commit.
    pub(crate) fn take_call_ops(&self) -> Vec<crate::calls::RingOp> {
        std::mem::take(&mut *self.call_ops.borrow_mut())
    }

    /// The `X-Signal-Timestamp` of the next delivery (`None`: it had none),
    /// for the message age of call messages ([`crate::calls::message_age_ms`]).
    pub(crate) fn set_delivery_header_ms(&self, header_ms: Option<u64>) {
        self.delivery_header_ms.set(header_ms);
    }

    /// Whether a Configuration sync staged the typing setting since the
    /// last call (cleared). Call after the envelopes' commit: the client
    /// then applies the setting (`apply_typing_setting`).
    pub(crate) fn take_typing_changed(&self) -> bool {
        self.typing_changed.replace(false)
    }

    /// Whether the block lists were staged since the last call (a Blocked
    /// sync, or a message request response that blocked or unblocked).
    pub(crate) fn take_blocked_changed(&self) -> bool {
        self.blocked_changed.replace(false)
    }

    /// The typing indicators setting
    /// ([`crate::storage_service::typing`]): absent or undecodable is off,
    /// Desktop's default. Read from the vault each time.
    pub(crate) async fn typing_enabled(&self) -> Result<bool, CoreError> {
        Ok(crate::storage_service::typing::load_typing(&self.store)
            .await?
            .unwrap_or(false))
    }

    /// Store the typing setting (tests).
    #[cfg(test)]
    pub(crate) async fn set_typing_enabled(&self, on: bool) {
        crate::storage_service::typing::store_typing(&self.store, on)
            .await
            .unwrap();
    }

    /// Whether a storage sync was asked for since the last call (by a
    /// `FetchLatest{STORAGE_MANIFEST}` or a `Keys` sync; the latter wins),
    /// cleared. Call after the envelopes' commit: the sync is network work.
    pub(crate) fn take_storage_wanted(&self) -> Option<StorageWanted> {
        self.storage_wanted.take()
    }

    fn want_storage(&self, why: StorageWanted) {
        if self.storage_wanted.get() != Some(StorageWanted::NewKeys) {
            self.storage_wanted.set(Some(why));
        }
    }

    /// [`Self::note_group`] for `dm`'s group, if it has one. Called only
    /// once the message passed the receive checks (timestamp, target, first
    /// delivery): a dropped message notes nothing.
    async fn note_group_of(&self, dm: &sp::DataMessage) -> Result<(), CoreError> {
        match &dm.group_v2 {
            Some(ctx) => self.note_group(ctx).await,
            None => Ok(()),
        }
    }

    /// A message of group `ctx` arrived (caller holds the persist lock): an
    /// unknown group gets its record (key only, so it can be fetched); a
    /// revision above the stored state's, or any revision without state,
    /// is noted for [`Self::take_revisions_seen`]. A malformed context or
    /// an undecodable record is skipped (receiving never fails on it).
    async fn note_group(&self, ctx: &sp::GroupContextV2) -> Result<(), CoreError> {
        let Some(key) = ctx
            .master_key
            .as_deref()
            .and_then(|k| <&[u8; 32]>::try_from(k).ok())
        else {
            return Ok(());
        };
        let id = group_conversation_id(key);
        let stored = match get_group(&self.store, &id).await {
            Err(CoreError::Decode(_)) => return Ok(()),
            r => r?,
        };
        let stored_revision = match &stored {
            None => {
                store_group_key(&self.store, key).await?;
                None
            }
            Some(g) => g.state.as_ref().map(|s| s.revision),
        };
        drop(stored);
        let Some(revision) = ctx.revision else {
            return Ok(());
        };
        // Who added us (signal-facts 7.6): only from a change the server
        // signed for this group at this revision, and only held until a
        // fetched state shows we joined at that version (the refresh
        // commits it then). Held at any revision: the state decides.
        if let Some(change) = ctx.group_change.as_deref().filter(|c| !c.is_empty()) {
            use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
            let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*key));
            if let Some(adder) = crate::groups::change::adder_from_change(
                self.group_server(),
                &secret,
                change,
                revision,
                self.our_aci,
            ) {
                self.hold_adder(&id, adder, revision);
            }
        }
        if stored_revision.is_some_and(|r| revision <= r) {
            return Ok(());
        }
        self.note_revision(id, revision);
        Ok(())
    }

    /// Hold `adder`, read from a verified change at `version`, for group
    /// conversation `conv_id` until a fetched state confirms it
    /// ([`Self::take_held_adders`]).
    pub(crate) fn hold_adder(&self, conv_id: &str, adder: Aci, version: u32) {
        let mut held = self.held_adders.borrow_mut();
        if held
            .iter()
            .any(|h| h.conv_id == conv_id && h.adder == adder && h.version == version)
        {
            return;
        }
        if held.len() >= MAX_HELD_ADDERS {
            held.remove(0);
        }
        held.push(HeldAdder {
            conv_id: conv_id.to_owned(),
            adder,
            version,
        });
    }

    /// The held adders of `conv_id` at or below `revision`, removed (a state
    /// at `revision` decides them); later ones stay held.
    pub(crate) fn take_held_adders(&self, conv_id: &str, revision: u32) -> Vec<(Aci, u32)> {
        let mut taken = vec![];
        self.held_adders.borrow_mut().retain(|h| {
            let decided = h.conv_id == conv_id && h.version <= revision;
            if decided {
                taken.push((h.adder, h.version));
            }
            !decided
        });
        taken
    }

    /// Test hook: the held adders.
    #[cfg(test)]
    pub(crate) fn held_adders(&self) -> Vec<(String, Aci, u32)> {
        self.held_adders
            .borrow()
            .iter()
            .map(|h| (h.conv_id.clone(), h.adder, h.version))
            .collect()
    }

    /// Note group `id` for a refresh up to `revision` (the highest wins).
    fn note_revision(&self, id: String, revision: u32) {
        let mut seen = self.revisions_seen.borrow_mut();
        match seen.iter_mut().find(|(c, _)| *c == id) {
            Some((_, r)) => *r = (*r).max(revision),
            None => seen.push((id, revision)),
        }
    }

    /// Test hook: as if an incoming message had queued attachments.
    #[cfg(test)]
    pub(crate) fn mark_keep_enqueued(&self) {
        self.keep_enqueued.set(true);
    }

    /// Set `auto_keep` of conversation `conv_id` (buffered; commit to make
    /// it durable). Turning it off also drops the conversation's pending
    /// `keepq` entries (`keepq` is small and may be listed; each entry's
    /// conversation comes from `msgidx`). `None` if there is no such
    /// conversation.
    pub(crate) async fn set_auto_keep(
        &self,
        conv_id: &str,
        on: bool,
    ) -> Result<Option<Conversation>, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let Some(mut conv) = get_conversation(&self.store, conv_id).await? else {
            return Ok(None);
        };
        if conv.auto_keep != on {
            conv.auto_keep = on;
            put_conversation(&self.store, &conv).await?;
        }
        if !on {
            for (id, ()) in self.store.list::<()>(NS_KEEPQ).await? {
                let Some((msg_id, _)) = crate::kept::parse_attachment_id(&id) else {
                    continue;
                };
                let conv_of = self.store.get::<String>(NS_MSGIDX, msg_id).await?;
                if conv_of.as_deref() == Some(conv_id) {
                    self.store.delete(NS_KEEPQ, &id).await?;
                }
            }
        }
        Ok(Some(conv))
    }

    /// The read receipt setting (Desktop `read-receipt-setting`,
    /// signal-facts 6.7), read from the vault each time: the last
    /// configuration sync's (`client/read-receipts`), else the stored
    /// account's (provisioning). Checked when receipts are queued and again
    /// right before each is sent. An unreadable record counts as off.
    pub(crate) async fn read_receipts(&self) -> Result<bool, CoreError> {
        match self
            .store
            .get_with(crate::client::NS, K_READ_RECEIPTS, decode_setting)
            .await
        {
            Ok(Some(on)) => Ok(on),
            Ok(None) => Ok(self.read_receipts.get()),
            Err(CoreError::Decode(_)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The stored account's setting, as [`Self::from_account`] sets it
    /// (tests without an account record).
    #[cfg(test)]
    pub(crate) fn set_read_receipts(&self, on: bool) {
        self.read_receipts.set(on);
    }

    /// Store `on` as the read receipt setting (`client/read-receipts`,
    /// buffered: the caller commits). Caller holds the persist lock.
    pub(crate) async fn store_read_receipts(&self, on: bool) -> Result<(), CoreError> {
        let bytes = crate::model::encode_tagged("read receipts", crate::model::V1, &on)?;
        self.store
            .put_encoded(crate::client::NS, K_READ_RECEIPTS, &bytes)
            .await
    }

    /// Whether the store was wiped (unlinked); senders must stop writing.
    pub(crate) fn is_wiped(&self) -> bool {
        self.wiped.get()
    }

    /// Persist an outgoing direct message (conversation created on demand,
    /// `last_ts` bumped, id indexed). Caller holds [`Self::aci_lock`]; this
    /// takes the persist lock (always after the identity lock). A message that
    /// is already stored is left as is (no events). Returns the UI events.
    pub(crate) async fn persist_outgoing(&self, message: Message) -> Result<Vec<Event>, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let target = Target::direct(message.conv_id.clone(), None);
        // Our own message carries the conversation's timer: no version.
        self.store_message(&target, message, 0).await
    }

    /// Apply our own action from this device (a reaction, an edit or a
    /// delete for everyone, signal-facts 6.4-6.6) exactly as the same
    /// action from our other device: `sent` is the transcript it sends
    /// ([`crate::send::Sender::own_transcript`]), handled as a received
    /// `SyncMessage.Sent` from us at Signal server time `server_ms`. Caller
    /// holds the ACI lock (and the commit gate); this takes the persist
    /// lock. Buffered; the events of what changed (none: it did not apply).
    pub(crate) async fn apply_own_sent(
        &self,
        sent: sp::sync_message::Sent,
        server_ms: u64,
    ) -> Result<Vec<Event>, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let ts = sent.timestamp.unwrap_or(0);
        let d = Decrypted {
            sender: self.our_aci_str(),
            device: self.device,
            plaintext: Zeroizing::new(vec![]),
            was_encrypted: true,
            received_ms: server_ms,
            has_server_ts: true,
            age_ms: 0,
            to_pni: false,
            replay: false,
        };
        self.on_sent(&d, ts, sent).await
    }

    /// Our delete for everyone of our tombstone `id` of `conv_id` gave up
    /// (`failed`: the timestamp it named) or goes again (`None`): its
    /// `delete_failed`, apart from the send state. Takes the persist lock;
    /// buffered. Its `MessageUpdated` event; none when it is no tombstone
    /// of ours or nothing changed.
    pub(crate) async fn set_own_delete_failed(
        &self,
        conv_id: &str,
        id: &str,
        failed: Option<u64>,
    ) -> Result<Vec<Event>, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let me = self.our_aci_str();
        let Some(mut msg) = absent_if_undecodable(get_message(&self.store, conv_id, id).await)?
            .filter(|m| m.outgoing && m.sender == me && m.deleted)
        else {
            return Ok(vec![]);
        };
        if msg.delete_failed == failed {
            return Ok(vec![]);
        }
        msg.delete_failed = failed;
        put_message(&self.store, &msg).await?;
        Ok(vec![Event::MessageUpdated {
            message: message_view(&self.store, Some(&me), &msg).await?,
        }])
    }

    /// Our edit `edit_ts` of message `id` of `conv_id` gave up (`failed`)
    /// or went (or goes again): its `edit_failed`, apart from the send
    /// state. Only while that edit is the newest version (`edited_at`): an
    /// older edit that gave up while a newer one is applied changes
    /// nothing (the newer one carries the current version). Takes the
    /// persist lock; buffered. Its `MessageUpdated` event; none when it is
    /// no live, edited message of ours or nothing changed.
    pub(crate) async fn set_own_edit_failed(
        &self,
        conv_id: &str,
        id: &str,
        edit_ts: u64,
        failed: bool,
    ) -> Result<Vec<Event>, CoreError> {
        let failed = failed.then_some(edit_ts);
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let me = self.our_aci_str();
        let Some(mut msg) = absent_if_undecodable(get_message(&self.store, conv_id, id).await)?
            .filter(|m| m.outgoing && m.sender == me && !m.deleted && m.edited_at == Some(edit_ts))
        else {
            return Ok(vec![]);
        };
        if msg.edit_failed == failed {
            return Ok(vec![]);
        }
        msg.edit_failed = failed;
        put_message(&self.store, &msg).await?;
        Ok(vec![Event::MessageUpdated {
            message: message_view(&self.store, Some(&me), &msg).await?,
        }])
    }

    /// A queued reaction of ours (sent timestamp `ts`; a removal when
    /// `removal`) gave up having reached nobody, or was a removal: Desktop's
    /// `markOutgoingReactionFailed` drops it, so the reaction shown is our
    /// last one before it, `prev` (emoji and sent timestamp; `None`: none).
    /// Only while message `id` of `conv_id` still shows what that entry set
    /// (a later reaction of ours stays). Takes the persist lock; buffered.
    /// Its `MessageUpdated` event, if it changed.
    pub(crate) async fn revert_own_reaction(
        &self,
        conv_id: &str,
        id: &str,
        ts: u64,
        removal: bool,
        prev: Option<(&str, u64)>,
    ) -> Result<Vec<Event>, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let me = self.our_aci_str();
        let Some(mut msg) = absent_if_undecodable(get_message(&self.store, conv_id, id).await)?
        else {
            return Ok(vec![]);
        };
        if msg.deleted {
            return Ok(vec![]);
        }
        let ours = msg.reactions.iter().position(|r| r.reactor == me);
        let shows_it = match ours {
            Some(i) => !removal && msg.reactions[i].sent_ts == ts,
            None => removal,
        };
        if !shows_it {
            return Ok(vec![]);
        }
        let restored = prev.map(|(emoji, sent_ts)| crate::model::Reaction {
            reactor: me.clone(),
            emoji: emoji.to_owned(),
            sent_ts,
        });
        match (ours, restored) {
            (Some(i), Some(r)) => {
                msg.reactions[i].emoji.zeroize();
                msg.reactions[i] = r;
            }
            (Some(i), None) => {
                let mut r = msg.reactions.remove(i);
                r.emoji.zeroize();
            }
            (None, Some(r)) if msg.reactions.len() < crate::model::MAX_REACTIONS => {
                msg.reactions.push(r);
            }
            (None, _) => return Ok(vec![]),
        }
        put_message(&self.store, &msg).await?;
        Ok(vec![Event::MessageUpdated {
            message: message_view(&self.store, Some(&me), &msg).await?,
        }])
    }

    /// [`Self::persist_outgoing`] for a message to group conversation
    /// `message.conv_id` (its conversation created on demand; the timer is
    /// the group's, no version).
    pub(crate) async fn persist_outgoing_group(
        &self,
        message: Message,
    ) -> Result<Vec<Event>, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let target = Target {
            id: message.conv_id.clone(),
            kind: ConversationKind::Group,
            e164: None,
        };
        self.store_message(&target, message, 0).await
    }

    /// After a group retry: the stored outgoing message `id` of `conv_id`
    /// gets `not_delivered`; a `Failed` one becomes `Sent` when
    /// `delivered_some` (other statuses stay: receipts may have moved it
    /// on); with `wipe_quote` its quote is wiped (the retry sent it so). Buffered; commit to make it durable. The updated message and
    /// its `MessageUpdated` event.
    pub(crate) async fn update_outgoing_group(
        &self,
        conv_id: &str,
        id: &str,
        not_delivered: Vec<Aci>,
        delivered_some: bool,
        wipe_quote: bool,
    ) -> Result<(Message, Vec<Event>), CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let mut msg = get_message(&self.store, conv_id, id)
            .await?
            .filter(|m| m.outgoing)
            .ok_or_else(|| CoreError::Storage("message not found".into()))?;
        msg.not_delivered = not_delivered;
        if delivered_some {
            msg.delivered_some = Some(true);
            if msg.status == MessageStatus::Failed {
                msg.status = MessageStatus::Sent;
            }
        }
        // The retry went with the quote wiped: stored as it went out, the
        // copy out of its index. The message first: a write that fails
        // after it leaves an index entry naming a wiped quote (harmless),
        // never an unindexed copy that a later delete could not find.
        let indexed = (wipe_quote
            && msg
                .quote
                .as_ref()
                .is_some_and(|q| q.kind != crate::model::QuoteKind::Removed))
        .then(|| msg.clone());
        if indexed.is_some()
            && let Some(q) = msg.quote.as_mut()
        {
            quote::wipe_quote(q);
        }
        put_message(&self.store, &msg).await?;
        if let Some(old) = indexed {
            drop_quote_index(&self.store, &old).await?;
        }
        let event = Event::MessageUpdated {
            message: message_view(&self.store, Some(&self.our_aci_str()), &msg).await?,
        };
        Ok((msg, vec![event]))
    }

    /// Replace the stored outgoing `Failed` message `message.id` of
    /// `message.conv_id` with `message` (a resend of an attachment message
    /// that reuses its id and timestamp): its media index entries are
    /// written again with it. A disappearing timer that already started
    /// on the stored message is kept (its sweep entry stays valid), and so
    /// are its quote and ranges (settled and indexed when it was stored).
    /// Buffered; commit to make it durable. A missing message, or one that
    /// is not an outgoing `Failed` one of ours with that timestamp, is an
    /// error (nothing written); so is a tombstone (deleted for everyone:
    /// never brought back, and a resend never carries a delete's flag).
    /// The stored message and its
    /// `MessageUpdated` event (with the `kept` flags).
    pub(crate) async fn replace_outgoing(
        &self,
        mut message: Message,
    ) -> Result<(Message, Vec<Event>), CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let old = get_message(&self.store, &message.conv_id, &message.id)
            .await?
            // Never a tombstone: a resend must not bring deleted content
            // back (the send paths refuse one under the ACI lock first,
            // `resend_still_wanted`; this holds for every caller).
            .filter(|m| {
                m.outgoing
                    && !m.deleted
                    && m.status == MessageStatus::Failed
                    && m.sender == message.sender
                    && m.ts == message.ts
            })
            .ok_or_else(|| CoreError::Storage("message not found".into()))?;
        if old.expires_at.is_some() {
            message.expires_in_ms = old.expires_in_ms;
            message.expires_at = old.expires_at;
        }
        // The stored quote and ranges stay: they are settled and indexed
        // (a quote wiped meanwhile must not come back), unless the resend
        // went with the quote wiped (its original deleted, expired or
        // unreadable by then): then that is stored, as it went out, and
        // the copy leaves its index.
        message.ranges = old.ranges.clone();
        // What hangs off the stored record stays unless this send sets it
        // (a resend never meets an edited or reacted record today; if that
        // ever changes, nothing of it is dropped).
        if message.revisions.is_empty() && !old.revisions.is_empty() {
            message.revisions = old.revisions.clone();
            message.edited_at = old.edited_at;
            message.index_ts = old.index_ts.clone();
        }
        if message.reactions.is_empty() {
            message.reactions = old.reactions.clone();
        }
        if message.edit_failed.is_none() && message.edited_at == old.edited_at {
            message.edit_failed = old.edit_failed;
        }
        if message.delivered_some.is_none() {
            message.delivered_some = old.delivered_some;
        }
        let wiped = wipes_quote(&old, &message);
        if !wiped {
            message.quote = old.quote.clone();
        }
        expiry::track(&self.store, &message).await?;
        media::put_for_message(&self.store, &message).await?;
        put_message(&self.store, &message).await?;
        // After the message (see `update_outgoing_group`).
        if wiped {
            drop_quote_index(&self.store, &old).await?;
        }
        drop(old);
        let event = Event::MessageUpdated {
            message: message_view(&self.store, Some(&self.our_aci_str()), &message).await?,
        };
        Ok((message, vec![event]))
    }

    /// Mark the stored outgoing message `id` of `conv_id` not kept for
    /// `reason` (its own copy is not in the vault). Buffered; commit to make it
    /// durable. The updated message and its `MessageUpdated` event.
    pub(crate) async fn set_not_kept(
        &self,
        conv_id: &str,
        id: &str,
        reason: crate::model::NotKept,
    ) -> Result<(Message, Vec<Event>), CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let mut msg = get_message(&self.store, conv_id, id)
            .await?
            .filter(|m| m.outgoing)
            .ok_or_else(|| CoreError::Storage("message not found".into()))?;
        msg.not_kept = Some(reason);
        put_message(&self.store, &msg).await?;
        let event = Event::MessageUpdated {
            message: message_view(&self.store, Some(&self.our_aci_str()), &msg).await?,
        };
        Ok((msg, vec![event]))
    }

    /// A kept copy of the stored message `id` of `conv_id` exists now:
    /// clear its `not_kept` reason. Buffered; commit to make it durable.
    /// Whether it changed (`false`: no such message, or none was set).
    pub(crate) async fn clear_not_kept(&self, conv_id: &str, id: &str) -> Result<bool, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let Some(mut msg) = get_message(&self.store, conv_id, id).await? else {
            return Ok(false);
        };
        if msg.not_kept.take().is_none() {
            return Ok(false);
        }
        put_message(&self.store, &msg).await?;
        Ok(true)
    }

    /// The server rejected our credentials (401/403 on the authenticated
    /// socket): wipe the local store and report [`Event::Unlinked`]. Waits for
    /// an in-flight [`handle`](Self::handle); every later call fails.
    ///
    /// Only this receiver stops writing. Owners of any other handle to the
    /// same `EncryptedStore` / `ProtocolStores` (sender, session layer; Task
    /// 12) must drop them on `Unlinked` and never write through them again:
    /// writes after the wipe create orphan records without a header.
    pub async fn on_auth_failure(&self) -> Result<Event, CoreError> {
        self.wipe().await?;
        Ok(Event::Unlinked)
    }

    /// Delete everything in the store (every namespace, the account and the
    /// protocol state) once no envelope, send or persist is in progress;
    /// afterwards this receiver refuses all work.
    pub async fn wipe(&self) -> Result<(), CoreError> {
        let _a = self.aci_lock.lock().await;
        let _p = self.pni_lock.lock().await;
        let _s = self.persist_lock.lock().await;
        self.wiped.set(true);
        self.clear_held_state();
        self.store.wipe_shared().await
    }

    /// Process one serialized `Envelope`. `server_timestamp_ms` (the request's
    /// `X-Signal-Timestamp`) is the sealed-sender validation time when the
    /// envelope carries no `serverTimestamp`. See the module docs for the ack
    /// contract.
    pub async fn handle(
        &self,
        envelope: &[u8],
        server_timestamp_ms: u64,
    ) -> Result<Vec<Event>, CoreError> {
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let Ok(env) = sp::Envelope::decode(envelope) else {
            return Ok(vec![Event::DecryptionError { sender: None }]);
        };
        let source = parse_service_id(
            env.source_service_id_binary.as_deref(),
            env.source_service_id.as_deref(),
        );
        let source_str = source.map(|s| s.service_id_string());
        let dest = parse_service_id(
            env.destination_service_id_binary.as_deref(),
            env.destination_service_id.as_deref(),
        );
        let (scope, stores, local_name) = match dest {
            None => (Scope::Aci, &self.aci, self.our_aci_str()),
            Some(d) if d == ServiceId::from(self.our_aci) => {
                (Scope::Aci, &self.aci, self.our_aci_str())
            }
            Some(d) => match &self.pni {
                Some((pni, s)) if d == ServiceId::from(*pni) => {
                    (Scope::Pni, s, pni.service_id_string())
                }
                _ => return Ok(vec![Event::DecryptionError { sender: source_str }]),
            },
        };
        let lock = match scope {
            Scope::Aci => &self.aci_lock,
            Scope::Pni => &self.pni_lock,
        };
        let _guard = lock.lock().await;
        let _gate = self.commit_gate.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        // Server time: sealed-sender validation time and dedupe clock.
        let now_ms = env
            .server_timestamp
            .filter(|t| *t > 0)
            .unwrap_or(server_timestamp_ms);
        self.maybe_prune_dedupe(now_ms).await;

        use sp::envelope::Type;
        let ty = env
            .r#type
            .and_then(|t| Type::try_from(t).ok())
            .unwrap_or(Type::Unknown);
        let client_ts = env.client_timestamp.unwrap_or(0);

        if ty == Type::ServerDeliveryReceipt {
            let Some(from) = source_str else {
                return Ok(vec![]);
            };
            let _p = self.persist_lock.lock().await;
            return self
                .apply_receipts(&from, MessageStatus::Delivered, &[client_ts])
                .await;
        }

        let mut identity = TrackingIdentity {
            inner: stores.clone(),
            our_aci: self.our_aci_str(),
            changed: RefCell::new(vec![]),
        };
        let local = ProtocolAddress::new(local_name, self.device);
        let outcome = self
            .decrypt(
                &env,
                ty,
                scope,
                source,
                stores,
                &mut identity,
                &local,
                now_ms,
            )
            .await;
        let mut events: Vec<Event> = identity
            .changed
            .into_inner()
            .into_iter()
            .map(|conv_id| Event::IdentityChanged { conv_id })
            .collect();
        let mut d = match outcome {
            Decrypt::Ok(d) => d,
            Decrypt::Duplicate { sender, device } => {
                let key = format!("{sender}.{device}.{client_ts}");
                let Some(plaintext) = self.store.get::<Vec<u8>>(NS_UNPROCESSED, &key).await? else {
                    return Ok(events);
                };
                let plaintext = Zeroizing::new(plaintext);
                Decrypted {
                    sender,
                    device,
                    plaintext,
                    was_encrypted: true,
                    received_ms: now_ms,
                    has_server_ts: false,
                    age_ms: 0,
                    to_pni: false,
                    replay: true,
                }
            }
            Decrypt::Drop => return Ok(events),
            Decrypt::Failed(sender) => {
                events.push(Event::DecryptionError { sender });
                return Ok(events);
            }
        };
        d.received_ms = now_ms;
        d.has_server_ts = env.server_timestamp.is_some_and(|t| t > 0);
        d.age_ms =
            crate::calls::message_age_ms(self.delivery_header_ms.get(), env.server_timestamp);
        d.to_pni = scope == Scope::Pni;
        let key = d.key(client_ts);
        let Ok(content) = sp::Content::decode(&d.plaintext[..]) else {
            if d.replay {
                self.store.delete(NS_UNPROCESSED, &key).await?;
            }
            events.push(Event::DecryptionError {
                sender: Some(d.sender),
            });
            return Ok(events);
        };
        // Typing and calls are never stored here (signal-facts §11.1,
        // §12.5; Desktop removes call messages from its cache before
        // handling them, `MessageReceiver` L2851): one lost to a failure
        // below is not redelivered.
        let typing = matches!(
            content.content,
            Some(sp::content::Content::TypingMessage(_) | sp::content::Content::CallMessage(_))
        );
        if d.was_encrypted && !d.replay && !typing {
            // Before anything else: the ratchet has advanced, so this is the
            // only copy of the plaintext if persisting fails below.
            self.store.put(NS_UNPROCESSED, &key, &*d.plaintext).await?;
        }
        if !d.was_encrypted {
            // Only decryption-error receipts travel unencrypted; resend
            // requests are not supported in M1, anything else is dropped.
            return Ok(events);
        }
        if let Some(skdm) = content
            .sender_key_distribution_message
            .as_deref()
            .filter(|b| !b.is_empty())
        {
            // Failure is logged-and-ignored in Desktop as well.
            if let Ok(skdm) = SenderKeyDistributionMessage::try_from(skdm) {
                let addr = ProtocolAddress::new(d.sender.clone(), d.device);
                let _ = process_sender_key_distribution_message(&addr, &skdm, &mut stores.clone())
                    .await;
            }
        }
        let _p = self.persist_lock.lock().await;
        events.extend(self.process_content(&d, client_ts, content).await?);
        // A replay deletes its record, typing and calls too: an older build
        // stored every plaintext here before processing it.
        if !typing || d.replay {
            self.store.delete(NS_UNPROCESSED, &key).await?;
        }
        Ok(events)
    }

    /// Drop `dedupe` entries older than [`DEDUPE_TTL_MS`] (server time), at
    /// most once per [`DEDUPE_PRUNE_INTERVAL_MS`]. Best effort: errors are
    /// ignored (a missed prune only costs space).
    async fn maybe_prune_dedupe(&self, now_ms: u64) {
        if now_ms == 0
            || self
                .last_prune_ms
                .get()
                .is_some_and(|last| now_ms < last.saturating_add(DEDUPE_PRUNE_INTERVAL_MS))
        {
            return;
        }
        self.last_prune_ms.set(Some(now_ms));
        let _p = self.persist_lock.lock().await;
        let Ok(entries) = self.store.list::<u64>(NS_DEDUPE).await else {
            return;
        };
        for (k, at) in entries {
            if at.saturating_add(DEDUPE_TTL_MS) < now_ms {
                let _ = self.store.delete(NS_DEDUPE, &k).await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn decrypt(
        &self,
        env: &sp::Envelope,
        ty: sp::envelope::Type,
        scope: Scope,
        source: Option<ServiceId>,
        stores: &ProtocolStores<B>,
        identity: &mut TrackingIdentity<B>,
        local: &ProtocolAddress,
        validation_ms: u64,
    ) -> Decrypt {
        use sp::envelope::Type;
        let content = env.content.as_deref().unwrap_or_default();
        match ty {
            Type::DoubleRatchet | Type::PrekeyMessage | Type::PlaintextContent => {
                let Some(src) = source else {
                    return Decrypt::Failed(None);
                };
                // Desktop drops non-receipt envelopes from a PNI.
                if !matches!(src, ServiceId::Aci(_)) {
                    return Decrypt::Drop;
                }
                // Only pre-key messages may be addressed to our PNI.
                if scope == Scope::Pni && ty != Type::PrekeyMessage {
                    return Decrypt::Drop;
                }
                let sender = src.service_id_string();
                let Ok(device) = DeviceId::try_from(env.source_device_id.unwrap_or(1)) else {
                    return Decrypt::Failed(Some(sender));
                };
                let remote = ProtocolAddress::new(sender.clone(), device);
                let res = match ty {
                    Type::PlaintextContent => {
                        PlaintextContent::try_from(content).map(|p| (p.body().to_vec(), false))
                    }
                    Type::DoubleRatchet => {
                        decrypt_whisper(content, &remote, local, stores, identity).await
                    }
                    _ => decrypt_prekey(content, &remote, local, stores, identity).await,
                };
                finish(res, sender, device)
            }
            Type::UnidentifiedSender => {
                if scope == Scope::Pni {
                    return Decrypt::Drop;
                }
                self.decrypt_sealed(content, stores, identity, local, validation_ms)
                    .await
            }
            _ => Decrypt::Failed(source.map(|s| s.service_id_string())),
        }
    }

    async fn decrypt_sealed(
        &self,
        content: &[u8],
        stores: &ProtocolStores<B>,
        identity: &mut TrackingIdentity<B>,
        local: &ProtocolAddress,
        validation_ms: u64,
    ) -> Decrypt {
        let Ok(usmc) = sealed_sender_decrypt_to_usmc(content, identity).await else {
            return Decrypt::Failed(None);
        };
        let Ok(cert) = usmc.sender() else {
            return Decrypt::Failed(None);
        };
        // Desktop `#validateUnsealedEnvelope`: the server timestamp is "now".
        let valid = validation_ms > 0
            && cert
                .validate_with_trust_roots(
                    &self.trust_roots,
                    Timestamp::from_epoch_millis(validation_ms),
                )
                .unwrap_or(false);
        if !valid {
            return Decrypt::Failed(None);
        }
        let (Ok(uuid), Ok(device), Ok(msg_type), Ok(inner)) = (
            cert.sender_uuid(),
            cert.sender_device_id(),
            usmc.msg_type(),
            usmc.contents(),
        ) else {
            return Decrypt::Failed(None);
        };
        let Some(ServiceId::Aci(sender_aci)) = ServiceId::parse_from_service_id_string(uuid) else {
            return Decrypt::Failed(None);
        };
        let sender = sender_aci.service_id_string();
        if sender_aci == self.our_aci && device == self.device {
            // Sealed sender message sent by this very device.
            return Decrypt::Failed(Some(sender));
        }
        let remote = ProtocolAddress::new(sender.clone(), device);
        let res = match msg_type {
            CiphertextMessageType::Whisper => {
                decrypt_whisper(inner, &remote, local, stores, identity).await
            }
            CiphertextMessageType::PreKey => {
                decrypt_prekey(inner, &remote, local, stores, identity).await
            }
            CiphertextMessageType::SenderKey => group_decrypt(inner, &mut stores.clone(), &remote)
                .await
                .map(|p| (p, true)),
            CiphertextMessageType::Plaintext => {
                PlaintextContent::try_from(inner).map(|p| (p.body().to_vec(), false))
            }
        };
        finish(res, sender, device)
    }

    async fn process_content(
        &self,
        d: &Decrypted,
        client_ts: u64,
        content: sp::Content,
    ) -> Result<Vec<Event>, CoreError> {
        use sp::content::Content as C;
        if self.is_blocked_content(d, &content).await? {
            return Ok(vec![]);
        }
        match content.content {
            Some(C::DataMessage(dm)) => self.on_data_message(d, client_ts, dm).await,
            Some(C::SyncMessage(sm)) => self.on_sync_message(d, client_ts, sm).await,
            Some(C::EditMessage(mut em)) => self.on_edit(d, client_ts, &mut em).await,
            Some(C::ReceiptMessage(r)) => {
                use sp::receipt_message::Type;
                let status = match r.r#type.and_then(|t| Type::try_from(t).ok()) {
                    Some(Type::Delivery) => MessageStatus::Delivered,
                    Some(Type::Read) => MessageStatus::Read,
                    // Viewed (media) receipts carry nothing we show in M1.
                    _ => return Ok(vec![]),
                };
                self.apply_receipts(&d.sender, status, &r.timestamp).await
            }
            Some(C::TypingMessage(tm)) => {
                self.on_typing(d, client_ts, &tm).await?;
                Ok(vec![])
            }
            // Boxed: kept off the stack of every envelope's future.
            Some(C::CallMessage(cm)) => Box::pin(self.on_call_message(d, client_ts, &cm)).await,
            // Null, stories, decryption-error receipts: ignored in M1
            // (acked, no events).
            _ => Ok(vec![]),
        }
    }

    /// Whether `content` is to be dropped as blocked (Desktop drops it after
    /// decryption: no message, notification or receipt): anything from a
    /// blocked sender, and a message or edit of a blocked group. Never our
    /// own account's (sync transcripts are kept).
    async fn is_blocked_content(
        &self,
        d: &Decrypted,
        content: &sp::Content,
    ) -> Result<bool, CoreError> {
        use sp::content::Content as C;
        if d.sender == self.our_aci_str() {
            return Ok(false);
        }
        let blocked = accept::load_blocked(&self.store).await?;
        if let Some(aci) = Aci::parse_from_service_id_string(&d.sender)
            && accept::is_sender_blocked(&self.store, &blocked, &aci).await?
        {
            return Ok(true);
        }
        if blocked.groups.is_empty() {
            return Ok(false);
        }
        let dm = match &content.content {
            Some(C::DataMessage(dm)) => Some(dm),
            Some(C::EditMessage(em)) => em.data_message.as_ref(),
            // A typing message names the group by its identifier.
            Some(C::TypingMessage(tm)) => {
                return Ok(tm
                    .group_id
                    .as_deref()
                    .and_then(|g| <&[u8; 32]>::try_from(g).ok())
                    .is_some_and(|g| blocked.group_blocked(g)));
            }
            _ => None,
        };
        let key = dm
            .and_then(|dm| dm.group_v2.as_ref())
            .and_then(|g| g.master_key.as_deref())
            .and_then(|k| <&[u8; 32]>::try_from(k).ok());
        Ok(key.is_some_and(|k| blocked.group_blocked(&group_identifier(k))))
    }

    /// Validate a typing message (Desktop `onTyping`, bg L2503-2593;
    /// `MessageReceiver` L2919-2973; `notifyTyping`, conv L6191-6267) and
    /// queue it ([`Self::take_typing_seen`]); a dropped one leaves nothing.
    /// Blocked senders and groups were dropped before
    /// ([`Self::is_blocked_content`]). Never writes: no conversation is
    /// created. An absent or unknown action is a STOP, an empty `groupId`
    /// is a direct chat (as Desktop). Dropped when the setting is off; from
    /// our own account (any device); with a non-zero timestamp that is not
    /// the envelope's; with a non-empty `groupId` that is not 32 bytes
    /// (never shown in the 1:1 chat instead, DIFFERS); for a group not
    /// stored, without a fetched state, that ended, that we are not a full
    /// member of, that the sender is not a member of, or that is
    /// announcement-only while the sender is no admin; for a direct chat
    /// not stored; for a chat we have not accepted (a message request, an
    /// invite: [`conversation_accepted`]). The queue keeps each typer's newest only, and at most
    /// [`crate::typing::MAX_TYPING`] (conversation, sender) pairs.
    async fn on_typing(
        &self,
        d: &Decrypted,
        client_ts: u64,
        tm: &sp::TypingMessage,
    ) -> Result<(), CoreError> {
        use sp::typing_message::Action;
        if !self.typing_enabled().await? {
            return Ok(());
        }
        let Some(sender) = Aci::parse_from_service_id_string(&d.sender) else {
            return Ok(());
        };
        if sender == self.our_aci {
            return Ok(());
        }
        // Desktop compares only when both are set and non-zero (MR L2927).
        if tm
            .timestamp
            .filter(|&t| t != 0)
            .is_some_and(|t| client_ts != 0 && t != client_ts)
        {
            return Ok(());
        }
        // `started: action === STARTED` (MR L2966-2968): anything else
        // stops.
        let started = tm.action.and_then(|a| Action::try_from(a).ok()) == Some(Action::Started);
        // An empty `groupId` is absent (MR L2951, `groupId?.byteLength`).
        let conv = match tm.group_id.as_deref().filter(|g| !g.is_empty()) {
            None => {
                let id = sender.service_id_string();
                match get_conversation(&self.store, &id).await {
                    Ok(Some(c)) if c.kind == ConversationKind::Direct => c,
                    Ok(_) | Err(CoreError::Decode(_)) => return Ok(()),
                    Err(e) => return Err(e),
                }
            }
            Some(gid) => {
                let Ok(gid) = <&[u8; 32]>::try_from(gid) else {
                    return Ok(());
                };
                let conv = match self.store.get::<String>(NS_GROUPIDX, &hex(gid)).await {
                    Ok(Some(conv)) => conv,
                    Ok(None) | Err(CoreError::Decode(_)) => return Ok(()),
                    Err(e) => return Err(e),
                };
                let state = match get_group(&self.store, &conv).await {
                    Ok(Some(mut g)) => g.state.take(),
                    Ok(None) | Err(CoreError::Decode(_)) => return Ok(()),
                    Err(e) => return Err(e),
                };
                let Some(s) = state else {
                    return Ok(());
                };
                if !call::group_gate(&s, &sender) {
                    return Ok(());
                }
                // Its stored chat, or (none stored yet) the bare group id:
                // only its id and kind are asked below.
                match get_conversation(&self.store, &conv).await {
                    Ok(Some(c)) => c,
                    Ok(None) | Err(CoreError::Decode(_)) => {
                        let Some(c) = placeholder(&conv) else {
                            return Ok(());
                        };
                        c
                    }
                    Err(e) => return Err(e),
                }
            }
        };
        // Not in a chat we have not accepted (a direct message request, a
        // group not accepted, an invite): Desktop's row shows "Message
        // request" there, never the dots (ConversationListItem L136-151),
        // and the bubble is hidden too (stricter than Desktop, DIFFERS:
        // an unknown sender's activity is not surfaced). The same rule and
        // cache as our own sends ([`typing_chat`]).
        let own = self.our_aci_str();
        if !conversation_accepted(&self.store, Some(&own), &conv, Some(self.sent_listed())).await? {
            return Ok(());
        }
        let seen = crate::typing::TypingSeen {
            conv_id: conv.id,
            sender: sender.service_id_string(),
            device: u32::from(d.device),
            started,
        };
        let mut queue = self.typing_seen.borrow_mut();
        // The same typer again: only its newest counts (it moves to the end).
        queue.retain(|q| {
            (q.conv_id.as_str(), q.sender.as_str(), q.device)
                != (seen.conv_id.as_str(), seen.sender.as_str(), seen.device)
        });
        let pair_known = queue
            .iter()
            .any(|q| q.conv_id == seen.conv_id && q.sender == seen.sender);
        let pairs = queue
            .iter()
            .map(|q| (q.conv_id.as_str(), q.sender.as_str()))
            .collect::<std::collections::BTreeSet<_>>()
            .len();
        if pair_known || pairs < crate::typing::MAX_TYPING {
            queue.push(seen);
        }
        Ok(())
    }

    /// Validate a DataMessage the way Desktop's `processDataMessage` does and
    /// return its body and attachment pointers, or `None` if it carries
    /// nothing to store. The timestamp must match; then the attachments are
    /// the valid ones among the first [`MAX_ATTACHMENTS_PER_MESSAGE`]
    /// pointers, and the body counts if it passes [`Self::text_body`]. A body
    /// over [`MAX_BODY_BYTES`] is dropped (with the message, if that leaves
    /// nothing), except next to a valid attachment: then it is shortened and
    /// ends in [`TRUNCATED_MARKER`]. A view-once message keeps no pointers
    /// ([`Self::view_once_body`]). Pointer key bytes in `dm` are wiped on
    /// every exit.
    fn payload(dm: &mut sp::DataMessage, expected_ts: u64) -> Option<(String, Vec<AttachmentRef>)> {
        let out = Self::payload_inner(dm, expected_ts);
        for p in &mut dm.attachments {
            if let Some(k) = p.key.as_mut() {
                k.zeroize();
            }
        }
        out
    }

    fn payload_inner(
        dm: &sp::DataMessage,
        expected_ts: u64,
    ) -> Option<(String, Vec<AttachmentRef>)> {
        if expected_ts == 0 || dm.timestamp != Some(expected_ts) {
            return None;
        }
        if dm.is_view_once == Some(true) {
            return Self::view_once_body(dm).map(|body| (body, vec![]));
        }
        let attachments: Vec<AttachmentRef> = dm
            .attachments
            .iter()
            .take(MAX_ATTACHMENTS_PER_MESSAGE)
            .filter_map(attachment_ref)
            .collect();
        let body = match Self::text_body(dm) {
            Some(b) => b,
            None => match dm.body.as_deref() {
                Some(long) if long.len() > MAX_BODY_BYTES && !attachments.is_empty() => {
                    shorten(long)
                }
                _ => String::new(),
            },
        };
        if body.is_empty() && attachments.is_empty() {
            return None;
        }
        Some((body, attachments))
    }

    /// A view-once message: no attachment pointers are kept (its media is
    /// never stored, viewable, kept or saved here), only the real body, if
    /// any, and [`VIEW_ONCE_MARKER`] on its own line, shortened to fit
    /// [`MAX_BODY_BYTES`]. `None` if it carries neither body nor pointers.
    fn view_once_body(dm: &sp::DataMessage) -> Option<String> {
        let real = dm.body.as_deref().unwrap_or_default();
        if real.is_empty() && dm.attachments.is_empty() {
            return None;
        }
        if real.is_empty() {
            return Some(VIEW_ONCE_MARKER.to_string());
        }
        let room = MAX_BODY_BYTES - 1 - VIEW_ONCE_MARKER.len();
        let real = if real.len() > room {
            shorten_to(real, room)
        } else {
            real.to_string()
        };
        Some(format!("{real}\n{VIEW_ONCE_MARKER}"))
    }

    /// The body if present and within [`MAX_BODY_BYTES`] (Desktop
    /// `isBodyTooLong`).
    fn text_body(dm: &sp::DataMessage) -> Option<String> {
        let body = dm.body.as_ref().filter(|b| !b.is_empty())?;
        if body.len() > MAX_BODY_BYTES {
            return None;
        }
        Some(body.clone())
    }

    /// Record `<sender>.<device>.<ts>`; `false` if it was already seen (a
    /// replay of our own cached plaintext always proceeds: the message-id
    /// check in `store_message` keeps it idempotent).
    async fn first_delivery(&self, d: &Decrypted, client_ts: u64) -> Result<bool, CoreError> {
        let fresh = self
            .store
            .put_if_absent(NS_DEDUPE, &d.key(client_ts), &d.received_ms)
            .await?;
        Ok(fresh || d.replay)
    }

    async fn on_data_message(
        &self,
        d: &Decrypted,
        client_ts: u64,
        mut dm: sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let picture = match take_profile_key(&mut dm) {
            Some(key) => self.learn_profile_key(&d.sender, &key).await?,
            None => None,
        };
        let mut events = self.on_data_payload(d, client_ts, dm).await?;
        events.extend(picture);
        Ok(events)
    }

    /// A data message with nothing to store. A group update (a group
    /// context with an embedded change, as the message that added us) is
    /// only noted for its group ([`Self::note_group`]: who added us, the
    /// revision to fetch) once it passes the receive checks (timestamp,
    /// first delivery); nothing is shown. Anything else is dropped.
    ///
    /// `ts` is the timestamp the message must carry (the envelope's, or a
    /// transcript's `timestamp`), `client_ts` the envelope's (dedupe).
    async fn on_group_update(
        &self,
        d: &Decrypted,
        client_ts: u64,
        ts: u64,
        dm: &sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        let update = dm
            .group_v2
            .as_ref()
            .is_some_and(|g| g.group_change.as_deref().is_some_and(|c| !c.is_empty()));
        if !update
            || ts == 0
            || dm.timestamp != Some(ts)
            || data_target(dm, || None).is_none()
            || !self.first_delivery(d, client_ts).await?
        {
            return Ok(vec![]);
        }
        self.note_group_of(dm).await?;
        Ok(vec![])
    }

    /// [`Self::on_data_message`] once the profile key is taken.
    async fn on_data_payload(
        &self,
        d: &Decrypted,
        client_ts: u64,
        mut dm: sp::DataMessage,
    ) -> Result<Vec<Event>, CoreError> {
        if dm.reaction.is_some() {
            return self.on_reaction(d, client_ts, &mut dm).await;
        }
        if dm.delete.is_some() {
            return self.on_delete(d, client_ts, dm).await;
        }
        // Handled instead of the message (signal-facts §12.5). Boxed: rare,
        // kept off the stack of every envelope's future.
        if dm.group_call_update.is_some() {
            return Box::pin(self.on_group_call_update(d, client_ts, &mut dm)).await;
        }
        if is_timer_update(&dm) {
            // No content is stored from it (this also wipes any pointer key).
            let _ = Self::payload(&mut dm, client_ts);
            if client_ts == 0 || dm.timestamp != Some(client_ts) {
                return Ok(vec![]);
            }
            let Some(target) = data_target(&dm, || Some(Target::direct(d.sender.clone(), None)))
            else {
                return Ok(vec![]);
            };
            if !self.first_delivery(d, client_ts).await? {
                return Ok(vec![]);
            }
            self.note_group_of(&dm).await?;
            let version = dm.expire_timer_version.unwrap_or(0);
            return self
                .set_expire_timer(&target, dm.expire_timer, version)
                .await;
        }
        let Some((body, attachments)) = Self::payload(&mut dm, client_ts) else {
            return self.on_group_update(d, client_ts, client_ts, &dm).await;
        };
        let Some(target) = data_target(&dm, || Some(Target::direct(d.sender.clone(), None))) else {
            return Ok(vec![]);
        };
        if !self.first_delivery(d, client_ts).await? {
            return Ok(vec![]);
        }
        self.note_group_of(&dm).await?;
        let message = Message {
            id: format!("{}.{client_ts}", d.sender),
            conv_id: target.id.clone(),
            sender: d.sender.clone(),
            ts: client_ts,
            body,
            outgoing: false,
            status: MessageStatus::Received,
            received_ts: d.received_ms,
            attachments,
            // Starts when read (on any device).
            expires_in_ms: timer_ms(&dm),
            expires_at: None,
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: quote::parse_quote(&dm),
            ranges: quote::body_ranges(&dm),
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        let held_for = (message.sender.clone(), message.conv_id.clone(), message.ts);
        let mut events = self
            .store_message(&target, message, dm.expire_timer_version.unwrap_or(0))
            .await?;
        if !events.is_empty() {
            self.settle_held(
                &mut events,
                &held_for.0,
                &held_for.1,
                held_for.2,
                d.received_ms,
            )
            .await?;
            // Replies that were waiting for this message (after a held
            // delete: a message deleted meanwhile is copied from no more).
            events.extend(self.settle_replies(&held_for.0, held_for.2).await?);
        }
        Ok(events)
    }

    /// Store `key` as `sender`'s profile key (`ContactNames.profile_key`)
    /// if it is exactly 32 bytes and differs from the stored one. `sender`
    /// is the envelope's authenticated sender (the decrypted ACI), never a
    /// contact named inside the message; our own key (our other devices
    /// send it too) is skipped. Anything else, and a contact record that
    /// does not decode (kept as is, like the archive import does), is
    /// ignored silently: the message is still handled. Written in this
    /// envelope's commit (the persist lock is held by the caller).
    ///
    /// Called before the timestamp, dedupe and payload checks on purpose:
    /// profile key updates carry no body. So a late, out-of-order message
    /// can restore an older key; the sealed send's 401 rule corrects that
    /// (one identified resend, the key marked stale for the session).
    ///
    /// A changed key of a contact with a stored picture returns
    /// [`Event::PictureUpdated`] (emitted after this envelope's commit): the
    /// picture made from the old key is no longer served, so a shown one
    /// goes until the new profile's picture is fetched.
    async fn learn_profile_key(
        &self,
        sender: &str,
        key: &[u8],
    ) -> Result<Option<Event>, CoreError> {
        let Ok(key) = <&[u8; 32]>::try_from(key) else {
            return Ok(None);
        };
        if sender == self.our_aci_str() {
            return Ok(None);
        }
        let existing = match get_contact(&self.store, sender).await {
            Err(CoreError::Decode(_)) => return Ok(None),
            r => r?,
        };
        if existing.as_ref().and_then(|c| c.profile_key.as_ref()) == Some(key) {
            return Ok(None);
        }
        let mut contact = existing.unwrap_or_default();
        contact.profile_key = Some(*key);
        put_contact(&self.store, sender, &contact).await?;
        let pictured = crate::pictures::read_record(&self.store, sender)
            .await?
            .is_some();
        Ok(pictured.then(|| Event::PictureUpdated {
            conv_id: sender.to_owned(),
        }))
    }

    async fn on_sync_message(
        &self,
        d: &Decrypted,
        client_ts: u64,
        sm: sp::SyncMessage,
    ) -> Result<Vec<Event>, CoreError> {
        // Desktop: sync messages only from our own account, never this device.
        if d.sender != self.our_aci_str() || d.device == self.device {
            return Ok(vec![]);
        }
        let mut events = vec![];
        match sm.content {
            Some(sp::sync_message::Content::Sent(sent)) => {
                events.extend(self.on_sent(d, client_ts, sent).await?);
            }
            // Our phone's settings (Desktop `onConfiguration`,
            // `background.preload.ts` L2470-2501): the read receipt
            // setting, always replaced, an absent field counting as off
            // (`Boolean(readReceipts)`); and the typing indicators setting
            // only when present (`typingIndicators === true || === false`,
            // L2494-2496), the same record the storage sync writes from a
            // new ACCOUNT record (signal-facts §11.3). A STARTED later in
            // the batch reads the staged value at the gate (test
            // `configuration_off_gates_typing_later_in_the_batch`).
            // (In this envelope's commit; the persist lock is held.)
            Some(sp::sync_message::Content::Configuration(c)) => {
                self.store_read_receipts(c.read_receipts.unwrap_or(false))
                    .await?;
                if let Some(on) = c.typing_indicators {
                    crate::storage_service::typing::store_typing(&self.store, on).await?;
                    self.typing_changed.set(true);
                }
            }
            Some(sp::sync_message::Content::Contacts(c)) => {
                if let Some(blob) = c.blob {
                    self.store
                        .put(NS_PENDING, "contacts", &blob.encode_to_vec())
                        .await?;
                }
            }
            Some(sp::sync_message::Content::MessageRequestResponse(r)) => {
                events.extend(self.on_message_request_response(&r, client_ts).await?);
            }
            Some(sp::sync_message::Content::Blocked(b)) => {
                accept::apply_blocked_sync(&self.store, &self.our_aci, &b).await?;
                self.blocked_changed.set(true);
            }
            // Desktop `onFetchLatestSync` (`background.preload.ts`
            // L3795-3797): only the storage manifest is acted on.
            Some(sp::sync_message::Content::FetchLatest(f)) => {
                use sp::sync_message::fetch_latest::Type;
                if f.r#type == Some(Type::StorageManifest as i32) {
                    self.want_storage(StorageWanted::Manifest);
                }
            }
            // Boxed: rare, kept off the stack of every envelope's future.
            Some(sp::sync_message::Content::Keys(k)) => Box::pin(self.on_keys(k)).await?,
            // Our phone's call history (facts §12.6), boxed as above.
            Some(sp::sync_message::Content::CallEvent(e)) => {
                events.extend(Box::pin(self.on_call_event(d, &e)).await?);
            }
            Some(sp::sync_message::Content::CallLogEvent(e)) => {
                events.extend(Box::pin(self.on_call_log_event(d, &e)).await?);
            }
            _ => {}
        }
        for r in sm.read.into_iter().take(MAX_RECEIPTS_PER_ENVELOPE) {
            let author = parse_service_id(r.sender_aci_binary.as_deref(), r.sender_aci.as_deref());
            if let (Some(ServiceId::Aci(a)), Some(ts)) = (author, r.timestamp) {
                let read_at = Some(d.received_ms).filter(|t| *t > 0);
                events.extend(
                    self.mark_read(&a.service_id_string(), ts, read_at, d.received_ms)
                        .await?,
                );
            }
        }
        Ok(events)
    }

    /// Our phone's keys (Desktop `onKeysSync`, `background.preload.ts`
    /// L3815-3876; ruling R4): stored as the [`KeysRecord`] that overrides
    /// the provisioned keys, in this envelope's commit (the caller holds
    /// the persist lock). `master` counts only with exactly 32 bytes, the
    /// entropy pool only when it is one (`master_from_aep`); a field that
    /// is not is treated as absent. When the effective master key changes,
    /// the stored manifest version goes back to 0 (Desktop
    /// `syncAfterNewKey` erases the storage state, `storage.preload.ts`
    /// L3114-3142). A sync is then wanted ([`Self::take_storage_wanted`]),
    /// unless no key is left (DIFFERS: Desktop syncs anyway, which only
    /// asks the phone for keys again). `mediaRootBackupKey` is ignored.
    /// The decoded keys are zeroized.
    ///
    /// [`KeysRecord`]: crate::storage_service::keys::KeysRecord
    async fn on_keys(&self, k: sp::sync_message::Keys) -> Result<(), CoreError> {
        use crate::storage_service::keys::{
            K_ACCOUNT_KEYS, KeysRecord, effective_master_or, master_from_aep,
        };
        let sp::sync_message::Keys {
            master,
            account_entropy_pool,
            media_root_backup_key,
        } = k;
        let master = Zeroizing::new(master);
        let aep = Zeroizing::new(account_entropy_pool);
        drop(Zeroizing::new(media_root_backup_key));
        let provisioned = self.provisioned_master.as_deref();
        let old = effective_master_or(&self.store, provisioned).await?;
        let rec = KeysRecord::V1 {
            master_key: master.as_deref().and_then(|m| <[u8; 32]>::try_from(m).ok()),
            aep: aep
                .as_deref()
                .filter(|a| master_from_aep(a).is_some())
                .map(str::to_owned),
        };
        let new = rec.master();
        self.store
            .put_encoded(crate::client::NS, K_ACCOUNT_KEYS, &rec.encode()?)
            .await?;
        drop(rec);
        if old.as_deref() != new.as_deref() {
            crate::storage_service::sync::store_version(&self.store, 0).await?;
        }
        if new.is_some() {
            self.want_storage(StorageWanted::NewKeys);
        }
        Ok(())
    }

    /// The phone's answer to a message request (Desktop
    /// `handleMessageRequestResponse`): applied to the acceptance record and
    /// the block lists; a DELETE (or BLOCK_AND_DELETE) wipes the chat's
    /// history ([`Self::wipe_history`]), its events returned. A `groupId`
    /// that is set but not 32 bytes drops it, as does a thread that is
    /// neither a group nor an ACI. Caller holds the persist lock.
    async fn on_message_request_response(
        &self,
        r: &sp::sync_message::MessageRequestResponse,
        sent_at: u64,
    ) -> Result<Vec<Event>, CoreError> {
        let thread = match r.group_id.as_deref().filter(|g| !g.is_empty()) {
            Some(g) => {
                let Ok(group_id) = <[u8; 32]>::try_from(g) else {
                    return Ok(vec![]);
                };
                accept::Thread::Group {
                    group_id,
                    conv_id: None,
                }
            }
            None => {
                let id = parse_service_id(r.thread_aci_binary.as_deref(), r.thread_aci.as_deref());
                let Some(ServiceId::Aci(aci)) = id else {
                    return Ok(vec![]);
                };
                accept::Thread::Direct(aci)
            }
        };
        let mut blocked = accept::load_blocked(&self.store).await?;
        let before = blocked.clone();
        let applied = accept::apply_response(
            &self.store,
            &mut blocked,
            &thread,
            accept::MrrType::from_proto(r.r#type),
            accept::ResponseSource::MrrSync,
            Some(sent_at).filter(|t| *t > 0),
        )
        .await?;
        // Desktop refuses to block Note to Self.
        blocked.unblock_aci(&self.our_aci);
        if blocked != before {
            accept::store_blocked(&self.store, &blocked).await?;
            self.blocked_changed.set(true);
        }
        if !applied.wipe {
            return Ok(vec![]);
        }
        // Boxed: rare, kept off the stack of every envelope's future.
        Box::pin(self.wipe_history(&applied.key)).await
    }

    /// Desktop `destroyMessages({ source: 'message-request' })` for a chat
    /// deleted on our phone (signal-facts 7.3), in the envelope's commit;
    /// the caller holds the persist lock. Every message of `conv_id` goes
    /// with everything that hangs off it (as a removal by the sweep,
    /// [`expiry::remove`], and its expiry entries); its kept chunks and
    /// ids go to [`Self::take_deleted_media`] for the client's caches as
    /// each one goes (also when a later one fails). Its
    /// `sentin` flag goes, and so do its queued actions
    /// ([`crate::send::queue::drop_conversation`]; a send that runs now is
    /// not cancelled, R7). The conversation keeps its record, emptied
    /// (`unread` 0, `last_ts` 0), and its acceptance record is `cleared`
    /// (hidden until its next message) and `wiped` (for good: the history
    /// import skips it). A group's stored state is left.
    /// Replies in other chats whose copied quote of a wiped message went
    /// get a `MessageUpdated`; the chat itself one `ConversationUpdated`
    /// (hidden). A chat with no conversation record (a group known by its
    /// identifier only, `gid:`) only gets `cleared`.
    async fn wipe_history(&self, conv_id: &str) -> Result<Vec<Event>, CoreError> {
        let chunk = self.kept_chunk.get().max(1);
        let mut swept = expiry::Swept::default();
        for m in list_messages(&self.store, conv_id).await? {
            let removed = expiry::remove(&self.store, &m, chunk, &mut swept).await;
            // What went so far reaches the client's caches even if a later
            // step fails: the removals stand with the batch, and a replay
            // lists only the rest. A message whose removal failed partway
            // is forgotten too (only a cache miss if it is still there).
            {
                let mut gone = self.deleted_media.borrow_mut();
                gone.chunks.append(&mut swept.chunks);
                gone.messages.push(m.id.clone());
            }
            removed?;
            expiry::untrack(&self.store, &m).await?;
            self.drop_held_edits_of(&m);
            self.drop_held_reactions_of(&m);
        }
        // Its calls are forgotten: a later hangup or ring finds no line,
        // and its rings end, in envelope order (a call after the wipe in
        // the same batch still rings).
        self.drop_call_index(conv_id).await?;
        self.call_ops
            .borrow_mut()
            .push(crate::calls::RingOp::EndConv {
                conv_id: conv_id.to_owned(),
            });
        self.store.delete(NS_SENTIN, conv_id).await?;
        // The session's listed answer goes with the flag.
        self.sent_listed.forget(conv_id);
        crate::send::queue::drop_conversation(&self.store, conv_id).await?;
        accept::mark_wiped(&self.store, conv_id).await?;
        let conv = match get_conversation(&self.store, conv_id).await? {
            Some(mut c) => {
                c.unread = 0;
                c.last_ts = 0;
                put_conversation(&self.store, &c).await?;
                Some(c)
            }
            None => None,
        };
        let own = self.our_aci_str();
        let mut events = vec![];
        for r in &swept.cleared {
            if r.conv_id != conv_id {
                events.push(Event::MessageUpdated {
                    message: message_view(&self.store, Some(&own), r).await?,
                });
            }
        }
        if let Some(c) = conv {
            events.push(Event::ConversationUpdated {
                conversation: titled(&self.store, &self.our_aci_str(), c).await?,
            });
        }
        Ok(events)
    }

    async fn on_sent(
        &self,
        d: &Decrypted,
        client_ts: u64,
        mut sent: sp::sync_message::Sent,
    ) -> Result<Vec<Event>, CoreError> {
        // Our own profile key (never stored from a transcript): wiped on drop.
        let _own_key = sent.message.as_mut().and_then(take_profile_key);
        if sent.edit_message.is_some() {
            return self.on_sent_edit(d, &mut sent).await;
        }
        if sent.message.as_ref().is_some_and(|m| m.reaction.is_some()) {
            return self.on_sent_reaction(d, client_ts, &mut sent).await;
        }
        if sent.message.as_ref().is_some_and(|m| m.delete.is_some()) {
            return self.on_sent_delete(d, &mut sent).await;
        }
        let (Some(dm), Some(ts)) = (sent.message.as_mut(), sent.timestamp) else {
            return Ok(vec![]);
        };
        let timer_update = is_timer_update(dm);
        let payload = Self::payload(dm, ts);
        if timer_update && (ts == 0 || dm.timestamp != Some(ts)) {
            return Ok(vec![]);
        }
        let Some((body, attachments)) = payload.or(timer_update.then(Default::default)) else {
            // Our phone's group update (a link join, an approval).
            return self.on_group_update(d, client_ts, ts, dm).await;
        };
        let dest = || {
            parse_service_id(
                sent.destination_service_id_binary.as_deref(),
                sent.destination_service_id.as_deref(),
            )
            .map(|dest| Target::direct(dest.service_id_string(), sent.destination_e164.clone()))
        };
        let Some(target) = data_target(dm, dest) else {
            return Ok(vec![]);
        };
        if !self.first_delivery(d, client_ts).await? {
            return Ok(vec![]);
        }
        self.note_group_of(dm).await?;
        if timer_update {
            let version = dm.expire_timer_version.unwrap_or(0);
            return self
                .set_expire_timer(&target, dm.expire_timer, version)
                .await;
        }
        let me = self.our_aci_str();
        let expires_in_ms = timer_ms(dm);
        // Outgoing timers start at send time: the phone's start stamp, else
        // the server's receipt time of the transcript.
        let start = sent
            .expiration_start_timestamp
            .filter(|t| *t > 0)
            .or(Some(d.received_ms).filter(|t| *t > 0));
        let message = Message {
            id: format!("{me}.{ts}"),
            conv_id: target.id.clone(),
            sender: me,
            ts,
            body,
            outgoing: true,
            status: MessageStatus::Sent,
            // Sent-sync transcript: the send time.
            received_ts: ts,
            attachments,
            expires_in_ms,
            expires_at: expires_in_ms.zip(start).map(|(t, s)| s.saturating_add(t)),
            not_delivered: vec![],
            not_kept: None,
            revisions: vec![],
            edited_at: None,
            index_ts: vec![],
            quote: quote::parse_quote(dm),
            ranges: quote::body_ranges(dm),
            reactions: vec![],
            deleted: false,
            delete_failed: None,
            delivered_some: None,
            call: None,
            edit_failed: None,
        };
        let version = dm.expire_timer_version.unwrap_or(0);
        let held_for = (message.sender.clone(), message.conv_id.clone(), message.ts);
        let mut events = self.store_message(&target, message, version).await?;
        if !events.is_empty() {
            self.settle_held(
                &mut events,
                &held_for.0,
                &held_for.1,
                held_for.2,
                d.received_ms,
            )
            .await?;
            // Replies that were waiting for this message (after a held
            // delete: a message deleted meanwhile is copied from no more).
            events.extend(self.settle_replies(&held_for.0, held_for.2).await?);
        }
        Ok(events)
    }

    /// The fallback title stored with a new conversation of `target` (the
    /// UI sees the computed one, [`titled`]), from its name record `names`.
    fn fallback_title(target: &Target, names: &Names) -> String {
        match names {
            Names::Group(info) => names::group_title(info.as_ref(), &target.id),
            Names::Contact(contact) => match contact.as_ref().and_then(names::contact_name) {
                Some(name) => name,
                None => target.e164.clone().unwrap_or_else(|| target.id.clone()),
            },
        }
    }

    /// Store `message` in `target`'s conversation. `timer_version`: the
    /// message's `expireTimerVersion` (0: absent), for timer adoption
    /// ([`adopt_message_timer`]).
    async fn store_message(
        &self,
        target: &Target,
        mut message: Message,
        timer_version: u32,
    ) -> Result<Vec<Event>, CoreError> {
        // One round for the reads that follow: the dedupe check, the
        // replies waiting for this message (`quoteidx`, read after the
        // write) and, for a reply, the chain to its original and the index
        // entry it joins.
        let ns = msg_ns(&target.id);
        let qkey = message.quote.as_ref().map(quote::quote_key);
        let mut keys: Vec<(&str, &str)> = vec![(&ns, &message.id), (NS_QUOTEIDX, &message.id)];
        if let Some(k) = qkey.as_deref() {
            keys.extend([
                (NS_MSGIDX, k),
                (NS_EDITIDX, k),
                (NS_QUOTEIDX, k),
                (quote::NS_QUOTEDBY, k),
            ]);
        }
        self.store.prefetch(&keys).await?;
        if get_message(&self.store, &target.id, &message.id)
            .await?
            .is_some()
        {
            return Ok(vec![]);
        }
        // Read on our phone before it got here: stored read, its timer
        // started at that read, owed no receipt. The held read is dropped
        // only once the message is written (below): a failed write keeps it
        // for the redelivery.
        let held = if message.outgoing {
            None
        } else {
            self.held_read(&message.sender, message.ts, message.received_ts)
        };
        if let Some(read_at) = held {
            message.status = MessageStatus::Read;
            if let Some(at) = read_at {
                expiry::start_timer(&mut message, at);
            }
        }
        // The quote is matched with its original now (and dropped by the
        // private-reply rules), in this write.
        let index_quote = self.settle_quote(&mut message).await?;
        let (mut conv, names) = self.conversation_for(target).await?;
        let timer_s = message
            .expires_in_ms
            .map(|t| u32::try_from(t / 1000).unwrap_or(u32::MAX))
            .filter(|s| *s > 0);
        adopt_message_timer(&mut conv, timer_s, timer_version);
        // The message record goes last: its presence (checked above) means
        // "fully stored", so a redelivery after a failed write here redoes
        // the index and conversation instead of skipping them. (A failure of
        // the last write alone counts the message as unread twice.)
        self.store.put(NS_MSGIDX, &message.id, &target.id).await?;
        conv.last_ts = conv.last_ts.max(message.ts);
        if !message.outgoing && message.status == MessageStatus::Received {
            conv.unread = conv.unread.saturating_add(1);
        }
        put_conversation(&self.store, &conv).await?;
        // Auto-keep: the client works the queue while connected.
        if conv.auto_keep && !message.outgoing && !message.attachments.is_empty() {
            for index in (0u32..).take(message.attachments.len().min(MAX_ATTACHMENTS_PER_MESSAGE)) {
                self.store
                    .put(NS_KEEPQ, &attachment_id(&message.id, index), &())
                    .await?;
            }
            self.keep_enqueued.set(true);
        }
        expiry::track(&self.store, &message).await?;
        // The media index entries, in the same commit as the message.
        media::put_for_message(&self.store, &message).await?;
        // A chat deleted on the phone comes back with a new message; a
        // removed contact's first incoming one makes it a message request
        // (signal-facts 7.3).
        accept::note_new_message(&self.store, &target.id, !message.outgoing).await?;
        match index_quote {
            quote::Settle::Missing => put_quote_index(&self.store, &message).await?,
            quote::Settle::Copied => quote::note_quoted_by(&self.store, &message).await?,
            quote::Settle::Unindexed => {}
        }
        put_message(&self.store, &message).await?;
        if held.is_some() {
            self.drop_held_read(&message.sender, message.ts);
        }
        Ok(vec![
            // A message stored only now has nothing kept: keeping needs
            // the stored message, so `kept` is false for all attachments.
            Event::MessageAdded {
                message: with_member_names(
                    &self.store,
                    &message,
                    MessageView::from(&message),
                    &mut MemberNames::for_account(Some(&self.our_aci_str())),
                )
                .await,
            },
            Event::ConversationUpdated {
                conversation: self.titled_event(conv, names).await?,
            },
        ])
    }

    /// `conv` with the title the UI sees: from `names` when the caller
    /// already read them (a new conversation), else read now.
    async fn titled_event(
        &self,
        conv: Conversation,
        names: Option<Names>,
    ) -> Result<Conversation, CoreError> {
        match names {
            Some(n) => {
                let hidden = accept::is_hidden(&self.store, &conv.id).await?;
                let pins = stored_pins(&self.store).await?;
                Ok(titled_with(conv, &n, hidden, &self.our_aci_str(), &pins))
            }
            None => titled(&self.store, &self.our_aci_str(), conv).await,
        }
    }

    /// The stored conversation of `target`, or a new one (not stored yet)
    /// with the name record read for its fallback title (`Some` only for a
    /// new conversation; reuse it for the title the UI sees).
    async fn conversation_for(
        &self,
        target: &Target,
    ) -> Result<(Conversation, Option<Names>), CoreError> {
        if let Some(c) = get_conversation(&self.store, &target.id).await? {
            return Ok((c, None));
        }
        let names = names_of(&self.store, target.kind, &target.id).await?;
        let c = Conversation {
            id: target.id.clone(),
            kind: target.kind,
            title: Self::fallback_title(target, &names),
            last_ts: 0,
            unread: 0,
            auto_keep: false,
            expire_timer_s: None,
            expire_timer_version: 0,
            send_state: None,
            hidden: None,
            note_to_self: None,
            pinned: None,
        };
        Ok((c, Some(names)))
    }

    /// A timer-change message: set the conversation's timer (`seconds`; 0
    /// or absent = off; `version`: its `expireTimerVersion`, 0 = absent),
    /// creating the conversation if needed. A stale change
    /// ([`timer_order`]) is ignored, and so is any change in a group
    /// (module docs, "Disappearing timers"). Nothing is stored when nothing
    /// changes; an unversioned "off" creates no conversation.
    async fn set_expire_timer(
        &self,
        target: &Target,
        seconds: Option<u32>,
        version: u32,
    ) -> Result<Vec<Event>, CoreError> {
        if target.kind == ConversationKind::Group {
            return Ok(vec![]);
        }
        let timer = seconds.filter(|s| *s > 0);
        let (mut conv, names) = self.conversation_for(target).await?;
        let exists = names.is_none();
        let newer = match timer_order(conv.kind, conv.expire_timer_version, version) {
            TimerOrder::Stale => return Ok(vec![]),
            TimerOrder::Newer => true,
            TimerOrder::Unversioned => false,
        };
        let unchanged =
            conv.expire_timer_s == timer && (!newer || conv.expire_timer_version == version);
        if unchanged && (exists || (timer.is_none() && !newer)) {
            return Ok(vec![]);
        }
        conv.expire_timer_s = timer;
        if newer {
            conv.expire_timer_version = version;
        }
        put_conversation(&self.store, &conv).await?;
        Ok(vec![Event::ConversationUpdated {
            conversation: self.titled_event(conv, names).await?,
        }])
    }

    /// The disappearing-message timer of conversation `conv_id` (seconds;
    /// `None`: off or no such conversation) and its `expireTimerVersion`
    /// (0: unknown).
    pub(crate) async fn expire_timer(
        &self,
        conv_id: &str,
    ) -> Result<(Option<u32>, u32), CoreError> {
        Ok(get_conversation(&self.store, conv_id)
            .await?
            .map_or((None, 0), |c| (c.expire_timer_s, c.expire_timer_version)))
    }

    async fn load(&self, id: &str) -> Result<Option<(Conversation, Message)>, CoreError> {
        let Some(conv_id) = self.store.get::<String>(NS_MSGIDX, id).await? else {
            return Ok(None);
        };
        let conv = get_conversation(&self.store, &conv_id).await?;
        let msg = get_message(&self.store, &conv_id, id).await?;
        Ok(conv.zip(msg))
    }

    /// Delivery/read receipts from `from` for our outgoing messages sent at
    /// `timestamps`. In a direct conversation only the peer may send them.
    async fn apply_receipts(
        &self,
        from: &str,
        status: MessageStatus,
        timestamps: &[u64],
    ) -> Result<Vec<Event>, CoreError> {
        let me = self.our_aci_str();
        let mut events = vec![];
        for ts in timestamps.iter().take(MAX_RECEIPTS_PER_ENVELOPE) {
            let Some((conv, mut msg)) = self.load(&format!("{me}.{ts}")).await? else {
                continue;
            };
            // A tombstone has no send state left to show (and a failed
            // delete lives apart, in `delete_failed`).
            // A call line takes no receipt (plan R2). A defensive safety
            // net only: the record rules (`call_line_valid`) make every line
            // `outgoing: false`, so `!msg.outgoing` already skips it.
            if !msg.outgoing
                || msg.deleted
                || msg.call.is_some()
                || (conv.kind == ConversationKind::Direct && conv.id != from)
                || !msg.status.is_upgrade(status)
            {
                continue;
            }
            msg.status = status;
            put_message(&self.store, &msg).await?;
            events.push(Event::MessageUpdated {
                message: message_view(&self.store, Some(&self.our_aci_str()), &msg).await?,
            });
        }
        Ok(events)
    }

    /// Read sync from our phone: incoming message `<author>.<ts>` was read
    /// at server time `read_at` (the sync's receipt time). No receipt: the
    /// phone sends its own. One whose message is not stored yet is held
    /// ([`HeldRead`]) and applied when it arrives (Desktop
    /// `messageModifiers/ReadSyncs.preload.ts` L50, L168).
    async fn mark_read(
        &self,
        author: &str,
        ts: u64,
        read_at: Option<u64>,
        received_ms: u64,
    ) -> Result<Vec<Event>, CoreError> {
        let id = format!("{author}.{ts}");
        if self.load(&id).await?.is_none() {
            self.hold_read(HeldRead {
                author: author.to_owned(),
                ts,
                read_at,
                received_ms,
            });
            return Ok(vec![]);
        }
        Ok(self.read_one(&id, read_at).await?.0)
    }

    fn hold_read(&self, h: HeldRead) {
        if self.wiped.get() {
            return;
        }
        let mut held = self.held_reads.borrow_mut();
        held.retain(|o| h.received_ms.saturating_sub(o.received_ms) <= HELD_READ_MS);
        if held.iter().any(|o| o.author == h.author && o.ts == h.ts) {
            return;
        }
        if held.len() >= MAX_HELD_READS {
            held.remove(0);
        }
        held.push(h);
    }

    /// The held read sync of `<author>.<ts>` (still held), after dropping
    /// the ones older than 48 h at `now_ms`: the read time it carries.
    fn held_read(&self, author: &str, ts: u64, now_ms: u64) -> Option<Option<u64>> {
        let mut held = self.held_reads.borrow_mut();
        if held.is_empty() {
            return None;
        }
        held.retain(|o| now_ms.saturating_sub(o.received_ms) <= HELD_READ_MS);
        held.iter()
            .find(|o| o.author == author && o.ts == ts)
            .map(|o| o.read_at)
    }

    /// Forget the held read sync of `<author>.<ts>` (its message is
    /// stored).
    fn drop_held_read(&self, author: &str, ts: u64) {
        self.held_reads
            .borrow_mut()
            .retain(|o| o.author != author || o.ts != ts);
    }

    /// Held early read syncs (tests).
    #[cfg(test)]
    pub(crate) fn held_read_count(&self) -> usize {
        self.held_reads.borrow().len()
    }

    /// Forget the held early read syncs ([`Self::clear_held_state`]).
    pub(super) fn clear_held_reads(&self) {
        self.held_reads.borrow_mut().clear();
    }

    /// The incoming message `msg_id` was read on this device at Signal
    /// server time `now_server_ms` (`None`: not known yet; its timer then
    /// starts at the next sweep). Buffered; commit to make it durable. With
    /// `receipts`, the read receipt it is owed ([`ReadHere::receipts`],
    /// [`Self::receipt_targets`]). No read sync is sent.
    pub(crate) async fn mark_read_here(
        &self,
        msg_id: &str,
        now_server_ms: Option<u64>,
        receipts: bool,
    ) -> Result<ReadHere, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let (events, read) = self.read_one(msg_id, now_server_ms).await?;
        let mut out = ReadHere {
            events,
            ..Default::default()
        };
        if let Some((conv, sender, ts)) = read {
            out.conv_id = conv.clone();
            out.reads.push((sender, ts));
            if receipts && let Some(c) = get_conversation(&self.store, &conv).await? {
                let sent_any = self.sent_in(&conv).await?;
                out.receipts = self.receipt_targets(&c, sent_any, &out.reads).await?;
            }
        }
        Ok(out)
    }

    /// Every unread incoming message of conversation `conv_id` was read on
    /// this device at Signal server time `now_server_ms` (`None`: their
    /// timers start at the next sweep). Buffered; one commit makes it
    /// durable. Returns the events, the (author, sent timestamp) of each
    /// message marked, oldest first, for the read sync to our own devices,
    /// and with `receipts` the read receipts they are owed
    /// ([`Self::receipt_targets`]). Nothing is read or written when the
    /// conversation has no unread message.
    pub(crate) async fn mark_conversation_read_here(
        &self,
        conv_id: &str,
        now_server_ms: Option<u64>,
        receipts: bool,
    ) -> Result<ReadHere, CoreError> {
        let _p = self.persist_lock.lock().await;
        if self.wiped.get() {
            return Err(wiped_err());
        }
        let mut out = ReadHere::default();
        let Some(mut conv) = get_conversation(&self.store, conv_id).await? else {
            return Ok(out);
        };
        if conv.unread == 0 {
            return Ok(out);
        }
        out.conv_id = conv_id.to_owned();
        let mut msgs = list_messages(&self.store, conv_id).await?;
        msgs.sort_by(|a, b| a.ts.cmp(&b.ts).then_with(|| a.id.cmp(&b.id)));
        // Desktop `hasSentMessages` (signal-facts 6.7, "accepted").
        let sent_any = msgs.iter().any(|m| m.outgoing);
        for mut msg in msgs {
            if msg.outgoing || !msg.status.is_upgrade(MessageStatus::Read) {
                continue;
            }
            msg.status = MessageStatus::Read;
            if let Some(at) = now_server_ms {
                expiry::start_timer(&mut msg, at);
            }
            expiry::track(&self.store, &msg).await?;
            put_message(&self.store, &msg).await?;
            out.reads.push((msg.sender.clone(), msg.ts));
            out.events.push(Event::MessageUpdated {
                message: message_view(&self.store, Some(&self.our_aci_str()), &msg).await?,
            });
        }
        conv.unread = 0;
        put_conversation(&self.store, &conv).await?;
        if receipts {
            out.receipts = self.receipt_targets(&conv, sent_any, &out.reads).await?;
        }
        out.events.push(Event::ConversationUpdated {
            conversation: titled(&self.store, &self.our_aci_str(), conv).await?,
        });
        Ok(out)
    }

    /// Of `reads` (messages of `conv` this device just turned from unread
    /// to read, oldest first), those owed a read receipt, as Desktop's
    /// `markConversationRead` and `sendReceipts` choose them (signal-facts
    /// 6.7): never in Note to Self, never ours, only from an ACI (for a
    /// direct chat: its peer), only in an accepted conversation
    /// ([`accept::is_accepted`], `sent_any`: we sent a message in it), and
    /// for a group's message only when the sender's own 1:1 chat is
    /// accepted too, and never to a blocked sender
    /// (`shouldSendToDirectConversation`). Caller holds the persist lock.
    async fn receipt_targets(
        &self,
        conv: &Conversation,
        sent_any: bool,
        reads: &[(String, u64)],
    ) -> Result<Vec<(Aci, u64)>, CoreError> {
        let me = self.our_aci_str();
        if conv.id == me {
            return Ok(vec![]);
        }
        let group = conv.kind == ConversationKind::Group;
        if !accept::is_accepted(&self.store, &me, &conv.id, conv.kind, sent_any).await? {
            return Ok(vec![]);
        }
        let blocked = accept::load_blocked(&self.store).await?;
        let mut senders: std::collections::HashMap<&str, bool> = Default::default();
        let mut out = vec![];
        for (sender, ts) in reads {
            let Some(aci) = Aci::parse_from_service_id_string(sender) else {
                continue;
            };
            if *sender == me || (!group && *sender != conv.id) {
                continue;
            }
            let allowed = if let Some(v) = senders.get(sender.as_str()) {
                *v
            } else {
                let v = !accept::is_sender_blocked(&self.store, &blocked, &aci).await?
                    && (!group || self.direct_accepted(sender).await?);
                senders.insert(sender, v);
                v
            };
            if allowed {
                out.push((aci, *ts));
            }
        }
        Ok(out)
    }

    /// Whether our 1:1 chat with `sid` counts as accepted
    /// ([`accept::is_accepted`]; what counts as an empty chat: ruling R5,
    /// signal-facts 7.1).
    async fn direct_accepted(&self, sid: &str) -> Result<bool, CoreError> {
        let sent = self.sent_in(sid).await?;
        let me = self.our_aci_str();
        accept::is_accepted(&self.store, &me, sid, ConversationKind::Direct, sent).await
    }

    /// Whether the contact `aci` is blocked, by ACI or stored number. Reads
    /// the store only.
    pub(crate) async fn is_blocked(&self, aci: &Aci) -> Result<bool, CoreError> {
        let blocked = accept::load_blocked(&self.store).await?;
        accept::is_sender_blocked(&self.store, &blocked, aci).await
    }

    /// Whether we sent a message in `conv` ([`NS_SENTIN`]); a chat without
    /// the flag is listed once and the answer stored (buffered, in the
    /// caller's commit). Caller holds the persist lock.
    async fn sent_in(&self, conv: &str) -> Result<bool, CoreError> {
        if let Some(v) = sent_flag(&self.store, conv).await? {
            return Ok(v);
        }
        // Unreadable listing: not stored, asked again next time.
        let Some(sent) = sent_in_read(&self.store, conv).await? else {
            return Ok(false);
        };
        put_sent_flag(&self.store, conv, sent).await?;
        Ok(sent)
    }

    /// Mark incoming message `id` read and start its disappearing timer at
    /// `read_at` (server time). Caller holds the persist lock. With the
    /// events, the message's conversation, author and sent timestamp when
    /// it was marked (it was unread).
    async fn read_one(
        &self,
        id: &str,
        read_at: Option<u64>,
    ) -> Result<(Vec<Event>, Option<(String, String, u64)>), CoreError> {
        let Some((mut conv, mut msg)) = self.load(id).await? else {
            return Ok((vec![], None));
        };
        // A call line is never marked read (plan R2). A defensive safety
        // net only: the record rules (`call_line_valid`) make every line
        // `Read` and not outgoing, so the other checks already skip it.
        if msg.outgoing || msg.call.is_some() || !msg.status.is_upgrade(MessageStatus::Read) {
            return Ok((vec![], None));
        }
        msg.status = MessageStatus::Read;
        if let Some(at) = read_at {
            expiry::start_timer(&mut msg, at);
        }
        conv.unread = conv.unread.saturating_sub(1);
        expiry::track(&self.store, &msg).await?;
        put_message(&self.store, &msg).await?;
        put_conversation(&self.store, &conv).await?;
        let read = (msg.conv_id.clone(), msg.sender.clone(), msg.ts);
        Ok((
            vec![
                Event::MessageUpdated {
                    message: message_view(&self.store, Some(&self.our_aci_str()), &msg).await?,
                },
                Event::ConversationUpdated {
                    conversation: titled(&self.store, &self.our_aci_str(), conv).await?,
                },
            ],
            Some(read),
        ))
    }
}

/// Held early read syncs (oldest dropped first), as the other held
/// modifiers.
pub(crate) const MAX_HELD_READS: usize = 128;
/// Age limit of a held read sync (48 h of server receipt time), as the
/// other held modifiers.
const HELD_READ_MS: u64 = 2 * 86_400_000;

/// A read sync from our phone whose message is not stored yet: its author
/// and sent timestamp, the read time (server) and when the sync came.
pub(crate) struct HeldRead {
    author: String,
    ts: u64,
    read_at: Option<u64>,
    received_ms: u64,
}

/// What a read on this device marked
/// ([`Receiver::mark_conversation_read_here`], [`Receiver::mark_read_here`]).
/// `Debug` shows counts only.
#[derive(Default)]
pub(crate) struct ReadHere {
    pub(crate) events: Vec<Event>,
    /// The conversation read (empty when nothing was).
    pub(crate) conv_id: String,
    /// Author and sent timestamp of each message marked, oldest first.
    pub(crate) reads: Vec<(String, u64)>,
    /// Sender and sent timestamp of each message owed a read receipt,
    /// oldest first.
    pub(crate) receipts: Vec<(Aci, u64)>,
}

impl std::fmt::Debug for ReadHere {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadHere")
            .field("events", &self.events.len())
            .field("reads", &self.reads.len())
            .field("receipts", &self.receipts.len())
            .finish()
    }
}

/// `DataMessage.Flags.EXPIRATION_TIMER_UPDATE`.
const EXPIRATION_TIMER_UPDATE: u32 = 2;

/// Move `dm.profileKey` out into [`Zeroizing`] (wiped on drop), leaving
/// `None` behind.
fn take_profile_key(dm: &mut sp::DataMessage) -> Option<Zeroizing<Vec<u8>>> {
    dm.profile_key.take().map(Zeroizing::new)
}

/// Whether `dm` is a timer-change message.
fn is_timer_update(dm: &sp::DataMessage) -> bool {
    dm.flags.unwrap_or(0) & EXPIRATION_TIMER_UPDATE != 0
}

/// How a timer change relates to a conversation's timer, by Signal's
/// `expireTimerVersion` (see "Disappearing timers" in the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TimerOrder {
    /// A version at least the stored one (equal: "glare", the incoming
    /// value wins): replaces timer and version.
    Newer,
    /// Neither side has a version (old clients, groups): the unversioned
    /// rules apply.
    Unversioned,
    /// Lower, or absent against a known version: ignored.
    Stale,
}

/// The order of a timer change with version `incoming` (0 = absent) against
/// a conversation of `kind` whose timer has version `stored` (0 = unknown).
/// Group timers are not versioned here: always [`TimerOrder::Unversioned`].
pub(crate) fn timer_order(kind: ConversationKind, stored: u32, incoming: u32) -> TimerOrder {
    match kind {
        ConversationKind::Group => TimerOrder::Unversioned,
        ConversationKind::Direct if incoming > 0 && incoming >= stored => TimerOrder::Newer,
        ConversationKind::Direct if incoming == 0 && stored == 0 => TimerOrder::Unversioned,
        ConversationKind::Direct => TimerOrder::Stale,
    }
}

/// A received or sent-sync message's timer (`timer_s`, whole seconds,
/// `None` = off) and its `expireTimerVersion` (`version`, 0 = absent)
/// applied to `conv`: in a direct conversation, a newer or equal version
/// replaces timer and version; unversioned, the message's timer is only
/// adopted when the conversation knows none (set before linking, or the
/// change message was missed), so our replies carry it too. Group timers
/// come only from the archive.
pub(crate) fn adopt_message_timer(conv: &mut Conversation, timer_s: Option<u32>, version: u32) {
    if conv.kind == ConversationKind::Group {
        return;
    }
    match timer_order(conv.kind, conv.expire_timer_version, version) {
        TimerOrder::Newer => {
            conv.expire_timer_s = timer_s;
            conv.expire_timer_version = version;
        }
        TimerOrder::Unversioned => {
            if conv.expire_timer_s.is_none() {
                conv.expire_timer_s = timer_s;
            }
        }
        TimerOrder::Stale => {}
    }
}

/// The message's disappearing timer (ms), if any.
fn timer_ms(dm: &sp::DataMessage) -> Option<u64> {
    dm.expire_timer
        .filter(|t| *t > 0)
        .map(|t| u64::from(t) * 1000)
}

/// The conversation of `dm`: its group, else `direct()`. `None` for a
/// malformed group context.
fn data_target(dm: &sp::DataMessage, direct: impl FnOnce() -> Option<Target>) -> Option<Target> {
    match &dm.group_v2 {
        Some(g) => Target::group(g),
        None => direct(),
    }
}

/// Cut `body` at a char boundary so that it plus [`TRUNCATED_MARKER`] fits
/// in [`MAX_BODY_BYTES`], and append the marker.
pub(crate) fn shorten(body: &str) -> String {
    shorten_to(body, MAX_BODY_BYTES)
}

/// Cut `body` at a char boundary so that it plus [`TRUNCATED_MARKER`] fits
/// in `max` bytes, and append the marker.
fn shorten_to(body: &str, max: usize) -> String {
    let mut cut = max - TRUNCATED_MARKER.len();
    while !body.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{TRUNCATED_MARKER}", &body[..cut])
}

/// Convert a received `AttachmentPointer`, or `None` if it is unusable: no
/// 64-byte key, no 32-byte digest, no valid CDN location
/// ([`cdn_location`]), or a content type over [`MAX_CONTENT_TYPE_BYTES`].
/// Oversized blobs are kept (shown as "too large" when opened). Empty
/// strings count as absent.
pub(crate) fn attachment_ref(p: &sp::AttachmentPointer) -> Option<AttachmentRef> {
    use sp::attachment_pointer::AttachmentIdentifier as Id;
    let key: [u8; 64] = p.key.as_deref()?.try_into().ok()?;
    let mut r = AttachmentRef {
        cdn_number: p.cdn_number.unwrap_or(0),
        cdn_id: None,
        cdn_key: None,
        key,
        integrity: Integrity::EncryptedDigest(vec![]),
        size: p.size.unwrap_or(0),
        content_type: String::new(),
        file_name: None,
        width: p.width.unwrap_or(0),
        height: p.height.unwrap_or(0),
        blur_hash: None,
        caption: None,
        upload_ts: p.upload_timestamp.unwrap_or(0),
        flags: p.flags.unwrap_or(0),
        audio: None,
    };
    match &p.attachment_identifier {
        Some(Id::CdnId(id)) => r.cdn_id = Some(*id),
        Some(Id::CdnKey(k)) => r.cdn_key = Some(k.clone()),
        None => {}
    }
    cdn_location(&r).ok()?;
    r.integrity =
        Integrity::EncryptedDigest(p.digest.as_ref().filter(|d| d.len() == DIGEST_LEN)?.clone());
    r.content_type = match p.content_type.as_deref() {
        None | Some("") => APPLICATION_OCTET_STREAM.into(),
        Some(t) if t.len() > MAX_CONTENT_TYPE_BYTES => return None,
        Some(t) => t.into(),
    };
    let bounded = |s: &Option<String>| {
        s.as_ref()
            .filter(|s| !s.is_empty() && s.len() <= MAX_BODY_BYTES)
            .cloned()
    };
    r.file_name = bounded(&p.file_name);
    r.caption = bounded(&p.caption);
    r.blur_hash = p
        .blur_hash
        .as_ref()
        .filter(|s| !s.is_empty() && s.chars().count() <= MAX_BLUR_HASH_CHARS)
        .cloned();
    r.audio = audio_meta(p, &r.content_type);
    Some(r)
}

/// The audio metadata of a pointer, only for audio (`is_audio`; Desktop
/// keeps a waveform on any type, signal-facts 10.2): the waveform cut to
/// [`MAX_WAVEFORM`] bytes, the duration only when finite and within
/// `0 ..= 86_400` s. `None` when neither is left.
fn audio_meta(p: &sp::AttachmentPointer, content_type: &str) -> Option<AudioMeta> {
    if !is_audio(content_type) {
        return None;
    }
    let mut waveform = p.audio_waveform.clone().unwrap_or_default();
    waveform.truncate(MAX_WAVEFORM);
    let max_s = f64::from(MAX_AUDIO_DURATION_MS) / 1000.0;
    let duration_ms = p
        .audio_duration_seconds
        .map(f64::from)
        .filter(|s| s.is_finite() && (0.0..=max_s).contains(s))
        // Within 0 ..= 86_400_000 after the filter: the cast is exact.
        .map(|s| (s * 1000.0).round() as u32);
    (!waveform.is_empty() || duration_ms.is_some()).then_some(AudioMeta {
        waveform,
        duration_ms,
    })
}

async fn decrypt_whisper<B: KvBackend + Clone>(
    bytes: &[u8],
    remote: &ProtocolAddress,
    local: &ProtocolAddress,
    stores: &ProtocolStores<B>,
    identity: &mut TrackingIdentity<B>,
) -> Result<(Vec<u8>, bool), SignalProtocolError> {
    let m = SignalMessage::try_from(bytes)?;
    message_decrypt_signal(
        &m,
        remote,
        local,
        &mut stores.clone(),
        identity,
        &mut SystemRng,
    )
    .await
    .map(|p| (p, true))
}

async fn decrypt_prekey<B: KvBackend + Clone>(
    bytes: &[u8],
    remote: &ProtocolAddress,
    local: &ProtocolAddress,
    stores: &ProtocolStores<B>,
    identity: &mut TrackingIdentity<B>,
) -> Result<(Vec<u8>, bool), SignalProtocolError> {
    let m = PreKeySignalMessage::try_from(bytes)?;
    message_decrypt_prekey(
        &m,
        remote,
        local,
        &mut stores.clone(),
        identity,
        &mut stores.clone(),
        &stores.clone(),
        &mut stores.clone(),
        &mut SystemRng,
    )
    .await
    .map(|r| (r.plaintext, true))
}

/// Whether resending `new` in place of the stored `old` wipes `old`'s
/// quote (it went out wiped, `send::compose::fresh`).
fn wipes_quote(old: &Message, new: &Message) -> bool {
    old.quote
        .as_ref()
        .is_some_and(|q| q.kind != crate::model::QuoteKind::Removed)
        && new
            .quote
            .as_ref()
            .is_some_and(|q| q.kind == crate::model::QuoteKind::Removed)
}

mod call;
pub(crate) use call::drop_call_index_of;
mod delete;
mod edit;
mod quote;
mod reaction;
#[cfg(test)]
pub(crate) use delete::{DeletedMedia, tombstone_targets, wipe_to_tombstone};
pub(crate) use delete::{Located, locate_target};
pub(crate) use edit::{
    MAX_EDIT_INDEX, NS_EDITIDX, drop_edit_index, edit_index_keys, is_view_once_body, put_edit_index,
};
pub(crate) use quote::MAX_QUOTE_REPLIES;
pub(crate) use quote::{
    NS_QUOTEDBY, NS_QUOTEIDX, Original, QuotedBy, Settle, clear_quotes_of, copy_from,
    drop_quote_index, import_quote, import_ranges, index_key_of, lookup_original, put_quote_index,
    quote_key, quoted_by_key_of, quoted_by_keys, read_index as read_quote_index, read_quoted_by,
    reply_quote, settle_imported_quote, wipe_quote, write_quoted_by,
};
pub(crate) use reaction::{drop_taken_back, import_reactions, wipe_reactions};

#[cfg(test)]
mod tests;
