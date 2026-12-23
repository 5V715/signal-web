// SPDX-License-Identifier: AGPL-3.0-only

//! Decoded group state (fact sheet §2.3, §2.6.3–2.6.8).
//!
//! [`decode`] turns the `Group` of a `GET /v2/groups` answer into a
//! [`GroupState`] with the group's own secret params:
//!
//! - Full members (`Group.members`) are decrypted with `decrypt_service_id`;
//!   a member that does not decrypt, is not an ACI, appears twice or has a
//!   role other than DEFAULT/ADMINISTRATOR (§2.6.4) rejects the whole state.
//!   Invited members (`membersPendingProfileKey`) are decrypted the same way
//!   (a failure rejects too) but only decide whether *we* (our ACI or PNI)
//!   are pending, and who invited us ([`GroupState::invited_by`]: our
//!   entry's `addedByUserId` when it decrypts to an ACI, else `None`; it
//!   never rejects the state).
//! - Any member list (full, invited, requesting, banned) over
//!   [`MAX_LIST_ENTRIES`] rejects the state before any decryption.
//! - Title and disappearing timer are `decrypt_blob_with_padding` →
//!   `GroupAttributeBlob`. Absent, undecryptable or wrong-variant blobs are
//!   `None` (as Desktop, §2.6.5: the server could omit them anyway).
//! - `Group.avatarUrl` is kept as [`GroupState::avatar_path`] only when it
//!   is a path in the server's format ([`valid_avatar_path`]); empty or
//!   malformed is `None`. [`decrypt_group_avatar`] opens the downloaded
//!   blob.
//! - `Group.publicKey`, when set, must equal our group public params.
//! - Endorsements (`group_send_endorsements_response`) are verified with
//!   `receive_with_service_ids_single_threaded` over the full members in
//!   member order (ourselves included), at the caller's server time. A
//!   failed check (bad signature, other member set, expiry out of range)
//!   rejects the whole state: unverified endorsements are never used. Only
//!   the compressed serialized endorsements are kept, in [`Zeroizing`]
//!   buffers, our own entry excluded. An absent response is `None`.
//!
//! Errors are fixed strings: no ids, titles, keys or response bytes. The
//! `Debug` of every type here redacts member ids, the title and the
//! endorsements.

use std::collections::HashSet;
use std::fmt;

use libsignal_core::{Aci, Pni, ServiceId};
use prost::Message;
use zeroize::Zeroizing;
use zkgroup::groups::{GroupSecretParams, GroupSendEndorsementsResponse, UuidCiphertext};
use zkgroup::{ServerPublicParams, Timestamp};

use crate::CoreError;
use crate::profile::{MAX_PICTURE_BYTES, valid_avatar_path};
use crate::provision::proto;

/// The prefix of every group avatar path (fact sheet §2.8.2).
pub(crate) const GROUP_AVATAR_PREFIX: &str = "groups/";

/// Our standing in a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MembershipStatus {
    /// A full member (an administrator or not).
    Member { admin: bool },
    /// Invited (pending profile key): the state is readable, sending is not
    /// possible yet.
    Pending,
    /// Removed, requesting to join, or never a member (the server answers
    /// 403 to all of them, §2.6.3).
    #[default]
    NotMember,
}

/// A full member of a group.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupMember {
    pub aci: Aci,
    pub admin: bool,
}

impl fmt::Debug for GroupMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupMember")
            .field("aci", &"<redacted>")
            .field("admin", &self.admin)
            .finish()
    }
}

/// Verified group send endorsements of one response. No `PartialEq`
/// outside tests (endorsement bytes are never compared in production).
#[derive(Clone)]
#[cfg_attr(test, derive(PartialEq, Eq))]
pub struct Endorsements {
    /// When all of them expire (server-issued, day-aligned; seconds).
    pub expiration_secs: u64,
    /// Every full member but ourselves, in member order, with its
    /// serialized compressed `GroupSendEndorsement`.
    pub per_member: Vec<(Aci, Zeroizing<Vec<u8>>)>,
}

impl fmt::Debug for Endorsements {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Endorsements")
            .field("expiration_secs", &self.expiration_secs)
            .field(
                "per_member",
                &format_args!("<{} redacted>", self.per_member.len()),
            )
            .finish()
    }
}

/// A group's state as fetched from the storage service.
#[derive(Default)]
pub struct GroupState {
    /// `Group.version`.
    pub revision: u32,
    pub title: Option<String>,
    /// Disappearing-messages timer in seconds; `None` when off.
    pub timer_secs: Option<u32>,
    pub announcements_only: bool,
    pub terminated: bool,
    /// Full members, in the server's order.
    pub members: Vec<GroupMember>,
    pub our_status: MembershipStatus,
    pub endorsements: Option<Endorsements>,
    /// `Group.avatarUrl` when [`valid_avatar_path`] accepts it under
    /// `groups/`; `None` when empty (no avatar) or malformed.
    pub avatar_path: Option<String>,
    /// Who invited us: the `addedByUserId` of our own invite entry (our ACI
    /// or PNI) when it decrypts to an ACI; `None` otherwise (never a state
    /// error).
    pub invited_by: Option<Aci>,
    /// Our own full member entry's `joinedAtVersion`; `None` when we are
    /// not a full member.
    pub our_joined_at: Option<u32>,
}

impl fmt::Debug for GroupState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupState")
            .field("revision", &self.revision)
            .field("title", &self.title.as_ref().map(|_| "<redacted>"))
            .field("timer_secs", &self.timer_secs)
            .field("announcements_only", &self.announcements_only)
            .field("terminated", &self.terminated)
            .field(
                "members",
                &format_args!("<{} redacted>", self.members.len()),
            )
            .field("our_status", &self.our_status)
            .field("endorsements", &self.endorsements)
            .field(
                "avatar_path",
                &self.avatar_path.as_ref().map(|_| "<redacted>"),
            )
            .field("our_joined_at", &self.our_joined_at)
            .field(
                "invited_by",
                &self.invited_by.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Most entries accepted in each member list (full, invited, requesting,
/// banned) of a state; more rejects it before any decryption.
pub const MAX_LIST_ENTRIES: usize = 1001;

fn perr(msg: &str) -> CoreError {
    CoreError::Protocol(format!("group state: {msg}"))
}

/// Decrypt one serialized `UuidCiphertext` of this group.
fn decrypt_member(secret: &GroupSecretParams, user_id: &[u8]) -> Result<ServiceId, CoreError> {
    let ct: UuidCiphertext =
        zkgroup::deserialize(user_id).map_err(|_| perr("undecryptable member"))?;
    secret
        .decrypt_service_id(ct)
        .map_err(|_| perr("undecryptable member"))
}

/// The content of an encrypted `GroupAttributeBlob`, or `None` when absent
/// or undecryptable. The plaintext lives only in a zeroized buffer.
fn attribute(
    secret: &GroupSecretParams,
    blob: &[u8],
) -> Option<proto::group_attribute_blob::Content> {
    if blob.is_empty() {
        return None;
    }
    let plain = Zeroizing::new(secret.decrypt_blob_with_padding(blob).ok()?);
    proto::GroupAttributeBlob::decode(&plain[..]).ok()?.content
}

/// The picture in the encrypted group avatar `blob` (the CDN download of
/// `Group.avatarUrl`, fact sheet §2.8): decrypted with the group's
/// `secret` params like the title, decoded as a `GroupAttributeBlob` and
/// its `avatar` variant taken. Any other variant, an empty avatar, a blob
/// that does not decrypt or decode, or more than [`MAX_PICTURE_BYTES`] of
/// picture is `None`. The bytes are not checked to be an image here (the
/// caller applies [`crate::profile::picture_kind`]).
pub(crate) fn decrypt_group_avatar(
    blob: &[u8],
    secret: &GroupSecretParams,
) -> Option<Zeroizing<Vec<u8>>> {
    use proto::group_attribute_blob::Content;
    // Every variant's plaintext goes into a zeroized buffer before it is
    // matched on or dropped (exhaustive: a new variant needs a decision).
    match attribute(secret, blob)? {
        Content::Avatar(a) => {
            let a = Zeroizing::new(a);
            (!a.is_empty() && a.len() <= MAX_PICTURE_BYTES).then_some(a)
        }
        Content::Title(t) | Content::DescriptionText(t) => {
            drop(Zeroizing::new(t));
            None
        }
        Content::DisappearingMessagesDuration(_) => None,
    }
}

/// Decode `group` (see the module docs). `endorsements` is the raw
/// `group_send_endorsements_response` (empty = absent), verified against
/// `server` at `now_secs` (server time). An invited entry for `our_aci`
/// or `our_pni` makes us [`MembershipStatus::Pending`].
pub(crate) fn decode(
    group: proto::Group,
    endorsements: &[u8],
    secret: &GroupSecretParams,
    server: &ServerPublicParams,
    now_secs: u64,
    our_aci: Aci,
    our_pni: Option<Pni>,
) -> Result<GroupState, CoreError> {
    if group.members.len() > MAX_LIST_ENTRIES
        || group.members_pending_profile_key.len() > MAX_LIST_ENTRIES
        || group.members_pending_admin_approval.len() > MAX_LIST_ENTRIES
        || group.members_banned.len() > MAX_LIST_ENTRIES
    {
        return Err(perr("too many members"));
    }
    if !group.public_key.is_empty()
        && group.public_key != zkgroup::serialize(&secret.get_public_params())
    {
        return Err(perr("group key mismatch"));
    }

    let mut seen = HashSet::with_capacity(group.members.len());
    let mut members = Vec::with_capacity(group.members.len());
    for m in &group.members {
        let ServiceId::Aci(aci) = decrypt_member(secret, &m.user_id)? else {
            return Err(perr("member is not an ACI"));
        };
        let admin = match proto::member::Role::try_from(m.role) {
            Ok(proto::member::Role::Default) => false,
            Ok(proto::member::Role::Administrator) => true,
            _ => return Err(perr("unknown member role")),
        };
        if !seen.insert(aci) {
            return Err(perr("duplicate member"));
        }
        members.push(GroupMember { aci, admin });
    }
    drop(seen);

    let ours = ServiceId::from(our_aci);
    let our_pni = our_pni.map(ServiceId::from);
    let mut pending = false;
    let mut invited_by = None;
    for p in &group.members_pending_profile_key {
        let m = p.member.as_ref().ok_or_else(|| perr("malformed invite"))?;
        let id = decrypt_member(secret, &m.user_id)?;
        if id == ours || Some(id) == our_pni {
            pending = true;
            // Desktop groups.preload.ts L3299-3304: our entry's adder. Not
            // an ACI or not decryptable: unknown, never a state error.
            if invited_by.is_none()
                && let Ok(ServiceId::Aci(by)) = decrypt_member(secret, &p.added_by_user_id)
            {
                invited_by = Some(by);
            }
        }
    }

    // Our entry's `joinedAtVersion` (Desktop's check of who added us,
    // groups.preload.ts L6266-6281).
    let our_joined_at = group
        .members
        .iter()
        .zip(&members)
        .find(|(_, m)| m.aci == our_aci)
        .map(|(p, _)| p.joined_at_version);
    let our_status = match members.iter().find(|m| m.aci == our_aci) {
        Some(m) => MembershipStatus::Member { admin: m.admin },
        None if pending => MembershipStatus::Pending,
        None => MembershipStatus::NotMember,
    };

    let title = match attribute(secret, &group.title) {
        Some(proto::group_attribute_blob::Content::Title(t)) if !t.is_empty() => Some(t),
        _ => None,
    };
    let timer_secs = match attribute(secret, &group.disappearing_messages_timer) {
        Some(proto::group_attribute_blob::Content::DisappearingMessagesDuration(d)) if d > 0 => {
            Some(d)
        }
        _ => None,
    };

    let endorsements = if endorsements.is_empty() {
        None
    } else {
        Some(receive_endorsements(
            endorsements,
            &members,
            secret,
            server,
            now_secs,
            our_aci,
        )?)
    };

    let avatar_path = Some(group.avatar_url).filter(|p| valid_avatar_path(p, GROUP_AVATAR_PREFIX));

    Ok(GroupState {
        revision: group.version,
        title,
        timer_secs,
        announcements_only: group.announcements_only,
        terminated: group.terminated,
        members,
        our_status,
        endorsements,
        avatar_path,
        invited_by,
        our_joined_at,
    })
}

/// Verify a serialized `GroupSendEndorsementsResponse` for `members` (in
/// order, ourselves included) and keep everyone's but ours.
fn receive_endorsements(
    bytes: &[u8],
    members: &[GroupMember],
    secret: &GroupSecretParams,
    server: &ServerPublicParams,
    now_secs: u64,
    our_aci: Aci,
) -> Result<Endorsements, CoreError> {
    let resp: GroupSendEndorsementsResponse =
        zkgroup::deserialize(bytes).map_err(|_| perr("malformed endorsements"))?;
    let expiration_secs = resp.expiration().epoch_seconds();
    // Single-threaded: wasm has no threads; one code path on all targets.
    let received = resp
        .receive_with_service_ids_single_threaded(
            members.iter().map(|m| ServiceId::from(m.aci)),
            Timestamp::from_epoch_seconds(now_secs),
            secret,
            server,
        )
        .map_err(|_| perr("endorsement verification failed"))?;
    if received.len() != members.len() {
        return Err(perr("endorsement verification failed"));
    }
    let per_member = members
        .iter()
        .zip(&received)
        .filter(|(m, _)| m.aci != our_aci)
        .map(|(m, r)| (m.aci, Zeroizing::new(zkgroup::serialize(&r.compressed))))
        .collect();
    Ok(Endorsements {
        expiration_secs,
        per_member,
    })
}
