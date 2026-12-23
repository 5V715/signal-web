// SPDX-License-Identifier: AGPL-3.0-only

//! Who added us, from the signed group change embedded in a group message
//! (`GroupContextV2.groupChange`, research §3.2, signal-facts 7.6).
//!
//! [`adder_from_change`] trusts nothing in the change before the server's
//! notary signature over its `actions` verifies against the pinned server
//! public params (Desktop `verifyNotarySignature`, groups.preload.ts
//! L3766-3791), and the signed actions name this group (`group_id`,
//! L3795-3811). Then only the actions about our ACI are read:
//!
//! - an `AddMemberAction` adding us: the adder is the change's
//!   `sourceUserId` (Desktop L5463-5467; a link join is signed with our
//!   own ACI as the source);
//! - a `PromoteMemberPendingAdminApprovalAction` for us (our join request
//!   approved): we added ourselves (L5941-5943).
//!
//! Anything else (no or a bad signature, another group, an unsupported
//! change epoch, a version other than the message's revision, a source
//! that does not decrypt to an ACI, a change not about us) gives `None`.
//! Nothing is sent to the group server. The serialized actions are held
//! in a zeroized buffer, and every byte field of the decoded actions (ids
//! and member ciphertexts) is overwritten when they are dropped on return.
//!
//! The adder found is only a candidate: the caller holds it until a
//! fetched group state shows we joined at the change's version (Desktop's
//! `joinedAtVersion` rule, L6266-6281), so a genuine but stale add (an
//! earlier membership, a replay) never stands.

use libsignal_core::{Aci, ServiceId};
use prost::Message;
use zeroize::Zeroizing;
use zkgroup::ServerPublicParams;
use zkgroup::groups::{GroupSecretParams, UuidCiphertext};

use crate::provision::proto;

/// The highest change epoch Desktop processes (groups.preload.ts L268,
/// `SUPPORTED_CHANGE_EPOCH`); a later one is not read.
pub(crate) const SUPPORTED_CHANGE_EPOCH: u32 = 7;

/// Who added us to the group of `secret`, from the serialized
/// `GroupChange` `change` of a message at `revision` (see the module
/// docs); `server` is [`crate::groups::params::server_public_params`]
/// outside tests.
pub(crate) fn adder_from_change(
    server: &ServerPublicParams,
    secret: &GroupSecretParams,
    change: &[u8],
    revision: u32,
    our_aci: Aci,
) -> Option<Aci> {
    let change = proto::GroupChange::decode(change).ok()?;
    let actions = Zeroizing::new(change.actions);
    if change.change_epoch > SUPPORTED_CHANGE_EPOCH {
        return None;
    }
    let signature: [u8; zkgroup::SIGNATURE_LEN] = change.server_signature[..].try_into().ok()?;
    server.verify_signature(&actions, signature).ok()?;
    let actions = WipedActions(proto::group_change::Actions::decode(&actions[..]).ok()?);
    let actions = &actions.0;
    if actions.group_id[..] != secret.get_group_identifier()[..] || actions.version != revision {
        return None;
    }
    let is_us = |user_id: &[u8]| decrypt(secret, user_id) == Some(ServiceId::from(our_aci));
    if actions
        .add_members
        .iter()
        .any(|a| a.added.as_ref().is_some_and(|m| is_us(&m.user_id)))
    {
        return match decrypt(secret, &actions.source_user_id)? {
            ServiceId::Aci(source) => Some(source),
            ServiceId::Pni(_) => None,
        };
    }
    actions
        .promote_members_pending_admin_approval
        .iter()
        .any(|p| is_us(&p.user_id))
        .then_some(our_aci)
}

/// Overwrite every byte field of decoded `actions` (ids, member
/// ciphertexts) with zeros.
fn wipe(actions: &mut proto::group_change::Actions) {
    actions.source_user_id.zeroize_in_place();
    actions.group_id.zeroize_in_place();
    for a in &mut actions.add_members {
        if let Some(m) = a.added.as_mut() {
            for f in [
                &mut m.user_id,
                &mut m.profile_key,
                &mut m.presentation,
                &mut m.label_emoji,
                &mut m.label_string,
            ] {
                f.zeroize_in_place();
            }
        }
    }
    for p in &mut actions.promote_members_pending_admin_approval {
        p.user_id.zeroize_in_place();
    }
}

/// Zeroing in place, keeping the length (`Vec::zeroize` also clears it).
trait ZeroizeInPlace {
    fn zeroize_in_place(&mut self);
}

impl ZeroizeInPlace for Vec<u8> {
    fn zeroize_in_place(&mut self) {
        use zeroize::Zeroize;
        self.as_mut_slice().zeroize();
    }
}

/// Decoded actions, wiped ([`wipe`]) when dropped.
struct WipedActions(proto::group_change::Actions);

impl Drop for WipedActions {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// The service id in a serialized `UuidCiphertext` of this group, if it
/// decrypts.
fn decrypt(secret: &GroupSecretParams, user_id: &[u8]) -> Option<ServiceId> {
    let ct: UuidCiphertext = zkgroup::deserialize(user_id).ok()?;
    secret.decrypt_service_id(ct).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proto::group_change::Actions;
    use proto::group_change::actions::{AddMemberAction, PromoteMemberPendingAdminApprovalAction};
    use zkgroup::ServerSecretParams;
    use zkgroup::groups::GroupMasterKey;

    /// A group on a test server, for building signed changes.
    pub(crate) struct TestChange {
        pub server: ServerSecretParams,
        pub secret: GroupSecretParams,
    }

    impl TestChange {
        pub(crate) fn new(server_seed: u8, master_key: [u8; 32]) -> Self {
            Self {
                server: ServerSecretParams::generate([server_seed; 32]),
                secret: GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key)),
            }
        }

        pub(crate) fn uid(&self, id: impl Into<ServiceId>) -> Vec<u8> {
            zkgroup::serialize(&self.secret.encrypt_service_id(id.into()))
        }

        /// Actions at `version` by `source`, adding `added`.
        pub(crate) fn add(&self, version: u32, source: Aci, added: Aci, link: bool) -> Actions {
            Actions {
                source_user_id: self.uid(source),
                group_id: self.secret.get_group_identifier().to_vec(),
                version,
                add_members: vec![AddMemberAction {
                    added: Some(proto::Member {
                        user_id: self.uid(added),
                        role: proto::member::Role::Default as i32,
                        ..Default::default()
                    }),
                    join_from_invite_link: link,
                }],
                promote_members_pending_admin_approval: vec![],
            }
        }

        /// `actions` signed by `signer`.
        pub(crate) fn signed_by(&self, signer: &ServerSecretParams, actions: &Actions) -> Vec<u8> {
            let actions = actions.encode_to_vec();
            let sig = signer.sign([7; 32], &actions);
            proto::GroupChange {
                actions,
                server_signature: sig.to_vec(),
                change_epoch: 0,
            }
            .encode_to_vec()
        }

        pub(crate) fn signed(&self, actions: &Actions) -> Vec<u8> {
            self.signed_by(&self.server, actions)
        }
    }

    fn aci(b: u8) -> Aci {
        Aci::from_uuid_bytes([b; 16])
    }

    const MK: [u8; 32] = [0x5a; 32];

    fn run(t: &TestChange, change: &[u8], revision: u32, me: Aci) -> Option<Aci> {
        adder_from_change(
            &t.server.get_public_params(),
            &t.secret,
            change,
            revision,
            me,
        )
    }

    #[test]
    fn decoded_actions_are_wiped() {
        let t = TestChange::new(1, MK);
        let mut a = t.add(4, aci(2), aci(1), false);
        {
            let m = a.add_members[0].added.as_mut().unwrap();
            m.profile_key = vec![5; 40];
            m.presentation = vec![6; 40];
            m.label_emoji = vec![7; 4];
            m.label_string = vec![8; 4];
        }
        a.promote_members_pending_admin_approval
            .push(PromoteMemberPendingAdminApprovalAction {
                user_id: t.uid(aci(3)),
            });
        wipe(&mut a);
        let zero = |v: &[u8]| v.iter().all(|b| *b == 0);
        assert!(zero(&a.source_user_id) && zero(&a.group_id));
        let m = a.add_members[0].added.as_ref().unwrap();
        for f in [
            &m.user_id,
            &m.profile_key,
            &m.presentation,
            &m.label_emoji,
            &m.label_string,
        ] {
            assert!(zero(f));
        }
        assert!(zero(&a.promote_members_pending_admin_approval[0].user_id));
        assert!(!a.source_user_id.is_empty(), "overwritten in place");
    }

    #[test]
    fn signed_change_adding_us_sets_adder() {
        let t = TestChange::new(1, MK);
        let (me, bob) = (aci(1), aci(2));
        let change = t.signed(&t.add(4, bob, me, false));
        assert_eq!(run(&t, &change, 4, me), Some(bob));
        // A change epoch Desktop supports is read.
        let mut c = proto::GroupChange::decode(&change[..]).unwrap();
        c.change_epoch = SUPPORTED_CHANGE_EPOCH;
        assert_eq!(run(&t, &c.encode_to_vec(), 4, me), Some(bob));
    }

    #[test]
    fn unsigned_or_forged_group_change_sets_no_adder() {
        let t = TestChange::new(1, MK);
        let (me, bob) = (aci(1), aci(2));
        let actions = t.add(4, bob, me, false);
        let good = t.signed(&actions);
        assert_eq!(run(&t, &good, 4, me), Some(bob), "control");

        // No signature.
        let mut c = proto::GroupChange::decode(&good[..]).unwrap();
        c.server_signature.clear();
        assert_eq!(run(&t, &c.encode_to_vec(), 4, me), None);
        // A signature of the wrong length.
        let mut c = proto::GroupChange::decode(&good[..]).unwrap();
        c.server_signature.push(0);
        assert_eq!(run(&t, &c.encode_to_vec(), 4, me), None);
        // Signed by another server.
        let other = ServerSecretParams::generate([2; 32]);
        assert_eq!(run(&t, &t.signed_by(&other, &actions), 4, me), None);
        // One flipped byte in the signed actions (each position).
        let c = proto::GroupChange::decode(&good[..]).unwrap();
        for i in 0..c.actions.len() {
            let mut f = c.clone();
            f.actions[i] ^= 1;
            assert_eq!(run(&t, &f.encode_to_vec(), 4, me), None, "byte {i}");
        }
        // Signed for another group (the same server): no or another id.
        let mut no_id = actions.clone();
        no_id.group_id.clear();
        assert_eq!(run(&t, &t.signed(&no_id), 4, me), None);
        let mut other_id = actions.clone();
        other_id.group_id = vec![9; 32];
        assert_eq!(run(&t, &t.signed(&other_id), 4, me), None);
        // A change of another group, signed by our server, decrypted with
        // our group's keys.
        let g2 = TestChange {
            server: ServerSecretParams::generate([1; 32]),
            secret: GroupSecretParams::derive_from_master_key(GroupMasterKey::new([0x77; 32])),
        };
        let theirs = g2.signed(&g2.add(4, bob, me, false));
        assert_eq!(run(&t, &theirs, 4, me), None);
        // An unsupported change epoch.
        let mut c = proto::GroupChange::decode(&good[..]).unwrap();
        c.change_epoch = SUPPORTED_CHANGE_EPOCH + 1;
        assert_eq!(run(&t, &c.encode_to_vec(), 4, me), None);
        // Not a GroupChange at all.
        assert_eq!(run(&t, b"\xff\xff\xff", 4, me), None);
        assert_eq!(run(&t, b"", 4, me), None);
        // The pinned production params never accept a test server's change.
        assert_eq!(
            adder_from_change(
                crate::groups::params::server_public_params(),
                &t.secret,
                &good,
                4,
                me
            ),
            None
        );
    }

    #[test]
    fn link_join_or_approval_sets_ourselves() {
        let t = TestChange::new(1, MK);
        let (me, bob) = (aci(1), aci(2));
        // Joined by invite link: the server signs us as the source.
        let change = t.signed(&t.add(3, me, me, true));
        assert_eq!(run(&t, &change, 3, me), Some(me));
        // Our join request approved (by bob): we added ourselves.
        let approve = Actions {
            source_user_id: t.uid(bob),
            group_id: t.secret.get_group_identifier().to_vec(),
            version: 6,
            add_members: vec![],
            promote_members_pending_admin_approval: vec![
                PromoteMemberPendingAdminApprovalAction {
                    user_id: t.uid(aci(3)),
                },
                PromoteMemberPendingAdminApprovalAction { user_id: t.uid(me) },
            ],
        };
        assert_eq!(run(&t, &t.signed(&approve), 6, me), Some(me));
        // Someone else's request approved: not about us.
        let mut others = approve.clone();
        others.promote_members_pending_admin_approval.pop();
        assert_eq!(run(&t, &t.signed(&others), 6, me), None);
    }

    #[test]
    fn change_with_other_version_or_not_about_us_is_ignored() {
        let t = TestChange::new(1, MK);
        let (me, bob, carol) = (aci(1), aci(2), aci(3));
        let change = t.signed(&t.add(4, bob, me, false));
        assert_eq!(run(&t, &change, 5, me), None, "other revision");
        assert_eq!(run(&t, &change, 3, me), None, "other revision");
        // Adds someone else.
        assert_eq!(
            run(&t, &t.signed(&t.add(4, bob, carol, false)), 4, me),
            None
        );
        // Asked for someone else.
        assert_eq!(run(&t, &change, 4, carol), None);
        // Adds our ACI given as a PNI (same UUID): not us.
        let mut pni = t.add(4, bob, me, false);
        pni.add_members[0].added.as_mut().unwrap().user_id =
            t.uid(libsignal_core::Pni::from_uuid_bytes([1; 16]));
        assert_eq!(run(&t, &t.signed(&pni), 4, me), None);
        // A source that is a PNI, or does not decrypt: no adder.
        let mut src = t.add(4, bob, me, false);
        src.source_user_id = t.uid(libsignal_core::Pni::from_uuid_bytes([2; 16]));
        assert_eq!(run(&t, &t.signed(&src), 4, me), None);
        src.source_user_id = vec![1, 2, 3];
        assert_eq!(run(&t, &t.signed(&src), 4, me), None);
        src.source_user_id.clear();
        assert_eq!(run(&t, &t.signed(&src), 4, me), None);
        // An added entry without a member, then ours: ours counts.
        let mut two = t.add(4, bob, me, false);
        two.add_members.insert(
            0,
            AddMemberAction {
                added: None,
                join_from_invite_link: false,
            },
        );
        assert_eq!(run(&t, &t.signed(&two), 4, me), Some(bob));
        // A member id that does not decrypt is skipped.
        two.add_members[0].added = Some(proto::Member {
            user_id: vec![0; 3],
            ..Default::default()
        });
        assert_eq!(run(&t, &t.signed(&two), 4, me), Some(bob));
    }
}
