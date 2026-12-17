// SPDX-License-Identifier: AGPL-3.0-only

//! zkgroup in a real browser (wasm32, `wasm-bindgen-test` in headless
//! Chrome; CI step "zkgroup in browser"). Native `cargo test` skips this file.
//!
//! A test storage server (`ServerSecretParams::generate`) and one group: the
//! group secret params are derived from a master key, a service id and a
//! title blob are encrypted and decrypted, an auth credential is issued,
//! received, presented and the presentation verified by the server, and group
//! send endorsements for 3 members are issued, received (the rayon code path
//! that falls back to the current thread on wasm32), combined into a token
//! and verified by the server. All times are fixed (no wall clock).

#![cfg(target_arch = "wasm32")]

use libsignal_core::{Aci, Pni, ServiceId};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use zkgroup::auth::{AuthCredentialWithPniResponse, AuthCredentialWithPniZkcResponse};
use zkgroup::groups::{
    GroupMasterKey, GroupSecretParams, GroupSendDerivedKeyPair, GroupSendEndorsement,
    GroupSendEndorsementsResponse,
};
use zkgroup::{SECONDS_PER_DAY, ServerSecretParams, Timestamp};

wasm_bindgen_test_configure!(run_in_browser);

/// 2027-01-15T08:00:00Z, server time (seconds).
const NOW: u64 = 1_800_000_000;

fn random_aci() -> Aci {
    Aci::from_uuid_bytes(rand::random())
}

#[wasm_bindgen_test]
fn zkgroup_group_state_and_endorsements() {
    let server = ServerSecretParams::generate(rand::random());
    let public = server.get_public_params();
    let master_key: [u8; 32] = rand::random();
    let group = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key));
    // Derivation is deterministic.
    let again = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key));
    assert_eq!(
        zkgroup::serialize(&group.get_public_params()),
        zkgroup::serialize(&again.get_public_params())
    );

    // Service id and title blob.
    let me = random_aci();
    let ct = group.encrypt_service_id(me.into());
    let ct = zkgroup::deserialize(&zkgroup::serialize(&ct)).expect("uid ciphertext");
    assert_eq!(
        group.decrypt_service_id(ct).expect("decrypt uid"),
        ServiceId::from(me)
    );
    let title = b"\x0a\x04Team"; // GroupAttributeBlob { title: "Team" }
    let blob = group.encrypt_blob_with_padding(rand::random(), title, 7);
    assert_eq!(
        group
            .decrypt_blob_with_padding(&blob)
            .expect("decrypt blob"),
        title
    );
    let other = GroupSecretParams::generate(rand::random());
    assert!(other.decrypt_blob_with_padding(&blob).is_err());

    // Auth credential: issue, receive, present, verify.
    let pni = Pni::from_uuid_bytes(rand::random());
    let day = Timestamp::from_epoch_seconds(NOW / SECONDS_PER_DAY * SECONDS_PER_DAY);
    let resp =
        AuthCredentialWithPniZkcResponse::issue_credential(me, pni, day, &server, rand::random());
    let credential = AuthCredentialWithPniResponse::new(&zkgroup::serialize(&resp))
        .expect("credential response")
        .receive(&public, me, pni, day)
        .expect("receive credential");
    let presentation = credential.present(&public, &group, rand::random());
    assert_eq!(presentation.get_redemption_time(), day);
    server
        .verify_auth_credential_presentation(
            group.get_public_params(),
            &presentation,
            Timestamp::from_epoch_seconds(NOW),
        )
        .expect("server accepts the presentation");
    assert!(
        server
            .verify_auth_credential_presentation(
                other.get_public_params(),
                &presentation,
                Timestamp::from_epoch_seconds(NOW),
            )
            .is_err()
    );

    // Group send endorsements for 3 members.
    let members: [ServiceId; 3] = [random_aci(), me, random_aci()].map(ServiceId::from);
    let now = Timestamp::from_epoch_seconds(NOW);
    let expiration = GroupSendEndorsementsResponse::default_expiration(now);
    let key = GroupSendDerivedKeyPair::for_expiration(expiration, &server);
    let resp = GroupSendEndorsementsResponse::issue(
        members.iter().map(|&id| group.encrypt_service_id(id)),
        &key,
        rand::random(),
    );
    let resp: GroupSendEndorsementsResponse =
        zkgroup::deserialize(&zkgroup::serialize(&resp)).expect("endorsements response");
    assert_eq!(resp.expiration(), expiration);
    let received = resp
        .receive_with_service_ids_single_threaded(members, now, &group, &public)
        .expect("receive endorsements");
    assert_eq!(received.len(), 3);

    // Send to the two others: combine their endorsements into a token the
    // server accepts for exactly those two.
    let to = [members[0], members[2]];
    let token = GroupSendEndorsement::combine([received[0].decompressed, received[2].decompressed])
        .to_token(group)
        .into_full_token(expiration);
    token
        .verify(to, now, &key)
        .expect("server accepts the token");
    assert!(token.verify(members, now, &key).is_err());

    // Signed by another server: rejected.
    let wrong = ServerSecretParams::generate(rand::random()).get_public_params();
    let resp = GroupSendEndorsementsResponse::issue(
        members.iter().map(|&id| group.encrypt_service_id(id)),
        &key,
        rand::random(),
    );
    assert!(
        resp.receive_with_service_ids_single_threaded(members, now, &group, &wrong)
            .is_err()
    );
}
