//! THROWAWAY SPIKE: does zkgroup build and run for wasm32? Not for merge.
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};

/// Derive group params, encrypt+decrypt a service id and a blob.
pub fn spike(master_key: [u8; 32], aci: [u8; 16]) -> Option<([u8; 32], bool)> {
    let p = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key));
    let id = p.get_group_identifier();
    let sid = libsignal_core::ServiceId::from(libsignal_core::Aci::from_uuid_bytes(aci));
    let ct = p.encrypt_service_id(sid);
    let back = p.decrypt_service_id(ct).ok()?;
    let blob = p.encrypt_blob_with_padding([7u8; 32], b"title", 0);
    let ok = back == sid && p.decrypt_blob_with_padding(&blob).ok()? == b"title";
    Some((id, ok))
}

#[cfg(test)]
mod tests {
    #[test]
    fn spike_roundtrips() {
        let (_, ok) = super::spike([1; 32], [2; 16]).unwrap();
        assert!(ok);
    }
}
