//! Refusing senders not accepted: the session learns who is accepted
//! before a command that accepts someone returns, so what that sender says
//! next is taken.
//!
//! The session's sender table is the process's, keyed by identity, so the
//! seeds here are used by no other test.

use umsh_core::PublicKey;
use umsh_mac::SenderAdmission;

use super::MobileAppPolicyRecord;
use super::test_support::{Core, identity};
use crate::mobile_mesh::SENDERS;
use crate::store::MobilePeerUpsertRecord;

const PHONE: u8 = 0xcb;
const PEER: u8 = 0xcc;

fn policy(refuse_strangers: bool) -> MobileAppPolicyRecord {
    MobileAppPolicyRecord {
        advert_interval_seconds: 0,
        beacon_interval_seconds: 0,
        discoverable: false,
        flood_hops: 1,
        beacon_flood_hops: 0,
        location_precision: None,
        test_message_alerts: false,
        refuse_strangers,
    }
}

fn key(address: &str) -> PublicKey {
    PublicKey(umsh_core::base58::decode(address.as_bytes()).unwrap())
}

#[tokio::test]
async fn whoever_a_command_accepts_is_admitted_when_it_returns() {
    let core = Core::new();
    let owner = core.start(PHONE).await.canonical_address;
    let peer = identity(PEER).public_identity().canonical_address;
    let admitted = || SENDERS.admits(&key(&owner), &key(&peer));

    // Until the user refuses, everyone is.
    core.store
        .upsert_peer(
            owner.clone(),
            peer.clone(),
            MobilePeerUpsertRecord::default(),
        )
        .unwrap();
    core.core.set_policy(policy(false)).await.unwrap();
    assert!(admitted());

    // Heard of, nothing more: refused.
    core.core.set_policy(policy(true)).await.unwrap();
    assert!(!admitted());
    assert!(SENDERS.admits(&key(&owner), &key(&owner)));

    // Saved: taken from the moment the save returns.
    core.core.promote_peer(peer.clone()).await.unwrap();
    assert!(admitted());
    core.core.demote_peer(peer.clone()).await.unwrap();
    assert!(!admitted());

    // A conversation accepts too, until it is deleted.
    core.core.start_conversation(peer.clone()).await.unwrap();
    assert!(admitted());
    core.core.delete_conversation(peer.clone()).await.unwrap();
    assert!(!admitted());

    core.core.set_policy(policy(false)).await.unwrap();
    assert!(admitted());
}
