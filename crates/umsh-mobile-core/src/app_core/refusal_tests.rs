//! Refusing senders not accepted: the session learns who is accepted
//! before a command that accepts someone returns, so what that sender says
//! next is taken.
//!
//! The session's sender table is the process's, keyed by identity, so the
//! seeds here are used by no other test.

use std::sync::Arc;
use std::time::Duration;

use umsh_core::PublicKey;
use umsh_mac::SenderAdmission;

use super::test_support::{Core, identity};
use super::worker::TestHooks;
use super::{MobileAppLifecycle, MobileAppPolicyRecord, Options};
use crate::mobile_mesh::SENDERS;
use crate::store::MobilePeerUpsertRecord;

const PHONE: u8 = 0xcb;
const PEER: u8 = 0xcc;
const EARLY_PHONE: u8 = 0xcd;
const HELD_PHONE: u8 = 0xce;
const STRANGER: u8 = 0xcf;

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

/// Whether `phone`'s session admits a sender nobody accepted.
fn admits_stranger(phone: u8) -> bool {
    let owner = identity(phone).public_identity().canonical_address;
    let stranger = identity(STRANGER).public_identity().canonical_address;
    SENDERS.admits(&key(&owner), &key(&stranger))
}

#[tokio::test]
async fn a_refusal_set_before_the_start_holds_once_running() {
    let core = Core::new();
    core.core.set_policy(policy(true)).await.unwrap();
    core.start(EARLY_PHONE).await;
    assert!(!admits_stranger(EARLY_PHONE));
}

#[tokio::test]
async fn a_refusal_set_while_starting_holds_once_running() {
    let hooks = Arc::new(TestHooks {
        start_gate: Some(tokio::sync::Semaphore::new(0)),
        ..TestHooks::default()
    });
    let core = Core::with_options(Options {
        hooks: hooks.clone(),
        ..Options::default()
    });
    core.core.set_policy(policy(false)).await.unwrap();
    let app = core.core.clone();
    let starting = tokio::spawn(async move { app.start(identity(HELD_PHONE)).await });
    core.until("starting", |core| {
        core.status().unwrap().lifecycle == MobileAppLifecycle::Starting
    })
    .await;

    // Taken while the start runs, which has yet to push the old policy.
    let app = core.core.clone();
    let refused = tokio::spawn(async move { app.set_policy(policy(true)).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!refused.is_finished());

    hooks.start_gate.as_ref().unwrap().add_permits(1);
    starting.await.unwrap().unwrap();
    refused.await.unwrap().unwrap();
    assert_eq!(core.lifecycle(), MobileAppLifecycle::Running);
    assert!(!admits_stranger(HELD_PHONE));
}
