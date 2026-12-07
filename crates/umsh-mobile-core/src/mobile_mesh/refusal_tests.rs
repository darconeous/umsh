//! A phone that refuses senders it has not accepted: what the MAC declines,
//! what the drain drops, and what still gets through.
//!
//! The sender table is the process's, keyed by the local identity, so each
//! test here uses seeds no other test does.

use std::sync::Arc;
use std::time::{Duration, Instant};

use umsh_mac::SenderAdmission;

use super::*;

fn identity(seed: u8) -> Arc<MobileIdentity> {
    MobileIdentity::unlock(vec![seed; 32]).unwrap()
}

fn address(identity: &MobileIdentity) -> String {
    identity.public_identity().canonical_address
}

fn key(identity: &MobileIdentity) -> PublicKey {
    decode_peer(&address(identity)).unwrap()
}

async fn session(
    directory: &tempfile::TempDir,
    identity: &Arc<MobileIdentity>,
) -> Arc<MobileMeshSession> {
    let counters = MobileCounterStore::new(
        directory
            .path()
            .join(address(identity))
            .display()
            .to_string(),
    )
    .unwrap();
    MobileMeshSession::start(identity.clone(), counters)
        .await
        .unwrap()
}

fn stationary(address: String) -> MobilePeerRegistrationRecord {
    MobilePeerRegistrationRecord {
        address,
        mobile: false,
    }
}

fn heard(data: Vec<u8>) -> MobileMeshRxRecord {
    MobileMeshRxRecord {
        data,
        rssi_dbm: Some(-60),
        lqi: None,
        snr_cb: Some(70),
        was_buffered: false,
        was_acknowledged: false,
        age_seconds: 0,
        rx_end_ms: Some(0),
    }
}

/// Put every frame `from` has sent on the air to each of `to`. How many
/// there were.
fn relay(from: &MobileMeshSession, to: &[&MobileMeshSession]) -> usize {
    let frames = from.poll_update().outbound_frames;
    for frame in &frames {
        from.complete_outbound_frame(frame.id, true).unwrap();
        for session in to {
            session.receive(heard(frame.data.clone())).unwrap();
        }
    }
    frames.len()
}

/// The bodies of the text `session` has taken in since the last call.
fn bodies(session: &MobileMeshSession) -> Vec<String> {
    let events = session
        .chat_events
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .try_iter()
        .collect();
    chat_store::effects(events)
        .mutations
        .into_iter()
        .filter_map(|mutation| mutation.body)
        .collect()
}

async fn send_text(from: &MobileMeshSession, to: String, body: &str) {
    let batch = from
        .compose_chat(
            to,
            1,
            ChatComposeRequest::Text {
                body: body.to_owned(),
            },
        )
        .await
        .unwrap();
    from.commit_chat_batch(batch.batch_id).await.unwrap();
}

/// Relay between `phone` and `peer` until `phone` has taken in `body`.
async fn until_heard(phone: &MobileMeshSession, peer: &MobileMeshSession, body: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        relay(peer, &[phone]);
        relay(phone, &[peer]);
        if bodies(phone).iter().any(|heard| heard == body) {
            return;
        }
        assert!(Instant::now() < deadline, "{body:?} never arrived");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_refusing_phone_declines_a_strangers_message_and_takes_a_friends() {
    let directory = tempfile::tempdir().unwrap();
    let (phone_identity, friend_identity, stranger_identity) =
        (identity(0xc1), identity(0xc2), identity(0xc3));
    let phone = session(&directory, &phone_identity).await;
    let friend = session(&directory, &friend_identity).await;
    let stranger = session(&directory, &stranger_identity).await;
    // The phone holds both: the stranger is registered, not accepted.
    phone
        .register_peers(vec![
            stationary(address(&friend_identity)),
            stationary(address(&stranger_identity)),
        ])
        .await
        .unwrap();
    for sender in [&friend, &stranger] {
        sender
            .register_peers(vec![stationary(address(&phone_identity))])
            .await
            .unwrap();
    }
    phone.set_sender_policy(true, &[address(&friend_identity)]);

    send_text(&stranger, address(&phone_identity), "let me in").await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while relay(&stranger, &[&phone]) == 0 {
        assert!(Instant::now() < deadline, "the stranger sent nothing");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Declined, so not acknowledged: the phone sends nothing back.
    let quiet_until = Instant::now() + Duration::from_millis(300);
    while Instant::now() < quiet_until {
        assert_eq!(relay(&phone, &[&stranger]), 0, "the stranger was answered");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    send_text(&friend, address(&phone_identity), "open up").await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut taken = Vec::new();
    while !taken.iter().any(|body| body == "open up") {
        relay(&friend, &[&phone]);
        relay(&phone, &[&friend]);
        taken.extend(bodies(&phone));
        assert!(
            Instant::now() < deadline,
            "the friend's message never arrived"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!taken.iter().any(|body| body == "let me in"));
    assert!(SENDERS.admits(&key(&phone_identity), &key(&friend_identity)));
    assert!(!SENDERS.admits(&key(&phone_identity), &key(&stranger_identity)));
}

#[tokio::test]
async fn a_phone_that_does_not_refuse_takes_a_strangers_message() {
    let directory = tempfile::tempdir().unwrap();
    let (phone_identity, stranger_identity) = (identity(0xc4), identity(0xc5));
    let phone = session(&directory, &phone_identity).await;
    let stranger = session(&directory, &stranger_identity).await;
    phone
        .register_peers(vec![stationary(address(&stranger_identity))])
        .await
        .unwrap();
    stranger
        .register_peers(vec![stationary(address(&phone_identity))])
        .await
        .unwrap();
    // Accepted by nobody, and refusing nobody.
    phone.set_sender_policy(false, &[]);
    send_text(&stranger, address(&phone_identity), "hello there").await;
    until_heard(&phone, &stranger, "hello there").await;
}

#[tokio::test]
async fn a_refusing_phone_still_gets_a_peer_repeaters_page_from_an_unsaved_repeater() {
    let directory = tempfile::tempdir().unwrap();
    let (phone_identity, repeater_identity) = (identity(0xc6), identity(0xc7));
    let phone = session(&directory, &phone_identity).await;
    let repeater = MobileMeshSession::start_node(
        NodeOptions {
            kind: NodeKind {
                role: NodeRole::Repeater,
                capabilities: NodeCapabilities::REPEATER,
            },
            repeater: true,
            tap: None,
        },
        repeater_identity.clone(),
        MobileCounterStore::new(directory.path().join("repeater").display().to_string()).unwrap(),
    )
    .await
    .unwrap();
    // The repeater knows the phone; the phone has only the address.
    repeater
        .register_peers(vec![stationary(address(&phone_identity))])
        .await
        .unwrap();
    // Nobody but the phone itself is accepted.
    phone.set_sender_policy(true, &[address(&phone_identity)]);

    let shuttle = async {
        loop {
            relay(&phone, &[&repeater]);
            relay(&repeater, &[&phone]);
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let page = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::select! {
            page = phone.request_peer_repeaters_page(address(&repeater_identity), None, Vec::new()) => page,
            () = shuttle => unreachable!(),
        }
    })
    .await
    .expect("the page never arrived");
    assert!(page.is_ok(), "the page was refused: {page:?}");
    assert!(!SENDERS.admits(&key(&phone_identity), &key(&repeater_identity)));
}

#[tokio::test]
async fn a_strangers_group_direct_text_is_dropped_and_group_chat_is_not() {
    let directory = tempfile::tempdir().unwrap();
    let (phone_identity, stranger_identity) = (identity(0xc8), identity(0xc9));
    let phone = session(&directory, &phone_identity).await;
    let stranger = session(&directory, &stranger_identity).await;
    let group = vec![0xca; 32];
    for session in [&phone, &stranger] {
        session
            .register_groups(vec![MobileGroupRegistrationRecord {
                key: group.clone(),
                max_flood_hops: None,
                region_code: None,
            }])
            .await
            .unwrap();
    }
    phone.set_sender_policy(true, &[]);
    let chat = crate::group_conversation_address(group).unwrap();
    let direct = format!(
        "chd:{}:{}",
        chat.strip_prefix("ch:").unwrap(),
        address(&phone_identity)
    );

    let declined = SENDERS.declined_text();
    send_text(&stranger, direct, "psst").await;
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut taken = Vec::new();
    while SENDERS.declined_text() == declined {
        relay(&stranger, &[&phone]);
        relay(&phone, &[&stranger]);
        taken.extend(bodies(&phone));
        assert!(
            Instant::now() < deadline,
            "the group-direct text was never dropped"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    taken.extend(bodies(&phone));
    assert!(!taken.iter().any(|body| body == "psst"));

    // What the same stranger says to the whole group is the group's.
    send_text(&stranger, chat, "all hands").await;
    until_heard(&phone, &stranger, "all hands").await;
}
