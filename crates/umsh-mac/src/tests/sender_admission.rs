//! Sender admission: an endpoint that takes acknowledgment-requested
//! frames only from senders it accepts declines the rest without
//! acknowledging them, delivering them, or moving their window.

use core::cell::RefCell;

use super::*;

std::thread_local! {
    static ACCEPTED: RefCell<std::vec::Vec<PublicKey>> =
        const { RefCell::new(std::vec::Vec::new()) };
    static ASKED_FOR: RefCell<Option<PublicKey>> = const { RefCell::new(None) };
}

/// Takes frames from the senders in [`ACCEPTED`], noting the local
/// identity last asked for in [`ASKED_FOR`].
struct Accepted;

impl SenderAdmission for Accepted {
    fn admits(&self, local: &PublicKey, sender: &PublicKey) -> bool {
        ASKED_FOR.with(|asked| *asked.borrow_mut() = Some(*local));
        ACCEPTED.with(|accepted| accepted.borrow().contains(sender))
    }
}

static ACCEPTED_ONLY: Accepted = Accepted;

fn accept(key: PublicKey) {
    ACCEPTED.with(|accepted| accepted.borrow_mut().push(key));
}

fn unaccept(key: &PublicKey) {
    ACCEPTED.with(|accepted| accepted.borrow_mut().retain(|kept| kept != key));
}

fn mac_acks(queued: &[std::vec::Vec<u8>]) -> usize {
    queued
        .iter()
        .filter(|frame| {
            PacketHeader::parse(frame)
                .is_ok_and(|header| header.packet_type() == PacketType::MacAck)
        })
        .count()
}

fn local_hint(mac: &TestMac, local_id: LocalIdentityId) -> umsh_core::NodeHint {
    mac.identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint()
}

/// A MAC taking frames from accepted senders only, with one registered
/// peer it does not accept.
fn admitting_mac() -> (
    TestMac,
    LocalIdentityId,
    DummyIdentity,
    PairwiseKeys,
    umsh_core::NodeHint,
) {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = local_hint(&mac, local_id);
    mac.set_sender_admission(Some(&ACCEPTED_ONLY));
    (mac, local_id, remote, keys, dst_hint)
}

/// A stranger is refused before any key agreement: its frame is neither
/// acknowledged nor delivered, and it takes no slot. A stranger's frame
/// asking for no acknowledgment is taken as before.
#[test]
fn an_unknown_sender_is_refused_before_it_is_registered() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let dst_hint = local_hint(&mac, local_id);
    mac.set_auto_register_full_key_peers(true);
    mac.set_sender_admission(Some(&ACCEPTED_ONLY));

    let stranger = DummyIdentity::new([0xAB; 32]);
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        stranger.public_key(),
    );
    mac.radio_mut()
        .queue_received_unicast(&stranger, &keys, &dst_hint, b"hello", true);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty(), "nothing acknowledged");
    assert!(
        mac.peer_registry()
            .lookup_by_key(stranger.public_key())
            .is_none()
    );
    assert_eq!(mac.counters().rx_sender_declined, 1);
    assert_eq!(mac.counters().auto_register_failed_opens, 0);

    // An answer that asks for nothing back, like an identity reply.
    let answering = DummyIdentity::new([0xBC; 32]);
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        answering.public_key(),
    );
    mac.radio_mut()
        .queue_received_unicast(&answering, &keys, &dst_hint, b"identity", false);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"identity".to_vec()]);
    assert_eq!(mac.counters().rx_sender_declined, 1);
}

/// A registered sender the endpoint does not accept is declined without
/// moving its window, so once it is accepted its retransmission is new.
#[test]
fn a_declined_sender_is_taken_on_retransmission_once_accepted() {
    let (mut mac, _, remote, keys, dst_hint) = admitting_mac();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"knock", true, 10);
    let declined = last_queued_received(&mac);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty(), "a declined frame is not acknowledged");
    assert_eq!(mac.counters().rx_sender_declined, 1);
    assert_eq!(mac.counters().rx_delivery_refused, 0);

    accept(*remote.public_key());
    mac.clock().advance_ms(10_000);
    mac.radio_mut().queue_received_frame(&declined);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"knock".to_vec()]);
    assert_eq!(mac_acks(&queued), 1);
    assert_eq!(mac.counters().rx_sender_declined, 1);
}

/// An accepted sender is taken, and an unaccepted one's frame that asks
/// for no acknowledgment is delivered.
#[test]
fn only_acknowledgment_requested_frames_are_asked_about() {
    let (mut mac, _, remote, keys, dst_hint) = admitting_mac();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"no ack", false, 10);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"no ack".to_vec()]);
    assert_eq!(mac_acks(&queued), 0);

    accept(*remote.public_key());
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        b"with ack",
        true,
        11,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"with ack".to_vec()]);
    assert_eq!(mac_acks(&queued), 1);
    assert_eq!(mac.counters().rx_sender_declined, 0);
}

#[test]
fn a_declined_group_unicast_leaves_the_window_alone() {
    let (mut mac, _, remote, pairwise, dst_hint) = admitting_mac();
    let group_key = GroupKey([0x5A; 32]);
    let group_keys = mac.crypto().derive_group_keys(&group_key);
    mac.add_group(group_key).unwrap();

    mac.radio_mut().queue_received_group_unicast(
        &remote,
        &pairwise,
        &group_keys,
        &dst_hint,
        b"psst",
        true,
    );
    let declined = last_queued_received(&mac);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());
    assert_eq!(mac.counters().rx_sender_declined, 1);

    accept(*remote.public_key());
    mac.radio_mut().queue_received_frame(&declined);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"psst".to_vec()]);
    assert_eq!(mac_acks(&queued), 1);
}

/// A peer a session holds is asked about like any other when it writes
/// to a long-term identity: only the session's own key takes it without
/// asking.
#[test]
fn a_session_held_peer_writing_to_a_long_term_identity_is_asked_about() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new([0xAB; 32]);
    let peer_id = mac
        .hold_peer(*remote.public_key(), PeerHolder::Session)
        .unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(local_id, peer_id, keys.clone())
        .unwrap();
    let dst_hint = local_hint(&mac, local_id);
    mac.set_sender_admission(Some(&ACCEPTED_ONLY));

    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"session", true, 10);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());
    assert_eq!(mac.counters().rx_sender_declined, 1);
}

/// A MAC command, as a solicited answer is.
fn answer(page: u8) -> [u8; 3] {
    [PayloadType::MacCommand as u8, 11, page]
}

/// A solicited sender's answer is taken while it is answering us, and
/// declined once its time is up. Anything else it sends is asked about
/// as before.
#[test]
fn a_solicited_sender_is_taken_until_its_time_is_up() {
    let (mut mac, _, remote, keys, dst_hint) = admitting_mac();
    mac.solicit(*remote.public_key(), 5_000);
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &answer(1),
        true,
        10,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [answer(1).to_vec()]);
    assert_eq!(mac_acks(&queued), 1);

    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"chat", true, 11);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty(), "only the answer is solicited");
    assert!(queued.is_empty());
    assert_eq!(mac.counters().rx_sender_declined, 1);

    mac.clock().advance_ms(6_000);
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &answer(2),
        true,
        12,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());
    assert_eq!(mac.counters().rx_sender_declined, 2);
}

/// Soliciting more senders than there is room for lets go of the one due
/// to lapse first.
#[test]
fn soliciting_past_capacity_lets_go_of_the_soonest_to_lapse() {
    let (mut mac, _, remote, keys, dst_hint) = admitting_mac();
    mac.solicit(*remote.public_key(), 1_000);
    for seed in 0..SOLICITED as u8 {
        mac.solicit(test_pubkey(0x60 + seed), 60_000);
    }
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &answer(1),
        true,
        10,
    );
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());
    assert_eq!(mac.counters().rx_sender_declined, 1);
}

/// A Frame Verified from a sender no longer accepted is declined like any
/// other frame from it, and the frame it vouches for stays held.
#[test]
fn a_held_frame_stays_held_while_its_sender_is_not_accepted() {
    let (mut mac, _, remote, _, keys, dst_hint) = desynchronized_peer();
    accept(*remote.public_key());
    mac.set_sender_admission(Some(&ACCEPTED_ONLY));
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"held", true, 7);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    let (nonce, _) = pop_verify_frame(&mut mac, &keys);

    unaccept(remote.public_key());
    mac.radio_mut().queue_received_unicast_with_counter(
        &remote,
        &keys,
        &dst_hint,
        &frame_verified_payload(nonce),
        true,
        8,
    );
    let answer = last_queued_received(&mac);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty(), "the answer goes unacknowledged");
    assert_eq!(mac.counters().rx_sender_declined, 1);

    accept(*remote.public_key());
    mac.radio_mut().queue_received_frame(&answer);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"held".to_vec()]);
    assert_eq!(mac_acks(&queued), 1);
}

/// A contact-exchange session key takes a Meet from a sender nobody
/// accepts: the exchange is how a peer comes to be accepted.
#[cfg(feature = "software-crypto")]
#[test]
fn a_meet_session_key_takes_a_stranger_without_asking() {
    let (mut mac, _, remote, keys, dst_hint) = meet_session_peer();
    mac.set_sender_admission(Some(&ACCEPTED_ONLY));
    let meet = [PayloadType::Meet as u8, 3, 0x11];
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, &meet, true, 10_001);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [meet.to_vec()]);
    assert_eq!(mac_acks(&queued), 1);
    assert_eq!(mac.counters().rx_sender_declined, 0);
}

/// A forward-secret session's frames are judged by the long-term peer it
/// was made with, to the identity that made it: taken while that peer is
/// accepted, and declined, unacknowledged and with the window untouched,
/// once it is not.
#[cfg(feature = "software-crypto")]
#[test]
fn a_pfs_session_is_judged_by_its_long_term_peer() {
    let mut mac = make_mac();
    let parent = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let parent_key = *mac.identity(parent).unwrap().identity().public_key();
    let long_term_peer = test_pubkey(0xCD);
    let remote = DummyIdentity::new([0xAB; 32]);
    let session = mac
        .register_ephemeral(
            parent,
            umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[0x55; 32]),
            PfsSessionPeer {
                long_term: long_term_peer,
                ephemeral: *remote.public_key(),
            },
        )
        .unwrap();
    let peer_id = mac
        .hold_peer(*remote.public_key(), PeerHolder::Session)
        .unwrap();
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    mac.install_pairwise_keys(session, peer_id, keys.clone())
        .unwrap();
    let dst_hint = local_hint(&mac, session);
    mac.set_sender_admission(Some(&ACCEPTED_ONLY));

    accept(long_term_peer);
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"hello", true, 10);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"hello".to_vec()]);
    assert_eq!(mac_acks(&queued), 1);
    assert_eq!(mac.counters().rx_sender_declined, 0);
    assert_eq!(ASKED_FOR.with(|asked| *asked.borrow()), Some(parent_key));

    unaccept(&long_term_peer);
    // The session's own peer key being accepted is no substitute.
    accept(*remote.public_key());
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst_hint, b"again", true, 11);
    let declined = last_queued_received(&mac);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty(), "a declined frame is not acknowledged");
    assert_eq!(mac.counters().rx_sender_declined, 1);

    accept(long_term_peer);
    mac.clock().advance_ms(10_000);
    mac.radio_mut().queue_received_frame(&declined);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"again".to_vec()], "its window was untouched");
    assert_eq!(mac_acks(&queued), 1);
    assert_eq!(mac.counters().rx_sender_declined, 1);
}

/// Only the session peer's own key speaks for its long-term peer: a
/// stranger who writes to the local session key is judged by its own key,
/// and declined while it is not accepted however accepted the peer is.
#[cfg(feature = "software-crypto")]
#[test]
fn a_stranger_writing_to_a_pfs_session_key_is_judged_by_its_own_key() {
    let mut mac = make_mac();
    let parent = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let long_term_peer = test_pubkey(0xCD);
    let session_peer = DummyIdentity::new([0xAB; 32]);
    let session = mac
        .register_ephemeral(
            parent,
            umsh_crypto::software::SoftwareIdentity::from_secret_bytes(&[0x55; 32]),
            PfsSessionPeer {
                long_term: long_term_peer,
                ephemeral: *session_peer.public_key(),
            },
        )
        .unwrap();
    let stranger = DummyIdentity::new([0xEF; 32]);
    let stranger_id = mac
        .hold_peer(*stranger.public_key(), PeerHolder::Session)
        .unwrap();
    let keys = PairwiseKeys {
        k_enc: [3; 32],
        k_mic: [4; 32],
    };
    mac.install_pairwise_keys(session, stranger_id, keys.clone())
        .unwrap();
    let dst_hint = local_hint(&mac, session);
    mac.set_sender_admission(Some(&ACCEPTED_ONLY));
    accept(long_term_peer);

    mac.radio_mut()
        .queue_received_unicast_with_counter(&stranger, &keys, &dst_hint, b"intrude", true, 10);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty(), "a declined frame is not acknowledged");
    assert_eq!(mac.counters().rx_sender_declined, 1);

    accept(*stranger.public_key());
    mac.radio_mut()
        .queue_received_unicast_with_counter(&stranger, &keys, &dst_hint, b"welcome", true, 11);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"welcome".to_vec()]);
    assert_eq!(mac_acks(&queued), 1);
    assert_eq!(mac.counters().rx_sender_declined, 1);
}

/// A frame a device held and acknowledged on our behalf was taken already,
/// so it is delivered whatever its sender's standing, with no second ack.
/// One the device left unacknowledged is judged as any other.
#[test]
fn a_frame_a_device_acknowledged_for_us_is_never_declined() {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let dst_hint = local_hint(&mac, local_id);
    mac.set_auto_register_full_key_peers(true);
    mac.set_sender_admission(Some(&ACCEPTED_ONLY));

    let stranger = DummyIdentity::new([0xAB; 32]);
    let keys = mac.crypto().derive_pairwise_keys(
        &SharedSecret([0u8; 32]),
        mac.identity(local_id).unwrap().identity().public_key(),
        stranger.public_key(),
    );
    mac.radio_mut().rx_buffered = Some(RxBuffered {
        age_s: 60,
        acked: true,
    });
    mac.radio_mut()
        .queue_received_unicast_with_counter(&stranger, &keys, &dst_hint, b"held", true, 10);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"held".to_vec()]);
    assert_eq!(mac_acks(&queued), 0);
    assert_eq!(mac.counters().rx_sender_declined, 0);

    // Now registered: a later held frame is still taken.
    mac.radio_mut()
        .queue_received_unicast_with_counter(&stranger, &keys, &dst_hint, b"again", true, 11);
    let (delivered, _) = receive_and_collect(&mut mac);
    assert_eq!(delivered, [b"again".to_vec()]);

    mac.radio_mut().rx_buffered = Some(RxBuffered {
        age_s: 60,
        acked: false,
    });
    mac.radio_mut()
        .queue_received_unicast_with_counter(&stranger, &keys, &dst_hint, b"unacked", true, 12);
    let (delivered, queued) = receive_and_collect(&mut mac);
    assert!(delivered.is_empty());
    assert!(queued.is_empty());
    assert_eq!(mac.counters().rx_sender_declined, 1);
}
