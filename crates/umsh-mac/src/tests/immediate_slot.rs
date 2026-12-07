//! The immediate acknowledgment slot (UEP-0012 § Immediate Acknowledgment):
//! the one reply that may go without sensing the channel, the deadline it
//! must begin by, and the limit on immediate replies other than MAC acks.
//!
//! The test radio's frame is 100 ms, so `D_ack` is 25 ms and the deadline
//! 18 ms after the end of the packet answered.

use super::*;
use umsh_hal::CadPolicy;

/// A MAC holding pairwise keys for a peer, the peer, the keys, and the
/// hint the MAC's identity is addressed by.
fn mac_with_peer() -> (TestMac, DummyIdentity, PairwiseKeys, umsh_core::NodeHint) {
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
    let dst = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    (mac, remote, keys, dst)
}

/// Hear one acknowledgment-requested unicast from the peer, which queues
/// its MAC ack.
fn receive_ack_requested(
    mac: &mut TestMac,
    remote: &DummyIdentity,
    keys: &PairwiseKeys,
    dst: &umsh_core::NodeHint,
) {
    mac.radio_mut()
        .queue_received_unicast(remote, keys, dst, b"hello", true);
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);
}

#[test]
fn an_immediate_ack_goes_unsensed_before_its_deadline() {
    let (mut mac, remote, keys, dst) = mac_with_peer();
    // Times on the radio's own clock, which is not the MAC's.
    mac.radio_mut().rx_end_ms = 1_000;
    mac.radio_mut().radio_now_ms = 1_017;
    // A channel CAD would find busy: the ack never looks.
    mac.radio_mut().cad_responses.push_back(true).unwrap();
    receive_ack_requested(&mut mac, &remote, &keys, &dst);

    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    assert_eq!(
        mac.radio().transmitted_cad.as_slice(),
        &[CadPolicy::SkipUntil { deadline_ms: 1_018 }]
    );
    assert_eq!(mac.radio().cad_calls, 0);
}

/// An ack that cannot begin by its deadline senses the channel, and once
/// a busy channel has put it back, it has spent its slot.
#[test]
fn an_immediate_ack_past_its_deadline_senses_the_channel() {
    let (mut mac, remote, keys, dst) = mac_with_peer();
    mac.radio_mut().rx_end_ms = 1_000;
    mac.radio_mut().radio_now_ms = 1_018;
    mac.radio_mut().cad_responses.push_back(true).unwrap();
    receive_ack_requested(&mut mac, &remote, &keys, &dst);

    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert!(mac.radio().transmitted.is_empty());
    assert_eq!(mac.radio().cad_calls, 1);
    assert_eq!(mac.tx_queue().len(), 1);

    mac.clock().advance_ms(1_000);
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(mac.radio().transmitted_cad.as_slice(), &[CadPolicy::Gate]);
    assert_eq!(mac.radio().cad_calls, 2);
}

/// Only a frame heard off the air just now earns an immediate reply: one
/// from a bearer, or one a device replays from its queue, is answered
/// after sensing.
#[test]
fn a_reply_to_a_frame_not_heard_just_now_senses_the_channel() {
    let cases = [
        (RxOrigin::Bearer(umsh_hal::BearerId::LAN), None),
        (
            RxOrigin::Air,
            Some(RxBuffered {
                age_s: 0,
                acked: false,
            }),
        ),
    ];
    for (origin, buffered) in cases {
        let (mut mac, remote, keys, dst) = mac_with_peer();
        mac.radio_mut().rx_origin = origin;
        mac.radio_mut().rx_buffered = buffered;
        receive_ack_requested(&mut mac, &remote, &keys, &dst);

        block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

        assert_eq!(
            mac.radio().transmitted_cad.as_slice(),
            &[CadPolicy::Gate],
            "{origin:?}"
        );
    }
}

/// A frame heard off the air whose radio cannot say when its reception
/// ended earns no immediate reply: no deadline can be read for it.
#[test]
fn a_reply_to_a_frame_with_no_reception_time_senses_the_channel() {
    let (mut mac, remote, keys, dst) = mac_with_peer();
    mac.radio_mut().rx_untimed = true;
    receive_ack_requested(&mut mac, &remote, &keys, &dst);

    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();

    assert_eq!(mac.radio().transmitted_cad.as_slice(), &[CadPolicy::Gate]);
}

/// A frame other than a MAC ack: a unicast.
fn long_reply() -> heapless::Vec<u8, 256> {
    build_received_unicast_frame(
        &DummyIdentity::new([0xAB; 32]),
        &PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
        &umsh_core::NodeHint([0x77, 0x66, 0x55]),
        &[0x5A; 120],
        false,
        None,
        None,
        None,
    )
}

fn mac_ack() -> heapless::Vec<u8, 256> {
    let mut buf = [0u8; 256];
    let frame = PacketBuilder::new(&mut buf)
        .mac_ack([0xA5; 8])
        .build()
        .unwrap();
    heapless::Vec::from_slice(frame).unwrap()
}

/// Queue `frame` as the reply to a reception whose deadline is `answering`,
/// and give it its one attempt.
fn reply(mac: &mut TestMac, frame: &[u8], answering: u64) {
    let entry = crate::QueuedTx::try_new(TxPriority::ImmediateAck, frame, None, None, 0).unwrap();
    mac.enqueue_immediate_reply(entry, Some(answering)).unwrap();
    block_on(mac.transmit_next(&mut |_, _| {})).unwrap();
}

/// A node sends at most one immediate reply other than a MAC ack per
/// `10 × T_frame`; past that, such a reply senses the channel. MAC acks
/// are not counted.
#[test]
fn a_long_immediate_reply_goes_once_per_ten_frames() {
    let mut mac = make_mac();
    mac.radio_mut().long_preamble = true;
    let long = long_reply();

    reply(&mut mac, &long, 500);
    reply(&mut mac, &long, 600);
    reply(&mut mac, &mac_ack(), 700);
    // 999 ms after the first.
    mac.clock().advance_ms(999);
    reply(&mut mac, &long, 800);
    mac.clock().advance_ms(1);
    reply(&mut mac, &long, 900);

    assert_eq!(
        mac.radio().transmitted_cad.as_slice(),
        &[
            CadPolicy::SkipUntil { deadline_ms: 500 },
            CadPolicy::Gate,
            CadPolicy::SkipUntil { deadline_ms: 700 },
            CadPolicy::Gate,
            CadPolicy::SkipUntil { deadline_ms: 900 },
        ]
    );
}

/// An immediate reply other than a MAC ack needs a 32-symbol preamble; a
/// radio that sends a shorter one senses the channel for it.
#[test]
fn a_long_immediate_reply_needs_a_long_preamble() {
    let mut mac = make_mac();
    reply(&mut mac, &long_reply(), 500);
    reply(&mut mac, &mac_ack(), 600);

    assert_eq!(
        mac.radio().transmitted_cad.as_slice(),
        &[CadPolicy::Gate, CadPolicy::SkipUntil { deadline_ms: 600 }]
    );
}

/// The slot holds one reply: a later one displaces it, and the reply it
/// displaced senses the channel.
#[test]
fn a_later_reply_takes_the_slot() {
    let mut mac = make_mac();
    let ack = mac_ack();
    for answering in [500, 600] {
        let entry =
            crate::QueuedTx::try_new(TxPriority::ImmediateAck, &ack, None, None, 0).unwrap();
        mac.enqueue_immediate_reply(entry, Some(answering)).unwrap();
    }
    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();

    assert_eq!(
        mac.radio().transmitted_cad.as_slice(),
        &[CadPolicy::Gate, CadPolicy::SkipUntil { deadline_ms: 600 }]
    );
}
