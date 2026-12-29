//! The acknowledgment quiet period (UEP-0012 § Acknowledgment Quiet
//! Period): after a frame that starts one is sent or heard, nothing goes out
//! until `D_ack` has passed or the acknowledgment arrives.

use super::*;
use umsh_hal::CadPolicy;

/// Queue `count` unicasts to a peer in direct range, each asking for an
/// acknowledgment, and give the queue one drain.
fn send_burst(count: usize) -> (TestMac, LocalIdentityId, std::vec::Vec<SendReceipt>) {
    let (mut mac, local_id, peer_key) = make_sender_mac();
    let options = SendOptions::default().with_ack_requested(true).no_flood();
    let receipts = (0..count)
        .map(|index| {
            mac.queue_unicast(local_id, &peer_key, &[index as u8], &options)
                .unwrap()
                .unwrap()
        })
        .collect();
    drain(&mut mac);
    (mac, local_id, receipts)
}

fn drain(mac: &mut TestMac) {
    block_on(mac.drain_tx_queue(&mut |_, _| {})).unwrap();
}

fn aired(mac: &TestMac) -> usize {
    mac.radio().transmitted.len()
}

/// Whether the coordinator has something to do now rather than wait.
fn wakes(mac: &mut TestMac) -> bool {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    mac.poll_wait_for_wake(&mut cx, &mut [0u8; 256]).is_ready()
}

/// Back-to-back sends to a direct peer go one per `D_ack` when no
/// acknowledgment is heard, each after sensing the channel, and the wait in
/// between sleeps until it ends.
#[test]
fn back_to_back_sends_leave_room_for_each_acknowledgment() {
    let (mut mac, _, _) = send_burst(3);
    for sent in 1..3 {
        assert_eq!(aired(&mac), sent);
        assert_eq!(
            mac.earliest_deadline_ms(),
            Some(mac.clock().now_ms() + D_ACK_MS)
        );
        mac.clock().advance_ms(D_ACK_MS - 1);
        assert!(!wakes(&mut mac));
        drain(&mut mac);
        assert_eq!(aired(&mac), sent, "held until D_ack has passed");

        mac.clock().advance_ms(1);
        assert!(wakes(&mut mac));
        drain(&mut mac);
    }
    assert_eq!(aired(&mac), 3);
    assert_eq!(
        mac.radio().transmitted_cad.as_slice(),
        &[CadPolicy::Gate; 3]
    );
}

/// The acknowledgment ends the wait, and the next send goes at once. One
/// for another packet does not.
#[test]
fn the_acknowledgment_ends_the_wait() {
    let (mut mac, local_id, receipts) = send_burst(2);
    let trailer = mac.ack_trailer_for_test(local_id, &receipts[0]);

    mac.radio_mut().queue_received_mac_ack([0xA5; 8]);
    assert!(block_on(mac.receive_one(|_, _| {})).is_ok());
    drain(&mut mac);
    assert_eq!(aired(&mac), 1);

    mac.radio_mut().queue_received_mac_ack(trailer);
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    drain(&mut mac);
    assert_eq!(aired(&mac), 2);
}

/// Everything queued waits, this node's own acknowledgments included: one
/// for a packet heard before the last frame aired is past its deadline, and
/// one for a packet heard after it keeps its turn until the wait is over.
#[test]
fn every_frame_waits() {
    let (mut mac, _, _) = send_burst(1);
    mac.radio_mut().radio_now_ms = 450;
    mac.tx_queue_mut()
        .enqueue(TxPriority::Forward, b"fwd", None, None)
        .unwrap();
    let mut buf = [0u8; 256];
    let ack = PacketBuilder::new(&mut buf)
        .mac_ack([0xA5; 8])
        .build()
        .unwrap();
    let entry = crate::QueuedTx::try_new(TxPriority::ImmediateAck, ack, None, None, 0).unwrap();
    mac.enqueue_immediate_reply(entry, Some(500)).unwrap();
    assert!(!wakes(&mut mac));
    drain(&mut mac);
    assert_eq!(aired(&mac), 1);

    mac.clock().advance_ms(D_ACK_MS);
    assert!(wakes(&mut mac));
    drain(&mut mac);
    assert_eq!(
        mac.radio().transmitted_cad.as_slice(),
        &[
            CadPolicy::Gate,
            CadPolicy::SkipUntil { deadline_ms: 500 },
            CadPolicy::Gate,
        ]
    );
}

/// A frame that asks for no acknowledgment holds nothing back.
#[test]
fn an_unacknowledged_send_holds_nothing_back() {
    let (mut mac, local_id, peer_key) = make_sender_mac();
    let options = SendOptions::default().no_flood();
    for payload in [b"one", b"two"] {
        mac.queue_unicast(local_id, &peer_key, payload, &options)
            .unwrap();
    }
    drain(&mut mac);
    assert_eq!(aired(&mac), 2);
}

/// With nothing waiting to be sent, the end of the wait is no reason to
/// wake. The resend's is the first.
#[test]
fn the_wait_alone_wakes_nothing() {
    let (mac, local_id, receipts) = send_burst(1);
    let state = mac
        .identity(local_id)
        .unwrap()
        .pending_ack(&receipts[0])
        .unwrap()
        .state;
    let crate::AckState::AwaitingConfirmation {
        confirm_deadline_ms,
    } = state
    else {
        panic!("{state:?}");
    };
    assert_eq!(mac.earliest_deadline_ms(), Some(confirm_deadline_ms));
}

/// A send that may flood more than one hop holds nothing back.
#[test]
fn a_general_flood_holds_nothing_back() {
    for (flood_hops, held) in [(1, true), (2, false), (15, false)] {
        let (mut mac, local_id, peer_key) = make_sender_mac();
        let options = SendOptions::default()
            .with_ack_requested(true)
            .with_flood_hops(flood_hops);
        mac.queue_unicast(local_id, &peer_key, b"first", &options)
            .unwrap();
        drain(&mut mac);
        assert_eq!(aired(&mac), 1);
        assert_eq!(waits(&mac), held, "{flood_hops} hops");
    }
}

/// A unicast between two other nodes, with `flood_hops` left and spent, and
/// `route` still to run.
fn passing_unicast(
    ack_requested: bool,
    flood_hops: Option<(u8, u8)>,
    route: Option<&[RepeaterHint]>,
) -> heapless::Vec<u8, 256> {
    build_received_unicast_frame(
        &DummyIdentity::new([0xAB; 32]),
        &PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
        &umsh_core::NodeHint([0x77, 0x66, 0x55]),
        b"for someone else",
        ack_requested,
        flood_hops,
        None,
        route,
    )
}

/// Whether `mac` is keeping the channel clear for an acknowledgment.
fn waits(mac: &TestMac) -> bool {
    mac.ack_quiet_until(mac.clock().now_ms()).is_some()
}

fn hear(mac: &mut TestMac, frame: &[u8]) {
    mac.radio_mut().queue_received_frame(frame);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
}

/// A node that hears a packet for another leaves the channel to its
/// acknowledgment.
#[test]
fn hearing_a_packet_leaves_room_for_its_acknowledgment() {
    let (mut mac, _, _) = make_sender_mac();
    let frame = passing_unicast(true, Some((1, 0)), None);
    hear(&mut mac, &frame);
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();
    assert!(!wakes(&mut mac));
    drain(&mut mac);
    assert_eq!(aired(&mac), 0);

    mac.clock().advance_ms(D_ACK_MS);
    drain(&mut mac);
    assert_eq!(aired(&mac), 1);

    // Or until the acknowledgment is heard.
    hear(&mut mac, &frame);
    assert!(waits(&mac));
    let header = PacketHeader::parse(&frame).unwrap();
    let mut trailer = [0u8; 8];
    trailer[..4].copy_from_slice(&frame[header.mic_range][..4]);
    mac.radio_mut().queue_received_mac_ack(trailer);
    let _ = block_on(mac.receive_one(|_, _| {})).unwrap();
    assert!(!waits(&mac));
}

/// A listener stays quiet for a packet whose acknowledgment may come now,
/// unless it is a general flood. Every copy of a flood says so alike,
/// however many of its hops are spent.
#[test]
fn only_a_packet_that_is_no_general_flood_is_waited_for() {
    let next_hop = [RepeaterHint([0x51, 0x52])];
    let cases = [
        (true, None, None, true),
        (true, Some((0, 0)), None, true),
        (true, Some((1, 0)), None, true),
        (true, Some((0, 1)), None, true),
        (true, Some((1, 1)), None, false),
        (true, Some((2, 0)), None, false),
        (true, Some((0, 2)), None, false),
        (true, Some((15, 0)), None, false),
        (true, Some((0, 15)), None, false),
        (true, Some((15, 15)), None, false),
        (true, Some((1, 0)), Some(&next_hop[..0]), true),
        (true, Some((1, 0)), Some(&next_hop[..]), false),
        (false, Some((1, 0)), None, false),
    ];
    for (ack_requested, flood_hops, route, waited) in cases {
        let (mut mac, _, _) = make_sender_mac();
        hear(&mut mac, &passing_unicast(ack_requested, flood_hops, route));
        assert_eq!(
            waits(&mac),
            waited,
            "ack {ack_requested}, {flood_hops:?} hops, route {route:?}"
        );
    }
}

/// Only what was on this antenna's air just now is waited for: a frame it
/// heard, or one another user of it sent.
#[test]
fn only_a_packet_just_on_the_air_is_waited_for() {
    let replayed = RxBuffered {
        age_s: 0,
        acked: false,
    };
    for (origin, buffered, waited) in [
        (RxOrigin::Air, None, true),
        (RxOrigin::LocalTx, None, true),
        (RxOrigin::Air, Some(replayed), false),
        (RxOrigin::LocalTx, Some(replayed), false),
        (RxOrigin::Backhaul, None, false),
        (RxOrigin::Bearer(umsh_hal::BearerId::LAN), None, false),
    ] {
        let (mut mac, _, _) = make_sender_mac();
        mac.radio_mut().rx_origin = origin;
        mac.radio_mut().rx_buffered = buffered;
        hear(&mut mac, &passing_unicast(true, None, None));
        assert_eq!(waits(&mac), waited, "{origin:?}, {buffered:?}");
    }
}

/// A node in Licensed-Only mode learns nothing from an encrypted packet,
/// and leaves room for its acknowledgment all the same.
#[test]
fn licensed_only_mode_waits_too() {
    let (mut mac, _, _) = make_sender_mac();
    mac.operating_policy_mut().amateur_radio_mode = AmateurRadioMode::LicensedOnly;
    hear(&mut mac, &passing_unicast(true, None, None));
    assert_eq!(mac.counters().rx_encrypted_discarded, 1);
    assert!(waits(&mac));
}

/// Hearing a packet that starts no quiet period does not end one, whether
/// the node reads the packet or, in Licensed-Only mode, discards it.
#[test]
fn another_packet_does_not_end_the_wait() {
    for mode in [AmateurRadioMode::Unlicensed, AmateurRadioMode::LicensedOnly] {
        let (mut mac, _, _) = make_sender_mac();
        mac.operating_policy_mut().amateur_radio_mode = mode;
        hear(&mut mac, &passing_unicast(true, None, None));
        hear(&mut mac, &passing_unicast(false, None, None));
        assert!(waits(&mac), "{mode:?}");
    }
}

/// An acknowledgment carried by a packet, as an Ack MIC option, ends the
/// wait as a MAC ack does.
#[test]
fn an_acknowledgment_riding_on_a_packet_ends_the_wait() {
    let (mut mac, local_id, receipts) = send_burst(1);
    assert!(waits(&mac));
    let trailer = mac.ack_trailer_for_test(local_id, &receipts[0]);
    let dst = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    mac.radio_mut().queue_received_reply_acking(
        &DummyIdentity::new([0xAB; 32]),
        &PairwiseKeys {
            k_enc: [1; 32],
            k_mic: [2; 32],
        },
        &dst,
        trailer[..4].try_into().unwrap(),
    );
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert!(!waits(&mac));
}

/// With the listen window for a forwarding confirmation still open, the end
/// of the quiet period frees nothing, and is no reason to wake.
#[test]
fn the_wait_wakes_nothing_a_listen_window_still_holds() {
    let (mut mac, local_id, peer_key) = make_sender_mac();
    let options = SendOptions::default()
        .with_ack_requested(true)
        .with_flood_hops(1);
    mac.queue_unicast(local_id, &peer_key, b"first", &options)
        .unwrap();
    drain(&mut mac);
    mac.tx_queue_mut()
        .enqueue(TxPriority::Application, b"app", None, None)
        .unwrap();
    let quiet_until_ms = mac.ack_quiet_until(mac.clock().now_ms()).unwrap();
    assert!(mac.earliest_deadline_ms().unwrap() > quiet_until_ms);
    mac.clock().advance_ms(D_ACK_MS);
    assert!(!wakes(&mut mac));
    drain(&mut mac);
    assert_eq!(aired(&mac), 1, "the listen window is still open");
}

/// A node a peer sends to, with a frame of its own waiting to go.
struct Destination {
    mac: TestMac,
    remote: DummyIdentity,
    keys: PairwiseKeys,
    hint: umsh_core::NodeHint,
}

impl Destination {
    fn new() -> Self {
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
        let slot = mac.identity_mut(local_id).unwrap();
        slot.load_persisted_counter(1 << 16);
        slot.set_frame_counter((1 << 16) - 64);
        let hint = slot.identity().public_key().hint();
        mac.radio_mut().rx_end_ms = 1_000;
        mac.radio_mut().radio_now_ms = 1_001;
        mac.tx_queue_mut()
            .enqueue(TxPriority::Application, b"app", None, None)
            .unwrap();
        Self {
            mac,
            remote,
            keys,
            hint,
        }
    }

    fn hear(&mut self, payload: &[u8], flood_hops: Option<(u8, u8)>) {
        let frame = build_received_unicast_frame(
            &self.remote,
            &self.keys,
            &self.hint,
            payload,
            true,
            flood_hops,
            None,
            None,
        );
        hear(&mut self.mac, &frame);
    }

    /// The type of each frame sent.
    fn sent(&self) -> std::vec::Vec<PacketType> {
        self.mac
            .radio()
            .transmitted
            .iter()
            .filter_map(|frame| PacketHeader::parse(frame).ok())
            .map(|header| header.packet_type())
            .collect()
    }
}

/// The destination acknowledges without sensing the channel, whether or not
/// the packet keeps everyone else quiet. Its other frames wait only for the
/// acknowledgment to go.
#[test]
fn the_destination_acknowledges_at_once() {
    for flood_hops in [None, Some((1, 0)), Some((0, 1)), Some((5, 0)), Some((2, 3))] {
        let mut node = Destination::new();
        node.hear(b"hello", flood_hops);
        drain(&mut node.mac);
        assert_eq!(node.sent(), [PacketType::MacAck], "{flood_hops:?}");
        assert_eq!(
            node.mac.radio().transmitted_cad.as_slice(),
            &[CadPolicy::SkipUntil { deadline_ms: 1_018 }, CadPolicy::Gate],
            "{flood_hops:?}"
        );
        assert!(!waits(&node.mac));
    }
}

/// A packet heard during this node's own quiet period is acknowledged when
/// that one ends, however long the packet's own has left.
#[test]
fn an_acknowledgment_held_by_an_earlier_period_goes_when_it_ends() {
    let mut node = Destination::new();
    node.mac
        .tx_queue_mut()
        .enqueue(
            TxPriority::Application,
            &passing_unicast(true, None, None),
            None,
            None,
        )
        .unwrap();
    drain(&mut node.mac);
    assert_eq!(aired(&node.mac), 2);

    let left_ms = D_ACK_MS / 2;
    node.mac.clock().advance_ms(D_ACK_MS - left_ms);
    node.hear(b"hello", None);
    let now_ms = node.mac.clock().now_ms();
    assert!(!wakes(&mut node.mac));
    assert_eq!(node.mac.earliest_deadline_ms(), Some(now_ms + left_ms));

    node.mac.clock().advance_ms(left_ms);
    assert!(wakes(&mut node.mac));
    drain(&mut node.mac);
    assert_eq!(aired(&node.mac), 3);
    assert_eq!(node.sent().last(), Some(&PacketType::MacAck));
}

/// A Route Report that answers the packet is its acknowledgment too.
#[test]
fn the_destination_reports_at_once() {
    let mut node = Destination::new();
    node.hear(&[PayloadType::MacCommand as u8, 0x0E], None);
    assert!(waits(&node.mac));
    block_on(node.mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(node.sent(), [PacketType::Unicast]);
    assert!(!waits(&node.mac));
}

/// An acknowledgment put back by a busy channel goes ahead of everything
/// else, and a second copy of the packet, which draws no second one, does
/// not hold it up.
#[test]
fn a_second_copy_does_not_hold_up_the_acknowledgment() {
    let mut node = Destination::new();
    node.mac.radio_mut().radio_now_ms = 1_018;
    node.mac.radio_mut().cad_responses.push_back(true).unwrap();
    node.hear(b"hello", Some((1, 0)));
    drain(&mut node.mac);
    assert_eq!(aired(&node.mac), 0);

    node.mac.clock().advance_ms(D_ACK_MS);
    node.hear(b"hello", Some((0, 1)));
    assert!(waits(&node.mac));
    assert!(wakes(&mut node.mac));
    block_on(node.mac.transmit_next(&mut |_, _| {})).unwrap();
    assert_eq!(node.sent(), [PacketType::MacAck]);
    assert!(!waits(&node.mac));
}

/// A send the channel was too busy for is followed by whatever held the
/// channel, not by the next send: the frame that held it may start a quiet
/// period.
#[test]
fn what_held_the_channel_is_heard_before_the_next_send() {
    let (mut mac, _, _) = make_sender_mac();
    for payload in [b"one", b"two"] {
        mac.tx_queue_mut()
            .enqueue(TxPriority::Application, payload, None, None)
            .unwrap();
    }
    let radio = mac.radio_mut();
    radio.cad_responses.push_back(true).unwrap();
    // The frame that starts the period is behind another.
    radio.queue_received_frame(&passing_unicast(false, None, None));
    radio.queue_received_frame(&passing_unicast(true, None, None));

    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    {
        let mut cycle = core::pin::pin!(mac.next_event(|_, _| {}));
        assert!(cycle.as_mut().poll(&mut cx).is_pending());
    }
    assert_eq!(mac.radio().cad_calls, 1);
    assert!(waits(&mac));

    mac.clock().advance_ms(D_ACK_MS);
    assert!(wakes(&mut mac));
    drain(&mut mac);
    assert!(aired(&mac) > 0);
}

/// A packet handed over only after this node has sent again was heard
/// before that send, so its acknowledgment is late already and waits for
/// the send's.
#[test]
fn a_packet_handed_over_late_does_not_cut_the_wait_short() {
    let mut node = Destination::new();
    node.mac
        .tx_queue_mut()
        .enqueue(
            TxPriority::Application,
            &passing_unicast(true, None, None),
            None,
            None,
        )
        .unwrap();
    drain(&mut node.mac);
    assert_eq!(node.sent(), [PacketType::UnicastAckReq]);
    node.hear(b"hello", None);
    drain(&mut node.mac);
    assert_eq!(node.sent(), [PacketType::UnicastAckReq]);

    node.mac.clock().advance_ms(D_ACK_MS);
    drain(&mut node.mac);
    assert_eq!(node.sent(), [PacketType::UnicastAckReq, PacketType::MacAck]);
}
