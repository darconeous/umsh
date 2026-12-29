//! Retransmitting a direct packet (UEP-0016 § Retransmitting a Direct
//! Packet): a send that solicits no forwarding goes out once more when its
//! acknowledgment does not arrive, before its route is given up on.

use super::*;

const T_FRAME_MS: u64 = 100;
/// `2.95 × T_frame`: the confirmation timeout, and how long a destination
/// waits before it acknowledges the same packet again.
const CONFIRM_MS: u64 = 295;
const ACK_TIMEOUT_MS: u64 = 10 * T_FRAME_MS;
const GROUP_KEY: GroupKey = GroupKey([0x5A; 32]);

/// A node with one keyed peer, and what its MAC reported.
struct Node {
    mac: TestMac,
    id: LocalIdentityId,
    key: PublicKey,
    delivered: usize,
    acked: usize,
    timed_out: usize,
    abandoned: usize,
}

impl Node {
    fn new(seed: u8) -> Self {
        let mut mac = make_mac();
        let id = mac.add_identity(DummyIdentity::new([seed; 32])).unwrap();
        mac.add_group(GROUP_KEY).unwrap();
        let key = *mac.identity(id).unwrap().identity().public_key();
        Self {
            mac,
            id,
            key,
            delivered: 0,
            acked: 0,
            timed_out: 0,
            abandoned: 0,
        }
    }

    fn run(
        &mut self,
        op: impl FnOnce(&mut TestMac, &mut dyn FnMut(LocalIdentityId, MacEventRef<'_>)),
    ) {
        let (mut delivered, mut acked, mut timed_out, mut abandoned) = (0, 0, 0, 0);
        op(&mut self.mac, &mut |_, event| match event {
            MacEventRef::Received(_) => delivered += 1,
            MacEventRef::AckReceived { .. } => acked += 1,
            MacEventRef::AckTimeout { .. } => timed_out += 1,
            MacEventRef::TxAbandoned { .. } => abandoned += 1,
            _ => {}
        });
        self.delivered += delivered;
        self.acked += acked;
        self.timed_out += timed_out;
        self.abandoned += abandoned;
    }

    /// Serve the timers and the transmit queue, and return what aired.
    fn turn(&mut self) -> std::vec::Vec<std::vec::Vec<u8>> {
        self.run(|mac, on_event| {
            mac.service_pending_ack_timeouts(&mut *on_event);
            block_on(mac.drain_tx_queue(&mut |id, event| on_event(id, event))).unwrap();
        });
        self.mac.radio_mut().transmitted_cad.clear();
        self.mac.radio_mut().transmitted_power.clear();
        core::mem::take(&mut self.mac.radio_mut().transmitted)
            .iter()
            .map(|frame| frame.to_vec())
            .collect()
    }

    /// Take turns a millisecond apart for `ms`, and return what aired and
    /// when, counted from now.
    fn run_for(&mut self, ms: u64) -> std::vec::Vec<(u64, std::vec::Vec<u8>)> {
        let mut aired = std::vec::Vec::new();
        for elapsed_ms in 1..=ms {
            self.mac.clock().advance_ms(1);
            aired.extend(self.turn().into_iter().map(|frame| (elapsed_ms, frame)));
        }
        aired
    }

    fn hear(&mut self, frame: &[u8]) {
        self.mac.radio_mut().queue_received_frame(frame);
        self.run(|mac, on_event| {
            block_on(mac.receive_one(on_event)).unwrap();
        });
    }

    fn pending(&self, receipt: SendReceipt) -> &PendingAck<MAX_RESEND_FRAME_LEN> {
        self.mac
            .identity(self.id)
            .unwrap()
            .pending_ack(&receipt)
            .expect("a send still awaiting its ack")
    }
}

/// Two nodes that hold each other's keys and have each heard the other
/// directly at close range, so each sends to the other with no flood margin.
fn neighbors() -> (Node, Node) {
    let (mut sender, mut receiver) = (Node::new(0x10), Node::new(0xAB));
    let keys = PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    };
    let (sender_key, receiver_key) = (sender.key, receiver.key);
    for (node, peer) in [(&mut sender, receiver_key), (&mut receiver, sender_key)] {
        let peer_id = node.mac.add_peer(peer).unwrap();
        node.mac
            .install_pairwise_keys(node.id, peer_id, keys.clone())
            .unwrap();
    }
    let options = SendOptions::default().no_flood();
    let greet = |from: &mut Node, to: &mut Node| {
        from.mac
            .queue_unicast(from.id, &to.key, b"hello", &options)
            .unwrap();
        for frame in from.turn() {
            to.hear(&frame);
        }
        assert_eq!(core::mem::take(&mut to.delivered), 1);
    };
    greet(&mut sender, &mut receiver);
    greet(&mut receiver, &mut sender);
    (sender, receiver)
}

/// Send an ack-requested unicast that may flood on recovery, and return the
/// frame that aired: a direct one.
fn send(sender: &mut Node, to: &Node) -> (SendReceipt, std::vec::Vec<u8>) {
    let options = SendOptions::default()
        .with_ack_requested(true)
        .with_flood_hops(5);
    let receipt = sender
        .mac
        .queue_unicast(sender.id, &to.key, b"message", &options)
        .unwrap()
        .unwrap();
    let mut aired = sender.turn();
    assert_eq!(aired.len(), 1);
    let frame = aired.remove(0);
    assert_eq!(PacketHeader::parse(&frame).unwrap().flood_hops, None);
    (receipt, frame)
}

fn is_route_retry(frame: &[u8]) -> bool {
    let header = PacketHeader::parse(frame).unwrap();
    ParsedOptions::extract(frame, header.options_range)
        .unwrap()
        .route_retry()
}

/// With no acknowledgment, the frame goes out once more, byte for byte, and
/// no more than once. The send still fails when it always did.
#[test]
fn an_unanswered_direct_send_goes_out_twice_and_fails_on_time() {
    let options = SendOptions::default().with_ack_requested(true).no_flood();
    for group in [false, true] {
        let (mut sender, receiver) = neighbors();
        let (id, to) = (sender.id, receiver.key);
        let queued = if group {
            sender
                .mac
                .queue_group_unicast(id, &to, &GROUP_KEY, b"message", &options)
        } else {
            sender.mac.queue_unicast(id, &to, b"message", &options)
        };
        assert!(queued.unwrap().is_some());
        let first = sender.turn();
        assert_eq!(first.len(), 1);

        let later = sender.run_for(ACK_TIMEOUT_MS - 1);
        assert_eq!(later.len(), 1, "group: {group}");
        assert_eq!(later[0].1, first[0], "byte for byte");
        assert_eq!(sender.timed_out, 0);
        assert!(sender.run_for(1).is_empty());
        assert_eq!(sender.timed_out, 1);
        assert!(sender.run_for(ACK_TIMEOUT_MS).is_empty());
    }
}

/// The resend waits out the destination's re-acknowledgment holdoff, then a
/// random delay that spreads over two frame times.
#[test]
fn the_resend_is_spread_over_two_frame_times() {
    let (mut sender, receiver) = neighbors();
    let mut delays = std::vec::Vec::new();
    for _ in 0..60 {
        let (receipt, _) = send(&mut sender, &receiver);
        let ack = sender.mac.ack_trailer_for_test(sender.id, &receipt);
        let resent = sender.run_for(CONFIRM_MS + 2 * T_FRAME_MS);
        assert_eq!(resent.len(), 1);
        delays.push(resent[0].0 - CONFIRM_MS);
        sender.mac.radio_mut().queue_received_mac_ack(ack);
        sender.run(|mac, on_event| {
            assert!(block_on(mac.receive_one(on_event)).unwrap());
        });
        block_on(sender.mac.service_counter_persistence()).unwrap();
    }
    assert_eq!(sender.acked, 60);
    assert!(
        delays.iter().any(|&delay| delay < T_FRAME_MS / 2),
        "{delays:?}"
    );
    assert!(
        delays.iter().any(|&delay| delay > 3 * T_FRAME_MS / 2),
        "{delays:?}"
    );
}

/// An acknowledgment ends it, whether it arrives before the resend is
/// queued or while the resend waits out its delay.
#[test]
fn an_acknowledgment_withdraws_the_resend() {
    for wait_ms in [10, CONFIRM_MS] {
        let (mut sender, mut receiver) = neighbors();
        let (_, frame) = send(&mut sender, &receiver);
        receiver.hear(&frame);
        let ack = receiver.turn().remove(0);

        assert!(sender.run_for(wait_ms).is_empty());
        assert_eq!(
            sender.mac.tx_queue().is_empty(),
            wait_ms < CONFIRM_MS,
            "the resend is queued once the wait is over"
        );
        sender.hear(&ack);
        assert_eq!(sender.acked, 1);
        assert!(sender.mac.tx_queue().is_empty());
        assert!(sender.run_for(2 * ACK_TIMEOUT_MS).is_empty());
        assert_eq!(sender.timed_out, 0);
    }
}

/// A resend rescues the send whichever way the loss went, without a Route
/// Retry. When the acknowledgment was lost, the destination takes the copy
/// for a duplicate: it acknowledges again, allowing one flood hop, and
/// delivers nothing twice.
#[test]
fn one_resend_recovers_a_lost_packet_or_a_lost_ack() {
    for packet_lost in [true, false] {
        let (mut sender, mut receiver) = neighbors();
        let (_, first) = send(&mut sender, &receiver);
        if !packet_lost {
            receiver.hear(&first);
            assert_eq!(receiver.turn().len(), 1, "the ack nobody hears");
        }

        let resent = sender.run_for(CONFIRM_MS + 2 * T_FRAME_MS);
        assert_eq!(resent.len(), 1);
        receiver.mac.clock().advance_ms(resent[0].0);
        receiver.hear(&resent[0].1);
        let ack = receiver.turn().remove(0);
        let header = PacketHeader::parse(&ack).unwrap();
        assert_eq!(header.fcf.packet_type(), PacketType::MacAck);
        assert_eq!(
            header.flood_hops,
            (!packet_lost).then(|| FloodHops::new(1, 0).unwrap())
        );
        sender.hear(&ack);
        assert_eq!((sender.acked, receiver.delivered), (1, 1));
        assert!(sender.run_for(2 * ACK_TIMEOUT_MS).is_empty());
    }
}

/// The earliest the sender may resend is the earliest the destination
/// acknowledges the packet again.
#[test]
fn a_destination_reacknowledges_from_the_confirmation_timeout_on() {
    for (after_ms, acks) in [(CONFIRM_MS - 1, 0), (CONFIRM_MS, 1)] {
        let (mut sender, mut receiver) = neighbors();
        let (_, frame) = send(&mut sender, &receiver);
        receiver.hear(&frame);
        assert_eq!(receiver.turn().len(), 1);
        receiver.mac.clock().advance_ms(after_ms);
        receiver.hear(&frame);
        assert_eq!(receiver.turn().len(), acks, "after {after_ms} ms");
        assert_eq!(receiver.delivered, 1);
    }
}

/// Neither the send nor its resend holds this node's other traffic back
/// past the acknowledgment quiet period: there is no repeat to listen for.
#[test]
fn a_direct_send_holds_other_traffic_only_for_the_ack() {
    let (mut sender, receiver) = neighbors();
    let options = SendOptions::default().no_flood();
    let (id, to) = (sender.id, receiver.key);
    let (_, first) = send(&mut sender, &receiver);
    for resent in [false, true] {
        if resent {
            while sender.run_for(1).is_empty() {}
        }
        sender
            .mac
            .queue_unicast(id, &to, b"other", &options)
            .unwrap();
        let aired = sender.run_for(D_ACK_MS);
        assert_eq!(aired.len(), 1, "resent: {resent}");
        assert_eq!(aired[0].0, D_ACK_MS);
        assert_ne!(aired[0].1, first);
    }
}

/// A resend that never finds the channel clear is dropped without a word,
/// and costs the send nothing: it waits for its acknowledgment as long as
/// it would have.
#[test]
fn a_resend_the_channel_never_admits_leaves_the_send_waiting() {
    let (mut sender, receiver) = neighbors();
    let (receipt, _) = send(&mut sender, &receiver);
    let deadline_ms = sender.pending(receipt).ack_deadline_ms;
    for _ in 0..crate::MAX_CAD_ATTEMPTS {
        sender
            .mac
            .radio_mut()
            .cad_responses
            .push_back(true)
            .unwrap();
    }
    let cad_before = sender.mac.radio().cad_calls;
    for _ in 1..ACK_TIMEOUT_MS {
        sender.mac.clock().advance_ms(1);
        // What held the channel is listened for before the next attempt.
        assert!(!block_on(sender.mac.receive_one(|_, _| {})).unwrap());
        assert!(sender.turn().is_empty());
    }
    assert_eq!(
        sender.mac.radio().cad_calls - cad_before,
        crate::MAX_CAD_ATTEMPTS as u32
    );
    assert!(sender.mac.tx_queue().is_empty());
    assert_eq!((sender.timed_out, sender.abandoned), (0, 0));
    assert_eq!(sender.pending(receipt).ack_deadline_ms, deadline_ms);

    let ack = sender.mac.ack_trailer_for_test(sender.id, &receipt);
    sender.mac.radio_mut().queue_received_mac_ack(ack);
    sender.run(|mac, on_event| {
        block_on(mac.receive_one(on_event)).unwrap();
    });
    assert_eq!(sender.acked, 1);
}

/// A transmit queue with no room puts the resend off; it is not spent.
#[test]
fn a_full_queue_defers_the_resend() {
    let (mut sender, receiver) = neighbors();
    let (_, first) = send(&mut sender, &receiver);
    while sender
        .mac
        .tx_queue_mut()
        .enqueue_with_state(TxPriority::Application, &[0xF0], None, None, u64::MAX, 0, 0)
        .is_ok()
    {}
    assert!(sender.run_for(CONFIRM_MS).is_empty());
    assert_eq!(sender.mac.counters().retry_enqueue_deferred, 1);

    sender
        .mac
        .tx_queue_mut()
        .remove_all_matching(|entry| entry.receipt.is_none());
    let aired = sender.run_for(ACK_TIMEOUT_MS - CONFIRM_MS - 1);
    assert_eq!(aired.len(), 1);
    assert_eq!(aired[0].1, first);
}

/// Nobody was asked to carry a direct frame onward, so a copy heard back
/// says nothing about the destination.
#[test]
fn a_copy_heard_back_does_not_stand_in_for_the_ack() {
    let (mut sender, receiver) = neighbors();
    let (receipt, first) = send(&mut sender, &receiver);
    sender.hear(&first);
    assert!(matches!(
        sender.pending(receipt).state,
        AckState::AwaitingConfirmation { .. }
    ));
    let resent = sender.run_for(CONFIRM_MS + 2 * T_FRAME_MS);
    assert_eq!(resent.len(), 1);
}

/// The route is given up on only when the whole attempt has failed, and the
/// Route Retry that follows is forwarded, so it climbs the whole ladder.
#[test]
fn the_route_retry_comes_after_the_resend_with_a_ladder_of_its_own() {
    let (mut sender, receiver) = neighbors();
    let route = |sender: &Node| {
        let (_, info) = sender
            .mac
            .peer_registry()
            .lookup_by_key(&receiver.key)
            .unwrap();
        info.route.clone()
    };
    let (_, first) = send(&mut sender, &receiver);
    assert_eq!(route(&sender), Some(CachedRoute::Direct));

    let resent = sender.run_for(ACK_TIMEOUT_MS - 1);
    assert_eq!(resent.len(), 1);
    assert_eq!(resent[0].1, first);
    assert_eq!(
        route(&sender),
        Some(CachedRoute::Direct),
        "the resend is part of the attempt"
    );

    let retries = sender.run_for(60 * T_FRAME_MS);
    assert_eq!(retries.len(), 1 + usize::from(crate::MAX_FORWARD_RETRIES));
    assert!(retries.iter().all(|(_, frame)| is_route_retry(frame)));
    assert_eq!(route(&sender), None);
    assert_eq!(sender.timed_out, 1);
}
