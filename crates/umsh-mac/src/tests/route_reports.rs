//! Route Reports (UEP-0016 § Route Reports): a Route Report Request
//! answered by a report in place of its MAC ack, and what the requester
//! learns from one.

use super::*;
use umsh_core::route_report::RouteReport;

const REQUEST: [u8; 2] = [PayloadType::MacCommand as u8, 0x0E];

const PEER_SEED: [u8; 32] = [0xAB; 32];

const R1: RepeaterHint = RepeaterHint([0x01, 0x02]);
const R9: RepeaterHint = RepeaterHint([0x09, 0x09]);

fn keys() -> PairwiseKeys {
    PairwiseKeys {
        k_enc: [1; 32],
        k_mic: [2; 32],
    }
}

struct Node {
    mac: TestMac,
    local_id: LocalIdentityId,
    remote: DummyIdentity,
    #[cfg_attr(not(feature = "route-report-requester"), allow(dead_code))]
    peer_id: PeerId,
    /// The hint the MAC's identity is addressed by.
    dst: umsh_core::NodeHint,
}

/// A MAC holding pairwise keys for one peer.
fn node() -> Node {
    let mut mac = make_mac();
    let local_id = mac.add_identity(DummyIdentity::new([0x10; 32])).unwrap();
    let remote = DummyIdentity::new(PEER_SEED);
    let peer_id = mac.add_peer(*remote.public_key()).unwrap();
    mac.install_pairwise_keys(local_id, peer_id, keys())
        .unwrap();
    let dst = mac
        .identity(local_id)
        .unwrap()
        .identity()
        .public_key()
        .hint();
    Node {
        mac,
        local_id,
        remote,
        peer_id,
        dst,
    }
}

/// Commit a counter reservation ahead of the identity's live counter, as
/// one that has been sending holds.
fn reserve_counters(node: &mut Node) {
    let slot = node.mac.identity_mut(node.local_id).unwrap();
    slot.load_persisted_counter(1 << 16);
    slot.set_frame_counter((1 << 16) - 64);
}

/// Hear a Route Report Request from the peer at `counter`, flooded one hop
/// through `R1`.
fn hear_request(node: &mut Node, counter: u32) {
    node.mac.radio_mut().queue_received_unicast_with_route(
        &node.remote,
        &keys(),
        &node.dst,
        &REQUEST,
        true,
        counter,
        Some((2, 1)),
        Some(&[R1]),
        None,
    );
    assert!(block_on(node.mac.receive_one(|_, _| {})).unwrap());
}

/// The one frame queued in answer, taken off the queue.
fn answer(node: &mut Node) -> std::vec::Vec<u8> {
    assert_eq!(node.mac.tx_queue().len(), 1, "one answer, never two");
    let queued = node.mac.tx_queue_mut().pop_next().unwrap();
    assert_eq!(queued.priority, TxPriority::ImmediateAck);
    queued.frame.as_slice().to_vec()
}

/// A report frame opened under `keys`: its Ack MIC and its payload.
fn open_report(
    frame: &[u8],
    keys: &PairwiseKeys,
    address: Option<&umsh_core::AddressBlock>,
) -> ([u8; 4], std::vec::Vec<u8>) {
    let mut frame = frame.to_vec();
    let header = PacketHeader::parse(&frame).unwrap();
    assert!(!header.ack_requested(), "a report asks for no ack");
    let ack_mic = {
        let options = ParsedOptions::extract(&frame, header.options_range.clone()).unwrap();
        assert!(options.route_retry_count == 0);
        umsh_core::iter_options(&frame, header.options_range.clone())
            .filter_map(Result::ok)
            .find_map(|(number, value)| {
                (OptionNumber::from(number) == OptionNumber::AckMic)
                    .then(|| <[u8; 4]>::try_from(value).unwrap())
            })
            .expect("an Ack MIC option")
    };
    let body = CryptoEngine::new(DummyAes, DummySha)
        .open_packet(&mut frame, &header, keys, address)
        .unwrap();
    (ack_mic, frame[body].to_vec())
}

/// The Ack MIC half of the trailer a MAC ack to the same request carries.
fn mac_ack_mic(frame: &[u8]) -> [u8; 4] {
    let header = PacketHeader::parse(frame).unwrap();
    assert_eq!(header.packet_type(), PacketType::MacAck);
    frame[header.mic_range.clone()][..4].try_into().unwrap()
}

#[test]
fn a_request_is_answered_by_a_report_in_place_of_its_ack() {
    let mut node = node();
    reserve_counters(&mut node);
    hear_request(&mut node, 20);
    let report = answer(&mut node);
    assert_eq!(
        PacketHeader::parse(&report).unwrap().packet_type(),
        PacketType::Unicast
    );
    let (ack_mic, payload) = open_report(&report, &keys(), None);

    // The same request, answered by a bare ack: the report names it the
    // same way.
    let mut bare = self::node();
    hear_request(&mut bare, 20);
    assert_eq!(ack_mic, mac_ack_mic(&answer(&mut bare)));

    assert_eq!(payload[0], PayloadType::MacCommand as u8);
    let parsed = RouteReport::parse(&payload[1..]).expect("a well-formed report");
    assert!(parsed.accepted());
    assert_eq!(parsed.fhops().map(FloodHops::accumulated), Some(1));
    let hints: std::vec::Vec<_> = parsed
        .trace()
        .unwrap()
        .entries()
        .map(|entry| entry.hint)
        .collect();
    assert_eq!(hints, [R1], "the copy's trace, echoed");
    assert_eq!(node.mac.counters().route_reports_sent, 1);
    assert_eq!(node.mac.counters().route_report_fallbacks, 0);
}

/// A responder whose counter no committed reservation covers answers with
/// a bare ack, and asks for the reservation the next request will need.
#[test]
fn without_a_reserved_counter_a_request_gets_a_bare_ack() {
    let mut node = node();
    let counter = node.mac.identity(node.local_id).unwrap().frame_counter();
    hear_request(&mut node, 20);
    mac_ack_mic(&answer(&mut node));
    assert_eq!(node.mac.counters().route_reports_sent, 0);
    assert_eq!(node.mac.counters().route_report_fallbacks, 1);
    let slot = node.mac.identity(node.local_id).unwrap();
    assert_eq!(slot.frame_counter(), counter, "no counter spent");
    assert!(slot.pending_persist_target().is_some());
}

/// Anything other than a Request gets its MAC ack as ever.
#[test]
fn other_payloads_draw_a_mac_ack() {
    let mut node = node();
    reserve_counters(&mut node);
    node.mac
        .radio_mut()
        .queue_received_unicast(&node.remote, &keys(), &node.dst, b"hello", true);
    assert!(block_on(node.mac.receive_one(|_, _| {})).unwrap());
    mac_ack_mic(&answer(&mut node));
    assert_eq!(node.mac.counters().route_report_fallbacks, 0);
}

/// A contact-exchange session key answers a Request, like any MAC
/// command, with the bare ack alone.
#[cfg(feature = "software-crypto")]
#[test]
fn a_session_key_answers_a_request_with_a_bare_ack() {
    let (mut mac, _, remote, keys, dst) = meet_session_peer();
    mac.radio_mut()
        .queue_received_unicast_with_counter(&remote, &keys, &dst, &REQUEST, true, 10_001);
    assert!(block_on(mac.receive_one(|_, _| {})).unwrap());
    assert_eq!(mac.tx_queue().len(), 1);
    let queued = mac.tx_queue_mut().pop_next().unwrap();
    mac_ack_mic(queued.frame.as_slice());
    assert_eq!(mac.counters().route_report_fallbacks, 0);
    assert_eq!(mac.counters().rx_session_refused, 1);
}

/// A copy still owed to a later hop of its source route is not this
/// node's to answer at all.
#[test]
fn a_request_with_hops_left_on_its_source_route_draws_no_report() {
    let mut node = node();
    reserve_counters(&mut node);
    node.mac.radio_mut().queue_received_unicast_with_route(
        &node.remote,
        &keys(),
        &node.dst,
        &REQUEST,
        true,
        20,
        None,
        None,
        Some(&[R9]),
    );
    let _ = block_on(node.mac.receive_one(|_, _| {})).unwrap();
    assert!(node.mac.tx_queue().iter().all(|entry| {
        PacketHeader::parse(entry.frame.as_slice())
            .unwrap()
            .packet_type()
            != PacketType::Unicast
    }));
    assert_eq!(node.mac.counters().route_reports_sent, 0);
}

/// Duplicates each describe their own copy, but at most one report about
/// a duplicate goes per `10 × T_frame`; the rest get a MAC ack.
#[test]
fn duplicate_reports_are_paced() {
    let mut node = node();
    reserve_counters(&mut node);
    hear_request(&mut node, 20);
    answer(&mut node);

    // Whether the answer to the next duplicate is a report. Each comes
    // once the re-ack holdoff, about 3 × T_frame here, has passed.
    let reported = |node: &mut Node| {
        node.mac.clock().advance_ms(300);
        hear_request(node, 20);
        let frame = answer(node);
        match PacketHeader::parse(&frame).unwrap().packet_type() {
            PacketType::Unicast => {
                let (_, payload) = open_report(&frame, &keys(), None);
                let parsed = RouteReport::parse(&payload[1..]).unwrap();
                assert!(!parsed.accepted(), "a duplicate is not the accepted copy");
                true
            }
            PacketType::MacAck => false,
            other => panic!("unexpected {other:?}"),
        }
    };
    assert!(reported(&mut node));
    assert!(!reported(&mut node), "the pace holds");

    let t_frame = u64::from(node.mac.radio().t_frame_ms());
    node.mac.clock().advance_ms(10 * t_frame);
    assert!(reported(&mut node), "past the interval, another report");
}

/// A group unicast's report is a group unicast, sealed under the group
/// the request came through.
#[test]
fn a_group_unicast_request_is_answered_through_its_group() {
    let mut node = node();
    reserve_counters(&mut node);
    let group_key = GroupKey([0x5A; 32]);
    node.mac.add_group(group_key).unwrap();
    let engine = CryptoEngine::new(DummyAes, DummySha);
    let group = engine.derive_group_keys(&group_key);
    node.mac.radio_mut().queue_received_group_unicast(
        &node.remote,
        &keys(),
        &group,
        &node.dst,
        &REQUEST,
        true,
    );
    assert!(block_on(node.mac.receive_one(|_, _| {})).unwrap());
    let frame = answer(&mut node);
    let header = PacketHeader::parse(&frame).unwrap();
    assert_eq!(header.packet_type(), PacketType::GroupUnicast);
    assert_eq!(header.group, Some(group.group_hint));
    assert_eq!(node.mac.counters().route_reports_sent, 1);
}

/// The requester: what a node that asks for reports learns from them.
#[cfg(feature = "route-report-requester")]
mod requester {
    use super::*;

    /// The accepted-copy vector of UEP-0016 Appendix A § Route Reports, its
    /// command on: the forward route is `C0 50`, `20 12`, `F8 0C`.
    const ACCEPTED: [u8; 21] = [
        0x0F, 0x61, 0x19, 0x03, 0x03, 0x7C, 0xF8, 0x0C, 0x65, 0xEF, 0x20, 0x12, 0x00, 0x00, 0xC0,
        0x50, 0x5A, 0x1E, 0x42, 0x78, 0x53,
    ];

    const PATH: [RepeaterHint; 3] = [
        RepeaterHint([0xC0, 0x50]),
        RepeaterHint([0x20, 0x12]),
        RepeaterHint([0xF8, 0x0C]),
    ];

    /// The accepted-copy vector with its `A` flag cleared: a duplicate.
    fn duplicate_vector() -> [u8; 21] {
        let mut report = ACCEPTED;
        report[4] = 0x01;
        report
    }

    /// `report`, one of the vectors above, describing a copy that carried
    /// Route Retry `count`: the option goes in ahead of the echoed trace.
    fn echoing_retry(report: [u8; 21], count: u8) -> std::vec::Vec<u8> {
        if count == 0 {
            return report.to_vec();
        }
        let mut out = report[..5].to_vec();
        // Option 6 from 0, then the trace's delta from 6 is 1.
        match umsh_core::route_retry_value(count) {
            [] => out.push(0x60),
            value => {
                out.push(0x60 | value.len() as u8);
                out.extend_from_slice(value);
            }
        }
        out.push(0x1C);
        out.extend_from_slice(&report[6..]);
        assert_eq!(
            RouteReport::parse(&out).unwrap().echoed().route_retry_count,
            count
        );
        out
    }

    /// Hear a report from the peer at `counter`, naming the send whose Ack
    /// MIC is `ack_mic` if any. It arrives flooded three hops, with no trace
    /// of its own.
    fn hear_report(
        node: &mut Node,
        report: &[u8],
        ack_mic: Option<[u8; 4]>,
        counter: u32,
    ) -> Events {
        let mut payload = std::vec![PayloadType::MacCommand as u8];
        payload.extend_from_slice(report);
        let mut buf = [0u8; 256];
        let builder = PacketBuilder::new(&mut buf)
            .unicast(node.dst)
            .source_full(node.remote.public_key())
            .frame_counter(counter)
            .encrypted()
            .flood_hops(2);
        let builder = match &ack_mic {
            Some(ack_mic) => builder.option(OptionNumber::AckMic, ack_mic),
            None => builder,
        };
        let mut packet = builder.payload(&payload).build().unwrap();
        packet.as_bytes_mut()[1] = FloodHops::new(2, 3).unwrap().0;
        CryptoEngine::new(DummyAes, DummySha)
            .seal_packet(&mut packet, &keys())
            .unwrap();
        node.mac.radio_mut().queue_received_frame(packet.as_bytes());
        let mut events = Events::default();
        block_on(node.mac.receive_one(|_, event| match event {
            MacEventRef::AckReceived {
                receipt,
                route_retry,
                flooded,
                report,
                ..
            } => {
                events.acked = Some(Acked {
                    receipt,
                    route_retry,
                    flooded,
                    report: report.map(|report| report.accepted()),
                });
            }
            MacEventRef::RouteReportReceived { peer, report, .. } => {
                assert_eq!(&peer, node.remote.public_key());
                events.unacknowledged = Some(report.accepted());
            }
            _ => {}
        }))
        .unwrap();
        events
    }

    #[derive(Default)]
    struct Events {
        acked: Option<Acked>,
        /// The `A` flag of a report that completed no send.
        unacknowledged: Option<bool>,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Acked {
        receipt: SendReceipt,
        route_retry: u8,
        flooded: bool,
        /// The report's `A` flag, when one came.
        report: Option<bool>,
    }

    /// Send a Route Report Request, returning its receipt and the Ack MIC its
    /// answer names.
    fn request(node: &mut Node, options: &SendOptions) -> (SendReceipt, [u8; 4]) {
        let key = *node.remote.public_key();
        let receipt =
            block_on(
                node.mac
                    .send_route_report_request(node.local_id, &key, None, options),
            )
            .unwrap()
            .unwrap();
        let frame = node.mac.tx_queue_mut().pop_next().unwrap();
        let trailer = node.mac.ack_trailer_for_test(node.local_id, &receipt);
        let header = PacketHeader::parse(frame.frame.as_slice()).unwrap();
        assert!(header.ack_requested());
        (receipt, trailer[..4].try_into().unwrap())
    }

    /// The candidate a report offering [`PATH`] leaves, in this build.
    fn kept_candidate() -> Option<std::vec::Vec<RepeaterHint>> {
        cfg!(feature = "route-report-candidates").then(|| PATH.to_vec())
    }

    fn candidate(node: &Node) -> Option<std::vec::Vec<RepeaterHint>> {
        node.mac
            .peer_registry()
            .route_retry_candidate(
                node.remote.public_key(),
                None,
                None,
                node.mac.clock().now_ms(),
            )
            .map(|route| route.to_vec())
    }

    #[test]
    fn a_request_asks_for_an_ack_and_a_trace() {
        let mut node = node();
        let key = *node.remote.public_key();
        block_on(node.mac.send_route_report_request(
            node.local_id,
            &key,
            None,
            &SendOptions::default().with_flood_hops(3),
        ))
        .unwrap()
        .unwrap();
        let mut frame = node.mac.tx_queue_mut().pop_next().unwrap().frame.to_vec();
        let header = PacketHeader::parse(&frame).unwrap();
        assert!(header.ack_requested());
        let options = ParsedOptions::extract(&frame, header.options_range.clone()).unwrap();
        assert!(options.trace.is_some());
        let body = CryptoEngine::new(DummyAes, DummySha)
            .open_packet(&mut frame, &header, &keys(), None)
            .unwrap();
        assert_eq!(&frame[body], &REQUEST);
    }

    /// A report that completes a send, about the copy its sender accepted,
    /// teaches the path its trace names.
    #[test]
    fn an_accepted_report_completes_the_send_and_teaches_its_path() {
        let mut node = node();
        let (receipt, ack_mic) = request(&mut node, &SendOptions::default().with_flood_hops(3));
        let events = hear_report(&mut node, &ACCEPTED, Some(ack_mic), 30);
        assert_eq!(
            events.acked,
            Some(Acked {
                receipt,
                route_retry: 0,
                flooded: false,
                report: Some(true),
            })
        );
        let peer = node.mac.peer_registry().get(node.peer_id).unwrap();
        assert_eq!(peer.route, Some(CachedRoute::source(&PATH).unwrap()));
        assert_eq!(node.mac.counters().route_reports_received, 1);
        assert_eq!(candidate(&node), None, "taught, not a candidate");
    }

    /// A report about a duplicate still completes the send, but its path is
    /// only a candidate.
    #[test]
    fn a_report_about_a_duplicate_offers_only_a_candidate() {
        let mut node = node();
        let (receipt, ack_mic) = request(&mut node, &SendOptions::default().with_flood_hops(3));
        let events = hear_report(&mut node, &duplicate_vector(), Some(ack_mic), 30);
        assert_eq!(events.acked.map(|acked| acked.receipt), Some(receipt));
        let peer = node.mac.peer_registry().get(node.peer_id).unwrap();
        assert_ne!(peer.route, Some(CachedRoute::source(&PATH).unwrap()));
        assert_eq!(candidate(&node), kept_candidate());
    }

    /// A report naming no send of ours is unsolicited: raised as its own
    /// event, counted, and its path kept only as a candidate, even with its
    /// `A` flag set.
    #[test]
    fn an_unsolicited_report_offers_only_a_candidate() {
        let mut node = node();
        let events = hear_report(&mut node, &ACCEPTED, None, 30);
        assert_eq!(events.acked, None);
        assert_eq!(events.unacknowledged, Some(true));
        assert_eq!(node.mac.counters().route_reports_unsolicited, 1);
        assert_eq!(node.mac.counters().route_reports_received, 0);
        let peer = node.mac.peer_registry().get(node.peer_id).unwrap();
        assert_ne!(peer.route, Some(CachedRoute::source(&PATH).unwrap()));
        assert_eq!(candidate(&node), kept_candidate());
    }

    /// Time out the send `receipt` and return the retry the sweep queued, with
    /// the source route it follows.
    fn time_out(node: &mut Node, receipt: SendReceipt) -> Option<Option<std::vec::Vec<u8>>> {
        let pending = node
            .mac
            .identity_mut(node.local_id)
            .unwrap()
            .pending_ack_mut(&receipt)
            .unwrap();
        pending.state = AckState::AwaitingAck;
        pending.ack_deadline_ms = 0;
        let mut timed_out = false;
        node.mac.service_pending_ack_timeouts(|_, event| {
            timed_out |= matches!(event, MacEventRef::AckTimeout { .. });
        });
        if timed_out {
            return None;
        }
        let retry = node.mac.tx_queue_mut().pop_next().unwrap();
        assert_eq!(retry.priority, TxPriority::Retry);
        let header = PacketHeader::parse(retry.frame.as_slice()).unwrap();
        let options =
            ParsedOptions::extract(retry.frame.as_slice(), header.options_range.clone()).unwrap();
        assert!(options.route_retry());
        Some(
            options
                .source_route
                .map(|range| retry.frame.as_slice()[range].to_vec()),
        )
    }

    #[cfg(feature = "route-report-candidates")]
    fn hint_bytes(hints: &[RepeaterHint]) -> std::vec::Vec<u8> {
        hints.iter().flat_map(|hint| hint.0).collect()
    }

    /// A send whose held route fails tries a candidate first, then floods once;
    /// the candidate that failed suppresses the peer's candidates.
    #[cfg(feature = "route-report-candidates")]
    #[test]
    fn the_retry_ladder_tries_a_candidate_then_floods() {
        let mut node = node();
        hear_report(&mut node, &ACCEPTED, None, 30);
        node.mac
            .peer_registry_mut()
            .update_route(node.peer_id, CachedRoute::source(&[R9]).unwrap());
        let key = *node.remote.public_key();
        let receipt = node
            .mac
            .queue_unicast(
                node.local_id,
                &key,
                b"hello",
                &SendOptions::default()
                    .with_ack_requested(true)
                    .with_flood_hops(5),
            )
            .unwrap()
            .unwrap();
        node.mac.tx_queue_mut().pop_next().unwrap();

        assert_eq!(
            time_out(&mut node, receipt),
            Some(Some(hint_bytes(&PATH))),
            "the candidate first"
        );
        assert_eq!(time_out(&mut node, receipt), Some(None), "then one flood");
        assert_eq!(candidate(&node), None, "the failed candidate is dropped");

        // A new candidate is refused while the failure suppresses them.
        hear_report(&mut node, &ACCEPTED, None, 31);
        assert_eq!(candidate(&node), None);
        node.mac
            .clock()
            .advance_ms(crate::CANDIDATE_ROUTE_SUPPRESSION_MS);
        hear_report(&mut node, &ACCEPTED, None, 32);
        assert_eq!(candidate(&node), kept_candidate());
    }

    /// A send as large as the MAC takes still has room for its flooded
    /// retry when a candidate-route retry went first and the flood carries
    /// count 2, a byte more than the first retry's.
    #[cfg(feature = "route-report-candidates")]
    #[test]
    fn a_full_send_has_room_for_its_flood_after_a_candidate() {
        let mut node = node();
        // A candidate straight to the peer: its retry is the size of the
        // first flood's, so it fits whenever that does.
        let mut direct = [0u8; 16];
        let len = umsh_core::route_report::ReportedCopy {
            signal: umsh_core::options::HopSignal::new(-90, 50),
            fhops: None,
            accepted: true,
            options: &[0x70],
        }
        .encode(&mut direct)
        .unwrap();
        hear_report(&mut node, &direct[..len], None, 30);
        assert_eq!(candidate(&node), Some(std::vec![]));
        node.mac
            .peer_registry_mut()
            .update_route(node.peer_id, CachedRoute::source(&[R9]).unwrap());
        let key = *node.remote.public_key();
        let options = SendOptions::default()
            .with_ack_requested(true)
            .with_flood_hops(5);
        let receipt = (1..=255)
            .rev()
            .find_map(|len| {
                node.mac
                    .queue_unicast(node.local_id, &key, &std::vec![0x55; len], &options)
                    .ok()
                    .flatten()
            })
            .unwrap();
        node.mac.tx_queue_mut().pop_next().unwrap();

        let flooded_retry = |node: &mut Node| {
            let slot = node.mac.identity_mut(node.local_id).unwrap();
            slot.pending_ack_mut(&receipt).unwrap().flooded_retry
        };
        assert_eq!(time_out(&mut node, receipt), Some(None));
        assert_eq!(flooded_retry(&mut node), 0, "the candidate");
        assert_eq!(time_out(&mut node, receipt), Some(None));
        assert_eq!(flooded_retry(&mut node), 2, "the flood fits");
        assert_eq!(node.mac.counters().route_retry_oversize, 0);
    }

    /// A report that answers a send along a candidate route completes it, but
    /// teaches nothing: the trial is what it measured.
    #[cfg(feature = "route-report-candidates")]
    #[test]
    fn a_report_on_a_candidate_trial_teaches_nothing() {
        let mut node = node();
        hear_report(&mut node, &duplicate_vector(), None, 30);
        node.mac
            .peer_registry_mut()
            .update_route(node.peer_id, CachedRoute::source(&[R9]).unwrap());
        let (receipt, ack_mic) = request(&mut node, &SendOptions::default().with_flood_hops(5));
        assert_eq!(time_out(&mut node, receipt), Some(Some(hint_bytes(&PATH))));

        let events = hear_report(&mut node, &echoing_retry(ACCEPTED, 1), Some(ack_mic), 31);
        assert_eq!(
            events.acked,
            Some(Acked {
                receipt,
                route_retry: 1,
                flooded: false,
                report: Some(true),
            })
        );
        let peer = node.mac.peer_registry().get(node.peer_id).unwrap();
        assert_ne!(peer.route, Some(CachedRoute::source(&PATH).unwrap()));
        assert_eq!(node.mac.counters().route_reports_received, 1);
    }

    /// A report about the candidate trial that arrives only once the flooded
    /// retry has followed it still teaches nothing, and is credited to the
    /// trial, not to the flood. Nor does a count rewritten on the way make
    /// it teach: once a send has followed a trial route, no report on it
    /// does.
    #[cfg(feature = "route-report-candidates")]
    #[test]
    fn a_late_report_on_a_candidate_trial_teaches_nothing() {
        for (echoed, route_retry, flooded) in [(1, 1, false), (0, 0, false), (2, 2, true)] {
            let mut node = node();
            hear_report(&mut node, &duplicate_vector(), None, 30);
            node.mac
                .peer_registry_mut()
                .update_route(node.peer_id, CachedRoute::source(&[R9]).unwrap());
            let (receipt, ack_mic) = request(&mut node, &SendOptions::default().with_flood_hops(5));
            assert_eq!(time_out(&mut node, receipt), Some(Some(hint_bytes(&PATH))));
            assert_eq!(time_out(&mut node, receipt), Some(None), "then the flood");

            let report = echoing_retry(ACCEPTED, echoed);
            let events = hear_report(&mut node, &report, Some(ack_mic), 31);
            assert_eq!(
                events.acked,
                Some(Acked {
                    receipt,
                    route_retry,
                    flooded,
                    report: Some(true),
                }),
                "echoing {echoed}"
            );
            let peer = node.mac.peer_registry().get(node.peer_id).unwrap();
            assert_ne!(
                peer.route,
                Some(CachedRoute::source(&PATH).unwrap()),
                "echoing {echoed}"
            );
        }
    }

    /// The acknowledgment of a send's flooded Route Retry says so; a late
    /// one of the attempt before it does not.
    #[test]
    fn an_ack_on_the_flooded_retry_is_marked_flooded() {
        for (echoed, flooded) in [(1, true), (0, false)] {
            let mut node = node();
            node.mac
                .peer_registry_mut()
                .update_route(node.peer_id, CachedRoute::source(&[R9]).unwrap());
            let (receipt, ack_mic) = request(&mut node, &SendOptions::default().with_flood_hops(5));
            assert_eq!(time_out(&mut node, receipt), Some(None));
            let report = echoing_retry(ACCEPTED, echoed);
            let events = hear_report(&mut node, &report, Some(ack_mic), 31);
            assert_eq!(
                events.acked,
                Some(Acked {
                    receipt,
                    route_retry: echoed,
                    flooded,
                    report: Some(true),
                })
            );
            // Not a trial: the report teaches.
            let peer = node.mac.peer_registry().get(node.peer_id).unwrap();
            assert_eq!(peer.route, Some(CachedRoute::source(&PATH).unwrap()));
        }
    }

    /// Each peer keeps its best live candidate; a full table gives up an entry
    /// with no live route, then the oldest, but never one a suppression holds.
    #[cfg(feature = "route-report-candidates")]
    #[test]
    fn the_candidate_table_keeps_the_best_and_holds_its_suppressions() {
        use crate::{CANDIDATE_ROUTE_LIFETIME_MS, CANDIDATE_ROUTES};
        let mut registry = PeerRegistry::<8>::new();
        let peers: std::vec::Vec<(PublicKey, PeerId)> = (0..=CANDIDATE_ROUTES as u8)
            .map(|seed| {
                let key = test_pubkey(0xA0 + seed);
                let id = registry
                    .try_insert_or_update(key, PeerHolder::Application)
                    .unwrap();
                (key, id)
            })
            .collect();
        let route = |hint: u8| heapless::Vec::from_slice(&[RepeaterHint([hint, hint])]).unwrap();
        let held = |registry: &PeerRegistry<8>, peer: usize, now: u64| {
            registry
                .route_retry_candidate(&peers[peer].0, None, None, now)
                .map(|route| route[0].0[0])
        };

        // A worse offer leaves the better candidate; a better one replaces it.
        registry.offer_candidate_route(peers[0].1, route(1), -100, 0);
        registry.offer_candidate_route(peers[0].1, route(2), -200, 0);
        assert_eq!(held(&registry, 0, 0), Some(1));
        registry.offer_candidate_route(peers[0].1, route(3), -50, 0);
        assert_eq!(held(&registry, 0, 0), Some(3));
        // Never the route the send just followed, nor one whose first hop was
        // never heard carrying it.
        let followed = route(3);
        assert!(
            registry
                .route_retry_candidate(&peers[0].0, Some(&followed), None, 0)
                .is_none()
        );
        assert!(
            registry
                .route_retry_candidate(&peers[0].0, None, Some(RepeaterHint([3, 3])), 0)
                .is_none()
        );
        // Past its lifetime, a candidate is gone.
        assert_eq!(held(&registry, 0, CANDIDATE_ROUTE_LIFETIME_MS), None);

        // Peer 0's candidate fails: suppressed, and kept so.
        registry.fail_candidate_route(&peers[0].0, 10);
        registry.offer_candidate_route(peers[0].1, route(4), 0, 20);
        assert_eq!(held(&registry, 0, 20), None, "suppressed");
        for (peer, (_, id)) in peers.iter().enumerate().take(CANDIDATE_ROUTES).skip(1) {
            registry.offer_candidate_route(*id, route(10 + peer as u8), -100, 30 + peer as u64);
        }
        // The table is full: the newcomer takes the oldest unsuppressed entry.
        let last = CANDIDATE_ROUTES;
        registry.offer_candidate_route(peers[last].1, route(99), -100, 100);
        assert_eq!(held(&registry, last, 100), Some(99));
        assert_eq!(held(&registry, 1, 100), None, "the oldest went");
        assert_eq!(held(&registry, 2, 100), Some(12));
        registry.offer_candidate_route(peers[0].1, route(5), 0, 100);
        assert_eq!(
            held(&registry, 0, 100),
            None,
            "the suppression held its place"
        );
    }
}

/// Unsolicited reports (UEP-0016 § Unsolicited Reports): about a later copy
/// of a packet that came a better way, and in answer to a Request that
/// asked for no acknowledgment. They carry no Ack MIC option and sense the
/// channel.
#[cfg(feature = "route-reports-unsolicited")]
mod unsolicited {
    use super::*;

    const R2: RepeaterHint = RepeaterHint([0x02, 0x02]);
    const R3: RepeaterHint = RepeaterHint([0x03, 0x03]);
    const R4: RepeaterHint = RepeaterHint([0x04, 0x04]);

    /// Everything queued, taken off the queue.
    fn drain(node: &mut Node) -> std::vec::Vec<crate::QueuedTx<MAX_RESEND_FRAME_LEN>> {
        core::iter::from_fn(|| node.mac.tx_queue_mut().pop_next()).collect()
    }

    /// A node whose peer has shown it reads reports: it sent a Request,
    /// answered and cleared off the queue.
    fn evidenced_node() -> Node {
        let mut node = node();
        reserve_counters(&mut node);
        hear_request(&mut node, 20);
        drain(&mut node);
        node
    }

    /// Hear a copy of the peer's packet `counter`, which asks for no
    /// acknowledgment, flooded along `trace`.
    fn hear_copy(node: &mut Node, counter: u32, trace: &[RepeaterHint]) {
        node.mac.radio_mut().queue_received_unicast_with_route(
            &node.remote,
            &keys(),
            &node.dst,
            b"hello",
            false,
            counter,
            Some((5, 0)),
            Some(trace),
            None,
        );
        let _ = block_on(node.mac.receive_one(|_, _| {})).unwrap();
    }

    /// The one unsolicited report queued, opened: it senses the channel,
    /// names no packet, and asks for no acknowledgment.
    fn unsolicited_report(node: &mut Node, address: Option<&umsh_core::AddressBlock>) -> Report {
        let queued = drain(node);
        assert_eq!(queued.len(), 1, "one report");
        let queued = &queued[0];
        assert_eq!(queued.priority, TxPriority::Application, "never immediate");
        let mut frame = queued.frame.as_slice().to_vec();
        let header = PacketHeader::parse(&frame).unwrap();
        assert!(!header.ack_requested());
        let names_a_packet = umsh_core::iter_options(&frame, header.options_range.clone())
            .filter_map(Result::ok)
            .any(|(number, _)| OptionNumber::from(number) == OptionNumber::AckMic);
        assert!(!names_a_packet, "no Ack MIC option");
        let keys = match address {
            None => keys(),
            Some(_) => {
                let engine = CryptoEngine::new(DummyAes, DummySha);
                let group = engine.derive_group_keys(&GroupKey([0x5A; 32]));
                engine.derive_group_unicast_keys(&keys(), &group)
            }
        };
        let packet_type = header.packet_type();
        let body = CryptoEngine::new(DummyAes, DummySha)
            .open_packet(&mut frame, &header, &keys, address)
            .unwrap();
        let payload = frame[body].to_vec();
        assert_eq!(payload[0], PayloadType::MacCommand as u8);
        let report = RouteReport::parse(&payload[1..]).expect("a well-formed report");
        Report {
            packet_type,
            accepted: report.accepted(),
            trace: report
                .trace()
                .map(|trace| trace.entries().map(|entry| entry.hint).collect()),
        }
    }

    #[derive(Debug)]
    struct Report {
        packet_type: PacketType,
        accepted: bool,
        trace: Option<std::vec::Vec<RepeaterHint>>,
    }

    #[test]
    fn a_duplicate_that_came_a_better_way_is_described() {
        let mut node = evidenced_node();
        hear_copy(&mut node, 30, &[R4, R3, R2, R1]);
        assert!(drain(&mut node).is_empty(), "the first copy draws nothing");
        hear_copy(&mut node, 30, &[R2, R1]);
        let report = unsolicited_report(&mut node, None);
        assert_eq!(report.packet_type, PacketType::Unicast);
        assert!(!report.accepted, "a duplicate is not the accepted copy");
        assert_eq!(report.trace, Some(std::vec![R2, R1]));
        assert_eq!(node.mac.counters().unsolicited_route_reports_sent, 1);

        // No better than the copy just described: nothing.
        hear_copy(&mut node, 30, &[R3, R1]);
        hear_copy(&mut node, 30, &[R4, R3, R2]);
        assert!(drain(&mut node).is_empty());
    }

    #[test]
    fn only_a_peer_that_reads_reports_is_sent_one() {
        let mut node = node();
        reserve_counters(&mut node);
        hear_copy(&mut node, 30, &[R4, R3, R2, R1]);
        hear_copy(&mut node, 30, &[R1]);
        assert!(drain(&mut node).is_empty(), "no evidence");

        // The evidence lasts a day.
        let mut node = evidenced_node();
        node.mac
            .clock()
            .advance_ms(crate::unsolicited_reports::IMPLEMENTER_EVIDENCE_MS);
        hear_copy(&mut node, 30, &[R4, R3, R2, R1]);
        hear_copy(&mut node, 30, &[R1]);
        assert!(drain(&mut node).is_empty(), "evidence expired");
    }

    #[test]
    fn a_copy_is_compared_only_with_a_complete_trace_and_no_route_left() {
        // A first copy with no trace leaves nothing to compare with.
        let mut node = evidenced_node();
        node.mac.radio_mut().queue_received_unicast_with_route(
            &node.remote,
            &keys(),
            &node.dst,
            b"hello",
            false,
            30,
            Some((5, 0)),
            None,
            None,
        );
        let _ = block_on(node.mac.receive_one(|_, _| {})).unwrap();
        hear_copy(&mut node, 30, &[R1]);
        assert!(drain(&mut node).is_empty());

        let mut node = evidenced_node();
        hear_copy(&mut node, 30, &[R4, R3, R2, R1]);
        // A copy with hops left on its source route is not described.
        node.mac.radio_mut().queue_received_unicast_with_route(
            &node.remote,
            &keys(),
            &node.dst,
            b"hello",
            false,
            30,
            Some((5, 0)),
            Some(&[R1]),
            Some(&[R9]),
        );
        let _ = block_on(node.mac.receive_one(|_, _| {})).unwrap();
        assert!(
            drain(&mut node)
                .iter()
                .all(|queued| queued.priority != TxPriority::Application)
        );
        assert_eq!(node.mac.counters().unsolicited_route_reports_sent, 0);
    }

    #[test]
    fn a_duplicate_past_five_minutes_is_not_described() {
        let mut node = evidenced_node();
        hear_copy(&mut node, 30, &[R4, R3, R2, R1]);
        node.mac
            .clock()
            .advance_ms(umsh_crypto::replay::REPLAY_STALE_MS + 1_000);
        hear_copy(&mut node, 30, &[R1]);
        assert!(drain(&mut node).is_empty());
    }

    #[test]
    fn a_peer_is_sent_two_in_ten_minutes() {
        let mut node = evidenced_node();
        for counter in [30, 31] {
            hear_copy(&mut node, counter, &[R4, R3, R2, R1]);
            hear_copy(&mut node, counter, &[R1]);
            unsolicited_report(&mut node, None);
        }
        hear_copy(&mut node, 32, &[R4, R3, R2, R1]);
        hear_copy(&mut node, 32, &[R1]);
        assert!(drain(&mut node).is_empty(), "paced");

        node.mac
            .clock()
            .advance_ms(crate::unsolicited_reports::PEER_PACING_MS);
        hear_copy(&mut node, 33, &[R4, R3, R2, R1]);
        hear_copy(&mut node, 33, &[R1]);
        unsolicited_report(&mut node, None);
    }

    /// A duplicate Request asking for an acknowledgment drew a solicited
    /// report, so it draws no unsolicited one too.
    #[test]
    fn a_duplicate_request_draws_no_unsolicited_report() {
        let mut node = evidenced_node();
        node.mac.clock().advance_ms(300);
        node.mac.radio_mut().queue_received_unicast_with_route(
            &node.remote,
            &keys(),
            &node.dst,
            &REQUEST,
            true,
            20,
            Some((5, 0)),
            Some(&[]),
            None,
        );
        assert!(block_on(node.mac.receive_one(|_, _| {})).unwrap());
        let queued = drain(&mut node);
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].priority, TxPriority::ImmediateAck);
        assert_eq!(node.mac.counters().unsolicited_route_reports_sent, 0);
    }

    /// A Request that asks for no acknowledgment is answered with an
    /// unsolicited report about the copy accepted, with no evidence needed
    /// beyond the request itself, but within the peer's pacing.
    #[test]
    fn a_request_without_an_ack_is_answered_unsolicited() {
        let mut node = node();
        reserve_counters(&mut node);
        for counter in [20, 21, 22] {
            node.mac.radio_mut().queue_received_unicast_with_route(
                &node.remote,
                &keys(),
                &node.dst,
                &REQUEST,
                false,
                counter,
                Some((2, 1)),
                Some(&[R1]),
                None,
            );
            assert!(block_on(node.mac.receive_one(|_, _| {})).unwrap());
            if counter == 22 {
                assert!(drain(&mut node).is_empty(), "paced");
                continue;
            }
            let report = unsolicited_report(&mut node, None);
            assert!(report.accepted, "about the copy accepted");
            assert_eq!(report.trace, Some(std::vec![R1]));
        }
        assert_eq!(node.mac.counters().route_reports_sent, 0);
        assert_eq!(node.mac.counters().unsolicited_route_reports_sent, 2);
    }

    /// A Request that asks for no acknowledgment draws one report at most:
    /// a later copy that came a better way draws no second one.
    #[test]
    fn a_request_without_an_ack_draws_one_report() {
        let mut node = node();
        reserve_counters(&mut node);
        let hear = |node: &mut Node, trace: &[RepeaterHint]| {
            node.mac.radio_mut().queue_received_unicast_with_route(
                &node.remote,
                &keys(),
                &node.dst,
                &REQUEST,
                false,
                20,
                Some((5, 0)),
                Some(trace),
                None,
            );
            let _ = block_on(node.mac.receive_one(|_, _| {})).unwrap();
        };
        hear(&mut node, &[R4, R3, R2, R1]);
        assert!(unsolicited_report(&mut node, None).accepted);
        hear(&mut node, &[R1]);
        assert!(drain(&mut node).is_empty(), "one report per Request");
        assert_eq!(node.mac.counters().unsolicited_route_reports_sent, 1);
    }

    /// The answer to a group unicast Request is a group unicast through the
    /// same group.
    #[test]
    fn a_group_unicast_request_without_an_ack_is_answered_through_its_group() {
        let mut node = node();
        reserve_counters(&mut node);
        let group_key = GroupKey([0x5A; 32]);
        node.mac.add_group(group_key).unwrap();
        let group = CryptoEngine::new(DummyAes, DummySha).derive_group_keys(&group_key);
        node.mac.radio_mut().queue_received_group_unicast(
            &node.remote,
            &keys(),
            &group,
            &node.dst,
            &REQUEST,
            false,
        );
        assert!(block_on(node.mac.receive_one(|_, _| {})).unwrap());
        let queued = drain(&mut node);
        assert_eq!(queued.len(), 1);
        let header = PacketHeader::parse(queued[0].frame.as_slice()).unwrap();
        assert_eq!(header.packet_type(), PacketType::GroupUnicast);
        assert_eq!(header.group, Some(group.group_hint));
        assert!(!header.ack_requested());
        assert_eq!(queued[0].priority, TxPriority::Application);
        assert_eq!(node.mac.counters().unsolicited_route_reports_sent, 1);
    }
}
