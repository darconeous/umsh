//! Which nodes the map draws, and what it knows of each: a pure function
//! of the peers and neighbor reports one state answer carries, so the pins
//! and the rows they join to come from the same snapshot.

use std::collections::{HashMap, HashSet};

use super::records::{
    MobileAppNeighborReportRecord, MobileAppPeerRecord, MobileMapNodeRecord, MobileMapPinKind,
};
use crate::store::MobileStoredSystemRole;
use crate::ulcp_location_cell_meters;

/// What a repeater's saturated last-heard figure (about 45 days) means:
/// "long ago", not a measurement.
const SATURATED_MINUTES: u16 = u16::MAX;

const MINUTE_MS: i64 = 60_000;

/// Every node with somewhere to be drawn, filters aside: nodes that placed
/// themselves, then neighbors repeaters placed that no node has placed
/// already. Own pins by row, then reported pins by hint, so the order
/// survives a reload and pins do not shuffle when an unrelated node is
/// heard.
pub(super) fn map_nodes(
    peers: &[MobileAppPeerRecord],
    reports: &[MobileAppNeighborReportRecord],
) -> Vec<MobileMapNodeRecord> {
    let mut own: Vec<(i64, MobileMapNodeRecord)> = peers
        .iter()
        .filter_map(|peer| own_pin(peer).map(|pin| (peer.stored.id, pin)))
        .collect();
    own.sort_by_key(|(row, _)| *row);
    let self_placed: HashSet<&str> = own
        .iter()
        .filter_map(|(_, pin)| pin.address.as_deref())
        .collect();
    let reported = reported_pins(reports, peers, &self_placed);
    own.into_iter()
        .map(|(_, pin)| pin)
        .chain(reported)
        .collect()
}

fn is_companion(peer: &MobileAppPeerRecord) -> bool {
    peer.stored.system_role == Some(MobileStoredSystemRole::CompanionRadio)
}

/// Where a node says it is, from its own identity. The companion radio is
/// left out: the map draws it as the operator's own position, and drawing
/// it twice would put two markers on one antenna.
fn own_pin(peer: &MobileAppPeerRecord) -> Option<MobileMapNodeRecord> {
    if is_companion(peer) {
        return None;
    }
    let identity = peer.advertised_identity.as_ref()?;
    let (latitude, longitude) = (identity.latitude?, identity.longitude?);
    Some(MobileMapNodeRecord {
        kind: MobileMapPinKind::Own,
        address: Some(peer.identity.canonical_address.clone()),
        hint: peer.identity.hint.bytes.clone(),
        hint_text: Some(peer.identity.hint.text.clone()),
        reporter_address: None,
        relayed_name: None,
        latitude,
        longitude,
        location_precision: identity.location_precision,
        cell_meters: identity
            .location_precision
            .and_then(ulcp_location_cell_meters),
        reported_at_ms: identity.timestamp.map(|seconds| i64::from(seconds) * 1_000),
        last_heard_at_ms: peer.stored.last_heard_at_ms,
        heard_as_of_ms: peer.stored.last_heard_at_ms,
        capability_bits: identity.capability_bits,
        attributable: peer.advertisement_attributable,
    })
}

/// Pins for neighbors repeaters have placed. One pin per node, from the
/// freshest report of it: across every hint the core matched to that node
/// (a node hint in one listing, a repeater hint in another), or of the
/// hint alone for a neighbor it did not match. Equally fresh reports go to
/// the first hint in hint order, then the first listed. The freshest
/// report decides alone: one with no position means none, since the
/// repeater heard the node say less than it once did.
///
/// None, either, for a neighbor this phone has heard advertise since the
/// repeater answered: a repeater's position is a copy of what the node
/// advertised, and the node's own later advertisement is newer than
/// anything the repeater could have known. Likewise none for a node with a
/// pin of its own, or for the companion radio.
fn reported_pins(
    reports: &[MobileAppNeighborReportRecord],
    peers: &[MobileAppPeerRecord],
    self_placed: &HashSet<&str>,
) -> Vec<MobileMapNodeRecord> {
    let by_address: HashMap<&str, &MobileAppPeerRecord> = peers
        .iter()
        .map(|peer| (peer.identity.canonical_address.as_str(), peer))
        .collect();
    let resolve = |report: &MobileAppNeighborReportRecord| {
        report
            .neighbor
            .peer_address
            .as_deref()
            .and_then(|address| by_address.get(address).copied())
    };

    let mut freshest: HashMap<Subject<'_>, &MobileAppNeighborReportRecord> = HashMap::new();
    for report in reports {
        let entry = &report.neighbor.entry;
        let subject = match resolve(report) {
            Some(peer) => Subject::Node(peer.identity.canonical_address.as_str()),
            None => Subject::Hint(&entry.hint),
        };
        match freshest.get(&subject) {
            Some(held)
                if (
                    held.neighbor.entry.reported_at_ms,
                    std::cmp::Reverse(&held.neighbor.entry.hint),
                ) >= (entry.reported_at_ms, std::cmp::Reverse(&entry.hint)) => {}
            _ => {
                freshest.insert(subject, report);
            }
        }
    }

    // Sorted by the winning report's hint: the pins come out in hint
    // order.
    let mut winners: Vec<&MobileAppNeighborReportRecord> = freshest.into_values().collect();
    winners.sort_by(|a, b| a.neighbor.entry.hint.cmp(&b.neighbor.entry.hint));
    winners
        .into_iter()
        .filter_map(|report| {
            let neighbor = &report.neighbor;
            let entry = &neighbor.entry;
            let (latitude, longitude) = (entry.latitude?, entry.longitude?);
            let resolved = resolve(report);
            if let Some(peer) = resolved {
                let address = peer.identity.canonical_address.as_str();
                if self_placed.contains(address) || is_companion(peer) {
                    return None;
                }
                if peer
                    .stored
                    .advertisement_received_at_ms
                    .is_some_and(|heard| heard > entry.reported_at_ms)
                {
                    return None;
                }
            }
            let last_heard_at_ms = entry
                .last_heard_minutes
                .filter(|minutes| *minutes < SATURATED_MINUTES)
                .map(|minutes| entry.reported_at_ms - i64::from(minutes) * MINUTE_MS);
            Some(MobileMapNodeRecord {
                kind: MobileMapPinKind::Reported,
                address: resolved.map(|peer| peer.identity.canonical_address.clone()),
                hint: resolved.map_or_else(
                    || entry.hint.clone(),
                    |peer| peer.identity.hint.bytes.clone(),
                ),
                hint_text: resolved.map_or_else(
                    || neighbor.hint_text.clone(),
                    |peer| Some(peer.identity.hint.text.clone()),
                ),
                reporter_address: Some(report.reporter_address.clone()),
                relayed_name: entry.name.clone(),
                latitude,
                longitude,
                location_precision: entry.location_precision,
                cell_meters: entry.location_precision.and_then(ulcp_location_cell_meters),
                reported_at_ms: Some(entry.reported_at_ms),
                last_heard_at_ms,
                // No figure at all is not old: the node was in the
                // repeater's table when it answered.
                heard_as_of_ms: if entry.last_heard_minutes.is_none() {
                    Some(entry.reported_at_ms)
                } else {
                    last_heard_at_ms
                },
                capability_bits: umsh_node::NodeCapabilities::REPEATER.bits(),
                attributable: true,
            })
        })
        .collect()
}

/// What one reported pin stands for: a node the core matched, or a hint
/// it did not.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Subject<'a> {
    Node(&'a str),
    Hint(&'a [u8]),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_core::mapping::{self, PeerIndex};
    use crate::store::{MobileStoredNodeRecord, MobileStoredPeerRepeaterEntryRecord};
    use crate::{IdentitySignatureState, NodeIdentityRecord};

    const NOW: i64 = 1_790_000_000_000;
    const MINUTE: i64 = 60_000;

    fn address(seed: u8) -> String {
        crate::app_core::test_support::identity(seed)
            .public_identity()
            .canonical_address
    }

    /// A peer row `id` for key `seed`, heard `heard` minutes ago, with no
    /// advertisement.
    fn peer(id: i64, seed: u8, heard: Option<i64>) -> MobileAppPeerRecord {
        mapping::peer(MobileStoredNodeRecord {
            id,
            owner_identity_id: "owner".to_owned(),
            public_address: address(seed),
            alias: None,
            advertised_name: None,
            system_role: None,
            node_kind: None,
            advertisement: None,
            advertisement_authenticated: false,
            last_heard_at_ms: heard.map(|minutes| NOW - minutes * MINUTE),
            is_saved: true,
            is_favorite: false,
            on_device_identity: false,
            notify_when_heard: false,
            auto_pfs: false,
            advertisement_received_at_ms: None,
        })
        .expect("the address decodes")
    }

    /// `peer`, advertising a position heard `received` minutes ago.
    fn placed(id: i64, seed: u8, received: i64) -> MobileAppPeerRecord {
        let mut peer = peer(id, seed, Some(received));
        peer.stored.advertisement_received_at_ms = Some(NOW - received * MINUTE);
        peer.advertised_identity = Some(NodeIdentityRecord {
            role_code: 1,
            capability_bits: 0x0C,
            forwards: false,
            name: None,
            latitude: Some(44.05),
            longitude: Some(-123.09),
            location_precision: Some(4),
            altitude_m: None,
            timestamp: Some(u32::try_from((NOW - 2 * received * MINUTE) / 1_000).unwrap()),
            signature: IdentitySignatureState::Valid,
        });
        peer.advertisement_attributable = true;
        peer
    }

    fn entry(
        hint: &[u8],
        reported: i64,
        minutes: Option<u16>,
    ) -> MobileStoredPeerRepeaterEntryRecord {
        MobileStoredPeerRepeaterEntryRecord {
            hint: hint.to_vec(),
            name: Some("Relayed".to_owned()),
            rssi_dbm: None,
            snr_quarter_db: None,
            last_heard_minutes: minutes,
            latitude: Some(45.5),
            longitude: Some(-122.5),
            location_precision: Some(3),
            region_codes: Vec::new(),
            reported_at_ms: NOW - reported * MINUTE,
        }
    }

    fn report(
        reporter: &MobileAppPeerRecord,
        entry: MobileStoredPeerRepeaterEntryRecord,
        peers: &[MobileAppPeerRecord],
    ) -> MobileAppNeighborReportRecord {
        MobileAppNeighborReportRecord {
            reporter_address: reporter.identity.canonical_address.clone(),
            neighbor: mapping::neighbor(entry, &PeerIndex::of_peers(peers)),
        }
    }

    #[test]
    fn own_pins_carry_the_advertised_claim_in_row_order() {
        let peers = [
            placed(7, 0x31, 10),
            peer(3, 0x32, Some(1)),
            placed(5, 0x33, 20),
        ];
        let pins = map_nodes(&peers, &[]);
        let rows: Vec<Option<&str>> = pins.iter().map(|pin| pin.address.as_deref()).collect();
        assert_eq!(
            rows,
            [
                Some(peers[2].identity.canonical_address.as_str()),
                Some(peers[0].identity.canonical_address.as_str()),
            ],
            "by row, and only nodes that placed themselves"
        );
        let pin = &pins[1];
        assert_eq!(pin.kind, MobileMapPinKind::Own);
        assert_eq!(pin.hint, peers[0].identity.hint.bytes);
        assert_eq!(
            pin.hint_text.as_deref(),
            Some(peers[0].identity.hint.text.as_str())
        );
        assert_eq!((pin.latitude, pin.longitude), (44.05, -123.09));
        assert_eq!(pin.location_precision, Some(4));
        assert_eq!(pin.cell_meters, ulcp_location_cell_meters(4));
        assert_eq!(
            pin.reported_at_ms,
            Some((NOW - 20 * MINUTE) / 1_000 * 1_000)
        );
        assert_eq!(pin.last_heard_at_ms, Some(NOW - 10 * MINUTE));
        assert_eq!(pin.heard_as_of_ms, pin.last_heard_at_ms);
        assert_eq!(pin.capability_bits, 0x0C);
        assert!(pin.attributable);
        let mut unattributed = placed(4, 0x34, 5);
        unattributed.advertisement_attributable = false;
        assert!(
            !map_nodes(&[unattributed], &[])[0].attributable,
            "the core's flag, as read"
        );
        assert_eq!(
            (pin.reporter_address.as_ref(), pin.relayed_name.as_ref()),
            (None, None)
        );
    }

    #[test]
    fn the_companion_radio_never_gets_a_pin() {
        let mut radio = placed(1, 0x31, 1);
        radio.stored.system_role = Some(MobileStoredSystemRole::CompanionRadio);
        let repeater = peer(2, 0x32, Some(1));
        let peers = [radio, repeater];
        let reports = [report(
            &peers[1],
            entry(&peers[0].identity.hint.bytes, 1, Some(0)),
            &peers,
        )];
        assert_eq!(map_nodes(&peers, &reports), []);
    }

    #[test]
    fn the_freshest_report_of_a_hint_wins_and_one_without_a_position_drops_it() {
        let repeater = peer(1, 0x31, Some(1));
        let other = peer(2, 0x32, Some(1));
        let peers = [repeater, other];
        let older = report(&peers[0], entry(&[0xAA, 0xBB, 0xCC], 30, Some(5)), &peers);
        let newer = report(&peers[1], entry(&[0xAA, 0xBB, 0xCC], 10, Some(5)), &peers);
        let pins = map_nodes(&peers, &[older.clone(), newer.clone()]);
        assert_eq!(pins.len(), 1);
        assert_eq!(
            pins[0].reporter_address,
            Some(newer.reporter_address.clone())
        );

        let mut silent = entry(&[0xAA, 0xBB, 0xCC], 5, Some(5));
        (silent.latitude, silent.longitude) = (None, None);
        let silent = report(&peers[0], silent, &peers);
        assert_eq!(
            map_nodes(&peers, &[older.clone(), silent, newer.clone()]),
            []
        );

        // Equally fresh: the first listed stays.
        let twin = report(&peers[0], entry(&[0xAA, 0xBB, 0xCC], 10, Some(5)), &peers);
        let pins = map_nodes(&peers, &[newer.clone(), twin]);
        assert_eq!(pins[0].reporter_address, Some(newer.reporter_address));
    }

    #[test]
    fn an_unmatched_neighbor_is_a_hint_only_repeater_pin() {
        let repeater = peer(1, 0x31, Some(1));
        let peers = [repeater];
        let reports = [report(
            &peers[0],
            entry(&[0xAB, 0xCD, 0xEF], 20, Some(3)),
            &peers,
        )];
        let pins = map_nodes(&peers, &reports);
        let pin = &pins[0];
        assert_eq!(pin.kind, MobileMapPinKind::Reported);
        assert_eq!(pin.address, None);
        assert_eq!(pin.hint, [0xAB, 0xCD, 0xEF]);
        assert_eq!(pin.hint_text, reports[0].neighbor.hint_text);
        assert_eq!(
            pin.reporter_address.as_deref(),
            Some(peers[0].identity.canonical_address.as_str())
        );
        assert_eq!(pin.relayed_name.as_deref(), Some("Relayed"));
        assert_eq!(pin.cell_meters, ulcp_location_cell_meters(3));
        assert_eq!(pin.reported_at_ms, Some(NOW - 20 * MINUTE));
        assert_eq!(pin.last_heard_at_ms, Some(NOW - 23 * MINUTE));
        assert_eq!(pin.heard_as_of_ms, pin.last_heard_at_ms);
        assert_eq!(
            pin.capability_bits,
            umsh_node::NodeCapabilities::REPEATER.bits()
        );
        assert!(pin.attributable);
    }

    #[test]
    fn a_saturated_figure_is_never_heard_and_a_missing_one_is_heard_at_the_report() {
        let repeater = peer(1, 0x31, Some(1));
        let peers = [repeater];
        let saturated = [report(
            &peers[0],
            entry(&[0x01, 0x02, 0x03], 20, Some(u16::MAX)),
            &peers,
        )];
        let pin = &map_nodes(&peers, &saturated)[0];
        assert_eq!((pin.last_heard_at_ms, pin.heard_as_of_ms), (None, None));

        let missing = [report(
            &peers[0],
            entry(&[0x01, 0x02, 0x03], 20, None),
            &peers,
        )];
        let pin = &map_nodes(&peers, &missing)[0];
        assert_eq!(pin.last_heard_at_ms, None);
        assert_eq!(pin.heard_as_of_ms, Some(NOW - 20 * MINUTE));
    }

    #[test]
    fn a_matched_neighbor_takes_the_peers_own_hint_unless_it_speaks_for_itself() {
        let repeater = peer(1, 0x31, Some(1));
        let quiet = peer(2, 0x32, Some(50));
        let peers = [repeater, quiet];
        let node_hint = peers[1].identity.hint.bytes.clone();
        // Named by its two-byte repeater hint, as a trace would.
        let repeater_hint = peers[1].repeater_hint.bytes.clone();
        let reports = [report(
            &peers[0],
            entry(&repeater_hint, 20, Some(3)),
            &peers,
        )];
        assert_eq!(
            reports[0].neighbor.peer_address.as_deref(),
            Some(peers[1].identity.canonical_address.as_str()),
            "the core matched it"
        );
        let pins = map_nodes(&peers, &reports);
        assert_eq!(
            pins[0].address.as_deref(),
            Some(peers[1].identity.canonical_address.as_str())
        );
        assert_eq!(pins[0].hint, node_hint);
        assert_eq!(
            pins[0].hint_text.as_deref(),
            Some(peers[1].identity.hint.text.as_str())
        );

        // Its own pin wins.
        let self_placed = [peers[0].clone(), placed(2, 0x32, 50)];
        let reports = [report(
            &self_placed[0],
            entry(&node_hint, 20, Some(3)),
            &self_placed,
        )];
        let pins = map_nodes(&self_placed, &reports);
        assert_eq!(pins.len(), 1);
        assert_eq!(pins[0].kind, MobileMapPinKind::Own);

        // An advertisement with no position, heard after the report, wins too.
        let mut spoke = peer(2, 0x32, Some(5));
        spoke.stored.advertisement_received_at_ms = Some(NOW - 5 * MINUTE);
        let spoke = [peers[0].clone(), spoke];
        let reports = [report(&spoke[0], entry(&node_hint, 20, Some(3)), &spoke)];
        assert_eq!(map_nodes(&spoke, &reports), []);
        // One heard before it does not.
        let mut earlier = peer(2, 0x32, Some(30));
        earlier.stored.advertisement_received_at_ms = Some(NOW - 30 * MINUTE);
        let earlier = [peers[0].clone(), earlier];
        let reports = [report(
            &earlier[0],
            entry(&node_hint, 20, Some(3)),
            &earlier,
        )];
        assert_eq!(map_nodes(&earlier, &reports).len(), 1);
    }

    #[test]
    fn two_hints_matched_to_one_node_are_one_pin_from_the_fresher_report() {
        let first = peer(1, 0x31, Some(1));
        let second = peer(2, 0x32, Some(1));
        let quiet = peer(3, 0x33, Some(90));
        let peers = [first, second, quiet];
        let node_hint = peers[2].identity.hint.bytes.clone();
        let repeater_hint = peers[2].repeater_hint.bytes.clone();
        let by_node_hint = report(&peers[0], entry(&node_hint, 40, Some(1)), &peers);
        let by_repeater_hint = report(&peers[1], entry(&repeater_hint, 10, Some(1)), &peers);
        let pins = map_nodes(&peers, &[by_node_hint.clone(), by_repeater_hint.clone()]);
        assert_eq!(pins.len(), 1);
        assert_eq!(
            pins[0].reporter_address,
            Some(by_repeater_hint.reporter_address)
        );
        assert_eq!(pins[0].hint, node_hint);

        // Equally fresh: the first in hint order stays.
        let tied = report(&peers[1], entry(&repeater_hint, 40, Some(1)), &peers);
        let pins = map_nodes(&peers, &[by_node_hint, tied]);
        let first_hint = std::cmp::min(node_hint.clone(), repeater_hint.clone());
        let expected = if first_hint == node_hint {
            &peers[0]
        } else {
            &peers[1]
        };
        assert_eq!(pins.len(), 1);
        assert_eq!(
            pins[0].reporter_address.as_deref(),
            Some(expected.identity.canonical_address.as_str())
        );

        // The fresher report, under the other hint, carries no position:
        // the node has none, not the older one's.
        let mut silent = entry(&repeater_hint, 10, Some(1));
        (silent.latitude, silent.longitude) = (None, None);
        let silent = report(&peers[1], silent, &peers);
        let by_node_hint = report(&peers[0], entry(&node_hint, 40, Some(1)), &peers);
        assert_eq!(map_nodes(&peers, &[by_node_hint, silent]), []);
    }

    #[test]
    fn reported_pins_follow_own_pins_in_hint_order() {
        let repeater = placed(9, 0x31, 1);
        let peers = [repeater];
        let reports = [
            report(&peers[0], entry(&[0xF0, 0x00, 0x01], 20, Some(1)), &peers),
            report(&peers[0], entry(&[0x10, 0x00, 0x01], 20, Some(1)), &peers),
            report(&peers[0], entry(&[0x10, 0x00], 20, Some(1)), &peers),
        ];
        let hints: Vec<Vec<u8>> = map_nodes(&peers, &reports)
            .into_iter()
            .map(|pin| pin.hint)
            .collect();
        assert_eq!(
            hints,
            [
                peers[0].identity.hint.bytes.clone(),
                vec![0x10, 0x00],
                vec![0x10, 0x00, 0x01],
                vec![0xF0, 0x00, 0x01],
            ]
        );
    }
}
