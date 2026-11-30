//! The nodes the map places: the saved and heard nodes that placed
//! themselves, and the nodes repeaters' listings place, by the phones' rule
//! (`umsh-mobile-core`'s `map_nodes`).
//!
//! A node's own position always wins. Otherwise it has one pin, from the
//! freshest report of it across every listing, by when the listing was
//! read; a node is one subject under every hint that names it, else its
//! hint alone is. The freshest report decides alone: one with no position
//! means none. The device itself is never placed.

use alloc::vec::Vec;
use core::fmt::Write as _;

use umsh_core::{NodeHint, PublicKey, RepeaterHint};
use umsh_node::NodeIdentityPayload;
use umsh_node::location::NodeLocation;
use umsh_ux_communicator::avatar::AvatarStyle;
use umsh_ux_communicator::heapless::String;
use umsh_ux_communicator::map::World;
use umsh_ux_communicator::model::{PlaceId, PlaceSource, Placed};

use super::peers::{Link, avatar, bars, name};
use super::{Chats, address, cut};
use crate::record::{PeerFilter, PeerRecord};
use crate::store::ChatStore;

/// Meters to a degree of longitude at the equator.
const DEGREE_M: f32 = 111_320.0;

/// What a repeater's saturated last-heard figure (about 45 days) means:
/// "long ago", not a measurement.
const SATURATED_MINUTES: u16 = u16::MAX;

/// How long ago a report says its node was heard, `since_s` seconds after
/// the listing was read: without a figure, as of the read. `None` for a
/// saturated figure, which says only "long ago".
pub(super) fn reported_age_s(heard_min: Option<u16>, since_s: u32) -> Option<u32> {
    match heard_min {
        Some(SATURATED_MINUTES) => None,
        minutes => Some(
            minutes
                .map_or(0, |minutes| u32::from(minutes) * 60)
                .saturating_add(since_s),
        ),
    }
}

/// Where a node said it is, by the identity it is kept with.
pub(super) fn advertised_at(kept: &PeerRecord) -> Option<NodeLocation> {
    NodeIdentityPayload::from_bytes(&kept.identity)
        .ok()?
        .location
        .filter(|at| !at.is_unspecified())
}

/// What one reported pin stands for: a node a hint was matched to, or a
/// hint matched to none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Subject {
    Node([u8; 32]),
    Hint([u8; 3], u8),
}

/// A node a repeater's listing reports.
#[derive(Clone)]
pub(super) struct Report {
    /// The repeater whose listing it is.
    pub repeater: [u8; 32],
    /// When that listing was read, on the board's clock.
    pub read_at_ms: u64,
    pub subject: Subject,
    /// The hint the repeater gave, two or three bytes.
    pub hint: [u8; 3],
    pub hint_len: u8,
    /// What it calls itself, as the repeater heard.
    pub name: Option<String<24>>,
    /// How many minutes before the read the repeater last heard it.
    pub heard_min: Option<u16>,
    pub at: Option<NodeLocation>,
}

impl Report {
    fn hint(&self) -> &[u8] {
        &self.hint[..usize::from(self.hint_len)]
    }
}

/// The reports that place a node, as indices into `reports`: of each
/// subject, the freshest; when equally fresh, the first in hint order, then
/// the first listed. None for a subject whose freshest report has no
/// position, nor for one `placed` says places itself (or is the device).
pub(super) fn placing(reports: &[Report], placed: impl Fn(&[u8; 32]) -> bool) -> Vec<usize> {
    let mut freshest: Vec<usize> = Vec::new();
    for (index, report) in reports.iter().enumerate() {
        match freshest
            .iter_mut()
            .find(|held| reports[**held].subject == report.subject)
        {
            Some(held) => {
                let kept = &reports[*held];
                if (report.read_at_ms, kept.hint()) > (kept.read_at_ms, report.hint()) {
                    *held = index;
                }
            }
            None => freshest.push(index),
        }
    }
    freshest.retain(|&index| {
        let report = &reports[index];
        report.at.is_some()
            && match &report.subject {
                Subject::Node(key) => !placed(key),
                Subject::Hint(..) => true,
            }
    });
    freshest
}

/// A node the map can place, before it is projected.
pub(crate) struct Gathered {
    /// As the map shows it; its `world` is left for [`Gathered::project`].
    pub placed: Placed,
    /// The node's key, where it is one rather than a hint.
    pub key: Option<[u8; 32]>,
    /// How long ago it was heard, in seconds, when known.
    pub age_s: Option<u32>,
    /// A repeater last heard it long ago, past what it can count: older
    /// than any recency but "any time" admits.
    pub long_ago: bool,
    at: NodeLocation,
}

/// How a node is heard now, on the board's clock.
pub(crate) struct LinkNow {
    /// Seconds since.
    pub age_s: u32,
    pub hops: Option<u8>,
    /// How strongly, when it came directly.
    pub bars: Option<u8>,
}

impl Gathered {
    /// Puts it on the map: once per position, never per frame, as the
    /// projection is double precision.
    pub fn project(&mut self) {
        self.placed.world = self.world();
    }

    /// Where it is on the map, projected.
    pub fn world(&self) -> World {
        let ((south, west), (north, east)) = self.at.bounds();
        World::from_degrees(
            (f64::from(south) + f64::from(north)) / 2.0,
            (f64::from(west) + f64::from(east)) / 2.0,
        )
    }
}

impl<S: ChatStore> Chats<S> {
    /// Every node the map can place, filters aside, unprojected: the
    /// device, `me`, left out.
    pub fn gather_places(
        &self,
        me: Option<&[u8; 32]>,
        now_ms: u64,
        wall: Option<u32>,
    ) -> Vec<Gathered> {
        let mut gathered = Vec::new();
        let mut placed_keys: Vec<[u8; 32]> = Vec::new();
        for kept in self.store.peers(PeerFilter::All).flatten() {
            if me == Some(&kept.key.0) {
                continue;
            }
            let Some(at) = advertised_at(&kept) else {
                continue;
            };
            placed_keys.push(kept.key.0);
            let age_s = self.heard_ago(&kept.key, Some(&kept), now_ms, wall);
            gathered.push(self.gathered(&kept.key, Some(&kept), at, PlaceSource::Own, age_s));
        }
        let reports = self.reports(me);
        let winners = placing(&reports, |key| me == Some(key) || placed_keys.contains(key));
        for index in winners {
            let report = &reports[index];
            let Some(at) = report.at else { continue };
            let since_s =
                u32::try_from(now_ms.saturating_sub(report.read_at_ms) / 1_000).unwrap_or(u32::MAX);
            let reported_s = reported_age_s(report.heard_min, since_s);
            let repeater = PublicKey(report.repeater);
            let by_kept = self.store.peer(&repeater).ok().flatten();
            let source = PlaceSource::Reported {
                repeater: address(&report.repeater),
                by: cut(&name(&repeater, by_kept.as_ref())),
            };
            match report.subject {
                Subject::Node(key) => {
                    let key = PublicKey(key);
                    let kept = self.store.peer(&key).ok().flatten();
                    // Heard here since, it was heard more recently than
                    // the repeater says.
                    let age_s = match (
                        self.heard_ago(&key, kept.as_ref(), now_ms, wall),
                        reported_s,
                    ) {
                        (Some(heard), Some(reported)) => Some(heard.min(reported)),
                        (heard, reported) => heard.or(reported),
                    };
                    let mut node = self.gathered(&key, kept.as_ref(), at, source, age_s);
                    node.long_ago = age_s.is_none();
                    gathered.push(node);
                }
                Subject::Hint(hint, len) => {
                    let mut text = String::<24>::new();
                    match len {
                        3 => _ = write!(text, "{}", NodeHint(hint)),
                        _ => _ = write!(text, "{}", RepeaterHint([hint[0], hint[1]])),
                    }
                    gathered.push(Gathered {
                        placed: Placed {
                            id: PlaceId::Hint(hint, len),
                            avatar: AvatarStyle::repeater_hint(&text),
                            name: cut(report.name.as_deref().unwrap_or(&text)),
                            world: World::default(),
                            position: at.center(),
                            cell_m: cell_m(&at),
                            source,
                            heard: Default::default(),
                            hops: None,
                            bars: None,
                            saved: false,
                        },
                        key: None,
                        age_s: reported_s,
                        long_ago: reported_s.is_none(),
                        at,
                    });
                }
            }
        }
        gathered
    }

    /// How `key` is heard now: `None` until it is heard after the board
    /// starts.
    pub(crate) fn link_now(&self, key: &[u8; 32], now_ms: u64) -> Option<LinkNow> {
        let link = self.links.get(key)?;
        Some(LinkNow {
            age_s: u32::try_from(now_ms.saturating_sub(link.at_ms()) / 1_000).unwrap_or(u32::MAX),
            hops: link.hops(),
            bars: link.direct_signal().map(|signal| bars(signal.snr)),
        })
    }

    /// Whether `key` could be among the nodes placed: it placed itself, or
    /// a listing reports a position under one of its hints.
    pub(super) fn may_be_placed(&self, key: &PublicKey) -> bool {
        self.store
            .peer(key)
            .ok()
            .flatten()
            .is_some_and(|kept| advertised_at(&kept).is_some())
            || self.reports_placed(key)
    }

    fn gathered(
        &self,
        key: &PublicKey,
        kept: Option<&PeerRecord>,
        at: NodeLocation,
        source: PlaceSource,
        age_s: Option<u32>,
    ) -> Gathered {
        let link = self.links.get(&key.0);
        Gathered {
            key: Some(key.0),
            long_ago: false,
            placed: Placed {
                id: PlaceId::Node(address(&key.0)),
                name: name(key, kept),
                avatar: avatar(key, kept),
                world: World::default(),
                position: at.center(),
                cell_m: cell_m(&at),
                source,
                heard: Default::default(),
                hops: link.and_then(Link::hops),
                bars: link
                    .and_then(Link::direct_signal)
                    .map(|signal| bars(signal.snr)),
                saved: kept.is_some_and(|kept| kept.saved),
            },
            age_s,
            at,
        }
    }
}

/// How wide `at`'s cell is, in meters: its span of longitude at the
/// equator.
fn cell_m(at: &NodeLocation) -> u32 {
    let ((_, west), (_, east)) = at.bounds();
    ((east - west) * DEGREE_M) as u32
}

#[cfg(test)]
mod tests {
    //! The cases of the phones' `map_nodes` tests that the communicator
    //! shares: it keeps no time an advertisement was received at, nor
    //! anything about the reports but their positions.

    use super::*;

    const ME: [u8; 32] = [0x10; 32];
    const PEER: [u8; 32] = [0x32; 32];
    const OTHER: [u8; 32] = [0x33; 32];
    const FIRST: [u8; 32] = [0x01; 32];
    const SECOND: [u8; 32] = [0x02; 32];

    fn report(repeater: [u8; 32], subject: Subject, hint: &[u8], read: u64) -> Report {
        let mut bytes = [0; 3];
        bytes[..hint.len()].copy_from_slice(hint);
        Report {
            repeater,
            read_at_ms: read,
            subject,
            hint: bytes,
            hint_len: hint.len() as u8,
            name: None,
            heard_min: Some(1),
            at: Some(NodeLocation::from_lat_lon(45.5, -122.5, 3)),
        }
    }

    fn silent(mut report: Report) -> Report {
        report.at = None;
        report
    }

    const NOBODY: fn(&[u8; 32]) -> bool = |_| false;

    #[test]
    fn the_freshest_report_of_a_hint_wins_and_one_without_a_position_drops_it() {
        let hint = Subject::Hint([0xAA, 0xBB, 0xCC], 3);
        let older = report(FIRST, hint, &[0xAA, 0xBB, 0xCC], 10);
        let newer = report(SECOND, hint, &[0xAA, 0xBB, 0xCC], 30);
        let reports = [older.clone(), newer.clone()];
        assert_eq!(placing(&reports, NOBODY), [1]);

        let quiet = silent(report(FIRST, hint, &[0xAA, 0xBB, 0xCC], 40));
        assert_eq!(placing(&[older, quiet, newer.clone()], NOBODY), []);

        // Equally fresh: the first listed stays.
        let twin = report(FIRST, hint, &[0xAA, 0xBB, 0xCC], 30);
        assert_eq!(placing(&[newer, twin], NOBODY), [0]);
    }

    #[test]
    fn two_hints_matched_to_one_node_are_one_pin_from_the_fresher_report() {
        let node = Subject::Node(OTHER);
        let by_node_hint = report(FIRST, node, &[0x33, 0x33, 0x33], 10);
        let by_repeater_hint = report(SECOND, node, &[0x33, 0x33], 40);
        assert_eq!(
            placing(&[by_node_hint.clone(), by_repeater_hint.clone()], NOBODY),
            [1]
        );

        // Equally fresh: the first in hint order stays, the shorter.
        let tied = report(SECOND, node, &[0x33, 0x33], 10);
        assert_eq!(placing(&[by_node_hint.clone(), tied], NOBODY), [1]);

        // The fresher one, under the other hint, has no position: the node
        // has none, not the older one's.
        let quiet = silent(by_repeater_hint);
        assert_eq!(placing(&[by_node_hint, quiet], NOBODY), []);
    }

    #[test]
    fn a_node_that_places_itself_and_the_device_get_no_reported_pin() {
        let reports = [
            report(FIRST, Subject::Node(PEER), &[0x32, 0x32, 0x32], 10),
            report(FIRST, Subject::Node(ME), &[0x10, 0x10, 0x10], 10),
            report(FIRST, Subject::Hint([0xAB, 0xCD, 0], 2), &[0xAB, 0xCD], 10),
        ];
        let placed = |key: &[u8; 32]| *key == PEER || *key == ME;
        assert_eq!(placing(&reports, placed), [2]);
        assert_eq!(placing(&reports, |key| *key == ME), [0, 2]);
    }

    #[test]
    fn a_hint_and_a_node_are_separate_subjects() {
        let reports = [
            report(FIRST, Subject::Node(PEER), &[0x32, 0x32, 0x32], 10),
            report(SECOND, Subject::Hint([0x32, 0x99, 0], 2), &[0x32, 0x99], 20),
        ];
        assert_eq!(placing(&reports, NOBODY), [0, 1]);
    }

    #[test]
    fn a_saturated_figure_is_never_heard_and_a_missing_one_is_heard_at_the_report() {
        assert_eq!(reported_age_s(Some(u16::MAX), 30), None);
        assert_eq!(reported_age_s(None, 30), Some(30));
        assert_eq!(reported_age_s(Some(2), 30), Some(150));
        assert_eq!(
            reported_age_s(Some(u16::MAX - 1), 0),
            Some((u32::from(u16::MAX) - 1) * 60)
        );
    }
}
