//! Both ways a ping crossed, laid out for display.
//!
//! A ping that asked for a Route Report comes back with two traces: the way
//! out, as the peer reported hearing it, and the way back, as the answer
//! carried it. [`PingPath`] lays them out as two rails beside one column of
//! stops. The way out runs down one rail and the way back up the other.
//! Hints both ways crossed in the same order share a row, tied to both
//! rails, and any other gets a row of its own, tied to one: the pairing is
//! the longest common sequence of hints, kept in order. A row never holds
//! two different hints, but one hint may be two repeaters. Each hop is a
//! transmission: it sits in the gap just before the stop that heard it,
//! numbered from its sender.
//!
//! The layout is plain data with no display text, so every front end draws
//! the same thing. It allocates nothing: a path is a fixed-capacity value of
//! under a kilobyte.

use heapless::Vec;
use umsh_core::RepeaterHint;
use umsh_core::options::HopSignal;

use crate::{ForwardLeg, PongMetadata};

/// The most repeaters of one leg a layout keeps. A longer trace is cut at
/// its sender's end, which then reads as lost.
pub const MAX_LEG_HINTS: usize = 15;

/// The most rows a layout holds: this node, the peer, and every repeater of
/// both legs with none in common.
pub const MAX_ROWS: usize = 2 + 2 * MAX_LEG_HINTS;

/// The most hops a layout holds: every hop of both legs.
pub const MAX_HOPS: usize = 2 * (MAX_LEG_HINTS + 1);

/// Which way a hop was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// From this node toward the peer.
    Out,
    /// From the peer back to this node.
    Back,
}

/// One leg's trace, nearest this node first on either leg.
#[derive(Clone, Copy, Debug)]
pub struct LegTrace<'a> {
    /// Radio links the leg crossed, counting the final one. `None` when the
    /// leg was source-routed without a complete trace.
    pub hop_count: Option<u8>,
    /// The repeaters the trace names, nearest this node first.
    pub hints: &'a [RepeaterHint],
    /// How each repeater in `hints` heard the hop into it, entry for entry,
    /// or empty when the trace carried no signal.
    pub signal: &'a [HopSignal],
    /// Whether the trace lost the hops nearest its sender in transit.
    pub truncated: bool,
    /// How the final hop's receiver heard it. Both are `None` when it came
    /// over a point-to-point link.
    pub last_rssi_dbm: Option<i16>,
    pub last_snr_centibels: Option<i16>,
}

impl<'a> LegTrace<'a> {
    /// The way out, from the Route Report that answered a ping. The report
    /// lists the repeaters in the order the ping crossed them, which is
    /// nearest this node first.
    pub fn out(leg: &'a ForwardLeg) -> Self {
        Self {
            hop_count: leg.hop_count,
            hints: &leg.route_hints,
            signal: &leg.trace_signal,
            truncated: leg.trace_truncated,
            last_rssi_dbm: leg.rssi_dbm,
            last_snr_centibels: leg.snr_centibels,
        }
    }

    /// The way back, from the answer to a ping.
    pub fn back(pong: &'a PongMetadata) -> Self {
        Self {
            hop_count: pong.hop_count,
            hints: &pong.route_hints,
            signal: &pong.trace_signal,
            truncated: pong.trace_truncated,
            last_rssi_dbm: pong.rssi_dbm,
            last_snr_centibels: pong.snr_centibels,
        }
    }
}

/// What a row stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// This node, the first row.
    Local,
    /// A repeater one leg or both named.
    Repeater(RepeaterHint),
    /// The pinged peer, the last row.
    Peer,
}

/// One row: a stop, and the legs tied to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row {
    pub stop: Stop,
    /// Whether the way out passes this stop.
    pub out: bool,
    /// Whether the way back passes this stop.
    pub back: bool,
    /// The repeater's place in the way out's kept hints, nearest this node
    /// first, when the way out named it.
    pub out_index: Option<u8>,
    /// The repeater's place in the way back's kept hints, nearest this node
    /// first, when the way back named it.
    pub back_index: Option<u8>,
}

/// How a hop's receiver heard it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// Measured off the air. At least one of the two is present.
    Heard {
        rssi_dbm: Option<i16>,
        snr_centibels: Option<i16>,
    },
    /// Received over a point-to-point link, which measures nothing.
    Bridged,
    /// The trace named the hop without its signal.
    Unknown,
}

/// One transmission of either leg.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    pub direction: Direction,
    /// The hop's place in its leg, counted from the leg's sender: the first
    /// hop is 1. `None` when the leg's length is unknown.
    pub number: Option<u8>,
    /// The row of the stop that heard it.
    pub heard_by: u8,
    pub reading: Reading,
}

impl Hop {
    /// The gap the hop is drawn in: the one just before the stop that heard
    /// it, so a hop never sits beside a row it skipped. Gap `n` lies between
    /// rows `n - 1` and `n`.
    pub fn gap(&self) -> u8 {
        match self.direction {
            Direction::Out => self.heard_by,
            Direction::Back => self.heard_by.saturating_add(1),
        }
    }
}

/// The stretch of a leg its trace lost, at the leg's sender's end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lost {
    /// The row the stretch starts at, top to bottom.
    pub from_row: u8,
    /// The row it ends at.
    pub to_row: u8,
    /// How many repeaters it crossed that no trace names, when the hop count
    /// says.
    pub unnamed: Option<u8>,
}

/// Both ways a ping crossed, as rows and hops.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingPath {
    /// Top to bottom: this node, the repeaters, then the peer.
    pub rows: Vec<Row, MAX_ROWS>,
    /// The way out's hops in the order they were sent, then the way back's.
    /// A hop whose sender lies in a lost stretch is left out.
    pub hops: Vec<Hop, MAX_HOPS>,
    pub out_lost: Option<Lost>,
    pub back_lost: Option<Lost>,
    /// Whether the peer reported the way out. Without a report the way out
    /// names no repeaters and has no hops.
    pub out_reported: bool,
    /// Hops the way out took, when known.
    pub out_hops: Option<u8>,
    /// Hops the way back took, when known.
    pub back_hops: Option<u8>,
}

/// One leg, cut to fit and checked.
struct Leg<'a> {
    hints: &'a [RepeaterHint],
    /// Empty, or one entry per hint.
    signal: &'a [HopSignal],
    total: Option<u8>,
    /// `Some` when the leg lost its sender's end, with the number of
    /// repeaters lost when that is known.
    lost: Option<Option<u8>>,
    last: Reading,
}

impl<'a> Leg<'a> {
    fn new(trace: &LegTrace<'a>, direction: Direction) -> Self {
        let all = trace.hints;
        let cut = all.len() > MAX_LEG_HINTS;
        // The sender's end is the far end of the way back and the near end
        // of the way out.
        let start = match direction {
            Direction::Out => all.len().saturating_sub(MAX_LEG_HINTS),
            Direction::Back => 0,
        };
        let end = start + all.len().min(MAX_LEG_HINTS);
        let hints = all.get(start..end).unwrap_or_default();
        let signal = if trace.signal.len() == all.len() {
            trace.signal.get(start..end).unwrap_or_default()
        } else {
            &[]
        };
        let named = hints.len() as u8;
        let total = trace.hop_count.map(|count| count.max(named + 1));
        let unnamed = total.map(|total| total - 1 - named);
        let lost = trace.truncated
            || cut
            || unnamed.is_some_and(|unnamed| unnamed > 0)
            || (total.is_none() && hints.is_empty());
        Self {
            hints,
            signal,
            total,
            lost: lost.then_some(unnamed.filter(|&unnamed| unnamed > 0)),
            last: reading(trace.last_rssi_dbm, trace.last_snr_centibels),
        }
    }

    fn named(&self) -> u8 {
        self.hints.len() as u8
    }

    fn reading(&self, index: usize) -> Reading {
        self.signal.get(index).map_or(Reading::Unknown, |signal| {
            reading(signal.rssi_dbm(), signal.snr_centibels())
        })
    }

    /// The number of a hop `from_end` hops before the leg's last.
    fn number(&self, from_end: u8) -> Option<u8> {
        self.total.map(|total| total.saturating_sub(from_end))
    }
}

fn reading(rssi_dbm: Option<i16>, snr_centibels: Option<i16>) -> Reading {
    if rssi_dbm.is_none() && snr_centibels.is_none() {
        Reading::Bridged
    } else {
        Reading::Heard {
            rssi_dbm,
            snr_centibels,
        }
    }
}

/// The places the two legs have in common, as a longest common subsequence
/// of their hints. Where two pairings are equally long, the one that keeps
/// the way out's repeaters higher wins.
fn common(out: &[RepeaterHint], back: &[RepeaterHint]) -> Vec<(u8, u8), MAX_LEG_HINTS> {
    const N: usize = MAX_LEG_HINTS + 1;
    let (n, m) = (out.len().min(MAX_LEG_HINTS), back.len().min(MAX_LEG_HINTS));
    let mut longest = [[0u8; N]; N];
    let at = |table: &[[u8; N]; N], i: usize, j: usize| {
        table
            .get(i)
            .and_then(|row| row.get(j))
            .copied()
            .unwrap_or(0)
    };
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            let value = if out.get(i) == back.get(j) {
                at(&longest, i + 1, j + 1) + 1
            } else {
                at(&longest, i + 1, j).max(at(&longest, i, j + 1))
            };
            if let Some(cell) = longest.get_mut(i).and_then(|row| row.get_mut(j)) {
                *cell = value;
            }
        }
    }
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if out.get(i) == back.get(j) {
            let _ = pairs.push((i as u8, j as u8));
            i += 1;
            j += 1;
        } else if at(&longest, i + 1, j) >= at(&longest, i, j + 1) {
            i += 1;
        } else {
            j += 1;
        }
    }
    pairs
}

impl PingPath {
    /// Lays out a ping's way back and, when the peer reported it, its way
    /// out.
    pub fn new(back: LegTrace<'_>, out: Option<LegTrace<'_>>) -> Self {
        let back = Leg::new(&back, Direction::Back);
        let out_reported = out.is_some();
        let out = out.map(|out| Leg::new(&out, Direction::Out));
        let out_hints = out.as_ref().map_or(&[][..], |out| out.hints);

        let mut path = Self {
            rows: Vec::new(),
            hops: Vec::new(),
            out_lost: None,
            back_lost: None,
            out_reported,
            out_hops: out.as_ref().and_then(|out| out.total),
            back_hops: back.total,
        };

        // Rows: each run of unshared repeaters, the way out's first, then
        // the shared one that ends it.
        let mut out_row = [0u8; MAX_LEG_HINTS];
        let mut back_row = [0u8; MAX_LEG_HINTS];
        path.push_row(Stop::Local, true, true, None, None);
        let (named_out, named_back) = (out_hints.len(), back.hints.len());
        let shared = common(out_hints, back.hints);
        let (mut i, mut j) = (0usize, 0usize);
        let ends = shared
            .iter()
            .map(|&(i, j)| (i as usize, j as usize))
            .chain(core::iter::once((named_out, named_back)));
        for (shared_i, shared_j) in ends {
            while i < shared_i {
                let row = path.repeater_row(out_hints.get(i), Some(i), None);
                set(&mut out_row, i, row);
                i += 1;
            }
            while j < shared_j {
                let row = path.repeater_row(back.hints.get(j), None, Some(j));
                set(&mut back_row, j, row);
                j += 1;
            }
            if i < named_out && j < named_back {
                let row = path.repeater_row(out_hints.get(i), Some(i), Some(j));
                set(&mut out_row, i, row);
                set(&mut back_row, j, row);
                i += 1;
                j += 1;
            }
        }
        let peer = path.rows.len() as u8;
        path.push_row(Stop::Peer, true, true, None, None);
        let row_of =
            |rows: &[u8; MAX_LEG_HINTS], index: usize| rows.get(index).copied().unwrap_or(peer);

        // The way out, in the order it was sent: down from this node.
        if let Some(out) = &out {
            let named = out.named();
            let lost = out.lost.is_some();
            for index in 0..named {
                if index > 0 || !lost {
                    path.push_hop(
                        Direction::Out,
                        out.number(named - index),
                        row_of(&out_row, index as usize),
                        out.reading(index as usize),
                    );
                }
            }
            if named > 0 || !lost {
                path.push_hop(Direction::Out, out.number(0), peer, out.last);
            }
            path.out_lost = out.lost.map(|unnamed| Lost {
                from_row: 0,
                to_row: if named > 0 { row_of(&out_row, 0) } else { peer },
                unnamed,
            });
        }

        // The way back, in the order it was sent: up from the peer.
        let named = back.named();
        let lost = back.lost.is_some();
        for index in (0..named).rev() {
            if index + 1 < named || !lost {
                path.push_hop(
                    Direction::Back,
                    back.number(index + 1),
                    row_of(&back_row, index as usize),
                    back.reading(index as usize),
                );
            }
        }
        if named > 0 || !lost {
            path.push_hop(Direction::Back, back.number(0), 0, back.last);
        }
        path.back_lost = back.lost.map(|unnamed| Lost {
            from_row: match named {
                0 => 0,
                named => row_of(&back_row, named as usize - 1),
            },
            to_row: peer,
            unnamed,
        });
        path
    }

    /// Lays out the answer to a ping, with the way out when a Route Report
    /// carried it.
    pub fn from_pong(pong: &PongMetadata) -> Self {
        #[cfg(feature = "route-report-requester")]
        let out = pong.forward.as_ref().map(LegTrace::out);
        #[cfg(not(feature = "route-report-requester"))]
        let out = None;
        Self::new(LegTrace::back(pong), out)
    }

    /// The repeaters a lookup of `row`'s repeater can be steered through,
    /// nearest this node first: the ones before it on a leg that reached it.
    /// `None` for a row that is not a repeater, or one only the way out
    /// named when the way out lost its start, which leaves the route to it
    /// unknown.
    pub fn lookup_route(&self, row: usize) -> Option<impl Iterator<Item = RepeaterHint> + '_> {
        let target = self.rows.get(row)?;
        let (direction, before) = match (target.back_index, target.out_index) {
            (Some(index), _) => (Direction::Back, index),
            (None, Some(index)) if self.out_lost.is_none() => (Direction::Out, index),
            _ => return None,
        };
        Some(self.rows.iter().filter_map(move |row| {
            let index = match direction {
                Direction::Out => row.out_index,
                Direction::Back => row.back_index,
            }?;
            match row.stop {
                Stop::Repeater(hint) if index < before => Some(hint),
                _ => None,
            }
        }))
    }

    fn push_row(
        &mut self,
        stop: Stop,
        out: bool,
        back: bool,
        out_index: Option<usize>,
        back_index: Option<usize>,
    ) -> u8 {
        let row = self.rows.len() as u8;
        let _ = self.rows.push(Row {
            stop,
            out,
            back,
            out_index: out_index.map(|index| index as u8),
            back_index: back_index.map(|index| index as u8),
        });
        row
    }

    fn repeater_row(
        &mut self,
        hint: Option<&RepeaterHint>,
        out_index: Option<usize>,
        back_index: Option<usize>,
    ) -> u8 {
        let stop = hint.map_or(Stop::Peer, |&hint| Stop::Repeater(hint));
        self.push_row(
            stop,
            out_index.is_some(),
            back_index.is_some(),
            out_index,
            back_index,
        )
    }

    fn push_hop(
        &mut self,
        direction: Direction,
        number: Option<u8>,
        heard_by: u8,
        reading: Reading,
    ) {
        let _ = self.hops.push(Hop {
            direction,
            number,
            heard_by,
            reading,
        });
    }
}

fn set(rows: &mut [u8; MAX_LEG_HINTS], index: usize, row: u8) {
    if let Some(slot) = rows.get_mut(index) {
        *slot = row;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec as StdVec;

    const SB: RepeaterHint = RepeaterHint([0x5B, 0x01]);
    const GB: RepeaterHint = RepeaterHint([0x6B, 0x02]);
    const MP: RepeaterHint = RepeaterHint([0x3F, 0x03]);
    const BH: RepeaterHint = RepeaterHint([0xB4, 0x04]);
    const N7: RepeaterHint = RepeaterHint([0x07, 0x05]);

    fn heard(rssi_dbm: i16, snr_centibels: i16) -> Reading {
        // Through the wire byte, as a trace carries it.
        let signal = HopSignal::new(rssi_dbm, snr_centibels);
        Reading::Heard {
            rssi_dbm: signal.rssi_dbm(),
            snr_centibels: signal.snr_centibels(),
        }
    }

    fn last(rssi_dbm: i16, snr_centibels: i16) -> Reading {
        Reading::Heard {
            rssi_dbm: Some(rssi_dbm),
            snr_centibels: Some(snr_centibels),
        }
    }

    fn leg<'a>(
        hop_count: Option<u8>,
        hints: &'a [RepeaterHint],
        signal: &'a [HopSignal],
        truncated: bool,
        last: (i16, i16),
    ) -> LegTrace<'a> {
        LegTrace {
            hop_count,
            hints,
            signal,
            truncated,
            last_rssi_dbm: Some(last.0),
            last_snr_centibels: Some(last.1),
        }
    }

    fn stops(path: &PingPath) -> StdVec<Stop> {
        path.rows.iter().map(|row| row.stop).collect()
    }

    /// Each hop as (direction, number, heard_by, gap).
    fn hops(path: &PingPath) -> StdVec<(Direction, Option<u8>, u8, u8)> {
        path.hops
            .iter()
            .map(|hop| (hop.direction, hop.number, hop.heard_by, hop.gap()))
            .collect()
    }

    fn tied(path: &PingPath) -> StdVec<(bool, bool)> {
        path.rows.iter().map(|row| (row.out, row.back)).collect()
    }

    use Direction::{Back, Out};
    use Stop::{Local, Peer, Repeater as R};

    const BACK3_HINTS: [RepeaterHint; 2] = [SB, N7];

    fn back3_signal() -> [HopSignal; 2] {
        [HopSignal::new(-108, -25), HopSignal::new(-101, 80)]
    }

    #[test]
    fn same_path_both_ways_shares_every_row() {
        let back_signal = back3_signal();
        let out_signal = [HopSignal::new(-104, 35), HopSignal::new(-110, -40)];
        let path = PingPath::new(
            leg(Some(3), &BACK3_HINTS, &back_signal, false, (-97, 65)),
            Some(leg(Some(3), &[SB, N7], &out_signal, false, (-99, 70))),
        );
        assert_eq!(stops(&path), vec![Local, R(SB), R(N7), Peer]);
        assert!(tied(&path).iter().all(|&tie| tie == (true, true)));
        assert_eq!(
            hops(&path),
            vec![
                (Out, Some(1), 1, 1),
                (Out, Some(2), 2, 2),
                (Out, Some(3), 3, 3),
                (Back, Some(1), 2, 3),
                (Back, Some(2), 1, 2),
                (Back, Some(3), 0, 1),
            ]
        );
        let readings: StdVec<Reading> = path.hops.iter().map(|hop| hop.reading).collect();
        assert_eq!(
            readings,
            vec![
                heard(-104, 35),
                heard(-110, -40),
                last(-99, 70),
                heard(-101, 80),
                heard(-108, -25),
                last(-97, 65),
            ]
        );
        assert_eq!((path.out_hops, path.back_hops), (Some(3), Some(3)));
        assert!(path.out_reported);
        assert_eq!((path.out_lost, path.back_lost), (None, None));
    }

    #[test]
    fn different_paths_pair_by_common_subsequence() {
        let path = PingPath::new(
            leg(Some(5), &[SB, MP, BH, N7], &[], false, (-97, 65)),
            Some(leg(Some(4), &[SB, GB, N7], &[], false, (-99, 70))),
        );
        assert_eq!(
            stops(&path),
            vec![Local, R(SB), R(GB), R(MP), R(BH), R(N7), Peer]
        );
        assert_eq!(
            tied(&path),
            vec![
                (true, true),
                (true, true),
                (true, false),
                (false, true),
                (false, true),
                (true, true),
                (true, true),
            ]
        );
        // Back hop 4 was heard by Spencer Butte: it sits just under it, not
        // beside Gillespie Butte, which the way back never crossed.
        let four = path
            .hops
            .iter()
            .find(|hop| hop.direction == Back && hop.number == Some(4))
            .unwrap();
        assert_eq!((four.heard_by, four.gap()), (1, 2));
        assert_eq!((path.out_hops, path.back_hops), (Some(4), Some(5)));
        assert_eq!(path.hops.len(), 9);
    }

    #[test]
    fn a_plain_ack_leaves_the_way_out_unreported() {
        let back_signal = back3_signal();
        let path = PingPath::new(
            leg(Some(3), &BACK3_HINTS, &back_signal, false, (-97, 65)),
            None,
        );
        assert!(!path.out_reported);
        assert_eq!(stops(&path), vec![Local, R(SB), R(N7), Peer]);
        assert_eq!(
            tied(&path),
            vec![(true, true), (false, true), (false, true), (true, true)]
        );
        assert!(path.hops.iter().all(|hop| hop.direction == Back));
        assert_eq!((path.out_hops, path.out_lost), (None, None));
    }

    #[test]
    fn the_retrys_way_out_gets_its_own_row() {
        let back_signal = back3_signal();
        let path = PingPath::new(
            leg(Some(3), &BACK3_HINTS, &back_signal, false, (-97, 65)),
            Some(leg(Some(4), &[SB, BH, N7], &[], false, (-99, 70))),
        );
        assert_eq!(stops(&path), vec![Local, R(SB), R(BH), R(N7), Peer]);
        assert_eq!(tied(&path)[2], (true, false));
        // Back hop 1, from the peer into 7N, crosses Bald Hill's row to the
        // gap just under 7N's.
        assert_eq!(hops(&path)[4], (Back, Some(1), 3, 4));
    }

    #[test]
    fn a_hints_only_way_out_is_bare_but_its_last_hop() {
        let back_signal = back3_signal();
        let path = PingPath::new(
            leg(Some(3), &BACK3_HINTS, &back_signal, false, (-97, 65)),
            Some(leg(Some(3), &[SB, N7], &[], false, (-99, 70))),
        );
        let out: StdVec<Reading> = path
            .hops
            .iter()
            .filter(|hop| hop.direction == Out)
            .map(|hop| hop.reading)
            .collect();
        assert_eq!(out, vec![Reading::Unknown, Reading::Unknown, last(-99, 70)]);
    }

    #[test]
    fn a_bridged_hop_reads_bridged() {
        let back_signal = [HopSignal::POINT_TO_POINT, HopSignal::new(-101, 80)];
        let path = PingPath::new(
            leg(Some(3), &BACK3_HINTS, &back_signal, false, (-97, 65)),
            None,
        );
        let into_sb = path
            .hops
            .iter()
            .find(|hop| hop.direction == Back && hop.heard_by == 1)
            .unwrap();
        assert_eq!(into_sb.reading, Reading::Bridged);
        // A final hop the peer took in over a point-to-point link.
        let mut bridged = leg(Some(1), &[], &[], false, (0, 0));
        bridged.last_rssi_dbm = None;
        bridged.last_snr_centibels = None;
        let path = PingPath::new(bridged, Some(bridged));
        assert!(path.hops.iter().all(|hop| hop.reading == Reading::Bridged));
    }

    #[test]
    fn a_truncated_way_out_counts_its_lost_repeaters() {
        let back_signal = [
            HopSignal::new(-103, 20),
            HopSignal::new(-98, 55),
            HopSignal::new(-101, 80),
        ];
        let out_signal = [HopSignal::new(-110, -10)];
        let path = PingPath::new(
            leg(Some(4), &[SB, MP, N7], &back_signal, false, (-97, 65)),
            Some(leg(Some(4), &[N7], &out_signal, true, (-99, 70))),
        );
        assert_eq!(stops(&path), vec![Local, R(SB), R(MP), R(N7), Peer]);
        assert_eq!(
            path.out_lost,
            Some(Lost {
                from_row: 0,
                to_row: 3,
                unnamed: Some(2),
            })
        );
        // The hop into 7N came from a repeater nobody named.
        let out: StdVec<_> = hops(&path).into_iter().filter(|hop| hop.0 == Out).collect();
        assert_eq!(out, vec![(Out, Some(4), 4, 4)]);
        assert_eq!(path.back_lost, None);
    }

    #[test]
    fn direct_both_ways_is_one_hop_each() {
        let path = PingPath::new(
            leg(Some(1), &[], &[], false, (-80, 90)),
            Some(leg(Some(1), &[], &[], false, (-82, 85))),
        );
        assert_eq!(stops(&path), vec![Local, Peer]);
        assert_eq!(
            hops(&path),
            vec![(Out, Some(1), 1, 1), (Back, Some(1), 0, 1)]
        );
        assert_eq!((path.out_lost, path.back_lost), (None, None));
    }

    #[test]
    fn a_truncated_way_back_loses_the_peer_end() {
        let path = PingPath::new(leg(Some(5), &[SB, MP], &[], true, (-97, 65)), None);
        assert_eq!(
            path.back_lost,
            Some(Lost {
                from_row: 2,
                to_row: 3,
                unnamed: Some(2),
            })
        );
        // The hop into Mt Pisgah came from a repeater nobody named.
        assert_eq!(
            hops(&path),
            vec![(Back, Some(4), 1, 2), (Back, Some(5), 0, 1)]
        );
    }

    #[test]
    fn a_truncated_source_routed_leg_counts_nothing() {
        let path = PingPath::new(leg(None, &[SB, MP], &[], true, (-97, 65)), None);
        assert_eq!(
            path.back_lost,
            Some(Lost {
                from_row: 2,
                to_row: 3,
                unnamed: None,
            })
        );
        assert_eq!(path.back_hops, None);
        assert!(path.hops.iter().all(|hop| hop.number.is_none()));
        assert_eq!(path.hops.len(), 2);
    }

    #[test]
    fn a_leg_with_no_trace_is_lost_whole() {
        let path = PingPath::new(
            leg(Some(2), &[SB], &[], false, (-97, 65)),
            Some(leg(None, &[], &[], false, (-99, 70))),
        );
        assert_eq!(
            path.out_lost,
            Some(Lost {
                from_row: 0,
                to_row: 2,
                unnamed: None,
            })
        );
        assert!(path.hops.iter().all(|hop| hop.direction == Back));
    }

    #[test]
    fn a_count_above_the_hints_puts_unnamed_repeaters_at_the_senders_end() {
        let path = PingPath::new(
            leg(Some(4), &[SB], &[], false, (-97, 65)),
            Some(leg(Some(4), &[SB], &[], false, (-99, 70))),
        );
        assert_eq!(
            path.out_lost,
            Some(Lost {
                from_row: 0,
                to_row: 1,
                unnamed: Some(2),
            })
        );
        assert_eq!(
            path.back_lost,
            Some(Lost {
                from_row: 1,
                to_row: 2,
                unnamed: Some(2),
            })
        );
        assert_eq!(
            hops(&path),
            vec![(Out, Some(4), 2, 2), (Back, Some(4), 0, 1)]
        );
    }

    #[test]
    fn a_count_below_the_hints_is_raised_to_them() {
        let path = PingPath::new(leg(Some(1), &[SB, MP], &[], false, (-97, 65)), None);
        assert_eq!(path.back_hops, Some(3));
        assert_eq!(path.back_lost, None);
        assert_eq!(
            hops(&path),
            vec![
                (Back, Some(1), 2, 3),
                (Back, Some(2), 1, 2),
                (Back, Some(3), 0, 1),
            ]
        );
    }

    #[test]
    fn mismatched_signal_reads_nothing() {
        let signal = [HopSignal::new(-100, 10)];
        let path = PingPath::new(leg(Some(3), &[SB, MP], &signal, false, (-97, 65)), None);
        let readings: StdVec<Reading> = path.hops.iter().map(|hop| hop.reading).collect();
        assert_eq!(
            readings,
            vec![Reading::Unknown, Reading::Unknown, last(-97, 65)]
        );
    }

    #[test]
    fn a_repeated_hint_pairs_once() {
        let path = PingPath::new(
            leg(Some(4), &[SB, MP, SB], &[], false, (-97, 65)),
            Some(leg(Some(2), &[SB], &[], false, (-99, 70))),
        );
        assert_eq!(stops(&path), vec![Local, R(SB), R(MP), R(SB), Peer]);
        assert_eq!(
            tied(&path),
            vec![
                (true, true),
                (true, true),
                (false, true),
                (false, true),
                (true, true),
            ]
        );
    }

    #[test]
    fn crossed_hints_pair_one_and_keep_both_orders() {
        let path = PingPath::new(
            leg(Some(3), &[MP, SB], &[], false, (-97, 65)),
            Some(leg(Some(3), &[SB, MP], &[], false, (-99, 70))),
        );
        // One of the two pairs; the way out's order wins the tie.
        assert_eq!(stops(&path), vec![Local, R(SB), R(MP), R(SB), Peer]);
        let shared = path.rows.iter().filter(|row| row.out && row.back).count();
        assert_eq!(shared, 3);
    }

    #[test]
    fn an_overlong_trace_is_cut_at_the_senders_end() {
        let hints: StdVec<RepeaterHint> = (0..20u8).map(|i| RepeaterHint([i, 0xAA])).collect();
        let path = PingPath::new(
            leg(Some(21), &hints, &[], false, (-97, 65)),
            Some(leg(Some(21), &hints, &[], false, (-99, 70))),
        );
        // The way back keeps the 15 nearest this node; the way out the 15
        // nearest the peer.
        let back: StdVec<_> = path
            .rows
            .iter()
            .filter(|row| row.back_index.is_some())
            .map(|row| row.stop)
            .collect();
        let out: StdVec<_> = path
            .rows
            .iter()
            .filter(|row| row.out_index.is_some())
            .map(|row| row.stop)
            .collect();
        assert_eq!(back.first(), Some(&R(hints[0])));
        assert_eq!(back.last(), Some(&R(hints[14])));
        assert_eq!(out.first(), Some(&R(hints[5])));
        assert_eq!(out.last(), Some(&R(hints[19])));
        assert_eq!(path.out_lost.unwrap().unnamed, Some(5));
        assert_eq!(path.back_lost.unwrap().unnamed, Some(5));
    }

    #[test]
    fn the_lookup_route_is_known_only_without_a_lost_stretch_before_it() {
        let route = |path: &PingPath, row| {
            path.lookup_route(row)
                .map(|hints| hints.collect::<StdVec<_>>())
        };
        // Spencer Butte, Gillespie Butte (out only), Mt Pisgah, Bald Hill
        // (back only), 7N.
        let path = PingPath::new(
            leg(Some(5), &[SB, MP, BH, N7], &[], false, (-97, 65)),
            Some(leg(Some(4), &[SB, GB, N7], &[], false, (-99, 70))),
        );
        assert_eq!(route(&path, 0), None);
        assert_eq!(route(&path, 1), Some(vec![]));
        assert_eq!(route(&path, 2), Some(vec![SB]));
        assert_eq!(route(&path, 4), Some(vec![SB, MP]));
        assert_eq!(route(&path, 5), Some(vec![SB, MP, BH]));
        assert_eq!(route(&path, 6), None);
        // With the way out's start lost, an out-only repeater has no known
        // route; a shared one still goes the way back's.
        let path = PingPath::new(
            leg(Some(2), &[N7], &[], false, (-97, 65)),
            Some(leg(Some(4), &[GB, N7], &[], true, (-99, 70))),
        );
        assert_eq!(stops(&path), vec![Local, R(GB), R(N7), Peer]);
        assert_eq!(route(&path, 1), None);
        assert_eq!(route(&path, 2), Some(vec![]));
    }

    #[test]
    fn the_widest_path_fits() {
        let out: StdVec<RepeaterHint> = (0..15u8).map(|i| RepeaterHint([i, 1])).collect();
        let back: StdVec<RepeaterHint> = (0..15u8).map(|i| RepeaterHint([i, 2])).collect();
        let path = PingPath::new(
            leg(Some(16), &back, &[], false, (-97, 65)),
            Some(leg(Some(16), &out, &[], false, (-99, 70))),
        );
        assert_eq!(path.rows.len(), MAX_ROWS);
        assert_eq!(path.hops.len(), MAX_HOPS);
        assert_eq!(path.rows.last().unwrap().stop, Peer);
    }

    #[test]
    fn a_path_stays_small() {
        assert!(core::mem::size_of::<PingPath>() <= 1024);
    }

    /// The length of a longest common subsequence, the slow way.
    fn lcs(a: &[RepeaterHint], b: &[RepeaterHint]) -> usize {
        match (a.split_first(), b.split_first()) {
            (Some((x, a_rest)), Some((y, b_rest))) => {
                if x == y {
                    1 + lcs(a_rest, b_rest)
                } else {
                    lcs(a_rest, b).max(lcs(a, b_rest))
                }
            }
            _ => 0,
        }
    }

    #[test]
    fn every_short_pair_of_paths_lays_out_soundly() {
        const ABC: [RepeaterHint; 3] = [SB, MP, N7];
        let mut sequences: StdVec<StdVec<RepeaterHint>> = vec![vec![]];
        for len in 1..=4u32 {
            for code in 0..3usize.pow(len) {
                let mut code = code;
                let sequence = (0..len)
                    .map(|_| {
                        let hint = ABC[code % 3];
                        code /= 3;
                        hint
                    })
                    .collect();
                sequences.push(sequence);
            }
        }
        for out in &sequences {
            for back in &sequences {
                let n = (out.len() + 1) as u8;
                let m = (back.len() + 1) as u8;
                let path = PingPath::new(
                    leg(Some(m), back, &[], false, (-97, 65)),
                    Some(leg(Some(n), out, &[], false, (-99, 70))),
                );
                // Both orders are kept, and every hint has its row.
                let on = |pick: fn(&Row) -> Option<u8>| -> StdVec<(usize, u8)> {
                    path.rows
                        .iter()
                        .enumerate()
                        .filter_map(|(row, r)| pick(r).map(|index| (row, index)))
                        .collect()
                };
                let out_rows = on(|r| r.out_index);
                let back_rows = on(|r| r.back_index);
                let indexes = |rows: &StdVec<(usize, u8)>| -> StdVec<u8> {
                    rows.iter().map(|&(_, index)| index).collect()
                };
                assert_eq!(
                    indexes(&out_rows),
                    (0..out.len() as u8).collect::<StdVec<_>>()
                );
                assert_eq!(
                    indexes(&back_rows),
                    (0..back.len() as u8).collect::<StdVec<_>>()
                );
                for &(row, index) in out_rows.iter() {
                    assert_eq!(path.rows[row].stop, R(out[index as usize]));
                }
                for &(row, index) in back_rows.iter() {
                    assert_eq!(path.rows[row].stop, R(back[index as usize]));
                }
                // As many shared rows as the longest common subsequence.
                let shared = path
                    .rows
                    .iter()
                    .filter(|r| r.out_index.is_some() && r.back_index.is_some())
                    .count();
                assert_eq!(shared, lcs(out, back), "{out:?} / {back:?}");
                assert_eq!(path.rows.len(), 2 + out.len() + back.len() - shared);
                // Each hop's gap lies between its sender and the stop that
                // heard it.
                let peer = path.rows.len() - 1;
                for hop in &path.hops {
                    let number = hop.number.unwrap() as usize;
                    let gap = hop.gap() as usize;
                    let heard_by = hop.heard_by as usize;
                    match hop.direction {
                        Out => {
                            // Hop q leaves the (q-1)th repeater, or this node.
                            let from = number.checked_sub(2).map_or(0, |index| out_rows[index].0);
                            assert!(from < gap && gap <= heard_by);
                        }
                        Back => {
                            // Hop q leaves the repeater m-q from this node,
                            // or the peer.
                            let from = back_rows
                                .get(m as usize - number)
                                .map_or(peer, |&(row, _)| row);
                            assert!(heard_by < gap && gap <= from);
                        }
                    }
                }
                assert_eq!(path.hops.len(), (n + m) as usize);
            }
        }
    }

    #[cfg(feature = "route-report-requester")]
    #[test]
    fn from_pong_reads_both_legs() {
        let pong = PongMetadata {
            round_trip_ms: 1400,
            total_ms: 1400,
            transmissions: Some(1),
            hop_count: Some(2),
            route_hints: vec![SB],
            trace_signal: vec![HopSignal::new(-108, -25)],
            trace_truncated: false,
            rssi_dbm: Some(-97),
            snr_centibels: Some(65),
            lqi: None,
            via_route_retry: false,
            flooded: false,
            forward: Some(ForwardLeg {
                hop_count: Some(3),
                route_hints: vec![SB, N7],
                trace_signal: vec![],
                trace_truncated: false,
                rssi_dbm: Some(-99),
                snr_centibels: Some(70),
                accepted: true,
            }),
        };
        let path = PingPath::from_pong(&pong);
        assert!(path.out_reported);
        assert_eq!(stops(&path), vec![Local, R(SB), R(N7), Peer]);
        assert_eq!((path.out_hops, path.back_hops), (Some(3), Some(2)));
    }
}
