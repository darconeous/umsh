//! Both ways a ping crossed, as rows and hops the apps draw: the layout of
//! [`umsh_node::ping_path`], with each repeater's hint rendered.

use umsh_core::RepeaterHint;
use umsh_core::options::HopSignal;
use umsh_node::ping_path::{Direction, LegTrace, PingPath, Reading, Stop};

use super::mapping::repeater_hint_text;
use crate::RepeaterHintRecord;
use crate::mobile_mesh::{MobileMeshPingLegRecord, MobileTraceSignalRecord};

/// What a row stands for.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileAppPingStop {
    ThisPhone,
    Repeater { hint: RepeaterHintRecord },
    Peer,
}

/// One row of a ping's path: a stop, and the legs tied to it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileAppPingRowRecord {
    pub stop: MobileAppPingStop,
    /// Whether the way out passes this stop.
    pub out: bool,
    /// Whether the way back passes this stop.
    pub back: bool,
    /// The repeaters a lookup of this row's repeater can be steered
    /// through, nearest this phone first. Absent when the route to it is
    /// unknown, and on a row that is not a repeater.
    pub lookup_route: Option<Vec<RepeaterHintRecord>>,
}

/// Which way a hop was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileAppPingDirection {
    Out,
    Back,
}

/// How a hop's receiver heard it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileAppPingReading {
    /// Measured off the air: at least one of the two is present.
    Heard {
        rssi_dbm: Option<i16>,
        snr_centibels: Option<i16>,
    },
    /// Received over a point-to-point link, which measures nothing.
    Bridged,
    /// The trace named the hop without its signal.
    NoReading,
}

/// One transmission of either leg.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileAppPingHopRecord {
    pub direction: MobileAppPingDirection,
    /// The hop's place in its leg, counted from the leg's sender: the first
    /// hop is 1. Absent when the leg's length is unknown.
    pub number: Option<u8>,
    /// The row of the stop that heard it.
    pub heard_by: u32,
    /// The gap it is drawn in, just before the stop that heard it: gap `n`
    /// lies between rows `n - 1` and `n`.
    pub gap: u32,
    pub reading: MobileAppPingReading,
}

/// The stretch of a leg its trace lost.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileAppPingLostRecord {
    pub from_row: u32,
    pub to_row: u32,
    /// Repeaters it crossed that no trace names, when the hop count says.
    pub unnamed: Option<u8>,
}

/// Both ways a ping crossed.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileAppPingPathRecord {
    /// Top to bottom: this phone, the repeaters, then the peer.
    pub rows: Vec<MobileAppPingRowRecord>,
    /// The way out's hops in the order they were sent, then the way back's.
    /// A hop whose sender lies in a lost stretch is left out.
    pub hops: Vec<MobileAppPingHopRecord>,
    pub out_lost: Option<MobileAppPingLostRecord>,
    pub back_lost: Option<MobileAppPingLostRecord>,
    /// Whether the peer reported the way out.
    pub out_reported: bool,
    /// Hops the way out took, when known.
    pub out_hops: Option<u8>,
    /// Hops the way back took, when known.
    pub back_hops: Option<u8>,
}

/// Lays out a ping's way back and, when the peer reported it, its way out.
/// A hint that does not render is left out, with its reading.
#[uniffi::export]
pub fn ping_path(
    back: MobileMeshPingLegRecord,
    out: Option<MobileMeshPingLegRecord>,
) -> MobileAppPingPathRecord {
    let back = Leg::new(&back);
    let out = out.as_ref().map(Leg::new);
    let path = PingPath::new(back.trace(), out.as_ref().map(Leg::trace));
    let rows = (0..path.rows.len())
        .zip(path.rows.iter())
        .map(|(index, row)| MobileAppPingRowRecord {
            stop: match row.stop {
                Stop::Local => MobileAppPingStop::ThisPhone,
                Stop::Repeater(hint) => MobileAppPingStop::Repeater {
                    hint: hint_record(hint),
                },
                Stop::Peer => MobileAppPingStop::Peer,
            },
            out: row.out,
            back: row.back,
            lookup_route: path
                .lookup_route(index)
                .map(|route| route.map(hint_record).collect()),
        })
        .collect();
    let hops = path
        .hops
        .iter()
        .map(|hop| MobileAppPingHopRecord {
            direction: match hop.direction {
                Direction::Out => MobileAppPingDirection::Out,
                Direction::Back => MobileAppPingDirection::Back,
            },
            number: hop.number,
            heard_by: u32::from(hop.heard_by),
            gap: u32::from(hop.gap()),
            reading: match hop.reading {
                Reading::Heard {
                    rssi_dbm,
                    snr_centibels,
                } => MobileAppPingReading::Heard {
                    rssi_dbm,
                    snr_centibels,
                },
                Reading::Bridged => MobileAppPingReading::Bridged,
                Reading::Unknown => MobileAppPingReading::NoReading,
            },
        })
        .collect();
    let lost = |lost: umsh_node::ping_path::Lost| MobileAppPingLostRecord {
        from_row: u32::from(lost.from_row),
        to_row: u32::from(lost.to_row),
        unnamed: lost.unnamed,
    };
    MobileAppPingPathRecord {
        rows,
        hops,
        out_lost: path.out_lost.map(lost),
        back_lost: path.back_lost.map(lost),
        out_reported: path.out_reported,
        out_hops: path.out_hops,
        back_hops: path.back_hops,
    }
}

fn hint_record(hint: RepeaterHint) -> RepeaterHintRecord {
    RepeaterHintRecord {
        bytes: hint.0.to_vec(),
        text: repeater_hint_text(&hint.0).unwrap_or_default(),
    }
}

/// A leg record as the layout reads it: hints that render, each with its
/// reading when the trace carried one for every hint.
struct Leg<'a> {
    record: &'a MobileMeshPingLegRecord,
    hints: Vec<RepeaterHint>,
    signal: Vec<HopSignal>,
}

impl<'a> Leg<'a> {
    fn new(record: &'a MobileMeshPingLegRecord) -> Self {
        let paired = record.trace_signal.len() == record.route_hints.len();
        let mut hints = Vec::with_capacity(record.route_hints.len());
        let mut signal = Vec::new();
        for (index, bytes) in record.route_hints.iter().enumerate() {
            let Some(hint) = <[u8; 2]>::try_from(bytes.as_slice())
                .ok()
                .map(RepeaterHint)
                .filter(|hint| repeater_hint_text(&hint.0).is_some())
            else {
                log::warn!("a ping's repeater hint does not render");
                continue;
            };
            hints.push(hint);
            if let Some(entry) = record.trace_signal.get(index).filter(|_| paired) {
                signal.push(hop_signal(entry));
            }
        }
        Self {
            record,
            hints,
            signal,
        }
    }

    fn trace(&self) -> LegTrace<'_> {
        LegTrace {
            hop_count: self.record.hop_count,
            hints: &self.hints,
            signal: &self.signal,
            truncated: self.record.truncated,
            last_rssi_dbm: self.record.rssi_dbm,
            last_snr_centibels: self.record.snr_centibels,
        }
    }
}

fn hop_signal(entry: &MobileTraceSignalRecord) -> HopSignal {
    match (entry.rssi_dbm, entry.snr_centibels) {
        (None, None) => HopSignal::POINT_TO_POINT,
        (rssi_dbm, snr_centibels) => HopSignal::new(
            rssi_dbm.unwrap_or_default(),
            snr_centibels.unwrap_or_default(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leg(hints: &[&[u8]], signal: &[(Option<i16>, Option<i16>)]) -> MobileMeshPingLegRecord {
        MobileMeshPingLegRecord {
            hop_count: Some(hints.len() as u8 + 1),
            route_hints: hints.iter().map(|hint| hint.to_vec()).collect(),
            trace_signal: signal
                .iter()
                .map(|&(rssi_dbm, snr_centibels)| MobileTraceSignalRecord {
                    rssi_dbm,
                    snr_centibels,
                })
                .collect(),
            truncated: false,
            rssi_dbm: Some(-97),
            snr_centibels: Some(65),
        }
    }

    fn hint(bytes: [u8; 2]) -> RepeaterHintRecord {
        RepeaterHintRecord {
            bytes: bytes.to_vec(),
            text: repeater_hint_text(&bytes).unwrap(),
        }
    }

    /// Spencer Butte both ways, then Gillespie Butte out and Mt Pisgah
    /// back.
    #[test]
    fn a_ping_path_record_renders_rows_and_lookup_routes() {
        const SB: [u8; 2] = [0x5B, 0x01];
        const GB: [u8; 2] = [0x6B, 0x02];
        const MP: [u8; 2] = [0x3F, 0x03];
        let path = ping_path(
            leg(&[&SB, &MP], &[(Some(-108), Some(-25)), (None, None)]),
            Some(leg(&[&SB, &GB], &[])),
        );
        let stops: Vec<_> = path.rows.iter().map(|row| row.stop.clone()).collect();
        assert_eq!(
            stops,
            [
                MobileAppPingStop::ThisPhone,
                MobileAppPingStop::Repeater { hint: hint(SB) },
                MobileAppPingStop::Repeater { hint: hint(GB) },
                MobileAppPingStop::Repeater { hint: hint(MP) },
                MobileAppPingStop::Peer,
            ]
        );
        let routes: Vec<_> = path
            .rows
            .iter()
            .map(|row| row.lookup_route.clone())
            .collect();
        assert_eq!(
            routes,
            [
                None,
                Some(vec![]),
                Some(vec![hint(SB)]),
                Some(vec![hint(SB)]),
                None
            ]
        );
        assert_eq!(
            (
                path.rows[2].out,
                path.rows[2].back,
                path.rows[3].out,
                path.rows[3].back
            ),
            (true, false, false, true)
        );
        // Back hop 1, from the peer into Mt Pisgah, came over a bridge; hop
        // 2 into Spencer Butte was heard off the air.
        let back: Vec<_> = path
            .hops
            .iter()
            .filter(|hop| hop.direction == MobileAppPingDirection::Back)
            .map(|hop| (hop.number, hop.heard_by, hop.gap, hop.reading))
            .collect();
        assert_eq!(
            back,
            [
                (Some(1), 3, 4, MobileAppPingReading::Bridged),
                (
                    Some(2),
                    1,
                    2,
                    MobileAppPingReading::Heard {
                        rssi_dbm: Some(-108),
                        snr_centibels: Some(-25),
                    }
                ),
                (
                    Some(3),
                    0,
                    1,
                    MobileAppPingReading::Heard {
                        rssi_dbm: Some(-97),
                        snr_centibels: Some(65),
                    }
                ),
            ]
        );
        assert!(
            path.hops
                .iter()
                .filter(|hop| hop.direction == MobileAppPingDirection::Out)
                .take(2)
                .all(|hop| hop.reading == MobileAppPingReading::NoReading)
        );
        assert!(path.out_reported);
        assert_eq!((path.out_hops, path.back_hops), (Some(3), Some(3)));
    }

    /// A hint the record can't hold as a repeater hint is left out with its
    /// reading, so the readings stay paired with the hints that remain.
    #[test]
    fn a_hint_that_does_not_render_drops_with_its_reading() {
        let mut back = leg(
            &[&[0x5B, 0x01], &[0x01, 0x02, 0x03], &[0x3F, 0x03]],
            &[
                (Some(-101), Some(80)),
                (Some(-50), Some(10)),
                (Some(-103), Some(20)),
            ],
        );
        back.hop_count = Some(4);
        let path = ping_path(back, None);
        assert_eq!(path.rows.len(), 4);
        let readings: Vec<_> = path
            .hops
            .iter()
            .map(|hop| (hop.heard_by, hop.reading))
            .collect();
        assert_eq!(
            readings,
            [
                (
                    1,
                    MobileAppPingReading::Heard {
                        rssi_dbm: Some(-101),
                        snr_centibels: Some(80),
                    }
                ),
                (
                    0,
                    MobileAppPingReading::Heard {
                        rssi_dbm: Some(-97),
                        snr_centibels: Some(65),
                    }
                ),
            ]
        );
        // The count still says four hops, so one repeater is unnamed.
        assert_eq!(path.back_lost.unwrap().unnamed, Some(1));
        assert!(!path.out_reported);
    }
}
