//! Reading a Route Report (UEP-0016 § Reading a Report): what the echo of
//! this node's own packet says about the way to the node that reported it.
//!
//! The echoed trace was written along the way out, most recent hop first:
//! entry `i` is how repeater `R_i` heard the node before it, `R_0` being
//! this node, and the report's own signal is how its sender heard the last
//! of them. Every reading is of the direction this node sends in.

#[cfg(feature = "route-report-requester")]
use umsh_core::route_report::RouteReport;
use umsh_core::{PayloadType, route_report::ROUTE_REPORT_REQUEST_ID};

#[cfg(feature = "route-report-requester")]
pub(crate) use reading::*;

/// The Route Report a MAC command payload carries, if it is one. Its
/// fields are ignored when it is short or malformed, so it is then no
/// report at all.
#[cfg(feature = "route-report-requester")]
pub(crate) fn route_report_in(payload: &[u8]) -> Option<RouteReport<'_>> {
    match payload {
        [payload_type, command @ ..] if *payload_type == PayloadType::MacCommand as u8 => {
            RouteReport::parse(command)
        }
        _ => None,
    }
}

/// Whether a payload is a Route Report Request. Bytes past the command are
/// filler.
pub(crate) fn is_route_report_request(payload: &[u8]) -> bool {
    matches!(
        payload,
        [payload_type, ROUTE_REPORT_REQUEST_ID, ..]
            if *payload_type == PayloadType::MacCommand as u8
    )
}

/// Whether a payload is a Route Report, whether or not its fields parse.
#[cfg(feature = "route-reports-unsolicited")]
pub(crate) fn is_route_report(payload: &[u8]) -> bool {
    matches!(
        payload,
        [payload_type, umsh_core::route_report::ROUTE_REPORT_ID, ..]
            if *payload_type == PayloadType::MacCommand as u8
    )
}

/// What a report says, for a node that learns from one.
#[cfg(feature = "route-report-requester")]
mod reading {
    use heapless::Vec;
    use umsh_core::{
        FloodHops, ParsedOptions, RegionList, RegionOption, RepeaterHint,
        options::{HopSignal, TraceRef},
        route_report::RouteReport,
    };

    use crate::peers::{CachedRoute, FarHop};
    use crate::route_score::{Hop, path_score};

    /// A forward path a report traced: its repeaters in sending order, nearest
    /// first, scored two ways.
    pub(crate) struct ReportedPath {
        pub hints: Vec<RepeaterHint, { CachedRoute::MAX_HINTS }>,
        /// Scored as a route learned from a peer's own trace is: the first hop
        /// as measured, since it was measured leaving this node, and every hop
        /// past it charged as if measured only toward this node. A reported
        /// path displaces a held one on what it measured, not on the direction
        /// it was measured in.
        pub comparable: i16,
        /// Scored on what was measured, every hop in the direction this node
        /// sends: how candidate routes, which only ever compete among
        /// themselves, are ranked.
        pub forward: i16,
    }

    /// The forward path a report's complete trace names, or `None` for a
    /// report with no trace, a truncated one, or more than a route can hold.
    /// No hints means its sender heard this node directly. `trace` is the
    /// report's echoed trace.
    pub(crate) fn reported_path(
        report: &RouteReport<'_>,
        trace: Option<TraceRef<'_>>,
    ) -> Option<ReportedPath> {
        let trace = trace?;
        // Oldest first: the trace's order reversed.
        let mut hints = Vec::new();
        for hint in trace.complete_hints()?.rev() {
            hints.push(hint).ok()?;
        }
        // The trace's entries, most recent first, then the reporter's own
        // reception: the hop into the first repeater is the trace's last
        // entry, or the reporter's reception when nothing forwarded the copy.
        let first = trace.len().saturating_sub(1);
        let signals = || {
            trace
                .entries()
                .map(|entry| entry.signal)
                .chain(core::iter::once(Some(report.signal())))
        };
        let hop = |signal: Option<HopSignal>, outbound: bool| match signal {
            None => Hop::Unmeasured,
            Some(signal) if outbound => Hop::from_reported_entry(signal),
            Some(signal) => Hop::from_trace_entry(signal),
        };
        Some(ReportedPath {
            hints,
            comparable: path_score(
                signals()
                    .enumerate()
                    .map(|(index, signal)| hop(signal, index == first)),
            ),
            forward: path_score(signals().map(|signal| hop(signal, true))),
        })
    }

    /// What a report with no complete trace says (UEP-0016 § Reading a Report,
    /// cases 2 to 5).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(crate) enum ReportedReach {
        /// Its sender heard this node's own transmission, as `signal`.
        Direct { signal: HopSignal },
        /// Its sender took the copy from `far`, heard as `signal`: the last hop
        /// of whatever route ends there.
        LastHop { far: FarHop, signal: HopSignal },
        /// The copy flooded this far, with no path named.
        Flood {
            flood_hops: u8,
            /// The echoed Region option's list: none for an intent or no
            /// option, as for a flood distance learned off the air.
            regions: RegionList,
        },
    }

    /// What a report says when its echo holds no complete trace.
    ///
    /// A truncated trace names the repeater its sender heard. A copy that
    /// followed this node's source route without a trace reached its sender
    /// from the end of `followed`, the route the acknowledged attempt took,
    /// when nothing flooded it past there. A copy with flood hops and no
    /// route flooded that far; one with neither came straight off this node's
    /// transmitter. `echoed` and `trace` are the report's echoed options and
    /// trace.
    pub(crate) fn reported_reach(
        report: &RouteReport<'_>,
        echoed: &ParsedOptions,
        trace: Option<TraceRef<'_>>,
        followed: Option<FarHop>,
    ) -> Option<ReportedReach> {
        let signal = report.signal();
        if let Some(trace) = trace {
            if trace.is_complete() {
                return None;
            }
            let far = FarHop::Repeater(trace.entries().next()?.hint);
            return Some(ReportedReach::LastHop { far, signal });
        }
        let accumulated = report.fhops().map_or(0, FloodHops::accumulated);
        if echoed.source_route.is_some() {
            return (accumulated == 0)
                .then_some(followed)
                .flatten()
                .map(|far| ReportedReach::LastHop { far, signal });
        }
        if accumulated == 0 {
            return Some(ReportedReach::Direct { signal });
        }
        Some(ReportedReach::Flood {
            flood_hops: accumulated,
            regions: match echoed.region {
                Some(RegionOption::List(list)) => list,
                Some(RegionOption::Intent(_)) | None => RegionList::new(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "route-report-requester")]
    use crate::{
        peers::FarHop,
        route_score::{Hop, path_score},
    };
    #[cfg(feature = "route-report-requester")]
    use umsh_core::{RegionList, RepeaterHint, options::HopSignal};

    #[cfg(feature = "route-report-requester")]
    fn path_of(report: &RouteReport<'_>) -> Option<ReportedPath> {
        reported_path(report, report.trace())
    }

    #[cfg(feature = "route-report-requester")]
    fn reach_of(report: &RouteReport<'_>, followed: Option<FarHop>) -> Option<ReportedReach> {
        reported_reach(report, &report.echoed(), report.trace(), followed)
    }

    /// The accepted-copy vector of UEP-0016 Appendix A § Route Reports.
    #[cfg(feature = "route-report-requester")]
    const ACCEPTED: [u8; 21] = [
        0x0F, 0x61, 0x19, 0x03, 0x03, 0x7C, 0xF8, 0x0C, 0x65, 0xEF, 0x20, 0x12, 0x00, 0x00, 0xC0,
        0x50, 0x5A, 0x1E, 0x42, 0x78, 0x53,
    ];

    #[cfg(feature = "route-report-requester")]
    #[test]
    fn the_forward_route_is_the_echoed_trace_reversed() {
        let report = RouteReport::parse(&ACCEPTED).unwrap();
        let path = path_of(&report).unwrap();
        assert_eq!(
            path.hints.as_slice(),
            [
                RepeaterHint([0xC0, 0x50]),
                RepeaterHint([0x20, 0x12]),
                RepeaterHint([0xF8, 0x0C]),
            ]
        );
        // R1 heard us at −90 / 7.5, R2 over a point-to-point link, R3 heard
        // R2 at −101 / −4.25, and the reporter heard R3 at −97 / 6.25.
        let expected_forward = path_score([
            Hop::Outbound(75),
            Hop::PointToPoint,
            Hop::Outbound(-43),
            Hop::Outbound(63),
        ]);
        assert_eq!(path.forward, expected_forward);
        let expected_comparable = path_score([
            Hop::Outbound(75),
            Hop::PointToPoint,
            Hop::Inbound(-43),
            Hop::Inbound(63),
        ]);
        assert_eq!(path.comparable, expected_comparable);
        assert!(path.forward > path.comparable);
        assert_eq!(reach_of(&report, None), None);
    }

    #[cfg(feature = "route-report-requester")]
    #[test]
    fn a_report_heard_directly_names_the_reporter_as_the_far_end() {
        let report = RouteReport::parse(&[0x0F, 0x4B, 0x28, 0x00, 0x02]).unwrap();
        assert!(path_of(&report).is_none());
        assert_eq!(
            reach_of(&report, None),
            Some(ReportedReach::Direct {
                signal: HopSignal::new(-75, 100),
            })
        );
        // An empty complete trace is the same path, scored on the one hop.
        let report = RouteReport::parse(&[0x0F, 0x4B, 0x28, 0x00, 0x02, 0x70]).unwrap();
        let path = path_of(&report).unwrap();
        assert!(path.hints.is_empty());
        assert_eq!(path.comparable, path_score([Hop::Outbound(100)]));
    }

    #[cfg(feature = "route-report-requester")]
    #[test]
    fn a_truncated_trace_names_only_the_last_hop() {
        let report =
            RouteReport::parse(&[0x0F, 0x61, 0x19, 0x03, 0x03, 0x73, 0xFF, 0xF8, 0x0C]).unwrap();
        assert!(path_of(&report).is_none());
        assert_eq!(
            reach_of(&report, None),
            Some(ReportedReach::LastHop {
                far: FarHop::Repeater(RepeaterHint([0xF8, 0x0C])),
                signal: HopSignal::new(-97, 63),
            })
        );
    }

    #[cfg(feature = "route-report-requester")]
    #[test]
    fn a_routed_copy_without_a_trace_ends_where_the_route_did() {
        // An emptied Source Route, no flood past it.
        let report = RouteReport::parse(&[0x0F, 0x61, 0x19, 0x00, 0x01, 0x30]).unwrap();
        let far = FarHop::Repeater(RepeaterHint([0x20, 0x12]));
        assert_eq!(
            reach_of(&report, Some(far)),
            Some(ReportedReach::LastHop {
                far,
                signal: HopSignal::new(-97, 63),
            })
        );
        // Flooded past the route's end: only the hop count is known.
        let report = RouteReport::parse(&[0x0F, 0x61, 0x19, 0x02, 0x01, 0x30]).unwrap();
        assert_eq!(reach_of(&report, Some(far)), None);
    }

    #[cfg(feature = "route-report-requester")]
    #[test]
    fn flood_hops_alone_give_a_flood_distance_and_its_regions() {
        let report = RouteReport::parse(&[0x0F, 0x61, 0x19, 0x02, 0x01, 0xB2, 0x78, 0x53]).unwrap();
        assert_eq!(
            reach_of(&report, None),
            Some(ReportedReach::Flood {
                flood_hops: 2,
                regions: RegionList::one([0x78, 0x53]),
            })
        );
    }

    #[test]
    fn requests_and_reports_are_told_apart() {
        assert!(is_route_report_request(&[0x02, 0x0E]));
        assert!(is_route_report_request(&[0x02, 0x0E, 0x00, 0x00]));
        assert!(!is_route_report_request(&[0x02, 0x0F]));
        assert!(!is_route_report_request(&[0x01, 0x0E]));
    }

    #[cfg(feature = "route-report-requester")]
    #[test]
    fn a_report_is_read_from_a_mac_command_payload() {
        assert!(route_report_in(&[0x02, 0x0F]).is_none(), "too short");
        let mut payload = [0u8; 22];
        payload[0] = 0x02;
        payload[1..].copy_from_slice(&ACCEPTED);
        assert!(route_report_in(&payload).is_some());
        payload[0] = 0x01;
        assert!(route_report_in(&payload).is_none());
    }
}
