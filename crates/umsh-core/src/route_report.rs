//! Route Report Request (MAC command 14) and Route Report (15), UEP-0016
//! § Route Reports.
//!
//! A Route Report tells the sender of a packet how its destination heard
//! it: the signal of the last hop, the copy's `FHOPS` byte, and the copy's
//! dynamic options, its Trace among them. The forward path comes back in the
//! exchange that confirms delivery.
//!
//! ```text
//! +------------+------+-----+-------+-------+----------------+
//! | COMMAND ID | RSSI | SNR | FHOPS | FLAGS | ECHOED OPTIONS |
//! |    0x0F    | 1 B  | 1 B |  1 B  |  1 B  |      0+ B      |
//! +------------+------+-----+-------+-------+----------------+
//! ```
//!
//! A Route Report Request is its command ID alone, `0x0E`, plus any filler
//! the receiver ignores.

use crate::options::{
    HopSignal, OptionDecoder, OptionEncoder, ShortenedTrace, TraceRef, encoded_len, record_len,
};
use crate::{FloodHops, OptionNumber, ParsedOptions};

/// The command ID of a Route Report Request.
pub const ROUTE_REPORT_REQUEST_ID: u8 = 14;

/// The command ID of a Route Report.
pub const ROUTE_REPORT_ID: u8 = 15;

/// A report's fixed fields, from its command ID through `FLAGS`.
pub const ROUTE_REPORT_FIXED_LEN: usize = 5;

/// `FLAGS` bit `H`: the copy carried `FHOPS`.
pub const FLAG_HAS_FHOPS: u8 = 1 << 0;
/// `FLAGS` bit `A`: the copy is the one replay detection accepted.
pub const FLAG_ACCEPTED: u8 = 1 << 1;
/// `FLAGS` bit `P`: some echoed options were left out to fit the frame.
pub const FLAG_PARTIAL: u8 = 1 << 2;

/// A received Route Report, borrowing its echoed options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteReport<'a> {
    signal: HopSignal,
    fhops: u8,
    flags: u8,
    echo: &'a [u8],
}

impl<'a> RouteReport<'a> {
    /// Parse a Route Report from its command ID on.
    ///
    /// `None` when `command` is not a Route Report, is shorter than its
    /// fixed fields, or its echoed options are malformed; the receiver then
    /// ignores the report's fields. The echoed options run to the end of the
    /// command, so an end-of-options marker among them is malformed.
    pub fn parse(command: &'a [u8]) -> Option<Self> {
        match command {
            [ROUTE_REPORT_ID, body @ ..] => Self::from_body(body),
            _ => None,
        }
    }

    /// Parse a Route Report from the bytes that follow its command ID, as
    /// [`Self::parse`] does.
    pub fn from_body(body: &'a [u8]) -> Option<Self> {
        let [rssi, snr, fhops, flags, echo @ ..] = body else {
            return None;
        };
        let mut decoder = OptionDecoder::new(echo);
        loop {
            let at = decoder.position();
            match decoder.next() {
                Some(Ok(_)) => {}
                Some(Err(_)) => return None,
                None if at == echo.len() => break,
                None => return None,
            }
        }
        Some(Self {
            signal: HopSignal::from_bytes([*rssi, *snr]),
            fhops: *fhops,
            flags: *flags,
            echo,
        })
    }

    /// How the reporter heard the reported copy.
    pub fn signal(&self) -> HopSignal {
        self.signal
    }

    /// The copy's `FHOPS` byte, when it carried one (`H` set).
    pub fn fhops(&self) -> Option<FloodHops> {
        (self.flags & FLAG_HAS_FHOPS != 0).then_some(FloodHops(self.fhops))
    }

    /// Whether the copy is the one the reporter's replay detection accepted
    /// (`A`).
    pub fn accepted(&self) -> bool {
        self.flags & FLAG_ACCEPTED != 0
    }

    /// Whether the reporter left some echoed options out (`P`).
    pub fn partial(&self) -> bool {
        self.flags & FLAG_PARTIAL != 0
    }

    /// The echoed options block, which carries Packet Options numbers.
    pub fn echo(&self) -> &'a [u8] {
        self.echo
    }

    /// The echoed options, in their received order.
    pub fn options(&self) -> impl Iterator<Item = (u16, &'a [u8])> + 'a {
        OptionDecoder::new(self.echo).map_while(Result::ok)
    }

    /// The echoed options, read as a packet's options are. Ranges index
    /// [`Self::echo`].
    pub fn echoed(&self) -> ParsedOptions {
        ParsedOptions::extract(self.echo, 0..self.echo.len()).unwrap_or_default()
    }

    /// The echoed trace, when the copy carried a well-formed one.
    pub fn trace(&self) -> Option<TraceRef<'a>> {
        self.echoed().trace(self.echo)
    }

    /// The reported copy's path hop count (UEP-0016 § Reading a Trace): a
    /// complete trace's entries plus one, or `FHOPS_ACC + 1` if larger;
    /// `FHOPS_ACC + 1` with no complete trace and no Source Route; `None`
    /// with no complete trace and a Source Route, even an empty one.
    pub fn path_hop_count(&self) -> Option<u8> {
        let flooded = self.fhops().map_or(0, FloodHops::accumulated);
        let echoed = self.echoed();
        match echoed.trace(self.echo).filter(TraceRef::is_complete) {
            Some(trace) => Some(
                u8::try_from(trace.len())
                    .unwrap_or(u8::MAX)
                    .max(flooded)
                    .saturating_add(1),
            ),
            None if echoed.source_route.is_some() => None,
            None => Some(flooded.saturating_add(1)),
        }
    }
}

/// The copy a Route Report describes, as its reporter received it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportedCopy<'a> {
    /// How the reporter heard the copy. [`HopSignal::POINT_TO_POINT`] only
    /// for a copy that arrived on a shared medium or a point-to-point link.
    pub signal: HopSignal,
    /// The copy's `FHOPS` byte, when it carried one.
    pub fhops: Option<FloodHops>,
    /// Whether the copy is the one replay detection accepted.
    pub accepted: bool,
    /// The copy's options block as received. Only its dynamic options are
    /// echoed.
    pub options: &'a [u8],
}

/// Which dynamic options a report echoes, from all of them down to what
/// routing needs (UEP-0016 § Fitting the Frame).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Echo {
    All,
    Recognized,
    Routing,
}

impl Echo {
    fn includes(self, option: OptionNumber) -> bool {
        option.is_dynamic()
            && match self {
                Self::All => true,
                Self::Recognized => !matches!(option, OptionNumber::Unknown(_)),
                Self::Routing => matches!(
                    option,
                    OptionNumber::Trace
                        | OptionNumber::SourceRoute
                        | OptionNumber::Region
                        | OptionNumber::RouteRetry
                ),
            }
    }
}

impl ReportedCopy<'_> {
    /// Encode a Route Report about this copy, from its command ID on, into
    /// `out`, whose length is the room the report may take. Returns the
    /// report's length, or `None` when it does not fit or the options block
    /// is malformed.
    ///
    /// When the whole echo does not fit, the steps of UEP-0016 § Fitting the
    /// Frame apply in order: echoed options the reporter does not recognize
    /// are left out (`P`); the trace is shortened, adding no hop of the
    /// reporter's own, to the hints-only form, then the truncated form with
    /// the most recent hints that fit, then a lone `0xFF`; then every option
    /// but Trace, Source Route, Region, and Route Retry is left out
    /// (`P`), and the trace takes the longest form that then fits. Leaving
    /// out the report's own Trace option, and answering with a MAC ack
    /// instead, are the caller's.
    // Out of line: inlined into the MAC's report builder, it took more
    // flash on the nRF52 images.
    #[inline(never)]
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let room = out.len().checked_sub(ROUTE_REPORT_FIXED_LEN)?;
        for echo in [Echo::All, Echo::Recognized, Echo::Routing] {
            // Measure everything but the first trace, whose form is chosen
            // to fit what is left.
            let mut last = 0;
            let mut others = 0;
            let mut trace = None;
            let partial = walk(self.options, echo, |number, value, first_trace| {
                let delta = number - last;
                last = number;
                if first_trace && let Some(parsed) = TraceRef::parse(value) {
                    trace = Some((parsed, delta, value.len()));
                } else {
                    others += record_len(delta, value.len());
                }
                Some(())
            })?;
            let Some(budget) = room.checked_sub(others) else {
                continue;
            };
            let shortened = match trace {
                None => None,
                Some((parsed, delta, whole)) => {
                    // `shortened` budgets a record whose delta fits the
                    // nibble, so any extended delta comes out first.
                    let Some(budget) = budget.checked_sub(encoded_len(delta)) else {
                        continue;
                    };
                    match parsed.shortened(budget) {
                        // The trace is shortened only once unrecognized
                        // options are out.
                        Some(fit) if echo != Echo::All || fit.len() == whole => Some(fit),
                        _ => continue,
                    }
                }
            };
            return self.write(out, echo, partial, shortened);
        }
        None
    }

    fn write(
        &self,
        out: &mut [u8],
        echo: Echo,
        partial: bool,
        trace: Option<ShortenedTrace<'_>>,
    ) -> Option<usize> {
        let signal = self.signal.as_bytes();
        let mut flags = 0;
        if self.fhops.is_some() {
            flags |= FLAG_HAS_FHOPS;
        }
        if self.accepted {
            flags |= FLAG_ACCEPTED;
        }
        if partial {
            flags |= FLAG_PARTIAL;
        }
        let (fixed, rest) = out.split_at_mut(ROUTE_REPORT_FIXED_LEN);
        fixed.copy_from_slice(&[
            ROUTE_REPORT_ID,
            signal[0],
            signal[1],
            self.fhops.map_or(0, |fhops| fhops.0),
            flags,
        ]);
        let mut encoder = OptionEncoder::new(rest);
        walk(self.options, echo, |number, value, first_trace| {
            match trace {
                Some(trace) if first_trace => {
                    trace.write(encoder.slot(number, trace.len()).ok()?);
                }
                _ => encoder.put(number, value).ok()?,
            }
            Some(())
        })?;
        Some(ROUTE_REPORT_FIXED_LEN + encoder.finish())
    }
}

/// Call `each` with every option of `options` that `echo` includes, in
/// order, with whether it is the block's first Trace option. Returns whether
/// some dynamic option was left out, or `None` when `options` is malformed
/// or `each` fails.
fn walk<'a>(
    options: &'a [u8],
    echo: Echo,
    mut each: impl FnMut(u16, &'a [u8], bool) -> Option<()>,
) -> Option<bool> {
    let mut left_out = false;
    let mut seen_trace = false;
    for entry in OptionDecoder::new(options) {
        let (number, value) = entry.ok()?;
        let option = OptionNumber::from(number);
        let first_trace = option == OptionNumber::Trace && !seen_trace;
        seen_trace |= option == OptionNumber::Trace;
        if echo.includes(option) {
            each(number, value, first_trace)?;
        } else {
            left_out |= option.is_dynamic();
        }
    }
    Some(left_out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RepeaterHint;
    use crate::options::TraceForm;

    /// The trace R3's forward of the UEP-0016 beacon vector carries: R3,
    /// R2 over a point-to-point link, R1.
    const TRACE: [u8; 12] = [
        0xF8, 0x0C, 0x65, 0xEF, 0x20, 0x12, 0x00, 0x00, 0xC0, 0x50, 0x5A, 0x1E,
    ];
    const SJC: [u8; 2] = [0x78, 0x53];

    fn options(build: impl FnOnce(&mut OptionEncoder<'_>)) -> Vec<u8> {
        let mut buf = [0u8; 255];
        let mut encoder = OptionEncoder::new(&mut buf);
        build(&mut encoder);
        let len = encoder.finish();
        buf[..len].to_vec()
    }

    fn encode(copy: &ReportedCopy<'_>, room: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; room];
        let len = copy.encode(&mut out)?;
        assert!(len <= room);
        Some(out[..len].to_vec())
    }

    /// UEP-0016 Appendix A § Route Reports, along the R1–R3 path.
    #[test]
    fn spec_vectors() {
        let received = options(|enc| {
            // A static option is never echoed.
            enc.put(4, &[0x0E, 0xA0]).unwrap();
            enc.put(7, &TRACE).unwrap();
            enc.put(11, &SJC).unwrap();
        });
        let accepted = ReportedCopy {
            signal: HopSignal::new(-97, 62),
            fhops: FloodHops::new(0, 3),
            accepted: true,
            options: &received,
        };
        let accepted_vector = [
            0x0F, 0x61, 0x19, 0x03, 0x03, 0x7C, 0xF8, 0x0C, 0x65, 0xEF, 0x20, 0x12, 0x00, 0x00,
            0xC0, 0x50, 0x5A, 0x1E, 0x42, 0x78, 0x53,
        ];
        assert_eq!(encode(&accepted, 255).unwrap(), accepted_vector);

        let report = RouteReport::parse(&accepted_vector).unwrap();
        assert_eq!(report.signal().rssi_dbm(), Some(-97));
        assert_eq!(report.signal().snr_centibels(), Some(63));
        let fhops = report.fhops().unwrap();
        assert_eq!((fhops.remaining(), fhops.accumulated()), (0, 3));
        assert!(report.accepted() && !report.partial());
        assert_eq!(
            report.echoed().region,
            Some(crate::RegionOption::List(crate::RegionList::one(SJC)))
        );
        assert_eq!(report.echoed().route_retry_count, 0);
        // The forward route is the trace reversed, and each entry is the
        // forward reading of the hop into its writer.
        let trace = report.trace().unwrap();
        let mut forward: Vec<_> = trace.complete_hints().unwrap().collect();
        forward.reverse();
        assert_eq!(
            forward,
            [
                RepeaterHint([0xC0, 0x50]),
                RepeaterHint([0x20, 0x12]),
                RepeaterHint([0xF8, 0x0C]),
            ]
        );
        let signals: Vec<_> = trace.entries().map(|entry| entry.signal.unwrap()).collect();
        assert_eq!(signals[2].rssi_dbm(), Some(-90));
        assert_eq!(signals[2].snr_centibels(), Some(75));
        assert!(signals[1].is_point_to_point());
        assert_eq!(signals[0].rssi_dbm(), Some(-101));
        assert_eq!(signals[0].snr_centibels(), Some(-43));

        // The same report with room for the hints-only trace alone.
        let hints_only_vector = [
            0x0F, 0x61, 0x19, 0x03, 0x03, 0x77, 0xFE, 0xF8, 0x0C, 0x20, 0x12, 0xC0, 0x50, 0x42,
            0x78, 0x53,
        ];
        assert_eq!(
            encode(&accepted, hints_only_vector.len()).unwrap(),
            hints_only_vector
        );
        let report = RouteReport::parse(&hints_only_vector).unwrap();
        assert!(!report.partial());
        assert_eq!(report.trace().unwrap().form(), TraceForm::HintsOnly);

        // Heard directly, without FHOPS.
        let direct = ReportedCopy {
            signal: HopSignal::new(-75, 100),
            fhops: None,
            accepted: true,
            options: &[],
        };
        let direct_vector = [0x0F, 0x4B, 0x28, 0x00, 0x02];
        assert_eq!(encode(&direct, 255).unwrap(), direct_vector);
        let report = RouteReport::parse(&direct_vector).unwrap();
        assert_eq!(report.fhops(), None);
        assert!(report.accepted() && report.echo().is_empty());
        assert_eq!(report.trace(), None);

        // A duplicate: the second retry's copy, not the accepted one.
        let received = options(|enc| {
            enc.put(6, &[0x02]).unwrap();
            enc.put(7, &TRACE).unwrap();
            enc.put(11, &SJC).unwrap();
        });
        let duplicate = ReportedCopy {
            accepted: false,
            options: &received,
            ..accepted
        };
        let duplicate_vector = [
            0x0F, 0x61, 0x19, 0x03, 0x01, 0x61, 0x02, 0x1C, 0xF8, 0x0C, 0x65, 0xEF, 0x20, 0x12,
            0x00, 0x00, 0xC0, 0x50, 0x5A, 0x1E, 0x42, 0x78, 0x53,
        ];
        assert_eq!(encode(&duplicate, 255).unwrap(), duplicate_vector);
        let report = RouteReport::parse(&duplicate_vector).unwrap();
        assert!(!report.accepted());
        assert_eq!(report.echoed().route_retry_count, 2);
        assert_eq!(report.trace().unwrap().len(), 3);
    }

    #[test]
    fn the_path_hop_count_reads_as_a_packets_does() {
        let report = |fhops, options: &[u8]| {
            let copy = ReportedCopy {
                signal: HopSignal::new(-80, 0),
                fhops,
                accepted: true,
                options,
            };
            encode(&copy, 255).unwrap()
        };
        let count = |bytes: &[u8]| RouteReport::parse(bytes).unwrap().path_hop_count();
        let traced = options(|enc| enc.put(7, &TRACE).unwrap());
        // Three entries, and a shorter flood count.
        assert_eq!(count(&report(FloodHops::new(0, 2), &traced)), Some(4));
        // A flood count past the trace's is the safer reading.
        assert_eq!(count(&report(FloodHops::new(0, 6), &traced)), Some(7));
        // No trace and no Source Route: the flood count, or heard directly.
        assert_eq!(count(&report(FloodHops::new(1, 2), &[])), Some(3));
        assert_eq!(count(&report(None, &[])), Some(1));
        // A Source Route, even an empty one, without a complete trace.
        let routed = options(|enc| enc.put(3, &[]).unwrap());
        assert_eq!(count(&report(FloodHops::new(0, 2), &routed)), None);
        let truncated = options(|enc| {
            enc.put(3, &[]).unwrap();
            enc.put(7, &[0xFF, 0xC0, 0x50]).unwrap();
        });
        assert_eq!(count(&report(None, &truncated)), None);
    }

    #[test]
    fn echoed_options_keep_their_order_numbers_and_repeats() {
        let received = options(|enc| {
            enc.put(2, &[0xAA]).unwrap();
            enc.put(3, &[0xC0, 0x50]).unwrap();
            enc.put(8, &[1, 2, 3, 4]).unwrap();
            enc.put(11, &SJC).unwrap();
            enc.put(11, &[0x52, 0x42]).unwrap();
            enc.put(300, &[0xBB]).unwrap();
            enc.put(302, &[0xCC]).unwrap();
        });
        let copy = ReportedCopy {
            signal: HopSignal::new(-80, 0),
            fhops: None,
            accepted: true,
            options: &received,
        };
        let report = encode(&copy, 255).unwrap();
        let report = RouteReport::parse(&report).unwrap();
        let echoed: Vec<_> = report.options().collect();
        assert_eq!(
            echoed,
            [
                (2, &[0xAA][..]),
                (3, &[0xC0, 0x50][..]),
                (11, &SJC[..]),
                (11, &[0x52, 0x42][..]),
                (302, &[0xCC][..]),
            ]
        );
        assert!(!report.partial());
    }

    fn sample_copy(received: &[u8]) -> ReportedCopy<'_> {
        ReportedCopy {
            signal: HopSignal::new(-97, 62),
            fhops: FloodHops::new(0, 3),
            accepted: true,
            options: received,
        }
    }

    #[test]
    fn unrecognized_options_are_left_out_first() {
        let received = options(|enc| {
            enc.put(2, &[0xAA; 6]).unwrap();
            enc.put(7, &TRACE).unwrap();
            enc.put(11, &SJC).unwrap();
        });
        let copy = sample_copy(&received);
        // FIXED 5 + `7C` trace 13 + `42 78 53` 3: no room for the 7 bytes
        // of option 2, and the trace keeps its signal.
        let report = encode(&copy, 21).unwrap();
        let report = RouteReport::parse(&report).unwrap();
        assert!(report.partial());
        assert_eq!(report.options().count(), 2);
        assert_eq!(report.trace().unwrap().form(), TraceForm::Signal);
        // With room for everything, nothing is left out.
        let report = encode(&copy, 28).unwrap();
        assert!(!RouteReport::parse(&report).unwrap().partial());
    }

    #[test]
    fn the_trace_degrades_one_form_at_a_time() {
        let received = options(|enc| {
            enc.put(7, &TRACE).unwrap();
            enc.put(11, &SJC).unwrap();
        });
        let copy = sample_copy(&received);
        let trace_value = |room: usize| {
            let report = encode(&copy, room)?;
            let report = RouteReport::parse(&report).unwrap();
            assert!(!report.partial(), "shortening the trace leaves nothing out");
            let (number, value) = report.options().next().unwrap();
            assert_eq!(number, 7);
            Some(value.to_vec())
        };
        // FIXED 5 and the region's 3 leave `room - 8` for the trace record.
        assert_eq!(trace_value(21).unwrap(), TRACE);
        assert_eq!(
            trace_value(20).unwrap(),
            [0xFE, 0xF8, 0x0C, 0x20, 0x12, 0xC0, 0x50]
        );
        assert_eq!(trace_value(16).unwrap().len(), 7);
        assert_eq!(trace_value(15).unwrap(), [0xFF, 0xF8, 0x0C, 0x20, 0x12]);
        assert_eq!(trace_value(13).unwrap(), [0xFF, 0xF8, 0x0C]);
        assert_eq!(trace_value(12).unwrap(), [0xFF, 0xF8, 0x0C]);
        assert_eq!(trace_value(11).unwrap(), [0xFF]);
        assert_eq!(trace_value(10).unwrap(), [0xFF]);
        assert_eq!(trace_value(9), None);
    }

    #[test]
    fn routing_options_are_the_last_kept() {
        // Station Callsign (15) is recognized and dynamic, so it outlasts
        // the trace's full forms but not its lone `0xFF`.
        let callsign = [0x0E, 0xA0, 0x0E, 0xA0, 0x0E, 0xA0];
        let received = options(|enc| {
            enc.put(6, &[]).unwrap();
            enc.put(7, &TRACE).unwrap();
            enc.put(11, &SJC).unwrap();
            enc.put(15, &callsign).unwrap();
        });
        let copy = sample_copy(&received);
        // FIXED 5, `60` 1, `FF` record 2, region 3, callsign 7: 18.
        let report = encode(&copy, 18).unwrap();
        let report = RouteReport::parse(&report).unwrap();
        assert!(!report.partial());
        assert_eq!(report.trace().unwrap().form(), TraceForm::Truncated);
        assert_eq!(report.options().count(), 4);
        // One byte less, and the callsign goes; the trace takes the longest
        // form that then fits.
        let report = encode(&copy, 17).unwrap();
        let report = RouteReport::parse(&report).unwrap();
        assert!(report.partial());
        let numbers: Vec<_> = report.options().map(|(number, _)| number).collect();
        assert_eq!(numbers, [6, 7, 11]);
        assert_eq!(report.echoed().route_retry_count, 1);
        let trace = report.trace().unwrap();
        assert_eq!(trace.form(), TraceForm::HintsOnly);
        assert_eq!(trace.len(), 3);
        // Too little room for even the routing options.
        assert_eq!(encode(&copy, 10), None);
        assert_eq!(encode(&copy, 4), None);
    }

    #[test]
    fn a_malformed_trace_is_echoed_whole_or_not_at_all() {
        let received = [0x72u8, 0x01, 0x02];
        let copy = sample_copy(&received);
        assert_eq!(
            encode(&copy, 255).unwrap()[ROUTE_REPORT_FIXED_LEN..],
            received
        );
        assert_eq!(encode(&copy, 7), None);
    }

    #[test]
    fn every_report_that_fits_parses() {
        let received = options(|enc| {
            enc.put(2, &[0xAA; 3]).unwrap();
            enc.put(3, &[0xC0, 0x50]).unwrap();
            enc.put(4, &[0x0E, 0xA0]).unwrap();
            enc.put(6, &[0x03]).unwrap();
            enc.put(7, &TRACE).unwrap();
            enc.put(11, &SJC).unwrap();
            enc.put(15, &[0x0E, 0xA0]).unwrap();
            enc.put(1002, &[0xDD; 20]).unwrap();
        });
        let copy = sample_copy(&received);
        for room in 0..64 {
            let Some(report) = encode(&copy, room) else {
                continue;
            };
            let parsed = RouteReport::parse(&report).unwrap();
            assert!(parsed.options().all(|(number, _)| number & 2 != 0));
            assert!(parsed.trace().is_some(), "room {room}");
            assert!(parsed.echoed().source_route.is_some());
        }
    }

    #[test]
    fn a_short_or_malformed_report_is_ignored() {
        assert!(RouteReport::parse(&[]).is_none());
        assert!(RouteReport::parse(&[0x0F, 0x61, 0x19, 0x03]).is_none());
        // Not a report.
        assert!(RouteReport::parse(&[ROUTE_REPORT_REQUEST_ID, 0x61, 0x19, 0x03, 0x03]).is_none());
        for echo in [
            &[0x72u8, 0x01][..],
            &[0xF0],
            &[0xD0],
            &[0xFF],
            &[0x61, 0x02, 0xFF],
            &[0x61, 0x02, 0xFF, 0x00],
        ] {
            let mut command = vec![0x0F, 0x61, 0x19, 0x03, 0x03];
            command.extend_from_slice(echo);
            assert!(RouteReport::parse(&command).is_none(), "{echo:02X?}");
        }
    }

    #[test]
    fn reserved_flag_bits_are_ignored_and_fhops_needs_h() {
        let report = RouteReport::parse(&[0x0F, 0x61, 0x19, 0x03, 0xF8]).unwrap();
        assert_eq!(report.fhops(), None);
        assert!(!report.accepted() && !report.partial());
        let report = RouteReport::parse(&[0x0F, 0x61, 0x19, 0x03, 0xFD]).unwrap();
        assert_eq!(report.fhops(), Some(FloodHops(0x03)));
        assert!(!report.accepted() && report.partial());
    }

    #[test]
    fn a_request_is_its_command_id() {
        assert_eq!(ROUTE_REPORT_REQUEST_ID, 0x0E);
        assert_eq!(ROUTE_REPORT_ID, 0x0F);
    }
}
