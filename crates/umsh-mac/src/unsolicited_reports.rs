//! What a node keeps to send unsolicited Route Reports (UEP-0016
//! § Unsolicited Reports): for a few recent packets, the best copy already
//! described to their sender, and for a few peers, the evidence that they
//! read reports and the reports lately sent them.
//!
//! An unsolicited report names no packet and carries no Ack MIC option.
//! It is best effort: either table may forget an entry at any time, and a
//! forgotten entry only means a report not sent.

use heapless::Vec;
use umsh_core::{PacketHeader, ParsedOptions, options::HopSignal};

use crate::peers::PeerId;

/// The most unsolicited reports about one packet.
pub(crate) const REPORTS_PER_PACKET: u8 = 2;
/// The most unsolicited reports to one peer within [`PEER_PACING_MS`].
const REPORTS_PER_PEER: usize = 2;
/// The window [`REPORTS_PER_PEER`] counts over.
pub(crate) const PEER_PACING_MS: u64 = 10 * 60 * 1000;
/// How long a Route Report Request or Route Report accepted from a peer
/// counts as evidence that it reads reports.
pub(crate) const IMPLEMENTER_EVIDENCE_MS: u64 = 24 * 60 * 60 * 1000;
/// How much stronger, in centibels of SNR, the weakest measured hop of a
/// copy with as many hops must be for the copy to count as better.
const BETTER_WEAKEST_HOP_CB: i16 = 30;
/// The most hints a described copy's trace may hold: a route holds no
/// more.
const MAX_TRACE_HINTS: usize = 15;

/// How many packets are remembered.
const PACKETS: usize = 6;
/// How many peers are remembered.
const PEERS: usize = 4;

/// How good the path a copy of a packet took was, for telling a better
/// later copy from the one already described.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CopyPath {
    /// The copy's path hop count.
    hops: u8,
    /// The SNR of its weakest measured hop, this node's own reception
    /// included, in centibels; `None` when no hop was measured.
    weakest_cb: Option<i16>,
}

impl CopyPath {
    /// The path of a copy that may be described: one with no Source Route
    /// hints left and a complete trace of at most 15 hints. `None` for any
    /// other, which is never compared.
    pub(crate) fn of(
        frame: &[u8],
        header: &PacketHeader,
        options: &ParsedOptions,
        own: HopSignal,
    ) -> Option<Self> {
        if options
            .source_route
            .as_ref()
            .is_some_and(|range| !range.is_empty())
        {
            return None;
        }
        let trace = options.trace(frame).filter(|trace| trace.is_complete())?;
        if trace.len() > MAX_TRACE_HINTS {
            return None;
        }
        let hops = crate::send::hop_count(frame, header, options)?;
        let weakest_cb = trace
            .entries()
            .filter_map(|entry| entry.signal)
            .chain(core::iter::once(own))
            .filter_map(HopSignal::snr_centibels)
            .min();
        Some(Self { hops, weakest_cb })
    }

    /// Whether this path is strictly better than `described`: fewer hops,
    /// or as many with its weakest measured hop at least 3 dB stronger.
    pub(crate) fn better_than(self, described: Self) -> bool {
        if self.hops != described.hops {
            return self.hops < described.hops;
        }
        match (self.weakest_cb, described.weakest_cb) {
            (Some(weakest), Some(before)) => {
                i32::from(weakest) >= i32::from(before) + i32::from(BETTER_WEAKEST_HOP_CB)
            }
            _ => false,
        }
    }
}

/// A packet whose copies may draw unsolicited reports.
#[derive(Clone, Copy, Debug)]
struct DescribedPacket {
    peer: PeerId,
    /// The first four bytes of the packet's MIC, which every copy shares.
    mic: [u8; 4],
    /// The best copy described so far, or the copy accepted when none was.
    best: CopyPath,
    /// Unsolicited reports sent about it.
    sent: u8,
    /// When it was accepted.
    accepted_ms: u64,
}

/// A peer that sent a Route Report Request or a Route Report lately.
#[derive(Clone, Copy, Debug)]
struct ReportingPeer {
    peer: PeerId,
    /// When the latest such packet from it was accepted as new.
    evidence_ms: u64,
    /// When the latest unsolicited reports to it were sent, most recent
    /// first.
    sent_ms: [Option<u64>; REPORTS_PER_PEER],
}

impl ReportingPeer {
    fn sends_within_pacing(&self, now_ms: u64) -> usize {
        self.sent_ms
            .iter()
            .flatten()
            .filter(|sent| now_ms.saturating_sub(**sent) < PEER_PACING_MS)
            .count()
    }
}

/// The state behind unsolicited Route Reports.
#[derive(Debug, Default)]
pub(crate) struct UnsolicitedReports {
    packets: Vec<DescribedPacket, PACKETS>,
    peers: Vec<ReportingPeer, PEERS>,
}

impl UnsolicitedReports {
    pub(crate) const fn new() -> Self {
        Self {
            packets: Vec::new(),
            peers: Vec::new(),
        }
    }

    /// `peer` sent a Route Report Request or a Route Report that was
    /// accepted as new: it reads reports. With no room, the entry given up
    /// is one with no report sent within [`PEER_PACING_MS`], so that
    /// forgetting a peer never resets its pacing; with none such, nothing
    /// is recorded, and the peer is sent nothing.
    pub(crate) fn note_implementer(&mut self, peer: PeerId, now_ms: u64) {
        if let Some(entry) = self.peers.iter_mut().find(|entry| entry.peer == peer) {
            entry.evidence_ms = now_ms;
            return;
        }
        let entry = ReportingPeer {
            peer,
            evidence_ms: now_ms,
            sent_ms: [None; REPORTS_PER_PEER],
        };
        if let Err(entry) = self.peers.push(entry)
            && let Some(slot) = self
                .peers
                .iter_mut()
                .filter(|entry| entry.sends_within_pacing(now_ms) == 0)
                .min_by_key(|entry| entry.evidence_ms)
        {
            *slot = entry;
        }
    }

    /// Whether `peer` sent a Route Report Request or a Route Report within
    /// [`IMPLEMENTER_EVIDENCE_MS`] of `now_ms`.
    pub(crate) fn reads_reports(&self, peer: PeerId, now_ms: u64) -> bool {
        self.reporting_peer(peer, now_ms).is_some()
    }

    /// Whether an unsolicited report may go to `peer` at `now_ms`: it read
    /// reports within [`IMPLEMENTER_EVIDENCE_MS`], and fewer than two went
    /// to it within [`PEER_PACING_MS`].
    pub(crate) fn may_send_to(&self, peer: PeerId, now_ms: u64) -> bool {
        self.reporting_peer(peer, now_ms)
            .is_some_and(|entry| entry.sends_within_pacing(now_ms) < REPORTS_PER_PEER)
    }

    fn reporting_peer(&self, peer: PeerId, now_ms: u64) -> Option<&ReportingPeer> {
        self.peers.iter().find(|entry| {
            entry.peer == peer && now_ms.saturating_sub(entry.evidence_ms) < IMPLEMENTER_EVIDENCE_MS
        })
    }

    /// Remember a packet from `peer`, accepted at `now_ms` along `path`,
    /// so that a better later copy may draw a report. The oldest packet
    /// makes room.
    pub(crate) fn note_packet(&mut self, peer: PeerId, mic: [u8; 4], path: CopyPath, now_ms: u64) {
        let entry = DescribedPacket {
            peer,
            mic,
            best: path,
            sent: 0,
            accepted_ms: now_ms,
        };
        if let Err(entry) = self.packets.push(entry)
            && let Some(oldest) = self
                .packets
                .iter_mut()
                .min_by_key(|entry| entry.accepted_ms)
        {
            *oldest = entry;
        }
    }

    /// Whether a later copy of a remembered packet from `peer`, along
    /// `path`, deserves a report of its own: it is strictly better than
    /// the best one described, and fewer than [`REPORTS_PER_PACKET`] went
    /// about the packet. Pacing toward the peer is
    /// [`Self::may_send_to`]'s.
    pub(crate) fn improves(&self, peer: PeerId, mic: [u8; 4], path: CopyPath) -> bool {
        self.packet(peer, mic)
            .is_some_and(|entry| entry.sent < REPORTS_PER_PACKET && path.better_than(entry.best))
    }

    /// A report about a copy along `path` of the packet `mic` names went
    /// to `peer`, or a solicited one described it when `counted` is false:
    /// it is the best described, and a counted one spends the pacing.
    pub(crate) fn note_described(
        &mut self,
        peer: PeerId,
        mic: [u8; 4],
        path: CopyPath,
        counted: bool,
        now_ms: u64,
    ) {
        if let Some(entry) = self
            .packets
            .iter_mut()
            .find(|entry| entry.peer == peer && entry.mic == mic)
            && path.better_than(entry.best)
        {
            entry.best = path;
            entry.sent = entry.sent.saturating_add(u8::from(counted));
        }
        if counted {
            self.note_sent(peer, now_ms);
        }
    }

    /// An unsolicited report went to `peer` at `now_ms`.
    pub(crate) fn note_sent(&mut self, peer: PeerId, now_ms: u64) {
        if let Some(entry) = self.peers.iter_mut().find(|entry| entry.peer == peer) {
            // Most recent first; the older of the two falls off.
            const _: () = assert!(REPORTS_PER_PEER == 2);
            entry.sent_ms = [Some(now_ms), entry.sent_ms[0]];
        }
    }

    fn packet(&self, peer: PeerId, mic: [u8; 4]) -> Option<&DescribedPacket> {
        self.packets
            .iter()
            .find(|entry| entry.peer == peer && entry.mic == mic)
    }

    /// Forget everything kept about `peer`, whose slot is gone.
    pub(crate) fn forget_peer(&mut self, peer: PeerId) {
        self.packets.retain(|entry| entry.peer != peer);
        // A peer has at most one entry (`note_implementer`).
        if let Some(index) = self.peers.iter().position(|entry| entry.peer == peer) {
            self.peers.remove(index);
        }
    }

    /// Follow `old`, moved to `new` by a registry swap-remove.
    pub(crate) fn renumber_peer(&mut self, old: PeerId, new: PeerId) {
        for entry in self.packets.iter_mut().filter(|entry| entry.peer == old) {
            entry.peer = new;
        }
        for entry in self.peers.iter_mut().filter(|entry| entry.peer == old) {
            entry.peer = new;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path(hops: u8, weakest_cb: Option<i16>) -> CopyPath {
        CopyPath { hops, weakest_cb }
    }

    #[test]
    fn a_better_copy_has_fewer_hops_or_a_weakest_hop_3_db_stronger() {
        assert!(path(2, None).better_than(path(3, Some(100))));
        assert!(!path(4, Some(100)).better_than(path(3, Some(-100))));
        assert!(path(3, Some(-70)).better_than(path(3, Some(-100))));
        assert!(!path(3, Some(-71)).better_than(path(3, Some(-100))));
        assert!(!path(3, Some(0)).better_than(path(3, None)));
        assert!(!path(3, None).better_than(path(3, Some(-100))));
    }

    #[test]
    fn a_peer_is_sent_two_reports_per_ten_minutes_while_its_evidence_lasts() {
        let mut reports = UnsolicitedReports::new();
        let peer = PeerId(3);
        assert!(!reports.may_send_to(peer, 0), "no evidence yet");
        reports.note_implementer(peer, 1_000);
        assert!(reports.may_send_to(peer, 1_000));
        reports.note_sent(peer, 2_000);
        assert!(reports.may_send_to(peer, 2_000));
        reports.note_sent(peer, 3_000);
        assert!(!reports.may_send_to(peer, 3_000));
        assert!(!reports.may_send_to(peer, 2_000 + PEER_PACING_MS - 1));
        assert!(reports.may_send_to(peer, 2_000 + PEER_PACING_MS));
        assert!(!reports.may_send_to(peer, 1_000 + IMPLEMENTER_EVIDENCE_MS));
    }

    #[test]
    fn a_peer_with_reports_in_its_pacing_window_is_never_forgotten_for_room() {
        let mut reports = UnsolicitedReports::new();
        for peer in 0..PEERS as u8 {
            reports.note_implementer(PeerId(peer), u64::from(peer));
            reports.note_sent(PeerId(peer), 10);
        }
        reports.note_implementer(PeerId(9), 20);
        assert!(!reports.may_send_to(PeerId(9), 20), "no room");
        // Once a peer's sends age out, it is the one given up.
        let later = 10 + PEER_PACING_MS;
        reports.note_implementer(PeerId(9), later);
        assert!(reports.may_send_to(PeerId(9), later));
        assert!(!reports.may_send_to(PeerId(0), later), "the oldest went");
    }

    #[test]
    fn a_packet_draws_at_most_two_reports_each_strictly_better() {
        let mut reports = UnsolicitedReports::new();
        let (peer, mic) = (PeerId(1), [1, 2, 3, 4]);
        reports.note_implementer(peer, 0);
        reports.note_packet(peer, mic, path(4, Some(-50)), 0);
        assert!(!reports.improves(peer, mic, path(4, Some(-50))));
        assert!(!reports.improves(peer, [9; 4], path(1, None)), "unknown");
        assert!(reports.improves(peer, mic, path(3, Some(-50))));
        reports.note_described(peer, mic, path(3, Some(-50)), true, 0);
        assert!(!reports.improves(peer, mic, path(3, Some(-50))));
        assert!(reports.improves(peer, mic, path(2, Some(-50))));
        reports.note_described(peer, mic, path(2, Some(-50)), true, 0);
        assert!(!reports.improves(peer, mic, path(1, Some(-50))), "two sent");
    }

    #[test]
    fn a_solicited_description_raises_the_bar_without_spending_pacing() {
        let mut reports = UnsolicitedReports::new();
        let (peer, mic) = (PeerId(1), [1, 2, 3, 4]);
        reports.note_implementer(peer, 0);
        reports.note_packet(peer, mic, path(4, None), 0);
        reports.note_described(peer, mic, path(2, None), false, 0);
        assert!(!reports.improves(peer, mic, path(3, None)));
        assert!(reports.improves(peer, mic, path(1, None)));
        reports.note_sent(peer, 0);
        assert!(reports.may_send_to(peer, 0));
    }

    #[test]
    fn a_removed_peer_takes_its_state_and_a_moved_one_keeps_it() {
        let mut reports = UnsolicitedReports::new();
        let mic = [1, 2, 3, 4];
        reports.note_implementer(PeerId(1), 0);
        reports.note_packet(PeerId(1), mic, path(4, None), 0);
        reports.note_implementer(PeerId(5), 0);
        reports.note_packet(PeerId(5), mic, path(4, None), 0);
        reports.forget_peer(PeerId(1));
        reports.renumber_peer(PeerId(5), PeerId(1));
        assert!(reports.may_send_to(PeerId(1), 0));
        assert!(reports.improves(PeerId(1), mic, path(3, None)));
        assert!(!reports.may_send_to(PeerId(5), 0));
    }
}
