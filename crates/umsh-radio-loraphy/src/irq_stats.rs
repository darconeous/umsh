//! A tally of the receive IRQs [`device_runner`](crate::device_runner)
//! serves, for bench measurements of the RX configuration.
//!
//! The question it answers is how many early IRQs one frame raises. lora-phy
//! reports a preamble detection and a valid header alike, as
//! `IrqState::PreambleReceived`, so a frame detected once raises two early
//! IRQs: the detection and the header. More than two means the chip detected
//! the same preamble again. An early IRQ that no frame followed is counted
//! as an orphan, so a noise detection is not mistaken for a repeated one.
//!
//! Nothing is recorded without the `rx-irq-stats` feature.

use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// Buckets in [`RxIrqStats::per_frame`]. The last also holds every frame
/// with more early IRQs than it names.
pub const FRAME_BUCKETS: usize = 9;

/// Counts since boot. Written by the runner, readable from anywhere.
pub struct RxIrqStats {
    /// Preamble detections and valid headers together.
    pub early: AtomicU32,
    /// Early IRQs no completed frame followed.
    pub orphan: AtomicU32,
    /// Frames received with a good CRC.
    pub done: AtomicU32,
    /// Frames received with a bad CRC.
    pub crc_error: AtomicU32,
    /// Receptions that failed any other way, a bad header among them.
    pub other_error: AtomicU32,
    /// IRQs whose status named nothing the driver reports.
    pub none: AtomicU32,
    /// Times the runner started RX.
    pub arm: AtomicU32,
    /// Completed frames, good CRC or bad, by how many early IRQs each raised.
    pub per_frame: [AtomicU32; FRAME_BUCKETS],
}

/// A copy of [`RxIrqStats`], for comparing and printing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RxIrqSnapshot {
    pub early: u32,
    pub orphan: u32,
    pub done: u32,
    pub crc_error: u32,
    pub other_error: u32,
    pub none: u32,
    pub arm: u32,
    pub per_frame: [u32; FRAME_BUCKETS],
}

impl RxIrqSnapshot {
    /// Pass the counts to `log` as three lines, each short enough for the
    /// smallest debug line a board has room for.
    pub fn log(&self, rx_preamble: u16, log: impl Fn(core::fmt::Arguments<'_>)) {
        let [f0, f1, f2, f3, f4, f5, f6, f7, f8] = self.per_frame;
        log(format_args!(
            "rx{rx_preamble} early={} orphan={} done={}",
            self.early, self.orphan, self.done
        ));
        log(format_args!(
            "rx{rx_preamble} crc={} err={} none={} arm={}",
            self.crc_error, self.other_error, self.none, self.arm
        ));
        log(format_args!(
            "rx{rx_preamble} hist={f0}/{f1}/{f2}/{f3}/{f4}/{f5}/{f6}/{f7}/{f8}"
        ));
    }
}

impl RxIrqStats {
    pub const fn new() -> Self {
        Self {
            early: AtomicU32::new(0),
            orphan: AtomicU32::new(0),
            done: AtomicU32::new(0),
            crc_error: AtomicU32::new(0),
            other_error: AtomicU32::new(0),
            none: AtomicU32::new(0),
            arm: AtomicU32::new(0),
            per_frame: [const { AtomicU32::new(0) }; FRAME_BUCKETS],
        }
    }

    pub fn snapshot(&self) -> RxIrqSnapshot {
        RxIrqSnapshot {
            early: self.early.load(Relaxed),
            orphan: self.orphan.load(Relaxed),
            done: self.done.load(Relaxed),
            crc_error: self.crc_error.load(Relaxed),
            other_error: self.other_error.load(Relaxed),
            none: self.none.load(Relaxed),
            arm: self.arm.load(Relaxed),
            per_frame: core::array::from_fn(|i| self.per_frame[i].load(Relaxed)),
        }
    }
}

impl Default for RxIrqStats {
    fn default() -> Self {
        Self::new()
    }
}

/// The device runner's tally. An image runs one radio.
pub static RX_IRQ_STATS: RxIrqStats = RxIrqStats::new();

/// What one served RX IRQ turned out to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RxIrq {
    Early,
    Done,
    CrcError,
    OtherError,
    None,
}

/// Attributes early IRQs to the frame they belong to.
pub(crate) struct RxIrqTracker<'a> {
    stats: &'a RxIrqStats,
    /// Early IRQs not yet attributed to a frame.
    pending: u32,
}

impl<'a> RxIrqTracker<'a> {
    pub(crate) const fn new(stats: &'a RxIrqStats) -> Self {
        Self { stats, pending: 0 }
    }

    /// RX was started. Whatever was pending did not become a frame.
    pub(crate) fn armed(&mut self) {
        if cfg!(feature = "rx-irq-stats") {
            self.orphan_pending();
            add(&self.stats.arm, 1);
        }
    }

    /// Record an IRQ. `frame_possible` is whether a frame that raised the
    /// previous early IRQ could still have been on the air when this one
    /// fired.
    pub(crate) fn irq(&mut self, irq: RxIrq, frame_possible: bool) {
        if !cfg!(feature = "rx-irq-stats") {
            return;
        }
        if !frame_possible {
            self.orphan_pending();
        }
        match irq {
            RxIrq::Early => {
                add(&self.stats.early, 1);
                self.pending += 1;
            }
            RxIrq::Done => self.frame(&self.stats.done),
            RxIrq::CrcError => self.frame(&self.stats.crc_error),
            RxIrq::OtherError => add(&self.stats.other_error, 1),
            RxIrq::None => add(&self.stats.none, 1),
        }
        if matches!(irq, RxIrq::Done | RxIrq::CrcError) {
            self.pending = 0;
        }
    }

    fn frame(&self, outcome: &AtomicU32) {
        add(outcome, 1);
        let bucket = (self.pending as usize).min(FRAME_BUCKETS - 1);
        add(&self.stats.per_frame[bucket], 1);
    }

    fn orphan_pending(&mut self) {
        add(&self.stats.orphan, self.pending);
        self.pending = 0;
    }
}

fn add(counter: &AtomicU32, n: u32) {
    counter.fetch_add(n, Relaxed);
}

#[cfg(all(test, feature = "rx-irq-stats"))]
mod tests {
    use super::*;

    #[test]
    fn early_irqs_count_toward_the_frame_they_precede() {
        let stats = RxIrqStats::new();
        let mut tracker = RxIrqTracker::new(&stats);
        tracker.armed();
        tracker.irq(RxIrq::Early, false);
        tracker.irq(RxIrq::Early, true);
        tracker.irq(RxIrq::Done, true);
        tracker.armed();
        tracker.irq(RxIrq::Early, false);
        tracker.irq(RxIrq::Early, true);
        tracker.irq(RxIrq::Early, true);
        tracker.irq(RxIrq::CrcError, true);

        let seen = stats.snapshot();
        assert_eq!((seen.early, seen.orphan), (5, 0));
        assert_eq!((seen.done, seen.crc_error, seen.arm), (1, 1, 2));
        assert_eq!(seen.per_frame, [0, 0, 1, 1, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn early_irqs_without_a_frame_are_orphans() {
        let stats = RxIrqStats::new();
        let mut tracker = RxIrqTracker::new(&stats);
        tracker.armed();
        // Too long before the next detection to share its frame.
        tracker.irq(RxIrq::Early, false);
        tracker.irq(RxIrq::Early, false);
        tracker.irq(RxIrq::Early, true);
        tracker.irq(RxIrq::Done, true);
        // Cut short by RX starting over.
        tracker.irq(RxIrq::Early, false);
        tracker.armed();

        let seen = stats.snapshot();
        assert_eq!((seen.early, seen.orphan), (4, 2));
        assert_eq!(seen.per_frame[2], 1);
    }

    #[test]
    fn the_last_bucket_holds_the_rest() {
        let stats = RxIrqStats::new();
        let mut tracker = RxIrqTracker::new(&stats);
        for _ in 0..20 {
            tracker.irq(RxIrq::Early, true);
        }
        tracker.irq(RxIrq::Done, true);
        assert_eq!(stats.snapshot().per_frame[FRAME_BUCKETS - 1], 1);
    }
}
