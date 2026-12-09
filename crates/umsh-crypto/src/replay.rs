//! Replay detection for secure traffic, as specified in the protocol's
//! Security chapter (§Replay Detection, §Duplicate Acknowledgment
//! Window).
//!
//! A [`ReplayWindow`] tracks one sender's frame counters at a final
//! destination: a monotonic baseline, a small backward bitmap for
//! out-of-order delivery, and a bounded cache of recently accepted MICs
//! used both to reject backward-window replays and to recognize
//! duplicates eligible for an idempotent re-acknowledgment. The host MAC
//! keeps one per remote public key, shared by all its local identities,
//! and the device one per provisioned host peer for detached
//! acknowledgment delegation.
//!
//! Counters compare modulo 2^32, so a sender's counter may wrap.

use heapless::Deque;

/// Retained accepted-MIC entries per window (backward window + 1).
pub const RECENT_MIC_CAPACITY: usize = 9;
/// Backward-window size in counter slots (spec suggested default). A sender
/// keeps no more acknowledgment-requested sends awaiting one peer than
/// this, so a retransmission of the earliest can still land inside it.
pub const REPLAY_BACKTRACK_SLOTS: u32 = 8;
/// Forward-window size: the furthest past the highest accepted counter a
/// received counter may be (spec suggested default).
pub const REPLAY_FORWARD_WINDOW: u32 = 172_800;
// The two windows must not overlap anywhere on the counter circle.
const _: () = assert!(REPLAY_FORWARD_WINDOW < u32::MAX - REPLAY_BACKTRACK_SLOTS);
/// Out-of-order acceptance time bound (spec: 5 minutes).
pub const REPLAY_STALE_MS: u64 = 5 * 60 * 1000;
// ACK offsets reserve zero for "not queued" and cover the retention window.
const _: () = assert!(REPLAY_STALE_MS < u32::MAX as u64);

/// Recently accepted MIC tracked for backward-window replay handling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentMic {
    /// Accepted frame counter.
    pub counter: u32,
    /// Normalized MIC bytes.
    pub mic: [u8; 16],
    /// Number of valid bytes in [`mic`](Self::mic).
    pub mic_len: u8,
    /// Monotonic acceptance time in wrapping u32 seconds, rounded down.
    /// Retention may end up to 999 ms early, but never extends beyond the
    /// five-minute limit.
    pub accepted_secs: u32,
    /// Milliseconds from the beginning of `accepted_secs` when an ACK was
    /// queued, plus one; zero means no ACK was queued. This preserves exact
    /// ACK timing even though the acceptance timestamp is rounded down.
    ack_queued_offset: u32,
}

impl RecentMic {
    fn age_ms(&self, now_ms: u64) -> u64 {
        let now_secs = (now_ms / 1000) as u32;
        // Subtract in the wrapping seconds domain before widening. Include
        // the current fractional second so ACK offsets retain ms precision.
        u64::from(now_secs.wrapping_sub(self.accepted_secs)) * 1000 + now_ms % 1000
    }

    fn is_recent(&self, now_ms: u64) -> bool {
        self.age_ms(now_ms) <= REPLAY_STALE_MS
    }
}

/// Replay-detection window for secure traffic from one sender.
#[derive(Clone, Debug)]
pub struct ReplayWindow {
    /// Highest accepted frame counter.
    pub last_accepted: u32,
    /// Timestamp of the highest accepted frame.
    pub last_accepted_time_ms: u64,
    /// Occupancy bitmap for the backward counter window.
    pub backward_bitmap: u8,
    /// Accepted MICs retained for duplicate late-arrival checks.
    pub recent_mics: Deque<RecentMic, RECENT_MIC_CAPACITY>,
    /// Whether a baseline is set. Until one is, any counter is accepted.
    established: bool,
}

/// Result of checking a packet against a replay window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayVerdict {
    /// The packet is acceptable.
    Accept,
    /// The counter is already spent: accepted before, or behind a
    /// resynchronized or restored baseline.
    Replay,
    /// The counter is in neither the forward nor the backward window.
    OutOfWindow,
    /// The replay state is too stale to safely accept backward-window traffic.
    Stale,
}

/// How an accepted counter stood against the window before it was accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RxAcceptance {
    /// The window had no baseline: the first counter heard from this sender.
    FirstContact,
    /// The counter is ahead of an established baseline.
    Advanced,
    /// The counter filled a backward-window slot, behind the baseline.
    Backfilled,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    /// Create a fresh replay window.
    pub fn new() -> Self {
        Self {
            last_accepted: 0,
            last_accepted_time_ms: 0,
            backward_bitmap: 0,
            recent_mics: Deque::new(),
            established: false,
        }
    }

    /// Whether a baseline is set: a first counter accepted, or a
    /// [`reset`](Self::reset).
    pub fn is_established(&self) -> bool {
        self.established
    }

    /// Evaluate whether `counter` and `mic` are acceptable at `now_ms`.
    pub fn check(&self, counter: u32, mic: &[u8], now_ms: u64) -> ReplayVerdict {
        if !self.established {
            return ReplayVerdict::Accept;
        }

        let ahead = counter.wrapping_sub(self.last_accepted);
        if (1..=REPLAY_FORWARD_WINDOW).contains(&ahead) {
            return ReplayVerdict::Accept;
        }

        let delta = self.last_accepted.wrapping_sub(counter);
        if delta > REPLAY_BACKTRACK_SLOTS {
            return ReplayVerdict::OutOfWindow;
        }

        // A spent slot stays spent however long ago it was spent: the
        // time bound limits what may still be accepted, not what is known
        // to have been.
        let slot_occupied = if delta == 0 {
            true
        } else {
            self.backward_bitmap & (1u8 << (delta - 1)) != 0
        };
        if slot_occupied {
            let _ = self.has_matching_recent_mic(counter, mic, now_ms);
            return ReplayVerdict::Replay;
        }

        if now_ms.wrapping_sub(self.last_accepted_time_ms) > REPLAY_STALE_MS {
            return ReplayVerdict::Stale;
        }
        ReplayVerdict::Accept
    }

    /// Whether an exact retained duplicate may be acknowledged. An accepted
    /// payload may not yet have had an ACK-eligible copy (e.g. an overheard
    /// source route), or enqueue may have failed. Only a successfully queued
    /// ACK starts the per-packet holdoff. This never changes replay state.
    pub fn can_acknowledge_duplicate(
        &self,
        counter: u32,
        mic: &[u8],
        now_ms: u64,
        holdoff_ms: u64,
    ) -> bool {
        if self.last_accepted.wrapping_sub(counter) > REPLAY_BACKTRACK_SLOTS {
            return false;
        }
        let Some(entry) = self.find_recent_mic(counter, mic, now_ms) else {
            return false;
        };
        let offset = entry.ack_queued_offset;
        offset == 0 || entry.age_ms(now_ms).wrapping_sub(u64::from(offset - 1)) >= holdoff_ms
    }

    /// How long ago the copy this one duplicates was accepted, when it is an
    /// exact retained duplicate—same counter, same MIC.
    ///
    /// A copy of one transmission still propagating through the mesh
    /// arrives within seconds of the first; the age is what separates it
    /// from the same frame replayed minutes later. Acceptance times are
    /// rounded down to the second, so the age can read up to 999 ms long.
    pub fn duplicate_age_ms(&self, counter: u32, mic: &[u8], now_ms: u64) -> Option<u64> {
        self.find_recent_mic(counter, mic, now_ms)
            .map(|entry| entry.age_ms(now_ms))
    }

    /// Whether an exact retained duplicate's earlier copy had an ACK queued.
    /// A copy accepted without one (e.g. overheard before its source route
    /// ran out) has not been answered, so a later copy is no sign the answer
    /// was lost.
    pub fn duplicate_was_acknowledged(&self, counter: u32, mic: &[u8], now_ms: u64) -> bool {
        self.find_recent_mic(counter, mic, now_ms)
            .is_some_and(|entry| entry.ack_queued_offset != 0)
    }

    /// Record a successful ACK enqueue, without refreshing acceptance or the
    /// replay baseline. Failed enqueue attempts must not call this method.
    pub fn mark_ack_queued(&mut self, counter: u32, mic: &[u8], now_ms: u64) {
        let Some((normalized_mic, mic_len)) = normalize_mic(mic) else {
            return;
        };
        if let Some(entry) = self.recent_mics.iter_mut().find(|entry| {
            entry.counter == counter
                && entry.mic_len == mic_len
                && entry.mic[..mic_len as usize] == normalized_mic[..mic_len as usize]
                && entry.is_recent(now_ms)
        }) {
            entry.ack_queued_offset = (entry.age_ms(now_ms) + 1) as u32;
        }
    }

    /// Record an accepted `counter` and `mic` at `now_ms`. The first
    /// counter a window accepts becomes its baseline. Unlike the baseline
    /// a [`reset`](Self::reset) or [`raise_floor`](Self::raise_floor) sets,
    /// it leaves the backward window open: frames the sender sealed just
    /// before it may still arrive behind it.
    ///
    /// Returns how the counter stood against the window beforehand, which
    /// cannot be recovered once the window has moved.
    pub fn accept(&mut self, counter: u32, mic: &[u8], now_ms: u64) -> RxAcceptance {
        self.prune_recent_mics(now_ms);

        let ahead = counter.wrapping_sub(self.last_accepted);
        let delta = self.last_accepted.wrapping_sub(counter);
        let acceptance = if !self.established {
            RxAcceptance::FirstContact
        } else if (1..=REPLAY_FORWARD_WINDOW).contains(&ahead) {
            RxAcceptance::Advanced
        } else {
            RxAcceptance::Backfilled
        };
        if !self.established {
            self.last_accepted = counter;
            self.last_accepted_time_ms = now_ms;
            self.backward_bitmap = 0;
            self.established = true;
        } else if ahead == 0 {
            self.last_accepted_time_ms = now_ms;
        } else if ahead <= REPLAY_FORWARD_WINDOW {
            let shift = ahead as usize;
            self.backward_bitmap = if shift > REPLAY_BACKTRACK_SLOTS as usize {
                0
            } else {
                let shifted = if shift >= u8::BITS as usize {
                    0
                } else {
                    self.backward_bitmap << shift
                };
                shifted | (1u8 << (shift - 1))
            };
            self.last_accepted = counter;
            self.last_accepted_time_ms = now_ms;
        } else if delta <= REPLAY_BACKTRACK_SLOTS {
            self.backward_bitmap |= 1u8 << (delta - 1);
        }

        if let Some((normalized_mic, mic_len)) = normalize_mic(mic) {
            if self.recent_mics.is_full() {
                let _ = self.recent_mics.pop_front();
            }
            let _ = self.recent_mics.push_back(RecentMic {
                counter,
                mic: normalized_mic,
                mic_len,
                accepted_secs: (now_ms / 1000) as u32,
                ack_queued_offset: 0,
            });
        }
        acceptance
    }

    /// Refuse every counter at or before `floor`, keeping whatever the
    /// window knows above it.
    ///
    /// A `floor` ahead of the baseline becomes the baseline. Otherwise the
    /// baseline stays, and only the backward-window slots at or before
    /// `floor` are spent; the slots above it stay open for reordering. A
    /// window with no baseline takes `floor` as its baseline, and so counts
    /// as established.
    pub fn raise_floor(&mut self, floor: u32, now_ms: u64) {
        let behind = self.last_accepted.wrapping_sub(floor);
        if !self.established || behind > u32::MAX / 2 {
            self.establish(floor, now_ms);
        } else if behind == 0 {
            self.backward_bitmap = u8::MAX;
        } else if behind <= REPLAY_BACKTRACK_SLOTS {
            self.backward_bitmap |= u8::MAX << (behind - 1);
        }
    }

    /// Reset the replay window to a known baseline.
    pub fn reset(&mut self, baseline: u32, now_ms: u64) {
        self.recent_mics.clear();
        self.establish(baseline, now_ms);
    }

    /// Make `baseline` the highest accepted counter. Every counter behind
    /// it counts as spent, backward window included: nothing older than a
    /// resynchronized or restored baseline is accepted.
    fn establish(&mut self, baseline: u32, now_ms: u64) {
        self.last_accepted = baseline;
        self.last_accepted_time_ms = now_ms;
        self.backward_bitmap = u8::MAX;
        self.established = true;
    }

    fn has_matching_recent_mic(&self, counter: u32, mic: &[u8], now_ms: u64) -> bool {
        let Some((normalized_mic, mic_len)) = normalize_mic(mic) else {
            return false;
        };

        self.recent_mics.iter().any(|entry| {
            entry.counter == counter
                && entry.is_recent(now_ms)
                && entry.mic_len == mic_len
                && entry.mic[..mic_len as usize] == normalized_mic[..mic_len as usize]
        })
    }

    fn find_recent_mic(&self, counter: u32, mic: &[u8], now_ms: u64) -> Option<&RecentMic> {
        let (normalized_mic, mic_len) = normalize_mic(mic)?;

        self.recent_mics.iter().find(|entry| {
            entry.counter == counter
                && entry.is_recent(now_ms)
                && entry.mic_len == mic_len
                && entry.mic[..mic_len as usize] == normalized_mic[..mic_len as usize]
        })
    }

    fn prune_recent_mics(&mut self, now_ms: u64) {
        while let Some(front) = self.recent_mics.front() {
            if front.is_recent(now_ms) {
                break;
            }
            let _ = self.recent_mics.pop_front();
        }
    }
}

fn normalize_mic(mic: &[u8]) -> Option<([u8; 16], u8)> {
    if mic.len() > 16 {
        return None;
    }
    let mut out = [0u8; 16];
    out[..mic.len()].copy_from_slice(mic);
    Some((out, mic.len() as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_window_bounds_how_far_ahead_a_counter_may_be() {
        let mut window = ReplayWindow::new();
        window.accept(10, &[1; 8], 1);
        assert_eq!(
            window.check(10 + REPLAY_FORWARD_WINDOW, &[2; 8], 2),
            ReplayVerdict::Accept
        );
        assert_eq!(
            window.check(10 + REPLAY_FORWARD_WINDOW + 1, &[2; 8], 2),
            ReplayVerdict::OutOfWindow
        );
        // Accepting it anyway leaves the baseline where it was.
        window.accept(10 + REPLAY_FORWARD_WINDOW + 1, &[2; 8], 2);
        assert_eq!(window.last_accepted, 10);
    }

    #[test]
    fn counters_compare_across_the_wrap() {
        let mut window = ReplayWindow::new();
        window.accept(u32::MAX - 1, &[1; 8], 1);
        assert_eq!(window.check(2, &[2; 8], 2), ReplayVerdict::Accept);
        window.accept(2, &[2; 8], 2);
        assert_eq!(window.last_accepted, 2);
        // Behind across the wrap: never seen and after the baseline...
        assert_eq!(window.check(u32::MAX, &[3; 8], 3), ReplayVerdict::Accept);
        // ...the baseline itself...
        assert_eq!(
            window.check(u32::MAX - 1, &[1; 8], 3),
            ReplayVerdict::Replay
        );
        // ...and far behind.
        assert_eq!(
            window.check(u32::MAX - 10, &[4; 8], 3),
            ReplayVerdict::OutOfWindow
        );
    }

    #[test]
    fn first_contact_leaves_the_backward_window_open() {
        // The first accepted counter, at any clock reading.
        for now_ms in [0, 1_000] {
            let mut window = ReplayWindow::new();
            window.accept(10, &[1; 8], now_ms);
            // A frame sealed just before it, sent after it, still lands.
            assert_eq!(window.check(9, &[2; 8], now_ms), ReplayVerdict::Accept);
            assert_eq!(window.check(2, &[2; 8], now_ms), ReplayVerdict::Accept);
            assert_eq!(window.check(1, &[2; 8], now_ms), ReplayVerdict::OutOfWindow);
            assert_eq!(window.check(10, &[2; 8], now_ms), ReplayVerdict::Replay);
            assert_eq!(window.accept(9, &[2; 8], now_ms), RxAcceptance::Backfilled);
            assert_eq!(window.check(9, &[3; 8], now_ms), ReplayVerdict::Replay);
        }
        // Only within the time bound.
        let mut window = ReplayWindow::new();
        window.accept(10, &[1; 8], 1_000);
        assert_eq!(
            window.check(9, &[2; 8], 1_000 + REPLAY_STALE_MS + 1),
            ReplayVerdict::Stale
        );
    }

    #[test]
    fn nothing_behind_a_resynchronized_or_restored_baseline_is_accepted() {
        // A reset baseline, as after a counter resynchronization.
        for now_ms in [0, 1_000] {
            let mut window = ReplayWindow::new();
            window.reset(100, now_ms);
            assert_eq!(window.check(99, &[2; 8], now_ms), ReplayVerdict::Replay);
            assert_eq!(
                window.check(50, &[2; 8], now_ms),
                ReplayVerdict::OutOfWindow
            );
            assert_eq!(window.check(101, &[2; 8], now_ms), ReplayVerdict::Accept);
            // Reordering after the baseline is still tolerated.
            window.accept(103, &[3; 8], now_ms);
            assert_eq!(window.check(101, &[4; 8], now_ms), ReplayVerdict::Accept);
            assert_eq!(window.check(100, &[4; 8], now_ms), ReplayVerdict::Replay);
        }
        // A baseline restored from storage before anything was heard.
        let mut window = ReplayWindow::new();
        window.raise_floor(100, 1);
        assert_eq!(window.check(99, &[2; 8], 1), ReplayVerdict::Replay);
        assert_eq!(window.check(101, &[2; 8], 1), ReplayVerdict::Accept);
        // A restored baseline spends the slots a first contact left open
        // at or before it.
        let mut window = ReplayWindow::new();
        window.accept(10, &[1; 8], 1);
        window.raise_floor(8, 1);
        assert_eq!(window.check(9, &[2; 8], 1), ReplayVerdict::Accept);
        assert_eq!(window.check(8, &[2; 8], 1), ReplayVerdict::Replay);
    }

    #[test]
    fn acceptance_is_judged_against_the_window_before_it_moves() {
        let mut window = ReplayWindow::new();
        assert_eq!(window.accept(10, &[1; 8], 1), RxAcceptance::FirstContact);
        assert_eq!(window.accept(13, &[2; 8], 1), RxAcceptance::Advanced);
        assert_eq!(window.accept(11, &[3; 8], 1), RxAcceptance::Backfilled);
        assert_eq!(window.accept(1_000, &[4; 8], 1), RxAcceptance::Advanced);

        // A restored baseline is an established one.
        let mut window = ReplayWindow::new();
        window.raise_floor(100, 1);
        assert_eq!(window.accept(101, &[1; 8], 1), RxAcceptance::Advanced);
    }

    #[test]
    fn raised_floor_spends_slots_at_or_before_it_and_keeps_the_rest() {
        // A live window that went from 108 to 110, leaving 109 unspent.
        let live = || {
            let mut window = ReplayWindow::new();
            window.accept(108, &[1; 8], 1);
            window.accept(110, &[2; 8], 1);
            window
        };

        let mut window = live();
        window.raise_floor(109, 1);
        assert_eq!(window.last_accepted, 110);
        assert_eq!(window.check(109, &[3; 8], 1), ReplayVerdict::Replay);
        assert_eq!(window.check(111, &[3; 8], 1), ReplayVerdict::Accept);

        let mut window = live();
        window.raise_floor(105, 1);
        assert_eq!(window.last_accepted, 110);
        assert_eq!(window.check(109, &[3; 8], 1), ReplayVerdict::Accept);
        assert_eq!(window.check(105, &[3; 8], 1), ReplayVerdict::Replay);

        let mut window = live();
        window.raise_floor(120, 1);
        assert_eq!(window.last_accepted, 120);
        assert_eq!(window.check(119, &[3; 8], 1), ReplayVerdict::Replay);
        assert_eq!(window.check(121, &[3; 8], 1), ReplayVerdict::Accept);

        // The baseline itself, and a floor too far back to matter.
        let mut window = live();
        window.raise_floor(110, 1);
        assert_eq!(window.check(109, &[3; 8], 1), ReplayVerdict::Replay);
        let mut window = live();
        window.raise_floor(10, 1);
        assert_eq!(window.check(109, &[3; 8], 1), ReplayVerdict::Accept);

        // Across the wrap.
        let mut window = ReplayWindow::new();
        window.accept(u32::MAX - 5, &[1; 8], 1);
        window.accept(2, &[2; 8], 1);
        window.raise_floor(u32::MAX - 2, 1);
        assert_eq!(window.last_accepted, 2);
        assert_eq!(window.check(1, &[3; 8], 1), ReplayVerdict::Accept);
        assert_eq!(window.check(u32::MAX, &[3; 8], 1), ReplayVerdict::Accept);
        assert_eq!(
            window.check(u32::MAX - 2, &[3; 8], 1),
            ReplayVerdict::Replay
        );
    }

    #[test]
    fn ack_tracking_stays_within_replay_storage_budget() {
        assert!(core::mem::size_of::<RecentMic>() <= 32);
        assert!(core::mem::size_of::<ReplayWindow>() <= 384);
    }

    #[test]
    fn rounded_acceptance_preserves_millisecond_ack_pacing() {
        for base_ms in [
            0,
            1_000_000,
            u64::from(u32::MAX) * 1000,
            (u64::from(u32::MAX) + 1) * 1000,
            (u64::from(u32::MAX) + 2) * 1000,
        ] {
            for fraction_ms in [0, 1, 999] {
                for ack_delay_ms in [0, 1, 1_205] {
                    let accepted_ms = base_ms + fraction_ms;
                    let queued_ms = accepted_ms + ack_delay_ms;
                    let mut window = ReplayWindow::new();
                    window.accept(10, &[7; 8], accepted_ms);
                    assert!(window.can_acknowledge_duplicate(10, &[7; 8], queued_ms, 100));
                    window.mark_ack_queued(10, &[7; 8], queued_ms);
                    assert!(!window.can_acknowledge_duplicate(10, &[7; 8], queued_ms + 99, 100));
                    assert!(window.can_acknowledge_duplicate(10, &[7; 8], queued_ms + 100, 100));
                    assert_eq!(window.last_accepted_time_ms, accepted_ms);
                    assert_eq!(
                        window.check(10, &[7; 8], queued_ms + 100),
                        ReplayVerdict::Replay
                    );
                }
            }
        }
    }

    #[test]
    fn rounded_acceptance_expires_conservatively_without_changing_replay_baseline() {
        for base_ms in [
            1_000_000,
            u64::from(u32::MAX) * 1000,
            (u64::from(u32::MAX) + 1) * 1000,
        ] {
            for fraction_ms in [0, 1, 999] {
                let mut window = ReplayWindow::new();
                let accepted_ms = base_ms + fraction_ms;
                let last_retained_ms = base_ms + REPLAY_STALE_MS;
                window.accept(10, &[7; 8], accepted_ms);
                assert!(window.can_acknowledge_duplicate(10, &[7; 8], last_retained_ms, 0));
                window.mark_ack_queued(10, &[7; 8], last_retained_ms);
                let last_offset = window.recent_mics.front().unwrap().ack_queued_offset;
                assert!(!window.can_acknowledge_duplicate(10, &[7; 8], last_retained_ms + 1, 0));
                window.mark_ack_queued(10, &[7; 8], last_retained_ms + 1);
                assert_eq!(
                    window.recent_mics.front().unwrap().ack_queued_offset,
                    last_offset
                );
                // Per-entry expiry can be early; the baseline still has exact
                // timing, which an unspent slot behind it shows.
                window.accept(12, &[9; 8], accepted_ms);
                assert_eq!(
                    window.check(11, &[8; 8], accepted_ms + REPLAY_STALE_MS),
                    ReplayVerdict::Accept
                );
                assert_eq!(
                    window.check(11, &[8; 8], accepted_ms + REPLAY_STALE_MS + 1),
                    ReplayVerdict::Stale
                );
                // A spent slot stays spent past the bound.
                assert_eq!(
                    window.check(10, &[7; 8], accepted_ms + REPLAY_STALE_MS + 1),
                    ReplayVerdict::Replay
                );
                window.accept(11, &[8; 8], last_retained_ms + 1);
                assert_eq!(window.recent_mics.len(), 1);
                assert_eq!(window.recent_mics.front().unwrap().counter, 11);
            }
        }
    }

    #[test]
    fn seconds_rollover_preserves_entries_ack_pacing_and_expiry() {
        let mut window = ReplayWindow::new();
        let rollover_ms = (u64::from(u32::MAX) + 1) * 1000;
        window.accept(10, &[7; 8], rollover_ms - 20);
        window.mark_ack_queued(10, &[7; 8], rollover_ms - 15);
        window.accept(11, &[8; 8], rollover_ms + 10);
        assert_eq!(window.recent_mics.len(), 2);
        assert_eq!(window.recent_mics.front().unwrap().accepted_secs, u32::MAX);
        assert_eq!(window.recent_mics.back().unwrap().accepted_secs, 0);
        assert!(!window.can_acknowledge_duplicate(10, &[7; 8], rollover_ms + 84, 100));
        assert!(window.can_acknowledge_duplicate(10, &[7; 8], rollover_ms + 85, 100));
        assert!(window.can_acknowledge_duplicate(11, &[8; 8], rollover_ms + 85, 100));
        window.mark_ack_queued(11, &[8; 8], rollover_ms + 85);
        assert!(!window.can_acknowledge_duplicate(11, &[8; 8], rollover_ms + 184, 100));
        assert!(window.can_acknowledge_duplicate(11, &[8; 8], rollover_ms + 185, 100));
        assert_eq!(
            window.check(10, &[7; 8], rollover_ms + 185),
            ReplayVerdict::Replay
        );
        assert_eq!(window.last_accepted_time_ms, rollover_ms + 10);

        // Prune the pre-wrap entry while retaining the post-wrap entry.
        let expired_ms = rollover_ms - 1000 + REPLAY_STALE_MS + 1;
        assert!(!window.can_acknowledge_duplicate(10, &[7; 8], expired_ms, 0));
        assert!(window.can_acknowledge_duplicate(11, &[8; 8], expired_ms, 0));
        window.accept(12, &[9; 8], expired_ms);
        assert_eq!(window.recent_mics.len(), 2);
        assert_eq!(window.recent_mics.front().unwrap().counter, 11);
    }

    #[test]
    fn ack_offset_covers_the_entire_retention_window() {
        // Exercise offsets beyond u16, including the last retained millisecond.
        let mut window = ReplayWindow::new();
        window.accept(10, &[7; 8], 1_000_000);
        let last_ms = 1_000_000 + REPLAY_STALE_MS;
        window.mark_ack_queued(10, &[7; 8], last_ms - 1);
        assert!(!window.can_acknowledge_duplicate(10, &[7; 8], last_ms, 2));
        assert!(window.can_acknowledge_duplicate(10, &[7; 8], last_ms, 1));
        window.mark_ack_queued(10, &[7; 8], last_ms);
        assert!(!window.can_acknowledge_duplicate(10, &[7; 8], last_ms, 1));
        assert!(!window.can_acknowledge_duplicate(10, &[7; 8], last_ms + 1, 0));
    }

    #[test]
    fn first_ack_waits_for_enqueue_not_payload_acceptance() {
        let mut window = ReplayWindow::new();
        window.accept(10, &[7; 8], 0);
        assert!(window.can_acknowledge_duplicate(10, &[7; 8], 1, 100));
        // A failed enqueue leaves the next copy immediately eligible.
        assert!(window.can_acknowledge_duplicate(10, &[7; 8], 2, 100));
        window.mark_ack_queued(10, &[7; 8], 2);
        assert!(!window.can_acknowledge_duplicate(10, &[7; 8], 101, 100));
        assert!(window.can_acknowledge_duplicate(10, &[7; 8], 102, 100));
        assert_eq!(window.check(10, &[7; 8], 102), ReplayVerdict::Replay);
        assert_eq!(window.last_accepted_time_ms, 0);
    }

    #[test]
    fn interleaved_acks_are_paced_per_mic_and_do_not_refresh_expiry() {
        let mut window = ReplayWindow::new();
        for counter in 1..=2 {
            window.accept(counter, &[counter as u8; 8], 1);
            window.mark_ack_queued(counter, &[counter as u8; 8], 20);
        }
        assert!(!window.can_acknowledge_duplicate(1, &[1; 8], 100, 100));
        assert!(!window.can_acknowledge_duplicate(1, &[9; 8], 120, 100));
        window.mark_ack_queued(1, &[1; 8], REPLAY_STALE_MS);
        assert!(!window.can_acknowledge_duplicate(1, &[1; 8], REPLAY_STALE_MS + 2, 0));
        assert_eq!(window.last_accepted_time_ms, 1);
        window.reset(2, REPLAY_STALE_MS + 2);
        assert!(!window.can_acknowledge_duplicate(1, &[1; 8], REPLAY_STALE_MS + 3, 0));
    }
}
