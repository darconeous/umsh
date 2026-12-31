//! T1000-E battery level calibration.

use umsh_ux_tracker::battery::{BatteryState, LevelEstimator, LevelSample, OcvCurve};

/// Fit the 21 displayed levels, including 100% and 0%, to equal shares
/// of the 61.8 hours from full charge to 3.40 V in one T1000-E discharge.
/// The log sampled VBAT about once a minute. Fit the transitions after
/// the estimator's median filter, discharge clamp and five-point rounding.
///
/// The last step begins near 3.66 V. The time below 3.40 V is reserve
/// outside the calibration. The shutdown policy uses measured voltage.
pub const DISCHARGE_CURVE: OcvCurve = OcvCurve::new(&[
    (3_400, 0),
    (3_652, 2),
    (3_663, 3),
    (3_680, 10),
    (3_718, 15),
    (3_734, 20),
    (3_750, 24),
    (3_762, 34),
    (3_775, 40),
    (3_786, 45),
    (3_802, 50),
    (3_822, 55),
    (3_868, 60),
    (3_897, 65),
    (3_960, 75),
    (3_980, 80),
    (4_054, 88),
    (4_094, 93),
    (4_150, 100),
]);

/// Minimum filtered terminal voltage for each 5% step from 5% to 80%.
/// The overnight capture reached the bend near 4.18 V after 112 minutes.
/// Assume constant current up to that point and fit one step per seven
/// minutes to the median of five minute-spaced readings. The 80% split is
/// an estimate.
const CHARGING_MV: [u16; 16] = [
    3_780, 3_850, 3_875, 3_915, 3_935, 3_940, 3_950, 3_955, 3_975, 3_995, 4_020, 4_040, 4_070,
    4_105, 4_135, 4_170,
];
const SETTLE_MS: u32 = 120_000;
const SAMPLE_MS: u32 = 60_000;
/// Four equal intervals across the observed 57-minute taper. The last
/// step to 100% requires the charger's completion signal.
const TAPER_STEP_MS: u32 = 858_000;

/// Battery gauge for the T1000-E's voltage divider and charger.
pub struct BatteryEstimator {
    discharge: LevelEstimator,
    charging: Option<Charging>,
}

impl Default for BatteryEstimator {
    fn default() -> Self {
        Self {
            discharge: LevelEstimator::with_curve(DISCHARGE_CURVE),
            charging: None,
        }
    }
}

impl BatteryEstimator {
    /// Feed every monitor reading, including power transitions. The level
    /// is absent while settling or when powered with no active charge or
    /// completion indication.
    pub fn sample(&mut self, sample: LevelSample) -> Option<u8> {
        // External power must release the discharge clamp even on a brief
        // charge that ends before we can estimate a charging level.
        self.discharge.sample(sample);
        if sample.state != BatteryState::BatteryCharging {
            self.charging = None;
            return self.discharge.level();
        }
        self.charging
            .get_or_insert_with(|| Charging::new(sample.now_ms))
            .sample(sample.now_ms, sample.battery_mv)
    }
}

/// State for one uninterrupted period of active charging.
struct Charging {
    last_sample_ms: u32,
    window: [u16; 5],
    len: usize,
    level: Option<u8>,
    taper_start_ms: Option<u32>,
}

impl Charging {
    fn new(now_ms: u32) -> Self {
        Self {
            last_sample_ms: now_ms,
            window: [0; 5],
            len: 0,
            level: None,
            taper_start_ms: None,
        }
    }

    fn sample(&mut self, now_ms: u32, mv: u16) -> Option<u8> {
        let candidate = if let Some(start) = self.taper_start_ms {
            // Once voltage levels off, noise cannot restart the timer.
            let steps = now_ms.wrapping_sub(start) / TAPER_STEP_MS;
            80 + 5 * steps.min(3) as u8
        } else {
            // Discard the plug-in transient entirely. The powered monitor
            // runs every second and on demand, but the calibration needs
            // minute-spaced readings. Never backfill a gap with one sample.
            let wait = if self.len == 0 { SETTLE_MS } else { SAMPLE_MS };
            if now_ms.wrapping_sub(self.last_sample_ms) < wait {
                return self.level;
            }
            self.last_sample_ms = now_ms;
            self.window.rotate_left(1);
            self.window[self.window.len() - 1] = mv;
            self.len = (self.len + 1).min(self.window.len());
            if self.len < self.window.len() {
                return None;
            }

            let mut sorted = self.window;
            sorted.sort_unstable();
            let median = sorted[sorted.len() / 2];
            let steps = CHARGING_MV.partition_point(|&threshold| threshold <= median);
            if steps == CHARGING_MV.len() {
                self.taper_start_ms = Some(now_ms);
            }
            5 * steps as u8
        };
        self.level = Some(candidate.max(self.level.unwrap_or(0)));
        self.level
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use umsh_ux_tracker::battery::{BatteryThresholds, classify};

    fn reading(now_ms: u32, battery_mv: u16, state: BatteryState) -> LevelSample {
        LevelSample {
            now_ms,
            battery_mv,
            state,
            load_recent: false,
        }
    }

    fn charging(now_ms: u32, mv: u16) -> LevelSample {
        reading(now_ms, mv, BatteryState::BatteryCharging)
    }

    #[test]
    fn plug_in_discards_transients_and_waits_for_five_spaced_readings() {
        let mut gauge = BatteryEstimator::default();
        let mut now = 0;
        for _ in 0..5 {
            assert_eq!(
                gauge.sample(reading(now, 3_700, BatteryState::BatteryOnly)),
                Some(15)
            );
            now += 60_000;
        }
        // Even a sustained plug-in overshoot and a burst of extra reads
        // cannot advance the window or start the taper timer.
        for sec in 0..360 {
            let mv = if sec < 120 || sec == 240 {
                4_200
            } else {
                4_000
            };
            assert_eq!(gauge.sample(charging(now + sec * 1_000, mv)), None);
        }
        assert_eq!(gauge.sample(charging(now + 360_000, 4_000)), Some(50));
        for min in 7..=9 {
            assert_eq!(gauge.sample(charging(now + min * 60_000, 3_990)), Some(50));
        }
        // The next discharge reading sees the partial charge immediately.
        assert_eq!(
            gauge.sample(reading(now + 550_000, 3_800, BatteryState::BatteryOnly)),
            Some(50)
        );
    }

    #[test]
    fn unplugging_or_pausing_restarts_the_settling_period() {
        let mut gauge = BatteryEstimator::default();
        for min in 0..=5 {
            assert_eq!(gauge.sample(charging(min * 60_000, 4_190)), None);
        }
        assert_eq!(
            gauge.sample(reading(301_000, 3_700, BatteryState::BatteryOnly)),
            Some(15)
        );
        for min in 0..=5 {
            assert_eq!(gauge.sample(charging(302_000 + min * 60_000, 3_935)), None);
        }
        assert_eq!(gauge.sample(charging(662_000, 3_935)), Some(25));
        assert_eq!(
            gauge.sample(reading(663_000, 4_000, BatteryState::BatteryNotCharging)),
            None
        );
        assert_eq!(gauge.sample(charging(664_000, 4_190)), None);
        assert_eq!(
            gauge.sample(reading(665_000, 4_190, BatteryState::BatteryCharged)),
            Some(100)
        );
        assert_eq!(gauge.sample(charging(666_000, 4_190)), None);
    }

    #[test]
    fn taper_uses_elapsed_time_across_wrap_and_waits_for_completion() {
        let mut gauge = BatteryEstimator::default();
        let start = u32::MAX - 600_000;
        for min in 0..=5 {
            assert_eq!(gauge.sample(charging(start + min * 60_000, 4_165)), None);
        }
        for (min, level) in [(6, 75), (7, 75), (8, 80)] {
            assert_eq!(
                gauge.sample(charging(start + min * 60_000, 4_170)),
                Some(level)
            );
        }
        let knee = start + 480_000;
        for (ms, level) in [
            (857_999, 80),
            (858_000, 85),
            (1_716_000, 90),
            (2_574_000, 95),
            (7_200_000, 95),
        ] {
            assert_eq!(
                gauge.sample(charging(knee.wrapping_add(ms), 4_165)),
                Some(level)
            );
        }
        let done = knee.wrapping_add(7_201_000);
        assert_eq!(
            gauge.sample(reading(done, 4_195, BatteryState::BatteryCharged)),
            Some(100)
        );
        // A top-up has its own settling window and timer.
        for min in 0..=5 {
            assert_eq!(
                gauge.sample(charging(done + 1_000 + min * 60_000, 4_190)),
                None
            );
        }
        assert_eq!(gauge.sample(charging(done + 361_000, 4_190)), Some(80));
    }

    fn level(mv: u16) -> u8 {
        let state = classify(mv, false, false, BatteryThresholds::default());
        BatteryEstimator::default()
            .sample(reading(0, mv, state))
            .unwrap()
    }

    #[test]
    fn one_low_reading_after_a_load_does_not_lock_in_a_drop() {
        // Discharge log excerpts with a simulated load at the sixth sample.
        // The next reading alone would imply 25% and 10%, respectively.
        for (readings, expected) in [
            ([3782, 3765, 3774, 3770, 3770, 3768, 3752, 3775], 40),
            ([3708, 3712, 3708, 3703, 3705, 3707, 3696, 3710], 15),
        ] {
            for interval_ms in [63_000, 300_000] {
                let mut estimator = BatteryEstimator::default();
                for (i, mv) in readings.into_iter().enumerate() {
                    let level = estimator.sample(LevelSample {
                        battery_mv: mv,
                        state: classify(mv, false, false, BatteryThresholds::default()),
                        load_recent: i == 5,
                        now_ms: i as u32 * interval_ms,
                    });
                    if i >= 4 {
                        assert_eq!(level, Some(expected), "{mv} mV at {interval_ms} ms");
                    }
                }
            }
        }
    }

    #[test]
    fn discharge_steps_follow_equal_runtime_intervals() {
        assert_eq!(level(4_197), 100);
        assert_eq!(level(4_150), 100);
        assert_eq!(level(3_400), 0);
        assert_eq!(level(3_041), 0);

        // Running minimum of the five-sample median 30 minutes before
        // and after each target transition at n/21 of the recorded run
        // to 3.40 V. Each pair brackets one five-point drop.
        let transitions = [
            (4_144, 4_122),
            (4_097, 4_083),
            (4_055, 4_048),
            (4_011, 3_991),
            (3_976, 3_965),
            (3_949, 3_937),
            (3_918, 3_905),
            (3_888, 3_879),
            (3_849, 3_840),
            (3_812, 3_809),
            (3_795, 3_788),
            (3_781, 3_779),
            (3_774, 3_768),
            (3_763, 3_759),
            (3_756, 3_752),
            (3_745, 3_740),
            (3_728, 3_723),
            (3_703, 3_696),
            (3_675, 3_670),
            (3_659, 3_647),
        ];
        for (i, (before, after)) in transitions.into_iter().enumerate() {
            let expected = 100 - 5 * i as u8;
            assert_eq!(level(before), expected, "{before} mV");
            assert_eq!(level(after), expected - 5, "{after} mV");
        }
    }
}
