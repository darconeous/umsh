//! T1000-E battery level calibration.

use umsh_ux_tracker::battery::OcvCurve;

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

#[cfg(test)]
mod tests {
    use super::*;
    use umsh_ux_tracker::battery::{BatteryThresholds, LevelEstimator, LevelSample, classify};

    fn level(mv: u16) -> u8 {
        let mut estimator = LevelEstimator::with_curve(DISCHARGE_CURVE);
        estimator.sample(LevelSample {
            battery_mv: mv,
            state: classify(mv, false, false, BatteryThresholds::default()),
            load_recent: false,
            now_ms: 0,
        });
        estimator.level().unwrap()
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
                let mut estimator = LevelEstimator::with_curve(DISCHARGE_CURVE);
                for (i, mv) in readings.into_iter().enumerate() {
                    estimator.sample(LevelSample {
                        battery_mv: mv,
                        state: classify(mv, false, false, BatteryThresholds::default()),
                        load_recent: i == 5,
                        now_ms: i as u32 * interval_ms,
                    });
                    if i >= 4 {
                        assert_eq!(
                            estimator.level(),
                            Some(expected),
                            "{mv} mV at {interval_ms} ms"
                        );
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
