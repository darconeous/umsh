//! The Battery page's readouts: which a reading fills, and what each says;
//! and the battery profile's.

use heapless::String;

use super::statistics::{Value, grouped};
use crate::model::{BatteryControl, BatteryReading, Charge, ChargeMode, GaugeSetup};

/// Every readout the screen can show, in order; its place here names its
/// row.
pub(crate) const NAMES: [&str; 11] = [
    "Level",
    "Status",
    "Voltage",
    "Current",
    "Remaining",
    "Capacity",
    "Health",
    "Cycles",
    "Standby time",
    "Time to full",
    "Temperature",
];

/// The places in [`NAMES`] shown, and how many there are.
pub(crate) type Shown = ([u8; NAMES.len()], usize);

/// Health's place in [`NAMES`].
const HEALTH: usize = 6;

/// The rows `reading` has a value for, in order. Charging to `mode`
/// Longer life, the cell holds less than it could: Health is not shown.
pub(crate) fn shown(reading: &BatteryReading, mode: Option<ChargeMode>) -> Shown {
    let mut places = [0; NAMES.len()];
    let mut count = 0;
    for place in 0..NAMES.len() {
        if place == HEALTH && mode == Some(ChargeMode::Longer) {
            continue;
        }
        if !text(reading, place).is_empty() {
            places[count] = place as u8;
            count += 1;
        }
    }
    (places, count)
}

/// The value of row `place`, or empty where `reading` has none.
pub(crate) fn text(reading: &BatteryReading, place: usize) -> Value {
    let mut text = Value::new();
    let gauge = reading.gauge.unwrap_or_default();
    let charge = reading.charge;
    let mut put = |args: core::fmt::Arguments<'_>| _ = core::fmt::write(&mut text, args);
    match place {
        0 => {
            if let Some(percent) = reading.percent {
                put(format_args!("{percent}%"));
            }
        }
        1 => {
            if let Some(charge) = charge {
                put(format_args!(
                    "{}",
                    match charge {
                        Charge::Discharging => "On battery",
                        Charge::Charging => "Charging",
                        Charge::Charged => "Charged",
                        Charge::NotCharging => "Not charging",
                    }
                ));
            }
        }
        2 => {
            if let Some(millivolts) = reading.millivolts {
                let centivolts = (u32::from(millivolts) + 5) / 10;
                put(format_args!(
                    "{}.{:02} V",
                    centivolts / 100,
                    centivolts % 100
                ));
            }
        }
        3 => {
            if let Some(ma) = gauge.current_ma {
                put(format_args!("{ma} mA"));
            }
        }
        4 | 5 => {
            let mah = if place == 4 {
                gauge.remaining_mah
            } else {
                gauge.full_mah
            };
            if let Some(mah) = mah {
                put(format_args!("{} mAh", grouped(u32::from(mah))));
            }
        }
        6 => {
            if let Some(percent) = gauge.health_percent {
                put(format_args!("{percent}%"));
            }
        }
        7 => {
            if let Some(cycles) = gauge.cycles {
                put(format_args!("{}", grouped(u32::from(cycles))));
            }
        }
        // What is left over the drain on battery, averaged: charging or
        // not.
        8 => {
            if let (Some(mah), Some(ma)) = (gauge.remaining_mah, gauge.average_drain_ma)
                && ma > 0
            {
                let minutes = u32::from(mah) * 60 / u32::from(ma);
                duration(&mut put, u16::try_from(minutes).unwrap_or(u16::MAX));
            }
        }
        // Only while it is the way the charge is going.
        9 => {
            if let Some(minutes) = gauge
                .minutes_to_full
                .filter(|_| charge == Some(Charge::Charging))
            {
                duration(&mut put, minutes);
            }
        }
        10 => {
            if let Some(dk) = gauge.temperature_dk {
                // Tenths of a kelvin to tenths of a degree, 273.15 K being 0 °C.
                let tenths = i32::from(dk) - 2_732;
                let sign = if tenths < 0 { "-" } else { "" };
                let tenths = tenths.unsigned_abs();
                put(format_args!("{sign}{}.{} °C", tenths / 10, tenths % 10));
            }
        }
        _ => {}
    }
    text
}

/// What Set up gauge's row says of `setup` at its end, if anything.
pub(crate) fn gauge_setup_text(setup: GaugeSetup) -> Option<&'static str> {
    match setup {
        GaugeSetup::Working => Some("Setting up"),
        GaugeSetup::Offered { failed: true, .. } => Some("Failed"),
        GaugeSetup::Offered { failed: false, .. } | GaugeSetup::None => None,
    }
}

/// The battery profile's name, and what it sets that its page reads out.
pub(crate) const PROFILE_NAME: &str = "LilyGo 1500 mAh";
pub(crate) const PROFILE_READOUTS: [(&str, &str); 4] = [
    ("Design capacity", "1,500 mAh"),
    ("10% left", "3.42 V"),
    ("3% left", "3.34 V"),
    ("Empty", "3.12 V"),
];

/// What Charge limit's row says at its end: the mode, that the last write
/// failed, or that the gauge holds settings of no mode.
pub(crate) fn charge_limit_text(control: &BatteryControl) -> Option<&'static str> {
    if !control.mode_busy {
        if control.mode_failed {
            return Some("Failed");
        }
        if control.mode_custom {
            return Some("Custom");
        }
    }
    control.mode.map(charge_mode_name)
}

/// What a charge mode is called.
pub(crate) const fn charge_mode_name(mode: ChargeMode) -> &'static str {
    match mode {
        ChargeMode::Full => "Full charge",
        ChargeMode::Longer => "Longer life",
    }
}

/// The charge modes, as Charge limit lists them.
pub(crate) const CHARGE_MODES: [ChargeMode; 2] = [ChargeMode::Full, ChargeMode::Longer];

/// `minutes`, in its two largest units.
fn duration(put: &mut impl FnMut(core::fmt::Arguments<'_>), minutes: u16) {
    let (days, hours, minutes) = (minutes / 1_440, minutes / 60 % 24, minutes % 60);
    if days > 0 {
        put(format_args!("{days}d {hours}h"));
    } else if hours > 0 {
        put(format_args!("{hours}h {minutes}m"));
    } else {
        put(format_args!("{minutes}m"));
    }
}

/// A charge, as the Device list gives it.
pub(crate) fn percent_text(percent: u8) -> String<8> {
    let mut text = String::new();
    _ = core::fmt::write(&mut text, format_args!("{percent}%"));
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::GaugeReading;

    fn names(reading: &BatteryReading) -> heapless::Vec<&'static str, 11> {
        names_in(reading, None)
    }

    fn names_in(
        reading: &BatteryReading,
        mode: Option<ChargeMode>,
    ) -> heapless::Vec<&'static str, 11> {
        let (places, count) = shown(reading, mode);
        places[..count]
            .iter()
            .map(|&place| NAMES[usize::from(place)])
            .collect()
    }

    fn row(reading: &BatteryReading, name: &str) -> Value {
        text(reading, NAMES.iter().position(|n| *n == name).unwrap())
    }

    #[test]
    fn volts_round_to_two_places() {
        for (mv, expected) in [(3_921, "3.92 V"), (3_925, "3.93 V"), (4_200, "4.20 V")] {
            let reading = BatteryReading {
                millivolts: Some(mv),
                ..BatteryReading::default()
            };
            assert_eq!(row(&reading, "Voltage"), expected);
        }
    }

    #[test]
    fn a_board_without_a_gauge_shows_what_it_reads() {
        let reading = BatteryReading {
            percent: Some(64),
            charge: Some(Charge::Discharging),
            millivolts: Some(3_812),
            gauge: None,
        };
        assert_eq!(names(&reading), ["Level", "Status", "Voltage"]);
    }

    #[test]
    fn gauge_rows_follow_the_charge() {
        let gauge = GaugeReading {
            current_ma: Some(-148),
            remaining_mah: Some(1_206),
            full_mah: Some(1_884),
            health_percent: Some(96),
            cycles: Some(37),
            minutes_to_empty: Some(489),
            minutes_to_full: Some(75),
            temperature_dk: None,
            average_drain_ma: Some(148),
        };
        let mut reading = BatteryReading {
            percent: Some(64),
            charge: Some(Charge::Discharging),
            millivolts: Some(3_812),
            gauge: Some(gauge),
        };
        assert_eq!(
            names(&reading),
            [
                "Level",
                "Status",
                "Voltage",
                "Current",
                "Remaining",
                "Capacity",
                "Health",
                "Cycles",
                "Standby time"
            ]
        );
        assert_eq!(row(&reading, "Current"), "-148 mA");
        assert_eq!(row(&reading, "Remaining"), "1,206 mAh");
        assert_eq!(row(&reading, "Health"), "96%");
        // 1,206 mAh over 148 mA.
        assert_eq!(row(&reading, "Standby time"), "8h 8m");

        // Standby time stays while plugged in; Time to full joins it.
        reading.charge = Some(Charge::Charging);
        let shown = names(&reading);
        assert!(shown.contains(&"Standby time"));
        assert_eq!(row(&reading, "Time to full"), "1h 15m");

        reading.charge = Some(Charge::Charged);
        let shown = names(&reading);
        assert!(shown.contains(&"Standby time") && !shown.contains(&"Time to full"));
    }

    #[test]
    fn standby_time_waits_for_an_average() {
        let mut gauge = GaugeReading {
            remaining_mah: Some(1_500),
            ..GaugeReading::default()
        };
        let reading = |gauge| BatteryReading {
            charge: Some(Charge::Discharging),
            gauge: Some(gauge),
            ..BatteryReading::default()
        };
        assert!(!names(&reading(gauge)).contains(&"Standby time"));
        gauge.average_drain_ma = Some(0);
        assert!(!names(&reading(gauge)).contains(&"Standby time"));
        // A drain too small to count says the longest it can.
        gauge.average_drain_ma = Some(1);
        assert_eq!(row(&reading(gauge), "Standby time"), "45d 12h");
        gauge.average_drain_ma = Some(20);
        assert_eq!(row(&reading(gauge), "Standby time"), "3d 3h");
    }

    #[test]
    fn longer_life_hides_health() {
        let reading = BatteryReading {
            gauge: Some(GaugeReading {
                health_percent: Some(96),
                cycles: Some(37),
                ..GaugeReading::default()
            }),
            ..BatteryReading::default()
        };
        assert_eq!(
            names_in(&reading, Some(ChargeMode::Full)),
            ["Health", "Cycles"]
        );
        assert_eq!(names_in(&reading, Some(ChargeMode::Longer)), ["Cycles"]);
    }

    #[test]
    fn charge_limit_says_the_mode_or_that_it_failed() {
        let mut control = BatteryControl::default();
        assert_eq!(charge_limit_text(&control), None);
        control.mode = Some(ChargeMode::Longer);
        assert_eq!(charge_limit_text(&control), Some("Longer life"));
        control.mode_failed = true;
        assert_eq!(charge_limit_text(&control), Some("Failed"));
        // Written again, it names the mode being written.
        control.mode_busy = true;
        assert_eq!(charge_limit_text(&control), Some("Longer life"));
    }

    #[test]
    fn charge_limit_says_custom_for_settings_of_no_mode() {
        let mut control = BatteryControl {
            mode_custom: true,
            ..BatteryControl::default()
        };
        assert_eq!(charge_limit_text(&control), Some("Custom"));
        // A failed write says so first.
        control.mode_failed = true;
        assert_eq!(charge_limit_text(&control), Some("Failed"));
        control.mode_failed = false;
        control.mode = Some(ChargeMode::Full);
        control.mode_busy = true;
        assert_eq!(charge_limit_text(&control), Some("Full charge"));
    }

    #[test]
    fn durations_and_temperatures_read_naturally() {
        let mut reading = BatteryReading {
            charge: Some(Charge::Discharging),
            gauge: Some(GaugeReading {
                remaining_mah: Some(45),
                average_drain_ma: Some(60),
                temperature_dk: Some(2_981),
                ..GaugeReading::default()
            }),
            ..BatteryReading::default()
        };
        assert_eq!(row(&reading, "Standby time"), "45m");
        assert_eq!(row(&reading, "Temperature"), "24.9 °C");
        reading.gauge = Some(GaugeReading {
            remaining_mah: Some(3 * 1_440 + 125),
            average_drain_ma: Some(60),
            temperature_dk: Some(2_682),
            ..GaugeReading::default()
        });
        assert_eq!(row(&reading, "Standby time"), "3d 2h");
        assert_eq!(row(&reading, "Temperature"), "-5.0 °C");
    }
}
