//! What the Bluetooth and GNSS pages' readouts say.

use heapless::String;

use crate::model::{BluetoothReading, GnssReading};

/// What the Phone row says.
pub(crate) fn phone(reading: BluetoothReading) -> &'static str {
    if reading.connected {
        "Connected"
    } else if reading.usb_host {
        "Off while on USB"
    } else {
        "Not connected"
    }
}

/// A reading's values, as its rows show them.
pub(crate) struct GnssTexts {
    pub(crate) position: Option<String<32>>,
    pub(crate) altitude: Option<String<16>>,
    pub(crate) satellites: String<16>,
}

impl GnssTexts {
    pub(crate) fn of(reading: &GnssReading) -> Self {
        let position = reading
            .position
            .map(|(latitude, longitude)| position(latitude, longitude));
        let altitude = reading.altitude.map(|meters| {
            let mut text = String::new();
            let minus = if meters < 0 { "\u{2212}" } else { "" };
            _ = core::fmt::write(
                &mut text,
                format_args!("{minus}{} m", meters.unsigned_abs()),
            );
            text
        });
        let mut satellites = String::new();
        _ = match reading.in_view {
            Some(seen) => {
                core::fmt::write(&mut satellites, format_args!("{} of {seen}", reading.used))
            }
            None => core::fmt::write(&mut satellites, format_args!("{}", reading.used)),
        };
        Self {
            position,
            altitude,
            satellites,
        }
    }
}

/// A latitude and longitude in millionths of a degree, as a position is
/// written: "46.85245, −121.76040".
pub(crate) fn position(latitude: i32, longitude: i32) -> String<32> {
    let mut text = String::new();
    push_degrees(&mut text, latitude);
    _ = text.push_str(", ");
    push_degrees(&mut text, longitude);
    text
}

/// `micro` millionths of a degree, to five places: about a meter.
fn push_degrees(text: &mut String<32>, micro: i32) {
    let minus = if micro < 0 { "\u{2212}" } else { "" };
    let tenths_of_micro = (micro.unsigned_abs() + 5) / 10;
    _ = core::fmt::write(
        text,
        format_args!(
            "{minus}{}.{:05}",
            tenths_of_micro / 100_000,
            tenths_of_micro % 100_000
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn degrees(micro: i32) -> String<32> {
        let mut text = String::new();
        push_degrees(&mut text, micro);
        text
    }

    #[test]
    fn degrees_round_to_five_places() {
        assert_eq!(degrees(46_852_454), "46.85245");
        assert_eq!(degrees(46_852_456), "46.85246");
        assert_eq!(degrees(-121_760_550), "\u{2212}121.76055");
        assert_eq!(degrees(5), "0.00001");
        assert_eq!(degrees(0), "0.00000");
    }

    /// USB explains why no phone can connect, not one that already has.
    #[test]
    fn the_phone_row_says_when_usb_has_the_device() {
        let idle = BluetoothReading::default();
        assert_eq!(phone(idle), "Not connected");
        let wired = BluetoothReading {
            usb_host: true,
            ..idle
        };
        assert_eq!(phone(wired), "Off while on USB");
        let connected = BluetoothReading {
            connected: true,
            ..wired
        };
        assert_eq!(phone(connected), "Connected");
    }
}
