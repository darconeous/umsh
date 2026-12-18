//! What the pages about peers, repeaters, and routes say, apart from how
//! they draw it: the readings, labels, and signal strengths.

use embedded_graphics::pixelcolor::Rgb565;
use heapless::String;

use crate::model::{Signal, age};
use crate::nav::HOLD_CHOICES;
use crate::{models, theme};

/// What Hold for reads, by [`HOLD_CHOICES`].
pub(crate) const HOLD_LABELS: [&str; HOLD_CHOICES.len()] =
    ["30 min", "1 hour", "4 hours", "12 hours", "1 day"];

/// Of four bars, how strongly a hop was heard, by its signal-to-noise
/// ratio.
pub(crate) fn lit(signal: Signal) -> u8 {
    match signal.snr {
        50.. => 4,
        0.. => 3,
        -50.. => 2,
        _ => 1,
    }
}

/// Green for a hop heard well, amber, then red as it fades.
pub(crate) fn bar_color(lit: u8) -> Rgb565 {
    match lit {
        3.. => theme::GREEN,
        2 => theme::AMBER,
        _ => theme::RED,
    }
}

/// A minus sign where `negative`, a true one.
fn minus(negative: bool) -> &'static str {
    if negative { "\u{2212}" } else { "" }
}

/// A reading, such as `−97 dBm · SNR 6.5 dB`, with true minuses.
pub(crate) fn signal_text(signal: Signal) -> String<32> {
    let mut text = String::new();
    _ = core::fmt::write(
        &mut text,
        format_args!("{} \u{B7} {}", dbm_text(signal), snr_text(signal)),
    );
    text
}

/// A reading's strength alone, such as `−97 dBm`.
pub(crate) fn dbm_text(signal: Signal) -> String<12> {
    let mut text = String::new();
    _ = core::fmt::write(
        &mut text,
        format_args!(
            "{}{} dBm",
            minus(signal.rssi < 0),
            signal.rssi.unsigned_abs()
        ),
    );
    text
}

/// A reading's signal-to-noise ratio alone, such as `SNR 6.5 dB`.
pub(crate) fn snr_text(signal: Signal) -> String<16> {
    let snr = signal.snr.unsigned_abs();
    let mut text = String::new();
    _ = core::fmt::write(
        &mut text,
        format_args!("SNR {}{}.{} dB", minus(signal.snr < 0), snr / 10, snr % 10),
    );
    text
}

/// When a repeater's listing was read, `ms` ago, such as `Read 12m ago`.
pub(crate) fn read_text(ms: u64) -> String<24> {
    let ago = age(Some(0), Some((ms / 1000).min(u64::from(u32::MAX)) as u32));
    let mut text: String<24> = String::new();
    if ago == "now" {
        _ = text.push_str("Read just now");
    } else {
        _ = core::fmt::write(&mut text, format_args!("Read {ago} ago"));
    }
    text
}

/// How a repeater heard another (`signal`, or over a link where there is
/// none), how long ago, and how far from it, such as
/// `−101 dBm · SNR 1.5 · 6m · 6.1 km`.
pub(crate) fn reading(
    signal: Option<Signal>,
    heard_min: Option<u16>,
    distance_m: Option<u32>,
) -> String<48> {
    let mut text: String<48> = String::new();
    match signal {
        Some(signal) => {
            let snr = signal.snr.unsigned_abs();
            _ = core::fmt::write(
                &mut text,
                format_args!(
                    "{}{} dBm \u{B7} SNR {}{}.{}",
                    minus(signal.rssi < 0),
                    signal.rssi.unsigned_abs(),
                    minus(signal.snr < 0),
                    snr / 10,
                    snr % 10,
                ),
            );
        }
        // Heard over a link, not the air.
        None => _ = text.push_str("Bridged"),
    }
    if let Some(min) = heard_min {
        let ago = age(Some(0), Some(u32::from(min) * 60));
        _ = core::fmt::write(&mut text, format_args!(" \u{B7} {ago}"));
    }
    if let Some(m) = distance_m {
        _ = match m {
            0..1_000 => core::fmt::write(&mut text, format_args!(" \u{B7} {m} m")),
            1_000..10_000 => core::fmt::write(
                &mut text,
                format_args!(" \u{B7} {}.{} km", m / 1000, m % 1000 / 100),
            ),
            _ => core::fmt::write(&mut text, format_args!(" \u{B7} {} km", m / 1000)),
        };
    }
    text
}

/// What a device is called by its model.
pub(crate) fn model_name(model: u16) -> &'static str {
    models::name(model).unwrap_or("Device")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bars_light_by_snr() {
        let at = |snr| lit(Signal { rssi: -90, snr });
        assert_eq!(
            [at(80), at(50), at(0), at(-1), at(-50), at(-51)],
            [4, 4, 3, 2, 2, 1]
        );
        assert_eq!(bar_color(4), theme::GREEN);
        assert_eq!(bar_color(2), theme::AMBER);
        assert_eq!(bar_color(1), theme::RED);
    }

    #[test]
    fn readings_use_true_minuses() {
        let signal = Signal {
            rssi: -97,
            snr: -65,
        };
        assert_eq!(
            signal_text(signal).as_str(),
            "\u{2212}97 dBm \u{B7} SNR \u{2212}6.5 dB"
        );
        assert_eq!(
            reading(
                Some(Signal {
                    rssi: -101,
                    snr: 15
                }),
                Some(6),
                Some(6_150)
            )
            .as_str(),
            "\u{2212}101 dBm \u{B7} SNR 1.5 \u{B7} 6m \u{B7} 6.1 km"
        );
        assert_eq!(
            reading(None, None, Some(420)).as_str(),
            "Bridged \u{B7} 420 m"
        );
        assert_eq!(
            reading(None, None, Some(12_345)).as_str(),
            "Bridged \u{B7} 12 km"
        );
    }

    #[test]
    fn a_listing_says_when_it_was_read() {
        assert_eq!(read_text(10_000).as_str(), "Read just now");
        assert_eq!(read_text(12 * 60_000).as_str(), "Read 12m ago");
    }
}
