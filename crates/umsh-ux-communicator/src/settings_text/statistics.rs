//! The Statistics page's readouts: which it shows, and what each says.

use heapless::{String, Vec};

use crate::model::{RestartCause, Statistics};

/// A readout's value.
pub(crate) type Value = String<20>;

/// Every readout the screen can show, in order; its place here names its
/// row.
pub(crate) const NAMES: [&str; 18] = [
    "Uptime",
    "Airtime",
    "Airtime heard",
    "Packets sent",
    "Channel busy",
    "Packets heard",
    "Bad CRC",
    "Not UMSH",
    "For this node",
    "Forwarded",
    "Forwards dropped",
    "Forwards canceled",
    "MeshCore seen",
    "MeshCore routed",
    "MeshCore flooded",
    "MeshCore declined",
    "Repeaters heard",
    "Last restart",
];

/// The readouts to show, each with its place in [`NAMES`]: Uptime always,
/// empty until it is known, and the airtime, `airtime` tenths of a percent
/// of the hour, with the airtime heard under it; then each counter the
/// device keeps.
pub(crate) fn readouts(stats: &Statistics, airtime: u16) -> Vec<(usize, Value), { NAMES.len() }> {
    let mut shown = Vec::new();
    _ = shown.push((0, stats.uptime.map(uptime).unwrap_or_default()));
    _ = shown.push((1, airtime_text(airtime)));
    if let Some(tenths) = stats.received_airtime {
        _ = shown.push((2, airtime_heard_text(tenths)));
    }
    let counters = [
        stats.sent,
        stats.channel_busy,
        stats.heard,
        stats.bad_crc,
        stats.other,
        stats.accepted,
        stats.forwarded,
        stats.forward_dropped,
        stats.forward_cancelled,
        stats.meshcore_seen,
        stats.meshcore_routed,
        stats.meshcore_flooded,
        stats.meshcore_declined,
    ];
    for (place, count) in (3..).zip(counters) {
        if let Some(count) = count {
            _ = shown.push((place, grouped(count)));
        }
    }
    if let Some(heard) = stats.repeaters_heard {
        _ = shown.push((16, grouped(u32::from(heard))));
    }
    if let Some(cause) = stats.last_restart {
        _ = shown.push((17, restart_text(cause)));
    }
    shown
}

/// Why the device last started, in a word.
fn restart_text(cause: RestartCause) -> Value {
    let name = match cause {
        RestartCause::PowerOn => "Power on",
        RestartCause::External => "External",
        RestartCause::Software => "Software",
        RestartCause::Restored => "Restored",
        RestartCause::Crash => "Crash",
        RestartCause::Assert => "Assertion",
        RestartCause::Other => "Other",
        RestartCause::Unknown => "Unknown",
        RestartCause::Watchdog => "Watchdog",
        RestartCause::Brownout => "Brownout",
        RestartCause::Code(code) => {
            let mut text = Value::new();
            _ = core::fmt::write(&mut text, format_args!("Code {code}"));
            return text;
        }
    };
    Value::try_from(name).unwrap_or_default()
}

/// The hour's airtime spent, from `tenths` of a percent, to one decimal
/// place.
pub(crate) fn airtime_text(tenths: u16) -> Value {
    let mut text = Value::new();
    _ = core::fmt::write(
        &mut text,
        format_args!("{}.{}% this hour", tenths / 10, tenths % 10),
    );
    text
}

/// The share of the past five minutes other transmitters held the channel,
/// from `tenths` of a percent, to one decimal place.
fn airtime_heard_text(tenths: u16) -> Value {
    let mut text = Value::new();
    _ = core::fmt::write(
        &mut text,
        format_args!("{}.{}% last 5 min", tenths / 10, tenths % 10),
    );
    text
}

/// `count`, its thousands set apart by commas.
pub(crate) fn grouped(count: u32) -> Value {
    let mut digits: String<10> = String::new();
    _ = core::fmt::write(&mut digits, format_args!("{count}"));
    let mut text = Value::new();
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            _ = text.push(',');
        }
        _ = text.push(digit);
    }
    text
}

/// `seconds` of running, in its two largest units.
fn uptime(seconds: u32) -> Value {
    let (days, hours) = (seconds / 86_400, seconds / 3_600 % 24);
    let (minutes, seconds) = (seconds / 60 % 60, seconds % 60);
    let mut text = Value::new();
    _ = if days > 0 {
        core::fmt::write(&mut text, format_args!("{days}d {hours}h"))
    } else if hours > 0 {
        core::fmt::write(&mut text, format_args!("{hours}h {minutes}m"))
    } else if minutes > 0 {
        core::fmt::write(&mut text, format_args!("{minutes}m {seconds}s"))
    } else {
        core::fmt::write(&mut text, format_args!("{seconds}s"))
    };
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_are_grouped_by_thousands() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(3_906), "3,906");
        assert_eq!(grouped(u32::MAX), "4,294,967,295");
    }

    #[test]
    fn uptime_reads_in_its_two_largest_units() {
        assert_eq!(uptime(45), "45s");
        assert_eq!(uptime(125), "2m 5s");
        assert_eq!(uptime(3 * 3_600 + 12 * 60), "3h 12m");
        assert_eq!(uptime(93_784), "1d 2h");
    }

    #[test]
    fn airtime_reads_to_one_decimal_place() {
        assert_eq!(airtime_text(0), "0.0% this hour");
        assert_eq!(airtime_text(3), "0.3% this hour");
        assert_eq!(airtime_text(127), "12.7% this hour");
        assert_eq!(airtime_text(1_000), "100.0% this hour");
    }

    #[test]
    fn only_kept_counters_are_shown_after_uptime_and_airtime() {
        let stats = Statistics {
            sent: Some(412),
            forwarded: Some(1_630),
            ..Statistics::default()
        };
        let places: Vec<usize, 17> = readouts(&stats, 3).iter().map(|(p, _)| *p).collect();
        assert_eq!(places, [0, 1, 3, 9]);

        let stats = Statistics {
            repeaters_heard: Some(3),
            received_airtime: Some(42),
            ..Statistics::default()
        };
        let shown = readouts(&stats, 3);
        assert_eq!(shown[2], (2, Value::try_from("4.2% last 5 min").unwrap()));
        assert_eq!(shown[3], (16, Value::try_from("3").unwrap()));
    }
}
