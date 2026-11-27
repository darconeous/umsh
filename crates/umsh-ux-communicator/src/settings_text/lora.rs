//! How the LoRa page names each parameter's value.

use heapless::String;

use crate::model::{BANDWIDTHS, CODING_RATES, SPREADING_FACTORS, TRANSMIT_LIMITS};

/// `thousandths` as a decimal with no trailing zeros, then `unit`:
/// 910525 and "MHz" read "910.525 MHz", and 917500 "917.5 MHz".
fn decimal(thousandths: u32, unit: &str) -> String<16> {
    let mut text = String::new();
    let (whole, mut fraction) = (thousandths / 1000, thousandths % 1000);
    _ = core::fmt::write(&mut text, format_args!("{whole}"));
    if fraction != 0 {
        let mut digits = 3;
        while fraction % 10 == 0 {
            fraction /= 10;
            digits -= 1;
        }
        _ = core::fmt::write(&mut text, format_args!(".{fraction:0digits$}"));
    }
    _ = core::fmt::write(&mut text, format_args!(" {unit}"));
    text
}

pub(crate) fn frequency_name(khz: u32) -> String<16> {
    decimal(khz, "MHz")
}

/// As [`BANDWIDTHS`] calls it, or in kHz when it is none of them.
pub(crate) fn bandwidth_name(hz: u32) -> String<16> {
    match BANDWIDTHS.iter().find(|&&(bw, _)| bw == hz) {
        Some(&(_, name)) => String::try_from(name).unwrap_or_default(),
        None => decimal(hz, "kHz"),
    }
}

pub(crate) fn spreading_factor_name(sf: u8) -> String<16> {
    match SPREADING_FACTORS.iter().find(|&&(s, _)| s == sf) {
        Some(&(_, name)) => String::try_from(name).unwrap_or_default(),
        None => {
            let mut text = String::new();
            _ = core::fmt::write(&mut text, format_args!("SF{sf}"));
            text
        }
    }
}

pub(crate) fn coding_rate_name(denominator: u8) -> String<16> {
    match CODING_RATES.iter().find(|&&(cr, _)| cr == denominator) {
        Some(&(_, name)) => String::try_from(name).unwrap_or_default(),
        None => {
            let mut text = String::new();
            _ = core::fmt::write(&mut text, format_args!("4/{denominator}"));
            text
        }
    }
}

/// As [`TRANSMIT_LIMITS`] calls it, or as a percentage.
pub(crate) fn limit_name(limit: u16) -> String<16> {
    match TRANSMIT_LIMITS.iter().find(|&&(l, _)| l == limit) {
        Some(&(_, name)) => String::try_from(name).unwrap_or_default(),
        None => percent(limit),
    }
}

/// A share of the hour out of `u16::MAX` as a percentage, to the nearest
/// tenth.
fn percent(share: u16) -> String<16> {
    let max = u32::from(u16::MAX);
    let tenths = (u32::from(share) * 1_000 + max / 2) / max;
    let mut text = String::new();
    if tenths % 10 == 0 {
        _ = core::fmt::write(&mut text, format_args!("{}%", tenths / 10));
    } else {
        _ = core::fmt::write(&mut text, format_args!("{}.{}%", tenths / 10, tenths % 10));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::{bandwidth_name, frequency_name, limit_name, percent};
    use crate::model::TRANSMIT_LIMITS;

    #[test]
    fn frequencies_read_in_megahertz_without_trailing_zeros() {
        assert_eq!(frequency_name(910_525), "910.525 MHz");
        assert_eq!(frequency_name(917_500), "917.5 MHz");
        assert_eq!(frequency_name(869_050), "869.05 MHz");
        assert_eq!(frequency_name(915_000), "915 MHz");
        assert_eq!(frequency_name(433_005), "433.005 MHz");
    }

    #[test]
    fn a_bandwidth_off_the_list_reads_in_kilohertz() {
        assert_eq!(bandwidth_name(62_500), "62.5 kHz");
        assert_eq!(bandwidth_name(200_000), "200 kHz");
    }

    #[test]
    fn each_offered_limit_is_named_as_the_percentage_it_is() {
        for (limit, name) in TRANSMIT_LIMITS {
            if limit != u16::MAX {
                assert_eq!(percent(limit), name);
            }
        }
        assert_eq!(limit_name(100), "0.2%");
    }
}
