//! What the Device and Setup pages say, apart from how they draw it: the
//! formatters and tables both Buoyant's pages and the engine's call.

use heapless::{String, Vec};
use umsh_embedded_gui::Font;

use crate::model::{ChannelAccess, State};
use crate::typeface::Typeface;

pub(crate) mod battery;
pub(crate) mod links;
pub(crate) mod lora;
pub(crate) mod statistics;

/// `bytes` in kilobytes, or in megabytes to a tenth from a megabyte up.
pub(crate) fn size(bytes: u32) -> String<10> {
    const KB: u32 = 1024;
    const MB: u32 = 1024 * KB;
    let mut text = String::new();
    _ = if bytes < MB {
        core::fmt::write(&mut text, format_args!("{} KB", bytes.div_ceil(KB)))
    } else {
        let tenths = (u64::from(bytes) * 10).div_ceil(u64::from(MB));
        core::fmt::write(
            &mut text,
            format_args!("{}.{} MB", tenths / 10, tenths % 10),
        )
    };
    text
}

/// What Device's Clock row says: where the time comes from.
#[must_use]
pub(crate) fn clock_summary(state: &State) -> &'static str {
    match state.clock.automatic {
        Some(true) => "GNSS",
        _ => "Manual",
    }
}

/// What kind of channel one with `access` is, as its screen and its code
/// say.
pub(crate) const fn channel_kind(access: ChannelAccess) -> &'static str {
    match access {
        ChannelAccess::Private => "Private channel",
        ChannelAccess::Named => "Public channel",
        ChannelAccess::Clear => "Not encrypted",
    }
}

/// The most lines [`address_lines`] breaks an address into.
pub(crate) const ADDRESS_LINES: usize = 3;

/// `address` in the fewest lines of equal length, up to
/// [`ADDRESS_LINES`], that each fit in `width` set in `face` at `size`:
/// whole on a wide screen, and broken evenly where it does not fit.
pub(crate) fn address_lines<'a>(
    address: &'a str,
    width: u32,
    face: &'static Typeface,
    size: u32,
) -> Vec<&'a str, ADDRESS_LINES> {
    let advance = |s: &str| -> u32 {
        s.char_indices()
            .map(|(i, c)| Font::advance(face, &s[i..i + c.len_utf8()], size))
            .sum()
    };
    let count = address.chars().count();
    let split = |lines: usize| {
        let each = count.div_ceil(lines).max(1);
        let mut parts: Vec<&str, ADDRESS_LINES> = Vec::new();
        let mut rest = address;
        for _ in 0..lines {
            let end = rest.char_indices().nth(each).map_or(rest.len(), |(i, _)| i);
            let (part, after) = rest.split_at(end);
            if !part.is_empty() {
                _ = parts.push(part);
            }
            rest = after;
        }
        parts
    };
    let mut parts = split(1);
    for lines in 2..=ADDRESS_LINES {
        if parts.iter().all(|p| advance(p) <= width) {
            break;
        }
        parts = split(lines);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::font;

    #[test]
    fn sizes_read_in_kilobytes_then_megabytes() {
        assert_eq!(size(0), "0 KB");
        assert_eq!(size(31_744), "31 KB");
        assert_eq!(size(307_200), "300 KB");
        assert_eq!(size(1_048_576), "1.0 MB");
        assert_eq!(size(1_572_864), "1.5 MB");
    }

    const ADDRESS: &str = "7Xq3bJ9mRk2VtLw8NzYc4HpQe6GsDf1Ua5TnBrMhKj3W";

    #[test]
    fn an_address_that_fits_stays_whole() {
        assert_eq!(address_lines(ADDRESS, 10_000, &font::MONO, 14), [ADDRESS]);
    }

    #[test]
    fn an_address_breaks_into_the_fewest_equal_lines_that_fit() {
        let whole: u32 = ADDRESS
            .char_indices()
            .map(|(i, c)| Font::advance(&font::MONO, &ADDRESS[i..i + c.len_utf8()], 14))
            .sum();
        let halves = address_lines(ADDRESS, whole - 1, &font::MONO, 14);
        assert_eq!(halves, [&ADDRESS[..22], &ADDRESS[22..]]);
        let thirds = address_lines(ADDRESS, whole / 2 - 1, &font::MONO, 14);
        assert_eq!(thirds, [&ADDRESS[..15], &ADDRESS[15..30], &ADDRESS[30..]]);
        // Narrower than a third, it stays in three.
        assert_eq!(address_lines(ADDRESS, 1, &font::MONO, 14).len(), 3);
    }
}
