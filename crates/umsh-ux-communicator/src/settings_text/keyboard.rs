//! How the Keyboard page names key repeat's settings.

use heapless::String;

use crate::model::{REPEAT_DELAY_CHOICES, REPEAT_INTERVAL_CHOICES};

/// What Repeat delay's choices are called, in the order they are listed.
pub(crate) const REPEAT_DELAY_NAMES: [&str; REPEAT_DELAY_CHOICES.len()] =
    ["Off", "250 ms", "500 ms", "750 ms", "1 second"];

/// What Repeat rate's choices are called, in the order they are listed.
pub(crate) const REPEAT_RATE_NAMES: [&str; REPEAT_INTERVAL_CHOICES.len()] = [
    "10 per second",
    "15 per second",
    "20 per second",
    "25 per second",
    "30 per second",
];

/// What a delay of `ms` is called: as its choice is, or in milliseconds
/// when it is none of them.
pub(crate) fn repeat_delay_name(ms: u16) -> String<16> {
    let mut name = String::new();
    if let Some(index) = REPEAT_DELAY_CHOICES.iter().position(|&c| c == ms) {
        _ = name.push_str(REPEAT_DELAY_NAMES[index]);
    } else {
        _ = core::fmt::write(&mut name, format_args!("{ms} ms"));
    }
    name
}

/// What an interval of `ms` is called: as its choice is, or as the
/// nearest whole number of repeats a second when it is none of them.
pub(crate) fn repeat_rate_name(ms: u16) -> String<16> {
    let mut name = String::new();
    if let Some(index) = REPEAT_INTERVAL_CHOICES.iter().position(|&c| c == ms) {
        _ = name.push_str(REPEAT_RATE_NAMES[index]);
    } else {
        let ms = u32::from(ms.max(1));
        let rate = (1000 + ms / 2) / ms;
        _ = core::fmt::write(&mut name, format_args!("{rate} per second"));
    }
    name
}

#[cfg(test)]
mod tests {
    use super::{repeat_delay_name, repeat_rate_name};

    #[test]
    fn repeat_settings_are_named_as_their_choice_or_in_whole_units() {
        assert_eq!(repeat_delay_name(0), "Off");
        assert_eq!(repeat_delay_name(1000), "1 second");
        assert_eq!(repeat_delay_name(300), "300 ms");
        assert_eq!(repeat_rate_name(50), "20 per second");
        assert_eq!(repeat_rate_name(33), "30 per second");
        assert_eq!(repeat_rate_name(80), "13 per second");
    }
}
