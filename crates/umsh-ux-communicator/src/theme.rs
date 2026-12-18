//! Colors and type sizes shared by every screen.
//!
//! The palette is the T-LoRa Pager mockup's: a near-black background, so
//! the emissive panel spends little on what is not content.

use embedded_graphics::pixelcolor::Rgb565;

/// A 24-bit `0xRRGGBB` color, truncated to the panel's format.
const fn rgb(hex: u32) -> Rgb565 {
    Rgb565::new(
        (hex >> 19) as u8 & 0x1f,
        (hex >> 10) as u8 & 0x3f,
        (hex >> 3) as u8 & 0x1f,
    )
}

/// The background, as `0xRRGGBB`, for colors blended over it.
pub const BACKGROUND_HEX: u32 = 0x0B0D10;
pub const BACKGROUND: Rgb565 = rgb(BACKGROUND_HEX);
pub const CHROME: Rgb565 = rgb(0x0E1115);
pub const LINE: Rgb565 = rgb(0x20252C);
pub const TEXT: Rgb565 = rgb(0xEEF1F5);
pub const TEXT_SECONDARY: Rgb565 = rgb(0x9AA3AE);
pub const TEXT_TERTIARY: Rgb565 = rgb(0x7F8995);
/// The disc of an emoji the set lacks, and the badge of a flag's code.
pub const PLACEHOLDER: Rgb565 = rgb(0x6B7480);
/// The accent, as `0xRRGGBB`, for colors blended from it.
pub const ACCENT_HEX: u32 = 0x4DA3FF;
pub const ACCENT: Rgb565 = rgb(ACCENT_HEX);
/// The accent where anyone can read what is written: an open group.
pub const ACCENT_OPEN: Rgb565 = GREEN;
/// The accent where what is written goes under forward secrecy.
pub const ACCENT_SECRET: Rgb565 = rgb(0xA585FF);
pub const FOCUS: Rgb565 = rgb(0x18304D);
/// My messages where only those holding the key can read them.
pub const OUTBOUND: Rgb565 = rgb(0x2A62C9);
/// My messages in an open group, which anyone can read.
pub const OUTBOUND_OPEN: Rgb565 = rgb(0x1E7B45);
/// My messages sent under a session with forward secrecy.
pub const OUTBOUND_SECRET: Rgb565 = rgb(0x7045CC);
pub const INBOUND: Rgb565 = rgb(0x23272E);
/// A reply's quote inside one of my bubbles: its bar, whom it quotes, and
/// what.
pub const QUOTE_BAR_MINE: Rgb565 = rgb(0xCFE0FF);
pub const QUOTE_NAME_MINE: Rgb565 = rgb(0xE4EDFF);
pub const QUOTE_TEXT_MINE: Rgb565 = rgb(0xC9D8F5);
/// The same, in tints of [`OUTBOUND_SECRET`].
pub const QUOTE_BAR_SECRET: Rgb565 = rgb(0xDDD0FF);
pub const QUOTE_NAME_SECRET: Rgb565 = rgb(0xECE4FF);
pub const QUOTE_TEXT_SECRET: Rgb565 = rgb(0xD6CCF5);
/// The faintest of the dots in the place of a message on its way again.
pub const GAP_DOT: Rgb565 = rgb(0x4B535E);
pub const GREEN: Rgb565 = rgb(0x3DD68C);
pub const AMBER: Rgb565 = rgb(0xF5B544);
pub const RED: Rgb565 = rgb(0xFF6B5E);
pub const FIELD: Rgb565 = rgb(0x161A20);
/// A field while it is edited, while it is edited in an open group, and
/// while what it sends goes under forward secrecy.
pub const ACTIVE_FIELD: Rgb565 = rgb(0x1A2333);
pub const ACTIVE_FIELD_OPEN: Rgb565 = rgb(0x152B1F);
pub const ACTIVE_FIELD_SECRET: Rgb565 = rgb(0x221A36);
/// A switch that is off, and its knob.
pub const SWITCH_OFF: Rgb565 = rgb(0x3A414B);
pub const KNOB_OFF: Rgb565 = rgb(0xC9CED6);
/// A card that is not focused.
pub const PANEL: Rgb565 = rgb(0x11151A);
pub const MENU: Rgb565 = rgb(0x1B2027);
/// The Alt key's orange, which its legends and its strip icon share.
pub const ALT: Rgb565 = rgb(0xF5A524);
/// A glance: a brief card for a setting changed from the keyboard.
pub const GLANCE: Rgb565 = rgb(0x1E2631);
pub const GLANCE_LINE: Rgb565 = rgb(0x34414F);
/// A level bar's unlit steps.
pub const LEVEL_OFF: Rgb565 = rgb(0x3A414B);
/// The rail joining the nodes of a path.
pub const RAIL: Rgb565 = rgb(0x3A414B);
/// A ping's way back, beside its way out in the accent.
pub const WAY_BACK: Rgb565 = rgb(0x2EC4B6);
/// A way nothing says the course of, dotted: one still awaited, or lost.
pub const WAY_UNSAID: Rgb565 = rgb(0x59626D);
/// A stop's tie to a rail while nothing is known of the ways.
pub const WAY_TIE_DIM: Rgb565 = rgb(0x171B20);
pub const MENU_LINE: Rgb565 = rgb(0x2E3540);
/// `EMERGENCY`'s red, which its badge is filled with, and the warning
/// before sending there is framed in.
pub const EMERGENCY: Rgb565 = rgb(0xFF453A);
/// Behind that warning's words.
pub const EMERGENCY_FIELD: Rgb565 = rgb(0x3A1412);
/// Behind each reaction in the actions menu's palette.
pub const REACTION_PAD: Rgb565 = rgb(0x2A313B);
/// A reaction chip of someone else's; mine is in [`OUTBOUND`],
/// [`OUTBOUND_OPEN`] in an open group, or [`OUTBOUND_SECRET`] when it
/// went under a session with forward secrecy.
pub const CHIP_THEIRS: Rgb565 = rgb(0x323A45);
/// A banner for a message that arrived elsewhere, and its edge.
pub const BANNER: Rgb565 = rgb(0x1E2631);
pub const BANNER_LINE: Rgb565 = rgb(0x34414F);

/// A nearness arc not lit.
pub const NEAR_UNLIT: Rgb565 = rgb(0x3A414B);

/// A contact-exchange session color, given as `0xRRGGBB`.
#[must_use]
pub const fn session(color: u32) -> Rgb565 {
    rgb(color)
}

/// `fg` over `bg` at `alpha` of 255, both `0xRRGGBB`.
#[must_use]
pub const fn blend(fg: u32, bg: u32, alpha: u8) -> u32 {
    let mut out = 0;
    let mut shift = 0;
    while shift < 24 {
        let f = (fg >> shift) & 0xff;
        let b = (bg >> shift) & 0xff;
        let a = alpha as u32;
        out |= ((f * a + b * (255 - a) + 127) / 255) << shift;
        shift += 8;
    }
    out
}

/// `fg` over `bg` at `alpha` of 255, truncated to the panel's format.
#[must_use]
pub const fn mix(fg: u32, bg: u32, alpha: u8) -> Rgb565 {
    rgb(blend(fg, bg, alpha))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mix_blends_each_channel() {
        assert_eq!(blend(0xFF8000, 0x000000, 255), 0xFF8000);
        assert_eq!(blend(0xFF8000, 0x102030, 0), 0x102030);
        assert_eq!(blend(0xFFFFFF, 0x000000, 128), 0x808080);
        assert_eq!(blend(ACCENT_HEX, BACKGROUND_HEX, 15), 0x0F161E);
        assert_eq!(mix(0xFFFFFF, 0, 255), TEXT_WHITE);
    }

    const TEXT_WHITE: Rgb565 = rgb(0xFFFFFF);
}
