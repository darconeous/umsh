//! Avatars: the colors, lettering, and outline that identify a peer or a
//! channel at a glance.
//!
//! These follow the iOS app's `AvatarStyle`, `ChannelAvatar`, and
//! `PeerAvatarShape`, which are canonical. An avatar that differed between
//! the phone and the device would read as a different node.

use embedded_graphics::image::ImageRaw;
use embedded_graphics::pixelcolor::{Gray4, Rgb565, Rgb888};
use heapless::String;
use umsh_emoji::Shown;

use crate::font;
use crate::text::SharedText;
use crate::typeface::Typeface;

include!(concat!(env!("OUT_DIR"), "/shapes.rs"));

/// The outline of a peer's avatar, which says what kind of node it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerShape {
    /// A node that chats.
    Circle,
    /// A repeater or bridge.
    Triangle,
    /// Anything else.
    Hexagon,
}

/// The outline an avatar is drawn in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outline {
    Peer(PeerShape),
    /// A channel's rounded square.
    Channel,
}

impl Outline {
    /// The mask for this outline at `size` pixels, or `None` when that size
    /// was not rasterized.
    #[must_use]
    pub fn mask(self, size: u32) -> Option<&'static ImageRaw<'static, Gray4>> {
        Some(match (self, size) {
            (Self::Peer(PeerShape::Circle), 26) => &CIRCLE_26,
            (Self::Peer(PeerShape::Circle), 28) => &CIRCLE_28,
            (Self::Peer(PeerShape::Circle), 30) => &CIRCLE_30,
            (Self::Peer(PeerShape::Circle), 34) => &CIRCLE_34,
            (Self::Peer(PeerShape::Circle), 44) => &CIRCLE_44,
            (Self::Peer(PeerShape::Triangle), 26) => &TRIANGLE_26,
            (Self::Peer(PeerShape::Triangle), 28) => &TRIANGLE_28,
            (Self::Peer(PeerShape::Triangle), 30) => &TRIANGLE_30,
            (Self::Peer(PeerShape::Triangle), 34) => &TRIANGLE_34,
            (Self::Peer(PeerShape::Triangle), 44) => &TRIANGLE_44,
            (Self::Peer(PeerShape::Hexagon), 26) => &HEXAGON_26,
            (Self::Peer(PeerShape::Hexagon), 28) => &HEXAGON_28,
            (Self::Peer(PeerShape::Hexagon), 30) => &HEXAGON_30,
            (Self::Peer(PeerShape::Hexagon), 34) => &HEXAGON_34,
            (Self::Peer(PeerShape::Hexagon), 44) => &HEXAGON_44,
            (Self::Channel, 26) => &SQUARE_26,
            (Self::Channel, 28) => &SQUARE_28,
            (Self::Channel, 30) => &SQUARE_30,
            (Self::Channel, 34) => &SQUARE_34,
            (Self::Channel, 44) => &SQUARE_44,
            _ => return None,
        })
    }
}

/// Everything an avatar is drawn from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvatarStyle {
    pub outline: Outline,
    pub fill: Rgb565,
    pub text: Rgb565,
    /// Both lines of lettering, the first ending at `split`. Every row and
    /// head holds a style, so one short buffer serves both lines.
    lettering: Lettering,
    split: u8,
}

/// An avatar's lettering: up to four grapheme clusters, such as letters, or
/// letters and emoji.
pub type Lettering = String<32, u8>;

impl AvatarStyle {
    /// One or two lines of lettering, stacked; the second is empty when
    /// there is one.
    #[must_use]
    pub fn lines(&self) -> [&str; 2] {
        let (first, second) = self.lettering.split_at(usize::from(self.split));
        [first, second]
    }

    /// How the lettering is set on the avatar drawn `size` across, so that
    /// every drawing of it sets it alike.
    ///
    /// A peer's hint is set in the monospaced face, two over two. A
    /// triangle's lettering is smaller and its lines closer, as on iOS, and
    /// centered on the triangle's incenter, a third of its height above its
    /// base: the triangle stands 1.16 times the avatar's size, its rounded
    /// apex above the frame, so that is 0.113 of the size below the middle.
    #[must_use]
    pub fn letters(&self, size: u32) -> Letters<'_> {
        let triangle = matches!(self.outline, Outline::Peer(PeerShape::Triangle));
        let lines = self.lines();
        let (face, text_size, below) = match self.outline {
            Outline::Peer(PeerShape::Triangle) => {
                (&font::MONO_BOLD, size * 27 / 80, (size * 17 + 75) / 150)
            }
            Outline::Peer(_) => (&font::MONO_BOLD, size * 3 / 8, 0),
            Outline::Channel
                if lines[1].is_empty() && umsh_grapheme::clusters(lines[0]).count() == 1 =>
            {
                (&font::BOLD, size * 3 / 4, 0)
            }
            Outline::Channel => (&font::BOLD, size * 2 / 5, 0),
        };
        let shown = face.face(text_size);
        let pitch = if triangle {
            i32::from(shown.size) * 15 / 16
        } else {
            i32::from(shown.ascent) - i32::from(shown.descent) + i32::from(shown.line_gap)
        };
        let two = !lines[1].is_empty();
        // Capitals are centered by dropping them below the middle of their
        // line; an emoji is drawn centered on its line already.
        let drop = if !two && face.shows_emoji(text_size, lines[0]) {
            0
        } else {
            cap_drop(face, text_size)
        };
        let down = below as i32 + drop;
        Letters {
            face,
            size: text_size,
            lines,
            down: if two {
                [down - pitch / 2, down + pitch - pitch / 2]
            } else {
                [down, down]
            },
        }
    }
}

/// An avatar's lettering as it is set: each line is centered on the avatar,
/// then moved down by its `down`, and the second is empty when there is
/// one.
#[derive(Clone, Copy, Debug)]
pub struct Letters<'a> {
    pub face: &'static Typeface,
    /// The size the face is set at.
    pub size: u32,
    pub lines: [&'a str; 2],
    /// How far each line is moved down from the middle; up, where it is
    /// negative.
    pub down: [i32; 2],
}

/// How far lettering in `face` at `size` drops to center its capitals on
/// its line. A line holds the face's tallest ascent above the baseline, and
/// its descent and the gap to the next line below it, so capitals centered
/// as a line is sit high by half of what is under them less what is over.
fn cap_drop(face: &Typeface, size: u32) -> i32 {
    let face = face.face(size);
    let over = face.glyph('H').map_or(0, |cap| i32::from(cap.top));
    let under = -i32::from(face.descent) + i32::from(face.line_gap);
    (under - over + 1) / 2
}

/// A channel the two standard names are recognized by, which keep fixed
/// colors instead of derived ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinChannel {
    Public,
    Emergency,
}

impl AvatarStyle {
    /// A peer's avatar: the hint's three leading octets as the fill, and
    /// whichever of black or white has the greater APCA contrast against it.
    /// `hint_text` is the hint as presented, such as `kBkQ` or `H1x*`.
    #[must_use]
    pub fn peer(hint: [u8; 3], hint_text: &str, shape: PeerShape) -> Self {
        let rgb = [hint[0], hint[1], hint[2]];
        let (lettering, split) = two_lines(hint_text);
        Self {
            outline: Outline::Peer(shape),
            fill: rgb565(rgb),
            text: if prefers_white_text(rgb) {
                WHITE
            } else {
                BLACK
            },
            lettering,
            split,
        }
    }

    /// A repeater known by nothing but the hint it forwarded under: a
    /// hexagon lettered `hint_text`, in gray, as two octets are too few to
    /// color.
    #[must_use]
    pub fn repeater_hint(hint_text: &str) -> Self {
        Self::peer([0x80; 3], hint_text, PeerShape::Hexagon)
    }

    /// A channel's badge: initials from its name, fill from its key's tint.
    /// An initial is the first grapheme cluster of a word, so "Hot Topic"
    /// is lettered HT. A name led by an emoji is lettered with that emoji
    /// alone: "🔥 Hot Topic" is lettered 🔥.
    #[must_use]
    pub fn channel(builtin: Option<BuiltinChannel>, title: &str, tint: [u8; 3]) -> Self {
        let initials: heapless::Vec<&str, 4> = match leading_emoji(title) {
            Some((emoji, _)) => [emoji].into_iter().collect(),
            None => title
                .split(|c: char| c.is_whitespace() || c == '-' || c == '_')
                .filter_map(umsh_grapheme::first_cluster)
                .take(4)
                .collect(),
        };
        let (fill, text) = match builtin {
            Some(BuiltinChannel::Public) => (rgb565([0x0A, 0x84, 0xFF]), WHITE),
            Some(BuiltinChannel::Emergency) => (rgb565([0xFF, 0x45, 0x3A]), WHITE),
            None => derived_channel_fill(tint),
        };
        // Up to two initials share a line; more go two over two.
        let first_line = if initials.len() > 2 {
            2
        } else {
            initials.len()
        };
        let mut lettering = Lettering::new();
        let mut split = None;
        for (i, initial) in initials.iter().enumerate() {
            if i == first_line {
                split = Some(lettering.len());
            }
            push_uppercase(&mut lettering, initial);
        }
        Self {
            outline: Outline::Channel,
            fill,
            text,
            split: split.unwrap_or(lettering.len()) as u8,
            lettering,
        }
    }
}

/// A name as shown beside its avatar: a copy of it, text the firmware
/// holds, or text shared with a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Title {
    Owned(String<32>),
    Static(&'static str),
    Shared(SharedText),
}

impl Title {
    /// `text`, cut at a cluster boundary to fit.
    #[must_use]
    pub fn copy(text: &str) -> Self {
        let mut owned = String::new();
        _ = owned.push_str(umsh_grapheme::cut(text, 32));
        Self::Owned(owned)
    }

    /// The title before byte `at`, and the title from it.
    #[must_use]
    pub fn split_at(&self, at: usize) -> (Self, Self) {
        match self {
            Self::Owned(text) => {
                let (before, after) = text.split_at(at);
                (Self::copy(before), Self::copy(after))
            }
            Self::Shared(text) => {
                let (before, after) = text.split_at(at);
                (Self::copy(before), Self::copy(after))
            }
            Self::Static(text) => {
                let (before, after) = text.split_at(at);
                (Self::Static(before), Self::Static(after))
            }
        }
    }
}

impl AsRef<str> for Title {
    fn as_ref(&self) -> &str {
        match self {
            Self::Owned(text) => text,
            Self::Static(text) => text,
            Self::Shared(text) => text,
        }
    }
}

/// The emoji a channel's name starts with, and how it is drawn.
fn leading_emoji(name: &str) -> Option<(&str, Shown)> {
    let first = umsh_grapheme::first_cluster(name)?;
    let shown = umsh_emoji::shown(first);
    (!matches!(shown, Shown::Text | Shown::Nothing)).then_some((first, shown))
}

/// What is shown to the right of a channel's badge, wherever the two sit
/// side by side: its name without the emoji leading it, which the badge
/// shows, and the spaces after. A name that is that emoji alone is called
/// by the emoji's name, or a flag by its region's code. An emoji with
/// neither keeps the name as it is.
#[must_use]
pub fn channel_title(name: &str) -> Title {
    let Some((first, shown)) = leading_emoji(name) else {
        return Title::copy(name);
    };
    let rest = name[first.len()..].trim_start();
    if !rest.is_empty() {
        return Title::copy(rest);
    }
    match shown {
        Shown::Glyph(id) => Title::Static(umsh_emoji::name(id)),
        Shown::Flag(region) => Title::copy(region.as_str()),
        _ => Title::copy(name),
    }
}

const WHITE: Rgb565 = Rgb565::new(31, 63, 31);
const BLACK: Rgb565 = Rgb565::new(0, 0, 0);

fn rgb565(rgb: [u8; 3]) -> Rgb565 {
    Rgb888::new(rgb[0], rgb[1], rgb[2]).into()
}

/// The first two clusters, then the next two, and where the first line
/// ends.
fn two_lines(s: &str) -> (Lettering, u8) {
    let mut lettering = Lettering::new();
    let mut split = None;
    for (i, cluster) in umsh_grapheme::clusters(s).take(4).enumerate() {
        if i == 2 {
            split = Some(lettering.len());
        }
        let _ = lettering.push_str(cluster);
    }
    let split = split.unwrap_or(lettering.len()) as u8;
    (lettering, split)
}

/// Appends `cluster` uppercased, whole or not at all.
fn push_uppercase(line: &mut Lettering, cluster: &str) {
    let mut upper = Lettering::new();
    for c in cluster.chars().flat_map(char::to_uppercase) {
        if upper.push(c).is_err() {
            return;
        }
    }
    let _ = line.push_str(&upper);
}

/// Whether white text has the greater APCA lightness contrast (SAPC 0.0.98G)
/// against `rgb` than black text does.
fn prefers_white_text(rgb: [u8; 3]) -> bool {
    fn screen_luminance(rgb: [f32; 3]) -> f32 {
        let y = 0.212_672_9 * libm::powf(rgb[0], 2.4)
            + 0.715_152_2 * libm::powf(rgb[1], 2.4)
            + 0.072_175 * libm::powf(rgb[2], 2.4);
        // Soft clamp near black, where the display's flare dominates.
        if y < 0.022 {
            y + libm::powf(0.022 - y, 1.414)
        } else {
            y
        }
    }
    let background = screen_luminance(rgb.map(|v| f32::from(v) / 255.0));
    let white = screen_luminance([1.0; 3]);
    let black = screen_luminance([0.0; 3]);
    let white_contrast = (libm::powf(white, 0.62) - libm::powf(background, 0.65)).max(0.0);
    let black_contrast = (libm::powf(background, 0.56) - libm::powf(black, 0.57)).max(0.0);
    white_contrast > black_contrast
}

/// The key-derived color moved out of the middle of the brightness range,
/// keeping its hue: dark colors go darker under white text, light ones
/// lighter under black.
fn derived_channel_fill(tint: [u8; 3]) -> (Rgb565, Rgb565) {
    let [r, g, b] = tint.map(|v| f32::from(v) / 255.0);
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    let hue = if delta == 0.0 {
        0.0
    } else if max == r {
        let sector = (g - b) / delta;
        (if sector < 0.0 { sector + 6.0 } else { sector }) / 6.0
    } else if max == g {
        ((b - r) / delta + 2.0) / 6.0
    } else {
        ((r - g) / delta + 4.0) / 6.0
    };
    let saturation = if max == 0.0 { 0.0 } else { delta / max };
    let goes_dark = max < 0.62;
    let saturation = if goes_dark {
        saturation.min(0.85)
    } else {
        saturation.min(0.45)
    };
    let value = if goes_dark { 0.42 } else { 0.90 };
    (
        rgb565(hsv_to_rgb(hue, saturation, value)),
        if goes_dark { WHITE } else { BLACK },
    )
}

fn hsv_to_rgb(h: f32, s: f32, v: f32) -> [u8; 3] {
    let sector = h * 6.0;
    let i = libm::floorf(sector);
    let f = sector - i;
    let p = v * (1.0 - s);
    let q = v * (1.0 - s * f);
    let t = v * (1.0 - s * (1.0 - f));
    let (r, g, b) = match i as i32 % 6 {
        0 => (v, t, p),
        1 => (q, v, p),
        2 => (p, v, t),
        3 => (p, q, v),
        4 => (t, p, v),
        _ => (v, p, q),
    };
    [r, g, b].map(|c| libm::roundf(c * 255.0) as u8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lettering(title: &str) -> [Lettering; 2] {
        AvatarStyle::channel(None, title, [0, 0, 0])
            .lines()
            .map(|line| line.try_into().unwrap())
    }

    #[test]
    fn channel_initials_are_whole_clusters() {
        assert_eq!(lettering("Hot Topic"), ["HT", ""]);
        assert_eq!(lettering("hike-club"), ["HC", ""]);
        assert_eq!(lettering("one two 👍🏽 four five"), ["OT", "👍🏽F"]);
        assert_eq!(lettering("🇫🇷"), ["🇫🇷", ""]);
    }

    #[test]
    fn a_leading_emoji_letters_the_badge_alone() {
        assert_eq!(lettering("🔥 Hot Topic"), ["🔥", ""]);
        assert_eq!(lettering("🔥Hot"), ["🔥", ""]);
        assert_eq!(lettering("🔥🎉 Party"), ["🔥", ""]);
        assert_eq!(lettering("👍🏽 Crew"), ["👍🏽", ""]);
    }

    #[test]
    fn a_channel_row_leaves_out_the_emoji_its_badge_shows() {
        let titles = [
            ("🔥", "Fire"),
            ("❤️", "Red heart"),
            ("👌", "OK hand"),
            ("👍🏽", "Thumbs up"),
            ("🇫🇷", "FR"),
            ("🔥 Hot Topic", "Hot Topic"),
            ("🔥Hot", "Hot"),
            ("🔥🎉 Party", "🎉 Party"),
            ("🔥  ", "Fire"),
            ("Hot 🔥", "Hot 🔥"),
            ("public", "public"),
            ("", ""),
            // A pregnant man is not in the set: no name to give it.
            ("\u{1FAC3}", "\u{1FAC3}"),
        ];
        for (name, title) in titles {
            assert_eq!(channel_title(name).as_ref(), title, "{name}");
        }
        // Longer than a name is kept, and not cut.
        assert_eq!(
            channel_title("🫰"),
            Title::Static("Hand with index finger and thumb crossed")
        );
    }
}
