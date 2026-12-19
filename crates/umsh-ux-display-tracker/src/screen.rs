//! Frame rendering shared by every display tracker.
//!
//! One renderer draws every board in the class. A board contributes its
//! panel driver, its frame buffer, and a [`Layout`] describing the panel
//! it has; what actually appears on the glass—which cards exist, what
//! they say, where the battery sits—is decided here, so a T-Echo and a
//! Heltec V3 disagree about pixels and about nothing else.
//!
//! Ordinary frames carry a status bar: the battery and status widgets on
//! the right, and on the left either the card being shown or, inside the
//! menu, the level being walked. That includes the message frames
//! ([`render_message`]) shown while pairing starts or the board shuts
//! down—a panel that blanks its status to say "Clearing bonds..." is a
//! panel the user has to wait on to learn anything. Boot and About
//! deliberately share a bar-free logo and version frame.
//!
//! # Coordinates and color
//!
//! The renderer draws `BinaryColor::On` as foreground and clears with
//! `Off`, which is what all three panels in this class already mean by
//! those values: the e-paper's frame buffer maps `On` to ink, both OLEDs
//! map it to a lit pixel. Boards hand over a `DrawTarget` in natural
//! screen coordinates and keep rotation, packing, and flushing to
//! themselves. Nothing is ever drawn outside the panel: every frame goes
//! through one clipping adapter, so a row the list deliberately cuts at
//! the bottom edge cannot reach a driver that would wrap it.
//!
//! # Layout model
//!
//! The top level is a set of cards, each the whole panel under the status
//! bar with a one-line footer: page dots, and what Select would do. Every
//! level below it is a list whose title bar *is* the level's Back entry,
//! so the bar inverts when the cursor is on it and nowhere else.
//!
//! The faces and pixel art a panel uses are reached only through its
//! [`Layout`]'s [`Style`], so an image links the fonts and logo of the one
//! panel it drives and nothing else—which on the T-Echo is the difference
//! between fitting and not.
//!
//! Errors are swallowed throughout: a panel that fails mid-frame leaves a
//! stale image, which is a display problem and never a protocol one.

use core::fmt::Write as _;

use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle, Triangle};
use heapless::String;
use u8g2_fonts::FontRenderer;
use u8g2_fonts::fonts;
use u8g2_fonts::types::{FontColor, VerticalPosition};

use crate::menu::{EntryKind, Level, MenuItem, Page, ToggleId, UiModel, UiNotice};
use crate::wifi::{NetworkName, WifiMenu, WifiState};
use umsh_ux_tracker::battery::ChargeClass;

/// Scratch buffer for a composed line. Text is fitted to the panel by
/// pixel width on the way out regardless.
const LINE: usize = 64;

// ─── Board geometry ──────────────────────────────────────────────────────────

/// How many fill segments the battery body is divided into, where it is
/// not filled continuously.
///
/// Four is a deliberate coarseness. The e-paper diffs frames to decide
/// how small a partial refresh it can get away with, so an indicator that
/// moved on every sample would keep re-inking the panel; quantizing to
/// quarters means the icon changes four times across a discharge.
pub const BATTERY_SEGMENTS: u8 = 4;

/// How many of `width` columns a charge of `level_percent` fills, to the
/// nearest, in a continuously filled body.
pub const fn battery_fill(level_percent: u8, width: u32) -> u32 {
    let level = if level_percent > 100 {
        100
    } else {
        level_percent as u32
    };
    (width * level + 50) / 100
}

/// Number of lit segments for a *known* charge level, from 0 to
/// [`BATTERY_SEGMENTS`].
///
/// The bands center each bar count on the level it depicts: two of four
/// bars covers 37–63 %, so a half-full pack draws half a body. The two
/// end bands are deliberately narrower than the middle ones—full and
/// empty are absolute claims, and a body should not look full at 80 %
/// nor empty at 20 %.
pub const fn battery_segments(level_percent: u8) -> u8 {
    match level_percent {
        0..=14 => 0,
        15..=36 => 1,
        37..=62 => 2,
        63..=84 => 3,
        _ => BATTERY_SEGMENTS,
    }
}

/// Battery indicator geometry, in pixels.
///
/// The body stays anchored to the right edge as charging changes. Status
/// bar layout measures only the visible portion, so absent parts leave no
/// gap.
#[derive(Clone, Copy, Debug)]
pub struct BatteryIconMetrics {
    /// Outline of the battery body, border included.
    pub body: Size,
    /// Terminal nub, drawn flush against the body's right edge.
    pub nub: Size,
    /// Width reserved to the left of the body for the charging bolt.
    pub bolt_width: u32,
    /// Size of the bolt drawn when it stands in for the whole indicator,
    /// which is bigger than [`Self::bolt_width`] because it is then the
    /// only thing in the zone rather than an adornment beside a body.
    pub solo_bolt: Size,
    /// Gap between the bolt slot and the body, and between widgets.
    pub spacing: u32,
    /// Body outline stroke width, drawn inside [`Self::body`].
    pub border: u32,
    /// Clearance between the outline and the fill segments.
    pub pad: u32,
    /// Gap between adjacent fill segments.
    pub gap: u32,
    /// Clearance between the indicator and the right edge of the panel.
    pub margin: u32,
    /// Fill the body to the charge, rather than in
    /// [`BATTERY_SEGMENTS`] segments: for a panel that redraws cheaply.
    pub continuous: bool,
}

impl BatteryIconMetrics {
    /// Sized to the 128×64 OLED's nine-pixel status bar.
    pub const OLED: Self = Self {
        body: Size::new(16, 9),
        nub: Size::new(2, 3),
        bolt_width: 5,
        solo_bolt: Size::new(7, 9),
        spacing: 2,
        border: 1,
        pad: 1,
        gap: 1,
        margin: 1,
        continuous: true,
    };

    /// Sized to the 200×200 e-paper's nineteen-pixel status bar.
    pub const EPD: Self = Self {
        body: Size::new(32, 17),
        nub: Size::new(4, 7),
        bolt_width: 10,
        solo_bolt: Size::new(13, 17),
        spacing: 3,
        border: 2,
        pad: 2,
        gap: 2,
        margin: 3,
        continuous: false,
    };

    /// The e-paper's geometry, filled continuously, for a TFT.
    pub const TFT: Self = Self {
        continuous: true,
        ..Self::EPD
    };

    /// Total width the indicator occupies, bolt slot included.
    pub const fn zone_width(&self) -> u32 {
        self.bolt_width + self.spacing + self.body.width + self.nub.width
    }

    /// Visible width, excluding absent battery and charging indicators.
    pub const fn occupied_width(&self, indicator: BatteryIndicator) -> u32 {
        match (indicator.level_percent.is_some(), indicator.shows_bolt()) {
            (true, true) => self.zone_width(),
            (true, false) => self.body.width + self.nub.width,
            (false, true) => self.solo_bolt.width,
            (false, false) => 0,
        }
    }
}

/// What the board gives the user to drive the menu with.
///
/// The footer names the Select gesture the hardware actually has, so the
/// renderer has to know which set it is looking at. Nothing else about a
/// frame changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Controls {
    /// One button carrying the whole vocabulary: click advances,
    /// double-click selects, a released hold goes back one entry.
    OneButton,
    /// A four-way pad with a center press, beside a button the case
    /// labels Back. Up and down move, the center selects, and Back
    /// leaves the screen—no gesture means two things.
    Dpad,
    /// Rotary wheel with center press and a keyboard Backspace key.
    Rotary,
}

/// A board's panel and controls.
///
/// A board picks one of the constants—or writes its own if its panel is
/// none of the shapes in the class today—and overrides the fields its
/// hardware disagrees about:
///
/// ```
/// # use umsh_ux_display_tracker::screen::{Controls, Layout};
/// const LAYOUT: Layout = Layout {
///     controls: Controls::Dpad,
///     ..Layout::OLED_128X64
/// };
/// ```
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    pub size: Size,
    pub battery: BatteryIconMetrics,
    /// How this panel says a list continues past what it can draw.
    pub overflow: Overflow,
    /// What the user drives it with.
    pub controls: Controls,
    /// The faces, pixel art, and logo this panel draws with. Reached only
    /// through the board's own `const` layout, so the linker keeps only
    /// the one style a board uses.
    pub style: &'static Style,
}

/// How a board shows that a list has more entries than fit.
///
/// One per board, used on every list. Two overflow idioms in one product
/// teach the user to read neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overflow {
    /// Draw the row past the last complete one, cut off by the bottom of
    /// the panel. Costs nothing horizontally, which is what recommends it
    /// on a panel already short of width.
    ClipRow,
    /// A track down the right edge with a thumb sized to the visible
    /// fraction. Takes a few columns from every row to say how much list
    /// there is and how far through it you are.
    ScrollBar,
}

impl Layout {
    /// Pager landscape TFT. The e-paper's faces, with room for more rows.
    pub const TFT_480X222: Self = Self {
        size: Size::new(480, 222),
        battery: BatteryIconMetrics::TFT,
        overflow: Overflow::ScrollBar,
        controls: Controls::Rotary,
        style: &Style::TFT_480,
    };
    /// 320×240 TFT: the T-Deck's ST7789, whose trackball is a four-way
    /// pad with a center press.
    pub const TFT_320X240: Self = Self {
        size: Size::new(320, 240),
        battery: BatteryIconMetrics::TFT,
        overflow: Overflow::ScrollBar,
        controls: Controls::Dpad,
        style: &Style::TFT_320,
    };
    /// 128×64 OLED. Shared by the Wio Tracker L1's SH1106 and the Heltec
    /// V3's SSD1306.
    pub const OLED_128X64: Self = Self {
        size: Size::new(128, 64),
        battery: BatteryIconMetrics::OLED,
        // A bar would take its columns from every row of an already
        // narrow panel; a row cut by the bottom edge says the same thing
        // for free.
        overflow: Overflow::ClipRow,
        // The narrower assumption: a board with more controls says so,
        // and one with fewer than a single button has no menu at all.
        controls: Controls::OneButton,
        style: &Style::OLED,
    };

    /// 200×200 e-paper: the T-Echo's SSD1681.
    pub const EPD_200X200: Self = Self {
        size: Size::new(200, 200),
        battery: BatteryIconMetrics::EPD,
        // 200 px across can spare the columns, and a bistable panel is
        // read at leisure, which is when extent is worth knowing.
        overflow: Overflow::ScrollBar,
        controls: Controls::OneButton,
        style: &Style::EPD,
    };

    /// Height of the status bar, not counting its separator row.
    pub const fn bar_height(&self) -> i32 {
        if self.style.compact { 9 } else { 19 }
    }

    /// Top of the first list row, just under the status bar.
    const fn list_top(&self) -> i32 {
        if self.style.compact { 11 } else { 22 }
    }

    const fn row_pitch(&self) -> i32 {
        if self.style.compact { 12 } else { 22 }
    }

    /// How many list rows fit whole under the status bar.
    pub const fn list_rows(&self) -> usize {
        ((self.size.height as i32 - self.list_top()) / self.row_pitch()) as usize
    }

    /// Top of list row `row`.
    pub const fn row_top(&self, row: usize) -> i32 {
        self.list_top() + row as i32 * self.row_pitch()
    }

    /// The full-width band list row `row` occupies, clipped to the panel.
    pub fn row_rect(&self, row: usize) -> Rectangle {
        let top = self.row_top(row);
        let bottom = (top + self.row_pitch()).min(self.size.height as i32);
        Rectangle::new(
            Point::new(0, top),
            Size::new(self.size.width, (bottom - top).max(0) as u32),
        )
    }

    /// The rectangle the battery indicator owns, right-aligned in the
    /// status bar.
    pub fn battery_zone(&self) -> Rectangle {
        let width = self.battery.zone_width();
        let height = self.battery.body.height;
        let x = self.size.width as i32 - self.battery.margin as i32 - width as i32;
        let y = (self.bar_height() - height as i32) / 2;
        Rectangle::new(Point::new(x, y), Size::new(width, height))
    }
}

// ─── Styles ──────────────────────────────────────────────────────────────────

/// A 1-bit bitmap, rows packed most significant bit first, each row
/// starting on a byte boundary.
#[derive(Clone, Copy, Debug)]
pub struct Bits {
    w: u16,
    h: u16,
    data: &'static [u8],
}

impl Bits {
    const fn new(w: u16, h: u16, data: &'static [u8]) -> Self {
        Self { w, h, data }
    }

    fn lit(&self, x: u16, y: u16) -> bool {
        let stride = usize::from(self.w).div_ceil(8);
        let index = usize::from(y) * stride + usize::from(x) / 8;
        self.data
            .get(index)
            .is_some_and(|byte| byte & (0x80 >> (x % 8)) != 0)
    }
}

/// Pack pixel art written as rows of `#` and `.` into [`Bits`] data at
/// compile time, so the art in the source is what is on the glass.
const fn pack<const N: usize>(rows: &[&str]) -> [u8; N] {
    let mut out = [0u8; N];
    let width = rows[0].len();
    let stride = width.div_ceil(8);
    let mut y = 0;
    while y < rows.len() {
        let row = rows[y].as_bytes();
        assert!(row.len() == width, "pixel art rows differ in width");
        let mut x = 0;
        while x < width {
            if row[x] == b'#' {
                out[y * stride + x / 8] |= 0x80 >> (x % 8);
            }
            x += 1;
        }
        y += 1;
    }
    out
}

macro_rules! bits {
    ($($row:literal),+ $(,)?) => {{
        const ROWS: &[&str] = &[$($row),+];
        const W: usize = ROWS[0].len();
        const DATA: [u8; ROWS.len() * W.div_ceil(8)] = pack(ROWS);
        Bits::new(W as u16, ROWS.len() as u16, &DATA)
    }};
}

/// A gesture glyph for the footer: the art, how far its top sits above
/// the footer's baseline, and how much room it takes before the word.
#[derive(Clone, Copy, Debug)]
struct Gesture {
    art: Bits,
    rise: i8,
    advance: u8,
}

/// The pixel art one panel class draws with.
#[derive(Debug)]
struct Glyphs {
    home: Bits,
    pin: Bits,
    id: Bits,
    gear: Bits,
    bt: Bits,
    gnss: Bits,
    gnss_fix: Bits,
    radio: Bits,
    wifi: Bits,
    batt: Bits,
    info: Bits,
    check: Bits,
    tower: Bits,
    queue: Bits,
    pill_on: Bits,
    pill_off: Bits,
    /// The top-left quadrant, center row and column included, of the
    /// Settings card's large cog. It is symmetric both ways, so a quarter
    /// of it is all that needs to be stored.
    cog: Bits,
    /// An inactive page dot (the active one is drawn, not stored).
    ring: Bits,
    click: Gesture,
    double: Gesture,
    ok: Gesture,
}

/// The faces, art, and logo for one panel class.
///
/// Its contents are private: what a board chooses is which of the
/// constants its [`Layout`] points at.
#[derive(Debug)]
pub struct Style {
    /// OLED-sized geometry: a nine-pixel bar, twelve-pixel rows.
    compact: bool,
    /// The card or level name in the status bar.
    title: FontRenderer,
    /// List rows and running text.
    body: FontRenderer,
    bold: FontRenderer,
    /// Labels: stats and grid captions, the OLED's footer words, chips.
    small: FontRenderer,
    /// Coordinates, the address, the node hint.
    mid: FontRenderer,
    /// Digits only: the clock and the PIN.
    huge: FontRenderer,
    glyphs: Glyphs,
    logo: Bits,
    logo_gap: i32,
}

/// A face that skips what it cannot draw rather than failing the frame.
/// Nothing reaches a face unfiltered anyway—see [`draw_text`]—but a
/// digits-only face handed a letter should drop it, not the line.
const fn face<F: u8g2_fonts::Font>() -> FontRenderer {
    FontRenderer::new::<F>().with_ignore_unknown_chars(true)
}

#[rustfmt::skip]
const SMALL_GLYPHS: Glyphs = Glyphs {
    home: bits!["...#...", "..###..", ".#####.", "#######", ".##.##.", ".##.##."],
    pin: bits![".###.", "#...#", "#.#.#", "#...#", ".#.#.", "..#.."],
    id: bits!["###.###", "#.#.#.#", "###.###", ".......", "###.#.#", "#.#.##.", "###.#.#"],
    gear: bits!["...#...", ".#####.", ".##.##.", "##...##", ".##.##.", ".#####.", "...#..."],
    bt: bits!["..##.", "#.#.#", ".###.", "..#..", ".###.", "#.#.#", "..##."],
    gnss: bits!["...#...", "..#.#..", ".#...#.", "##...##", ".#...#.", "..#.#..", "...#..."],
    gnss_fix: bits!["...#...", "..###..", ".#...#.", "##.#.##", ".#...#.", "..###..", "...#..."],
    radio: bits![".#...#.", "#.....#", "#..#..#", ".#.#.#.", "...#...", "..#.#..", ".#...#."],
    wifi: bits![".#####.", "#.....#", "..###..", ".#...#.", ".......", "...#..."],
    batt: bits![".###...", "#####..", "#...#..", "#####..", "#...#..", "#####.."],
    info: bits![".#####.", "#..#..#", "#.....#", "#..#..#", "#..#..#", "#..#..#", ".#####."],
    check: bits!["......#", ".....#.", "#...#..", ".#.#...", "..#...."],
    tower: bits![".#...#.", "#.....#", "#..#..#", ".#.#.#.", "...#...", "..#.#..", ".#...#."],
    queue: bits!["#######", "##...##", "#.#.#.#", "#..#..#", "#######"],
    pill_on: bits![
        "..#########..",
        ".###########.",
        "#########.###",
        "########...##",
        "#########.###",
        ".###########.",
        "..#########..",
    ],
    pill_off: bits![
        "..#########..",
        ".#.........#.",
        "#..#........#",
        "#.###.......#",
        "#..#........#",
        ".#.........#.",
        "..#########..",
    ],
    cog: bits![
        ".............####",
        ".............####",
        ".............####",
        ".............####",
        ".............####",
        "...........######",
        "....###..########",
        "...##############",
        "..###############",
        "..###############",
        ".################",
        ".################",
        "..############...",
        "....#########....",
        "....########.....",
        "....########.....",
        "....########.....",
    ],
    ring: bits!["##", "##"],
    click: Gesture { art: bits!["##", "##"], rise: 3, advance: 4 },
    double: Gesture { art: bits!["##.##", "##.##"], rise: 3, advance: 7 },
    ok: Gesture {
        art: bits![".###.", "##.##", "#.#.#", "##.##", ".###."],
        rise: 5,
        advance: 7,
    },
};

#[rustfmt::skip]
const LARGE_GLYPHS: Glyphs = Glyphs {
    home: bits![
        ".....#.....", "....###....", "...#####...", "..#######..", ".#########.",
        "###########", ".###...###.", ".###...###.", ".###...###.", ".###...###.",
    ],
    pin: bits![
        "..#####..", ".#.....#.", "#..###..#", "#..#.#..#", "#..###..#", ".#.....#.",
        ".#.....#.", "..#...#..", "..#...#..", "...#.#...", "....#....",
    ],
    id: bits![
        "####.#.####", "#..#...#..#", "#..#.#.#..#", "####.#.####", "...........",
        "####..#.#.#", "#..#.##.#..", "#..#..#.###", "####.#...#.",
    ],
    // Six teeth, like the Settings card's large cog.
    gear: bits![
        "....###....", "....###....", ".#..###..#.", ".#########.", "..###.###..",
        "..##...##..", "..###.###..", ".#########.", ".#..###..#.", "....###....",
        "....###....",
    ],
    bt: bits![
        "...#...", "...##..", "...#.#.", "#..#..#", ".#.#.#.", "..###..", ".#.#.#.",
        "#..#..#", "...#.#.", "...##..", "...#...",
    ],
    gnss: bits![
        ".....#.....", "...#####...", "..#.....#..", ".#.......#.", ".#.......#.",
        "###.....###", ".#.......#.", ".#.......#.", "..#.....#..", "...#####...",
        ".....#.....",
    ],
    gnss_fix: bits![
        ".....#.....", "...#####...", "..#.....#..", ".#.......#.", ".#..###..#.",
        "###.###.###", ".#..###..#.", ".#.......#.", "..#.....#..", "...#####...",
        ".....#.....",
    ],
    radio: bits![
        ".#.......#.", "#..#...#..#", "#.#.....#.#", "#.#..#..#.#", "#..#.#.#..#",
        ".#...#...#.", ".....#.....", "....#.#....", "....#.#....", "...#...#...",
        "...#...#...",
    ],
    wifi: bits![
        "...#####...", ".##.....##.", "#...###...#", "..##...##..", ".#.......#.",
        "....###....", "...#...#...", "...........", ".....#.....",
    ],
    batt: bits![
        "...###...", ".#######.", ".#.....#.", ".#######.", ".#.....#.", ".#######.",
        ".#.....#.", ".#######.",
    ],
    info: bits![
        "...#####...", ".##.....##.", ".#...#...#.", "#.........#", "#....#....#",
        "#....#....#", "#....#....#", ".#...#...#.", ".##.....##.", "...#####...",
    ],
    check: bits![
        ".........#", "........#.", ".......#..", "#.....#...", ".#...#....",
        "..#.#.....", "...#......",
    ],
    tower: bits![
        ".#.......#.", "#..#...#..#", "#.#.....#.#", "#.#..#..#.#", "#..#.#.#..#",
        ".#...#...#.", ".....#.....", "....#.#....", "....#.#....", "...#...#...",
        "...#...#...",
    ],
    queue: bits![
        "###########", "##.......##", "#.#.....#.#", "#..#...#..#", "#...#.#...#",
        "#....#....#", "#.........#", "###########",
    ],
    pill_on: bits![
        "....################....",
        "...##################...",
        "..##############...###..",
        ".#############.......##.",
        "##############.......###",
        "#############.........##",
        "#############.........##",
        "#############.........##",
        ".#############.......##.",
        "..############.......#..",
        "...#############...##...",
        "....################....",
    ],
    pill_off: bits![
        "....################....",
        "...##..............##...",
        "..#..###.............#..",
        ".#.#######............#.",
        "##.#######............##",
        "#.#########............#",
        "#.#########............#",
        "###########...........##",
        ".#.#######............#.",
        "..########...........#..",
        "...#####...........##...",
        "....################....",
    ],
    cog: bits![
        "............................#####",
        "..........................#######",
        "..........................#######",
        ".........................########",
        ".........................########",
        ".........................########",
        ".........................########",
        ".........................########",
        ".........................########",
        ".........................########",
        "......................###########",
        "........##..........#############",
        ".......######......##############",
        "......#########..################",
        "......###########################",
        ".....############################",
        "....#############################",
        "....#############################",
        "...##############################",
        "...##############################",
        "...##############################",
        "..###############################",
        "..###############################",
        "...#########################.....",
        "....#######################......",
        "......####################.......",
        ".......##################........",
        ".........###############.........",
        ".........##############..........",
        "........###############..........",
        "........###############..........",
        "........###############..........",
        "........###############..........",
    ],
    ring: bits![".###.", "##.##", "#...#", "##.##", ".###."],
    click: Gesture { art: bits![".###.", "#####", "#####", "#####", ".###."], rise: 7, advance: 6 },
    double: Gesture {
        art: bits![".###...###.", "#####.#####", "#####.#####", "#####.#####", ".###...###."],
        rise: 7,
        advance: 13,
    },
    ok: Gesture {
        art: bits![
            "...###...", ".##...##.", ".#.....#.", "#...#...#", "#..###..#",
            "#...#...#", ".#.....#.", ".##...##.", "...###...",
        ],
        rise: 9,
        advance: 11,
    },
};

impl Style {
    /// The 128×64 OLEDs: Helvetica at 8 px, 04b03 for labels.
    pub const OLED: Self = Self {
        compact: true,
        title: face::<fonts::u8g2_font_helvB08_tr>(),
        body: face::<fonts::u8g2_font_helvR08_tr>(),
        bold: face::<fonts::u8g2_font_helvB08_tr>(),
        small: face::<fonts::u8g2_font_04b_03_tr>(),
        mid: face::<fonts::u8g2_font_helvB10_tr>(),
        huge: face::<fonts::u8g2_font_helvB24_tn>(),
        glyphs: SMALL_GLYPHS,
        logo: Bits::new(128, 30, include_bytes!("../assets/umsh-128x30.raw")),
        logo_gap: 4,
    };

    /// The 200×200 e-paper: Helvetica at 10–14 px.
    pub const EPD: Self = Self {
        compact: false,
        title: face::<fonts::u8g2_font_helvB10_tr>(),
        body: face::<fonts::u8g2_font_helvR12_tr>(),
        bold: face::<fonts::u8g2_font_helvB12_tr>(),
        small: face::<fonts::u8g2_font_helvR10_tr>(),
        mid: face::<fonts::u8g2_font_helvB14_tr>(),
        huge: face::<fonts::u8g2_font_fub35_tn>(),
        glyphs: LARGE_GLYPHS,
        logo: Bits::new(200, 47, include_bytes!("../assets/umsh-200x47.raw")),
        logo_gap: 8,
    };

    /// The Pager's 480×222 TFT: the e-paper's faces, its own logo.
    pub const TFT_480: Self = Self {
        logo: Bits::new(480, 112, include_bytes!("../assets/umsh-480x112.raw")),
        ..Self::EPD
    };

    /// The T-Deck's 320×240 TFT: the e-paper's faces, its own logo.
    pub const TFT_320: Self = Self {
        logo: Bits::new(320, 75, include_bytes!("../assets/umsh-320x75.raw")),
        ..Self::EPD
    };
}

// ─── What the frame says ─────────────────────────────────────────────────────

/// How the board's local link is currently reachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkState {
    /// A companion is connected and has a live session.
    Attached,
    /// A companion is connected but has not attached a session.
    Connected,
    /// Nothing is connected; the board is discoverable.
    Advertising,
    /// Advertising is suppressed, typically because a wired host owns the
    /// device.
    OffWired,
    /// The operator turned Bluetooth off. Distinct from `OffWired`: this
    /// device is unreachable because it was told to be, not because a
    /// cable outranks the radio.
    Disabled,
}

/// Whether a companion can pair right now, and with what secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairingState {
    /// Too many failed attempts; pairing cannot be opened.
    LockedOut,
    /// A pairing window is open. The panel is the only place the PIN is
    /// ever shown, which is why an open window holds the display awake.
    Open { pin: Option<u32> },
    /// No pairing window is open.
    Closed,
}

/// Duration of each normal/inverse phase of the OLED pairing indicator.
pub const PAIRING_BLINK_MS: u64 = 500;

/// Next animation boundary, only when a pairing icon is actually on screen.
/// Firmware calls this only for awake emissive panels, outside the boot splash.
pub fn pairing_animation_delay_ms(
    model: &UiModel,
    status: &StatusModel<'_>,
    now_ms: u64,
) -> Option<u64> {
    (model.page() != Page::Detail(MenuItem::About)
        && matches!(status.pairing, PairingState::Open { .. })
        && bluetooth_widget(status).is_some())
    .then_some(PAIRING_BLINK_MS - now_ms % PAIRING_BLINK_MS)
}

/// Charge level and charging state, as far as the board can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatteryIndicator {
    /// `None` when there is no level to show—before the estimator has
    /// had a resting sample, or while charging on a board whose charger
    /// reports no completion. Nothing is drawn in its place.
    pub level_percent: Option<u8>,
    /// `None` on a board whose charger reports nothing to the MCU, which
    /// is different from knowing the pack is discharging.
    pub charge: Option<ChargeClass>,
}

impl BatteryIndicator {
    /// Nothing known yet: no body, no bolt.
    pub const UNKNOWN: Self = Self {
        level_percent: None,
        charge: None,
    };

    /// Whether the indicator should carry a charging bolt.
    ///
    /// `Charged` draws one too, which is a deliberate degradation. The
    /// full vocabulary is a bolt for "charging" and a plug for "charging
    /// complete"; no board in this class can tell the two apart—only
    /// the T-1000E reads a real charge-status line, and it has no panel
    ///—so a board that sees external power flies the bolt for as long
    /// as it is plugged in rather than asserting a completion it never
    /// learns. Add the plug when a display board can substantiate it.
    const fn shows_bolt(&self) -> bool {
        matches!(
            self.charge,
            Some(ChargeClass::Charging) | Some(ChargeClass::Charged)
        )
    }
}

/// Radio activity, for the stats page.
///
/// Counts are cumulative since boot. They saturate rather than wrap: a
/// counter that rolled over would make a long-quiet node look busy, and
/// pinning at the maximum is at least monotone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsModel {
    pub tx_frames: u32,
    /// Every frame the radio handed up, whoever it was for.
    pub rx_frames: u32,
    /// Receptions that produced an event—addressed to this node, or
    /// forwarded. The shortfall against [`Self::rx_frames`] is other
    /// people's traffic and undecodable noise, shown as "dropped".
    pub rx_accepted: u32,
    pub forwarded: u32,
    /// Repeaters heard in the past hour.
    pub repeaters_heard: u8,
    /// Configured transmit power; `None` until the radio is configured.
    pub tx_power_dbm: Option<i8>,
    /// Duty-cycle usage in tenths of a percent. Trackers normally sit
    /// well under one percent, so whole percent would read zero forever.
    pub duty_permille: u16,
}

impl StatsModel {
    /// Receptions that went nowhere.
    pub const fn rx_dropped(&self) -> u32 {
        self.rx_frames.saturating_sub(self.rx_accepted)
    }
}

/// Read-only fuel-gauge telemetry for boards with a dedicated gauge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatteryDiagnostics {
    pub current_ma: i16,
    pub remaining_mah: u16,
    pub full_mah: u16,
    pub design_mah: u16,
    pub charging_mv: u16,
    pub status: u16,
    pub operation: u16,
    pub usb: bool,
}

/// Everything drawn that is not menu state.
///
/// The firmware assembles this immediately before rendering—the device
/// name in particular comes from an async read, which is why it arrives
/// as a borrowed string rather than being fetched here.
#[derive(Clone, Copy, Debug)]
pub struct StatusModel<'a> {
    pub wifi: Option<WifiMenu>,
    pub device_name: &'a str,
    /// The firmware identifier from the binary's build script, without
    /// the stack-name prefix. Only About displays it.
    pub firmware_version: &'a str,
    pub battery: BatteryIndicator,
    /// Pack voltage, for Home's battery line on a panel with room for
    /// one. The status bar icon is the glanceable reading; this is the
    /// one to quote in a bug report.
    pub battery_mv: Option<u16>,
    pub battery_details: Option<BatteryDiagnostics>,
    pub link: LinkState,
    /// A tethered host identity is configured: the device is someone's
    /// companion radio, whether or not that host is attached now.
    pub hosted: bool,
    /// Frames held for a host that is not attached, or `None` on a board
    /// with no host-facing queue. Drawn only when there are any: an
    /// empty queue is the ordinary case and says nothing.
    pub queued: Option<u16>,
    /// How many companions are bonded. Shown only on the clear-bonds
    /// row and its confirmation, where it says what is about to be
    /// destroyed. Running out of slots surfaces as a pairing failure,
    /// which is the moment the capacity matters.
    pub bonds: u8,
    pub pairing: PairingState,
    /// Pairing alternates normal and inverse Bluetooth on emissive panels.
    /// Persistent panels hold this true for a steady inverse pairing marker.
    pub pairing_highlight: bool,
    pub stats: StatsModel,
    /// The local time for Home, or `None` when the device does not know
    /// what time it is.
    ///
    /// `None` draws nothing at all—not a placeholder, not dashes, not a
    /// zeroed clock. A device that does not know the time **must not**
    /// indicate one, and enforcing that here rather than in each panel is
    /// what keeps it true: there is no way to render a clock without a
    /// reading to render.
    pub clock: Option<ClockModel>,
    /// The values behind the toggle entries.
    pub settings: SettingsModel,
    /// Whether the GNSS receiver holds a position fix. Read only while
    /// [`SettingsModel::gnss`] is on, where it picks between the status
    /// bar's searching and fixed position glyphs.
    pub gnss_fix: bool,
    /// What the receiver reports, for the Position card. `None` on a
    /// board with no receiver data at all.
    pub position: Option<PositionModel>,
    /// This device's own address, for Home and the Identity card.
    pub identity: Option<IdentityModel<'a>>,
}

/// What kind of position fix the receiver holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PositionFix {
    None,
    TwoD,
    ThreeD,
}

/// The receiver's latest reading, as the Position card shows it.
///
/// Coordinates are integer micro-degrees so that drawing them needs no
/// floating-point formatting, which would cost the smallest images more
/// flash than the whole card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionModel {
    pub fix: PositionFix,
    /// Latitude in millionths of a degree, north positive. Meaningful
    /// only with a fix.
    pub lat_e6: i32,
    /// Longitude in millionths of a degree, east positive. Meaningful
    /// only with a fix.
    pub lon_e6: i32,
    /// Altitude above mean sea level; a 2D fix has none.
    pub altitude_m: Option<i32>,
    /// Estimated horizontal accuracy, in decimeters.
    pub accuracy_dm: Option<u16>,
    pub sats_used: u8,
    pub sats_in_view: Option<u8>,
}

/// What the toggle entries currently read.
///
/// Every field is an `Option` for the same reason [`StatusModel::clock`]
/// is: a board that cannot say which way a setting is set draws no state
/// rather than a plausible guess. `None` is also what a board without the
/// subsystem reports, and such a board does not enable the entry anyway.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SettingsModel {
    pub radio: Option<bool>,
    pub wifi: Option<bool>,
    pub bluetooth: Option<bool>,
    pub gnss: Option<bool>,
    pub motion_wake: Option<bool>,
    pub share_location: Option<bool>,
    pub forwarding: Option<Forwarding>,
}

/// Whether, and how eagerly, the device repeats what it hears for others.
/// Select steps through the three.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forwarding {
    Off,
    /// Repeats only what no repeater was heard repeating.
    Adaptive,
    On,
}

/// This device's own address, rendered by the firmware.
///
/// Both forms arrive pre-formatted because base58 lives in `umsh-core`,
/// which this crate does not depend on—and because the hint's
/// star-truncated rendering is canonical elsewhere and must not be
/// reinvented here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityModel<'a> {
    /// The four-character node hint, `*` and all. What a person compares
    /// by eye.
    pub hint: &'a str,
    /// The complete 44-character Base58 address. What a machine reads—
    /// and what Identity falls back to on a panel with no room for a
    /// scannable symbol, which today is every panel in the class.
    pub address: &'a str,
}

/// A local wall-clock reading for Home.
///
/// Hours and minutes only. A seconds field would commit every panel to
/// redrawing once a second, which an e-paper cannot do and a
/// battery-powered OLED should not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockModel {
    /// Local hour, 0–23.
    pub hour: u8,
    /// Local minute, 0–59.
    pub minute: u8,
    /// Hours are written from 0 to 23; otherwise 1 to 12 with AM or PM.
    pub hour24: bool,
}

impl ClockModel {
    /// The digits, and the half of the day when the clock has halves.
    fn write(&self, out: &mut String<8>) -> Option<&'static str> {
        if self.hour24 {
            let _ = write!(out, "{:02}:{:02}", self.hour, self.minute);
            return None;
        }
        let hour = match self.hour % 12 {
            0 => 12,
            hour => hour,
        };
        let _ = write!(out, "{hour}:{:02}", self.minute);
        Some(if self.hour < 12 { "AM" } else { "PM" })
    }
}

// ─── Entry points ────────────────────────────────────────────────────────────

/// The same full-width logo and version for boot and Settings > About.
/// No status bar, title, or footer accompanies this frame.
pub fn render_splash<D>(target: &mut D, layout: &Layout, firmware_version: &str)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let mut c = Canvas::new(target, layout.size);
    let _ = c.target.clear(BinaryColor::Off);
    let style = layout.style;
    let font = &style.body;
    let w = layout.size.width as i32;
    let (lines, cut) = version_lines(font, firmware_version, w);
    let count = lines.iter().filter(|line| !line.is_empty()).count() as i32;
    let cap = cap_height(font);
    let pitch = splash_pitch(cap);
    let logo = style.logo;
    let block = splash_height(style, count);
    let top = (layout.size.height as i32 - block).max(0) / 2;
    draw_bits(&mut c, Point::new(0, top), &logo, BinaryColor::On);
    let mut base = top + logo.h as i32 + style.logo_gap + cap;
    for (index, line) in lines.iter().enumerate().filter(|(_, l)| !l.is_empty()) {
        let dots = cut && index == 2;
        let width = measure(font, line) + if dots { measure(font, "...") } else { 0 };
        let x = (w - width) / 2;
        let end = x + draw_text(&mut c, font, line, Point::new(x, base), BinaryColor::On);
        if dots {
            draw_text(&mut c, font, "...", Point::new(end, base), BinaryColor::On);
        }
        base += pitch;
    }
}

/// Distance between the splash's version lines: tighter than the face's
/// own leading, which would push the third line of a long version off the
/// OLED. Versions are digits and lowercase, so the descenders this
/// squeezes are rare.
const fn splash_pitch(cap: i32) -> i32 {
    cap + (cap + 2) / 3
}

/// Height of the splash's logo and `lines` of version, baseline to
/// baseline below the logo.
fn splash_height(style: &Style, lines: i32) -> i32 {
    let cap = cap_height(&style.body);
    style.logo.h as i32 + style.logo_gap + cap + (lines - 1).max(0) * splash_pitch(cap)
}

/// Split the version across at most three lines `width` pixels wide.
///
/// Lines break after a hyphen where one falls on the line, so a normal
/// `fw-YYYY.MM.NN-N-gHASH` identifier keeps its parts whole and joining
/// the lines recovers the full string. A version too long for three lines
/// is cut on the third, which the caller marks with an ellipsis.
fn version_lines<'a>(font: &FontRenderer, version: &'a str, width: i32) -> ([&'a str; 3], bool) {
    let mut remaining = if version.is_empty() {
        "unknown"
    } else {
        version
    };
    let mut lines = [""; 3];
    for (index, line) in lines.iter_mut().enumerate() {
        if measure(font, remaining) <= width {
            *line = remaining;
            return (lines, false);
        }
        let room = if index == 2 {
            width - measure(font, "...")
        } else {
            width
        };
        let mut end = 0;
        let mut used = 0;
        for (at, cluster) in cluster_indices(remaining) {
            used += cluster_width(font, cluster);
            // The first cluster always goes on, so a line makes progress
            // even when one glyph is wider than the panel.
            if used > room && at > 0 {
                break;
            }
            end = at + cluster.len();
        }
        if index == 2 {
            *line = remaining.get(..end).expect("UTF-8 boundary");
            return (lines, true);
        }
        if let Some(hyphen) = remaining.get(..end).expect("UTF-8 boundary").rfind('-') {
            end = hyphen + 1;
        }
        *line = remaining.get(..end).expect("UTF-8 boundary");
        remaining = remaining.get(end..).expect("UTF-8 boundary");
    }
    (lines, false)
}

/// Draw the current card, list, page, or confirmation.
pub fn render_frame<D>(target: &mut D, layout: &Layout, model: &UiModel, status: &StatusModel<'_>)
where
    D: DrawTarget<Color = BinaryColor>,
{
    if model.page() == Page::Detail(MenuItem::About) {
        render_splash(target, layout, status.firmware_version);
        return;
    }
    let mut c = Canvas::new(target, layout.size);
    let _ = c.target.clear(BinaryColor::Off);
    match model.page() {
        Page::WifiNetworks { selected } => {
            draw_networks(&mut c, layout, status, selected);
        }
        Page::Menu(item) if item.reads_in_place() => draw_card(&mut c, layout, model, status, item),
        Page::Menu(item) => draw_level(&mut c, layout, model, status, item),
        Page::Detail(item) => draw_reading(&mut c, layout, status, item),
        Page::Confirm {
            confirm_selected, ..
        } => draw_confirm(&mut c, layout, status, confirm_selected),
    }
    // A notice is a bar across the foot of the screen, over whatever it
    // reports on, so the card it lands on stays readable above it.
    if let Some(notice) = model.notice() {
        draw_notice(&mut c, layout, notice);
    }
}

/// Draw a short centered message—a pairing window opening, a wipe
/// running, an alert, a farewell.
///
/// The status bar stays, so the battery is readable even while the board
/// is busy saying something else.
pub fn render_message<D>(
    target: &mut D,
    layout: &Layout,
    status: &StatusModel<'_>,
    title: &str,
    detail: &str,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let mut c = Canvas::new(target, layout.size);
    let _ = c.target.clear(BinaryColor::Off);
    let style = layout.style;
    draw_bar(
        &mut c,
        layout,
        status,
        Lead::Icon(&style.glyphs.home),
        status.device_name,
        false,
    );
    let (w, h) = (layout.size.width as i32, layout.size.height as i32);
    let gap = if style.compact { 5 } else { 10 };
    let title_cap = cap_height(&style.bold);
    let block = title_cap + gap + cap_height(&style.body);
    let content = layout.bar_height() + 1;
    let base = content + (h - content - block) / 2 + title_cap;
    let room = w - 2 * margin(layout);
    centered(&mut c, &style.bold, title, Point::new(w / 2, base), room);
    centered(
        &mut c,
        &style.body,
        detail,
        Point::new(w / 2, base + block - title_cap),
        room,
    );
}

/// Draw the battery indicator with its zone's top-left corner at
/// `top_left`.
///
/// Public because it is the one piece of this module a richer, more
/// graphical UI would want to keep and reuse verbatim.
pub fn draw_battery_icon<D>(
    target: &mut D,
    top_left: Point,
    metrics: &BatteryIconMetrics,
    indicator: &BatteryIndicator,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let size = target.bounding_box().size;
    let mut c = Canvas::new(target, size);
    draw_battery(&mut c, top_left, metrics, indicator, BinaryColor::On);
}

/// Independently sized status widgets, supplied in priority order from
/// the right. Adding, removing, or reordering one does not require
/// changing coordinates.
#[derive(Clone, Copy, Debug)]
pub enum StatusWidget {
    Battery(BatteryIndicator),
    Wifi(WifiState),
    Bluetooth {
        connected: bool,
        highlighted: bool,
    },
    /// A host identity is configured: the device is a companion radio.
    Companion,
    Gnss {
        fixed: bool,
    },
}

/// Draw as many widgets as fit in the status bar and return the right
/// edge available for the title. Lower-priority widgets are omitted
/// rather than overlapping existing content.
pub fn draw_status_widgets<D>(
    target: &mut D,
    layout: &Layout,
    widgets: impl IntoIterator<Item = StatusWidget>,
) -> i32
where
    D: DrawTarget<Color = BinaryColor>,
{
    let mut c = Canvas::new(target, layout.size);
    pack_widgets(&mut c, layout, &mut widgets.into_iter(), BinaryColor::On)
}

// ─── Clipping ────────────────────────────────────────────────────────────────

/// The panel, clipped to its own bounds.
///
/// Every internal drawing call goes through this one type, which is what
/// makes "nothing lands off the panel" a property of the renderer rather
/// than of each caller—and keeps the font renderer instantiated for one
/// target type per board rather than one per clipping need.
struct Canvas<'a, D> {
    target: &'a mut D,
    area: Rectangle,
}

impl<'a, D> Canvas<'a, D> {
    fn new(target: &'a mut D, size: Size) -> Self {
        Self {
            target,
            area: Rectangle::new(Point::zero(), size),
        }
    }
}

impl<D: DrawTarget<Color = BinaryColor>> Dimensions for Canvas<'_, D> {
    fn bounding_box(&self) -> Rectangle {
        self.area
    }
}

impl<D: DrawTarget<Color = BinaryColor>> DrawTarget for Canvas<'_, D> {
    type Color = BinaryColor;
    type Error = D::Error;

    fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
    where
        I: IntoIterator<Item = Pixel<BinaryColor>>,
    {
        let area = self.area;
        self.target.draw_iter(
            pixels
                .into_iter()
                .filter(move |Pixel(point, _)| area.contains(*point)),
        )
    }

    fn fill_solid(&mut self, area: &Rectangle, color: BinaryColor) -> Result<(), Self::Error> {
        let area = area.intersection(&self.area);
        if area.is_zero_sized() {
            return Ok(());
        }
        self.target.fill_solid(&area, color)
    }
}

// ─── Primitives ──────────────────────────────────────────────────────────────

fn fill<D>(c: &mut Canvas<'_, D>, x: i32, y: i32, w: i32, h: i32, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    if w > 0 && h > 0 {
        let _ = c.fill_solid(
            &Rectangle::new(Point::new(x, y), Size::new(w as u32, h as u32)),
            ink,
        );
    }
}

fn pixel<D>(c: &mut Canvas<'_, D>, x: i32, y: i32, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let _ = c.draw_iter(core::iter::once(Pixel(Point::new(x, y), ink)));
}

/// Every other pixel of row `y`, starting at column 0: a divider that
/// separates without reading as a rule the eye has to cross.
fn dotted<D>(c: &mut Canvas<'_, D>, y: i32, width: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let _ = c.draw_iter(
        (0..width)
            .step_by(2)
            .map(|x| Pixel(Point::new(x, y), BinaryColor::On)),
    );
}

/// Draw the set bits of `art` in `ink`, a horizontal run at a time.
fn draw_bits<D>(c: &mut Canvas<'_, D>, at: Point, art: &Bits, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    for y in 0..art.h {
        let mut x = 0;
        while x < art.w {
            if !art.lit(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < art.w && art.lit(x, y) {
                x += 1;
            }
            fill(
                c,
                at.x + i32::from(start),
                at.y + i32::from(y),
                i32::from(x - start),
                1,
                ink,
            );
        }
    }
}

/// Draw a shape symmetric about both axes from its top-left quadrant,
/// centered on `center`.
fn draw_quadrants<D>(c: &mut Canvas<'_, D>, center: Point, quarter: &Bits, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let r = i32::from(quarter.w) - 1;
    for y in 0..quarter.h {
        let dy = r - i32::from(y);
        let mut x = 0;
        while x < quarter.w {
            if !quarter.lit(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < quarter.w && quarter.lit(x, y) {
                x += 1;
            }
            // Columns start..x of the quarter are offsets r-start down to
            // r-x+1 from the center, mirrored to both sides.
            let (near, far) = (r - (i32::from(x) - 1), r - i32::from(start));
            for row in [center.y - dy, center.y + dy] {
                fill(c, center.x - far, row, far - near + 1, 1, ink);
                fill(c, center.x + near, row, far - near + 1, 1, ink);
            }
        }
    }
}

/// A rounded rectangle, filled or outlined, rasterized the way the
/// approved mockup draws it: a pixel is in when its distance from the
/// corner's center is within a third of a pixel of the radius.
fn rrect<D>(c: &mut Canvas<'_, D>, area: Rectangle, r: i32, filled: bool, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let (x0, y0) = (area.top_left.x, area.top_left.y);
    let (w, h) = (area.size.width as i32, area.size.height as i32);
    if w <= 0 || h <= 0 {
        return;
    }
    // Squared distances in twentieths of a pixel, so the mockup's
    // fractional thresholds (r + 0.35 in, r - 0.65 for the rim) stay
    // integer comparisons.
    let outer = (20 * r + 7) * (20 * r + 7);
    let inner = (20 * r - 13).max(0).pow(2);
    let corner = |i: i32, j: i32| -> Option<i32> {
        let cx = if i < r {
            r
        } else if i > w - 1 - r {
            w - 1 - r
        } else {
            return None;
        };
        let cy = if j < r {
            r
        } else if j > h - 1 - r {
            h - 1 - r
        } else {
            return None;
        };
        Some(400 * ((i - cx).pow(2) + (j - cy).pow(2)))
    };
    for j in 0..h {
        if filled {
            let inset = (0..w / 2)
                .find(|&i| r == 0 || corner(i, j).is_none_or(|d| d <= outer))
                .unwrap_or(w / 2);
            fill(c, x0 + inset, y0 + j, w - 2 * inset, 1, ink);
            continue;
        }
        for i in 0..w {
            let on = match corner(i, j) {
                Some(d) if r > 0 => d <= outer && d > inner,
                _ => i == 0 || j == 0 || i == w - 1 || j == h - 1,
            };
            if on {
                pixel(c, x0 + i, y0 + j, ink);
            }
        }
    }
}

/// An open chevron `h` pixels tall pointing left or right, two pixels
/// thick once it is tall enough to carry the weight.
fn chevron<D>(c: &mut Canvas<'_, D>, at: Point, h: i32, right: bool, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let half = h / 2;
    for j in 0..h {
        let off = half - (j - half).abs();
        let x = if right { at.x + off } else { at.x + half - off };
        fill(c, x, at.y + j, if h > 6 { 2 } else { 1 }, 1, ink);
    }
}

// ─── Text ────────────────────────────────────────────────────────────────────

/// How one grapheme cluster is drawn.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Glyph {
    /// Printable ASCII: the face draws it.
    Ascii,
    Degree,
    PlusMinus,
    MiddleDot,
    /// Anything else: the placeholder disc.
    Unknown,
}

fn classify(cluster: &str) -> Glyph {
    match cluster {
        "\u{b0}" => Glyph::Degree,
        "\u{b1}" => Glyph::PlusMinus,
        "\u{b7}" => Glyph::MiddleDot,
        _ if cluster.len() == 1 && matches!(cluster.as_bytes()[0], 0x20..=0x7e) => Glyph::Ascii,
        _ => Glyph::Unknown,
    }
}

/// The face's capital height, which the hand-drawn glyphs scale to.
fn cap_height(font: &FontRenderer) -> i32 {
    i32::from(font.get_ascent()).max(5)
}

/// `(rows, columns)` of the placeholder for a face of capital height `cap`.
const fn placeholder_size(cap: i32) -> (usize, i32) {
    if cap >= 10 { (11, 9) } else { (7, 5) }
}

/// Advance of a run of printable ASCII.
fn ascii_width(font: &FontRenderer, run: &str) -> i32 {
    if run.is_empty() {
        return 0;
    }
    font.get_rendered_dimensions(run, Point::zero(), VerticalPosition::Baseline)
        .map_or(0, |d| d.advance.x)
}

fn special_width(font: &FontRenderer, glyph: Glyph) -> i32 {
    let h = cap_height(font);
    match glyph {
        Glyph::Ascii => 0,
        Glyph::Degree => ((h * 38 + 50) / 100).max(3) + 1,
        Glyph::PlusMinus => (h * 70 + 50) / 100 + 1,
        Glyph::MiddleDot => ((h * 40 + 50) / 100).max(3),
        Glyph::Unknown => placeholder_size(h).1 + 1,
    }
}

fn cluster_width(font: &FontRenderer, cluster: &str) -> i32 {
    match classify(cluster) {
        Glyph::Ascii => ascii_width(font, cluster),
        glyph => special_width(font, glyph),
    }
}

/// How wide `text` is in `font`, by the same rules [`draw_text`] draws it.
fn measure(font: &FontRenderer, text: &str) -> i32 {
    let mut width = 0;
    let mut run = 0;
    for (start, cluster) in cluster_indices(text) {
        let glyph = classify(cluster);
        if glyph == Glyph::Ascii {
            continue;
        }
        width += ascii_width(font, text.get(run..start).expect("UTF-8 boundary"))
            + special_width(font, glyph);
        run = start + cluster.len();
    }
    width + ascii_width(font, text.get(run..).expect("UTF-8 boundary"))
}

/// The longest prefix of `text` that fits in `max` pixels, and whether it
/// had to be cut. A cut prefix leaves room for the `...` that marks it:
/// the faces have no ellipsis glyph.
fn fitted<'a>(font: &FontRenderer, text: &'a str, max: i32) -> (&'a str, bool) {
    if measure(font, text) <= max {
        return (text, false);
    }
    let room = max - measure(font, "...");
    let mut end = 0;
    let mut used = 0;
    for (at, cluster) in cluster_indices(text) {
        used += cluster_width(font, cluster);
        if used > room {
            break;
        }
        end = at + cluster.len();
    }
    (text.get(..end).expect("UTF-8 boundary").trim_end(), true)
}

/// Draw `text` with its baseline's left end at `at`, returning its width.
///
/// Runs of printable ASCII go to the face. The degree, plus-minus, and
/// middle-dot signs the cards need are drawn by hand at the face's
/// capital height, since the faces carry ASCII only; any other cluster,
/// such as an emoji in a device name, is the placeholder: a disc with a
/// question mark knocked out of it.
fn draw_text<D>(
    c: &mut Canvas<'_, D>,
    font: &FontRenderer,
    text: &str,
    at: Point,
    ink: BinaryColor,
) -> i32
where
    D: DrawTarget<Color = BinaryColor>,
{
    let mut x = at.x;
    let mut run = 0;
    for (start, cluster) in cluster_indices(text) {
        let glyph = classify(cluster);
        if glyph == Glyph::Ascii {
            continue;
        }
        x += draw_ascii(
            c,
            font,
            text.get(run..start).expect("UTF-8 boundary"),
            Point::new(x, at.y),
            ink,
        );
        draw_special(c, font, glyph, Point::new(x, at.y), ink);
        x += special_width(font, glyph);
        run = start + cluster.len();
    }
    x += draw_ascii(
        c,
        font,
        text.get(run..).expect("UTF-8 boundary"),
        Point::new(x, at.y),
        ink,
    );
    x - at.x
}

fn draw_ascii<D>(
    c: &mut Canvas<'_, D>,
    font: &FontRenderer,
    run: &str,
    at: Point,
    ink: BinaryColor,
) -> i32
where
    D: DrawTarget<Color = BinaryColor>,
{
    if run.is_empty() {
        return 0;
    }
    match font.render(
        run,
        at,
        VerticalPosition::Baseline,
        FontColor::Transparent(ink),
        c,
    ) {
        Ok(drawn) => drawn.advance.x,
        Err(_) => ascii_width(font, run),
    }
}

fn draw_special<D>(
    c: &mut Canvas<'_, D>,
    font: &FontRenderer,
    glyph: Glyph,
    at: Point,
    ink: BinaryColor,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let h = cap_height(font);
    let (x, base) = (at.x, at.y);
    match glyph {
        Glyph::Ascii => {}
        Glyph::Degree => {
            let d = if h <= 8 {
                3
            } else if h <= 14 {
                4
            } else {
                5
            };
            rrect(
                c,
                Rectangle::new(Point::new(x, base - h), Size::new(d, d)),
                1,
                false,
                ink,
            );
        }
        Glyph::PlusMinus => {
            let s = (h * 70 + 50) / 100;
            let top = base - h + 1;
            fill(c, x, top + s / 2, s, 1, ink);
            fill(c, x + s / 2, top, 1, s, ink);
            fill(c, x, base - 1, s, 1, ink);
        }
        Glyph::MiddleDot => {
            let w = ((h * 40 + 50) / 100).max(3);
            let d = if h > 9 { 2 } else { 1 };
            fill(c, x + (w - d) / 2, base - (h + 1) / 2 - d / 2, d, d, ink);
        }
        Glyph::Unknown => draw_placeholder(c, at, h, ink),
    }
}

/// The placeholder for a cluster the face cannot draw: a disc with a
/// question mark knocked out of it, centered on the face's capitals.
fn draw_placeholder<D>(c: &mut Canvas<'_, D>, at: Point, cap: i32, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    #[rustfmt::skip]
    const SMALL: Bits = bits![".###.", "#..##", "###.#", "##.##", "##.##", "#####", ".#.#."];
    #[rustfmt::skip]
    const LARGE: Bits = bits![
        "..#####..", ".#######.", "###...###", "##.###.##", "######.##", "#####.###",
        "####.####", "####.####", "#########", ".###.###.", "..#####..",
    ];
    let (rows, _) = placeholder_size(cap);
    let art = if rows == 11 { &LARGE } else { &SMALL };
    let top = at.y - cap + (cap - rows as i32) / 2;
    draw_bits(c, Point::new(at.x, top), art, ink);
}

/// The clusters of `text` with their byte offsets.
fn cluster_indices(text: &str) -> impl Iterator<Item = (usize, &str)> {
    let base = text.as_ptr() as usize;
    umsh_grapheme::clusters(text).map(move |cluster| (cluster.as_ptr() as usize - base, cluster))
}

/// Draw `text` cut to `max` pixels, its left end at `at`. Returns the
/// width drawn.
fn text_fit<D>(
    c: &mut Canvas<'_, D>,
    font: &FontRenderer,
    text: &str,
    at: Point,
    max: i32,
    ink: BinaryColor,
) -> i32
where
    D: DrawTarget<Color = BinaryColor>,
{
    let (shown, cut) = fitted(font, text, max);
    let mut x = at.x + draw_text(c, font, shown, at, ink);
    if cut {
        x += draw_text(c, font, "...", Point::new(x, at.y), ink);
    }
    x - at.x
}

/// Draw `text` with its baseline's right end at `at`, returning its width.
fn right<D>(
    c: &mut Canvas<'_, D>,
    font: &FontRenderer,
    text: &str,
    at: Point,
    ink: BinaryColor,
) -> i32
where
    D: DrawTarget<Color = BinaryColor>,
{
    let width = measure(font, text);
    draw_text(c, font, text, Point::new(at.x - width, at.y), ink)
}

/// Draw `text` centered on `at`, cut to `max` pixels.
fn centered<D>(c: &mut Canvas<'_, D>, font: &FontRenderer, text: &str, at: Point, max: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let (shown, cut) = fitted(font, text, max);
    let width = measure(font, shown) + if cut { measure(font, "...") } else { 0 };
    text_fit(
        c,
        font,
        text,
        Point::new(at.x - width / 2, at.y),
        max,
        BinaryColor::On,
    );
}

/// Draw a label in the face's small role, capitalized on the OLED, whose
/// 04b03 face reads as small caps only when it is given capitals.
fn label<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    text: &str,
    at: Point,
    align_right: bool,
    ink: BinaryColor,
) -> i32
where
    D: DrawTarget<Color = BinaryColor>,
{
    let font = &layout.style.small;
    let mut upper: String<24> = String::new();
    let text = if layout.style.compact {
        for ch in text.chars() {
            let _ = upper.push(ch.to_ascii_uppercase());
        }
        upper.as_str()
    } else {
        text
    };
    if align_right {
        right(c, font, text, at, ink)
    } else {
        draw_text(c, font, text, at, ink)
    }
}

/// Side margin for card content.
const fn margin(layout: &Layout) -> i32 {
    if layout.style.compact { 0 } else { 6 }
}

// ─── Status bar ──────────────────────────────────────────────────────────────

/// What sits at the left of the status bar.
#[derive(Clone, Copy)]
enum Lead<'a> {
    /// A card's icon: the bar names the card.
    Icon(&'a Bits),
    /// A left chevron: the bar names the level and is its way out.
    Back,
}

/// Draw the status bar: widgets packed from the right, the lead and title
/// in what they leave. `selected` inverts the whole bar, which happens
/// only on a list whose cursor is on the level's Back entry.
fn draw_bar<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    status: &StatusModel<'_>,
    lead: Lead<'_>,
    title: &str,
    selected: bool,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let compact = style.compact;
    let w = layout.size.width as i32;
    let bar = layout.bar_height();
    let ink = if selected {
        fill(c, 0, 0, w, bar + 1, BinaryColor::On);
        BinaryColor::Off
    } else {
        BinaryColor::On
    };
    let widgets = [
        Some(StatusWidget::Battery(status.battery)),
        status
            .wifi
            .filter(|wifi| wifi.enabled)
            .map(|wifi| StatusWidget::Wifi(wifi.state)),
        bluetooth_widget(status),
        status.hosted.then_some(StatusWidget::Companion),
        gnss_widget(status),
    ];
    let left = pack_widgets(c, layout, &mut widgets.into_iter().flatten(), ink);
    let x = match lead {
        Lead::Icon(art) if compact => {
            draw_bits(c, Point::new(0, 1), art, ink);
            10
        }
        Lead::Icon(art) => {
            draw_bits(c, Point::new(4, 4), art, ink);
            21
        }
        Lead::Back if compact => {
            chevron(c, Point::new(1, 2), 5, false, ink);
            7
        }
        Lead::Back => {
            chevron(c, Point::new(5, 5), 9, false, ink);
            18
        }
    };
    let base = if compact { 8 } else { 14 };
    let gap = if compact { 3 } else { 4 };
    text_fit(
        c,
        &style.title,
        title,
        Point::new(x, base),
        left - x - gap,
        ink,
    );
    if !selected {
        if compact {
            dotted(c, bar, w);
        } else {
            fill(c, 0, bar, w, 1, BinaryColor::On);
        }
    }
}

fn gnss_widget(status: &StatusModel<'_>) -> Option<StatusWidget> {
    (status.settings.gnss == Some(true)).then_some(StatusWidget::Gnss {
        fixed: status.gnss_fix,
    })
}

fn bluetooth_widget(status: &StatusModel<'_>) -> Option<StatusWidget> {
    if status.settings.bluetooth != Some(true)
        || matches!(status.link, LinkState::Disabled | LinkState::OffWired)
    {
        return None;
    }
    Some(StatusWidget::Bluetooth {
        connected: matches!(status.link, LinkState::Connected | LinkState::Attached),
        highlighted: matches!(status.pairing, PairingState::Open { .. })
            && status.pairing_highlight,
    })
}

fn pack_widgets<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    widgets: &mut dyn Iterator<Item = StatusWidget>,
    ink: BinaryColor,
) -> i32
where
    D: DrawTarget<Color = BinaryColor>,
{
    let mut right = layout.size.width as i32 - layout.battery.margin as i32;
    let scale = (layout.battery.body.height / 8).max(1);
    let bar = layout.bar_height();
    for widget in widgets {
        let size = match widget {
            StatusWidget::Battery(battery) => {
                let width = layout.battery.occupied_width(battery);
                if width == 0 {
                    continue;
                }
                Size::new(width, layout.battery.body.height)
            }
            StatusWidget::Wifi(WifiState::Off) => continue,
            StatusWidget::Wifi(_) => Size::new(11 * scale, 8 * scale),
            StatusWidget::Bluetooth { .. } => Size::new(9 * scale, 9 * scale),
            StatusWidget::Companion => Size::new(COMPANION_WIDTH * scale, 9 * scale),
            StatusWidget::Gnss { .. } => Size::new(9 * scale, 9 * scale),
        };
        let left = right - size.width as i32;
        if left < 0 {
            continue;
        }
        let at = Point::new(left, (bar - size.height as i32) / 2);
        match widget {
            StatusWidget::Battery(battery) => {
                // The battery renderer anchors its ink to the right of the
                // maximum zone; only its occupied width belongs here.
                let origin = at - Point::new((layout.battery.zone_width() - size.width) as i32, 0);
                draw_battery(c, origin, &layout.battery, &battery, ink)
            }
            StatusWidget::Wifi(state) => draw_wifi_icon(c, at, scale, state, ink),
            StatusWidget::Bluetooth {
                connected,
                highlighted,
            } => draw_bluetooth_icon(c, at, scale, connected, highlighted, ink),
            StatusWidget::Companion => draw_glyph(c, at, scale, COMPANION_WIDTH, &COMPANION, ink),
            StatusWidget::Gnss { fixed } => draw_gnss_icon(c, at, scale, fixed, ink),
        }
        right = left - layout.battery.spacing as i32;
    }
    right
}

fn draw_battery<D>(
    c: &mut Canvas<'_, D>,
    top_left: Point,
    metrics: &BatteryIconMetrics,
    indicator: &BatteryIndicator,
    ink: BinaryColor,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    // Two independent facts, drawn independently: whether there is a
    // level to show, and whether the pack is charging. Either, both, or
    // neither.
    //
    // The bolt takes its reserved column beside a body when there is one
    // to sit beside, and the whole zone when there is not. It keeps the
    // zone's right edge either way, so the indicator stays anchored to
    // the same corner whatever it is currently drawing.
    if indicator.shows_bolt() {
        if indicator.level_percent.is_some() {
            draw_bolt(
                c,
                top_left,
                Size::new(metrics.bolt_width, metrics.body.height),
                ink,
            );
        } else {
            let bolt = metrics.solo_bolt;
            let at = Point::new(
                top_left.x + metrics.zone_width().saturating_sub(bolt.width) as i32,
                top_left.y + (metrics.body.height.saturating_sub(bolt.height) / 2) as i32,
            );
            draw_bolt(c, at, bolt, ink);
        }
    }

    // No level, no body. An empty body means a pack all but flat; a
    // level the device has not established is drawn as nothing at all.
    let Some(level) = indicator.level_percent else {
        return;
    };

    let body_left = top_left.x + (metrics.bolt_width + metrics.spacing) as i32;
    let (bw, bh) = (metrics.body.width as i32, metrics.body.height as i32);
    let border = metrics.border as i32;
    fill(c, body_left, top_left.y, bw, border, ink);
    fill(c, body_left, top_left.y + bh - border, bw, border, ink);
    fill(c, body_left, top_left.y, border, bh, ink);
    fill(c, body_left + bw - border, top_left.y, border, bh, ink);

    let nub_y = top_left.y + (bh - metrics.nub.height as i32) / 2;
    fill(
        c,
        body_left + bw,
        nub_y,
        metrics.nub.width as i32,
        metrics.nub.height as i32,
        ink,
    );

    let inset = metrics.border + metrics.pad;
    let inner = Size::new(
        metrics.body.width.saturating_sub(2 * inset),
        metrics.body.height.saturating_sub(2 * inset),
    );
    let top = top_left.y + inset as i32;
    let left = body_left + inset as i32;
    if metrics.continuous {
        let width = battery_fill(level, inner.width);
        fill(c, left, top, width as i32, inner.height as i32, ink);
        return;
    }
    let lit = u32::from(battery_segments(level));
    let count = u32::from(BATTERY_SEGMENTS);
    let seg_width = inner
        .width
        .saturating_sub(metrics.gap * (count - 1))
        .checked_div(count)
        .unwrap_or(0);
    for index in 0..lit {
        let x = left + (index * (seg_width + metrics.gap)) as i32;
        fill(c, x, top, seg_width as i32, inner.height as i32, ink);
    }
}

fn draw_bluetooth_icon<D>(
    c: &mut Canvas<'_, D>,
    at: Point,
    scale: u32,
    connected: bool,
    highlighted: bool,
    ink: BinaryColor,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    // The Bluetooth rune, with side dots for a connected host. Inverting
    // during pairing keeps the symbol legible and the bar stationary.
    let rows: [u16; 9] = [
        0b000010000,
        0b000011000,
        0b001010100,
        0b000111000,
        if connected { 0b100010001 } else { 0b000010000 },
        0b000111000,
        0b001010100,
        0b000011000,
        0b000010000,
    ];
    let paper = if ink.is_on() {
        BinaryColor::Off
    } else {
        BinaryColor::On
    };
    let s = scale as i32;
    for (y, row) in rows.iter().enumerate() {
        for x in 0..9 {
            let on = (row & (1 << (8 - x)) != 0) ^ highlighted;
            fill(
                c,
                at.x + x * s,
                at.y + y as i32 * s,
                s,
                s,
                if on { ink } else { paper },
            );
        }
    }
}

/// A "C", for a device serving as a companion radio: only as wide as its
/// ink, since nothing about it changes.
#[rustfmt::skip]
const COMPANION: [u16; 9] = [
    0b0011110,
    0b0110011,
    0b1100000,
    0b1100000,
    0b1100000,
    0b1100000,
    0b1100000,
    0b0110011,
    0b0011110,
];
const COMPANION_WIDTH: u32 = 7;

/// Draw a bitmap nine rows high and `width` columns wide, set bits in
/// `ink`, each bit a `scale`-pixel square.
fn draw_glyph<D>(
    c: &mut Canvas<'_, D>,
    at: Point,
    scale: u32,
    width: u32,
    rows: &[u16; 9],
    ink: BinaryColor,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let s = scale as i32;
    for (y, row) in rows.iter().enumerate() {
        for x in 0..width as i32 {
            if row & (1 << (width as i32 - 1 - x)) != 0 {
                fill(c, at.x + x * s, at.y + y as i32 * s, s, s, ink);
            }
        }
    }
}

fn draw_gnss_icon<D>(c: &mut Canvas<'_, D>, at: Point, scale: u32, fixed: bool, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    // Crosshairs, closing on a center block once the receiver holds a fix.
    let rows: [u16; 9] = if fixed {
        [
            0b000010000,
            0b001111100,
            0b010010010,
            0b010111010,
            0b111111111,
            0b010111010,
            0b010010010,
            0b001111100,
            0b000010000,
        ]
    } else {
        [
            0b000010000,
            0b001111100,
            0b010010010,
            0b010000010,
            0b111000111,
            0b010000010,
            0b010010010,
            0b001111100,
            0b000010000,
        ]
    };
    draw_glyph(c, at, scale, 9, &rows, ink);
}

fn draw_wifi_icon<D>(
    c: &mut Canvas<'_, D>,
    at: Point,
    scale: u32,
    state: WifiState,
    ink: BinaryColor,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    // Full fan when connected, a small fan while joining, crossed when
    // disconnected.
    let rows: [u16; 8] = match state {
        WifiState::Connected => [
            0b00111111100,
            0b11000000011,
            0,
            0b00011111000,
            0b00100000100,
            0,
            0b00000100000,
            0,
        ],
        WifiState::Connecting | WifiState::Searching => {
            [0, 0, 0, 0b00011111000, 0b00100000100, 0, 0b00000100000, 0]
        }
        WifiState::Disconnected | WifiState::Failing => [
            0b00111111100,
            0b11000000011,
            0,
            0b00001010000,
            0b00000100000,
            0b00001010000,
            0,
            0,
        ],
        WifiState::Off => [0; 8],
    };
    let s = scale as i32;
    for (y, row) in rows.iter().enumerate() {
        for x in 0..11 {
            if row & (1 << (10 - x)) != 0 {
                fill(c, at.x + x * s, at.y + y as i32 * s, s, s, ink);
            }
        }
    }
}

fn draw_bolt<D>(c: &mut Canvas<'_, D>, top_left: Point, size: Size, ink: BinaryColor)
where
    D: DrawTarget<Color = BinaryColor>,
{
    // Nine rows are too few for wedges to rasterize cleanly: the OLED's
    // bolts are drawn by hand.
    match (size.width, size.height) {
        (5, 9) => return draw_glyph(c, top_left, 1, 5, &BOLT_5X9, ink),
        (7, 9) => return draw_glyph(c, top_left, 1, 7, &BOLT_7X9, ink),
        _ => {}
    }
    let (x, y) = (top_left.x, top_left.y);
    let (w, h) = (size.width as i32, size.height as i32);
    // Two overlapping wedges: the upper one falls left, the lower one
    // rises right, and the rows they share join them into one stroke.
    let style = PrimitiveStyle::with_fill(ink);
    let upper = Triangle::new(
        Point::new(x + w * 2 / 3, y),
        Point::new(x, y + h * 3 / 5),
        Point::new(x + w * 2 / 3, y + h * 3 / 5),
    );
    let lower = Triangle::new(
        Point::new(x + w / 3, y + h - 1),
        Point::new(x + w - 1, y + h * 2 / 5),
        Point::new(x + w / 3, y + h * 2 / 5),
    );
    let _ = upper.into_styled(style).draw(c);
    let _ = lower.into_styled(style).draw(c);
}

/// The OLED's bolt beside a battery body.
#[rustfmt::skip]
const BOLT_5X9: [u16; 9] = [
    0b00001,
    0b00010,
    0b00110,
    0b01100,
    0b11111,
    0b00110,
    0b01100,
    0b01000,
    0b10000,
];

/// The OLED's bolt standing alone, for a charge with no level.
#[rustfmt::skip]
const BOLT_7X9: [u16; 9] = [
    0b0000011,
    0b0000110,
    0b0001100,
    0b0011000,
    0b1111111,
    0b0001100,
    0b0011000,
    0b0110000,
    0b1100000,
];

// ─── Footer ──────────────────────────────────────────────────────────────────

/// The baseline footer words sit on.
const fn footer_base(layout: &Layout) -> i32 {
    layout.size.height as i32 - if layout.style.compact { 1 } else { 4 }
}

/// Start a footer: on the larger panels, the rule above it.
fn footer_rule<D>(c: &mut Canvas<'_, D>, layout: &Layout)
where
    D: DrawTarget<Color = BinaryColor>,
{
    if !layout.style.compact {
        let w = layout.size.width as i32;
        fill(c, 0, layout.size.height as i32 - 19, w, 1, BinaryColor::On);
    }
}

/// A footer word, in the OLED's small capitals or the larger panels'
/// title face.
fn footer_word<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    text: &str,
    at: Point,
    align_right: bool,
) -> i32
where
    D: DrawTarget<Color = BinaryColor>,
{
    if layout.style.compact {
        return label(c, layout, text, at, align_right, BinaryColor::On);
    }
    let font = &layout.style.title;
    if align_right {
        right(c, font, text, at, BinaryColor::On)
    } else {
        draw_text(c, font, text, at, BinaryColor::On)
    }
}

fn draw_gesture<D>(c: &mut Canvas<'_, D>, gesture: &Gesture, x: i32, base: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    draw_bits(
        c,
        Point::new(x, base - i32::from(gesture.rise)),
        &gesture.art,
        BinaryColor::On,
    );
}

/// The board's Select gesture and what it would do, against the right
/// edge.
fn footer_verb<D>(c: &mut Canvas<'_, D>, layout: &Layout, verb: &str)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let glyphs = &layout.style.glyphs;
    let gesture = match layout.controls {
        Controls::OneButton => &glyphs.double,
        Controls::Dpad | Controls::Rotary => &glyphs.ok,
    };
    let base = footer_base(layout);
    let edge = layout.size.width as i32 - 1;
    let width = footer_word(c, layout, verb, Point::new(edge, base), true);
    let gap = if layout.style.compact { 2 } else { 4 };
    draw_gesture(
        c,
        gesture,
        edge - width - i32::from(gesture.advance) - gap,
        base,
    );
}

/// One dot per card, the current one drawn longer.
fn page_dots<D>(c: &mut Canvas<'_, D>, layout: &Layout, count: usize, current: usize)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let on = BinaryColor::On;
    if layout.style.compact {
        let y = footer_base(layout) - 3;
        let mut x = 0;
        for k in 0..count {
            let w = if k == current { 5 } else { 2 };
            fill(c, x, y, w, 2, on);
            x += w + 2;
        }
        return;
    }
    let y = layout.size.height as i32 - 10;
    let mut x = 7;
    for k in 0..count {
        if k == current {
            let pill = Rectangle::new(Point::new(x - 3, y - 3), Size::new(13, 7));
            rrect(c, pill, 3, true, on);
            x += 18;
        } else {
            draw_bits(c, Point::new(x - 2, y - 2), &layout.style.glyphs.ring, on);
            x += 10;
        }
    }
}

// ─── Cards ───────────────────────────────────────────────────────────────────

fn draw_card<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    model: &UiModel,
    status: &StatusModel<'_>,
    item: MenuItem,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let glyphs = &layout.style.glyphs;
    let (icon, title, verb) = match item {
        MenuItem::Position => (&glyphs.pin, "Position", None),
        MenuItem::Identity => (&glyphs.id, status.device_name, None),
        MenuItem::Settings => (&glyphs.gear, "Settings", Some("Open")),
        _ => (&glyphs.home, status.device_name, Some("Check in")),
    };
    draw_bar(c, layout, status, Lead::Icon(icon), title, false);
    match item {
        MenuItem::Position => draw_position(c, layout, status),
        MenuItem::Identity => draw_identity(c, layout, status),
        MenuItem::Settings => draw_settings(c, layout),
        _ => draw_home(c, layout, status),
    }
    footer_rule(c, layout);
    let cards = model.items().entries(Level::Top);
    let (count, current) = cards.fold((0, 0), |(n, at), card| {
        (n + 1, if card == item { n } else { at })
    });
    page_dots(c, layout, count, current);
    if let Some(verb) = verb {
        footer_verb(c, layout, verb);
    }
}

fn draw_home<D>(c: &mut Canvas<'_, D>, layout: &Layout, status: &StatusModel<'_>)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let compact = style.compact;
    let w = layout.size.width as i32;
    let m = margin(layout);
    let on = BinaryColor::On;

    // An open pairing window takes the whole card: the PIN is the one
    // thing on it the user has to read, and nowhere else shows it.
    if let PairingState::Open { pin } = status.pairing {
        let head = if compact { 20 } else { 44 };
        draw_text(c, &style.bold, "Pairing", Point::new(m, head), on);
        let mid = if compact { 48 } else { 106 };
        let Some(pin) = pin else {
            centered(c, &style.mid, "No PIN", Point::new(w / 2, mid - 8), w);
            return;
        };
        let mut digits: String<8> = String::new();
        let _ = write!(digits, "{:06}", pin % 1_000_000);
        if compact {
            // Two groups of three read back more reliably than six in a
            // row, and the OLED has the width to spare for the gap.
            let (a, b) = digits.split_at_checked(3).expect("six-digit PIN");
            let gap = 10;
            let half = measure(&style.huge, a);
            let x = (w - 2 * half - gap) / 2;
            draw_text(c, &style.huge, a, Point::new(x, mid), on);
            draw_text(c, &style.huge, b, Point::new(x + half + gap, mid), on);
        } else {
            centered(c, &style.huge, &digits, Point::new(w / 2, mid), w);
            centered(
                c,
                &style.body,
                "Enter it on your phone",
                Point::new(w / 2, 140),
                w - 2 * m,
            );
        }
        return;
    }

    let hint = status.identity.map(|identity| identity.hint);
    if let Some(clock) = status.clock {
        let mut digits: String<8> = String::new();
        let half = clock.write(&mut digits);
        let base = if compact { 37 } else { 70 };
        let mut x = m + draw_text(c, &style.huge, &digits, Point::new(m, base), on);
        if let Some(half) = half {
            x += if compact { 2 } else { 4 };
            draw_text(c, &style.bold, half, Point::new(x, base), on);
        }
        if let Some(hint) = hint {
            let edge = w - 1 - m;
            if compact {
                right(c, &style.bold, hint, Point::new(edge, 22), on);
                label(c, layout, "Node", Point::new(edge, 31), true, on);
            } else {
                right(c, &style.mid, hint, Point::new(edge, 50), on);
                label(c, layout, "Node", Point::new(edge, 68), true, on);
            }
        }
    } else if let Some(hint) = hint {
        // No time to show, and none implied: the hint takes the corner
        // the clock would have had.
        let base = if compact { 25 } else { 46 };
        draw_text(c, &style.mid, hint, Point::new(m, base), on);
        label(
            c,
            layout,
            "Node hint",
            Point::new(w - 1 - m, base),
            true,
            on,
        );
    }

    dotted(c, if compact { 42 } else { 82 }, w);
    if compact {
        home_chips(c, layout, status);
    } else {
        home_rows(c, layout, status);
    }
}

/// The OLED's one line of counts under the clock. Link state is already
/// in the status bar's glyphs, so this line carries only what is not.
fn home_chips<D>(c: &mut Canvas<'_, D>, layout: &Layout, status: &StatusModel<'_>)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let glyphs = &style.glyphs;
    let on = BinaryColor::On;
    let base = 52;
    if status.pairing == PairingState::LockedOut {
        draw_text(c, &style.bold, "Pairing locked", Point::new(0, base), on);
        return;
    }
    let mut x = 0;
    let mut text: String<8> = String::new();
    let chip = |c: &mut Canvas<'_, D>, art: &Bits, value: &str, x: &mut i32| {
        draw_bits(c, Point::new(*x, base - 7), art, on);
        *x += i32::from(art.w) + 2;
        *x += draw_text(c, &style.bold, value, Point::new(*x, base), on) + 6;
    };
    let _ = write!(text, "{}", status.stats.repeaters_heard);
    chip(c, &glyphs.tower, &text, &mut x);
    if status.settings.gnss == Some(true) {
        text.clear();
        let fix = status
            .position
            .filter(|position| position.fix != PositionFix::None);
        let art = if let Some(position) = fix {
            let _ = write!(text, "{}", position.sats_used);
            &glyphs.gnss_fix
        } else {
            let _ = text.push('-');
            &glyphs.gnss
        };
        chip(c, art, &text, &mut x);
    }
    if let Some(queued) = status.queued.filter(|queued| *queued > 0) {
        text.clear();
        let _ = write!(text, "{queued}");
        chip(c, &glyphs.queue, &text, &mut x);
    }
}

/// The larger panels' summary rows, in falling importance: a row that
/// departs from nominal outranks one that reports the ordinary, and the
/// rows past four are the ones that go.
fn home_rows<D>(c: &mut Canvas<'_, D>, layout: &Layout, status: &StatusModel<'_>)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let glyphs = &style.glyphs;
    let w = layout.size.width as i32;
    let mut row = 0;
    let mut line: String<40> = String::new();
    let mut emit = |c: &mut Canvas<'_, D>, art: &Bits, line: &str| {
        if row >= 4 {
            return;
        }
        let base = 102 + row * 23;
        let x = 6 + (11 - i32::from(art.w)) / 2;
        draw_bits(c, Point::new(x, base - 11), art, BinaryColor::On);
        // Regular weight reads faint on e-paper at this size; the rows are
        // bold so a glance gets them.
        text_fit(
            c,
            &style.bold,
            line,
            Point::new(26, base),
            w - 32,
            BinaryColor::On,
        );
        row += 1;
    };
    if status.pairing == PairingState::LockedOut {
        emit(c, &glyphs.bt, "Pairing locked");
    }
    if let Some(link) = link_label(status.link) {
        emit(c, &glyphs.bt, link);
    }
    if let Some(queued) = status.queued.filter(|queued| *queued > 0) {
        line.clear();
        let _ = write!(line, "{queued} queued");
        emit(c, &glyphs.queue, &line);
    }
    if status.settings.gnss == Some(true) {
        line.clear();
        let fix = status
            .position
            .filter(|position| position.fix != PositionFix::None);
        let art = if let Some(position) = fix {
            let _ = write!(line, "Fix \u{b7} {} sats", position.sats_used);
            &glyphs.gnss_fix
        } else {
            let _ = line.push_str("Searching");
            &glyphs.gnss
        };
        emit(c, art, &line);
    }
    line.clear();
    write_repeaters(&mut line, status.stats.repeaters_heard);
    emit(c, &glyphs.tower, &line);
    line.clear();
    if write_battery(&mut line, status) {
        emit(c, &glyphs.batt, &line);
    }
}

/// The link line, or `None` when the link is doing what it always does.
///
/// Advertising is what a tracker does whenever nobody is talking to it, so
/// announcing it says only that the device is behaving normally. What
/// earns a line is a host actually being on the other end, or advertising
/// being suppressed by a wired host. Explicitly disabling Bluetooth is
/// already reflected in Settings and the absent Bluetooth glyph.
const fn link_label(link: LinkState) -> Option<&'static str> {
    match link {
        LinkState::Attached => Some("Host attached"),
        LinkState::Connected => Some("Host connected"),
        LinkState::OffWired => Some("Bluetooth off (wired)"),
        LinkState::Disabled | LinkState::Advertising => None,
    }
}

/// The repeaters line. The count is of the past hour, which the line
/// says, since a bare count reads as everything ever heard; "in 1 h" is
/// the form of that which fits a bold row whole.
fn write_repeaters(line: &mut String<40>, heard: u8) {
    let _ = match heard {
        0 => write!(line, "No repeaters heard"),
        1 => write!(line, "1 repeater in 1 h"),
        n => write!(line, "{n} repeaters in 1 h"),
    };
}

/// Write the battery line, reporting whether there was anything to say.
fn write_battery(line: &mut String<40>, status: &StatusModel<'_>) -> bool {
    let level = status.battery.level_percent;
    let _ = match (level, status.battery_mv) {
        (Some(level), Some(mv)) => {
            let centivolts = (u32::from(mv) + 5) / 10;
            write!(
                line,
                "Battery {level}% \u{b7} {}.{:02} V",
                centivolts / 100,
                centivolts % 100
            )
        }
        (Some(level), None) => write!(line, "Battery {level}%"),
        // Charging with no level is a known state, not a stalled reading,
        // so the line says which one it is rather than trailing off.
        (None, _) if status.battery.shows_bolt() => write!(line, "Battery charging"),
        (None, Some(mv)) => {
            let centivolts = (u32::from(mv) + 5) / 10;
            write!(
                line,
                "Battery {}.{:02} V",
                centivolts / 100,
                centivolts % 100
            )
        }
        (None, None) => return false,
    };
    true
}

fn draw_position<D>(c: &mut Canvas<'_, D>, layout: &Layout, status: &StatusModel<'_>)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let compact = style.compact;
    let w = layout.size.width as i32;
    let m = margin(layout);
    let on = BinaryColor::On;
    let mut line: String<24> = String::new();

    let note = |c: &mut Canvas<'_, D>, first: &str, second: &str| {
        let (a, b) = if compact { (30, 43) } else { (90, 114) };
        let head = if compact { &style.bold } else { &style.mid };
        centered(c, head, first, Point::new(w / 2, a), w - 2 * m);
        if !second.is_empty() {
            centered(c, &style.body, second, Point::new(w / 2, b), w - 2 * m);
        }
    };
    if status.settings.gnss != Some(true) {
        note(c, "GNSS is off", "");
        return;
    }
    let Some(position) = status.position.filter(|p| p.fix != PositionFix::None) else {
        if let Some(seen) = status.position.and_then(|p| p.sats_in_view) {
            let noun = if seen == 1 { "satellite" } else { "satellites" };
            let _ = write!(line, "{seen} {noun} in view");
        }
        note(c, "Searching", &line);
        return;
    };

    let (lat, lon) = if compact { (23, 36) } else { (46, 70) };
    write_coordinate(&mut line, position.lat_e6, 'N', 'S');
    draw_text(c, &style.mid, &line, Point::new(m, lat), on);
    line.clear();
    write_coordinate(&mut line, position.lon_e6, 'E', 'W');
    draw_text(c, &style.mid, &line, Point::new(m, lon), on);

    if compact {
        let base = 50;
        let mut x = 0;
        if let Some(altitude) = position.altitude_m {
            line.clear();
            let _ = write!(line, "{altitude} m");
            x += draw_text(c, &style.body, &line, Point::new(x, base), on) + 8;
        }
        draw_bits(c, Point::new(x, base - 7), &style.glyphs.gnss_fix, on);
        x += 9;
        line.clear();
        let _ = write!(line, "{}", position.sats_used);
        x += draw_text(c, &style.body, &line, Point::new(x, base), on) + 8;
        if let Some(accuracy) = position.accuracy_dm {
            line.clear();
            let _ = write!(line, "\u{b1}{} m", (u32::from(accuracy) + 5) / 10);
            draw_text(c, &style.body, &line, Point::new(x, base), on);
        }
        return;
    }

    dotted(c, 88, w);
    for cell in 0..4 {
        line.clear();
        let caption = match cell {
            0 => {
                let _ = match position.altitude_m {
                    Some(altitude) => write!(line, "{altitude} m"),
                    None => write!(line, "--"),
                };
                "ALTITUDE"
            }
            1 => {
                let _ = match position.accuracy_dm {
                    Some(dm) => write!(line, "\u{b1}{} m", (u32::from(dm) + 5) / 10),
                    None => write!(line, "--"),
                };
                "ACCURACY"
            }
            2 => {
                let _ = write!(line, "{}", position.sats_used);
                "SATELLITES"
            }
            _ => {
                let _ = line.push_str(if position.fix == PositionFix::ThreeD {
                    "3D"
                } else {
                    "2D"
                });
                "FIX"
            }
        };
        let x = m + (cell % 2) * (w / 2);
        let y = 108 + (cell / 2) * 38;
        label(c, layout, caption, Point::new(x, y), false, on);
        draw_text(c, &style.mid, &line, Point::new(x, y + 20), on);
    }
}

/// Decimal degrees to five places with a hemisphere letter, from integer
/// micro-degrees: `46.85230°N`.
fn write_coordinate(out: &mut String<24>, e6: i32, positive: char, negative: char) {
    let hemisphere = if e6 < 0 { negative } else { positive };
    let tenths_of_micro = (e6.unsigned_abs() + 5) / 10;
    let _ = write!(
        out,
        "{}.{:05}\u{b0}",
        tenths_of_micro / 100_000,
        tenths_of_micro % 100_000
    );
    // Pushed rather than formatted: `char as Display` pulls in
    // `Formatter::pad`, about 480 bytes on the nRF52 images.
    let _ = out.push(hemisphere);
}

/// A counter, shortened where the panel's column is narrow: the compact
/// statistics cell has room for five digits, so a larger count is given
/// in thousands or millions, rounded down.
fn write_count<const N: usize>(out: &mut String<N>, count: u32, compact: bool) {
    let _ = match count {
        _ if !compact || count < 100_000 => write!(out, "{count}"),
        ..=9_999_999 => write!(out, "{}k", count / 1_000),
        _ => write!(out, "{}M", count / 1_000_000),
    };
}

/// This device's address, in groups of four.
///
/// The address already begins with the hint, so the hint is never shown
/// beside it: the two would read as two different things to compare.
/// A camera-readable symbol is not drawn yet, so the address is the
/// whole card.
fn draw_identity<D>(c: &mut Canvas<'_, D>, layout: &Layout, status: &StatusModel<'_>)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let Some(identity) = status.identity else {
        // No identity yet is a real state on a freshly flashed board, and
        // an empty card says it better than a placeholder.
        return;
    };
    let style = layout.style;
    let (font, first, pitch) = if style.compact {
        (&style.bold, 21, 11)
    } else {
        (&style.mid, 66, 26)
    };
    let w = layout.size.width as i32;
    let mut rest = identity.address;
    let mut base = first;
    while !rest.is_empty() {
        // Three groups of four to a line, counted from the start of the
        // address, so the groups line up with the phone's rendering.
        let mut line: String<16> = String::new();
        let mut taken = 0;
        for (index, ch) in rest.chars().take(12).enumerate() {
            if index > 0 && index % 4 == 0 {
                let _ = line.push(' ');
            }
            let _ = line.push(ch);
            taken += ch.len_utf8();
        }
        rest = rest.get(taken..).expect("UTF-8 boundary");
        centered(c, font, &line, Point::new(w / 2, base), w);
        base += pitch;
    }
}

/// Settings is a doorway and has nothing of its own to say; a card that
/// listed what was behind it read as the list one Select away rather than
/// as the way to it.
fn draw_settings<D>(c: &mut Canvas<'_, D>, layout: &Layout)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let w = layout.size.width as i32;
    if style.compact {
        draw_quadrants(c, Point::new(w / 2, 33), &style.glyphs.cog, BinaryColor::On);
    } else {
        draw_quadrants(c, Point::new(w / 2, 88), &style.glyphs.cog, BinaryColor::On);
        centered(c, &style.mid, "Settings", Point::new(w / 2, 150), w);
    }
}

// ─── Lists ───────────────────────────────────────────────────────────────────

/// What a list row shows at its right edge: what Select would find.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Affordance {
    /// Select acts there and then.
    None,
    /// Select opens another screen before anything happens.
    Opens,
    /// Opens, with a count of what is behind it.
    OpensCount(u8),
    /// A switch, and which way it is set.
    Switch(bool),
    /// A setting with more than two values, and its current one.
    Chip(&'static str),
    /// The network in use.
    Current,
}

fn draw_level<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    model: &UiModel,
    status: &StatusModel<'_>,
    selected: MenuItem,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let level = selected.level();
    let items = model.items();
    let title = level.opened_by().map_or("", menu_label);
    let count = items.entries(level).filter(|item| !item.is_back()).count();
    let index = items
        .entries(level)
        .filter(|item| !item.is_back())
        .position(|item| item == selected);
    let icons = level == Level::Settings;
    draw_list(
        c,
        layout,
        status,
        title,
        count,
        index,
        &mut |i, line: &mut String<LINE>| {
            let Some(item) = items.entries(level).filter(|item| !item.is_back()).nth(i) else {
                return (None, Affordance::None);
            };
            let _ = line.push_str(menu_label(item));
            let icon = if icons {
                Some(row_icon(layout, item))
            } else {
                None
            };
            (icon, affordance(layout, item, status))
        },
    );
}

/// The Settings level's row icons. An entry with none of its own keeps
/// the slot, so the labels still line up.
fn row_icon(layout: &Layout, item: MenuItem) -> Option<&'static Bits> {
    let glyphs = &layout.style.glyphs;
    Some(match item {
        MenuItem::Bluetooth => &glyphs.bt,
        MenuItem::Gnss => &glyphs.gnss,
        MenuItem::Radio => &glyphs.radio,
        MenuItem::Wifi => &glyphs.wifi,
        MenuItem::Battery => &glyphs.batt,
        MenuItem::About => &glyphs.info,
        _ => return None,
    })
}

/// What the right edge of `item`'s row says.
///
/// A chevron means Select opens another screen before anything happens:
/// a submenu opens its list, Statistics its page, and Clear bonds its
/// confirmation—different screens, one promise, and it is the promise
/// the user needs before pressing. Its absence is the other half: Start
/// pairing acts on the press, and a switch shows its state instead,
/// because what it is set to is what the column is worth spending on.
fn affordance(layout: &Layout, item: MenuItem, status: &StatusModel<'_>) -> Affordance {
    let settings = &status.settings;
    let value = match item.kind() {
        EntryKind::Destructive(_) => return Affordance::OpensCount(status.bonds),
        EntryKind::Submenu(_) | EntryKind::Reading(_) | EntryKind::NetworkPicker => {
            return Affordance::Opens;
        }
        EntryKind::Action(_) | EntryKind::Back => return Affordance::None,
        EntryKind::Toggle(ToggleId::Forwarding) => {
            return settings.forwarding.map_or(Affordance::None, |f| {
                Affordance::Chip(forwarding_word(f, layout.style.compact))
            });
        }
        EntryKind::Toggle(ToggleId::Radio) => settings.radio,
        EntryKind::Toggle(ToggleId::Bluetooth) => settings.bluetooth,
        EntryKind::Toggle(ToggleId::Wifi) => settings.wifi,
        EntryKind::Toggle(ToggleId::Gnss) => settings.gnss,
        EntryKind::Toggle(ToggleId::MotionWake) => settings.motion_wake,
        EntryKind::Toggle(ToggleId::ShareLocation) => settings.share_location,
    };
    // A board that cannot say which way a switch is set draws no switch
    // rather than a plausible guess.
    value.map_or(Affordance::None, Affordance::Switch)
}

/// The Forwarding chip's word. The OLED's rows are too narrow for the
/// whole of "adaptive".
const fn forwarding_word(forwarding: Forwarding, compact: bool) -> &'static str {
    match forwarding {
        Forwarding::Off => "OFF",
        Forwarding::Adaptive if compact => "ADAPT",
        Forwarding::Adaptive => "ADAPTIVE",
        Forwarding::On => "ON",
    }
}

/// How a list row looks besides its label: `Some` icon slot (holding the
/// icon, if the entry has one) on a level that draws icons, and its
/// right-edge affordance.
type RowLook = (Option<Option<&'static Bits>>, Affordance);

/// The first row of the window that keeps `index` drawn whole.
fn window(index: usize, count: usize, visible: usize) -> usize {
    if index < visible {
        0
    } else {
        (index + 1 - visible).min(count.saturating_sub(visible))
    }
}

/// Draw a list under a title bar that is its Back entry.
///
/// `index` is the cursor's row, or `None` when the cursor is on Back—the
/// bar, which then inverts. `row` writes row `i`'s label and returns its
/// icon and right-edge affordance.
#[allow(clippy::too_many_arguments)]
fn draw_list<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    status: &StatusModel<'_>,
    title: &str,
    count: usize,
    index: Option<usize>,
    row: &mut dyn FnMut(usize, &mut String<LINE>) -> RowLook,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    draw_bar(c, layout, status, Lead::Back, title, index.is_none());
    let style = layout.style;
    let compact = style.compact;
    let glyphs = &style.glyphs;
    let w = layout.size.width as i32;
    let pitch = layout.row_pitch();
    let visible = layout.list_rows().max(1);
    let overflows = count > visible;
    let bar = overflows && layout.overflow == Overflow::ScrollBar;
    // A clipped row hangs past the last whole one, cut by the panel edge.
    let shown = visible + usize::from(overflows && layout.overflow == Overflow::ClipRow);
    let start = window(index.unwrap_or(0), count, visible);
    let edge = if bar {
        w - 9
    } else if compact {
        w - 2
    } else {
        w - 6
    };
    let mut line: String<LINE> = String::new();
    for r in 0..shown {
        let i = start + r;
        if i >= count {
            break;
        }
        let y0 = layout.row_top(r);
        let y = y0 + i32::from(compact);
        // The cursor is never on the clipped row: the window keeps it on
        // one drawn whole, since a Select against a row the user can only
        // half read is a guess.
        let selected = index == Some(i) && r < visible;
        let ink = if selected {
            let band = if compact {
                Rectangle::new(Point::new(0, y0), Size::new(w as u32, pitch as u32))
            } else {
                let width = if bar { w - 8 } else { w - 4 };
                Rectangle::new(
                    Point::new(2, y),
                    Size::new(width as u32, (pitch - 1) as u32),
                )
            };
            rrect(c, band, if compact { 1 } else { 3 }, true, BinaryColor::On);
            BinaryColor::Off
        } else {
            BinaryColor::On
        };
        let paper = if selected {
            BinaryColor::On
        } else {
            BinaryColor::Off
        };
        line.clear();
        let (icon, affordance) = row(i, &mut line);
        let base = y + if compact { 8 } else { 16 };
        let mut x = if compact { 3 } else { 8 };
        if let Some(icon) = icon {
            let slot = if compact { 7 } else { 11 };
            if let Some(art) = icon {
                let ax = x + (slot - i32::from(art.w)) / 2;
                let ay = y0 + (pitch - i32::from(art.h)) / 2;
                draw_bits(c, Point::new(ax, ay), art, ink);
            }
            x += if compact { 10 } else { 18 };
        }
        let mut rx = edge;
        match affordance {
            Affordance::None => {}
            Affordance::Opens | Affordance::OpensCount(_) => {
                if compact {
                    chevron(c, Point::new(rx - 3, y + 2), 5, true, ink);
                    rx -= 6;
                } else {
                    chevron(c, Point::new(rx - 6, y + 6), 9, true, ink);
                    rx -= 12;
                }
                if let Affordance::OpensCount(n) = affordance {
                    let mut count: String<4> = String::new();
                    let _ = write!(count, "{n}");
                    let font = if compact { &style.body } else { &style.small };
                    rx -= right(c, font, &count, Point::new(rx, base), ink)
                        + if compact { 3 } else { 5 };
                }
            }
            Affordance::Switch(on) => {
                let art = if on {
                    &glyphs.pill_on
                } else {
                    &glyphs.pill_off
                };
                let top = y + if compact { 2 } else { 5 };
                rx -= i32::from(art.w);
                draw_bits(c, Point::new(rx, top), art, ink);
                rx -= 3;
            }
            Affordance::Chip(word) => {
                // On the larger panels the chip is a little taller than a
                // switch: its 10 px capitals need the room.
                let (h, pad) = if compact { (7, 3) } else { (14, 6) };
                let tw = measure(&style.small, word);
                let cw = tw + 2 * pad - i32::from(compact);
                let top = y + if compact { 2 } else { 4 };
                rx -= cw;
                let chip = Rectangle::new(Point::new(rx, top), Size::new(cw as u32, h as u32));
                rrect(c, chip, h / 2, true, ink);
                let cap = cap_height(&style.small);
                draw_text(
                    c,
                    &style.small,
                    word,
                    Point::new(rx + pad, top + (h + cap) / 2),
                    paper,
                );
                rx -= if compact { 3 } else { 4 };
            }
            Affordance::Current => {
                let top = y + if compact { 3 } else { 7 };
                rx -= i32::from(glyphs.check.w);
                draw_bits(c, Point::new(rx, top), &glyphs.check, ink);
                rx -= if compact { 3 } else { 4 };
            }
        }
        text_fit(c, &style.body, &line, Point::new(x, base), rx - x - 2, ink);
    }
    if bar {
        scroll_bar(c, layout, count, start, visible);
    }
}

/// A dotted track down the right edge with a solid thumb sized to the
/// visible fraction, placed at the window's position.
fn scroll_bar<D>(c: &mut Canvas<'_, D>, layout: &Layout, count: usize, start: usize, visible: usize)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let x = layout.size.width as i32 - 4;
    let top = layout.list_top();
    let h = visible as i32 * layout.row_pitch() - 1;
    let _ = c.draw_iter(
        (top..top + h)
            .step_by(2)
            .map(|y| Pixel(Point::new(x + 1, y), BinaryColor::On)),
    );
    let n = count as i32;
    let thumb = ((h * visible as i32 + n / 2) / n).max(4);
    let scrollable = (count - visible).max(1) as i32;
    let offset = ((h - thumb) * start as i32 + scrollable / 2) / scrollable;
    fill(c, x, top + offset, 3, thumb, BinaryColor::On);
}

fn draw_networks<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    status: &StatusModel<'_>,
    selected: Option<NetworkName>,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let empty = WifiMenu::default();
    let wifi = status.wifi.as_ref().unwrap_or(&empty);
    let count = wifi.networks().count();
    let title = menu_label(MenuItem::WifiNetworks);
    if count == 0 {
        draw_bar(c, layout, status, Lead::Back, title, true);
        let style = layout.style;
        let base = layout.row_top(0) + if style.compact { 9 } else { 16 };
        let x = if style.compact { 3 } else { 8 };
        draw_text(
            c,
            &style.body,
            "No saved networks",
            Point::new(x, base),
            BinaryColor::On,
        );
        return;
    }
    let index = selected.and_then(|name| wifi.networks().position(|known| known == name));
    draw_list(
        c,
        layout,
        status,
        title,
        count,
        index,
        &mut |i, line: &mut String<LINE>| {
            let Some(name) = wifi.networks().nth(i) else {
                return (None, Affordance::None);
            };
            write_network_name(line, &name);
            let current = wifi.network == Some(name);
            (
                None,
                if current {
                    Affordance::Current
                } else {
                    Affordance::None
                },
            )
        },
    );
}

/// A saved network's name as text. A name is bytes, not necessarily
/// UTF-8, and may carry control characters; neither may reach the panel
/// as anything but a visible stand-in.
fn write_network_name(line: &mut String<LINE>, name: &NetworkName) {
    match core::str::from_utf8(name.as_bytes()) {
        Ok(text) => {
            for cluster in umsh_grapheme::clusters(text) {
                let cluster = if cluster.chars().any(char::is_control) {
                    "?"
                } else {
                    cluster
                };
                if line.push_str(cluster).is_err() {
                    break;
                }
            }
        }
        Err(_) => {
            for &b in name.as_bytes() {
                let ch = if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '?'
                };
                if line.push(ch).is_err() {
                    break;
                }
            }
        }
    }
}

// ─── Pages ───────────────────────────────────────────────────────────────────

/// A reading page below the top: its title bar, which is not selectable
/// (any press leaves), and what it reads.
fn draw_reading<D>(c: &mut Canvas<'_, D>, layout: &Layout, status: &StatusModel<'_>, item: MenuItem)
where
    D: DrawTarget<Color = BinaryColor>,
{
    draw_bar(c, layout, status, Lead::Back, menu_label(item), false);
    match item {
        MenuItem::Stats => draw_stats(c, layout, status),
        MenuItem::BatteryCharge | MenuItem::BatteryCapacity | MenuItem::BatteryGauge => {
            let style = layout.style;
            let mut line: String<LINE> = String::new();
            let mut row = 0;
            for index in 0..6 {
                battery_detail_line(&mut line, item, status, index);
                if line.is_empty() {
                    continue;
                }
                let base = layout.row_top(row) + if style.compact { 9 } else { 16 };
                let x = if style.compact { 0 } else { 8 };
                text_fit(
                    c,
                    &style.body,
                    &line,
                    Point::new(x, base),
                    layout.size.width as i32 - x,
                    BinaryColor::On,
                );
                row += 1;
            }
        }
        // No other entry opens a page yet. Naming it is still better than
        // a blank panel.
        _ => {}
    }
}

/// Radio activity: what the node has actually done on the air.
///
/// Enough to tell a working node from a deaf one without reaching for a
/// capture—a node whose received count never moves is not hearing
/// anybody, and one whose sent count never moves is not being heard.
fn draw_stats<D>(c: &mut Canvas<'_, D>, layout: &Layout, status: &StatusModel<'_>)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let stats = status.stats;
    let on = BinaryColor::On;
    let w = layout.size.width as i32;
    let mut value: String<16> = String::new();
    let (whole, tenth) = (stats.duty_permille / 10, stats.duty_permille % 10);
    for cell in 0..6 {
        value.clear();
        let (short, long) = match cell {
            0 => {
                write_count(&mut value, stats.tx_frames, style.compact);
                ("TX", "SENT")
            }
            1 => {
                write_count(&mut value, stats.rx_frames, style.compact);
                ("RX", "RECEIVED")
            }
            2 => {
                write_count(&mut value, stats.forwarded, style.compact);
                ("FWD", "FORWARDED")
            }
            3 => {
                write_count(&mut value, stats.rx_dropped(), style.compact);
                ("DROP", "DROPPED")
            }
            4 => {
                let _ = write!(value, "{whole}.{tenth}%");
                ("AIR", "AIRTIME")
            }
            _ => {
                let _ = write!(value, "{}", stats.repeaters_heard);
                ("RPT", "REPEATERS")
            }
        };
        if style.compact {
            let x = (cell % 2) * 64;
            let base = 21 + (cell / 2) * 11;
            label(c, layout, short, Point::new(x, base), false, on);
            draw_text(c, &style.bold, &value, Point::new(x + 26, base), on);
        } else {
            let x = 6 + (cell % 2) * (w / 2);
            let y = 40 + (cell / 2) * 42;
            label(c, layout, long, Point::new(x, y), false, on);
            draw_text(c, &style.mid, &value, Point::new(x, y + 20), on);
        }
    }
    value.clear();
    let _ = match stats.tx_power_dbm {
        Some(dbm) => write!(value, "{dbm} dBm"),
        None => write!(value, "-- dBm"),
    };
    if style.compact {
        draw_text(c, &style.body, &value, Point::new(0, 57), on);
    } else {
        draw_text(c, &style.body, &value, Point::new(6, 174), on);
    }
}

/// One line of a battery detail page, formatted one at a time to keep
/// the embedded rendering stack small.
fn battery_detail_line(
    line: &mut String<LINE>,
    item: MenuItem,
    status: &StatusModel<'_>,
    row: usize,
) {
    line.clear();
    let Some(gauge) = status.battery_details else {
        if row == 0 {
            let _ = line.push_str("Battery readings unavailable");
        }
        return;
    };
    let yes_no = |value: bool| if value { "yes" } else { "no" };
    match (item, row) {
        (MenuItem::BatteryCharge, 0) => match status.battery.level_percent {
            Some(percent) => {
                let _ = write!(line, "Charge: {percent}%");
            }
            None => {
                let _ = line.push_str("Charge: unknown");
            }
        },
        (MenuItem::BatteryCharge, 1) => match status.battery_mv {
            Some(mv) => {
                let _ = write!(line, "Voltage: {mv} mV");
            }
            None => {
                let _ = line.push_str("Voltage: unknown");
            }
        },
        (MenuItem::BatteryCharge, 2) => {
            let _ = write!(line, "Current: {:+} mA", gauge.current_ma);
        }
        (MenuItem::BatteryCharge, 3) => {
            let _ = line.push_str("+ charging / - discharging");
        }
        (MenuItem::BatteryCharge, 4) => {
            let state = match status.battery.charge {
                Some(ChargeClass::Charging) => "charging",
                Some(ChargeClass::Charged) => "complete",
                Some(ChargeClass::NotCharging) => "not charging",
                Some(ChargeClass::Discharging) => "discharging",
                None => "idle / unknown",
            };
            let _ = write!(line, "Charger: {state}");
        }
        (MenuItem::BatteryCharge, 5) => {
            let _ = write!(line, "USB power: {}", yes_no(gauge.usb));
        }
        (MenuItem::BatteryCapacity, 0) => {
            let _ = write!(line, "Remaining: {} mAh", gauge.remaining_mah);
        }
        (MenuItem::BatteryCapacity, 1) => {
            let _ = write!(line, "Full: {} mAh", gauge.full_mah);
        }
        (MenuItem::BatteryCapacity, 2) => {
            let _ = write!(line, "Design: {} mAh", gauge.design_mah);
        }
        (MenuItem::BatteryCapacity, 3) => {
            let _ = write!(line, "Initialized: {}", yes_no(gauge.operation & 0x20 != 0));
        }
        (MenuItem::BatteryGauge, 0) => {
            if gauge.charging_mv == u16::MAX {
                let _ = line.push_str("Charge request: maximum");
            } else {
                let _ = write!(line, "Charge request: {} mV", gauge.charging_mv);
            }
        }
        (MenuItem::BatteryGauge, 1) => {
            let _ = write!(line, "Gauge full: {}", yes_no(gauge.status & 0x200 != 0));
        }
        (MenuItem::BatteryGauge, 2) => {
            let _ = write!(line, "Battery present: {}", yes_no(gauge.status & 8 != 0));
        }
        (MenuItem::BatteryGauge, 3) => {
            let _ = write!(line, "Smoothing: {}", yes_no(gauge.operation & 0x40 != 0));
        }
        (MenuItem::BatteryGauge, 4) => {
            let _ = write!(line, "Status: 0x{:04X}", gauge.status);
        }
        (MenuItem::BatteryGauge, 5) => {
            let _ = write!(line, "Operation: 0x{:04X}", gauge.operation);
        }
        _ => {}
    }
}

/// The clear-bonds confirmation: the question names the object and its
/// size, and the two answers are buttons, the highlighted one filled.
fn draw_confirm<D>(
    c: &mut Canvas<'_, D>,
    layout: &Layout,
    status: &StatusModel<'_>,
    confirm_selected: bool,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let compact = style.compact;
    let w = layout.size.width as i32;
    draw_bar(
        c,
        layout,
        status,
        Lead::Back,
        menu_label(MenuItem::Bluetooth),
        false,
    );
    let mut question: String<24> = String::new();
    let _ = match status.bonds {
        0 => write!(question, "No bonds to clear"),
        1 => write!(question, "Clear 1 bond?"),
        n => write!(question, "Clear {n} bonds?"),
    };
    let (font, base) = if compact {
        (&style.bold, 25)
    } else {
        (&style.mid, 70)
    };
    centered(c, font, &question, Point::new(w / 2, base), w);
    if !compact {
        centered(
            c,
            &style.body,
            "Phones must pair again",
            Point::new(w / 2, 94),
            w,
        );
    }
    let (y, bw, bh, r) = if compact {
        (32, 58, 14, 3)
    } else {
        (118, 82, 30, 6)
    };
    let label_base = y + if compact { 10 } else { 20 };
    let font = &style.bold;
    for (k, text) in ["Cancel", "Clear"].into_iter().enumerate() {
        let x = if k == 0 {
            w / 2 - if compact { 61 } else { 88 }
        } else {
            w / 2 + if compact { 3 } else { 6 }
        };
        let filled = (k == 1) == confirm_selected;
        let button = Rectangle::new(Point::new(x, y), Size::new(bw as u32, bh as u32));
        rrect(c, button, r, filled, BinaryColor::On);
        if !filled && !compact {
            // A second rim, so the unselected button still reads as a
            // button on a panel whose single-pixel lines go faint.
            let inner = Rectangle::new(
                Point::new(x + 1, y + 1),
                Size::new(bw as u32 - 2, bh as u32 - 2),
            );
            rrect(c, inner, r - 1, false, BinaryColor::On);
        }
        let ink = if filled {
            BinaryColor::Off
        } else {
            BinaryColor::On
        };
        let width = measure(font, text);
        draw_text(
            c,
            font,
            text,
            Point::new(x + (bw - width) / 2, label_base),
            ink,
        );
    }
    // The one frame below the top with a footer: the answer is a choice
    // between two things that look alike, so the footer says which one
    // Select would take.
    footer_rule(c, layout);
    if layout.controls == Controls::OneButton {
        let base = footer_base(layout);
        let click = &style.glyphs.click;
        let x = if compact { 0 } else { 4 };
        draw_gesture(c, click, x, base);
        let gap = if compact { 2 } else { 6 };
        footer_word(
            c,
            layout,
            "Next",
            Point::new(x + i32::from(click.advance) + gap, base),
            false,
        );
    }
    footer_verb(c, layout, if confirm_selected { "Clear" } else { "Cancel" });
}

/// A notice: a filled bar across the foot of the screen with a check mark
/// for a success, inverted text, and nothing under it.
fn draw_notice<D>(c: &mut Canvas<'_, D>, layout: &Layout, notice: UiNotice)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = layout.style;
    let compact = style.compact;
    let (w, h) = (layout.size.width as i32, layout.size.height as i32);
    let y = if compact { 43 } else { h - 50 };
    fill(c, 0, y, w, h - y, BinaryColor::Off);
    let bar = if compact {
        Rectangle::new(
            Point::new(0, y + 2),
            Size::new(w as u32, (h - y - 2) as u32),
        )
    } else {
        Rectangle::new(
            Point::new(4, y + 2),
            Size::new((w - 8) as u32, (h - y - 6) as u32),
        )
    };
    rrect(c, bar, if compact { 3 } else { 6 }, true, BinaryColor::On);
    let (text, success) = notice_label(notice);
    let font = &style.bold;
    let check = &style.glyphs.check;
    let gap = if compact { 4 } else { 8 };
    let mark = if success { i32::from(check.w) + gap } else { 0 };
    let tw = measure(font, text);
    let x = ((w - tw - mark) / 2).max(0);
    let base = y + if compact { 14 } else { 29 };
    if success {
        let rise = if compact { 6 } else { 8 };
        draw_bits(c, Point::new(x, base - rise), check, BinaryColor::Off);
    }
    text_fit(
        c,
        font,
        text,
        Point::new(x + mark, base),
        w - x - mark,
        BinaryColor::Off,
    );
}

/// A notice's words, and whether it reports a success.
const fn notice_label(notice: UiNotice) -> (&'static str, bool) {
    match notice {
        UiNotice::CheckInRequested => ("Check-in sent", true),
        UiNotice::PairingStarted => ("Pairing open", true),
        UiNotice::PairingUnavailable => ("Pairing unavailable", false),
        UiNotice::BondsCleared => ("Bonds cleared", true),
        UiNotice::ClearFailed => ("Clear failed", false),
        UiNotice::ToggleUnavailable => ("Not available", false),
        UiNotice::NetworkUnavailable => ("Network unavailable", false),
    }
}

// ─── Strings ─────────────────────────────────────────────────────────────────

/// The entry's name, as a row says it and as a level's title bar says the
/// level it opens.
const fn menu_label(item: MenuItem) -> &'static str {
    match item {
        MenuItem::Home => "Home",
        MenuItem::Position => "Position",
        MenuItem::Identity => "Identity",
        MenuItem::Settings => "Settings",
        MenuItem::About => "About",
        MenuItem::Battery => "Battery",
        MenuItem::BatteryCharge => "Charge",
        MenuItem::BatteryCapacity => "Capacity",
        MenuItem::BatteryGauge => "Fuel gauge",
        MenuItem::SettingsBack
        | MenuItem::BluetoothBack
        | MenuItem::GnssBack
        | MenuItem::BatteryBack
        | MenuItem::RadioBack
        | MenuItem::WifiBack => "Back",
        MenuItem::Bluetooth => "Bluetooth",
        MenuItem::Gnss => "GNSS",
        MenuItem::Radio => "Radio",
        MenuItem::RadioToggle => "LoRa",
        MenuItem::Wifi | MenuItem::WifiToggle => "WiFi",
        MenuItem::WifiNetworks => "Saved networks",
        MenuItem::BluetoothToggle => "Bluetooth",
        MenuItem::StartPairing => "Start pairing",
        MenuItem::ClearBonds => "Clear bonds",
        MenuItem::GnssToggle => "GNSS",
        MenuItem::MotionWake => "Motion wake",
        MenuItem::ShareLocation => "Share location",
        MenuItem::Forwarding => "Forwarding",
        MenuItem::Stats => "Statistics",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::menu::{MenuItems, UiInput};

    /// Largest panel in the class, bit-packed (480 × 222).
    const TEST_PANEL_BYTES: usize = 480 * 222 / 8;

    /// A plain bitmap `DrawTarget` so the tests can ask what actually
    /// landed on the glass rather than trusting the call sequence.
    struct TestPanel {
        size: Size,
        pixels: [u8; TEST_PANEL_BYTES],
    }

    impl TestPanel {
        fn new(size: Size) -> Self {
            assert!((size.width * size.height) as usize <= TEST_PANEL_BYTES * 8);
            Self {
                size,
                pixels: [0; TEST_PANEL_BYTES],
            }
        }

        fn lit(&self, x: u32, y: u32) -> bool {
            let bit = y * self.size.width + x;
            self.pixels[(bit / 8) as usize] & (1 << (bit % 8)) != 0
        }

        /// How many pixels are lit inside `area`.
        fn lit_in(&self, area: Rectangle) -> usize {
            area.points()
                .filter(|p| {
                    p.x >= 0
                        && p.y >= 0
                        && (p.x as u32) < self.size.width
                        && (p.y as u32) < self.size.height
                        && self.lit(p.x as u32, p.y as u32)
                })
                .count()
        }

        /// Percentage of `area` lit.
        fn fill(&self, area: Rectangle) -> usize {
            let total = (area.size.width * area.size.height) as usize;
            (self.lit_in(area) * 100).checked_div(total).unwrap_or(0)
        }

        /// Every point where the two panels differ.
        fn diff<'a>(&'a self, other: &'a TestPanel) -> impl Iterator<Item = Point> + 'a {
            Rectangle::new(Point::zero(), self.size)
                .points()
                .filter(|p| self.lit(p.x as u32, p.y as u32) != other.lit(p.x as u32, p.y as u32))
        }
    }

    impl OriginDimensions for TestPanel {
        fn size(&self) -> Size {
            self.size
        }
    }

    impl DrawTarget for TestPanel {
        type Color = BinaryColor;
        type Error = core::convert::Infallible;

        fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
        where
            I: IntoIterator<Item = Pixel<BinaryColor>>,
        {
            for Pixel(Point { x, y }, color) in pixels {
                // Anything reaching the panel off its edge is a renderer
                // bug, not something to absorb the way a real driver would.
                assert!(
                    x >= 0
                        && y >= 0
                        && (x as u32) < self.size.width
                        && (y as u32) < self.size.height,
                    "drew outside the panel at ({x}, {y}) on {:?}",
                    self.size
                );
                let bit = y as u32 * self.size.width + x as u32;
                let mask = 1 << (bit % 8);
                if color.is_on() {
                    self.pixels[(bit / 8) as usize] |= mask;
                } else {
                    self.pixels[(bit / 8) as usize] &= !mask;
                }
            }
            Ok(())
        }
    }

    const FIX: PositionModel = PositionModel {
        fix: PositionFix::ThreeD,
        lat_e6: 46_852_300,
        lon_e6: -121_760_310,
        altitude_m: Some(1640),
        accuracy_dm: Some(42),
        sats_used: 9,
        sats_in_view: Some(14),
    };

    fn demo_status() -> StatusModel<'static> {
        StatusModel {
            wifi: None,
            device_name: "umsh-tracker",
            firmware_version: "fw-2026.09.02",
            battery: BatteryIndicator {
                level_percent: Some(75),
                charge: Some(ChargeClass::Discharging),
            },
            battery_mv: Some(3_950),
            battery_details: None,
            link: LinkState::Advertising,
            hosted: false,
            queued: Some(2),
            bonds: 1,
            pairing: PairingState::Closed,
            pairing_highlight: true,
            stats: StatsModel {
                tx_frames: 12,
                rx_frames: 340,
                rx_accepted: 300,
                forwarded: 7,
                tx_power_dbm: Some(22),
                duty_permille: 4,
                repeaters_heard: 2,
            },
            // The device does not know what time it is, which is the
            // state every panel must render as no clock at all.
            clock: None,
            settings: SettingsModel {
                radio: Some(true),
                motion_wake: None,
                wifi: None,
                bluetooth: Some(true),
                gnss: Some(false),
                share_location: Some(false),
                forwarding: Some(Forwarding::On),
            },
            gnss_fix: false,
            position: None,
            identity: Some(IdentityModel {
                hint: "7bQ*",
                address: "1BvYtT4nCJmqvKGpZbW8XdRfLhNs2eQaUxAyDzMr6HkP",
            }),
        }
    }

    /// Battery-only assertions must allow other status bar content to
    /// reclaim absent battery parts. Remove that content when inspecting
    /// battery ink.
    fn battery_test_status() -> StatusModel<'static> {
        let mut status = demo_status();
        status.device_name = "";
        status.settings.bluetooth = None;
        status
    }

    fn layouts() -> [Layout; 4] {
        [
            Layout::OLED_128X64,
            Layout::EPD_200X200,
            Layout::TFT_480X222,
            Layout::TFT_320X240,
        ]
    }

    fn frame(layout: &Layout, model: &UiModel, status: &StatusModel<'_>) -> TestPanel {
        let mut panel = TestPanel::new(layout.size);
        render_frame(&mut panel, layout, model, status);
        panel
    }

    /// Only the status bar, drawn as a card draws it.
    fn bar_only(layout: &Layout, status: &StatusModel<'_>) -> TestPanel {
        let mut panel = TestPanel::new(layout.size);
        {
            let mut c = Canvas::new(&mut panel, layout.size);
            let home = Lead::Icon(&layout.style.glyphs.home);
            draw_bar(&mut c, layout, status, home, status.device_name, false);
        }
        panel
    }

    /// The bar and its separator row.
    fn bar_area(layout: &Layout) -> Rectangle {
        Rectangle::new(
            Point::zero(),
            Size::new(layout.size.width, layout.bar_height() as u32 + 1),
        )
    }

    /// Walk to `item` within the level it lives in.
    fn walk_to(model: &mut UiModel, item: MenuItem) {
        for _ in 0..MenuItem::ALL.len() + 1 {
            if model.page() == Page::Menu(item) {
                return;
            }
            model.apply(UiInput::Forward);
        }
        panic!("never reached {item:?}");
    }

    /// Descend from home into `item`'s level and highlight it.
    fn navigate_to(model: &mut UiModel, item: MenuItem) {
        let level = item.level();
        if level != Level::Top {
            walk_to(model, MenuItem::Settings);
            model.apply(UiInput::Select);
            if let Some(opener) = level.opened_by()
                && opener.level() != Level::Top
            {
                walk_to(model, opener);
                model.apply(UiInput::Select);
            }
        }
        walk_to(model, item);
    }

    /// Every kind of frame the user can be looking at, other than the
    /// splash: each card, a list with its cursor on a row and on Back, a
    /// reading page, the picker, the confirmation, and a notice.
    fn every_frame_kind() -> [UiModel; 12] {
        let full = || UiModel::new(MenuItems::all());
        let at = |item| {
            let mut model = full();
            navigate_to(&mut model, item);
            model
        };
        let opened = |item| {
            let mut model = at(item);
            model.apply(UiInput::Select);
            model
        };
        let mut notice = full();
        notice.set_notice(UiNotice::CheckInRequested);
        [
            full(),
            at(MenuItem::Position),
            at(MenuItem::Identity),
            at(MenuItem::Settings),
            at(MenuItem::Bluetooth),
            at(MenuItem::SettingsBack),
            at(MenuItem::Forwarding),
            opened(MenuItem::Stats),
            opened(MenuItem::BatteryCharge),
            opened(MenuItem::WifiNetworks),
            opened(MenuItem::ClearBonds),
            notice,
        ]
    }

    // ─── Battery ─────────────────────────────────────────────────────────

    /// A panel that redraws cheaply fills the body to the charge; the
    /// e-paper keeps its quarters.
    #[test]
    fn a_continuous_body_fills_to_the_charge() {
        for metrics in [
            BatteryIconMetrics::OLED,
            BatteryIconMetrics::TFT,
            BatteryIconMetrics::EPD,
        ] {
            let inset = metrics.border + metrics.pad;
            let inner = Rectangle::new(
                Point::new(
                    (metrics.bolt_width + metrics.spacing + inset) as i32,
                    inset as i32,
                ),
                Size::new(
                    metrics.body.width - 2 * inset,
                    metrics.body.height - 2 * inset,
                ),
            );
            for level in [3, 40, 55, 100] {
                let mut panel = TestPanel::new(Size::new(64, 32));
                let battery = BatteryIndicator {
                    level_percent: Some(level),
                    ..BatteryIndicator::UNKNOWN
                };
                draw_battery_icon(&mut panel, Point::zero(), &metrics, &battery);
                let columns = if metrics.continuous {
                    battery_fill(level, inner.size.width)
                } else {
                    let count = u32::from(BATTERY_SEGMENTS);
                    let segment = (inner.size.width - metrics.gap * (count - 1)) / count;
                    u32::from(battery_segments(level)) * segment
                };
                assert_eq!(
                    panel.lit_in(inner),
                    (columns * inner.size.height) as usize,
                    "{level} % on {metrics:?}"
                );
            }
        }
        assert_eq!(battery_fill(0, 12), 0);
        assert_eq!(battery_fill(50, 12), 6);
        assert_eq!(battery_fill(100, 12), 12);
        assert_eq!(battery_fill(200, 12), 12);
    }

    #[test]
    fn segments_center_each_bar_count_on_the_level_it_depicts() {
        assert_eq!(battery_segments(0), 0);
        assert_eq!(battery_segments(14), 0);
        assert_eq!(battery_segments(15), 1);
        assert_eq!(battery_segments(36), 1);
        assert_eq!(battery_segments(37), 2);
        assert_eq!(battery_segments(62), 2);
        assert_eq!(battery_segments(63), 3);
        assert_eq!(battery_segments(84), 3);
        assert_eq!(battery_segments(85), 4);
        assert_eq!(battery_segments(100), 4);
        // Clamped rather than wrapped, so a bad sample cannot overdraw.
        assert_eq!(battery_segments(200), 4);
        // Just over half draws half a body, not three quarters of one.
        assert_eq!(battery_segments(55), 2);
        // Never falls as the level rises, and never overdraws.
        let mut previous = 0;
        for level in 0..=255u8 {
            let bars = battery_segments(level);
            assert!(bars >= previous, "{level} % lost a bar");
            assert!(bars <= BATTERY_SEGMENTS, "{level} % overdrew");
            previous = bars;
        }
    }

    /// The requirement that started this: a battery reading on every
    /// frame the user can be looking at, on every board—and drawn only
    /// inside the zone the bar sets aside for it.
    #[test]
    fn every_frame_kind_carries_the_battery_indicator_inside_its_zone() {
        for layout in layouts() {
            let zone = layout.battery_zone();
            let status = battery_test_status();
            let unknown = StatusModel {
                battery: BatteryIndicator::UNKNOWN,
                ..status
            };
            for model in every_frame_kind() {
                let with = frame(&layout, &model, &status);
                let without = frame(&layout, &model, &unknown);
                // Below the bar, Home's battery line may change with it;
                // the indicator is the part that must stay in its zone.
                let bar = bar_area(&layout);
                let changed: heapless::Vec<Point, 1024> = with
                    .diff(&without)
                    .filter(|p| bar.contains(*p))
                    .take(1024)
                    .collect();
                assert!(!changed.is_empty(), "{:?} lost the battery", model.page());
                for point in changed {
                    assert!(
                        zone.contains(point),
                        "battery ink at {point:?} outside {zone:?} on {:?}",
                        model.page()
                    );
                }
            }
            let mut message = TestPanel::new(layout.size);
            render_message(&mut message, &layout, &status, "Clearing", "bonds + PIN...");
            assert!(message.lit_in(zone) > 0, "message frame lost the battery");
        }
    }

    #[test]
    fn fill_grows_with_the_level_and_an_unknown_level_draws_nothing() {
        for layout in layouts() {
            let zone = layout.battery_zone();
            let model = UiModel::new(MenuItems::all());
            let mut previous = 0;
            for level in [0, 30, 60, 100] {
                let status = StatusModel {
                    battery: BatteryIndicator {
                        level_percent: Some(level),
                        charge: Some(ChargeClass::Discharging),
                    },
                    ..battery_test_status()
                };
                let lit = frame(&layout, &model, &status).lit_in(zone);
                assert!(lit >= previous, "{level} % drew less than a lower level");
                previous = lit;
            }
            for charge in [None, Some(ChargeClass::Discharging)] {
                let status = StatusModel {
                    battery: BatteryIndicator {
                        level_percent: None,
                        charge,
                    },
                    ..battery_test_status()
                };
                assert_eq!(frame(&layout, &model, &status).lit_in(zone), 0);
            }
        }
    }

    #[test]
    fn charging_adds_a_bolt_without_moving_the_body() {
        for layout in layouts() {
            let zone = layout.battery_zone();
            let bolt = Rectangle::new(
                zone.top_left,
                Size::new(layout.battery.bolt_width, zone.size.height),
            );
            let model = UiModel::new(MenuItems::all());
            let mut status = battery_test_status();
            let plain = frame(&layout, &model, &status);
            status.battery.charge = Some(ChargeClass::Charging);
            let charging = frame(&layout, &model, &status);
            assert!(charging.lit_in(bolt) > 0, "no bolt");
            assert_eq!(plain.lit_in(bolt), 0);
            for point in charging.diff(&plain) {
                assert!(bolt.contains(point), "the body moved at {point:?}");
            }
            // A charger that reports nothing is not a charger reporting
            // discharge, and neither draws a bolt.
            status.battery.charge = None;
            assert_eq!(frame(&layout, &model, &status).pixels, plain.pixels);
        }
    }

    #[test]
    fn charging_without_a_level_replaces_the_body_with_a_bolt() {
        for layout in layouts() {
            let zone = layout.battery_zone();
            let solo = layout.battery.solo_bolt.width;
            let bolt = Rectangle::new(
                zone.top_left + Point::new((zone.size.width - solo) as i32, 0),
                Size::new(solo, zone.size.height),
            );
            let status = StatusModel {
                battery: BatteryIndicator {
                    level_percent: None,
                    charge: Some(ChargeClass::Charging),
                },
                ..battery_test_status()
            };
            let panel = frame(&layout, &UiModel::new(MenuItems::all()), &status);
            assert!(panel.lit_in(bolt) > 0);
            assert_eq!(panel.lit_in(zone), panel.lit_in(bolt), "a body was drawn");
        }
    }

    // ─── Status bar ──────────────────────────────────────────────────────

    #[test]
    fn status_icons_pack_against_visible_battery_parts() {
        for layout in layouts() {
            let metrics = layout.battery;
            let scale = (metrics.body.height / 8).max(1);
            let edge = layout.size.width as i32 - metrics.margin as i32;
            for (level, charge, width) in [
                (None, None, 0),
                (None, Some(ChargeClass::Discharging), 0),
                (None, Some(ChargeClass::Charging), metrics.solo_bolt.width),
                (Some(0), None, metrics.body.width + metrics.nub.width),
                (Some(75), Some(ChargeClass::Charging), metrics.zone_width()),
            ] {
                let battery = BatteryIndicator {
                    level_percent: level,
                    charge,
                };
                let mut panel = TestPanel::new(layout.size);
                let left = draw_status_widgets(
                    &mut panel,
                    &layout,
                    [
                        StatusWidget::Battery(battery),
                        StatusWidget::Wifi(WifiState::Off),
                        StatusWidget::Wifi(WifiState::Connected),
                    ],
                );
                let gap = if width == 0 { 0 } else { metrics.spacing };
                let wifi_left = edge - (width + gap + 11 * scale) as i32;
                assert_eq!(left, wifi_left - metrics.spacing as i32);
                let mut expected = TestPanel::new(layout.size);
                draw_battery_icon(
                    &mut expected,
                    layout.battery_zone().top_left,
                    &metrics,
                    &battery,
                );
                {
                    let mut c = Canvas::new(&mut expected, layout.size);
                    let top = (layout.bar_height() - (8 * scale) as i32) / 2;
                    draw_wifi_icon(
                        &mut c,
                        Point::new(wifi_left, top),
                        scale,
                        WifiState::Connected,
                        BinaryColor::On,
                    );
                }
                assert_eq!(panel.pixels, expected.pixels);
            }
            let mut empty = TestPanel::new(layout.size);
            assert_eq!(
                draw_status_widgets(
                    &mut empty,
                    &layout,
                    [
                        StatusWidget::Battery(BatteryIndicator::UNKNOWN),
                        StatusWidget::Wifi(WifiState::Off),
                    ]
                ),
                edge
            );
            assert_eq!(empty.lit_in(Rectangle::new(Point::zero(), layout.size)), 0);
            // A crowd of widgets gives up the ones that do not fit.
            let mut crowd = TestPanel::new(layout.size);
            let left = draw_status_widgets(
                &mut crowd,
                &layout,
                core::iter::repeat_n(StatusWidget::Wifi(WifiState::Connected), 40),
            );
            assert!(left >= -(metrics.spacing as i32));
        }
    }

    #[test]
    fn wifi_widgets_preserve_the_battery() {
        for layout in layouts() {
            let mut status = demo_status();
            status.device_name = "An extremely long name that fills the bar";
            status.battery.charge = Some(ChargeClass::Charging);
            let ui = UiModel::new(MenuItems::all());
            let plain = frame(&layout, &ui, &status);
            let mut fans = heapless::Vec::<_, 4>::new();
            for state in [
                WifiState::Off,
                WifiState::Disconnected,
                WifiState::Connecting,
                WifiState::Connected,
            ] {
                status.wifi = Some(WifiMenu {
                    enabled: state != WifiState::Off,
                    state,
                    ..Default::default()
                });
                let panel = frame(&layout, &ui, &status);
                for point in layout.battery_zone().points() {
                    assert_eq!(
                        panel.lit(point.x as u32, point.y as u32),
                        plain.lit(point.x as u32, point.y as u32)
                    );
                }
                if state == WifiState::Off {
                    assert_eq!(panel.pixels, plain.pixels);
                }
                fans.push(panel.pixels).unwrap();
            }
            assert_ne!(fans[1], fans[2]);
            assert_ne!(fans[2], fans[3]);
        }
    }

    #[test]
    fn bluetooth_shows_connection_and_pairing_without_moving_the_bar() {
        for layout in layouts() {
            let mut status = demo_status();
            status.battery = BatteryIndicator::UNKNOWN;
            let normal = bar_only(&layout, &status);
            status.link = LinkState::Connected;
            let connected = bar_only(&layout, &status);
            assert_ne!(normal.pixels, connected.pixels);
            status.link = LinkState::Attached;
            assert_eq!(bar_only(&layout, &status).pixels, connected.pixels);
            status.pairing = PairingState::Open { pin: None };
            let pairing = bar_only(&layout, &status);
            assert_ne!(pairing.pixels, connected.pixels);
            status.pairing_highlight = false;
            assert_eq!(bar_only(&layout, &status).pixels, connected.pixels);
            // The pairing phases change only the icon, never the title.
            let edge = layout.size.width as i32 - layout.battery.margin as i32;
            let icon = 9 * (layout.battery.body.height / 8).max(1) as i32;
            for point in pairing.diff(&connected) {
                assert!(point.x >= edge - icon, "pairing moved {point:?}");
            }
        }
    }

    #[test]
    fn companion_and_gnss_glyphs_sit_left_of_bluetooth() {
        for layout in layouts() {
            let mut status = demo_status();
            status.device_name = "";
            let edge = layout.size.width as i32 - layout.battery.margin as i32;
            let scale = (layout.battery.body.height / 8).max(1);
            let bluetooth_left = edge
                - (layout.battery.occupied_width(status.battery)
                    + layout.battery.spacing
                    + 9 * scale) as i32;
            let alone = bar_only(&layout, &status);

            status.hosted = true;
            let hosted = bar_only(&layout, &status);
            assert_ne!(alone.pixels, hosted.pixels);
            assert!(hosted.diff(&alone).all(|p| p.x < bluetooth_left));
            status.hosted = false;

            // A fix reading means nothing while the receiver is off.
            status.gnss_fix = true;
            assert_eq!(bar_only(&layout, &status).pixels, alone.pixels);
            for enabled in [None, Some(false)] {
                status.settings.gnss = enabled;
                assert!(gnss_widget(&status).is_none());
            }
            status.settings.gnss = Some(true);
            status.gnss_fix = false;
            let searching = bar_only(&layout, &status);
            status.gnss_fix = true;
            let fixed = bar_only(&layout, &status);
            assert_ne!(alone.pixels, searching.pixels);
            assert_ne!(searching.pixels, fixed.pixels);
            assert!(fixed.diff(&alone).all(|p| p.x < bluetooth_left));
        }
    }

    #[test]
    fn pairing_animation_stops_when_the_icon_is_absent() {
        let mut status = demo_status();
        let mut model = UiModel::new(MenuItems::all());
        assert_eq!(pairing_animation_delay_ms(&model, &status, 0), None);
        status.pairing = PairingState::Open { pin: None };
        for (now, expected) in [(0, 500), (499, 1), (500, 500), (1234, 266)] {
            assert_eq!(
                pairing_animation_delay_ms(&model, &status, now),
                Some(expected)
            );
        }
        for link in [LinkState::Disabled, LinkState::OffWired] {
            status.link = link;
            assert!(bluetooth_widget(&status).is_none());
            assert_eq!(pairing_animation_delay_ms(&model, &status, 0), None);
        }
        status.link = LinkState::Advertising;
        for enabled in [None, Some(false)] {
            status.settings.bluetooth = enabled;
            assert!(bluetooth_widget(&status).is_none());
            assert_eq!(pairing_animation_delay_ms(&model, &status, 0), None);
        }
        status.settings.bluetooth = Some(true);
        status.pairing = PairingState::LockedOut;
        assert_eq!(pairing_animation_delay_ms(&model, &status, 0), None);
        status.pairing = PairingState::Open { pin: None };
        navigate_to(&mut model, MenuItem::About);
        model.apply(UiInput::Select);
        assert_eq!(pairing_animation_delay_ms(&model, &status, 0), None);
    }

    // ─── Bounds ──────────────────────────────────────────────────────────

    /// TestPanel rejects every pixel off the panel, so rendering is the
    /// assertion.
    #[test]
    fn no_frame_draws_outside_the_panel() {
        let names = [
            "umsh-tracker",
            "An extremely long device name that runs on and on",
            "\u{1f44d}\u{1f3fd} caf\u{e9} \u{1f600}\u{1f600}\u{1f600}\u{1f600}",
        ];
        let positions = [
            None,
            Some(PositionModel {
                fix: PositionFix::None,
                sats_in_view: Some(200),
                ..FIX
            }),
            Some(FIX),
            Some(PositionModel {
                lat_e6: i32::MIN,
                lon_e6: i32::MAX,
                altitude_m: Some(i32::MIN),
                accuracy_dm: Some(u16::MAX),
                sats_used: u8::MAX,
                ..FIX
            }),
        ];
        for layout in layouts() {
            for item in MenuItem::ALL {
                for pairing in [
                    PairingState::Closed,
                    PairingState::LockedOut,
                    PairingState::Open { pin: None },
                    PairingState::Open { pin: Some(999_999) },
                ] {
                    for link in [
                        LinkState::Attached,
                        LinkState::Connected,
                        LinkState::Advertising,
                        LinkState::OffWired,
                        LinkState::Disabled,
                    ] {
                        let mut model = UiModel::new(MenuItems::all());
                        navigate_to(&mut model, item);
                        let status = StatusModel {
                            pairing,
                            link,
                            hosted: true,
                            queued: Some(u16::MAX),
                            ..demo_status()
                        };
                        render_frame(&mut TestPanel::new(layout.size), &layout, &model, &status);
                        model.apply(UiInput::Select);
                        render_frame(&mut TestPanel::new(layout.size), &layout, &model, &status);
                    }
                }
            }
            for name in names {
                for position in positions {
                    for gnss in [Some(true), Some(false), None] {
                        let mut status = demo_status();
                        status.device_name = name;
                        status.position = position;
                        status.settings.gnss = gnss;
                        status.clock = Some(ClockModel {
                            hour: 12,
                            minute: 59,
                            hour24: false,
                        });
                        status.stats = StatsModel {
                            tx_frames: u32::MAX,
                            rx_frames: u32::MAX,
                            rx_accepted: 0,
                            forwarded: u32::MAX,
                            repeaters_heard: u8::MAX,
                            tx_power_dbm: Some(i8::MIN),
                            duty_permille: u16::MAX,
                        };
                        for model in every_frame_kind() {
                            render_frame(
                                &mut TestPanel::new(layout.size),
                                &layout,
                                &model,
                                &status,
                            );
                        }
                        let mut model = UiModel::new(MenuItems::all());
                        walk_to(&mut model, MenuItem::Position);
                        render_frame(&mut TestPanel::new(layout.size), &layout, &model, &status);
                        render_message(
                            &mut TestPanel::new(layout.size),
                            &layout,
                            &status,
                            name,
                            name,
                        );
                    }
                }
            }
            for notice in [
                UiNotice::NetworkUnavailable,
                UiNotice::CheckInRequested,
                UiNotice::PairingStarted,
                UiNotice::PairingUnavailable,
                UiNotice::BondsCleared,
                UiNotice::ClearFailed,
                UiNotice::ToggleUnavailable,
            ] {
                let mut model = UiModel::new(MenuItems::all());
                model.set_notice(notice);
                render_frame(
                    &mut TestPanel::new(layout.size),
                    &layout,
                    &model,
                    &demo_status(),
                );
            }
        }
    }

    #[test]
    fn saved_network_picker_fits_with_full_and_empty_profile_lists() {
        let wifi = WifiMenu {
            network: NetworkName::new(b"Home"),
            networks: [
                NetworkName::new(b"Home"),
                NetworkName::new(b"Phone hotspot"),
                NetworkName::new(b"A very long saved network name"),
                NetworkName::new(&[0xff; 32]),
            ],
            ..Default::default()
        };
        for layout in layouts() {
            let mut ui = UiModel::new(MenuItems::all());
            navigate_to(&mut ui, MenuItem::WifiNetworks);
            ui.apply_with_wifi(UiInput::Select, &wifi);
            let mut status = demo_status();
            status.wifi = Some(wifi);
            for step in 0..5 {
                let panel = frame(&layout, &ui, &status);
                // The picker's own Back is its title bar, as on any list.
                let inverted = panel.fill(bar_area(&layout)) > 50;
                assert_eq!(inverted, step % 5 == 0, "step {step}");
                ui.apply_with_wifi(UiInput::Forward, &wifi);
            }
            let empty = WifiMenu::default();
            status.wifi = Some(empty);
            ui.refresh_wifi(&empty);
            let panel = frame(&layout, &ui, &status);
            assert!(panel.fill(bar_area(&layout)) > 50, "Back is the way out");
            assert!(panel.lit_in(layout.row_rect(0)) > 0, "says it is empty");
        }
    }

    // ─── Lists ───────────────────────────────────────────────────────────

    /// List rows whose band is mostly lit: where the cursor is.
    fn cursor_rows(layout: &Layout, panel: &TestPanel) -> heapless::Vec<usize, 16> {
        (0..=layout.list_rows())
            .filter(|&row| panel.fill(layout.row_rect(row)) > 50)
            .collect()
    }

    #[test]
    fn a_solid_bar_marks_the_cursor_and_only_the_cursor() {
        for layout in layouts() {
            for item in MenuItem::ALL {
                let mut model = UiModel::new(MenuItems::all());
                navigate_to(&mut model, item);
                let panel = frame(&layout, &model, &demo_status());
                let rows = cursor_rows(&layout, &panel);
                let bar = panel.fill(bar_area(&layout)) > 50;
                if item.reads_in_place() {
                    // A card has no cursor for a bar to be on.
                    assert!(rows.is_empty(), "{item:?} card drew a cursor");
                    assert!(!bar, "{item:?} card inverted its bar");
                } else if item.is_back() {
                    assert!(rows.is_empty(), "{item:?} also drew a row cursor");
                    assert!(bar, "{item:?} did not invert the title bar");
                } else {
                    assert_eq!(rows.len(), 1, "{item:?} on {:?}", layout.size);
                    assert!(!bar, "{item:?} inverted the title bar");
                }
                // A reading page has nothing to select either.
                if matches!(item.kind(), EntryKind::Reading(_)) && !item.reads_in_place() {
                    model.apply(UiInput::Select);
                    let panel = frame(&layout, &model, &demo_status());
                    if item != MenuItem::About {
                        assert!(cursor_rows(&layout, &panel).is_empty(), "{item:?} page");
                        assert!(panel.fill(bar_area(&layout)) <= 50);
                    }
                }
            }
        }
    }

    /// Every entry of a level gets a row, in order, and no row is drawn
    /// for its Back, which is the bar.
    #[test]
    fn a_level_draws_a_row_per_entry_besides_back() {
        for layout in layouts() {
            let items = MenuItems::all();
            for level in [Level::Settings, Level::Bluetooth, Level::Gnss, Level::Radio] {
                let mut model = UiModel::new(items);
                navigate_to(&mut model, level.back().unwrap());
                let panel = frame(&layout, &model, &demo_status());
                let count = items.entries(level).filter(|i| !i.is_back()).count();
                for row in 0..layout.list_rows() {
                    let drawn = panel.lit_in(layout.row_rect(row)) > 0;
                    assert_eq!(
                        drawn,
                        row < count,
                        "{level:?} row {row} on {:?}",
                        layout.size
                    );
                }
            }
        }
    }

    /// The right-hand column of `item`'s row on a frame with the cursor
    /// elsewhere.
    fn affordance_pixels(layout: &Layout, item: MenuItem, status: &StatusModel<'_>) -> TestPanel {
        let mut model = UiModel::new(MenuItems::all());
        navigate_to(&mut model, item);
        // Put the cursor on Back so the row is drawn plain.
        walk_to(&mut model, item.level().back().unwrap());
        let panel = frame(layout, &model, status);
        let row = MenuItems::all()
            .entries(item.level())
            .filter(|i| !i.is_back())
            .position(|i| i == item)
            .unwrap();
        let band = layout.row_rect(row);
        let column = Rectangle::new(
            Point::new(band.size.width as i32 - 40, band.top_left.y),
            Size::new(40, band.size.height),
        );
        let mut out = TestPanel::new(layout.size);
        for point in column.points() {
            if panel.lit(point.x as u32, point.y as u32) {
                out.draw_iter(core::iter::once(Pixel(point, BinaryColor::On)))
                    .unwrap();
            }
        }
        out
    }

    #[test]
    fn a_switch_shows_on_off_and_nothing_when_unknown() {
        for layout in layouts() {
            let mut status = demo_status();
            let mut seen = heapless::Vec::<_, 2>::new();
            for value in [Some(true), Some(false)] {
                status.settings.radio = value;
                let column = affordance_pixels(&layout, MenuItem::RadioToggle, &status);
                assert!(column.lit_in(Rectangle::new(Point::zero(), layout.size)) > 0);
                seen.push(column.pixels).unwrap();
            }
            assert_ne!(seen[0], seen[1], "on and off look alike");
            status.settings.radio = None;
            let column = affordance_pixels(&layout, MenuItem::RadioToggle, &status);
            assert_eq!(
                column.lit_in(Rectangle::new(Point::zero(), layout.size)),
                0,
                "an unknown switch drew a guess"
            );
        }
    }

    #[test]
    fn the_forwarding_chip_says_its_word() {
        assert_eq!(forwarding_word(Forwarding::Off, true), "OFF");
        assert_eq!(forwarding_word(Forwarding::Adaptive, true), "ADAPT");
        assert_eq!(forwarding_word(Forwarding::Adaptive, false), "ADAPTIVE");
        assert_eq!(forwarding_word(Forwarding::On, false), "ON");
        for layout in layouts() {
            let mut status = demo_status();
            let mut chips = heapless::Vec::<_, 3>::new();
            for value in [Forwarding::Off, Forwarding::Adaptive, Forwarding::On] {
                status.settings.forwarding = Some(value);
                let column = affordance_pixels(&layout, MenuItem::Forwarding, &status);
                let lit = column.lit_in(Rectangle::new(Point::zero(), layout.size));
                assert!(lit > 0);
                chips.push(column.pixels).unwrap();
                // The word is knocked out of the filled chip, so the chip
                // is a solid shape with holes rather than a solid block.
                let word = measure(
                    &layout.style.small,
                    forwarding_word(value, layout.style.compact),
                );
                assert!(word > 0);
            }
            assert_ne!(chips[0], chips[1]);
            assert_ne!(chips[1], chips[2]);
            status.settings.forwarding = None;
            let column = affordance_pixels(&layout, MenuItem::Forwarding, &status);
            assert_eq!(column.lit_in(Rectangle::new(Point::zero(), layout.size)), 0);
        }
    }

    #[test]
    fn select_finds_another_screen_only_behind_a_chevron() {
        let status = demo_status();
        let layout = Layout::OLED_128X64;
        for (item, expected) in [
            (MenuItem::Bluetooth, Affordance::Opens),
            (MenuItem::Stats, Affordance::Opens),
            (MenuItem::WifiNetworks, Affordance::Opens),
            (MenuItem::ClearBonds, Affordance::OpensCount(1)),
            (MenuItem::StartPairing, Affordance::None),
            (MenuItem::RadioToggle, Affordance::Switch(true)),
            (MenuItem::GnssToggle, Affordance::Switch(false)),
            (MenuItem::MotionWake, Affordance::None),
            (MenuItem::Forwarding, Affordance::Chip("ON")),
        ] {
            assert!(affordance(&layout, item, &status) == expected, "{item:?}");
        }
    }

    /// A list longer than the panel: the Settings level with every
    /// entry, on panels cut down to four rows.
    #[test]
    fn overflow_never_leaves_the_highlight_half_drawn() {
        let short = [
            Layout::OLED_128X64,
            Layout {
                size: Size::new(200, 22 + 4 * 22 + 10),
                ..Layout::EPD_200X200
            },
        ];
        for layout in short {
            assert_eq!(layout.list_rows(), 4);
            let mut model = UiModel::new(MenuItems::all());
            navigate_to(&mut model, MenuItem::SettingsBack);
            for _ in 0..8 {
                model.apply(UiInput::Forward);
                let panel = frame(&layout, &model, &demo_status());
                if model.page() == Page::Menu(MenuItem::SettingsBack) {
                    continue;
                }
                let rows = cursor_rows(&layout, &panel);
                assert_eq!(rows.len(), 1, "{:?}", model.page());
                assert!(rows[0] < layout.list_rows(), "cursor on the partial row");
                let band = layout.row_rect(rows[0]);
                assert!(band.bottom_right().unwrap().y < layout.size.height as i32);
            }
        }
    }

    #[test]
    fn each_overflow_style_marks_the_list_its_own_way() {
        let clip = Layout::OLED_128X64;
        let bar = Layout {
            size: Size::new(200, 22 + 4 * 22 + 10),
            ..Layout::EPD_200X200
        };
        let mut model = UiModel::new(MenuItems::all());
        navigate_to(&mut model, MenuItem::Bluetooth);
        for layout in [clip, bar] {
            let panel = frame(&layout, &model, &demo_status());
            let (w, h) = (layout.size.width, layout.size.height as i32);
            let below = layout.row_top(layout.list_rows());
            let partial = Rectangle::new(Point::new(0, below), Size::new(w, (h - below) as u32));
            // The bar's thumb covers the second column from the edge; the
            // row chevrons stop short of it on both panels. Row 0 has the
            // cursor, whose bar spans the OLED's whole width.
            let track = Rectangle::new(
                Point::new(w as i32 - 2, layout.row_top(1)),
                Size::new(1, (below - layout.row_top(1)) as u32),
            );
            match layout.overflow {
                Overflow::ClipRow => {
                    assert!(panel.lit_in(partial) > 0, "no clipped row");
                    assert_eq!(panel.lit_in(track), 0, "a clipped list drew a bar");
                }
                Overflow::ScrollBar => {
                    assert_eq!(
                        panel.lit_in(partial),
                        0,
                        "a scrolled list drew a partial row"
                    );
                    assert!(panel.lit_in(track) > 0, "no scroll bar");
                }
            }
        }
        // A list that fits says nothing about continuing.
        let mut model = UiModel::new(MenuItems::all());
        navigate_to(&mut model, MenuItem::RadioToggle);
        for layout in [clip, bar] {
            let panel = frame(&layout, &model, &demo_status());
            let w = layout.size.width as i32;
            let track = Rectangle::new(Point::new(w - 2, layout.row_top(1)), Size::new(1, 30));
            assert_eq!(panel.lit_in(track), 0);
        }
    }

    // ─── Cards ───────────────────────────────────────────────────────────

    /// The part of Home above its divider, where the clock goes.
    fn clock_area(layout: &Layout) -> Rectangle {
        let top = layout.bar_height() + 1;
        let divider = if layout.style.compact { 42 } else { 82 };
        Rectangle::new(
            Point::new(0, top),
            Size::new(layout.size.width, (divider - top) as u32),
        )
    }

    #[test]
    fn an_unknown_time_draws_no_clock_at_all() {
        for layout in layouts() {
            let status = StatusModel {
                identity: None,
                clock: None,
                ..demo_status()
            };
            let panel = frame(&layout, &UiModel::new(MenuItems::all()), &status);
            assert_eq!(
                panel.lit_in(clock_area(&layout)),
                0,
                "something stood in for an unknown time on {:?}",
                layout.size
            );
        }
    }

    #[test]
    fn a_known_time_draws_its_digits() {
        for layout in layouts() {
            let model = UiModel::new(MenuItems::all());
            let at = |hour, minute, hour24| {
                let status = StatusModel {
                    identity: None,
                    clock: Some(ClockModel {
                        hour,
                        minute,
                        hour24,
                    }),
                    ..demo_status()
                };
                frame(&layout, &model, &status)
            };
            let late = at(23, 5, true);
            assert!(late.lit_in(clock_area(&layout)) > 0);
            assert_ne!(late.pixels, at(0, 0, true).pixels);
            // A 12-hour clock says which half of the day it means.
            assert_ne!(at(11, 5, false).pixels, at(23, 5, false).pixels);
            assert_ne!(at(23, 5, false).pixels, late.pixels);

            let mut digits: String<8> = String::new();
            assert_eq!(
                ClockModel {
                    hour: 0,
                    minute: 5,
                    hour24: false
                }
                .write(&mut digits),
                Some("AM")
            );
            assert_eq!(digits, "12:05");
            digits.clear();
            ClockModel {
                hour: 7,
                minute: 9,
                hour24: true,
            }
            .write(&mut digits);
            assert_eq!(digits, "07:09");
        }
    }

    /// The address already begins with the hint; showing both reads as two
    /// things to compare.
    #[test]
    fn identity_shows_the_address_and_never_the_hint() {
        for layout in layouts() {
            let mut model = UiModel::new(MenuItems::all());
            walk_to(&mut model, MenuItem::Identity);
            let status = demo_status();
            let panel = frame(&layout, &model, &status);
            let other_hint = StatusModel {
                identity: Some(IdentityModel {
                    hint: "ZZZ*",
                    ..status.identity.unwrap()
                }),
                ..status
            };
            assert_eq!(panel.pixels, frame(&layout, &model, &other_hint).pixels);
            let below = Rectangle::new(
                Point::new(0, layout.bar_height() + 1),
                Size::new(layout.size.width, 40),
            );
            assert!(panel.lit_in(below) > 0, "no address");
            let none = StatusModel {
                identity: None,
                ..status
            };
            let blank = frame(&layout, &model, &none);
            assert_eq!(blank.lit_in(below), 0, "an absent identity drew something");
        }
    }

    #[test]
    fn position_reports_off_searching_and_a_fix_differently() {
        for layout in layouts() {
            let mut model = UiModel::new(MenuItems::all());
            walk_to(&mut model, MenuItem::Position);
            let mut status = demo_status();
            status.settings.gnss = Some(false);
            status.position = Some(FIX);
            let off = frame(&layout, &model, &status);
            status.settings.gnss = Some(true);
            status.position = None;
            let waiting = frame(&layout, &model, &status);
            status.position = Some(PositionModel {
                fix: PositionFix::None,
                ..FIX
            });
            let searching = frame(&layout, &model, &status);
            status.position = Some(FIX);
            let fixed = frame(&layout, &model, &status);
            status.position = Some(PositionModel {
                lat_e6: -FIX.lat_e6,
                ..FIX
            });
            let south = frame(&layout, &model, &status);
            assert_ne!(off.pixels, waiting.pixels);
            assert_ne!(waiting.pixels, searching.pixels, "satellites in view");
            assert_ne!(searching.pixels, fixed.pixels);
            assert_ne!(fixed.pixels, south.pixels);
        }
        let mut line: String<24> = String::new();
        for (e6, expected) in [
            (46_852_300, "46.85230\u{b0}N"),
            (-121_760_314, "121.76031\u{b0}S"),
            (-121_760_315, "121.76032\u{b0}S"),
            (0, "0.00000\u{b0}N"),
            (i32::MIN, "2147.48365\u{b0}S"),
        ] {
            line.clear();
            write_coordinate(&mut line, e6, 'N', 'S');
            assert_eq!(line, expected);
        }
    }

    /// The e-paper's summary rows are bold and fitted; the words chosen
    /// for them must fit whole on the narrowest panel that shows them.
    #[test]
    fn home_rows_fit_without_being_cut() {
        let layout = Layout::EPD_200X200;
        let font = &layout.style.bold;
        let room = layout.size.width as i32 - 32;
        let mut line: String<40> = String::new();
        for heard in [0, 1, 9, 255] {
            line.clear();
            write_repeaters(&mut line, heard);
            assert!(measure(font, &line) <= room, "{line}");
        }
        for link in [
            LinkState::Attached,
            LinkState::Connected,
            LinkState::OffWired,
        ] {
            let text = link_label(link).unwrap();
            assert!(measure(font, text) <= room, "{text}");
        }
        line.clear();
        let status = StatusModel {
            battery: BatteryIndicator {
                level_percent: Some(100),
                charge: Some(ChargeClass::Charging),
            },
            battery_mv: Some(4_200),
            ..demo_status()
        };
        assert!(write_battery(&mut line, &status));
        assert_eq!(line, "Battery 100% \u{b7} 4.20 V");
        assert!(measure(font, &line) <= room, "{line}");
        for text in ["65535 queued", "Fix \u{b7} 255 sats", "Pairing locked"] {
            assert!(measure(font, text) <= room, "{text}");
        }
    }

    #[test]
    fn a_notice_is_a_bar_over_the_foot_of_home() {
        for layout in layouts() {
            let mut model = UiModel::new(MenuItems::all());
            let plain = frame(&layout, &model, &demo_status());
            model.set_notice(UiNotice::CheckInRequested);
            let noticed = frame(&layout, &model, &demo_status());
            let foot = Rectangle::new(
                Point::new(0, layout.size.height as i32 - 12),
                Size::new(layout.size.width, 8),
            );
            assert!(noticed.fill(foot) > 50, "no notice bar");
            // The card it lands on stays readable above it.
            assert!(noticed.diff(&plain).all(|p| p.y >= foot.top_left.y - 40));
            assert_eq!(notice_label(UiNotice::ClearFailed), ("Clear failed", false));
            assert_eq!(
                notice_label(UiNotice::CheckInRequested),
                ("Check-in sent", true)
            );
        }
    }

    #[test]
    fn the_settings_card_is_a_doorway_with_a_verb() {
        for layout in layouts() {
            let mut model = UiModel::new(MenuItems::all());
            walk_to(&mut model, MenuItem::Settings);
            let settings = frame(&layout, &model, &demo_status());
            walk_to(&mut model, MenuItem::Identity);
            let identity = frame(&layout, &model, &demo_status());
            // Only Home and Settings name a Select action in the footer.
            let verb = Rectangle::new(
                Point::new(layout.size.width as i32 - 30, layout.size.height as i32 - 8),
                Size::new(30, 8),
            );
            assert!(settings.lit_in(verb) > 0);
            assert_eq!(identity.lit_in(verb), 0);
        }
    }

    #[test]
    fn the_page_dots_count_the_cards_the_board_has() {
        let layout = Layout::OLED_128X64;
        let dots = Rectangle::new(Point::new(0, 60), Size::new(40, 2));
        let with = frame(&layout, &UiModel::new(MenuItems::all()), &demo_status());
        let without = frame(
            &layout,
            &UiModel::new(MenuItems::all().without(MenuItem::Position)),
            &demo_status(),
        );
        // A dash of five and three dots of two, then a dash and two dots.
        assert_eq!(with.lit_in(dots), (5 + 3 * 2) * 2);
        assert_eq!(without.lit_in(dots), (5 + 2 * 2) * 2);
    }

    // ─── Pages ───────────────────────────────────────────────────────────

    #[test]
    fn the_confirmation_names_the_bonds_and_fills_the_chosen_button() {
        for layout in layouts() {
            let mut model = UiModel::new(MenuItems::all());
            navigate_to(&mut model, MenuItem::ClearBonds);
            model.apply(UiInput::Select);
            let mut frames = heapless::Vec::<_, 3>::new();
            for bonds in [0, 1, 3] {
                let status = StatusModel {
                    bonds,
                    ..demo_status()
                };
                frames.push(frame(&layout, &model, &status).pixels).unwrap();
            }
            assert_ne!(frames[0], frames[1]);
            assert_ne!(frames[1], frames[2]);

            let (w, compact) = (layout.size.width as i32, layout.style.compact);
            let (y, bw, bh) = if compact { (32, 58, 14) } else { (118, 82, 30) };
            let cancel = Rectangle::new(
                Point::new(w / 2 - if compact { 61 } else { 88 }, y),
                Size::new(bw, bh),
            );
            let clear = Rectangle::new(
                Point::new(w / 2 + if compact { 3 } else { 6 }, y),
                Size::new(bw, bh),
            );
            let panel = frame(&layout, &model, &demo_status());
            assert!(panel.fill(cancel) > 50 && panel.fill(clear) < 50);
            model.apply(UiInput::Forward);
            let panel = frame(&layout, &model, &demo_status());
            assert!(panel.fill(clear) > 50 && panel.fill(cancel) < 50);
        }
    }

    #[test]
    fn battery_details_show_raw_values_signs_flags_and_unknown_without_guessing() {
        let mut status = demo_status();
        status.battery_details = Some(BatteryDiagnostics {
            current_ma: -237,
            remaining_mah: 900,
            full_mah: 1500,
            design_mah: 1500,
            charging_mv: 4200,
            status: 0x0208,
            operation: 0x0060,
            usb: false,
        });
        let mut line = String::<LINE>::new();
        for (item, row, expected) in [
            (MenuItem::BatteryCharge, 2, "Current: -237 mA"),
            (MenuItem::BatteryCapacity, 0, "Remaining: 900 mAh"),
            (MenuItem::BatteryCapacity, 1, "Full: 1500 mAh"),
            (MenuItem::BatteryCapacity, 2, "Design: 1500 mAh"),
            (MenuItem::BatteryCapacity, 3, "Initialized: yes"),
            (MenuItem::BatteryGauge, 0, "Charge request: 4200 mV"),
            (MenuItem::BatteryGauge, 1, "Gauge full: yes"),
            (MenuItem::BatteryGauge, 2, "Battery present: yes"),
            (MenuItem::BatteryGauge, 3, "Smoothing: yes"),
            (MenuItem::BatteryGauge, 4, "Status: 0x0208"),
            (MenuItem::BatteryGauge, 5, "Operation: 0x0060"),
        ] {
            battery_detail_line(&mut line, item, &status, row);
            assert_eq!(line.as_str(), expected);
        }
        let gauge = status.battery_details.as_mut().unwrap();
        gauge.charging_mv = u16::MAX;
        gauge.current_ma = 100;
        battery_detail_line(&mut line, MenuItem::BatteryGauge, &status, 0);
        assert_eq!(line.as_str(), "Charge request: maximum");
        battery_detail_line(&mut line, MenuItem::BatteryCharge, &status, 2);
        assert_eq!(line.as_str(), "Current: +100 mA");

        let layout = Layout::TFT_480X222;
        for item in [
            MenuItem::BatteryCharge,
            MenuItem::BatteryCapacity,
            MenuItem::BatteryGauge,
        ] {
            let mut model = UiModel::new(MenuItems::all());
            navigate_to(&mut model, item);
            assert_eq!(model.apply(UiInput::Select), None);
            assert_eq!(model.page(), Page::Detail(item));
            let panel = frame(&layout, &model, &status);
            assert!(panel.lit_in(layout.row_rect(3)) > 0, "a page of rows");
            model.apply(UiInput::Back);
            assert_eq!(model.page(), Page::Menu(item));
            model.apply(UiInput::Back);
            assert_eq!(model.page(), Page::Menu(MenuItem::Battery));
        }
        status.battery_details = None;
        battery_detail_line(&mut line, MenuItem::BatteryCharge, &status, 0);
        assert_eq!(line.as_str(), "Battery readings unavailable");
        battery_detail_line(&mut line, MenuItem::BatteryCharge, &status, 2);
        assert!(line.is_empty());
    }

    #[test]
    fn the_stats_page_shows_its_counters() {
        for layout in layouts() {
            let mut model = UiModel::new(MenuItems::all());
            navigate_to(&mut model, MenuItem::Stats);
            model.apply(UiInput::Select);
            let quiet = frame(&layout, &model, &demo_status());
            let mut status = demo_status();
            status.stats.tx_frames += 1;
            assert_ne!(quiet.pixels, frame(&layout, &model, &status).pixels);
            status.stats.tx_power_dbm = None;
            let unconfigured = frame(&layout, &model, &status);
            status.stats.tx_power_dbm = Some(22);
            assert_ne!(unconfigured.pixels, frame(&layout, &model, &status).pixels);
        }
    }

    // ─── Splash ──────────────────────────────────────────────────────────

    #[test]
    fn splash_and_about_are_identical_and_independent_of_status() {
        for layout in layouts() {
            let mut status = demo_status();
            let mut boot = TestPanel::new(layout.size);
            render_splash(&mut boot, &layout, status.firmware_version);
            let mut model = UiModel::new(MenuItems::all());
            navigate_to(&mut model, MenuItem::About);
            model.apply(UiInput::Select);
            assert_eq!(boot.pixels, frame(&layout, &model, &status).pixels);
            status.device_name = "different name";
            status.battery = BatteryIndicator::UNKNOWN;
            status.clock = Some(ClockModel {
                hour: 23,
                minute: 59,
                hour24: true,
            });
            status.pairing = PairingState::Open { pin: Some(123456) };
            assert_eq!(
                boot.pixels,
                frame(&layout, &model, &status).pixels,
                "About leaked ordinary status content"
            );
        }
    }

    #[test]
    fn logo_pixels_fill_the_width_with_the_expected_bit_packing() {
        for layout in layouts() {
            let logo = layout.style.logo;
            let (width, height) = (u32::from(logo.w), u32::from(logo.h));
            assert_eq!(width, layout.size.width);
            assert_eq!(logo.data.len(), (width * height / 8) as usize);
            assert_eq!(height, (283 * width + 1209 / 2) / 1209);
            let cap = cap_height(&layout.style.body);
            let block = height as i32 + layout.style.logo_gap + cap;
            let top = ((layout.size.height as i32 - block) / 2) as u32;
            let mut panel = TestPanel::new(layout.size);
            render_splash(&mut panel, &layout, "unknown");
            for y in 0..height {
                for x in 0..width {
                    let bit = (y * width + x) as usize;
                    let foreground = logo.data[bit / 8] & (0x80 >> (bit % 8)) != 0;
                    assert_eq!(panel.lit(x, top + y), foreground);
                }
            }
            for x in [0, width - 1] {
                assert!(
                    (0..height).any(|y| panel.lit(x, top + y)),
                    "logo has a horizontal margin"
                );
            }
            assert_eq!(
                panel.lit_in(Rectangle::new(Point::zero(), Size::new(width, top))),
                0
            );
        }
    }

    #[test]
    fn version_wrapping_keeps_normal_identifiers_and_marks_truncation() {
        for layout in layouts() {
            let font = &layout.style.body;
            let width = layout.size.width as i32;
            for version in [
                "fw-2026.09.02",
                "fw-2026.09.02-25-g264667336",
                "fw-2026.09.02-25-g264667336-dirty",
                "unknown",
            ] {
                let (lines, cut) = version_lines(font, version, width);
                assert!(!cut, "{version}");
                let mut joined: String<96> = String::new();
                for line in lines {
                    assert!(measure(font, line) <= width, "{line}");
                    joined.push_str(line).unwrap();
                }
                assert_eq!(joined, version);
            }
            let long = "abcdefghijklmnopqrstuvwxyz".repeat(8);
            let (lines, cut) = version_lines(font, &long, width);
            assert!(cut);
            assert!(measure(font, lines[2]) + measure(font, "...") <= width);
            assert!(lines.iter().all(|line| measure(font, line) <= width));
            assert_eq!(version_lines(font, "", width).0[0], "unknown");
        }
        // A hyphen ends a line where one falls on it.
        let font = &Style::OLED.body;
        let (lines, _) = version_lines(font, "fw-2026.09.02-25-g264667336-dirty", 128);
        assert!(lines[0].ends_with('-'), "{lines:?}");
    }

    #[test]
    fn splash_versions_fit_even_when_all_three_lines_are_needed() {
        for layout in layouts() {
            for version in [
                "fw-2026.09.02",
                "fw-2026.09.02-25-g264667336-dirty",
                "",
                "123456789012345678901234567890123456789012345678901234567890123",
                "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            ] {
                let mut panel = TestPanel::new(layout.size);
                render_splash(&mut panel, &layout, version);
                assert!(panel.lit_in(Rectangle::new(Point::zero(), layout.size)) > 0);
            }
            // Three lines stand on the panel whole: their last baseline,
            // under which no capital reaches, is on the glass.
            assert!(
                splash_height(layout.style, 3) <= layout.size.height as i32,
                "{:?}",
                layout.size
            );
        }
    }

    // ─── Text ────────────────────────────────────────────────────────────

    #[test]
    fn an_emoji_is_one_placeholder_and_text_fits_by_pixels() {
        for layout in layouts() {
            let font = &layout.style.body;
            let text = "a\u{1f44d}\u{1f3fd}b";
            let placeholder = special_width(font, Glyph::Unknown);
            assert_eq!(
                measure(font, text),
                measure(font, "a") + placeholder + measure(font, "b"),
                "a skin-toned thumbs up is two code points and one cluster"
            );
            let mut panel = TestPanel::new(layout.size);
            {
                let mut c = Canvas::new(&mut panel, layout.size);
                let drawn = draw_text(&mut c, font, text, Point::new(0, 20), BinaryColor::On);
                assert_eq!(drawn, measure(font, text));
            }
            let cell = Rectangle::new(
                Point::new(measure(font, "a"), 0),
                Size::new(placeholder as u32, 21),
            );
            assert!(panel.lit_in(cell) > 0, "no placeholder");

            let (shown, cut) = fitted(font, "Share location", measure(font, "Share"));
            assert!(cut);
            assert!(measure(font, shown) + measure(font, "...") <= measure(font, "Share"));
            assert_eq!(fitted(font, "Share", 1000), ("Share", false));
            // A cut never splits a cluster.
            let (shown, _) = fitted(font, text, measure(font, "a") + 1 + measure(font, "..."));
            assert_eq!(shown, "a");
        }
    }

    #[test]
    fn the_hand_drawn_signs_have_ink() {
        for layout in layouts() {
            for sign in ["\u{b0}", "\u{b1}", "\u{b7}"] {
                let mut panel = TestPanel::new(layout.size);
                {
                    let mut c = Canvas::new(&mut panel, layout.size);
                    draw_text(
                        &mut c,
                        &layout.style.mid,
                        sign,
                        Point::new(4, 30),
                        BinaryColor::On,
                    );
                }
                assert!(panel.lit_in(Rectangle::new(Point::zero(), layout.size)) > 0);
            }
        }
    }
}
