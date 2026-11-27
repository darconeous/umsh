//! The screen as `umsh-embedded-gui` builds it, from one root the size of
//! the screen: the status strip, the lock screen, and what lies over the
//! screen; and, with `gui-sketch`, screens written with it to try it on
//! real screens before the port: a settings page, the Channels list, and
//! the conversation. Each stands beside the Buoyant screen it would
//! replace (`ui/setting.rs` and `ui/display.rs`, `ui/channels.rs`, and
//! `ui/conversation.rs`) and draws what it draws.
//!
//! Its tests (`cargo test -p umsh-ux-communicator --features
//! gui-sketch,fixture --lib view`) compare the Display and Channels pages
//! with Buoyant's pixel for pixel on both boards, and paint each screen by
//! damage against a full paint. [`crate::dual`] puts it on a device.

use umsh_embedded_gui as gui;
use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Capacity, Config};

use crate::board::Board;
use crate::model::State;
use crate::nav::{DevicePage, Screen};
use crate::theme;
use crate::typeface::Typeface;

mod avatar;
#[cfg(feature = "gui-sketch")]
mod channels;
#[cfg(all(test, feature = "fixture"))]
mod compare;
// The sketched conversation is a spike: it carries pieces no screen uses
// yet.
#[cfg(feature = "gui-sketch")]
#[allow(dead_code)]
mod conversation;
// Built for the Device pages; until the first of them is routed, only the
// sketched bodies call it.
#[cfg_attr(not(feature = "gui-sketch"), allow(dead_code))]
mod header;
mod lock;
mod overlay;
mod picker;
// The settings vocabulary, carrying pieces no page uses yet.
#[allow(dead_code)]
mod setting;
mod status;

/// The builder and node handle, for this app's state.
pub type Ui = gui::Ui<State>;
pub type Node<'a, K> = gui::Node<'a, State, K>;

/// How much of the content past the focused row a list keeps in view, so
/// that the next row shows cut by the edge where there is one.
const LOOK_AHEAD: u32 = 12;

/// Whether the screen the state shows is a Device or Setup page the engine
/// draws, on every image: Buoyant no longer has it.
pub(crate) fn device_ported(_state: &State) -> bool {
    false
}

/// Whether the engine has a sketched body for the screen the state shows,
/// whatever lies over it: with `gui-sketch`, which
/// [`State::engine_bodies`] can hand back to Buoyant.
pub(crate) fn sketch_ported(state: &State) -> bool {
    cfg!(feature = "gui-sketch")
        && matches!(
            state.screen(),
            Screen::Conversation { .. }
                | Screen::Device {
                    page: DevicePage::Display { .. } | DevicePage::AutoLock | DevicePage::Channels,
                    ..
                }
        )
}

/// Whether the engine draws the screen's body, rather than Buoyant: it then
/// takes the inputs, and settles the screen's focus. The lock screen and
/// the ported Device and Setup pages are always the engine's; the sketched
/// bodies are where it may draw them. Whatever lies over the body is the
/// engine's.
pub(crate) fn engine_owns_body(state: &State) -> bool {
    state.lock.locked || device_ported(state) || (state.engine_bodies && sketch_ported(state))
}

/// The screen's focus, while the engine owns the body; otherwise Buoyant
/// keeps it.
fn body_focus(state: &mut State) -> Option<&mut buoyant::focus::FocusState> {
    if engine_owns_body(state) {
        Some(state.focus())
    } else {
        None
    }
}

/// The engine set up for `board`, drawing the whole screen.
pub(crate) fn config(board: &Board) -> Config<State> {
    let metrics = &board.metrics;
    Config {
        size: gui::Size::new(metrics.width, metrics.height),
        background: theme::BACKGROUND,
        font: (&crate::font::REGULAR, metrics.body),
        build: root,
        focus: body_focus,
        roles: Role::Button | Role::TextEntry,
        touch_target: metrics.touch_target,
        // Several times what the sketch's screens build: a frame that needs
        // more takes more.
        capacity: Capacity {
            nodes: 256,
            bytes: 4 * 1024,
            kept: 64,
        },
    }
}

/// The screen as the engine builds it: the status strip over every screen,
/// and the body below it where the engine owns it, the lock screen among
/// them. Each body names itself, so that a change of screen cuts or slides
/// rather than morphing one screen into the next; the screen is unnamed
/// where Buoyant owns the body. Over it all, a glance, a banner, the
/// character picker, or the ending.
pub(crate) fn root(state: &State, ui: &mut Ui) {
    let locked = state.lock.locked;
    let body = engine_owns_body(state) && !locked;
    if locked {
        ui.screen(screen::LOCK, 0, Transition::Cut);
    }
    #[cfg(feature = "gui-sketch")]
    if body {
        name(state, ui);
    }
    status::view(state, ui);
    if locked {
        lock::view(state, ui);
    }
    #[cfg(feature = "gui-sketch")]
    if body {
        self::body(state, ui);
    }
    #[cfg(not(feature = "gui-sketch"))]
    let _ = body;
    overlay::view(state, ui);
}

/// Names the screen whose body the engine builds: called first.
#[cfg(feature = "gui-sketch")]
fn name(state: &State, ui: &mut Ui) {
    // Nav would say whether the last move was a push or a pop.
    let transition = Transition::Push;
    let (kind, instance) = match state.screen() {
        Screen::Conversation { chat, .. } => (screen::CONVERSATION, *chat),
        Screen::Device {
            page: DevicePage::Channels,
            ..
        } => (screen::CHANNELS, 0),
        Screen::Device {
            page: DevicePage::AutoLock,
            ..
        } => (screen::AUTO_LOCK, 0),
        _ => (screen::DISPLAY, 0),
    };
    ui.screen(kind, instance, transition);
}

/// The body the engine builds, below the strip.
#[cfg(feature = "gui-sketch")]
fn body(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    ui.stack(|ui| match state.screen() {
        Screen::Conversation { chat, .. } => conversation::view(state, ui, *chat),
        Screen::Device {
            page: DevicePage::Channels,
            ..
        } => channels::view(state, ui),
        Screen::Device {
            page: DevicePage::AutoLock,
            ..
        } => setting::auto_lock(state, ui),
        _ => setting::display(state, ui),
    })
    .fill_width()
    .height(m.below_strip())
    .margin_top(m.strip)
    .align(Alignment::TOP);
}

/// What the root names each kind of screen: `nav` would hold these.
mod screen {
    #[cfg(feature = "gui-sketch")]
    pub const CONVERSATION: u16 = 1;
    #[cfg(feature = "gui-sketch")]
    pub const CHANNELS: u16 = 2;
    #[cfg(feature = "gui-sketch")]
    pub const DISPLAY: u16 = 3;
    #[cfg(feature = "gui-sketch")]
    pub const AUTO_LOCK: u16 = 4;
    pub const LOCK: u16 = 5;
}

/// A list that scrolls with focus, with no bar: the next row showing past
/// the focused one says there is more.
#[cfg_attr(not(feature = "gui-sketch"), allow(dead_code))]
fn list(ui: &mut Ui, rows: impl FnOnce(&mut Ui)) -> Node<'_, kind::Scroll> {
    ui.scroll(rows).focus_margin(LOOK_AHEAD)
}

/// One line of `text`, cut short with an ellipsis when it does not fit.
#[cfg_attr(not(feature = "gui-sketch"), allow(dead_code))]
fn line<'a>(
    ui: &'a mut Ui,
    text: impl core::fmt::Display,
    face: &'static Typeface,
    size: u32,
    color: Rgb565,
) -> Node<'a, kind::Text> {
    ui.text(text).font(face, size).color(color).lines(1)
}

/// A one-pixel rule across the bottom of a stack, `inset` from its left.
#[cfg_attr(not(feature = "gui-sketch"), allow(dead_code))]
fn rule(ui: &mut Ui, inset: u32) -> Node<'_, kind::Shape> {
    ui.rect()
        .fill(theme::LINE)
        .height(1)
        .fill_width()
        .margin_left(inset)
        .align(Alignment::BOTTOM)
}

/// A peer's or channel's avatar, `size` across.
#[cfg_attr(not(feature = "gui-sketch"), allow(dead_code))]
fn avatar(ui: &mut Ui, style: &crate::avatar::AvatarStyle, size: u32) {
    avatar::view(ui, style, size);
}

/// The icons, as the engine's masks over the bytes of
/// [`crate::icon`]'s images.
///
/// Generated for every icon, ahead of the screens that will use them, so
/// the masks no screen draws yet are expected to be dead.
#[allow(dead_code)]
mod icon {
    use umsh_embedded_gui::Mask;

    include!(concat!(env!("OUT_DIR"), "/icon_masks.rs"));
}

/// The sketch's screens painted by damage leave what a full paint does,
/// frame by frame, as focus moves through them; and they draw what
/// Buoyant does, on each board.
#[cfg(all(test, feature = "fixture", feature = "gui-sketch"))]
mod tests {
    extern crate std;

    use std::boxed::Box;
    use std::vec;
    use std::vec::Vec;

    use core::time::Duration;

    use gui::{Framebuffer, Gui, Move};

    use super::*;
    use crate::fixture::{self, Store};

    pub(crate) fn state(board: &'static Board) -> State {
        let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
        fixture::state(store, board)
    }

    fn label(board: &Board) -> &'static str {
        if board == &Board::PAGER {
            "pager"
        } else {
            "tdeck"
        }
    }

    fn shot(name: &str, step: usize, pixels: &[u8], w: u32, h: u32) {
        let Some(dir) = std::env::var_os("SKETCH_SHOTS") else {
            return;
        };
        let mut ppm = std::format!("P6 {w} {h} 255\n").into_bytes();
        for p in pixels.chunks(2) {
            let v = u16::from_be_bytes([p[0], p[1]]);
            let (r, g, b) = ((v >> 11) & 31, (v >> 5) & 63, v & 31);
            ppm.extend([
                (r * 255 / 31) as u8,
                (g * 255 / 63) as u8,
                (b * 255 / 31) as u8,
            ]);
        }
        let path = std::path::Path::new(&dir).join(std::format!("{name}-{step:02}.ppm"));
        std::fs::write(path, ppm).unwrap();
    }

    /// Opens a screen with `open`, then turns through it, painting each
    /// frame by damage and in full.
    fn damage_matches_full(board: &'static Board, name: &str, open: fn(&mut State)) {
        let name = &std::format!("{}-{name}", label(board));
        let config = config(board);
        let (w, h) = (config.size.width, config.size.height);
        let mut gui = Gui::new(config);
        let mut state = state(board);
        open(&mut state);
        let bytes = (w * h * 2) as usize;
        let mut partial = vec![0u8; bytes];
        let mut full = vec![0u8; bytes];
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        let _ = gui.paint(&state, &mut Framebuffer::new(&mut partial, w, h).unwrap());
        shot(name, 0, &partial, w, h);
        assert!(gui.stats().nodes > 20, "{:?}", gui.stats());
        let mut seen = vec![state.focus().current()];
        let turns: Vec<Move> = [Move::Next; 9]
            .into_iter()
            .chain([Move::Previous; 4])
            .chain([Move::Next; 3])
            .collect();
        for (step, &turn) in turns.iter().enumerate() {
            let _ = gui.move_focus(&mut state, turn);
            let focus = state.focus().current();
            if !seen.contains(&focus) {
                seen.push(focus);
            }
            // Every frame of whatever the turn set moving.
            for frame in 0..24 {
                now += Duration::from_millis(16);
                gui.settle(&mut state, now);
                if !gui.needs_paint() && frame > 0 {
                    break;
                }
                let _ = gui.paint(&state, &mut Framebuffer::new(&mut partial, w, h).unwrap());
                gui.damage_all();
                let _ = gui.paint(&state, &mut Framebuffer::new(&mut full, w, h).unwrap());
                if partial != full {
                    let at = partial
                        .chunks(2)
                        .zip(full.chunks(2))
                        .position(|(a, b)| a != b)
                        .unwrap();
                    let (x, y) = (at as u32 % w, at as u32 / w);
                    panic!("turn {step}, frame {frame}: stale pixel at ({x}, {y})");
                }
            }
        }
        shot(name, 1, &partial, w, h);
        assert!(seen.len() >= 3, "focus stayed among {seen:?}");
        assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
        std::eprintln!("{name}: {:?}, focus on {} nodes", gui.stats(), seen.len());
    }

    /// A screen as Buoyant draws it, through the app, status strip and
    /// all: RGB565, a pixel a `u16`.
    fn buoyant(board: &'static Board, open: fn(&mut State)) -> Vec<u16> {
        use crate::shell::{Interface, Shell};
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};

        struct Screen(Vec<u16>, u32, u32);
        impl embedded_graphics::geometry::OriginDimensions for Screen {
            fn size(&self) -> embedded_graphics::geometry::Size {
                embedded_graphics::geometry::Size::new(self.1, self.2)
            }
        }
        impl embedded_graphics::draw_target::DrawTarget for Screen {
            type Color = embedded_graphics::pixelcolor::Rgb565;
            type Error = core::convert::Infallible;
            fn draw_iter<I>(&mut self, pixels: I) -> Result<(), Self::Error>
            where
                I: IntoIterator<Item = embedded_graphics::Pixel<Self::Color>>,
            {
                for embedded_graphics::Pixel(at, color) in pixels {
                    if (0..self.1 as i32).contains(&at.x) && (0..self.2 as i32).contains(&at.y) {
                        self.0[(at.y as u32 * self.1 + at.x as u32) as usize] =
                            RawU16::from(color).into_inner();
                    }
                }
                Ok(())
            }
        }

        let size = board.metrics.size();
        let mut app = Shell::new(state(board), size.into(), crate::ui::root_view);
        open(&mut app.state_mut());
        app.finalize_view();
        let background = RawU16::from(theme::BACKGROUND).into_inner();
        let mut screen = Screen(
            vec![background; (size.width * size.height) as usize],
            size.width,
            size.height,
        );
        let mut target = buoyant::render_target::EmbeddedGraphicsRenderTarget::new_hinted(
            &mut screen,
            theme::BACKGROUND,
        );
        app.render(&mut target);
        screen.0
    }

    /// A screen as the sketch draws it: the whole screen, the body below
    /// the strip.
    fn sketched(board: &'static Board, open: fn(&mut State)) -> Vec<u16> {
        let config = config(board);
        let (w, h) = (config.size.width, config.size.height);
        let mut gui = Gui::new(config);
        let mut state = state(board);
        open(&mut state);
        gui.settle(&mut state, Duration::ZERO);
        let mut bytes = vec![0u8; (w * h * 2) as usize];
        let _ = gui.paint(&state, &mut Framebuffer::new(&mut bytes, w, h).unwrap());
        bytes
            .chunks(2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .collect()
    }

    /// The first and last columns in which the sketch's screen differs
    /// from Buoyant's below the strip, if it does.
    fn compare(board: &'static Board, name: &str, open: fn(&mut State)) -> Option<(u32, u32)> {
        let name = std::format!("{}-{name}", label(board));
        let size = board.metrics.size();
        let strip = board.metrics.strip;
        let (w, h) = (size.width, size.height - strip);
        let theirs = buoyant(board, open);
        let ours = sketched(board, open);
        let mut columns: Option<(u32, u32)> = None;
        let mut diff = vec![0u8; (w * h * 2) as usize];
        for y in 0..h {
            for x in 0..w {
                let a = theirs[((y + strip) * w + x) as usize];
                let b = ours[((y + strip) * w + x) as usize];
                if a != b {
                    columns = Some(columns.map_or((x, x), |(lo, hi)| (lo.min(x), hi.max(x))));
                    let i = ((y * w + x) * 2) as usize;
                    diff[i..i + 2].copy_from_slice(&0xF800u16.to_be_bytes());
                }
            }
        }
        let bytes = |px: &[u16]| px.iter().flat_map(|p| p.to_be_bytes()).collect::<Vec<u8>>();
        let below = &theirs[(strip * w) as usize..];
        shot(&std::format!("{name}-buoyant"), 0, &bytes(below), w, h);
        shot(
            &std::format!("{name}-sketch"),
            0,
            &bytes(&ours[(strip * w) as usize..]),
            w,
            h,
        );
        shot(&std::format!("{name}-diff"), 0, &diff, w, h);
        columns
    }

    #[test]
    fn display_against_buoyant() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let columns = compare(board, "display", State::open_display);
            assert!(
                columns.is_none(),
                "{}: differs in columns {columns:?}",
                label(board)
            );
        }
    }

    /// The same pixels as Buoyant's, avatars included.
    #[test]
    fn channels_against_buoyant() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let columns = compare(board, "channels", State::open_channels);
            assert!(
                columns.is_none(),
                "{}: differs in columns {columns:?}",
                label(board)
            );
        }
    }

    #[test]
    fn channels_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "channels", State::open_channels);
        }
    }

    #[test]
    fn display_settings_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "display", State::open_display);
        }
    }

    #[test]
    fn a_conversation_paints_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "chat", |state| state.open_chat(3));
        }
    }
}
