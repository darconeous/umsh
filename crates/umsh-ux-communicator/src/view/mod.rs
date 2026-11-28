//! The screen as `umsh-embedded-gui` builds it, from one root the size of
//! the screen: the status strip, the lock screen, every screen but the
//! conversation, and what lies over the screen; and, with `gui-sketch`,
//! the conversation written with it to try it on a real screen before the
//! port, beside the Buoyant one it would replace.
//!
//! Its tests (`cargo test -p umsh-ux-communicator --features fixture --lib
//! view`) paint each screen by damage against a full paint. [`crate::dual`]
//! puts it on a device.

use umsh_embedded_gui as gui;
use umsh_embedded_gui::prelude::*;
use umsh_embedded_gui::{Capacity, Config};

use crate::board::Board;
use crate::model::State;
use crate::nav::Screen;
use crate::theme;
use crate::typeface::Typeface;

mod avatar;
mod chats;
#[cfg(all(test, feature = "fixture"))]
mod compare;
#[cfg(feature = "gui-sketch")]
mod conversation;
mod detail;
mod device;
mod form;
mod header;
mod lock;
mod overlay;
mod people;
mod picker;
mod reaction;
mod route;
mod rows;
mod setting;
mod status;

pub use setting::level_steps;

/// The builder and node handle, for this app's state.
pub type Ui = gui::Ui<State>;
pub type Node<'a, K> = gui::Node<'a, State, K>;

/// How much of the content past the focused row a list keeps in view, so
/// that the next row shows cut by the edge where there is one.
const LOOK_AHEAD: u32 = 12;

/// Whether the screen the state shows is one the engine draws on every
/// image, Buoyant having none of them: every screen but the conversation.
pub(crate) fn ported(state: &State) -> bool {
    !matches!(state.screen(), Screen::Conversation { .. })
}

/// Whether the engine has a sketched body for the screen the state shows,
/// whatever lies over it: with `gui-sketch`, the conversation, which
/// [`State::engine_bodies`] can hand back to Buoyant.
pub(crate) fn sketch_ported(state: &State) -> bool {
    cfg!(feature = "gui-sketch") && matches!(state.screen(), Screen::Conversation { .. })
}

/// Whether the engine draws the screen's body, rather than Buoyant: it then
/// takes the inputs, and settles the screen's focus. The lock screen and
/// the ported screens are always the engine's; the sketched
/// bodies are where it may draw them. Whatever lies over the body is the
/// engine's.
pub(crate) fn engine_owns_body(state: &State) -> bool {
    state.lock.locked || ported(state) || (state.engine_bodies && sketch_ported(state))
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
        // A quarter above the most any build took in the view and chat-loop
        // tests on both boards: 291 nodes (a long chat list), 1347 bytes and
        // 19 kept (the long conversation read back to its oldest message).
        // Bytes are rounded up to 1.75 KiB for messages longer than the
        // fixture's. A frame that needs more takes more, and keeps it.
        capacity: Capacity {
            nodes: 364,
            bytes: 1792,
            kept: 24,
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
    if body {
        name(state, ui);
    }
    status::view(state, ui);
    if locked {
        lock::view(state, ui);
    }
    if body {
        self::body(state, ui);
    }
    overlay::view(state, ui);
}

/// Names the screen whose body the engine builds: called first.
fn name(state: &State, ui: &mut Ui) {
    let (kind, instance, transition) = match state.screen() {
        // Nav would say whether the last move was a push or a pop.
        #[cfg(feature = "gui-sketch")]
        Screen::Conversation { chat, .. } => (screen::CONVERSATION, *chat, Transition::Push),
        Screen::Chats { .. } => (screen::CHATS, chats::list_id(state), Transition::Cut),
        Screen::Device { page, .. } => (screen::DEVICE, device::page_id(page), Transition::Cut),
        Screen::Setup { page, .. } => (screen::SETUP, device::setup_page_id(page), Transition::Cut),
        Screen::Nearby { .. } => (screen::ADD_PEER, 0, Transition::Cut),
        Screen::Exchange { .. } => (screen::EXCHANGE, 0, Transition::Cut),
        Screen::EnterAddress { .. } => (screen::ENTER_ADDRESS, 0, Transition::Cut),
        Screen::ShareContact { peer, .. } => (screen::SHARE_CONTACT, *peer, Transition::Cut),
        Screen::Route {
            peer, edit: None, ..
        } => (screen::ROUTE, *peer, Transition::Cut),
        Screen::Route { peer, .. } => (screen::ROUTE_EDIT, *peer, Transition::Cut),
        Screen::Ping { peer, .. } => (screen::PING, *peer, Transition::Cut),
        Screen::Neighbors { pick: Some(_), .. } => {
            let hops = state.pick_draft().map_or(0, |draft| draft.hints().len());
            (screen::ADD_HOP, hops as u32, Transition::Cut)
        }
        Screen::Neighbors { repeater, .. } => {
            (screen::NEIGHBORS, fnv(repeater.as_bytes()), Transition::Cut)
        }
        Screen::Join { invite, .. } => (screen::JOIN, fnv(&invite.key), Transition::Cut),
        Screen::Peer { peer, .. } => (screen::PEER, *peer, Transition::Cut),
        Screen::Channel { chat, .. } => (screen::CHANNEL, *chat, Transition::Cut),
        Screen::Member { member, .. } => {
            (screen::MEMBER, fnv(member.hint.as_bytes()), Transition::Cut)
        }
        Screen::Details { message, .. } => (screen::DETAILS, *message, Transition::Cut),
        #[cfg(not(feature = "gui-sketch"))]
        Screen::Conversation { .. } => return,
    };
    ui.screen(kind, instance, transition);
}

/// The body the engine builds, below the strip.
fn body(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    ui.stack(|ui| match state.screen() {
        #[cfg(feature = "gui-sketch")]
        Screen::Conversation { chat, .. } => conversation::view(state, ui, *chat),
        Screen::Chats { .. } => chats::view(state, ui),
        Screen::Device { page, .. } => device::body(state, ui, page),
        Screen::Setup { page, .. } => device::setup_body(state, ui, page),
        Screen::Nearby { .. }
        | Screen::Exchange { .. }
        | Screen::EnterAddress { .. }
        | Screen::ShareContact { .. }
        | Screen::Join { .. } => people::body(state, ui),
        Screen::Peer { .. }
        | Screen::Channel { .. }
        | Screen::Member { .. }
        | Screen::Details { .. } => detail::body(state, ui),
        Screen::Route { .. } | Screen::Ping { .. } | Screen::Neighbors { .. } => {
            route::body(state, ui)
        }
        #[cfg(not(feature = "gui-sketch"))]
        Screen::Conversation { .. } => {}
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
    /// The rail and the list beside it, its instance the list shown.
    pub const CHATS: u16 = 4;
    /// A page under Device, its instance [`super::device::page_id`].
    pub const DEVICE: u16 = 2;
    /// A first-run page, its instance [`super::device::setup_page_id`].
    pub const SETUP: u16 = 3;
    pub const LOCK: u16 = 5;
    /// Add peer's Nearby.
    pub const ADD_PEER: u16 = 6;
    /// An exchange, in Nearby's place.
    pub const EXCHANGE: u16 = 7;
    pub const ENTER_ADDRESS: u16 = 8;
    /// Share contact, its instance the peer shared.
    pub const SHARE_CONTACT: u16 = 9;
    /// A saved peer's route, while it is not being edited, its instance
    /// the peer.
    pub const ROUTE: u16 = 10;
    /// Pings to a saved peer, its instance the peer.
    pub const PING: u16 = 11;
    /// A saved peer's route being edited, its instance the peer.
    pub const ROUTE_EDIT: u16 = 12;
    /// What a repeater reports hearing, its instance the repeater's
    /// address, hashed ([`super::fnv`]).
    pub const NEIGHBORS: u16 = 13;
    /// Add hop, its instance how many hops the route has before it.
    pub const ADD_HOP: u16 = 14;
    /// A channel an invitation offers, its instance the channel's key,
    /// hashed ([`super::fnv`]).
    pub const JOIN: u16 = 15;
    /// A saved peer's page, its instance the peer.
    pub const PEER: u16 = 16;
    /// A joined channel's page, its instance the channel.
    pub const CHANNEL: u16 = 17;
    /// A channel member's or an unsaved peer's page, its instance their
    /// hint, hashed ([`super::fnv`]): it stays as their identity is
    /// learned.
    pub const MEMBER: u16 = 18;
    /// A message's details, its instance the message.
    pub const DETAILS: u16 = 19;
}

/// A 32-bit FNV-1a hash of `bytes`: a screen's instance, where what names
/// it is text.
const fn fnv(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u32;
        hash = hash.wrapping_mul(0x0100_0193);
        i += 1;
    }
    hash
}

/// A list that scrolls with focus, with no bar: the next row showing past
/// the focused one says there is more.
fn list(ui: &mut Ui, rows: impl FnOnce(&mut Ui)) -> Node<'_, kind::Scroll> {
    ui.scroll(rows).focus_margin(LOOK_AHEAD)
}

/// One line of `text`, cut short with an ellipsis when it does not fit.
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
fn rule(ui: &mut Ui, inset: u32) -> Node<'_, kind::Shape> {
    ui.rect()
        .fill(theme::LINE)
        .height(1)
        .fill_width()
        .margin_left(inset)
        .align(Alignment::BOTTOM)
}

/// A ring of dots, the one at `phase` lit and the two before it fading:
/// something is being waited on. The state's
/// [`spinner_phase`](State::spinner_phase) steps it.
fn spinner(ui: &mut Ui, phase: u8) {
    use crate::nav::SPIN_PHASES;
    /// The ring's radius, along each axis on its diagonals, and a dot's size.
    const RING: i32 = 8;
    const DIAGONAL: i32 = 6;
    const DOT: u32 = 4;
    /// Each dot's place from the ring's middle, clockwise from the top.
    const AT: [(i32, i32); SPIN_PHASES as usize] = [
        (0, -RING),
        (DIAGONAL, -DIAGONAL),
        (RING, 0),
        (DIAGONAL, DIAGONAL),
        (0, RING),
        (-DIAGONAL, DIAGONAL),
        (-RING, 0),
        (-DIAGONAL, -DIAGONAL),
    ];
    ui.stack(|ui| {
        for (i, (x, y)) in (0..SPIN_PHASES).zip(AT) {
            let color = match (phase + SPIN_PHASES - i) % SPIN_PHASES {
                0 => theme::ACCENT,
                1 | 2 => theme::TEXT_SECONDARY,
                _ => theme::TEXT_TERTIARY,
            };
            ui.circle()
                .fill(color)
                .size(DOT, DOT)
                .offset(Point::new(x, y));
        }
    })
    .align_children(Alignment::CENTER)
    .size(2 * RING as u32 + DOT, 2 * RING as u32 + DOT);
}

/// A peer's or channel's avatar, `size` across.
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

/// The engine's screens painted by damage leave what a full paint does,
/// frame by frame, as focus moves through them; and each port draws what
/// Buoyant did, on each board, compared while both are there.
#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use std::boxed::Box;
    use std::vec;
    use std::vec::Vec;

    use core::time::Duration;

    use gui::{Framebuffer, Gui, Move};

    use super::*;
    use crate::fixture::{self, Store};
    use crate::nav::{RouteDraft, SHEET_ROWS};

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
    /// frame by damage and in full; focus reaches at least three of what
    /// is on it.
    fn damage_matches_full(board: &'static Board, name: &str, open: fn(&mut State)) {
        damage_matches(board, name, open, Reach::Focus(3));
    }

    /// As [`damage_matches_full`], on a screen where focus reaches `least`.
    fn damage_matches_full_reaching(
        board: &'static Board,
        name: &str,
        open: fn(&mut State),
        least: usize,
    ) {
        damage_matches(board, name, open, Reach::Focus(least));
    }

    /// As [`damage_matches_full`], on a screen where nothing takes focus:
    /// the list holds it, and the turns scroll it.
    fn damage_matches_full_scrolling(board: &'static Board, name: &str, open: fn(&mut State)) {
        damage_matches(board, name, open, Reach::Scroll);
    }

    /// What the turns of [`damage_matches`] must do.
    enum Reach {
        /// Focus at least this many things.
        Focus(usize),
        /// Leave focus on the list, and move what it shows.
        Scroll,
    }

    fn damage_matches(board: &'static Board, name: &str, open: fn(&mut State), reach: Reach) {
        damage_matches_from(board, name, state(board), open, reach);
    }

    /// As [`damage_matches`], from `state`.
    fn damage_matches_from(
        board: &'static Board,
        name: &str,
        mut state: State,
        open: fn(&mut State),
        reach: Reach,
    ) {
        let name = &std::format!("{}-{name}", label(board));
        let config = config(board);
        let (w, h) = (config.size.width, config.size.height);
        let mut gui = Gui::new(config);
        open(&mut state);
        let bytes = (w * h * 2) as usize;
        let mut partial = vec![0u8; bytes];
        let mut full = vec![0u8; bytes];
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        let _ = gui.paint(&state, &mut Framebuffer::new(&mut partial, w, h).unwrap());
        shot(name, 0, &partial, w, h);
        let opened = partial.clone();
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
        match reach {
            Reach::Focus(least) => assert!(seen.len() >= least, "focus stayed among {seen:?}"),
            Reach::Scroll => {
                assert_eq!(seen, [Some(crate::nav::keys::READING)]);
                // The body below the header moved.
                let top = ((board.metrics.strip + board.metrics.header) * w * 2) as usize;
                assert!(
                    partial[top..] != opened[top..],
                    "the turns scrolled nothing"
                );
            }
        }
        assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
        std::eprintln!("{name}: {:?}, focus on {} nodes", gui.stats(), seen.len());
    }

    /// A screen as Buoyant draws it, through the app, status strip and
    /// all: RGB565, a pixel a `u16`.
    // The compares: each step that ports a page writes its own, runs it
    // against the Buoyant page, and removes it with that page.
    #[allow(dead_code)]
    fn buoyant(board: &'static Board, open: fn(&mut State)) -> Vec<u16> {
        buoyant_from(board, state(board), open)
    }

    /// As [`buoyant`], from `state`.
    #[allow(dead_code)]
    fn buoyant_from(board: &'static Board, state: State, open: fn(&mut State)) -> Vec<u16> {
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
        let mut app = Shell::new(state, size.into(), crate::ui::root_view);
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
    #[allow(dead_code)]
    fn sketched(board: &'static Board, open: fn(&mut State)) -> Vec<u16> {
        sketched_from(board, state(board), open)
    }

    /// As [`sketched`], from `state`.
    #[allow(dead_code)]
    fn sketched_from(board: &'static Board, mut state: State, open: fn(&mut State)) -> Vec<u16> {
        let config = config(board);
        let (w, h) = (config.size.width, config.size.height);
        let mut gui = Gui::new(config);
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
    #[allow(dead_code)]
    fn compare(board: &'static Board, name: &str, open: fn(&mut State)) -> Option<(u32, u32)> {
        compare_from(board, name, &|| state(board), open)
    }

    /// As [`compare`], each screen from a state `make` makes.
    #[allow(dead_code)]
    fn compare_from(
        board: &'static Board,
        name: &str,
        make: &dyn Fn() -> State,
        open: fn(&mut State),
    ) -> Option<(u32, u32)> {
        let name = std::format!("{}-{name}", label(board));
        let size = board.metrics.size();
        let strip = board.metrics.strip;
        let (w, h) = (size.width, size.height - strip);
        let theirs = buoyant_from(board, make(), open);
        let ours = sketched_from(board, make(), open);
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
    fn channels_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "channels", State::open_channels);
        }
    }

    #[test]
    fn display_settings_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "display", State::open_display);
            damage_matches_full(board, "autolock", |s| {
                s.open_display();
                s.open_auto_lock();
            });
        }
    }

    /// The step centers [`level_steps`] gives, from the right edge of the
    /// row's focus rectangle, lie on the steps as drawn: lit up to the
    /// level, unlit past it.
    #[test]
    fn level_steps_lie_on_the_steps() {
        use crate::model::volume_level;
        use crate::nav::keys;
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        for board in [&Board::PAGER, &Board::TDECK] {
            let config = config(board);
            let (w, h) = (config.size.width, config.size.height);
            let mut gui = Gui::new(config);
            let mut state = state(board);
            state.open_sounds();
            gui.settle(&mut state, Duration::ZERO);
            let mut bytes = vec![0u8; (w * h * 2) as usize];
            let _ = gui.paint(&state, &mut Framebuffer::new(&mut bytes, w, h).unwrap());
            let row = gui.rect_of(keys::VOLUME).unwrap();
            let y = row.origin.y + row.size.height as i32 / 2;
            let level = volume_level(state.node.sound_volume());
            let pixel = |x: i32| {
                let i = ((y as u32 * w + x as u32) * 2) as usize;
                u16::from_be_bytes([bytes[i], bytes[i + 1]])
            };
            let color = |c| RawU16::from(c).into_inner();
            for (i, x) in level_steps(row.origin.x + row.size.width as i32)
                .into_iter()
                .enumerate()
            {
                let lit = i < usize::from(level);
                let expected = if lit { theme::TEXT } else { theme::LEVEL_OFF };
                assert_eq!(pixel(x), color(expected), "{}: step {i}", label(board));
            }
        }
    }

    #[test]
    fn sounds_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            // Its switch and its level.
            damage_matches_full_reaching(board, "sounds", State::open_sounds, 2);
        }
    }

    /// The readout pages, which nothing on takes focus: turning scrolls
    /// them, and every row fits in the frame.
    #[test]
    fn readouts_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full_scrolling(board, "statistics", State::open_statistics);
            damage_matches_full_scrolling(board, "credits", |s| {
                s.open_about();
                s.open_credits();
            });
        }
    }

    #[test]
    fn links_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            // Bluetooth's switches and Clear pairings.
            damage_matches_full(board, "bluetooth", State::open_bluetooth);
            // The card keeps focus among its two choices.
            damage_matches_full_reaching(
                board,
                "bluetooth-clear",
                |s| {
                    s.open_bluetooth();
                    s.ask_clear_pairings();
                },
                2,
            );
            // GNSS's switch alone.
            damage_matches_full_reaching(board, "gnss", State::open_gnss, 1);
        }
    }

    /// The frame `gui` paints at `ms`, by damage into `frame`, after it
    /// was checked against painting it whole.
    fn paint_at(gui: &mut Gui<State>, state: &mut State, frame: &mut [u8], ms: u64) -> Vec<u8> {
        let (w, h) = (gui.config().size.width, gui.config().size.height);
        gui.settle(state, Duration::from_millis(ms));
        let _ = gui.paint(state, &mut Framebuffer::new(frame, w, h).unwrap());
        let mut whole = vec![0u8; frame.len()];
        gui.damage_all();
        let _ = gui.paint(state, &mut Framebuffer::new(&mut whole, w, h).unwrap());
        assert!(frame == &whole[..], "a stale pixel at {ms} ms");
        let stats = gui.stats();
        PEAKS.with(|peaks| {
            let [nodes, bytes, kept] = peaks.get();
            peaks.set([
                nodes.max(stats.nodes),
                bytes.max(stats.bytes),
                kept.max(stats.kept),
            ]);
        });
        whole
    }

    std::thread_local! {
        /// The most nodes, bytes, and kept nodes any frame `paint_at`
        /// painted on this thread took.
        static PEAKS: core::cell::Cell<[usize; 3]> = const { core::cell::Cell::new([0; 3]) };
    }

    /// What a fresh engine paints of `state` at `ms`: no fade it began.
    fn fresh(board: &'static Board, state: &mut State, ms: u64) -> Vec<u8> {
        let mut gui = Gui::new(config(board));
        let (w, h) = (gui.config().size.width, gui.config().size.height);
        let mut frame = vec![0u8; (w * h * 2) as usize];
        paint_at(&mut gui, state, &mut frame, ms)
    }

    /// Bluetooth with its Clear pairings card opened at 1000 ms and
    /// settled; the engine, its frame, and the frame.
    fn with_card_open(board: &'static Board) -> (Gui<State>, State, Vec<u8>, Vec<u8>) {
        let mut gui = Gui::new(config(board));
        let mut state = state(board);
        state.open_bluetooth();
        let (w, h) = (gui.config().size.width, gui.config().size.height);
        let mut frame = vec![0u8; (w * h * 2) as usize];
        let _ = paint_at(&mut gui, &mut state, &mut frame, 0);
        state.ask_clear_pairings();
        gui.state_changed();
        let _ = paint_at(&mut gui, &mut state, &mut frame, 1000);
        let open = paint_at(&mut gui, &mut state, &mut frame, 1300);
        (gui, state, frame, open)
    }

    /// A card fades in as it opens and out as it closes, over 300 ms as
    /// Buoyant's popover did, each frame painted by damage as a whole paint
    /// would; then nothing moves. Closed, it takes no input: focus is back
    /// on the row that opened it from the frame it closes.
    #[test]
    fn a_card_fades_in_and_out() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let mut gui = Gui::new(config(board));
            let mut state = state(board);
            state.open_bluetooth();
            let (w, h) = (gui.config().size.width, gui.config().size.height);
            let mut frame = vec![0u8; (w * h * 2) as usize];
            let _ = paint_at(&mut gui, &mut state, &mut frame, 0);
            assert!(gui.next_frame().is_none());

            // Opened: from none of it, through part, to all.
            state.ask_clear_pairings();
            gui.state_changed();
            let first = paint_at(&mut gui, &mut state, &mut frame, 1000);
            assert!(first == fresh(board, &mut state, 1000), "it showed at once");
            assert_eq!(
                state.focus().current(),
                Some(crate::nav::keys::CLEAR_PAIRINGS_CANCEL)
            );
            let half = paint_at(&mut gui, &mut state, &mut frame, 1150);
            assert!(half != first);
            assert!(gui.next_frame().is_some());
            let open = paint_at(&mut gui, &mut state, &mut frame, 1300);
            assert!(open != half);
            assert!(gui.next_frame().is_none(), "the fade in went on");

            // Closed: as it was, through part, to none.
            assert_eq!(
                gui.key(&mut state, gui::Key::Backspace),
                gui::KeyResponse::Handled
            );
            // The card shows as it did, over the screen as it is now:
            // focus is beneath it at once.
            let closing = paint_at(&mut gui, &mut state, &mut frame, 2000);
            assert_eq!(
                state.focus().current(),
                Some(crate::nav::keys::CLEAR_PAIRINGS)
            );
            let beneath = fresh(board, &mut state, 2000);
            assert!(closing != beneath && closing != open);
            assert!(
                closing
                    .chunks(2)
                    .zip(open.chunks(2).zip(beneath.chunks(2)))
                    .all(|(now, (card, under))| now == card || now == under),
                "the close is not continuous"
            );
            let center = 2 * (h / 2 * w + w / 2) as usize;
            assert_eq!(closing[center..center + 2], open[center..center + 2]);
            assert!(gui.next_frame().is_some());
            let fading = paint_at(&mut gui, &mut state, &mut frame, 2150);
            assert!(gui.next_frame().is_some(), "the fade out stopped");
            // Gone at 300 ms, every pixel as a whole paint leaves it.
            let closed = paint_at(&mut gui, &mut state, &mut frame, 2300);
            let px = |f: &[u8]| [f[center], f[center + 1]];
            assert!(px(&fading) != px(&open) && px(&fading) != px(&closed));
            assert!(px(&closed) != px(&open));
            // Quiet from then on.
            assert!(gui.next_frame().is_none(), "the fade out went on");
            gui.settle(&mut state, Duration::from_millis(2316));
            assert!(!gui.needs_paint());
            assert!(gui.next_frame().is_none());
            assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
        }
    }

    /// Locking as a card fades out cuts it: the lock screen is painted as
    /// a fresh engine paints it, and nothing moves once it settles.
    #[test]
    fn locking_cuts_a_card_fading_out() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let (mut gui, mut state, mut frame, _) = with_card_open(board);
            let _ = gui.key(&mut state, gui::Key::Backspace);
            let _ = paint_at(&mut gui, &mut state, &mut frame, 2000);
            assert!(gui.next_frame().is_some());
            state.lock();
            gui.state_changed();
            let locked = paint_at(&mut gui, &mut state, &mut frame, 2016);
            assert!(locked == fresh(board, &mut state, 2016));
            let mut ms = 2016;
            while gui.next_frame().is_some() {
                ms += 16;
                assert!(ms < 2150, "the lock screen did not settle");
                let _ = paint_at(&mut gui, &mut state, &mut frame, ms);
            }
        }
    }

    /// The gamma chart is painted again, by damage as in full, when its
    /// test moves on: the canvas draws the test the screen holds.
    #[test]
    fn the_gamma_chart_follows_its_test() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let config = config(board);
            let (w, h) = (config.size.width, config.size.height);
            let mut gui = Gui::new(config);
            let mut state = state(board);
            state.open_gamma();
            let mut partial = vec![0u8; (w * h * 2) as usize];
            let mut full = partial.clone();
            gui.settle(&mut state, Duration::ZERO);
            let _ = gui.paint(&state, &mut Framebuffer::new(&mut partial, w, h).unwrap());
            let before = partial.clone();
            for change in [State::next_gamma_field as fn(&mut State), |s| {
                _ = s.turn_gamma(5)
            }] {
                change(&mut state);
                gui.state_changed();
                gui.settle(&mut state, Duration::ZERO);
                let damage = gui.paint(&state, &mut Framebuffer::new(&mut partial, w, h).unwrap());
                assert!(!damage.is_empty(), "{}", label(board));
                gui.damage_all();
                let _ = gui.paint(&state, &mut Framebuffer::new(&mut full, w, h).unwrap());
                assert!(partial == full, "{}: stale pixels", label(board));
            }
            assert!(
                partial != before,
                "{}: the chart did not change",
                label(board)
            );
        }
    }

    #[test]
    fn radio_pages_paint_by_damage() {
        use crate::model::LoraChoice;
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "radio", State::open_radio);
            damage_matches_full(board, "lora", |s| {
                s.open_radio();
                s.open_lora();
            });
            damage_matches_full(board, "bandwidth", |s| {
                s.open_radio();
                s.open_lora();
                s.open_lora_choice(LoraChoice::Bandwidth);
            });
            damage_matches_full(board, "profiles", |s| {
                s.open_radio();
                s.open_lora();
                s.open_profiles();
            });
            damage_matches_full(board, "keyboard", State::open_keyboard);
        }
    }

    #[test]
    fn form_pages_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            // The field alone takes focus.
            damage_matches_full_reaching(
                board,
                "frequency",
                |s| {
                    s.open_radio();
                    s.open_lora();
                    s.open_frequency();
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "power",
                |s| {
                    s.open_radio();
                    s.open_lora();
                    s.open_transmit_power();
                },
                1,
            );
            // The field, and Join once it names a channel.
            damage_matches_full_reaching(
                board,
                "add-channel",
                |s| {
                    s.open_channels();
                    s.open_add_channel();
                    if let Some(text) = s.channel_text_mut() {
                        _ = text.insert_str("hikers");
                    }
                },
                2,
            );
            damage_matches_full_reaching(board, "setup-name", State::start_setup, 2);
            damage_matches_full_reaching(board, "setup-done", State::finish_setup, 1);
        }
    }

    /// Identity's rows, its name edited in place among them; and the code
    /// that shares this node or a channel, which focus rests on.
    #[test]
    fn identity_and_share_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "identity", State::open_identity);
            damage_matches_full_reaching(
                board,
                "share",
                |s| {
                    s.open_identity();
                    s.open_identity_code();
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "share-channel",
                |s| {
                    s.open_channel(2);
                    s.open_channel_code();
                },
                1,
            );
        }
    }

    /// A field typed into, its wide caret moving and the note under it
    /// changing, paints by damage what it paints in full.
    #[test]
    fn a_field_typed_into_paints_by_damage() {
        use gui::Key;
        type Open = fn(&mut State);
        let pages: [(&str, Open); 3] = [
            ("setup-name", State::start_setup),
            ("identity", State::open_identity),
            ("add-channel", |s| {
                s.open_channels();
                s.open_add_channel();
            }),
        ];
        for board in [&Board::PAGER, &Board::TDECK] {
            for (name, open) in pages {
                let config = config(board);
                let (w, h) = (config.size.width, config.size.height);
                let mut gui = Gui::new(config);
                let mut state = state(board);
                open(&mut state);
                let mut partial = vec![0u8; (w * h * 2) as usize];
                let mut full = partial.clone();
                let mut now = Duration::ZERO;
                gui.settle(&mut state, now);
                let _ = gui.paint(&state, &mut Framebuffer::new(&mut partial, w, h).unwrap());
                let opened = partial.clone();
                let keys = [Key::Enter]
                    .into_iter()
                    .chain("umsh:gk:5BF".chars().map(Key::Character))
                    .chain([Key::Backspace, Key::LeftArrow, Key::LeftArrow]);
                for (step, key) in keys.enumerate() {
                    _ = gui.key(&mut state, key);
                    gui.state_changed();
                    now += Duration::from_millis(16);
                    gui.settle(&mut state, now);
                    let _ = gui.paint(&state, &mut Framebuffer::new(&mut partial, w, h).unwrap());
                    gui.damage_all();
                    let _ = gui.paint(&state, &mut Framebuffer::new(&mut full, w, h).unwrap());
                    assert!(partial == full, "{}-{name}: step {step}", label(board));
                }
                assert!(partial != opened, "{}-{name}: nothing typed", label(board));
                assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
            }
        }
    }

    /// Clock's settings, the date and time set by hand, and the time zones,
    /// all of them and narrowed, under Device and on first run.
    #[test]
    fn clock_pages_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "clock", open_clock_by_hand);
            damage_matches_full(board, "set-time", |s| {
                open_clock_by_hand(s);
                s.open_set_time();
            });
            damage_matches_full(board, "set-time-12h", |s| {
                open_clock_by_hand(s);
                s.toggle_hour24();
                s.open_set_time();
            });
            damage_matches_full(board, "zones", |s| {
                s.open_clock();
                s.open_zones();
            });
            damage_matches_full(board, "zones-found", |s| {
                s.open_clock();
                s.open_zones();
                s.find_zone('a');
            });
            damage_matches_full(board, "setup-zone", State::ask_setup_zone);
        }
    }

    /// Clock, set by hand rather than by the receiver.
    fn open_clock_by_hand(state: &mut State) {
        state.open_clock();
        if state.clock.automatic == Some(true) {
            state.toggle_clock_automatic();
        }
    }

    /// Wi-Fi's list, its spinners turning while it looks; a network's
    /// sheet, Forget asked again over it; a password; and Other network,
    /// its security's choices over it.
    #[test]
    fn wifi_pages_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "wifi", State::open_wifi);
            damage_matches_full(board, "wifi-searching", |s| {
                s.open_wifi();
                s.wifi.current.clear();
                s.wifi.searching = true;
                s.wifi.scanning = true;
            });
            damage_matches_full(board, "wifi-sheet", |s| {
                s.open_wifi();
                s.open_current_wifi();
            });
            damage_matches_full_reaching(
                board,
                "wifi-forget",
                |s| {
                    s.open_wifi();
                    s.open_current_wifi();
                    s.ask_forget_wifi();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "wifi-password",
                |s| {
                    s.open_wifi();
                    s.open_current_wifi();
                    s.open_wifi_change_password();
                    if let Some(text) = s.wifi_password_mut() {
                        _ = text.insert_str("router-47");
                    }
                },
                2,
            );
            damage_matches_full(board, "wifi-other", |s| {
                s.open_wifi();
                s.open_other_wifi();
            });
            damage_matches_full(board, "wifi-security", |s| {
                s.open_wifi();
                s.open_other_wifi();
                s.choose_wifi_security();
            });
        }
    }

    /// The fixture's state on `board`, with `more` quiet chats below its
    /// own, each with a message unread.
    fn crowded(board: &'static Board, more: u32) -> State {
        let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
        store.crowd(more);
        let mut state = fixture::state(store, board);
        while let Some(event) = state.node.next_event() {
            state.apply(event, 0);
        }
        state
    }

    /// The Chats screen: a long list of chats (the rail's count in two
    /// digits), the rail turned along, Peers, Device, Find with all the
    /// results it lists, a chat's menu and its confirmation, and a Device
    /// confirmation, on both boards.
    #[test]
    fn the_chats_screen_paints_by_damage() {
        use crate::model::Section;
        for board in [&Board::PAGER, &Board::TDECK] {
            let long = crowded(board, 16);
            assert_eq!(long.node.chat_count(), 23);
            damage_matches_from(board, "chats-long", long, |_| {}, Reach::Focus(3));
            damage_matches_full_reaching(board, "rail", State::focus_rail, 3);
            damage_matches_full(board, "peers", |s| s.enter_section(Section::Peers));
            damage_matches_full(board, "device", |s| s.enter_section(Section::Device));
            damage_matches_from(
                board,
                "find",
                crowded(board, 16),
                |s| {
                    s.start_find();
                    if let Some(text) = s.find_text_mut() {
                        _ = text.insert_str("q");
                    }
                },
                Reach::Focus(3),
            );
            damage_matches_full_reaching(
                board,
                "chat-menu",
                |s| {
                    s.open_chat_menu(3);
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "chat-delete",
                |s| {
                    s.open_chat_menu(3);
                    s.ask_delete_chat();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "shut-down",
                |s| {
                    s.enter_section(Section::Device);
                    s.ask_shut_down();
                },
                2,
            );
        }
    }

    /// The fixture's state on `board`, Nearby open and its other holder
    /// having done `steps` there.
    fn meeting(board: &'static Board, steps: &[fixture::MeetStep]) -> State {
        let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
        let mut state = fixture::state(store, board);
        state.open_add_peer();
        for &step in steps {
            while let Some(event) = state.node.next_event() {
                state.apply(event, 0);
            }
            if step == fixture::MeetStep::Answers(true) {
                state.ask_to_exchange(1);
            }
            store.meet_peer(step);
        }
        while let Some(event) = state.node.next_event() {
            state.apply(event, 0);
        }
        state
    }

    /// Add peer's screens: Nearby and the card asking to exchange, an
    /// exchange waiting, comparing and ended, Enter an address typed into,
    /// and Share contact.
    #[test]
    fn the_people_screens_paint_by_damage() {
        use fixture::MeetStep::{Answers, Asks, Different};
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_from(
                board,
                "nearby",
                meeting(board, &[]),
                |_| {},
                Reach::Focus(3),
            );
            damage_matches_from(
                board,
                "asked",
                meeting(board, &[Asks]),
                |_| {},
                Reach::Focus(2),
            );
            damage_matches_from(
                board,
                "exchange-waiting",
                meeting(board, &[]),
                |s| s.ask_to_exchange(1),
                Reach::Focus(1),
            );
            damage_matches_from(
                board,
                "exchange-code",
                meeting(board, &[Answers(true)]),
                |_| {},
                Reach::Focus(2),
            );
            damage_matches_from(
                board,
                "exchange-ended",
                meeting(board, &[Answers(true), Different]),
                |_| {},
                Reach::Focus(2),
            );
            damage_matches_full_reaching(
                board,
                "enter-address",
                |s| {
                    s.open_add_peer();
                    s.open_enter_address();
                    if let Some(text) = s.peer_text_mut() {
                        _ = text.insert_str("7cQRwjEyMJRDQCrtkgvaKiXfJ2CrUi8pTn4kWsYbHd9e");
                    }
                },
                2,
            );
            damage_matches_full(board, "share-contact", |s| {
                if let Some(peer) = s.node.peer_at(0) {
                    s.open_peer(peer);
                    s.share_contact();
                }
            });
        }
    }

    /// With no chats left, the Chats screen keeps focus on the rail.
    #[test]
    fn an_empty_chats_list_leaves_focus_on_the_rail() {
        use crate::model::Section;
        use crate::nav::keys;
        for board in [&Board::PAGER, &Board::TDECK] {
            let config = config(board);
            let (w, h) = (config.size.width, config.size.height);
            let mut gui = Gui::new(config);
            let mut state = state(board);
            while let Some(chat) = state.node.chat_at(0) {
                state.focus().request(keys::chat(chat));
                gui.settle(&mut state, Duration::ZERO);
                state.node.delete_chat(chat);
                while let Some(event) = state.node.next_event() {
                    state.apply(event, 0);
                }
                gui.state_changed();
                gui.settle(&mut state, Duration::ZERO);
            }
            assert_eq!(state.node.chat_count(), 0);
            assert_eq!(
                state.screen().focus().current(),
                Some(keys::rail(Section::Chats)),
                "{}",
                label(board)
            );
            let mut bytes = vec![0u8; (w * h * 2) as usize];
            let _ = gui.paint(&state, &mut Framebuffer::new(&mut bytes, w, h).unwrap());
            assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
        }
    }

    /// The fixture's state on `board` and the store under it, which says
    /// what the node does.
    fn with_store(board: &'static Board) -> (&'static Store, State) {
        let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
        let state = fixture::state(store, board);
        (store, state)
    }

    /// The saved peer called `name`.
    fn peer_named(state: &State, name: &str) -> crate::model::PeerId {
        (0..state.peer_count())
            .filter_map(|i| state.peer_at(i))
            .find(|peer| peer.name.as_str() == name)
            .map(|peer| peer.id)
            .expect("saved")
    }

    /// Takes in what the node has to say at `now`.
    fn catch_up(state: &mut State, now: u64) {
        state.expire(now);
        while let Some(event) = state.node.next_event() {
            state.apply(event, now);
        }
    }

    /// The route to `name`, as `change` leaves it.
    fn routed(board: &'static Board, name: &str, change: fn(&Store, &mut State)) -> State {
        let (store, mut state) = with_store(board);
        catch_up(&mut state, 0);
        state.open_peer(peer_named(&state, name));
        state.open_route();
        change(store, &mut state);
        catch_up(&mut state, 0);
        state
    }

    /// The route shown held by hand through `stops` repeaters nobody
    /// named yet, flooding a hop past them.
    fn hold(state: &mut State, stops: u8) {
        let Screen::Route { peer, .. } = *state.screen() else {
            panic!("not on a route");
        };
        let hints: Vec<[u8; 2]> = (0..stops).map(|i| [0xA0 + i, i]).collect();
        state.node.hold_route(peer, &hints, 1, 3_600_000);
    }

    /// Pings to `name`, the latest settled `settled` times over: answered
    /// or not, and pinged again each time before the last.
    fn pinged(board: &'static Board, name: &str, settled: usize) -> State {
        let (store, mut state) = with_store(board);
        catch_up(&mut state, 0);
        state.open_peer(peer_named(&state, name));
        state.open_ping();
        for i in 0..settled {
            if i > 0 {
                state.ping_again();
            }
            let at = store.next_deadline().expect("the answer is due");
            store.advance(at);
            catch_up(&mut state, at);
        }
        state
    }

    /// The route and ping screens: a route through two repeaters and one
    /// through fifteen held by hand, a ping waiting, and one answered after
    /// earlier ones.
    #[test]
    fn the_route_screens_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_from(
                board,
                "route",
                routed(board, "Jo Reyes", |_, _| {}),
                |_| {},
                Reach::Focus(3),
            );
            damage_matches_from(
                board,
                "route-long",
                routed(board, "Jo Reyes", |_, s| hold(s, 15)),
                |_| {},
                Reach::Focus(3),
            );
            damage_matches_from(
                board,
                "ping-waiting",
                pinged(board, "Jo Reyes", 0),
                |_| {},
                Reach::Focus(1),
            );
            damage_matches_from(
                board,
                "ping-earlier",
                pinged(board, "Jo Reyes", 3),
                |_| {},
                Reach::Focus(3),
            );
        }
    }

    /// The route to `name` being edited, as `change` leaves it, the route
    /// first held through `stops` repeaters where that is more than none.
    fn editing(board: &'static Board, name: &str, stops: u8, change: fn(&mut State)) -> State {
        let mut state = routed(board, name, |_, _| {});
        if stops > 0 {
            hold(&mut state, stops);
            catch_up(&mut state, 0);
        }
        state.edit_route();
        change(&mut state);
        state
    }

    /// Add hop over the editor of the route to `name`, its listing read.
    fn picking(board: &'static Board, name: &str) -> State {
        let (store, mut state) = with_store(board);
        catch_up(&mut state, 0);
        state.open_peer(peer_named(&state, name));
        state.open_route();
        state.edit_route();
        state.add_hop();
        catch_up(&mut state, 0);
        if let Some(at) = store.next_deadline() {
            store.advance(at);
            catch_up(&mut state, at);
        }
        state
    }

    /// The sheet: the editor of a route through fifteen repeaters, its
    /// every row (twenty-one), with a hop's menu open over one through
    /// two; Add hop listing this device's own neighbors, and one offering
    /// known repeaters; and Neighbors of a peer that did not answer.
    #[test]
    fn the_sheet_paints_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let long = editing(board, "Jo Reyes", 15, |_| {});
            assert_eq!(long.route_draft().map(RouteDraft::rows), Some(SHEET_ROWS));
            damage_matches_from(board, "edit-long", long, |_| {}, Reach::Focus(3));
            damage_matches_from(
                board,
                "edit-menu",
                editing(board, "Jo Reyes", 0, |s| s.press_hop(1)),
                |_| {},
                Reach::Focus(2),
            );
            // Past the hops on its route, Jo's offers one known repeater.
            for (name, least) in [("Pat Okafor", 3), ("Jo Reyes", 1)] {
                let label = std::format!("add-hop-{least}");
                let state = picking(board, name);
                damage_matches_from(board, &label, state, |_| {}, Reach::Focus(least));
            }
            let (store, mut state) = with_store(board);
            catch_up(&mut state, 0);
            state.open_peer(peer_named(&state, "Jo Reyes"));
            state.open_neighbors();
            state.refresh_neighbors();
            let at = store.next_deadline().expect("the answer is due");
            store.advance(at);
            catch_up(&mut state, at);
            damage_matches_from(board, "neighbors", state, |_| {}, Reach::Focus(1));
        }
    }

    /// A saved peer's page, turned through to Forget, and the card Forget
    /// asks; a channel's, and the card Leave asks; and Join, from an
    /// invitation.
    #[test]
    fn the_detail_pages_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "peer", |s| {
                s.open_peer(peer_named(s, "Pat Okafor"));
            });
            damage_matches_full_reaching(
                board,
                "peer-forget",
                |s| {
                    s.open_peer(peer_named(s, "Pat Okafor"));
                    s.ask_forget();
                },
                2,
            );
            // Trail Crew.
            damage_matches_full(board, "channel", |s| s.open_channel(2));
            damage_matches_full_reaching(
                board,
                "channel-leave",
                |s| {
                    s.open_channel(2);
                    s.ask_leave();
                },
                2,
            );
            // Jo's invitation to Base Camp: its name and Join channel.
            damage_matches_full_reaching(
                board,
                "join",
                |s| {
                    s.open_chat(5);
                    s.open_actions((5 << 8) | 2);
                    s.join_from_actions();
                },
                2,
            );
        }
    }

    /// The details of my answer to Ridge Medic, which list the repeaters
    /// that carried it, grown to as many reactors and repeaters as a
    /// message's details hold.
    fn long_details(s: &mut State) {
        use crate::model::{MAX_REACTORS, MAX_REPEATERS, Reaction, Reactor};
        s.open_chat(1);
        s.open_actions(0x101);
        s.details_from_actions();
        let Some(Screen::Details { details, .. }) = s.screens.last_mut() else {
            panic!("expected details, got {:?}", s.screen());
        };
        let first = details.repeaters[0].clone();
        while details.repeaters.len() < MAX_REPEATERS {
            _ = details.repeaters.push(first.clone());
        }
        for i in details.reactors.len()..MAX_REACTORS {
            _ = details.reactors.push(Reactor {
                name: (i % 2 == 0).then(|| first.name.clone()),
                avatar: first.avatar.clone(),
                reaction: Reaction::ALL[i % Reaction::ALL.len()],
            });
        }
    }

    #[test]
    fn the_member_and_details_pages_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            // The turns step through the block of readouts and reactors,
            // taller than the screen, a row at a time, then reach the
            // first repeater.
            damage_matches_full_reaching(board, "details", long_details, 2);
            // Sam, known, from a message in Trail Crew.
            damage_matches_full_reaching(
                board,
                "member",
                |s| {
                    s.open_chat(2);
                    s.open_actions(2 << 8);
                    s.view_member_from_actions();
                },
                2,
            );
            // Sam's page asking to clear Trail Crew's messages.
            damage_matches_full_reaching(
                board,
                "member-clear",
                |s| {
                    s.open_chat(2);
                    s.open_actions(2 << 8);
                    s.view_member_from_actions();
                    s.ask_clear_messages();
                },
                2,
            );
            // 4Fz*, not yet known.
            damage_matches_full_reaching(
                board,
                "member-unknown",
                |s| {
                    s.open_chat(2);
                    s.open_actions((2 << 8) | 1);
                    s.view_member_from_actions();
                },
                1,
            );
        }
    }

    #[cfg(feature = "gui-sketch")]
    #[test]
    fn a_conversation_paints_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "chat", |state| state.open_chat(3));
        }
    }

    /// Paints every frame from `ms` on, 16 ms apart, each by damage as in
    /// full, until nothing moves: the last frame, and when it was painted.
    #[cfg(feature = "gui-sketch")]
    fn run_out(
        gui: &mut Gui<State>,
        state: &mut State,
        frame: &mut [u8],
        ms: u64,
    ) -> (Vec<u8>, u64) {
        let mut at = ms;
        let mut last = paint_at(gui, state, frame, at);
        while gui.next_frame().is_some() {
            at += 16;
            assert!(at < ms + 1000, "nothing settled from {ms} ms");
            last = paint_at(gui, state, frame, at);
        }
        (last, at)
    }

    /// What the conversation's popover goes through as a change makes it.
    #[cfg(feature = "gui-sketch")]
    #[derive(Clone, Copy, Debug)]
    enum Popover {
        /// Nothing was open: it fades in.
        Opens,
        /// One kind takes another's place: it is all there at once.
        Switches,
        /// It goes: what it showed fades out.
        Closes,
    }

    /// Makes `change` 16 ms after `ms`, and paints every frame of it until
    /// it settles, by damage as in full, checking it does what `expect`
    /// says: the frame it settled on, and when.
    #[cfg(feature = "gui-sketch")]
    fn popover(
        gui: &mut Gui<State>,
        state: &mut State,
        frame: &mut [u8],
        ms: u64,
        expect: Popover,
        change: impl FnOnce(&mut State),
    ) -> (Vec<u8>, u64) {
        let before = paint_at(gui, state, frame, ms);
        change(state);
        gui.state_changed();
        let at = ms + 16;
        let first = paint_at(gui, state, frame, at);
        match expect {
            Popover::Opens => {
                assert!(gui.next_frame().is_some(), "it did not fade in");
                let (open, end) = run_out(gui, state, frame, at + 16);
                let button = focused_rect(gui, state);
                assert!(
                    within(gui, &first, button) != within(gui, &open, button),
                    "it showed at once"
                );
                (open, end)
            }
            Popover::Switches => {
                assert!(first != before, "nothing took its place");
                // Under it the history may still be moving, the composer
                // unfolding as focus leaves the message: only the card is
                // still.
                let button = focused_rect(gui, state);
                let (settled, end) = run_out(gui, state, frame, at + 16);
                assert!(
                    within(gui, &first, button) == within(gui, &settled, button),
                    "the new kind faded in"
                );
                (settled, end)
            }
            Popover::Closes => {
                // Whole at first, over the screen beneath.
                assert!(gui.next_frame().is_some(), "it left no ghost");
                let (closed, end) = run_out(gui, state, frame, at + 16);
                assert!(closed != first, "the ghost stayed");
                (closed, end)
            }
        }
    }

    /// Where what has focus is on the screen.
    #[cfg(feature = "gui-sketch")]
    fn focused_rect(gui: &Gui<State>, state: &mut State) -> gui::Rect {
        let key = state.focus().current().expect("focus");
        gui.rect_of(key).expect("built")
    }

    /// The pixels of `frame` within `rect`, on the screen.
    #[cfg(feature = "gui-sketch")]
    fn within(gui: &Gui<State>, frame: &[u8], rect: gui::Rect) -> Vec<u8> {
        let (w, h) = (gui.config().size.width, gui.config().size.height);
        let clamp = |v: i32, most: u32| v.clamp(0, most as i32) as u32;
        let (x0, y0) = (clamp(rect.origin.x, w), clamp(rect.origin.y, h));
        let x1 = clamp(rect.origin.x + rect.size.width as i32, w);
        let y1 = clamp(rect.origin.y + rect.size.height as i32, h);
        let at = |x: u32, y: u32| (2 * (y * w + x)) as usize;
        (y0..y1)
            .flat_map(|y| frame[at(x0, y)..at(x1, y)].iter().copied())
            .collect()
    }

    /// The first message of `chat` that `pick` takes.
    #[cfg(feature = "gui-sketch")]
    fn message_where(
        state: &State,
        chat: crate::model::ChatId,
        pick: impl Fn(&crate::model::Message) -> bool,
    ) -> crate::model::MessageId {
        (0..state.node.rows(chat))
            .filter_map(|row| state.node.row_message(chat, row))
            .find(|m| pick(m))
            .map(|m| m.id)
            .expect("a message")
    }

    /// Focuses `message`, which every close here but the learned route's
    /// returns to, and lets it settle: the frame it settled on, and when.
    #[cfg(feature = "gui-sketch")]
    fn rest_on(
        gui: &mut Gui<State>,
        state: &mut State,
        frame: &mut [u8],
        ms: u64,
        message: crate::model::MessageId,
    ) -> (Vec<u8>, u64) {
        body_focus(state)
            .expect("a conversation")
            .request(crate::nav::keys::message(message));
        gui.state_changed();
        let (rest, at) = run_out(gui, state, frame, ms);
        assert_eq!(
            state.focus().current(),
            Some(crate::nav::keys::message(message))
        );
        (rest, at + 1000)
    }

    /// Each kind that opens over the conversation, through its one floating
    /// place: a menu fades in and out, a card that takes a menu's place in
    /// one press is all there at once, and what closes fades to nothing,
    /// leaving the screen as it was before it opened. Every frame paints by
    /// damage as in full.
    #[cfg(feature = "gui-sketch")]
    #[test]
    fn the_conversation_popovers_fade_by_damage() {
        use crate::model::Reaction;
        use Popover::{Closes, Opens, Switches};
        for board in [&Board::PAGER, &Board::TDECK] {
            let mut gui = Gui::new(config(board));
            let mut state = state(board);
            let (w, h) = (gui.config().size.width, gui.config().size.height);
            let f = &mut vec![0u8; (w * h * 2) as usize];
            let g = &mut gui;
            let s = &mut state;
            s.open_chat(3);
            let (_, ms) = run_out(g, s, f, 0);

            // A message's actions, opened and closed.
            let sent = message_where(s, 3, |m| !m.delivery.failed() && !m.deleted);
            let (rest, ms) = rest_on(g, s, f, ms, sent);
            let (_, ms) = popover(g, s, f, ms, Opens, |s| s.open_actions(sent));
            let (closed, ms) = popover(g, s, f, ms, Closes, |s| _ = s.close_actions());
            assert!(closed == rest, "the actions left a mark");

            // An unconfirmed message's: Delete takes its card, Cancel closes
            // it.
            let failed = message_where(s, 3, |m| m.delivery.failed() && !m.deleted);
            let (rest, ms) = rest_on(g, s, f, ms, failed);
            let (_, ms) = popover(g, s, f, ms, Opens, |s| s.open_actions(failed));
            let (_, ms) = popover(g, s, f, ms, Switches, State::ask_delete_message);
            let (closed, ms) = popover(g, s, f, ms, Closes, |s| _ = s.cancel_resend());
            assert!(closed == rest, "the Delete card left a mark");

            // Retry, under forward secrecy, takes the card that asks first:
            // the undelivered message among the states.
            const STATES: crate::model::ChatId = 7;
            s.back();
            s.open_chat(STATES);
            g.state_changed();
            let (_, ms) = run_out(g, s, f, ms + 1000);
            let failed = message_where(s, STATES, |m| {
                m.delivery.failed() && !m.deleted && m.forward_secret
            });
            let (rest, ms) = rest_on(g, s, f, ms, failed);
            let (_, ms) = popover(g, s, f, ms, Opens, |s| s.open_actions(failed));
            let (_, ms) = popover(g, s, f, ms, Switches, State::retry_from_actions);
            assert!(matches!(
                crate::message_text::over(s, STATES),
                Some(crate::message_text::Over::Resend)
            ));
            let (closed, ms) = popover(g, s, f, ms, Closes, |s| _ = s.cancel_resend());
            assert!(closed == rest, "the Resend card left a mark");

            // A reaction on EMERGENCY: the warning takes the menu's place,
            // and declining it closes it.
            let emergency = s
                .chats
                .iter()
                .map(|chat| chat.id)
                .find(|&chat| s.must_certify(chat))
                .expect("EMERGENCY");
            s.back();
            s.open_chat(emergency);
            g.state_changed();
            let (_, ms) = run_out(g, s, f, ms + 1000);
            let message = message_where(s, emergency, |m| !m.deleted);
            let (rest, ms) = rest_on(g, s, f, ms, message);
            let (_, ms) = popover(g, s, f, ms, Opens, |s| s.open_actions(message));
            let (_, ms) = popover(g, s, f, ms, Switches, |s| {
                s.react_from_actions(Reaction::ALL[0]);
            });
            let (closed, _) = popover(g, s, f, ms, Closes, |s| assert!(s.decline_emergency()));
            assert!(closed == rest, "the warning left a mark");
            assert_eq!(g.stats().dropped, 0, "{:?}", g.stats());
        }
    }

    /// The learned route's card fades in over the conversation and out
    /// again over a draft that fills the composer's three lines and its
    /// scroll bar, every frame painted by damage as in full; once it is
    /// gone the screen is as a fresh engine paints it.
    #[cfg(feature = "gui-sketch")]
    #[test]
    fn the_learned_route_card_fades_by_damage() {
        const JO: crate::model::ChatId = 5;
        const JO_PEER: crate::model::PeerId = 2;
        for board in [&Board::PAGER, &Board::TDECK] {
            let (store, mut state) = with_store(board);
            state
                .node
                .hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
            catch_up(&mut state, 0);
            // Sends to Jo, and lets the flood carry it.
            let flood = |state: &mut State, text: &str| {
                state.node.send(JO, text, None, false).expect("sent");
                catch_up(state, 0);
                while let Some(at) = store.next_deadline() {
                    store.advance(at);
                    catch_up(state, at);
                }
            };
            flood(&mut state, "Leaving the trailhead now");
            state.open_chat(JO);
            assert!(crate::message_text::over(&state, JO).is_none());
            let mut gui = Gui::new(config(board));
            let (w, h) = (gui.config().size.width, gui.config().size.height);
            let f = &mut vec![0u8; (w * h * 2) as usize];
            let (_, ms) = run_out(&mut gui, &mut state, f, 0);

            // The second flood offers it.
            let (_, ms) = popover(&mut gui, &mut state, f, ms + 1000, Popover::Opens, |s| {
                flood(s, "Pass is clear");
                s.refresh_learned_route(false);
            });
            assert!(matches!(
                crate::message_text::over(&state, JO),
                Some(crate::message_text::Over::Learned(_))
            ));
            // A draft past three lines, under the card.
            state.draft_mut(JO).expect("a draft").insert_str(
                "Leaving the trailhead now, over the saddle by noon and down to \
                 the lake before dark if the pass is clear; the repeater on the \
                 ridge carried the last one, so wait for the next before you go",
            );
            gui.state_changed();
            let (under, ms) = run_out(&mut gui, &mut state, f, ms + 16);
            shot(&std::format!("{}-learned", label(board)), 0, &under, w, h);
            let (closed, ms) = popover(&mut gui, &mut state, f, ms, Popover::Closes, |s| {
                assert!(s.keep_manual_route());
            });
            shot(&std::format!("{}-learned", label(board)), 1, &closed, w, h);
            assert!(
                closed == fresh(board, &mut state, ms),
                "the card left a mark"
            );
            assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
        }
    }

    /// The long chat read far back, past its stand-ins for messages on
    /// their way again, and changed as it is read: a reaction fading in on
    /// a row whose neighbors slide as its actions fade out, another as the
    /// history glides, the oldest message's actions, a `/me` sent from far
    /// back gliding to the newest until it is in view whole,
    /// and every kind of popover opening and closing on the long store's
    /// other chats. Every frame paints by damage as in full and nothing is
    /// dropped; the peaks are what `config`'s capacity is sized from.
    #[cfg(feature = "gui-sketch")]
    #[test]
    fn a_long_conversation_paints_by_damage() {
        use crate::model::{ChatId, Presence, Reaction};
        use Popover::{Closes, Opens, Switches};
        const PUBLIC: ChatId = 4;
        const STATES: ChatId = 7;
        const JO: ChatId = 5;
        const JO_PEER: crate::model::PeerId = 2;
        PEAKS.with(|peaks| peaks.set([0; 3]));
        for board in [&Board::PAGER, &Board::TDECK] {
            let store = Box::leak(Box::new(
                Store::new(&std::alloc::System).with_long_history(),
            ));
            let mut state = fixture::state(store, board);
            let mut gui = Gui::new(config(board));
            let (w, h) = (gui.config().size.width, gui.config().size.height);
            let f = &mut vec![0u8; (w * h * 2) as usize];
            let g = &mut gui;
            let s = &mut state;
            s.open_chat(PUBLIC);
            let (_, mut ms) = run_out(g, s, f, 0);

            // Back past the newest stand-in.
            let row_of = |s: &State, key| {
                (0..s.node.rows(PUBLIC))
                    .find(|&row| s.node.row_id(PUBLIC, row).map(crate::nav::keys::message) == key)
            };
            let stand_in = (0..s.node.rows(PUBLIC))
                .rev()
                .find(|&row| {
                    s.node
                        .neighbor(PUBLIC, row)
                        .is_some_and(|n| n.presence == Presence::PendingRepair)
                })
                .expect("the long history has stand-ins");
            let mut turns = 0;
            loop {
                let at = s.focus().current();
                if row_of(s, at).is_some_and(|row| row + 3 <= stand_in) {
                    break;
                }
                turns += 1;
                assert!(turns < 200, "never passed the stand-ins");
                let _ = g.move_focus(s, Move::Previous);
                (_, ms) = run_out(g, s, f, ms + 16);
            }
            let reading = s.focus().current().expect("a message");
            let message = |s: &State, key| {
                let row = row_of(s, Some(key)).expect("in the chat");
                s.node.row_message(PUBLIC, row).expect("a message").id
            };

            // A reaction fading in as its actions fade out, the rows around
            // it sliding to make room for its chips.
            let first = message(s, reading);
            let (_, at) = popover(g, s, f, ms, Opens, |s| s.open_actions(first));
            let (_, at) = popover(g, s, f, at, Closes, |s| {
                s.react_from_actions(Reaction::ALL[1]);
            });
            ms = at;
            let mine = |s: &State, id| s.open_message(id).and_then(|m| m.my_reaction());
            assert_eq!(mine(s, first), Some(Reaction::ALL[1]));

            // Another, on the message below, as the history glides back.
            let _ = g.move_focus(s, Move::Next);
            (_, ms) = run_out(g, s, f, ms + 16);
            let at = s.focus().current().expect("a message");
            let below = message(s, at);
            s.open_actions(below);
            s.react_from_actions(Reaction::ALL[2]);
            g.state_changed();
            let _ = paint_at(g, s, f, ms + 16);
            let _ = g.move_focus(s, Move::Previous);
            let _ = g.move_focus(s, Move::Previous);
            (_, ms) = run_out(g, s, f, ms + 32);
            assert_eq!(mine(s, below), Some(Reaction::ALL[2]));

            // On to the oldest message, 25 at a time, whose actions open
            // and close: the biggest frames the chat builds.
            let mut turns = 0;
            loop {
                let at = s.focus().current();
                for _ in 0..25 {
                    let _ = g.move_focus(s, Move::Previous);
                }
                (_, ms) = run_out(g, s, f, ms + 16);
                let now = s.focus().current();
                if now == at || row_of(s, now).is_none() {
                    break;
                }
                turns += 1;
                assert!(turns < 100, "never reached the oldest");
            }
            while {
                let now = s.focus().current();
                row_of(s, now).is_none()
            } {
                let _ = g.move_focus(s, Move::Next);
                (_, ms) = run_out(g, s, f, ms + 16);
            }
            let at = s.focus().current().expect("a message");
            let oldest = message(s, at);
            let (_, at) = popover(g, s, f, ms, Opens, |s| s.open_actions(oldest));
            let (_, at) = popover(g, s, f, at, Closes, |s| _ = s.close_actions());
            ms = at;

            // A status message sent from far back: the history glides to
            // its end.
            s.draft_mut(PUBLIC)
                .expect("a draft")
                .insert_str("/me waves from the ridge");
            s.send(PUBLIC);
            catch_up(s, 0);
            g.state_changed();
            (_, ms) = run_out(g, s, f, ms + 16);
            let rows = s.node.rows(PUBLIC);
            let sent = s.node.row_message(PUBLIC, rows - 1).expect("sent");
            assert!(sent.status.is_some(), "{sent:?}");
            // In view whole, above the composer.
            let newest = g.rect_of(crate::nav::keys::message(sent.id));
            let composer = g.rect_of(crate::nav::keys::COMPOSER).expect("the composer");
            assert!(
                newest.is_some_and(|r| r.origin.y > 0 && r.bottom() <= composer.origin.y),
                "{newest:?} over {composer:?}"
            );

            // Every other popover, on the long store's other chats.
            s.back();
            s.open_chat(3);
            g.state_changed();
            (_, ms) = run_out(g, s, f, ms + 1000);
            let failed = message_where(s, 3, |m| m.delivery.failed() && !m.deleted);
            (_, ms) = rest_on(g, s, f, ms, failed);
            (_, ms) = popover(g, s, f, ms, Opens, |s| s.open_actions(failed));
            (_, ms) = popover(g, s, f, ms, Switches, State::ask_delete_message);
            (_, ms) = popover(g, s, f, ms, Closes, |s| _ = s.cancel_resend());

            s.back();
            s.open_chat(STATES);
            g.state_changed();
            (_, ms) = run_out(g, s, f, ms + 1000);
            let secret = message_where(s, STATES, |m| {
                m.delivery.failed() && !m.deleted && m.forward_secret
            });
            (_, ms) = rest_on(g, s, f, ms, secret);
            (_, ms) = popover(g, s, f, ms, Opens, |s| s.open_actions(secret));
            (_, ms) = popover(g, s, f, ms, Switches, State::retry_from_actions);
            (_, ms) = popover(g, s, f, ms, Closes, |s| _ = s.cancel_resend());

            let emergency = s
                .chats
                .iter()
                .map(|chat| chat.id)
                .find(|&chat| s.must_certify(chat))
                .expect("EMERGENCY");
            s.back();
            s.open_chat(emergency);
            g.state_changed();
            (_, ms) = run_out(g, s, f, ms + 1000);
            let said = message_where(s, emergency, |m| !m.deleted);
            (_, ms) = rest_on(g, s, f, ms, said);
            (_, ms) = popover(g, s, f, ms, Opens, |s| s.open_actions(said));
            (_, ms) = popover(g, s, f, ms, Switches, |s| {
                s.react_from_actions(Reaction::ALL[0]);
            });
            (_, ms) = popover(g, s, f, ms, Closes, |s| assert!(s.decline_emergency()));

            // The learned route, offered once the flood carries a second
            // message to Jo with his route held by hand.
            s.node.hold_route(JO_PEER, &[[0x4b, 0x21]], 0, 3_600_000);
            catch_up(s, 0);
            let flood = |s: &mut State, text: &str| {
                s.node.send(JO, text, None, false).expect("sent");
                catch_up(s, 0);
                while let Some(at) = store.next_deadline() {
                    store.advance(at);
                    catch_up(s, at);
                }
            };
            flood(s, "Leaving the trailhead now");
            s.back();
            s.open_chat(JO);
            g.state_changed();
            (_, ms) = run_out(g, s, f, ms + 1000);
            (_, ms) = popover(g, s, f, ms + 1000, Opens, |s| {
                flood(s, "Pass is clear");
                s.refresh_learned_route(false);
            });
            assert!(matches!(
                crate::message_text::over(s, JO),
                Some(crate::message_text::Over::Learned(_))
            ));
            let _ = popover(g, s, f, ms, Closes, |s| assert!(s.keep_manual_route()));
            assert_eq!(g.stats().dropped, 0, "{:?}", g.stats());
        }
        let [nodes, bytes, kept] = PEAKS.with(core::cell::Cell::get);
        std::eprintln!("peaks: {nodes} nodes, {bytes} bytes, {kept} kept");
        let capacity = config(&Board::TDECK).capacity;
        // The capacity stands a quarter above the peaks.
        for (peak, room) in [
            (nodes, capacity.nodes),
            (bytes, capacity.bytes),
            (kept, capacity.kept),
        ] {
            assert!(peak + peak / 4 <= room, "{peak} of {room}");
        }
    }
}
