//! The screen as `umsh-embedded-gui` builds it, from one root the size of
//! the screen: the status strip, the lock screen, every screen's body, and
//! what lies over the screen.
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
mod conversation;
mod detail;
mod device;
mod form;
mod header;
mod lock;
mod map;
mod overlay;
mod people;
mod picker;
mod picker_geometry;
mod reaction;
mod route;
mod rows;
mod setting;
mod status;

#[cfg(feature = "touch")]
pub(crate) use header::on_back_arrow;
/// Where a glance lies, and the picker's parts: shared with
/// [`picker_spot`], which finds what a touch is on.
pub(crate) use picker_geometry::{
    CARD_TOP, GLANCE_HEIGHT, GRID_INSET, PICKER_INSET, TABS_GAP, card_top, cell, cell_width,
    glance_top, grid_width, over_conversation, picker_height, rows_height, tabs_height,
};
pub use picker_geometry::{picker_geometry, picker_spot};
pub use setting::level_steps;

/// The builder and node handle, for this app's state.
pub type Ui = gui::Ui<State>;
pub type Node<'a, K> = gui::Node<'a, State, K>;

/// How the character picker fades in and out.
pub(crate) const PICKER_MOTION: Animation =
    Animation::ease_out(core::time::Duration::from_millis(200));

/// How a menu or confirmation card fades in and out.
pub(crate) const POPOVER_MOTION: Animation =
    Animation::ease_out(core::time::Duration::from_millis(300));

/// How much of the content past the focused row a list keeps in view, so
/// that the next row shows cut by the edge where there is one.
const LOOK_AHEAD: u32 = 12;

/// The screen's focus, which the engine settles on every screen.
fn body_focus(state: &mut State) -> Option<&mut umsh_embedded_gui::FocusState> {
    Some(state.focus())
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
/// and below it the lock screen or the screen's body. Each names itself,
/// so that a change of screen cuts or slides rather than morphing one
/// screen into the next. Over it all, a glance, a banner, the character
/// picker, or the ending.
pub(crate) fn root(state: &State, ui: &mut Ui) {
    // Every change of state is built from here: the tiles hear what the
    // map now shows, or that none is.
    state.tiles.want(state.tile_view());
    let locked = state.lock.locked;
    if locked {
        ui.screen(screen::LOCK, 0, Transition::Cut);
    } else {
        name(state, ui);
    }
    status::view(state, ui);
    if locked {
        lock::view(state, ui);
    } else {
        self::body(state, ui);
    }
    overlay::view(state, ui);
}

/// Names the screen whose body the engine builds: called first.
fn name(state: &State, ui: &mut Ui) {
    let (kind, instance, transition) = match state.screen() {
        // Nav would say whether the last move was a push or a pop.
        Screen::Conversation { chat, .. } => (screen::CONVERSATION, *chat, Transition::Push),
        Screen::Chats { .. } => (screen::CHATS, chats::list_id(state), Transition::Cut),
        Screen::Device { page, .. } => (screen::DEVICE, device::page_id(page), Transition::Cut),
        Screen::Setup { page, .. } => (screen::SETUP, device::setup_page_id(page), Transition::Cut),
        Screen::Nearby { .. } => (
            screen::ADD_PEER,
            u32::from(state.meet_view.crowd),
            Transition::Cut,
        ),
        Screen::Exchange { .. } => (screen::EXCHANGE, 0, Transition::Cut),
        Screen::EnterAddress { .. } => (screen::ENTER_ADDRESS, 0, Transition::Cut),
        Screen::ShareContact { peer, .. } => (screen::SHARE_CONTACT, *peer, Transition::Cut),
        Screen::Requests { .. } => (screen::REQUESTS, 0, Transition::Cut),
        Screen::Route {
            peer, edit: None, ..
        } => (screen::ROUTE, *peer, Transition::Cut),
        Screen::Route { peer, .. } => (screen::ROUTE_EDIT, *peer, Transition::Cut),
        Screen::Ping { peer, .. } => (screen::PING, *peer, Transition::Cut),
        Screen::Pfs { peer, .. } => (screen::PFS, *peer, Transition::Cut),
        Screen::Neighbors { pick: Some(_), .. } => {
            let hops = state.pick_draft().map_or(0, |draft| draft.hints().len());
            (screen::ADD_HOP, hops as u32, Transition::Cut)
        }
        Screen::Neighbors { repeater, .. } => {
            (screen::NEIGHBORS, fnv(repeater.as_bytes()), Transition::Cut)
        }
        Screen::Join { invite, .. } => (screen::JOIN, fnv(&invite.key), Transition::Cut),
        Screen::Peer { peer, .. } => (screen::PEER, *peer, Transition::Cut),
        Screen::Group { chat, .. } => (screen::GROUP, *chat, Transition::Cut),
        Screen::Member { member, .. } => {
            (screen::MEMBER, fnv(member.hint.as_bytes()), Transition::Cut)
        }
        Screen::Details { message, .. } => (screen::DETAILS, *message, Transition::Cut),
        Screen::Map { .. } => (screen::MAP, 0, Transition::Cut),
    };
    ui.screen(kind, instance, transition);
}

/// The body the engine builds, below the strip.
fn body(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    ui.stack(|ui| match state.screen() {
        Screen::Conversation { chat, .. } => conversation::view(state, ui, *chat),
        Screen::Chats { .. } => chats::view(state, ui),
        Screen::Requests { .. } => chats::requests::view(state, ui),
        Screen::Device { page, .. } => device::body(state, ui, page),
        Screen::Setup { page, .. } => device::setup_body(state, ui, page),
        Screen::Nearby { .. }
        | Screen::Exchange { .. }
        | Screen::EnterAddress { .. }
        | Screen::ShareContact { .. }
        | Screen::Join { .. } => people::body(state, ui),
        Screen::Peer { .. }
        | Screen::Group { .. }
        | Screen::Member { .. }
        | Screen::Details { .. }
        | Screen::Pfs { .. } => detail::body(state, ui),
        Screen::Route { .. } | Screen::Ping { .. } | Screen::Neighbors { .. } => {
            route::body(state, ui)
        }
        Screen::Map { .. } => map::body(state, ui),
    })
    .fill_width()
    .height(m.below_strip())
    .margin_top(m.strip)
    .align(Alignment::TOP);
}

/// What the root names each kind of screen: `nav` would hold these.
mod screen {
    pub const CONVERSATION: u16 = 1;
    /// The rail and the list beside it, its instance the list shown.
    pub const CHATS: u16 = 4;
    /// A page under Device, its instance [`super::device::page_id`].
    pub const DEVICE: u16 = 2;
    /// A first-run page, its instance [`super::device::setup_page_id`].
    pub const SETUP: u16 = 3;
    pub const LOCK: u16 = 5;
    /// Add peer, its instance whether it shows rows rather than the
    /// radar.
    pub const ADD_PEER: u16 = 6;
    /// The code an exchange compares, in Add peer's place.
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
    /// A group an invitation offers, its instance the group's key,
    /// hashed ([`super::fnv`]).
    pub const JOIN: u16 = 15;
    /// A saved peer's page, its instance the peer.
    pub const PEER: u16 = 16;
    /// A joined group's page, its instance the group.
    pub const GROUP: u16 = 17;
    /// A group member's or an unsaved peer's page, its instance their
    /// hint, hashed ([`super::fnv`]): it stays as their identity is
    /// learned.
    pub const MEMBER: u16 = 18;
    /// A message's details, its instance the message.
    pub const DETAILS: u16 = 19;
    pub const MAP: u16 = 20;
    /// The requests.
    pub const REQUESTS: u16 = 21;
    /// A saved peer's PFS session, its instance the peer.
    pub const PFS: u16 = 22;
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

/// A peer's or group's avatar, `size` across.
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
/// frame by frame, as focus moves through them.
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

    #[test]
    fn groups_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "groups", State::open_groups);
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

    #[test]
    fn battery_gauge_setup_paints_by_damage() {
        fn offered(s: &mut State) {
            s.gauge_setup = crate::model::GaugeSetup::Offered {
                keeps_learning: true,
                failed: false,
            };
            s.open_battery();
        }
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full_reaching(board, "battery-gauge", offered, 1);
            // The card keeps focus among its three choices.
            damage_matches_full_reaching(
                board,
                "battery-gauge-confirm",
                |s| {
                    offered(s);
                    s.ask_gauge_setup();
                },
                3,
            );
            damage_matches_full_reaching(
                board,
                "battery-gauge-working",
                |s| {
                    offered(s);
                    s.set_up_gauge();
                },
                1,
            );
        }
    }

    /// The Pager's battery controls: Longer life charging, the profile in
    /// use.
    fn controlled(s: &mut State) {
        use crate::model::{BatteryControl, ChargeMode, GaugeProfile};
        s.battery_control = BatteryControl {
            mode: Some(ChargeMode::Longer),
            profile: GaugeProfile::InUse,
            ..BatteryControl::default()
        };
    }

    #[test]
    fn battery_controls_paint_by_damage() {
        use crate::model::GaugeProfile;
        for board in [&Board::PAGER, &Board::TDECK] {
            // Charge limit and Advanced, over readouts without Health.
            damage_matches_full_reaching(
                board,
                "battery-controls",
                |s| {
                    controlled(s);
                    s.open_battery();
                },
                2,
            );
            // A mode being written spins in its row.
            damage_matches_full_reaching(
                board,
                "battery-mode-busy",
                |s| {
                    controlled(s);
                    s.open_battery();
                    s.battery_control.mode_busy = true;
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "battery-mode-failed",
                |s| {
                    controlled(s);
                    s.battery_control.mode_failed = true;
                    s.open_battery();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "battery-mode-custom",
                |s| {
                    controlled(s);
                    s.battery_control.mode = None;
                    s.battery_control.mode_custom = true;
                    s.open_battery();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "charge-limit",
                |s| {
                    controlled(s);
                    s.open_battery();
                    s.open_charge_limit();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "battery-advanced",
                |s| {
                    controlled(s);
                    s.open_battery();
                    s.open_battery_advanced();
                },
                2,
            );
            // The card keeps focus among its two choices.
            damage_matches_full_reaching(
                board,
                "battery-reset-capacity",
                |s| {
                    controlled(s);
                    s.open_battery();
                    s.open_battery_advanced();
                    s.ask_reset_capacity();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "battery-resetting",
                |s| {
                    controlled(s);
                    s.open_battery();
                    s.open_battery_advanced();
                    s.ask_reset_capacity();
                    s.reset_capacity();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "gauge-profile-in-use",
                |s| {
                    controlled(s);
                    s.open_battery();
                    s.open_battery_advanced();
                    s.open_gauge_profile();
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "gauge-profile-custom",
                |s| {
                    controlled(s);
                    s.battery_control.profile = GaugeProfile::NotInUse { custom: true };
                    s.open_battery();
                    s.open_battery_advanced();
                    s.open_gauge_profile();
                    s.press_profile_apply();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "gauge-profile-applying",
                |s| {
                    controlled(s);
                    s.battery_control.profile = GaugeProfile::NotInUse { custom: false };
                    s.open_battery();
                    s.open_battery_advanced();
                    s.open_gauge_profile();
                    s.press_profile_apply();
                },
                1,
            );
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

    /// A card fades in as it opens and out as it closes, over 300 ms, each
    /// frame painted by damage as a whole paint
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
            // The field, and Join once it names a group.
            damage_matches_full_reaching(
                board,
                "add-group",
                |s| {
                    s.open_groups();
                    s.open_add_group();
                    if let Some(text) = s.group_text_mut() {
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
    /// that shares this node or a group, which focus rests on.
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
                "share-peer",
                |s| {
                    s.open_peer(1);
                    s.open_peer_code();
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "share-group",
                |s| {
                    s.open_group(2);
                    s.open_group_code();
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
            ("add-group", |s| {
                s.open_groups();
                s.open_add_group();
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
    /// Limits the fixture device to `level` under a PIN, locked.
    #[cfg(feature = "limits")]
    fn limit(state: &mut State, level: crate::model::LimitsLevel) {
        state.node.set_limits_pin("2468");
        state.node.set_limits(level);
        state.refresh_settings();
    }

    /// The Device list with padlocks on what the limits cover; Limits, its
    /// new PIN, and its administrators; and the PIN screen, wrong too many
    /// times.
    #[cfg(feature = "limits")]
    #[test]
    fn limits_pages_paint_by_damage() {
        use crate::model::{LimitsLevel, Section};
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "device-limited", |s| {
                limit(s, LimitsLevel::Settings);
                s.enter_section(Section::Device);
            });
            damage_matches_full(board, "limits", |s| {
                s.enter_section(Section::Device);
                s.open_limits();
            });
            damage_matches_full_reaching(
                board,
                "pin",
                |s| {
                    limit(s, LimitsLevel::Settings);
                    s.enter_section(Section::Device);
                    s.open_identity();
                    s.type_pin('1');
                    s.type_pin('2');
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "pin-wait",
                |s| {
                    limit(s, LimitsLevel::Settings);
                    for _ in 0..6 {
                        _ = s.node.unlock("1111");
                    }
                    s.enter_section(Section::Device);
                    s.open_identity();
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "new-pin",
                |s| {
                    s.enter_section(Section::Device);
                    s.open_limits();
                    s.open_change_pin();
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "administrators",
                |s| {
                    s.enter_section(Section::Device);
                    s.open_limits();
                    if let Some(peer) = s.node.peer_at(0) {
                        s.node.add_admin(peer);
                    }
                    s.open_admins();
                },
                2,
            );
            // Charge limit and Advanced wear padlocks.
            damage_matches_full_reaching(
                board,
                "battery-limited",
                |s| {
                    limit(s, LimitsLevel::Settings);
                    controlled(s);
                    s.open_battery();
                },
                2,
            );
            damage_matches_full(board, "add-administrator", |s| {
                s.enter_section(Section::Device);
                s.open_limits();
                s.open_admins();
                s.open_add_admin();
            });
        }
    }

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
            damage_matches_full_reaching(
                board,
                "peers-heard",
                |s| s.enter_section(Section::Peers),
                10,
            );
            damage_matches_full_reaching(
                board,
                "discover",
                |s| {
                    s.enter_section(Section::Peers);
                    s.open_discover();
                },
                5,
            );
            damage_matches_full_reaching(
                board,
                "heard-menu",
                |s| {
                    s.enter_section(Section::Peers);
                    if let Some(peer) = s.node.heard_at(0) {
                        s.open_heard_menu(peer);
                    }
                },
                3,
            );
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

    /// The map, as the wheel steps through it, moves it, filters it, and
    /// opens its menus, and its overview beside the rail; with and without
    /// a fix.
    #[test]
    fn the_map_paints_by_damage() {
        use crate::model::{Fix, Section};
        use gui::Key;
        fn open(s: &mut State) {
            s.enter_section(Section::Map);
        }
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full_reaching(board, "map", open, 1);
            damage_matches_full_reaching(
                board,
                "map-rail",
                |s| {
                    s.section = Section::Map;
                    s.focus_rail();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "map-moving",
                |s| {
                    open(s);
                    _ = s.map_turn(Move::Next);
                    s.press_map();
                    _ = s.map_key(Key::Character('w'));
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "map-filter",
                |s| {
                    open(s);
                    _ = s.map_key(Key::Character('r'));
                    _ = s.map_key(Key::Character('i'));
                },
                1,
            );
            damage_matches_full_reaching(
                board,
                "map-hold",
                |s| {
                    open(s);
                    _ = s.map_turn(Move::Next);
                    _ = s.map_turn(Move::Next);
                    assert!(s.hold_map());
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "map-recency",
                |s| {
                    open(s);
                    s.press_map();
                },
                2,
            );
            damage_matches_full_reaching(
                board,
                "map-no-fix",
                |s| {
                    s.links.gnss.fix = Fix::None;
                    open(s);
                },
                1,
            );
        }
    }

    /// The fixture's state on `board`, Add peer open and its other holder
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

    /// Add peer's screens: the radar with devices and with none, a device
    /// that asks and one asked, rows past six, the code compared, the
    /// notice of an ending, Enter address typed into, and Share contact.
    #[test]
    fn the_people_screens_paint_by_damage() {
        use fixture::MeetStep::{Answers, Asks, Different};
        for board in [&Board::PAGER, &Board::TDECK] {
            // Two devices, then My code and Enter address.
            damage_matches_from(
                board,
                "nearby",
                meeting(board, &[]),
                |_| {},
                Reach::Focus(4),
            );
            damage_matches_from(board, "nearby-empty", quiet(board), |_| {}, Reach::Focus(2));
            damage_matches_from(
                board,
                "asked",
                meeting(board, &[Asks]),
                |_| {},
                Reach::Focus(4),
            );
            damage_matches_from(
                board,
                "asking",
                meeting(board, &[]),
                |s| s.ask_to_exchange(1),
                Reach::Focus(4),
            );
            damage_matches_from(board, "crowd", crowd(board, 6), |_| {}, Reach::Focus(3));
            damage_matches_from(
                board,
                "exchange-code",
                meeting(board, &[Answers(true)]),
                |_| {},
                Reach::Focus(2),
            );
            damage_matches_from(
                board,
                "notice",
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

    /// The fixture's state on `board`, Add peer open with nobody near.
    fn quiet(board: &'static Board) -> State {
        let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
        store.meet_quiet(true);
        let mut state = fixture::state(store, board);
        state.open_add_peer();
        settle_events(&mut state);
        state
    }

    /// The fixture's state on `board`, Add peer open and hearing `more`
    /// devices beside the first two, the first of them asking.
    fn crowd(board: &'static Board, more: usize) -> State {
        let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
        let mut state = fixture::state(store, board);
        state.open_add_peer();
        store.meet_hears(more);
        settle_events(&mut state);
        store.meet_peer(fixture::MeetStep::Asks);
        settle_events(&mut state);
        state
    }

    fn settle_events(state: &mut State) {
        while let Some(event) = state.node.next_event() {
            state.apply(event, 0);
        }
    }

    /// Add peer's motion, painted by damage at each of its deadlines and
    /// the frames after, leaves what a full paint does: the hop of a
    /// device that asks, the arc about one asked (painted again without a
    /// build), both at once, and the notice of an ending going as the new
    /// color grows in.
    #[test]
    fn add_peers_motion_paints_by_damage() {
        use fixture::MeetStep::{Answers, Asks, Different};
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_over_time(board, "asked-hops", meeting(board, &[Asks]), 3200);
            let mut asking = meeting(board, &[]);
            asking.ask_to_exchange(1);
            damage_matches_over_time(board, "asking-arc", asking, 1300);
            // Asking another while one asks: the asker hops as the arc
            // turns.
            let mut another = meeting(board, &[Asks]);
            another.pick_device(2);
            assert!(
                matches!(another.meet.exchange, crate::model::Exchange::Asking(d) if d.id == 2)
            );
            damage_matches_over_time(board, "asking-another-arc", another, 1300);
            damage_matches_over_time(
                board,
                "notice-expires-and-grows",
                meeting(board, &[Answers(true), Different]),
                3600,
            );
        }
    }

    /// Drives `state` on `board` through [`crate::input::expire`] at each
    /// of its deadlines up to `total_ms`, painting by damage and in full
    /// at each and over two frames after, which must match. A deadline
    /// missing shows as motion that stops.
    fn damage_matches_over_time(board: &'static Board, name: &str, state: State, total_ms: u64) {
        use crate::dual::Dual;
        use crate::shell::{Interface, Shell};
        let name = &std::format!("{}-{name}", label(board));
        let (w, h) = (board.metrics.width, board.metrics.height);
        let bytes = (w * h * 2) as usize;
        let start = state.uptime;
        let mut shell = Box::new(Shell::new(state));
        let mut app = Dual::new(&mut shell);
        let mut partial = vec![0u8; bytes];
        let mut full = vec![0u8; bytes];
        let mut steps = 0;
        let mut seen = Vec::new();
        let mut now = start;
        loop {
            for frame in 0..3 {
                app.set_time(Duration::from_millis(now + frame * 16));
                let _ = app.paint(&mut partial, w, h);
                app.damage_all();
                let _ = app.paint(&mut full, w, h);
                if partial != full {
                    let i = partial
                        .chunks(2)
                        .zip(full.chunks(2))
                        .position(|(a, b)| a != b)
                        .unwrap();
                    let (x, y) = (i as u32 % w, i as u32 / w);
                    panic!(
                        "{name}: at {} ms, frame {frame}: stale pixel at ({x}, {y})",
                        now - start
                    );
                }
            }
            if steps < 8 {
                shot(name, steps, &partial, w, h);
            }
            seen.push(partial.clone());
            steps += 1;
            let Some(next) = app.state().next_deadline() else {
                break;
            };
            assert!(next > now, "{name}: a deadline at {next} not after {now}");
            if next > start + total_ms {
                break;
            }
            now = next;
            crate::input::expire(&mut app, now);
        }
        assert!(steps > 2, "{name}: {steps} steps");
        // Something moved.
        assert!(
            seen.windows(2).any(|w| w[0] != w[1]),
            "{name}: nothing moved"
        );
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
        pinged_with(board, name, settled, |_| {})
    }

    /// As [`pinged`], the fixture first set up by `prepare`.
    fn pinged_with(
        board: &'static Board,
        name: &str,
        settled: usize,
        prepare: fn(&Store),
    ) -> State {
        let (store, mut state) = with_store(board);
        prepare(store);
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

    /// The ping screen's two ways: different ways out and back, the same
    /// way direct, a way out not reported, one that lost its start, and no
    /// reply.
    #[test]
    fn the_ping_ways_paint_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            for (name, label, least) in [
                ("Jo Reyes", "ping-ways", 4),
                ("Pat Okafor", "ping-direct", 1),
                ("Rick Alvarez", "ping-unreported", 2),
                ("Dana Cho", "ping-no-reply", 1),
            ] {
                damage_matches_from(
                    board,
                    label,
                    pinged(board, name, 1),
                    |_| {},
                    Reach::Focus(least),
                );
            }
            damage_matches_from(
                board,
                "ping-way-out-cut",
                pinged_with(board, "Jo Reyes", 1, |store| store.cut_way_out(true)),
                |_| {},
                Reach::Focus(2),
            );
            turned_to_the_end(board, "ping-earlier", pinged(board, "Jo Reyes", 3));
        }
    }

    /// `state` turned as far on as focus goes, painted, which shows what
    /// lies past its last stop.
    fn turned_to_the_end(board: &'static Board, name: &str, mut state: State) {
        let name = &std::format!("{}-{name}", label(board));
        let config = config(board);
        let (w, h) = (config.size.width, config.size.height);
        let mut gui = Gui::new(config);
        let mut now = Duration::ZERO;
        gui.settle(&mut state, now);
        for _ in 0..12 {
            let _ = gui.move_focus(&mut state, Move::Next);
        }
        for _ in 0..60 {
            now += Duration::from_millis(16);
            gui.settle(&mut state, now);
        }
        let mut pixels = vec![0u8; (w * h * 2) as usize];
        let _ = gui.paint(&state, &mut Framebuffer::new(&mut pixels, w, h).unwrap());
        shot(name, 2, &pixels, w, h);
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
    /// asks; a group's, and the card Leave asks; and Join, from an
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
            damage_matches_full(board, "group", |s| s.open_group(2));
            damage_matches_full_reaching(
                board,
                "group-leave",
                |s| {
                    s.open_group(2);
                    s.ask_leave();
                },
                2,
            );
            // Jo's invitation to Base Camp: its name and Join group.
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

    #[test]
    fn a_conversation_paints_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "chat", |state| state.open_chat(3));
            // Messages that came in part among the rest, and dots.
            damage_matches_full(board, "chat-torn", |state| state.open_chat(7));
        }
    }

    /// Paints every frame from `ms` on, 16 ms apart, each by damage as in
    /// full, until nothing moves: the last frame, and when it was painted.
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
    fn focused_rect(gui: &Gui<State>, state: &mut State) -> gui::Rect {
        let key = state.focus().current().expect("focus");
        gui.rect_of(key).expect("built")
    }

    /// The pixels of `frame` within `rect`, on the screen.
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

    /// Sends `text` in chat 3 and starts editing it: the message.
    fn edit_sent(state: &mut State, text: &str) -> crate::model::MessageId {
        edit_sent_in(state, 3, text)
    }

    /// Sends `text` in `chat`, as one certified to send there, and starts
    /// editing it: the message.
    fn edit_sent_in(
        state: &mut State,
        chat: crate::model::ChatId,
        text: &str,
    ) -> crate::model::MessageId {
        state.open_chat(chat);
        _ = state.draft_mut(chat).expect("a draft").insert_str(text);
        let certified = state.emergency_certified;
        state.emergency_certified = true;
        state.send(chat);
        state.emergency_certified = certified;
        let mine = message_where(state, chat, |m| m.text.as_str() == text);
        state.open_actions(mine);
        state.edit_from_actions();
        mine
    }

    /// The words of the edit under way.
    fn edit_words(state: &State) -> std::string::String {
        state.editing().expect("an edit").text.text().into()
    }

    /// Replaces the words of the edit under way with `text`.
    fn retype(state: &mut State, text: &str) {
        let words = state.composer_mut(3).expect("the composer");
        words.clear();
        _ = words.insert_str(text);
    }

    /// A message of mine offers Edit while it was written lately, and
    /// Delete as long as it stands; someone else's offers neither.
    #[test]
    fn my_messages_offer_edit_and_delete() {
        use crate::model::Direction;
        const STATES: crate::model::ChatId = 7;
        let mut s = state(&Board::PAGER);
        s.open_chat(STATES);
        let old = message_where(&s, STATES, |m| m.text.as_str() == "Leaving at 7");
        let revisable = s.node.revisable(STATES, old);
        assert!(!revisable.edit && revisable.delete, "{revisable:?}");
        let theirs = message_where(&s, STATES, |m| m.direction == Direction::Inbound);
        assert_eq!(
            s.node.revisable(STATES, theirs),
            crate::model::Revisable::default()
        );
        s.back();
        let mine = edit_sent(&mut s, "Just passed it");
        assert!(s.node.revisable(3, mine).edit);
        assert_eq!(edit_words(&s), "Just passed it");
        assert!(s.edit_opened, "the edit opens ready to type in");
    }

    /// An edit sets the draft aside, sends its words with Enter, and gives
    /// the draft back; words that change nothing send nothing.
    #[test]
    fn an_edit_is_sent_and_the_draft_returns() {
        let mut s = state(&Board::PAGER);
        let mine = edit_sent(&mut s, "ETA 20 min");
        // A draft begun before is set aside meanwhile.
        s.back();
        s.back();
        s.open_chat(3);
        _ = s.draft_mut(3).expect("a draft").insert_str("Bring water");
        s.open_actions(mine);
        s.edit_from_actions();
        assert_eq!(edit_words(&s), "ETA 20 min");
        assert_eq!(s.chat(3).expect("chat").draft.text(), "Bring water");
        s.submit(3);
        assert!(s.editing().is_none(), "unchanged, the edit ends");
        assert!(!s.open_message(mine).expect("mine").edited);
        s.open_actions(mine);
        s.edit_from_actions();
        retype(&mut s, "ETA 35 min");
        s.submit(3);
        assert!(s.editing().is_none());
        let edited = s.open_message(mine).expect("mine");
        assert!(edited.edited);
        assert_eq!(edited.text.as_str(), "ETA 35 min");
        assert_eq!(s.chat(3).expect("chat").draft.text(), "Bring water");
        assert_eq!(s.focus().pending(), Some(crate::nav::keys::COMPOSER));
    }

    /// Leaving an edit that changed the words asks, Keep editing focused;
    /// one that changed nothing just ends.
    #[test]
    fn leaving_a_changed_edit_asks() {
        use crate::nav::{Unsent, keys};
        let mut s = state(&Board::PAGER);
        let mine = edit_sent(&mut s, "Meet at the junction");
        assert!(s.back(), "the edit ends, not the conversation");
        assert!(s.editing().is_none());
        assert!(matches!(s.screen(), Screen::Conversation { .. }));
        s.open_actions(mine);
        s.edit_from_actions();
        retype(&mut s, "Meet at the south junction");
        assert!(s.back());
        assert!(matches!(
            s.screen(),
            Screen::Conversation {
                unsent: Some(Unsent::LeaveEdit),
                ..
            }
        ));
        assert!(matches!(
            crate::message_text::over(&s, 3),
            Some(crate::message_text::Over::LeaveEdit)
        ));
        assert_eq!(s.focus().pending(), Some(keys::EDIT_KEEP));
        s.keep_editing();
        assert_eq!(edit_words(&s), "Meet at the south junction");
        assert!(s.back());
        s.discard_edit();
        assert!(s.editing().is_none());
        assert_eq!(
            s.open_message(mine).expect("mine").text.as_str(),
            "Meet at the junction"
        );
        s.open_actions(mine);
        s.edit_from_actions();
        retype(&mut s, "Meet at the south junction");
        assert!(s.back());
        s.send_edit_on_leaving();
        assert!(s.editing().is_none());
        assert!(s.open_message(mine).expect("mine").edited);
    }

    /// An edit emptied of its words asks to delete the message, Cancel
    /// focused: Cancel goes back to the empty edit, and confirming deletes
    /// the message for everyone, which then reads as mine deleted.
    #[test]
    fn an_emptied_edit_asks_to_delete() {
        use crate::message_text::{StandIn, stand_in};
        use crate::nav::{Unsent, keys};
        let mut s = state(&Board::PAGER);
        let mine = edit_sent(&mut s, "Wrong chat, sorry");
        retype(&mut s, "");
        s.submit(3);
        assert!(matches!(
            s.screen(),
            Screen::Conversation {
                unsent: Some(Unsent::ConfirmDelete(m)),
                ..
            } if *m == mine
        ));
        assert_eq!(s.focus().pending(), Some(keys::DELETE_MESSAGE_CANCEL));
        _ = s.cancel_resend();
        assert_eq!(edit_words(&s), "");
        assert_eq!(s.focus().pending(), Some(keys::COMPOSER));
        s.submit(3);
        s.delete_message();
        assert!(s.editing().is_none());
        let gone = s.open_message(mine).expect("mine");
        assert_eq!(
            stand_in(&gone),
            Some(StandIn::Gone("You deleted a message"))
        );
        assert_eq!(
            s.node.revisable(3, mine),
            crate::model::Revisable::default()
        );
    }

    /// A reply being written is set aside while a message is edited, and
    /// comes back with the draft.
    #[test]
    fn an_edit_sets_a_reply_aside() {
        use crate::model::Direction;
        let mut s = state(&Board::PAGER);
        let mine = edit_sent(&mut s, "Bring the stove");
        s.discard_edit();
        let theirs = message_where(&s, 3, |m| m.direction == Direction::Inbound && !m.deleted);
        s.open_actions(theirs);
        s.reply_from_actions();
        s.open_actions(mine);
        s.edit_from_actions();
        assert!(matches!(
            s.screen(),
            Screen::Conversation { reply: None, .. }
        ));
        s.discard_edit();
        assert!(matches!(
            s.screen(),
            Screen::Conversation { reply: Some(r), .. } if *r == theirs
        ));
    }

    /// Parts of it are missing, which its sender may still have.
    fn askable(message: &crate::model::Message) -> bool {
        message.parts.is_some_and(|parts| parts.askable)
    }

    /// A message that came in part offers to ask for the rest; asked for,
    /// they are awaited and the menu offers it no more.
    #[test]
    fn a_message_missing_parts_offers_to_ask_for_them() {
        use crate::message_text::{Over, over};
        const STATES: crate::model::ChatId = 7;
        let mut s = state(&Board::PAGER);
        s.open_chat(STATES);
        let part = message_where(&s, STATES, askable);
        let whole = message_where(&s, STATES, |m| {
            m.parts.is_none() && m.direction == crate::model::Direction::Inbound
        });
        s.open_actions(part);
        assert!(matches!(
            over(&s, STATES),
            Some(Over::Actions {
                repairable: true,
                ..
            })
        ));
        s.ask_parts_from_actions();
        assert!(over(&s, STATES).is_none(), "the menu closes");
        let asked = s.open_message(part).expect("the message");
        assert_eq!(asked.parts.map(|p| p.coming), Some(true));
        assert!(!s.node.repairable(STATES, part));
        s.open_actions(whole);
        assert!(matches!(
            over(&s, STATES),
            Some(Over::Actions {
                repairable: false,
                ..
            })
        ));
    }

    /// The actions menu of a message that came in part paints by damage as
    /// in full.
    #[test]
    fn the_menu_asking_for_parts_paints_by_damage() {
        const STATES: crate::model::ChatId = 7;
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "ask-parts", |s| {
                s.open_chat(STATES);
                let part = message_where(s, STATES, askable);
                s.open_actions(part);
            });
        }
    }

    /// The dots of a part asked for step with nothing built again, and
    /// paint what a full paint does. A dark panel does not wake for them.
    #[test]
    fn the_dots_of_a_part_still_to_come_step_alone() {
        use crate::nav::keys;
        const STATES: crate::model::ChatId = 7;
        for board in [&Board::PAGER, &Board::TDECK] {
            let mut s = state(board);
            s.open_chat(STATES);
            let part = message_where(&s, STATES, askable);
            s.open_actions(part);
            s.ask_parts_from_actions();
            let config = config(board);
            let (w, h) = (config.size.width, config.size.height);
            let mut gui = Gui::new(config);
            let mut partial = vec![0u8; (w * h * 2) as usize];
            let mut full = partial.clone();
            for at in 0..60 {
                gui.settle(&mut s, Duration::from_millis(16 * at));
            }
            let _ = gui.paint(&s, &mut Framebuffer::new(&mut partial, w, h).unwrap());
            let before = partial.clone();

            let step = s.next_deadline().expect("the dots' step");
            assert_eq!(s.arriving_tick(step - 1), None);
            let dots = s.arriving_tick(step).expect("the dots");
            assert_eq!(dots.as_slice(), [keys::arriving(part, 0)]);
            s.uptime = step;
            for key in dots {
                gui.invalidate(key);
            }
            let _ = gui.paint(&s, &mut Framebuffer::new(&mut partial, w, h).unwrap());
            assert_ne!(partial, before, "they stepped");
            gui.damage_all();
            let _ = gui.paint(&s, &mut Framebuffer::new(&mut full, w, h).unwrap());
            assert_eq!(partial, full);

            s.dark = true;
            assert_eq!(s.next_deadline(), None);
        }
    }

    /// On EMERGENCY before the warning is certified, deleting an emptied
    /// edit asks it first: turned down, it goes back to the edit; certified,
    /// the message is deleted and the edit ends.
    #[test]
    fn the_warning_over_an_emptied_edit_goes_back_to_it() {
        use crate::nav::{Certified, Unsent};
        let mut s = state(&Board::PAGER);
        let emergency = s
            .chats
            .iter()
            .map(|chat| chat.id)
            .find(|&chat| s.must_certify(chat))
            .expect("EMERGENCY");
        let mine = edit_sent_in(&mut s, emergency, "Test, please ignore");
        assert!(s.editing().is_some());
        let words = s.composer_mut(emergency).expect("the composer");
        words.clear();
        s.submit(emergency);
        s.delete_message();
        assert!(matches!(
            s.screen(),
            Screen::Conversation {
                unsent: Some(Unsent::CertifyEmergency { then: Certified::Delete(m) }),
                ..
            } if *m == mine
        ));
        assert!(s.decline_emergency());
        assert!(s.editing().is_some(), "the edit was lost");
        assert_eq!(s.focus().pending(), Some(crate::nav::keys::COMPOSER));
        assert!(!s.open_message(mine).expect("mine").deleted);
        s.submit(emergency);
        s.delete_message();
        s.certify_emergency();
        assert!(s.editing().is_none());
        assert!(s.open_message(mine).expect("mine").deleted);
    }

    /// Editing, the composer drawn as my bubble and the message dotted
    /// around, paints by damage as in full, as does the card that leaving
    /// it opens.
    #[test]
    fn editing_paints_by_damage() {
        for board in [&Board::PAGER, &Board::TDECK] {
            damage_matches_full(board, "editing", |s| {
                _ = edit_sent(s, "Just passed it. ETA 20 min.");
                retype(s, "Just passed it. ETA 35 min.");
            });
            damage_matches_full(board, "leave-edit", |s| {
                _ = edit_sent(s, "Just passed it. ETA 20 min.");
                retype(s, "Just passed it. ETA 35 min.");
                s.back();
            });
            damage_matches_full(board, "my-actions", |s| {
                let mine = edit_sent(s, "Just passed it. ETA 20 min.");
                s.discard_edit();
                s.open_actions(mine);
            });
        }
    }
}
