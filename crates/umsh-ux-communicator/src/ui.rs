//! The screens, as Buoyant views over [`State`].
//!
//! Views own what they draw: Buoyant keeps the previous frame's render tree
//! to animate from, so nothing in it may borrow the state that changed.

use crate::typeface::Typeface;
use buoyant::animation::Animation;
use buoyant::match_view;
use buoyant::view::ViewMarker;
use buoyant::view::prelude::*;
use buoyant::view::scroll_view::ScrollBarVisibility;
use embedded_graphics::pixelcolor::Rgb565;

use crate::board::Metrics;
use crate::model::{ChannelAccess, ChatKind, Ending, Overlay, Section, State};
use crate::nav::{MemberFrom, Screen, keys};
use crate::{font, theme};

mod about;
mod add_channel;
mod avatar;
mod banner;
mod battery;
mod channel;
mod channels;
mod chats;
mod clock;
mod conversation;
mod details;
mod device;
mod display;
mod enter_address;
mod exchange;
mod find;
mod gamma;
mod identity;
mod indicators;
mod join;
mod level_drag;
mod links;
mod lock;
mod lora;
mod member;
mod nearby;
mod neighbors;
mod path;
mod peer;
mod peers;
mod ping;
mod profile;
mod rail;
mod route;
mod route_edit;
mod setting;
mod setup;
mod share;
mod share_contact;
mod sheet;
mod sounds;
mod statistics;
mod status;
mod trackball;
mod typing;
mod wifi;

pub use gamma::GammaTest;
pub use setting::level_steps;
pub use typing::{picker_geometry, picker_spot};

#[cfg(all(test, feature = "gui"))]
pub(crate) use self::ending as ending_view;
/// Where a glance lies, and the picker's parts, which the engine's keep.
#[cfg(feature = "gui")]
pub(crate) use typing::{
    CARD_TOP, GLANCE_HEIGHT, GRID_INSET, PICKER_INSET, TABS_GAP, card_top, cell, cell_width,
    glance_top, grid_width, over_conversation, picker_height, rows_height, tabs_height,
};
/// The lock screen's layout, which the engine's keeps.
#[cfg(feature = "gui")]
pub(crate) mod lock_layout {
    pub(crate) use super::lock::{
        BAR_WIDTH, CARD_AVATAR, CARD_GAP, CARD_HEIGHT, CARD_WIDTH, CARDS_HEIGHT, CARDS_Y, COLUMN_X,
        COLUMN_Y, FILL_MOTION, HINT_HEIGHT, SHOWN, TIME, TIME_ALONE, TIME_HALVES, bar_x,
        below_baseline, cards_beside, cards_right, cards_x, hint_y,
    };
}
/// Buoyant's status strip, avatar, glance, banner, ending, and lock screen,
/// to test the engine's against.
#[cfg(all(test, feature = "gui"))]
pub(crate) use {
    avatar::view as avatar_view, banner::view as banner_view, lock::view as lock_view,
    status::view as status_view, typing::glance as glance_view, typing::picker as picker_view,
};

/// How much of the content past the focused row a list keeps in view, so
/// that the next row shows cut by the edge where there is one.
const LOOK_AHEAD: u32 = 12;

/// A list that scrolls with focus, with no bar: the next row showing past
/// the focused one says there is more.
fn list<V: ViewMarker>(content: V) -> ScrollView<V> {
    ScrollView::new(content)
        .with_bar_visibility(ScrollBarVisibility::Never)
        .with_focus_margin(LOOK_AHEAD)
}

/// The card that says the board is shutting down.
const SHUTTING_DOWN_WIDTH: u32 = 220;

/// How the character picker fades in and out.
pub(crate) const PICKER_MOTION: Animation =
    Animation::ease_out(core::time::Duration::from_millis(200));

/// The whole screen for `state`.
///
/// The screen's parts have fixed places, so they are laid over one another
/// and inset rather than stacked: a stack lays each child out several times
/// to learn how flexible it is, nested stacks multiply that, and on the
/// device layout is the larger part of a frame.
#[must_use]
pub fn root_view(state: &State) -> impl View<Rgb565, State> + use<> {
    ZStack::new((
        // Locked, the lock screen stands in for everything else, which is
        // not built at all until it unlocks.
        match_view!(state.lock.locked, {
            true => lock::view(state),
            false => screens(state),
        }),
        // Over everything: one slot, the topmost of what could be here.
        overlay(state)
            .map(|overlay| overlay_view(state, overlay))
            .animated(
                PICKER_MOTION,
                matches!(overlay(state), Some(Overlay::Picker)),
            ),
    ))
    .with_alignment(Alignment::TopLeading)
    .flex_infinite_width(HorizontalAlignment::Leading)
    .flex_infinite_height(VerticalAlignment::Top)
    .background_color(theme::BACKGROUND, Rectangle)
}

/// The strip and the screen on top, while unlocked. With `gui`, the engine
/// draws the strip over every screen, and Buoyant leaves its room.
fn screens(state: &State) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    #[cfg(not(feature = "gui"))]
    let strip = status::view(
        m,
        &state.status,
        state.in_setup(),
        state.keyboard.latches(),
        state
            .wall_time
            .map(|time| state.local(time).time(state.hour24())),
    );
    #[cfg(feature = "gui")]
    let strip = buoyant::view::EmptyView;
    ZStack::new((
        strip,
        match_view!(state.screen(), {
            Screen::Chats { .. } => chats_screen(state),
            Screen::Conversation { chat, .. } => conversation::view(state, *chat),
            Screen::Details { message, details, .. } => details::view(m,
                details,
                state.inbound(*message),
                state
                    .conversation
                    .as_ref()
                    .and_then(|c| state.chat(c.chat))
                    .is_some_and(|s| matches!(s.kind, ChatKind::Peer { .. })),
                details
                    .time
                    .map(|time| state.local(time).time(state.hour24())),
                &state.identifying(),
                state.spinner_phase(),
            ),
            Screen::Member {
                from,
                member,
                requested,
                confirm,
                ..
            } => member::view(m,
                member,
                *requested,
                state.shown_messages(),
                *confirm,
                match from {
                    MemberFrom::Message(_) => Some(
                        state
                            .conversation
                            .as_ref()
                            .and_then(|c| state.chat(c.chat))
                            .map_or("", |s| s.name.as_str()),
                    ),
                    MemberFrom::Chat(_) | MemberFrom::Known => None,
                },
            ),
            Screen::Join { invite, name, .. } => join::view(m, invite, name),
            Screen::Nearby { .. } | Screen::Exchange { .. } | Screen::EnterAddress { .. } =>
                add_peer(state),
            Screen::Peer { .. }
            | Screen::ShareContact { .. }
            | Screen::Route { .. }
            | Screen::Neighbors { .. }
            | Screen::Ping { .. }
            | Screen::Channel { .. } => peer_or_channel(state),
            Screen::Device { page, .. } => device::page(state, page),
            Screen::Setup { page, .. } => setup::view(state, page),
        })
        .padding(Edges::Top, m.strip),
    ))
    .with_alignment(Alignment::TopLeading)
}

/// A saved peer's screens, and a channel's.
// Kept out of line: inlined into `screens`, it grows that function past
// what the esp toolchain's Xtensa back end estimates, and LLVM aborts with
// `Unable to properly handle scavenged register for indirect jump`
// (rustc 1.95.0-nightly esp).
#[inline(never)]
fn peer_or_channel(state: &State) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    match_view!(state.screen(), {
        Screen::Peer {
            peer,
            detail,
            alias,
            confirm,
            requested,
            ..
        } => state
            .peer(*peer)
            .map(|summary| {
                let messages = state.shown_messages();
                peer::view(m, &summary, detail, alias, messages, *confirm, *requested)
            }),
        Screen::ShareContact { peer, .. } => state
            .peer(*peer)
            .map(|summary| share_contact::view(state, &summary.name)),
        // The route editor and Neighbors share one tree.
        Screen::Route { edit: Some(_), .. } | Screen::Neighbors { .. } => sheet::view(state),
        Screen::Route { peer, .. } => state
            .peer(*peer)
            .map(|summary| route::view(state, *peer, &summary)),
        Screen::Ping { peer, earlier, .. } => state
            .peer(*peer)
            .map(|summary| ping::view(state, *peer, &summary, earlier)),
        // A channel's, the only other screen sent here.
        _ => channel_screen(state),
    })
}

/// A channel's screen, while it is shown.
fn channel_screen(state: &State) -> Option<impl View<Rgb565, State> + use<>> {
    let Screen::Channel {
        chat,
        name,
        confirm,
        ..
    } = state.screen()
    else {
        return None;
    };
    state.chat(*chat).map(|summary| {
        // Only `EMERGENCY` has test messages.
        let tests = matches!(
            summary.kind,
            ChatKind::Channel {
                access: ChannelAccess::Clear
            }
        )
        .then(|| state.test_message_alerts());
        let messages = state.node.message_count(*chat);
        channel::view(state.metrics(), summary, name, tests, messages, *confirm)
    })
}

/// Add peer's screens: Nearby, an exchange in its place, and Enter an
/// address.
fn add_peer(state: &State) -> impl View<Rgb565, State> + use<> {
    match_view!(state.screen(), {
        Screen::Exchange { .. } => exchange::view(state),
        Screen::EnterAddress { text, .. } => enter_address::view(state, text),
        _ => nearby::view(state),
    })
}

/// What lies over the screen that Buoyant draws: with `gui`, the engine
/// draws them all, and Buoyant leaves the slot empty for it.
fn overlay(state: &State) -> Option<Overlay> {
    if cfg!(feature = "gui") {
        None
    } else {
        state.overlay()
    }
}

/// What lies over the screen: a banner, a glance, or the character
/// picker, none of which takes focus; or, over even the strip, what the
/// screen says as the board turns off.
fn overlay_view(state: &State, overlay: Overlay) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    match_view!(overlay, {
        Overlay::Ending(end) => ending(state.metrics(), end),
        Overlay::Picker => typing::picker(state),
        Overlay::Glance(glance) => typing::glance(m, glance),
        Overlay::Banner(notice) => banner::view(state, notice),
    })
}

/// What the screen says as the board turns off.
pub(crate) fn ending(m: &'static Metrics, ending: Ending) -> impl View<Rgb565, State> + use<> {
    match_view!(ending, {
        Ending::ShuttingDown => shutting_down(m),
        Ending::BatteryEmpty { lit } => empty_battery(lit),
    })
}

/// A card over the screen, as the board turns off as asked.
fn shutting_down(m: &'static Metrics) -> impl View<Rgb565, State> + use<> {
    VStack::new((
        Image::new(&crate::icon::POWER)
            .as_template()
            .foreground_color(theme::TEXT_SECONDARY),
        line("Shutting down", &font::SEMIBOLD, m.body, theme::TEXT),
    ))
    .with_spacing(10)
    .padding(Edges::Vertical, 20)
    .frame()
    .with_width(SHUTTING_DOWN_WIDTH)
    .background(
        Alignment::Center,
        ZStack::new((
            RoundedRectangle::new(12)
                .foreground_color(Rgb565::new(0, 0, 0))
                .offset(1, 3),
            RoundedRectangle::new(12).foreground_color(theme::MENU),
            RoundedRectangle::new(12)
                .stroked(1)
                .foreground_color(theme::MENU_LINE),
        )),
    )
    .flex_infinite_width(HorizontalAlignment::Center)
    .flex_infinite_height(VerticalAlignment::Center)
}

/// The empty battery, alone on the screen, `lit` or not as it blinks. No
/// words to translate, and no controls.
fn empty_battery(lit: bool) -> impl View<Rgb565, State> + use<> {
    lit.then(|| {
        Image::new(&crate::icon::BATTERY_EMPTY)
            .as_template()
            .foreground_color(theme::RED)
    })
    .flex_infinite_width(HorizontalAlignment::Center)
    .flex_infinite_height(VerticalAlignment::Center)
    .background_color(theme::BACKGROUND, Rectangle)
}

/// The rail and the list beside it. Turning on the rail shows each section
/// as it is reached; Find, while it is open, takes the Chats list's place.
fn chats_screen(state: &State) -> impl View<Rgb565, State> + use<> {
    let m = state.metrics();
    let focus = state.screen().focus().current();
    let shown = focus.and_then(keys::section).unwrap_or(state.section);
    let find = match state.screen() {
        Screen::Chats { find, .. } => find.as_ref().filter(|_| shown == Section::Chats),
        _ => None,
    };
    let menu = match state.screen() {
        Screen::Chats { menu, .. } => *menu,
        _ => None,
    };
    let list = match (shown, find) {
        (Section::Chats, Some(_)) => List::Find,
        (Section::Chats, None) => List::Chats,
        (Section::Peers, _) => List::Peers,
        (Section::Device, _) => List::Device,
    };
    ZStack::new((
        rail::view(m, shown, state.unread_chats()),
        match_view!(list, {
            List::Chats => chats::view(m, state.node, state.wall_time, menu),
            List::Find => find.map(|text| find::view(state, text)),
            List::Peers => peers::view(m, state.node),
            List::Device => device::view(state),
        })
        .padding(Edges::Leading, m.rail),
    ))
    .with_alignment(Alignment::TopLeading)
}

/// What shows beside the rail.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    Chats,
    Find,
    Peers,
    Device,
}

/// One line of text, cut short with an ellipsis when it does not fit, and
/// owned so the view borrows nothing.
fn label<const N: usize>(
    s: &str,
    face: &'static Typeface,
    size: u32,
    color: Rgb565,
) -> impl View<Rgb565, State> + use<N> {
    let mut owned: heapless::String<N> = heapless::String::new();
    _ = owned.push_str(umsh_grapheme::cut(s, N));
    line(owned, face, size, color)
}

/// One line of `text`, which the view holds as it is given: shared text
/// is shown without being copied.
fn line<T: AsRef<str> + Clone, C>(
    text: T,
    face: &'static Typeface,
    size: u32,
    color: Rgb565,
) -> impl View<Rgb565, C> + use<T, C> {
    Text::new(text, face)
        .with_font_size(size)
        .with_line_limit(1)
        .foreground_color(color)
}

/// How wide `text` is set in `face` at `size`, in pixels.
fn advance(text: &str, face: &'static Typeface, size: u32) -> u32 {
    let glyphs = face.face(size);
    text.chars()
        .map(|c| glyphs.glyph(c).map_or(0, |g| u32::from(g.advance)))
        .sum()
}

/// An address, in the fewest lines of equal length that each fit in
/// `width`, each line `height` tall: whole on a wide screen, and broken
/// evenly where it does not fit.
fn address(
    text: &str,
    face: &'static Typeface,
    size: u32,
    color: Rgb565,
    width: u32,
    height: u32,
) -> impl View<Rgb565, State> + use<> {
    const MOST: usize = 3;
    let advance = |s: &str| advance(s, face, size);
    let count = text.chars().count();
    let split = |lines: usize| {
        let each = count.div_ceil(lines).max(1);
        let mut parts: heapless::Vec<heapless::String<44>, MOST> = heapless::Vec::new();
        let mut chars = text.chars();
        for _ in 0..lines {
            let part: heapless::String<44> = chars.by_ref().take(each).collect();
            if !part.is_empty() {
                _ = parts.push(part);
            }
        }
        parts
    };
    let mut parts = split(1);
    for lines in 2..=MOST {
        if parts.iter().all(|p| advance(p) <= width) {
            break;
        }
        parts = split(lines);
    }
    let part = |i: usize| {
        parts.get(i).cloned().map(|p| {
            line(p, face, size, color)
                .flex_infinite_width(HorizontalAlignment::Leading)
                .frame()
                .with_height(height)
        })
    };
    VStack::new((part(0), part(1), part(2))).with_spacing(0)
}
