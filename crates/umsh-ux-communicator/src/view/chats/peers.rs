//! The Peers list: Add peer, then two lines per saved peer, most recently
//! heard first; then the Heard section, headed by Discover nearby, with the
//! nodes heard but not saved in the past day in the same rows. Backspace
//! moves to the rail.

use core::fmt::Write as _;

use umsh_embedded_gui::prelude::*;

use super::recent::band;
use crate::board::Metrics;
use crate::model::{DiscoverFilter, PeerSummary, Section, State, hops_text};
use crate::nav::{PeersMenu, keys};
use crate::view::rows::{AVATAR, Lit, ROW, RowLook, TEXT_X, action_row, add_row, bars, list_row};
use crate::view::setting::{card_beside, card_title, choice};
use crate::view::{Ui, avatar, icon, line, list};
use crate::{font, theme};

/// The lines' heights: a line of each one's type, which together fill a row.
const NAME_LINE: u32 = 24;
const ROUTE_LINE: u32 = ROW - NAME_LINE;
/// The Heard section's label, and how far its text sits from the top.
const LABEL: u32 = 26;
const LABEL_TOP: u32 = 6;
const LABEL_INSET: u32 = 10;
/// Of the list's rows that are not all one height, how many are measured.
const REMEMBERED: u16 = 8;
/// Discover nearby's card, and a heard node's menu.
const CARD_WIDTH: u32 = 220;

/// A row of the list under Add peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Saved(usize),
    Label,
    Discover,
    Heard(usize),
    /// What the section says with nothing heard.
    Empty,
}

/// The list's `index`th row under Add peer.
fn entry(state: &State, index: usize) -> Entry {
    let saved = state.node.peer_count();
    let Some(heard) = index.checked_sub(saved) else {
        return Entry::Saved(index);
    };
    match heard {
        0 => Entry::Label,
        1 => Entry::Discover,
        _ if state.node.heard_count() == 0 => Entry::Empty,
        n => Entry::Heard(n - 2),
    }
}

#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let node = state.node;
    let held = match state.peers_menu() {
        Some(PeersMenu::Heard(peer)) => Some(peer),
        _ => None,
    };
    // While only saved peers are reached, there is no Heard section.
    let rows = if state.saved_only() {
        node.peer_count()
    } else {
        node.peer_count() + 2 + node.heard_count().max(1)
    };
    list(ui, |ui| {
        add_row(ui, m, "Add peer", keys::ADD_PEER)
            .on_press(super::in_section(Section::Peers, State::open_add_peer));
        ui.list(
            rows,
            Extent::Natural {
                estimate: ROW,
                remember: REMEMBERED,
            },
            |i| match entry(state, i) {
                Entry::Saved(i) => keys::peer(node.peer_at(i).unwrap_or_default()),
                Entry::Label => keys::HEARD_LABEL,
                Entry::Discover => keys::DISCOVER,
                Entry::Heard(i) => keys::peer(node.heard_at(i).unwrap_or_default()),
                Entry::Empty => keys::HEARD_EMPTY,
            },
            |ui, i, key| match entry(state, i) {
                Entry::Saved(i) => {
                    if let Some(peer) = node.peer_at(i).and_then(|id| node.peer(id)) {
                        let id = peer.id;
                        row(ui, m, key, &peer, false)
                            .on_press(super::in_section(Section::Peers, move |s| s.open_peer(id)));
                    }
                }
                Entry::Label => label(ui, m),
                Entry::Discover => discover_row(state, ui, m),
                Entry::Heard(i) => {
                    if let Some(peer) = node.heard_at(i).and_then(|id| node.peer(id)) {
                        let id = peer.id;
                        row(ui, m, key, &peer, held == Some(id))
                            .on_press(super::in_section(Section::Peers, move |s| s.open_peer(id)))
                            .on_touch_hold(super::in_section(Section::Peers, move |s| {
                                s.open_heard_menu(id);
                            }));
                    }
                }
                Entry::Empty => {
                    line(
                        ui,
                        "Nothing heard yet",
                        &font::REGULAR,
                        m.secondary,
                        theme::TEXT_TERTIARY,
                    )
                    .pad_left(TEXT_X)
                    .fill_width()
                    .height(ROW);
                }
            },
        );
    })
    .fill_height()
    .focus_scope(Boundary::Stop)
    .on_key(|s, key| match key {
        // Back, or the arrow toward the rail.
        Key::Backspace | Key::LeftArrow => {
            s.focus_rail();
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    });
}

/// The Heard section's label.
fn label(ui: &mut Ui, m: &'static Metrics) {
    ui.text_static("Heard")
        .font(&font::BOLD, m.small)
        .color(theme::TEXT_SECONDARY)
        .lines(1)
        .pad_left(LABEL_INSET)
        .pad_top(LABEL_TOP)
        .fill_width()
        .height(LABEL);
}

/// Discover nearby: dimmed, and counting down, until it may ask again.
fn discover_row(state: &State, ui: &mut Ui, m: &'static Metrics) {
    let wait = state.node.discovery_wait();
    let mut again: heapless::String<16> = heapless::String::new();
    if let Some(seconds) = wait {
        _ = write!(again, "Again in {seconds}s");
    }
    let waiting = wait.map(|_| again.as_str());
    action_row(
        ui,
        m,
        "Discover nearby",
        keys::DISCOVER,
        &icon::DISCOVER,
        waiting,
    )
    .on_press(super::in_section(Section::Peers, State::open_discover));
}

/// A peer's row: their avatar, then their name over how far away they are,
/// lit while `held` by their menu. A peer not known to be anywhere has
/// their name alone, in the middle. One that answered Discover nearby has
/// when it was heard in the accent while the ask waits.
#[inline(never)]
fn row<'u>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    key: FocusKey,
    peer: &PeerSummary,
    held: bool,
) -> crate::view::Node<'u, kind::Button> {
    let look = RowLook {
        lit: Lit::Held(held),
        ..RowLook::default()
    };
    let heard_color = if peer.answered {
        theme::ACCENT
    } else {
        theme::TEXT_TERTIARY
    };
    list_row(ui, key, look, |ui, _| {
        ui.column(|ui| {
            let name = if peer.hops.is_some() { NAME_LINE } else { ROW };
            band(ui, name, |ui| {
                ui.row(|ui| {
                    line(ui, peer.name.as_str(), &font::SEMIBOLD, m.body, theme::TEXT);
                    ui.spacer();
                    line(
                        ui,
                        peer.heard.as_str(),
                        &font::SEMIBOLD,
                        m.small,
                        heard_color,
                    )
                    .no_shrink();
                })
                .gap(4)
                .align_children(Align::Center)
                .pad_right(10)
                .fill_width();
            });
            if let Some(hops) = peer.hops {
                band(ui, ROUTE_LINE, |ui| {
                    ui.row(|ui| {
                        if let Some(lit) = peer.signal.filter(|_| hops == 1) {
                            bars(ui, lit, theme::GREEN);
                        }
                        line(
                            ui,
                            hops_text(hops).as_str(),
                            &font::REGULAR,
                            m.secondary,
                            theme::TEXT_TERTIARY,
                        );
                    })
                    .gap(6)
                    .align_children(Align::Center);
                });
            }
        })
        .pad_left(TEXT_X)
        .fill_width()
        .height(ROW);
        ui.stack(|ui| avatar(ui, &peer.avatar, AVATAR))
            .width(TEXT_X)
            .fill_height()
            .align_children(Alignment::CENTER)
            .align(Alignment::LEFT);
    })
}

/// What is open over the Peers list: whom Discover nearby is to ask, in
/// the middle, or a heard node's menu, at the trailing edge. Backspace,
/// and a touch outside it, close either back to its row.
#[inline(never)]
pub(super) fn menu(state: &State, ui: &mut Ui, menu: PeersMenu) {
    let m = state.metrics();
    let side = match menu {
        PeersMenu::Discover => Align::Center,
        PeersMenu::Heard(_) => Align::End,
    };
    card_beside(
        ui,
        m,
        CARD_WIDTH,
        side,
        m.rail,
        State::close_peers_menu,
        |ui| match menu {
            PeersMenu::Discover => {
                card_title(ui, m, "Discover nearby");
                for (i, filter) in DiscoverFilter::EACH.into_iter().enumerate() {
                    choice(
                        ui,
                        m,
                        filter.label(),
                        keys::discover_choice(i),
                        theme::TEXT,
                        None,
                    )
                    .on_press(move |s: &mut State| s.discover(filter));
                }
            }
            PeersMenu::Heard(peer) => {
                choice(ui, m, "Message", keys::HEARD_MESSAGE, theme::TEXT, None)
                    .on_press(State::message_heard);
                choice(ui, m, "Save peer", keys::HEARD_SAVE, theme::TEXT, None)
                    .on_press(State::save_heard);
                if state.heard_place(peer).is_some() {
                    choice(ui, m, "Show on map", keys::HEARD_MAP, theme::TEXT, None)
                        .on_press(State::show_heard_on_map);
                }
            }
        },
    );
}
