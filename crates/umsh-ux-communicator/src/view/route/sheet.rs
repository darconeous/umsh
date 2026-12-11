//! The route editor, a repeater's Neighbors, and Add hop: a header over
//! one list of rows, each a button pressed through
//! [`State::press_sheet`], and what opens over the editor.
//!
//! Which row is where is the navigation's ([`RouteDraft::row`],
//! [`listing_row`], [`PickRows`]), so that a press and the row drawn always
//! agree. A row that says something rather than doing it is a
//! [`Role::Pointer`]: a finger reaches it, and the wheel passes it over.
//!
//! The editor lists this device, the hops, Add hop and how far the route
//! floods past them on the rail, and the peer, then Ping along route, Hold
//! for, and Save. A press on a hop opens Move and Remove; a lifted hop
//! rides the wheel until a press puts it down. Then flood and Hold for
//! change by turning once pressed (`input.rs` takes those turns). Nothing
//! reaches the node before Save, and Backspace with changes asks.
//!
//! Neighbors lists what a repeater reports hearing, as last read: each
//! one's name, how the repeater heard it and how long ago, and how far
//! from it, then Load more and Refresh. Add hop lists in the same rows,
//! and adds the known repeaters and the repeater hints typed text fixes in
//! rows of their own, narrowed by what is typed.

use heapless::{String, Vec};
use umsh_embedded_gui::Font;
use umsh_embedded_gui::prelude::*;

use super::path::{self, AVATAR, Half, INSET, NAME_X, NODE};
use crate::avatar::AvatarStyle;
use crate::board::Metrics;
use crate::model::{
    Listed, Listing, ListingAsk, MAX_PATH, Node as Mesh, PeerId, PingView, State, flood_text,
};
use crate::nav::{
    Adjust, EditOver, EditRow, ListRow, PickRow, PickRows, RouteDraft, SHEET_ROWS, Screen, keys,
    listing_row, listing_rows,
};
use crate::peer_text::{HOLD_LABELS, bar_color, lit, read_text, reading};
use crate::view::header::{about, titled};
use crate::view::rows::bars;
use crate::view::setting::{Frame, card, choice, framed, titled_page};
use crate::view::{Node, Ui, avatar, icon, line, rule, spinner};
use crate::{font, theme};

/// A repeater's row in a listing: its name, then how the repeater heard it.
const NEIGHBOR: u32 = 44;
/// A label over rows.
const LABEL: u32 = 26;
/// How long a repeater goes unheard before its row fades, in minutes.
const STALE_MIN: u16 = 6 * 60;
/// The room a name leaves for the words at its end.
const END_WORDS: u32 = 96;
/// Between a row's pieces.
const GAP: u32 = 8;
/// Add hop's field, while text is typed into it, and its corners.
const FIELD: u32 = 28;
const FIELD_RADIUS: u32 = 14;
/// A hop's menu, and what leaving with changes asks, which says more.
const MENU_WIDTH: u32 = 220;
const LEAVE_WIDTH: u32 = 300;
/// The hollow dots of the flood row, and Add hop's plus.
const DOT: u32 = 6;
const PLUS: u32 = 24;

/// How the latest ping along the route being edited went, as its row says.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pinged {
    /// None went along it as it stands.
    Not,
    Waiting,
    NoReply,
    /// Answered, in this many milliseconds.
    Reply(u32),
    /// Answered, but only by flooding once the route failed.
    Flooded,
}

/// What the sheet lists the rows of.
enum Source<'a> {
    /// A route being chosen to `peer`.
    Edit {
        draft: &'a RouteDraft,
        peer: PeerId,
        pinged: Pinged,
        adjusting: Option<Adjust>,
    },
    /// What the repeater at `repeater` reports hearing.
    Listing {
        repeater: &'a str,
        listing: Option<Listing>,
        /// The bare hints asked who they are, still waited for.
        identifying: Vec<[u8; 2], MAX_PATH>,
        /// Only saved peers are reached: a bare hint is not asked who
        /// it is.
        saved_only: bool,
    },
    /// Add hop: what the last hop of the route being edited reports
    /// hearing, as `heard` labels it, and the rest it offers.
    Pick {
        repeater: &'a str,
        /// What is typed, which the field at the top shows.
        find: &'a str,
        rows: PickRows,
        heard: String<32>,
    },
}

impl Source<'_> {
    fn count(&self) -> usize {
        match self {
            Self::Edit { draft, .. } => draft.rows(),
            Self::Listing { listing, .. } => listing_rows(listing.as_ref()),
            Self::Pick { rows, .. } => rows.len(),
        }
        .min(SHEET_ROWS)
    }

    /// The row at `index`'s key: a row that does something keeps its own,
    /// which the navigation asks focus for by.
    fn key(&self, index: usize) -> FocusKey {
        match self {
            Self::Edit { draft, .. } => match draft.row(index) {
                Some(EditRow::Hop(hop)) => keys::path(hop),
                Some(EditRow::Add) => keys::ROUTE_ADD,
                Some(EditRow::Flood) => keys::ROUTE_FLOOD,
                Some(EditRow::Ping) => keys::ROUTE_PING_ALONG,
                Some(EditRow::Hold) => keys::ROUTE_HOLD,
                Some(EditRow::Save) => keys::ROUTE_SAVE,
                Some(EditRow::You | EditRow::Peer) | None => keys::sheet(index),
            },
            Self::Listing { listing, .. } => match listing_row(listing.as_ref(), index) {
                Some(ListRow::Neighbor(at)) => keys::neighbor(at),
                Some(ListRow::More) => keys::NEIGHBORS_MORE,
                Some(ListRow::Refresh) => keys::NEIGHBORS_REFRESH,
                Some(ListRow::Read | ListRow::Said) | None => keys::sheet(index),
            },
            Self::Pick { rows, .. } => rows.key(index).0,
        }
    }
}

/// The route editor, Neighbors, or Add hop, whichever `state` shows:
/// nothing where its peer is gone.
#[inline(never)]
pub(super) fn view(state: &State, ui: &mut Ui) {
    let m = state.metrics();
    let node = state.node;
    let mut title: String<16> = String::new();
    let mut about_text: String<32> = String::new();
    let (source, over, step) = match state.screen() {
        Screen::Route {
            peer,
            edit: Some(draft),
            ..
        } => {
            let Some(summary) = state.peer(*peer) else {
                return;
            };
            let pinged = if draft.pinged {
                match node.ping_view(*peer) {
                    Some(PingView::Reply(reply)) if reply.flooded => Pinged::Flooded,
                    Some(PingView::Reply(reply)) => Pinged::Reply(reply.round_trip_ms),
                    Some(PingView::NoReply) => Pinged::NoReply,
                    Some(PingView::Waiting) | None => Pinged::Waiting,
                }
            } else {
                Pinged::Not
            };
            _ = title.push_str("Edit route");
            _ = about_text.push_str(umsh_grapheme::cut(summary.name.as_str(), 32));
            (
                Source::Edit {
                    draft,
                    peer: *peer,
                    pinged,
                    adjusting: state.adjusting_route(),
                },
                draft.over,
                NODE,
            )
        }
        Screen::Neighbors {
            repeater,
            pick: Some(pick),
            ..
        } => {
            let (Some(rows), Some(draft)) = (state.pick_rows(), state.pick_draft()) else {
                return;
            };
            let hops = draft.hints();
            let last = hops.last().and_then(|&hint| node.repeater(hint));
            let last = last
                .as_ref()
                .map(|last| umsh_grapheme::cut(last.name.as_str(), 22));
            _ = core::fmt::write(&mut title, format_args!("Add hop {}", hops.len() + 1));
            let mut heard: String<32> = String::new();
            match last {
                Some(last) => {
                    _ = core::fmt::write(&mut about_text, format_args!("after {last}"));
                    _ = core::fmt::write(&mut heard, format_args!("Heard by {last}"));
                }
                None => _ = heard.push_str("Heard here"),
            }
            (
                Source::Pick {
                    repeater,
                    find: &pick.find,
                    rows,
                    heard,
                },
                None,
                NEIGHBOR,
            )
        }
        Screen::Neighbors { repeater, .. } => {
            if let Some(member) = node.known_member(repeater) {
                _ = about_text.push_str(umsh_grapheme::cut(&member.sender.name, 32));
            }
            _ = title.push_str("Neighbors");
            (
                Source::Listing {
                    repeater,
                    listing: node.listing(repeater),
                    identifying: state.identifying(),
                    saved_only: state.saved_only(),
                },
                None,
                NEIGHBOR,
            )
        }
        _ => return,
    };
    let phase = state.spinner_phase();
    // What Enter in Add hop's field adds, while it has focus: the top row
    // past it.
    let top = match &source {
        Source::Pick { rows, .. } if ui.interaction(keys::PICK_FIELD).focused => rows.top(),
        _ => None,
    };
    let head = |ui: &mut Ui| {
        titled(ui, m, &title, theme::TEXT, None, State::back, |ui| {
            if !about_text.is_empty() {
                about(ui, m, about_text.as_str());
            }
        });
    };
    let back = |s: &mut State| {
        // Add hop takes back what was typed first.
        if !s.unfind_hop() {
            s.back();
        }
    };
    titled_page(ui, head, back, step, |ui| {
        ui.list(
            source.count(),
            Extent::Natural {
                estimate: step,
                remember: SHEET_ROWS as u16,
            },
            |i| source.key(i),
            |ui, i, key| {
                let look = Look {
                    m,
                    node,
                    index: i,
                    key,
                    phase,
                    tint: top == Some(i),
                };
                match &source {
                    Source::Edit {
                        draft,
                        peer,
                        pinged,
                        adjusting,
                    } => edit_row(ui, state, look, draft, *peer, *pinged, *adjusting),
                    Source::Listing {
                        repeater,
                        listing,
                        identifying,
                        saved_only,
                    } => listing_row_view(
                        ui,
                        look,
                        repeater,
                        listing.as_ref(),
                        identifying,
                        *saved_only,
                    ),
                    Source::Pick {
                        repeater,
                        find,
                        rows,
                        heard,
                    } => pick_row(ui, look, repeater, find, rows, heard),
                }
            },
        );
    })
    // Add hop narrows by what is typed.
    .on_key(|s, key| match key {
        Key::Character(c)
            if (c.is_alphanumeric() || matches!(c, ' ' | '.' | '\'' | '-')) && s.find_hop(c) =>
        {
            KeyResponse::Handled
        }
        _ => KeyResponse::Ignored,
    });
    if let Some(over) = over {
        over_card(ui, m, over);
    }
}

/// What every row is built with: where it is in the list, its key, the
/// spinner's phase, and whether it is the row Enter in Add hop's field
/// adds.
#[derive(Clone, Copy)]
struct Look {
    m: &'static Metrics,
    node: &'static dyn Mesh,
    index: usize,
    key: FocusKey,
    phase: u8,
    tint: bool,
}

impl Look {
    /// `row` pressed through the sheet; passed over by the wheel unless it
    /// is `focusable`.
    fn press(self, row: Node<'_, kind::Button>, focusable: bool) {
        let Self { index, key, .. } = self;
        row.when(!focusable, |row| row.role(Role::Pointer))
            .on_press(move |s: &mut State| s.press_sheet(index, key));
    }
}

/// The editor's row at `look.index`.
#[inline(never)]
fn edit_row(
    ui: &mut Ui,
    state: &State,
    look: Look,
    draft: &RouteDraft,
    peer: PeerId,
    pinged: Pinged,
    adjusting: Option<Adjust>,
) {
    let m = look.m;
    match draft.row(look.index) {
        Some(EditRow::Hop(hop)) => {
            let lifted = draft.lifted.is_some_and(|(now, _)| usize::from(now) == hop);
            hop_row(ui, look, draft.hints().get(hop).copied(), lifted);
        }
        Some(EditRow::Add) => setting(ui, look, "Add hop", Value::Add, false, true, true),
        Some(EditRow::Flood) => {
            // Past no repeater, the flood starts here.
            let name = if draft.hints().is_empty() {
                "Flood"
            } else {
                "Then flood"
            };
            let active = adjusting == Some(Adjust::Flood);
            setting(
                ui,
                look,
                name,
                Value::Flood(draft.flood),
                active,
                false,
                true,
            );
        }
        Some(EditRow::Peer) => {
            let Some(summary) = state.peer(peer) else {
                return;
            };
            let row = ui.button(look.key, |ui, _| {
                let above = Half::flood(draft.flood > 0);
                path::end(ui, m, &summary.avatar, &summary.name, theme::TEXT, above);
            });
            look.press(row, false);
        }
        Some(EditRow::Ping) => {
            setting(
                ui,
                look,
                "Ping along route",
                Value::Ping(pinged),
                false,
                false,
                false,
            );
        }
        Some(EditRow::Hold) => {
            let active = adjusting == Some(Adjust::Hold);
            setting(
                ui,
                look,
                "Hold for",
                Value::Hold(draft.hold),
                active,
                false,
                false,
            );
        }
        Some(EditRow::Save) => setting(ui, look, "Save", Value::None, false, true, false),
        Some(EditRow::You) | None => {
            let row = ui.button(look.key, |ui, _| path::you(ui, m));
            look.press(row, false);
        }
    }
}

/// What a row of the editor reads at its end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    None,
    /// Add hop's plus, on the rail.
    Add,
    Flood(u8),
    /// Which of [`HOLD_CHOICES`](crate::nav::HOLD_CHOICES).
    Hold(u8),
    Ping(Pinged),
}

/// A row of the editor past its hops, called `name`, reading `value`:
/// lit in the accent where it is what the editor is for (`accent`),
/// changed by turning while `active`, and drawn on the rail (`on_rail`),
/// its mark in the avatars' column.
#[inline(never)]
fn setting(
    ui: &mut Ui,
    look: Look,
    name: &'static str,
    value: Value,
    active: bool,
    accent: bool,
    on_rail: bool,
) {
    let m = look.m;
    let mut text: String<16> = String::new();
    let mut color = theme::TEXT_SECONDARY;
    let mut check = false;
    let mut chevron = false;
    match value {
        Value::None | Value::Add => {}
        Value::Flood(hops) => _ = text.push_str(&flood_text(hops)),
        Value::Hold(hold) => {
            _ = text.push_str(HOLD_LABELS[usize::from(hold).min(HOLD_LABELS.len() - 1)]);
        }
        Value::Ping(Pinged::Not | Pinged::Waiting) => chevron = true,
        Value::Ping(Pinged::NoReply) => {
            _ = text.push_str("No reply");
            color = theme::RED;
        }
        Value::Ping(Pinged::Flooded) => {
            _ = text.push_str("Flooded");
            color = theme::AMBER;
        }
        Value::Ping(Pinged::Reply(ms)) => {
            _ = core::fmt::write(
                &mut text,
                format_args!("{}.{} s", ms / 1000, ms % 1000 / 100),
            );
            color = theme::GREEN;
            check = true;
        }
    }
    let flooding = matches!(value, Value::Flood(1..));
    let add = value == Value::Add;
    let (value_face, value_color) = if active {
        (&font::BOLD, theme::TEXT)
    } else {
        (&font::REGULAR, color)
    };
    ui.stack(|ui| {
        if on_rail {
            path::rail(ui, NODE, (Half::On, Half::flood(flooding)));
        }
        let row = framed(
            ui,
            look.key,
            Frame::new(NODE),
            |ui, focused| {
                let face = if focused || accent {
                    &font::BOLD
                } else {
                    &font::REGULAR
                };
                let name_color = if accent { theme::ACCENT } else { theme::TEXT };
                ui.stack(|ui| {
                    ui.row(|ui| {
                        line(ui, name, face, m.body, name_color);
                        ui.spacer();
                        if active {
                            arrows(ui);
                        }
                        if check {
                            ui.mask(&icon::CHECK).color(theme::GREEN);
                        }
                        if !text.is_empty() {
                            line(ui, text.as_str(), value_face, m.secondary, value_color);
                        }
                        if chevron {
                            ui.mask(&icon::CHEVRON).color(theme::TEXT_TERTIARY);
                        }
                    })
                    .gap(GAP)
                    .align_children(Align::Center)
                    .pad_left(if on_rail { NAME_X - INSET } else { 0 })
                    .fill_width();
                    // The flood past the last hop: dots on the rail, one
                    // when off; or Add hop's plus.
                    if on_rail {
                        ui.stack(|ui| {
                            if add {
                                ui.stack(|ui| {
                                    ui.circle().fill(theme::BACKGROUND).size(PLUS, PLUS);
                                    ui.mask(&icon::ADD_HOP).color(theme::ACCENT);
                                })
                                .align_children(Alignment::CENTER);
                            } else {
                                dots(ui, flooding);
                            }
                        })
                        .width(AVATAR)
                        .align_children(Alignment::CENTER)
                        .align(Alignment::LEFT);
                    }
                })
                .fill_width();
            },
            |_| {},
        );
        look.press(row, true);
    })
    .fill_width()
    .height(NODE);
}

/// The dots of the flood row: three while the route floods past its last
/// hop, one when it does not.
fn dots(ui: &mut Ui, flooding: bool) {
    let color = if flooding {
        theme::TEXT_TERTIARY
    } else {
        theme::LINE
    };
    ui.column(|ui| {
        for _ in 0..if flooding { 3 } else { 1 } {
            ui.circle().border(1, color).size(DOT, DOT);
        }
    })
    .gap(2);
}

/// Up over down, in the accent: turning moves what has them.
fn arrows(ui: &mut Ui) {
    ui.column(|ui| {
        ui.mask(&icon::UP).color(theme::ACCENT);
        ui.mask(&icon::DOWN).color(theme::ACCENT);
    });
}

/// A hop of the route, `hint`: the node it most plausibly is, on the rail,
/// and a grip, or arrows while it is `lifted`.
#[inline(never)]
fn hop_row(ui: &mut Ui, look: Look, hint: Option<[u8; 2]>, lifted: bool) {
    let m = look.m;
    // Named as it is built, so that nothing holds the repeater.
    let repeater = hint.and_then(|hint| look.node.repeater(hint));
    ui.stack(|ui| {
        path::rail(ui, NODE, (Half::On, Half::On));
        let row = framed(
            ui,
            look.key,
            Frame::new(NODE),
            |ui, focused| {
                let face = if focused || lifted {
                    &font::SEMIBOLD
                } else {
                    &font::REGULAR
                };
                ui.stack(|ui| {
                    ui.row(|ui| {
                        if let Some(repeater) = &repeater {
                            line(ui, &*repeater.name, face, m.body, theme::TEXT);
                        }
                        ui.spacer();
                        if lifted {
                            arrows(ui);
                        } else {
                            let grip = if focused {
                                theme::TEXT_TERTIARY
                            } else {
                                theme::LINE
                            };
                            ui.mask(&icon::GRIP).color(grip);
                        }
                    })
                    .gap(GAP)
                    .align_children(Align::Center)
                    .pad_left(NAME_X - INSET)
                    .fill_width();
                    if let Some(repeater) = &repeater {
                        ui.stack(|ui| avatar(ui, &repeater.avatar, AVATAR))
                            .align(Alignment::LEFT);
                    }
                })
                .fill_width();
            },
            |_| {},
        );
        look.press(row, true);
    })
    .fill_width()
    .height(NODE);
}

/// Neighbors' row at `look.index`, of what `repeater` reports hearing.
#[inline(never)]
fn listing_row_view(
    ui: &mut Ui,
    look: Look,
    repeater: &str,
    listing: Option<&Listing>,
    identifying: &[[u8; 2]],
    saved_only: bool,
) {
    let asking = listing.and_then(|listing| listing.asking);
    match listing_row(listing, look.index) {
        Some(ListRow::Read) => match listing.and_then(|listing| listing.read_ms_ago) {
            Some(ms) => label(ui, look, &read_text(ms), None),
            None => note(ui, look, "Not read", None, theme::TEXT_TERTIARY),
        },
        Some(ListRow::Neighbor(at)) => {
            let Some(listed) = look.node.listed(repeater, at) else {
                return;
            };
            let end = match (listed.address.is_some(), identifying.contains(&listed.hint)) {
                (true, _) => End::Open,
                (false, false) if saved_only => End::Nothing,
                (false, false) => End::Lookup,
                (false, true) => End::Asking,
            };
            neighbor(ui, look, &listed, end, true);
        }
        Some(ListRow::Said) => said(ui, look, listing),
        Some(ListRow::More) => {
            let count = listing.map(|listing| (listing.count, listing.total));
            text_row(
                ui,
                look,
                "Load more",
                count,
                asking == Some(ListingAsk::More),
            );
        }
        Some(ListRow::Refresh) => {
            text_row(ui, look, "Refresh", None, asking == Some(ListingAsk::Top));
        }
        None => {}
    }
}

/// Add hop's row at `look.index`.
#[inline(never)]
fn pick_row(ui: &mut Ui, look: Look, repeater: &str, find: &str, rows: &PickRows, heard: &str) {
    let index = look.index;
    let listing = rows.listing.as_ref();
    let asking = listing.and_then(|listing| listing.asking);
    let in_path = rows.in_path(index);
    match rows.row(index) {
        Some(PickRow::Field) => field(ui, look, find, rows.found.unwrap_or(0)),
        Some(PickRow::Heard) => {
            let read = match listing.and_then(|listing| listing.read_ms_ago) {
                Some(ms) => read_text(ms),
                None => String::try_from("Not read").unwrap_or_default(),
            };
            label(ui, look, heard, Some(&read));
        }
        Some(PickRow::Neighbor(at)) => {
            let Some(listed) = look.node.listed(repeater, usize::from(at)) else {
                return;
            };
            let end = if rows.peer_at == Some(at) {
                End::Finish
            } else if in_path {
                End::InPath
            } else {
                End::Nothing
            };
            neighbor(ui, look, &listed, end, rows.key(index).1);
        }
        Some(PickRow::Said) => said(ui, look, listing),
        Some(PickRow::More) => {
            let count = listing.map(|listing| (listing.count, listing.total));
            text_row(
                ui,
                look,
                "Load more",
                count,
                asking == Some(ListingAsk::More),
            );
        }
        Some(PickRow::Refresh) => {
            text_row(ui, look, "Refresh", None, asking == Some(ListingAsk::Top));
        }
        Some(PickRow::Known) => label(ui, look, "Known repeaters", None),
        Some(PickRow::KnownAt(at, _)) => {
            let Some(known) = look.node.known_repeater(usize::from(at)) else {
                return;
            };
            let named = Named {
                name: &known.name,
                avatar: &known.avatar,
                about: "",
                age: &known.age,
                hint: false,
                in_path,
            };
            node_row(ui, look, named, rows.key(index).1);
        }
        Some(PickRow::Hints) => {
            let text = if rows.hints.len() > 1 {
                "Repeater hints"
            } else {
                "Repeater hint"
            };
            label(ui, look, text, None);
        }
        Some(PickRow::Hint(at)) => {
            let Some(read) = rows.hints.get(usize::from(at)) else {
                return;
            };
            let Some(repeater) = look.node.repeater(read.hint) else {
                return;
            };
            let known = repeater.address.is_some();
            let [high, low] = read.hint;
            let mut about: String<24> = String::new();
            _ = if rows.hints.len() > 1 {
                let how = if read.hex { "Hex" } else { "Prefix" };
                core::fmt::write(&mut about, format_args!("{how} \u{B7} {high:02X}{low:02X}"))
            } else if known {
                core::fmt::write(&mut about, format_args!("{high:02X}{low:02X}"))
            } else {
                core::fmt::write(
                    &mut about,
                    format_args!("{high:02X}{low:02X} \u{B7} Unknown node"),
                )
            };
            let name = umsh_grapheme::cut(&repeater.name, 24);
            let named = Named {
                name,
                avatar: &repeater.avatar,
                about: &about,
                age: "",
                hint: !known,
                in_path,
            };
            node_row(ui, look, named, rows.key(index).1);
        }
        None => {}
    }
}

/// A label over rows, saying `text`, and what `end` says at its end.
fn label(ui: &mut Ui, look: Look, text: &str, end: Option<&str>) {
    let m = look.m;
    let row = ui.button(look.key, |ui, _| {
        ui.row(|ui| {
            line(ui, text, &font::BOLD, m.small, theme::TEXT_SECONDARY);
            ui.spacer();
            if let Some(end) = end {
                line(ui, end, &font::REGULAR, m.small, theme::TEXT_TERTIARY);
            }
        })
        .align_children(Align::Center)
        .pad_left(INSET)
        .pad_right(14)
        .pad_top(6)
        .fill_width()
        .align(Alignment::LEFT);
    });
    look.press(row.fill_width().height(LABEL), false);
}

/// In the rows' place, `title` in `color`, and `why` under it.
fn note(ui: &mut Ui, look: Look, title: &str, why: Option<&str>, color: Rgb565) {
    let m = look.m;
    let row = ui.button(look.key, |ui, _| {
        ui.column(|ui| {
            let face = if why.is_some() {
                &font::BOLD
            } else {
                &font::REGULAR
            };
            line(ui, title, face, m.body, color);
            if let Some(why) = why {
                line(ui, why, &font::REGULAR, m.small, theme::TEXT_TERTIARY);
            }
        })
        .gap(2)
        .align_children(Align::Start)
        .pad_left(NAME_X)
        .fill_width()
        .align(Alignment::LEFT);
        rule(ui, NAME_X);
    });
    look.press(row.fill_width().height(NEIGHBOR), false);
}

/// What a listing says in place of its rows: that the repeater did not
/// answer, or that it listed nobody.
fn said(ui: &mut Ui, look: Look, listing: Option<&Listing>) {
    if listing.is_some_and(|listing| listing.no_answer) {
        let why = "Out of reach, or it keeps no neighbor list";
        note(ui, look, "No answer", Some(why), theme::AMBER);
    } else {
        note(ui, look, "None", None, theme::TEXT_TERTIARY);
    }
}

/// What a repeater's row shows at its end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    /// A known node, whose page a press opens.
    Open,
    /// A bare hint, which a press asks who it is.
    Lookup,
    /// Who the bare hint is was asked, and is waited for.
    Asking,
    /// Add hop's peer, beside whom the route ends.
    Finish,
    /// Already a hop of the route being edited.
    InPath,
    Nothing,
}

/// What a row shows at its end, by [`End`].
fn end_view<'u>(
    ui: &'u mut Ui,
    m: &'static Metrics,
    end: End,
    phase: u8,
) -> Node<'u, kind::Linear> {
    ui.row(|ui| match end {
        End::Open => _ = ui.mask(&icon::CHEVRON).color(theme::TEXT_TERTIARY),
        End::Lookup => _ = ui.mask(&icon::SEARCH).color(theme::ACCENT),
        End::Asking => spinner(ui, phase),
        End::Finish => _ = line(ui, "Finish here", &font::BOLD, m.secondary, theme::ACCENT),
        End::InPath => {
            _ = line(
                ui,
                "In path",
                &font::BOLD,
                m.secondary,
                theme::TEXT_TERTIARY,
            );
        }
        End::Nothing => {}
    })
}

/// A repeater the repeater reported, `listed`: its avatar and name, then
/// the bars and the reading (or that a bridge carried it), how long ago,
/// and how far from the repeater, and `end`. Focus lands on it only when
/// `focusable`: never on one already on the route.
#[inline(never)]
fn neighbor(ui: &mut Ui, look: Look, listed: &Listed, end: End, focusable: bool) {
    let m = look.m;
    let stale = listed.heard_min.is_some_and(|min| min >= STALE_MIN) || end == End::InPath;
    // "Finish here" and "In path" sit on the name's line, which keeps
    // clear of them; the icons sit centered across both lines.
    let worded = matches!(end, End::Finish | End::InPath);
    let frame = Frame::new(NEIGHBOR).rule_inset(NAME_X).tint(look.tint);
    let row = framed(
        ui,
        look.key,
        frame,
        |ui, focused| {
            let face = if focused {
                &font::SEMIBOLD
            } else {
                &font::REGULAR
            };
            let color = if stale {
                theme::TEXT_TERTIARY
            } else {
                theme::TEXT
            };
            ui.stack(|ui| {
                ui.column(|ui| {
                    line(ui, &*listed.name, face, m.body, color).pad_right(if worded {
                        END_WORDS
                    } else {
                        0
                    });
                    ui.row(|ui| {
                        if let Some(signal) = listed.signal {
                            let lit = lit(signal);
                            let lit_color = if stale {
                                theme::TEXT_TERTIARY
                            } else {
                                bar_color(lit)
                            };
                            bars(ui, lit, lit_color);
                        }
                        let text = reading(listed.signal, listed.heard_min, listed.distance_m);
                        line(
                            ui,
                            text.as_str(),
                            &font::REGULAR,
                            m.small,
                            theme::TEXT_TERTIARY,
                        );
                    })
                    .gap(6)
                    .align_children(Align::Center);
                })
                .gap(2)
                .align_children(Align::Start)
                .pad_left(NAME_X - INSET)
                .fill_width()
                // Taller than the row (the Pager's), the lines start at
                // its top rather than centered past it.
                .when(overflows(m), |lines| lines.height(NEIGHBOR - 2));
                if worded {
                    end_view(ui, m, end, look.phase)
                        .margin_top(2)
                        .align(Alignment::TOP_RIGHT);
                } else {
                    end_view(ui, m, end, look.phase).align(Alignment::RIGHT);
                }
                ui.stack(|ui| avatar(ui, &listed.avatar, AVATAR))
                    .align(Alignment::LEFT);
            })
            .fill_width();
        },
        |_| {},
    );
    look.press(row, focusable);
}

/// Whether a repeater's two lines are taller than its row, on `m`'s board.
fn overflows(m: &Metrics) -> bool {
    let name = font::REGULAR.line(m.body).height();
    let reading = font::REGULAR.line(m.small).height();
    name + 2 + reading > NEIGHBOR - 2
}

/// A known repeater, or a repeater hint typed text fixes, as Add hop's row
/// draws it.
struct Named<'a> {
    name: &'a str,
    avatar: &'a AvatarStyle,
    /// What follows the name, such as how the hint was read.
    about: &'a str,
    /// How long ago it was heard, such as `2h`.
    age: &'a str,
    /// Named by its hint, in the face addresses are written in.
    hint: bool,
    in_path: bool,
}

/// A known repeater's row, or a repeater hint's: its avatar and name, what
/// follows it, and how long ago it was heard, or that it is already on the
/// route.
#[inline(never)]
fn node_row(ui: &mut Ui, look: Look, named: Named<'_>, focusable: bool) {
    let m = look.m;
    let frame = Frame::new(NODE).rule_inset(NAME_X).tint(look.tint);
    let row = framed(
        ui,
        look.key,
        frame,
        |ui, focused| {
            let face = match (named.hint, focused) {
                (true, true) => &font::MONO_BOLD,
                (true, false) => &font::MONO,
                (false, true) => &font::SEMIBOLD,
                (false, false) => &font::REGULAR,
            };
            let color = if named.in_path {
                theme::TEXT_TERTIARY
            } else {
                theme::TEXT
            };
            ui.stack(|ui| {
                ui.row(|ui| {
                    line(ui, named.name, face, m.body, color).no_shrink();
                    if !named.about.is_empty() {
                        line(
                            ui,
                            named.about,
                            &font::REGULAR,
                            m.small,
                            theme::TEXT_TERTIARY,
                        );
                    }
                    ui.spacer();
                    if named.in_path {
                        end_view(ui, m, End::InPath, 0);
                    } else if !named.age.is_empty() {
                        line(ui, named.age, &font::MEDIUM, m.small, theme::TEXT_TERTIARY);
                    }
                })
                .gap(GAP)
                .align_children(Align::Center)
                .pad_left(NAME_X - INSET)
                .fill_width();
                ui.stack(|ui| avatar(ui, named.avatar, AVATAR))
                    .align(Alignment::LEFT);
            })
            .fill_width();
        },
        |_| {},
    );
    look.press(row, focusable);
}

/// Add hop's field, while text is typed into it: a magnifier, what is
/// typed and the caret, and how many rows it finds. A button drawn as a
/// field being edited: what is typed reaches the page, and Enter adds the
/// top row past it.
#[inline(never)]
fn field(ui: &mut Ui, look: Look, find: &str, found: usize) {
    let m = look.m;
    let row = ui.button(look.key, |ui, _| {
        // The line centered as a whole in the pill: each
        // piece centered in the pill apart rounds otherwise.
        ui.stack(|ui| {
            ui.row(|ui| {
                ui.mask(&icon::SEARCH).color(theme::TEXT_SECONDARY);
                line(ui, find, &font::MONO, m.body, theme::TEXT).no_shrink();
                ui.rect().fill(theme::ACCENT).size(2, m.body);
                ui.spacer();
                line(
                    ui,
                    format_args!("{found} found"),
                    &font::MEDIUM,
                    m.small,
                    theme::TEXT_TERTIARY,
                );
            })
            .gap(6)
            .align_children(Align::Center)
            .pad_left(6)
            .pad_right(12)
            .fill_width();
        })
        .align_children(Alignment::CENTER)
        .fill_width()
        .height(FIELD)
        .radius(FIELD_RADIUS)
        .fill(theme::ACTIVE_FIELD)
        .border(2, theme::ACCENT);
    });
    look.press(row.fill_width().pad_x(8).pad_y(3), true);
}

/// Load more or Refresh, saying `name`: how many are held, of how many the
/// repeater said it hears (`count`), or a spinner while what it asked for
/// is waited for (`busy`).
#[inline(never)]
fn text_row(
    ui: &mut Ui,
    look: Look,
    name: &'static str,
    count: Option<(u8, Option<u8>)>,
    busy: bool,
) {
    let m = look.m;
    let row = framed(
        ui,
        look.key,
        Frame::new(NODE),
        |ui, focused| {
            let face = if focused {
                &font::BOLD
            } else {
                &font::SEMIBOLD
            };
            ui.row(|ui| {
                line(ui, name, face, m.body, theme::ACCENT);
                ui.spacer();
                match (busy, count) {
                    (true, _) => spinner(ui, look.phase),
                    (false, Some((held, Some(total)))) => {
                        let text = format_args!("{held} of {total}");
                        line(ui, text, &font::REGULAR, m.small, theme::TEXT_TERTIARY);
                    }
                    (false, Some((held, None))) => {
                        line(ui, held, &font::REGULAR, m.small, theme::TEXT_TERTIARY);
                    }
                    (false, None) => {}
                }
            })
            .gap(GAP)
            .align_children(Align::Center)
            .pad_left(NAME_X - INSET)
            .fill_width();
        },
        |_| {},
    );
    look.press(row, true);
}

/// What is open over the editor: a hop's Move and Remove, by the hop; or,
/// leaving with changes, Save, Discard changes and Keep editing, Save
/// focused. Backspace, and a touch outside it, close either.
#[inline(never)]
fn over_card(ui: &mut Ui, m: &'static Metrics, over: EditOver) {
    match over {
        EditOver::Hop(_) => {
            card(
                ui,
                m,
                MENU_WIDTH,
                Align::End,
                State::close_route_over,
                |ui| {
                    choice(ui, m, "Move", keys::HOP_MOVE, theme::TEXT, None)
                        .on_press(State::move_hop);
                    choice(ui, m, "Remove", keys::HOP_REMOVE, theme::RED, None)
                        .on_press(State::remove_hop);
                },
            );
        }
        EditOver::Leave => {
            card(
                ui,
                m,
                LEAVE_WIDTH,
                Align::Center,
                State::close_route_over,
                |ui| {
                    choice(ui, m, "Save", keys::LEAVE_SAVE, theme::TEXT, None)
                        .on_press(State::save_route);
                    choice(
                        ui,
                        m,
                        "Discard changes",
                        keys::LEAVE_DISCARD,
                        theme::RED,
                        None,
                    )
                    .on_press(State::discard_route);
                    choice(ui, m, "Keep editing", keys::LEAVE_KEEP, theme::TEXT, None)
                        .on_press(State::close_route_over);
                },
            );
        }
    }
}
