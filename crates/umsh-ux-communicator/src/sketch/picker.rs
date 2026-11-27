//! The character picker, as the engine builds it: a card over the screen,
//! in the overlay slot, that fades in as it opens and out as it closes.
//! It draws what `ui/typing.rs`'s picker draws for Buoyant, which keeps
//! drawing it without the `gui` feature.
//!
//! It takes no focus and no touch: `input.rs` sends every input to the
//! picker while it is open, and finds what a touch is on with
//! [`picker_spot`](crate::ui::picker_spot), from the same geometry this
//! lays the card out by. The field under it keeps focus, and takes what is
//! picked.

use heapless::String;
use umsh_embedded_gui::prelude::*;

use super::overlay::{layer, shadow};
use super::{Ui, icon};
use crate::board::Metrics;
use crate::model::State;
use crate::picker::{FILTER, Picker, Shown, Tab};
use crate::ui::{
    CARD_TOP, GRID_INSET, PICKER_INSET, PICKER_MOTION, TABS_GAP, card_top, cell, cell_width,
    grid_width, over_conversation, picker_geometry, picker_height, rows_height, tabs_height,
};
use crate::{font, theme};

/// The card's corners.
const RADIUS: u32 = 12;
/// A focused tab's corners, and a focused pick's.
const TAB_RADIUS: u32 = 6;
const PICK_RADIUS: u32 = 8;
/// The ring around what is focused.
const RING: u32 = 2;

/// `picker` over the screen: open, fading in as it first appears, or
/// `closing`, fading out from however far it showed.
///
/// One layer under the slot's key either way, faded in when it opens and
/// moved to nothing showing when it closes, so a picker reopened as it
/// fades out comes back from where it was. Only the layer moves: what is
/// on it changes at once.
pub(super) fn view(state: &State, ui: &mut Ui, picker: &Picker, closing: bool) {
    let m = state.metrics();
    let shown = picker.shown(state.recents.picks(), picker_geometry(m));
    layer(ui, |ui| {
        ui.column(|ui| {
            head(ui, m, &shown);
            grid(ui, m, &shown);
        })
        .gap(TABS_GAP)
        .align_children(Align::Start)
        .no_animation();
    })
    .fade(PICKER_MOTION)
    .animation(PICKER_MOTION)
    .opacity(if closing { 0 } else { u8::MAX })
    .width(m.width - 2 * PICKER_INSET)
    .height(picker_height(m))
    .margin_top(card_top(m, over_conversation(state, picker)))
    .align(Alignment::TOP)
    .align_children(Align::Start)
    .pad_x(GRID_INSET)
    .pad_top(CARD_TOP)
    .fill(theme::MENU)
    .radius(RADIUS)
    .border(1, theme::MENU_LINE)
    .shadow(shadow(3));
}

/// Above the rows: the tabs, or the name typed and the focused pick's,
/// on the rule the current tab's mark sits on.
fn head(ui: &mut Ui, m: &'static Metrics, shown: &Shown) {
    let height = tabs_height(m);
    if shown.filter.is_empty() {
        let tabs = shown.tabs;
        let width = grid_width(m) / tabs.len().max(1) as u32;
        // The rule is centered on the tabs, which fall short of the rows'
        // width by what their shares leave.
        let short = grid_width(m) - width * tabs.len() as u32;
        ui.stack(|ui| {
            rule(ui, m).offset(Point::new(-((short / 2) as i32), 0));
            ui.row(|ui| {
                for &tab in tabs {
                    self::tab(ui, m, tab, shown, width, height);
                }
            })
            .align(Alignment::LEFT);
        })
        .width(grid_width(m))
        .height(height);
    } else {
        ui.stack(|ui| {
            rule(ui, m);
            filter(ui, m, &shown.filter, shown.name);
        })
        .width(grid_width(m))
        .height(height);
    }
}

/// The rule under the head, the rows' width, along its bottom.
fn rule<'a>(ui: &'a mut Ui, m: &'static Metrics) -> super::Node<'a, kind::Shape> {
    ui.rect()
        .size(grid_width(m), 1)
        .fill(theme::MENU_LINE)
        .align(Alignment::BOTTOM_LEFT)
}

/// A tab, `width` by `height`, marked when it is the current one: ringed
/// while focus is on it, and otherwise underlined.
fn tab(ui: &mut Ui, m: &'static Metrics, tab: Tab, shown: &Shown, width: u32, height: u32) {
    let this = Some(tab) == shown.tab;
    let color = if this {
        theme::TEXT
    } else {
        theme::TEXT_SECONDARY
    };
    ui.stack(|ui| {
        if this && shown.on_tabs {
            ui.rect()
                .size(width - 2, height - 2)
                .radius(TAB_RADIUS)
                .fill(theme::FOCUS)
                .border(RING, theme::ACCENT);
        }
        if tab == Tab::Recent {
            ui.mask(&icon::CLOCK).color(color);
        } else {
            ui.text(tab.face())
                .font(&font::BOLD, m.small)
                .color(color)
                .lines(1);
        }
        if this && !shown.on_tabs {
            ui.rect()
                .size(width * 2 / 3, 2)
                .radius(1)
                .fill(theme::ACCENT)
                .align(Alignment::BOTTOM);
        }
    })
    .size(width, height);
}

/// The name typed, in place of the tabs, and the focused pick's name.
fn filter(ui: &mut Ui, m: &'static Metrics, filter: &String<FILTER>, name: &str) {
    // A character's name is kept in lowercase.
    let mut title = String::<48>::new();
    let mut chars = umsh_grapheme::cut(name, 44).chars();
    for c in chars.next().into_iter().flat_map(char::to_uppercase) {
        _ = title.push(c);
    }
    _ = title.push_str(chars.as_str());
    ui.row(|ui| {
        ui.mask(&icon::SEARCH).color(theme::TEXT_SECONDARY);
        ui.text(filter.as_str())
            .font(&font::REGULAR, m.body)
            .color(theme::TEXT)
            .lines(1);
        ui.rect().size(2, m.body).fill(theme::ACCENT);
        ui.text(title.as_str())
            .font(&font::REGULAR, m.small)
            .color(theme::TEXT_TERTIARY)
            .lines(1)
            .text_align(TextAlign::Right)
            .fill_width();
    })
    .gap(4)
    .fill_width();
}

/// The rows in view, the first cut `offset` pixels by the top: only these
/// are built, however many there are.
fn grid(ui: &mut Ui, m: &'static Metrics, shown: &Shown) {
    let nothing = !shown.filter.is_empty() && shown.rows.is_empty();
    let (width, height) = (cell_width(m), cell(m));
    ui.stack(|ui| {
        ui.column(|ui| {
            for (r, picks) in shown.rows.iter().enumerate() {
                let focus = shown
                    .focus
                    .and_then(|(row, cell)| (row == r).then_some(cell));
                ui.row(|ui| {
                    for (i, pick) in picks.iter().enumerate() {
                        self::pick(ui, m, pick.text(), focus == Some(i), width, height);
                    }
                });
            }
        })
        .align_children(Align::Start)
        .align(Alignment::TOP)
        .offset(Point::new(0, -i32::from(shown.offset)));
        if nothing {
            ui.text("No matches")
                .font(&font::REGULAR, m.small)
                .color(theme::TEXT_TERTIARY)
                .lines(1);
        }
    })
    .size(grid_width(m), rows_height(m))
    .clip();
}

/// A pick in its cell, `width` by `height`: ringed when focused, the ring
/// over the pick, which an emoji may reach.
fn pick(ui: &mut Ui, m: &'static Metrics, text: &str, focused: bool, width: u32, height: u32) {
    let (inner_width, inner_height) = (width - 2, height - 2);
    if !focused {
        ui.text(text)
            .font(&font::REGULAR, m.body)
            .color(theme::TEXT)
            .lines(1)
            .text_align(TextAlign::Center)
            .size(inner_width, inner_height)
            .margin(Insets::all(1));
        return;
    }
    ui.stack(|ui| {
        ui.text(text)
            .font(&font::REGULAR, m.body)
            .color(theme::TEXT)
            .lines(1);
        ui.rect()
            .fill_width()
            .fill_height()
            .radius(PICK_RADIUS)
            .border(RING, theme::ACCENT);
    })
    .size(inner_width, inner_height)
    .margin(Insets::all(1))
    .radius(PICK_RADIUS)
    .fill(theme::FOCUS);
}

/// The engine's picker against Buoyant's, pixel for pixel, on each board;
/// and its fade out.
#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use core::time::Duration;

    use buoyant::view::prelude::{
        Alignment as Placed, HorizontalAlignment, VerticalAlignment, View, ViewModifier as _,
        ZStack,
    };
    use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
    use umsh_embedded_gui::{Framebuffer, Gui};

    use super::*;
    use crate::board::Board;
    use crate::shell::{Interface, Shell};
    use crate::sketch::compare::{self, Differs};

    /// The picker alone, as Buoyant drew it in the root's slot.
    fn theirs_view(state: &State) -> impl View<Rgb565, State> + use<> {
        ZStack::new((crate::ui::picker_view(state),))
            .with_alignment(Placed::TopLeading)
            .flex_infinite_width(HorizontalAlignment::Leading)
            .flex_infinite_height(VerticalAlignment::Top)
    }

    /// The screen as the engine paints it once the picker has faded in.
    fn ours(mut state: State) -> Vec<u16> {
        let config = crate::sketch::config(state.board);
        let (w, h) = (config.size.width, config.size.height);
        let mut gui = Gui::new(config);
        gui.settle(&mut state, Duration::ZERO);
        gui.settle(&mut state, Duration::from_secs(1));
        let mut bytes = vec![0u8; (w * h * 2) as usize];
        let _ = gui.paint(&state, &mut Framebuffer::new(&mut bytes, w, h).unwrap());
        assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
        bytes
            .chunks(2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .collect()
    }

    /// The screen below the strip as Buoyant and as the engine draw it,
    /// with the picker `set` opens: the pixels that differ, and the
    /// engine's.
    fn compare(board: &'static Board, name: &str, set: fn(&mut State)) -> (Vec<Differs>, Vec<u16>) {
        // Hinted with the card's color, which the engine blends the
        // glyphs' faint edges into where they lie on the card: Buoyant's
        // board target blends them into the screen's background, under it.
        let theirs = compare::buoyant_hinted(board, theme::MENU, |target| {
            let state = compare::state(board, set);
            let mut app = Shell::new(state, board.metrics.size().into(), theirs_view);
            app.finalize_view();
            app.render(target);
        });
        let ours = ours(compare::state(board, set));
        let m = &board.metrics;
        let diffs = compare::differ(board, name, &theirs, &ours, m.strip..m.height);
        (diffs, ours)
    }

    /// The open picker, changed by `change`.
    fn with(state: &mut State, change: impl FnOnce(&mut Picker, &[crate::picker::Pick])) {
        state.open_picker();
        let g = state.picker_geometry();
        let State {
            picker: Some(picker),
            recents,
            ..
        } = state
        else {
            unreachable!()
        };
        change(picker, recents.picks());
        let _ = g;
    }

    fn opened(state: &mut State) {
        state.open_picker();
    }

    /// Over the composer, under the conversation's header.
    fn over_composer(state: &mut State) {
        state.keyboard.focus(Some(crate::keyboard::Field::Prose));
        state.open_picker();
    }

    /// To react to a message: emoji alone, over the conversation.
    fn reacting(state: &mut State) {
        state.open_picker_to_react(1);
    }

    /// Focus on the tabs, the current one ringed.
    fn on_tabs(state: &mut State) {
        let g = state.picker_geometry();
        with(state, |p, picks| p.rows_down(picks, g, -1));
    }

    /// Turned on through a few tabs' picks, the rows scrolled.
    fn scrolled(state: &mut State) {
        let g = state.picker_geometry();
        with(state, |p, picks| p.turn(picks, g, 57));
    }

    /// A name typed: what it finds, and the focused pick's name.
    fn found(state: &mut State) {
        with(state, |p, _| "smil".chars().for_each(|c| p.type_letter(c)));
    }

    /// A name that finds nothing.
    fn nothing(state: &mut State) {
        with(state, |p, _| "qqzx".chars().for_each(|c| p.type_letter(c)));
    }

    /// The same pixels as Buoyant's, in every state the picker shows: the
    /// card, its edge and shadow, the tabs and their marks, the name typed,
    /// the rows scrolled and cut by the card, and the focused pick's ring.
    ///
    /// Buoyant blended glyphs' faint edges into one hint, the card's color
    /// here, where the engine blends them into what lies under them. So
    /// those pixels differ, a little, where a glyph lies on something else:
    /// what is focused, its fill and ring, and the card's edge where the last row in
    /// view is cut by it. Nothing else does.
    #[test]
    fn the_picker_draws_what_buoyants_did() {
        let marks = [theme::FOCUS, theme::ACCENT].map(|c| RawU16::from(c).into_inner());
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            for (name, set, over) in [
                ("opened", opened as fn(&mut State), false),
                ("over-composer", over_composer, true),
                ("reacting", reacting, true),
                ("on-tabs", on_tabs, false),
                ("scrolled", scrolled, false),
                ("found", found, false),
                ("nothing", nothing, false),
            ] {
                let (diffs, ours) = compare(board, name, set);
                // Within the extent of what is focused, its fill and ring, across and down.
                let filled = |x: u32, y: u32| marks.contains(&ours[(y * m.width + x) as usize]);
                let on_fill = |d: &Differs| {
                    let across: Vec<u32> = (0..m.width).filter(|&x| filled(x, d.y)).collect();
                    let down: Vec<u32> = (m.strip..m.height).filter(|&y| filled(d.x, y)).collect();
                    let within = |extent: &[u32], at: u32| {
                        extent
                            .first()
                            .zip(extent.last())
                            .is_some_and(|(&a, &b)| (a..=b).contains(&at))
                    };
                    within(&across, d.x) && within(&down, d.y)
                };
                let edge = card_top(m, over) + picker_height(m) - 1;
                let unexpected: Vec<&Differs> = diffs
                    .iter()
                    .filter(|d| !(on_fill(d) || (d.y == edge && d.most <= 8)))
                    .collect();
                assert!(
                    unexpected.is_empty(),
                    "{name}: {} of {} differ beyond glyphs' edges: {:?}",
                    unexpected.len(),
                    diffs.len(),
                    &unexpected[..unexpected.len().min(12)]
                );
            }
        }
    }

    /// The comparison is of something: the card is drawn, and its picks.
    #[test]
    fn the_card_is_drawn() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let state = compare::state(board, opened);
            let top = card_top(m, false);
            let ours = ours(state);
            let menu = RawU16::from(theme::MENU).into_inner();
            let at = (top + picker_height(m) / 2) * m.width + PICKER_INSET + GRID_INSET / 2;
            assert_eq!(ours[at as usize], menu);
            let text = RawU16::from(theme::TEXT).into_inner();
            let rows = (top + CARD_TOP + tabs_height(m) + TABS_GAP) * m.width;
            assert!(
                ours[rows as usize..((top + picker_height(m)) * m.width) as usize].contains(&text)
            );
        }
    }

    /// Closed, the picker fades out over the screen as it was, from all of
    /// it showing to none, each frame painted by damage as a whole paint
    /// would, while the model keeps it until the fade is done; reopened as
    /// it fades, it comes back from where it was.
    #[test]
    fn closing_fades_it_out() {
        let board = &Board::TDECK;
        let mut state = compare::state(board, opened);
        let config = crate::sketch::config(board);
        let (w, h) = (config.size.width, config.size.height);
        let mut gui = Gui::new(config);
        let mut frame = vec![0u8; (w * h * 2) as usize];
        let mut whole = frame.clone();
        // The frame at `ms`, by damage; the same as painting it whole.
        let mut paint = |gui: &mut Gui<State>, state: &mut State, ms: u64| {
            gui.settle(state, Duration::from_millis(ms));
            let _ = gui.paint(state, &mut Framebuffer::new(&mut frame, w, h).unwrap());
            gui.damage_all();
            let _ = gui.paint(state, &mut Framebuffer::new(&mut whole, w, h).unwrap());
            assert!(frame == whole, "a stale pixel at {ms} ms");
            frame.clone()
        };
        let closed = {
            let mut state = compare::state(board, |_| {});
            let mut gui = Gui::new(crate::sketch::config(board));
            paint(&mut gui, &mut state, 0)
        };
        let _ = paint(&mut gui, &mut state, 0);
        let open = paint(&mut gui, &mut state, 1000);
        assert!(open != closed);

        state.uptime = 1000;
        state.close_picker();
        assert!(state.picker.is_none() && state.overlay().is_none());
        let until = state.next_deadline().expect("the fade has a deadline");
        assert_eq!(until, 1000 + PICKER_MOTION.duration.as_millis() as u64);
        gui.state_changed();
        assert!(paint(&mut gui, &mut state, 1000) == open);
        let fading = paint(&mut gui, &mut state, 1080);
        assert!(fading != open && fading != closed);
        assert!(gui.next_frame().is_some(), "the fade stopped");
        // Done: nothing of it shows, and the model lets it go.
        assert!(paint(&mut gui, &mut state, 1200) == closed);
        assert!(gui.next_frame().is_none());
        state.expire(until - 1);
        assert!(state.picker_closing.is_some());
        state.expire(until);
        assert!(state.picker_closing.is_none());
        gui.state_changed();
        assert!(paint(&mut gui, &mut state, 1300) == closed);

        // Reopened as it fades, from where it was, not from nothing.
        state.uptime = 2000;
        state.open_picker();
        gui.state_changed();
        let _ = paint(&mut gui, &mut state, 2000);
        assert!(paint(&mut gui, &mut state, 3000) == open);
        state.close_picker();
        gui.state_changed();
        let _ = paint(&mut gui, &mut state, 3000);
        let partly = paint(&mut gui, &mut state, 3050);
        state.open_picker();
        assert!(state.picker_closing.is_none());
        gui.state_changed();
        assert!(
            paint(&mut gui, &mut state, 3050) == partly,
            "it began again"
        );
        assert!(paint(&mut gui, &mut state, 4000) == open);
    }

    /// Locking lets go of the picker, open or closing.
    #[test]
    fn locking_lets_the_picker_go() {
        let mut state = compare::state(&Board::TDECK, opened);
        state.close_picker();
        assert!(state.picker_closing.is_some());
        state.lock();
        assert!(state.picker_closing.is_none());
    }

    /// The rows in view are all that is built: no more nodes than the
    /// engine sets aside, with room for a body under it.
    #[test]
    fn the_picker_builds_only_its_rows_in_view() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let mut state = compare::state(board, scrolled);
            let mut gui = Gui::new(crate::sketch::config(board));
            gui.settle(&mut state, Duration::ZERO);
            let nodes = gui.stats().nodes;
            assert!(nodes < 160, "{nodes}");
        }
    }
}
