//! The character picker, as the engine builds it: a card over the screen,
//! in the overlay slot, that fades in as it opens and out as it closes.
//!
//! It takes no focus and no touch: `input.rs` sends every input to the
//! picker while it is open, and finds what a touch is on with
//! [`picker_spot`](super::picker_spot), from the same geometry this
//! lays the card out by. The field under it keeps focus, and takes what is
//! picked.

use heapless::String;
use umsh_embedded_gui::prelude::*;

use super::overlay::{layer, shadow};
use super::{
    CARD_TOP, GRID_INSET, PICKER_INSET, PICKER_MOTION, TABS_GAP, card_top, cell, cell_width,
    grid_width, over_conversation, picker_geometry, picker_height, rows_height, tabs_height,
};
use super::{Ui, icon};
use crate::board::Metrics;
use crate::model::State;
use crate::picker::{FILTER, Picker, Shown, Tab};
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
    .margin_top(card_top(m, over_conversation(picker)))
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

/// The picker as drawn on each board, and its fade out.
#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use core::time::Duration;

    use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
    use umsh_embedded_gui::{Framebuffer, Gui};

    use super::*;
    use crate::board::Board;
    use crate::keyboard::Field;
    use crate::view::{GLANCE_HEIGHT, compare, glance_top};

    /// The screen as the engine paints it once the picker has faded in.
    fn ours(mut state: State) -> Vec<u16> {
        let config = crate::view::config(state.board);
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

    /// Turned on through a few tabs' picks, the rows scrolled.
    fn scrolled(state: &mut State) {
        let g = state.picker_geometry();
        with(state, |p, picks| p.turn(picks, g, 57));
    }

    /// The card is drawn, and its picks.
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
        let config = crate::view::config(board);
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
            let mut gui = Gui::new(crate::view::config(board));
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

    /// The rows in view are all that is built: the picker adds fewer
    /// nodes than the engine sets aside, with room for the body under it.
    #[test]
    fn the_picker_builds_only_its_rows_in_view() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let nodes = |open: fn(&mut State)| {
                let mut state = compare::state(board, open);
                let mut gui = Gui::new(crate::view::config(board));
                gui.settle(&mut state, Duration::ZERO);
                assert_eq!(gui.stats().dropped, 0, "{:?}", gui.stats());
                gui.stats().nodes
            };
            let picker = nodes(scrolled) - nodes(|_| {});
            assert!(picker < 160, "{picker}");
        }
    }

    /// A frame painted by damage, the same as painting it whole.
    struct Painted {
        gui: Gui<State>,
        frame: Vec<u8>,
        whole: Vec<u8>,
        w: u32,
        h: u32,
    }

    impl Painted {
        fn new(board: &'static Board) -> Self {
            let config = crate::view::config(board);
            let (w, h) = (config.size.width, config.size.height);
            Self {
                gui: Gui::new(config),
                frame: vec![0u8; (w * h * 2) as usize],
                whole: vec![0u8; (w * h * 2) as usize],
                w,
                h,
            }
        }

        /// The frame at `ms`.
        fn at(&mut self, state: &mut State, ms: u64) -> Vec<u8> {
            let (w, h) = (self.w, self.h);
            self.gui.settle(state, Duration::from_millis(ms));
            let _ = self
                .gui
                .paint(state, &mut Framebuffer::new(&mut self.frame, w, h).unwrap());
            self.gui.damage_all();
            let _ = self
                .gui
                .paint(state, &mut Framebuffer::new(&mut self.whole, w, h).unwrap());
            assert!(self.frame == self.whole, "a stale pixel at {ms} ms");
            self.frame.clone()
        }
    }

    /// `state` as a fresh engine paints it, once still.
    fn fresh(state: &mut State) -> Vec<u8> {
        let mut painted = Painted::new(state.board);
        let _ = painted.at(state, 0);
        painted.at(state, 1000)
    }

    /// Opened over the composer, the card stays where it opened though
    /// focus leaves the composer, whether it is up or fading out.
    #[test]
    fn the_card_stays_where_it_opened() {
        let board = &Board::TDECK;
        // The frame at `ms`, the picker opened over the composer and,
        // where `closes`, closed at 1000 ms; focus leaves the composer a
        // frame on where `leaves`.
        let run = |closes: bool, leaves: bool, ms: u64| {
            let mut state = compare::state(board, |s| s.keyboard.focus(Some(Field::Prose)));
            state.open_picker();
            assert!(state.picker.as_ref().unwrap().over_conversation());
            let mut painted = Painted::new(board);
            let _ = painted.at(&mut state, 0);
            let _ = painted.at(&mut state, 1000);
            state.uptime = 1000;
            if closes {
                state.close_picker();
                painted.gui.state_changed();
            }
            let _ = painted.at(&mut state, 1000);
            if leaves {
                state.keyboard.focus(None);
                painted.gui.state_changed();
            }
            let _ = painted.at(&mut state, 1016);
            painted.at(&mut state, ms)
        };
        assert!(run(true, true, 1080) == run(true, false, 1080), "closing");
        assert!(run(false, true, 1050) == run(false, false, 1050), "open");
    }

    /// Halfway through the picker's fade, in ms.
    const HALFWAY: u64 = PICKER_MOTION.duration.as_millis() as u64 / 2;

    /// A picker that takes a glance's place fades in over the glance, which
    /// fades out beneath it; it ends as a fresh engine paints it.
    #[test]
    fn a_picker_and_the_glance_it_replaces_cross_fade() {
        for board in [&Board::PAGER, &Board::TDECK] {
            // The picker opened at 0 ms, over the glance where `glance`;
            // the frames at 0 ms and halfway.
            let run = |glance: bool| {
                let mut state = compare::state(board, |s| {
                    if glance {
                        s.switch_keyboard_light(0);
                    }
                });
                let mut painted = Painted::new(board);
                let before = painted.at(&mut state, 0);
                state.open_picker();
                painted.gui.state_changed();
                let first = painted.at(&mut state, 0);
                let halfway = painted.at(&mut state, HALFWAY);
                assert!(painted.gui.next_frame().is_some(), "the fade stopped");
                (before, first, halfway, painted, state)
            };
            let (glance, first, halfway, mut painted, mut state) = run(true);
            assert!(first == glance, "the glance did not show as it was");
            let fresh = fresh(&mut state);
            assert!(halfway != fresh, "the picker showed at once");
            let (_, _, alone, ..) = run(false);
            assert!(halfway != alone, "the glance went at once");
            assert!(painted.at(&mut state, 1000) == fresh);
            assert!(painted.gui.next_frame().is_none());
        }
    }

    /// Space in an empty picker: the glance that takes the picker's place
    /// shows at once, over the picker as it fades out beneath it; it ends
    /// as a fresh engine paints it.
    #[test]
    fn a_glance_shows_over_the_picker_it_replaces_as_that_fades() {
        for board in [&Board::PAGER, &Board::TDECK] {
            let m = &board.metrics;
            let mut state = compare::state(board, opened);
            let mut painted = Painted::new(board);
            let _ = painted.at(&mut state, 0);
            let open = painted.at(&mut state, 1000);
            state.uptime = 1000;
            state.close_picker();
            state.switch_keyboard_light(1000);
            painted.gui.state_changed();
            let first = painted.at(&mut state, 1000);
            let halfway = painted.at(&mut state, 1000 + HALFWAY);
            assert!(painted.gui.next_frame().is_some(), "the fade stopped");
            let fresh = fresh(&mut state);
            assert!(
                first != fresh && halfway != fresh,
                "the picker went at once"
            );
            assert!(first != halfway);
            // Across the glance's middle, the glance as it shows alone.
            let y = (glance_top(m) + GLANCE_HEIGHT / 2) as usize;
            let row = |frame: &[u8]| {
                let (w, mid) = (m.width as usize, m.width as usize / 2);
                frame[2 * (y * w + mid - 40)..2 * (y * w + mid + 40)].to_vec()
            };
            for frame in [&first, &halfway] {
                assert!(row(frame) == row(&fresh), "the picker over the glance");
            }
            assert!(row(&first) != row(&open));
            assert!(painted.at(&mut state, 2000) == fresh);
            assert!(painted.gui.next_frame().is_none());
        }
    }
}
