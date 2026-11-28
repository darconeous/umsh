//! The interface as a board drives it: `umsh-embedded-gui` draws every
//! screen, over the state a Buoyant [`Shell`](crate::shell::Shell) holds.
//!
//! [`Dual`] implements [`Interface`] over an [`Interface`] that draws
//! through Buoyant. The engine owns every body
//! ([`on_engine`](Dual::on_engine)): it paints what changed with
//! [`paint_engine`](Dual::paint_engine), and the board sends those
//! rectangles. Inputs go to the engine, which also settles the screen's
//! focus: to nothing, on the lock screen.
//!
//! Buoyant's frame path, its [`render`](Interface::render) with
//! [`paint_over`](Dual::paint_over) over it, is no longer taken; Phase 7
//! removes it with Buoyant's last layers.
//! [`Dual::paint`] paints a frame into a byte frame, for the host and
//! tests.

use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use core::time::Duration;

use buoyant::app::Tracked;
use buoyant::event::Key;
use buoyant::focus::{Direction, FocusKey};
#[cfg(feature = "touch")]
use buoyant::primitives::Point;
use buoyant::primitives::Size;
use buoyant::primitives::geometry::Rectangle;
use buoyant::render_target::RenderTarget;
use embedded_graphics::pixelcolor::Rgb565;
#[cfg(feature = "touch")]
use embedded_touch::Touch;
use umsh_embedded_gui::{Framebuffer, Gui, KeyResponse, Move};
/// What [`Dual::paint_engine`] and [`Dual::stats`] return, for a board
/// that does not depend on the engine itself.
pub use umsh_embedded_gui::{Rect, Stats};

use crate::model::State;
use crate::shell::Interface;
use crate::view;

/// The clock that times the engine's builds, in microseconds, as a
/// `fn() -> u64`; null until a board sets one.
static CLOCK: AtomicPtr<()> = AtomicPtr::new(core::ptr::null_mut());
/// Microseconds spent building since [`take_build_micros`] last read them.
static BUILD_MICROS: AtomicU32 = AtomicU32::new(0);

/// Times the engine's builds by `clock`, in microseconds, from now on.
pub fn set_build_clock(clock: fn() -> u64) {
    CLOCK.store(clock as *mut (), Ordering::Relaxed);
}

/// The microseconds the engine has spent building screens since this was
/// last called. Zero until [`set_build_clock`] is called.
pub fn take_build_micros() -> u32 {
    let micros = BUILD_MICROS.load(Ordering::Relaxed);
    BUILD_MICROS.store(0, Ordering::Relaxed);
    micros
}

/// The engine's root, timed when a clock is set.
#[allow(unsafe_code)]
fn timed_root(state: &State, ui: &mut view::Ui) {
    let clock = CLOCK.load(Ordering::Relaxed);
    if clock.is_null() {
        view::root(state, ui);
        return;
    }
    // SAFETY: only `set_build_clock` stores here, and only a `fn() -> u64`.
    let clock = unsafe { core::mem::transmute::<*mut (), fn() -> u64>(clock) };
    let began = clock();
    view::root(state, ui);
    let spent = u32::try_from(clock().saturating_sub(began)).unwrap_or(u32::MAX);
    // Only the interface's task builds, so a load and a store do.
    let total = BUILD_MICROS.load(Ordering::Relaxed);
    BUILD_MICROS.store(total.saturating_add(spent), Ordering::Relaxed);
}

/// What [`Dual::paint`] did.
#[derive(Debug)]
pub struct Painted<'a> {
    /// The rectangles the engine changed; `None` when `frame` was not a
    /// whole screen, or on Buoyant's frame path, which Phase 7 removes.
    pub damage: Option<&'a [Rect]>,
    /// Whether something is in motion that needs another frame.
    pub animating: bool,
}

/// A whole screen of big-endian RGB565, as Buoyant draws into it.
struct Bytes<'a> {
    frame: &'a mut [u8],
    width: u32,
    height: u32,
}

impl embedded_graphics::geometry::OriginDimensions for Bytes<'_> {
    fn size(&self) -> embedded_graphics::geometry::Size {
        embedded_graphics::geometry::Size::new(self.width, self.height)
    }
}

impl embedded_graphics::draw_target::DrawTarget for Bytes<'_> {
    type Color = Rgb565;
    type Error = core::convert::Infallible;

    fn draw_iter<P>(&mut self, pixels: P) -> Result<(), Self::Error>
    where
        P: IntoIterator<Item = embedded_graphics::Pixel<Rgb565>>,
    {
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        let (w, h) = (self.width, self.height);
        for embedded_graphics::Pixel(at, color) in pixels {
            let (Ok(x), Ok(y)) = (u32::try_from(at.x), u32::try_from(at.y)) else {
                continue;
            };
            if x < w && y < h {
                let i = ((y * w + x) * 2) as usize;
                let raw = RawU16::from(color).into_inner().to_be_bytes();
                self.frame[i..i + 2].copy_from_slice(&raw);
            }
        }
        Ok(())
    }
}

/// The interface drawn by the engine over the whole screen, with `I`
/// drawing the bodies the engine does not own.
pub struct Dual<'a, I> {
    buoyant: &'a mut I,
    gui: Gui<State>,
    /// Whether the engine owned the body, as of the last call.
    on_engine: bool,
    /// The state changed through [`state_mut`](Interface::state_mut) since
    /// the engines last heard of it.
    changed: bool,
    /// Changes passed on to the engine, for tests that an input changing
    /// nothing shown builds nothing.
    #[cfg(test)]
    changes: u32,
    /// The touch in progress, for [`cancel_touch`](Interface::cancel_touch):
    /// its finger and where it last was.
    #[cfg(feature = "touch")]
    touch: Option<(u8, umsh_embedded_gui::Point)>,
}

impl<'a, I: Interface> Dual<'a, I> {
    /// The engine over `buoyant`'s state, laid out and ready for the first
    /// input: the engine settles the focus the state starts by asking for.
    /// `buoyant` must not have been laid out yet, or Buoyant would have
    /// taken that request. The engine sets aside what it builds with here,
    /// on the heap.
    pub fn new(buoyant: &'a mut I) -> Self {
        let board = buoyant.state().board;
        let gui = Gui::new(umsh_embedded_gui::Config {
            build: timed_root,
            ..view::config(board)
        });
        let mut dual = Self {
            buoyant,
            gui,
            on_engine: false,
            changed: true,
            #[cfg(test)]
            changes: 0,
            #[cfg(feature = "touch")]
            touch: None,
        };
        dual.finalize_view();
        dual
    }

    /// The interface as Buoyant draws it.
    pub fn buoyant(&mut self) -> &mut I {
        self.buoyant
    }

    /// Whether the engine owns the screen's body, which it now always does:
    /// the next frame is painted with [`paint_engine`](Self::paint_engine).
    /// Kept, with Buoyant's frame path, until Phase 7 removes both.
    pub fn on_engine(&mut self) -> bool {
        self.route()
    }

    /// Whether the engine has something in motion, or a deadline, that
    /// needs another frame.
    pub fn animating(&self) -> bool {
        self.gui.next_frame().is_some()
    }

    /// Makes the engine's next paint a whole one: what it sent last did not
    /// reach the panel.
    pub fn damage_all(&mut self) {
        self.gui.damage_all();
    }

    /// What the engine's last paint painted, of what it changed: less what
    /// it only moved.
    pub fn repainted(&self) -> &[Rect] {
        self.gui.repainted()
    }

    /// How the engine's last frame went.
    pub fn stats(&self) -> Stats {
        self.gui.stats()
    }

    /// Paints what changed into `frame`, a whole screen `width` by
    /// `height` of big-endian RGB565, and returns the rectangles that
    /// changed, in the screen's coordinates. `None` when `frame` is not
    /// that size.
    pub fn paint_engine(&mut self, frame: &mut [u8], width: u32, height: u32) -> Option<&[Rect]> {
        if !self.route() {
            return None;
        }
        let mut frame = Framebuffer::new(frame, width, height)?;
        Some(self.gui.paint(self.buoyant.state(), &mut frame))
    }

    /// Paints all the engine draws over `frame`, which Buoyant has just
    /// drawn whole, and returns the rectangle it painted within, if any.
    /// `None` when `frame` is not a whole screen `width` by `height` of
    /// big-endian RGB565.
    pub fn paint_over(&mut self, frame: &mut [u8], width: u32, height: u32) -> Option<&[Rect]> {
        let mut frame = Framebuffer::new(frame, width, height)?;
        Some(self.gui.paint_over(self.buoyant.state(), &mut frame))
    }

    /// Lays the frame out at the interface's clock and paints it into
    /// `frame`, a whole screen `width` by `height` of big-endian RGB565
    /// that holds the last frame painted.
    pub fn paint(&mut self, frame: &mut [u8], width: u32, height: u32) -> Painted<'_> {
        self.finalize_view();
        self.paint_laid_out(frame, width, height)
    }

    /// [`paint`](Self::paint) without laying out first: paints the frame
    /// as [`finalize_view`](Interface::finalize_view) last left it, for a
    /// caller that times layout and paint apart.
    pub fn paint_laid_out(&mut self, frame: &mut [u8], width: u32, height: u32) -> Painted<'_> {
        use buoyant::render_target::EmbeddedGraphicsRenderTarget;
        if self.route() {
            let animating = self.animating();
            let damage = self.paint_engine(frame, width, height);
            return Painted { damage, animating };
        }
        let mut bytes = Bytes {
            frame: &mut *frame,
            width,
            height,
        };
        let mut target =
            EmbeddedGraphicsRenderTarget::new_hinted(&mut bytes, crate::theme::BACKGROUND);
        // A new target reports an animation until told otherwise.
        target.clear_animation_status();
        self.buoyant.render(&mut target);
        let animating = target.clear_animation_status() || self.animating();
        let _ = self.paint_over(frame, width, height);
        Painted {
            damage: None,
            animating,
        }
    }

    /// Whether the engine owns the body, which it always does; the first
    /// call has it draw the whole screen. Passes a change to the state made
    /// through [`state_mut`](Interface::state_mut) on to the engine.
    fn route(&mut self) -> bool {
        // Every body is the engine's. The `!engine` branches here and in
        // the callers are Buoyant's frame path, which Phase 7 removes with
        // Buoyant's last layers.
        let engine = true;
        if engine != self.on_engine {
            self.on_engine = engine;
            self.changed = true;
            if engine {
                // Nothing in the frame is the engine's yet.
                self.gui.damage_all();
            }
        }
        if self.changed {
            self.changed = false;
            #[cfg(test)]
            {
                self.changes += 1;
            }
            self.gui.state_changed();
            if !engine {
                self.buoyant.state_mut().mark_changed();
            }
        }
        engine
    }

    /// Tells the engine that an input Buoyant took changed the state: the
    /// engine draws over every screen, so it builds again either way.
    /// Returns `true`, for an input that reports it was taken.
    fn buoyant_changed(&mut self) -> bool {
        self.gui.state_changed();
        true
    }

    /// Settles the engine at the interface's clock.
    fn settle(&mut self) {
        let now = self.buoyant.elapsed();
        self.gui.settle(self.buoyant.state_mut().untracked(), now);
    }

    fn move_focus(&mut self, to: Move) -> KeyResponse {
        self.gui
            .move_focus(self.buoyant.state_mut().untracked(), to)
    }

    fn press(&mut self, key: Key) -> KeyResponse {
        self.gui.key(self.buoyant.state_mut().untracked(), key)
    }

    #[cfg(feature = "touch")]
    fn send(&mut self, touch: umsh_embedded_gui::Touch) {
        let now = self.buoyant.elapsed();
        self.gui
            .touch(self.buoyant.state_mut().untracked(), touch, now);
    }
}

impl<I: Interface> Interface for Dual<'_, I> {
    fn state(&self) -> &State {
        self.buoyant.state()
    }

    #[allow(unsafe_code)]
    fn state_mut(&mut self) -> Tracked<'_, State> {
        let state: *mut State = self.buoyant.state_mut().untracked();
        // SAFETY: `state` points into `self.buoyant`, which is borrowed
        // mutably for as long as the result is, and apart from `changed`.
        Tracked::new(unsafe { &mut *state }, &mut self.changed)
    }

    /// Lays out the engine, which settles the screen's focus. Buoyant is
    /// never laid out.
    fn finalize_view(&mut self) {
        if !self.route() {
            self.buoyant.finalize_view();
        }
        self.settle();
    }

    fn should_redraw(&mut self) -> bool {
        let owned = self.route();
        let engine = self.gui.needs_paint() || self.gui.next_frame().is_some();
        engine || (!owned && self.buoyant.should_redraw())
    }

    /// Draws through Buoyant, which lays the screen out again first; the
    /// engine paints it all next time.
    fn render<T: RenderTarget<ColorFormat = Rgb565>>(&mut self, target: &mut T) {
        if self.route() {
            self.buoyant.state_mut().mark_changed();
            self.gui.damage_all();
        }
        self.buoyant.render(target);
    }

    fn elapsed(&self) -> Duration {
        self.buoyant.elapsed()
    }

    fn set_time(&mut self, time: Duration) {
        self.buoyant.set_time(time);
    }

    /// On the engine's body, a field being edited stops being edited,
    /// unsubmitted, as Buoyant's does; anything else is pressed.
    fn select(&mut self) {
        if self.route() {
            let _ = self.gui.select(self.buoyant.state_mut().untracked());
        } else {
            self.buoyant.select();
            self.gui.state_changed();
        }
    }

    fn next(&mut self) {
        if self.route() {
            let _ = self.move_focus(Move::Next);
        } else {
            self.buoyant.next();
            self.gui.state_changed();
        }
    }

    fn previous(&mut self) {
        if self.route() {
            let _ = self.move_focus(Move::Previous);
        } else {
            self.buoyant.previous();
            self.gui.state_changed();
        }
    }

    fn key(&mut self, key: Key) -> bool {
        if self.route() {
            self.press(key) != KeyResponse::Ignored
        } else {
            self.buoyant.key(key) && self.buoyant_changed()
        }
    }

    fn move_toward(&mut self, direction: Direction) {
        if self.route() {
            let _ = self.move_focus(match direction {
                Direction::Up => Move::Up,
                Direction::Down => Move::Down,
                Direction::Left => Move::Left,
                Direction::Right => Move::Right,
            });
        } else {
            self.buoyant.move_toward(direction);
            self.gui.state_changed();
        }
    }

    fn focus(&mut self, key: FocusKey) {
        if self.route() {
            // A request is met as the screen is built: tell the engine.
            self.buoyant.state_mut().untracked().focus().request(key);
            self.gui.state_changed();
            self.settle();
        } else {
            self.buoyant.focus(key);
            self.gui.state_changed();
        }
    }

    fn focus_bounds(&self) -> Option<Rectangle> {
        if !self.on_engine {
            return self.buoyant.focus_bounds();
        }
        let rect = self
            .gui
            .focus_rect_of(self.buoyant.state().screen().focus().current()?)?;
        Some(Rectangle::new(
            buoyant::primitives::Point::new(rect.origin.x, rect.origin.y),
            Size::new(rect.size.width, rect.size.height),
        ))
    }

    #[cfg(feature = "touch")]
    fn focus_at(&mut self, point: Point) -> bool {
        if self.route() {
            false
        } else {
            self.buoyant.focus_at(point) && self.buoyant_changed()
        }
    }

    #[cfg(feature = "touch")]
    fn send_touch(&mut self, touch: &Touch) {
        use umsh_embedded_gui::Phase;
        if !self.route() {
            self.buoyant.send_touch(touch);
            self.gui.state_changed();
            return;
        }
        let phase = match touch.phase {
            embedded_touch::Phase::Started => Phase::Began,
            embedded_touch::Phase::Moved => Phase::Moved,
            embedded_touch::Phase::Ended => Phase::Ended,
            embedded_touch::Phase::Cancelled => Phase::Canceled,
            embedded_touch::Phase::Hovering(_) => return,
        };
        let at = umsh_embedded_gui::Point::new(touch.location.x, touch.location.y);
        self.touch = matches!(phase, Phase::Began | Phase::Moved).then_some((touch.id, at));
        self.send(umsh_embedded_gui::Touch::new(touch.id, phase, at));
    }

    #[cfg(feature = "touch")]
    fn cancel_touch(&mut self) {
        if !self.route() {
            self.buoyant.cancel_touch();
            self.gui.state_changed();
            return;
        }
        if let Some((id, at)) = self.touch.take() {
            self.send(umsh_embedded_gui::Touch::new(
                id,
                umsh_embedded_gui::Phase::Canceled,
                at,
            ));
        }
    }
}

#[cfg(all(test, feature = "fixture"))]
mod tests {
    extern crate std;

    use std::boxed::Box;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::board::Board;
    use crate::fixture::{self, Store};
    use crate::shell::Shell;

    const BOARD: &Board = &Board::TDECK;

    fn shell() -> Box<impl Interface> {
        let store = Box::leak(Box::new(Store::new(&std::alloc::System)));
        Box::new(Shell::new(
            fixture::state(store, BOARD),
            BOARD.metrics.size().into(),
            crate::ui::root_view,
        ))
    }

    fn frame() -> Vec<u8> {
        vec![0; (BOARD.metrics.width * BOARD.metrics.height * 2) as usize]
    }

    /// Paints the engine's frame, if it has the screen.
    fn paint(dual: &mut Dual<'_, impl Interface>, frame: &mut [u8]) -> Option<Vec<Rect>> {
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        dual.paint_engine(frame, w, h).map(<[Rect]>::to_vec)
    }

    /// Turns the clock on a frame at a time, as the loop does, until the
    /// engine has nothing more to draw; returns the frames it took.
    fn run_out(dual: &mut Dual<'_, impl Interface>, frame: &mut [u8]) -> usize {
        for frames in 0..64 {
            if !dual.should_redraw() {
                return frames;
            }
            let now = dual.elapsed() + Duration::from_millis(16);
            dual.set_time(now);
            dual.finalize_view();
            let _ = paint(dual, frame);
        }
        panic!("still drawing after 64 frames");
    }

    /// The chat these tests open.
    const CHAT: crate::model::ChatId = 3;

    /// Paints as the device loop does at `ms`: whether it asks for another
    /// frame.
    fn loop_frame(dual: &mut Dual<'_, impl Interface>, frame: &mut [u8], ms: u64) -> bool {
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        dual.set_time(Duration::from_millis(ms));
        let animating = dual.paint(frame, w, h).animating;
        animating || dual.should_redraw()
    }

    /// Bluetooth's Clear pairings card, opened and settled, then closed
    /// with Backspace at 1000 ms.
    fn card_closed(dual: &mut Dual<'_, impl Interface>, frame: &mut [u8]) {
        dual.state_mut().open_bluetooth();
        let _ = loop_frame(dual, frame, 0);
        dual.state_mut().ask_clear_pairings();
        let mut ms = 0;
        while loop_frame(dual, frame, ms) {
            ms += 16;
            assert!(ms < 1000, "the card did not settle");
        }
        // It fades in as Buoyant's popover did, ease-out reaching all of
        // it a few milliseconds early.
        assert!((272..=304).contains(&ms), "{ms}");
        dual.set_time(Duration::from_millis(1000));
        assert!(dual.key(Key::Backspace));
    }

    /// A card closing asks the device loop for frames while it fades out,
    /// 300 ms, and for none once it has gone.
    #[test]
    fn a_closing_card_asks_for_frames_until_it_has_faded() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        card_closed(&mut dual, &mut frame);
        let mut ms = 1000;
        while loop_frame(&mut dual, &mut frame, ms) {
            ms += 16;
            assert!(ms < 2000, "the fade did not end");
        }
        assert!((1272..=1320).contains(&ms), "{ms}");
        assert!(!dual.animating());
        assert!(!dual.should_redraw());
    }

    /// A Dual over a state that asks for the first chat's row starts on it,
    /// before any input, whichever engine owns the chats.
    #[test]
    fn a_new_dual_starts_where_the_state_asks() {
        use crate::nav::keys;
        let mut shell = shell();
        let dual = Dual::new(&mut *shell);
        let first = dual.state().node.chat_at(0).map(keys::chat);
        assert!(first.is_some());
        assert_eq!(dual.state().screen().focus().current(), first);
    }

    /// The picker over a conversation the engine owns leaves the body to
    /// it while it is open and as it fades.
    #[test]
    fn the_picker_keeps_the_engines_conversation() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_chat(3);
        dual.finalize_view();
        run_out(&mut dual, &mut frame);
        let focus = dual.state().screen().focus().current();
        dual.state_mut().open_picker();
        dual.finalize_view();
        assert!(paint(&mut dual, &mut frame).is_some());
        run_out(&mut dual, &mut frame);
        // The body and the picker fit what the engine sets aside.
        assert_eq!(dual.stats().dropped, 0, "{:?}", dual.stats());
        // The picker takes no focus: the body keeps its own.
        assert_eq!(dual.state().screen().focus().current(), focus);
        dual.state_mut().close_picker();
        run_out(&mut dual, &mut frame);
        assert_eq!(dual.state().screen().focus().current(), focus);
    }

    /// The card as the board turns off lies over a body the engine owns,
    /// which stays the engine's: only the card is painted.
    #[test]
    fn the_ending_keeps_the_engines_body() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_display();
        dual.finalize_view();
        let _ = paint(&mut dual, &mut frame).unwrap();
        run_out(&mut dual, &mut frame);
        dual.state_mut().shutting_down();
        dual.finalize_view();
        let damage = paint(&mut dual, &mut frame).unwrap();
        let m = &BOARD.metrics;
        let left = ((m.width - 220) / 2) as i32;
        assert!(!damage.is_empty());
        assert!(
            damage
                .iter()
                .all(|r| r.origin.x >= left && r.right() <= left + 220 + 1),
            "{damage:?}"
        );
    }

    /// A glance or a banner over a screen whose body the engine owns leaves
    /// the body to it: only the card is painted, and the body is as it was
    /// once the card goes.
    #[test]
    fn a_glance_keeps_the_engines_body() {
        use crate::model::Glance;
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_display();
        dual.finalize_view();
        let _ = paint(&mut dual, &mut frame).unwrap();
        run_out(&mut dual, &mut frame);
        let before = frame.clone();
        dual.state_mut().glance = Some(Glance::KeyboardLight {
            on: true,
            until: u64::MAX,
        });
        dual.finalize_view();
        let damage = paint(&mut dual, &mut frame).unwrap();
        let m = &BOARD.metrics;
        let top = crate::view::glance_top(m) as i32;
        assert!(!damage.is_empty());
        assert!(
            damage
                .iter()
                .all(|r| r.origin.y >= top
                    && r.bottom() <= top + crate::view::GLANCE_HEIGHT as i32 + 3),
            "{damage:?}"
        );
        assert!(frame != before);
        run_out(&mut dual, &mut frame);
        dual.state_mut().glance = None;
        dual.finalize_view();
        let _ = paint(&mut dual, &mut frame).unwrap();
        run_out(&mut dual, &mut frame);
        assert!(frame == before, "the glance left a mark");
    }

    /// Locked, the engine paints all of the screen; it holds the screen's
    /// focus at nothing and eats what is asked for. Unlocked, the
    /// conversation is back as it was, focused where it was.
    #[test]
    fn the_lock_screen_is_the_engines() {
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_chat(CHAT);
        let _ = paint_body(&mut dual, &mut frame);
        dual.previous();
        dual.finalize_view();
        let held = dual.state().screen().focus().current();
        assert!(held.is_some());
        let unlocked = paint_body(&mut dual, &mut frame);

        dual.state_mut().lock();
        assert!(dual.should_redraw());
        let painted = dual.paint(&mut frame, w, h);
        let screen = umsh_embedded_gui::Size::new(w, h);
        let damage = painted
            .damage
            .expect("the engine did not paint the lock screen");
        assert!(damage.iter().any(|r| r.size == screen), "{damage:?}");
        assert_eq!(dual.state().screen().focus().current(), None);
        let hint = RawU16::from(crate::theme::TEXT_TERTIARY)
            .into_inner()
            .to_be_bytes();
        let rows = ((h - 24) * w * 2) as usize;
        assert!(frame[rows..].chunks(2).any(|p| p == hint), "no hint");
        // A request while locked is eaten.
        dual.state_mut().focus().request(held.unwrap());
        dual.finalize_view();
        assert_eq!(dual.state().screen().focus().current(), None);

        dual.state_mut().press_to_unlock(0);
        assert!(!dual.state().lock.locked);
        let after = paint_body(&mut dual, &mut frame);
        assert_eq!(dual.state().screen().focus().current(), held);
        assert!(after == unlocked, "the conversation came back changed");
    }

    /// Focus asked for on a screen the engine owns is there at once, and
    /// so is its rectangle.
    #[test]
    fn focus_asked_for_moves_the_engines_at_once() {
        use crate::nav::keys;
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        dual.state_mut().open_sounds();
        dual.finalize_view();
        let first = dual.focus_bounds().unwrap();
        dual.focus(keys::VOLUME);
        assert_eq!(dual.state().screen().focus().current(), Some(keys::VOLUME));
        let volume = dual.focus_bounds().unwrap();
        assert!(volume.origin.y > first.origin.y, "{volume:?} {first:?}");
    }

    /// Runs the loop until the engine has nothing more to draw and asserts
    /// that what it painted on the way covers the whole body below the
    /// strip: the screen now showing is the engine's, drawn all through.
    #[track_caller]
    fn paints_the_body(dual: &mut Dual<'_, impl Interface>, frame: &mut [u8]) {
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let mut painted: Option<Rect> = None;
        for _ in 0..64 {
            let now = dual.elapsed() + Duration::from_millis(16);
            dual.set_time(now);
            dual.finalize_view();
            for r in paint(dual, frame).expect("the engine paints") {
                painted = Some(painted.map_or(r, |p| p.union(&r)));
            }
            if !dual.should_redraw() {
                break;
            }
        }
        let painted =
            painted.unwrap_or_else(|| panic!("nothing was painted: {:?}", dual.state().screen()));
        let strip = BOARD.metrics.strip as i32;
        assert!(
            painted.origin.x <= 0
                && painted.origin.y <= strip
                && painted.right() >= w as i32
                && painted.bottom() >= h as i32,
            "{:?}: {painted:?}",
            dual.state().screen()
        );
    }

    /// Every screen is the engine's: the conversation, the pages it opens,
    /// and going back from them to it each paint the body through.
    #[test]
    fn every_screen_is_the_engines() {
        use crate::nav::Screen;
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        paints_the_body(&mut dual, &mut frame);
        dual.state_mut().open_chat(CHAT);
        paints_the_body(&mut dual, &mut frame);
        dual.state_mut().back();
        // A message's details, and the member who sent one.
        dual.state_mut().open_chat(1);
        paints_the_body(&mut dual, &mut frame);
        dual.state_mut().open_actions(0x101);
        dual.state_mut().details_from_actions();
        assert!(
            matches!(dual.state().screen(), Screen::Details { .. }),
            "{:?}",
            dual.state().screen()
        );
        paints_the_body(&mut dual, &mut frame);
        dual.state_mut().back();
        paints_the_body(&mut dual, &mut frame);
        dual.state_mut().back();
        dual.state_mut().open_chat(2);
        dual.state_mut().open_actions(2 << 8);
        dual.state_mut().view_member_from_actions();
        assert!(
            matches!(dual.state().screen(), Screen::Member { .. }),
            "{:?}",
            dual.state().screen()
        );
        paints_the_body(&mut dual, &mut frame);
        dual.state_mut().back();
        assert!(
            matches!(dual.state().screen(), Screen::Conversation { .. }),
            "{:?}",
            dual.state().screen()
        );
        paints_the_body(&mut dual, &mut frame);
        // Device's pages, each opened over the conversation and left, as
        // the stack holds only so many screens.
        let pages: [fn(&mut State); 5] = [
            State::open_display,
            State::open_channels,
            State::open_radio,
            State::open_clock,
            State::open_wifi,
        ];
        for open in pages {
            open(&mut dual.state_mut());
            assert!(
                matches!(dual.state().screen(), Screen::Device { .. }),
                "{:?}",
                dual.state().screen()
            );
            paints_the_body(&mut dual, &mut frame);
            dual.state_mut().back();
            paints_the_body(&mut dual, &mut frame);
        }
        // Every page of first run is the engine's.
        let mut shown = std::format!("{:?}", dual.state().screen());
        let setup: [fn(&mut State); 3] = [State::start_setup, State::continue_setup, |state| {
            state.choose_profile(0)
        }];
        for step in setup {
            step(&mut dual.state_mut());
            let now = std::format!("{:?}", dual.state().screen());
            assert_ne!(now, shown, "the step went nowhere");
            shown = now;
            paints_the_body(&mut dual, &mut frame);
        }
        dual.state_mut().lock();
        paints_the_body(&mut dual, &mut frame);
    }

    #[test]
    fn a_painted_frame_settles() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_display();
        dual.finalize_view();
        assert!(dual.should_redraw());
        let damage = paint(&mut dual, &mut frame).unwrap();
        assert!(!damage.is_empty());
        run_out(&mut dual, &mut frame);
        assert!(!dual.should_redraw());
        assert!(!dual.animating());
        // A change made unseen is not one to draw; one made as a change is.
        dual.state_mut().untracked().firmware = "fw-2026.11.01";
        assert!(!dual.should_redraw());
        dual.state_mut().status.silent = true;
        assert!(dual.should_redraw());
        run_out(&mut dual, &mut frame);
        assert!(!dual.should_redraw());
    }

    /// On a screen whose body the engine owns, the strip follows the state:
    /// a change to it repaints the strip, and nothing below it.
    #[test]
    fn the_strip_follows_the_state_over_the_engines_screens() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_display();
        dual.finalize_view();
        let _ = paint(&mut dual, &mut frame).unwrap();
        run_out(&mut dual, &mut frame);
        let before = frame.clone();
        dual.state_mut().status.silent = true;
        assert!(dual.should_redraw());
        dual.finalize_view();
        let damage = paint(&mut dual, &mut frame).unwrap();
        let strip = BOARD.metrics.strip as i32;
        assert!(!damage.is_empty());
        assert!(damage.iter().all(|r| r.bottom() <= strip), "{damage:?}");
        let rows = (BOARD.metrics.width * BOARD.metrics.strip * 2) as usize;
        assert!(frame[..rows] != before[..rows], "the strip did not change");
        assert!(frame[rows..] == before[rows..]);
    }

    #[test]
    fn turning_moves_the_engines_focus() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_display();
        dual.finalize_view();
        run_out(&mut dual, &mut frame);
        let first = dual.state().screen().focus().current();
        assert!(first.is_some());
        let bounds = dual.focus_bounds().unwrap();
        assert!(bounds.origin.y >= BOARD.metrics.strip as i32);
        dual.next();
        dual.finalize_view();
        let second = dual.state().screen().focus().current();
        assert_ne!(first, second);
        assert!(dual.should_redraw());
        run_out(&mut dual, &mut frame);
        dual.previous();
        dual.finalize_view();
        assert_eq!(dual.state().screen().focus().current(), first);
    }

    /// Paints the whole frame until nothing more moves; returns the screen
    /// below the strip.
    fn paint_body(dual: &mut Dual<'_, impl Interface>, frame: &mut [u8]) -> Vec<u8> {
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        for _ in 0..64 {
            let _ = dual.paint(frame, w, h);
            if !dual.should_redraw() {
                break;
            }
            let now = dual.elapsed() + Duration::from_millis(16);
            dual.set_time(now);
        }
        frame[(w * BOARD.metrics.strip * 2) as usize..].to_vec()
    }

    /// What changes with time alone reaches the screen: a read of the
    /// counters repaints Statistics.
    #[test]
    fn a_read_of_the_counters_repaints_them() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_statistics();
        let _ = crate::input::events(&mut dual, 1_000);
        let before = paint_body(&mut dual, &mut frame);
        assert!(!dual.should_redraw());
        // The node reads them again, and says so.
        dual.state().node.watch_statistics(true);
        assert!(crate::input::events(&mut dual, 6_000) || dual.should_redraw());
        assert!(dual.should_redraw());
        assert!(paint_body(&mut dual, &mut frame) != before);
    }

    /// Wi-Fi's spinner steps at the screen's deadline, as the board lets go
    /// of what has had its time.
    #[test]
    fn the_spinner_steps_at_its_deadline() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_wifi();
        // Looking for a saved network, with none in use: the spinner is in
        // the first rows.
        {
            let mut state = dual.state_mut();
            state.wifi.current.clear();
            state.wifi.searching = true;
        }
        let before = paint_body(&mut dual, &mut frame);
        assert!(!dual.should_redraw());
        let deadline = dual.state().screen_deadline().expect("a spinner's step");
        let phase = dual.state().spinner_phase();
        crate::input::expire(&mut dual, deadline);
        assert_ne!(dual.state().spinner_phase(), phase);
        assert!(dual.should_redraw());
        assert!(paint_body(&mut dual, &mut frame) != before);
    }

    /// The clock's minute turning over, as the board reads it, repaints
    /// Clock.
    #[test]
    fn a_new_minute_repaints_the_clock() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_clock();
        let before = paint_body(&mut dual, &mut frame);
        assert!(!dual.should_redraw());
        let time = dual.state().wall_time.expect("the fixture's clock");
        dual.state_mut().set_wall_time(Some((time / 60 + 1) * 60));
        assert!(dual.should_redraw());
        assert!(paint_body(&mut dual, &mut frame) != before);
    }

    /// The minute turning over, as the board reads it, repaints the Chats
    /// list, whose ages count to it.
    #[test]
    fn a_new_minute_repaints_the_chats() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        let before = paint_body(&mut dual, &mut frame);
        assert!(!dual.should_redraw());
        let time = dual.state().wall_time.expect("the fixture's clock");
        dual.state_mut().set_wall_time(Some((time / 60 + 1) * 60));
        assert!(dual.should_redraw());
        assert!(paint_body(&mut dual, &mut frame) != before);
    }

    /// A ping waiting for its answer is painted again when its spinner
    /// steps: the screen's own deadline, which the board's loop expires.
    #[test]
    fn a_waiting_ping_repaints_as_its_spinner_steps() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        {
            let mut state = dual.state_mut();
            let peer = state.peer_at(0).expect("a saved peer").id;
            state.open_peer(peer);
            state.open_ping();
        }
        dual.finalize_view();
        let before = paint_body(&mut dual, &mut frame);
        assert!(!dual.should_redraw());
        let at = dual.state().screen_deadline().expect("the spinner steps");
        crate::input::expire(&mut dual, at);
        assert!(dual.should_redraw());
        assert!(paint_body(&mut dual, &mut frame) != before);
    }

    /// A finger held on a chat's row for the hold time, as the board's loop
    /// times it, opens the chat's menu; lifting it then opens nothing.
    #[cfg(feature = "touch")]
    #[test]
    fn a_finger_held_on_a_chat_opens_its_menu() {
        use crate::input::{self, Input, TouchPhase};
        use crate::nav::{ChatMenu, keys};
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        let _ = paint_body(&mut dual, &mut frame);
        let chat = dual.state().node.chat_at(1).expect("a second chat");
        let row = dual
            .gui
            .rect_of(keys::chat(chat))
            .expect("its row is built");
        let (x, y) = (
            (row.origin.x + row.size.width as i32 / 2) as i16,
            (row.origin.y + row.size.height as i32 / 2) as i16,
        );
        // The board's loop sets the clock, takes the input in, and paints.
        let mut at = |dual: &mut Dual<'_, _>, phase, ms: u64| {
            dual.set_time(Duration::from_millis(ms));
            input::apply(
                dual,
                Input::Touch {
                    phase,
                    x,
                    y,
                    at: ms,
                },
                ms,
            );
            let _ = dual.paint(&mut frame, BOARD.metrics.width, BOARD.metrics.height);
        };
        at(&mut dual, TouchPhase::Started, 10_000);
        // Held: no input, only the loop's frames.
        for ms in (10_016..=10_520).step_by(16) {
            dual.set_time(Duration::from_millis(ms));
            dual.finalize_view();
        }
        let menu = |dual: &Dual<'_, _>| match dual.state().screen() {
            crate::nav::Screen::Chats { menu, .. } => *menu,
            other => panic!("left the chats for {other:?}"),
        };
        assert_eq!(menu(&dual), Some(ChatMenu::Open(chat)));
        assert_eq!(
            dual.state().screen().focus().current(),
            Some(keys::CHAT_SHOW)
        );
        at(&mut dual, TouchPhase::Ended, 10_600);
        assert_eq!(menu(&dual), Some(ChatMenu::Open(chat)));
    }

    /// A tap on Shut down in the Device list, shown only because the rail's
    /// focus is on Device, enters Device: its confirmation shows, Cancel
    /// focused, rather than the Chats list coming back over it.
    #[cfg(feature = "touch")]
    #[test]
    fn a_tap_on_a_previewed_list_enters_its_section() {
        use crate::input::{self, Input, TouchPhase};
        use crate::model::Section;
        use crate::nav::{DeviceConfirm, Screen, keys};
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        assert_eq!(dual.state().section, Section::Chats);
        dual.focus(keys::rail(Section::Device));
        let _ = paint_body(&mut dual, &mut frame);
        let mut ms = 10_000;
        let mut touch = |dual: &mut Dual<'_, _>, phase, (x, y): (i16, i16), ms: u64| {
            dual.set_time(Duration::from_millis(ms));
            input::apply(
                dual,
                Input::Touch {
                    phase,
                    x,
                    y,
                    at: ms,
                },
                ms,
            );
            let _ = dual.paint(&mut frame, BOARD.metrics.width, BOARD.metrics.height);
        };
        // Up to the list's end, where Shut down is.
        for _ in 0..2 {
            touch(&mut dual, TouchPhase::Started, (180, 200), ms);
            for step in 1..=9 {
                ms += 20;
                touch(&mut dual, TouchPhase::Moved, (180, 200 - 20 * step), ms);
            }
            ms += 200;
            touch(&mut dual, TouchPhase::Ended, (180, 20), ms);
            for _ in 0..100 {
                ms += 20;
                dual.set_time(Duration::from_millis(ms));
                input::expire(&mut dual, ms);
                dual.finalize_view();
            }
        }
        assert_eq!(dual.state().section, Section::Chats);
        let row = dual
            .gui
            .rect_of(keys::SHUT_DOWN)
            .expect("Shut down is built");
        let at = (
            (row.origin.x + row.size.width as i32 / 2) as i16,
            (row.origin.y + row.size.height as i32 / 2) as i16,
        );
        assert!(
            row.origin.y >= 0 && at.1 < BOARD.metrics.height as i16,
            "Shut down is on screen: {row:?}"
        );
        ms += 1000;
        touch(&mut dual, TouchPhase::Started, at, ms);
        touch(&mut dual, TouchPhase::Ended, at, ms + 50);
        assert_eq!(dual.state().section, Section::Device);
        assert!(matches!(
            dual.state().screen(),
            Screen::Chats {
                confirm: Some(DeviceConfirm::ShutDown),
                ..
            }
        ));
        assert_eq!(
            dual.state().screen().focus().current(),
            Some(keys::SHUT_DOWN_CANCEL)
        );
        // The card is drawn: Cancel is on screen.
        assert!(dual.gui.rect_of(keys::SHUT_DOWN_CANCEL).is_some());
    }

    /// A turn of the wheel, or a roll of the trackball, that only moves
    /// focus through a conversation changes nothing the view is built
    /// from, a second turning over included: the engine is not told to
    /// build before focus moves, only to follow focus.
    #[test]
    fn moving_focus_through_a_conversation_changes_no_state() {
        use crate::input::{self, Arrow, Input};
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_chat(3);
        dual.finalize_view();
        run_out(&mut dual, &mut frame);
        // Off the composer, whose keyboard leaves with it.
        input::apply(&mut dual, Input::Turn(-1), 5_000);
        assert_eq!(dual.state().keyboard.field(), None);
        run_out(&mut dual, &mut frame);
        let inputs = [
            Input::Turn(-1),
            Input::Move(Arrow::Down),
            Input::Move(Arrow::Up),
            Input::Turn(1),
        ];
        let mut now = 5_000;
        let mut focus = dual.state().screen().focus().current();
        for input in inputs {
            now += 1_000;
            let changes = dual.changes;
            input::apply(&mut dual, input, now);
            let moved = dual.state().screen().focus().current();
            assert_ne!(moved, focus, "{input:?} moved no focus");
            assert_eq!(dual.changes, changes, "{input:?} changed the state");
            focus = moved;
            run_out(&mut dual, &mut frame);
        }
    }

    #[test]
    fn builds_are_timed_once_a_clock_is_set() {
        fn clock() -> u64 {
            static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
            let start = START.get_or_init(std::time::Instant::now);
            // Never less than a microsecond a reading, so no build is free.
            u64::try_from(start.elapsed().as_micros()).unwrap()
                + 1
                + CALLS.fetch_add(1, Ordering::Relaxed)
        }
        static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        set_build_clock(clock);
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        dual.state_mut().open_display();
        dual.finalize_view();
        assert!(take_build_micros() > 0);
    }
}
