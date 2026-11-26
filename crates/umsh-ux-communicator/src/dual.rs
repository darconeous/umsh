//! The interface drawn by two engines: the screens the sketch has by
//! `umsh-embedded-gui`, and the rest by Buoyant, to measure the one against
//! the other on a device.
//!
//! [`Dual`] implements [`Interface`] over an [`Interface`] that draws
//! through Buoyant (a [`Shell`](crate::shell::Shell)). While the screen
//! shown is one the sketch has, with nothing over it, inputs go to the
//! engine, and the board paints with [`Dual::paint_engine`] rather than
//! [`render`](Interface::render). The engine draws below the status strip;
//! the strip stays as Buoyant last drew it.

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
use crate::sketch;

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

/// The sketch's root, timed when a clock is set.
#[allow(unsafe_code)]
fn timed_root(state: &State, ui: &mut sketch::Ui) {
    let clock = CLOCK.load(Ordering::Relaxed);
    if clock.is_null() {
        sketch::root(state, ui);
        return;
    }
    // SAFETY: only `set_build_clock` stores here, and only a `fn() -> u64`.
    let clock = unsafe { core::mem::transmute::<*mut (), fn() -> u64>(clock) };
    let began = clock();
    sketch::root(state, ui);
    let spent = u32::try_from(clock().saturating_sub(began)).unwrap_or(u32::MAX);
    // Only the interface's task builds, so a load and a store do.
    let total = BUILD_MICROS.load(Ordering::Relaxed);
    BUILD_MICROS.store(total.saturating_add(spent), Ordering::Relaxed);
}

/// The interface drawn by the engine where the sketch has the screen, and
/// by `I` everywhere else.
pub struct Dual<'a, I> {
    buoyant: &'a mut I,
    gui: Gui<State>,
    /// The status strip's height, above the engine's room.
    strip: u32,
    /// Whether the engine may draw at all: the A/B switch.
    engine: bool,
    /// Whether the engine has the screen, as of the last call.
    on_engine: bool,
    /// The state changed through [`state_mut`](Interface::state_mut) since
    /// the engine or Buoyant last heard of it.
    changed: bool,
    /// The touch in progress, for [`cancel_touch`](Interface::cancel_touch):
    /// its finger and where it last was, in the engine's coordinates.
    #[cfg(feature = "touch")]
    touch: Option<(u8, umsh_embedded_gui::Point)>,
}

impl<'a, I: Interface> Dual<'a, I> {
    /// Both engines over `buoyant`'s state, the new one allowed to draw.
    /// The engine sets aside what it builds with here, on the heap.
    pub fn new(buoyant: &'a mut I) -> Self {
        let board = buoyant.state().board;
        let gui = Gui::new(umsh_embedded_gui::Config {
            build: timed_root,
            ..sketch::config(board)
        });
        let mut dual = Self {
            buoyant,
            gui,
            strip: board.metrics.strip,
            engine: true,
            on_engine: false,
            changed: false,
            #[cfg(feature = "touch")]
            touch: None,
        };
        dual.route();
        dual
    }

    /// The interface as Buoyant draws it.
    pub fn buoyant(&mut self) -> &mut I {
        self.buoyant
    }

    /// Whether the engine may draw.
    pub const fn engine(&self) -> bool {
        self.engine
    }

    /// Lets the engine draw the screens the sketch has, or leaves them all
    /// to Buoyant.
    pub fn set_engine(&mut self, engine: bool) {
        self.engine = engine;
        self.route();
    }

    /// Whether the engine has the screen: the next frame is painted with
    /// [`paint_engine`](Self::paint_engine) rather than
    /// [`render`](Interface::render).
    pub fn on_engine(&mut self) -> bool {
        self.route()
    }

    /// The status strip's height: the engine's rows start this far down.
    pub const fn strip(&self) -> u32 {
        self.strip
    }

    /// Whether the engine has something in motion, or a deadline, that
    /// needs another frame.
    pub fn animating(&self) -> bool {
        self.on_engine && self.gui.next_frame().is_some()
    }

    /// Makes the engine's next paint a whole one: what it sent last did not
    /// reach the panel.
    pub fn damage_all(&mut self) {
        self.gui.damage_all();
    }

    /// How the engine's last frame went.
    pub fn stats(&self) -> Stats {
        self.gui.stats()
    }

    /// Paints what changed below the strip into `frame`, a whole screen
    /// `width` by `height` of big-endian RGB565, and returns the
    /// rectangles that changed, in the engine's coordinates: below the
    /// strip, so [`strip`](Self::strip) rows down on the screen. `None`
    /// when Buoyant has the screen, or `frame` is not that size.
    pub fn paint_engine(&mut self, frame: &mut [u8], width: u32, height: u32) -> Option<&[Rect]> {
        if !self.route() {
            return None;
        }
        let body = frame.get_mut((self.strip * width * 2) as usize..)?;
        let mut body = Framebuffer::new(body, width, height.checked_sub(self.strip)?)?;
        Some(self.gui.paint(self.buoyant.state(), &mut body))
    }

    /// Which engine has the screen now; on a change, tells the one taking
    /// it to draw it all again. A change to the state made through
    /// [`state_mut`](Interface::state_mut) goes to the one that has it.
    fn route(&mut self) -> bool {
        let engine = self.engine && sketch::ported(self.buoyant.state());
        if engine != self.on_engine {
            self.on_engine = engine;
            self.changed = true;
            if engine {
                // What is in the frame is Buoyant's.
                self.gui.damage_all();
            }
        }
        if self.changed {
            self.changed = false;
            if engine {
                self.gui.state_changed();
            } else {
                self.buoyant.state_mut().mark_changed();
            }
        }
        engine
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

    fn finalize_view(&mut self) {
        if self.route() {
            self.settle();
        } else {
            self.buoyant.finalize_view();
        }
    }

    fn should_redraw(&mut self) -> bool {
        if self.route() {
            self.gui.needs_paint() || self.gui.next_frame().is_some()
        } else {
            self.buoyant.should_redraw()
        }
    }

    /// Draws through Buoyant, whichever engine has the screen: Buoyant
    /// lays it out again first, and the engine paints it all next time.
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

    fn select(&mut self) {
        if self.route() {
            let _ = self.press(Key::Enter);
        } else {
            self.buoyant.select();
        }
    }

    fn next(&mut self) {
        if self.route() {
            let _ = self.move_focus(Move::Next);
        } else {
            self.buoyant.next();
        }
    }

    fn previous(&mut self) {
        if self.route() {
            let _ = self.move_focus(Move::Previous);
        } else {
            self.buoyant.previous();
        }
    }

    fn key(&mut self, key: Key) -> bool {
        if self.route() {
            self.press(key) != KeyResponse::Ignored
        } else {
            self.buoyant.key(key)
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
        }
    }

    fn focus(&mut self, key: FocusKey) {
        if self.route() {
            self.buoyant.state_mut().untracked().focus().request(key);
            self.settle();
        } else {
            self.buoyant.focus(key);
        }
    }

    fn focus_bounds(&self) -> Option<Rectangle> {
        if !self.on_engine {
            return self.buoyant.focus_bounds();
        }
        let rect = self
            .gui
            .rect_of(self.buoyant.state().screen().focus().current()?)?;
        Some(Rectangle::new(
            buoyant::primitives::Point::new(rect.origin.x, rect.origin.y + self.strip as i32),
            Size::new(rect.size.width, rect.size.height),
        ))
    }

    #[cfg(feature = "touch")]
    fn focus_at(&mut self, point: Point) -> bool {
        if self.route() {
            false
        } else {
            self.buoyant.focus_at(point)
        }
    }

    #[cfg(feature = "touch")]
    fn send_touch(&mut self, touch: &Touch) {
        use umsh_embedded_gui::Phase;
        if !self.route() {
            self.buoyant.send_touch(touch);
            return;
        }
        let phase = match touch.phase {
            embedded_touch::Phase::Started => Phase::Began,
            embedded_touch::Phase::Moved => Phase::Moved,
            embedded_touch::Phase::Ended => Phase::Ended,
            embedded_touch::Phase::Cancelled => Phase::Canceled,
            embedded_touch::Phase::Hovering(_) => return,
        };
        let at =
            umsh_embedded_gui::Point::new(touch.location.x, touch.location.y - self.strip as i32);
        self.touch = matches!(phase, Phase::Began | Phase::Moved).then_some((touch.id, at));
        self.send(umsh_embedded_gui::Touch::new(touch.id, phase, at));
    }

    #[cfg(feature = "touch")]
    fn cancel_touch(&mut self) {
        if !self.route() {
            self.buoyant.cancel_touch();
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

    #[test]
    fn the_engine_has_only_the_sketched_screens() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        assert!(!dual.on_engine(), "{:?}", dual.state().screen());
        dual.state_mut().open_display();
        dual.finalize_view();
        assert!(dual.on_engine());
        dual.state_mut().open_channels();
        assert!(dual.on_engine());
        dual.set_engine(false);
        assert!(!dual.on_engine());
        dual.set_engine(true);
        assert!(dual.on_engine());
        dual.state_mut().lock();
        assert!(!dual.on_engine());
        assert!(paint(&mut dual, &mut frame()).is_none());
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

    #[test]
    fn switching_hands_the_whole_screen_over() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_channels();
        dual.finalize_view();
        assert!(paint(&mut dual, &mut frame).is_some());
        run_out(&mut dual, &mut frame);

        // To Buoyant: it lays the screen out again and draws it all.
        dual.set_engine(false);
        assert!(dual.should_redraw());
        assert!(paint(&mut dual, &mut frame).is_none());
        dual.finalize_view();
        assert!(dual.buoyant().should_redraw());

        // Back to the engine: it paints all of the room below the strip.
        dual.set_engine(true);
        assert!(dual.should_redraw());
        dual.finalize_view();
        let damage = paint(&mut dual, &mut frame).unwrap();
        let body = umsh_embedded_gui::Size::new(BOARD.metrics.width, BOARD.metrics.below_strip());
        assert!(damage.iter().any(|r| r.size == body), "{damage:?}");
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
