//! The interface drawn by two engines: `umsh-embedded-gui` over the whole
//! screen, and Buoyant for the bodies of the screens not ported to it.
//!
//! [`Dual`] implements [`Interface`] over an [`Interface`] that draws
//! through Buoyant (a [`Shell`](crate::shell::Shell)). Each frame is one of
//! two kinds:
//!
//! - The engine owns the body ([`on_engine`](Dual::on_engine)), as it
//!   always does while locked: it paints what changed with
//!   [`paint_engine`](Dual::paint_engine), and the board sends those
//!   rectangles. Inputs go to the engine, which also settles the screen's
//!   focus: to nothing, on the lock screen, as Buoyant did.
//! - Buoyant owns it: Buoyant [`render`](Interface::render)s the whole
//!   screen, then [`paint_over`](Dual::paint_over) paints all the engine
//!   draws over it, and the board sends what changed of the whole frame.
//!   Inputs go to Buoyant.
//!
//! [`Dual::paint`] does whichever the frame needs into a byte frame, for
//! the host and tests. The engine draws the status strip over every
//! screen, in the room Buoyant leaves it, and a glance, a banner, the
//! character picker, or the ending over it. A fading picker is laid over
//! Buoyant's screen drawn afresh each frame, never over the frame before.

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
    /// The rectangles that changed, where the engine painted the frame;
    /// `None` where Buoyant did, and any of it may have.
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
    /// The touch in progress, for [`cancel_touch`](Interface::cancel_touch):
    /// its finger and where it last was.
    #[cfg(feature = "touch")]
    touch: Option<(u8, umsh_embedded_gui::Point)>,
}

impl<'a, I: Interface> Dual<'a, I> {
    /// Both engines over `buoyant`'s state, the new one allowed to draw the
    /// bodies it has, laid out and ready for the first input: the focus the
    /// state starts by asking for is settled by whichever engine owns the
    /// body. `buoyant` must not have been laid out yet, or Buoyant would
    /// have taken that request for a body it may not own. The engine sets
    /// aside what it builds with here, on the heap.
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

    /// Whether the engine may draw the bodies it has.
    pub fn engine(&self) -> bool {
        self.buoyant.state().engine_bodies
    }

    /// Lets the engine draw the bodies it has, or leaves them all to
    /// Buoyant. What it draws over every screen it draws either way.
    pub fn set_engine(&mut self, engine: bool) {
        self.buoyant.state_mut().untracked().engine_bodies = engine;
        self.route();
    }

    /// Whether the engine owns the screen's body: the next frame is painted
    /// with [`paint_engine`](Self::paint_engine), rather than Buoyant's
    /// [`render`](Interface::render) and [`paint_over`](Self::paint_over).
    pub fn on_engine(&mut self) -> bool {
        self.route()
    }

    /// Whether the engine has something in motion, or a deadline, that
    /// needs another frame, whoever owns the body.
    pub fn animating(&self) -> bool {
        self.gui.next_frame().is_some()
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

    /// Paints what changed into `frame`, a whole screen `width` by
    /// `height` of big-endian RGB565, and returns the rectangles that
    /// changed, in the screen's coordinates. `None` when Buoyant owns the
    /// body, or `frame` is not that size.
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
    /// that holds the last frame painted: by the engine alone where it owns
    /// the body, else by Buoyant and the engine over it.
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

    /// Which engine owns the body now; on a change, tells the one taking it
    /// to draw it all again. A change to the state made through
    /// [`state_mut`](Interface::state_mut) goes to the engine, which draws
    /// over every screen, and to Buoyant where it owns the body. Inputs
    /// Buoyant takes change the state behind `changed`, so each tells the
    /// engine itself.
    fn route(&mut self) -> bool {
        let engine = view::engine_owns_body(self.buoyant.state());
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

    /// Lays out the engine, and Buoyant where it owns the body: only the
    /// engine that owns it settles the screen's focus. Buoyant is never
    /// laid out over a body it does not own.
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

    /// Draws through Buoyant, whoever owns the body: Buoyant lays it out
    /// again first, and the engine paints it all next time.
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

    /// The whole screen as Buoyant alone draws it, as big-endian RGB565.
    fn buoyant_frame(shell: &mut impl Interface) -> Vec<u8> {
        use buoyant::render_target::EmbeddedGraphicsRenderTarget;
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let mut frame = frame();
        let mut bytes = Bytes {
            frame: &mut frame,
            width: w,
            height: h,
        };
        let mut target =
            EmbeddedGraphicsRenderTarget::new_hinted(&mut bytes, crate::theme::BACKGROUND);
        shell.finalize_view();
        shell.render(&mut target);
        frame
    }

    /// The chat these tests open: its conversation is Buoyant's screen.
    const CHAT: crate::model::ChatId = 3;

    /// Laid out on the chats, then on the conversation [`CHAT`], as a Dual
    /// is: the reference for what Buoyant draws there.
    fn conversation_shell() -> Box<impl Interface> {
        let mut shell = shell();
        shell.finalize_view();
        shell.state_mut().open_chat(CHAT);
        shell.finalize_view();
        shell
    }

    /// Opens the conversation [`CHAT`], Buoyant's screen: the sketched one,
    /// with `gui-sketch`, is handed back to Buoyant.
    fn open_buoyants(dual: &mut Dual<'_, impl Interface>) {
        dual.state_mut().open_chat(CHAT);
        #[cfg(feature = "gui-sketch")]
        dual.set_engine(false);
        dual.finalize_view();
        assert!(!dual.on_engine());
    }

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
        assert!(dual.on_engine());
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

    /// Buoyant taking the body as a card fades out cuts the fade: its
    /// frame is drawn afresh, and nothing of the card can be kept over it.
    #[test]
    fn buoyant_taking_the_body_cuts_a_card_fading_out() {
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        card_closed(&mut dual, &mut frame);
        assert!(loop_frame(&mut dual, &mut frame, 1000));
        dual.state_mut().open_chat(CHAT);
        #[cfg(feature = "gui-sketch")]
        dual.set_engine(false);
        assert!(!dual.on_engine());
        dual.set_time(Duration::from_millis(1016));
        let _ = dual.paint(&mut frame, w, h);
        assert!(!dual.animating(), "the fade went on over Buoyant's frame");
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

    /// Over a screen Buoyant owns, the engine paints the status strip, in
    /// the room Buoyant leaves it, and nothing else: below the strip the
    /// frame is Buoyant's, pixel for pixel.
    #[test]
    fn over_buoyants_screens_the_engine_paints_the_strip() {
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let strip = (w * BOARD.metrics.strip * 2) as usize;
        let mut theirs = conversation_shell();
        let expected = buoyant_frame(&mut *theirs);
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        open_buoyants(&mut dual);
        let mut frame = frame();
        let painted = dual.paint(&mut frame, w, h);
        assert!(painted.damage.is_none());
        assert!(
            frame[strip..] == expected[strip..],
            "the engine painted over Buoyant's conversation"
        );
        let chrome = RawU16::from(crate::theme::CHROME)
            .into_inner()
            .to_be_bytes();
        let background = RawU16::from(crate::theme::BACKGROUND)
            .into_inner()
            .to_be_bytes();
        assert!(expected[..strip].chunks(2).all(|p| p == background));
        assert!(frame[..strip].chunks(2).any(|p| p == chrome));
    }

    /// A banner over a screen Buoyant owns is the engine's: it lies over
    /// Buoyant's pixels, and once it goes, Buoyant's are all there is
    /// below the strip again.
    #[test]
    fn over_buoyants_screens_the_engine_paints_the_banner() {
        use crate::model::{Banner, Notice};
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let strip = (w * BOARD.metrics.strip * 2) as usize;
        let mut theirs = conversation_shell();
        let expected = buoyant_frame(&mut *theirs);
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        open_buoyants(&mut dual);
        let mut frame = frame();
        let _ = dual.paint(&mut frame, w, h);
        dual.state_mut().banner = Some(Banner {
            notice: Notice::BatteryLow { percent: 9 },
            until: u64::MAX,
        });
        assert!(dual.should_redraw());
        assert!(!dual.on_engine());
        let _ = dual.paint(&mut frame, w, h);
        let banner = RawU16::from(crate::theme::BANNER)
            .into_inner()
            .to_be_bytes();
        let at = (((BOARD.metrics.strip + 3) * w + w / 2) * 2) as usize;
        assert_eq!(frame[at..at + 2], banner, "no banner over the conversation");
        dual.state_mut().banner = None;
        assert!(dual.should_redraw());
        let _ = dual.paint(&mut frame, w, h);
        assert!(frame[strip..] == expected[strip..], "the banner stayed");
    }

    /// As the board turns off, the engine draws what the screen says over
    /// a screen Buoyant owns, and the body stays Buoyant's: the card over
    /// it, then the empty battery over all of it, strip included.
    #[test]
    fn over_buoyants_screens_the_engine_paints_the_ending() {
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let strip = (w * BOARD.metrics.strip * 2) as usize;
        let pixel = |color| RawU16::from(color).into_inner().to_be_bytes();
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        open_buoyants(&mut dual);
        let mut frame = frame();
        let _ = dual.paint(&mut frame, w, h);
        dual.state_mut().shutting_down();
        assert!(dual.should_redraw());
        assert!(!dual.on_engine());
        let _ = dual.paint(&mut frame, w, h);
        let at = (((h / 2) * w + w / 2 - 100) * 2) as usize;
        assert_eq!(frame[at..at + 2], pixel(crate::theme::MENU), "no card");
        assert!(
            frame[..strip]
                .chunks(2)
                .any(|p| p == pixel(crate::theme::CHROME))
        );
        dual.state_mut().battery_empty(false);
        assert!(dual.should_redraw());
        let _ = dual.paint(&mut frame, w, h);
        let background = pixel(crate::theme::BACKGROUND);
        assert!(frame.chunks(2).all(|p| p == background), "the screen shows");
        dual.state_mut().battery_empty(true);
        let _ = dual.paint(&mut frame, w, h);
        assert!(frame.chunks(2).any(|p| p == pixel(crate::theme::RED)));
    }

    /// The character picker over a screen Buoyant owns is the engine's: it
    /// fades in over Buoyant's pixels, every frame of its fade out is laid
    /// over Buoyant's screen drawn afresh, and once it has gone, Buoyant's
    /// are all there is below the strip again.
    #[test]
    fn over_buoyants_screens_the_engine_paints_the_picker() {
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let strip = (w * BOARD.metrics.strip * 2) as usize;
        let mut theirs = conversation_shell();
        let expected = buoyant_frame(&mut *theirs);
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        open_buoyants(&mut dual);
        let mut frame = frame();
        let at = |ms: u64, dual: &mut Dual<'_, _>, frame: &mut Vec<u8>| {
            dual.set_time(Duration::from_millis(ms));
            let _ = dual.paint(frame, w, h);
        };
        at(0, &mut dual, &mut frame);
        dual.state_mut().open_picker();
        assert!(dual.should_redraw());
        assert!(!dual.on_engine());
        at(0, &mut dual, &mut frame);
        assert!(dual.animating(), "no fade in");
        at(1000, &mut dual, &mut frame);
        let menu = RawU16::from(crate::theme::MENU).into_inner().to_be_bytes();
        let top = BOARD.metrics.height - 6 - crate::ui::picker_height(&BOARD.metrics);
        let i = (((top + 40) * w + 12) * 2) as usize;
        assert_eq!(frame[i..i + 2], menu, "no picker over the conversation");
        let open = frame.clone();

        dual.state_mut().uptime = 1000;
        dual.state_mut().close_picker();
        at(1000, &mut dual, &mut frame);
        assert!(dual.should_redraw(), "no fade out");
        at(1100, &mut dual, &mut frame);
        assert!(frame != open && frame[strip..] != expected[strip..]);
        // Each frame of the fade lies over Buoyant's screen as drawn, not
        // over the frame before: drawn again at the same moment, it is the
        // same.
        let fading = frame.clone();
        at(1100, &mut dual, &mut frame);
        assert!(frame == fading, "the fade compounded");
        at(1300, &mut dual, &mut frame);
        assert!(frame[strip..] == expected[strip..], "the picker stayed");
        dual.state_mut().expire(1200);
        assert!(dual.state().picker_closing.is_none());
        at(1400, &mut dual, &mut frame);
        assert!(frame[strip..] == expected[strip..]);
    }

    /// The picker over a conversation the engine owns leaves the body to
    /// it: no handing over to Buoyant while it is open or as it fades.
    #[cfg(feature = "gui-sketch")]
    #[test]
    fn the_picker_keeps_the_engines_conversation() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_chat(3);
        dual.finalize_view();
        assert!(dual.on_engine());
        run_out(&mut dual, &mut frame);
        let focus = dual.state().screen().focus().current();
        dual.state_mut().open_picker();
        assert!(dual.on_engine());
        dual.finalize_view();
        assert!(paint(&mut dual, &mut frame).is_some());
        run_out(&mut dual, &mut frame);
        // The body and the picker fit what the engine sets aside.
        assert_eq!(dual.stats().dropped, 0, "{:?}", dual.stats());
        // The picker takes no focus: the body keeps its own.
        assert_eq!(dual.state().screen().focus().current(), focus);
        dual.state_mut().close_picker();
        assert!(dual.on_engine());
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
        assert!(dual.on_engine());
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
    /// the body to it: no handing over to Buoyant, only the card painted,
    /// and the body as it was once the card goes.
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
        assert!(dual.on_engine());
        dual.finalize_view();
        let damage = paint(&mut dual, &mut frame).unwrap();
        let m = &BOARD.metrics;
        let top = crate::ui::glance_top(m) as i32;
        assert!(!damage.is_empty());
        assert!(
            damage
                .iter()
                .all(|r| r.origin.y >= top
                    && r.bottom() <= top + crate::ui::GLANCE_HEIGHT as i32 + 3),
            "{damage:?}"
        );
        assert!(frame != before);
        run_out(&mut dual, &mut frame);
        dual.state_mut().glance = None;
        assert!(dual.on_engine());
        dual.finalize_view();
        let _ = paint(&mut dual, &mut frame).unwrap();
        run_out(&mut dual, &mut frame);
        assert!(frame == before, "the glance left a mark");
    }

    /// Locked, the engine owns the screen and paints all of it, over what
    /// Buoyant drew; it holds the screen's focus at nothing, as Buoyant did,
    /// and eats what is asked for. Unlocked, the body is Buoyant's again,
    /// focused where it was.
    #[test]
    fn the_lock_screen_is_the_engines() {
        use embedded_graphics::pixelcolor::raw::{RawData, RawU16};
        let (w, h) = (BOARD.metrics.width, BOARD.metrics.height);
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        open_buoyants(&mut dual);
        let mut frame = frame();
        let _ = dual.paint(&mut frame, w, h);
        dual.previous();
        dual.finalize_view();
        let held = dual.state().screen().focus().current();
        assert!(held.is_some());
        let unlocked = {
            let _ = dual.paint(&mut frame, w, h);
            frame.clone()
        };

        dual.state_mut().lock();
        assert!(dual.should_redraw());
        assert!(dual.on_engine());
        let painted = dual.paint(&mut frame, w, h);
        let screen = umsh_embedded_gui::Size::new(w, h);
        let damage = painted.damage.expect("Buoyant painted the lock screen");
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
        assert!(!dual.on_engine());
        let _ = dual.paint(&mut frame, w, h);
        assert_eq!(dual.state().screen().focus().current(), held);
        assert!(frame == unlocked, "the conversation came back changed");
    }

    /// Where Buoyant owns the body, the engine leaves the screen's focus to
    /// it: a request the engine could not meet is Buoyant's to take.
    #[test]
    fn buoyant_keeps_the_focus_of_its_screens() {
        let mut theirs = conversation_shell();
        let expected = theirs.state().screen().focus().current();
        assert!(expected.is_some());
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        open_buoyants(&mut dual);
        dual.finalize_view();
        assert_eq!(dual.state().screen().focus().current(), expected);
        // Moved by Buoyant, it stays where Buoyant put it.
        theirs.previous();
        theirs.finalize_view();
        assert_ne!(theirs.state().screen().focus().current(), expected);
        dual.previous();
        dual.finalize_view();
        dual.finalize_view();
        assert_eq!(
            dual.state().screen().focus().current(),
            theirs.state().screen().focus().current()
        );
    }

    /// An input Buoyant takes changes the state behind the engine's back,
    /// and the engine, which draws over every screen, builds again.
    #[test]
    fn inputs_buoyant_takes_reach_the_engine() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        open_buoyants(&mut dual);
        dual.finalize_view();
        assert!(!dual.animating());
        dual.previous();
        assert!(dual.animating(), "the engine missed a turn Buoyant took");
        dual.finalize_view();
        assert!(!dual.animating());
        dual.select();
        assert!(dual.animating(), "the engine missed a press Buoyant took");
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

    /// Every screen but the conversation is the engine's whatever
    /// `set_engine` says, the pages the conversation opens among them; the
    /// conversation, not yet ported, is Buoyant's, and the sketched
    /// conversation follows `set_engine`.
    #[test]
    fn everything_but_the_conversation_is_the_engines() {
        use crate::nav::Screen;
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        assert!(dual.on_engine());
        dual.state_mut().open_chat(CHAT);
        assert_eq!(dual.on_engine(), cfg!(feature = "gui-sketch"));
        #[cfg(feature = "gui-sketch")]
        {
            dual.set_engine(false);
            assert!(!dual.on_engine());
            dual.set_engine(true);
            assert!(dual.on_engine());
            dual.set_engine(false);
        }
        dual.state_mut().back();
        // A message's details, and the member who sent one, are the
        // engine's, and going back from them hands the conversation back.
        dual.state_mut().open_chat(1);
        assert!(!dual.on_engine());
        dual.state_mut().open_actions(0x101);
        dual.state_mut().details_from_actions();
        assert!(
            matches!(dual.state().screen(), Screen::Details { .. }),
            "{:?}",
            dual.state().screen()
        );
        assert!(dual.on_engine());
        assert!(paint(&mut dual, &mut frame()).is_some());
        dual.state_mut().back();
        assert!(!dual.on_engine());
        dual.state_mut().back();
        dual.state_mut().open_chat(2);
        dual.state_mut().open_actions(2 << 8);
        dual.state_mut().view_member_from_actions();
        assert!(
            matches!(dual.state().screen(), Screen::Member { .. }),
            "{:?}",
            dual.state().screen()
        );
        assert!(dual.on_engine());
        dual.state_mut().back();
        assert!(!dual.on_engine());
        #[cfg(feature = "gui-sketch")]
        dual.set_engine(true);
        dual.state_mut().open_display();
        dual.finalize_view();
        assert!(dual.on_engine());
        dual.state_mut().open_channels();
        assert!(dual.on_engine());
        dual.set_engine(false);
        assert!(dual.on_engine());
        dual.state_mut().open_radio();
        assert!(dual.on_engine());
        dual.state_mut().open_clock();
        assert!(dual.on_engine());
        dual.state_mut().open_wifi();
        assert!(dual.on_engine());
        dual.set_engine(true);
        assert!(dual.on_engine());
        // Every page of first run is the engine's.
        dual.state_mut().start_setup();
        assert!(dual.on_engine());
        dual.state_mut().continue_setup();
        assert!(dual.on_engine());
        dual.state_mut().choose_profile(0);
        assert!(dual.on_engine(), "{:?}", dual.state().screen());
        // The lock screen is the engine's, whether or not it may draw
        // the bodies it has.
        dual.state_mut().lock();
        assert!(dual.on_engine());
        assert!(paint(&mut dual, &mut frame()).is_some());
        dual.set_engine(false);
        assert!(dual.on_engine());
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

    #[cfg(feature = "gui-sketch")]
    #[test]
    fn switching_hands_the_whole_screen_over() {
        let mut shell = shell();
        let mut dual = Dual::new(&mut *shell);
        let mut frame = frame();
        dual.state_mut().open_chat(3);
        dual.finalize_view();
        assert!(paint(&mut dual, &mut frame).is_some());
        run_out(&mut dual, &mut frame);

        // To Buoyant: it lays the screen out again and draws it all.
        dual.set_engine(false);
        assert!(dual.should_redraw());
        assert!(paint(&mut dual, &mut frame).is_none());
        dual.finalize_view();
        assert!(dual.buoyant().should_redraw());

        // Back to the engine: it paints all of the screen.
        dual.set_engine(true);
        assert!(dual.should_redraw());
        dual.finalize_view();
        let damage = paint(&mut dual, &mut frame).unwrap();
        let screen = umsh_embedded_gui::Size::new(BOARD.metrics.width, BOARD.metrics.height);
        assert!(damage.iter().any(|r| r.size == screen), "{damage:?}");
    }

    /// Paints the whole frame, whoever owns the body, until nothing more
    /// moves; returns the screen below the strip.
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
        assert!(dual.on_engine());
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
        assert!(dual.on_engine());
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
