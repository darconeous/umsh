//! The engine an app drives: inputs in, settled frames, painted damage
//! out.

use core::time::Duration;

use buoyant::focus::{FocusKey, FocusState, RoleSet};
use embedded_graphics::pixelcolor::Rgb565;

use crate::Key;
use crate::engine::Engine;
use crate::frame::{Frame, Host};
use crate::geometry::{Rect, Size};
use crate::input::{KeyResponse, Move, Touch};
use crate::paint::Framebuffer;
use crate::text::Font;
use crate::ui::Ui;

/// What an app tells the engine once, as it starts.
pub struct Config<S> {
    /// The screen's size.
    pub size: Size,
    /// What shows where no node draws.
    pub background: Rgb565,
    /// The font and size of text no node sets a [`font`](crate::Node::font)
    /// for.
    pub font: (&'static dyn Font, u32),
    /// Builds the screen for the state as it is. It must build the same
    /// nodes for the same state: the engine may call it more than once to
    /// settle one frame.
    pub build: fn(&S, &mut Ui<S>),
    /// Where the state keeps focus. The app requests focus there, and the
    /// engine records there where focus is. A request is taken when the
    /// screen settles: focus moves to its key if the build holds it, or a
    /// list can build it; otherwise focus stays where it was, and the
    /// request is dropped.
    ///
    /// `None` leaves focus to something else for now (another engine draws
    /// what takes it): the engine then neither takes requests nor records
    /// where focus is, nothing it builds shows focused, and keys and turns
    /// reach no focused node.
    pub focus: fn(&mut S) -> Option<&mut FocusState>,
    /// The roles that can take focus: the controls the board has to reach
    /// them.
    pub roles: RoleSet,
    /// The least a finger is taken to cover, on a board with touch: a
    /// smaller target takes a touch this near it.
    pub touch_target: Option<u32>,
    /// What the engine sets aside at the start for building frames.
    pub capacity: Capacity,
}

/// What the engine sets aside at the start, on the heap, for building
/// frames. A frame that needs more takes more, and keeps it for the frames
/// after; only what cannot be had is dropped, and counted in
/// [`Stats::dropped`]. A container that cannot
/// be had drops all it holds, and the setters called on it do nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    /// Nodes in a frame.
    pub nodes: usize,
    /// Bytes of text and handlers in a frame.
    pub bytes: usize,
    /// Nodes whose state (scroll offsets, motion, remembered heights) is
    /// kept from frame to frame.
    pub kept: usize,
}

/// How the last frame went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Nodes built, the measure for [`Capacity::nodes`].
    pub nodes: usize,
    /// Bytes of text and handlers taken, with the padding that aligned
    /// them and the space left where the frame's memory ran on into more:
    /// the measure for [`Capacity::bytes`].
    pub bytes: usize,
    /// Times the screen was built to settle it: more than once when a list
    /// found it had built the wrong rows, or focus moved as it settled.
    /// Never more than four: the last build is painted.
    pub builds: u8,
    /// Nodes whose state is kept from frame to frame, the measure for
    /// [`Capacity::kept`].
    pub kept: usize,
    /// Nodes, bytes, or kept state for which no memory could be had, and
    /// lists built where they cannot lie (in a scroll that runs across),
    /// since the engine started.
    pub dropped: u32,
}

/// The engine, for an app whose state is `S`.
///
/// Each turn of the app's loop: give it the inputs that came, as they
/// came; tell it if the state changed by other means
/// ([`state_changed`](Self::state_changed)); [`settle`](Self::settle) it;
/// and [`paint`](Self::paint) it when [`needs_paint`](Self::needs_paint)
/// says so.
pub struct Gui<S> {
    config: Config<S>,
    ui: Ui<S>,
}

/// The app bound to the engine for one call.
struct Bound<'a, S> {
    state: &'a mut S,
    config: &'a Config<S>,
}

impl<S> Host for Bound<'_, S> {
    fn build(&mut self, engine: &mut Engine) {
        (self.config.build)(self.state, Ui::from_engine(engine));
    }

    fn focus(&mut self) -> Option<&mut FocusState> {
        (self.config.focus)(self.state)
    }

    fn state(&mut self) -> *mut () {
        core::ptr::from_mut(self.state).cast()
    }
}

impl<S> Gui<S> {
    /// An engine with nothing built yet: settle it before anything else.
    #[must_use]
    pub fn new(config: Config<S>) -> Self {
        let Capacity { nodes, bytes, kept } = config.capacity;
        let frame = Frame::new(
            config.size,
            config.background,
            config.font,
            config.roles,
            config.touch_target,
        );
        let engine = Engine::new(nodes, bytes, kept, frame);
        Self {
            ui: Ui::new(engine),
            config,
        }
    }

    fn bound<'a>(config: &'a Config<S>, state: &'a mut S) -> Bound<'a, S> {
        Bound { state, config }
    }

    /// The state changed other than through the engine's own handlers (a
    /// message arrived, the clock ticked): the next settle builds.
    pub fn state_changed(&mut self) {
        self.ui.engine.frame.needs_build = true;
    }

    /// Brings the frame up to `now`, the time since the app started. Where
    /// something a build reads changed (a handler ran, the app said so with
    /// [`state_changed`](Self::state_changed), focus or how a node stands
    /// moved, or a scroll reached rows not built) it builds the screen
    /// again, lays it out, settles focus where the state asks, and scrolls
    /// to show it. Otherwise it only moves what is in motion along, which
    /// may itself bring a list's next rows into view and build.
    pub fn settle(&mut self, state: &mut S, now: Duration) {
        let mut host = Self::bound(&self.config, state);
        self.ui.engine.settle(&mut host, now);
    }

    /// A key, given to the focused node and then to each node it is in,
    /// until one handles it; Backspace that none handles goes to the
    /// nearest [`on_back`](crate::Node::on_back). If the input before it
    /// ran a handler, the screen is settled first, at the last `now` it was
    /// given, so the key acts on what that handler did. It never moves
    /// focus: an arrow no handler takes comes back
    /// [`Ignored`](KeyResponse::Ignored), for the app to pass to
    /// [`move_focus`](Self::move_focus) if it means one.
    pub fn key(&mut self, state: &mut S, key: Key) -> KeyResponse {
        let mut host = Self::bound(&self.config, state);
        self.ui.engine.key(&mut host, key)
    }

    /// A press of the wheel or trackball. On a field being edited, it ends
    /// the edit (its [`on_active`](crate::Node::on_active) hears `false`)
    /// without submitting it; anywhere else it is [`Key::Enter`]. Like
    /// [`key`](Self::key), it settles first at the last `now`.
    pub fn select(&mut self, state: &mut S) -> KeyResponse {
        let mut host = Self::bound(&self.config, state);
        self.ui.engine.select(&mut host)
    }

    /// A turn of the wheel or trackball, or a move of focus. It goes first
    /// to the focused node and each node it is in
    /// ([`on_turn`](crate::Node::on_turn)), then moves focus. It comes back
    /// [`Ignored`](KeyResponse::Ignored) when nothing took it and focus
    /// could not move (it reached a [`Boundary::Stop`](crate::Boundary)),
    /// for the app to act on: Peers going to the rail. Like
    /// [`key`](Self::key), it settles first at the last `now`.
    pub fn move_focus(&mut self, state: &mut S, to: Move) -> KeyResponse {
        let mut host = Self::bound(&self.config, state);
        self.ui.engine.move_focus(&mut host, to)
    }

    /// A finger on the screen, at `now`: when it is matters to telling a
    /// tap from a hold, and a drag's speed.
    pub fn touch(&mut self, state: &mut S, touch: Touch, now: Duration) {
        let mut host = Self::bound(&self.config, state);
        self.ui.engine.touch(&mut host, touch, now);
    }

    /// Whether anything changed since the last paint.
    #[must_use]
    pub fn needs_paint(&mut self) -> bool {
        self.ui.engine.needs_paint()
    }

    /// When an animation, a glide, or a held press next needs the frame
    /// settled, as time since the app started; `None` while nothing moves.
    #[must_use]
    pub fn next_frame(&self) -> Option<Duration> {
        self.ui.engine.next_frame()
    }

    /// Paints what changed into `frame`, with `state` as it is now for the
    /// canvases, and returns the rectangles that changed, for the panel to
    /// be sent. `frame` must hold what the last paint left in it: after
    /// giving it a different buffer, call [`damage_all`](Self::damage_all).
    ///
    /// Where a scroll only moved, the pixels it shows are moved within
    /// `frame`, and only what came into view, or changed, is painted: the
    /// rectangles returned hold both, [`repainted`](Self::repainted) the
    /// second alone.
    #[must_use = "the rectangles that changed are to be sent to the panel"]
    pub fn paint(&mut self, state: &S, frame: &mut Framebuffer<'_>) -> &[Rect] {
        self.ui
            .engine
            .paint(core::ptr::from_ref(state).cast(), frame)
    }

    /// Paints all the frame draws into `frame`, over what is there: where
    /// no node draws, `frame` keeps what something else painted (an app's
    /// other engine, drawing what this one leaves open). Nothing is
    /// cleared to the background. Returns the rectangle it painted within,
    /// if it painted anything.
    ///
    /// What it paints is the last paint from then on: a later
    /// [`paint`](Self::paint) paints only what changed since, so `frame`
    /// must still hold this one's pixels then, or call
    /// [`damage_all`](Self::damage_all) first.
    #[must_use = "the rectangle painted is to be sent to the panel"]
    pub fn paint_over(&mut self, state: &S, frame: &mut Framebuffer<'_>) -> &[Rect] {
        self.ui
            .engine
            .paint_over(core::ptr::from_ref(state).cast(), frame)
    }

    /// The rectangles the last paint painted, of those it returned: less
    /// what it only moved.
    #[must_use]
    pub fn repainted(&self) -> &[Rect] {
        &self.ui.engine.frame.repainted
    }

    /// The next paint is all of the screen.
    pub fn damage_all(&mut self) {
        let engine = &mut self.ui.engine;
        // Kept until painted: a settle before then diffs again, and would
        // otherwise replace this with what changed.
        engine.frame.damage_all = true;
        engine.frame.damage.clear();
        engine
            .frame
            .damage
            .push(Rect::new(crate::Point::ZERO, engine.frame.screen));
    }

    /// The canvas under `key` is to be painted again, though nothing was
    /// built differently: a map's tile arrived. Works between frames.
    pub fn invalidate(&mut self, key: FocusKey) {
        self.ui.engine.invalidate(key);
    }

    /// Where the node under `key` is on the screen, if it was built.
    #[must_use]
    pub fn rect_of(&self, key: FocusKey) -> Option<Rect> {
        self.ui.engine.rect_of(key)
    }

    /// What focus keeps in view of the node under `key` on the screen, if
    /// it was built: [`rect_of`](Self::rect_of) less a button's
    /// [`focus_inset`](crate::Node::focus_inset).
    #[must_use]
    pub fn focus_rect_of(&self, key: FocusKey) -> Option<Rect> {
        self.ui.engine.focus_rect_of(key)
    }

    /// How the last frame went.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.ui.engine.stats()
    }

    /// Times the frame was posed by a glide alone.
    #[cfg(test)]
    pub(crate) fn glided(&self) -> u32 {
        self.ui.engine.frame.glided
    }

    /// What the engine was started with.
    #[must_use]
    pub fn config(&self) -> &Config<S> {
        &self.config
    }
}
