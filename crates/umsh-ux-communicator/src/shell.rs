//! What drives the interface: the state, the inputs that reach what is on
//! screen, and drawing it.
//!
//! [`Interface`] is all a board, the host simulator, or a test needs of the
//! running interface, and [`input`](crate::input) delivers inputs through
//! it. [`Shell`] implements it over a Buoyant [`App`] that holds the state
//! and draws nothing ([`ui::root_view`](crate::ui::root_view)), and
//! [`Dual`](crate::dual::Dual) over a `Shell`, with `umsh-embedded-gui`
//! drawing every screen: that is what a board runs.

use core::mem::MaybeUninit;
use core::time::Duration;

use buoyant::app::{App, Harness as _, Tracked};
use buoyant::event::{EventResult, Key};
use buoyant::focus::{DefaultFocus, Direction, FocusKey, Role};
#[cfg(feature = "touch")]
use buoyant::primitives::Point;
use buoyant::primitives::Size;
use buoyant::primitives::geometry::Rectangle;
use buoyant::render::AnimatedJoin;
use buoyant::render_target::RenderTarget;
use buoyant::view::{View, ViewLayout};
use embedded_graphics::pixelcolor::Rgb565;
#[cfg(feature = "touch")]
use embedded_touch::Touch;

use crate::model::State;
use crate::theme;

/// The running interface: its state, focus over what is on screen, and
/// drawing it.
///
/// Focus is kept in the state ([`State::focus`]); these move it as the
/// screen's layout has it. Each input is followed by
/// [`finalize_view`](Self::finalize_view) before the next, so that it
/// meets the screen the last one left.
pub trait Interface {
    /// The state.
    fn state(&self) -> &State;

    /// The state, to change: what is on screen is built again from it.
    fn state_mut(&mut self) -> Tracked<'_, State>;

    /// Lays the screen out again for what the state now holds, if it has
    /// changed, and settles focus there.
    fn finalize_view(&mut self);

    /// Whether the screen has changed since it was last drawn.
    fn should_redraw(&mut self) -> bool;

    /// Draws the screen, laying it out first if it has changed.
    fn render<T: RenderTarget<ColorFormat = Rgb565>>(&mut self, target: &mut T);

    /// The interface's clock, which drives its animation.
    fn elapsed(&self) -> Duration;

    /// Sets the interface's clock.
    fn set_time(&mut self, time: Duration);

    /// Activates what has focus.
    fn select(&mut self);

    /// Moves focus to the next element.
    fn next(&mut self);

    /// Moves focus to the previous element.
    fn previous(&mut self);

    /// Presses and lets go of `key`. Returns whether what has focus took
    /// the press.
    fn key(&mut self, key: Key) -> bool;

    /// Moves focus on screen toward `direction`, from what has focus;
    /// never wrapping, and nowhere when nothing lies that way.
    fn move_toward(&mut self, direction: Direction);

    /// Asks for focus on the element with `key`, and settles focus.
    fn focus(&mut self, key: FocusKey);

    /// Where on screen the focused element is, when it is shown.
    fn focus_bounds(&self) -> Option<Rectangle>;

    /// Focuses what lies at `point`, as a touch there would. Returns
    /// whether anything there took focus.
    #[cfg(feature = "touch")]
    fn focus_at(&mut self, point: Point) -> bool;

    /// Delivers a touch.
    #[cfg(feature = "touch")]
    fn send_touch(&mut self, touch: &Touch);

    /// Ends the touch in progress for what it has reached, which hears
    /// nothing more of it.
    #[cfg(feature = "touch")]
    fn cancel_touch(&mut self);
}

/// The interface as Buoyant draws it: [`ui::root_view`](crate::ui::root_view)
/// as `view`, in an [`App`].
#[repr(transparent)]
pub struct Shell<V, F>
where
    V: ViewLayout<State>,
{
    app: App<V, State, F>,
}

impl<V, F> Shell<V, F>
where
    V: ViewLayout<State>,
    V::FocusTree: DefaultFocus,
    V::Renderables: AnimatedJoin,
    F: Fn(&State) -> V,
{
    /// The interface over `state`, on a screen of `size`, not yet laid
    /// out: whoever drives it calls [`finalize_view`](Interface::finalize_view)
    /// before its first input, so that focus settles where the state asks.
    /// [`Dual::new`](crate::dual::Dual::new) does, through whichever engine
    /// owns the body.
    pub fn new(state: State, size: Size, view: F) -> Self {
        let mut shell = Self {
            app: App::new(state, size, view),
        };
        shell.bind();
        shell
    }

    /// Builds the interface in `slot`, like [`new`](Self::new), and returns
    /// it: the state, the view, and two render trees can be more than a
    /// small device's stack holds. `state` initializes the state in the
    /// place given.
    ///
    /// # Panics
    ///
    /// Panics if `state` returns anything but the place it was given.
    #[allow(unsafe_code)]
    pub fn new_in(
        slot: &mut MaybeUninit<Self>,
        state: impl FnOnce(&mut MaybeUninit<State>) -> &mut State,
        size: Size,
        view: F,
    ) -> &mut Self {
        // SAFETY: `Shell` is `repr(transparent)` over its `App`, so each
        // has the other's layout, uninitialized or not.
        let slot =
            unsafe { &mut *core::ptr::from_mut(slot).cast::<MaybeUninit<App<V, State, F>>>() };
        let shell = unsafe {
            &mut *core::ptr::from_mut(Self::place(slot, state, size, view)).cast::<Self>()
        };
        shell.bind();
        shell
    }

    /// Builds the app in `slot`. Never inlined, so that what follows does
    /// not run under the frame that built a render tree.
    #[inline(never)]
    fn place(
        slot: &mut MaybeUninit<App<V, State, F>>,
        state: impl FnOnce(&mut MaybeUninit<State>) -> &mut State,
        size: Size,
        view: F,
    ) -> &mut App<V, State, F> {
        App::new_in(slot, state, size, view)
    }

    /// What can take focus, where focus is kept, and how large a touch
    /// target is taken to be. It does not lay the interface out: a focus
    /// request the state starts with belongs to whichever engine owns the
    /// body, which only the wrapper knows.
    fn bind(&mut self) {
        let app = &mut self.app;
        app.set_roles(Role::Button | Role::TextEntry);
        app.set_focus_binding(State::focus);
        if let Some(side) = app.state().metrics().touch_target {
            app.set_min_touch_target(Size::new(side, side));
        }
    }
}

impl<V, F> Interface for Shell<V, F>
where
    V: View<Rgb565, State>,
    V::FocusTree: DefaultFocus,
    V::Renderables: AnimatedJoin,
    F: Fn(&State) -> V,
{
    fn state(&self) -> &State {
        self.app.state()
    }

    fn state_mut(&mut self) -> Tracked<'_, State> {
        self.app.state_mut()
    }

    fn finalize_view(&mut self) {
        self.app.finalize_view();
    }

    fn should_redraw(&mut self) -> bool {
        self.app.should_redraw()
    }

    fn render<T: RenderTarget<ColorFormat = Rgb565>>(&mut self, target: &mut T) {
        self.app.render_animated(target, &theme::TEXT);
    }

    fn elapsed(&self) -> Duration {
        self.app.elapsed()
    }

    fn set_time(&mut self, time: Duration) {
        self.app.set_time(time);
    }

    fn select(&mut self) {
        self.app.select();
    }

    fn next(&mut self) {
        self.app.next();
    }

    fn previous(&mut self) {
        self.app.previous();
    }

    fn key(&mut self, key: Key) -> bool {
        let taken = !matches!(self.app.key_down(key), EventResult::Deferred);
        self.app.key_up(key);
        taken
    }

    fn move_toward(&mut self, direction: Direction) {
        self.app.move_toward(direction);
    }

    fn focus(&mut self, key: FocusKey) {
        self.app.focus(key);
    }

    fn focus_bounds(&self) -> Option<Rectangle> {
        self.app.focus_shape().bounding_box()
    }

    #[cfg(feature = "touch")]
    fn focus_at(&mut self, point: Point) -> bool {
        self.app.focus_at(point)
    }

    #[cfg(feature = "touch")]
    fn send_touch(&mut self, touch: &Touch) {
        self.app.send_touch(touch);
    }

    #[cfg(feature = "touch")]
    fn cancel_touch(&mut self) {
        self.app.cancel_touch();
    }
}
