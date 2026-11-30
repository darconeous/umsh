//! What drives the interface: the state, its clock, and the inputs that
//! reach what is on screen.
//!
//! [`Interface`] is all a board, the host simulator, or a test needs of the
//! running interface, and [`input`](crate::input) delivers inputs through
//! it. [`Shell`] holds the state and the clock, and
//! [`Dual`](crate::dual::Dual) implements `Interface` over a `Shell`, with
//! `umsh-embedded-gui` drawing every screen: that is what a board runs.

use core::mem::MaybeUninit;
use core::time::Duration;

#[cfg(feature = "touch")]
use umsh_embedded_gui::Touch;
use umsh_embedded_gui::{FocusKey, Key, Move, Rect};

use crate::model::State;
use crate::tracked::Tracked;

/// The running interface: its state, its clock, and focus over what is on
/// screen.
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
    fn move_toward(&mut self, direction: Move);

    /// Asks for focus on the element with `key`, and settles focus.
    fn focus(&mut self, key: FocusKey);

    /// Where on screen the focused element is, when it is shown.
    fn focus_bounds(&self) -> Option<Rect>;

    /// Paints the canvas under `key` again, though the state did not
    /// change: a map tile arrived.
    fn invalidate(&mut self, key: FocusKey);

    /// Delivers a touch.
    #[cfg(feature = "touch")]
    fn send_touch(&mut self, touch: &Touch);
}

/// The state and the clock that [`Dual`](crate::dual::Dual) runs the
/// interface over.
pub struct Shell {
    state: State,
    elapsed: Duration,
}

impl Shell {
    /// The interface over `state`, its clock at zero, not yet laid out:
    /// [`Dual::new`](crate::dual::Dual::new) lays it out.
    #[must_use]
    pub fn new(state: State) -> Self {
        Self {
            state,
            elapsed: Duration::ZERO,
        }
    }

    /// Builds it where it will live, like [`new`](Self::new), and returns
    /// it: the state is more than a small device's stack holds. `state`
    /// initializes the state in the place given and returns it.
    ///
    /// # Panics
    ///
    /// Panics if `state` returns anything but the place it was given.
    #[allow(unsafe_code)]
    pub fn new_in(
        slot: &mut MaybeUninit<Self>,
        state: impl FnOnce(&mut MaybeUninit<State>) -> &mut State,
    ) -> &mut Self {
        // Does not compile when a field is added, so that it is written below.
        let _ = |shell: Self| {
            let Self {
                state: _,
                elapsed: _,
            } = shell;
        };
        let shell = slot.as_mut_ptr();
        // SAFETY: each field is written once, through a pointer to that field
        // alone, and both are written before the slot is treated as
        // initialized. Should `state` panic, the slot stays uninitialized.
        unsafe {
            let place = (&raw mut (*shell).state).cast::<MaybeUninit<State>>();
            // Only a reference to the place given can be known to mean that
            // it was initialized.
            assert!(core::ptr::eq(state(&mut *place), place.cast::<State>()));
            (&raw mut (*shell).elapsed).write(Duration::ZERO);
            slot.assume_init_mut()
        }
    }

    /// The state.
    #[must_use]
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The state, to change.
    pub fn state_mut(&mut self) -> &mut State {
        &mut self.state
    }

    /// The interface's clock, which drives its animation.
    #[must_use]
    pub fn elapsed(&self) -> Duration {
        self.elapsed
    }

    /// Sets the interface's clock.
    pub fn set_time(&mut self, time: Duration) {
        self.elapsed = time;
    }
}
