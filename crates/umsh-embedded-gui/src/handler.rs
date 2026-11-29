//! Handlers, with the app's state type and the closure's type erased.
//!
//! A handler is a `Copy + 'static` closure copied into the frame's arena,
//! and a thunk monomorphized for its type that casts the arena pointer
//! back. The state is passed as `*mut ()`: only a `Gui<S>` calls them, with
//! the `S` the `Ui<S>` that stored them was built for.

use core::ptr::NonNull;

use crate::bump::Bump;
use crate::input::{Drag, KeyResponse, Move};
use crate::paint::Painter;
use crate::{Key, Rect};

/// A closure in a frame's arena, and the thunk that calls it.
#[derive(Clone, Copy)]
pub(crate) struct Erased<T: Copy> {
    data: NonNull<u8>,
    thunk: T,
}

pub(crate) type ActThunk = unsafe fn(NonNull<u8>, *mut ());
pub(crate) type KeyThunk = unsafe fn(NonNull<u8>, *mut (), Key) -> KeyResponse;
pub(crate) type TurnThunk = unsafe fn(NonNull<u8>, *mut (), Move) -> KeyResponse;
pub(crate) type DragThunk = unsafe fn(NonNull<u8>, *mut (), &Drag) -> bool;
pub(crate) type FlagThunk = unsafe fn(NonNull<u8>, *mut (), bool);
pub(crate) type DrawThunk = unsafe fn(NonNull<u8>, *const (), &mut Painter<'_>, Rect);

pub(crate) type Act = Erased<ActThunk>;
pub(crate) type OnKey = Erased<KeyThunk>;
pub(crate) type OnTurn = Erased<TurnThunk>;
pub(crate) type OnDrag = Erased<DragThunk>;
pub(crate) type OnFlag = Erased<FlagThunk>;
pub(crate) type Draw = Erased<DrawThunk>;

impl<T: Copy> Erased<T> {
    /// The closure's address in the arena: two handlers at the same address
    /// in frames built alike are the same closure. Used only for hashing a
    /// canvas.
    pub(crate) fn data(&self) -> NonNull<u8> {
        self.data
    }
}

fn store<F: Copy>(bump: &mut Bump, f: F) -> Option<NonNull<u8>> {
    Some(bump.put(f)?.cast())
}

pub(crate) fn act<S, R, F: Fn(&mut S) -> R + Copy + 'static>(bump: &mut Bump, f: F) -> Option<Act> {
    unsafe fn thunk<S, R, F: Fn(&mut S) -> R>(data: NonNull<u8>, state: *mut ()) {
        // SAFETY: `data` holds an `F`, and `state` is the `S` the frame was
        // built for (see the module docs).
        let f = unsafe { data.cast::<F>().as_ref() };
        let _ = f(unsafe { &mut *state.cast::<S>() });
    }
    Some(Erased {
        data: store(bump, f)?,
        thunk: thunk::<S, R, F> as ActThunk,
    })
}

pub(crate) fn on_key<S, F: Fn(&mut S, Key) -> KeyResponse + Copy + 'static>(
    bump: &mut Bump,
    f: F,
) -> Option<OnKey> {
    unsafe fn thunk<S, F: Fn(&mut S, Key) -> KeyResponse>(
        data: NonNull<u8>,
        state: *mut (),
        key: Key,
    ) -> KeyResponse {
        // SAFETY: as in `act`.
        let f = unsafe { data.cast::<F>().as_ref() };
        f(unsafe { &mut *state.cast::<S>() }, key)
    }
    Some(Erased {
        data: store(bump, f)?,
        thunk: thunk::<S, F> as KeyThunk,
    })
}

pub(crate) fn on_turn<S, F: Fn(&mut S, Move) -> KeyResponse + Copy + 'static>(
    bump: &mut Bump,
    f: F,
) -> Option<OnTurn> {
    unsafe fn thunk<S, F: Fn(&mut S, Move) -> KeyResponse>(
        data: NonNull<u8>,
        state: *mut (),
        to: Move,
    ) -> KeyResponse {
        // SAFETY: as in `act`.
        let f = unsafe { data.cast::<F>().as_ref() };
        f(unsafe { &mut *state.cast::<S>() }, to)
    }
    Some(Erased {
        data: store(bump, f)?,
        thunk: thunk::<S, F> as TurnThunk,
    })
}

pub(crate) fn on_drag<S, F: Fn(&mut S, &Drag) -> bool + Copy + 'static>(
    bump: &mut Bump,
    f: F,
) -> Option<OnDrag> {
    unsafe fn thunk<S, F: Fn(&mut S, &Drag) -> bool>(
        data: NonNull<u8>,
        state: *mut (),
        drag: &Drag,
    ) -> bool {
        // SAFETY: as in `act`.
        let f = unsafe { data.cast::<F>().as_ref() };
        f(unsafe { &mut *state.cast::<S>() }, drag)
    }
    Some(Erased {
        data: store(bump, f)?,
        thunk: thunk::<S, F> as DragThunk,
    })
}

pub(crate) fn on_flag<S, F: Fn(&mut S, bool) + Copy + 'static>(
    bump: &mut Bump,
    f: F,
) -> Option<OnFlag> {
    unsafe fn thunk<S, F: Fn(&mut S, bool)>(data: NonNull<u8>, state: *mut (), flag: bool) {
        // SAFETY: as in `act`.
        let f = unsafe { data.cast::<F>().as_ref() };
        f(unsafe { &mut *state.cast::<S>() }, flag);
    }
    Some(Erased {
        data: store(bump, f)?,
        thunk: thunk::<S, F> as FlagThunk,
    })
}

pub(crate) fn draw<S, F: Fn(&S, &mut Painter<'_>, Rect) + Copy + 'static>(
    bump: &mut Bump,
    f: F,
) -> Option<Draw> {
    unsafe fn thunk<S, F: Fn(&S, &mut Painter<'_>, Rect)>(
        data: NonNull<u8>,
        state: *const (),
        painter: &mut Painter<'_>,
        rect: Rect,
    ) {
        // SAFETY: as in `act`.
        let f = unsafe { data.cast::<F>().as_ref() };
        f(unsafe { &*state.cast::<S>() }, painter, rect);
    }
    Some(Erased {
        data: store(bump, f)?,
        thunk: thunk::<S, F> as DrawThunk,
    })
}

// Calling. Each is unsafe for the same reason: `state` must be the `S` the
// frame holding the handler was built for, and that frame's arena must not
// have been reset.

impl Act {
    pub(crate) unsafe fn call(&self, state: *mut ()) {
        unsafe { (self.thunk)(self.data, state) }
    }
}

impl OnKey {
    pub(crate) unsafe fn call(&self, state: *mut (), key: Key) -> KeyResponse {
        unsafe { (self.thunk)(self.data, state, key) }
    }
}

impl OnTurn {
    pub(crate) unsafe fn call(&self, state: *mut (), to: Move) -> KeyResponse {
        unsafe { (self.thunk)(self.data, state, to) }
    }
}

impl OnDrag {
    pub(crate) unsafe fn call(&self, state: *mut (), drag: &Drag) -> bool {
        unsafe { (self.thunk)(self.data, state, drag) }
    }
}

impl OnFlag {
    pub(crate) unsafe fn call(&self, state: *mut (), flag: bool) {
        unsafe { (self.thunk)(self.data, state, flag) }
    }
}

impl Draw {
    pub(crate) unsafe fn call(&self, state: *const (), painter: &mut Painter<'_>, rect: Rect) {
        unsafe { (self.thunk)(self.data, state, painter, rect) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct State {
        n: u32,
    }

    impl State {
        fn bump(&mut self) -> bool {
            self.n += 1;
            true
        }
    }

    #[test]
    fn closures_and_fn_items() {
        let mut bump = Bump::new(64);
        let by = 5;
        let add = act(&mut bump, move |s: &mut State| s.n += by).unwrap();
        let named = act(&mut bump, State::bump).unwrap();
        let mut state = State { n: 0 };
        let p = (&raw mut state).cast::<()>();
        unsafe {
            add.call(p);
            named.call(p);
            add.call(p);
        }
        assert_eq!(state.n, 11);
    }
}
