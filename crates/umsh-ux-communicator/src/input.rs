//! Input as the interface understands it, independent of how a board
//! produces it.
//!
//! What an input means depends on where focus is: Backspace erases while a
//! text field is active and is Back everywhere else, and turning the wheel
//! moves the cursor in an active field and focus elsewhere. A trackball's
//! moves are arrow keys first, for whatever is focused to take, and move
//! focus that way when nothing does. The screens
//! decide that through focus; this only delivers inputs, each one to an
//! interface whose focus has settled from the last.
//!
//! Keys are delivered as they are, and typed here through the
//! [`Keyboard`](crate::keyboard::Keyboard): its modifiers, its typing aids,
//! and the character picker.
//!
//! What the node has to say comes in here too: [`events`] takes in its
//! events, after the inputs that led to them or whenever the board wakes
//! for them.

#[cfg(feature = "touch")]
use core::time::Duration;
use umsh_embedded_gui::{EditBuffer, EditText, Key, Move};
#[cfg(feature = "touch")]
use umsh_embedded_gui::{Phase, Point, Touch};

use crate::keyboard::{Field, Keyboard, Latch, Modifier, Spaced, starts_sentence};
#[cfg(feature = "touch")]
use crate::model::TouchHold;
use crate::model::{HOLD_MS, Press, Reaction, Repeating, State};
use crate::nav::{DevicePage, Screen, keys};
#[cfg(feature = "touch")]
use crate::picker::Spot;
use crate::picker::{Chosen, Pick, Picker};
use crate::shell::Interface;
use crate::tracked::Tracked;

/// One user input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    /// The wheel turned this many detents: positive is down or forward.
    Turn(i8),
    /// The wheel went down. What it presses is pressed when it comes back
    /// up, unless holding it opened a menu first.
    Press,
    /// The wheel came back up.
    Release,
    Enter,
    Backspace,
    /// A key with legend `plain`, and `alt` under Alt, was pressed.
    Key {
        plain: char,
        alt: Option<char>,
    },
    Space,
    /// A modifier went down, or up.
    Modifier {
        modifier: Modifier,
        down: bool,
    },
    /// Input was lost on its way here: whatever is held, a modifier, the
    /// wheel, or a finger, is let go of without what letting go would do.
    /// A modifier is not tapped, and a press selects nothing.
    LetGo,
    /// Text from a keyboard that applies its own modifiers. Only the
    /// typing aids apply to it.
    Character(char),
    /// The key pressed last is still held, and repeats.
    Repeat,
    /// Where Shift and the symbol layer stand on a keyboard that applies
    /// its own modifiers.
    Latches {
        shift: Latch,
        symbol: Latch,
    },
    /// A keyboard's mute key: sounds on or off.
    Mute,
    /// A keyboard's own key for the character picker: opens it, or closes
    /// it.
    Picker,
    /// A trackball rolled a step toward this arrow.
    Move(Arrow),
    /// A finger touched the screen, moved on it, or left it, at this point,
    /// `at` milliseconds on the board's clock. Only a board with a
    /// touchscreen has it (the `touch` feature): without it, no view's touch
    /// handling is built.
    #[cfg(feature = "touch")]
    Touch {
        phase: TouchPhase,
        x: i16,
        y: i16,
        at: u64,
    },
    /// Two fingers spread (positive) or closed (negative) by `steps` zoom
    /// levels about `x`, `y`. The touch they began as was cancelled first.
    #[cfg(feature = "touch")]
    Zoom {
        x: i16,
        y: i16,
        steps: i8,
    },
}

impl Input {
    /// Whether this is a finger moving on the screen: a point that the
    /// next move, or the touch's end, replaces.
    #[must_use]
    pub const fn is_touch_move(&self) -> bool {
        #[cfg(feature = "touch")]
        return matches!(
            self,
            Self::Touch {
                phase: TouchPhase::Moved,
                ..
            }
        );
        #[cfg(not(feature = "touch"))]
        {
            let _ = self;
            false
        }
    }

    /// Whether this can leave its layout to `next`, queued right behind
    /// it: a touch move followed by another.
    #[cfg(feature = "touch")]
    const fn lays_out_with(&self, next: &Self) -> bool {
        self.is_touch_move() && next.is_touch_move()
    }
}

/// Where a touch is in its course.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchPhase {
    Started,
    Moved,
    Ended,
    /// The touch ended without its meaning anything: the panel went dark
    /// under it, say.
    Cancelled,
}

#[cfg(feature = "touch")]
impl TouchPhase {
    const fn phase(self) -> Phase {
        match self {
            Self::Started => Phase::Began,
            Self::Moved => Phase::Moved,
            Self::Ended => Phase::Ended,
            Self::Cancelled => Phase::Canceled,
        }
    }
}

/// How far a finger moves before a touch is no longer held in place.
#[cfg(feature = "touch")]
const TOUCH_SLOP: i32 = 6;

/// Which way a trackball rolled: one of the arrow keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arrow {
    Up,
    Down,
    Left,
    Right,
}

impl Arrow {
    /// The arrow key it stands for.
    const fn key(self) -> Key {
        match self {
            Self::Up => Key::UpArrow,
            Self::Down => Key::DownArrow,
            Self::Left => Key::LeftArrow,
            Self::Right => Key::RightArrow,
        }
    }

    /// The direction it moves focus.
    const fn direction(self) -> Move {
        match self {
            Self::Up => Move::Up,
            Self::Down => Move::Down,
            Self::Left => Move::Left,
            Self::Right => Move::Right,
        }
    }

    /// As a turn of the wheel: up and down, one detent.
    const fn detents(self) -> Option<i8> {
        match self {
            Self::Up => Some(-1),
            Self::Down => Some(1),
            Self::Left | Self::Right => None,
        }
    }
}

/// Applies `input`, taken in at `now` on the board's clock in
/// milliseconds, to the running interface.
pub fn apply(app: &mut impl Interface, input: Input, now: u64) {
    apply_before(app, input, None, now);
}

/// Applies `input`, with `next` queued right behind it. A touch move
/// followed by another leaves its layout to that one: a layout costs about
/// a frame, and a finger reports faster than that, while a fling still
/// needs every point.
pub fn apply_before(app: &mut impl Interface, input: Input, next: Option<&Input>, now: u64) {
    // Only a touch move leaves its layout to the input behind it.
    #[cfg(not(feature = "touch"))]
    let _ = next;
    // The board is turning off.
    if app.state().ending.is_some() {
        return;
    }
    advance_clock(app, now);
    // A key repeats only until something else happens, but for a modifier
    // going down or up.
    if !matches!(input, Input::Repeat | Input::Modifier { .. }) {
        app.state_mut().untracked().repeating = None;
    }
    // None of these depends on focus, and each applies while locked.
    match input {
        Input::Latches { shift, symbol } => {
            app.state_mut().keyboard.report(shift, symbol);
            app.finalize_view();
            return;
        }
        Input::LetGo => {
            let busy = app.state().conversation_busy();
            let_go(app);
            reoffer(app, busy);
            app.finalize_view();
            return;
        }
        Input::Mute => {
            app.state_mut().toggle_sound();
            app.finalize_view();
            return;
        }
        _ => {}
    }
    if !app.state().lock.locked {
        match meet_intercept(app.state(), &input) {
            Intercept::DismissNotice => {
                app.state_mut().dismiss_meet_notice();
                app.finalize_view();
                return;
            }
            Intercept::Swallow => {
                app.finalize_view();
                return;
            }
            Intercept::Pass => {}
        }
    }
    #[cfg(feature = "touch")]
    if let Input::Touch { phase, x, y, at } = input {
        // Timed when the panel reported it, not when it is taken in, so a
        // flick keeps its speed through a slow frame.
        let elapsed = app.elapsed();
        let age = Duration::from_millis(now.saturating_sub(at));
        app.set_time(elapsed.saturating_sub(age));
        let busy = app.state().conversation_busy();
        touch(app, phase, Point::new(x.into(), y.into()), at);
        reoffer(app, busy);
        app.set_time(elapsed);
        if next.is_some_and(|next| input.lays_out_with(next)) {
            return;
        }
        app.finalize_view();
        sync_keyboard(app);
        return;
    }
    #[cfg(feature = "touch")]
    if let Input::Zoom { x, y, steps } = input {
        if !app.state().lock.locked && app.state().picker.is_none() {
            app.state_mut().pinch_map(steps, x, y);
        }
        app.finalize_view();
        return;
    }
    if app.state().lock.locked {
        locked(app, input, now);
        app.finalize_view();
        return;
    }
    sync_keyboard(app);
    let busy = app.state().conversation_busy();
    if app.state().picker.is_some() {
        pick(app, input, now);
    } else {
        deliver(app, input, now);
    }
    reoffer(app, busy);
    app.finalize_view();
    sync_keyboard(app);
}

/// What Add peer makes of an input before anything else sees it.
enum Intercept {
    /// The notice of an ending goes, and the input with it.
    DismissNotice,
    /// The input began too soon after focus jumped, or the code opened,
    /// to be meant for what is there now.
    Swallow,
    Pass,
}

fn meet_intercept(state: &State, input: &Input) -> Intercept {
    if !matches!(
        state.screen(),
        Screen::Nearby { .. } | Screen::Exchange { .. }
    ) {
        return Intercept::Pass;
    }
    #[cfg(feature = "touch")]
    let touched = matches!(
        input,
        Input::Touch {
            phase: TouchPhase::Started,
            ..
        }
    );
    #[cfg(not(feature = "touch"))]
    let touched = false;
    // The header's back arrow is Backspace, which the guard lets through.
    #[cfg(feature = "touch")]
    let (below_header, on_arrow) = match *input {
        Input::Touch { x, y, .. } => {
            let m = state.metrics();
            (
                u32::try_from(y).is_ok_and(|y| y >= m.strip + m.header),
                crate::view::on_back_arrow(m, x, y),
            )
        }
        _ => (false, false),
    };
    #[cfg(not(feature = "touch"))]
    let (below_header, on_arrow) = (false, false);
    let view = &state.meet_view;
    // On the radar, Backspace and the header's back arrow let go of the
    // notice only once nothing comes before it ([`State::add_peer_back`]).
    let backs = matches!(state.screen(), Screen::Nearby { .. })
        && (matches!(input, Input::Backspace) || (touched && on_arrow));
    if view.notice.is_some()
        && !backs
        && (touched
            || matches!(
                input,
                Input::Turn(_)
                    | Input::Press
                    | Input::Enter
                    | Input::Backspace
                    | Input::Key { .. }
                    | Input::Space
                    | Input::Character(_)
                    | Input::Move(_)
                    | Input::Picker
            ))
    {
        Intercept::DismissNotice
    } else if state.uptime < view.guard_until
        && ((touched && below_header)
            || matches!(input, Input::Press | Input::Enter | Input::Space))
    {
        Intercept::Swallow
    } else {
        Intercept::Pass
    }
}

/// Offers what came due over the conversation while something was under
/// way over it, once that is done, however it ended: unless what ended it
/// went on to the draft or a reply.
fn reoffer(app: &mut impl Interface, busy: bool) {
    if busy && !app.state().conversation_busy() {
        app.state_mut().refresh_learned_route(true);
    }
}

/// Moves the interface's clock to `now`. Ages counted on it are shown in
/// whole seconds, so the view is rebuilt for the clock only when a second
/// turns over while one is shown: a touch, a turn, or a pass of the
/// board's loop that changed nothing else leaves the view as it was.
fn advance_clock(app: &mut impl Interface, now: u64) {
    let mut state = app.state_mut();
    let turned = state.uptime / 1000 != now / 1000;
    state.untracked().uptime = now;
    if turned && state.shows_ages() {
        state.mark_changed();
    }
}

/// Marks the state changed if the keyboard no longer shows as `was` did.
fn mark_keyboard(state: &mut Tracked<'_, State>, was: Keyboard) {
    if state.keyboard.shown() != was.shown() {
        state.mark_changed();
    }
}

/// The wheel, or a trackball, turned: returns whether Alt is held, for the
/// turn to set the brightness.
fn turn_keyboard(state: &mut Tracked<'_, State>) -> bool {
    let was = state.keyboard;
    let alt = state.untracked().keyboard.turn();
    mark_keyboard(state, was);
    alt
}

/// Input was lost: what is held is let go of, without what letting go
/// would do. A press or touch under way does nothing, and a finger
/// scrolling the character picker lets go of it.
fn let_go(app: &mut impl Interface) {
    let mut state = app.state_mut();
    let was = state.keyboard;
    let s = state.untracked();
    s.keyboard.let_go();
    s.forget_press();
    if let Some(picker) = s.picker.as_mut() {
        picker.touch_cancel();
    }
    mark_keyboard(&mut state, was);
}

/// A key that types nothing the aids follow was pressed.
fn other_key(app: &mut impl Interface) {
    let mut state = app.state_mut();
    let was = state.keyboard;
    state.untracked().keyboard.other();
    mark_keyboard(&mut state, was);
}

/// Keeps the keyboard with the focused field, rebuilding the view only
/// when that changed the keyboard, and starts the edit of a field a screen
/// opened on: only now, as the keyboard resets on reaching a field.
fn sync_keyboard(app: &mut impl Interface) {
    let mut state = app.state_mut();
    let keyboard = state.keyboard;
    state.untracked().sync_keyboard();
    mark_keyboard(&mut state, keyboard);
    let opened = core::mem::take(&mut state.untracked().edit_opened);
    if opened && state.keyboard.field().is_some() {
        app.select();
        app.finalize_view();
    }
}

/// An input while locked: the wheel turns toward unlocking and a press
/// unlocks once it has, Backspace puts the panel to sleep, and other keys
/// do nothing. Turned with Alt held, the
/// wheel still sets the brightness, as a trackball does rolled up or down;
/// rolled otherwise, it does nothing.
fn locked(app: &mut impl Interface, input: Input, now: u64) {
    let mut state = app.state_mut();
    match input {
        Input::Turn(detents) => {
            if state.keyboard.turn() {
                state.adjust_brightness(detents, now);
            } else {
                state.turn_to_unlock(detents, now);
            }
        }
        Input::Move(direction) => {
            if let Some(detents) = direction.detents().filter(|_| state.keyboard.turn()) {
                state.adjust_brightness(detents, now);
            }
        }
        Input::Press => state.press_to_unlock(now),
        // The lock screen shows nothing of it.
        Input::Backspace => state.untracked().ask_dark(),
        Input::Modifier { modifier, down } => state.keyboard.modifier(modifier, down, now),
        Input::Release
        | Input::Enter
        | Input::Key { .. }
        | Input::Space
        | Input::Character(_)
        | Input::Repeat
        | Input::Latches { .. }
        | Input::LetGo
        | Input::Mute
        | Input::Picker => {}
        #[cfg(feature = "touch")]
        Input::Touch { .. } | Input::Zoom { .. } => {}
    }
}

/// A touch. Locked, the screen takes none; with the character picker open,
/// the picker takes them all. Held in place, a touch is a long press once
/// [`expire`] finds its time up.
///
/// Only a touch whose start was taken goes on to the interface, so one that
/// began on the lock screen does nothing once it is gone.
#[cfg(feature = "touch")]
fn touch(app: &mut impl Interface, phase: TouchPhase, point: Point, now: u64) {
    if app.state().picker.is_some() {
        picker_touch(app, phase, point, now);
        return;
    }
    // What a touch keeps of itself is read as it is taken in, and shows
    // nowhere.
    let mut tracked = app.state_mut();
    let state = tracked.untracked();
    match phase {
        TouchPhase::Started => {
            if state.lock.locked {
                return;
            }
            state.touch = Some(TouchHold {
                at: point,
                hold_until: Some(now + HOLD_MS),
            });
        }
        TouchPhase::Moved => {
            let Some(hold) = state.touch.as_mut() else {
                return;
            };
            let moved = point - hold.at;
            if moved.x.abs() > TOUCH_SLOP || moved.y.abs() > TOUCH_SLOP {
                hold.hold_until = None;
            }
        }
        TouchPhase::Ended | TouchPhase::Cancelled => {
            if state.touch.take().is_none() {
                return;
            }
        }
    }
    app.send_touch(&Touch::new(0, phase.phase(), point));
}

/// A touch while the character picker is open: one off the picker closes
/// it, a tap on a tab shows that tab's picks, a tap on a pick chooses it,
/// and a finger drawn over the rows scrolls them. None goes on to what
/// lies under it.
#[cfg(feature = "touch")]
fn picker_touch(app: &mut impl Interface, phase: TouchPhase, point: Point, now: u64) {
    let mut tracked = app.state_mut();
    let state = tracked.untracked();
    // A touch begun before the picker opened is left to end there.
    state.touch = None;
    let g = state.picker_geometry();
    let spot = crate::view::picker_spot(state, point.x, point.y);
    if phase == TouchPhase::Started && spot == Spot::Outside {
        close_picker(state);
        tracked.mark_changed();
        return;
    }
    let State {
        picker: Some(picker),
        recents,
        ..
    } = state
    else {
        return;
    };
    let picks = recents.picks();
    let y = point.y.clamp(i16::MIN.into(), i16::MAX.into()) as i16;
    let chosen = match phase {
        TouchPhase::Started => {
            picker.touch_down(picks, g, spot, y, now);
            tracked.mark_changed();
            None
        }
        TouchPhase::Moved => {
            if picker.touch_move(picks, g, y, now) {
                tracked.mark_changed();
            }
            None
        }
        TouchPhase::Ended => {
            let chosen = picker.touch_up(picks, g, now);
            tracked.mark_changed();
            chosen
        }
        TouchPhase::Cancelled => {
            picker.touch_cancel();
            None
        }
    };
    if let Some(pick) = chosen {
        choose(app, pick, now);
    }
}

/// Lets go of whatever has had its time by `now`, as [`State::expire`]
/// does. A touch held in place has had its wake-up once its hold time is
/// up: the interface presses what it is held on, and a finger left
/// resting wakes the board no more.
///
/// Add peer's arc, and the dots of a message still arriving, move by
/// painting their canvases again, when their step is all that is due: the
/// screen is not built again for it.
pub fn expire(app: &mut impl Interface, now: u64) {
    if let Some(key) = app.state().meet_arc_tick(now) {
        app.state_mut().untracked().uptime = now;
        app.invalidate(key);
        return;
    }
    if let Some(dots) = app.state().arriving_tick(now) {
        app.state_mut().untracked().uptime = now;
        for key in dots {
            app.invalidate(key);
        }
        return;
    }
    #[cfg(feature = "touch")]
    if let Some(hold) = app.state().touch
        && hold.hold_until.is_some_and(|until| until <= now)
    {
        app.state_mut().touch = Some(TouchHold {
            hold_until: None,
            ..hold
        });
    }
    app.state_mut().expire(now);
    app.finalize_view();
}

/// Takes in the events the node has waiting, oldest first, at `now` on the
/// board's clock, each through [`State::apply`]. Returns whether any calls
/// for attention.
///
/// With nothing waiting, the interface is left as it was, so a board can
/// look as often as it wakes.
pub fn events(app: &mut impl Interface, now: u64) -> bool {
    let node = app.state().node;
    advance_clock(app, now);
    let mut attention = false;
    let mut any = false;
    while let Some(event) = node.next_event() {
        any = true;
        attention |= app.state_mut().apply(event, now);
    }
    if any {
        app.finalize_view();
    }
    attention
}

fn deliver(app: &mut impl Interface, input: Input, now: u64) {
    match input {
        Input::Turn(detents) => {
            let mut state = app.state_mut();
            // Turned with Alt held, the wheel sets the brightness.
            if turn_keyboard(&mut state) {
                state.adjust_brightness(detents, now);
                return;
            }
            // A part of the date and time being changed takes the turn,
            // and so do the brightness being set and a route being chosen.
            // Each changes nothing unless it takes it, and a turn that
            // only moves focus builds nothing before focus moves.
            let s = state.untracked();
            if s.turn_set_time(detents)
                || s.turn_brightness(detents)
                || s.turn_volume(detents)
                || s.turn_gamma(detents)
                || s.turn_route_edit(detents)
            {
                state.mark_changed();
                return;
            }
            // Turning while the wheel is down lets go of the press, which
            // shows nowhere.
            state.untracked().press = None;
            for _ in 0..detents.unsigned_abs() {
                if detents > 0 {
                    app.next();
                } else {
                    app.previous();
                }
                app.finalize_view();
            }
        }
        // The press shows nowhere until a hold takes it.
        Input::Press => {
            app.state_mut().untracked().press = Some(Press {
                hold_until: Some(now + HOLD_MS),
                held: false,
            });
        }
        // Only a press this saw go down, which a hold did not take.
        Input::Release => {
            let pressed = app.state_mut().untracked().press.take();
            if pressed.is_some_and(|p| !p.held) {
                other_key(app);
                app.select();
            }
        }
        // What takes Enter has it; otherwise it selects what is focused,
        // as a press does.
        Input::Enter => {
            other_key(app);
            let taken = app.key(Key::Enter);
            if !taken {
                app.finalize_view();
                app.select();
            }
        }
        Input::Backspace => {
            other_key(app);
            let erasing = app.state().keyboard.active() || app.state().map_erases();
            press(app, Key::Backspace);
            if erasing {
                app.state_mut().untracked().repeating = Some(Repeating::Erase);
            }
        }
        // What the keyboard keeps of a key, and readying the field for it,
        // show only as far as the keyboard shows: the key itself changes
        // the field.
        Input::Key { plain, alt } => {
            let mut state = app.state_mut();
            let was = state.keyboard;
            let s = state.untracked();
            s.prepare_typing();
            let (typed, again) = s.keyboard.letter_repeating(plain, alt);
            mark_keyboard(&mut state, was);
            if accepts(&state, typed) {
                state.untracked().repeating = Some(Repeating::Character(again));
                press(app, Key::Character(typed));
            }
        }
        Input::Space => {
            let mut state = app.state_mut();
            let was = state.keyboard;
            let s = state.untracked();
            s.prepare_typing();
            let aids = s.node.keyboard().aids();
            let spaced = s.keyboard.space(now, aids);
            mark_keyboard(&mut state, was);
            if matches!(spaced, Spaced::Space | Spaced::Period) && accepts(&state, ' ') {
                state.untracked().repeating = Some(Repeating::Character(' '));
            }
            match spaced {
                Spaced::Space if accepts(&state, ' ') => press(app, Key::Character(' ')),
                Spaced::Space => {}
                Spaced::Period => {
                    // The space just typed becomes the period's.
                    press(app, Key::Backspace);
                    press(app, Key::Character('.'));
                    press(app, Key::Character(' '));
                }
                Spaced::Picker => state.open_picker_to_type(),
                Spaced::Light => state.switch_keyboard_light(now),
            }
        }
        Input::Modifier { modifier, down } => {
            app.state_mut().keyboard.modifier(modifier, down, now);
        }
        Input::Character(c) => {
            let mut state = app.state_mut();
            let was = state.keyboard;
            let s = state.untracked();
            s.prepare_typing();
            let (typed, again) = s.keyboard.character_repeating(c);
            mark_keyboard(&mut state, was);
            if accepts(&state, typed) {
                state.untracked().repeating = Some(Repeating::Character(again));
                press(app, Key::Character(typed));
            }
        }
        Input::Repeat => repeat(app),
        Input::Move(direction) => roll(app, direction, now),
        // Taken before anything else, in `apply_before`.
        Input::Picker => {
            let mut state = app.state_mut();
            state.prepare_typing();
            state.open_picker_to_type();
        }
        Input::Latches { .. } | Input::LetGo | Input::Mute => {}
        #[cfg(feature = "touch")]
        Input::Touch { .. } | Input::Zoom { .. } => {}
    }
}

/// A held key repeats: it types again into the field being edited, as
/// its press did, but without the aids a press has, or into the map, where
/// it pans or filters. Backspace stops at the start of the text, where a
/// press would end the edit, and on the map once its filter is gone.
fn repeat(app: &mut impl Interface) {
    let mut state = app.state_mut();
    let Some(repeating) = state.repeating else {
        return;
    };
    let map = !state.keyboard.active() && state.map_takes_repeats();
    if !state.keyboard.active() && !map {
        state.untracked().repeating = None;
        return;
    }
    let key = match repeating {
        Repeating::Character(c) if accepts(&state, c) => {
            let was = state.keyboard;
            state.untracked().keyboard.repeated(c);
            mark_keyboard(&mut state, was);
            Key::Character(c)
        }
        Repeating::Character(_) => return,
        Repeating::Erase if map && state.map_erases() => Key::Backspace,
        Repeating::Erase if state.field_position().is_some_and(|(_, at, _)| at > 0) => {
            let was = state.keyboard;
            state.untracked().keyboard.other();
            mark_keyboard(&mut state, was);
            Key::Backspace
        }
        Repeating::Erase => {
            state.untracked().repeating = None;
            return;
        }
    };
    press(app, key);
}

/// A trackball's step: as the wheel's, up or down, for what Alt and the
/// date and time take of it; then the arrow key, for whatever is focused
/// to take; and otherwise focus moves that way.
fn roll(app: &mut impl Interface, direction: Arrow, now: u64) {
    let mut state = app.state_mut();
    // Rolled with Alt held, up brightens and down dims.
    if turn_keyboard(&mut state) {
        if let Some(detents) = direction.detents() {
            state.adjust_brightness(detents, now);
        }
        return;
    }
    // The brightness being set: up and right brighten, down and left dim.
    if state.adjusting_brightness() {
        state.step_brightness(match direction {
            Arrow::Up | Arrow::Right => 1,
            Arrow::Down | Arrow::Left => -1,
        });
        return;
    }
    // The volume being set: up and right louder, down and left quieter.
    if state.adjusting_volume() {
        state.step_volume(match direction {
            Arrow::Up | Arrow::Right => 1,
            Arrow::Down | Arrow::Left => -1,
        });
        return;
    }
    // A hop being moved, or a value of a route being chosen: up and down
    // as the wheel turns. This and the checks after it change nothing
    // unless they take the roll, so a roll that only moves focus builds
    // nothing before focus moves.
    if let Some(detents) = direction.detents()
        && state.untracked().turn_route_edit(detents)
    {
        state.mark_changed();
        return;
    }
    // The gamma chart's square: up and right lighten it, down and left
    // darken it.
    if state.untracked().turn_gamma(match direction {
        Arrow::Up | Arrow::Right => -1,
        Arrow::Down | Arrow::Left => 1,
    }) {
        state.mark_changed();
        return;
    }
    // A part of the date and time being changed: up is more, and across
    // is done with it.
    match direction.detents() {
        Some(detents) if state.untracked().turn_set_time(-detents) => {
            state.mark_changed();
            return;
        }
        Some(_) => {}
        None => {
            if state.untracked().end_part_edit() {
                state.mark_changed();
            }
        }
    }
    // Rolling while the ball is down lets go of the press, which shows
    // nowhere.
    state.untracked().press = None;
    let key = direction.key();
    let taken = app.key(key);
    if !taken {
        app.finalize_view();
        app.move_toward(direction.direction());
    }
}

/// Whether the focused field, if there is one, takes `c`.
fn accepts(state: &State, c: char) -> bool {
    state.keyboard.field().is_none_or(|field| field.accepts(c))
}

/// An input while the character picker is open: the wheel walks it, a
/// press or Enter types the focused pick, or reacts with it to the message
/// the picker was opened for, letters type a name to find one by,
/// Backspace takes a letter off the name, goes up to the tabs, or closes
/// it, and Space switches the keyboard light.
///
/// On the tabs, the wheel moves from tab to tab, and a press goes down
/// into the tab's picks.
fn pick(app: &mut impl Interface, input: Input, now: u64) {
    let mut state = app.state_mut();
    let g = state.picker_geometry();
    let typed = match input {
        Input::Character(c) => Some(state.keyboard.character(c)),
        Input::Key { plain, alt } => Some(state.keyboard.letter(plain, alt)),
        _ => None,
    };
    let State {
        picker, recents, ..
    } = &mut *state;
    let Some(picker) = picker.as_mut() else {
        return;
    };
    let picks = recents.picks();
    match input {
        Input::Turn(detents) => picker.turn(picks, g, detents.into()),
        Input::Press | Input::Enter => {
            let chosen = picker.choose(picks);
            state.press = None;
            match chosen {
                Chosen::Pick(pick) => choose(app, pick, now),
                Chosen::Entered => {}
                Chosen::Nothing => close_picker(&mut state),
            }
        }
        Input::Backspace => {
            if !picker.back() {
                close_picker(&mut state);
            }
        }
        Input::Picker => close_picker(&mut state),
        // A name of more than one word.
        Input::Space if !picker.filter().is_empty() => picker.type_letter(' '),
        Input::Space => {
            close_picker(&mut state);
            state.switch_keyboard_light(now);
        }
        Input::Modifier { modifier, down } => state.keyboard.modifier(modifier, down, now),
        Input::Move(Arrow::Up) => picker.rows_down(picks, g, -1),
        Input::Move(Arrow::Down) => picker.rows_down(picks, g, 1),
        Input::Move(Arrow::Left) => picker.across(picks, g, -1),
        Input::Move(Arrow::Right) => picker.across(picks, g, 1),
        Input::Character(_) | Input::Key { .. } => {
            if let Some(c) = typed {
                picker.type_letter(c);
            }
        }
        Input::Release | Input::Repeat | Input::Latches { .. } | Input::LetGo | Input::Mute => {}
        #[cfg(feature = "touch")]
        Input::Touch { .. } | Input::Zoom { .. } => {}
    }
}

/// Types `pick` from the open picker, or reacts with it to the message the
/// picker was opened for, and closes the picker.
fn choose(app: &mut impl Interface, pick: Pick, now: u64) {
    let mut state = app.state_mut();
    let reacting = state.picker.as_ref().and_then(Picker::reacting);
    close_picker(&mut state);
    state.recents.picked(pick, now);
    match reacting {
        Some(message) => state.react(message, Reaction::of(pick.text())),
        None => press(app, Key::Text(pick.text())),
    }
}

/// Closes the character picker.
fn close_picker(state: &mut State) {
    state.close_picker();
    state.keyboard.other();
}

/// A key pressed and released.
fn press(app: &mut impl Interface, key: Key) {
    app.key(key);
}

impl State {
    /// The focused text field, as the keyboard treats it.
    #[must_use]
    pub fn focused_field(&self) -> Option<Field> {
        self.screen().focus().current().and_then(keys::field)
    }

    /// Whether what is shown counts an age on the board's clock, which a
    /// second turning over can change: the lock screen's cards, a ping's
    /// waits, a PFS session's time left, and how long ago the clock was
    /// set. Spinners step by their
    /// own deadlines.
    fn shows_ages(&self) -> bool {
        self.lock.locked
            || matches!(
                self.screens.last(),
                Some(
                    Screen::Ping { .. }
                        | Screen::Pfs { .. }
                        | Screen::Device {
                            page: DevicePage::Clock { .. }
                                | DevicePage::Pin {
                                    note: crate::limits::PinNote::Wait,
                                    ..
                                },
                            ..
                        }
                )
            )
    }

    /// The focused field began or ended being edited.
    pub fn field_active(&mut self, active: bool) {
        self.keyboard.activity(active);
    }

    /// Keeps the keyboard's state with the focused field, and Shift with
    /// where its cursor lands while it is edited.
    pub fn sync_keyboard(&mut self) {
        self.keyboard.focus(self.focused_field());
        if self.keyboard.active() {
            self.settle_capitals();
        }
    }

    /// A key is about to type into the focused field: decides capitals as
    /// though the field were already being edited, as the key makes it.
    fn prepare_typing(&mut self) {
        if self.keyboard.field().is_some() && !self.keyboard.active() {
            self.settle_capitals();
        }
    }

    /// Opens the character picker, but only into a field being edited
    /// that takes more than digits.
    fn open_picker_to_type(&mut self) {
        if self.keyboard.active() && !self.keyboard.field().is_some_and(Field::symbols) {
            self.open_picker();
        }
    }

    fn settle_capitals(&mut self) {
        if let Some((length, cursor, at_start)) = self.field_position() {
            let aids = self.node.keyboard().aids();
            self.keyboard.settle(length, cursor, at_start, aids);
        }
    }

    /// The focused field's text length, its cursor, and whether the cursor
    /// starts a sentence.
    fn field_position(&mut self) -> Option<(usize, usize, bool)> {
        fn of<B: EditText>(buffer: &mut EditBuffer<B>) -> (usize, usize, bool) {
            let (text, cursor) = (buffer.text(), buffer.cursor());
            (text.len(), cursor, starts_sentence(text, cursor))
        }
        match self.screen().focus().current()? {
            keys::COMPOSER => {
                let chat = self.conversation.as_ref()?.chat;
                self.composer_mut(chat).map(of)
            }
            keys::NAME_FIELD => self.name_text_mut().map(of),
            keys::JOIN_NAME => self.join_name_mut().map(of),
            keys::FIND_FIELD => self.find_text_mut().map(of),
            keys::PEER_FIELD => self.peer_text_mut().map(of),
            keys::GROUP_FIELD => self.group_text_mut().map(of),
            keys::POWER_FIELD => self.power_text_mut().map(of),
            keys::FREQUENCY_FIELD => self.frequency_text_mut().map(of),
            keys::IDENTITY_NAME => self.identity_name_mut().map(of),
            keys::GROUP_NAME => self.group_name_mut().map(of),
            keys::PEER_ALIAS => self.peer_alias_mut().map(of),
            keys::WIFI_PASSWORD_FIELD => self.wifi_password_mut().map(of),
            keys::WIFI_NAME_FIELD => self.wifi_name_mut().map(of),
            key => {
                // Add hop's field and the PIN pad have no cursor.
                debug_assert!(
                    matches!(key, keys::PICK_FIELD | keys::PIN_PAD) || keys::field(key).is_none(),
                    "a text field held Backspace and capitals miss"
                );
                None
            }
        }
    }
}
