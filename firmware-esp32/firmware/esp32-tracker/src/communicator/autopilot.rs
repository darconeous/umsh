//! The spike driving itself, with nobody at the board: through the screens
//! the sketch has, a step a second, first by the new engine, then by
//! Buoyant, and so on, so that every cycle reports both engines' costs for
//! the same screens. Each phase logs `ap <phase> e=<engine>` as it starts.
//! Display, Auto-Lock and Channels are the engine's on every image now, so
//! only the chat's phase compares the two; the others time the engine
//! alone, whatever `e=` says.
//!
//! The conversation's last three phases time the frame-time gate on the
//! engine's conversation: `history` turns through the chat with the
//! longest history and back, `fling` (T-Deck) flicks back through it
//! three times, and `typing` writes in its composer and deletes it again.
//!
//! Nothing it does changes a setting or sends anything: it only moves
//! focus, opens screens, types into a draft and deletes what it typed, and
//! goes back. Opening a chat marks it read.
use super::*;
use umsh_ux_communicator::buoyant::focus::FocusKey;
#[cfg(feature = "board-tdeck")]
use umsh_ux_communicator::input::TouchPhase;
use umsh_ux_communicator::lock::UNLOCK_STEPS;
use umsh_ux_communicator::nav::keys;

/// How long the board is left alone after the interface starts.
const SETTLE: Duration = Duration::from_secs(5);
/// How long each step is shown before the next.
const STEP: Duration = Duration::from_secs(1);
/// How far apart a key typed and the next are, or a flick's finger
/// reports: a quick typist, and a panel's report rate.
const QUICK: Duration = Duration::from_millis(20);
/// What `typing` writes into the draft, and deletes.
const TYPED: &str = "Back at the trailhead";
/// A flick down the T-Deck's panel: where the finger lands, how far it
/// moves at each report, and its reports, the first down and the last
/// lifted.
#[cfg(feature = "board-tdeck")]
const FLICK_FROM: i16 = 60;
#[cfg(feature = "board-tdeck")]
const FLICK_STEP: i16 = 16;
#[cfg(feature = "board-tdeck")]
const FLICK_REPORTS: u8 = 7;

#[derive(Clone, Copy)]
enum Step {
    /// Logs a phase starting, and takes no time.
    Phase(&'static str),
    /// Unlocked, and back on the Chats screen.
    Home,
    Open(fn(&mut State)),
    Input(Input),
    Focus(FocusKey),
    Back,
    /// Opens the first chat that has messages.
    Chat,
    /// Opens the chat with the longest history.
    Longest,
    /// Types [`TYPED`], a character each time it is taken.
    Type,
    /// Deletes what [`Type`](Self::Type) typed, a character each time it
    /// is taken.
    Erase,
    /// A flick down the panel, a report each time it is taken.
    #[cfg(feature = "board-tdeck")]
    Flick,
    /// Hands the sketched conversation to the other engine.
    Flip,
}

/// One cycle: each step, and how many times it is taken.
const SCRIPT: &[(Step, u8)] = &[
    (Step::Phase("display"), 1),
    (Step::Home, 1),
    (Step::Open(State::open_display), 1),
    (Step::Input(Input::Turn(1)), 8),
    (Step::Input(Input::Turn(-1)), 8),
    (Step::Phase("autolock"), 1),
    (Step::Focus(keys::AUTO_LOCK), 1),
    (Step::Input(Input::Enter), 1),
    (Step::Input(Input::Turn(1)), 3),
    (Step::Input(Input::Backspace), 1),
    (Step::Back, 1),
    (Step::Phase("channels"), 1),
    (Step::Home, 1),
    (Step::Open(State::open_channels), 1),
    (Step::Input(Input::Turn(1)), 6),
    (Step::Back, 1),
    (Step::Phase("chat"), 1),
    (Step::Home, 1),
    (Step::Chat, 1),
    (Step::Input(Input::Turn(-1)), 15),
    (Step::Back, 1),
    (Step::Phase("history"), 1),
    (Step::Home, 1),
    (Step::Longest, 1),
    (Step::Input(Input::Turn(-1)), 30),
    (Step::Input(Input::Turn(1)), 30),
    // Three flicks back, each coasting out before the next.
    #[cfg(feature = "board-tdeck")]
    (Step::Phase("fling"), 1),
    #[cfg(feature = "board-tdeck")]
    (Step::Flick, FLICK_REPORTS),
    #[cfg(feature = "board-tdeck")]
    (Step::Flick, FLICK_REPORTS),
    #[cfg(feature = "board-tdeck")]
    (Step::Flick, FLICK_REPORTS),
    (Step::Phase("typing"), 1),
    (Step::Focus(keys::COMPOSER), 1),
    (Step::Type, TYPED.len() as u8),
    (Step::Erase, TYPED.len() as u8),
    (Step::Back, 1),
    (Step::Flip, 1),
];

pub(super) struct Autopilot {
    /// The step next taken, and how many times it has been.
    step: usize,
    taken: u8,
    at: Instant,
    /// The phase running, and the engine it runs on.
    #[cfg(feature = "gui-profile")]
    phase: Option<(&'static str, bool)>,
}

impl Autopilot {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            step: 0,
            taken: 0,
            at: now + SETTLE,
            #[cfg(feature = "gui-profile")]
            phase: None,
        }
    }

    /// The phase running, and its engine.
    #[cfg(feature = "gui-profile")]
    pub(super) const fn phase(&self) -> Option<(&'static str, bool)> {
        self.phase
    }

    /// When the next step is due.
    pub(super) const fn next_at(&self) -> Instant {
        self.at
    }

    /// Takes the step due by `now`, in milliseconds, if one is. Returns
    /// whether it took one.
    pub(super) fn step(&mut self, app: &mut Dual<'_, impl Interface>, now: u64) -> bool {
        if Instant::now() < self.at {
            return false;
        }
        loop {
            let (step, times) = SCRIPT[self.step];
            let time = self.taken;
            self.taken += 1;
            if self.taken >= times {
                self.taken = 0;
                self.step = (self.step + 1) % SCRIPT.len();
            }
            if let Step::Phase(name) = step {
                debug_log(format_args!("ap {name} e={}", u8::from(app.engine())));
                // The next step is due at once: the profile dumped before
                // it is this phase's.
                #[cfg(feature = "gui-profile")]
                {
                    self.phase = Some((name, app.engine()));
                    return false;
                }
                #[cfg(not(feature = "gui-profile"))]
                continue;
            }
            take(app, step, time, now);
            self.at = Instant::now() + pause(step, time, times);
            return true;
        }
    }
}

/// How long the `time`th of `times` takings of `step` is shown before the
/// next: a key typed or erased, or a flick's finger before it lifts, is
/// followed [`QUICK`]ly.
fn pause(step: Step, time: u8, times: u8) -> Duration {
    match step {
        Step::Type | Step::Erase => QUICK,
        #[cfg(feature = "board-tdeck")]
        Step::Flick if time + 1 < times => QUICK,
        _ => {
            let _ = (time, times);
            STEP
        }
    }
}

/// Takes `step` for the `time`th time in a row.
fn take(app: &mut Dual<'_, impl Interface>, step: Step, time: u8, now: u64) {
    match step {
        Step::Phase(_) => {}
        Step::Home => {
            if app.state().lock.locked {
                for input in [
                    Input::Turn(UNLOCK_STEPS as i8),
                    Input::Press,
                    Input::Release,
                ] {
                    input::apply_before(app, input, None, now);
                }
            }
            // Bounded: the route editor steps back within itself.
            for _ in 0..8 {
                if !app.state_mut().back() {
                    break;
                }
            }
            app.finalize_view();
        }
        Step::Open(open) => {
            open(&mut app.state_mut());
            app.finalize_view();
        }
        Step::Input(input) => input::apply_before(app, input, None, now),
        Step::Focus(key) => app.focus(key),
        Step::Back => {
            app.state_mut().back();
            app.finalize_view();
        }
        Step::Chat => {
            let chat = app
                .state()
                .chats
                .iter()
                .find(|chat| !chat.preview.is_empty())
                .map(|chat| chat.id);
            match chat {
                Some(chat) => app.state_mut().open_chat(chat),
                None => debug_log(format_args!("ap no chat")),
            }
            app.finalize_view();
        }
        Step::Longest => {
            let node = app.state().node;
            let chat = app
                .state()
                .chats
                .iter()
                .map(|chat| chat.id)
                .max_by_key(|&chat| node.rows(chat));
            match chat {
                Some(chat) => app.state_mut().open_chat(chat),
                None => debug_log(format_args!("ap no chat")),
            }
            app.finalize_view();
        }
        Step::Type => {
            if let Some(c) = TYPED.chars().nth(usize::from(time)) {
                input::apply_before(app, Input::Character(c), None, now);
            }
        }
        Step::Erase => input::apply_before(app, Input::Backspace, None, now),
        #[cfg(feature = "board-tdeck")]
        Step::Flick => {
            let phase = match time {
                0 => TouchPhase::Started,
                t if t + 1 < FLICK_REPORTS => TouchPhase::Moved,
                _ => TouchPhase::Ended,
            };
            let moved = i16::from(time.min(FLICK_REPORTS - 2));
            let y = FLICK_FROM + moved * FLICK_STEP;
            let touch = Input::Touch {
                phase,
                x: 160,
                y,
                at: now,
            };
            input::apply_before(app, touch, None, now);
        }
        Step::Flip => {
            let engine = !app.engine();
            app.set_engine(engine);
        }
    }
}
