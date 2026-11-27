//! The spike driving itself, with nobody at the board: through the screens
//! the sketch has, a step a second, first by the new engine, then by
//! Buoyant, and so on, so that every cycle reports both engines' costs for
//! the same screens. Each phase logs `ap <phase> e=<engine>` as it starts.
//! Display, Auto-Lock and Channels are the engine's on every image now, so
//! only the chat's phase compares the two; the others time the engine
//! alone, whatever `e=` says.
//!
//! Nothing it does changes a setting or sends anything: it only moves
//! focus, opens screens, and goes back. Opening a chat marks it read.
use super::*;
use umsh_ux_communicator::buoyant::focus::FocusKey;
use umsh_ux_communicator::lock::UNLOCK_STEPS;
use umsh_ux_communicator::nav::keys;

/// How long the board is left alone after the interface starts.
const SETTLE: Duration = Duration::from_secs(5);
/// How long each step is shown before the next.
const STEP: Duration = Duration::from_secs(1);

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
            take(app, step, now);
            self.at = Instant::now() + STEP;
            return true;
        }
    }
}

fn take(app: &mut Dual<'_, impl Interface>, step: Step, now: u64) {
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
        Step::Flip => {
            let engine = !app.engine();
            app.set_engine(engine);
        }
    }
}
