//! The communicator interface on a keyboard board's panel, in place of
//! the tracker's menus, over the communicator's node. The node reaches the
//! device's settings through the session's device link, and its chats are
//! fed what the device node receives. The interface task reports what each
//! frame costs: layout, painting, the panel transfer, and the least stack
//! left free.
//!
//! Both of the node's tasks keep what they allocate in PSRAM.
use super::*;
use board::display::Area;
use board::display::{Brightness, Display};
use heap::InPsram;
use umsh_communicator::task::Inbox;
use umsh_communicator::{Clock, CommunicatorNode};
use umsh_ulcp_admin::local::driver::DriverPort;
use umsh_ux_communicator::board::Board;
use umsh_ux_communicator::dual::{Dual, Rect};
use umsh_ux_communicator::input::{self, Input};
use umsh_ux_communicator::lock::attention_config;
use umsh_ux_communicator::model::{
    BatteryReading, Bluetooth, BluetoothReading, Charge, ClockSource, Fix, Gnss, GnssReading,
    Links, Node as _, State, Wifi, brightness_level,
};
use umsh_ux_communicator::shell::{Interface, Shell};
use umsh_ux_communicator::typeface;
use umsh_ux_display_tracker::attention::{Attention, DisplayKind, Transition};

#[cfg(feature = "gui-autopilot")]
mod autopilot;
#[cfg(feature = "gui-profile")]
mod profile;

/// The board the interface runs on. The boot splash sets its version in
/// this board's body face too.
#[cfg(feature = "board-tlora-pager")]
pub(crate) const BOARD: &Board = &Board::PAGER;
#[cfg(feature = "board-tdeck")]
pub(crate) const BOARD: &Board = &Board::TDECK;

/// How often an animation advances.
const FRAME: Duration = Duration::from_millis(16);
/// How often the costs are reported.
const REPORT: Duration = Duration::from_secs(1);
/// How long the settings are waited for before anything is shown, and how
/// often the node asks again while the driver's input is full.
const PRIME_WAIT: Duration = Duration::from_secs(1);
const PRIME_RETRY: Duration = Duration::from_millis(20);
/// How long Shutting down shows before the panel goes dark.
const SHUTTING_DOWN: Duration = Duration::from_millis(1500);
/// The empty battery's blink before the power path opens: how many times,
/// and how long it is lit and dark each time. Inside the two seconds
/// [`ui::end_farewell`](crate::ui::end_farewell) waits.
#[cfg(feature = "battery-cutoff")]
const EMPTY_BLINKS: u8 = 3;
#[cfg(feature = "battery-cutoff")]
const EMPTY_LIT: Duration = Duration::from_millis(300);
#[cfg(feature = "battery-cutoff")]
const EMPTY_DARK: Duration = Duration::from_millis(200);

/// The communicator's node, over the session's device link, with its
/// chats kept in the [`PARTITION`], or in memory alone when that flash
/// cannot be used at all.
pub(crate) type Node = CommunicatorNode<
    DriverPort<CriticalSectionRawMutex>,
    umsh_communicator::MemoryStore<
        umsh_communicator::MaybeKept<
            umsh_communicator::FlashMap<umsh_bsp_esp32::flash_store::Bounced>,
        >,
    >,
>;

/// The label of the partition the chats are kept in.
pub(crate) const PARTITION: &str = "chat";

/// The port into the session for [`Node`].
pub(crate) const fn port() -> DriverPort<CriticalSectionRawMutex> {
    DriverPort::new(&INPUT_CH, &DEVICE_LINK)
}

/// The board's clocks, as the node reads them.
pub(crate) struct Clocks;

impl Clock for Clocks {
    fn now_ms(&self) -> u64 {
        Instant::now().as_millis()
    }

    fn wall(&self) -> Option<u32> {
        umsh_hal::wall_clock::now()
    }

    fn source(&self) -> Option<(ClockSource, u64)> {
        use umsh_hal::wall_clock::TimeSource;
        let clock = umsh_hal::wall_clock::snapshot();
        let source = match clock.source()? {
            TimeSource::Manual => ClockSource::Manual,
            TimeSource::GnssFix | TimeSource::GnssRtc => ClockSource::Gnss,
            TimeSource::ExternalRtc => ClockSource::Rtc,
        };
        Some((source, clock.set_at()?))
    }
}

pub(crate) static CLOCK: Clocks = Clocks;

/// What the device node received for the chats.
pub(crate) static INBOX: Inbox<CriticalSectionRawMutex> = Inbox::new();

/// The board's controls, past the input gate.
pub(crate) static INPUT: Channel<CriticalSectionRawMutex, Input, 16> = Channel::new();

/// The chats have changed, and the node holds events for the interface.
static CHATS_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// The chats: what reaches [`INBOX`], fed to the node, the node's timers,
/// and what it sends through the device node.
#[embassy_executor::task]
pub(crate) async fn chats(node: &'static Node, mesh: crate::device_node::DeviceNode) {
    InPsram(umsh_communicator::task::run(
        node,
        &mesh,
        &INBOX,
        |at| Timer::at(Instant::from_millis(at)),
        || CHATS_CHANGED.signal(()),
    ))
    .await
}

#[embassy_executor::task]
pub(crate) async fn task(
    display: Display,
    splash: umsh_ux_display_tracker::boot::BootSplash,
    node: &'static Node,
    tiles: &'static dyn umsh_ux_communicator::model::Tiles,
) {
    InPsram(interface(display, splash, node, tiles)).await
}

async fn interface(
    mut display: Display,
    mut splash: umsh_ux_display_tracker::boot::BootSplash,
    node: &'static Node,
    tiles: &'static dyn umsh_ux_communicator::model::Tiles,
) {
    let epoch = input_gate::interactive().await;
    if let Some(deadline) = splash.next_deadline() {
        Timer::at(Instant::from_millis(deadline)).await;
    }
    splash.dismiss();
    BOOT_SPLASH_ACTIVE.store(false, Ordering::Release);

    let start = Instant::now();
    prime(node).await;
    // Inflated emoji, kept beside the app: plain data, touched only here.
    typeface::install(external::communicator(typeface::EmojiCache::new_in));
    // The interface's state is plain data that only this task touches,
    // and it is the largest thing the task holds: kept in the task, it
    // would come out of the main stack.
    let app = external::communicator(|slot| Shell::new_in(slot, |place| state(place, node, tiles)));
    // The least stack left free so far: bring-up, and building the app.
    #[cfg(feature = "debug-log")]
    debug_log(format_args!(
        "communicator: app={} bytes free={}",
        core::mem::size_of_val(app),
        memory_probe::stack().margin
    ));
    #[cfg(not(feature = "debug-log"))]
    debug_log(format_args!(
        "communicator: app={} bytes",
        core::mem::size_of_val(app)
    ));
    // The engine draws every screen, its memory from this task's heap.
    // Its builds are timed only to be reported.
    #[cfg(feature = "debug-log")]
    umsh_ux_communicator::dual::set_build_clock(|| Instant::now().as_micros());
    let mut dual = Dual::new(app);
    let app = &mut dual;
    #[cfg(feature = "gui-autopilot")]
    let mut autopilot = autopilot::Autopilot::new(Instant::now());
    #[cfg(feature = "gui-profile")]
    profile::start();
    app.state_mut().battery(battery_reading(), 0);
    let mut costs = Costs::default();
    // The panel's brightness level and the keyboard light, as last set.
    let mut lights = (brightness_level(node.brightness()), node.keyboard().light);
    // The directions the trackball acts in, as last set.
    #[cfg(feature = "board-tdeck")]
    let mut directions = node.directions();
    #[cfg(feature = "board-tdeck")]
    crate::board_input::set_directions(directions);
    // How held keys repeat, as last set. The Pager's keyboard takes it
    // now; the T-Deck's keeps its own, which the interface takes up once
    // it is read, so the setting goes to it only when it changes.
    #[cfg(any(feature = "board-tlora-pager", feature = "board-tdeck"))]
    let mut key_repeat = node.keyboard().repeat;
    #[cfg(feature = "board-tlora-pager")]
    crate::board_input::set_key_repeat(key_repeat);
    let _ = display.set_brightness(Brightness::level(lights.0)).await;
    display.set_keyboard_light(lights.1);
    let mut animating = draw(&mut display, app, start, &mut costs).await;
    let _ = display.set_display_on(true).await;
    input_gate::shown(epoch);
    // The panel dims, then goes dark, after a while without input, as the
    // tracker's does. An input against a fading or dark panel only wakes
    // it: the input layer reads `SCREEN_FADED` and consumes the gesture.
    let mut attention = Attention::new(
        DisplayKind::Emissive,
        attention_config(app.state().lock.locked, node.auto_lock()),
        Instant::now().as_millis(),
    );

    // When the clock next turns to a new minute, for the strip's time and
    // the ages counted to it. Setting the clock is waited on apart.
    let mut minute = next_minute();
    // Whether the interface was locked when last looked at, for the GNSS
    // task to seek the time on each unlock.
    #[cfg(feature = "gnss-seeks-time")]
    let mut was_locked = app.state().lock.locked;

    loop {
        #[cfg(feature = "gnss-seeks-time")]
        {
            let locked = app.state().lock.locked;
            if was_locked && !locked {
                crate::seek_time();
            }
            was_locked = locked;
        }
        let config = attention_config(app.state().lock.locked, node.auto_lock());
        if attention.config() != config {
            attention.set_config(config);
        }
        SCREEN_FADED.store(attention.is_faded(), Ordering::Release);
        let lit = attention.accepts_redraw();
        // A frame that asked for another, as a list running short of the
        // rows it built does at the end of a glide, gets it a frame later.
        let next_frame = animating || app.should_redraw();
        // Lit, a pass runs at least once a [`REPORT`], which keeps the
        // links' readings current; dark, only for a deadline, since the
        // pass that lights the panel reads them anyway.
        let tick = lit.then(|| Instant::now() + if next_frame { FRAME } else { REPORT });
        #[cfg(feature = "gui-autopilot")]
        let tick = tick.into_iter().chain([autopilot.next_at()]);
        let wake_at = [
            attention.next_deadline(),
            app.state().next_deadline(),
            node.next_deadline(),
            minute.map(|minute| minute.as_millis()),
        ]
        .into_iter()
        .flatten()
        .map(Instant::from_millis)
        .chain(tick)
        .min();
        let timer = async {
            match wake_at {
                Some(at) => Timer::at(at).await,
                None => core::future::pending().await,
            }
        };
        let now = || Instant::now().as_millis();
        let woken = select4(
            INPUT.receive(),
            select3(
                UI_WAKE.wait(),
                input_gate::LOCK.wait(),
                umsh_hal::wall_clock::changed(),
            ),
            timer,
            select4(
                BATTERY_UI_CHANGED.wait(),
                DISPLAY_SHUTDOWN.wait(),
                DEVICE_LINK.ready(),
                select(CHATS_CHANGED.wait(), tiles_arrived()),
            ),
        )
        .await;
        mark(app.state(), Phase::Idle);
        // Whatever this changes animates from now, not from the last frame.
        app.set_time((Instant::now() - start).into());
        let mut transition = match woken {
            Either4::First(first) => {
                // An input leaves the interface laid out and settled, so its
                // layout is counted here, as a step, apart from the frame's
                // layout. Everything queued is taken before drawing, so
                // typing outpacing the frames only skips frames, and a run
                // of touch moves takes one layout.
                let began = Instant::now();
                let mut next = Some(first);
                // Letting go of what lost input held is no one's doing,
                // and lights nothing.
                let mut used = false;
                while let Some(input) = next {
                    next = INPUT.try_receive().ok();
                    used |= input != Input::LetGo;
                    input::apply_before(app, input, next.as_ref(), now());
                }
                costs.stepped(Instant::now() - began);
                mark(app.state(), Phase::Input);
                // Shut down, confirmed.
                if app.state().ending.is_some() {
                    SHUTDOWN_REQUEST.signal(ShutdownCause::Asked);
                }
                // Backspace on the lock screen darkens it, as the lock
                // button does.
                if app.state().lock.wants_dark() {
                    app.state_mut().lock_control(&mut attention, now())
                } else if used {
                    attention.wake(now())
                } else {
                    None
                }
            }
            Either4::Second(Either3::First(())) => attention.wake(now()),
            Either4::Second(Either3::Second(())) => {
                app.state_mut().lock_control(&mut attention, now())
            }
            // The clock was set, or moved: it is read again below.
            Either4::Second(Either3::Third(())) => {
                minute = Some(Instant::now());
                None
            }
            Either4::Third(()) => attention.poll(now()),
            // A reading is taken in below, and never lights the panel.
            Either4::Fourth(Either4::First(())) => None,
            Either4::Fourth(Either4::Second(cause)) => farewell(&mut display, app, cause).await,
            // The session answered, or published: the node takes it in
            // below.
            Either4::Fourth(Either4::Third(())) => None,
            // The chats changed: their events are taken below.
            Either4::Fourth(Either4::Fourth(Either::First(()))) => None,
            // A map tile arrived: only the map's canvas paints again, unless
            // the card's levels changed what the maps frame.
            Either4::Fourth(Either4::Fourth(Either::Second(()))) => {
                if app.state().tile_floor_moved() {
                    app.state_mut().settle_tile_floor();
                }
                app.invalidate(umsh_ux_communicator::nav::keys::MAP);
                None
            }
        };
        #[cfg(feature = "gui-autopilot")]
        {
            // What was sampled since the last step goes out before the
            // next, under the phase it was taken in.
            #[cfg(feature = "gui-profile")]
            if Instant::now() >= autopilot.next_at() {
                profile::dump().await;
            }
            let began = Instant::now();
            #[cfg(feature = "gui-profile")]
            profile::begin(profile::Tag::Step);
            let stepped = autopilot.step(app, now());
            #[cfg(feature = "gui-profile")]
            {
                profile::end();
                if let Some(phase) = autopilot.phase() {
                    profile::label(phase);
                }
            }
            // A step keeps the panel lit, as a hand on the board would.
            if stepped {
                costs.stepped(Instant::now() - began);
                if let Some(woke) = attention.wake(now()) {
                    transition = Some(woke);
                }
            }
        }
        if app.state().next_deadline().is_some_and(|at| at <= now()) {
            input::expire(app, now());
        }
        // What an input changed goes out, and what the session sent comes
        // in as events, taken just below.
        node.pump();
        mark(app.state(), Phase::Pump);
        if minute.is_some_and(|minute| minute <= Instant::now()) {
            app.state_mut().set_wall_time(umsh_hal::wall_clock::now());
            minute = next_minute();
        }
        // The links are read on every pass, which is at least once a
        // second while lit, and redraw the strip only when one has changed.
        let read = links();
        let status = &app.state().status;
        if (status.bluetooth, status.wifi, status.gnss) != read {
            let mut state = app.state_mut();
            (state.status.bluetooth, state.status.wifi, state.status.gnss) = read;
        }
        let hosted = HOSTED.load(Ordering::Acquire);
        if app.state().status.companion != hosted {
            app.state_mut().status.companion = hosted;
        }
        let readings = link_readings();
        if app.state().links != readings {
            app.state_mut().set_links(readings);
        }
        let keyboard = crate::board_input::keyboard_firmware();
        if app.state().keyboard_firmware != keyboard {
            app.state_mut().keyboard_firmware = keyboard;
        }
        // What a field asks of a keyboard that keeps its own latches.
        if let Some(asked) = app.state_mut().untracked().keyboard.take_asked() {
            crate::board_input::ask_latches(asked);
        }
        if let Some(lit) = crate::board_input::switched_light() {
            app.state_mut().set_keyboard_light(lit);
        }
        #[cfg(feature = "board-tdeck")]
        if let Some(kept) = crate::board_input::kept_key_repeat() {
            app.state_mut().set_key_repeat(kept);
        }
        // The gauge is read in detail only while its page is in view.
        #[cfg(feature = "board-tlora-pager")]
        pager::set_battery_details_visible(lit && app.state().battery_shown());
        let battery = battery_reading();
        if app.state().battery_changes(&battery) {
            app.state_mut().battery(battery, now());
        }
        // Gauge setup the Battery screen asked for goes to the board first,
        // so that what it says next is the setup under way.
        #[cfg(feature = "board-tlora-pager")]
        {
            if let Some(anew) = app.state_mut().untracked().take_gauge_setup() {
                pager::set_up_gauge(anew);
            }
            if let Some(mode) = app.state_mut().untracked().take_charge_mode() {
                pager::set_charge_mode(mode);
            }
            if let Some(over_custom) = app.state_mut().untracked().take_profile_apply() {
                pager::apply_gauge_profile(over_custom);
            }
            if app.state_mut().untracked().take_capacity_reset() {
                pager::reset_gauge_capacity();
            }
            let setup = gauge_setup();
            if app.state().gauge_setup != setup {
                app.state_mut().gauge_setup = setup;
            }
            let control = pager::battery_control();
            if app.state().battery_control != control {
                app.state_mut().battery_control = control;
            }
        }
        // Taken in while the panel is still dark, so that a message
        // arriving then is listed for the screen it wakes to.
        if input::events(app, now()) {
            #[cfg(feature = "board-tlora-pager")]
            pager::alert::tick();
            if let Some(woke) = attention.wake(now()) {
                transition = Some(woke);
            }
        }
        // What an input or an event called for is heard.
        if app.state().has_cue()
            && let Some(cue) = app.state_mut().take_cue()
        {
            chime(cue, node.sound_volume());
        }
        mark(app.state(), Phase::Events);
        // A key, or the node, may have changed the lights.
        let set = (brightness_level(node.brightness()), node.keyboard().light);
        if set != lights {
            lights = set;
            let _ = display.set_brightness(Brightness::level(lights.0)).await;
            display.set_keyboard_light(lights.1);
        }
        #[cfg(feature = "board-tdeck")]
        if node.directions() != directions {
            directions = node.directions();
            crate::board_input::set_directions(directions);
        }
        #[cfg(feature = "board-tlora-pager")]
        if node.keyboard().repeat != key_repeat {
            key_repeat = node.keyboard().repeat;
            crate::board_input::set_key_repeat(key_repeat);
        }
        #[cfg(feature = "board-tdeck")]
        if node.keyboard().repeat != key_repeat {
            key_repeat = node.keyboard().repeat;
            if let Some(repeat) = key_repeat {
                crate::board_input::ask_key_repeat(repeat);
            }
        }
        match transition {
            Some(Transition::Woke) => {
                if app.state().dark {
                    app.state_mut().screen_on(now());
                }
                #[cfg(feature = "external-rtc")]
                crate::RTC_RECHECK.signal(());
                // A fresh frame goes in before the panel lights, so a stale
                // one is never seen.
                let epoch = input_gate::interactive().await;
                animating = draw(&mut display, app, start, &mut costs).await;
                let _ = display.set_brightness(Brightness::level(lights.0)).await;
                if display.set_display_on(true).await.is_ok() {
                    input_gate::shown(epoch);
                }
                continue;
            }
            Some(Transition::Dimming) => {
                let dimmed = Brightness::level(lights.0).dimmed(attention.brightness_permille());
                let _ = display.set_brightness(dimmed).await;
            }
            Some(Transition::Lapsed) => {
                let before = input_gate::activity();
                if display.set_display_on(false).await.is_ok() {
                    input_gate::dark(before);
                }
                app.state_mut().screen_off(now());
            }
            None => {}
        }
        if attention.accepts_redraw() && (animating || app.should_redraw()) {
            animating = draw(&mut display, app, start, &mut costs).await;
        }
        costs.report(animating);
    }
}

/// Waits for the node's first read of the settings, so the first frame
/// shows the device's name and brightness rather than defaults. A session
/// not serving within [`PRIME_WAIT`] is shown with defaults, which its
/// answers replace as they come.
async fn prime(node: &Node) {
    let deadline = Instant::now() + PRIME_WAIT;
    while !node.primed() && Instant::now() < deadline {
        node.pump();
        // The driver's input may have been full: try again shortly.
        let _ = select(DEVICE_LINK.ready(), Timer::after(PRIME_RETRY)).await;
    }
    node.pump();
    // The settings the interface reads in building its state.
    while node.next_event().is_some() {}
}

/// The interface's state over `node`, in `place`: locked, over the Chats
/// screen. Built where it stays, since a copy on the stack would sit under
/// all of the first layout.
fn state<'a>(
    place: &'a mut core::mem::MaybeUninit<State>,
    node: &'static Node,
    tiles: &'static dyn umsh_ux_communicator::model::Tiles,
) -> &'a mut State {
    let state = place.write(State::new(node, BOARD));
    state.tiles = tiles;
    state.firmware = env!("GIT_DESCRIBE");
    state.status.device_name = node.device_name();
    (state.status.bluetooth, state.status.wifi, state.status.gnss) = links();
    state.status.companion = HOSTED.load(Ordering::Acquire);
    state.set_wall_time(umsh_hal::wall_clock::now());
    state.reload();
    state.focus_list();
    state.lock();
    state
}

/// Bluetooth, Wi-Fi, and GNSS, as the strip shows them: each only while it
/// is on, as the tracker's header shows them. Bluetooth is hidden while a
/// wired host has it off.
fn links() -> (Option<Bluetooth>, Option<Wifi>, Option<Gnss>) {
    use umsh_ux_display_tracker::screen::{LinkState, PairingState};
    let ble = ble::panel();
    let bluetooth = (ble.enabled == Some(true)
        && !matches!(ble.link, LinkState::Disabled | LinkState::OffWired))
    .then(|| match (ble.pairing, ble.link) {
        (PairingState::Open { .. }, _) => Bluetooth::Pairing,
        (_, LinkState::Connected | LinkState::Attached) => Bluetooth::Connected,
        _ => Bluetooth::Waiting,
    });
    #[cfg(feature = "wifi")]
    let wifi = {
        use umsh_ux_display_tracker::wifi::WifiState;
        let menu = wifi::ui_snapshot();
        // A fan only while a network is named.
        match menu.state {
            _ if !menu.enabled || menu.network.is_none() => None,
            WifiState::Off | WifiState::Disconnected | WifiState::Searching => None,
            WifiState::Failing => Some(Wifi::Disconnected),
            WifiState::Connecting => Some(Wifi::Joining),
            WifiState::Connected => Some(Wifi::Connected),
        }
    };
    #[cfg(not(feature = "wifi"))]
    let wifi = None;
    #[cfg(feature = "gnss")]
    let gnss = umsh_ulcp_runtime::gnss::enabled().then(|| {
        if umsh_ulcp_runtime::gnss::has_fix() {
            Gnss::Fixed
        } else {
            Gnss::Searching
        }
    });
    #[cfg(not(feature = "gnss"))]
    let gnss = None;
    (bluetooth, wifi, gnss)
}

/// What Bluetooth and the GNSS receiver are doing, for the screens that
/// show more than the strip does.
fn link_readings() -> Links {
    use umsh_ux_display_tracker::screen::{LinkState, PairingState};
    let ble = ble::panel();
    let bluetooth = BluetoothReading {
        connected: matches!(ble.link, LinkState::Connected | LinkState::Attached),
        usb_host: ble.usb_host,
        paired: Some(ble.bonds),
        pairing: matches!(ble.pairing, PairingState::Open { .. }),
        pin: match ble.pairing {
            PairingState::Open { pin } => pin,
            _ => None,
        },
    };
    #[cfg(feature = "gnss")]
    let gnss = {
        use umsh_ulcp::gnss::FixKind;
        let snapshot = umsh_ulcp_runtime::gnss::snapshot();
        let location = snapshot.location();
        GnssReading {
            fix: match snapshot.fix {
                FixKind::TwoD => Fix::TwoD,
                FixKind::ThreeD => Fix::ThreeD,
                _ => Fix::None,
            },
            position: (!location.is_empty()).then(|| {
                let (latitude, longitude) =
                    umsh_node::location::NodeLocation::from_bytes(location).center();
                ((latitude * 1e6) as i32, (longitude * 1e6) as i32)
            }),
            altitude: snapshot.altitude_m,
            used: snapshot.sats_used,
            in_view: snapshot.sats_in_view,
            receiver: crate::gnss_receiver(),
        }
    };
    #[cfg(not(feature = "gnss"))]
    let gnss = GnssReading::default();
    Links { bluetooth, gnss }
}

/// When the clock next turns to a new minute, while it is known.
/// Plays what the theme has `cue` play at `volume`, on the board's
/// speaker.
fn chime(cue: umsh_ux_communicator::model::Cue, volume: u8) {
    let request = crate::audio_stream::Request {
        choice: umsh_sound::Theme::DEFAULT.choice(cue),
        volume,
    };
    #[cfg(feature = "board-tlora-pager")]
    pager::alert::play(request);
    #[cfg(feature = "board-tdeck")]
    tdeck::sound::play(request);
}

fn next_minute() -> Option<Instant> {
    umsh_hal::wall_clock::millis_to_next_minute()
        .map(|ms| Instant::now() + Duration::from_millis(u64::from(ms)))
}

/// The battery as the board last read it.
fn battery_reading() -> BatteryReading {
    BatteryReading {
        percent: Some(BATTERY_LEVEL.load(Ordering::Acquire)).filter(|&level| level != 0xFF),
        charge: match BATTERY_CHARGE.load(Ordering::Acquire) {
            1 => Some(Charge::Discharging),
            2 => Some(Charge::Charging),
            3 => Some(Charge::Charged),
            4 => Some(Charge::NotCharging),
            _ => None,
        },
        millivolts: battery_millivolts(),
        #[cfg(feature = "board-tlora-pager")]
        gauge: pager::battery_diagnostics().map(|gauge| {
            umsh_ux_communicator::model::GaugeReading {
                current_ma: gauge.current_ma,
                remaining_mah: gauge.remaining_mah,
                full_mah: gauge.full_mah,
                health_percent: gauge.health_percent,
                cycles: gauge.cycles,
                minutes_to_empty: gauge.minutes_to_empty,
                minutes_to_full: gauge.minutes_to_full,
                temperature_dk: gauge.temperature_dk,
                average_drain_ma: pager::average_drain_ma(),
            }
        }),
        #[cfg(not(feature = "board-tlora-pager"))]
        gauge: None,
    }
}

/// Gauge setup, as the board offers it.
#[cfg(feature = "board-tlora-pager")]
fn gauge_setup() -> umsh_ux_communicator::model::GaugeSetup {
    use umsh_ux_communicator::model::GaugeSetup;
    match pager::gauge_offer() {
        None => GaugeSetup::None,
        Some(offer) if offer.working => GaugeSetup::Working,
        Some(offer) => GaugeSetup::Offered {
            keeps_learning: offer.keeps_learning,
            failed: offer.failed,
        },
    }
}

/// The cell's voltage as last read. Where the divider reads the supply
/// rail, a reading is the cell's only while the cell runs the board.
fn battery_millivolts() -> Option<u16> {
    let mv = BATTERY_MV.load(Ordering::Acquire);
    #[cfg(feature = "battery-adc-rail")]
    return match board::battery::Rail::classify(mv) {
        board::battery::Rail::Battery(mv) => Some(mv),
        _ => None,
    };
    #[cfg(not(feature = "battery-adc-rail"))]
    (mv != 0).then_some(mv)
}

/// The board is turning off, and the panel says so: Shutting down, or with
/// the battery empty its icon blinking a few times. Then the panel goes
/// dark, and nothing more is drawn.
async fn farewell(display: &mut Display, app: &mut Dual<'_>, cause: ShutdownCause) -> ! {
    let start = Instant::now();
    let mut costs = Costs::default();
    // Each frame shown lit at full brightness, whatever the panel was doing.
    match cause {
        ShutdownCause::Asked => {
            app.state_mut().shutting_down();
            draw(display, app, start, &mut costs).await;
            let _ = display.set_brightness(Brightness::NORMAL).await;
            let _ = display.set_display_on(true).await;
            Timer::after(SHUTTING_DOWN).await;
        }
        #[cfg(feature = "battery-cutoff")]
        ShutdownCause::BatteryEmpty => {
            for _ in 0..EMPTY_BLINKS {
                for (lit, hold) in [(true, EMPTY_LIT), (false, EMPTY_DARK)] {
                    app.state_mut().battery_empty(lit);
                    draw(display, app, start, &mut costs).await;
                    if lit {
                        let _ = display.set_brightness(Brightness::NORMAL).await;
                        let _ = display.set_display_on(true).await;
                    }
                    Timer::after(hold).await;
                }
            }
        }
    }
    let _ = display.sleep().await;
    DISPLAY_SHUTDOWN_DONE.signal(());
    core::future::pending().await
}

/// The frames since the last report, and the worst of each stage. Reported
/// at most once per [`REPORT`], on one line each, `ui` and `gui`, their
/// first figures the ones a short debug line keeps: only the autopilot's
/// images carry a whole `gui` line.
#[derive(Default)]
struct Costs {
    frames: u32,
    /// Inputs applied, or the autopilot's step: what a turn or a key costs
    /// before its first frame is laid out.
    step: Duration,
    /// A frame's layout alone.
    layout: Duration,
    paint: Duration,
    flush: Duration,
    since: Option<Instant>,
    #[cfg(feature = "debug-log")]
    gui: GuiCosts,
}

/// The spike's costs, beside [`Costs`]: the worst of each stage in tenths
/// of a millisecond. Kept only to be reported.
#[cfg(feature = "debug-log")]
#[derive(Default)]
struct GuiCosts {
    /// The most time building the engine's screen took in one step or one
    /// frame's layout.
    build: Duration,
    step: Duration,
    layout: Duration,
    paint: Duration,
    flush: Duration,
    /// The most nodes a frame had, and damage rectangles it sent.
    nodes: usize,
    damage: usize,
    /// The frame that sent the most pixels: how many, how many of them it
    /// painted rather than moved, how many damage rectangles it had, and
    /// the screen's area around them all.
    sent: u32,
    sent_painted: u32,
    sent_damage: usize,
    sent_around: Area,
}

#[cfg(feature = "debug-log")]
impl GuiCosts {
    /// Inputs applied, or an autopilot step, took `spent`.
    fn stepped(&mut self, spent: Duration) {
        self.step = self.step.max(spent);
        self.built();
    }

    /// A frame's layout took `spent`.
    fn laid_out(&mut self, spent: Duration) {
        self.layout = self.layout.max(spent);
        self.built();
    }

    /// The time the engine spent building since this was last asked.
    fn built(&mut self) {
        let build = Duration::from_micros(umsh_ux_communicator::dual::take_build_micros().into());
        self.build = self.build.max(build);
    }

    /// A frame was painted in `paint`, and sent in `flush`.
    fn drew(&mut self, paint: Duration, flush: Duration) {
        self.paint = self.paint.max(paint);
        self.flush = self.flush.max(flush);
    }

    /// A frame sends `areas`, for its `damage`, to a `width` by `height`
    /// screen; true if it sent the most since the last report.
    fn sent(&mut self, areas: &[Area], damage: &[Rect], width: u32, height: u32) -> bool {
        let (width, height) = (
            u16::try_from(width).unwrap_or(u16::MAX),
            u16::try_from(height).unwrap_or(u16::MAX),
        );
        // What the panel is sent: each area clipped to the screen, as
        // `present` clips it, overlaps counted twice.
        let sent = areas
            .iter()
            .map(|area| {
                let area = area.clamped(width, height);
                u32::from(area.width) * u32::from(area.height)
            })
            .sum::<u32>();
        self.damage = self.damage.max(damage.len());
        if sent > self.sent {
            self.sent = sent;
            self.sent_damage = damage.len();
            self.sent_around = on_screen(damage).clamped(width, height);
            return true;
        }
        false
    }

    /// The frame that sent the most painted `repainted` of it.
    fn repainted(&mut self, repainted: &[Rect]) {
        self.sent_painted = repainted.iter().map(|r| r.size.width * r.size.height).sum();
    }

    /// The `gui` line, each figure the worst since the last report:
    ///
    /// - `b`: ms building the engine's screen, in one step or layout.
    /// - `i`: ms applying inputs, or the autopilot's step.
    /// - `l`: ms laying out one frame, apart from its step.
    /// - `p`, `s`: ms painting one frame, and sending it.
    /// - `n`: nodes in one frame; `d`: damage rectangles in one frame.
    /// - `px`: pixels sent in one frame; `pt`: of those, the pixels it
    ///   painted, the rest moved; `r`: that frame's damage rectangles; `u`:
    ///   the screen's area around them, as `WIDTHxHEIGHT+X+Y`.
    fn report(&self) {
        let around = self.sent_around;
        debug_log(format_args!(
            "gui b={} i={} l={} p={} s={} n={} d={} px={} pt={} r={} u={}x{}+{}+{}",
            Tenths(self.build),
            Tenths(self.step),
            Tenths(self.layout),
            Tenths(self.paint),
            Tenths(self.flush),
            self.nodes,
            self.damage,
            self.sent,
            self.sent_painted,
            self.sent_damage,
            around.width,
            around.height,
            around.x,
            around.y,
        ));
    }
}

/// Milliseconds to a tenth.
#[cfg(feature = "debug-log")]
struct Tenths(Duration);

#[cfg(feature = "debug-log")]
impl core::fmt::Display for Tenths {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let tenths = self.0.as_micros() / 100;
        write!(f, "{}.{}", tenths / 10, tenths % 10)
    }
}

impl Costs {
    /// Inputs applied, or an autopilot step, took `spent`.
    fn stepped(&mut self, spent: Duration) {
        self.step = self.step.max(spent);
        #[cfg(feature = "debug-log")]
        self.gui.stepped(spent);
    }

    fn report(&mut self, animating: bool) {
        let since = *self.since.get_or_insert_with(Instant::now);
        if self.frames == 0 || Instant::now() - since < REPORT {
            return;
        }
        // The `ui` line: `f` frames, `a` 1 if animating, then the worst in
        // ms of `i` a step (inputs applied, or the autopilot's), `l` a
        // frame's layout alone, `p` its paint, and `s` its flush; `free`
        // the least stack left free so far, and `mhz` the CPU clock. A
        // screen's stack, when it has changed, takes every other line.
        #[cfg(feature = "debug-log")]
        if !report_stack() {
            debug_log(format_args!(
                "ui f={} a={} i={} l={} p={} s={} free={} mhz={}",
                self.frames,
                u8::from(animating),
                self.step.as_millis(),
                self.layout.as_millis(),
                self.paint.as_millis(),
                self.flush.as_millis(),
                memory_probe::stack().margin,
                esp_hal::clock::cpu_clock().as_mhz(),
            ));
        }
        #[cfg(feature = "debug-log")]
        self.gui.report();
        #[cfg(not(feature = "debug-log"))]
        let _ = animating;
        *self = Self {
            since: Some(Instant::now()),
            ..Self::default()
        };
    }
}

/// The parts of a pass whose stack is measured.
#[derive(Clone, Copy)]
enum Phase {
    /// Inputs applied.
    Input,
    /// The node pumped.
    Pump,
    /// Its events taken, and the strip brought up to date.
    Events,
    /// The view built and laid out.
    Layout,
    /// The frame painted.
    Paint,
    /// Waiting: the other tasks, and interrupts.
    Idle,
}

/// The stack left free since the last mark, counted to `phase` on the
/// screen `state` shows.
#[cfg_attr(not(feature = "debug-log"), allow(unused_variables))]
fn mark(state: &State, phase: Phase) {
    #[cfg(feature = "debug-log")]
    {
        // Painted again outside the lock: it is most of the stack.
        let free = memory_probe::take();
        let screen = screen(state);
        DEPTHS.lock(|depths| depths.borrow_mut().record(screen, phase, free));
    }
}

/// Reports the least stack each phase has left free on the screen shown,
/// or on another whose least has fallen, unless the last report was this
/// one. Returns whether it reported.
#[cfg(feature = "debug-log")]
fn report_stack() -> bool {
    let Some((screen, least)) = DEPTHS.lock(|depths| depths.borrow_mut().due()) else {
        return false;
    };
    // Input, pump, events, layout, paint, idle.
    debug_log(format_args!(
        "stk {} {} {} {} {} {} {}",
        SCREENS[screen], least[0], least[1], least[2], least[3], least[4], least[5],
    ));
    true
}

#[cfg(feature = "debug-log")]
const PHASES: usize = 6;

/// What the stack's report calls each screen.
#[cfg(feature = "debug-log")]
const SCREENS: [&str; 27] = [
    "chats", "find", "peers", "device", "conv", "menu", "resend", "details", "member", "peer",
    "page", "setup", "address", "join", "lock", "share", "nearby", "exchange", "group", "route",
    "ping", "wifi", "listing", "map", "move", "requests", "pfs",
];

/// The screen `state` shows, as an index into [`SCREENS`].
#[cfg(feature = "debug-log")]
fn screen(state: &State) -> usize {
    use umsh_ux_communicator::model::Section;
    use umsh_ux_communicator::nav::{DevicePage, Screen, keys};
    if state.lock.locked {
        return 14;
    }
    match state.screen() {
        Screen::Chats { find, focus, .. } => {
            match focus
                .current()
                .and_then(keys::section)
                .unwrap_or(state.section)
            {
                Section::Chats if find.is_some() => 1,
                Section::Chats => 0,
                Section::Peers => 2,
                Section::Map => 23,
                Section::Device => 3,
            }
        }
        Screen::Conversation {
            actions, unsent, ..
        } => match (actions, unsent) {
            (Some(_), _) => 5,
            (_, Some(_)) => 6,
            _ => 4,
        },
        Screen::Details { .. } => 7,
        Screen::Member { .. } => 8,
        Screen::Peer { .. } => 9,
        Screen::Device {
            page: DevicePage::Wifi { .. },
            ..
        } => 21,
        Screen::Device { .. } => 10,
        Screen::Setup { .. } => 11,
        Screen::EnterAddress { .. } => 12,
        Screen::Join { .. } => 13,
        Screen::ShareContact { .. } => 15,
        Screen::Nearby { .. } => 16,
        Screen::Exchange { .. } => 17,
        Screen::Group { .. } => 18,
        Screen::Route { .. } => 19,
        Screen::Ping { .. } => 20,
        Screen::Neighbors { .. } => 22,
        Screen::Map { map, .. } if map.moving => 24,
        Screen::Map { .. } => 23,
        Screen::Requests { .. } => 25,
        Screen::Pfs { .. } => 26,
    }
}

/// The least stack each phase has left free on each screen. Kept apart
/// from the interface's task, whose future holds two sets of costs.
#[cfg(feature = "debug-log")]
static DEPTHS: embassy_sync::blocking_mutex::Mutex<
    CriticalSectionRawMutex,
    core::cell::RefCell<Depths>,
> = embassy_sync::blocking_mutex::Mutex::new(core::cell::RefCell::new(Depths::new()));

// `Depths::fallen` has a bit for each screen.
#[cfg(feature = "debug-log")]
const _: () = assert!(SCREENS.len() <= u32::BITS as usize);

#[cfg(feature = "debug-log")]
struct Depths {
    /// Bytes, or `NONE` for a phase not seen on a screen.
    least: [[u16; PHASES]; SCREENS.len()],
    /// The screens whose least has fallen since they were reported, one
    /// bit each.
    fallen: u32,
    /// The screen last measured.
    shown: usize,
    /// The last report was of the stack.
    reported: bool,
}

#[cfg(feature = "debug-log")]
impl Depths {
    const NONE: u16 = u16::MAX;
    /// Less than this below a screen's least is not news.
    const STEP: u16 = 128;

    const fn new() -> Self {
        Self {
            least: [[Self::NONE; PHASES]; SCREENS.len()],
            fallen: 0,
            shown: 0,
            reported: false,
        }
    }

    fn record(&mut self, screen: usize, phase: Phase, free: usize) {
        let free = u16::try_from(free).unwrap_or(Self::NONE - 1);
        let least = &mut self.least[screen][phase as usize];
        if *least == Self::NONE || free < least.saturating_sub(Self::STEP) {
            self.fallen |= 1 << screen;
        }
        *least = (*least).min(free);
        self.shown = screen;
    }

    /// The screen to report, and its least for each phase: the one shown,
    /// or another whose least has fallen, never twice running.
    fn due(&mut self) -> Option<(usize, [u16; PHASES])> {
        if core::mem::take(&mut self.reported) || self.fallen == 0 {
            return None;
        }
        let screen = if self.fallen & 1 << self.shown != 0 {
            self.shown
        } else {
            self.fallen.trailing_zeros() as usize
        };
        self.fallen &= !(1 << screen);
        self.reported = true;
        Some((
            screen,
            self.least[screen].map(|free| if free == Self::NONE { 0 } else { free }),
        ))
    }
}

/// Lays out, draws, and sends one frame. Returns whether an animation is
/// still running.
async fn draw(
    display: &mut Display,
    app: &mut Dual<'_>,
    start: Instant,
    costs: &mut Costs,
) -> bool {
    mark(app.state(), Phase::Idle);
    let began = Instant::now();
    app.set_time((began - start).into());
    #[cfg(feature = "gui-profile")]
    profile::begin(profile::Tag::Layout);
    app.finalize_view();
    #[cfg(feature = "gui-profile")]
    profile::end();
    let layout = Instant::now() - began;
    // Each stage's clock starts after the last one's mark, whose stack
    // probe is not the frame's work.
    mark(app.state(), Phase::Layout);
    let painting = Instant::now();
    #[cfg(feature = "debug-log")]
    costs.gui.laid_out(layout);
    // A frame that is not the board's size paints nothing, and has
    // nothing in motion.
    let animating = draw_engine(display, app, costs, layout, painting)
        .await
        .unwrap_or(false);
    #[cfg(feature = "gui-profile")]
    profile::dump().await;
    animating
}

/// Paints and sends the frame laid out in `layout`, from `painting`: only
/// what changed, in rectangles. Returns whether it is still animating, or
/// `None` when the display's frame is not the board's size.
async fn draw_engine(
    display: &mut Display,
    app: &mut Dual<'_>,
    costs: &mut Costs,
    layout: Duration,
    painting: Instant,
) -> Option<bool> {
    /// The most rectangles sent apart; more go as the one around them all.
    const AREAS: usize = 16;
    let metrics = &BOARD.metrics;
    #[cfg(feature = "gui-profile")]
    profile::begin(profile::Tag::Paint);
    let damage = app.paint_engine(display.color().bytes_mut(), metrics.width, metrics.height);
    #[cfg(feature = "gui-profile")]
    profile::end();
    debug_assert!(damage.is_some(), "the display's frame is the board's size");
    let damage = damage?;
    let rects = damage.len();
    let mut areas = [Area::default(); AREAS];
    let areas = if rects <= AREAS {
        for (area, rect) in areas.iter_mut().zip(damage) {
            *area = on_screen(core::slice::from_ref(rect));
        }
        &areas[..rects]
    } else {
        areas[0] = on_screen(damage);
        &areas[..1]
    };
    let painted = Instant::now();
    // Counted between the stages' clocks, as the stack's mark is.
    #[cfg(feature = "debug-log")]
    if costs.gui.sent(areas, damage, metrics.width, metrics.height) {
        costs.gui.repainted(app.repainted());
    }
    mark(app.state(), Phase::Paint);
    let sending = Instant::now();
    // The engine's damage is spent, so a failed transfer is painted whole
    // with the next frame.
    if display.present(areas).await.is_err() {
        app.damage_all();
    }
    let sent = Instant::now();
    mark(app.state(), Phase::Idle);
    costs.frames += 1;
    costs.layout = costs.layout.max(layout);
    costs.paint = costs.paint.max(painted - painting);
    costs.flush = costs.flush.max(sent - sending);
    #[cfg(feature = "debug-log")]
    {
        let gui = &mut costs.gui;
        gui.drew(painted - painting, sent - sending);
        gui.nodes = gui.nodes.max(app.stats().nodes);
    }
    Some(app.animating())
}

/// The screen's area around `rects`. The panel clips it to the screen.
fn on_screen(rects: &[Rect]) -> Area {
    let (mut left, mut top, mut right, mut bottom) = (i64::MAX, i64::MAX, 0, 0);
    for rect in rects {
        let (x, y) = (i64::from(rect.origin.x), i64::from(rect.origin.y));
        left = left.min(x);
        top = top.min(y);
        right = right.max(x + i64::from(rect.size.width));
        bottom = bottom.max(y + i64::from(rect.size.height));
    }
    let (left, top) = (left.max(0), top.max(0));
    let clamp = |value: i64| u16::try_from(value.max(0)).unwrap_or(u16::MAX);
    Area::new(
        clamp(left),
        clamp(top),
        clamp(right - left),
        clamp(bottom - top),
    )
}

/// A map tile arrived from the card.
async fn tiles_arrived() {
    #[cfg(feature = "map-tiles")]
    crate::map_tiles::ARRIVED.wait().await;
    #[cfg(not(feature = "map-tiles"))]
    core::future::pending::<()>().await;
}
