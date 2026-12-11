//! A communicator on the host: the T-LoRa Pager's or the T-Deck's
//! interface in a window, over the Pager's own ULCP session and device
//! node, with an IP multicast group (UMSH over IP Multicast) for its
//! radio. See `README.md` beside this crate for how to run it, its
//! controls, its instances, and the script language its headless runs
//! take.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, ValueEnum};

mod board;
mod canvas;
// Drawn and tested without a window too.
#[cfg_attr(not(feature = "window"), allow(dead_code))]
mod face;
mod flash;
mod node;
#[cfg(feature = "window")]
mod screen;
mod tiles;

use embedded_graphics::pixelcolor::Rgb565;
use embedded_graphics_simulator::{OutputSettings, SimulatorDisplay};
use umsh::tokio_support::LanConfig;
use umsh_pager_peripherals::input::alt_legend;
use umsh_ux_communicator::board::Board;
use umsh_ux_communicator::dual::Dual;
use umsh_ux_communicator::input::{self, Arrow, Input, TouchPhase};
use umsh_ux_communicator::keyboard::Modifier;
use umsh_ux_communicator::model::{BatteryReading, Charge, HOLD_MS, NodeEvent, Reaction, State};
use umsh_ux_communicator::nav::keys;
use umsh_ux_communicator::shell::{Interface, Shell};
use umsh_ux_communicator::{fixture, typeface};

/// A communicator on this computer, on the network as a UMSH node.
#[derive(Parser)]
#[command(name = "host-communicator", version)]
struct Args {
    /// The instance to run, `default` if none is named. Each instance is
    /// its own device, with its own identity, settings, and chats.
    #[arg(conflicts_with_all = ["data_dir", "demo"], value_parser = instance_name)]
    name: Option<String>,

    /// Keep the device here instead of the instance's own folder.
    #[arg(long, value_name = "DIR", conflicts_with = "demo")]
    data_dir: Option<PathBuf>,

    /// Erase the device first, so that it starts from nothing: a new
    /// identity, no settings, and no chats.
    #[arg(long, conflicts_with = "demo")]
    reset: bool,

    /// The board whose screen and controls to show.
    #[arg(long, value_enum, default_value_t = BoardName::Tdeck)]
    board: BoardName,

    /// Join the multicast group on this interface's address, not the one
    /// the routing table picks.
    #[arg(long, value_name = "ADDRESS", conflicts_with_all = ["host_local", "demo"])]
    interface: Option<Ipv4Addr>,

    /// Join the multicast group on the loopback interface: reach only the
    /// other devices on this computer.
    #[arg(long, conflicts_with = "demo")]
    host_local: bool,

    /// Print the device's debug log on standard error.
    #[arg(long, short, conflicts_with = "demo")]
    verbose: bool,

    /// Show the demo's made-up chats instead of running a device.
    #[arg(long)]
    demo: bool,

    /// With --demo, a Public group several hundred messages long.
    #[arg(long, requires = "demo")]
    long_history: bool,

    /// Run headless: the steps in FILE, with screenshots written to --out.
    /// Runs the demo unless an instance or --data-dir is named.
    #[arg(long, value_name = "FILE", requires = "out", conflicts_with = "bench")]
    script: Option<PathBuf>,

    /// Where a script's screenshots go.
    #[arg(long, value_name = "DIR", requires = "script")]
    out: Option<PathBuf>,

    /// Turn the wheel N times over the demo and report the time a frame takes.
    #[arg(long, value_name = "N")]
    bench: Option<u32>,

    /// Read map tiles from DIR, laid out as the board's SD card is:
    /// DIR/tiles/{z}/{x}/{y}.png.
    #[arg(long, value_name = "DIR", conflicts_with = "bench")]
    tiles: Option<PathBuf>,
}

/// An instance's name: a folder's name, and the device's until it is given
/// one of its own.
fn instance_name(name: &str) -> Result<String, String> {
    let folder =
        !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0']);
    if folder && name.len() <= umsh_ulcp_device::MAX_DEVICE_NAME_LEN {
        Ok(name.to_string())
    } else {
        Err("an instance is named like a folder, in at most 64 bytes".to_string())
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum BoardName {
    /// The LILYGO T-Deck: 320x240, a touchscreen and a trackball.
    Tdeck,
    /// The LILYGO T-LoRa Pager: 480x222, a wheel.
    Pager,
}

impl BoardName {
    fn board(self) -> &'static Board {
        match self {
            Self::Pager => &Board::PAGER,
            Self::Tdeck => &Board::TDECK,
        }
    }
}

/// Where the demo's chats keep their messages, for the life of the run,
/// with a long history when asked.
fn store(long: bool) -> &'static fixture::Store {
    let store = fixture::Store::new(&std::alloc::System);
    Box::leak(Box::new(if long {
        store.with_long_history()
    } else {
        store
    }))
}

/// Moves the demo on to `now` on the board's clock, in milliseconds, and
/// takes in what that brings as a board would: the minute turning over,
/// and what the demo has to say.
fn advance(app: &mut impl Interface, store: &fixture::Store, now: u64) -> bool {
    store.advance(now);
    set_wall_time(app, Some(store.time()));
    input::events(app, now)
}

/// Takes in the wall clock's minute when it turns over.
fn set_wall_time(app: &mut impl Interface, time: Option<u32>) {
    if app.state().wall_time.map(|t| t / 60) != time.map(|t| t / 60) {
        app.state_mut().set_wall_time(time);
        app.finalize_view();
    }
}

/// Lets go of whatever on screen has had its time by `now`.
fn expire(app: &mut impl Interface, now: u64) {
    if app.state().next_deadline().is_some_and(|at| at <= now) {
        umsh_ux_communicator::input::expire(app, now);
    }
}

/// What the window shows: the demo's chats, or a device.
#[derive(Clone, Copy)]
enum Backend {
    Demo(&'static fixture::Store),
    Device(&'static board::Board),
}

impl Backend {
    fn state(self, board: &'static Board, tiles: Option<&tiles::Tiles>) -> State {
        let mut state = match self {
            Self::Demo(store) => fixture::state(store, board),
            Self::Device(device) => node::state(device.node, board),
        };
        if let Some(tiles) = tiles {
            state.tiles = tiles.shared();
        }
        state
    }

    /// Moves the backend on to `now` and takes in what it has to say.
    /// Returns whether anything came that lights the panel.
    fn advance(self, app: &mut impl Interface, now: u64) -> bool {
        let arrived = match self {
            Self::Demo(store) => advance(app, store, now),
            Self::Device(device) => {
                device.node.pump();
                set_wall_time(app, umsh_hal::wall_clock::now());
                input::events(app, now)
            }
        };
        // There is nothing to play it on: what would sound is said.
        if app.state().has_cue()
            && let Some(cue) = app.state_mut().take_cue()
        {
            eprintln!("sound: {cue:?}");
        }
        arrived
    }

    /// Lets the device run for `span`, or waits it out over the demo.
    fn run_for(self, span: Duration) {
        match self {
            Self::Demo(_) => std::thread::sleep(span),
            Self::Device(device) => device.run_for(span),
        }
    }

    /// Tab: the demo's next message arrives. A device has none to give.
    fn tab(self) {
        if let Self::Demo(store) = self {
            store.arrive();
        }
    }
}

fn main() -> ExitCode {
    typeface::install(Box::leak(Box::new(typeface::EmojiCache::new())));
    let args = Args::parse();
    let board = args.board.board();
    if let Some(count) = args.bench {
        bench(board, count);
        return ExitCode::SUCCESS;
    }
    // A script runs the demo unless it names a device, and a device it
    // runs never joins its multicast group, so that what it shows is only
    // what it did.
    let named = args.name.is_some() || args.data_dir.is_some();
    let demo = args.demo || (args.script.is_some() && !named);
    let (backend, name) = if demo {
        (Backend::Demo(store(args.long_history)), "demo".to_string())
    } else {
        // A device kept elsewhere is named for its folder until it is
        // given a name of its own.
        let name = match (&args.name, &args.data_dir) {
            (Some(name), _) => name.clone(),
            (None, Some(dir)) => dir
                .file_name()
                .and_then(|name| instance_name(&name.to_string_lossy()).ok())
                .unwrap_or_else(|| "default".into()),
            (None, None) => "default".into(),
        };
        let Some(dir) = args.data_dir.clone().or_else(|| board::instance_dir(&name)) else {
            eprintln!("host-communicator: no home folder to keep instances in; use --data-dir");
            return ExitCode::FAILURE;
        };
        let network = if args.script.is_some() {
            board::Network::Offline
        } else {
            let mut base = LanConfig::lan();
            if args.host_local {
                base.interface = Ipv4Addr::LOCALHOST;
            } else if let Some(interface) = args.interface {
                base.interface = interface;
            }
            board::Network::Lan(base)
        };
        if args.verbose {
            umsh_ulcp_runtime::log::set_debug_log(|line| eprintln!("{line}"));
        }
        match board::Board::start(&dir, name.clone().leak(), network, args.reset) {
            Ok(device) => {
                device.node.set_model(board.model);
                device
                    .node
                    .publish_accepted(umsh_ulcp_runtime::device_node::accept_senders);
                (Backend::Device(Box::leak(Box::new(device))), name)
            }
            Err(board::BootError::Running) => {
                eprintln!(
                    "host-communicator: {} is already running; start another instance with `host-communicator NAME`",
                    dir.display()
                );
                return ExitCode::FAILURE;
            }
            Err(error) => {
                eprintln!("host-communicator: {}: {error}", dir.display());
                return ExitCode::FAILURE;
            }
        }
    };
    let tiles = args.tiles.as_deref().map(tiles::Tiles::new);
    match (&args.script, &args.out) {
        (Some(script), Some(out)) => match headless(board, script, out, backend, tiles) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("host-communicator: {e}");
                ExitCode::FAILURE
            }
        },
        _ => window(
            board,
            backend,
            tiles,
            &format!("UMSH communicator — {name}"),
        ),
    }
}

fn bench(board: &'static Board, count: u32) {
    use std::time::{Duration, Instant};

    let size = board.metrics.size();
    let mut display: SimulatorDisplay<Rgb565> = SimulatorDisplay::new(size);
    let mut shell = Shell::new(fixture::state(store(false), board));
    let (mut app, mut canvas) = (Dual::new(&mut shell), canvas::Canvas::new(size));
    let (mut layout, mut paint) = (Duration::ZERO, Duration::ZERO);
    for turn in 0..count {
        // Four steps down, four back, so the focus keeps moving.
        let step = if turn / 4 % 2 == 0 { 1 } else { -1 };
        input::apply(&mut app, Input::Turn(step), 0);
        let began = Instant::now();
        app.finalize_view();
        let laid_out = Instant::now();
        // Laid out above.
        canvas.show(&mut app, &mut display);
        paint += laid_out.elapsed();
        layout += laid_out - began;
    }
    let count = count.max(1);
    println!(
        "{count} frames: layout {:?}, paint {:?} per frame",
        layout / count,
        paint / count
    );
}

/// Reads the tiles the map now shows, for at most `budget`, and paints
/// the map again if any arrived.
fn load_tiles(app: &mut Dual<'_>, tiles: &mut Option<tiles::Tiles>, budget: Option<Duration>) {
    if let Some(tiles) = tiles
        && tiles.pump(budget)
    {
        if app.state().tile_floor_moved() {
            app.state_mut().settle_tile_floor();
        }
        app.invalidate(keys::MAP);
    }
}

fn headless(
    board: &'static Board,
    script: &Path,
    out: &Path,
    backend: Backend,
    mut tiles: Option<tiles::Tiles>,
) -> Result<(), String> {
    let steps =
        std::fs::read_to_string(script).map_err(|e| format!("{}: {e}", script.display()))?;
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let size = board.metrics.size();
    let mut display: SimulatorDisplay<Rgb565> = SimulatorDisplay::new(size);
    let mut shell = Shell::new(backend.state(board, tiles.as_ref()));
    let (mut app, mut canvas) = (Dual::new(&mut shell), canvas::Canvas::new(size));
    // The board's clock: each input takes a moment, and `wait` moves it on.
    let mut clock = 0;
    for (number, line) in steps.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let rest = rest.trim();
        let inputs = match word {
            "turn" => {
                vec![Input::Turn(rest.parse().map_err(|_| {
                    format!("line {}: turn needs a count", number + 1)
                })?)]
            }
            "move" => {
                let mut words = rest.split_whitespace();
                let arrow = match words.next() {
                    Some("up") => Arrow::Up,
                    Some("down") => Arrow::Down,
                    Some("left") => Arrow::Left,
                    Some("right") => Arrow::Right,
                    _ => {
                        return Err(format!(
                            "line {}: move needs up, down, left, or right",
                            number + 1
                        ));
                    }
                };
                let count: usize = match words.next() {
                    Some(count) => count
                        .parse()
                        .map_err(|_| format!("line {}: move takes a count", number + 1))?,
                    None => 1,
                };
                vec![Input::Move(arrow); count]
            }
            "press" => vec![Input::Press, Input::Release],
            // A finger down and up again at a point on a touchscreen.
            "tap" => {
                let point: Vec<i16> = rest
                    .split_whitespace()
                    .map(str::parse)
                    .collect::<Result<_, _>>()
                    .map_err(|_| format!("line {}: tap needs x and y", number + 1))?;
                let [x, y] = point[..] else {
                    return Err(format!("line {}: tap needs x and y", number + 1));
                };
                [TouchPhase::Started, TouchPhase::Ended]
                    .map(|phase| Input::Touch {
                        phase,
                        x,
                        y,
                        at: clock + INPUT_MS,
                    })
                    .to_vec()
            }
            // A finger down at one point, drawn to another in steps of 8
            // pixels, and lifted.
            "drag" => {
                let points: Vec<i16> = rest
                    .split_whitespace()
                    .map(str::parse)
                    .collect::<Result<_, _>>()
                    .map_err(|_| format!("line {}: drag needs two points", number + 1))?;
                let [x0, y0, x1, y1] = points[..] else {
                    return Err(format!("line {}: drag needs two points", number + 1));
                };
                let steps = ((x1 - x0).abs().max((y1 - y0).abs()) / 8).max(1);
                let at = |i: i16| (x0 + (x1 - x0) * i / steps, y0 + (y1 - y0) * i / steps);
                let touch = |phase, (x, y), i: i16| Input::Touch {
                    phase,
                    x,
                    y,
                    at: clock + INPUT_MS * (i as u64 + 1),
                };
                let mut inputs = vec![touch(TouchPhase::Started, at(0), 0)];
                inputs.extend((1..=steps).map(|i| touch(TouchPhase::Moved, at(i), i)));
                inputs.push(touch(TouchPhase::Ended, at(steps), steps + 1));
                inputs
            }
            // Down long enough to open a menu, then up.
            "hold" => {
                input::apply(&mut app, Input::Press, clock);
                clock += HOLD_MS;
                // The interface's clock too, as for any other input.
                app.set_time(app.elapsed() + std::time::Duration::from_millis(HOLD_MS));
                expire(&mut app, clock);
                vec![Input::Release]
            }
            "enter" => vec![Input::Enter],
            "backspace" => vec![Input::Backspace],
            "type" => rest.chars().map(Input::Character).collect(),
            "keys" => rest.chars().map(pager_key).collect(),
            "space" => vec![Input::Space],
            "picker" => vec![Input::Picker],
            "shift" => tap(Modifier::Shift).to_vec(),
            "alt" => tap(Modifier::Alt).to_vec(),
            "alt-down" | "alt-up" => vec![Input::Modifier {
                modifier: Modifier::Alt,
                down: word == "alt-down",
            }],
            "dark" | "lit" => {
                if word == "dark" {
                    app.state_mut().screen_off(clock);
                } else {
                    app.state_mut().screen_on(clock);
                }
                app.finalize_view();
                vec![]
            }
            "lock" => {
                app.state_mut().lock();
                app.finalize_view();
                vec![]
            }
            "arrive" | "identify" => {
                let Backend::Demo(store) = backend else {
                    return Err(format!("line {}: {word} needs the demo", number + 1));
                };
                if word == "arrive" {
                    store.arrive();
                } else {
                    store.answer_identity();
                }
                vec![]
            }
            "say" | "react" => {
                let Backend::Demo(store) = backend else {
                    return Err(format!("line {}: {word} needs the demo", number + 1));
                };
                let Some(chat) = app.state().conversation.as_ref().map(|open| open.chat) else {
                    return Err(format!("line {}: {word} needs a chat open", number + 1));
                };
                if word == "say" {
                    store.arrive_in(chat, rest);
                } else {
                    store.their_reaction(chat, Reaction::of(rest));
                }
                vec![]
            }
            "sink" => {
                if !matches!(backend, Backend::Demo(_)) {
                    return Err(format!("line {}: sink needs the demo", number + 1));
                }
                let Ok(place) = rest.parse::<usize>() else {
                    return Err(format!("line {}: sink takes a place", number + 1));
                };
                let Some(chat) = app.state().conversation.as_ref().map(|open| open.chat) else {
                    return Err(format!("line {}: sink needs a chat open", number + 1));
                };
                let chats = &mut app.state_mut().chats;
                if let Some(index) = chats.iter().position(|c| c.id == chat) {
                    let mut summary = chats.remove(index);
                    let place = place.min(chats.len());
                    // Listed by age: as old as the chat it now follows.
                    if let Some(above) = place.checked_sub(1).and_then(|i| chats.get(i)) {
                        summary.last_activity = above.last_activity;
                    }
                    _ = chats.insert(place, summary);
                }
                vec![]
            }
            "crowd" => {
                let Backend::Demo(store) = backend else {
                    return Err(format!("line {}: crowd needs the demo", number + 1));
                };
                let count = rest
                    .parse()
                    .map_err(|_| format!("line {}: crowd needs a count", number + 1))?;
                store.crowd(count);
                vec![]
            }
            "meet" => {
                use umsh_ux_communicator::fixture::MeetStep;
                let Backend::Demo(store) = backend else {
                    return Err(format!("line {}: meet needs the demo", number + 1));
                };
                let (verb, count) = rest.split_once(' ').unwrap_or((rest, ""));
                match verb {
                    "hears" => {
                        let count = count.parse().map_err(|_| {
                            format!("line {}: meet hears needs a count", number + 1)
                        })?;
                        store.meet_hears(count);
                    }
                    "quiet" => store.meet_quiet(true),
                    "defers" => store.defer_meet_open(true),
                    "fails" => store.fail_meet_open(true),
                    "asks" | "gives-up" if !count.is_empty() => {
                        let id = count.parse().map_err(|_| {
                            format!("line {}: meet {verb} needs a device id", number + 1)
                        })?;
                        store.meet_peer(if verb == "asks" {
                            MeetStep::AsksFrom(id)
                        } else {
                            MeetStep::GivesUp(id)
                        });
                    }
                    _ => store.meet_peer(match rest {
                        "asks" => MeetStep::Asks,
                        "asks-before-hello" => MeetStep::AsksBeforeHello,
                        "accepts" => MeetStep::Answers(true),
                        "reveals" => MeetStep::Reveals,
                        "declines" => MeetStep::Answers(false),
                        "busy" => MeetStep::Busy,
                        "times-out" => MeetStep::TimesOut,
                        "opened" => MeetStep::Opened,
                        "same" => MeetStep::Same,
                        "different" => MeetStep::Different,
                        "leaves" => MeetStep::Leaves,
                        _ => {
                            return Err(format!(
                                "line {}: meet asks [ID], gives-up ID, asks-before-hello, accepts, \
                                 reveals, declines, busy, times-out, opened, same, different, leaves, \
                                 hears N, quiet, defers, or fails",
                                number + 1
                            ));
                        }
                    }),
                }
                vec![]
            }
            "wait" => {
                let seconds: u64 = rest
                    .parse()
                    .map_err(|_| format!("line {}: wait needs seconds", number + 1))?;
                clock += seconds * 1000;
                // The interface's clock too, laid out at it as a board's
                // frames would: what was moving comes to rest.
                app.set_time(app.elapsed() + std::time::Duration::from_secs(seconds));
                app.finalize_view();
                expire(&mut app, clock);
                vec![]
            }
            "limits" => {
                // `limits off|settings|supervised [PIN]`, locked, as an
                // administrator could set them from elsewhere.
                use umsh_ux_communicator::model::LimitsLevel;
                let Backend::Demo(store) = backend else {
                    return Err(format!("line {}: limits needs the demo", number + 1));
                };
                let mut words = rest.split_whitespace();
                let level = match words.next() {
                    Some("off") => LimitsLevel::Off,
                    Some("settings") => LimitsLevel::Settings,
                    Some("supervised") => LimitsLevel::Supervised,
                    _ => {
                        return Err(format!(
                            "line {}: limits off, settings, or supervised, then the PIN",
                            number + 1
                        ));
                    }
                };
                store.limit(level, words.next().unwrap_or_default());
                vec![]
            }
            "battery" => {
                // `battery PERCENT`, with `charging` after it while plugged in.
                let mut words = rest.split_whitespace();
                let percent: u8 = words
                    .next()
                    .and_then(|w| w.parse().ok())
                    .ok_or_else(|| format!("line {}: battery needs a percent", number + 1))?;
                let charge = if words.next() == Some("charging") {
                    Charge::Charging
                } else {
                    Charge::Discharging
                };
                let reading = BatteryReading {
                    percent: Some(percent),
                    charge: Some(charge),
                    millivolts: None,
                    gauge: None,
                };
                app.state_mut().battery(reading, clock);
                app.finalize_view();
                vec![]
            }
            "first-run" => {
                app.state_mut().start_setup();
                app.finalize_view();
                vec![]
            }
            "shutting-down" => {
                app.state_mut().shutting_down();
                app.finalize_view();
                vec![]
            }
            "battery-empty" => {
                // `battery-empty off` draws the blink's dark half.
                app.state_mut().battery_empty(rest != "off");
                app.finalize_view();
                vec![]
            }
            "airtime" => {
                let wait: u16 = rest
                    .parse()
                    .map_err(|_| format!("line {}: airtime needs seconds", number + 1))?;
                let wait = (wait > 0).then_some(wait);
                app.state_mut().apply(NodeEvent::Airtime { wait }, clock);
                app.finalize_view();
                vec![]
            }
            "shot" | "peek" => {
                // Headless runs are not animated: a shot draws where things
                // settle, well after what the last steps started, and a peek
                // that many milliseconds into it.
                let (after, name) = if word == "shot" {
                    (60_000, rest)
                } else {
                    let (ms, name) = rest.split_once(' ').unwrap_or((rest, ""));
                    let ms = ms.parse().map_err(|_| {
                        format!("line {}: peek needs milliseconds and a name", number + 1)
                    })?;
                    (ms, name.trim())
                };
                app.set_time(app.elapsed() + std::time::Duration::from_millis(after));
                canvas.draw(&mut app, &mut display);
                let path = out.join(format!("{name}.png"));
                display
                    .to_rgb_output_image(&OutputSettings::default())
                    .save_png(&path)
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                vec![]
            }
            other => return Err(format!("line {}: unknown step {other:?}", number + 1)),
        };
        for input in inputs {
            clock += INPUT_MS;
            // The interface's clock moves with the inputs, as a board's loop
            // moves it: the engine times touches, and what they set moving,
            // by it.
            app.set_time(app.elapsed() + std::time::Duration::from_millis(INPUT_MS));
            input::apply(&mut app, input, clock);
            _ = backend.advance(&mut app, clock);
        }
        // A device takes what the step started in on its own clock.
        if let Backend::Device(device) = backend {
            device.run_for(Duration::from_millis(INPUT_MS));
        }
        _ = backend.advance(&mut app, clock);
        // Every tile the step asked for is read before the next: a shot
        // shows the map as it settles.
        if tiles.is_some() {
            app.finalize_view();
            load_tiles(&mut app, &mut tiles, None);
        }
    }
    Ok(())
}

/// How long one input takes in a script.
const INPUT_MS: u64 = 50;

/// The Pager key that types `c`, with its Alt legend.
fn pager_key(c: char) -> Input {
    if c == ' ' {
        Input::Space
    } else {
        Input::Key {
            plain: c.to_ascii_lowercase(),
            alt: alt_legend(c),
        }
    }
}

/// A modifier pressed and let go.
fn tap(modifier: Modifier) -> [Input; 2] {
    [true, false].map(|down| Input::Modifier { modifier, down })
}

#[cfg(feature = "window")]
fn window(
    board: &'static Board,
    backend: Backend,
    mut tiles: Option<tiles::Tiles>,
    title: &str,
) -> ExitCode {
    use embedded_graphics::prelude::Point;
    use face::{Control, Face, Keys};
    use sdl2::event::{Event, WindowEvent};
    use sdl2::keyboard::Keycode;
    use sdl2::mouse::MouseButton;
    use umsh_ux_communicator::lock::attention_config;
    use umsh_ux_display_tracker::attention::{Attention, DisplayKind, Transition};

    /// Whether a host key is Alt, which is the board's Alt for its chords:
    /// with Space, the picker; with the wheel or trackball, brightness.
    fn alt(key: Keycode) -> bool {
        matches!(key, Keycode::LAlt | Keycode::RAlt)
    }

    /// Whether `input` carries on a gesture already begun, rather than
    /// starting one.
    fn continues(input: &Input) -> bool {
        matches!(
            input,
            Input::Release
                | Input::Modifier { down: false, .. }
                | Input::Touch {
                    phase: TouchPhase::Moved | TouchPhase::Ended,
                    ..
                }
        )
    }

    let size = board.metrics.size();
    // The board's front: its keys, and its wheel or trackball, to click.
    let face = Face::of(board);
    let mut screen = match screen::Screen::new(title, face.size, face.screen) {
        Ok(screen) => screen,
        Err(error) => {
            eprintln!("host-communicator: no window: {error}");
            return ExitCode::FAILURE;
        }
    };
    // The T-Deck's trackball and keyboard, or the Pager's wheel and keys.
    let tdeck = board == &Board::TDECK;
    let mut display: SimulatorDisplay<Rgb565> = SimulatorDisplay::new(size);
    let start = std::time::Instant::now();
    let clock = || start.elapsed().as_millis() as u64;
    let mut shell = Shell::new(backend.state(board, tiles.as_ref()));
    let (mut app, mut canvas) = (Dual::new(&mut shell), canvas::Canvas::new(size));
    // A new frame always draws.
    let mut animating = true;
    // The panel dims, then goes dark and locks, after a while without
    // input, as the board's does.
    let config = |state: &State| attention_config(state.lock.locked, state.node.auto_lock());
    let mut attention = Attention::new(DisplayKind::Emissive, config(app.state()), clock());
    let mut face_display: SimulatorDisplay<Rgb565> = SimulatorDisplay::new(face.size);
    // The part of the face held down with the left button, and the T-Deck
    // chord keys clicked for its next key.
    let mut held: Option<usize> = None;
    let mut keys = Keys::default();
    let mut face_changed = true;
    // Whether the left button is down on the T-Deck's touchscreen, or
    // pressing the wheel or trackball from the screen.
    let mut touching = false;
    let mut pressing = false;
    // A gesture begun against a dimmed or dark panel only lights it, as
    // on the board: the rest of it is not taken either.
    let mut waking = false;
    /// A finger at `(x, y)` on the face, which is `at` on the
    /// touchscreen, at `now`.
    fn touch(phase: TouchPhase, at: Point, x: i32, y: i32, now: u64) -> Input {
        let (x, y) = (x - at.x, y - at.y);
        let clamp = |v: i32| v.clamp(0, i32::from(i16::MAX)) as i16;
        Input::Touch {
            phase,
            x: clamp(x),
            y: clamp(y),
            at: now,
        }
    }
    let mut redraw = true;
    loop {
        app.set_time(start.elapsed());
        let now = clock();
        let config = config(app.state());
        if attention.config() != config {
            attention.set_config(config);
        }
        expire(&mut app, now);
        let mut transition = attention.poll(now);
        for event in screen.events() {
            // What a click on the face sends.
            let mut inputs: Vec<Input> = Vec::new();
            let input = match event {
                Event::Quit { .. } => return ExitCode::SUCCESS,
                Event::Window {
                    win_event: WindowEvent::Exposed | WindowEvent::SizeChanged(..),
                    ..
                } => {
                    screen.present();
                    None
                }
                // The lock button.
                Event::KeyDown {
                    keycode: Some(Keycode::Escape),
                    repeat: false,
                    ..
                } => {
                    transition = app
                        .state_mut()
                        .lock_control(&mut attention, now)
                        .or(transition);
                    None
                }
                // What the host keyboard types, as it types it: its own
                // Shift, Caps Lock, and symbols applied. Space is a key of
                // its own, for its chords; under Alt nothing types, as the
                // chord is the key's.
                Event::TextInput { text, .. } => {
                    if !app.state().keyboard.alt_held() {
                        inputs = text
                            .chars()
                            .filter(|c| !c.is_whitespace() && !c.is_control())
                            .map(Input::Character)
                            .collect();
                    }
                    None
                }
                Event::KeyDown {
                    keycode: Some(keycode),
                    repeat,
                    ..
                } if alt(keycode) => (!repeat).then_some(Input::Modifier {
                    modifier: Modifier::Alt,
                    down: true,
                }),
                Event::KeyUp {
                    keycode: Some(keycode),
                    ..
                } if alt(keycode) => Some(Input::Modifier {
                    modifier: Modifier::Alt,
                    down: false,
                }),
                Event::KeyDown {
                    keycode: Some(keycode),
                    repeat,
                    ..
                } if tdeck => {
                    tdeck_key(keycode, repeat, app.state().keyboard.alt_held()).or_else(|| {
                        if keycode == Keycode::Tab {
                            backend.tab();
                        }
                        None
                    })
                }
                Event::KeyUp {
                    keycode: Some(Keycode::LCtrl | Keycode::RCtrl),
                    ..
                } if tdeck => Some(Input::Release),
                Event::KeyUp { .. } if tdeck => None,
                Event::KeyDown {
                    keycode: Some(keycode),
                    repeat,
                    ..
                } => match keycode {
                    Keycode::Up => Some(Input::Turn(-1)),
                    Keycode::Down => Some(Input::Turn(1)),
                    Keycode::Right if !repeat => Some(Input::Press),
                    // Back, as the Pager's Backspace goes back; never into
                    // text being edited, which it would delete from.
                    Keycode::Left => (!app.state().keyboard.active()).then_some(Input::Backspace),
                    Keycode::Return => Some(Input::Enter),
                    Keycode::Backspace => Some(Input::Backspace),
                    Keycode::Space => Some(Input::Space),
                    Keycode::Tab => {
                        backend.tab();
                        None
                    }
                    _ => None,
                },
                Event::KeyUp {
                    keycode: Some(Keycode::Right),
                    ..
                } => Some(Input::Release),
                // A click beside the screen presses what it lands on.
                Event::MouseButtonDown {
                    mouse_btn: MouseButton::Left,
                    x,
                    y,
                    ..
                } if !face.screen.contains(Point::new(x, y)) => {
                    if let Some(index) = face.hit(Point::new(x, y)) {
                        held = Some(index);
                        face_changed = true;
                        match face.parts[index].control {
                            Control::Lock => {
                                transition = app
                                    .state_mut()
                                    .lock_control(&mut attention, now)
                                    .or(transition);
                            }
                            control => inputs = keys.down(control, tdeck),
                        }
                    }
                    None
                }
                Event::MouseButtonUp {
                    mouse_btn: MouseButton::Left,
                    ..
                } if held.is_some() => {
                    if let Some(index) = held.take() {
                        inputs = Keys::up(face.parts[index].control);
                    }
                    face_changed = true;
                    None
                }
                // On the T-Deck the mouse is a finger on its touchscreen,
                // and the right button and the wheel are its trackball. The
                // locked screen takes no touches, so there the left button
                // presses the trackball too, to unlock it.
                Event::MouseButtonDown {
                    mouse_btn: MouseButton::Left,
                    ..
                } if tdeck && app.state().lock.locked => {
                    pressing = true;
                    Some(Input::Press)
                }
                Event::MouseButtonUp {
                    mouse_btn: MouseButton::Left,
                    ..
                } if tdeck && pressing => {
                    pressing = false;
                    Some(Input::Release)
                }
                Event::MouseButtonDown {
                    mouse_btn: MouseButton::Left,
                    x,
                    y,
                    ..
                } if tdeck => {
                    touching = true;
                    Some(touch(TouchPhase::Started, face.screen.top_left, x, y, now))
                }
                Event::MouseMotion { x, y, .. } if tdeck && touching => {
                    Some(touch(TouchPhase::Moved, face.screen.top_left, x, y, now))
                }
                Event::MouseButtonUp {
                    mouse_btn: MouseButton::Left,
                    x,
                    y,
                    ..
                } if tdeck && touching => {
                    touching = false;
                    Some(touch(TouchPhase::Ended, face.screen.top_left, x, y, now))
                }
                Event::MouseButtonDown {
                    mouse_btn: MouseButton::Right,
                    ..
                } if tdeck => Some(Input::Press),
                Event::MouseButtonUp {
                    mouse_btn: MouseButton::Right,
                    ..
                } if tdeck => Some(Input::Release),
                Event::MouseWheel { y, .. } if tdeck && y != 0 => {
                    Some(Input::Move(if y > 0 { Arrow::Up } else { Arrow::Down }))
                }
                Event::MouseWheel { y, .. } if !tdeck && y != 0 => {
                    Some(Input::Turn(if y > 0 { -1 } else { 1 }))
                }
                // On the Pager, a click on the screen presses the wheel.
                Event::MouseButtonDown {
                    mouse_btn: MouseButton::Left,
                    ..
                } if !tdeck => {
                    pressing = true;
                    Some(Input::Press)
                }
                Event::MouseButtonUp {
                    mouse_btn: MouseButton::Left,
                    ..
                } if !tdeck && pressing => {
                    pressing = false;
                    Some(Input::Release)
                }
                _ => None,
            };
            inputs.extend(input);
            let Some(first) = inputs.first() else {
                continue;
            };
            if waking || (attention.is_faded() && !continues(first)) {
                // Until the press, or the finger, that woke it lets go.
                waking = matches!(
                    inputs.last(),
                    Some(
                        Input::Press
                            | Input::Touch {
                                phase: TouchPhase::Started | TouchPhase::Moved,
                                ..
                            }
                    )
                );
                transition = attention.wake(now).or(transition);
                continue;
            }
            for input in inputs {
                input::apply(&mut app, input, now);
            }
            transition = attention.wake(now).or(transition);
        }
        if face_changed {
            face_changed = false;
            face.draw(&mut face_display, held, &keys);
            screen.update_face(&face_display);
        }
        if backend.advance(&mut app, now) {
            transition = attention.wake(now).or(transition);
        }
        match transition {
            Some(Transition::Woke) => {
                if app.state().dark {
                    app.state_mut().screen_on(now);
                }
                screen.set_on(true);
                redraw = true;
            }
            Some(Transition::Dimming) => screen.set_brightness(attention.brightness_permille()),
            Some(Transition::Lapsed) => {
                screen.set_on(false);
                app.state_mut().screen_off(now);
            }
            None => {}
        }
        // Tiles stream in between frames, as a board's task reads them
        // between the radio's.
        load_tiles(&mut app, &mut tiles, Some(Duration::from_millis(4)));
        if attention.accepts_redraw() && (redraw || app.should_redraw() || animating) {
            redraw = false;
            animating = canvas.draw(&mut app, &mut display);
            screen.update(&display);
        }
        let frame = std::time::Duration::from_millis(8);
        backend.run_for(frame);
    }
}

/// What a host key does on the T-Deck, besides the text it types: the
/// arrows roll the trackball, Control presses it, and C under Alt opens
/// the picker, as the T-Deck's Alt+C does.
#[cfg(feature = "window")]
fn tdeck_key(key: sdl2::keyboard::Keycode, repeat: bool, alt: bool) -> Option<Input> {
    use sdl2::keyboard::Keycode;
    let input = match key {
        Keycode::Up => Input::Move(Arrow::Up),
        Keycode::Down => Input::Move(Arrow::Down),
        Keycode::Left => Input::Move(Arrow::Left),
        Keycode::Right => Input::Move(Arrow::Right),
        Keycode::Backspace => Input::Backspace,
        // The ball's press is one press.
        _ if repeat => return None,
        Keycode::LCtrl | Keycode::RCtrl => Input::Press,
        Keycode::Return => Input::Enter,
        Keycode::Space => Input::Space,
        // Alt is already down.
        Keycode::C if alt => Input::Space,
        _ => return None,
    };
    Some(input)
}

#[cfg(not(feature = "window"))]
fn window(
    _board: &'static Board,
    _backend: Backend,
    _tiles: Option<tiles::Tiles>,
    _title: &str,
) -> ExitCode {
    eprintln!("host-communicator: built without the window feature; use --script");
    ExitCode::from(2)
}
