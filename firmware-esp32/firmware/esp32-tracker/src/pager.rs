//! Pager wiring and input capture. Only encoder ISR code reads A/B during use.
use super::*;
use core::cell::RefCell;
use esp_hal::gpio::Io;
use esp_hal::peripherals;
use esp_hal::ram;
use umsh_pager_peripherals::{
    gauge::{self, ChargeMode, Setup, classify},
    input::{KeyEvent, Keyboard, Modifier, Quadrature},
    power::{
        Battery, BatteryWatch, ChargeLimits, DrainAverage, Expander, GaugeReadout, LowBattery,
        battery_poll_fields, battery_poll_interval_ms,
    },
};
use umsh_ulcp::battery_diagnostics::{
    Fields as BatteryFieldsRequested, Sample as BatterySample, Value as BatteryValue,
};
use umsh_ulcp::battery_gauge_config::Config;
use umsh_ux_tracker::debounce::Debounce;

#[path = "pager_alert.rs"]
pub mod alert;

#[cfg(feature = "motion-qualification")]
#[path = "pager_motion_qualification.rs"]
pub mod motion_qualification;

#[cfg(not(feature = "motion-qualification"))]
#[path = "pager_motion.rs"]
pub mod motion;

static I2C_BUS: StaticCell<board::I2cBus> = StaticCell::new();
static EXPANDER: StaticCell<board::SharedExpander> = StaticCell::new();
static SPI_BUS: StaticCell<board::SpiBus> = StaticCell::new();
static GROUP_REQUEST: Signal<CriticalSectionRawMutex, (u32, BatteryFieldsRequested)> =
    Signal::new();
static GROUP_REPLY: Signal<CriticalSectionRawMutex, (u32, BatterySample)> = Signal::new();
static TEMPERATURE_REQUEST: Signal<CriticalSectionRawMutex, u32> = Signal::new();
static TEMPERATURE_REPLY: Signal<CriticalSectionRawMutex, (u32, [Option<u16>; 2])> = Signal::new();
static GROUP_LOCK: Mutex<CriticalSectionRawMutex, ()> = Mutex::new(());
static GROUP_GENERATION: AtomicU32 = AtomicU32::new(0);
// Shutdown must not remove power halfway through the startup security procedure.
static BATTERY_STARTUP_DONE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

struct SampleDelay;
impl embedded_hal_async::delay::DelayNs for SampleDelay {
    async fn delay_ns(&mut self, ns: u32) {
        Timer::after(Duration::from_nanos(ns.into())).await;
    }
}

pub async fn sample_battery_group(fields: BatteryFieldsRequested) -> BatterySample {
    let _guard = GROUP_LOCK.lock().await;
    let generation = GROUP_GENERATION.fetch_add(1, Ordering::Relaxed);
    GROUP_REPLY.reset();
    GROUP_REQUEST.signal((generation, fields));
    let timeout = if fields.contains(umsh_ulcp::ids::prop::BATTERY_GAUGE_CONFIG) {
        30
    } else {
        2
    };
    // Timeout only abandons the reply; the battery owner finishes access cleanup.
    with_timeout(Duration::from_secs(timeout), async {
        loop {
            let (returned, sample) = GROUP_REPLY.wait().await;
            if returned == generation {
                return sample;
            }
        }
    })
    .await
    .unwrap_or_default()
}

pub async fn sample_temperatures() -> [Option<u16>; 2] {
    let _guard = GROUP_LOCK.lock().await;
    let generation = GROUP_GENERATION.fetch_add(1, Ordering::Relaxed);
    TEMPERATURE_REPLY.reset();
    TEMPERATURE_REQUEST.signal(generation);
    // Abandon only the reply on timeout: the owner completes bus cleanup.
    with_timeout(Duration::from_secs(2), async {
        loop {
            let (returned, values) = TEMPERATURE_REPLY.wait().await;
            if returned == generation {
                return values;
            }
        }
    })
    .await
    .unwrap_or([None; 2])
}

// Published by the existing startup inspection. Until then the known physical
// gauge die is the only gauge source in the temperature inventory.
static SEPARATE_GAUGE_TEMPERATURE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
pub fn has_separate_gauge_temperature() -> bool {
    SEPARATE_GAUGE_TEMPERATURE.load(Ordering::Acquire)
}

static BATTERY_DETAILS_ACTIVE: AtomicBool = AtomicBool::new(false);
/// The panel is lit, so the status's battery is in view.
static BATTERY_DISPLAY_LIT: AtomicBool = AtomicBool::new(false);
/// Either of the above changed, so the battery task's cadence has.
static BATTERY_WATCH_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// The gauge's readings for a visible battery page, from its latest read.
static BATTERY_DETAILS: critical_section::Mutex<RefCell<Option<GaugeReadout>>> =
    critical_section::Mutex::new(RefCell::new(None));

pub fn battery_diagnostics() -> Option<GaugeReadout> {
    critical_section::with(|cs| *BATTERY_DETAILS.borrow(cs).borrow())
}

pub fn set_battery_details_visible(visible: bool) {
    if BATTERY_DETAILS_ACTIVE.swap(visible, Ordering::AcqRel) != visible {
        if visible {
            // A page opening again shows nothing older than its first read.
            critical_section::with(|cs| *BATTERY_DETAILS.borrow(cs).borrow_mut() = None);
        }
        BATTERY_WATCH_CHANGED.signal(());
    }
}

/// The panel has lit or gone dark. Lighting it reads the battery at once.
fn battery_lit(lit: bool) {
    if BATTERY_DISPLAY_LIT.swap(lit, Ordering::AcqRel) != lit {
        BATTERY_WATCH_CHANGED.signal(());
    }
}

/// How the gauge is set up, as [`Setup`] numbers it plus one; zero until
/// the startup inspection reads it, or when it could not.
static GAUGE_SETUP: AtomicU8 = AtomicU8::new(0);
/// The last setup asked for failed.
static GAUGE_SETUP_FAILED: AtomicBool = AtomicBool::new(false);
/// The charge mode the gauge holds: 0 none to show (unread, or a gauge the
/// firmware does not manage), 1 Full charge, 2 Longer life, 3 no single
/// mode.
static GAUGE_MODE: AtomicU8 = AtomicU8::new(0);
/// The last charge mode write failed.
static MODE_FAILED: AtomicBool = AtomicBool::new(false);
/// The stock battery's profile on the gauge: 0 not yet read, 1 unreadable,
/// 2 in use, 3 not in use, 4 not in use over custom settings.
static GAUGE_PROFILE: AtomicU8 = AtomicU8::new(0);
/// What the configuration last read says ChargingVoltage() and
/// DesignCapacity() report, packed as voltage << 16 | capacity; zero until
/// one is read.
static INSPECTED_SIGNATURE: AtomicU32 = AtomicU32::new(0);
/// The last profile apply failed.
static APPLY_FAILED: AtomicBool = AtomicBool::new(false);
/// The last capacity reset failed.
static RESET_FAILED: AtomicBool = AtomicBool::new(false);
/// The long-run average drain on battery, mA; zero while unknown.
static DRAIN_AVERAGE: AtomicU16 = AtomicU16::new(0);
/// The board is turning off, or its battery is empty: no gauge job starts.
static POWERING_OFF: AtomicBool = AtomicBool::new(false);
/// A gauge job was asked for.
static GAUGE_JOB_REQUEST: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// A write to the gauge the Battery screen asked for.
#[derive(Clone, Copy, Debug)]
enum GaugeJob {
    /// Set up for the stock battery: whether to start what it has learned
    /// over.
    Setup(bool),
    /// Apply the stock battery's profile: over custom settings only when
    /// the Battery screen's confirmation said so.
    Apply(bool),
    /// Start the learned capacity over.
    Reset,
    Mode(ChargeMode),
}

/// The gauge jobs asked for and not yet started, and the one under way.
struct GaugeJobs {
    setup: Option<bool>,
    /// Over custom settings, as the newest ask said.
    apply: Option<bool>,
    reset: bool,
    /// The newest mode asked for only.
    mode: Option<ChargeMode>,
    running: Option<GaugeJob>,
}

static GAUGE_JOBS: critical_section::Mutex<RefCell<GaugeJobs>> =
    critical_section::Mutex::new(RefCell::new(GaugeJobs {
        setup: None,
        apply: None,
        reset: false,
        mode: None,
        running: None,
    }));

fn with_jobs<T>(f: impl FnOnce(&mut GaugeJobs) -> T) -> T {
    critical_section::with(|cs| f(&mut GAUGE_JOBS.borrow(cs).borrow_mut()))
}

/// Queues `ask` unless the board is turning off, and wakes the battery task.
fn ask_gauge_job(ask: impl FnOnce(&mut GaugeJobs)) {
    if POWERING_OFF.load(Ordering::Acquire) {
        return;
    }
    with_jobs(ask);
    GAUGE_JOB_REQUEST.signal(());
}

/// Starts the next job asked for: none once the board is turning off,
/// which drops what was asked.
fn start_gauge_job() -> Option<GaugeJob> {
    with_jobs(|jobs| {
        jobs.running = if POWERING_OFF.load(Ordering::Acquire) {
            *jobs = GaugeJobs {
                setup: None,
                apply: None,
                reset: false,
                mode: None,
                running: None,
            };
            None
        } else if let Some(anew) = jobs.setup.take() {
            Some(GaugeJob::Setup(anew))
        } else if let Some(over_custom) = jobs.apply.take() {
            Some(GaugeJob::Apply(over_custom))
        } else if core::mem::take(&mut jobs.reset) {
            Some(GaugeJob::Reset)
        } else {
            jobs.mode.take().map(GaugeJob::Mode)
        };
        jobs.running
    })
}

fn finish_gauge_job() {
    with_jobs(|jobs| jobs.running = None);
}

fn store_gauge_setup(setup: Option<Setup>) {
    let code = match setup {
        None => 0,
        Some(Setup::Defaults) => 1,
        Some(Setup::Stock) => 2,
        Some(Setup::Profile) => 3,
        Some(Setup::Custom) => 4,
    };
    GAUGE_SETUP.store(code, Ordering::Release);
}

/// Publishes what `config` holds, and returns the limits the charger
/// follows from it.
fn store_gauge(config: &Config) -> ChargeLimits {
    INSPECTED_SIGNATURE.store(
        u32::from(gauge::charging_voltage(config)) << 16
            | u32::from(gauge::design_capacity(config)),
        Ordering::Release,
    );
    let setup = classify(config);
    store_gauge_setup(Some(setup));
    let manageable = gauge::manageable(config);
    GAUGE_MODE.store(
        match gauge::charge_mode(config) {
            _ if !manageable => 0,
            Some(ChargeMode::Full) => 1,
            Some(ChargeMode::Longer) => 2,
            None => 3,
        },
        Ordering::Release,
    );
    GAUGE_PROFILE.store(
        if gauge::profile_in_use(config) {
            2
        } else if setup == Setup::Custom {
            4
        } else {
            3
        },
        Ordering::Release,
    );
    ChargeLimits::from_gauge(config)
}

/// Gauge setup as the Battery screen offers it: `None` while there is
/// nothing to offer.
pub struct GaugeOffer {
    /// Setup can keep what the gauge has learned.
    pub keeps_learning: bool,
    pub working: bool,
    pub failed: bool,
}

pub fn gauge_offer() -> Option<GaugeOffer> {
    let working =
        with_jobs(|jobs| jobs.setup.is_some() || matches!(jobs.running, Some(GaugeJob::Setup(_))));
    let keeps_learning = match GAUGE_SETUP.load(Ordering::Acquire) {
        1 => false,
        2 => true,
        _ if working => true,
        _ => return None,
    };
    Some(GaugeOffer {
        keeps_learning,
        working,
        failed: GAUGE_SETUP_FAILED.load(Ordering::Acquire),
    })
}

/// Sets the gauge up for the stock battery, as the Battery screen asked:
/// with `anew`, starting what it has learned over. Under way at once.
pub fn set_up_gauge(anew: bool) {
    ask_gauge_job(|jobs| {
        if jobs.setup.is_none() && !matches!(jobs.running, Some(GaugeJob::Setup(_))) {
            jobs.setup = Some(anew);
        }
    });
}

/// Writes `mode` to the gauge, as the Battery screen asked; a newer mode
/// asked for before it starts replaces it.
pub fn set_charge_mode(mode: umsh_ux_communicator::model::ChargeMode) {
    let mode = match mode {
        umsh_ux_communicator::model::ChargeMode::Full => ChargeMode::Full,
        umsh_ux_communicator::model::ChargeMode::Longer => ChargeMode::Longer,
    };
    ask_gauge_job(|jobs| jobs.mode = Some(mode));
}

/// Applies the stock battery's profile, as the Battery screen asked: over
/// custom settings only with `over_custom`, which the screen sets once they
/// were confirmed. Without it, a gauge found custom fails the apply, and
/// the Battery screen asks the next time.
pub fn apply_gauge_profile(over_custom: bool) {
    ask_gauge_job(|jobs| jobs.apply = Some(over_custom));
}

/// Starts the gauge's learned capacity over, as the Battery screen asked.
pub fn reset_gauge_capacity() {
    ask_gauge_job(|jobs| jobs.reset = true);
}

/// The charge mode and profile as the Battery screen shows them.
pub fn battery_control() -> umsh_ux_communicator::model::BatteryControl {
    use umsh_ux_communicator::model::{self, BatteryControl, GaugeProfile};
    let to_model = |mode| match mode {
        ChargeMode::Full => model::ChargeMode::Full,
        ChargeMode::Longer => model::ChargeMode::Longer,
    };
    let (writing, profile_busy) = with_jobs(|jobs| {
        let writing = match jobs.running {
            Some(GaugeJob::Mode(mode)) => jobs.mode.or(Some(mode)),
            _ => jobs.mode,
        };
        let profile_busy = jobs.apply.is_some()
            || jobs.reset
            || matches!(jobs.running, Some(GaugeJob::Apply(_) | GaugeJob::Reset));
        (writing, profile_busy)
    });
    let held = GAUGE_MODE.load(Ordering::Acquire);
    BatteryControl {
        mode: writing
            .or(match held {
                1 => Some(ChargeMode::Full),
                2 => Some(ChargeMode::Longer),
                _ => None,
            })
            .map(to_model),
        // Only while Charge limit is shown: a gauge the firmware does not
        // manage hides it, failed or not.
        mode_failed: writing.is_none() && held != 0 && MODE_FAILED.load(Ordering::Acquire),
        mode_custom: writing.is_none() && held == 3,
        mode_busy: writing.is_some(),
        profile: match GAUGE_PROFILE.load(Ordering::Acquire) {
            1 => GaugeProfile::Unreadable,
            2 => GaugeProfile::InUse,
            3 => GaugeProfile::NotInUse { custom: false },
            4 => GaugeProfile::NotInUse { custom: true },
            _ => GaugeProfile::Absent,
        },
        profile_busy,
        apply_failed: APPLY_FAILED.load(Ordering::Acquire),
        reset_failed: RESET_FAILED.load(Ordering::Acquire),
    }
}

/// The long-run average drain on battery, once known.
pub fn average_drain_ma() -> Option<u16> {
    Some(DRAIN_AVERAGE.load(Ordering::Acquire)).filter(|&ma| ma != 0)
}

/// Whether a gauge job is writing, which power must not cut.
pub fn gauge_job_running() -> bool {
    with_jobs(|jobs| jobs.running.is_some())
}

fn battery_watch() -> BatteryWatch {
    if BATTERY_DETAILS_ACTIVE.load(Ordering::Acquire) {
        BatteryWatch::Details
    } else if BATTERY_DISPLAY_LIT.load(Ordering::Acquire) {
        BatteryWatch::Lit
    } else {
        BatteryWatch::Dark
    }
}
#[repr(C, align(4))]
struct Stripe([u8; board::display::STRIPE_BYTES]);
static STRIPE: StaticCell<Stripe> = StaticCell::new();

pub async fn power_up(
    i2c: peripherals::I2C0<'static>,
    sda: peripherals::GPIO3<'static>,
    scl: peripherals::GPIO2<'static>,
) -> (
    &'static board::I2cBus,
    &'static board::SharedExpander,
    board_battery::Reading,
) {
    let bus = I2C_BUS.init(Mutex::new(
        I2c::new(
            i2c,
            I2cConfig::default().with_frequency(Rate::from_khz(400)),
        )
        .unwrap()
        .with_sda(sda)
        .with_scl(scl)
        .into_async(),
    ));
    let mut expander = Expander::new(I2cDevice::new(bus));
    println!("pager: configuring XL9555 power domains");
    expander
        .init(&mut Delay)
        .await
        .expect("Pager XL9555 power initialization");
    let mut battery = Battery::new(I2cDevice::new(bus));
    println!("pager: configuring battery telemetry");
    // Not optional: its first write reconnects the battery, which a
    // USB-powered restart out of shipping mode can leave disconnected.
    // Rebooting retries it; booting without it leaves a board that cannot
    // charge and dies when USB is pulled.
    battery
        .start_telemetry()
        .await
        .expect("Pager battery telemetry initialization");
    // Until this runs, a reset charger fast-charges at its 2048 mA and
    // 4208 mV defaults.
    // A failure is reported, not fatal: the battery task retries it.
    if let Err(error) = battery.hold_charge_limits(ChargeLimits::UNKNOWN).await {
        println!("pager charger: FAILED to set charge limits {error:?}");
    }
    let reading = battery.read().await.unwrap_or(board_battery::Reading {
        voltage_mv: None,
        percent: None,
        charge: None,
        vbus: USB_PRESENT.load(Ordering::Acquire),
    });
    publish_battery_reading(&reading);
    println!("pager: I2C power domains and battery telemetry ready");
    (bus, EXPANDER.init(Mutex::new(expander)), reading)
}

fn publish_battery_reading(reading: &board_battery::Reading) {
    BATTERY_MV.store(reading.voltage_mv.unwrap_or(0), Ordering::Release);
    BATTERY_LEVEL.store(reading.percent.unwrap_or(0xff), Ordering::Release);
    BATTERY_CHARGE.store(
        match reading.charge {
            None => 0,
            Some(board_battery::Charge::Discharging) => 1,
            Some(board_battery::Charge::Charging) => 2,
            Some(board_battery::Charge::Charged) => 3,
            Some(board_battery::Charge::NotCharging) => 4,
        },
        Ordering::Release,
    );
    // Power plugged in lights the screen to say so, as a phone's does.
    if crate::vbus_sensed(reading.vbus) {
        BATTERY_UI_CHANGED.signal(());
        UI_WAKE.signal(());
    }
}

/// Reads how the gauge is set up, publishes it, seals the gauge, and holds
/// the charger to the limits that follow; returns them.
async fn check_termination(battery: &mut Battery<board::I2cHandle>) -> ChargeLimits {
    // Read the actual provisioned gauge profile; never enter CFGUPDATE or
    // overwrite capacity/taper/learning parameters. Only a CFGUPDATE left
    // from before the restart is exited.
    #[cfg(feature = "ulcp-i2c")]
    let _held = board::i2c::GAUGE_PROCEDURE.hold(0x55);
    let config = async {
        battery.exit_configuration_update(&mut SampleDelay).await?;
        battery.inspect_configuration(&mut SampleDelay).await
    }
    .await;
    let limits = match config {
        Ok(config) => {
            println!(
                "pager gauge: set up as {:?}, charge mode {:?}",
                classify(&config),
                gauge::charge_mode(&config)
            );
            SEPARATE_GAUGE_TEMPERATURE
                .store(gauge::has_separate_temperature(&config), Ordering::Release);
            store_gauge(&config)
        }
        Err(error) => {
            gauge_log(format_args!("pager gauge: FAILED to read {error:?}"));
            GAUGE_PROFILE.store(1, Ordering::Release);
            ChargeLimits::UNKNOWN
        }
    };
    // Sealed is the gauge's normal state: one an older image or a host left
    // in full access is sealed here.
    if let Err(error) = battery.seal_gauge(&mut SampleDelay).await {
        gauge_log(format_args!("pager gauge: FAILED to seal {error:?}"));
    }
    hold_charger(battery, limits).await;
    limits
}

/// How often the gauge's configuration is read again while it could not be
/// read; also the least time between reads a change in ChargingVoltage()
/// asks for.
const GAUGE_RETRY: Duration = Duration::from_secs(60);

/// When to read the gauge's configuration again, from `now`: only while it
/// could not be read. Otherwise ChargingVoltage() decides.
fn next_gauge_retry(now: Instant) -> Option<Instant> {
    (GAUGE_PROFILE.load(Ordering::Acquire) == 1).then(|| now + GAUGE_RETRY)
}

/// Reads how the gauge is set up again and publishes it, as at boot; then
/// clears the failures it shows resolved. Returns the charger's limits
/// from what it holds, or `None` when it could not be read, which leaves
/// what was published. A host's CFGUPDATE is left to the host: only the
/// boot check exits one, left over from before the restart. Inspection
/// leaves the gauge's security as it found it.
async fn refresh_gauge(battery: &mut Battery<board::I2cHandle>) -> Option<ChargeLimits> {
    let config = {
        #[cfg(feature = "ulcp-i2c")]
        let _held = board::i2c::GAUGE_PROCEDURE.hold(0x55);
        battery.inspect_configuration(&mut SampleDelay).await
    };
    match config {
        Ok(config) => {
            SEPARATE_GAUGE_TEMPERATURE
                .store(gauge::has_separate_temperature(&config), Ordering::Release);
            let limits = store_gauge(&config);
            clear_resolved_failures();
            // A gauge that lost power comes back UNSEALED: sealed is how it
            // is kept. Not under a host's CFGUPDATE, which refuses it.
            {
                #[cfg(feature = "ulcp-i2c")]
                let _held = board::i2c::GAUGE_PROCEDURE.hold(0x55);
                if let Err(error) = battery.seal_gauge(&mut SampleDelay).await {
                    gauge_log(format_args!("pager gauge: FAILED to seal {error:?}"));
                }
            }
            Some(limits)
        }
        Err(error) => {
            gauge_log(format_args!("pager gauge: FAILED to read again {error:?}"));
            None
        }
    }
}

/// Drops failures whose cause a fresh read shows gone: a mode write, as
/// the read shows the mode held, or Custom for none; an apply, once the profile is in use; a capacity reset, once it is not;
/// a setup, once there is nothing left to offer.
fn clear_resolved_failures() {
    if !matches!(GAUGE_SETUP.load(Ordering::Acquire), 1 | 2) {
        GAUGE_SETUP_FAILED.store(false, Ordering::Release);
    }
    MODE_FAILED.store(false, Ordering::Release);
    if GAUGE_PROFILE.load(Ordering::Acquire) == 2 {
        APPLY_FAILED.store(false, Ordering::Release);
    } else {
        RESET_FAILED.store(false, Ordering::Release);
    }
}

/// Holds the charger to `limits`, saying when it had lost them.
async fn hold_charger(battery: &mut Battery<board::I2cHandle>, limits: ChargeLimits) {
    match battery.hold_charge_limits(limits).await {
        Ok(true) => gauge_log(format_args!("pager charger: limits set {limits:?}")),
        Ok(false) => {}
        Err(error) => debug_log(format_args!(
            "pager charger: FAILED to set {limits:?} {error:?}"
        )),
    }
}

pub fn spi_bus(
    spi: peripherals::SPI2<'static>,
    dma: peripherals::DMA_CH0<'static>,
    sck: peripherals::GPIO35<'static>,
    mosi: peripherals::GPIO34<'static>,
    miso: peripherals::GPIO33<'static>,
) -> &'static board::SpiBus {
    // DMA sends a complete stripe without one CPU interrupt per 64-byte FIFO.
    // Copy buffers and descriptors are internal; framebuffer history is PSRAM.
    let rx = esp_hal::dma_rx_buffer!(256).unwrap();
    // Pixel stripes transfer directly from the aligned internal scratch space.
    // Only flash/PSRAM command or radio slices need the copy buffer.
    let tx = esp_hal::dma_tx_buffer!(256).unwrap();
    SPI_BUS.init(Mutex::new(
        Spi::new(
            spi,
            SpiConfig::default()
                .with_frequency(Rate::from_mhz(16))
                .with_mode(Mode::_0),
        )
        .unwrap()
        .with_sck(sck)
        .with_mosi(mosi)
        .with_miso(miso)
        .with_dma(dma)
        .with_buffers(rx, tx)
        .into_async(),
    ))
}

/// Display transfers shorter than this, in bytes, go out by the CPU
/// rather than DMA: the panel's commands and their arguments.
const DISPLAY_DMA_MIN: usize = 64;

pub fn display(
    bus: &'static board::SpiBus,
    cs: Output<'static>,
    dc: peripherals::GPIO37<'static>,
    lights: board::display::BootBacklights,
) -> board::display::Display {
    // Well past the ST7796's rated write clock, and through the GPIO matrix
    // rather than the IO MUX pins, but the panel is write-only and holds up
    // at 80 MHz; the next step down is 40.
    let spi = board::SpiHandle::new(
        bus,
        cs,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(80))
            .with_mode(Mode::_0)
            // Commands and their few bytes go out by the CPU: through DMA,
            // each would wait on an interrupt and the executor.
            .with_min_async_transfer_size(DISPLAY_DMA_MIN),
    );
    board::display::Display::new(
        spi,
        Output::new(dc, Level::High, OutputConfig::default()),
        lights,
        external::display_frame(),
        &mut STRIPE
            .init_with(|| Stripe([0; board::display::STRIPE_BYTES]))
            .0,
    )
}

#[path = "pager_input.rs"]
pub mod input;

/// Runs `procedure`, which holds the gauge, to its end, answering what
/// asks for the battery meanwhile from `cached` or as busy. Keeps polling
/// the same future: canceling or restarting it could interrupt a key
/// sequence or a configuration session.
async fn exclusive<T>(procedure: impl Future<Output = T>, cached: &board_battery::Reading) -> T {
    let mut procedure = core::pin::pin!(procedure);
    loop {
        match select3(
            procedure.as_mut(),
            BATTERY_REQUEST.wait(),
            select(GROUP_REQUEST.wait(), TEMPERATURE_REQUEST.wait()),
        )
        .await
        {
            Either3::First(done) => return done,
            Either3::Second(()) => BATTERY_REPLY.signal(*cached),
            Either3::Third(Either::Second(generation)) => {
                TEMPERATURE_REPLY.signal((generation, [None; 2]));
            }
            Either3::Third(Either::First((generation, _))) => {
                // Respond promptly without violating the gauge's quiet
                // periods. Scalar diagnostics must be retried afterward.
                let mut sample = BatterySample::default();
                sample.snapshot = Ok(battery_snapshot(cached));
                sample.gauge_config = Err(umsh_ulcp::Status::BUSY);
                sample.gauge_telemetry = Err(umsh_ulcp::Status::BUSY);
                for key in umsh_ulcp::battery_diagnostics::KEYS {
                    sample.set(key, Err(umsh_ulcp::Status::BUSY));
                }
                GROUP_REPLY.signal((generation, sample));
            }
        }
    }
}

/// Does `job` to the gauge, as the Battery screen asked, and publishes how
/// the gauge is set up after. Returns the charger's limits from what it
/// then holds, or `None` when it could not be read.
async fn run_gauge_job(
    battery: &mut Battery<board::I2cHandle>,
    job: GaugeJob,
) -> Option<ChargeLimits> {
    #[cfg(feature = "ulcp-i2c")]
    let _held = board::i2c::GAUGE_PROCEDURE.hold(0x55);
    let delay = &mut SampleDelay;
    let (result, failed) = match job {
        GaugeJob::Setup(anew) => (
            battery.install_gauge_profile(delay, anew, false).await,
            &GAUGE_SETUP_FAILED,
        ),
        GaugeJob::Apply(over_custom) => (
            battery
                .install_gauge_profile(delay, false, over_custom)
                .await,
            &APPLY_FAILED,
        ),
        // Decided on the live gauge, not on what was last read: refused
        // unless the profile is in use, and writes only the seed.
        GaugeJob::Reset => (battery.reset_gauge_capacity(delay).await, &RESET_FAILED),
        GaugeJob::Mode(mode) => (battery.install_charge_mode(delay, mode).await, &MODE_FAILED),
    };
    failed.store(result.is_err(), Ordering::Release);
    if result.is_ok() && !matches!(job, GaugeJob::Mode(_)) {
        // The gauge was just read: what it holds now says the mode, or
        // Custom for none.
        MODE_FAILED.store(false, Ordering::Release);
    }
    let config = match result {
        Ok(config) => {
            gauge_log(format_args!("pager gauge: {job:?} done"));
            Some(config)
        }
        Err(error) => {
            gauge_log(format_args!("pager gauge: FAILED {job:?} {error:?}"));
            // What was committed stays: read where it stopped. Unread, the
            // Battery screen stands as it was, to be tried again. The job
            // sealed the gauge; inspection seals it again.
            battery.inspect_configuration(delay).await.ok()
        }
    };
    config.as_ref().map(store_gauge)
}

#[embassy_executor::task]
pub async fn battery_task(bus: &'static board::I2cBus, initial: board_battery::Reading) {
    let mut battery = Battery::new(I2cDevice::new(bus));
    // The sole battery owner performs the slow startup inspection while
    // display, input, and transports start independently.
    let mut limits = exclusive(check_termination(&mut battery), &initial).await;
    BATTERY_STARTUP_DONE.signal(());
    let announce = BATTERY_ANNOUNCE.sender();
    let mut previous = None;
    let mut low = LowBattery::default();
    let mut drain = DrainAverage::new();
    let mut last_periodic = None::<Instant>;
    let mut last_reading = Some(initial);
    let mut next_acquisition = Instant::now();
    let mut watched = BatteryWatch::Dark;
    // The gauge's configuration is read again only while it could not be
    // read, or when ChargingVoltage() says it changed: a gauge that lost
    // power while USB kept the board running is back at Full charge.
    let mut next_refresh = next_gauge_retry(Instant::now());
    // When the gauge was last read: ChargingVoltage() reads it no more
    // often than GAUGE_RETRY.
    let mut last_refresh = Instant::now();
    // What ChargingVoltage() and DesignCapacity() said at the last poll.
    let mut seen = None::<u32>;
    loop {
        let watch = battery_watch();
        if watched == BatteryWatch::Dark && watch != BatteryWatch::Dark {
            // The panel just lit: what it shows must be current.
            last_periodic = None;
        }
        watched = watch;
        let details_visible = watch == BatteryWatch::Details;
        let interval =
            Duration::from_millis(battery_poll_interval_ms(last_reading.as_ref(), watch));
        #[cfg(feature = "input-qualification")]
        let interval = interval.min(Duration::from_secs(1));
        let next_tick = last_periodic.map_or_else(Instant::now, |last| last + interval);
        let event = select4(
            Timer::at(next_refresh.map_or(next_tick, |at| next_tick.min(at))),
            BATTERY_REQUEST.wait(),
            select(GROUP_REQUEST.wait(), TEMPERATURE_REQUEST.wait()),
            select(BATTERY_WATCH_CHANGED.wait(), GAUGE_JOB_REQUEST.wait()),
        )
        .await;
        if let Either4::Fourth(Either::Second(())) = event {
            // One after another until none is left. Not once the board is
            // turning off, on an empty battery or otherwise: a job would
            // hold the power on.
            let cached = last_reading.unwrap_or(initial);
            while let Some(job) = start_gauge_job() {
                if let Some(held) = exclusive(run_gauge_job(&mut battery, job), &cached).await {
                    limits = held;
                }
                hold_charger(&mut battery, limits).await;
                finish_gauge_job();
                BATTERY_UI_CHANGED.signal(());
            }
            // Each job reads the gauge after: no refresh is due for a while.
            last_refresh = Instant::now();
            next_refresh = next_gauge_retry(last_refresh);
            // What it reads now may have changed: read it afresh.
            last_periodic = None;
            continue;
        }
        if matches!(event, Either4::First(()))
            && next_refresh.is_some_and(|at| Instant::now() >= at)
        {
            // Never while a job runs: jobs run to their end above, in this
            // task, before anything else here. The standard-command budget
            // is shared with sampling.
            Timer::at(next_acquisition).await;
            let cached = last_reading.unwrap_or(initial);
            if let Some(held) = exclusive(refresh_gauge(&mut battery), &cached).await {
                limits = held;
            }
            hold_charger(&mut battery, limits).await;
            next_acquisition = Instant::now() + Duration::from_millis(500);
            last_refresh = Instant::now();
            next_refresh = next_gauge_retry(last_refresh);
            BATTERY_UI_CHANGED.signal(());
            continue;
        }
        if matches!(event, Either4::Fourth(Either::First(()))) {
            // Recompute the deadline when the panel lights or goes dark, or a
            // detail page opens or closes; do not wait out the old minute or
            // perform a stale fast read.
            continue;
        }
        if let Either4::Third(Either::Second(generation)) = event {
            // Same acquisition budget as battery diagnostics, without changing
            // the periodic snapshot or low-voltage evidence. The gauge driver
            // checks CFGUPDATE before touching either temperature register.
            Timer::at(next_acquisition).await;
            next_acquisition = Instant::now() + Duration::from_millis(500);
            let values = battery
                .sample_temperatures(&mut SampleDelay, has_separate_gauge_temperature())
                .await;
            TEMPERATURE_REPLY.signal((generation, values));
            continue;
        }
        let requested = matches!(event, Either4::Second(()));
        let group = match event {
            Either4::Third(Either::First(request)) => Some(request),
            _ => None,
        };
        let periodic = Instant::now() >= next_tick;
        let fields = group
            .map(|(_, fields)| fields)
            .unwrap_or(battery_poll_fields(false))
            .union(if periodic {
                battery_poll_fields(details_visible)
            } else {
                BatteryFieldsRequested::NONE
            });
        // A snapshot also needs the external-power bit for shutdown policy.
        let fields = fields.union(if fields.contains(umsh_ulcp::ids::prop::BATTERY) {
            BatteryFieldsRequested::for_key(umsh_ulcp::ids::prop::BATTERY_EXT_POWER_PRESENT)
        } else {
            BatteryFieldsRequested::NONE
        });
        // On battery, periodic reads also take the current for the
        // long-run drain that Standby time divides by.
        let fields = fields.union(
            if periodic && last_reading.as_ref().is_some_and(|reading| !reading.vbus) {
                BatteryFieldsRequested::for_key(umsh_ulcp::ids::prop::BATTERY_CURRENT)
            } else {
                BatteryFieldsRequested::NONE
            },
        );
        // Qualification builds explicitly request current for their buffered
        // measurements. Production idle snapshots do not read diagnostics.
        #[cfg(feature = "input-qualification")]
        let fields = fields.union(BatteryFieldsRequested::for_key(
            umsh_ulcp::ids::prop::BATTERY_CURRENT,
        ));
        // TI limits complete standard-command polling to twice per second.
        // Host requests and the periodic UI/safety pass share this limit.
        Timer::at(next_acquisition).await;
        next_acquisition = Instant::now() + Duration::from_millis(500);
        let input_locks = crate::input_gate::locks_active();
        let result = battery.sample(fields, &mut SampleDelay).await;
        let gauge_ready = result.is_ok();
        let sampled_at = Instant::now();
        if periodic {
            last_periodic = Some(sampled_at);
        }
        let mut sample = match result {
            Ok(sample) => sample,
            Err(umsh_ulcp::Status::BUSY) => {
                // CFGUPDATE belongs to the host until it exits (or we reboot).
                // Keep the UI/snapshot cache, but don't treat it as fresh evidence
                // of low voltage. Do no inspection or other peripheral work.
                low.sample(sampled_at.as_millis(), None);
                let cached = last_reading.unwrap_or(initial);
                if requested {
                    BATTERY_REPLY.signal(cached);
                }
                if let Some((generation, _)) = group {
                    let mut reply = BatterySample::default();
                    reply.snapshot = Ok(battery_snapshot(&cached));
                    reply.gauge_config = Err(umsh_ulcp::Status::BUSY);
                    reply.gauge_telemetry = Err(umsh_ulcp::Status::BUSY);
                    for key in umsh_ulcp::battery_diagnostics::KEYS {
                        reply.set(key, Err(umsh_ulcp::Status::BUSY));
                    }
                    GROUP_REPLY.signal((generation, reply));
                }
                continue;
            }
            Err(_) => BatterySample::default(),
        };
        if gauge_ready && fields.contains(umsh_ulcp::ids::prop::BATTERY_GAUGE_CONFIG) {
            // Seconds from sealed: what else asks meanwhile is answered.
            let cached = last_reading.unwrap_or(initial);
            let inspected = exclusive(
                async {
                    #[cfg(feature = "ulcp-i2c")]
                    let _held = board::i2c::GAUGE_PROCEDURE.hold(0x55);
                    battery.inspect_configuration(&mut SampleDelay).await
                },
                &cached,
            )
            .await;
            // The host may have changed the gauge, and with it the mode.
            if let Ok(config) = &inspected {
                limits = store_gauge(config);
                BATTERY_UI_CHANGED.signal(());
            }
            sample.gauge_config = inspected.map_err(|_| umsh_ulcp::Status::FAILURE);
        }
        if periodic {
            // ChargingVoltage() and DesignCapacity() read while sealed. A
            // change in them says the gauge changed: it lost power and is
            // back at TI's defaults, or a host wrote it. Read it again, no
            // sooner than GAUGE_RETRY after the last read. Compared with
            // what they last said, not with the configuration, so a gauge
            // whose report never matches it is read once, not forever. A
            // voltage of no mode, as an overtemperature zero, or a failed
            // read, says nothing.
            if gauge_ready
                && let Ok(mv) = battery.charging_voltage(&mut SampleDelay).await
                && ChargeMode::from_charging_voltage(mv).is_some()
                && let Ok(mah) = battery.design_capacity(&mut SampleDelay).await
            {
                let now = u32::from(mv) << 16 | u32::from(mah);
                let before = seen.unwrap_or_else(|| INSPECTED_SIGNATURE.load(Ordering::Acquire));
                if before != 0 && now != before {
                    let due = Instant::now().max(last_refresh + GAUGE_RETRY);
                    next_refresh = Some(next_refresh.map_or(due, |at| at.min(due)));
                }
                seen = Some(now);
            }
            // Catch a charger reset while running, which would otherwise
            // fast-charge at 2048 mA until the next boot.
            hold_charger(&mut battery, limits).await;
            let current = match sample.get(umsh_ulcp::ids::prop::BATTERY_CURRENT) {
                Ok(Some(BatteryValue::Current(v))) => Some(v),
                _ => None,
            };
            let on_battery = matches!(
                sample.get(umsh_ulcp::ids::prop::BATTERY_EXT_POWER_PRESENT),
                Ok(Some(BatteryValue::Bool(false)))
            );
            drain.sample(
                sampled_at.as_millis(),
                current
                    .filter(|&ma| on_battery && ma < 0)
                    .map(|ma| ma.unsigned_abs().min(u32::from(u16::MAX)) as u16),
            );
            DRAIN_AVERAGE.store(drain.average_ma().unwrap_or(0), Ordering::Release);
            crate::input_gate::power_sample(current, !on_battery, input_locks);
        }
        if let Some((generation, _)) = group {
            GROUP_REPLY.signal((generation, sample));
            // A targeted diagnostic read must not invalidate the cached snapshot
            // or the low-voltage evidence just because no snapshot was requested.
            if !fields.contains(umsh_ulcp::ids::prop::BATTERY) {
                continue;
            }
        }
        let reading = sample.snapshot.map(|snapshot| board_battery::Reading {
            voltage_mv: snapshot.voltage_mv,
            percent: snapshot.level_percent,
            charge: snapshot.charge_state.map(|state| match state {
                umsh_ulcp::battery::BatteryChargeState::Charging => board_battery::Charge::Charging,
                umsh_ulcp::battery::BatteryChargeState::Discharging => {
                    board_battery::Charge::Discharging
                }
                umsh_ulcp::battery::BatteryChargeState::Charged => board_battery::Charge::Charged,
                umsh_ulcp::battery::BatteryChargeState::NotCharging => {
                    board_battery::Charge::NotCharging
                }
            }),
            vbus: matches!(
                sample.get(umsh_ulcp::ids::prop::BATTERY_EXT_POWER_PRESENT),
                Ok(Some(BatteryValue::Bool(true)))
            ),
        });
        if periodic && details_visible {
            let details = GaugeReadout::from_sample(&sample, has_separate_gauge_temperature());
            critical_section::with(|cs| *BATTERY_DETAILS.borrow(cs).borrow_mut() = Some(details));
        }
        match reading {
            Ok(reading) => {
                last_reading = Some(reading);
                publish_battery_reading(&reading);
                if requested {
                    BATTERY_REPLY.signal(reading);
                }
                let state = (reading.percent, reading.charge, reading.vbus);
                if previous.is_none_or(|old: (Option<u8>, Option<board_battery::Charge>, bool)| {
                    old.1 != state.1
                        || old.2 != state.2
                        || match (old.0, state.0) {
                            (Some(a), Some(b)) => a.abs_diff(b) >= BATTERY_LEVEL_STEP,
                            (a, b) => a != b,
                        }
                }) {
                    previous = Some(state);
                    announce.send(reading);
                    BATTERY_UI_CHANGED.signal(());
                }
                if low.sample(sampled_at.as_millis(), Some(&reading)) {
                    POWERING_OFF.store(true, Ordering::Release);
                    SHUTDOWN_REQUEST.signal(ShutdownCause::BatteryEmpty);
                }
            }
            Err(_) => {
                last_reading = None;
                low.sample(sampled_at.as_millis(), None);
                BATTERY_MV.store(0, Ordering::Release);
                BATTERY_LEVEL.store(0xff, Ordering::Release);
                BATTERY_CHARGE.store(0, Ordering::Release);
                BATTERY_UI_CHANGED.signal(());
                let unknown = board_battery::Reading {
                    voltage_mv: None,
                    percent: None,
                    charge: None,
                    vbus: USB_PRESENT.load(Ordering::Acquire),
                };
                if requested {
                    BATTERY_REPLY.signal(unknown);
                }
                if previous.take().is_some() {
                    announce.send(unknown);
                    debug_log(format_args!("pager: battery telemetry unavailable"));
                }
            }
        }
        // Refresh diagnostics without waking the display or extending attention.
        // Ordinary pages retain their existing announcement cadence.
        if periodic && details_visible {
            BATTERY_UI_CHANGED.signal(());
        }
    }
}

#[embassy_executor::task]
pub async fn heartbeat_task(
    mut rtc: Rtc<'static>,
    mut sleep: esp_rtos::sleep::DeepSleep,
    expander: &'static board::SharedExpander,
    bus: &'static board::I2cBus,
) -> ! {
    let cause = loop {
        rtc.rwdt.feed();
        if let Ok(cause) = with_timeout(Duration::from_secs(2), SHUTDOWN_REQUEST.wait()).await {
            break cause;
        }
    };
    POWERING_OFF.store(true, Ordering::Release);
    debug_log(format_args!("shutdown: {cause:?}"));
    ui::begin_farewell(cause);
    alert::shutdown().await;
    crate::input_gate::shutdown().await;
    #[cfg(not(feature = "motion-qualification"))]
    {
        rtc.rwdt.feed();
        motion::SERVICE.shutdown();
        let _ = with_timeout(Duration::from_secs(7), motion::SERVICE.stopped.wait()).await;
        rtc.rwdt.feed();
    }
    DEVICE_CTL.shutdown();
    ui::end_farewell().await;
    settle_saved_state().await;
    // Journal writes are synchronous on this executor; no flash operation can
    // be suspended halfway here. MAC counters are persisted before transmission.
    // Inputs are reborrowed only for the terminal shutdown path; never driven.
    let boot = Input::new(
        unsafe { peripherals::GPIO0::steal() },
        InputConfig::default().with_pull(Pull::Up),
    );
    let press = Input::new(
        unsafe { peripherals::GPIO7::steal() },
        InputConfig::default().with_pull(Pull::Up),
    );
    while boot.is_low() || press.is_low() {
        rtc.rwdt.feed();
        Timer::after_millis(50).await;
    }
    Timer::after_millis(50).await;
    rtc.rwdt.feed();
    // Do not race a radio SPI transfer when cutting its supply. A wedged
    // runner leaves the watchdog armed so the device can recover by resetting.
    DEVICE_CTL.wait_shutdown().await;
    // A BOOT hold can now finish before startup inspection does. Let its
    // access-state cleanup finish before touching the charger or cutting SYS.
    while with_timeout(Duration::from_secs(2), BATTERY_STARTUP_DONE.wait())
        .await
        .is_err()
    {
        rtc.rwdt.feed();
    }
    // Nor halfway through a write to the gauge the Battery screen asked
    // for: its configuration session would be left open.
    while gauge_job_running() {
        rtc.rwdt.feed();
        Timer::after_millis(500).await;
    }
    let _ = expander.lock().await.shutdown().await;
    let mut battery = Battery::new(I2cDevice::new(bus));
    let _ = battery.sleep().await;
    // Final power command: on battery this cuts SYS, including the ESP32 and
    // its GPIO wake circuitry. QON (the dedicated power key) restores power.
    // USB can keep SYS alive, so retain the existing deep-sleep fallback below.
    for attempt in 1..=3 {
        rtc.rwdt.feed();
        if battery.power_off().await.is_ok() {
            break;
        }
        debug_log(format_args!(
            "pager: battery disconnect failed (attempt {attempt}/3)"
        ));
    }
    // Terminal ownership transfer: no further await lets the peripheral tasks
    // run after their outputs are disconnected. Avoid back-power through SPI,
    // UART, or IRQ pull-ups after the switched domains go down.
    unsafe {
        for pin in [
            peripherals::GPIO35::steal().into(),
            peripherals::GPIO34::steal().into(),
            peripherals::GPIO33::steal().into(),
            peripherals::GPIO36::steal().into(),
            peripherals::GPIO38::steal().into(),
            peripherals::GPIO37::steal().into(),
            peripherals::GPIO47::steal().into(),
            peripherals::GPIO14::steal().into(),
            peripherals::GPIO48::steal().into(),
            peripherals::GPIO4::steal().into(),
            peripherals::GPIO12::steal().into(),
            peripherals::GPIO21::steal().into(),
            peripherals::GPIO39::steal().into(),
            peripherals::GPIO6::steal().into(),
            peripherals::GPIO40::steal().into(),
            peripherals::GPIO41::steal().into(),
        ] {
            let pin: esp_hal::gpio::AnyPin<'static> = pin;
            core::mem::forget(Input::new(pin, InputConfig::default()));
        }
        core::mem::forget(Output::new(
            peripherals::GPIO42::steal(),
            Level::Low,
            OutputConfig::default(),
        ));
        core::mem::forget(Output::new(
            peripherals::GPIO46::steal(),
            Level::Low,
            OutputConfig::default(),
        ));
    }
    rtc.rwdt.disable();
    // Both buttons keep their pull-ups and wake on a low level. The HAL
    // selects the low-power path and holds the pads across deep sleep.
    let wake_config = esp_hal::gpio::WakeupConfig::default().with_low_power_path(true);
    let mut boot = Input::new(
        unsafe { peripherals::GPIO0::steal() },
        InputConfig::default().with_pull(Pull::Up),
    );
    let mut press = Input::new(
        unsafe { peripherals::GPIO7::steal() },
        InputConfig::default().with_pull(Pull::Up),
    );
    boot.apply_wakeup_config(&wake_config)
        .expect("GPIO0 supports low-power wake");
    press
        .apply_wakeup_config(&wake_config)
        .expect("GPIO7 supports low-power wake");
    boot.listen(Event::LowLevel);
    press.listen(Event::LowLevel);
    sleep.deep_sleep();
}

/// A gauge or charger line, in pieces short enough for the communicator
/// boards' debug lines, which would cut an error's fields off.
fn gauge_log(args: core::fmt::Arguments<'_>) {
    #[cfg(feature = "debug-log")]
    {
        use core::fmt::Write as _;
        let mut line = heapless::String::<256>::new();
        let _ = line.write_fmt(args);
        let mut rest = line.as_str();
        while !rest.is_empty() {
            let mut end = rest.len().min(40);
            while !rest.is_char_boundary(end) {
                end -= 1;
            }
            debug_log(format_args!("{}", &rest[..end]));
            rest = &rest[end..];
        }
    }
    #[cfg(not(feature = "debug-log"))]
    let _ = args;
}
