//! Pager wiring and input capture. Only encoder ISR code reads A/B during use.
use super::*;
use core::cell::RefCell;
use esp_hal::gpio::Io;
use esp_hal::peripherals;
use esp_hal::ram;
use umsh_pager_peripherals::{
    gauge::{Setup, classify},
    input::{KeyEvent, Keyboard, Modifier, Quadrature},
    power::{
        Battery, BatteryWatch, Expander, GaugeReadout, LowBattery, battery_poll_fields,
        battery_poll_interval_ms,
    },
};
use umsh_ulcp::battery_diagnostics::{
    Fields as BatteryFieldsRequested, Sample as BatterySample, Value as BatteryValue,
};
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
/// A setup asked for and not yet finished.
static GAUGE_SETUP_WORKING: AtomicBool = AtomicBool::new(false);
/// The last setup asked for failed.
static GAUGE_SETUP_FAILED: AtomicBool = AtomicBool::new(false);
/// The board is turning off, or its battery is empty: no gauge setup
/// starts.
static POWERING_OFF: AtomicBool = AtomicBool::new(false);
/// Setup asked for: whether to start what the gauge has learned over.
static GAUGE_SETUP_REQUEST: Signal<CriticalSectionRawMutex, bool> = Signal::new();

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

/// Gauge setup as the Battery screen offers it: `None` while there is
/// nothing to offer.
pub struct GaugeOffer {
    /// Setup can keep what the gauge has learned.
    pub keeps_learning: bool,
    pub working: bool,
    pub failed: bool,
}

pub fn gauge_offer() -> Option<GaugeOffer> {
    let working = GAUGE_SETUP_WORKING.load(Ordering::Acquire);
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
    if GAUGE_SETUP_WORKING.swap(true, Ordering::AcqRel) {
        return;
    }
    GAUGE_SETUP_REQUEST.signal(anew);
}

/// Whether a gauge setup is still writing, which power must not cut.
pub fn gauge_setup_working() -> bool {
    GAUGE_SETUP_WORKING.load(Ordering::Acquire)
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
    if let Err(error) = battery.hold_charge_limits().await {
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

async fn check_termination(battery: &mut Battery<board::I2cHandle>) {
    // Read the actual provisioned gauge profile; never enter CFGUPDATE or
    // overwrite capacity/taper/learning parameters. For now, leave FULL_ACCESS
    // enabled so the host can provision RAM without another unlock procedure.
    let config = {
        #[cfg(feature = "ulcp-i2c")]
        let _held = board::i2c::GAUGE_PROCEDURE.hold(0x55);
        let access = async {
            battery.exit_configuration_update(&mut SampleDelay).await?;
            battery.enable_full_access(&mut SampleDelay).await
        }
        .await;
        match access {
            Ok(()) => battery.inspect_configuration(&mut SampleDelay).await,
            Err(error) => Err(error),
        }
    };
    if let Ok(config) = &config {
        let setup = classify(config);
        println!("pager gauge: set up as {setup:?}");
        store_gauge_setup(Some(setup));
    }
    match config {
        Ok(config) => {
            SEPARATE_GAUGE_TEMPERATURE.store(
                umsh_pager_peripherals::gauge::has_separate_temperature(&config),
                Ordering::Release,
            );
            let taper = config.taper_current_ma();
            match battery.limit_termination(taper).await {
                Ok(limit) => println!(
                    "pager termination: taper={taper} mA cutoff={}->{} mA",
                    limit.before_ma, limit.after_ma
                ),
                Err(error) => println!("pager termination: FAILED taper={taper} mA {error:?}"),
            }
        }
        Err(error) => println!("pager termination: FAILED gauge read {error:?}"),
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

/// Installs the stock battery's profile, as the Battery screen asked, and
/// says how the gauge is set up after.
async fn set_up_gauge_profile(battery: &mut Battery<board::I2cHandle>, anew: bool) {
    #[cfg(feature = "ulcp-i2c")]
    let _held = board::i2c::GAUGE_PROCEDURE.hold(0x55);
    let setup = match battery.install_gauge_profile(&mut SampleDelay, anew).await {
        Ok(config) => {
            println!("pager gauge: profile installed");
            GAUGE_SETUP_FAILED.store(false, Ordering::Release);
            Some(classify(&config))
        }
        Err(error) => {
            println!("pager gauge: FAILED to install profile {error:?}");
            GAUGE_SETUP_FAILED.store(true, Ordering::Release);
            // What was committed stays: read where it stopped. Unread, the
            // offer stands as it was, to be tried again.
            let access = battery.enable_full_access(&mut SampleDelay).await;
            match access {
                Ok(()) => battery.inspect_configuration(&mut SampleDelay).await.ok(),
                Err(_) => None,
            }
            .map(|config| classify(&config))
        }
    };
    if setup.is_some() {
        store_gauge_setup(setup);
    }
    GAUGE_SETUP_WORKING.store(false, Ordering::Release);
    BATTERY_UI_CHANGED.signal(());
}

#[embassy_executor::task]
pub async fn battery_task(bus: &'static board::I2cBus, initial: board_battery::Reading) {
    let mut battery = Battery::new(I2cDevice::new(bus));
    // The sole battery owner performs the slow startup inspection while
    // display, input, and transports start independently.
    exclusive(check_termination(&mut battery), &initial).await;
    BATTERY_STARTUP_DONE.signal(());
    let announce = BATTERY_ANNOUNCE.sender();
    let mut previous = None;
    let mut low = LowBattery::default();
    let mut last_periodic = None::<Instant>;
    let mut last_reading = Some(initial);
    let mut next_acquisition = Instant::now();
    let mut watched = BatteryWatch::Dark;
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
            Timer::at(next_tick),
            BATTERY_REQUEST.wait(),
            select(GROUP_REQUEST.wait(), TEMPERATURE_REQUEST.wait()),
            select(BATTERY_WATCH_CHANGED.wait(), GAUGE_SETUP_REQUEST.wait()),
        )
        .await;
        if let Either4::Fourth(Either::Second(anew)) = event {
            // Not once the board is turning off, on an empty battery or
            // otherwise: the setup would hold the power on.
            if POWERING_OFF.load(Ordering::Acquire) {
                GAUGE_SETUP_WORKING.store(false, Ordering::Release);
                continue;
            }
            let cached = last_reading.unwrap_or(initial);
            exclusive(set_up_gauge_profile(&mut battery, anew), &cached).await;
            // What it reads now may have changed: read it afresh.
            last_periodic = None;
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
            let inspected = {
                #[cfg(feature = "ulcp-i2c")]
                let _held = board::i2c::GAUGE_PROCEDURE.hold(0x55);
                battery.inspect_configuration(&mut SampleDelay).await
            };
            sample.gauge_config = inspected.map_err(|_| umsh_ulcp::Status::FAILURE);
        }
        if periodic {
            // Catch a charger reset while running, which would otherwise
            // fast-charge at 2048 mA until the next boot.
            match battery.hold_charge_limits().await {
                Ok(true) => println!("pager charger: reset detected; charge limits restored"),
                Ok(false) => {}
                Err(error) => println!("pager charger: FAILED to set charge limits {error:?}"),
            }
            crate::input_gate::power_sample(
                match sample.get(umsh_ulcp::ids::prop::BATTERY_CURRENT) {
                    Ok(Some(BatteryValue::Current(v))) => Some(v),
                    _ => None,
                },
                !matches!(
                    sample.get(umsh_ulcp::ids::prop::BATTERY_EXT_POWER_PRESENT),
                    Ok(Some(BatteryValue::Bool(false)))
                ),
                input_locks,
            );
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
    // Nor halfway through setting the gauge up, which the Battery screen
    // asked for: its configuration session would be left open.
    while gauge_setup_working() {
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
