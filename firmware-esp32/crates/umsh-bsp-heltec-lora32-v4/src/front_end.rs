//! The front-end module between the SX1262 and the antenna (hardware doc
//! §5.2–5.7).
//!
//! | Line | V4.2, GC1109 | V4.3, KCT8103L |
//! |---|---|---|
//! | Supply | GPIO7 | GPIO7 |
//! | `CSD`, enable | GPIO2, pulled down | GPIO2, pulled up to the supply |
//! | `CTX` | SX1262 DIO2 | **GPIO5**, high to transmit |
//! | `CPS` | **GPIO46**, high for the amplifier | SX1262 DIO2 |
//!
//! GPIO2's pull tells the two apart. No control line may be above the
//! module's supply, so the supply comes up first and goes down last.
//!
//! Both amplify in both directions, which
//! [`WithFrontEnd`](umsh_radio_loraphy::front_end::WithFrontEnd) accounts
//! for with the levels here. The receive amplifier is on whenever the
//! SX1262 can receive, unless a KCT8103L is told to bypass it. In
//! duty-cycled receive the chip sleeps without
//! telling the MCU, but holds BUSY high until it listens again, so the GPIO
//! matrix then drives `CSD` with BUSY inverted. That needs neither the CPU
//! nor a clock, and goes on through light sleep. Both modules start within
//! microseconds of `CSD`, where their supply takes [`SUPPLY_SETTLE_MS`] and
//! so stays on.

use core::sync::atomic::{AtomicBool, Ordering};

use embassy_time::Timer;
use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::peripherals::{GPIO, GPIO2, GPIO5, GPIO7, GPIO46};
use umsh_radio_loraphy::front_end::{FrontEndLevels, RxStep, TxLevel};

/// The supply regulator takes about 550 µs to start (§4.6).
const SUPPLY_SETTLE_MS: u64 = 1;
/// How long GPIO2 is given to follow its pull resistor.
const DETECT_SETTLE_MS: u64 = 1;

/// One of the five matrix signals that connect an input pin straight to an
/// output pin (ESP32-S3 TRM 5.5.1).
const PASS_THROUGH: u16 = 208;
/// The matrix's output signal for a pin driven by its own level bit.
const PIN_LEVEL: u16 = 256;

const fn at(chip_dbm: i8, antenna_decidbm: i16) -> TxLevel {
    TxLevel {
        chip_dbm,
        antenna_decidbm,
    }
}

/// Heltec's measurements at the connector (§5.5): the average of two
/// boards at 868 and 915 MHz.
///
/// The receive gain is the difference others measured between amplifier and
/// bypass (§5.7). What the bypass itself loses is not known.
pub const KCT8103L_LEVELS: FrontEndLevels = FrontEndLevels::new(
    &[
        at(-9, 43),
        at(1, 140),
        at(5, 178),
        at(8, 209),
        at(10, 229),
        at(12, 247),
        at(14, 265),
        at(16, 278),
        at(18, 286),
        at(20, 289),
        at(22, 290),
    ],
    &[RxStep::new(0), RxStep::new(23)],
);

/// Heltec's measurements (§5.5), at whichever of 868 and 915 MHz is the
/// stronger. The curve stops at 20: 22 drives the module at its absolute
/// maximum. The bottom point is not measured; it extends the slope between
/// the two above it.
///
/// The receive gain is the datasheet's.
pub const GC1109_LEVELS: FrontEndLevels = FrontEndLevels::new(
    &[
        at(-9, 32),
        at(1, 122),
        at(5, 158),
        at(8, 189),
        at(10, 213),
        at(12, 232),
        at(14, 249),
        at(16, 266),
        at(18, 279),
        at(20, 286),
    ],
    &[RxStep::new(17)],
);

/// Which module is fitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Module {
    /// V4.2.
    Gc1109,
    /// V4.3.
    Kct8103l,
}

/// The front end's pins, before which module they lead to is known.
pub struct Pins {
    pub power: GPIO7<'static>,
    pub enable: GPIO2<'static>,
    pub kct8103l_ctx: GPIO5<'static>,
    pub gc1109_cps: GPIO46<'static>,
}

/// The one amplifier line the MCU drives, by module.
enum Amplifier {
    /// `CPS`, which the module ignores in receive, so it stays high for as
    /// long as the module is on.
    Gc1109(Output<'static>),
    /// `CTX`, high to transmit. High in receive, it bypasses the receive
    /// amplifier.
    Kct8103l(Output<'static>),
}

/// The front end, powered as [`umsh_radio_loraphy::front_end`] directs.
pub struct FrontEnd {
    power: Output<'static>,
    enable: Output<'static>,
    amplifier: Amplifier,
}

/// Drive `CSD` with BUSY inverted, or with its own level.
fn enable_follows_busy(follows: bool) {
    let gpio = GPIO::regs();
    let (signal, inverted) = if follows {
        // Not synchronized to the APB clock, which light sleep stops.
        gpio.pin(usize::from(crate::LORA_BUSY))
            .modify(|_, w| unsafe { w.sync1_bypass().bits(0).sync2_bypass().bits(0) });
        gpio.func_in_sel_cfg(usize::from(PASS_THROUGH))
            .write(|w| unsafe { w.sel().set_bit().in_sel().bits(crate::LORA_BUSY) });
        (PASS_THROUGH, true)
    } else {
        (PIN_LEVEL, false)
    };
    // One write, so `CSD` never passes through a third state.
    gpio.func_out_sel_cfg(usize::from(crate::FEM_ENABLE))
        .write(|w| unsafe {
            w.out_sel()
                .bits(signal)
                .inv_sel()
                .bit(inverted)
                .oen_sel()
                .set_bit()
        });
}

impl FrontEnd {
    /// Power the module, find out which it is, and leave it off.
    ///
    /// Each pin that sleep left held is released as its driver takes it.
    /// The supply is on by then, or comes on by its own pull-up, so
    /// GPIO2's never outlives it.
    pub async fn detect(pins: Pins) -> Self {
        let mut power = Output::new(pins.power, Level::High, OutputConfig::default());
        Timer::after_millis(SUPPLY_SETTLE_MS).await;
        let mut enable = pins.enable;
        let pulled_up = {
            let sense = Input::new(
                enable.reborrow(),
                InputConfig::default().with_pull(Pull::None),
            );
            Timer::after_millis(DETECT_SETTLE_MS).await;
            sense.is_high()
        };
        let amplifier = if pulled_up {
            Amplifier::Kct8103l(low(pins.kct8103l_ctx))
        } else {
            Amplifier::Gc1109(low(pins.gc1109_cps))
        };
        let enable = low(enable);
        power.set_low();
        Self {
            power,
            enable,
            amplifier,
        }
    }

    pub fn module(&self) -> Module {
        match self.amplifier {
            Amplifier::Gc1109(_) => Module::Gc1109,
            Amplifier::Kct8103l(_) => Module::Kct8103l,
        }
    }
}

fn low(pin: impl esp_hal::gpio::OutputPin + 'static) -> Output<'static> {
    Output::new(pin, Level::Low, OutputConfig::default())
}

impl umsh_radio_loraphy::front_end::FrontEnd for FrontEnd {
    fn levels(&self) -> &FrontEndLevels {
        match self.module() {
            Module::Gc1109 => &GC1109_LEVELS,
            Module::Kct8103l => &KCT8103L_LEVELS,
        }
    }

    async fn wake(&mut self) {
        self.power.set_high();
        Timer::after_millis(SUPPLY_SETTLE_MS).await;
        self.enable.set_high();
        match &mut self.amplifier {
            Amplifier::Gc1109(cps) => cps.set_high(),
            Amplifier::Kct8103l(ctx) => ctx.set_low(),
        }
    }

    fn sleep(&mut self) {
        enable_follows_busy(false);
        let (Amplifier::Gc1109(line) | Amplifier::Kct8103l(line)) = &mut self.amplifier;
        line.set_low();
        self.enable.set_low();
        self.power.set_low();
        TRANSMITTING.store(false, Ordering::Release);
    }

    fn receive(&mut self, step: RxStep) {
        enable_follows_busy(false);
        if let Amplifier::Kct8103l(ctx) = &mut self.amplifier {
            ctx.set_level((step.gain_db == 0).into());
        }
        TRANSMITTING.store(false, Ordering::Release);
    }

    fn receive_duty_cycled(&mut self, step: RxStep) {
        self.receive(step);
        enable_follows_busy(true);
    }

    fn transmit(&mut self) {
        enable_follows_busy(false);
        TRANSMITTING.store(true, Ordering::Release);
        if let Amplifier::Kct8103l(ctx) = &mut self.amplifier {
            ctx.set_high();
        }
    }
}

/// Whether the amplifier is transmitting, and so drawing up to an ampere.
static TRANSMITTING: AtomicBool = AtomicBool::new(false);

pub(crate) fn transmitting() -> bool {
    TRANSMITTING.load(Ordering::Acquire)
}
