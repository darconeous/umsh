//! Leaving the board as deep sleep needs it (hardware doc §12).

use esp_hal::gpio::{Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::peripherals::{GPIO2, GPIO5, GPIO7, GPIO8, GPIO46};

/// Set and hold the pins whose board pulls would otherwise wake something
/// once the chip lets go of them.
///
/// - The front end's supply, whose pull-up turns it back on, and on a V4.3
///   its receive amplifier with it: 8 to 12 mA measured, against about
///   20 µA. Its control lines go first, since none may be above the supply.
///   The two amplifier lines need only their own pull-downs.
/// - The radio's chip select: a sleeping SX1262 wakes when it falls.
///
/// `Vext`, the GNSS supply, and a V4.3's battery divider have pulls that
/// turn them off. A V4.2's divider has none, and its gate floats: a pad
/// outside the RTC domain is held through deep sleep only together with
/// every other such pad.
///
/// It does not matter whether the radio ever came up. The next boot's
/// drivers release each hold as they take the pin.
///
/// # Safety
///
/// The pins belong to the radio's front end and its SPI device, which must
/// not run again: call this once the radio is asleep, since it may not
/// transmit into an unpowered module, and with nothing between this and
/// deep sleep.
pub unsafe fn hold_for_deep_sleep() {
    // SAFETY: the caller's promise that no other driver of these pins runs
    // again.
    unsafe {
        let released = InputConfig::default().with_pull(Pull::None);
        core::mem::forget(Input::new(GPIO5::steal(), released));
        core::mem::forget(Input::new(GPIO46::steal(), released));
        hold(GPIO2::steal(), Level::Low);
        hold(GPIO7::steal(), Level::Low);
        hold(GPIO8::steal(), Level::High);
    }
}

fn hold(pin: impl esp_hal::gpio::OutputPin + 'static, level: Level) {
    let mut pin = Output::new(pin, level, OutputConfig::default());
    pin.set_pad_hold(true);
    // Dropping the driver would disconnect the pin from its level.
    core::mem::forget(pin);
}
