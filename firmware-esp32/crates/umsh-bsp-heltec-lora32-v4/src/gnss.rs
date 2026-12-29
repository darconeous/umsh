//! Power for a receiver on the GNSS connector (hardware doc §7).
//!
//! | Line | GPIO | |
//! |---|---:|---|
//! | Supply switch | 34 | Low = on; pulled up |
//! | Wake | 40 | High to run |
//! | Reset | 42 | Active low |
//!
//! The connector also carries an always-on 3.3 V backup supply, so a
//! receiver that uses it keeps its almanac and time while switched off.
//!
//! The board comes with the connector empty, and nothing here can tell: a
//! missing receiver is only silence on the UART. Reset is driven while the
//! supply is on and released otherwise, and wake is low, so that neither
//! feeds an unpowered receiver.

use embassy_time::Timer;
use esp_hal::gpio::{Flex, Level, Output, OutputConfig};
use esp_hal::peripherals::{GPIO34, GPIO40, GPIO42};

pub use crate::GNSS_BAUD as BAUD;

/// Supply settle before the control lines mean anything.
const SUPPLY_SETTLE_MS: u64 = 10;
/// How long the receiver takes to start sending. Not waited on for
/// correctness: the parser picks up at the next sentence.
const STARTUP_MS: u64 = 100;

/// The GNSS connector's power control.
pub struct Gnss {
    /// Active low.
    supply: Output<'static>,
    wake: Output<'static>,
    reset: Flex<'static>,
}

impl Gnss {
    /// Take the control lines, with the supply off.
    pub fn new(supply: GPIO34<'static>, wake: GPIO40<'static>, reset: GPIO42<'static>) -> Self {
        let mut reset = Flex::new(reset);
        reset.set_high();
        Self {
            supply: Output::new(supply, Level::High, OutputConfig::default()),
            wake: Output::new(wake, Level::Low, OutputConfig::default()),
            reset,
        }
    }
}

impl umsh_gnss::pump::Power for Gnss {
    async fn power_on(&mut self) {
        self.supply.set_low();
        Timer::after_millis(SUPPLY_SETTLE_MS).await;
        self.reset.set_output_enable(true);
        self.wake.set_high();
        Timer::after_millis(STARTUP_MS).await;
    }

    async fn power_off(&mut self) {
        self.reset.set_output_enable(false);
        self.wake.set_low();
        self.supply.set_high();
    }
}
