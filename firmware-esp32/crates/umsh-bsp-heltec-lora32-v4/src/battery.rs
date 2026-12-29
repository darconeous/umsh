//! Battery voltage sampling (GPIO1 / ADC1 channel 0 behind a
//! 390 kΩ : 100 kΩ divider gated by GPIO37, high = on; hardware doc §4.7).
//!
//! Each sample opens the gate, lets the divider settle, discards one
//! conversion, takes the median of a burst, and closes the gate again: left
//! open it draws about 3 mA on a V4.2. Conversion uses esp-hal's
//! curve-fitting calibration (`AdcCalCurve`), which returns millivolts.
//!
//! A sample waits out a transmission. The amplifier draws up to an ampere,
//! and the cell sags under it.
//!
//! With no cell fitted and USB connected, the pin reads the charger's
//! output, about 4.1 to 4.2 V: a plausible reading does not prove a cell.

use embassy_time::Timer;
use esp_hal::Blocking;
use esp_hal::analog::adc::{Adc, AdcCalCurve, AdcConfig, AdcPin, Attenuation};
use esp_hal::gpio::{Level, Output, OutputConfig};
use esp_hal::peripherals::{ADC1, GPIO1, GPIO37};

/// Samples per burst (after the discarded throwaway read).
const BURST: usize = 8;

/// Polls of a oneshot conversion before it is given up on. A conversion
/// finishes in tens of microseconds, a small fraction of this many polls;
/// one still busy after them is not going to finish, and the sample is
/// reported unavailable rather than spinning the executor forever.
const READ_POLL_LIMIT: u32 = 10_000;

/// Settle after the gate opens before the burst.
const DIVIDER_SETTLE_MS: u64 = 10;

/// How often a transmission is checked for its end, and how many times. A
/// reading is wanted within two seconds of being asked for, so a longer
/// transmission is sampled through.
const TRANSMIT_POLL_MS: u64 = 50;
const TRANSMIT_POLLS: usize = 30;
/// How long the cell takes to recover once a transmission ends.
const RECOVERY_MS: u64 = 50;

type CalScheme = AdcCalCurve<ADC1<'static>>;

/// Owned battery ADC: ADC1, the configured GPIO1 pin, and the GPIO37
/// divider gate.
pub struct BatterySampler {
    adc: Adc<'static, ADC1<'static>, Blocking>,
    pin: AdcPin<GPIO1<'static>, ADC1<'static>, CalScheme>,
    gate: Output<'static>,
}

impl BatterySampler {
    /// Claim ADC1, GPIO1, and the GPIO37 gate (left low = divider off).
    ///
    /// 2.5 dB attenuation: a full cell puts 857 mV on the pin, which 0 dB
    /// cannot reach.
    pub fn new(adc1: ADC1<'static>, gpio1: GPIO1<'static>, gpio37: GPIO37<'static>) -> Self {
        let mut config = AdcConfig::new();
        let pin = config.enable_pin_with_cal::<_, CalScheme>(gpio1, Attenuation::_2p5dB);
        Self {
            adc: Adc::new(adc1, config),
            pin,
            gate: Output::new(gpio37, Level::Low, OutputConfig::default()),
        }
    }

    /// Measure the battery terminal voltage in millivolts.
    ///
    /// Opens the divider gate, settles, discards one read, medians a
    /// burst of calibrated (millivolt) conversions, applies the ×4.9
    /// divider ratio, and closes the gate again. `None` when a
    /// conversion failed or never finished.
    pub async fn sample_mv(&mut self) -> Option<u16> {
        wait_for_quiet().await;
        self.gate.set_high();
        Timer::after_millis(DIVIDER_SETTLE_MS).await;

        let mut burst = [0u16; BURST];
        let complete = self.read_burst(&mut burst);
        self.gate.set_low();
        if !complete {
            return None;
        }

        burst.sort_unstable();
        let adc_mv = u32::from(burst[BURST / 2]);
        let battery_mv = adc_mv * u32::from(crate::BATTERY_DIVIDER_RATIO_X10) / 10;
        Some(battery_mv.min(u32::from(u16::MAX)) as u16)
    }

    fn read_raw(&mut self) -> Option<u16> {
        for _ in 0..READ_POLL_LIMIT {
            match self.adc.read_oneshot(&mut self.pin) {
                Ok(value) => return Some(value),
                Err(nb::Error::WouldBlock) => continue,
                Err(nb::Error::Other(())) => return None,
            }
        }
        None
    }

    /// One discarded conversion, then a burst into `burst`. False when
    /// any of them was unavailable.
    fn read_burst(&mut self, burst: &mut [u16; BURST]) -> bool {
        self.read_raw().is_some()
            && burst
                .iter_mut()
                .all(|slot| self.read_raw().map(|value| *slot = value).is_some())
    }
}

/// Wait for the transmission in progress, if there is one, to end.
async fn wait_for_quiet() {
    if !crate::front_end::transmitting() {
        return;
    }
    for _ in 0..TRANSMIT_POLLS {
        Timer::after_millis(TRANSMIT_POLL_MS).await;
        if !crate::front_end::transmitting() {
            break;
        }
    }
    Timer::after_millis(RECOVERY_MS).await;
}
