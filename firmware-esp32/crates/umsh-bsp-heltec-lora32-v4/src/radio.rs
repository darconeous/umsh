//! SX1262 radio bring-up (SPI SCK=GPIO9 / MOSI=GPIO10 / MISO=GPIO11,
//! NSS=GPIO8, reset=GPIO12, BUSY=GPIO13, DIO1=GPIO14), behind a front-end
//! module ([`crate::front_end`]).
//!
//! Two DIO lines have fixed board roles that are mandatory configuration,
//! not tuning (hardware doc §5.1):
//!
//! - DIO2 drives one of the front end's control lines
//!   (`SetDio2AsRfSwitchCtrl`).
//! - DIO3 powers the 1.8 V TCXO.
//!
//! Transmit power and signal strength are the antenna's on this board, not
//! the chip's: its limits come from the module's measured curve.

use embassy_time::Delay;
use esp_hal::Async;
use esp_hal::gpio::{Input, Output};
use esp_hal::spi::master::Spi;
use lora_phy::LoRa;
use lora_phy::mod_params::RadioError;
use lora_phy::sx126x::{Config, Sx126x, Sx1262, TcxoCtrlVoltage};
use umsh_radio_loraphy::front_end::{FrontEndLevels, WithFrontEnd};
use umsh_radio_loraphy::{RadioProfile, rx_gain::SX126X_SETTINGS};

use crate::front_end::{FrontEnd, GC1109_LEVELS, KCT8103L_LEVELS, Module, Pins};

/// The radio's SPI device: the bus is the radio's alone, with NSS as the
/// managed CS pin.
pub type RadioSpi =
    embedded_hal_bus::spi::ExclusiveDevice<Spi<'static, Async>, Output<'static>, Delay>;

/// Interface variant: reset + DIO1 + BUSY. The esp-aware variant, so the
/// DIO1 wait is a light-sleep wake source instead of a wake-lock holder.
pub type RadioIv = umsh_bsp_esp32::iv::EspInterfaceVariant;

/// The lora-phy `RadioKind` for this board.
pub type RadioKind = WithFrontEnd<Sx126x<RadioSpi, RadioIv, Sx1262>, FrontEnd>;

/// The fully-assembled lora-phy driver.
pub type Radio = LoRa<RadioKind, Delay>;

/// The host-visible model and limits of a V4.3, and of a board whose radio
/// did not come up.
pub const PROFILE: RadioProfile = profile(
    "Heltec WiFi LoRa 32 V4 KCT8103L",
    &KCT8103L_LEVELS,
    &[0, 3, 23, 26],
    23,
);

/// The host-visible model and limits of a V4.2.
pub const PROFILE_GC1109: RadioProfile = profile(
    "Heltec WiFi LoRa 32 V4 GC1109",
    &GC1109_LEVELS,
    &[17, 20],
    17,
);

/// `rx_default_db` has the amplifier on and the chip's boost off: behind the
/// amplifier the boost costs current for a few tenths of a dB.
const fn profile(
    model: &'static str,
    levels: &FrontEndLevels,
    rx_gains: &'static [i8],
    rx_default_db: i8,
) -> RadioProfile {
    RadioProfile {
        min_tx_power_dbm: levels.min_antenna_dbm(),
        max_tx_power_dbm: levels.max_antenna_dbm(),
        rx_gains: levels.rx_gains(SX126X_SETTINGS, rx_gains, rx_default_db),
        ..RadioProfile::sx1262(model)
    }
}

/// Find the front end, and assemble the board's `RadioKind` and profile
/// from the SPI device and control pins. Follow with `LoRa::new(kind,
/// false, Delay)`—private sync word—and the parameter builders in
/// `umsh-radio-loraphy`.
pub async fn new_radio_kind(
    spi: RadioSpi,
    mut reset: Output<'static>,
    dio1: Input<'static>,
    busy: Input<'static>,
    front_end: Pins,
) -> Result<(RadioKind, RadioProfile), RadioError> {
    // Detection ends by cutting the module's supply, and a restart of the
    // MCU alone leaves the chip doing what it was, transmitting included.
    reset.set_low();
    let front_end = FrontEnd::detect(front_end).await;
    reset.set_high();
    let profile = match front_end.module() {
        Module::Gc1109 => PROFILE_GC1109,
        Module::Kct8103l => PROFILE,
    };
    let iv = umsh_bsp_esp32::iv::EspInterfaceVariant::sx126x(reset, dio1, busy);
    let chip = Sx126x::new(
        spi,
        iv,
        Config {
            chip: Sx1262,
            tcxo_ctrl: Some(TcxoCtrlVoltage::Ctrl1V8),
            use_dcdc: true,
            rx_boost: true,
        },
    );
    Ok((WithFrontEnd::new(chip, front_end), profile))
}
