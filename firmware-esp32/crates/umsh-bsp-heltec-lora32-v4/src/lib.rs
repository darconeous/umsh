//! Board BSP for the Heltec WiFi LoRa 32 V4 (ESP32-S3R2 + SX1262 +
//! front-end module + 128×64 OLED).
//!
//! See `docs/hardware/heltec-lora32-v4-hardware.md` for the authoritative
//! hardware reference. Pin numbers here are GPIO numbers.
//!
//! The V3's pins carry over for the radio, the display, `Vext`, the
//! battery, and the button. What does not:
//!
//! - **A front-end module sits between the SX1262 and the antenna.** With
//!   its control lines unattended the board transmits next to nothing.
//!   Which of two modules is fitted, a GC1109 (V4.2) or a KCT8103L (V4.3),
//!   is read from the board at boot; [`front_end`] owns it.
//! - An 8-pin GNSS connector with its own supply switch ([`gnss`]). No
//!   receiver is fitted, and nothing else depends on one.
//! - USB-C goes straight to the chip's own USB (GPIO19/20). There is no
//!   USB-UART bridge.
//! - 2 MB of PSRAM. **GPIO26 is its chip select** though the header carries
//!   it; it must never be claimed.
//!
//! The V4-R8 is another board under a similar name: its octal PSRAM takes
//! GPIO33–37, which moves `Vext`, the LED, the battery gate, and the GNSS
//! supply. This BSP does not fit it.
#![no_std]

pub mod battery;
pub mod display;
pub mod front_end;
pub mod gnss;
pub mod power;
pub mod radio;
pub mod vext;

/// The model with either front end, which [`radio`] adds the name of.
pub const BOARD_NAME: &str = "Heltec WiFi LoRa 32 V4";

// SX1262 radio (SPI + control). DIO2 drives one of the front end's control
// lines and DIO3 the 1.8 V TCXO supply—both are mandatory driver
// configuration, not tuning (hardware doc §5.1).
pub const LORA_SCK: u8 = 9;
pub const LORA_MOSI: u8 = 10;
pub const LORA_MISO: u8 = 11;
pub const LORA_NSS: u8 = 8;
pub const LORA_RESET: u8 = 12;
pub const LORA_BUSY: u8 = 13;
pub const LORA_DIO1: u8 = 14;

/// The front end's supply regulator, high = on. Pulled **up**, so it is on
/// whenever the pin floats.
pub const FEM_POWER: u8 = 7;
/// The front end's enable (`CSD`), high = on.
pub const FEM_ENABLE: u8 = 2;
/// The KCT8103L's `CTX`: high to transmit. Free on a V4.2.
pub const FEM_KCT8103L_CTX: u8 = 5;
/// The GC1109's `CPS`: high for its power amplifier. Free on a V4.3.
pub const FEM_GC1109_CPS: u8 = 46;

// SSD1315 128x64 I2C OLED, driven as an SSD1306 and powered from Vext. The
// main board has no pull-ups on these lines (§6); the MCU's own are on.
pub const OLED_SDA: u8 = 17;
pub const OLED_SCL: u8 = 18;
pub const OLED_RESET: u8 = 21;
pub const OLED_I2C_ADDR: u8 = 0x3C;

/// PRG button: active low, shared with the boot strap.
pub const USER_BUTTON: u8 = 0;
/// The PRG button's pin, which the shutdown path borrows to await its
/// release and arm the deep-sleep wake.
pub type UserButtonPin = esp_hal::peripherals::GPIO0<'static>;

/// White status LED, active high.
pub const STATUS_LED: u8 = 35;
/// Heartbeat pulse, in milliseconds. The white LED is far brighter than
/// the usual status LED, so a bare flick reads as alive.
pub const STATUS_LED_PULSE_MS: u64 = 3;

/// Vext enable, ACTIVE LOW (low = rail on). Powers the OLED.
pub const VEXT_ENABLE: u8 = 36;

/// Battery sense: ADC1 channel 0 on GPIO1, 390 kΩ : 100 kΩ divider
/// (×4.9), valid only while GPIO37 enables the divider.
pub const BATTERY_ADC: u8 = 1;
/// Battery-divider gate, high = divider on.
pub const BATTERY_ADC_CONTROL: u8 = 37;
pub const BATTERY_DIVIDER_RATIO_X10: u16 = 49;

// GNSS connector, the UART named by HOST direction: `GNSS_UART_RX` is the
// MCU's RX and carries NMEA. The schematic's `TX_GPS` and `RX_GPS` are from
// the module's side (§7).
pub const GNSS_UART_RX: u8 = 39;
pub const GNSS_UART_TX: u8 = 38;
/// Supply switch, ACTIVE LOW, pulled up.
pub const GNSS_POWER: u8 = 34;
pub const GNSS_WAKE: u8 = 40;
/// Pulse-per-second input. Reserved, unused today.
pub const GNSS_PPS: u8 = 41;
/// Reset, active low.
pub const GNSS_RESET: u8 = 42;
pub const GNSS_BAUD: u32 = 9600;

/// 2 MB of PSRAM inside the ESP32-S3R2 package, on the quad SPI bus.
pub const PSRAM_MODE: esp_hal::psram::PsramMode = esp_hal::psram::PsramMode::QuadSpi;

#[cfg(feature = "ulcp-i2c")]
pub mod i2c;

/// Shared controller and per-transaction device handle for display and host access.
pub type I2cBus = embassy_sync::mutex::Mutex<
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    esp_hal::i2c::master::I2c<'static, esp_hal::Async>,
>;
pub type I2cHandle = embassy_embedded_hal::shared_bus::asynch::i2c::I2cDevice<
    'static,
    embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex,
    esp_hal::i2c::master::I2c<'static, esp_hal::Async>,
>;
