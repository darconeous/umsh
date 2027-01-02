//! ULCP firmware for the ESP32 tracker boards (Heltec LoRa 32 V2/V3/V4,
//! LILYGO T-Beam Supreme and T-LoRa Pager, Seeed XIAO ESP32S3 +
//! Wio-SX1262), selected by `board-*` features.
//!
//! The protocol brain is the shared board-agnostic driver
//! (`umsh_ulcp_runtime::driver`)—the same session loop the T-Echo
//! and T-1000E images run—behind each board's couplings:
//!
//! - **Wired transport**: HDLC-framed CRP on the board's serial port—
//!   UART0 behind a CP2102 bridge on the Heltec V2 and V3, the native
//!   USB-Serial-JTAG peripheral where `wired-usb-serial-jtag` is on.
//!   Attachment is lazy: the first valid HDLC frame attaches. Native
//!   USB detaches when the host goes (VBUS drops, or start-of-frame
//!   packets stop); UART bridges cannot detect host disconnection. A board nobody serials into stays detached
//!   and autonomous.
//! - **BLE transport**: the `UlcpService` GATT shape over the
//!   esp-radio controller, with the same pairing/bonding lattice the
//!   Phase 4 spike hardware-proved (PIN on the OLED, lockout policy,
//!   durable bonds through `umsh_journal_store`). All of it is `ble.rs`.
//! - **Radio**: the board's LoRa modem behind `device_runner` +
//!   `radio_mux`; the session (client A) and the on-board device node
//!   (client B) share the physical radio and one duty ledger.
//! - **Persistence**: snapshot / identity / counter journals in the
//!   `umsh` partition tail (see `journals.rs`).
//!
//! On a `pmic-axp2101` board there is also **power**: everything
//! interesting sits behind an AXP2101 rail, battery telemetry is the
//! PMIC's own (with a real charge state), and power-off is a PMIC
//! operation rather than deep sleep—the POWER key brings the board
//! back with no firmware involved. `gnss` adds the shared `umsh_gnss`
//! pump on UART1, and `rtc-pcf8563` a hardware wall clock read at boot
//! and written back when a trusted source steps the time.
//!
//! ## Boot order is constrained
//!
//! On a `pmic-axp2101` board the PMU comes up before everything: until
//! its rails are configured, the radio, panel, and receiver are dark,
//! and probing them reports parts missing that are merely unpowered.
//! A radio brought up just for the purpose supplies hardware entropy
//! when the seed journal needs bootstrapping. Operational radios can
//! sleep or be disabled; the node uses CSPRNGs seeded from the persisted
//! pool, which `entropy.rs` keeps fed for as long as the board stays up.
//! Journals mount before the ULCP session starts so a stored snapshot
//! is restored (and the PHY re-applied) before the first host command.
//!
//! ## The console shares the wire, so it goes quiet
//!
//! `esp-println` shares the wired transport's port (UART0, or the
//! USB-Serial-JTAG peripheral). Boot diagnostics interleave cleanly
//! before the port is claimed; after that, nothing may `println!`. The
//! `debug-log` feature multiplexes diagnostic lines onto the wired
//! output stream as marked text, which HDLC-Lite hosts skip,
//! mirroring the nRF image's ble-debug.

#![no_std]
#![no_main]
#![cfg_attr(
    any(feature = "communicator", all(feature = "wifi", feature = "debug-log")),
    feature(asm_experimental_arch)
)]

extern crate alloc;

use core::fmt::Write as _;
#[cfg(feature = "battery-telemetry")]
use core::sync::atomic::AtomicU8;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};

// Every fixed I²C device here is a panel or hangs off a PMU bus.
#[cfg(any(feature = "display", feature = "pmic-axp2101"))]
use embassy_embedded_hal::shared_bus::asynch::i2c::I2cDevice;

#[cfg(feature = "board-tbeam-supreme")]
mod bme280;
use embassy_executor::Spawner;
use embassy_futures::select::{Either, Either3, select, select3};
#[cfg(feature = "display")]
use embassy_futures::select::{Either4, select4};
use embassy_sync::blocking_mutex::raw::{CriticalSectionRawMutex, NoopRawMutex};
#[cfg(any(feature = "display", feature = "debug-log"))]
use embassy_sync::channel::Channel;
use embassy_sync::mutex::Mutex;
use embassy_sync::once_lock::OnceLock;
use embassy_sync::signal::Signal;
#[cfg(feature = "battery-telemetry")]
use embassy_sync::watch::Watch;
use embassy_time::{Delay, Duration, Instant, Timer, with_timeout};
// Where the radio shares its SPI bus with a color panel, each device on it
// is a shared-bus handle instead.
#[cfg(not(feature = "display-dcs"))]
use embedded_hal_bus::spi::ExclusiveDevice;
use esp_hal::Async;
use esp_hal::clock::CpuClock;
use esp_hal::gpio::{Event, Input, InputConfig, Level, Output, OutputConfig, Pull};
use esp_hal::i2c::master::{Config as I2cConfig, I2c};
use esp_hal::rtc_cntl::{Rtc, RwdtStage, SocResetReason};
use esp_hal::spi::Mode;
use esp_hal::spi::master::{Config as SpiConfig, Spi};
use esp_hal::time::Rate;
use esp_hal::timer::timg::TimerGroup;
#[cfg(any(
    not(feature = "wired-usb-serial-jtag"),
    feature = "gnss",
    feature = "ulcp-uart"
))]
use esp_hal::uart::{Config as UartConfig, Uart};
#[cfg(feature = "wired-usb-serial-jtag")]
use esp_hal::usb::usb_serial_jtag::{UsbSerialJtag, UsbSerialJtagRx, UsbSerialJtagTx};
use esp_println::println;
use lora_phy::LoRa;
use static_cell::StaticCell;

use umsh_bsp_esp32::flash_store;
// The board BSP, under one name whatever the board. Every board-specific
// pin, peripheral, and radio type reaches this file through `board`.
#[cfg(feature = "board-heltec-v2")]
use umsh_bsp_heltec_lora32_v2 as board;
#[cfg(feature = "board-heltec-v3")]
use umsh_bsp_heltec_lora32_v3 as board;
#[cfg(feature = "board-heltec-v4")]
use umsh_bsp_heltec_lora32_v4 as board;
#[cfg(feature = "board-tbeam-supreme")]
use umsh_bsp_tbeam_supreme as board;
#[cfg(feature = "board-tdeck")]
use umsh_bsp_tdeck as board;
#[cfg(feature = "board-tlora-pager")]
use umsh_bsp_tlora_pager as board;
#[cfg(feature = "board-xiao-esp32s3")]
use umsh_bsp_xiao_esp32s3 as board;

#[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
use board::battery as board_battery;
#[cfg(feature = "battery-adc")]
use board::battery::BatterySampler;
#[cfg(any(feature = "display-sh1106", feature = "display-ssd1306"))]
use board::display;
// `DisplayConfigAsync` is the ssd1306 trait carrying `init()`.
#[cfg(feature = "display-ssd1306")]
use board::display::DisplayConfigAsync as _;
#[cfg(feature = "pmic-axp2101")]
use board::gnss::{PmuI2cDevice, SharedPmic};
#[cfg(feature = "pmic-axp2101")]
use board::power as board_power;
use board::radio as board_radio;
// Boards whose `Vext` also gates the battery divider share one rail
// between the display task and the sampler, so their handle is `Copy`
// rather than an owned pin; the API surface is otherwise identical.
// PMIC boards have no `Vext` at all—the panel's rail belongs to the
// AXP2101 and drops in the shutdown path instead.
#[cfg(feature = "board-tlora-pager")]
use board::I2cHandle as PmuI2cDevice;
#[cfg(all(feature = "vext", not(feature = "vext-gates-battery")))]
use board::vext::Vext;
#[cfg(feature = "vext-gates-battery")]
use board::vext::VextHandle as Vext;
#[cfg(not(feature = "psram"))]
use umsh_crypto::CryptoEngine;
use umsh_crypto::software::{SoftwareAes, SoftwareSha256};
use umsh_journal_store::proto::StoredIdentity;
#[cfg(feature = "board-tlora-pager")]
use umsh_pager_peripherals::rtc::Pcf85063 as RtcChip;
#[cfg(feature = "pmic-axp2101")]
use umsh_pmic_axp2101::{Axp2101, ChargeDirection, ChargeState, IrqMask};
use umsh_radio_loraphy::{DeviceControl, MAX_PAYLOAD};
#[cfg(feature = "rtc-pcf8563")]
use umsh_rtc_pcf8563::Pcf8563 as RtcChip;
use umsh_ulcp::stats::StatsLedger;
use umsh_ulcp::{Status, hdlc};
#[cfg(feature = "gnss")]
use umsh_ulcp_device::GnssConfig;
#[cfg(feature = "wall-clock")]
use umsh_ulcp_device::TimeConfig;
use umsh_ulcp_device::{
    BatteryFields, IdentityForm, MAX_DEVICE_NAME_LEN, RadioSettings, SessionConfig, UartLinks,
};
use umsh_ulcp_runtime::driver::{
    self, DeviceEnv, DeviceRuntime, InEvent, InputChannel, TransportChannels,
};
#[cfg(any(not(feature = "wired-usb-serial-jtag"), feature = "ulcp-uart"))]
use umsh_ulcp_runtime::uart_link;
use umsh_ulcp_runtime::{radio_mux, transport_policy};
#[cfg(not(feature = "input-gate"))]
use umsh_ux_display_tracker::gate::{Disposition, Gate, GateReason};
use umsh_ux_display_tracker::menu::UiNotice;
#[cfg(feature = "display")]
use umsh_ux_display_tracker::{menu::UiInput, screen};
#[cfg(feature = "battery-telemetry")]
use umsh_ux_tracker::battery::ChargeClass;
#[cfg(any(
    all(feature = "battery-adc", not(feature = "battery-adc-rail")),
    feature = "pmic-axp2101"
))]
use umsh_ux_tracker::battery::soc_from_ocv;
#[cfg(feature = "battery-adc-rail")]
use umsh_ux_tracker::battery::{
    BatteryThresholds, LevelEstimator, LevelSample, classify, load_recent,
};
#[cfg(not(feature = "input-gate"))]
use umsh_ux_tracker::button::{ButtonEdge, ButtonEvent, ButtonFsm};

use transport_policy::Transport;
#[cfg(feature = "wired-usb-serial-jtag")]
use transport_policy::generation_checked;

#[cfg(any(feature = "board-tlora-pager", feature = "board-tdeck"))]
mod audio_stream;

// One facade, two bodies: the transport, or its absence.
#[cfg_attr(not(feature = "ble"), path = "ble_stub.rs")]
mod ble;
#[cfg(feature = "bridge-client")]
mod bridge;
mod device_node;
mod entropy;
#[cfg(feature = "psram")]
mod external;
mod heap;
#[cfg(feature = "input-gate")]
mod input_gate;
#[cfg(feature = "wifi")]
mod ip;
mod journals;
#[cfg(feature = "lan-bearer")]
mod lan;
#[cfg(feature = "board-tlora-pager")]
mod pager;
#[cfg(feature = "board-tlora-pager")]
use pager::input as board_input;
#[cfg(feature = "board-tdeck")]
mod tdeck;
#[cfg(feature = "board-tdeck")]
use tdeck::input as board_input;
#[cfg(feature = "status-led")]
mod status_led;
#[cfg(feature = "chip-esp32s3")]
mod temperature;
// The same split for the panel: the menu and its renderer, or a board
// with nothing to draw on.
#[cfg(feature = "communicator")]
mod communicator;
#[cfg(feature = "map-tiles")]
mod map_tiles;
#[cfg(all(
    feature = "communicator",
    not(all(feature = "display-dcs", feature = "input-gate"))
))]
compile_error!("The communicator needs a color panel (`display-dcs`) and the input gate");
#[cfg(all(feature = "communicator", not(feature = "psram")))]
compile_error!("The communicator keeps its chats in PSRAM");
#[cfg(all(feature = "debug-log", any(feature = "wifi", feature = "communicator")))]
mod memory_probe;
#[cfg_attr(not(feature = "display"), path = "ui_headless.rs")]
// The communicator replaces the menus but keeps the boot splash.
#[cfg_attr(feature = "communicator", allow(dead_code))]
mod ui;
#[cfg(feature = "wifi")]
mod wifi;
/// This hardware's model id (`boards.json`): what pairing advertisements
/// and a communicator's contact exchange show of it.
#[cfg(feature = "board-heltec-v2")]
#[cfg_attr(not(any(feature = "ble", feature = "communicator")), allow(dead_code))]
const MODEL_ID: u16 = umsh_ulcp_runtime::ble_privacy::model::HELTEC_LORA32_V2;
#[cfg(feature = "board-heltec-v3")]
#[cfg_attr(not(any(feature = "ble", feature = "communicator")), allow(dead_code))]
const MODEL_ID: u16 = umsh_ulcp_runtime::ble_privacy::model::HELTEC_LORA32_V3;
#[cfg(feature = "board-heltec-v4")]
#[cfg_attr(not(any(feature = "ble", feature = "communicator")), allow(dead_code))]
const MODEL_ID: u16 = umsh_ulcp_runtime::ble_privacy::model::HELTEC_LORA32_V4;
#[cfg(feature = "board-tbeam-supreme")]
#[cfg_attr(not(any(feature = "ble", feature = "communicator")), allow(dead_code))]
const MODEL_ID: u16 = umsh_ulcp_runtime::ble_privacy::model::LILYGO_T_BEAM_SUPREME;
#[cfg(feature = "board-tlora-pager")]
#[cfg_attr(not(any(feature = "ble", feature = "communicator")), allow(dead_code))]
const MODEL_ID: u16 = umsh_ulcp_runtime::ble_privacy::model::LILYGO_T_LORA_PAGER;
#[cfg(feature = "board-xiao-esp32s3")]
#[cfg_attr(not(any(feature = "ble", feature = "communicator")), allow(dead_code))]
const MODEL_ID: u16 = umsh_ulcp_runtime::ble_privacy::model::SEEED_XIAO_ESP32S3_KIT;
#[cfg(feature = "board-tdeck")]
#[cfg_attr(not(any(feature = "ble", feature = "communicator")), allow(dead_code))]
const MODEL_ID: u16 = umsh_ulcp_runtime::ble_privacy::model::LILYGO_T_DECK;

#[cfg(all(feature = "wifi", not(feature = "chip-esp32s3")))]
compile_error!("WiFi requires an ESP32-S3 target");
#[cfg(all(feature = "wifi", feature = "ble", not(feature = "coex")))]
compile_error!("WiFi alongside Bluetooth needs the `coex` feature: build with `wifi,coex`");
// The chip's TRNG is true-random only while RF is live, so an image with
// no radio driver could never bootstrap its entropy pool.
#[cfg(not(any(feature = "wifi", feature = "ble")))]
compile_error!("enable `ble` or `wifi`: with neither radio there is no trusted entropy source");
// The USB-Serial-JTAG driver forbids light sleep for as long as it exists,
// so it exists only while a host may be on the wire, and exactly one
// source says when that is.
#[cfg(all(
    feature = "wired-usb-serial-jtag",
    not(any(
        feature = "pmic-axp2101",
        feature = "board-tlora-pager",
        feature = "usb-presence-sof"
    ))
))]
compile_error!(
    "`wired-usb-serial-jtag` needs a host-presence source: VBUS sense or `usb-presence-sof`"
);
#[cfg(all(
    feature = "usb-presence-sof",
    any(feature = "pmic-axp2101", feature = "board-tlora-pager")
))]
compile_error!("`usb-presence-sof` is for boards that cannot sense VBUS");
#[cfg(all(feature = "ulcp-uart", not(feature = "board-xiao-esp32s3")))]
compile_error!("`ulcp-uart` is wired for the XIAO ESP32S3 kit's D6 and D7 alone");
// One device's own interface: a built-in one or a wired application.
#[cfg(all(feature = "ulcp-uart", feature = "communicator"))]
compile_error!("`ulcp-uart` and `communicator` both need the device's own interface");
#[cfg(not(any(
    feature = "power-off-deep-sleep",
    feature = "pmic-axp2101",
    feature = "board-tlora-pager",
    feature = "board-tdeck"
)))]
compile_error!("no power-off path: enable `power-off-deep-sleep` or `pmic-axp2101`");
#[cfg(all(
    feature = "power-off-deep-sleep",
    any(
        feature = "pmic-axp2101",
        feature = "board-tlora-pager",
        feature = "board-tdeck"
    )
))]
compile_error!("one power-off path per board: deep sleep or the PMIC, not both");

#[cfg(feature = "wifi")]
type SnapshotStore = umsh_ulcp_runtime::wifi_journal::WifiStore<
    embassy_sync::blocking_mutex::raw::NoopRawMutex,
    journals::JournalFlash,
>;
#[cfg(feature = "wifi")]
type BootSnapshot = umsh_ulcp_runtime::wifi_journal::BootPayload;
#[cfg(not(feature = "wifi"))]
type SnapshotStore = journals::ProtoStore;
#[cfg(not(feature = "wifi"))]
type BootSnapshot = journals::BootPayload;

/// The session sizes its snapshots and the journal sizes its records
/// independently. This is where the two meet, so it is where a snapshot
/// growing past what a record can carry is caught.
const _: () = assert!(
    umsh_ulcp_device::SNAPSHOT_MAX <= SnapshotStore::MAX_PAYLOAD,
    "SNAPSHOT_MAX outgrew what a journal record can carry"
);

use journals::ProtoStore;

/// The limits record as the journal held it at boot.
#[cfg(feature = "communicator")]
type LimitsRecord = heapless::Vec<u8, { umsh_ulcp_device::LIMITS_RECORD_MAX }>;

esp_bootloader_esp_idf::esp_app_desc!();

// ─── Configuration ───────────────────────────────────────────────────────

/// RWDT timeout. The RWDT counts only time awake: esp-hal sets
/// `WDT_PAUSE_IN_SLP`, so it stops in light sleep. A board that never
/// sleeps (on USB, or holding a wake lock) still has to be fed inside it,
/// and each feed is a timer wake that ends a light sleep, so the PMIC
/// board runs a longer leash to wake less: 20 s feeds under a 30 s
/// timeout there, against the status LED's 4 s heartbeat under the
/// original 8 s.
#[cfg(not(feature = "pmic-axp2101"))]
const WDT_TIMEOUT: esp_hal::time::Duration = esp_hal::time::Duration::from_secs(8);
#[cfg(feature = "pmic-axp2101")]
const WDT_TIMEOUT: esp_hal::time::Duration = esp_hal::time::Duration::from_secs(30);
/// PMIC-board heartbeat cadence; see [`WDT_TIMEOUT`].
#[cfg(feature = "pmic-axp2101")]
const HEARTBEAT_FEED_SECS: u64 = 20;

#[cfg(feature = "board-heltec-v2")]
const DEFAULT_DEVICE_NAME: &str = "UMSH Heltec V2";
#[cfg(feature = "board-heltec-v3")]
const DEFAULT_DEVICE_NAME: &str = "UMSH Heltec V3";
#[cfg(feature = "board-heltec-v4")]
const DEFAULT_DEVICE_NAME: &str = "UMSH Heltec V4";
#[cfg(feature = "board-tbeam-supreme")]
const DEFAULT_DEVICE_NAME: &str = "UMSH T-Beam";
#[cfg(feature = "board-tlora-pager")]
const DEFAULT_DEVICE_NAME: &str = "UMSH Pager";
#[cfg(feature = "board-xiao-esp32s3")]
const DEFAULT_DEVICE_NAME: &str = "UMSH XIAO S3";
#[cfg(feature = "board-tdeck")]
const DEFAULT_DEVICE_NAME: &str = "UMSH T-Deck";

/// `PROP_DEV_VERSION`: the stack name and the release version from the
/// build script, in the `STACK-NAME/STACK-VERSION` form the spec
/// recommends. Which board it runs on is `PROP_DEV_MODEL`'s job.
const DEV_VERSION: &str = concat!("umsh/", env!("GIT_DESCRIBE"));

/// The radio the board's bring-up found: `PROP_DEV_MODEL`, which one of
/// the release manifest's `models` strings names, and the PA and tuning
/// limits. Set once, before the device task—the only reader—is spawned.
static RADIO_PROFILE: OnceLock<umsh_radio_loraphy::RadioProfile> = OnceLock::new();

/// What `PROP_DEV_MODEL` and the TX power and tuning limits report on a
/// board whose radio did not come up: the board's own profile where it
/// has only one. The Pager probes for one of two, and with neither found
/// reports its SX1262 model; both run this one image.
#[cfg(not(feature = "board-tlora-pager"))]
const ABSENT_RADIO_PROFILE: umsh_radio_loraphy::RadioProfile = board_radio::PROFILE;
#[cfg(feature = "board-tlora-pager")]
const ABSENT_RADIO_PROFILE: umsh_radio_loraphy::RadioProfile = umsh_radio_loraphy::RadioProfile {
    // Both radios' settings, so that a gain chosen for either comes back
    // from the saved state as it was, and is not saved again as another.
    rx_gains: umsh_ulcp::rx_gain::RxGains::new(&[0, 2, 3], 3),
    ..umsh_radio_loraphy::RadioProfile::sx1262(board::MODEL_SX1262)
};

fn radio_profile() -> &'static umsh_radio_loraphy::RadioProfile {
    RADIO_PROFILE
        .try_get()
        .expect("radio profile read before radio bring-up")
}

/// The board default name plus a stable per-die suffix—the low 16
/// bits of the factory eFuse MAC, the same die-unique value the BLE
/// identity address is built from—so factory-fresh radios are
/// tellable apart in scan lists and on multi-board benches.
fn default_device_name() -> &'static str {
    static NAME: OnceLock<heapless09::String<24>> = OnceLock::new();
    NAME.get_or_init(|| {
        let mac = base_mac_bytes();
        let suffix = u16::from_be_bytes([mac[4], mac[5]]);
        let mut name = heapless09::String::new();
        let _ = write!(name, "{DEFAULT_DEVICE_NAME} {suffix:04X}");
        name
    })
    .as_str()
}

/// The factory eFuse base MAC, as its six raw bytes.
fn base_mac_bytes() -> [u8; 6] {
    esp_hal::efuse::base_mac_address()
        .as_bytes()
        .try_into()
        .expect("EUI-48 base MAC")
}

const TX_PREAMBLE_SYMBOLS: u16 = 32;

fn session_config(boot: BootRecord) -> SessionConfig {
    let radio = radio_profile();
    SessionConfig {
        dev_version: DEV_VERSION,
        dev_model: Some(radio.model),
        reset_detail: Some(boot.detail),
        // Every image installs the capturing panic handler, so an empty
        // message is a real "nothing recorded".
        panic_message: Some(boot.panic),
        default_device_name: default_device_name(),
        mtu: MAX_PAYLOAD as u16,
        tx_preamble_symbols: TX_PREAMBLE_SYMBOLS,
        // Fixed at build time: LoRa::new(.., false, ..) below sets the
        // private-network word 0x12. `PROP_PHY_LORA_SW` is defined as
        // the 16-bit SX126x-style word whatever the silicon, so both
        // radio families report the same 0x1424 here.
        sync_word: umsh_ulcp::profiles::DEFAULT.sync_word,
        min_tx_power_dbm: radio.min_tx_power_dbm,
        max_tx_power_dbm: radio.max_tx_power_dbm,
        rx_gains: radio.rx_gains,
        freq_khz_min: radio.freq_khz_min,
        freq_khz_max: radio.freq_khz_max,
        // Post-reset defaults: the vetted default profile, with the PHY
        // disabled until the host enables it.
        defaults: RadioSettings {
            enabled: false,
            freq_khz: umsh_ulcp::profiles::DEFAULT.freq_khz,
            bw_hz: umsh_ulcp::profiles::DEFAULT.bw_hz,
            sf: umsh_ulcp::profiles::DEFAULT.sf,
            cr_denom: umsh_ulcp::profiles::DEFAULT.cr_denom,
            tx_power_dbm: umsh_ulcp::profiles::DEFAULT_TX_POWER_DBM
                .clamp(radio.min_tx_power_dbm, radio.max_tx_power_dbm),
            duty_cycled_rx: radio.duty_cycle.is_some(),
            rx_gain_db: None,
        },
        default_duty_limit: umsh_ulcp::profiles::DEFAULT.duty_limit,
        duty: &DUTY_LEDGER,
        battery_diagnostics: if cfg!(feature = "board-tlora-pager") {
            umsh_ulcp::battery_diagnostics::Fields::DIAGNOSTICS
                .union(umsh_ulcp::battery_diagnostics::Fields::GAUGE_CONFIG)
                .union(umsh_ulcp::battery_diagnostics::Fields::GAUGE_TELEMETRY)
        } else {
            Default::default()
        },
        // Battery-powered board with an ADC divider but no
        // charger-status signal (the charge LED is charger-driven), so
        // voltage and the OCV level estimate are reported and charge
        // state is not advertised.
        #[cfg(all(feature = "battery-adc", not(feature = "battery-adc-rail")))]
        battery: Some(BatteryFields {
            voltage: true,
            level: true,
            charge_state: false,
        }),
        // A divider on the supply rail: external power reads above any
        // cell, which is all that says it is charging, and hides the cell.
        #[cfg(feature = "battery-adc-rail")]
        battery: Some(BatteryFields {
            voltage: true,
            level: true,
            charge_state: true,
        }),
        // The AXP2101 measures its own battery terminal, runs a fuel
        // gauge, and knows which way current is flowing—the first
        // ESP32 board that can advertise all three fields.
        #[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
        battery: Some(BatteryFields {
            voltage: true,
            level: true,
            charge_state: true,
        }),
        // A cell can be fitted and charged, but nothing on the board lets
        // the MCU read it, so the battery is reported as present with
        // nothing measured.
        #[cfg(not(feature = "battery-telemetry"))]
        battery: Some(BatteryFields::NONE),
        // The locate alert sounds on the Pager and blinks the status LED
        // elsewhere; a board with neither cannot be found by it.
        #[cfg(any(feature = "board-tlora-pager", feature = "status-led"))]
        alert: Some(umsh_ulcp_device::AlertConfig::DEFAULT),
        #[cfg(not(any(feature = "board-tlora-pager", feature = "status-led")))]
        alert: None,
        // No clock. A permanently-wired bench board reads the time from
        // the host it is wired to.
        #[cfg(not(feature = "wall-clock"))]
        time: None,
        // A wall clock a host, a receiver, or the user can set; a hardware
        // RTC, where there is one, holds it across power-off.
        #[cfg(feature = "wall-clock")]
        time: Some(TimeConfig),
        #[cfg(not(feature = "gnss"))]
        gnss: None,
        // The receiver stays off until asked—a battery board, not a
        // fixed outdoor node.
        #[cfg(feature = "gnss")]
        gnss: Some(GnssConfig::DEFAULT),
        // No ambient light sensor.
        display_motion_wake: cfg!(all(
            feature = "board-tlora-pager",
            not(feature = "motion-qualification")
        )),
        // No image here cues a message it holds for an absent host, so
        // none may hold one: the Pager and T-Deck have speakers but play
        // no queue cue.
        host_custody: false,
        illuminance: false,
        temperatures: cfg!(feature = "chip-esp32s3"),
        // The ESP32-S3 radio is always up on this board, but the
        // peripheral can be made unfindable: see `advertising_permitted`.
        // An image built without the transport claims none of it.
        ble: cfg!(feature = "ble"),
        // The bond journal and the pairing window are the same as the
        // nRF boards'; both commands reach the machinery the front-panel
        // menu already drives.
        ble_pairing: cfg!(feature = "ble"),
        #[cfg(feature = "ble")]
        ble_address: Some(umsh_ulcp::ble::BleAddress::random_static_from_le(
            ble::identity_octets(),
        )),
        #[cfg(not(feature = "ble"))]
        ble_address: None,
        ble_pin: cfg!(feature = "ble"),
        uart_links: UartLinks {
            wired_host: cfg!(not(feature = "wired-usb-serial-jtag")),
            device: cfg!(feature = "ulcp-uart"),
        },
        // The SoC restarts on command; see the `reboot` hook below.
        reboot: true,
        dev_identity: true,
        messaging: cfg!(feature = "communicator"),
        // A real MAC runs behind this session.
        mac_node: true,
        #[cfg(feature = "meshcore-forwarder")]
        meshcore_forwarder: true,
        #[cfg(not(feature = "meshcore-forwarder"))]
        meshcore_forwarder: Default::default(),
        // The device node above is what the bearer forwards through.
        #[cfg(feature = "lan-bearer")]
        lan_bearer: umsh_ulcp_device::LanBearerRole::Forwarding,
        #[cfg(not(feature = "lan-bearer"))]
        lan_bearer: Default::default(),
        // These chips have the radio, but nothing here drives it yet:
        // the capability is a promise about the property surface, and
        // claiming it before there is a station to serve it would be a
        // device answering for hardware it is not using.
        #[cfg(feature = "wifi")]
        wifi: Some(wifi::CONFIG),
        #[cfg(feature = "wifi")]
        ip: Some(umsh_ulcp_device::net::IpConfig {
            manual_dns: false,
            ..umsh_ulcp_device::net::IpConfig::V4_ONLY
        }),
        #[cfg(not(feature = "wifi"))]
        wifi: Default::default(),
        #[cfg(not(feature = "wifi"))]
        ip: Default::default(),
        bridge_client: cfg!(feature = "bridge-client"),
        stats: Some(&STATS),
        #[cfg(feature = "ulcp-i2c")]
        i2c_buses: board::i2c::BUSES,
        #[cfg(not(feature = "ulcp-i2c"))]
        i2c_buses: &[],
        i2c_devices: &[],
        #[cfg(feature = "node-msg")]
        node_msg: Some(umsh_ulcp_runtime::node_msg::CONFIG),
        #[cfg(not(feature = "node-msg"))]
        node_msg: None,
    }
}

/// The one duty ledger shared by every radio client: the session prices
/// and records its own transmissions here, and the device node's radio
/// path admits each transmit against the same combined budget
/// (`duty_gate`), so `PROP_PHY_DUTY_LIMIT` bounds session + node
/// airtime together and `PROP_PHY_DUTY_NOW` reports the combined figure.
pub(crate) static DUTY_LEDGER: umsh_ulcp_device::DutyLedger = umsh_ulcp_device::DutyLedger::new();

// ─── Concrete types ──────────────────────────────────────────────────────

/// The ULCP session instantiated with this firmware's crypto providers
/// (software AES/SHA; Ed25519 comes in only through the device-identity
/// provisioning path). The TX queue capacity matches the nRF images:
/// the physical radio remains single-flight, but the protocol session
/// can retain several host frames so a LoRa completion round trip is
/// not imposed between fragments.
#[cfg(feature = "chip-esp32s3")]
const ULCP_TX_QUEUE_CAPACITY: usize = 8;
/// Halved on the classic ESP32: each staged frame is RAM the 128 KiB
/// `dram_seg` cannot spare, and the CP2102 link this depth was sized for
/// still gets four frames of pipelining.
#[cfg(feature = "chip-esp32")]
const ULCP_TX_QUEUE_CAPACITY: usize = 4;
type Session = umsh_ulcp_device::Session<SoftwareAes, SoftwareSha256, ULCP_TX_QUEUE_CAPACITY>;

/// The CSPRNG behind everything seeded from the entropy pool at boot:
/// ChaCha12, rekeyed whenever `entropy.rs` has a fresh harvest for it.
type IdentityRng = umsh_ulcp_runtime::reseed::ReseedingRng;

// ─── Static shared state ─────────────────────────────────────────────────

/// Channels shared between the radio runner and the radio mux, which
/// is the runner's only client.
type RadioCh = umsh_radio_loraphy::Channels<CriticalSectionRawMutex, 4, 2>;
static RADIO_CH: RadioCh = RadioCh::new();

/// The session's virtual radio endpoint (mux client A). The device
/// node's endpoint (client B) lives in `device_node::NODE_CH`, and the
/// MeshCore forwarder's (client C) in `meshcore::MESHCORE_CH`.
static SESSION_CH: RadioCh = RadioCh::new();
#[cfg(not(feature = "meshcore-forwarder"))]
static MUX_CLIENTS: [&RadioCh; 2] = [&SESSION_CH, &device_node::NODE_CH];
#[cfg(feature = "meshcore-forwarder")]
static MUX_CLIENTS: [&RadioCh; 3] = [
    &SESSION_CH,
    &device_node::NODE_CH,
    &umsh_ulcp_runtime::meshcore::MESHCORE_CH,
];

/// Runtime radio settings pushed by the session to the runner.
static DEVICE_CTL: DeviceControl<CriticalSectionRawMutex> = DeviceControl::new();

/// How the shutdown sequence has the session write what the saved
/// snapshot is owed for changes made at the device.
static SNAPSHOT_CTL: driver::SnapshotControl<CriticalSectionRawMutex> =
    driver::SnapshotControl::new();

/// Writes what the saved snapshot is owed, so that a switch flipped just
/// before the board turns off is still flipped when it comes back. Bounded,
/// so that a wedged session cannot keep a board on that was asked to turn
/// off.
async fn settle_saved_state() {
    let _ = with_timeout(Duration::from_secs(2), SNAPSHOT_CTL.settle()).await;
}

/// The one traffic ledger for the whole device.
///
/// The mux is where every real transmit and every off-air reception passes
/// exactly once, so that is where the air counters are kept—counting at
/// the MAC would miss everything the session sends, which on a
/// phone-attached tracker is most of it. The runner adds the CRC failures
/// it alone can see, and the node's pump mirrors the four figures only the
/// MAC knows.
pub(crate) static STATS: StatsLedger = StatsLedger::new();

/// Framing-free receive path and connection edges into the shared
/// ULCP driver (`InEvent`/`FrameBuf` and the queue types live there).
static INPUT_CH: InputChannel<CriticalSectionRawMutex> = InputChannel::new();
#[cfg(feature = "ble")]
type FrameBuf = driver::FrameBuf;
const FRAME_IN_MAX: usize = driver::FRAME_IN_MAX;

/// Outbound frame queues: `wired` drained by the wired link (UART0), `ble`
/// by the GATT connection writer.
static OUT_CH: TransportChannels<CriticalSectionRawMutex> = TransportChannels::new();

/// The communicator's way into the session: the answers to its requests,
/// and everything the session publishes.
#[cfg(feature = "communicator")]
static DEVICE_LINK: driver::DeviceLink<CriticalSectionRawMutex> = driver::DeviceLink::new();

/// The wired application's way into the session, carried on its UART.
#[cfg(feature = "ulcp-uart")]
static DEVICE_LINK: driver::DeviceLink<CriticalSectionRawMutex> = driver::DeviceLink::wire();

/// The application UART's rate, unless the build sets another.
#[cfg(feature = "ulcp-uart")]
const ULCP_UART_BAUD: u32 = uart_link::baud(option_env!("UMSH_ULCP_UART_BAUD"), 115_200);

/// Published session epoch, checked by each transport at framing edges.
static SESSION_GEN: AtomicU32 = AtomicU32::new(0);

type DeviceName = heapless::Vec<u8, { MAX_DEVICE_NAME_LEN }>;
static DEVICE_NAME: Mutex<CriticalSectionRawMutex, DeviceName> = Mutex::new(DeviceName::new());
static DEVICE_NAME_READY: AtomicBool = AtomicBool::new(false);

/// Snapshot the live device name for the device node's advertisements.
/// Falls back to the (eFuse-suffixed) default until the session
/// publishes a name at boot.
pub(crate) async fn device_name_snapshot() -> DeviceName {
    let current = DEVICE_NAME.lock().await;
    if current.is_empty() {
        let mut name = DeviceName::new();
        let _ = name.extend_from_slice(default_device_name().as_bytes());
        name
    } else {
        current.clone()
    }
}

/// Heltec V2 only: arbitration for ADC2, which the classic ESP32 shares
/// exclusively between the radio and the battery divider. The battery
/// task holds this across a sample; the BLE supervisor holds it across
/// controller bring-up, so `Adc::new` and esp-radio init can never race
/// each other's claim. [`ADC2_RADIO_UP`] says which way the claim went.
#[cfg(feature = "board-heltec-v2")]
static ADC2_ARBITER: Mutex<CriticalSectionRawMutex, ()> = Mutex::new(());
#[cfg(feature = "board-heltec-v2")]
static ADC2_RADIO_UP: AtomicBool = AtomicBool::new(false);

/// Whether a USB host may be on the wire. Where VBUS reaches a sensor
/// (the PMIC, or the Pager's charger) it rises with USB power and falls
/// once the start-of-frame stream agrees ([`vbus_sensed`]); elsewhere it
/// is the start-of-frame stream alone (`usb-presence-sof`). Starts optimistic
/// so the wired console exists from the first instruction of a
/// USB-powered boot; the first reading corrects a battery boot.
#[cfg(feature = "wired-usb-serial-jtag")]
static USB_PRESENT: AtomicBool = AtomicBool::new(true);
/// Raised whenever [`USB_PRESENT`] changes.
#[cfg(feature = "wired-usb-serial-jtag")]
static USB_PRESENT_EDGE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// OLED redraw trigger for content that changed without the user asking
///—a battery sample, a bond count. Deliberately *not* a wake event:
/// the battery is sampled on a timer, so a redraw that woke the panel
/// would keep it lit forever.
static UI_REFRESH: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// How many frames the session is holding for an absent host, for the
/// status page to draw. This board has no sounder, so the count is the
/// whole indication.
static QUEUED_FRAMES: AtomicU16 = AtomicU16::new(0);
/// A phone's identity is hosted here: the header marks the device as its
/// companion radio.
static HOSTED: AtomicBool = AtomicBool::new(false);
/// The user is here, or wants to be: a button press, a BLE link
/// transition. Restarts the display-attention timeout and relights a
/// panel that has gone dark.
static UI_WAKE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Resolved menu gestures, button task → display task.
#[cfg(feature = "display")]
static UI_INPUT_CH: Channel<CriticalSectionRawMutex, UiInput, 16> = Channel::new();
/// Latched at the first press, including before display initialization.
/// A headless board has no splash for a press to dismiss.
static BOOT_SPLASH_ACTIVE: AtomicBool = AtomicBool::new(cfg!(feature = "display"));
static UI_SPLASH_DISMISS: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Result of a menu action, to be shown on the status page.
static UI_NOTICE: Signal<CriticalSectionRawMutex, UiNotice> = Signal::new();
/// Whether the panel has faded—dimming toward its floor, resting
/// there, or powered off. Published by the display task; read by the
/// button task, which gates a gesture on the state at the press that
/// began it, so a press that answers the fade brings the panel back and
/// goes no further.
static SCREEN_FADED: AtomicBool = AtomicBool::new(false);
/// Why the board is turning itself off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShutdownCause {
    /// The user asked: the power-off hold, or the communicator's Shut down.
    Asked,
    /// The battery stayed below its floor, with no external power.
    #[cfg(feature = "battery-cutoff")]
    BatteryEmpty,
}

/// The board is to turn off: the power-off hold fired (button task), or the
/// battery ran out (the Pager's battery task) → heartbeat task, which owns
/// the shutdown sequence (deep sleep through its `Rtc`, or a PMIC power-off
/// on `pmic-axp2101` boards).
static SHUTDOWN_REQUEST: Signal<CriticalSectionRawMutex, ShutdownCause> = Signal::new();
/// Shutdown sequence → display task. Distinct from `SHUTDOWN_REQUEST`
/// so the two consumers cannot race for one signal: whichever awaited
/// first would consume it and leave the other waiting forever.
#[cfg(feature = "display")]
static DISPLAY_SHUTDOWN: Signal<CriticalSectionRawMutex, ShutdownCause> = Signal::new();
/// The display task has rendered its farewell and powered the panel
/// down (dropping `Vext` where it owns the rail).
#[cfg(feature = "display")]
static DISPLAY_SHUTDOWN_DONE: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Last battery sample in millivolts (0 = never sampled). Display only.
#[cfg(feature = "battery-telemetry")]
static BATTERY_MV: AtomicU16 = AtomicU16::new(0);
/// Last battery level percent (0xFF = unknown). Display only.
#[cfg(feature = "battery-telemetry")]
static BATTERY_LEVEL: AtomicU8 = AtomicU8::new(0xFF);
/// Last charge classification: 0 unknown, 1 discharging, 2 charging,
/// 3 charged, 4 powered but not charging. Display only.
#[cfg(feature = "battery-telemetry")]
static BATTERY_CHARGE: AtomicU8 = AtomicU8::new(0);
/// When the last transmission ran, in milliseconds on the board's clock
/// (`u32::MAX`: never), so the level estimator treats a reading near it
/// as sagged rather than resting.
#[cfg(feature = "battery-adc-rail")]
static LAST_LOAD_MS: AtomicU32 = AtomicU32::new(u32::MAX);

/// A transmission just ran, or is about to: readings near it are sagged.
#[cfg(feature = "battery-adc-rail")]
pub(crate) fn note_external_load() {
    LAST_LOAD_MS.store(Instant::now().as_millis() as u32, Ordering::Release);
}

/// The panel is lit: its backlight, the keyboard's, and the faster CPU
/// clock hold the cell down for as long as it is, so no reading then is
/// resting. Lit from boot until it first goes dark.
#[cfg(feature = "battery-adc-rail")]
static SCREEN_LIT: AtomicBool = AtomicBool::new(true);

/// The panel has lit or gone dark. Going dark ends a load, which the cell
/// takes the sag window to recover from, as it does a transmission.
#[cfg(feature = "battery-adc-rail")]
pub(crate) fn note_screen_lit(lit: bool) {
    SCREEN_LIT.store(lit, Ordering::Release);
    if lit {
        SCREEN_LIGHTS.signal(());
    } else {
        note_external_load();
    }
}

/// The panel has lit: the battery is read at once, and then at the lit
/// pace.
#[cfg(feature = "battery-adc-rail")]
static SCREEN_LIGHTS: Signal<CriticalSectionRawMutex, ()> = Signal::new();
/// Battery request/reply pair between the session env and the sampler
/// task, which owns the ADC (or the PMIC telemetry cadence).
#[cfg(feature = "battery-telemetry")]
static BATTERY_REQUEST: Signal<CriticalSectionRawMutex, ()> = Signal::new();
#[cfg(feature = "battery-adc")]
static BATTERY_REPLY: Signal<CriticalSectionRawMutex, u16> = Signal::new();
#[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
static BATTERY_REPLY: Signal<CriticalSectionRawMutex, board_battery::Reading> = Signal::new();
/// Readings worth announcing to a remote observer, for unsolicited
/// `PROP_BATTERY` publication. A `Watch` rather than a `Signal`: the
/// driver's select drops and re-creates the wait on every other
/// iteration, and a receiver must not lose an update to that.
#[cfg(feature = "battery-adc")]
static BATTERY_ANNOUNCE: Watch<CriticalSectionRawMutex, u16, 1> = Watch::new();
#[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
static BATTERY_ANNOUNCE: Watch<CriticalSectionRawMutex, board_battery::Reading, 1> = Watch::new();

// Keep the communicator boards' diagnostics compact enough to preserve the
// required stack reserve. Best-effort diagnostics may be truncated; sensing
// never depends on logging. The autopilot's measuring images carry the
// interface's whole `gui` line; elsewhere it is cut short.
#[cfg(all(
    feature = "debug-log",
    any(feature = "board-tlora-pager", feature = "board-tdeck")
))]
const DEBUG_LINE_CAPACITY: usize = if cfg!(feature = "motion-qualification") {
    176
} else if cfg!(feature = "gui-autopilot") {
    112
} else {
    64
};
#[cfg(all(
    feature = "debug-log",
    not(any(feature = "board-tlora-pager", feature = "board-tdeck"))
))]
const DEBUG_LINE_CAPACITY: usize = 192;
#[cfg(feature = "debug-log")]
type DebugLine = heapless::String<DEBUG_LINE_CAPACITY>;
#[cfg(all(
    feature = "debug-log",
    any(feature = "board-tlora-pager", feature = "board-tdeck")
))]
const DEBUG_QUEUE_CAPACITY: usize = if cfg!(feature = "communicator") {
    // A frame's costs come as two lines, and the autopilot's as a third.
    4
} else if cfg!(feature = "motion-qualification") {
    2
} else {
    1
};
// The T-Beam's main stack holds its 20 KiB reserve with a few KiB to
// spare; a 32-line queue would spend it. Eight lines still carry a burst.
#[cfg(all(feature = "debug-log", feature = "board-tbeam-supreme"))]
const DEBUG_QUEUE_CAPACITY: usize = 8;
#[cfg(all(
    feature = "debug-log",
    not(any(
        feature = "board-tlora-pager",
        feature = "board-tdeck",
        feature = "board-tbeam-supreme"
    ))
))]
const DEBUG_QUEUE_CAPACITY: usize = 32;
#[cfg(feature = "debug-log")]
static DEBUG_CH: Channel<CriticalSectionRawMutex, DebugLine, DEBUG_QUEUE_CAPACITY> = Channel::new();
#[cfg(feature = "debug-log")]
static DEBUG_DROPPED: AtomicU32 = AtomicU32::new(0);

/// How many more lines the debug queue takes now.
#[cfg(all(feature = "gui-profile", feature = "debug-log"))]
pub(crate) fn debug_room() -> usize {
    DEBUG_CH.free_capacity()
}

pub(crate) fn debug_log(args: core::fmt::Arguments<'_>) {
    #[cfg(feature = "debug-log")]
    {
        let mut line = DebugLine::new();
        let dropped = DEBUG_DROPPED.swap(0, Ordering::AcqRel);
        // A line too long is cut short, not dropped: dropping it would
        // put a count on the next line, which could then not fit either,
        // and so on for every line after.
        let _ = write!(line, "[{:>8} ms] ", Instant::now().as_millis());
        if dropped != 0 {
            let _ = write!(line, "[debug-dropped={dropped}] ");
        }
        let _ = line.write_fmt(args);
        let mut end = line.len().min(DEBUG_LINE_CAPACITY - 2);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        line.truncate(end);
        let _ = line.push_str("\r\n");
        if DEBUG_CH.try_send(line).is_err() {
            DEBUG_DROPPED.fetch_add(dropped.saturating_add(1), Ordering::AcqRel);
        }
    }
    #[cfg(not(feature = "debug-log"))]
    let _ = args;
}

// ─── Outgoing frame limits ───────────────────────────────────────────────

const WIRE_MAX: usize = hdlc::max_encoded_len(driver::FRAME_OUT_MAX);

// ─── Device-node counter persistence ─────────────────────────────────────

/// The device node's persisted frame counters, bound to this board's
/// flash. The map, the journal handle, and the `CounterStore` impl are
/// shared (`umsh_ulcp_runtime::node_counters`); only the mutex kinds,
/// the flash type, and the journal's page are this board's.
pub type NodeCounters =
    umsh_ulcp_runtime::node_counters::NodeCounters<NoopRawMutex, journals::JournalFlash>;
pub type NodeCountersMutex = umsh_ulcp_runtime::node_counters::NodeCountersMutex<
    CriticalSectionRawMutex,
    NoopRawMutex,
    journals::JournalFlash,
>;
pub type NodeCounterStore = umsh_ulcp_runtime::node_counters::NodeCounterStore<
    CriticalSectionRawMutex,
    NoopRawMutex,
    journals::JournalFlash,
>;

static NODE_COUNTERS_CELL: StaticCell<NodeCountersMutex> = StaticCell::new();

/// Initialize the (still journal-less) counter state. Call exactly
/// once, early in boot; the journal attaches with
/// [`mount_node_counters`] before the device node comes up.
fn init_node_counters() -> &'static NodeCountersMutex {
    NODE_COUNTERS_CELL.init(Mutex::new(NodeCounters::new()))
}

/// Mount the counter journal and load the persisted map.
async fn mount_node_counters(
    counters: &'static NodeCountersMutex,
    flash: &'static journals::SharedFlash,
    page0: u32,
) {
    umsh_ulcp_runtime::node_counters::mount(counters, flash, page0).await
}

async fn prune_stale_tx_counters(counters: &'static NodeCountersMutex, public_key: &[u8; 32]) {
    umsh_ulcp_runtime::node_counters::prune_stale_tx(counters, public_key).await
}

async fn clear_node_counters(counters: &'static NodeCountersMutex) {
    umsh_ulcp_runtime::node_counters::clear(counters).await
}

// ─── The PMU bus: PMIC + RTC ─────────────────────────────────────────────

/// The PMU I²C controller, shared by the AXP2101 and the PCF8563
/// through per-device `I2cDevice` handles.
#[cfg(feature = "pmic-axp2101")]
type PmuBus = Mutex<CriticalSectionRawMutex, I2c<'static, Async>>;
#[cfg(feature = "pmic-axp2101")]
static PMU_BUS: StaticCell<PmuBus> = StaticCell::new();

/// The one AXP2101, shared by the battery task, the PMU IRQ task, the
/// GNSS power control, and the shutdown path.
#[cfg(feature = "pmic-axp2101")]
static PMIC_CELL: StaticCell<SharedPmic> = StaticCell::new();

/// The PCF8563. Read at boot, then handed to the session's
/// [`BoardDeviceEnv`]—the only thing that ever writes it back, and on a
/// communicator the thing that reads it again each time the panel lights.
///
/// Deliberately not a global: esp-hal's `Async` peripherals are `!Send`
/// by design (they belong to the executor that drives them), so the
/// handle travels as a task argument rather than through a static.
#[cfg(feature = "external-rtc")]
type RtcMutex = Mutex<CriticalSectionRawMutex, RtcChip<PmuI2cDevice>>;
#[cfg(feature = "external-rtc")]
static RTC_CELL: StaticCell<RtcMutex> = StaticCell::new();

/// Write a stepped wall clock back to the RTC, so the time the board
/// wakes up with is the time it went down with. Best-effort: a refused
/// write costs the writeback, not the clock.
#[cfg(feature = "external-rtc")]
async fn rtc_writeback(rtc: &'static RtcMutex, epoch: u32) {
    let refused = rtc.lock().await.write(epoch).await.is_err();
    RTC_BEHIND.store(refused, Ordering::Relaxed);
    if refused {
        debug_log(format_args!("rtc: writeback FAILED"));
    } else {
        RTC_LOST.store(false, Ordering::Relaxed);
    }
}

/// Asks [`rtc_writer_task`] to write the running clock to the RTC.
#[cfg(feature = "external-rtc")]
static RTC_WRITE: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Writes the running clock to the RTC each time [`RTC_WRITE`] asks,
/// for a clock a receiver stepped.
///
/// A task of its own, so that nothing drops a write halfway. The session
/// learns of a step in [`BoardDeviceEnv::sensor_event`], which the
/// driver's select drops whenever another arm wins: a write awaited there
/// would be lost, and with it the only time a seek found, since the steps
/// after it are too small to write. Held there across selects instead, a
/// paused write would keep the RTC and its I2C bus locked while the
/// driver ran arms that wait on them. The time written is the clock's
/// when the write begins, not the step's, so a write that waited is not
/// stale. A clock gone back to unknown in the meantime is not written:
/// the RTC keeps its time, as on a host's clear.
#[cfg(feature = "external-rtc")]
#[embassy_executor::task]
async fn rtc_writer_task(rtc: &'static RtcMutex) -> ! {
    loop {
        RTC_WRITE.wait().await;
        if let Some(now) = umsh_hal::wall_clock::now() {
            rtc_writeback(rtc, now).await;
        }
    }
}

/// The RTC holds no time: the boot read found none (its backup cell ran
/// down while the board was off) or the chip did not answer, and nothing
/// has been written to it since. The GNSS task seeks the time only then.
#[cfg(feature = "external-rtc")]
static RTC_LOST: AtomicBool = AtomicBool::new(true);

/// The last writeback failed, so the running clock knows something the
/// RTC does not, and the RTC must not correct it.
#[cfg(feature = "external-rtc")]
static RTC_BEHIND: AtomicBool = AtomicBool::new(false);

/// The panel lit: time to compare the running clock with the RTC.
#[cfg(all(feature = "external-rtc", feature = "communicator"))]
static RTC_RECHECK: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Compares the running clock with the RTC each time the panel lights, and
/// returns the time whenever that moved the clock.
///
/// Light sleep times the running clock on the RC slow clock, while the RTC
/// counts a crystal the whole time. A read that fails is a comparison
/// skipped until the next wake. So is one the session's select cancels.
#[cfg(all(feature = "external-rtc", feature = "communicator"))]
async fn rtc_correction(rtc: Option<&'static RtcMutex>) -> u32 {
    let Some(rtc) = rtc else {
        return core::future::pending().await;
    };
    loop {
        RTC_RECHECK.wait().await;
        if RTC_BEHIND.load(Ordering::Relaxed) {
            continue;
        }
        let began = Instant::now().as_millis();
        let Ok(Some(epoch)) = rtc.lock().await.read().await else {
            continue;
        };
        if umsh_hal::wall_clock::correct_from_rtc(epoch, began).is_notable() {
            debug_log(format_args!("rtc: corrected the clock"));
            return epoch;
        }
    }
}

// ─── Battery sampling ────────────────────────────────────────────────────

/// Smallest level movement worth announcing, in percentage points.
///
/// This board's level is a direct OCV-table lookup rather than the
/// quantized `LevelEstimator` output, so it drifts by a point or two on
/// every reading and needs an explicit threshold. Matched to the
/// estimator's five-point step so every board announces level movement at
/// the same granularity.
///
/// The estimator is deliberately not used where the divider reads the
/// cell alone. It releases its never-rise-while-discharging clamp only on
/// a `Charging` or `Charged` classification, and those boards cannot
/// produce either—the LGS4056H's status output drives the orange LED and
/// reaches no GPIO. Fed perpetually-discharging samples the clamp would
/// never lift, so a fully recharged pack would keep reporting the level
/// it bottomed out at until the next reboot. Where the divider reads the
/// rail, external power shows in the reading, and the estimator is used.
#[cfg(feature = "battery-adc")]
const BATTERY_LEVEL_STEP: u8 = 5;

/// Smallest level movement worth announcing, in percentage points.
///
/// Matched to the nRF estimator's five-point step so every board
/// announces level movement at the same granularity. The level itself
/// prefers the PMIC's fuel gauge and falls back to the OCV table while
/// the gauge is unlearned—which of the two should be primary
/// long-term is a hardware-validation question.
#[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
const BATTERY_LEVEL_STEP: u8 = 5;

/// Raised when the announced level moves, so the panel can redraw its
/// battery indicator.
///
/// A redraw prompt, never a wake: an unrequested sample must not light an
/// emissive panel, or a board left on a desk would glow every minute
/// forever.
#[cfg(feature = "battery-telemetry")]
static BATTERY_UI_CHANGED: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// How often the battery is read on its own.
#[cfg(all(feature = "battery-adc", not(feature = "battery-adc-rail")))]
const BATTERY_PERIOD: Duration = Duration::from_secs(60);
/// On the rail, external power coming or going shows only in a reading:
/// while lit it is read often enough for the screen to follow a plug at
/// once, and while dark rarely, so the chip sleeps.
#[cfg(feature = "battery-adc-rail")]
const BATTERY_PERIOD: Duration = Duration::from_secs(1);
#[cfg(feature = "battery-adc-rail")]
const BATTERY_PERIOD_DARK: Duration = Duration::from_secs(60);

/// Owns the ADC divider. Samples on a slow cadence for the OLED and
/// immediately on session request (`Effect::SampleBattery`).
#[cfg(feature = "battery-adc")]
#[embassy_executor::task]
async fn battery_task(mut sampler: BatterySampler) {
    let announce = BATTERY_ANNOUNCE.sender();
    // Level last announced; `None` until the first sample, which always
    // announces.
    let mut announced: Option<u8> = None;
    // The board's own curve: the rail reads its cell through its sense
    // path, which a generic cell table does not describe.
    #[cfg(feature = "battery-adc-rail")]
    let mut estimator = LevelEstimator::with_curve(board::battery::OCV_CURVE);
    // Whether the rail was last on external power.
    #[cfg(feature = "battery-adc-rail")]
    let mut external = false;
    loop {
        #[cfg(feature = "battery-adc-rail")]
        let (period, lights) = {
            SCREEN_LIGHTS.reset();
            let period = if SCREEN_LIT.load(Ordering::Acquire) {
                BATTERY_PERIOD
            } else {
                BATTERY_PERIOD_DARK
            };
            (period, SCREEN_LIGHTS.wait())
        };
        #[cfg(not(feature = "battery-adc-rail"))]
        let (period, lights) = (BATTERY_PERIOD, core::future::pending::<()>());
        let requested = matches!(
            select3(Timer::after(period), BATTERY_REQUEST.wait(), lights).await,
            Either3::Second(())
        );
        // V2: ADC2 belongs to the radio while the BLE controller is up
        // (`Adc::new` would panic), so sampling waits for a BLE-off
        // window and the last reading is served in the meantime. Until
        // a first reading exists there is nothing to serve—skip, and
        // let an on-demand request time out rather than answer with a
        // made-up voltage.
        #[cfg(feature = "board-heltec-v2")]
        let sampled = {
            let _claim = ADC2_ARBITER.lock().await;
            if ADC2_RADIO_UP.load(Ordering::Acquire) {
                match BATTERY_MV.load(Ordering::Acquire) {
                    0 => None,
                    last => Some(last),
                }
            } else {
                sampler.sample_mv().await
            }
        };
        // A conversion that failed or never finished leaves nothing to
        // serve, the same as no reading yet.
        #[cfg(not(feature = "board-heltec-v2"))]
        let sampled = sampler.sample_mv().await;
        let Some(mv) = sampled else {
            continue;
        };
        BATTERY_MV.store(mv, Ordering::Release);
        #[cfg(feature = "battery-adc-rail")]
        let level = estimated_level(&mut estimator, mv);
        #[cfg(not(feature = "battery-adc-rail"))]
        let level = battery_level_from_mv(mv);
        let level = level.unwrap_or(0xFF);
        BATTERY_LEVEL.store(level, Ordering::Release);
        // Power plugged in lights the screen to say so, as a phone's does.
        #[cfg(feature = "battery-adc-rail")]
        {
            let was = core::mem::replace(
                &mut external,
                board::battery::Rail::classify(mv) == board::battery::Rail::External,
            );
            if external && !was {
                BATTERY_UI_CHANGED.signal(());
                UI_WAKE.signal(());
            }
        }
        #[cfg(feature = "battery-adc-rail")]
        BATTERY_CHARGE.store(
            match board::battery::Rail::classify(mv) {
                board::battery::Rail::Battery(_) => 1,
                board::battery::Rail::External => 2,
                board::battery::Rail::Off => 0,
            },
            Ordering::Release,
        );
        // A request that came in during the sample is answered by it: some
        // boards take long enough that a second one would miss the deadline.
        if requested || BATTERY_REQUEST.try_take().is_some() {
            BATTERY_REPLY.signal(mv);
        }
        // Announce a level that has moved far enough to be worth a frame.
        // On-demand reads pass through here too, so a read that reveals a
        // move rebaselines rather than leaving a duplicate behind it.
        // There is no charge-state trigger on these boards: the charge LED
        // is charger-driven and invisible to the MCU. Where the divider
        // reads the rail, external power coming or going takes the level
        // to or from none, which is a move.
        let moved = match announced {
            Some(previous) => level.abs_diff(previous) >= BATTERY_LEVEL_STEP,
            None => true,
        };
        if moved {
            announced = Some(level);
            announce.send(mv);
            // The same movement is what the on-screen indicator draws.
            BATTERY_UI_CHANGED.signal(());
        }
    }
}

/// The platform battery source behind `Effect::SampleBattery`: a
/// request/reply round trip into [`battery_task`], the sole ADC owner.
/// No charger-status signal exists on these boards, so charge state is
/// reported only where the reading itself shows external power.
#[cfg(feature = "battery-adc")]
async fn sample_battery_snapshot() -> Result<umsh_ulcp::battery::BatteryStatus, ()> {
    BATTERY_REPLY.reset();
    BATTERY_REQUEST.signal(());
    let mv = with_timeout(Duration::from_secs(2), BATTERY_REPLY.wait())
        .await
        .map_err(|_| ())?;
    Ok(battery_snapshot(mv))
}

/// Reduce one voltage reading to the protocol snapshot this board's
/// `SessionConfig::battery` advertises.
///
/// Shared by the on-demand read (`Effect::SampleBattery`) and the
/// asynchronous publication (`DeviceEnv::battery_event`) so the two can
/// never report the same reading differently.
#[cfg(feature = "battery-adc")]
fn battery_snapshot(mv: u16) -> umsh_ulcp::battery::BatteryStatus {
    umsh_ulcp::battery::BatteryStatus {
        // On the rail, the reading is the supply on external power: still
        // the board's voltage, though it says nothing of the cell's charge.
        #[cfg(not(feature = "battery-adc-rail"))]
        voltage_mv: battery_level_from_mv(mv).map(|_| mv),
        #[cfg(feature = "battery-adc-rail")]
        voltage_mv: (board::battery::Rail::classify(mv) != board::battery::Rail::Off).then_some(mv),
        #[cfg(not(feature = "battery-adc-rail"))]
        level_percent: battery_level_from_mv(mv),
        // The estimator's level, which the sample just taken has gone into.
        #[cfg(feature = "battery-adc-rail")]
        level_percent: Some(BATTERY_LEVEL.load(Ordering::Acquire)).filter(|&level| level != 0xFF),
        #[cfg(not(feature = "battery-adc-rail"))]
        charge_state: None,
        #[cfg(feature = "battery-adc-rail")]
        charge_state: match board::battery::Rail::classify(mv) {
            board::battery::Rail::Battery(_) => {
                Some(umsh_ulcp::battery::BatteryChargeState::Discharging)
            }
            board::battery::Rail::External => {
                Some(umsh_ulcp::battery::BatteryChargeState::Charging)
            }
            board::battery::Rail::Off => None,
        },
    }
}

/// The rail's reading `mv` given to the level estimator, as the nRF
/// boards give theirs, and the level it then supports. External power
/// stands in for charging: the charger's status reaches no GPIO, so a
/// charge is never seen to finish, and there is no level while the board
/// is plugged in. A rail that is off says nothing.
#[cfg(feature = "battery-adc-rail")]
fn estimated_level(estimator: &mut LevelEstimator, mv: u16) -> Option<u8> {
    let (battery_mv, external) = match board::battery::Rail::classify(mv) {
        board::battery::Rail::Battery(mv) => (mv, false),
        board::battery::Rail::External => (mv, true),
        board::battery::Rail::Off => return estimator.level(),
    };
    let now_ms = Instant::now().as_millis() as u32;
    let last_load_ms = match LAST_LOAD_MS.load(Ordering::Acquire) {
        u32::MAX => None,
        at => Some(at),
    };
    estimator.sample(LevelSample {
        battery_mv,
        state: classify(battery_mv, external, external, BatteryThresholds::default()),
        load_recent: SCREEN_LIT.load(Ordering::Acquire) || load_recent(now_ms, last_load_ms),
        now_ms,
    });
    estimator.level()
}

/// The cell's charge from an ADC reading of the cell.
#[cfg(all(feature = "battery-adc", not(feature = "battery-adc-rail")))]
fn battery_level_from_mv(mv: u16) -> Option<u8> {
    Some(soc_from_ocv(mv))
}

/// The level a reading supports: the PMIC gauge when it has learned the
/// pack, the OCV table while it has not, nothing without a cell.
#[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
fn battery_level(reading: &board_battery::Reading) -> Option<u8> {
    #[cfg(feature = "board-tlora-pager")]
    {
        reading.percent
    }
    #[cfg(not(feature = "board-tlora-pager"))]
    {
        reading
            .percent
            .or_else(|| reading.voltage_mv.map(soc_from_ocv))
    }
}

/// The `ChargeClass` a reading supports, or `None` when no cell is detected.
#[cfg(feature = "pmic-axp2101")]
fn battery_charge_class(reading: &board_battery::Reading) -> Option<ChargeClass> {
    let battery_mv = reading.voltage_mv?;
    if reading.vbus {
        match reading.direction {
            ChargeDirection::Charging => Some(ChargeClass::Charging),
            ChargeDirection::Standby
                if matches!(reading.state, ChargeState::Done) && battery_mv >= 4_100 =>
            {
                Some(ChargeClass::Charged)
            }
            ChargeDirection::Standby
            | ChargeDirection::Discharging
            | ChargeDirection::Unknown(_) => Some(ChargeClass::NotCharging),
        }
    } else {
        Some(ChargeClass::Discharging)
    }
}

#[cfg(feature = "board-tlora-pager")]
fn battery_charge_class(reading: &board_battery::Reading) -> Option<ChargeClass> {
    reading.charge.map(|charge| match charge {
        board_battery::Charge::Discharging => ChargeClass::Discharging,
        board_battery::Charge::Charging => ChargeClass::Charging,
        board_battery::Charge::Charged => ChargeClass::Charged,
        board_battery::Charge::NotCharging => ChargeClass::NotCharging,
    })
}

/// Owns the PMIC telemetry cadence. Samples on a slow cadence for the
/// OLED, immediately on session request (`Effect::SampleBattery`), and
/// on PMU events (VBUS/charger/battery edges poke [`BATTERY_REQUEST`]).
#[cfg(feature = "pmic-axp2101")]
#[embassy_executor::task]
async fn battery_task(pmic: &'static SharedPmic) {
    let announce = BATTERY_ANNOUNCE.sender();
    // What was last announced; `None` until the first good sample, which
    // always announces.
    let mut announced: Option<(Option<u8>, Option<ChargeClass>)> = None;
    loop {
        let requested = matches!(
            select(Timer::after_secs(60), BATTERY_REQUEST.wait()).await,
            Either::Second(())
        );
        let reading = match board_battery::read(&mut *pmic.lock().await).await {
            Ok(reading) => reading,
            // A refused bus leaves the last numbers standing; a pending
            // on-demand read times out on its own side.
            Err(_) => continue,
        };
        BATTERY_MV.store(reading.voltage_mv.unwrap_or(0), Ordering::Release);
        vbus_sensed(reading.vbus);
        BATTERY_LEVEL.store(battery_level(&reading).unwrap_or(0xFF), Ordering::Release);
        BATTERY_CHARGE.store(
            match battery_charge_class(&reading) {
                None => 0,
                Some(ChargeClass::Discharging) => 1,
                Some(ChargeClass::Charging) => 2,
                Some(ChargeClass::Charged) => 3,
                Some(ChargeClass::NotCharging) => 4,
            },
            Ordering::Release,
        );
        if requested {
            BATTERY_REPLY.signal(reading);
        }
        // Announce a level that moved far enough to be worth a frame, and
        // every charge-class edge—plugging in is always news. On-demand
        // reads pass through here too, so a read that reveals a move
        // rebaselines rather than leaving a duplicate behind it.
        let level = battery_level(&reading);
        let charge = battery_charge_class(&reading);
        let moved = match announced {
            Some((previous_level, previous_charge)) => {
                charge != previous_charge
                    || match (level, previous_level) {
                        (Some(now), Some(previous)) => now.abs_diff(previous) >= BATTERY_LEVEL_STEP,
                        (now, previous) => now != previous,
                    }
            }
            None => true,
        };
        if moved {
            announced = Some((level, charge));
            announce.send(reading);
            // The same movement is what the on-screen indicator draws.
            BATTERY_UI_CHANGED.signal(());
        }
    }
}

/// The platform battery source behind `Effect::SampleBattery`: a
/// request/reply round trip into [`battery_task`], the sole owner of
/// the telemetry cadence.
#[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
async fn sample_battery_snapshot() -> Result<umsh_ulcp::battery::BatteryStatus, ()> {
    BATTERY_REPLY.reset();
    BATTERY_REQUEST.signal(());
    let reading = with_timeout(Duration::from_secs(2), BATTERY_REPLY.wait())
        .await
        .map_err(|_| ())?;
    Ok(battery_snapshot(&reading))
}

/// Reduce one reading to the protocol snapshot this board's
/// `SessionConfig::battery` advertises.
///
/// Shared by the on-demand read (`Effect::SampleBattery`) and the
/// asynchronous publication so the two can never report the same
/// reading differently.
#[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
fn battery_snapshot(reading: &board_battery::Reading) -> umsh_ulcp::battery::BatteryStatus {
    umsh_ulcp::battery::BatteryStatus {
        voltage_mv: reading.voltage_mv,
        level_percent: battery_level(reading),
        charge_state: battery_charge_class(reading).map(|class| match class {
            ChargeClass::Discharging => umsh_ulcp::battery::BatteryChargeState::Discharging,
            ChargeClass::Charging => umsh_ulcp::battery::BatteryChargeState::Charging,
            ChargeClass::Charged => umsh_ulcp::battery::BatteryChargeState::Charged,
            ChargeClass::NotCharging => umsh_ulcp::battery::BatteryChargeState::NotCharging,
        }),
    }
}

// ─── PMU interrupt ───────────────────────────────────────────────────────

/// Serve the AXP2101's interrupt line (active low).
///
/// Power-key presses wake the panel—the POWER key is a PMIC input,
/// not a GPIO, so this is the only path a press reaches firmware by.
/// Supply and charger edges poke the battery task, whose announce
/// policy decides whether the change is worth a frame.
#[cfg(feature = "pmic-axp2101")]
#[embassy_executor::task]
async fn pmu_irq_task(pmic: &'static SharedPmic, mut irq: Input<'static>) {
    /// The pause after a pass that found nothing to serve, doubling while
    /// that goes on: a line held low with nothing latched, or a status
    /// read that keeps failing, costs a bus transaction per pass and keeps
    /// the chip out of light sleep. Capped at a second, because a source
    /// that latches meanwhile, such as a power-key press, waits it out.
    const IDLE_PAUSE_MIN_MS: u64 = 50;
    const IDLE_PAUSE_MAX_MS: u64 = 1_000;
    let mut idle_pause_ms = IDLE_PAUSE_MIN_MS;
    loop {
        // GPIO waits wake the chip from light sleep when the PMU asserts IRQ.
        irq.wait_for(Event::LowLevel).await;
        let taken = match pmic.lock().await.take_irqs().await {
            Ok(taken) => taken,
            Err(_) => {
                debug_log(format_args!("pmu irq: status read FAILED"));
                Timer::after_millis(idle_pause_ms.max(250)).await;
                idle_pause_ms = (idle_pause_ms * 2).min(IDLE_PAUSE_MAX_MS);
                continue;
            }
        };
        if taken.contains(IrqMask::POWER_KEY_SHORT) || taken.contains(IrqMask::POWER_KEY_LONG) {
            UI_WAKE.signal(());
        }
        if taken.contains(IrqMask::VBUS_INSERTED)
            || taken.contains(IrqMask::VBUS_REMOVED)
            || taken.contains(IrqMask::BATTERY_INSERTED)
            || taken.contains(IrqMask::BATTERY_REMOVED)
            || taken.contains(IrqMask::CHARGE_STARTED)
            || taken.contains(IrqMask::CHARGE_DONE)
        {
            BATTERY_REQUEST.signal(());
        }
        // The line is level-triggered: the AXP2101 holds it low until
        // every latched status bit is cleared, which is why this waits on
        // the level rather than an edge—a source latched between the
        // read and the write-back would otherwise be lost for good.
        //
        // The cost of that choice is that `wait_for_low` returns
        // immediately while the line is still down, so the service rate
        // has to be floored here or a source that re-latches as fast as
        // it is cleared becomes an unbounded I2C flood on the bus the
        // battery reads and the RTC share. Empty means the line is low
        // with nothing latched at all—noise, or a source this build
        // does not enable—and is worth backing off from much harder, and
        // harder still the longer it goes on. A source served resets it.
        if taken.is_empty() {
            Timer::after_millis(idle_pause_ms).await;
            idle_pause_ms = (idle_pause_ms * 2).min(IDLE_PAUSE_MAX_MS);
        } else {
            idle_pause_ms = IDLE_PAUSE_MIN_MS;
            Timer::after_millis(2).await;
        }
    }
}

// ─── Board environment for the shared ULCP driver ─────────────────────────

/// Persistence, entropy, pairing, and indicator couplings for
/// `umsh_ulcp_runtime::driver`. The attention/load hooks keep the
/// driver's no-op defaults—this board has no buzzer or battery-sag
/// estimator to feed.
struct BoardDeviceEnv {
    #[cfg(feature = "chip-esp32s3")]
    temperatures: &'static mut temperature::Sensors,
    proto_store: SnapshotStore,
    identity_store: ProtoStore,
    identity_rng: IdentityRng,
    node_counters: &'static NodeCountersMutex,
    /// Host-drivable buses; the BSP guards and routes each request.
    #[cfg(feature = "ulcp-i2c")]
    i2c: board::i2c::Buses,
    /// Announce-worthy readings from [`battery_task`], for unsolicited
    /// `PROP_BATTERY` publication.
    #[cfg(feature = "battery-adc")]
    battery: embassy_sync::watch::DynReceiver<'static, u16>,
    #[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
    battery: embassy_sync::watch::DynReceiver<'static, board_battery::Reading>,
    /// Positioning changes worth publishing unasked. The runtime's GNSS
    /// sink owns the policy—a stationary receiver produces a fix a
    /// second and almost none of them are news—so this only forwards
    /// what it decided to raise.
    #[cfg(feature = "gnss")]
    gnss_announce: umsh_ulcp_runtime::gnss::Announcer,
    /// The hardware clock, for writing a stepped time back. `None` when
    /// the chip did not answer at boot—the board still keeps time,
    /// it just will not survive a power-off.
    #[cfg(feature = "external-rtc")]
    rtc: Option<&'static RtcMutex>,
    /// The flash, and the `umsh` partition every journal lives in, for a
    /// factory reset to erase.
    flash: &'static flash_store::Flash,
    partition: core::ops::Range<u32>,
    /// The limits journal, and the record it held at boot until the
    /// driver takes it.
    #[cfg(feature = "communicator")]
    limits_store: ProtoStore,
    #[cfg(feature = "communicator")]
    boot_limits: Option<LimitsRecord>,
    /// The chats, whose store keeps the device lists (spec §Lists Held by
    /// the Device's Store), and their partition.
    #[cfg(feature = "communicator")]
    chats: &'static communicator::Node,
    #[cfg(feature = "communicator")]
    chat_partition: core::ops::Range<u32>,
}

/// One battery reading as the session reports it, taking the reading by
/// value so callers need not know that the PMIC boards carry a struct
/// where the ADC boards carry millivolts.
#[cfg(feature = "battery-adc")]
fn battery_reading_snapshot(mv: u16) -> umsh_ulcp::battery::BatteryStatus {
    battery_snapshot(mv)
}

#[cfg(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))]
fn battery_reading_snapshot(reading: board_battery::Reading) -> umsh_ulcp::battery::BatteryStatus {
    battery_snapshot(&reading)
}

impl BoardDeviceEnv {
    /// The publishable sources that depend on what is fitted, as one
    /// future.
    ///
    /// Split out of [`DeviceEnv::publish_event`] so the feature
    /// combinations live in one place instead of multiplying against the
    /// sources that are always present. Cancellation-safe: `Watch::changed`
    /// remembers which value the receiver last observed, and the driver's
    /// select drops this future whenever another arm wins.
    async fn sensor_event(&mut self) -> driver::PublishEvent {
        // Disjoint field borrows, not method calls: two `&mut self`
        // futures cannot coexist in one select. A source this board does
        // not fit is an arm that never completes.
        #[cfg(feature = "battery-telemetry")]
        let battery = self.battery.changed();
        #[cfg(not(feature = "battery-telemetry"))]
        let battery = core::future::pending::<core::convert::Infallible>();
        #[cfg(feature = "gnss")]
        let gnss = self.gnss_announce.changed();
        #[cfg(not(feature = "gnss"))]
        let gnss = core::future::pending::<core::convert::Infallible>();
        #[cfg(all(feature = "external-rtc", feature = "communicator"))]
        let corrected = rtc_correction(self.rtc);
        #[cfg(not(all(feature = "external-rtc", feature = "communicator")))]
        let corrected = core::future::pending::<core::convert::Infallible>();

        match select3(battery, gnss, corrected).await {
            #[cfg(feature = "battery-telemetry")]
            Either3::First(reading) => {
                driver::PublishEvent::Battery(battery_reading_snapshot(reading))
            }
            #[cfg(not(feature = "battery-telemetry"))]
            Either3::First(never) => match never {},
            #[cfg(feature = "gnss")]
            Either3::Second(umsh_ulcp_runtime::gnss::Announce::Gnss(key, snapshot)) => {
                driver::PublishEvent::Gnss(key, snapshot)
            }
            #[cfg(feature = "gnss")]
            Either3::Second(umsh_ulcp_runtime::gnss::Announce::Time(epoch)) => {
                // A trusted receiver stepped the wall clock notably;
                // carry the step into the RTC so it survives power-off.
                // Sub-notable re-syncs never reach this arm, which is
                // what keeps the writeback off the every-second fix
                // cadence. Handed off rather than awaited, so that this
                // arm has nothing for the driver's select to cancel.
                #[cfg(feature = "external-rtc")]
                if epoch.is_some() && self.rtc.is_some() {
                    RTC_WRITE.signal(());
                }
                driver::PublishEvent::Time(epoch)
            }
            #[cfg(feature = "gnss")]
            Either3::Second(umsh_ulcp_runtime::gnss::Announce::IdentityFix(
                location,
                altitude_m,
            )) => driver::PublishEvent::IdentityFix(
                heapless::Vec::from_slice(location.as_bytes()).unwrap_or_default(),
                altitude_m,
            ),
            #[cfg(not(feature = "gnss"))]
            Either3::Second(never) => match never {},
            // The clock moved to agree with the RTC, so nothing is
            // written back.
            #[cfg(all(feature = "external-rtc", feature = "communicator"))]
            Either3::Third(epoch) => driver::PublishEvent::Time(Some(epoch)),
            #[cfg(not(all(feature = "external-rtc", feature = "communicator")))]
            Either3::Third(never) => match never {},
        }
    }
}

impl DeviceEnv for BoardDeviceEnv {
    #[cfg(feature = "chip-esp32s3")]
    async fn sample_temperatures(&mut self, out: &mut [u16]) -> Result<usize, Status> {
        self.temperatures.sample(out).await
    }

    #[cfg(feature = "chip-esp32s3")]
    async fn read_temperature_names(&mut self, out: &mut [u8]) -> Result<usize, Status> {
        self.temperatures.read_names(out)
    }

    #[cfg(feature = "board-tlora-pager")]
    fn set_alert(&mut self, state: umsh_ulcp::alert::AlertState) {
        pager::alert::set(state.is_active());
    }
    #[cfg(feature = "status-led")]
    fn set_alert(&mut self, state: umsh_ulcp::alert::AlertState) {
        status_led::set_alert(state.is_active());
    }
    #[cfg(feature = "bridge-client")]
    fn apply_bridge_config(
        &mut self,
        config: &umsh_ulcp_device::bridge::BridgeConfig,
        identity: Option<[u8; 32]>,
    ) {
        bridge::apply(config, identity);
    }
    #[cfg(feature = "lan-bearer")]
    fn apply_lan_bearer(&mut self, settings: driver::LanBearerSettings<'_>) {
        lan::apply(settings);
    }
    #[cfg(feature = "wifi")]
    fn apply_network_config(&mut self, config: driver::NetworkConfig<'_>) {
        wifi::apply(config);
    }

    #[cfg(feature = "wifi")]
    fn wifi_selection_result(&mut self, result: Result<(), Status>) {
        if result.is_err() {
            UI_NOTICE.signal(UiNotice::NetworkUnavailable);
        }
    }

    #[cfg(feature = "wifi")]
    async fn set_wifi_scanning(&mut self, scanning: bool) -> Result<bool, Status> {
        wifi::scan(scanning)
    }

    #[cfg(feature = "wifi")]
    async fn read_network_table(&mut self, key: u32, out: &mut [u8]) -> Result<usize, Status> {
        wifi::read_table(key, out)
    }
    async fn persist_snapshot(&mut self, bytes: &[u8]) -> Result<(), ()> {
        self.proto_store.persist(bytes).await
    }

    async fn clear_snapshot(&mut self) -> Result<(), ()> {
        self.proto_store.clear().await
    }

    async fn older_snapshot(&mut self, out: &mut [u8]) -> Option<usize> {
        self.proto_store.older_snapshot(out).await
    }

    async fn sign_identity(&mut self, out: &mut [u8], form: IdentityForm) -> Option<usize> {
        debug_log(format_args!(
            "identity request: node key present={}",
            device_node::node_key().is_some()
        ));
        device_node::sign_identity_blob(out, form).await
    }

    /// This board has no attention indicator, so the trace is the local
    /// report; the host-visible one is `PROP_SAVED`.
    fn report_snapshot_rejected(&mut self, fell_back: bool) {
        debug_log(format_args!(
            "proto-store snapshot rejected fell-back={fell_back}"
        ));
    }

    /// No sounder here, so the queued count on the status page carries
    /// the whole report and the notice's class and cue have nothing to
    /// steer.
    fn frame_queued(&mut self, notice: umsh_ulcp_device::QueuedNotice) {
        QUEUED_FRAMES.store(
            notice.depth.min(u16::MAX as usize) as u16,
            Ordering::Release,
        );
        UI_REFRESH.signal(());
    }

    fn queue_emptied(&mut self) {
        QUEUED_FRAMES.store(0, Ordering::Release);
        UI_REFRESH.signal(());
    }

    fn hosted_changed(&mut self, hosted: bool) {
        HOSTED.store(hosted, Ordering::Release);
        UI_REFRESH.signal(());
    }

    #[cfg(feature = "battery-adc-rail")]
    fn note_transmit_load(&mut self) {
        note_external_load();
    }

    async fn persist_identity(&mut self, bytes: &[u8]) -> Result<(), ()> {
        self.identity_store.persist(bytes).await
    }

    async fn clear_identity(&mut self) -> Result<(), ()> {
        self.identity_store.clear().await
    }

    #[cfg(feature = "communicator")]
    async fn persist_lists(&mut self, record: Option<&[u8]>) -> Result<(), ()> {
        heap::in_psram(|| self.chats.keep_device_lists(record)).map_err(|_| ())
    }

    #[cfg(feature = "communicator")]
    async fn load_limits(&mut self, out: &mut [u8]) -> Option<usize> {
        let record = self.boot_limits.take()?;
        out.get_mut(..record.len())?.copy_from_slice(&record);
        Some(record.len())
    }

    /// Kept in a journal of its own, as the identity is: only a factory
    /// reset, which erases the whole partition, ever takes it away.
    #[cfg(feature = "communicator")]
    async fn persist_limits(&mut self, record: Option<&[u8]>) -> Result<(), ()> {
        match record {
            Some(record) => self.limits_store.persist(record).await,
            None => self.limits_store.clear().await,
        }
    }

    async fn clear_counters(&mut self) {
        clear_node_counters(self.node_counters).await;
    }

    fn fill_secret(&mut self, secret: &mut [u8; 32]) -> Result<(), ()> {
        // TRNG-seeded ChaCha12 CSPRNG (seeded while the RF subsystem
        // was known-live at boot); infallible once seeded.
        rand_core::RngCore::fill_bytes(&mut self.identity_rng, secret);
        Ok(())
    }

    #[cfg(feature = "battery-telemetry")]
    async fn sample_battery(&mut self) -> Result<umsh_ulcp::battery::BatteryStatus, ()> {
        sample_battery_snapshot().await
    }
    #[cfg(feature = "board-tlora-pager")]
    async fn sample_battery_group(
        &mut self,
        fields: umsh_ulcp::battery_diagnostics::Fields,
    ) -> umsh_ulcp::battery_diagnostics::Sample {
        pager::sample_battery_group(fields).await
    }

    #[cfg(feature = "ulcp-i2c")]
    async fn i2c_transfer(
        &mut self,
        request: umsh_ulcp::i2c::TransferRequest<'_>,
        out: &mut [u8],
    ) -> Result<usize, Status> {
        self.i2c.transfer(request, out).await
    }

    #[cfg(feature = "ulcp-i2c")]
    async fn i2c_scan(
        &mut self,
        request: umsh_ulcp::i2c::ScanRequest,
        out: &mut [u8],
    ) -> Result<usize, Status> {
        self.i2c.scan(request, out).await
    }

    #[cfg(feature = "wall-clock")]
    async fn read_time(&mut self) -> Option<u32> {
        umsh_hal::wall_clock::now()
    }

    /// A host wrote `PROP_TIME`. An operator outranks every other
    /// source, and a manual set is worth persisting: it goes to the
    /// hardware RTC too, where there is one, so the board wakes up with it.
    ///
    /// The empty write returns the wall clock to not knowing. The RTC
    /// keeps its time—"the host cleared the clock" is a statement
    /// about the running device, not an instruction to destroy the
    /// hardware clock's state—so the next boot restores from it.
    #[cfg(feature = "wall-clock")]
    async fn apply_time(&mut self, epoch: Option<u32>) {
        match epoch {
            Some(seconds) => {
                umsh_hal::wall_clock::set_manual(seconds);
                #[cfg(feature = "external-rtc")]
                if let Some(rtc) = self.rtc {
                    rtc_writeback(rtc, seconds).await;
                }
            }
            None => umsh_hal::wall_clock::clear(),
        }
        // The clock appearing or vanishing is a visible change the user
        // asked for, so redraw now rather than at whatever the next
        // event happens to be.
        UI_REFRESH.signal(());
    }

    /// The receiver's current view. Cached by the runtime rather than
    /// re-read from the receiver, because "what did it last say" is the
    /// only question a UART emitting one cycle a second can answer
    /// promptly.
    #[cfg(feature = "gnss")]
    async fn sample_gnss(&mut self) -> Result<umsh_ulcp::gnss::GnssSnapshot, ()> {
        Ok(umsh_ulcp_runtime::gnss::snapshot())
    }

    /// Everything this board publishes unasked, on one select arm.
    ///
    /// The driver has exactly one, because a hook per property would
    /// need one `&mut self` borrow apiece. The Bluetooth transport's
    /// sources need no board hardware, so they ride here on every board,
    /// GNSS or not, while [`sensor_event`](Self::sensor_event) keeps the
    /// sources that do vary by board behind their own features.
    async fn publish_event(&mut self) -> driver::PublishEvent {
        let sensors = async {
            match select(self.sensor_event(), ble::event()).await {
                Either::First(event) | Either::Second(event) => event,
            }
        };
        #[cfg(feature = "wifi")]
        {
            #[cfg(feature = "bridge-client")]
            let events = async {
                match select(wifi::event(), bridge::event()).await {
                    Either::First(event) | Either::Second(event) => event,
                }
            };
            #[cfg(not(feature = "bridge-client"))]
            let events = wifi::event();
            match select(sensors, events).await {
                Either::First(event) | Either::Second(event) => event,
            }
        }
        #[cfg(not(feature = "wifi"))]
        sensors.await
    }

    async fn apply_pairing_pin(&mut self, pin: Option<u32>) -> bool {
        ble::apply_pairing_pin(pin).await
    }

    async fn clear_ble_bonds(&mut self, reply_over_ble: bool) -> bool {
        ble::clear_bonds(reply_over_ble).await
    }

    async fn set_ble_pairing(&mut self, open: bool) -> bool {
        ble::set_pairing(open).await
    }

    async fn factory_reset(&mut self) -> ! {
        debug_log(format_args!("FACTORY RESET: erasing storage + reboot"));
        // Commanded over the mesh, the MAC acknowledgment of the request
        // is still in the TX queue; let it out so the administrator hears
        // the command landed. The counter flush that rides along is
        // erased below, which is fine—a factory-fresh device has no
        // admins left to replay at.
        device_node::quiesce_for_reboot().await;
        // Every journal lives in the `umsh` partition, the chats in their
        // own: erased, both remount factory-fresh. The whole partitions,
        // not the pages in use, so a journal added later is covered too.
        // Nothing yields from here to the reset, so no task writes behind
        // the erase. Best-effort: there is no host left to report a
        // failure to.
        let erase = |span: &core::ops::Range<u32>| {
            if let Err(error) = self.flash.with(|driver| driver.erase(span.start, span.end)) {
                debug_log(format_args!(
                    "FACTORY RESET: erasing 0x{:06x}: {error:?}",
                    span.start
                ));
            }
        };
        erase(&self.partition);
        #[cfg(feature = "communicator")]
        erase(&self.chat_partition);
        esp_hal::system::software_reset()
    }

    async fn reboot(&mut self) -> ! {
        // Settle the mesh first: air the MAC acknowledgment that answers
        // a mesh-commanded reboot, and force the frame counters to
        // flash. Without the flush, the boundary that admitted the
        // reboot command dies with the RAM it lives in, and the
        // administrator's retries are accepted again after boot—one
        // reboot per retry.
        device_node::quiesce_for_reboot().await;
        // A plain restart: every journal in the `umsh` partition stays
        // where it is and the board remounts from it on the way back up.
        debug_log(format_args!("REBOOT: restarting"));
        esp_hal::system::software_reset()
    }

    fn set_ble_enabled(&mut self, enabled: bool) {
        ble::set_enabled(enabled);
    }

    fn set_advertising_allowed(&mut self, allowed: bool) {
        ble::set_advertising_allowed(allowed);
    }

    async fn publish_device_name(&mut self, name: &str) {
        let bytes = name.as_bytes();
        let mut current = DEVICE_NAME.lock().await;
        let was_ready = DEVICE_NAME_READY.swap(true, Ordering::AcqRel);
        if was_ready && current.as_slice() == bytes {
            return;
        }
        current.clear();
        if current.extend_from_slice(bytes).is_ok() {
            ble::device_name_changed();
            device_node::set_device_name(bytes);
            UI_REFRESH.signal(());
        }
    }

    fn boot_settings_ready(&mut self) {
        ble::boot_settings_ready();
    }

    fn publish_dev_domain(&mut self, snapshot: driver::DevDomainSnapshot) {
        // The zone and the positioning policy ride the device-domain
        // mirror, so a host write, a boot restore, and a `CMD_RST` all
        // reach the clock and the receiver by the same path—and
        // neither needs anything to remember to push it.
        #[cfg(feature = "wall-clock")]
        {
            umsh_hal::wall_clock::set_tz_rule(snapshot.tz_rule);
            umsh_hal::wall_clock::set_hour24(snapshot.time_24h);
        }
        #[cfg(feature = "gnss")]
        umsh_ulcp_runtime::gnss::configure(
            snapshot.gnss_enabled,
            umsh_ulcp_runtime::gnss::Policy {
                trust_time: snapshot.gnss_time_trust,
                update_identity: snapshot.gnss_ident_update,
                identity_precision: snapshot.gnss_ident_precision,
            },
            !snapshot.ident_location.is_empty(),
        );
        #[cfg(all(feature = "board-tlora-pager", not(feature = "motion-qualification")))]
        pager::motion::SERVICE.request(
            umsh_motion::service::Consumer::Display,
            snapshot.display_motion_wake_enabled,
        );
        device_node::publish_snapshot(snapshot);
        // Every switch the settings menu shows is read back out of the
        // mirrors this call has just finished writing, so this is the one
        // place that can honestly say they moved. A host write, a boot
        // restore, a `CMD_RST` and a press on the panel all arrive here,
        // which is why none of them has to remember to raise it for
        // itself. `UI_REFRESH` never lights a dark panel—the press that
        // caused this already did.
        UI_REFRESH.signal(());
    }

    fn trace(&mut self, args: core::fmt::Arguments<'_>) {
        debug_log(args);
    }
}

// ─── Radio ───────────────────────────────────────────────────────────────

/// Owns the `lora_phy::LoRa` instance via the reconfigurable device
/// runner. TX uses MeshCore's 32-symbol SF7 preamble; RX acquisition is
/// the chip's own setting from its [`umsh_radio_loraphy::RadioProfile`],
/// as is `rx_strategy`, how it duty-cycles while `PROP_PHY_DUTY_CYCLED_RX`
/// is on. See `docs/sx1262-rx-duty-cycle-findings.md`.
///
/// The chip is initialized here, under a limit per attempt and retried on
/// a backoff; what is asked of the radio is answered meanwhile.
#[embassy_executor::task]
async fn radio_task(
    mut lora: board_radio::Radio,
    rx_preamble_symbols: u16,
    rx_strategy: umsh_radio_loraphy::RxStrategy,
) {
    umsh_radio_loraphy::bring_up(
        &mut lora,
        &RADIO_CH,
        &DEVICE_CTL,
        &umsh_hal::EmbassyClock,
        |error| match error {
            Some(error) => debug_log(format_args!("radio init FAILED (RF disabled): {error:?}")),
            None => debug_log(format_args!("radio init FAILED (RF disabled): timed out")),
        },
    )
    .await;
    umsh_radio_loraphy::device_runner(
        lora,
        &RADIO_CH,
        &DEVICE_CTL,
        rx_preamble_symbols,
        TX_PREAMBLE_SYMBOLS,
        rx_strategy,
        Some(&STATS),
        umsh_hal::EmbassyClock,
    )
    .await;
}

/// Logs the receive IRQ counts, cumulative since boot, when they change.
#[cfg(feature = "rx-irq-stats")]
#[embassy_executor::task]
async fn rx_irq_stats_task(rx_preamble_symbols: u16) {
    let mut last = None;
    loop {
        let now = umsh_radio_loraphy::irq_stats::RX_IRQ_STATS.snapshot();
        if last != Some(now) {
            now.log(rx_preamble_symbols, debug_log);
            last = Some(now);
        }
        Timer::after(Duration::from_secs(1)).await;
    }
}

/// Stands in for `radio_task` on a board whose radio driver could not be
/// built (its chip did not answer the board's probe), so a transmit, an
/// RSSI sample, or a temperature reading asked of it is answered rather
/// than waiting forever.
#[embassy_executor::task]
async fn radio_absent_task() {
    umsh_radio_loraphy::serve_absent(&RADIO_CH, &DEVICE_CTL, &umsh_hal::EmbassyClock, None).await;
}

/// Owns the real `RADIO_CH` bundle and multiplexes it across the
/// virtual per-client bundles (see `radio_mux`): per-client TX
/// completion routing plus RX fan-out to every client.
#[embassy_executor::task]
async fn radio_mux_task() {
    // What reaches the device node besides the air: the internet bridge's
    // tunnel, a point-to-point backhaul only the node hears, and the LAN
    // bearer, a shared medium the attached host hears as the device does.
    // Leaked rather than a `static`, which would need the ports' trait
    // objects to be `Sync`; it lives as long as the mux, which is forever.
    let attachments: [radio_mux::BridgeAttachment; BRIDGE_ATTACHMENTS] = [
        #[cfg(feature = "bridge-client")]
        radio_mux::BridgeAttachment {
            node: 1,
            port: &bridge::PORT,
            origin: umsh_hal::RxOrigin::Backhaul,
            session_hears: false,
        },
        #[cfg(feature = "lan-bearer")]
        radio_mux::BridgeAttachment {
            node: 1,
            port: &lan::PORT,
            origin: umsh_hal::RxOrigin::Bearer(umsh_hal::BearerId::LAN),
            session_hears: true,
        },
    ];
    radio_mux::radio_mux_with_bridge(
        &RADIO_CH,
        &MUX_CLIENTS,
        &radio_mux::MUX_MODE,
        Some(&STATS),
        alloc::boxed::Box::leak(alloc::boxed::Box::new(attachments)),
    )
    .await
}

const BRIDGE_ATTACHMENTS: usize =
    cfg!(feature = "bridge-client") as usize + cfg!(feature = "lan-bearer") as usize;

// ─── GNSS ────────────────────────────────────────────────────────────────

/// Drive the board's GNSS receiver.
///
/// The whole of the per-board GNSS code: the UART and the board's power
/// control, handed to the shared pump. An `#[embassy_executor::task]`
/// cannot be generic, which is the only reason this shim exists at all
///—the loop it delegates to lives in `umsh_gnss::pump` and is common
/// to both cargo workspaces.
///
/// The receiver stays powered down until `PROP_GNSS_ENABLED` says
/// otherwise, including on a board that has never been configured. It
/// is asked for the time at boot only on a board with `gnss-seeks-time`.
#[cfg(feature = "gnss")]
#[cfg(feature = "board-tbeam-supreme")]
type GnssRxPin = esp_hal::peripherals::GPIO9<'static>;
#[cfg(feature = "board-tbeam-supreme")]
type GnssTxPin = esp_hal::peripherals::GPIO8<'static>;
#[cfg(feature = "board-heltec-v4")]
type GnssRxPin = esp_hal::peripherals::GPIO39<'static>;
#[cfg(feature = "board-heltec-v4")]
type GnssTxPin = esp_hal::peripherals::GPIO38<'static>;
#[cfg(feature = "board-tlora-pager")]
type GnssRxPin = esp_hal::peripherals::GPIO4<'static>;
#[cfg(feature = "board-tlora-pager")]
type GnssTxPin = esp_hal::peripherals::GPIO12<'static>;
#[cfg(feature = "board-tdeck")]
type GnssRxPin = esp_hal::peripherals::GPIO44<'static>;
#[cfg(feature = "board-tdeck")]
type GnssTxPin = esp_hal::peripherals::GPIO43<'static>;

/// The rates the receiver may talk at. Where there is more than one, which
/// it uses is found by listening, the one it was last heard at first.
#[cfg(all(feature = "gnss", feature = "board-tdeck"))]
const GNSS_BAUDS: &[u32] = &board::GNSS_BAUDS;
#[cfg(all(feature = "gnss", not(feature = "board-tdeck")))]
const GNSS_BAUDS: &[u32] = &[board::GNSS_BAUD];

/// How long to listen at one rate for a sentence: a receiver sends at
/// least one a second.
#[cfg(feature = "gnss")]
const GNSS_LISTEN: Duration = Duration::from_millis(2_000);

/// How many times a power-up wakes the receiver and listens for it.
///
/// A wake sent while the receiver is still going into backup can go
/// unheard, and nothing else would wake it: it sleeps on, with the UART
/// silent and GNSS reading as on. A try that hears nothing takes long
/// enough for the receiver to settle before the next.
#[cfg(feature = "gnss")]
const GNSS_WAKE_TRIES: usize = 3;

/// How full the GNSS UART's 128-byte FIFO gets before it is drained.
///
/// Low, so that most of the FIFO is left for the time the executor spends
/// elsewhere: a frame's paint outlasts the 64 bytes the read buffer would
/// otherwise leave, at 38400 baud, and an overrun costs the cycle.
#[cfg(feature = "gnss")]
const GNSS_RX_THRESHOLD: u16 = 16;

/// The GNSS UART's configuration at `baud`.
#[cfg(feature = "gnss")]
fn gnss_uart_config(baud: u32) -> UartConfig {
    UartConfig::default()
        .with_baudrate(baud)
        .with_rx(esp_hal::uart::RxConfig::default().with_fifo_full_threshold(GNSS_RX_THRESHOLD))
}

#[cfg(feature = "gnss")]
#[embassy_executor::task]
async fn gnss_task(
    uart1: esp_hal::peripherals::UART1<'static>,
    rx: GnssRxPin,
    tx: GnssTxPin,
    control: board::gnss::Gnss,
) {
    let Some(enable) = umsh_ulcp_runtime::gnss::EnableSource::new() else {
        debug_log(format_args!("gnss: enable receiver already taken"));
        return;
    };
    let slot = core::cell::RefCell::new(GnssUartSlot {
        boot: Some((uart1, rx, tx)),
        open: None,
        baud: GNSS_BAUDS[0],
        #[cfg(feature = "gnss-uart-standby")]
        receiver: GnssReceiver::Unknown,
    });
    #[allow(unused_mut)]
    let mut power = GnssPower {
        inner: control,
        slot: &slot,
    };

    // With no clock that survived being switched off, the pump asks the
    // receiver for the time at boot, and again on request while the clock
    // is unset. On a T-Deck the receiver's backup domain is that clock; on
    // a board with an RTC, the receiver stands in for one that lost the
    // time. A clock operation, so gated on trust rather than
    // `PROP_GNSS_ENABLED`, and after the device domain so that trust is
    // the saved setting.
    #[cfg(feature = "gnss-seeks-time")]
    {
        umsh_ulcp_runtime::gnss::wait_configured().await;
        umsh_gnss::pump::run_seeking_time(
            GnssPort { slot: &slot },
            // A u-blox is asked for the time on the port it answers on.
            GnssPort { slot: &slot },
            power,
            enable,
            umsh_ulcp_runtime::gnss::FixSink,
            Delay,
            GnssAwake(core::cell::RefCell::new(None)),
            GnssClock {
                schedule: umsh_gnss::pump::SeekSchedule::new(),
            },
        )
        .await
    }

    #[cfg(not(feature = "gnss-seeks-time"))]
    umsh_gnss::pump::run(
        GnssPort { slot: &slot },
        power,
        enable,
        umsh_ulcp_runtime::gnss::FixSink,
        Delay,
        GnssAwake(core::cell::RefCell::new(None)),
    )
    .await
}

/// Asks for the time to be sought again: the interface was unlocked,
/// so whoever holds the device may have taken it under open sky.
#[cfg(feature = "gnss-seeks-time")]
static SEEK_TIME: embassy_sync::signal::Signal<CriticalSectionRawMutex, ()> =
    embassy_sync::signal::Signal::new();

/// Ask the GNSS task to seek the time, if the clock is unset and
/// positioning, whose fixes would set it, is off. [`GnssClock`] decides
/// whether the ask is worth a seek.
#[cfg(feature = "gnss-seeks-time")]
#[cfg_attr(not(feature = "communicator"), allow(dead_code))]
fn seek_time() {
    if !umsh_hal::wall_clock::is_set() && !umsh_ulcp_runtime::gnss::enabled() {
        SEEK_TIME.signal(());
    }
}

/// When the GNSS task seeks the time: while the clock is unset, the
/// receiver's time is trusted, and any RTC has lost the time, at boot and
/// on [`seek_time`], no sooner than the backoff after a seek that found
/// nothing allows.
#[cfg(feature = "gnss-seeks-time")]
struct GnssClock {
    schedule: umsh_gnss::pump::SeekSchedule,
}

#[cfg(feature = "gnss-seeks-time")]
impl umsh_gnss::pump::Clock for GnssClock {
    fn wanted(&mut self) -> bool {
        // An RTC that holds the time restores the clock at boot, and one
        // that holds it while the clock is unset was cleared by a host,
        // which is not a time worth powering a receiver up to replace.
        #[cfg(feature = "external-rtc")]
        let lost = RTC_LOST.load(Ordering::Relaxed);
        #[cfg(not(feature = "external-rtc"))]
        let lost = true;
        lost && !umsh_hal::wall_clock::is_set()
            && umsh_ulcp_runtime::gnss::policy().trust_time
            && self.schedule.allows(Instant::now().as_millis())
    }

    async fn requested(&mut self) {
        SEEK_TIME.wait().await;
    }

    fn forget_requests(&mut self) {
        SEEK_TIME.reset();
    }

    fn found(&mut self, reading: &umsh_gnss::pump::RtcReading) {
        if let Some(answer) = reading.answer {
            debug_log(format_args!(
                "gnss: NAV-TIMEUTC valid {:#04x}, tAcc {} ns",
                answer.valid, answer.accuracy_ns
            ));
        }
        let epoch = reading.time.and_then(|at| at.to_unix());
        match epoch {
            // Announced like a fix's time, which carries it to a host
            // and writes it back to any RTC.
            Some(epoch) => {
                let update = umsh_ulcp_runtime::gnss::offer_time(
                    epoch,
                    umsh_hal::wall_clock::TimeSource::GnssRtc,
                    umsh_ulcp_runtime::gnss::policy().trust_time,
                );
                debug_log(format_args!("gnss: receiver time {:?}", update));
            }
            None => debug_log(format_args!("gnss: receiver had no time")),
        }
        self.schedule
            .record(epoch.is_some(), Instant::now().as_millis());
    }
}

/// The wake lock the pump holds when it has gone too long without a fix
/// ([`umsh_gnss::pump::QUIET_MS`]), until the next one or for at most
/// [`umsh_gnss::pump::LISTEN_MS`]. Light sleep stops the UART, so the
/// receiver's output is otherwise heard only while the board is awake for
/// some other reason.
#[cfg(feature = "gnss")]
struct GnssAwake(core::cell::RefCell<Option<esp_hal::rtc_cntl::WakeLock>>);

#[cfg(feature = "gnss")]
impl umsh_gnss::pump::Awake for GnssAwake {
    fn hold(&self) {
        self.0
            .borrow_mut()
            .get_or_insert_with(esp_hal::rtc_cntl::WakeLock::new);
    }

    fn release(&self) {
        self.0.borrow_mut().take();
    }
}

/// The GNSS UART, open while the receiver is powered.
///
/// Closed with the receiver, so that its pins float rather than feed the
/// unpowered module. Open, it does not keep the board awake: the pump
/// takes a wake lock of its own when it needs to hear the receiver.
#[cfg(feature = "gnss")]
struct GnssUartSlot {
    /// The real peripherals, consumed by the first open; later opens
    /// steal (see `open_port`).
    boot: Option<(esp_hal::peripherals::UART1<'static>, GnssRxPin, GnssTxPin)>,
    open: Option<Uart<'static, Async>>,
    /// The rate the receiver was last heard at, or the first to try.
    baud: u32,
    #[cfg(feature = "gnss-uart-standby")]
    receiver: GnssReceiver,
}

#[cfg(feature = "gnss")]
impl GnssUartSlot {
    fn open_port(&mut self) {
        if self.open.is_some() {
            return;
        }
        let (uart1, rx, tx) = self.boot.take().unwrap_or_else(|| {
            // SAFETY: the previous driver was dropped by `close_port`, and
            // the slot (single-task, behind one `RefCell`) is the sole
            // place it is ever (re)constructed.
            unsafe {
                (
                    esp_hal::peripherals::UART1::steal(),
                    GnssRxPin::steal(),
                    GnssTxPin::steal(),
                )
            }
        });
        self.open = Some(
            Uart::new(uart1, gnss_uart_config(self.baud))
                .unwrap()
                .with_rx(rx)
                .with_tx(tx)
                .into_async(),
        );
    }

    fn close_port(&mut self) {
        let Some(uart) = self.open.take() else {
            return;
        };
        // The pump has canceled its pending read before reaching here.
        // Leave async mode explicitly so its interrupt is retired before
        // the driver is.
        drop(uart.into_blocking());
        // Dropping the driver leaves GPIO's output latch/pull state
        // intact. Float both lines so they cannot feed the disabled rail.
        // SAFETY: the driver no longer owns these pins, and this
        // single-task slot is their only owner across GNSS cycles.
        unsafe {
            drop(Input::new(GnssRxPin::steal(), InputConfig::default()));
            #[cfg(not(feature = "gnss-uart-standby"))]
            drop(Input::new(GnssTxPin::steal(), InputConfig::default()));
            // There is no rail to feed, and a parked receiver wakes on
            // any edge at its RX: hold the line at idle instead.
            #[cfg(feature = "gnss-uart-standby")]
            drop(Output::new(
                GnssTxPin::steal(),
                Level::High,
                OutputConfig::default(),
            ));
        }
    }
}

/// What is known of a receiver driven only over its UART.
#[cfg(feature = "gnss-uart-standby")]
#[derive(Clone, Copy)]
enum GnssReceiver {
    /// Nothing yet this boot: whatever ran before may have parked it.
    Unknown,
    /// Sent the wake byte.
    Awake,
    /// Sent the backup request, or listened for and not heard.
    Parked,
}

/// The pump's `Read` half over the slot. The `RefMut` is held across
/// the read await, which is sound here because everything touching the
/// slot runs sequentially inside `gnss_task`: `power_off` can only
/// borrow after the pump has dropped the read future it was selecting
/// on.
#[cfg(feature = "gnss")]
struct GnssPort<'a> {
    slot: &'a core::cell::RefCell<GnssUartSlot>,
}

#[cfg(feature = "gnss")]
impl embedded_io_async::ErrorType for GnssPort<'_> {
    type Error = <Uart<'static, Async> as embedded_io_async::ErrorType>::Error;
}

#[cfg(feature = "gnss")]
impl embedded_io_async::Read for GnssPort<'_> {
    async fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let mut slot = self.slot.borrow_mut();
        let Some(uart) = slot.open.as_mut() else {
            // Powered down: the pump reads 0 as a closed stream and
            // backs off rather than spinning.
            return Ok(0);
        };
        embedded_io_async::Read::read(uart, buf).await
    }
}

/// The boot read's questions, asked between its reads.
#[cfg(feature = "gnss-seeks-time")]
impl umsh_gnss::pump::Ask for GnssPort<'_> {
    async fn ask(&mut self, query: &[u8]) {
        gnss_send(self.slot, query).await;
    }
}

/// The pump's `Power` half: the board's rail/wake sequencing wrapped
/// with the UART's lifecycle.
#[cfg(feature = "gnss")]
struct GnssPower<'a> {
    inner: board::gnss::Gnss,
    slot: &'a core::cell::RefCell<GnssUartSlot>,
}

#[cfg(feature = "gnss")]
impl umsh_gnss::pump::Power for GnssPower<'_> {
    async fn power_on(&mut self) {
        self.slot.borrow_mut().open_port();
        self.inner.power_on().await;
        #[cfg(feature = "gnss-uart-standby")]
        {
            self.slot.borrow_mut().receiver = GnssReceiver::Awake;
        }
        for _ in 0..GNSS_WAKE_TRIES {
            #[cfg(feature = "gnss-uart-standby")]
            gnss_send(self.slot, &[umsh_gnss::ubx::WAKE]).await;
            if GNSS_BAUDS.len() == 1 || find_gnss_baud(self.slot).await {
                break;
            }
        }
    }

    async fn power_off(&mut self) {
        #[cfg(feature = "gnss-uart-standby")]
        self.park().await;
        self.inner.power_off().await;
        self.slot.borrow_mut().close_port();
    }
}

#[cfg(feature = "gnss-uart-standby")]
impl GnssPower<'_> {
    /// Sends the receiver the backup request. When nothing says whether it
    /// is awake, it is listened for first, since the request is itself a
    /// wake to a receiver that something before this boot parked.
    async fn park(&mut self) {
        let receiver = self.slot.borrow().receiver;
        let awake = match receiver {
            GnssReceiver::Awake => true,
            GnssReceiver::Parked => false,
            GnssReceiver::Unknown => {
                self.slot.borrow_mut().open_port();
                find_gnss_baud(self.slot).await
            }
        };
        if awake {
            gnss_send(self.slot, &umsh_gnss::ubx::BACKUP).await;
        }
        self.slot.borrow_mut().receiver = GnssReceiver::Parked;
    }
}

/// Writes `bytes` to the receiver and waits until the last has left the
/// line, so the port can close straight after. A failed write is dropped:
/// a receiver left unparked keeps running, as one with no standby would,
/// and an unasked question goes unanswered.
///
/// The `RefMut` is held across the writes, sound for the reason
/// [`GnssPort`] gives.
#[cfg(any(feature = "gnss-uart-standby", feature = "gnss-seeks-time"))]
#[allow(clippy::await_holding_refcell_ref)]
async fn gnss_send(slot: &core::cell::RefCell<GnssUartSlot>, bytes: &[u8]) {
    // Light sleep stops the UART mid-frame.
    let _awake = esp_hal::rtc_cntl::WakeLock::new();
    let mut slot = slot.borrow_mut();
    let Some(uart) = slot.open.as_mut() else {
        return;
    };
    if embedded_io_async::Write::write_all(uart, bytes)
        .await
        .is_ok()
    {
        _ = uart.flush_async().await;
    }
}

/// Listens for the receiver at each of [`GNSS_BAUDS`], the rate it was
/// last heard at first, and stays at the first that carries a sentence.
/// Hearing none, it stays at that first rate and listens again at the
/// next power-up: a receiver can be plugged in later. Returns whether it
/// heard one.
///
/// The `RefMut` is held across the reads, sound for the reason
/// [`GnssPort`] gives.
#[cfg(feature = "gnss")]
#[allow(clippy::await_holding_refcell_ref)]
async fn find_gnss_baud(slot: &core::cell::RefCell<GnssUartSlot>) -> bool {
    // Light sleep stops the UART: stay awake to hear it.
    let _awake = esp_hal::rtc_cntl::WakeLock::new();
    let mut slot = slot.borrow_mut();
    let last = slot.baud;
    let rates =
        core::iter::once(last).chain(GNSS_BAUDS.iter().copied().filter(|&baud| baud != last));
    for baud in rates {
        let Some(uart) = slot.open.as_mut() else {
            return false;
        };
        if uart.apply_config(&gnss_uart_config(baud)).is_err() {
            continue;
        }
        if hears_a_sentence(uart).await {
            if baud != last {
                debug_log(format_args!("gnss: receiver heard at {baud} baud"));
            }
            identify_gnss(uart).await;
            slot.baud = baud;
            return true;
        }
    }
    if let Some(uart) = slot.open.as_mut() {
        _ = uart.apply_config(&gnss_uart_config(last));
    }
    false
}

/// The receiver's name, once it has given one this boot.
#[cfg(feature = "gnss")]
static GNSS_RECEIVER: OnceLock<umsh_gnss::identify::Name> = OnceLock::new();

#[cfg(feature = "gnss")]
pub(crate) fn gnss_receiver() -> Option<&'static str> {
    GNSS_RECEIVER.try_get().map(|name| name.as_str())
}

/// Asks a receiver just heard what it is, once a boot. One that answers
/// neither query within [`GNSS_LISTEN`] stays unnamed.
#[cfg(feature = "gnss")]
async fn identify_gnss(uart: &mut Uart<'static, Async>) {
    if GNSS_RECEIVER.try_get().is_some() {
        return;
    }
    for query in umsh_gnss::identify::QUERIES {
        if embedded_io_async::Write::write_all(uart, query)
            .await
            .is_err()
        {
            return;
        }
    }
    let mut identifier = umsh_gnss::identify::Identifier::new();
    let mut buf = [0u8; 64];
    let deadline = Instant::now() + GNSS_LISTEN;
    loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            return;
        };
        match with_timeout(left, embedded_io_async::Read::read(uart, &mut buf)).await {
            Ok(Ok(read)) => {
                if let Some(name) = buf[..read].iter().find_map(|&byte| identifier.push(byte)) {
                    debug_log(format_args!("gnss: receiver is {}", name.as_str()));
                    _ = GNSS_RECEIVER.init(name);
                    return;
                }
            }
            Ok(Err(_)) => Timer::after_millis(u64::from(umsh_gnss::pump::ERROR_BACKOFF_MS)).await,
            Err(_) => return,
        }
    }
}

/// Whether a whole, checksummed sentence arrives within [`GNSS_LISTEN`].
#[cfg(feature = "gnss")]
async fn hears_a_sentence(uart: &mut Uart<'static, Async>) -> bool {
    let mut assembler = umsh_gnss::nmea::Assembler::new();
    let mut buf = [0u8; 64];
    let deadline = Instant::now() + GNSS_LISTEN;
    loop {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        match with_timeout(left, embedded_io_async::Read::read(uart, &mut buf)).await {
            Ok(Ok(read)) => {
                if buf[..read]
                    .iter()
                    .any(|&byte| assembler.push(byte).is_some())
                {
                    return true;
                }
            }
            // At the wrong rate, framing errors are what is heard, and
            // the next read can fail at once: pause, so this never holds
            // the executor.
            Ok(Err(_)) => Timer::after_millis(u64::from(umsh_gnss::pump::ERROR_BACKOFF_MS)).await,
            Err(_) => return false,
        }
    }
}

// ─── Wired transport (UART0 or native USB-Serial-JTAG) ───────────────────

/// The native USB port's halves. A UART is served by
/// [`uart_host_task`] instead.
#[cfg(feature = "wired-usb-serial-jtag")]
type WiredTx = UsbSerialJtagTx<'static, Async>;
#[cfg(feature = "wired-usb-serial-jtag")]
type WiredRx = UsbSerialJtagRx<'static, Async>;

/// How long one wired write may sit in a FIFO nobody drains. The
/// USB-Serial-JTAG FIFO only empties while a host has the port open, so
/// an unplugged cable turns every write into a stall; bounding it keeps
/// the output queue draining (frames are dropped instead) and the
/// session alive. A UART drains unconditionally and never comes near
/// this bound.
#[cfg(feature = "wired-usb-serial-jtag")]
const WIRED_WRITE_TIMEOUT: Duration = Duration::from_millis(500);

/// Write all of `bytes`, best-effort. Returns false when the host
/// stopped draining—the caller abandons the rest of the frame, since
/// half an HDLC frame is worth less than nothing.
#[cfg(feature = "wired-usb-serial-jtag")]
async fn wired_write_all(tx: &mut WiredTx, bytes: &[u8]) -> bool {
    let mut sent = 0;
    while sent < bytes.len() {
        match with_timeout(
            WIRED_WRITE_TIMEOUT,
            embedded_io_async::Write::write(tx, &bytes[sent..]),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => sent += n,
            _ => return false,
        }
    }
    true
}

/// Writes `parts` as one line of marked text, which an HDLC-Lite host
/// skips and a serial terminal shows.
#[cfg(feature = "wired-usb-serial-jtag")]
async fn wired_write_text(tx: &mut WiredTx, parts: &[&[u8]]) -> bool {
    let mut octets = hdlc::TextOctets::new(parts);
    let mut chunk = [0u8; 64];
    loop {
        let len = chunk
            .iter_mut()
            .zip(&mut octets)
            .map(|(slot, octet)| *slot = octet)
            .count();
        if len == 0 {
            return true;
        }
        if !wired_write_all(tx, &chunk[..len]).await {
            return false;
        }
    }
}

/// The wired host link on a board whose USB socket reaches a UART
/// through a bridge: one task for both directions, framed with HDLC-Lite
/// and paced by the host's XON and XOFF under `PROP_UART_WINDOW`.
///
/// A UART bridge cannot tell when a host goes away, so the wired
/// attachment persists from the first valid frame. A board nobody
/// serials into stays detached and operates autonomously (queueing and
/// delegated acknowledgment). Displacement by a BLE attach is observed
/// as a foreign `SESSION_GEN` bump, which re-arms the lazy attach, so a
/// displaced serial host reclaims the session with its next frame.
#[cfg(not(feature = "wired-usb-serial-jtag"))]
#[embassy_executor::task]
async fn uart_host_task(uart: Uart<'static, Async>, panic_report: Option<heapless::String<128>>) {
    // A host can write at any moment and light sleep stops the UART, so
    // a board with a wired UART stays awake for as long as it listens.
    let _awake = esp_hal::rtc_cntl::WakeLock::new();
    let (mut rx, mut tx) = uart.split();
    let mut inbound = UartHostIn {
        local_generation: SESSION_GEN.load(Ordering::Acquire),
        own_attach_pending: false,
        attached: false,
    };
    let mut outbound = UartHostOut {
        panic_report,
        sending: None,
    };
    uart_link::run::<_, _, _, _, _, { hdlc::decoder_capacity(FRAME_IN_MAX) }, UART_RUN_MAX>(
        &mut rx,
        &mut tx,
        &mut inbound,
        &mut outbound,
        &uart_link::WINDOW,
        &(),
    )
    .await
}

/// The application wired to the device's own interface, served on its
/// UART beside whatever host is attached (spec §The Device's Own
/// Interface).
///
/// The board light-sleeps while the link listens (spec §Waking a Device
/// on a UART). Three rising edges on RX wake it, which the application's
/// wake preamble supplies, and a receive interrupt at every octet brings
/// the first one after the wake to the link at once: otherwise the idle
/// hook could sleep again before the link takes its wake lock, and spend
/// more of the preamble.
#[cfg(feature = "ulcp-uart")]
#[embassy_executor::task]
async fn application_uart_task(uart: Uart<'static, Async>) {
    let (mut rx, mut tx) = uart.split();
    // UART0 can wake this chip, and three edges is the fewest it counts.
    rx.enable_wakeup(&esp_hal::uart::WakeupConfig::default())
        .unwrap();
    let awake = UartAwake(core::cell::RefCell::new(None));
    uart_link::serve_device(&mut rx, &mut tx, &DEVICE_LINK, &INPUT_CH, &awake).await
}

/// The wake lock the application UART's link holds while it needs the
/// board awake.
#[cfg(feature = "ulcp-uart")]
struct UartAwake(core::cell::RefCell<Option<esp_hal::rtc_cntl::WakeLock>>);

#[cfg(feature = "ulcp-uart")]
impl uart_link::Awake for UartAwake {
    fn hold(&self) {
        self.0
            .borrow_mut()
            .get_or_insert_with(esp_hal::rtc_cntl::WakeLock::new);
    }

    fn release(&self) {
        self.0.borrow_mut().take();
    }
}

/// The longest run the UART host link sends at once: a frame, with
/// marked text ahead of it on a board that reports its input power.
#[cfg(not(feature = "wired-usb-serial-jtag"))]
const UART_RUN_MAX: usize = WIRE_MAX + 2 * 256;

/// Encode `parts` as one line of marked text into `wire`, cut short if
/// it does not fit; the next frame's flag ends it either way.
#[cfg(not(feature = "wired-usb-serial-jtag"))]
fn text_run(parts: &[&[u8]], wire: &mut [u8]) -> usize {
    wire.iter_mut()
        .zip(hdlc::TextOctets::new(parts))
        .map(|(slot, octet)| *slot = octet)
        .count()
}

/// The host output queue, as the UART link sees it.
#[cfg(not(feature = "wired-usb-serial-jtag"))]
struct UartHostOut {
    /// The previous boot's panic message, sent first as marked text. A
    /// host skips it; a person reads it with a serial terminal.
    panic_report: Option<heapless::String<128>>,
    /// The session generation of the frame being sent; `None` for text,
    /// which belongs to no session.
    sending: Option<u32>,
}

/// The host input, as the UART link sees it.
#[cfg(not(feature = "wired-usb-serial-jtag"))]
struct UartHostIn {
    /// The generation this link last saw.
    local_generation: u32,
    /// True while this link's own lazy attach is still unprocessed: the
    /// single generation bump it causes must not reset the decoder,
    /// because the octets in flight belong to the very session being
    /// attached. Any other movement is a displacement.
    own_attach_pending: bool,
    /// Whether the link attached and was not displaced since; keeps one
    /// read's frames from attaching more than once (each attach bumps the
    /// generation and would void the answer to the frame before).
    attached: bool,
}

#[cfg(not(feature = "wired-usb-serial-jtag"))]
impl uart_link::UartOutbound for UartHostOut {
    async fn next(&mut self, wire: &mut [u8]) -> usize {
        if let Some(report) = self.panic_report.take() {
            self.sending = None;
            return text_run(&[b"[PREV PANIC]: ", report.as_bytes(), b"\r\n"], wire);
        }
        loop {
            #[cfg(feature = "debug-log")]
            let outbound = match select(OUT_CH.wired.receive(), DEBUG_CH.receive()).await {
                Either::First(outbound) => outbound,
                Either::Second(line) => {
                    self.sending = None;
                    return text_run(&[line.as_bytes()], wire);
                }
            };
            #[cfg(not(feature = "debug-log"))]
            let outbound = OUT_CH.wired.receive().await;
            if SESSION_GEN.load(Ordering::Acquire) != outbound.generation {
                continue;
            }
            #[allow(unused_mut)]
            let mut len = 0;
            #[cfg(feature = "input-gate")]
            if let Some(report) = input_gate::power_report() {
                len = text_run(&[report.as_bytes()], wire);
                input_gate::power_report_sent();
            }
            let Ok(frame_len) = hdlc::encode_frame(&outbound.frame, &mut wire[len..]) else {
                continue;
            };
            self.sending = Some(outbound.generation);
            return len + frame_len;
        }
    }

    fn current(&self) -> bool {
        self.sending
            .is_none_or(|generation| SESSION_GEN.load(Ordering::Acquire) == generation)
    }
}

#[cfg(not(feature = "wired-usb-serial-jtag"))]
impl uart_link::UartInbound for UartHostIn {
    async fn frame(&mut self, bytes: &[u8]) {
        if !self.attached {
            self.attached = true;
            self.own_attach_pending = true;
            INPUT_CH.send(InEvent::Attached(Transport::Usb)).await;
        }
        let mut frame = heapless::Vec::new();
        let _ = frame.extend_from_slice(bytes);
        INPUT_CH.send(InEvent::Frame(Transport::Usb, frame)).await;
    }

    async fn lost(&mut self) {
        // Before the lazy attach there is no session for it to end.
        if self.attached {
            debug_log(format_args!("wired frame lost"));
            INPUT_CH.send(InEvent::FrameLost(Transport::Usb)).await;
        }
    }

    fn resync(&mut self) -> bool {
        let generation = SESSION_GEN.load(Ordering::Acquire);
        if generation == self.local_generation {
            return false;
        }
        let own = core::mem::take(&mut self.own_attach_pending)
            && generation == self.local_generation.wrapping_add(1);
        self.local_generation = generation;
        if !own {
            // A BLE attach, or a racing burst: re-arm the lazy attach.
            self.attached = false;
        }
        !own
    }
}

/// The wired TX pump: HDLC-encode frames and write them out. Never
/// returns; the supervisor cancels it when VBUS drops.
#[cfg(feature = "wired-usb-serial-jtag")]
async fn output_pump(tx: &mut WiredTx, panic_report: Option<heapless::String<128>>) {
    // Emit the previous boot's panic message as marked text. HDLC hosts
    // skip it; humans read it with a serial terminal.
    // There is no reader handshake to wait for—it lands in the bridge
    // (or the bounded write drops it with no host attached), which is
    // the correct behavior for a serial console.
    if let Some(report) = panic_report {
        let _ = wired_write_text(tx, &[b"[PREV PANIC]: ", report.as_bytes(), b"\r\n"]).await;
    }
    loop {
        #[cfg(feature = "debug-log")]
        let outbound = match select(OUT_CH.wired.receive(), DEBUG_CH.receive()).await {
            Either::First(outbound) => outbound,
            Either::Second(line) => {
                let _ = wired_write_text(tx, &[line.as_bytes()]).await;
                continue;
            }
        };
        #[cfg(not(feature = "debug-log"))]
        let outbound = OUT_CH.wired.receive().await;
        if SESSION_GEN.load(Ordering::Acquire) != outbound.generation {
            continue;
        }
        #[cfg(feature = "input-gate")]
        if let Some(report) = input_gate::power_report() {
            if wired_write_text(tx, &[report.as_bytes()]).await {
                input_gate::power_report_sent();
            }
        }
        let mut wire = [0u8; WIRE_MAX];
        let Ok(len) = hdlc::encode_frame(&outbound.frame, &mut wire) else {
            continue;
        };
        for chunk in generation_checked(wire[..len].chunks(64), outbound.generation, || {
            SESSION_GEN.load(Ordering::Acquire)
        }) {
            if !wired_write_all(tx, chunk).await {
                break;
            }
        }
    }
}

/// The wired RX pump. Never returns; the supervisor cancels it when VBUS
/// drops, and the decoder state dies with it—a torn frame cannot outlive
/// the cable that carried it. Lazy attach and displacement work as on a
/// UART (see [`uart_host_task`]).
#[cfg(feature = "wired-usb-serial-jtag")]
async fn input_pump(rx: &mut WiredRx) {
    let mut decoder: hdlc::Decoder<{ hdlc::decoder_capacity(FRAME_IN_MAX) }> = hdlc::Decoder::new();
    let mut local_generation = SESSION_GEN.load(Ordering::Acquire);
    // True while this task's own lazy attach is still unprocessed: the
    // resulting single generation bump must not reset the decoder,
    // because the bytes in flight belong to the very session being
    // attached. Any other generation movement is a displacement and
    // resets as before.
    let mut own_attach_pending = false;
    // Local mirror of "we attached wired and were not displaced since";
    // suppresses duplicate attaches within one read batch (each attach
    // bumps the generation and would invalidate the previous command's
    // in-flight response).
    let mut wired_attached = false;
    loop {
        let generation = SESSION_GEN.load(Ordering::Acquire);
        if generation != local_generation {
            if own_attach_pending && generation == local_generation.wrapping_add(1) {
                own_attach_pending = false;
            } else {
                // Foreign session edge (BLE attach or a racing burst):
                // drop any half-decoded frame and re-arm lazy attach.
                decoder.reset();
                own_attach_pending = false;
                wired_attached = false;
            }
            local_generation = generation;
        }
        let mut packet = [0u8; 64];
        match embedded_io_async::Read::read(rx, &mut packet).await {
            Ok(0) => {}
            // A FIFO overflow or framing error loses whatever was in
            // flight, which ends the host's session (spec §Lost Frames);
            // the decoder resynchronizes on the next flag.
            Err(_) => {
                decoder.reset();
                if wired_attached {
                    INPUT_CH.send(InEvent::FrameLost(Transport::Usb)).await;
                }
            }
            Ok(len) => {
                for &byte in &packet[..len] {
                    let bytes = match decoder.push(byte) {
                        None => continue,
                        Some(Ok(bytes)) => bytes,
                        // Before the lazy attach there is no session for
                        // a damaged frame to end.
                        Some(Err(error)) => {
                            if wired_attached {
                                debug_log(format_args!("wired frame lost error={error:?}"));
                                INPUT_CH.send(InEvent::FrameLost(Transport::Usb)).await;
                            }
                            continue;
                        }
                    };
                    // Covers both first-ever contact and reclaiming
                    // the session after a BLE displacement (which
                    // cleared the flag via the generation check above;
                    // a BLE *detach* bumps nothing, but then wired was
                    // not displaced and the flag is still accurate).
                    if !wired_attached {
                        wired_attached = true;
                        own_attach_pending = true;
                        INPUT_CH.send(InEvent::Attached(Transport::Usb)).await;
                    }
                    let mut frame = heapless::Vec::new();
                    let _ = frame.extend_from_slice(bytes);
                    INPUT_CH.send(InEvent::Frame(Transport::Usb, frame)).await;
                }
            }
        }
    }
}

/// Owns the USB-Serial-JTAG driver for exactly as long as a USB host may
/// be on the wire ([`USB_PRESENT`]).
///
/// Both halves of the driver hold a `WakeLock` for their entire
/// lifetime—the peripheral cannot receive across light sleep—so a
/// driver that exists on battery is a driver that forbids sleep
/// forever. Keying its existence off host presence turns that lock into
/// policy: with a host the transport is up and the board never sleeps
/// (there is nothing to save), without one the transport does not exist
/// and its locks with it. Wired ULCP attach loses nothing—with no host
/// there is nobody on the other end of the pins.
#[cfg(feature = "wired-usb-serial-jtag")]
#[embassy_executor::task]
async fn wired_transport_task(
    usb: esp_hal::peripherals::USB_DEVICE<'static>,
    panic_report: Option<heapless::String<128>>,
) {
    let mut usb = Some(usb);
    let mut panic_report = panic_report;
    loop {
        if !USB_PRESENT.load(Ordering::Acquire) {
            USB_PRESENT_EDGE.wait().await;
            continue;
        }
        let device = usb.take().unwrap_or_else(|| {
            // SAFETY: the previous cycle's driver—the singleton's only
            // consumer—was dropped before this loop came back around,
            // and this task is the sole place the peripheral is ever
            // (re)constructed.
            unsafe { esp_hal::peripherals::USB_DEVICE::steal() }
        });
        let (mut rx, mut tx) = UsbSerialJtag::new(device).into_async().split();
        debug_log(format_args!("wired transport: up (host present)"));
        select3(
            output_pump(&mut tx, panic_report.take()),
            input_pump(&mut rx),
            async {
                loop {
                    USB_PRESENT_EDGE.wait().await;
                    if !USB_PRESENT.load(Ordering::Acquire) {
                        break;
                    }
                }
            },
        )
        .await;
        // Release the peripheral's wake locks before waiting for the
        // runtime. Detach must precede any new USB attach after replug;
        // the runtime ignores it if BLE already displaced this session.
        drop(rx);
        drop(tx);
        INPUT_CH.send(InEvent::Detached(Transport::Usb)).await;
        debug_log(format_args!("wired transport: down (no host)"));
    }
}

/// With a host present: how often its start-of-frame stream is checked,
/// and how many silent checks in a row mean it is gone.
#[cfg(feature = "wired-usb-serial-jtag")]
const USB_SOF_CHECK: Duration = Duration::from_millis(250);
#[cfg(feature = "wired-usb-serial-jtag")]
const USB_SOF_MISSES: u8 = 4;
/// With no host: how long each probe holds the chip awake to listen,
/// and how long it sleeps between probes.
#[cfg(feature = "usb-presence-sof")]
const USB_SOF_PROBE_WINDOW: Duration = Duration::from_millis(20);
#[cfg(feature = "usb-presence-sof")]
const USB_SOF_PROBE_PERIOD: Duration = Duration::from_secs(1);

/// Decides [`USB_PRESENT`] from the host's start-of-frame stream on a
/// board that cannot sense VBUS.
///
/// While a host is present the transport's wake locks keep the
/// controller clocked, so the stream is checked in place; a run of
/// silent checks (cable pulled, or bus suspended) declares the host
/// gone. With no host the chip may light-sleep, which stops the
/// controller's clock, so the bus is probed with the chip held awake
/// instead. A host that attaches meanwhile has reset the bus and keeps
/// sending frames while it retries the requests the sleeping controller
/// missed, so the next probe finds it.
#[cfg(feature = "usb-presence-sof")]
#[embassy_executor::task]
async fn usb_presence_task() {
    loop {
        if USB_PRESENT.load(Ordering::Acquire) {
            while !usb_sof_silent().await {}
            USB_PRESENT.store(false, Ordering::Release);
        } else {
            while !umsh_bsp_esp32::usb_sof::sample(USB_SOF_PROBE_WINDOW).await {
                Timer::after(USB_SOF_PROBE_PERIOD).await;
            }
            USB_PRESENT.store(true, Ordering::Release);
        }
        USB_PRESENT_EDGE.signal(());
    }
}

/// Whether the host's start-of-frame stream stays silent for
/// [`USB_SOF_MISSES`] checks in a row. Only meaningful while the chip is
/// awake, as the transport's wake locks keep it with a host present.
#[cfg(feature = "wired-usb-serial-jtag")]
async fn usb_sof_silent() -> bool {
    use umsh_bsp_esp32::usb_sof;
    for _ in 0..USB_SOF_MISSES {
        usb_sof::clear();
        Timer::after(USB_SOF_CHECK).await;
        if usb_sof::seen() {
            return false;
        }
    }
    true
}

/// The VBUS sensor's latest reading, for [`usb_vbus_task`] to confirm.
#[cfg(all(feature = "wired-usb-serial-jtag", not(feature = "usb-presence-sof")))]
static VBUS_SENSED: AtomicBool = AtomicBool::new(true);
/// The VBUS sensor reported no VBUS while [`USB_PRESENT`] was set.
#[cfg(all(feature = "wired-usb-serial-jtag", not(feature = "usb-presence-sof")))]
static VBUS_LOST: Signal<CriticalSectionRawMutex, ()> = Signal::new();

/// Feeds a VBUS sensor's reading into [`USB_PRESENT`], and returns
/// whether presence rose. Power arriving counts at once; power going
/// away is only a lead for [`usb_vbus_task`] to confirm.
#[cfg(all(feature = "wired-usb-serial-jtag", not(feature = "usb-presence-sof")))]
fn vbus_sensed(vbus: bool) -> bool {
    VBUS_SENSED.store(vbus, Ordering::Release);
    if vbus {
        let rose = !USB_PRESENT.swap(true, Ordering::AcqRel);
        if rose {
            USB_PRESENT_EDGE.signal(());
        }
        rose
    } else {
        if USB_PRESENT.load(Ordering::Acquire) {
            VBUS_LOST.signal(());
        }
        false
    }
}

/// Clears [`USB_PRESENT`] on a board that senses VBUS, once the USB
/// controller agrees that the host is gone.
///
/// Losing presence releases the transport's wake locks, and a host link
/// does not survive the light sleep that follows: the host gives up on
/// the silent device until the cable is replugged. One sensor reading is
/// too little to stake that on, so a reading of no VBUS is checked
/// against the host's start-of-frame stream, which the transport's locks
/// keep clocked. A host still sending frames is still there. A pulled
/// cable silences both at once, so a real unplug costs only the checks.
#[cfg(all(feature = "wired-usb-serial-jtag", not(feature = "usb-presence-sof")))]
#[embassy_executor::task]
async fn usb_vbus_task() {
    loop {
        VBUS_LOST.wait().await;
        if usb_sof_silent().await
            && !VBUS_SENSED.load(Ordering::Acquire)
            && USB_PRESENT.swap(false, Ordering::AcqRel)
        {
            USB_PRESENT_EDGE.signal(());
        }
    }
}

// ─── ULCP session ────────────────────────────────────────────────────────

/// Keep the large protocol storage out of the async task's initializer.
/// Without PSRAM, constructing it as an async local can make LLVM copy
/// the entire session through a stack temporary while spawning the task.
#[cfg(all(feature = "wifi", not(feature = "psram")))]
#[inline(never)]
fn internal_session(config: SessionConfig, boot_reason: Status) -> &'static mut Session {
    static SESSION: StaticCell<Session> = StaticCell::new();
    SESSION.init_with(|| {
        Session::new(
            config,
            boot_reason,
            CryptoEngine::new(SoftwareAes, SoftwareSha256),
        )
    })
}

/// Owns the framing-free protocol session: hosts the shared ULCP driver
/// (`umsh_ulcp_runtime::driver::run_with_storage`)—host frames, radio
/// receptions, transmit completions, and every session effect—over
/// this board's channel wiring and [`BoardDeviceEnv`] couplings.
/// The Pager and T-Deck need a separate constructor to bound main's frame. On T-Beam, keep
/// it inlined: a separate constructor adds a ~9 KiB frame between main and the
/// ~18 KiB future initializer, overflowing the stack despite each frame fitting.
#[embassy_executor::task]
#[cfg_attr(
    any(feature = "board-tlora-pager", feature = "board-tdeck"),
    inline(never)
)]
async fn device_task(
    boot: BootRecord,
    proto_store: SnapshotStore,
    boot_snapshot: Option<BootSnapshot>,
    identity_store: ProtoStore,
    boot_identity: Option<[u8; 32]>,
    identity_rng: IdentityRng,
    node_counters: &'static NodeCountersMutex,
    flash: &'static flash_store::Flash,
    partition: core::ops::Range<u32>,
    #[cfg(feature = "communicator")] limits_store: ProtoStore,
    #[cfg(feature = "communicator")] boot_limits: Option<LimitsRecord>,
    #[cfg(feature = "communicator")] chats: &'static communicator::Node,
    #[cfg(feature = "communicator")] chat_partition: core::ops::Range<u32>,
    #[cfg(feature = "external-rtc")] rtc: Option<&'static RtcMutex>,
    #[cfg(feature = "ulcp-i2c")] i2c: board::i2c::Buses,
    #[cfg(feature = "chip-esp32s3")] sens: esp_hal::peripherals::SENS<'static>,
    #[cfg(feature = "pmic-axp2101")] pmic: &'static SharedPmic,
) {
    // The retained hardware reset cause answers the first
    // PROP_LAST_STATUS query; attach itself never modifies it.
    let boot_reason = boot.status;
    let config = session_config(boot);
    #[cfg(feature = "ulcp-i2c")]
    let config = SessionConfig {
        i2c_devices: i2c.devices(),
        ..config
    };
    #[cfg(not(any(feature = "psram", feature = "wifi")))]
    let mut session = Session::new(
        config,
        boot_reason,
        CryptoEngine::new(SoftwareAes, SoftwareSha256),
    );
    #[cfg(not(any(feature = "psram", feature = "wifi")))]
    let (session, snapshot_storage) = (&mut session, &mut [0; umsh_ulcp_device::SNAPSHOT_MAX]);
    #[cfg(all(feature = "wifi", not(feature = "psram")))]
    let (session, snapshot_storage) = {
        static SNAPSHOT: StaticCell<[u8; umsh_ulcp_device::SNAPSHOT_MAX]> = StaticCell::new();
        (
            internal_session(config, boot_reason),
            SNAPSHOT.init_with(|| [0; umsh_ulcp_device::SNAPSHOT_MAX]),
        )
    };
    #[cfg(feature = "psram")]
    let (session, snapshot_storage) =
        (external::session(config, boot_reason), external::snapshot());
    // The chat store keeps the device lists, out of the snapshot; with
    // none kept, the groups are the ones a communicator starts out on.
    #[cfg(feature = "communicator")]
    {
        static STARTING_KEYS: StaticCell<[[u8; 32]; 2]> = StaticCell::new();
        let defaults =
            STARTING_KEYS.init(umsh_communicator::GroupCrypto::software().starting_keys());
        let kept = heap::in_psram(|| chats.device_lists(&mut snapshot_storage[..]))
            .ok()
            .flatten();
        session.hold_lists(defaults, kept);
    }
    driver::run_with_storage(
        session,
        snapshot_storage,
        boot_snapshot.as_deref(),
        boot_identity,
        DeviceRuntime {
            input: &INPUT_CH,
            radio: &SESSION_CH,
            ctl: &DEVICE_CTL,
            out: &OUT_CH,
            session_gen: &SESSION_GEN,
            #[cfg(any(feature = "communicator", feature = "ulcp-uart"))]
            device: Some(&DEVICE_LINK),
            #[cfg(not(any(feature = "communicator", feature = "ulcp-uart")))]
            device: None,
            snapshot: &SNAPSHOT_CTL,
        },
        BoardDeviceEnv {
            #[cfg(feature = "chip-esp32s3")]
            temperatures: temperature::sensors(
                umsh_bsp_esp32::temperature::TemperatureSensor::new(sens),
                #[cfg(feature = "pmic-axp2101")]
                pmic,
            ),
            proto_store,
            identity_store,
            identity_rng,
            node_counters,
            #[cfg(feature = "ulcp-i2c")]
            i2c,
            // The driver is the only receiver; the slot count is sized
            // for exactly that, so this cannot fail.
            #[cfg(feature = "battery-telemetry")]
            battery: BATTERY_ANNOUNCE
                .dyn_receiver()
                .expect("BATTERY_ANNOUNCE receiver slot"),
            #[cfg(feature = "gnss")]
            gnss_announce: umsh_ulcp_runtime::gnss::announcer()
                .expect("GNSS announcement receiver slot"),
            #[cfg(feature = "external-rtc")]
            rtc,
            flash,
            partition,
            #[cfg(feature = "communicator")]
            limits_store,
            #[cfg(feature = "communicator")]
            boot_limits,
            #[cfg(feature = "communicator")]
            chats,
            #[cfg(feature = "communicator")]
            chat_partition,
        },
    )
    .await
}

// ─── Button, status LED, power-off ───────────────────────────────────────

/// The user button (active low), resolved into gestures. A continuing
/// four-second hold powers the board off; the shorter gestures are the
/// panel's business ([`ui::gesture`]), and on a board with no panel a
/// press sends a check-in.
///
/// A gesture that begins once the panel has started to fade only brings
/// it back to full: against a dark panel the user cannot have meant to
/// act on something they could not see, and against a fading one the
/// press is the answer to the fade's own question. One that begins during
/// a locate alert cancels the alert instead—whoever found the board
/// meant to silence it. The power-off hold is the sole exception to
/// both, since a device that has gone dark still has to be
/// switchable-off.
#[embassy_executor::task]
#[cfg(not(feature = "input-gate"))]
async fn button_task(mut button: Input<'static>) {
    const DEBOUNCE: Duration = Duration::from_millis(30);
    let mut fsm = ButtonFsm::new(umsh_ux_display_tracker::button_timings());
    let mut gate = Gate::new();
    let mut pressed = button.is_low();
    loop {
        let event = {
            let now_ms = Instant::now().as_millis();
            let edge_fut = async {
                if pressed {
                    // Held: a release cannot be slept through anyway
                    // (the hold itself keeps deadlines short), but the
                    // level wake keeps the story uniform.
                    button.wait_for(Event::HighLevel).await;
                    umsh_bsp_esp32::jitter::sample();
                    Timer::after(DEBOUNCE).await;
                    ButtonEdge::Release
                } else {
                    // Idle park, often for the 60 s floor: wake-enabled
                    // so a press wakes the chip from light sleep
                    // instead of the wait pinning it awake.
                    button.wait_for(Event::LowLevel).await;
                    // When a finger arrives is nothing the chip's clock
                    // could have predicted.
                    umsh_bsp_esp32::jitter::sample();
                    Timer::after(DEBOUNCE).await;
                    ButtonEdge::Press
                }
            };
            let deadline = fsm.next_deadline().unwrap_or(now_ms.saturating_add(60_000));
            match select(edge_fut, Timer::at(Instant::from_millis(deadline))).await {
                Either::First(edge) => {
                    pressed = matches!(edge, ButtonEdge::Press);
                    if pressed {
                        // Latch the pre-wake screen state, read on the
                        // press edge—this task can park for a minute
                        // awaiting an edge, and the panel lapses dark
                        // during exactly such a park. Then wake on the
                        // press, not on the resolved gesture, so the
                        // panel is already lit while the user is still
                        // deciding what the press will become.
                        gate.set(
                            GateReason::ScreenFaded,
                            SCREEN_FADED.load(Ordering::Acquire),
                        );
                        gate.set(
                            GateReason::BootSplash,
                            BOOT_SPLASH_ACTIVE.load(Ordering::Acquire),
                        );
                        #[cfg(feature = "status-led")]
                        gate.set(GateReason::AlertActive, status_led::alert_active());
                        gate.on_press();
                        UI_WAKE.signal(());
                    }
                    fsm.on_edge(edge, Instant::now().as_millis())
                }
                Either::Second(()) => fsm.poll(Instant::now().as_millis()),
            }
        };

        if let Some(event) = event {
            match gate.disposition(event) {
                Disposition::ConsumedByWake | Disposition::Discard => {}
                // The session owns the alert; it answers with the
                // `set_alert` edge that stops the blink.
                Disposition::CancelAlert => INPUT_CH.send(InEvent::CancelAlert).await,
                Disposition::DismissSplash => UI_SPLASH_DISMISS.signal(()),
                Disposition::Deliver if matches!(event, ButtonEvent::VeryLong) => {
                    pressed = false;
                    fsm = ButtonFsm::new(umsh_ux_display_tracker::button_timings());
                    SHUTDOWN_REQUEST.signal(ShutdownCause::Asked);
                }
                Disposition::Deliver => ui::gesture(event).await,
            }
        }

        gate.settle(fsm.next_deadline().is_none());
    }
}

/// Longest the deep-sleep heartbeat parks between RWDT feeds: half of
/// [`WDT_TIMEOUT`], leaving the other half as the margin for a heartbeat
/// that runs late behind other work.
#[cfg(feature = "power-off-deep-sleep")]
const HEARTBEAT_FEED: Duration = Duration::from_secs(4);

/// How long a shutdown waits for the radio to go to sleep, beyond the time
/// its driver allows the longest frame at the current settings. Only a
/// radio that refuses to sleep takes this long, and the board turns off
/// regardless.
#[cfg(feature = "power-off-deep-sleep")]
const RADIO_STOP_SLACK: Duration = Duration::from_secs(10);

/// The RWDT feed, driving the status LED where there is one. Sharing one
/// task keeps the watchdog tied to something visibly alive: if the LED
/// stops, the reset follows.
///
/// It also owns the shutdown sequence, because it owns the `Rtc` that
/// deep sleep is entered through.
#[cfg(feature = "power-off-deep-sleep")]
#[embassy_executor::task]
async fn heartbeat_task(
    #[cfg(feature = "status-led")] mut led: status_led::StatusLed,
    mut rtc: Rtc<'static>,
    mut deep_sleep: esp_rtos::sleep::DeepSleep,
) -> ! {
    loop {
        rtc.rwdt.feed();
        // The idle heartbeat spends four seconds dark, so the shutdown
        // hold has to interrupt the wait rather than be noticed after it.
        let feed_by = Instant::now() + HEARTBEAT_FEED;
        #[cfg(feature = "status-led")]
        let wait = led.show_until(feed_by);
        #[cfg(not(feature = "status-led"))]
        let wait = Timer::at(feed_by);
        if let Either::First(cause) = select(SHUTDOWN_REQUEST.wait(), wait).await {
            shutdown(
                cause,
                #[cfg(feature = "status-led")]
                &mut led,
                &mut rtc,
                &mut deep_sleep,
            )
            .await;
        }
    }
}

/// Quiesce the board and enter deep sleep, waking on the user button.
///
/// Ordering matters at every step:
///
/// - The radio goes to chip sleep first. It is powered from the board's
///   main rail rather than from `Vext`, so it survives deep sleep and
///   would otherwise sit in receive and dominate the sleeping current.
/// - The display task renders its farewell and drops `Vext` on its own,
///   since it owns both, while the LED flashes its three; a bounded wait
///   keeps a wedged panel from stranding a board the user has asked to
///   turn off.
/// - The radio's sleep is waited for, since it finishes a frame it has
///   begun. Deep sleep sooner would leave the chip awake for as long as
///   the board is off, and take a front end's supply away under it.
/// - The wake source is armed only after the button is released.
///   Arming it under a still-held button wakes the board immediately
///   from the very press that put it to sleep.
///
/// Counter persistence needs nothing here: `MacHandle::next_event`
/// flushes it as it goes, so there is no buffered state to lose.
#[cfg(feature = "power-off-deep-sleep")]
async fn shutdown(
    cause: ShutdownCause,
    #[cfg(feature = "status-led")] led: &mut status_led::StatusLed,
    rtc: &mut Rtc<'static>,
    deep_sleep: &mut esp_rtos::sleep::DeepSleep,
) -> ! {
    debug_log(format_args!("shutdown: {cause:?}"));
    DEVICE_CTL.shutdown();
    #[cfg(feature = "status-led")]
    embassy_futures::join::join(ui::farewell(cause), led.power_off()).await;
    #[cfg(not(feature = "status-led"))]
    ui::farewell(cause).await;
    settle_saved_state().await;

    let frame_ms =
        umsh_hal::Radio::t_frame_ms(&umsh_radio_loraphy::LoraphyRadio::new(&RADIO_CH, 0));
    let give_up =
        Instant::now() + Duration::from_millis(2 * u64::from(frame_ms)) + RADIO_STOP_SLACK;
    while Instant::now() < give_up {
        rtc.rwdt.feed();
        if with_timeout(HEARTBEAT_FEED, DEVICE_CTL.wait_shutdown())
            .await
            .is_ok()
        {
            break;
        }
    }
    rtc.rwdt.feed();

    // `button_task` owns the button for the life of the board.
    // Temporarily duplicate its input to await release; neither handle
    // drives it. After the final await, arm low-power wake and enter deep
    // sleep without letting another task change the pin configuration.
    {
        let button = Input::new(
            unsafe { board::UserButtonPin::steal() },
            InputConfig::default().with_pull(Pull::Up),
        );
        // Feed the watchdog across the release wait: a user may lean on
        // the button for longer than its timeout, and rebooting the
        // board they just asked to switch off is the one outcome worse
        // than a slow shutdown.
        while button.is_low() {
            rtc.rwdt.feed();
            Timer::after_millis(50).await;
        }
        Timer::after_millis(50).await;
        rtc.rwdt.feed();
    }

    rtc.rwdt.disable();
    let mut wake = Input::new(
        unsafe { board::UserButtonPin::steal() },
        InputConfig::default().with_pull(Pull::Up),
    );
    wake.apply_wakeup_config(&esp_hal::gpio::WakeupConfig::default().with_low_power_path(true))
        .expect("the user button is an RTC GPIO");
    wake.listen(Event::LowLevel);
    // SAFETY: the radio has stopped, or never will, and nothing runs
    // between this and deep sleep, which ends in a reset.
    #[cfg(feature = "radio-front-end")]
    unsafe {
        board::power::hold_for_deep_sleep();
    }
    deep_sleep.deep_sleep();
}

/// The RWDT feed, with no LED behind it—this board's only LEDs belong
/// to the PMIC's charger and the receiver's PPS output.
///
/// It also owns the shutdown sequence, because it owns the `Rtc` whose
/// watchdog has to keep getting fed across the button-release wait.
#[cfg(feature = "pmic-axp2101")]
#[embassy_executor::task]
async fn heartbeat_task(mut rtc: Rtc<'static>, pmic: &'static SharedPmic) -> ! {
    loop {
        rtc.rwdt.feed();
        // Each feed is a timer wake that ends a light sleep, so it runs
        // as slow as the watchdog allows an awake board; the shutdown
        // signal still lands instantly through the timeout.
        if let Ok(cause) = with_timeout(
            Duration::from_secs(HEARTBEAT_FEED_SECS),
            SHUTDOWN_REQUEST.wait(),
        )
        .await
        {
            shutdown(cause, &mut rtc, pmic).await;
        }
    }
}

/// Quiesce the board and hand the power topology back to the PMIC—
/// "off" on this board is a PMIC power-off, not deep sleep, and the
/// POWER key brings it back with no firmware involved.
///
/// Ordering matters at every step:
///
/// - The radio goes to chip sleep first, so it stops transmitting
///   mid-frame before its rail is cut.
/// - The display task renders its farewell and switches the panel off;
///   a bounded wait keeps a wedged panel from stranding a board the
///   user has asked to turn off.
/// - The BOOT button must be released before the power-off: the PMIC
///   cuts DCDC1 while GPIO0 is held low, and a strapped-low GPIO0 at
///   the *next* power-on would drop the board into the ROM bootloader.
/// - The switched rails drop before the soft power-off so nothing is
///   back-powered through a peripheral bus during the down-ramp.
///
/// Counter persistence needs nothing here: `MacHandle::next_event`
/// flushes it as it goes, so there is no buffered state to lose. And if
/// the PMIC refuses the power-off, the abandoned RWDT resets the board
/// back to a running state—worse than off, better than wedged.
#[cfg(feature = "pmic-axp2101")]
async fn shutdown(cause: ShutdownCause, rtc: &mut Rtc<'static>, pmic: &'static SharedPmic) -> ! {
    debug_log(format_args!("shutdown: {cause:?}"));
    DEVICE_CTL.shutdown();
    ui::farewell(cause).await;
    settle_saved_state().await;

    // GPIO0 is stolen rather than handed over: `button_task` holds an
    // `Input` on it for the life of the board. Both uses are read-only,
    // nothing drives the pin, and this function never returns—so no
    // other task observes the duplicate.
    {
        let button = Input::new(
            unsafe { esp_hal::peripherals::GPIO0::steal() },
            InputConfig::default().with_pull(Pull::Up),
        );
        // Feed the watchdog across the release wait: a user may lean on
        // the button for longer than its timeout, and rebooting the
        // board they just asked to switch off is the one outcome worse
        // than a slow shutdown.
        while button.is_low() {
            rtc.rwdt.feed();
            Timer::after_millis(50).await;
        }
        Timer::after_millis(50).await;
        rtc.rwdt.feed();
    }

    {
        let mut pmic = pmic.lock().await;
        let _ = board_power::shutdown_rails(&mut pmic).await;
        let _ = pmic.power_off().await;
    }
    // Supply is dropping. If it somehow does not, stop feeding the RWDT
    // and let it reset the board to a known-running state.
    loop {
        Timer::after_secs(1).await;
    }
}

// ─── Boot ────────────────────────────────────────────────────────────────

/// How long the RTC watchdog's second stage waits after the first: room
/// for the first stage's capture, nothing more.
const WDT_CAPTURE_GRACE: esp_hal::time::Duration = esp_hal::time::Duration::from_secs(2);

/// The RTC watchdog's first stage: record where the CPU was, then mask
/// this interrupt (it is level-triggered and stays raised) and let the
/// second stage reset the system.
fn watchdog_stage0(frame: &mut esp_hal::trapframe::TrapFrame) {
    umsh_bsp_esp32::panic_capture::record_watchdog(frame);
    esp_hal::interrupt::disable(
        esp_hal::system::Cpu::current(),
        esp_hal::peripherals::Interrupt::RTC_CORE,
    );
}

/// Why this boot started, as the session reports it: the classified code
/// for `PROP_LAST_STATUS` and `PROP_RESET_REASON`, the hardware's own
/// account for the text after it, and the previous boot's panic message
/// for `PROP_PANIC_MESSAGE` (empty when it recorded none).
#[derive(Clone, Copy)]
struct BootRecord {
    status: Status,
    detail: &'static str,
    panic: &'static str,
}

/// The raw reset cause as text, `CoreMwdt0 (0x07)`: the classification
/// in [`boot_reason`] folds several causes into one code, and the one a
/// person diagnosing the device needs is often the one it folded away.
fn reset_detail() -> &'static str {
    static DETAIL: StaticCell<heapless::String<32>> = StaticCell::new();
    let detail = DETAIL.init(heapless::String::new());
    // The ROM's own number, read directly so that a code esp-hal has no
    // name for still reaches the host.
    let raw = esp_hal::rom::rtc_get_reset_reason(esp_hal::system::Cpu::current() as u32);
    let _ = match esp_hal::system::reset_reason() {
        Some(reason) => write!(detail, "{reason:?} ({raw:#04x})"),
        None => write!(detail, "unrecognized ({raw:#04x})"),
    };
    detail.as_str()
}

/// Map the retained hardware reset cause (plus a captured panic
/// message) onto the CRP `PROP_LAST_STATUS` reset statuses.
fn boot_reason(panicked: bool) -> Status {
    if panicked {
        return Status::RESET_CRASH;
    }
    let reason = esp_hal::system::reset_reason();

    // The core and system timers are named the same on both parts. The
    // per-CPU ones are not: the dual-core classic ESP32 numbers them by
    // CPU (`Cpu0Sw`, `Cpu0RtcWdt`) and has no second CPU watchdog and no
    // super-watchdog, both of which the S3 does have.
    let watchdog = matches!(
        reason,
        Some(
            SocResetReason::CoreMwdt0
                | SocResetReason::CoreMwdt1
                | SocResetReason::CoreRtcWdt
                | SocResetReason::CpuMwdt0
                | SocResetReason::SysRtcWdt
        )
    );
    #[cfg(feature = "chip-esp32")]
    let watchdog = watchdog || matches!(reason, Some(SocResetReason::Cpu0RtcWdt));
    #[cfg(feature = "chip-esp32s3")]
    let watchdog = watchdog
        || matches!(
            reason,
            Some(
                SocResetReason::CpuMwdt1 | SocResetReason::CpuRtcWdt | SocResetReason::SysSuperWdt
            )
        );
    if watchdog {
        return Status::RESET_WATCHDOG;
    }

    #[cfg(feature = "chip-esp32")]
    let cpu_sw = matches!(reason, Some(SocResetReason::Cpu0Sw));
    #[cfg(feature = "chip-esp32s3")]
    let cpu_sw = matches!(reason, Some(SocResetReason::CpuSw));
    if cpu_sw
        || matches!(
            reason,
            Some(SocResetReason::CoreSw | SocResetReason::CoreDeepSleep)
        )
    {
        return Status::RESET_SOFTWARE;
    }

    // Both parts report a supply brownout as its own cause. The S3 can
    // also report one as a plain power-on, which reads as one here.
    if matches!(reason, Some(SocResetReason::SysBrownOut)) {
        return Status::RESET_BROWNOUT;
    }

    // The S3's USB-Serial-JTAG peripheral lets the host reset the chip, as
    // a flasher does after writing an image: an external reset.
    #[cfg(feature = "chip-esp32s3")]
    if matches!(
        reason,
        Some(SocResetReason::CoreUsbUart | SocResetReason::CoreUsbJtag)
    ) {
        return Status::RESET_EXTERNAL;
    }

    Status::RESET_POWER_ON
}

/// The CPU clock, except while a panel that asks for more is lit. 80 MHz, not
/// `CpuClock::max()`: this workload is idle-dominated and an idle `waiti`
/// core still clocks its way through every wakeup, so the frequency is a
/// direct battery cost (Meshtastic parks its ESP32 targets at 80 MHz for
/// the same reason). esp-radio's documented floor is 80 MHz, and APB stays
/// at 80 MHz either way so SPI/UART timing is unchanged.
const CPU_CLOCK: CpuClock = CpuClock::_80MHz;

#[esp_rtos::main]
async fn main(spawner: Spawner) {
    // Point the shared runtime's log seam at this board's debug channel
    // before anything shared runs, so the journal mount lines are not
    // lost.
    umsh_ulcp_runtime::log::set_debug_log(debug_log);
    let clocks = {
        #[allow(unused_mut)]
        let mut clocks = esp_hal::clock::ClockConfig::from(CPU_CLOCK);
        #[cfg(feature = "chip-esp32s3")]
        {
            // The main crystal supports BLE light sleep without requiring
            // a separate 32 kHz crystal on the board.
            clocks.ble_lp_clk = Some(esp_hal::clock::ll::BleLpClkConfig::Xtal);
        }
        clocks
    };
    let config = esp_hal::Config::default().with_cpu_clock(clocks);
    #[cfg_attr(not(feature = "entropy-sar-adc"), allow(unused_mut))]
    let mut peripherals = esp_hal::init(config);
    #[cfg(feature = "board-tlora-pager")]
    let boot_lights = board::display::BootBacklights::new(peripherals.GPIO42, peripherals.GPIO46);
    // The backlight driver is on the peripheral rail, which comes first.
    #[cfg(feature = "board-tdeck")]
    let boot_lights = {
        tdeck::rail_up(peripherals.GPIO10);
        board::display::BootBacklights::new(peripherals.GPIO42)
    };
    // No light sleep until bring-up is over. Before the wired-transport
    // driver exists nothing else holds a lock, and a settle delay would
    // otherwise sleep the chip under a USB-Serial-JTAG console mid-boot,
    // which drops the link and everything printed after it.
    let boot_guard = esp_hal::rtc_cntl::WakeLock::new();
    #[cfg(all(feature = "debug-log", any(feature = "wifi", feature = "communicator")))]
    memory_probe::init();
    // umsh-node and umsh-sync use `alloc`. The classic ESP32 has roughly
    // half the S3's data RAM and the BT controller takes a fixed bite out
    // of it before the application sees any, so its heap is smaller.
    // Most of it goes in the bootloader's former arena, which is free once
    // `main` runs and would otherwise sit unused; every byte left in the
    // ordinary arena comes out of the main stack. On the S3 that arena is
    // 73,744 bytes (`dram2_seg`), so it takes 72 KiB of the heap.
    #[cfg(all(feature = "chip-esp32s3", not(feature = "wifi")))]
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 72 * 1024);
    #[cfg(feature = "wifi")]
    {
        // Both regions are internal RAM. The bootloader's former arena
        // becomes available before main, leaving the ordinary arena room
        // for the executor and stack.
        // The Heltec keeps its session internally; the Pager adds DMA state.
        // Their smaller heaps leave room for nested calls and interrupts.
        #[cfg(feature = "board-heltec-v3")]
        esp_alloc::heap_allocator!(size: 32 * 1024);
        // Leave room for sleep and audio DMA/task state while keeping the
        // main stack's checked 32 KiB reserve (82 KiB total internal heap):
        // the stack check fails a build where any one frame plus that
        // reserve does not fit. Measured, the largest frame is about 22 KB,
        // and the tightest bound is the device task's construction, which
        // leaves about 28 KB for callers and interrupts on the Pager, 33 KB
        // on the T-Deck. The T-Deck runs the same communicator in the same
        // budget.
        #[cfg(any(feature = "board-tlora-pager", feature = "board-tdeck"))]
        esp_alloc::heap_allocator!(size: 10 * 1024);
        // Keep the 20 KiB stack reserve and nested task construction headroom
        // with the upgraded radio/scheduler's internal static storage. The
        // MeshCore forwarder adds a few KiB of internal statics (its radio
        // bundle and task); 4 KiB comes off this arena to pay for them,
        // leaving 104 KiB in all.
        #[cfg(all(
            not(any(
                feature = "board-heltec-v3",
                feature = "board-tlora-pager",
                feature = "board-tdeck"
            )),
            not(feature = "meshcore-forwarder")
        ))]
        esp_alloc::heap_allocator!(size: 36 * 1024);
        #[cfg(all(
            not(any(
                feature = "board-heltec-v3",
                feature = "board-tlora-pager",
                feature = "board-tdeck"
            )),
            feature = "meshcore-forwarder",
            not(feature = "debug-log"),
            not(feature = "lan-bearer")
        ))]
        esp_alloc::heap_allocator!(size: 32 * 1024);
        // A diagnostic build pays for its log queue the same way, and the
        // LAN bearer for its port, export queue, and task; the log itself
        // reports the heap minimum, which is how the cut is judged.
        #[cfg(all(
            not(any(
                feature = "board-heltec-v3",
                feature = "board-tlora-pager",
                feature = "board-tdeck"
            )),
            feature = "meshcore-forwarder",
            any(feature = "debug-log", feature = "lan-bearer"),
            not(all(feature = "debug-log", feature = "lan-bearer"))
        ))]
        esp_alloc::heap_allocator!(size: 28 * 1024);
        #[cfg(all(
            not(any(
                feature = "board-heltec-v3",
                feature = "board-tlora-pager",
                feature = "board-tdeck"
            )),
            feature = "meshcore-forwarder",
            feature = "debug-log",
            feature = "lan-bearer"
        ))]
        esp_alloc::heap_allocator!(size: 24 * 1024);
        esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 72 * 1024);
    }
    #[cfg(feature = "psram")]
    external::init(peripherals.PSRAM);
    // The classic ESP32's `dram_seg` is only 128 KiB once esp-hal reserves
    // the BT controller's 64 KiB, and the static side of this image does
    // not fit alongside a heap of any useful size. `dram2_seg` is the
    // ~96 KiB of DRAM past the ROM data and stack areas—unusable for
    // zero-initialized statics (NOLOAD, nothing clears it) but fine for
    // a heap arena, which is `MaybeUninit` by nature. Smaller than the
    // S3's 72 KiB deliberately: on the S3 the BLE controller allocates
    // from this heap, while here it lives in its own 64 KiB reservation,
    // so this heap only carries umsh-node/umsh-sync (8 KiB on the nRF
    // boards) plus esp-radio's residual allocations—and the device
    // node's ~32 KiB Mac arena shares the same 96 KiB region.
    #[cfg(feature = "chip-esp32")]
    esp_alloc::heap_allocator!(#[esp_hal::ram(reclaimed)] size: 48 * 1024);

    let mut rtc = Rtc::new(peripherals.RTC_TIMER);
    rtc.rwdt.set_timeout(RwdtStage::Stage0, WDT_TIMEOUT);
    rtc.rwdt.enable();
    // Two stages: the first interrupts, so the handler can record where
    // the CPU was stuck; the second resets the system shortly after, and
    // the reset cause stays the RTC watchdog's.
    rtc.rwdt.set_stage_action(
        RwdtStage::Stage1,
        esp_hal::rtc_cntl::RwdtStageAction::ResetSystem,
    );
    rtc.rwdt.set_timeout(RwdtStage::Stage1, WDT_CAPTURE_GRACE);
    rtc.set_interrupt_handler(esp_hal::interrupt::InterruptHandler::new(
        // SAFETY: esp-hal calls every peripheral handler as
        // `fn(&mut TrapFrame)` with the interrupted context; the
        // argument-less type is only how it stores them.
        unsafe {
            core::mem::transmute::<fn(&mut esp_hal::trapframe::TrapFrame), extern "C" fn()>(
                watchdog_stage0,
            )
        },
        esp_hal::interrupt::Priority::max(),
    ));
    rtc.rwdt.listen();

    let timg0 = TimerGroup::new(peripherals.TIMG0);
    // Automatic light sleep: when the scheduler runs out of ready
    // tasks, no `WakeLock` is held, and the next timer deadline is far
    // enough away, the idle hook enters light sleep until that deadline
    // (GPIO wake always armed) instead of spinning `waiti` at 80 MHz.
    // S3 BLE supplies a sleep veto and wake deadline between events.
    // Wired transports hold wake locks while they listen, GNSS holds one
    // briefly when its receiver has been quiet, and GPIO level waits arm wake sources. Original ESP32 BLE still
    // holds a lock from controller initialization to deinitialization.
    // A board whose locks never all clear simply falls back to WFI.
    let sleep = esp_rtos::sleep::configure(peripherals.LPWR);
    esp_rtos::start_with_idle_hook(timg0.timer0, sleep.light_sleep_hook);

    println!(
        "{} {} on {}",
        env!("CARGO_PKG_NAME"),
        DEV_VERSION,
        board::BOARD_NAME,
    );

    let mut panic_buf = [0u8; umsh_bsp_esp32::panic_capture::MSG_CAPACITY];
    let captured = umsh_bsp_esp32::panic_capture::take(&mut panic_buf);
    let panicked = captured
        .as_ref()
        .is_some_and(|record| record.kind == umsh_bsp_esp32::panic_capture::Kind::Panic);
    // An RTC watchdog reset with no record means its first stage never
    // ran: whatever held the CPU had interrupts masked.
    let uncaptured_watchdog = captured.is_none()
        && matches!(
            esp_hal::system::reset_reason(),
            Some(SocResetReason::SysRtcWdt)
        );
    let panic_report = captured
        .map(|record| record.message)
        .or(uncaptured_watchdog.then_some("watchdog: no capture (interrupts were masked)"))
        .map(|msg| {
            println!("previous boot ended: {msg}");
            // Copied out char-by-char: the capture buffer is borrowed from
            // the stack and the message may be longer than the report slot,
            // so truncation has to stay on a char boundary.
            let mut owned: heapless::String<128> = heapless::String::new();
            for c in msg.chars() {
                if owned.push(c).is_err() {
                    break;
                }
            }
            owned
        });
    let boot_reason = boot_reason(panicked);
    let boot = {
        static PANIC_MESSAGE: StaticCell<heapless::String<128>> = StaticCell::new();
        BootRecord {
            status: boot_reason,
            detail: reset_detail(),
            panic: PANIC_MESSAGE
                .init(panic_report.clone().unwrap_or_default())
                .as_str(),
        }
    };

    // ── PMU first: nothing else is powered until its rails are up ────────
    // Hardware doc §5.3: the radio, panel, and receiver sit behind
    // AXP2101 rails, and probing them before this block reports parts
    // missing that are merely dark.
    #[cfg(feature = "pmic-axp2101")]
    let pmu_bus: &'static PmuBus = {
        let pmu_i2c = I2c::new(
            peripherals.I2C1,
            I2cConfig::default().with_frequency(Rate::from_khz(100)),
        )
        .unwrap()
        .with_sda(peripherals.GPIO42)
        .with_scl(peripherals.GPIO41)
        .into_async();
        PMU_BUS.init(Mutex::new(pmu_i2c))
    };
    #[cfg(feature = "pmic-axp2101")]
    let pmic: &'static SharedPmic = {
        let mut pmic = Axp2101::new(I2cDevice::new(pmu_bus));
        // The rail-settle cycle is for supplies that were genuinely
        // down; a warm restart's rails were under firmware control the
        // whole time. A host's reset over USB (the external code here)
        // keeps the cycle it has always had.
        let cold_boot = matches!(
            boot_reason,
            Status::RESET_POWER_ON | Status::RESET_BROWNOUT | Status::RESET_EXTERNAL
        );
        let unconfigured = board_power::bring_up(&mut pmic, &mut Delay, cold_boot)
            .await
            .unwrap_or_else(|e| panic!("pmu bring-up failed: {e:?}"));
        println!("pmu: rails up (cold_boot={cold_boot})");
        if !unconfigured.is_none() {
            println!("pmu: optional setup FAILED: {unconfigured:?}");
        }
        // Seed the host-presence mirror from a direct VBUS read, so a battery boot
        // does not spend its first minute pretending to have USB (the
        // optimistic initial value) while the battery task waits out
        // its first cadence.
        if let Ok(vbus) = pmic.vbus_present().await {
            vbus_sensed(vbus);
        }
        PMIC_CELL.init(Mutex::new(pmic))
    };

    #[cfg(feature = "board-tlora-pager")]
    let (pmu_bus, expander, initial_battery) =
        pager::power_up(peripherals.I2C0, peripherals.GPIO3, peripherals.GPIO2).await;
    #[cfg(feature = "board-tlora-pager")]
    let (panel_cs, radio_cs, sd_cs) = {
        // All four shared-SPI devices must be deselected before the first
        // panel command, including the not-yet-initialized LoRa modem.
        let nfc = Output::new(peripherals.GPIO39, Level::High, OutputConfig::default());
        core::mem::forget(nfc);
        (
            Output::new(peripherals.GPIO38, Level::High, OutputConfig::default()),
            Output::new(peripherals.GPIO36, Level::High, OutputConfig::default()),
            Output::new(peripherals.GPIO21, Level::High, OutputConfig::default()),
        )
    };
    // Without the map the card stays deselected for good.
    #[cfg(all(feature = "board-tlora-pager", not(feature = "map-tiles")))]
    core::mem::forget(sd_cs);
    #[cfg(feature = "board-tlora-pager")]
    let panel_spi = pager::spi_bus(
        peripherals.SPI2,
        peripherals.DMA_CH0,
        peripherals.GPIO35,
        peripherals.GPIO34,
        peripherals.GPIO33,
    );
    #[cfg(feature = "board-tdeck")]
    let i2c_bus = tdeck::i2c_bus(peripherals.I2C0, peripherals.GPIO18, peripherals.GPIO8);
    #[cfg(feature = "board-tdeck")]
    let (panel_cs, radio_cs, sd_cs) = {
        // Every device on the shared SPI bus is deselected before the
        // first panel command, the MicroSD card included.
        (
            Output::new(peripherals.GPIO12, Level::High, OutputConfig::default()),
            Output::new(peripherals.GPIO9, Level::High, OutputConfig::default()),
            Output::new(peripherals.GPIO39, Level::High, OutputConfig::default()),
        )
    };
    // Without the map the card stays deselected for good.
    #[cfg(all(feature = "board-tdeck", not(feature = "map-tiles")))]
    core::mem::forget(sd_cs);
    #[cfg(feature = "board-tdeck")]
    let panel_spi = tdeck::spi_bus(
        peripherals.SPI2,
        peripherals.DMA_CH0,
        peripherals.GPIO40,
        peripherals.GPIO41,
        peripherals.GPIO38,
    );
    #[cfg(feature = "display-dcs")]
    let boot_display = {
        #[cfg(feature = "board-tlora-pager")]
        let mut panel = pager::display(panel_spi, panel_cs, peripherals.GPIO37, boot_lights);
        #[cfg(feature = "board-tdeck")]
        let mut panel = tdeck::display(panel_spi, panel_cs, peripherals.GPIO11, boot_lights);
        if panel.init().await.is_ok() {
            let splash = ui::show_boot_splash(&mut panel).await;
            Some((panel, splash))
        } else {
            let _ = panel.set_display_on(false).await;
            BOOT_SPLASH_ACTIVE.store(false, Ordering::Release);
            debug_log(format_args!("display: init failed"));
            None
        }
    };
    #[cfg(feature = "board-tdeck")]
    {
        tdeck::input::init_trackball(
            peripherals.IO_MUX,
            peripherals.GPIO3,
            peripherals.GPIO2,
            peripherals.GPIO15,
            peripherals.GPIO1,
        );
        spawner.spawn(tdeck::input::coordinator().unwrap());
        spawner.spawn(input_gate::navigation_task().unwrap());
        let press = Input::new(
            peripherals.GPIO0,
            InputConfig::default().with_pull(Pull::Up),
        );
        spawner.spawn(tdeck::input::press_task(press).unwrap());
        tdeck::input::spawn_bus_tasks(peripherals.FROM_CPU_INTR2, i2c_bus, peripherals.GPIO16);
        spawner.spawn(
            tdeck::sound::task(
                peripherals.I2S0,
                peripherals.DMA_CH1,
                peripherals.GPIO7,
                peripherals.GPIO5,
                peripherals.GPIO6,
            )
            .unwrap(),
        );
        spawner.spawn(tdeck::heartbeat_task(rtc, sleep.deep_sleep).unwrap());
    }
    #[cfg(feature = "board-tlora-pager")]
    {
        pager::input::init_encoder(peripherals.IO_MUX, peripherals.GPIO40, peripherals.GPIO41);
        spawner.spawn(pager::input::coordinator().unwrap());
        spawner.spawn(input_gate::navigation_task().unwrap());
        let config = InputConfig::default().with_pull(Pull::Up);
        spawner.spawn(
            pager::input::button_task(Input::new(peripherals.GPIO7, config), false).unwrap(),
        );
        spawner
            .spawn(pager::input::button_task(Input::new(peripherals.GPIO0, config), true).unwrap());
        spawner.spawn(
            pager::input::keyboard_task(Input::new(peripherals.GPIO6, config), pmu_bus).unwrap(),
        );
        spawner.spawn(pager::battery_task(pmu_bus, initial_battery).unwrap());
        pager::alert::spawn(
            spawner,
            pmu_bus,
            expander,
            peripherals.I2S0,
            peripherals.DMA_CH1,
            peripherals.GPIO10,
            peripherals.GPIO11,
            peripherals.GPIO18,
            peripherals.GPIO45,
        );
        #[cfg(feature = "motion-qualification")]
        spawner.spawn(pager::motion_qualification::task(pmu_bus, peripherals.GPIO8).unwrap());
        #[cfg(not(feature = "motion-qualification"))]
        spawner.spawn(pager::motion::task(pmu_bus, peripherals.GPIO8).unwrap());
        spawner.spawn(pager::heartbeat_task(rtc, sleep.deep_sleep, expander, pmu_bus).unwrap());
    }

    // The hardware wall clock, read once before anything else competes
    // for the bus. `ExternalRtc` applies only while the clock is unset,
    // so a later GNSS fix or host write outranks it.
    #[cfg(feature = "external-rtc")]
    let wall_clock_rtc: Option<&'static RtcMutex> = {
        let mut rtc_chip = RtcChip::new(I2cDevice::new(pmu_bus));
        #[cfg(feature = "board-tlora-pager")]
        if rtc_chip.init().await.is_err() {
            println!("rtc: clock output configuration failed");
        }
        match rtc_chip.read().await {
            Ok(Some(epoch)) => {
                umsh_hal::wall_clock::apply(
                    epoch,
                    umsh_hal::wall_clock::TimeSource::ExternalRtc,
                    false,
                );
                RTC_LOST.store(false, Ordering::Relaxed);
                println!("rtc: clock restored");
                Some(RTC_CELL.init(Mutex::new(rtc_chip)))
            }
            Ok(None) => {
                println!("rtc: no stored time");
                Some(RTC_CELL.init(Mutex::new(rtc_chip)))
            }
            // A chip that does not answer at boot is not going to answer
            // a writeback either; the board keeps time in RAM only.
            Err(_) => {
                println!("rtc: not responding");
                None
            }
        }
    };
    #[cfg(feature = "external-rtc")]
    if let Some(rtc) = wall_clock_rtc {
        spawner.spawn(rtc_writer_task(rtc).unwrap());
    }

    #[cfg(feature = "pmic-axp2101")]
    {
        let pmu_irq = Input::new(
            peripherals.GPIO40,
            InputConfig::default().with_pull(Pull::Up),
        );
        spawner.spawn(pmu_irq_task(pmic, pmu_irq).unwrap());
        spawner.spawn(heartbeat_task(rtc, pmic).unwrap());
    }

    // The status LED, active high.
    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let led = Output::new(peripherals.GPIO35, Level::Low, OutputConfig::default());
    #[cfg(feature = "board-heltec-v2")]
    let led = Output::new(peripherals.GPIO25, Level::Low, OutputConfig::default());
    #[cfg(feature = "board-xiao-esp32s3")]
    let led = Output::new(peripherals.GPIO48, Level::Low, OutputConfig::default());
    // Power-off is deep sleep here, entered through the same `Sleep`
    // handle whose idle hook was installed above—LPWR has one owner now.
    // A PMIC board powers off through the PMIC instead and has no use for
    // the deep-sleep half.
    #[cfg(feature = "power-off-deep-sleep")]
    spawner.spawn(
        heartbeat_task(
            #[cfg(feature = "status-led")]
            status_led::StatusLed::new(led),
            rtc,
            sleep.deep_sleep,
        )
        .unwrap(),
    );
    #[cfg(feature = "pmic-axp2101")]
    let _ = sleep;

    // The user button, read only once boot is over: on most boards it is
    // also a strapping pin. Held through boot, it can ask for the pairing
    // window before the bond journal mounts.
    #[cfg(not(any(feature = "input-gate", feature = "board-xiao-esp32s3")))]
    let button_pin = peripherals.GPIO0;
    #[cfg(feature = "board-xiao-esp32s3")]
    let button_pin = peripherals.GPIO21;
    #[cfg(not(feature = "input-gate"))]
    let mut button = Input::new(button_pin, InputConfig::default().with_pull(Pull::Up));
    #[cfg(not(feature = "input-gate"))]
    let force_pairing = ui::boot_gesture(&mut button).await;
    #[cfg(feature = "input-gate")]
    let force_pairing = false;

    // ── Vext rail and battery ADC ────────────────────────────────────────
    // The classic ESP32 shares ADC2 exclusively between the battery
    // divider and the radio; the V2 sampler therefore claims the ADC
    // per sample under [`ADC2_ARBITER`] instead of holding it, so the
    // BLE supervisor can bring the controller up and down freely. The
    // V3's ADC1 is independent, and a PMIC board has no ADC at all—
    // its rails came up above, and the battery is read over the PMU
    // bus.
    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let mut vext = Vext::new(peripherals.GPIO36);
    #[cfg(feature = "board-heltec-v2")]
    let mut vext = board::vext::init(peripherals.GPIO21);

    // The SAR ADC noise source borrows ADC1 and leaves the block reset,
    // so it is read before anything else is built on the unit.
    #[cfg(feature = "entropy-sar-adc")]
    let sar_adc_noise = entropy::sar_adc(peripherals.RNG.reborrow(), peripherals.ADC1.reborrow());
    #[cfg(not(feature = "entropy-sar-adc"))]
    let sar_adc_noise = None;

    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let sampler = BatterySampler::new(peripherals.ADC1, peripherals.GPIO1, peripherals.GPIO37);
    #[cfg(feature = "board-heltec-v2")]
    let sampler = BatterySampler::new(peripherals.ADC2, peripherals.GPIO13, vext);
    #[cfg(feature = "board-tdeck")]
    let sampler = BatterySampler::new(peripherals.ADC1, peripherals.GPIO4);

    // ── Flash: discover the `umsh` partition (never hardcoded) ───────────
    let (flash, partition) = flash_store::open_partition(peripherals.FLASH)
        .unwrap_or_else(|e| panic!("umsh partition not found: {e:?}"));
    println!(
        "storage: umsh partition 0x{:06x}..0x{:06x}",
        partition.start, partition.end,
    );
    // The profiler runs the second core inside each stage it samples, the
    // autopilot's step included, and a write refused while it runs would
    // remount the chats' store. A write parks it instead; the samples it
    // would have taken meanwhile are lost.
    #[cfg(feature = "gui-profile")]
    let flash = flash.multicore_auto_park();
    static FLASH: StaticCell<flash_store::Flash> = StaticCell::new();
    let flash: &'static flash_store::Flash = FLASH.init(flash_store::Flash::new(flash));
    // The communicator's chats keep a partition of their own, so that
    // their churn never crowds the journals.
    #[cfg(feature = "communicator")]
    let chat_partition = flash
        .with(|driver| flash_store::find_partition(driver, communicator::PARTITION))
        .unwrap_or_else(|e| panic!("chat partition not found: {e:?}"));
    static SHARED_FLASH: StaticCell<journals::SharedFlash> = StaticCell::new();
    let shared: &'static journals::SharedFlash = SHARED_FLASH.init(journals::shared(flash));

    // The radio peripherals: each is constructed into a controller by its
    // own supervisor, one lifecycle per enable cycle—and one of them is
    // borrowed briefly below if the entropy pool needs a hardware
    // bootstrap before any supervisor exists.
    #[cfg(feature = "ble")]
    let mut bt = peripherals.BT;
    #[cfg(feature = "wifi")]
    #[cfg_attr(feature = "ble", allow(unused_mut))]
    let mut wifi_radio = peripherals.WIFI;

    // ── Entropy pool: seeded from flash, healed by the TRNG ──────────────
    // A boot with a stored seed needs no hardware entropy to be safe. One
    // without—first boot, or the boot completing a factory reset—reads
    // the RF-gated TRNG through a radio brought up just for the draw,
    // never through an operational controller that may sleep. Neither
    // depends on a radio the operator has switched off: the switch
    // governs the transport, not this.
    let seed_store = journals::SeedStore::mount(shared, &partition).await;
    #[cfg(feature = "ble")]
    let boot_harvest = || ble::harvest_trng_once(&mut bt);
    #[cfg(not(feature = "ble"))]
    let boot_harvest = || wifi::harvest_trng_once(&mut wifi_radio);
    let mut entropy_service = entropy::boot(seed_store, sar_adc_noise, boot_harvest).await;
    let mut pool_draw = |label: &[u8], out: &mut [u8]| entropy_service.draw(label, out);

    // ── Journals: BLE security, snapshot, identity, node counters ────────
    // Mounted before the ULCP session starts: a stored snapshot must be
    // restored (and the PHY re-applied) and the persisted device
    // identity installed before the first host command.
    #[cfg(feature = "ble")]
    let ble_store_handle = ble::mount(shared, &partition, &mut pool_draw, force_pairing).await;
    #[cfg(not(feature = "ble"))]
    let _ = force_pairing;
    let (proto_store, boot_snapshot) =
        SnapshotStore::mount(shared, journals::proto_page0(&partition)).await;
    // The record itself is read only here. Held in `main`'s scope, it would
    // stay in the main task's future for good: a local that was ever
    // borrowed is kept across every later await, `ble::run` included.
    let (mut identity_store, stored_identity, identity_len) = {
        let (store, payload) =
            ProtoStore::mount(shared, journals::identity_page0(&partition)).await;
        let stored = driver::stored_device_identity(payload.as_deref());
        (store, stored, payload.map_or(0, |payload| payload.len()))
    };
    // The limits record is small, and copied out of the payload here for
    // the same reason.
    #[cfg(feature = "communicator")]
    let (limits_store, boot_limits) = {
        let (store, payload) = ProtoStore::mount(shared, journals::limits_page0(&partition)).await;
        let kept = payload.and_then(|payload| LimitsRecord::from_slice(&payload).ok());
        (store, kept)
    };
    let node_counters = init_node_counters();
    mount_node_counters(node_counters, shared, journals::counter_page0(&partition)).await;

    // Both halves of the persisted keypair: the public key seeds the
    // session's PROP_DEV_KEY surface, the secret brings up the device
    // node's MAC identity.
    //
    // A device identity always exists. When the journal is empty—a
    // factory-fresh board, or the boot that completes a factory reset—
    // one is generated here and persisted before anything can observe
    // its absence, so identity is never a commissioning step the
    // operator has to perform.
    //
    // The draw comes from the entropy pool, whose no-seed bootstrap
    // path above ran on the RF-gated TRNG—so a first-boot identity is
    // true-random by construction, and a later regeneration inherits
    // the pool's ratcheted, TRNG-healed state.
    //
    // Generation is for an *absent* identity only. A committed record
    // this image cannot read is still the key the saved configuration
    // belongs to; writing over it would lose that key for good. That
    // boot runs on a volatile key instead, and the record waits for a
    // host to install or clear one.
    let boot_identity_keys = match stored_identity {
        StoredIdentity::Keys { secret, public } => Some((secret, public)),
        StoredIdentity::Absent | StoredIdentity::Unparseable => {
            let secret = umsh_crypto::software::generate_identity_secret(|secret| {
                pool_draw(b"device-identity", secret);
                Ok::<_, core::convert::Infallible>(())
            })
            .unwrap_or_else(|never| match never {});
            let (public, record) = driver::device_identity_record(&secret);
            if stored_identity == StoredIdentity::Unparseable {
                let key = umsh_core::PublicKey(public);
                println!(
                    "device identity record UNREADABLE len={identity_len}—kept; volatile key={key} this boot"
                );
                debug_log(format_args!(
                    "device identity record UNREADABLE len={identity_len}—kept; volatile key={key} this boot"
                ));
            } else {
                // A persist failure is not fatal: the device runs on this
                // key for the current boot and generates another next time.
                match identity_store.persist(&record).await {
                    Ok(()) => println!("device identity generated at first boot"),
                    Err(()) => {
                        println!("device identity generated but persist FAILED—volatile this boot")
                    }
                }
            }
            Some((secret, public))
        }
    };
    // A replaced identity leaves its TX boundary behind in the counter
    // journal; drop it so the map cannot silt up. Not under a volatile
    // key: the boundary it would drop may be the kept record's.
    if stored_identity != StoredIdentity::Unparseable
        && let Some((_, public)) = boot_identity_keys.as_ref()
    {
        prune_stale_tx_counters(node_counters, public).await;
    }
    // Matched, not borrowed: a borrow would keep the 4 KiB snapshot in the
    // main task's future after `device_task` takes it.
    println!(
        "journals: snapshot={} identity={} bonds={}",
        matches!(boot_snapshot, Some(_)),
        boot_identity_keys.is_some(),
        ble::bond_count(),
    );

    // Seed the identity-generation and device-node CSPRNGs from the
    // entropy pool. Each also reads a reseed slot, which is how a harvest
    // taken later in this boot reaches it.
    let mut identity_seed = [0u8; 32];
    pool_draw(b"identity-rng", &mut identity_seed);
    let identity_rng = IdentityRng::new(identity_seed, &entropy::SESSION_RESEED);
    let mut node_seed = [0u8; 32];
    pool_draw(b"node-rng", &mut node_seed);
    // The chats' engine instance, and their repair jitter.
    #[cfg(feature = "communicator")]
    let chat_seeds = {
        let mut session = [0u8; 8];
        let mut jitter = [0u8; 8];
        pool_draw(b"chat-session", &mut session);
        pool_draw(b"chat-jitter", &mut jitter);
        umsh_communicator::Seeds {
            session_id: u64::from_be_bytes(session),
            jitter_seed: u64::from_be_bytes(jitter),
        }
    };
    // The Node Management cursor nonce, from the same cryptographic
    // source: it is what keeps a cursor issued before a reboot from being
    // honored after one.
    let mut admin_nonce = [0u8; 2];
    pool_draw(b"admin-nonce", &mut admin_nonce);
    let admin_nonce = u16::from_be_bytes(admin_nonce);
    #[cfg(feature = "wifi")]
    let network_seed = {
        let mut bytes = [0; 8];
        pool_draw(b"wifi-ip", &mut bytes);
        u64::from_le_bytes(bytes)
    };
    #[cfg(feature = "bridge-client")]
    let bridge_seed = {
        let mut seed = [0; 32];
        pool_draw(b"bridge-tls", &mut seed);
        seed
    };
    #[cfg(feature = "ble")]
    let ble_privacy_seed = {
        let mut seed = [0; 32];
        pool_draw(b"ble-privacy-rng", &mut seed);
        seed
    };
    drop(pool_draw);
    // Every boot-time draw is made; the pool now belongs to the service
    // that keeps it fed.
    spawner.spawn(entropy::task(entropy_service).unwrap());
    #[cfg(feature = "wifi")]
    #[cfg_attr(
        not(any(feature = "bridge-client", feature = "lan-bearer")),
        allow(unused_variables)
    )]
    let network_stack = {
        // DHCP; the bridge's TCP and DNS; the LAN bearer's group, mDNS,
        // and membership reports.
        const SOCKETS: usize = 1
            + 2 * cfg!(feature = "bridge-client") as usize
            + 3 * cfg!(feature = "lan-bearer") as usize;
        static RESOURCES: StaticCell<embassy_net::StackResources<SOCKETS>> = StaticCell::new();
        let interface = wifi::interface();
        let mac = interface.mac_address();
        let (stack, runner) = embassy_net::new(
            interface,
            embassy_net::Config::default(),
            RESOURCES.init_with(embassy_net::StackResources::new),
            network_seed,
        );
        spawner.spawn(ip::runner(runner).unwrap());
        spawner.spawn(ip::watch(stack).unwrap());
        spawner.spawn(wifi::task(wifi_radio, stack).unwrap());
        wifi::publish(driver::PublishEvent::WifiMac(mac)).await;
        stack
    };
    #[cfg(feature = "bridge-client")]
    {
        let (buffers, queues) = bridge::storage();
        bridge::PORT.init(queues);
        let seed = boot_identity_keys.as_ref().map(|keys| keys.0);
        spawner.spawn(bridge::task(network_stack, seed, bridge_seed, buffers).unwrap());
    }

    let boot_identity = boot_identity_keys.as_ref().map(|(_secret, public)| *public);

    // ── The LoRa modem behind the device runner + mux ────────────────────
    // SPI2 on every board; the pins, the control lines, and the
    // interface variant's arity are the board's. On a PMIC board the
    // radio's rail (ALDO3) settled during PMU bring-up, so the reset
    // that follows means something.
    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(16))
            .with_mode(Mode::_0),
    )
    .unwrap()
    .with_sck(peripherals.GPIO9)
    .with_mosi(peripherals.GPIO10)
    .with_miso(peripherals.GPIO11)
    .into_async();
    #[cfg(feature = "board-heltec-v2")]
    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(16))
            .with_mode(Mode::_0),
    )
    .unwrap()
    .with_sck(peripherals.GPIO5)
    .with_mosi(peripherals.GPIO27)
    .with_miso(peripherals.GPIO19)
    .into_async();
    #[cfg(feature = "board-tbeam-supreme")]
    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(16))
            .with_mode(Mode::_0),
    )
    .unwrap()
    .with_sck(peripherals.GPIO12)
    .with_mosi(peripherals.GPIO11)
    .with_miso(peripherals.GPIO13)
    .into_async();
    #[cfg(feature = "board-xiao-esp32s3")]
    let spi = Spi::new(
        peripherals.SPI2,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(16))
            .with_mode(Mode::_0),
    )
    .unwrap()
    .with_sck(peripherals.GPIO7)
    .with_mosi(peripherals.GPIO9)
    .with_miso(peripherals.GPIO8)
    .into_async();

    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let radio_cs = Output::new(peripherals.GPIO8, Level::High, OutputConfig::default());
    #[cfg(feature = "board-heltec-v2")]
    let radio_cs = Output::new(peripherals.GPIO18, Level::High, OutputConfig::default());
    #[cfg(feature = "board-tbeam-supreme")]
    let radio_cs = Output::new(peripherals.GPIO10, Level::High, OutputConfig::default());
    #[cfg(feature = "board-xiao-esp32s3")]
    let radio_cs = Output::new(peripherals.GPIO41, Level::High, OutputConfig::default());
    #[cfg(not(feature = "display-dcs"))]
    let radio_spi = ExclusiveDevice::new(spi, radio_cs, Delay).unwrap();
    #[cfg(feature = "display-dcs")]
    let radio_spi = board::SpiHandle::new(
        panel_spi,
        radio_cs,
        SpiConfig::default()
            .with_frequency(Rate::from_mhz(16))
            .with_mode(Mode::_0),
    );

    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let radio_reset = Output::new(peripherals.GPIO12, Level::High, OutputConfig::default());
    #[cfg(feature = "board-heltec-v2")]
    let radio_reset = Output::new(peripherals.GPIO14, Level::High, OutputConfig::default());
    #[cfg(feature = "board-tbeam-supreme")]
    let radio_reset = Output::new(peripherals.GPIO5, Level::High, OutputConfig::default());
    #[cfg(feature = "board-xiao-esp32s3")]
    let radio_reset = Output::new(peripherals.GPIO42, Level::High, OutputConfig::default());

    #[cfg(feature = "board-tlora-pager")]
    let radio_reset = Output::new(peripherals.GPIO47, Level::High, OutputConfig::default());
    #[cfg(feature = "board-tlora-pager")]
    let (radio_dio1, radio_busy) = (peripherals.GPIO14, peripherals.GPIO48);
    #[cfg(feature = "board-tdeck")]
    let radio_reset = Output::new(peripherals.GPIO17, Level::High, OutputConfig::default());
    #[cfg(feature = "board-tdeck")]
    let (radio_dio1, radio_busy) = (peripherals.GPIO45, peripherals.GPIO13);

    // SX126x: DIO1 carries the IRQs and BUSY gates every command.
    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let (radio_dio1, radio_busy) = (peripherals.GPIO14, peripherals.GPIO13);
    #[cfg(feature = "board-tbeam-supreme")]
    let (radio_dio1, radio_busy) = (peripherals.GPIO1, peripherals.GPIO4);
    #[cfg(feature = "board-xiao-esp32s3")]
    let (radio_dio1, radio_busy) = (peripherals.GPIO39, peripherals.GPIO40);
    // The RF switch's receive enable, low (the switch off) until the
    // driver first enters receive.
    #[cfg(feature = "board-xiao-esp32s3")]
    let radio_rx_enable = Output::new(peripherals.GPIO38, Level::Low, OutputConfig::default());
    #[cfg(feature = "board-heltec-v4")]
    let radio_front_end = board::front_end::Pins {
        power: peripherals.GPIO7,
        enable: peripherals.GPIO2,
        kct8103l_ctx: peripherals.GPIO5,
        gc1109_cps: peripherals.GPIO46,
    };
    #[cfg(feature = "radio-sx126x")]
    let (radio_dio1, radio_busy) = (
        Input::new(radio_dio1, InputConfig::default().with_pull(Pull::None)),
        Input::new(radio_busy, InputConfig::default().with_pull(Pull::None)),
    );
    // SX127x: no BUSY line at all, and DIO0 alone carries every IRQ the
    // driver needs. DIO1/DIO2 are wired to input-only pins and unused.
    #[cfg(feature = "radio-sx127x")]
    let radio_dio0 = Input::new(
        peripherals.GPIO26,
        InputConfig::default().with_pull(Pull::None),
    );
    // A deadline over building the driver: a board that probes its radio
    // talks to it first, and with no module fitted, as on some original
    // T-Decks, BUSY never falls. `false` selects the private-network sync
    // word (0x12 → 0x1424), matching SessionConfig::sync_word above.
    //
    // A driver that cannot be built leaves a USB/BLE-only device (RF dead)
    // until the next boot, rather than a startup panic and a reboot loop:
    // a field node must stay reachable to diagnose. One that can is
    // initialized by the radio task, which retries a chip that does not
    // come up at first.
    let radio =
        umsh_radio_loraphy::probe::init_within(Timer::after(Duration::from_secs(2)), async {
            #[cfg(feature = "radio-sx126x")]
            let built = board_radio::new_radio_kind(
                radio_spi,
                radio_reset,
                radio_dio1,
                radio_busy,
                #[cfg(feature = "radio-rxen")]
                radio_rx_enable,
                #[cfg(feature = "radio-front-end")]
                radio_front_end,
            )
            .await;
            #[cfg(feature = "radio-sx127x")]
            let built = board_radio::new_radio_kind(radio_spi, radio_reset, radio_dio0).await;
            match built {
                // Initialized by the radio task, which retries a chip that
                // does not come up at first.
                Ok((kind, profile)) => Some((LoRa::uninitialized(kind, false, Delay), profile)),
                Err(error) => {
                    debug_log(format_args!("radio init FAILED (RF disabled): {error:?}"));
                    None
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            debug_log(format_args!(
                "radio init FAILED (RF disabled): no LoRa radio"
            ));
            None
        });
    match radio {
        Some((lora, profile)) => {
            debug_log(format_args!("radio: {}", profile.model));
            let _ = RADIO_PROFILE.init(profile);
            let rx_preamble_symbols = profile.rx_preamble_symbols;
            spawner.spawn(radio_task(lora, rx_preamble_symbols, profile.duty_cycled_rx()).unwrap());
            #[cfg(feature = "rx-irq-stats")]
            spawner.spawn(rx_irq_stats_task(rx_preamble_symbols).unwrap());
        }
        None => {
            let _ = RADIO_PROFILE.init(ABSENT_RADIO_PROFILE);
            spawner.spawn(radio_absent_task().unwrap());
        }
    }
    spawner.spawn(radio_mux_task().unwrap());

    // ── The wired transport ───────────────────────────────────────────────
    // The same port `esp-println` writes to: UART0 behind the CP2102
    // bridge, or the chip's native USB-Serial-JTAG where the USB-C
    // socket wires straight to the SoC. Claiming it resets the TX FIFO,
    // which truncates whatever `esp-println` left in flight; drain by
    // time (20 ms clears a 64-byte FIFO at 115200 baud roughly four
    // times over). The console goes quiet from here.
    Timer::after_millis(20).await;
    #[cfg(feature = "board-heltec-v3")]
    let uart = Uart::new(peripherals.UART0, UartConfig::default())
        .unwrap()
        .with_rx(peripherals.GPIO44)
        .with_tx(peripherals.GPIO43)
        .into_async();
    #[cfg(feature = "board-heltec-v2")]
    let uart = Uart::new(peripherals.UART0, UartConfig::default())
        .unwrap()
        .with_rx(peripherals.GPIO3)
        .with_tx(peripherals.GPIO1)
        .into_async();
    #[cfg(not(feature = "wired-usb-serial-jtag"))]
    spawner.spawn(uart_host_task(uart, panic_report.clone()).unwrap());
    // Pinless: the peripheral owns GPIO19/20 itself. The supervisor
    // constructs and drops the driver as a host comes and goes.
    #[cfg(feature = "wired-usb-serial-jtag")]
    spawner.spawn(wired_transport_task(peripherals.USB_DEVICE, panic_report.clone()).unwrap());
    #[cfg(feature = "usb-presence-sof")]
    spawner.spawn(usb_presence_task().unwrap());
    #[cfg(all(feature = "wired-usb-serial-jtag", not(feature = "usb-presence-sof")))]
    spawner.spawn(usb_vbus_task().unwrap());
    // The application's UART: UART0 on the header's D6 (TX) and D7 (RX),
    // free here because the host's wired transport is the native USB
    // port. The boot ROM prints on D6 at every reset, which the
    // application reads as a lost frame: the radio has restarted, and
    // that is the right reading.
    #[cfg(feature = "ulcp-uart")]
    spawner.spawn(
        application_uart_task(
            Uart::new(
                peripherals.UART0,
                UartConfig::default()
                    .with_baudrate(ULCP_UART_BAUD)
                    .with_rx(esp_hal::uart::RxConfig::default().with_fifo_full_threshold(1)),
            )
            .unwrap()
            .with_rx(peripherals.GPIO44)
            .with_tx(peripherals.GPIO43)
            .into_async(),
        )
        .unwrap(),
    );

    #[cfg(feature = "vext")]
    vext.enable().await;

    // Construct shared buses before the session can accept host requests.
    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let i2c = I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(400)),
    )
    .unwrap()
    .with_sda(peripherals.GPIO17)
    .with_scl(peripherals.GPIO18)
    .into_async();
    #[cfg(feature = "board-heltec-v2")]
    let i2c = I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(400)),
    )
    .unwrap()
    .with_sda(peripherals.GPIO4)
    .with_scl(peripherals.GPIO15)
    .into_async();
    #[cfg(feature = "board-tbeam-supreme")]
    let i2c = I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(400)),
    )
    .unwrap()
    .with_sda(peripherals.GPIO17)
    .with_scl(peripherals.GPIO18)
    .into_async();
    // The header's D4/D5 pair, with nothing fitted. 100 kHz: whatever a
    // host hangs off it comes with its own wiring and pull-ups.
    #[cfg(feature = "board-xiao-esp32s3")]
    let i2c = I2c::new(
        peripherals.I2C0,
        I2cConfig::default().with_frequency(Rate::from_khz(100)),
    )
    .unwrap()
    .with_sda(peripherals.GPIO5)
    .with_scl(peripherals.GPIO6)
    .into_async();

    #[cfg(not(any(feature = "board-tlora-pager", feature = "board-tdeck")))]
    let i2c_bus: &'static board::I2cBus = {
        static I2C_BUS: StaticCell<board::I2cBus> = StaticCell::new();
        I2C_BUS.init(Mutex::new(i2c))
    };
    #[cfg(all(feature = "ulcp-i2c", feature = "board-tbeam-supreme"))]
    let (boot_oled, i2c_inventory) = {
        static INVENTORY: StaticCell<board::i2c::Inventory> = StaticCell::new();
        let inventory = INVENTORY.init_with(board::i2c::Inventory::new);
        let mut handle = I2cDevice::new(i2c_bus);
        // Bound startup even if a peripheral holds SCL. This HAL stops
        // the controller on cancellation; retain only completed probes.
        if embassy_time::with_timeout(Duration::from_millis(500), inventory.discover(&mut handle))
            .await
            .is_err()
        {
            debug_log(format_args!("i2c: startup discovery timed out"));
        }
        let oled = if let Some(addr) = inventory.panel_address() {
            let mut panel = display::new_display(handle, addr);
            match embassy_time::with_timeout(Duration::from_millis(200), panel.init()).await {
                Ok(Ok(())) => {
                    debug_log(format_args!("oled: sh1106 at 0x{addr:02x}"));
                    Some(panel)
                }
                _ => None,
            }
        } else {
            None
        };
        // PMIC bring-up already validated the chip ID; the RTC boot read
        // records presence even when its stored time is invalid.
        inventory.finish(oled.is_some(), true, wall_clock_rtc.is_some());
        (oled, &*inventory)
    };
    #[cfg(all(feature = "ulcp-i2c", feature = "board-tlora-pager"))]
    let host_buses = board::i2c::Buses { bus: pmu_bus };
    #[cfg(all(feature = "ulcp-i2c", feature = "pmic-axp2101"))]
    let host_buses = board::i2c::Buses {
        sensor: i2c_bus,
        pmu: pmu_bus,
        inventory: i2c_inventory,
    };
    #[cfg(all(
        feature = "ulcp-i2c",
        not(any(feature = "pmic-axp2101", feature = "board-tlora-pager"))
    ))]
    let host_buses = board::i2c::Buses { bus: i2c_bus };

    #[cfg(feature = "board-tbeam-supreme")]
    bme280::start(spawner, i2c_bus, pmu_bus).await;

    // The communicator's node, made here for the session, whose lists its
    // chat store keeps, for the chat task the device node's bring-up
    // starts, and for the interface below.
    #[cfg(feature = "communicator")]
    external::claim_chat_partition(flash, chat_partition.clone()).await;
    #[cfg(feature = "communicator")]
    let chat_node =
        heap::in_psram(|| external::communicator_node(chat_seeds, flash, chat_partition.clone()));

    // ── The ULCP session ─────────────────────────────────────────────────
    spawner.spawn(
        device_task(
            boot,
            proto_store,
            boot_snapshot,
            identity_store,
            boot_identity,
            identity_rng,
            node_counters,
            flash,
            partition,
            #[cfg(feature = "communicator")]
            limits_store,
            #[cfg(feature = "communicator")]
            boot_limits,
            #[cfg(feature = "communicator")]
            chat_node,
            #[cfg(feature = "communicator")]
            chat_partition,
            #[cfg(feature = "external-rtc")]
            wall_clock_rtc,
            #[cfg(feature = "ulcp-i2c")]
            host_buses,
            #[cfg(feature = "chip-esp32s3")]
            peripherals.SENS,
            #[cfg(feature = "pmic-axp2101")]
            pmic,
        )
        .unwrap(),
    );

    // ── Device node ──────────────────────────────────────────────────────
    // The device identity always exists by this point, so the full
    // MAC/node stack always comes up on mux client B; whether it
    // transmits is a matter of configuration, not of whether a key was
    // ever provisioned. A previous panic is reported independently; it
    // must not suppress the identity or mesh service on the next boot.
    let (identity_secret, _public) = boot_identity_keys
        .as_ref()
        .expect("a device identity is generated at boot when none is stored");
    debug_log(format_args!("node startup: spawning"));
    let t_frame_ms = umsh_radio_loraphy::airtime_ms(
        lora_phy::mod_params::SpreadingFactor::_7,
        lora_phy::mod_params::Bandwidth::_62KHz,
        umsh_radio_loraphy::MAX_PAYLOAD,
        TX_PREAMBLE_SYMBOLS,
    );
    spawner.spawn(
        device_node::bring_up(
            spawner,
            *identity_secret,
            node_seed,
            t_frame_ms,
            node_counters,
            &INPUT_CH,
            admin_nonce,
            #[cfg(feature = "communicator")]
            chat_node,
            #[cfg(feature = "lan-bearer")]
            network_stack,
        )
        .unwrap(),
    );

    // ── Battery, button ──────────────────────────────────────────────────
    // The sampler was constructed above, before the radio controller;
    // on a PMIC board the telemetry comes off the PMU bus instead.
    #[cfg(feature = "battery-adc")]
    spawner.spawn(battery_task(sampler).unwrap());
    #[cfg(feature = "pmic-axp2101")]
    spawner.spawn(battery_task(pmic).unwrap());
    #[cfg(not(feature = "input-gate"))]
    spawner.spawn(button_task(button).unwrap());

    // ── GNSS: UART1 to the receiver, powered by the pump ─────────────────
    // The pump owns when the receiver runs (`PROP_GNSS_ENABLED`); the
    // BSP's `Power` impl owns how, and its rail starts off. This board's
    // clock lives in the PCF8563, so nothing reads the receiver's own
    // RTC at boot.
    #[cfg(feature = "board-tbeam-supreme")]
    {
        let gnss_wake = Output::new(peripherals.GPIO7, Level::Low, OutputConfig::default());
        spawner.spawn(
            gnss_task(
                peripherals.UART1,
                peripherals.GPIO9,
                peripherals.GPIO8,
                board::gnss::Gnss::new(pmic, gnss_wake),
            )
            .unwrap(),
        );
    }

    // The connector is empty unless someone fits a receiver. One that is
    // missing is only a silent UART, and the pump waits on it alone.
    #[cfg(feature = "board-heltec-v4")]
    spawner.spawn(
        gnss_task(
            peripherals.UART1,
            peripherals.GPIO39,
            peripherals.GPIO38,
            board::gnss::Gnss::new(peripherals.GPIO34, peripherals.GPIO40, peripherals.GPIO42),
        )
        .unwrap(),
    );

    #[cfg(feature = "board-tlora-pager")]
    {
        spawner.spawn(
            gnss_task(
                peripherals.UART1,
                peripherals.GPIO4,
                peripherals.GPIO12,
                board::gnss::Gnss::new(expander),
            )
            .unwrap(),
        );
        // The tiles a map shows, shared by the interface and the task that
        // reads them from the card.
        #[cfg(feature = "map-tiles")]
        let shown_tiles = map_tiles::shared();
        #[cfg(all(feature = "communicator", not(feature = "map-tiles")))]
        let shown_tiles = &umsh_ux_communicator::model::NoTiles;
        if let Some((panel, splash)) = boot_display {
            #[cfg(not(feature = "communicator"))]
            spawner.spawn(ui::display_task(panel, splash).unwrap());
            #[cfg(feature = "communicator")]
            spawner.spawn(communicator::task(panel, splash, chat_node, shown_tiles).unwrap());
        }
        #[cfg(feature = "map-tiles")]
        spawner.spawn(map_tiles::task(panel_spi, sd_cs, shown_tiles).unwrap());
    }
    #[cfg(feature = "board-tdeck")]
    {
        // The Plus's own receiver, or one on the original's Grove port,
        // on the same UART0 pins (§12). Either is powered with the board.
        spawner.spawn(
            gnss_task(
                peripherals.UART1,
                peripherals.GPIO44,
                peripherals.GPIO43,
                board::gnss::Gnss,
            )
            .unwrap(),
        );
        // The tiles a map shows, shared by the interface and the task that
        // reads them from the card.
        #[cfg(feature = "map-tiles")]
        let shown_tiles = map_tiles::shared();
        #[cfg(all(feature = "communicator", not(feature = "map-tiles")))]
        let shown_tiles = &umsh_ux_communicator::model::NoTiles;
        if let Some((panel, splash)) = boot_display {
            spawner.spawn(communicator::task(panel, splash, chat_node, shown_tiles).unwrap());
        }
        #[cfg(feature = "map-tiles")]
        spawner.spawn(map_tiles::task(panel_spi, sd_cs, shown_tiles).unwrap());
    }

    // ── OLED, then hand the panel to its task ────────────────────────────
    // On a `Vext` board the panel and the rail that powers it move
    // together: the display task switches the panel off when attention
    // lapses and drops the rail entirely on the way into deep sleep. On
    // a PMIC board the panel's rail came up with the sensor rails and
    // drops in the shutdown path.
    #[cfg(any(feature = "board-heltec-v3", feature = "board-heltec-v4"))]
    let mut oled_reset = Output::new(peripherals.GPIO21, Level::High, OutputConfig::default());
    #[cfg(feature = "board-heltec-v2")]
    let mut oled_reset = Output::new(peripherals.GPIO16, Level::High, OutputConfig::default());

    #[cfg(feature = "display-ssd1306")]
    {
        let mut oled = display::new_display(I2cDevice::new(i2c_bus));
        display::reset(&mut oled_reset).await;
        if oled.init().await.is_ok() {
            spawner.spawn(ui::display_task(oled, vext).unwrap());
        } else {
            BOOT_SPLASH_ACTIVE.store(false, Ordering::Release);
        }
    }
    // The SH1106's address is a population variable and there is no
    // reset pin—the rail is the reset, and it is already up. A panel
    // that does not answer leaves the board headless rather than
    // stopping the boot.
    #[cfg(all(feature = "display-sh1106", feature = "ulcp-i2c"))]
    {
        if let Some(oled) = boot_oled {
            spawner.spawn(ui::display_task(oled).unwrap());
        } else {
            BOOT_SPLASH_ACTIVE.store(false, Ordering::Release);
            debug_log(format_args!("oled: no initialized panel"));
        }
    }
    #[cfg(all(feature = "display-sh1106", not(feature = "ulcp-i2c")))]
    {
        let mut i2c = I2cDevice::new(i2c_bus);
        match display::probe(&mut i2c).await {
            Some(addr) => {
                debug_log(format_args!("oled: sh1106 at 0x{addr:02x}"));
                let mut oled = display::new_display(i2c, addr);
                if oled.init().await.is_ok() {
                    spawner.spawn(ui::display_task(oled).unwrap());
                } else {
                    BOOT_SPLASH_ACTIVE.store(false, Ordering::Release);
                }
            }
            None => {
                BOOT_SPLASH_ACTIVE.store(false, Ordering::Release);
                debug_log(format_args!("oled: no panel found"));
            }
        }
    }

    // ── BLE app: runs the pairing lattice + GATT transport forever ───────
    drop(boot_guard);
    #[cfg(feature = "ble")]
    ble::run(bt, ble_privacy_seed, ble_store_handle).await;
    // With no supervisor to become, main still must not return: what it
    // built above stays alive only as long as it does.
    #[cfg(not(feature = "ble"))]
    core::future::pending::<()>().await;
}
