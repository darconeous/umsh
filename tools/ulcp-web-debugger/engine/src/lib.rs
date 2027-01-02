//! Sans-IO host engine for browser and native ULCP tools.
//!
//! Browser APIs, clocks, and presentation deliberately live outside this
//! crate. Callers feed transport bytes, drain transport writes, and consume a
//! stable stream of serializable events.

use std::collections::VecDeque;

use serde::Serialize;
use umsh_core::{PacketHeader, PacketType, ParsedOptions, PayloadType, PublicKey, SourceAddrRef};
use umsh_ulcp::{
    BufferedRxMeta, Frame, FrameDescription, PropPayload, StreamPayload, capability_name,
    frame::{self, Cmd, TID_MAX},
    gatt, hdlc,
    ids::{PROTOCOL_MAJOR_VERSION, prop, stream},
    items::{self, Filter},
    meta::{RX_FLAG_ACKED, RX_FLAG_BUFFERED},
    property_name, pui,
};

#[cfg(feature = "sim-device")]
pub use umsh_ulcp_simdev::SimulatedDevice;

/// The browser-simulated device's shape: every optional surface enabled,
/// so the whole property schema is explorable, and no node behind it—
/// see [`umsh_ulcp_simdev::SessionConfig::mac_node`].
#[cfg(feature = "sim-device")]
pub fn web_sim_config() -> umsh_ulcp_simdev::SessionConfig {
    use umsh_ulcp::profiles;
    use umsh_ulcp_simdev::{
        AlertConfig, BatteryFields, DutyLedger, GnssConfig, IpConfig, RadioSettings, RxGains,
        SessionConfig, TimeConfig, WifiConfig,
    };
    SessionConfig {
        dev_version: "umsh-web-sim/0.1",
        // The simulator is not a board, and saying so exercises the
        // absent-model path a host has to tolerate.
        dev_model: None,
        reset_detail: None,
        panic_message: None,
        default_device_name: "Browser simulated device",
        mtu: 255,
        tx_preamble_symbols: 32,
        sync_word: profiles::DEFAULT.sync_word,
        min_tx_power_dbm: -9,
        max_tx_power_dbm: 22,
        rx_gains: RxGains::new(&[0, 3, 23, 26], 23),
        freq_khz_min: 150_000,
        freq_khz_max: 960_000,
        defaults: RadioSettings {
            enabled: false,
            freq_khz: profiles::DEFAULT.freq_khz,
            bw_hz: profiles::DEFAULT.bw_hz,
            sf: profiles::DEFAULT.sf,
            cr_denom: profiles::DEFAULT.cr_denom,
            tx_power_dbm: profiles::DEFAULT_TX_POWER_DBM,
            duty_cycled_rx: false,
            rx_gain_db: None,
        },
        default_duty_limit: 0xFFFF,
        duty: Box::leak(Box::new(DutyLedger::new())),
        battery_diagnostics: umsh_ulcp::battery_diagnostics::Fields::DIAGNOSTICS,
        // The browser simulator reports all three battery measurements.
        battery: Some(BatteryFields {
            voltage: true,
            level: true,
            charge_state: true,
        }),
        // Advertised so the property surface is explorable, even though
        // a browser tab has nothing to actually flash or beep.
        alert: Some(AlertConfig::DEFAULT),
        // Likewise for the clock and the receiver: the simulator keeps a
        // settable epoch and walks a scripted track, which is enough to
        // exercise every state of the property surface including the two
        // that matter most—a clock that is not set, and a receiver that
        // is switched off.
        time: Some(TimeConfig),
        gnss: Some(GnssConfig::DEFAULT),
        display_motion_wake: false,
        host_custody: true,
        illuminance: true,
        temperatures: true,
        // The simulator has no radio at all, but it does have a
        // reachability switch the debugger can flip, which is the whole
        // of what the capability claims.
        ble: true,
        ble_pairing: true,
        // A browser simulator has no Bluetooth address of its own.
        ble_address: None,
        ble_pin: true,
        uart_links: Default::default(),
        // The simulator restarts by rebuilding its session, which is
        // near enough a power cycle for the debugger to exercise.
        reboot: true,
        dev_identity: true,
        messaging: false,
        // No node behind the session: a backhaul would connect the host
        // to nothing, so the device must not claim `CAP_MAC_BACKHAUL`—
        // that claim is exactly what a bridge checks before trusting a
        // device to front a segment.
        stats: None,
        mac_node: false,
        meshcore_forwarder: false,
        lan_bearer: umsh_ulcp_simdev::LanBearerRole::None,
        // A station and a dual-stack, for the same reason as the clock
        // and the receiver: the simulator answers the whole property
        // surface, joins its own canned networks, and hands back an
        // address, so every state a host has to render is reachable from
        // a browser tab.
        wifi: Some(WifiConfig::STATION),
        ip: Some(IpConfig::DUAL),
        bridge_client: false,
        // One simulated bus with one register-file peripheral, so the
        // raw bus commands are explorable too.
        i2c_buses: umsh_ulcp_simdev::SIMULATED_I2C_BUSES,
        i2c_devices: umsh_ulcp_simdev::SIMULATED_I2C_DEVICES,
        node_msg: None,
    }
}

const FRAME_CAPACITY: usize = gatt::MAX_FRAME;
const RESPONSE_TIMEOUT_MS: u64 = 2_000;

/// The framing carried by the browser-owned physical link.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    SerialHdlc,
    BleSar,
}

/// Structured engine output. The JSON representation is the public browser
/// contract and can be reused by other web frontends.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(
    clippy::large_enum_variant,
    reason = "short-lived; serialized for the browser as soon as it is drained"
)]
pub enum Event {
    Trace {
        timestamp_ms: u64,
        direction: Direction,
        summary: String,
        raw_hex: Option<String>,
        redacted: bool,
    },
    Property {
        key: u32,
        name: Option<&'static str>,
        value_hex: String,
        decoded: Option<DecodedValue>,
        unsolicited: bool,
    },
    PropertyError {
        key: u32,
        name: Option<&'static str>,
        status: String,
    },
    CommandResult {
        command: &'static str,
        status: String,
        success: bool,
    },
    StreamRx {
        timestamp_ms: u64,
        stream: u32,
        data_hex: String,
        metadata: Option<RxMetadata>,
        metadata_error: Option<String>,
        packet: Option<PacketSummary>,
        packet_error: Option<String>,
    },
    Attached {
        protocol_major: u8,
        protocol_minor: u8,
        dev_version: Option<String>,
        boot_status: String,
        capabilities: Vec<Capability>,
        phy_mtu: Option<u16>,
    },
    ProtocolError {
        message: String,
    },
    Detached {
        reason: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    HostToDevice,
    DeviceToHost,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Capability {
    pub code: u32,
    pub name: Option<&'static str>,
}

/// Human-readable interpretation that accompanies, but never replaces, the
/// property's authoritative raw octets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DecodedValue {
    pub kind: &'static str,
    pub display: String,
    pub edit: Option<String>,
}

/// Presentation-neutral description of a known property. Web frontends can
/// render this as a table, form, or conversational settings surface without
/// carrying a second copy of the protocol schema.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PropertySpec {
    pub key: u32,
    pub name: &'static str,
    pub group: &'static str,
    pub description: &'static str,
    pub readable: bool,
    pub writable: bool,
    pub editor: &'static str,
    pub unit: Option<&'static str>,
    pub capability: Option<u32>,
    pub choices: &'static [PropertyChoice],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct PropertyChoice {
    pub value: &'static str,
    pub label: &'static str,
}

const SF_CHOICES: &[PropertyChoice] = &[
    choice("5", "SF5"),
    choice("6", "SF6"),
    choice("7", "SF7"),
    choice("8", "SF8"),
    choice("9", "SF9"),
    choice("10", "SF10"),
    choice("11", "SF11"),
    choice("12", "SF12"),
];
const BW_CHOICES: &[PropertyChoice] = &[
    choice("7810", "7.81 kHz"),
    choice("10420", "10.42 kHz"),
    choice("15630", "15.63 kHz"),
    choice("20830", "20.83 kHz"),
    choice("31250", "31.25 kHz"),
    choice("41670", "41.67 kHz"),
    choice("62500", "62.5 kHz"),
    choice("125000", "125 kHz"),
    choice("250000", "250 kHz"),
    choice("500000", "500 kHz"),
];
const CR_CHOICES: &[PropertyChoice] = &[
    choice("5", "4/5"),
    choice("6", "4/6"),
    choice("7", "4/7"),
    choice("8", "4/8"),
];

const ALERT_CHOICES: &[PropertyChoice] = &[choice("0", "ALERT_NONE"), choice("1", "ALERT_LOCATE")];

const MESHCORE_REGION_POLICY_CHOICES: &[PropertyChoice] = &[
    choice("0", "Open"),
    choice("1", "Scoped only"),
    choice("2", "Ignore"),
];

const fn choice(value: &'static str, label: &'static str) -> PropertyChoice {
    PropertyChoice { value, label }
}

const PROPERTY_SPECS: &[PropertySpec] = &[
    spec(
        prop::LAST_STATUS,
        "Protocol",
        "Last operation or reset status",
        true,
        false,
        "none",
        None,
        None,
    ),
    spec(
        prop::PROTOCOL_VERSION,
        "Protocol",
        "ULCP version",
        true,
        false,
        "none",
        None,
        None,
    ),
    spec(
        prop::DEV_VERSION,
        "Protocol",
        "Device firmware version",
        true,
        false,
        "none",
        None,
        None,
    ),
    // Optional and ungated, so it is fetched by the post-attach refresh
    // rather than the handshake—a device that refuses it simply shows
    // nothing, instead of stalling the attach announcement on a value
    // that may never arrive.
    spec(
        prop::DEV_MODEL,
        "Protocol",
        "Hardware model this firmware runs on",
        true,
        false,
        "none",
        None,
        None,
    ),
    spec(
        prop::INTERFACE_TYPE,
        "Protocol",
        "Network interface type",
        true,
        false,
        "none",
        None,
        None,
    ),
    spec(
        prop::CAPS,
        "Protocol",
        "Supported protocol capabilities",
        true,
        false,
        "none",
        None,
        None,
    ),
    spec(
        prop::PHY_ENABLED,
        "Radio",
        "Radio enabled",
        true,
        true,
        "boolean",
        None,
        None,
    ),
    spec(
        prop::PHY_FREQ,
        "Radio",
        "Center frequency",
        true,
        true,
        "integer",
        Some("kHz"),
        None,
    ),
    spec(
        prop::PHY_TX_POWER,
        "Radio",
        "Transmit power",
        true,
        true,
        "integer",
        Some("dBm"),
        None,
    ),
    spec(
        prop::PHY_RX_GAIN,
        "Radio",
        "Receive gain; empty for the device's default",
        true,
        true,
        "integer",
        Some("dB"),
        None,
    ),
    spec(
        prop::PHY_RX_GAINS,
        "Radio",
        "Receive gain settings",
        true,
        false,
        "none",
        Some("dB"),
        None,
    ),
    spec(
        prop::PHY_RSSI,
        "Radio",
        "Current received signal strength",
        true,
        false,
        "none",
        Some("dBm"),
        None,
    ),
    spec(
        prop::PHY_LORA_BW,
        "Radio",
        "LoRa bandwidth",
        true,
        true,
        "integer",
        Some("Hz"),
        Some(umsh_ulcp::ids::cap::PHY_LORA),
    ),
    spec(
        prop::PHY_LORA_SF,
        "Radio",
        "LoRa spreading factor",
        true,
        true,
        "integer",
        None,
        Some(umsh_ulcp::ids::cap::PHY_LORA),
    ),
    spec(
        prop::PHY_LORA_CR,
        "Radio",
        "LoRa coding-rate denominator",
        true,
        true,
        "integer",
        None,
        Some(umsh_ulcp::ids::cap::PHY_LORA),
    ),
    spec(
        prop::PHY_DUTY_CYCLED_RX,
        "Radio",
        "Sleep between listening windows",
        true,
        true,
        "boolean",
        None,
        None,
    ),
    spec(
        prop::PHY_MTU,
        "Radio",
        "Maximum raw radio frame size",
        true,
        false,
        "none",
        Some("octets"),
        None,
    ),
    spec(
        prop::PHY_T_FRAME,
        "Radio",
        "Maximum frame airtime at the current PHY settings",
        true,
        false,
        "none",
        Some("ms"),
        None,
    ),
    spec(
        prop::PHY_LORA_SW,
        "Radio",
        "LoRa sync word",
        true,
        true,
        "hex_integer",
        None,
        Some(umsh_ulcp::ids::cap::PHY_LORA),
    ),
    spec(
        prop::PHY_DUTY_NOW,
        "Radio",
        "Current transmit duty usage",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::PHY_DUTY_LIMIT),
    ),
    spec(
        prop::PHY_DUTY_LIMIT,
        "Radio",
        "Transmit duty limit (0–65535)",
        true,
        true,
        "integer",
        None,
        Some(umsh_ulcp::ids::cap::PHY_DUTY_LIMIT),
    ),
    spec(
        prop::MAC_PROMISCUOUS,
        "Host session",
        "Deliver every received frame",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::HOST_FILTER),
    ),
    spec(
        prop::NODE_MSG_LISTEN,
        "Host session",
        "Receive node messages",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::NODE_MSG),
    ),
    spec(
        prop::NODE_MSG_TYPES,
        "Device",
        "Payload types delivered over node messaging",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::NODE_MSG),
    ),
    spec(
        prop::NODE_MSG_MTU,
        "Device",
        "Longest node message payload",
        true,
        false,
        "none",
        Some("octets"),
        Some(umsh_ulcp::ids::cap::NODE_MSG),
    ),
    spec(
        prop::UART_WINDOW,
        "Device",
        "Octets each XON permits on this UART link",
        true,
        true,
        "integer",
        Some("octets"),
        None,
    ),
    spec(
        prop::SAVED,
        "Device",
        "Saved autonomous snapshot exists",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::SAVE),
    ),
    spec(
        prop::DEV_KEY,
        "Device",
        "Device identity public key",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::DEV_IDENTITY),
    ),
    spec(
        prop::DEV_PRIVATE_KEY,
        "Device",
        "Install or generate device identity",
        false,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::DEV_IDENTITY),
    ),
    spec(
        prop::DEV_GROUP_KEYS,
        "Device",
        "Device short group IDs",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::DEV_IDENTITY),
    ),
    spec(
        prop::DEV_PEERS,
        "Device",
        "Recognized device peers",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::DEV_IDENTITY),
    ),
    spec(
        prop::DEV_NAME,
        "Device",
        "Human-readable device name",
        true,
        true,
        "text",
        None,
        Some(umsh_ulcp::ids::cap::DEV_NAME),
    ),
    spec(
        prop::BATTERY_CURRENT,
        "Device",
        "Battery current",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_CURRENT),
        None,
    ),
    spec(
        prop::BATTERY_REMAINING_CAPACITY,
        "Device",
        "Battery remaining capacity",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_REMAINING_CAPACITY),
        None,
    ),
    spec(
        prop::BATTERY_FULL_CAPACITY,
        "Device",
        "Battery full capacity",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_FULL_CAPACITY),
        None,
    ),
    spec(
        prop::BATTERY_DESIGN_CAPACITY,
        "Device",
        "Battery design capacity",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_DESIGN_CAPACITY),
        None,
    ),
    spec(
        prop::BATTERY_EXT_POWER_PRESENT,
        "Device",
        "Battery ext power present",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_EXT_POWER_PRESENT),
        None,
    ),
    spec(
        prop::BATTERY_PRESENT,
        "Device",
        "Battery present",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_PRESENT),
        None,
    ),
    spec(
        prop::BATTERY_GAUGE_FULL,
        "Device",
        "Battery gauge full",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_GAUGE_FULL),
        None,
    ),
    spec(
        prop::BATTERY_GAUGE_INITIALIZED,
        "Device",
        "Battery gauge initialized",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_GAUGE_INITIALIZED),
        None,
    ),
    spec(
        prop::BATTERY_GAUGE_SMOOTHING,
        "Device",
        "Battery gauge smoothing",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_GAUGE_SMOOTHING),
        None,
    ),
    spec(
        prop::BATTERY_CHARGE_VOLTAGE_REQUEST,
        "Device",
        "Battery charge voltage request",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_CHARGE_VOLTAGE_REQUEST),
        None,
    ),
    spec(
        prop::BATTERY_GAUGE_FORMAT,
        "Device",
        "Battery gauge format",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_GAUGE_FORMAT),
        None,
    ),
    spec(
        prop::BATTERY_GAUGE_STATUS,
        "Device",
        "Battery gauge status",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_GAUGE_STATUS),
        None,
    ),
    spec(
        prop::BATTERY_GAUGE_OPERATION_STATUS,
        "Device",
        "Battery gauge operation status",
        true,
        false,
        "none",
        umsh_ulcp::battery_diagnostics::unit(prop::BATTERY_GAUGE_OPERATION_STATUS),
        None,
    ),
    spec(
        prop::BATTERY,
        "Device",
        "Battery status snapshot (sampled on request)",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::BATTERY),
    ),
    spec(
        prop::ILLUMINANCE,
        "Device",
        "Ambient illuminance (sampled on request)",
        true,
        false,
        "none",
        Some("mlux"),
        Some(umsh_ulcp::ids::cap::ILLUMINANCE),
    ),
    spec(
        prop::ALERT,
        "Device",
        "Locate alert: make the device conspicuous so it can be found",
        true,
        true,
        "choice",
        None,
        Some(umsh_ulcp::ids::cap::ALERT),
    ),
    spec(
        prop::ADVERT_INTERVAL,
        "Device",
        "Seconds between unsolicited advertisements, 0 for none",
        true,
        true,
        "integer",
        Some("s"),
        Some(umsh_ulcp::ids::cap::ADVERT),
    ),
    spec(
        prop::BEACON_INTERVAL,
        "Device",
        "Seconds between unsolicited beacons, 0 for none",
        true,
        true,
        "integer",
        Some("s"),
        Some(umsh_ulcp::ids::cap::ADVERT),
    ),
    spec(
        prop::STARTUP_BEACON,
        "Device",
        "Whether a beacon goes out once the device comes up",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::ADVERT),
    ),
    spec(
        prop::GNSS_ENABLED,
        "Positioning",
        "Whether the GNSS receiver is powered",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::GNSS_LOCATION,
        "Positioning",
        "Position of the last fix, or empty for no fix",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::GNSS_ALTITUDE,
        "Positioning",
        "Altitude of the last fix",
        true,
        false,
        "none",
        Some("m"),
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::GNSS_FIX,
        "Positioning",
        "Fix quality (0 while off or searching, never empty)",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::GNSS_PRECISION,
        "Positioning",
        "Estimated horizontal accuracy of the last fix",
        true,
        false,
        "none",
        Some("dm"),
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::GNSS_SATELLITES,
        "Positioning",
        "Satellites used, and optionally in view",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::TIME,
        "Positioning",
        "Wall clock in Unix seconds; empty means the device does not know",
        true,
        true,
        "integer",
        Some("s"),
        Some(umsh_ulcp::ids::cap::TIME),
    ),
    spec(
        prop::TZ_RULE,
        "Positioning",
        "Local time zone, as a POSIX TZ rule",
        true,
        true,
        "text",
        None,
        Some(umsh_ulcp::ids::cap::TIME),
    ),
    spec(
        prop::TIME_24H,
        "Positioning",
        "Whether a shown clock writes hours from 0 to 23",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::TIME),
    ),
    spec(
        prop::GNSS_IDENT_UPDATE,
        "Positioning",
        "Refresh the advertised node identity's location from fixes",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::GNSS_IDENT_PRECISION,
        "Positioning",
        "Precision the advertised location is clamped to",
        true,
        true,
        "integer",
        Some("bytes"),
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::GNSS_TIME_TRUST,
        "Positioning",
        "Whether receiver-derived time may set the wall clock",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::GNSS),
    ),
    spec(
        prop::HOST_KEY,
        "Host",
        "Attached host identity",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::HOST_FILTER),
    ),
    spec(
        prop::HOST_GROUP_KEYS,
        "Host",
        "Host short group IDs",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::HOST_KEYS),
    ),
    spec(
        prop::HOST_PEER_KEYS,
        "Host",
        "Provisioned host peers",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::HOST_KEYS),
    ),
    spec(
        prop::HOST_RX_FILTERS,
        "Host",
        "Explicit receive filters",
        true,
        false,
        "none",
        None,
        Some(umsh_ulcp::ids::cap::HOST_FILTER),
    ),
    spec(
        prop::HOST_AUTO_ACK,
        "Host",
        "Delegate acknowledgments to the device",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::HOST_AUTO_ACK),
    ),
    spec(
        prop::HOST_RX_QUEUE_COUNT,
        "Host",
        "Queued inbound frames",
        true,
        false,
        "none",
        Some("frames"),
        Some(umsh_ulcp::ids::cap::HOST_RX_QUEUE),
    ),
    spec(
        prop::HOST_RX_QUEUE_CAPACITY,
        "Host",
        "Inbound queue capacity",
        true,
        true,
        "integer",
        Some("frames"),
        Some(umsh_ulcp::ids::cap::HOST_RX_QUEUE),
    ),
    spec(
        prop::HOST_RX_QUEUE_DROPPED,
        "Host",
        "Frames dropped from the inbound queue",
        true,
        false,
        "none",
        Some("frames"),
        Some(umsh_ulcp::ids::cap::HOST_RX_QUEUE),
    ),
    spec(
        prop::MESHCORE_FORWARDING_ENABLED,
        "Repeater",
        "Forward MeshCore traffic too; unavailable under a key beginning 00 or FF",
        true,
        true,
        "boolean",
        None,
        Some(umsh_ulcp::ids::cap::MESHCORE_FORWARDER),
    ),
    spec(
        prop::MESHCORE_REGION_POLICY,
        "Repeater",
        "Which MeshCore floods to forward by region scope",
        true,
        true,
        "choice",
        None,
        Some(umsh_ulcp::ids::cap::MESHCORE_FORWARDER),
    ),
    spec(
        prop::BLE_PAIRING_PIN,
        "Bluetooth",
        "Pairing PIN (write-only)",
        false,
        false,
        "none",
        None,
        None,
    ),
];

#[allow(
    clippy::too_many_arguments,
    reason = "one row of the property table, kept on one line at each call"
)]
const fn spec(
    key: u32,
    group: &'static str,
    description: &'static str,
    readable: bool,
    writable: bool,
    editor: &'static str,
    unit: Option<&'static str>,
    capability: Option<u32>,
) -> PropertySpec {
    PropertySpec {
        key,
        name: match property_name(key) {
            Some(name) => name,
            None => "UNKNOWN",
        },
        group,
        description,
        readable,
        writable,
        editor,
        unit,
        capability,
        choices: match key {
            prop::PHY_LORA_BW => BW_CHOICES,
            prop::PHY_LORA_SF => SF_CHOICES,
            prop::PHY_LORA_CR => CR_CHOICES,
            prop::ALERT => ALERT_CHOICES,
            prop::MESHCORE_REGION_POLICY => MESHCORE_REGION_POLICY_CHOICES,
            _ => &[],
        },
    }
}

pub fn property_specs() -> &'static [PropertySpec] {
    PROPERTY_SPECS
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct RxMetadata {
    pub rssi_dbm: Option<i16>,
    pub lqi: Option<u8>,
    pub snr_cb: Option<i16>,
    pub buffered: bool,
    pub acknowledged: bool,
    pub age_s: u32,
    /// `RX_END`: when the frame finished arriving, in milliseconds on the
    /// device's reception clock. `None` when the device gave no time.
    pub rx_end_ms: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PacketSummary {
    pub packet_type: String,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub group_hint_hex: Option<String>,
    pub frame_counter: Option<u32>,
    /// The counter the frame's signature signs; `None` for an unsigned frame.
    pub signature_counter: Option<u32>,
    /// The 64 signature bytes. `None` when the frame is unsigned, and when
    /// `E` is set, where they are ciphertext until the frame is opened.
    pub signature_hex: Option<String>,
    pub encrypted: bool,
    pub ack_requested: bool,
    pub flood_remaining: Option<u8>,
    pub flood_accumulated: Option<u8>,
    pub header_len: usize,
    pub body_len: usize,
    pub mic_len: usize,
    pub body_hex: String,
    pub payload_type: Option<String>,
    pub options: Option<PacketOptionsSummary>,
    pub options_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PacketOptionsSummary {
    pub region: Option<String>,
    pub source_route_len: Option<usize>,
    pub trace_route_len: Option<usize>,
    pub min_rssi_dbm: Option<i16>,
    pub min_snr_db: Option<i8>,
    /// The Route Retry count: zero for a packet without the option.
    pub route_retry: u8,
    /// An unrecognized option a repeater must not forward the frame over.
    pub unknown_forwarding_critical: bool,
    /// An unrecognized option an endpoint must not deliver the frame over.
    pub unknown_delivery_critical: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    key: u32,
    deadline_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommonCommand {
    Nop,
    QueueDrain,
    Save,
    Clear,
    Restore,
}

impl CommonCommand {
    const fn name(self) -> &'static str {
        match self {
            Self::Nop => "nop",
            Self::QueueDrain => "queue_drain",
            Self::Save => "save",
            Self::Clear => "clear",
            Self::Restore => "restore",
        }
    }
}

#[derive(Default)]
struct AttachState {
    requested: bool,
    boot_status: Option<String>,
    protocol: Option<(u8, u8)>,
    dev_version: Option<Option<String>>,
    capabilities: Option<Vec<u32>>,
    phy_mtu: Option<Option<u16>>,
    announced: bool,
}

/// Transport-neutral debugger state machine.
pub struct DebuggerEngine {
    transport: Transport,
    hdlc: hdlc::Decoder<FRAME_CAPACITY>,
    sar: gatt::Reassembler<FRAME_CAPACITY>,
    outbound: VecDeque<Vec<u8>>,
    queued_gets: VecDeque<u32>,
    events: VecDeque<Event>,
    pending: [Option<Pending>; TID_MAX as usize + 1],
    pending_commands: [Option<CommonCommand>; TID_MAX as usize + 1],
    reset_requested: bool,
    next_tid: u8,
    now_ms: u64,
    ble_segment_payload: usize,
    attach: AttachState,
}

impl Default for DebuggerEngine {
    fn default() -> Self {
        Self::new(Transport::SerialHdlc)
    }
}

impl DebuggerEngine {
    pub fn new(transport: Transport) -> Self {
        Self {
            transport,
            hdlc: hdlc::Decoder::new(),
            sar: gatt::Reassembler::new(),
            outbound: VecDeque::new(),
            queued_gets: VecDeque::new(),
            events: VecDeque::new(),
            pending: [None; TID_MAX as usize + 1],
            pending_commands: [None; TID_MAX as usize + 1],
            reset_requested: false,
            next_tid: 1,
            now_ms: 0,
            ble_segment_payload: 19,
            attach: AttachState::default(),
        }
    }

    pub fn set_transport(&mut self, transport: Transport) {
        self.transport = transport;
        self.hdlc.reset();
        self.sar.reset();
        self.outbound.clear();
        self.queued_gets.clear();
        self.pending.fill(None);
        self.pending_commands.fill(None);
        self.reset_requested = false;
        self.attach = AttachState::default();
    }

    /// Set the number of frame octets carried after each one-byte SAR header.
    pub fn set_ble_segment_payload(&mut self, size: usize) -> Result<(), &'static str> {
        if !(1..=511).contains(&size) {
            return Err("BLE segment payload must be between 1 and 511 octets");
        }
        self.ble_segment_payload = size;
        Ok(())
    }

    /// Queue the non-destructive full-protocol attach reads.
    pub fn attach(&mut self) -> Result<(), &'static str> {
        self.attach = AttachState {
            requested: true,
            ..AttachState::default()
        };
        for key in [
            prop::LAST_STATUS,
            prop::PROTOCOL_VERSION,
            prop::DEV_VERSION,
            prop::CAPS,
            prop::PHY_MTU,
        ] {
            self.prop_get(key)?;
        }
        Ok(())
    }

    pub fn prop_get(&mut self, key: u32) -> Result<(), &'static str> {
        let tid = self.reserve_tid(key)?;
        let mut buf = [0u8; FRAME_CAPACITY];
        let len = frame::prop_get(&mut buf, tid, key).map_err(|_| "property id is too large")?;
        self.queue_frame(&buf[..len]);
        Ok(())
    }

    pub fn refresh_known_properties(&mut self) {
        if let Some(capabilities) = self.attach.capabilities.clone() {
            self.queue_supported_property_refresh(&capabilities);
        }
    }

    pub fn prop_set(&mut self, key: u32, value: &[u8]) -> Result<(), &'static str> {
        let tid = self.reserve_tid(key)?;
        let mut buf = [0u8; FRAME_CAPACITY];
        let len = frame::prop_set(&mut buf, tid, key, value)
            .map_err(|_| "property value does not fit in a ULCP frame")?;
        self.queue_frame(&buf[..len]);
        Ok(())
    }

    /// Encode a user-facing value according to the known property schema.
    pub fn prop_set_text(&mut self, key: u32, value: &str) -> Result<(), String> {
        let encoded = encode_property_text(key, value)?;
        self.prop_set(key, &encoded).map_err(str::to_owned)
    }

    pub fn prop_insert(&mut self, key: u32, value: &[u8]) -> Result<(), &'static str> {
        let tid = self.reserve_tid(key)?;
        let mut buf = [0u8; FRAME_CAPACITY];
        let len = frame::prop_insert(&mut buf, tid, key, value)
            .map_err(|_| "property item does not fit in a ULCP frame")?;
        self.queue_frame(&buf[..len]);
        Ok(())
    }

    pub fn prop_remove(&mut self, key: u32, value: &[u8]) -> Result<(), &'static str> {
        let tid = self.reserve_tid(key)?;
        let mut buf = [0u8; FRAME_CAPACITY];
        let len = frame::prop_remove(&mut buf, tid, key, value)
            .map_err(|_| "property selector does not fit in a ULCP frame")?;
        self.queue_frame(&buf[..len]);
        Ok(())
    }

    pub fn command(&mut self, command: &str) -> Result<(), &'static str> {
        if command == "reset" {
            let mut buf = [0u8; 4];
            let len = frame::reset(&mut buf, 0).map_err(|_| "could not encode reset command")?;
            self.reset_requested = true;
            self.queue_frame(&buf[..len]);
            return Ok(());
        }
        let command = match command {
            "nop" => CommonCommand::Nop,
            "queue_drain" => CommonCommand::QueueDrain,
            "save" => CommonCommand::Save,
            "clear" => CommonCommand::Clear,
            "restore" => CommonCommand::Restore,
            _ => return Err("unknown common command"),
        };
        let tid = self.reserve_tid(prop::LAST_STATUS)?;
        let mut buf = [0u8; 4];
        let encoded = match command {
            CommonCommand::Nop => frame::nop(&mut buf, tid),
            CommonCommand::QueueDrain => frame::queue_drain(&mut buf, tid),
            CommonCommand::Save => frame::save(&mut buf, tid),
            CommonCommand::Clear => frame::clear(&mut buf, tid),
            CommonCommand::Restore => frame::restore(&mut buf, tid),
        };
        let len = match encoded {
            Ok(len) => len,
            Err(_) => {
                self.pending[tid as usize] = None;
                return Err("could not encode common command");
            }
        };
        self.pending_commands[tid as usize] = Some(command);
        self.queue_frame(&buf[..len]);
        Ok(())
    }

    /// Feed a byte-stream chunk (serial) or one ATT value (BLE).
    pub fn ingest(&mut self, bytes: &[u8]) {
        match self.transport {
            Transport::SerialHdlc => {
                for &byte in bytes {
                    let outcome = self
                        .hdlc
                        .push(byte)
                        .map(|result| result.map(<[u8]>::to_vec));
                    if let Some(outcome) = outcome {
                        match outcome {
                            Ok(frame) => self.ingest_frame(&frame),
                            Err(error) => {
                                self.protocol_error(format!("HDLC decode error: {error:?}"))
                            }
                        }
                    }
                }
            }
            Transport::BleSar => {
                let outcome = self
                    .sar
                    .push(bytes)
                    .map(|result| result.map(<[u8]>::to_vec));
                if let Some(outcome) = outcome {
                    match outcome {
                        Ok(frame) => self.ingest_frame(&frame),
                        Err(error) => {
                            self.protocol_error(format!("BLE SAR decode error: {error:?}"))
                        }
                    }
                }
            }
        }
    }

    pub fn tick(&mut self, now_ms: u64) {
        self.now_ms = now_ms;
        for tid in 1..=TID_MAX {
            if self.pending[tid as usize].is_some_and(|pending| pending.deadline_ms <= now_ms) {
                let pending = self.pending[tid as usize].take().unwrap();
                if let Some(command) = self.pending_commands[tid as usize].take() {
                    self.events.push_back(Event::CommandResult {
                        command: command.name(),
                        status: "TIMEOUT".into(),
                        success: false,
                    });
                }
                self.protocol_error(format!(
                    "timed out waiting for {} (TID {tid})",
                    property_name(pending.key).unwrap_or("property response")
                ));
            }
        }
        self.pump_gets();
    }

    pub fn take_outbound(&mut self) -> Option<Vec<u8>> {
        self.outbound.pop_front()
    }

    pub fn take_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    pub fn disconnected(&mut self, reason: impl Into<String>) {
        self.pending.fill(None);
        self.pending_commands.fill(None);
        self.reset_requested = false;
        self.queued_gets.clear();
        self.events.push_back(Event::Detached {
            reason: reason.into(),
        });
    }

    fn queue_supported_property_refresh(&mut self, capabilities: &[u32]) {
        for spec in PROPERTY_SPECS {
            if !spec.readable
                || matches!(
                    spec.key,
                    prop::LAST_STATUS
                        | prop::PROTOCOL_VERSION
                        | prop::DEV_VERSION
                        | prop::CAPS
                        | prop::PHY_MTU
                )
                || spec
                    .capability
                    .is_some_and(|cap| !capabilities.contains(&cap))
            {
                continue;
            }
            if !self.queued_gets.contains(&spec.key)
                && !self
                    .pending
                    .iter()
                    .flatten()
                    .any(|pending| pending.key == spec.key)
            {
                self.queued_gets.push_back(spec.key);
            }
        }
        self.pump_gets();
    }

    fn pump_gets(&mut self) {
        while let Some(key) = self.queued_gets.pop_front() {
            match self.prop_get(key) {
                Ok(()) => {}
                Err("all ULCP transaction identifiers are busy") => {
                    self.queued_gets.push_front(key);
                    break;
                }
                Err(error) => {
                    self.protocol_error(format!("could not refresh property {key}: {error}"))
                }
            }
        }
    }

    fn reserve_tid(&mut self, key: u32) -> Result<u8, &'static str> {
        for _ in 0..TID_MAX {
            let tid = self.next_tid;
            self.next_tid = if tid == TID_MAX { 1 } else { tid + 1 };
            if self.pending[tid as usize].is_none() {
                self.pending[tid as usize] = Some(Pending {
                    key,
                    deadline_ms: self.now_ms.saturating_add(RESPONSE_TIMEOUT_MS),
                });
                return Ok(tid);
            }
        }
        Err("all ULCP transaction identifiers are busy")
    }

    fn queue_frame(&mut self, bytes: &[u8]) {
        self.trace(Direction::HostToDevice, bytes);
        match self.transport {
            Transport::SerialHdlc => {
                let mut encoded = vec![0; hdlc::max_encoded_len(bytes.len())];
                let len =
                    hdlc::encode_frame(bytes, &mut encoded).expect("sized for HDLC worst case");
                encoded.truncate(len);
                self.outbound.push_back(encoded);
            }
            Transport::BleSar => {
                for segment in gatt::segments(bytes, self.ble_segment_payload) {
                    let mut encoded = vec![0; segment.payload().len() + 1];
                    let len = segment
                        .write_to(&mut encoded)
                        .expect("exact SAR segment size");
                    encoded.truncate(len);
                    self.outbound.push_back(encoded);
                }
            }
        }
    }

    fn ingest_frame(&mut self, bytes: &[u8]) {
        self.trace(Direction::DeviceToHost, bytes);
        let Ok(frame) = Frame::parse(bytes) else {
            self.protocol_error("malformed ULCP frame".into());
            return;
        };
        // A command newer than this debugger is the device's business; the
        // trace above already shows it, and nothing here is wrong.
        let Some(command) = frame.command() else {
            return;
        };
        if command == Cmd::StrRecv {
            self.ingest_stream(frame.payload);
            return;
        }
        if !matches!(command, Cmd::PropIs | Cmd::PropInserted | Cmd::PropRemoved) {
            return;
        }
        let Ok(payload) = PropPayload::parse(frame.payload) else {
            self.protocol_error("malformed property payload".into());
            return;
        };
        let tid = frame.header.tid();
        let unsolicited = tid == 0;
        let pending = if unsolicited {
            None
        } else {
            match self.pending[tid as usize].take() {
                Some(pending) if pending.key == payload.key || payload.key == prop::LAST_STATUS => {
                    Some(pending)
                }
                Some(pending) => {
                    self.pending[tid as usize] = Some(pending);
                    self.protocol_error(format!(
                        "TID {tid} returned unexpected property {}",
                        payload.key
                    ));
                    None
                }
                None => {
                    self.protocol_error(format!("response for unused TID {tid}"));
                    None
                }
            }
        };
        let mut refresh_after_command = false;
        if payload.key == prop::LAST_STATUS
            && !unsolicited
            && let Some(command) = self.pending_commands[tid as usize].take()
        {
            let (status, success) = match pui::decode(payload.value) {
                Ok((code, _)) => (format!("{:?}", umsh_ulcp::Status(code)), code == 0),
                Err(_) => ("MALFORMED STATUS".into(), false),
            };
            self.events.push_back(Event::CommandResult {
                command: command.name(),
                status,
                success,
            });
            refresh_after_command = success;
        }
        if payload.key == prop::LAST_STATUS
            && pending.is_some_and(|pending| pending.key != prop::LAST_STATUS)
        {
            let requested = pending.expect("checked above").key;
            let status = pui::decode(payload.value)
                .map(|(code, _)| format!("{:?}", umsh_ulcp::Status(code)))
                .unwrap_or_else(|_| "MALFORMED STATUS".into());
            self.events.push_back(Event::PropertyError {
                key: requested,
                name: property_name(requested),
                status,
            });
            // A refusal answers an attach read as surely as a value does.
            if self.attach.requested {
                self.capture_attach_refusal(requested);
                self.maybe_announce_attached();
            }
            self.pump_gets();
            return;
        }
        self.events.push_back(Event::Property {
            key: payload.key,
            name: property_name(payload.key),
            value_hex: hex(payload.value),
            decoded: decode_property(payload.key, payload.value),
            unsolicited,
        });
        if payload.key == prop::LAST_STATUS
            && unsolicited
            && self.attach.announced
            && let Ok((code, _)) = pui::decode(payload.value)
        {
            let status = umsh_ulcp::Status(code);
            if status.is_reset() {
                let restore_tid = (1..=TID_MAX).find(|tid| {
                    self.pending_commands[*tid as usize] == Some(CommonCommand::Restore)
                });
                if self.reset_requested {
                    self.events.push_back(Event::CommandResult {
                        command: "reset",
                        status: format!("{status:?}"),
                        success: true,
                    });
                } else if status == umsh_ulcp::Status::RESET_RESTORED
                    && let Some(tid) = restore_tid
                {
                    self.events.push_back(Event::CommandResult {
                        command: "restore",
                        status: format!("{status:?}"),
                        success: true,
                    });
                    self.pending[tid as usize] = None;
                }
                self.reset_requested = false;
                self.pending.fill(None);
                self.pending_commands.fill(None);
                self.queued_gets.clear();
                refresh_after_command = true;
            }
        }
        if self.attach.requested {
            self.capture_attach_property(payload.key, payload.value);
            self.maybe_announce_attached();
        }
        if refresh_after_command {
            self.refresh_known_properties();
        }
        self.pump_gets();
    }

    fn ingest_stream(&mut self, payload: &[u8]) {
        let Ok(payload) = StreamPayload::parse(payload) else {
            self.protocol_error("malformed stream payload".into());
            return;
        };
        // Each stream has its own metadata; a node message's is not the
        // radio's.
        let (metadata, metadata_error) = if payload.stream == stream::NODE_MSG {
            match umsh_ulcp::node_msg::RecvMeta::parse(payload.metadata) {
                Ok(meta) => (
                    Some(RxMetadata {
                        rssi_dbm: meta.rssi_dbm,
                        lqi: None,
                        snr_cb: meta.snr_cb,
                        buffered: false,
                        acknowledged: meta.acked,
                        age_s: 0,
                        rx_end_ms: None,
                    }),
                    None,
                ),
                Err(error) => (None, Some(format!("{error:?}"))),
            }
        } else {
            Self::radio_metadata(payload.metadata)
        };
        let (packet, packet_error) = if payload.stream == stream::PHY_RAW {
            match PacketHeader::parse(payload.data) {
                Ok(header) => (Some(summarize_packet(payload.data, &header)), None),
                Err(error) => (None, Some(format!("{error:?}"))),
            }
        } else {
            (None, None)
        };
        self.events.push_back(Event::StreamRx {
            timestamp_ms: self.now_ms,
            stream: payload.stream,
            data_hex: hex(payload.data),
            metadata,
            metadata_error,
            packet,
            packet_error,
        });
    }

    /// Decode `STR_PHY_RAW` receive metadata.
    fn radio_metadata(metadata: &[u8]) -> (Option<RxMetadata>, Option<String>) {
        match BufferedRxMeta::decode(metadata) {
            Ok(meta) => (
                Some(RxMetadata {
                    rssi_dbm: meta.rx.rssi_dbm,
                    lqi: meta.rx.lqi.map(|value| value.get()),
                    snr_cb: meta.rx.snr_cb,
                    buffered: meta.flags & RX_FLAG_BUFFERED != 0,
                    acknowledged: meta.flags & RX_FLAG_ACKED != 0,
                    age_s: meta.age_s,
                    rx_end_ms: meta.rx_end_ms,
                }),
                None,
            ),
            Err(error) => (None, Some(format!("{error:?}"))),
        }
    }

    fn capture_attach_property(&mut self, key: u32, value: &[u8]) {
        match key {
            prop::LAST_STATUS => {
                // A PUI, optionally followed by a diagnostic string.
                self.attach.boot_status = Some(match pui::decode(value) {
                    Ok((status, _)) => format!("{:?}", umsh_ulcp::Status(status)),
                    Err(_) => "MALFORMED".into(),
                });
            }
            // Only the major version decides whether this is a device to
            // talk to; a minor mismatch SHOULD NOT be fatal, and octets
            // past the two the property defines are the sender's business.
            prop::PROTOCOL_VERSION => match value {
                [major, minor, ..] if *major == PROTOCOL_MAJOR_VERSION => {
                    self.attach.protocol = Some((*major, *minor));
                }
                [major, _, ..] => self.protocol_error(format!(
                    "unsupported protocol major version {major}; expected {PROTOCOL_MAJOR_VERSION}"
                )),
                _ => self.protocol_error("malformed PROP_PROTOCOL_VERSION".into()),
            },
            prop::DEV_VERSION => {
                let value = value.strip_suffix(&[0]).unwrap_or(value);
                self.attach.dev_version = Some(Some(String::from_utf8_lossy(value).into_owned()));
            }
            prop::CAPS => {
                // A malformed code ends the list; the ones before it stand.
                let mut rest = value;
                let mut caps = Vec::new();
                while let Ok((cap, used)) = pui::decode(rest) {
                    caps.push(cap);
                    rest = &rest[used..];
                }
                self.attach.capabilities = Some(caps);
            }
            prop::PHY_MTU => {
                self.attach.phy_mtu = Some(match value {
                    [lo, hi, ..] => Some(u16::from_le_bytes([*lo, *hi])),
                    _ => None,
                });
            }
            _ => {}
        }
    }

    /// Record an attach read the device refused. Everything but the
    /// protocol version describes the device, and a device that does not
    /// describe itself fully is still attached; the version is what says
    /// it speaks this protocol at all.
    fn capture_attach_refusal(&mut self, key: u32) {
        match key {
            prop::DEV_VERSION => self.attach.dev_version = Some(None),
            prop::CAPS => self.attach.capabilities = Some(Vec::new()),
            prop::PHY_MTU => self.attach.phy_mtu = Some(None),
            prop::PROTOCOL_VERSION => {
                self.protocol_error("the device refused PROP_PROTOCOL_VERSION".into());
            }
            _ => {}
        }
    }

    fn maybe_announce_attached(&mut self) {
        if self.attach.announced {
            return;
        }
        let (
            Some(boot_status),
            Some((protocol_major, protocol_minor)),
            Some(dev_version),
            Some(capabilities),
            Some(phy_mtu),
        ) = (
            self.attach.boot_status.clone(),
            self.attach.protocol,
            self.attach.dev_version.clone(),
            self.attach.capabilities.clone(),
            self.attach.phy_mtu,
        )
        else {
            return;
        };
        self.attach.announced = true;
        self.events.push_back(Event::Attached {
            protocol_major,
            protocol_minor,
            dev_version,
            boot_status,
            capabilities: capabilities
                .iter()
                .copied()
                .map(|code| Capability {
                    code,
                    name: capability_name(code),
                })
                .collect(),
            phy_mtu,
        });
        self.queue_supported_property_refresh(&capabilities);
    }

    fn trace(&mut self, direction: Direction, bytes: &[u8]) {
        let redacted = direction == Direction::HostToDevice && secret_bearing_write(bytes);
        self.events.push_back(Event::Trace {
            timestamp_ms: self.now_ms,
            direction,
            summary: FrameDescription(bytes).to_string(),
            raw_hex: (!redacted).then(|| hex(bytes)),
            redacted,
        });
    }

    fn protocol_error(&mut self, message: String) {
        self.events.push_back(Event::ProtocolError { message });
    }
}

fn decode_property(key: u32, value: &[u8]) -> Option<DecodedValue> {
    let decoded = match key {
        prop::LAST_STATUS => {
            let (code, used) = pui::decode(value).ok()?;
            let status = format!("{:?}", umsh_ulcp::Status(code));
            let detail = value.get(used..)?;
            let detail = detail.strip_suffix(&[0]).unwrap_or(detail);
            let detail = String::from_utf8_lossy(detail);
            let display = if detail.is_empty() {
                status
            } else {
                format!("{status}: {detail}")
            };
            ("status", display)
        }
        prop::PROTOCOL_VERSION if value.len() == 2 => {
            ("version", format!("{}.{}", value[0], value[1]))
        }
        prop::DEV_VERSION | prop::DEV_MODEL => {
            let value = value.strip_suffix(&[0]).unwrap_or(value);
            ("string", String::from_utf8(value.to_vec()).ok()?)
        }
        prop::DEV_NAME => ("string", String::from_utf8(value.to_vec()).ok()?),
        prop::INTERFACE_TYPE => {
            let (interface, used) = pui::decode(value).ok()?;
            if used != value.len() {
                return None;
            }
            let display = if interface == umsh_ulcp::ids::INTERFACE_TYPE {
                format!("UMSH ({interface})")
            } else {
                interface.to_string()
            };
            ("enum", display)
        }
        prop::ALERT => {
            let (code, _) = pui::decode(value).ok()?;
            let display = match umsh_ulcp::alert::AlertState::from_code(code) {
                Some(umsh_ulcp::alert::AlertState::None) => "ALERT_NONE".to_string(),
                Some(umsh_ulcp::alert::AlertState::Locate) => "ALERT_LOCATE".to_string(),
                None => format!("unknown ({code})"),
            };
            ("enum", display)
        }
        prop::CAPS => {
            let mut rest = value;
            let mut items = Vec::new();
            while !rest.is_empty() {
                let (code, used) = pui::decode(rest).ok()?;
                let item = capability_name(code)
                    .map(|name| format!("{name} ({code})"))
                    .unwrap_or_else(|| code.to_string());
                items.push(item);
                rest = &rest[used..];
            }
            (
                "capability_list",
                if items.is_empty() {
                    "none".into()
                } else {
                    items.join(", ")
                },
            )
        }
        prop::PHY_ENABLED
        | prop::PHY_DUTY_CYCLED_RX
        | prop::MAC_PROMISCUOUS
        | prop::NODE_MSG_LISTEN
        | prop::SAVED
        | prop::HOST_AUTO_ACK
        | prop::GNSS_ENABLED
        | prop::GNSS_IDENT_UPDATE
        | prop::GNSS_TIME_TRUST
        | prop::TIME_24H
        | prop::MESHCORE_FORWARDING_ENABLED
            if value.len() == 1 && value[0] <= 1 =>
        {
            ("boolean", (value[0] != 0).to_string())
        }
        prop::MESHCORE_REGION_POLICY if value.len() == 1 => (
            "enum",
            MESHCORE_REGION_POLICY_CHOICES
                .get(usize::from(value[0]))?
                .label
                .to_string(),
        ),
        // The state worth being able to see at a glance: a device that
        // does not know what time it is, and must therefore show no clock.
        prop::TIME if value.is_empty() => ("time", "not set".into()),
        prop::TIME if value.len() == 4 => {
            let epoch = u32::from_le_bytes(value.try_into().ok()?);
            let at = umsh_gnss::DateTime::from_unix(epoch);
            (
                "time",
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z ({epoch})",
                    at.year, at.month, at.day, at.hour, at.minute, at.second
                ),
            )
        }
        prop::TZ_RULE => ("tz_rule", String::from_utf8(value.to_vec()).ok()?),
        prop::GNSS_FIX if !value.is_empty() => (
            "enum",
            match umsh_ulcp::gnss::FixKind::from_wire(value[0]) {
                umsh_ulcp::gnss::FixKind::None => "no fix".to_string(),
                umsh_ulcp::gnss::FixKind::TwoD => "2D".to_string(),
                umsh_ulcp::gnss::FixKind::ThreeD => "3D".to_string(),
                umsh_ulcp::gnss::FixKind::Other(code) => format!("unknown ({code})"),
            },
        ),
        prop::GNSS_LOCATION if value.is_empty() => ("location", "no fix".into()),
        prop::GNSS_LOCATION if value.len() <= 7 => (
            "location",
            format!("{} ({} bytes precision)", hex(value), value.len()),
        ),
        prop::GNSS_ALTITUDE if value.is_empty() => ("int32", "unknown".into()),
        prop::GNSS_ALTITUDE if value.len() == 4 => (
            "int32",
            format!("{} m", i32::from_le_bytes(value.try_into().ok()?)),
        ),
        prop::GNSS_PRECISION if value.is_empty() => ("uint16", "unknown".into()),
        prop::GNSS_PRECISION if value.len() == 2 => {
            let dm = u16::from_le_bytes(value.try_into().ok()?);
            ("uint16", format!("~{}.{} m (estimated)", dm / 10, dm % 10))
        }
        prop::GNSS_SATELLITES => match value {
            [used] => ("satellites", format!("{used} used")),
            [used, in_view] => ("satellites", format!("{used} used of {in_view} in view")),
            _ => return None,
        },
        prop::GNSS_IDENT_PRECISION if value.len() == 1 => ("uint8", format!("{} bytes", value[0])),
        prop::ILLUMINANCE if value.is_empty() => ("uint32", "no reading".into()),
        prop::ILLUMINANCE if value.len() == 4 => {
            let millilux = u32::from_le_bytes(value.try_into().ok()?);
            (
                "uint32",
                format!("{}.{:03} lux", millilux / 1000, millilux % 1000),
            )
        }
        prop::ADVERT_INTERVAL | prop::BEACON_INTERVAL if value.len() == 4 => {
            let seconds = u32::from_le_bytes(value.try_into().ok()?);
            match seconds {
                0 => ("uint32", "off".to_string()),
                seconds => ("uint32", format!("every {seconds} s")),
            }
        }
        prop::PHY_T_FRAME if value.len() == 4 => {
            let ms = u32::from_le_bytes(value.try_into().ok()?);
            ("uint32", format!("{ms} ms"))
        }
        prop::PHY_TX_POWER | prop::PHY_RSSI if value.len() == 1 => {
            ("dbm", format!("{} dBm", value[0] as i8))
        }
        prop::PHY_RX_GAIN if value.len() == 1 => ("db", format!("{} dB", value[0] as i8)),
        prop::PHY_RX_GAINS if !value.is_empty() => {
            let gains = umsh_ulcp::rx_gain::decode(value).map(|db| db.to_string());
            ("db_list", format!("{} dB", display_list(gains.collect())))
        }
        prop::PHY_LORA_SF | prop::PHY_LORA_CR if value.len() == 1 => {
            ("uint8", value[0].to_string())
        }
        prop::PHY_MTU
        | prop::NODE_MSG_MTU
        | prop::UART_WINDOW
        | prop::HOST_RX_QUEUE_COUNT
        | prop::HOST_RX_QUEUE_CAPACITY
            if value.len() == 2 =>
        {
            let number = u16::from_le_bytes(value.try_into().ok()?);
            let suffix = if matches!(key, prop::PHY_MTU | prop::NODE_MSG_MTU | prop::UART_WINDOW) {
                " octets"
            } else {
                " frames"
            };
            ("uint16", format!("{number}{suffix}"))
        }
        prop::PHY_LORA_SW if value.len() == 2 => (
            "uint16",
            format!("0x{:04x}", u16::from_le_bytes(value.try_into().ok()?)),
        ),
        prop::PHY_DUTY_NOW | prop::PHY_DUTY_LIMIT if value.len() == 2 => {
            let number = u16::from_le_bytes(value.try_into().ok()?);
            (
                "duty_cycle",
                format!("{:.3}% ({number})", f64::from(number) * 100.0 / 65535.0),
            )
        }
        prop::PHY_FREQ | prop::PHY_LORA_BW | prop::HOST_RX_QUEUE_DROPPED if value.len() == 4 => {
            let number = u32::from_le_bytes(value.try_into().ok()?);
            let suffix = match key {
                prop::PHY_FREQ => " kHz",
                prop::PHY_LORA_BW => " Hz",
                _ => " frames",
            };
            ("uint32", format!("{number}{suffix}"))
        }
        key if umsh_ulcp::battery_diagnostics::index(key).is_some() => {
            use umsh_ulcp::battery_diagnostics::{self, Value};
            let display = match Value::decode(key, value).ok()? {
                None => "unavailable".into(),
                Some(value) => match battery_diagnostics::unit(key) {
                    Some(unit) => format!("{value} {unit}"),
                    None => value.to_string(),
                },
            };
            ("battery_diagnostic", display)
        }
        prop::BATTERY => {
            let status = umsh_ulcp::battery::BatteryStatus::decode(value).ok()?;
            let display = if status.is_empty() {
                "reporting unsupported".to_string()
            } else {
                let voltage = status
                    .voltage_mv
                    .map_or("voltage unsupported".to_string(), |mv| format!("{mv} mV"));
                let level = status
                    .level_percent
                    .map_or("level unsupported".to_string(), |percent| {
                        format!("{percent}%")
                    });
                let state = match status.charge_state {
                    Some(umsh_ulcp::battery::BatteryChargeState::Discharging) => "discharging",
                    Some(umsh_ulcp::battery::BatteryChargeState::Charging) => "charging",
                    Some(umsh_ulcp::battery::BatteryChargeState::Charged) => "charged",
                    Some(umsh_ulcp::battery::BatteryChargeState::NotCharging) => "not charging",
                    None => "charge state unsupported",
                };
                format!("{voltage}, {level}, {state}")
            };
            ("battery", display)
        }
        prop::DEV_KEY | prop::HOST_KEY if value.is_empty() => {
            ("public_key", "not configured".into())
        }
        prop::DEV_KEY | prop::HOST_KEY if value.len() == 32 => {
            let key = PublicKey(value.try_into().ok()?);
            ("public_key", key.to_string())
        }
        // A device reports each key it holds as its short group ID, never
        // as the key a host writes.
        prop::DEV_GROUP_KEYS | prop::HOST_GROUP_KEYS => {
            let items = items::fixed_items::<{ items::SHORT_GROUP_ID_LEN }>(value).ok()?;
            let values = items.map(|item| hex(item)).collect::<Vec<_>>();
            ("group_list", display_list(values))
        }
        prop::DEV_PEERS | prop::HOST_PEER_KEYS => {
            let items = items::fixed_items::<32>(value).ok()?;
            let values = items
                .map(|item| PublicKey(*item).to_string())
                .collect::<Vec<_>>();
            ("public_key_list", display_list(values))
        }
        prop::HOST_RX_FILTERS => {
            let prefixed = items::prefixed_items(value)
                .map(|item| item.and_then(Filter::decode))
                .collect::<Result<Vec<_>, _>>();
            let filters = match prefixed {
                Ok(filters) => filters,
                Err(_) => vec![Filter::decode(value).ok()?],
            };
            let values = filters.into_iter().map(format_filter).collect();
            ("filter_list", display_list(values))
        }
        _ => return None,
    };
    Some(DecodedValue {
        kind: decoded.0,
        display: decoded.1,
        edit: editable_property_text(key, value),
    })
}

fn editable_property_text(key: u32, value: &[u8]) -> Option<String> {
    match key {
        prop::PHY_ENABLED
        | prop::PHY_DUTY_CYCLED_RX
        | prop::MAC_PROMISCUOUS
        | prop::NODE_MSG_LISTEN
        | prop::HOST_AUTO_ACK
        | prop::GNSS_ENABLED
        | prop::GNSS_IDENT_UPDATE
        | prop::GNSS_TIME_TRUST
        | prop::TIME_24H
        | prop::MESHCORE_FORWARDING_ENABLED
            if value.len() == 1 && value[0] <= 1 =>
        {
            Some((value[0] != 0).to_string())
        }
        prop::MESHCORE_REGION_POLICY if value.len() == 1 => Some(value[0].to_string()),
        // An unset clock has no text to edit; typing one is how it is set,
        // and an empty write is how it goes back to unset.
        prop::TIME if value.len() == 4 => {
            Some(u32::from_le_bytes(value.try_into().ok()?).to_string())
        }
        prop::TZ_RULE => String::from_utf8(value.to_vec()).ok(),
        prop::GNSS_IDENT_PRECISION if value.len() == 1 => Some(value[0].to_string()),
        prop::PHY_TX_POWER | prop::PHY_RX_GAIN if value.len() == 1 => {
            Some((value[0] as i8).to_string())
        }
        prop::PHY_LORA_SF | prop::PHY_LORA_CR if value.len() == 1 => Some(value[0].to_string()),
        prop::PHY_MTU | prop::HOST_RX_QUEUE_CAPACITY | prop::PHY_DUTY_LIMIT if value.len() == 2 => {
            Some(u16::from_le_bytes(value.try_into().ok()?).to_string())
        }
        prop::PHY_LORA_SW if value.len() == 2 => Some(format!(
            "0x{:04x}",
            u16::from_le_bytes(value.try_into().ok()?)
        )),
        prop::PHY_FREQ | prop::PHY_LORA_BW | prop::ADVERT_INTERVAL | prop::BEACON_INTERVAL
            if value.len() == 4 =>
        {
            Some(u32::from_le_bytes(value.try_into().ok()?).to_string())
        }
        prop::DEV_NAME => String::from_utf8(value.to_vec()).ok(),
        _ => None,
    }
}

fn encode_property_text(key: u32, value: &str) -> Result<Vec<u8>, String> {
    let text = value;
    let value = value.trim();
    match key {
        prop::PHY_ENABLED
        | prop::PHY_DUTY_CYCLED_RX
        | prop::MAC_PROMISCUOUS
        | prop::NODE_MSG_LISTEN
        | prop::HOST_AUTO_ACK
        | prop::GNSS_ENABLED
        | prop::GNSS_IDENT_UPDATE
        | prop::GNSS_TIME_TRUST
        | prop::TIME_24H
        | prop::MESHCORE_FORWARDING_ENABLED => {
            let parsed = match value.to_ascii_lowercase().as_str() {
                "true" | "1" | "on" | "yes" => 1,
                "false" | "0" | "off" | "no" => 0,
                _ => return Err("enter true or false".into()),
            };
            Ok(vec![parsed])
        }
        // An empty write returns the device to not knowing what time it
        // is, so it is a legitimate value rather than a parse failure.
        prop::TIME if value.is_empty() => Ok(Vec::new()),
        prop::TIME => Ok(
            parse_integer::<u32>(value, "Unix seconds, or empty to clear the clock")?
                .to_le_bytes()
                .to_vec(),
        ),
        prop::TZ_RULE => {
            if text.len() > 64 {
                return Err("a time zone rule is at most 64 octets".into());
            }
            Ok(value.as_bytes().to_vec())
        }
        prop::GNSS_IDENT_PRECISION => Ok(vec![parse_integer::<u8>(
            value,
            "a location precision from 1 to 7 bytes",
        )?]),
        prop::ADVERT_INTERVAL | prop::BEACON_INTERVAL => Ok(parse_integer::<u32>(
            value,
            "seconds, from 1200 (20 m) to 86400 (24 h), or 0 to send none",
        )?
        .to_le_bytes()
        .to_vec()),
        prop::MESHCORE_REGION_POLICY => Ok(vec![parse_integer::<u8>(
            value,
            "0 open, 1 scoped only, or 2 ignore",
        )?]),
        prop::PHY_TX_POWER => Ok(vec![
            parse_integer::<i8>(value, "an 8-bit signed integer")? as u8
        ]),
        // An empty write returns the gain to the device's default.
        prop::PHY_RX_GAIN if value.is_empty() => Ok(Vec::new()),
        prop::PHY_RX_GAIN => {
            Ok(vec![
                parse_integer::<i8>(value, "a gain in dB, or empty for the device's default")?
                    as u8,
            ])
        }
        prop::PHY_LORA_SF | prop::PHY_LORA_CR => Ok(vec![parse_integer::<u8>(
            value,
            "an 8-bit unsigned integer",
        )?]),
        prop::PHY_LORA_SW => Ok(parse_u16(value)?.to_le_bytes().to_vec()),
        prop::PHY_DUTY_LIMIT | prop::HOST_RX_QUEUE_CAPACITY | prop::UART_WINDOW => {
            Ok(parse_integer::<u16>(value, "a number from 0 to 65535")?
                .to_le_bytes()
                .to_vec())
        }
        prop::PHY_FREQ | prop::PHY_LORA_BW => {
            Ok(parse_integer::<u32>(value, "a 32-bit unsigned integer")?
                .to_le_bytes()
                .to_vec())
        }
        prop::DEV_NAME => {
            if text.is_empty() || text.len() > 64 || text.contains('\0') {
                return Err("device name must contain 1–64 UTF-8 octets".into());
            }
            Ok(text.as_bytes().to_vec())
        }
        _ => Err("this property does not have a typed editor".into()),
    }
}

fn parse_integer<T>(value: &str, expected: &str) -> Result<T, String>
where
    T: std::str::FromStr,
{
    value
        .replace('_', "")
        .parse()
        .map_err(|_| format!("enter {expected}"))
}

fn parse_u16(value: &str) -> Result<u16, String> {
    let compact = value.replace('_', "");
    if let Some(hex) = compact
        .strip_prefix("0x")
        .or_else(|| compact.strip_prefix("0X"))
    {
        u16::from_str_radix(hex, 16).map_err(|_| "enter a 16-bit integer such as 0x1424".into())
    } else {
        parse_integer(&compact, "a 16-bit integer such as 0x1424")
    }
}

/// A Region option as UEP-0023 § Display shows it: each listed code, or the
/// intent's value.
fn describe_region(region: umsh_core::RegionOption) -> String {
    match region {
        umsh_core::RegionOption::List(list) => list
            .iter()
            .map(|code| umsh_core::RegionCode::from_bytes(code).to_string())
            .collect::<Vec<_>>()
            .join(" "),
        umsh_core::RegionOption::Intent(intent) => format!("intent {intent}"),
    }
}

fn display_list(values: Vec<String>) -> String {
    if values.is_empty() {
        "none".into()
    } else {
        values.join(", ")
    }
}

fn format_filter(filter: Filter) -> String {
    match filter {
        Filter::DestHint(bytes) => format!("destination {}", umsh_core::NodeHint(bytes)),
        Filter::GroupHint(bytes) => format!("group hint {}", hex(&bytes)),
        Filter::PktType(packet_type) => format!("packet type {packet_type}"),
    }
}

fn summarize_packet(bytes: &[u8], header: &PacketHeader) -> PacketSummary {
    let source = match header.source {
        SourceAddrRef::Hint(hint) => Some(hint.to_string()),
        SourceAddrRef::FullKeyAt { offset } => bytes
            .get(offset..offset + 32)
            .and_then(|bytes| <&[u8; 32]>::try_from(bytes).ok())
            .map(|bytes| PublicKey(*bytes).to_string()),
        SourceAddrRef::Encrypted { .. } => Some("encrypted".into()),
        SourceAddrRef::None => None,
    };
    let encrypted = header
        .sec_info
        .is_some_and(|security| security.scf.encrypted());
    let payload_type = (!encrypted && header.packet_type() != PacketType::MacAck)
        .then(|| {
            bytes
                .get(header.body_range.start)
                .and_then(|byte| PayloadType::from_byte(*byte))
                .map(|payload_type| format!("{payload_type:?}"))
        })
        .flatten();
    let (options, options_error) = match ParsedOptions::extract(bytes, header.options_range.clone())
    {
        Ok(options) => (
            Some(PacketOptionsSummary {
                region: options.region.map(describe_region),
                source_route_len: options.source_route.map(|route| route.len()),
                trace_route_len: options.trace.map(|route| route.len()),
                min_rssi_dbm: options.min_rssi,
                min_snr_db: options.min_snr,
                route_retry: options.route_retry_count,
                unknown_forwarding_critical: options.has_unknown_forwarding_critical,
                unknown_delivery_critical: options.has_unknown_delivery_critical,
            }),
            None,
        ),
        Err(error) => (None, Some(format!("{error:?}"))),
    };
    PacketSummary {
        packet_type: format!("{:?}", header.packet_type()),
        source,
        destination: header.dst.map(|hint| hint.to_string()),
        group_hint_hex: header.group.map(|hint| hex(&hint.0)),
        frame_counter: header.sec_info.map(|info| info.frame_counter),
        signature_counter: header.signature().map(|signature| signature.counter),
        signature_hex: header
            .signature()
            .filter(|_| !encrypted)
            .and_then(|signature| bytes.get(signature.range.clone()))
            .map(hex),
        encrypted,
        ack_requested: header.ack_requested(),
        flood_remaining: header.flood_hops.map(|hops| hops.remaining()),
        flood_accumulated: header.flood_hops.map(|hops| hops.accumulated()),
        header_len: header.body_range.start,
        body_len: header.body_range.len(),
        mic_len: header.mic_range.len(),
        body_hex: hex(&bytes[header.body_range.clone()]),
        payload_type,
        options,
        options_error,
    }
}

fn secret_bearing_write(bytes: &[u8]) -> bool {
    let Ok(frame) = Frame::parse(bytes) else {
        return false;
    };
    if !matches!(frame.command(), Some(Cmd::PropSet | Cmd::PropInsert)) {
        return false;
    }
    let Ok(payload) = PropPayload::parse(frame.payload) else {
        return false;
    };
    matches!(
        payload.key,
        prop::DEV_PRIVATE_KEY
            | prop::DEV_GROUP_KEYS
            | prop::HOST_GROUP_KEYS
            | prop::HOST_PEER_KEYS
            | prop::BLE_PAIRING_PIN
            | prop::LIMITS_PIN
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").expect("writing to String cannot fail");
    }
    out
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::*;
    use wasm_bindgen::prelude::*;

    /// Minimal wasm-bindgen adapter. JSON events keep generated glue small and
    /// make the interface consumable by any browser UI architecture.
    #[wasm_bindgen(js_name = DebuggerEngine)]
    pub struct WebDebuggerEngine(DebuggerEngine);

    #[cfg(feature = "sim-device")]
    #[wasm_bindgen(js_name = SimulatedDevice)]
    pub struct WebSimulatedDevice(SimulatedDevice);

    #[wasm_bindgen(js_name = propertySpecs)]
    pub fn web_property_specs() -> String {
        serde_json::to_string(property_specs()).expect("property schema serialization")
    }

    #[wasm_bindgen(js_class = DebuggerEngine)]
    impl WebDebuggerEngine {
        #[wasm_bindgen(constructor)]
        pub fn new(transport: &str) -> Result<WebDebuggerEngine, JsError> {
            Ok(Self(DebuggerEngine::new(parse_transport(transport)?)))
        }

        pub fn set_transport(&mut self, transport: &str) -> Result<(), JsError> {
            self.0.set_transport(parse_transport(transport)?);
            Ok(())
        }

        pub fn set_ble_segment_payload(&mut self, size: usize) -> Result<(), JsError> {
            self.0.set_ble_segment_payload(size).map_err(JsError::new)
        }

        pub fn attach(&mut self) -> Result<(), JsError> {
            self.0.attach().map_err(JsError::new)
        }

        pub fn prop_get(&mut self, key: u32) -> Result<(), JsError> {
            self.0.prop_get(key).map_err(JsError::new)
        }

        pub fn refresh_known_properties(&mut self) {
            self.0.refresh_known_properties();
        }

        pub fn prop_set(&mut self, key: u32, value: &[u8]) -> Result<(), JsError> {
            self.0.prop_set(key, value).map_err(JsError::new)
        }

        pub fn prop_set_text(&mut self, key: u32, value: &str) -> Result<(), JsError> {
            self.0
                .prop_set_text(key, value)
                .map_err(|error| JsError::new(&error))
        }

        pub fn prop_insert(&mut self, key: u32, value: &[u8]) -> Result<(), JsError> {
            self.0.prop_insert(key, value).map_err(JsError::new)
        }

        pub fn prop_remove(&mut self, key: u32, value: &[u8]) -> Result<(), JsError> {
            self.0.prop_remove(key, value).map_err(JsError::new)
        }

        pub fn command(&mut self, command: &str) -> Result<(), JsError> {
            self.0.command(command).map_err(JsError::new)
        }

        pub fn ingest(&mut self, bytes: &[u8]) {
            self.0.ingest(bytes);
        }

        pub fn tick(&mut self, now_ms: f64) {
            self.0.tick(browser_millis(now_ms));
        }

        pub fn take_outbound(&mut self) -> Option<Vec<u8>> {
            self.0.take_outbound()
        }

        pub fn take_event(&mut self) -> Option<String> {
            self.0
                .take_event()
                .map(|event| serde_json::to_string(&event).expect("event serialization"))
        }

        pub fn disconnected(&mut self, reason: String) {
            self.0.disconnected(reason);
        }
    }

    #[cfg(feature = "sim-device")]
    #[wasm_bindgen(js_class = SimulatedDevice)]
    impl WebSimulatedDevice {
        #[wasm_bindgen(constructor)]
        pub fn new() -> WebSimulatedDevice {
            Self(SimulatedDevice::new(crate::web_sim_config()))
        }

        pub fn attach(&mut self) {
            self.0.attach();
        }

        pub fn detach(&mut self) {
            self.0.detach();
        }

        pub fn ingest(&mut self, bytes: &[u8], now_ms: f64) -> Result<(), JsError> {
            self.0
                .ingest(bytes, browser_millis(now_ms))
                .map_err(|error| JsError::new(&error))
        }

        pub fn take_outbound(&mut self) -> Option<Vec<u8>> {
            self.0.take_outbound()
        }

        pub fn inject_radio_rx(&mut self, bytes: &[u8], now_ms: f64) {
            self.0.inject_radio_rx(bytes, browser_millis(now_ms));
        }

        pub fn inject_demo_rx(&mut self, now_ms: f64) {
            self.0.inject_demo_rx(browser_millis(now_ms));
        }
    }

    fn browser_millis(value: f64) -> u64 {
        if value.is_finite() && value > 0.0 {
            value.min(u64::MAX as f64) as u64
        } else {
            0
        }
    }

    fn parse_transport(value: &str) -> Result<Transport, JsError> {
        match value {
            "serial_hdlc" => Ok(Transport::SerialHdlc),
            "ble_sar" => Ok(Transport::BleSar),
            _ => Err(JsError::new("transport must be serial_hdlc or ble_sar")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The editor's bandwidth choices carry display labels, so they are
    /// spelled out rather than generated—but a device would refuse any
    /// value outside the shared list, so the two must not drift.
    #[test]
    fn bandwidth_choices_match_the_shared_list() {
        let offered: Vec<u32> = BW_CHOICES
            .iter()
            .map(|choice| choice.value.parse().unwrap())
            .collect();
        assert_eq!(offered, umsh_ulcp::profiles::SUPPORTED_BANDWIDTHS_HZ);
    }

    fn drain_serial_frame(engine: &mut DebuggerEngine) -> Vec<u8> {
        let wire = engine.take_outbound().unwrap();
        let mut decoder = hdlc::Decoder::<FRAME_CAPACITY>::new();
        wire.into_iter()
            .find_map(|byte| decoder.push(byte).map(|result| result.unwrap().to_vec()))
            .unwrap()
    }

    fn send_property(engine: &mut DebuggerEngine, request: &[u8], value: &[u8]) {
        let parsed = Frame::parse(request).unwrap();
        let payload = PropPayload::parse(parsed.payload).unwrap();
        let mut response = [0; FRAME_CAPACITY];
        let len = frame::prop_is(&mut response, parsed.header.tid(), payload.key, value).unwrap();
        let mut wire = vec![0; hdlc::max_encoded_len(len)];
        let wire_len = hdlc::encode_frame(&response[..len], &mut wire).unwrap();
        engine.ingest(&wire[..wire_len]);
    }

    fn ingest_serial_frame(engine: &mut DebuggerEngine, ulcp_frame: &[u8]) {
        let mut wire = vec![0; hdlc::max_encoded_len(ulcp_frame.len())];
        let wire_len = hdlc::encode_frame(ulcp_frame, &mut wire).unwrap();
        engine.ingest(&wire[..wire_len]);
    }

    #[test]
    fn attach_correlates_properties_and_announces_dashboard() {
        let mut engine = DebuggerEngine::default();
        engine.attach().unwrap();
        let values: [&[u8]; 5] = [
            &[1],
            &[PROTOCOL_MAJOR_VERSION, 0],
            b"test-dev\0",
            &[8, 0x83, 0x04],
            &255u16.to_le_bytes(),
        ];
        for value in values {
            let request = drain_serial_frame(&mut engine);
            send_property(&mut engine, &request, value);
        }
        let events: Vec<_> = std::iter::from_fn(|| engine.take_event()).collect();
        assert!(events.iter().any(|event| matches!(event, Event::Attached {
            protocol_major: PROTOCOL_MAJOR_VERSION,
            dev_version,
            phy_mtu: Some(255),
            capabilities,
            ..
        } if dev_version.as_deref() == Some("test-dev")
            && capabilities.iter().map(|cap| cap.code).collect::<Vec<_>>() == [8, 515])));
    }

    /// A newer minor version, octets past a field's width, a refused
    /// description, and a command newer than this debugger: none of them
    /// keeps the dashboard from attaching, and none is a protocol error.
    #[test]
    fn attach_tolerates_what_binds_the_sender() {
        let mut engine = DebuggerEngine::default();
        engine.attach().unwrap();
        let values: [Option<&[u8]>; 5] = [
            Some(&[1, b'!']),
            Some(&[PROTOCOL_MAJOR_VERSION, 7, 9]),
            None,
            Some(&[8]),
            Some(&[255, 0, 0xEE]),
        ];
        for value in values {
            let request = drain_serial_frame(&mut engine);
            match value {
                Some(value) => send_property(&mut engine, &request, value),
                None => {
                    let tid = Frame::parse(&request).unwrap().header.tid();
                    let mut response = [0; FRAME_CAPACITY];
                    let len =
                        frame::last_status(&mut response, tid, umsh_ulcp::Status::PROP_NOT_FOUND)
                            .unwrap();
                    ingest_serial_frame(&mut engine, &response[..len]);
                }
            }
        }
        ingest_serial_frame(&mut engine, &[0x80, 0x7E]);
        let events: Vec<_> = std::iter::from_fn(|| engine.take_event()).collect();
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::ProtocolError { .. })),
            "{events:?}"
        );
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Attached {
                protocol_minor: 7,
                dev_version: None,
                phy_mtu: Some(255),
                ..
            }
        )));
    }

    #[test]
    fn ble_segments_round_trip_and_secret_writes_are_redacted() {
        let mut engine = DebuggerEngine::new(Transport::BleSar);
        engine.set_ble_segment_payload(3).unwrap();
        engine.prop_set(prop::BLE_PAIRING_PIN, b"123456").unwrap();
        assert!(matches!(
            engine.take_event(),
            Some(Event::Trace {
                redacted: true,
                raw_hex: None,
                ..
            })
        ));

        let segments: Vec<_> = std::iter::from_fn(|| engine.take_outbound()).collect();
        assert!(segments.len() > 1);
        let mut reassembler = gatt::Reassembler::<FRAME_CAPACITY>::new();
        let frame = segments
            .into_iter()
            .find_map(|segment| {
                reassembler
                    .push(&segment)
                    .map(|result| result.unwrap().to_vec())
            })
            .unwrap();
        assert_eq!(
            PropPayload::parse(Frame::parse(&frame).unwrap().payload)
                .unwrap()
                .value,
            b"123456"
        );
    }

    #[test]
    fn timeout_releases_transaction_identifier() {
        let mut engine = DebuggerEngine::default();
        engine.prop_get(prop::PHY_MTU).unwrap();
        engine.tick(RESPONSE_TIMEOUT_MS);
        assert!(matches!(engine.take_event(), Some(Event::Trace { .. })));
        assert!(
            matches!(engine.take_event(), Some(Event::ProtocolError { message }) if message.contains("timed out"))
        );
    }

    #[test]
    fn property_values_keep_raw_bytes_and_add_typed_display() {
        assert_eq!(
            decode_property(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
            Some(DecodedValue {
                kind: "uint32",
                display: "915000 kHz".into(),
                edit: Some("915000".into()),
            })
        );
        assert_eq!(
            decode_property(prop::PHY_ENABLED, &[1]).unwrap().display,
            "true"
        );
        assert!(decode_property(prop::PHY_ENABLED, &[2]).is_none());
        assert!(decode_property(2_000, &[1, 2, 3]).is_none());
        let short_ids = [[0x12; 16], [0x34; 16]].concat();
        for key in [prop::DEV_GROUP_KEYS, prop::HOST_GROUP_KEYS] {
            assert_eq!(
                decode_property(key, &short_ids).unwrap().display,
                format!("{}, {}", "12".repeat(16), "34".repeat(16))
            );
            assert_eq!(decode_property(key, &[]).unwrap().display, "none");
            assert!(decode_property(key, &short_ids[..4]).is_none());
        }
        assert_eq!(
            decode_property(prop::HOST_RX_FILTERS, &[2, 2, 0])
                .unwrap()
                .display,
            "packet type 0"
        );
    }

    #[test]
    fn receive_gain_reads_and_writes_as_signed_decibels() {
        assert_eq!(
            decode_property(prop::PHY_RX_GAIN, &[0xFE]),
            Some(DecodedValue {
                kind: "db",
                display: "-2 dB".into(),
                edit: Some("-2".into()),
            })
        );
        assert_eq!(
            decode_property(prop::PHY_RX_GAINS, &[0xFE, 3, 23, 26]),
            Some(DecodedValue {
                kind: "db_list",
                display: "-2, 3, 23, 26 dB".into(),
                edit: None,
            })
        );
        assert_eq!(
            encode_property_text(prop::PHY_RX_GAIN, "-2").unwrap(),
            [0xFE]
        );
        assert!(
            encode_property_text(prop::PHY_RX_GAIN, "")
                .unwrap()
                .is_empty()
        );
        assert!(encode_property_text(prop::PHY_RX_GAIN, "128").is_err());
    }

    #[test]
    fn battery_snapshots_decode_to_distinct_presentations() {
        // The empty value: battery powered, reporting unsupported.
        assert_eq!(
            decode_property(prop::BATTERY, &[]).unwrap().display,
            "reporting unsupported"
        );
        // The T-1000E shape: voltage + charge state, no level.
        assert_eq!(
            decode_property(prop::BATTERY, &[0b101, 0x74, 0x0E, 0])
                .unwrap()
                .display,
            "3700 mV, level unsupported, discharging"
        );
        // The full simulator shape.
        assert_eq!(
            decode_property(prop::BATTERY, &[0b111, 0x0F, 0x10, 87, 1])
                .unwrap()
                .display,
            "4111 mV, 87%, charging"
        );
        // Charge state alone: external power present, not charging.
        assert_eq!(
            decode_property(prop::BATTERY, &[0b100, 3]).unwrap().display,
            "voltage unsupported, level unsupported, not charging"
        );
        // Malformed: reserved bit, bad length. An unassigned charge code
        // is an unknown charge state, not a malformed snapshot.
        assert!(decode_property(prop::BATTERY, &[0b1000, 1]).is_none());
        assert!(decode_property(prop::BATTERY, &[0b001, 0x74]).is_none());
        assert!(decode_property(prop::BATTERY, &[0b100, 4]).is_some());
        // Battery is read-only: no typed editor.
        assert!(
            decode_property(prop::BATTERY, &[0b100, 2])
                .unwrap()
                .edit
                .is_none()
        );
    }

    #[test]
    fn known_property_schema_and_typed_writes_share_protocol_types() {
        let mut keys = property_specs()
            .iter()
            .map(|spec| spec.key)
            .collect::<Vec<_>>();
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), property_specs().len());
        assert!(
            property_specs()
                .iter()
                .all(|spec| property_name(spec.key) == Some(spec.name))
        );

        let mut engine = DebuggerEngine::default();
        engine.prop_set_text(prop::PHY_FREQ, "915_000").unwrap();
        let request = drain_serial_frame(&mut engine);
        let payload = PropPayload::parse(Frame::parse(&request).unwrap().payload).unwrap();
        assert_eq!(payload.key, prop::PHY_FREQ);
        assert_eq!(payload.value, &915_000u32.to_le_bytes());
        assert_eq!(encode_property_text(prop::PHY_ENABLED, "on").unwrap(), [1]);
        assert!(encode_property_text(prop::PHY_ENABLED, "maybe").is_err());
    }

    #[test]
    fn status_response_is_attributed_to_the_requested_property() {
        let mut engine = DebuggerEngine::default();
        engine.prop_get(prop::PHY_RSSI).unwrap();
        let request = drain_serial_frame(&mut engine);
        let request = Frame::parse(&request).unwrap();
        let mut response = [0; 16];
        let len = frame::last_status(
            &mut response,
            request.header.tid(),
            umsh_ulcp::Status::INVALID_STATE,
        )
        .unwrap();
        ingest_serial_frame(&mut engine, &response[..len]);
        assert!(matches!(engine.take_event(), Some(Event::Trace { .. })));
        assert!(matches!(engine.take_event(), Some(Event::Trace { .. })));
        assert!(matches!(engine.take_event(), Some(Event::PropertyError {
            key: prop::PHY_RSSI,
            status,
            ..
        }) if status == "Status::INVALID_STATE"));
    }

    #[test]
    fn late_property_response_still_updates_observed_state() {
        let mut engine = DebuggerEngine::default();
        engine.prop_get(prop::PHY_FREQ).unwrap();
        let request = drain_serial_frame(&mut engine);
        while engine.take_event().is_some() {}
        engine.tick(RESPONSE_TIMEOUT_MS);
        while engine.take_event().is_some() {}

        send_property(&mut engine, &request, &915_000u32.to_le_bytes());
        let events = std::iter::from_fn(|| engine.take_event()).collect::<Vec<_>>();
        assert!(events.iter().any(
            |event| matches!(event, Event::ProtocolError { message } if message.contains("unused TID"))
        ));
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Property {
                key: prop::PHY_FREQ,
                decoded: Some(DecodedValue { edit: Some(value), .. }),
                ..
            } if value == "915000"
        )));
    }

    #[test]
    fn mismatched_property_response_is_visible_without_consuming_request() {
        let mut engine = DebuggerEngine::default();
        engine.prop_get(prop::PHY_MTU).unwrap();
        let request = drain_serial_frame(&mut engine);
        let request = Frame::parse(&request).unwrap();
        while engine.take_event().is_some() {}

        let mut response = [0; 16];
        let len =
            frame::prop_is(&mut response, request.header.tid(), prop::PHY_ENABLED, &[1]).unwrap();
        ingest_serial_frame(&mut engine, &response[..len]);
        let events = std::iter::from_fn(|| engine.take_event()).collect::<Vec<_>>();
        assert!(events.iter().any(
            |event| matches!(event, Event::ProtocolError { message } if message.contains("unexpected property"))
        ));
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Property {
                key: prop::PHY_ENABLED,
                ..
            }
        )));
        assert!(engine.pending[request.header.tid() as usize].is_some());
    }

    #[test]
    fn common_command_reports_correlated_status() {
        let mut engine = DebuggerEngine::default();
        engine.command("save").unwrap();
        let request = drain_serial_frame(&mut engine);
        let request = Frame::parse(&request).unwrap();
        assert_eq!(request.command(), Some(Cmd::Save));

        let mut response = [0; 16];
        let len =
            frame::last_status(&mut response, request.header.tid(), umsh_ulcp::Status::OK).unwrap();
        ingest_serial_frame(&mut engine, &response[..len]);
        let events = std::iter::from_fn(|| engine.take_event()).collect::<Vec<_>>();
        assert!(events.iter().any(|event| matches!(
            event,
            Event::CommandResult {
                command: "save",
                success: true,
                ..
            }
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Property {
                key: prop::LAST_STATUS,
                ..
            }
        )));
    }

    #[test]
    fn lora_property_choices_match_device_constraints() {
        let bandwidth = property_specs()
            .iter()
            .find(|spec| spec.key == prop::PHY_LORA_BW)
            .unwrap();
        assert_eq!(bandwidth.choices.first().unwrap().value, "7810");
        assert_eq!(bandwidth.choices.last().unwrap().value, "500000");
        let spreading = property_specs()
            .iter()
            .find(|spec| spec.key == prop::PHY_LORA_SF)
            .unwrap();
        assert_eq!(spreading.choices.len(), 8);
        assert_eq!(spreading.choices.first().unwrap().value, "5");
        assert_eq!(spreading.choices.last().unwrap().value, "12");
    }

    fn summarize(bytes: &[u8]) -> PacketSummary {
        summarize_packet(bytes, &PacketHeader::parse(bytes).unwrap())
    }

    #[test]
    fn a_signed_broadcast_reports_its_signature_and_counter() {
        // Test-vectors Example 14.
        let frame = [
            0xC4, 0xED, 0x54, 0xA5, 0x9F, 0xB1, 0xAC, 0x3A, 0x51, 0x23, 0x93, 0x51, 0x36, 0x29,
            0x41, 0xB8, 0x68, 0xE8, 0x5A, 0x60, 0xE3, 0xD7, 0xB2, 0x48, 0x5D, 0x82, 0x88, 0x21,
            0xDC, 0x7A, 0x69, 0xC2, 0x79, 0x0D, 0x37, 0x00, 0x00, 0x00, 0x0E, 0x03, 0x79, 0xA8,
            0xFA, 0x3A, 0xB8, 0x6E, 0x4F, 0x59, 0xC7, 0x6F, 0x0E, 0xE6, 0x5C, 0x76, 0x6B, 0xD2,
            0xF1, 0x03, 0x38, 0x0E, 0x62, 0xD9, 0xAD, 0x4E, 0xE8, 0x66, 0xE5, 0x89, 0xB3, 0x56,
            0xC0, 0x54, 0xAC, 0xF8, 0x50, 0xAF, 0xD6, 0x9A, 0xDD, 0xB7, 0xA3, 0x8B, 0x7C, 0x18,
            0xE8, 0x77, 0xA6, 0xAA, 0x55, 0x84, 0x68, 0xF7, 0x01, 0x2F, 0xE0, 0x91, 0x24, 0x4E,
            0x6B, 0x89, 0x52, 0xBE, 0x0C, 0xFF, 0x48, 0x69,
        ];
        let summary = summarize(&frame);
        assert_eq!(summary.signature_counter, Some(14));
        let signature = summary.signature_hex.unwrap();
        assert_eq!(signature.len(), 128);
        assert!(signature.starts_with("0379a8fa3ab86e4f"), "{signature}");
        assert!(signature.ends_with("6b8952be0c"), "{signature}");
        // The signature's counter is the option's own; broadcasts have no SECINFO.
        assert_eq!(summary.frame_counter, None);
    }

    #[test]
    fn an_encrypted_signature_is_reported_without_its_ciphertext() {
        use umsh_core::{NodeHint, PacketBuilder};

        let mut buf = [0u8; 256];
        let mut packet = PacketBuilder::new(&mut buf)
            .multicast(umsh_core::GroupHint([0x7E, 0x5F]))
            .source_hint(NodeHint([0xA1, 0xB2, 0x03]))
            .frame_counter(7)
            .signed()
            .encrypted()
            .payload(b"help")
            .build()
            .unwrap();
        packet.signature_slot_mut().unwrap().fill(0xAB);
        let summary = summarize(packet.as_bytes());
        assert_eq!(summary.signature_counter, Some(7));
        assert_eq!(summary.signature_hex, None);

        let unsigned = summarize(&[0xC0, 0xA1, 0xB2, 0x03]);
        assert_eq!(unsigned.signature_counter, None);
        assert_eq!(unsigned.signature_hex, None);
    }

    #[test]
    fn unknown_critical_options_split_into_forwarding_and_delivery() {
        use umsh_core::{NodeHint, OptionNumber, PacketBuilder};

        let build = |number: u16| {
            let mut buf = [0u8; 256];
            let packet = PacketBuilder::new(&mut buf)
                .broadcast()
                .source_hint(NodeHint([0xA1, 0xB2, 0x03]))
                .option(OptionNumber::Unknown(number), &[0x01])
                .payload(b"hi")
                .build()
                .unwrap();
            summarize(packet).options.unwrap()
        };
        let delivery = build(12);
        assert!(delivery.unknown_delivery_critical);
        assert!(!delivery.unknown_forwarding_critical);
        let forwarding = build(1);
        assert!(forwarding.unknown_forwarding_critical);
        assert!(!forwarding.unknown_delivery_critical);
        let both = build(13);
        assert!(both.unknown_forwarding_critical && both.unknown_delivery_critical);
        let neither = build(10);
        assert!(!neither.unknown_forwarding_critical && !neither.unknown_delivery_critical);
    }

    #[test]
    fn stream_receive_decodes_metadata_and_packet_header() {
        let mut ulcp_frame = [0; FRAME_CAPACITY];
        let packet = [0xC0, 0xA1, 0xB2, 0x03];
        let metadata = [
            91,
            200,
            0xCB,
            0xFF,
            RX_FLAG_BUFFERED | RX_FLAG_ACKED,
            7,
            0,
            0,
            0,
        ];
        let len = frame::str_recv(&mut ulcp_frame, stream::PHY_RAW, &packet, &metadata).unwrap();
        let mut engine = DebuggerEngine::default();
        ingest_serial_frame(&mut engine, &ulcp_frame[..len]);

        assert!(matches!(engine.take_event(), Some(Event::Trace { .. })));
        assert!(matches!(engine.take_event(), Some(Event::StreamRx {
            stream: stream::PHY_RAW,
            metadata: Some(RxMetadata {
                rssi_dbm: Some(-91),
                lqi: Some(200),
                snr_cb: Some(-53),
                buffered: true,
                acknowledged: true,
                age_s: 7,
                rx_end_ms: None,
            }),
            packet: Some(PacketSummary {
                packet_type,
                encrypted: false,
                header_len: 4,
                body_len: 0,
                mic_len: 0,
                payload_type: None,
                ..
            }),
            packet_error: None,
            ..
        }) if packet_type == "Broadcast"));
    }

    #[test]
    fn stream_receive_decodes_the_reception_time() {
        let mut ulcp_frame = [0; FRAME_CAPACITY];
        let packet = [0xC0, 0xA1, 0xB2, 0x03];
        let mut metadata = [0; BufferedRxMeta::MAX_WIRE_LEN];
        let len = BufferedRxMeta {
            rx: umsh_ulcp::RxMeta {
                rssi_dbm: Some(-91),
                lqi: None,
                snr_cb: Some(-53),
            },
            flags: 0,
            age_s: 0,
            rx_end_ms: Some(0x8765_4321),
        }
        .encode(&mut metadata)
        .unwrap();
        let len =
            frame::str_recv(&mut ulcp_frame, stream::PHY_RAW, &packet, &metadata[..len]).unwrap();
        let mut engine = DebuggerEngine::default();
        ingest_serial_frame(&mut engine, &ulcp_frame[..len]);

        assert!(matches!(engine.take_event(), Some(Event::Trace { .. })));
        assert!(matches!(
            engine.take_event(),
            Some(Event::StreamRx {
                metadata: Some(RxMetadata {
                    buffered: false,
                    rx_end_ms: Some(0x8765_4321),
                    ..
                }),
                metadata_error: None,
                ..
            })
        ));
    }

    #[cfg(feature = "sim-device")]
    #[test]
    fn host_engine_attaches_through_real_simulated_session() {
        let mut engine = DebuggerEngine::default();
        let mut device = SimulatedDevice::new(crate::web_sim_config());
        device.attach();
        engine.tick(1_000);
        engine.attach().unwrap();

        while let Some(wire) = engine.take_outbound() {
            device.ingest(&wire, 1_000).unwrap();
            while let Some(response) = device.take_outbound() {
                engine.ingest(&response);
            }
        }

        let events: Vec<_> = std::iter::from_fn(|| engine.take_event()).collect();
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Attached {
                protocol_major: PROTOCOL_MAJOR_VERSION,
                dev_version,
                phy_mtu: Some(255),
                ..
            } if dev_version.as_deref() == Some("umsh-web-sim/0.1")
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Property {
                key: prop::PHY_FREQ,
                decoded: Some(_),
                ..
            }
        )));
        assert!(events.iter().any(|event| matches!(
            event,
            Event::Property {
                key: prop::BATTERY,
                decoded: Some(DecodedValue { kind: "battery", display, .. }),
                ..
            } if display == "4111 mV, 87%, charging"
        )));
        assert!(
            events
                .iter()
                .filter(|event| matches!(event, Event::Trace { .. }))
                .count()
                > 10
        );
    }

    #[cfg(feature = "sim-device")]
    #[test]
    fn a_simulated_reception_shows_its_end_time() {
        let mut engine = DebuggerEngine::default();
        let mut device = SimulatedDevice::new(crate::web_sim_config());
        device.attach();
        engine.tick(1_000);
        engine.attach().unwrap();
        let exchange = |engine: &mut DebuggerEngine, device: &mut SimulatedDevice| {
            while let Some(wire) = engine.take_outbound() {
                device.ingest(&wire, 1_000).unwrap();
                while let Some(response) = device.take_outbound() {
                    engine.ingest(&response);
                }
            }
        };
        exchange(&mut engine, &mut device);
        engine.prop_set(prop::PHY_ENABLED, &[1]).unwrap();
        exchange(&mut engine, &mut device);
        while engine.take_event().is_some() {}

        device.inject_demo_rx(2_000);
        while let Some(response) = device.take_outbound() {
            engine.ingest(&response);
        }

        let events: Vec<_> = std::iter::from_fn(|| engine.take_event()).collect();
        assert!(events.iter().any(|event| matches!(
            event,
            Event::StreamRx {
                stream: stream::PHY_RAW,
                metadata: Some(RxMetadata {
                    rx_end_ms: Some(2_000),
                    ..
                }),
                ..
            }
        )));
    }

    #[cfg(feature = "sim-device")]
    #[test]
    fn an_edited_receive_gain_shows_the_setting_selected() {
        let mut engine = DebuggerEngine::default();
        let mut device = SimulatedDevice::new(crate::web_sim_config());
        device.attach();
        engine.tick(1_000);
        engine.attach().unwrap();
        // The last value shown for the gain, once `engine` has been answered.
        let exchange = |engine: &mut DebuggerEngine, device: &mut SimulatedDevice| {
            while let Some(wire) = engine.take_outbound() {
                device.ingest(&wire, 1_000).unwrap();
                while let Some(response) = device.take_outbound() {
                    engine.ingest(&response);
                }
            }
            std::iter::from_fn(|| engine.take_event())
                .filter_map(|event| match event {
                    Event::Property {
                        key: prop::PHY_RX_GAIN,
                        decoded: Some(decoded),
                        ..
                    } => Some(decoded.display),
                    _ => None,
                })
                .last()
        };
        assert_eq!(exchange(&mut engine, &mut device).as_deref(), Some("23 dB"));
        for (text, shown) in [("25", "23 dB"), ("3", "3 dB"), ("", "23 dB")] {
            engine.prop_set_text(prop::PHY_RX_GAIN, text).unwrap();
            assert_eq!(
                exchange(&mut engine, &mut device).as_deref(),
                Some(shown),
                "{text:?}"
            );
        }
    }
}
