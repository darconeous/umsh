//! Allocation-free human-readable descriptions of ULCP values.
//!
//! Keeping this layer next to the wire grammar gives native tools, firmware
//! diagnostics, and browser clients one shared vocabulary without requiring
//! any of them to allocate.

use core::fmt;

use crate::{
    Status,
    frame::{Cmd, Frame, MultiEntries, MultiGetKeys, PropPayload, StreamPayload},
    ids::{cap, prop},
    pui,
};

/// The spec mnemonic for a known property identifier.
pub const fn property_name(key: u32) -> Option<&'static str> {
    Some(match key {
        prop::LAST_STATUS => "PROP_LAST_STATUS",
        prop::PROTOCOL_VERSION => "PROP_PROTOCOL_VERSION",
        prop::DEV_VERSION => "PROP_DEV_VERSION",
        prop::DEV_MODEL => "PROP_DEV_MODEL",
        prop::INTERFACE_TYPE => "PROP_INTERFACE_TYPE",
        prop::CAPS => "PROP_CAPS",
        prop::UPTIME => "PROP_UPTIME",
        prop::RESET_REASON => "PROP_RESET_REASON",
        prop::PANIC_MESSAGE => "PROP_PANIC_MESSAGE",
        prop::PHY_ENABLED => "PROP_PHY_ENABLED",
        prop::PHY_FREQ => "PROP_PHY_FREQ",
        prop::PHY_TX_POWER => "PROP_PHY_TX_POWER",
        prop::PHY_RSSI => "PROP_PHY_RSSI",
        prop::PHY_LORA_BW => "PROP_PHY_LORA_BW",
        prop::PHY_LORA_SF => "PROP_PHY_LORA_SF",
        prop::PHY_LORA_CR => "PROP_PHY_LORA_CR",
        prop::PHY_MTU => "PROP_PHY_MTU",
        prop::PHY_LORA_SW => "PROP_PHY_LORA_SW",
        prop::PHY_T_FRAME => "PROP_PHY_T_FRAME",
        prop::PHY_DUTY_CYCLED_RX => "PROP_PHY_DUTY_CYCLED_RX",
        prop::PHY_RX_GAIN => "PROP_PHY_RX_GAIN",
        prop::MAC_PROMISCUOUS => "PROP_MAC_PROMISCUOUS",
        prop::MAC_BACKHAUL => "PROP_MAC_BACKHAUL",
        prop::NODE_MSG_LISTEN => "PROP_NODE_MSG_LISTEN",
        prop::SAVED => "PROP_SAVED",
        prop::DEV_KEY => "PROP_DEV_KEY",
        prop::DEV_PRIVATE_KEY => "PROP_DEV_PRIVATE_KEY",
        prop::DEV_GROUP_KEYS => "PROP_DEV_GROUP_KEYS",
        prop::DEV_PEERS => "PROP_DEV_PEERS",
        prop::DEV_NAME => "PROP_DEV_NAME",
        prop::BATTERY => "PROP_BATTERY",
        prop::BATTERY_CURRENT => "PROP_BATTERY_CURRENT",
        prop::BATTERY_REMAINING_CAPACITY => "PROP_BATTERY_REMAINING_CAPACITY",
        prop::BATTERY_FULL_CAPACITY => "PROP_BATTERY_FULL_CAPACITY",
        prop::BATTERY_DESIGN_CAPACITY => "PROP_BATTERY_DESIGN_CAPACITY",
        prop::BATTERY_EXT_POWER_PRESENT => "PROP_BATTERY_EXT_POWER_PRESENT",
        prop::BATTERY_PRESENT => "PROP_BATTERY_PRESENT",
        prop::BATTERY_GAUGE_FULL => "PROP_BATTERY_GAUGE_FULL",
        prop::BATTERY_GAUGE_INITIALIZED => "PROP_BATTERY_GAUGE_INITIALIZED",
        prop::BATTERY_GAUGE_SMOOTHING => "PROP_BATTERY_GAUGE_SMOOTHING",
        prop::BATTERY_CHARGE_VOLTAGE_REQUEST => "PROP_BATTERY_CHARGE_VOLTAGE_REQUEST",
        prop::BATTERY_GAUGE_FORMAT => "PROP_BATTERY_GAUGE_FORMAT",
        prop::BATTERY_GAUGE_STATUS => "PROP_BATTERY_GAUGE_STATUS",
        prop::BATTERY_GAUGE_OPERATION_STATUS => "PROP_BATTERY_GAUGE_OPERATION_STATUS",
        prop::BATTERY_GAUGE_CONFIG => "PROP_BATTERY_GAUGE_CONFIG",
        prop::BATTERY_GAUGE_TELEMETRY => "PROP_BATTERY_GAUGE_TELEMETRY",
        prop::I2C_BUSES => "PROP_I2C_BUSES",
        prop::I2C_DEVICES => "PROP_I2C_DEVICES",

        prop::MAC_REPEATER_MODE => "PROP_MAC_REPEATER_MODE",
        prop::IDENT => "PROP_IDENT",
        prop::IDENT_ROLE => "PROP_IDENT_ROLE",
        prop::IDENT_MOBILE => "PROP_IDENT_MOBILE",
        prop::MAC_REPEATER_REGIONS => "PROP_MAC_REPEATER_REGIONS",
        prop::MAC_REPEATER_DEFAULT_REGION => "PROP_MAC_REPEATER_DEFAULT_REGION",
        prop::MAC_REPEATER_MIN_RSSI => "PROP_MAC_REPEATER_MIN_RSSI",
        prop::MAC_REPEATER_MIN_SNR => "PROP_MAC_REPEATER_MIN_SNR",
        prop::DEV_DISCOVERABLE => "PROP_DEV_DISCOVERABLE",
        prop::ALERT => "PROP_ALERT",
        prop::ADVERT_INTERVAL => "PROP_ADVERT_INTERVAL",
        prop::BEACON_INTERVAL => "PROP_BEACON_INTERVAL",
        prop::STARTUP_BEACON => "PROP_STARTUP_BEACON",
        prop::IDENT_LOCATION => "PROP_IDENT_LOCATION",
        prop::IDENT_ALTITUDE => "PROP_IDENT_ALTITUDE",
        prop::IDENT_CONTACT => "PROP_IDENT_CONTACT",
        prop::MAC_REPEATER_STATE => "PROP_MAC_REPEATER_STATE",
        prop::GNSS_ENABLED => "PROP_GNSS_ENABLED",
        prop::GNSS_LOCATION => "PROP_GNSS_LOCATION",
        prop::GNSS_ALTITUDE => "PROP_GNSS_ALTITUDE",
        prop::GNSS_FIX => "PROP_GNSS_FIX",
        prop::GNSS_PRECISION => "PROP_GNSS_PRECISION",
        prop::GNSS_SATELLITES => "PROP_GNSS_SATELLITES",
        prop::ILLUMINANCE => "PROP_ILLUMINANCE",
        prop::TEMPERATURES => "PROP_TEMPERATURES",
        prop::TEMPERATURE_NAMES => "PROP_TEMPERATURE_NAMES",
        prop::HOST_KEY => "PROP_HOST_KEY",
        prop::HOST_GROUP_KEYS => "PROP_HOST_GROUP_KEYS",
        prop::HOST_PEER_KEYS => "PROP_HOST_PEER_KEYS",
        prop::HOST_RX_FILTERS => "PROP_HOST_RX_FILTERS",
        prop::HOST_AUTO_ACK => "PROP_HOST_AUTO_ACK",
        prop::HOST_RX_QUEUE_COUNT => "PROP_HOST_RX_QUEUE_COUNT",
        prop::HOST_RX_QUEUE_CAPACITY => "PROP_HOST_RX_QUEUE_CAPACITY",
        prop::HOST_RX_QUEUE_DROPPED => "PROP_HOST_RX_QUEUE_DROPPED",
        prop::HOST_MUTED_GROUPS => "PROP_HOST_MUTED_GROUPS",
        prop::HOST_MUTED_PEERS => "PROP_HOST_MUTED_PEERS",
        prop::PHY_DUTY_NOW => "PROP_PHY_DUTY_NOW",
        prop::PHY_RX_DUTY => "PROP_PHY_RX_DUTY",
        prop::PHY_DUTY_LIMIT => "PROP_PHY_DUTY_LIMIT",
        prop::PHY_RX_GAINS => "PROP_PHY_RX_GAINS",
        prop::STAT_TX_PACKETS => "PROP_STAT_TX_PACKETS",
        prop::STAT_TX_CHANNEL_BUSY => "PROP_STAT_TX_CHANNEL_BUSY",
        prop::STAT_RX_PACKETS => "PROP_STAT_RX_PACKETS",
        prop::STAT_RX_BAD_CRC => "PROP_STAT_RX_BAD_CRC",
        prop::STAT_RX_NON_UMSH => "PROP_STAT_RX_NON_UMSH",
        prop::STAT_RX_ACCEPTED => "PROP_STAT_RX_ACCEPTED",
        prop::STAT_FORWARDED => "PROP_STAT_FORWARDED",
        prop::STAT_FORWARD_DROPPED => "PROP_STAT_FORWARD_DROPPED",
        prop::STAT_FORWARD_CANCELLED => "PROP_STAT_FORWARD_CANCELLED",
        prop::STAT_MESHCORE_SEEN => "PROP_STAT_MESHCORE_SEEN",
        prop::STAT_MESHCORE_FORWARDED_ROUTED => "PROP_STAT_MESHCORE_FORWARDED_ROUTED",
        prop::STAT_MESHCORE_FORWARDED_FLOOD => "PROP_STAT_MESHCORE_FORWARDED_FLOOD",
        prop::STAT_MESHCORE_DECLINED => "PROP_STAT_MESHCORE_DECLINED",
        prop::STAT_LAN_RX => "PROP_STAT_LAN_RX",
        prop::STAT_LAN_RX_LIMITED => "PROP_STAT_LAN_RX_LIMITED",
        prop::STAT_LAN_RX_MALFORMED => "PROP_STAT_LAN_RX_MALFORMED",
        prop::STAT_LAN_EXPORTED => "PROP_STAT_LAN_EXPORTED",
        prop::STAT_LAN_EXPORT_DROPPED => "PROP_STAT_LAN_EXPORT_DROPPED",
        prop::STAT_RX_OWN_HINT => "PROP_STAT_RX_OWN_HINT",
        prop::MAC_REPEATERS_HEARD => "PROP_MAC_REPEATERS_HEARD",
        prop::STAT_RADIO_RESETS => "PROP_STAT_RADIO_RESETS",
        prop::STAT_HOST_RX_DROPPED => "PROP_STAT_HOST_RX_DROPPED",
        prop::STAT_HOST_OUT_DROPPED => "PROP_STAT_HOST_OUT_DROPPED",
        prop::BLE_PAIRING_PIN => "PROP_BLE_PAIRING_PIN",
        prop::DEV_ADMINS => "PROP_DEV_ADMINS",
        prop::TIME => "PROP_TIME",
        prop::GNSS_IDENT_UPDATE => "PROP_GNSS_IDENT_UPDATE",
        prop::GNSS_IDENT_PRECISION => "PROP_GNSS_IDENT_PRECISION",
        prop::GNSS_TIME_TRUST => "PROP_GNSS_TIME_TRUST",
        prop::BLE_ENABLED => "PROP_BLE_ENABLED",
        prop::BLE_BOND_COUNT => "PROP_BLE_BOND_COUNT",
        prop::BLE_LINK => "PROP_BLE_LINK",
        prop::BLE_PAIRING => "PROP_BLE_PAIRING",
        prop::BLE_ADDRESS => "PROP_BLE_ADDRESS",
        prop::DISPLAY_MOTION_WAKE_ENABLED => "PROP_DISPLAY_MOTION_WAKE_ENABLED",
        prop::DISPLAY_BRIGHTNESS => "PROP_DISPLAY_BRIGHTNESS",
        prop::KEYBOARD_LIGHT => "PROP_KEYBOARD_LIGHT",
        prop::KEYBOARD_AIDS => "PROP_KEYBOARD_AIDS",
        prop::KEYBOARD_REPEAT_DELAY => "PROP_KEYBOARD_REPEAT_DELAY",
        prop::KEYBOARD_REPEAT_INTERVAL => "PROP_KEYBOARD_REPEAT_INTERVAL",
        prop::DIRECTIONS_ENABLED => "PROP_DIRECTIONS_ENABLED",
        prop::DISPLAY_TIMEOUT => "PROP_DISPLAY_TIMEOUT",
        prop::SOUND_ENABLED => "PROP_SOUND_ENABLED",
        prop::SOUND_VOLUME => "PROP_SOUND_VOLUME",
        prop::SETUP_COMPLETE => "PROP_SETUP_COMPLETE",
        prop::TEST_MESSAGE_ALERTS => "PROP_TEST_MESSAGE_ALERTS",
        prop::REFUSE_STRANGERS => "PROP_REFUSE_STRANGERS",
        prop::LIMITS => "PROP_LIMITS",
        prop::LIMITS_PIN => "PROP_LIMITS_PIN",
        prop::WIFI_ENABLED => "PROP_WIFI_ENABLED",
        prop::BRIDGE_ENABLED => "PROP_BRIDGE_ENABLED",
        prop::BRIDGE_HOST => "PROP_BRIDGE_HOST",
        prop::BRIDGE_PORT => "PROP_BRIDGE_PORT",
        prop::BRIDGE_SERVER_KEY => "PROP_BRIDGE_SERVER_KEY",
        prop::BRIDGE_LINK => "PROP_BRIDGE_LINK",
        prop::WIFI_NETWORKS => "PROP_WIFI_NETWORKS",
        prop::WIFI_NETWORK => "PROP_WIFI_NETWORK",
        prop::WIFI_SCANNING => "PROP_WIFI_SCANNING",
        prop::WIFI_SCAN_RESULTS => "PROP_WIFI_SCAN_RESULTS",
        prop::WIFI_LINK => "PROP_WIFI_LINK",
        prop::WIFI_RSSI => "PROP_WIFI_RSSI",
        prop::WIFI_MAC => "PROP_WIFI_MAC",
        prop::TZ_RULE => "PROP_TZ_RULE",
        prop::TIME_24H => "PROP_TIME_24H",
        prop::IPV4_STATE => "PROP_IPV4_STATE",
        prop::IPV4_CONFIG => "PROP_IPV4_CONFIG",
        prop::IPV4_ADDRESS => "PROP_IPV4_ADDRESS",
        prop::IPV6_STATE => "PROP_IPV6_STATE",
        prop::IPV6_CONFIG => "PROP_IPV6_CONFIG",
        prop::IPV6_ADDRESSES => "PROP_IPV6_ADDRESSES",
        prop::IP_DNS => "PROP_IP_DNS",
        prop::IP_RESOLVERS => "PROP_IP_RESOLVERS",
        prop::WIFI_AP_ENABLED => "PROP_WIFI_AP_ENABLED",
        prop::WIFI_AP_CONFIG => "PROP_WIFI_AP_CONFIG",
        prop::WIFI_AP_STATE => "PROP_WIFI_AP_STATE",
        prop::WIFI_AP_CLIENTS => "PROP_WIFI_AP_CLIENTS",
        prop::MESHCORE_FORWARDING_ENABLED => "PROP_MESHCORE_FORWARDING_ENABLED",
        prop::MESHCORE_REGION_POLICY => "PROP_MESHCORE_REGION_POLICY",
        prop::MESHCORE_REGIONS => "PROP_MESHCORE_REGIONS",
        prop::LAN_BEARER_ENABLED => "PROP_LAN_BEARER_ENABLED",
        prop::LAN_BEARER_GROUP => "PROP_LAN_BEARER_GROUP",
        prop::LAN_BEARER_INGRESS_LIMIT => "PROP_LAN_BEARER_INGRESS_LIMIT",
        prop::LAN_BEARER_STATE => "PROP_LAN_BEARER_STATE",
        prop::NODE_MSG_TYPES => "PROP_NODE_MSG_TYPES",
        prop::NODE_MSG_MTU => "PROP_NODE_MSG_MTU",
        prop::UART_WINDOW => "PROP_UART_WINDOW",
        _ => return None,
    })
}

/// Every property this module can name.
///
/// A tool that resolves a mnemonic back to an identifier derives its
/// lookup from this list rather than keeping a second copy of the table:
/// one place to add a property, one place that can fall out of date.
pub const PROPERTIES: &[u32] = &[
    prop::LAST_STATUS,
    prop::PROTOCOL_VERSION,
    prop::DEV_VERSION,
    prop::DEV_MODEL,
    prop::INTERFACE_TYPE,
    prop::CAPS,
    prop::UPTIME,
    prop::RESET_REASON,
    prop::PANIC_MESSAGE,
    prop::PHY_ENABLED,
    prop::PHY_FREQ,
    prop::PHY_TX_POWER,
    prop::PHY_RSSI,
    prop::PHY_LORA_BW,
    prop::PHY_LORA_SF,
    prop::PHY_LORA_CR,
    prop::PHY_MTU,
    prop::PHY_LORA_SW,
    prop::PHY_T_FRAME,
    prop::PHY_DUTY_CYCLED_RX,
    prop::PHY_RX_GAIN,
    prop::MAC_PROMISCUOUS,
    prop::MAC_BACKHAUL,
    prop::NODE_MSG_LISTEN,
    prop::SAVED,
    prop::DEV_KEY,
    prop::DEV_PRIVATE_KEY,
    prop::DEV_GROUP_KEYS,
    prop::DEV_PEERS,
    prop::DEV_NAME,
    prop::BATTERY,
    prop::BATTERY_CURRENT,
    prop::BATTERY_REMAINING_CAPACITY,
    prop::BATTERY_FULL_CAPACITY,
    prop::BATTERY_DESIGN_CAPACITY,
    prop::BATTERY_EXT_POWER_PRESENT,
    prop::BATTERY_PRESENT,
    prop::BATTERY_GAUGE_FULL,
    prop::BATTERY_GAUGE_INITIALIZED,
    prop::BATTERY_GAUGE_SMOOTHING,
    prop::BATTERY_CHARGE_VOLTAGE_REQUEST,
    prop::BATTERY_GAUGE_FORMAT,
    prop::BATTERY_GAUGE_STATUS,
    prop::BATTERY_GAUGE_OPERATION_STATUS,
    prop::BATTERY_GAUGE_CONFIG,
    prop::BATTERY_GAUGE_TELEMETRY,
    prop::MAC_REPEATER_MODE,
    prop::IDENT,
    prop::IDENT_ROLE,
    prop::IDENT_MOBILE,
    prop::MAC_REPEATER_REGIONS,
    prop::MAC_REPEATER_DEFAULT_REGION,
    prop::MAC_REPEATER_MIN_RSSI,
    prop::MAC_REPEATER_MIN_SNR,
    prop::DEV_DISCOVERABLE,
    prop::ALERT,
    prop::ADVERT_INTERVAL,
    prop::BEACON_INTERVAL,
    prop::STARTUP_BEACON,
    prop::IDENT_LOCATION,
    prop::IDENT_ALTITUDE,
    prop::IDENT_CONTACT,
    prop::MAC_REPEATER_STATE,
    prop::GNSS_ENABLED,
    prop::GNSS_LOCATION,
    prop::GNSS_ALTITUDE,
    prop::GNSS_FIX,
    prop::GNSS_PRECISION,
    prop::GNSS_SATELLITES,
    prop::ILLUMINANCE,
    prop::TEMPERATURES,
    prop::TEMPERATURE_NAMES,
    prop::HOST_KEY,
    prop::HOST_GROUP_KEYS,
    prop::HOST_PEER_KEYS,
    prop::HOST_RX_FILTERS,
    prop::HOST_AUTO_ACK,
    prop::HOST_RX_QUEUE_COUNT,
    prop::HOST_RX_QUEUE_CAPACITY,
    prop::HOST_RX_QUEUE_DROPPED,
    prop::HOST_MUTED_GROUPS,
    prop::HOST_MUTED_PEERS,
    prop::PHY_DUTY_NOW,
    prop::PHY_RX_DUTY,
    prop::PHY_DUTY_LIMIT,
    prop::PHY_RX_GAINS,
    prop::STAT_TX_PACKETS,
    prop::STAT_TX_CHANNEL_BUSY,
    prop::STAT_RX_PACKETS,
    prop::STAT_RX_BAD_CRC,
    prop::STAT_RX_NON_UMSH,
    prop::STAT_RX_ACCEPTED,
    prop::STAT_FORWARDED,
    prop::STAT_FORWARD_DROPPED,
    prop::STAT_FORWARD_CANCELLED,
    prop::STAT_MESHCORE_SEEN,
    prop::STAT_MESHCORE_FORWARDED_ROUTED,
    prop::STAT_MESHCORE_FORWARDED_FLOOD,
    prop::STAT_MESHCORE_DECLINED,
    prop::STAT_LAN_RX,
    prop::STAT_LAN_RX_LIMITED,
    prop::STAT_LAN_RX_MALFORMED,
    prop::STAT_LAN_EXPORTED,
    prop::STAT_LAN_EXPORT_DROPPED,
    prop::STAT_RX_OWN_HINT,
    prop::STAT_RADIO_RESETS,
    prop::STAT_HOST_RX_DROPPED,
    prop::STAT_HOST_OUT_DROPPED,
    prop::MAC_REPEATERS_HEARD,
    prop::BLE_PAIRING_PIN,
    prop::DEV_ADMINS,
    prop::TIME,
    prop::GNSS_IDENT_UPDATE,
    prop::GNSS_IDENT_PRECISION,
    prop::GNSS_TIME_TRUST,
    prop::BLE_ENABLED,
    prop::BLE_BOND_COUNT,
    prop::BLE_LINK,
    prop::BLE_PAIRING,
    prop::BLE_ADDRESS,
    prop::DISPLAY_MOTION_WAKE_ENABLED,
    prop::DISPLAY_BRIGHTNESS,
    prop::KEYBOARD_LIGHT,
    prop::KEYBOARD_AIDS,
    prop::KEYBOARD_REPEAT_DELAY,
    prop::KEYBOARD_REPEAT_INTERVAL,
    prop::DIRECTIONS_ENABLED,
    prop::DISPLAY_TIMEOUT,
    prop::SOUND_ENABLED,
    prop::SOUND_VOLUME,
    prop::SETUP_COMPLETE,
    prop::TEST_MESSAGE_ALERTS,
    prop::REFUSE_STRANGERS,
    prop::LIMITS,
    prop::LIMITS_PIN,
    prop::WIFI_ENABLED,
    prop::WIFI_NETWORKS,
    prop::WIFI_NETWORK,
    prop::WIFI_SCANNING,
    prop::WIFI_SCAN_RESULTS,
    prop::WIFI_LINK,
    prop::WIFI_RSSI,
    prop::WIFI_MAC,
    prop::TZ_RULE,
    prop::TIME_24H,
    prop::IPV4_STATE,
    prop::IPV4_CONFIG,
    prop::IPV4_ADDRESS,
    prop::IPV6_STATE,
    prop::IPV6_CONFIG,
    prop::IPV6_ADDRESSES,
    prop::IP_DNS,
    prop::IP_RESOLVERS,
    prop::WIFI_AP_ENABLED,
    prop::WIFI_AP_CONFIG,
    prop::WIFI_AP_STATE,
    prop::WIFI_AP_CLIENTS,
    prop::BRIDGE_ENABLED,
    prop::BRIDGE_HOST,
    prop::BRIDGE_PORT,
    prop::BRIDGE_SERVER_KEY,
    prop::BRIDGE_LINK,
    prop::I2C_BUSES,
    prop::I2C_DEVICES,
    prop::MESHCORE_FORWARDING_ENABLED,
    prop::MESHCORE_REGION_POLICY,
    prop::MESHCORE_REGIONS,
    prop::LAN_BEARER_ENABLED,
    prop::LAN_BEARER_GROUP,
    prop::LAN_BEARER_INGRESS_LIMIT,
    prop::LAN_BEARER_STATE,
    prop::NODE_MSG_TYPES,
    prop::NODE_MSG_MTU,
    prop::UART_WINDOW,
];

/// How a property's octets are meant to be read.
///
/// Enough to render a value a person can check and to accept one typed
/// by hand. Anything whose shape is a structure rather than a scalar—
/// a battery snapshot, an interleaved location, a table of keys—is
/// [`PropertyType::Bytes`], which is an honest answer: the octets are
/// the value, and whatever decodes them knows more than this table does.
///
/// Numerics are little-endian, as ULCP has them throughout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PropertyType {
    /// Optional battery scalar or tagged request, decoded by `battery_diagnostics::Value`.
    BatteryDiagnostic,
    /// One octet, 0 or 1.
    Bool,
    U8,
    U16,
    U32,
    I8,
    I16,
    I32,
    /// UTF-8, NUL-terminated on the wire.
    Text,
    /// A 32-octet Ed25519 public key or group key.
    Key32,
    /// A status code in PUI form.
    Status,
    /// Octets whose meaning is structural, not scalar.
    Bytes,
}

/// How to read a known property's octets.
///
/// A property absent from the table has no scalar reading, which is the
/// same answer as [`PropertyType::Bytes`] but says so by omission: the
/// caller knows it is looking at something this module has never heard
/// of rather than something deliberately opaque.
pub const fn property_type(key: u32) -> Option<PropertyType> {
    if crate::battery_diagnostics::index(key).is_some() {
        return Some(PropertyType::BatteryDiagnostic);
    }
    use PropertyType::{Bool, Bytes, I8, I16, I32, Key32, Status, Text, U8, U16, U32};
    Some(match key {
        prop::BATTERY_GAUGE_CONFIG | prop::BATTERY_GAUGE_TELEMETRY => Bytes,
        // Tables of bus and device items, decoded by `i2c::buses` and
        // `i2c::devices`.
        prop::I2C_BUSES | prop::I2C_DEVICES => Bytes,
        prop::TEMPERATURES | prop::TEMPERATURE_NAMES | prop::PHY_RX_GAINS => Bytes,
        // A reset code, then optionally text; the code is what a scalar
        // reading shows.
        prop::LAST_STATUS | prop::RESET_REASON => Status,
        // Major and minor, one octet each.
        prop::PROTOCOL_VERSION => Bytes,
        prop::DEV_VERSION | prop::DEV_MODEL | prop::DEV_NAME | prop::PANIC_MESSAGE => Text,
        prop::INTERFACE_TYPE => U32,
        // A list of capability codes in PUI form.
        prop::CAPS => Bytes,
        prop::UPTIME => U32,
        prop::PHY_ENABLED | prop::PHY_DUTY_CYCLED_RX => Bool,
        prop::PHY_FREQ => U32,
        prop::PHY_TX_POWER | prop::PHY_RX_GAIN | prop::PHY_RSSI => I8,
        prop::PHY_LORA_BW | prop::PHY_T_FRAME => U32,
        prop::PHY_LORA_SF | prop::PHY_LORA_CR => U8,
        prop::PHY_MTU | prop::PHY_LORA_SW => U16,
        prop::MAC_PROMISCUOUS | prop::MAC_BACKHAUL | prop::NODE_MSG_LISTEN => Bool,
        prop::SAVED => U8,
        prop::DEV_KEY | prop::DEV_PRIVATE_KEY | prop::HOST_KEY => Key32,
        // Multiple-value tables, reported as digests.
        prop::DEV_GROUP_KEYS
        | prop::DEV_PEERS
        | prop::DEV_ADMINS
        | prop::HOST_GROUP_KEYS
        | prop::HOST_PEER_KEYS
        | prop::HOST_MUTED_GROUPS
        | prop::HOST_MUTED_PEERS
        | prop::HOST_RX_FILTERS => Bytes,
        // A flags octet followed by whichever components it claims.
        prop::BATTERY => Bytes,
        prop::MAC_REPEATER_MODE | prop::MAC_REPEATER_STATE | prop::MAC_REPEATERS_HEARD => U8,
        // The signed node-identity blob, as advertised and as kept.
        prop::IDENT | prop::IDENT_CONTACT => Bytes,
        prop::IDENT_ROLE => U8,
        prop::IDENT_MOBILE => Bool,
        // UTF-8 region names, one per item.
        prop::MAC_REPEATER_REGIONS => Text,
        // A 2-octet region code.
        prop::MAC_REPEATER_DEFAULT_REGION => Bytes,
        prop::MAC_REPEATER_MIN_RSSI => I16,
        prop::MAC_REPEATER_MIN_SNR => I8,
        prop::DEV_DISCOVERABLE => Bool,
        prop::ALERT => U8,
        prop::ADVERT_INTERVAL | prop::BEACON_INTERVAL => U32,
        prop::STARTUP_BEACON => Bool,
        // Variable-precision interleaved coordinates.
        prop::IDENT_LOCATION | prop::GNSS_LOCATION => Bytes,
        // A minimal-length signed integer, which is its own encoding.
        prop::IDENT_ALTITUDE => Bytes,
        prop::GNSS_ENABLED | prop::DISPLAY_MOTION_WAKE_ENABLED => Bool,
        prop::DISPLAY_BRIGHTNESS => U8,
        prop::KEYBOARD_LIGHT => Bool,
        // A bitmap, shown as its octet.
        prop::KEYBOARD_AIDS => U8,
        prop::KEYBOARD_REPEAT_DELAY | prop::KEYBOARD_REPEAT_INTERVAL => U16,
        prop::DIRECTIONS_ENABLED => U8,
        prop::DISPLAY_TIMEOUT => U16,
        prop::SOUND_ENABLED => Bool,
        prop::SOUND_VOLUME => U8,
        prop::SETUP_COMPLETE => Bool,
        prop::TEST_MESSAGE_ALERTS => Bool,
        prop::REFUSE_STRANGERS => Bool,
        prop::LIMITS => U8,
        // Digits as text: a leading zero is part of the PIN.
        prop::LIMITS_PIN => Text,
        prop::GNSS_ALTITUDE => I32,
        prop::GNSS_FIX => U8,
        prop::GNSS_PRECISION => U16,
        // Used in the solution, optionally followed by in view.
        prop::GNSS_SATELLITES => Bytes,
        prop::ILLUMINANCE => U32,
        prop::HOST_AUTO_ACK => Bool,
        prop::HOST_RX_QUEUE_COUNT | prop::HOST_RX_QUEUE_CAPACITY => U16,
        prop::HOST_RX_QUEUE_DROPPED => U32,
        prop::PHY_DUTY_NOW | prop::PHY_RX_DUTY | prop::PHY_DUTY_LIMIT => U16,
        prop::STAT_TX_PACKETS
        | prop::STAT_TX_CHANNEL_BUSY
        | prop::STAT_RX_PACKETS
        | prop::STAT_RX_BAD_CRC
        | prop::STAT_RX_NON_UMSH
        | prop::STAT_RX_ACCEPTED
        | prop::STAT_FORWARDED
        | prop::STAT_FORWARD_DROPPED
        | prop::STAT_FORWARD_CANCELLED
        | prop::STAT_MESHCORE_SEEN
        | prop::STAT_MESHCORE_FORWARDED_ROUTED
        | prop::STAT_MESHCORE_FORWARDED_FLOOD
        | prop::STAT_MESHCORE_DECLINED
        | prop::STAT_LAN_RX
        | prop::STAT_LAN_RX_LIMITED
        | prop::STAT_LAN_RX_MALFORMED
        | prop::STAT_LAN_EXPORTED
        | prop::STAT_LAN_EXPORT_DROPPED
        | prop::STAT_RX_OWN_HINT
        | prop::STAT_RADIO_RESETS
        | prop::STAT_HOST_RX_DROPPED
        | prop::STAT_HOST_OUT_DROPPED => U32,
        prop::BLE_PAIRING_PIN => U32,
        prop::TIME => U32,
        prop::TZ_RULE => Text,
        prop::TIME_24H => Bool,
        prop::GNSS_IDENT_UPDATE => Bool,
        prop::GNSS_IDENT_PRECISION => U8,
        prop::GNSS_TIME_TRUST | prop::BLE_ENABLED | prop::BLE_PAIRING => Bool,
        prop::BLE_BOND_COUNT | prop::BLE_LINK => U8,
        // An address type and an address.
        prop::BLE_ADDRESS => Bytes,
        prop::WIFI_ENABLED | prop::WIFI_SCANNING | prop::WIFI_AP_ENABLED => Bool,
        prop::BRIDGE_ENABLED => Bool,
        prop::BRIDGE_HOST => Text,
        prop::BRIDGE_PORT => U16,
        prop::BRIDGE_SERVER_KEY | prop::BRIDGE_LINK => Bytes,
        prop::IPV4_STATE | prop::IPV6_STATE => U8,
        prop::WIFI_RSSI => I8,
        // Structures and lists of them: network entries, scan results,
        // the link, the two IP configurations, the addresses, the
        // resolvers, and the access point's network and clients. A
        // scalar reading would misrender every one of them.
        prop::WIFI_NETWORKS
        | prop::WIFI_NETWORK
        | prop::WIFI_SCAN_RESULTS
        | prop::WIFI_LINK
        | prop::WIFI_MAC
        | prop::IPV4_CONFIG
        | prop::IPV4_ADDRESS
        | prop::IPV6_CONFIG
        | prop::IPV6_ADDRESSES
        | prop::IP_DNS
        | prop::IP_RESOLVERS
        | prop::WIFI_AP_CONFIG
        | prop::WIFI_AP_STATE
        | prop::WIFI_AP_CLIENTS => Bytes,
        prop::MESHCORE_FORWARDING_ENABLED => Bool,
        prop::MESHCORE_REGION_POLICY => U8,
        // UTF-8 MeshCore region names, one per item.
        prop::MESHCORE_REGIONS => Text,
        prop::LAN_BEARER_ENABLED => Bool,
        // An address and a port.
        prop::LAN_BEARER_GROUP => Bytes,
        prop::LAN_BEARER_INGRESS_LIMIT => U16,
        prop::LAN_BEARER_STATE => U8,
        // Payload types, one octet per item: a list, not a number.
        prop::NODE_MSG_TYPES => Bytes,
        prop::NODE_MSG_MTU => U16,
        prop::UART_WINDOW => U16,
        _ => return None,
    })
}

/// The spec mnemonic for a known capability code.
pub const fn capability_name(code: u32) -> Option<&'static str> {
    Some(match code {
        cap::WRITABLE_RAW_STREAM => "WRITABLE_RAW_STREAM",
        cap::PHY_DUTY_LIMIT => "PHY_DUTY_LIMIT",
        cap::PHY_LORA => "PHY_LORA",
        cap::HOST_FILTER => "HOST_FILTER",
        cap::HOST_RX_QUEUE => "HOST_RX_QUEUE",
        cap::HOST_KEYS => "HOST_KEYS",
        cap::HOST_AUTO_ACK => "HOST_AUTO_ACK",
        cap::SAVE => "SAVE",
        cap::DEV_IDENTITY => "DEV_IDENTITY",
        cap::DEV_NAME => "DEV_NAME",
        cap::BATTERY => "BATTERY",
        cap::REPEATER => "REPEATER",
        cap::IDENT => "IDENT",
        cap::ALERT => "ALERT",
        cap::TIME => "TIME",
        cap::GNSS => "GNSS",
        cap::ADVERT => "ADVERT",
        cap::ILLUMINANCE => "ILLUMINANCE",
        cap::TEMPERATURE => "TEMPERATURE",
        cap::DISPLAY_MOTION_WAKE => "DISPLAY_MOTION_WAKE",
        cap::MAC_BACKHAUL => "MAC_BACKHAUL",
        cap::ADMIN => "ADMIN",
        cap::CMD_MULTI => "CMD_MULTI",
        cap::BLE => "BLE",
        cap::REBOOT => "REBOOT",
        cap::STATS => "STATS",
        cap::WIFI_SCAN => "WIFI_SCAN",
        cap::WIFI => "WIFI",
        cap::IPV4 => "IPV4",
        cap::IPV6 => "IPV6",
        cap::WIFI_AP => "WIFI_AP",
        cap::BRIDGE_CLIENT => "BRIDGE_CLIENT",
        cap::I2C => "I2C",
        cap::MESHCORE_FORWARDER => "MESHCORE_FORWARDER",
        cap::LAN_BEARER => "LAN_BEARER",
        cap::LIMITS => "LIMITS",
        cap::NODE_MSG => "NODE_MSG",
        _ => return None,
    })
}

/// A display adapter for one ULCP frame.
///
/// Values are summarized by length and never dumped, so callers can safely use
/// the result in logs even for secret-bearing property writes.
pub struct FrameDescription<'a>(pub &'a [u8]);

impl fmt::Display for FrameDescription<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let bytes = self.0;
        let Ok(frame) = Frame::parse(bytes) else {
            return write!(out, "malformed frame ({} bytes)", bytes.len());
        };
        let tid = frame.header.tid();
        let Some(command) = frame.command() else {
            return write!(out, "unknown command tid={tid} ({} bytes)", bytes.len());
        };
        match command {
            Cmd::Dfu => write!(
                out,
                "Dfu tid={tid} mode={:?}",
                crate::DfuMode::parse(frame.payload)
            ),
            Cmd::Nop
            | Cmd::Reset
            | Cmd::QueueDrain
            | Cmd::Save
            | Cmd::Clear
            | Cmd::Restore
            | Cmd::FactoryReset
            | Cmd::Reboot
            | Cmd::SessionStart
            | Cmd::SessionDidStart => {
                write!(out, "{command:?} tid={tid}")
            }
            Cmd::PropGet
            | Cmd::PropSet
            | Cmd::PropIs
            | Cmd::PropInsert
            | Cmd::PropRemove
            | Cmd::PropInserted
            | Cmd::PropRemoved => {
                let Ok(payload) = PropPayload::parse(frame.payload) else {
                    return write!(out, "{command:?} tid={tid} (malformed payload)");
                };
                let name = property_name(payload.key);
                if payload.key == prop::LAST_STATUS && command == Cmd::PropIs {
                    let status = pui::decode(payload.value)
                        .map(|(code, _)| Status(code))
                        .unwrap_or(Status::FAILURE);
                    if let Some(name) = name {
                        write!(out, "{command:?} tid={tid} {name} = {status:?}")
                    } else {
                        write!(
                            out,
                            "{command:?} tid={tid} prop {} = {status:?}",
                            payload.key
                        )
                    }
                } else if let Some(name) = name {
                    write!(
                        out,
                        "{command:?} tid={tid} {name} ({} value bytes)",
                        payload.value.len()
                    )
                } else {
                    write!(
                        out,
                        "{command:?} tid={tid} prop {} ({} value bytes)",
                        payload.key,
                        payload.value.len()
                    )
                }
            }
            Cmd::PropMultiGet => {
                let mut count = 0usize;
                for key in MultiGetKeys::new(frame.payload) {
                    if key.is_err() {
                        return write!(out, "{command:?} tid={tid} (malformed payload)");
                    }
                    count += 1;
                }
                write!(out, "{command:?} tid={tid} ({count} properties)")
            }
            Cmd::PropMultiSet | Cmd::PropAre => {
                let mut count = 0usize;
                let mut value_bytes = 0usize;
                for entry in MultiEntries::new(frame.payload) {
                    let Ok(entry) = entry else {
                        return write!(out, "{command:?} tid={tid} (malformed payload)");
                    };
                    count += 1;
                    value_bytes += entry.value.len();
                }
                write!(
                    out,
                    "{command:?} tid={tid} ({count} entries, {value_bytes} value bytes)"
                )
            }
            Cmd::Announce => match crate::announce::Announcement::parse(frame.payload) {
                Ok(request) => write!(
                    out,
                    "{command:?} tid={tid} {:?} hops={} full_source={} {}",
                    request.kind,
                    request.flood_hops,
                    request.full_source,
                    if request.group.is_some() {
                        "multicast"
                    } else {
                        "broadcast"
                    }
                ),
                Err(_) => write!(out, "{command:?} tid={tid} (malformed payload)"),
            },
            Cmd::SessionDidEnd => match crate::frame::parse_session_did_end(frame.payload) {
                Ok(reason) => write!(out, "{command:?} tid={tid} {reason:?}"),
                Err(_) => write!(out, "{command:?} tid={tid} (malformed payload)"),
            },
            Cmd::I2cTransfer => match crate::i2c::TransferRequest::parse(frame.payload) {
                Ok(request) => {
                    let shape = request.shape();
                    write!(
                        out,
                        "{command:?} tid={tid} bus={} addr=0x{:02X} ({} ops, {} write bytes, {} read bytes)",
                        request.bus,
                        request.addr,
                        shape.ops,
                        shape.data_len - shape.read_len,
                        shape.read_len
                    )
                }
                Err(_) => write!(out, "{command:?} tid={tid} (malformed payload)"),
            },
            Cmd::I2cScan => match crate::i2c::ScanRequest::parse(frame.payload) {
                Ok(request) => write!(
                    out,
                    "{command:?} tid={tid} bus={} 0x{:02X}..=0x{:02X}",
                    request.bus, request.first, request.last
                ),
                Err(_) => write!(out, "{command:?} tid={tid} (malformed payload)"),
            },
            Cmd::I2cResult => {
                write!(out, "{command:?} tid={tid} ({} bytes)", frame.payload.len())
            }
            Cmd::StrSend | Cmd::StrRecv => match StreamPayload::parse(frame.payload) {
                Ok(payload) => write!(
                    out,
                    "{command:?} tid={tid} stream={} ({} data bytes, {} meta bytes)",
                    payload.stream,
                    payload.data.len(),
                    payload.metadata.len()
                ),
                Err(_) => write!(out, "{command:?} tid={tid} (malformed payload)"),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame;

    #[test]
    fn describes_known_and_unknown_properties_without_values() {
        let mut buf = [0u8; 16];
        let len = frame::prop_set(&mut buf, 2, prop::PHY_FREQ, &[0x7e, 0x42]).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "PropSet tid=2 PROP_PHY_FREQ (2 value bytes)"
        );

        let len = frame::prop_get(&mut buf, 3, 60_000).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "PropGet tid=3 prop 60000 (0 value bytes)"
        );
    }

    #[test]
    fn motion_wake_has_a_bool_property_and_capability_name() {
        assert_eq!(
            property_name(4875),
            Some("PROP_DISPLAY_MOTION_WAKE_ENABLED")
        );
        assert_eq!(property_type(4875), Some(PropertyType::Bool));
        assert!(PROPERTIES.contains(&4875));
        assert_eq!(capability_name(59), Some("DISPLAY_MOTION_WAKE"));
    }

    #[test]
    fn display_and_keyboard_properties_have_names_and_types() {
        assert_eq!(property_name(4877), Some("PROP_DISPLAY_BRIGHTNESS"));
        assert_eq!(property_type(4877), Some(PropertyType::U8));
        assert_eq!(property_name(4878), Some("PROP_KEYBOARD_LIGHT"));
        assert_eq!(property_type(4878), Some(PropertyType::Bool));
        assert_eq!(property_name(4879), Some("PROP_KEYBOARD_AIDS"));
        assert_eq!(property_type(4879), Some(PropertyType::U8));
        assert_eq!(property_name(4904), Some("PROP_KEYBOARD_REPEAT_DELAY"));
        assert_eq!(property_type(4904), Some(PropertyType::U16));
        assert_eq!(property_name(4905), Some("PROP_KEYBOARD_REPEAT_INTERVAL"));
        assert_eq!(property_type(4905), Some(PropertyType::U16));
        assert_eq!(property_name(4895), Some("PROP_DIRECTIONS_ENABLED"));
        assert_eq!(property_type(4895), Some(PropertyType::U8));
        assert_eq!(property_name(4890), Some("PROP_DISPLAY_TIMEOUT"));
        assert_eq!(property_type(4890), Some(PropertyType::U16));
    }

    #[test]
    fn the_sound_property_has_a_name_and_type() {
        assert_eq!(property_name(4891), Some("PROP_SOUND_ENABLED"));
        assert_eq!(property_type(4891), Some(PropertyType::Bool));
        assert!(PROPERTIES.contains(&4891));
        assert_eq!(property_name(4892), Some("PROP_SOUND_VOLUME"));
        assert_eq!(property_type(4892), Some(PropertyType::U8));
    }

    #[test]
    fn the_setup_property_has_a_name_and_type() {
        assert_eq!(property_name(4893), Some("PROP_SETUP_COMPLETE"));
        assert_eq!(property_type(4893), Some(PropertyType::Bool));
        assert!(PROPERTIES.contains(&4893));
    }

    #[test]
    fn the_test_message_property_has_a_name_and_type() {
        assert_eq!(property_name(4894), Some("PROP_TEST_MESSAGE_ALERTS"));
        assert_eq!(property_type(4894), Some(PropertyType::Bool));
        assert!(PROPERTIES.contains(&4894));
    }

    #[test]
    fn the_refuse_strangers_property_has_a_name_and_type() {
        assert_eq!(property_name(4906), Some("PROP_REFUSE_STRANGERS"));
        assert_eq!(property_type(4906), Some(PropertyType::Bool));
        assert!(PROPERTIES.contains(&4906));
    }

    #[test]
    fn the_limits_properties_have_names_and_types() {
        assert_eq!(property_name(4907), Some("PROP_LIMITS"));
        assert_eq!(property_type(4907), Some(PropertyType::U8));
        assert!(PROPERTIES.contains(&4907));
        assert_eq!(property_name(4908), Some("PROP_LIMITS_PIN"));
        assert_eq!(property_type(4908), Some(PropertyType::Text));
        assert!(PROPERTIES.contains(&4908));
    }

    #[test]
    fn describes_status_and_malformed_frames() {
        let mut buf = [0u8; 8];
        let len = frame::last_status(&mut buf, 4, Status::OK).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "PropIs tid=4 PROP_LAST_STATUS = Status::OK"
        );
        assert_eq!(
            FrameDescription(&[0x80]).to_string(),
            "malformed frame (1 bytes)"
        );
    }

    #[test]
    fn describes_multi_property_frames() {
        let mut buf = [0u8; 64];
        let len = frame::prop_multi_get(&mut buf, 1, &[prop::CAPS, prop::DEV_ADMINS]).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "PropMultiGet tid=1 (2 properties)"
        );

        let mut writer = frame::prop_are(&mut buf, 2).unwrap();
        writer.write_entry(prop::PHY_TX_POWER, &[14]).unwrap();
        writer.write_status_entry(Status::PROP_NOT_FOUND).unwrap();
        let len = writer.finish();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "PropAre tid=2 (2 entries, 2 value bytes)"
        );

        // A body length that runs past the end of the payload.
        let malformed = [0x82, 0x17, 0x09, 0x71, 0xAA];
        assert_eq!(
            FrameDescription(&malformed).to_string(),
            "PropAre tid=2 (malformed payload)"
        );
    }

    #[test]
    fn names_capabilities() {
        assert_eq!(capability_name(cap::HOST_RX_QUEUE), Some("HOST_RX_QUEUE"));
        assert_eq!(capability_name(cap::BATTERY), Some("BATTERY"));
        assert_eq!(capability_name(cap::REPEATER), Some("REPEATER"));
        assert_eq!(capability_name(cap::IDENT), Some("IDENT"));
        assert_eq!(capability_name(cap::TIME), Some("TIME"));
        assert_eq!(capability_name(cap::GNSS), Some("GNSS"));
        assert_eq!(capability_name(60_000), None);
    }

    #[test]
    fn names_time_and_positioning_properties() {
        assert_eq!(property_name(prop::TIME), Some("PROP_TIME"));
        assert_eq!(property_name(prop::TZ_RULE), Some("PROP_TZ_RULE"));
        assert_eq!(property_name(prop::TIME_24H), Some("PROP_TIME_24H"));
        assert_eq!(property_name(prop::GNSS_ENABLED), Some("PROP_GNSS_ENABLED"));
        assert_eq!(
            property_name(prop::GNSS_LOCATION),
            Some("PROP_GNSS_LOCATION")
        );
        assert_eq!(
            property_name(prop::GNSS_ALTITUDE),
            Some("PROP_GNSS_ALTITUDE")
        );
        assert_eq!(property_name(prop::GNSS_FIX), Some("PROP_GNSS_FIX"));
        assert_eq!(
            property_name(prop::GNSS_PRECISION),
            Some("PROP_GNSS_PRECISION")
        );
        assert_eq!(
            property_name(prop::GNSS_SATELLITES),
            Some("PROP_GNSS_SATELLITES")
        );
        assert_eq!(
            property_name(prop::GNSS_IDENT_UPDATE),
            Some("PROP_GNSS_IDENT_UPDATE")
        );
        assert_eq!(
            property_name(prop::GNSS_IDENT_PRECISION),
            Some("PROP_GNSS_IDENT_PRECISION")
        );
        assert_eq!(
            property_name(prop::GNSS_TIME_TRUST),
            Some("PROP_GNSS_TIME_TRUST")
        );
    }

    #[test]
    fn names_repeater_policy_properties() {
        assert_eq!(
            property_name(prop::MAC_REPEATER_REGIONS),
            Some("PROP_MAC_REPEATER_REGIONS")
        );
        assert_eq!(
            property_name(prop::MAC_REPEATER_DEFAULT_REGION),
            Some("PROP_MAC_REPEATER_DEFAULT_REGION")
        );
        assert_eq!(
            property_name(prop::MAC_REPEATER_MIN_RSSI),
            Some("PROP_MAC_REPEATER_MIN_RSSI")
        );
        assert_eq!(
            property_name(prop::MAC_REPEATER_MIN_SNR),
            Some("PROP_MAC_REPEATER_MIN_SNR")
        );
        assert_eq!(property_name(prop::IDENT_ROLE), Some("PROP_IDENT_ROLE"));
    }

    #[test]
    fn names_the_bluetooth_toggle() {
        assert_eq!(property_name(prop::BLE_ENABLED), Some("PROP_BLE_ENABLED"));
        assert_eq!(property_type(prop::BLE_ENABLED), Some(PropertyType::Bool));
    }

    /// Bluetooth has one capability and several properties. Everything past
    /// reachability is discovered by asking, so nothing here may grow a
    /// capability of its own without the tables saying so out loud.
    #[test]
    fn names_the_bond_count_and_the_link() {
        assert_eq!(
            property_name(prop::BLE_BOND_COUNT),
            Some("PROP_BLE_BOND_COUNT")
        );
        assert_eq!(property_type(prop::BLE_BOND_COUNT), Some(PropertyType::U8));
        assert_eq!(property_name(prop::BLE_LINK), Some("PROP_BLE_LINK"));
        assert_eq!(property_type(prop::BLE_LINK), Some(PropertyType::U8));
        assert_eq!(property_name(prop::BLE_PAIRING), Some("PROP_BLE_PAIRING"));
        assert_eq!(property_name(4909), Some("PROP_BLE_ADDRESS"));
        assert_eq!(property_type(prop::BLE_ADDRESS), Some(PropertyType::Bytes));
        assert_eq!(
            property_type(prop::BLE_PAIRING),
            Some(PropertyType::Bool),
            "the window is a state you set, not an act you request"
        );
        assert_eq!(capability_name(cap::BLE), Some("BLE"));
        // One past the last allocated code: an unassigned capability has
        // no name to give, whatever a device claims by advertising it.
        assert_eq!(capability_name(cap::TEMPERATURE), Some("TEMPERATURE"));
        assert_eq!(
            capability_name(cap::MESHCORE_FORWARDER),
            Some("MESHCORE_FORWARDER")
        );
        assert_eq!(capability_name(cap::LAN_BEARER), Some("LAN_BEARER"));
        assert_eq!(capability_name(cap::LIMITS), Some("LIMITS"));
        // Retired codes have no name either.
        for retired in 65..=66 {
            assert_eq!(capability_name(retired), None);
        }
        assert_eq!(capability_name(cap::NODE_MSG), Some("NODE_MSG"));
        assert_eq!(capability_name(cap::NODE_MSG + 1), None);
    }

    #[test]
    fn describes_i2c_frames_without_dumping_data() {
        use crate::i2c::{Op, encode_result, encode_scan, encode_transfer};
        let mut buf = [0u8; 32];
        let len =
            encode_transfer(&mut buf, 4, 0, 0x55, &[Op::Write(&[0x08]), Op::Read(2)]).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "I2cTransfer tid=4 bus=0 addr=0x55 (2 ops, 1 write bytes, 2 read bytes)"
        );
        let len = encode_scan(&mut buf, 4, 1, None).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "I2cScan tid=4 bus=1 0x08..=0x77"
        );
        let len = encode_result(&mut buf, 4, &[0x12, 0x34]).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "I2cResult tid=4 (2 bytes)"
        );
        assert_eq!(
            FrameDescription(&[buf[0], Cmd::I2cTransfer as u8, 0, 0x50]).to_string(),
            "I2cTransfer tid=4 (malformed payload)"
        );
        assert_eq!(property_name(prop::I2C_BUSES), Some("PROP_I2C_BUSES"));
        assert_eq!(property_type(prop::I2C_DEVICES), Some(PropertyType::Bytes));
        assert_eq!(capability_name(cap::I2C), Some("I2C"));
    }

    /// The three tables answer for the same set of properties. A name
    /// with no entry in `PROPERTIES` cannot be looked up backwards, and
    /// one with no type reads back as hex forever—both are the kind of
    /// omission that happens when a property is added in a hurry.
    #[test]
    fn every_named_property_is_listed_and_typed() {
        for &key in PROPERTIES {
            assert!(
                property_name(key).is_some(),
                "prop {key} is listed but unnamed"
            );
            assert!(
                property_type(key).is_some(),
                "prop {key} is listed but untyped"
            );
        }
        // The listing is a set, not a sequence with repeats.
        for (index, &key) in PROPERTIES.iter().enumerate() {
            assert!(
                !PROPERTIES[..index].contains(&key),
                "prop {key} is listed twice"
            );
        }
    }

    #[test]
    fn property_types_follow_the_wire() {
        assert_eq!(property_type(prop::PHY_FREQ), Some(PropertyType::U32));
        assert_eq!(property_type(prop::PHY_TX_POWER), Some(PropertyType::I8));
        assert_eq!(property_type(prop::DEV_NAME), Some(PropertyType::Text));
        assert_eq!(property_type(prop::DEV_KEY), Some(PropertyType::Key32));
        assert_eq!(property_type(prop::TZ_RULE), Some(PropertyType::Text));
        assert_eq!(
            property_type(prop::HOST_RX_QUEUE_DROPPED),
            Some(PropertyType::U32)
        );
        // Structured values are honestly opaque rather than mis-typed.
        assert_eq!(property_type(prop::BATTERY), Some(PropertyType::Bytes));
        assert_eq!(property_type(60_000), None);
    }

    #[test]
    fn describes_battery_snapshots_and_the_empty_form() {
        let mut buf = [0u8; 16];
        let len = frame::prop_is(&mut buf, 5, prop::BATTERY, &[0b101, 0x74, 0x0E, 0]).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "PropIs tid=5 PROP_BATTERY (4 value bytes)"
        );

        let len = frame::prop_is(&mut buf, 6, prop::BATTERY, &[]).unwrap();
        assert_eq!(
            FrameDescription(&buf[..len]).to_string(),
            "PropIs tid=6 PROP_BATTERY (0 value bytes)"
        );
    }
}
