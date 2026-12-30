#![cfg_attr(not(test), no_std)]

//! Device-side session engine for the minimal ULCP profile and
//! independently advertised full-profile extensions.
//!
//! [`Session`] is a pure state machine: it consumes decoded
//! ULCP frames (framing such as HDLC-Lite is handled by the
//! caller), emits response frames through a caller-provided sink, and
//! returns radio side effects ([`Effect`]) for the caller to execute.
//! It performs no I/O and takes time as a parameter, so the whole
//! protocol surface is testable on the host; firmware only supplies
//! the byte pipes and the radio.
//!
//! Design constraints from the spec
//! (`docs/protocol-legacy/src/ulcp-core.md`,
//! `docs/protocol-legacy/src/ulcp-transport.md`):
//!
//! - one confirmed transmit in flight at a time (`STATUS_BUSY`);
//! - transmits never wait for duty-cycle allowance
//!   (`STATUS_DUTY_LIMIT` unless the `NODUTY` flag is set);
//! - `CMD_RST` is a protocol-level reset: all session state returns to
//!   post-reset defaults and the radio is re-applied, but the MCU (and
//!   therefore the USB link) stays up.
//!
//! v0 limitations (all surfaced through defined status codes):
//! `PROP_PHY_RSSI` is unimplemented, the sync word only accepts the
//! value the firmware was built with, and the CCA transmit flag is
//! ignored (frames transmit without a clear-channel check, matching
//! the existing firmware radio path).

#[cfg(feature = "bridge-client")]
pub mod bridge;
pub mod duty;
pub mod lan_bearer;
#[cfg(feature = "limits")]
pub mod limits;
pub mod listeners;
pub mod net;
pub mod session;
#[cfg(feature = "wifi")]
pub mod station;

pub use duty::{DutyExceeded, DutyLedger, DutyTracker};
pub use lan_bearer::LanBearerRole;
#[cfg(feature = "limits")]
pub use limits::{LIMITS_RECORD_MAX, Unlock};
pub use net::{
    IpConfig, MAX_RESOLVERS, NetworkName, ResolverError, Resolvers, StationIntent, WifiConfig,
};
#[cfg(feature = "wifi")]
pub mod known_networks;
#[cfg(feature = "node-msg")]
pub use session::NodeMsgRequest;
pub use session::{
    AlertConfig, AnnounceRequest, BatteryFields, Binding, DEFAULT_IDENT_PRECISION, Effect,
    GnssConfig, HELD_LISTS_MAX, HostLink, I2C_DATA_MAX, I2C_MAX_OPS, IdentityForm, IdentitySource,
    LIMITS_SALT_LEN, MAX_DEV_ADMINS, MAX_DEV_PEERS, MAX_DEVICE_NAME_LEN, MAX_GROUP_KEYS,
    MAX_IDENT_PRECISION, MAX_MESHCORE_REGIONS, MAX_NODE_MSG_TYPES, MAX_PEER_KEYS,
    MAX_REPEATER_REGIONS, MAX_RX_FILTERS, MAX_TEMPERATURE_SENSORS, MESHCORE_REGION_NAME_MAX_LEN,
    MULTI_MAX, NETWORK_TABLE_MAX, NODE_MSG_PAYLOAD_MAX, NODE_MSG_SENDS, NodeMsgConfig,
    PRIVATE_KEY_LEN, QueuedClass, QueuedNotice, REGION_STRING_MAX_LEN, RadioRxInfo, RadioSettings,
    RxGains, SHORT_GROUP_ID_LEN, SNAPSHOT_MAX, SavedStatus, Session, SessionConfig, SnapshotError,
    TEMPERATURE_NAMES_MAX, TimeConfig, TxOutcome, TxPower, UartLinks, assert_i2c_tables_fit,
    is_saved,
};
