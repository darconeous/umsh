#![cfg_attr(not(test), no_std)]

//! Wire format for the UMSH Local Control Protocol (ULCP).
//!
//! This crate implements the byte-level grammar specified in
//! `docs/protocol-legacy/src/ulcp-core.md`: packed unsigned
//! integers, the frame header and command layer, property/stream/status
//! identifiers, the `STR_PHY_RAW` metadata envelopes
//! (`ulcp-transport.md`), and HDLC-Lite framing for asynchronous serial
//! transports (UART, USB-CDC).
//!
//! It is shared between the host side (a `umsh-hal::Radio`
//! implementation that drives a companion radio over a serial link) and
//! the device firmware side (the session that exposes the local radio).
//! Every wire-format detail lives here and only here.
//!
//! The crate is `no_std`, allocation-free, and has no dependencies.
//! Callers provide byte buffers; encoders return the number of bytes
//! written and decoders borrow from the input.

pub mod airtime;
pub mod alert;
pub mod announce;
pub mod battery;
pub mod battery_diagnostics;
pub mod battery_gauge_config;
pub mod battery_gauge_telemetry;
pub mod ble;
pub mod bridge;
pub mod describe;
pub mod dfu;
pub mod frame;
pub mod gatt;
pub mod gnss;
pub mod hdlc;
pub mod host;
pub mod i2c;
pub mod ids;
pub mod ip;
pub mod items;
pub mod lan;
pub mod meta;
pub mod node_msg;
pub mod profiles;
pub mod pui;
pub mod reply;
pub mod rx_gain;
pub mod sint;
pub mod stats;
pub mod status;
pub mod temperature;
pub mod uint;
pub mod wifi;

pub use alert::AlertState;
pub use announce::{AnnounceError, Announcement, AnnouncementKind};
pub use battery::{BatteryChargeState, BatteryError, BatteryStatus};
pub use describe::{
    FrameDescription, PROPERTIES, PropertyType, capability_name, property_name, property_type,
};
pub use dfu::DfuMode;
pub use frame::{
    Cmd, Frame, FrameWriter, Header, MultiEntries, MultiEntry, MultiGetKeys, PropPayload,
    StreamPayload,
};
pub use gnss::{FixKind, GnssError, GnssSnapshot};
pub use meta::{BufferedRxMeta, RxMeta, TxCca, TxMeta};
pub use status::Status;
