//! What `info` reports, subject by subject.
//!
//! Each topic names the properties it needs, renders them as report
//! lines, and renders them again as shell assignments. Nothing here
//! touches a device: a topic is a function from fetched octets to text,
//! which is what lets the whole report cost one exchange and lets every
//! rendering be tested without a radio.

use umsh::core::{PublicKey, RegionCode};
use umsh::node::location::NodeLocation;
use umsh::ulcp::{ReportedFilter, decode_filter_table, decode_status};
use umsh::ulcp_wire::battery::BatteryStatus;
use umsh::ulcp_wire::ids::{DUTY_LIMIT_DISABLED, cap, prop, repeater_mode, repeater_state, saved};
use umsh::ulcp_wire::items;
use umsh::ulcp_wire::{Status, status};

use super::props::PropSet;
use super::{battery_display, format_millilux};
use crate::command::values::FilterArg;
use crate::command::{duty_percent, format_duration};
use crate::output::{UNAVAILABLE, hex, or_unavailable};

/// What the renderers know beyond the properties themselves.
pub struct Context {
    /// The device's advertised capability codes.
    pub caps: Vec<u32>,
    /// Whether this device is reached over the mesh, where the
    /// host domain is not visible at all.
    pub remote: bool,
    /// `--expect-host-key`, which turns the host ownership line from a
    /// statement into a verdict.
    pub expect_host_key: Option<[u8; 32]>,
    /// Read during the attach handshake, so free to print.
    pub dev_version: String,
    pub dev_model: Option<String>,
}

impl Context {
    /// A context to plan a batch against before the device's
    /// capabilities are known: one holding every capability this build
    /// can name, so each topic asks for the most it could ever want.
    pub fn assuming_every_capability(remote: bool) -> Self {
        Self {
            // Every code a two-octet PUI can carry, which is every code
            // allocated and room besides.
            caps: (0..1 << 14)
                .filter(|&code| umsh::ulcp_wire::capability_name(code).is_some())
                .collect(),
            remote,
            expect_host_key: None,
            dev_version: String::new(),
            dev_model: None,
        }
    }

    fn has(&self, capability: u32) -> bool {
        self.caps.contains(&capability)
    }
}

/// The topic whose report includes the retained status, which no batch
/// can carry.
pub const DEVICE_TOPIC: &str = "device";

/// One line of a report: a label and what it says.
pub type Line = (String, String);

/// One subject the device can be asked about.
pub struct Topic {
    /// What to type after `info`.
    pub name: &'static str,
    /// What `--env` prefixes this topic's variables with.
    pub prefix: &'static str,
    /// Whether this device has anything to say on the subject.
    pub gate: fn(&Context) -> bool,
    /// The properties the renderers below read.
    pub keys: fn(&Context) -> Vec<u32>,
    pub render: fn(&PropSet, &Context) -> Vec<Line>,
    /// `NAME=VALUE` pairs, unprefixed—the caller adds [`Self::prefix`].
    ///
    /// A component the device did not report is an *absent* variable
    /// rather than an empty one, so `${RADIO_SF:-}` is how a script asks
    /// whether there is a spreading factor at all.
    pub env: fn(&PropSet, &Context) -> Vec<Line>,
}

/// Every subject, in the order a bare report prints them.
pub const TOPICS: &[Topic] = &[
    Topic {
        name: DEVICE_TOPIC,
        prefix: "DEVICE",
        gate: |_| true,
        keys: device_keys,
        render: render_device,
        env: env_device,
    },
    Topic {
        name: "radio",
        prefix: "RADIO",
        gate: |_| true,
        keys: radio_keys,
        render: render_radio,
        env: env_radio,
    },
    Topic {
        name: "stats",
        prefix: "STATS",
        gate: |ctx| ctx.has(cap::STATS),
        keys: |_| {
            vec![
                prop::STAT_TX_PACKETS,
                prop::STAT_TX_CHANNEL_BUSY,
                prop::STAT_RX_PACKETS,
                prop::STAT_RX_BAD_CRC,
                prop::STAT_RX_NON_UMSH,
                prop::STAT_RADIO_RESETS,
                prop::STAT_HOST_RX_DROPPED,
                prop::STAT_HOST_OUT_DROPPED,
                prop::STAT_RX_ACCEPTED,
                prop::STAT_FORWARDED,
                prop::STAT_FORWARD_DROPPED,
                prop::STAT_FORWARD_CANCELLED,
                prop::STAT_RX_OWN_HINT,
                prop::STAT_MESHCORE_SEEN,
                prop::STAT_MESHCORE_FORWARDED_ROUTED,
                prop::STAT_MESHCORE_FORWARDED_FLOOD,
                prop::STAT_MESHCORE_DECLINED,
                prop::STAT_LAN_RX,
                prop::STAT_LAN_RX_LIMITED,
                prop::STAT_LAN_RX_MALFORMED,
                prop::STAT_LAN_EXPORTED,
                prop::STAT_LAN_EXPORT_DROPPED,
                prop::MAC_REPEATERS_HEARD,
                prop::PHY_DUTY_NOW,
                prop::PHY_RX_DUTY,
                prop::UPTIME,
            ]
        },
        render: render_stats,
        env: env_stats,
    },
    Topic {
        name: "battery",
        prefix: "BATTERY",
        gate: |ctx| ctx.has(cap::BATTERY),
        keys: |_| {
            std::iter::once(prop::BATTERY)
                .chain(umsh::ulcp_wire::battery_diagnostics::KEYS)
                .collect()
        },
        render: render_battery,
        env: env_battery,
    },
    Topic {
        name: "identity",
        prefix: "IDENTITY",
        gate: |ctx| ctx.has(cap::DEV_IDENTITY) || ctx.has(cap::IDENT),
        keys: identity_keys,
        render: render_identity,
        env: env_identity,
    },
    Topic {
        name: "repeater",
        prefix: "REPEATER",
        gate: |ctx| ctx.has(cap::REPEATER),
        keys: |ctx| {
            let mut keys = vec![
                prop::MAC_REPEATER_MODE,
                prop::MAC_REPEATER_STATE,
                prop::MAC_REPEATER_REGIONS,
                prop::MAC_REPEATER_DEFAULT_REGION,
                prop::MAC_REPEATER_MIN_RSSI,
                prop::MAC_REPEATER_MIN_SNR,
            ];
            if ctx.has(cap::MESHCORE_FORWARDER) {
                keys.extend([
                    prop::MESHCORE_FORWARDING_ENABLED,
                    prop::MESHCORE_REGION_POLICY,
                    prop::MESHCORE_REGIONS,
                    prop::DEV_KEY,
                ]);
            }
            keys
        },
        render: render_repeater,
        env: env_repeater,
    },
    Topic {
        name: "lan",
        prefix: "LAN",
        gate: |ctx| ctx.has(cap::LAN_BEARER),
        keys: |_| {
            vec![
                prop::LAN_BEARER_ENABLED,
                prop::LAN_BEARER_GROUP,
                prop::LAN_BEARER_INGRESS_LIMIT,
                prop::LAN_BEARER_STATE,
            ]
        },
        render: render_lan,
        env: env_lan,
    },
    Topic {
        name: "advert",
        prefix: "ADVERT",
        gate: |ctx| ctx.has(cap::ADVERT),
        keys: |_| {
            vec![
                prop::ADVERT_INTERVAL,
                prop::BEACON_INTERVAL,
                prop::STARTUP_BEACON,
            ]
        },
        render: render_advert,
        env: env_advert,
    },
    Topic {
        name: "gnss",
        prefix: "GNSS",
        gate: |ctx| ctx.has(cap::GNSS),
        keys: |_| {
            vec![
                prop::GNSS_ENABLED,
                prop::GNSS_FIX,
                prop::GNSS_SATELLITES,
                prop::GNSS_LOCATION,
                prop::GNSS_ALTITUDE,
                prop::GNSS_PRECISION,
                prop::GNSS_IDENT_UPDATE,
                prop::GNSS_IDENT_PRECISION,
                prop::GNSS_TIME_TRUST,
            ]
        },
        render: render_gnss,
        env: env_gnss,
    },
    Topic {
        name: "time",
        prefix: "TIME",
        gate: |ctx| ctx.has(cap::TIME),
        keys: |_| vec![prop::TIME, prop::TZ_RULE, prop::TIME_24H],
        render: render_time,
        env: env_time,
    },
    Topic {
        name: "sensors",
        prefix: "SENSORS",
        gate: |ctx| ctx.has(cap::ILLUMINANCE) || ctx.has(cap::TEMPERATURE),
        keys: |ctx| {
            let mut keys = Vec::new();
            if ctx.has(cap::ILLUMINANCE) {
                keys.push(prop::ILLUMINANCE);
            }
            if ctx.has(cap::TEMPERATURE) {
                keys.extend([prop::TEMPERATURES, prop::TEMPERATURE_NAMES]);
            }
            keys
        },
        render: render_sensors,
        env: env_sensors,
    },
    Topic {
        name: "host",
        // The host domain is a wire relationship: the mesh binding
        // cannot see it, so over a mesh session the topic is not offered
        // rather than offered and refused.
        prefix: "HOST",
        gate: |ctx| !ctx.remote && (ctx.has(cap::HOST_FILTER) || ctx.has(cap::HOST_KEYS)),
        keys: host_keys,
        render: render_host,
        env: env_host,
    },
];

/// The topic of that name, if there is one.
pub fn topic(name: &str) -> Option<&'static Topic> {
    TOPICS.iter().find(|topic| topic.name == name)
}

// ─── device ──────────────────────────────────────────────────────────

fn device_keys(ctx: &Context) -> Vec<u32> {
    let mut keys = vec![
        prop::DEV_NAME,
        prop::PROTOCOL_VERSION,
        prop::UPTIME,
        prop::RESET_REASON,
        prop::PANIC_MESSAGE,
        prop::SAVED,
        prop::BLE_ENABLED,
    ];
    // An attach down a wire reads these as it opens. A mesh handle reads
    // nothing it was not asked for, so the report asks.
    if ctx.remote {
        keys.extend([prop::DEV_VERSION, prop::DEV_MODEL]);
    }
    keys
}

/// The firmware version, from the report's own batch if it asked, or
/// from what the attach read.
fn firmware(set: &PropSet, ctx: &Context) -> String {
    set.text(prop::DEV_VERSION)
        .unwrap_or_else(|| ctx.dev_version.clone())
}

/// The hardware model, if the device names one. An empty answer names
/// nothing, any more than a refusal does.
fn model(set: &PropSet, ctx: &Context) -> Option<String> {
    match set.text(prop::DEV_MODEL) {
        Some(model) => Some(model).filter(|model| !model.is_empty()),
        None => ctx.dev_model.clone(),
    }
}

/// `PROP_RESET_REASON` as its code and the hardware's own account, the
/// latter empty when the device gives none.
fn reset_reason(set: &PropSet) -> Option<(Status, String)> {
    let (status, detail) = status::split_value(set.bytes(prop::RESET_REASON)?)?;
    Some((status, String::from_utf8_lossy(detail).into_owned()))
}

fn render_device(set: &PropSet, ctx: &Context) -> Vec<Line> {
    let mut lines = Vec::new();
    if let Some(name) = set.text(prop::DEV_NAME) {
        lines.push(("name".into(), format!("{name:?}")));
    }
    lines.push(("firmware".into(), firmware(set, ctx)));
    if let Some(model) = model(set, ctx) {
        lines.push(("model".into(), model));
    }
    if let Some([major, minor, ..]) = set.bytes(prop::PROTOCOL_VERSION) {
        lines.push(("protocol".into(), format!("{major}.{minor}")));
    }
    if let Some(status) = set.bytes(prop::LAST_STATUS) {
        lines.push(("status".into(), format!("{:?}", decode_status(status))));
    }
    if let Some(seconds) = set.u32(prop::UPTIME) {
        lines.push((
            "uptime".into(),
            format!("{} ({seconds} s)", format_duration(seconds)),
        ));
    }
    if let Some((status, detail)) = reset_reason(set) {
        lines.push(("last reset".into(), status_token(status)));
        if !detail.is_empty() {
            lines.push(("reset detail".into(), detail));
        }
    }
    if let Some(message) = set.text(prop::PANIC_MESSAGE) {
        lines.push((
            "last panic".into(),
            if message.is_empty() {
                "none".to_string()
            } else {
                format!("{message:?}")
            },
        ));
    }
    if let Some(state) = set.u8(prop::SAVED) {
        lines.push((
            "saved".into(),
            match state {
                saved::NONE => "no".to_string(),
                saved::CURRENT => "yes".to_string(),
                saved::FALLBACK => "yes, but running on an older generation (re-save)".to_string(),
                saved::UNREADABLE => "unreadable—booted with defaults".to_string(),
                saved::PARTIAL => "yes, but some values did not restore (re-save)".to_string(),
                other => format!("unknown state {other}"),
            },
        ));
    }
    if let Some(enabled) = set.bool(prop::BLE_ENABLED) {
        lines.push(("bluetooth".into(), on_off(enabled).into()));
    }
    lines.push(("capabilities".into(), capability_list(ctx)));
    lines
}

fn env_device(set: &PropSet, ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    if let Some(name) = set.text(prop::DEV_NAME) {
        env.push(("NAME".into(), name));
    }
    env.push(("FIRMWARE".into(), firmware(set, ctx)));
    if let Some(model) = model(set, ctx) {
        env.push(("MODEL".into(), model));
    }
    if let Some(status) = set.bytes(prop::LAST_STATUS) {
        env.push(("STATUS".into(), status_token(decode_status(status))));
    }
    if let Some(seconds) = set.u32(prop::UPTIME) {
        env.push(("UPTIME_S".into(), seconds.to_string()));
    }
    if let Some((status, detail)) = reset_reason(set) {
        env.push(("RESET_REASON".into(), status_token(status)));
        env.push(("RESET_DETAIL".into(), detail));
    }
    if let Some(message) = set.text(prop::PANIC_MESSAGE) {
        env.push(("PANIC".into(), message));
    }
    if let Some(state) = set.u8(prop::SAVED) {
        env.push((
            "SAVED".into(),
            u8::from(state == saved::CURRENT).to_string(),
        ));
    }
    if let Some(enabled) = set.bool(prop::BLE_ENABLED) {
        env.push(("BLUETOOTH".into(), bit(enabled)));
    }
    env.push((
        "CAPABILITIES".into(),
        ctx.caps
            .iter()
            .map(|&code| capability_name(code))
            .collect::<Vec<_>>()
            .join(" "),
    ));
    env
}

/// A status as the bare mnemonic, without the Rust path a debug format
/// carries. `[ "$DEVICE_STATUS" = RESET_POWER_ON ]` is what a script
/// wants to write, and a status this build cannot name still reads as
/// something a script can compare.
fn status_token(status: Status) -> String {
    let debug = format!("{status:?}");
    debug
        .rsplit_once("::")
        .map_or(debug.clone(), |(_, name)| name.to_string())
}

fn capability_list(ctx: &Context) -> String {
    if ctx.caps.is_empty() {
        return "none".to_string();
    }
    ctx.caps
        .iter()
        .map(|&code| capability_name(code))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The spec mnemonic, or the bare number for a capability this build has
/// never heard of—a device newer than the tool still reports honestly.
fn capability_name(code: u32) -> String {
    umsh::ulcp_wire::capability_name(code).map_or_else(|| code.to_string(), str::to_owned)
}

// ─── radio ───────────────────────────────────────────────────────────

fn radio_keys(ctx: &Context) -> Vec<u32> {
    let mut keys = vec![
        prop::PHY_ENABLED,
        prop::PHY_FREQ,
        prop::PHY_TX_POWER,
        prop::PHY_MTU,
        prop::PHY_T_FRAME,
        prop::PHY_RX_GAIN,
        prop::PHY_RX_GAINS,
        prop::PHY_DUTY_CYCLED_RX,
    ];
    if ctx.has(cap::PHY_LORA) {
        keys.extend([
            prop::PHY_LORA_BW,
            prop::PHY_LORA_SF,
            prop::PHY_LORA_CR,
            prop::PHY_LORA_SW,
        ]);
    }
    if ctx.has(cap::PHY_DUTY_LIMIT) {
        keys.extend([prop::PHY_DUTY_NOW, prop::PHY_DUTY_LIMIT]);
    }
    keys
}

fn render_radio(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut lines = Vec::new();
    if let Some(enabled) = set.bool(prop::PHY_ENABLED) {
        lines.push((
            "phy".into(),
            if enabled { "enabled" } else { "disabled" }.into(),
        ));
    }
    if let Some(khz) = set.u32(prop::PHY_FREQ) {
        lines.push(("frequency".into(), format!("{khz} kHz")));
    }
    let mut modulation = Vec::new();
    if let Some(bw) = set.u32(prop::PHY_LORA_BW) {
        modulation.push(format!("BW {bw} Hz"));
    }
    if let Some(sf) = set.u8(prop::PHY_LORA_SF) {
        modulation.push(format!("SF{sf}"));
    }
    if let Some(cr) = set.u8(prop::PHY_LORA_CR) {
        modulation.push(format!("CR 4/{cr}"));
    }
    if let Some(sw) = set.u16(prop::PHY_LORA_SW) {
        modulation.push(format!("sync 0x{sw:04x}"));
    }
    if !modulation.is_empty() {
        lines.push(("modulation".into(), modulation.join(", ")));
    }
    if let Some(dbm) = set.i8(prop::PHY_TX_POWER) {
        lines.push(("tx power".into(), format!("{dbm} dBm")));
    }
    if let Some(db) = set.i8(prop::PHY_RX_GAIN) {
        let of = match set.non_empty(prop::PHY_RX_GAINS) {
            Some(gains) => format!(" (of {})", rx_gains(gains, ", ")),
            None => String::new(),
        };
        lines.push(("rx gain".into(), format!("{db} dB{of}")));
    }
    if let Some(mtu) = set.u16(prop::PHY_MTU) {
        lines.push(("mtu".into(), format!("{mtu} bytes")));
    }
    if let Some(ms) = set.u32(prop::PHY_T_FRAME) {
        lines.push(("frame airtime".into(), format!("{ms} ms")));
    }
    if let Some(on) = set.bool(prop::PHY_DUTY_CYCLED_RX) {
        lines.push(("duty-cycled rx".into(), on_off(on).into()));
    }
    if set.answered(prop::PHY_DUTY_NOW) || set.answered(prop::PHY_DUTY_LIMIT) {
        let now = set
            .u16(prop::PHY_DUTY_NOW)
            .map_or("unknown".to_string(), |raw| {
                format!("{:.1}%", duty_percent(raw))
            });
        let limit = set
            .u16(prop::PHY_DUTY_LIMIT)
            .map_or("unknown".to_string(), duty_limit);
        lines.push(("duty".into(), format!("now {now}, limit {limit}")));
    }
    lines
}

fn env_radio(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    if let Some(enabled) = set.bool(prop::PHY_ENABLED) {
        env.push(("ENABLED".into(), bit(enabled)));
    }
    if let Some(khz) = set.u32(prop::PHY_FREQ) {
        env.push(("FREQ_KHZ".into(), khz.to_string()));
    }
    if let Some(bw) = set.u32(prop::PHY_LORA_BW) {
        env.push(("BW_HZ".into(), bw.to_string()));
    }
    if let Some(sf) = set.u8(prop::PHY_LORA_SF) {
        env.push(("SF".into(), sf.to_string()));
    }
    if let Some(cr) = set.u8(prop::PHY_LORA_CR) {
        env.push(("CR".into(), cr.to_string()));
    }
    if let Some(dbm) = set.i8(prop::PHY_TX_POWER) {
        env.push(("TX_DBM".into(), dbm.to_string()));
    }
    if let Some(db) = set.i8(prop::PHY_RX_GAIN) {
        env.push(("RX_GAIN_DB".into(), db.to_string()));
    }
    if let Some(gains) = set.bytes(prop::PHY_RX_GAINS) {
        env.push(("RX_GAINS_DB".into(), rx_gains(gains, " ")));
    }
    if let Some(on) = set.bool(prop::PHY_DUTY_CYCLED_RX) {
        env.push(("DUTY_CYCLED_RX".into(), bit(on)));
    }
    if let Some(mtu) = set.u16(prop::PHY_MTU) {
        env.push(("MTU".into(), mtu.to_string()));
    }
    if let Some(raw) = set.u16(prop::PHY_DUTY_NOW) {
        env.push(("DUTY_PERCENT".into(), format!("{:.2}", duty_percent(raw))));
    }
    if let Some(raw) = set.u16(prop::PHY_DUTY_LIMIT) {
        env.push((
            "DUTY_LIMIT_PERCENT".into(),
            if raw == DUTY_LIMIT_DISABLED {
                "0".to_string()
            } else {
                format!("{:.2}", duty_percent(raw))
            },
        ));
    }
    env
}

/// The settings in a `PROP_PHY_RX_GAINS` value, as numbers.
pub(crate) fn rx_gains(value: &[u8], separator: &str) -> String {
    umsh::ulcp_wire::rx_gain::decode(value)
        .map(|db| db.to_string())
        .collect::<Vec<_>>()
        .join(separator)
}

fn duty_limit(raw: u16) -> String {
    if raw == DUTY_LIMIT_DISABLED {
        "disabled".to_string()
    } else {
        format!("{:.1}%", duty_percent(raw))
    }
}

// ─── statistics ──────────────────────────────────────────────────────

const STAT_FIELDS: &[(u32, &str, &str)] = &[
    (prop::STAT_TX_PACKETS, "tx packets", "TX_PACKETS"),
    (
        prop::STAT_TX_CHANNEL_BUSY,
        "tx channel busy",
        "TX_CHANNEL_BUSY",
    ),
    (prop::STAT_RX_PACKETS, "rx UMSH", "RX_PACKETS"),
    (prop::STAT_RX_BAD_CRC, "rx bad CRC", "RX_BAD_CRC"),
    (prop::STAT_RX_NON_UMSH, "rx non-UMSH", "RX_NON_UMSH"),
    (prop::STAT_RADIO_RESETS, "radio resets", "RADIO_RESETS"),
    (
        prop::STAT_HOST_RX_DROPPED,
        "host rx dropped",
        "HOST_RX_DROPPED",
    ),
    (
        prop::STAT_HOST_OUT_DROPPED,
        "host out dropped",
        "HOST_OUT_DROPPED",
    ),
    (prop::STAT_RX_ACCEPTED, "rx accepted", "RX_ACCEPTED"),
    (prop::STAT_FORWARDED, "forwarded", "FORWARDED"),
    (
        prop::STAT_FORWARD_DROPPED,
        "forward policy drops",
        "FORWARD_DROPPED",
    ),
    (
        prop::STAT_FORWARD_CANCELLED,
        "forwards cancelled",
        "FORWARD_CANCELLED",
    ),
    (prop::STAT_RX_OWN_HINT, "rx own hint", "RX_OWN_HINT"),
    (prop::STAT_MESHCORE_SEEN, "meshcore seen", "MESHCORE_SEEN"),
    (
        prop::STAT_MESHCORE_FORWARDED_ROUTED,
        "meshcore forwarded routed",
        "MESHCORE_FORWARDED_ROUTED",
    ),
    (
        prop::STAT_MESHCORE_FORWARDED_FLOOD,
        "meshcore forwarded flood",
        "MESHCORE_FORWARDED_FLOOD",
    ),
    (
        prop::STAT_MESHCORE_DECLINED,
        "meshcore declined",
        "MESHCORE_DECLINED",
    ),
    (prop::STAT_LAN_RX, "lan received", "LAN_RX"),
    (
        prop::STAT_LAN_RX_LIMITED,
        "lan rx limited",
        "LAN_RX_LIMITED",
    ),
    (
        prop::STAT_LAN_RX_MALFORMED,
        "lan rx malformed",
        "LAN_RX_MALFORMED",
    ),
    (prop::STAT_LAN_EXPORTED, "lan exported", "LAN_EXPORTED"),
    (
        prop::STAT_LAN_EXPORT_DROPPED,
        "lan export dropped",
        "LAN_EXPORT_DROPPED",
    ),
];

fn render_stats(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut lines = STAT_FIELDS
        .iter()
        .filter_map(|&(key, label, _)| {
            set.u32(key)
                .map(|value| (label.to_string(), value.to_string()))
        })
        .collect::<Vec<_>>();
    if let Some(heard) = set.u8(prop::MAC_REPEATERS_HEARD) {
        lines.push(("repeaters heard".into(), heard.to_string()));
    }
    if let Some(raw) = set.u16(prop::PHY_DUTY_NOW) {
        lines.push(("tx duty cycle".into(), format!("{:.1}%", duty_percent(raw))));
    }
    if let Some(raw) = set.u16(prop::PHY_RX_DUTY) {
        lines.push(("rx duty cycle".into(), format!("{:.1}%", duty_percent(raw))));
    }
    if let Some(seconds) = set.u32(prop::UPTIME) {
        lines.push((
            "uptime".into(),
            format!("{} ({seconds} s)", format_duration(seconds)),
        ));
    }
    lines
}

fn env_stats(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut env = STAT_FIELDS
        .iter()
        .filter_map(|&(key, _, name)| {
            set.u32(key)
                .map(|value| (name.to_string(), value.to_string()))
        })
        .collect::<Vec<_>>();
    if let Some(raw) = set.u16(prop::PHY_DUTY_NOW) {
        env.push((
            "TX_DUTY_PERCENT".into(),
            format!("{:.2}", duty_percent(raw)),
        ));
    }
    if let Some(raw) = set.u16(prop::PHY_RX_DUTY) {
        env.push((
            "RX_DUTY_PERCENT".into(),
            format!("{:.2}", duty_percent(raw)),
        ));
    }
    if let Some(heard) = set.u8(prop::MAC_REPEATERS_HEARD) {
        env.push(("REPEATERS_HEARD".into(), heard.to_string()));
    }
    if let Some(seconds) = set.u32(prop::UPTIME) {
        env.push(("UPTIME_S".into(), seconds.to_string()));
    }
    env
}

// ─── battery ─────────────────────────────────────────────────────────

fn render_battery(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut lines = match battery_status(set) {
        Some(status) => vec![("battery".into(), battery_display(&status))],
        None => vec![("battery".into(), "not battery powered".into())],
    };
    for key in umsh::ulcp_wire::battery_diagnostics::KEYS {
        let value = if let Some(bytes) = set.bytes(key) {
            if bytes.is_empty() {
                "unavailable".into()
            } else {
                crate::command::props::format_value(key, bytes)
            }
        } else if let Some(status) = set.refusal(key).filter(|s| *s != Status::PROP_NOT_FOUND) {
            format!("error: {status:?}")
        } else {
            continue;
        };
        lines.push((
            crate::command::props::spell(key)
                .trim_start_matches("battery-")
                .into(),
            value,
        ));
    }
    lines
}

/// Kept exactly as it has always been spelled: scripts read these names,
/// and the point of an interface a shell `eval`s is that it does not move.
fn env_battery(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let Some(status) = battery_status(set) else {
        return vec![("PRESENT".into(), "0".into())];
    };
    let mut env = vec![("PRESENT".into(), "1".into())];
    if let Some(percent) = status.level_percent {
        env.push(("LEVEL".into(), format!("{:.2}", f32::from(percent) / 100.0)));
    }
    if let Some(mv) = status.voltage_mv {
        env.push(("VOLTS".into(), format!("{:.3}", f32::from(mv) / 1000.0)));
    }
    if let Some(state) = status.charge_state {
        env.push(("STATE".into(), charge_state_name(state).into()));
    }
    env
}

fn battery_status(set: &PropSet) -> Option<BatteryStatus> {
    BatteryStatus::decode(set.non_empty(prop::BATTERY)?).ok()
}

fn charge_state_name(state: umsh::ulcp_wire::battery::BatteryChargeState) -> &'static str {
    use umsh::ulcp_wire::battery::BatteryChargeState::{
        Charged, Charging, Discharging, NotCharging,
    };
    match state {
        Discharging => "DISCHARGING",
        Charging => "CHARGING",
        Charged => "CHARGED",
        NotCharging => "NOT_CHARGING",
    }
}

// ─── identity ────────────────────────────────────────────────────────

fn identity_keys(ctx: &Context) -> Vec<u32> {
    let mut keys = Vec::new();
    if ctx.has(cap::DEV_IDENTITY) {
        keys.extend([prop::DEV_KEY, prop::DEV_DISCOVERABLE]);
    }
    if ctx.has(cap::IDENT) {
        keys.extend([
            prop::IDENT_ROLE,
            prop::IDENT_MOBILE,
            prop::IDENT_LOCATION,
            prop::IDENT_ALTITUDE,
        ]);
    }
    keys
}

fn render_identity(set: &PropSet, ctx: &Context) -> Vec<Line> {
    let mut lines = Vec::new();
    if ctx.has(cap::DEV_IDENTITY) {
        lines.push((
            "key".into(),
            match set.key32(prop::DEV_KEY) {
                Some(key) => PublicKey(key).to_string(),
                None => "none (run `identity generate`)".to_string(),
            },
        ));
    }
    if let Some(role) = set.u8(prop::IDENT_ROLE) {
        lines.push(("role".into(), role.to_string()));
    } else if set.answered(prop::IDENT_ROLE) {
        lines.push(("role".into(), "derived from what the device does".into()));
    }
    if let Some(mobile) = set.bool(prop::IDENT_MOBILE) {
        lines.push((
            "mobility".into(),
            if mobile { "mobile" } else { "fixed" }.into(),
        ));
    }
    if let Some(discoverable) = set.bool(prop::DEV_DISCOVERABLE) {
        lines.push(("discoverable".into(), on_off(discoverable).into()));
    }
    match set.non_empty(prop::IDENT_LOCATION) {
        Some(location) => {
            lines.push((
                "location".into(),
                format!(
                    "{} ({} bytes, {})",
                    NodeLocation::from_bytes(location),
                    location.len(),
                    precision_cell(location.len() as u8)
                ),
            ));
        }
        None if set.answered(prop::IDENT_LOCATION) => {
            lines.push(("location".into(), "none advertised".into()));
        }
        None => {}
    }
    if let Some(meters) = set.non_empty(prop::IDENT_ALTITUDE).and_then(decode_sint) {
        lines.push(("altitude".into(), format!("{meters} m")));
    }
    lines
}

fn env_identity(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    if let Some(key) = set.key32(prop::DEV_KEY) {
        env.push(("KEY".into(), PublicKey(key).to_string()));
    }
    if let Some(role) = set.u8(prop::IDENT_ROLE) {
        env.push(("ROLE".into(), role.to_string()));
    }
    if let Some(mobile) = set.bool(prop::IDENT_MOBILE) {
        env.push(("MOBILE".into(), bit(mobile)));
    }
    if let Some(discoverable) = set.bool(prop::DEV_DISCOVERABLE) {
        env.push(("DISCOVERABLE".into(), bit(discoverable)));
    }
    if let Some(location) = set.non_empty(prop::IDENT_LOCATION) {
        env.push(("LOCATION".into(), hex(location)));
    }
    if let Some(meters) = set.non_empty(prop::IDENT_ALTITUDE).and_then(decode_sint) {
        env.push(("ALTITUDE_M".into(), meters.to_string()));
    }
    env
}

/// Decode the minimal-length signed integer `PROP_IDENT_ALTITUDE` uses:
/// as many octets as the value needs, big-endian, sign-extended from the
/// first.
fn decode_sint(value: &[u8]) -> Option<i32> {
    let (&first, _) = value.split_first()?;
    if value.len() > 4 {
        return None;
    }
    let mut wide = if first & 0x80 != 0 { -1i32 } else { 0 };
    for &byte in value {
        wide = (wide << 8) | i32::from(byte);
    }
    Some(wide)
}

/// The approximate cell size one precision names, at the equator. What
/// makes a precision meaningful is how large an area it discloses.
fn precision_cell(bytes: u8) -> &'static str {
    match bytes {
        1 => "~2500 km",
        2 => "~156 km",
        3 => "~9.8 km",
        4 => "~610 m",
        5 => "~38 m",
        6 => "~2.4 m",
        7 => "~15 cm",
        _ => "out of range",
    }
}

// ─── repeater ────────────────────────────────────────────────────────

fn render_repeater(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mode = set
        .u8(prop::MAC_REPEATER_MODE)
        .unwrap_or(repeater_mode::OFF);
    let enabled = mode != repeater_mode::OFF;
    let meshcore = meshcore(set);
    let meshcore_enabled = meshcore
        .as_ref()
        .is_some_and(|meshcore| meshcore.enabled == Some(true));
    let mut lines = vec![(
        "forwarding".into(),
        match mode {
            repeater_mode::ADAPTIVE => "adaptive",
            _ => on_off(enabled),
        }
        .into(),
    )];
    // What an adaptive forwarder is doing changes by the minute; an
    // ordinary repeater's state says nothing its mode did not.
    if mode == repeater_mode::ADAPTIVE
        && let Some(state) = set.u8(prop::MAC_REPEATER_STATE)
    {
        lines.push((
            "state".into(),
            match state {
                repeater_state::STANDBY => "standby".to_string(),
                repeater_state::ENGAGED => "engaged".to_string(),
                repeater_state::WITHHELD => "withheld (low battery)".to_string(),
                other => other.to_string(),
            },
        ));
    }
    // Each protocol's gates are inert while it is off, and printing
    // settings that do nothing invites reading them as if they did.
    if enabled {
        lines.push((
            "regions".into(),
            crate::command::repeater::format_regions(&regions(set)),
        ));
        lines.push((
            "tags".into(),
            match default_region(set) {
                Some(code) => code.to_string(),
                None => "untagged".to_string(),
            },
        ));
    }
    if enabled || meshcore_enabled {
        lines.push(floor(set));
    }
    if let Some(meshcore) = meshcore {
        lines.push((
            "meshcore".into(),
            match (meshcore.enabled, meshcore_identity_allowed(set)) {
                (Some(false), _) => "off".to_string(),
                (None, _) => UNAVAILABLE.to_string(),
                (Some(true), false) => "inactive (identity key begins 00 or FF)".to_string(),
                (Some(true), true) => format!(
                    "on, policy {}",
                    or_unavailable(meshcore.region_policy, |policy| policy.to_string())
                ),
            },
        ));
        if meshcore.enabled == Some(true) {
            lines.push((
                "meshcore regions".into(),
                or_unavailable(
                    meshcore.regions.as_deref(),
                    crate::command::repeater::format_meshcore_regions,
                ),
            ));
        }
    }
    lines
}

/// The link-quality floor, which gates both protocols' floods.
fn floor(set: &PropSet) -> Line {
    let rssi = set
        .non_empty(prop::MAC_REPEATER_MIN_RSSI)
        .and_then(|value| <[u8; 2]>::try_from(value).ok())
        .map(i16::from_le_bytes);
    let snr = set
        .non_empty(prop::MAC_REPEATER_MIN_SNR)
        .and_then(|value| value.first().copied())
        .map(|byte| byte as i8);
    (
        "floor".into(),
        format!(
            "{}/{}",
            rssi.map_or("any".to_string(), |dbm| format!("{dbm} dBm")),
            snr.map_or("any".to_string(), |db| format!("{db} dB"))
        ),
    )
}

fn meshcore(set: &PropSet) -> Option<umsh::ulcp::MeshCoreForwarding> {
    let enabled = set.bool(prop::MESHCORE_FORWARDING_ENABLED)?;
    let region_policy = set
        .non_empty(prop::MESHCORE_REGION_POLICY)
        .and_then(|value| value.first().copied())
        .map(umsh::ulcp::MeshCoreRegionPolicy::from_wire);
    let regions = set
        .bytes(prop::MESHCORE_REGIONS)
        .map(umsh::ulcp::decode_meshcore_regions);
    Some(umsh::ulcp::MeshCoreForwarding {
        enabled: Some(enabled),
        region_policy,
        regions,
    })
}

fn meshcore_identity_allowed(set: &PropSet) -> bool {
    set.non_empty(prop::DEV_KEY)
        .and_then(|value| <[u8; 32]>::try_from(value).ok())
        .is_none_or(|key| umsh::ulcp::meshcore_identity_allowed(&key))
}

fn env_repeater(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mode = set
        .u8(prop::MAC_REPEATER_MODE)
        .unwrap_or(repeater_mode::OFF);
    let mut env = vec![
        ("ENABLED".into(), bit(mode != repeater_mode::OFF)),
        ("MODE".into(), mode.to_string()),
    ];
    if let Some(state) = set.u8(prop::MAC_REPEATER_STATE) {
        env.push(("STATE".into(), state.to_string()));
    }
    let regions = regions(set);
    if !regions.is_empty() {
        env.push(("REGIONS".into(), regions.join(" ")));
    }
    if let Some(code) = default_region(set) {
        env.push(("DEFAULT_REGION".into(), code.to_string()));
    }
    if let Some(meshcore) = meshcore(set) {
        env.push(("MESHCORE".into(), bit(meshcore.enabled == Some(true))));
        if let Some(policy) = meshcore.region_policy {
            env.push(("MESHCORE_POLICY".into(), policy.name().into()));
        }
        if let Some(regions) = meshcore.regions.filter(|regions| !regions.is_empty()) {
            env.push(("MESHCORE_REGIONS".into(), regions.join(" ")));
        }
    }
    env
}

fn regions(set: &PropSet) -> Vec<String> {
    set.bytes(prop::MAC_REPEATER_REGIONS)
        .map(umsh::ulcp::decode_region_list)
        .unwrap_or_default()
}

fn default_region(set: &PropSet) -> Option<RegionCode> {
    let value = set.non_empty(prop::MAC_REPEATER_DEFAULT_REGION)?;
    let bytes = <[u8; 2]>::try_from(value).ok()?;
    Some(RegionCode::from_bytes(bytes))
}

// ─── advert ──────────────────────────────────────────────────────────

fn render_advert(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut lines = Vec::new();
    if let Some(seconds) = set.u32(prop::ADVERT_INTERVAL) {
        lines.push(("interval".into(), interval(seconds)));
    }
    if let Some(seconds) = set.u32(prop::BEACON_INTERVAL) {
        lines.push(("beacon".into(), interval(seconds)));
    }
    if let Some(startup) = set.bool(prop::STARTUP_BEACON) {
        lines.push(("at startup".into(), on_off(startup).into()));
    }
    lines
}

fn env_advert(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    if let Some(seconds) = set.u32(prop::ADVERT_INTERVAL) {
        env.push(("INTERVAL_S".into(), seconds.to_string()));
    }
    if let Some(seconds) = set.u32(prop::BEACON_INTERVAL) {
        env.push(("BEACON_S".into(), seconds.to_string()));
    }
    if let Some(startup) = set.bool(prop::STARTUP_BEACON) {
        env.push(("STARTUP_BEACON".into(), bit(startup)));
    }
    env
}

// ─── lan ─────────────────────────────────────────────────────────────

fn lan_group(set: &PropSet) -> Option<std::net::SocketAddrV4> {
    let group = umsh::ulcp_wire::lan::Group::decode(set.bytes(prop::LAN_BEARER_GROUP)?)?;
    Some(std::net::SocketAddrV4::new(
        group.address.into(),
        group.port,
    ))
}

fn lan_state(set: &PropSet) -> Option<&'static str> {
    use umsh::ulcp_wire::lan::State;
    Some(match State::decode(set.u8(prop::LAN_BEARER_STATE)?)? {
        State::Disabled => "disabled",
        State::Active => "active",
        State::NoNetwork => "no network",
    })
}

fn render_lan(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut lines = Vec::new();
    if let Some(enabled) = set.bool(prop::LAN_BEARER_ENABLED) {
        lines.push(("bearer".into(), on_off(enabled).into()));
    }
    if let Some(state) = lan_state(set) {
        lines.push(("state".into(), state.into()));
    }
    if let Some(group) = lan_group(set) {
        lines.push(("group".into(), group.to_string()));
    }
    if let Some(limit) = set.u16(prop::LAN_BEARER_INGRESS_LIMIT) {
        lines.push(("ingress limit".into(), format!("{limit} frames/min")));
    }
    lines
}

fn env_lan(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    if let Some(enabled) = set.bool(prop::LAN_BEARER_ENABLED) {
        env.push(("ENABLED".into(), bit(enabled)));
    }
    if let Some(state) = set.u8(prop::LAN_BEARER_STATE) {
        env.push(("STATE".into(), state.to_string()));
    }
    if let Some(group) = lan_group(set) {
        env.push(("GROUP".into(), group.to_string()));
    }
    if let Some(limit) = set.u16(prop::LAN_BEARER_INGRESS_LIMIT) {
        env.push(("INGRESS_LIMIT".into(), limit.to_string()));
    }
    env
}

fn interval(seconds: u32) -> String {
    if seconds == 0 {
        return "off".to_string();
    }
    format!("every {seconds} s ({})", format_duration(seconds))
}

// ─── gnss ────────────────────────────────────────────────────────────

fn render_gnss(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let enabled = set.bool(prop::GNSS_ENABLED).unwrap_or(false);
    let mut lines = vec![("receiver".into(), on_off(enabled).into())];
    if let Some(fix) = set.u8(prop::GNSS_FIX) {
        lines.push((
            "fix".into(),
            match fix {
                0 if enabled => "none (searching)".to_string(),
                0 => "none (receiver off)".to_string(),
                1 => "2D".to_string(),
                2 => "3D".to_string(),
                other => format!("unknown quality {other}"),
            },
        ));
    }
    if let Some([used, rest @ ..]) = set.bytes(prop::GNSS_SATELLITES) {
        lines.push((
            "satellites".into(),
            match rest.first() {
                Some(in_view) => format!("{used} used of {in_view} in view"),
                None => format!("{used} used"),
            },
        ));
    }
    if let Some(location) = set.non_empty(prop::GNSS_LOCATION) {
        lines.push((
            "location".into(),
            format!(
                "{} ({} bytes, {})",
                NodeLocation::from_bytes(location),
                location.len(),
                precision_cell(location.len() as u8)
            ),
        ));
    }
    if let Some(meters) = set.i32(prop::GNSS_ALTITUDE) {
        lines.push(("altitude".into(), format!("{meters} m")));
    }
    if let Some(dm) = set.u16(prop::GNSS_PRECISION) {
        lines.push((
            "precision".into(),
            format!("~{}.{} m (estimated)", dm / 10, dm % 10),
        ));
    }
    if let Some(update) = set.bool(prop::GNSS_IDENT_UPDATE) {
        let clamp = set.u8(prop::GNSS_IDENT_PRECISION).unwrap_or(5);
        lines.push((
            "identity update".into(),
            match update {
                true => format!("on, clamped to {clamp} bytes ({})", precision_cell(clamp)),
                false => format!("off (would clamp to {clamp} bytes)"),
            },
        ));
    }
    if let Some(trust) = set.bool(prop::GNSS_TIME_TRUST) {
        lines.push((
            "time trust".into(),
            match trust {
                true => "on (fixes set the clock)".to_string(),
                false => "off (fixes never set the clock)".to_string(),
            },
        ));
    }
    lines
}

fn env_gnss(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    if let Some(enabled) = set.bool(prop::GNSS_ENABLED) {
        env.push(("ENABLED".into(), bit(enabled)));
    }
    if let Some(fix) = set.u8(prop::GNSS_FIX) {
        env.push(("FIX".into(), fix.to_string()));
    }
    if let Some(used) = set.u8(prop::GNSS_SATELLITES) {
        env.push(("SATELLITES".into(), used.to_string()));
    }
    if let Some(location) = set.non_empty(prop::GNSS_LOCATION) {
        env.push(("LOCATION".into(), hex(location)));
    }
    if let Some(meters) = set.i32(prop::GNSS_ALTITUDE) {
        env.push(("ALTITUDE_M".into(), meters.to_string()));
    }
    if let Some(dm) = set.u16(prop::GNSS_PRECISION) {
        env.push(("PRECISION_DM".into(), dm.to_string()));
    }
    env
}

// ─── time ────────────────────────────────────────────────────────────

fn render_time(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut lines = Vec::new();
    match set.u32(prop::TIME) {
        Some(epoch) => {
            lines.push(("clock".into(), crate::command::time::format_utc(epoch)));
            lines.push(("epoch".into(), epoch.to_string()));
        }
        // Empty is the device saying it does not know, which is a
        // different answer from a device without a clock at all.
        None => lines.push(("clock".into(), "not set".into())),
    }
    if let Some(rule) = set.text(prop::TZ_RULE) {
        lines.push(("zone".into(), rule));
    }
    if let Some(on) = set.bool(prop::TIME_24H) {
        lines.push(("hours".into(), if on { "24" } else { "12" }.into()));
    }
    lines
}

fn env_time(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    if let Some(epoch) = set.u32(prop::TIME) {
        env.push(("EPOCH".into(), epoch.to_string()));
    }
    if let Some(rule) = set.text(prop::TZ_RULE) {
        env.push(("TZ_RULE".into(), rule));
    }
    env
}

// ─── sensors ─────────────────────────────────────────────────────────

fn render_sensors(set: &PropSet, ctx: &Context) -> Vec<Line> {
    let mut lines = Vec::new();
    if ctx.has(cap::ILLUMINANCE) {
        lines.push((
            "illuminance".into(),
            set.u32(prop::ILLUMINANCE)
                .map(format_millilux)
                .unwrap_or_else(|| "no reading".into()),
        ));
    }
    if ctx.has(cap::TEMPERATURE) {
        lines.extend(render_temperatures(set));
    }
    lines
}

fn temperature_values(set: &PropSet) -> Option<Vec<Option<u16>>> {
    umsh::ulcp_wire::temperature::readings(set.bytes(prop::TEMPERATURES)?)
        .ok()
        .map(Iterator::collect)
}

fn temperature_names(set: &PropSet) -> Option<Vec<&str>> {
    umsh::ulcp_wire::temperature::names(set.bytes(prop::TEMPERATURE_NAMES)?)
        .ok()
        .map(Iterator::collect)
}

pub fn render_temperatures(set: &PropSet) -> Vec<Line> {
    let mut lines = Vec::new();
    let readings = temperature_values(set);
    let names = temperature_names(set);
    let count = readings.as_ref().map_or(0, Vec::len);
    let names_ok = names.as_ref().is_some_and(|names| names.len() >= count);
    if !names_ok {
        lines.push((
            "sensor names".into(),
            "unavailable, malformed, or incomplete".into(),
        ));
    }
    let names = if names_ok { names } else { None };
    let rows = count.max(names.as_ref().map_or(0, Vec::len));
    let failure = if readings.is_some() {
        None
    } else if set.bytes(prop::TEMPERATURES).is_some() {
        Some("invalid reading".to_owned())
    } else {
        Some(set.refusal(prop::TEMPERATURES).map_or_else(
            || "not read".into(),
            |status| format!("read failed: {status:?}"),
        ))
    };
    for index in 0..rows {
        let label = names
            .as_ref()
            .map(|names| names[index].to_owned())
            .unwrap_or_else(|| format!("Temperature {}", index + 1));
        let value = if let Some(failure) = &failure {
            failure.clone()
        } else {
            match readings.as_ref().and_then(|values| values.get(index)) {
                Some(Some(value)) => crate::command::props::format_temperature(*value),
                Some(None) => "unavailable".into(),
                None => "not read".into(),
            }
        };
        lines.push((format!("{index}: {label}"), value));
    }
    if rows == 0 {
        lines.push((
            "temperatures".into(),
            failure.unwrap_or_else(|| "no sensors".into()),
        ));
    }
    lines
}

fn env_sensors(set: &PropSet, _ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    if let Some(value) = set.u32(prop::ILLUMINANCE) {
        env.push(("ILLUMINANCE_MLUX".into(), value.to_string()));
    }
    if let Some(values) = temperature_values(set) {
        env.push(("TEMPERATURE_COUNT".into(), values.len().to_string()));
        let names = temperature_names(set).filter(|names| names.len() >= values.len());
        for (index, value) in values.iter().enumerate() {
            env.push((
                format!("TEMPERATURE_{index}_DECIKELVIN"),
                value.map_or_else(|| "unknown".into(), |value| value.to_string()),
            ));
            let name = names
                .as_ref()
                .map(|names| names[index].to_owned())
                .unwrap_or_else(|| format!("Temperature {}", index + 1));
            env.push((format!("TEMPERATURE_{index}_NAME"), name));
        }
    }
    env
}

// ─── host ────────────────────────────────────────────────────────────

fn host_keys(ctx: &Context) -> Vec<u32> {
    let mut keys = vec![prop::HOST_KEY];
    if ctx.has(cap::HOST_FILTER) {
        keys.push(prop::HOST_RX_FILTERS);
    }
    if ctx.has(cap::HOST_KEYS) {
        keys.extend([prop::HOST_GROUP_KEYS, prop::HOST_PEER_KEYS]);
    }
    if ctx.has(cap::HOST_AUTO_ACK) {
        keys.push(prop::HOST_AUTO_ACK);
    }
    if ctx.has(cap::HOST_RX_QUEUE) {
        keys.extend([
            prop::HOST_RX_QUEUE_COUNT,
            prop::HOST_RX_QUEUE_CAPACITY,
            prop::HOST_RX_QUEUE_DROPPED,
        ]);
    }
    keys
}

fn render_host(set: &PropSet, ctx: &Context) -> Vec<Line> {
    let mut lines = vec![("owner".into(), ownership(set, ctx))];
    if let Some(filters) = filters(set) {
        lines.push(("filters".into(), filter_list(&filters)));
    }
    if let Some(ids) = reported_items(set, prop::HOST_GROUP_KEYS, items::SHORT_GROUP_ID_LEN) {
        let display = match ids.is_empty() {
            true => "none".to_string(),
            false => ids.iter().map(|id| hex(id)).collect::<Vec<_>>().join(", "),
        };
        lines.push((
            "group keys".into(),
            format!("{} (short IDs: {display})", ids.len()),
        ));
    }
    if let Some(peers) = reported_items(set, prop::HOST_PEER_KEYS, items::PUBLIC_KEY_LEN) {
        let display = match peers.is_empty() {
            true => "none".to_string(),
            false => peers
                .iter()
                .map(|key| crate::output::address(key))
                .collect::<Vec<_>>()
                .join(", "),
        };
        lines.push(("peer keys".into(), format!("{} ({display})", peers.len())));
    }
    if let Some(auto_ack) = set.bool(prop::HOST_AUTO_ACK) {
        lines.push(("auto-ack".into(), on_off(auto_ack).into()));
    }
    if let (Some(count), Some(dropped)) = (
        set.u16(prop::HOST_RX_QUEUE_COUNT),
        set.u32(prop::HOST_RX_QUEUE_DROPPED),
    ) {
        let capacity = set
            .u16(prop::HOST_RX_QUEUE_CAPACITY)
            .map_or("?".to_string(), |capacity| capacity.to_string());
        lines.push((
            "rx queue".into(),
            format!("{count} buffered of {capacity}, {dropped} dropped since boot"),
        ));
    }
    lines
}

fn env_host(set: &PropSet, ctx: &Context) -> Vec<Line> {
    let mut env = Vec::new();
    // An unclaimed device has no key to report, so the variable is
    // absent and CLAIMED is what a script tests.
    if set.answered(prop::HOST_KEY) {
        env.push((
            "CLAIMED".into(),
            bit(set.non_empty(prop::HOST_KEY).is_some()),
        ));
    }
    if let Some(key) = set.key32(prop::HOST_KEY) {
        env.push(("KEY".into(), PublicKey(key).to_string()));
        if let Some(expected) = ctx.expect_host_key {
            env.push(("OURS".into(), bit(expected == key)));
        }
    }
    if let Some(auto_ack) = set.bool(prop::HOST_AUTO_ACK) {
        env.push(("AUTO_ACK".into(), bit(auto_ack)));
    }
    if let Some(count) = set.u16(prop::HOST_RX_QUEUE_COUNT) {
        env.push(("QUEUE_COUNT".into(), count.to_string()));
    }
    if let Some(dropped) = set.u32(prop::HOST_RX_QUEUE_DROPPED) {
        env.push(("QUEUE_DROPPED".into(), dropped.to_string()));
    }
    env
}

/// Who this device answers to, and whether that is who was expected.
fn ownership(set: &PropSet, ctx: &Context) -> String {
    match (set.non_empty(prop::HOST_KEY), ctx.expect_host_key) {
        (None, _) if set.answered(prop::HOST_KEY) => "unclaimed (no host)".to_string(),
        (None, _) => "unsupported".to_string(),
        (Some(key), Some(expected)) if key == expected => "matches --expect-host-key".to_string(),
        (Some(key), Some(_)) => format!("ANOTHER HOST: {}", crate::output::address(key)),
        (Some(key), None) => crate::output::address(key),
    }
}

fn filters(set: &PropSet) -> Option<Vec<ReportedFilter>> {
    Some(decode_filter_table(set.bytes(prop::HOST_RX_FILTERS)?))
}

/// The filter table, an entry this tool cannot interpret included: it is
/// still one the device filters on.
fn filter_list(filters: &[ReportedFilter]) -> String {
    if filters.is_empty() {
        return "none".to_string();
    }
    filters
        .iter()
        .map(|filter| match filter {
            ReportedFilter::Known(filter) => FilterArg(*filter).to_string(),
            ReportedFilter::Unknown { filter_type, value } => {
                format!("unknown type {filter_type} ({})", hex(value))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Split a reported table of fixed-width items. A table whose length is
/// not a multiple of the item width is not one this can read, and saying
/// so beats printing a plausible-looking prefix.
fn reported_items(set: &PropSet, key: u32, width: usize) -> Option<Vec<&[u8]>> {
    let value = set.bytes(key)?;
    if !value.len().is_multiple_of(width) {
        return None;
    }
    Some(value.chunks_exact(width).collect())
}

// ─── shared spellings ────────────────────────────────────────────────

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

/// Booleans in `--env` output are 0 or 1: `[ "$RADIO_ENABLED" = 1 ]` is
/// the shell's natural test, and "on" would only invite string
/// comparison against a word that might change.
fn bit(value: bool) -> String {
    u8::from(value).to_string()
}

/// Status codes and keys are safe by construction, but a device name is
/// whatever somebody typed into it. Everything that could carry a space
/// or a quote goes through this before a shell sees it.
pub fn shell_quote(value: &str) -> String {
    let safe = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | ':' | '+'));
    if safe {
        return value.to_string();
    }
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// A refusal worth reporting rather than passing over in silence.
///
/// Absent is the ordinary answer for an optional property, so a topic
/// prints nothing for one. A device that refused for a reason of its own
/// is different, and worth one line.
pub fn refusals(set: &PropSet, keys: &[u32]) -> Vec<(u32, Status)> {
    keys.iter()
        .filter_map(|&key| set.refusal(key).map(|status| (key, status)))
        .filter(|(_, status)| !matches!(*status, Status::UNIMPLEMENTED | Status::PROP_NOT_FOUND))
        .collect()
}

#[cfg(test)]
mod temperature_tests {
    use super::*;

    #[test]
    fn temperature_labels_growth_unknown_and_bad_metadata() {
        let mut set = PropSet::new();
        set.insert(prop::TEMPERATURES, Ok(vec![0xa5, 0x0b, 0xff, 0xff]));
        set.insert(
            prop::TEMPERATURE_NAMES,
            Ok(b"\x03Die\x03Die\x03New".to_vec()),
        );
        assert_eq!(
            render_temperatures(&set),
            [
                ("0: Die".into(), "25.0 °C (298.1 K)".into()),
                ("1: Die".into(), "unavailable".into()),
                ("2: New".into(), "not read".into()),
            ]
        );
        for value in [
            Ok(b"\x03Die".to_vec()),
            Ok(vec![0]),
            Err(Status::PROP_NOT_FOUND),
        ] {
            set.insert(prop::TEMPERATURE_NAMES, value);
            let lines = render_temperatures(&set);
            assert_eq!(lines[0].0, "sensor names");
            assert_eq!(
                lines[1],
                ("0: Temperature 1".into(), "25.0 °C (298.1 K)".into())
            );
            assert_eq!(lines[2].1, "unavailable");
        }
        set.insert(prop::TEMPERATURES, Ok(vec![0]));
        assert_eq!(
            render_temperatures(&set).last().unwrap().1,
            "invalid reading"
        );
        set.insert(prop::TEMPERATURES, Ok(vec![]));
        set.insert(prop::TEMPERATURE_NAMES, Ok(vec![]));
        assert_eq!(
            render_temperatures(&set),
            [("temperatures".into(), "no sensors".into())]
        );
    }

    #[test]
    fn temperature_only_topic_and_shell_output() {
        let ctx = Context {
            caps: vec![cap::TEMPERATURE],
            remote: false,
            expect_host_key: None,
            dev_version: String::new(),
            dev_model: None,
        };
        let sensors = topic("sensors").unwrap();
        assert!((sensors.gate)(&ctx));
        assert_eq!(
            (sensors.keys)(&ctx),
            [prop::TEMPERATURES, prop::TEMPERATURE_NAMES]
        );
        let mut set = PropSet::new();
        set.insert(prop::TEMPERATURES, Ok(vec![0xff, 0xff]));
        assert!(
            env_sensors(&set, &ctx)
                .contains(&("TEMPERATURE_0_DECIKELVIN".into(), "unknown".into()))
        );
        assert!(
            !render_sensors(&set, &ctx)
                .iter()
                .any(|(label, _)| label == "illuminance")
        );
    }
}
