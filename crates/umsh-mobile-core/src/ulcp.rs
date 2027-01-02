use std::{
    collections::{HashMap, VecDeque},
    net::SocketAddrV4,
    sync::{Arc, Mutex, PoisonError},
};

use umsh_core::RegionCode;
use umsh_node::location::{MAX_PRECISION, NodeLocation};
use umsh_ulcp::{
    AlertState, BatteryChargeState, BatteryStatus, Cmd, Frame, StreamPayload,
    announce::{Announcement, AnnouncementKind},
    frame,
    gatt::{self, MAX_FRAME, Reassembler},
    gnss::{FixKind, GnssSnapshot},
    hdlc,
    host::{PropertyNotification, PropertyNotificationError, TidAllocator},
    ids::{
        INTERFACE_TYPE, MAX_ANNOUNCE_FLOOD_HOPS, MAX_AUTO_ANNOUNCE_INTERVAL_S,
        MIN_AUTO_ANNOUNCE_INTERVAL_S, PROTOCOL_MAJOR_VERSION, cap, limits as limit_level,
        meshcore_identity_allowed, meshcore_region_policy, prop, saved,
    },
    ip, items, lan,
    meta::{BufferedRxMeta, RX_FLAG_ACKED, RX_FLAG_BUFFERED},
    pui, wifi,
};

use crate::{
    MobileError,
    mobile_mesh::{
        HostPeerKeyEntryRecord, MobileMeshManagementAnswerRecord, MobileMeshPropertyWriteRecord,
    },
    time_zone,
};

/// Item width of `PROP_HOST_MUTED_GROUPS`: the short group ID, not the
/// two-octet group hint the wire carries.
const HOST_MUTE_GROUP_LEN: usize = 16;

/// One header-prefixed ATT value produced by ULCP GATT segmentation.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct GattSegmentRecord {
    pub value: Vec<u8>,
}

/// A validated property-bearing ULCP frame.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpPropertyFrameRecord {
    pub transaction_id: u8,
    pub command: u8,
    pub property_id: u32,
    pub value: Vec<u8>,
}

/// UI-relevant fields from a validated `PROP_BATTERY` value.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpBatteryRecord {
    pub percentage: Option<u8>,
    /// Measured terminal voltage in millivolts, when the device reports it.
    pub voltage_mv: Option<u16>,
    /// What the charging system is doing, when the device reports it.
    /// Whether the radio is on external power follows from this rather
    /// than being carried separately.
    pub charge_state: Option<UlcpChargeState>,
}

/// The charge state a device reports in `PROP_BATTERY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpChargeState {
    /// Running off the battery.
    Discharging,
    /// On external power, taking charge.
    Charging,
    /// On external power, charge complete.
    Charged,
    /// External input present, but the charger is not charging the battery.
    NotCharging,
}

impl UlcpChargeState {
    fn from_wire(state: BatteryChargeState) -> Self {
        match state {
            BatteryChargeState::Discharging => Self::Discharging,
            BatteryChargeState::Charging => Self::Charging,
            BatteryChargeState::Charged => Self::Charged,
            BatteryChargeState::NotCharging => Self::NotCharging,
        }
    }
}

/// The device identity's autonomous flood-forwarding policy.
///
/// The filter is written as region strings—the same strings the device
/// advertises as its Supported Regions identity option—while the
/// default tag is a 2-octet code, because that is what goes on the air
/// packet by packet. [`region_code_from_string`] and
/// [`region_code_description`] convert between the two.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpRepeaterSettingsRecord {
    /// `PROP_MAC_REPEATER_MODE`: 0 off, 1 on, 2 adaptive. The remaining
    /// fields are inert while this is off, but are still read and written.
    pub mode: u8,
    /// `PROP_MAC_REPEATER_REGIONS`: which region-tagged floods to
    /// forward, as region strings of 1 to 24 octets—a short code, a
    /// name, or a literal `0x1234`. Empty imposes no regional
    /// restriction rather than blocking every flood.
    pub regions: Vec<String>,
    /// `PROP_MAC_REPEATER_DEFAULT_REGION`: the tag inserted into an
    /// untagged flood before forwarding it. `None` forwards untagged.
    pub default_region: Option<Vec<u8>>,
    /// `PROP_MAC_REPEATER_MIN_RSSI` in dBm. `None` accepts any.
    pub min_rssi_dbm: Option<i16>,
    /// `PROP_MAC_REPEATER_MIN_SNR` in whole dB. `None` accepts any.
    pub min_snr_db: Option<i8>,
}

/// Whether the device also forwards MeshCore v1 traffic, and under what
/// regional rule.
///
/// Kept apart from [`UlcpRepeaterSettingsRecord`] because it rides on a
/// capability of its own (`CAP_MESHCORE_FORWARDER`) and runs independently
/// of `PROP_MAC_REPEATER_MODE`. Read and written as a set, `enabled`
/// last.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpMeshCoreSettingsRecord {
    /// `PROP_MESHCORE_FORWARDING_ENABLED`. The device refuses to set it
    /// while its identity key starts with a prefix MeshCore reserves—see
    /// [`ulcp_meshcore_identity_allowed`].
    pub enabled: bool,
    /// `PROP_MESHCORE_REGION_POLICY`: 0 open, 1 scoped only, 2 ignore.
    pub region_policy: u8,
    /// `PROP_MESHCORE_REGIONS`: MeshCore region names, case-sensitive and
    /// without the `#` the device supplies.
    pub regions: Vec<String>,
}

/// A MeshCore region name as typed, in the form `PROP_MESHCORE_REGIONS`
/// stores it: without a leading `#`, and `None` for a name the device
/// would refuse.
///
/// Case is kept, since MeshCore derives region keys case-sensitively.
pub fn ulcp_meshcore_region_name(input: String) -> Option<String> {
    let name = input.trim();
    let name = name.strip_prefix('#').unwrap_or(name);
    valid_meshcore_region_name(name).then(|| name.to_owned())
}

/// Whether `name` is a `PROP_MESHCORE_REGIONS` item a device accepts: 1 to
/// 30 octets, not beginning with the `#` the device supplies or the `$` of
/// a private region.
fn valid_meshcore_region_name(name: &str) -> bool {
    (1..=items::MESHCORE_REGION_NAME_MAX_LEN).contains(&name.len()) && !name.starts_with(['#', '$'])
}

/// Whether a device identity key may forward MeshCore traffic.
///
/// MeshCore reserves the 0x00 and 0xFF first-octet prefixes, and a device
/// whose `PROP_DEV_KEY` starts with either refuses to enable forwarding.
/// Anything that is not a 32-octet key is not a reason to say no here.
pub fn ulcp_meshcore_identity_allowed(dev_key: Vec<u8>) -> bool {
    match dev_key.as_slice() {
        [first, ..] if dev_key.len() == items::PUBLIC_KEY_LEN => meshcore_identity_allowed(*first),
        _ => true,
    }
}

/// The device's positioning policy: whether the receiver runs, and what
/// is done with what it finds.
///
/// Read and written as a whole, like [`UlcpRepeaterSettingsRecord`] and
/// for the same reason—a receiver switched on under half a policy
/// starts advertising a position nobody just agreed to. `enabled` is
/// written last so the rest is already in force when it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpGnssSettingsRecord {
    /// `PROP_GNSS_ENABLED`: whether the receiver is powered. Off is the
    /// lowest power state the board can reach, and on most of them the
    /// receiver is the largest continuous load there is.
    pub enabled: bool,
    /// `PROP_GNSS_IDENT_UPDATE`: whether fixes refresh the location the
    /// node advertises in its identity.
    pub ident_update: bool,
    /// `PROP_GNSS_IDENT_PRECISION`: how many location bytes that
    /// advertised position is clamped to, 1 (coarsest) through 7. This is
    /// a disclosure control—see [`ulcp_location_cell_meters`].
    pub ident_precision: u8,
    /// `PROP_GNSS_TIME_TRUST`: whether receiver-derived time may set the
    /// wall clock. Cleared, a hand-set clock is safe from a jammed or
    /// spoofed sky; position reporting is unaffected.
    pub time_trust: bool,
}

/// What the device announces without being asked.
///
/// Read and written as a whole, like [`UlcpGnssSettingsRecord`], because
/// the two schedules are how much of the mesh's airtime this device
/// claims and an operator sets that as one decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpAdvertSettingsRecord {
    /// `PROP_ADVERT_INTERVAL`: seconds between signed identity
    /// advertisements, 0 for none. An advertisement reaches only the
    /// device's own neighbours.
    pub advert_interval_seconds: u32,
    /// `PROP_BEACON_INTERVAL`: seconds between empty beacons, 0 for none.
    /// A beacon floods, collecting the path back to the device as it
    /// goes, and costs a fraction of an advertisement.
    pub beacon_interval_seconds: u32,
    /// `PROP_STARTUP_BEACON`: whether one beacon goes out at bring-up.
    pub startup_beacon: bool,
}

/// Where the device says it is: the claim it advertises, not a
/// measurement.
///
/// A position names a cell rather than a point, so the encoded cell is
/// carried verbatim alongside what it decodes to—the bytes are what a
/// region proposal needs, because the cell's bounds *are* the
/// uncertainty, and the degrees are what a readout shows.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct UlcpIdentPositionRecord {
    /// `PROP_IDENT_LOCATION` verbatim. Empty is a device advertising no
    /// position, which is a value rather than an absence.
    pub location: Vec<u8>,
    /// The center of the advertised cell, absent when there is none.
    pub latitude_deg: Option<f64>,
    /// See `latitude_deg`.
    pub longitude_deg: Option<f64>,
    /// How wide the advertised cell is at the equator, in meters.
    pub cell_meters: Option<f64>,
    /// `PROP_IDENT_ALTITUDE` in whole meters, absent at no stated height.
    pub altitude_m: Option<i32>,
}

/// `PROP_GNSS_FIX`: what kind of position solution the receiver has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpFixKind {
    /// No solution—the receiver is off, or on and still searching.
    #[default]
    None,
    /// Position without altitude.
    TwoD,
    /// Position and altitude.
    ThreeD,
    /// A solution of a quality this phone has no name for, reported by
    /// firmware newer than it. Still a fix: only zero means none.
    Unknown,
}

impl UlcpFixKind {
    fn from_wire(fix: FixKind) -> Self {
        match fix {
            FixKind::None => Self::None,
            FixKind::TwoD => Self::TwoD,
            FixKind::ThreeD => Self::ThreeD,
            FixKind::Other(_) => Self::Unknown,
        }
    }
}

/// What the receiver currently reports, folded from the five positioning
/// telemetry properties.
///
/// Unlike a battery reading this is carried on *every* snapshot rather
/// than reported once: it is state the UI mirrors—a map pin does not
/// disappear because an unrelated property arrived—and the receiver
/// announces position and fix changes on its own schedule.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct UlcpGnssRecord {
    pub fix: UlcpFixKind,
    /// `PROP_GNSS_LOCATION` as it travels: the interleaved
    /// variable-precision grid code, empty without a fix. Carried
    /// verbatim so a caller can compare or forward the cell itself
    /// rather than re-encoding degrees.
    pub location: Vec<u8>,
    /// Center of the encoded cell, in degrees. `None` without a fix.
    ///
    /// A location names a cell rather than a point; `location_cell_meters`
    /// says how large that cell is, and rendering a pin without it claims
    /// a precision the device did not report. Widened from the f32 the
    /// decoder works in, because that is the shape every consumer of a
    /// coordinate wants.
    pub latitude_deg: Option<f64>,
    pub longitude_deg: Option<f64>,
    /// Approximate width of the encoded cell at the equator, in meters.
    pub location_cell_meters: Option<f64>,
    /// `PROP_GNSS_ALTITUDE` in meters above the WGS-84 ellipsoid.
    pub altitude_m: Option<i32>,
    /// `PROP_GNSS_PRECISION`: estimated horizontal accuracy in
    /// decimeters. An estimate scaled from dilution of precision, not a
    /// measured error bound.
    pub accuracy_dm: Option<u16>,
    /// Satellites contributing to the solution. Reads 0 while the
    /// receiver is off.
    pub satellites_used: u8,
    /// Satellites in view, when the receiver reports them.
    pub satellites_in_view: Option<u8>,
}

/// `PROP_TIME`: what the device's wall clock read when it last reported.
///
/// Take-once, like a battery reading and for the same reason: a clock
/// value means nothing without the instant it was received, so a consumer
/// stamps what arrives. Republishing it on unrelated updates would
/// restamp a stale reading as a fresh one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpTimeRecord {
    /// Seconds since the Unix epoch, or `None` when the device does not
    /// know what time it is. A device that has never had a fix, a manual
    /// set, or a retained RTC is in that state, and says so rather than
    /// reporting zero.
    pub epoch_seconds: Option<u32>,
}

/// Read-only, capability-gated device state gathered after host ownership
/// has been resolved. Counts describe digest forms and contain no key material.
// Not `Eq`: the advertised position carries decoded degrees, and a
// coordinate is a measurement rather than an identity. Nothing compares
// snapshots for anything but equality.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct UlcpSyncRecord {
    pub capability_count: u32,
    pub has_host_filtering: bool,
    pub supports_offline_queue: bool,
    pub supports_delegated_ack: bool,
    pub supports_device_name: bool,
    /// `PROP_DEV_NAME`, when the device has one and reported it. Empty is
    /// a device with no name rather than a device named "".
    pub device_name: Option<String>,
    pub supports_lora: bool,
    pub supports_duty_cycle_limit: bool,
    /// The device measures its own power state (`CAP_BATTERY`). A device
    /// without it never reports a battery, so callers have nothing to show.
    pub supports_battery: bool,
    /// `PROP_BATTERY`, when the device measures one and has reported it.
    ///
    /// A reading rather than a setting, and absent for a reason that is
    /// never a fault: on the local link a device announces this on its own
    /// schedule, so a session that has only just attached has not heard one
    /// yet. Deliberately not counted among `unreadable_properties`—there
    /// is no setting here to be written over.
    pub battery: Option<UlcpBatteryRecord>,
    /// The device can forward for the mesh on its own (`CAP_REPEATER`).
    pub supports_repeater: bool,
    /// The device can also forward MeshCore v1 traffic
    /// (`CAP_MESHCORE_FORWARDER`).
    pub supports_meshcore_forwarder: bool,
    /// The device serves and configures its own advertised node identity
    /// (`CAP_IDENT`).
    pub supports_ident: bool,
    /// The device has an identity domain of its own (`CAP_DEV_IDENTITY`),
    /// including the `PROP_DEV_PEERS` list.
    pub supports_device_identity: bool,
    /// The device keeps a wall clock (`CAP_TIME`). It says nothing about
    /// where the time comes from, or whether the device currently knows
    /// it—an unset clock is a device with `CAP_TIME` and no epoch.
    pub supports_time: bool,
    /// A GNSS receiver is fitted (`CAP_GNSS`), so the positioning
    /// properties exist and the device can locate itself.
    pub supports_gnss: bool,
    /// The device announces itself on a schedule of its own
    /// (`CAP_ADVERT`).
    pub supports_advert: bool,
    /// The device answers Node Management Requests from the administrators
    /// it lists (`CAP_ADMIN`). A device without it can only ever be
    /// configured by whoever is holding it.
    pub supports_admin: bool,
    /// The device can make itself conspicuous on request (`CAP_ALERT`).
    pub supports_alert: bool,
    /// The device can restart its hardware on request (`CAP_REBOOT`).
    pub supports_reboot: bool,
    /// `PROP_ALERT`: what the device is doing to make itself findable, when
    /// it has said. Live state like `battery`, and absent on the same terms.
    pub alert: Option<UlcpAlertState>,
    pub phy_enabled: bool,
    pub frequency_khz: u32,
    pub transmit_power_dbm: i8,
    pub bandwidth_hz: Option<u32>,
    pub spreading_factor: Option<u8>,
    pub coding_rate_denom: Option<u8>,
    /// `PROP_PHY_T_FRAME`: the longest frame's airtime at the current
    /// settings, in ms, when the device reports it. Hand it to
    /// `MobileMeshSession::set_frame_time_ms`.
    pub frame_time_ms: Option<u32>,
    pub duty_cycle_now: Option<u16>,
    pub duty_cycle_limit: Option<u16>,
    pub saved: Option<SavedSnapshotRecord>,
    pub queued_frames: Option<u16>,
    pub dropped_frames: Option<u32>,
    pub filter_count: Option<u32>,
    pub host_group_count: Option<u32>,
    pub host_peer_count: Option<u32>,
    pub auto_ack: Option<bool>,
    /// Present when `supports_repeater` and the device reported the whole
    /// policy.
    pub repeater: Option<UlcpRepeaterSettingsRecord>,
    /// Present when `supports_meshcore_forwarder` and the device reported
    /// both settings.
    pub meshcore: Option<UlcpMeshCoreSettingsRecord>,
    /// `PROP_DEV_PEERS`: the peer public keys stored on the device
    /// identity, read back losslessly. Present when
    /// `supports_device_identity` and the device reported the list.
    pub dev_peer_keys: Option<Vec<Vec<u8>>>,
    /// `PROP_DEV_ADMINS`: the node public keys allowed to manage this device
    /// over the mesh, read back losslessly. Present when `supports_admin`
    /// and the device reported the list; an empty list is a device that
    /// nobody may manage remotely.
    pub dev_admin_keys: Option<Vec<Vec<u8>>>,
    /// `PROP_DEV_GROUP_KEYS`: the short group IDs of the groups the device
    /// identity has joined. Key material is never read back, so a caller
    /// names these by deriving short group IDs from the keys it holds; one
    /// that matches nothing locally is a group the device knows and this
    /// phone does not.
    pub dev_short_group_ids: Option<Vec<Vec<u8>>>,
    /// `PROP_IDENT_ROLE`. `None` covers "the device derives its role from
    /// what it is actually doing", "no `CAP_IDENT`", and "the device would
    /// not report it"—`supports_ident` and `unreadable_properties`
    /// distinguish them.
    pub ident_role: Option<u8>,
    /// `PROP_IDENT_MOBILE`. Present when `supports_ident` and the device
    /// reported it.
    pub ident_mobile: Option<bool>,
    /// Where the device says it is. Present when `supports_ident` and the
    /// device reported its position; a device that advertises none reports
    /// an empty cell rather than nothing.
    pub ident_position: Option<UlcpIdentPositionRecord>,
    /// `PROP_DEV_DISCOVERABLE`: whether the device identity answers
    /// Identity Requests. Present when `supports_device_identity` and the
    /// device reported it.
    pub dev_discoverable: Option<bool>,
    /// `PROP_TZ_RULE`, a POSIX TZ rule. Present when `supports_time` and
    /// the device reported it.
    ///
    /// The zone is configuration and the epoch is not: where a device is
    /// meant to be is known even when what time it is is not, which is
    /// why this is here and the clock reading is on the session snapshot.
    pub tz_rule: Option<String>,
    /// `PROP_TIME_24H`: whether a clock the device shows writes hours
    /// 0–23. Present when `supports_time` and the device reported it.
    pub time_24h: Option<bool>,
    /// The positioning policy. Present when `supports_gnss` and the
    /// device reported the whole of it.
    pub gnss: Option<UlcpGnssSettingsRecord>,
    /// The advertisement policy. Present when `supports_advert` and the
    /// device reported the whole of it.
    pub advert: Option<UlcpAdvertSettingsRecord>,
    /// Capability-gated properties the device advertised but would not
    /// report, in ascending order.
    ///
    /// A device that refuses a property—old firmware behind a newer
    /// capability, a property it never implemented—is a device with an
    /// unknown setting, not one this phone cannot administer. Their values
    /// are absent above, they are left out of configuration writes, and
    /// nothing about them can be verified after a save.
    pub unreadable_properties: Vec<u32>,
    /// `PROP_PROTOCOL_VERSION`'s major and minor, as the session checked
    /// them.
    #[uniffi(default)]
    pub protocol_version: Option<UlcpProtocolVersionRecord>,
    /// Every capability the device listed (`PROP_CAPS`), as codes, in the
    /// order it listed them.
    #[uniffi(default)]
    pub capabilities: Vec<u32>,
    /// `PROP_DEV_VERSION`: the firmware it runs, as the device says it.
    /// `None` when it would not say, and in a lazy session, which does
    /// not ask.
    #[uniffi(default)]
    pub device_version: Option<String>,
    /// `PROP_DEV_MODEL`: its hardware, when it names it. Absent on the
    /// same terms.
    #[uniffi(default)]
    pub device_model: Option<String>,
}

/// A ULCP protocol version: the major says whether a session can speak to
/// the device at all, the minor which compatible revision it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpProtocolVersionRecord {
    pub major: u8,
    pub minor: u8,
}

/// `PROP_SAVED`: what the radio reports about its stored snapshot.
///
/// `Fallback`, `Unreadable` and `Partial` are the values worth surfacing:
/// the radio is running on configuration older than the one last saved,
/// on none at all, or on part of it, and looks healthy otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum SavedSnapshotRecord {
    /// Nothing is saved.
    None,
    /// The newest saved generation is in effect.
    Current,
    /// A newer generation was rejected at boot; an older one is in
    /// effect. Saving again clears it.
    Fallback,
    /// A snapshot exists but could not be read; the radio booted with
    /// factory defaults.
    Unreadable,
    /// The newest saved generation is in effect, less values the radio's
    /// firmware cannot hold, which kept their defaults. Saving again
    /// clears it.
    Partial,
}

/// Long-lived host-session phase. Swift maps this value to UI link state but
/// does not implement ULCP transitions itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpSessionPhase {
    Idle,
    Synchronizing,
    AwaitingHost,
    Claiming,
    Configuring,
    Attached,
    /// Clearing this phone's host key before an intentional disconnect.
    /// Nothing else runs; the session ends with the link.
    Releasing,
}

/// Complete desired live radio configuration. Capability-gated fields must be
/// omitted when the device does not advertise their associated capability.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpRadioSettingsRecord {
    pub device_name: Option<String>,
    pub phy_enabled: bool,
    pub frequency_khz: u32,
    pub transmit_power_dbm: i8,
    pub bandwidth_hz: Option<u32>,
    pub spreading_factor: Option<u8>,
    pub coding_rate_denom: Option<u8>,
    pub duty_cycle_limit: Option<u16>,
}

/// Complete desired configuration of a device's *own* domain: what it is
/// and what it does when no phone is attached.
///
/// This is the commissioning counterpart to [`UlcpRadioSettingsRecord`],
/// which describes only the radio. Every capability-gated field must be
/// present exactly when the device advertises the matching capability, so
/// the record always states a whole desired configuration rather than a
/// patch—a property that a future template feature can lean on.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpDeviceConfigRecord {
    /// The live radio profile, applied with the same disable-first,
    /// enable-last ordering [`MobileUlcpSession::configure`] uses.
    pub radio: UlcpRadioSettingsRecord,
    /// `PROP_IDENT_ROLE`, or `None` to let the device derive its
    /// advertised role from what it is actually doing. Requires
    /// `CAP_IDENT`.
    pub ident_role: Option<u8>,
    /// `PROP_IDENT_MOBILE`. Present exactly when the device advertises
    /// `CAP_IDENT`.
    pub ident_mobile: Option<bool>,
    /// `PROP_DEV_DISCOVERABLE`: whether the device identity answers
    /// Identity Requests. Present exactly when the device advertises
    /// `CAP_DEV_IDENTITY`.
    pub dev_discoverable: Option<bool>,
    /// The flood-forwarding policy. Present exactly when the device
    /// advertises `CAP_REPEATER`.
    pub repeater: Option<UlcpRepeaterSettingsRecord>,
    /// MeshCore forwarding. Present exactly when the device advertises
    /// `CAP_MESHCORE_FORWARDER`.
    pub meshcore: Option<UlcpMeshCoreSettingsRecord>,
    /// `PROP_TZ_RULE`, a POSIX TZ rule. Present exactly when the device
    /// advertises `CAP_TIME`.
    ///
    /// The clock itself is not here: it is live state rather than
    /// configuration, is never saved, and is set with
    /// [`MobileUlcpSession::set_time`].
    pub tz_rule: Option<String>,
    /// `PROP_TIME_24H`. Present exactly when the device advertises
    /// `CAP_TIME`.
    pub time_24h: Option<bool>,
    /// The positioning policy. Present exactly when the device advertises
    /// `CAP_GNSS`.
    pub gnss: Option<UlcpGnssSettingsRecord>,
    /// The advertisement policy. Present exactly when the device
    /// advertises `CAP_ADVERT`.
    pub advert: Option<UlcpAdvertSettingsRecord>,
}

/// Present one folded [`GnssSnapshot`] as the record Swift sees.
fn gnss_record(snapshot: &GnssSnapshot) -> UlcpGnssRecord {
    let bytes = snapshot.location();
    let placed = (!bytes.is_empty()).then(|| NodeLocation::from_bytes(bytes).center());
    UlcpGnssRecord {
        fix: UlcpFixKind::from_wire(snapshot.fix),
        location: bytes.to_vec(),
        latitude_deg: placed.map(|(latitude, _)| latitude.into()),
        longitude_deg: placed.map(|(_, longitude)| longitude.into()),
        location_cell_meters: (!bytes.is_empty())
            .then(|| ulcp_location_cell_meters(bytes.len() as u8))
            .flatten(),
        altitude_m: snapshot.altitude_m,
        accuracy_dm: snapshot.accuracy_dm,
        satellites_used: snapshot.sats_used,
        satellites_in_view: snapshot.sats_in_view,
    }
}

/// Approximate width, at the equator, of the cell one location precision
/// names—2,500 km at one byte down to 15 cm at seven. `None` outside
/// 1–7.
///
/// This is what makes a precision mean something to a person: the setting
/// is a disclosure control, and how much it discloses is an area, not a
/// byte count. Fractional because the finest two cells are smaller than a
/// meter, which a whole number could only report as zero.
#[uniffi::export]
pub fn ulcp_location_cell_meters(precision_bytes: u8) -> Option<f64> {
    // 360° of longitude divided into 16^N cells, at 111,320 m per degree.
    (1..=MAX_PRECISION)
        .contains(&precision_bytes)
        .then(|| 360.0 * 111_320.0 / 16f64.powi(precision_bytes.into()))
}

/// A location cell's edges, in degrees.
#[derive(Clone, Copy, Debug, PartialEq, uniffi::Record)]
pub struct MobileCellBoundsRecord {
    pub south: f64,
    pub west: f64,
    pub north: f64,
    pub east: f64,
}

/// How many degrees of latitude and longitude one cell spans at
/// `precision_bytes`: each is cut into 16ⁿ equal parts, the encoding's own
/// definition. Computed in f64, which names every edge down to the finest
/// cell (the f32 decoder cannot near 180°).
fn cell_spans(precision_bytes: usize) -> (f64, f64) {
    let cells = 16f64.powi(precision_bytes as i32);
    (180.0 / cells, 360.0 / cells)
}

/// The cell a position falls in at `precision_bytes` (1–7); `None`
/// outside 1–7 or for an invalid position. A position on the north pole
/// or on +180° falls in the last cell, as the encoding clamps it.
#[uniffi::export]
pub fn location_cell_bounds(
    latitude: f64,
    longitude: f64,
    precision_bytes: u8,
) -> Option<MobileCellBoundsRecord> {
    if !(1..=MAX_PRECISION).contains(&precision_bytes)
        || !latitude.is_finite()
        || !longitude.is_finite()
        || latitude.abs() > 90.0
        || longitude.abs() > 180.0
    {
        return None;
    }
    let (latitude_span, longitude_span) = cell_spans(precision_bytes.into());
    let last = 16f64.powi(precision_bytes.into()) - 1.0;
    let south = ((latitude + 90.0) / latitude_span).floor().min(last) * latitude_span - 90.0;
    let west = ((longitude + 180.0) / longitude_span).floor().min(last) * longitude_span - 180.0;
    Some(MobileCellBoundsRecord {
        south,
        west,
        north: south + latitude_span,
        east: west + longitude_span,
    })
}

/// Whether a point falls inside an encoded location cell, edges included
/// (closed bounds); false for an empty or malformed cell, or an invalid
/// point.
#[uniffi::export]
pub fn location_cell_contains(cell: Vec<u8>, latitude: f64, longitude: f64) -> bool {
    if cell.is_empty() || cell.len() > usize::from(MAX_PRECISION) {
        return false;
    }
    if !latitude.is_finite() || !longitude.is_finite() {
        return false;
    }
    let (mut latitude_index, mut longitude_index) = (0u32, 0u32);
    for byte in &cell {
        latitude_index = (latitude_index << 4) | u32::from(byte >> 4);
        longitude_index = (longitude_index << 4) | u32::from(byte & 0xF);
    }
    let (latitude_span, longitude_span) = cell_spans(cell.len());
    let south = f64::from(latitude_index) * latitude_span - 90.0;
    let west = f64::from(longitude_index) * longitude_span - 180.0;
    (south..=south + latitude_span).contains(&latitude)
        && (west..=west + longitude_span).contains(&longitude)
}

#[cfg(test)]
mod cell_tests {
    use super::*;

    /// iOS's box under the place picker's crosshair
    /// (`PlacePicker.swift`), which these functions replace.
    fn swift_corners(latitude: f64, longitude: f64, precision: u8) -> (f64, f64, f64, f64) {
        let cells = 16f64.powf(f64::from(precision));
        let (latitude_span, longitude_span) = (180.0 / cells, 360.0 / cells);
        let south = ((latitude + 90.0) / latitude_span).floor() * latitude_span - 90.0;
        let west = ((longitude + 180.0) / longitude_span).floor() * longitude_span - 180.0;
        (south, west, south + latitude_span, west + longitude_span)
    }

    /// iOS's test for a fix inside an advertised cell
    /// (`RegionSuggestionSheet.swift`'s `AdvertisedCell`).
    fn swift_contains(latitude: f64, longitude: f64, cell: &[u8], center: (f64, f64)) -> bool {
        if cell.is_empty() {
            return false;
        }
        let cells = 16f64.powf(cell.len() as f64);
        (latitude - center.0).abs() <= 90.0 / cells && (longitude - center.1).abs() <= 180.0 / cells
    }

    fn bounds(latitude: f64, longitude: f64, precision: u8) -> (f64, f64, f64, f64) {
        let cell = location_cell_bounds(latitude, longitude, precision).expect("a cell");
        (cell.south, cell.west, cell.north, cell.east)
    }

    /// The encoder's own cell for a position given in whole 1e-7 degrees.
    fn encoded(latitude_e7: i32, longitude_e7: i32, precision: u8) -> Vec<u8> {
        NodeLocation::from_e7(latitude_e7, longitude_e7, precision)
            .as_bytes()
            .to_vec()
    }

    const PLACES: [(f64, f64); 6] = [
        (44.0521, -123.0868),
        (-33.8688, 151.2093),
        (0.0, 0.0),
        (64.1466, -21.9426),
        (-89.9999, 179.9999),
        (37.5119, -122.2495),
    ];

    #[test]
    fn boxes_match_ios_at_every_precision() {
        for (latitude, longitude) in PLACES {
            for precision in 1..=7 {
                assert_eq!(
                    bounds(latitude, longitude, precision),
                    swift_corners(latitude, longitude, precision),
                    "({latitude}, {longitude}) at {precision}"
                );
            }
        }
    }

    #[test]
    fn a_box_is_the_cell_the_encoder_names() {
        // Positions given as whole 1e-7 degrees, as a receiver reports
        // them, so the encoder's exact integer cell is the reference. At 6
        // and 7 bytes an f32 near 123°W cannot hold these edges.
        for (latitude_e7, longitude_e7) in [
            (440_521_337, -1_230_868_123),
            (-338_688_001, 1_512_093_999),
            (641_466_250, -219_426_250),
        ] {
            let (latitude, longitude) =
                (f64::from(latitude_e7) / 1e7, f64::from(longitude_e7) / 1e7);
            for precision in 1..=7 {
                let cell = encoded(latitude_e7, longitude_e7, precision);
                let (south, west, north, east) = bounds(latitude, longitude, precision);
                assert!(location_cell_contains(cell.clone(), latitude, longitude));
                let center = ((south + north) / 2.0, (west + east) / 2.0);
                assert!(
                    location_cell_contains(cell, center.0, center.1),
                    "({latitude}, {longitude}) at {precision}: the box's center is in the encoded cell"
                );
            }
        }
    }

    #[test]
    fn contains_matches_ios_and_includes_the_edges() {
        for (latitude, longitude) in PLACES {
            for precision in 1..=7 {
                let cell = encoded(
                    (latitude * 1e7).round() as i32,
                    (longitude * 1e7).round() as i32,
                    precision,
                );
                let (south, west, north, east) = bounds(latitude, longitude, precision);
                let center = ((south + north) / 2.0, (west + east) / 2.0);
                for (probe_latitude, probe_longitude) in [
                    center,
                    (south, west),
                    (north, east),
                    (north, west),
                    (south - (north - south) / 4.0, center.1),
                    (center.0, east + (east - west) / 4.0),
                ] {
                    assert_eq!(
                        location_cell_contains(cell.clone(), probe_latitude, probe_longitude),
                        swift_contains(probe_latitude, probe_longitude, &cell, center),
                        "({probe_latitude}, {probe_longitude}) against {cell:02x?}"
                    );
                }
                assert!(
                    location_cell_contains(cell.clone(), south, west),
                    "edges are inside"
                );
                assert!(
                    location_cell_contains(cell, north, east),
                    "edges are inside"
                );
            }
        }
    }

    #[test]
    fn a_shared_edge_is_in_both_cells() {
        // At one byte, latitude 0 is the edge between cells 7 and 8.
        let below = encoded(-1, 10_000_000, 1);
        let above = encoded(1, 10_000_000, 1);
        assert_ne!(below, above);
        assert!(location_cell_contains(below, 0.0, 1.0));
        assert!(location_cell_contains(above, 0.0, 1.0));
        assert_eq!(bounds(0.0, 1.0, 1).0, 0.0, "the box is the cell above");
    }

    #[test]
    fn the_poles_and_the_antimeridian_clamp_into_the_last_cell() {
        let (south, west, north, east) = bounds(90.0, 180.0, 2);
        assert_eq!((north, east), (90.0, 180.0));
        assert_eq!((south, west), (90.0 - 180.0 / 256.0, 180.0 - 360.0 / 256.0));
        assert_eq!(
            bounds(-90.0, -180.0, 2),
            (-90.0, -180.0, -90.0 + 180.0 / 256.0, -180.0 + 360.0 / 256.0)
        );
        assert!(location_cell_contains(
            encoded(900_000_000, 1_800_000_000, 2),
            90.0,
            180.0
        ));
        assert!(location_cell_contains(
            encoded(-900_000_000, -1_800_000_000, 2),
            -90.0,
            -180.0
        ));
        // The cells either side of ±180 are opposite ends of the grid.
        assert!(!location_cell_contains(
            encoded(0, 1_799_999_999, 3),
            0.0,
            -180.0
        ));
        assert!(!location_cell_contains(
            encoded(0, -1_799_999_999, 3),
            0.0,
            180.0
        ));
    }

    #[test]
    fn invalid_input_has_no_cell() {
        assert_eq!(location_cell_bounds(44.0, -123.0, 0), None);
        assert_eq!(location_cell_bounds(44.0, -123.0, 8), None);
        assert_eq!(location_cell_bounds(90.5, -123.0, 4), None);
        assert_eq!(location_cell_bounds(44.0, -180.5, 4), None);
        assert_eq!(location_cell_bounds(f64::NAN, -123.0, 4), None);
        assert_eq!(location_cell_bounds(44.0, f64::INFINITY, 4), None);

        assert!(
            !location_cell_contains(Vec::new(), 0.0, 0.0),
            "an empty cell holds nothing"
        );
        assert!(
            !location_cell_contains(vec![0x88; 8], 0.0, 0.0),
            "longer than any cell"
        );
        assert!(!location_cell_contains(vec![0x88], f64::NAN, 0.0));
    }
}

/// `PROP_ALERT`: what the radio is doing to make itself findable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpAlertState {
    /// Nothing; the nominal state.
    None,
    /// The radio is making itself as conspicuous as its hardware allows
    ///—beeping, flashing, or both, depending on the board.
    Locate,
}

impl UlcpAlertState {
    fn from_wire(state: AlertState) -> Self {
        match state {
            AlertState::None => Self::None,
            AlertState::Locate => Self::Locate,
        }
    }

    fn to_wire(self) -> AlertState {
        match self {
            Self::None => AlertState::None,
            Self::Locate => AlertState::Locate,
        }
    }
}

/// Authoritative comparison of `PROP_HOST_KEY` with the selected phone identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpHostOwnership {
    Unknown,
    LocalIdentityUnavailable,
    Unsupported,
    Unclaimed,
    Ours,
    OtherHost,
}

/// Typed state published after each bounded ULCP-session transition.
///
/// Not `Eq`: a position is degrees, and floating point has no total
/// equality to offer.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct UlcpSessionSnapshotRecord {
    pub generation: u64,
    pub phase: UlcpSessionPhase,
    pub host_ownership: UlcpHostOwnership,
    pub device_key: Option<Vec<u8>>,
    pub device_name: Option<String>,
    pub battery: Option<UlcpBatteryRecord>,
    /// `PROP_ALERT`, or `None` on a radio without `CAP_ALERT`.
    ///
    /// Unlike `battery`, this is carried on *every* snapshot rather than
    /// reported once: it is state the UI mirrors, and the radio ends an
    /// alert on its own—a button press or its deadline—so the button
    /// must follow the radio rather than what the phone last asked for.
    pub alert: Option<UlcpAlertState>,
    /// A clock reading that arrived with this update, on a `CAP_TIME`
    /// device. Reported once—see [`UlcpTimeRecord`].
    pub time: Option<UlcpTimeRecord>,
    /// What the receiver reports, on a `CAP_GNSS` device, or `None` until
    /// the first positioning property is read. Mirrored like `alert`
    /// rather than taken like `battery`.
    pub gnss: Option<UlcpGnssRecord>,
    pub provisioning: Option<UlcpSyncRecord>,
}

/// What the platform adapter should do after a completed raw PHY request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpRawTransmitDisposition {
    Sent,
    Retry,
    Rejected,
}

/// Typed completion of one host-requested raw PHY transmission.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpRawTransmitResultRecord {
    pub transaction_id: u8,
    pub status_code: u32,
    pub status_name: String,
    pub disposition: UlcpRawTransmitDisposition,
}

/// A correlated CRP operation completed with a non-OK `PROP_LAST_STATUS`.
/// This is an operation failure, never evidence that the transport framing is
/// corrupt or that the BLE connection should be closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpOperationFailureKind {
    AlreadyApplied,
    ItemMissing,
    Capacity,
    /// The live mutation succeeded; its chained persistence step failed.
    SaveFailed,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpOperationErrorRecord {
    pub kind: UlcpOperationFailureKind,
    /// Diagnostic labels, never inputs to host-side control flow.
    pub operation: String,
    pub status_code: u32,
    pub status_name: String,
}

/// A correlated answer this session could not use.
///
/// The frame parsed and answered a transaction still outstanding, so the
/// device acted on the request; what failed is the request's prediction of
/// the answer's form—another property, another command, or an echoed item
/// that is not the one written. That is the two ends disagreeing about a
/// property's shape (a table whose items changed width between firmware
/// versions, say), not a broken transport: reconnecting cannot fix it, and
/// the request has already been carried out. The operation fails, the
/// session stays attached, and because the cache cannot be patched from a
/// value this session does not understand, the property the operation
/// touched is read back so the snapshot reflects the device rather than the
/// prediction.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpMismatchedResponseRecord {
    /// The operation the answer belonged to, named the way
    /// [`UlcpOperationErrorRecord::operation`] names it.
    pub operation: String,
    /// The property the answer carried.
    pub property_id: u32,
    /// The command the answer carried.
    pub command: u8,
}

/// Which notification carried an unsolicited value.
///
/// A single-value property only ever announces itself with
/// `CMD_PROP_IS`. A multi-value one can also announce one item at a
/// time: a Wi-Fi scan streams every access point it hears as
/// `CMD_PROP_INSERTED`, and an access point reports a client leaving as
/// `CMD_PROP_REMOVED`. The three mean different things to a cache, so
/// the carrier travels with the value rather than being guessed at from
/// the property number.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpPropertyPushKind {
    /// `CMD_PROP_IS`: the whole value, replacing whatever was held.
    Is,
    /// `CMD_PROP_INSERTED`: one item, added to the value or replacing
    /// the item with the same key.
    Inserted,
    /// `CMD_PROP_REMOVED`: one item, or its selector, dropped from the
    /// value.
    Removed,
}

/// One property value the device announced on its own, with the
/// unsolicited transaction, as opposed to the answer to anything this
/// session asked.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpPropertyPushRecord {
    pub property_id: u32,
    /// The whole value for [`UlcpPropertyPushKind::Is`], and one item
    /// for the other two.
    pub value: Vec<u8>,
    pub kind: UlcpPropertyPushKind,
}

/// The completion of one local management operation started with
/// [`MobileUlcpSession::begin_property_fetch`],
/// [`begin_property_writes`](MobileUlcpSession::begin_property_writes), or
/// [`begin_save`](MobileUlcpSession::begin_save).
///
/// Answers wear the same record the mesh management path reports, and mean
/// the same things: a value is what the device holds, a status in its
/// place is a refusal of that one property. What differs is the carrier—
/// here the completion rides the session update instead of a mesh event.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpLocalManagementEventRecord {
    pub answers: Vec<MobileMeshManagementAnswerRecord>,
    /// The outcome of the one command the operation ran—`CMD_SAVE` on a
    /// save, `CMD_ANNOUNCE` on an announcement. `None` on fetches, on
    /// writes, and on a save the device has no `CAP_SAVE` to answer.
    pub status_code: Option<u32>,
    /// `status_code` when it refuses the request, as for an answer.
    pub refusal: Option<u32>,
}

/// A management status that refuses the request. An operator asks for a
/// state, not a change, so `ALREADY` and `ITEM_NOT_FOUND`, which say the
/// device already holds or lacks what was asked for, are not refusals.
///
/// Exported for code that stands in for a device, such as a staging fake;
/// the records the core produces carry it already.
#[uniffi::export(name = "ulcp_management_refusal")]
pub fn refusal(status: Option<u32>) -> Option<u32> {
    status.filter(|&status| {
        status != umsh_ulcp::Status::OK.0
            && status != umsh_ulcp::Status::ALREADY.0
            && status != umsh_ulcp::Status::ITEM_NOT_FOUND.0
    })
}

/// Work produced by the Rust ULCP session. Frames are complete ULCP
/// frames; the platform adapter remains responsible for GATT segmentation and
/// write backpressure.
#[derive(Clone, Debug, PartialEq, uniffi::Record)]
pub struct UlcpSessionUpdateRecord {
    pub outbound_frames: Vec<Vec<u8>>,
    pub received_frames: Vec<UlcpReceivedFrameRecord>,
    pub snapshot: UlcpSessionSnapshotRecord,
    pub waiting_for_responses: bool,
    /// Outstanding non-raw transactions, for transport recovery deadlines.
    /// Unsolicited updates preserve these IDs; raw PHY completion has its own
    /// longer deadline and must not disable control-plane recovery.
    pub pending_control_transactions: Vec<u8>,
    /// A control response consumed by this update. An allocator may reuse its
    /// ID immediately; the new request must receive a fresh deadline.
    pub completed_control_transaction: Option<u8>,
    /// True while one host-requested raw PHY transmission is awaiting the
    /// radio's `PROP_LAST_STATUS` completion.
    pub raw_transmit_pending: bool,
    /// Transaction allocated by `transmit_raw` in this update, if any.
    pub raw_transmit_started_transaction_id: Option<u8>,
    /// Completion for the raw PHY transmission consumed by this update.
    /// Rejections are ordinary radio-level send failures, not malformed
    /// ULCP frames.
    pub raw_transmit_result: Option<UlcpRawTransmitResultRecord>,
    /// Non-transmit operation error consumed by this update. The ULCP
    /// session has already recovered to a stable stage and remains usable.
    pub operation_error: Option<UlcpOperationErrorRecord>,
    /// A correlated answer this session could not use, reported on the
    /// update that settles the operation it belonged to—after any read-back
    /// it triggered—so whoever is waiting on that operation finds it on the
    /// update that completes the operation. The session remains attached.
    pub mismatched_response: Option<UlcpMismatchedResponseRecord>,
    /// Completion of the local management operation, when this update
    /// carries one.
    pub management_event: Option<UlcpLocalManagementEventRecord>,
    /// Values the device announced unsolicited with this update, verbatim.
    /// The snapshot has already absorbed what it recognizes; these carry
    /// the raw octets to whoever caches values by property number.
    pub pushed_properties: Vec<UlcpPropertyPushRecord>,
}

/// One validated raw mesh frame delivered by the companion radio.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpReceivedFrameRecord {
    pub data: Vec<u8>,
    pub rssi_dbm: Option<i16>,
    pub lqi: Option<u8>,
    pub snr_cb: Option<i16>,
    pub was_buffered: bool,
    pub was_acknowledged: bool,
    pub age_seconds: u32,
    /// When the reception ended, on the radio's 32-bit reception clock
    /// (`RX_END`); `None` when the radio gives no time. Meaningful only
    /// to the same radio, as the base of a `nocca_until`.
    pub rx_end_ms: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SessionStage {
    Idle,
    Initial,
    Inspection,
    Refreshing,
    Claiming,
    Saving,
    Configuring,
    SavingConfiguration,
    AwaitingHost,
    Attached,
    /// Handing the radio back before an intentional teardown. Final: the
    /// next session begins anew.
    Releasing,
}

/// One insert or removal in a mute reconciliation.
///
/// Both mute tables are reconciled by the same pass because the phone
/// decides both from the same thing—which conversations the user wants
/// to hear about—and a device that has one and not the other does not
/// exist: `CAP_HOST_RX_QUEUE` grants the pair.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HostMuteStep {
    /// `PROP_HOST_MUTED_GROUPS` or `PROP_HOST_MUTED_PEERS`.
    property: u32,
    /// The item, which is also the remove selector and the digest.
    item: Vec<u8>,
    /// Insert when true, remove when false.
    insert: bool,
}

/// One insert or removal in a receive-filter reconciliation. The item is
/// the unprefixed filter entry, which is also its own remove selector.
#[derive(Clone, Debug, PartialEq, Eq)]
struct HostFilterStep {
    item: Vec<u8>,
    /// Insert when true, remove when false.
    insert: bool,
}

/// Bootloader DFU mode. Support is determined by the device's response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpDfuMode {
    Default,
    Serial,
    Uf2,
    Ble,
}

impl From<UlcpDfuMode> for umsh_ulcp::DfuMode {
    fn from(mode: UlcpDfuMode) -> Self {
        match mode {
            UlcpDfuMode::Default => Self::Default,
            UlcpDfuMode::Serial => Self::Serial,
            UlcpDfuMode::Uf2 => Self::Uf2,
            UlcpDfuMode::Ble => Self::Ble,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ExpectedResponse {
    Property(u32),
    /// A `CMD_PROP_MULTI_GET` issued while synchronizing, each position
    /// filed exactly as the `Property` read it stands in for.
    Properties(Vec<u32>),
    Claim,
    /// The `CMD_PROP_SET` of an empty `PROP_HOST_KEY` that hands the radio
    /// back.
    Release,
    Save,
    /// A `CMD_PROP_SET` of this property. The value written is not kept:
    /// the device's `CMD_PROP_IS` is what the property is worth, so there
    /// is nothing to compare it against.
    ConfigurationProperty(u32),
    SaveConfiguration,
    RawTransmit,
    /// A `CMD_PROP_INSERT` of this key into a device-domain public-key
    /// table: `PROP_DEV_PEERS` or `PROP_DEV_ADMINS`. The two are the same
    /// operation on different lists—a table of 32-byte keys the device
    /// echoes back item by item—so they are confirmed the same way.
    DevKeyInsert {
        property: u32,
        item: Vec<u8>,
    },
    /// A `CMD_PROP_REMOVE` of this key from a device-domain public-key table.
    DevKeyRemove {
        property: u32,
        item: Vec<u8>,
    },
    /// The `CMD_SAVE` chained behind a device-domain key-table mutation.
    SaveDevKeys {
        property: u32,
    },
    /// A `CMD_PROP_INSERT` into `PROP_DEV_GROUP_KEYS`. Carries the short
    /// group ID rather than the key, because the device confirms a group
    /// mutation by echoing it—key material is never read back.
    DevGroupInsert(Vec<u8>),
    /// A `CMD_PROP_REMOVE` from `PROP_DEV_GROUP_KEYS`, selected by key and
    /// confirmed by short group ID.
    DevGroupRemove(Vec<u8>),
    /// The `CMD_SAVE` chained behind a device-group mutation.
    SaveDevGroups,
    /// One `CMD_PROP_INSERT` in the host group-key reconciliation, carrying
    /// the keys still to be sent. `ALREADY` is success here: a group key is
    /// its own item, so a duplicate insert asserts a state that already holds.
    HostGroupInsert(VecDeque<Vec<u8>>),
    /// The whole-table `CMD_PROP_SET` used when the device holds a group
    /// this phone cannot name, and so cannot select for removal.
    HostGroupReplace,
    /// The `CMD_QUEUE_DRAIN` replaying the device's inbound queue. The
    /// drained frames arrive as ordinary `CMD_STR_RECV` traffic wearing
    /// buffered metadata; the correlated `PROP_LAST_STATUS` is what
    /// completes the operation.
    QueueDrain,
    /// One `CMD_PROP_INSERT` in the host peer-key reconciliation, carrying
    /// the 96-byte entries still to be sent. The device confirms with the
    /// entry's public key, and a matching key replaces stored key material,
    /// so there is no `ALREADY` to tolerate.
    HostPeerInsert(VecDeque<Vec<u8>>),
    /// One `CMD_PROP_REMOVE` in the same reconciliation, selecting by
    /// public key, carrying the keys still to be shed and the inserts that
    /// follow them. `ITEM_NOT_FOUND` asserts the state that was asked for.
    HostPeerRemove {
        removals: VecDeque<Vec<u8>>,
        inserts: VecDeque<Vec<u8>>,
    },
    /// The `CMD_PROP_SET` of `PROP_HOST_AUTO_ACK`, answered by the
    /// device's echo.
    HostAutoAck,
    /// One step of the mute reconciliation: the insert or removal just
    /// issued, and the steps still to come across both mute tables. Mute
    /// items are their own digest, so a step is confirmed by the device
    /// echoing the item back.
    HostMute {
        issued: HostMuteStep,
        remaining: VecDeque<HostMuteStep>,
    },
    /// One step of the destination-hint filter reconciliation, confirmed by
    /// the device echoing the filter entry back.
    HostFilter {
        issued: HostFilterStep,
        remaining: VecDeque<HostFilterStep>,
    },
    /// A `CMD_PROP_GET` issued by a local management fetch. Unlike
    /// `Property`, a refusal is an answer to record, never a stage
    /// failure: the caller asked an open question about one property.
    ManagementGet(u32),
    /// A grouped local read, preserving the requested property order.
    ManagementMultiGet(Vec<u32>),
    /// A `CMD_PROP_SET` issued by a local management write, answered by
    /// the device's echo or a per-property refusal.
    ManagementSet(u32),
    /// A `CMD_PROP_INSERT` or `CMD_PROP_REMOVE` issued by a local
    /// management item mutation. Answered by the device's notification
    /// of the item it changed, or a per-property refusal.
    ManagementItem(u32),
    /// The `CMD_SAVE` issued by a local management save.
    ManagementSave,
    /// The `CMD_ANNOUNCE` issued by a local management announcement.
    /// Answered by a status and nothing else: what the device reports is
    /// that the announcement is queued, and nothing about it is cached.
    ManagementAnnounce,
    ManagementDfu,
}

impl ExpectedResponse {
    /// Whether this response belongs to the local management operation,
    /// which is what decides when that operation continues or completes.
    fn is_management(&self) -> bool {
        matches!(
            self,
            Self::ManagementGet(_)
                | Self::ManagementMultiGet(_)
                | Self::ManagementSet(_)
                | Self::ManagementItem(_)
                | Self::ManagementSave
                | Self::ManagementAnnounce
                | Self::ManagementDfu
        )
    }
}

/// One item to add to or drop from a multi-value property.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpItemMutationRecord {
    pub mutation: UlcpItemMutation,
    /// A whole item to insert, or the remove selector to drop one.
    pub value: Vec<u8>,
}

/// Whether a queued item mutation adds an item or drops one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpItemMutation {
    /// `CMD_PROP_INSERT`. An item whose key matches one already held
    /// replaces it, which is how a corrected Wi-Fi passphrase is
    /// written.
    Insert,
    /// `CMD_PROP_REMOVE`. The value is the property's remove selector,
    /// not a whole item.
    Remove,
}

/// The most keys one local `CMD_PROP_MULTI_GET` asks for.
///
/// About what one reply has room for, so a read of tens of properties
/// goes out as several requests at once and comes back in one round
/// trip, rather than as one request continued a reply at a time. A reply
/// that does run out of room is continued all the same, so this is not a
/// correctness bound.
const MULTI_GET_BATCH: usize = 16;

/// `keys` as the requests that will ask for them, in order.
fn read_batches(keys: impl IntoIterator<Item = u32>) -> VecDeque<Vec<u32>> {
    let keys: Vec<u32> = keys.into_iter().collect();
    keys.chunks(MULTI_GET_BATCH).map(<[u32]>::to_vec).collect()
}

/// What one `CMD_PROP_MULTI_GET` reply said about the keys it asked for.
struct MultiGetReply<'a> {
    /// Each position the reply reached, in request order.
    answers: Vec<(u32, umsh_ulcp::reply::Answer<'a>)>,
    /// What to ask for again, one request per entry, ahead of anything
    /// still queued.
    retry: Vec<Vec<u32>>,
}

/// Read a `CMD_PROP_MULTI_GET` reply position by position, the way the
/// mesh path reads one ([`umsh_ulcp::reply::entries`]).
///
/// Whatever stands is kept, and nothing is attributed to a key it does not
/// name: the read ends at the first entry that is malformed or answers
/// some other property, exactly as it ends at a short answer, and every
/// key after that point is asked for again. A reply that reached no key at
/// all would be asked for forever—as one would be whose first value alone
/// is more than a reply holds—so that key is asked for on its own and the
/// rest batched as before. A bare status in place of the entries is that
/// status for every key.
fn read_multi_get_reply<'a>(keys: &'a [u32], reply: &'a [u8]) -> MultiGetReply<'a> {
    let answers: Vec<_> = match umsh_ulcp::reply::entries(keys, reply) {
        // Entries past the last key asked for name themselves, and answer
        // nothing this request is waiting on.
        Ok(entries) => entries.map_while(Result::ok).take(keys.len()).collect(),
        Err(_) => umsh_ulcp::reply::status_of(reply)
            .map(|status| {
                keys.iter()
                    .map(|&key| (key, umsh_ulcp::reply::Answer::Refused(status)))
                    .collect()
            })
            .unwrap_or_default(),
    };
    let retry = match (answers.len(), keys) {
        (0, [first, rest @ ..]) => [vec![*first], rest.to_vec()]
            .into_iter()
            .filter(|keys| !keys.is_empty())
            .collect(),
        (answered, _) if answered < keys.len() => vec![keys[answered..].to_vec()],
        _ => Vec::new(),
    };
    MultiGetReply { answers, retry }
}

/// One local management operation in flight: what is still to ask, what
/// is still to write, and what the device has answered so far.
///
/// The local counterpart of a mesh management exchange, kept to the same
/// shape deliberately—one operation at a time, answers accumulated
/// until everything is answered, refusals recorded per property rather
/// than failing the run.
#[derive(Debug, Default)]
struct LocalManagement {
    /// What is still to ask, one request per entry.
    fetch_queue: VecDeque<Vec<u32>>,
    write_queue: VecDeque<(u32, Vec<u8>)>,
    /// Item mutations, drained after the writes. A table edit and a
    /// scalar write are different commands, so they cannot share a
    /// queue, and running the writes first keeps the ordering a caller
    /// gets when it does both in one operation.
    item_queue: VecDeque<(u32, UlcpItemMutation, Vec<u8>)>,
    answers: Vec<MobileMeshManagementAnswerRecord>,
    /// The status of the one command this operation ran, when it ran
    /// one: a `CMD_SAVE` or a `CMD_ANNOUNCE`.
    command_status: Option<u32>,
}

struct UlcpSessionState {
    generation: u64,
    /// Which relationship this session represents. Held here, not only on
    /// the object, because ownership resolution is what it changes: an
    /// administrative session reports foreign ownership truthfully but
    /// never waits for a host decision it will not make.
    mode: UlcpAttachMode,
    /// Whether post-attach inspection reads only what attaching itself
    /// requires, leaving everything else to be asked for on demand.
    lazy_inspection: bool,
    stage: SessionStage,
    tids: TidAllocator,
    expected: HashMap<u8, ExpectedResponse>,
    /// Raw transmits given up on before the radio answered, longest ago
    /// first. Their answers may still come, so their identifiers are not
    /// handed out again while others are free: a late answer must not land
    /// on a transaction that reused one. The answer arriving frees it.
    ///
    /// One whose answer never comes stays until the session starts over,
    /// and makes each later round of reads one request smaller. It takes
    /// several frames the radio never answered, on one link, for that to
    /// be felt.
    abandoned_tids: VecDeque<u8>,
    selected_host_key: Option<[u8; 32]>,
    radio_host_key: Option<Vec<u8>>,
    host_key_unsupported: bool,
    responses: HashMap<u32, UlcpPropertyFrameRecord>,
    /// What synchronizing is still to ask, one request per entry.
    read_queue: VecDeque<Vec<u32>>,
    configuration_queue: VecDeque<(u32, Vec<u8>)>,
    device_key: Option<Vec<u8>>,
    device_name: Option<String>,
    /// A battery snapshot this session has received and not yet reported.
    ///
    /// Deliberately *not* a cache: it is taken when an update record is
    /// built, so `UlcpSessionSnapshotRecord::battery` means "a fresh
    /// measurement arrived with this update" rather than "the last
    /// measurement ever seen". Battery is live telemetry—a consumer that
    /// timestamps what it receives would otherwise restamp a minutes-old
    /// reading on every unrelated update and report it as current.
    battery: Option<UlcpBatteryRecord>,
    /// The radio's live `PROP_ALERT`, or `None` until one is read (and
    /// permanently on a radio without `CAP_ALERT`). Held rather than
    /// taken: it is a state to mirror, not an event to report once.
    alert: Option<UlcpAlertState>,
    /// A `PROP_TIME` reading not yet reported. Taken, for the reason
    /// [`UlcpTimeRecord`] gives.
    time: Option<UlcpTimeRecord>,
    /// The receiver's view of the world, folded from whichever
    /// positioning properties have arrived. Held: the properties are
    /// announced separately, so taking it would report a fix without the
    /// satellite count that came a frame earlier.
    gnss: Option<GnssSnapshot>,
    provisioning: Option<UlcpSyncRecord>,
    stage_failure_pending: bool,
    /// The first answer of the operation in flight that this session could
    /// not use, held until the operation settles. Only the first: a later
    /// one is a consequence of the same disagreement (the save chained
    /// behind a mutation whose echo was already unusable), not a second
    /// failure.
    pending_mismatch: Option<UlcpMismatchedResponseRecord>,
    /// Properties to read back once nothing is outstanding, because an
    /// operation changed them and its answer could not be folded into the
    /// cache.
    rereads: Vec<u32>,
    /// The local management operation in flight, if any.
    management: Option<LocalManagement>,
    /// A completed management operation not yet reported. Taken by the
    /// next update, like a battery reading.
    management_event: Option<UlcpLocalManagementEventRecord>,
    /// Values announced unsolicited and not yet reported, verbatim.
    pushed_properties: Vec<UlcpPropertyPushRecord>,
}

impl Default for UlcpSessionState {
    fn default() -> Self {
        Self {
            generation: 0,
            mode: UlcpAttachMode::Tethered,
            lazy_inspection: false,
            stage: SessionStage::Idle,
            tids: TidAllocator::new(),
            expected: HashMap::new(),
            abandoned_tids: VecDeque::new(),
            selected_host_key: None,
            radio_host_key: None,
            host_key_unsupported: false,
            responses: HashMap::new(),
            read_queue: VecDeque::new(),
            configuration_queue: VecDeque::new(),
            device_key: None,
            device_name: None,
            battery: None,
            alert: None,
            time: None,
            gnss: None,
            provisioning: None,
            stage_failure_pending: false,
            pending_mismatch: None,
            rereads: Vec::new(),
            management: None,
            management_event: None,
            pushed_properties: Vec::new(),
        }
    }
}

/// The two relationships a phone can have with a radio.
///
/// They are different things with different lifecycles, and Swift should
/// model them as different objects: "my radio" is exactly one, tethered,
/// and re-provisioned on every attach; "radios I administer" is any
/// number, configured but never claimed. One list must not serve both.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpAttachMode {
    /// This phone is the radio's tethered host: it claims the radio and
    /// the radio filters, queues and acknowledges on its behalf.
    #[default]
    Tethered,
    /// This phone is administering the radio without claiming it. A
    /// phone commissioning ten repeaters must not write its host key on
    /// any of them.
    Administrative,
}

/// Stateful mobile host session for the ULCP.
///
/// This is the protocol boundary: it consumes complete reassembled ULCP
/// frames and owns TIDs, response matching, capability-driven synchronization,
/// host ownership, and claim/save choreography. Platform code owns only the
/// transport lifecycle, byte shuttling, and timers.
#[derive(uniffi::Object)]
pub struct MobileUlcpSession {
    /// Locked with poisoning ignored, here and in the reassembler and
    /// decoder below: a panic that escaped one call is caught at the FFI
    /// boundary, and refusing every later call over it would turn one bad
    /// frame into a dead link.
    inner: Mutex<UlcpSessionState>,
    mode: UlcpAttachMode,
    lazy_inspection: bool,
}

#[uniffi::export]
impl MobileUlcpSession {
    /// A session for the phone's own radio: the one it tethers to.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::with_mode(UlcpAttachMode::Tethered))
    }

    /// A session for a radio this phone administers but does not claim.
    /// [`Self::claim`] is refused; everything else behaves identically.
    #[uniffi::constructor]
    pub fn administrative() -> Arc<Self> {
        Arc::new(Self::with_mode(UlcpAttachMode::Administrative))
    }

    /// An administrative session that attaches without reading the device
    /// whole.
    ///
    /// Post-attach inspection is cut to what attaching itself requires—
    /// the interface check and the always-present radio basics—so the
    /// link is usable in a couple of exchanges instead of tens. Everything
    /// else is read on demand through
    /// [`Self::begin_property_fetch`], which is the point: a settings
    /// screen that reads lazily has no use for an attach that reads
    /// everything first.
    ///
    /// The provisioning snapshot such a session reports lists every
    /// unread capability-gated property as unreadable, so the
    /// whole-record configure calls—which withdraw writes to unreadable
    /// properties—are not meaningful here. A lazy session writes
    /// through [`Self::begin_property_writes`].
    #[uniffi::constructor]
    pub fn administrative_lazy() -> Arc<Self> {
        let mut session = Self::with_mode(UlcpAttachMode::Administrative);
        session.lazy_inspection = true;
        Arc::new(session)
    }

    /// Which relationship this session represents.
    pub fn attach_mode(&self) -> UlcpAttachMode {
        self.mode
    }

    /// Begin post-attach synchronization for a new transport generation.
    pub fn begin(
        &self,
        selected_host_key: Option<Vec<u8>>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let selected_host_key = selected_host_key
            .map(|key| {
                key.try_into()
                    .map_err(|_| MobileError::InvalidPublicKeyLength)
            })
            .transpose()?;
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let generation = state.generation.wrapping_add(1);
        *state = UlcpSessionState {
            generation,
            mode: self.mode,
            lazy_inspection: self.lazy_inspection,
            stage: SessionStage::Initial,
            selected_host_key,
            ..UlcpSessionState::default()
        };

        // `PROP_LAST_STATUS` goes on its own: in a multi-get, its value and
        // a refusal standing in its place would read the same.
        state.read_queue = VecDeque::from([
            vec![prop::LAST_STATUS],
            vec![
                prop::PROTOCOL_VERSION,
                prop::CAPS,
                prop::DEV_KEY,
                prop::DEV_NAME,
                prop::BATTERY,
                prop::HOST_KEY,
            ],
        ]);
        let mut outbound = Vec::new();
        state.issue_reads(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Replace an unclaimed or other-host configuration with this phone's key.
    pub fn claim(&self, host_key: Vec<u8>) -> Result<UlcpSessionUpdateRecord, MobileError> {
        // Commissioning is not tethering: an administrative session
        // configures the radio's own domain and never writes a host key.
        if self.mode == UlcpAttachMode::Administrative {
            return Err(MobileError::AdministrativeSession);
        }
        let host_key: [u8; 32] = host_key
            .try_into()
            .map_err(|_| MobileError::InvalidPublicKeyLength)?;
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::AwaitingHost
            || !matches!(
                state.ownership(),
                UlcpHostOwnership::Unclaimed | UlcpHostOwnership::OtherHost
            )
        {
            return Err(MobileError::InvalidUlcpFrame);
        }
        state.selected_host_key = Some(host_key);
        state.stage = SessionStage::Claiming;
        state.expected.clear();
        let tid = state.allocate_tid();
        state.expected.insert(tid, ExpectedResponse::Claim);
        let frame = ulcp_prop_set(tid, prop::HOST_KEY, host_key.to_vec())?;
        Ok(state.update(vec![frame]))
    }

    /// Hand the radio back before an intentional disconnect: write an
    /// empty `PROP_HOST_KEY`, which clears the whole host domain—keys,
    /// filters, mutes, auto-ack, and the inbound queue—and leaves the
    /// radio's own domain alone. Without it the radio goes on queueing
    /// and acknowledging for this phone after the user has let it go.
    ///
    /// Only a radio that holds this phone's key is released; another
    /// host's provisioning is not this phone's to clear. What was in
    /// flight is abandoned, since the link is about to end, and the
    /// session refuses everything else until the next `begin`. It stops
    /// waiting once the radio answers, whatever the answer.
    pub fn release(&self) -> Result<UlcpSessionUpdateRecord, MobileError> {
        if self.mode == UlcpAttachMode::Administrative {
            return Err(MobileError::AdministrativeSession);
        }
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(state.stage, SessionStage::Idle | SessionStage::Releasing)
            || state.ownership() != UlcpHostOwnership::Ours
        {
            return Err(MobileError::InvalidUlcpFrame);
        }
        state.stage = SessionStage::Releasing;
        state.expected.clear();
        state.read_queue.clear();
        state.configuration_queue.clear();
        state.rereads.clear();
        let tid = state.allocate_tid();
        state.expected.insert(tid, ExpectedResponse::Release);
        let frame = ulcp_prop_set(tid, prop::HOST_KEY, Vec::new())?;
        Ok(state.update(vec![frame]))
    }

    /// Erase ALL mutable state on the radio (saved provisioning, device
    /// identity, BLE bonds, pairing PIN, every persisted journal) and
    /// reboot it. The radio does not reply—the reset drops the link—
    /// so this is fire-and-forget: send the frame, then treat the ensuing
    /// disconnect as completion. Permitted from any stage so a misbehaving
    /// radio can always be wiped; unlike `claim`/`configure` it makes no
    /// stage or ownership demands.
    pub fn factory_reset(&self) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let tid = state.allocate_tid();
        // Deliberately no ExpectedResponse: the device wipes storage and
        // reboots without answering, so `update` reports
        // waiting_for_responses = false and the caller does not block.
        let frame = ulcp_factory_reset(tid)?;
        Ok(state.update(vec![frame]))
    }

    /// Restart the radio (`CMD_REBOOT`), keeping everything it has
    /// persisted. Fire-and-forget for the same reason
    /// [`Self::factory_reset`] is: a radio that restarts answers nothing
    /// and the reboot drops the link. A radio without `CAP_REBOOT`
    /// answers `STATUS_UNIMPLEMENTED` instead, which arrives as an
    /// ordinary unsolicited status.
    ///
    /// Permitted from any stage, again like the factory reset: a radio
    /// worth restarting is often one that is not answering properly.
    pub fn reboot(&self) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let tid = state.allocate_tid();
        let frame = ulcp_reboot(tid)?;
        Ok(state.update(vec![frame]))
    }

    /// Start or stop the radio's locate alert (`PROP_ALERT`) so a
    /// misplaced radio can be found.
    ///
    /// Not part of `configure_device`, and never saved: this is live
    /// behavior rather than configuration, and it deliberately survives
    /// the phone walking out of BLE range—which is precisely when a
    /// search needs it. What ends it is this call, a button press at the
    /// radio, or the radio's own deadline; the latter two arrive as an
    /// unsolicited `PROP_ALERT` carried on the session snapshot.
    ///
    /// Re-sending `Locate` while an alert is running restarts that
    /// deadline, which is how a longer search keeps the alert alive.
    pub fn set_alert(&self, state: UlcpAlertState) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut session = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if session.stage != SessionStage::Attached {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !session.has_capability(cap::ALERT) {
            return Err(MobileError::UnsupportedCapability);
        }
        let value = encode_alert_state(state)?;
        let tid = session.allocate_unused_tid()?;
        session
            .expected
            .insert(tid, ExpectedResponse::Property(prop::ALERT));
        let frame = ulcp_prop_set(tid, prop::ALERT, value)?;
        Ok(session.update(vec![frame]))
    }

    /// Ask the radio to announce itself now (`CMD_ANNOUNCE`): an
    /// advertisement or a beacon, as a broadcast or on one of the radio's
    /// own groups.
    ///
    /// Live behavior rather than configuration, so nothing is saved and
    /// nothing is cached. It runs as a local management operation, so
    /// the radio's answer—queued, busy, or a group it does not hold—
    /// lands on the completion event as the command's status, the way a
    /// save's does. The radio answers once the announcement is queued for
    /// transmission; channel access and the duty limit decide later
    /// whether it reaches the air, exactly as for a scheduled
    /// announcement.
    pub fn announce(
        &self,
        request: MobileAnnouncementRecord,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_local_management()?;
        if !state.has_capability(cap::ADVERT) {
            return Err(MobileError::UnsupportedCapability);
        }
        // Encoded before anything is put in flight: a request the device
        // would refuse (a flood budget the frame cannot carry) is refused
        // here instead, and must not leave the session waiting on it.
        let tid = state.allocate_tid();
        let frame = ulcp_announce(tid, request)?;
        state.management = Some(LocalManagement::default());
        state
            .expected
            .insert(tid, ExpectedResponse::ManagementAnnounce);
        Ok(state.update(vec![frame]))
    }

    /// Request DFU as a response-tracked local operation. Disconnecting
    /// without receiving STATUS_OK is an unknown outcome, never success.
    pub fn enter_dfu(&self, mode: UlcpDfuMode) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_local_management()?;
        let tid = state.allocate_unused_tid()?;
        let mut buf = [0; 3];
        let len = frame::dfu(&mut buf, tid, Some(mode.into()))
            .map_err(|_| MobileError::InvalidUlcpFrame)?;
        state.management = Some(LocalManagement::default());
        state.expected.insert(tid, ExpectedResponse::ManagementDfu);
        Ok(state.update(vec![buf[..len].to_vec()]))
    }

    /// Set—or clear—the device's wall clock (`PROP_TIME`).
    ///
    /// Live state rather than configuration, and never saved: an epoch
    /// written to flash would come back arbitrarily wrong, since nothing
    /// bounds how long a device spends powered off. So this is not part
    /// of [`Self::configure_device`], which carries the time *zone*—
    /// where the device is meant to be is worth persisting even when what
    /// time it is is not.
    ///
    /// `None` clears the clock back to unknown, which is what a device
    /// reports before its first fix. On a device whose receiver is
    /// trusted for time, a fix will overwrite whatever is set here.
    ///
    /// The device answers with the epoch it now holds; that answer, not
    /// the value written, is what the session snapshot reports.
    pub fn set_time(
        &self,
        epoch_seconds: Option<u32>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut session = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if session.stage != SessionStage::Attached {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !session.has_capability(cap::TIME) {
            return Err(MobileError::UnsupportedCapability);
        }
        let value = epoch_seconds
            .map(|epoch| epoch.to_le_bytes().to_vec())
            .unwrap_or_default();
        let tid = session.allocate_unused_tid()?;
        session
            .expected
            .insert(tid, ExpectedResponse::Property(prop::TIME));
        let frame = ulcp_prop_set(tid, prop::TIME, value)?;
        Ok(session.update(vec![frame]))
    }

    /// Apply, verify, and persist a complete radio-settings snapshot.
    pub fn configure(
        &self,
        settings: UlcpRadioSettingsRecord,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.require_idle_attach()?;
        validate_radio_settings(&settings, DeviceCapabilities::read(&state)?)?;

        state.expected.clear();
        state.configuration_queue = state.writable(configuration_values(settings, Vec::new()));
        let mut outbound = Vec::new();
        state.start_configuration(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Apply, verify, and persist a complete configuration of the device's
    /// own domain: its radio, the role it advertises, and whether and how
    /// it forwards for the mesh on its own.
    ///
    /// This is what commissioning writes. It touches nothing in the host
    /// domain—no host key, no filters, no queues—so it is equally
    /// valid from an administrative session on someone else's radio and
    /// from a tethered session on this phone's own.
    pub fn configure_device(
        &self,
        configuration: UlcpDeviceConfigRecord,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        self.configure_device_as_read(configuration, &[])
    }

    /// Apply and persist the time zone and the positioning policy, and
    /// nothing else.
    ///
    /// [`Self::configure_device`] can write these too, as part of a whole
    /// device domain—that is what commissioning does. This exists for
    /// the case commissioning does not cover: a phone changing the
    /// positioning settings of the radio it is *tethered* to, which has
    /// no reason to restate that radio's role, discoverability, or
    /// forwarding policy in order to switch a receiver on.
    ///
    /// Each argument must be present exactly when the device advertises
    /// the matching capability, and the four positioning properties
    /// travel together for the reason [`UlcpGnssSettingsRecord`] gives.
    /// The write is echo-verified property by property and closed with a
    /// save, like any other configuration pass.
    pub fn configure_positioning(
        &self,
        gnss: Option<UlcpGnssSettingsRecord>,
        tz_rule: Option<String>,
        time_24h: Option<bool>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.require_idle_attach()?;
        let values = positioning_values(
            gnss,
            tz_rule.as_deref(),
            time_24h,
            DeviceCapabilities::read(&state)?,
        )?;
        // A radio with neither capability has nothing here to configure,
        // which is a caller mistake rather than an empty success.
        if values.is_empty() {
            return Err(MobileError::UnsupportedCapability);
        }

        state.expected.clear();
        state.configuration_queue = state.writable(values);
        let mut outbound = Vec::new();
        state.start_configuration(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Apply and persist the advertisement policy, and nothing else.
    ///
    /// The tethered-radio counterpart of [`Self::configure_positioning`]:
    /// a phone changing how often its own radio announces itself has no
    /// reason to restate that radio's role, forwarding policy, or
    /// receiver settings to do it.
    pub fn configure_advertising(
        &self,
        advert: Option<UlcpAdvertSettingsRecord>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.require_idle_attach()?;
        let values = advert_values(advert, DeviceCapabilities::read(&state)?)?;
        // A radio that announces nothing on its own has nothing here to
        // configure, which is a caller mistake rather than a no-op.
        if values.is_empty() {
            return Err(MobileError::UnsupportedCapability);
        }

        state.expected.clear();
        state.configuration_queue = state.writable(values);
        let mut outbound = Vec::new();
        state.start_configuration(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Re-read every capability-gated property represented by the mobile
    /// snapshot. The existing snapshot remains usable while the bounded
    /// refresh is in flight; authoritative provisioning is published when
    /// the full capability-gated read completes.
    pub fn refresh(&self) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::Attached || !state.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        let capabilities = state
            .responses
            .get(&prop::CAPS)
            .ok_or(MobileError::InvalidUlcpFrame)?
            .value
            .clone();
        state.read_queue = read_batches(ulcp_refresh_properties(capabilities)?);
        let mut outbound = Vec::new();
        state.start_refresh(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Sample where the device is, and how well it knows.
    ///
    /// The device announces a fix indicator and nothing else about a
    /// position—a receiver reports about a fix a second and ordinary
    /// noise moves the reading, so announcing any of this would keep the
    /// radio transmitting for a host that may not be looking. A host that
    /// *is* looking asks, at whatever rate it can use the answer.
    ///
    /// Deliberately narrower than [`refresh`](Self::refresh): the five
    /// positioning properties and nothing else, so a screen watching a
    /// position does not re-read the PHY triple every time it looks.
    pub fn refresh_positioning(&self) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::Attached || !state.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        let capabilities = state
            .responses
            .get(&prop::CAPS)
            .ok_or(MobileError::InvalidUlcpFrame)?
            .value
            .clone();
        // A device without the capability has nothing to sample, and
        // asking anyway would earn a refusal per property.
        if !decode_capabilities(&capabilities).contains(&cap::GNSS) {
            return Err(MobileError::InvalidUlcpFrame);
        }
        state.read_queue = read_batches([
            prop::GNSS_LOCATION,
            prop::GNSS_ALTITUDE,
            prop::GNSS_FIX,
            prop::GNSS_PRECISION,
            prop::GNSS_SATELLITES,
        ]);
        let mut outbound = Vec::new();
        state.start_refresh(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Read the named properties, whatever they are, and answer with what
    /// the device said about each.
    ///
    /// The local counterpart of a mesh management fetch, and it reports
    /// the same way: one answer per property, a refusal recorded as that
    /// property's status rather than failing the run. The completion
    /// arrives as [`UlcpSessionUpdateRecord::management_event`] once every
    /// answer is in. One operation may run at a time.
    ///
    /// Values read fold into the session's own snapshot as well, so a
    /// settings screen reading a property does not leave the attached
    /// provisioning stale.
    ///
    /// Everything asked for goes out in `CMD_PROP_MULTI_GET`s, as many at
    /// once as the transaction space holds, continued where a reply ran
    /// out of room.
    pub fn begin_property_fetch(
        &self,
        property_ids: Vec<u32>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_local_management()?;
        state.management = Some(LocalManagement {
            fetch_queue: read_batches(property_ids),
            ..LocalManagement::default()
        });
        let mut outbound = Vec::new();
        state.continue_local_management(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Write the given properties, in the given order, and answer with
    /// what the device says each is now worth.
    ///
    /// The order is the caller's to state and is preserved—a dirty-write
    /// plan brackets the radio with `PROP_PHY_ENABLED`, and reordering it
    /// would ask the device to retune mid-transmission. Writes go out one
    /// at a time for the same reason. A refusal is recorded as that
    /// property's answer and the run continues, matching the mesh path.
    ///
    /// Nothing is saved: persistence is a separate, explicit
    /// [`Self::begin_save`], again matching the mesh path.
    pub fn begin_property_writes(
        &self,
        writes: Vec<MobileMeshPropertyWriteRecord>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_local_management()?;
        state.management = Some(LocalManagement {
            write_queue: writes
                .into_iter()
                .map(|write| (write.property_id, write.value))
                .collect(),
            ..LocalManagement::default()
        });
        let mut outbound = Vec::new();
        state.continue_local_management(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Add or drop items of a multi-value property, on the local link.
    ///
    /// The mesh binding has had this since it was written; the local one
    /// only ever needed whole-value writes, because every table it
    /// touched was written whole. A Wi-Fi network cannot be: the
    /// credential has one home and cannot be read back, so a host can
    /// only write a whole table it holds every credential for. Inserting
    /// is the ordinary path, and replace-by-key is what makes correcting
    /// a passphrase one exchange.
    ///
    /// Each mutation is answered by the device's own notification of the
    /// item it changed, or by a per-property refusal recorded the way a
    /// refused write is.
    pub fn begin_property_items(
        &self,
        property_id: u32,
        mutations: Vec<UlcpItemMutationRecord>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_local_management()?;
        state.management = Some(LocalManagement {
            item_queue: mutations
                .into_iter()
                .map(|mutation| (property_id, mutation.mutation, mutation.value))
                .collect(),
            ..LocalManagement::default()
        });
        let mut outbound = Vec::new();
        state.continue_local_management(&mut outbound)?;
        Ok(state.update(outbound))
    }

    /// Persist whatever the device is holding, reporting the `CMD_SAVE`
    /// status on the completion event.
    ///
    /// On a device without `CAP_SAVE` there is nothing to ask, and the
    /// operation completes immediately with no status—running
    /// configuration is all such a device has.
    pub fn begin_save(&self) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_local_management()?;
        if !state.has_capability(cap::SAVE) {
            state.management_event = Some(UlcpLocalManagementEventRecord {
                answers: Vec::new(),
                status_code: None,
                refusal: refusal(None),
            });
            return Ok(state.update(Vec::new()));
        }
        state.management = Some(LocalManagement::default());
        let tid = state.allocate_tid();
        state.expected.insert(tid, ExpectedResponse::ManagementSave);
        let frame = ulcp_save(tid)?;
        Ok(state.update(vec![frame]))
    }

    /// Store one group key on the radio's device identity
    /// (`PROP_DEV_GROUP_KEYS`), then persist with a chained `CMD_SAVE` when
    /// the device can.
    ///
    /// This is the device's own group membership, independent of the phone's:
    /// it is what the device uses for its own advertisements, group-unicast
    /// addressing, and repeater filtering, and it survives host replacement.
    ///
    /// Requires an attached, otherwise-idle session on a device advertising
    /// `CAP_DEV_IDENTITY`, and the device additionally requires an encrypted
    /// link before it will accept key material. Failures surface as
    /// `operation_error` with the device's status name—`NOMEM` when the list
    /// is full (capacity [`ulcp_max_dev_groups`]), `ALREADY` when the key is
    /// already stored, which callers should treat as success.
    pub fn insert_device_group_key(
        &self,
        group_key: Vec<u8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let id = dev_short_group_id(&group_key)?;
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_device_domain_operation(cap::DEV_IDENTITY)?;
        let tid = state.allocate_tid();
        state
            .expected
            .insert(tid, ExpectedResponse::DevGroupInsert(id));
        let frame = ulcp_prop_insert(tid, prop::DEV_GROUP_KEYS, &group_key)?;
        Ok(state.update(vec![frame]))
    }

    /// Remove one group key from the radio's device identity
    /// (`PROP_DEV_GROUP_KEYS`), then persist with a chained `CMD_SAVE` when
    /// the device can.
    ///
    /// The remove selector is the key itself, so only a group the caller
    /// still holds the key for can be removed this way. Same preconditions as
    /// [`Self::insert_device_group_key`]; `ITEM_NOT_FOUND` surfaces as
    /// `operation_error` and callers should treat it as success.
    pub fn remove_device_group_key(
        &self,
        group_key: Vec<u8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let id = dev_short_group_id(&group_key)?;
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_device_domain_operation(cap::DEV_IDENTITY)?;
        let tid = state.allocate_tid();
        state
            .expected
            .insert(tid, ExpectedResponse::DevGroupRemove(id));
        let frame = ulcp_prop_remove(tid, prop::DEV_GROUP_KEYS, &group_key)?;
        Ok(state.update(vec![frame]))
    }

    /// Make the radio's host group-key table (`PROP_HOST_GROUP_KEYS`)
    /// match the phone identity's joined groups.
    ///
    /// The radio needs these keys to recognize multicast and group-unicast
    /// traffic addressed to groups this phone has joined, and to queue it
    /// while the phone is away. That is bookkeeping between the app and its
    /// own radio, not a user-facing setting: callers reconcile on attach and
    /// after every join or leave, and never surface it.
    ///
    /// The host domain is volatile—the device does not persist it—so no
    /// `CMD_SAVE` is chained and reconciling on attach is what makes it stick.
    /// Requires an attached, idle session on a device advertising
    /// `CAP_HOST_KEYS`. A device advertising only `CAP_HOST_FILTER` gets
    /// a `FILTER_GROUP_HINT` entry per group instead, so group traffic
    /// still reaches the attached host; the other filter entries stay as
    /// they are. A device with neither reports the capability missing.
    ///
    /// Returns without any frames when the device already holds exactly the
    /// requested set.
    pub fn reconcile_host_group_keys(
        &self,
        keys: Vec<Vec<u8>>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut desired = VecDeque::with_capacity(keys.len());
        let mut desired_ids = Vec::with_capacity(keys.len());
        for key in keys {
            desired_ids.push(dev_short_group_id(&key)?);
            desired.push_back(key);
        }

        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::Attached || !state.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !state.has_capability(cap::HOST_KEYS) {
            if !state.has_capability(cap::HOST_FILTER) {
                return Err(MobileError::UnsupportedCapability);
            }
            // A radio that takes no group keys passes a group's traffic
            // only through an explicit filter: the host key alone admits
            // nothing group-addressed.
            let desired: Vec<items::Filter> = desired
                .iter()
                .map(|key| items::Filter::GroupHint(wire_group_hint(key)))
                .collect();
            let steps = state.host_filter_steps(&desired, |filter| {
                matches!(filter, items::Filter::GroupHint(_))
            });
            return match state.next_host_filter_operation(steps) {
                Some(frame) => Ok(state.update(vec![frame])),
                None => Ok(state.update(Vec::new())),
            };
        }

        let current = state
            .responses
            .get(&prop::HOST_GROUP_KEYS)
            .map(|entry| entry.value.clone())
            .unwrap_or_default();
        let current_ids: Vec<Vec<u8>> = current
            .chunks(items::SHORT_GROUP_ID_LEN)
            .map(<[u8]>::to_vec)
            .collect();

        // Shedding a group needs its key as the remove selector, and a short
        // group ID this phone cannot derive is one whose key it does not
        // hold. The table is small, so one whole-table write says everything.
        if current_ids.iter().any(|id| !desired_ids.contains(id)) {
            let table: Vec<u8> = desired.iter().flatten().copied().collect();
            let tid = state.allocate_tid();
            state
                .expected
                .insert(tid, ExpectedResponse::HostGroupReplace);
            state.set_host_short_group_ids(&desired_ids);
            let frame = ulcp_prop_set(tid, prop::HOST_GROUP_KEYS, table)?;
            return Ok(state.update(vec![frame]));
        }

        desired.retain(|key| {
            !current_ids
                .iter()
                .any(|id| dev_short_group_id(key).is_ok_and(|derived| &derived == id))
        });
        match state.next_host_group_insert(desired) {
            Some(frame) => Ok(state.update(vec![frame])),
            None => Ok(state.update(Vec::new())),
        }
    }

    /// Replay every frame the device queued while no host was attached.
    ///
    /// The frames themselves arrive as ordinary received traffic, each
    /// wearing buffered metadata (`was_buffered`, `was_acknowledged`,
    /// `age_seconds`), interleaved before the completion; the operation
    /// completes on the device's correlated `PROP_LAST_STATUS`, after which
    /// the queue count reads zero. Requires an attached, otherwise-idle
    /// session on a device advertising `CAP_HOST_RX_QUEUE`.
    pub fn drain_queue(&self) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::Attached || !state.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !state.has_capability(cap::HOST_RX_QUEUE) {
            return Err(MobileError::UnsupportedCapability);
        }
        let tid = state.allocate_tid();
        state.expected.insert(tid, ExpectedResponse::QueueDrain);
        let mut output = vec![0; MAX_FRAME];
        let length =
            frame::queue_drain(&mut output, tid).map_err(|_| MobileError::InvalidUlcpFrame)?;
        output.truncate(length);
        Ok(state.update(vec![output]))
    }

    /// Make the radio's host peer-key table (`PROP_HOST_PEER_KEYS`) match
    /// the supplied entries—the pairwise keys for the peers whose
    /// conversations are open, so the radio can verify and acknowledge
    /// their unicast traffic while the phone is away.
    ///
    /// The cached digest is one public key per entry, and pairwise keys are
    /// deterministic per (host identity, peer), so diffing by key is
    /// sufficient: extra keys are shed one `CMD_PROP_REMOVE` at a time,
    /// missing entries follow as `CMD_PROP_INSERT`s. Host domain, so
    /// nothing is saved and reconciling on attach is what makes it stick.
    /// Requires an attached, otherwise-idle session on a device advertising
    /// `CAP_HOST_KEYS`. Returns without any frames when the device already
    /// holds exactly the requested set.
    pub fn reconcile_host_peer_keys(
        &self,
        entries: Vec<HostPeerKeyEntryRecord>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut desired_keys = Vec::with_capacity(entries.len());
        let mut encoded = Vec::with_capacity(entries.len());
        for record in entries {
            let entry = items::PeerKeyEntry {
                public_key: record
                    .public_key
                    .as_slice()
                    .try_into()
                    .map_err(|_| MobileError::InvalidUlcpFrame)?,
                k_enc: record
                    .k_enc
                    .as_slice()
                    .try_into()
                    .map_err(|_| MobileError::InvalidUlcpFrame)?,
                k_mic: record
                    .k_mic
                    .as_slice()
                    .try_into()
                    .map_err(|_| MobileError::InvalidUlcpFrame)?,
            };
            let mut wire = [0u8; items::PeerKeyEntry::WIRE_LEN];
            entry
                .encode(&mut wire)
                .map_err(|_| MobileError::InvalidUlcpFrame)?;
            desired_keys.push(entry.public_key.to_vec());
            encoded.push(wire.to_vec());
        }

        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::Attached || !state.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !state.has_capability(cap::HOST_KEYS) {
            return Err(MobileError::UnsupportedCapability);
        }

        let current: Vec<Vec<u8>> = state
            .responses
            .get(&prop::HOST_PEER_KEYS)
            .map(|entry| entry.value.clone())
            .unwrap_or_default()
            .chunks(items::PUBLIC_KEY_LEN)
            .map(<[u8]>::to_vec)
            .collect();

        let removals: VecDeque<Vec<u8>> = current
            .iter()
            .filter(|key| !desired_keys.contains(key))
            .cloned()
            .collect();
        let inserts: VecDeque<Vec<u8>> = encoded
            .into_iter()
            .zip(&desired_keys)
            .filter(|(_, key)| !current.contains(key))
            .map(|(wire, _)| wire)
            .collect();

        match state.next_host_peer_operation(removals, inserts) {
            Some(frame) => Ok(state.update(vec![frame])),
            None => Ok(state.update(Vec::new())),
        }
    }

    /// Turn the radio's delegated acknowledgment (`PROP_HOST_AUTO_ACK`)
    /// on or off—whether it acks queued unicast on this host's behalf
    /// while the host is away, using the peer keys provisioned above.
    ///
    /// A no-op update when the cached value already matches, which is what
    /// makes calling it on every attach cheap. Requires an attached,
    /// otherwise-idle session on a device advertising `CAP_HOST_AUTO_ACK`.
    pub fn set_host_auto_ack(&self, enabled: bool) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::Attached || !state.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !state.has_capability(cap::HOST_AUTO_ACK) {
            return Err(MobileError::UnsupportedCapability);
        }
        let desired = vec![u8::from(enabled)];
        if state
            .responses
            .get(&prop::HOST_AUTO_ACK)
            .is_some_and(|entry| entry.value == desired)
        {
            return Ok(state.update(Vec::new()));
        }
        let tid = state.allocate_tid();
        state.expected.insert(tid, ExpectedResponse::HostAutoAck);
        let frame = ulcp_prop_set(tid, prop::HOST_AUTO_ACK, desired)?;
        Ok(state.update(vec![frame]))
    }

    /// Make the radio's destination-hint receive filters (the
    /// `FILTER_DEST_HINT` entries of `PROP_HOST_RX_FILTERS`) match the
    /// supplied 3-byte node hints: the addresses this phone answers to
    /// besides its host key, which are the local halves of its sessions with
    /// forward secrecy. Without them the radio passes nothing addressed to
    /// those sessions.
    ///
    /// Only destination-hint entries are this call's to manage; filters of
    /// any other type stay as they are. Host domain, so nothing is saved and
    /// reconciling on attach is what makes it stick. Requires an attached,
    /// otherwise-idle session on a device advertising `CAP_HOST_FILTER`.
    /// Returns without any frames when the device already holds exactly the
    /// requested set.
    pub fn reconcile_host_destination_hints(
        &self,
        hints: Vec<Vec<u8>>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut desired = Vec::with_capacity(hints.len());
        for hint in hints {
            let hint: [u8; 3] = hint
                .as_slice()
                .try_into()
                .map_err(|_| MobileError::InvalidUlcpFrame)?;
            if !desired.contains(&hint) {
                desired.push(hint);
            }
        }

        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::Attached || !state.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !state.has_capability(cap::HOST_FILTER) {
            return Err(MobileError::UnsupportedCapability);
        }

        let desired: Vec<items::Filter> =
            desired.into_iter().map(items::Filter::DestHint).collect();
        let steps = state.host_filter_steps(&desired, |filter| {
            matches!(filter, items::Filter::DestHint(_))
        });
        match state.next_host_filter_operation(steps) {
            Some(frame) => Ok(state.update(vec![frame])),
            None => Ok(state.update(Vec::new())),
        }
    }

    /// Tell the radio which conversations to take in quietly
    /// (`PROP_HOST_MUTED_GROUPS`, `PROP_HOST_MUTED_PEERS`).
    ///
    /// `short_group_ids` are 16-byte short group IDs (see
    /// [`crate::short_group_id`]) and `peer_keys` are 32-byte public
    /// keys; both name what the device should queue without chirping.
    /// Muting reaches the receipt cue and nothing else—the frames are
    /// still queued, acknowledged, counted, and drained.
    ///
    /// Both tables are diffed against the values cached at attach and
    /// reconciled item by item, so calling it whenever a notification
    /// setting moves costs nothing when nothing moved. Requires an
    /// attached, otherwise-idle session on a device advertising
    /// `CAP_HOST_RX_QUEUE`.
    pub fn reconcile_host_mutes(
        &self,
        short_group_ids: Vec<Vec<u8>>,
        peer_keys: Vec<Vec<u8>>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let desired = [
            (
                prop::HOST_MUTED_GROUPS,
                HOST_MUTE_GROUP_LEN,
                short_group_ids,
            ),
            (prop::HOST_MUTED_PEERS, items::PUBLIC_KEY_LEN, peer_keys),
        ];
        for (_, item_len, items) in &desired {
            if items.iter().any(|item| item.len() != *item_len) {
                return Err(MobileError::InvalidUlcpFrame);
            }
        }

        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stage != SessionStage::Attached || !state.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !state.has_capability(cap::HOST_RX_QUEUE) {
            return Err(MobileError::UnsupportedCapability);
        }

        // Removals before inserts on each table, so a full table can be
        // reshaped without transiently overflowing it.
        let mut steps: VecDeque<HostMuteStep> = VecDeque::new();
        for (property, item_len, items) in desired {
            let current: Vec<Vec<u8>> = state
                .responses
                .get(&property)
                .map(|entry| entry.value.clone())
                .unwrap_or_default()
                .chunks(item_len)
                .map(<[u8]>::to_vec)
                .collect();
            for item in current.iter().filter(|item| !items.contains(item)) {
                steps.push_back(HostMuteStep {
                    property,
                    item: item.clone(),
                    insert: false,
                });
            }
            for item in items.into_iter().filter(|item| !current.contains(item)) {
                steps.push_back(HostMuteStep {
                    property,
                    item,
                    insert: true,
                });
            }
        }

        match state.next_host_mute_operation(steps) {
            Some(frame) => Ok(state.update(vec![frame])),
            None => Ok(state.update(Vec::new())),
        }
    }

    /// Store one peer public key on the radio's device identity
    /// (`PROP_DEV_PEERS`), then persist with a chained `CMD_SAVE` when the
    /// device can.
    ///
    /// Requires an attached, otherwise-idle session on a device advertising
    /// `CAP_DEV_IDENTITY`. Failures surface as `operation_error` with the
    /// device's status name—`NOMEM` when the list is full (capacity
    /// [`ulcp_max_dev_peers`]), `ALREADY` when the key is already stored,
    /// which callers should treat as success.
    pub fn insert_device_peer(
        &self,
        public_key: Vec<u8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        self.insert_device_key(cap::DEV_IDENTITY, prop::DEV_PEERS, public_key)
    }

    /// Remove one peer public key from the radio's device identity
    /// (`PROP_DEV_PEERS`), then persist with a chained `CMD_SAVE` when the
    /// device can.
    ///
    /// Same preconditions as [`Self::insert_device_peer`]. `ITEM_NOT_FOUND`
    /// surfaces as `operation_error` and callers should treat it as success—
    /// the key is not on the device either way.
    pub fn remove_device_peer(
        &self,
        public_key: Vec<u8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        self.remove_device_key(cap::DEV_IDENTITY, prop::DEV_PEERS, public_key)
    }

    /// Store one administrator public key on the radio's device identity
    /// (`PROP_DEV_ADMINS`), then persist with a chained `CMD_SAVE` when the
    /// device can.
    ///
    /// This is the bench half of node management: a key listed here may
    /// manage this radio over the mesh, so the phone puts its own node key
    /// on a radio it is attached to and manages it later from across the
    /// valley. The list is what authorizes an administrator—no pairwise
    /// provisioning follows, because the session is derived from the two
    /// identities.
    ///
    /// Requires an attached, otherwise-idle session on a device advertising
    /// `CAP_ADMIN`. Failures surface as `operation_error` with the device's
    /// status name—`NOMEM` when the list is full (capacity
    /// [`ulcp_max_dev_admins`]), `ALREADY` when the key is already listed,
    /// which callers should treat as success.
    pub fn insert_device_admin(
        &self,
        public_key: Vec<u8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        self.insert_device_key(cap::ADMIN, prop::DEV_ADMINS, public_key)
    }

    /// Remove one administrator public key from the radio's device identity
    /// (`PROP_DEV_ADMINS`), then persist with a chained `CMD_SAVE` when the
    /// device can.
    ///
    /// Same preconditions as [`Self::insert_device_admin`]. Emptying the
    /// list is how a device stops being manageable over the mesh at all.
    /// `ITEM_NOT_FOUND` surfaces as `operation_error` and callers should
    /// treat it as success—the key is not listed either way.
    pub fn remove_device_admin(
        &self,
        public_key: Vec<u8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        self.remove_device_key(cap::ADMIN, prop::DEV_ADMINS, public_key)
    }

    /// Queue one complete raw UMSH frame on `STR_PHY_RAW`.
    ///
    /// The platform adapter supplies only opaque bytes from `MobileMeshSession`;
    /// Rust owns the ULCP command, stream identifier, metadata, TID, and
    /// confirmation matching. `nocca` sets `TX_FLAG_NOCCA` so the device
    /// transmits without its pre-transmit channel-activity check—used for
    /// immediate acks (see [`MobileMeshOutboundFrameRecord::nocca`]);
    /// `nocca_until` bounds that by a time on the radio's reception clock
    /// (`TX_FLAG_NOCCA_UNTIL`, see
    /// [`MobileMeshOutboundFrameRecord::nocca_until`]). `power_dbm` is the
    /// frame's own transmit power, which the device clamps to its radio's
    /// range (see [`MobileMeshOutboundFrameRecord::power_dbm`]).
    pub fn transmit_raw(
        &self,
        data: Vec<u8>,
        nocca: bool,
        nocca_until: Option<u32>,
        power_dbm: Option<i8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let raw_pipeline_active = state
            .expected
            .values()
            .all(|expected| matches!(expected, ExpectedResponse::RawTransmit));
        if state.stage != SessionStage::Attached || !raw_pipeline_active || data.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        let tid = state.allocate_unused_tid()?;
        state.expected.insert(tid, ExpectedResponse::RawTransmit);
        let mut metadata = [0u8; umsh_ulcp::TxMeta::MAX_WIRE_LEN];
        let meta = umsh_ulcp::TxMeta {
            power: umsh_ulcp::TxMeta::power_for(power_dbm),
            ..umsh_ulcp::TxMeta::default()
        };
        let meta = match (nocca, nocca_until) {
            (false, _) => meta,
            (true, None) => umsh_ulcp::TxMeta {
                flags: umsh_ulcp::meta::TX_FLAG_NOCCA,
                ..meta
            },
            (true, Some(until)) => meta.skip_cca_until(until),
        };
        let metadata_len = meta
            .encode(&mut metadata)
            .map_err(|_| MobileError::InvalidUlcpFrame)?;
        let metadata = &metadata[..metadata_len];
        let mut frame = vec![0u8; data.len() + 16];
        let len = umsh_ulcp::frame::str_send(
            &mut frame,
            tid,
            umsh_ulcp::ids::stream::PHY_RAW,
            &data,
            metadata,
        )
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
        frame.truncate(len);
        let mut update = state.update(vec![frame]);
        update.raw_transmit_started_transaction_id = Some(tid);
        Ok(update)
    }

    /// Consume one complete ULCP frame and advance the session reducer.
    pub fn consume(&self, frame: Vec<u8>) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let Ok(parsed) = Frame::parse(&frame) else {
            // Reserved header bits, a command with its top bit set, a flag
            // pattern that is not ULCP's: the spec has a receiver ignore
            // the entire frame, and that is all that happens here. The
            // transport delimited it, so the next frame is unaffected, and
            // one this session cannot read is no evidence that the next
            // will be unreadable too. Nothing changed, so the update is
            // empty.
            let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            return Ok(state.update(Vec::new()));
        };
        if parsed.command() == Some(Cmd::StrRecv) {
            if parsed.header.tid() != frame::TID_UNSOLICITED {
                return Err(MobileError::UlcpUnexpectedFrame);
            }
            let payload = StreamPayload::parse(parsed.payload)
                .map_err(|_| MobileError::UlcpMalformedPayload)?;
            if payload.stream != umsh_ulcp::ids::stream::PHY_RAW {
                return Err(MobileError::UlcpUnexpectedFrame);
            }
            // Metadata cut short mid-field is about the reception, not
            // the frame: the frame is still delivered, with no
            // measurements attached.
            let metadata = BufferedRxMeta::decode(payload.metadata).unwrap_or_default();
            let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if state.stage == SessionStage::Idle {
                return Err(MobileError::UlcpUnexpectedFrame);
            }
            return Ok(state.update_with_received(vec![UlcpReceivedFrameRecord {
                data: payload.data.to_vec(),
                rssi_dbm: metadata.rx.rssi_dbm,
                lqi: metadata.rx.lqi.map(core::num::NonZeroU8::get),
                snr_cb: metadata.rx.snr_cb,
                was_buffered: metadata.flags & RX_FLAG_BUFFERED != 0,
                was_acknowledged: metadata.flags & RX_FLAG_ACKED != 0,
                age_seconds: metadata.age_s,
                rx_end_ms: metadata.rx_end_ms,
            }]));
        }
        // A session the device ended. Over BLE a session ends with its
        // connection, so a current device never sends this here; firmware
        // older than ULCP 6.1 sent the same command as a session-reset
        // notice, and it is handled as one.
        if parsed.command() == Some(Cmd::SessionDidEnd) {
            if parsed.header.tid() != frame::TID_UNSOLICITED {
                return Err(MobileError::UlcpUnexpectedFrame);
            }
            // The reason is diagnostic, so it is not even read: what
            // matters is that the session is over, and a reason this
            // session cannot decode does not change that.
            let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if state.stage == SessionStage::Idle {
                return Err(MobileError::UlcpUnexpectedFrame);
            }
            // A settled session re-reads: this phone holds nothing
            // session-scoped of its own, but everything it synchronized
            // was read from a session that no longer exists. A session
            // still synchronizing—including the one this notice's own
            // attach produced—is already on its way to reading all of
            // it, and interrupting that would restart the handshake it
            // belongs to.
            if state.stage != SessionStage::Attached || !state.expected.is_empty() {
                return Ok(state.update(Vec::new()));
            }
            let Some(capabilities) = state.responses.get(&prop::CAPS).map(|c| c.value.clone())
            else {
                return Ok(state.update(Vec::new()));
            };
            state.read_queue = read_batches(ulcp_refresh_properties(capabilities)?);
            let mut outbound = Vec::new();
            state.start_refresh(&mut outbound)?;
            return Ok(state.update(outbound));
        }
        {
            let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let tid = parsed.header.tid();
            let update = match state.expected.get(&tid) {
                Some(ExpectedResponse::ManagementMultiGet(keys)) => {
                    let keys = keys.clone();
                    Some(state.consume_management_multi(tid, &frame, &keys)?)
                }
                Some(ExpectedResponse::Properties(keys)) => {
                    let keys = keys.clone();
                    Some(state.consume_property_reads(tid, &frame, &keys)?)
                }
                _ => None,
            };
            if let Some(mut update) = update {
                update.completed_control_transaction = Some(tid);
                return Ok(update);
            }
        }
        let response = inspect_ulcp_property_frame(frame)?;
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut outbound = Vec::new();
        let mut raw_transmit_result = None;
        let mut operation_error = None;

        if response.transaction_id == frame::TID_UNSOLICITED {
            let mut replaced = None;
            let kind = if response.command == Cmd::PropIs as u8 {
                // Only a whole value replaces the cached one. An item
                // notification describes a change to a value this
                // session never held, so folding it in here would
                // invent a table out of its own increments.
                replaced = Some(
                    state
                        .responses
                        .insert(response.property_id, response.clone()),
                );
                Some(UlcpPropertyPushKind::Is)
            } else if response.command == Cmd::PropInserted as u8 {
                Some(UlcpPropertyPushKind::Inserted)
            } else if response.command == Cmd::PropRemoved as u8 {
                Some(UlcpPropertyPushKind::Removed)
            } else {
                None
            };
            if let Some(kind) = kind {
                // Carried out verbatim as well as folded into the
                // snapshot, so a consumer caching values by property
                // number hears about it without knowing the property.
                state.pushed_properties.push(UlcpPropertyPushRecord {
                    property_id: response.property_id,
                    value: response.value.clone(),
                    kind,
                });
            }
            state.apply_property(&response);
            if !state.refresh_attached_snapshot(Some(response.property_id))
                && let Some(replaced) = replaced
            {
                // A pushed value the snapshot cannot be built around—one
                // of the properties every snapshot needs, in a form this
                // session cannot read. The push is still carried out
                // verbatim above; the cache goes back to what it held, so
                // the next reduction is not stuck on it either.
                match replaced {
                    Some(previous) => state.responses.insert(response.property_id, previous),
                    None => state.responses.remove(&response.property_id),
                };
            }
            return Ok(state.update(outbound));
        }

        // A response to a transaction nothing is waiting on. It is refused
        // before anything changes, and that is what lets the platform
        // adapter ignore it rather than close the link: a frame that matched
        // no expectation can orphan no waiter and touched no state. At worst
        // it is a late answer to a transaction this session already gave up
        // on—a raw transmit abandoned after its write failed, an exchange a
        // watchdog stopped waiting for—or a device answering twice. Tearing
        // the link down over it would turn a stray frame into a lost
        // session, and reconnecting would not stop the device sending it.
        let Some(expected) = state.expected.remove(&response.transaction_id) else {
            // A late answer to an abandoned raw transmit frees its
            // identifier: nothing more is coming on it.
            state
                .abandoned_tids
                .retain(|&tid| tid != response.transaction_id);
            return Err(MobileError::UlcpUnexpectedFrame);
        };
        let completed_control =
            (!matches!(expected, ExpectedResponse::RawTransmit)).then_some(response.transaction_id);
        // From here on, an answer that is not the form its request predicted
        // is not a session fault either: the transaction was outstanding, so
        // the device acted, and the disagreement is about the property's
        // shape. Each arm fails its own operation, keeps the session, and
        // reads back what the cache can no longer vouch for.
        match expected {
            ExpectedResponse::Property(property) => {
                operation_error = state.file_read(property, &response);
            }
            ExpectedResponse::Claim => {
                if response.property_id == prop::LAST_STATUS {
                    operation_error = state.refusal(
                        "claim host identity".to_owned(),
                        &response,
                        Some(prop::HOST_KEY),
                    );
                    state.stage_failure_pending = true;
                } else if response.property_id != prop::HOST_KEY
                    || response.command != Cmd::PropIs as u8
                {
                    // Whether the claim took is unknown. Back to the host
                    // decision, where the user can try again.
                    state.note_mismatch("claim host identity".to_owned(), &response);
                    state.stage_failure_pending = true;
                } else {
                    // Whatever the device reports is its host key, even if
                    // it is not the one just written—a claim that did not
                    // take means this radio belongs to someone else, which
                    // `ownership()` reads off this value and reports as
                    // `OtherHost`. That is an answer, not a broken session.
                    state.apply_property(&response);
                    state.responses.insert(prop::HOST_KEY, response);
                    if state.has_capability(cap::SAVE) {
                        state.stage = SessionStage::Saving;
                        let tid = state.allocate_tid();
                        state.expected.insert(tid, ExpectedResponse::Save);
                        outbound.push(ulcp_save(tid)?);
                    } else {
                        state.start_inspection(&mut outbound)?;
                    }
                }
            }
            ExpectedResponse::Release => {
                if response.property_id == prop::LAST_STATUS {
                    operation_error =
                        ulcp_operation_error("release host identity".to_owned(), &response.value);
                } else if response.property_id == prop::HOST_KEY
                    && response.command == Cmd::PropIs as u8
                {
                    state.apply_property(&response);
                    state.responses.insert(prop::HOST_KEY, response);
                } else {
                    state.note_mismatch("release host identity".to_owned(), &response);
                }
            }
            ExpectedResponse::Save => {
                if response.property_id != prop::LAST_STATUS
                    || response.command != Cmd::PropIs as u8
                {
                    // Whether the host key persisted is unknown. The write
                    // itself was confirmed, so attaching continues the way
                    // it does after a refused save.
                    state.note_mismatch("save claimed host identity".to_owned(), &response);
                    state.stage_failure_pending = true;
                } else if reported_status(&response.value) != 0 {
                    operation_error = ulcp_operation_error(
                        "save claimed host identity".to_owned(),
                        response.value.as_slice(),
                    );
                    state.stage_failure_pending = true;
                } else {
                    state.start_inspection(&mut outbound)?;
                }
            }
            ExpectedResponse::ConfigurationProperty(property) => {
                if response.property_id == prop::LAST_STATUS {
                    operation_error = state.refusal(
                        format!("set property {property}"),
                        &response,
                        Some(property),
                    );
                    state.stage_failure_pending = true;
                    // The status frame describes the write, not the property.
                    // Filing it under the property would leave the snapshot
                    // reducing a status code as that property's value.
                    state.responses.remove(&property);
                } else if response.property_id != property || response.command != Cmd::PropIs as u8
                {
                    // The write was answered, but not with this property's
                    // value. What the device holds now is unknown until it
                    // is read back, and the rest of the configuration is
                    // abandoned the way it is after a refusal.
                    state.note_mismatch(format!("set property {property}"), &response);
                    state.stage_failure_pending = true;
                    state.responses.remove(&property);
                    state.reread(property);
                } else {
                    // A `CMD_PROP_IS` is the device's authoritative value,
                    // whatever was written. It reports what the device holds
                    //—clamped to hardware, reduced to what it supports,
                    // changed for a reason this host has no view of—and a
                    // value differing from the write is that report, not a
                    // fault. The snapshot published to the UI is what the
                    // device says, never what was asked for. Failure is a
                    // `PROP_LAST_STATUS`, handled above.
                    state.responses.insert(property, response.clone());
                    state.apply_property(&response);
                }
            }
            ExpectedResponse::SaveConfiguration => {
                if response.property_id != prop::LAST_STATUS
                    || response.command != Cmd::PropIs as u8
                {
                    state.note_mismatch("save radio configuration".to_owned(), &response);
                    state.stage_failure_pending = true;
                } else if reported_status(&response.value) != 0 {
                    operation_error = ulcp_operation_error(
                        "save radio configuration".to_owned(),
                        response.value.as_slice(),
                    );
                    state.stage_failure_pending = true;
                } else {
                    state.finish_configuration()?;
                }
            }
            ExpectedResponse::RawTransmit => {
                if response.property_id != prop::LAST_STATUS
                    || response.command != Cmd::PropIs as u8
                {
                    // Whether the frame left the radio is unknown. The
                    // transmission still completes—its ticket is what the
                    // MAC waits on, and a dropped ticket parks every later
                    // send behind it—as not sent, under a status that is this
                    // session's own and says so by name: the device reported
                    // none.
                    state.note_mismatch("transmit raw frame".to_owned(), &response);
                    raw_transmit_result = Some(UlcpRawTransmitResultRecord {
                        transaction_id: response.transaction_id,
                        status_code: umsh_ulcp::Status::FAILURE.0,
                        status_name: "unrecognized answer".to_owned(),
                        disposition: UlcpRawTransmitDisposition::Rejected,
                    });
                } else {
                    let status_code = reported_status(&response.value);
                    let status = umsh_ulcp::Status(status_code);
                    raw_transmit_result = Some(UlcpRawTransmitResultRecord {
                        transaction_id: response.transaction_id,
                        status_code,
                        status_name: format!("{status:?}"),
                        disposition: if status == umsh_ulcp::Status::OK {
                            UlcpRawTransmitDisposition::Sent
                        } else if status == umsh_ulcp::Status::BUSY
                            || status == umsh_ulcp::Status::CCA_FAILURE
                        {
                            // Both are transient channel-contention refusals:
                            // the frame never left the radio, so retry with
                            // backoff.
                            UlcpRawTransmitDisposition::Retry
                        } else {
                            UlcpRawTransmitDisposition::Rejected
                        },
                    });
                }
            }
            ExpectedResponse::HostGroupInsert(mut remaining) => {
                if response.property_id == prop::LAST_STATUS {
                    let error = state.refusal(
                        "provision host group key".to_owned(),
                        &response,
                        Some(prop::HOST_GROUP_KEYS),
                    );
                    // A group key is its own item, so ALREADY asserts the
                    // state that was asked for. Anything else—NOMEM above
                    // all—stops the pass; the phone still runs its own MAC
                    // while attached, so this degrades radio-side filtering
                    // rather than the user's ability to use the group.
                    if let Some(error) = error
                        && error.status_code != umsh_ulcp::Status::ALREADY.0
                    {
                        operation_error = Some(error);
                        state.reread(prop::HOST_GROUP_KEYS);
                        remaining.clear();
                    }
                } else if response.property_id != prop::HOST_GROUP_KEYS
                    || response.command != Cmd::PropInserted as u8
                {
                    // The cache was patched as the insert went out, on the
                    // strength of a confirmation that has not come in a form
                    // this session can check. Stop the pass and read the
                    // table back.
                    state.note_mismatch("provision host group key".to_owned(), &response);
                    state.reread(prop::HOST_GROUP_KEYS);
                    remaining.clear();
                }
                if let Some(frame) = state.next_host_group_insert(remaining) {
                    outbound.push(frame);
                } else {
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::HostGroupReplace => {
                if response.property_id == prop::LAST_STATUS {
                    operation_error = state.refusal(
                        "provision host group keys".to_owned(),
                        &response,
                        Some(prop::HOST_GROUP_KEYS),
                    );
                    state.reread(prop::HOST_GROUP_KEYS);
                } else if response.property_id != prop::HOST_GROUP_KEYS
                    || response.command != Cmd::PropIs as u8
                {
                    state.note_mismatch("provision host group keys".to_owned(), &response);
                    state.reread(prop::HOST_GROUP_KEYS);
                }
                state.refresh_attached_snapshot(None);
            }
            ExpectedResponse::HostPeerInsert(mut remaining) => {
                if response.property_id == prop::LAST_STATUS {
                    operation_error = state.refusal(
                        "provision host peer key".to_owned(),
                        &response,
                        Some(prop::HOST_PEER_KEYS),
                    );
                    state.reread(prop::HOST_PEER_KEYS);
                    remaining.clear();
                } else if response.property_id != prop::HOST_PEER_KEYS
                    || response.command != Cmd::PropInserted as u8
                {
                    state.note_mismatch("provision host peer key".to_owned(), &response);
                    state.reread(prop::HOST_PEER_KEYS);
                    remaining.clear();
                }
                if let Some(frame) = state.next_host_peer_operation(VecDeque::new(), remaining) {
                    outbound.push(frame);
                } else {
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::HostPeerRemove {
                mut removals,
                mut inserts,
            } => {
                if response.property_id == prop::LAST_STATUS {
                    let error = state.refusal(
                        "shed host peer key".to_owned(),
                        &response,
                        Some(prop::HOST_PEER_KEYS),
                    );
                    // ITEM_NOT_FOUND asserts the state that was asked for;
                    // anything else stops the pass.
                    if let Some(error) = error
                        && error.status_code != umsh_ulcp::Status::ITEM_NOT_FOUND.0
                    {
                        operation_error = Some(error);
                        state.reread(prop::HOST_PEER_KEYS);
                        removals.clear();
                        inserts.clear();
                    }
                } else if response.property_id != prop::HOST_PEER_KEYS
                    || response.command != Cmd::PropRemoved as u8
                {
                    state.note_mismatch("shed host peer key".to_owned(), &response);
                    state.reread(prop::HOST_PEER_KEYS);
                    removals.clear();
                    inserts.clear();
                }
                if let Some(frame) = state.next_host_peer_operation(removals, inserts) {
                    outbound.push(frame);
                } else {
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::HostAutoAck => {
                if response.property_id == prop::LAST_STATUS {
                    operation_error = state.refusal(
                        "set delegated acknowledgment".to_owned(),
                        &response,
                        Some(prop::HOST_AUTO_ACK),
                    );
                } else if response.property_id != prop::HOST_AUTO_ACK
                    || response.command != Cmd::PropIs as u8
                {
                    state.note_mismatch("set delegated acknowledgment".to_owned(), &response);
                    state.reread(prop::HOST_AUTO_ACK);
                } else {
                    state
                        .responses
                        .insert(prop::HOST_AUTO_ACK, response.clone());
                }
                state.refresh_attached_snapshot(None);
            }
            ExpectedResponse::HostMute {
                issued,
                mut remaining,
            } => {
                if response.property_id == prop::LAST_STATUS {
                    let error = state.refusal(
                        "reconcile notification mutes".to_owned(),
                        &response,
                        Some(issued.property),
                    );
                    // Either refusal asserts the state that was asked
                    // for: the entry is already there, or already gone.
                    let benign = if issued.insert {
                        umsh_ulcp::Status::ALREADY.0
                    } else {
                        umsh_ulcp::Status::ITEM_NOT_FOUND.0
                    };
                    if let Some(error) = error
                        && error.status_code != benign
                    {
                        operation_error = Some(error);
                        state.reread(issued.property);
                        remaining.clear();
                    }
                } else {
                    let expected_command = if issued.insert {
                        Cmd::PropInserted
                    } else {
                        Cmd::PropRemoved
                    };
                    if response.property_id != issued.property
                        || response.command != expected_command as u8
                    {
                        state.note_mismatch("reconcile notification mutes".to_owned(), &response);
                        state.reread(issued.property);
                        remaining.clear();
                    }
                }
                if let Some(frame) = state.next_host_mute_operation(remaining) {
                    outbound.push(frame);
                } else {
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::HostFilter {
                issued,
                mut remaining,
            } => {
                if response.property_id == prop::LAST_STATUS {
                    let error = state.refusal(
                        "provision receive filter".to_owned(),
                        &response,
                        Some(prop::HOST_RX_FILTERS),
                    );
                    // Either refusal asserts the state that was asked for:
                    // the entry is already there, or already gone. Anything
                    // else—NOMEM above all—stops the pass.
                    let benign = if issued.insert {
                        umsh_ulcp::Status::ALREADY.0
                    } else {
                        umsh_ulcp::Status::ITEM_NOT_FOUND.0
                    };
                    if let Some(error) = error
                        && error.status_code != benign
                    {
                        operation_error = Some(error);
                        state.reread(prop::HOST_RX_FILTERS);
                        remaining.clear();
                    }
                } else {
                    let expected_command = if issued.insert {
                        Cmd::PropInserted
                    } else {
                        Cmd::PropRemoved
                    };
                    if response.property_id != prop::HOST_RX_FILTERS
                        || response.command != expected_command as u8
                    {
                        state.note_mismatch("provision receive filter".to_owned(), &response);
                        state.reread(prop::HOST_RX_FILTERS);
                        remaining.clear();
                    }
                }
                if let Some(frame) = state.next_host_filter_operation(remaining) {
                    outbound.push(frame);
                } else {
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::QueueDrain => {
                if response.property_id != prop::LAST_STATUS {
                    // Whether the queue drained is unknown, so its count is
                    // read back rather than patched.
                    state.note_mismatch("drain offline queue".to_owned(), &response);
                    state.reread(prop::HOST_RX_QUEUE_COUNT);
                } else {
                    let status_code = reported_status(&response.value);
                    if status_code == umsh_ulcp::Status::OK.0 {
                        // A completed drain leaves the queue empty by
                        // definition; the cached count is patched rather
                        // than re-read, like every other table mutation.
                        state.patch_queue_count(0);
                    } else {
                        operation_error = ulcp_operation_error(
                            "drain offline queue".to_owned(),
                            response.value.as_slice(),
                        );
                    }
                }
                state.refresh_attached_snapshot(None);
            }
            ExpectedResponse::DevGroupInsert(id) => {
                if response.property_id == prop::LAST_STATUS {
                    let error = state.refusal(
                        "insert device group key".to_owned(),
                        &response,
                        Some(prop::DEV_GROUP_KEYS),
                    );
                    // ALREADY is the device saying the group is stored.
                    if let Some(error) = &error
                        && error.status_code == umsh_ulcp::Status::ALREADY.0
                    {
                        state.patch_dev_groups(&id, true);
                        state.refresh_attached_snapshot(None);
                    }
                    operation_error = error;
                } else {
                    if response.property_id != prop::DEV_GROUP_KEYS
                        || response.command != Cmd::PropInserted as u8
                        || response.value != id
                    {
                        // The device confirmed a change to its group table
                        // that this session cannot match to the key it wrote:
                        // firmware that reports groups in a form this
                        // session does not know. The table is read back
                        // rather than patched from a prediction. The save
                        // still follows, because the device carried the
                        // change out and leaving it unsaved would lose it at
                        // the next reset; persisting keeps exactly what the
                        // device reports.
                        state.note_mismatch("insert device group key".to_owned(), &response);
                        state.reread(prop::DEV_GROUP_KEYS);
                    } else {
                        state.patch_dev_groups(&id, true);
                    }
                    if state.has_capability(cap::SAVE) {
                        let tid = state.allocate_tid();
                        state.expected.insert(tid, ExpectedResponse::SaveDevGroups);
                        outbound.push(ulcp_save(tid)?);
                    }
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::DevGroupRemove(id) => {
                if response.property_id == prop::LAST_STATUS {
                    let error = state.refusal(
                        "remove device group key".to_owned(),
                        &response,
                        Some(prop::DEV_GROUP_KEYS),
                    );
                    if let Some(error) = &error
                        && error.status_code == umsh_ulcp::Status::ITEM_NOT_FOUND.0
                    {
                        state.patch_dev_groups(&id, false);
                        state.refresh_attached_snapshot(None);
                    }
                    operation_error = error;
                } else {
                    if response.property_id != prop::DEV_GROUP_KEYS
                        || response.command != Cmd::PropRemoved as u8
                        || response.value != id
                    {
                        // As for the insert: read back, and still persist.
                        state.note_mismatch("remove device group key".to_owned(), &response);
                        state.reread(prop::DEV_GROUP_KEYS);
                    } else {
                        state.patch_dev_groups(&id, false);
                    }
                    if state.has_capability(cap::SAVE) {
                        let tid = state.allocate_tid();
                        state.expected.insert(tid, ExpectedResponse::SaveDevGroups);
                        outbound.push(ulcp_save(tid)?);
                    }
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::SaveDevGroups => {
                if response.property_id != prop::LAST_STATUS
                    || response.command != Cmd::PropIs as u8
                {
                    state.note_mismatch("save device group keys".to_owned(), &response);
                } else if reported_status(&response.value) != 0 {
                    operation_error = ulcp_save_operation_error(
                        "save device group keys".to_owned(),
                        response.value.as_slice(),
                    );
                }
            }
            ExpectedResponse::DevKeyInsert { property, item } => {
                let table = dev_key_table_name(property);
                if response.property_id == prop::LAST_STATUS {
                    let error =
                        state.refusal(format!("insert device {table}"), &response, Some(property));
                    // ALREADY is the device saying the key is stored; keep
                    // the cache truthful even though the operation "failed".
                    if let Some(error) = &error
                        && error.status_code == umsh_ulcp::Status::ALREADY.0
                    {
                        state.patch_dev_keys(property, &item, true);
                        state.refresh_attached_snapshot(None);
                    }
                    operation_error = error;
                } else {
                    if response.property_id != property
                        || response.command != Cmd::PropInserted as u8
                        || response.value != item
                    {
                        // Read back and still persist, as for a device
                        // group.
                        state.note_mismatch(format!("insert device {table}"), &response);
                        state.reread(property);
                    } else {
                        state.patch_dev_keys(property, &item, true);
                    }
                    if state.has_capability(cap::SAVE) {
                        let tid = state.allocate_tid();
                        state
                            .expected
                            .insert(tid, ExpectedResponse::SaveDevKeys { property });
                        outbound.push(ulcp_save(tid)?);
                    }
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::DevKeyRemove { property, item } => {
                let table = dev_key_table_name(property);
                if response.property_id == prop::LAST_STATUS {
                    let error =
                        state.refusal(format!("remove device {table}"), &response, Some(property));
                    // ITEM_NOT_FOUND means the key is not on the device,
                    // which is the state the caller asked for.
                    if let Some(error) = &error
                        && error.status_code == umsh_ulcp::Status::ITEM_NOT_FOUND.0
                    {
                        state.patch_dev_keys(property, &item, false);
                        state.refresh_attached_snapshot(None);
                    }
                    operation_error = error;
                } else {
                    if response.property_id != property
                        || response.command != Cmd::PropRemoved as u8
                        || response.value != item
                    {
                        state.note_mismatch(format!("remove device {table}"), &response);
                        state.reread(property);
                    } else {
                        state.patch_dev_keys(property, &item, false);
                    }
                    if state.has_capability(cap::SAVE) {
                        let tid = state.allocate_tid();
                        state
                            .expected
                            .insert(tid, ExpectedResponse::SaveDevKeys { property });
                        outbound.push(ulcp_save(tid)?);
                    }
                    state.refresh_attached_snapshot(None);
                }
            }
            ExpectedResponse::SaveDevKeys { property } => {
                if response.property_id != prop::LAST_STATUS
                    || response.command != Cmd::PropIs as u8
                {
                    let table = dev_key_table_name(property);
                    state.note_mismatch(format!("save device {table}s"), &response);
                } else if reported_status(&response.value) != 0 {
                    // The live mutation stuck; only persistence failed. The
                    // session stays attached and the caller sees the same
                    // `saved` warning path a failed configuration save uses.
                    let table = dev_key_table_name(property);
                    operation_error = ulcp_save_operation_error(
                        format!("save device {table}s"),
                        response.value.as_slice(),
                    );
                }
            }
            ExpectedResponse::ManagementMultiGet(_) | ExpectedResponse::Properties(_) => {
                return Err(MobileError::UlcpMismatchedResponse);
            }
            ExpectedResponse::ManagementGet(property) => {
                if response.property_id == prop::LAST_STATUS && property != prop::LAST_STATUS {
                    // A refusal is the device's whole answer about this
                    // property. Drop any stale cached value so the session
                    // snapshot agrees with what was just reported.
                    let status_code = reported_status(&response.value);
                    state.responses.remove(&property);
                    state.record_management_answer(MobileMeshManagementAnswerRecord {
                        property_id: property,
                        value: None,
                        status_code: Some(status_code),
                        refusal: refusal(Some(status_code)),
                    });
                } else if response.property_id != property || response.command != Cmd::PropIs as u8
                {
                    // Not an answer this session can record. The property
                    // goes unanswered, which the caller reads as unreadable,
                    // and whatever was cached for it is no longer vouched
                    // for.
                    state.note_mismatch(format!("read property {property}"), &response);
                    state.responses.remove(&property);
                } else {
                    state.responses.insert(property, response.clone());
                    state.apply_property(&response);
                    state.record_management_answer(MobileMeshManagementAnswerRecord {
                        property_id: property,
                        value: Some(response.value.clone()),
                        status_code: None,
                        refusal: refusal(None),
                    });
                }
                state.continue_local_management(&mut outbound)?;
            }
            ExpectedResponse::ManagementSet(property) => {
                if response.property_id == prop::LAST_STATUS && property != prop::LAST_STATUS {
                    // A refused write leaves the device holding whatever it
                    // held. The answer records the refusal and the run
                    // continues—the caller decides per property, like the
                    // mesh path.
                    let status_code = reported_status(&response.value);
                    state.record_management_answer(MobileMeshManagementAnswerRecord {
                        property_id: property,
                        value: None,
                        status_code: Some(status_code),
                        refusal: refusal(Some(status_code)),
                    });
                } else if response.property_id != property || response.command != Cmd::PropIs as u8
                {
                    // The write was carried out, but what the device holds
                    // now is not something this session can read: no answer
                    // for the caller, and no cached value to stand in for it.
                    state.note_mismatch(format!("set property {property}"), &response);
                    state.responses.remove(&property);
                } else {
                    // The echo is the device's authoritative value, whatever
                    // was written—see the ConfigurationProperty arm.
                    state.responses.insert(property, response.clone());
                    state.apply_property(&response);
                    state.record_management_answer(MobileMeshManagementAnswerRecord {
                        property_id: property,
                        value: Some(response.value.clone()),
                        status_code: None,
                        refusal: refusal(None),
                    });
                }
                state.continue_local_management(&mut outbound)?;
            }
            ExpectedResponse::ManagementItem(property) => {
                if response.property_id == prop::LAST_STATUS && property != prop::LAST_STATUS {
                    // A refused insert or remove leaves the table as it
                    // was. Recorded as that property's answer, like a
                    // refused write, so a caller learns which of NOMEM,
                    // INVALID_ARGUMENT, and UNIMPLEMENTED it got: the
                    // last of those is the cue to try a weaker security
                    // mode.
                    let status_code = reported_status(&response.value);
                    state.record_management_answer(MobileMeshManagementAnswerRecord {
                        property_id: property,
                        value: None,
                        status_code: Some(status_code),
                        refusal: refusal(Some(status_code)),
                    });
                } else if response.property_id != property
                    || !matches!(
                        Cmd::from_u8(response.command),
                        Some(Cmd::PropInserted) | Some(Cmd::PropRemoved)
                    )
                {
                    // The item was changed; which item the device reports
                    // is not something this session can read. Unanswered,
                    // like a read that came back in an unknown form.
                    state.note_mismatch(format!("edit property {property}"), &response);
                } else {
                    // The item the device reports, which for an insert
                    // is the reported form: a credential never comes
                    // back. Deliberately not folded into `responses`,
                    // which caches whole values.
                    state.record_management_answer(MobileMeshManagementAnswerRecord {
                        property_id: property,
                        value: Some(response.value.clone()),
                        status_code: None,
                        refusal: refusal(None),
                    });
                }
                state.continue_local_management(&mut outbound)?;
            }
            // Both are answered by a status and nothing else, and both
            // are the whole of the operation that issued them.
            expected @ (ExpectedResponse::ManagementSave
            | ExpectedResponse::ManagementAnnounce
            | ExpectedResponse::ManagementDfu) => {
                if response.property_id != prop::LAST_STATUS
                    || response.command != Cmd::PropIs as u8
                {
                    // The command's outcome is unknown, and the completion
                    // says so by carrying no status.
                    let operation = if matches!(expected, ExpectedResponse::ManagementSave) {
                        "save device configuration"
                    } else if matches!(expected, ExpectedResponse::ManagementDfu) {
                        "enter DFU"
                    } else {
                        "send announcement"
                    };
                    state.note_mismatch(operation.to_owned(), &response);
                } else {
                    let status_code = reported_status(&response.value);
                    if let Some(op) = state.management.as_mut() {
                        op.command_status = Some(status_code);
                    }
                }
                state.continue_local_management(&mut outbound)?;
            }
        }

        state.continue_after_answer(&mut outbound)?;
        let mut update =
            state.update_with(outbound, Vec::new(), raw_transmit_result, operation_error);
        update.completed_control_transaction = completed_control;
        Ok(update)
    }

    /// Invalidate all outstanding transactions for a disconnected transport.
    pub fn reset(&self) -> UlcpSessionUpdateRecord {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let generation = state.generation.wrapping_add(1);
        *state = UlcpSessionState {
            generation,
            mode: self.mode,
            lazy_inspection: self.lazy_inspection,
            ..UlcpSessionState::default()
        };
        state.update(Vec::new())
    }

    /// Abandon raw transactions the caller stopped waiting for: their
    /// writes failed locally, or the radio never reported them. A late
    /// answer is refused as unexpected, and the identifier is not reused
    /// while another is free. The attachment and all non-raw session state
    /// remain intact.
    pub fn abandon_raw_transmits(&self, transaction_ids: Vec<u8>) -> UlcpSessionUpdateRecord {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for tid in transaction_ids {
            if matches!(
                state.expected.get(&tid),
                Some(ExpectedResponse::RawTransmit)
            ) {
                state.expected.remove(&tid);
                state.abandoned_tids.retain(|&abandoned| abandoned != tid);
                state.abandoned_tids.push_back(tid);
            }
        }
        state.update(Vec::new())
    }
}

impl MobileUlcpSession {
    /// [`Self::configure_device`], also leaving out what `unreadable` names
    /// as the session itself would leave out an unreadable property.
    ///
    /// A caller that filled what an earlier read could not answer with
    /// placeholders passes that read's unreadable list here, so a
    /// property that has since become readable is not written with a
    /// placeholder: the writes stay the ones the caller planned.
    pub(crate) fn configure_device_as_read(
        &self,
        configuration: UlcpDeviceConfigRecord,
        unreadable: &[u32],
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.require_idle_attach()?;
        let capabilities = DeviceCapabilities::read(&state)?;
        validate_radio_settings(&configuration.radio, capabilities)?;
        let device_values = validate_device_settings(&configuration, capabilities)?;

        state.expected.clear();
        let values = writable(
            configuration_values(configuration.radio, device_values),
            unreadable,
        );
        state.configuration_queue = state.writable(values);
        let mut outbound = Vec::new();
        state.start_configuration(&mut outbound)?;
        Ok(state.update(outbound))
    }

    fn with_mode(mode: UlcpAttachMode) -> Self {
        Self {
            inner: Mutex::new(UlcpSessionState {
                mode,
                ..UlcpSessionState::default()
            }),
            mode,
            lazy_inspection: false,
        }
    }

    /// Add one key to a device-domain public-key table.
    fn insert_device_key(
        &self,
        capability: u32,
        property: u32,
        public_key: Vec<u8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let public_key: [u8; 32] = public_key
            .try_into()
            .map_err(|_| MobileError::InvalidPublicKeyLength)?;
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_device_domain_operation(capability)?;
        let tid = state.allocate_tid();
        state.expected.insert(
            tid,
            ExpectedResponse::DevKeyInsert {
                property,
                item: public_key.to_vec(),
            },
        );
        let frame = ulcp_prop_insert(tid, property, &public_key)?;
        Ok(state.update(vec![frame]))
    }

    /// Take one key out of a device-domain public-key table.
    fn remove_device_key(
        &self,
        capability: u32,
        property: u32,
        public_key: Vec<u8>,
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        let public_key: [u8; 32] = public_key
            .try_into()
            .map_err(|_| MobileError::InvalidPublicKeyLength)?;
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        state.begin_device_domain_operation(capability)?;
        let tid = state.allocate_tid();
        state.expected.insert(
            tid,
            ExpectedResponse::DevKeyRemove {
                property,
                item: public_key.to_vec(),
            },
        );
        let frame = ulcp_prop_remove(tid, property, &public_key)?;
        Ok(state.update(vec![frame]))
    }
}

/// Whether the attach can do without this one of the properties it reads
/// first: a device with no name, no battery, no identity to report, or no
/// host domain still attaches.
fn optional_initial_property(property: u32) -> bool {
    matches!(
        property,
        prop::DEV_KEY | prop::DEV_NAME | prop::BATTERY | prop::HOST_KEY
    )
}

/// What a device-domain key table holds, for the operation names an error
/// carries.
fn dev_key_table_name(property: u32) -> &'static str {
    match property {
        prop::DEV_ADMINS => "administrator",
        _ => "peer",
    }
}

impl UlcpSessionState {
    /// The next transaction identifier that is free outright: no
    /// outstanding exchange is using it, and no late answer may still come
    /// on it.
    fn free_tid(&mut self) -> Option<u8> {
        (0..frame::TID_MAX).find_map(|_| {
            let tid = self.tids.allocate();
            (!self.expected.contains_key(&tid) && !self.abandoned_tids.contains(&tid))
                .then_some(tid)
        })
    }

    /// An identifier for the next request of a round of reads: one free
    /// outright, or for the round's first request any not in use, so a
    /// round always asks something. `None` ends the round; what is left
    /// goes in the next.
    fn round_tid(&mut self, first: bool) -> Result<Option<u8>, MobileError> {
        if let Some(tid) = self.free_tid() {
            return Ok(Some(tid));
        }
        if first {
            return self.allocate_unused_tid().map(Some);
        }
        Ok(None)
    }

    /// The next transaction identifier no outstanding exchange is using.
    /// One free outright comes first; with none, the longest-abandoned;
    /// with nothing free at all, the next in the cycle, in use or not. A
    /// request that can run beside another exchange uses
    /// `allocate_unused_tid`, which refuses rather than reuse one.
    fn allocate_tid(&mut self) -> u8 {
        if let Some(tid) = self.free_tid() {
            return tid;
        }
        if let Some(index) = self
            .abandoned_tids
            .iter()
            .position(|tid| !self.expected.contains_key(tid))
            && let Some(tid) = self.abandoned_tids.remove(index)
        {
            return tid;
        }
        self.tids.allocate()
    }

    /// Ask for the next round of queued reads: one request per entry, as
    /// many as there are free identifiers. A round goes out only once the
    /// last is answered. It passes over an identifier whose late answer
    /// may still come, so a round is smaller while one is abandoned, but
    /// it always asks at least one thing.
    fn issue_reads(&mut self, outbound: &mut Vec<Vec<u8>>) -> Result<(), MobileError> {
        for index in 0..usize::from(frame::TID_MAX) {
            if self.read_queue.is_empty() {
                break;
            }
            let Some(tid) = self.round_tid(index == 0)? else {
                break;
            };
            let Some(keys) = self.read_queue.pop_front() else {
                break;
            };
            outbound.push(if let [key] = keys[..] {
                self.expected.insert(tid, ExpectedResponse::Property(key));
                ulcp_prop_get(tid, key)?
            } else {
                let request = ulcp_prop_multi_get(tid, &keys)?;
                self.expected
                    .insert(tid, ExpectedResponse::Properties(keys));
                request
            });
        }
        Ok(())
    }

    /// File what the device answered to a read of `property`, returning
    /// the error a refusal reports.
    fn file_read(
        &mut self,
        property: u32,
        response: &UlcpPropertyFrameRecord,
    ) -> Option<UlcpOperationErrorRecord> {
        let mut operation_error = None;
        if response.property_id == prop::LAST_STATUS && property != prop::LAST_STATUS {
            // A capability-gated property the device declines is one
            // unknown setting, not an unusable device: drop any value
            // cached from an earlier read so the reduction reports it
            // as unreadable, and carry on with the rest of the queue.
            let expected_property = matches!(
                self.stage,
                SessionStage::Inspection | SessionStage::Refreshing
            );
            if expected_property {
                self.responses.remove(&property);
            } else {
                operation_error = self.refusal(format!("read property {property}"), response, None);
                let optional =
                    self.stage == SessionStage::Initial && optional_initial_property(property);
                self.stage_failure_pending |= !optional;
                if self.stage == SessionStage::Initial
                    && property == prop::HOST_KEY
                    && operation_error.is_some()
                {
                    self.host_key_unsupported = true;
                }
            }
        } else if response.property_id != property || response.command != Cmd::PropIs as u8 {
            // An answer to this request that is not about this
            // property, or not a whole value: nothing the cache can
            // file. Handled like a refusal—the property is unreadable
            // by this session and the read carries on—rather than
            // read again, since what was just read is what could not
            // be used. Attaching is the exception: without the
            // properties the handshake is built on there is nothing
            // to attach to, which is what a refusal there reports too.
            self.responses.remove(&property);
            if self.stage == SessionStage::Initial {
                self.note_mismatch(format!("read property {property}"), response);
                self.stage_failure_pending |= !optional_initial_property(property);
            }
        } else {
            self.responses.insert(property, response.clone());
            self.apply_property(response);
        }
        operation_error
    }

    /// File a synchronizing multi-get's answers, each as the `CMD_PROP_IS`
    /// a lone get of its key would have drawn: the value, or
    /// `PROP_LAST_STATUS` carrying the refusal. Only the first refusal's
    /// error is reported, as only the first mismatch is.
    fn consume_property_reads(
        &mut self,
        tid: u8,
        reply: &[u8],
        keys: &[u32],
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        self.expected.remove(&tid);
        let read = read_multi_get_reply(keys, reply);
        let mut operation_error = None;
        for (key, answer) in read.answers {
            let (property_id, value) = match answer {
                umsh_ulcp::reply::Answer::Value(value) => (key, value.to_vec()),
                umsh_ulcp::reply::Answer::Refused(status) => {
                    let mut value = [0u8; pui::MAX_LEN];
                    let len = pui::encode(status.0, &mut value)
                        .map_err(|_| MobileError::InvalidUlcpFrame)?;
                    (prop::LAST_STATUS, value[..len].to_vec())
                }
            };
            let response = UlcpPropertyFrameRecord {
                transaction_id: tid,
                command: Cmd::PropIs as u8,
                property_id,
                value,
            };
            let error = self.file_read(key, &response);
            operation_error = operation_error.or(error);
        }
        for keys in read.retry.into_iter().rev() {
            self.read_queue.push_front(keys);
        }
        let mut outbound = Vec::new();
        self.continue_after_answer(&mut outbound)?;
        Ok(self.update_with(outbound, Vec::new(), None, operation_error))
    }

    /// Move on once every answer the current round is waiting for is in:
    /// past a failed stage, or on to the stage's next round.
    fn continue_after_answer(&mut self, outbound: &mut Vec<Vec<u8>>) -> Result<(), MobileError> {
        if !self.expected.is_empty() {
            return Ok(());
        }
        if self.stage_failure_pending {
            self.stage_failure_pending = false;
            self.recover_from_operation_failure(outbound)?;
        } else {
            self.advance_completed_stage(outbound)?;
        }
        self.start_rereads(outbound)
    }

    fn phase(&self) -> UlcpSessionPhase {
        match self.stage {
            SessionStage::Idle => UlcpSessionPhase::Idle,
            SessionStage::Initial | SessionStage::Inspection | SessionStage::Saving => {
                UlcpSessionPhase::Synchronizing
            }
            // A refresh deliberately preserves the attached phase so live UI
            // does not disappear while fresh authoritative values are read.
            SessionStage::Refreshing => UlcpSessionPhase::Attached,
            SessionStage::AwaitingHost => UlcpSessionPhase::AwaitingHost,
            SessionStage::Claiming => UlcpSessionPhase::Claiming,
            SessionStage::Configuring | SessionStage::SavingConfiguration => {
                UlcpSessionPhase::Configuring
            }
            SessionStage::Attached => UlcpSessionPhase::Attached,
            SessionStage::Releasing => UlcpSessionPhase::Releasing,
        }
    }

    fn ownership(&self) -> UlcpHostOwnership {
        if self.host_key_unsupported {
            return UlcpHostOwnership::Unsupported;
        }
        let Some(radio_key) = self.radio_host_key.as_deref() else {
            return UlcpHostOwnership::Unknown;
        };
        if radio_key.is_empty() {
            return UlcpHostOwnership::Unclaimed;
        }
        match self.selected_host_key {
            None => UlcpHostOwnership::LocalIdentityUnavailable,
            Some(selected) if radio_key == selected => UlcpHostOwnership::Ours,
            Some(_) => UlcpHostOwnership::OtherHost,
        }
    }

    fn update(&mut self, outbound_frames: Vec<Vec<u8>>) -> UlcpSessionUpdateRecord {
        self.update_with(outbound_frames, Vec::new(), None, None)
    }

    fn update_with_received(
        &mut self,
        received_frames: Vec<UlcpReceivedFrameRecord>,
    ) -> UlcpSessionUpdateRecord {
        self.update_with(Vec::new(), received_frames, None, None)
    }

    fn update_with(
        &mut self,
        outbound_frames: Vec<Vec<u8>>,
        received_frames: Vec<UlcpReceivedFrameRecord>,
        raw_transmit_result: Option<UlcpRawTransmitResultRecord>,
        operation_error: Option<UlcpOperationErrorRecord>,
    ) -> UlcpSessionUpdateRecord {
        let raw_transmit_pending = self
            .expected
            .values()
            .any(|expected| matches!(expected, ExpectedResponse::RawTransmit));
        // Reported once the control plane has settled: nothing outstanding
        // but raw transmits, which run alongside a management exchange and
        // complete on their own. That is when the operation the answer
        // belonged to is over, read-back included.
        let control_plane_settled = self
            .expected
            .values()
            .all(|expected| matches!(expected, ExpectedResponse::RawTransmit));
        let mismatched_response = if control_plane_settled {
            self.pending_mismatch.take()
        } else {
            None
        };
        UlcpSessionUpdateRecord {
            outbound_frames,
            received_frames,
            snapshot: UlcpSessionSnapshotRecord {
                generation: self.generation,
                phase: self.phase(),
                host_ownership: self.ownership(),
                device_key: self.device_key.clone(),
                device_name: self.device_name.clone(),
                // Taken, not cloned: reported once, on the update that
                // actually carries a new measurement.
                battery: self.battery.take(),
                alert: self.alert,
                time: self.time.take(),
                gnss: self.gnss.as_ref().map(gnss_record),
                provisioning: self.provisioning.clone(),
            },
            waiting_for_responses: !self.expected.is_empty(),
            pending_control_transactions: self
                .expected
                .iter()
                .filter_map(|(&tid, expected)| {
                    (!matches!(expected, ExpectedResponse::RawTransmit)).then_some(tid)
                })
                .collect(),
            completed_control_transaction: None,
            raw_transmit_pending,
            raw_transmit_started_transaction_id: None,
            raw_transmit_result,
            operation_error,
            mismatched_response,
            // Taken, like the battery: a completion is reported on the
            // one update that carries it.
            management_event: self.management_event.take(),
            pushed_properties: std::mem::take(&mut self.pushed_properties),
        }
    }

    /// Fold one property value into the session snapshot.
    ///
    /// Infallible on purpose. Most of these arrive unsolicited, so a value
    /// this session cannot read—a newer firmware's encoding, a field it
    /// has outgrown—would otherwise cost the whole link on every push. A
    /// value's shape is the sender's obligation; what a receiver owes is
    /// to report that one field as unknown and keep the rest.
    fn apply_property(&mut self, response: &UlcpPropertyFrameRecord) {
        if response.command != Cmd::PropIs as u8 {
            // Insert/remove notifications are valid protocol frames, but none
            // of the mobile snapshot fields are multi-value payloads.
            return;
        }
        match response.property_id {
            prop::DEV_KEY => {
                // A key of any other length names no identity this phone
                // can address, which is what an absent key says too.
                self.device_key =
                    (response.value.len() == items::PUBLIC_KEY_LEN).then(|| response.value.clone());
            }
            prop::DEV_NAME => {
                let name = String::from_utf8_lossy(&response.value);
                self.device_name = (!name.is_empty()).then(|| name.into_owned());
            }
            prop::BATTERY => {
                // An unreadable snapshot is reported as one with nothing
                // known in it: the spec forbids carrying an earlier
                // reading forward in place of a field this one lacks.
                self.battery = Some(inspect_ulcp_battery(response.value.clone()).unwrap_or(
                    UlcpBatteryRecord {
                        percentage: None,
                        voltage_mv: None,
                        charge_state: None,
                    },
                ));
            }
            prop::ALERT => {
                // Arrives both as the answer to a write and unsolicited,
                // when the radio ends the alert itself. A state this phone
                // does not know is reported as unknown.
                self.alert = inspect_ulcp_alert(response.value.clone()).ok();
            }
            prop::TIME => {
                // Announced when the clock goes from unknown to known and
                // whenever it steps, which is how a phone learns the
                // device found the time on its own. An unreadable clock
                // is simply not reported.
                if let Ok(epoch_seconds) = decode_optional(&response.value, decode_u32) {
                    self.time = Some(UlcpTimeRecord { epoch_seconds });
                }
            }
            key if umsh_ulcp::gnss::is_positioning_property(key) => {
                // Read or announced, indifferently: a device is meant to
                // announce only the fix indicator and leave a position to
                // be sampled, but one that volunteers a position anyway is
                // carrying the value a read would have returned, so this
                // takes it. Folding rather than replacing is what lets a
                // single property arrive without erasing the others.
                let gnss = self.gnss.get_or_insert(GnssSnapshot::SEARCHING);
                if gnss.absorb(key, &response.value).is_err() {
                    // Folding in the empty value clears whichever field
                    // this property describes, so an unreadable position
                    // reads as no position rather than the last one. The
                    // fix and the satellite count have no empty form, and
                    // keep what they held.
                    let _ = gnss.absorb(key, &[]);
                }
            }
            prop::HOST_KEY => {
                // A key this session cannot read leaves ownership unknown,
                // which is a question for the user rather than a fault.
                let readable =
                    response.value.is_empty() || response.value.len() == items::PUBLIC_KEY_LEN;
                self.radio_host_key = readable.then(|| response.value.clone());
            }
            _ => {}
        }
    }

    /// Whether synchronization may proceed straight to inspection without
    /// pausing for the user to decide about host ownership.
    ///
    /// A tethered session must pause: it is about to become the radio's
    /// host, and taking a radio from another phone is a decision only the
    /// user can make. An administrative session never claims anything, so
    /// there is no decision to pause for—whose radio this is stays worth
    /// reporting, but only as information.
    fn attaches_without_host_decision(&self) -> bool {
        self.mode == UlcpAttachMode::Administrative
            || matches!(
                self.ownership(),
                UlcpHostOwnership::Ours | UlcpHostOwnership::Unsupported
            )
    }

    /// Gate a device-domain mutation: attached, no other operation in
    /// flight, and the device advertising whatever capability puts the
    /// table being written within reach.
    fn begin_device_domain_operation(&mut self, capability: u32) -> Result<(), MobileError> {
        if self.stage != SessionStage::Attached || !self.expected.is_empty() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        if !self.has_capability(capability) {
            return Err(MobileError::InvalidUlcpFrame);
        }
        Ok(())
    }

    /// Gate a local management operation: attached, nothing else in
    /// flight. One operation at a time is the same discipline the mesh
    /// path enforces, and what lets a completion be attributed to the one
    /// operation that could have produced it.
    ///
    /// Raw PHY transmissions are not "something else": a tethered radio
    /// carries mesh traffic continuously, each exchange is matched by its
    /// own transaction, and a settings screen that could only work on a
    /// quiet mesh would rarely work at all.
    fn begin_local_management(&mut self) -> Result<(), MobileError> {
        if self.management.is_some() {
            return Err(MobileError::InvalidUlcpFrame);
        }
        self.require_idle_attach()
    }

    /// Refuse to start an exchange over one still outstanding. Raw
    /// transmits run alongside and do not count. Starting anyway would
    /// abandon the outstanding exchange: its answer would match nothing,
    /// and its caller would wait for good.
    fn require_idle_attach(&self) -> Result<(), MobileError> {
        let busy = self
            .expected
            .values()
            .any(|expected| !matches!(expected, ExpectedResponse::RawTransmit));
        if self.stage != SessionStage::Attached || busy {
            return Err(MobileError::InvalidUlcpFrame);
        }
        Ok(())
    }

    /// A transaction identifier no outstanding exchange is using, or an
    /// error when every one is. For requests that can run beside another
    /// exchange: a raw transmit, a management round, an alert or time
    /// write sent while a read round is out.
    fn allocate_unused_tid(&mut self) -> Result<u8, MobileError> {
        let tid = self.allocate_tid();
        if self.expected.contains_key(&tid) {
            return Err(MobileError::InvalidUlcpFrame);
        }
        Ok(tid)
    }

    /// Record one answer for the local management operation in flight.
    fn record_management_answer(&mut self, answer: MobileMeshManagementAnswerRecord) {
        if let Some(op) = self.management.as_mut() {
            op.answers.push(answer);
        }
    }

    /// Issue the next round of the local management operation, or complete
    /// it. Called at the start of the operation and each time one of its
    /// answers arrives; does nothing while any of them remain outstanding.
    fn continue_local_management(
        &mut self,
        outbound: &mut Vec<Vec<u8>>,
    ) -> Result<(), MobileError> {
        if self.expected.values().any(ExpectedResponse::is_management) {
            return Ok(());
        }
        let Some(mut op) = self.management.take() else {
            return Ok(());
        };
        if let Some((property, value)) = op.write_queue.pop_front() {
            // One write at a time: the plan's order is load-bearing (the
            // PHY bracket), and a device applies what it is asked in the
            // order asked only if it is asked in that order.
            let tid = self.allocate_unused_tid()?;
            self.expected
                .insert(tid, ExpectedResponse::ManagementSet(property));
            outbound.push(ulcp_prop_set(tid, property, value)?);
            self.management = Some(op);
        } else if let Some((property, mutation, value)) = op.item_queue.pop_front() {
            let tid = self.allocate_unused_tid()?;
            self.expected
                .insert(tid, ExpectedResponse::ManagementItem(property));
            outbound.push(match mutation {
                UlcpItemMutation::Insert => ulcp_prop_insert(tid, property, &value)?,
                UlcpItemMutation::Remove => ulcp_prop_remove(tid, property, &value)?,
            });
            self.management = Some(op);
        } else if !op.fetch_queue.is_empty() {
            let budget = usize::from(frame::TID_MAX).saturating_sub(self.expected.len());
            for index in 0..budget {
                if op.fetch_queue.is_empty() {
                    break;
                }
                let Some(tid) = self.round_tid(index == 0)? else {
                    break;
                };
                let Some(keys) = op.fetch_queue.pop_front() else {
                    break;
                };
                outbound.push(if let [key] = keys[..] {
                    self.expected
                        .insert(tid, ExpectedResponse::ManagementGet(key));
                    ulcp_prop_get(tid, key)?
                } else {
                    let request = ulcp_prop_multi_get(tid, &keys)?;
                    self.expected
                        .insert(tid, ExpectedResponse::ManagementMultiGet(keys));
                    request
                });
            }
            self.management = Some(op);
        } else {
            self.management_event = Some(UlcpLocalManagementEventRecord {
                answers: op.answers,
                status_code: op.command_status,
                refusal: refusal(op.command_status),
            });
            self.refresh_attached_snapshot(None);
        }
        Ok(())
    }

    /// Record a management multi-get's answers ([`read_multi_get_reply`]).
    /// Statuses occupy the position of the property they answer,
    /// including empty successful readings.
    fn consume_management_multi(
        &mut self,
        tid: u8,
        reply: &[u8],
        keys: &[u32],
    ) -> Result<UlcpSessionUpdateRecord, MobileError> {
        self.expected.remove(&tid);
        let read = read_multi_get_reply(keys, reply);
        for (key, answer) in read.answers {
            self.record_multi_answer(key, answer);
        }
        if let Some(op) = self.management.as_mut() {
            for keys in read.retry.into_iter().rev() {
                op.fetch_queue.push_front(keys);
            }
        }
        let mut outbound = Vec::new();
        self.continue_local_management(&mut outbound)?;
        Ok(self.update(outbound))
    }

    /// File one position of a multi-property answer: into the cache, and
    /// into the management operation's answers.
    fn record_multi_answer(&mut self, key: u32, answer: umsh_ulcp::reply::Answer<'_>) {
        let record = match answer {
            umsh_ulcp::reply::Answer::Value(value) => {
                let property = ulcp_property_record(key, value.to_vec());
                self.apply_property(&property);
                self.responses.insert(key, property);
                MobileMeshManagementAnswerRecord {
                    property_id: key,
                    value: Some(value.to_vec()),
                    status_code: None,
                    refusal: refusal(None),
                }
            }
            umsh_ulcp::reply::Answer::Refused(status) => {
                self.responses.remove(&key);
                MobileMeshManagementAnswerRecord {
                    property_id: key,
                    value: None,
                    status_code: Some(status.0),
                    refusal: refusal(Some(status.0)),
                }
            }
        };
        self.record_management_answer(record);
    }

    /// Queue the next host group-key insert, if any remain. The cached
    /// digest is updated as each key is accepted.
    fn next_host_group_insert(&mut self, mut remaining: VecDeque<Vec<u8>>) -> Option<Vec<u8>> {
        let key = remaining.pop_front()?;
        let tid = self.allocate_tid();
        let frame = ulcp_prop_insert(tid, prop::HOST_GROUP_KEYS, &key).ok()?;
        self.expected
            .insert(tid, ExpectedResponse::HostGroupInsert(remaining));
        if let Ok(id) = dev_short_group_id(&key) {
            self.push_host_short_group_id(&id);
        }
        Some(frame)
    }

    /// Issue the next step of a host peer-key reconciliation: removals
    /// first, then inserts, one frame at a time. The cached digest is
    /// patched as each frame is issued, matching the group machinery.
    fn next_host_peer_operation(
        &mut self,
        mut removals: VecDeque<Vec<u8>>,
        mut inserts: VecDeque<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        if let Some(selector) = removals.pop_front() {
            let tid = self.allocate_tid();
            let frame = ulcp_prop_remove(tid, prop::HOST_PEER_KEYS, &selector).ok()?;
            self.patch_host_peer_digest(&selector, false);
            self.expected
                .insert(tid, ExpectedResponse::HostPeerRemove { removals, inserts });
            return Some(frame);
        }
        let entry = inserts.pop_front()?;
        let tid = self.allocate_tid();
        let frame = ulcp_prop_insert(tid, prop::HOST_PEER_KEYS, &entry).ok()?;
        self.patch_host_peer_digest(&entry[..items::PUBLIC_KEY_LEN], true);
        self.expected
            .insert(tid, ExpectedResponse::HostPeerInsert(inserts));
        Some(frame)
    }

    /// Issue the next step of a mute reconciliation, one frame at a time,
    /// patching the cached table as each frame goes out.
    fn next_host_mute_operation(&mut self, mut steps: VecDeque<HostMuteStep>) -> Option<Vec<u8>> {
        let issued = steps.pop_front()?;
        let tid = self.allocate_tid();
        let frame = if issued.insert {
            ulcp_prop_insert(tid, issued.property, &issued.item).ok()?
        } else {
            ulcp_prop_remove(tid, issued.property, &issued.item).ok()?
        };
        self.patch_item_table(issued.property, &issued.item, issued.insert);
        self.expected.insert(
            tid,
            ExpectedResponse::HostMute {
                issued,
                remaining: steps,
            },
        );
        Some(frame)
    }

    /// Issue the next step of a receive-filter reconciliation, one
    /// frame at a time, patching the cached table as each frame goes out.
    fn next_host_filter_operation(
        &mut self,
        mut steps: VecDeque<HostFilterStep>,
    ) -> Option<Vec<u8>> {
        let issued = steps.pop_front()?;
        let tid = self.allocate_tid();
        let frame = if issued.insert {
            ulcp_prop_insert(tid, prop::HOST_RX_FILTERS, &issued.item).ok()?
        } else {
            ulcp_prop_remove(tid, prop::HOST_RX_FILTERS, &issued.item).ok()?
        };
        self.patch_prefixed_table(prop::HOST_RX_FILTERS, &issued.item, issued.insert);
        self.expected.insert(
            tid,
            ExpectedResponse::HostFilter {
                issued,
                remaining: steps,
            },
        );
        Some(frame)
    }

    /// Patch one item in or out of a cached table whose items carry a
    /// length prefix. Items after a malformed prefix are dropped from the
    /// cache, as they are from every count read from it.
    fn patch_prefixed_table(&mut self, property: u32, item: &[u8], present: bool) {
        let entry = self
            .responses
            .entry(property)
            .or_insert_with(|| UlcpPropertyFrameRecord {
                transaction_id: frame::TID_UNSOLICITED,
                command: Cmd::PropIs as u8,
                property_id: property,
                value: Vec::new(),
            });
        let mut kept: Vec<&[u8]> = items::prefixed_items(&entry.value)
            .map_while(Result::ok)
            .filter(|existing| *existing != item)
            .collect();
        if present {
            kept.push(item);
        }
        let mut value = Vec::with_capacity(entry.value.len() + item.len() + 1);
        for existing in kept {
            // A PUI length prefix is at most five octets.
            let mut prefixed = vec![0u8; existing.len() + 5];
            if let Ok(length) = items::encode_prefixed_item(existing, &mut prefixed) {
                value.extend_from_slice(&prefixed[..length]);
            }
        }
        entry.value = value;
    }

    /// Patch one item in or out of a cached table whose items are their
    /// own digest.
    fn patch_item_table(&mut self, property: u32, item: &[u8], present: bool) {
        let entry = self
            .responses
            .entry(property)
            .or_insert_with(|| UlcpPropertyFrameRecord {
                transaction_id: frame::TID_UNSOLICITED,
                command: Cmd::PropIs as u8,
                property_id: property,
                value: Vec::new(),
            });
        let mut value = Vec::with_capacity(entry.value.len() + item.len());
        let mut found = false;
        for chunk in entry.value.chunks(item.len()) {
            if chunk == item {
                found = true;
                if !present {
                    continue;
                }
            }
            value.extend_from_slice(chunk);
        }
        if present && !found {
            value.extend_from_slice(item);
        }
        entry.value = value;
    }

    /// Patch one public key in or out of the cached `PROP_HOST_PEER_KEYS`
    /// digest.
    fn patch_host_peer_digest(&mut self, public_key: &[u8], present: bool) {
        let entry = self
            .responses
            .entry(prop::HOST_PEER_KEYS)
            .or_insert_with(|| UlcpPropertyFrameRecord {
                transaction_id: frame::TID_UNSOLICITED,
                command: Cmd::PropIs as u8,
                property_id: prop::HOST_PEER_KEYS,
                value: Vec::new(),
            });
        let mut value = Vec::with_capacity(entry.value.len() + public_key.len());
        let mut found = false;
        for chunk in entry.value.chunks(items::PUBLIC_KEY_LEN) {
            if chunk == public_key {
                found = true;
                if !present {
                    continue;
                }
            }
            value.extend_from_slice(chunk);
        }
        if present && !found {
            value.extend_from_slice(public_key);
        }
        entry.value = value;
    }

    /// Replace the cached `PROP_HOST_GROUP_KEYS` digest wholesale.
    fn set_host_short_group_ids(&mut self, ids: &[Vec<u8>]) {
        let value = ids.concat();
        self.host_group_entry().value = value;
    }

    fn push_host_short_group_id(&mut self, id: &[u8]) {
        let entry = self.host_group_entry();
        if !entry
            .value
            .chunks(items::SHORT_GROUP_ID_LEN)
            .any(|c| c == id)
        {
            entry.value.extend_from_slice(id);
        }
    }

    fn host_group_entry(&mut self) -> &mut UlcpPropertyFrameRecord {
        self.responses
            .entry(prop::HOST_GROUP_KEYS)
            .or_insert_with(|| UlcpPropertyFrameRecord {
                transaction_id: frame::TID_UNSOLICITED,
                command: Cmd::PropIs as u8,
                property_id: prop::HOST_GROUP_KEYS,
                value: Vec::new(),
            })
    }

    /// Patch the cached `PROP_DEV_GROUP_KEYS` digest after a confirmed
    /// mutation. The cached value is a list of short group IDs, so this
    /// tracks those rather than key material.
    /// Overwrite the cached inbound-queue count after a completed drain.
    fn patch_queue_count(&mut self, count: u16) {
        self.responses.insert(
            prop::HOST_RX_QUEUE_COUNT,
            UlcpPropertyFrameRecord {
                transaction_id: frame::TID_UNSOLICITED,
                command: Cmd::PropIs as u8,
                property_id: prop::HOST_RX_QUEUE_COUNT,
                value: count.to_le_bytes().to_vec(),
            },
        );
    }

    fn patch_dev_groups(&mut self, id: &[u8], present: bool) {
        let entry = self
            .responses
            .entry(prop::DEV_GROUP_KEYS)
            .or_insert_with(|| UlcpPropertyFrameRecord {
                transaction_id: frame::TID_UNSOLICITED,
                command: Cmd::PropIs as u8,
                property_id: prop::DEV_GROUP_KEYS,
                value: Vec::new(),
            });
        let mut value = Vec::with_capacity(entry.value.len() + id.len());
        let mut found = false;
        for chunk in entry.value.chunks(items::SHORT_GROUP_ID_LEN) {
            if chunk == id {
                found = true;
                if !present {
                    continue;
                }
            }
            value.extend_from_slice(chunk);
        }
        if present && !found {
            value.extend_from_slice(id);
        }
        entry.value = value;
    }

    /// Patch a cached device-domain public-key table after a confirmed
    /// mutation, keeping it lossless without a round-trip re-read.
    fn patch_dev_keys(&mut self, property: u32, key: &[u8], present: bool) {
        let entry = self
            .responses
            .entry(property)
            .or_insert_with(|| UlcpPropertyFrameRecord {
                transaction_id: frame::TID_UNSOLICITED,
                command: Cmd::PropIs as u8,
                property_id: property,
                value: Vec::new(),
            });
        let mut value = Vec::with_capacity(entry.value.len() + key.len());
        let mut found = false;
        for chunk in entry.value.chunks(items::PUBLIC_KEY_LEN) {
            if chunk == key {
                found = true;
                if !present {
                    continue;
                }
            }
            value.extend_from_slice(chunk);
        }
        if present && !found {
            value.extend_from_slice(key);
        }
        entry.value = value;
    }

    /// The removals, then the inserts, that make the entries of
    /// `PROP_HOST_RX_FILTERS` selected by `manages` equal `desired`.
    /// Removals come first so a full table can be reshaped without
    /// transiently overflowing it. Entries `manages` does not select stay.
    fn host_filter_steps(
        &self,
        desired: &[items::Filter],
        manages: impl Fn(&items::Filter) -> bool,
    ) -> VecDeque<HostFilterStep> {
        let mut wanted: Vec<items::Filter> = Vec::with_capacity(desired.len());
        for filter in desired {
            if !wanted.contains(filter) {
                wanted.push(*filter);
            }
        }
        let current: Vec<items::Filter> = self
            .responses
            .get(&prop::HOST_RX_FILTERS)
            .map(|entry| {
                items::prefixed_items(&entry.value)
                    .map_while(Result::ok)
                    .filter_map(|item| items::Filter::decode(item).ok())
                    .filter(|filter| manages(filter))
                    .collect()
            })
            .unwrap_or_default();
        let step = |filter: &items::Filter, insert: bool| {
            let mut item = [0u8; items::Filter::MAX_WIRE_LEN];
            let length = filter
                .encode(&mut item)
                .expect("a filter fits the largest filter entry");
            HostFilterStep {
                item: item[..length].to_vec(),
                insert,
            }
        };
        current
            .iter()
            .filter(|filter| !wanted.contains(filter))
            .map(|filter| step(filter, false))
            .chain(
                wanted
                    .iter()
                    .filter(|filter| !current.contains(filter))
                    .map(|filter| step(filter, true)),
            )
            .collect()
    }

    /// Whether the device advertised `capability`. A session that has not
    /// read the capabilities yet knows of none.
    fn has_capability(&self, capability: u32) -> bool {
        self.responses.get(&prop::CAPS).is_some_and(|capabilities| {
            decode_capabilities(&capabilities.value).contains(&capability)
        })
    }

    fn writable(&self, values: Vec<(u32, Vec<u8>)>) -> VecDeque<(u32, Vec<u8>)> {
        let unreadable = self
            .provisioning
            .as_ref()
            .map(|sync| sync.unreadable_properties.as_slice())
            .unwrap_or_default();
        writable(values, unreadable).into()
    }

    fn advance_completed_stage(&mut self, outbound: &mut Vec<Vec<u8>>) -> Result<(), MobileError> {
        match self.stage {
            // What a short reply left unanswered is asked for before the
            // handshake is judged.
            SessionStage::Initial if !self.read_queue.is_empty() => self.issue_reads(outbound)?,
            SessionStage::Initial => {
                let version = self
                    .responses
                    .get(&prop::PROTOCOL_VERSION)
                    .ok_or(MobileError::InvalidUlcpFrame)?;
                // Only the major version says whether this session can
                // speak to the device at all. A different minor version is
                // a backward-compatible revision the spec says must not be
                // fatal, and octets past the two defined ones are a later
                // revision's to explain.
                if version.value.len() < 2 || version.value[0] != PROTOCOL_MAJOR_VERSION {
                    return Err(MobileError::InvalidUlcpFrame);
                }
                let capabilities = self
                    .responses
                    .get(&prop::CAPS)
                    .ok_or(MobileError::InvalidUlcpFrame)?;
                self.read_queue = read_batches(if self.lazy_inspection {
                    // Only what the sync reduction insists on: the
                    // interface check and the radio basics every device
                    // has. The rest is read on demand, which is the whole
                    // point of a lazy session.
                    vec![
                        prop::INTERFACE_TYPE,
                        prop::PHY_ENABLED,
                        prop::PHY_FREQ,
                        prop::PHY_TX_POWER,
                    ]
                } else {
                    ulcp_inspection_properties(capabilities.value.clone())?
                });
                // Whose radio this is comes from what `PROP_HOST_KEY`
                // actually answered, not from whether `CAP_HOST_FILTER`
                // says it should have: a device whose capabilities and
                // answers disagree is still the device the answers
                // describe.
                if self.attaches_without_host_decision() {
                    self.start_inspection(outbound)?;
                } else {
                    self.stage = SessionStage::AwaitingHost;
                }
            }
            SessionStage::Inspection => self.start_inspection(outbound)?,
            SessionStage::Refreshing => self.start_refresh(outbound)?,
            SessionStage::Configuring => {
                if !self.configuration_queue.is_empty() {
                    self.start_configuration(outbound)?;
                } else if self.has_capability(cap::SAVE) {
                    self.stage = SessionStage::SavingConfiguration;
                    let tid = self.allocate_tid();
                    self.expected
                        .insert(tid, ExpectedResponse::SaveConfiguration);
                    outbound.push(ulcp_save(tid)?);
                } else {
                    self.finish_configuration()?;
                }
            }
            SessionStage::Claiming
            | SessionStage::Saving
            | SessionStage::AwaitingHost
            | SessionStage::Attached
            | SessionStage::SavingConfiguration
            | SessionStage::Releasing
            | SessionStage::Idle => {}
        }
        Ok(())
    }

    /// Record that an answer to the operation in flight could not be used.
    /// Only the first is kept: a later one is a consequence of the same
    /// disagreement (the save chained behind a mutation whose echo was
    /// already unusable), not a second failure.
    fn note_mismatch(&mut self, operation: String, response: &UlcpPropertyFrameRecord) {
        if self.pending_mismatch.is_none() {
            self.pending_mismatch = Some(UlcpMismatchedResponseRecord {
                operation,
                property_id: response.property_id,
                command: response.command,
            });
        }
    }

    /// Read a `PROP_LAST_STATUS` that stood in for the answer an operation
    /// promised.
    ///
    /// A refusal is the operation's error. `STATUS_OK` in its place is the
    /// device reporting success without the echo: noted as a mismatch, and
    /// `reread`—the property whose value the echo would have carried—is
    /// read back so the cache learns what the device holds.
    fn refusal(
        &mut self,
        operation: String,
        response: &UlcpPropertyFrameRecord,
        reread: Option<u32>,
    ) -> Option<UlcpOperationErrorRecord> {
        let error = ulcp_operation_error(operation.clone(), &response.value);
        if error.is_none() {
            self.note_mismatch(operation, response);
            if let Some(property) = reread {
                self.reread(property);
            }
        }
        error
    }

    /// Ask for a property to be read back once nothing is outstanding.
    fn reread(&mut self, property: u32) {
        if !self.rereads.contains(&property) {
            self.rereads.push(property);
        }
    }

    /// Read back the properties whose answers could not be folded into the
    /// cache, now that nothing else is outstanding. Runs as a refresh of
    /// just those properties, so the snapshot is recomputed from what the
    /// device reports rather than from a prediction. Only an attached
    /// session has a snapshot to correct: whatever attaches next reads
    /// everything anyway.
    fn start_rereads(&mut self, outbound: &mut Vec<Vec<u8>>) -> Result<(), MobileError> {
        if self.stage != SessionStage::Attached {
            self.rereads.clear();
            return Ok(());
        }
        if self.rereads.is_empty() {
            return Ok(());
        }
        self.read_queue = read_batches(std::mem::take(&mut self.rereads));
        self.start_refresh(outbound)
    }

    /// Abort only the failed operation stage. A correlated CRP status error
    /// never invalidates GATT framing and therefore never resets the session.
    fn recover_from_operation_failure(
        &mut self,
        outbound: &mut Vec<Vec<u8>>,
    ) -> Result<(), MobileError> {
        self.configuration_queue.clear();
        self.read_queue.clear();
        match self.stage {
            SessionStage::Claiming => self.stage = SessionStage::AwaitingHost,
            SessionStage::Saving => {
                // The host-key write succeeded even if persistence did not.
                // Continue attaching while reporting that SAVE failed.
                self.start_inspection(outbound)?;
            }
            SessionStage::Refreshing
            | SessionStage::Configuring
            | SessionStage::SavingConfiguration => {
                // Retain the last authoritative snapshot. Property echoes that
                // completed before the failed operation remain available for
                // the next explicit refresh.
                self.stage = SessionStage::Attached;
            }
            SessionStage::Inspection if self.provisioning.is_some() => {
                self.stage = SessionStage::Attached;
            }
            SessionStage::Initial | SessionStage::Inspection => {
                // The transport is healthy but the initial snapshot is not
                // trustworthy enough to attach. Stay connected and report the
                // operation error; reconnect/refresh may retry synchronization.
                self.stage = SessionStage::Initial;
            }
            SessionStage::Attached
            | SessionStage::AwaitingHost
            | SessionStage::Releasing
            | SessionStage::Idle => {}
        }
        Ok(())
    }

    fn finish_configuration(&mut self) -> Result<(), MobileError> {
        self.settle_snapshot()
    }

    /// Reduce the cache to the attached snapshot and attach.
    ///
    /// A session that already has a snapshot keeps it when the cache no
    /// longer reduces: one property read back in a form this session
    /// cannot use is no reason to lose a radio it has been using. Only a
    /// first attach, with nothing to fall back on, fails.
    fn settle_snapshot(&mut self) -> Result<(), MobileError> {
        let responses = self.responses.values().cloned().collect();
        match inspect_ulcp_sync(responses) {
            Ok(provisioning) => self.provisioning = Some(provisioning),
            Err(error) if self.provisioning.is_none() => return Err(error),
            Err(_) => {}
        }
        self.stage = SessionStage::Attached;
        Ok(())
    }

    fn start_configuration(&mut self, outbound: &mut Vec<Vec<u8>>) -> Result<(), MobileError> {
        self.stage = SessionStage::Configuring;
        for _ in 0..usize::from(frame::TID_MAX) {
            let Some((property, value)) = self.configuration_queue.pop_front() else {
                break;
            };
            let tid = self.allocate_tid();
            self.expected
                .insert(tid, ExpectedResponse::ConfigurationProperty(property));
            outbound.push(ulcp_prop_set(tid, property, value)?);
        }
        Ok(())
    }

    fn start_inspection(&mut self, outbound: &mut Vec<Vec<u8>>) -> Result<(), MobileError> {
        self.stage = SessionStage::Inspection;
        if self.read_queue.is_empty() {
            return self.settle_snapshot();
        }
        self.issue_reads(outbound)
    }

    fn start_refresh(&mut self, outbound: &mut Vec<Vec<u8>>) -> Result<(), MobileError> {
        self.stage = SessionStage::Refreshing;
        if self.read_queue.is_empty() {
            return self.settle_snapshot();
        }
        self.issue_reads(outbound)
    }

    /// Recompute the attached provisioning snapshot after device state
    /// changed under an established session.
    ///
    /// `changed_property` is the property the triggering notification
    /// carried, or `None` for a change this session made itself.
    ///
    /// Re-opening the host decision is deliberately limited to a
    /// `PROP_HOST_KEY` change. Another phone claiming the radio out from
    /// under an attached session is a question only the user can answer,
    /// so that case still returns to the host prompt. Every *other*
    /// published value is news, not a decision: a session attached to a
    /// radio owned by another identity (a tethered claim that did not
    /// take, which attaches deliberately—see the `Claim` arm) would
    /// otherwise be thrown back to the prompt by any unsolicited update at
    /// all. `PROP_BATTERY` makes that concrete, being the one notification
    /// that arrives on its own schedule for the life of the session.
    ///
    /// Returns whether the cached values still reduce to a snapshot. When
    /// they do not—a required property now holds something this session
    /// cannot read—the previous snapshot stands, and the caller that just
    /// changed the cache is the one that knows which value to take back.
    fn refresh_attached_snapshot(&mut self, changed_property: Option<u32>) -> bool {
        if self.stage != SessionStage::Attached {
            return true;
        }
        let responses = self.responses.values().cloned().collect();
        let Ok(provisioning) = inspect_ulcp_sync(responses) else {
            return false;
        };
        self.provisioning = Some(provisioning);
        if changed_property == Some(prop::HOST_KEY) && !self.attaches_without_host_decision() {
            self.stage = SessionStage::AwaitingHost;
        }
        true
    }
}

/// Return the authoritative properties needed for the read-only post-attach
/// inspection, gated by the supplied `PROP_CAPS` value.
#[uniffi::export]
pub fn ulcp_inspection_properties(capabilities: Vec<u8>) -> Result<Vec<u32>, MobileError> {
    let capabilities = decode_capabilities(&capabilities);
    let has = |capability| capabilities.contains(&capability);

    let mut properties = vec![
        prop::INTERFACE_TYPE,
        prop::PHY_ENABLED,
        prop::PHY_FREQ,
        prop::PHY_TX_POWER,
        prop::PHY_T_FRAME,
        // Shown, never relied on: a device that will not say is one that
        // does not say.
        prop::DEV_VERSION,
        prop::DEV_MODEL,
    ];
    if has(cap::PHY_LORA) {
        properties.extend([prop::PHY_LORA_BW, prop::PHY_LORA_SF, prop::PHY_LORA_CR]);
    }
    if has(cap::PHY_DUTY_LIMIT) {
        properties.extend([prop::PHY_DUTY_NOW, prop::PHY_DUTY_LIMIT]);
    }
    if has(cap::SAVE) {
        properties.push(prop::SAVED);
    }
    if has(cap::HOST_FILTER) {
        properties.push(prop::HOST_RX_FILTERS);
    }
    if has(cap::HOST_KEYS) {
        properties.extend([prop::HOST_GROUP_KEYS, prop::HOST_PEER_KEYS]);
    }
    if has(cap::HOST_RX_QUEUE) {
        properties.extend([
            prop::HOST_RX_QUEUE_COUNT,
            prop::HOST_RX_QUEUE_DROPPED,
            prop::HOST_MUTED_GROUPS,
            prop::HOST_MUTED_PEERS,
        ]);
    }
    if has(cap::HOST_AUTO_ACK) {
        properties.push(prop::HOST_AUTO_ACK);
    }
    if has(cap::REPEATER) {
        properties.extend([
            prop::MAC_REPEATER_MODE,
            prop::MAC_REPEATER_REGIONS,
            prop::MAC_REPEATER_DEFAULT_REGION,
            prop::MAC_REPEATER_MIN_RSSI,
            prop::MAC_REPEATER_MIN_SNR,
        ]);
    }
    if has(cap::MESHCORE_FORWARDER) {
        properties.extend([
            prop::MESHCORE_FORWARDING_ENABLED,
            prop::MESHCORE_REGION_POLICY,
            prop::MESHCORE_REGIONS,
        ]);
    }
    if has(cap::IDENT) {
        properties.extend([
            prop::IDENT_ROLE,
            prop::IDENT_MOBILE,
            // Where the device says it is. Read at attach because it is
            // the position a region proposal starts from, and a phone at
            // a bench cannot ask for it separately: the local link's
            // snapshot is the whole of what a setup sheet knows.
            prop::IDENT_LOCATION,
            prop::IDENT_ALTITUDE,
        ]);
    }
    if has(cap::DEV_IDENTITY) {
        properties.extend([
            prop::DEV_PEERS,
            prop::DEV_GROUP_KEYS,
            prop::DEV_DISCOVERABLE,
        ]);
    }
    if has(cap::ADMIN) {
        properties.push(prop::DEV_ADMINS);
    }
    if has(cap::ALERT) {
        // Read at attach so a phone reconnecting mid-search finds the
        // alert it left running rather than a stale "off".
        properties.push(prop::ALERT);
    }
    if has(cap::TIME) {
        // The clock is live rather than configuration, but it is read
        // here for the same reason the alert is: a phone that just
        // attached should know whether the device knows the time, not
        // wait for the next announcement to find out.
        properties.extend([prop::TIME, prop::TZ_RULE, prop::TIME_24H]);
    }
    if has(cap::GNSS) {
        properties.extend([
            prop::GNSS_ENABLED,
            prop::GNSS_LOCATION,
            prop::GNSS_ALTITUDE,
            prop::GNSS_FIX,
            prop::GNSS_PRECISION,
            prop::GNSS_SATELLITES,
            prop::GNSS_IDENT_UPDATE,
            prop::GNSS_IDENT_PRECISION,
            prop::GNSS_TIME_TRUST,
        ]);
    }
    if has(cap::ADVERT) {
        properties.extend([
            prop::ADVERT_INTERVAL,
            prop::BEACON_INTERVAL,
            prop::STARTUP_BEACON,
        ]);
    }
    Ok(properties)
}

pub(crate) fn ulcp_refresh_properties(capabilities: Vec<u8>) -> Result<Vec<u32>, MobileError> {
    let decoded = decode_capabilities(&capabilities);
    let has = |capability| decoded.contains(&capability);
    let mut properties = Vec::new();
    if has(cap::DEV_IDENTITY) {
        properties.push(prop::DEV_KEY);
    }
    if has(cap::DEV_NAME) {
        properties.push(prop::DEV_NAME);
    }
    if has(cap::BATTERY) {
        properties.push(prop::BATTERY);
    }
    if has(cap::HOST_FILTER) {
        properties.push(prop::HOST_KEY);
    }
    properties.extend(ulcp_inspection_properties(capabilities)?);
    Ok(properties)
}

/// Validate and reduce the property responses from the read-only post-attach
/// inspection.
///
/// The four properties every ULCP device must answer—the interface type
/// and the live PHY triple—are required: without them there is no radio
/// to describe. Everything else is capability-gated and merely *expected*,
/// so a device that refuses one, or answers it with something undecodable,
/// yields a snapshot with that setting absent and named in
/// `unreadable_properties` rather than no snapshot at all.
#[uniffi::export]
pub fn inspect_ulcp_sync(
    responses: Vec<UlcpPropertyFrameRecord>,
) -> Result<UlcpSyncRecord, MobileError> {
    let value = |key| property_value(&responses, key);
    let capabilities = decode_capabilities(value(prop::CAPS)?);
    let has = |capability| capabilities.contains(&capability);

    let interface = decode_leading_pui(value(prop::INTERFACE_TYPE)?)?;
    if interface != INTERFACE_TYPE {
        return Err(MobileError::InvalidUlcpFrame);
    }
    let phy_enabled = decode_bool(value(prop::PHY_ENABLED)?)?;
    let frequency_khz = decode_u32(value(prop::PHY_FREQ)?)?;
    let transmit_power_dbm = decode_i8(value(prop::PHY_TX_POWER)?)?;

    let mut expected = ExpectedProperties {
        responses: &responses,
        unreadable: Vec::new(),
    };
    let lora = has(cap::PHY_LORA);
    let bandwidth_hz = expected.read(lora, prop::PHY_LORA_BW, decode_u32);
    let spreading_factor = expected.read(lora, prop::PHY_LORA_SF, decode_u8);
    let coding_rate_denom = expected.read(lora, prop::PHY_LORA_CR, decode_u8);
    // A reading derived from the settings rather than one of them, and one
    // an older device does not have.
    let frame_time_ms = optional_value(&responses, prop::PHY_T_FRAME, decode_u32);
    let duty = has(cap::PHY_DUTY_LIMIT);
    let duty_cycle_now = expected.read(duty, prop::PHY_DUTY_NOW, decode_u16);
    let duty_cycle_limit = expected.read(duty, prop::PHY_DUTY_LIMIT, decode_u16);
    let saved = expected.read(has(cap::SAVE), prop::SAVED, decode_saved);
    let queue = has(cap::HOST_RX_QUEUE);
    let queued_frames = expected.read(queue, prop::HOST_RX_QUEUE_COUNT, decode_u16);
    let dropped_frames = expected.read(queue, prop::HOST_RX_QUEUE_DROPPED, decode_u32);
    let filter_count = expected.read(
        has(cap::HOST_FILTER),
        prop::HOST_RX_FILTERS,
        decode_filter_count,
    );
    let host_keys = has(cap::HOST_KEYS);
    let host_group_count = expected.read(
        host_keys,
        prop::HOST_GROUP_KEYS,
        decode_fixed_count::<{ items::SHORT_GROUP_ID_LEN }>,
    );
    let host_peer_count = expected.read(
        host_keys,
        prop::HOST_PEER_KEYS,
        decode_fixed_count::<{ items::PUBLIC_KEY_LEN }>,
    );
    let auto_ack = expected.read(has(cap::HOST_AUTO_ACK), prop::HOST_AUTO_ACK, decode_bool);
    let dev_identity = has(cap::DEV_IDENTITY);
    let dev_peer_keys = expected.read(
        dev_identity,
        prop::DEV_PEERS,
        decode_fixed_list::<{ items::PUBLIC_KEY_LEN }>,
    );
    let dev_short_group_ids = expected.read(
        dev_identity,
        prop::DEV_GROUP_KEYS,
        decode_fixed_list::<{ items::SHORT_GROUP_ID_LEN }>,
    );
    let manageable = has(cap::ADMIN);
    let dev_admin_keys = expected.read(
        manageable,
        prop::DEV_ADMINS,
        decode_fixed_list::<{ items::PUBLIC_KEY_LEN }>,
    );
    // Read here as well as onto the session snapshot, because a phone
    // reading a device across the mesh has no session with it and this
    // record is the whole of what it learned.
    let device_name = expected
        .read(has(cap::DEV_NAME), prop::DEV_NAME, decode_device_name)
        .flatten();

    // Readings, not settings, so they go around `expected`: a device that
    // has not reported its battery yet has not withheld a setting, and
    // saying it had would put "its battery" in a notice about configuration
    // this phone is about to write over. On the local link neither is even
    // asked for at attach—the battery arrives unsolicited—while a
    // reading across the mesh asks for both and gets an answer or none.
    let battery = reported_value(&responses, has(cap::BATTERY), prop::BATTERY, |value| {
        inspect_ulcp_battery(value.to_vec())
    });
    let alert = reported_value(&responses, has(cap::ALERT), prop::ALERT, |value| {
        inspect_ulcp_alert(value.to_vec())
    });

    // Every part of the policy is read before any of it is required, so one
    // unreadable property does not hide the others behind it.
    let forwards = has(cap::REPEATER);
    let repeater_mode = expected.read(forwards, prop::MAC_REPEATER_MODE, decode_u8);
    let regions = expected.read(forwards, prop::MAC_REPEATER_REGIONS, decode_region_list);
    let default_region = expected.read(
        forwards,
        prop::MAC_REPEATER_DEFAULT_REGION,
        decode_optional_region,
    );
    let min_rssi_dbm = expected.read(forwards, prop::MAC_REPEATER_MIN_RSSI, |value| {
        decode_optional(value, decode_i16)
    });
    let min_snr_db = expected.read(forwards, prop::MAC_REPEATER_MIN_SNR, |value| {
        decode_optional(value, decode_i8)
    });
    let repeater = (|| {
        Some(UlcpRepeaterSettingsRecord {
            mode: repeater_mode?,
            regions: regions?,
            default_region: default_region?,
            min_rssi_dbm: min_rssi_dbm?,
            min_snr_db: min_snr_db?,
        })
    })();

    // A set, read whole for the same reason.
    let meshcore_forwarder = has(cap::MESHCORE_FORWARDER);
    let meshcore_enabled = expected.read(
        meshcore_forwarder,
        prop::MESHCORE_FORWARDING_ENABLED,
        decode_bool,
    );
    let meshcore_region_policy = expected.read(
        meshcore_forwarder,
        prop::MESHCORE_REGION_POLICY,
        decode_meshcore_region_policy,
    );
    let meshcore_regions = expected.read(
        meshcore_forwarder,
        prop::MESHCORE_REGIONS,
        decode_meshcore_region_list,
    );
    let meshcore = (|| {
        Some(UlcpMeshCoreSettingsRecord {
            enabled: meshcore_enabled?,
            region_policy: meshcore_region_policy?,
            regions: meshcore_regions?,
        })
    })();

    // An empty PROP_IDENT_ROLE is the device saying it derives its own
    // role, which is the same `None` a device without CAP_IDENT reports.
    let ident = has(cap::IDENT);
    let ident_role = expected
        .read(ident, prop::IDENT_ROLE, |value| {
            decode_optional(value, decode_u8)
        })
        .flatten();
    let ident_mobile = expected.read(ident, prop::IDENT_MOBILE, decode_bool);
    // Read as a pair, like the policies above: the cell and the height
    // are one statement of where the device is, and a device keeping its
    // own position refuses both together.
    let ident_location = expected.read(ident, prop::IDENT_LOCATION, |value| {
        Ok::<Vec<u8>, MobileError>(value.to_vec())
    });
    let ident_altitude = expected.read(ident, prop::IDENT_ALTITUDE, decode_optional_altitude);
    let ident_position = (|| {
        let location = ident_location?;
        let placed = (!location.is_empty()).then(|| NodeLocation::from_bytes(&location).center());
        Some(UlcpIdentPositionRecord {
            latitude_deg: placed.map(|(latitude, _)| latitude.into()),
            longitude_deg: placed.map(|(_, longitude)| longitude.into()),
            cell_meters: (!location.is_empty())
                .then(|| ulcp_location_cell_meters(location.len() as u8))
                .flatten(),
            altitude_m: ident_altitude?,
            location,
        })
    })();
    let dev_discoverable = expected.read(dev_identity, prop::DEV_DISCOVERABLE, decode_bool);

    let tz_rule = expected.read(has(cap::TIME), prop::TZ_RULE, decode_tz_rule);
    let time_24h = expected.read(has(cap::TIME), prop::TIME_24H, decode_bool);

    // Read whole, like the forwarding policy above and for the same
    // reason: this is written as a set.
    let positioning = has(cap::GNSS);
    let gnss_enabled = expected.read(positioning, prop::GNSS_ENABLED, decode_bool);
    let ident_update = expected.read(positioning, prop::GNSS_IDENT_UPDATE, decode_bool);
    let ident_precision = expected.read(positioning, prop::GNSS_IDENT_PRECISION, decode_precision);
    let time_trust = expected.read(positioning, prop::GNSS_TIME_TRUST, decode_bool);
    let gnss = (|| {
        Some(UlcpGnssSettingsRecord {
            enabled: gnss_enabled?,
            ident_update: ident_update?,
            ident_precision: ident_precision?,
            time_trust: time_trust?,
        })
    })();

    // Also read whole: the two schedules together are how much airtime
    // this device claims, which is one decision.
    let announces = has(cap::ADVERT);
    let advert_interval = expected.read(announces, prop::ADVERT_INTERVAL, decode_u32);
    let beacon_interval = expected.read(announces, prop::BEACON_INTERVAL, decode_u32);
    let startup_beacon = expected.read(announces, prop::STARTUP_BEACON, decode_bool);
    let advert = (|| {
        Some(UlcpAdvertSettingsRecord {
            advert_interval_seconds: advert_interval?,
            beacon_interval_seconds: beacon_interval?,
            startup_beacon: startup_beacon?,
        })
    })();

    let mut unreadable_properties = expected.unreadable;
    unreadable_properties.sort_unstable();

    Ok(UlcpSyncRecord {
        capability_count: capabilities
            .len()
            .try_into()
            .map_err(|_| MobileError::InvalidUlcpFrame)?,
        has_host_filtering: has(cap::HOST_FILTER),
        supports_offline_queue: has(cap::HOST_RX_QUEUE),
        supports_delegated_ack: has(cap::HOST_AUTO_ACK),
        supports_device_name: has(cap::DEV_NAME),
        device_name,
        supports_lora: has(cap::PHY_LORA),
        supports_duty_cycle_limit: has(cap::PHY_DUTY_LIMIT),
        supports_battery: has(cap::BATTERY),
        battery,
        supports_repeater: has(cap::REPEATER),
        supports_meshcore_forwarder: meshcore_forwarder,
        supports_ident: has(cap::IDENT),
        supports_device_identity: has(cap::DEV_IDENTITY),
        supports_time: has(cap::TIME),
        supports_gnss: positioning,
        supports_advert: announces,
        supports_admin: manageable,
        supports_alert: has(cap::ALERT),
        supports_reboot: has(cap::REBOOT),
        alert,
        phy_enabled,
        frequency_khz,
        transmit_power_dbm,
        bandwidth_hz,
        spreading_factor,
        coding_rate_denom,
        frame_time_ms,
        duty_cycle_now,
        duty_cycle_limit,
        saved,
        queued_frames,
        dropped_frames,
        filter_count,
        host_group_count,
        host_peer_count,
        auto_ack,
        repeater,
        meshcore,
        dev_peer_keys,
        dev_admin_keys,
        dev_short_group_ids,
        ident_role,
        ident_mobile,
        ident_position,
        dev_discoverable,
        tz_rule,
        time_24h,
        gnss,
        advert,
        unreadable_properties,
        protocol_version: optional_value(&responses, prop::PROTOCOL_VERSION, |value| match value {
            [major, minor, ..] => Ok(UlcpProtocolVersionRecord {
                major: *major,
                minor: *minor,
            }),
            _ => Err(MobileError::InvalidUlcpFrame),
        }),
        capabilities,
        device_version: device_text(&responses, prop::DEV_VERSION),
        device_model: device_text(&responses, prop::DEV_MODEL),
    })
}

// ─── Managing one device, a screen at a time ─────────────────────────────

/// One screenful of a device's settings.
///
/// Reading a device whole costs tens of properties and several round
/// trips, which over a link a few hops deep is the difference between a
/// screen that opens and one that is waited on. A category is what one
/// screen shows, and asking for exactly that is normally one exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpManageCategory {
    /// What the battery reports. Read-only.
    Power,
    /// The radio: frequency, power, the modem profile, the duty ledger.
    Radio,
    /// Traffic counters, measured duty cycle, and uptime.
    Statistics,
    /// What the device advertises about itself, including where it is.
    Identity,
    /// The receiver, and what it currently sees. The fix is read-only.
    Gnss,
    /// The wall clock: what time the device holds, where it is meant to
    /// be, and whether the receiver may set the clock.
    Time,
    /// Bluetooth: whether the device can be reached over it, how many
    /// hosts are paired, and the two bond commands.
    Bluetooth,
    /// Wi-Fi: the station, the networks it knows, and what a scan
    /// found. A device that can only scan gets the same category with
    /// fewer properties in it.
    Wifi,
    /// Addressing on whichever link the device has, per family.
    Network,
    /// The device's autonomous bridge tunnel.
    Bridge,
    /// The forwarding policy.
    Repeater,
    /// Who this device talks to, and who may manage it.
    PeerNodes,
    /// How far the device's own interface is limited, and the PIN that
    /// lifts the limits there.
    Limits,
    /// Measurements from sensors fitted to the device. Read-only.
    Sensors,
}

/// The property numbers the management screens name.
///
/// A screen has to say which fields the operator edited, and it caches
/// values under the number the device answered for, so the numbers cross
/// the boundary whether or not anyone likes it. Handing them over once,
/// from the same constants everything else here is built on, is what
/// keeps a second copy from being written down somewhere in Swift.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpManagedPropertyIds {
    pub caps: u32,
    /// `PROP_HOST_KEY`, which a host empties across the mesh to revoke
    /// a radio it left holding its identity.
    pub host_key: u32,
    pub device_version: u32,
    pub device_model: u32,
    pub device_name: u32,
    pub battery: u32,
    pub illuminance: u32,
    pub temperatures: u32,
    pub temperature_names: u32,
    pub battery_current: u32,
    pub battery_remaining_capacity: u32,
    pub battery_full_capacity: u32,
    pub battery_design_capacity: u32,
    pub battery_ext_power_present: u32,
    pub battery_present: u32,
    pub battery_gauge_full: u32,
    pub battery_gauge_initialized: u32,
    pub battery_gauge_smoothing: u32,
    pub battery_charge_voltage_request: u32,
    pub battery_gauge_format: u32,
    pub battery_gauge_status: u32,
    pub battery_gauge_operation_status: u32,
    pub phy_enabled: u32,
    pub frequency: u32,
    pub transmit_power: u32,
    pub duty_cycled_rx: u32,
    pub rx_gain: u32,
    pub rx_gains: u32,
    pub lora_bandwidth: u32,
    pub lora_spreading_factor: u32,
    pub lora_coding_rate: u32,
    pub duty_cycle_now: u32,
    pub rx_duty_cycle: u32,
    pub duty_cycle_limit: u32,
    pub stat_tx_packets: u32,
    pub stat_tx_channel_busy: u32,
    pub stat_rx_packets: u32,
    pub stat_rx_bad_crc: u32,
    pub stat_rx_non_umsh: u32,
    pub stat_rx_accepted: u32,
    pub stat_radio_resets: u32,
    pub stat_forwarded: u32,
    pub stat_forward_dropped: u32,
    pub stat_forward_cancelled: u32,
    pub repeaters_heard: u32,
    pub stat_meshcore_seen: u32,
    pub stat_meshcore_forwarded_routed: u32,
    pub stat_meshcore_forwarded_flood: u32,
    pub stat_meshcore_declined: u32,
    pub ident_role: u32,
    pub ident_mobile: u32,
    pub ident_location: u32,
    pub ident_altitude: u32,
    pub dev_discoverable: u32,
    pub gnss_ident_update: u32,
    pub gnss_ident_precision: u32,
    pub uptime: u32,
    pub reset_reason: u32,
    pub panic_message: u32,
    pub advert_interval: u32,
    pub beacon_interval: u32,
    pub startup_beacon: u32,
    pub gnss_enabled: u32,
    pub display_motion_wake_enabled: u32,
    pub gnss_time_trust: u32,
    pub ble_enabled: u32,
    pub ble_bond_count: u32,
    pub ble_link: u32,
    pub ble_pairing: u32,
    pub ble_address: u32,
    pub wifi_enabled: u32,
    pub bridge_enabled: u32,
    pub bridge_host: u32,
    pub bridge_port: u32,
    pub bridge_server_key: u32,
    pub bridge_link: u32,
    pub lan_bearer_enabled: u32,
    pub lan_bearer_group: u32,
    pub lan_bearer_ingress_limit: u32,
    pub lan_bearer_state: u32,
    pub dev_key: u32,
    pub wifi_networks: u32,
    pub wifi_network: u32,
    pub wifi_scanning: u32,
    pub wifi_scan_results: u32,
    pub wifi_link: u32,
    pub wifi_rssi: u32,
    pub wifi_mac: u32,
    pub ipv4_state: u32,
    pub ipv4_config: u32,
    pub ipv4_address: u32,
    pub ipv6_state: u32,
    pub ipv6_config: u32,
    pub ipv6_addresses: u32,
    pub ip_dns: u32,
    pub ip_resolvers: u32,
    pub time: u32,
    pub tz_rule: u32,
    pub time_24h: u32,
    pub alert: u32,
    pub repeater_mode: u32,
    pub repeater_state: u32,
    pub repeater_regions: u32,
    pub repeater_default_region: u32,
    pub repeater_min_rssi: u32,
    pub repeater_min_snr: u32,
    pub meshcore_forwarding_enabled: u32,
    pub meshcore_region_policy: u32,
    pub meshcore_regions: u32,
    pub dev_peers: u32,
    pub dev_admins: u32,
    pub test_message_alerts: u32,
    pub limits: u32,
    /// Write-only: never read, cached or echoed.
    pub limits_pin: u32,
}

/// The property numbers, from the constants themselves.
#[uniffi::export]
pub fn ulcp_managed_property_ids() -> UlcpManagedPropertyIds {
    UlcpManagedPropertyIds {
        caps: prop::CAPS,
        host_key: prop::HOST_KEY,
        device_version: prop::DEV_VERSION,
        device_model: prop::DEV_MODEL,
        device_name: prop::DEV_NAME,
        battery: prop::BATTERY,
        illuminance: prop::ILLUMINANCE,
        temperatures: prop::TEMPERATURES,
        temperature_names: prop::TEMPERATURE_NAMES,
        battery_current: prop::BATTERY_CURRENT,
        battery_remaining_capacity: prop::BATTERY_REMAINING_CAPACITY,
        battery_full_capacity: prop::BATTERY_FULL_CAPACITY,
        battery_design_capacity: prop::BATTERY_DESIGN_CAPACITY,
        battery_ext_power_present: prop::BATTERY_EXT_POWER_PRESENT,
        battery_present: prop::BATTERY_PRESENT,
        battery_gauge_full: prop::BATTERY_GAUGE_FULL,
        battery_gauge_initialized: prop::BATTERY_GAUGE_INITIALIZED,
        battery_gauge_smoothing: prop::BATTERY_GAUGE_SMOOTHING,
        battery_charge_voltage_request: prop::BATTERY_CHARGE_VOLTAGE_REQUEST,
        battery_gauge_format: prop::BATTERY_GAUGE_FORMAT,
        battery_gauge_status: prop::BATTERY_GAUGE_STATUS,
        battery_gauge_operation_status: prop::BATTERY_GAUGE_OPERATION_STATUS,
        phy_enabled: prop::PHY_ENABLED,
        frequency: prop::PHY_FREQ,
        transmit_power: prop::PHY_TX_POWER,
        duty_cycled_rx: prop::PHY_DUTY_CYCLED_RX,
        rx_gain: prop::PHY_RX_GAIN,
        rx_gains: prop::PHY_RX_GAINS,
        lora_bandwidth: prop::PHY_LORA_BW,
        lora_spreading_factor: prop::PHY_LORA_SF,
        lora_coding_rate: prop::PHY_LORA_CR,
        duty_cycle_now: prop::PHY_DUTY_NOW,
        rx_duty_cycle: prop::PHY_RX_DUTY,
        duty_cycle_limit: prop::PHY_DUTY_LIMIT,
        stat_tx_packets: prop::STAT_TX_PACKETS,
        stat_tx_channel_busy: prop::STAT_TX_CHANNEL_BUSY,
        stat_rx_packets: prop::STAT_RX_PACKETS,
        stat_rx_bad_crc: prop::STAT_RX_BAD_CRC,
        stat_rx_non_umsh: prop::STAT_RX_NON_UMSH,
        stat_rx_accepted: prop::STAT_RX_ACCEPTED,
        stat_radio_resets: prop::STAT_RADIO_RESETS,
        stat_forwarded: prop::STAT_FORWARDED,
        stat_forward_dropped: prop::STAT_FORWARD_DROPPED,
        stat_forward_cancelled: prop::STAT_FORWARD_CANCELLED,
        repeaters_heard: prop::MAC_REPEATERS_HEARD,
        stat_meshcore_seen: prop::STAT_MESHCORE_SEEN,
        stat_meshcore_forwarded_routed: prop::STAT_MESHCORE_FORWARDED_ROUTED,
        stat_meshcore_forwarded_flood: prop::STAT_MESHCORE_FORWARDED_FLOOD,
        stat_meshcore_declined: prop::STAT_MESHCORE_DECLINED,
        ident_role: prop::IDENT_ROLE,
        ident_mobile: prop::IDENT_MOBILE,
        ident_location: prop::IDENT_LOCATION,
        ident_altitude: prop::IDENT_ALTITUDE,
        dev_discoverable: prop::DEV_DISCOVERABLE,
        gnss_ident_update: prop::GNSS_IDENT_UPDATE,
        gnss_ident_precision: prop::GNSS_IDENT_PRECISION,
        uptime: prop::UPTIME,
        reset_reason: prop::RESET_REASON,
        panic_message: prop::PANIC_MESSAGE,
        advert_interval: prop::ADVERT_INTERVAL,
        beacon_interval: prop::BEACON_INTERVAL,
        startup_beacon: prop::STARTUP_BEACON,
        gnss_enabled: prop::GNSS_ENABLED,
        display_motion_wake_enabled: prop::DISPLAY_MOTION_WAKE_ENABLED,
        gnss_time_trust: prop::GNSS_TIME_TRUST,
        ble_enabled: prop::BLE_ENABLED,
        ble_bond_count: prop::BLE_BOND_COUNT,
        ble_link: prop::BLE_LINK,
        ble_pairing: prop::BLE_PAIRING,
        ble_address: prop::BLE_ADDRESS,
        wifi_enabled: prop::WIFI_ENABLED,
        bridge_enabled: prop::BRIDGE_ENABLED,
        bridge_host: prop::BRIDGE_HOST,
        bridge_port: prop::BRIDGE_PORT,
        bridge_server_key: prop::BRIDGE_SERVER_KEY,
        bridge_link: prop::BRIDGE_LINK,
        lan_bearer_enabled: prop::LAN_BEARER_ENABLED,
        lan_bearer_group: prop::LAN_BEARER_GROUP,
        lan_bearer_ingress_limit: prop::LAN_BEARER_INGRESS_LIMIT,
        lan_bearer_state: prop::LAN_BEARER_STATE,
        dev_key: prop::DEV_KEY,
        wifi_networks: prop::WIFI_NETWORKS,
        wifi_network: prop::WIFI_NETWORK,
        wifi_scanning: prop::WIFI_SCANNING,
        wifi_scan_results: prop::WIFI_SCAN_RESULTS,
        wifi_link: prop::WIFI_LINK,
        wifi_rssi: prop::WIFI_RSSI,
        wifi_mac: prop::WIFI_MAC,
        ipv4_state: prop::IPV4_STATE,
        ipv4_config: prop::IPV4_CONFIG,
        ipv4_address: prop::IPV4_ADDRESS,
        ipv6_state: prop::IPV6_STATE,
        ipv6_config: prop::IPV6_CONFIG,
        ipv6_addresses: prop::IPV6_ADDRESSES,
        ip_dns: prop::IP_DNS,
        ip_resolvers: prop::IP_RESOLVERS,
        time: prop::TIME,
        tz_rule: prop::TZ_RULE,
        time_24h: prop::TIME_24H,
        alert: prop::ALERT,
        repeater_mode: prop::MAC_REPEATER_MODE,
        repeater_state: prop::MAC_REPEATER_STATE,
        repeater_regions: prop::MAC_REPEATER_REGIONS,
        repeater_default_region: prop::MAC_REPEATER_DEFAULT_REGION,
        repeater_min_rssi: prop::MAC_REPEATER_MIN_RSSI,
        repeater_min_snr: prop::MAC_REPEATER_MIN_SNR,
        meshcore_forwarding_enabled: prop::MESHCORE_FORWARDING_ENABLED,
        meshcore_region_policy: prop::MESHCORE_REGION_POLICY,
        meshcore_regions: prop::MESHCORE_REGIONS,
        dev_peers: prop::DEV_PEERS,
        dev_admins: prop::DEV_ADMINS,
        test_message_alerts: prop::TEST_MESSAGE_ALERTS,
        limits: prop::LIMITS,
        limits_pin: prop::LIMITS_PIN,
    }
}

/// What a device is asked on sight: the four properties it is identified
/// by, and the two that say which node it is a companion radio for and
/// whether that node is on its Bluetooth.
///
/// Capabilities first, so a device that declines the batch teaches the
/// crawl to ask one at a time before the rest.
pub fn ulcp_card_properties() -> Vec<u32> {
    vec![
        prop::CAPS,
        prop::DEV_VERSION,
        prop::DEV_MODEL,
        prop::DEV_NAME,
        prop::HOST_KEY,
        prop::BLE_LINK,
    ]
}

/// What one category asks for, given what the device says it can do.
///
/// Capability-gated so a screen never spends airtime on a property the
/// device does not have, and filtered to what an administrator may
/// reach.
#[uniffi::export]
pub fn ulcp_category_properties(
    category: UlcpManageCategory,
    capabilities: Vec<u8>,
) -> Result<Vec<u32>, MobileError> {
    let capabilities = decode_capabilities(&capabilities);
    let has = |capability| capabilities.contains(&capability);
    let mut properties = Vec::new();
    let mut when = |gate: bool, keys: &[u32]| {
        if gate {
            properties.extend_from_slice(keys);
        }
    };

    match category {
        UlcpManageCategory::Power => {
            when(has(cap::BATTERY), &[prop::BATTERY]);
            // Diagnostics are discovered per property, with no additional capability.
            when(has(cap::BATTERY), &umsh_ulcp::battery_diagnostics::KEYS);
        }
        UlcpManageCategory::Sensors => {
            when(has(cap::ILLUMINANCE), &[prop::ILLUMINANCE]);
            when(
                has(cap::TEMPERATURE),
                &[prop::TEMPERATURES, prop::TEMPERATURE_NAMES],
            );
        }
        UlcpManageCategory::Radio => {
            when(
                true,
                &[prop::PHY_ENABLED, prop::PHY_FREQ, prop::PHY_TX_POWER],
            );
            when(
                has(cap::PHY_LORA),
                &[prop::PHY_LORA_BW, prop::PHY_LORA_SF, prop::PHY_LORA_CR],
            );
            when(
                has(cap::PHY_DUTY_LIMIT),
                &[prop::PHY_DUTY_NOW, prop::PHY_DUTY_LIMIT],
            );
            // No capability names these: a device without one answers with a
            // status.
            when(
                true,
                &[
                    prop::PHY_DUTY_CYCLED_RX,
                    prop::PHY_RX_GAIN,
                    prop::PHY_RX_GAINS,
                ],
            );
        }
        UlcpManageCategory::Statistics => {
            when(
                has(cap::STATS),
                &[
                    prop::STAT_TX_PACKETS,
                    prop::STAT_TX_CHANNEL_BUSY,
                    prop::STAT_RX_PACKETS,
                    prop::STAT_RX_BAD_CRC,
                    prop::STAT_RX_NON_UMSH,
                    prop::STAT_RX_ACCEPTED,
                    prop::PHY_DUTY_NOW,
                    prop::UPTIME,
                ],
            );
            // Discovered per property: older firmware answers it with a status.
            when(has(cap::STATS), &[prop::STAT_RADIO_RESETS]);
            when(has(cap::STATS), &[prop::PHY_RX_DUTY]);
            when(
                has(cap::STATS) && has(cap::REPEATER),
                &[prop::MAC_REPEATERS_HEARD],
            );
            when(
                has(cap::STATS) && has(cap::REPEATER),
                &[
                    prop::STAT_FORWARDED,
                    prop::STAT_FORWARD_DROPPED,
                    prop::STAT_FORWARD_CANCELLED,
                ],
            );
            when(
                has(cap::STATS) && has(cap::MESHCORE_FORWARDER),
                &[
                    prop::STAT_MESHCORE_SEEN,
                    prop::STAT_MESHCORE_FORWARDED_ROUTED,
                    prop::STAT_MESHCORE_FORWARDED_FLOOD,
                    prop::STAT_MESHCORE_DECLINED,
                ],
            );
            // Why the device last restarted, beside how long ago. Last,
            // so a crash message too long to share a reply is the only
            // thing asked again. Discovered per property.
            when(has(cap::STATS), &[prop::RESET_REASON, prop::PANIC_MESSAGE]);
        }
        UlcpManageCategory::Identity => {
            when(has(cap::DEV_NAME), &[prop::DEV_NAME]);
            when(
                has(cap::IDENT),
                &[
                    prop::IDENT_ROLE,
                    prop::IDENT_MOBILE,
                    prop::IDENT_LOCATION,
                    prop::IDENT_ALTITUDE,
                ],
            );
            when(has(cap::DEV_IDENTITY), &[prop::DEV_DISCOVERABLE]);
            // Whether the device maintains its own position decides
            // whether the location rows above are editable at all, so
            // this screen has to know even though the receiver has its
            // own.
            when(
                has(cap::GNSS),
                &[prop::GNSS_IDENT_UPDATE, prop::GNSS_IDENT_PRECISION],
            );
            when(
                has(cap::ADVERT),
                &[
                    prop::ADVERT_INTERVAL,
                    prop::BEACON_INTERVAL,
                    prop::STARTUP_BEACON,
                ],
            );
        }
        UlcpManageCategory::Gnss => when(
            has(cap::GNSS),
            &[
                prop::GNSS_ENABLED,
                prop::GNSS_LOCATION,
                prop::GNSS_ALTITUDE,
                prop::GNSS_FIX,
                prop::GNSS_PRECISION,
                prop::GNSS_SATELLITES,
            ],
        ),
        UlcpManageCategory::Time => {
            // Uptime is every device's, so it rides with the clock rather
            // than offering a Time screen on a device that keeps no time.
            when(
                has(cap::TIME),
                &[prop::UPTIME, prop::TIME, prop::TZ_RULE, prop::TIME_24H],
            );
            // Whether the receiver may set the clock is the clock's
            // business, so it lives here rather than with the receiver.
            when(has(cap::GNSS), &[prop::GNSS_TIME_TRUST]);
        }
        UlcpManageCategory::Bluetooth => {
            // One capability covers the whole transport, so the count is
            // asked for unconditionally: a device that does not manage
            // its own bonds refuses it, and the refusal is what tells the
            // screen to leave the actions out. Asking costs one slot in a
            // batch that is being sent anyway.
            when(
                has(cap::BLE),
                &[
                    prop::BLE_ENABLED,
                    prop::BLE_BOND_COUNT,
                    prop::BLE_LINK,
                    prop::BLE_PAIRING,
                    prop::BLE_ADDRESS,
                ],
            );
        }
        UlcpManageCategory::Wifi => {
            // The scan is the base capability, so a device that can only
            // sniff beacons for its own position gets exactly these two
            // and the screen has nothing to offer but a scan.
            when(
                has(cap::WIFI_SCAN),
                &[prop::WIFI_SCANNING, prop::WIFI_SCAN_RESULTS],
            );
            // The signal and the MAC are asked for unconditionally under
            // CAP_WIFI, on the argument the bond count is: a stack that
            // will not report them refuses, and the refusal is what
            // tells the screen to leave the rows out.
            when(
                has(cap::WIFI),
                &[
                    prop::WIFI_ENABLED,
                    prop::WIFI_NETWORKS,
                    prop::WIFI_NETWORK,
                    prop::WIFI_LINK,
                    prop::WIFI_RSSI,
                    prop::WIFI_MAC,
                ],
            );
        }
        UlcpManageCategory::Network => {
            // A family the device does not have is not asked for, so its
            // absence is never mistaken for a refusal. The resolvers are
            // shared, and either family brings them.
            when(
                has(cap::IPV4),
                &[prop::IPV4_STATE, prop::IPV4_CONFIG, prop::IPV4_ADDRESS],
            );
            when(
                has(cap::IPV6),
                &[prop::IPV6_STATE, prop::IPV6_CONFIG, prop::IPV6_ADDRESSES],
            );
            // A device whose medium is the IP multicast group, with no LoRa
            // radio to bridge it to. It turns the group on and off with its
            // PHY, so there is no switch here.
            when(
                has(cap::LAN_BEARER) && !has(cap::REPEATER),
                &[prop::LAN_BEARER_GROUP, prop::LAN_BEARER_STATE],
            );
            when(
                has(cap::IPV4) || has(cap::IPV6),
                &[prop::IP_DNS, prop::IP_RESOLVERS],
            );
        }
        // Both ways a device carries the mesh over IP: a tunnel to a
        // server, and an IP multicast group on its own network.
        UlcpManageCategory::Bridge => {
            when(
                has(cap::BRIDGE_CLIENT),
                &[
                    prop::BRIDGE_ENABLED,
                    prop::BRIDGE_HOST,
                    prop::BRIDGE_PORT,
                    prop::BRIDGE_SERVER_KEY,
                    prop::BRIDGE_LINK,
                    prop::DEV_KEY,
                    prop::MAC_REPEATER_MODE,
                ],
            );
            // A device that can forward between the IP multicast group and
            // its LoRa radio is a bridge. One whose medium is that group has
            // it under Network instead.
            when(
                has(cap::LAN_BEARER) && has(cap::REPEATER),
                &[
                    prop::LAN_BEARER_ENABLED,
                    prop::LAN_BEARER_GROUP,
                    prop::LAN_BEARER_INGRESS_LIMIT,
                    prop::LAN_BEARER_STATE,
                ],
            );
        }
        UlcpManageCategory::Repeater => {
            when(
                has(cap::REPEATER),
                &[
                    prop::MAC_REPEATER_MODE,
                    prop::MAC_REPEATER_REGIONS,
                    prop::MAC_REPEATER_DEFAULT_REGION,
                    prop::MAC_REPEATER_MIN_RSSI,
                    prop::MAC_REPEATER_MIN_SNR,
                ],
            );
            // Discovered per property: older firmware answers it with a status.
            when(
                has(cap::REPEATER) && has(cap::STATS),
                &[prop::MAC_REPEATER_STATE],
            );
            // The identity key decides whether MeshCore forwarding can be
            // turned on at all, so the screen needs it alongside.
            when(
                has(cap::MESHCORE_FORWARDER),
                &[
                    prop::MESHCORE_FORWARDING_ENABLED,
                    prop::MESHCORE_REGION_POLICY,
                    prop::MESHCORE_REGIONS,
                    prop::DEV_KEY,
                ],
            );
        }
        UlcpManageCategory::PeerNodes => {
            when(has(cap::DEV_IDENTITY), &[prop::DEV_PEERS]);
            when(has(cap::ADMIN), &[prop::DEV_ADMINS]);
        }
        // Never the PIN, which is write-only.
        UlcpManageCategory::Limits => when(has(cap::LIMITS), &[prop::LIMITS]),
    }
    Ok(properties)
}

/// What a device is, as opposed to how it is configured.
///
/// The four properties worth learning once and keeping: capabilities and
/// firmware version change only when the firmware does, the model never,
/// and the name rarely. Cached against the version, this is what lets
/// opening a device's settings cost nothing at all.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpDeviceCardRecord {
    /// `PROP_CAPS` verbatim, to plan later reads against without asking
    /// the device again.
    pub capabilities: Vec<u8>,
    /// `PROP_DEV_VERSION`: what firmware it is running. The natural key
    /// for everything cached about it—capabilities cannot change
    /// without this changing too.
    pub device_version: Option<String>,
    /// `PROP_DEV_MODEL`: the hardware, when the device names it.
    pub device_model: Option<String>,
    pub device_name: Option<String>,
    pub supports_device_name: bool,
    pub supports_battery: bool,
    pub supports_lora: bool,
    pub supports_duty_cycle_limit: bool,
    pub supports_repeater: bool,
    pub supports_meshcore_forwarder: bool,
    pub supports_ident: bool,
    pub supports_device_identity: bool,
    pub supports_gnss: bool,
    pub supports_advert: bool,
    pub supports_admin: bool,
    pub supports_alert: bool,
    /// Whether the device has a Bluetooth transport it can be made
    /// unreachable over (`CAP_BLE`).
    pub supports_ble: bool,
    /// Whether the device can scan for Wi-Fi networks, which a device
    /// that cannot join one may still be able to do.
    pub supports_wifi_scan: bool,
    /// Whether it has a station to join them with.
    pub supports_wifi: bool,
    pub supports_bridge_client: bool,
    pub supports_ipv4: bool,
    pub supports_ipv6: bool,
    /// Whether a Restart control is worth offering (`CAP_REBOOT`).
    pub supports_reboot: bool,
    pub supports_save: bool,
    /// Whether batched property reads are worth trying. A device that
    /// declines one is asked again a property at a time, so this is a
    /// hint rather than a contract.
    pub supports_multi: bool,
}

/// Reduce the answers to a card read into what a device is.
///
/// Capabilities are required—without them there is nothing to plan the
/// rest against. Everything else is absent rather than fatal: a device
/// that will not name its hardware is a device that does not name its
/// hardware.
pub fn inspect_ulcp_device_card(
    responses: Vec<UlcpPropertyFrameRecord>,
) -> Result<UlcpDeviceCardRecord, MobileError> {
    let raw = property_value(&responses, prop::CAPS)?.to_vec();
    let capabilities = decode_capabilities(&raw);
    let has = |capability| capabilities.contains(&capability);
    let text = |key| device_text(&responses, key);

    Ok(UlcpDeviceCardRecord {
        capabilities: raw,
        device_version: text(prop::DEV_VERSION),
        device_model: text(prop::DEV_MODEL),
        device_name: text(prop::DEV_NAME),
        supports_device_name: has(cap::DEV_NAME),
        supports_battery: has(cap::BATTERY),
        supports_lora: has(cap::PHY_LORA),
        supports_duty_cycle_limit: has(cap::PHY_DUTY_LIMIT),
        supports_repeater: has(cap::REPEATER),
        supports_meshcore_forwarder: has(cap::MESHCORE_FORWARDER),
        supports_ident: has(cap::IDENT),
        supports_device_identity: has(cap::DEV_IDENTITY),
        supports_gnss: has(cap::GNSS),
        supports_advert: has(cap::ADVERT),
        supports_admin: has(cap::ADMIN),
        supports_alert: has(cap::ALERT),
        supports_ble: has(cap::BLE),
        supports_wifi_scan: has(cap::WIFI_SCAN),
        supports_wifi: has(cap::WIFI),
        supports_bridge_client: has(cap::BRIDGE_CLIENT),
        supports_ipv4: has(cap::IPV4),
        supports_ipv6: has(cap::IPV6),
        supports_reboot: has(cap::REBOOT),
        supports_save: has(cap::SAVE),
        supports_multi: has(cap::CMD_MULTI),
    })
}

/// One entry of `PROP_WIFI_NETWORKS`, in the form a device reports.
///
/// No credential: the reported form stops at the SSID, and a host that
/// wants to change one replaces the entry rather than reading it back.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpWifiNetworkRecord {
    pub hidden: bool,
    /// Whether the device may choose this network by itself. False means
    /// it joins only when a host names it.
    pub auto_join: bool,
    /// A `WIFI_SEC_*` code.
    pub security: u8,
    /// Arbitrary octets, not text: a display renders them as UTF-8 when
    /// they decode and as hex when they do not.
    pub ssid: Vec<u8>,
}

/// One access point a scan heard.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpWifiScanResultRecord {
    /// The security modes on offer, bit *n* for `WIFI_SEC_*` code *n*.
    /// **Zero means undetermined**, not "offers nothing".
    pub modes: u16,
    /// Center frequency of the primary 20 MHz channel.
    pub frequency_mhz: u16,
    pub rssi_dbm: i8,
    /// The key: one entry per access point, and the only thing that
    /// distinguishes two nameless ones.
    pub bssid: Vec<u8>,
    /// Empty when no name was reported, hidden or unread.
    pub ssid: Vec<u8>,
}

/// Why a device last started, as `PROP_RESET_REASON` classifies it.
/// The names are native code's to give; a code this build does not know
/// arrives as [`Self::Unrecognized`] rather than failing the reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpResetCause {
    PowerOn,
    External,
    Software,
    Restored,
    Crash,
    Assert,
    Other,
    /// The device could not tell why it reset.
    Unknown,
    Watchdog,
    Brownout,
    /// A reset code from newer firmware.
    Unrecognized {
        code: u32,
    },
}

impl UlcpResetCause {
    fn from_status(status: umsh_ulcp::Status) -> Self {
        use umsh_ulcp::Status;
        match status {
            Status::RESET_POWER_ON => Self::PowerOn,
            Status::RESET_EXTERNAL => Self::External,
            Status::RESET_SOFTWARE => Self::Software,
            Status::RESET_RESTORED => Self::Restored,
            Status::RESET_CRASH => Self::Crash,
            Status::RESET_ASSERT => Self::Assert,
            Status::RESET_OTHER => Self::Other,
            Status::RESET_UNKNOWN => Self::Unknown,
            Status::RESET_WATCHDOG => Self::Watchdog,
            Status::RESET_BROWNOUT => Self::Brownout,
            Status(code) => Self::Unrecognized { code },
        }
    }
}

/// `PROP_RESET_REASON`: the classified cause, and the hardware's own
/// account of it.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpResetReasonRecord {
    pub cause: UlcpResetCause,
    /// Device-authored text naming the hardware's reset cause, such as
    /// `SysRtcWdt (0x10)`. Machine text, shown verbatim; absent when the
    /// device gives none.
    pub detail: Option<String>,
}

/// `PROP_WIFI_LINK`: what the station is doing.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpWifiLinkRecord {
    /// A `WIFI_LINK_*` code.
    pub state: u8,
    /// A `WIFI_REASON_*` code, zero unless connecting.
    pub reason: u8,
    /// Present only while associated.
    pub bssid: Option<Vec<u8>>,
    /// Present only while associated.
    pub frequency_mhz: Option<u16>,
}

/// `PROP_IPV4_CONFIG` or `PROP_IPV6_CONFIG`.
///
/// One record for both families: the structures differ only in address
/// width, and a screen that rendered them from two records would be the
/// same screen twice.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct UlcpIpConfigRecord {
    /// An `IP_METHOD_*` code.
    pub method: u8,
    /// Four or sixteen octets under the static method, empty otherwise.
    pub address: Vec<u8>,
    pub prefix: u8,
    /// All-zero for no default route, empty when the method carries no
    /// address at all.
    pub gateway: Vec<u8>,
}

/// `PROP_IPV4_ADDRESS`: what the interface holds.
#[derive(Clone, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct UlcpIpv4AddressRecord {
    pub address: Vec<u8>,
    pub prefix: u8,
    /// All-zero when the network offered no way out, which is still
    /// ready.
    pub gateway: Vec<u8>,
}

/// One item of `PROP_IPV6_ADDRESSES`: an address the device holds, or a
/// router it has selected.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpIpv6ItemRecord {
    /// An `IPV6_*` item kind: 0 an address, 1 a router.
    pub kind: u8,
    pub address: Vec<u8>,
    /// The prefix the assignment carried. 128 on a router item, and on
    /// an address from DHCPv6, which assigns no prefix.
    pub prefix: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpBridgeLinkRecord {
    pub state: u8,
    pub reason: u8,
}

fn decode_bridge_key(value: &[u8]) -> Result<Vec<u8>, MobileError> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let bytes: [u8; 32] = value
        .try_into()
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    if !umsh_crypto::is_valid_ed25519_public_key(&umsh_core::PublicKey(bytes)) {
        return Err(MobileError::InvalidUlcpFrame);
    }
    Ok(bytes.to_vec())
}

/// Decode a server identity in either canonical UMSH address representation.
#[uniffi::export]
pub fn ulcp_bridge_server_key(input: String) -> Result<Vec<u8>, MobileError> {
    if input.trim().is_empty() {
        return Ok(Vec::new());
    }
    let key: umsh_core::PublicKey = input
        .trim()
        .parse()
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    decode_bridge_key(&key.0)
}

/// A LAN IP multicast group, or a unicast peer in its place, as an operator
/// types it, `GROUP:PORT` or a bare `GROUP` on the default port, in the
/// form the device reports it.
pub fn ulcp_lan_group(input: String) -> Result<String, MobileError> {
    let group = parse_lan_group(input.trim())?;
    Ok(SocketAddrV4::new(group.address.into(), group.port).to_string())
}

fn parse_lan_group(text: &str) -> Result<lan::Group, MobileError> {
    let address = match text.parse::<std::net::Ipv4Addr>() {
        Ok(group) => SocketAddrV4::new(group, lan::DEFAULT_PORT),
        Err(_) => text
            .parse::<SocketAddrV4>()
            .map_err(|_| MobileError::InvalidUlcpFrame)?,
    };
    let group = lan::Group {
        address: address.ip().octets(),
        port: address.port(),
    };
    // The device's own rule: neither unspecified nor broadcast, and a
    // nonzero port.
    lan::Group::decode(&group.encode()).ok_or(MobileError::InvalidUlcpFrame)
}

/// A diagnostic decoded by the shared wire codec. Empty successful values
/// are unavailable; malformed values fail inspection. Transport statuses
/// remain with the individual management answer.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum UlcpBatteryDiagnosticValue {
    Unavailable,
    Current { milliamps: i32 },
    Unsigned { value: u32 },
    Boolean { value: bool },
    Voltage { millivolts: u32 },
    Maximum,
    GaugeFormat { value: u32 },
}

#[uniffi::export]
pub fn inspect_ulcp_battery_diagnostic(
    property_id: u32,
    value: Vec<u8>,
) -> Result<UlcpBatteryDiagnosticValue, MobileError> {
    use umsh_ulcp::battery_diagnostics::{Value, VoltageRequest};
    Ok(
        match Value::decode(property_id, &value).map_err(|_| MobileError::InvalidUlcpFrame)? {
            None => UlcpBatteryDiagnosticValue::Unavailable,
            Some(Value::Current(milliamps)) => UlcpBatteryDiagnosticValue::Current { milliamps },
            Some(Value::Unsigned(value)) => UlcpBatteryDiagnosticValue::Unsigned { value },
            Some(Value::Bool(value)) => UlcpBatteryDiagnosticValue::Boolean { value },
            Some(Value::Voltage(VoltageRequest::Millivolts(millivolts))) => {
                UlcpBatteryDiagnosticValue::Voltage { millivolts }
            }
            Some(Value::Voltage(VoltageRequest::Maximum)) => UlcpBatteryDiagnosticValue::Maximum,
            Some(Value::Format(value)) => UlcpBatteryDiagnosticValue::GaugeFormat { value },
        },
    )
}

/// Everything the management screens show, all of it optional.
///
/// A category read answers a handful of properties, so anything outside
/// it is simply absent—this record says what the last read of *some*
/// category found, and a screen fills in from it whatever it recognizes.
/// The counterpart to [`UlcpSyncRecord`], which describes a whole device
/// and can insist on the properties every device must answer.
#[derive(Clone, Debug, Default, PartialEq, uniffi::Record)]
pub struct UlcpDevicePropertiesRecord {
    pub bridge_enabled: Option<bool>,
    pub bridge_host: Option<String>,
    pub bridge_port: Option<u16>,
    pub bridge_server_key: Option<Vec<u8>>,
    pub bridge_link: Option<UlcpBridgeLinkRecord>,
    pub lan_bearer_enabled: Option<bool>,
    /// The IP multicast group and port in effect, as `GROUP:PORT`. Written
    /// as `None`, it returns to the device's default.
    pub lan_bearer_group: Option<String>,
    /// Frames per minute the device takes from that group. Written as
    /// `None`, it returns to the device's default.
    pub lan_bearer_ingress_limit: Option<u16>,
    /// `PROP_LAN_BEARER_STATE`: 0 off, 1 active, 2 no network. Read-only.
    pub lan_bearer_state: Option<u8>,
    pub dev_key: Option<Vec<u8>>,
    pub battery: Option<UlcpBatteryRecord>,
    /// Ambient light in millilux. Empty means a measurement was unavailable.
    pub illuminance_millilux: Option<u32>,
    /// Tenths of kelvin; inner None is an unavailable sensor.
    pub temperatures: Option<Vec<Option<u16>>>,
    pub temperature_names: Option<Vec<String>>,
    pub phy_enabled: Option<bool>,
    pub frequency_khz: Option<u32>,
    pub transmit_power_dbm: Option<i8>,
    /// `PROP_PHY_DUTY_CYCLED_RX`: whether the radio sleeps between
    /// listening windows.
    pub duty_cycled_rx: Option<bool>,
    /// `PROP_PHY_RX_GAIN`: the receive gain setting in use.
    pub rx_gain_db: Option<i8>,
    /// `PROP_PHY_RX_GAINS`: every setting the device has, ascending.
    pub rx_gains_db: Option<Vec<i8>>,
    pub bandwidth_hz: Option<u32>,
    pub spreading_factor: Option<u8>,
    pub coding_rate_denom: Option<u8>,
    pub duty_cycle_now: Option<u16>,
    /// `PROP_PHY_RX_DUTY`: the share of the past hour other transmitters
    /// occupied the channel, on the scale of `duty_cycle_now`.
    pub rx_duty_cycle: Option<u16>,
    pub duty_cycle_limit: Option<u16>,
    pub stat_tx_packets: Option<u32>,
    pub stat_tx_channel_busy: Option<u32>,
    pub stat_rx_packets: Option<u32>,
    pub stat_rx_bad_crc: Option<u32>,
    pub stat_rx_non_umsh: Option<u32>,
    pub stat_rx_accepted: Option<u32>,
    pub stat_radio_resets: Option<u32>,
    pub stat_forwarded: Option<u32>,
    pub stat_forward_dropped: Option<u32>,
    pub stat_forward_cancelled: Option<u32>,
    /// `PROP_MAC_REPEATERS_HEARD`: repeaters heard in the past hour. What
    /// is so now, not a counter: a reset leaves it.
    pub repeaters_heard: Option<u8>,
    pub stat_meshcore_seen: Option<u32>,
    pub stat_meshcore_forwarded_routed: Option<u32>,
    pub stat_meshcore_forwarded_flood: Option<u32>,
    pub stat_meshcore_declined: Option<u32>,
    pub device_name: Option<String>,
    /// `None` is the device deriving its own role, which reads the same
    /// as never having been told.
    pub ident_role: Option<u8>,
    pub ident_mobile: Option<bool>,
    /// `PROP_IDENT_LOCATION` verbatim. Empty is a device advertising no
    /// position, which is different from not having been asked.
    pub ident_location: Option<Vec<u8>>,
    pub ident_latitude_deg: Option<f64>,
    pub ident_longitude_deg: Option<f64>,
    /// Width of the advertised cell at the equator, in meters—what the
    /// length of the location actually discloses.
    pub ident_location_cell_meters: Option<f64>,
    pub ident_altitude_m: Option<i32>,
    pub dev_discoverable: Option<bool>,
    /// Whether the device maintains its own advertised position. Set,
    /// the location and altitude above are the device's to write and a
    /// host's write is refused.
    pub gnss_ident_update: Option<bool>,
    pub gnss_ident_precision: Option<u8>,
    /// `PROP_UPTIME`: seconds since the device booted. Absent on a
    /// device that does not report it.
    pub uptime_seconds: Option<u32>,
    /// `PROP_RESET_REASON`: why the device last started. Absent on a
    /// device that does not report it.
    pub reset_reason: Option<UlcpResetReasonRecord>,
    /// `PROP_PANIC_MESSAGE`: what the previous boot recorded as it
    /// crashed, verbatim. Empty when it recorded nothing; absent on a
    /// device that cannot record one.
    pub panic_message: Option<String>,
    pub advert_interval_seconds: Option<u32>,
    pub beacon_interval_seconds: Option<u32>,
    pub startup_beacon: Option<bool>,
    pub gnss_enabled: Option<bool>,
    pub display_motion_wake_enabled: Option<bool>,
    /// What the receiver currently sees. Read-only, and absent on a
    /// device with no receiver.
    pub gnss: Option<UlcpGnssRecord>,
    pub gnss_time_trust: Option<bool>,
    /// Whether the device can be reached over Bluetooth.
    pub ble_enabled: Option<bool>,
    /// How many hosts are paired with it. Read-only, and absent on a
    /// device that does not manage its own bonds.
    pub ble_bond_count: Option<u8>,
    /// Whether a host is on the device's Bluetooth right now: 0 nobody,
    /// 1 connected, 2 attached and running ULCP. Read-only, and always 2
    /// when the question was asked over Bluetooth—the session asking is
    /// the session it reports.
    pub ble_link: Option<u8>,
    /// Whether a pairing window is open. Read-write, and absent on a
    /// device that does not manage its own bonds.
    pub ble_pairing: Option<bool>,
    /// The device's Bluetooth identity address, six octets, most
    /// significant first. Never the rotating address it advertises.
    /// Read-only, and absent on a device that will not report one.
    pub ble_address: Option<Vec<u8>>,
    /// Whether the Wi-Fi station is up.
    pub wifi_enabled: Option<bool>,
    /// The networks the device knows, without their credentials.
    pub wifi_networks: Option<Vec<UlcpWifiNetworkRecord>>,
    /// The network the station is on or joining. Live, never saved.
    /// **Present and empty** means it is searching, paused, or off;
    /// absent means the property was not read.
    pub wifi_network: Option<Vec<u8>>,
    /// Whether a scan is running.
    pub wifi_scanning: Option<bool>,
    /// What the current or last scan found, strongest first.
    pub wifi_scan_results: Option<Vec<UlcpWifiScanResultRecord>>,
    /// What the station is doing.
    pub wifi_link: Option<UlcpWifiLinkRecord>,
    /// Signal of the current association. Absent when the link is down
    /// and on a device whose stack will not report it.
    pub wifi_rssi_dbm: Option<i8>,
    /// The station's MAC address. Absent on a device that will not
    /// report one.
    pub wifi_mac: Option<Vec<u8>>,
    /// IPv4 readiness, an `IP_*` code.
    pub ipv4_state: Option<u8>,
    pub ipv4_config: Option<UlcpIpConfigRecord>,
    /// The IPv4 address in effect. Absent when the family is not ready.
    pub ipv4_address: Option<UlcpIpv4AddressRecord>,
    /// IPv6 readiness, from the same enumeration as `ipv4_state`.
    pub ipv6_state: Option<u8>,
    pub ipv6_config: Option<UlcpIpConfigRecord>,
    /// The IPv6 addresses and routers in effect.
    pub ipv6_addresses: Option<Vec<UlcpIpv6ItemRecord>>,
    /// Configured resolvers. Present and empty means "use what the
    /// network provides", which is the default.
    pub ip_dns: Option<Vec<Vec<u8>>>,
    /// The resolvers actually in use, whatever their source.
    pub ip_resolvers: Option<Vec<Vec<u8>>>,
    /// What the device's clock read when it answered. Present when the
    /// clock was asked about; the inner epoch is absent on a device that
    /// has not found the time.
    pub time: Option<UlcpTimeRecord>,
    /// `PROP_TZ_RULE`, a POSIX TZ rule.
    pub tz_rule: Option<String>,
    pub time_24h: Option<bool>,
    /// `PROP_MAC_REPEATER_MODE`: 0 off, 1 on, 2 adaptive.
    pub repeater_mode: Option<u8>,
    /// `PROP_MAC_REPEATER_STATE`: 0 off, 1 forwarding, 2 standby,
    /// 3 engaged, 4 withheld. Read-only.
    pub repeater_state: Option<u8>,
    pub repeater_regions: Option<Vec<String>>,
    pub repeater_default_region: Option<Vec<u8>>,
    pub repeater_min_rssi_dbm: Option<i16>,
    pub repeater_min_snr_db: Option<i8>,
    pub meshcore_forwarding_enabled: Option<bool>,
    /// `PROP_MESHCORE_REGION_POLICY`: 0 open, 1 scoped only, 2 ignore.
    pub meshcore_region_policy: Option<u8>,
    /// `PROP_MESHCORE_REGIONS`, without the `#` the device supplies.
    pub meshcore_regions: Option<Vec<String>>,
    pub dev_peer_keys: Option<Vec<Vec<u8>>>,
    pub dev_admin_keys: Option<Vec<Vec<u8>>>,
    /// `PROP_LIMITS`: 0 off, 1 settings, 2 supervised.
    pub limits: Option<u8>,
}

/// Encode a place as the cell a device advertises it from.
///
/// The counterpart to the latitude and longitude an inspection reports:
/// what goes on the air is a cell rather than a point, and how large that
/// cell is—the precision, which is also the value's length—is what the
/// device discloses. See [`ulcp_location_cell_meters`] for what each
/// precision is worth in meters.
///
/// Precision must be 1 through 7. A coordinate outside its own range is
/// refused rather than wrapped: a longitude of 200° is a typo, not a
/// place.
pub fn ulcp_encode_location(
    latitude_deg: f64,
    longitude_deg: f64,
    precision: u8,
) -> Result<Vec<u8>, MobileError> {
    if !(1..=MAX_PRECISION).contains(&precision)
        || !(-90.0..=90.0).contains(&latitude_deg)
        || !(-180.0..=180.0).contains(&longitude_deg)
    {
        return Err(MobileError::InvalidUlcpFrame);
    }
    // Through the exact constructor rather than the float one: at the
    // finest precisions, rounding a typed-in coordinate into a binary
    // float can land it in the neighboring cell.
    let e7 = |degrees: f64| (degrees * 1e7).round() as i32;
    Ok(
        NodeLocation::from_e7(e7(latitude_deg), e7(longitude_deg), precision)
            .as_bytes()
            .to_vec(),
    )
}

/// Present one remembered value as the property frame the inspectors read.
///
/// What [`ulcp_records_from_answers`] does for a fresh answer, for a value
/// that came out of a cache instead. Cached octets and answered octets are
/// the same octets, so they decode through the same path—and a caller
/// never has to know which command byte a reported value wears.
#[uniffi::export]
pub fn ulcp_property_record(property_id: u32, value: Vec<u8>) -> UlcpPropertyFrameRecord {
    UlcpPropertyFrameRecord {
        // A management exchange is correlated by its envelope token, so
        // every request on one carries transaction zero.
        transaction_id: 0,
        command: Cmd::PropIs as u8,
        property_id,
        value,
    }
}

/// Decode whatever a category read answered.
///
/// Nothing is required and nothing fails: a property that did not come
/// back, or came back undecodable, is left absent. Which properties were
/// *refused* is a separate question, and the answers to the read say so
/// directly.
#[uniffi::export]
pub fn inspect_ulcp_properties(
    responses: Vec<UlcpPropertyFrameRecord>,
) -> UlcpDevicePropertiesRecord {
    let at = &responses;
    let location = optional_value(at, prop::IDENT_LOCATION, |value| {
        Ok::<Vec<u8>, MobileError>(value.to_vec())
    });
    let placed = location
        .as_ref()
        .filter(|bytes| !bytes.is_empty())
        .map(|bytes| NodeLocation::from_bytes(bytes).center());

    UlcpDevicePropertiesRecord {
        bridge_enabled: optional_value(at, prop::BRIDGE_ENABLED, decode_bool),
        bridge_host: optional_value(at, prop::BRIDGE_HOST, |value| {
            let text = core::str::from_utf8(
                value
                    .strip_suffix(&[0])
                    .ok_or(MobileError::InvalidUlcpFrame)?,
            )
            .map_err(|_| MobileError::InvalidUlcpFrame)?;
            if !umsh_ulcp::bridge::valid_host(text) {
                return Err(MobileError::InvalidUlcpFrame);
            }
            Ok(text.to_string())
        }),
        bridge_port: optional_value(at, prop::BRIDGE_PORT, decode_u16),
        bridge_server_key: optional_value(at, prop::BRIDGE_SERVER_KEY, decode_bridge_key),
        dev_key: optional_value(at, prop::DEV_KEY, decode_bridge_key),
        bridge_link: optional_value(at, prop::BRIDGE_LINK, |value| {
            let link =
                umsh_ulcp::bridge::Link::decode(value).ok_or(MobileError::InvalidUlcpFrame)?;
            Ok(UlcpBridgeLinkRecord {
                state: link.state as u8,
                reason: link.reason as u8,
            })
        }),
        lan_bearer_enabled: optional_value(at, prop::LAN_BEARER_ENABLED, decode_bool),
        lan_bearer_group: optional_value(at, prop::LAN_BEARER_GROUP, |value| {
            let group = lan::Group::decode(value).ok_or(MobileError::InvalidUlcpFrame)?;
            Ok(SocketAddrV4::new(group.address.into(), group.port).to_string())
        }),
        lan_bearer_ingress_limit: optional_value(at, prop::LAN_BEARER_INGRESS_LIMIT, decode_u16),
        lan_bearer_state: optional_value(at, prop::LAN_BEARER_STATE, |value| {
            let state = decode_u8(value)?;
            lan::State::decode(state)
                .map(|_| state)
                .ok_or(MobileError::InvalidUlcpFrame)
        }),
        battery: optional_value(at, prop::BATTERY, |value| {
            inspect_ulcp_battery(value.to_vec())
        }),
        illuminance_millilux: optional_value(at, prop::ILLUMINANCE, |value| {
            decode_optional(value, decode_u32)
        })
        .flatten(),
        temperatures: property_value(at, prop::TEMPERATURES)
            .ok()
            .and_then(|value| {
                umsh_ulcp::temperature::readings(value)
                    .ok()
                    .map(|values| values.collect())
            }),
        temperature_names: property_value(at, prop::TEMPERATURE_NAMES)
            .ok()
            .and_then(|value| {
                umsh_ulcp::temperature::names(value)
                    .ok()
                    .map(|names| names.map(str::to_owned).collect())
            }),
        phy_enabled: optional_value(at, prop::PHY_ENABLED, decode_bool),
        frequency_khz: optional_value(at, prop::PHY_FREQ, decode_u32),
        transmit_power_dbm: optional_value(at, prop::PHY_TX_POWER, decode_i8),
        duty_cycled_rx: optional_value(at, prop::PHY_DUTY_CYCLED_RX, decode_bool),
        rx_gain_db: optional_value(at, prop::PHY_RX_GAIN, decode_i8),
        rx_gains_db: optional_value(at, prop::PHY_RX_GAINS, decode_rx_gains),
        bandwidth_hz: optional_value(at, prop::PHY_LORA_BW, decode_u32),
        spreading_factor: optional_value(at, prop::PHY_LORA_SF, decode_u8),
        coding_rate_denom: optional_value(at, prop::PHY_LORA_CR, decode_u8),
        duty_cycle_now: optional_value(at, prop::PHY_DUTY_NOW, decode_u16),
        rx_duty_cycle: optional_value(at, prop::PHY_RX_DUTY, decode_u16),
        duty_cycle_limit: optional_value(at, prop::PHY_DUTY_LIMIT, decode_u16),
        stat_tx_packets: optional_value(at, prop::STAT_TX_PACKETS, decode_u32),
        stat_tx_channel_busy: optional_value(at, prop::STAT_TX_CHANNEL_BUSY, decode_u32),
        stat_rx_packets: optional_value(at, prop::STAT_RX_PACKETS, decode_u32),
        stat_rx_bad_crc: optional_value(at, prop::STAT_RX_BAD_CRC, decode_u32),
        stat_rx_non_umsh: optional_value(at, prop::STAT_RX_NON_UMSH, decode_u32),
        stat_rx_accepted: optional_value(at, prop::STAT_RX_ACCEPTED, decode_u32),
        stat_radio_resets: optional_value(at, prop::STAT_RADIO_RESETS, decode_u32),
        stat_forwarded: optional_value(at, prop::STAT_FORWARDED, decode_u32),
        stat_forward_dropped: optional_value(at, prop::STAT_FORWARD_DROPPED, decode_u32),
        stat_forward_cancelled: optional_value(at, prop::STAT_FORWARD_CANCELLED, decode_u32),
        repeaters_heard: optional_value(at, prop::MAC_REPEATERS_HEARD, decode_u8),
        stat_meshcore_seen: optional_value(at, prop::STAT_MESHCORE_SEEN, decode_u32),
        stat_meshcore_forwarded_routed: optional_value(
            at,
            prop::STAT_MESHCORE_FORWARDED_ROUTED,
            decode_u32,
        ),
        stat_meshcore_forwarded_flood: optional_value(
            at,
            prop::STAT_MESHCORE_FORWARDED_FLOOD,
            decode_u32,
        ),
        stat_meshcore_declined: optional_value(at, prop::STAT_MESHCORE_DECLINED, decode_u32),
        device_name: optional_value(at, prop::DEV_NAME, decode_device_name).flatten(),
        ident_role: optional_value(at, prop::IDENT_ROLE, |value| {
            decode_optional(value, decode_u8)
        })
        .flatten(),
        ident_mobile: optional_value(at, prop::IDENT_MOBILE, decode_bool),
        ident_latitude_deg: placed.map(|(latitude, _)| latitude.into()),
        ident_longitude_deg: placed.map(|(_, longitude)| longitude.into()),
        ident_location_cell_meters: location
            .as_ref()
            .filter(|bytes| !bytes.is_empty())
            .and_then(|bytes| ulcp_location_cell_meters(bytes.len() as u8)),
        ident_location: location,
        ident_altitude_m: optional_value(at, prop::IDENT_ALTITUDE, decode_optional_altitude)
            .flatten(),
        dev_discoverable: optional_value(at, prop::DEV_DISCOVERABLE, decode_bool),
        gnss_ident_update: optional_value(at, prop::GNSS_IDENT_UPDATE, decode_bool),
        gnss_ident_precision: optional_value(at, prop::GNSS_IDENT_PRECISION, decode_precision),
        uptime_seconds: optional_value(at, prop::UPTIME, decode_u32),
        reset_reason: optional_value(at, prop::RESET_REASON, decode_reset_reason),
        panic_message: optional_value(at, prop::PANIC_MESSAGE, |value| {
            Ok(decode_lossy_string(value))
        }),
        advert_interval_seconds: optional_value(at, prop::ADVERT_INTERVAL, decode_u32),
        beacon_interval_seconds: optional_value(at, prop::BEACON_INTERVAL, decode_u32),
        startup_beacon: optional_value(at, prop::STARTUP_BEACON, decode_bool),
        gnss_enabled: optional_value(at, prop::GNSS_ENABLED, decode_bool),
        display_motion_wake_enabled: optional_value(
            at,
            prop::DISPLAY_MOTION_WAKE_ENABLED,
            decode_bool,
        ),
        gnss: gnss_readout(at),
        gnss_time_trust: optional_value(at, prop::GNSS_TIME_TRUST, decode_bool),
        ble_enabled: optional_value(at, prop::BLE_ENABLED, decode_bool),
        ble_bond_count: optional_value(at, prop::BLE_BOND_COUNT, decode_u8),
        ble_link: optional_value(at, prop::BLE_LINK, decode_u8),
        ble_pairing: optional_value(at, prop::BLE_PAIRING, decode_bool),
        ble_address: optional_value(at, prop::BLE_ADDRESS, |value| {
            umsh_ulcp::ble::BleAddress::decode(value)
                .map(|address| address.octets.to_vec())
                .ok_or(MobileError::InvalidUlcpFrame)
        }),
        wifi_enabled: optional_value(at, prop::WIFI_ENABLED, decode_bool),
        wifi_networks: optional_value(at, prop::WIFI_NETWORKS, decode_wifi_networks),
        // Kept as octets rather than a string: an SSID is arbitrary
        // bytes, and the empty value is the deselected state rather than
        // an absent answer.
        wifi_network: optional_value(at, prop::WIFI_NETWORK, |value| {
            Ok::<Vec<u8>, MobileError>(value.to_vec())
        }),
        wifi_scanning: optional_value(at, prop::WIFI_SCANNING, decode_bool),
        wifi_scan_results: optional_value(at, prop::WIFI_SCAN_RESULTS, decode_wifi_scan_results),
        wifi_link: optional_value(at, prop::WIFI_LINK, decode_wifi_link),
        // Empty while the link is down, which is an absent reading
        // rather than a signal of zero.
        wifi_rssi_dbm: optional_value(at, prop::WIFI_RSSI, |value| {
            decode_optional(value, decode_i8)
        })
        .flatten(),
        wifi_mac: optional_value(at, prop::WIFI_MAC, |value| {
            if value.len() == wifi::MAC_LEN {
                Ok(value.to_vec())
            } else {
                Err(MobileError::InvalidUlcpFrame)
            }
        }),
        ipv4_state: optional_value(at, prop::IPV4_STATE, decode_u8),
        ipv4_config: optional_value(at, prop::IPV4_CONFIG, decode_ipv4_config),
        ipv4_address: optional_value(at, prop::IPV4_ADDRESS, |value| {
            decode_optional(value, decode_ipv4_address)
        })
        .flatten(),
        ipv6_state: optional_value(at, prop::IPV6_STATE, decode_u8),
        ipv6_config: optional_value(at, prop::IPV6_CONFIG, decode_ipv6_config),
        ipv6_addresses: optional_value(at, prop::IPV6_ADDRESSES, decode_ipv6_addresses),
        ip_dns: optional_value(at, prop::IP_DNS, decode_resolver_list),
        ip_resolvers: optional_value(at, prop::IP_RESOLVERS, decode_resolver_list),
        time: optional_value(at, prop::TIME, |value| {
            Ok::<UlcpTimeRecord, MobileError>(UlcpTimeRecord {
                epoch_seconds: decode_optional(value, decode_u32)?,
            })
        }),
        tz_rule: optional_value(at, prop::TZ_RULE, decode_tz_rule),
        time_24h: optional_value(at, prop::TIME_24H, decode_bool),
        repeater_mode: optional_value(at, prop::MAC_REPEATER_MODE, decode_u8),
        repeater_state: optional_value(at, prop::MAC_REPEATER_STATE, decode_u8),
        repeater_regions: optional_value(at, prop::MAC_REPEATER_REGIONS, decode_region_list),
        repeater_default_region: optional_value(
            at,
            prop::MAC_REPEATER_DEFAULT_REGION,
            decode_optional_region,
        )
        .flatten(),
        repeater_min_rssi_dbm: optional_value(at, prop::MAC_REPEATER_MIN_RSSI, |value| {
            decode_optional(value, decode_i16)
        })
        .flatten(),
        repeater_min_snr_db: optional_value(at, prop::MAC_REPEATER_MIN_SNR, |value| {
            decode_optional(value, decode_i8)
        })
        .flatten(),
        meshcore_forwarding_enabled: optional_value(
            at,
            prop::MESHCORE_FORWARDING_ENABLED,
            decode_bool,
        ),
        meshcore_region_policy: optional_value(
            at,
            prop::MESHCORE_REGION_POLICY,
            decode_meshcore_region_policy,
        ),
        meshcore_regions: optional_value(at, prop::MESHCORE_REGIONS, decode_region_list),
        dev_peer_keys: optional_value(
            at,
            prop::DEV_PEERS,
            decode_fixed_list::<{ items::PUBLIC_KEY_LEN }>,
        ),
        dev_admin_keys: optional_value(
            at,
            prop::DEV_ADMINS,
            decode_fixed_list::<{ items::PUBLIC_KEY_LEN }>,
        ),
        // A level from a newer device is still its level: the picker
        // shows it as one of its own.
        limits: optional_value(at, prop::LIMITS, decode_u8),
    }
}

/// Fold whatever positioning properties came back into one readout.
///
/// `None` unless the fix indicator arrived: without it there is nothing
/// to say whether the rest describes a position or the absence of one.
fn gnss_readout(responses: &[UlcpPropertyFrameRecord]) -> Option<UlcpGnssRecord> {
    let mut snapshot = GnssSnapshot::SEARCHING;
    property_value(responses, prop::GNSS_FIX)
        .ok()
        .and_then(|value| snapshot.absorb(prop::GNSS_FIX, value).ok())?;
    for key in [
        prop::GNSS_LOCATION,
        prop::GNSS_ALTITUDE,
        prop::GNSS_PRECISION,
        prop::GNSS_SATELLITES,
    ] {
        if let Ok(value) = property_value(responses, key) {
            let _ = snapshot.absorb(key, value);
        }
    }
    Some(gnss_record(&snapshot))
}

/// `PROP_IDENT_ALTITUDE`: empty, or a minimal-length signed integer.
fn decode_optional_altitude(value: &[u8]) -> Result<Option<i32>, MobileError> {
    match value {
        [] => Ok(None),
        bytes => umsh_ulcp::sint::decode(bytes)
            .map(Some)
            .map_err(|_| MobileError::InvalidUlcpFrame),
    }
}

/// Encode only the properties the operator actually changed.
///
/// The whole point of the category screens: a device several hops away
/// takes one write for one edit, rather than a restatement of its entire
/// configuration. `dirty_property_ids` names what was edited; anything
/// else in `desired` is ignored, so a record filled in from a stale
/// cache cannot write stale values back.
///
/// The radio is bracketed when any of its parameters move: the PHY goes
/// down first and comes back up last, so a device is never asked to
/// change the frequency it is transmitting on.
#[uniffi::export]
pub fn ulcp_dirty_writes(
    desired: UlcpDevicePropertiesRecord,
    dirty_property_ids: Vec<u32>,
) -> Result<Vec<MobileMeshPropertyWriteRecord>, MobileError> {
    let mut dirty: Vec<u32> = dirty_property_ids;
    dirty.sort_unstable();
    dirty.dedup();

    let mut values: Vec<(u32, Vec<u8>)> = Vec::new();
    for key in &dirty {
        // A property named as edited whose value is absent is a caller
        // mistake: there is nothing to write, and silently skipping it
        // would report success for an edit that never happened.
        let missing = || MobileError::InvalidUlcpFrame;
        let value = match *key {
            prop::PHY_ENABLED => vec![desired.phy_enabled.ok_or_else(missing)? as u8],
            prop::PHY_FREQ => desired
                .frequency_khz
                .ok_or_else(missing)?
                .to_le_bytes()
                .to_vec(),
            prop::PHY_TX_POWER => vec![desired.transmit_power_dbm.ok_or_else(missing)? as u8],
            prop::PHY_DUTY_CYCLED_RX => vec![desired.duty_cycled_rx.ok_or_else(missing)? as u8],
            prop::PHY_RX_GAIN => vec![desired.rx_gain_db.ok_or_else(missing)? as u8],
            prop::PHY_LORA_BW => desired
                .bandwidth_hz
                .ok_or_else(missing)?
                .to_le_bytes()
                .to_vec(),
            prop::PHY_LORA_SF => vec![desired.spreading_factor.ok_or_else(missing)?],
            prop::PHY_LORA_CR => vec![desired.coding_rate_denom.ok_or_else(missing)?],
            prop::PHY_DUTY_LIMIT => desired
                .duty_cycle_limit
                .ok_or_else(missing)?
                .to_le_bytes()
                .to_vec(),
            prop::STAT_TX_PACKETS
            | prop::STAT_TX_CHANNEL_BUSY
            | prop::STAT_RX_PACKETS
            | prop::STAT_RX_BAD_CRC
            | prop::STAT_RX_NON_UMSH
            | prop::STAT_RX_ACCEPTED
            | prop::STAT_RADIO_RESETS
            | prop::STAT_FORWARDED
            | prop::STAT_FORWARD_DROPPED
            | prop::STAT_FORWARD_CANCELLED
            | prop::STAT_MESHCORE_SEEN
            | prop::STAT_MESHCORE_FORWARDED_ROUTED
            | prop::STAT_MESHCORE_FORWARDED_FLOOD
            | prop::STAT_MESHCORE_DECLINED => 0u32.to_le_bytes().to_vec(),
            prop::DEV_NAME => desired
                .device_name
                .clone()
                .ok_or_else(missing)?
                .into_bytes(),
            // Empty is a legitimate value for both: the device derives
            // its own role, and advertises no position.
            prop::IDENT_ROLE => desired
                .ident_role
                .map(|role| vec![role])
                .unwrap_or_default(),
            prop::IDENT_MOBILE => vec![desired.ident_mobile.ok_or_else(missing)? as u8],
            prop::IDENT_LOCATION => {
                let location = desired.ident_location.clone().unwrap_or_default();
                if location.len() > MAX_PRECISION as usize {
                    return Err(MobileError::InvalidUlcpFrame);
                }
                location
            }
            prop::IDENT_ALTITUDE => match desired.ident_altitude_m {
                Some(meters) => {
                    let mut buf = [0u8; umsh_ulcp::sint::MAX_LEN];
                    let len = umsh_ulcp::sint::encode(meters, &mut buf)
                        .map_err(|_| MobileError::InvalidUlcpFrame)?;
                    buf[..len].to_vec()
                }
                None => Vec::new(),
            },
            prop::DEV_DISCOVERABLE => vec![desired.dev_discoverable.ok_or_else(missing)? as u8],
            prop::GNSS_ENABLED => vec![desired.gnss_enabled.ok_or_else(missing)? as u8],
            prop::DISPLAY_MOTION_WAKE_ENABLED => {
                vec![desired.display_motion_wake_enabled.ok_or_else(missing)? as u8]
            }
            prop::GNSS_IDENT_UPDATE => vec![desired.gnss_ident_update.ok_or_else(missing)? as u8],
            prop::GNSS_IDENT_PRECISION => {
                let precision = desired.gnss_ident_precision.ok_or_else(missing)?;
                if !(1..=MAX_PRECISION).contains(&precision) {
                    return Err(MobileError::InvalidUlcpFrame);
                }
                vec![precision]
            }
            prop::GNSS_TIME_TRUST => vec![desired.gnss_time_trust.ok_or_else(missing)? as u8],
            // The bond count and link state are read-only and have no
            // arms here; the reachability and pairing-window toggles are
            // what a phone can write.
            prop::BLE_ENABLED => vec![desired.ble_enabled.ok_or_else(missing)? as u8],
            prop::BLE_PAIRING => vec![desired.ble_pairing.ok_or_else(missing)? as u8],
            prop::WIFI_ENABLED => vec![desired.wifi_enabled.ok_or_else(missing)? as u8],
            prop::BRIDGE_ENABLED => vec![desired.bridge_enabled.ok_or_else(missing)? as u8],
            prop::BRIDGE_HOST => {
                let host = desired.bridge_host.as_ref().ok_or_else(missing)?;
                if !umsh_ulcp::bridge::valid_host(host) {
                    return Err(missing());
                }
                let mut bytes = host.as_bytes().to_vec();
                bytes.push(0);
                bytes
            }
            prop::BRIDGE_PORT => {
                let port = desired.bridge_port.ok_or_else(missing)?;
                if port == 0 {
                    return Err(missing());
                }
                port.to_le_bytes().to_vec()
            }
            prop::BRIDGE_SERVER_KEY => {
                decode_bridge_key(desired.bridge_server_key.as_deref().ok_or_else(missing)?)?
            }
            prop::LAN_BEARER_ENABLED => vec![desired.lan_bearer_enabled.ok_or_else(missing)? as u8],
            // Empty returns either to the device's own default, which a
            // device never reports, so absent here is never a value that
            // failed to read.
            prop::LAN_BEARER_GROUP => match desired.lan_bearer_group.as_deref() {
                Some(group) => parse_lan_group(group)?.encode().to_vec(),
                None => Vec::new(),
            },
            prop::LAN_BEARER_INGRESS_LIMIT => match desired.lan_bearer_ingress_limit {
                Some(0) => return Err(missing()),
                Some(limit) => limit.to_le_bytes().to_vec(),
                None => Vec::new(),
            },
            prop::WIFI_SCANNING => vec![desired.wifi_scanning.ok_or_else(missing)? as u8],
            // The empty value deselects, which is a state a host writes
            // deliberately, so an empty SSID here is a value and not a
            // missing one.
            prop::WIFI_NETWORK => desired.wifi_network.clone().ok_or_else(missing)?,
            prop::IPV4_CONFIG => encode_ip_config(
                desired.ipv4_config.as_ref().ok_or_else(missing)?,
                IpFamily::V4,
            )?,
            prop::IPV6_CONFIG => encode_ip_config(
                desired.ipv6_config.as_ref().ok_or_else(missing)?,
                IpFamily::V6,
            )?,
            // The whole set travels: a resolver list is two or three
            // items that are edited together, and the device replaces
            // what it holds with what arrives.
            prop::IP_DNS => encode_resolver_list(desired.ip_dns.as_ref().ok_or_else(missing)?)?,
            // Empty clears the clock back to unknown, which is what a
            // device reports before its first fix.
            prop::TIME => desired
                .time
                .ok_or_else(missing)?
                .epoch_seconds
                .map(|epoch| epoch.to_le_bytes().to_vec())
                .unwrap_or_default(),
            prop::TZ_RULE => encode_tz_rule(desired.tz_rule.as_deref().ok_or_else(missing)?)?,
            prop::TIME_24H => vec![desired.time_24h.ok_or_else(missing)? as u8],
            prop::ADVERT_INTERVAL => desired
                .advert_interval_seconds
                .ok_or_else(missing)?
                .to_le_bytes()
                .to_vec(),
            prop::BEACON_INTERVAL => desired
                .beacon_interval_seconds
                .ok_or_else(missing)?
                .to_le_bytes()
                .to_vec(),
            prop::STARTUP_BEACON => vec![desired.startup_beacon.ok_or_else(missing)? as u8],
            prop::MAC_REPEATER_MODE => vec![desired.repeater_mode.ok_or_else(missing)?],
            prop::MAC_REPEATER_REGIONS => encode_region_list(
                desired
                    .repeater_regions
                    .clone()
                    .ok_or_else(missing)?
                    .as_slice(),
            )?,
            // Empty is "never tag" and "no threshold" respectively.
            prop::MAC_REPEATER_DEFAULT_REGION => {
                let region = desired.repeater_default_region.clone().unwrap_or_default();
                if !region.is_empty() && region.len() != items::REGION_CODE_LEN {
                    return Err(MobileError::InvalidUlcpFrame);
                }
                region
            }
            prop::MAC_REPEATER_MIN_RSSI => desired
                .repeater_min_rssi_dbm
                .map(|rssi| rssi.to_le_bytes().to_vec())
                .unwrap_or_default(),
            prop::MAC_REPEATER_MIN_SNR => desired
                .repeater_min_snr_db
                .map(|snr| vec![snr as u8])
                .unwrap_or_default(),
            prop::MESHCORE_FORWARDING_ENABLED => {
                vec![desired.meshcore_forwarding_enabled.ok_or_else(missing)? as u8]
            }
            prop::MESHCORE_REGION_POLICY => vec![validate_meshcore_region_policy(
                desired.meshcore_region_policy.ok_or_else(missing)?,
            )?],
            prop::MESHCORE_REGIONS => encode_meshcore_region_list(
                desired.meshcore_regions.as_deref().ok_or_else(missing)?,
            )?,
            prop::LIMITS => match desired.limits.ok_or_else(missing)? {
                level if level <= limit_level::MAX => vec![level],
                _ => return Err(MobileError::InvalidUlcpFrame),
            },
            // Everything else is either read-only or edited as a table,
            // one entry at a time.
            _ => return Err(MobileError::InvalidUlcpFrame),
        };
        values.push((*key, value));
    }

    // Bracket the radio when anything it is transmitting under moves.
    const RADIO: [u32; 6] = [
        prop::PHY_FREQ,
        prop::PHY_TX_POWER,
        prop::PHY_LORA_BW,
        prop::PHY_LORA_SF,
        prop::PHY_LORA_CR,
        prop::PHY_DUTY_LIMIT,
    ];
    if values.iter().any(|(key, _)| RADIO.contains(key)) {
        let ends_enabled = match values.iter().find(|(key, _)| *key == prop::PHY_ENABLED) {
            Some((_, value)) => value.first() == Some(&1),
            // Not edited, so it ends however it started—which the
            // caller states by filling this in from the last read.
            None => desired.phy_enabled.unwrap_or(true),
        };
        values.retain(|(key, _)| *key != prop::PHY_ENABLED);
        values.insert(0, (prop::PHY_ENABLED, vec![0]));
        values.push((prop::PHY_ENABLED, vec![ends_enabled as u8]));
    }

    // A newly enabled client sees its endpoint and pin first, a newly
    // enabled LAN link its IP group, and newly enabled MeshCore forwarding its
    // region settings. Disabling stays first, so an operator can stop any
    // of them before changing its settings.
    for enable_key in [
        prop::BRIDGE_ENABLED,
        prop::LAN_BEARER_ENABLED,
        prop::MESHCORE_FORWARDING_ENABLED,
    ] {
        if let Some(index) = values
            .iter()
            .position(|(key, value)| *key == enable_key && value == &[1])
        {
            let enable = values.remove(index);
            values.push(enable);
        }
    }
    Ok(values
        .into_iter()
        .map(|(property_id, value)| MobileMeshPropertyWriteRecord { property_id, value })
        .collect())
}

/// Properties only ever written as a set. Writing part of a modem profile
/// or part of a forwarding policy leaves the device running a configuration
/// nobody asked for, so one unreadable member withdraws the whole group.
/// These are the same groupings the reduction reports as a unit.
const WHOLE_WRITE_GROUPS: [&[u32]; 5] = [
    &[prop::PHY_LORA_BW, prop::PHY_LORA_SF, prop::PHY_LORA_CR],
    &[
        prop::MAC_REPEATER_MODE,
        prop::MAC_REPEATER_REGIONS,
        prop::MAC_REPEATER_DEFAULT_REGION,
        prop::MAC_REPEATER_MIN_RSSI,
        prop::MAC_REPEATER_MIN_SNR,
    ],
    // A group of its own rather than part of the policy above: a device
    // whose MeshCore half will not read can still forward its own traffic.
    &[
        prop::MESHCORE_FORWARDING_ENABLED,
        prop::MESHCORE_REGION_POLICY,
        prop::MESHCORE_REGIONS,
    ],
    &[
        prop::GNSS_ENABLED,
        prop::GNSS_IDENT_UPDATE,
        prop::GNSS_IDENT_PRECISION,
        prop::GNSS_TIME_TRUST,
    ],
    &[
        prop::ADVERT_INTERVAL,
        prop::BEACON_INTERVAL,
        prop::STARTUP_BEACON,
    ],
];

/// The capability-gated half of an inspection: properties the device is
/// expected to answer, each of which it may nevertheless decline.
struct ExpectedProperties<'a> {
    responses: &'a [UlcpPropertyFrameRecord],
    unreadable: Vec<u32>,
}

impl ExpectedProperties<'_> {
    /// Decode `key` when the device advertises the capability that gates it.
    ///
    /// A missing or undecodable value is recorded and reported as `None`
    /// rather than failing the whole reduction: the setting is unknown, which
    /// is a fact about one property and not about the device as a whole.
    fn read<T>(
        &mut self,
        gated_on: bool,
        key: u32,
        decode: impl FnOnce(&[u8]) -> Result<T, MobileError>,
    ) -> Option<T> {
        if !gated_on {
            return None;
        }
        match property_value(self.responses, key).and_then(decode) {
            Ok(value) => Some(value),
            Err(_) => {
                self.unreadable.push(key);
                None
            }
        }
    }
}

/// Decode a live reading the device may or may not have reported.
///
/// The counterpart to [`ExpectedProperties::read`] for values that are not
/// configuration: absence is ordinary rather than a withheld setting, so
/// nothing is recorded and the reduction reports what it has.
fn reported_value<T>(
    responses: &[UlcpPropertyFrameRecord],
    gated_on: bool,
    key: u32,
    decode: impl FnOnce(&[u8]) -> Result<T, MobileError>,
) -> Option<T> {
    if !gated_on {
        return None;
    }
    optional_value(responses, key, decode)
}

/// Decode a property a reply need not contain at all.
///
/// What [`reported_value`] does once a capability says the property
/// should be there, for the reductions that make no such demand: a
/// category read answers a handful of properties and says nothing about
/// the rest.
fn optional_value<T>(
    responses: &[UlcpPropertyFrameRecord],
    key: u32,
    decode: impl FnOnce(&[u8]) -> Result<T, MobileError>,
) -> Option<T> {
    property_value(responses, key).and_then(decode).ok()
}

fn property_value(responses: &[UlcpPropertyFrameRecord], key: u32) -> Result<&[u8], MobileError> {
    let mut matching = responses
        .iter()
        .filter(|response| response.property_id == key);
    let response = matching.next().ok_or(MobileError::InvalidUlcpFrame)?;
    if matching.next().is_some() || response.command != Cmd::PropIs as u8 {
        return Err(MobileError::InvalidUlcpFrame);
    }
    Ok(&response.value)
}

/// Decode a `PROP_CAPS` value.
///
/// A PUI that does not decode ends the list, and everything before it
/// stands: a truncated tail costs the capabilities it would have named,
/// not the ones already read.
pub(crate) fn decode_capabilities(value: &[u8]) -> Vec<u32> {
    let mut capabilities = Vec::new();
    let mut rest = value;
    while let Ok((capability, used)) = pui::decode(rest) {
        if !capabilities.contains(&capability) {
            capabilities.push(capability);
        }
        rest = &rest[used..];
    }
    capabilities
}

/// Decode the PUI a value leads with, ignoring whatever follows it.
fn decode_leading_pui(value: &[u8]) -> Result<u32, MobileError> {
    pui::decode(value)
        .map(|(decoded, _)| decoded)
        .map_err(|_| MobileError::InvalidUlcpFrame)
}

/// A boolean: the first octet, any nonzero value true. A sender writes
/// exactly 0 or 1, and a reader gains nothing by refusing anything else.
fn decode_bool(value: &[u8]) -> Result<bool, MobileError> {
    value
        .first()
        .map(|&octet| octet != 0)
        .ok_or(MobileError::InvalidUlcpFrame)
}

fn decode_saved(value: &[u8]) -> Result<SavedSnapshotRecord, MobileError> {
    match value {
        [saved::NONE] => Ok(SavedSnapshotRecord::None),
        [saved::CURRENT] => Ok(SavedSnapshotRecord::Current),
        [saved::FALLBACK] => Ok(SavedSnapshotRecord::Fallback),
        [saved::UNREADABLE] => Ok(SavedSnapshotRecord::Unreadable),
        [saved::PARTIAL] => Ok(SavedSnapshotRecord::Partial),
        _ => Err(MobileError::InvalidUlcpFrame),
    }
}

/// The `N` octets a fixed-width value leads with.
///
/// Octets past the width belong to a later revision of the property, and
/// what they extend still means what it did; only a value too short to
/// hold the field at all is unreadable.
fn leading<const N: usize>(value: &[u8]) -> Result<[u8; N], MobileError> {
    value
        .get(..N)
        .and_then(|field| field.try_into().ok())
        .ok_or(MobileError::InvalidUlcpFrame)
}

fn decode_u16(value: &[u8]) -> Result<u16, MobileError> {
    leading(value).map(u16::from_le_bytes)
}

fn decode_u8(value: &[u8]) -> Result<u8, MobileError> {
    leading(value).map(u8::from_le_bytes)
}

fn decode_i8(value: &[u8]) -> Result<i8, MobileError> {
    decode_u8(value).map(|value| value as i8)
}

/// A `PROP_PHY_RX_GAINS` value, whose settings only ever ascend. A picker
/// cannot offer one setting twice.
fn decode_rx_gains(value: &[u8]) -> Result<Vec<i8>, MobileError> {
    let gains: Vec<i8> = umsh_ulcp::rx_gain::decode(value).collect();
    if gains.is_sorted_by(|a, b| a < b) {
        Ok(gains)
    } else {
        Err(MobileError::InvalidUlcpFrame)
    }
}

/// A location precision, which is only ever 1–7 bytes. A device
/// reporting anything else is reporting a setting this phone cannot
/// present, so it is recorded as unreadable rather than shown.
fn decode_precision(value: &[u8]) -> Result<u8, MobileError> {
    decode_u8(value)
        .ok()
        .filter(|bytes| (1..=MAX_PRECISION).contains(bytes))
        .ok_or(MobileError::InvalidUlcpFrame)
}

/// A `PROP_MESHCORE_REGION_POLICY` value, which is only ever one of the
/// three the spec names.
fn decode_meshcore_region_policy(value: &[u8]) -> Result<u8, MobileError> {
    decode_u8(value).and_then(validate_meshcore_region_policy)
}

fn validate_meshcore_region_policy(policy: u8) -> Result<u8, MobileError> {
    match policy {
        meshcore_region_policy::OPEN
        | meshcore_region_policy::SCOPED_ONLY
        | meshcore_region_policy::IGNORE => Ok(policy),
        _ => Err(MobileError::InvalidUlcpFrame),
    }
}

fn decode_i16(value: &[u8]) -> Result<i16, MobileError> {
    leading(value).map(i16::from_le_bytes)
}

/// Decode a property whose empty value means "unset" rather than zero.
fn decode_optional<T>(
    value: &[u8],
    decode: impl Fn(&[u8]) -> Result<T, MobileError>,
) -> Result<Option<T>, MobileError> {
    if value.is_empty() {
        return Ok(None);
    }
    decode(value).map(Some)
}

/// Split a `PROP_MAC_REPEATER_REGIONS` value into its region strings.
///
/// Deliberately imposes no upper bound: how many regions a device holds
/// is its own business, and a device reporting more than this phone would
/// ever write is not a malformed frame.
fn decode_region_list(value: &[u8]) -> Result<Vec<String>, MobileError> {
    let mut regions = Vec::new();
    for item in items::prefixed_items(value) {
        let item = item.map_err(|_| MobileError::InvalidUlcpFrame)?;
        let text = core::str::from_utf8(item).map_err(|_| MobileError::InvalidUlcpFrame)?;
        regions.push(text.to_owned());
    }
    Ok(regions)
}

/// Pack region strings back into a `PROP_MAC_REPEATER_REGIONS` value.
///
/// Over-long names are refused here rather than on the air: the device
/// rejects them outright, and one rejected write abandons everything
/// after it.
pub(crate) fn encode_region_list(regions: &[String]) -> Result<Vec<u8>, MobileError> {
    let mut value = Vec::new();
    for region in regions {
        if !(1..=items::REGION_STRING_MAX_LEN).contains(&region.len()) {
            return Err(MobileError::InvalidUlcpFrame);
        }
        let mut item = vec![0u8; region.len() + 4];
        let len = items::encode_prefixed_item(region.as_bytes(), &mut item)
            .map_err(|_| MobileError::InvalidUlcpFrame)?;
        value.extend_from_slice(&item[..len]);
    }
    Ok(value)
}

/// Split a `PROP_MESHCORE_REGIONS` value into its names, refusing a list
/// holding any name [`encode_meshcore_region_list`] would refuse: a list
/// read here is written back whole, so one that would not encode is no
/// better known than one that would not decode.
fn decode_meshcore_region_list(value: &[u8]) -> Result<Vec<String>, MobileError> {
    let regions = decode_region_list(value)?;
    if !regions
        .iter()
        .all(|region| valid_meshcore_region_name(region))
    {
        return Err(MobileError::InvalidUlcpFrame);
    }
    Ok(regions)
}

/// Pack MeshCore region names into a `PROP_MESHCORE_REGIONS` value,
/// refusing here any name the device would refuse.
fn encode_meshcore_region_list(regions: &[String]) -> Result<Vec<u8>, MobileError> {
    let mut value = Vec::new();
    for region in regions {
        if !valid_meshcore_region_name(region) {
            return Err(MobileError::InvalidUlcpFrame);
        }
        let mut item = vec![0u8; region.len() + 4];
        let len = items::encode_prefixed_item(region.as_bytes(), &mut item)
            .map_err(|_| MobileError::InvalidUlcpFrame)?;
        value.extend_from_slice(&item[..len]);
    }
    Ok(value)
}

fn decode_optional_region(value: &[u8]) -> Result<Option<Vec<u8>>, MobileError> {
    match value.len() {
        0 => Ok(None),
        items::REGION_CODE_LEN => Ok(Some(value.to_vec())),
        _ => Err(MobileError::InvalidUlcpFrame),
    }
}

/// Drop the writes the device has already refused to answer for.
///
/// A capability-gated property that would not read is one the device does
/// not implement, so writing it fails—and one rejected write abandons
/// the whole configuration pass. The caller still states a complete
/// configuration; what cannot land is left out here, where the device's
/// own answers are known, rather than in the form.
fn writable(values: Vec<(u32, Vec<u8>)>, unreadable: &[u32]) -> Vec<(u32, Vec<u8>)> {
    if unreadable.is_empty() {
        return values;
    }
    let dropped = |property: u32| {
        unreadable.contains(&property)
            || WHOLE_WRITE_GROUPS.iter().any(|group| {
                group.contains(&property) && group.iter().any(|part| unreadable.contains(part))
            })
    };
    values
        .into_iter()
        .filter(|(property, _)| !dropped(*property))
        .collect()
}

/// Reduce a whole device configuration to the property writes that state
/// it, in the order they must be sent, against a device known only by
/// what a completed read reported.
///
/// This is [`MobileUlcpSession::configure_device`] with the session taken
/// out of it: an administrator on the mesh writes the same properties, in
/// the same order, and drops the same unreadable ones—it just has no
/// attached device to ask, only the record it read.
pub(crate) fn device_config_writes(
    configuration: UlcpDeviceConfigRecord,
    reported: &UlcpSyncRecord,
) -> Result<Vec<(u32, Vec<u8>)>, MobileError> {
    let capabilities = DeviceCapabilities::reported(reported);
    validate_radio_settings(&configuration.radio, capabilities)?;
    let device_values = validate_device_settings(&configuration, capabilities)?;
    Ok(writable(
        configuration_values(configuration.radio, device_values),
        &reported.unreadable_properties,
    ))
}

/// What a device can be told, as either half of the app learns it.
///
/// A bench session reads the capability list off the device it is holding
/// open; a mesh administrator reads it out of the record a whole-device
/// read produced. The configuration reduces to the same writes either
/// way, so both build one of these and nothing below has to ask which
/// side it came from.
#[derive(Clone, Copy)]
struct DeviceCapabilities {
    device_name: bool,
    lora: bool,
    duty_cycle_limit: bool,
    ident: bool,
    dev_identity: bool,
    repeater: bool,
    meshcore_forwarder: bool,
    time: bool,
    gnss: bool,
    advert: bool,
}

impl DeviceCapabilities {
    /// What the attached device answered `PROP_CAPS` with.
    fn read(state: &UlcpSessionState) -> Result<Self, MobileError> {
        Ok(Self {
            device_name: state.has_capability(cap::DEV_NAME),
            lora: state.has_capability(cap::PHY_LORA),
            duty_cycle_limit: state.has_capability(cap::PHY_DUTY_LIMIT),
            ident: state.has_capability(cap::IDENT),
            dev_identity: state.has_capability(cap::DEV_IDENTITY),
            repeater: state.has_capability(cap::REPEATER),
            meshcore_forwarder: state.has_capability(cap::MESHCORE_FORWARDER),
            time: state.has_capability(cap::TIME),
            gnss: state.has_capability(cap::GNSS),
            advert: state.has_capability(cap::ADVERT),
        })
    }

    /// The same list as a completed read reports it.
    fn reported(sync: &UlcpSyncRecord) -> Self {
        Self {
            device_name: sync.supports_device_name,
            lora: sync.supports_lora,
            duty_cycle_limit: sync.supports_duty_cycle_limit,
            ident: sync.supports_ident,
            dev_identity: sync.supports_device_identity,
            repeater: sync.supports_repeater,
            meshcore_forwarder: sync.supports_meshcore_forwarder,
            time: sync.supports_time,
            gnss: sync.supports_gnss,
            advert: sync.supports_advert,
        }
    }
}

/// Order one configuration pass: everything that changes live PHY
/// behavior happens with the radio down, and the radio comes back up only
/// once the complete new profile is in place.
///
/// `device_values` are the device-domain writes, which ride between the
/// two PHY_ENABLED writes for the same reason the PHY parameters do—a
/// repeater must not start forwarding under half of its new policy.
fn configuration_values(
    settings: UlcpRadioSettingsRecord,
    device_values: Vec<(u32, Vec<u8>)>,
) -> Vec<(u32, Vec<u8>)> {
    let mut values = Vec::new();
    if !settings.phy_enabled {
        values.push((prop::PHY_ENABLED, vec![0]));
    }
    if let Some(name) = settings.device_name {
        values.push((prop::DEV_NAME, name.into_bytes()));
    }
    values.extend([
        (
            prop::PHY_FREQ,
            settings.frequency_khz.to_le_bytes().to_vec(),
        ),
        (prop::PHY_TX_POWER, vec![settings.transmit_power_dbm as u8]),
    ]);
    if let (Some(bandwidth), Some(sf), Some(cr)) = (
        settings.bandwidth_hz,
        settings.spreading_factor,
        settings.coding_rate_denom,
    ) {
        values.extend([
            (prop::PHY_LORA_BW, bandwidth.to_le_bytes().to_vec()),
            (prop::PHY_LORA_SF, vec![sf]),
            (prop::PHY_LORA_CR, vec![cr]),
        ]);
    }
    if let Some(limit) = settings.duty_cycle_limit {
        values.push((prop::PHY_DUTY_LIMIT, limit.to_le_bytes().to_vec()));
    }
    values.extend(device_values);
    if settings.phy_enabled {
        values.push((prop::PHY_ENABLED, vec![1]));
    }
    values
}

/// Check the device-domain half of a commissioning record against what
/// the device says it can do, and reduce it to property writes.
///
/// Capability-gated fields must be present exactly when the capability
/// is: the record states a whole desired configuration, so a field the
/// device cannot honor is a caller mistake rather than something to
/// silently drop.
fn validate_device_settings(
    configuration: &UlcpDeviceConfigRecord,
    capabilities: DeviceCapabilities,
) -> Result<Vec<(u32, Vec<u8>)>, MobileError> {
    let mut values = Vec::new();

    let supports_ident = capabilities.ident;
    if configuration.ident_mobile.is_some() != supports_ident
        || (configuration.ident_role.is_some() && !supports_ident)
    {
        return Err(MobileError::InvalidUlcpFrame);
    }
    if supports_ident {
        // An empty PROP_IDENT_ROLE hands the choice back to the device.
        values.push((
            prop::IDENT_ROLE,
            configuration
                .ident_role
                .map(|role| vec![role])
                .unwrap_or_default(),
        ));
        values.push((
            prop::IDENT_MOBILE,
            vec![configuration.ident_mobile.unwrap_or(false) as u8],
        ));
    }

    let supports_dev_identity = capabilities.dev_identity;
    if configuration.dev_discoverable.is_some() != supports_dev_identity {
        return Err(MobileError::InvalidUlcpFrame);
    }
    if let Some(discoverable) = configuration.dev_discoverable {
        values.push((prop::DEV_DISCOVERABLE, vec![discoverable as u8]));
    }

    let supports_repeater = capabilities.repeater;
    if configuration.repeater.is_some() != supports_repeater
        || configuration.meshcore.is_some() != capabilities.meshcore_forwarder
    {
        return Err(MobileError::InvalidUlcpFrame);
    }
    // Ahead of the repeater's own enable, which is what sets any of it
    // acting, and policy before its enable for the same reason.
    if let Some(meshcore) = &configuration.meshcore {
        values.extend([
            (
                prop::MESHCORE_REGIONS,
                encode_meshcore_region_list(&meshcore.regions)?,
            ),
            (
                prop::MESHCORE_REGION_POLICY,
                vec![validate_meshcore_region_policy(meshcore.region_policy)?],
            ),
            (
                prop::MESHCORE_FORWARDING_ENABLED,
                vec![meshcore.enabled as u8],
            ),
        ]);
    }
    if let Some(repeater) = &configuration.repeater {
        let regions = encode_region_list(&repeater.regions)?;
        if let Some(default_region) = &repeater.default_region
            && default_region.len() != items::REGION_CODE_LEN
        {
            return Err(MobileError::InvalidUlcpFrame);
        }
        // Enabling last means the forwarding policy is already whole by
        // the time the device starts acting on it. The device does not
        // cross-check the default region against the forwarding list—
        // that is a SHOULD the presenting UI is better placed to warn on.
        values.extend([
            (prop::MAC_REPEATER_REGIONS, regions),
            (
                prop::MAC_REPEATER_DEFAULT_REGION,
                repeater.default_region.clone().unwrap_or_default(),
            ),
            (
                prop::MAC_REPEATER_MIN_RSSI,
                repeater
                    .min_rssi_dbm
                    .map(|rssi| rssi.to_le_bytes().to_vec())
                    .unwrap_or_default(),
            ),
            (
                prop::MAC_REPEATER_MIN_SNR,
                repeater
                    .min_snr_db
                    .map(|snr| vec![snr as u8])
                    .unwrap_or_default(),
            ),
            (prop::MAC_REPEATER_MODE, vec![repeater.mode]),
        ]);
    }

    values.extend(positioning_values(
        configuration.gnss,
        configuration.tz_rule.as_deref(),
        configuration.time_24h,
        capabilities,
    )?);
    values.extend(advert_values(configuration.advert, capabilities)?);
    Ok(values)
}

/// Reduce the advertisement policy to property writes.
///
/// Split out for the same reason [`positioning_values`] is: a tethered
/// phone changes these on its companion radio without commissioning it,
/// and both paths have to produce the same writes.
fn advert_values(
    advert: Option<UlcpAdvertSettingsRecord>,
    capabilities: DeviceCapabilities,
) -> Result<Vec<(u32, Vec<u8>)>, MobileError> {
    let announces = capabilities.advert;
    if advert.is_some() != announces {
        return Err(MobileError::InvalidUlcpFrame);
    }
    let Some(advert) = advert else {
        return Ok(Vec::new());
    };
    // The device refuses these too. Catching them here means an
    // out-of-range interval fails before any of the group has been
    // written, rather than leaving the schedule half-changed.
    for interval in [
        advert.advert_interval_seconds,
        advert.beacon_interval_seconds,
    ] {
        if interval != 0
            && !(MIN_AUTO_ANNOUNCE_INTERVAL_S..=MAX_AUTO_ANNOUNCE_INTERVAL_S).contains(&interval)
        {
            return Err(MobileError::InvalidUlcpFrame);
        }
    }
    Ok(vec![
        (
            prop::ADVERT_INTERVAL,
            advert.advert_interval_seconds.to_le_bytes().to_vec(),
        ),
        (
            prop::BEACON_INTERVAL,
            advert.beacon_interval_seconds.to_le_bytes().to_vec(),
        ),
        (prop::STARTUP_BEACON, vec![advert.startup_beacon as u8]),
    ])
}

/// Reduce the zone and the positioning policy to property writes.
///
/// Split out because these are the one part of a device's own domain a
/// phone changes on its *companion* radio without commissioning it—
/// [`MobileUlcpSession::configure_positioning`] writes exactly this list
/// and nothing else, where [`validate_device_settings`] folds it into a
/// whole-domain write. Same values either way, so the two paths cannot
/// drift apart.
///
/// Each field must be present exactly when its capability is: these
/// state a whole desired setting rather than a patch.
fn positioning_values(
    gnss: Option<UlcpGnssSettingsRecord>,
    tz_rule: Option<&str>,
    time_24h: Option<bool>,
    capabilities: DeviceCapabilities,
) -> Result<Vec<(u32, Vec<u8>)>, MobileError> {
    let mut values = Vec::new();

    let keeps_time = capabilities.time;
    if tz_rule.is_some() != keeps_time || time_24h.is_some() != keeps_time {
        return Err(MobileError::InvalidUlcpFrame);
    }
    if let (Some(rule), Some(time_24h)) = (tz_rule, time_24h) {
        values.extend([
            (prop::TZ_RULE, encode_tz_rule(rule)?),
            (prop::TIME_24H, vec![time_24h as u8]),
        ]);
    }

    let positioning = capabilities.gnss;
    if gnss.is_some() != positioning {
        return Err(MobileError::InvalidUlcpFrame);
    }
    if let Some(gnss) = gnss {
        if !(1..=MAX_PRECISION).contains(&gnss.ident_precision) {
            return Err(MobileError::InvalidUlcpFrame);
        }
        // Enabled last, so a receiver that starts looking does it under
        // the disclosure and trust policy just written rather than the
        // one it happened to be holding.
        values.extend([
            (prop::GNSS_IDENT_UPDATE, vec![gnss.ident_update as u8]),
            (prop::GNSS_IDENT_PRECISION, vec![gnss.ident_precision]),
            (prop::GNSS_TIME_TRUST, vec![gnss.time_trust as u8]),
            (prop::GNSS_ENABLED, vec![gnss.enabled as u8]),
        ]);
    }
    Ok(values)
}

/// The longest `PROP_DEV_NAME` a device takes, in UTF-8 octets.
pub(crate) const DEVICE_NAME_MAX_LEN: usize = 64;

fn validate_radio_settings(
    settings: &UlcpRadioSettingsRecord,
    capabilities: DeviceCapabilities,
) -> Result<(), MobileError> {
    if settings.frequency_khz == 0 {
        return Err(MobileError::InvalidUlcpFrame);
    }
    if let Some(name) = &settings.device_name
        && (!capabilities.device_name
            || name.is_empty()
            || name.len() > DEVICE_NAME_MAX_LEN
            || name.as_bytes().contains(&0))
    {
        return Err(MobileError::InvalidUlcpFrame);
    }
    let lora = (
        settings.bandwidth_hz,
        settings.spreading_factor,
        settings.coding_rate_denom,
    );
    match lora {
        (None, None, None) if !capabilities.lora => {}
        (Some(bandwidth), Some(sf), Some(cr))
            if capabilities.lora
                && bandwidth > 0
                && (5..=12).contains(&sf)
                && (5..=8).contains(&cr) => {}
        _ => return Err(MobileError::InvalidUlcpFrame),
    }
    if settings.duty_cycle_limit.is_some() != capabilities.duty_cycle_limit {
        return Err(MobileError::InvalidUlcpFrame);
    }
    Ok(())
}

/// A zone rule as the device reports it. Only the encoding is checked:
/// a rule this phone cannot evaluate is still the device's setting.
fn decode_tz_rule(value: &[u8]) -> Result<String, MobileError> {
    core::str::from_utf8(value)
        .map(str::to_owned)
        .map_err(|_| MobileError::InvalidUlcpFrame)
}

/// A zone rule the device will accept. It refuses the rest too; catching
/// them here fails the write before any of it has been sent.
fn encode_tz_rule(rule: &str) -> Result<Vec<u8>, MobileError> {
    if !time_zone::device_accepts(rule) {
        return Err(MobileError::InvalidUlcpFrame);
    }
    Ok(rule.as_bytes().to_vec())
}

/// Text a device says about itself (its name, firmware or model), or
/// `None` when it would not say, said nothing, or said it unreadably.
fn device_text(responses: &[UlcpPropertyFrameRecord], key: u32) -> Option<String> {
    optional_value(responses, key, |value| {
        // `DEV_VERSION` and `DEV_MODEL` are STRINGs, sent with their
        // terminator; a device that leaves it off is read the same.
        decode_device_name(value.strip_suffix(&[0]).unwrap_or(value))
    })
    .flatten()
}

/// A device name, which is UTF-8 and may be empty—a device that has not
/// been named, rather than one named nothing.
fn decode_device_name(value: &[u8]) -> Result<Option<String>, MobileError> {
    let name = core::str::from_utf8(value).map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok((!name.is_empty()).then(|| name.to_owned()))
}

/// A `PROP_RESET_REASON` value: the reset code, then the hardware's text.
fn decode_reset_reason(value: &[u8]) -> Result<UlcpResetReasonRecord, MobileError> {
    let (status, detail) =
        umsh_ulcp::status::split_value(value).ok_or(MobileError::InvalidUlcpFrame)?;
    let detail = decode_lossy_string(detail);
    Ok(UlcpResetReasonRecord {
        cause: UlcpResetCause::from_status(status),
        detail: (!detail.is_empty()).then_some(detail),
    })
}

/// Device-authored machine text, to its terminator. A device truncates
/// such text where it must, which can split a character; that is shown
/// as a replacement rather than losing the rest.
fn decode_lossy_string(value: &[u8]) -> String {
    let end = value
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(value.len());
    String::from_utf8_lossy(&value[..end]).into_owned()
}

fn decode_u32(value: &[u8]) -> Result<u32, MobileError> {
    leading(value).map(u32::from_le_bytes)
}

/// Split a concatenation of fixed-width items into the items themselves.
/// The lossless counterpart of [`decode_fixed_count`], for properties whose
/// GET form reads back full values rather than digests.
/// Which family a configuration record is being encoded for. The record
/// is one type for both, so the width has to come from the caller.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

/// Encode a family configuration, refusing anything the device would.
///
/// Validation happens here rather than on the air because one rejected
/// write abandons everything after it in the same batch, and an address
/// the operator typed is exactly the kind of value that is wrong.
fn encode_ip_config(record: &UlcpIpConfigRecord, family: IpFamily) -> Result<Vec<u8>, MobileError> {
    let method = ip::Method::from_code(record.method).ok_or(MobileError::InvalidUlcpFrame)?;
    let is_static = matches!(method, ip::Method::Static);
    match family {
        IpFamily::V4 => {
            let mut config = ip::V4Config {
                method,
                prefix: record.prefix,
                ..ip::V4Config::default()
            };
            if is_static {
                config.address = as_array::<4>(&record.address)?;
                config.gateway = as_array::<4>(&record.gateway)?;
            }
            config
                .validate()
                .map_err(|_| MobileError::InvalidUlcpFrame)?;
            let mut out = [0u8; ip::V4_CONFIG_STATIC_LEN];
            let len = config
                .encode(&mut out)
                .map_err(|_| MobileError::InvalidUlcpFrame)?;
            Ok(out[..len].to_vec())
        }
        IpFamily::V6 => {
            let mut config = ip::V6Config {
                method,
                prefix: record.prefix,
                ..ip::V6Config::default()
            };
            if is_static {
                config.address = as_array::<16>(&record.address)?;
                config.gateway = as_array::<16>(&record.gateway)?;
            }
            config
                .validate()
                .map_err(|_| MobileError::InvalidUlcpFrame)?;
            let mut out = [0u8; ip::V6_CONFIG_STATIC_LEN];
            let len = config
                .encode(&mut out)
                .map_err(|_| MobileError::InvalidUlcpFrame)?;
            Ok(out[..len].to_vec())
        }
    }
}

fn as_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], MobileError> {
    bytes.try_into().map_err(|_| MobileError::InvalidUlcpFrame)
}

/// Pack a resolver list back into a `PROP_IP_DNS` value.
///
/// An item that is not a usable resolver is refused here for the reason
/// an over-long region name is: the device rejects it outright, and one
/// rejected write abandons the rest.
fn encode_resolver_list(resolvers: &[Vec<u8>]) -> Result<Vec<u8>, MobileError> {
    let mut value = Vec::new();
    for resolver in resolvers {
        if !ip::resolver_is_valid(resolver) {
            return Err(MobileError::InvalidUlcpFrame);
        }
        let mut item = vec![0u8; resolver.len() + 4];
        let len = items::encode_prefixed_item(resolver, &mut item)
            .map_err(|_| MobileError::InvalidUlcpFrame)?;
        value.extend_from_slice(&item[..len]);
    }
    Ok(value)
}

/// Build one `PROP_WIFI_NETWORKS` item to insert.
///
/// The only path a Wi-Fi credential takes across this boundary. It is
/// validated against its mode before it is encoded, so a passphrase the
/// device would refuse never reaches the air, and the octets are not
/// retained anywhere afterward.
///
/// An empty credential for a mode that takes one builds the insert that
/// keeps the passphrase the device already holds for that SSID and
/// security, which is how a host changes `auto_join` on a network whose
/// password it never had.
pub fn ulcp_wifi_network_item(
    ssid: Vec<u8>,
    security: u8,
    hidden: bool,
    auto_join: bool,
    credential: Vec<u8>,
) -> Result<Vec<u8>, MobileError> {
    let security = wifi::SecurityMode::from_code(security).ok_or(MobileError::InvalidUlcpFrame)?;
    let entry = wifi::NetworkEntry {
        hidden,
        // A host that holds a raw key is not a case the phone has: it
        // has the passphrase the operator typed.
        raw_key: false,
        manual: !auto_join,
        security,
        ssid: &ssid,
        credential: &credential,
    };
    entry
        .validate_insert()
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    let mut out = vec![0u8; wifi::NETWORK_ENTRY_MAX_LEN];
    let len = entry
        .encode(&mut out)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    out.truncate(len);
    Ok(out)
}

/// Decode one `CMD_PROP_INSERTED` item of `PROP_WIFI_SCAN_RESULTS`.
///
/// The other half of the scan stream: a host that followed the inserts
/// needs the same reduction a whole-table read gets.
pub fn inspect_ulcp_wifi_scan_result(
    item: Vec<u8>,
) -> Result<UlcpWifiScanResultRecord, MobileError> {
    decode_wifi_scan_result(&item)
}

/// `PROP_WIFI_NETWORKS`, in the reported form.
///
/// A credential never comes back, so anything after the SSID is
/// discarded rather than carried: a record that could hold one would be
/// a place for one to be logged.
fn decode_wifi_networks(value: &[u8]) -> Result<Vec<UlcpWifiNetworkRecord>, MobileError> {
    let mut networks = Vec::new();
    for item in items::prefixed_items(value) {
        let item = item.map_err(|_| MobileError::InvalidUlcpFrame)?;
        let entry = wifi::NetworkEntry::decode(item).map_err(|_| MobileError::InvalidUlcpFrame)?;
        networks.push(UlcpWifiNetworkRecord {
            hidden: entry.hidden,
            auto_join: !entry.manual,
            security: entry.security.code(),
            ssid: entry.ssid.to_vec(),
        });
    }
    Ok(networks)
}

fn decode_wifi_scan_results(value: &[u8]) -> Result<Vec<UlcpWifiScanResultRecord>, MobileError> {
    let mut results = Vec::new();
    for item in items::prefixed_items(value) {
        let item = item.map_err(|_| MobileError::InvalidUlcpFrame)?;
        results.push(decode_wifi_scan_result(item)?);
    }
    Ok(results)
}

/// One scan result, which is also the shape of a `CMD_PROP_INSERTED`
/// while a scan runs.
fn decode_wifi_scan_result(item: &[u8]) -> Result<UlcpWifiScanResultRecord, MobileError> {
    let result = wifi::ScanResult::decode(item).map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(UlcpWifiScanResultRecord {
        modes: result.modes,
        frequency_mhz: result.frequency_mhz,
        rssi_dbm: result.rssi_dbm,
        bssid: result.bssid.to_vec(),
        ssid: result.ssid.to_vec(),
    })
}

fn decode_wifi_link(value: &[u8]) -> Result<UlcpWifiLinkRecord, MobileError> {
    let link = wifi::Link::decode(value).map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(UlcpWifiLinkRecord {
        state: link.state.code(),
        reason: link.reason.code(),
        bssid: link.association.map(|a| a.bssid.to_vec()),
        frequency_mhz: link.association.map(|a| a.frequency_mhz),
    })
}

fn decode_ipv4_config(value: &[u8]) -> Result<UlcpIpConfigRecord, MobileError> {
    let config = ip::V4Config::decode(value).map_err(|_| MobileError::InvalidUlcpFrame)?;
    let carries_address = matches!(config.method, ip::Method::Static);
    Ok(UlcpIpConfigRecord {
        method: config.method.code(),
        address: if carries_address {
            config.address.to_vec()
        } else {
            Vec::new()
        },
        prefix: config.prefix,
        gateway: if carries_address {
            config.gateway.to_vec()
        } else {
            Vec::new()
        },
    })
}

fn decode_ipv6_config(value: &[u8]) -> Result<UlcpIpConfigRecord, MobileError> {
    let config = ip::V6Config::decode(value).map_err(|_| MobileError::InvalidUlcpFrame)?;
    let carries_address = matches!(config.method, ip::Method::Static);
    Ok(UlcpIpConfigRecord {
        method: config.method.code(),
        address: if carries_address {
            config.address.to_vec()
        } else {
            Vec::new()
        },
        prefix: config.prefix,
        gateway: if carries_address {
            config.gateway.to_vec()
        } else {
            Vec::new()
        },
    })
}

fn decode_ipv4_address(value: &[u8]) -> Result<UlcpIpv4AddressRecord, MobileError> {
    let held = ip::V4Address::decode(value).map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(UlcpIpv4AddressRecord {
        address: held.address.to_vec(),
        prefix: held.prefix,
        gateway: held.gateway.to_vec(),
    })
}

fn decode_ipv6_addresses(value: &[u8]) -> Result<Vec<UlcpIpv6ItemRecord>, MobileError> {
    let mut items_out = Vec::new();
    for item in items::prefixed_items(value) {
        let item = item.map_err(|_| MobileError::InvalidUlcpFrame)?;
        let decoded = ip::V6Item::decode(item).map_err(|_| MobileError::InvalidUlcpFrame)?;
        items_out.push(match decoded {
            ip::V6Item::Address { address, prefix } => UlcpIpv6ItemRecord {
                kind: ip::V6ItemKind::Address.code(),
                address: address.to_vec(),
                prefix,
            },
            ip::V6Item::Router { address } => UlcpIpv6ItemRecord {
                kind: ip::V6ItemKind::Router.code(),
                address: address.to_vec(),
                prefix: 128,
            },
        });
    }
    Ok(items_out)
}

/// A resolver list, either the configured one or the one in use.
///
/// The items are variable-width by design, four octets or sixteen, so
/// this cannot use the fixed-list decoder.
fn decode_resolver_list(value: &[u8]) -> Result<Vec<Vec<u8>>, MobileError> {
    let mut resolvers = Vec::new();
    for item in items::prefixed_items(value) {
        let item = item.map_err(|_| MobileError::InvalidUlcpFrame)?;
        if !matches!(item.len(), 4 | 16) {
            return Err(MobileError::InvalidUlcpFrame);
        }
        resolvers.push(item.to_vec());
    }
    Ok(resolvers)
}

fn decode_fixed_list<const N: usize>(value: &[u8]) -> Result<Vec<Vec<u8>>, MobileError> {
    items::fixed_items::<N>(value)
        .map_err(|_| MobileError::InvalidUlcpFrame)?
        .map(|item| Ok(item.to_vec()))
        .collect()
}

fn decode_fixed_count<const N: usize>(value: &[u8]) -> Result<u32, MobileError> {
    let count = items::fixed_items::<N>(value)
        .map_err(|_| MobileError::InvalidUlcpFrame)?
        .count();
    count.try_into().map_err(|_| MobileError::InvalidUlcpFrame)
}

/// How many filters `PROP_HOST_RX_FILTERS` holds.
///
/// Every framed item is a filter, including one of a type this phone does
/// not know—the device holds it and applies it all the same. A malformed
/// length prefix ends the table, and the count is of what came before it.
fn decode_filter_count(value: &[u8]) -> Result<u32, MobileError> {
    let count = items::prefixed_items(value)
        .take_while(Result::is_ok)
        .count();
    count.try_into().map_err(|_| MobileError::InvalidUlcpFrame)
}

/// Split a ULCP frame into ATT values using the negotiated maximum write
/// length. The returned values include the one-octet SAR header.
#[uniffi::export]
pub fn ulcp_gatt_segments(
    frame: Vec<u8>,
    maximum_value_length: u16,
) -> Result<Vec<GattSegmentRecord>, MobileError> {
    let segment_payload = usize::from(maximum_value_length)
        .checked_sub(1)
        .filter(|length| *length > 0)
        .ok_or(MobileError::GattMtuTooSmall)?;
    if frame.len() > MAX_FRAME {
        return Err(MobileError::InvalidUlcpFrame);
    }

    Ok(gatt::segments(&frame, segment_payload)
        .map(|segment| {
            let mut value = vec![0; segment.payload().len() + 1];
            let length = segment
                .write_to(&mut value)
                .expect("sized from the segment payload");
            value.truncate(length);
            GattSegmentRecord { value }
        })
        .collect())
}

/// Frame a ULCP frame for an HDLC-Lite byte stream—a serial port, or
/// a socket standing in for one—including both delimiting flags.
///
/// The byte-stream counterpart of [`ulcp_gatt_segments`]: a stream has
/// no segmentation, so one frame encodes to one write.
#[uniffi::export]
pub fn ulcp_hdlc_encode(frame: Vec<u8>) -> Result<Vec<u8>, MobileError> {
    if frame.len() > MAX_FRAME {
        return Err(MobileError::InvalidUlcpFrame);
    }
    let mut wire = vec![0; hdlc::max_encoded_len(frame.len())];
    let length =
        hdlc::encode_frame(&frame, &mut wire).map_err(|_| MobileError::InvalidUlcpFrame)?;
    wire.truncate(length);
    Ok(wire)
}

/// Encode a `CMD_PROP_GET` request with the shared ULCP codec.
#[uniffi::export]
pub fn ulcp_prop_get(transaction_id: u8, property_id: u32) -> Result<Vec<u8>, MobileError> {
    let mut output = [0; 8];
    let length = frame::prop_get(&mut output, transaction_id, property_id)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(output[..length].to_vec())
}

/// Encode a `CMD_PROP_MULTI_GET` request. Not exported: the session
/// decides how reads are batched.
fn ulcp_prop_multi_get(transaction_id: u8, property_ids: &[u32]) -> Result<Vec<u8>, MobileError> {
    let mut output = vec![0; MAX_FRAME];
    let length = frame::prop_multi_get(&mut output, transaction_id, property_ids)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    output.truncate(length);
    Ok(output)
}

/// Encode a `CMD_PROP_SET` request with the shared ULCP codec.
#[uniffi::export]
pub fn ulcp_prop_set(
    transaction_id: u8,
    property_id: u32,
    value: Vec<u8>,
) -> Result<Vec<u8>, MobileError> {
    if value.len() > MAX_FRAME {
        return Err(MobileError::InvalidUlcpFrame);
    }
    let mut output = vec![0; MAX_FRAME];
    let length = frame::prop_set(&mut output, transaction_id, property_id, &value)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    output.truncate(length);
    Ok(output)
}

/// Encode a `CMD_PROP_INSERT` request. Deliberately not exported: typed
/// session operations own multi-value mutations.
fn ulcp_prop_insert(
    transaction_id: u8,
    property_id: u32,
    item: &[u8],
) -> Result<Vec<u8>, MobileError> {
    let mut output = vec![0; MAX_FRAME];
    let length = frame::prop_insert(&mut output, transaction_id, property_id, item)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    output.truncate(length);
    Ok(output)
}

/// Encode a `CMD_PROP_REMOVE` request. Deliberately not exported, like
/// [`ulcp_prop_insert`].
fn ulcp_prop_remove(
    transaction_id: u8,
    property_id: u32,
    selector: &[u8],
) -> Result<Vec<u8>, MobileError> {
    let mut output = vec![0; MAX_FRAME];
    let length = frame::prop_remove(&mut output, transaction_id, property_id, selector)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    output.truncate(length);
    Ok(output)
}

/// Capacity of the device identity's peer list (`PROP_DEV_PEERS`).
///
/// A label constant only—the device's `NOMEM` stays authoritative for
/// when the list is actually full.
#[uniffi::export]
pub fn ulcp_max_dev_peers() -> u8 {
    umsh_ulcp_device::MAX_DEV_PEERS as u8
}

/// Capacity of the muted-group table (`PROP_HOST_MUTED_GROUPS`),
/// which matches the host group-key table it names entries from.
#[uniffi::export]
pub fn ulcp_max_host_muted_groups() -> u8 {
    8
}

/// Capacity of the muted-peer table (`PROP_HOST_MUTED_PEERS`).
#[uniffi::export]
pub fn ulcp_max_host_muted_peers() -> u8 {
    8
}

/// Capacity of the host peer-key table (`PROP_HOST_PEER_KEYS`).
///
/// A label constant like [`ulcp_max_dev_peers`]: callers cap what they
/// offer so an over-full table keeps a deterministic set, and the device's
/// `NOMEM` stays authoritative.
#[uniffi::export]
pub fn ulcp_max_host_peers() -> u8 {
    8
}

/// Capacity of the device identity's group list (`PROP_DEV_GROUP_KEYS`).
///
/// A label constant, like [`ulcp_max_dev_peers`].
#[uniffi::export]
pub fn ulcp_max_dev_groups() -> u8 {
    8
}

/// Capacity of the device identity's administrator list
/// (`PROP_DEV_ADMINS`).
///
/// A label constant, like [`ulcp_max_dev_peers`].
#[uniffi::export]
pub fn ulcp_max_dev_admins() -> u8 {
    8
}

/// One vetted PHY profile, as a preset picker consumes it.
///
/// A crossing of `umsh_ulcp::profiles::PhyProfile`. The bindings carry
/// no constants, so the table travels as a function.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct RadioPresetRecord {
    pub id: String,
    pub name: String,
    pub frequency_khz: u32,
    pub bandwidth_hz: u32,
    pub spreading_factor: u8,
    pub coding_rate_denom: u8,
    /// Absent where the profile has no vetted power, in which case
    /// adopting it leaves a device's configured power alone.
    pub transmit_power_dbm: Option<i8>,
    pub duty_cycle_limit: u16,
    pub sync_word: u16,
    pub tx_preamble_symbols: u16,
}

/// Every vetted radio profile, in the order to offer them: the profile
/// a device ships on first.
#[uniffi::export]
pub fn ulcp_radio_presets() -> Vec<RadioPresetRecord> {
    umsh_ulcp::profiles::VETTED
        .iter()
        .map(|profile| RadioPresetRecord {
            id: profile.id.to_string(),
            name: profile.name.to_string(),
            frequency_khz: profile.freq_khz,
            bandwidth_hz: profile.bw_hz,
            spreading_factor: profile.sf,
            coding_rate_denom: profile.cr_denom,
            transmit_power_dbm: profile.tx_power_dbm,
            duty_cycle_limit: profile.duty_limit,
            sync_word: profile.sync_word,
            tx_preamble_symbols: profile.tx_preamble_symbols,
        })
        .collect()
}

/// The LoRa bandwidths a device accepts, in Hz, ascending.
#[uniffi::export]
pub fn ulcp_supported_bandwidths_hz() -> Vec<u32> {
    umsh_ulcp::profiles::SUPPORTED_BANDWIDTHS_HZ.to_vec()
}

/// The values a radio editor offers for the settings a device takes from
/// a short list.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct UlcpRadioChoicesRecord {
    /// LoRa spreading factors, ascending.
    pub spreading_factors: Vec<u8>,
    /// LoRa coding rates, as their denominators, ascending.
    pub coding_rates: Vec<u8>,
    /// Transmit duty limits in `PROP_PHY_DUTY_LIMIT` units, the disabled
    /// value first, then from the loosest limit to the tightest.
    pub duty_cycle_limits: Vec<u16>,
    /// LoRa bandwidths in Hz, ascending.
    pub bandwidths_hz: Vec<u32>,
}

/// Duty limits offered: none, then 20%, 10%, 1% and 0.1% of the time.
const DUTY_LIMIT_CHOICES: [u16; 5] = [umsh_ulcp::ids::DUTY_LIMIT_DISABLED, 13_107, 6_553, 655, 65];

/// What a radio editor offers for each setting with a fixed list.
#[uniffi::export]
pub fn ulcp_radio_choices() -> UlcpRadioChoicesRecord {
    UlcpRadioChoicesRecord {
        spreading_factors: (5..=12).collect(),
        coding_rates: (5..=8).collect(),
        duty_cycle_limits: DUTY_LIMIT_CHOICES.to_vec(),
        bandwidths_hz: ulcp_supported_bandwidths_hz(),
    }
}

/// The group hint a group's frames carry. `key` has already been checked
/// to be a group key.
fn wire_group_hint(key: &[u8]) -> [u8; items::GROUP_HINT_LEN] {
    use umsh_crypto::software::{SoftwareAes, SoftwareSha256};
    let key = crate::group_key_from_bytes(key).expect("a checked group key");
    umsh_crypto::CryptoEngine::new(SoftwareAes, SoftwareSha256)
        .derive_group_hint(&key)
        .0
}

/// Derive the short group ID a device will report for a group key: sixteen
/// octets, which is what tells two groups apart.
fn dev_short_group_id(group_key: &[u8]) -> Result<Vec<u8>, MobileError> {
    let bytes: [u8; items::GROUP_KEY_LEN] = group_key
        .try_into()
        .map_err(|_| MobileError::InvalidGroupKeyLength)?;
    crate::short_group_id(bytes.to_vec())
}

/// Encode a `CMD_SAVE` request with the shared ULCP codec.
#[uniffi::export]
pub fn ulcp_save(transaction_id: u8) -> Result<Vec<u8>, MobileError> {
    let mut output = [0; 2];
    let length =
        frame::save(&mut output, transaction_id).map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(output[..length].to_vec())
}

/// Encode a `CMD_FACTORY_RESET` request with the shared ULCP codec.
#[uniffi::export]
pub fn ulcp_factory_reset(transaction_id: u8) -> Result<Vec<u8>, MobileError> {
    let mut output = [0; 2];
    let length = frame::factory_reset(&mut output, transaction_id)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(output[..length].to_vec())
}

/// Encode a `CMD_REBOOT` request with the shared ULCP codec.
#[uniffi::export]
pub fn ulcp_reboot(transaction_id: u8) -> Result<Vec<u8>, MobileError> {
    let mut output = [0; 2];
    let length =
        frame::reboot(&mut output, transaction_id).map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(output[..length].to_vec())
}

/// What an on-demand announcement carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MobileAnnouncementKind {
    /// The radio's signed node identity.
    Advertisement,
    /// No payload; a beacon publishes a path rather than an identity.
    Beacon,
}

impl From<MobileAnnouncementKind> for AnnouncementKind {
    fn from(kind: MobileAnnouncementKind) -> Self {
        match kind {
            MobileAnnouncementKind::Advertisement => Self::Advertisement,
            MobileAnnouncementKind::Beacon => Self::Beacon,
        }
    }
}

/// One `CMD_ANNOUNCE` request. Every field but the kind is optional and
/// takes the command's default when absent.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MobileAnnouncementRecord {
    pub kind: MobileAnnouncementKind,
    /// Flood budget, 0 to 15. Zero reaches only the radio's own
    /// neighbors.
    pub flood_hops: u8,
    /// Whether the source address is the full public key. `None` takes
    /// the kind's default: an advertisement carries one, a beacon the
    /// hint.
    pub full_source: Option<bool>,
    /// The short group ID to send on, or `None` for a broadcast.
    pub short_group_id: Option<Vec<u8>>,
}

impl MobileAnnouncementRecord {
    pub(crate) fn to_announcement(&self) -> Result<Announcement, MobileError> {
        let mut request = Announcement::new(self.kind.into());
        if self.flood_hops > MAX_ANNOUNCE_FLOOD_HOPS {
            return Err(MobileError::InvalidUlcpFrame);
        }
        request.flood_hops = self.flood_hops;
        if let Some(full_source) = self.full_source {
            request.full_source = full_source;
        }
        request.group = match &self.short_group_id {
            None => None,
            Some(short_id) => Some(
                short_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| MobileError::InvalidUlcpFrame)?,
            ),
        };
        Ok(request)
    }
}

/// Encode a `CMD_ANNOUNCE` request with the shared ULCP codec.
#[uniffi::export]
pub fn ulcp_announce(
    transaction_id: u8,
    request: MobileAnnouncementRecord,
) -> Result<Vec<u8>, MobileError> {
    let mut output = [0; 48];
    let length = frame::announce(&mut output, transaction_id, &request.to_announcement()?)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(output[..length].to_vec())
}

/// What a status code is called.
///
/// A device answering across the mesh reports a bare code, where a device
/// on the local link reports one already named in
/// [`UlcpOperationErrorRecord`]. Both are the same statuses, so both are
/// named the same way here rather than by a table on the other side of
/// the bindings that would have to be kept in step with this one.
#[uniffi::export]
pub fn ulcp_status_name(status: u32) -> String {
    format!("{:?}", umsh_ulcp::Status(status))
}

/// Decode the status a `PROP_LAST_STATUS` value reports.
///
/// The value is a PUI optionally followed by a diagnostic string, so only
/// the leading PUI is read; whatever follows it is the device's to
/// explain. Fails only when there is no readable PUI at all.
#[uniffi::export]
pub fn inspect_ulcp_status(value: Vec<u8>) -> Result<u32, MobileError> {
    pui::decode(&value)
        .map(|(status, _)| status)
        .map_err(|_| MobileError::InvalidUlcpFrame)
}

/// The status a `PROP_LAST_STATUS` value reports, for a session reading
/// an answer.
///
/// A status that cannot be read at all still stood where an answer was
/// expected, so it reads as a failure—what [`umsh_ulcp::reply`] makes of
/// it too—rather than as a reason to give up on the link.
fn reported_status(value: &[u8]) -> u32 {
    inspect_ulcp_status(value.to_vec()).unwrap_or(umsh_ulcp::Status::FAILURE.0)
}

/// The operation error a refusal reports, or `None` when the status in
/// place of the promised answer is `STATUS_OK`.
///
/// Success with no echo is not something the operation can report as a
/// failure, and not a fault in the session either: the device did what it
/// was asked and said so in a form this session did not predict. The
/// caller reads back what the echo would have told it.
fn ulcp_operation_error(operation: String, value: &[u8]) -> Option<UlcpOperationErrorRecord> {
    let status_code = reported_status(value);
    let status = umsh_ulcp::Status(status_code);
    if status == umsh_ulcp::Status::OK {
        return None;
    }
    Some(UlcpOperationErrorRecord {
        kind: match status {
            umsh_ulcp::Status::ALREADY => UlcpOperationFailureKind::AlreadyApplied,
            umsh_ulcp::Status::ITEM_NOT_FOUND => UlcpOperationFailureKind::ItemMissing,
            umsh_ulcp::Status::NOMEM => UlcpOperationFailureKind::Capacity,
            _ => UlcpOperationFailureKind::Rejected,
        },
        operation,
        status_code,
        status_name: format!("{status:?}"),
    })
}

fn ulcp_save_operation_error(operation: String, value: &[u8]) -> Option<UlcpOperationErrorRecord> {
    let mut error = ulcp_operation_error(operation, value)?;
    error.kind = UlcpOperationFailureKind::SaveFailed;
    Some(error)
}

/// Summarize a frame's header for a diagnostic log.
///
/// Deliberately structural: transaction, command, property, and lengths,
/// never payload bytes. A platform logging this alongside a rejected
/// frame's cause learns what arrived without putting message contents
/// in the system log.
#[uniffi::export]
pub fn describe_ulcp_frame(bytes: Vec<u8>) -> String {
    let Ok(parsed) = Frame::parse(&bytes) else {
        return format!("unparsable len={}", bytes.len());
    };
    let command = match parsed.command() {
        Some(cmd) => format!("{cmd:?}({})", parsed.cmd),
        None => format!("unknown({})", parsed.cmd),
    };
    let property = match PropertyNotification::parse(&bytes) {
        Ok(notification) => format!(
            " prop=0x{:04x} value={}B",
            notification.key,
            notification.value.len()
        ),
        Err(_) => String::new(),
    };
    format!(
        "tid={} cmd={command}{property} len={}",
        parsed.header.tid(),
        bytes.len()
    )
}

/// Parse and validate a property notification or response.
#[uniffi::export]
pub fn inspect_ulcp_property_frame(bytes: Vec<u8>) -> Result<UlcpPropertyFrameRecord, MobileError> {
    let parsed = PropertyNotification::parse(&bytes).map_err(|cause| match cause {
        PropertyNotificationError::MalformedFrame => MobileError::UlcpFrameUnparsable,
        PropertyNotificationError::UnexpectedCommand => MobileError::UlcpUnexpectedCommand,
        PropertyNotificationError::MalformedPayload => MobileError::UlcpMalformedPayload,
    })?;
    Ok(UlcpPropertyFrameRecord {
        transaction_id: parsed.tid,
        command: parsed.kind.command() as u8,
        property_id: parsed.key,
        value: parsed.value.to_vec(),
    })
}

/// Validate and reduce a `PROP_BATTERY` value to fields used by mobile UI.
#[uniffi::export]
pub fn inspect_ulcp_battery(value: Vec<u8>) -> Result<UlcpBatteryRecord, MobileError> {
    let battery = BatteryStatus::decode(&value).map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(UlcpBatteryRecord {
        percentage: battery.level_percent,
        voltage_mv: battery.voltage_mv,
        charge_state: battery.charge_state.map(UlcpChargeState::from_wire),
    })
}

/// Encode a `PROP_ALERT` value.
///
/// Shared by the local link and by a mesh administrator so an alert is one
/// encoding rather than two that have to agree.
pub(crate) fn encode_alert_state(state: UlcpAlertState) -> Result<Vec<u8>, MobileError> {
    let mut value = [0u8; pui::MAX_LEN];
    let len = pui::encode(state.to_wire().code(), &mut value)
        .map_err(|_| MobileError::InvalidUlcpFrame)?;
    Ok(value[..len].to_vec())
}

/// Validate and reduce a `PROP_ALERT` value.
pub fn inspect_ulcp_alert(value: Vec<u8>) -> Result<UlcpAlertState, MobileError> {
    let (code, consumed) = pui::decode(&value).map_err(|_| MobileError::InvalidUlcpFrame)?;
    if consumed != value.len() {
        return Err(MobileError::InvalidUlcpFrame);
    }
    AlertState::from_code(code)
        .map(UlcpAlertState::from_wire)
        .ok_or(MobileError::InvalidUlcpFrame)
}

/// Read a region code from what someone typed, yielding the two wire
/// octets used everywhere else in the ULCP and mesh surfaces.
///
/// One to three ASCII letters or digits are a short code—an airport,
/// a country, a state—`0xXXXX` is a literal code, and anything else is a
/// region *name* hashed into a part of the code space disjoint from the
/// all-letter short codes. So "SJC" and "San Jose" are deliberately
/// different regions, and no name can ever collide with a letter code.
#[uniffi::export]
pub fn region_code_from_string(text: String) -> Result<Vec<u8>, MobileError> {
    text.parse::<RegionCode>()
        .map(|code| code.to_bytes().to_vec())
        .map_err(|_| MobileError::InvalidRegionCode)
}

/// Render a region code for display. Codes derived from an all-letter
/// short code come back as those letters; everything else as `0xXXXX`,
/// which [`region_code_from_string`] reads back.
#[uniffi::export]
pub fn region_code_description(code: Vec<u8>) -> Result<String, MobileError> {
    let bytes: [u8; items::REGION_CODE_LEN] = code
        .try_into()
        .map_err(|_| MobileError::InvalidRegionCode)?;
    Ok(RegionCode::from_bytes(bytes).to_string())
}

/// Stateful, bounded receiver for Frame Out notifications.
#[derive(uniffi::Object)]
pub struct MobileGattReassembler {
    inner: Mutex<Reassembler<MAX_FRAME>>,
}

#[uniffi::export]
impl MobileGattReassembler {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Reassembler::new()),
        })
    }

    /// Consume one ATT value, returning a complete ULCP frame when the
    /// segment ends one. Invalid input resets the shared reassembly state
    /// and reports why, for the log: the spec makes a discarded segment a
    /// transport-level event, so the caller drops it and carries on.
    pub fn push(&self, segment: Vec<u8>) -> Result<Option<Vec<u8>>, MobileError> {
        let mut reassembler = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        match reassembler.push(&segment) {
            None => Ok(None),
            Some(Ok(frame)) => Ok(Some(frame.to_vec())),
            Some(Err(cause)) => Err(cause.into()),
        }
    }

    pub fn reset(&self) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reset();
    }
}

/// Stateful, bounded receiver for an HDLC-Lite byte stream.
///
/// Sized to admit exactly the frames [`MobileGattReassembler`] does:
/// the decoder's bound counts the two FCS octets, which a ULCP frame's
/// own length does not.
#[derive(uniffi::Object)]
pub struct MobileHdlcDecoder {
    inner: Mutex<hdlc::Decoder<{ MAX_FRAME + 2 }>>,
}

#[uniffi::export]
impl MobileHdlcDecoder {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(hdlc::Decoder::new()),
        })
    }

    /// Consume received bytes, returning every frame they completed.
    ///
    /// A stream delivers arbitrary chunks rather than whole frames, so
    /// one call can complete none or several. Corrupt and oversized
    /// frames are discarded rather than reported: the decoder
    /// resynchronizes on the next flag, and a byte stream can carry
    /// line noise that belongs to nobody—a bridge opening a serial
    /// port mid-transmission, most commonly.
    pub fn push(&self, bytes: Vec<u8>) -> Vec<Vec<u8>> {
        let mut decoder = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut frames = Vec::new();
        for byte in bytes {
            if let Some(Ok(frame)) = decoder.push(byte) {
                frames.push(frame.to_vec());
            }
        }
        frames
    }

    /// Discard any partially received frame. Used when the link comes
    /// up, so a half-frame from a previous connection cannot merge into
    /// the first frame of this one.
    pub fn reset(&self) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use umsh_ulcp::PropPayload;

    /// An identifier whose late answer may still come is handed out only
    /// once every other free one is taken, and its answer arriving frees
    /// it.
    #[test]
    fn only_a_status_that_leaves_the_request_unmet_is_a_refusal() {
        use umsh_ulcp::Status;
        assert_eq!(refusal(None), None);
        assert_eq!(refusal(Some(Status::OK.0)), None);
        assert_eq!(refusal(Some(Status::ALREADY.0)), None);
        assert_eq!(refusal(Some(Status::ITEM_NOT_FOUND.0)), None);
        assert_eq!(
            refusal(Some(Status::INVALID_STATE.0)),
            Some(Status::INVALID_STATE.0)
        );
    }

    #[test]
    fn an_abandoned_transaction_identifier_is_reused_last() {
        let mut state = UlcpSessionState::default();
        let abandoned = state.allocate_tid();
        state.abandoned_tids.push_back(abandoned);
        let mut taken = Vec::new();
        for _ in 0..frame::TID_MAX {
            let tid = state.allocate_tid();
            state.expected.insert(tid, ExpectedResponse::RawTransmit);
            taken.push(tid);
        }
        assert_eq!(taken.last(), Some(&abandoned), "{taken:?}");
        assert!(!taken[..taken.len() - 1].contains(&abandoned));
        assert!(state.abandoned_tids.is_empty());

        // A round of reads passes over it while others are free.
        let mut state = UlcpSessionState::default();
        state.abandoned_tids.push_back(2);
        state.read_queue = (0..frame::TID_MAX)
            .map(|index| vec![prop::DEV_NAME + u32::from(index)])
            .collect();
        state.issue_reads(&mut Vec::new()).unwrap();
        assert!(!state.expected.contains_key(&2));
        assert_eq!(
            state.read_queue.len(),
            1,
            "one read waits for the next round"
        );

        // Its late answer frees it.
        let late = property_response(2, prop::LAST_STATUS, &[0]);
        let session = MobileUlcpSession::new();
        {
            let mut inner = session.inner.lock().unwrap();
            inner.stage = SessionStage::Attached;
            inner.abandoned_tids.push_back(2);
        }
        assert!(matches!(
            session.consume(late),
            Err(MobileError::UlcpUnexpectedFrame)
        ));
        assert!(session.inner.lock().unwrap().abandoned_tids.is_empty());
    }

    fn response(property_id: u32, value: &[u8]) -> UlcpPropertyFrameRecord {
        UlcpPropertyFrameRecord {
            transaction_id: 1,
            command: Cmd::PropIs as u8,
            property_id,
            value: value.to_vec(),
        }
    }

    #[test]
    fn device_text_reads_a_string_with_or_without_its_terminator() {
        let responses = [
            response(prop::DEV_VERSION, b"fw-2026.11.02\0"),
            response(prop::DEV_MODEL, b"\0"),
            response(prop::DEV_NAME, b"Ridge repeater"),
        ];
        assert_eq!(
            device_text(&responses, prop::DEV_VERSION).as_deref(),
            Some("fw-2026.11.02")
        );
        assert_eq!(device_text(&responses, prop::DEV_MODEL), None);
        assert_eq!(
            device_text(&responses, prop::DEV_NAME).as_deref(),
            Some("Ridge repeater")
        );
        assert_eq!(device_text(&responses, prop::CAPS), None);
    }

    fn encoded_capabilities(values: &[u32]) -> Vec<u8> {
        let mut encoded = Vec::new();
        for value in values {
            let mut bytes = [0; pui::MAX_LEN];
            let len = pui::encode(*value, &mut bytes).unwrap();
            encoded.extend_from_slice(&bytes[..len]);
        }
        encoded
    }

    fn property_request(bytes: &[u8]) -> (u8, u32) {
        let parsed = Frame::parse(bytes).unwrap();
        assert_eq!(parsed.command(), Some(Cmd::PropGet));
        let (property, used) = pui::decode(parsed.payload).unwrap();
        assert_eq!(used, parsed.payload.len());
        (parsed.header.tid(), property)
    }

    fn property_response(tid: u8, property: u32, value: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; MAX_FRAME];
        let length = frame::prop_is(&mut bytes, tid, property, value).unwrap();
        bytes.truncate(length);
        bytes
    }

    /// The keys a read request asks for, whichever form it takes.
    fn requested_keys(bytes: &[u8]) -> Vec<u32> {
        if Frame::parse(bytes).unwrap().command() == Some(Cmd::PropMultiGet) {
            multi_get_request(bytes).1
        } else {
            vec![property_request(bytes).1]
        }
    }

    fn multi_get_request(bytes: &[u8]) -> (u8, Vec<u32>) {
        let parsed = Frame::parse(bytes).unwrap();
        assert_eq!(parsed.command(), Some(Cmd::PropMultiGet));
        let keys = frame::MultiGetKeys::new(parsed.payload)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        (parsed.header.tid(), keys)
    }

    /// A `CMD_PROP_ARE` answering `keys` in order with `value`.
    fn multi_get_response(tid: u8, keys: &[u32], value: impl Fn(u32) -> (u32, Vec<u8>)) -> Vec<u8> {
        let mut bytes = vec![0; MAX_FRAME];
        let mut reply = frame::prop_are(&mut bytes, tid).unwrap();
        for &key in keys {
            let (returned, value) = value(key);
            reply.write_entry(returned, &value).unwrap();
        }
        let length = reply.finish();
        bytes.truncate(length);
        bytes
    }

    /// An unsolicited item notification: one item of a multi-value
    /// property, as a scan or an access point sends it.
    fn notification_frame(command: Cmd, property: u32, item: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; MAX_FRAME];
        let length = match command {
            Cmd::PropInserted => {
                frame::prop_inserted(&mut bytes, frame::TID_UNSOLICITED, property, item)
            }
            Cmd::PropRemoved => {
                frame::prop_removed(&mut bytes, frame::TID_UNSOLICITED, property, item)
            }
            other => panic!("{other:?} is not an item notification"),
        }
        .unwrap();
        bytes.truncate(length);
        bytes
    }

    fn answer_requests(
        session: &MobileUlcpSession,
        requests: Vec<Vec<u8>>,
        value: impl Fn(u32) -> (u32, Vec<u8>),
    ) -> UlcpSessionUpdateRecord {
        let mut last = None;
        for request in requests {
            let response = if Frame::parse(&request).unwrap().command() == Some(Cmd::PropMultiGet) {
                let (tid, keys) = multi_get_request(&request);
                multi_get_response(tid, &keys, &value)
            } else {
                let (tid, requested) = property_request(&request);
                let (returned, bytes) = value(requested);
                property_response(tid, returned, &bytes)
            };
            last = Some(session.consume(response).unwrap());
        }
        last.unwrap()
    }

    /// Capabilities of a device that is a full mesh citizen in its own
    /// right: it has an identity, advertises one, can forward, and answers
    /// to the administrators it lists.
    fn commissionable_capabilities() -> Vec<u32> {
        vec![
            cap::HOST_FILTER,
            cap::SAVE,
            cap::DEV_NAME,
            cap::DEV_IDENTITY,
            cap::REPEATER,
            cap::IDENT,
            cap::ADMIN,
        ]
    }

    /// Answer whatever the session asks for, for a device with the
    /// capabilities above and a factory-default device domain.
    fn commissionable_value(property: u32) -> (u32, Vec<u8>) {
        let value = match property {
            prop::LAST_STATUS => vec![0],
            prop::PROTOCOL_VERSION => vec![6, 0],
            prop::CAPS => encoded_capabilities(&commissionable_capabilities()),
            prop::DEV_NAME => b"Ridge repeater".to_vec(),
            prop::DEV_KEY => vec![0x5A; 32],
            prop::BATTERY => Vec::new(),
            prop::INTERFACE_TYPE => vec![INTERFACE_TYPE as u8],
            prop::PHY_ENABLED => vec![1],
            prop::PHY_FREQ => 915_000u32.to_le_bytes().to_vec(),
            prop::PHY_TX_POWER => vec![14],
            prop::PHY_T_FRAME => 1_200u32.to_le_bytes().to_vec(),
            prop::DEV_VERSION => b"fw-2026.11.02".to_vec(),
            prop::DEV_MODEL => b"T-Echo".to_vec(),
            prop::SAVED => vec![saved::CURRENT],
            prop::HOST_RX_FILTERS => Vec::new(),
            prop::MAC_REPEATER_MODE => vec![0],
            prop::MAC_REPEATER_REGIONS
            | prop::MAC_REPEATER_DEFAULT_REGION
            | prop::MAC_REPEATER_MIN_RSSI
            | prop::MAC_REPEATER_MIN_SNR
            | prop::IDENT_ROLE
            // A factory-default device states no position and no height.
            | prop::IDENT_LOCATION
            | prop::IDENT_ALTITUDE
            | prop::DEV_PEERS
            | prop::DEV_ADMINS
            | prop::DEV_GROUP_KEYS
            | prop::MESHCORE_REGIONS => Vec::new(),
            prop::IDENT_MOBILE => vec![0],
            prop::DEV_DISCOVERABLE => vec![1],
            prop::MESHCORE_FORWARDING_ENABLED => vec![0],
            prop::MESHCORE_REGION_POLICY => vec![meshcore_region_policy::OPEN],
            other => unreachable!("unexpected property {other}"),
        };
        (property, value)
    }

    /// Answer every bounded read batch until the session stops asking.
    fn drive_reads(
        session: &MobileUlcpSession,
        requests: Vec<Vec<u8>>,
        value: impl Fn(u32) -> (u32, Vec<u8>),
    ) -> UlcpSessionUpdateRecord {
        let mut pending = requests;
        let mut last = None;
        while !pending.is_empty() {
            let update = answer_requests(session, pending, &value);
            pending = update.outbound_frames.clone();
            last = Some(update);
        }
        last.expect("at least one batch")
    }

    /// Bring a session to `Attached` against a commissionable device that
    /// reports `host_key` as its tethered host.
    fn attach_commissionable(
        session: &MobileUlcpSession,
        selected_host_key: Option<Vec<u8>>,
        host_key: Vec<u8>,
    ) -> UlcpSessionUpdateRecord {
        let begin = session.begin(selected_host_key).unwrap();
        drive_reads(session, begin.outbound_frames, move |property| {
            if property == prop::HOST_KEY {
                (property, host_key.clone())
            } else {
                commissionable_value(property)
            }
        })
    }

    /// Bring a session to `Attached` against a device that also offers the
    /// host key tables, which the commissionable fixture deliberately does
    /// not.
    fn attach_host_keys_capable(session: &MobileUlcpSession) -> UlcpSessionUpdateRecord {
        let mut capabilities = commissionable_capabilities();
        capabilities.push(cap::HOST_KEYS);
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        drive_reads(
            session,
            begin.outbound_frames,
            move |property| match property {
                prop::CAPS => (property, encoded_capabilities(&capabilities)),
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                prop::HOST_GROUP_KEYS
                | prop::HOST_PEER_KEYS
                | prop::HOST_MUTED_GROUPS
                | prop::HOST_MUTED_PEERS => (property, Vec::new()),
                _ => commissionable_value(property),
            },
        )
    }

    /// Consume a configuration batch, returning the writes it made as a
    /// property map, the order they were issued in, and the `CMD_SAVE`
    /// transaction that closed it.
    fn drive_configuration(
        session: &MobileUlcpSession,
        first_batch: Vec<Vec<u8>>,
    ) -> (HashMap<u32, Vec<u8>>, Vec<u32>, u8) {
        let mut pending = VecDeque::from(first_batch);
        let mut written = HashMap::new();
        let mut order = Vec::new();
        loop {
            let request = pending.pop_front().expect("configuration ends in a save");
            let parsed = Frame::parse(&request).unwrap();
            if parsed.command() == Some(Cmd::Save) {
                return (written, order, parsed.header.tid());
            }
            assert_eq!(parsed.command(), Some(Cmd::PropSet));
            let payload = PropPayload::parse(parsed.payload).unwrap();
            order.push(payload.key);
            written.insert(payload.key, payload.value.to_vec());
            let update = session
                .consume(property_response(
                    parsed.header.tid(),
                    payload.key,
                    payload.value,
                ))
                .unwrap_or_else(|error| {
                    panic!("write of property {} failed: {error:?}", payload.key)
                });
            pending.extend(update.outbound_frames);
        }
    }

    #[test]
    fn operation_failure_kind_does_not_depend_on_diagnostic_labels() {
        let value = [umsh_ulcp::Status::NOMEM.0 as u8];
        assert_eq!(
            ulcp_operation_error("any diagnostic label".into(), &value)
                .unwrap()
                .kind,
            UlcpOperationFailureKind::Capacity
        );
        assert_eq!(
            ulcp_save_operation_error("any diagnostic label".into(), &value)
                .unwrap()
                .kind,
            UlcpOperationFailureKind::SaveFailed
        );
    }

    #[test]
    fn exported_gatt_round_trip_uses_shared_codec() {
        let frame = ulcp_prop_get(3, 4_864).unwrap();
        let segments = ulcp_gatt_segments(frame.clone(), 4).unwrap();
        let receiver = MobileGattReassembler::new();
        let mut completed = None;
        for segment in segments {
            if let Some(value) = receiver.push(segment.value).unwrap() {
                completed = Some(value);
            }
        }
        assert_eq!(completed, Some(frame));
    }

    #[test]
    fn exported_hdlc_round_trip_uses_shared_codec() {
        let frame = ulcp_prop_get(3, 4_864).unwrap();
        let wire = ulcp_hdlc_encode(frame.clone()).unwrap();

        // The export must produce the bytes the shared encoder does,
        // or a phone and a serial host would disagree on the wire.
        let mut expected = vec![0; hdlc::max_encoded_len(frame.len())];
        let length = hdlc::encode_frame(&frame, &mut expected).unwrap();
        expected.truncate(length);
        assert_eq!(wire, expected);

        let decoder = MobileHdlcDecoder::new();
        assert_eq!(decoder.push(wire), vec![frame]);
    }

    #[test]
    fn hdlc_decoding_spans_chunk_boundaries_and_batches() {
        // A stream hands over arbitrary chunks: a frame can arrive in
        // pieces, and one read can carry several frames.
        let first = ulcp_prop_get(1, 4_864).unwrap();
        let second = ulcp_prop_get(2, 4_865).unwrap();
        let mut wire = ulcp_hdlc_encode(first.clone()).unwrap();
        wire.extend(ulcp_hdlc_encode(second.clone()).unwrap());

        let decoder = MobileHdlcDecoder::new();
        let split = wire.len() / 3;
        assert!(decoder.push(wire[..split].to_vec()).is_empty());
        assert_eq!(decoder.push(wire[split..].to_vec()), vec![first, second]);
    }

    #[test]
    fn hdlc_decoding_escapes_the_framing_bytes() {
        // A frame whose payload spells the delimiters must survive.
        let frame = vec![hdlc::FLAG, hdlc::ESCAPE, 0x11, 0x13, 0x00, 0xFF];
        let decoder = MobileHdlcDecoder::new();
        assert_eq!(
            decoder.push(ulcp_hdlc_encode(frame.clone()).unwrap()),
            vec![frame]
        );
    }

    #[test]
    fn hdlc_decoding_resynchronizes_past_noise() {
        // Opening a bridged port mid-transmission leaves a partial
        // frame in the stream; the next good one must still arrive.
        let frame = ulcp_prop_get(7, 4_864).unwrap();
        let mut wire = vec![0x01, 0x02, hdlc::FLAG, 0xDE, 0xAD];
        wire.extend(ulcp_hdlc_encode(frame.clone()).unwrap());

        let decoder = MobileHdlcDecoder::new();
        assert_eq!(decoder.push(wire), vec![frame]);
    }

    #[test]
    fn hdlc_encoding_admits_exactly_what_gatt_does() {
        // Both transports carry the same frames, so a phone cannot
        // build one it could send over BLE but not over a socket.
        let largest = vec![0xA5; MAX_FRAME];
        let decoder = MobileHdlcDecoder::new();
        assert_eq!(
            decoder.push(ulcp_hdlc_encode(largest.clone()).unwrap()),
            vec![largest]
        );
        assert!(matches!(
            ulcp_hdlc_encode(vec![0xA5; MAX_FRAME + 1]),
            Err(MobileError::InvalidUlcpFrame)
        ));
    }

    #[test]
    fn a_reset_decoder_drops_the_partial_frame() {
        let frame = ulcp_prop_get(5, 4_864).unwrap();
        let wire = ulcp_hdlc_encode(frame.clone()).unwrap();

        let decoder = MobileHdlcDecoder::new();
        assert!(decoder.push(wire[..wire.len() - 2].to_vec()).is_empty());
        // Without the reset the tail would finish the stale frame.
        decoder.reset();
        assert!(decoder.push(wire[wire.len() - 2..].to_vec()).is_empty());
        assert_eq!(decoder.push(wire), vec![frame]);
    }

    #[test]
    fn property_response_is_validated_and_typed() {
        let mut bytes = [0; 16];
        let length = frame::prop_is(&mut bytes, 5, 64, &[1, 2, 3]).unwrap();
        assert_eq!(
            inspect_ulcp_property_frame(bytes[..length].to_vec()).unwrap(),
            UlcpPropertyFrameRecord {
                transaction_id: 5,
                command: Cmd::PropIs as u8,
                property_id: 64,
                value: vec![1, 2, 3],
            }
        );
    }

    #[test]
    fn property_set_uses_shared_frame_codec() {
        let encoded = ulcp_prop_set(6, 96, vec![7; 32]).unwrap();
        let parsed = Frame::parse(&encoded).unwrap();
        assert_eq!(parsed.header.tid(), 6);
        assert_eq!(parsed.command(), Some(Cmd::PropSet));
        let payload = PropPayload::parse(parsed.payload).unwrap();
        assert_eq!(payload.key, 96);
        assert_eq!(payload.value, &[7; 32]);
    }

    #[test]
    fn save_and_status_use_shared_frame_codec() {
        let encoded = ulcp_save(7).unwrap();
        let parsed = Frame::parse(&encoded).unwrap();
        assert_eq!(parsed.header.tid(), 7);
        assert_eq!(parsed.command(), Some(Cmd::Save));
        assert!(parsed.payload.is_empty());

        assert_eq!(inspect_ulcp_status(vec![0]).unwrap(), 0);
        assert_eq!(
            inspect_ulcp_status(vec![0x80]),
            Err(MobileError::InvalidUlcpFrame)
        );
    }

    #[test]
    fn announce_records_encode_through_the_shared_codec() {
        // The kind's defaults cost nothing on the wire.
        let bare = MobileAnnouncementRecord {
            kind: MobileAnnouncementKind::Advertisement,
            flood_hops: 0,
            full_source: None,
            short_group_id: None,
        };
        let encoded = ulcp_announce(3, bare).unwrap();
        let parsed = Frame::parse(&encoded).unwrap();
        assert_eq!(parsed.header.tid(), 3);
        assert_eq!(parsed.command(), Some(Cmd::Announce));
        assert!(parsed.payload.is_empty());

        let full = MobileAnnouncementRecord {
            kind: MobileAnnouncementKind::Beacon,
            flood_hops: 5,
            full_source: Some(true),
            short_group_id: Some(vec![0xC3; items::SHORT_GROUP_ID_LEN]),
        };
        let encoded = ulcp_announce(4, full).unwrap();
        let parsed = Frame::parse(&encoded).unwrap();
        let decoded = Announcement::parse(parsed.payload).unwrap();
        assert_eq!(decoded.kind, AnnouncementKind::Beacon);
        assert_eq!(decoded.flood_hops, 5);
        assert!(decoded.full_source);
        assert_eq!(decoded.group, Some([0xC3; items::SHORT_GROUP_ID_LEN]));

        // Values a device would refuse are refused here instead.
        let bad_hops = MobileAnnouncementRecord {
            kind: MobileAnnouncementKind::Advertisement,
            flood_hops: 16,
            full_source: None,
            short_group_id: None,
        };
        assert_eq!(
            ulcp_announce(5, bad_hops),
            Err(MobileError::InvalidUlcpFrame)
        );
        let short_group = MobileAnnouncementRecord {
            kind: MobileAnnouncementKind::Advertisement,
            flood_hops: 0,
            full_source: None,
            short_group_id: Some(vec![0xC3; 2]),
        };
        assert_eq!(
            ulcp_announce(6, short_group),
            Err(MobileError::InvalidUlcpFrame)
        );
    }

    #[test]
    fn exported_transport_rejects_invalid_bounds_and_segments() {
        assert_eq!(
            ulcp_gatt_segments(vec![0; MAX_FRAME + 1], 20),
            Err(MobileError::InvalidUlcpFrame)
        );
        assert_eq!(
            ulcp_gatt_segments(vec![1], 1),
            Err(MobileError::GattMtuTooSmall)
        );
        assert_eq!(
            MobileGattReassembler::new().push(vec![]),
            Err(MobileError::GattSegmentRunt)
        );
        // Each reassembly failure names itself, so a fatal link teardown
        // says which one happened rather than "invalid segment".
        let receiver = MobileGattReassembler::new();
        assert_eq!(
            receiver.push(vec![0xC0]),
            Err(MobileError::GattSegmentOrphan)
        );
        assert_eq!(
            receiver.push(vec![0x08]),
            Err(MobileError::GattSegmentReservedBits)
        );
        let mut oversized = vec![0u8; MAX_FRAME + 2];
        oversized[0] = gatt::SAR_FIRST << 6;
        assert_eq!(
            receiver.push(oversized),
            Err(MobileError::GattSegmentTooLong)
        );
    }

    #[test]
    fn battery_reduction_preserves_supported_ui_fields() {
        assert_eq!(
            inspect_ulcp_battery(vec![0b110, 82, 1]).unwrap(),
            UlcpBatteryRecord {
                percentage: Some(82),
                voltage_mv: None,
                charge_state: Some(UlcpChargeState::Charging),
            }
        );
        assert_eq!(
            inspect_ulcp_battery(vec![0b111, 0xEC, 0x0E, 82, 0]).unwrap(),
            UlcpBatteryRecord {
                percentage: Some(82),
                voltage_mv: Some(3820),
                charge_state: Some(UlcpChargeState::Discharging),
            }
        );
        assert_eq!(
            inspect_ulcp_battery(vec![]).unwrap(),
            UlcpBatteryRecord {
                percentage: None,
                voltage_mv: None,
                charge_state: None,
            }
        );
    }

    #[test]
    fn a_reading_is_carried_when_reported_and_missed_quietly_when_not() {
        let capabilities = encoded_capabilities(&[cap::BATTERY, cap::ALERT]);
        let base = |extra: Vec<UlcpPropertyFrameRecord>| {
            let mut responses = vec![
                response(prop::CAPS, &capabilities),
                response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
                response(prop::PHY_ENABLED, &[1]),
                response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
                response(prop::PHY_TX_POWER, &[14]),
            ];
            responses.extend(extra);
            inspect_ulcp_sync(responses).unwrap()
        };

        let reported = base(vec![
            response(prop::BATTERY, &[0b110, 82, 1]),
            response(prop::ALERT, &[AlertState::Locate.code() as u8]),
        ]);
        assert_eq!(reported.battery.unwrap().percentage, Some(82));
        assert_eq!(reported.alert, Some(UlcpAlertState::Locate));

        // The case that matters: a device that has said nothing about
        // either is not a device withholding settings. Both are absent, and
        // neither shows up in the notice about configuration this phone
        // would write over.
        let silent = base(Vec::new());
        assert!(silent.supports_battery && silent.supports_alert);
        assert_eq!(silent.battery, None);
        assert_eq!(silent.alert, None);
        assert!(silent.unreadable_properties.is_empty());
    }

    #[test]
    fn minimal_inspection_is_small_and_validated() {
        assert_eq!(
            ulcp_inspection_properties(vec![cap::WRITABLE_RAW_STREAM as u8]).unwrap(),
            [
                prop::INTERFACE_TYPE,
                prop::PHY_ENABLED,
                prop::PHY_FREQ,
                prop::PHY_TX_POWER,
                prop::PHY_T_FRAME,
                prop::DEV_VERSION,
                prop::DEV_MODEL,
            ]
        );
        let sync = inspect_ulcp_sync(vec![
            response(prop::CAPS, &[cap::WRITABLE_RAW_STREAM as u8]),
            response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
            response(prop::PHY_ENABLED, &[1]),
            response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
            response(prop::PHY_TX_POWER, &[14]),
        ])
        .unwrap();
        assert!(sync.phy_enabled);
        assert_eq!(sync.frequency_khz, 915_000);
        assert_eq!(sync.transmit_power_dbm, 14);
        assert!(!sync.has_host_filtering);
        assert_eq!(sync.queued_frames, None);
        // An older device has no frame time to report.
        assert_eq!(sync.frame_time_ms, None);
        let timed = inspect_ulcp_sync(vec![
            response(prop::CAPS, &[cap::WRITABLE_RAW_STREAM as u8]),
            response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
            response(prop::PHY_ENABLED, &[1]),
            response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
            response(prop::PHY_TX_POWER, &[14]),
            response(prop::PHY_T_FRAME, &1_234u32.to_le_bytes()),
        ])
        .unwrap();
        assert_eq!(timed.frame_time_ms, Some(1_234));
        assert!(timed.unreadable_properties.is_empty());
    }

    #[test]
    fn full_inspection_reports_only_counts_for_key_tables() {
        let capabilities = (cap::HOST_FILTER..=cap::BATTERY)
            .map(|capability| capability as u8)
            .collect::<Vec<_>>();
        let properties = ulcp_inspection_properties(capabilities.clone()).unwrap();
        assert!(properties.contains(&prop::HOST_RX_FILTERS));
        assert!(properties.contains(&prop::HOST_RX_QUEUE_COUNT));
        assert!(properties.contains(&prop::HOST_AUTO_ACK));

        let sync = inspect_ulcp_sync(vec![
            response(prop::CAPS, &capabilities),
            response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
            response(prop::PHY_ENABLED, &[1]),
            response(prop::PHY_FREQ, &868_100u32.to_le_bytes()),
            response(prop::PHY_TX_POWER, &[22]),
            response(prop::SAVED, &[1]),
            response(prop::HOST_RX_FILTERS, &[]),
            response(prop::HOST_GROUP_KEYS, &[1; 2 * items::SHORT_GROUP_ID_LEN]),
            response(prop::HOST_PEER_KEYS, &[7; 32]),
            response(prop::HOST_RX_QUEUE_COUNT, &3u16.to_le_bytes()),
            response(prop::HOST_RX_QUEUE_DROPPED, &4u32.to_le_bytes()),
            response(prop::HOST_AUTO_ACK, &[1]),
            response(prop::DEV_PEERS, &[7; 64]),
            response(prop::DEV_DISCOVERABLE, &[1]),
        ])
        .unwrap();
        assert_eq!(sync.saved, Some(SavedSnapshotRecord::Current));
        assert_eq!(sync.queued_frames, Some(3));
        assert_eq!(sync.dropped_frames, Some(4));
        assert_eq!(sync.filter_count, Some(0));
        assert_eq!(sync.host_group_count, Some(2));
        assert_eq!(sync.host_peer_count, Some(1));
        assert_eq!(sync.auto_ack, Some(true));
        // The device-identity peer list is the one key table read back
        // in full rather than as a count.
        assert!(sync.supports_device_identity);
        assert_eq!(sync.dev_peer_keys, Some(vec![vec![7; 32], vec![7; 32]]));
    }

    #[test]
    fn a_capability_without_its_prerequisites_is_still_described() {
        assert!(ulcp_inspection_properties(vec![cap::HOST_RX_QUEUE as u8]).is_ok());
        assert!(ulcp_inspection_properties(encoded_capabilities(&[cap::GNSS])).is_ok());
        assert!(ulcp_inspection_properties(encoded_capabilities(&[cap::ADMIN])).is_ok());
        assert!(ulcp_inspection_properties(encoded_capabilities(&[cap::REPEATER])).is_ok());
        assert!(
            ulcp_inspection_properties(encoded_capabilities(&[cap::LAN_BEARER, cap::LAN_BEARER]))
                .is_ok()
        );
    }

    #[test]
    fn an_unknown_interface_type_fails_closed() {
        assert_eq!(
            inspect_ulcp_sync(vec![
                response(prop::CAPS, &[]),
                response(prop::INTERFACE_TYPE, &[7]),
                response(prop::PHY_ENABLED, &[1]),
                response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
            ]),
            Err(MobileError::InvalidUlcpFrame)
        );
    }

    #[test]
    fn mobile_session_control_deadlines_follow_requests_not_notifications() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(None).unwrap();
        assert_eq!(begin.pending_control_transactions.len(), 2);
        let pushed = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::BATTERY,
                &[],
            ))
            .unwrap();
        assert_eq!(
            pushed.pending_control_transactions,
            begin.pending_control_transactions
        );
        let (tid, keys) = multi_get_request(&begin.outbound_frames[1]);
        let answered = session
            .consume(multi_get_response(tid, &keys, tethered_value))
            .unwrap();
        assert_eq!(answered.pending_control_transactions.len(), 1);
        assert_eq!(answered.completed_control_transaction, Some(tid));
        assert_eq!(pushed.completed_control_transaction, None);
        assert!(!answered.pending_control_transactions.contains(&tid));
        let reset = session.reset();
        assert!(reset.pending_control_transactions.is_empty());
        assert!(!reset.waiting_for_responses);
        assert_eq!(
            session
                .begin(None)
                .unwrap()
                .pending_control_transactions
                .len(),
            2
        );
    }

    #[test]
    fn mobile_session_owns_sync_tids_and_attaches_transparent_radio() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        assert_eq!(begin.snapshot.phase, UlcpSessionPhase::Synchronizing);
        let [status, rest] = begin.outbound_frames.as_slice() else {
            panic!("the last status on its own, then everything else at once");
        };
        assert_eq!(property_request(status), (1, prop::LAST_STATUS));
        assert_eq!(
            multi_get_request(rest),
            (
                2,
                vec![
                    prop::PROTOCOL_VERSION,
                    prop::CAPS,
                    prop::DEV_KEY,
                    prop::DEV_NAME,
                    prop::BATTERY,
                    prop::HOST_KEY,
                ]
            )
        );

        let inspection =
            answer_requests(&session, begin.outbound_frames, |property| match property {
                prop::LAST_STATUS => (property, vec![0]),
                prop::PROTOCOL_VERSION => (property, vec![6, 0]),
                prop::CAPS => (property, vec![cap::WRITABLE_RAW_STREAM as u8]),
                prop::DEV_KEY => (property, Vec::new()),
                prop::DEV_NAME => (property, b"Transparent".to_vec()),
                prop::BATTERY => (property, Vec::new()),
                prop::HOST_KEY => (prop::LAST_STATUS, vec![2]),
                _ => unreachable!(),
            });
        assert_eq!(inspection.outbound_frames.len(), 1);
        assert_eq!(
            inspection.snapshot.host_ownership,
            UlcpHostOwnership::Unsupported
        );

        let attached =
            answer_requests(
                &session,
                inspection.outbound_frames,
                |property| match property {
                    prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                    prop::PHY_ENABLED => (property, vec![1]),
                    prop::PHY_FREQ => (property, 915_000u32.to_le_bytes().to_vec()),
                    prop::PHY_TX_POWER => (property, vec![14]),
                    prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                    prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                    prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                    _ => unreachable!(),
                },
            );
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.device_name.as_deref(),
            Some("Transparent")
        );
        assert_eq!(
            attached.snapshot.provisioning.unwrap().frequency_khz,
            915_000
        );
    }

    /// A commissionable device's own host key, answered for everything else
    /// by the fixture.
    fn tethered_value(property: u32) -> (u32, Vec<u8>) {
        match property {
            prop::HOST_KEY => (property, vec![0xAA; 32]),
            _ => commissionable_value(property),
        }
    }

    #[test]
    fn inspection_goes_out_in_batches_all_at_once() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        let inspection = answer_requests(&session, begin.outbound_frames, tethered_value);
        let expected =
            ulcp_inspection_properties(encoded_capabilities(&commissionable_capabilities()))
                .unwrap();
        assert!(expected.len() > MULTI_GET_BATCH);
        assert_eq!(
            inspection.outbound_frames.len(),
            expected.len().div_ceil(MULTI_GET_BATCH)
        );
        let asked: Vec<u32> = inspection
            .outbound_frames
            .iter()
            .flat_map(|request| requested_keys(request))
            .collect();
        assert_eq!(asked, expected);
        let attached = answer_requests(&session, inspection.outbound_frames, tethered_value);
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
    }

    #[test]
    fn a_short_handshake_reply_is_finished_before_the_handshake_is_judged() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        let (status_tid, _) = property_request(&begin.outbound_frames[0]);
        session
            .consume(property_response(status_tid, prop::LAST_STATUS, &[0]))
            .unwrap();
        let (tid, keys) = multi_get_request(&begin.outbound_frames[1]);
        // The reply runs out of room after the capabilities.
        let more = session
            .consume(multi_get_response(tid, &keys[..2], tethered_value))
            .unwrap();
        assert_eq!(more.snapshot.phase, UlcpSessionPhase::Synchronizing);
        let [request] = more.outbound_frames.as_slice() else {
            panic!("the rest of the handshake in one request");
        };
        assert_eq!(multi_get_request(request).1, keys[2..]);
        let attached = drive_reads(&session, more.outbound_frames, tethered_value);
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.device_name.as_deref(),
            Some("Ridge repeater")
        );
    }

    #[test]
    fn a_refresh_batch_that_answers_nothing_asks_its_first_key_alone_next_round() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        let refresh = session.refresh().unwrap();
        let [first, second] = refresh.outbound_frames.as_slice() else {
            panic!("the refresh in two batches");
        };
        let (tid, keys) = multi_get_request(first);
        // The first position names a property that was not asked for there.
        let mut bytes = vec![0; MAX_FRAME];
        let mut bad = frame::prop_are(&mut bytes, tid).unwrap();
        bad.write_entry(keys[1], &[0]).unwrap();
        let used = bad.finish();
        let waiting = session.consume(bytes[..used].to_vec()).unwrap();
        assert!(
            waiting.outbound_frames.is_empty(),
            "the next round waits for this one"
        );
        let next = answer_requests(&session, vec![second.clone()], tethered_value);
        let [alone, rest] = next.outbound_frames.as_slice() else {
            panic!("the first key alone and the rest together");
        };
        assert_eq!(property_request(alone).1, keys[0]);
        assert_eq!(multi_get_request(rest).1, keys[1..]);
        let refreshed = drive_reads(&session, next.outbound_frames, tethered_value);
        assert_eq!(refreshed.snapshot.phase, UlcpSessionPhase::Attached);
        assert!(
            refreshed
                .snapshot
                .provisioning
                .unwrap()
                .unreadable_properties
                .is_empty()
        );
    }

    #[test]
    fn mobile_session_owns_claim_then_save_choreography() {
        let host_key = vec![0xAA; 32];
        let session = MobileUlcpSession::new();
        let begin = session.begin(Some(host_key.clone())).unwrap();
        let awaiting =
            answer_requests(&session, begin.outbound_frames, |property| match property {
                prop::LAST_STATUS => (property, vec![0]),
                prop::PROTOCOL_VERSION => (property, vec![6, 0]),
                prop::CAPS => (property, vec![cap::HOST_FILTER as u8, cap::SAVE as u8]),
                prop::DEV_KEY | prop::DEV_NAME | prop::BATTERY | prop::HOST_KEY => {
                    (property, Vec::new())
                }
                _ => unreachable!(),
            });
        assert_eq!(awaiting.snapshot.phase, UlcpSessionPhase::AwaitingHost);
        assert_eq!(
            awaiting.snapshot.host_ownership,
            UlcpHostOwnership::Unclaimed
        );

        let claim = session.claim(host_key.clone()).unwrap();
        assert_eq!(claim.snapshot.phase, UlcpSessionPhase::Claiming);
        assert_eq!(claim.outbound_frames.len(), 1);
        let parsed_claim = Frame::parse(&claim.outbound_frames[0]).unwrap();
        assert_eq!(parsed_claim.command(), Some(Cmd::PropSet));
        let payload = PropPayload::parse(parsed_claim.payload).unwrap();
        assert_eq!(payload.key, prop::HOST_KEY);
        assert_eq!(payload.value, host_key);

        let save = session
            .consume(property_response(
                parsed_claim.header.tid(),
                prop::HOST_KEY,
                &host_key,
            ))
            .unwrap();
        assert_eq!(save.outbound_frames.len(), 1);
        let parsed_save = Frame::parse(&save.outbound_frames[0]).unwrap();
        assert_eq!(parsed_save.command(), Some(Cmd::Save));

        let inspection = session
            .consume(property_response(
                parsed_save.header.tid(),
                prop::LAST_STATUS,
                &[0],
            ))
            .unwrap();
        assert_eq!(inspection.outbound_frames.len(), 1);
        let attached =
            answer_requests(
                &session,
                inspection.outbound_frames,
                |property| match property {
                    prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                    prop::PHY_ENABLED => (property, vec![1]),
                    prop::PHY_FREQ => (property, 868_100u32.to_le_bytes().to_vec()),
                    prop::PHY_TX_POWER => (property, vec![14]),
                    prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                    prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                    prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                    prop::SAVED => (property, vec![1]),
                    prop::HOST_RX_FILTERS => (property, Vec::new()),
                    _ => unreachable!(),
                },
            );
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(attached.snapshot.host_ownership, UlcpHostOwnership::Ours);
        assert_eq!(
            attached.snapshot.provisioning.unwrap().saved,
            Some(SavedSnapshotRecord::Current)
        );

        let changed_host = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::HOST_KEY,
                &[0xBB; 32],
            ))
            .unwrap();
        assert_eq!(changed_host.snapshot.phase, UlcpSessionPhase::AwaitingHost);
        assert_eq!(
            changed_host.snapshot.host_ownership,
            UlcpHostOwnership::OtherHost
        );
    }

    #[test]
    fn release_clears_this_phones_host_key_and_ends_the_session() {
        let phone = vec![0xAA; 32];
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(phone.clone()), phone.clone());

        let release = session.release().unwrap();
        assert_eq!(release.snapshot.phase, UlcpSessionPhase::Releasing);
        assert!(release.waiting_for_responses);
        let [request] = release.outbound_frames.as_slice() else {
            panic!("one host-key write");
        };
        let parsed = Frame::parse(request).unwrap();
        assert_eq!(parsed.command(), Some(Cmd::PropSet));
        let payload = PropPayload::parse(parsed.payload).unwrap();
        assert_eq!(payload.key, prop::HOST_KEY);
        assert!(payload.value.is_empty());

        // Nothing else starts while the radio is being handed back.
        assert!(session.refresh().is_err());
        assert!(session.release().is_err());

        let released = session
            .consume(property_response(parsed.header.tid(), prop::HOST_KEY, &[]))
            .unwrap();
        assert_eq!(released.snapshot.phase, UlcpSessionPhase::Releasing);
        assert!(!released.waiting_for_responses);
        assert!(released.outbound_frames.is_empty());
        assert_eq!(
            released.snapshot.host_ownership,
            UlcpHostOwnership::Unclaimed
        );
    }

    #[test]
    fn a_refused_release_still_ends_the_wait() {
        let phone = vec![0xAA; 32];
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(phone.clone()), phone);
        let release = session.release().unwrap();
        let tid = Frame::parse(&release.outbound_frames[0])
            .unwrap()
            .header
            .tid();
        let refused = session
            .consume(property_response(tid, prop::LAST_STATUS, &[1]))
            .unwrap();
        assert_eq!(refused.snapshot.phase, UlcpSessionPhase::Releasing);
        assert!(!refused.waiting_for_responses);
        assert!(refused.operation_error.is_some());
    }

    #[test]
    fn only_this_phones_radio_is_released() {
        let phone = vec![0xAA; 32];
        let other = MobileUlcpSession::new();
        let begin = other.begin(Some(phone.clone())).unwrap();
        answer_requests(&other, begin.outbound_frames, |property| {
            if property == prop::HOST_KEY {
                (property, vec![0xBB; 32])
            } else {
                commissionable_value(property)
            }
        });
        assert_eq!(other.release(), Err(MobileError::InvalidUlcpFrame));

        let administrative = MobileUlcpSession::administrative();
        attach_commissionable(&administrative, Some(phone.clone()), phone);
        assert_eq!(
            administrative.release(),
            Err(MobileError::AdministrativeSession)
        );

        assert_eq!(
            MobileUlcpSession::new().release(),
            Err(MobileError::InvalidUlcpFrame)
        );
    }

    #[test]
    fn administrative_session_attaches_without_claiming_anyones_radio() {
        let phone = vec![0xAA; 32];
        let other_phone = vec![0xBB; 32];

        // A radio someone else tethered. An administrative session has no
        // decision to put to the user, so it attaches—and still reports
        // whose radio it is, because that is worth showing.
        let session = MobileUlcpSession::administrative();
        let attached = attach_commissionable(&session, Some(phone.clone()), other_phone.clone());
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.host_ownership,
            UlcpHostOwnership::OtherHost
        );
        assert_eq!(
            session.claim(phone.clone()),
            Err(MobileError::AdministrativeSession)
        );

        // An unclaimed radio likewise: commissioning ten repeaters must
        // not leave this phone's host key on any of them.
        let unclaimed = MobileUlcpSession::administrative();
        let attached = attach_commissionable(&unclaimed, Some(phone.clone()), Vec::new());
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.host_ownership,
            UlcpHostOwnership::Unclaimed
        );

        // The tethered session is the one that must pause: it is about to
        // take the radio from the other phone.
        let tethered = MobileUlcpSession::new();
        let begin = tethered.begin(Some(phone.clone())).unwrap();
        let awaiting = answer_requests(&tethered, begin.outbound_frames, move |property| {
            if property == prop::HOST_KEY {
                (property, other_phone.clone())
            } else {
                commissionable_value(property)
            }
        });
        assert_eq!(awaiting.snapshot.phase, UlcpSessionPhase::AwaitingHost);

        // A host-key change pushed mid-session does not evict an
        // administrative session either.
        let pushed = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::HOST_KEY,
                &[0xCC; 32],
            ))
            .unwrap();
        assert_eq!(pushed.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(pushed.snapshot.host_ownership, UlcpHostOwnership::OtherHost);
    }

    #[test]
    fn attached_snapshot_reports_the_devices_own_domain() {
        let session = MobileUlcpSession::administrative();
        let attached = attach_commissionable(&session, None, Vec::new());
        let provisioning = attached.snapshot.provisioning.unwrap();
        assert!(provisioning.supports_repeater);
        assert!(provisioning.supports_ident);
        assert_eq!(provisioning.ident_role, None);
        assert_eq!(provisioning.ident_mobile, Some(false));
        assert_eq!(
            provisioning.repeater,
            Some(UlcpRepeaterSettingsRecord {
                mode: 0,
                regions: Vec::new(),
                default_region: None,
                min_rssi_dbm: None,
                min_snr_db: None,
            })
        );

        // A device with no repeater or identity capability reports the
        // absence rather than a default-shaped policy.
        let plain = inspect_ulcp_sync(vec![
            response(prop::CAPS, &[cap::WRITABLE_RAW_STREAM as u8]),
            response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
            response(prop::PHY_ENABLED, &[1]),
            response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
            response(prop::PHY_TX_POWER, &[14]),
        ])
        .unwrap();
        assert!(!plain.supports_repeater);
        assert!(!plain.supports_ident);
        assert_eq!(plain.repeater, None);
        assert_eq!(plain.ident_mobile, None);
    }

    #[test]
    fn repeater_policy_round_trips_through_the_sync_reducer() {
        let capabilities = encoded_capabilities(&commissionable_capabilities());
        let sync = inspect_ulcp_sync(vec![
            response(prop::CAPS, &capabilities),
            response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
            response(prop::PHY_ENABLED, &[1]),
            response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
            response(prop::PHY_TX_POWER, &[14]),
            response(prop::SAVED, &[saved::CURRENT]),
            response(prop::HOST_RX_FILTERS, &[]),
            response(prop::MAC_REPEATER_MODE, &[1]),
            // SJC and SFO, the strings exactly as they were written.
            response(
                prop::MAC_REPEATER_REGIONS,
                &[3, b'S', b'J', b'C', 3, b'S', b'F', b'O'],
            ),
            response(prop::MAC_REPEATER_DEFAULT_REGION, &[0x78, 0x53]),
            response(prop::MAC_REPEATER_MIN_RSSI, &(-115i16).to_le_bytes()),
            response(prop::MAC_REPEATER_MIN_SNR, &[(-7i8) as u8]),
            response(prop::IDENT_ROLE, &[3]),
            response(prop::IDENT_MOBILE, &[1]),
            response(prop::DEV_PEERS, &[]),
            response(prop::DEV_DISCOVERABLE, &[1]),
        ])
        .unwrap();
        assert_eq!(
            sync.repeater,
            Some(UlcpRepeaterSettingsRecord {
                mode: 1,
                regions: vec!["SJC".to_owned(), "SFO".to_owned()],
                default_region: Some(vec![0x78, 0x53]),
                min_rssi_dbm: Some(-115),
                min_snr_db: Some(-7),
            })
        );
        assert_eq!(sync.ident_role, Some(3));
        assert_eq!(sync.ident_mobile, Some(true));

        // An odd-length region list is not a set of region codes, so the
        // policy is not reported—but the device still is. A repeater
        // without an identity of its own, on the other hand, is not a
        // repeater, and that is a malformed capability set.
        let malformed = |property, value: &[u8]| {
            let mut responses = vec![
                response(prop::CAPS, &capabilities),
                response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
                response(prop::PHY_ENABLED, &[1]),
                response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
                response(prop::PHY_TX_POWER, &[14]),
                response(prop::SAVED, &[saved::CURRENT]),
                response(prop::MAC_REPEATER_MODE, &[0]),
                response(prop::MAC_REPEATER_REGIONS, &[]),
                response(prop::MAC_REPEATER_DEFAULT_REGION, &[]),
                response(prop::MAC_REPEATER_MIN_RSSI, &[]),
                response(prop::MAC_REPEATER_MIN_SNR, &[]),
                response(prop::IDENT_ROLE, &[]),
                response(prop::IDENT_MOBILE, &[0]),
                response(prop::DEV_PEERS, &[]),
                response(prop::DEV_DISCOVERABLE, &[1]),
            ];
            responses.retain(|entry| entry.property_id != property);
            responses.push(response(property, value));
            inspect_ulcp_sync(responses)
        };
        // A value longer than its field is read for the field it leads
        // with; one too short to hold it is not readable at all.
        for (property, value) in [
            (prop::MAC_REPEATER_REGIONS, &[0x8D, 0x53, 0x7C][..]),
            (prop::MAC_REPEATER_DEFAULT_REGION, &[0x8D, 0x53, 0x7C][..]),
            (prop::MAC_REPEATER_MIN_RSSI, &[0x8D][..]),
        ] {
            let sync = malformed(property, value).expect("device still described");
            assert_eq!(sync.repeater, None, "property {property}");
            assert!(sync.supports_repeater, "property {property}");
            assert!(
                sync.unreadable_properties.contains(&property),
                "property {property}"
            );
        }
    }

    #[test]
    fn the_sync_record_names_the_radio_s_firmware_model_and_protocol() {
        let session = MobileUlcpSession::administrative();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        let attached = drive_reads(&session, begin.outbound_frames, |property| match property {
            prop::HOST_KEY => (property, vec![0xBB; 32]),
            other => commissionable_value(other),
        });
        let sync = attached.snapshot.provisioning.expect("device described");
        assert_eq!(
            sync.protocol_version,
            Some(UlcpProtocolVersionRecord { major: 6, minor: 0 })
        );
        assert_eq!(sync.capabilities, commissionable_capabilities());
        assert_eq!(sync.device_version.as_deref(), Some("fw-2026.11.02"));
        assert_eq!(sync.device_model.as_deref(), Some("T-Echo"));
        assert!(sync.unreadable_properties.is_empty());
    }

    #[test]
    fn a_radio_that_will_not_name_its_model_withholds_no_setting() {
        let session = MobileUlcpSession::administrative();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        let attached = drive_reads(&session, begin.outbound_frames, |property| match property {
            prop::DEV_MODEL => (
                prop::LAST_STATUS,
                vec![umsh_ulcp::Status::PROP_NOT_FOUND.0 as u8],
            ),
            // Not text: read as nothing said.
            prop::DEV_VERSION => (property, vec![0xFF, 0xFE]),
            prop::HOST_KEY => (property, vec![0xBB; 32]),
            other => commissionable_value(other),
        });
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        let sync = attached.snapshot.provisioning.expect("device described");
        assert_eq!((sync.device_version, sync.device_model), (None, None));
        assert!(sync.unreadable_properties.is_empty());
    }

    /// A device that refuses one capability-gated property—firmware
    /// older than the capability it advertises—is a device with one
    /// unknown setting, not one this phone cannot administer. It attaches,
    /// it describes itself, and it stays configurable; the refused setting
    /// is absent, named, and left out of the write that follows.
    #[test]
    fn a_refused_property_still_yields_an_administrable_device() {
        let session = MobileUlcpSession::administrative();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        let attached = drive_reads(&session, begin.outbound_frames, |property| match property {
            // One property of its own, and one part of a policy that is
            // only meaningful whole.
            prop::DEV_DISCOVERABLE | prop::MAC_REPEATER_MIN_RSSI => (
                prop::LAST_STATUS,
                vec![umsh_ulcp::Status::PROP_NOT_FOUND.0 as u8],
            ),
            prop::HOST_KEY => (property, vec![0xBB; 32]),
            other => commissionable_value(other),
        });

        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        // Nobody asked to read that property in particular; they asked to
        // attach, and the attach succeeded. Reporting it as a failed
        // operation is what used to strand the caller with no snapshot.
        assert_eq!(attached.operation_error, None);
        let sync = attached.snapshot.provisioning.expect("device described");
        assert!(sync.supports_device_identity);
        assert_eq!(sync.dev_discoverable, None);
        assert_eq!(
            sync.unreadable_properties,
            vec![prop::MAC_REPEATER_MIN_RSSI, prop::DEV_DISCOVERABLE]
        );
        // The rest of the same capability is unaffected.
        assert_eq!(sync.dev_peer_keys, Some(Vec::new()));
        // A policy missing one part is not a policy, so none of it is
        // reported—the device still says it can forward.
        assert!(sync.supports_repeater);
        assert_eq!(sync.repeater, None);

        let configured = session
            .configure_device(UlcpDeviceConfigRecord {
                radio: UlcpRadioSettingsRecord {
                    device_name: None,
                    phy_enabled: true,
                    frequency_khz: 906_875,
                    transmit_power_dbm: 20,
                    bandwidth_hz: None,
                    spreading_factor: None,
                    coding_rate_denom: None,
                    duty_cycle_limit: None,
                },
                ident_role: None,
                ident_mobile: Some(true),
                dev_discoverable: Some(true),
                repeater: Some(UlcpRepeaterSettingsRecord {
                    mode: 0,
                    regions: Vec::new(),
                    default_region: None,
                    min_rssi_dbm: None,
                    min_snr_db: None,
                }),
                meshcore: None,
                tz_rule: None,
                time_24h: None,
                gnss: None,
                advert: None,
            })
            .unwrap();
        let (written, _, _) = drive_configuration(&session, configured.outbound_frames);
        // The write the device would have rejected—failing the whole
        // pass over a setting nobody can even see—is never sent, and
        // neither is the rest of the policy it belongs to: a device left
        // forwarding under half a policy is worse than one left alone.
        assert!(!written.contains_key(&prop::DEV_DISCOVERABLE));
        for property in [
            prop::MAC_REPEATER_MODE,
            prop::MAC_REPEATER_REGIONS,
            prop::MAC_REPEATER_DEFAULT_REGION,
            prop::MAC_REPEATER_MIN_RSSI,
            prop::MAC_REPEATER_MIN_SNR,
        ] {
            assert!(!written.contains_key(&property), "property {property}");
        }
        assert_eq!(written.get(&prop::IDENT_MOBILE), Some(&vec![1]));
        assert_eq!(
            written.get(&prop::PHY_FREQ),
            Some(&906_875u32.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn configuring_a_device_writes_its_whole_domain_as_a_property_map() {
        let session = MobileUlcpSession::administrative();
        let attached = attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xBB; 32]);
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);

        let configured = session
            .configure_device(UlcpDeviceConfigRecord {
                radio: UlcpRadioSettingsRecord {
                    device_name: Some("Ridge repeater".into()),
                    phy_enabled: true,
                    frequency_khz: 906_875,
                    transmit_power_dbm: 22,
                    bandwidth_hz: None,
                    spreading_factor: None,
                    coding_rate_denom: None,
                    duty_cycle_limit: None,
                },
                ident_role: Some(3),
                ident_mobile: Some(false),
                dev_discoverable: Some(false),
                repeater: Some(UlcpRepeaterSettingsRecord {
                    mode: 1,
                    regions: vec!["SJC".to_owned()],
                    default_region: Some(vec![0x78, 0x53]),
                    min_rssi_dbm: Some(-115),
                    min_snr_db: Some(-7),
                }),
                meshcore: None,
                tz_rule: None,
                time_24h: None,
                gnss: None,
                advert: None,
            })
            .unwrap();
        assert_eq!(configured.snapshot.phase, UlcpSessionPhase::Configuring);

        let (written, order, save_tid) = drive_configuration(&session, configured.outbound_frames);

        // The whole configuration is a property -> value map with nothing
        // else in it. A template feature that produces such a map has
        // everything it needs; nothing here is shaped around this record.
        assert_eq!(
            written,
            HashMap::from([
                (prop::DEV_NAME, b"Ridge repeater".to_vec()),
                (prop::PHY_FREQ, 906_875u32.to_le_bytes().to_vec()),
                (prop::PHY_TX_POWER, vec![22]),
                (prop::IDENT_ROLE, vec![3]),
                (prop::IDENT_MOBILE, vec![0]),
                (prop::DEV_DISCOVERABLE, vec![0]),
                (prop::MAC_REPEATER_REGIONS, vec![3, b'S', b'J', b'C']),
                (prop::MAC_REPEATER_DEFAULT_REGION, vec![0x78, 0x53]),
                (
                    prop::MAC_REPEATER_MIN_RSSI,
                    (-115i16).to_le_bytes().to_vec()
                ),
                (prop::MAC_REPEATER_MIN_SNR, vec![(-7i8) as u8]),
                (prop::MAC_REPEATER_MODE, vec![1]),
                (prop::PHY_ENABLED, vec![1]),
            ])
        );
        // Forwarding starts only once the whole policy—and the radio it
        // forwards over—is in place.
        assert_eq!(
            &order[order.len() - 2..],
            &[prop::MAC_REPEATER_MODE, prop::PHY_ENABLED]
        );

        let attached = session
            .consume(property_response(save_tid, prop::LAST_STATUS, &[0]))
            .unwrap();
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.host_ownership,
            UlcpHostOwnership::OtherHost
        );
        let provisioning = attached.snapshot.provisioning.unwrap();
        assert_eq!(provisioning.frequency_khz, 906_875);
        assert_eq!(provisioning.ident_role, Some(3));
        assert_eq!(
            provisioning.repeater,
            Some(UlcpRepeaterSettingsRecord {
                mode: 1,
                regions: vec!["SJC".to_owned()],
                default_region: Some(vec![0x78, 0x53]),
                min_rssi_dbm: Some(-115),
                min_snr_db: Some(-7),
            })
        );
    }

    #[test]
    fn a_configuration_waits_for_the_exchange_already_outstanding() {
        let session = MobileUlcpSession::administrative();
        attach_commissionable(&session, None, Vec::new());
        let fetch = session.begin_property_fetch(vec![prop::DEV_NAME]).unwrap();
        let (fetch_tid, _) = property_request(&fetch.outbound_frames[0]);
        let radio = UlcpRadioSettingsRecord {
            device_name: None,
            phy_enabled: true,
            frequency_khz: 915_000,
            transmit_power_dbm: 14,
            bandwidth_hz: None,
            spreading_factor: None,
            coding_rate_denom: None,
            duty_cycle_limit: None,
        };
        assert!(matches!(
            session.configure(radio.clone()),
            Err(MobileError::InvalidUlcpFrame)
        ));

        // The fetch is still the session's, and its answer ends it.
        let fetched = session
            .consume(property_response(fetch_tid, prop::DEV_NAME, b"Radio"))
            .unwrap();
        assert!(fetched.management_event.is_some());
        assert!(session.configure(radio).is_ok());
    }

    #[test]
    fn device_configuration_must_match_what_the_device_can_do() {
        let session = MobileUlcpSession::administrative();
        attach_commissionable(&session, None, Vec::new());

        let radio = UlcpRadioSettingsRecord {
            device_name: None,
            phy_enabled: true,
            frequency_khz: 915_000,
            transmit_power_dbm: 14,
            bandwidth_hz: None,
            spreading_factor: None,
            coding_rate_denom: None,
            duty_cycle_limit: None,
        };
        let repeater = UlcpRepeaterSettingsRecord {
            mode: 1,
            regions: Vec::new(),
            default_region: None,
            min_rssi_dbm: None,
            min_snr_db: None,
        };
        let configure = |ident_role, ident_mobile, dev_discoverable, repeater| {
            session.configure_device(UlcpDeviceConfigRecord {
                radio: radio.clone(),
                ident_role,
                ident_mobile,
                dev_discoverable,
                repeater,
                meshcore: None,
                tz_rule: None,
                time_24h: None,
                gnss: None,
                advert: None,
            })
        };

        // Every capability-gated field is required, because the record
        // states a whole desired configuration rather than a patch.
        assert_eq!(
            configure(Some(3), None, Some(true), Some(repeater.clone())),
            Err(MobileError::InvalidUlcpFrame)
        );
        assert_eq!(
            configure(None, Some(false), Some(true), None),
            Err(MobileError::InvalidUlcpFrame)
        );
        assert_eq!(
            configure(None, Some(false), None, Some(repeater.clone())),
            Err(MobileError::InvalidUlcpFrame)
        );
        // A region string is 1 to 24 octets; outside that the device
        // refuses it, so the write never leaves the phone.
        for bad in ["", &"A".repeat(items::REGION_STRING_MAX_LEN + 1)] {
            assert_eq!(
                configure(
                    None,
                    Some(false),
                    Some(true),
                    Some(UlcpRepeaterSettingsRecord {
                        regions: vec![bad.to_owned()],
                        ..repeater.clone()
                    })
                ),
                Err(MobileError::InvalidUlcpFrame)
            );
        }
        assert_eq!(
            configure(
                None,
                Some(false),
                Some(true),
                Some(UlcpRepeaterSettingsRecord {
                    default_region: Some(vec![0x78, 0x53, 0x00]),
                    ..repeater.clone()
                })
            ),
            Err(MobileError::InvalidUlcpFrame)
        );

        // An omitted role is the device deriving its own, written as an
        // empty value rather than skipped.
        let configured = configure(None, Some(true), Some(true), Some(repeater)).unwrap();
        let (written, ..) = drive_configuration(&session, configured.outbound_frames);
        assert_eq!(written.get(&prop::IDENT_ROLE), Some(&Vec::new()));
        assert_eq!(written.get(&prop::IDENT_MOBILE), Some(&vec![1]));
        assert_eq!(written.get(&prop::DEV_DISCOVERABLE), Some(&vec![1]));
        assert_eq!(written.get(&prop::MAC_REPEATER_REGIONS), Some(&Vec::new()));
        assert_eq!(written.get(&prop::MAC_REPEATER_MIN_RSSI), Some(&Vec::new()));
    }

    /// Bring a session to `Attached` against a commissionable device that
    /// can also forward MeshCore traffic, reporting `meshcore` as its
    /// current setting.
    fn attach_meshcore_capable(
        session: &MobileUlcpSession,
        meshcore: UlcpMeshCoreSettingsRecord,
    ) -> UlcpSessionUpdateRecord {
        let mut capabilities = commissionable_capabilities();
        capabilities.push(cap::MESHCORE_FORWARDER);
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        drive_reads(
            session,
            begin.outbound_frames,
            move |property| match property {
                prop::CAPS => (property, encoded_capabilities(&capabilities)),
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                prop::MESHCORE_FORWARDING_ENABLED => (property, vec![meshcore.enabled as u8]),
                prop::MESHCORE_REGION_POLICY => (property, vec![meshcore.region_policy]),
                prop::MESHCORE_REGIONS => (
                    property,
                    encode_meshcore_region_list(&meshcore.regions).unwrap(),
                ),
                _ => commissionable_value(property),
            },
        )
    }

    #[test]
    fn meshcore_forwarding_is_read_at_attach_only_when_advertised() {
        let session = MobileUlcpSession::administrative();
        let attached = attach_meshcore_capable(
            &session,
            UlcpMeshCoreSettingsRecord {
                enabled: true,
                region_policy: meshcore_region_policy::SCOPED_ONLY,
                regions: vec!["us-ca".into(), "US-CA".into()],
            },
        );
        let sync = attached.snapshot.provisioning.unwrap();
        assert!(sync.supports_meshcore_forwarder);
        assert_eq!(
            sync.meshcore,
            Some(UlcpMeshCoreSettingsRecord {
                enabled: true,
                region_policy: meshcore_region_policy::SCOPED_ONLY,
                regions: vec!["us-ca".into(), "US-CA".into()],
            })
        );
        assert!(sync.unreadable_properties.is_empty());

        // Without the capability neither is asked for or reported.
        let plain = MobileUlcpSession::administrative();
        let sync = attach_commissionable(&plain, None, Vec::new())
            .snapshot
            .provisioning
            .unwrap();
        assert!(!sync.supports_meshcore_forwarder);
        assert_eq!(sync.meshcore, None);
        let asked =
            ulcp_inspection_properties(encoded_capabilities(&commissionable_capabilities()))
                .unwrap();
        assert!(!asked.contains(&prop::MESHCORE_FORWARDING_ENABLED));
        assert!(!asked.contains(&prop::MESHCORE_REGION_POLICY));
        assert!(!asked.contains(&prop::MESHCORE_REGIONS));

        // A policy outside the three the spec names is unreadable, and
        // takes the pair with it.
        let mut capabilities = commissionable_capabilities();
        capabilities.push(cap::MESHCORE_FORWARDER);
        let sync = inspect_ulcp_sync(vec![
            response(prop::CAPS, &encoded_capabilities(&capabilities)),
            response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
            response(prop::PHY_ENABLED, &[1]),
            response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
            response(prop::PHY_TX_POWER, &[14]),
            response(prop::MESHCORE_FORWARDING_ENABLED, &[1]),
            response(prop::MESHCORE_REGION_POLICY, &[3]),
            response(prop::MESHCORE_REGIONS, &[]),
        ])
        .unwrap();
        assert_eq!(sync.meshcore, None);
        assert!(
            sync.unreadable_properties
                .contains(&prop::MESHCORE_REGION_POLICY)
        );
    }

    #[test]
    fn meshcore_forwarding_is_configured_before_the_repeater_enable() {
        let session = MobileUlcpSession::administrative();
        attach_meshcore_capable(
            &session,
            UlcpMeshCoreSettingsRecord {
                enabled: false,
                region_policy: meshcore_region_policy::OPEN,
                regions: Vec::new(),
            },
        );
        let configuration = |meshcore| UlcpDeviceConfigRecord {
            radio: UlcpRadioSettingsRecord {
                device_name: None,
                phy_enabled: true,
                frequency_khz: 915_000,
                transmit_power_dbm: 14,
                bandwidth_hz: None,
                spreading_factor: None,
                coding_rate_denom: None,
                duty_cycle_limit: None,
            },
            ident_role: None,
            ident_mobile: Some(false),
            dev_discoverable: Some(true),
            repeater: Some(UlcpRepeaterSettingsRecord {
                mode: 1,
                regions: Vec::new(),
                default_region: None,
                min_rssi_dbm: None,
                min_snr_db: None,
            }),
            meshcore,
            tz_rule: None,
            time_24h: None,
            gnss: None,
            advert: None,
        };

        // Present exactly when advertised, and only a policy the spec names.
        assert_eq!(
            session.configure_device(configuration(None)),
            Err(MobileError::InvalidUlcpFrame)
        );
        assert_eq!(
            session.configure_device(configuration(Some(UlcpMeshCoreSettingsRecord {
                enabled: true,
                region_policy: 3,
                regions: Vec::new(),
            }))),
            Err(MobileError::InvalidUlcpFrame)
        );

        for bad in ["", "#us-ca", "$ops"] {
            assert_eq!(
                session.configure_device(configuration(Some(UlcpMeshCoreSettingsRecord {
                    enabled: true,
                    region_policy: meshcore_region_policy::OPEN,
                    regions: vec![bad.into()],
                }))),
                Err(MobileError::InvalidUlcpFrame)
            );
        }

        let configured = session
            .configure_device(configuration(Some(UlcpMeshCoreSettingsRecord {
                enabled: true,
                region_policy: meshcore_region_policy::IGNORE,
                regions: vec!["us-ca".into()],
            })))
            .unwrap();
        let (written, order, _) = drive_configuration(&session, configured.outbound_frames);
        assert_eq!(
            written.get(&prop::MESHCORE_REGION_POLICY),
            Some(&vec![meshcore_region_policy::IGNORE])
        );
        assert_eq!(
            written.get(&prop::MESHCORE_FORWARDING_ENABLED),
            Some(&vec![1])
        );
        let at = |key| order.iter().position(|&written| written == key).unwrap();
        assert_eq!(
            written.get(&prop::MESHCORE_REGIONS),
            Some(&vec![5, b'u', b's', b'-', b'c', b'a'])
        );
        assert!(at(prop::MESHCORE_REGION_POLICY) < at(prop::MESHCORE_FORWARDING_ENABLED));
        assert!(at(prop::MESHCORE_REGIONS) < at(prop::MESHCORE_FORWARDING_ENABLED));
        assert!(at(prop::MESHCORE_FORWARDING_ENABLED) < at(prop::MAC_REPEATER_MODE));

        // A device without the capability is not told about MeshCore.
        let plain = MobileUlcpSession::administrative();
        attach_commissionable(&plain, None, Vec::new());
        assert_eq!(
            plain.configure_device(configuration(Some(UlcpMeshCoreSettingsRecord {
                enabled: false,
                region_policy: meshcore_region_policy::OPEN,
                regions: Vec::new(),
            }))),
            Err(MobileError::InvalidUlcpFrame)
        );
    }

    #[test]
    fn meshcore_settings_round_trip_through_a_category_read() {
        let mut capabilities = commissionable_capabilities();
        assert!(
            !ulcp_category_properties(
                UlcpManageCategory::Repeater,
                encoded_capabilities(&capabilities)
            )
            .unwrap()
            .contains(&prop::MESHCORE_FORWARDING_ENABLED)
        );
        capabilities.push(cap::MESHCORE_FORWARDER);
        let asked = ulcp_category_properties(
            UlcpManageCategory::Repeater,
            encoded_capabilities(&capabilities),
        )
        .unwrap();
        for property in [
            prop::MESHCORE_FORWARDING_ENABLED,
            prop::MESHCORE_REGION_POLICY,
            prop::MESHCORE_REGIONS,
            prop::DEV_KEY,
        ] {
            assert!(asked.contains(&property), "property {property}");
        }

        let read = inspect_ulcp_properties(vec![
            response(prop::MESHCORE_FORWARDING_ENABLED, &[1]),
            response(prop::MESHCORE_REGION_POLICY, &[1]),
            response(prop::MESHCORE_REGIONS, &[3, b'p', b'd', b'x']),
        ]);
        assert_eq!(read.meshcore_forwarding_enabled, Some(true));
        assert_eq!(read.meshcore_region_policy, Some(1));
        assert_eq!(read.meshcore_regions, Some(vec!["pdx".to_string()]));
        let unknown = inspect_ulcp_properties(vec![response(prop::MESHCORE_REGION_POLICY, &[3])]);
        assert_eq!(unknown.meshcore_region_policy, None);

        // Enabling lands after the region settings, whatever the
        // property numbers.
        let written = dirty(
            read.clone(),
            &[
                prop::MESHCORE_FORWARDING_ENABLED,
                prop::MESHCORE_REGION_POLICY,
                prop::MESHCORE_REGIONS,
            ],
        )
        .unwrap();
        assert_eq!(
            written,
            vec![
                (prop::MESHCORE_REGION_POLICY, vec![1]),
                (prop::MESHCORE_REGIONS, vec![3, b'p', b'd', b'x']),
                (prop::MESHCORE_FORWARDING_ENABLED, vec![1]),
            ]
        );
        assert!(
            dirty(
                UlcpDevicePropertiesRecord {
                    meshcore_region_policy: Some(3),
                    ..read
                },
                &[prop::MESHCORE_REGION_POLICY],
            )
            .is_err()
        );
    }

    #[test]
    fn meshcore_region_names_drop_their_hash_and_keep_their_case() {
        let name = |input: &str| ulcp_meshcore_region_name(input.into());
        assert_eq!(name("#us-ca").as_deref(), Some("us-ca"));
        assert_eq!(name(" US-CA ").as_deref(), Some("US-CA"));
        for bad in ["", "#", "##us-ca", "$ops", &"x".repeat(31)] {
            assert_eq!(name(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn meshcore_reserves_two_identity_prefixes() {
        assert!(!ulcp_meshcore_identity_allowed(vec![0x00; 32]));
        assert!(!ulcp_meshcore_identity_allowed(
            [vec![0xFF], vec![0x5A; 31]].concat()
        ));
        assert!(ulcp_meshcore_identity_allowed(vec![0x5A; 32]));
        // Not a key, so not a reason to refuse.
        assert!(ulcp_meshcore_identity_allowed(Vec::new()));
        assert!(ulcp_meshcore_identity_allowed(vec![0x00; 31]));
    }

    #[test]
    fn region_codes_convert_between_text_and_wire_octets() {
        assert_eq!(region_code_from_string("SJC".into()).unwrap(), [0x78, 0x53]);
        assert_eq!(region_code_description(vec![0x78, 0x53]).unwrap(), "SJC");
        // A two-letter short code is a region in its own right.
        assert_eq!(region_code_from_string("WA".into()).unwrap(), [0x8F, 0xE8]);
        assert_eq!(region_code_description(vec![0x8F, 0xE8]).unwrap(), "WA");
        // A name lands outside the letter space, so it never renders as
        // letters and round-trips through hex.
        let named = region_code_from_string("Rogue Valley".into()).unwrap();
        assert_eq!(named, [0xC0, 0xF9]);
        let described = region_code_description(named.clone()).unwrap();
        assert_eq!(described, "0xC0F9");
        assert_eq!(region_code_from_string(described).unwrap(), named);

        // Case is not part of a region's identity, on either derivation.
        assert_eq!(region_code_from_string("sjc".into()).unwrap(), [0x78, 0x53]);
        assert_eq!(
            region_code_from_string("rogue valley".into()).unwrap(),
            named
        );

        assert_eq!(
            region_code_from_string("  ".into()),
            Err(MobileError::InvalidRegionCode)
        );
        assert_eq!(
            region_code_description(vec![0x78]),
            Err(MobileError::InvalidRegionCode)
        );
    }

    #[test]
    fn a_mismatched_answer_while_attaching_fails_the_attach_not_the_session() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(None).unwrap();
        // The first request is `PROP_LAST_STATUS`; an answer about the PHY
        // frequency is one this session cannot file.
        let (tid, requested) = property_request(&begin.outbound_frames[0]);
        assert_eq!(requested, prop::LAST_STATUS);
        let update = session
            .consume(property_response(tid, prop::PHY_FREQ, &[0; 4]))
            .unwrap();
        // Reported once the batch settles, not on the frame.
        assert_eq!(update.mismatched_response, None);
        assert!(update.waiting_for_responses);
        // The answer consumed the expectation, so a second response on
        // that transaction is a different fault—nobody is waiting on it—
        // and says so rather than reusing one catch-all.
        assert_eq!(
            session.consume(property_response(tid, prop::PHY_FREQ, &[0; 4])),
            Err(MobileError::UlcpUnexpectedFrame)
        );
        // The rest of the batch answers normally. The attach then stops
        // short of inspecting, reporting what it could not use, with the
        // transport untouched.
        let settled =
            answer_requests(
                &session,
                begin.outbound_frames[1..].to_vec(),
                |property| match property {
                    prop::HOST_KEY => (property, vec![0xAA; 32]),
                    _ => commissionable_value(property),
                },
            );
        assert_eq!(
            settled.mismatched_response,
            Some(UlcpMismatchedResponseRecord {
                operation: format!("read property {}", prop::LAST_STATUS),
                property_id: prop::PHY_FREQ,
                command: Cmd::PropIs as u8,
            })
        );
        assert!(!settled.waiting_for_responses);
        assert!(settled.outbound_frames.is_empty());
        assert_eq!(settled.snapshot.phase, UlcpSessionPhase::Synchronizing);
    }

    #[test]
    fn received_frame_causes_are_distinguishable() {
        let session = MobileUlcpSession::new();
        // Not a ULCP frame, reserved header bits set, a command with its
        // top bit set: each is ignored whole, as the spec has a receiver
        // do, rather than taken as a reason to close the link.
        for ignored in [vec![0x00, 0x06], vec![0x88, 0x06], vec![0x81, 0x86]] {
            let update = session.consume(ignored.clone()).unwrap();
            assert!(update.outbound_frames.is_empty(), "{ignored:02x?}");
            assert!(update.pushed_properties.is_empty(), "{ignored:02x?}");
        }
        // A well-formed command this session does not handle—a newer
        // firmware's unsolicited notification, or a `CMD_PROP_ARE`—is
        // named as such, not reported as a corrupt frame.
        let mut save = [0u8; 8];
        let len = frame::save(&mut save, 1).unwrap();
        assert_eq!(
            session.consume(save[..len].to_vec()),
            Err(MobileError::UlcpUnexpectedCommand)
        );
    }

    #[test]
    fn frame_descriptions_name_the_command_without_payload_bytes() {
        let mut bytes = [0u8; 16];
        let len = frame::prop_is(&mut bytes, 3, 0x1234, &[5, 6]).unwrap();
        assert_eq!(
            describe_ulcp_frame(bytes[..len].to_vec()),
            "tid=3 cmd=PropIs(6) prop=0x1234 value=2B len=6"
        );
        assert_eq!(describe_ulcp_frame(vec![0x00]), "unparsable len=1");
    }

    #[test]
    fn mobile_session_emits_typed_raw_receive_during_sync() {
        let session = MobileUlcpSession::new();
        session.begin(None).unwrap();

        let metadata = BufferedRxMeta {
            rx: umsh_ulcp::RxMeta {
                rssi_dbm: Some(-87),
                lqi: core::num::NonZeroU8::new(42),
                snr_cb: Some(125),
            },
            flags: RX_FLAG_BUFFERED | RX_FLAG_ACKED,
            age_s: 9,
            rx_end_ms: None,
        };
        let mut metadata_bytes = [0; BufferedRxMeta::WIRE_LEN];
        metadata.encode(&mut metadata_bytes).unwrap();
        let mut bytes = vec![0; MAX_FRAME];
        let len = frame::str_recv(
            &mut bytes,
            umsh_ulcp::ids::stream::PHY_RAW,
            &[1, 2, 3],
            &metadata_bytes,
        )
        .unwrap();
        bytes.truncate(len);

        let update = session.consume(bytes).unwrap();
        assert_eq!(update.received_frames.len(), 1);
        assert_eq!(
            update.received_frames[0],
            UlcpReceivedFrameRecord {
                data: vec![1, 2, 3],
                rssi_dbm: Some(-87),
                lqi: Some(42),
                snr_cb: Some(125),
                was_buffered: true,
                was_acknowledged: true,
                age_seconds: 9,
                rx_end_ms: None,
            }
        );
        assert!(update.outbound_frames.is_empty());
        assert!(update.waiting_for_responses);
    }

    #[test]
    fn mobile_session_reports_raw_transmit_rejection_without_ending_session() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(None).unwrap();
        let inspection =
            answer_requests(&session, begin.outbound_frames, |property| match property {
                prop::LAST_STATUS => (property, vec![0]),
                prop::PROTOCOL_VERSION => (property, vec![6, 0]),
                prop::CAPS => (property, vec![cap::WRITABLE_RAW_STREAM as u8]),
                prop::DEV_KEY | prop::DEV_NAME | prop::BATTERY => (property, Vec::new()),
                prop::HOST_KEY => (prop::LAST_STATUS, vec![2]),
                _ => unreachable!(),
            });
        let attached =
            answer_requests(
                &session,
                inspection.outbound_frames,
                |property| match property {
                    prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                    prop::PHY_ENABLED => (property, vec![1]),
                    prop::PHY_FREQ => (property, 915_000u32.to_le_bytes().to_vec()),
                    prop::PHY_TX_POWER => (property, vec![14]),
                    prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                    prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                    prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                    _ => unreachable!(),
                },
            );
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);

        let transmit = session
            .transmit_raw(vec![1, 2, 3], false, None, None)
            .unwrap();
        assert!(transmit.raw_transmit_pending);
        assert!(transmit.pending_control_transactions.is_empty());
        assert_eq!(transmit.raw_transmit_result, None);
        assert_eq!(transmit.outbound_frames.len(), 1);
        let second_transmit = session.transmit_raw(vec![4], false, None, None).unwrap();
        assert_ne!(
            transmit.raw_transmit_started_transaction_id,
            second_transmit.raw_transmit_started_transaction_id
        );

        // Slow PHY completion does not suppress an independent control deadline.
        let fetch = session.begin_property_fetch(vec![prop::DEV_NAME]).unwrap();
        let (fetch_tid, _) = property_request(&fetch.outbound_frames[0]);
        assert!(fetch.raw_transmit_pending);
        assert_eq!(fetch.pending_control_transactions, vec![fetch_tid]);
        let fetched = session
            .consume(property_response(fetch_tid, prop::DEV_NAME, b"Radio"))
            .unwrap();
        assert!(fetched.raw_transmit_pending);
        assert!(fetched.pending_control_transactions.is_empty());

        let request = Frame::parse(&transmit.outbound_frames[0]).unwrap();
        let rejected = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::INVALID_STATE.0 as u8],
            ))
            .unwrap();
        assert_eq!(rejected.snapshot.phase, UlcpSessionPhase::Attached);
        assert!(rejected.raw_transmit_pending);
        assert_eq!(
            rejected.raw_transmit_result,
            Some(UlcpRawTransmitResultRecord {
                transaction_id: request.header.tid(),
                status_code: umsh_ulcp::Status::INVALID_STATE.0,
                status_name: "Status::INVALID_STATE".into(),
                disposition: UlcpRawTransmitDisposition::Rejected,
            })
        );
        let second_request = Frame::parse(&second_transmit.outbound_frames[0]).unwrap();
        let completed = session
            .consume(property_response(
                second_request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::OK.0 as u8],
            ))
            .unwrap();
        assert!(!completed.raw_transmit_pending);

        // A radio-level rejection completes only that send; the attached
        // session remains usable for the next raw frame.
        let retryable = session.transmit_raw(vec![5], false, None, None).unwrap();
        let request = Frame::parse(&retryable.outbound_frames[0]).unwrap();
        let busy = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::BUSY.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            busy.raw_transmit_result.unwrap().disposition,
            UlcpRawTransmitDisposition::Retry
        );

        let abandoned = session.transmit_raw(vec![6], false, None, None).unwrap();
        let abandoned_request = Frame::parse(&abandoned.outbound_frames[0]).unwrap();
        assert!(
            !session
                .abandon_raw_transmits(vec![abandoned_request.header.tid()])
                .raw_transmit_pending
        );

        // A status error for an ordinary property operation is also
        // nonfatal. Finish the rest of the bounded batch, recover to Attached,
        // and prove the same session can issue another raw transmission.
        let configured = session
            .configure(UlcpRadioSettingsRecord {
                device_name: None,
                phy_enabled: true,
                frequency_khz: 915_000,
                transmit_power_dbm: 14,
                bandwidth_hz: None,
                spreading_factor: None,
                coding_rate_denom: None,
                duty_cycle_limit: None,
            })
            .unwrap();
        let mut final_update = None;
        for (index, request) in configured.outbound_frames.into_iter().enumerate() {
            let parsed = Frame::parse(&request).unwrap();
            let payload = PropPayload::parse(parsed.payload).unwrap();
            let response = if index == 0 {
                property_response(
                    parsed.header.tid(),
                    prop::LAST_STATUS,
                    &[umsh_ulcp::Status::INVALID_ARGUMENT.0 as u8],
                )
            } else {
                property_response(parsed.header.tid(), payload.key, payload.value)
            };
            let update = session.consume(response).unwrap();
            if index == 0 {
                assert_eq!(
                    update.operation_error,
                    Some(UlcpOperationErrorRecord {
                        kind: UlcpOperationFailureKind::Rejected,
                        operation: format!("set property {}", payload.key),
                        status_code: umsh_ulcp::Status::INVALID_ARGUMENT.0,
                        status_name: "Status::INVALID_ARGUMENT".into(),
                    })
                );
            }
            final_update = Some(update);
        }
        assert_eq!(
            final_update.unwrap().snapshot.phase,
            UlcpSessionPhase::Attached
        );
        assert!(session.transmit_raw(vec![6], false, None, None).is_ok());
    }

    #[test]
    fn mobile_session_verifies_radio_configuration_then_saves() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(None).unwrap();
        let inspection =
            answer_requests(&session, begin.outbound_frames, |property| match property {
                prop::LAST_STATUS => (property, vec![0]),
                prop::PROTOCOL_VERSION => (property, vec![6, 0]),
                prop::CAPS => (
                    property,
                    encoded_capabilities(&[
                        cap::SAVE,
                        cap::DEV_NAME,
                        cap::PHY_LORA,
                        cap::PHY_DUTY_LIMIT,
                    ]),
                ),
                prop::DEV_NAME => (property, b"Old name".to_vec()),
                prop::DEV_KEY | prop::BATTERY => (property, Vec::new()),
                prop::HOST_KEY => (prop::LAST_STATUS, vec![2]),
                _ => unreachable!(),
            });
        let attached =
            answer_requests(
                &session,
                inspection.outbound_frames,
                |property| match property {
                    prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                    prop::PHY_ENABLED => (property, vec![1]),
                    prop::PHY_FREQ => (property, 915_000u32.to_le_bytes().to_vec()),
                    prop::PHY_TX_POWER => (property, vec![14]),
                    prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                    prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                    prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                    prop::PHY_LORA_BW => (property, 125_000u32.to_le_bytes().to_vec()),
                    prop::PHY_LORA_SF => (property, vec![9]),
                    prop::PHY_LORA_CR => (property, vec![5]),
                    prop::PHY_DUTY_NOW => (property, 65u16.to_le_bytes().to_vec()),
                    prop::PHY_DUTY_LIMIT => (property, 655u16.to_le_bytes().to_vec()),
                    prop::SAVED => (property, vec![1]),
                    _ => unreachable!(),
                },
            );
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);

        let configured = session
            .configure(UlcpRadioSettingsRecord {
                device_name: Some("Trail radio".into()),
                phy_enabled: true,
                frequency_khz: 868_100,
                transmit_power_dbm: 20,
                bandwidth_hz: Some(250_000),
                spreading_factor: Some(10),
                coding_rate_denom: Some(6),
                duty_cycle_limit: Some(6_553),
            })
            .unwrap();
        assert_eq!(configured.snapshot.phase, UlcpSessionPhase::Configuring);
        assert_eq!(
            configured.outbound_frames.len(),
            usize::from(frame::TID_MAX)
        );
        let mut pending = VecDeque::from(configured.outbound_frames);
        let mut configured_properties = Vec::new();
        let save_tid = loop {
            let request = pending.pop_front().unwrap();
            let parsed = Frame::parse(&request).unwrap();
            if parsed.command() == Some(Cmd::Save) {
                break parsed.header.tid();
            }
            assert_eq!(parsed.command(), Some(Cmd::PropSet));
            let payload = PropPayload::parse(parsed.payload).unwrap();
            configured_properties.push(payload.key);
            // This radio tops out below the 20 dBm asked for and answers
            // with the power it will actually use. A `CMD_PROP_IS` is the
            // device's word on the property, so the session takes it.
            let answer: &[u8] = match payload.key {
                prop::PHY_TX_POWER => &[17],
                _ => payload.value,
            };
            let update = session
                .consume(property_response(parsed.header.tid(), payload.key, answer))
                .unwrap_or_else(|error| {
                    panic!(
                        "configuration response for property {} failed: {error:?}",
                        payload.key
                    )
                });
            pending.extend(update.outbound_frames);
        };
        assert_eq!(configured_properties.last(), Some(&prop::PHY_ENABLED));
        let attached = session
            .consume(property_response(save_tid, prop::LAST_STATUS, &[0]))
            .unwrap();
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.device_name.as_deref(),
            Some("Trail radio")
        );
        let provisioning = attached.snapshot.provisioning.unwrap();
        assert_eq!(provisioning.frequency_khz, 868_100);
        // 20 dBm was written; the device said 17, so 17 is what the phone
        // shows.
        assert_eq!(provisioning.transmit_power_dbm, 17);
        assert_eq!(provisioning.bandwidth_hz, Some(250_000));
        assert_eq!(provisioning.spreading_factor, Some(10));
        assert_eq!(provisioning.coding_rate_denom, Some(6));
        assert_eq!(provisioning.duty_cycle_now, Some(65));
        assert_eq!(provisioning.duty_cycle_limit, Some(6_553));

        let pushed = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::PHY_DUTY_NOW,
                &131u16.to_le_bytes(),
            ))
            .unwrap();
        assert_eq!(
            pushed.snapshot.provisioning.unwrap().duty_cycle_now,
            Some(131)
        );

        let refresh = session.refresh().unwrap();
        assert_eq!(refresh.snapshot.phase, UlcpSessionPhase::Attached);
        assert!(refresh.waiting_for_responses);
        let refreshed = answer_requests(
            &session,
            refresh.outbound_frames,
            |property| match property {
                prop::DEV_NAME => (property, b"Fresh name".to_vec()),
                prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                prop::PHY_ENABLED => (property, vec![1]),
                prop::PHY_FREQ => (property, 910_525u32.to_le_bytes().to_vec()),
                prop::PHY_TX_POWER => (property, vec![18]),
                prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                prop::PHY_LORA_BW => (property, 62_500u32.to_le_bytes().to_vec()),
                prop::PHY_LORA_SF => (property, vec![7]),
                prop::PHY_LORA_CR => (property, vec![5]),
                prop::PHY_DUTY_NOW => (property, 262u16.to_le_bytes().to_vec()),
                prop::PHY_DUTY_LIMIT => (property, 655u16.to_le_bytes().to_vec()),
                prop::SAVED => (property, vec![1]),
                _ => unreachable!(),
            },
        );
        assert_eq!(refreshed.snapshot.phase, UlcpSessionPhase::Attached);
        assert!(!refreshed.waiting_for_responses);
        assert_eq!(
            refreshed.snapshot.device_name.as_deref(),
            Some("Fresh name")
        );
        let refreshed = refreshed.snapshot.provisioning.unwrap();
        assert_eq!(refreshed.frequency_khz, 910_525);
        assert_eq!(refreshed.duty_cycle_now, Some(262));
        assert_eq!(refreshed.duty_cycle_limit, Some(655));
    }

    fn inserted_response(tid: u8, property: u32, item: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; MAX_FRAME];
        let length = frame::prop_inserted(&mut bytes, tid, property, item).unwrap();
        bytes.truncate(length);
        bytes
    }

    fn removed_response(tid: u8, property: u32, item: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0; MAX_FRAME];
        let length = frame::prop_removed(&mut bytes, tid, property, item).unwrap();
        bytes.truncate(length);
        bytes
    }

    fn dev_peer_keys(update: &UlcpSessionUpdateRecord) -> Vec<Vec<u8>> {
        update
            .snapshot
            .provisioning
            .as_ref()
            .unwrap()
            .dev_peer_keys
            .clone()
            .unwrap()
    }

    #[test]
    fn device_peer_insert_and_remove_patch_the_table_and_chain_a_save() {
        let session = MobileUlcpSession::new();
        let attached = attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(dev_peer_keys(&attached), Vec::<Vec<u8>>::new());

        let insert = session.insert_device_peer(vec![0xC1; 32]).unwrap();
        assert_eq!(insert.outbound_frames.len(), 1);
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));

        let confirmed = session
            .consume(inserted_response(
                request.header.tid(),
                prop::DEV_PEERS,
                &[0xC1; 32],
            ))
            .unwrap();
        assert_eq!(dev_peer_keys(&confirmed), vec![vec![0xC1; 32]]);
        assert_eq!(confirmed.operation_error, None);
        // The mutation is live but unsaved; CMD_SAVE rides behind it.
        assert!(confirmed.waiting_for_responses);
        assert_eq!(confirmed.outbound_frames.len(), 1);
        let save = Frame::parse(&confirmed.outbound_frames[0]).unwrap();
        assert_eq!(save.command(), Some(Cmd::Save));

        let saved = session
            .consume(property_response(
                save.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::OK.0 as u8],
            ))
            .unwrap();
        assert_eq!(saved.operation_error, None);
        assert!(!saved.waiting_for_responses);
        assert_eq!(saved.snapshot.phase, UlcpSessionPhase::Attached);

        let remove = session.remove_device_peer(vec![0xC1; 32]).unwrap();
        let request = Frame::parse(&remove.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropRemove));
        let confirmed = session
            .consume(removed_response(
                request.header.tid(),
                prop::DEV_PEERS,
                &[0xC1; 32],
            ))
            .unwrap();
        assert_eq!(dev_peer_keys(&confirmed), Vec::<Vec<u8>>::new());
        let save = Frame::parse(&confirmed.outbound_frames[0]).unwrap();
        assert_eq!(save.command(), Some(Cmd::Save));
        let saved = session
            .consume(property_response(
                save.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::OK.0 as u8],
            ))
            .unwrap();
        assert!(!saved.waiting_for_responses);
    }

    #[test]
    fn device_peer_failures_report_status_without_ending_the_session() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        // NOMEM: the list is full. Nothing changed on the device, so the
        // cache stays put and no save is chained.
        let insert = session.insert_device_peer(vec![0xC2; 32]).unwrap();
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();
        let full = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::NOMEM.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            full.operation_error,
            Some(UlcpOperationErrorRecord {
                kind: UlcpOperationFailureKind::Capacity,
                operation: "insert device peer".into(),
                status_code: umsh_ulcp::Status::NOMEM.0,
                status_name: "Status::NOMEM".into(),
            })
        );
        assert_eq!(dev_peer_keys(&full), Vec::<Vec<u8>>::new());
        assert!(!full.waiting_for_responses);
        assert_eq!(full.snapshot.phase, UlcpSessionPhase::Attached);

        // ALREADY: the key is on the device; the cache reflects that even
        // though the operation reports a non-OK status.
        let insert = session.insert_device_peer(vec![0xC3; 32]).unwrap();
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();
        let already = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::ALREADY.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            already.operation_error.as_ref().unwrap().status_name,
            "Status::ALREADY"
        );
        assert_eq!(dev_peer_keys(&already), vec![vec![0xC3; 32]]);

        // ITEM_NOT_FOUND on remove: the key is not on the device, which is
        // what the caller asked for.
        let remove = session.remove_device_peer(vec![0xC3; 32]).unwrap();
        let request = Frame::parse(&remove.outbound_frames[0]).unwrap();
        let missing = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::ITEM_NOT_FOUND.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            missing.operation_error.as_ref().unwrap().status_name,
            "Status::ITEM_NOT_FOUND"
        );
        assert_eq!(dev_peer_keys(&missing), Vec::<Vec<u8>>::new());

        // The session remains attached and usable.
        assert!(session.insert_device_peer(vec![0xC4; 32]).is_ok());
    }

    fn dev_admin_keys(update: &UlcpSessionUpdateRecord) -> Vec<Vec<u8>> {
        update
            .snapshot
            .provisioning
            .as_ref()
            .unwrap()
            .dev_admin_keys
            .clone()
            .unwrap()
    }

    #[test]
    fn listing_an_administrator_is_the_bench_half_of_node_management() {
        let session = MobileUlcpSession::new();
        let attached = attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        assert!(
            attached
                .snapshot
                .provisioning
                .as_ref()
                .unwrap()
                .supports_admin
        );
        assert_eq!(dev_admin_keys(&attached), Vec::<Vec<u8>>::new());

        // The phone's own node key, put on a radio it is holding so it can
        // manage that radio from somewhere else later.
        let phone = vec![0x11; 32];
        let insert = session.insert_device_admin(phone.clone()).unwrap();
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));

        let confirmed = session
            .consume(inserted_response(
                request.header.tid(),
                prop::DEV_ADMINS,
                &phone,
            ))
            .unwrap();
        assert_eq!(dev_admin_keys(&confirmed), vec![phone.clone()]);
        // Administrators are the one table that must survive a reboot to be
        // worth anything, so the save rides behind the mutation.
        let save = Frame::parse(&confirmed.outbound_frames[0]).unwrap();
        assert_eq!(save.command(), Some(Cmd::Save));
        session
            .consume(property_response(
                save.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::OK.0 as u8],
            ))
            .unwrap();

        // The peer table is a different list and is untouched by any of it.
        assert_eq!(dev_peer_keys(&confirmed), Vec::<Vec<u8>>::new());

        let remove = session.remove_device_admin(phone.clone()).unwrap();
        let request = Frame::parse(&remove.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropRemove));
        let confirmed = session
            .consume(removed_response(
                request.header.tid(),
                prop::DEV_ADMINS,
                &phone,
            ))
            .unwrap();
        assert_eq!(dev_admin_keys(&confirmed), Vec::<Vec<u8>>::new());
    }

    /// An administrator on the mesh has no session to hand a configuration
    /// to, only the record its read produced. It must still write exactly
    /// what a phone holding the device would write, in the same order.
    #[test]
    fn a_configuration_reduces_the_same_way_with_or_without_a_session() {
        let configuration = UlcpDeviceConfigRecord {
            radio: UlcpRadioSettingsRecord {
                device_name: Some("Ridge repeater".into()),
                phy_enabled: true,
                frequency_khz: 906_875,
                transmit_power_dbm: 20,
                bandwidth_hz: None,
                spreading_factor: None,
                coding_rate_denom: None,
                duty_cycle_limit: None,
            },
            ident_role: None,
            ident_mobile: Some(false),
            dev_discoverable: Some(true),
            repeater: Some(UlcpRepeaterSettingsRecord {
                mode: 1,
                regions: Vec::new(),
                default_region: None,
                min_rssi_dbm: None,
                min_snr_db: None,
            }),
            meshcore: None,
            tz_rule: None,
            time_24h: None,
            gnss: None,
            advert: None,
        };

        let session = MobileUlcpSession::new();
        let attached = attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        let reported = attached.snapshot.provisioning.clone().unwrap();

        let configured = session.configure_device(configuration.clone()).unwrap();
        let (written, order, _) = drive_configuration(&session, configured.outbound_frames);

        let writes = device_config_writes(configuration, &reported).unwrap();
        assert_eq!(
            writes.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
            order
        );
        for (key, value) in &writes {
            assert_eq!(written.get(key), Some(value));
        }
        // Not vacuous: the name leads, and the PHY is the last thing turned
        // on—a repeater must not start forwarding under half a policy.
        assert_eq!(writes.first().unwrap().0, prop::DEV_NAME);
        assert_eq!(writes.last().unwrap(), &(prop::PHY_ENABLED, vec![1]));
    }

    /// A device that would not report a property is a device that will
    /// refuse to be told it, whichever side is doing the telling.
    #[test]
    fn an_unreadable_property_is_left_out_of_an_administrator_s_write() {
        let mut reported = attach_commissionable(
            &MobileUlcpSession::new(),
            Some(vec![0xAA; 32]),
            vec![0xAA; 32],
        )
        .snapshot
        .provisioning
        .clone()
        .unwrap();
        reported.unreadable_properties = vec![prop::DEV_DISCOVERABLE];

        let configuration = UlcpDeviceConfigRecord {
            radio: UlcpRadioSettingsRecord {
                device_name: None,
                phy_enabled: true,
                frequency_khz: 906_875,
                transmit_power_dbm: 20,
                bandwidth_hz: None,
                spreading_factor: None,
                coding_rate_denom: None,
                duty_cycle_limit: None,
            },
            ident_role: None,
            ident_mobile: Some(false),
            dev_discoverable: Some(true),
            repeater: Some(UlcpRepeaterSettingsRecord {
                mode: 1,
                regions: Vec::new(),
                default_region: None,
                min_rssi_dbm: None,
                min_snr_db: None,
            }),
            meshcore: None,
            tz_rule: None,
            time_24h: None,
            gnss: None,
            advert: None,
        };
        // The record still states discoverability—the form does not know
        // which properties a device refuses—and the write does not.
        let writes = device_config_writes(configuration, &reported).unwrap();
        assert!(!writes.iter().any(|(key, _)| *key == prop::DEV_DISCOVERABLE));
    }

    #[test]
    fn an_administrator_failure_names_the_list_it_came_from() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let insert = session.insert_device_admin(vec![0x22; 32]).unwrap();
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();
        let full = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::NOMEM.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            full.operation_error,
            Some(UlcpOperationErrorRecord {
                kind: UlcpOperationFailureKind::Capacity,
                operation: "insert device administrator".into(),
                status_code: umsh_ulcp::Status::NOMEM.0,
                status_name: "Status::NOMEM".into(),
            })
        );
        assert_eq!(dev_admin_keys(&full), Vec::<Vec<u8>>::new());
        assert_eq!(full.snapshot.phase, UlcpSessionPhase::Attached);
    }

    #[test]
    fn a_radio_that_cannot_be_managed_refuses_the_administrator_table() {
        let session = MobileUlcpSession::new();
        // CAP_ADMIN withheld: the list does not exist on this device, so
        // writing it is not something to try and fail at.
        let capabilities = vec![
            cap::HOST_FILTER,
            cap::SAVE,
            cap::DEV_NAME,
            cap::DEV_IDENTITY,
        ];
        let sync = inspect_ulcp_sync(vec![
            response(prop::CAPS, &encoded_capabilities(&capabilities)),
            response(prop::INTERFACE_TYPE, &[INTERFACE_TYPE as u8]),
            response(prop::PHY_ENABLED, &[1]),
            response(prop::PHY_FREQ, &915_000u32.to_le_bytes()),
            response(prop::PHY_TX_POWER, &[14]),
            response(prop::HOST_RX_FILTERS, &[]),
            response(prop::SAVED, &[saved::CURRENT]),
            response(prop::DEV_PEERS, &[]),
            response(prop::DEV_GROUP_KEYS, &[]),
            response(prop::DEV_DISCOVERABLE, &[1]),
        ])
        .unwrap();
        assert!(!sync.supports_admin);
        assert_eq!(sync.dev_admin_keys, None);
        assert!(!sync.unreadable_properties.contains(&prop::DEV_ADMINS));
        assert!(
            !ulcp_inspection_properties(encoded_capabilities(&capabilities))
                .unwrap()
                .contains(&prop::DEV_ADMINS)
        );

        assert!(session.insert_device_admin(vec![0x33; 32]).is_err());
    }

    fn dev_short_group_ids(update: &UlcpSessionUpdateRecord) -> Vec<Vec<u8>> {
        update
            .snapshot
            .provisioning
            .as_ref()
            .unwrap()
            .dev_short_group_ids
            .clone()
            .unwrap()
    }

    #[test]
    fn device_group_insert_and_remove_track_short_group_ids_not_keys() {
        let session = MobileUlcpSession::new();
        let attached = attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        assert_eq!(dev_short_group_ids(&attached), Vec::<Vec<u8>>::new());

        // The wire carries the key; the device answers with the short group
        // ID, because a group key is never read back.
        let key = vec![0xB7; 32];
        let id = crate::short_group_id(key.clone()).unwrap();
        assert_eq!(id.len(), items::SHORT_GROUP_ID_LEN);

        let insert = session.insert_device_group_key(key.clone()).unwrap();
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));

        let confirmed = session
            .consume(inserted_response(
                request.header.tid(),
                prop::DEV_GROUP_KEYS,
                &id,
            ))
            .unwrap();
        assert_eq!(dev_short_group_ids(&confirmed), vec![id.clone()]);
        assert_eq!(confirmed.operation_error, None);
        let save = Frame::parse(&confirmed.outbound_frames[0]).unwrap();
        assert_eq!(save.command(), Some(Cmd::Save));
        let saved = session
            .consume(property_response(
                save.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::OK.0 as u8],
            ))
            .unwrap();
        assert!(!saved.waiting_for_responses);

        // Removal selects by key and is likewise confirmed by short group ID.
        let remove = session.remove_device_group_key(key).unwrap();
        let request = Frame::parse(&remove.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropRemove));
        let confirmed = session
            .consume(removed_response(
                request.header.tid(),
                prop::DEV_GROUP_KEYS,
                &id,
            ))
            .unwrap();
        assert_eq!(dev_short_group_ids(&confirmed), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn device_group_failures_report_status_without_ending_the_session() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let key = vec![0xC7; 32];
        let id = crate::short_group_id(key.clone()).unwrap();

        let insert = session.insert_device_group_key(key.clone()).unwrap();
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();
        let full = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::NOMEM.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            full.operation_error,
            Some(UlcpOperationErrorRecord {
                kind: UlcpOperationFailureKind::Capacity,
                operation: "insert device group key".into(),
                status_code: umsh_ulcp::Status::NOMEM.0,
                status_name: "Status::NOMEM".into(),
            })
        );
        assert_eq!(dev_short_group_ids(&full), Vec::<Vec<u8>>::new());
        assert_eq!(full.snapshot.phase, UlcpSessionPhase::Attached);

        // ALREADY means the device holds it, so the cache says so too.
        let insert = session.insert_device_group_key(key.clone()).unwrap();
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();
        let already = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::ALREADY.0 as u8],
            ))
            .unwrap();
        assert_eq!(dev_short_group_ids(&already), vec![id]);

        let remove = session.remove_device_group_key(key).unwrap();
        let request = Frame::parse(&remove.outbound_frames[0]).unwrap();
        let missing = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::ITEM_NOT_FOUND.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            missing.operation_error.as_ref().unwrap().status_name,
            "Status::ITEM_NOT_FOUND"
        );
        assert_eq!(dev_short_group_ids(&missing), Vec::<Vec<u8>>::new());

        assert!(session.insert_device_group_key(vec![0xC8; 32]).is_ok());
    }

    #[test]
    fn a_device_group_echo_in_an_unknown_form_fails_the_operation_and_reads_back() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let key = vec![0xB7; 32];
        let id = crate::short_group_id(key.clone()).unwrap();
        let insert = session.insert_device_group_key(key.clone()).unwrap();
        let request = Frame::parse(&insert.outbound_frames[0]).unwrap();

        // Firmware that reports groups in a form this session does not
        // predict—the group hint alone, say—confirms an item that
        // is not the one this session derived.
        let echoed = crate::derive_group_hint(key).unwrap();
        assert_ne!(echoed, id);
        let confirmed = session
            .consume(inserted_response(
                request.header.tid(),
                prop::DEV_GROUP_KEYS,
                &echoed,
            ))
            .unwrap();
        // The device carried the change out, so it is still persisted...
        assert_eq!(confirmed.snapshot.phase, UlcpSessionPhase::Attached);
        let save = Frame::parse(&confirmed.outbound_frames[0]).unwrap();
        assert_eq!(save.command(), Some(Cmd::Save));
        // ...but the cache is not patched from a prediction, and the
        // failure waits for the operation to settle.
        assert_eq!(dev_short_group_ids(&confirmed), Vec::<Vec<u8>>::new());
        assert_eq!(confirmed.mismatched_response, None);
        assert_eq!(confirmed.operation_error, None);

        // Once the save has answered, the table is read back.
        let saved = session
            .consume(property_response(
                save.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::OK.0 as u8],
            ))
            .unwrap();
        assert!(saved.waiting_for_responses);
        assert_eq!(saved.mismatched_response, None);
        assert_eq!(saved.outbound_frames.len(), 1);
        let (tid, property) = property_request(&saved.outbound_frames[0]);
        assert_eq!(property, prop::DEV_GROUP_KEYS);

        // What the device reports is what the snapshot shows, and the
        // operation completes attached, carrying the answer it could not use.
        let settled = session
            .consume(property_response(tid, prop::DEV_GROUP_KEYS, &id))
            .unwrap();
        assert!(!settled.waiting_for_responses);
        assert!(settled.outbound_frames.is_empty());
        assert_eq!(settled.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(dev_short_group_ids(&settled), vec![id]);
        assert_eq!(settled.operation_error, None);
        assert_eq!(
            settled.mismatched_response,
            Some(UlcpMismatchedResponseRecord {
                operation: "insert device group key".into(),
                property_id: prop::DEV_GROUP_KEYS,
                command: Cmd::PropInserted as u8,
            })
        );
        // Reported once.
        assert_eq!(session.refresh().unwrap().mismatched_response, None);
        assert!(session.insert_device_group_key(vec![0xC8; 32]).is_err());
    }

    fn host_group_count(update: &UlcpSessionUpdateRecord) -> Option<u32> {
        update
            .snapshot
            .provisioning
            .as_ref()
            .unwrap()
            .host_group_count
    }

    #[test]
    fn host_group_reconcile_inserts_what_the_radio_is_missing() {
        let session = MobileUlcpSession::new();
        let attached = attach_host_keys_capable(&session);
        assert_eq!(host_group_count(&attached), Some(0));

        let first = vec![0xD1; 32];
        let second = vec![0xD2; 32];
        let update = session
            .reconcile_host_group_keys(vec![first.clone(), second.clone()])
            .unwrap();

        // One insert at a time; the next rides on the previous confirmation.
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));
        let confirmed = session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_GROUP_KEYS,
                &crate::short_group_id(first).unwrap(),
            ))
            .unwrap();
        assert_eq!(confirmed.outbound_frames.len(), 1);
        let request = Frame::parse(&confirmed.outbound_frames[0]).unwrap();
        let done = session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_GROUP_KEYS,
                &crate::short_group_id(second).unwrap(),
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        assert!(!done.waiting_for_responses);
        assert_eq!(done.operation_error, None);
        assert_eq!(host_group_count(&done), Some(2));
    }

    #[test]
    fn host_group_reconcile_is_a_no_op_when_the_radio_already_matches() {
        let session = MobileUlcpSession::new();
        attach_host_keys_capable(&session);
        let key = vec![0xD3; 32];

        let update = session
            .reconcile_host_group_keys(vec![key.clone()])
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_GROUP_KEYS,
                &crate::short_group_id(key.clone()).unwrap(),
            ))
            .unwrap();

        // Reconciling the same set again asks the radio for nothing, which is
        // what makes reconnecting cheap.
        let again = session.reconcile_host_group_keys(vec![key]).unwrap();
        assert!(again.outbound_frames.is_empty());
        assert!(!again.waiting_for_responses);
    }

    #[test]
    fn host_group_reconcile_replaces_the_table_to_shed_an_unknown_group() {
        let session = MobileUlcpSession::new();
        attach_host_keys_capable(&session);
        let stranger = vec![0xD4; 32];

        // Something else provisioned a group this phone has no key for.
        let update = session
            .reconcile_host_group_keys(vec![stranger.clone()])
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_GROUP_KEYS,
                &crate::short_group_id(stranger).unwrap(),
            ))
            .unwrap();

        // Removal selects by key, so an unnameable entry forces a whole-table
        // write rather than a remove.
        let mine = vec![0xD5; 32];
        let replace = session
            .reconcile_host_group_keys(vec![mine.clone()])
            .unwrap();
        let request = Frame::parse(&replace.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropSet));

        let done = session
            .consume(property_response(
                request.header.tid(),
                prop::HOST_GROUP_KEYS,
                &crate::short_group_id(mine).unwrap(),
            ))
            .unwrap();
        assert_eq!(host_group_count(&done), Some(1));
        assert!(!done.waiting_for_responses);
    }

    fn attach_offline_queue_capable(session: &MobileUlcpSession) -> UlcpSessionUpdateRecord {
        let mut capabilities = commissionable_capabilities();
        capabilities.push(cap::HOST_KEYS);
        capabilities.push(cap::HOST_RX_QUEUE);
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        drive_reads(
            session,
            begin.outbound_frames,
            move |property| match property {
                prop::CAPS => (property, encoded_capabilities(&capabilities)),
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                prop::HOST_GROUP_KEYS
                | prop::HOST_PEER_KEYS
                | prop::HOST_MUTED_GROUPS
                | prop::HOST_MUTED_PEERS => (property, Vec::new()),
                prop::HOST_RX_QUEUE_COUNT => (property, 2u16.to_le_bytes().to_vec()),
                prop::HOST_RX_QUEUE_DROPPED => (property, 0u32.to_le_bytes().to_vec()),
                _ => commissionable_value(property),
            },
        )
    }

    fn buffered_str_recv(data: &[u8], age_s: u32) -> Vec<u8> {
        let metadata = BufferedRxMeta {
            rx: umsh_ulcp::RxMeta {
                rssi_dbm: Some(-90),
                lqi: None,
                snr_cb: Some(50),
            },
            flags: RX_FLAG_BUFFERED | RX_FLAG_ACKED,
            age_s,
            rx_end_ms: None,
        };
        let mut metadata_bytes = [0; BufferedRxMeta::WIRE_LEN];
        metadata.encode(&mut metadata_bytes).unwrap();
        let mut bytes = vec![0; MAX_FRAME];
        let len = frame::str_recv(
            &mut bytes,
            umsh_ulcp::ids::stream::PHY_RAW,
            data,
            &metadata_bytes,
        )
        .unwrap();
        bytes.truncate(len);
        bytes
    }

    #[test]
    fn queue_drain_interleaves_buffered_frames_and_completes() {
        let session = MobileUlcpSession::new();
        let attached = attach_offline_queue_capable(&session);
        let queued = |update: &UlcpSessionUpdateRecord| {
            update.snapshot.provisioning.as_ref().unwrap().queued_frames
        };
        assert_eq!(queued(&attached), Some(2));

        let update = session.drain_queue().unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::QueueDrain));
        assert!(update.waiting_for_responses);

        // The replayed frames arrive as ordinary received traffic before
        // the completion, wearing their buffered metadata.
        let received = session.consume(buffered_str_recv(&[9, 9], 17)).unwrap();
        assert_eq!(received.received_frames.len(), 1);
        assert!(received.received_frames[0].was_buffered);
        assert!(received.received_frames[0].was_acknowledged);
        assert_eq!(received.received_frames[0].age_seconds, 17);
        assert!(received.waiting_for_responses);

        let done = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::OK.0 as u8],
            ))
            .unwrap();
        assert_eq!(done.operation_error, None);
        assert!(!done.waiting_for_responses);
        assert_eq!(queued(&done), Some(0));
    }

    #[test]
    fn queue_drain_refusal_surfaces_as_operation_error() {
        let session = MobileUlcpSession::new();
        attach_offline_queue_capable(&session);

        let update = session.drain_queue().unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        let refused = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::INVALID_STATE.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            refused.operation_error,
            Some(UlcpOperationErrorRecord {
                kind: UlcpOperationFailureKind::Rejected,
                operation: "drain offline queue".into(),
                status_code: umsh_ulcp::Status::INVALID_STATE.0,
                status_name: "Status::INVALID_STATE".into(),
            })
        );
        assert_eq!(refused.snapshot.phase, UlcpSessionPhase::Attached);
        assert!(!refused.waiting_for_responses);
    }

    fn attach_delegated_ack_capable(session: &MobileUlcpSession) -> UlcpSessionUpdateRecord {
        let mut capabilities = commissionable_capabilities();
        capabilities.push(cap::HOST_KEYS);
        capabilities.push(cap::HOST_RX_QUEUE);
        capabilities.push(cap::HOST_AUTO_ACK);
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        drive_reads(
            session,
            begin.outbound_frames,
            move |property| match property {
                prop::CAPS => (property, encoded_capabilities(&capabilities)),
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                prop::HOST_GROUP_KEYS
                | prop::HOST_PEER_KEYS
                | prop::HOST_MUTED_GROUPS
                | prop::HOST_MUTED_PEERS => (property, Vec::new()),
                prop::HOST_RX_QUEUE_COUNT => (property, 0u16.to_le_bytes().to_vec()),
                prop::HOST_RX_QUEUE_DROPPED => (property, 0u32.to_le_bytes().to_vec()),
                prop::HOST_AUTO_ACK => (property, vec![0]),
                _ => commissionable_value(property),
            },
        )
    }

    fn peer_entry(byte: u8) -> HostPeerKeyEntryRecord {
        HostPeerKeyEntryRecord {
            public_key: vec![byte; 32],
            k_enc: vec![0x11; 32],
            k_mic: vec![0x22; 32],
        }
    }

    #[test]
    fn host_peer_reconcile_inserts_and_sheds_by_public_key() {
        let session = MobileUlcpSession::new();
        attach_delegated_ack_capable(&session);

        // Two entries go on one at a time.
        let update = session
            .reconcile_host_peer_keys(vec![peer_entry(0xE1), peer_entry(0xE2)])
            .unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));
        let next = session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_PEER_KEYS,
                &[0xE1; 32],
            ))
            .unwrap();
        let request = Frame::parse(&next.outbound_frames[0]).unwrap();
        let done = session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_PEER_KEYS,
                &[0xE2; 32],
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        assert!(!done.waiting_for_responses);
        assert_eq!(done.operation_error, None);
        assert_eq!(
            done.snapshot.provisioning.as_ref().unwrap().host_peer_count,
            Some(2)
        );

        // Dropping one conversation sheds exactly its key, selected by the
        // digest—no whole-table write needed.
        let update = session
            .reconcile_host_peer_keys(vec![peer_entry(0xE2)])
            .unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropRemove));
        let done = session
            .consume(removed_response(
                request.header.tid(),
                prop::HOST_PEER_KEYS,
                &[0xE1; 32],
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        assert!(!done.waiting_for_responses);
        assert_eq!(
            done.snapshot.provisioning.as_ref().unwrap().host_peer_count,
            Some(1)
        );

        // Reconciling the same set again asks the radio for nothing.
        let again = session
            .reconcile_host_peer_keys(vec![peer_entry(0xE2)])
            .unwrap();
        assert!(again.outbound_frames.is_empty());
        assert!(!again.waiting_for_responses);
    }

    #[test]
    fn a_full_host_peer_table_reports_status_and_stays_attached() {
        let session = MobileUlcpSession::new();
        attach_delegated_ack_capable(&session);

        let update = session
            .reconcile_host_peer_keys(vec![peer_entry(0xE3), peer_entry(0xE4)])
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        let full = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::NOMEM.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            full.operation_error,
            Some(UlcpOperationErrorRecord {
                kind: UlcpOperationFailureKind::Capacity,
                operation: "provision host peer key".into(),
                status_code: umsh_ulcp::Status::NOMEM.0,
                status_name: "Status::NOMEM".into(),
            })
        );
        // The pass stops; the second entry is not attempted, and what the
        // radio does hold is read back.
        assert_eq!(full.snapshot.phase, UlcpSessionPhase::Attached);
        let done = drive_reads(&session, full.outbound_frames, |property| {
            assert_eq!(property, prop::HOST_PEER_KEYS);
            (property, Vec::new())
        });
        assert!(!done.waiting_for_responses);
    }

    #[test]
    fn mute_reconcile_walks_both_tables_and_then_settles() {
        let session = MobileUlcpSession::new();
        attach_delegated_ack_capable(&session);

        let group = vec![0x11u8; 16];
        let peer = vec![0xE1u8; 32];
        let update = session
            .reconcile_host_mutes(vec![group.clone()], vec![peer.clone()])
            .unwrap();
        // One frame at a time, groups before peers.
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));
        let next = session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_MUTED_GROUPS,
                &group,
            ))
            .unwrap();
        assert_eq!(next.outbound_frames.len(), 1);
        let request = Frame::parse(&next.outbound_frames[0]).unwrap();
        let done = session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_MUTED_PEERS,
                &peer,
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        assert!(!done.waiting_for_responses);
        assert_eq!(done.operation_error, None);

        // Asking for the same thing again asks the radio for nothing.
        let again = session
            .reconcile_host_mutes(vec![group], vec![peer.clone()])
            .unwrap();
        assert!(again.outbound_frames.is_empty());
        assert!(!again.waiting_for_responses);

        // Un-muting the group sheds exactly its entry, and the peer
        // entry is left alone.
        let update = session
            .reconcile_host_mutes(Vec::new(), vec![peer])
            .unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropRemove));
        let done = session
            .consume(removed_response(
                request.header.tid(),
                prop::HOST_MUTED_GROUPS,
                &[0x11; 16],
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        assert!(!done.waiting_for_responses);
    }

    #[test]
    fn an_already_muted_source_is_not_an_error() {
        let session = MobileUlcpSession::new();
        attach_delegated_ack_capable(&session);

        let update = session
            .reconcile_host_mutes(vec![vec![0x11; 16]], Vec::new())
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        // STATUS_ALREADY asserts the state that was asked for.
        let done = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::ALREADY.0 as u8],
            ))
            .unwrap();
        assert_eq!(done.operation_error, None);
        assert!(!done.waiting_for_responses);
        assert_eq!(done.snapshot.phase, UlcpSessionPhase::Attached);
    }

    #[test]
    fn a_mute_item_of_the_wrong_width_is_refused_locally() {
        let session = MobileUlcpSession::new();
        attach_delegated_ack_capable(&session);

        // The wire carries a two-octet group hint; the mute table takes the
        // sixteen-octet short group ID, and nothing in between.
        assert!(matches!(
            session.reconcile_host_mutes(vec![vec![0x11; 2]], Vec::new()),
            Err(MobileError::InvalidUlcpFrame)
        ));
    }

    /// Attach to a filtering radio whose table already holds a packet-type
    /// filter and a destination hint left behind by an earlier session.
    fn attach_with_filters(session: &MobileUlcpSession) -> UlcpSessionUpdateRecord {
        let mut table = Vec::new();
        for item in [
            [0x02u8, 0x05].as_slice(),
            [0x00, 0xD1, 0xD2, 0xD3].as_slice(),
        ] {
            let mut prefixed = [0u8; 8];
            let length = items::encode_prefixed_item(item, &mut prefixed).unwrap();
            table.extend_from_slice(&prefixed[..length]);
        }
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        drive_reads(
            session,
            begin.outbound_frames,
            move |property| match property {
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                prop::HOST_RX_FILTERS => (property, table.clone()),
                _ => commissionable_value(property),
            },
        )
    }

    #[test]
    fn destination_hint_reconcile_replaces_hints_and_keeps_other_filters() {
        let session = MobileUlcpSession::new();
        let attached = attach_with_filters(&session);
        assert_eq!(
            attached
                .snapshot
                .provisioning
                .as_ref()
                .unwrap()
                .filter_count,
            Some(2)
        );

        // The stale hint goes first, then the new one goes on.
        let update = session
            .reconcile_host_destination_hints(vec![vec![0xE1, 0xE2, 0xE3]])
            .unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropRemove));
        assert_eq!(
            request.payload,
            &[prop::HOST_RX_FILTERS as u8, 0x00, 0xD1, 0xD2, 0xD3]
        );
        let next = session
            .consume(removed_response(
                request.header.tid(),
                prop::HOST_RX_FILTERS,
                &[0x00, 0xD1, 0xD2, 0xD3],
            ))
            .unwrap();
        assert_eq!(next.outbound_frames.len(), 1);
        let request = Frame::parse(&next.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));
        let done = session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_RX_FILTERS,
                &[0x00, 0xE1, 0xE2, 0xE3],
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        assert!(!done.waiting_for_responses);
        assert_eq!(done.operation_error, None);
        // The packet-type filter was never this call's to touch.
        assert_eq!(
            done.snapshot.provisioning.as_ref().unwrap().filter_count,
            Some(2)
        );

        // Asking for the same thing again asks the radio for nothing.
        let again = session
            .reconcile_host_destination_hints(vec![vec![0xE1, 0xE2, 0xE3]])
            .unwrap();
        assert!(again.outbound_frames.is_empty());
        assert!(!again.waiting_for_responses);

        // A session ending sheds exactly its hint.
        let update = session
            .reconcile_host_destination_hints(Vec::new())
            .unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropRemove));
        let done = session
            .consume(removed_response(
                request.header.tid(),
                prop::HOST_RX_FILTERS,
                &[0x00, 0xE1, 0xE2, 0xE3],
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        assert_eq!(
            done.snapshot.provisioning.as_ref().unwrap().filter_count,
            Some(1)
        );
    }

    #[test]
    fn a_radio_without_host_keys_gets_group_filters_instead() {
        let session = MobileUlcpSession::new();
        attach_with_filters(&session);
        let key = vec![0x42; 32];
        let mut entry = vec![items::FILTER_GROUP_HINT];
        entry.extend_from_slice(&wire_group_hint(&key));

        let update = session
            .reconcile_host_group_keys(vec![key.clone()])
            .unwrap();
        let [request] = update.outbound_frames.as_slice() else {
            panic!("one filter insert");
        };
        let request = Frame::parse(request).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));
        let mut expected = vec![prop::HOST_RX_FILTERS as u8];
        expected.extend_from_slice(&entry);
        assert_eq!(request.payload, expected.as_slice());
        let done = session
            .consume(inserted_response(
                request.header.tid(),
                prop::HOST_RX_FILTERS,
                &entry,
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        assert_eq!(done.operation_error, None);
        // The packet-type and destination-hint filters stay.
        assert_eq!(
            done.snapshot.provisioning.as_ref().unwrap().filter_count,
            Some(3)
        );

        let again = session.reconcile_host_group_keys(vec![key]).unwrap();
        assert!(again.outbound_frames.is_empty());

        // Leaving the group sheds exactly its filter.
        let update = session.reconcile_host_group_keys(Vec::new()).unwrap();
        let [request] = update.outbound_frames.as_slice() else {
            panic!("one filter removal");
        };
        let request = Frame::parse(request).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropRemove));
        assert_eq!(request.payload, expected.as_slice());
    }

    #[test]
    fn a_full_filter_table_reports_status_and_stays_attached() {
        let session = MobileUlcpSession::new();
        attach_with_filters(&session);

        let update = session
            .reconcile_host_destination_hints(vec![
                vec![0xD1, 0xD2, 0xD3],
                vec![0xE1, 0xE2, 0xE3],
                vec![0xF1, 0xF2, 0xF3],
            ])
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropInsert));
        let full = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::NOMEM.0 as u8],
            ))
            .unwrap();
        assert_eq!(
            full.operation_error.as_ref().map(|error| error.kind),
            Some(UlcpOperationFailureKind::Capacity)
        );
        assert_eq!(full.snapshot.phase, UlcpSessionPhase::Attached);
    }

    #[test]
    fn a_destination_hint_of_the_wrong_width_is_refused_locally() {
        let session = MobileUlcpSession::new();
        attach_with_filters(&session);
        assert!(matches!(
            session.reconcile_host_destination_hints(vec![vec![0xE1; 32]]),
            Err(MobileError::InvalidUlcpFrame)
        ));
    }

    #[test]
    fn host_auto_ack_sets_once_and_then_matches() {
        let session = MobileUlcpSession::new();
        attach_delegated_ack_capable(&session);

        let update = session.set_host_auto_ack(true).unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropSet));
        let done = session
            .consume(property_response(
                request.header.tid(),
                prop::HOST_AUTO_ACK,
                &[1],
            ))
            .unwrap();
        assert!(!done.waiting_for_responses);
        assert_eq!(done.operation_error, None);
        assert_eq!(
            done.snapshot.provisioning.as_ref().unwrap().auto_ack,
            Some(true)
        );

        // The cached echo makes the next call free.
        let again = session.set_host_auto_ack(true).unwrap();
        assert!(again.outbound_frames.is_empty());
        assert!(!again.waiting_for_responses);
    }

    #[test]
    fn host_peer_reconcile_requires_the_capability() {
        let session = MobileUlcpSession::new();
        attach_offline_queue_capable(&session);
        assert_eq!(
            session.set_host_auto_ack(true),
            Err(MobileError::UnsupportedCapability)
        );
    }

    #[test]
    fn queue_drain_requires_the_capability() {
        let session = MobileUlcpSession::new();
        attach_host_keys_capable(&session);
        assert_eq!(
            session.drain_queue(),
            Err(MobileError::UnsupportedCapability)
        );
    }

    #[test]
    fn a_full_host_group_table_reports_status_and_stays_attached() {
        let session = MobileUlcpSession::new();
        attach_host_keys_capable(&session);

        let update = session
            .reconcile_host_group_keys(vec![vec![0xD6; 32], vec![0xD7; 32]])
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        let full = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::NOMEM.0 as u8],
            ))
            .unwrap();

        assert_eq!(
            full.operation_error.as_ref().unwrap().status_name,
            "Status::NOMEM"
        );
        // The pass stops rather than hammering a table it cannot fit, reads
        // back what the radio does hold, and the session stays usable.
        assert_eq!(full.snapshot.phase, UlcpSessionPhase::Attached);
        let held = vec![0x5A; items::SHORT_GROUP_ID_LEN];
        let done = drive_reads(&session, full.outbound_frames, |property| {
            assert_eq!(property, prop::HOST_GROUP_KEYS);
            (property, held.clone())
        });
        assert!(!done.waiting_for_responses);
        assert_eq!(host_group_count(&done), Some(1));
    }

    #[test]
    fn an_already_stored_host_group_key_is_success() {
        let session = MobileUlcpSession::new();
        attach_host_keys_capable(&session);

        let update = session
            .reconcile_host_group_keys(vec![vec![0xD8; 32]])
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        let already = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::ALREADY.0 as u8],
            ))
            .unwrap();
        assert_eq!(already.operation_error, None);
        assert!(!already.waiting_for_responses);
    }

    #[test]
    fn device_group_keys_must_be_full_length() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        assert_eq!(
            session.insert_device_group_key(vec![0x01; 31]),
            Err(MobileError::InvalidGroupKeyLength)
        );
        assert_eq!(
            session.remove_device_group_key(Vec::new()),
            Err(MobileError::InvalidGroupKeyLength)
        );
    }

    #[test]
    fn device_peer_operations_require_the_device_identity_capability() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(None).unwrap();
        let inspection =
            answer_requests(&session, begin.outbound_frames, |property| match property {
                prop::LAST_STATUS => (property, vec![0]),
                prop::PROTOCOL_VERSION => (property, vec![6, 0]),
                prop::CAPS => (property, vec![cap::WRITABLE_RAW_STREAM as u8]),
                prop::DEV_KEY | prop::DEV_NAME | prop::BATTERY => (property, Vec::new()),
                prop::HOST_KEY => (prop::LAST_STATUS, vec![2]),
                _ => unreachable!(),
            });
        let attached =
            answer_requests(
                &session,
                inspection.outbound_frames,
                |property| match property {
                    prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                    prop::PHY_ENABLED => (property, vec![1]),
                    prop::PHY_FREQ => (property, 915_000u32.to_le_bytes().to_vec()),
                    prop::PHY_TX_POWER => (property, vec![14]),
                    prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                    prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                    prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                    _ => unreachable!(),
                },
            );
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            session.insert_device_peer(vec![0xC1; 32]).unwrap_err(),
            MobileError::InvalidUlcpFrame
        );
        assert_eq!(
            session.remove_device_peer(vec![0xC1; 32]).unwrap_err(),
            MobileError::InvalidUlcpFrame
        );
        // And a malformed key is rejected before any frame is built.
        assert_eq!(
            session.insert_device_peer(vec![0xC1; 31]).unwrap_err(),
            MobileError::InvalidPublicKeyLength
        );
    }

    /// Attach a battery-reporting device and return the session sitting in
    /// the attached phase.
    fn attached_battery_session() -> std::sync::Arc<MobileUlcpSession> {
        let session = MobileUlcpSession::new();
        let begin = session.begin(None).unwrap();
        let inspection =
            answer_requests(&session, begin.outbound_frames, |property| match property {
                prop::LAST_STATUS => (property, vec![0]),
                prop::PROTOCOL_VERSION => (property, vec![6, 0]),
                prop::CAPS => (property, encoded_capabilities(&[cap::BATTERY])),
                // Voltage + level + charge state, discharging at 60 %.
                prop::BATTERY => (property, vec![0b111, 0x74, 0x0E, 60, 0]),
                prop::DEV_KEY | prop::DEV_NAME => (property, Vec::new()),
                prop::HOST_KEY => (prop::LAST_STATUS, vec![2]),
                _ => unreachable!(),
            });
        let attached =
            answer_requests(
                &session,
                inspection.outbound_frames,
                |property| match property {
                    prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                    prop::PHY_ENABLED => (property, vec![1]),
                    prop::PHY_FREQ => (property, 915_000u32.to_le_bytes().to_vec()),
                    prop::PHY_TX_POWER => (property, vec![14]),
                    prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                    prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                    prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                    _ => unreachable!(),
                },
            );
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        session
    }

    #[test]
    fn battery_is_reported_once_per_measurement_not_on_every_update() {
        let session = attached_battery_session();

        // An unsolicited snapshot is carried by the update that receives
        // it: 45 %, now charging.
        let pushed = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::BATTERY,
                &[0b111, 0x10, 0x10, 45, 1],
            ))
            .unwrap();
        let battery = pushed.snapshot.battery.expect("push carries the snapshot");
        assert_eq!(battery.percentage, Some(45));
        assert_eq!(battery.voltage_mv, Some(0x1010));
        assert_eq!(battery.charge_state, Some(UlcpChargeState::Charging));

        let pushed = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::BATTERY,
                &[0b101, 0xD0, 0x0F, 3],
            ))
            .unwrap();
        let battery = pushed
            .snapshot
            .battery
            .expect("new charge state is accepted");
        assert_eq!(battery.voltage_mv, Some(4048));
        assert_eq!(battery.percentage, None);
        assert_eq!(battery.charge_state, Some(UlcpChargeState::NotCharging));

        // A later update that carries no measurement must not repeat it.
        // Consumers timestamp what they receive, so a repeat would report
        // a stale reading as a fresh one.
        let unrelated = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::DEV_NAME,
                b"Ridge repeater",
            ))
            .unwrap();
        assert!(unrelated.snapshot.battery.is_none());
        assert_eq!(
            unrelated.snapshot.device_name.as_deref(),
            Some("Ridge repeater"),
            "unrelated state still propagates"
        );

        // The next measurement is reported again.
        let again = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::BATTERY,
                &[0b111, 0x20, 0x10, 50, 1],
            ))
            .unwrap();
        assert_eq!(
            again.snapshot.battery.expect("second push").percentage,
            Some(50)
        );
    }

    /// Attach an alert-capable device sitting in the attached phase.
    fn attached_alert_session() -> std::sync::Arc<MobileUlcpSession> {
        let session = MobileUlcpSession::new();
        let begin = session.begin(None).unwrap();
        let inspection =
            answer_requests(&session, begin.outbound_frames, |property| match property {
                prop::LAST_STATUS => (property, vec![0]),
                prop::PROTOCOL_VERSION => (property, vec![6, 0]),
                prop::CAPS => (property, encoded_capabilities(&[cap::ALERT])),
                prop::DEV_KEY | prop::DEV_NAME | prop::BATTERY => (property, Vec::new()),
                prop::HOST_KEY => (prop::LAST_STATUS, vec![2]),
                _ => unreachable!(),
            });
        let attached =
            answer_requests(
                &session,
                inspection.outbound_frames,
                |property| match property {
                    prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                    prop::PHY_ENABLED => (property, vec![1]),
                    prop::PHY_FREQ => (property, 915_000u32.to_le_bytes().to_vec()),
                    prop::PHY_TX_POWER => (property, vec![14]),
                    prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                    prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                    prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                    prop::ALERT => (property, vec![0]),
                    _ => unreachable!(),
                },
            );
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(attached.snapshot.alert, Some(UlcpAlertState::None));
        session
    }

    #[test]
    fn alert_state_follows_the_radio_not_the_request() {
        let session = attached_alert_session();

        let request = session.set_alert(UlcpAlertState::Locate).unwrap();
        let [frame] = &request.outbound_frames[..] else {
            panic!("one CMD_PROP_SET");
        };
        let parsed = Frame::parse(frame).unwrap();
        assert_eq!(parsed.command(), Some(Cmd::PropSet));
        let payload = PropPayload::parse(parsed.payload).unwrap();
        assert_eq!((payload.key, payload.value), (prop::ALERT, &[1u8][..]));

        let started = session
            .consume(property_response(parsed.header.tid(), prop::ALERT, &[1]))
            .unwrap();
        assert_eq!(started.snapshot.alert, Some(UlcpAlertState::Locate));

        // Unlike battery, the state persists across unrelated updates—
        // the UI mirrors it rather than reacting to it once.
        let unrelated = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::DEV_NAME,
                b"Ridge repeater",
            ))
            .unwrap();
        assert_eq!(unrelated.snapshot.alert, Some(UlcpAlertState::Locate));

        // Someone presses the button on the radio (or its deadline
        // expires): the unsolicited update is what the phone believes.
        let cancelled = session
            .consume(property_response(frame::TID_UNSOLICITED, prop::ALERT, &[0]))
            .unwrap();
        assert_eq!(cancelled.snapshot.alert, Some(UlcpAlertState::None));
        assert_eq!(cancelled.snapshot.phase, UlcpSessionPhase::Attached);
    }

    #[test]
    fn alert_needs_the_capability() {
        let session = attached_battery_session();
        assert_eq!(
            session.set_alert(UlcpAlertState::Locate).unwrap_err(),
            MobileError::UnsupportedCapability
        );
        // And a radio that never reported one leaves the field empty, so
        // the UI can hide the control rather than show a dead button.
        let update = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::BATTERY,
                &[0b111, 0x10, 0x10, 45, 1],
            ))
            .unwrap();
        assert_eq!(update.snapshot.alert, None);
    }

    #[test]
    fn malformed_alert_values_are_rejected() {
        assert_eq!(inspect_ulcp_alert(vec![0]).unwrap(), UlcpAlertState::None);
        assert_eq!(inspect_ulcp_alert(vec![1]).unwrap(), UlcpAlertState::Locate);
        // Unknown state, trailing bytes, and the empty value.
        assert!(inspect_ulcp_alert(vec![2]).is_err());
        assert!(inspect_ulcp_alert(vec![1, 0]).is_err());
        assert!(inspect_ulcp_alert(Vec::new()).is_err());
    }

    /// A commissionable device that also keeps a clock and has a receiver
    /// holding a three-dimensional fix.
    fn attach_positioning(session: &MobileUlcpSession) -> UlcpSessionUpdateRecord {
        let mut capabilities = commissionable_capabilities();
        capabilities.extend([cap::TIME, cap::GNSS]);
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        drive_reads(
            session,
            begin.outbound_frames,
            move |property| match property {
                prop::CAPS => (property, encoded_capabilities(&capabilities)),
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                prop::TIME => (property, 1_754_000_000u32.to_le_bytes().to_vec()),
                prop::TZ_RULE => (property, b"PST8PDT,M3.2.0,M11.1.0".to_vec()),
                prop::TIME_24H => (property, vec![0]),
                prop::GNSS_ENABLED | prop::GNSS_IDENT_UPDATE | prop::GNSS_TIME_TRUST => {
                    (property, vec![1])
                }
                prop::GNSS_LOCATION => (property, placed_location().as_bytes().to_vec()),
                prop::GNSS_ALTITUDE => (property, 71i32.to_le_bytes().to_vec()),
                prop::GNSS_FIX => (property, vec![2]),
                prop::GNSS_PRECISION => (property, 62u16.to_le_bytes().to_vec()),
                prop::GNSS_SATELLITES => (property, vec![9, 14]),
                prop::GNSS_IDENT_PRECISION => (property, vec![5]),
                _ => commissionable_value(property),
            },
        )
    }

    fn attach_advertising(session: &MobileUlcpSession) -> UlcpSessionUpdateRecord {
        let mut capabilities = commissionable_capabilities();
        capabilities.push(cap::ADVERT);
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        drive_reads(
            session,
            begin.outbound_frames,
            move |property| match property {
                prop::CAPS => (property, encoded_capabilities(&capabilities)),
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                prop::ADVERT_INTERVAL => (property, 14_400u32.to_le_bytes().to_vec()),
                prop::BEACON_INTERVAL => (property, 3_600u32.to_le_bytes().to_vec()),
                prop::STARTUP_BEACON => (property, vec![1]),
                _ => commissionable_value(property),
            },
        )
    }

    #[test]
    fn advertisement_policy_folds_into_the_sync_record() {
        let session = MobileUlcpSession::administrative();
        let update = attach_advertising(&session);
        let sync = update.snapshot.provisioning.expect("device described");

        assert!(sync.supports_advert);
        assert_eq!(
            sync.advert,
            Some(UlcpAdvertSettingsRecord {
                advert_interval_seconds: 14_400,
                beacon_interval_seconds: 3_600,
                startup_beacon: true,
            })
        );
    }

    /// A commissioning phone has no way to ask for one property on its
    /// own, so the position the device advertises has to arrive with the
    /// attach snapshot—it is where a region proposal starts from.
    #[test]
    fn the_advertised_position_folds_into_the_sync_record() {
        let cell = NodeLocation::from_lat_lon(37.5119, -122.2495, 4);
        let session = MobileUlcpSession::administrative();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        let bytes = cell.as_bytes().to_vec();
        let update = drive_reads(
            &session,
            begin.outbound_frames,
            move |property| match property {
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                prop::IDENT_LOCATION => (property, bytes.clone()),
                prop::IDENT_ALTITUDE => (property, vec![0x64]),
                _ => commissionable_value(property),
            },
        );
        let sync = update.snapshot.provisioning.expect("device described");
        let position = sync.ident_position.expect("position reported");

        assert_eq!(position.location, cell.as_bytes());
        assert!((position.latitude_deg.unwrap() - 37.5119).abs() < 0.01);
        assert!((position.longitude_deg.unwrap() + 122.2495).abs() < 0.01);
        assert!((610.0..613.0).contains(&position.cell_meters.unwrap()));
        assert_eq!(position.altitude_m, Some(100));
    }

    /// A device that states no position reports an empty cell, which is a
    /// value: it is placed nowhere, not unread.
    #[test]
    fn an_unplaced_device_reports_an_empty_cell() {
        let session = MobileUlcpSession::administrative();
        let update = attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        let sync = update.snapshot.provisioning.expect("device described");
        let position = sync.ident_position.expect("position reported");

        assert!(position.location.is_empty());
        assert_eq!(position.latitude_deg, None);
        assert_eq!(position.cell_meters, None);
        assert_eq!(position.altitude_m, None);
    }

    /// A device that never claimed `CAP_ADVERT` has no schedule to report,
    /// and the read must not go looking for one.
    #[test]
    fn a_device_without_the_capability_reports_no_advertisement_policy() {
        let session = MobileUlcpSession::administrative();
        let update = attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        let sync = update.snapshot.provisioning.expect("device described");

        assert!(!sync.supports_advert);
        assert_eq!(sync.advert, None);
    }

    #[test]
    fn configure_advertising_writes_the_whole_schedule() {
        let session = MobileUlcpSession::administrative();
        attach_advertising(&session);

        let configured = session
            .configure_advertising(Some(UlcpAdvertSettingsRecord {
                advert_interval_seconds: 0,
                beacon_interval_seconds: 1_800,
                startup_beacon: false,
            }))
            .unwrap();
        let (written, _, _) = drive_configuration(&session, configured.outbound_frames);
        assert_eq!(
            written.get(&prop::ADVERT_INTERVAL).map(Vec::as_slice),
            Some(&0u32.to_le_bytes()[..])
        );
        assert_eq!(
            written.get(&prop::BEACON_INTERVAL).map(Vec::as_slice),
            Some(&1_800u32.to_le_bytes()[..])
        );
        assert_eq!(
            written.get(&prop::STARTUP_BEACON).map(Vec::as_slice),
            Some(&[0u8][..])
        );
    }

    /// Catching the bounds here means an out-of-range interval fails
    /// before any of the group is written, rather than half-changing the
    /// schedule.
    #[test]
    fn an_advertisement_record_must_match_what_the_device_can_do() {
        let session = MobileUlcpSession::administrative();
        attach_advertising(&session);
        let whole = UlcpAdvertSettingsRecord {
            advert_interval_seconds: 14_400,
            beacon_interval_seconds: 3_600,
            startup_beacon: true,
        };

        // Absent on a device that advertises the capability.
        assert_eq!(
            session.configure_advertising(None),
            Err(MobileError::InvalidUlcpFrame)
        );
        for out_of_range in [
            MIN_AUTO_ANNOUNCE_INTERVAL_S - 1,
            MAX_AUTO_ANNOUNCE_INTERVAL_S + 1,
        ] {
            assert_eq!(
                session.configure_advertising(Some(UlcpAdvertSettingsRecord {
                    beacon_interval_seconds: out_of_range,
                    ..whole
                })),
                Err(MobileError::InvalidUlcpFrame)
            );
        }
        // Zero is the off switch, not a too-short interval.
        assert!(
            session
                .configure_advertising(Some(UlcpAdvertSettingsRecord {
                    beacon_interval_seconds: 0,
                    ..whole
                }))
                .is_ok()
        );
    }

    /// Present on a device that does not advertise the capability is the
    /// mirror-image mistake, and is refused the same way.
    #[test]
    fn an_advertisement_record_is_refused_without_the_capability() {
        let session = MobileUlcpSession::administrative();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        assert_eq!(
            session.configure_advertising(Some(UlcpAdvertSettingsRecord {
                advert_interval_seconds: 14_400,
                beacon_interval_seconds: 3_600,
                startup_beacon: true,
            })),
            Err(MobileError::InvalidUlcpFrame)
        );
    }

    /// A five-byte fix—a ~38 m cell, the default identity precision.
    fn placed_location() -> NodeLocation {
        NodeLocation::from_e7(377_749_290, -1_224_194_160, 5)
    }

    #[test]
    fn a_positioning_device_reports_its_fix_and_its_policy() {
        let session = MobileUlcpSession::new();
        let attached = attach_positioning(&session);
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);

        let sync = attached.snapshot.provisioning.clone().expect("described");
        assert!(sync.supports_time && sync.supports_gnss);
        assert_eq!(sync.tz_rule.as_deref(), Some("PST8PDT,M3.2.0,M11.1.0"));
        assert_eq!(sync.time_24h, Some(false));
        assert_eq!(
            sync.gnss,
            Some(UlcpGnssSettingsRecord {
                enabled: true,
                ident_update: true,
                ident_precision: 5,
                time_trust: true,
            })
        );
        assert!(sync.unreadable_properties.is_empty());

        let gnss = attached.snapshot.gnss.expect("a receiver was read");
        assert_eq!(gnss.fix, UlcpFixKind::ThreeD);
        assert_eq!(gnss.altitude_m, Some(71));
        assert_eq!(gnss.accuracy_dm, Some(62));
        assert_eq!(
            (gnss.satellites_used, gnss.satellites_in_view),
            (9, Some(14))
        );
        assert_eq!(gnss.location, placed_location().as_bytes());
        // The center of the cell the fix named, which is as close to the
        // encoded position as a cell that size can be.
        let (latitude, longitude) = (gnss.latitude_deg.unwrap(), gnss.longitude_deg.unwrap());
        assert!((latitude - 37.774_929).abs() < 5e-4, "{latitude}");
        assert!((longitude + 122.419_416).abs() < 5e-4, "{longitude}");
        assert!((38.0..39.0).contains(&gnss.location_cell_meters.unwrap()));
    }

    #[test]
    fn the_clock_is_reported_once_and_the_fix_is_mirrored() {
        let session = MobileUlcpSession::new();
        attach_positioning(&session);

        // Unrelated news must not restamp the clock read at attach as a
        // fresh one, but it must not lose the position either: the pin
        // stays on the map, the clock does not get a new timestamp.
        let unrelated = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::DEV_NAME,
                b"Ridge repeater",
            ))
            .unwrap();
        assert_eq!(unrelated.snapshot.time, None);
        assert_eq!(
            unrelated.snapshot.gnss.expect("still known").fix,
            UlcpFixKind::ThreeD
        );

        // An announced fix change folds into what is already known rather
        // than replacing it: the satellite count came a frame earlier and
        // is still true.
        let lost = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::GNSS_FIX,
                &[1],
            ))
            .unwrap();
        let gnss = lost.snapshot.gnss.expect("still known");
        assert_eq!(gnss.fix, UlcpFixKind::TwoD);
        assert_eq!(gnss.satellites_used, 9);
        assert_eq!(gnss.altitude_m, Some(71));

        // The device finding the time on its own is announced, and is
        // reported once like any other reading.
        let stepped = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::TIME,
                &1_754_000_600u32.to_le_bytes(),
            ))
            .unwrap();
        assert_eq!(
            stepped.snapshot.time,
            Some(UlcpTimeRecord {
                epoch_seconds: Some(1_754_000_600)
            })
        );
        assert_eq!(stepped.snapshot.phase, UlcpSessionPhase::Attached);
    }

    #[test]
    fn sampling_a_position_asks_for_the_position_and_nothing_else() {
        let session = MobileUlcpSession::new();
        attach_positioning(&session);

        // The device never announces where it is—a receiver reports
        // about a fix a second and noise moves the reading, so a host that
        // wants a position asks for one.
        let poll = session.refresh_positioning().unwrap();
        let [request] = poll.outbound_frames.as_slice() else {
            panic!("the position in one request");
        };
        let (_, asked) = multi_get_request(request);
        assert_eq!(
            asked,
            vec![
                prop::GNSS_LOCATION,
                prop::GNSS_ALTITUDE,
                prop::GNSS_FIX,
                prop::GNSS_PRECISION,
                prop::GNSS_SATELLITES,
            ]
        );

        // Narrower than a full refresh, which is the point: a screen
        // watching a position must not re-read the radio's whole
        // configuration once a minute to do it.
        assert!(!asked.contains(&prop::PHY_FREQ));
        assert!(!asked.contains(&prop::DEV_NAME));

        // The answers land in the same snapshot field the announcements
        // used to fill, so nothing downstream can tell the two apart.
        let sampled = answer_requests(&session, poll.outbound_frames, |property| match property {
            prop::GNSS_LOCATION => (property, placed_location().as_bytes().to_vec()),
            prop::GNSS_ALTITUDE => (property, 88i32.to_le_bytes().to_vec()),
            prop::GNSS_FIX => (property, vec![2]),
            prop::GNSS_PRECISION => (property, 40u16.to_le_bytes().to_vec()),
            prop::GNSS_SATELLITES => (property, vec![11, 15]),
            _ => unreachable!("{property}"),
        });
        let gnss = sampled.snapshot.gnss.expect("a receiver was sampled");
        assert_eq!(gnss.altitude_m, Some(88));
        assert_eq!(gnss.satellites_used, 11);
        assert_eq!(sampled.snapshot.phase, UlcpSessionPhase::Attached);
    }

    #[test]
    fn a_radio_without_a_receiver_is_never_asked_where_it_is() {
        // Every positioning property would be refused one at a time; the
        // question is not worth asking at all.
        let session = attached_battery_session();
        assert_eq!(
            session.refresh_positioning(),
            Err(MobileError::InvalidUlcpFrame)
        );
    }

    #[test]
    fn setting_the_clock_writes_the_epoch_and_clearing_it_writes_nothing() {
        let session = MobileUlcpSession::new();
        attach_positioning(&session);

        let request = session.set_time(Some(1_754_000_900)).unwrap();
        let [frame] = &request.outbound_frames[..] else {
            panic!("one CMD_PROP_SET");
        };
        let parsed = Frame::parse(frame).unwrap();
        let payload = PropPayload::parse(parsed.payload).unwrap();
        assert_eq!(payload.key, prop::TIME);
        assert_eq!(payload.value, &1_754_000_900u32.to_le_bytes()[..]);

        // What the device answers is what the snapshot reports, even when
        // it is not what was written—a trusted receiver may have moved
        // the clock between the write and the echo.
        let set = session
            .consume(property_response(
                parsed.header.tid(),
                prop::TIME,
                &1_754_000_901u32.to_le_bytes(),
            ))
            .unwrap();
        assert_eq!(
            set.snapshot.time,
            Some(UlcpTimeRecord {
                epoch_seconds: Some(1_754_000_901)
            })
        );

        // The empty value is how a clock goes back to unknown.
        let clearing = session.set_time(None).unwrap();
        let parsed = Frame::parse(&clearing.outbound_frames[0]).unwrap();
        let payload = PropPayload::parse(parsed.payload).unwrap();
        assert_eq!((payload.key, payload.value), (prop::TIME, &[][..]));
        let cleared = session
            .consume(property_response(parsed.header.tid(), prop::TIME, &[]))
            .unwrap();
        assert_eq!(
            cleared.snapshot.time,
            Some(UlcpTimeRecord {
                epoch_seconds: None
            })
        );
    }

    #[test]
    fn the_clock_needs_the_capability() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        assert_eq!(
            session.set_time(Some(1_754_000_900)).unwrap_err(),
            MobileError::UnsupportedCapability
        );
        let sync = session
            .refresh()
            .unwrap()
            .snapshot
            .provisioning
            .expect("described");
        assert!(!sync.supports_time && !sync.supports_gnss);
        assert_eq!((sync.tz_rule, sync.time_24h, sync.gnss), (None, None, None));
    }

    #[test]
    fn positioning_settings_are_written_whole_with_the_receiver_last() {
        let session = MobileUlcpSession::administrative();
        attach_positioning(&session);

        let configured = session
            .configure_device(UlcpDeviceConfigRecord {
                radio: UlcpRadioSettingsRecord {
                    device_name: None,
                    phy_enabled: true,
                    frequency_khz: 915_000,
                    transmit_power_dbm: 14,
                    bandwidth_hz: None,
                    spreading_factor: None,
                    coding_rate_denom: None,
                    duty_cycle_limit: None,
                },
                ident_role: None,
                ident_mobile: Some(false),
                dev_discoverable: Some(true),
                repeater: Some(UlcpRepeaterSettingsRecord {
                    mode: 0,
                    regions: Vec::new(),
                    default_region: None,
                    min_rssi_dbm: None,
                    min_snr_db: None,
                }),
                meshcore: None,
                tz_rule: Some("CET-1CEST,M3.5.0,M10.5.0/3".to_owned()),
                time_24h: Some(true),
                gnss: Some(UlcpGnssSettingsRecord {
                    enabled: true,
                    ident_update: false,
                    ident_precision: 3,
                    time_trust: false,
                }),
                advert: None,
            })
            .unwrap();
        let (written, order, _) = drive_configuration(&session, configured.outbound_frames);
        assert_eq!(
            written.get(&prop::TZ_RULE),
            Some(&b"CET-1CEST,M3.5.0,M10.5.0/3".to_vec())
        );
        assert_eq!(written.get(&prop::TIME_24H), Some(&vec![1]));
        assert_eq!(written.get(&prop::GNSS_IDENT_UPDATE), Some(&vec![0]));
        assert_eq!(written.get(&prop::GNSS_IDENT_PRECISION), Some(&vec![3]));
        assert_eq!(written.get(&prop::GNSS_TIME_TRUST), Some(&vec![0]));
        assert_eq!(written.get(&prop::GNSS_ENABLED), Some(&vec![1]));

        // The receiver starts under the disclosure and trust policy just
        // written, never the one it happened to be holding.
        let switch = order.iter().position(|key| *key == prop::GNSS_ENABLED);
        for policy in [
            prop::GNSS_IDENT_UPDATE,
            prop::GNSS_IDENT_PRECISION,
            prop::GNSS_TIME_TRUST,
        ] {
            assert!(
                order.iter().position(|key| *key == policy) < switch,
                "{policy}"
            );
        }
    }

    #[test]
    fn what_an_earlier_read_could_not_answer_is_not_written_once_it_can() {
        // A setup built on a read where the time-trust policy would not
        // read holds placeholders for the whole positioning group; this
        // session reads it now, and still writes none of it.
        let session = MobileUlcpSession::administrative();
        attach_positioning(&session);

        let configured = session
            .configure_device_as_read(
                UlcpDeviceConfigRecord {
                    radio: UlcpRadioSettingsRecord {
                        device_name: None,
                        phy_enabled: true,
                        frequency_khz: 915_000,
                        transmit_power_dbm: 14,
                        bandwidth_hz: None,
                        spreading_factor: None,
                        coding_rate_denom: None,
                        duty_cycle_limit: None,
                    },
                    ident_role: None,
                    ident_mobile: Some(false),
                    dev_discoverable: Some(true),
                    repeater: Some(UlcpRepeaterSettingsRecord {
                        mode: 0,
                        regions: Vec::new(),
                        default_region: None,
                        min_rssi_dbm: None,
                        min_snr_db: None,
                    }),
                    meshcore: None,
                    tz_rule: Some("UTC0".to_owned()),
                    time_24h: Some(true),
                    gnss: Some(UlcpGnssSettingsRecord {
                        enabled: false,
                        ident_update: false,
                        ident_precision: 3,
                        time_trust: true,
                    }),
                    advert: None,
                },
                &[prop::GNSS_TIME_TRUST],
            )
            .unwrap();
        let (written, _, _) = drive_configuration(&session, configured.outbound_frames);
        for placeholder in [
            prop::GNSS_ENABLED,
            prop::GNSS_IDENT_UPDATE,
            prop::GNSS_IDENT_PRECISION,
            prop::GNSS_TIME_TRUST,
        ] {
            assert!(!written.contains_key(&placeholder), "{placeholder}");
        }
        assert_eq!(written.get(&prop::TZ_RULE), Some(&b"UTC0".to_vec()));
    }

    #[test]
    fn a_tethered_phone_changes_positioning_without_restating_the_domain() {
        // The companion case: switching a receiver on must not require
        // saying anything about the radio's role or what it forwards.
        let session = MobileUlcpSession::new();
        attach_positioning(&session);

        let configured = session
            .configure_positioning(
                Some(UlcpGnssSettingsRecord {
                    enabled: false,
                    ident_update: false,
                    ident_precision: 3,
                    time_trust: false,
                }),
                Some("UTC0".to_owned()),
                Some(false),
            )
            .unwrap();
        let (written, order, save_tid) = drive_configuration(&session, configured.outbound_frames);

        assert_eq!(
            written,
            HashMap::from([
                (prop::TZ_RULE, b"UTC0".to_vec()),
                (prop::TIME_24H, vec![0]),
                (prop::GNSS_IDENT_UPDATE, vec![0]),
                (prop::GNSS_IDENT_PRECISION, vec![3]),
                (prop::GNSS_TIME_TRUST, vec![0]),
                (prop::GNSS_ENABLED, vec![0]),
            ]),
            "only the zone and the positioning policy are written"
        );
        assert_eq!(order.last(), Some(&prop::GNSS_ENABLED));

        // It closes like any configuration pass: a save, then the
        // device's own answers reduced into a fresh snapshot.
        let attached = session
            .consume(property_response(save_tid, prop::LAST_STATUS, &[0]))
            .unwrap();
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.provisioning.unwrap().gnss,
            Some(UlcpGnssSettingsRecord {
                enabled: false,
                ident_update: false,
                ident_precision: 3,
                time_trust: false,
            })
        );
    }

    #[test]
    fn positioning_on_its_own_still_matches_the_capabilities() {
        let session = MobileUlcpSession::new();
        attach_positioning(&session);
        let whole = UlcpGnssSettingsRecord {
            enabled: true,
            ident_update: false,
            ident_precision: 5,
            time_trust: true,
        };
        // The same presence rule as the whole-domain write.
        assert_eq!(
            session.configure_positioning(Some(whole), None, None),
            Err(MobileError::InvalidUlcpFrame)
        );
        assert_eq!(
            session.configure_positioning(Some(whole), Some("UTC0".to_owned()), None),
            Err(MobileError::InvalidUlcpFrame)
        );
        assert_eq!(
            session.configure_positioning(None, Some("UTC0".to_owned()), Some(true)),
            Err(MobileError::InvalidUlcpFrame)
        );

        // And a radio with neither capability has nothing to configure,
        // which is a caller mistake rather than an empty success.
        let plain = MobileUlcpSession::new();
        attach_commissionable(&plain, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        assert_eq!(
            plain.configure_positioning(None, None, None),
            Err(MobileError::UnsupportedCapability)
        );
    }

    #[test]
    fn a_positioning_record_must_match_what_the_device_can_do() {
        let session = MobileUlcpSession::administrative();
        attach_positioning(&session);

        let whole = UlcpDeviceConfigRecord {
            radio: UlcpRadioSettingsRecord {
                device_name: None,
                phy_enabled: true,
                frequency_khz: 915_000,
                transmit_power_dbm: 14,
                bandwidth_hz: None,
                spreading_factor: None,
                coding_rate_denom: None,
                duty_cycle_limit: None,
            },
            ident_role: None,
            ident_mobile: Some(false),
            dev_discoverable: Some(true),
            repeater: Some(UlcpRepeaterSettingsRecord {
                mode: 0,
                regions: Vec::new(),
                default_region: None,
                min_rssi_dbm: None,
                min_snr_db: None,
            }),
            meshcore: None,
            tz_rule: Some("UTC0".to_owned()),
            time_24h: Some(true),
            gnss: Some(UlcpGnssSettingsRecord {
                enabled: true,
                ident_update: false,
                ident_precision: 5,
                time_trust: true,
            }),
            advert: None,
        };

        // Every gated field is required on a device that has them.
        assert_eq!(
            session.configure_device(UlcpDeviceConfigRecord {
                tz_rule: None,
                ..whole.clone()
            }),
            Err(MobileError::InvalidUlcpFrame)
        );
        assert_eq!(
            session.configure_device(UlcpDeviceConfigRecord {
                time_24h: None,
                ..whole.clone()
            }),
            Err(MobileError::InvalidUlcpFrame)
        );
        assert_eq!(
            session.configure_device(UlcpDeviceConfigRecord {
                gnss: None,
                ..whole.clone()
            }),
            Err(MobileError::InvalidUlcpFrame)
        );
        // A precision outside 1–7 names no cell.
        assert_eq!(
            session.configure_device(UlcpDeviceConfigRecord {
                gnss: Some(UlcpGnssSettingsRecord {
                    ident_precision: 8,
                    ..whole.gnss.unwrap()
                }),
                ..whole.clone()
            }),
            Err(MobileError::InvalidUlcpFrame)
        );
        // And a rule that does not parse, or keeps an offset no zone on
        // Earth uses, in either half of the year.
        for rule in ["Pacific", "<+15>-15", "UTC0<+15>-15,M3.2.0,M11.1.0"] {
            assert_eq!(
                session.configure_device(UlcpDeviceConfigRecord {
                    tz_rule: Some(rule.to_owned()),
                    ..whole.clone()
                }),
                Err(MobileError::InvalidUlcpFrame),
                "{rule}"
            );
        }
    }

    #[test]
    fn half_a_positioning_policy_is_withdrawn_whole() {
        let session = MobileUlcpSession::administrative();
        let mut capabilities = commissionable_capabilities();
        capabilities.extend([cap::TIME, cap::GNSS]);
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        let attached = drive_reads(
            &session,
            begin.outbound_frames,
            move |property| match property {
                prop::CAPS => (property, encoded_capabilities(&capabilities)),
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                // Firmware older than the capability it advertises.
                prop::GNSS_TIME_TRUST => (
                    prop::LAST_STATUS,
                    vec![umsh_ulcp::Status::PROP_NOT_FOUND.0 as u8],
                ),
                prop::TIME => (property, Vec::new()),
                prop::TZ_RULE => (property, b"UTC0".to_vec()),
                prop::TIME_24H => (property, vec![1]),
                prop::GNSS_ENABLED | prop::GNSS_IDENT_UPDATE => (property, vec![0]),
                prop::GNSS_IDENT_PRECISION => (property, vec![5]),
                prop::GNSS_LOCATION | prop::GNSS_ALTITUDE | prop::GNSS_PRECISION => {
                    (property, Vec::new())
                }
                prop::GNSS_FIX => (property, vec![0]),
                prop::GNSS_SATELLITES => (property, vec![0]),
                _ => commissionable_value(property),
            },
        );

        let sync = attached.snapshot.provisioning.clone().expect("described");
        assert!(sync.supports_gnss);
        assert_eq!(sync.gnss, None);
        assert_eq!(sync.unreadable_properties, vec![prop::GNSS_TIME_TRUST]);
        // A receiver that is off answers the facts it is sure of and
        // leaves the position empty.
        let gnss = attached.snapshot.gnss.expect("the receiver was read");
        assert_eq!(gnss.fix, UlcpFixKind::None);
        assert!(gnss.location.is_empty());
        assert_eq!(gnss.latitude_deg, None);

        // None of the group is written, because a receiver switched on
        // under half a policy is worse than one left alone.
        let configured = session
            .configure_device(UlcpDeviceConfigRecord {
                radio: UlcpRadioSettingsRecord {
                    device_name: None,
                    phy_enabled: true,
                    frequency_khz: 915_000,
                    transmit_power_dbm: 14,
                    bandwidth_hz: None,
                    spreading_factor: None,
                    coding_rate_denom: None,
                    duty_cycle_limit: None,
                },
                ident_role: None,
                ident_mobile: Some(false),
                dev_discoverable: Some(true),
                repeater: Some(UlcpRepeaterSettingsRecord {
                    mode: 0,
                    regions: Vec::new(),
                    default_region: None,
                    min_rssi_dbm: None,
                    min_snr_db: None,
                }),
                meshcore: None,
                tz_rule: Some("UTC0".to_owned()),
                time_24h: Some(true),
                gnss: Some(UlcpGnssSettingsRecord {
                    enabled: true,
                    ident_update: true,
                    ident_precision: 5,
                    time_trust: true,
                }),
                advert: None,
            })
            .unwrap();
        let (written, _, _) = drive_configuration(&session, configured.outbound_frames);
        for property in [
            prop::GNSS_ENABLED,
            prop::GNSS_IDENT_UPDATE,
            prop::GNSS_IDENT_PRECISION,
            prop::GNSS_TIME_TRUST,
        ] {
            assert!(!written.contains_key(&property), "property {property}");
        }
        // The zone is its own property and is unaffected.
        assert_eq!(written.get(&prop::TZ_RULE), Some(&b"UTC0".to_vec()));
    }

    #[test]
    fn the_clock_is_read_at_attach_with_the_gnss_policy() {
        // The clock is read at attach along with the policy, so a phone
        // that has just connected knows whether the device knows the time
        // rather than waiting for the next announcement to find out.
        let asked =
            ulcp_inspection_properties(encoded_capabilities(&[cap::TIME, cap::GNSS])).unwrap();
        for property in [
            prop::TIME,
            prop::TZ_RULE,
            prop::TIME_24H,
            prop::GNSS_ENABLED,
            prop::GNSS_LOCATION,
            prop::GNSS_FIX,
            prop::GNSS_SATELLITES,
            prop::GNSS_TIME_TRUST,
        ] {
            assert!(asked.contains(&property), "property {property}");
        }
        // And a device with a clock and no receiver is asked for neither.
        let clock_only = ulcp_inspection_properties(encoded_capabilities(&[cap::TIME])).unwrap();
        assert!(clock_only.contains(&prop::TIME));
        assert!(!clock_only.contains(&prop::GNSS_ENABLED));
    }

    #[test]
    fn a_precision_outside_the_encoding_names_no_cell() {
        assert_eq!(ulcp_location_cell_meters(0), None);
        assert_eq!(ulcp_location_cell_meters(8), None);
        // The default identity precision discloses a ~38 m cell.
        let five = ulcp_location_cell_meters(5).unwrap();
        assert!((38.0..39.0).contains(&five), "{five}");
    }

    #[test]
    fn battery_push_does_not_move_an_attached_session_out_of_phase() {
        let session = attached_battery_session();
        let pushed = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::BATTERY,
                &[0b111, 0x10, 0x10, 45, 1],
            ))
            .unwrap();
        assert_eq!(pushed.snapshot.phase, UlcpSessionPhase::Attached);
        assert!(!pushed.waiting_for_responses);
        assert!(pushed.outbound_frames.is_empty());
    }

    #[test]
    fn battery_push_to_a_tethered_session_on_another_phones_radio_stays_attached() {
        // A tethered claim that did not take is an answer, not a failure:
        // synchronization completes and the session attaches while
        // `ownership()` reports `OtherHost` (see the `Claim` arm). Battery
        // is the first unsolicited notification that arrives *routinely*,
        // so this is the path that turns a latent re-decision into one the
        // user would actually see—a settled session must not bounce back
        // to awaiting-host every time the radio reports its charge.
        let session = MobileUlcpSession::new();
        let ours = vec![0x11; 32];
        let theirs = vec![0x22; 32];
        let begin = session.begin(Some(ours.clone())).unwrap();
        let synchronized =
            answer_requests(&session, begin.outbound_frames, |property| match property {
                prop::LAST_STATUS => (property, vec![0]),
                prop::PROTOCOL_VERSION => (property, vec![6, 0]),
                // A readable `PROP_HOST_KEY` requires `CAP_HOST_FILTER`
                // and vice versa (`advance_completed_stage` enforces it).
                prop::CAPS => (
                    property,
                    encoded_capabilities(&[cap::BATTERY, cap::HOST_FILTER]),
                ),
                prop::BATTERY => (property, vec![0b111, 0x74, 0x0E, 60, 0]),
                prop::DEV_KEY | prop::DEV_NAME => (property, Vec::new()),
                // The radio already belongs to another identity.
                prop::HOST_KEY => (property, theirs.clone()),
                _ => unreachable!(),
            });
        assert_eq!(
            synchronized.snapshot.host_ownership,
            UlcpHostOwnership::OtherHost
        );
        assert_eq!(synchronized.snapshot.phase, UlcpSessionPhase::AwaitingHost);

        // The user takes the radio; the device refuses the write and keeps
        // reporting the other identity's key. No `CAP_SAVE`, so the claim
        // answer runs straight into inspection.
        let claim = session.claim(ours).unwrap();
        let claim_tid = Frame::parse(&claim.outbound_frames[0])
            .unwrap()
            .header
            .tid();
        let claimed = session
            .consume(property_response(claim_tid, prop::HOST_KEY, &theirs))
            .unwrap();
        let attached = answer_requests(
            &session,
            claimed.outbound_frames,
            |property| match property {
                prop::INTERFACE_TYPE => (property, vec![INTERFACE_TYPE as u8]),
                prop::PHY_ENABLED => (property, vec![1]),
                prop::PHY_FREQ => (property, 915_000u32.to_le_bytes().to_vec()),
                prop::PHY_TX_POWER => (property, vec![14]),
                prop::PHY_T_FRAME => (property, 1_200u32.to_le_bytes().to_vec()),
                prop::DEV_VERSION => (property, b"fw-2026.11.02".to_vec()),
                prop::DEV_MODEL => (property, b"T-Echo".to_vec()),
                prop::HOST_RX_FILTERS => (property, Vec::new()),
                _ => unreachable!(),
            },
        );
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.host_ownership,
            UlcpHostOwnership::OtherHost,
            "the claim did not take"
        );

        let pushed = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::BATTERY,
                &[0b111, 0x10, 0x10, 45, 1],
            ))
            .unwrap();
        assert_eq!(
            pushed.snapshot.battery.expect("push carries it").percentage,
            Some(45)
        );
        assert_eq!(
            pushed.snapshot.phase,
            UlcpSessionPhase::Attached,
            "a battery report is not an attach decision"
        );

        // The decision itself is still re-opened by the one change that
        // warrants it: the radio reporting a different owner.
        let reclaimed = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::HOST_KEY,
                &[0x33; 32],
            ))
            .unwrap();
        assert_eq!(
            reclaimed.snapshot.phase,
            UlcpSessionPhase::AwaitingHost,
            "a third phone taking the radio is the user's call"
        );
    }

    // ─── Cached, category-at-a-time remote management ────────────────────

    /// The capabilities of a full-featured tracker, for planning against.
    fn managed_capabilities() -> Vec<u8> {
        encoded_capabilities(&[
            cap::DEV_NAME,
            cap::BATTERY,
            cap::PHY_LORA,
            cap::PHY_DUTY_LIMIT,
            cap::REPEATER,
            cap::IDENT,
            cap::DEV_IDENTITY,
            cap::GNSS,
            cap::TIME,
            cap::ADVERT,
            cap::ADMIN,
            cap::ALERT,
            cap::BLE,
            cap::STATS,
            cap::SAVE,
            cap::CMD_MULTI,
            cap::WIFI_SCAN,
            cap::WIFI,
            cap::IPV4,
            cap::IPV6,
        ])
    }

    #[test]
    fn dfu_requires_its_status_response_on_both_local_attach_modes() {
        use umsh_ulcp::Status;
        for mode in [
            UlcpDfuMode::Default,
            UlcpDfuMode::Serial,
            UlcpDfuMode::Uf2,
            UlcpDfuMode::Ble,
        ] {
            for session in [
                MobileUlcpSession::new(),
                MobileUlcpSession::administrative(),
            ] {
                let attached =
                    attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
                assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
                for status in [
                    Status::OK,
                    Status::UNIMPLEMENTED,
                    Status::INVALID_COMMAND,
                    Status::FAILURE,
                ] {
                    let update = session.enter_dfu(mode).unwrap();
                    assert!(
                        update.management_event.is_none(),
                        "queueing is not confirmation"
                    );
                    assert_eq!(update.outbound_frames.len(), 1);
                    let request = Frame::parse(&update.outbound_frames[0]).unwrap();
                    assert_eq!(request.command(), Some(Cmd::Dfu));
                    assert_ne!(request.header.tid(), 0);
                    assert_eq!(request.payload, &[umsh_ulcp::DfuMode::from(mode) as u8]);
                    let done = session
                        .consume(property_response(
                            request.header.tid(),
                            prop::LAST_STATUS,
                            &[status.0 as u8],
                        ))
                        .unwrap();
                    assert_eq!(done.management_event.unwrap().status_code, Some(status.0));
                    assert!(done.outbound_frames.is_empty());
                }
            }
        }
    }

    #[test]
    fn temperature_categories_and_arrays_preserve_absence_empty_and_unknown() {
        for caps in [
            &[cap::TEMPERATURE][..],
            &[cap::TEMPERATURE, cap::ILLUMINANCE][..],
        ] {
            let keys =
                ulcp_category_properties(UlcpManageCategory::Sensors, encoded_capabilities(caps))
                    .unwrap();
            assert!(keys.contains(&prop::TEMPERATURES) && keys.contains(&prop::TEMPERATURE_NAMES));
            assert_eq!(keys.contains(&prop::ILLUMINANCE), caps.len() == 2);
        }
        let empty = inspect_ulcp_properties(vec![]);
        assert_eq!(empty.temperatures, None);
        assert_eq!(empty.temperature_names, None);
        let empty = inspect_ulcp_properties(vec![
            response(prop::TEMPERATURES, &[]),
            response(prop::TEMPERATURE_NAMES, &[]),
        ]);
        assert_eq!(empty.temperatures, Some(vec![]));
        assert_eq!(empty.temperature_names, Some(vec![]));
        let valid = inspect_ulcp_properties(vec![
            response(prop::TEMPERATURES, &[0xa5, 0x0b, 0xff, 0xff]),
            response(prop::TEMPERATURE_NAMES, b"\x03Die\x03Die"),
        ]);
        assert_eq!(valid.temperatures, Some(vec![Some(2981), None]));
        assert_eq!(
            valid.temperature_names,
            Some(vec!["Die".into(), "Die".into()])
        );
        let bad = inspect_ulcp_properties(vec![
            response(prop::TEMPERATURES, &[1]),
            response(prop::TEMPERATURE_NAMES, b"\x03Die\x02a"),
        ]);
        assert_eq!(bad.temperatures, None);
        assert_eq!(bad.temperature_names, None);
        // Host decoders have no reference sender count limit.
        assert_eq!(
            inspect_ulcp_properties(vec![response(prop::TEMPERATURES, &[0; 34])])
                .temperatures
                .unwrap()
                .len(),
            17
        );
    }

    #[test]
    fn sensors_are_offered_only_when_advertised_and_decode_optional_readings() {
        assert!(
            ulcp_category_properties(UlcpManageCategory::Sensors, encoded_capabilities(&[]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            ulcp_category_properties(
                UlcpManageCategory::Sensors,
                encoded_capabilities(&[cap::ILLUMINANCE])
            )
            .unwrap(),
            vec![prop::ILLUMINANCE]
        );
        assert_eq!(
            inspect_ulcp_properties(vec![response(prop::ILLUMINANCE, &320_000u32.to_le_bytes())])
                .illuminance_millilux,
            Some(320_000)
        );
        for value in [&[][..], &[1, 2, 3][..]] {
            assert_eq!(
                inspect_ulcp_properties(vec![response(prop::ILLUMINANCE, value)])
                    .illuminance_millilux,
                None
            );
        }
    }

    /// The scan is the base capability, so a tracker that can hear
    /// access points and join none gets a screen with a scan on it and
    /// nothing else.
    #[test]
    fn a_scan_only_device_gets_the_scan_and_nothing_else() {
        assert_eq!(
            ulcp_category_properties(
                UlcpManageCategory::Wifi,
                encoded_capabilities(&[cap::WIFI_SCAN])
            )
            .unwrap(),
            vec![prop::WIFI_SCANNING, prop::WIFI_SCAN_RESULTS],
        );
        assert_eq!(
            ulcp_category_properties(UlcpManageCategory::Wifi, managed_capabilities()).unwrap(),
            vec![
                prop::WIFI_SCANNING,
                prop::WIFI_SCAN_RESULTS,
                prop::WIFI_ENABLED,
                prop::WIFI_NETWORKS,
                prop::WIFI_NETWORK,
                prop::WIFI_LINK,
                // Asked for unconditionally, and refused by a stack that
                // will not report them.
                prop::WIFI_RSSI,
                prop::WIFI_MAC,
            ],
        );
        assert!(
            ulcp_category_properties(UlcpManageCategory::Wifi, encoded_capabilities(&[]))
                .unwrap()
                .is_empty(),
            "a device with no Wi-Fi has no Wi-Fi screen"
        );
    }

    /// A family the device lacks is never asked for, so its absence is
    /// not mistaken for a refusal.
    #[test]
    fn each_ip_family_is_asked_for_only_when_the_device_has_it() {
        assert_eq!(
            ulcp_category_properties(
                UlcpManageCategory::Network,
                encoded_capabilities(&[cap::IPV4])
            )
            .unwrap(),
            vec![
                prop::IPV4_STATE,
                prop::IPV4_CONFIG,
                prop::IPV4_ADDRESS,
                prop::IP_DNS,
                prop::IP_RESOLVERS,
            ],
        );
        assert_eq!(
            ulcp_category_properties(
                UlcpManageCategory::Network,
                encoded_capabilities(&[cap::IPV6])
            )
            .unwrap(),
            vec![
                prop::IPV6_STATE,
                prop::IPV6_CONFIG,
                prop::IPV6_ADDRESSES,
                prop::IP_DNS,
                prop::IP_RESOLVERS,
            ],
            "an IPv6-only device is ordinary, not a degraded IPv4 one"
        );
        assert_eq!(
            ulcp_category_properties(UlcpManageCategory::Network, managed_capabilities())
                .unwrap()
                .len(),
            8,
        );
        assert!(
            ulcp_category_properties(UlcpManageCategory::Network, encoded_capabilities(&[]))
                .unwrap()
                .is_empty(),
        );
    }

    #[test]
    fn a_wifi_reading_round_trips_every_field() {
        let mut entry = [0u8; wifi::NETWORK_ENTRY_MAX_LEN];
        let entry_len = wifi::NetworkEntry {
            hidden: true,
            raw_key: false,
            manual: true,
            security: wifi::SecurityMode::Wpa3,
            ssid: b"home",
            credential: b"",
        }
        .encode_reported(&mut entry)
        .unwrap();
        let mut table = vec![0u8; entry_len + 4];
        let table_len = items::encode_prefixed_item(&entry[..entry_len], &mut table).unwrap();
        table.truncate(table_len);

        let mut link = [0u8; wifi::LINK_MAX_LEN];
        let link_len = wifi::Link {
            state: wifi::LinkState::Up,
            reason: wifi::LinkReason::None,
            association: Some(wifi::Association {
                bssid: [1, 2, 3, 4, 5, 6],
                frequency_mhz: 2437,
            }),
        }
        .encode(&mut link)
        .unwrap();

        let properties = inspect_ulcp_properties(vec![
            response(prop::WIFI_ENABLED, &[1]),
            response(prop::WIFI_NETWORKS, &table),
            response(prop::WIFI_NETWORK, b"home"),
            response(prop::WIFI_SCANNING, &[0]),
            response(prop::WIFI_LINK, &link[..link_len]),
            response(prop::WIFI_RSSI, &[0xC0]),
            response(prop::WIFI_MAC, &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
        ]);

        assert_eq!(properties.wifi_enabled, Some(true));
        assert_eq!(
            properties.wifi_networks,
            Some(vec![UlcpWifiNetworkRecord {
                hidden: true,
                auto_join: false,
                security: wifi::SecurityMode::Wpa3.code(),
                ssid: b"home".to_vec(),
            }]),
        );
        assert_eq!(properties.wifi_network, Some(b"home".to_vec()));
        assert_eq!(properties.wifi_scanning, Some(false));
        assert_eq!(
            properties.wifi_link,
            Some(UlcpWifiLinkRecord {
                state: wifi::LinkState::Up.code(),
                reason: 0,
                bssid: Some(vec![1, 2, 3, 4, 5, 6]),
                frequency_mhz: Some(2437),
            }),
        );
        assert_eq!(properties.wifi_rssi_dbm, Some(-64));
        assert_eq!(
            properties.wifi_mac,
            Some(vec![0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        );
        // Nothing else was asked for, so nothing else is present.
        assert_eq!(properties.ipv4_state, None);
        assert_eq!(properties.wifi_scan_results, None);
    }

    #[test]
    fn a_network_item_may_keep_the_stored_password() {
        let wpa2 = wifi::SecurityMode::Wpa2.code();
        // Empty credential: the keep-password form, carrying only the
        // flags a host is changing.
        let keep =
            ulcp_wifi_network_item(b"home".to_vec(), wpa2, false, false, Vec::new()).unwrap();
        let entry = wifi::NetworkEntry::decode(&keep).unwrap();
        assert!(entry.manual);
        assert!(entry.keeps_credential());
        // A credential still has to fit its mode when there is one.
        assert!(
            ulcp_wifi_network_item(b"home".to_vec(), wpa2, false, true, b"short".to_vec()).is_err()
        );
        let full = ulcp_wifi_network_item(
            b"home".to_vec(),
            wpa2,
            false,
            true,
            b"correct horse".to_vec(),
        )
        .unwrap();
        assert!(!wifi::NetworkEntry::decode(&full).unwrap().manual);
    }

    #[test]
    fn an_empty_network_is_a_value_not_an_absence() {
        let properties = inspect_ulcp_properties(vec![response(prop::WIFI_NETWORK, b"")]);
        assert_eq!(
            properties.wifi_network,
            Some(Vec::new()),
            "empty means searching, paused, or off, which a screen shows differently from unread"
        );
        assert_eq!(
            inspect_ulcp_properties(Vec::new()).wifi_network,
            None,
            "and absent means the property was never read"
        );
    }

    #[test]
    fn an_empty_rssi_reads_as_no_measurement() {
        // The station reports empty while the link is down, which is not
        // a signal of zero.
        assert_eq!(
            inspect_ulcp_properties(vec![response(prop::WIFI_RSSI, &[])]).wifi_rssi_dbm,
            None
        );
    }

    #[test]
    fn an_ip_reading_round_trips_both_families() {
        let mut v4 = [0u8; ip::V4_CONFIG_STATIC_LEN];
        let v4_len = ip::V4Config {
            method: ip::Method::Static,
            address: [192, 168, 1, 40],
            prefix: 24,
            gateway: [192, 168, 1, 1],
        }
        .encode(&mut v4)
        .unwrap();

        let mut held = [0u8; ip::V4_ADDRESS_LEN];
        ip::V4Address {
            address: [192, 168, 1, 40],
            prefix: 24,
            gateway: [192, 168, 1, 1],
        }
        .encode(&mut held)
        .unwrap();

        let mut item = [0u8; ip::V6_ADDRESS_ITEM_LEN];
        let item_len = ip::V6Item::Address {
            address: [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            prefix: 64,
        }
        .encode(&mut item)
        .unwrap();
        let mut addresses = vec![0u8; item_len + 4];
        let addresses_len = items::encode_prefixed_item(&item[..item_len], &mut addresses).unwrap();
        addresses.truncate(addresses_len);

        let mut resolvers = vec![0u8; 8];
        let resolvers_len = items::encode_prefixed_item(&[8, 8, 8, 8], &mut resolvers).unwrap();
        resolvers.truncate(resolvers_len);

        let properties = inspect_ulcp_properties(vec![
            response(prop::IPV4_STATE, &[ip::FamilyState::Ready.code()]),
            response(prop::IPV4_CONFIG, &v4[..v4_len]),
            response(prop::IPV4_ADDRESS, &held),
            response(prop::IPV6_STATE, &[ip::FamilyState::Waiting.code()]),
            response(prop::IPV6_ADDRESSES, &addresses),
            response(prop::IP_DNS, &[]),
            response(prop::IP_RESOLVERS, &resolvers),
        ]);

        assert_eq!(properties.ipv4_state, Some(ip::FamilyState::Ready.code()));
        assert_eq!(
            properties.ipv4_config,
            Some(UlcpIpConfigRecord {
                method: ip::Method::Static.code(),
                address: vec![192, 168, 1, 40],
                prefix: 24,
                gateway: vec![192, 168, 1, 1],
            }),
        );
        assert_eq!(
            properties.ipv4_address,
            Some(UlcpIpv4AddressRecord {
                address: vec![192, 168, 1, 40],
                prefix: 24,
                gateway: vec![192, 168, 1, 1],
            }),
        );
        assert_eq!(properties.ipv6_state, Some(ip::FamilyState::Waiting.code()));
        assert_eq!(
            properties.ipv6_addresses.as_deref().map(<[_]>::len),
            Some(1)
        );
        assert_eq!(
            properties.ip_dns,
            Some(Vec::new()),
            "empty means the network's resolvers, which is the default"
        );
        assert_eq!(properties.ip_resolvers, Some(vec![vec![8, 8, 8, 8]]));
    }

    #[test]
    fn ipv4_live_record_is_unprefixed_and_addresses_use_network_byte_order() {
        // Literal ULCP wire bytes, independent of the producer's encoder:
        // 172.20.10.2/28, router and learned resolver 172.20.10.1.
        // Only the resolver table has item-length prefixes.
        let properties = inspect_ulcp_properties(vec![
            response(prop::IPV4_ADDRESS, &[172, 20, 10, 2, 28, 172, 20, 10, 1]),
            response(prop::IP_RESOLVERS, &[4, 172, 20, 10, 1]),
        ]);
        assert_eq!(
            properties.ipv4_address,
            Some(UlcpIpv4AddressRecord {
                address: vec![172, 20, 10, 2],
                prefix: 28,
                gateway: vec![172, 20, 10, 1],
            }),
        );
        assert_eq!(properties.ip_resolvers, Some(vec![vec![172, 20, 10, 1]]));
    }

    #[test]
    fn an_empty_ipv4_address_reads_as_not_ready() {
        assert_eq!(
            inspect_ulcp_properties(vec![response(prop::IPV4_ADDRESS, &[])]).ipv4_address,
            None
        );
    }

    #[test]
    fn zone_edits_write_the_rule_and_the_clock_style() {
        let ids = vec![prop::TZ_RULE, prop::TIME_24H];
        let mut desired = UlcpDevicePropertiesRecord {
            tz_rule: Some("<+0530>-5:30".into()),
            time_24h: Some(false),
            ..Default::default()
        };
        let writes = ulcp_dirty_writes(desired.clone(), ids.clone()).unwrap();
        let written: HashMap<u32, Vec<u8>> = writes
            .into_iter()
            .map(|write| (write.property_id, write.value))
            .collect();
        assert_eq!(written.get(&prop::TZ_RULE), Some(&b"<+0530>-5:30".to_vec()));
        assert_eq!(written.get(&prop::TIME_24H), Some(&vec![0]));
        desired.tz_rule = Some("<-13>13".into());
        assert!(ulcp_dirty_writes(desired.clone(), ids.clone()).is_err());
        desired.tz_rule = None;
        assert!(ulcp_dirty_writes(desired, ids).is_err());

        let read = inspect_ulcp_properties(vec![
            response(prop::TZ_RULE, b"PST8PDT,M3.2.0,M11.1.0"),
            response(prop::TIME_24H, &[1]),
        ]);
        assert_eq!(read.tz_rule.as_deref(), Some("PST8PDT,M3.2.0,M11.1.0"));
        assert_eq!(read.time_24h, Some(true));
    }

    #[test]
    fn bridge_edits_are_validated_and_endpoint_precedes_enabling() {
        let mut desired = UlcpDevicePropertiesRecord {
            bridge_enabled: Some(true),
            bridge_host: Some("bridge.example".into()),
            bridge_port: Some(21837),
            bridge_server_key: Some(vec![]),
            ..Default::default()
        };
        let ids = vec![
            prop::BRIDGE_ENABLED,
            prop::BRIDGE_HOST,
            prop::BRIDGE_PORT,
            prop::BRIDGE_SERVER_KEY,
        ];
        let writes = ulcp_dirty_writes(desired.clone(), ids.clone()).unwrap();
        assert_eq!(writes.last().unwrap().property_id, prop::BRIDGE_ENABLED);
        assert_eq!(writes[0].value, b"bridge.example\0");
        assert!(ulcp_dirty_writes(desired.clone(), vec![prop::BRIDGE_LINK]).is_err());
        desired.bridge_port = Some(0);
        assert!(ulcp_dirty_writes(desired.clone(), ids.clone()).is_err());
        desired.bridge_port = Some(443);
        desired.bridge_host = Some("https://bad".into());
        assert!(ulcp_dirty_writes(desired, ids).is_err());
        let actual = inspect_ulcp_properties(vec![
            response(prop::BRIDGE_LINK, &[5, 4]),
            response(prop::BRIDGE_HOST, b"bridge.example\0"),
            response(prop::BRIDGE_ENABLED, &[1]),
        ]);
        assert_eq!(actual.bridge_link.unwrap().reason, 4);
        assert_eq!(actual.bridge_host.as_deref(), Some("bridge.example"));
        assert_eq!(actual.bridge_enabled, Some(true));
        assert!(
            ulcp_category_properties(UlcpManageCategory::Bridge, vec![])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn lan_edits_are_validated_and_the_group_precedes_enabling() {
        let mut desired = UlcpDevicePropertiesRecord {
            lan_bearer_enabled: Some(true),
            lan_bearer_group: Some("239.1.2.3:7000".into()),
            lan_bearer_ingress_limit: Some(60),
            ..Default::default()
        };
        let ids = vec![
            prop::LAN_BEARER_ENABLED,
            prop::LAN_BEARER_GROUP,
            prop::LAN_BEARER_INGRESS_LIMIT,
        ];
        let writes = ulcp_dirty_writes(desired.clone(), ids.clone()).unwrap();
        assert_eq!(writes.last().unwrap().property_id, prop::LAN_BEARER_ENABLED);
        assert_eq!(writes[0].value, [239, 1, 2, 3, 0x58, 0x1B]);
        assert_eq!(writes[1].value, 60u16.to_le_bytes());
        assert!(ulcp_dirty_writes(desired.clone(), vec![prop::LAN_BEARER_STATE]).is_err());
        desired.lan_bearer_ingress_limit = Some(0);
        assert!(ulcp_dirty_writes(desired.clone(), ids.clone()).is_err());
        desired.lan_bearer_ingress_limit = Some(60);
        desired.lan_bearer_group = Some("0.0.0.0:7000".into());
        assert!(ulcp_dirty_writes(desired.clone(), ids.clone()).is_err());
        // Absent returns both to the device's default.
        desired.lan_bearer_group = None;
        desired.lan_bearer_ingress_limit = None;
        let writes = ulcp_dirty_writes(desired, ids).unwrap();
        assert!(writes[0].value.is_empty() && writes[1].value.is_empty());

        assert_eq!(
            ulcp_lan_group(" 239.255.134.121:15056 ".into()).unwrap(),
            "239.255.134.121:15056"
        );
        assert!(ulcp_lan_group("239.255.134.121:0".into()).is_err());
        // A bare group takes the default port.
        assert_eq!(
            ulcp_lan_group("239.1.2.3".into()).unwrap(),
            format!("239.1.2.3:{}", lan::DEFAULT_PORT)
        );
        // A unicast peer stands in for the group.
        assert_eq!(
            ulcp_lan_group("192.168.1.1".into()).unwrap(),
            format!("192.168.1.1:{}", lan::DEFAULT_PORT)
        );
        assert!(ulcp_lan_group("255.255.255.255".into()).is_err());

        let actual = inspect_ulcp_properties(vec![
            response(prop::LAN_BEARER_ENABLED, &[1]),
            response(prop::LAN_BEARER_GROUP, &[239, 255, 134, 121, 0xD0, 0x3A]),
            response(prop::LAN_BEARER_INGRESS_LIMIT, &120u16.to_le_bytes()),
            response(prop::LAN_BEARER_STATE, &[2]),
        ]);
        assert_eq!(actual.lan_bearer_enabled, Some(true));
        assert_eq!(
            actual.lan_bearer_group.as_deref(),
            Some("239.255.134.121:15056")
        );
        assert_eq!(actual.lan_bearer_ingress_limit, Some(120));
        assert_eq!(actual.lan_bearer_state, Some(2));

        // The LAN link alone brings the Bridge screen, without the
        // tunnel's properties.
        let properties = ulcp_category_properties(
            UlcpManageCategory::Bridge,
            encoded_capabilities(&[cap::DEV_IDENTITY, cap::REPEATER, cap::IPV4, cap::LAN_BEARER]),
        )
        .unwrap();
        assert!(properties.contains(&prop::LAN_BEARER_ENABLED));
        assert!(!properties.contains(&prop::BRIDGE_ENABLED));

        // A device whose medium is the group bridges nothing: its group
        // is a network setting.
        let virtual_radio = encoded_capabilities(&[cap::LAN_BEARER]);
        assert!(
            ulcp_category_properties(UlcpManageCategory::Bridge, virtual_radio.clone())
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            ulcp_category_properties(UlcpManageCategory::Network, virtual_radio).unwrap(),
            vec![prop::LAN_BEARER_GROUP, prop::LAN_BEARER_STATE]
        );
    }

    #[test]
    fn only_the_writable_wifi_and_ip_properties_are_written() {
        let desired = UlcpDevicePropertiesRecord {
            wifi_enabled: Some(true),
            wifi_scanning: Some(true),
            wifi_network: Some(b"home".to_vec()),
            ipv4_config: Some(UlcpIpConfigRecord {
                method: ip::Method::Auto.code(),
                ..UlcpIpConfigRecord::default()
            }),
            ip_dns: Some(vec![vec![8, 8, 8, 8]]),
            ..UlcpDevicePropertiesRecord::default()
        };
        let writes = ulcp_dirty_writes(
            desired.clone(),
            vec![
                prop::WIFI_ENABLED,
                prop::WIFI_SCANNING,
                prop::WIFI_NETWORK,
                prop::IPV4_CONFIG,
                prop::IP_DNS,
            ],
        )
        .unwrap();
        // Looked up by property rather than position: the plan decides
        // the order writes go out in, and it is not the caller's.
        let value_of = |key: u32| {
            writes
                .iter()
                .find(|write| write.property_id == key)
                .map(|write| write.value.clone())
        };
        assert_eq!(writes.len(), 5);
        assert_eq!(value_of(prop::WIFI_ENABLED), Some(vec![1]));
        assert_eq!(value_of(prop::WIFI_SCANNING), Some(vec![1]));
        assert_eq!(value_of(prop::WIFI_NETWORK), Some(b"home".to_vec()));
        assert_eq!(
            value_of(prop::IPV4_CONFIG),
            Some(vec![ip::Method::Auto.code()])
        );

        // Read-only properties have no arm and are refused rather than
        // silently dropped.
        for read_only in [
            prop::WIFI_SCAN_RESULTS,
            prop::WIFI_LINK,
            prop::WIFI_RSSI,
            prop::WIFI_MAC,
            prop::BLE_ADDRESS,
            prop::IPV4_STATE,
            prop::IPV6_STATE,
            prop::IPV4_ADDRESS,
            prop::IPV6_ADDRESSES,
            prop::IP_RESOLVERS,
            // The table is edited by insert and remove, never written
            // whole: a host cannot read a credential back to restate it.
            prop::WIFI_NETWORKS,
        ] {
            assert!(
                ulcp_dirty_writes(desired.clone(), vec![read_only]).is_err(),
                "property {read_only} must not be writable through the dirty set"
            );
        }
    }

    #[test]
    fn a_static_address_the_device_would_refuse_never_leaves_the_phone() {
        let with_config = |config| UlcpDevicePropertiesRecord {
            ipv4_config: Some(config),
            ..UlcpDevicePropertiesRecord::default()
        };
        let good = UlcpIpConfigRecord {
            method: ip::Method::Static.code(),
            address: vec![192, 168, 1, 40],
            prefix: 24,
            gateway: vec![192, 168, 1, 1],
        };
        assert!(ulcp_dirty_writes(with_config(good.clone()), vec![prop::IPV4_CONFIG]).is_ok());
        // One rejected write abandons everything after it in the batch,
        // so an address the operator mistyped is caught here.
        let link_local = UlcpIpConfigRecord {
            address: vec![169, 254, 1, 1],
            ..good.clone()
        };
        assert!(ulcp_dirty_writes(with_config(link_local), vec![prop::IPV4_CONFIG]).is_err());
        let bad_prefix = UlcpIpConfigRecord {
            prefix: 33,
            ..good.clone()
        };
        assert!(ulcp_dirty_writes(with_config(bad_prefix), vec![prop::IPV4_CONFIG]).is_err());
        let short = UlcpIpConfigRecord {
            address: vec![192, 168, 1],
            ..good
        };
        assert!(ulcp_dirty_writes(with_config(short), vec![prop::IPV4_CONFIG]).is_err());
        // A resolver that is not a unicast host is refused the same way.
        assert!(
            ulcp_dirty_writes(
                UlcpDevicePropertiesRecord {
                    ip_dns: Some(vec![vec![127, 0, 0, 1]]),
                    ..UlcpDevicePropertiesRecord::default()
                },
                vec![prop::IP_DNS]
            )
            .is_err()
        );
    }

    #[test]
    fn a_network_item_is_validated_before_it_is_built() {
        // The one path a Wi-Fi credential takes across the boundary.
        let item = ulcp_wifi_network_item(
            b"home".to_vec(),
            wifi::SecurityMode::Wpa2.code(),
            false,
            true,
            b"correct horse".to_vec(),
        )
        .unwrap();
        let decoded = wifi::NetworkEntry::decode(&item).unwrap();
        assert_eq!(decoded.ssid, b"home");
        assert_eq!(decoded.credential, b"correct horse");

        // Too short for WPA2, which the device would refuse.
        assert!(
            ulcp_wifi_network_item(
                b"home".to_vec(),
                wifi::SecurityMode::Wpa2.code(),
                false,
                true,
                b"short".to_vec()
            )
            .is_err()
        );
        // Open takes no credential.
        assert!(
            ulcp_wifi_network_item(
                b"home".to_vec(),
                wifi::SecurityMode::Open.code(),
                false,
                true,
                b"unexpected".to_vec()
            )
            .is_err()
        );
        assert!(
            ulcp_wifi_network_item(
                b"home".to_vec(),
                wifi::SecurityMode::Open.code(),
                false,
                true,
                Vec::new()
            )
            .is_ok()
        );
        // An enterprise mode has no credential form here at all.
        assert!(
            ulcp_wifi_network_item(
                b"home".to_vec(),
                wifi::SecurityMode::Wpa2Ent.code(),
                false,
                true,
                Vec::new()
            )
            .is_err()
        );
        // An empty SSID could be stored and never selected.
        assert!(
            ulcp_wifi_network_item(
                Vec::new(),
                wifi::SecurityMode::Open.code(),
                false,
                true,
                Vec::new()
            )
            .is_err()
        );
    }

    #[test]
    fn a_scan_insert_reduces_the_way_a_whole_table_does() {
        let mut item = [0u8; wifi::SCAN_RESULT_MAX_LEN];
        let len = wifi::ScanResult {
            modes: wifi::SecurityMode::Wpa2.bit(),
            frequency_mhz: 2462,
            rssi_dbm: -40,
            bssid: [6, 5, 4, 3, 2, 1],
            ssid: b"cafe",
        }
        .encode(&mut item)
        .unwrap();

        let from_insert = inspect_ulcp_wifi_scan_result(item[..len].to_vec()).unwrap();

        let mut table = vec![0u8; len + 4];
        let table_len = items::encode_prefixed_item(&item[..len], &mut table).unwrap();
        table.truncate(table_len);
        let from_table = inspect_ulcp_properties(vec![response(prop::WIFI_SCAN_RESULTS, &table)])
            .wifi_scan_results
            .unwrap();

        assert_eq!(vec![from_insert], from_table, "one item, two carriers");
    }

    #[test]
    fn motion_wake_property_reads_and_writes_as_a_bool() {
        let key = prop::DISPLAY_MOTION_WAKE_ENABLED;
        assert_eq!(ulcp_managed_property_ids().display_motion_wake_enabled, key);
        let value = inspect_ulcp_properties(vec![response(key, &[1])]);
        assert_eq!(value.display_motion_wake_enabled, Some(true));
        assert_eq!(
            dirty(
                UlcpDevicePropertiesRecord {
                    display_motion_wake_enabled: Some(false),
                    ..Default::default()
                },
                &[key]
            )
            .unwrap(),
            vec![(key, vec![0])]
        );
    }

    /// Bluetooth has one capability, so the screen asks for everything it
    /// could show and lets the device refuse what it does not have. What
    /// the caps list decides is only whether there is a screen at all.
    #[test]
    fn the_bluetooth_screen_asks_for_everything_and_lets_the_device_refuse() {
        let expected = vec![
            prop::BLE_ENABLED,
            prop::BLE_BOND_COUNT,
            prop::BLE_LINK,
            prop::BLE_PAIRING,
            prop::BLE_ADDRESS,
        ];
        assert_eq!(
            ulcp_category_properties(UlcpManageCategory::Bluetooth, managed_capabilities())
                .unwrap(),
            expected
        );
        assert_eq!(
            ulcp_category_properties(
                UlcpManageCategory::Bluetooth,
                encoded_capabilities(&[cap::BLE])
            )
            .unwrap(),
            expected,
            "CAP_BLE alone asks the same questions; the answers differ"
        );
        assert!(
            ulcp_category_properties(UlcpManageCategory::Bluetooth, encoded_capabilities(&[]))
                .unwrap()
                .is_empty(),
            "a device with no Bluetooth has no screen at all"
        );
    }

    /// The count and the link report what the transport holds and is
    /// doing, and neither is ever written back; only the toggle is
    /// editable.
    #[test]
    fn the_bond_count_is_read_but_never_written() {
        let record = inspect_ulcp_properties(vec![
            response(prop::BLE_ENABLED, &[1]),
            response(prop::BLE_BOND_COUNT, &[3]),
            response(prop::BLE_LINK, &[2]),
            response(prop::BLE_PAIRING, &[1]),
            response(prop::BLE_ADDRESS, &[1, 0xC2, 0x55, 0x4D, 0x53, 0x48, 0x01]),
        ]);
        assert_eq!(
            record.ble_address,
            Some(vec![0xC2, 0x55, 0x4D, 0x53, 0x48, 0x01])
        );
        assert_eq!(record.ble_enabled, Some(true));
        assert_eq!(record.ble_bond_count, Some(3));
        assert_eq!(record.ble_link, Some(2));
        assert_eq!(record.ble_pairing, Some(true));

        // A device that answered the toggle but not the rest is a device
        // with a transport it does not manage, and the record says which
        // questions went unanswered rather than inventing zeroes.
        let partial = inspect_ulcp_properties(vec![response(prop::BLE_ENABLED, &[1])]);
        assert_eq!(partial.ble_bond_count, None);
        assert_eq!(partial.ble_link, None);
        assert_eq!(partial.ble_address, None);

        assert_eq!(
            dirty(
                UlcpDevicePropertiesRecord {
                    ble_enabled: Some(false),
                    ble_bond_count: Some(3),
                    ..Default::default()
                },
                &[prop::BLE_ENABLED],
            )
            .unwrap(),
            vec![(prop::BLE_ENABLED, vec![0])]
        );
        assert_eq!(
            dirty(
                UlcpDevicePropertiesRecord {
                    ble_pairing: Some(false),
                    ..Default::default()
                },
                &[prop::BLE_PAIRING],
            )
            .unwrap(),
            vec![(prop::BLE_PAIRING, vec![0])],
            "the window is a toggle, closable from the same switch that opens it"
        );
        assert!(
            dirty(
                UlcpDevicePropertiesRecord {
                    ble_bond_count: Some(0),
                    ..Default::default()
                },
                &[prop::BLE_BOND_COUNT],
            )
            .is_err(),
            "the count is not a way to forget a host"
        );
    }

    #[test]
    fn a_category_asks_only_for_its_own_screen() {
        let caps = managed_capabilities();
        let radio = ulcp_category_properties(UlcpManageCategory::Radio, caps.clone()).unwrap();
        assert_eq!(
            radio,
            vec![
                prop::PHY_ENABLED,
                prop::PHY_FREQ,
                prop::PHY_TX_POWER,
                prop::PHY_LORA_BW,
                prop::PHY_LORA_SF,
                prop::PHY_LORA_CR,
                prop::PHY_DUTY_NOW,
                prop::PHY_DUTY_LIMIT,
                prop::PHY_DUTY_CYCLED_RX,
                prop::PHY_RX_GAIN,
                prop::PHY_RX_GAINS,
            ]
        );
        assert_eq!(
            ulcp_category_properties(UlcpManageCategory::Power, caps).unwrap(),
            [
                vec![prop::BATTERY],
                umsh_ulcp::battery_diagnostics::KEYS.to_vec()
            ]
            .concat(),
            "power reads the snapshot and discovers optional diagnostics together"
        );
    }

    #[test]
    fn the_statistics_screen_is_capability_gated_and_resets_with_zeroes() {
        let mut caps = managed_capabilities();
        caps.extend(encoded_capabilities(&[cap::MESHCORE_FORWARDER]));
        let full = ulcp_category_properties(UlcpManageCategory::Statistics, caps).unwrap();
        assert_eq!(
            full,
            vec![
                prop::STAT_TX_PACKETS,
                prop::STAT_TX_CHANNEL_BUSY,
                prop::STAT_RX_PACKETS,
                prop::STAT_RX_BAD_CRC,
                prop::STAT_RX_NON_UMSH,
                prop::STAT_RX_ACCEPTED,
                prop::PHY_DUTY_NOW,
                prop::UPTIME,
                prop::STAT_RADIO_RESETS,
                prop::PHY_RX_DUTY,
                prop::MAC_REPEATERS_HEARD,
                prop::STAT_FORWARDED,
                prop::STAT_FORWARD_DROPPED,
                prop::STAT_FORWARD_CANCELLED,
                prop::STAT_MESHCORE_SEEN,
                prop::STAT_MESHCORE_FORWARDED_ROUTED,
                prop::STAT_MESHCORE_FORWARDED_FLOOD,
                prop::STAT_MESHCORE_DECLINED,
                prop::RESET_REASON,
                prop::PANIC_MESSAGE,
            ]
        );
        let restart = &[prop::RESET_REASON, prop::PANIC_MESSAGE];
        assert!(
            ulcp_category_properties(
                UlcpManageCategory::Statistics,
                encoded_capabilities(&[cap::DEV_IDENTITY, cap::REPEATER, cap::MESHCORE_FORWARDER])
            )
            .unwrap()
            .is_empty(),
            "duty cycle and uptime do not keep the screen visible without CAP_STATS"
        );
        assert_eq!(
            ulcp_category_properties(
                UlcpManageCategory::Statistics,
                encoded_capabilities(&[cap::STATS])
            )
            .unwrap(),
            [&full[..10], restart].concat(),
            "forwarding counters need CAP_REPEATER, MeshCore ones CAP_MESHCORE_FORWARDER"
        );
        assert_eq!(
            ulcp_category_properties(
                UlcpManageCategory::Statistics,
                encoded_capabilities(&[cap::STATS, cap::DEV_IDENTITY, cap::REPEATER])
            )
            .unwrap(),
            [&full[..14], restart].concat(),
            "MeshCore counters need CAP_MESHCORE_FORWARDER"
        );

        let record = inspect_ulcp_properties(vec![
            response(prop::STAT_TX_PACKETS, &23u32.to_le_bytes()),
            response(prop::STAT_RX_BAD_CRC, &4u32.to_le_bytes()),
            response(prop::PHY_DUTY_NOW, &655u16.to_le_bytes()),
            response(prop::UPTIME, &3600u32.to_le_bytes()),
            response(prop::STAT_RADIO_RESETS, &2u32.to_le_bytes()),
            response(prop::STAT_MESHCORE_SEEN, &120u32.to_le_bytes()),
            response(prop::STAT_MESHCORE_FORWARDED_ROUTED, &7u32.to_le_bytes()),
            response(prop::STAT_MESHCORE_FORWARDED_FLOOD, &31u32.to_le_bytes()),
            response(prop::STAT_MESHCORE_DECLINED, &9u32.to_le_bytes()),
            response(prop::RESET_REASON, b"\x78SysRtcWdt (0x10)\0"),
            response(prop::PANIC_MESSAGE, b"watchdog pc=0x42012345\0"),
        ]);
        assert_eq!(
            record.reset_reason,
            Some(UlcpResetReasonRecord {
                cause: UlcpResetCause::Watchdog,
                detail: Some("SysRtcWdt (0x10)".to_owned()),
            })
        );
        assert_eq!(
            record.panic_message.as_deref(),
            Some("watchdog pc=0x42012345")
        );
        assert_eq!(record.stat_tx_packets, Some(23));
        assert_eq!(record.stat_rx_bad_crc, Some(4));
        assert_eq!(record.duty_cycle_now, Some(655));
        assert_eq!(record.uptime_seconds, Some(3600));
        assert_eq!(record.stat_radio_resets, Some(2));
        assert_eq!(record.stat_meshcore_seen, Some(120));
        assert_eq!(record.stat_meshcore_forwarded_routed, Some(7));
        assert_eq!(record.stat_meshcore_forwarded_flood, Some(31));
        assert_eq!(record.stat_meshcore_declined, Some(9));

        assert_eq!(
            dirty(
                UlcpDevicePropertiesRecord::default(),
                &[
                    prop::STAT_RX_BAD_CRC,
                    prop::STAT_TX_PACKETS,
                    prop::STAT_MESHCORE_SEEN,
                    prop::STAT_MESHCORE_FORWARDED_ROUTED,
                    prop::STAT_MESHCORE_FORWARDED_FLOOD,
                    prop::STAT_MESHCORE_DECLINED,
                    prop::STAT_RADIO_RESETS,
                ],
            )
            .unwrap(),
            vec![
                (prop::STAT_TX_PACKETS, vec![0, 0, 0, 0]),
                (prop::STAT_RX_BAD_CRC, vec![0, 0, 0, 0]),
                (prop::STAT_MESHCORE_SEEN, vec![0, 0, 0, 0]),
                (prop::STAT_MESHCORE_FORWARDED_ROUTED, vec![0, 0, 0, 0]),
                (prop::STAT_MESHCORE_FORWARDED_FLOOD, vec![0, 0, 0, 0]),
                (prop::STAT_MESHCORE_DECLINED, vec![0, 0, 0, 0]),
                (prop::STAT_RADIO_RESETS, vec![0, 0, 0, 0]),
            ],
            "counter reset writes do not require invented desired values"
        );
    }

    /// The bug this pins: an edit to one property must not drag its
    /// neighbors into the write. A device holding a value nobody touched
    /// keeps it because nothing was sent, not because the same value was
    /// sent back—restating it can be refused, and a refusal abandons
    /// the settings someone actually changed.
    #[test]
    fn only_what_was_edited_is_written() {
        let written = dirty(
            UlcpDevicePropertiesRecord {
                gnss_enabled: Some(true),
                gnss_ident_update: Some(false),
                gnss_ident_precision: Some(4),
                gnss_time_trust: Some(true),
                ..Default::default()
            },
            &[prop::GNSS_IDENT_UPDATE],
        )
        .unwrap();
        assert_eq!(
            written,
            vec![(prop::GNSS_IDENT_UPDATE, vec![0])],
            "the other three GNSS settings were not edited, so they do not travel"
        );
    }

    #[test]
    fn a_category_leaves_out_what_the_device_cannot_do() {
        // A repeater with no receiver and no modem knobs.
        let caps = encoded_capabilities(&[cap::REPEATER, cap::IDENT, cap::DEV_IDENTITY]);
        assert_eq!(
            ulcp_category_properties(UlcpManageCategory::Radio, caps.clone()).unwrap(),
            vec![
                prop::PHY_ENABLED,
                prop::PHY_FREQ,
                prop::PHY_TX_POWER,
                prop::PHY_DUTY_CYCLED_RX,
                prop::PHY_RX_GAIN,
                prop::PHY_RX_GAINS,
            ],
            "a device without CAP_PHY_LORA is not asked for a modem profile"
        );
        assert!(
            ulcp_category_properties(UlcpManageCategory::Gnss, caps.clone())
                .unwrap()
                .is_empty(),
            "a device with no receiver has no GNSS screen to fill"
        );
        let identity = ulcp_category_properties(UlcpManageCategory::Identity, caps).unwrap();
        assert!(
            identity.contains(&prop::IDENT_LOCATION),
            "a fixed repeater still has a position to state"
        );
        assert!(
            !identity.contains(&prop::GNSS_IDENT_UPDATE),
            "nothing to auto-update from"
        );
    }

    #[test]
    fn the_card_is_what_survives_between_openings() {
        let card = inspect_ulcp_device_card(vec![
            response(prop::CAPS, &managed_capabilities()),
            response(prop::DEV_VERSION, b"fw-2026.08.01"),
            response(prop::DEV_MODEL, b"T1000-E"),
            response(prop::DEV_NAME, b"Ridge"),
        ])
        .unwrap();
        assert_eq!(card.device_version.as_deref(), Some("fw-2026.08.01"));
        assert_eq!(card.device_model.as_deref(), Some("T1000-E"));
        assert_eq!(card.device_name.as_deref(), Some("Ridge"));
        assert!(card.supports_alert, "the find-my-device button is offered");
        assert!(card.supports_multi, "batched reads are worth trying");
        assert_eq!(
            card.capabilities,
            managed_capabilities(),
            "kept verbatim, to plan later reads against without asking again"
        );
    }

    #[test]
    fn a_card_without_capabilities_is_no_card_at_all() {
        assert!(
            inspect_ulcp_device_card(vec![response(prop::DEV_NAME, b"Ridge")]).is_err(),
            "nothing can be planned against a device that would not say what it is"
        );
    }

    #[test]
    fn a_card_tolerates_a_device_that_names_neither_firmware_nor_model() {
        let card =
            inspect_ulcp_device_card(vec![response(prop::CAPS, &managed_capabilities())]).unwrap();
        assert_eq!(card.device_version, None);
        assert_eq!(card.device_model, None);
        assert!(card.supports_gnss, "the capabilities still read");
    }

    #[test]
    fn a_category_read_says_nothing_about_the_categories_it_did_not_ask_for() {
        let read = inspect_ulcp_properties(vec![
            response(prop::PHY_ENABLED, &[1]),
            response(prop::PHY_FREQ, &906_875u32.to_le_bytes()),
            response(prop::PHY_TX_POWER, &[22]),
            response(prop::PHY_LORA_SF, &[11]),
        ]);
        assert_eq!(read.phy_enabled, Some(true));
        assert_eq!(read.frequency_khz, Some(906_875));
        assert_eq!(read.transmit_power_dbm, Some(22));
        assert_eq!(read.spreading_factor, Some(11));
        assert_eq!(read.device_name, None, "nobody asked");
        assert_eq!(read.repeater_mode, None);
        assert_eq!(read.gnss, None);
    }

    #[test]
    fn an_unreadable_answer_leaves_its_field_absent_rather_than_failing_the_read() {
        let read = inspect_ulcp_properties(vec![
            response(prop::PHY_FREQ, &[0x01, 0x02]),
            response(prop::PHY_TX_POWER, &[17]),
        ]);
        assert_eq!(read.frequency_khz, None, "two octets are not a frequency");
        assert_eq!(
            read.transmit_power_dbm,
            Some(17),
            "one bad answer does not cost the screen the rest"
        );
    }

    #[test]
    fn an_advertised_position_reads_as_a_place() {
        let cell = [0x84, 0x21, 0x9f, 0x40];
        let read = inspect_ulcp_properties(vec![
            response(prop::IDENT_LOCATION, &cell),
            response(prop::IDENT_ALTITUDE, &[0xC8, 0x00]),
        ]);
        assert_eq!(read.ident_location.as_deref(), Some(&cell[..]));
        assert!(read.ident_latitude_deg.is_some());
        assert!(read.ident_longitude_deg.is_some());
        assert_eq!(
            read.ident_location_cell_meters,
            ulcp_location_cell_meters(4),
            "what the four octets actually disclose"
        );
        assert_eq!(
            read.ident_altitude_m,
            Some(200),
            "a padded altitude reads the same as a minimal one"
        );
    }

    #[test]
    fn a_device_advertising_no_position_is_not_a_device_that_was_never_asked() {
        let read = inspect_ulcp_properties(vec![
            response(prop::IDENT_LOCATION, &[]),
            response(prop::IDENT_ALTITUDE, &[]),
        ]);
        assert_eq!(read.ident_location, Some(Vec::new()));
        assert_eq!(read.ident_latitude_deg, None);
        assert_eq!(read.ident_altitude_m, None);
    }

    #[test]
    fn a_place_encodes_to_the_cell_it_reads_back_as() {
        let cell = ulcp_encode_location(37.3382, -121.8863, 5).unwrap();
        assert_eq!(cell.len(), 5, "the precision is the value's length");
        let read = inspect_ulcp_properties(vec![response(prop::IDENT_LOCATION, &cell)]);
        assert!(
            (read.ident_latitude_deg.unwrap() - 37.3382).abs() < 0.01,
            "the cell the point falls in"
        );
        assert!((read.ident_longitude_deg.unwrap() + 121.8863).abs() < 0.01);
    }

    #[test]
    fn a_coordinate_off_the_globe_is_a_typo_rather_than_a_place() {
        assert!(ulcp_encode_location(37.0, 200.0, 5).is_err());
        assert!(ulcp_encode_location(91.0, 0.0, 5).is_err());
        assert!(ulcp_encode_location(37.0, 0.0, 0).is_err());
        assert!(ulcp_encode_location(37.0, 0.0, 8).is_err());
    }

    #[test]
    fn a_negative_altitude_is_an_ordinary_place() {
        let read = inspect_ulcp_properties(vec![response(prop::IDENT_ALTITUDE, &[0x9C])]);
        assert_eq!(read.ident_altitude_m, Some(-100), "Death Valley reads");
    }

    #[test]
    fn a_receiver_readout_needs_the_fix_to_mean_anything() {
        let without = inspect_ulcp_properties(vec![
            response(prop::GNSS_ENABLED, &[1]),
            response(prop::GNSS_SATELLITES, &[7, 9]),
        ]);
        assert_eq!(without.gnss_enabled, Some(true));
        assert_eq!(
            without.gnss, None,
            "satellite counts alone do not say whether there is a position"
        );

        let with = inspect_ulcp_properties(vec![
            response(prop::GNSS_FIX, &[FixKind::ThreeD.code()]),
            response(prop::GNSS_LOCATION, &[0x84, 0x21, 0x9f, 0x40]),
            response(prop::GNSS_ALTITUDE, &1_400i32.to_le_bytes()),
            response(prop::GNSS_SATELLITES, &[7, 9]),
        ]);
        let readout = with.gnss.expect("a fix makes a readout");
        assert_eq!(readout.altitude_m, Some(1_400));
        assert_eq!(readout.satellites_used, 7);
        assert!(readout.latitude_deg.is_some());
    }

    /// The writes a dirty-apply produced, in order.
    fn dirty(
        desired: UlcpDevicePropertiesRecord,
        edited: &[u32],
    ) -> Result<Vec<(u32, Vec<u8>)>, MobileError> {
        Ok(ulcp_dirty_writes(desired, edited.to_vec())?
            .into_iter()
            .map(|write| (write.property_id, write.value))
            .collect())
    }

    #[test]
    fn one_edit_is_one_write() {
        let written = dirty(
            UlcpDevicePropertiesRecord {
                device_name: Some("Saddle".into()),
                // Everything a full read would have filled in, none of
                // which was touched.
                ident_mobile: Some(true),
                repeater_mode: Some(1),
                dev_discoverable: Some(false),
                ..Default::default()
            },
            &[prop::DEV_NAME],
        )
        .unwrap();
        assert_eq!(
            written,
            vec![(prop::DEV_NAME, b"Saddle".to_vec())],
            "the point of the whole design: a rename costs one write"
        );
    }

    #[test]
    fn an_edit_with_nothing_to_write_is_a_caller_mistake() {
        assert!(
            dirty(UlcpDevicePropertiesRecord::default(), &[prop::DEV_NAME]).is_err(),
            "reporting success for an edit that carries no value would be a lie"
        );
    }

    #[test]
    fn a_modem_knob_travels_alone_inside_the_bracket() {
        let written = dirty(
            UlcpDevicePropertiesRecord {
                phy_enabled: Some(true),
                bandwidth_hz: Some(250_000),
                spreading_factor: Some(10),
                coding_rate_denom: Some(5),
                ..Default::default()
            },
            &[prop::PHY_LORA_SF],
        )
        .unwrap();
        let keys: Vec<u32> = written.iter().map(|(key, _)| *key).collect();
        assert_eq!(
            keys,
            vec![prop::PHY_ENABLED, prop::PHY_LORA_SF, prop::PHY_ENABLED],
            "the untouched bandwidth and coding rate stay home"
        );
        assert_eq!(written.first().unwrap().1, vec![0], "the radio goes down");
        assert_eq!(
            written.last().unwrap().1,
            vec![1],
            "and comes back up as it was"
        );
    }

    #[test]
    fn a_radio_left_off_stays_off_after_the_change() {
        let written = dirty(
            UlcpDevicePropertiesRecord {
                phy_enabled: Some(false),
                frequency_khz: Some(915_000),
                ..Default::default()
            },
            &[prop::PHY_FREQ],
        )
        .unwrap();
        assert_eq!(written.first().unwrap(), &(prop::PHY_ENABLED, vec![0]));
        assert_eq!(
            written.last().unwrap(),
            &(prop::PHY_ENABLED, vec![0]),
            "bringing the radio up would be a change nobody asked for"
        );
    }

    #[test]
    fn turning_the_radio_off_is_not_bracketed() {
        let written = dirty(
            UlcpDevicePropertiesRecord {
                phy_enabled: Some(false),
                ..Default::default()
            },
            &[prop::PHY_ENABLED],
        )
        .unwrap();
        assert_eq!(
            written,
            vec![(prop::PHY_ENABLED, vec![0])],
            "nothing is transmitting under a parameter that moved"
        );
    }

    #[test]
    fn an_altitude_takes_no_more_octets_than_it_needs() {
        for (meters, expected) in [
            (100i32, vec![0x64]),
            (-100, vec![0x9C]),
            (200, vec![0xC8, 0x00]),
            (-200, vec![0x38, 0xFF]),
            (100_000, vec![0xA0, 0x86, 0x01]),
            (-100_000, vec![0x60, 0x79, 0xFE]),
        ] {
            let written = dirty(
                UlcpDevicePropertiesRecord {
                    ident_altitude_m: Some(meters),
                    ..Default::default()
                },
                &[prop::IDENT_ALTITUDE],
            )
            .unwrap();
            assert_eq!(
                written,
                vec![(prop::IDENT_ALTITUDE, expected)],
                "{meters} m"
            );
        }
    }

    #[test]
    fn clearing_a_position_writes_the_clearing() {
        let written = dirty(
            UlcpDevicePropertiesRecord {
                ident_location: None,
                ident_altitude_m: None,
                ..Default::default()
            },
            &[prop::IDENT_LOCATION, prop::IDENT_ALTITUDE],
        )
        .unwrap();
        assert_eq!(
            written,
            vec![
                (prop::IDENT_LOCATION, Vec::new()),
                (prop::IDENT_ALTITUDE, Vec::new()),
            ],
            "an empty value is how a device is told it has no position"
        );
    }

    #[test]
    fn a_position_finer_than_the_encoding_allows_is_refused_here() {
        assert!(
            dirty(
                UlcpDevicePropertiesRecord {
                    ident_location: Some(vec![0; 8]),
                    ..Default::default()
                },
                &[prop::IDENT_LOCATION],
            )
            .is_err(),
            "the device would refuse it, costing a round trip that could only fail"
        );
    }

    #[test]
    fn a_read_only_property_is_not_something_to_apply() {
        assert!(
            dirty(
                UlcpDevicePropertiesRecord {
                    duty_cycle_now: Some(12),
                    ..Default::default()
                },
                &[prop::PHY_DUTY_NOW],
            )
            .is_err(),
            "a device's own report of its past hour is not the phone's to state"
        );
    }

    #[test]
    fn a_forwarding_policy_edit_travels_alone() {
        let written = dirty(
            UlcpDevicePropertiesRecord {
                repeater_mode: Some(1),
                repeater_regions: Some(vec!["SJC".into()]),
                repeater_default_region: None,
                repeater_min_rssi_dbm: Some(-115),
                repeater_min_snr_db: None,
                ..Default::default()
            },
            &[prop::MAC_REPEATER_MIN_RSSI, prop::MAC_REPEATER_REGIONS],
        )
        .unwrap();
        assert_eq!(
            written.iter().map(|(key, _)| *key).collect::<Vec<_>>(),
            vec![prop::MAC_REPEATER_REGIONS, prop::MAC_REPEATER_MIN_RSSI],
            "the three untouched policy settings stay home"
        );
        assert_eq!(
            written[0].1,
            vec![3, b'S', b'J', b'C'],
            "regions pack the same way they do over the local link"
        );
    }

    // ─── Local management operations ─────────────────────────────────

    #[test]
    fn battery_diagnostics_decode_compact_padded_empty_and_invalid_values() {
        use UlcpBatteryDiagnosticValue as V;
        for (key, bytes, expected) in [
            (
                prop::BATTERY_CURRENT,
                vec![0x9c],
                V::Current { milliamps: -100 },
            ),
            (
                prop::BATTERY_CURRENT,
                vec![0x38, 0xff],
                V::Current { milliamps: -200 },
            ),
            (
                prop::BATTERY_CURRENT,
                vec![0x9c, 0xff, 0xff, 0xff],
                V::Current { milliamps: -100 },
            ),
            (prop::BATTERY_CURRENT, vec![0], V::Current { milliamps: 0 }),
            (
                prop::BATTERY_DESIGN_CAPACITY,
                vec![0xdc, 5],
                V::Unsigned { value: 1500 },
            ),
            (
                prop::BATTERY_REMAINING_CAPACITY,
                vec![0, 0, 0, 0],
                V::Unsigned { value: 0 },
            ),
            (prop::BATTERY_FULL_CAPACITY, vec![], V::Unavailable),
            (
                prop::BATTERY_EXT_POWER_PRESENT,
                vec![0],
                V::Boolean { value: false },
            ),
            (prop::BATTERY_PRESENT, vec![1], V::Boolean { value: true }),
            (
                prop::BATTERY_GAUGE_FULL,
                vec![0],
                V::Boolean { value: false },
            ),
            (
                prop::BATTERY_GAUGE_INITIALIZED,
                vec![1],
                V::Boolean { value: true },
            ),
            (
                prop::BATTERY_GAUGE_SMOOTHING,
                vec![0],
                V::Boolean { value: false },
            ),
            (
                prop::BATTERY_CHARGE_VOLTAGE_REQUEST,
                vec![0, 0x68, 0x10],
                V::Voltage { millivolts: 4200 },
            ),
            (prop::BATTERY_CHARGE_VOLTAGE_REQUEST, vec![1], V::Maximum),
            (
                prop::BATTERY_GAUGE_FORMAT,
                vec![99],
                V::GaugeFormat { value: 99 },
            ),
            (
                prop::BATTERY_GAUGE_STATUS,
                vec![0x28, 0x40],
                V::Unsigned { value: 0x4028 },
            ),
            (
                prop::BATTERY_GAUGE_OPERATION_STATUS,
                vec![0xa6],
                V::Unsigned { value: 0xa6 },
            ),
        ] {
            assert_eq!(
                inspect_ulcp_battery_diagnostic(key, bytes).unwrap(),
                expected
            );
        }
        for (key, bytes) in [
            (prop::BATTERY_CURRENT, vec![0; 5]),
            (prop::BATTERY_PRESENT, vec![2]),
            (prop::BATTERY_GAUGE_FORMAT, vec![0]),
            (prop::BATTERY_CHARGE_VOLTAGE_REQUEST, vec![1, 0]),
            (prop::BATTERY, vec![]),
        ] {
            assert!(inspect_ulcp_battery_diagnostic(key, bytes).is_err());
        }
        assert!(
            ulcp_category_properties(UlcpManageCategory::Power, encoded_capabilities(&[]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn sensor_read_is_one_multi_get_without_capability_hint() {
        for (temperatures, names) in [
            (
                vec![0xa5, 0x0b, 0xff, 0xff],
                Some(b"\x03MCU\x04LoRa".to_vec()),
            ),
            (vec![], Some(vec![])),
            (vec![0xa5, 0x0b], None),
        ] {
            let session = MobileUlcpSession::new();
            attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
            let keys = vec![
                prop::ILLUMINANCE,
                prop::TEMPERATURES,
                prop::TEMPERATURE_NAMES,
            ];
            let start = session.begin_property_fetch(keys.clone()).unwrap();
            let [request] = start.outbound_frames.as_slice() else {
                panic!("every sensor property in one request");
            };
            let (tid, asked) = multi_get_request(request);
            assert_eq!(asked, keys);
            let lux = 320_000u32.to_le_bytes();
            let mut bytes = [0; 100];
            let mut response = frame::prop_are(&mut bytes, tid).unwrap();
            response.write_entry(prop::ILLUMINANCE, &lux).unwrap();
            response
                .write_entry(prop::TEMPERATURES, &temperatures)
                .unwrap();
            if let Some(names) = &names {
                response
                    .write_entry(prop::TEMPERATURE_NAMES, names)
                    .unwrap();
            } else {
                response
                    .write_status_entry(umsh_ulcp::Status::FAILURE)
                    .unwrap();
            }
            let used = response.finish();
            let done = session.consume(bytes[..used].to_vec()).unwrap();
            assert!(done.outbound_frames.is_empty());
            let answers = done.management_event.unwrap().answers;
            assert_eq!(
                answers.iter().map(|a| a.property_id).collect::<Vec<_>>(),
                keys
            );
            assert_eq!(answers[0].value, Some(lux.to_vec()));
            assert_eq!(answers[1].value, Some(temperatures));
            assert_eq!(answers[2].value, names);
            assert_eq!(
                answers[2].status_code,
                names.is_none().then_some(umsh_ulcp::Status::FAILURE.0)
            );
        }
    }

    #[test]
    fn temperature_short_multi_response_only_retries_names() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        let start = session
            .begin_property_fetch(vec![prop::TEMPERATURES, prop::TEMPERATURE_NAMES])
            .unwrap();
        let request = Frame::parse(&start.outbound_frames[0]).unwrap();
        let mut bytes = [0; 40];
        let mut response = frame::prop_are(&mut bytes, request.header.tid()).unwrap();
        response
            .write_entry(prop::TEMPERATURES, &[0xa5, 0x0b])
            .unwrap();
        let used = response.finish();
        let more = session.consume(bytes[..used].to_vec()).unwrap();
        assert!(more.management_event.is_none());
        assert_eq!(more.outbound_frames.len(), 1);
        let (tid, key) = property_request(&more.outbound_frames[0]);
        assert_eq!(key, prop::TEMPERATURE_NAMES);
        let done = session
            .consume(property_response(tid, prop::TEMPERATURE_NAMES, b"\x03MCU"))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        let answers = done.management_event.unwrap().answers;
        assert_eq!(answers.len(), 2);
        assert_eq!(answers[0].value, Some(vec![0xa5, 0x0b]));
        assert_eq!(answers[1].value, Some(b"\x03MCU".to_vec()));
    }

    fn battery_multi_session() -> Arc<MobileUlcpSession> {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);
        {
            let mut state = session.inner.lock().unwrap();
            let response = state.responses.get_mut(&prop::CAPS).unwrap();
            let mut caps = decode_capabilities(&response.value);
            caps.extend([cap::CMD_MULTI, cap::BATTERY]);
            caps.sort_unstable();
            caps.dedup();
            response.value = encoded_capabilities(&caps);
        }
        session
    }

    #[test]
    fn battery_diagnostics_local_multi_preserves_statuses_empty_and_snapshot() {
        let session = battery_multi_session();
        let keys = vec![
            prop::BATTERY,
            prop::BATTERY_CURRENT,
            prop::BATTERY_FULL_CAPACITY,
            prop::BATTERY_GAUGE_STATUS,
            prop::BATTERY_DESIGN_CAPACITY,
        ];
        let start = session.begin_property_fetch(keys.clone()).unwrap();
        assert_eq!(start.outbound_frames.len(), 1);
        let request = Frame::parse(&start.outbound_frames[0]).unwrap();
        assert_eq!(request.command(), Some(Cmd::PropMultiGet));
        let mut bytes = [0; 100];
        let mut response = frame::prop_are(&mut bytes, request.header.tid()).unwrap();
        response.write_entry(prop::BATTERY, &[2, 95]).unwrap();
        response
            .write_entry(prop::BATTERY_CURRENT, &[0x9c])
            .unwrap();
        response
            .write_entry(prop::BATTERY_FULL_CAPACITY, &[])
            .unwrap();
        response
            .write_status_entry(umsh_ulcp::Status::FAILURE)
            .unwrap();
        response
            .write_status_entry(umsh_ulcp::Status::PROP_NOT_FOUND)
            .unwrap();
        let used = response.finish();
        let done = session.consume(bytes[..used].to_vec()).unwrap();
        assert_eq!(done.snapshot.battery.unwrap().percentage, Some(95));
        let answers = done.management_event.unwrap().answers;
        assert_eq!(
            answers.iter().map(|a| a.property_id).collect::<Vec<_>>(),
            keys
        );
        assert_eq!(answers[1].value, Some(vec![0x9c]));
        assert_eq!(answers[2].value, Some(vec![]));
        assert_eq!(answers[3].status_code, Some(umsh_ulcp::Status::FAILURE.0));
        assert_eq!(
            answers[4].status_code,
            Some(umsh_ulcp::Status::PROP_NOT_FOUND.0)
        );
        assert!(
            session
                .begin_property_fetch(vec![prop::BATTERY_CURRENT])
                .is_ok()
        );
    }

    #[test]
    fn battery_diagnostics_multi_keeps_what_matched_and_retries_the_rest() {
        let session = battery_multi_session();
        let start = session
            .begin_property_fetch(vec![prop::BATTERY_CURRENT, prop::BATTERY_PRESENT])
            .unwrap();
        let request = Frame::parse(&start.outbound_frames[0]).unwrap();
        let mut bytes = [0; 40];
        // The first position is answered; the second names a property
        // that was never asked for there. The read stops at it, keeps the
        // first, and asks for the rest again.
        let mut misplaced = frame::prop_are(&mut bytes, request.header.tid()).unwrap();
        misplaced.write_entry(prop::BATTERY_CURRENT, &[0]).unwrap();
        misplaced.write_entry(prop::BATTERY, &[2, 95]).unwrap();
        let used = misplaced.finish();
        let more = session.consume(bytes[..used].to_vec()).unwrap();
        assert!(more.management_event.is_none());
        assert_eq!(more.outbound_frames.len(), 1);
        let (tid, key) = property_request(&more.outbound_frames[0]);
        assert_eq!(key, prop::BATTERY_PRESENT);
        let answers = session
            .consume(property_response(tid, prop::BATTERY_PRESENT, &[1]))
            .unwrap()
            .management_event
            .unwrap()
            .answers;
        assert_eq!(
            answers.iter().map(|a| a.property_id).collect::<Vec<_>>(),
            vec![prop::BATTERY_CURRENT, prop::BATTERY_PRESENT]
        );
    }

    /// An answer that reaches no key at all would be asked for forever—
    /// as one would be whose first value alone overflows a reply—so the
    /// first key goes on its own and the rest stay batched.
    #[test]
    fn a_multi_get_that_answers_nothing_asks_its_first_key_alone() {
        let session = battery_multi_session();
        let keys = vec![
            prop::BATTERY_CURRENT,
            prop::BATTERY_PRESENT,
            prop::BATTERY_DESIGN_CAPACITY,
        ];
        let start = session.begin_property_fetch(keys.clone()).unwrap();
        let (tid, _) = multi_get_request(&start.outbound_frames[0]);
        let mut bytes = [0; 40];
        let mut bad = frame::prop_are(&mut bytes, tid).unwrap();
        bad.write_entry(prop::BATTERY_PRESENT, &[1]).unwrap();
        let used = bad.finish();
        let split = session.consume(bytes[..used].to_vec()).unwrap();
        let [alone, rest] = split.outbound_frames.as_slice() else {
            panic!("the first key alone and the rest together");
        };
        assert_eq!(property_request(alone).1, keys[0]);
        assert_eq!(multi_get_request(rest).1, keys[1..]);
    }

    /// Every device takes a multi-get, so one declined whole is that
    /// status for every key rather than a reason to ask one at a time.
    #[test]
    fn a_multi_get_declined_whole_is_that_status_for_every_key() {
        let session = battery_multi_session();
        let keys = vec![prop::BATTERY_CURRENT, prop::BATTERY_DESIGN_CAPACITY];
        let start = session.begin_property_fetch(keys.clone()).unwrap();
        let (tid, _) = multi_get_request(&start.outbound_frames[0]);
        let done = session
            .consume(property_response(
                tid,
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::BUSY.0 as u8],
            ))
            .unwrap();
        assert!(done.outbound_frames.is_empty());
        let answers = done.management_event.unwrap().answers;
        assert_eq!(
            answers.iter().map(|a| a.property_id).collect::<Vec<_>>(),
            keys
        );
        assert!(
            answers
                .iter()
                .all(|a| a.status_code == Some(umsh_ulcp::Status::BUSY.0))
        );
    }

    /// A `CMD_PROP_SET` request, decoded.
    fn set_request(bytes: &[u8]) -> (u8, u32, Vec<u8>) {
        let parsed = Frame::parse(bytes).unwrap();
        assert_eq!(parsed.command(), Some(Cmd::PropSet));
        let payload = PropPayload::parse(parsed.payload).unwrap();
        (parsed.header.tid(), payload.key, payload.value.to_vec())
    }

    #[test]
    fn local_fetch_reports_values_and_refusals_alike() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let update = session
            .begin_property_fetch(vec![prop::DEV_NAME, prop::GNSS_ENABLED])
            .unwrap();
        let [request] = update.outbound_frames.as_slice() else {
            panic!("both properties in one request");
        };
        let (tid, keys) = multi_get_request(request);
        assert_eq!(keys, [prop::DEV_NAME, prop::GNSS_ENABLED]);

        // The device has no receiver, so it refuses the second property.
        let mut bytes = vec![0; MAX_FRAME];
        let mut reply = frame::prop_are(&mut bytes, tid).unwrap();
        reply.write_entry(prop::DEV_NAME, b"Ridge").unwrap();
        reply
            .write_status_entry(umsh_ulcp::Status::PROP_NOT_FOUND)
            .unwrap();
        let used = reply.finish();
        let done = session.consume(bytes[..used].to_vec()).unwrap();
        let event = done.management_event.expect("both answers are in");
        assert_eq!(
            event.answers,
            vec![
                MobileMeshManagementAnswerRecord {
                    property_id: prop::DEV_NAME,
                    value: Some(b"Ridge".to_vec()),
                    status_code: None,
                    refusal: refusal(None),
                },
                MobileMeshManagementAnswerRecord {
                    property_id: prop::GNSS_ENABLED,
                    value: None,
                    status_code: Some(umsh_ulcp::Status::PROP_NOT_FOUND.0),
                    refusal: refusal(Some(umsh_ulcp::Status::PROP_NOT_FOUND.0)),
                },
            ],
            "a refusal is that property's answer, not the operation's failure"
        );
        assert_eq!(event.status_code, None);
        assert_eq!(
            done.snapshot.device_name.as_deref(),
            Some("Ridge"),
            "what a fetch learns, the session snapshot learns too"
        );
    }

    /// Nine properties a screen might ask for together.
    fn nine_properties() -> Vec<u32> {
        vec![
            prop::DEV_NAME,
            prop::PHY_ENABLED,
            prop::PHY_FREQ,
            prop::PHY_TX_POWER,
            prop::IDENT_MOBILE,
            prop::DEV_DISCOVERABLE,
            prop::MAC_REPEATER_MODE,
            prop::DEV_PEERS,
            prop::DEV_ADMINS,
        ]
    }

    #[test]
    fn local_fetch_asks_once_and_continues_where_the_reply_ran_out() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let properties = nine_properties();
        let update = session.begin_property_fetch(properties.clone()).unwrap();
        let [request] = update.outbound_frames.as_slice() else {
            panic!("every property in one request");
        };
        let (tid, keys) = multi_get_request(request);
        assert_eq!(keys, properties);

        // The reply has room for six; the other three are asked for again.
        let more = session
            .consume(multi_get_response(tid, &keys[..6], commissionable_value))
            .unwrap();
        assert!(more.management_event.is_none());
        let [request] = more.outbound_frames.as_slice() else {
            panic!("the rest in one request");
        };
        let (tid, rest) = multi_get_request(request);
        assert_eq!(rest, properties[6..]);
        let done = session
            .consume(multi_get_response(tid, &rest, commissionable_value))
            .unwrap();
        let event = done.management_event.expect("all nine answered");
        assert_eq!(
            event
                .answers
                .iter()
                .map(|a| a.property_id)
                .collect::<Vec<_>>(),
            properties
        );
    }

    #[test]
    fn local_fetch_asks_in_batches_bounded_by_the_transaction_space() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        // More than a round of batches can carry, in property numbers
        // nothing has been assigned.
        let properties: Vec<u32> = (10_000..10_120).collect();
        let anything = |property| (property, vec![0]);
        let update = session.begin_property_fetch(properties.clone()).unwrap();
        assert_eq!(
            update.outbound_frames.len(),
            usize::from(frame::TID_MAX),
            "a round asks for no more than the transaction space holds"
        );
        let first: Vec<u32> = update
            .outbound_frames
            .iter()
            .flat_map(|request| requested_keys(request))
            .collect();
        assert_eq!(
            first,
            properties[..usize::from(frame::TID_MAX) * MULTI_GET_BATCH]
        );

        let second = answer_requests(&session, update.outbound_frames, anything);
        assert!(second.management_event.is_none());
        let [request] = second.outbound_frames.as_slice() else {
            panic!("what is left in one request");
        };
        assert_eq!(multi_get_request(request).1, properties[first.len()..]);
        let done = answer_requests(&session, second.outbound_frames, anything);
        let event = done.management_event.expect("all answered");
        assert_eq!(event.answers.len(), properties.len());
    }

    #[test]
    fn local_writes_go_out_one_at_a_time_and_survive_a_refusal() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let update = session
            .begin_property_writes(vec![
                MobileMeshPropertyWriteRecord {
                    property_id: prop::DEV_NAME,
                    value: b"Saddle".to_vec(),
                },
                MobileMeshPropertyWriteRecord {
                    property_id: prop::IDENT_MOBILE,
                    value: vec![1],
                },
            ])
            .unwrap();
        assert_eq!(
            update.outbound_frames.len(),
            1,
            "order is load-bearing, so nothing is pipelined"
        );
        let (tid, property, value) = set_request(&update.outbound_frames[0]);
        assert_eq!(
            (property, value.as_slice()),
            (prop::DEV_NAME, &b"Saddle"[..])
        );

        // The device refuses the name; the run continues to the next write.
        let mid = session
            .consume(property_response(
                tid,
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::INVALID_ARGUMENT.0 as u8],
            ))
            .unwrap();
        assert!(mid.management_event.is_none());
        assert_eq!(mid.outbound_frames.len(), 1);
        let (tid, property, value) = set_request(&mid.outbound_frames[0]);
        assert_eq!((property, value), (prop::IDENT_MOBILE, vec![1]));

        let done = session
            .consume(property_response(tid, prop::IDENT_MOBILE, &[1]))
            .unwrap();
        let event = done.management_event.expect("both writes answered");
        assert_eq!(
            event.answers,
            vec![
                MobileMeshManagementAnswerRecord {
                    property_id: prop::DEV_NAME,
                    value: None,
                    status_code: Some(umsh_ulcp::Status::INVALID_ARGUMENT.0),
                    refusal: refusal(Some(umsh_ulcp::Status::INVALID_ARGUMENT.0)),
                },
                MobileMeshManagementAnswerRecord {
                    property_id: prop::IDENT_MOBILE,
                    value: Some(vec![1]),
                    status_code: None,
                    refusal: refusal(None),
                },
            ],
        );
    }

    #[test]
    fn local_save_reports_the_device_status() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let update = session.begin_save().unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let parsed = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(parsed.command(), Some(Cmd::Save));
        let done = session
            .consume(property_response(
                parsed.header.tid(),
                prop::LAST_STATUS,
                &[0],
            ))
            .unwrap();
        let event = done.management_event.expect("the save answered");
        assert!(event.answers.is_empty());
        assert_eq!(event.status_code, Some(0));
    }

    /// An announcement runs as a management operation, so the radio's
    /// answer lands on the completion event as the command's status: a
    /// refusal reaches the screen that asked, the way it does over the
    /// mesh.
    #[test]
    fn local_announce_reports_the_device_status() {
        let session = MobileUlcpSession::new();
        attach_advertising(&session);

        let request = MobileAnnouncementRecord {
            kind: MobileAnnouncementKind::Beacon,
            flood_hops: 5,
            full_source: None,
            short_group_id: Some(vec![0xEE; items::SHORT_GROUP_ID_LEN]),
        };
        let update = session.announce(request).unwrap();
        assert_eq!(update.outbound_frames.len(), 1);
        let parsed = Frame::parse(&update.outbound_frames[0]).unwrap();
        assert_eq!(parsed.command(), Some(Cmd::Announce));
        assert!(
            session.begin_save().is_err(),
            "one local operation at a time, this one included"
        );

        let done = session
            .consume(property_response(
                parsed.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::GROUP_NOT_FOUND.0 as u8],
            ))
            .unwrap();
        let event = done.management_event.expect("the announcement answered");
        assert!(event.answers.is_empty());
        assert_eq!(
            event.status_code,
            Some(umsh_ulcp::Status::GROUP_NOT_FOUND.0)
        );

        // A request the device would refuse never leaves, and leaves
        // nothing in flight behind it.
        let bad = MobileAnnouncementRecord {
            kind: MobileAnnouncementKind::Advertisement,
            flood_hops: 16,
            full_source: None,
            short_group_id: None,
        };
        assert_eq!(
            session.announce(bad).unwrap_err(),
            MobileError::InvalidUlcpFrame
        );
        assert!(
            session.begin_save().is_ok(),
            "the refused request left nothing in flight"
        );
    }

    #[test]
    fn local_save_without_the_capability_is_already_done() {
        let session = MobileUlcpSession::new();
        let capabilities: Vec<u32> = commissionable_capabilities()
            .into_iter()
            .filter(|&capability| capability != cap::SAVE)
            .collect();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        drive_reads(
            &session,
            begin.outbound_frames,
            move |property| match property {
                prop::CAPS => (property, encoded_capabilities(&capabilities)),
                prop::HOST_KEY => (property, vec![0xAA; 32]),
                _ => commissionable_value(property),
            },
        );

        let update = session.begin_save().unwrap();
        assert!(update.outbound_frames.is_empty());
        let event = update
            .management_event
            .expect("nothing to ask, so the operation is already complete");
        assert_eq!(event.status_code, None);
    }

    #[test]
    fn one_local_operation_at_a_time() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let update = session.begin_property_fetch(vec![prop::DEV_NAME]).unwrap();
        assert!(
            session.begin_property_fetch(vec![prop::DEV_NAME]).is_err(),
            "a second operation must wait for the first"
        );
        assert!(session.refresh().is_err(), "so must a refresh");

        let (tid, _) = property_request(&update.outbound_frames[0]);
        let done = session
            .consume(property_response(tid, prop::DEV_NAME, b"Ridge"))
            .unwrap();
        assert!(done.management_event.is_some());
        assert!(
            session.begin_property_fetch(vec![prop::DEV_NAME]).is_ok(),
            "and once it completes, the next may run"
        );
    }

    #[test]
    fn an_unsolicited_value_is_carried_out_verbatim() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let update = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::IDENT_MOBILE,
                &[1],
            ))
            .unwrap();
        assert_eq!(
            update.pushed_properties,
            vec![UlcpPropertyPushRecord {
                property_id: prop::IDENT_MOBILE,
                value: vec![1],
                kind: UlcpPropertyPushKind::Is,
            }],
            "a push reaches whoever caches values by number, not just the snapshot"
        );
    }

    #[test]
    fn a_scan_streams_its_results_as_inserts() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        // The order a scan goes out in: the empty value clears the
        // table, the switch says a scan is running, one insert per
        // access point, and the switch says it finished.
        let cleared = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::WIFI_SCAN_RESULTS,
                &[],
            ))
            .unwrap();
        assert_eq!(cleared.pushed_properties[0].kind, UlcpPropertyPushKind::Is);
        assert!(cleared.pushed_properties[0].value.is_empty());

        let started = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::WIFI_SCANNING,
                &[1],
            ))
            .unwrap();
        assert_eq!(started.pushed_properties[0].value, vec![1]);

        let mut item = [0u8; wifi::SCAN_RESULT_MAX_LEN];
        let len = wifi::ScanResult {
            modes: wifi::SecurityMode::Wpa2.bit(),
            frequency_mhz: 2437,
            rssi_dbm: -55,
            bssid: [1, 2, 3, 4, 5, 6],
            ssid: b"home",
        }
        .encode(&mut item)
        .unwrap();
        let inserted = session
            .consume(notification_frame(
                Cmd::PropInserted,
                prop::WIFI_SCAN_RESULTS,
                &item[..len],
            ))
            .unwrap();
        assert_eq!(
            inserted.pushed_properties,
            vec![UlcpPropertyPushRecord {
                property_id: prop::WIFI_SCAN_RESULTS,
                value: item[..len].to_vec(),
                kind: UlcpPropertyPushKind::Inserted,
            }],
            "an access point heard mid-scan reaches the host as one item"
        );

        let finished = session
            .consume(property_response(
                frame::TID_UNSOLICITED,
                prop::WIFI_SCANNING,
                &[0],
            ))
            .unwrap();
        assert_eq!(finished.pushed_properties[0].value, vec![0]);
    }

    #[test]
    fn an_item_notification_does_not_become_the_whole_value() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let mut item = [0u8; wifi::SCAN_RESULT_MAX_LEN];
        let len = wifi::ScanResult {
            modes: 0,
            frequency_mhz: 5180,
            rssi_dbm: -70,
            bssid: [9, 9, 9, 9, 9, 9],
            ssid: b"",
        }
        .encode(&mut item)
        .unwrap();
        session
            .consume(notification_frame(
                Cmd::PropInserted,
                prop::WIFI_SCAN_RESULTS,
                &item[..len],
            ))
            .unwrap();

        // A later read must not see a table this session assembled out
        // of its own increments: the device reports the whole value.
        let update = session.begin_property_fetch(vec![prop::WIFI_SCAN_RESULTS]);
        assert!(update.is_ok());
    }

    #[test]
    fn a_removed_notification_carries_its_kind() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        let update = session
            .consume(notification_frame(
                Cmd::PropRemoved,
                prop::WIFI_AP_CLIENTS,
                &[1, 2, 3, 4, 5, 6],
            ))
            .unwrap();
        assert_eq!(
            update.pushed_properties[0].kind,
            UlcpPropertyPushKind::Removed,
            "a client leaving is a fact the host wants"
        );
    }

    #[test]
    fn a_lazy_administrative_attach_reads_only_what_attaching_requires() {
        let session = MobileUlcpSession::administrative_lazy();
        let begin = session.begin(None).unwrap();
        let mut asked = Vec::new();
        let mut requests = 0;
        let mut pending = begin.outbound_frames;
        let mut last = None;
        while !pending.is_empty() {
            let update = answer_requests(&session, pending.clone(), |property| match property {
                // Someone else's radio, which an administrative session
                // attaches to anyway.
                prop::HOST_KEY => (property, vec![0xBB; 32]),
                _ => commissionable_value(property),
            });
            requests += pending.len();
            for request in &pending {
                asked.extend(requested_keys(request));
            }
            pending = update.outbound_frames.clone();
            last = Some(update);
        }
        let update = last.unwrap();
        assert_eq!(update.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            asked.len(),
            11,
            "the seven-property preamble and the four the sync reduction insists on"
        );
        assert_eq!(
            requests, 3,
            "the preamble in two requests and the reduction's four in one"
        );
        assert!(
            !asked.contains(&prop::MAC_REPEATER_MODE),
            "the device domain is left to be read on demand"
        );
        // Nor what it calls itself, though what it speaks is known.
        let sync = update
            .snapshot
            .provisioning
            .clone()
            .expect("device described");
        assert_eq!((sync.device_version, sync.device_model), (None, None));
        assert_eq!(
            sync.protocol_version,
            Some(UlcpProtocolVersionRecord { major: 6, minor: 0 })
        );
        assert_eq!(sync.capabilities, commissionable_capabilities());

        // And reading on demand works.
        let fetch = session
            .begin_property_fetch(vec![prop::MAC_REPEATER_MODE])
            .unwrap();
        let (tid, _) = property_request(&fetch.outbound_frames[0]);
        let done = session
            .consume(property_response(tid, prop::MAC_REPEATER_MODE, &[0]))
            .unwrap();
        assert!(done.management_event.is_some());
    }

    #[test]
    fn radio_presets_cross_the_bindings_whole() {
        let presets = ulcp_radio_presets();
        assert_eq!(presets.len(), umsh_ulcp::profiles::VETTED.len());
        assert_eq!(presets[0].id, umsh_ulcp::profiles::DEFAULT.id);

        // Every field of every vetted profile, rather than one profile's
        // numbers written out again. A field dropped or crossed onto the
        // wrong one is what this conversion can get wrong; which entry holds
        // the default, and what it is tuned to, belongs to the profile table.
        for (preset, profile) in presets.iter().zip(umsh_ulcp::profiles::VETTED) {
            assert_eq!(preset.id, profile.id);
            assert_eq!(preset.name, profile.name);
            assert_eq!(preset.frequency_khz, profile.freq_khz);
            assert_eq!(preset.bandwidth_hz, profile.bw_hz);
            assert_eq!(preset.spreading_factor, profile.sf);
            assert_eq!(preset.coding_rate_denom, profile.cr_denom);
            assert_eq!(preset.transmit_power_dbm, profile.tx_power_dbm);
            assert_eq!(preset.duty_cycle_limit, profile.duty_limit);
            assert_eq!(preset.sync_word, profile.sync_word);
            assert_eq!(preset.tx_preamble_symbols, profile.tx_preamble_symbols);
        }

        // A profile with no vetted power crosses as an absent one
        // rather than a zero.
        assert!(
            presets
                .iter()
                .any(|preset| preset.transmit_power_dbm.is_none()),
            "the optional power is reachable from the app"
        );
        assert_eq!(
            ulcp_supported_bandwidths_hz(),
            umsh_ulcp::profiles::SUPPORTED_BANDWIDTHS_HZ
        );
    }

    fn push(session: &MobileUlcpSession, property: u32, value: &[u8]) -> UlcpSessionUpdateRecord {
        session
            .consume(property_response(frame::TID_UNSOLICITED, property, value))
            .unwrap_or_else(|error| panic!("push of property {property} failed: {error:?}"))
    }

    /// A newer minor version is backward compatible by definition, and
    /// octets past the two this session knows are a later revision's.
    #[test]
    fn a_newer_minor_version_attaches() {
        for version in [vec![6, 1], vec![6, 0, 9]] {
            let session = MobileUlcpSession::new();
            let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
            let attached =
                drive_reads(&session, begin.outbound_frames, |property| match property {
                    prop::PROTOCOL_VERSION => (property, version.clone()),
                    prop::HOST_KEY => (property, vec![0xAA; 32]),
                    _ => commissionable_value(property),
                });
            assert_eq!(
                attached.snapshot.phase,
                UlcpSessionPhase::Attached,
                "{version:?}"
            );
        }
    }

    /// Ownership comes from what `PROP_HOST_KEY` answered. A device
    /// advertising host filtering that declines to report a host key is
    /// one without a host domain to claim, not a broken one.
    #[test]
    fn a_host_key_answer_that_disagrees_with_the_capabilities_still_attaches() {
        let session = MobileUlcpSession::new();
        let begin = session.begin(Some(vec![0xAA; 32])).unwrap();
        let attached = drive_reads(&session, begin.outbound_frames, |property| match property {
            prop::HOST_KEY => (
                prop::LAST_STATUS,
                vec![umsh_ulcp::Status::PROP_NOT_FOUND.0 as u8],
            ),
            _ => commissionable_value(property),
        });
        assert_eq!(attached.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            attached.snapshot.host_ownership,
            UlcpHostOwnership::Unsupported
        );
    }

    /// Unsolicited values arrive for the life of the session, and one in a
    /// form this phone cannot read is that one value unknown—never the
    /// session.
    #[test]
    fn an_unreadable_push_is_one_unknown_value_not_a_lost_session() {
        let session = MobileUlcpSession::new();
        attach_commissionable(&session, Some(vec![0xAA; 32]), vec![0xAA; 32]);

        // A charge state newer than this phone: the level still reads.
        let battery = push(&session, prop::BATTERY, &[0b110, 64, 9]);
        assert_eq!(
            battery.snapshot.battery,
            Some(UlcpBatteryRecord {
                percentage: Some(64),
                voltage_mv: None,
                charge_state: None,
            })
        );
        // A snapshot that cannot be read at all is one that knows nothing,
        // never the previous reading carried forward.
        let unreadable = push(&session, prop::BATTERY, &[0b1000]);
        assert_eq!(
            unreadable.snapshot.battery,
            Some(UlcpBatteryRecord {
                percentage: None,
                voltage_mv: None,
                charge_state: None,
            })
        );
        assert_eq!(push(&session, prop::ALERT, &[9]).snapshot.alert, None);
        assert_eq!(
            push(&session, prop::DEV_NAME, &[0xFF, b'R'])
                .snapshot
                .device_name
                .as_deref(),
            Some("\u{FFFD}R")
        );
        let fix = push(&session, prop::GNSS_FIX, &[7]);
        assert_eq!(fix.snapshot.gnss.unwrap().fix, UlcpFixKind::Unknown);

        // A required property pushed in a form the snapshot cannot be
        // built around leaves the snapshot as it was.
        let frequency = push(&session, prop::PHY_FREQ, &[1, 2]);
        assert_eq!(frequency.snapshot.phase, UlcpSessionPhase::Attached);
        assert_eq!(
            frequency.snapshot.provisioning.unwrap().frequency_khz,
            915_000
        );
        // And the cache did not keep it, so the next push still reduces.
        let longer = push(&session, prop::PHY_FREQ, &[0x48, 0xF5, 0x0D, 0x00, 0xEE]);
        assert_eq!(longer.snapshot.provisioning.unwrap().frequency_khz, 914_760);
    }

    /// `PROP_LAST_STATUS` is a PUI optionally followed by a string; the
    /// string is the device's to explain and changes nothing.
    #[test]
    fn a_status_with_a_trailing_string_reads_as_its_status() {
        assert_eq!(inspect_ulcp_status(vec![0x05, b'n', b'o']), Ok(5));

        let session = MobileUlcpSession::new();
        attach_host_keys_capable(&session);
        let update = session
            .reconcile_host_group_keys(vec![vec![0xD8; 32]])
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        let mut value = vec![umsh_ulcp::Status::NOMEM.0 as u8];
        value.extend_from_slice(b"table full");
        let full = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &value,
            ))
            .unwrap();
        assert_eq!(
            full.operation_error.unwrap().kind,
            UlcpOperationFailureKind::Capacity
        );
        assert_eq!(full.snapshot.phase, UlcpSessionPhase::Attached);
    }

    /// Success with no echo is the device doing what it was asked in a
    /// form this session did not predict: a mismatch to read back, not a
    /// failed operation and not a fault in the session.
    #[test]
    fn success_in_place_of_an_echo_is_read_back() {
        let session = MobileUlcpSession::new();
        attach_host_keys_capable(&session);
        let update = session
            .reconcile_host_group_keys(vec![vec![0xD8; 32]])
            .unwrap();
        let request = Frame::parse(&update.outbound_frames[0]).unwrap();
        let ok = session
            .consume(property_response(
                request.header.tid(),
                prop::LAST_STATUS,
                &[umsh_ulcp::Status::OK.0 as u8],
            ))
            .unwrap();
        assert_eq!(ok.operation_error, None);
        assert_eq!(ok.outbound_frames.len(), 1);
        let (tid, reread) = property_request(&ok.outbound_frames[0]);
        assert_eq!(reread, prop::HOST_GROUP_KEYS);
        // Reported once the read-back settles the operation.
        let settled = session
            .consume(property_response(tid, prop::HOST_GROUP_KEYS, &[0x11; 16]))
            .unwrap();
        assert!(settled.mismatched_response.is_some());
        assert_eq!(settled.snapshot.phase, UlcpSessionPhase::Attached);
    }

    #[test]
    fn a_truncated_capability_tail_keeps_the_capabilities_before_it() {
        let mut value = encoded_capabilities(&[cap::SAVE, cap::DEV_NAME]);
        value.push(0x80);
        assert_eq!(decode_capabilities(&value), vec![cap::SAVE, cap::DEV_NAME]);
    }
}
