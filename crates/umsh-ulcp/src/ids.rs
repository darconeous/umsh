//! Property, stream, and capability identifiers, plus protocol
//! constants. The complete allocation is in
//! `docs/protocol-legacy/src/ulcp-index.md`.

/// Protocol version advertised in `PROP_PROTOCOL_VERSION`.
pub const PROTOCOL_MAJOR_VERSION: u8 = 6;
/// Protocol version advertised in `PROP_PROTOCOL_VERSION`.
pub const PROTOCOL_MINOR_VERSION: u8 = 1;

/// Value of `PROP_INTERFACE_TYPE` for this protocol.
pub const INTERFACE_TYPE: u32 = 8;

/// Property identifiers.
pub mod prop {
    /// Optional read-only battery diagnostics (no additional capability).
    pub const BATTERY_CURRENT: u32 = 4944;
    pub const BATTERY_REMAINING_CAPACITY: u32 = 4945;
    pub const BATTERY_FULL_CAPACITY: u32 = 4946;
    pub const BATTERY_DESIGN_CAPACITY: u32 = 4947;
    pub const BATTERY_EXT_POWER_PRESENT: u32 = 4948;
    pub const BATTERY_PRESENT: u32 = 4949;
    pub const BATTERY_GAUGE_FULL: u32 = 4950;
    pub const BATTERY_GAUGE_INITIALIZED: u32 = 4951;
    pub const BATTERY_GAUGE_SMOOTHING: u32 = 4952;
    pub const BATTERY_CHARGE_VOLTAGE_REQUEST: u32 = 4953;
    pub const BATTERY_GAUGE_FORMAT: u32 = 4954;
    pub const BATTERY_GAUGE_STATUS: u32 = 4955;
    pub const BATTERY_GAUGE_OPERATION_STATUS: u32 = 4956;
    /// Optional on-demand chip-specific configuration snapshot; never saved.
    pub const BATTERY_GAUGE_CONFIG: u32 = 4957;
    /// Optional chip-specific live standard-command readings; never saved.
    pub const BATTERY_GAUGE_TELEMETRY: u32 = 4958;

    /// The I2C buses a host may address with `CMD_I2C_TRANSFER` and
    /// `CMD_I2C_SCAN` (`PROP_I2C_BUSES`), one item per bus with its speed,
    /// per-transfer limits, and a display name. Requires `CAP_I2C`.
    pub const I2C_BUSES: u32 = 4960;
    /// The peripherals the firmware's own drivers know to be on those
    /// buses (`PROP_I2C_DEVICES`), so a host can annotate a scan and warn
    /// before writing to a power-management part. Requires `CAP_I2C`.
    pub const I2C_DEVICES: u32 = 4961;

    /// Autonomous bridge-client configuration and live connection status.
    pub const BRIDGE_ENABLED: u32 = 4928;
    pub const BRIDGE_HOST: u32 = 4929;
    pub const BRIDGE_PORT: u32 = 4930;
    pub const BRIDGE_SERVER_KEY: u32 = 4931;
    pub const BRIDGE_LINK: u32 = 4932;
    /// Status of the last operation (`PROP_LAST_STATUS`).
    pub const LAST_STATUS: u32 = 0;
    /// Protocol major/minor version (`PROP_PROTOCOL_VERSION`).
    pub const PROTOCOL_VERSION: u32 = 1;
    /// device firmware version string (`PROP_DEV_VERSION`).
    pub const DEV_VERSION: u32 = 2;
    /// Interface type discriminator (`PROP_INTERFACE_TYPE`).
    pub const INTERFACE_TYPE: u32 = 3;
    /// Hardware model name (`PROP_DEV_MODEL`)—what the board *is*, where
    /// `DEV_VERSION` is what it *runs*. Optional and ungated: a device
    /// that cannot name its own hardware refuses the get.
    pub const DEV_MODEL: u32 = 4;
    /// Supported capability list (`PROP_CAPS`).
    pub const CAPS: u32 = 5;
    /// Seconds since the device booted (`PROP_UPTIME`). Optional and
    /// ungated, like `DEV_MODEL`: a device with no monotonic clock to
    /// answer from refuses the get. Reads next to `LAST_STATUS`, which
    /// says why the device last reset—this says how long ago.
    pub const UPTIME: u32 = 6;
    /// Why the device last started (`PROP_RESET_REASON`): the reset code
    /// `LAST_STATUS` carried at boot, kept for the whole uptime, then
    /// optionally the hardware's own account of the reset as text.
    /// Read-only; only a genuine restart changes it, so a host can read
    /// it at any time without disturbing `LAST_STATUS`. Optional and
    /// ungated.
    pub const RESET_REASON: u32 = 7;
    /// The message the previous boot's firmware recorded as it crashed
    /// (`PROP_PANIC_MESSAGE`)—a panic's text, or where a watchdog found
    /// it stuck—truncated by the device; empty when the last restart was
    /// not a captured crash. Read-only, same lifetime as
    /// `RESET_REASON`. Optional and ungated: a device that cannot capture
    /// one refuses the get.
    pub const PANIC_MESSAGE: u32 = 8;
    /// PHY enabled flag (`PROP_PHY_ENABLED`).
    pub const PHY_ENABLED: u32 = 32;
    /// Frequency in kHz (`PROP_PHY_FREQ`).
    pub const PHY_FREQ: u32 = 35;
    /// TX power in dBm (`PROP_PHY_TX_POWER`).
    pub const PHY_TX_POWER: u32 = 37;
    /// Current RSSI in dBm (`PROP_PHY_RSSI`).
    pub const PHY_RSSI: u32 = 38;
    /// LoRa bandwidth in Hz (`PROP_PHY_LORA_BW`).
    pub const PHY_LORA_BW: u32 = 39;
    /// LoRa spreading factor (`PROP_PHY_LORA_SF`).
    pub const PHY_LORA_SF: u32 = 40;
    /// LoRa coding rate (`PROP_PHY_LORA_CR`).
    pub const PHY_LORA_CR: u32 = 41;
    /// Maximum `STR_PHY_RAW` data size in octets (`PROP_PHY_MTU`).
    pub const PHY_MTU: u32 = 42;
    /// LoRa sync word, SX126x-style 16-bit (`PROP_PHY_LORA_SW`).
    pub const PHY_LORA_SW: u32 = 43;
    /// Maximum frame airtime in milliseconds at the current PHY settings
    /// (`PROP_PHY_T_FRAME`). Read-only, includes the transmit preamble.
    pub const PHY_T_FRAME: u32 = 44;
    /// Whether the radio sleeps between short listening windows
    /// (`PROP_PHY_DUTY_CYCLED_RX`). Always false on one that cannot.
    pub const PHY_DUTY_CYCLED_RX: u32 = 45;
    /// Receive gain in dB (`PROP_PHY_RX_GAIN`): one of the settings in
    /// [`PHY_RX_GAINS`]. Written empty, back to the device's default.
    pub const PHY_RX_GAIN: u32 = 46;
    /// Deliver all received frames, bypassing host receive filtering
    /// (`PROP_MAC_PROMISCUOUS`). Session-scoped.
    pub const MAC_PROMISCUOUS: u32 = 48;
    /// Whether a saved snapshot exists (`PROP_SAVED`).
    pub const SAVED: u32 = 49;
    /// Carry the host on a point-to-point link to the device's own node
    /// instead of the shared medium (`PROP_MAC_BACKHAUL`). Session-scoped.
    pub const MAC_BACKHAUL: u32 = 50;
    /// The attached host receives node messages (`PROP_NODE_MSG_LISTEN`).
    /// Session-scoped, and the host's alone.
    pub const NODE_MSG_LISTEN: u32 = 51;
    /// Device identity public key (`PROP_DEV_KEY`).
    pub const DEV_KEY: u32 = 64;
    /// Device identity private key, write-only (`PROP_DEV_PRIVATE_KEY`).
    pub const DEV_PRIVATE_KEY: u32 = 65;
    /// Device identity group keys (`PROP_DEV_GROUP_KEYS`).
    pub const DEV_GROUP_KEYS: u32 = 66;
    /// Device identity peer list (`PROP_DEV_PEERS`).
    pub const DEV_PEERS: u32 = 67;
    /// Human-readable device name (`PROP_DEV_NAME`).
    pub const DEV_NAME: u32 = 68;
    /// Battery status snapshot (`PROP_BATTERY`).
    pub const BATTERY: u32 = 69;
    /// Whether, and how eagerly, the device identity's on-board MAC
    /// forwards (`PROP_MAC_REPEATER_MODE`)—UINT8, one of
    /// [`repeater_mode`](super::repeater_mode), default off.
    ///
    /// First of the device-behavior settings range (70–95), which is
    /// subdivided as 70–79 repeater and identity, 80–87 advertisement
    /// policy and forwarding state (80–86 allocated, 87 spare), 88–93
    /// positioning, 94–95 environmental sensing (94 illuminance, 95
    /// temperatures). A single-octet identifier is the scarce resource, so
    /// the positioning range holds the enable toggle and the fix telemetry
    /// a host reads and the device announces continually; the
    /// rarely-touched positioning *configuration* lives in the extended
    /// device range alongside `PROP_TIME`. Persisted and device-domain:
    /// unless off, the MAC forwards overheard routable frames and
    /// advertises the `REP` capability bit. The advertised *role* is a
    /// separate matter—see `IDENT_ROLE`.
    pub const MAC_REPEATER_MODE: u32 = 70;
    /// The device identity's complete signed node-identity blob
    /// (`PROP_IDENT`), served through a deferred signing effect.
    pub const IDENT: u32 = 71;
    /// Advertised `ROLE` byte of the device identity (`PROP_IDENT_ROLE`).
    /// Empty means "derive it from what the device is actually doing".
    pub const IDENT_ROLE: u32 = 72;
    /// Whether the device identity advertises the `MOB` capability bit
    /// (`PROP_IDENT_MOBILE`)—mobile versus fixed, which is orthogonal
    /// to tethered versus standalone.
    pub const IDENT_MOBILE: u32 = 73;
    /// Regions the device identity flood-forwards for
    /// (`PROP_MAC_REPEATER_REGIONS`)—multiple-value, each item 1 to 24
    /// octets of UTF-8 naming a region in its string form, empty for
    /// "forward regardless of region code". The device derives the
    /// 2-octet forwarding codes itself; the strings are what it
    /// advertises, since a hash-derived code names nothing.
    pub const MAC_REPEATER_REGIONS: u32 = 74;
    /// Region code inserted into untagged flood packets
    /// (`PROP_MAC_REPEATER_DEFAULT_REGION`)—one 2-octet code, or empty
    /// to never tag.
    pub const MAC_REPEATER_DEFAULT_REGION: u32 = 75;
    /// Minimum received RSSI in dBm for flood forwarding, MeshCore
    /// floods included (`PROP_MAC_REPEATER_MIN_RSSI`)—INT16, or empty
    /// for no threshold.
    pub const MAC_REPEATER_MIN_RSSI: u32 = 76;
    /// Minimum received SNR in whole dB for flood forwarding, MeshCore
    /// floods included (`PROP_MAC_REPEATER_MIN_SNR`)—INT8, or empty for
    /// no threshold.
    pub const MAC_REPEATER_MIN_SNR: u32 = 77;
    /// Whether the device identity answers Identity Requests
    /// (`PROP_DEV_DISCOVERABLE`)—BOOL, default 1. Requires
    /// `CAP_DEV_IDENTITY`.
    pub const DEV_DISCOVERABLE: u32 = 78;
    /// Locate-alert state (`PROP_ALERT`)—what the device is currently
    /// doing to draw attention to where it physically is. Volatile: never
    /// saved, unaffected by `CMD_RST`, `ALERT_NONE` after every reset.
    /// Requires `CAP_ALERT`.
    pub const ALERT: u32 = 79;
    /// Seconds between unsolicited advertisements (`PROP_ADVERT_INTERVAL`)
    ///—UINT32, 0 to send none. An advertisement carries the signed node
    /// identity and goes out with no flood hops and no source route, so it
    /// reaches the neighbours that can hear the device directly and stops
    /// there. The accepted range is [`MIN_AUTO_ANNOUNCE_INTERVAL_S`] to
    /// [`MAX_AUTO_ANNOUNCE_INTERVAL_S`], and the value is a floor rather
    /// than a period: the device scatters each send later by up to a
    /// quarter of it. Requires `CAP_ADVERT`.
    pub const ADVERT_INTERVAL: u32 = 80;
    /// Seconds between unsolicited beacons (`PROP_BEACON_INTERVAL`)—
    /// UINT32, 0 to send none. A beacon carries no payload and goes out
    /// with a flood budget and the trace-route and trace-signal options,
    /// so what it announces is the path back to the device rather than who
    /// the device is. Same range and same scatter as
    /// [`ADVERT_INTERVAL`]. Requires `CAP_ADVERT`.
    pub const BEACON_INTERVAL: u32 = 81;
    /// Whether the device emits one beacon once it comes up
    /// (`PROP_STARTUP_BEACON`)—BOOL, default 1. Requires `CAP_ADVERT`.
    pub const STARTUP_BEACON: u32 = 82;
    /// Location the device identity advertises (`PROP_IDENT_LOCATION`)—
    /// 0–7 octets in the variable-precision interleaved format, empty to
    /// advertise none. The value carries its own precision, so a location
    /// entered by hand needs no separate precision setting.
    ///
    /// This and [`IDENT_ALTITUDE`] are where the advertised identity gets
    /// its position, whether a fix wrote them or an administrator did.
    /// [`GNSS_IDENT_UPDATE`] set, the device writes them itself from each
    /// fix and refuses a write with `STATUS_INVALID_STATE`; cleared, they
    /// are writable and hold whatever they last held. Requires
    /// `CAP_IDENT`, not `CAP_GNSS`—a fixed repeater with no receiver
    /// still has somewhere to be.
    pub const IDENT_LOCATION: u32 = 83;
    /// Altitude the device identity advertises (`PROP_IDENT_ALTITUDE`)—
    /// a minimal-length signed integer (see [`crate::sint`]) of meters
    /// above the WGS-84 ellipsoid, or empty. Advertised only alongside a
    /// location. Same writability rule as [`IDENT_LOCATION`]; requires
    /// `CAP_IDENT`.
    pub const IDENT_ALTITUDE: u32 = 84;
    /// The device identity's signed node-identity blob as a statement to
    /// be kept (`PROP_IDENT_CONTACT`): `IDENT` without the position of a
    /// mobile node, the regions it forwards for, or a nonce. Served
    /// through the same deferred signing effect; requires `CAP_IDENT`.
    pub const IDENT_CONTACT: u32 = 85;
    /// What the device identity's forwarding is doing at the moment
    /// (`PROP_MAC_REPEATER_STATE`)—UINT8, one of
    /// [`repeater_state`](super::repeater_state). Read-only, never saved.
    /// Requires `CAP_REPEATER`.
    pub const MAC_REPEATER_STATE: u32 = 86;
    /// Whether the GNSS receiver is powered (`PROP_GNSS_ENABLED`)—BOOL,
    /// default 0. Off means the lowest power state the receiver reaches;
    /// a board whose receiver RTC is the board's only clock keeps that
    /// domain alive regardless. Requires `CAP_GNSS`.
    pub const GNSS_ENABLED: u32 = 88;
    /// Last position fix (`PROP_GNSS_LOCATION`)—0–7 octets in the
    /// variable-precision interleaved format. Empty means no fix has been
    /// obtained this power cycle. Requires `CAP_GNSS`.
    pub const GNSS_LOCATION: u32 = 89;
    /// Altitude of the last fix (`PROP_GNSS_ALTITUDE`)—`INT32_LE`
    /// meters above the WGS-84 ellipsoid, matching the units of node
    /// identity option 2. Empty when there is no fix. Requires `CAP_GNSS`.
    pub const GNSS_ALTITUDE: u32 = 90;
    /// Fix quality (`PROP_GNSS_FIX`)—`UINT8`, 0 none, 1 two-dimensional,
    /// 2 three-dimensional. Reads 0 while the receiver is disabled.
    /// Requires `CAP_GNSS`.
    pub const GNSS_FIX: u32 = 91;
    /// Estimated horizontal accuracy of the last fix
    /// (`PROP_GNSS_PRECISION`)—`UINT16_LE` decimeters. An estimate
    /// derived from the receiver's dilution of precision, not a measured
    /// error bound. Empty when there is no fix. Requires `CAP_GNSS`.
    pub const GNSS_PRECISION: u32 = 92;
    /// Satellite counts (`PROP_GNSS_SATELLITES`)—`UINT8` satellites used
    /// in the solution, optionally followed by `UINT8` satellites in view.
    /// Reads 0 while the receiver is disabled. Requires `CAP_GNSS`.
    pub const GNSS_SATELLITES: u32 = 93;
    /// Ambient illuminance (`PROP_ILLUMINANCE`)—`UINT32_LE` millilux.
    /// Millilux rather than lux because the interesting region for an
    /// indicator that should not be intrusive at night is below one lux.
    /// Sampled when read; empty when the sensor could not be read. A
    /// board reports its clamped maximum above the sensor's saturation
    /// point rather than extrapolating past it. Requires
    /// `CAP_ILLUMINANCE`.
    pub const ILLUMINANCE: u32 = 94;
    /// Ordered UINT16_LE temperatures in tenths of kelvin; 0xffff is unknown.
    pub const TEMPERATURES: u32 = 95;
    /// Ordered PUI-length-prefixed UTF-8 temperature sensor labels.
    pub const TEMPERATURE_NAMES: u32 = 4876;
    /// Tethered host identity public key (`PROP_HOST_KEY`).
    pub const HOST_KEY: u32 = 96;
    /// Host group keys (`PROP_HOST_GROUP_KEYS`).
    pub const HOST_GROUP_KEYS: u32 = 97;
    /// Host pairwise peer keys (`PROP_HOST_PEER_KEYS`).
    pub const HOST_PEER_KEYS: u32 = 98;
    /// Host receive filter table (`PROP_HOST_RX_FILTERS`).
    pub const HOST_RX_FILTERS: u32 = 99;
    /// Acknowledgment-delegation enable (`PROP_HOST_AUTO_ACK`).
    pub const HOST_AUTO_ACK: u32 = 100;
    /// Frames currently queued (`PROP_HOST_RX_QUEUE_COUNT`).
    pub const HOST_RX_QUEUE_COUNT: u32 = 101;
    /// Inbound queue capacity in frames (`PROP_HOST_RX_QUEUE_CAPACITY`).
    pub const HOST_RX_QUEUE_CAPACITY: u32 = 102;
    /// Cumulative frames dropped from the queue (`PROP_HOST_RX_QUEUE_DROPPED`).
    pub const HOST_RX_QUEUE_DROPPED: u32 = 103;
    /// Groups whose queued frames raise no local receipt cue
    /// (`PROP_HOST_MUTED_GROUPS`): 16-octet short group IDs.
    pub const HOST_MUTED_GROUPS: u32 = 104;
    /// Peers whose queued frames raise no local receipt cue
    /// (`PROP_HOST_MUTED_PEERS`): 32-octet public keys.
    pub const HOST_MUTED_PEERS: u32 = 105;
    /// Transmit duty usage over the past hour (`PROP_PHY_DUTY_NOW`).
    pub const PHY_DUTY_NOW: u32 = 4820;
    /// The share of the past five minutes other transmitters occupied the channel
    /// (`PROP_PHY_RX_DUTY`)—UINT16, on the scale of `PHY_DUTY_NOW`. Counts
    /// the frames this radio received, so it reads low once collisions
    /// are what fills the channel. Read-only.
    pub const PHY_RX_DUTY: u32 = 4821;
    /// Duty-cycle limit (`PROP_PHY_DUTY_LIMIT`).
    pub const PHY_DUTY_LIMIT: u32 = 4822;
    /// The receive-gain settings the device has, in dB, ascending
    /// (`PROP_PHY_RX_GAINS`). Read-only; see [`rx_gain`](crate::rx_gain).
    pub const PHY_RX_GAINS: u32 = 4823;
    /// Frames that reached the air (`PROP_STAT_TX_PACKETS`)—`UINT32_LE`,
    /// counted for every client of the radio, the attached host included.
    /// Requires `CAP_STATS`. See [`crate::stats`] for what the counters
    /// share: they wrap, they are not saved, `CMD_RST` does not touch
    /// them, and the only value a write may carry is zero.
    pub const STAT_TX_PACKETS: u32 = 4832;
    /// Transmits the channel-activity check held back
    /// (`PROP_STAT_TX_CHANNEL_BUSY`)—`UINT32_LE`. Counted per attempt,
    /// so one frame that retries several times before it airs is counted
    /// several times here and once in
    /// [`STAT_TX_PACKETS`]. Requires `CAP_STATS`.
    pub const STAT_TX_CHANNEL_BUSY: u32 = 4833;
    /// Receptions off the air that are UMSH packets
    /// (`PROP_STAT_RX_PACKETS`)—`UINT32_LE`, counted whoever they were
    /// addressed to. Requires `CAP_STATS`.
    pub const STAT_RX_PACKETS: u32 = 4834;
    /// Receptions the radio rejected on CRC (`PROP_STAT_RX_BAD_CRC`)—
    /// `UINT32_LE`. These never reach the MAC: the bytes are unusable and
    /// the frame is dropped where it was demodulated. A count that climbs
    /// with a quiet packet count is interference or a marginal link.
    /// Requires `CAP_STATS`.
    pub const STAT_RX_BAD_CRC: u32 = 4835;
    /// Receptions that passed CRC but are not UMSH packets
    /// (`PROP_STAT_RX_NON_UMSH`)—`UINT32_LE`. The test is the first
    /// octet's protocol version and reserved bits, so a truncated UMSH
    /// frame still counts as UMSH; this is somebody else's traffic on the
    /// same sync word. Requires `CAP_STATS`.
    pub const STAT_RX_NON_UMSH: u32 = 4836;
    /// Receptions the device's own node acted on
    /// (`PROP_STAT_RX_ACCEPTED`)—`UINT32_LE`. Frames addressed to an
    /// attached host's identity are that host's business and are not
    /// counted here. Requires `CAP_STATS` and `CAP_REPEATER`.
    pub const STAT_RX_ACCEPTED: u32 = 4837;
    /// Receptions this node chose to repeat (`PROP_STAT_FORWARDED`)—
    /// `UINT32_LE`, counted at the decision rather than at the transmit,
    /// so a repeat the channel never let out is counted here and not in
    /// [`STAT_TX_PACKETS`]. Requires `CAP_STATS`
    /// and `CAP_REPEATER`.
    pub const STAT_FORWARDED: u32 = 4838;
    /// Receptions this node would have repeated and declined under the
    /// operator's forwarding policy (`PROP_STAT_FORWARD_DROPPED`)—
    /// `UINT32_LE`: a signal below this repeater's configured minimum RSSI
    /// or SNR, or a region the repeater does not serve. Exhausted flood
    /// budgets and packet-imposed signal thresholds are normal packet
    /// behavior, not administrator policy, and are not counted. Duplicates
    /// and traffic addressed to this device are also excluded. Requires
    /// `CAP_STATS` and `CAP_REPEATER`.
    pub const STAT_FORWARD_DROPPED: u32 = 4839;
    /// Overheard acknowledgments that cut a queued repeat's channel-access
    /// budget (`PROP_STAT_FORWARD_CANCELLED`)—`UINT32_LE`. Requires
    /// `CAP_STATS` and `CAP_REPEATER`.
    pub const STAT_FORWARD_CANCELLED: u32 = 4840;
    /// MeshCore v1 packets received (`PROP_STAT_MESHCORE_SEEN`)—
    /// `UINT32_LE`. Every one is also counted in exactly one of
    /// [`STAT_MESHCORE_FORWARDED_ROUTED`], [`STAT_MESHCORE_FORWARDED_FLOOD`],
    /// [`STAT_MESHCORE_DECLINED`], or is a duplicate. Requires `CAP_STATS`
    /// and `CAP_MESHCORE_FORWARDER`.
    pub const STAT_MESHCORE_SEEN: u32 = 4841;
    /// MeshCore v1 packets this device chose to forward along their
    /// source route (`PROP_STAT_MESHCORE_FORWARDED_ROUTED`)—`UINT32_LE`,
    /// counted at the decision rather than at the transmit. Requires
    /// `CAP_STATS` and `CAP_MESHCORE_FORWARDER`.
    pub const STAT_MESHCORE_FORWARDED_ROUTED: u32 = 4842;
    /// MeshCore v1 packets this device chose to flood
    /// (`PROP_STAT_MESHCORE_FORWARDED_FLOOD`)—`UINT32_LE`, counted at the
    /// decision rather than at the transmit. Requires `CAP_STATS` and
    /// `CAP_MESHCORE_FORWARDER`.
    pub const STAT_MESHCORE_FORWARDED_FLOOD: u32 = 4843;
    /// MeshCore v1 packets this device neither forwarded nor recognized
    /// as duplicates (`PROP_STAT_MESHCORE_DECLINED`)—`UINT32_LE`: declined
    /// by the baseline's rules or the region policy, below the signal
    /// thresholds, malformed, or dropped for a full queue. Requires
    /// `CAP_STATS` and `CAP_MESHCORE_FORWARDER`.
    pub const STAT_MESHCORE_DECLINED: u32 = 4844;
    /// Datagrams received from the LAN bearer that were handed to the
    /// node (`PROP_STAT_LAN_RX`)—`UINT32_LE`. Requires `CAP_STATS` and
    /// `CAP_LAN_BEARER`.
    pub const STAT_LAN_RX: u32 = 4845;
    /// LAN datagrams dropped by the ingress limit
    /// (`PROP_STAT_LAN_RX_LIMITED`)—`UINT32_LE`. Requires `CAP_STATS` and
    /// `CAP_LAN_BEARER`.
    pub const STAT_LAN_RX_LIMITED: u32 = 4846;
    /// LAN datagrams dropped as empty, oversized, or of an unknown
    /// protocol version (`PROP_STAT_LAN_RX_MALFORMED`)—`UINT32_LE`.
    /// Requires `CAP_STATS` and `CAP_LAN_BEARER`.
    pub const STAT_LAN_RX_MALFORMED: u32 = 4847;
    /// Frames the node offered to the LAN bearer
    /// (`PROP_STAT_LAN_EXPORTED`)—`UINT32_LE`, its forwards and its own
    /// originations alike, counted at the decision. Requires `CAP_STATS`
    /// and `CAP_LAN_BEARER`.
    pub const STAT_LAN_EXPORTED: u32 = 4848;
    /// Frames lost from the bearer's transmit queue
    /// (`PROP_STAT_LAN_EXPORT_DROPPED`)—`UINT32_LE`. Requires `CAP_STATS`
    /// and `CAP_LAN_BEARER`.
    pub const STAT_LAN_EXPORT_DROPPED: u32 = 4849;
    /// Receptions off the air whose trace route names this device's node
    /// as the hop just heard (`PROP_STAT_RX_OWN_HINT`)—`UINT32_LE`. A
    /// radio cannot hear itself, so each is a copy of one of the node's own
    /// repeats put back on the air without a hop added, or a repeater
    /// sharing its repeater hint. Requires `CAP_STATS` and `CAP_REPEATER`.
    pub const STAT_RX_OWN_HINT: u32 = 4850;
    /// Times the radio driver reset the radio chip because it stopped
    /// doing what it was told (`PROP_STAT_RADIO_RESETS`)—`UINT32_LE`.
    /// Requires `CAP_STATS`.
    pub const STAT_RADIO_RESETS: u32 = 4851;
    /// Receptions not delivered live because the attached host's
    /// transport could not take them (`PROP_STAT_HOST_RX_DROPPED`)—
    /// `UINT32_LE`. Requires `CAP_STATS`.
    pub const STAT_HOST_RX_DROPPED: u32 = 4852;
    /// Other frames for the attached host discarded after it stopped
    /// reading (`PROP_STAT_HOST_OUT_DROPPED`)—`UINT32_LE`. Requires
    /// `CAP_STATS`.
    pub const STAT_HOST_OUT_DROPPED: u32 = 4853;
    /// Distinct repeaters heard in the past hour
    /// (`PROP_MAC_REPEATERS_HEARD`)—UINT8, at most 16. Not a counter:
    /// read-only, and nothing clears it. Requires `CAP_STATS` and
    /// `CAP_REPEATER`.
    pub const MAC_REPEATERS_HEARD: u32 = 4854;
    /// Persisted, write-only BLE pairing passkey (`PROP_BLE_PAIRING_PIN`).
    pub const BLE_PAIRING_PIN: u32 = 4864;
    /// Nodes authorized to manage this device over the mesh
    /// (`PROP_DEV_ADMINS`)—a multiple-value property whose items are
    /// 32-octet Ed25519 public keys, reported verbatim. An empty list
    /// disables node management. Requires `CAP_ADMIN`.
    pub const DEV_ADMINS: u32 = 4865;
    /// Wall-clock time (`PROP_TIME`)—`UINT32_LE` seconds since the Unix
    /// epoch, or **empty** when the device does not know what time it is.
    /// Unsigned, so the encoding is wrap-free into 2106. Requires
    /// `CAP_TIME`.
    pub const TIME: u32 = 4866;
    // 4867 is reserved.
    /// Whether position fixes update the advertised node identity
    /// (`PROP_GNSS_IDENT_UPDATE`)—BOOL, default 0. Requires `CAP_GNSS`.
    pub const GNSS_IDENT_UPDATE: u32 = 4868;
    /// Precision the advertised location is clamped to
    /// (`PROP_GNSS_IDENT_PRECISION`)—`UINT8` 1–7, default 5. Requires
    /// `CAP_GNSS`.
    pub const GNSS_IDENT_PRECISION: u32 = 4869;
    /// Whether receiver-derived time may set the wall clock
    /// (`PROP_GNSS_TIME_TRUST`)—BOOL, default 1. Cleared, neither a fix
    /// nor a receiver-RTC read touches `PROP_TIME`, which leaves a
    /// manually-set clock proof against a jammed or spoofed sky. Position
    /// reporting is unaffected. Requires `CAP_GNSS`.
    pub const GNSS_TIME_TRUST: u32 = 4870;
    /// Whether the device is reachable over Bluetooth
    /// (`PROP_BLE_ENABLED`)—BOOL, default 1. Requires `CAP_BLE`.
    ///
    /// Cleared, the device stops advertising and drops any attached
    /// host; bonds survive, and the host reconnects when it is set
    /// again. It does not claim the radio is powered down: tearing a
    /// vendor stack down at runtime is not something every platform can
    /// do, and a property that says "off" while a stack is still up
    /// would be lying about the thing a user turns it off for.
    pub const BLE_ENABLED: u32 = 4871;
    /// How many Bluetooth bonds the device is holding
    /// (`PROP_BLE_BOND_COUNT`)—`UINT8`, read-write. Requires `CAP_BLE`;
    /// a device whose bonds it cannot manage answers
    /// `STATUS_PROP_NOT_FOUND`.
    ///
    /// Writing 0 is how a host forgets every bond, along with the pairing
    /// PIN and the failure lockout, leaving the device in pairing mode.
    /// Zero is the only value a host may write: bonds are enrolled by the
    /// pairing ceremony one at a time, so no other count is a state the
    /// device could be put into, and the rest answer
    /// `STATUS_INVALID_ARGUMENT`. The device answers once the deletion is
    /// durable—over Bluetooth the last thing the sender hears, because
    /// the bond carrying the answer is among those deleted.
    ///
    /// The count is live state rather than configuration, so it is not
    /// part of the saved snapshot. It says how many hosts are enrolled,
    /// never which: a bond identifies a host, and a device that named its
    /// bonded hosts to whoever asked would leak the association its
    /// pairing ceremony exists to protect.
    pub const BLE_BOND_COUNT: u32 = 4872;
    /// How far the Bluetooth transport has got with whoever is on the
    /// other end of it (`PROP_BLE_LINK`)—`UINT8`, read-only, one of
    /// [`crate::ble::BleLinkState`]. Requires `CAP_BLE`.
    ///
    /// Live transport state, so it is not part of the saved snapshot and
    /// a protocol reset does not touch it. Read over Bluetooth it always
    /// answers `BLE_LINK_ATTACHED`, because the session asking is the
    /// session it is reporting; it earns its keep over the mesh and over
    /// a cable, where it is the only way to ask whether a phone is on the
    /// device right now.
    pub const BLE_LINK: u32 = 4873;
    /// Whether a pairing window is open (`PROP_BLE_PAIRING`)—BOOL,
    /// read-write. Requires `CAP_BLE`; a device that does not manage its
    /// own bonds answers `STATUS_PROP_NOT_FOUND`.
    ///
    /// A property rather than a command because a window is a state, not
    /// an act: it can be opened, closed early, observed, and—the case
    /// no command can express—it closes on its own, on a new bond or a
    /// timeout, and the device publishes that transition. Writing 1
    /// opens (or renews) the window; a device that cannot open one right
    /// now—locked out after repeated pairing failures, or with its
    /// Bluetooth disabled—answers `STATUS_INVALID_STATE`. Writing 0
    /// closes it.
    ///
    /// Live transport state like the link and the bond count: not part
    /// of the saved snapshot, and untouched by `CMD_RST`.
    pub const BLE_PAIRING: u32 = 4874;

    /// Saved orientation-qualified display wake, BOOL, default true.
    pub const DISPLAY_MOTION_WAKE_ENABLED: u32 = 4875;
    /// The screen's brightness (`PROP_DISPLAY_BRIGHTNESS`)—UINT8, 255
    /// the brightest. 0 is the dimmest level that is not off; an e-paper
    /// front light is off at 0 and the screen stays readable. Saved.
    pub const DISPLAY_BRIGHTNESS: u32 = 4877;
    /// Whether the keyboard is lit while the screen is
    /// (`PROP_KEYBOARD_LIGHT`)—BOOL. Saved.
    pub const KEYBOARD_LIGHT: u32 = 4878;
    /// The typing aids in effect (`PROP_KEYBOARD_AIDS`)—UINT8 bitmap of
    /// [`keyboard_aids`](super::keyboard_aids) flags; the reserved bits
    /// are zero. Saved.
    pub const KEYBOARD_AIDS: u32 = 4879;
    /// How long a key is held before it repeats
    /// (`PROP_KEYBOARD_REPEAT_DELAY`)—UINT16 milliseconds, 0 for never.
    /// Saved.
    pub const KEYBOARD_REPEAT_DELAY: u32 = 4904;
    /// The time between a held key's repeats
    /// (`PROP_KEYBOARD_REPEAT_INTERVAL`)—UINT16 milliseconds, nonzero.
    /// Saved.
    pub const KEYBOARD_REPEAT_INTERVAL: u32 = 4905;
    /// How long the screen stays lit without input while it is in use
    /// (`PROP_DISPLAY_TIMEOUT`)—UINT16 seconds, 0 for never. Saved.
    pub const DISPLAY_TIMEOUT: u32 = 4890;
    /// Whether the device plays its optional sounds
    /// (`PROP_SOUND_ENABLED`)—BOOL, default true. Saved.
    ///
    /// Optional sounds are notifications and feedback cues. A locate
    /// alert sounds whatever this says (`PROP_ALERT`), and haptics and
    /// visual indication are not governed by it.
    pub const SOUND_ENABLED: u32 = 4891;
    /// How loud the device plays its optional sounds
    /// (`PROP_SOUND_VOLUME`)—UINT8, 255 the loudest. 0 is the quietest
    /// level that is not silent; silence is `PROP_SOUND_ENABLED`'s.
    /// Saved.
    pub const SOUND_VOLUME: u32 = 4892;
    /// Whether the device has been set up through its own interface
    /// (`PROP_SETUP_COMPLETE`)—BOOL, default false. Saved.
    ///
    /// The device sets it when its first-run setup finishes. While it is
    /// clear, unlocking the device's interface opens that setup.
    pub const SETUP_COMPLETE: u32 = 4893;
    /// Whether test messages on `EMERGENCY` call for the operator's
    /// attention like any other message (`PROP_TEST_MESSAGE_ALERTS`)—BOOL,
    /// default false. Saved.
    ///
    /// While it is clear, a test message (`app-text-messages.md` §Test
    /// Messages) earns no receipt cue and no attention indication, and a
    /// device with its own interface neither counts it unread nor alerts
    /// for it.
    pub const TEST_MESSAGE_ALERTS: u32 = 4894;
    /// Whether the device declines acknowledgment-requested frames to its
    /// own identity from senders it has not accepted
    /// (`PROP_REFUSE_STRANGERS`)—BOOL, default false. Saved. A device
    /// without it answers `STATUS_PROP_NOT_FOUND`.
    pub const REFUSE_STRANGERS: u32 = 4906;
    /// How far the device's own interface is limited (`PROP_LIMITS`)—
    /// UINT8, one of the [`limits`](super::limits) levels, default 0.
    /// Kept apart from the saved snapshot, and erased only by
    /// `CMD_FACTORY_RESET`. Requires `CAP_LIMITS`.
    pub const LIMITS: u32 = 4907;
    /// The PIN that lifts the limits at the device's own interface
    /// (`PROP_LIMITS_PIN`)—4 to 8 ASCII digits, or empty for none.
    /// Write-only: the device keeps a salted digest. Requires
    /// `CAP_LIMITS`.
    pub const LIMITS_PIN: u32 = 4908;
    /// The device's Bluetooth identity address (`PROP_BLE_ADDRESS`)—an
    /// address type and six octets, a [`crate::ble::BleAddress`]. Constant
    /// and read-only. Requires `CAP_BLE`; a device that cannot determine
    /// its address answers `STATUS_PROP_NOT_FOUND`.
    ///
    /// Never the resolvable private address the device advertises, so a
    /// host does not find this value in a scan.
    pub const BLE_ADDRESS: u32 = 4909;
    /// The directions the device's directional control acts in
    /// (`PROP_DIRECTIONS_ENABLED`)—UINT8 bitmap of
    /// [`directions`](super::directions) flags; the reserved bits are
    /// zero. A direction whose bit is clear is ignored. Saved. A device
    /// without a directional control answers `STATUS_PROP_NOT_FOUND`.
    pub const DIRECTIONS_ENABLED: u32 = 4895;

    /// Whether the Wi-Fi station is up (`PROP_WIFI_ENABLED`), BOOL,
    /// default 0. Requires `CAP_WIFI`.
    ///
    /// Cleared, the device drops any association, abandons any scan,
    /// and powers the station down. Unlike [`BLE_ENABLED`] this does
    /// promise the hardware is idle: on a battery-powered node a Wi-Fi
    /// radio that is merely not reporting is still the largest load on
    /// the board. The known networks survive both directions; turning
    /// the station back on ends a pause.
    pub const WIFI_ENABLED: u32 = 4880;
    /// The networks the device knows and their credentials
    /// (`PROP_WIFI_NETWORKS`), multi-value, keyed by SSID. Requires
    /// `CAP_WIFI`.
    ///
    /// Each item is flags, a security mode, and a length-prefixed SSID,
    /// followed by a credential whose form the mode defines. The
    /// credential is write-only: the reported form stops at the SSID. An
    /// insert whose SSID matches an existing entry replaces it, which is
    /// the path for a corrected passphrase; one with the same mode and
    /// an empty credential keeps the stored one and changes only the
    /// flags. Entries without the manual flag are the ones the device
    /// joins on its own.
    ///
    /// Saved, credentials included, which is what lets a device rejoin
    /// unattended.
    pub const WIFI_NETWORKS: u32 = 4881;
    /// The network the station is on or joining (`PROP_WIFI_NETWORK`),
    /// an SSID naming one entry of [`WIFI_NETWORKS`], or empty while it
    /// looks for one or is paused. Requires `CAP_WIFI`. Live, not saved.
    ///
    /// Writing an SSID joins that network and holds it; writing empty
    /// leaves and pauses until a network is written or the station is
    /// turned off and on. Any write while the station is off answers
    /// `STATUS_INVALID_STATE`, and an SSID absent from the table
    /// `STATUS_ITEM_NOT_FOUND`.
    pub const WIFI_NETWORK: u32 = 4882;
    /// Whether a scan is in progress (`PROP_WIFI_SCANNING`), BOOL.
    /// Requires `CAP_WIFI_SCAN`.
    ///
    /// Writing 1 starts one and the device publishes 0 when it
    /// finishes, so this is a window in the shape of
    /// [`BLE_PAIRING`]: a state the host enters that ends by itself.
    /// The frames of a scan are ordered, an empty
    /// [`WIFI_SCAN_RESULTS`] first and the completion last, so that
    /// every insert between them lands in a table the host knows.
    pub const WIFI_SCANNING: u32 = 4883;
    /// What the current or last scan found (`PROP_WIFI_SCAN_RESULTS`),
    /// multi-value, read-only, keyed by BSSID. Requires
    /// `CAP_WIFI_SCAN`.
    ///
    /// Each item is a 16-bit set of offered security modes, the primary
    /// channel frequency in MHz, an RSSI, the BSSID, and the SSID.
    /// Access points are reported with `CMD_PROP_INSERTED` as they are
    /// heard. The device retains a bounded strongest-first table and
    /// never reports an eviction, so a host that followed the inserts
    /// holds a superset of what a get returns; the two reconcile at the
    /// clear that starts the next scan.
    pub const WIFI_SCAN_RESULTS: u32 = 4884;
    /// What the station is doing (`PROP_WIFI_LINK`), read-only, a state
    /// octet and a reason octet followed by the association's BSSID and
    /// frequency when the state is up. Requires `CAP_WIFI`.
    ///
    /// Live state: not saved, and reached by `CMD_RST` only through the
    /// configuration it follows. Published on every change of state or
    /// reason and on nothing else, so a wrong passphrase reports itself
    /// once rather than once per retry.
    pub const WIFI_LINK: u32 = 4885;
    /// Signal strength of the current association (`PROP_WIFI_RSSI`),
    /// `INT8` dBm sampled at the read, or empty when the link is not
    /// up. Requires `CAP_WIFI`; a stack that does not expose it answers
    /// `STATUS_PROP_NOT_FOUND`.
    ///
    /// Kept out of [`WIFI_LINK`] for the reason `PROP_PHY_RSSI` is kept
    /// out of the radio settings: a value that moves on every beacon
    /// has no business in a property published on every change.
    pub const WIFI_RSSI: u32 = 4886;
    /// The station's MAC address (`PROP_WIFI_MAC`), six octets,
    /// constant. Requires `CAP_WIFI`; a device that will not report one
    /// answers `STATUS_PROP_NOT_FOUND`.
    ///
    /// Constant because a router's allow list is keyed on it, and a
    /// device that randomized it would be reporting an address nobody
    /// can use.
    pub const WIFI_MAC: u32 = 4887;
    /// The local time zone (`PROP_TZ_RULE`)—UTF-8, a POSIX TZ rule such
    /// as `CET-1CEST,M3.5.0,M10.5.0/3`, default `UTC0`. Unlike
    /// `PROP_TIME` this always has a value: where the device is configured
    /// to be is known even when what time it is is not. Requires
    /// `CAP_TIME`.
    pub const TZ_RULE: u32 = 4888;
    /// Whether a clock the device shows writes hours from 0 to 23
    /// (`PROP_TIME_24H`)—BOOL, default 1. Requires `CAP_TIME`.
    pub const TIME_24H: u32 = 4889;

    /// IPv4 readiness (`PROP_IPV4_STATE`), `UINT8`, read-only, one of
    /// [`crate::ip::FamilyState`]. Requires `CAP_IPV4`.
    ///
    /// Ready means a usable address, which excludes `169.254/16`: a
    /// device that fell back to a link-local address is a device whose
    /// DHCP failed, which waiting says and ready would hide.
    pub const IPV4_STATE: u32 = 4896;
    /// How IPv4 is configured (`PROP_IPV4_CONFIG`), a method octet and,
    /// for the static method, an address, prefix, and gateway. Requires
    /// `CAP_IPV4`. Defaults to automatic, so a device with nothing
    /// configured is on the network the moment it is associated.
    pub const IPV4_CONFIG: u32 = 4897;
    /// The IPv4 address in effect (`PROP_IPV4_ADDRESS`), read-only:
    /// address, prefix, and gateway, or empty when the family is not
    /// ready. Requires `CAP_IPV4`.
    ///
    /// Published whenever the reported value changes, which is not only
    /// when [`IPV4_STATE`] moves: a lease renewal can keep the address
    /// and change the gateway.
    pub const IPV4_ADDRESS: u32 = 4898;
    /// IPv6 readiness (`PROP_IPV6_STATE`), as [`IPV4_STATE`]. Requires
    /// `CAP_IPV6`.
    ///
    /// One state property per family, because the capabilities are two
    /// and a property granted by either would have two homes.
    pub const IPV6_STATE: u32 = 4899;
    /// How IPv6 is configured (`PROP_IPV6_CONFIG`), as
    /// [`IPV4_CONFIG`] with 16-octet addresses. Requires `CAP_IPV6`.
    /// Automatic means router advertisements, and DHCPv6 where the
    /// router asks for it.
    pub const IPV6_CONFIG: u32 = 4900;
    /// The IPv6 addresses and default routers in effect
    /// (`PROP_IPV6_ADDRESSES`), multi-value, read-only, each item a
    /// kind octet and a kind-defined body. Requires `CAP_IPV6`.
    ///
    /// A set rather than one address, because an interface normally
    /// holds several and which it uses as a source depends on where the
    /// packet is going. Stable addresses only; temporary ones exist to
    /// rotate, and a reported address is one somebody wrote down.
    pub const IPV6_ADDRESSES: u32 = 4901;
    /// The resolvers the device is to use (`PROP_IP_DNS`),
    /// multi-value, each item a 4- or 16-octet address. Requires
    /// `CAP_IPV4` or `CAP_IPV6`.
    ///
    /// Empty, the default, means whatever the network provided.
    /// Non-empty, these replace the network's rather than join them: a
    /// host that configured resolvers meant those, and a merged set
    /// would be neither what it wrote nor what the network offered.
    pub const IP_DNS: u32 = 4902;
    /// The resolvers actually in use (`PROP_IP_RESOLVERS`),
    /// multi-value, read-only. Requires `CAP_IPV4` or `CAP_IPV6`.
    ///
    /// Chiefly a diagnostic, and the one that distinguishes "on the
    /// network and cannot resolve the server's name" from every other
    /// way a tunnel fails to come up.
    pub const IP_RESOLVERS: u32 = 4903;

    /// Whether the access point is up (`PROP_WIFI_AP_ENABLED`), BOOL,
    /// default 0. Requires `CAP_WIFI_AP`.
    ///
    /// Writing 1 with [`WIFI_AP_CONFIG`] empty answers
    /// `STATUS_INVALID_STATE`. Between that and the default there is no
    /// factory network: no default name a stranger can look up, no
    /// default passphrase, and no open network a device falls back to
    /// because nobody configured one.
    pub const WIFI_AP_ENABLED: u32 = 4912;
    /// The network the device offers (`PROP_WIFI_AP_CONFIG`), or empty.
    /// Requires `CAP_WIFI_AP`.
    ///
    /// Flags, security mode, client cap, preferred frequency, the
    /// device's own address and prefix on the offered subnet, the SSID,
    /// and a write-only credential. The subnet lives here rather than
    /// in the IP properties because it is one the device imposes rather
    /// than one a network hands it, and because those properties
    /// describe the interface the device joins a network with.
    ///
    /// Saved with the switch, credential included.
    pub const WIFI_AP_CONFIG: u32 = 4913;
    /// Whether the access point is beaconing, and where
    /// (`PROP_WIFI_AP_STATE`), read-only: a state octet followed by the
    /// frequency in MHz when it is up. Requires `CAP_WIFI_AP`.
    ///
    /// The frequency is the field this property exists for. Where the
    /// station and the access point share one radio the access point
    /// follows the station's channel, so the configuration says what
    /// was asked and only this says where the network actually is.
    pub const WIFI_AP_STATE: u32 = 4914;
    /// Who is on the access point (`PROP_WIFI_AP_CLIENTS`),
    /// multi-value, read-only, keyed by MAC, each item a MAC, an RSSI,
    /// and the IPv4 address the device leased. Requires `CAP_WIFI_AP`.
    ///
    /// The one multi-value property here that emits
    /// `CMD_PROP_REMOVED`. A client leaving is a fact the host wants,
    /// the list is small and bounded, and the device's view and the
    /// host's are meant to be the same view, unlike
    /// [`WIFI_SCAN_RESULTS`].
    pub const WIFI_AP_CLIENTS: u32 = 4915;

    /// Whether the device forwards MeshCore v1 traffic
    /// (`PROP_MESHCORE_FORWARDING_ENABLED`)—BOOL, default 0. Requires
    /// `CAP_MESHCORE_FORWARDER`.
    ///
    /// Independent of `PROP_MAC_REPEATER_MODE`. Never takes effect
    /// under a device identity whose public key begins with 0x00 or 0xFF;
    /// enabling it under such a key is refused.
    pub const MESHCORE_FORWARDING_ENABLED: u32 = 4976;
    /// How transport codes gate MeshCore flood forwarding
    /// (`PROP_MESHCORE_REGION_POLICY`)—UINT8, one of
    /// [`meshcore_region_policy`](super::meshcore_region_policy), default open. Requires
    /// `CAP_MESHCORE_FORWARDER`.
    pub const MESHCORE_REGION_POLICY: u32 = 4977;
    /// MeshCore regions whose scoped floods the device forwards
    /// (`PROP_MESHCORE_REGIONS`)—multiple-value, each item 1 to 30
    /// octets of UTF-8 naming a MeshCore public region without its
    /// implicit leading `#`. Items compare case-sensitively, as the
    /// transport keys derive. Requires `CAP_MESHCORE_FORWARDER`.
    pub const MESHCORE_REGIONS: u32 = 4978;

    /// Whether the node forwards onto and from the LAN bearer
    /// (`PROP_LAN_BEARER_ENABLED`)—BOOL, default 0. Requires
    /// `CAP_LAN_BEARER`. Independent of `PROP_MAC_REPEATER_MODE`.
    pub const LAN_BEARER_ENABLED: u32 = 4992;
    /// The bearer's IP multicast group (`PROP_LAN_BEARER_GROUP`)—six
    /// octets: an IPv4 multicast address in network byte order, then
    /// the UDP port as a `UINT16_LE`. Requires `CAP_LAN_BEARER`.
    pub const LAN_BEARER_GROUP: u32 = 4993;
    /// Datagrams per minute the node will carry from the LAN onto the
    /// radio (`PROP_LAN_BEARER_INGRESS_LIMIT`)—`UINT16_LE`, nonzero.
    /// Requires `CAP_LAN_BEARER`.
    pub const LAN_BEARER_INGRESS_LIMIT: u32 = 4994;
    /// Whether the bearer is running (`PROP_LAN_BEARER_STATE`)—UINT8,
    /// one of [`lan::State`](crate::lan::State). Read-only. Requires
    /// `CAP_LAN_BEARER`.
    pub const LAN_BEARER_STATE: u32 = 4995;
    /// The payload types delivered over node messaging
    /// (`PROP_NODE_MSG_TYPES`): device domain, saved, one octet per item.
    pub const NODE_MSG_TYPES: u32 = 5008;
    /// The longest `STR_NODE_MSG` payload every send accepts
    /// (`PROP_NODE_MSG_MTU`).
    pub const NODE_MSG_MTU: u32 = 5009;
    /// The window of the UART link the request arrives on
    /// (`PROP_UART_WINDOW`)—`UINT16_LE`, in octets; 0 for plain XON and
    /// XOFF. Saved. Exists only on a device with a UART link, and only
    /// that link's reader may read or set it.
    pub const UART_WINDOW: u32 = 5010;
}

/// `PROP_MAC_REPEATER_MODE` values.
pub mod repeater_mode {
    /// The node carries only its own traffic.
    pub const OFF: u8 = 0;
    /// An ordinary repeater.
    pub const ON: u8 = 1;
    /// Honors every source-routed hop and flood-forwards only what no
    /// ordinary repeater was heard carrying.
    pub const ADAPTIVE: u8 = 2;
}

/// `PROP_MAC_REPEATER_STATE` values.
pub mod repeater_state {
    /// Not forwarding.
    pub const OFF: u8 = 0;
    /// An ordinary repeater.
    pub const FORWARDING: u8 = 1;
    /// Adaptive, giving way to the first copy it hears another forwarder
    /// send.
    pub const STANDBY: u8 = 2;
    /// Adaptive, tolerating as many overheard copies as an ordinary
    /// repeater: it recently carried a flood for its originator.
    pub const ENGAGED: u8 = 3;
    /// Adaptive, forwarding nothing: the battery is low.
    pub const WITHHELD: u8 = 4;
}

/// `PROP_MESHCORE_REGION_POLICY` values: what happens to an unscoped
/// flood, and to a scoped one whose first transport code does or does
/// not match a region in `PROP_MESHCORE_REGIONS`.
pub mod meshcore_region_policy {
    /// Unscoped and matching floods are forwarded; unmatched are not.
    pub const OPEN: u8 = 0;
    /// Only matching floods are forwarded.
    pub const SCOPED_ONLY: u8 = 1;
    /// Every flood is forwarded, whatever its scope.
    pub const IGNORE: u8 = 2;
}

/// Whether a device identity whose public key begins with `first_octet`
/// may forward MeshCore traffic. MeshCore reserves the 0x00 and 0xFF
/// one-octet identity hashes and runs no repeater under either.
pub const fn meshcore_identity_allowed(first_octet: u8) -> bool {
    !matches!(first_octet, 0x00 | 0xFF)
}

/// `PROP_SAVED` values.
///
/// A snapshot that exists but cannot be read is distinguishable from no
/// snapshot at all, and running on an older generation than the one last
/// written is distinguishable from running on the newest.
pub mod saved {
    /// Nothing is saved.
    pub const NONE: u8 = 0;
    /// The newest saved generation is in effect.
    pub const CURRENT: u8 = 1;
    /// A newer generation was rejected; an older one is in effect.
    pub const FALLBACK: u8 = 2;
    /// A snapshot exists but no generation could be read.
    pub const UNREADABLE: u8 = 3;
    /// The newest saved generation is in effect, less values this build
    /// cannot hold.
    pub const PARTIAL: u8 = 4;
}

/// Stream identifiers.
pub mod stream {
    /// Raw radio frame stream (`STR_PHY_RAW`).
    pub const PHY_RAW: u32 = 113;
    /// Application payloads sent and received by the device's node
    /// (`STR_NODE_MSG`).
    pub const NODE_MSG: u32 = 114;
}

/// Capability codes advertised via `PROP_CAPS`.
pub mod cap {
    /// `CAP_WRITABLE_RAW_STREAM`
    pub const WRITABLE_RAW_STREAM: u32 = 8;
    /// `CAP_PHY_DUTY_LIMIT`
    pub const PHY_DUTY_LIMIT: u32 = 16;
    /// `CAP_PHY_LORA`
    pub const PHY_LORA: u32 = 515;
    /// `CAP_HOST_FILTER`
    pub const HOST_FILTER: u32 = 32;
    /// `CAP_HOST_RX_QUEUE` (requires `CAP_HOST_FILTER`)
    pub const HOST_RX_QUEUE: u32 = 33;
    /// `CAP_HOST_KEYS` (requires `CAP_HOST_FILTER`)
    pub const HOST_KEYS: u32 = 34;
    /// `CAP_HOST_AUTO_ACK` (requires `CAP_HOST_KEYS` and `CAP_HOST_RX_QUEUE`)
    pub const HOST_AUTO_ACK: u32 = 35;
    /// `CAP_SAVE`
    pub const SAVE: u32 = 36;
    /// `CAP_DEV_IDENTITY`
    pub const DEV_IDENTITY: u32 = 37;
    /// `CAP_DEV_NAME`
    pub const DEV_NAME: u32 = 38;
    /// `CAP_BATTERY`
    pub const BATTERY: u32 = 39;
    /// `CAP_REPEATER`—the device can act as an autonomous mesh repeater
    /// (`PROP_MAC_REPEATER_MODE`). Requires `CAP_DEV_IDENTITY`.
    pub const REPEATER: u32 = 40;
    /// `CAP_IDENT`—the device serves and configures its own advertised
    /// node identity (`PROP_IDENT`, `PROP_IDENT_ROLE`,
    /// `PROP_IDENT_MOBILE`). Requires `CAP_DEV_IDENTITY`.
    pub const IDENT: u32 = 41;
    /// `CAP_ALERT`—the device has some means of making itself
    /// physically conspicuous on demand (`PROP_ALERT`). It says nothing
    /// about *which* means, so a host must not assume audibility.
    pub const ALERT: u32 = 42;
    /// `CAP_ADMIN`—the device can be managed over the mesh by the nodes
    /// listed in `PROP_DEV_ADMINS`. Requires `CAP_DEV_IDENTITY`, since an
    /// administrator addresses the device identity, and `CAP_CMD_MULTI`,
    /// so an administrator may rely on the multi-property commands.
    pub const ADMIN: u32 = 43;
    /// `CAP_TIME`—the device keeps a wall clock (`PROP_TIME`,
    /// `PROP_TZ_RULE`, `PROP_TIME_24H`). It says nothing about where the time comes from
    /// or whether it survives a power cycle.
    pub const TIME: u32 = 44;
    /// `CAP_GNSS`—a GNSS receiver is fitted, so the positioning
    /// properties exist and the wall clock has a source that can set
    /// itself. Requires `CAP_TIME`.
    pub const GNSS: u32 = 45;
    /// `CAP_ADVERT`—the device announces itself, on a schedule of its own
    /// (`PROP_ADVERT_INTERVAL`, `PROP_BEACON_INTERVAL`,
    /// `PROP_STARTUP_BEACON`) and on demand (`CMD_ANNOUNCE`). Requires
    /// `CAP_DEV_IDENTITY`, since what an advertisement carries is the
    /// device identity.
    pub const ADVERT: u32 = 46;
    /// `CAP_ILLUMINANCE`—an ambient light sensor is fitted, so
    /// `PROP_ILLUMINANCE` reads a measurement rather than nothing.
    pub const ILLUMINANCE: u32 = 47;
    /// `CAP_MAC_BACKHAUL`—the device can carry the host on a
    /// point-to-point link to its own node (`PROP_MAC_BACKHAUL`).
    /// Requires `CAP_DEV_IDENTITY`: the far side of that link is the
    /// device's node.
    pub const MAC_BACKHAUL: u32 = 48;
    /// `CAP_CMD_MULTI`—the device accepts `CMD_PROP_MULTI_GET` and
    /// `CMD_PROP_MULTI_SET` and answers them with `CMD_PROP_ARE`.
    pub const CMD_MULTI: u32 = 49;
    /// `CAP_BLE`—the device has a Bluetooth transport whose
    /// reachability it can turn on and off (`PROP_BLE_ENABLED`,
    /// `PROP_BLE_LINK`). It says nothing about the stack underneath, and
    /// in particular does not promise that clearing `PROP_BLE_ENABLED`
    /// powers a radio down.
    ///
    /// The only Bluetooth capability there is. What else a given
    /// transport will do—manage its own bonds, hold a pairing PIN—a
    /// host learns by asking for the property and reading the refusal,
    /// which is a question it has to be able to answer anyway.
    pub const BLE: u32 = 50;
    /// `CAP_REBOOT`—the device can restart its hardware on command
    /// (`CMD_REBOOT`). A device that cannot—one whose ULCP session is
    /// a process rather than a board—leaves this out and answers the
    /// command `STATUS_UNIMPLEMENTED`.
    pub const REBOOT: u32 = 51;
    /// `CAP_STATS`—the device keeps traffic counters and will report
    /// them (`PROP_STAT_*`). The forwarding counters additionally require
    /// [`REPEATER`]: a session with no node of its own
    /// behind it never repeats anything, and reporting zero forwards
    /// would read as a repeater that has done nothing rather than as no
    /// repeater at all.
    pub const STATS: u32 = 52;
    /// `CAP_WIFI_SCAN`: the device has a Wi-Fi receiver it can scan
    /// with (`PROP_WIFI_SCANNING`, `PROP_WIFI_SCAN_RESULTS`).
    ///
    /// The base of the Wi-Fi capabilities, because scanning is what
    /// every Wi-Fi radio can do, including the ones that can do nothing
    /// else: a tracker whose LoRa transceiver sniffs beacons for
    /// geolocation has no station, no MAC of its own, and nothing to
    /// configure, but it can hear access points.
    pub const WIFI_SCAN: u32 = 53;
    /// `CAP_WIFI`: the device has a Wi-Fi station it can enable and join
    /// networks with (`PROP_WIFI_ENABLED`, `PROP_WIFI_NETWORKS`,
    /// `PROP_WIFI_NETWORK`, `PROP_WIFI_LINK`).
    ///
    /// Requires [`WIFI_SCAN`]: a station that can join can always scan,
    /// so the requirement is a fact about hardware rather than a
    /// policy. Whether the station also reports its signal or its MAC
    /// is discovered by asking, as with Bluetooth's bond management.
    pub const WIFI: u32 = 54;
    /// `CAP_IPV4`: the device has an IPv4 stack on its link
    /// (`PROP_IPV4_STATE`, `PROP_IPV4_CONFIG`, `PROP_IPV4_ADDRESS`, and
    /// the shared resolver properties).
    ///
    /// No formal requirement on a link capability, because
    /// requirements are concrete codes and naming `CAP_WIFI` here would
    /// make a wired device either lie or invent a second pair of IP
    /// capabilities.
    pub const IPV4: u32 = 55;
    /// `CAP_IPV6`: the device has an IPv6 stack on its link
    /// (`PROP_IPV6_STATE`, `PROP_IPV6_CONFIG`, `PROP_IPV6_ADDRESSES`,
    /// and the same shared properties).
    ///
    /// A peer of [`IPV4`], not a layer above it. Making either the
    /// floor would encode which one is normal, which is a fact about
    /// the year rather than about the protocol.
    pub const IPV6: u32 = 56;
    /// `CAP_WIFI_AP`: the device can bring up an access point of its own
    /// (`PROP_WIFI_AP_ENABLED`, `PROP_WIFI_AP_CONFIG`,
    /// `PROP_WIFI_AP_STATE`, `PROP_WIFI_AP_CLIENTS`).
    ///
    /// Requires [`WIFI_SCAN`] and not [`WIFI`]. Nearly every chip does
    /// both, but a station and an access point are different functions
    /// with different state, and a device that has one and not the
    /// other is describable.
    pub const WIFI_AP: u32 = 57;
    /// Autonomous bridge client. Requires a node of its own and IP.
    pub const BRIDGE_CLIENT: u32 = 58;

    /// Orientation-qualified display wake is supported.
    pub const DISPLAY_MOTION_WAKE: u32 = 59;
    /// `CAP_I2C`: the device lets a host issue raw I2C transactions on
    /// the buses it lists (`PROP_I2C_BUSES`, `PROP_I2C_DEVICES`,
    /// `CMD_I2C_TRANSFER`, `CMD_I2C_SCAN`, answered by `CMD_I2C_RESULT`).
    /// Without it the commands answer `STATUS_UNIMPLEMENTED`.
    pub const I2C: u32 = 60;
    /// Both temperature properties, with an append-only inventory.
    pub const TEMPERATURE: u32 = 61;
    /// `CAP_MESHCORE_FORWARDER`: the device can forward MeshCore v1
    /// traffic alongside its own (`PROP_MESHCORE_FORWARDING_ENABLED`,
    /// `PROP_MESHCORE_REGION_POLICY`, `PROP_MESHCORE_REGIONS`). Requires
    /// [`REPEATER`].
    pub const MESHCORE_FORWARDER: u32 = 62;
    /// `CAP_LAN_BEARER`: the device participates in an IP multicast group
    /// on its local network (`PROP_LAN_BEARER_GROUP`,
    /// `PROP_LAN_BEARER_STATE`). A device that also advertises
    /// [`REPEATER`] forwards between the group and its LoRa radio, and has
    /// `PROP_LAN_BEARER_ENABLED` and `PROP_LAN_BEARER_INGRESS_LIMIT` too.
    pub const LAN_BEARER: u32 = 63;
    /// `CAP_LIMITS`: the device limits its own interface
    /// (`PROP_LIMITS`, `PROP_LIMITS_PIN`) and enforces them.
    pub const LIMITS: u32 = 64;
    /// `CAP_NODE_MSG`: node messaging (`STR_NODE_MSG`,
    /// `PROP_NODE_MSG_LISTEN`, `PROP_NODE_MSG_TYPES`,
    /// `PROP_NODE_MSG_MTU`). Requires [`DEV_IDENTITY`].
    pub const NODE_MSG: u32 = 67;
}

/// `PROP_KEYBOARD_AIDS` flags.
pub mod keyboard_aids {
    /// Shift arms itself at the start of a sentence.
    pub const CAPITALIZE: u8 = 0x01;
    /// A double space after a word types a period.
    pub const PERIOD: u8 = 0x02;
    /// Every flag defined; the rest are reserved and zero.
    pub const ALL: u8 = CAPITALIZE | PERIOD;
}

/// `PROP_DIRECTIONS_ENABLED` flags.
pub mod directions {
    pub const UP: u8 = 0x01;
    pub const DOWN: u8 = 0x02;
    pub const LEFT: u8 = 0x04;
    pub const RIGHT: u8 = 0x08;
    /// Up and down.
    pub const VERTICAL: u8 = UP | DOWN;
    /// Left and right.
    pub const HORIZONTAL: u8 = LEFT | RIGHT;
    /// Every flag defined; the rest are reserved and zero.
    pub const ALL: u8 = VERTICAL | HORIZONTAL;
}

/// Whether a property is writable by a mesh administrator.
///
/// Gates mutation only—`CMD_PROP_SET`/`INSERT`/`REMOVE`. Reads are
/// never gated: an administrator may `CMD_PROP_GET` anything, and a
/// property the device does not serve fails on its own terms.
///
/// The unwritable set is small and named explicitly by the spec rather
/// than derived, because "device domain" is not a property of the key: a
/// host-domain table and a device-domain one differ only by which half of
/// the device they configure. A device answers writes to all of these with
/// `STATUS_NOT_PERMITTED`—the property exists, and the binding is what
/// refused it.
pub fn admin_writable(key: u32) -> bool {
    !matches!(
        key,
        // The host domain in full: the assistance the device owes to
        // whatever host it serves is that host's business.
        prop::HOST_KEY
            | prop::HOST_GROUP_KEYS
            | prop::HOST_PEER_KEYS
            | prop::HOST_RX_FILTERS
            | prop::HOST_AUTO_ACK
            | prop::HOST_RX_QUEUE_COUNT
            | prop::HOST_RX_QUEUE_CAPACITY
            | prop::HOST_RX_QUEUE_DROPPED
            | prop::HOST_MUTED_GROUPS
            | prop::HOST_MUTED_PEERS
            // Session state: an exchange is not an attach, so there is no
            // session for it to configure. `PROP_MAC_BACKHAUL` is the
            // exception: which side of the radio multiplexer the tethered
            // host sits on is worth flipping from across the mesh, so an
            // administrator may write it even though the host's next
            // attach resets it.
            | prop::MAC_PROMISCUOUS
            | prop::NODE_MSG_LISTEN
            // The link's: an exchange over the mesh arrives on no UART.
            | prop::UART_WINDOW
            // A device identity cannot be installed over the mesh.
            | prop::DEV_PRIVATE_KEY
    )
}

/// Whether a property is writable through the device's own settings
/// interface.
///
/// The administrator's surface, for the same reasons: the host domain and
/// session state belong to whichever host is tethered, and an exchange
/// that is not an attach has no session to configure. The one difference
/// is the device identity, which whoever is holding the device may
/// install, by the authority of physical possession. The other is
/// `PROP_UART_WINDOW`, which belongs to the link an application is wired
/// over; the session refuses it where that link is not a UART.
pub fn device_writable(key: u32) -> bool {
    matches!(key, prop::DEV_PRIVATE_KEY | prop::UART_WINDOW) || admin_writable(key)
}

/// `PROP_LIMITS` levels. Each covers what the levels below it do.
pub mod limits {
    /// Nothing is limited.
    pub const OFF: u8 = 0;
    /// The device's settings are limited.
    pub const SETTINGS: u8 = 1;
    /// The device's settings and its peers are limited.
    pub const SUPERVISED: u8 = 2;
    /// The highest level defined; higher values are refused.
    pub const MAX: u8 = SUPERVISED;
}

/// The lowest `PROP_LIMITS` level at which a write of `key` from the
/// device's own interface needs the PIN, or [`limits::OFF`] for a
/// property no level covers.
///
/// Every property is covered from [`limits::SETTINGS`] up unless it is
/// named here: a property added later is covered until someone decides
/// otherwise. The free ones are how the device looks, sounds and types,
/// how its clock reads, and the link's own window. `PROP_DEV_PEERS` is
/// covered only from [`limits::SUPERVISED`], where the device's session
/// still lets an already-saved peer be saved again and admits one peer met
/// in person.
///
/// Gates mutation only: reads are never limited. A binding other than the
/// device's own interface is never limited.
pub const fn limited_at(key: u32) -> u8 {
    match key {
        prop::DISPLAY_BRIGHTNESS
        | prop::DISPLAY_TIMEOUT
        | prop::DISPLAY_MOTION_WAKE_ENABLED
        | prop::SOUND_ENABLED
        | prop::SOUND_VOLUME
        | prop::KEYBOARD_LIGHT
        | prop::KEYBOARD_AIDS
        | prop::KEYBOARD_REPEAT_DELAY
        | prop::KEYBOARD_REPEAT_INTERVAL
        | prop::DIRECTIONS_ENABLED
        | prop::TIME_24H
        | prop::TEST_MESSAGE_ALERTS
        | prop::SETUP_COMPLETE
        | prop::UART_WINDOW => limits::OFF,
        prop::DEV_PEERS => limits::SUPERVISED,
        _ => limits::SETTINGS,
    }
}

/// The lowest `PROP_LIMITS` level at which `command` from the device's
/// own interface needs the PIN, or [`limits::OFF`] for one no level
/// covers: everything that erases, rolls back or replaces what the device
/// keeps, and a raw write to its bus. Property writes are covered by
/// [`limited_at`] instead.
pub const fn command_limited_at(command: crate::frame::Cmd) -> u8 {
    use crate::frame::Cmd;
    match command {
        Cmd::FactoryReset | Cmd::Clear | Cmd::Restore | Cmd::Dfu | Cmd::I2cTransfer => {
            limits::SETTINGS
        }
        _ => limits::OFF,
    }
}

/// `PROP_SOUND_VOLUME` after a reset.
pub const DEFAULT_SOUND_VOLUME: u8 = 191;

/// `PROP_DISPLAY_BRIGHTNESS` after a reset.
pub const DEFAULT_DISPLAY_BRIGHTNESS: u8 = 113;

/// `PROP_DISPLAY_TIMEOUT` after a reset, in seconds.
pub const DEFAULT_DISPLAY_TIMEOUT_S: u16 = 30;

/// Shortest `PROP_DISPLAY_TIMEOUT` a device keeps, in seconds, other than
/// 0 (never): a shorter one is raised to this.
pub const MIN_DISPLAY_TIMEOUT_S: u16 = 10;

/// `PROP_KEYBOARD_REPEAT_DELAY` after a reset, in milliseconds.
pub const DEFAULT_KEYBOARD_REPEAT_DELAY_MS: u16 = 500;

/// `PROP_KEYBOARD_REPEAT_INTERVAL` after a reset, in milliseconds.
pub const DEFAULT_KEYBOARD_REPEAT_INTERVAL_MS: u16 = 50;

/// Value used in `PROP_PHY_DUTY_LIMIT` to disable duty-cycle limiting.
pub const DUTY_LIMIT_DISABLED: u16 = 0xFFFF;

/// Shortest accepted `PROP_ADVERT_INTERVAL` / `PROP_BEACON_INTERVAL`, in
/// seconds.
///
/// An absolute floor, and one a device may only ever round *up* from:
/// scheduling jitter delays an announcement and never brings it forward,
/// so no configuration can put an unsolicited broadcast on the air more
/// often than this. The duty ledger remains the airtime control; this is
/// what keeps a mistyped interval from spending the whole budget on
/// announcements before anything else can speak.
pub const MIN_AUTO_ANNOUNCE_INTERVAL_S: u32 = 20 * 60;

/// Longest accepted `PROP_ADVERT_INTERVAL` / `PROP_BEACON_INTERVAL`, in
/// seconds.
///
/// A ceiling on how stale the mesh's picture of a node may get while that
/// node still considers itself to be announcing. Past a day the schedule
/// has stopped being one, and 0 says so more honestly.
pub const MAX_AUTO_ANNOUNCE_INTERVAL_S: u32 = 24 * 60 * 60;

/// Default `PROP_ADVERT_INTERVAL`, in seconds.
pub const DEFAULT_ADVERT_INTERVAL_S: u32 = 4 * 60 * 60;

/// Default `PROP_BEACON_INTERVAL`, in seconds.
pub const DEFAULT_BEACON_INTERVAL_S: u32 = 60 * 60;

/// Largest flood budget a `CMD_ANNOUNCE` request may ask for.
///
/// `FHOPS_REM` is a nibble, so this is what the field can hold rather
/// than a policy of its own.
pub const MAX_ANNOUNCE_FLOOD_HOPS: u8 = 15;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Cmd;

    #[test]
    fn how_the_device_looks_sounds_and_types_is_never_limited() {
        for key in [
            prop::DISPLAY_BRIGHTNESS,
            prop::DISPLAY_TIMEOUT,
            prop::DISPLAY_MOTION_WAKE_ENABLED,
            prop::SOUND_ENABLED,
            prop::SOUND_VOLUME,
            prop::KEYBOARD_LIGHT,
            prop::KEYBOARD_AIDS,
            prop::KEYBOARD_REPEAT_DELAY,
            prop::KEYBOARD_REPEAT_INTERVAL,
            prop::DIRECTIONS_ENABLED,
            prop::TIME_24H,
            prop::TEST_MESSAGE_ALERTS,
            prop::SETUP_COMPLETE,
            prop::UART_WINDOW,
        ] {
            assert_eq!(limited_at(key), limits::OFF, "prop {key}");
        }
    }

    #[test]
    fn everything_else_is_limited_from_settings_up() {
        for key in [
            prop::PHY_ENABLED,
            prop::PHY_FREQ,
            prop::PHY_TX_POWER,
            prop::PHY_DUTY_CYCLED_RX,
            prop::PHY_RX_GAIN,
            prop::PHY_DUTY_LIMIT,
            prop::DEV_NAME,
            prop::DEV_PRIVATE_KEY,
            prop::DEV_GROUP_KEYS,
            prop::DEV_ADMINS,
            prop::MAC_REPEATER_MODE,
            prop::GNSS_ENABLED,
            prop::GNSS_IDENT_UPDATE,
            prop::GNSS_TIME_TRUST,
            prop::TIME,
            prop::TZ_RULE,
            prop::BLE_ENABLED,
            prop::BLE_PAIRING,
            prop::BLE_BOND_COUNT,
            prop::BLE_PAIRING_PIN,
            prop::WIFI_ENABLED,
            prop::WIFI_NETWORKS,
            prop::WIFI_AP_ENABLED,
            prop::IPV4_CONFIG,
            prop::LAN_BEARER_ENABLED,
            prop::BRIDGE_ENABLED,
            prop::REFUSE_STRANGERS,
            prop::LIMITS,
            prop::LIMITS_PIN,
            // One nobody has allocated yet.
            60_000,
        ] {
            assert_eq!(limited_at(key), limits::SETTINGS, "prop {key}");
        }
        assert_eq!(limited_at(prop::DEV_PEERS), limits::SUPERVISED);
    }

    #[test]
    fn commands_that_erase_or_roll_back_are_limited() {
        for command in [
            Cmd::FactoryReset,
            Cmd::Clear,
            Cmd::Restore,
            Cmd::Dfu,
            Cmd::I2cTransfer,
        ] {
            assert_eq!(command_limited_at(command), limits::SETTINGS, "{command:?}");
        }
        for command in [
            Cmd::Nop,
            Cmd::Reset,
            Cmd::Save,
            Cmd::Reboot,
            Cmd::PropGet,
            Cmd::PropSet,
            Cmd::PropInsert,
            Cmd::PropRemove,
            Cmd::PropMultiGet,
            Cmd::PropMultiSet,
            Cmd::Announce,
            Cmd::StrSend,
            Cmd::I2cScan,
        ] {
            assert_eq!(command_limited_at(command), limits::OFF, "{command:?}");
        }
    }
}
