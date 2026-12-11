//! The device's settings, as the communicator shows and changes them.
//!
//! Every setting is a property of the device's own ULCP session, reached
//! through a [`LocalExchange`]. A change is a request the session serves as
//! it serves any host's, and what the session publishes keeps the cache
//! current, whoever made the change: this interface, an attached phone, or
//! an administrator across the mesh.
//!
//! A setter changes what its read reports at once. The outcome follows as
//! an event: [`NodeEvent::SettingsChanged`] once the device has applied
//! it, or [`NodeEvent::SettingRefused`], after which the read reports what
//! the device kept.
//!
//! **Saving.** The device keeps an existing snapshot in step with every
//! change made here (`ulcp-saved-state.md`, Changes Made at the Device),
//! but never makes one. So the first boot saves one, and a change whose
//! loss would matter—the name, the radio—is followed by a save when the
//! device has none in effect. Brightness, the volume, the keyboard, and
//! pairing never ask for one.
//!
//! **The radio.** A reset leaves the radio off until a host turns it on
//! (`ulcp-radio.md`). A communicator is its own host, so its first boot
//! turns the radio on before saving; from then on the radio is as it was
//! last left.
//!
//! **Peers and groups.** The device's store keeps `PROP_DEV_PEERS` and
//! `PROP_DEV_GROUP_KEYS` outside the snapshot, so changing them asks for
//! no save. A communicator starts out on `public` and `EMERGENCY`: they are
//! what its group keys hold after a reset (`ulcp-device.md`, Lists Held
//! by the Device's Store; see
//! [`GroupCrypto::starting_keys`](crate::GroupCrypto::starting_keys)).

use umsh_core::ShortGroupId;
use umsh_ulcp::Status;
#[cfg(feature = "sound")]
use umsh_ulcp::ids::DEFAULT_SOUND_VOLUME;
#[cfg(feature = "directional")]
use umsh_ulcp::ids::directions;
#[cfg(feature = "limits")]
use umsh_ulcp::ids::limits as limit_level;
use umsh_ulcp::ids::{
    DEFAULT_DISPLAY_BRIGHTNESS, DEFAULT_DISPLAY_TIMEOUT_S, cap, keyboard_aids, prop, repeater_mode,
    saved,
};
#[cfg(feature = "key-repeat")]
use umsh_ulcp::ids::{DEFAULT_KEYBOARD_REPEAT_DELAY_MS, DEFAULT_KEYBOARD_REPEAT_INTERVAL_MS};
use umsh_ulcp::ip::FamilyState;
use umsh_ulcp::profiles::VETTED;
use umsh_ulcp::wifi::{LinkReason, LinkState, NetworkEntry, SecurityMode};
use umsh_ulcp_admin::descriptor::Value;
use umsh_ulcp_admin::{
    Event, Freshness, LocalExchange, LocalPort, Model, Refusal, WriteId, WriteOutcome,
};
use umsh_ux_communicator::avatar::{AvatarStyle, PeerShape};
use umsh_ux_communicator::heapless::{Deque, String, Vec};
#[cfg(feature = "directional")]
use umsh_ux_communicator::model::Directions;
#[cfg(feature = "key-repeat")]
use umsh_ux_communicator::model::KeyRepeat;
use umsh_ux_communicator::model::{
    ClockSettings, Forwarding, KeyboardSettings, MAX_NEARBY_NETWORKS, NearbyNetwork, NodeEvent,
    Profile, RadioSettings, RestartCause, Rule, SavedNetwork, Setting, ShareUri, Ssid, Statistics,
    WifiReading, WifiSecurity, WifiStatus,
};
#[cfg(feature = "limits")]
use umsh_ux_communicator::model::{Limits, LimitsLevel, Unlock};

use crate::chat::address;

#[cfg(feature = "limits")]
mod limits;

/// How long after a change worth saving the device is asked to save it, so
/// that a burst of changes is saved once.
pub const SAVE_DELAY_MS: u64 = 2_000;

/// How often the airtime spent is read again. The device counts it in
/// four-minute steps.
pub const AIRTIME_READ_MS: u64 = 60_000;

/// A share of the hour as the device reports it, in tenths of a percent,
/// to the nearest.
fn tenths_of_a_percent(duty: u16) -> u16 {
    let max = u32::from(u16::MAX);
    ((u32::from(duty) * 1_000 + max / 2) / max) as u16
}

/// How often the device's counters are read while they are watched.
pub const STATISTICS_READ_MS: u64 = 5_000;

/// The counters the Statistics screen shows, read together.
const STATISTICS: [u32; 15] = [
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
    prop::MAC_REPEATERS_HEARD,
    prop::PHY_RX_DUTY,
];

/// How often the Wi-Fi signal is read while it is watched.
pub const WIFI_READ_MS: u64 = 5_000;

/// How many recent writes are remembered by the setting they changed. The
/// local link answers in milliseconds, far sooner than this many changes
/// can be made.
const WRITES_KEPT: usize = 16;

/// How many saves and forgets of peers are remembered until the device
/// answers them.
const PEER_WRITES_KEPT: usize = 8;

/// How many joins of groups are remembered until the device answers
/// them.
const GROUP_WRITES_KEPT: usize = 4;

/// The settings half of the communicator's node.
pub struct Settings<P> {
    model: Model,
    exchange: LocalExchange<P>,
    /// The setting each recent write changed, oldest first.
    writes: Deque<(WriteId, Setting), WRITES_KEPT>,
    /// Peers saved, or with `false` forgotten, that the device has yet to
    /// answer for, oldest first.
    peer_writes: Deque<(WriteId, [u8; 32], bool), PEER_WRITES_KEPT>,
    /// Groups joined (`true`) or left that the device has yet to answer
    /// for, oldest first.
    group_writes: Deque<(WriteId, ShortGroupId, bool), GROUP_WRITES_KEPT>,
    /// Groups the device would not join, for the chats to let go of.
    refused_joins: Vec<ShortGroupId, GROUP_WRITES_KEPT>,
    /// When to ask the device to save.
    save_at: Option<u64>,
    /// Whether the device's saved state at boot has been looked at.
    boot_checked: bool,
    /// When the airtime spent is next read.
    airtime_at: u64,
    /// When the counters are next read, while they are watched.
    statistics_at: Option<u64>,
    /// When the Wi-Fi signal is next read, while it is watched.
    wifi_at: Option<u64>,
    /// A network being saved: the insert, its name, and the mode to try
    /// instead should the device not do the one tried.
    wifi_save: Option<(WriteId, Ssid, bool, Option<SecurityMode>)>,
    /// What the interface knows of the limits beyond their properties.
    #[cfg(feature = "limits")]
    limits: limits::LimitsState,
    now_ms: u64,
}

impl<P: LocalPort> Settings<P> {
    /// Settings read over `port`. Nothing is known until the first
    /// [`Settings::pump`] has asked and the device has answered.
    pub fn new(port: P) -> Self {
        let mut model = Model::new();
        model.refresh();
        Self {
            model,
            exchange: LocalExchange::new(port),
            writes: Deque::new(),
            peer_writes: Deque::new(),
            group_writes: Deque::new(),
            refused_joins: Vec::new(),
            save_at: None,
            boot_checked: false,
            airtime_at: AIRTIME_READ_MS,
            statistics_at: None,
            wifi_at: None,
            wifi_save: None,
            #[cfg(feature = "limits")]
            limits: limits::LimitsState::default(),
            now_ms: 0,
        }
    }

    pub fn port(&self) -> &P {
        self.exchange.port()
    }

    /// Whether every setting has been read once.
    pub fn primed(&self) -> bool {
        self.boot_checked
    }

    /// Hands what is waiting to the device and takes in what has come back,
    /// passing on what the interface should hear to `events`. The board
    /// calls it after the interface has changed something, and whenever
    /// the device has something for it.
    pub fn pump(&mut self, now_ms: u64, events: &mut impl FnMut(NodeEvent)) {
        self.now_ms = now_ms;
        if now_ms >= self.airtime_at {
            self.airtime_at = now_ms + AIRTIME_READ_MS;
            self.model.read(prop::PHY_DUTY_NOW);
        }
        if self.statistics_at.is_some_and(|at| now_ms >= at) {
            self.statistics_at = Some(now_ms + STATISTICS_READ_MS);
            self.read_statistics();
        }
        if self.wifi_at.is_some_and(|at| now_ms >= at) {
            self.wifi_at = Some(now_ms + WIFI_READ_MS);
            self.model.read(prop::WIFI_RSSI);
        }
        if self.save_at.is_some_and(|at| now_ms >= at) {
            self.save_at = None;
            // The device refuses a save only when it has no saved state to
            // keep, which no change made here can fix.
            let _ = self.model.save();
        }
        // Calls into the limits the port could not take go first: an
        // admission ahead of the save it allows.
        #[cfg(feature = "limits")]
        self.limits.retry(self.exchange.port_mut());
        loop {
            self.model.pump(&mut self.exchange, now_ms);
            let mut took = false;
            while let Some(event) = self.model.next_event() {
                took = true;
                self.take(event, events);
            }
            // Until nothing comes back at once: a save asked for here, or
            // an answer a port gave while being asked.
            if !self.check_boot() && !took {
                break;
            }
        }
        #[cfg(feature = "limits")]
        if self.limits.take(self.exchange.port_mut(), now_ms) {
            events(NodeEvent::SettingsChanged);
        }
    }

    /// When [`Settings::pump`] next has something to do without being
    /// woken by the device.
    pub fn next_deadline(&self) -> Option<u64> {
        let soonest = [
            self.save_at,
            self.statistics_at,
            self.wifi_at,
            self.exchange.next_deadline(),
        ]
        .into_iter()
        .flatten()
        .fold(self.airtime_at, u64::min);
        Some(soonest)
    }

    /// Keeps the counters being read while `on`: at the next pump, and
    /// every [`STATISTICS_READ_MS`] after.
    pub fn watch_statistics(&mut self, on: bool) {
        match (on, self.statistics_at) {
            (true, None) => self.statistics_at = Some(self.now_ms),
            (false, Some(_)) => self.statistics_at = None,
            _ => {}
        }
    }

    /// Asks the device for its counters, how long it has run, and the
    /// airtime spent, as far as it keeps them.
    fn read_statistics(&mut self) {
        self.model.read(prop::UPTIME);
        self.model.read(prop::RESET_REASON);
        if self.model.has_cap(cap::PHY_DUTY_LIMIT) == Some(true) {
            self.model.read(prop::PHY_DUTY_NOW);
        }
        if self.model.has_cap(cap::STATS) == Some(true) {
            for key in STATISTICS {
                self.model.read(key);
            }
        }
    }

    fn take(&mut self, event: Event, events: &mut impl FnMut(NodeEvent)) {
        match event {
            Event::Changed(_) | Event::Resync | Event::Overflowed => {
                events(NodeEvent::SettingsChanged)
            }
            Event::Written { id, outcome, .. } => {
                if self
                    .wifi_save
                    .as_ref()
                    .is_some_and(|(write, ..)| *write == id)
                {
                    self.wifi_saved(outcome, events);
                    return;
                }
                if self.peer_writes.iter().any(|(write, ..)| *write == id) {
                    self.peer_writes.retain(|(write, ..)| *write != id);
                    events(NodeEvent::SettingsChanged);
                    return;
                }
                if let Some(&(_, short_id, joined)) =
                    self.group_writes.iter().find(|(write, ..)| *write == id)
                {
                    self.group_writes.retain(|(write, ..)| *write != id);
                    // An answer that went astray says nothing: the device
                    // is read again, and the group stays until it says.
                    let refused = matches!(
                        outcome,
                        WriteOutcome::Refused(_) | WriteOutcome::Skipped | WriteOutcome::Unsent
                    );
                    if joined && refused && !self.model.groups().any(|held| *held == short_id.0) {
                        _ = self.refused_joins.push(short_id);
                    }
                    return;
                }
                let Some(setting) = self
                    .writes
                    .iter()
                    .find(|(write, _)| *write == id)
                    .map(|&(_, setting)| setting)
                else {
                    return;
                };
                match outcome {
                    WriteOutcome::Applied | WriteOutcome::Adjusted => {
                        if matters(setting) {
                            self.save_if_unsaved();
                        }
                        events(NodeEvent::SettingsChanged);
                    }
                    WriteOutcome::Refused(_)
                    | WriteOutcome::Skipped
                    | WriteOutcome::Unknown
                    | WriteOutcome::Unsent => events(NodeEvent::SettingRefused(setting)),
                }
            }
            Event::Saved { .. } | Event::Unavailable { .. } => {}
        }
    }

    /// At first boot nothing is saved: save, so that a snapshot is in
    /// effect from then on. Returns whether a save was asked for.
    fn check_boot(&mut self) -> bool {
        if self.boot_checked
            || !matches!(self.model.freshness(prop::SAVED), Freshness::Fresh { .. })
        {
            return false;
        }
        self.boot_checked = true;
        if self.model.saved() != Some(saved::NONE) {
            return false;
        }
        _ = self.model.set_radio_enabled(true);
        self.model.save().is_ok()
    }

    /// A change that would matter if it were lost is saved, unless the
    /// device kept a snapshot in step with it already.
    fn save_if_unsaved(&mut self) {
        if self.model.saved() != Some(saved::CURRENT) {
            self.save_at = Some(self.now_ms + SAVE_DELAY_MS);
        }
    }

    // ─── Changes ─────────────────────────────────────────────────────
    //
    // Each returns whether the change was taken: false when the device
    // cannot have it, such as a property it does not have. The change goes
    // out at the next pump.

    pub fn set_name(&mut self, name: &str) -> bool {
        let write = self.model.set_device_name(name);
        self.written(Setting::Name, write)
    }

    /// Adopts the vetted profile at `index`.
    pub fn set_profile(&mut self, index: usize) -> bool {
        let Some(profile) = VETTED.get(index) else {
            return false;
        };
        let write = self.model.set_profile(profile);
        self.written(Setting::Profile, write)
    }

    pub fn set_transmit_power(&mut self, dbm: i8) -> bool {
        let write = self.model.set_tx_power_dbm(dbm);
        self.written(Setting::TransmitPower, write)
    }

    pub fn set_frequency(&mut self, khz: u32) -> bool {
        let write = self.model.set_freq_khz(khz);
        self.written(Setting::Frequency, write)
    }

    pub fn set_bandwidth(&mut self, hz: u32) -> bool {
        let write = self.model.set_lora_bw_hz(hz);
        self.written(Setting::Bandwidth, write)
    }

    pub fn set_spreading_factor(&mut self, sf: u8) -> bool {
        let write = self.model.set_lora_sf(sf);
        self.written(Setting::SpreadingFactor, write)
    }

    pub fn set_coding_rate(&mut self, denominator: u8) -> bool {
        let write = self.model.set_lora_cr(denominator);
        self.written(Setting::CodingRate, write)
    }

    /// Sets the duty-cycle limit, where the device has one.
    pub fn set_transmit_limit(&mut self, limit: u16) -> bool {
        if self.model.has_cap(cap::PHY_DUTY_LIMIT) != Some(true) {
            return false;
        }
        let write = self.model.set_duty_limit(limit);
        self.written(Setting::TransmitLimit, write)
    }

    pub fn set_radio_enabled(&mut self, on: bool) -> bool {
        let write = self.model.set_radio_enabled(on);
        self.written(Setting::Radio, write)
    }

    pub fn set_bluetooth_enabled(&mut self, on: bool) -> bool {
        let write = self.model.set_bluetooth_enabled(on);
        self.written(Setting::Bluetooth, write)
    }

    #[cfg(feature = "sound")]
    pub fn set_sound_enabled(&mut self, on: bool) -> bool {
        let write = self.model.set_sound_enabled(on);
        self.written(Setting::Sound, write)
    }

    #[cfg(feature = "sound")]
    pub fn set_sound_volume(&mut self, volume: u8) -> bool {
        let write = self.model.set_sound_volume(volume);
        self.written(Setting::Volume, write)
    }

    pub fn set_setup_complete(&mut self, complete: bool) -> bool {
        let write = self.model.set_setup_complete(complete);
        self.written(Setting::Setup, write)
    }

    pub fn set_test_message_alerts(&mut self, on: bool) -> bool {
        let write = self.model.set_test_message_alerts(on);
        self.written(Setting::TestMessageAlerts, write)
    }

    pub fn set_refuse_strangers(&mut self, refuse: bool) -> bool {
        let write = self.model.set_refuse_strangers(refuse);
        self.written(Setting::RefuseStrangers, write)
    }

    pub fn set_pairing(&mut self, open: bool) -> bool {
        let write = self.model.set_pairing(open);
        self.written(Setting::Pairing, write)
    }

    pub fn clear_pairings(&mut self) -> bool {
        let write = self.model.clear_pairings();
        self.written(Setting::Pairing, write)
    }

    /// Erases everything the device keeps and restarts it. Returns whether
    /// it was asked.
    pub fn factory_reset(&mut self) -> bool {
        self.model.factory_reset().is_ok()
    }

    /// Restarts the device, keeping what it has saved. Returns whether it
    /// was asked.
    pub fn restart(&mut self) -> bool {
        self.model.reboot().is_ok()
    }

    pub fn set_gnss_enabled(&mut self, on: bool) -> bool {
        let write = self.model.set_gnss_enabled(on);
        self.written(Setting::Gnss, write)
    }

    pub fn set_forwarding(&mut self, forwarding: Forwarding) -> bool {
        let write = self.model.set_forwarding(match forwarding {
            Forwarding::Off => repeater_mode::OFF,
            Forwarding::On => repeater_mode::ON,
            Forwarding::Adaptive => repeater_mode::ADAPTIVE,
        });
        self.written(Setting::Forwarding, write)
    }

    pub fn set_share_location(&mut self, on: bool) -> bool {
        let write = self.model.set_share_location(on);
        self.written(Setting::ShareLocation, write)
    }

    pub fn set_keyboard(&mut self, settings: KeyboardSettings) -> bool {
        let mut aids = 0;
        if settings.capitalize {
            aids |= keyboard_aids::CAPITALIZE;
        }
        if settings.period {
            aids |= keyboard_aids::PERIOD;
        }
        // Key repeat's two values go only to a device whose keys repeat.
        let (delay, interval) = settings
            .repeat
            .map(|r| (r.delay.to_le_bytes(), r.interval.to_le_bytes()))
            .unwrap_or_default();
        let writes: [(u32, &[u8]); 4] = [
            (prop::KEYBOARD_AIDS, &[aids]),
            (prop::KEYBOARD_LIGHT, &[u8::from(settings.light)]),
            (prop::KEYBOARD_REPEAT_DELAY, &delay),
            (prop::KEYBOARD_REPEAT_INTERVAL, &interval),
        ];
        let repeats = cfg!(feature = "key-repeat") && settings.repeat.is_some();
        let write = self.model.set_many(&writes[..if repeats { 4 } else { 2 }]);
        self.written(Setting::Keyboard, write)
    }

    #[cfg(feature = "directional")]
    pub fn set_directions(&mut self, enabled: Directions) -> bool {
        // The interface's directions are the property's bits as they are.
        const _: () = assert!(
            Directions::UP.0 == directions::UP
                && Directions::DOWN.0 == directions::DOWN
                && Directions::LEFT.0 == directions::LEFT
                && Directions::RIGHT.0 == directions::RIGHT
        );
        let write = self.model.set_directions_enabled(enabled.0);
        self.written(Setting::Directions, write)
    }

    pub fn set_clock_automatic(&mut self, on: bool) -> bool {
        let write = self.model.set_gnss_time_trust(on);
        self.written(Setting::Clock, write)
    }

    pub fn set_time(&mut self, time: u32) -> bool {
        let write = self.model.set_time(Some(time));
        self.written(Setting::Time, write)
    }

    pub fn set_zone(&mut self, rule: &str) -> bool {
        let write = self.model.set_tz_rule(rule);
        self.written(Setting::Clock, write)
    }

    pub fn set_hour24(&mut self, on: bool) -> bool {
        let write = self.model.set_time_24h(on);
        self.written(Setting::Clock, write)
    }

    pub fn set_brightness(&mut self, brightness: u8) -> bool {
        let write = self.model.set_brightness(brightness);
        self.written(Setting::Brightness, write)
    }

    pub fn set_auto_lock(&mut self, seconds: u16) -> bool {
        let write = self.model.set_display_timeout(seconds);
        self.written(Setting::AutoLock, write)
    }

    // ─── Wi-Fi ───────────────────────────────────────────────────────

    pub fn set_wifi_enabled(&mut self, on: bool) -> bool {
        let write = self.model.set_wifi_enabled(on);
        self.written(Setting::Wifi, write)
    }

    /// Scans, after reading what the last one heard so the list has
    /// something until this one reports.
    pub fn scan_wifi(&mut self) -> bool {
        if self.model.raw(prop::WIFI_SCAN_RESULTS).is_none() {
            self.model.read(prop::WIFI_SCAN_RESULTS);
        }
        let write = self.model.scan_wifi();
        self.written(Setting::Wifi, write)
    }

    /// Keeps the signal being read while `on`: at the next pump, and
    /// every [`WIFI_READ_MS`] after.
    pub fn watch_wifi(&mut self, on: bool) {
        self.wifi_at = on.then_some(self.now_ms);
    }

    /// Joins the saved network `ssid` and stays on it; the empty name
    /// leaves the network in use and joins nothing.
    pub fn join_wifi(&mut self, ssid: &[u8]) -> bool {
        let write = self.model.set_wifi_network(ssid);
        self.written(Setting::Wifi, write)
    }

    /// Saves a network to join by itself, then joins it once saved. A
    /// network that offers WPA2 and WPA3 is saved at WPA2, so it joins
    /// either way; Enhanced Open steps down to open where the device has
    /// no Enhanced Open.
    pub fn save_wifi(
        &mut self,
        ssid: &[u8],
        security: WifiSecurity,
        password: &str,
        hidden: bool,
    ) -> bool {
        let (mode, fallback) = match security {
            WifiSecurity::Open => (SecurityMode::Open, None),
            WifiSecurity::Owe => (SecurityMode::Owe, Some(SecurityMode::Open)),
            WifiSecurity::Wpa => (SecurityMode::Wpa, None),
            WifiSecurity::Wpa2 | WifiSecurity::Wpa2Wpa3 => (SecurityMode::Wpa2, None),
            WifiSecurity::Wpa3 => (SecurityMode::Wpa3, None),
            WifiSecurity::Other => return false,
        };
        let Ok(name) = Ssid::from_slice(ssid) else {
            return false;
        };
        let write = self.model.save_wifi_network(&NetworkEntry {
            hidden,
            raw_key: false,
            manual: false,
            security: mode,
            ssid,
            credential: password.as_bytes(),
        });
        let Ok(id) = write else {
            return false;
        };
        self.wifi_save = Some((id, name, hidden, fallback));
        true
    }

    /// How a save went: joined once applied, tried again in the mode to
    /// step down to, or refused.
    fn wifi_saved(&mut self, outcome: WriteOutcome, events: &mut impl FnMut(NodeEvent)) {
        let Some((_, ssid, hidden, fallback)) = self.wifi_save.take() else {
            return;
        };
        match (outcome, fallback) {
            (WriteOutcome::Applied | WriteOutcome::Adjusted, _) => {
                self.save_if_unsaved();
                if !self.join_wifi(&ssid) {
                    events(NodeEvent::SettingRefused(Setting::Wifi));
                }
            }
            (WriteOutcome::Refused(Status::UNIMPLEMENTED), Some(mode)) => {
                let write = self.model.save_wifi_network(&NetworkEntry {
                    hidden,
                    raw_key: false,
                    manual: false,
                    security: mode,
                    ssid: &ssid,
                    credential: &[],
                });
                match write {
                    Ok(id) => self.wifi_save = Some((id, ssid, hidden, None)),
                    Err(_) => events(NodeEvent::SettingRefused(Setting::Wifi)),
                }
            }
            (WriteOutcome::Refused(Status::NOMEM), _) => {
                events(NodeEvent::SettingRefused(Setting::WifiFull));
            }
            _ => events(NodeEvent::SettingRefused(Setting::Wifi)),
        }
    }

    /// Whether the saved network `ssid` joins by itself. Its password
    /// stays as it is.
    pub fn set_wifi_auto_join(&mut self, ssid: &[u8], on: bool) -> bool {
        let Some(saved) = self.saved_wifi(ssid) else {
            return false;
        };
        let entry = NetworkEntry {
            manual: !on,
            credential: &[],
            ..saved
        };
        let write = self.model.save_wifi_network(&entry);
        self.written(Setting::Wifi, write)
    }

    pub fn change_wifi_password(&mut self, ssid: &[u8], password: &str) -> bool {
        let Some(saved) = self.saved_wifi(ssid) else {
            return false;
        };
        let entry = NetworkEntry {
            credential: password.as_bytes(),
            ..saved
        };
        let write = self.model.save_wifi_network(&entry);
        self.written(Setting::Wifi, write)
    }

    /// The saved network `ssid` as the device reports it, credential-free,
    /// under the name asked for.
    fn saved_wifi<'a>(&self, ssid: &'a [u8]) -> Option<NetworkEntry<'a>> {
        let saved = self
            .model
            .wifi_networks()
            .find(|entry| entry.ssid == ssid)?;
        Some(NetworkEntry {
            hidden: saved.hidden,
            raw_key: false,
            manual: saved.manual,
            security: saved.security,
            ssid,
            credential: &[],
        })
    }

    pub fn forget_wifi(&mut self, ssid: &[u8]) -> bool {
        let write = self.model.forget_wifi_network(ssid);
        self.written(Setting::Wifi, write)
    }

    pub fn set_ip_multicast(&mut self, on: bool) -> bool {
        let write = self.model.set_lan_bearer_enabled(on);
        self.written(Setting::IpMulticast, write)
    }

    /// Keeps `key` among the device's peers.
    pub fn save_peer(&mut self, key: &[u8; 32]) -> bool {
        let write = self.model.save_peer(key);
        self.peer_written(key, true, write)
    }

    /// No longer keeps `key` among the device's peers.
    pub fn forget_peer(&mut self, key: &[u8; 32]) -> bool {
        let write = self.model.forget_peer(key);
        self.peer_written(key, false, write)
    }

    /// Has the device join the group `key`, whose short group ID is
    /// `short_id`.
    pub fn join_group(&mut self, key: &[u8; 32], short_id: ShortGroupId) -> bool {
        let Ok(id) = self.model.join_group(key) else {
            return false;
        };
        self.group_written(id, short_id, true);
        true
    }

    /// Asks the device to let go of the group `key`, whose short group ID is
    /// `short_id`. It is no longer among [`Settings::groups`] from now on,
    /// unless the device refuses.
    pub fn leave_group(&mut self, key: &[u8; 32], short_id: ShortGroupId) -> bool {
        let Ok(id) = self.model.leave_group(key) else {
            return false;
        };
        self.group_written(id, short_id, false);
        true
    }

    /// Keeps the write `id`, which joins (`joined`) or leaves `short_id`,
    /// for the device's answer, in place of any earlier one for the same
    /// group.
    fn group_written(&mut self, id: WriteId, short_id: ShortGroupId, joined: bool) {
        self.group_writes.retain(|&(_, kept, _)| kept != short_id);
        if self.group_writes.is_full() {
            self.group_writes.pop_front();
        }
        let _ = self.group_writes.push_back((id, short_id, joined));
    }

    /// The groups the device would not join since last asked.
    pub fn take_refused_joins(&mut self) -> Vec<ShortGroupId, GROUP_WRITES_KEPT> {
        core::mem::take(&mut self.refused_joins)
    }

    fn peer_written(
        &mut self,
        key: &[u8; 32],
        saved: bool,
        write: Result<WriteId, Refusal>,
    ) -> bool {
        let Ok(id) = write else {
            return false;
        };
        if self.peer_writes.is_full() {
            self.peer_writes.pop_front();
        }
        let _ = self.peer_writes.push_back((id, *key, saved));
        true
    }

    // ─── Limits ──────────────────────────────────────────────────────

    /// How the device's own interface is limited, on a device that limits
    /// it.
    #[cfg(feature = "limits")]
    pub fn limits(&self) -> Option<Limits> {
        let shown = match self.model.intended(prop::LIMITS) {
            Some(Value::U8(level)) => Some(level),
            _ => None,
        };
        self.limits_at(shown)
    }

    /// The limits as they are enforced: the stricter of the level the
    /// session last told (or else the device last reported) and one being
    /// written, so that a change the device has yet to take opens no gate
    /// here.
    #[cfg(feature = "limits")]
    fn enforced(&self) -> Option<Limits> {
        let pending = self
            .model
            .pending(prop::LIMITS)
            .and_then(|value| value.first().copied());
        let current = self.limits.told_level().or(self.model.limits());
        self.limits_at(pending.max(current))
    }

    /// The limits at the raw level `raw`, on a device that limits its
    /// interface: one whose session tells how they stand, or which
    /// advertises it.
    #[cfg(feature = "limits")]
    fn limits_at(&self, raw: Option<u8>) -> Option<Limits> {
        if !self.limits.heard() && self.model.has_cap(cap::LIMITS) != Some(true) {
            return None;
        }
        self.limits.limits(raw)
    }

    /// Whether what `level` covers needs the PIN now.
    #[cfg(feature = "limits")]
    pub fn limited(&self, level: LimitsLevel) -> bool {
        self.enforced().is_some_and(|limits| limits.covers(level))
    }

    /// Whether only saved peers are accepted: limits that cover the peers,
    /// whether or not the PIN was entered.
    #[cfg(feature = "limits")]
    pub fn saved_only(&self) -> bool {
        self.enforced()
            .is_some_and(|limits| limits.level >= LimitsLevel::Supervised)
    }

    #[cfg(feature = "limits")]
    pub fn set_limits(&mut self, level: LimitsLevel) -> bool {
        // Limited with no PIN to enter, the interface could never lift
        // them: the device refuses, and so does this.
        if level != LimitsLevel::Off && !self.limits().is_some_and(|limits| limits.pin_set) {
            return false;
        }
        let raw = match level {
            LimitsLevel::Off => limit_level::OFF,
            LimitsLevel::Settings => limit_level::SETTINGS,
            LimitsLevel::Supervised => limit_level::SUPERVISED,
        };
        let write = self.model.set_limits(raw);
        self.written(Setting::Limits, write)
    }

    /// Sets the PIN, or with `""` removes it. Never kept here.
    #[cfg(feature = "limits")]
    pub fn set_limits_pin(&mut self, pin: &str) -> bool {
        let write = self.model.set_limits_pin(pin.as_bytes());
        self.written(Setting::LimitsPin, write)
    }

    /// Enters `pin` at `now_ms`. The outcome when it is known at once;
    /// otherwise the session's answer follows as
    /// [`NodeEvent::SettingsChanged`].
    #[cfg(feature = "limits")]
    pub fn unlock(&mut self, pin: &str, now_ms: u64) -> Option<Unlock> {
        self.limits.unlock(self.exchange.port_mut(), pin, now_ms)
    }

    /// What the PIN last entered came to, once.
    #[cfg(feature = "limits")]
    pub fn unlock_outcome(&mut self) -> Option<Unlock> {
        self.limits.take_outcome()
    }

    /// Seconds until a PIN is checked again, at `now_ms`.
    #[cfg(feature = "limits")]
    pub fn unlock_wait(&self, now_ms: u64) -> u32 {
        self.limits.wait_s(now_ms)
    }

    /// The device locked. What was changed before it did goes to the
    /// device first, while the PIN still lifts the limits.
    #[cfg(feature = "limits")]
    pub fn relock(&mut self) {
        self.model.pump(&mut self.exchange, self.now_ms);
        self.limits.relock(self.exchange.port_mut());
    }

    /// A contact exchange in person completed with `peer`, whom the
    /// interface may then save while the peers are limited; or, with
    /// `None`, it closed.
    #[cfg(feature = "limits")]
    pub fn admit(&mut self, peer: Option<[u8; 32]>) {
        self.limits.admit(self.exchange.port_mut(), peer);
    }

    /// Whether `peer` may be saved now.
    #[cfg(feature = "limits")]
    pub fn may_save(&self, peer: &[u8; 32]) -> bool {
        !self.limited(LimitsLevel::Supervised) || self.limits.admitted(peer)
    }

    /// `PROP_DEV_ADMINS`, on a device managed across the mesh.
    #[cfg(feature = "limits")]
    pub fn admins(&self) -> alloc::vec::Vec<[u8; 32]> {
        self.model.admins().copied().collect()
    }

    #[cfg(feature = "limits")]
    pub fn add_admin(&mut self, key: &[u8; 32]) -> bool {
        let write = self.model.add_admin(key);
        self.written(Setting::Administrators, write)
    }

    #[cfg(feature = "limits")]
    pub fn remove_admin(&mut self, key: &[u8; 32]) -> bool {
        let write = self.model.remove_admin(key);
        self.written(Setting::Administrators, write)
    }

    fn written(&mut self, setting: Setting, write: Result<WriteId, Refusal>) -> bool {
        let Ok(id) = write else {
            return false;
        };
        if self.writes.is_full() {
            self.writes.pop_front();
        }
        let _ = self.writes.push_back((id, setting));
        true
    }

    // ─── Reads ───────────────────────────────────────────────────────

    /// `PROP_DEV_KEY`: the device identity, once read.
    pub fn key(&self) -> Option<&[u8; 32]> {
        self.model.device_key()
    }

    /// The device identity's address.
    pub fn address(&self) -> String<44> {
        self.key().map(address).unwrap_or_default()
    }

    /// Takes in the record the store keeps of the device's lists, as the
    /// device lays it out: a count, then the items of `PROP_DEV_PEERS`,
    /// and then its groups. The device may hold more peers than it can
    /// return from a read; this is how the model knows them all.
    pub fn know_lists(&mut self, record: Option<&[u8]>) {
        let peers = record
            .and_then(<[u8]>::split_first)
            .and_then(|(&count, items)| items.get(..usize::from(count) * 32))
            .unwrap_or_default();
        self.model.know(prop::DEV_PEERS, peers);
    }

    /// The device identity's peers: what `PROP_DEV_PEERS` holds once the
    /// device has answered every save and forget asked of it.
    pub fn peers(&self) -> alloc::vec::Vec<[u8; 32]> {
        let mut peers: alloc::vec::Vec<[u8; 32]> = self.model.peers().copied().collect();
        for (_, key, saved) in &self.peer_writes {
            peers.retain(|peer| peer != key);
            if *saved {
                peers.push(*key);
            }
        }
        peers
    }

    /// The groups the device identity holds, by short group ID, and those it
    /// has been asked to join and has yet to answer for, less those it has
    /// been asked to leave.
    pub fn groups(&self) -> impl Iterator<Item = ShortGroupId> + '_ {
        let joining = self
            .group_writes
            .iter()
            .filter(|&&(_, _, joined)| joined)
            .map(|&(_, short_id, _)| short_id)
            .filter(|short_id| !self.model.groups().any(|held| *held == short_id.0));
        let leaving = |short_id: &ShortGroupId| {
            self.group_writes
                .iter()
                .any(|&(_, kept, joined)| !joined && kept == *short_id)
        };
        self.model
            .groups()
            .map(|short_id| ShortGroupId(*short_id))
            .filter(move |short_id| !leaving(short_id))
            .chain(joining)
    }

    /// How the device identity is drawn: its key's leading octets as the
    /// fill, and its address's first characters as the lettering.
    pub fn avatar(&self) -> AvatarStyle {
        let key = self.key().copied().unwrap_or_default();
        let address = self.address();
        AvatarStyle::peer(
            [key[0], key[1], key[2]],
            address.get(..4).unwrap_or_default(),
            PeerShape::Circle,
        )
    }

    /// The link that shares the device identity: its address, and its
    /// contact once the device has given one.
    pub fn share_uri(&self) -> Option<ShareUri> {
        self.key()?;
        let mut uri = ShareUri::new();
        uri.push_str("umsh:n:").ok()?;
        uri.push_str(&self.address()).ok()?;
        if let Some(contact) = self.contact() {
            let mut whole = uri.clone();
            let carried = whole.push(':').is_ok()
                && whole
                    .push_str(&umsh_uri::encode_base58_bytes(contact))
                    .is_ok();
            if carried {
                uri = whole;
            }
        }
        Some(uri)
    }

    /// Asks the device afresh for its contact: its node identity as it is
    /// kept, signed (`PROP_IDENT_CONTACT`). Each one is dated as it is
    /// signed.
    pub fn read_contact(&mut self) {
        self.model.read(prop::IDENT_CONTACT);
    }

    /// Asks the device afresh for what a contact exchange uses: its
    /// contact, and the longest frame's airtime.
    pub fn read_for_meet(&mut self) {
        self.read_contact();
        self.model.read(prop::PHY_T_FRAME);
    }

    /// The device identity's contact, signed, as last read.
    pub fn contact(&self) -> Option<&[u8]> {
        self.model.raw(prop::IDENT_CONTACT)
    }

    /// The longest frame's airtime at the radio's settings, in
    /// milliseconds (`PROP_PHY_T_FRAME`).
    pub fn frame_ms(&self) -> Option<u32> {
        self.u32(prop::PHY_T_FRAME)
    }

    pub fn device_name(&self) -> String<24> {
        let mut name = String::new();
        if let Some(Value::Text(text)) = self.model.intended(prop::DEV_NAME) {
            for c in text.chars() {
                if name.push(c).is_err() {
                    break;
                }
            }
        }
        name
    }

    pub fn radio(&self) -> RadioSettings {
        let (freq, bw, sf, cr) = (
            self.u32(prop::PHY_FREQ),
            self.u32(prop::PHY_LORA_BW),
            self.u8(prop::PHY_LORA_SF),
            self.u8(prop::PHY_LORA_CR),
        );
        let profile = match (freq, bw, sf, cr) {
            (Some(freq), Some(bw), Some(sf), Some(cr)) => VETTED
                .iter()
                .position(|profile| profile.interoperates_with(freq, bw, sf, cr))
                .map_or(Profile::Custom, Profile::Vetted),
            _ => Profile::Custom,
        };
        let airtime = self.model.duty_now().map_or(0, tenths_of_a_percent);
        RadioSettings {
            enabled: self.bool(prop::PHY_ENABLED).unwrap_or(false),
            profile,
            forwarding: match self.u8(prop::MAC_REPEATER_MODE) {
                Some(repeater_mode::ADAPTIVE) => Forwarding::Adaptive,
                // A mode newer than this build still forwards.
                Some(mode) if mode != repeater_mode::OFF => Forwarding::On,
                _ => Forwarding::Off,
            },
            transmit_power: match self.model.intended(prop::PHY_TX_POWER) {
                Some(Value::I8(dbm)) => dbm,
                _ => 0,
            },
            airtime,
            frequency_khz: freq.unwrap_or(0),
            bandwidth_hz: bw.unwrap_or(0),
            spreading_factor: sf.unwrap_or(0),
            coding_rate: cr.unwrap_or(0),
            transmit_limit: if self.model.has_cap(cap::PHY_DUTY_LIMIT) == Some(true) {
                self.u16(prop::PHY_DUTY_LIMIT)
            } else {
                None
            },
        }
    }

    /// Whether Bluetooth is on, where the device has it.
    pub fn bluetooth_enabled(&self) -> Option<bool> {
        self.model
            .has_cap(cap::BLE)?
            .then(|| self.bool(prop::BLE_ENABLED).unwrap_or(true))
    }

    /// Whether the device plays its sounds, where it has a sounder.
    pub fn sound_enabled(&self) -> Option<bool> {
        cfg!(feature = "sound").then(|| self.bool(prop::SOUND_ENABLED).unwrap_or(true))
    }

    #[cfg(feature = "sound")]
    pub fn sound_volume(&self) -> u8 {
        self.u8(prop::SOUND_VOLUME).unwrap_or(DEFAULT_SOUND_VOLUME)
    }

    /// Whether the device restarts on command, and so can also be reset
    /// to how it left the factory.
    pub fn can_restart(&self) -> bool {
        self.model.has_cap(cap::REBOOT) == Some(true)
    }

    /// Whether the device has been set up, once read.
    pub fn setup_complete(&self) -> Option<bool> {
        self.bool(prop::SETUP_COMPLETE)
    }

    /// Whether test messages on `EMERGENCY` call for attention, once read.
    pub fn test_message_alerts(&self) -> Option<bool> {
        self.bool(prop::TEST_MESSAGE_ALERTS)
    }

    /// Whether the device identity declines what senders it has not
    /// accepted ask acknowledgment for, once read; `None` on a device
    /// without the setting.
    pub fn refuse_strangers(&self) -> Option<bool> {
        self.bool(prop::REFUSE_STRANGERS)
    }

    /// Whether the GNSS receiver is on, where the device has one.
    pub fn gnss_enabled(&self) -> Option<bool> {
        self.model
            .has_cap(cap::GNSS)?
            .then(|| self.bool(prop::GNSS_ENABLED).unwrap_or(false))
    }

    /// Whether fixes refresh the identity's advertised position, where the
    /// device has a receiver.
    pub fn share_location(&self) -> Option<bool> {
        self.model
            .has_cap(cap::GNSS)?
            .then(|| self.bool(prop::GNSS_IDENT_UPDATE).unwrap_or(false))
    }

    pub fn keyboard(&self) -> KeyboardSettings {
        let aids = self.u8(prop::KEYBOARD_AIDS).unwrap_or(keyboard_aids::ALL);
        KeyboardSettings {
            capitalize: aids & keyboard_aids::CAPITALIZE != 0,
            period: aids & keyboard_aids::PERIOD != 0,
            light: self.bool(prop::KEYBOARD_LIGHT).unwrap_or(true),
            #[cfg(feature = "key-repeat")]
            repeat: Some(KeyRepeat {
                delay: self
                    .u16(prop::KEYBOARD_REPEAT_DELAY)
                    .unwrap_or(DEFAULT_KEYBOARD_REPEAT_DELAY_MS),
                interval: self
                    .u16(prop::KEYBOARD_REPEAT_INTERVAL)
                    .unwrap_or(DEFAULT_KEYBOARD_REPEAT_INTERVAL_MS),
            }),
            #[cfg(not(feature = "key-repeat"))]
            repeat: None,
        }
    }

    /// The directions the device's directional control acts in: every
    /// one until the device has said.
    #[cfg(feature = "directional")]
    pub fn directions(&self) -> Directions {
        Directions(self.u8(prop::DIRECTIONS_ENABLED).unwrap_or(directions::ALL))
    }

    pub fn brightness(&self) -> u8 {
        self.u8(prop::DISPLAY_BRIGHTNESS)
            .unwrap_or(DEFAULT_DISPLAY_BRIGHTNESS)
    }

    /// How long the screen stays lit without input, in seconds, 0 for
    /// never.
    pub fn auto_lock(&self) -> u16 {
        self.u16(prop::DISPLAY_TIMEOUT)
            .unwrap_or(DEFAULT_DISPLAY_TIMEOUT_S)
    }

    /// Wi-Fi as it stands, read into `reading`. While a scan has cleared
    /// what it heard and heard nothing yet, the networks listed before
    /// stay listed.
    pub fn wifi(&self, reading: &mut WifiReading) {
        reading.enabled = self
            .model
            .has_cap(cap::WIFI)
            .and_then(|has| has.then(|| self.model.wifi_enabled().unwrap_or(false)));
        reading.current =
            Ssid::from_slice(self.model.wifi_network().unwrap_or_default()).unwrap_or_default();
        let link = self.model.wifi_link().unwrap_or_default();
        let addressed = self.model.ipv4_state() == Some(FamilyState::Ready);
        reading.status = match (link.state, link.reason) {
            (LinkState::Up, _) if addressed || self.model.has_cap(cap::IPV4) != Some(true) => {
                WifiStatus::Connected
            }
            (LinkState::Up, _) => WifiStatus::GettingAddress,
            (_, LinkReason::Auth) => WifiStatus::WrongPassword,
            (_, LinkReason::NotFound) => WifiStatus::NotInRange,
            (_, LinkReason::Rejected | LinkReason::Other) => WifiStatus::Refused,
            _ => WifiStatus::Joining,
        };
        reading.searching = reading.current.is_empty() && link.state == LinkState::Connecting;
        let up = link.state == LinkState::Up;
        reading.rssi = self.model.wifi_rssi().filter(|_| up);
        reading.channel = link
            .association
            .filter(|_| up)
            .and_then(|association| channel(association.frequency_mhz));
        reading.address = self
            .model
            .ipv4_address()
            .filter(|_| up && addressed)
            .map(|address| address.address);
        let forwards = self.model.has_cap(cap::LAN_BEARER) == Some(true)
            && self.model.has_cap(cap::REPEATER) == Some(true);
        reading.ip_multicast = forwards.then(|| self.model.lan_bearer_enabled() == Some(true));
        reading.saved.clear();
        for entry in self.model.wifi_networks() {
            _ = reading.saved.push(SavedNetwork {
                ssid: Ssid::from_slice(entry.ssid).unwrap_or_default(),
                rssi: None,
                security: match entry.security {
                    SecurityMode::Open => WifiSecurity::Open,
                    SecurityMode::Owe => WifiSecurity::Owe,
                    SecurityMode::Wpa => WifiSecurity::Wpa,
                    SecurityMode::Wpa2 => WifiSecurity::Wpa2,
                    SecurityMode::Wpa3 => WifiSecurity::Wpa3,
                    _ => WifiSecurity::Other,
                },
                auto_join: !entry.manual,
                hidden: entry.hidden,
            });
        }
        reading.scanning = self.model.wifi_scanning() == Some(true);
        let mut heard = self.model.wifi_scan_results().peekable();
        if reading.scanning && heard.peek().is_none() {
            return;
        }
        reading.nearby.clear();
        for result in heard {
            if let Some(saved) = reading
                .saved
                .iter_mut()
                .find(|saved| saved.ssid == result.ssid)
            {
                saved.rssi = Some(
                    saved
                        .rssi
                        .map_or(result.rssi_dbm, |r| r.max(result.rssi_dbm)),
                );
                continue;
            }
            let security = offered(result.modes);
            if result.ssid.is_empty() || security == WifiSecurity::Other {
                continue;
            }
            match reading
                .nearby
                .iter_mut()
                .find(|nearby| nearby.ssid == result.ssid)
            {
                Some(nearby) => nearby.rssi = nearby.rssi.max(result.rssi_dbm),
                None => {
                    let network = NearbyNetwork {
                        ssid: Ssid::from_slice(result.ssid).unwrap_or_default(),
                        rssi: result.rssi_dbm,
                        security,
                    };
                    if reading.nearby.len() < MAX_NEARBY_NETWORKS {
                        _ = reading.nearby.push(network);
                    } else if let Some(weakest) =
                        reading.nearby.iter_mut().min_by_key(|nearby| nearby.rssi)
                        && weakest.rssi < network.rssi
                    {
                        *weakest = network;
                    }
                }
            }
        }
        reading
            .nearby
            .sort_unstable_by_key(|nearby| core::cmp::Reverse(nearby.rssi));
    }

    /// The device's counters, as last read.
    pub fn statistics(&self) -> Statistics {
        Statistics {
            uptime: self.u32(prop::UPTIME),
            sent: self.u32(prop::STAT_TX_PACKETS),
            channel_busy: self.u32(prop::STAT_TX_CHANNEL_BUSY),
            heard: self.u32(prop::STAT_RX_PACKETS),
            bad_crc: self.u32(prop::STAT_RX_BAD_CRC),
            other: self.u32(prop::STAT_RX_NON_UMSH),
            accepted: self.u32(prop::STAT_RX_ACCEPTED),
            forwarded: self.u32(prop::STAT_FORWARDED),
            forward_dropped: self.u32(prop::STAT_FORWARD_DROPPED),
            forward_cancelled: self.u32(prop::STAT_FORWARD_CANCELLED),
            meshcore_seen: self.u32(prop::STAT_MESHCORE_SEEN),
            meshcore_routed: self.u32(prop::STAT_MESHCORE_FORWARDED_ROUTED),
            meshcore_flooded: self.u32(prop::STAT_MESHCORE_FORWARDED_FLOOD),
            meshcore_declined: self.u32(prop::STAT_MESHCORE_DECLINED),
            repeaters_heard: self.u8(prop::MAC_REPEATERS_HEARD),
            received_airtime: self.u16(prop::PHY_RX_DUTY).map(tenths_of_a_percent),
            last_restart: self.restart_cause(),
        }
    }

    /// Why the device last started, from `PROP_RESET_REASON`.
    fn restart_cause(&self) -> Option<RestartCause> {
        let Value::Bytes(raw) = self.model.intended(prop::RESET_REASON)? else {
            return None;
        };
        let (status, _) = umsh_ulcp::status::split_value(raw)?;
        Some(match status {
            Status::RESET_POWER_ON => RestartCause::PowerOn,
            Status::RESET_EXTERNAL => RestartCause::External,
            Status::RESET_SOFTWARE => RestartCause::Software,
            Status::RESET_RESTORED => RestartCause::Restored,
            Status::RESET_CRASH => RestartCause::Crash,
            Status::RESET_ASSERT => RestartCause::Assert,
            Status::RESET_OTHER => RestartCause::Other,
            Status::RESET_UNKNOWN => RestartCause::Unknown,
            Status::RESET_WATCHDOG => RestartCause::Watchdog,
            Status::RESET_BROWNOUT => RestartCause::Brownout,
            Status(code) => RestartCause::Code(code),
        })
    }

    pub fn clock(&self) -> ClockSettings {
        let zone = match self.model.intended(prop::TZ_RULE) {
            Some(Value::Text(rule)) => Rule::parse(rule).ok(),
            _ => None,
        };
        ClockSettings {
            automatic: self.bool(prop::GNSS_TIME_TRUST),
            hour24: self.bool(prop::TIME_24H).unwrap_or(true),
            zone: zone.unwrap_or(Rule::UTC),
        }
    }

    fn bool(&self, key: u32) -> Option<bool> {
        match self.model.intended(key)? {
            Value::Bool(value) => Some(value),
            _ => None,
        }
    }

    fn u8(&self, key: u32) -> Option<u8> {
        match self.model.intended(key)? {
            Value::U8(value) => Some(value),
            _ => None,
        }
    }

    fn u16(&self, key: u32) -> Option<u16> {
        match self.model.intended(key)? {
            Value::U16(value) => Some(value),
            _ => None,
        }
    }

    fn u32(&self, key: u32) -> Option<u32> {
        match self.model.intended(key)? {
            Value::U32(value) => Some(value),
            _ => None,
        }
    }
}

/// Whether losing a change to `setting` would matter enough to save one.
/// The time is never saved: the board's real-time clock keeps it.
/// How a network offering `modes` is joined, as far as the screen goes.
fn offered(modes: u16) -> WifiSecurity {
    let has = |mode: SecurityMode| modes & mode.bit() != 0;
    match () {
        _ if has(SecurityMode::Wpa2) && has(SecurityMode::Wpa3) => WifiSecurity::Wpa2Wpa3,
        _ if has(SecurityMode::Wpa3) => WifiSecurity::Wpa3,
        _ if has(SecurityMode::Wpa2) => WifiSecurity::Wpa2,
        _ if has(SecurityMode::Wpa) => WifiSecurity::Wpa,
        _ if has(SecurityMode::Owe) => WifiSecurity::Owe,
        _ if has(SecurityMode::Open) || modes == 0 => WifiSecurity::Open,
        _ => WifiSecurity::Other,
    }
}

/// The channel number of a primary channel centered at `mhz`.
fn channel(mhz: u16) -> Option<u8> {
    match mhz {
        2484 => Some(14),
        2412..=2472 => Some(((mhz - 2407) / 5) as u8),
        5000..=5900 => Some(((mhz - 5000) / 5) as u8),
        _ => None,
    }
}

const fn matters(setting: Setting) -> bool {
    !matches!(
        setting,
        Setting::Keyboard
            | Setting::Directions
            | Setting::Brightness
            | Setting::Volume
            | Setting::AutoLock
            | Setting::Time
            | Setting::Pairing
            // Kept by the device apart from what it saves.
            | Setting::Limits
            | Setting::LimitsPin
    )
}
