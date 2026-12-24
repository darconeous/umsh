//! What the screens show: plain data the device fills in from its node,
//! chat store, and peripherals, kept separate from how it is drawn.

use core::cell::RefCell;

use heapless::{String, Vec};
use umsh_embedded_gui::EditBuffer;
use umsh_embedded_gui::Point;
pub use umsh_hal::tz::Rule;
pub use umsh_map_tiles::{SharedTiles, Wanted};
pub use umsh_sound::Cue;
pub use umsh_text::gaps::Gaps;

use crate::avatar::{AvatarStyle, BuiltinGroup, Title, group_title};
use crate::board::{Board, Metrics};
use crate::clock::Local;
use crate::keyboard::{Aids, Field, Keyboard};
use crate::lock::Lock;
use crate::nav::{Certified, DevicePage, Screen, Unsent, keys};
use crate::picker::{Picker, RecentText, Recents};
use crate::text::{DraftText, SharedText, TextHeap};

/// How many chats the interface holds in full, and rows a list has built
/// at once; the lists themselves are as long as the node's.
pub const MAX_CHATS: usize = 12;
/// The most screens open at once, the Chats screen included: deep enough
/// for a peer's route, a repeater on it, and that repeater's route.
pub const MAX_SCREENS: usize = 6;
/// The most missing parts whose dots move: more than one screen shows.
pub(crate) const MAX_ARRIVING: usize = 8;
/// The longest message, in bytes: a UMSH text message is at most ten
/// fragments of 160 bytes.
pub const MESSAGE_LEN: usize = 1600;

/// Identifies a chat for as long as it exists, wherever it sits in the list.
pub type ChatId = u32;
/// Identifies a message for as long as the node keeps it: given by the
/// node, and never given to another.
pub type MessageId = u32;
/// An unsent message and the cursor in it, up to the longest message its
/// chat takes.
pub type Draft = EditBuffer<DraftText>;
/// The chats the list holds, newest first.
pub type Chats = Vec<ChatSummary, MAX_CHATS>;
/// The groups' chats, newest first.
pub type GroupChats = Vec<ChatId, MAX_CHATS>;
/// How long ago something happened, already formatted, such as `2m`.
pub type Age = String<6>;

/// How long ago `since` was at `now`, both in Unix seconds, as a list says
/// it: `now`, then minutes, hours, days, weeks, and years, such as `5m`.
/// Empty when either is not known.
#[must_use]
pub fn age(since: Option<u32>, now: Option<u32>) -> Age {
    const MINUTE: u32 = 60;
    const HOUR: u32 = 60 * MINUTE;
    const DAY: u32 = 24 * HOUR;
    const WEEK: u32 = 7 * DAY;
    const YEAR: u32 = 365 * DAY;
    let mut age = Age::new();
    let (Some(since), Some(now)) = (since, now) else {
        return age;
    };
    let seconds = now.saturating_sub(since);
    let (count, unit) = match seconds {
        0..MINUTE => {
            _ = age.push_str("now");
            return age;
        }
        MINUTE..HOUR => (seconds / MINUTE, 'm'),
        HOUR..DAY => (seconds / HOUR, 'h'),
        DAY..WEEK => (seconds / DAY, 'd'),
        WEEK..YEAR => (seconds / WEEK, 'w'),
        _ => (seconds / YEAR, 'y'),
    };
    _ = core::fmt::write(&mut age, format_args!("{count}{unit}"));
    age
}

/// The always-visible strip along the top of the screen.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct StatusStrip {
    pub device_name: String<24>,
    /// Remaining charge in percent, when it is known.
    pub battery_percent: Option<u8>,
    /// External power is charging the battery, or has charged it.
    pub charging: bool,
    /// Bluetooth, while it is on.
    pub bluetooth: Option<Bluetooth>,
    /// Wi-Fi, while it is on.
    pub wifi: Option<Wifi>,
    /// GNSS, while it is on.
    pub gnss: Option<Gnss>,
    /// A phone's identity is hosted here: the device is its companion
    /// radio, whether or not the phone is connected now.
    pub companion: bool,
    /// Optional sounds are silenced.
    pub silent: bool,
    /// The charge is low enough to say so.
    pub battery_low: bool,
    /// The device's limits are lifted by the PIN until it locks.
    pub limits_open: bool,
}

/// Bluetooth, while it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bluetooth {
    /// Nothing is connected.
    Waiting,
    /// A phone is connected.
    Connected,
    /// A pairing window is open.
    Pairing,
}

/// Wi-Fi, while it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wifi {
    /// No network is joined.
    Disconnected,
    /// A network is being joined.
    Joining,
    Connected,
}

/// GNSS, while it is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gnss {
    /// No position yet.
    Searching,
    /// A position is held.
    Fixed,
}

/// What the board reads of its links, for the screens that show them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Links {
    pub bluetooth: BluetoothReading,
    pub gnss: GnssReading,
}

/// Bluetooth as it stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BluetoothReading {
    /// A phone is connected.
    pub connected: bool,
    /// A host has the device over USB, so no phone can find it.
    pub usb_host: bool,
    /// How many phones are paired, where the board keeps its own pairings.
    pub paired: Option<u8>,
    /// A pairing window is open.
    pub pairing: bool,
    /// The PIN a phone pairing now must give.
    pub pin: Option<u32>,
}

/// The most saved networks a device keeps.
pub const MAX_SAVED_NETWORKS: usize = 4;
/// The most nearby networks Wi-Fi lists.
pub const MAX_NEARBY_NETWORKS: usize = 12;

/// A Wi-Fi network's name: any octets, at most 32.
pub type Ssid = Vec<u8, 32>;

/// How a Wi-Fi network is secured, as far as joining it goes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WifiSecurity {
    #[default]
    Open,
    /// Enhanced Open: encrypted, with no password.
    Owe,
    Wpa,
    Wpa2,
    /// WPA2 and WPA3 both, as most networks are now.
    Wpa2Wpa3,
    Wpa3,
    /// Something a password alone cannot join, such as enterprise.
    Other,
}

impl WifiSecurity {
    /// Whether joining takes a password.
    #[must_use]
    pub const fn takes_password(self) -> bool {
        matches!(self, Self::Wpa | Self::Wpa2 | Self::Wpa2Wpa3 | Self::Wpa3)
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "None",
            Self::Owe => "Enhanced Open",
            Self::Wpa => "WPA",
            Self::Wpa2 => "WPA2",
            Self::Wpa2Wpa3 => "WPA2/WPA3",
            Self::Wpa3 => "WPA3",
            Self::Other => "Enterprise",
        }
    }
}

/// Where the network in use stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WifiStatus {
    #[default]
    Joining,
    GettingAddress,
    Connected,
    WrongPassword,
    NotInRange,
    Refused,
}

impl WifiStatus {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Joining => "Joining",
            Self::GettingAddress => "Getting address",
            Self::Connected => "Connected",
            Self::WrongPassword => "Wrong password",
            Self::NotInRange => "Not in range",
            Self::Refused => "Refused",
        }
    }

    /// Whether joining has failed and is being tried again.
    #[must_use]
    pub const fn failing(self) -> bool {
        matches!(self, Self::WrongPassword | Self::NotInRange | Self::Refused)
    }
}

/// A network the device keeps.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SavedNetwork {
    pub ssid: Ssid,
    /// The strongest of its access points the last scan heard, in dBm.
    pub rssi: Option<i8>,
    pub security: WifiSecurity,
    /// Joined by itself; otherwise only when told.
    pub auto_join: bool,
    /// Does not announce its name.
    pub hidden: bool,
}

/// A network the last scan heard, and not saved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NearbyNetwork {
    pub ssid: Ssid,
    /// The strongest of its access points, in dBm.
    pub rssi: i8,
    pub security: WifiSecurity,
}

/// Wi-Fi as it stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WifiReading {
    /// Whether the station is on. `None` where the board has none.
    pub enabled: Option<bool>,
    /// The network in use; empty for none.
    pub current: Ssid,
    /// Where the network in use stands.
    pub status: WifiStatus,
    /// With no network in use: looking for a saved one, rather than told
    /// to join nothing.
    pub searching: bool,
    /// The signal, in dBm, while joined and watched.
    pub rssi: Option<i8>,
    /// The channel of the access point joined.
    pub channel: Option<u8>,
    /// The IPv4 address, while there is one.
    pub address: Option<[u8; 4]>,
    /// Whether UMSH runs over IP multicast. `None` where the device
    /// cannot.
    pub ip_multicast: Option<bool>,
    pub saved: Vec<SavedNetwork, MAX_SAVED_NETWORKS>,
    /// Strongest first.
    pub nearby: Vec<NearbyNetwork, MAX_NEARBY_NETWORKS>,
    /// A scan is running.
    pub scanning: bool,
}

impl WifiReading {
    /// The saved network called `ssid`.
    #[must_use]
    pub fn saved(&self, ssid: &[u8]) -> Option<&SavedNetwork> {
        self.saved.iter().find(|network| network.ssid == ssid)
    }
}

/// Bars of a signal of `rssi` dBm, 1 to 3.
#[must_use]
pub const fn wifi_bars(rssi: i8) -> u8 {
    match rssi {
        -60..=0 => 3,
        -72..=-61 => 2,
        _ => 1,
    }
}

/// The GNSS receiver's solution as it stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GnssReading {
    pub fix: Fix,
    /// Latitude and longitude, in millionths of a degree.
    pub position: Option<(i32, i32)>,
    /// Meters above the ellipsoid, with a three-dimensional fix.
    pub altitude: Option<i32>,
    /// Satellites in the solution.
    pub used: u8,
    /// Satellites in view, where the receiver says.
    pub in_view: Option<u8>,
    /// The receiver's name, once it has given one.
    pub receiver: Option<&'static str>,
}

/// The battery as the board last read it, for the Battery screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatteryReading {
    /// Remaining charge in percent, when it is known.
    pub percent: Option<u8>,
    /// What external power is doing, where the board can tell.
    pub charge: Option<Charge>,
    /// The cell's voltage in millivolts, when it is known.
    pub millivolts: Option<u16>,
    /// What a fuel gauge adds, on a board that has one and while the
    /// Battery screen is shown.
    pub gauge: Option<GaugeReading>,
}

/// A fuel gauge's readings, each `None` where the gauge has not given it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GaugeReading {
    /// Positive while charging, negative while discharging.
    pub current_ma: Option<i16>,
    pub remaining_mah: Option<u16>,
    /// What the battery holds full, as the gauge has learned it.
    pub full_mah: Option<u16>,
    pub health_percent: Option<u8>,
    pub cycles: Option<u16>,
    pub minutes_to_empty: Option<u16>,
    pub minutes_to_full: Option<u16>,
    /// The cell's temperature in tenths of a kelvin.
    pub temperature_dk: Option<u16>,
    /// The drain while on battery, averaged over hours, in mA; `None`
    /// until there is enough of it.
    pub average_drain_ma: Option<u16>,
}

/// How far the board charges its battery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChargeMode {
    /// As full as the cell takes.
    Full,
    /// Short of full, for a longer-lived cell.
    Longer,
}

/// Whether the fuel gauge holds the board's battery profile.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GaugeProfile {
    /// No gauge: Battery has no Advanced.
    #[default]
    Absent,
    /// A gauge whose settings could not be read.
    Unreadable,
    InUse,
    /// The gauge holds other settings: with `custom`, ones that are
    /// neither its own defaults nor the profile's.
    NotInUse {
        custom: bool,
    },
}

/// The battery's charge limit and its gauge's profile, as the board says,
/// and what it is doing about them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BatteryControl {
    /// The mode the gauge holds, or the one being written; `None` hides
    /// Charge limit unless the gauge holds no single mode.
    pub mode: Option<ChargeMode>,
    /// The last mode write failed.
    pub mode_failed: bool,
    /// The gauge's charge settings match no mode.
    pub mode_custom: bool,
    /// A mode write is under way.
    pub mode_busy: bool,
    pub profile: GaugeProfile,
    /// An Apply or a Reset capacity is under way.
    pub profile_busy: bool,
    pub apply_failed: bool,
    pub reset_failed: bool,
}

/// Setting the fuel gauge up for the board's own battery: offered while
/// the gauge is set up for none, and how that is going.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GaugeSetup {
    /// Nothing to offer.
    #[default]
    None,
    /// Offered. With `keeps_learning`, setting up can keep what the gauge
    /// has learned; otherwise it starts that over. With `failed`, the last
    /// try did not finish.
    Offered { keeps_learning: bool, failed: bool },
    /// Under way.
    Working,
}

impl BatteryReading {
    /// External power is charging the battery, or has charged it.
    #[must_use]
    pub const fn charging(&self) -> bool {
        matches!(self.charge, Some(Charge::Charging | Charge::Charged))
    }
}

/// What external power is doing for the battery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charge {
    /// No external power: the battery runs the board.
    Discharging,
    Charging,
    /// External power, and the battery is full.
    Charged,
    /// External power, and the battery is not taking it.
    NotCharging,
}

/// The device's counters, as last read, each where the device keeps it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Statistics {
    /// Seconds since the device started.
    pub uptime: Option<u32>,
    /// Frames that reached the air.
    pub sent: Option<u32>,
    /// Transmits held back for a busy channel.
    pub channel_busy: Option<u32>,
    /// UMSH packets heard, whoever they were for.
    pub heard: Option<u32>,
    pub bad_crc: Option<u32>,
    /// Packets heard that are not UMSH.
    pub other: Option<u32>,
    /// Packets this node acted on.
    pub accepted: Option<u32>,
    pub forwarded: Option<u32>,
    /// Forwards the forwarding policy declined.
    pub forward_dropped: Option<u32>,
    /// Forwards dropped once their acknowledgment was heard.
    pub forward_cancelled: Option<u32>,
    pub meshcore_seen: Option<u32>,
    pub meshcore_routed: Option<u32>,
    pub meshcore_flooded: Option<u32>,
    pub meshcore_declined: Option<u32>,
    /// Repeaters heard in the past hour.
    pub repeaters_heard: Option<u8>,
    /// How much of the hour others' transmissions took, in tenths of a
    /// percent.
    pub received_airtime: Option<u16>,
    /// Why the device last started.
    pub last_restart: Option<RestartCause>,
}

/// Why the device last started, as it reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartCause {
    PowerOn,
    External,
    Software,
    Restored,
    Crash,
    Assert,
    Other,
    /// The device could not tell.
    Unknown,
    Watchdog,
    Brownout,
    /// A reset code this build does not name.
    Code(u32),
}

/// What Device › About reads of the node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct About {
    /// Octets the chats keep, of the most they may.
    pub stored: u32,
    pub quota: u32,
}

/// How much of a position the receiver has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fix {
    #[default]
    None,
    TwoD,
    ThreeD,
}

/// A chat as the list knows it, whether or not it is open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatSummary {
    pub id: ChatId,
    pub avatar: AvatarStyle,
    pub name: String<32>,
    /// The last message.
    pub preview: String<64>,
    /// When it was last active, in Unix seconds, when the clock was known.
    pub last_activity: Option<u32>,
    pub unread: bool,
    pub muted: bool,
    pub kind: ChatKind,
    /// A stranger's chat the user has not taken up: listed under Requests,
    /// and quiet.
    pub request: bool,
    /// What is sent now goes under a session with forward secrecy.
    pub forward_secret: bool,
    /// The draft was written under forward secrecy, so it goes under it
    /// whatever is held when it is sent, until it is erased.
    pub secret_draft: bool,
    /// The unsent message, kept until it is sent or erased.
    pub draft: Draft,
}

impl ChatSummary {
    /// A chat with no messages, whose draft is kept on `heap`.
    #[must_use]
    pub fn new(id: ChatId, avatar: AvatarStyle, name: &str, heap: TextHeap) -> Self {
        let mut summary = Self {
            id,
            avatar,
            name: String::new(),
            preview: String::new(),
            last_activity: None,
            unread: false,
            muted: false,
            request: false,
            kind: ChatKind::Peer {
                hops: None,
                manual: false,
            },
            forward_secret: false,
            secret_draft: false,
            draft: EditBuffer::with_text(DraftText::new(heap)),
        };
        push_cut(&mut summary.name, name);
        summary
    }

    /// Lets the draft grow to at most `limit` bytes, the longest message
    /// the chat takes. Text already longer is kept, to be shortened.
    pub fn limit_draft(&mut self, limit: usize) {
        if self.draft.storage().limit() == limit {
            return;
        }
        let cursor = self.draft.cursor();
        self.draft = EditBuffer::with_text(self.draft.storage().clone().with_limit(limit));
        self.draft.set_cursor(cursor);
    }

    /// The draft goes under a session with forward secrecy: one is held,
    /// or it was written under one. Once begun under forward secrecy, a
    /// draft keeps it until it is erased, so what was written in violet
    /// never turns plain just before it is sent.
    #[must_use]
    pub fn composes_secret(&self) -> bool {
        self.forward_secret || (self.secret_draft && !self.draft.is_empty())
    }

    /// Notes the composer is about to be typed into: a draft begun now is
    /// written under forward secrecy when what is sent now goes under it.
    fn begin_draft(&mut self) {
        if self.draft.is_empty() {
            self.secret_draft = self.forward_secret;
        }
    }

    /// What is shown to the right of the chat's avatar: a group as
    /// [`group_title`] says, and a peer by its name.
    #[must_use]
    pub fn title(&self) -> Title {
        match self.kind {
            ChatKind::Group { .. } => group_title(&self.name),
            ChatKind::Peer { .. } => Title::copy(&self.name),
        }
    }

    /// Shows `message` as the last one.
    pub fn preview(&mut self, message: &Message) {
        self.preview.clear();
        if let Some(name) = &message.status {
            push_cut(&mut self.preview, name);
            push_cut(&mut self.preview, " ");
            push_cut(&mut self.preview, &message.text);
            return;
        }
        match (message.direction, &message.sender) {
            (Direction::Outbound, _) => push_cut(&mut self.preview, "You: "),
            (Direction::Inbound, Some(sender)) => {
                push_cut(&mut self.preview, &sender.name);
                push_cut(&mut self.preview, ": ");
            }
            (Direction::Inbound, None) => {}
        }
        match &message.card {
            Some(Card::Group(invite)) => {
                push_cut(&mut self.preview, "Group invite: ");
                push_cut(&mut self.preview, &invite.name);
            }
            Some(Card::Contact(contact)) => {
                push_cut(&mut self.preview, "Contact: ");
                push_cut(&mut self.preview, &contact.name);
            }
            None => push_cut(&mut self.preview, &message.text),
        }
    }
}

/// What a saved peer's screen shows beyond the Peers list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerDetail {
    pub address: String<44>,
    /// How far the route to them goes, such as `Direct` or `3 hops`, once
    /// it has been read.
    pub route: Option<String<24>>,
    /// When they were last heard, such as `5 min ago`.
    pub heard: String<12>,
    /// Whether they get a session with forward secrecy whenever something
    /// is sent them: Automatic PFS.
    pub forward_secrecy: bool,
    /// The session with forward secrecy held with them; `None` where this
    /// device cannot hold one.
    pub secrecy: Option<SecrecyStatus>,
    /// What they are called here, which nothing they say replaces.
    pub alias: Option<String<32>>,
    /// What they call themselves, when they have said.
    pub advertised: Option<String<32>>,
    /// They say they forward others' frames: they can be asked what they
    /// hear.
    pub forwards: bool,
    /// They are among my peers, rather than a node only heard.
    pub saved: bool,
}

/// Where a session with forward secrecy with a saved peer stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SecrecyStatus {
    #[default]
    None,
    /// Asked for, or answered and waiting for the peer to confirm it.
    Starting,
    Active,
}

/// A saved peer's session with forward secrecy, as the device node holds
/// it: what the PFS session page shows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecrecyView {
    pub status: SecrecyStatus,
    /// While active: how long it has left, such as `7 hr` or `42 min`.
    pub ends_in: Option<String<12>>,
    /// While active: whether this device asked for it, rather than the
    /// peer.
    pub started_here: bool,
    /// How the last session or attempt ended, since the device started.
    pub last: Option<SecrecyOutcome>,
    /// A session lost to a restart or ended and not yet acknowledged, whose
    /// address the device still answers to until it ends.
    pub retired: Option<RetiredSecrecy>,
}

/// How a session with forward secrecy, or the device's attempt at one,
/// ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecrecyOutcome {
    /// The session ran out.
    Expired,
    /// This device ended it.
    EndedHere,
    /// The peer ended it.
    EndedByPeer,
    /// Sends under it went unacknowledged.
    Unanswered,
    /// The device asked, and nothing came back.
    NoResponse,
    /// The device holds as many sessions as it can.
    TooMany,
    /// The request could not be sent.
    NotSent,
    Failed,
}

impl SecrecyOutcome {
    /// Whether it is how an attempt ended, rather than a session.
    #[must_use]
    pub fn attempt(self) -> bool {
        matches!(
            self,
            Self::NoResponse | Self::TooMany | Self::NotSent | Self::Failed
        )
    }
}

/// A session with forward secrecy the device lost to a restart, or ended
/// before the peer acknowledged it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetiredSecrecy {
    /// How long it has left, such as `5 hr`.
    pub ends_in: String<12>,
}

/// A node heard nearby but not saved, as Find shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Heard {
    pub address: String<44>,
    pub avatar: AvatarStyle,
    pub name: String<32>,
    /// How far away it is, such as `Nearby` or `2 hops`.
    pub distance: String<12>,
    /// How long ago it was heard, such as `12m`.
    pub age: String<6>,
}

/// One of Find's results.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub kind: FoundKind,
    pub avatar: AvatarStyle,
    /// What the row calls it: [`ChatSummary::title`] for a chat, and a
    /// peer's or a heard node's name.
    pub title: Title,
    /// How far away a peer or a heard node is.
    pub distance: String<12>,
    pub age: String<6>,
}

/// What a result of Find is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FoundKind {
    Chat(ChatId),
    Peer(PeerId),
    /// A node heard but not saved, at its address.
    Heard(String<44>),
}

/// The most results Find lists.
pub const MAX_FOUND: usize = 8;

/// The most heard nodes Find lists.
pub const MAX_HEARD: usize = 4;

/// Where `query` starts a word of `name`, ignoring ASCII case: the byte
/// offset of the match. An empty query matches nothing.
#[must_use]
pub fn word_match(name: &str, query: &str) -> Option<usize> {
    if query.is_empty() {
        return None;
    }
    let mut at_word = true;
    for (i, c) in name.char_indices() {
        if at_word
            && name
                .get(i..i + query.len())
                .is_some_and(|s| s.eq_ignore_ascii_case(query))
        {
            return Some(i);
        }
        at_word = !c.is_alphanumeric();
    }
    None
}

/// What the text typed into Add group names, as far as it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupEntry {
    /// Nothing yet.
    Empty,
    /// Neither a group's name nor an invitation.
    Invalid,
    /// A public group, whose key anyone can derive from its name.
    Public,
    /// The start of a private group's invitation, and how many characters
    /// its key lacks.
    Partial { missing: u8 },
    /// A private group's whole invitation.
    Private,
}

/// What Share shows as a code: this node, a saved peer, or a group it has
/// joined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shareable {
    Identity,
    Peer(PeerId),
    Group(ChatId),
}

/// A link that shares a node, with what is known of it, or a group, such
/// as `umsh:n:…`.
pub type ShareUri = String<320>;
/// A link that shares a node: its address and its own signed identity.
pub type ContactUri = String<320>;

/// Which of the node's radio profiles the radio is on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    /// The profile at this index, below [`Node::profile_count`].
    Vetted(usize),
    /// Settings no profile has, made by other means.
    Custom,
}

/// Whether, and how eagerly, a node repeats what it hears for others.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Forwarding {
    #[default]
    Off,
    /// Repeats only what no repeater was heard repeating.
    Adaptive,
    On,
}

impl Forwarding {
    /// What the setting is called.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Off => "Off",
            Self::Adaptive => "Adaptive",
            Self::On => "On",
        }
    }

    /// The setting after this one, around again from the last.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Off => Self::Adaptive,
            Self::Adaptive => Self::On,
            Self::On => Self::Off,
        }
    }
}

/// The radio's settings, and how much of its airtime it has spent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioSettings {
    /// The radio is on.
    pub enabled: bool,
    /// What it sends and listens on, which nodes must share to hear one
    /// another.
    pub profile: Profile,
    /// Whether, and how eagerly, it repeats what it hears for others.
    pub forwarding: Forwarding,
    /// The radio's transmit power, in dBm.
    pub transmit_power: i8,
    /// How much of this hour's airtime is spent, in tenths of a percent.
    pub airtime: u16,
    /// The center frequency, in kHz.
    pub frequency_khz: u32,
    /// The LoRa bandwidth, in Hz.
    pub bandwidth_hz: u32,
    pub spreading_factor: u8,
    /// The coding rate's denominator: 5 for 4/5 through 8 for 4/8.
    pub coding_rate: u8,
    /// The share of the hour the radio may transmit, as
    /// [`TRANSMIT_LIMITS`] gives it; `None` where it has no limit to set.
    pub transmit_limit: Option<u16>,
}

/// The transmit powers the radio can be set to, in dBm.
pub const TRANSMIT_POWER: core::ops::RangeInclusive<i8> = -9..=22;

/// The LoRa bandwidths the radio can be set to, in Hz, and what each is
/// called.
pub const BANDWIDTHS: [(u32, &str); 10] = [
    (7_810, "7.8 kHz"),
    (10_420, "10.4 kHz"),
    (15_630, "15.6 kHz"),
    (20_830, "20.8 kHz"),
    (31_250, "31.25 kHz"),
    (41_670, "41.7 kHz"),
    (62_500, "62.5 kHz"),
    (125_000, "125 kHz"),
    (250_000, "250 kHz"),
    (500_000, "500 kHz"),
];

/// The spreading factors the radio can be set to, and what each is called.
pub const SPREADING_FACTORS: [(u8, &str); 8] = [
    (5, "SF5"),
    (6, "SF6"),
    (7, "SF7"),
    (8, "SF8"),
    (9, "SF9"),
    (10, "SF10"),
    (11, "SF11"),
    (12, "SF12"),
];

/// The coding rates the radio can be set to, by denominator, and what each
/// is called.
pub const CODING_RATES: [(u8, &str); 4] = [(5, "4/5"), (6, "4/6"), (7, "4/7"), (8, "4/8")];

/// The transmit limits offered, as shares of the hour out of `u16::MAX`,
/// and what each is called. `u16::MAX` is no limit.
pub const TRANSMIT_LIMITS: [(u16, &str); 5] = [
    (u16::MAX, "Off"),
    (13_107, "20%"),
    (6_553, "10%"),
    (655, "1%"),
    (65, "0.1%"),
];

/// A LoRa setting chosen from a list of its values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoraChoice {
    Bandwidth,
    SpreadingFactor,
    CodingRate,
    TransmitLimit,
}

impl LoraChoice {
    /// What the setting is called.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Bandwidth => "Bandwidth",
            Self::SpreadingFactor => "Spreading factor",
            Self::CodingRate => "Coding rate",
            Self::TransmitLimit => "Transmit limit",
        }
    }

    /// How many values it is chosen from.
    #[must_use]
    pub const fn count(self) -> usize {
        match self {
            Self::Bandwidth => BANDWIDTHS.len(),
            Self::SpreadingFactor => SPREADING_FACTORS.len(),
            Self::CodingRate => CODING_RATES.len(),
            Self::TransmitLimit => TRANSMIT_LIMITS.len(),
        }
    }

    /// What the value at `index` is called, below [`LoraChoice::count`].
    #[must_use]
    pub fn name(self, index: usize) -> Option<&'static str> {
        match self {
            Self::Bandwidth => BANDWIDTHS.get(index).map(|&(_, name)| name),
            Self::SpreadingFactor => SPREADING_FACTORS.get(index).map(|&(_, name)| name),
            Self::CodingRate => CODING_RATES.get(index).map(|&(_, name)| name),
            Self::TransmitLimit => TRANSMIT_LIMITS.get(index).map(|&(_, name)| name),
        }
    }

    /// Where the radio's value sits among the values; `None` when it is
    /// none of them.
    #[must_use]
    pub fn position(self, settings: &RadioSettings) -> Option<usize> {
        match self {
            Self::Bandwidth => BANDWIDTHS
                .iter()
                .position(|&(hz, _)| hz == settings.bandwidth_hz),
            Self::SpreadingFactor => SPREADING_FACTORS
                .iter()
                .position(|&(sf, _)| sf == settings.spreading_factor),
            Self::CodingRate => CODING_RATES
                .iter()
                .position(|&(cr, _)| cr == settings.coding_rate),
            Self::TransmitLimit => {
                let limit = settings.transmit_limit?;
                TRANSMIT_LIMITS.iter().position(|&(l, _)| l == limit)
            }
        }
    }
}

/// The keyboard's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyboardSettings {
    /// Shift arms itself at the start of a sentence.
    pub capitalize: bool,
    /// Two quick spaces after a word type a period.
    pub period: bool,
    /// The keyboard is lit while the screen is.
    pub light: bool,
    /// How held keys repeat, on a keyboard whose keys can.
    pub repeat: Option<KeyRepeat>,
}

/// How a held key repeats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRepeat {
    /// How long a key is held before it repeats, in milliseconds: 0 is
    /// never.
    pub delay: u16,
    /// The time between its repeats, in milliseconds.
    pub interval: u16,
}

/// The holds Repeat delay offers, in milliseconds, in the order listed: 0
/// is off.
pub const REPEAT_DELAY_CHOICES: [u16; 5] = [0, 250, 500, 750, 1000];

/// The rates Repeat rate offers, as the time between repeats in
/// milliseconds, slowest first: 10 to 30 a second.
pub const REPEAT_INTERVAL_CHOICES: [u16; 5] = [100, 67, 50, 40, 33];

/// The directions a directional control, such as a trackball, acts in: a
/// bit each, laid out as `PROP_DIRECTIONS_ENABLED` lays them out.
#[cfg(feature = "directional")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Directions(pub u8);

#[cfg(feature = "directional")]
impl Directions {
    pub const UP: Self = Self(0x01);
    pub const DOWN: Self = Self(0x02);
    pub const LEFT: Self = Self(0x04);
    pub const RIGHT: Self = Self(0x08);
    pub const VERTICAL: Self = Self(Self::UP.0 | Self::DOWN.0);
    pub const HORIZONTAL: Self = Self(Self::LEFT.0 | Self::RIGHT.0);
    pub const ALL: Self = Self(Self::VERTICAL.0 | Self::HORIZONTAL.0);

    /// Whether it acts in every direction `other` names.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// With every direction `other` names turned off if all of them were
    /// on, and on otherwise.
    #[must_use]
    pub const fn toggled(self, other: Self) -> Self {
        if self.contains(other) {
            Self(self.0 & !other.0)
        } else {
            Self(self.0 | other.0)
        }
    }
}

/// The firmware on a keyboard with a controller of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyboardFirmware {
    /// The maker's own.
    Stock,
    /// UMSH's, speaking this version of its protocol.
    Umsh { major: u8, minor: u8 },
}

impl KeyboardFirmware {
    /// Whether it repeats held keys: UMSH's, from protocol 1.3.
    #[must_use]
    pub const fn repeats(self) -> bool {
        matches!(self, Self::Umsh { major: 1, minor } if minor >= 3)
    }
}

impl KeyboardSettings {
    #[must_use]
    pub const fn aids(self) -> Aids {
        Aids {
            capitalize: self.capitalize,
            period: self.period,
        }
    }
}

/// The clock's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClockSettings {
    /// The receiver sets the clock, on a board with one.
    pub automatic: Option<bool>,
    /// Hours are written from 0 to 23.
    pub hour24: bool,
    /// The time zone.
    pub zone: Rule,
}

/// Where the clock's time came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockSource {
    /// Set by hand, here or from a linked phone.
    Manual,
    /// The GNSS receiver.
    Gnss,
    /// A clock on the board that keeps time while it is off.
    Rtc,
}

impl Default for ClockSettings {
    fn default() -> Self {
        Self {
            automatic: None,
            hour24: true,
            zone: Rule::UTC,
        }
    }
}

/// The levels a setting set by level has, from 1 to this: the screen's
/// brightness, and the volume.
pub const LEVELS: u8 = 10;

/// The level a setting's `value`, from 0 to 255, is nearest.
#[must_use]
pub const fn level_of(value: u8) -> u8 {
    let steps = LEVELS as u16 - 1;
    ((value as u16 * steps + 127) / 255) as u8 + 1
}

/// The value, from 0 to 255, of `level`, from 1 to [`LEVELS`].
#[must_use]
pub const fn value_at(level: u8) -> u8 {
    let steps = LEVELS as u16 - 1;
    let level = if level < 1 {
        1
    } else if level > LEVELS {
        LEVELS
    } else {
        level
    };
    (((level as u16 - 1) * 255 + steps / 2) / steps) as u8
}

/// The level `value` is `steps` levels from, kept within [`LEVELS`].
#[must_use]
pub fn stepped(value: u8, steps: i8) -> u8 {
    (i16::from(level_of(value)) + i16::from(steps)).clamp(1, i16::from(LEVELS)) as u8
}

/// The level a brightness of `brightness`, from 0 to 255, is nearest.
#[must_use]
pub const fn brightness_level(brightness: u8) -> u8 {
    level_of(brightness)
}

/// The brightness, from 0 to 255, of `level`, from 1 to [`LEVELS`].
#[must_use]
pub const fn brightness_at(level: u8) -> u8 {
    value_at(level)
}

/// The level a volume of `volume`, from 0 to 255, is nearest.
#[must_use]
pub const fn volume_level(volume: u8) -> u8 {
    level_of(volume)
}

/// The volume, from 0 to 255, of `level`, from 1 to [`LEVELS`].
#[must_use]
pub const fn volume_at(level: u8) -> u8 {
    value_at(level)
}

/// The times Auto-Lock offers, in seconds, in the order listed: 0 is
/// never.
pub const AUTO_LOCK_CHOICES: [u16; 5] = [0, 30, 60, 120, 300];

/// What the text typed into Add peer names, as far as it goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerEntry {
    /// Nothing yet.
    Empty,
    /// Not the start of an address or an invitation.
    Invalid,
    /// The start of an address, and how many characters it lacks. The avatar
    /// and hint show once the characters settle them.
    Partial {
        avatar: Option<AvatarStyle>,
        hint: String<8>,
        missing: u8,
    },
    /// A whole address, typed or in an invitation, with the name the
    /// invitation gives.
    Complete {
        avatar: AvatarStyle,
        hint: String<8>,
        address: String<44>,
        name: Option<String<32>>,
    },
}

/// Names a peer this device keeps a record of: saved, or only heard. A
/// peer keeps its name when saved or let go.
pub type PeerId = u32;

/// How far away a node `hops` hops away is, such as `3 hops`; a node
/// heard directly, one hop away, is `Direct`.
#[must_use]
pub fn hops_text(hops: u8) -> String<12> {
    let mut text = String::new();
    match hops {
        1 => _ = text.push_str("Direct"),
        n => _ = core::fmt::write(&mut text, format_args!("{n} hops")),
    }
    text
}

/// How many hops one way of a ping took, such as `1 hop` or `3 hops`.
#[must_use]
pub fn way_hops_text(hops: u8) -> String<12> {
    let mut text = String::new();
    match hops {
        1 => _ = text.push_str("1 hop"),
        n => _ = core::fmt::write(&mut text, format_args!("{n} hops")),
    }
    text
}

/// A kept peer, saved or heard, as the Peers list shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerSummary {
    pub id: PeerId,
    pub avatar: AvatarStyle,
    pub name: String<32>,
    /// How many hops away they are, when known: one when heard directly.
    pub hops: Option<u8>,
    /// Of four bars, how strongly they are heard, when direct.
    pub signal: Option<u8>,
    /// How long ago they were last heard, already formatted, such as `5m`.
    pub heard: String<6>,
    /// They are among my peers, rather than a node only heard.
    pub saved: bool,
    /// They were heard since Discover nearby last asked, while its wait
    /// runs.
    pub answered: bool,
}

/// Which nodes Discover nearby asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiscoverFilter {
    All,
    /// Those that forward others' frames, bridges included.
    Repeaters,
    ChatDevices,
    Trackers,
    Sensors,
}

impl DiscoverFilter {
    /// Each, in the order the card offers them.
    pub const EACH: [Self; 5] = [
        Self::All,
        Self::Repeaters,
        Self::ChatDevices,
        Self::Trackers,
        Self::Sensors,
    ];

    /// What the card calls it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All nodes",
            Self::Repeaters => "Repeaters",
            Self::ChatDevices => "Chat devices",
            Self::Trackers => "Trackers",
            Self::Sensors => "Sensors",
        }
    }
}

/// Whom a chat is with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChatKind {
    /// One peer, and how many hops away it is when that is known: how
    /// far the route chosen by hand goes, while one is held (`manual`).
    Peer { hops: Option<u8>, manual: bool },
    /// Everyone holding the group's key.
    Group { access: GroupAccess },
}

/// Who can read a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupAccess {
    /// Those its key was given to.
    Private,
    /// Anyone who knows its name, which its key is derived from.
    Public,
    /// Anyone within earshot: EMERGENCY is sent unencrypted.
    Clear,
}

impl GroupAccess {
    /// Whether anyone, not only those given its key, can read it.
    #[must_use]
    pub const fn is_open(self) -> bool {
        !matches!(self, Self::Private)
    }
}

impl ChatKind {
    /// Whether anyone within earshot can read what is written in the chat.
    #[must_use]
    pub const fn is_open(self) -> bool {
        match self {
            Self::Group { access } => access.is_open(),
            Self::Peer { .. } => false,
        }
    }
}

/// Who sent a group message, as the group shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sender {
    /// The best name known for them, or their hint.
    pub name: String<24>,
    pub avatar: AvatarStyle,
}

/// A group member as the member screen shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub sender: Sender,
    /// The leading digits of their address, which their messages carry.
    pub hint: String<8>,
    /// Their whole address, once their identity is known.
    pub address: Option<String<44>>,
    /// How long ago they were last heard, already formatted, such as `2m`.
    pub heard: String<6>,
    /// They are among my peers.
    pub saved: bool,
    /// They say they forward others' frames: they can be asked what they
    /// hear.
    pub forwards: bool,
}

/// How many devices Add peer lists.
pub const MAX_NEARBY: usize = 16;

/// Names a device listed on Add peer for as long as it is open.
pub type NearbyId = u32;

/// A device listed on Add peer. It says what kind of device it is and the
/// color it shows for this visit, and nothing of whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NearbyDevice {
    pub id: NearbyId,
    /// Its model id (`boards.json`, `platforms.json`).
    pub model: u16,
    /// Its session color, as `0xRRGGBB`.
    pub color: u32,
    /// How near it seems, 0 (far) to 3 (close), when the bearer reports
    /// signal strength.
    pub nearness: Option<u8>,
    /// It asked to exchange and awaits our holder.
    pub asks: bool,
}

/// Why an ask or an exchange ended without contacts crossing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExchangeEnd {
    /// The other holder declined.
    NotNow,
    /// The other device is in another exchange.
    Busy,
    /// A holder found the codes different.
    Different,
    /// The other holder backed out.
    Left,
    /// No answer in time.
    TimedOut,
    /// Something did not check out.
    Failed,
}

/// Where a contact exchange stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exchange {
    /// Add peer is not open.
    Closed,
    /// Add peer is open and its session is being set up.
    Opening,
    /// Listed on Add peer, nothing in progress. Devices may be asking us
    /// ([`NearbyDevice::asks`]).
    Idle,
    /// We asked the device; waiting for an answer. Devices may be asking
    /// us too.
    Asking(NearbyDevice),
    /// We agreed; waiting for `with` to go on.
    Accepted(NearbyDevice),
    /// Both hold `code`. `sent` once our holder pressed Same.
    Comparing {
        with: NearbyDevice,
        code: u32,
        sent: bool,
    },
    /// The exchange, begun once an ask was accepted, ended without
    /// contacts crossing. Its session key is spent.
    Ended(ExchangeEnd),
    /// Contacts crossed: who the other device says it is. Nothing is saved.
    Exchanged(Member),
}

/// How our own ask last ended without an exchange beginning. Add peer
/// stays open under the same key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AskEnd {
    /// The device asked, as it was listed.
    pub device: NearbyDevice,
    pub reason: ExchangeEnd,
    /// Counts up with every ask that ends, so each one reads as new.
    pub seq: u32,
}

/// What Add peer shows: our own color, the devices nearby, and the
/// exchange in progress.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeetState {
    /// Our session color for this visit, as `0xRRGGBB`, once the session
    /// is up.
    pub own_color: Option<u32>,
    /// The devices heard, oldest first.
    pub devices: Vec<NearbyDevice, MAX_NEARBY>,
    /// The device the exchange or our ask is with, or the exchange was
    /// with until it ended.
    pub with: Option<NearbyDevice>,
    pub exchange: Exchange,
    /// How our own ask last ended, while Add peer stays open.
    pub ask_end: Option<AskEnd>,
}

impl MeetState {
    /// Add peer closed.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            own_color: None,
            devices: Vec::new(),
            with: None,
            exchange: Exchange::Closed,
            ask_end: None,
        }
    }
}

impl Default for MeetState {
    fn default() -> Self {
        Self::new()
    }
}

/// Which way a message went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// How far an outgoing message has got, from what became of each of its
/// fragments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// Not every fragment has been sent yet.
    Sending,
    /// Every fragment has been sent: as far as a group's message goes,
    /// and where a direct one stands while repeaters are still heard
    /// carrying it.
    Sent,
    /// A direct message has been sent and its repeaters have gone quiet:
    /// it waits on the peer's acknowledgment.
    Confirming,
    /// The peer's radio acknowledged every fragment. That says it arrived,
    /// never that it was read.
    Delivered,
    /// Delivered, but only by the flood that followed a miss on the peer's
    /// route: the route may be failing.
    Flooded,
    /// A fragment was not acknowledged: it may not have arrived.
    Unconfirmed,
    /// A fragment never went where the peer could read it, as when the
    /// session with forward secrecy it was to go under could not be had: it
    /// did not arrive.
    Undelivered,
}

impl Delivery {
    /// Whether the peer's radio acknowledged every fragment, however.
    pub fn delivered(self) -> bool {
        matches!(self, Self::Delivered | Self::Flooded)
    }

    /// Whether it came out short of delivered, to be sent again or
    /// deleted.
    pub fn failed(self) -> bool {
        matches!(self, Self::Unconfirmed | Self::Undelivered)
    }
}

/// Whether a message's place in its conversation holds the message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Presence {
    Present,
    /// A message is missing here, and has been asked for again.
    PendingRepair,
    /// A message is missing here, and waits for the user to ask for it.
    Missing,
    /// A message is missing here, and will not come.
    Unavailable,
}

/// A reaction to a message: one of UMSH's emote tokens, or another emoji.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reaction {
    Heart,
    ThumbsUp,
    ThumbsDown,
    Laugh,
    Exclaim,
    Question,
    /// An emoji the board draws.
    Emoji(umsh_emoji::Id),
    /// The infinity emoji, drawn as the infinity sign.
    Infinity,
    /// Anything else, drawn as the placeholder.
    Other,
}

impl Reaction {
    /// The palette, in the order the actions menu shows it.
    pub const ALL: [Self; 6] = [
        Self::Heart,
        Self::ThumbsUp,
        Self::ThumbsDown,
        Self::Laugh,
        Self::Exclaim,
        Self::Question,
    ];

    /// What it is drawn as: an emoji's sequence, as iOS draws the emotes.
    #[must_use]
    pub fn face(self) -> &'static str {
        match self {
            Self::Heart => "\u{1FA77}",
            Self::ThumbsUp => "\u{1F44D}",
            Self::ThumbsDown => "\u{1F44E}",
            Self::Laugh => "\u{1F923}",
            Self::Exclaim => "\u{203C}\u{FE0F}",
            Self::Question => "\u{2753}",
            Self::Emoji(id) => umsh_emoji::sequence(id),
            Self::Infinity => crate::typeface::INFINITY,
            Self::Other => umsh_emoji::PLACEHOLDER,
        }
    }

    /// The reaction `cluster` is: an emote for the emoji that stand for
    /// one, as the chat store reads them, the emoji it draws as, or
    /// [`Reaction::Other`].
    #[must_use]
    pub fn of(cluster: &str) -> Self {
        if crate::typeface::plain(cluster) == crate::typeface::INFINITY {
            return Self::Infinity;
        }
        let umsh_emoji::Shown::Glyph(id) = umsh_emoji::shown(cluster) else {
            return Self::Other;
        };
        let bare: heapless::String<16> = umsh_emoji::sequence(id)
            .chars()
            .filter(|&c| c != '\u{FE0F}')
            .collect();
        match bare.as_str() {
            "\u{2665}" | "\u{2764}" | "\u{1FA77}" => Self::Heart,
            "\u{1F44D}" => Self::ThumbsUp,
            "\u{1F44E}" => Self::ThumbsDown,
            "\u{1F923}" => Self::Laugh,
            "\u{2757}" | "\u{2755}" | "\u{203C}" => Self::Exclaim,
            "\u{2753}" | "\u{2754}" => Self::Question,
            _ => Self::Emoji(id),
        }
    }
}

/// Everyone who reacted to a message one way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reacted {
    pub reaction: Reaction,
    pub count: u8,
    /// One of them is me.
    pub mine: bool,
    /// Mine went under a session with forward secrecy.
    pub forward_secret: bool,
}

/// The most kinds of reaction a message shows.
pub const REACTIONS: usize = 8;

/// A message's reactions, in the order they first arrived. Each sender has
/// at most one.
pub type Reactions = Vec<Reacted, REACTIONS>;

/// One message in a conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: MessageId,
    pub direction: Direction,
    /// Who sent an incoming group message.
    pub sender: Option<Sender>,
    /// Set for a status message, which reads as this name followed by its
    /// text, with no bubble.
    pub status: Option<SharedText>,
    pub text: SharedText,
    pub delivery: Delivery,
    pub reactions: Reactions,
    /// The group it invites to or the node it introduces, when its whole
    /// text is that one's link: a card says nothing besides.
    pub card: Option<Card>,
    /// What it replies to, as it quotes it.
    pub reply: Option<Quote>,
    /// It came as an edit of a message this node does not hold.
    pub unknown_original: bool,
    /// When it was sent or received, in Unix seconds, when the clock was
    /// known.
    pub time: Option<u32>,
    pub presence: Presence,
    /// Its sender changed it after sending it.
    pub edited: bool,
    /// Its sender took it back: what it said is gone.
    pub deleted: bool,
    /// It came after messages sent later than it.
    pub late: bool,
    /// Mine, and sent under a session with forward secrecy.
    pub forward_secret: bool,
    /// What it is missing, while not all of its parts have come.
    pub parts: Option<Parts>,
    /// The repeaters overheard carrying mine, once any were.
    pub via: Option<Via>,
}

/// The repeaters overheard carrying a message of mine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Via {
    /// What the first repeater named is called: its name, else its hint.
    /// `None` when none of them was named.
    pub lead: Option<SharedText>,
    /// Named repeaters plus unnamed repeats.
    pub count: u8,
}

/// What the rows beside a message in its transcript need of it: whether
/// it continues their run, and when it came.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Neighbor {
    pub direction: Direction,
    /// Who sent an incoming group message, as its row shows them.
    pub sender: Option<Sender>,
    pub presence: Presence,
    /// When it was sent or received, in Unix seconds, when the clock was
    /// known.
    pub time: Option<u32>,
    /// A status message: it stands alone, outside any run.
    pub status: bool,
}

/// A reply's quote of the message it answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Quote {
    /// Who sent it, or `None` for this node.
    pub name: Option<SharedText>,
    /// What it says, or as much of it as one line shows.
    pub text: SharedText,
    /// The message it answers is unknown, and `text` says so.
    pub unknown: bool,
}

/// What a message that came in part is missing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Parts {
    /// Where its text is missing some of itself.
    pub gaps: Gaps,
    /// The rest is still arriving, or was asked for.
    pub coming: bool,
    /// Its sender can be asked for what may still be had of the rest.
    pub askable: bool,
}

/// An invitation to a group. Every message carries room for one, so it
/// keeps its name on the text heap and its avatar as what draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub name: SharedText,
    pub builtin: Option<BuiltinGroup>,
    pub tint: [u8; 3],
    /// Who can read it: those given the invitation, or anyone who knows
    /// the name.
    pub access: GroupAccess,
    /// The group's key, which joining it under another name still needs.
    pub key: [u8; 32],
}

impl Invite {
    #[must_use]
    pub fn avatar(&self) -> AvatarStyle {
        AvatarStyle::group(self.builtin, &self.name, self.tint)
    }

    /// What is shown beside [`Invite::avatar`]: see [`group_title`].
    #[must_use]
    pub fn title(&self) -> Title {
        group_title(&self.name)
    }
}

/// What a message whose whole text is a link offers, shown as a card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Card {
    Group(Invite),
    Contact(Contact),
}

/// A node a message introduces by its link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contact {
    pub key: [u8; 32],
    /// What it is called here, else what its link calls it, else its
    /// address's first characters.
    pub name: SharedText,
    pub avatar: AvatarStyle,
}

impl Message {
    /// The group it invites to.
    #[must_use]
    pub fn invite(&self) -> Option<&Invite> {
        match &self.card {
            Some(Card::Group(invite)) => Some(invite),
            _ => None,
        }
    }

    /// The node it introduces.
    #[must_use]
    pub fn contact(&self) -> Option<&Contact> {
        match &self.card {
            Some(Card::Contact(contact)) => Some(contact),
            _ => None,
        }
    }

    /// My reaction, if I have reacted.
    #[must_use]
    pub fn my_reaction(&self) -> Option<Reaction> {
        self.reactions.iter().find(|r| r.mine).map(|r| r.reaction)
    }

    /// Makes `reaction` mine, in place of any I had, sent under a session
    /// with forward secrecy or not.
    pub fn set_my_reaction(&mut self, reaction: Option<Reaction>, forward_secret: bool) {
        if let Some(index) = self.reactions.iter().position(|r| r.mine) {
            let old = &mut self.reactions[index];
            old.mine = false;
            old.forward_secret = false;
            old.count -= 1;
            if old.count == 0 {
                self.reactions.remove(index);
            }
        }
        let Some(reaction) = reaction else {
            return;
        };
        match self.reactions.iter_mut().find(|r| r.reaction == reaction) {
            Some(same) => {
                same.count = same.count.saturating_add(1);
                same.mine = true;
                same.forward_secret = forward_secret;
            }
            None => {
                _ = self.reactions.push(Reacted {
                    reaction,
                    count: 1,
                    mine: true,
                    forward_secret,
                });
            }
        }
    }
}

/// What can still be done to a message of mine. Nothing can be done to
/// someone else's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Revisable {
    /// Its words can be replaced: for a while after it was written.
    pub edit: bool,
    /// It can be deleted for everyone: as long as it stands.
    pub delete: bool,
}

/// How a message reached this device, or how mine went, for its details.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Details {
    /// When it was received or sent, in Unix seconds, when the clock was
    /// known.
    pub time: Option<u32>,
    /// How many hops it took: one when heard directly.
    pub hops: Option<u8>,
    /// The repeaters it came through, already formatted.
    pub route: String<24>,
    /// The signal's strength, in dBm.
    pub rssi: Option<i16>,
    /// Signal-to-noise, in tenths of a dB.
    pub snr: Option<i16>,
    /// It came, or for mine was to go, under a session with forward
    /// secrecy.
    pub forward_secret: bool,
    /// Its sender is authenticated as who it claims to be: the frame's
    /// signature verified. A group's key alone proves only membership.
    pub sender_verified: bool,
    /// Who reacted to it, and how, in the order they did.
    pub reactors: Vec<Reactor, MAX_REACTORS>,
    /// The repeaters overheard carrying mine that named themselves, in the
    /// order first heard.
    pub repeaters: Vec<Repeater, MAX_REPEATERS>,
    /// How many more repeats of it were heard naming no repeater.
    pub anonymous: u16,
}

/// The most repeaters a message's details list.
pub const MAX_REPEATERS: usize = 8;

/// A repeater overheard carrying a message of mine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repeater {
    /// The repeater hint it forwarded under.
    pub hint: [u8; 2],
    /// The node it most plausibly is, by name, else its hint.
    pub name: SharedText,
    pub avatar: AvatarStyle,
    /// The address of the node it most plausibly is, when one is known.
    pub address: Option<SharedText>,
}

/// The most repeaters a repeater's listing holds.
pub const MAX_LISTED: usize = 16;

/// What a repeater reports hearing, as far as it has been read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listing {
    /// How many repeaters are held.
    pub count: u8,
    /// How many the repeater said it hears.
    pub total: Option<u8>,
    /// The repeater has more to give.
    pub more: bool,
    /// How long ago the top of it was read; `None` before it has been.
    pub read_ms_ago: Option<u64>,
    /// What is being asked for.
    pub asking: Option<ListingAsk>,
    /// The last ask went unanswered.
    pub no_answer: bool,
}

/// What a repeater is asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListingAsk {
    /// The top of its listing, again.
    Top,
    /// The page after the last one held.
    More,
}

/// A repeater a repeater reports hearing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    /// The node it most plausibly is, by name, else its hint.
    pub name: String<24>,
    pub avatar: AvatarStyle,
    /// The address of the node it most plausibly is, when one is known.
    pub address: Option<String<44>>,
    /// The repeater hint it forwards under.
    pub hint: [u8; 2],
    /// How the repeater heard it; `None` when over a link with no radio.
    pub signal: Option<Signal>,
    /// How many minutes ago the repeater last heard it.
    pub heard_min: Option<u16>,
    /// How far it is from the repeater, when both placed themselves.
    pub distance_m: Option<u32>,
}

/// A known node that forwards others' frames, as Add hop offers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownRepeater {
    pub address: String<44>,
    pub name: String<24>,
    pub avatar: AvatarStyle,
    /// The repeater hint it forwards under.
    pub hint: [u8; 2],
    /// How long ago it was last heard, such as `2h`.
    pub age: String<6>,
}

/// The most known repeaters Add hop offers.
pub const MAX_KNOWN: usize = 5;

/// A repeater hint that typed text fixes: as the start of an address in
/// Base58, or as four hexadecimal digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HintRead {
    pub hint: [u8; 2],
    /// Read as hexadecimal digits.
    pub hex: bool,
}

/// The most repeater hints typed text fixes: two that a Base58 prefix
/// straddles, and its reading as hexadecimal.
pub const MAX_HINT_READS: usize = 3;

/// How far apart two places are, each a latitude and longitude in
/// degrees, in meters, along the earth's surface.
#[must_use]
pub fn meters_between(a: (f32, f32), b: (f32, f32)) -> u32 {
    const EARTH_RADIUS_M: f32 = 6_371_000.0;
    let (lat_a, lat_b) = (a.0.to_radians(), b.0.to_radians());
    let half_lat = (lat_b - lat_a) / 2.0;
    let half_lon = (b.1 - a.1).to_radians() / 2.0;
    let haversine = libm::sinf(half_lat) * libm::sinf(half_lat)
        + libm::cosf(lat_a) * libm::cosf(lat_b) * libm::sinf(half_lon) * libm::sinf(half_lon);
    (2.0 * EARTH_RADIUS_M * libm::asinf(libm::sqrtf(haversine.clamp(0.0, 1.0)))) as u32
}

/// The most nodes the map places, nearest kept.
pub const MAX_PLACED: usize = 48;

/// A node the map places.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaceId {
    /// A node known by its address: saved, heard, or resolved from a
    /// listing.
    Node(String<44>),
    /// A listing's entry known only by its hint: the first `len` bytes.
    Hint([u8; 3], u8),
}

/// Where a placed node's position came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaceSource {
    /// The node placed itself.
    Own,
    /// A repeater's listing placed it.
    Reported {
        /// The repeater's address, whose listing holds it.
        repeater: String<44>,
        /// What the repeater is called, by name, else its hint.
        by: String<24>,
    },
}

/// A node with a position, as the map shows it.
#[derive(Clone, Debug, PartialEq)]
pub struct Placed {
    pub id: PlaceId,
    pub name: String<32>,
    pub avatar: AvatarStyle,
    /// Where it is on the map.
    pub world: crate::map::World,
    /// Its latitude and longitude, in degrees: for distance and bearing.
    pub position: (f32, f32),
    /// How wide its cell is, in meters: [`map::COARSE_M`] or more is a
    /// rough area.
    ///
    /// [`map::COARSE_M`]: crate::map::COARSE_M
    pub cell_m: u32,
    pub source: PlaceSource,
    /// How long ago it was last heard, such as `5m`.
    pub heard: Age,
    /// How many hops away it is, when known: one when heard directly.
    pub hops: Option<u8>,
    /// Of four bars, how strongly it is heard, when direct.
    pub bars: Option<u8>,
    /// It is a saved peer.
    pub saved: bool,
}

impl Placed {
    /// Its position is a rough area: drawn hollow, and left out of the
    /// overview's framing.
    #[must_use]
    pub const fn coarse(&self) -> bool {
        self.cell_m >= crate::map::COARSE_M
    }
}

/// How recently a node must have been heard for the map to show it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Recency {
    Hour,
    #[default]
    Day,
    Week,
    Any,
}

impl Recency {
    /// The oldest admitted, in minutes; `None` admits any age.
    #[must_use]
    pub const fn minutes(self) -> Option<u32> {
        match self {
            Self::Hour => Some(60),
            Self::Day => Some(24 * 60),
            Self::Week => Some(7 * 24 * 60),
            Self::Any => None,
        }
    }

    /// What the map's menu and card call it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Hour => "Past hour",
            Self::Day => "Past day",
            Self::Week => "Past week",
            Self::Any => "Any time",
        }
    }
}

/// Which placed nodes the map shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Filters<'a> {
    pub recency: Recency,
    pub saved_only: bool,
    /// Matched by [`word_match`] against the name; empty matches all.
    pub name: &'a str,
}

impl Filters<'_> {
    /// Whether a node called `name`, heard `minutes` ago (`None` when that
    /// is not known), and saved or not, is shown. A node of unknown age is:
    /// without a clock, nothing else would be after a restart.
    #[must_use]
    pub fn admits(&self, name: &str, minutes: Option<u32>, saved: bool) -> bool {
        (saved || !self.saved_only)
            && self
                .recency
                .minutes()
                .zip(minutes)
                .is_none_or(|(most, age)| age <= most)
            && (self.name.is_empty() || word_match(name, self.name).is_some())
    }
}

/// The map's tiles, as far as they have been read: 256 by 256 pixels of
/// big-endian RGB565 each.
///
/// Tiles are read by a task beside the interface; a tile is lent to the
/// painter for the length of one call, never kept.
pub trait Tiles {
    /// The zoom levels the card holds: bit `z` set when it holds level `z`.
    fn zooms(&self) -> u32;

    /// Runs `paint` over tile (`z`, `x`, `y`) when it has been read.
    /// Returns whether it had.
    fn with_tile(&self, z: u8, x: u32, y: u32, paint: &mut dyn FnMut(&[u8])) -> bool;

    /// What the map on screen shows, at its own zoom; `None` while no map
    /// is, so nothing is read.
    fn want(&self, view: Option<Wanted>);
}

/// No tiles: where the board reads none.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoTiles;

impl Tiles for NoTiles {
    fn zooms(&self) -> u32 {
        0
    }

    fn with_tile(&self, _z: u8, _x: u32, _y: u32, _paint: &mut dyn FnMut(&[u8])) -> bool {
        false
    }

    fn want(&self, _view: Option<Wanted>) {}
}

impl Tiles for SharedTiles {
    fn zooms(&self) -> u32 {
        SharedTiles::zooms(self)
    }

    fn with_tile(&self, z: u8, x: u32, y: u32, paint: &mut dyn FnMut(&[u8])) -> bool {
        self.tile(z, x, y, paint).is_some()
    }

    fn want(&self, view: Option<Wanted>) {
        self.show(view);
    }
}

/// The most repeaters a path names: as many as a source route can.
pub const MAX_PATH: usize = 15;

/// How a signal was heard: its strength in dBm, and its signal-to-noise
/// ratio in tenths of a dB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signal {
    pub rssi: i16,
    pub snr: i16,
}

/// How the route to a saved peer was learned, or that none was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteKind {
    /// None is held: the next message floods.
    Unknown,
    Direct,
    /// Through the repeaters it names.
    Source,
    /// By flood, as far as it was last heard from.
    Flood,
}

/// The route the next message to a saved peer takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRoute {
    pub kind: RouteKind,
    /// How many hops it takes: one when direct.
    pub hops: Option<u8>,
    /// The repeaters it names, the one nearest this device first.
    pub repeaters: Vec<Repeater, MAX_PATH>,
    /// How many repeaters it crosses without naming them, as a flood
    /// route's.
    pub unnamed: u8,
    /// How long ago it was last confirmed, such as `4 min ago`.
    pub confirmed: Option<String<12>>,
    /// How this device heard the peer, when the route is direct.
    pub signal: Option<Signal>,
    /// While it is a route chosen by hand, held against learned ones.
    pub manual: Option<ManualRoute>,
}

/// A route chosen by hand, while it is held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualRoute {
    /// How many hops a message may flood past the last repeater.
    pub flood_hops: u8,
    /// How long it is held for yet, such as `52 min left`.
    pub left: String<12>,
}

/// A route the mesh taught while another was held by hand, offered in
/// its place.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearnedRoute {
    /// Its hops; a direct route is one.
    pub hops: u8,
    /// The repeater nearest this device, when it names one.
    pub via: Option<SharedText>,
}

/// How far `route` goes, and how: such as `Direct`, `3 hops`, `Flood ·
/// 4 hops`, `Manual · 3 hops`, or `Not learned`.
#[must_use]
pub fn route_text(route: &PeerRoute) -> String<24> {
    let mut text = String::new();
    if route.manual.is_some() {
        _ = text.push_str("Manual \u{B7} ");
    }
    match (route.kind, route.hops) {
        (RouteKind::Unknown, _) => _ = text.push_str("Not learned"),
        (RouteKind::Flood, Some(hops)) => {
            _ = text.push_str("Flood \u{B7} ");
            _ = text.push_str(&hops_text(hops));
        }
        (RouteKind::Flood, None) => _ = text.push_str("Flood"),
        (_, Some(hops)) => _ = text.push_str(&hops_text(hops)),
        (_, None) => {}
    }
    text
}

/// How far a route floods past its last repeater: `Off`, `1 hop`, or
/// `4 hops`.
#[must_use]
pub fn flood_text(hops: u8) -> String<12> {
    match hops {
        0 => String::try_from("Off").unwrap_or_default(),
        n => way_hops_text(n),
    }
}

/// How one hop was heard, by the node it reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leg {
    Heard(Signal),
    /// It crossed a bridge rather than the air: there was nothing to hear.
    Bridge,
    /// Nobody said.
    Unknown,
}

/// The answer to a ping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingReply {
    /// The round trip, in milliseconds.
    pub round_trip_ms: u32,
    /// It got through only by flooding, once the route it was sent along
    /// had failed.
    pub flooded: bool,
    /// Only the Route Retry was answered, so the way out shown is the
    /// retry's.
    pub retried: bool,
    /// Both ways the ping crossed, laid out in rows.
    pub ways: PingWays,
}

/// The most rows a ping's two ways lay out in: this device, the peer, and
/// each repeater either way named.
pub const MAX_PING_ROWS: usize = 2 + 2 * MAX_PATH;

/// The most hops a ping's two ways show: one more on each than the
/// repeaters it names.
pub const MAX_PING_HOPS: usize = 2 * (MAX_PATH + 1);

/// Which way a hop of a ping went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Way {
    /// From this device toward the peer.
    Out,
    /// The answer, from the peer back to this device.
    Back,
}

/// What a row of a ping's path stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// This device, the first row.
    You,
    /// A repeater one way or both named, by its hint.
    Repeater([u8; 2]),
    /// The pinged peer, the last row.
    Peer,
}

/// One row of a ping's path: a stop, and which ways crossed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PingRow {
    pub stop: Stop,
    /// Whether the way out crossed it.
    pub out: bool,
    /// Whether the way back crossed it.
    pub back: bool,
}

/// One hop of a ping, either way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PingHop {
    pub way: Way,
    /// Its place in its way, counted from that way's sender: the first hop
    /// is 1. `None` when the way's length is not known.
    pub number: Option<u8>,
    /// The row of the stop that heard it.
    pub heard_by: u8,
    /// How that stop heard it.
    pub leg: Leg,
}

impl PingHop {
    /// The gap the hop is drawn in: the one just before the stop that heard
    /// it, so a hop never sits beside a row it skipped. Gap `n` lies between
    /// rows `n - 1` and `n`.
    pub fn gap(&self) -> u8 {
        match self.way {
            Way::Out => self.heard_by,
            Way::Back => self.heard_by.saturating_add(1),
        }
    }
}

/// The stretch of one way its trace lost, at that way's sender's end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LostStretch {
    /// The row it starts at, top to bottom.
    pub from_row: u8,
    /// The row it ends at.
    pub to_row: u8,
    /// How many repeaters it crossed that no trace names, when known.
    pub unnamed: Option<u8>,
}

/// Both ways a ping crossed: the way out the peer reported, and the way
/// back its answer took, as rows top to bottom (this device, the
/// repeaters, then the peer) and the hops between them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PingWays {
    pub rows: Vec<PingRow, MAX_PING_ROWS>,
    /// The way out's hops in the order they were sent, then the way
    /// back's. A hop whose sender lies in a lost stretch is left out.
    pub hops: Vec<PingHop, MAX_PING_HOPS>,
    pub out_lost: Option<LostStretch>,
    pub back_lost: Option<LostStretch>,
    /// Whether the peer reported the way out. Without a report the way out
    /// names no repeaters and has no hops.
    pub out_reported: bool,
    /// Hops the way out took, when known.
    pub out_hops: Option<u8>,
    /// Hops the way back took, when known: one when direct.
    pub back_hops: Option<u8>,
}

impl PingWays {
    /// The hints of the repeaters before the one at `row`, nearest this
    /// device first: the way to steer a question to it. The way back's,
    /// where it crossed that repeater; otherwise the way out's, unless that
    /// way lost the stretch before it. `None` for a row no way names
    /// whole, and for this device and the peer.
    pub fn before(&self, row: usize) -> Option<Vec<[u8; 2], MAX_PATH>> {
        let this = self.rows.get(row)?;
        if !matches!(this.stop, Stop::Repeater(_)) {
            return None;
        }
        let way = |of: fn(&PingRow) -> bool| -> Vec<[u8; 2], MAX_PATH> {
            self.rows[..row]
                .iter()
                .filter(|r| of(r))
                .filter_map(|r| match r.stop {
                    Stop::Repeater(hint) => Some(hint),
                    _ => None,
                })
                .collect()
        };
        if this.back {
            Some(way(|r| r.back))
        } else if this.out && self.out_lost.is_none() {
            Some(way(|r| r.out))
        } else {
            None
        }
    }
}

/// Where the latest ping to a saved peer stands.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant, reason = "no allocator here")]
pub enum PingView {
    Waiting,
    NoReply,
    Reply(PingReply),
}

/// The most reactions a message's details list: the latest.
pub const MAX_REACTORS: usize = 8;

/// Someone's reaction to a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reactor {
    /// Who reacted, or `None` for this node.
    pub name: Option<SharedText>,
    pub avatar: AvatarStyle,
    pub reaction: Reaction,
}

/// The open chat. Its messages are read from the node as they are shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conversation {
    pub chat: ChatId,
    /// How many messages have been sent here, which brings the newest into
    /// view each time it changes.
    pub sent: u32,
}

/// A setting the node can refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    Name,
    Profile,
    TransmitPower,
    Forwarding,
    ShareLocation,
    Keyboard,
    Directions,
    Brightness,
    Clock,
    Time,
    Bluetooth,
    Pairing,
    Gnss,
    Radio,
    AutoLock,
    Sound,
    Volume,
    Setup,
    TestMessageAlerts,
    RefuseStrangers,
    Wifi,
    /// A network could not be saved: the device keeps no more.
    WifiFull,
    IpMulticast,
    Frequency,
    Bandwidth,
    SpreadingFactor,
    CodingRate,
    TransmitLimit,
    /// How far the device's own interface is limited.
    Limits,
    /// The PIN that lifts the limits.
    LimitsPin,
    /// Who may manage the device from across the mesh.
    Administrators,
}

/// How far the device's own interface is limited. Each level covers
/// what the ones below it do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LimitsLevel {
    Off,
    /// The device's settings need the PIN.
    Settings,
    /// Its peers do too, and only saved peers are reached.
    Supervised,
}

/// How the device's limits stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub level: LimitsLevel,
    /// Whether a PIN is set. Without one, only an administrator lifts
    /// the limits.
    pub pin_set: bool,
    /// Whether the PIN was entered since the device last locked.
    pub unlocked: bool,
}

impl Limits {
    /// Whether what `level` covers needs the PIN now.
    #[must_use]
    pub fn covers(&self, level: LimitsLevel) -> bool {
        level != LimitsLevel::Off && self.level >= level && !self.unlocked
    }
}

/// What entering the PIN came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlock {
    /// The limits are lifted until the device locks.
    Ok,
    /// Not the PIN.
    Wrong,
    /// Too many wrong PINs: none is checked for this many more seconds.
    Wait(u32),
}

/// Someone who may manage the device from across the mesh.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Administrator {
    pub address: String<44>,
    /// The saved peer they are, if they are one.
    pub peer: Option<PeerId>,
}

/// What changed in the node without the interface asking. An event names
/// what changed, and the interface reads it from the node again: an event
/// carries no text, and one taken in twice does no harm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeEvent {
    /// `message` arrived in `chat`, which is now its most recently active.
    Arrived {
        chat: ChatId,
        message: MessageId,
    },
    /// `message` in `chat` changed: its delivery, the repeaters heard
    /// carrying it, its reactions, its text, or its sender. When that
    /// changes how its chat is listed, [`NodeEvent::ChatChanged`] says so
    /// too.
    MessageChanged {
        chat: ChatId,
        message: MessageId,
    },
    /// My `message` in `chat` became [`Delivery::Delivered`],
    /// [`Delivery::Flooded`], [`Delivery::Unconfirmed`], or
    /// [`Delivery::Undelivered`]: it changed, as
    /// [`NodeEvent::MessageChanged`] says, and that is how it came out.
    Settled {
        chat: ChatId,
        message: MessageId,
    },
    /// How `chat` is listed changed, or it is new.
    ChatChanged(ChatId),
    ChatRemoved(ChatId),
    /// Identities arrived: members known by their hints may now be known by
    /// name and address.
    IdentitiesLearned,
    /// A saved peer changed, or is newly saved.
    PeerChanged(PeerId),
    /// A peer is kept no longer: forgotten, or a heard peer the device
    /// made room for.
    PeerRemoved(PeerId),
    /// A node heard and not saved was heard again, learned, kept, or let
    /// go: what is shown of the nodes heard is to be read again.
    HeardChanged,
    /// The peer answered a ping, or it went unanswered.
    PingSettled(PeerId),
    /// The route to a saved peer changed.
    RouteChanged(PeerId),
    /// What a repeater reports hearing changed, or how asking it goes.
    ListingChanged,
    /// A node's position changed, or a node gained or lost one: what
    /// [`Node::sort_placed`] gathers is to be gathered again.
    PlacesChanged,
    /// Settings were applied, as set or adjusted.
    SettingsChanged,
    /// A setting was refused, and stays as it was.
    SettingRefused(Setting),
    /// How long until sending is allowed again, while the airtime it may
    /// use is spent; `None` once it is allowed.
    Airtime {
        wait: Option<u16>,
    },
    /// What Add peer shows changed: read it with [`Node::meet`].
    MeetChanged,
    /// Events were lost: everything shown is to be read again.
    Resync,
}

impl NodeEvent {
    /// What the event is about: two events with the same subject say the
    /// same thing, and the later one is the one to keep.
    fn subject(&self) -> (u8, u32) {
        match *self {
            Self::Arrived { message, .. } => (0, message),
            Self::MessageChanged { message, .. } => (1, message),
            Self::ChatChanged(chat) => (2, chat),
            Self::ChatRemoved(chat) => (3, chat),
            Self::IdentitiesLearned => (4, 0),
            Self::PeerChanged(peer) => (5, peer),
            Self::PeerRemoved(peer) => (6, peer),
            Self::PingSettled(peer) => (7, peer),
            Self::SettingsChanged => (8, 0),
            Self::SettingRefused(setting) => (9, setting as u32),
            Self::Airtime { .. } => (10, 0),
            Self::Resync => (11, 0),
            Self::MeetChanged => (12, 0),
            Self::Settled { message, .. } => (13, message),
            Self::RouteChanged(peer) => (14, peer),
            Self::ListingChanged => (15, 0),
            Self::PlacesChanged => (16, 0),
            Self::HeardChanged => (17, 0),
        }
    }
}

/// The events a node holds until the interface takes them, oldest first:
/// one for each kind and subject, and when they overflow, a
/// [`NodeEvent::Resync`] in place of them all.
#[derive(Clone, Debug, Default)]
pub struct EventQueue<const N: usize> {
    events: Vec<NodeEvent, N>,
}

impl<const N: usize> EventQueue<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self { events: Vec::new() }
    }

    /// Queues `event`, in place of an earlier one about the same thing:
    /// what it names is read when the interface takes it, so it moves to
    /// the back as though it were the only one.
    pub fn push(&mut self, event: NodeEvent) {
        let subject = event.subject();
        if let Some(index) = self.events.iter().position(|e| e.subject() == subject) {
            self.events.remove(index);
        }
        if self.events.push(event).is_err() {
            self.events.clear();
            _ = self.events.push(NodeEvent::Resync);
        }
    }

    /// The oldest event, taken off the queue.
    pub fn pop(&mut self) -> Option<NodeEvent> {
        (!self.events.is_empty()).then(|| self.events.remove(0))
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }
}

/// The node behind the interface: where every chat's messages are kept,
/// what it knows of peers and groups, and the device's settings. The
/// interface holds only the chats and peers it lists and the open chat's
/// newest messages, and reads them from here.
///
/// Reads are answered at once. What changes in the node by itself is
/// announced by the [`NodeEvent`]s [`Node::next_event`] hands out, which the
/// interface takes in through [`State::apply`]. How the node lets the board
/// know events are waiting is the node's own, and stays out of this trait.
///
/// A setting's setter changes what its read reports at once. Its outcome
/// follows as an event: [`NodeEvent::SettingsChanged`] once it is applied,
/// perhaps adjusted, or [`NodeEvent::SettingRefused`], after which the read
/// reports the value in force.
pub trait Node {
    /// The oldest event waiting, taken off the node's queue.
    fn next_event(&self) -> Option<NodeEvent>;

    /// Fills `chats`, which is empty, with the most recently active chats,
    /// newest first, as many as it holds.
    fn chats(&self, chats: &mut Chats);

    /// The chat `chat`, as the list shows it. `None` once it is gone.
    fn chat(&self, chat: ChatId) -> Option<ChatSummary>;

    /// How many chats there are, requests aside.
    fn chat_count(&self) -> usize;

    /// The chat `index` places down the list, newest first, requests
    /// aside.
    fn chat_at(&self, index: usize) -> Option<ChatId>;

    /// How many requests there are: direct chats strangers started that
    /// the user has not taken up.
    fn request_count(&self) -> usize;

    /// The request `index` places down the list of them, newest first.
    fn request_at(&self, index: usize) -> Option<ChatId>;

    /// Takes up the request `chat`: it is listed with the other chats from
    /// now on. The change comes as [`NodeEvent::ChatChanged`].
    fn accept_chat(&self, chat: ChatId);

    /// Deletes the request `chat` and its messages; its sender's next
    /// message starts a new one. The chat goes as
    /// [`NodeEvent::ChatRemoved`].
    fn decline_chat(&self, chat: ChatId);

    /// How many chats have unread messages, requests aside.
    fn unread_chats(&self) -> usize;

    /// Fills `chats`, which is empty, with the groups' chats, as many as
    /// it holds.
    fn group_chats(&self, chats: &mut GroupChats);

    /// Orders the saved peers, for [`Node::peer_at`], and the nodes heard
    /// but not saved in the past day, for [`Node::heard_at`]: each most
    /// recently heard first.
    fn sort_peers(&self);

    /// How many saved peers there are.
    fn peer_count(&self) -> usize;

    /// The saved peer `index` places down the list.
    fn peer_at(&self, index: usize) -> Option<PeerId>;

    /// How many nodes heard but not saved the Peers list shows.
    fn heard_count(&self) -> usize;

    /// The heard node `index` places down the Heard section.
    fn heard_at(&self, index: usize) -> Option<PeerId>;

    /// Asks the nodes in direct range that `filter` admits for their
    /// identities, unless an ask is still waiting out its turn. Whether
    /// it asked.
    fn discover(&self, filter: DiscoverFilter) -> bool;

    /// Seconds until Discover nearby may ask again; `None` once it may.
    fn discovery_wait(&self) -> Option<u16>;

    /// The kept peer `peer`, saved or heard, as a list shows them. `None`
    /// once nothing is kept of them.
    fn peer(&self, peer: PeerId) -> Option<PeerSummary>;

    /// Gathers the nodes with a position that `filters` admits, for
    /// [`Node::placed`]: nearest `anchor` (a latitude and longitude in
    /// degrees) first, else by name, and no more than [`MAX_PLACED`] of
    /// them, the nearest kept.
    fn sort_placed(&self, _anchor: Option<(f32, f32)>, _filters: &Filters<'_>) {}

    /// How many nodes [`Node::sort_placed`] gathered.
    fn placed_count(&self) -> usize {
        0
    }

    /// The node `index` places down what [`Node::sort_placed`] gathered.
    fn placed(&self, _index: usize) -> Option<Placed> {
        None
    }

    /// Changes whenever what [`Node::sort_placed`] gathered does.
    fn placed_generation(&self) -> u32 {
        0
    }

    /// The node with a position heard most recently, whatever the map's
    /// filters, as [`Node::sort_placed`] last found it: where a map with
    /// nothing else to show looks.
    fn latest_place(&self) -> Option<Placed> {
        None
    }

    /// The node `id` names, where it has a position, whatever the map's
    /// filters: a saved peer's page offers the map from it.
    fn locate(&self, _id: &PlaceId) -> Option<Placed> {
        None
    }

    /// The message `message` of `chat`. `None` once it is gone.
    fn message(&self, chat: ChatId, message: MessageId) -> Option<Message>;

    /// How many rows the transcript of `chat` has: a message each, except
    /// that a run of messages on their way again is one row.
    fn rows(&self, chat: ChatId) -> usize;

    /// The message the row `row` of `chat` shows, its oldest row at 0: for
    /// a run of messages on their way again, the first of them.
    fn row_id(&self, chat: ChatId, row: usize) -> Option<MessageId>;

    /// The message the row `row` of `chat` shows, as [`Node::message`]
    /// gives it.
    fn row_message(&self, chat: ChatId, row: usize) -> Option<Message> {
        self.message(chat, self.row_id(chat, row)?)
    }

    /// What the rows beside the row `row` of `chat` need of its message.
    fn neighbor(&self, chat: ChatId, row: usize) -> Option<Neighbor>;

    /// The newest message of `chat` sent.
    fn latest_sent(&self, chat: ChatId) -> Option<MessageId>;

    /// When the newest message of `chat` before the row `row` that has a
    /// time came.
    fn time_before(&self, chat: ChatId, row: usize) -> Option<u32>;

    /// `chat` has been read: none of its messages are unread.
    fn opened(&self, chat: ChatId);

    /// Keeps `text` as the draft of `chat`, which was left unsent. A draft
    /// of nothing but whitespace is no draft, and clears the one kept.
    fn save_draft(&self, chat: ChatId, text: &str);

    /// The characters last picked in the character picker, as
    /// [`Node::keep_recent_picks`] last kept them.
    fn recent_picks(&self) -> RecentText;
    /// Keeps `picks`: each pick's text, newest first, a line each.
    fn keep_recent_picks(&self, picks: &str);

    /// Keeps `text`, sent now in reply to `reply_to` if it is a reply, as the
    /// newest message of `chat`, and returns the message as kept, or `None`
    /// when there is no room for it. With `forward_secret` it goes under a
    /// session with forward secrecy or not at all; without, never under one.
    fn send(
        &self,
        chat: ChatId,
        text: &str,
        reply_to: Option<MessageId>,
        forward_secret: bool,
    ) -> Option<Message>;

    /// Keeps `reaction` as my reaction to `message` in `chat`; `None`
    /// withdraws it.
    fn react(&self, chat: ChatId, message: MessageId, reaction: Option<Reaction>);

    /// How `message` in `chat` reached this device, when that is known.
    fn details(&self, chat: ChatId, message: MessageId) -> Option<Details>;

    /// The member who sent `message` in the group `chat`.
    fn member(&self, chat: ChatId, message: MessageId) -> Option<Member>;

    /// Asks the group `chat` for the identity of the member who sent
    /// `message`.
    fn request_identity(&self, chat: ChatId, message: MessageId);

    /// Asks the repeater that forwards under `hint`, a repeater hint, who it
    /// is: of the nodes in earshot of the last of the repeaters `before`,
    /// repeater hints in the order they forward, or of this device when there
    /// are none, the ones whose hint it is.
    fn identify_repeater(&self, hint: [u8; 2], before: &[[u8; 2]]);

    /// Asks the repeater that forwards under `hint`, a repeater hint, who it
    /// is: of the nodes in earshot of the repeater at `repeater`, which lists
    /// it, by way of the route this device holds to that repeater. Nothing
    /// is asked when that route is a flood beyond direct range, or there is
    /// none: the ask is never flooded.
    fn identify_neighbor(&self, repeater: &str, hint: [u8; 2]);

    /// The direct chat with the peer at `address`, made if there is none yet,
    /// named `name` and drawn as `avatar`. `None` when there is no room for it.
    fn direct_chat(&self, address: &str, name: &str, avatar: &AvatarStyle) -> Option<ChatSummary>;

    /// The direct chat with the peer at `address`, if there is one.
    fn find_direct_chat(&self, address: &str) -> Option<ChatId>;

    /// What `text`, typed as an address or a peer invitation, names so far.
    fn inspect_peer(&self, text: &str) -> PeerEntry;

    /// What is known of the node `text` names, a node's link or its bare
    /// address. A link's identity is kept as heard, never saved, and as
    /// only its key's own word when its key signed it. `None` for anything
    /// else.
    fn known_member(&self, text: &str) -> Option<Member>;

    /// The saved peer at `address`, when they are saved.
    fn saved_peer(&self, address: &str) -> Option<PeerId>;

    /// The peer at `address`, kept from now on as heard when nothing was
    /// kept of them, so that their page can show. `None` for this device's
    /// own address, or when nothing can be kept.
    fn keep_peer(&self, address: &str) -> Option<PeerId>;

    /// The link that shares the kept peer `peer`: their address, with
    /// their own signed identity when one is kept.
    fn contact_uri(&self, peer: PeerId) -> Option<ContactUri>;

    /// What is known of the kept peer `peer`, saved or heard.
    fn peer_detail(&self, peer: PeerId) -> Option<PeerDetail>;

    /// Turns Automatic PFS with `peer` on or off.
    fn set_forward_secrecy(&self, peer: PeerId, on: bool);

    /// Reads the session with forward secrecy with `peer` from the device
    /// node. What it says comes as [`NodeEvent::PeerChanged`].
    fn load_secrecy(&self, peer: PeerId);

    /// The session with forward secrecy with `peer` as last read; `None`
    /// before it has been.
    fn secrecy_view(&self, peer: PeerId) -> Option<SecrecyView>;

    /// Asks `peer` for a session with forward secrecy now, whatever
    /// Automatic PFS says. How it goes comes as [`NodeEvent::PeerChanged`].
    fn start_secrecy(&self, peer: PeerId);

    /// Ends the session with forward secrecy with `peer`, or the request
    /// for one, leaving Automatic PFS as it is.
    fn end_secrecy(&self, peer: PeerId);

    /// Calls `peer` `alias` here, or by their own name again when `None`.
    /// Naming a peer not saved saves them. The change comes as
    /// [`NodeEvent::PeerChanged`].
    fn set_peer_alias(&self, peer: PeerId, alias: Option<&str>);

    /// Pings `peer`. How it went comes as [`NodeEvent::PingSettled`].
    fn ping(&self, peer: PeerId);

    /// Pings `peer` along `hints`, the repeater nearest this device first,
    /// flooding `flood_hops` past the last of them, without holding that
    /// route. No hints is direct. How it went comes as
    /// [`NodeEvent::PingSettled`].
    fn ping_along(&self, peer: PeerId, hints: &[[u8; 2]], flood_hops: u8);

    /// Where the latest ping to `peer` stands; `None` when none was sent.
    fn ping_view(&self, peer: PeerId) -> Option<PingView>;

    /// The repeater that forwards under `hint`, a repeater hint: the node it
    /// most plausibly is, else the hint alone. `None` when there is no room
    /// to say.
    fn repeater(&self, hint: [u8; 2]) -> Option<Repeater>;

    /// Reads the route to `peer` the radio holds now. When it differs from
    /// what [`Node::peer_route`] says, that comes as
    /// [`NodeEvent::RouteChanged`].
    fn load_route(&self, peer: PeerId);

    /// The route to `peer` as last read; `None` before it has been.
    fn peer_route(&self, peer: PeerId) -> Option<PeerRoute>;

    /// Forgets the route to `peer`, so that the next message floods. A
    /// route held by hand is let go with it. The change comes as
    /// [`NodeEvent::RouteChanged`].
    fn reset_route(&self, peer: PeerId);

    /// Holds `hints`, the repeater nearest this device first, as the route
    /// to `peer` for `hold_ms`, ahead of any route learned meanwhile, and
    /// lets a message flood `flood_hops` past the last of them. No hints is
    /// a direct route. The change comes as [`NodeEvent::RouteChanged`].
    fn hold_route(&self, peer: PeerId, hints: &[[u8; 2]], flood_hops: u8, hold_ms: u32);

    /// The route learned while the one to `peer` was held by hand, once it
    /// is time to offer it: sends in a row have missed on the held route
    /// and been carried by the flood after, and the offer has not been
    /// turned down since the route was held.
    fn learned_route(&self, peer: PeerId) -> Option<LearnedRoute>;

    /// Switches the route held by hand to `peer` for the one learned
    /// meanwhile. The change comes as [`NodeEvent::RouteChanged`].
    fn adopt_learned_route(&self, peer: PeerId);

    /// Keeps the route held by hand to `peer`, and stops offering the
    /// learned one until the route is held again.
    fn keep_manual_route(&self, peer: PeerId);

    /// What the repeater at `address` reports hearing, as last read; `None`
    /// when it has not been asked.
    fn listing(&self, address: &str) -> Option<Listing>;

    /// The `index`th repeater the repeater at `address` reports hearing, the
    /// one it heard most recently first.
    fn listed(&self, address: &str, index: usize) -> Option<Listed>;

    /// Asks the repeater at `address` for the top of what it hears, or, when
    /// `more`, the page after the last one held: by way of `along`, the
    /// repeater nearest this device first, flooding no further, or as a
    /// message to it would go when that is `None`. This device's own
    /// address reads what it hears itself, sending nothing. How it goes
    /// comes as [`NodeEvent::ListingChanged`]. The listings of the repeaters
    /// at `shown`, whose screens are open, are kept.
    fn ask_listing(&self, address: &str, more: bool, shown: &[&str], along: Option<&[[u8; 2]]>);

    /// Where the node at `node` is in what the repeater at `repeater` reports
    /// hearing, as last read.
    fn listed_place(&self, repeater: &str, node: &str) -> Option<usize>;

    /// Gathers up to [`MAX_KNOWN`] known nodes that forward others'
    /// frames, whose names have a word starting with `query` (all, when it
    /// is empty), the most recently heard first, one to a repeater hint,
    /// leaving out the node at `peer` and those the repeater at `repeater`
    /// reports hearing; returns how many there are.
    /// [`Node::known_repeater`] reads them by place until the next
    /// gathering.
    fn gather_known(&self, query: &str, repeater: &str, peer: &str) -> usize;

    /// The known repeater at `index` of the last gathering.
    fn known_repeater(&self, index: usize) -> Option<KnownRepeater>;

    /// The repeater hints `text` fixes, Base58 readings first.
    fn hint_reads(&self, text: &str) -> Vec<HintRead, MAX_HINT_READS>;

    /// The clock's settings as they stand.
    fn clock(&self) -> ClockSettings;

    /// Whether the receiver sets the clock.
    fn set_clock_automatic(&self, on: bool);

    /// Sets the clock to `time`, in Unix seconds.
    fn set_time(&self, time: u32);

    /// Sets the time zone to `rule`, a POSIX TZ rule.
    fn set_zone(&self, rule: &str);

    /// Whether hours are written from 0 to 23.
    fn set_hour24(&self, on: bool);

    /// Where the clock's time came from, and when on the board's clock in
    /// milliseconds, while it is known.
    fn clock_source(&self) -> Option<(ClockSource, u64)>;

    /// Asks `peer` for their identity. What they answer comes as
    /// [`NodeEvent::PeerChanged`].
    fn request_peer_identity(&self, peer: PeerId);

    /// Forgets the saved peer `peer`.
    fn forget_peer(&self, peer: PeerId);

    /// The kept peer, saved or heard, at the other end of the direct chat
    /// `chat`.
    fn chat_peer(&self, chat: ChatId) -> Option<PeerId>;

    /// The peer at the other end of the direct chat `chat`, saved or not.
    fn chat_member(&self, chat: ChatId) -> Option<Member>;

    /// Deletes the direct chat `chat` and its messages. Its peer stays
    /// saved, and their next message starts a new chat. The chat goes as
    /// [`NodeEvent::ChatRemoved`].
    fn delete_chat(&self, chat: ChatId);

    /// Removes the messages in `chat`, direct or group, keeping the chat
    /// and its draft. The change comes as [`NodeEvent::ChatChanged`].
    fn clear_chat(&self, chat: ChatId);

    /// How many messages `chat` holds.
    fn message_count(&self, chat: ChatId) -> usize;

    /// Calls `chat` `name` here, or by its peer's or group's own name
    /// when `None`. The change comes as [`NodeEvent::ChatChanged`].
    fn rename_chat(&self, chat: ChatId, name: Option<&str>);

    /// Keeps `chat`'s messages from interrupting while `muted`.
    fn set_muted(&self, chat: ChatId, muted: bool);

    /// Keeps `member`, whose identity is known, among my peers, and returns
    /// them as the Peers list shows them. `None` when there is no room.
    fn save_peer(&self, member: &Member) -> Option<PeerSummary>;

    /// Keeps the heard peer `peer` among my peers, under the same name.
    /// The change comes as [`NodeEvent::PeerChanged`].
    fn save_kept_peer(&self, peer: PeerId);

    // ─── Contact exchange ────────────────────────────────────────────

    /// Opens Add peer under a session key never used before, keeping the
    /// devices already listed. Each exchange spends its own: after one
    /// ends ([`Exchange::Ended`]), Add peer is opened again. An ask that
    /// ends before an exchange begins keeps the key.
    fn open_meet(&self);

    /// Closes Add peer, backing out of any exchange in progress.
    fn close_meet(&self);

    /// What Add peer shows, read into `state`. Changes come as
    /// [`NodeEvent::MeetChanged`].
    fn meet(&self, state: &mut MeetState);

    /// Accepts `device`'s ask if it asks us, which begins the exchange;
    /// otherwise asks it, withdrawing any earlier ask of ours. Returns
    /// whether it is now asked or accepted.
    fn ask_to_exchange(&self, device: NearbyId) -> bool;

    /// Declines `device`'s pending ask. Returns whether it had one.
    fn decline_ask(&self, device: NearbyId) -> bool;

    /// Withdraws our own ask. Returns whether one was out.
    fn withdraw_ask(&self) -> bool;

    /// Our holder compared the codes. Same sends our contact; Different
    /// ends the exchange and drops whatever arrived.
    fn confirm_code(&self, same: bool);

    /// Backs out of the exchange in progress (accepted or comparing); Add
    /// peer opens again to go on.
    fn cancel_exchange(&self);

    /// Joins the group `invite` invites to, called `name` here, and returns
    /// its chat: the one already joined, if it is. `None` when there is no
    /// room for it.
    fn join(&self, invite: &Invite, name: &str) -> Option<ChatSummary>;

    /// Sends `message` in `chat`, which is unconfirmed, again. Returns whether
    /// it is on its way.
    fn retry(&self, chat: ChatId, message: MessageId) -> bool;

    /// Asks again for `message` in `chat`: one missing here that waits for
    /// the user to ask for it ([`Presence::Missing`]), or the missing parts
    /// of one that came in part. Returns whether the request is on its way.
    /// What becomes of it comes as [`NodeEvent::MessageChanged`].
    fn request_repair(&self, chat: ChatId, message: MessageId) -> bool;

    /// Whether the missing parts of `message` in `chat`, which came in
    /// part, can be asked for now.
    fn repairable(&self, chat: ChatId, message: MessageId) -> bool;

    /// What can still be done to my `message` in `chat`, as of now.
    fn revisable(&self, chat: ChatId, message: MessageId) -> Revisable;

    /// Replaces the words of my `message` in `chat` with `text`, for
    /// everyone; with `forward_secret`, as the composer showed it, under a
    /// session with forward secrecy or not at all, as [`Node::send`] does.
    /// Returns whether the edit is on its way; what becomes of it comes as
    /// [`NodeEvent::MessageChanged`].
    fn edit_message(
        &self,
        chat: ChatId,
        message: MessageId,
        text: &str,
        forward_secret: bool,
    ) -> bool;

    /// Deletes my `message` in `chat` for everyone. What becomes of it
    /// comes as [`NodeEvent::MessageChanged`].
    fn delete_message(&self, chat: ChatId, message: MessageId);

    /// Sends `message` in `chat`, which was to go under a session with
    /// forward secrecy and is unconfirmed, again without one. Returns
    /// whether it is on its way.
    fn retry_without_secrecy(&self, chat: ChatId, message: MessageId) -> bool;

    /// What `text`, typed as a group's name or invitation, names so far.
    fn inspect_group(&self, text: &str) -> GroupEntry;

    /// Joins the group `text` names or invites to, and returns its chat:
    /// the one already joined, if it is. `None` when `text` names no group
    /// or there is no room for it.
    fn add_group(&self, text: &str) -> Option<ChatSummary>;

    /// Leaves the group `chat` is in: the device lets go of its key, and
    /// the chat goes with its messages, as [`NodeEvent::ChatRemoved`].
    fn leave_group(&self, chat: ChatId);

    /// Nodes heard but not saved whose names have a word starting with
    /// `query`, most recently heard first.
    fn find_heard(&self, query: &str) -> Vec<Heard, MAX_HEARD>;

    /// This node's address.
    fn address(&self) -> String<44>;

    /// How this node is drawn.
    fn avatar(&self) -> AvatarStyle;

    /// What this node is called, which may be nothing.
    fn device_name(&self) -> String<24>;

    /// Calls this node `name`, which may be empty.
    fn set_name(&self, name: &str);

    /// Whether this node's identity carries its position, as the GNSS
    /// receiver finds it. `None` where the board has no receiver.
    fn share_location(&self) -> Option<bool>;

    fn set_share_location(&self, on: bool);

    /// Whether this node declines what strangers ask acknowledgment for:
    /// senders it has not accepted. `None` where the device does not say.
    fn refuse_strangers(&self) -> Option<bool>;

    fn set_refuse_strangers(&self, on: bool);

    /// Asks the device afresh for this node's contact, which
    /// [`Node::share_uri`] carries for [`Shareable::Identity`] once it
    /// comes, as [`NodeEvent::SettingsChanged`].
    fn read_contact(&self);

    /// The link that shares `what`. `None` when it cannot be shared.
    fn share_uri(&self, what: Shareable) -> Option<ShareUri>;

    /// How many radio profiles the radio can be set to.
    fn profile_count(&self) -> usize;

    /// The name of the radio profile at `index`, below
    /// [`Node::profile_count`].
    fn profile(&self, index: usize) -> Option<&'static str>;

    /// Sets the radio to the profile at `index`.
    fn set_profile(&self, index: usize);

    /// The radio's settings as they stand.
    fn radio(&self) -> RadioSettings;

    /// Turns the radio on or off.
    fn set_radio_enabled(&self, on: bool);

    fn set_forwarding(&self, forwarding: Forwarding);

    /// Sets the radio's transmit power, within [`TRANSMIT_POWER`].
    fn set_transmit_power(&self, dbm: i8);

    /// Sets the radio's center frequency, in kHz. The device refuses one
    /// it cannot tune to.
    fn set_frequency(&self, khz: u32);

    /// Sets the radio's LoRa bandwidth, one of [`BANDWIDTHS`], in Hz.
    fn set_bandwidth(&self, hz: u32);

    /// Sets the radio's spreading factor, one of [`SPREADING_FACTORS`].
    fn set_spreading_factor(&self, sf: u8);

    /// Sets the radio's coding rate by its denominator, one of
    /// [`CODING_RATES`].
    fn set_coding_rate(&self, denominator: u8);

    /// Sets the share of the hour the radio may transmit, out of
    /// `u16::MAX`, where it has a limit to set.
    fn set_transmit_limit(&self, limit: u16);

    fn keyboard(&self) -> KeyboardSettings;

    fn set_keyboard(&self, settings: KeyboardSettings);

    /// The directions the device's directional control acts in: every one
    /// where the node does not say.
    #[cfg(feature = "directional")]
    fn directions(&self) -> Directions {
        Directions::ALL
    }

    #[cfg(feature = "directional")]
    fn set_directions(&self, _directions: Directions) {}

    /// The screen's brightness: 0 is the dimmest that is not dark, and 255
    /// the brightest.
    fn brightness(&self) -> u8;

    fn set_brightness(&self, brightness: u8);

    /// How long the screen stays lit without input while the interface is
    /// unlocked, in seconds; 0 is never.
    fn auto_lock(&self) -> u16;

    fn set_auto_lock(&self, seconds: u16);

    /// The device's counters, as last read.
    fn statistics(&self) -> Statistics;

    fn about(&self) -> About;

    /// Keeps the counters being read while `on`: at once, and again every
    /// few seconds, each read followed by [`NodeEvent::SettingsChanged`].
    fn watch_statistics(&self, on: bool);

    /// Whether Bluetooth is on. `None` where the board has none.
    fn bluetooth_enabled(&self) -> Option<bool>;

    fn set_bluetooth_enabled(&self, on: bool);

    /// Opens a window for a phone to pair, or closes it.
    fn set_pairing(&self, open: bool);

    /// Forgets every paired phone.
    fn clear_pairings(&self);

    // ─── Wi-Fi ───────────────────────────────────────────────────────

    /// Wi-Fi as it stands, read into `reading`. Changes come as
    /// [`NodeEvent::SettingsChanged`].
    fn wifi(&self, reading: &mut WifiReading);

    fn set_wifi_enabled(&self, on: bool);

    /// Scans. What it hears comes as [`NodeEvent::SettingsChanged`].
    fn scan_wifi(&self);

    /// Keeps the signal being read while `on`.
    fn watch_wifi(&self, on: bool);

    /// Joins the saved network `ssid`, and stays on it.
    fn join_wifi(&self, ssid: &[u8]);

    /// Leaves the network in use, and joins nothing by itself.
    fn disconnect_wifi(&self);

    /// Saves `ssid`, secured as `security` with `password`, to join by
    /// itself, and joins it. A refusal comes as
    /// [`NodeEvent::SettingRefused`] of [`Setting::WifiFull`] when the
    /// device keeps no more networks.
    fn save_wifi(&self, ssid: &[u8], security: WifiSecurity, password: &str, hidden: bool);

    /// Whether the saved network `ssid` joins by itself.
    fn set_wifi_auto_join(&self, ssid: &[u8], on: bool);

    /// Gives the saved network `ssid` a new password.
    fn change_wifi_password(&self, ssid: &[u8], password: &str);

    /// Forgets the saved network `ssid`.
    fn forget_wifi(&self, ssid: &[u8]);

    /// Whether UMSH runs over IP multicast on the network in use.
    fn set_ip_multicast(&self, on: bool);

    /// Whether the GNSS receiver is on. `None` where the board has none.
    fn gnss_enabled(&self) -> Option<bool>;

    fn set_gnss_enabled(&self, on: bool);

    /// Whether the device plays its sounds. `None` where the board has
    /// nothing to play them on.
    fn sound_enabled(&self) -> Option<bool>;

    fn set_sound_enabled(&self, on: bool);

    /// How loud the device plays its sounds: 0 is the quietest that is
    /// not silent, and 255 the loudest.
    fn sound_volume(&self) -> u8;

    fn set_sound_volume(&self, volume: u8);

    /// Whether the device has been set up. True where it does not say, so
    /// that only a device known not to be set up opens setup.
    fn setup_complete(&self) -> bool;

    fn set_setup_complete(&self, complete: bool);

    /// Whether test messages on `EMERGENCY` call for attention like any
    /// other message. False where the device does not say.
    fn test_message_alerts(&self) -> bool;

    fn set_test_message_alerts(&self, on: bool);

    /// Whether the device can be reset to how it left the factory.
    fn can_factory_reset(&self) -> bool;

    /// Erases everything the device keeps, and restarts it as new.
    fn factory_reset(&self);

    /// Whether the device can restart.
    fn can_restart(&self) -> bool;

    /// Restarts the device, keeping everything it has saved.
    fn restart(&self);

    /// How the device's own interface is limited. `None` where it cannot
    /// be. When the limits change, from here or from elsewhere,
    /// [`NodeEvent::SettingsChanged`] says so.
    fn limits(&self) -> Option<Limits> {
        None
    }

    /// Limits the device's own interface to `level`. Needs the PIN entered
    /// while limited, and a PIN set to limit at all.
    fn set_limits(&self, _level: LimitsLevel) {}

    /// Sets the PIN, 4 to 8 digits, or with `""` removes it.
    fn set_limits_pin(&self, _pin: &str) {}

    /// Enters `pin`. The outcome when it is known at once; otherwise
    /// [`NodeEvent::SettingsChanged`] follows, and
    /// [`Node::unlock_outcome`] has it.
    fn unlock(&self, _pin: &str) -> Option<Unlock> {
        Some(Unlock::Ok)
    }

    /// What the PIN last entered came to, taken: once for each entry.
    fn unlock_outcome(&self) -> Option<Unlock> {
        None
    }

    /// Seconds until a PIN is checked again, after too many wrong ones.
    fn unlock_wait(&self) -> u32 {
        0
    }

    /// The device locked: the limits are back. Every way it locks calls
    /// this.
    fn relock(&self) {}

    /// Whether `peer` may be messaged, saved, or asked for its identity:
    /// any peer, unless the limits keep to saved ones.
    fn can_reach(&self, _peer: PeerId) -> bool {
        true
    }

    /// How many may manage the device from across the mesh.
    fn admin_count(&self) -> usize {
        0
    }

    fn admin_at(&self, _index: usize) -> Option<Administrator> {
        None
    }

    /// Lets the saved `peer` manage the device from across the mesh.
    fn add_admin(&self, _peer: PeerId) {}

    /// Lets whoever is at `address` manage the device no longer.
    fn remove_admin(&self, _address: &str) {}
}

/// At or below this charge, in percent, the battery is low.
pub const BATTERY_LOW_PERCENT: u8 = 10;
/// The charge, in percent, at which a low battery stops being low.
const BATTERY_RECOVERED_PERCENT: u8 = 15;

/// How long a banner stays, in milliseconds.
pub const BANNER_MS: u64 = 4000;

/// Something shown over the screen for a moment, taking no input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Banner {
    pub notice: Notice,
    /// When it goes, on the board's clock, in milliseconds.
    pub until: u64,
}

/// What a banner says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notice {
    /// A message arrived in another chat; the banner shows the chat as the
    /// list does.
    Message(ChatId),
    /// The charge has fallen low, to `percent`.
    BatteryLow { percent: u8 },
    /// A network could not be saved: the device keeps no more.
    WifiFull,
}

/// A chat that got a message while the interface was locked, as the lock
/// screen lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrived {
    pub chat: ChatId,
    /// The newest message, with its sender ahead of it in a group; for a
    /// request, not shown: the lock screen says only that requests came.
    pub text: SharedText,
    /// A request, which the lock screen lists once for all of them.
    pub request: bool,
    /// When it arrived, on the board's clock, in milliseconds: its age is
    /// known even while the time of day is not.
    pub at: u64,
}

/// The top-level lists the rail switches between.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Section {
    #[default]
    Chats,
    Peers,
    Map,
    Device,
}

/// Everything the interface draws from.
pub struct State {
    pub status: StatusStrip,
    /// The battery as the board last read it.
    pub battery: BatteryReading,
    /// What the board last read of its links.
    pub links: Links,
    /// The keyboard's firmware, once its controller has said.
    pub keyboard_firmware: Option<KeyboardFirmware>,
    /// Setting the battery's gauge up, as the board says.
    pub gauge_setup: GaugeSetup,
    /// Gauge setup asked for and not yet taken by the board: whether to
    /// start what the gauge has learned over.
    pub(crate) gauge_setup_asked: Option<bool>,
    /// The battery's charge limit and gauge profile, as the board says.
    pub battery_control: BatteryControl,
    /// Asked for and not yet taken by the board: a charge mode, applying
    /// the gauge's profile, and resetting its capacity.
    pub(crate) charge_mode_asked: Option<ChargeMode>,
    /// Applying the profile: whether over custom settings the user agreed to.
    pub(crate) profile_apply_asked: Option<bool>,
    pub(crate) capacity_reset_asked: bool,
    pub section: Section,
    /// The chats held in full, drafts being written included: the newest,
    /// and any opened since, most recently touched first.
    pub chats: Chats,
    /// The time, in Unix seconds, as the board last read its clock, when
    /// it is known. Ages are counted to it.
    pub wall_time: Option<u32>,
    /// The clock's settings, as the node last said.
    pub clock: ClockSettings,
    /// Wi-Fi, as the node last said, while its screens are open.
    pub wifi: WifiReading,
    /// The open chat's messages, while one is open.
    pub conversation: Option<Conversation>,
    /// The dots standing for parts still to come, as the conversation was
    /// last built.
    pub(crate) arriving: RefCell<Vec<umsh_embedded_gui::FocusKey, MAX_ARRIVING>>,
    /// The screens, the one shown last. The Chats screen is always first.
    pub screens: Vec<Screen, MAX_SCREENS>,
    pub node: &'static dyn Node,
    /// The map's tiles, as the board has read them.
    pub tiles: &'static dyn Tiles,
    /// Seconds until sending is allowed again, while the airtime it may use
    /// is spent.
    pub airtime_wait: Option<u16>,
    /// Whether the warning before sending on `EMERGENCY` has been
    /// certified since the device started. Never kept: every start asks
    /// again.
    pub(crate) emergency_certified: bool,
    /// A message that arrived in a chat not on screen, shown for a moment.
    pub banner: Option<Banner>,
    /// The panel is dark: nothing on it is being read.
    pub dark: bool,
    /// Whether the interface is locked, and how far toward unlocking.
    pub lock: Lock,
    /// The board's clock, in milliseconds, as of the last input, event, or
    /// change of the panel: what the lock screen counts ages to.
    pub uptime: u64,
    /// The chats that got messages while the interface was locked, in the
    /// order they first did, for the lock screen.
    pub arrived: Vec<Arrived, MAX_CHATS>,
    /// The board is turning off: shown over everything, and the end of
    /// input.
    pub ending: Option<Ending>,
    /// What keys type: the focused field's modifiers and aids.
    pub keyboard: Keyboard,
    /// The character picker, while it is open.
    pub picker: Option<Picker>,
    /// The character picker just closed, fading out until the time with
    /// it: what the engine draws it from as it goes. Nothing reaches it;
    /// input tests [`picker`](Self::picker) alone.
    pub(crate) picker_closing: Option<(Picker, u64)>,
    /// The field a screen just opened on starts being edited, once focus
    /// has reached it.
    pub(crate) edit_opened: bool,
    /// The characters last picked.
    pub recents: Recents,
    /// A brief card for a setting a key changed.
    pub glance: Option<Glance>,
    /// The wheel is down, since this press began.
    pub press: Option<Press>,
    /// What the key last pressed typed, for its repeats to type again,
    /// until another input than a modifier comes.
    pub repeating: Option<Repeating>,
    /// A finger is on the screen, since this touch began.
    pub touch: Option<TouchHold>,
    /// Where a touch was let go of while the finger stayed down: the
    /// interface is to cancel it before anything else, as it would
    /// otherwise go on to a hold or a tap.
    pub forgotten_touch: Option<Point>,
    /// What Add peer shows, while it is open.
    pub meet: MeetState,
    /// What Add peer keeps between builds, beside what the node reports.
    pub meet_view: crate::radar::MeetView,
    /// What the nodes placed were last gathered for.
    pub(crate) places_sort: crate::nav::places::PlacesSort,
    /// The board this runs on.
    pub board: &'static Board,
    /// The firmware's release tag, or its commit for a development build.
    pub firmware: &'static str,
    /// The sound to play for what happened since the board last took one:
    /// see [`State::take_cue`].
    cue: Option<Cue>,
    /// The address of the peer just met in person, who may be saved while
    /// only saved peers are reached, until the device locks.
    pub(crate) admitted: Option<String<44>>,
    /// The level the limits go to once the new PIN is set.
    pub(crate) pending_level: Option<LimitsLevel>,
    /// What the PIN was just entered for is being done.
    pub(crate) limits_pass: bool,
}

/// What a held key's repeats type into the field being edited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repeating {
    /// The character its press typed, as typed: modifiers its press used up
    /// still apply.
    Character(char),
    /// Backspace.
    Erase,
}

/// The wheel held down. What it presses is pressed when it comes back up,
/// unless holding it opened a menu first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Press {
    /// When holding it opens the focused chat's menu, on the board's clock;
    /// `None` once it has, or where nothing would open.
    pub hold_until: Option<u64>,
    /// Holding it opened a menu, so letting go presses nothing.
    pub held: bool,
}

/// A finger on the screen, which a long press holds where it touched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TouchHold {
    /// Where it touched.
    pub at: Point,
    /// When holding it there is a long press, on the board's clock; `None`
    /// once it is, or once it has moved away.
    pub hold_until: Option<u64>,
}

/// How long the wheel is held to open a menu, in milliseconds.
pub const HOLD_MS: u64 = 500;

/// A brief card, with no words, for a setting changed from the keyboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Glance {
    /// The screen's brightness, now at this level.
    Brightness { level: u8, until: u64 },
    /// The keyboard light, now on or off.
    KeyboardLight { on: bool, until: u64 },
}

impl Glance {
    const fn until(self) -> u64 {
        match self {
            Self::Brightness { until, .. } | Self::KeyboardLight { until, .. } => until,
        }
    }
}

/// How long a glance stays, in milliseconds.
const GLANCE_MS: u64 = 1500;

/// What lies over the screen: the topmost of what could.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Overlay {
    Ending(Ending),
    Picker,
    Glance(Glance),
    Banner(Notice),
}

/// What the screen says as the board turns off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    /// Turning off as asked.
    ShuttingDown,
    /// The battery is empty: the screen shows only that, its icon lit or
    /// not as the board blinks it.
    BatteryEmpty { lit: bool },
}

impl core::fmt::Debug for State {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("State")
            .field("status", &self.status)
            .field("section", &self.section)
            .field("chats", &self.chats)
            .field("wall_time", &self.wall_time)
            .field("clock", &self.clock)
            .field("conversation", &self.conversation)
            .field("screens", &self.screens)
            .field("airtime_wait", &self.airtime_wait)
            .field("banner", &self.banner)
            .field("dark", &self.dark)
            .field("lock", &self.lock)
            .field("arrived", &self.arrived)
            .field("ending", &self.ending)
            .field("keyboard", &self.keyboard)
            .field("picker", &self.picker)
            .field("glance", &self.glance)
            .field("press", &self.press)
            .field("touch", &self.touch)
            .field("meet", &self.meet)
            .finish_non_exhaustive()
    }
}

impl State {
    /// No chats, on the Chats screen of `board`, with chats' messages kept
    /// in `node`. [`State::reload`] reads them.
    #[must_use]
    pub fn new(node: &'static dyn Node, board: &'static Board) -> Self {
        let mut screens = Vec::new();
        _ = screens.push(Screen::chats());
        Self {
            status: StatusStrip::default(),
            battery: BatteryReading::default(),
            links: Links::default(),
            keyboard_firmware: None,
            gauge_setup: GaugeSetup::None,
            gauge_setup_asked: None,
            battery_control: BatteryControl::default(),
            charge_mode_asked: None,
            profile_apply_asked: None,
            capacity_reset_asked: false,
            section: Section::default(),
            chats: Vec::new(),
            wall_time: None,
            clock: ClockSettings::default(),
            wifi: WifiReading::default(),
            conversation: None,
            arriving: RefCell::new(Vec::new()),
            screens,
            node,
            tiles: &NoTiles,
            airtime_wait: None,
            emergency_certified: false,
            banner: None,
            dark: false,
            lock: Lock::default(),
            uptime: 0,
            arrived: Vec::new(),
            ending: None,
            keyboard: Keyboard::new(board.controls.keyboard),
            picker: None,
            picker_closing: None,
            edit_opened: false,
            recents: Recents::default(),
            glance: None,
            press: None,
            repeating: None,
            touch: None,
            forgotten_touch: None,
            meet: MeetState::default(),
            meet_view: crate::radar::MeetView::new(),
            places_sort: crate::nav::places::PlacesSort::default(),
            board,
            firmware: "",
            cue: None,
            admitted: None,
            pending_level: None,
            limits_pass: false,
        }
    }

    /// The sound to play for what happened since this was last asked, if
    /// anything did that makes one. Of several, only the one that matters
    /// most is kept: a burst of messages sounds once.
    pub fn take_cue(&mut self) -> Option<Cue> {
        self.cue.take()
    }

    /// Whether a sound waits to be taken, which a board asks before taking
    /// it: reaching into the state to take one rebuilds the view.
    #[must_use]
    pub const fn has_cue(&self) -> bool {
        self.cue.is_some()
    }

    /// Plays `cue`, unless sounds are off.
    pub(crate) fn chime(&mut self, cue: Cue) {
        if self.node.sound_enabled() == Some(true) {
            self.cue = Some(cue.over(self.cue));
        }
    }

    /// The screen, and the sizes laid out on it.
    #[must_use]
    pub const fn metrics(&self) -> &'static Metrics {
        &self.board.metrics
    }

    /// How many chats have unread messages, for the rail's badge.
    #[must_use]
    pub fn unread_chats(&self) -> usize {
        if !self.saved_only() {
            return self.node.unread_chats();
        }
        // Chats not shown are not counted.
        (0..self.node.chat_count())
            .filter_map(|index| self.node.chat_at(index))
            .filter(|&chat| self.chat_shown(chat))
            .filter(|&chat| self.node.chat(chat).is_some_and(|c| c.unread && !c.request))
            .count()
    }

    #[must_use]
    pub fn chat(&self, chat: ChatId) -> Option<&ChatSummary> {
        self.chats.iter().find(|c| c.id == chat)
    }

    /// Holds `chat` in full, from wherever the list has it. Returns whether
    /// the node has it.
    pub(crate) fn keep_chat(&mut self, chat: ChatId) -> bool {
        self.chat(chat).is_some()
            || self
                .node
                .chat(chat)
                .map(|fresh| self.place(fresh))
                .is_some()
    }

    /// Lets a chat go, when no more can be held: the one held longest,
    /// unless it is the one open.
    pub(crate) fn make_room(&mut self) {
        if !self.chats.is_full() {
            return;
        }
        let open = self.conversation.as_ref().map(|c| c.chat);
        if let Some(index) = self.chats.iter().rposition(|c| Some(c.id) != open) {
            self.chats.remove(index);
        }
    }

    #[must_use]
    pub fn peer(&self, peer: PeerId) -> Option<PeerSummary> {
        self.node.peer(peer)
    }

    /// How many saved peers there are.
    #[must_use]
    pub fn peer_count(&self) -> usize {
        self.node.peer_count()
    }

    /// The saved peer `index` places down the list.
    #[must_use]
    pub fn peer_at(&self, index: usize) -> Option<PeerSummary> {
        self.node.peer(self.node.peer_at(index)?)
    }

    fn chat_mut(&mut self, chat: ChatId) -> Option<&mut ChatSummary> {
        self.chats.iter_mut().find(|c| c.id == chat)
    }

    /// The messages of `chat`, when it is the open chat.
    #[must_use]
    pub fn conversation(&self, chat: ChatId) -> Option<&Conversation> {
        self.conversation.as_ref().filter(|c| c.chat == chat)
    }

    /// The draft of `chat`, which its composer edits.
    pub fn draft_mut(&mut self, chat: ChatId) -> Option<&mut Draft> {
        self.chat_mut(chat).map(|c| {
            c.begin_draft();
            &mut c.draft
        })
    }

    /// Opens `chat` as the open chat.
    pub(crate) fn load_conversation(&mut self, chat: ChatId) {
        let conversation = self
            .conversation
            .get_or_insert(Conversation { chat, sent: 0 });
        conversation.chat = chat;
    }

    /// Sends the draft of `chat`: it becomes the newest message, and the
    /// chat moves to the top of the list. A draft stays a draft while airtime
    /// is spent, or when the node has no room for it, or while the warning
    /// before the first message on `EMERGENCY` waits to be certified.
    pub fn send(&mut self, chat: ChatId) {
        if self.airtime_wait.is_some() {
            return;
        }
        let Some(index) = self
            .chats
            .iter()
            .position(|c| c.id == chat && !c.draft.text().trim().is_empty())
        else {
            return;
        };
        if self.must_certify(chat) {
            self.ask_certify(Certified::Draft);
            return;
        }
        let reply_to = match self.screens.last() {
            Some(Screen::Conversation {
                chat: shown, reply, ..
            }) if *shown == chat => *reply,
            _ => None,
        };
        let summary = &self.chats[index];
        let Some(message) = self.node.send(
            chat,
            summary.draft.text(),
            reply_to,
            summary.composes_secret(),
        ) else {
            return;
        };
        if let Some(Screen::Conversation { reply, .. }) = self.screens.last_mut() {
            *reply = None;
        }
        let mut summary = self.chats.remove(index);
        summary.draft.clear();
        summary.preview(&message);
        summary.last_activity = message.time;
        _ = self.chats.insert(0, summary);
        if let Some(conversation) = self.conversation.as_mut().filter(|c| c.chat == chat) {
            conversation.sent = conversation.sent.wrapping_add(1);
        }
        self.chime(Cue::Sent);
    }

    /// How long ago `chat` was last active, as its row says it.
    #[must_use]
    pub fn age(&self, chat: &ChatSummary) -> Age {
        age(chat.last_activity, self.wall_time)
    }

    /// `time`, in Unix seconds, in local time: in the offset the zone
    /// keeps at that moment, which need not be the one it keeps now.
    #[must_use]
    pub fn local(&self, time: u32) -> Local {
        Local::at(time, self.clock.zone.offset_at(i64::from(time)))
    }

    /// Whether times are written on a 24-hour clock.
    #[must_use]
    pub fn hour24(&self) -> bool {
        self.clock.hour24
    }

    /// The board read its clock: `time`, in Unix seconds, or not known.
    /// Ages are counted to it, so a board sets it each minute.
    pub fn set_wall_time(&mut self, time: Option<u32>) {
        self.wall_time = time;
    }

    /// Reads the chats and saved peers from the node, and the open chat's
    /// messages, as when the interface starts. The open chat keeps the
    /// draft being written in it.
    pub fn reload(&mut self) {
        let open = self.conversation.as_ref().map(|c| c.chat);
        let writing = open
            .and_then(|chat| self.chat(chat))
            .map(|c| (c.draft.clone(), c.composes_secret()));
        self.chats.clear();
        self.node.chats(&mut self.chats);
        if let Some((chat, (draft, secret))) = open.zip(writing)
            && let Some(summary) = self.chat_mut(chat)
        {
            let limit = summary.draft.storage().limit();
            summary.secret_draft = secret && !draft.is_empty();
            summary.draft = draft;
            summary.limit_draft(limit);
        }
        self.node.sort_peers();
        match open {
            Some(chat) if self.chat(chat).is_some() => self.load_conversation(chat),
            Some(_) => self.leave_chats(),
            None => {}
        }
        self.settle_read();
        self.refresh_settings();
        self.refresh_peer();
        self.refresh_ping(None);
        self.refresh_places();
        self.node.meet(&mut self.meet);
    }

    /// Takes in `event`, from the node, at `now` on the board's clock.
    /// Returns whether it calls for attention: a message arriving (see
    /// [`NodeEvent::Arrived`]), or a device asking to exchange on Add peer.
    // Kept out of line, so that what it reads from the node is in a frame of
    // its own, gone once it returns, rather than widening the frame of the
    // board's task on every poll.
    #[inline(never)]
    pub fn apply(&mut self, event: NodeEvent, now: u64) -> bool {
        match event {
            NodeEvent::Arrived { chat, message } => return self.receive(chat, message, now),
            // The transcript reads its messages from the node as it is
            // built, which this rebuilds; the details shown are read again.
            NodeEvent::MessageChanged { message, .. } => self.refresh_details(Some(message)),
            NodeEvent::Settled { chat, message } => {
                self.refresh_details(Some(message));
                self.settled(chat, message);
            }
            NodeEvent::ChatChanged(chat) => self.refresh_chat(chat),
            NodeEvent::ChatRemoved(chat) => self.remove_chat(chat),
            NodeEvent::IdentitiesLearned => self.identities_learned(),
            NodeEvent::PeerChanged(_) => {
                self.node.sort_peers();
                self.refresh_peer();
                self.refresh_details(None);
            }
            // The Heard section is sorted again, and a heard peer's page
            // reads the node again.
            NodeEvent::HeardChanged => {
                self.node.sort_peers();
                self.refresh_peer();
            }
            NodeEvent::PeerRemoved(peer) => {
                self.remove_peer(peer);
                // An offer over the chat with them goes with them.
                self.refresh_learned_route(true);
            }
            NodeEvent::PingSettled(peer) => self.refresh_ping(Some(peer)),
            // The route screen reads the node as it is drawn.
            NodeEvent::RouteChanged(_) => {
                self.refresh_peer();
                self.refresh_learned_route(true);
            }
            // So does the Neighbors screen.
            NodeEvent::ListingChanged => self.listing_landed(),
            NodeEvent::SettingRefused(Setting::WifiFull) => {
                self.banner = Some(Banner {
                    notice: Notice::WifiFull,
                    until: self.uptime + BANNER_MS,
                });
                self.refresh_settings();
            }
            NodeEvent::SettingRefused(Setting::LimitsPin) => {
                self.pin_refused();
                self.refresh_settings();
            }
            NodeEvent::SettingsChanged | NodeEvent::SettingRefused(_) => self.refresh_settings(),
            NodeEvent::Airtime { wait } => self.airtime_wait = wait,
            NodeEvent::MeetChanged => {
                self.uptime = now;
                // A device that starts to ask calls for attention.
                let before = self.meet_view.askers.clone();
                self.refresh_meet();
                return self
                    .meet_view
                    .askers
                    .iter()
                    .any(|&(color, _)| !before.iter().any(|&(was, _)| was == color));
            }
            NodeEvent::PlacesChanged => self.refresh_places(),
            NodeEvent::Resync => self.reload(),
        }
        false
    }

    /// Whether `chat` is being read: open with nothing over it, on a lit
    /// panel that is not showing the lock screen.
    fn reading(&self, chat: ChatId) -> bool {
        !self.dark
            && !self.lock.locked
            && matches!(
                self.screen(),
                Screen::Conversation { chat: shown, .. } if *shown == chat
            )
    }

    /// Marks the chat being read, if one is, as read: what arrived while it
    /// was covered, locked, or dark is in view now.
    pub(crate) fn settle_read(&mut self) {
        let Some(&Screen::Conversation { chat, .. }) = self.screens.last() else {
            return;
        };
        if !self.reading(chat) {
            return;
        }
        self.node.opened(chat);
        if let Some(summary) = self.chats.iter_mut().find(|c| c.id == chat) {
            summary.unread = false;
        }
    }

    /// Lists `fresh` in place of the chat it is, keeping the draft the
    /// interface holds, or first when it is not listed. A chat being read
    /// is marked read. Returns where it is listed.
    fn place(&mut self, mut fresh: ChatSummary) -> usize {
        if self.reading(fresh.id) {
            self.node.opened(fresh.id);
            fresh.unread = false;
        }
        match self.chats.iter_mut().position(|c| c.id == fresh.id) {
            Some(index) => {
                let old = &mut self.chats[index];
                // A draft written under forward secrecy keeps it, whatever
                // became of the session.
                fresh.secret_draft = !old.draft.is_empty() && old.composes_secret();
                let limit = fresh.draft.storage().limit();
                core::mem::swap(&mut fresh.draft, &mut old.draft);
                *old = fresh;
                old.limit_draft(limit);
                index
            }
            None => {
                self.make_room();
                _ = self.chats.insert(0, fresh);
                0
            }
        }
    }

    /// Reads how `chat` is listed from the node again.
    pub(crate) fn refresh_chat(&mut self, chat: ChatId) {
        match self.node.chat(chat) {
            Some(fresh) => _ = self.place(fresh),
            None => self.remove_chat(chat),
        }
    }

    /// Lets go of what was shown of `chat`'s messages, which the node no
    /// longer has: what arrived there, its banner, and what its
    /// conversation had open over one.
    pub(crate) fn forget_shown(&mut self, chat: ChatId) {
        self.arrived.retain(|a| a.chat != chat);
        if self
            .banner
            .is_some_and(|b| b.notice == Notice::Message(chat))
        {
            self.banner = None;
        }
        for screen in &mut self.screens {
            if let Screen::Conversation {
                chat: shown,
                actions,
                reply,
                unsent,
                ..
            } = screen
                && *shown == chat
            {
                *actions = None;
                *reply = None;
                *unsent = None;
            }
        }
    }

    /// Lets go of `chat`, which the node no longer has: its row, what was
    /// shown of it, and its conversation, which returns to the list.
    fn remove_chat(&mut self, chat: ChatId) {
        let Some(index) = self.chats.iter().position(|c| c.id == chat) else {
            return;
        };
        // Where it stood among the groups, for the Groups screen.
        let group_index = self
            .chats
            .iter()
            .filter(|c| matches!(c.kind, ChatKind::Group { .. }))
            .position(|c| c.id == chat);
        self.chats.remove(index);
        self.forget_shown(chat);
        // Its own screens go, back to the one they were opened from.
        if let Some(at) = self.screens.iter().position(|s| s.about(chat)) {
            self.screens.truncate(at.max(1));
            if let (
                Some(group_index),
                Some(Screen::Device {
                    page: DevicePage::Groups,
                    focus,
                }),
            ) = (group_index, self.screens.last_mut())
            {
                let mut groups = GroupChats::new();
                self.node.group_chats(&mut groups);
                let next = groups
                    .get(group_index)
                    .or_else(|| groups.last())
                    .map_or(keys::ADD_GROUP, |&c| keys::chat(c));
                focus.request(next);
            }
        }
        if self.conversation.as_ref().is_some_and(|c| c.chat == chat) {
            self.leave_chats();
        }
        self.settle_places();
        if let Some(Screen::Chats { menu, .. }) = self.screens.first_mut()
            && menu.is_some_and(|m| m.chat() == chat)
        {
            *menu = None;
        }
        // The row that took its place is focused instead.
        let next = self
            .chats
            .get(index)
            .or_else(|| self.chats.last())
            .map(|c| keys::chat(c.id));
        if let Some(Screen::Chats { focus, row, .. }) = self.screens.first_mut() {
            if *row == Some(keys::chat(chat)) {
                *row = next;
            }
            if focus.current() == Some(keys::chat(chat)) {
                match next {
                    Some(next) => focus.request(next),
                    None => focus.request(keys::rail(Section::Chats)),
                }
            }
        }
    }

    /// Closes everything over the list, the open chat with it, as when what
    /// they showed is gone.
    fn leave_chats(&mut self) {
        self.screens.truncate(1);
        self.conversation = None;
    }
}

impl State {
    /// `message` of the open chat, as the node has it.
    #[must_use]
    pub fn open_message(&self, message: MessageId) -> Option<Message> {
        self.node.message(self.conversation.as_ref()?.chat, message)
    }

    /// Whether `message` in the open chat was received rather than sent.
    #[must_use]
    pub fn inbound(&self, message: MessageId) -> bool {
        self.open_message(message)
            .is_some_and(|m| m.direction == Direction::Inbound)
    }

    /// Reacts to `message` in the open chat with `reaction`, in place of any
    /// reaction I had; choosing the one I had withdraws it.
    pub fn react(&mut self, message: MessageId, reaction: Reaction) {
        let Some(chat) = self.conversation.as_ref().map(|c| c.chat) else {
            return;
        };
        let Some(target) = self.node.message(chat, message) else {
            return;
        };
        if self.must_certify(chat) {
            self.ask_certify(Certified::React(message, reaction));
            return;
        }
        let mine = (target.my_reaction() != Some(reaction)).then_some(reaction);
        self.node.react(chat, message, mine);
    }

    /// Asks again for `message` of the open chat: missing here and waiting
    /// for the user to ask for it, or come in part.
    pub fn ask_for_missing(&mut self, message: MessageId) {
        let Some(chat) = self.conversation.as_ref().map(|c| c.chat) else {
            return;
        };
        if !self
            .open_message(message)
            .is_some_and(|m| m.presence == Presence::Missing || m.parts.is_some())
        {
            return;
        }
        if self.must_certify(chat) {
            self.ask_certify(Certified::Repair(message));
            return;
        }
        self.node.request_repair(chat, message);
    }

    /// Sends `message` in the open chat again, if it is unconfirmed and
    /// airtime allows. One that was to go under forward secrecy asks
    /// first whether to go without it.
    pub fn retry(&mut self, message: MessageId) {
        if self.airtime_wait.is_some() {
            return;
        }
        let Some(target) = self.unconfirmed(message) else {
            return;
        };
        if target.forward_secret {
            if let Some(Screen::Conversation {
                actions,
                unsent,
                focus,
                ..
            }) = self.screens.last_mut()
            {
                *actions = None;
                *unsent = Some(Unsent::Resend(message));
                focus.request(keys::RESEND);
            }
            return;
        }
        self.resend_now(message, false);
    }

    /// The unconfirmed or undelivered `message` of the open chat. One
    /// deleted is gone, confirmed or not.
    pub(crate) fn unconfirmed(&self, message: MessageId) -> Option<Message> {
        self.open_message(message)
            .filter(|m| m.delivery.failed() && !m.deleted)
    }

    /// Closes what is open over an unconfirmed message: the choices of how
    /// to send it again, or its Delete's confirmation. Focuses the message
    /// and returns it.
    pub fn cancel_resend(&mut self) -> Option<MessageId> {
        let Some(Screen::Conversation {
            unsent,
            focus,
            edit,
            ..
        }) = self.screens.last_mut()
        else {
            return None;
        };
        let message = unsent.take()?.message();
        // An emptied edit's deletion, turned down, goes back to the edit,
        // ready to type in.
        let editing = edit.is_some();
        focus.request(match message {
            Some(message) if !editing => keys::message(message),
            _ => keys::COMPOSER,
        });
        self.edit_opened |= editing;
        message
    }

    /// Sends the message whose choices are open again, as it was to go.
    pub fn resend(&mut self) {
        if let Some(message) = self.cancel_resend() {
            self.resend_now(message, false);
        }
    }

    /// Sends the message whose choices are open again, without forward
    /// secrecy.
    pub fn resend_without_secrecy(&mut self) {
        if let Some(message) = self.cancel_resend() {
            self.resend_now(message, true);
        }
    }

    fn resend_now(&mut self, message: MessageId, without_secrecy: bool) {
        if self.airtime_wait.is_some() {
            return;
        }
        let Some(chat) = self.conversation.as_ref().map(|c| c.chat) else {
            return;
        };
        if self.unconfirmed(message).is_none() {
            return;
        }
        if self.must_certify(chat) {
            self.ask_certify(Certified::Retry(message));
            return;
        }
        // The node shows it on its way again as soon as it is queued.
        let queued = if without_secrecy {
            self.node.retry_without_secrecy(chat, message)
        } else {
            self.node.retry(chat, message)
        };
        if queued {
            self.chime(Cue::Sent);
        }
    }

    /// Sounds how my `message` in `chat` came out.
    fn settled(&mut self, chat: ChatId, message: MessageId) {
        match self.node.message(chat, message).map(|m| m.delivery) {
            Some(delivery) if delivery.delivered() => self.chime(Cue::Delivered),
            Some(delivery) if delivery.failed() => self.chime(Cue::Unconfirmed),
            _ => {}
        }
    }

    /// Takes in `message`, which arrived in `chat` and is already kept by
    /// the node, at `now` on the board's clock. The chat moves to the top of
    /// the list. Returns whether the message calls for attention: it does
    /// not while its chat is being read, or when the chat is muted. It
    /// sounds unless its chat is muted, quietly while it is being read.
    ///
    /// One that arrives while the panel is dark, or the interface locked,
    /// is listed on the lock screen, and locks the interface if the panel
    /// has only just gone dark: a dark panel lights only to the lock screen.
    fn receive(&mut self, chat: ChatId, message: MessageId, now: u64) -> bool {
        let Some(fresh) = self.node.chat(chat) else {
            return false;
        };
        let Some(message) = self.node.message(chat, message) else {
            self.refresh_chat(chat);
            return false;
        };
        // A chat the limits keep from view arrives quietly.
        if (fresh.request && self.saved_only()) || !self.chat_shown(chat) {
            self.refresh_chat(chat);
            return false;
        }
        if fresh.request {
            return self.receive_request(fresh, &message, now);
        }
        let cue = match fresh.kind {
            ChatKind::Group { .. } => Cue::Group,
            ChatKind::Peer { .. } => Cue::Direct,
        };
        let reading = self.reading(chat);
        let index = self.place(fresh);
        let mut summary = self.chats.remove(index);
        summary.unread = !reading;
        let muted = summary.muted;
        _ = self.chats.insert(0, summary);
        let away = self.dark || self.lock.locked;
        if away {
            self.list_arrival(chat, &message, now);
            self.lock();
        }
        if muted {
            return false;
        }
        if reading {
            self.chime(Cue::InChat);
            return false;
        }
        self.chime(cue);
        if !away && !matches!(self.screen(), Screen::Chats { .. }) {
            // The list shows it arrive; anywhere else, a banner does.
            self.banner = Some(Banner {
                notice: Notice::Message(chat),
                until: now + BANNER_MS,
            });
        }
        true
    }

    /// Takes in a message that opened the request `fresh`, which the node
    /// lets call for attention only now and then. It never calls for it
    /// here: no banner, and nothing locks. A dark or locked interface
    /// lists requests once on the lock screen, and a soft cue sounds.
    fn receive_request(&mut self, fresh: ChatSummary, message: &Message, now: u64) -> bool {
        let chat = fresh.id;
        _ = self.place(fresh);
        if self.dark || self.lock.locked {
            self.arrived.retain(|a| !a.request);
            if self.arrived.is_full() {
                self.arrived.pop();
            }
            self.uptime = now;
            _ = self.arrived.insert(
                0,
                Arrived {
                    chat,
                    // Kept, never shown: who wrote, and what, waits for
                    // the requests to be opened.
                    text: message.text.clone(),
                    request: true,
                    at: now,
                },
            );
        }
        self.chime(Cue::InChat);
        false
    }

    /// Lists `message`, the newest of `chat`, on the lock screen, as having
    /// arrived at `now`. A chat already listed moves to the top.
    fn list_arrival(&mut self, chat: ChatId, message: &Message, now: u64) {
        let text = message
            .sender
            .as_ref()
            .and_then(|sender| {
                SharedText::joined(message.text.heap(), &[&sender.name, ": ", &message.text])
            })
            .unwrap_or_else(|| message.text.clone());
        if let Some(index) = self.arrived.iter().position(|a| a.chat == chat) {
            self.arrived.remove(index);
        } else if self.arrived.is_full() {
            self.arrived.pop();
        }
        self.uptime = now;
        _ = self.arrived.insert(
            0,
            Arrived {
                chat,
                text,
                request: false,
                at: now,
            },
        );
    }

    /// The battery as the board last read it. The strip shows its charge,
    /// and whether external power is charging it; falling to
    /// [`BATTERY_LOW_PERCENT`] with nothing charging turns the strip's
    /// battery amber, and a banner says so once while the panel is lit.
    pub fn battery(&mut self, reading: BatteryReading, now: u64) {
        self.battery = reading;
        let (percent, charging) = (reading.percent, reading.charging());
        self.status.battery_percent = percent;
        self.status.charging = charging;
        let was = self.status.battery_low;
        // Low until it charges or climbs clear, so a reading wavering at
        // the threshold says so once.
        let low = !charging
            && match percent {
                Some(percent) if was => percent < BATTERY_RECOVERED_PERCENT,
                Some(percent) => percent <= BATTERY_LOW_PERCENT,
                None => was,
            };
        self.status.battery_low = low;
        if let Some(percent) = percent.filter(|_| low && !was && !self.dark) {
            self.banner = Some(Banner {
                notice: Notice::BatteryLow { percent },
                until: now + BANNER_MS,
            });
        }
    }

    /// Whether `reading` changes what is shown: its charge or what external
    /// power is doing, always, and the voltage and gauge readings while the
    /// Battery screen shows them. A board reading often takes in only
    /// these, so that a wavering voltage nobody is looking at draws nothing.
    #[must_use]
    pub fn battery_changes(&self, reading: &BatteryReading) -> bool {
        let shown = &self.battery;
        let details_shown = self.battery_shown();
        shown.percent != reading.percent
            || shown.charge != reading.charge
            || (details_shown
                && (shown.millivolts != reading.millivolts || shown.gauge != reading.gauge))
    }

    /// The Battery screen is the one shown.
    #[must_use]
    pub fn battery_shown(&self) -> bool {
        matches!(
            self.screen(),
            Screen::Device {
                page: DevicePage::Battery { .. },
                ..
            }
        )
    }

    /// The battery is empty: the screen shows only its icon, `lit` or not.
    pub fn battery_empty(&mut self, lit: bool) {
        self.save_recents();
        self.ending = Some(Ending::BatteryEmpty { lit });
    }

    /// The board is turning off as asked, and says so.
    pub fn shutting_down(&mut self) {
        self.save_recents();
        self.ending = Some(Ending::ShuttingDown);
    }

    /// Hands the node the recent picks, if they changed since it last had
    /// them.
    fn save_recents(&mut self) {
        if self.recents.save_at.take().is_some() {
            self.node.keep_recent_picks(&self.recents.text());
        }
    }

    /// Opens the character picker, on the recent picks.
    pub fn open_picker(&mut self) {
        let node = self.node;
        self.recents.load(|| node.recent_picks());
        let over_conversation = self.keyboard.field() == Some(Field::Prose);
        self.picker = Some(Picker::to_type(over_conversation));
        self.picker_closing = None;
    }

    /// Closes the character picker, which fades out as it was, over the
    /// picker's motion from now.
    pub(crate) fn close_picker(&mut self) {
        let fade = crate::view::PICKER_MOTION.duration.as_millis() as u64;
        self.picker_closing = self
            .picker
            .take()
            .map(|picker| (picker, self.uptime + fade));
    }

    /// Opens the character picker to react to `message` with an emoji.
    pub fn open_picker_to_react(&mut self, message: MessageId) {
        self.open_picker();
        self.picker = Some(Picker::to_react(message));
    }

    /// How the picker's grid is laid out on this board.
    #[must_use]
    pub fn picker_geometry(&self) -> crate::picker::Geometry {
        crate::view::picker_geometry(self.metrics())
    }

    /// When the screen next changes by itself, on the board's clock.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        self.deadline(true)
    }

    /// [`next_deadline`](Self::next_deadline), with Add peer's arc, and the
    /// dots of a message still arriving, only if `repaints`: their steps
    /// repaint without a rebuild.
    pub(crate) fn deadline(&self, repaints: bool) -> Option<u64> {
        [
            self.banner.map(|b| b.until),
            self.glance.map(Glance::until),
            self.lock.deadline(),
            self.press.and_then(|p| p.hold_until),
            self.touch.and_then(|t| t.hold_until),
            self.picker.as_ref().and_then(Picker::coasting_until),
            self.picker_closing.as_ref().map(|&(_, until)| until),
            self.recents.save_at,
            self.screen_deadline(repaints),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Lets go of whatever has had its time by `now`.
    pub fn expire(&mut self, now: u64) {
        self.uptime = now;
        self.expire_lock(now);
        self.expire_meet(now);
        if self.banner.is_some_and(|b| b.until <= now) {
            self.banner = None;
        }
        if self.glance.is_some_and(|g| g.until() <= now) {
            self.glance = None;
        }
        if self
            .picker_closing
            .as_ref()
            .is_some_and(|&(_, until)| until <= now)
        {
            self.picker_closing = None;
        }
        if let Some(mut press) = self.press
            && press.hold_until.is_some_and(|until| until <= now)
        {
            press.hold_until = None;
            press.held = self.hold();
            self.press = Some(press);
        }
        if self.recents.save_at.is_some_and(|at| at <= now) {
            self.save_recents();
        }
        let g = self.picker_geometry();
        if let Some(picker) = self.picker.as_mut() {
            picker.coast(self.recents.picks(), g, now);
        }
    }

    /// What lies over the screen.
    #[must_use]
    pub fn overlay(&self) -> Option<Overlay> {
        self.ending
            .map(Overlay::Ending)
            .or(self.picker.as_ref().map(|_| Overlay::Picker))
            .or(self.glance.map(Overlay::Glance))
            .or(self.banner.map(|b| Overlay::Banner(b.notice)))
    }

    /// Moves the screen's brightness `steps` levels, more brightening, and
    /// returns the level it is at.
    pub fn step_brightness(&mut self, steps: i8) -> u8 {
        let level = stepped(self.node.brightness(), steps);
        self.node.set_brightness(brightness_at(level));
        level
    }

    /// Changes the volume by `steps` levels, up louder, and plays a
    /// direct message's sound at it.
    pub fn step_volume(&mut self, steps: i8) {
        let level = stepped(self.node.sound_volume(), steps);
        self.node.set_sound_volume(volume_at(level));
        self.chime(Cue::Direct);
    }

    /// Sets the volume to `level`, from 1 to [`LEVELS`], without a sound.
    /// Returns whether that changed it.
    pub fn set_volume_level(&mut self, level: u8) -> bool {
        let changed = volume_level(self.node.sound_volume()) != level;
        if changed {
            self.node.set_sound_volume(volume_at(level));
        }
        changed
    }

    /// Plays a direct message's sound at the volume, to hear it by.
    pub fn play_volume(&mut self) {
        self.chime(Cue::Direct);
    }

    /// Sets the screen's brightness to `level`, from 1 to [`LEVELS`].
    /// Returns whether that changed it.
    pub fn set_brightness_level(&mut self, level: u8) -> bool {
        let changed = brightness_level(self.node.brightness()) != level;
        if changed {
            self.node.set_brightness(brightness_at(level));
        }
        changed
    }

    /// Turns the screen's brightness by `detents` levels, and shows it:
    /// turned up, it brightens, and turned down, it dims.
    pub fn adjust_brightness(&mut self, detents: i8, now: u64) {
        let level = self.step_brightness(detents.saturating_neg());
        self.glance = Some(Glance::Brightness {
            level,
            until: now + GLANCE_MS,
        });
    }

    /// Switches the keyboard light, and shows it.
    pub fn switch_keyboard_light(&mut self, now: u64) {
        self.toggle_keyboard_light();
        self.glance = Some(Glance::KeyboardLight {
            on: self.node.keyboard().light,
            until: now + GLANCE_MS,
        });
    }
}

/// Appends as much of `s` as fits, ending between grapheme clusters.
fn push_cut<const N: usize>(into: &mut String<N>, s: &str) {
    let room = N - into.len();
    let _ = into.push_str(umsh_grapheme::cut(s, room));
}
