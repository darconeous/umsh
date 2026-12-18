//! Stand-in content until a real node backs the interface: the chats from
//! the T-LoRa Pager mockup, so a render compares directly with it. It
//! behaves as a node does: what changes is announced as events, and its
//! messages arrive and its identities are answered on timers of its own.

use core::cell::{Cell, RefCell, RefMut};

use crate::avatar::{AvatarStyle, BuiltinGroup, PeerShape};
use crate::board::Board;
use crate::map::World;
use crate::model::{
    About, AskEnd, BatteryReading, Bluetooth, BluetoothReading, Card, Charge, ChatId, ChatKind,
    ChatSummary, Chats, ClockSettings, ClockSource, Contact, ContactUri, Delivery, Details,
    Direction, DiscoverFilter, EventQueue, Exchange, ExchangeEnd, Filters, Fix, Forwarding, Gaps,
    GaugeReading, Gnss, GnssReading, GroupAccess, GroupChats, GroupEntry, Heard, HintRead, Invite,
    KeyboardFirmware, KeyboardSettings, KnownRepeater, LearnedRoute, Leg, Links, Listed, Listing,
    ListingAsk, MAX_CHATS, MAX_HEARD, MAX_HINT_READS, MAX_KNOWN, MAX_NEARBY, MAX_NEARBY_NETWORKS,
    MAX_PATH, MAX_PLACED, MAX_SAVED_NETWORKS, MESSAGE_LEN, ManualRoute, MeetState, Member, Message,
    MessageId, NearbyDevice, NearbyId, NearbyNetwork, Neighbor, Node, NodeEvent, Parts, PeerDetail,
    PeerEntry, PeerId, PeerRoute, PeerSummary, PingReply, PingView, PlaceId, PlaceSource, Placed,
    Presence, Profile, Quote, RadioSettings, Reacted, Reaction, Reactions, Reactor, Repeater,
    RestartCause, Revisable, RouteKind, Rule, SavedNetwork, SecrecyOutcome, SecrecyStatus,
    SecrecyView, Sender, Setting, ShareUri, Shareable, Signal, Ssid, State, Statistics,
    StatusStrip, TRANSMIT_POWER, Via, WifiReading, WifiSecurity, WifiStatus, age, meters_between,
    route_text, word_match,
};
use crate::models;
use crate::picker::RecentText;
use crate::text::{DraftText, SharedText, TextHeap};
use heapless::{String, Vec};
use umsh_embedded_gui::{EditBuffer, EditText as _};
use umsh_ulcp::profiles::VETTED;

fn s<const N: usize>(text: &str) -> String<N> {
    String::try_from(text).expect("fixture text fits")
}

/// The mockup's time, 14:32, in Unix seconds: the fixture's clock starts
/// here, on a minute.
const STARTED: u32 = 1_792_247_520;

/// How long an identity asked for takes to arrive, in milliseconds.
const IDENTITY_DELAY: u64 = 2000;
/// How long a ping is answered after, and how long one nobody answers is
/// waited on.
pub const PING_DELAY: u64 = 1_500;
pub const PING_TIMEOUT: u64 = 8_000;
/// How long a ping to `peer` is waited on before it settles.
fn ping_wait(peer: PeerId) -> u64 {
    if peer == SILENT_PEER {
        PING_TIMEOUT
    } else {
        PING_DELAY
    }
}

/// The saved peer who never answers a ping.
const SILENT_PEER: PeerId = 4;
/// How each saved peer is heard: Pat directly.
const DIRECT_SIGNAL: Signal = Signal { rssi: -97, snr: 65 };
/// How long after an arrival, when arrivals are paced, the next comes.
const ARRIVAL_SPACING: u64 = 40_000;

/// A group member as the group shows them: a name the mockup gives
/// them, or their hint when nothing better is known.
fn member(name: &str) -> Sender {
    let (color, hint, shape, _) = member_traits(name);
    Sender {
        name: s(name),
        avatar: AvatarStyle::peer(color, hint, shape),
    }
}

/// The group member `name`'s color, hint, shape, and address. Those with
/// names have made their identity known; the one shown by their hint has
/// not.
fn member_traits(name: &str) -> ([u8; 3], &'static str, PeerShape, Option<&'static str>) {
    match name {
        "Sam" => (
            [218, 50, 133],
            "j3DC",
            PeerShape::Circle,
            Some("j3DCtP9oDcDsv6D8njFcSGvuiLjrAbbY2fru5HBh9gBk"),
        ),
        "Kit" | "Kit Moreno" => (
            [187, 150, 80],
            "iMyA",
            PeerShape::Circle,
            Some("iMyAmdi5uCtG278cpgWezD7WJ2nkTBYa8B92BXfWwRYR"),
        ),
        "Lee Park" => (
            [120, 140, 92],
            "R9f2",
            PeerShape::Circle,
            Some("R9f2wQe8LxV3nTGk5ZbYcJhAs7mPdU1oKrN4tFiHvXyE"),
        ),
        "Ranger Station" => (
            [104, 44, 156],
            "aExj",
            PeerShape::Circle,
            Some("aExjT6pRw2KsL9mQvBzN3cYhG8dUoF5iAeZ1tXkPnWr7"),
        ),
        _ => ([245, 212, 31], "4Fz*", PeerShape::Hexagon, None),
    }
}

/// The member known by their hint until asked, and who they turn out to be.
const UNIDENTIFIED: &str = "Member 4Fz*";
const IDENTIFIED: (&str, &str) = ("Robin Hale", "4FzRC8jVNGDYhYCXKWyHDHzm8MakqsCxtGBGDpQdZDtk");

/// What is known of the group member `name`, who is `identified` when
/// their identity has arrived.
fn member_card(name: &str, identified: bool) -> Member {
    let (color, hint, shape, address) = member_traits(name);
    if name == UNIDENTIFIED && identified {
        let (name, address) = IDENTIFIED;
        let hint = &address[..4];
        return Member {
            sender: Sender {
                name: s(name),
                avatar: AvatarStyle::peer(color, hint, shape),
            },
            hint: s(hint),
            address: Some(s(address)),
            heard: s("2m"),
            saved: false,
            forwards: false,
        };
    }
    Member {
        sender: member(name),
        hint: s(hint),
        address: address.map(s),
        heard: s("2m"),
        saved: false,
        forwards: false,
    }
}

/// A chat as the fixture keeps it.
struct ChatRow {
    id: ChatId,
    avatar: AvatarStyle,
    name: String<32>,
    /// What it is called here instead, when it is.
    alias: Option<String<32>>,
    kind: ChatKind,
    unread: bool,
    muted: bool,
    /// When it was last active, in Unix seconds.
    activity: u32,
    draft: Option<SharedText>,
    /// The longest message it takes, when less than a message.
    limit: Option<usize>,
    /// A stranger's, not taken up: listed under Requests.
    request: bool,
}

/// How long before the fixture starts the mockup's chats were last
/// active, in seconds.
fn quiet_for(chat: ChatId) -> u32 {
    match chat {
        1 => 2 * 60,
        2 => 9 * 60,
        3 => 41 * 60,
        4 => 60 * 60,
        5 => 3 * 60 * 60,
        6 => 5 * 60 * 60,
        _ => 6 * 60 * 60,
    }
}

/// The mockup's chats, most recently active first, with their drafts kept
/// on `heap`.
fn mockup_chats(heap: TextHeap) -> [ChatRow; 7] {
    let row = |id, avatar, name, kind, unread, muted, draft: &str| ChatRow {
        id,
        avatar,
        name: s(name),
        alias: None,
        kind,
        unread,
        muted,
        activity: STARTED - quiet_for(id),
        draft: (!draft.is_empty())
            .then(|| SharedText::new(heap, draft))
            .flatten(),
        limit: None,
        request: false,
    };
    let peer = |hops| ChatKind::Peer {
        hops: Some(hops),
        manual: false,
    };
    let group = |access| ChatKind::Group { access };
    [
        row(
            1,
            AvatarStyle::peer([235, 187, 21], "kBkQ", PeerShape::Circle),
            "Ridge Medic",
            peer(2),
            false,
            false,
            "On my way, save me some hot coffee",
        ),
        row(
            2,
            AvatarStyle::group(None, "Trail Crew", [203, 24, 112]),
            "Trail Crew",
            group(GroupAccess::Private),
            true,
            false,
            "",
        ),
        row(
            3,
            AvatarStyle::peer([179, 246, 158], "YmRG", PeerShape::Circle),
            "Pat Okafor",
            peer(1),
            false,
            false,
            "",
        ),
        row(
            4,
            AvatarStyle::group(Some(BuiltinGroup::Public), "Public", [0, 0, 0]),
            "Public",
            group(GroupAccess::Public),
            false,
            true,
            "",
        ),
        row(
            5,
            AvatarStyle::peer([94, 10, 224], "H1x*", PeerShape::Circle),
            "Jo Reyes",
            peer(3),
            false,
            false,
            "",
        ),
        row(
            6,
            AvatarStyle::group(Some(BuiltinGroup::Emergency), "EMERGENCY", [0, 0, 0]),
            "EMERGENCY",
            group(GroupAccess::Clear),
            false,
            false,
            "",
        ),
        row(
            STATES,
            AvatarStyle::peer([218, 50, 133], "j3DC", PeerShape::Circle),
            "Sam",
            peer(2),
            false,
            false,
            "",
        ),
    ]
}

/// Ridge Medic's address. They are not among my peers.
const RIDGE: &str = "kBkQ7vZr2mXcN4pLwT9sYhGdA3eFuJ6bK1oRiVnE8qWz";

/// The chat that shows what can become of a message on its way: since
/// yesterday, with Sam.
const STATES: ChatId = 7;

/// Who sent a message.
#[derive(Clone, Copy)]
enum From {
    Me,
    /// The peer of a peer chat.
    Peer,
    /// A member of a group.
    Member(&'static str),
}

/// The messages of `chat`, oldest first.
fn messages(chat: ChatId) -> &'static [(From, &'static str)] {
    match chat {
        1 => &[
            (
                From::Peer,
                "At the north junction yet? Sam says the creek is high",
            ),
            (From::Me, "Just passed it. ETA 20 min."),
            (From::Peer, "See you at the hut"),
        ],
        2 => &[
            (From::Member("Sam"), "At the saddle"),
            (From::Member("Member 4Fz*"), "Two of us behind you"),
            (From::Member("Sam"), "Will wait 10 min"),
        ],
        3 => &[
            (From::Peer, "Is Bald Knob back up?"),
            (From::Me, "Not yet, Saturday."),
            (From::Me, "Bring the spare antenna?"),
        ],
        4 => &[(From::Member("Kit"), "Anyone near Mill Creek?")],
        6 => &[
            (From::Member("Kit Moreno"), "Heard a slide near mile 3?"),
            (From::Member("Lee Park"), "Rockslide on FS 42 at mile 3"),
            (From::Member("Ranger Station"), "Copy. Crew on the way."),
        ],
        5 => &[
            (From::Me, "Which group is base camp in?"),
            (From::Peer, "This one:"),
            // An invitation, and nothing besides.
            (From::Peer, ""),
            (
                From::Peer,
                "Hut is open and the stove works. Water from the spring is fine if you \
                 filter it. Snow starts about 200 m above the hut, so leave the trail \
                 runners and bring boots. The bunk room sleeps six; we have four, so there \
                 is room for you and Sam. Radio check at 19:00 on the usual channel.",
            ),
            (From::Peer, "Thanks!"),
        ],
        STATES => &[
            (From::Me, "Leaving at 7"),
            // Still arriving.
            (From::Peer, "Stove is lit. Kettle is…"),
            (From::Peer, "Coffee in ten"),
            // Taken back.
            (From::Peer, ""),
            // Asked for again.
            (From::Peer, ""),
            (From::Peer, "It covers the north side now"),
            // Not to come.
            (From::Peer, ""),
            (From::Me, "How is the trail past the creek?"),
            // Its middle no longer to be had from Sam.
            (
                From::Peer,
                "Washed out past the second crossing. Go around by…before dark, it is marked",
            ),
            // Its end missing, to be asked for.
            (From::Peer, "Snow starts above the hut, so bring…"),
            // Missing, to be asked for.
            (From::Peer, ""),
        ],
        _ => &[],
    }
}

/// The group a message of the fixture's invites to, and its link, which
/// is the whole of what the message says.
fn invite(heap: TextHeap, chat: ChatId, index: usize) -> Option<(Invite, ShareUri)> {
    if chat != 5 || index != 2 {
        return None;
    }
    let invite = Invite {
        name: SharedText::new(heap, "Base Camp")?,
        builtin: None,
        tint: [46, 125, 196],
        access: GroupAccess::Private,
        key: umsh_core::base58::decode(JOINED_KEY.as_bytes()).ok()?,
    };
    Some((invite, private_uri(JOINED_KEY, "Base Camp")?))
}

/// Others' reactions to a message of the fixture's, one each.
fn their_reactions(chat: ChatId, index: usize) -> &'static [(From, Reaction)] {
    match (chat, index) {
        (1, 1) => &[(From::Peer, Reaction::Heart)],
        (2, 1) => &[
            (From::Member("Sam"), Reaction::ThumbsUp),
            (From::Member("Member 4Fz*"), Reaction::Exclaim),
        ],
        _ => &[],
    }
}

/// A repeater heard carrying a message of mine.
#[derive(Clone, Copy)]
struct Carrier {
    address: &'static str,
    name: &'static str,
    color: [u8; 3],
    /// Known before anything is asked. One that is not is known once it
    /// is identified.
    known: bool,
}

/// The heard repeater nearby.
const RIVERBEND: Carrier = Carrier {
    address: HEARD[0].address,
    name: HEARD[0].name,
    color: HEARD[0].color,
    known: true,
};

/// A repeater known by its hint until it is identified.
const BALD_KNOB: Carrier = Carrier {
    address: "3w4meSvtz177QUBweGC9mGX9kGeF1g26kcN9tJv8y4WG",
    name: "Bald Knob",
    color: [196, 120, 40],
    known: false,
};

/// The repeater Riverbend hears furthest off.
const RIDGE_RUNNER: Carrier = Carrier {
    address: HEARD[1].address,
    name: HEARD[1].name,
    color: HEARD[1].color,
    known: true,
};

/// The repeaters heard carrying my message `index` in `chat`, and how many
/// more named none.
fn carriers(chat: ChatId, index: usize) -> (&'static [Carrier], u16) {
    match (chat, index) {
        (1, 1) => (&[RIVERBEND, BALD_KNOB], 1),
        (5, 0) => (&[BALD_KNOB], 0),
        _ => (&[], 0),
    }
}

/// The repeaters that carry a message sent since the fixture started, and
/// how long after it is sent each is heard.
const SENT_CARRIERS: [Carrier; 2] = [RIVERBEND, BALD_KNOB];
const CARRIED_AFTER: [u64; 2] = [900, 1_600];
/// How long after it is sent a message to a peer has gone, is waiting on
/// its acknowledgment, and is acknowledged.
const SENT_AFTER: u64 = 400;
const CONFIRMING_AFTER: u64 = 3_600;
const DELIVERED_AFTER: u64 = 6_000;
/// Each time after it is sent that how a message shows changes.
const STAGES: [u64; 5] = [
    SENT_AFTER,
    CARRIED_AFTER[0],
    CARRIED_AFTER[1],
    CONFIRMING_AFTER,
    DELIVERED_AFTER,
];

/// The repeater hint `address` forwards under, and how it is written.
fn repeater_hint(address: &str) -> Option<([u8; 2], String<8>)> {
    let key = umsh_core::base58::decode(address.as_bytes()).ok()?;
    let hint = umsh_core::RepeaterHint([key[0], key[1]]);
    let mut text = String::new();
    core::fmt::write(&mut text, format_args!("{hint}")).ok()?;
    Some((hint.0, text))
}

/// How many repeaters' listings the fixture keeps.
const LISTINGS: usize = 4;
/// How long Riverbend takes to answer, and how long any other repeater is
/// waited for before it goes unanswered.
const LISTING_DELAY: u64 = 1_500;
const NO_ANSWER_AFTER: u64 = 30_000;
/// How long this device takes to read what it hears itself.
const HERE_DELAY: u64 = 100;
/// How many repeaters a page lists.
const LISTING_PAGE: usize = 3;

/// A repeater asked what it hears.
struct FixtureListing {
    address: String<44>,
    /// How many pages of its listing are held.
    pages: u8,
    read_at: Option<u64>,
    /// Whether the page after those held was asked for, and when it comes.
    asking: Option<(bool, u64)>,
    no_answer: bool,
}

impl FixtureListing {
    fn count(&self) -> usize {
        (usize::from(self.pages) * LISTING_PAGE).min(lists_of(&self.address).len())
    }

    /// Answers the ask whose time has come. Returns whether it did.
    fn answer(&mut self, now: u64) -> bool {
        let Some((more, at)) = self.asking.filter(|&(_, at)| at <= now) else {
            return false;
        };
        self.asking = None;
        if lists_of(&self.address).is_empty() {
            self.no_answer = true;
        } else if more {
            self.pages += 1;
        } else {
            self.pages = 1;
            self.read_at = Some(at);
        }
        true
    }
}

/// What the repeater at `address` reports hearing: Riverbend and this
/// device answer, and no other.
fn lists_of(address: &str) -> &'static [ListsAs] {
    match address {
        _ if address == RIVERBEND.address => &RIVERBEND_LISTS,
        ADDRESS => &HERE_LISTS,
        _ => &[],
    }
}

/// What this device hears: Riverbend, Pat, whose route can end there, and
/// a repeater known by its hint.
const HERE_LISTS: [ListsAs; 3] = [
    ListsAs {
        address: Some(RIVERBEND.address),
        name: RIVERBEND.name,
        color: RIVERBEND.color,
        shape: PeerShape::Triangle,
        hint: [0; 2],
        signal: Some(Signal { rssi: -92, snr: 60 }),
        heard_min: 3,
        distance_m: None,
    },
    ListsAs {
        address: Some(PEERS[0].address),
        name: PEERS[0].name,
        color: PEERS[0].color,
        shape: PeerShape::Circle,
        hint: [0x9d, 0x14],
        signal: Some(Signal { rssi: -80, snr: 95 }),
        heard_min: 5,
        distance_m: None,
    },
    ListsAs {
        address: None,
        name: "Gateway North",
        color: [0; 3],
        shape: PeerShape::Triangle,
        hint: [0x4b, 0x21],
        signal: Some(Signal {
            rssi: -112,
            snr: -40,
        }),
        heard_min: 30,
        distance_m: None,
    },
];

/// The repeaters the fixture knows, as Add hop offers them, the most
/// recently heard first.
const KNOWN_REPEATERS: [(Carrier, PeerShape, &str); 3] = [
    (RIVERBEND, PeerShape::Triangle, "12m"),
    (BALD_KNOB, PeerShape::Triangle, "2h"),
    (RIDGE_RUNNER, PeerShape::Circle, "1d"),
];

/// A repeater Riverbend reports hearing.
struct ListsAs {
    /// Its address, when the fixture knows it.
    address: Option<&'static str>,
    name: &'static str,
    color: [u8; 3],
    shape: PeerShape,
    /// Its hint, for one with no address, or with one that is no key.
    hint: [u8; 2],
    signal: Option<Signal>,
    heard_min: u16,
    distance_m: Option<u32>,
}

/// What Riverbend reports hearing, most recently heard first.
const RIVERBEND_LISTS: [ListsAs; 5] = [
    ListsAs {
        address: Some(BALD_KNOB.address),
        name: BALD_KNOB.name,
        color: BALD_KNOB.color,
        shape: PeerShape::Triangle,
        hint: [0; 2],
        signal: Some(Signal { rssi: -88, snr: 75 }),
        heard_min: 1,
        distance_m: Some(4_200),
    },
    ListsAs {
        address: Some(HEARD[1].address),
        name: HEARD[1].name,
        color: HEARD[1].color,
        shape: HEARD[1].shape,
        hint: [0; 2],
        signal: Some(Signal {
            rssi: -104,
            snr: 20,
        }),
        heard_min: 6,
        distance_m: Some(11_800),
    },
    ListsAs {
        address: None,
        name: "Gateway North",
        color: [0; 3],
        shape: PeerShape::Triangle,
        hint: [0x4b, 0x21],
        signal: None,
        heard_min: 2,
        distance_m: None,
    },
    ListsAs {
        address: None,
        name: "Cedar Lookout",
        color: [0; 3],
        shape: PeerShape::Triangle,
        hint: [0x9e, 0x07],
        signal: Some(Signal {
            rssi: -117,
            snr: -95,
        }),
        heard_min: 48,
        distance_m: Some(23_500),
    },
    ListsAs {
        address: None,
        name: "",
        color: [0; 3],
        shape: PeerShape::Triangle,
        hint: [0xd3, 0x5a],
        signal: Some(Signal {
            rssi: -121,
            snr: -130,
        }),
        heard_min: 520,
        distance_m: None,
    },
];

/// Where the fixture's own GNSS fix is, in millionths of a degree.
const FIX: (i32, i32) = (46_852_450, -121_760_550);

/// What placed one of the fixture's nodes on the map.
enum PlacedAs {
    /// A saved peer, heard `heard_min` minutes ago, placed itself.
    Peer { id: PeerId, heard_min: u32 },
    /// A heard node, of [`HEARD`], placed itself.
    Heard {
        index: usize,
        hops: Option<u8>,
        bars: Option<u8>,
        heard_min: u32,
    },
    /// An entry of [`RIVERBEND_LISTS`], placed by Riverbend.
    Listed(usize),
}

/// One of the fixture's placed nodes: where, in millionths of a degree,
/// and how wide its cell is, in meters.
struct FixturePlace {
    by: PlacedAs,
    at: (i32, i32),
    cell_m: u32,
}

/// The fixture's nodes with a position, around [`FIX`] as the map mockup
/// lays them out. Riverbend's listed entries lie as far from Riverbend as
/// it reports; Ridge Runner gave only a rough area; Dana Cho and Gateway
/// North have no position.
const PLACES: [FixturePlace; 7] = [
    FixturePlace {
        by: PlacedAs::Peer {
            id: 1,
            heard_min: 5,
        },
        at: (46_860_543, -121_749_371),
        cell_m: 20,
    },
    FixturePlace {
        by: PlacedAs::Peer {
            id: 2,
            heard_min: 60,
        },
        at: (46_865_035, -121_794_749),
        cell_m: 20,
    },
    FixturePlace {
        by: PlacedAs::Peer {
            id: 3,
            heard_min: 180,
        },
        at: (46_875_727, -121_605_309),
        cell_m: 150,
    },
    FixturePlace {
        by: PlacedAs::Heard {
            index: 0,
            hops: Some(1),
            bars: Some(2),
            heard_min: 12,
        },
        at: RIVERBEND_AT,
        cell_m: 20,
    },
    FixturePlace {
        by: PlacedAs::Heard {
            index: 1,
            hops: Some(2),
            bars: None,
            heard_min: 24 * 60,
        },
        at: (46_913_015, -121_802_496),
        cell_m: 5_000,
    },
    FixturePlace {
        by: PlacedAs::Listed(0),
        at: (46_797_935, -121_676_182),
        cell_m: 150,
    },
    FixturePlace {
        by: PlacedAs::Listed(3),
        at: (46_997_079, -121_523_367),
        cell_m: 150,
    },
];

/// Where Riverbend placed itself.
const RIVERBEND_AT: (i32, i32) = (46_828_157, -121_709_287);

/// Millionths of a degree, as degrees.
fn degrees((lat, lon): (i32, i32)) -> (f32, f32) {
    (lat as f32 / 1e6, lon as f32 / 1e6)
}

/// A route held by hand: to whom, its hints, how far it floods past the
/// last, and for how long it was held.
type HeldRoute = (PeerId, Vec<[u8; 2], MAX_PATH>, u8, u32);

/// A ping sent along a route not held: to whom, its hints, and how far it
/// floods past the last.
pub type PingAlong = (PeerId, Vec<[u8; 2], MAX_PATH>, u8);

/// How long a route the fixture holds by hand has left: all of it, since
/// the fixture's time stands still.
fn held_for(hold_ms: u32) -> String<12> {
    let minutes = hold_ms.div_ceil(60_000);
    let mut left = String::new();
    if minutes < 120 {
        _ = core::fmt::write(&mut left, format_args!("{minutes} min left"));
    } else {
        _ = core::fmt::write(&mut left, format_args!("{} hr left", minutes / 60));
    }
    left
}

/// Messages that arrive after the fixture starts, in order.
const ARRIVALS: [(ChatId, From, &str); 3] = [
    (
        2,
        From::Member("Sam"),
        "Will wait 10 min at the saddle, then we head down",
    ),
    (3, From::Peer, "Got the antenna. Bringing two."),
    (5, From::Peer, "Are you on the ridge yet?"),
];

/// How far a message of the fixture's got.
fn delivery(chat: ChatId, index: usize) -> Delivery {
    match (chat, index) {
        (3, 2) => Delivery::Unconfirmed,
        // Its session with forward secrecy could not be had again.
        (STATES, 7) => Delivery::Undelivered,
        _ => Delivery::Delivered,
    }
}

/// What became of one of the fixture's messages, besides arriving whole.
#[derive(Clone, Copy)]
struct Condition {
    presence: Presence,
    edited: bool,
    deleted: bool,
    late: bool,
    forward_secret: bool,
    /// The message it replies to, by its place.
    reply: Option<usize>,
    parts: Option<Parts>,
}

fn condition(chat: ChatId, index: usize) -> Condition {
    let mut condition = Condition {
        presence: Presence::Present,
        edited: false,
        deleted: false,
        late: false,
        forward_secret: false,
        reply: None,
        parts: None,
    };
    if chat == STATES {
        match index {
            1 => condition.parts = Some(parts(chat, index, true, false)),
            2 => condition.edited = true,
            3 => condition.deleted = true,
            4 => condition.presence = Presence::PendingRepair,
            5 => condition.late = true,
            6 => condition.presence = Presence::Unavailable,
            10 => condition.presence = Presence::Missing,
            7 => condition.forward_secret = true,
            8 => {
                condition.reply = Some(7);
                condition.parts = Some(parts(chat, index, false, true));
            }
            9 => condition.parts = Some(parts(chat, index, false, false)),
            _ => {}
        }
    }
    condition
}

/// What message `index` of `chat` is missing: a part at each mark in it.
fn parts(chat: ChatId, index: usize, coming: bool, unavailable: bool) -> Parts {
    let (_, text) = messages(chat)[index];
    let mut gaps = Gaps::default();
    for (at, _) in text.match_indices(umsh_text::gaps::GAP_MARK) {
        gaps.push(umsh_text::gaps::Gap {
            at: at as u16,
            unavailable,
        });
    }
    Parts {
        gaps,
        coming,
        askable: !coming && !unavailable,
    }
}

/// What a reply quotes of `message`, in the chat called `chat_name`.
fn quote_of(heap: TextHeap, message: &Message, chat_name: &str) -> Option<Quote> {
    let name = match (message.direction, &message.sender) {
        (Direction::Outbound, _) => None,
        (Direction::Inbound, Some(sender)) => Some(SharedText::new(heap, &sender.name)?),
        (Direction::Inbound, None) => Some(SharedText::new(heap, chat_name)?),
    };
    Some(Quote {
        name,
        text: message.text.clone(),
        unknown: false,
    })
}

/// Where the fixture's own messages are numbered: by chat, then by place.
fn mockup_id(chat: ChatId, index: usize) -> MessageId {
    (chat << 8) | index as MessageId
}

/// Where messages sent or received since the fixture started are numbered
/// from, above its own.
const FIRST_KEPT: MessageId = 0x1_0000;

/// When the fixture's message `index` in `chat` was sent: a minute apart,
/// the last when its chat was last active, but for the first of the
/// states, the evening before.
fn mockup_time(chat: ChatId, index: usize) -> u32 {
    let count = messages(chat).len();
    let time = STARTED - quiet_for(chat) - 60 * (count - 1 - index) as u32;
    if chat == STATES && index == 0 {
        time - 13 * 60 * 60
    } else {
        time
    }
}

/// The fixture's message, with its text kept on `heap`, when there is room.
fn mockup_message(
    heap: TextHeap,
    chat: ChatId,
    index: usize,
    (from, text): (From, &str),
) -> Option<Message> {
    assert!(text.len() <= MESSAGE_LEN, "fixture message fits");
    let time = mockup_time(chat, index);
    let condition = condition(chat, index);
    let reply = match condition.reply {
        Some(quoted) => {
            let message = mockup_message(heap, chat, quoted, *messages(chat).get(quoted)?)?;
            let chat_name = mockup_chats(heap)
                .into_iter()
                .find(|row| row.id == chat)
                .map(|row| row.name)
                .unwrap_or_default();
            quote_of(heap, &message, &chat_name)
        }
        None => None,
    };
    let (invite, text) = match invite(heap, chat, index) {
        Some((invite, uri)) => (Some(invite), SharedText::new(heap, &uri)?),
        None => (None, SharedText::new(heap, text)?),
    };
    Some(Message {
        id: mockup_id(chat, index),
        direction: direction_of(from),
        sender: sender_of(from),
        status: None,
        text,
        delivery: delivery(chat, index),
        reactions: their_reactions(chat, index)
            .iter()
            .map(|&(_, reaction)| Reacted {
                reaction,
                count: 1,
                mine: false,
                forward_secret: false,
            })
            .collect::<Reactions>(),
        card: invite.map(Card::Group),
        reply,
        unknown_original: false,
        time: Some(time),
        presence: condition.presence,
        edited: condition.edited,
        deleted: condition.deleted,
        late: condition.late,
        forward_secret: condition.forward_secret,
        parts: condition.parts,
        via: None,
    })
}

/// The chat a long history, when the fixture keeps one, stands in for: the
/// Public group, busy for days.
const LONG: ChatId = 4;
/// How many messages the long history holds.
const LONG_COUNT: usize = 600;
/// Where the long history's messages are numbered from: above the
/// fixture's own, below those sent or received since it started.
const LONG_FIRST: MessageId = 0x8000;
/// The long history's runs of messages asked for again: one in the middle
/// and one at its newest end, each longer than a transcript builds rows.
const LONG_PENDING: [core::ops::Range<usize>; 2] = [300..340, LONG_COUNT - 24..LONG_COUNT];
/// How long the long history's lulls run, in seconds, and how many
/// messages apart they come.
const LONG_LULL: u32 = 4 * 60 * 60;
const LONG_LULL_EVERY: usize = 100;

/// Who sent the long history's message `index`: members in runs, and now
/// and then me.
fn long_from(index: usize) -> From {
    const SENDERS: [From; 5] = [
        From::Member("Kit"),
        From::Member("Lee Park"),
        From::Me,
        From::Member("Ranger Station"),
        From::Member("Member 4Fz*"),
    ];
    // Runs of one to four.
    let run = (index + index / 5 + index / 11) / 3;
    SENDERS[run % SENDERS.len()]
}

/// When the long history's message `index` was sent: a minute apart, its
/// newest when the group was last active, with a lull now and then. Every
/// thirteenth was kept with no clock.
fn long_time(index: usize) -> Option<u32> {
    if index % 13 == 5 {
        return None;
    }
    let lulls = (index / LONG_LULL_EVERY..(LONG_COUNT - 1) / LONG_LULL_EVERY).len() as u32;
    Some(STARTED - quiet_for(LONG) - 60 * (LONG_COUNT - 1 - index) as u32 - LONG_LULL * lulls)
}

fn long_presence(index: usize) -> Presence {
    if LONG_PENDING.iter().any(|run| run.contains(&index)) {
        Presence::PendingRepair
    } else {
        Presence::Present
    }
}

/// The long history's message `index`, with its text kept on `heap`, when
/// there is room.
fn long_message(heap: TextHeap, index: usize) -> Option<Message> {
    const SAID: [&str; 6] = [
        "Copy.",
        "Trail is clear to the junction",
        "Snow above the hut",
        "Water at the spring is running, filter it",
        "Heading down before the weather turns. See you at the trailhead, \
         the lot is half full",
        "Radio check at 19:00 on the usual channel. Bring the spare antenna \
         and a battery: the cold eats them, and the ridge blocks the \
         repeater after dark",
    ];
    let from = long_from(index);
    let mut text = String::<192>::new();
    _ = core::fmt::write(
        &mut text,
        format_args!("#{index} {}", SAID[(index * 7 + index / 3) % SAID.len()]),
    );
    Some(Message {
        id: LONG_FIRST + index as MessageId,
        direction: direction_of(from),
        sender: sender_of(from),
        status: None,
        text: SharedText::new(heap, &text)?,
        delivery: Delivery::Delivered,
        reactions: Reactions::new(),
        card: None,
        reply: None,
        unknown_original: false,
        time: long_time(index),
        presence: long_presence(index),
        edited: false,
        deleted: false,
        late: false,
        forward_secret: false,
        parts: None,
        via: None,
    })
}

fn direction_of(from: From) -> Direction {
    match from {
        From::Me => Direction::Outbound,
        From::Peer | From::Member(_) => Direction::Inbound,
    }
}

fn sender_of(from: From) -> Option<Sender> {
    match from {
        From::Member(name) => Some(member(name)),
        From::Me | From::Peer => None,
    }
}

/// How many messages sent or received since it started the fixture keeps,
/// across all chats, and how many of each thing made since.
const KEPT: usize = 8;
/// How many peers the mockup keeps saved, at most.
const SAVED_PEERS: usize = 32;
/// How many messages a chat of the fixture's holds at most: the long
/// history, and those kept since.
const POSITIONS: usize = LONG_COUNT + KEPT;
/// How many chats the fixture keeps: its own, and those made since.
const CHATS: usize = 7 + 2 * KEPT;
/// The first of [`Store::with_quiet_chats`].
pub const FIRST_QUIET: ChatId = 500;
/// How many events wait for the interface before they overflow.
const EVENTS: usize = 16;

/// The fixture's messages, and the ones sent or received since it started,
/// with their text kept on a heap of the device's choosing.
pub struct Store {
    heap: TextHeap,
    /// The chats, most recently active first: the mockup's, until it is
    /// first read, and those made since.
    chats: RefCell<Vec<ChatRow, CHATS>>,
    chats_made: Cell<bool>,
    kept: RefCell<Vec<(ChatId, Message), KEPT>>,
    /// The Public group holds a long history in place of its own.
    long: Cell<bool>,
    /// How many of the long history's oldest messages have been let go.
    evicted: Cell<usize>,
    /// The chats whose own messages have been cleared.
    cleared: RefCell<Vec<ChatId, CHATS>>,
    /// Where the rows of the chat last read by row start among its
    /// messages, with how many it held then.
    row_starts: RefCell<Option<(ChatId, usize, Vec<u16, POSITIONS>)>>,
    /// How many of the fixture's arrivals have arrived.
    arrived: Cell<usize>,
    /// How many requests [`Store::request_arrives`] has opened.
    requests_made: Cell<u32>,
    /// My reactions, by message.
    mine: RefCell<Vec<(MessageId, Reaction), KEPT>>,
    /// Others' reactions that came after the fixture started, by message.
    theirs: RefCell<Vec<(MessageId, Reaction), KEPT>>,
    /// Unconfirmed messages sent again, and those of them sent again
    /// without forward secrecy.
    retried: RefCell<Vec<MessageId, KEPT>>,
    /// Missing messages asked for again, which show as on their way.
    repairs: RefCell<Vec<MessageId, KEPT>>,
    without_secrecy: RefCell<Vec<MessageId, KEPT>>,
    /// Mine, deleted for everyone.
    deleted: RefCell<Vec<MessageId, KEPT>>,
    /// Mine, edited, with their words now.
    edited: RefCell<Vec<(MessageId, SharedText), KEPT>>,
    next: Cell<MessageId>,
    /// The unidentified member's identity has been asked for, and has
    /// arrived.
    asked: Cell<bool>,
    identified: Cell<bool>,
    /// Members saved as peers, by address, in the order they were saved.
    saved: RefCell<Vec<(String<44>, PeerSummary), KEPT>>,
    /// Nodes kept without being saved, by address, as they were known when
    /// their page first opened, or as they were heard: numbered from
    /// [`FIRST_KEPT_PEER`]. [`LISTED`] comes first, once the peers are
    /// first sorted.
    unsaved: RefCell<Vec<(String<44>, Member), UNSAVED>>,
    /// The nodes heard but not saved in list order, as of the last
    /// [`Node::sort_peers`].
    heard_order: RefCell<Vec<PeerId, UNSAVED>>,
    /// When Discover nearby last asked, and whom, on the board's clock.
    discovery: Cell<Option<(u64, DiscoverFilter)>>,
    /// The answers to it still to come, by index into [`ANSWERS`], and
    /// when each arrives.
    answering: RefCell<Vec<(usize, u64), { ANSWERS.len() }>>,
    /// Direct chats made with members, by address.
    direct: RefCell<Vec<String<44>, KEPT>>,
    /// Groups joined since, by name, and who can read them.
    joined: RefCell<Vec<(String<32>, GroupAccess), KEPT>>,
    /// Peers with forward secrecy turned on, peers pinged, when on the
    /// board's clock and whether it has settled, peers whose route was
    /// reset, and peers forgotten.
    secrecy: RefCell<Vec<PeerId, KEPT>>,
    /// Sessions with forward secrecy asked for or held, and how the last
    /// session or attempt with each peer ended.
    sessions: RefCell<Vec<(PeerId, SecrecyStatus), KEPT>>,
    secrecy_last: RefCell<Vec<(PeerId, SecrecyOutcome), KEPT>>,
    pinged: RefCell<Vec<(PeerId, u64, bool), KEPT>>,
    reset: RefCell<Vec<PeerId, KEPT>>,
    held: RefCell<Vec<HeldRoute, KEPT>>,
    /// My messages sent on a route held by hand, every one of which misses
    /// and is carried by the flood after.
    flooded: RefCell<Vec<MessageId, KEPT>>,
    /// The peers whose held route's learned rival was turned down.
    kept_manual: RefCell<Vec<PeerId, KEPT>>,
    /// How many of my messages to each peer the flood carried since their
    /// route was last held.
    floods: RefCell<Vec<(PeerId, u8), KEPT>>,
    /// The latest ping sent along a route not held: to whom, its hints,
    /// and how far it floods past the last.
    along: RefCell<Option<PingAlong>>,
    aliases: RefCell<Vec<(PeerId, String<32>), KEPT>>,
    forgotten: RefCell<Vec<PeerId, KEPT>>,
    /// The chat of message states' session with forward secrecy ended.
    secrecy_ended: Cell<bool>,
    /// The saved peers in list order, as of the last [`Node::sort_peers`].
    peer_order: RefCell<Vec<PeerId, SAVED_PEERS>>,
    /// The placed nodes, as indices into [`PLACES`], in the order of the
    /// last [`Node::sort_placed`], and how many times that order changed.
    placed_order: RefCell<Vec<u8, MAX_PLACED>>,
    placed_generation: Cell<u32>,
    /// This node's name, once it is given one.
    name: RefCell<Option<String<24>>>,
    /// The radio's settings.
    radio_enabled: Cell<bool>,
    frequency_khz: Cell<u32>,
    bandwidth_hz: Cell<u32>,
    spreading_factor: Cell<u8>,
    coding_rate: Cell<u8>,
    transmit_limit: Cell<u16>,
    forwarding: Cell<Forwarding>,
    share_location: Cell<bool>,
    refuse_strangers: Cell<bool>,
    transmit_power: Cell<i8>,
    keyboard: Cell<KeyboardSettings>,
    #[cfg(feature = "directional")]
    directions: Cell<crate::model::Directions>,
    /// The character picker's recent picks, as kept.
    picks: RefCell<RecentText>,
    clock: Cell<ClockSettings>,
    brightness: Cell<u8>,
    auto_lock: Cell<u16>,
    /// Reads of the counters while they are watched, standing in for traffic.
    statistics_read: Cell<u32>,
    /// Bluetooth and the GNSS receiver, on or off.
    bluetooth: Cell<bool>,
    sound: Cell<bool>,
    volume: Cell<u8>,
    /// Whether first run has finished: a fixture device has been set up.
    setup_complete: Cell<bool>,
    test_message_alerts: Cell<bool>,
    /// How many times the device was reset to how it left the factory.
    factory_resets: Cell<u32>,
    /// How the device's own interface is limited, and its PIN.
    #[cfg(feature = "limits")]
    limits: RefCell<FixtureLimits>,
    /// How many times the device was restarted.
    restarts: Cell<u32>,
    gnss: Cell<bool>,
    /// What Add peer shows, and whether the other holder of the exchange
    /// pressed Same.
    meet: RefCell<MeetState>,
    meet_theirs: Cell<bool>,
    /// How many times Add peer opened, for a new color each time.
    meet_opened: Cell<u8>,
    /// Add peer's session waits for [`MeetStep::Opened`] to be set up, or
    /// fails to be; Add peer opens with nobody nearby.
    meet_deferred: Cell<bool>,
    meet_fails: Cell<bool>,
    meet_quiet: Cell<bool>,
    /// Jo's answer to a ping reports a way out that lost its start.
    way_out_cut: Cell<bool>,
    /// When, on the board's clock, our ask to each device was last
    /// withdrawn or ended, and each device last withdrew its own: neither
    /// asks again within [`REASK_HOLDOFF_MS`].
    meet_withdrawn: RefCell<Vec<(NearbyId, u64), MAX_NEARBY>>,
    meet_gave_up: RefCell<Vec<(NearbyId, u64), MAX_NEARBY>>,
    /// The devices whose asks were declined under the key Add peer holds:
    /// a node answers their later asks Not now itself.
    meet_declined: RefCell<Vec<NearbyId, MAX_NEARBY>>,
    events: RefCell<EventQueue<EVENTS>>,
    /// The board's clock, in milliseconds, as it last told the fixture. The
    /// fixture's own clock runs from [`STARTED`] with it.
    now: Cell<u64>,
    /// How far the clock has been set from where it started, in seconds.
    set_by: Cell<i64>,
    /// Where the clock's time came from, and when.
    clock_source: Cell<(ClockSource, u64)>,
    /// When, on the board's clock, the next arrival and the identity asked
    /// for come.
    arrival_at: Cell<Option<u64>>,
    identity_at: Cell<Option<u64>>,
    /// When each message sent since the fixture started went, on the
    /// board's clock.
    sends: RefCell<Vec<(MessageId, u64), KEPT>>,
    /// When the unknown repeater is identified, once it is asked about.
    repeater_at: Cell<Option<u64>>,
    repeater_identified: Cell<bool>,
    /// The repeaters the last repeater asked who it is was asked by way of.
    repeater_route: RefCell<Vec<[u8; 2], MAX_PATH>>,
    /// The repeater past which the last repeater asked who it is was asked,
    /// when it was asked from that repeater's listing.
    neighbor_of: RefCell<Option<String<44>>>,
    /// What repeaters were asked to list, and what they answered.
    listings: RefCell<Vec<FixtureListing, LISTINGS>>,
    /// The repeaters the last repeater asked to list was asked by way of,
    /// when it was asked along a route.
    listing_route: RefCell<Option<Vec<[u8; 2], MAX_PATH>>>,
    /// The known repeaters of the last `gather_known`.
    known: RefCell<Vec<KnownRepeater, MAX_KNOWN>>,
    wifi: RefCell<FakeWifi>,
}

/// The access points the fixture's Wi-Fi hears: name, signal, security,
/// password, and channel. The first two are saved to begin with.
const AIR: [(&str, i8, WifiSecurity, &str, u8); 6] = [
    (
        "Okafor-5G",
        -48,
        WifiSecurity::Wpa2Wpa3,
        "okafor-family",
        36,
    ),
    ("Home", -64, WifiSecurity::Wpa2, "home-sweet-home", 6),
    ("Trailhead Café", -50, WifiSecurity::Open, "", 1),
    ("NETGEAR47", -63, WifiSecurity::Wpa2, "router-47", 11),
    ("Basin Library", -79, WifiSecurity::Owe, "", 6),
    (
        "Pat's iPhone",
        -81,
        WifiSecurity::Wpa2Wpa3,
        "pat-hotspot",
        6,
    ),
];

/// The fixture's Wi-Fi station. Joins and scans are instant.
#[derive(Debug)]
struct FakeWifi {
    /// The saved networks have been made.
    made: bool,
    enabled: bool,
    /// Saved networks, with their passwords.
    saved: Vec<(SavedNetwork, String<63>), MAX_SAVED_NETWORKS>,
    current: Ssid,
    status: WifiStatus,
    /// Joins nothing by itself.
    paused: bool,
    scanned: bool,
    ip_multicast: bool,
}

impl FakeWifi {
    const fn new() -> Self {
        Self {
            made: false,
            enabled: true,
            saved: Vec::new(),
            current: Vec::new(),
            status: WifiStatus::Joining,
            paused: false,
            scanned: false,
            ip_multicast: false,
        }
    }

    fn make(&mut self) {
        if core::mem::replace(&mut self.made, true) {
            return;
        }
        for (ssid, _, security, password, _) in &AIR[..2] {
            _ = self.saved.push((
                SavedNetwork {
                    ssid: Vec::from_slice(ssid.as_bytes()).unwrap_or_default(),
                    rssi: None,
                    security: *security,
                    auto_join: true,
                    hidden: false,
                },
                s(password),
            ));
        }
        self.settle();
    }

    fn heard(ssid: &[u8]) -> Option<&'static (&'static str, i8, WifiSecurity, &'static str, u8)> {
        AIR.iter().find(|ap| ap.0.as_bytes() == ssid)
    }

    fn try_join(&mut self, ssid: &[u8]) {
        self.current = Vec::from_slice(ssid).unwrap_or_default();
        let password = self
            .saved
            .iter()
            .find(|(network, _)| network.ssid == ssid)
            .map(|(_, password)| password.as_str());
        self.status = match (Self::heard(ssid), password) {
            (None, _) => WifiStatus::NotInRange,
            (Some(ap), Some(password)) if ap.3 == password => WifiStatus::Connected,
            (Some(_), _) => WifiStatus::WrongPassword,
        };
    }

    /// Choose a network, as the device would: the strongest saved one
    /// heard that joins by itself, keeping one already joined.
    fn settle(&mut self) {
        if !self.enabled {
            self.current.clear();
            return;
        }
        if self.paused || (!self.current.is_empty() && self.status == WifiStatus::Connected) {
            return;
        }
        let best = AIR
            .iter()
            .filter(|ap| {
                self.saved.iter().any(|(network, password)| {
                    network.auto_join && network.ssid == ap.0.as_bytes() && password == ap.3
                })
            })
            .max_by_key(|ap| ap.1);
        match best {
            Some(ap) => self.try_join(ap.0.as_bytes()),
            None if self.status.failing() && !self.current.is_empty() => {}
            None => self.current.clear(),
        }
    }

    fn read(&self, reading: &mut WifiReading) {
        reading.enabled = Some(self.enabled);
        reading.current = self.current.clone();
        reading.status = self.status;
        reading.searching = self.enabled
            && !self.paused
            && self.current.is_empty()
            && self.saved.iter().any(|(network, _)| network.auto_join);
        let joined = (self.status == WifiStatus::Connected)
            .then(|| Self::heard(&self.current))
            .flatten();
        reading.rssi = joined.map(|ap| ap.1);
        reading.channel = joined.map(|ap| ap.4);
        reading.address = joined.map(|_| [192, 168, 1, 23]);
        reading.ip_multicast = Some(self.ip_multicast);
        reading.saved = self
            .saved
            .iter()
            .map(|(network, _)| SavedNetwork {
                rssi: Self::heard(&network.ssid).map(|ap| ap.1),
                ..network.clone()
            })
            .collect();
        reading.scanning = false;
        reading.nearby.clear();
        if self.scanned {
            let mut nearby: Vec<NearbyNetwork, MAX_NEARBY_NETWORKS> = AIR
                .iter()
                .filter(|ap| !self.saved.iter().any(|(n, _)| n.ssid == ap.0.as_bytes()))
                .map(|ap| NearbyNetwork {
                    ssid: Vec::from_slice(ap.0.as_bytes()).unwrap_or_default(),
                    rssi: ap.1,
                    security: ap.2,
                })
                .collect();
            nearby.sort_unstable_by_key(|ap| core::cmp::Reverse(ap.rssi));
            reading.nearby = nearby;
        }
    }
}

impl Store {
    #[must_use]
    pub const fn new(heap: TextHeap) -> Self {
        Self {
            heap,
            chats: RefCell::new(Vec::new()),
            chats_made: Cell::new(false),
            kept: RefCell::new(Vec::new()),
            long: Cell::new(false),
            evicted: Cell::new(0),
            cleared: RefCell::new(Vec::new()),
            row_starts: RefCell::new(None),
            arrived: Cell::new(0),
            requests_made: Cell::new(0),
            mine: RefCell::new(Vec::new()),
            theirs: RefCell::new(Vec::new()),
            retried: RefCell::new(Vec::new()),
            repairs: RefCell::new(Vec::new()),
            without_secrecy: RefCell::new(Vec::new()),
            deleted: RefCell::new(Vec::new()),
            edited: RefCell::new(Vec::new()),
            next: Cell::new(FIRST_KEPT),
            asked: Cell::new(false),
            identified: Cell::new(false),
            saved: RefCell::new(Vec::new()),
            unsaved: RefCell::new(Vec::new()),
            heard_order: RefCell::new(Vec::new()),
            discovery: Cell::new(None),
            answering: RefCell::new(Vec::new()),
            direct: RefCell::new(Vec::new()),
            joined: RefCell::new(Vec::new()),
            secrecy: RefCell::new(Vec::new()),
            sessions: RefCell::new(Vec::new()),
            secrecy_last: RefCell::new(Vec::new()),
            pinged: RefCell::new(Vec::new()),
            reset: RefCell::new(Vec::new()),
            held: RefCell::new(Vec::new()),
            flooded: RefCell::new(Vec::new()),
            kept_manual: RefCell::new(Vec::new()),
            floods: RefCell::new(Vec::new()),
            along: RefCell::new(None),
            aliases: RefCell::new(Vec::new()),
            forgotten: RefCell::new(Vec::new()),
            secrecy_ended: Cell::new(false),
            peer_order: RefCell::new(Vec::new()),
            placed_order: RefCell::new(Vec::new()),
            placed_generation: Cell::new(0),
            name: RefCell::new(None),
            radio_enabled: Cell::new(true),
            frequency_khz: Cell::new(VETTED[0].freq_khz),
            bandwidth_hz: Cell::new(VETTED[0].bw_hz),
            spreading_factor: Cell::new(VETTED[0].sf),
            coding_rate: Cell::new(VETTED[0].cr_denom),
            transmit_limit: Cell::new(VETTED[0].duty_limit),
            forwarding: Cell::new(Forwarding::On),
            share_location: Cell::new(false),
            refuse_strangers: Cell::new(false),
            transmit_power: Cell::new(22),
            clock: Cell::new(ClockSettings {
                automatic: Some(true),
                hour24: true,
                zone: Rule::UTC,
            }),
            keyboard: Cell::new(KeyboardSettings {
                capitalize: true,
                period: true,
                light: true,
                repeat: Some(crate::model::KeyRepeat {
                    delay: umsh_ulcp::ids::DEFAULT_KEYBOARD_REPEAT_DELAY_MS,
                    interval: umsh_ulcp::ids::DEFAULT_KEYBOARD_REPEAT_INTERVAL_MS,
                }),
            }),
            #[cfg(feature = "directional")]
            directions: Cell::new(crate::model::Directions::ALL),
            picks: RefCell::new(RecentText::new()),
            brightness: Cell::new(umsh_ulcp::ids::DEFAULT_DISPLAY_BRIGHTNESS),
            auto_lock: Cell::new(umsh_ulcp::ids::DEFAULT_DISPLAY_TIMEOUT_S),
            statistics_read: Cell::new(0),
            bluetooth: Cell::new(true),
            sound: Cell::new(true),
            volume: Cell::new(191),
            setup_complete: Cell::new(true),
            test_message_alerts: Cell::new(false),
            factory_resets: Cell::new(0),
            #[cfg(feature = "limits")]
            limits: RefCell::new(FixtureLimits::new()),
            restarts: Cell::new(0),
            gnss: Cell::new(true),
            meet: RefCell::new(MeetState::new()),
            meet_theirs: Cell::new(false),
            meet_opened: Cell::new(0),
            meet_deferred: Cell::new(false),
            meet_fails: Cell::new(false),
            meet_quiet: Cell::new(false),
            way_out_cut: Cell::new(false),
            meet_withdrawn: RefCell::new(Vec::new()),
            meet_gave_up: RefCell::new(Vec::new()),
            meet_declined: RefCell::new(Vec::new()),
            events: RefCell::new(EventQueue::new()),
            now: Cell::new(0),
            set_by: Cell::new(0),
            clock_source: Cell::new((ClockSource::Gnss, 0)),
            arrival_at: Cell::new(None),
            identity_at: Cell::new(None),
            sends: RefCell::new(Vec::new()),
            repeater_at: Cell::new(None),
            repeater_identified: Cell::new(false),
            repeater_route: RefCell::new(Vec::new()),
            neighbor_of: RefCell::new(None),
            listings: RefCell::new(Vec::new()),
            listing_route: RefCell::new(None),
            known: RefCell::new(Vec::new()),
            wifi: RefCell::new(FakeWifi::new()),
        }
    }

    /// The same, the Public group holding a long history: several
    /// hundred messages over days, with runs asked for again.
    #[must_use]
    pub fn with_long_history(self) -> Self {
        self.long.set(true);
        self
    }

    /// Adds `count` quiet direct chats below the mockup's, numbered from
    /// [`FIRST_QUIET`]: more than the interface holds at once.
    #[must_use]
    pub fn with_quiet_chats(self, count: u32) -> Self {
        {
            let mut rows = self.chat_rows();
            for index in 0..count {
                _ = rows.push(ChatRow {
                    id: FIRST_QUIET + index,
                    avatar: AvatarStyle::peer([120, 120, 120], "qqqq", PeerShape::Circle),
                    name: s("Quiet"),
                    alias: None,
                    kind: ChatKind::Peer {
                        hops: Some(1),
                        manual: false,
                    },
                    unread: false,
                    muted: false,
                    activity: index,
                    draft: None,
                    limit: None,
                    request: false,
                });
            }
        }
        self
    }

    /// Adds `count` quiet direct chats below the others, as
    /// [`with_quiet_chats`](Self::with_quiet_chats) does, each with a
    /// message unread: enough of them makes the rail's count two digits.
    pub fn crowd(&self, count: u32) {
        let first = FIRST_QUIET + self.chat_rows().len() as ChatId;
        for index in 0..count {
            let id = first + index;
            let added = self
                .chat_rows()
                .push(ChatRow {
                    id,
                    avatar: AvatarStyle::peer([120, 120, 120], "qqqq", PeerShape::Circle),
                    name: s("Quiet"),
                    alias: None,
                    kind: ChatKind::Peer {
                        hops: Some(1),
                        manual: false,
                    },
                    unread: true,
                    muted: false,
                    activity: index,
                    draft: None,
                    limit: None,
                    request: false,
                })
                .is_ok();
            if added {
                self.queue(NodeEvent::ChatChanged(id));
            }
        }
    }

    /// Lets go of the long history's oldest `count` messages, unannounced,
    /// as a full store does to make room.
    pub fn evict_oldest(&self, count: usize) {
        let evicted = self.evicted.get() + count;
        self.evicted.set(evicted.min(LONG_COUNT));
    }
}

/// A node heard but not saved, as the Peers list shows it.
struct ListedNode {
    address: &'static str,
    color: [u8; 3],
    shape: PeerShape,
    /// What it calls itself; `None` for a node that never said.
    name: Option<&'static str>,
    hops: u8,
    signal: Option<u8>,
    /// How long ago it was heard, as the list says it.
    heard: &'static str,
    /// The Discover nearby that asks it, besides All nodes.
    role: DiscoverFilter,
}

impl ListedNode {
    /// It, as its page and its chat know it.
    fn member(&self) -> Member {
        let hint = &self.address[..4];
        Member {
            sender: Sender {
                name: s(self.name.unwrap_or(hint)),
                avatar: AvatarStyle::peer(self.color, hint, self.shape),
            },
            hint: s(hint),
            address: Some(s(self.address)),
            heard: s(self.heard),
            saved: false,
            forwards: self.role == DiscoverFilter::Repeaters,
        }
    }
}

/// The nodes the Peers list shows heard, most recently heard first.
const LISTED: [ListedNode; 4] = [
    ListedNode {
        address: HEARD[0].address,
        color: HEARD[0].color,
        shape: HEARD[0].shape,
        name: Some(HEARD[0].name),
        hops: 1,
        signal: Some(2),
        heard: HEARD[0].age,
        role: DiscoverFilter::Repeaters,
    },
    ListedNode {
        address: "BsnNrYLKus4Z2CPG2sDh2rNHvuU23mMoZamsSLNiPxAf",
        color: [214, 160, 61],
        shape: PeerShape::Triangle,
        name: Some("Basin Ridge"),
        hops: 1,
        signal: Some(1),
        heard: "20m",
        role: DiscoverFilter::Repeaters,
    },
    ListedNode {
        address: "LnayHqrKLqfrypkaCvLRE9EBC5Merp1fDLgPk4Pii1vg",
        color: [140, 98, 230],
        shape: PeerShape::Circle,
        name: Some("Lena Marsh"),
        hops: 2,
        signal: None,
        heard: "2h",
        role: DiscoverFilter::ChatDevices,
    },
    ListedNode {
        address: "9Kd2tpHipMeYxkKTrZu1kP7kkzAad8FGFqqFrCedfZKQ",
        color: [90, 170, 200],
        shape: PeerShape::Hexagon,
        name: None,
        hops: 3,
        signal: None,
        heard: "5h",
        role: DiscoverFilter::Sensors,
    },
];

/// The nodes that answer Discover nearby, besides those listed already,
/// in the order they answer.
const ANSWERS: [ListedNode; 2] = [
    ListedNode {
        address: "Ana1NvwJrELto1SDoBxPM7A1mxGbism35hihN8FqQtzd",
        color: [230, 120, 150],
        shape: PeerShape::Circle,
        name: Some("Ana Kaye"),
        hops: 1,
        signal: Some(3),
        heard: "now",
        role: DiscoverFilter::ChatDevices,
    },
    ListedNode {
        address: "CrkUdpTDBdxZ4upoankAgF98mEKYqk8GAzD8MRnffLVo",
        color: [70, 200, 120],
        shape: PeerShape::Hexagon,
        name: Some("Creek Gauge"),
        hops: 1,
        signal: Some(1),
        heard: "now",
        role: DiscoverFilter::Sensors,
    },
];

/// How long after Discover nearby asks each answer arrives.
const ANSWER_DELAY: u64 = 1_500;
/// How long Discover nearby waits between asks, as a device node does.
const DISCOVERY_WAIT_MS: u64 = 40_000;

/// How long ago a node was heard, in seconds, from how the list says it:
/// `None` for one never heard.
fn heard_seconds(heard: &str) -> Option<u32> {
    if heard == "now" {
        return Some(0);
    }
    let unit = match heard.chars().last()? {
        'm' => 60,
        'h' => 60 * 60,
        'd' => 24 * 60 * 60,
        _ => return None,
    };
    let count: u32 = heard[..heard.len() - 1].parse().ok()?;
    Some(count * unit)
}

/// A node heard nearby but not saved.
struct HeardNode {
    address: &'static str,
    color: [u8; 3],
    shape: PeerShape,
    name: &'static str,
    distance: &'static str,
    age: &'static str,
}

/// Nodes heard nearby but not saved, most recently heard first. Find's
/// mockup board has these two.
const HEARD: [HeardNode; 2] = [
    HeardNode {
        address: "8UQWMASi45ub7Qe4ZE36UT5G6cU4ud8Fhhe4deS4F3cw",
        color: [61, 214, 140],
        shape: PeerShape::Triangle,
        name: "Riverbend Camp",
        distance: "Nearby",
        age: "12m",
    },
    HeardNode {
        address: "6aNt9KTAb8dLcukC7edhDQ7cn5d4gEYkbUrMWeWQLGsC",
        color: [26, 92, 64],
        shape: PeerShape::Circle,
        name: "Ridge Runner",
        distance: "2 hops",
        age: "1d",
    },
];

/// One of the fixture's saved peers.
struct SavedPeer {
    address: &'static str,
    color: [u8; 3],
    hint: &'static str,
    name: &'static str,
    hops: Option<u8>,
    signal: Option<u8>,
    /// How long ago they were last heard, as the Peers list says it and as
    /// their screen does.
    heard: &'static str,
    heard_long: &'static str,
    /// The chat with them, when there is one.
    chat: Option<ChatId>,
}

/// The fixture's saved peers, most recently heard first, numbered from 1.
const PEERS: [SavedPeer; 4] = [
    SavedPeer {
        address: "YmRGmitsDJy13p2eiuxziZph6qDZFS1pcN1uaofYjM45",
        color: [179, 246, 158],
        hint: "YmRG",
        name: "Pat Okafor",
        hops: Some(1),
        signal: Some(3),
        heard: "5m",
        heard_long: "5 min ago",
        chat: Some(3),
    },
    SavedPeer {
        address: "H1xBRrvv1ExLhX3wqH3LdU7ew8dkovDZsgMuCcPZXa7y",
        color: [94, 10, 224],
        hint: "H1x*",
        name: "Jo Reyes",
        hops: Some(3),
        signal: None,
        heard: "1h",
        heard_long: "1 hr ago",
        chat: Some(5),
    },
    SavedPeer {
        address: "hhaevhk7fePTPDkBgW55Sd5Zh9oy3bC5ueFrUxcVUtYg",
        color: [178, 186, 92],
        hint: "hhae",
        name: "Rick Alvarez",
        hops: Some(3),
        signal: None,
        heard: "3h",
        heard_long: "3 hr ago",
        chat: None,
    },
    SavedPeer {
        address: "Dc7qZiXV4uuYKB4TvuRhW2XFUgdP5v986FkCyhq9FAyq",
        color: [64, 160, 200],
        hint: "Dc7q",
        name: "Dana Cho",
        hops: Some(2),
        signal: None,
        heard: "4h",
        heard_long: "4 hr ago",
        chat: None,
    },
];

/// How a node URI begins.
const PEER_INVITATION: &str = "umsh:n:";

/// The mockup's exchange code.
const MEET_CODE: u32 = 482_931;
/// As with a node, a device whose ask was withdrawn, or that withdrew its
/// own, is not asked, or does not ask, again this soon.
const REASK_HOLDOFF_MS: u64 = 5_000;

/// What the other holder of an exchange does: see [`Store::meet_peer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeetStep {
    /// Asks to exchange, from the first device listed.
    Asks,
    /// Asks to exchange, from the device listed as this.
    AsksFrom(NearbyId),
    /// Asks to exchange from a device not listed yet: the first that
    /// [`Store::meet_hears`] would add, listed by its ask.
    AsksBeforeHello,
    /// The device listed as this withdraws its ask.
    GivesUp(NearbyId),
    /// Answers our ask.
    Answers(bool),
    /// The device whose ask we accepted goes on to the code.
    Reveals,
    /// Is in another exchange when we ask.
    Busy,
    /// Lets our ask, or the exchange in progress, run out of time.
    TimesOut,
    Same,
    Different,
    /// Backs out of our ask or the exchange in progress.
    Leaves,
    /// The session deferred by [`Store::defer_meet_open`] is set up.
    Opened,
}

/// The two devices Add peer opens with, by id, model, session color, and
/// nearness: the mockup's T-Deck, near, and a XIAO kit farther off (the
/// session colors of hue steps 130 and 40).
const MEET_BASE: [(NearbyId, u16, u32, u8); 2] = [
    (1, models::LILYGO_T_DECK, 0x39C6B5, 3),
    (2, models::SEEED_XIAO_ESP32S3_KIT, 0xE8995F, 1),
];
/// The devices [`Store::meet_hears`] adds, by model and session color, from
/// id 3 on. None of them is one of [`OWN`], and the first, which can ask
/// before its Hello ([`MeetStep::AsksBeforeHello`]), is told apart at a
/// glance from [`OWN`] and [`MEET_BASE`] too: a caption that picks it by
/// its color names it alone.
const MEET_HEARD: [(u16, u32); 8] = [
    (models::IPHONE, 0xE0484F),
    (models::LILYGO_T_ECHO, 0x7C8CF0),
    (models::HELTEC_LORA32_V3, 0xA7C957),
    (models::ANDROID_PHONE, 0xE86F8C),
    (models::LILYGO_T_LORA_PAGER, 0xF2C14E),
    (models::SEEED_SENSECAP_T1000_E, 0x5FB3E8),
    (models::LILYGO_T_BEAM_SUPREME, 0xD87FD0),
    (models::SEEED_WIO_TRACKER_L1, 0x4FC98A),
];
/// The id of the first device [`Store::meet_hears`] adds.
const FIRST_MEET_HEARD: NearbyId = 3;
/// Add peer's own colors, one for each time it opens: the mockup's violet
/// first, then far around the circle each time (the session colors of hue
/// steps 220, 61, 158, 255, 96, 193, 34 and 131).
const OWN: [u32; 8] = [
    0xC598E7, 0xD0A84B, 0x41BEE4, 0xEB8DAD, 0x8CBF70, 0x92A9FA, 0xEC9669, 0x37C6B7,
];

/// Where direct chats made with members are numbered from, above the
/// fixture's own chats.
const FIRST_DIRECT: ChatId = 0x100;
/// Where members saved as peers are numbered from, above the fixture's own
/// peers.
const FIRST_SAVED: PeerId = 0x100;
/// Where nodes kept without being saved are numbered from. A node saved
/// later keeps its number, as the store's do.
const FIRST_KEPT_PEER: PeerId = 0x200;
/// How many nodes the fixture keeps without saving them.
const UNSAVED: usize = 16;
/// Where groups joined since are numbered from.
const FIRST_JOINED: ChatId = 0x200;
/// The first request, numbered on from it.
const FIRST_REQUEST: ChatId = 0x300;
const GROUP_INVITATION: &str = "umsh:gk:";

/// This node's address, as the mockup's Share screen shows it.
const ADDRESS: &str = "Geb9QfXhe5f1vXHcFDnXbvcXShxAFhAxaRp1jr5Bqe3L";
/// Private groups' keys: Trail Crew's, and any joined from an invitation.
const TRAIL_CREW_KEY: &str = "5BFn8YGKJ6pZR4qV3tW7mNhDrXsCxEaL9kUv2wAjT8bP";
const JOINED_KEY: &str = "8xQvW3mZr7KpN2sTfYhB6cLdJ4gE9aUoRiV5tHnXkM1w";

/// As much of `text` as a name holds.
fn cut<const N: usize>(text: &str) -> String<N> {
    let mut name = String::new();
    for c in text.chars() {
        if name.push(c).is_err() {
            break;
        }
    }
    name
}

/// A group's name as its key is derived from: ASCII folded to lowercase.
fn folded(name: &str) -> String<32> {
    let mut folded = cut(name);
    folded.make_ascii_lowercase();
    folded
}

/// A URI parameter's value with its percent-encoding undone; what does not
/// decode to text stays as it was typed.
fn decoded(value: &str) -> String<32> {
    let mut bytes: Vec<u8, 32> = Vec::new();
    let mut rest = value.as_bytes();
    while let Some((&byte, tail)) = rest.split_first() {
        let escaped = match (byte, tail) {
            (b'%', [high, low, after @ ..]) => core::str::from_utf8(&[*high, *low])
                .ok()
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .map(|byte| (byte, after)),
            _ => None,
        };
        let (byte, tail) = escaped.unwrap_or((byte, tail));
        if bytes.push(byte).is_err() {
            break;
        }
        rest = tail;
    }
    core::str::from_utf8(&bytes).map_or_else(|_| cut(value), cut)
}

/// A group avatar's color, from its name.
fn tint(name: &str) -> [u8; 3] {
    let hash = name.bytes().fold(0x811C_9DC5_u32, |h, b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    });
    let [r, g, b, _] = hash.to_be_bytes();
    [r, g, b]
}

/// `name` as a URI parameter: what is not a letter, a digit, or `-._~` is
/// percent-encoded.
fn push_encoded(uri: &mut ShareUri, name: &str) -> Option<()> {
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            uri.push(char::from(byte)).ok()?;
        } else {
            core::fmt::write(uri, format_args!("%{byte:02X}")).ok()?;
        }
    }
    Some(())
}

fn private_uri(key: &str, name: &str) -> Option<ShareUri> {
    let mut uri = ShareUri::new();
    core::fmt::write(&mut uri, format_args!("umsh:gk:{key}?n=")).ok()?;
    push_encoded(&mut uri, name)?;
    Some(uri)
}

impl Store {
    /// The chats, the mockup's made the first time they are read.
    fn chat_rows(&self) -> RefMut<'_, Vec<ChatRow, CHATS>> {
        let mut rows = self.chats.borrow_mut();
        if !self.chats_made.replace(true) {
            for row in mockup_chats(self.heap) {
                _ = rows.push(row);
            }
        }
        rows
    }

    fn queue(&self, event: NodeEvent) {
        self.events.borrow_mut().push(event);
    }

    /// The saved peers, members saved since first: they were heard just
    /// now.
    fn peer_rows(&self) -> Vec<PeerSummary, SAVED_PEERS> {
        let forgotten = self.forgotten.borrow();
        let saved = self.saved.borrow();
        let members = saved
            .iter()
            .rev()
            .map(|(_, summary)| PeerSummary {
                name: self
                    .alias(summary.id)
                    .unwrap_or_else(|| summary.name.clone()),
                ..summary.clone()
            })
            .filter(|summary| !forgotten.contains(&summary.id));
        let mockup = (1..).zip(PEERS.iter()).map(|(id, peer)| PeerSummary {
            id,
            avatar: AvatarStyle::peer(peer.color, peer.hint, PeerShape::Circle),
            name: self.alias(id).unwrap_or_else(|| s(peer.name)),
            hops: peer.hops,
            signal: peer.signal,
            heard: s(peer.heard),
            saved: true,
            answered: false,
        });
        members
            .chain(mockup.filter(|summary| !forgotten.contains(&summary.id)))
            .take(SAVED_PEERS)
            .collect()
    }

    /// `place` as the map shows it, and how many minutes ago it was heard;
    /// `None` for a peer no longer saved.
    fn placed_at(&self, place: &FixturePlace) -> Option<(Placed, u32)> {
        let heard = |minutes: u32| age(Some(0), Some(minutes * 60));
        let saved = |address: &str| self.saved_peer(address).is_some();
        let (id, name, avatar, source, hops, bars, minutes, saved) = match place.by {
            PlacedAs::Peer { id, heard_min } => {
                let peer = self.peer(id)?;
                let address = PEERS.get(usize::try_from(id).ok()? - 1)?.address;
                (
                    PlaceId::Node(s(address)),
                    peer.name,
                    peer.avatar,
                    PlaceSource::Own,
                    peer.hops,
                    peer.signal,
                    heard_min,
                    true,
                )
            }
            PlacedAs::Heard {
                index,
                hops,
                bars,
                heard_min,
            } => {
                let node = &HEARD[index];
                (
                    PlaceId::Node(s(node.address)),
                    s(node.name),
                    AvatarStyle::peer(node.color, &node.address[..4], node.shape),
                    PlaceSource::Own,
                    hops,
                    bars,
                    heard_min,
                    saved(node.address),
                )
            }
            PlacedAs::Listed(index) => {
                let entry = &RIVERBEND_LISTS[index];
                let source = PlaceSource::Reported {
                    repeater: s(RIVERBEND.address),
                    by: s(RIVERBEND.name),
                };
                let minutes = u32::from(entry.heard_min);
                match entry.address {
                    Some(address) => (
                        PlaceId::Node(s(address)),
                        s(entry.name),
                        AvatarStyle::peer(entry.color, &address[..4], entry.shape),
                        source,
                        None,
                        None,
                        minutes,
                        saved(address),
                    ),
                    None => {
                        let mut hint = String::<8>::new();
                        core::fmt::write(
                            &mut hint,
                            format_args!("{}", umsh_core::RepeaterHint(entry.hint)),
                        )
                        .ok()?;
                        let [a, b] = entry.hint;
                        (
                            PlaceId::Hint([a, b, 0], 2),
                            if entry.name.is_empty() {
                                s(&hint)
                            } else {
                                s(entry.name)
                            },
                            AvatarStyle::repeater_hint(&hint),
                            source,
                            None,
                            None,
                            minutes,
                            false,
                        )
                    }
                }
            }
        };
        Some((
            Placed {
                id,
                name,
                avatar,
                world: World::from_micro(place.at.0, place.at.1),
                position: degrees(place.at),
                cell_m: place.cell_m,
                source,
                heard: heard(minutes),
                hops,
                bars,
                saved,
            },
            minutes,
        ))
    }

    /// What `peer` is called here, if anything.
    fn alias(&self, peer: PeerId) -> Option<String<32>> {
        let aliases = self.aliases.borrow();
        aliases
            .iter()
            .find(|(p, _)| *p == peer)
            .map(|(_, a)| a.clone())
    }

    /// Our ask ends for `reason` without an exchange beginning: Add peer
    /// stays open under the same key, and says how it ended. As with a
    /// node, the device is not asked again within [`REASK_HOLDOFF_MS`],
    /// and one that was busy or left is no longer listed: its key takes no
    /// ask from us again. Our own ask running out keeps it listed, as Not
    /// now does.
    fn meet_ask_ends(&self, reason: ExchangeEnd) {
        let mut meet = self.meet.borrow_mut();
        let Exchange::Asking(device) = meet.exchange else {
            return;
        };
        let seq = meet.ask_end.map_or(0, |end| end.seq.wrapping_add(1));
        meet.ask_end = Some(AskEnd {
            device,
            reason,
            seq,
        });
        if matches!(
            reason,
            ExchangeEnd::Busy | ExchangeEnd::Left | ExchangeEnd::Failed
        ) {
            meet.devices.retain(|d| d.id != device.id);
        }
        meet.with = None;
        meet.exchange = Exchange::Idle;
        drop(meet);
        self.meet_note(&self.meet_withdrawn, device.id);
        self.queue(NodeEvent::MeetChanged);
    }

    /// Notes in `list` that `id` withdrew, or was withdrawn from, now.
    fn meet_note(&self, list: &RefCell<Vec<(NearbyId, u64), MAX_NEARBY>>, id: NearbyId) {
        let now = self.now.get();
        let mut list = list.borrow_mut();
        list.retain(|&(d, at)| d != id && now < at + REASK_HOLDOFF_MS);
        _ = list.push((id, now));
    }

    /// Whether `id` is noted in `list` within [`REASK_HOLDOFF_MS`].
    fn meet_held_off(
        &self,
        list: &RefCell<Vec<(NearbyId, u64), MAX_NEARBY>>,
        id: NearbyId,
    ) -> bool {
        let now = self.now.get();
        list.borrow()
            .iter()
            .any(|&(d, at)| d == id && now < at + REASK_HOLDOFF_MS)
    }

    /// The exchange begins with `device`: with our Accept of its ask, it
    /// waits for the device to go on ([`MeetStep::Reveals`]); with its
    /// Accept of ours, the code shows at once. Our ask elsewhere is
    /// withdrawn, and the other devices' asks end, as they are told we
    /// are busy.
    fn meet_begins(&self, device: NearbyDevice, accepted: bool) {
        let mut meet = self.meet.borrow_mut();
        for listed in &mut meet.devices {
            listed.asks = false;
        }
        let withdrawn = match meet.exchange {
            Exchange::Asking(ours) if ours.id != device.id => Some(ours.id),
            _ => None,
        };
        let device = NearbyDevice {
            asks: false,
            ..device
        };
        meet.with = Some(device);
        meet.exchange = if accepted {
            Exchange::Accepted(device)
        } else {
            Exchange::Comparing {
                with: device,
                code: MEET_CODE,
                sent: false,
            }
        };
        drop(meet);
        if let Some(id) = withdrawn {
            self.meet_note(&self.meet_withdrawn, id);
        }
        self.queue(NodeEvent::MeetChanged);
    }

    /// The device listed as `id` asks us. As with a node, one that withdrew
    /// its ask a moment ago cannot yet, one whose ask was declined is
    /// answered Not now without us, and one we are asking ourselves
    /// crossed our ask: the exchange begins at once, as a node agrees for
    /// its holder (here, as the one with the higher session key).
    fn meet_peer_asks(&self, id: NearbyId) {
        if self.meet_held_off(&self.meet_gave_up, id) || self.meet_declined.borrow().contains(&id) {
            return;
        }
        let crossed = match self.meet.borrow().exchange {
            Exchange::Asking(ours) if ours.id == id => Some(ours),
            _ => None,
        };
        match crossed {
            Some(ours) => self.meet_begins(ours, true),
            None => self.meet_asks(id, true),
        }
    }

    /// The device listed as `id` asks us, or no longer does.
    fn meet_asks(&self, id: NearbyId, asks: bool) {
        let mut meet = self.meet.borrow_mut();
        let Some(device) = meet.devices.iter_mut().find(|d| d.id == id) else {
            return;
        };
        if device.asks == asks {
            return;
        }
        device.asks = asks;
        drop(meet);
        self.queue(NodeEvent::MeetChanged);
    }

    /// The exchange ends for `end`, or else goes on to `next`.
    fn meet_ends_or(&self, end: Option<ExchangeEnd>, next: Exchange) {
        let mut meet = self.meet.borrow_mut();
        if meet.exchange == Exchange::Closed {
            return;
        }
        meet.exchange = match end {
            Some(end) => {
                // The other device's key is spent with ours.
                if let Some(with) = meet.with {
                    meet.devices.retain(|d| d.id != with.id);
                }
                Exchange::Ended(end)
            }
            None => next,
        };
        drop(meet);
        self.queue(NodeEvent::MeetChanged);
    }

    /// Add peer's session, set up under a new color; [`MEET_BASE`] are
    /// nearby unless it is quiet.
    fn meet_session_up(&self) {
        let opened = self.meet_opened.get().wrapping_add(1);
        self.meet_opened.set(opened);
        let mut meet = self.meet.borrow_mut();
        if meet.devices.is_empty() && !self.meet_quiet.get() {
            for (id, model, color, nearness) in MEET_BASE {
                _ = meet.devices.push(NearbyDevice {
                    id,
                    model,
                    color,
                    nearness: Some(nearness),
                    asks: false,
                });
            }
        }
        meet.own_color = Some(OWN[usize::from(opened.wrapping_sub(1)) % OWN.len()]);
        meet.with = None;
        meet.exchange = Exchange::Idle;
        self.meet_theirs.set(false);
        drop(meet);
        self.queue(NodeEvent::MeetChanged);
    }

    /// Contacts crossed: the other device is Kit Moreno's, not saved.
    fn meet_exchanged(&self) {
        let address = member_traits("Kit Moreno").3.unwrap_or_default();
        let member = self.known_at(address);
        #[cfg(feature = "limits")]
        {
            let mut limits = self.limits.borrow_mut();
            limits.admitted = String::try_from(address).ok();
            limits.met = true;
        }
        let mut meet = self.meet.borrow_mut();
        if let Some(with) = meet.with {
            meet.devices.retain(|d| d.id != with.id);
        }
        meet.exchange = Exchange::Exchanged(member);
        drop(meet);
        self.queue(NodeEvent::MeetChanged);
    }

    /// What the other holder of an exchange does, as the fixture plays it.
    pub fn meet_peer(&self, step: MeetStep) {
        let exchange = self.meet.borrow().exchange.clone();
        match (step, exchange) {
            (MeetStep::Asks, Exchange::Idle | Exchange::Asking(_)) => {
                let first = self.meet.borrow().devices.first().map(|d| d.id);
                if let Some(id) = first {
                    self.meet_peer_asks(id);
                }
            }
            (MeetStep::AsksFrom(id), Exchange::Idle | Exchange::Asking(_)) => {
                self.meet_peer_asks(id);
            }
            (MeetStep::AsksBeforeHello, Exchange::Idle | Exchange::Asking(_)) => {
                let (model, color) = MEET_HEARD[0];
                let mut meet = self.meet.borrow_mut();
                if !meet.devices.iter().any(|d| d.color == color) {
                    _ = meet.devices.push(NearbyDevice {
                        id: FIRST_MEET_HEARD,
                        model,
                        color,
                        nearness: None,
                        asks: true,
                    });
                    drop(meet);
                    self.queue(NodeEvent::MeetChanged);
                }
            }
            (MeetStep::GivesUp(id), _) => {
                if self
                    .meet
                    .borrow()
                    .devices
                    .iter()
                    .any(|d| d.id == id && d.asks)
                {
                    self.meet_note(&self.meet_gave_up, id);
                    self.meet_asks(id, false);
                }
            }
            (MeetStep::Busy, Exchange::Asking(_)) => self.meet_ask_ends(ExchangeEnd::Busy),
            (MeetStep::TimesOut, Exchange::Asking(_)) => {
                self.meet_ask_ends(ExchangeEnd::TimedOut);
            }
            (MeetStep::TimesOut, Exchange::Accepted(_) | Exchange::Comparing { .. }) => {
                self.meet_ends_or(Some(ExchangeEnd::TimedOut), Exchange::Idle);
            }
            (MeetStep::Opened, Exchange::Opening) => self.meet_session_up(),
            (MeetStep::Answers(true), Exchange::Asking(with)) => self.meet_begins(with, false),
            (MeetStep::Reveals, Exchange::Accepted(with)) => {
                self.meet_ends_or(
                    None,
                    Exchange::Comparing {
                        with,
                        code: MEET_CODE,
                        sent: false,
                    },
                );
            }
            (MeetStep::Answers(false), Exchange::Asking(_)) => {
                self.meet_ask_ends(ExchangeEnd::NotNow);
            }
            (MeetStep::Same, Exchange::Comparing { sent: true, .. }) => self.meet_exchanged(),
            (MeetStep::Same, Exchange::Comparing { sent: false, .. }) => {
                self.meet_theirs.set(true);
            }
            (MeetStep::Different, Exchange::Comparing { .. }) => {
                self.meet_ends_or(Some(ExchangeEnd::Different), Exchange::Idle);
            }
            (MeetStep::Leaves, Exchange::Asking(_)) => self.meet_ask_ends(ExchangeEnd::Left),
            (MeetStep::Leaves, Exchange::Accepted(_) | Exchange::Comparing { .. }) => {
                self.meet_ends_or(Some(ExchangeEnd::Left), Exchange::Idle);
            }
            _ => {}
        }
    }

    /// Add peer's session waits for [`MeetStep::Opened`] each time it
    /// opens, as a node's does for its key, while `deferred`.
    pub fn defer_meet_open(&self, deferred: bool) {
        self.meet_deferred.set(deferred);
    }

    /// Add peer's session cannot be set up while `fails`: it ends as
    /// [`ExchangeEnd::Failed`] with no device, as a node's does when it
    /// cannot draw a key.
    pub fn fail_meet_open(&self, fails: bool) {
        self.meet_fails.set(fails);
    }

    /// While `cut`, Jo's answer to a ping reports a way out that lost its
    /// start, before a repeater known only by its hint that the way back
    /// did not cross.
    pub fn cut_way_out(&self, cut: bool) {
        self.way_out_cut.set(cut);
    }

    /// While `quiet`, nobody is nearby: the devices listed go, and Add peer
    /// opens with none.
    pub fn meet_quiet(&self, quiet: bool) {
        self.meet_quiet.set(quiet);
        if quiet {
            let mut meet = self.meet.borrow_mut();
            if meet.devices.is_empty() {
                return;
            }
            meet.devices.clear();
            drop(meet);
            self.queue(NodeEvent::MeetChanged);
        }
    }

    /// `count` devices are heard besides the two Add peer opens with, from
    /// id 3 on (up to eight), and no others: those past `count` go out of
    /// reach. A device listed by its ask before its Hello learns how near
    /// it is.
    pub fn meet_hears(&self, count: usize) {
        let mut meet = self.meet.borrow_mut();
        if meet.exchange == Exchange::Closed {
            return;
        }
        let count = count.min(MEET_HEARD.len());
        meet.devices
            .retain(|d| d.id < FIRST_MEET_HEARD + count as NearbyId);
        for (i, &(model, color)) in MEET_HEARD.iter().enumerate().take(count) {
            let id = FIRST_MEET_HEARD + i as NearbyId;
            let nearness = Some((i % 4) as u8);
            match meet.devices.iter_mut().find(|d| d.id == id) {
                Some(early) if early.nearness.is_none() => early.nearness = nearness,
                Some(_) => {}
                None => {
                    _ = meet.devices.push(NearbyDevice {
                        id,
                        model,
                        color,
                        nearness,
                        asks: false,
                    });
                }
            }
        }
        drop(meet);
        self.queue(NodeEvent::MeetChanged);
    }

    /// The device `id` listed on Add peer goes out of reach, and leaves the list.
    pub fn meet_loses(&self, id: NearbyId) {
        self.meet.borrow_mut().devices.retain(|d| d.id != id);
        self.queue(NodeEvent::MeetChanged);
    }

    /// Lets `chat` take messages at most `limit` bytes long, as a node does
    /// when what its frames carry shrinks.
    pub fn limit_chat(&self, chat: ChatId, limit: usize) {
        if let Some(row) = self.chat_rows().iter_mut().find(|row| row.id == chat) {
            row.limit = Some(limit);
        }
        self.queue(NodeEvent::ChatChanged(chat));
    }

    /// Settles the session with forward secrecy asked of `peer`: the peer
    /// answers, or nothing comes back.
    pub fn settle_secrecy(&self, peer: PeerId, answered: bool) {
        self.sessions.borrow_mut().retain(|(p, _)| *p != peer);
        if answered {
            _ = self
                .sessions
                .borrow_mut()
                .push((peer, SecrecyStatus::Active));
        } else {
            self.note_secrecy_last(peer, SecrecyOutcome::NoResponse);
        }
        self.queue(NodeEvent::PeerChanged(peer));
    }

    /// Where the session with forward secrecy with `peer` stands.
    fn session(&self, peer: PeerId) -> SecrecyStatus {
        self.sessions
            .borrow()
            .iter()
            .find(|(p, _)| *p == peer)
            .map_or(SecrecyStatus::None, |&(_, status)| status)
    }

    fn note_secrecy_last(&self, peer: PeerId, last: SecrecyOutcome) {
        let mut kept = self.secrecy_last.borrow_mut();
        kept.retain(|(p, _)| *p != peer);
        _ = kept.push((peer, last));
    }

    /// Ends the chat of message states' session with forward secrecy, as
    /// its peer would.
    pub fn end_states_secrecy(&self) {
        self.secrecy_ended.set(true);
        self.queue(NodeEvent::ChatChanged(STATES));
    }

    /// Says that my `message` in `chat` came out as it is kept, as the
    /// node does when an acknowledgment arrives or the wait for one ends.
    pub fn settle(&self, chat: ChatId, message: MessageId) {
        self.queue(NodeEvent::Settled { chat, message });
    }

    /// The fixture's clock: the mockup's time, moved on with the board's.
    #[must_use]
    pub fn time(&self) -> u32 {
        (i64::from(STARTED + (self.now.get() / 1000) as u32) + self.set_by.get()) as u32
    }

    /// Milliseconds until the fixture's clock reaches the next minute.
    #[must_use]
    pub fn millis_to_next_minute(&self) -> u64 {
        60_000 - self.now.get() % 60_000
    }

    /// Moves the fixture on to `now` on the board's clock, in milliseconds:
    /// its clock, and what it has to do by then. An identity asked for
    /// arrives a moment after the first time it is moved on.
    pub fn advance(&self, now: u64) {
        let before = self.now.replace(now);
        for &(id, at) in self.sends.borrow().iter() {
            if STAGES
                .iter()
                .any(|after| before < at + after && at + after <= now)
                && let Some(chat) = self
                    .kept
                    .borrow()
                    .iter()
                    .find(|(_, m)| m.id == id)
                    .map(|k| k.0)
            {
                let delivered_at = at + DELIVERED_AFTER;
                let settled = before < delivered_at
                    && delivered_at <= now
                    && self
                        .message(chat, id)
                        .is_some_and(|m| m.delivery.delivered());
                self.queue(if settled {
                    NodeEvent::Settled { chat, message: id }
                } else {
                    NodeEvent::MessageChanged { chat, message: id }
                });
                // What the flood carried has taught a route.
                if settled
                    && self.flooded.borrow().contains(&id)
                    && let Some(peer) = self.chat_peer(chat)
                {
                    self.flooded_once(peer);
                    self.queue(NodeEvent::RouteChanged(peer));
                }
            }
        }
        for (peer, sent, settled) in self.pinged.borrow_mut().iter_mut() {
            if !*settled && *sent + ping_wait(*peer) <= now {
                *settled = true;
                self.queue(NodeEvent::PingSettled(*peer));
            }
        }
        let mut listed = false;
        for listing in self.listings.borrow_mut().iter_mut() {
            listed |= listing.answer(now);
        }
        if listed {
            self.queue(NodeEvent::ListingChanged);
        }
        if self.repeater_at.get().is_some_and(|at| at <= now) {
            self.repeater_at.set(None);
            self.repeater_identified.set(true);
            self.queue(NodeEvent::IdentitiesLearned);
        }
        if self.identity_asked() {
            match self.identity_at.get() {
                None => self.identity_at.set(Some(now + IDENTITY_DELAY)),
                Some(at) if at <= now => _ = self.answer_identity(),
                Some(_) => {}
            }
        }
        let due: Vec<usize, { ANSWERS.len() }> = self
            .answering
            .borrow()
            .iter()
            .filter(|&&(_, at)| at <= now)
            .map(|&(i, _)| i)
            .collect();
        if !due.is_empty() {
            self.answering.borrow_mut().retain(|&(_, at)| at > now);
            for i in due {
                let node = &ANSWERS[i];
                if self.saved_since(node.address).is_none()
                    && self.unsaved_at(node.address).is_none()
                {
                    _ = self
                        .unsaved
                        .borrow_mut()
                        .push((s(node.address), node.member()));
                }
            }
            self.queue(NodeEvent::HeardChanged);
        }
        if self.arrival_at.get().is_some_and(|at| at <= now) {
            self.arrival_at.set(None);
            if self.arrive() {
                self.pace_arrivals(now + ARRIVAL_SPACING);
            }
        }
    }

    /// When, on the board's clock, the fixture next has something to do.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64> {
        let now = self.now.get();
        let stages = self
            .sends
            .borrow()
            .iter()
            .flat_map(|&(_, at)| STAGES.map(|after| at + after))
            .filter(|&at| at > now)
            .min();
        [
            self.arrival_at.get(),
            self.identity_at.get(),
            self.repeater_at.get(),
            self.answering.borrow().iter().map(|&(_, at)| at).min(),
            self.listings
                .borrow()
                .iter()
                .filter_map(|listing| listing.asking.map(|(_, at)| at))
                .min(),
            self.pinged
                .borrow()
                .iter()
                .filter(|&&(_, _, settled)| !settled)
                .map(|&(peer, sent, _)| sent + ping_wait(peer))
                .min(),
            stages,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// How long ago my message `id` was sent, when it was sent since the
    /// fixture started.
    fn sent_ago(&self, id: MessageId) -> Option<u64> {
        let sends = self.sends.borrow();
        let &(_, at) = sends.iter().find(|(sent, _)| *sent == id)?;
        Some(self.now.get().saturating_sub(at))
    }

    /// How far my message `id`, kept as `delivery`, has got by now. Only
    /// one to a peer is kept as on its way: a group's has no
    /// acknowledgment to wait for.
    fn staged(&self, id: MessageId, delivery: Delivery) -> Delivery {
        match self.sent_ago(id) {
            Some(_) if delivery != Delivery::Sending => delivery,
            Some(ago) if ago < SENT_AFTER => Delivery::Sending,
            Some(ago) if ago < CONFIRMING_AFTER => Delivery::Sent,
            Some(ago) if ago < DELIVERED_AFTER => Delivery::Confirming,
            Some(_) if self.flooded.borrow().contains(&id) => Delivery::Flooded,
            Some(_) => Delivery::Delivered,
            None => delivery,
        }
    }

    /// The repeaters heard carrying my message `id` in `chat` by now, and
    /// how many more named none.
    fn carried(&self, chat: ChatId, id: MessageId) -> (&'static [Carrier], u16) {
        if id < FIRST_KEPT {
            return carriers(chat, (id & 0xFF) as usize);
        }
        let Some(ago) = self.sent_ago(id) else {
            return (&[], 0);
        };
        let heard = CARRIED_AFTER.iter().filter(|&&after| ago >= after).count();
        (&SENT_CARRIERS[..heard], 0)
    }

    /// The latest ping sent along a route not held: to whom, its hints,
    /// and how far it floods past the last.
    #[must_use]
    pub fn pinged_along(&self) -> Option<PingAlong> {
        self.along.borrow().clone()
    }

    /// How many repeaters the repeater at `repeater` is held to report hearing.
    fn listing_count(&self, repeater: &str) -> usize {
        self.listings
            .borrow()
            .iter()
            .find(|listing| listing.address == repeater)
            .map_or(0, FixtureListing::count)
    }

    /// The repeaters the last repeater asked to list was asked by way of, in
    /// the order they forward, when it was asked along a route.
    #[must_use]
    pub fn listing_route(&self) -> Option<Vec<[u8; 2], MAX_PATH>> {
        self.listing_route.borrow().clone()
    }

    /// The repeaters the last repeater asked who it is was asked by way
    /// of, in the order they forward.
    #[must_use]
    pub fn repeater_route(&self) -> Vec<[u8; 2], MAX_PATH> {
        self.repeater_route.borrow().clone()
    }

    /// The repeater whose listing the last repeater asked who it is came
    /// from, when it was asked by way of the route to that repeater.
    #[must_use]
    pub fn neighbor_of(&self) -> Option<String<44>> {
        self.neighbor_of.borrow().clone()
    }

    /// Answers an ask who the repeater that forwards under `hint` is, in
    /// time. Only the one repeater not known has an identity to come.
    fn identify(&self, hint: [u8; 2]) {
        if !self.repeater_identified.get()
            && self.repeater_at.get().is_none()
            && repeater_hint(BALD_KNOB.address).is_some_and(|(known, _)| known == hint)
        {
            self.repeater_at.set(Some(self.now.get() + IDENTITY_DELAY));
        }
    }

    /// The answer to a ping to `peer`: from Pat directly both ways; from Jo
    /// out by Riverbend and Ridge Runner and back by Bald Knob, not known
    /// until it is identified, and Riverbend; and from Rick, answered only
    /// on the retry and with a plain acknowledgment that says nothing of
    /// the way out, back across a repeater nobody named and Riverbend,
    /// which bridged it. Jo's way out can lose its start: see
    /// [`Store::cut_way_out`].
    fn ping_reply(&self, peer: PeerId) -> Option<PingReply> {
        use crate::model::{LostStretch, PingHop, PingRow, PingWays, Stop, Way};
        let heard = |rssi, snr| Leg::Heard(Signal { rssi, snr });
        let hint = |carrier: &Carrier| repeater_hint(carrier.address).map(|(hint, _)| hint);
        let row = |stop, out, back| PingRow { stop, out, back };
        let hop = |way, number, heard_by, leg| PingHop {
            way,
            number: Some(number),
            heard_by,
            leg,
        };
        let you = row(Stop::You, true, true);
        let them = row(Stop::Peer, true, true);
        // The way back's repeaters, the nearest first, how many more it
        // crossed unnamed, its hops, the nearest first, and how both ways
        // lay out.
        let (carriers, unnamed, legs, round_trip_ms, retried, ways): (
            &[Carrier],
            u8,
            &[Leg],
            u32,
            bool,
            PingWays,
        ) = match peer {
            // Out by Bald Knob and Riverbend, past one nobody named, and
            // back by Riverbend alone.
            2 if self.way_out_cut.get() => (
                &[RIVERBEND],
                0,
                &[heard(-97, 65), heard(-104, 38)],
                1_900,
                false,
                PingWays {
                    rows: [
                        you,
                        row(Stop::Repeater(hint(&BALD_KNOB)?), true, false),
                        row(Stop::Repeater(hint(&RIVERBEND)?), true, true),
                        them,
                    ]
                    .into_iter()
                    .collect(),
                    // The hop into Bald Knob came from the one nobody
                    // named, so is left out.
                    hops: [
                        hop(Way::Out, 3, 2, heard(-106, 30)),
                        hop(Way::Out, 4, 3, heard(-99, 70)),
                        hop(Way::Back, 1, 2, heard(-104, 38)),
                        hop(Way::Back, 2, 0, heard(-97, 65)),
                    ]
                    .into_iter()
                    .collect(),
                    out_lost: Some(LostStretch {
                        from_row: 0,
                        to_row: 1,
                        unnamed: Some(1),
                    }),
                    back_lost: None,
                    out_reported: true,
                    out_hops: Some(4),
                    back_hops: Some(2),
                },
            ),
            1 => (
                &[],
                0,
                &[Leg::Heard(DIRECT_SIGNAL)],
                400,
                false,
                PingWays {
                    rows: [you, them].into_iter().collect(),
                    hops: [
                        hop(Way::Out, 1, 1, heard(-95, 80)),
                        hop(Way::Back, 1, 0, Leg::Heard(DIRECT_SIGNAL)),
                    ]
                    .into_iter()
                    .collect(),
                    out_lost: None,
                    back_lost: None,
                    out_reported: true,
                    out_hops: Some(1),
                    back_hops: Some(1),
                },
            ),
            2 => (
                &[RIVERBEND, BALD_KNOB],
                0,
                &[heard(-97, 65), heard(-104, 38), heard(-110, -15)],
                1_400,
                false,
                PingWays {
                    rows: [
                        you,
                        row(Stop::Repeater(hint(&RIVERBEND)?), true, true),
                        row(Stop::Repeater(hint(&RIDGE_RUNNER)?), true, false),
                        row(Stop::Repeater(hint(&BALD_KNOB)?), false, true),
                        them,
                    ]
                    .into_iter()
                    .collect(),
                    hops: [
                        hop(Way::Out, 1, 1, heard(-102, 45)),
                        hop(Way::Out, 2, 2, heard(-108, 10)),
                        hop(Way::Out, 3, 4, heard(-99, 70)),
                        hop(Way::Back, 1, 3, heard(-110, -15)),
                        hop(Way::Back, 2, 1, heard(-104, 38)),
                        hop(Way::Back, 3, 0, heard(-97, 65)),
                    ]
                    .into_iter()
                    .collect(),
                    out_lost: None,
                    back_lost: None,
                    out_reported: true,
                    out_hops: Some(3),
                    back_hops: Some(3),
                },
            ),
            _ => (
                &[RIVERBEND],
                1,
                &[Leg::Bridge, heard(-101, 20)],
                2_100,
                true,
                PingWays {
                    rows: [
                        you,
                        row(Stop::Repeater(hint(&RIVERBEND)?), false, true),
                        them,
                    ]
                    .into_iter()
                    .collect(),
                    // The hop into Riverbend came from the repeater nobody
                    // named, so is left out.
                    hops: [hop(Way::Back, 3, 0, Leg::Bridge)].into_iter().collect(),
                    out_lost: None,
                    back_lost: Some(LostStretch {
                        from_row: 1,
                        to_row: 2,
                        unnamed: Some(1),
                    }),
                    out_reported: false,
                    out_hops: None,
                    back_hops: Some(3),
                },
            ),
        };
        let repeaters: Vec<Repeater, MAX_PATH> = carriers
            .iter()
            .filter_map(|carrier| self.repeater(carrier))
            .collect();
        Some(PingReply {
            round_trip_ms,
            hops: u8::try_from(repeaters.len() + 1).ok().map(|h| h + unnamed),
            repeaters,
            unnamed: Some(unnamed),
            legs: legs.iter().copied().collect(),
            flooded: false,
            retried,
            ways,
        })
    }

    /// A repeater as a message's details list it.
    fn repeater(&self, carrier: &Carrier) -> Option<Repeater> {
        let (hint, text) = repeater_hint(carrier.address)?;
        if carrier.known || self.repeater_identified.get() {
            Some(Repeater {
                hint,
                name: SharedText::new(self.heap, carrier.name)?,
                avatar: AvatarStyle::peer(
                    carrier.color,
                    &carrier.address[..4],
                    PeerShape::Triangle,
                ),
                address: Some(SharedText::new(self.heap, carrier.address)?),
            })
        } else {
            Some(Repeater {
                hint,
                name: SharedText::new(self.heap, &text)?,
                avatar: AvatarStyle::repeater_hint(&text),
                address: None,
            })
        }
    }

    /// That the route to `peer` changed, and with it their chat's header.
    fn route_changed(&self, peer: PeerId) {
        self.queue(NodeEvent::RouteChanged(peer));
        if let Some(chat) = PEERS
            .get(usize::try_from(peer).unwrap_or(usize::MAX).wrapping_sub(1))
            .and_then(|saved| saved.chat)
        {
            self.queue(NodeEvent::ChatChanged(chat));
        }
    }

    /// The route the fixture's mesh learns to `peer` on its own.
    fn ordinary_route(&self, peer: PeerId) -> PeerRoute {
        let unknown = PeerRoute {
            kind: RouteKind::Unknown,
            hops: None,
            repeaters: Vec::new(),
            unnamed: 0,
            confirmed: None,
            signal: None,
            manual: None,
        };
        let confirmed = Some(s("4 min ago"));
        match peer {
            // Pat, heard directly.
            1 => PeerRoute {
                kind: RouteKind::Direct,
                hops: Some(1),
                confirmed,
                signal: Some(DIRECT_SIGNAL),
                ..unknown
            },
            // Jo, through the repeater nearby and the one known by its hint.
            2 => PeerRoute {
                kind: RouteKind::Source,
                hops: Some(3),
                repeaters: [RIVERBEND, BALD_KNOB]
                    .iter()
                    .filter_map(|carrier| self.repeater(carrier))
                    .collect(),
                confirmed,
                ..unknown
            },
            // Rick, by flood.
            3 => PeerRoute {
                kind: RouteKind::Flood,
                hops: Some(3),
                unnamed: 2,
                confirmed,
                ..unknown
            },
            _ => unknown,
        }
    }

    /// How many of my messages to `peer` the flood has carried since their
    /// route was last held.
    fn floods_since_held(&self, peer: PeerId) -> u8 {
        self.floods
            .borrow()
            .iter()
            .find(|(id, _)| *id == peer)
            .map_or(0, |(_, floods)| *floods)
    }

    /// Counts one more message to `peer` carried by the flood.
    fn flooded_once(&self, peer: PeerId) {
        let mut floods = self.floods.borrow_mut();
        match floods.iter_mut().find(|(id, _)| *id == peer) {
            Some((_, count)) => *count = count.saturating_add(1),
            None => _ = floods.push((peer, 1)),
        }
    }

    /// The repeater on a route held by hand that `hint` names: one of the
    /// fixture's carriers, else the hint alone.
    fn held_repeater(&self, hint: [u8; 2]) -> Option<Repeater> {
        if let Some(carrier) = [RIVERBEND, BALD_KNOB, RIDGE_RUNNER]
            .iter()
            .find(|carrier| repeater_hint(carrier.address).is_some_and(|(h, _)| h == hint))
        {
            return self.repeater(carrier);
        }
        let mut text: String<8> = String::new();
        core::fmt::write(&mut text, format_args!("{}", umsh_core::RepeaterHint(hint))).ok()?;
        Some(Repeater {
            hint,
            name: SharedText::new(self.heap, &text)?,
            avatar: AvatarStyle::repeater_hint(&text),
            address: None,
        })
    }

    /// The repeaters heard carrying my message `id` in `chat`, as its
    /// caption names them.
    fn via(&self, chat: ChatId, id: MessageId) -> Option<Via> {
        let (carriers, anonymous) = self.carried(chat, id);
        let count = carriers.len() as u8 + anonymous as u8;
        (count > 0).then(|| Via {
            lead: carriers
                .first()
                .and_then(|carrier| self.repeater(carrier))
                .map(|repeater| repeater.name),
            count,
        })
    }

    /// The next message arrives at `at` on the board's clock, and each one
    /// after it a while later, while any are left.
    pub fn pace_arrivals(&self, at: u64) {
        if self.arrived.get() < ARRIVALS.len() {
            self.arrival_at.set(Some(at));
        }
    }

    /// The next message to arrive, one of those on the T-LoRa Pager
    /// mockup's wake screen, arrives now, and is kept as the newest message
    /// of its chat. Returns whether one was left to.
    pub fn arrive(&self) -> bool {
        let index = self.arrived.get();
        let Some(&(chat, from, text)) = ARRIVALS.get(index) else {
            return false;
        };
        self.arrived.set(index + 1);
        self.receive(chat, from, text);
        true
    }

    /// A message saying `text` arrives in `chat`, from the peer at its
    /// other end or, in a group, from the last of its members to speak.
    pub fn arrive_in(&self, chat: ChatId, text: &str) {
        let from = if self.is_group(chat) {
            messages(chat)
                .iter()
                .rev()
                .find(|(from, _)| matches!(from, From::Member(_)))
                .map_or(From::Member("Sam"), |&(from, _)| from)
        } else {
            From::Peer
        };
        self.receive(chat, from, text);
    }

    /// A stranger's message saying `text` opens a request, and returns it:
    /// it arrives as the node lets the first message of a request arrive.
    pub fn request_arrives(&self, text: &str) -> ChatId {
        let chat = FIRST_REQUEST + self.requests_made.get();
        self.requests_made.set(self.requests_made.get() + 1);
        let lettering = ["Rq1a", "Rq2b", "Rq3c", "Rq4d"];
        let hint = lettering[(chat - FIRST_REQUEST) as usize % lettering.len()];
        self.make_chat(
            chat,
            AvatarStyle::peer([90, 90, 90], hint, PeerShape::Circle),
            hint,
            ChatKind::Peer {
                hops: None,
                manual: false,
            },
        );
        if let Some(row) = self.chat_rows().iter_mut().find(|row| row.id == chat) {
            row.request = true;
        }
        self.receive(chat, From::Peer, text);
        chat
    }

    /// Another message saying `text` arrives in the request `chat`: as a
    /// change, since later messages in a request never call for attention.
    pub fn request_continues(&self, chat: ChatId, text: &str) {
        if self.keep(chat, From::Peer, text, None, false).is_some() {
            drop(self.touch(chat));
            self.queue(NodeEvent::ChatChanged(chat));
        }
    }

    /// The other end of `chat` reacts to the newest message sent there.
    pub fn their_reaction(&self, chat: ChatId, reaction: Reaction) -> bool {
        let Some(message) = self.latest_sent(chat) else {
            return false;
        };
        let mut theirs = self.theirs.borrow_mut();
        if theirs.is_full() {
            theirs.remove(0);
        }
        _ = theirs.push((message, reaction));
        drop(theirs);
        self.queue(NodeEvent::MessageChanged { chat, message });
        true
    }

    /// Keeps `text`, from `from`, as the newest message of `chat`, which is
    /// unread now, and announces it.
    fn receive(&self, chat: ChatId, from: From, text: &str) {
        let Some(message) = self.keep(chat, from, text, None, false) else {
            return;
        };
        if let Some(mut row) = self.touch(chat) {
            row.unread = true;
        }
        self.queue(NodeEvent::Arrived {
            chat,
            message: message.id,
        });
    }

    /// An identity has been asked for and has not yet arrived.
    #[must_use]
    pub fn identity_asked(&self) -> bool {
        self.asked.get() && !self.identified.get()
    }

    /// The identity asked for arrives now, if one was asked for, and
    /// returns whether one was.
    pub fn answer_identity(&self) -> bool {
        let answered = self.identity_asked();
        if answered {
            self.identified.set(true);
            self.identity_at.set(None);
            self.queue(NodeEvent::IdentitiesLearned);
        }
        answered
    }

    /// Limits the device to `level` under `pin`, locked, as an
    /// administrator could from elsewhere; `""` leaves it without a PIN.
    #[cfg(feature = "limits")]
    pub fn limit(&self, level: crate::model::LimitsLevel, pin: &str) {
        let mut limits = self.limits.borrow_mut();
        limits.level = level;
        limits.pin = String::try_from(pin).unwrap_or_default();
        limits.unlocked = false;
        limits.wrong = 0;
        limits.wait_until = 0;
        drop(limits);
        self.queue(NodeEvent::SettingsChanged);
    }

    /// The PIN as the device keeps it.
    #[cfg(feature = "limits")]
    #[must_use]
    pub fn limits_pin(&self) -> String<8> {
        self.limits.borrow().pin.clone()
    }

    /// How many times the device has been reset to how it left the
    /// factory.
    #[must_use]
    pub fn factory_resets(&self) -> u32 {
        self.factory_resets.get()
    }

    /// How many times the device has been restarted.
    #[must_use]
    pub fn restarts(&self) -> u32 {
        self.restarts.get()
    }

    /// The radio is set, by other means than this interface, to settings
    /// no profile has: as an attached host could set it.
    pub fn set_custom_radio(&self) {
        self.coding_rate
            .set(if self.coding_rate.get() == 8 { 7 } else { 8 });
        self.frequency_khz.set(902_125);
        self.queue(NodeEvent::SettingsChanged);
    }

    /// Takes the profile at `index`'s parameters, as the device does.
    fn adopt(&self, index: usize) -> bool {
        let Some(profile) = VETTED.get(index) else {
            return false;
        };
        self.frequency_khz.set(profile.freq_khz);
        self.bandwidth_hz.set(profile.bw_hz);
        self.spreading_factor.set(profile.sf);
        self.coding_rate.set(profile.cr_denom);
        if let Some(dbm) = profile.tx_power_dbm {
            self.transmit_power
                .set(dbm.clamp(*TRANSMIT_POWER.start(), *TRANSMIT_POWER.end()));
        }
        self.transmit_limit.set(profile.duty_limit);
        true
    }

    /// What is known of the group member `name`.
    fn card(&self, name: &str) -> Member {
        let mut member = member_card(name, self.identified.get());
        member.saved = member
            .address
            .as_ref()
            .is_some_and(|address| self.saved_peer(address).is_some());
        member
    }

    /// The member saved at `address`, while they are saved.
    fn saved_since(&self, address: &str) -> Option<PeerId> {
        let peer = self.saved.borrow().iter().find(|(a, _)| a == address)?.1.id;
        (!self.forgotten.borrow().contains(&peer)).then_some(peer)
    }

    /// The address of the peer at the other end of the direct chat `chat`.
    fn direct_address(&self, chat: ChatId) -> Option<String<44>> {
        let listed = PEERS.iter().find(|peer| peer.chat == Some(chat));
        Some(match (listed, chat) {
            (Some(peer), _) => s(peer.address),
            (None, STATES) => s(member_traits("Sam").3?),
            (None, 1) => s(RIDGE),
            (None, _) => self
                .direct
                .borrow()
                .get(chat.checked_sub(FIRST_DIRECT)? as usize)?
                .clone(),
        })
    }

    /// The address and summary of the member saved since as `peer`.
    fn saved_member(&self, peer: PeerId) -> Option<(String<44>, PeerSummary)> {
        self.saved
            .borrow()
            .iter()
            .find(|(_, summary)| summary.id == peer)
            .cloned()
    }

    /// The node kept without being saved as `peer`, while it is not saved.
    fn kept_member(&self, peer: PeerId) -> Option<(String<44>, Member)> {
        let index = peer.checked_sub(FIRST_KEPT_PEER)? as usize;
        if self.forgotten.borrow().contains(&peer) {
            return None;
        }
        let kept = self.unsaved.borrow().get(index)?.clone();
        self.saved_since(&kept.0).is_none().then_some(kept)
    }

    /// The node kept at `address` without being saved first, saved since
    /// or not.
    fn unsaved_at(&self, address: &str) -> Option<PeerId> {
        let index = self
            .unsaved
            .borrow()
            .iter()
            .position(|(a, _)| a == address)?;
        Some(FIRST_KEPT_PEER + index as PeerId)
    }

    /// The address `text` names: a node's link, or the bare address.
    fn address_in(text: &str) -> Option<&str> {
        let text = text.trim();
        let rest = text.strip_prefix("umsh:n:").unwrap_or(text);
        // The fixture's addresses are made up, so only their shape is
        // checked.
        let address = rest.split(':').next()?;
        (address.len() == umsh_core::base58::ENCODED_LEN).then_some(address)
    }

    /// What is known of the node at `address`: a saved peer, a member the
    /// fixture names, or someone known by nothing but their address.
    fn known_at(&self, address: &str) -> Member {
        if let Some((peer, saved)) = (1..)
            .zip(PEERS.iter())
            .find(|(_, saved)| saved.address == address)
        {
            return Member {
                sender: Sender {
                    name: s(saved.name),
                    avatar: AvatarStyle::peer(saved.color, saved.hint, PeerShape::Circle),
                },
                hint: s(saved.hint),
                address: Some(s(address)),
                heard: s(saved.heard),
                saved: !self.forgotten.borrow().contains(&peer),
                forwards: false,
            };
        }
        if let Some(carrier) = [RIVERBEND, BALD_KNOB]
            .into_iter()
            .find(|carrier| carrier.address == address)
        {
            return Member {
                sender: Sender {
                    name: s(carrier.name),
                    avatar: AvatarStyle::peer(carrier.color, &address[..4], PeerShape::Triangle),
                },
                hint: s(&address[..4]),
                address: Some(s(address)),
                heard: s("12m"),
                saved: false,
                forwards: true,
            };
        }
        if let Some(heard) = HEARD.iter().find(|heard| heard.address == address) {
            return Member {
                sender: Sender {
                    name: s(heard.name),
                    avatar: AvatarStyle::peer(heard.color, &address[..4], heard.shape),
                },
                hint: s(&address[..4]),
                address: Some(s(address)),
                heard: s(heard.age),
                saved: self.saved_since(address).is_some(),
                forwards: heard.shape == PeerShape::Triangle,
            };
        }
        let named = ["Sam", "Kit Moreno", "Lee Park", "Ranger Station"]
            .into_iter()
            .find(|name| member_traits(name).3 == Some(address));
        let mut member = match named {
            Some(name) => member_card(name, false),
            None => {
                let mut name = s::<24>("Member ");
                _ = name.push_str(&address[..4]);
                Member {
                    sender: Sender {
                        name: s(&name),
                        avatar: AvatarStyle::peer([90, 90, 90], &address[..4], PeerShape::Hexagon),
                    },
                    hint: s(&address[..4]),
                    address: Some(s(address)),
                    heard: String::new(),
                    saved: false,
                    forwards: false,
                }
            }
        };
        member.saved = self.saved_since(address).is_some();
        member
    }

    /// The node a message whose whole text is `text` introduces.
    fn contact_in(&self, text: &str) -> Option<Contact> {
        if !text.trim().starts_with("umsh:n:") {
            return None;
        }
        let address = Self::address_in(text)?;
        let member = self.known_at(address);
        Some(Contact {
            key: umsh_core::base58::decode(address.as_bytes()).unwrap_or_default(),
            name: SharedText::new(self.heap, &member.sender.name)?,
            avatar: member.sender.avatar,
        })
    }

    /// Whether `chat` is a group.
    fn is_group(&self, chat: ChatId) -> bool {
        self.chat_rows()
            .iter()
            .find(|row| row.id == chat)
            .is_some_and(|row| matches!(row.kind, ChatKind::Group { .. }))
    }

    /// Moves `chat` to the top, active now, and returns it.
    fn touch(&self, chat: ChatId) -> Option<RefMut<'_, ChatRow>> {
        let time = self.time();
        let mut rows = self.chat_rows();
        let index = rows.iter().position(|row| row.id == chat)?;
        let mut row = rows.remove(index);
        row.activity = time;
        _ = rows.insert(0, row);
        Some(RefMut::map(rows, |rows| &mut rows[0]))
    }

    /// The chat `index` places down the requests, when `requests`, or
    /// else down the other chats, newest first.
    fn listed_at(&self, requests: bool, index: usize) -> Option<ChatId> {
        let rows = self.chat_rows();
        let mut order: Vec<(core::cmp::Reverse<u32>, usize, ChatId), CHATS> = rows
            .iter()
            .enumerate()
            .filter(|(_, row)| row.request == requests)
            .map(|(at, row)| (core::cmp::Reverse(row.activity), at, row.id))
            .collect();
        order.sort_unstable();
        order.get(index).map(|&(.., id)| id)
    }

    /// Lists a chat made now, first.
    fn make_chat(&self, id: ChatId, avatar: AvatarStyle, name: &str, kind: ChatKind) {
        let row = ChatRow {
            id,
            avatar,
            name: cut(name),
            alias: None,
            kind,
            unread: false,
            muted: false,
            activity: self.time(),
            draft: None,
            limit: None,
            request: false,
        };
        let mut rows = self.chat_rows();
        if rows.is_full() {
            rows.pop();
        }
        _ = rows.insert(0, row);
        drop(rows);
        self.queue(NodeEvent::ChatChanged(id));
    }

    /// The chat of the group joined since as `name`, numbered the first
    /// time it is joined, and whether it is new.
    fn joined_id(&self, name: &str, access: GroupAccess) -> Option<(ChatId, bool)> {
        let mut joined = self.joined.borrow_mut();
        let (index, new) = match joined.iter().position(|(n, _)| n.as_str() == name) {
            Some(index) => (index, false),
            None => {
                joined.push((cut(name), access)).ok()?;
                (joined.len() - 1, true)
            }
        };
        Some((FIRST_JOINED + index as ChatId, new))
    }

    /// `row` as the list shows it.
    fn summary(&self, row: &ChatRow) -> ChatSummary {
        let name = row.alias.as_ref().unwrap_or(&row.name);
        let mut summary = ChatSummary::new(row.id, row.avatar.clone(), name, self.heap);
        summary.kind = row.kind;
        if let Some((_, hints, ..)) = self.chat_peer(row.id).and_then(|peer| {
            self.held
                .borrow()
                .iter()
                .find(|(id, ..)| *id == peer)
                .cloned()
        }) {
            summary.kind = ChatKind::Peer {
                hops: u8::try_from(hints.len() + 1).ok(),
                manual: true,
            };
        }
        summary.unread = row.unread;
        summary.muted = row.muted;
        summary.request = row.request;
        summary.last_activity = Some(row.activity);
        // The chat of message states holds a session with forward secrecy.
        summary.forward_secret = row.id == STATES && !self.secrecy_ended.get();
        if let Some(last) = self.last_message(row.id) {
            summary.preview(&last);
        }
        if let Some(draft) = &row.draft {
            let mut text = DraftText::new(self.heap);
            _ = text.splice(0..0, draft);
            summary.draft = EditBuffer::with_text(text);
        }
        if let Some(limit) = row.limit {
            summary.limit_draft(limit);
        }
        summary
    }

    /// The newest message of `chat`.
    fn last_message(&self, chat: ChatId) -> Option<Message> {
        self.message_at(chat, self.count(chat).checked_sub(1)?)
    }

    // ─── A chat's messages, by where they stand ──────────────────────────

    /// The long history stands in for `chat`'s own messages.
    fn is_long(&self, chat: ChatId) -> bool {
        self.long.get() && chat == LONG
    }

    /// Where `chat`'s own message `index` stands in the whole long history,
    /// counting those let go.
    fn long_index(&self, index: usize) -> usize {
        index + self.evicted.get()
    }

    /// How many of its own messages `chat` holds, before those kept since.
    fn own_count(&self, chat: ChatId) -> usize {
        if self.cleared.borrow().contains(&chat) {
            0
        } else if self.is_long(chat) {
            LONG_COUNT - self.evicted.get()
        } else {
            messages(chat).len()
        }
    }

    fn own_id(&self, chat: ChatId, index: usize) -> MessageId {
        if self.is_long(chat) {
            LONG_FIRST + self.long_index(index) as MessageId
        } else {
            mockup_id(chat, index)
        }
    }

    /// Where the message `id` stands among `chat`'s own, if it is one.
    fn own_index(&self, chat: ChatId, id: MessageId) -> Option<usize> {
        let index = if self.is_long(chat) {
            (id.checked_sub(LONG_FIRST)? as usize).checked_sub(self.evicted.get())?
        } else {
            (id & 0xFF) as usize
        };
        (index < self.own_count(chat) && self.own_id(chat, index) == id).then_some(index)
    }

    /// `chat`'s own message `index`, as the fixture keeps it.
    fn own_message(&self, chat: ChatId, index: usize) -> Option<Message> {
        if self.is_long(chat) {
            long_message(self.heap, self.long_index(index))
        } else {
            mockup_message(self.heap, chat, index, *messages(chat).get(index)?)
        }
    }

    /// What the rows beside `chat`'s own message `index` need of it, read
    /// without its text.
    fn own_neighbor(&self, chat: ChatId, index: usize) -> Option<Neighbor> {
        if self.is_long(chat) {
            let index = self.long_index(index);
            let from = long_from(index);
            return Some(Neighbor {
                direction: direction_of(from),
                sender: sender_of(from),
                presence: long_presence(index),
                time: long_time(index),
                status: false,
            });
        }
        let (from, _) = *messages(chat).get(index)?;
        Some(Neighbor {
            direction: direction_of(from),
            sender: sender_of(from),
            presence: condition(chat, index).presence,
            time: Some(mockup_time(chat, index)),
            status: false,
        })
    }

    /// How many messages `chat` holds: its own, then those kept since.
    fn count(&self, chat: ChatId) -> usize {
        let kept = self.kept.borrow();
        self.own_count(chat) + kept.iter().filter(|(c, _)| *c == chat).count()
    }

    /// The message kept since the fixture started that stands `at` among
    /// those of `chat`.
    fn kept_at<T>(&self, chat: ChatId, at: usize, read: impl FnOnce(&Message) -> T) -> Option<T> {
        let kept = self.kept.borrow();
        let at = at.checked_sub(self.own_count(chat))?;
        let (_, message) = kept.iter().filter(|(c, _)| *c == chat).nth(at)?;
        Some(read(message))
    }

    fn id_at(&self, chat: ChatId, at: usize) -> Option<MessageId> {
        if at < self.own_count(chat) {
            Some(self.own_id(chat, at))
        } else {
            self.kept_at(chat, at, |message| message.id)
        }
    }

    /// The message standing `at` among `chat`'s, as it is now.
    fn message_at(&self, chat: ChatId, at: usize) -> Option<Message> {
        let mut message = if at < self.own_count(chat) {
            self.own_message(chat, at)?
        } else {
            self.kept_at(chat, at, Message::clone)?
        };
        self.overlay(chat, &mut message);
        Some(message)
    }

    /// What the rows beside the message standing `at` among `chat`'s need
    /// of it, as it is now.
    fn neighbor_at(&self, chat: ChatId, at: usize) -> Option<Neighbor> {
        let mut neighbor = if at < self.own_count(chat) {
            self.own_neighbor(chat, at)?
        } else {
            self.kept_at(chat, at, |message| Neighbor {
                direction: message.direction,
                sender: message.sender.clone(),
                presence: message.presence,
                time: message.time,
                status: message.status.is_some(),
            })?
        };
        if self.identified.get()
            && let Some(sender) = neighbor.sender.as_mut().filter(|s| s.name == UNIDENTIFIED)
        {
            *sender = self.card(UNIDENTIFIED).sender;
        }
        Some(neighbor)
    }

    /// How the message standing `at` among `chat`'s fared, as it is now.
    fn delivery_at(&self, chat: ChatId, at: usize) -> Option<(Direction, Delivery)> {
        let (id, direction, delivery) = if at < self.own_count(chat) {
            let neighbor = self.own_neighbor(chat, at)?;
            let delivery = if self.is_long(chat) {
                Delivery::Delivered
            } else {
                delivery(chat, at)
            };
            (self.own_id(chat, at), neighbor.direction, delivery)
        } else {
            self.kept_at(chat, at, |message| {
                (message.id, message.direction, message.delivery)
            })?
        };
        let delivery = if self.retried.borrow().contains(&id) {
            Delivery::Sending
        } else {
            self.staged(id, delivery)
        };
        Some((direction, delivery))
    }

    /// Where the row `row` of `chat` starts among its messages: a message
    /// each, except that a run of messages on their way again is one row.
    fn row_start(&self, chat: ChatId, row: usize) -> Option<usize> {
        self.with_row_starts(chat, |starts| starts.get(row).map(|&at| usize::from(at)))
    }

    fn with_row_starts<T>(&self, chat: ChatId, read: impl FnOnce(&[u16]) -> T) -> T {
        let count = self.count(chat);
        let mut kept = self.row_starts.borrow_mut();
        // What a message is never changes once kept: only their number.
        let (_, _, starts) = match &mut *kept {
            Some(starts) if starts.0 == chat && starts.1 == count => starts,
            kept => {
                let mut starts = Vec::new();
                let mut pending = false;
                for at in 0..count {
                    let follows = pending;
                    pending = self
                        .neighbor_at(chat, at)
                        .is_some_and(|n| n.presence == Presence::PendingRepair);
                    if !(pending && follows) {
                        _ = starts.push(at as u16);
                    }
                }
                kept.insert((chat, count, starts))
            }
        };
        read(starts)
    }

    /// Applies to `message` in `chat` what has happened to it since the
    /// fixture started: how far it got, my reaction, a retry, and its
    /// sender identified.
    fn overlay(&self, chat: ChatId, message: &mut Message) {
        if message.direction == Direction::Outbound {
            message.delivery = self.staged(message.id, message.delivery);
            message.via = self.via(chat, message.id);
        }
        if let Some(&(_, reaction)) = self.mine.borrow().iter().find(|(id, _)| *id == message.id) {
            message.set_my_reaction(Some(reaction), chat == STATES);
        }
        for &(_, reaction) in self
            .theirs
            .borrow()
            .iter()
            .filter(|(id, _)| *id == message.id)
        {
            _ = message.reactions.push(Reacted {
                reaction,
                count: 1,
                mine: false,
                forward_secret: false,
            });
        }
        if self.retried.borrow().contains(&message.id) {
            message.delivery = Delivery::Sending;
        }
        if self.repairs.borrow().contains(&message.id) {
            if message.presence == Presence::Missing {
                message.presence = Presence::PendingRepair;
            }
            // Missing parts asked for are awaited again.
            if let Some(parts) = &mut message.parts {
                parts.coming = true;
                parts.askable = false;
            }
        }
        if self.without_secrecy.borrow().contains(&message.id) {
            message.forward_secret = false;
        }
        if let Some((_, text)) = self
            .edited
            .borrow()
            .iter()
            .find(|(id, _)| *id == message.id)
        {
            message.text = text.clone();
            message.edited = true;
        }
        if self.deleted.borrow().contains(&message.id) {
            message.deleted = true;
        }
        if self.identified.get()
            && let Some(sender) = message.sender.as_mut().filter(|s| s.name == UNIDENTIFIED)
        {
            *sender = self.card(UNIDENTIFIED).sender;
        }
    }

    /// Keeps `text`, from `from`, in reply to `reply_to`, as the newest
    /// message of `chat`.
    fn keep(
        &self,
        chat: ChatId,
        from: From,
        text: &str,
        reply_to: Option<MessageId>,
        forward_secret: bool,
    ) -> Option<Message> {
        let reply = match reply_to {
            Some(id) => {
                let quoted = self.message(chat, id)?;
                let chat_name = self.chat(chat).map(|chat| chat.name).unwrap_or_default();
                quote_of(self.heap, &quoted, &chat_name)
            }
            None => None,
        };
        // What the node does with a status message, as far as its screens
        // can tell.
        let (status, text) = match text.strip_prefix("/me ") {
            Some(words) if reply_to.is_none() => {
                let name = match from {
                    From::Me => s("Robin"),
                    From::Peer => self.chat(chat).map(|chat| chat.name).unwrap_or_default(),
                    From::Member(name) => s(name),
                };
                (SharedText::new(self.heap, &name), words)
            }
            _ => (None, text),
        };
        let message = Message {
            id: self.next.get(),
            direction: match from {
                From::Me => Direction::Outbound,
                From::Peer | From::Member(_) => Direction::Inbound,
            },
            sender: match from {
                From::Member(name) => Some(member(name)),
                From::Me | From::Peer => None,
            },
            status,
            text: SharedText::new(self.heap, text)?,
            delivery: match from {
                // A group's sends have no acknowledgment to wait for.
                From::Me if self.is_group(chat) => Delivery::Sent,
                From::Me => Delivery::Sending,
                From::Peer | From::Member(_) => Delivery::Delivered,
            },
            reactions: Reactions::new(),
            card: self.contact_in(text).map(Card::Contact),
            reply,
            unknown_original: false,
            time: Some(self.time()),
            presence: Presence::Present,
            edited: false,
            deleted: false,
            late: false,
            forward_secret,
            parts: None,
            via: None,
        };
        self.next.set(message.id + 1);
        let mut kept = self.kept.borrow_mut();
        if kept.is_full() {
            kept.remove(0);
        }
        _ = kept.push((chat, message.clone()));
        Some(message)
    }

    /// Sets a setting with `set`, which says whether it was taken, and
    /// announces the outcome.
    fn setting(&self, setting: Setting, set: impl FnOnce() -> bool) {
        self.queue(if set() {
            NodeEvent::SettingsChanged
        } else {
            NodeEvent::SettingRefused(setting)
        });
    }
}

impl core::fmt::Debug for Store {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Store")
            .field("kept", &self.kept)
            .field("arrived", &self.arrived)
            .field("mine", &self.mine)
            .field("theirs", &self.theirs)
            .field("retried", &self.retried)
            .field("next", &self.next)
            .field("events", &self.events)
            .finish_non_exhaustive()
    }
}

/// Wrong PINs entered before each further one waits.
#[cfg(feature = "limits")]
const FREE_TRIES: u8 = 5;
/// The first wait, which doubles with each wrong PIN after it, up to the
/// longest.
#[cfg(feature = "limits")]
const FIRST_WAIT_S: u32 = 30;
#[cfg(feature = "limits")]
const LONGEST_WAIT_S: u32 = 3600;

/// How the fixture device's own interface is limited.
#[cfg(feature = "limits")]
#[derive(Debug)]
struct FixtureLimits {
    level: crate::model::LimitsLevel,
    pin: String<8>,
    unlocked: bool,
    /// Wrong PINs since the last right one.
    wrong: u8,
    /// Until when, on the board's clock, no PIN is checked.
    wait_until: u64,
    /// What the PIN last entered came to, until taken.
    outcome: Option<crate::model::Unlock>,
    admins: Vec<String<44>, 8>,
    /// The peer an exchange in person admitted, which may be saved once
    /// while the peers are limited.
    admitted: Option<String<44>>,
    /// The Meet open, or last closed, completed an exchange: closing it
    /// leaves the peer it admitted.
    met: bool,
}

#[cfg(feature = "limits")]
impl FixtureLimits {
    const fn new() -> Self {
        Self {
            level: crate::model::LimitsLevel::Off,
            pin: String::new(),
            unlocked: false,
            wrong: 0,
            wait_until: 0,
            outcome: None,
            admins: Vec::new(),
            admitted: None,
            met: false,
        }
    }

    fn view(&self) -> crate::model::Limits {
        crate::model::Limits {
            level: self.level,
            pin_set: !self.pin.is_empty(),
            unlocked: self.unlocked,
        }
    }

    /// Whether changing the device's settings needs the PIN now.
    fn locked(&self) -> bool {
        self.view().covers(crate::model::LimitsLevel::Settings)
    }

    /// Seconds until a PIN is checked again, at `now` on the board's clock.
    fn wait(&self, now: u64) -> u32 {
        u32::try_from(self.wait_until.saturating_sub(now).div_ceil(1000)).unwrap_or(u32::MAX)
    }
}

impl Node for Store {
    fn next_event(&self) -> Option<NodeEvent> {
        self.events.borrow_mut().pop()
    }

    fn chats(&self, into: &mut Chats) {
        for chat in (0..MAX_CHATS).map_while(|index| self.chat_at(index)) {
            into.extend(self.chat(chat));
        }
    }

    fn chat(&self, chat: ChatId) -> Option<ChatSummary> {
        let rows = self.chat_rows();
        let row = rows.iter().find(|row| row.id == chat)?;
        Some(self.summary(row))
    }

    fn chat_count(&self) -> usize {
        self.chat_rows().iter().filter(|row| !row.request).count()
    }

    fn chat_at(&self, index: usize) -> Option<ChatId> {
        self.listed_at(false, index)
    }

    fn request_count(&self) -> usize {
        self.chat_rows().iter().filter(|row| row.request).count()
    }

    fn request_at(&self, index: usize) -> Option<ChatId> {
        self.listed_at(true, index)
    }

    fn accept_chat(&self, chat: ChatId) {
        let mut rows = self.chat_rows();
        let Some(row) = rows.iter_mut().find(|row| row.id == chat && row.request) else {
            return;
        };
        row.request = false;
        drop(rows);
        self.queue(NodeEvent::ChatChanged(chat));
    }

    fn decline_chat(&self, chat: ChatId) {
        if self
            .chat_rows()
            .iter()
            .any(|row| row.id == chat && row.request)
        {
            self.delete_chat(chat);
        }
    }

    fn unread_chats(&self) -> usize {
        let rows = self.chat_rows();
        rows.iter()
            .filter(|row| !row.request && self.summary(row).unread)
            .count()
    }

    fn group_chats(&self, into: &mut GroupChats) {
        for row in self.chat_rows().iter() {
            if matches!(self.summary(row).kind, ChatKind::Group { .. })
                && into.push(row.id).is_err()
            {
                break;
            }
        }
    }

    fn sort_peers(&self) {
        *self.peer_order.borrow_mut() = self.peer_rows().iter().map(|peer| peer.id).collect();
        let mut unsaved = self.unsaved.borrow_mut();
        if unsaved.is_empty() {
            for node in &LISTED {
                _ = unsaved.push((s(node.address), node.member()));
            }
        }
        drop(unsaved);
        let mut heard: Vec<(u32, PeerId), UNSAVED> = (0..UNSAVED)
            .map(|i| FIRST_KEPT_PEER + i as PeerId)
            .filter_map(|peer| {
                let (_, member) = self.kept_member(peer)?;
                let ago = heard_seconds(&member.heard)?;
                (ago <= 24 * 60 * 60).then_some((ago, peer))
            })
            .collect();
        heard.sort_unstable();
        *self.heard_order.borrow_mut() = heard.iter().map(|&(_, peer)| peer).collect();
    }

    fn heard_count(&self) -> usize {
        self.heard_order.borrow().len()
    }

    fn heard_at(&self, index: usize) -> Option<PeerId> {
        self.heard_order.borrow().get(index).copied()
    }

    fn discover(&self, filter: DiscoverFilter) -> bool {
        if self.discovery_wait().is_some() {
            return false;
        }
        let now = self.now.get();
        self.discovery.set(Some((now, filter)));
        let mut answering = self.answering.borrow_mut();
        answering.clear();
        let asked = ANSWERS
            .iter()
            .enumerate()
            .filter(|(_, node)| filter == DiscoverFilter::All || node.role == filter);
        for (at, (i, _)) in (1..).zip(asked) {
            _ = answering.push((i, now + ANSWER_DELAY * at));
        }
        drop(answering);
        self.queue(NodeEvent::HeardChanged);
        true
    }

    fn discovery_wait(&self) -> Option<u16> {
        let (asked, _) = self.discovery.get()?;
        let left = (asked + DISCOVERY_WAIT_MS).checked_sub(self.now.get())?;
        (left > 0).then(|| left.div_ceil(1_000) as u16)
    }

    fn peer_count(&self) -> usize {
        self.peer_order.borrow().len()
    }

    fn peer_at(&self, index: usize) -> Option<PeerId> {
        self.peer_order.borrow().get(index).copied()
    }

    fn peer(&self, peer: PeerId) -> Option<PeerSummary> {
        if let Some(row) = self.peer_rows().into_iter().find(|row| row.id == peer) {
            return Some(row);
        }
        let (address, member) = self.kept_member(peer)?;
        let listed = LISTED
            .iter()
            .chain(ANSWERS.iter())
            .find(|node| node.address == address.as_str());
        let answered = self.discovery_wait().is_some()
            && ANSWERS.iter().any(|node| node.address == address.as_str());
        Some(PeerSummary {
            id: peer,
            avatar: member.sender.avatar.clone(),
            name: self.alias(peer).unwrap_or_else(|| s(&member.sender.name)),
            hops: listed.map(|node| node.hops),
            signal: listed.and_then(|node| node.signal),
            heard: member.heard.clone(),
            saved: false,
            answered,
        })
    }

    fn sort_placed(&self, anchor: Option<(f32, f32)>, filters: &Filters<'_>) {
        let mut order: Vec<(u32, String<32>, u8), { PLACES.len() }> = PLACES
            .iter()
            .zip(0u8..)
            .filter_map(|(place, index)| {
                let (placed, minutes) = self.placed_at(place)?;
                filters
                    .admits(&placed.name, Some(minutes), placed.saved)
                    .then(|| {
                        let far = anchor.map_or(0, |a| meters_between(a, placed.position));
                        (far, placed.name, index)
                    })
            })
            .collect();
        order.sort_unstable();
        let order: Vec<u8, MAX_PLACED> = order
            .iter()
            .take(MAX_PLACED)
            .map(|&(.., index)| index)
            .collect();
        let mut held = self.placed_order.borrow_mut();
        if *held != order {
            *held = order;
            self.placed_generation
                .set(self.placed_generation.get().wrapping_add(1));
        }
    }

    fn placed_count(&self) -> usize {
        self.placed_order.borrow().len()
    }

    fn placed(&self, index: usize) -> Option<Placed> {
        let at = *self.placed_order.borrow().get(index)?;
        self.placed_at(&PLACES[usize::from(at)])
            .map(|(placed, _)| placed)
    }

    fn placed_generation(&self) -> u32 {
        self.placed_generation.get()
    }

    fn latest_place(&self) -> Option<Placed> {
        PLACES
            .iter()
            .filter_map(|place| self.placed_at(place))
            .min_by_key(|(_, minutes)| *minutes)
            .map(|(placed, _)| placed)
    }

    fn locate(&self, id: &PlaceId) -> Option<Placed> {
        PLACES
            .iter()
            .filter_map(|place| self.placed_at(place))
            .map(|(placed, _)| placed)
            .find(|placed| placed.id == *id)
    }

    fn message(&self, chat: ChatId, message: MessageId) -> Option<Message> {
        let mut found = if message >= FIRST_KEPT {
            let kept = self.kept.borrow();
            kept.iter()
                .find(|(c, m)| *c == chat && m.id == message)
                .map(|(_, m)| m.clone())?
        } else {
            self.own_message(chat, self.own_index(chat, message)?)?
        };
        self.overlay(chat, &mut found);
        Some(found)
    }

    fn rows(&self, chat: ChatId) -> usize {
        self.with_row_starts(chat, <[u16]>::len)
    }

    fn row_id(&self, chat: ChatId, row: usize) -> Option<MessageId> {
        self.id_at(chat, self.row_start(chat, row)?)
    }

    fn row_message(&self, chat: ChatId, row: usize) -> Option<Message> {
        self.message_at(chat, self.row_start(chat, row)?)
    }

    fn neighbor(&self, chat: ChatId, row: usize) -> Option<Neighbor> {
        self.neighbor_at(chat, self.row_start(chat, row)?)
    }

    fn latest_sent(&self, chat: ChatId) -> Option<MessageId> {
        (0..self.count(chat)).rev().find_map(|at| {
            let (direction, _) = self.delivery_at(chat, at)?;
            (direction == Direction::Outbound)
                .then(|| self.id_at(chat, at))
                .flatten()
        })
    }

    fn time_before(&self, chat: ChatId, row: usize) -> Option<u32> {
        let at = self.row_start(chat, row)?;
        (0..at)
            .rev()
            .find_map(|at| self.neighbor_at(chat, at).and_then(|n| n.time))
    }

    fn opened(&self, chat: ChatId) {
        if let Some(row) = self.chat_rows().iter_mut().find(|row| row.id == chat) {
            row.unread = false;
        }
    }

    fn recent_picks(&self) -> RecentText {
        self.picks.borrow().clone()
    }

    fn keep_recent_picks(&self, picks: &str) {
        *self.picks.borrow_mut() = RecentText::try_from(picks).unwrap_or_default();
    }

    fn save_draft(&self, chat: ChatId, text: &str) {
        let draft = (!text.trim().is_empty())
            .then(|| SharedText::new(self.heap, text))
            .flatten();
        if let Some(row) = self.chat_rows().iter_mut().find(|row| row.id == chat) {
            row.draft = draft;
        }
    }

    fn send(
        &self,
        chat: ChatId,
        text: &str,
        reply_to: Option<MessageId>,
        forward_secret: bool,
    ) -> Option<Message> {
        let message = self.keep(chat, From::Me, text, reply_to, forward_secret)?;
        let mut sends = self.sends.borrow_mut();
        if sends.is_full() {
            sends.remove(0);
        }
        _ = sends.push((message.id, self.now.get()));
        drop(sends);
        if self
            .chat_peer(chat)
            .is_some_and(|peer| self.held.borrow().iter().any(|(id, ..)| *id == peer))
        {
            let mut flooded = self.flooded.borrow_mut();
            if flooded.is_full() {
                flooded.remove(0);
            }
            _ = flooded.push(message.id);
        }
        if let Some(mut row) = self.touch(chat) {
            row.draft = None;
        }
        self.queue(NodeEvent::ChatChanged(chat));
        Some(message)
    }

    fn react(&self, chat: ChatId, message: MessageId, reaction: Option<Reaction>) {
        let mut mine = self.mine.borrow_mut();
        mine.retain(|(id, _)| *id != message);
        if let Some(reaction) = reaction {
            if mine.is_full() {
                mine.remove(0);
            }
            _ = mine.push((message, reaction));
        }
        drop(mine);
        self.queue(NodeEvent::MessageChanged { chat, message });
    }

    fn retry(&self, chat: ChatId, message: MessageId) -> bool {
        let mut retried = self.retried.borrow_mut();
        if !retried.contains(&message) {
            if retried.is_full() {
                retried.remove(0);
            }
            _ = retried.push(message);
        }
        drop(retried);
        self.queue(NodeEvent::MessageChanged { chat, message });
        true
    }

    fn request_repair(&self, chat: ChatId, message: MessageId) -> bool {
        let mut repairs = self.repairs.borrow_mut();
        if !repairs.contains(&message) {
            if repairs.is_full() {
                repairs.remove(0);
            }
            _ = repairs.push(message);
        }
        drop(repairs);
        self.queue(NodeEvent::MessageChanged { chat, message });
        true
    }

    fn repairable(&self, chat: ChatId, message: MessageId) -> bool {
        self.message(chat, message)
            .and_then(|found| found.parts)
            .is_some_and(|parts| parts.askable)
    }

    fn revisable(&self, chat: ChatId, message: MessageId) -> Revisable {
        let Some(found) = self.message(chat, message) else {
            return Revisable::default();
        };
        if found.direction != Direction::Outbound
            || found.deleted
            || found.presence != Presence::Present
        {
            return Revisable::default();
        }
        Revisable {
            edit: found
                .time
                .is_some_and(|then| self.time().saturating_sub(then) <= 4 * 60 * 60),
            delete: true,
        }
    }

    fn edit_message(&self, chat: ChatId, message: MessageId, text: &str, _: bool) -> bool {
        let Some(found) = self.message(chat, message) else {
            return false;
        };
        if !self.revisable(chat, message).edit || text.trim().is_empty() || &*found.text == text {
            return false;
        }
        let Some(text) = SharedText::new(self.heap, text) else {
            return false;
        };
        let mut edited = self.edited.borrow_mut();
        edited.retain(|(id, _)| *id != message);
        if edited.is_full() {
            edited.remove(0);
        }
        _ = edited.push((message, text));
        drop(edited);
        self.queue(NodeEvent::MessageChanged { chat, message });
        true
    }

    fn delete_message(&self, chat: ChatId, message: MessageId) {
        let mut deleted = self.deleted.borrow_mut();
        if !deleted.contains(&message) {
            if deleted.is_full() {
                deleted.remove(0);
            }
            _ = deleted.push(message);
        }
        drop(deleted);
        self.queue(NodeEvent::MessageChanged { chat, message });
    }

    fn retry_without_secrecy(&self, chat: ChatId, message: MessageId) -> bool {
        let mut without = self.without_secrecy.borrow_mut();
        if !without.contains(&message) {
            if without.is_full() {
                without.remove(0);
            }
            _ = without.push(message);
        }
        drop(without);
        self.retry(chat, message)
    }

    fn member(&self, chat: ChatId, message: MessageId) -> Option<Member> {
        let name = if message >= FIRST_KEPT {
            let kept = self.kept.borrow();
            let (_, kept) = kept.iter().find(|(_, m)| m.id == message)?;
            kept.sender.as_ref()?.name.clone()
        } else {
            let index = self.own_index(chat, message)?;
            self.own_neighbor(chat, index)?.sender?.name
        };
        Some(self.card(&name))
    }

    fn request_identity(&self, _chat: ChatId, _message: MessageId) {
        // Only the unidentified member has an identity to come.
        self.asked.set(true);
    }

    fn identify_repeater(&self, hint: [u8; 2], before: &[[u8; 2]]) {
        *self.repeater_route.borrow_mut() = before.iter().copied().collect();
        *self.neighbor_of.borrow_mut() = None;
        self.identify(hint);
    }

    fn identify_neighbor(&self, repeater: &str, hint: [u8; 2]) {
        self.repeater_route.borrow_mut().clear();
        *self.neighbor_of.borrow_mut() = String::try_from(repeater).ok();
        self.identify(hint);
    }

    fn find_direct_chat(&self, address: &str) -> Option<ChatId> {
        if let Some(chat) = PEERS
            .iter()
            .find(|peer| peer.address == address)
            .and_then(|peer| peer.chat)
        {
            return Some(chat);
        }
        if address == RIDGE {
            return Some(1);
        }
        let direct = self.direct.borrow();
        let index = direct.iter().position(|a| a == address)?;
        Some(FIRST_DIRECT + index as ChatId)
    }

    fn direct_chat(&self, address: &str, name: &str, avatar: &AvatarStyle) -> Option<ChatSummary> {
        // A saved peer the fixture already has a chat with.
        if let Some(chat) = PEERS
            .iter()
            .find(|peer| peer.address == address)
            .and_then(|peer| peer.chat)
        {
            return self.chat(chat);
        }
        if address == RIDGE {
            return self.chat(1);
        }
        let mut direct = self.direct.borrow_mut();
        let chat = match direct.iter().position(|a| a == address) {
            Some(index) => FIRST_DIRECT + index as ChatId,
            None => {
                direct.push(String::try_from(address).ok()?).ok()?;
                let chat = FIRST_DIRECT + (direct.len() - 1) as ChatId;
                drop(direct);
                self.make_chat(
                    chat,
                    avatar.clone(),
                    name,
                    ChatKind::Peer {
                        hops: None,
                        manual: false,
                    },
                );
                chat
            }
        };
        self.chat(chat)
    }

    fn peer_detail(&self, peer: PeerId) -> Option<PeerDetail> {
        if self.forgotten.borrow().contains(&peer) {
            return None;
        }
        let route = self.peer_route(peer).map(|route| route_text(&route));
        // A node kept without being saved.
        if let Some((address, member)) = self.kept_member(peer) {
            return Some(PeerDetail {
                address,
                route,
                heard: s("12 min ago"),
                forward_secrecy: false,
                secrecy: None,
                forwards: member.forwards,
                alias: self.alias(peer),
                advertised: Some(s(&member.sender.name)),
                saved: false,
            });
        }
        let (address, heard, advertised) =
            match peer.checked_sub(1).and_then(|i| PEERS.get(i as usize)) {
                Some(saved) => (s(saved.address), saved.heard_long, Some(s(saved.name))),
                // A member saved since the fixture started.
                None => {
                    let (address, summary) = self.saved_member(peer)?;
                    (address, "2 min ago", Some(summary.name))
                }
            };
        Some(PeerDetail {
            address,
            route,
            heard: s(heard),
            forward_secrecy: self.secrecy.borrow().contains(&peer),
            secrecy: Some(self.session(peer)),
            forwards: false,
            alias: self.alias(peer),
            advertised,
            saved: true,
        })
    }

    fn set_peer_alias(&self, peer: PeerId, alias: Option<&str>) {
        // Naming a node kept without being saved saves it.
        if alias.is_some() && self.kept_member(peer).is_some() {
            self.save_kept_peer(peer);
        }
        let mut aliases = self.aliases.borrow_mut();
        aliases.retain(|(p, _)| *p != peer);
        if let Some(alias) = alias {
            _ = aliases.push((peer, s(alias)));
        }
        drop(aliases);
        self.queue(NodeEvent::PeerChanged(peer));
    }

    fn set_forward_secrecy(&self, peer: PeerId, on: bool) {
        let mut secrecy = self.secrecy.borrow_mut();
        secrecy.retain(|p| *p != peer);
        if on {
            _ = secrecy.push(peer);
        }
        drop(secrecy);
        self.queue(NodeEvent::PeerChanged(peer));
    }

    fn load_secrecy(&self, _peer: PeerId) {}

    fn secrecy_view(&self, peer: PeerId) -> Option<SecrecyView> {
        let status = self.session(peer);
        let last = self
            .secrecy_last
            .borrow()
            .iter()
            .find(|(p, _)| *p == peer)
            .map(|&(_, last)| last);
        Some(SecrecyView {
            status,
            ends_in: (status == SecrecyStatus::Active).then(|| s("8 hr")),
            started_here: true,
            last,
            retired: None,
        })
    }

    fn start_secrecy(&self, peer: PeerId) {
        if self.session(peer) == SecrecyStatus::None {
            _ = self
                .sessions
                .borrow_mut()
                .push((peer, SecrecyStatus::Starting));
            self.queue(NodeEvent::PeerChanged(peer));
        }
    }

    fn end_secrecy(&self, peer: PeerId) {
        if self.session(peer) == SecrecyStatus::Active {
            self.note_secrecy_last(peer, SecrecyOutcome::EndedHere);
        }
        self.sessions.borrow_mut().retain(|(p, _)| *p != peer);
        self.queue(NodeEvent::PeerChanged(peer));
    }

    fn ping(&self, peer: PeerId) {
        *self.along.borrow_mut() = None;
        let mut pinged = self.pinged.borrow_mut();
        pinged.retain(|(p, _, _)| *p != peer);
        _ = pinged.push((peer, self.now.get(), false));
    }

    fn ping_along(&self, peer: PeerId, hints: &[[u8; 2]], flood_hops: u8) {
        self.ping(peer);
        let hints = hints.iter().copied().take(MAX_PATH).collect();
        *self.along.borrow_mut() = Some((peer, hints, flood_hops));
    }

    fn repeater(&self, hint: [u8; 2]) -> Option<Repeater> {
        self.held_repeater(hint)
    }

    fn listing(&self, address: &str) -> Option<Listing> {
        let listings = self.listings.borrow();
        let listing = listings.iter().find(|listing| listing.address == address)?;
        let count = listing.count();
        let lists = lists_of(address);
        let answered = !lists.is_empty() && listing.pages > 0;
        Some(Listing {
            count: count as u8,
            total: answered.then_some(lists.len() as u8),
            more: answered && count < lists.len(),
            read_ms_ago: listing.read_at.map(|at| self.now.get().saturating_sub(at)),
            asking: listing.asking.map(|(more, _)| {
                if more {
                    ListingAsk::More
                } else {
                    ListingAsk::Top
                }
            }),
            no_answer: listing.no_answer,
        })
    }

    fn listed(&self, address: &str, index: usize) -> Option<Listed> {
        let listings = self.listings.borrow();
        let listing = listings.iter().find(|listing| listing.address == address)?;
        if index >= listing.count() {
            return None;
        }
        let entry = lists_of(address).get(index)?;
        let known = match entry.address {
            Some(address) if address != BALD_KNOB.address || self.repeater_identified.get() => {
                Some(address)
            }
            _ => None,
        };
        // A made-up address that is no key goes by the hint given it.
        let (hint, hint_text) = match entry.address.and_then(repeater_hint) {
            Some(read) => read,
            None => {
                let mut text = String::new();
                core::fmt::write(
                    &mut text,
                    format_args!("{}", umsh_core::RepeaterHint(entry.hint)),
                )
                .ok()?;
                (entry.hint, text)
            }
        };
        Some(match known {
            Some(address) => Listed {
                name: s(entry.name),
                avatar: AvatarStyle::peer(entry.color, &address[..4], entry.shape),
                address: Some(s(address)),
                hint,
                signal: entry.signal,
                heard_min: Some(entry.heard_min),
                distance_m: entry.distance_m,
            },
            None => Listed {
                // Named as the repeater heard it, else by its hint.
                name: if entry.address.is_some() || entry.name.is_empty() {
                    s(&hint_text)
                } else {
                    s(entry.name)
                },
                avatar: AvatarStyle::repeater_hint(&hint_text),
                address: None,
                hint,
                signal: entry.signal,
                heard_min: Some(entry.heard_min),
                distance_m: entry.distance_m,
            },
        })
    }

    fn ask_listing(&self, address: &str, more: bool, shown: &[&str], along: Option<&[[u8; 2]]>) {
        let now = self.now.get();
        *self.listing_route.borrow_mut() = along.map(|along| along.iter().copied().collect());
        let mut listings = self.listings.borrow_mut();
        let index = match listings
            .iter()
            .position(|listing| listing.address == address)
        {
            Some(index) => index,
            None => {
                if listings.is_full()
                    && let Some(gone) = listings
                        .iter()
                        .position(|listing| !shown.contains(&listing.address.as_str()))
                {
                    listings.remove(gone);
                }
                _ = listings.push(FixtureListing {
                    address: s(address),
                    pages: 0,
                    read_at: None,
                    asking: None,
                    no_answer: false,
                });
                listings.len() - 1
            }
        };
        let listing = &mut listings[index];
        if listing.asking.is_some() || (more && listing.count() >= lists_of(address).len()) {
            return;
        }
        let wait = match address {
            ADDRESS => HERE_DELAY,
            _ if lists_of(address).is_empty() => NO_ANSWER_AFTER,
            _ => LISTING_DELAY,
        };
        listing.asking = Some((more, now + wait));
        listing.no_answer = false;
        drop(listings);
        self.queue(NodeEvent::ListingChanged);
    }

    fn listed_place(&self, repeater: &str, node: &str) -> Option<usize> {
        let count = self.listing_count(repeater);
        lists_of(repeater)[..count]
            .iter()
            .position(|entry| entry.address == Some(node))
    }

    fn gather_known(&self, query: &str, repeater: &str, peer: &str) -> usize {
        let listed = &lists_of(repeater)[..self.listing_count(repeater)];
        let known: Vec<KnownRepeater, MAX_KNOWN> = KNOWN_REPEATERS
            .iter()
            .filter(|(carrier, _, _)| {
                carrier.address != peer
                    && !listed
                        .iter()
                        .any(|entry| entry.address == Some(carrier.address))
                    && (query.is_empty() || word_match(carrier.name, query).is_some())
            })
            .filter_map(|(carrier, shape, age)| {
                Some(KnownRepeater {
                    address: s(carrier.address),
                    name: s(carrier.name),
                    avatar: AvatarStyle::peer(carrier.color, &carrier.address[..4], *shape),
                    hint: repeater_hint(carrier.address)?.0,
                    age: s(age),
                })
            })
            .take(MAX_KNOWN)
            .collect();
        let count = known.len();
        *self.known.borrow_mut() = known;
        count
    }

    fn known_repeater(&self, index: usize) -> Option<KnownRepeater> {
        self.known.borrow().get(index).cloned()
    }

    fn hint_reads(&self, text: &str) -> Vec<HintRead, MAX_HINT_READS> {
        let mut reads = Vec::new();
        if let Ok(prefix) = umsh_core::RepeaterHint::candidates_from_base58_prefix(text) {
            for hint in core::iter::once(prefix.first).chain(prefix.second) {
                _ = reads.push(HintRead {
                    hint: hint.0,
                    hex: false,
                });
            }
        }
        if let Ok(hint) = umsh_core::RepeaterHint::from_hex(text) {
            _ = reads.push(HintRead {
                hint: hint.0,
                hex: true,
            });
        }
        reads
    }

    fn ping_view(&self, peer: PeerId) -> Option<PingView> {
        let &(_, _, settled) = self.pinged.borrow().iter().find(|(p, _, _)| *p == peer)?;
        Some(match (settled, peer) {
            (false, _) => PingView::Waiting,
            (true, SILENT_PEER) => PingView::NoReply,
            (true, _) => PingView::Reply(self.ping_reply(peer)?),
        })
    }

    fn load_route(&self, _peer: PeerId) {
        // The fixture's routes are always read.
    }

    fn peer_route(&self, peer: PeerId) -> Option<PeerRoute> {
        let unknown = PeerRoute {
            kind: RouteKind::Unknown,
            hops: None,
            repeaters: Vec::new(),
            unnamed: 0,
            confirmed: None,
            signal: None,
            manual: None,
        };
        if self.forgotten.borrow().contains(&peer) {
            return None;
        }
        if let Some((_, hints, flood_hops, hold_ms)) =
            self.held.borrow().iter().find(|(id, ..)| *id == peer)
        {
            return Some(PeerRoute {
                kind: if hints.is_empty() {
                    RouteKind::Direct
                } else {
                    RouteKind::Source
                },
                hops: u8::try_from(hints.len() + 1).ok(),
                repeaters: hints
                    .iter()
                    .filter_map(|&hint| self.held_repeater(hint))
                    .collect(),
                manual: Some(ManualRoute {
                    flood_hops: *flood_hops,
                    left: held_for(*hold_ms),
                }),
                ..unknown
            });
        }
        if self.reset.borrow().contains(&peer) {
            return Some(unknown);
        }
        Some(self.ordinary_route(peer))
    }

    fn reset_route(&self, peer: PeerId) {
        self.held.borrow_mut().retain(|(id, ..)| *id != peer);
        let mut reset = self.reset.borrow_mut();
        if !reset.contains(&peer) {
            _ = reset.push(peer);
        }
        drop(reset);
        self.route_changed(peer);
    }

    fn hold_route(&self, peer: PeerId, hints: &[[u8; 2]], flood_hops: u8, hold_ms: u32) {
        let mut held = self.held.borrow_mut();
        held.retain(|(id, ..)| *id != peer);
        let hints = hints.iter().take(MAX_PATH).copied().collect();
        _ = held.push((peer, hints, flood_hops, hold_ms));
        drop(held);
        self.reset.borrow_mut().retain(|id| *id != peer);
        // Held again, it starts over: floods counted, and the offer asked.
        self.floods.borrow_mut().retain(|(id, _)| *id != peer);
        self.kept_manual.borrow_mut().retain(|id| *id != peer);
        self.route_changed(peer);
    }

    fn learned_route(&self, peer: PeerId) -> Option<LearnedRoute> {
        if !self.held.borrow().iter().any(|(id, ..)| *id == peer)
            || self.kept_manual.borrow().contains(&peer)
            || self.floods_since_held(peer) < 2
        {
            return None;
        }
        // What the floods taught is the fixture's own route to them.
        let learned = self.ordinary_route(peer);
        Some(LearnedRoute {
            hops: learned.hops?,
            via: learned
                .repeaters
                .first()
                .map(|repeater| repeater.name.clone()),
        })
    }

    fn adopt_learned_route(&self, peer: PeerId) {
        if self.learned_route(peer).is_none() {
            return;
        }
        // The learned route is the fixture's own route to them.
        self.held.borrow_mut().retain(|(id, ..)| *id != peer);
        self.route_changed(peer);
    }

    fn keep_manual_route(&self, peer: PeerId) {
        let mut kept = self.kept_manual.borrow_mut();
        if !kept.contains(&peer) && !kept.is_full() {
            _ = kept.push(peer);
        }
    }

    fn clock(&self) -> ClockSettings {
        self.clock.get()
    }

    fn set_clock_automatic(&self, on: bool) {
        self.setting(Setting::Clock, || {
            let mut clock = self.clock.get();
            clock.automatic = Some(on);
            self.clock.set(clock);
            true
        });
    }

    fn set_time(&self, time: u32) {
        let set_by = i64::from(time) - i64::from(self.time()) + self.set_by.get();
        self.set_by.set(set_by);
        self.clock_source.set((ClockSource::Manual, self.now.get()));
        self.setting(Setting::Time, || true);
    }

    fn set_zone(&self, rule: &str) {
        self.setting(Setting::Clock, || {
            let Ok(zone) = Rule::parse(rule) else {
                return false;
            };
            let mut clock = self.clock.get();
            clock.zone = zone;
            self.clock.set(clock);
            true
        });
    }

    fn set_hour24(&self, on: bool) {
        self.setting(Setting::Clock, || {
            let mut clock = self.clock.get();
            clock.hour24 = on;
            self.clock.set(clock);
            true
        });
    }

    fn clock_source(&self) -> Option<(ClockSource, u64)> {
        Some(self.clock_source.get())
    }

    /// Saved peers' identities are what the fixture has: asking changes
    /// nothing.
    fn request_peer_identity(&self, peer: PeerId) {
        self.queue(NodeEvent::PeerChanged(peer));
    }

    fn forget_peer(&self, peer: PeerId) {
        let mut forgotten = self.forgotten.borrow_mut();
        if !forgotten.contains(&peer) {
            _ = forgotten.push(peer);
        }
        drop(forgotten);
        self.queue(NodeEvent::PeerRemoved(peer));
        // A saved peer placed is placed no longer.
        self.queue(NodeEvent::PlacesChanged);
    }

    fn chat_peer(&self, chat: ChatId) -> Option<PeerId> {
        if let Some((peer, _)) = (1..).zip(PEERS.iter()).find(|(_, p)| p.chat == Some(chat)) {
            return (!self.forgotten.borrow().contains(&peer)).then_some(peer);
        }
        // A node saved or kept since. Read without the chats, which may be
        // borrowed while their rows are made.
        let address = self.direct_address(chat)?;
        self.saved_since(&address)
            .or_else(|| self.unsaved_at(&address))
    }

    fn known_member(&self, text: &str) -> Option<Member> {
        Some(self.known_at(Self::address_in(text)?))
    }

    fn saved_peer(&self, address: &str) -> Option<PeerId> {
        let mockup = (1..)
            .zip(PEERS.iter())
            .find(|(_, saved)| saved.address == address)
            .map(|(peer, _)| peer)
            .filter(|peer| !self.forgotten.borrow().contains(peer));
        mockup.or_else(|| self.saved_since(address))
    }

    fn keep_peer(&self, address: &str) -> Option<PeerId> {
        if let Some(peer) = self
            .saved_peer(address)
            .or_else(|| self.unsaved_at(address))
        {
            return Some(peer);
        }
        // A direct chat already names them.
        let member = self
            .find_direct_chat(address)
            .and_then(|chat| self.chat_member(chat))
            .unwrap_or_else(|| self.known_at(address));
        let mut kept = self.unsaved.borrow_mut();
        kept.push((s(address), member)).ok()?;
        let peer = FIRST_KEPT_PEER + (kept.len() - 1) as PeerId;
        drop(kept);
        self.queue(NodeEvent::HeardChanged);
        Some(peer)
    }

    fn contact_uri(&self, peer: PeerId) -> Option<ContactUri> {
        let address = match peer.checked_sub(1).and_then(|i| PEERS.get(i as usize)) {
            Some(saved) => s::<44>(saved.address),
            None => match self.saved_member(peer) {
                Some((address, _)) => address,
                None => self.kept_member(peer)?.0,
            },
        };
        let mut uri = ContactUri::new();
        uri.push_str("umsh:n:").ok()?;
        uri.push_str(&address).ok()?;
        Some(uri)
    }

    fn chat_member(&self, chat: ChatId) -> Option<Member> {
        let summary = self
            .chat(chat)
            .filter(|c| matches!(c.kind, ChatKind::Peer { .. }))?;
        let address = self.direct_address(chat)?;
        let listed = PEERS.iter().find(|peer| peer.chat == Some(chat));
        Some(Member {
            sender: Sender {
                name: s(&summary.name),
                avatar: summary.avatar.clone(),
            },
            hint: s(&address[..4]),
            saved: self.saved_peer(&address).is_some(),
            address: Some(address),
            heard: s(listed.map_or("2m", |peer| peer.heard)),
            forwards: false,
        })
    }

    fn delete_chat(&self, chat: ChatId) {
        let mut rows = self.chat_rows();
        let Some(index) = rows.iter().position(|row| row.id == chat) else {
            return;
        };
        rows.remove(index);
        drop(rows);
        self.kept.borrow_mut().retain(|(kept, _)| *kept != chat);
        self.queue(NodeEvent::ChatRemoved(chat));
    }

    fn clear_chat(&self, chat: ChatId) {
        let mut rows = self.chat_rows();
        let Some(row) = rows.iter_mut().find(|row| row.id == chat) else {
            return;
        };
        row.unread = false;
        drop(rows);
        let mut cleared = self.cleared.borrow_mut();
        if !cleared.contains(&chat) {
            _ = cleared.push(chat);
        }
        drop(cleared);
        self.kept.borrow_mut().retain(|(kept, _)| *kept != chat);
        self.row_starts.replace(None);
        self.queue(NodeEvent::ChatChanged(chat));
    }

    fn message_count(&self, chat: ChatId) -> usize {
        self.count(chat)
    }

    fn rename_chat(&self, chat: ChatId, name: Option<&str>) {
        if let Some(row) = self.chat_rows().iter_mut().find(|row| row.id == chat) {
            row.alias = name.map(cut);
        }
        self.queue(NodeEvent::ChatChanged(chat));
    }

    fn set_muted(&self, chat: ChatId, muted: bool) {
        if let Some(row) = self.chat_rows().iter_mut().find(|row| row.id == chat) {
            row.muted = muted;
        }
        self.queue(NodeEvent::ChatChanged(chat));
    }

    fn leave_group(&self, chat: ChatId) {
        if self
            .chat(chat)
            .is_some_and(|c| matches!(c.kind, ChatKind::Group { .. }))
        {
            self.delete_chat(chat);
        }
    }

    fn find_heard(&self, query: &str) -> Vec<Heard, MAX_HEARD> {
        HEARD
            .iter()
            .filter(|node| word_match(node.name, query).is_some())
            .map(|node| Heard {
                address: s(node.address),
                avatar: AvatarStyle::peer(node.color, &node.address[..4], node.shape),
                name: s(node.name),
                distance: s(node.distance),
                age: s(node.age),
            })
            .take(MAX_HEARD)
            .collect()
    }

    fn address(&self) -> String<44> {
        s(ADDRESS)
    }

    fn read_contact(&self) {}

    fn share_uri(&self, what: Shareable) -> Option<ShareUri> {
        match what {
            Shareable::Identity => {
                let mut uri = ShareUri::new();
                core::fmt::write(&mut uri, format_args!("umsh:n:{ADDRESS}")).ok()?;
                Some(uri)
            }
            Shareable::Peer(peer) => self.contact_uri(peer),
            Shareable::Group(2) => private_uri(TRAIL_CREW_KEY, "Trail Crew"),
            Shareable::Group(4) => ShareUri::try_from("umsh:gs:public").ok(),
            Shareable::Group(6) => ShareUri::try_from("umsh:gs:emergency").ok(),
            Shareable::Group(chat) => {
                let index = chat.checked_sub(FIRST_JOINED)? as usize;
                let joined = self.joined.borrow();
                let (name, access) = joined.get(index)?;
                match access {
                    GroupAccess::Private => private_uri(JOINED_KEY, name),
                    _ => {
                        let mut uri = ShareUri::new();
                        core::fmt::write(&mut uri, format_args!("umsh:gs:")).ok()?;
                        push_encoded(&mut uri, &folded(name))?;
                        Some(uri)
                    }
                }
            }
        }
    }

    fn avatar(&self) -> AvatarStyle {
        AvatarStyle::peer([150, 156, 166], &ADDRESS[..4], PeerShape::Circle)
    }

    fn device_name(&self) -> String<24> {
        self.name.borrow().clone().unwrap_or_else(|| s("Juniper"))
    }

    fn set_name(&self, name: &str) {
        self.setting(Setting::Name, || {
            *self.name.borrow_mut() = Some(cut(name));
            true
        });
    }

    fn share_location(&self) -> Option<bool> {
        Some(self.share_location.get())
    }

    fn set_share_location(&self, on: bool) {
        self.setting(Setting::ShareLocation, || {
            self.share_location.set(on);
            true
        });
    }

    fn refuse_strangers(&self) -> Option<bool> {
        Some(self.refuse_strangers.get())
    }

    #[cfg(feature = "limits")]
    fn limits(&self) -> Option<crate::model::Limits> {
        Some(self.limits.borrow().view())
    }

    #[cfg(feature = "limits")]
    fn set_limits(&self, level: crate::model::LimitsLevel) {
        self.setting(Setting::Limits, || {
            let mut limits = self.limits.borrow_mut();
            let refused = limits.locked()
                || (level != crate::model::LimitsLevel::Off && limits.pin.is_empty());
            if !refused {
                limits.level = level;
            }
            !refused
        });
    }

    #[cfg(feature = "limits")]
    fn set_limits_pin(&self, pin: &str) {
        self.setting(Setting::LimitsPin, || {
            let mut limits = self.limits.borrow_mut();
            let valid = pin.is_empty()
                || ((4..=8).contains(&pin.len()) && pin.bytes().all(|b| b.is_ascii_digit()));
            if limits.locked() || !valid {
                return false;
            }
            limits.pin = String::try_from(pin).unwrap_or_default();
            // Without a PIN, nothing is limited.
            if pin.is_empty() {
                limits.level = crate::model::LimitsLevel::Off;
            }
            true
        });
    }

    /// Answered as the device's would be: later, by an event.
    #[cfg(feature = "limits")]
    fn unlock(&self, pin: &str) -> Option<crate::model::Unlock> {
        use crate::model::Unlock;
        let now = self.now.get();
        let mut limits = self.limits.borrow_mut();
        let wait = limits.wait(now);
        // Nothing limited, nothing to lift.
        let outcome = if limits.level == crate::model::LimitsLevel::Off {
            Unlock::Ok
        } else if wait > 0 {
            Unlock::Wait(wait)
        } else if !limits.pin.is_empty() && limits.pin == pin {
            limits.wrong = 0;
            limits.unlocked = true;
            Unlock::Ok
        } else {
            limits.wrong = limits.wrong.saturating_add(1);
            if let Some(past) = limits.wrong.checked_sub(FREE_TRIES) {
                let wait = FIRST_WAIT_S
                    .checked_shl(u32::from(past))
                    .unwrap_or(LONGEST_WAIT_S)
                    .min(LONGEST_WAIT_S);
                limits.wait_until = now + u64::from(wait) * 1000;
            }
            Unlock::Wrong
        };
        limits.outcome = Some(outcome);
        drop(limits);
        self.queue(NodeEvent::SettingsChanged);
        None
    }

    #[cfg(feature = "limits")]
    fn unlock_outcome(&self) -> Option<crate::model::Unlock> {
        self.limits.borrow_mut().outcome.take()
    }

    #[cfg(feature = "limits")]
    fn unlock_wait(&self) -> u32 {
        self.limits.borrow().wait(self.now.get())
    }

    #[cfg(feature = "limits")]
    fn relock(&self) {
        let mut limits = self.limits.borrow_mut();
        limits.admitted = None;
        if limits.unlocked {
            limits.unlocked = false;
            drop(limits);
            self.queue(NodeEvent::SettingsChanged);
        }
    }

    #[cfg(feature = "limits")]
    fn can_reach(&self, peer: PeerId) -> bool {
        !self
            .limits
            .borrow()
            .view()
            .covers(crate::model::LimitsLevel::Supervised)
            || self.peer_detail(peer).is_some_and(|detail| detail.saved)
    }

    #[cfg(feature = "limits")]
    fn admin_count(&self) -> usize {
        self.limits.borrow().admins.len()
    }

    #[cfg(feature = "limits")]
    fn admin_at(&self, index: usize) -> Option<crate::model::Administrator> {
        let address = self.limits.borrow().admins.get(index)?.clone();
        let peer = self.saved_peer(&address);
        Some(crate::model::Administrator { address, peer })
    }

    #[cfg(feature = "limits")]
    fn add_admin(&self, peer: PeerId) {
        let address = self.peer_detail(peer).filter(|detail| detail.saved);
        self.setting(Setting::Administrators, || {
            let mut limits = self.limits.borrow_mut();
            let Some(detail) = address else {
                return false;
            };
            if limits.locked() {
                return false;
            }
            if !limits.admins.contains(&detail.address) {
                return limits.admins.push(detail.address).is_ok();
            }
            true
        });
    }

    #[cfg(feature = "limits")]
    fn remove_admin(&self, address: &str) {
        self.setting(Setting::Administrators, || {
            let mut limits = self.limits.borrow_mut();
            if limits.locked() {
                return false;
            }
            limits.admins.retain(|admin| admin != address);
            true
        });
    }

    fn set_refuse_strangers(&self, on: bool) {
        self.setting(Setting::RefuseStrangers, || {
            self.refuse_strangers.set(on);
            true
        });
    }

    fn profile_count(&self) -> usize {
        VETTED.len()
    }

    fn profile(&self, index: usize) -> Option<&'static str> {
        VETTED.get(index).map(|profile| profile.name)
    }

    fn set_profile(&self, index: usize) {
        self.setting(Setting::Profile, || self.adopt(index));
    }

    fn radio(&self) -> RadioSettings {
        let (freq, bw, sf, cr) = (
            self.frequency_khz.get(),
            self.bandwidth_hz.get(),
            self.spreading_factor.get(),
            self.coding_rate.get(),
        );
        RadioSettings {
            enabled: self.radio_enabled.get(),
            profile: VETTED
                .iter()
                .position(|profile| profile.interoperates_with(freq, bw, sf, cr))
                .map_or(Profile::Custom, Profile::Vetted),
            forwarding: self.forwarding.get(),
            transmit_power: self.transmit_power.get(),
            airtime: 34,
            frequency_khz: freq,
            bandwidth_hz: bw,
            spreading_factor: sf,
            coding_rate: cr,
            transmit_limit: Some(self.transmit_limit.get()),
        }
    }

    fn set_frequency(&self, khz: u32) {
        self.setting(Setting::Frequency, || {
            // An SX1262's tuning range: the device refuses the rest.
            let tunable = (150_000..=960_000).contains(&khz);
            if tunable {
                self.frequency_khz.set(khz);
            }
            tunable
        });
    }

    fn set_bandwidth(&self, hz: u32) {
        self.setting(Setting::Bandwidth, || {
            let supported = umsh_ulcp::profiles::SUPPORTED_BANDWIDTHS_HZ.contains(&hz);
            if supported {
                self.bandwidth_hz.set(hz);
            }
            supported
        });
    }

    fn set_spreading_factor(&self, sf: u8) {
        self.setting(Setting::SpreadingFactor, || {
            let supported = (5..=12).contains(&sf);
            if supported {
                self.spreading_factor.set(sf);
            }
            supported
        });
    }

    fn set_coding_rate(&self, denominator: u8) {
        self.setting(Setting::CodingRate, || {
            let supported = (5..=8).contains(&denominator);
            if supported {
                self.coding_rate.set(denominator);
            }
            supported
        });
    }

    fn set_transmit_limit(&self, limit: u16) {
        self.setting(Setting::TransmitLimit, || {
            self.transmit_limit.set(limit);
            true
        });
    }

    fn set_radio_enabled(&self, on: bool) {
        self.setting(Setting::Radio, || {
            self.radio_enabled.set(on);
            true
        });
    }

    fn set_forwarding(&self, on: Forwarding) {
        self.setting(Setting::Forwarding, || {
            self.forwarding.set(on);
            true
        });
    }

    fn set_transmit_power(&self, dbm: i8) {
        self.setting(Setting::TransmitPower, || {
            let usable = TRANSMIT_POWER.contains(&dbm);
            if usable {
                self.transmit_power.set(dbm);
            }
            usable
        });
    }

    fn keyboard(&self) -> KeyboardSettings {
        self.keyboard.get()
    }

    fn set_keyboard(&self, settings: KeyboardSettings) {
        self.setting(Setting::Keyboard, || {
            self.keyboard.set(settings);
            true
        });
    }

    #[cfg(feature = "directional")]
    fn directions(&self) -> crate::model::Directions {
        self.directions.get()
    }

    #[cfg(feature = "directional")]
    fn set_directions(&self, directions: crate::model::Directions) {
        self.setting(Setting::Directions, || {
            self.directions.set(directions);
            true
        });
    }

    fn brightness(&self) -> u8 {
        self.brightness.get()
    }

    fn set_brightness(&self, brightness: u8) {
        self.setting(Setting::Brightness, || {
            self.brightness.set(brightness);
            true
        });
    }

    fn bluetooth_enabled(&self) -> Option<bool> {
        Some(self.bluetooth.get())
    }

    fn set_bluetooth_enabled(&self, on: bool) {
        self.setting(Setting::Bluetooth, || {
            self.bluetooth.set(on);
            true
        });
    }

    fn set_pairing(&self, _open: bool) {
        self.setting(Setting::Pairing, || true);
    }

    fn sound_enabled(&self) -> Option<bool> {
        Some(self.sound.get())
    }

    fn set_sound_enabled(&self, on: bool) {
        self.setting(Setting::Sound, || {
            self.sound.set(on);
            true
        });
    }

    fn sound_volume(&self) -> u8 {
        self.volume.get()
    }

    fn set_sound_volume(&self, volume: u8) {
        self.setting(Setting::Volume, || {
            self.volume.set(volume);
            true
        });
    }

    fn setup_complete(&self) -> bool {
        self.setup_complete.get()
    }

    fn set_setup_complete(&self, complete: bool) {
        self.setting(Setting::Setup, || {
            self.setup_complete.set(complete);
            true
        });
    }

    fn test_message_alerts(&self) -> bool {
        self.test_message_alerts.get()
    }

    fn set_test_message_alerts(&self, on: bool) {
        self.setting(Setting::TestMessageAlerts, || {
            self.test_message_alerts.set(on);
            true
        });
    }

    fn can_factory_reset(&self) -> bool {
        true
    }

    fn factory_reset(&self) {
        self.factory_resets.set(self.factory_resets.get() + 1);
    }

    fn can_restart(&self) -> bool {
        true
    }

    fn restart(&self) {
        self.restarts.set(self.restarts.get() + 1);
    }

    fn clear_pairings(&self) {
        self.setting(Setting::Pairing, || true);
    }

    fn wifi(&self, reading: &mut WifiReading) {
        let mut wifi = self.wifi.borrow_mut();
        wifi.make();
        wifi.read(reading);
    }

    fn set_wifi_enabled(&self, on: bool) {
        self.setting(Setting::Wifi, || {
            let mut wifi = self.wifi.borrow_mut();
            wifi.make();
            wifi.enabled = on;
            wifi.paused = false;
            if !on {
                wifi.current.clear();
                wifi.scanned = false;
            }
            wifi.settle();
            true
        });
    }

    fn scan_wifi(&self) {
        self.setting(Setting::Wifi, || {
            let mut wifi = self.wifi.borrow_mut();
            wifi.scanned = wifi.enabled;
            wifi.enabled
        });
    }

    fn watch_wifi(&self, _on: bool) {}

    fn join_wifi(&self, ssid: &[u8]) {
        self.setting(Setting::Wifi, || {
            let mut wifi = self.wifi.borrow_mut();
            wifi.paused = false;
            wifi.try_join(ssid);
            true
        });
    }

    fn disconnect_wifi(&self) {
        self.setting(Setting::Wifi, || {
            let mut wifi = self.wifi.borrow_mut();
            wifi.paused = true;
            wifi.current.clear();
            true
        });
    }

    fn save_wifi(&self, ssid: &[u8], security: WifiSecurity, password: &str, hidden: bool) {
        let mut wifi = self.wifi.borrow_mut();
        wifi.make();
        if wifi.saved.is_full() && !wifi.saved.iter().any(|(n, _)| n.ssid == ssid) {
            drop(wifi);
            self.queue(NodeEvent::SettingRefused(Setting::WifiFull));
            return;
        }
        wifi.saved.retain(|(network, _)| network.ssid != ssid);
        _ = wifi.saved.push((
            SavedNetwork {
                ssid: Vec::from_slice(ssid).unwrap_or_default(),
                rssi: None,
                security,
                auto_join: true,
                hidden,
            },
            String::try_from(password).unwrap_or_default(),
        ));
        wifi.paused = false;
        wifi.try_join(ssid);
        drop(wifi);
        self.queue(NodeEvent::SettingsChanged);
    }

    fn set_wifi_auto_join(&self, ssid: &[u8], on: bool) {
        self.setting(Setting::Wifi, || {
            let mut wifi = self.wifi.borrow_mut();
            let Some((network, _)) = wifi.saved.iter_mut().find(|(n, _)| n.ssid == ssid) else {
                return false;
            };
            network.auto_join = on;
            true
        });
    }

    fn change_wifi_password(&self, ssid: &[u8], password: &str) {
        self.setting(Setting::Wifi, || {
            let mut wifi = self.wifi.borrow_mut();
            let Some((_, kept)) = wifi.saved.iter_mut().find(|(n, _)| n.ssid == ssid) else {
                return false;
            };
            *kept = String::try_from(password).unwrap_or_default();
            if wifi.current == ssid {
                wifi.try_join(ssid);
            }
            true
        });
    }

    fn forget_wifi(&self, ssid: &[u8]) {
        self.setting(Setting::Wifi, || {
            let mut wifi = self.wifi.borrow_mut();
            wifi.saved.retain(|(network, _)| network.ssid != ssid);
            if wifi.current == ssid {
                wifi.current.clear();
                wifi.status = WifiStatus::Joining;
            }
            wifi.settle();
            true
        });
    }

    fn set_ip_multicast(&self, on: bool) {
        self.setting(Setting::IpMulticast, || {
            let mut wifi = self.wifi.borrow_mut();
            wifi.make();
            wifi.ip_multicast = on;
            true
        });
    }

    fn auto_lock(&self) -> u16 {
        self.auto_lock.get()
    }

    fn set_auto_lock(&self, seconds: u16) {
        self.setting(Setting::AutoLock, || {
            self.auto_lock.set(seconds);
            true
        });
    }

    /// A tenth of the chats' room used.
    fn about(&self) -> About {
        About {
            stored: 31_744,
            quota: 307_200,
        }
    }

    /// A day's running, and traffic that grows with each read.
    fn statistics(&self) -> Statistics {
        let more = self.statistics_read.get();
        Statistics {
            uptime: Some(93_784 + 5 * more),
            sent: Some(412 + more),
            channel_busy: Some(17),
            heard: Some(3_906 + 7 * more),
            bad_crc: Some(88),
            other: Some(241),
            accepted: Some(1_175 + 2 * more),
            forwarded: Some(1_630 + 3 * more),
            forward_dropped: Some(9),
            forward_cancelled: Some(214),
            repeaters_heard: Some(3),
            received_airtime: Some(42),
            last_restart: Some(RestartCause::PowerOn),
            ..Statistics::default()
        }
    }

    fn watch_statistics(&self, on: bool) {
        if on {
            self.statistics_read.set(self.statistics_read.get() + 1);
            self.queue(NodeEvent::SettingsChanged);
        }
    }

    fn gnss_enabled(&self) -> Option<bool> {
        Some(self.gnss.get())
    }

    fn set_gnss_enabled(&self, on: bool) {
        self.setting(Setting::Gnss, || {
            self.gnss.set(on);
            true
        });
    }

    /// As with a node, a first open lists nobody until the session is up;
    /// a reopen keeps who was heard.
    fn open_meet(&self) {
        #[cfg(feature = "limits")]
        {
            let mut limits = self.limits.borrow_mut();
            if core::mem::take(&mut limits.met) {
                limits.admitted = None;
            }
        }
        let mut meet = self.meet.borrow_mut();
        meet.with = None;
        meet.ask_end = None;
        // Their asks, and our declines, were to the key given back.
        for device in &mut meet.devices {
            device.asks = false;
        }
        self.meet_declined.borrow_mut().clear();
        self.meet_theirs.set(false);
        if self.meet_fails.get() {
            meet.devices.clear();
            meet.exchange = Exchange::Ended(ExchangeEnd::Failed);
        } else if self.meet_deferred.get() {
            meet.exchange = Exchange::Opening;
        } else {
            drop(meet);
            self.meet_session_up();
            return;
        }
        drop(meet);
        self.queue(NodeEvent::MeetChanged);
    }

    fn close_meet(&self) {
        #[cfg(feature = "limits")]
        {
            let mut limits = self.limits.borrow_mut();
            if !limits.met {
                limits.admitted = None;
            }
        }
        *self.meet.borrow_mut() = MeetState::new();
        self.queue(NodeEvent::MeetChanged);
    }

    fn meet(&self, state: &mut MeetState) {
        state.clone_from(&self.meet.borrow());
    }

    fn ask_to_exchange(&self, device: NearbyId) -> bool {
        let meet = self.meet.borrow();
        let Some(&device) = meet.devices.iter().find(|d| d.id == device) else {
            return false;
        };
        let earlier = match meet.exchange {
            Exchange::Idle => None,
            Exchange::Asking(ours) if ours.id == device.id => return true,
            Exchange::Asking(ours) => Some(ours.id),
            _ => return false,
        };
        if device.asks {
            drop(meet);
            self.meet_begins(device, true);
            return true;
        }
        drop(meet);
        if self.meet_held_off(&self.meet_withdrawn, device.id) {
            return false;
        }
        // Any earlier ask of ours is withdrawn.
        if let Some(id) = earlier {
            self.meet_note(&self.meet_withdrawn, id);
        }
        let mut meet = self.meet.borrow_mut();
        meet.with = Some(device);
        meet.exchange = Exchange::Asking(device);
        drop(meet);
        self.queue(NodeEvent::MeetChanged);
        true
    }

    fn decline_ask(&self, device: NearbyId) -> bool {
        let asks = self
            .meet
            .borrow()
            .devices
            .iter()
            .any(|d| d.id == device && d.asks);
        if asks {
            let mut declined = self.meet_declined.borrow_mut();
            if !declined.contains(&device) {
                _ = declined.push(device);
            }
            drop(declined);
            self.meet_asks(device, false);
        }
        asks
    }

    fn withdraw_ask(&self) -> bool {
        let mut meet = self.meet.borrow_mut();
        let Exchange::Asking(ours) = meet.exchange else {
            return false;
        };
        meet.with = None;
        meet.exchange = Exchange::Idle;
        drop(meet);
        self.meet_note(&self.meet_withdrawn, ours.id);
        self.queue(NodeEvent::MeetChanged);
        true
    }

    fn confirm_code(&self, same: bool) {
        let Exchange::Comparing {
            with,
            code,
            sent: false,
        } = self.meet.borrow().exchange
        else {
            return;
        };
        if !same {
            self.meet_ends_or(Some(ExchangeEnd::Different), Exchange::Idle);
        } else if self.meet_theirs.get() {
            self.meet_exchanged();
        } else {
            self.meet_ends_or(
                None,
                Exchange::Comparing {
                    with,
                    code,
                    sent: true,
                },
            );
        }
    }

    /// As with a node, backs out of the exchange in progress, or else
    /// withdraws our ask.
    fn cancel_exchange(&self) {
        #[cfg(feature = "limits")]
        {
            let mut limits = self.limits.borrow_mut();
            limits.met = false;
            limits.admitted = None;
        }
        let exchange = self.meet.borrow().exchange.clone();
        match exchange {
            Exchange::Accepted(_) | Exchange::Comparing { .. } => {
                self.meet_ends_or(Some(ExchangeEnd::Left), Exchange::Idle);
            }
            Exchange::Asking(_) => _ = self.withdraw_ask(),
            _ => {}
        }
    }

    fn inspect_peer(&self, text: &str) -> PeerEntry {
        use umsh_core::NodeHint;
        use umsh_core::base58::{ENCODED_LEN, prefix_bounds};

        let text = text.trim();
        if text.is_empty() {
            return PeerEntry::Empty;
        }
        // An invitation carries the address, and may carry an identity after
        // it, whose name a node would read; the fixture does not.
        let (digits, name) = match text.strip_prefix(PEER_INVITATION) {
            Some(rest) => (
                rest.split_once(':').map_or(rest, |(digits, _)| digits),
                None,
            ),
            // An invitation still being typed.
            None if PEER_INVITATION.starts_with(text) => {
                return PeerEntry::Partial {
                    avatar: None,
                    hint: String::new(),
                    missing: ENCODED_LEN as u8,
                };
            }
            None => (text, None),
        };
        if digits.is_empty() {
            return PeerEntry::Partial {
                avatar: None,
                hint: String::new(),
                missing: ENCODED_LEN as u8,
            };
        }
        let Ok((low, high)) = prefix_bounds(digits.as_bytes()) else {
            return PeerEntry::Invalid;
        };
        let bytes = [low[0], low[1], low[2]];
        let mut hint: String<8> = String::new();
        _ = core::fmt::write(&mut hint, format_args!("{}", NodeHint(bytes)));
        if digits.len() == ENCODED_LEN {
            // The whole address settles every character of the hint.
            let hint: String<8> = s(&digits[..4]);
            let avatar = AvatarStyle::peer(bytes, &hint, PeerShape::Hexagon);
            return PeerEntry::Complete {
                avatar,
                hint,
                address: s(digits),
                name,
            };
        }
        // A peer known by nothing but their address is drawn as a hexagon.
        let avatar = AvatarStyle::peer(bytes, &hint, PeerShape::Hexagon);
        // The avatar shows once the characters settle the hint.
        let settled = low[..3] == high[..3];
        PeerEntry::Partial {
            avatar: settled.then_some(avatar),
            hint: if settled { hint } else { String::new() },
            missing: (ENCODED_LEN - digits.len()) as u8,
        }
    }

    fn join(&self, invite: &Invite, name: &str) -> Option<ChatSummary> {
        let (chat, new) = self.joined_id(&invite.name, invite.access)?;
        if new {
            let kind = ChatKind::Group {
                access: invite.access,
            };
            self.make_chat(chat, invite.avatar(), name, kind);
        }
        self.chat(chat)
    }

    fn inspect_group(&self, text: &str) -> GroupEntry {
        use umsh_core::base58::{ENCODED_LEN, prefix_bounds};

        let text = text.trim();
        if text.is_empty() {
            return GroupEntry::Empty;
        }
        let missing = |key: &str| GroupEntry::Partial {
            missing: (ENCODED_LEN - key.len()) as u8,
        };
        match text.strip_prefix(GROUP_INVITATION) {
            Some(rest) => {
                let key = rest.split_once('?').map_or(rest, |(key, _)| key);
                if key.is_empty() {
                    missing(key)
                } else if key.len() > ENCODED_LEN || prefix_bounds(key.as_bytes()).is_err() {
                    GroupEntry::Invalid
                } else if key.len() == ENCODED_LEN {
                    GroupEntry::Private
                } else {
                    missing(key)
                }
            }
            // An invitation still being typed.
            None if GROUP_INVITATION.starts_with(text) && text.contains(':') => missing(""),
            // A name is any ASCII without the invitation's colon.
            None if text.is_ascii() && !text.contains(':') => GroupEntry::Public,
            None => GroupEntry::Invalid,
        }
    }

    fn add_group(&self, text: &str) -> Option<ChatSummary> {
        let text = text.trim();
        let (name, access): (String<32>, _) = match self.inspect_group(text) {
            GroupEntry::Public => match folded(text).as_str() {
                // Joined from the start.
                "public" => return self.chat(4),
                "emergency" => return self.chat(6),
                _ => (cut(text), GroupAccess::Public),
            },
            GroupEntry::Private => {
                let rest = &text[GROUP_INVITATION.len()..];
                let (key, query) = rest.split_once('?').unwrap_or((rest, ""));
                let name = query
                    .split(';')
                    .find_map(|p| p.strip_prefix("n="))
                    .map(decoded)
                    .filter(|n| !n.is_empty());
                let name = name.unwrap_or_else(|| {
                    let mut name: String<32> = String::new();
                    _ = core::fmt::write(&mut name, format_args!("Group {}", &key[..4]));
                    name
                });
                (name, GroupAccess::Private)
            }
            _ => return None,
        };
        let (chat, new) = self.joined_id(&name, access)?;
        if new {
            let avatar = AvatarStyle::group(None, &name, tint(&name));
            self.make_chat(chat, avatar, &name, ChatKind::Group { access });
        }
        self.chat(chat)
    }

    fn save_peer(&self, member: &Member) -> Option<PeerSummary> {
        let address = member.address.as_ref()?;
        // While the peers are limited, only a peer met in person is
        // saved, and only once.
        #[cfg(feature = "limits")]
        if !self.saved.borrow().iter().any(|(a, _)| a == address) {
            let mut limits = self.limits.borrow_mut();
            if limits.view().covers(crate::model::LimitsLevel::Supervised) {
                if limits.admitted.as_ref() != Some(address) {
                    drop(limits);
                    self.queue(NodeEvent::SettingRefused(Setting::Limits));
                    return None;
                }
                limits.admitted = None;
            }
        }
        // A node kept before keeps its number.
        let kept = self.unsaved_at(address);
        let mut saved = self.saved.borrow_mut();
        let summary = match saved.iter().position(|(a, _)| a == address) {
            Some(index) => saved[index].1.clone(),
            None => {
                let listed = LISTED
                    .iter()
                    .chain(ANSWERS.iter())
                    .find(|node| node.address == address.as_str());
                let summary = PeerSummary {
                    id: kept.unwrap_or(FIRST_SAVED + saved.len() as PeerId),
                    avatar: member.sender.avatar.clone(),
                    name: s(&member.sender.name),
                    hops: listed.map(|node| node.hops),
                    signal: listed.and_then(|node| node.signal),
                    heard: member.heard.clone(),
                    saved: true,
                    answered: false,
                };
                saved.push((address.clone(), summary.clone())).ok()?;
                summary
            }
        };
        drop(saved);
        self.forgotten.borrow_mut().retain(|p| *p != summary.id);
        self.queue(NodeEvent::PeerChanged(summary.id));
        if kept.is_some() {
            self.queue(NodeEvent::HeardChanged);
        }
        Some(summary)
    }

    fn save_kept_peer(&self, peer: PeerId) {
        if let Some((_, member)) = self.kept_member(peer) {
            _ = self.save_peer(&member);
        }
    }

    fn details(&self, chat: ChatId, message: MessageId) -> Option<Details> {
        // Sent or received since the fixture started, or the fixture's own.
        let (outbound, time) = if message >= FIRST_KEPT {
            let kept = self.kept.borrow();
            let (_, kept) = kept.iter().find(|(_, m)| m.id == message)?;
            (kept.direction == Direction::Outbound, kept.time)
        } else {
            let neighbor = self.own_neighbor(chat, self.own_index(chat, message)?)?;
            (neighbor.direction == Direction::Outbound, neighbor.time)
        };
        let mut details = if outbound {
            Details {
                time,
                ..Details::default()
            }
        } else {
            Details {
                time,
                hops: Some(3),
                route: s("Gh* \u{203A} 4Tn"),
                rssi: Some(-97),
                snr: Some(65),
                ..Details::default()
            }
        };
        // Sam's chat is the one under forward secrecy.
        details.forward_secret = chat == STATES;
        let index = (message & 0xFF) as usize;
        let theirs = if message < FIRST_KEPT {
            their_reactions(chat, index)
        } else {
            &[]
        };
        for &(from, reaction) in theirs {
            let (name, avatar) = match from {
                From::Member(name) => (name, member(name).avatar),
                From::Me | From::Peer => {
                    let summary = self.chat(chat)?;
                    let name = SharedText::new(self.heap, &summary.name)?;
                    _ = details.reactors.push(Reactor {
                        name: Some(name),
                        avatar: summary.avatar,
                        reaction,
                    });
                    continue;
                }
            };
            _ = details.reactors.push(Reactor {
                name: Some(SharedText::new(self.heap, name)?),
                avatar,
                reaction,
            });
        }
        if let Some(&(_, reaction)) = self.mine.borrow().iter().find(|(id, _)| *id == message) {
            _ = details.reactors.push(Reactor {
                name: None,
                avatar: self.avatar(),
                reaction,
            });
        }
        if outbound {
            let (carriers, anonymous) = self.carried(chat, message);
            details.repeaters = carriers.iter().filter_map(|c| self.repeater(c)).collect();
            details.anonymous = anonymous;
        }
        Some(details)
    }
}

/// The mockup's chats and peers, read from `store`, as the interface
/// starts on them on `board`.
pub fn state(store: &'static Store, board: &'static Board) -> State {
    let mut state = State::new(store, board);
    state.firmware = "fw-2026.10.01";
    state.status = StatusStrip {
        device_name: store.device_name(),
        battery_percent: Some(64),
        charging: false,
        bluetooth: Some(Bluetooth::Connected),
        wifi: None,
        gnss: Some(Gnss::Fixed),
        companion: false,
        silent: false,
        battery_low: false,
        limits_open: false,
    };
    state.battery = BatteryReading {
        percent: Some(64),
        charge: Some(Charge::Discharging),
        millivolts: Some(3_812),
        gauge: Some(GaugeReading {
            current_ma: Some(-148),
            remaining_mah: Some(1_206),
            full_mah: Some(1_884),
            health_percent: Some(96),
            cycles: Some(37),
            minutes_to_empty: Some(489),
            minutes_to_full: None,
            temperature_dk: None,
        }),
    };
    state.links = Links {
        bluetooth: BluetoothReading {
            connected: true,
            usb_host: false,
            paired: Some(1),
            pairing: false,
            pin: None,
        },
        gnss: GnssReading {
            fix: Fix::ThreeD,
            position: Some(FIX),
            altitude: Some(1_646),
            used: 9,
            in_view: Some(14),
            receiver: Some("u-blox MIA-M10Q"),
        },
    };
    state.keyboard_firmware = Some(KeyboardFirmware::Umsh { major: 1, minor: 3 });
    state.set_wall_time(Some(store.time()));
    state.reload();
    state.focus_list();
    state
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// How far apart two colors are: their channels' differences, summed.
    fn apart(a: u32, b: u32) -> u32 {
        (0..3)
            .map(|i| ((a >> (8 * i)) & 0xff).abs_diff((b >> (8 * i)) & 0xff))
            .sum()
    }

    #[test]
    fn the_device_that_asks_first_stands_apart_by_color() {
        let (_, first) = MEET_HEARD[0];
        for other in OWN
            .into_iter()
            .chain(MEET_BASE.map(|(_, _, color, _)| color))
        {
            assert!(apart(first, other) >= 96, "{first:06X} and {other:06X}");
        }
        for (_, color) in MEET_HEARD {
            assert!(!OWN.contains(&color), "{color:06X}");
        }
    }

    fn store() -> &'static Store {
        std::boxed::Box::leak(std::boxed::Box::new(
            Store::new(&std::alloc::System).with_long_history(),
        ))
    }

    /// Where Riverbend's listing places a node agrees with how far it
    /// says that node is from it.
    #[test]
    fn listed_distances_match_the_positions() {
        let mut checked = 0;
        for place in &PLACES {
            let PlacedAs::Listed(index) = place.by else {
                continue;
            };
            let listed = RIVERBEND_LISTS[index].distance_m.unwrap();
            let far = meters_between(degrees(RIVERBEND_AT), degrees(place.at));
            assert!(
                listed.abs_diff(far) <= 10,
                "{listed} m listed, {far} m apart"
            );
            checked += 1;
        }
        assert_eq!(checked, 2);
    }

    fn placed_names(store: &Store) -> std::vec::Vec<String<32>> {
        (0..store.placed_count())
            .map(|i| store.placed(i).unwrap().name)
            .collect()
    }

    /// Nearest the fix first; by name without one; filtered.
    #[test]
    fn placed_nearest_first_and_filtered() {
        let store = std::boxed::Box::leak(std::boxed::Box::new(Store::new(&std::alloc::System)));
        let all = Filters {
            recency: crate::model::Recency::Any,
            ..Filters::default()
        };
        let fix = Some(degrees(FIX));
        store.sort_placed(fix, &all);
        assert_eq!(
            placed_names(store),
            [
                "Pat Okafor",
                "Jo Reyes",
                "Riverbend Camp",
                "Ridge Runner",
                "Bald Knob",
                "Rick Alvarez",
                "Cedar Lookout",
            ]
        );
        let generation = store.placed_generation();
        store.sort_placed(fix, &all);
        assert_eq!(store.placed_generation(), generation);

        // What each kind of entry carries.
        let ridge = store.placed(3).unwrap();
        assert!(ridge.coarse() && !ridge.saved);
        let cedar = store.placed(6).unwrap();
        assert_eq!(cedar.id, PlaceId::Hint([0x9e, 0x07, 0], 2));
        assert!(matches!(
            cedar.source,
            PlaceSource::Reported { ref by, .. } if by == RIVERBEND.name
        ));
        assert_eq!(store.placed(0).unwrap().source, PlaceSource::Own);
        assert!(store.placed(7).is_none());

        store.sort_placed(None, &all);
        assert_ne!(store.placed_generation(), generation);
        assert_eq!(
            placed_names(store)[..3],
            ["Bald Knob", "Cedar Lookout", "Jo Reyes"]
        );

        // The past hour, saved only, and by name.
        store.sort_placed(fix, &Filters::default());
        assert_eq!(store.placed_count(), 7);
        store.sort_placed(
            fix,
            &Filters {
                recency: crate::model::Recency::Hour,
                ..all
            },
        );
        assert_eq!(
            placed_names(store),
            [
                "Pat Okafor",
                "Jo Reyes",
                "Riverbend Camp",
                "Bald Knob",
                "Cedar Lookout"
            ]
        );
        store.sort_placed(
            fix,
            &Filters {
                saved_only: true,
                ..all
            },
        );
        assert_eq!(
            placed_names(store),
            ["Pat Okafor", "Jo Reyes", "Rick Alvarez"]
        );
        store.sort_placed(fix, &Filters { name: "ri", ..all });
        assert_eq!(
            placed_names(store),
            ["Riverbend Camp", "Ridge Runner", "Rick Alvarez"]
        );

        // A peer forgotten leaves the map.
        store.forget_peer(1);
        store.sort_placed(fix, &all);
        assert_eq!(placed_names(store)[0], "Jo Reyes");
    }

    /// The bandwidths offered are the ones a device accepts, and every
    /// vetted profile's parameters are among those offered.
    #[test]
    fn the_lora_choices_are_what_a_device_takes() {
        use crate::model::{BANDWIDTHS, CODING_RATES, SPREADING_FACTORS};
        let offered: std::vec::Vec<u32> = BANDWIDTHS.iter().map(|&(hz, _)| hz).collect();
        assert_eq!(offered, umsh_ulcp::profiles::SUPPORTED_BANDWIDTHS_HZ);
        for profile in VETTED {
            assert!(SPREADING_FACTORS.iter().any(|&(sf, _)| sf == profile.sf));
            assert!(CODING_RATES.iter().any(|&(cr, _)| cr == profile.cr_denom));
        }
    }

    /// The long history reads by row, its runs on their way again a row
    /// each, and its own messages are found by their IDs.
    #[test]
    fn the_long_history_reads_by_row() {
        let store = store();
        let folded: usize = LONG_PENDING.iter().map(|run| run.len() - 1).sum();
        assert_eq!(store.rows(LONG), LONG_COUNT - folded);
        let middle = LONG_PENDING[0].start;
        assert_eq!(
            store.row_id(LONG, middle),
            Some(LONG_FIRST + middle as MessageId)
        );
        assert_eq!(
            store.neighbor(LONG, middle).unwrap().presence,
            Presence::PendingRepair
        );
        let after = LONG_PENDING[0].end;
        assert_eq!(
            store.row_id(LONG, middle + 1),
            Some(LONG_FIRST + after as MessageId)
        );
        // The newest row stands for the run at the newest end.
        let last = store.rows(LONG) - 1;
        assert_eq!(
            store.neighbor(LONG, last).unwrap().presence,
            Presence::PendingRepair
        );
        let id = store.row_id(LONG, 10).unwrap();
        assert_eq!(store.row_message(LONG, 10).unwrap().id, id);
        assert_eq!(store.message(LONG, id).unwrap().id, id);
        assert!(store.member(LONG, LONG_FIRST).is_some());
        // A message kept with no clock looks back past it.
        assert_eq!(long_time(5), None);
        assert_eq!(store.time_before(LONG, 6), long_time(4));
        assert!(store.latest_sent(LONG).is_some());
    }

    /// Without it, the Public group holds its own message.
    #[test]
    fn the_public_group_is_short_without_it() {
        let store = std::boxed::Box::leak(std::boxed::Box::new(Store::new(&std::alloc::System)));
        assert_eq!(store.rows(LONG), 1);
        assert_eq!(store.row_id(LONG, 0), Some(mockup_id(LONG, 0)));
    }

    /// A reaction that comes later lands on the newest message sent.
    #[test]
    fn a_reaction_comes_to_the_newest_message_sent() {
        let store = std::boxed::Box::leak(std::boxed::Box::new(Store::new(&std::alloc::System)));
        let newest = store.latest_sent(3).unwrap();
        assert!(store.their_reaction(3, Reaction::Heart));
        let reacted = store.message(3, newest).unwrap().reactions;
        assert_eq!(reacted.len(), 1);
        assert_eq!(reacted[0].reaction, Reaction::Heart);
        assert!(!reacted[0].mine);
    }
}
