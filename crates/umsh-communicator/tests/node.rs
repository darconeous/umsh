//! The node, against the soft device's real session through the device's
//! own interface, and fed group frames as the device node hands them
//! over.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

mod support;

use support::{Port, SharedFlash, config, device, phone_inserts, provision, starting_keys};
use umsh_communicator::settings::{SAVE_DELAY_MS, STATISTICS_READ_MS, Settings};
use umsh_communicator::task::Command;
use umsh_communicator::task::{
    Arrival, AskWay, HeldRoute, Learned, Secrecy, SecrecyRead, WayTrace,
};
use umsh_communicator::{
    ChatStore, Clock, CommunicatorNode, FlashMap, FlashMapStore, GroupCrypto, MemoryStore, Quota,
    Seeds,
};
use umsh_core::options::HopSignal;
use umsh_core::{
    Fcf, GroupHint, GroupKey, PacketHeader, PacketType, ParsedOptions, PayloadType, PublicKey,
    RepeaterHint, ShortGroupId, SourceAddrRef,
};
use umsh_crypto::CryptoEngine;
use umsh_crypto::NodeIdentity;
use umsh_crypto::software::{SoftwareAes, SoftwareIdentity, SoftwareSha256};
use umsh_mac::{CachedRoute, GroupInfoRef, ReceivedPacketRef, RxMetadata, SignatureStatus, Snr};
use umsh_node::{
    IdentityUpdate, NodeCapabilities, NodeIdentityPayload, NodeRole, PfsEndReason, PfsFailure,
};
use umsh_text::ConversationKey;
use umsh_text::chat::{ChatFacade, ChatOutput, TextSource};
use umsh_text::engine::{ArchiveResult, ComposeIntent, EngineConfig, RegardingRef};
use umsh_text::node_adapter::{
    Inbound, InboundText, RxSummary, Sent, WellKnownGroups, inbound_text,
};
use umsh_text::validate::DirectAndGroupProfile;
use umsh_ulcp::frame;
use umsh_ulcp::hdlc;
use umsh_ulcp::ids::prop;
use umsh_ulcp::profiles::VETTED;
use umsh_ulcp_simdev::{SessionConfig, SimulatedDevice, TimeConfig};
use umsh_ux_communicator::model::{
    ChatKind, Chats, Delivery, Direction, DiscoverFilter, Forwarding, GroupAccess, GroupEntry,
    HintRead, KeyboardSettings, Leg, Limits, LimitsLevel, ListingAsk, LostStretch, MAX_PATH,
    MESSAGE_LEN, Node, NodeEvent, Parts, PeerEntry, PeerSummary, PingHop, PingReply, PingRow,
    PingView, Presence, Profile, Reaction, RouteKind, Rule, SecrecyOutcome, SecrecyStatus, Setting,
    Shareable, Signal, Stop, Unlock, Way,
};

/// 14:32 UTC, when the test clock starts.
const STARTED: u32 = 1_792_247_520;

/// A clock the test moves by hand.
#[derive(Default)]
struct TestClock {
    ms: AtomicU64,
    /// The time of day is not known.
    unset: AtomicBool,
}

impl TestClock {
    fn set(&self, ms: u64) {
        self.ms.store(ms, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.ms.load(Ordering::Relaxed)
    }

    fn wall(&self) -> Option<u32> {
        let known = !self.unset.load(Ordering::Relaxed);
        known.then(|| STARTED + (self.now_ms() / 1_000) as u32)
    }
}

fn short_id(key: &GroupKey) -> ShortGroupId {
    CryptoEngine::new(SoftwareAes, SoftwareSha256).derive_short_group_id(key)
}

/// Anyone's key but the device's: the device's own is made at random.
const LOCAL: PublicKey = PublicKey([0x42; 32]);

/// A node over `sim`, with its settings read, and the clock it reads.
fn node(sim: &Rc<RefCell<SimulatedDevice>>) -> (CommunicatorNode<Port>, &'static TestClock) {
    node_with(sim, MemoryStore::new())
}

/// A node over `sim` keeping its chats in `store`, with its settings read,
/// and the clock it reads.
fn node_with<S: ChatStore>(
    sim: &Rc<RefCell<SimulatedDevice>>,
    store: S,
) -> (CommunicatorNode<Port, S>, &'static TestClock) {
    let clock: &'static TestClock = Box::leak(Box::new(TestClock::default()));
    let node = CommunicatorNode::new(
        Port(sim.clone()),
        store,
        GroupCrypto::software(),
        &std::alloc::System,
        clock,
        Seeds {
            session_id: 1,
            jitter_seed: 2,
        },
    );
    node.pump();
    assert!(node.primed());
    measure(&node);
    (node, clock)
}

/// Answers what the chats ask the device node to measure, as the run loop
/// would: room for a whole text frame.
fn measure<S: ChatStore>(node: &CommunicatorNode<Port, S>) {
    for query in node.budget_queries() {
        node.learn_budget(query.conversation(), Some(umsh_text::engine::MAX_FRAME));
    }
}

/// Gives `sim` an identity, as whoever holds the device may.
fn identify(sim: &Rc<RefCell<SimulatedDevice>>) {
    provision(sim, None);
}

/// A node over a device with an identity, whose chats have started, with
/// what it first said taken.
fn started(sim: &Rc<RefCell<SimulatedDevice>>) -> (CommunicatorNode<Port>, &'static TestClock) {
    started_with(sim, MemoryStore::new())
}

/// A node over a device with an identity, keeping its chats in `store`,
/// whose chats have started, with what it first said taken.
fn started_with<S: ChatStore>(
    sim: &Rc<RefCell<SimulatedDevice>>,
    store: S,
) -> (CommunicatorNode<Port, S>, &'static TestClock) {
    identify(sim);
    let (node, clock) = node_with(sim, store);
    assert!(node.started());
    events(&node);
    (node, clock)
}

fn events<S: ChatStore>(node: &CommunicatorNode<Port, S>) -> Vec<NodeEvent> {
    core::iter::from_fn(|| node.next_event()).collect()
}

fn chats<S: ChatStore>(node: &CommunicatorNode<Port, S>) -> Chats {
    let mut chats = Chats::new();
    node.chats(&mut chats);
    chats
}

/// What a group member's own chat session sends: `body` under the
/// Sender Handle `handle`, as the payload of one frame.
fn composed(from: PublicKey, key: GroupKey, handle: &str, body: &str) -> Vec<u8> {
    let mut peer: ChatFacade = ChatFacade::new(
        DirectAndGroupProfile,
        from,
        EngineConfig::default(),
        Seeds {
            session_id: 7,
            jitter_seed: 8,
        },
    );
    peer.groups_mut().register(short_id(&key), key, None, None);
    peer.set_local_handle(handle);
    let conversation = ConversationKey::GroupChat {
        group: short_id(&key),
    };
    let batch = peer
        .compose(
            conversation,
            1,
            ComposeIntent::Text {
                body,
                status: false,
            },
            None,
            0,
        )
        .unwrap();
    let outbound = peer.commit(batch).unwrap();
    outbound.transmissions()[0].payload.to_vec()
}

/// A group frame from `from`, as the MAC hands it to the device node
/// once its group key has authenticated it.
fn received(key: &GroupKey, from: PublicKey, payload: &[u8]) -> InboundText {
    group_frame(key, from, true, payload)
}

/// A group frame from `from`, naming them by full key or by hint.
fn group_frame(key: &GroupKey, from: PublicKey, full_key: bool, payload: &[u8]) -> InboundText {
    let mut bytes = vec![PayloadType::TextMessage as u8];
    bytes.extend_from_slice(payload);
    let header = PacketHeader {
        fcf: Fcf::new(PacketType::Multicast, full_key, false),
        options_range: 0..0,
        flood_hops: None,
        dst: None,
        group: Some(GroupHint([0, 0])),
        source: if full_key {
            SourceAddrRef::FullKeyAt { offset: 0 }
        } else {
            SourceAddrRef::Hint(from.hint())
        },
        sec_info: None,
        signature: None,
        body_range: 0..0,
        mic_range: 0..0,
        total_len: 0,
    };
    let packet = ReceivedPacketRef::new(
        &[],
        &bytes,
        header,
        ParsedOptions::default(),
        full_key.then_some(from),
        Some(from.hint()),
        false,
        Some(GroupInfoRef {
            hint: GroupHint([0, 0]),
            key,
        }),
        RxMetadata::new(Some(-97), Some(Snr::from_centibels(65)), None, None),
    );
    // Signed where a member's chat signs it, and verified, as the MAC
    // would have.
    let well_known = WellKnownGroups::derive();
    let packet = if well_known.is_emergency(key) {
        packet.with_signature(SignatureStatus::Verified)
    } else {
        packet
    };
    match inbound_text(&packet, &LOCAL, &well_known) {
        Some(Inbound::Text(text)) => text,
        _ => panic!("not a text frame"),
    }
}

/// What `from`'s chat session sends this device: `body` in a direct chat,
/// or in a group-direct one on `group`, as the payload of one frame.
fn composed_to(from: PublicKey, group: Option<GroupKey>, body: &str) -> Vec<u8> {
    let mut peer: ChatFacade = ChatFacade::new(
        DirectAndGroupProfile,
        from,
        EngineConfig::default(),
        Seeds {
            session_id: 7,
            jitter_seed: 8,
        },
    );
    let conversation = match group {
        Some(key) => {
            peer.groups_mut().register(short_id(&key), key, None, None);
            ConversationKey::GroupDirect {
                group: short_id(&key),
                peer: LOCAL,
            }
        }
        None => ConversationKey::Direct { peer: LOCAL },
    };
    let intent = ComposeIntent::Text {
        body,
        status: false,
    };
    let batch = peer.compose(conversation, 1, intent, None, 0).unwrap();
    let outbound = peer.commit(batch).unwrap();
    outbound.transmissions()[0].payload.to_vec()
}

/// A frame `from` addressed to this device, as the MAC hands it to the
/// device node: a unicast, or on `group` a group unicast, asking for
/// acknowledgment if `acked`.
fn addressed_frame(
    group: Option<&GroupKey>,
    from: PublicKey,
    payload: &[u8],
    acked: bool,
) -> InboundText {
    let mut bytes = vec![PayloadType::TextMessage as u8];
    bytes.extend_from_slice(payload);
    let packet_type = match (group, acked) {
        (Some(_), false) => PacketType::GroupUnicast,
        (Some(_), true) => PacketType::GroupUnicastAckReq,
        (None, false) => PacketType::Unicast,
        (None, true) => PacketType::UnicastAckReq,
    };
    let header = PacketHeader {
        fcf: Fcf::new(packet_type, true, false),
        options_range: 0..0,
        flood_hops: None,
        dst: None,
        group: group.map(|_| GroupHint([0, 0])),
        source: SourceAddrRef::FullKeyAt { offset: 0 },
        sec_info: None,
        signature: None,
        body_range: 0..0,
        mic_range: 0..0,
        total_len: 0,
    };
    let packet = ReceivedPacketRef::new(
        &[],
        &bytes,
        header,
        ParsedOptions::default(),
        Some(from),
        Some(from.hint()),
        false,
        group.map(|key| GroupInfoRef {
            hint: GroupHint([0, 0]),
            key,
        }),
        RxMetadata::new(Some(-97), Some(Snr::from_centibels(65)), None, None),
    );
    match inbound_text(&packet, &LOCAL, &WellKnownGroups::derive()) {
        Some(Inbound::Text(text)) => text,
        _ => panic!("not a text frame"),
    }
}

// ─── Settings ────────────────────────────────────────────────────────

#[test]
fn the_first_boot_saves_what_the_device_starts_with() {
    let sim = device();
    assert!(sim.borrow().saved_snapshot().is_none());
    let (_node, _) = node(&sim);
    assert!(sim.borrow().saved_snapshot().is_some());

    // With a snapshot in effect, the next boot leaves it alone.
    let before = sim.borrow().saved_snapshot().unwrap().to_vec();
    let (_node, _) = node(&sim);
    assert_eq!(sim.borrow().saved_snapshot().unwrap(), &before[..]);
}

/// A change reads at once, and the device keeps the snapshot in step with
/// it: no save is asked for while one is in effect.
#[test]
fn a_change_reads_at_once_and_is_kept() {
    let sim = device();
    let (node, clock) = node(&sim);
    events(&node);
    let before = sim.borrow().saved_snapshot().unwrap().to_vec();

    node.set_name("Juniper");
    assert_eq!(node.device_name(), "Juniper");
    clock.set(1_000);
    node.pump();
    assert_eq!(events(&node), [NodeEvent::SettingsChanged]);
    assert_eq!(node.device_name(), "Juniper");
    let kept = sim.borrow().saved_snapshot().unwrap().to_vec();
    assert_ne!(kept, before, "the snapshot was kept in step");
    clock.set(1_000 + SAVE_DELAY_MS);
    node.pump();
    assert_eq!(sim.borrow().saved_snapshot().unwrap(), &kept[..]);
}

#[test]
fn the_profile_picker_reads_vetted_and_custom() {
    let sim = device();
    let (node, clock) = node(&sim);
    let index = VETTED
        .iter()
        .position(|profile| profile.id == "meshcore-us-ca")
        .unwrap();
    assert_eq!(node.radio().profile, Profile::Vetted(index));
    assert_eq!(node.profile(index), Some(VETTED[index].name));
    assert_eq!(node.profile_count(), VETTED.len());

    let other = (index + 1) % VETTED.len();
    node.set_profile(other);
    assert_eq!(node.radio().profile, Profile::Vetted(other));
    clock.set(1_000);
    node.pump();
    assert_eq!(node.radio().profile, Profile::Vetted(other));

    node.set_profile(VETTED.len());
    assert_eq!(
        events(&node).last(),
        Some(&NodeEvent::SettingRefused(Setting::Profile))
    );
}

/// Each parameter a profile sets can be set alone, reaching the device;
/// settings no profile has read as Custom.
#[test]
fn each_lora_parameter_is_set_on_the_device() {
    let sim = device();
    let (node, clock) = node(&sim);
    events(&node);
    node.set_frequency(915_125);
    node.set_bandwidth(125_000);
    node.set_spreading_factor(11);
    node.set_coding_rate(8);
    node.set_transmit_limit(6_553);
    clock.set(1_000);
    node.pump();
    assert!(
        !events(&node)
            .iter()
            .any(|event| matches!(event, NodeEvent::SettingRefused(_)))
    );
    // What reads now is what the device echoed back.
    let radio = node.radio();
    assert_eq!(radio.profile, Profile::Custom);
    assert_eq!(
        (
            radio.frequency_khz,
            radio.bandwidth_hz,
            radio.spreading_factor,
            radio.coding_rate,
            radio.transmit_limit,
        ),
        (915_125, 125_000, 11, 8, Some(6_553))
    );

    // One the device cannot use, it refuses, and the radio keeps its own.
    node.set_bandwidth(200_000);
    clock.set(2_000);
    node.pump();
    assert_eq!(
        events(&node),
        [NodeEvent::SettingRefused(Setting::Bandwidth)]
    );
    assert_eq!(node.radio().bandwidth_hz, 125_000);
}

#[test]
fn a_refused_change_reads_back_what_the_device_kept() {
    // A radio that cannot reach the band above 900 MHz.
    let mut sim = SimulatedDevice::holding_lists(
        SessionConfig {
            freq_khz_max: 900_000,
            ..config()
        },
        starting_keys(),
    );
    sim.open_device_interface();
    let sim = Rc::new(RefCell::new(sim));
    let (node, clock) = node(&sim);
    events(&node);
    let kept = node.radio().profile;
    let unreachable = VETTED
        .iter()
        .position(|profile| profile.freq_khz > 900_000)
        .unwrap();
    node.set_profile(unreachable);
    assert_eq!(node.radio().profile, Profile::Vetted(unreachable));
    clock.set(1_000);
    node.pump();
    assert_eq!(events(&node), [NodeEvent::SettingRefused(Setting::Profile)]);
    assert_eq!(node.radio().profile, kept);

    // A setting the device does not have is refused before it goes out.
    node.set_forwarding(Forwarding::On);
    assert_eq!(
        events(&node),
        [NodeEvent::SettingRefused(Setting::Forwarding)]
    );
    assert_eq!(node.radio().forwarding, Forwarding::Off);
}

#[test]
fn brightness_and_the_keyboard_are_device_settings() {
    let sim = device();
    let (node, clock) = node(&sim);
    assert_eq!(node.brightness(), 113);
    assert_eq!(
        node.keyboard(),
        KeyboardSettings {
            capitalize: true,
            period: true,
            light: true,
            repeat: node.keyboard().repeat,
        }
    );
    let before = sim.borrow().saved_snapshot().unwrap().to_vec();
    node.set_brightness(0);
    let keyboard = KeyboardSettings {
        capitalize: false,
        period: true,
        light: false,
        ..node.keyboard()
    };
    node.set_keyboard(keyboard);
    assert_eq!(node.brightness(), 0);
    assert_eq!(node.keyboard(), keyboard);
    clock.set(1_000);
    node.pump();
    assert_eq!(node.brightness(), 0);
    assert_eq!(node.keyboard(), keyboard);
    // Saved with the rest, as a switch at the device is.
    assert_ne!(sim.borrow().saved_snapshot().unwrap(), &before[..]);
}

/// Key repeat reaches the device's session, and is saved with the rest.
#[cfg(feature = "key-repeat")]
#[test]
fn key_repeat_is_a_saved_device_setting() {
    use umsh_ux_communicator::model::KeyRepeat;
    let sim = device();
    let (node, clock) = node(&sim);
    assert_eq!(
        node.keyboard().repeat,
        Some(KeyRepeat {
            delay: umsh_ulcp::ids::DEFAULT_KEYBOARD_REPEAT_DELAY_MS,
            interval: umsh_ulcp::ids::DEFAULT_KEYBOARD_REPEAT_INTERVAL_MS,
        })
    );
    let before = sim.borrow().saved_snapshot().unwrap().to_vec();
    let repeat = Some(KeyRepeat {
        delay: 0,
        interval: 33,
    });
    node.set_keyboard(KeyboardSettings {
        repeat,
        ..node.keyboard()
    });
    clock.set(1_000);
    node.pump();
    assert_eq!(node.keyboard().repeat, repeat);
    assert_ne!(sim.borrow().saved_snapshot().unwrap(), &before[..]);
}

/// Built for a keyboard whose keys do not repeat, the communicator has no
/// key repeat to offer.
#[cfg(not(feature = "key-repeat"))]
#[test]
fn without_key_repeat_there_is_none_to_offer() {
    let sim = device();
    let (node, _) = node(&sim);
    assert_eq!(node.keyboard().repeat, None);
}

#[cfg(feature = "sound")]
#[test]
fn sound_is_a_saved_device_setting() {
    let sim = device();
    let (node, clock) = node(&sim);
    assert_eq!(node.sound_enabled(), Some(true));
    assert_eq!(node.sound_volume(), umsh_ulcp::ids::DEFAULT_SOUND_VOLUME);
    let before = sim.borrow().saved_snapshot().unwrap().to_vec();
    node.set_sound_enabled(false);
    node.set_sound_volume(40);
    assert_eq!(node.sound_enabled(), Some(false));
    clock.set(1_000);
    node.pump();
    assert_eq!(node.sound_enabled(), Some(false));
    assert_eq!(node.sound_volume(), 40);
    assert_ne!(sim.borrow().saved_snapshot().unwrap(), &before[..]);
}

/// Built without a sounder, the communicator has no sound to offer.
#[cfg(not(feature = "sound"))]
#[test]
fn without_a_sounder_there_is_no_sound() {
    let sim = device();
    let (node, _) = node(&sim);
    assert_eq!(node.sound_enabled(), None);
}

#[test]
fn a_new_device_is_not_set_up_until_setup_finishes() {
    let sim = device();
    let (node, clock) = node(&sim);
    assert!(!node.setup_complete());
    let before = sim.borrow().saved_snapshot().unwrap().to_vec();
    node.set_setup_complete(true);
    assert!(node.setup_complete());
    clock.set(1_000);
    node.pump();
    assert!(node.setup_complete());
    assert_ne!(sim.borrow().saved_snapshot().unwrap(), &before[..]);
}

#[test]
fn refusing_strangers_is_a_saved_device_setting() {
    let sim = device();
    let (node, clock) = node(&sim);
    assert_eq!(node.refuse_strangers(), Some(false));
    let before = sim.borrow().saved_snapshot().unwrap().to_vec();
    node.set_refuse_strangers(true);
    assert_eq!(node.refuse_strangers(), Some(true));
    clock.set(1_000);
    node.pump();
    assert_eq!(node.refuse_strangers(), Some(true));
    assert_ne!(sim.borrow().saved_snapshot().unwrap(), &before[..]);
}

/// Whom the chats last published as accepted.
static PUBLISHED: std::sync::Mutex<Vec<[u8; 32]>> = std::sync::Mutex::new(Vec::new());

fn publish(keys: &[[u8; 32]]) {
    *PUBLISHED.lock().unwrap() = keys.to_vec();
}

/// The device's administrator.
const DEE: PublicKey = PublicKey([0x3d; 32]);

/// Refusing strangers, text that asked for no acknowledgment is judged by
/// its sender's key: one accepted in a group-direct chat is taken in a
/// direct one, and one accepted in a direct chat is taken in a
/// group-direct one, while a stranger's is dropped. What asked for
/// acknowledgment the device node judged before acknowledging it, and is
/// never dropped: whoever sent it.
#[test]
fn refusing_strangers_judges_each_sender_by_key() {
    let sim = device();
    let (node, clock) = started(&sim);
    node.publish_accepted(publish);
    let group = GroupKey([0x5a; 32]);
    let alice = PublicKey([0x37; 32]);
    let robin = PublicKey([0x38; 32]);
    let sam = PublicKey([0x39; 32]);
    let hear = |group: Option<&GroupKey>, from: PublicKey, body: &str, acked: bool| {
        let payload = composed_to(from, group.copied(), body);
        node.arrive(Arrival::Text(addressed_frame(group, from, &payload, acked)));
    };

    // Alice's group-direct message opens a request, which the user takes
    // up; Robin's direct chat is opened from here.
    hear(Some(&group), alice, "Over by the gate", false);
    assert_eq!(node.request_count(), 1);
    node.accept_chat(node.request_at(0).unwrap());
    assert!(PUBLISHED.lock().unwrap().contains(&alice.0));
    node.direct_chat(&address_of(&robin), "Robin", &node.avatar())
        .unwrap();
    assert!(PUBLISHED.lock().unwrap().contains(&robin.0));

    node.set_refuse_strangers(true);
    clock.set(1_000);
    node.pump();
    assert_eq!(node.refuse_strangers(), Some(true));
    events(&node);

    // Alice's direct message, which asked for no acknowledgment, opens a
    // chat of the user's.
    hear(None, alice, "Hello", false);
    let direct = node
        .find_direct_chat(&address_of(&alice))
        .expect("Alice's direct message was kept");
    assert!(!node.chat(direct).unwrap().request);

    // Robin's group-direct message is kept too.
    let before = node.chat_count();
    hear(Some(&group), robin, "Coming round", false);
    assert_eq!(node.chat_count(), before + 1);
    assert_eq!(node.request_count(), 0);
    assert_eq!(node.strangers_refused(), 0);

    // A stranger's is dropped, group-direct or direct. Nothing here asks
    // the device node, so this holds while its set is unnamed or has
    // overflowed and it admits everyone.
    hear(Some(&group), sam, "Anyone there?", false);
    hear(None, sam, "Anyone there?", false);
    assert_eq!(node.strangers_refused(), 2);
    assert_eq!(node.chat_count(), before + 1);
    assert_eq!(node.request_count(), 0);

    // What the device node acknowledged from a stranger, as it does while
    // its set is unnamed or has overflowed, or before the user declined
    // them, is kept, as a request; so is the administrator's, which it
    // admits besides.
    hear(None, sam, "Anyone there?", true);
    assert_eq!(node.strangers_refused(), 2);
    assert_eq!(node.request_count(), 1);
    hear(None, DEE, "Checking in", true);
    assert_eq!(node.strangers_refused(), 2);
    assert_eq!(node.request_count(), 2);

    // The administrator's text that asked for none, the chats judge as
    // anyone's: the user has not accepted them.
    hear(Some(&group), DEE, "Checking in again", false);
    assert_eq!(node.strangers_refused(), 3);
}

#[test]
fn auto_lock_is_a_device_setting_and_0_is_never() {
    let sim = device();
    let (node, clock) = node(&sim);
    assert_eq!(node.auto_lock(), 30);
    node.set_auto_lock(0);
    clock.set(1_000);
    node.pump();
    assert_eq!(node.auto_lock(), 0);
    // The device raises too short a time to the shortest it keeps.
    node.set_auto_lock(3);
    clock.set(2_000);
    node.pump();
    assert_eq!(node.auto_lock(), 10);
}

#[test]
fn statistics_are_read_only_while_watched() {
    let mut sim = SimulatedDevice::holding_lists(
        SessionConfig {
            stats: Some(Box::leak(Box::new(umsh_ulcp::stats::StatsLedger::new()))),
            ..config()
        },
        starting_keys(),
    );
    sim.open_device_interface();
    let sim = Rc::new(RefCell::new(sim));
    let (node, clock) = node(&sim);
    events(&node);
    // Nothing is read until someone looks.
    assert_eq!(node.statistics().sent, None);
    node.watch_statistics(true);
    clock.set(1_000);
    node.pump();
    let read = node.statistics();
    assert_eq!(read.sent, Some(0));
    assert!(read.uptime.is_some());
    assert!(read.last_restart.is_some());
    assert!(events(&node).contains(&NodeEvent::SettingsChanged));
    // Read again on its schedule, and not once let go of.
    assert!(node.next_deadline() <= Some(1_000 + STATISTICS_READ_MS));
    node.watch_statistics(false);
    assert!(node.next_deadline() > Some(1_000 + STATISTICS_READ_MS));
}

#[test]
fn the_zone_and_the_hours_are_device_settings() {
    let mut sim = SimulatedDevice::holding_lists(
        SessionConfig {
            time: Some(TimeConfig),
            ..config()
        },
        starting_keys(),
    );
    sim.open_device_interface();
    let sim = Rc::new(RefCell::new(sim));
    let (node, clock) = node(&sim);
    events(&node);
    assert_eq!(Node::clock(&node).zone, Rule::UTC);
    assert!(Node::clock(&node).hour24);
    let before = sim.borrow().saved_snapshot().map(<[u8]>::to_vec);
    node.set_zone("CET-1CEST,M3.5.0,M10.5.0/3");
    node.set_hour24(false);
    clock.set(1_000);
    node.pump();
    clock.set(4_000);
    node.pump();
    assert_eq!(Node::clock(&node).zone.std_offset_min(), 60);
    assert!(!Node::clock(&node).hour24);
    assert!(!events(&node).contains(&NodeEvent::SettingRefused(Setting::Clock)));
    assert_ne!(sim.borrow().saved_snapshot().map(<[u8]>::to_vec), before);
    // A rule the device cannot read is refused.
    node.set_zone("PST8PDT,M3.2.0");
    clock.set(5_000);
    node.pump();
    assert!(events(&node).contains(&NodeEvent::SettingRefused(Setting::Clock)));
    assert_eq!(Node::clock(&node).zone.std_offset_min(), 60);
}

/// What a phone attached to the device changes, the node hears.
#[test]
fn a_change_an_attached_phone_makes_reaches_the_node() {
    let sim = device();
    let (node, clock) = node(&sim);
    events(&node);
    sim.borrow_mut().attach();
    while sim.borrow_mut().take_outbound().is_some() {}

    let mut request = [0u8; 32];
    let len = frame::prop_set(&mut request, 2, prop::DEV_NAME, b"Willow").unwrap();
    let mut encoded = vec![0u8; hdlc::max_encoded_len(len)];
    let len = hdlc::encode_frame(&request[..len], &mut encoded).unwrap();
    sim.borrow_mut().ingest(&encoded[..len], 2_000).unwrap();

    clock.set(2_000);
    node.pump();
    assert_eq!(events(&node), [NodeEvent::SettingsChanged]);
    assert_eq!(node.device_name(), "Willow");
}

#[test]
fn the_address_and_share_link_come_from_the_device_identity() {
    let sim = device();
    {
        let (node, _) = node(&sim);
        assert_eq!(node.address(), "");
        assert!(!node.started());
        assert_eq!(node.share_uri(Shareable::Identity), None);
    }
    identify(&sim);
    let (node, _) = node(&sim);
    let address = node.address();
    assert_eq!(address.len(), 44);
    let uri = node.share_uri(Shareable::Identity).unwrap();
    assert_eq!(uri.as_str(), format!("umsh:n:{address}"));
    assert_eq!(node.share_uri(Shareable::Group(99)), None);
}

// ─── Chats ───────────────────────────────────────────────────────────

/// A communicator starts out on Public and `EMERGENCY`, and its chats
/// for them are there before anything arrives.
#[test]
fn a_communicator_starts_out_on_public_and_emergency() {
    let sim = device();
    let (node, _) = started(&sim);
    let names: Vec<String> = chats(&node)
        .iter()
        .map(|chat| chat.name.as_str().into())
        .collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"Public".into()), "{names:?}");
    assert!(names.contains(&"EMERGENCY".into()), "{names:?}");
}

/// A group a phone joins is listed by its short group ID alone; its chat
/// appears once the device node's key for it is learned.
#[test]
fn a_group_joined_elsewhere_is_taken_from_the_device_node() {
    let sim = device();
    let (node, clock) = started(&sim);
    let crew = GroupKey([0x5c; 32]);
    phone_inserts(&sim, prop::DEV_GROUP_KEYS, &crew.0);
    clock.set(2_000);
    node.pump();
    assert!(node.misses_group_keys());
    assert_eq!(chats(&node).len(), 2);

    node.learn_group_keys(&[WellKnownGroups::derive().public, crew]);
    assert!(!node.misses_group_keys());
    let names: Vec<String> = chats(&node)
        .iter()
        .map(|chat| chat.name.as_str().into())
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
    assert!(
        names.iter().any(|name| name.starts_with("Group ")),
        "{names:?}"
    );
}

/// A group joined by its name is held by the device, and shared by the
/// name its key derives from.
#[test]
fn a_group_is_joined_by_its_name_and_shared_by_it() {
    let sim = device();
    let (node, clock) = started(&sim);
    assert_eq!(node.inspect_group(" "), GroupEntry::Empty);
    assert_eq!(node.inspect_group("Trail Crew"), GroupEntry::Public);
    assert_eq!(node.inspect_group("trail:crew"), GroupEntry::Invalid);
    assert_eq!(node.inspect_group("umsh:gs:"), GroupEntry::Empty);

    let crew = node.add_group("Trail Crew").unwrap();
    assert_eq!(crew.name, "Trail Crew");
    assert_eq!(
        crew.kind,
        ChatKind::Group {
            access: GroupAccess::Public
        }
    );
    clock.set(1_000);
    node.pump();
    assert!(
        !events(&node)
            .iter()
            .any(|event| matches!(event, NodeEvent::ChatRemoved(_)))
    );
    let uri = node.share_uri(Shareable::Group(crew.id)).unwrap();
    assert_eq!(uri.as_str(), "umsh:gs:trail%20crew");
    // The same group, by its invitation: joined already.
    assert_eq!(node.add_group(&uri).unwrap().id, crew.id);
    assert_eq!(node.add_group("public").unwrap().name, "Public");
    assert_eq!(chats(&node).len(), 3);

    // The device holds it: a node started over it again lists it.
    drop(node);
    assert!(node_over(&sim).misses_group_keys());
}

/// The base58 digits of `key`.
fn digits(key: &GroupKey) -> String {
    String::from_utf8(umsh_core::base58::encode(&key.0).to_vec()).unwrap()
}

/// A private group's invitation is read as it is typed, joined under
/// the name it gives, and shared as it came.
#[test]
fn a_private_group_is_joined_by_its_invitation() {
    let sim = device();
    let (node, _) = started(&sim);
    let key = GroupKey([0x6d; 32]);
    let uri = format!("umsh:gk:{}?n=Base%20Camp", digits(&key));
    assert_eq!(
        node.inspect_group("umsh:gk"),
        GroupEntry::Partial { missing: 44 }
    );
    assert_eq!(
        node.inspect_group(&uri[..20]),
        GroupEntry::Partial { missing: 32 }
    );
    assert_eq!(node.inspect_group("umsh:gk:0"), GroupEntry::Invalid);
    assert_eq!(node.inspect_group(&uri), GroupEntry::Private);
    // The deprecated kinds are still read.
    let deprecated = uri.replacen("umsh:gk:", "UMSH:ck:", 1);
    assert_eq!(node.inspect_group(&deprecated), GroupEntry::Private);

    let camp = node.add_group(&uri).unwrap();
    assert_eq!(camp.name, "Base Camp");
    assert_eq!(
        camp.kind,
        ChatKind::Group {
            access: GroupAccess::Private
        }
    );
    assert_eq!(
        node.share_uri(Shareable::Group(camp.id)).unwrap().as_str(),
        uri
    );
}

/// A message that is a whole invitation is shown as one, and joining it
/// under another name shares it by that name.
#[test]
fn an_invitation_in_a_message_is_joined() {
    let sim = device();
    let (node, clock) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let key = GroupKey([0x6d; 32]);
    let uri = format!("umsh:gk:{}?n=Base%20Camp", digits(&key));
    let payload = composed(robin, public, "Robin", &format!(" {uri}\n"));
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    let invite = node
        .message(chat, message)
        .unwrap()
        .invite()
        .cloned()
        .unwrap();
    assert_eq!(&*invite.name, "Base Camp");
    assert_eq!(invite.access, GroupAccess::Private);
    assert_eq!(invite.key, key.0);

    let camp = node.join(&invite, "Camp").unwrap();
    assert_eq!(camp.name, "Camp");
    clock.set(1_000);
    node.pump();
    assert_eq!(node.join(&invite, "Camp").unwrap().id, camp.id);
    assert_eq!(
        node.share_uri(Shareable::Group(camp.id)).unwrap().as_str(),
        format!("umsh:gk:{}?n=Camp", digits(&key))
    );

    // Text around an invitation is a message, not an invitation.
    let ash = PublicKey([0x38; 32]);
    let payload = composed(ash, public, "Ash", &format!("join {uri}"));
    node.arrive(Arrival::Text(received(&public, ash, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    assert_eq!(node.message(chat, message).unwrap().card, None);
}

/// A group the device has no room for goes again, chat and all.
#[test]
fn a_group_the_device_will_not_hold_goes_again() {
    let sim = device();
    let (node, clock) = started(&sim);
    // Public and EMERGENCY, and six more, fill the device's list.
    for index in 0..6 {
        node.add_group(&format!("crew{index}")).unwrap();
        clock.set(1_000 * (index + 1));
        node.pump();
    }
    events(&node);
    assert_eq!(chats(&node).len(), 8);

    let more = node.add_group("one too many").unwrap();
    assert_eq!(chats(&node).len(), 9);
    clock.set(10_000);
    node.pump();
    assert!(events(&node).contains(&NodeEvent::ChatRemoved(more.id)));
    assert_eq!(chats(&node).len(), 8);
    assert_eq!(node.chat(more.id), None);
}

/// A chat the store evicts to keep within its quota is told to the
/// interface as removed.
#[test]
fn a_chat_evicted_for_room_is_removed() {
    let sim = device();
    identify(&sim);
    let clock: &'static TestClock = Box::leak(Box::new(TestClock::default()));
    // Public and EMERGENCY, and one more; no requests.
    let quota = Quota {
        chats: 3,
        requests: 0,
        ..Quota::DEFAULT
    };
    let node = CommunicatorNode::new(
        Port(sim.clone()),
        MemoryStore::with_quota(quota),
        GroupCrypto::software(),
        &std::alloc::System,
        clock,
        Seeds {
            session_id: 1,
            jitter_seed: 2,
        },
    );
    node.pump();
    assert!(node.started());
    events(&node);

    let robin = node
        .direct_chat(&address_of(&PublicKey([0x37; 32])), "", &node.avatar())
        .unwrap();
    assert!(
        !events(&node)
            .iter()
            .any(|event| matches!(event, NodeEvent::ChatRemoved(_)))
    );
    // Opening another, Robin's empty chat is the least worth keeping.
    let ash = node
        .direct_chat(&address_of(&PublicKey([0x38; 32])), "", &node.avatar())
        .unwrap();
    assert!(events(&node).contains(&NodeEvent::ChatRemoved(robin.id)));
    assert_eq!(node.chat(robin.id), None);
    assert!(node.chat(ash.id).is_some());
    assert_eq!(chats(&node).len(), 3);
}

/// This node's code carries its contact, read afresh: who it is, signed,
/// and mobile, as a communicator's device identity starts out, so it
/// carries no position.
#[test]
fn the_identity_link_carries_a_signed_mobile_contact() {
    let sim = device();
    let (node, clock) = started(&sim);
    node.set_name("Juniper");
    clock.set(1_000);
    node.pump();
    node.read_contact();
    clock.set(2_000);
    node.pump();
    let uri = node.share_uri(Shareable::Identity).unwrap();
    let rest = uri.strip_prefix("umsh:n:").unwrap();
    let (address, contact) = rest.split_once(':').expect("a contact follows the address");
    assert_eq!(address, node.address().as_str());
    let blob = umsh_uri::decode_base58_bytes(contact).unwrap();
    let contact = NodeIdentityPayload::from_bytes(&blob).unwrap();
    assert_eq!(contact.name.as_deref(), Some("Juniper"));
    assert!(contact.signature.is_some());
    assert!(contact.capabilities.contains(NodeCapabilities::MOBILE));
    assert_eq!(contact.location, None);
}

/// A group left goes, chat and all, and stays gone: the device lets go
/// of it, the well-known Public as much as one joined here.
#[test]
fn a_group_left_goes_and_stays_gone() {
    let sim = device();
    let (node, clock) = started(&sim);
    let crew = node.add_group("Trail Crew").unwrap();
    let public = node.add_group("public").unwrap();
    clock.set(1_000);
    node.pump();
    events(&node);

    node.leave_group(public.id);
    node.leave_group(crew.id);
    let left = events(&node);
    assert!(
        left.contains(&NodeEvent::ChatRemoved(public.id)),
        "{left:?}"
    );
    assert!(left.contains(&NodeEvent::ChatRemoved(crew.id)), "{left:?}");
    for step in 2..5 {
        clock.set(1_000 * step);
        node.pump();
    }
    assert_eq!(node.chat(public.id), None);
    assert_eq!(node.chat(crew.id), None);
    let kept = |node: &CommunicatorNode<Port>| -> Vec<String> {
        chats(node)
            .iter()
            .map(|chat| chat.name.as_str().into())
            .collect()
    };
    assert_eq!(kept(&node), ["EMERGENCY"]);

    drop(node);
    assert_eq!(kept(&node_over(&sim)), ["EMERGENCY"]);
}

/// A chat renamed goes by the new name, and by its group's own again
/// once the name is taken away; one muted says so.
#[test]
fn a_chat_is_renamed_and_muted() {
    let sim = device();
    let (node, _) = started(&sim);
    let crew = node.add_group("Trail Crew").unwrap();
    events(&node);
    node.rename_chat(crew.id, Some("Crew"));
    assert_eq!(events(&node), [NodeEvent::ChatChanged(crew.id)]);
    assert_eq!(node.chat(crew.id).unwrap().name, "Crew");
    node.rename_chat(crew.id, None);
    assert_eq!(node.chat(crew.id).unwrap().name, "Trail Crew");
    node.set_muted(crew.id, true);
    assert!(node.chat(crew.id).unwrap().muted);
}

/// A message on `public` arrives in its chat, under the name its sender
/// gave, with what the radio said about it.
#[test]
fn a_public_message_arrives_with_its_sender_and_details() {
    let sim = device();
    let (node, clock) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let payload = composed(robin, public, "Robin", "Anyone near the trailhead?");

    clock.set(5_000);
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let arrived = events(&node);
    let Some(&NodeEvent::Arrived { chat, message }) = arrived
        .iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived: {arrived:?}");
    };
    assert!(arrived.contains(&NodeEvent::IdentitiesLearned));

    let summary = node.chat(chat).unwrap();
    assert_eq!(summary.name, "Public");
    assert!(summary.unread);
    assert_eq!(summary.preview, "Robin: Anyone near the trailhead?");

    let shown = node.message(chat, message).unwrap();
    assert_eq!(&*shown.text, "Anyone near the trailhead?");
    assert_eq!(shown.sender.unwrap().name, "Robin");
    assert_eq!(shown.time, Some(STARTED + 5));

    let details = node.details(chat, message).unwrap();
    assert_eq!(details.time, Some(STARTED + 5));
    assert_eq!(details.rssi, Some(-97));
    assert_eq!(details.snr, Some(65));
    assert!(
        !details.sender_verified,
        "a group's key proves only membership"
    );

    let member = node.member(chat, message).unwrap();
    assert_eq!(member.sender.name, "Robin");
    assert_eq!(member.address.unwrap().len(), 44);

    assert_eq!(node.rows(chat), 1);
    assert_eq!(node.row_message(chat, 0).unwrap().id, message);

    node.opened(chat);
    assert!(!node.chat(chat).unwrap().unread);
}

/// A message on `EMERGENCY` is signed, so its details say its sender is
/// who it claims to be.
#[test]
fn an_emergency_message_shows_its_sender_verified() {
    let sim = device();
    let (node, clock) = started(&sim);
    let emergency = WellKnownGroups::derive().emergency;
    let robin = PublicKey([0x37; 32]);
    let payload = composed(robin, emergency, "Robin", "Smoke at the trailhead");

    clock.set(5_000);
    node.arrive(Arrival::Text(received(&emergency, robin, &payload)));
    let Some((chat, message)) = events(&node).into_iter().find_map(|event| match event {
        NodeEvent::Arrived { chat, message } => Some((chat, message)),
        _ => None,
    }) else {
        panic!("nothing arrived");
    };
    assert!(node.details(chat, message).unwrap().sender_verified);
}

/// A test message on `EMERGENCY` is kept and shown, but asks for no one's
/// attention until the operator asks to hear of them: it does not arrive,
/// and leaves its chat read.
#[test]
fn a_test_message_on_emergency_is_quiet_unless_asked_for() {
    let sim = device();
    let (node, clock) = started(&sim);
    let emergency = WellKnownGroups::derive().emergency;
    // Each from someone new: one sender's session would start each
    // message at the same sequence number, as a repeat of the first.
    let arrived = |from: u8, text: &str| {
        let sender = PublicKey([from; 32]);
        let payload = composed(sender, emergency, "Robin", text);
        node.arrive(Arrival::Text(received(&emergency, sender, &payload)));
        events(&node).into_iter().find_map(|event| match event {
            NodeEvent::Arrived { chat, .. } => Some(chat),
            _ => None,
        })
    };

    clock.set(5_000);
    assert_eq!(arrived(0x37, " test: radio check"), None);
    let chat = chats(&node)
        .into_iter()
        .find(|summary| summary.name == "EMERGENCY")
        .expect("joined from the start");
    assert!(!chat.unread);
    assert_eq!(chat.preview, "Robin:  test: radio check");

    clock.set(6_000);
    assert_eq!(
        arrived(0x38, "Smoke at the trailhead"),
        Some(chat.id),
        "anything else on EMERGENCY arrives"
    );
    node.opened(chat.id);

    assert!(!node.test_message_alerts());
    node.set_test_message_alerts(true);
    clock.set(7_000);
    node.pump();
    assert!(node.test_message_alerts());
    assert_eq!(arrived(0x39, "TEST: again"), Some(chat.id));
    assert!(node.chat(chat.id).unwrap().unread);
}

/// Only `EMERGENCY` has test messages: anywhere else, `TEST:` is words.
#[test]
fn test_on_another_group_arrives_like_anything_else() {
    let sim = device();
    let (node, clock) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let payload = composed(robin, public, "Robin", "TEST: radio check");
    clock.set(5_000);
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    assert!(
        events(&node)
            .iter()
            .any(|event| matches!(event, NodeEvent::Arrived { .. }))
    );
}

/// A sender who gives no name is shown by their address.
#[test]
fn a_sender_without_a_name_is_shown_by_address() {
    let sim = device();
    let (node, _) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let quiet = PublicKey([0x91; 32]);
    let payload = composed(quiet, public, "", "hello");
    node.arrive(Arrival::Text(received(&public, quiet, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    let sender = node.message(chat, message).unwrap().sender.unwrap();
    assert!(sender.name.starts_with("Member "), "{}", sender.name);
}

/// A draft of only whitespace is not kept.
#[test]
fn drafts_are_kept_until_cleared() {
    let sim = device();
    let (node, _) = started(&sim);
    let chat = chats(&node)[0].id;
    node.save_draft(chat, "Back at six");
    assert_eq!(node.chat(chat).unwrap().draft.text(), "Back at six");
    node.save_draft(chat, "   ");
    assert_eq!(node.chat(chat).unwrap().draft.text(), "");
}

// ─── The transcript by row ───────────────────────────────────────────

/// A member's own chat session on the group `key`, under the Sender
/// Handle `handle`, and the conversation it speaks in.
fn member_session(from: PublicKey, key: GroupKey, handle: &str) -> (ChatFacade, ConversationKey) {
    let mut facade: ChatFacade = ChatFacade::new(
        DirectAndGroupProfile,
        from,
        EngineConfig::default(),
        Seeds {
            session_id: 7,
            jitter_seed: 8,
        },
    );
    facade
        .groups_mut()
        .register(short_id(&key), key, None, None);
    facade.set_local_handle(handle);
    (
        facade,
        ConversationKey::GroupChat {
            group: short_id(&key),
        },
    )
}

/// What `facade` sends of `intent`, the payload of one frame, and what a
/// later message can say it is about.
fn spoken(
    facade: &mut ChatFacade,
    conversation: ConversationKey,
    intent: ComposeIntent<'_>,
) -> (Option<RegardingRef>, Vec<u8>) {
    let batch = facade.compose(conversation, 1, intent, None, 0).unwrap();
    let handle = batch
        .mutations
        .first()
        .map(|mutation| RegardingRef::Handle(mutation.handle));
    let outbound = facade.commit(batch).unwrap();
    (handle, outbound.transmissions()[0].payload.to_vec())
}

fn text(body: &str) -> ComposeIntent<'_> {
    ComposeIntent::Text {
        body,
        status: false,
    }
}

/// The chat on Public, once something has been heard on it.
fn public_chat<S: ChatStore>(node: &CommunicatorNode<Port, S>) -> u32 {
    chats(node)
        .iter()
        .find(|chat| chat.name == "Public")
        .expect("Public is listed")
        .id
}

/// Each row's message of `chat`, oldest first.
fn row_ids<S: ChatStore>(node: &CommunicatorNode<Port, S>, chat: u32) -> Vec<u32> {
    (0..node.rows(chat))
        .map(|row| node.row_id(chat, row).unwrap())
        .collect()
}

/// Each row's text of `chat`, oldest first.
fn row_texts<S: ChatStore>(node: &CommunicatorNode<Port, S>, chat: u32) -> Vec<String> {
    (0..node.rows(chat))
        .map(|row| String::from(&*node.row_message(chat, row).unwrap().text))
        .collect()
}

/// A group's transcript reads by row, oldest first: who said each, and
/// when, as its neighbors see it.
#[test]
fn a_group_reads_by_row() {
    let sim = device();
    let (node, clock) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let (mut robin, conversation) = member_session(PublicKey([0x37; 32]), public, "Robin");
    let (mut ash, _) = member_session(PublicKey([0x38; 32]), public, "Ash");
    for (at, (from, body)) in [
        (0x37, "Anyone near the trailhead?"),
        (0x37, "Two of us"),
        (0x38, "Behind you"),
    ]
    .into_iter()
    .enumerate()
    {
        clock.set(1_000 * (at as u64 + 1));
        let session = if from == 0x37 { &mut robin } else { &mut ash };
        let (_, payload) = spoken(session, conversation, text(body));
        node.arrive(Arrival::Text(received(
            &public,
            PublicKey([from; 32]),
            &payload,
        )));
    }
    let chat = public_chat(&node);
    clock.set(4_000);
    let mine = node.send(chat, "On my way", None, false).unwrap();
    events(&node);

    assert_eq!(
        row_texts(&node, chat),
        [
            "Anyone near the trailhead?",
            "Two of us",
            "Behind you",
            "On my way"
        ]
    );
    assert_eq!(*row_ids(&node, chat).last().unwrap(), mine.id);
    assert_eq!(node.row_id(chat, 4), None);
    let names: Vec<Option<String>> = (0..4)
        .map(|row| {
            let neighbor = node.neighbor(chat, row).unwrap();
            assert_eq!(neighbor.presence, Presence::Present);
            neighbor
                .sender
                .map(|sender| String::from(sender.name.as_str()))
        })
        .collect();
    assert_eq!(
        names,
        [
            Some("Robin".into()),
            Some("Robin".into()),
            Some("Ash".into()),
            None
        ]
    );
    assert_eq!(
        node.neighbor(chat, 3).unwrap().direction,
        Direction::Outbound
    );
    assert_eq!(node.time_before(chat, 0), None);
    assert_eq!(node.time_before(chat, 2), Some(STARTED + 2));
    assert!(node.depart().is_some());
    assert_eq!(node.latest_sent(chat), Some(mine.id));
}

/// Messages missed and asked for again are one row while they are on
/// their way, and their own rows as each comes. Having spoken in the
/// group lately, the node asks for them on its own.
#[test]
fn a_run_on_its_way_again_is_one_row_until_it_comes() {
    let sim = device();
    let (node, _) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let key = PublicKey([0x37; 32]);
    let (mut robin, conversation) = member_session(key, public, "Robin");
    let payloads: Vec<Vec<u8>> = ["one", "two", "three", "four"]
        .into_iter()
        .map(|body| spoken(&mut robin, conversation, text(body)).1)
        .collect();
    let hear = |payload: &[u8]| node.arrive(Arrival::Text(received(&public, key, payload)));
    let chat = public_chat(&node);
    node.send(chat, "Here", None, false).unwrap();
    hear(&payloads[0]);
    hear(&payloads[3]);
    assert_eq!(node.rows(chat), 4, "{:?}", row_ids(&node, chat));
    let pending = node.neighbor(chat, 2).unwrap();
    assert_eq!(pending.presence, Presence::PendingRepair);
    assert_eq!(node.neighbor(chat, 3).unwrap().presence, Presence::Present);

    hear(&payloads[1]);
    assert_eq!(node.rows(chat), 5);
    assert_eq!(node.neighbor(chat, 2).unwrap().presence, Presence::Present);
    assert_eq!(
        node.neighbor(chat, 3).unwrap().presence,
        Presence::PendingRepair
    );

    hear(&payloads[2]);
    assert_eq!(
        row_texts(&node, chat),
        ["Here", "one", "two", "three", "four"]
    );
}

/// A node that has not spoken in a group lately leaves a message it
/// missed there for the user to ask for: each one its own row, asked for
/// by itself.
#[test]
fn a_message_missed_while_quiet_waits_to_be_asked_for() {
    let sim = device();
    let (node, _) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let key = PublicKey([0x37; 32]);
    let (mut robin, conversation) = member_session(key, public, "Robin");
    let payloads: Vec<Vec<u8>> = ["one", "two", "three", "four"]
        .into_iter()
        .map(|body| spoken(&mut robin, conversation, text(body)).1)
        .collect();
    let hear = |payload: &[u8]| node.arrive(Arrival::Text(received(&public, key, payload)));
    hear(&payloads[0]);
    hear(&payloads[3]);
    let chat = public_chat(&node);
    assert_eq!(node.rows(chat), 4, "{:?}", row_ids(&node, chat));
    for row in 1..3 {
        assert_eq!(
            node.neighbor(chat, row).unwrap().presence,
            Presence::Missing
        );
    }

    let missing = node.row_id(chat, 1).unwrap();
    assert!(node.request_repair(chat, missing));
    assert_eq!(
        node.neighbor(chat, 1).unwrap().presence,
        Presence::PendingRepair
    );
    assert_eq!(node.neighbor(chat, 2).unwrap().presence, Presence::Missing);
    // Not one this node received.
    assert!(!node.request_repair(chat, node.row_id(chat, 0).unwrap()));

    hear(&payloads[1]);
    assert_eq!(node.neighbor(chat, 1).unwrap().presence, Presence::Present);
}

/// The heap, counted while one thread asks it to be.
struct Counting;

thread_local! {
    static COUNTING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
}

// SAFETY: every call goes on to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        _ = COUNTING.try_with(|counting| {
            if counting.get() {
                ALLOCATIONS.set(ALLOCATIONS.get() + 1);
            }
        });
        // SAFETY: the caller's promises are the system allocator's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: as for `alloc`.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static HEAP: Counting = Counting;

/// How many times `read` took from the heap.
fn allocations(read: impl FnOnce()) -> usize {
    ALLOCATIONS.set(0);
    COUNTING.set(true);
    read();
    COUNTING.set(false);
    ALLOCATIONS.get()
}

/// What a row's neighbors read of it takes nothing from the heap, even
/// beside messages that carry reactions.
#[test]
fn reading_a_row_for_its_neighbors_allocates_nothing() {
    let sim = device();
    let (node, clock) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin_key = PublicKey([0x37; 32]);
    let ash_key = PublicKey([0x38; 32]);
    let (mut robin, conversation) = member_session(robin_key, public, "Robin");
    let (mut ash, _) = member_session(ash_key, public, "Ash");
    let (asked, payload) = spoken(&mut robin, conversation, text("Anyone near the trailhead?"));
    node.arrive(Arrival::Text(received(&public, robin_key, &payload)));
    clock.set(2_000);
    let (_, payload) = spoken(&mut ash, conversation, text("Behind you"));
    node.arrive(Arrival::Text(received(&public, ash_key, &payload)));
    let (_, payload) = spoken(
        &mut robin,
        conversation,
        ComposeIntent::Reply {
            body: "+1",
            regarding: asked.unwrap(),
            status: true,
        },
    );
    node.arrive(Arrival::Text(received(&public, robin_key, &payload)));
    let chat = public_chat(&node);
    clock.set(3_000);
    node.send(chat, "On my way", None, false).unwrap();
    let last = node.rows(chat) - 1;
    node.react(
        chat,
        node.row_id(chat, last).unwrap(),
        Some(Reaction::Heart),
    );
    assert!(!node.row_message(chat, 0).unwrap().reactions.is_empty());
    assert!(!node.row_message(chat, last).unwrap().reactions.is_empty());

    // The rows are taken once, after the store changes; what is read of
    // them after takes nothing.
    assert_eq!(node.rows(chat), 3);
    let taken = allocations(|| {
        for row in 0..3 {
            assert!(node.neighbor(chat, row).is_some());
            node.time_before(chat, row);
            node.row_id(chat, row);
        }
        _ = node.latest_sent(chat);
    });
    assert_eq!(taken, 0);
    // The whole message, its reactions with it, is kept from when it was
    // read above; it is taken again only once something changes.
    assert_eq!(allocations(|| _ = node.row_message(chat, 0)), 0);
    node.react(chat, node.row_id(chat, 0).unwrap(), None);
    assert!(allocations(|| _ = node.row_message(chat, 0)) > 0);
}

// ─── Sending ─────────────────────────────────────────────────────────

/// Robin's address, as typed.
fn address_of(key: &PublicKey) -> String {
    umsh_core::base58::encode(&key.0)
        .iter()
        .map(|&digit| char::from(digit))
        .collect()
}

/// Nothing is composed before the device node has measured what a frame
/// carries, and a conversation it has not measured takes the least any
/// measured one carries.
#[test]
fn an_unmeasured_conversation_takes_the_smallest_budget() {
    let sim = device();
    let (node, _) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    let chat = node
        .direct_chat(&address_of(&robin), "Robin", &node.avatar())
        .unwrap();
    for query in node.budget_queries() {
        node.learn_budget(query.conversation(), None);
    }
    assert_eq!(node.max_body_len(chat.id), None);
    assert!(node.send(chat.id, "On my way", None, false).is_none());

    // Robin is not registered with the device node, so its chat goes
    // unmeasured.
    let mut smallest = usize::MAX;
    for (budget, query) in (90..).zip(node.budget_queries()) {
        let measured = query.peer().is_none().then_some(budget);
        if let Some(budget) = measured {
            smallest = smallest.min(budget);
        }
        node.learn_budget(query.conversation(), measured);
    }
    assert_eq!(smallest, 90);
    let body: String = core::iter::repeat_n('x', 400).collect();
    node.send(chat.id, &body, None, false).unwrap();
    let mut frames = 0;
    while let Some(departure) = node.depart() {
        assert!(departure.payload().len() <= smallest);
        frames += 1;
        if !node.departed(departure, Sent::Unsendable) {
            break;
        }
    }
    assert!(frames > 1);
}

/// A chat's draft grows only to the longest message the chat takes, and a
/// measurement that changes that lists the chat anew.
#[test]
fn a_draft_grows_only_to_what_its_chat_takes() {
    let sim = device();
    let (node, _) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    let chat = node
        .direct_chat(&address_of(&robin), "Robin", &node.avatar())
        .unwrap();
    let whole = node.max_body_len(chat.id).unwrap();
    let limit = |node: &CommunicatorNode<Port>| node.chat(chat.id).unwrap().draft.storage().limit();
    assert_eq!(limit(&node), whole.min(MESSAGE_LEN));
    events(&node);

    for query in node.budget_queries() {
        node.learn_budget(query.conversation(), Some(120));
    }
    let smaller = node.max_body_len(chat.id).unwrap();
    assert!(smaller < whole.min(MESSAGE_LEN));
    assert!(events(&node).contains(&NodeEvent::ChatChanged(chat.id)));
    assert_eq!(limit(&node), smaller);
    let mut draft = node.chat(chat.id).unwrap().draft;
    let long: String = core::iter::repeat_n('x', smaller + 1).collect();
    assert!(!draft.insert_str(&long));
    assert!(draft.insert_str(&long[1..]));

    // The same measurement again changes no chat.
    for query in node.budget_queries() {
        node.learn_budget(query.conversation(), Some(120));
    }
    assert!(!events(&node).contains(&NodeEvent::ChatChanged(chat.id)));
}

/// A direct message is kept as Sending and handed to the device node; a
/// frame that cannot go makes it Undelivered, and a retry sends it again.
#[test]
fn a_direct_message_goes_out_and_can_be_retried() {
    let sim = device();
    let (node, _) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    let avatar = node.avatar();
    let chat = node
        .direct_chat(&address_of(&robin), "Robin", &avatar)
        .unwrap();
    assert_eq!(chat.name, "Robin");
    assert_eq!(
        chat.kind,
        ChatKind::Peer {
            hops: None,
            manual: false
        }
    );
    events(&node);

    let message = node.send(chat.id, "On my way", None, false).unwrap();
    assert_eq!(message.delivery, Delivery::Sending);
    assert_eq!(message.direction, Direction::Outbound);
    let departure = node.depart().expect("the message leaves");
    assert!(node.depart().is_none(), "one frame");

    assert!(node.departed(departure, Sent::Unsendable));
    // Announced as having come out, so the interface can say so.
    let settled = NodeEvent::Settled {
        chat: chat.id,
        message: message.id,
    };
    assert!(events(&node).contains(&settled));
    let failed = node.message(chat.id, message.id).unwrap();
    assert_eq!(failed.delivery, Delivery::Undelivered);

    assert!(node.retry(chat.id, message.id));
    assert_eq!(
        node.message(chat.id, message.id).unwrap().delivery,
        Delivery::Sending
    );
    // Read by row too, before any word on it.
    assert_eq!(
        node.row_message(chat.id, 0).unwrap().delivery,
        Delivery::Sending
    );
    assert_eq!(node.latest_sent(chat.id), Some(message.id));
    let again = node.depart().expect("the message leaves again");
    events(&node);
    assert!(node.departed(again, Sent::Unsendable));
    assert_eq!(
        node.message(chat.id, message.id).unwrap().delivery,
        Delivery::Undelivered
    );
    // Failing again comes out again.
    assert!(events(&node).contains(&settled));
}

/// A node over the store kept on `flash`, started.
fn node_on(
    sim: &Rc<RefCell<SimulatedDevice>>,
    flash: &SharedFlash,
) -> CommunicatorNode<Port, FlashMapStore<SharedFlash>> {
    node_and_clock_on(sim, flash).0
}

/// As [`node_on`], with the clock the node reads.
fn node_and_clock_on(
    sim: &Rc<RefCell<SimulatedDevice>>,
    flash: &SharedFlash,
) -> (
    CommunicatorNode<Port, FlashMapStore<SharedFlash>>,
    &'static TestClock,
) {
    let clock: &'static TestClock = Box::leak(Box::new(TestClock::default()));
    let buffer = Box::leak(vec![0u8; umsh_communicator::FLASH_BUFFER_LEN].into_boxed_slice());
    let size = flash.0.borrow().bytes().len() as u32;
    let store = FlashMapStore::mount(
        FlashMap::new(flash.clone(), 0..size, buffer),
        Quota::DEFAULT,
    )
    .unwrap();
    let node = CommunicatorNode::new(
        Port(sim.clone()),
        store,
        GroupCrypto::software(),
        &std::alloc::System,
        clock,
        Seeds {
            session_id: 1,
            jitter_seed: 2,
        },
    );
    node.pump();
    assert!(node.started());
    while node.next_event().is_some() {}
    measure(&node);
    (node, clock)
}

/// A node started again over the same flash has its chats, and carries a
/// conversation's sequence on rather than resetting it.
#[test]
fn a_restarted_node_keeps_its_chats_and_its_sequence() {
    let sim = device();
    identify(&sim);
    let flash = SharedFlash::new(64 * 4096);
    let robin = PublicKey([0x37; 32]);

    let first = node_on(&sim, &flash);
    let chat = first
        .direct_chat(&address_of(&robin), "Robin", &first.avatar())
        .unwrap();
    let said = first.send(chat.id, "On my way", None, false).unwrap();
    let departed = first.depart().unwrap();
    let before = umsh_text::codec::parse(departed.payload()).unwrap();
    let before = before.sequence.unwrap().message_id;
    drop(first);

    let second = node_on(&sim, &flash);
    let mut kept = Chats::new();
    second.chats(&mut kept);
    let chat = kept.iter().find(|kept| kept.name == "Robin").unwrap();
    let message = second.message(chat.id, said.id).unwrap();
    assert_eq!(&*message.text, "On my way");

    second.send(chat.id, "Almost there", None, false).unwrap();
    let departed = second.depart().unwrap();
    let after = umsh_text::codec::parse(departed.payload()).unwrap();
    assert!(!after.sequence_reset, "the stream goes on");
    assert_eq!(after.sequence.unwrap().message_id, before.wrapping_add(1));
}

/// A message on its way, but not yet sent, when the node stopped reads
/// Undelivered once it starts again, and a retry sends it under its wire
/// ID, with word of it reaching the message.
#[test]
fn a_message_cut_off_by_a_restart_can_be_retried() {
    let sim = device();
    identify(&sim);
    let flash = SharedFlash::new(64 * 4096);
    let robin = PublicKey([0x37; 32]);

    let first = node_on(&sim, &flash);
    let chat = first
        .direct_chat(&address_of(&robin), "Robin", &first.avatar())
        .unwrap();
    let said = first.send(chat.id, "On my way", None, false).unwrap();
    let departed = first.depart().unwrap();
    let wire = umsh_text::codec::parse(departed.payload()).unwrap();
    let wire = wire.sequence.unwrap().message_id;
    drop(first);

    let second = node_on(&sim, &flash);
    assert_eq!(
        second.message(chat.id, said.id).unwrap().delivery,
        Delivery::Undelivered
    );
    assert!(second.retry(chat.id, said.id));
    assert_eq!(
        second.message(chat.id, said.id).unwrap().delivery,
        Delivery::Sending
    );
    let again = second.depart().expect("the message leaves again");
    let resent = umsh_text::codec::parse(again.payload()).unwrap();
    assert_eq!(resent.sequence.unwrap().message_id, wire);
    assert!(second.departed(again, Sent::Unsendable));
    assert_eq!(
        second.message(chat.id, said.id).unwrap().delivery,
        Delivery::Undelivered
    );
}

/// Sending clears the chat's draft, and the chat moves to the top.
#[test]
fn sending_clears_the_draft() {
    let sim = device();
    let (node, _) = started(&sim);
    let chat = chats(&node)[1].id;
    node.save_draft(chat, "Back at six");
    let message = node.send(chat, "Back at six", None, false).unwrap();
    assert_eq!(&*message.text, "Back at six");
    let summary = node.chat(chat).unwrap();
    assert_eq!(summary.draft.text(), "");
    assert_eq!(chats(&node)[0].id, chat);
    // A group message goes as one multicast.
    assert!(node.depart().is_some());
}

/// A reaction is kept on what it is about, and sent.
#[test]
fn a_reaction_is_kept_and_sent() {
    let sim = device();
    let (node, _) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let payload = composed(robin, public, "Robin", "Anyone near the trailhead?");
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    node.react(chat, message, Some(Reaction::Heart));
    let reacted = node.message(chat, message).unwrap();
    assert!(
        reacted
            .reactions
            .iter()
            .any(|r| r.reaction == Reaction::Heart && r.mine)
    );
    assert_eq!(node.row_message(chat, 0).unwrap(), reacted);
    assert!(node.depart().is_some());
}

/// A reply or an edit whose target cannot be told still shows, and says
/// what it is.
#[test]
fn a_message_about_something_unknown_is_shown_and_says_so() {
    let sim = device();
    let (node, _) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);

    // Sequence 7, then a Regarding too narrow for a group, and a body.
    let payload = [0x21, 0x07, 0x21, 0x03, 0xFF, b'h', b'i'];
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    let shown = node.message(chat, message).unwrap();
    assert_eq!(&*shown.text, "hi");
    let quote = shown.reply.expect("a reply says it is one");
    assert!(quote.unknown);
    assert_eq!(&*quote.text, "Reply to an unknown message");
    assert_eq!(quote.name, None);

    // Sequence 8, an edit of a message never held, and a body.
    let payload = [0x21, 0x08, 0x31, 0x03, 0xFF, b'y', b'o'];
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    assert_eq!(row_texts(&node, chat), ["hi", "yo"]);
    let last = node.row_message(chat, 1).unwrap();
    assert!(last.unknown_original);
    assert!(!last.edited);
}

/// A status message reads as its sender's name followed by its text, and
/// the chat list says it the same way.
#[test]
fn a_status_message_opens_with_its_senders_name() {
    let sim = device();
    let (node, _) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);

    // Message Type 1, then Sequence 7, and a body.
    let payload = [0x01, 0x01, 0x21, 0x07, 0xFF, b'w', b'a', b'v', b'e', b's'];
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    let shown = node.message(chat, message).unwrap();
    assert_eq!(&*shown.text, "waves");
    let name = shown.status.expect("status text names its sender");
    assert_eq!(*name, *shown.sender.unwrap().name);
    assert!(node.neighbor(chat, 0).unwrap().status);

    // Typed as a new message, the prefix makes it status text; in reply to
    // one, it is the reply's text.
    let mine = node.send(chat, "/me nods", None, false).unwrap();
    assert_eq!(&*mine.text, "nods");
    assert!(mine.status.is_some());
    let reply = node.send(chat, "/me nods", Some(message), false).unwrap();
    assert_eq!(&*reply.text, "/me nods");
    assert_eq!(reply.status, None);
    assert!(reply.reply.is_some());
}

/// Robin's reaction to their own message on Public reaches its chips, and
/// taking it back clears them.
#[test]
fn a_reaction_from_another_node_is_shown_and_withdrawn() {
    let sim = device();
    let (node, _) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let mut facade: ChatFacade = ChatFacade::new(
        DirectAndGroupProfile,
        robin,
        EngineConfig::default(),
        Seeds {
            session_id: 7,
            jitter_seed: 8,
        },
    );
    facade
        .groups_mut()
        .register(short_id(&public), public, None, None);
    let conversation = ConversationKey::GroupChat {
        group: short_id(&public),
    };
    fn say(
        facade: &mut ChatFacade,
        conversation: ConversationKey,
        intent: ComposeIntent<'_>,
    ) -> (Option<RegardingRef>, Vec<u8>) {
        let batch = facade.compose(conversation, 1, intent, None, 0).unwrap();
        let handle = batch
            .mutations
            .first()
            .map(|mutation| RegardingRef::Handle(mutation.handle));
        let outbound = facade.commit(batch).unwrap();
        (handle, outbound.transmissions()[0].payload.to_vec())
    }
    let (asked, payload) = say(
        &mut facade,
        conversation,
        ComposeIntent::Text {
            body: "Anyone near the trailhead?",
            status: false,
        },
    );
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };

    let regarding = asked.unwrap();
    for (body, shown) in [("+1", Some(Reaction::ThumbsUp)), ("", None)] {
        let (_, payload) = say(
            &mut facade,
            conversation,
            ComposeIntent::Reply {
                body,
                regarding,
                status: true,
            },
        );
        node.arrive(Arrival::Text(received(&public, robin, &payload)));
        assert!(
            events(&node).contains(&NodeEvent::MessageChanged { chat, message }),
            "{body:?}"
        );
        let reactions = node.message(chat, message).unwrap().reactions;
        let theirs: Vec<_> = reactions
            .iter()
            .map(|r| (r.reaction, r.count, r.mine))
            .collect();
        assert_eq!(
            theirs,
            shown.map(|r| (r, 1, false)).into_iter().collect::<Vec<_>>()
        );
        // Details say who.
        let reactors = node.details(chat, message).unwrap().reactors;
        let who: Vec<_> = reactors
            .iter()
            .map(|r| (r.name.as_deref().map(String::from), r.reaction))
            .collect();
        let robin_shown = format!("Member {}", &address_of(&robin)[..4]);
        assert_eq!(
            who,
            shown
                .map(|r| (Some(robin_shown.clone()), r))
                .into_iter()
                .collect::<Vec<_>>()
        );
    }

    // Mine is listed as mine.
    node.react(chat, message, Some(Reaction::Heart));
    let reactors = node.details(chat, message).unwrap().reactors;
    assert_eq!(reactors.len(), 1);
    assert_eq!(reactors[0].name, None);
    assert_eq!(reactors[0].reaction, Reaction::Heart);
}

/// A reply arrives quoting whom and what it answers.
#[test]
fn a_reply_quotes_what_it_answers() {
    let sim = device();
    let (node, _) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let mut facade: ChatFacade = ChatFacade::new(
        DirectAndGroupProfile,
        robin,
        EngineConfig::default(),
        Seeds {
            session_id: 7,
            jitter_seed: 8,
        },
    );
    facade
        .groups_mut()
        .register(short_id(&public), public, None, None);
    facade.set_local_handle("Robin");
    let conversation = ConversationKey::GroupChat {
        group: short_id(&public),
    };
    let mut say = |intent| {
        let batch = facade.compose(conversation, 1, intent, None, 0).unwrap();
        let handle = batch
            .mutations
            .first()
            .map(|m| RegardingRef::Handle(m.handle));
        let outbound = facade.commit(batch).unwrap();
        (handle, outbound.transmissions()[0].payload.to_vec())
    };
    let (asked, payload) = say(ComposeIntent::Text {
        body: "Anyone near the trailhead?",
        status: false,
    });
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let (_, payload) = say(ComposeIntent::Reply {
        body: "Never mind, found them",
        regarding: asked.unwrap(),
        status: false,
    });
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let arrived: Vec<_> = events(&node)
        .into_iter()
        .filter_map(|event| match event {
            NodeEvent::Arrived { chat, message } => Some((chat, message)),
            _ => None,
        })
        .collect();
    let &(chat, message) = arrived.last().unwrap();
    let reply = node.message(chat, message).unwrap().reply.unwrap();
    assert_eq!(reply.name.as_deref(), Some("Robin"));
    assert_eq!(&*reply.text, "Anyone near the trailhead?");
}

// ─── Peers ───────────────────────────────────────────────────────────

/// How a frame came, one link away or more.
fn rx(hop_count: u8) -> RxSummary {
    RxSummary {
        rssi_dbm: Some(-97),
        snr_centibels: Some(65),
        lqi: None,
        hop_count: Some(hop_count),
        route_hints: Vec::new(),
        source_authenticated: true,
        sender_authenticated: true,
        forward_secret: false,
        ack_requested: false,
        buffered_age_s: 0,
    }
}

/// A chatting node's identity, named `name`.
fn chatter(name: &str) -> NodeIdentityPayload {
    let mut bytes = vec![
        NodeRole::Chat.as_byte(),
        NodeCapabilities::TEXT_MESSAGES.bits(),
        name.len() as u8,
    ];
    bytes.extend_from_slice(name.as_bytes());
    NodeIdentityPayload::from_bytes(&bytes).unwrap()
}

/// A node heard is found by a word of its name, until it is saved.
#[test]
fn a_heard_node_is_found_by_name() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    clock.set(5_000);
    node.arrive(Arrival::Identity {
        key: robin,
        identity: chatter("Robin Ridge"),
        payload: Vec::new(),
        update: IdentityUpdate::Replace,
        rx: rx(1),
    });
    clock.set(65_000);
    let found = node.find_heard("rid");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "Robin Ridge");
    assert_eq!(found[0].distance, "Nearby");
    assert_eq!(found[0].age, "1m");
    assert_eq!(found[0].address.as_str(), address_of(&robin));
    assert!(node.find_heard("trail").is_empty());

    // Its direct chat is called by its own name.
    let avatar = node.avatar();
    let chat = node
        .direct_chat(&address_of(&robin), "Robin Ridge", &avatar)
        .unwrap();
    assert_eq!(chat.name, "Robin Ridge");
    assert_eq!(
        chat.kind,
        ChatKind::Peer {
            hops: Some(1),
            manual: false
        }
    );
}

/// A member saved is kept by the device, listed among the peers, and let
/// go of again.
#[test]
fn a_saved_member_is_kept_by_the_device() {
    let sim = device();
    let (node, clock) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let payload = composed(robin, public, "Robin", "Anyone near the trailhead?");
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    let member = node.member(chat, message).unwrap();
    assert!(!member.saved);
    let summary = node.save_peer(&member).unwrap();
    assert_eq!(summary.name, "Robin");
    assert!(node.member(chat, message).unwrap().saved);

    clock.set(1_000);
    node.pump();
    let listed = peers(&node);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, summary.id);
    // Another node over the device reads it there.
    assert_eq!(peers(&node_over(&sim)).len(), 1);
    let detail = node.peer_detail(summary.id).unwrap();
    assert_eq!(detail.address.as_str(), address_of(&robin));
    events(&node);

    node.forget_peer(summary.id);
    assert_eq!(
        events(&node),
        [NodeEvent::PeerRemoved(summary.id), NodeEvent::HeardChanged]
    );
    clock.set(2_000);
    node.pump();
    assert!(peers(&node).is_empty());
    assert!(peers(&node_over(&sim)).is_empty());
    assert!(!node.member(chat, message).unwrap().saved);
}

/// A node only heard has a page of its own but no row among the peers.
#[test]
fn an_unsaved_node_has_a_page_but_no_row() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    clock.set(5_000);
    node.arrive(Arrival::Identity {
        key: robin,
        identity: chatter("Robin Ridge"),
        payload: Vec::new(),
        update: IdentityUpdate::Replace,
        rx: rx(1),
    });
    assert!(events(&node).contains(&NodeEvent::HeardChanged));
    let peer = node.keep_peer(&address_of(&robin)).expect("heard, so kept");
    assert!(events(&node).is_empty(), "kept already: nothing written");
    let summary = node.peer(peer).unwrap();
    assert_eq!(summary.name, "Robin Ridge");
    assert!(!summary.saved);
    let detail = node.peer_detail(peer).unwrap();
    assert!(!detail.saved);
    assert_eq!(detail.secrecy, None);
    assert_eq!(detail.advertised.as_deref(), Some("Robin Ridge"));
    assert!(node.contact_uri(peer).is_some());
    assert!(peers(&node).is_empty());
    // Our own address is never kept.
    assert_eq!(node.keep_peer(&node.address()), None);
}

/// A typed address no record holds is kept once, as a nameless node.
#[test]
fn keeping_a_typed_address_writes_once() {
    let sim = device();
    let (node, _) = started(&sim);
    let lee = address_of(&PublicKey([0x52; 32]));
    let peer = node.keep_peer(&lee).unwrap();
    assert_eq!(events(&node), [NodeEvent::HeardChanged]);
    assert_eq!(node.keep_peer(&lee), Some(peer));
    assert!(events(&node).is_empty());
    assert!(!node.peer(peer).unwrap().saved);
    assert!(peers(&node).is_empty());
}

/// Saving a node from its page keeps its id, and the device holds it
/// through the next pump. Naming it saves it too.
#[test]
fn saving_from_the_page_keeps_the_id_and_the_device_holds_it() {
    let sim = device();
    let (node, clock) = started(&sim);
    let lee = PublicKey([0x52; 32]);
    let peer = node.keep_peer(&address_of(&lee)).unwrap();
    events(&node);
    node.save_kept_peer(peer);
    assert_eq!(
        events(&node),
        [NodeEvent::PeerChanged(peer), NodeEvent::HeardChanged]
    );
    clock.set(1_000);
    node.pump();
    let listed = peers(&node);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, peer);
    assert!(listed[0].saved);
    assert_eq!(peers(&node_over(&sim)).len(), 1);

    let kit = node.keep_peer(&address_of(&PublicKey([0x53; 32]))).unwrap();
    node.set_peer_alias(kit, Some("Kit"));
    clock.set(2_000);
    node.pump();
    assert!(node.peer_detail(kit).unwrap().saved);
    assert_eq!(node.peer(kit).unwrap().name, "Kit");
    assert_eq!(peers(&node_over(&sim)).len(), 2);
}

/// Past the nodes heard it keeps, the oldest is let go, and its page with
/// it.
#[test]
fn the_33rd_node_heard_lets_the_oldest_go() {
    let sim = device();
    let (node, clock) = started(&sim);
    let hear = |n: u8| {
        clock.set(1_000 * u64::from(n));
        node.arrive(Arrival::Identity {
            key: PublicKey([n; 32]),
            identity: chatter("Hiker"),
            payload: Vec::new(),
            update: IdentityUpdate::Replace,
            rx: rx(1),
        });
    };
    hear(1);
    let first = node.keep_peer(&address_of(&PublicKey([1; 32]))).unwrap();
    for n in 2..=32 {
        hear(n);
    }
    events(&node);
    hear(33);
    let events = events(&node);
    assert!(
        events.contains(&NodeEvent::PeerRemoved(first)),
        "{events:?}"
    );
    assert!(node.peer(first).is_none());
}

/// Discover nearby asks once, then waits 40 seconds; an ask that could
/// not be sent gives its wait back, and a stale one does not.
#[test]
fn discover_waits_its_turn_and_a_failed_ask_gives_it_back() {
    let sim = device();
    let (node, clock) = started(&sim);
    clock.set(10_000);
    while node.command().is_some() {}
    assert_eq!(node.discovery_wait(), None);
    assert!(node.discover(DiscoverFilter::Trackers));
    let Some(Command::Discover {
        filter: DiscoverFilter::Trackers,
        ready_at_ms,
    }) = node.command()
    else {
        panic!("nothing asked");
    };
    assert_eq!(ready_at_ms, 50_000);
    assert_eq!(node.discovery_wait(), Some(40));
    assert!(!node.discover(DiscoverFilter::All));
    assert!(node.command().is_none());
    clock.set(49_001);
    assert_eq!(node.discovery_wait(), Some(1));

    // Word of an older ask changes nothing.
    node.arrive(Arrival::Undiscovered { ready_at_ms: 1 });
    assert_eq!(node.discovery_wait(), Some(1));
    node.arrive(Arrival::Undiscovered { ready_at_ms });
    assert_eq!(node.discovery_wait(), None);
    assert!(node.discover(DiscoverFilter::All));
    clock.set(89_001);
    assert_eq!(node.discovery_wait(), None);
}

/// The Heard section is the nodes heard but not saved in the past day,
/// most recently heard first; one that answers an ask stands out while
/// the ask waits.
#[test]
fn the_heard_list_is_unsaved_nodes_of_the_past_day() {
    let sim = device();
    let (node, clock) = started(&sim);
    let hear = |key: u8, name: &str| {
        node.arrive(Arrival::Identity {
            key: PublicKey([key; 32]),
            identity: chatter(name),
            payload: Vec::new(),
            update: IdentityUpdate::Replace,
            rx: rx(1),
        });
    };
    clock.set(1_000);
    hear(0x41, "Old Camp");
    clock.set(1_000 + 25 * 60 * 60 * 1_000);
    hear(0x42, "Basin Ridge");
    clock.set(1_000 + 25 * 60 * 60 * 1_000 + 60_000);
    hear(0x43, "Lena Marsh");
    let lena = node.keep_peer(&address_of(&PublicKey([0x43; 32]))).unwrap();
    node.sort_peers();
    let names = |node: &CommunicatorNode<Port>| -> Vec<String> {
        (0..node.heard_count())
            .filter_map(|i| node.heard_at(i).and_then(|id| node.peer(id)))
            .map(|peer| peer.name.to_string())
            .collect()
    };
    assert_eq!(names(&node), ["Lena Marsh", "Basin Ridge"]);
    assert!(!node.peer(lena).unwrap().answered);

    // Heard again after an ask, it answered.
    assert!(node.discover(DiscoverFilter::All));
    clock.set(1_000 + 25 * 60 * 60 * 1_000 + 70_000);
    events(&node);
    hear(0x42, "Basin Ridge");
    assert!(events(&node).contains(&NodeEvent::HeardChanged));
    node.sort_peers();
    assert_eq!(names(&node), ["Basin Ridge", "Lena Marsh"]);
    let basin = node.heard_at(0).unwrap();
    assert!(node.peer(basin).unwrap().answered);
    assert!(!node.peer(lena).unwrap().answered);
    clock.set(1_000 + 25 * 60 * 60 * 1_000 + 110_000);
    assert!(!node.peer(basin).unwrap().answered);

    // Saved, it moves up.
    node.save_kept_peer(lena);
    node.sort_peers();
    assert_eq!(names(&node), ["Basin Ridge"]);
    assert_eq!(node.peer_at(0), Some(lena));
}

/// A device can hold more peers than it can return from a read. The ones
/// the store says it holds stay saved through a refused read, and a node
/// started again finds them there.
#[test]
fn peers_past_what_a_read_returns_stay_saved() {
    let sim = device();
    let (node, clock) = started(&sim);
    for seed in 1..=12 {
        phone_inserts(&sim, prop::DEV_PEERS, &[seed; 32]);
        let record = sim.borrow().kept_lists().unwrap().to_vec();
        node.keep_device_lists(Some(&record)).unwrap();
        clock.set(u64::from(seed) * 1_000);
        node.pump();
    }
    assert_eq!(peers(&node).len(), 12);

    let record = sim.borrow().kept_lists().unwrap().to_vec();
    let (again, _) = crate::node(&sim);
    again.keep_device_lists(Some(&record)).unwrap();
    let mut out = vec![0; record.len()];
    assert_eq!(again.device_lists(&mut out).unwrap(), Some(&record[..]));
    again.pump();
    assert_eq!(peers(&again).len(), 12);

    node.keep_device_lists(None).unwrap();
    clock.set(20_000);
    node.pump();
    assert!(peers(&node).is_empty());
}

/// A peer a phone saves on the device shows among the peers.
#[test]
fn a_peer_saved_elsewhere_is_listed() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    phone_inserts(&sim, prop::DEV_PEERS, &robin.0);
    clock.set(2_000);
    node.pump();
    let peers = peers(&node);
    assert_eq!(peers.len(), 1);
    assert!(events(&node).contains(&NodeEvent::PeerChanged(peers[0].id)));
}

/// A saved peer's row says how they were heard as soon as a message from
/// them arrives, counting hops as the protocol does, and stops saying
/// where they are once that is old.
#[test]
fn a_saved_peers_row_follows_how_they_are_heard() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    phone_inserts(&sim, prop::DEV_PEERS, &robin.0);
    clock.set(2_000);
    node.pump();
    let peer = peers(&node)[0].id;
    assert_eq!(peers(&node)[0].hops, None);
    events(&node);

    let public = WellKnownGroups::derive().public;
    let payload = composed(robin, public, "Robin", "Anyone near the trailhead?");
    let mut inbound = received(&public, robin, &payload);
    inbound.rx.hop_count = Some(1);
    clock.set(5_000);
    node.arrive(Arrival::Text(inbound));
    assert!(events(&node).contains(&NodeEvent::PeerChanged(peer)));
    assert_eq!(peers(&node)[0].hops, Some(1));
    assert!(peers(&node)[0].signal.is_some());

    // Through one repeater: two hops, and no signal of theirs to show.
    let payload = composed(robin, public, "Robin", "Past the ridge now");
    let mut relayed = received(&public, robin, &payload);
    relayed.rx.hop_count = Some(2);
    node.arrive(Arrival::Text(relayed));
    assert_eq!(peers(&node)[0].hops, Some(2));
    assert_eq!(peers(&node)[0].signal, None);
    events(&node);

    clock.set(5_000 + 29 * 60 * 1_000);
    node.tick();
    assert!(!events(&node).contains(&NodeEvent::PeerChanged(peer)));
    clock.set(5_000 + 30 * 60 * 1_000);
    node.tick();
    assert!(events(&node).contains(&NodeEvent::PeerChanged(peer)));
    let lapsed = &peers(&node)[0];
    assert_eq!(lapsed.hops, None);
    assert_eq!(lapsed.signal, None);
    assert_eq!(lapsed.heard, "30m");
}

/// A saved peer is asked for their identity directly, and listed by the
/// name they answer with.
#[test]
fn a_saved_peer_is_asked_for_their_identity() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    phone_inserts(&sim, prop::DEV_PEERS, &robin.0);
    clock.set(2_000);
    node.pump();
    let peer = peers(&node)[0].id;
    events(&node);

    node.request_peer_identity(peer);
    let Some(Command::AskPeer { peer: asked, .. }) = node.command() else {
        panic!("nothing asked");
    };
    assert_eq!(asked, robin);

    node.arrive(Arrival::Identity {
        key: robin,
        identity: chatter("Robin"),
        payload: Vec::new(),
        update: IdentityUpdate::Replace,
        rx: rx(1),
    });
    assert!(events(&node).contains(&NodeEvent::PeerChanged(peer)));
    assert_eq!(peers(&node)[0].name, "Robin");
}

/// A member saved by the name they gave in a group goes by each name
/// their identity gives after; an alias given here goes before all of
/// them, in their chat as well, until it is taken away.
#[test]
fn a_saved_peer_follows_their_identity_until_given_an_alias() {
    let sim = device();
    let (node, _clock) = started(&sim);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let payload = composed(robin, public, "Robin", "Anyone near the trailhead?");
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    let member = node.member(chat, message).unwrap();
    let peer = node.save_peer(&member).unwrap().id;
    assert_eq!(peers(&node)[0].name, "Robin");
    let avatar = node.avatar();
    let direct = node
        .direct_chat(&address_of(&robin), "Robin", &avatar)
        .unwrap()
        .id;
    let identify = |name| {
        node.arrive(Arrival::Identity {
            key: robin,
            identity: chatter(name),
            payload: Vec::new(),
            update: IdentityUpdate::Replace,
            rx: rx(1),
        })
    };
    let chat_name = || node.chat(direct).unwrap().name;

    identify("Robin Ridge");
    assert_eq!(peers(&node)[0].name, "Robin Ridge");
    identify("Ridge Camp");
    assert_eq!(peers(&node)[0].name, "Ridge Camp");
    assert_eq!(chat_name(), "Ridge Camp");
    events(&node);

    node.set_peer_alias(peer, Some("Rob"));
    let changed = events(&node);
    assert!(changed.contains(&NodeEvent::PeerChanged(peer)));
    assert!(changed.contains(&NodeEvent::ChatChanged(direct)));
    identify("Trail Boss");
    assert_eq!(peers(&node)[0].name, "Rob");
    assert_eq!(chat_name(), "Rob");
    let detail = node.peer_detail(peer).unwrap();
    assert_eq!(detail.alias.as_deref(), Some("Rob"));
    assert_eq!(detail.advertised.as_deref(), Some("Trail Boss"));

    node.set_peer_alias(peer, None);
    assert_eq!(peers(&node)[0].name, "Trail Boss");
    assert_eq!(node.peer_detail(peer).unwrap().alias, None);
}

/// A session with forward secrecy with a saved peer who prefers one is
/// asked for only when something sent under it finds none, and once; it
/// is ended when they no longer prefer one, and what waited on it fails.
#[test]
fn forward_secrecy_is_asked_for_and_kept() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    phone_inserts(&sim, prop::DEV_PEERS, &robin.0);
    clock.set(2_000);
    node.pump();
    let peer = peers(&node)[0].id;
    events(&node);
    let asked = |node: &CommunicatorNode<Port>| match node.command() {
        Some(Command::StartSecrecy { peer, .. }) => peer == robin,
        _ => false,
    };
    // Sends `text` as the composer shows it, which finds no session.
    let say = |node: &CommunicatorNode<Port>, chat, text| {
        let message = node.send(chat, text, None, true).unwrap();
        let departure = node.depart().expect("the message leaves");
        assert!(node.departed(departure, Sent::NoSession));
        node.service();
        message
    };

    node.set_forward_secrecy(peer, true);
    assert!(events(&node).contains(&NodeEvent::PeerChanged(peer)));
    assert!(node.peer_detail(peer).unwrap().forward_secrecy);
    assert!(node.command().is_none(), "not asked until needed");
    let avatar = node.avatar();
    let chat = node
        .direct_chat(&address_of(&robin), "Robin", &avatar)
        .unwrap();
    assert!(node.chat(chat.id).unwrap().forward_secret);
    say(&node, chat.id, "Heading out");
    assert!(asked(&node), "asked when needed");
    say(&node, chat.id, "Almost ready");
    assert!(node.command().is_none(), "asked once");

    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Established,
    });
    assert!(node.command().is_none());
    while let Some(departure) = node.depart() {
        assert!(node.departed(departure, Sent::Unsendable));
    }
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Ended(PfsEndReason::EndedByPeer),
    });
    node.service();
    assert!(node.command().is_none(), "not asked again when it ends");
    say(&node, chat.id, "Leaving now");
    assert!(asked(&node), "asked again when next needed");

    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Failed(PfsFailure::Timeout),
    });
    node.service();
    assert!(node.command().is_none(), "not asked again at once");
    let waiting = say(&node, chat.id, "On my way");
    assert!(asked(&node), "asked again when next needed");

    node.set_forward_secrecy(peer, false);
    assert!(!node.peer_detail(peer).unwrap().forward_secrecy);
    assert!(matches!(
        node.command(),
        Some(Command::EndSecrecy { peer, .. }) if peer == robin
    ));
    assert_eq!(
        node.message(chat.id, waiting.id).unwrap().delivery,
        Delivery::Undelivered,
        "what waited fails"
    );
    node.service();
    assert!(node.command().is_none(), "nor asks for another");
    assert!(!node.chat(chat.id).unwrap().forward_secret);
    node.send(chat.id, "Here", None, false).unwrap();
    let plain = node.depart().expect("the next leaves");
    assert_eq!(plain.forward_secrecy(), Some(false));
    assert!(node.command().is_none(), "no longer asked");
}

/// The PFS session page starts a session whatever Automatic PFS says, and
/// ends one leaving it as it is. Only the device's own request fails: a
/// failure while a session is held leaves it held. How the last ended is
/// kept, and what the device node reads, a retired session's time left
/// included, counts down on the board's clock.
#[test]
fn the_pfs_session_page_starts_and_ends_sessions() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    phone_inserts(&sim, prop::DEV_PEERS, &robin.0);
    clock.set(2_000);
    node.pump();
    let peer = peers(&node)[0].id;
    let status = |node: &CommunicatorNode<Port>| node.peer_detail(peer).unwrap().secrecy;
    let asked = |node: &CommunicatorNode<Port>| matches!(node.command(), Some(Command::StartSecrecy { peer, .. }) if peer == robin);
    assert_eq!(status(&node), Some(SecrecyStatus::None));

    node.load_secrecy(peer);
    assert!(matches!(
        node.command(),
        Some(Command::ReadSecrecy { peer }) if peer == robin
    ));
    node.arrive(Arrival::SecrecyRead {
        peer: robin,
        read: SecrecyRead {
            retired: Some(3 * 3_600_000),
            ..SecrecyRead::default()
        },
    });
    let view = node.secrecy_view(peer).unwrap();
    assert_eq!(view.status, SecrecyStatus::None);
    assert_eq!(view.retired.unwrap().ends_in.as_str(), "3 hr");

    node.start_secrecy(peer);
    assert!(asked(&node), "asked though Automatic PFS is off");
    assert_eq!(status(&node), Some(SecrecyStatus::Starting));
    assert!(!node.peer_detail(peer).unwrap().forward_secrecy);
    while node.command().is_some() {}
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Failed(PfsFailure::Timeout),
    });
    assert_eq!(status(&node), Some(SecrecyStatus::None));
    assert_eq!(
        node.secrecy_view(peer).unwrap().last,
        Some(SecrecyOutcome::NoResponse)
    );

    node.start_secrecy(peer);
    while node.command().is_some() {}
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Established,
    });
    node.arrive(Arrival::SecrecyRead {
        peer: robin,
        read: SecrecyRead {
            active_ms: Some(90 * 60_000),
            requested_here: true,
            ..SecrecyRead::default()
        },
    });
    // A renewal or a stray answer failing leaves the session held.
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Failed(PfsFailure::Timeout),
    });
    assert_eq!(status(&node), Some(SecrecyStatus::Active));
    clock.set(2_000 + 30 * 60_000);
    let view = node.secrecy_view(peer).unwrap();
    assert_eq!(view.status, SecrecyStatus::Active);
    assert_eq!(view.ends_in.as_deref(), Some("60 min"));
    assert!(view.started_here);

    while node.command().is_some() {}
    node.end_secrecy(peer);
    assert!(matches!(
        node.command(),
        Some(Command::EndSecrecy { peer, .. }) if peer == robin
    ));
    assert_eq!(status(&node), Some(SecrecyStatus::None));
    assert_eq!(
        node.secrecy_view(peer).unwrap().last,
        Some(SecrecyOutcome::EndedHere)
    );
    assert!(!node.peer_detail(peer).unwrap().forward_secrecy);
    while node.command().is_some() {}
    node.end_secrecy(peer);
    assert!(
        !matches!(node.command(), Some(Command::EndSecrecy { .. })),
        "nothing left to end"
    );

    // A retired session's end changes no session here.
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Ended(PfsEndReason::Retired),
    });
    assert_eq!(
        node.secrecy_view(peer).unwrap().last,
        Some(SecrecyOutcome::EndedHere)
    );
}

/// The chat with a peer who prefers forward secrecy shows it at once, and
/// what is sent while it does goes under a session or not at all. Finding
/// none, it asks for one and waits for it; when none can be had, it waits
/// to be sent again as it was, or without, as I choose. What is sent
/// otherwise never goes under one.
#[test]
fn a_message_shown_under_forward_secrecy_never_goes_without() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    phone_inserts(&sim, prop::DEV_PEERS, &robin.0);
    clock.set(2_000);
    node.pump();
    let peer = peers(&node)[0].id;
    let avatar = node.avatar();
    let chat = node
        .direct_chat(&address_of(&robin), "Robin", &avatar)
        .unwrap();
    events(&node);
    node.set_forward_secrecy(peer, true);
    assert!(events(&node).contains(&NodeEvent::ChatChanged(chat.id)));
    assert!(node.chat(chat.id).unwrap().forward_secret, "shown at once");
    assert!(node.command().is_none(), "nothing is asked for yet");

    let message = node.send(chat.id, "Meet at the ridge", None, true).unwrap();
    assert!(message.forward_secret);
    let departure = node.depart().expect("the message leaves");
    assert_eq!(departure.forward_secrecy(), Some(true));
    // No session is held yet: it asks for one and waits for it.
    assert!(node.departed(departure, Sent::NoSession));
    node.service();
    assert!(
        matches!(
            node.command(),
            Some(Command::StartSecrecy { peer, .. }) if peer == robin
        ),
        "asked for as it waits"
    );
    assert!(node.depart().is_none(), "it waits for the session");
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Established,
    });
    let departure = node.depart().expect("it leaves under the session");
    assert_eq!(departure.forward_secrecy(), Some(true));
    // The session lapsed before it went: another is asked for.
    assert!(node.departed(departure, Sent::NoSession));
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Ended(PfsEndReason::EndedByPeer),
    });
    node.service();
    assert!(matches!(
        node.command(),
        Some(Command::StartSecrecy { peer, .. }) if peer == robin
    ));
    assert!(node.depart().is_none(), "it waits for the session");
    let waiting = node.message(chat.id, message.id).unwrap();
    assert!(!waiting.delivery.failed());
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Established,
    });
    let resumed = node.depart().expect("it leaves under the new one");
    assert_eq!(resumed.forward_secrecy(), Some(true));

    // That one lapses too, and no other can be had.
    assert!(node.departed(resumed, Sent::NoSession));
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Ended(PfsEndReason::EndedByPeer),
    });
    node.service();
    while node.command().is_some() {}
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Failed(PfsFailure::Timeout),
    });
    let failed = node.message(chat.id, message.id).unwrap();
    assert_eq!(failed.delivery, Delivery::Undelivered, "it never went");
    assert!(failed.forward_secret);

    assert!(node.retry(chat.id, message.id));
    let again = node.depart().expect("it leaves again");
    assert_eq!(again.forward_secrecy(), Some(true), "as it was");
    assert!(node.departed(again, Sent::NoSession));
    node.service();
    assert!(matches!(
        node.command(),
        Some(Command::StartSecrecy { peer, .. }) if peer == robin
    ));
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Failed(PfsFailure::Timeout),
    });

    events(&node);
    assert!(node.retry_without_secrecy(chat.id, message.id));
    assert!(events(&node).contains(&NodeEvent::MessageChanged {
        chat: chat.id,
        message: message.id
    }));
    let without = node.message(chat.id, message.id).unwrap();
    assert!(!without.forward_secret);
    assert_eq!(without.delivery, Delivery::Sending);
    let plain = node.depart().expect("it leaves without");
    assert_eq!(plain.forward_secrecy(), Some(false));
    assert!(node.departed(plain, Sent::Unsendable));

    node.send(chat.id, "Here", None, false).unwrap();
    let held = node.depart().expect("the next leaves");
    assert_eq!(held.forward_secrecy(), Some(false), "though one is held");
}

/// A message sent under a session the peer opened, caught by its end,
/// asks for a session of its own, though the peer is not one who prefers
/// one, and waits for it. When none can be had it is not delivered, and
/// sent again as it was, it asks again.
#[test]
fn a_message_caught_by_its_session_ending_asks_for_another() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    clock.set(2_000);
    node.pump();
    let avatar = node.avatar();
    let chat = node
        .direct_chat(&address_of(&robin), "Robin", &avatar)
        .unwrap();
    let asked = |node: &CommunicatorNode<Port>| {
        matches!(
            node.command(),
            Some(Command::StartSecrecy { peer, .. }) if peer == robin
        )
    };
    // Robin opened a session.
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Established,
    });
    assert!(node.chat(chat.id).unwrap().forward_secret);
    let message = node.send(chat.id, "Meet at the ridge", None, true).unwrap();
    assert!(node.command().is_none(), "one is held");
    let departure = node.depart().expect("the message leaves");
    assert_eq!(departure.forward_secrecy(), Some(true));
    // Robin ended it before it went.
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Ended(PfsEndReason::EndedByPeer),
    });
    assert!(!node.chat(chat.id).unwrap().forward_secret);
    assert!(node.departed(departure, Sent::NoSession));
    node.service();
    assert!(asked(&node), "it asks for another");
    assert!(node.depart().is_none(), "it waits for it");
    assert_eq!(
        node.message(chat.id, message.id).unwrap().delivery,
        Delivery::Sending
    );
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Established,
    });
    let resumed = node.depart().expect("it leaves under the new one");
    assert_eq!(resumed.forward_secrecy(), Some(true));

    // That one ends too, and no other can be had.
    assert!(node.departed(resumed, Sent::NoSession));
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Ended(PfsEndReason::EndedByPeer),
    });
    node.service();
    assert!(asked(&node));
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Failed(PfsFailure::Timeout),
    });
    node.service();
    assert!(node.command().is_none(), "asked once");
    assert_eq!(
        node.message(chat.id, message.id).unwrap().delivery,
        Delivery::Undelivered
    );

    assert!(node.retry(chat.id, message.id));
    let again = node.depart().expect("it leaves again");
    assert_eq!(again.forward_secrecy(), Some(true), "as it was");
    assert!(node.departed(again, Sent::NoSession));
    node.service();
    assert!(asked(&node), "trying again asks for a session");
    assert!(node.depart().is_none(), "it waits for the session");
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Established,
    });
    let resumed = node.depart().expect("it leaves under the session");
    assert_eq!(resumed.forward_secrecy(), Some(true));
}

/// A reaction sent while the chat shows forward secrecy says so, and goes
/// under a session or not at all; one sent otherwise never goes under one.
#[test]
fn a_reaction_under_forward_secrecy_says_so_and_never_goes_without() {
    let sim = device();
    let (node, clock) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    phone_inserts(&sim, prop::DEV_PEERS, &robin.0);
    clock.set(2_000);
    node.pump();
    let peer = peers(&node)[0].id;
    let avatar = node.avatar();
    let chat = node
        .direct_chat(&address_of(&robin), "Robin", &avatar)
        .unwrap();
    let message = node.send(chat.id, "Ridge at noon", None, false).unwrap();
    let plain = node.depart().expect("the message leaves");
    assert!(node.departed(plain, Sent::Unsendable));

    node.set_forward_secrecy(peer, true);
    node.react(chat.id, message.id, Some(Reaction::Heart));
    let reacted = node.message(chat.id, message.id).unwrap();
    assert!(
        reacted
            .reactions
            .iter()
            .any(|r| r.reaction == Reaction::Heart && r.mine && r.forward_secret)
    );
    let departure = node.depart().expect("the reaction leaves");
    assert_eq!(departure.forward_secrecy(), Some(true));
    assert!(node.departed(departure, Sent::NoSession));
    node.service();
    assert!(node.depart().is_none(), "it waits for the session");
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Established,
    });
    let departure = node.depart().expect("it leaves under the session");
    assert_eq!(departure.forward_secrecy(), Some(true));
    assert!(node.departed(departure, Sent::Unsendable));

    node.set_forward_secrecy(peer, false);
    node.arrive(Arrival::Secrecy {
        peer: robin,
        change: Secrecy::Ended(PfsEndReason::EndedByPeer),
    });
    while node.command().is_some() {}
    node.react(chat.id, message.id, Some(Reaction::ThumbsUp));
    let reacted = node.message(chat.id, message.id).unwrap();
    assert!(
        reacted
            .reactions
            .iter()
            .any(|r| r.reaction == Reaction::ThumbsUp && r.mine && !r.forward_secret)
    );
    let departure = node.depart().expect("the next leaves");
    assert_eq!(departure.forward_secrecy(), Some(false));
}

/// A member known only by their hint is asked about on their group,
/// and known by name and address once they answer.
#[test]
fn a_member_known_by_hint_is_asked_for() {
    let sim = device();
    let (node, clock) = started(&sim);
    let crew = GroupKey([0x5C; 32]);
    phone_inserts(&sim, prop::DEV_GROUP_KEYS, &crew.0);
    clock.set(1_000);
    node.pump();
    let robin = PublicKey([0x37; 32]);
    let payload = composed(robin, crew, "", "hello");
    node.arrive(Arrival::Text(group_frame(&crew, robin, false, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    assert_eq!(node.member(chat, message).unwrap().address, None);

    node.request_identity(chat, message);
    let Some(Command::AskGroup { group, hint, .. }) = node.command() else {
        panic!("nothing asked");
    };
    assert_eq!(group, crew);
    assert_eq!(hint, robin.hint());

    clock.set(3_000);
    node.arrive(Arrival::Identity {
        key: robin,
        identity: chatter("Robin"),
        payload: Vec::new(),
        update: IdentityUpdate::Replace,
        rx: rx(2),
    });
    assert!(events(&node).contains(&NodeEvent::IdentitiesLearned));
    let member = node.member(chat, message).unwrap();
    assert_eq!(member.address.as_deref(), Some(address_of(&robin).as_str()));
}

/// Add peer reads an address as far as it goes, and a whole one as the
/// node it names.
#[test]
fn an_address_is_read_as_it_is_typed() {
    let sim = device();
    let (node, _) = started(&sim);
    let robin = PublicKey([0x37; 32]);
    let address = address_of(&robin);
    assert_eq!(node.inspect_peer(""), PeerEntry::Empty);
    assert_eq!(node.inspect_peer("0OIl"), PeerEntry::Invalid);
    let PeerEntry::Partial { missing, .. } = node.inspect_peer(&address[..10]) else {
        panic!("not partial");
    };
    assert_eq!(usize::from(missing), address.len() - 10);
    let PeerEntry::Complete {
        address: whole,
        name,
        ..
    } = node.inspect_peer(&format!("umsh:n:{address}"))
    else {
        panic!("not complete");
    };
    assert_eq!(whole.as_str(), address);
    assert_eq!(name, None);
}

/// A second node over `sim`, as a reboot would start one.
fn node_over(sim: &Rc<RefCell<SimulatedDevice>>) -> CommunicatorNode<Port> {
    let (node, _) = node(sim);
    node.pump();
    node
}

fn peers(node: &CommunicatorNode<Port>) -> Vec<PeerSummary> {
    node.peers()
}

/// `signer`'s chatting identity named `name`, signed by it, and the link
/// that carries it.
fn signed_link(signer: &SoftwareIdentity, name: &str) -> (Vec<u8>, String) {
    let payload = signed_payload(signer, &chatter(name));
    let link = format!(
        "umsh:n:{}:{}",
        address_of(signer.public_key()),
        umsh_uri::encode_base58_bytes(&payload)
    );
    (payload, link)
}

/// `identity`, signed by `signer`.
fn signed_payload(signer: &SoftwareIdentity, identity: &NodeIdentityPayload) -> Vec<u8> {
    let mut buf = [0u8; 128];
    let len = identity.encode_for_signing(&mut buf).unwrap();
    let signature = ready(signer.sign(&buf[..len])).unwrap();
    let mut payload = buf[..len].to_vec();
    payload.extend_from_slice(&signature);
    payload
}

/// An unsigned link for `key`, naming it `name`.
fn unsigned_link(key: &PublicKey, name: &str) -> String {
    let mut buf = [0u8; 64];
    let len = chatter(name).encode(&mut buf).unwrap();
    format!(
        "umsh:n:{}:{}",
        address_of(key),
        umsh_uri::encode_base58_bytes(&buf[..len])
    )
}

fn ready<F: std::future::Future>(future: F) -> F::Output {
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match std::pin::pin!(future).poll(&mut context) {
        std::task::Poll::Ready(value) => value,
        std::task::Poll::Pending => panic!("software signing never waits"),
    }
}

/// What `text`, said on `public` by the member `from`, arrives as.
fn said_on_public(
    node: &CommunicatorNode<Port>,
    from: u8,
    text: &str,
) -> umsh_ux_communicator::model::Message {
    let public = WellKnownGroups::derive().public;
    let member = PublicKey([from; 32]);
    let payload = composed(member, public, "Robin", text);
    node.arrive(Arrival::Text(received(&public, member, &payload)));
    let Some(NodeEvent::Arrived { chat, message }) = events(node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    node.message(chat, message).unwrap()
}

/// A message that is nothing but a node's link shows as its contact, called
/// what its signed identity says, and opening it saves nothing.
#[test]
fn a_contact_in_a_message_shows_as_a_card() {
    let sim = device();
    let (node, _) = started(&sim);
    let kit = SoftwareIdentity::from_secret_bytes(&[0x51; 32]);
    let (_, link) = signed_link(&kit, "Kit");

    let message = said_on_public(&node, 0x37, &link);
    let contact = message.contact().expect("a contact card");
    assert_eq!(&*contact.name, "Kit");
    assert_eq!(contact.key, kit.public_key().0);
    let member = node.known_member(&link).unwrap();
    assert_eq!(member.sender.name, "Kit");
    assert_eq!(
        member.address.as_deref(),
        Some(address_of(kit.public_key()).as_str())
    );
    assert!(!member.saved);
    assert!(peers(&node).is_empty());

    // Text around a link is a message, not a contact.
    assert_eq!(
        said_on_public(&node, 0x38, &format!("this is {link}")).card,
        None
    );

    // A signature that is not the key's leaves the link's name out.
    let ash = SoftwareIdentity::from_secret_bytes(&[0x52; 32]);
    let (_, forged) = signed_link(&kit, "Ash");
    let forged = forged.replace(&address_of(kit.public_key()), &address_of(ash.public_key()));
    let lettering = &address_of(ash.public_key())[..4];
    let message = said_on_public(&node, 0x39, &forged);
    assert_eq!(&*message.contact().unwrap().name, lettering);
    assert_eq!(node.known_member(&forged).unwrap().sender.name, lettering);
}

/// An identity on a frame that may be older than what is kept introduces
/// a node not known yet and never renames one that is; the node's current
/// word does.
#[test]
fn an_identity_out_of_order_only_fills() {
    let sim = device();
    let (node, _) = started(&sim);
    let kit = PublicKey([0x37; 32]);
    let address = address_of(&kit);
    let identify = |name, update| {
        node.arrive(Arrival::Identity {
            key: kit,
            identity: chatter(name),
            payload: Vec::new(),
            update,
            rx: rx(1),
        })
    };
    let name = || node.known_member(&address).unwrap().sender.name;

    identify("Kit", IdentityUpdate::Fill);
    assert_eq!(name(), "Kit");
    identify("Old Kit", IdentityUpdate::Fill);
    assert_eq!(name(), "Kit");
    identify("Kit Carson", IdentityUpdate::Replace);
    assert_eq!(name(), "Kit Carson");
}

/// What a node says of itself is never replaced by what a link says of it.
#[test]
fn a_nodes_own_name_outranks_a_link() {
    let sim = device();
    let (node, _) = started(&sim);
    let kit = *SoftwareIdentity::from_secret_bytes(&[0x51; 32]).public_key();
    let address = address_of(&kit);

    // Someone else's word stands until the node's own arrives.
    assert_eq!(
        node.known_member(&unsigned_link(&kit, "Kay"))
            .unwrap()
            .sender
            .name,
        "Kay"
    );
    node.arrive(Arrival::Identity {
        key: kit,
        identity: chatter("Kit"),
        payload: Vec::new(),
        update: IdentityUpdate::Replace,
        rx: rx(1),
    });
    assert_eq!(node.known_member(&address).unwrap().sender.name, "Kit");
    assert_eq!(
        node.known_member(&unsigned_link(&kit, "Kay"))
            .unwrap()
            .sender
            .name,
        "Kit"
    );
}

/// A saved peer's contact carries their own signed identity, which a node
/// it reaches takes as their own word.
#[test]
fn a_saved_peer_is_shared_with_their_own_signed_identity() {
    let sim = device();
    let (node, _) = started(&sim);
    let kit = SoftwareIdentity::from_secret_bytes(&[0x51; 32]);
    let key = *kit.public_key();
    let (payload, link) = signed_link(&kit, "Kit");
    node.arrive(Arrival::Identity {
        key,
        identity: NodeIdentityPayload::from_bytes(&payload).unwrap(),
        payload: payload.clone(),
        update: IdentityUpdate::Replace,
        rx: rx(1),
    });
    let member = node.known_member(&address_of(&key)).unwrap();
    let saved = node.save_peer(&member).unwrap();
    assert_eq!(node.contact_uri(saved.id).unwrap().as_str(), link);

    let other = device();
    let (elsewhere, _) = started(&other);
    let member = elsewhere.known_member(&link).unwrap();
    assert_eq!(member.sender.name, "Kit");
    assert!(!member.saved);

    // Without an identity kept, the link carries the name known.
    let ash = PublicKey([0x38; 32]);
    node.arrive(Arrival::Identity {
        key: ash,
        identity: chatter("Ash"),
        payload: Vec::new(),
        update: IdentityUpdate::Replace,
        rx: rx(1),
    });
    let saved = node
        .save_peer(&node.known_member(&address_of(&ash)).unwrap())
        .unwrap();
    let link = node.contact_uri(saved.id).unwrap();
    let (address, carried) = link
        .strip_prefix("umsh:n:")
        .and_then(|rest| rest.split_once(':'))
        .unwrap();
    assert_eq!(address, address_of(&ash));
    let carried =
        NodeIdentityPayload::from_bytes(&umsh_uri::decode_base58_bytes(carried).unwrap()).unwrap();
    assert_eq!(carried.name.as_deref(), Some("Ash"));
    assert!(carried.signature.is_none());
}

/// A saved peer's link carries a fixed node's position, signed as the node
/// gave it, but never a mobile node's: that goes without its position, and
/// so unsigned, keeping its name, role, and capabilities.
#[test]
fn a_saved_peers_link_places_only_a_fixed_node() {
    let sim = device();
    let (node, _) = started(&sim);
    let shared = |signer: &SoftwareIdentity, capabilities: NodeCapabilities| {
        let key = *signer.public_key();
        let mut identity = chatter("Kit");
        identity.capabilities |= capabilities;
        identity.location = Some(umsh_node::location::NodeLocation::from_lat_lon(
            44.05, -123.09, 5,
        ));
        identity.altitude_m = Some(130);
        let payload = signed_payload(signer, &identity);
        node.arrive(Arrival::Identity {
            key,
            identity: NodeIdentityPayload::from_bytes(&payload).unwrap(),
            payload: payload.clone(),
            update: IdentityUpdate::Replace,
            rx: rx(1),
        });
        let saved = node
            .save_peer(&node.known_member(&address_of(&key)).unwrap())
            .unwrap();
        let link = node.contact_uri(saved.id).unwrap();
        let (_, carried) = link
            .strip_prefix("umsh:n:")
            .and_then(|rest| rest.split_once(':'))
            .unwrap();
        (payload, umsh_uri::decode_base58_bytes(carried).unwrap())
    };

    let fixed = SoftwareIdentity::from_secret_bytes(&[0x52; 32]);
    let (payload, carried) = shared(&fixed, NodeCapabilities::empty());
    assert_eq!(carried, payload);

    let mobile = SoftwareIdentity::from_secret_bytes(&[0x53; 32]);
    let (_, carried) = shared(&mobile, NodeCapabilities::MOBILE);
    let carried = NodeIdentityPayload::from_bytes(&carried).unwrap();
    assert_eq!(carried.name.as_deref(), Some("Kit"));
    assert_eq!(carried.role, NodeRole::Chat);
    assert_eq!(
        carried.capabilities,
        NodeCapabilities::TEXT_MESSAGES | NodeCapabilities::MOBILE
    );
    assert!(carried.location.is_none());
    assert!(carried.altitude_m.is_none());
    assert!(carried.signature.is_none());
}

/// Whether `node` asks the device node for something `wanted` picks out,
/// among what it asks for now.
fn asks(node: &CommunicatorNode<Port>, wanted: impl Fn(&Command) -> bool) -> bool {
    core::iter::from_fn(|| node.command()).any(|command| wanted(&command))
}

/// Robin, saved on the device, and the ID the node lists them by.
fn saved_robin(
    sim: &Rc<RefCell<SimulatedDevice>>,
    node: &CommunicatorNode<Port>,
    clock: &TestClock,
) -> (PublicKey, u32) {
    let robin = PublicKey([0x37; 32]);
    phone_inserts(sim, prop::DEV_PEERS, &robin.0);
    clock.set(2_000);
    node.pump();
    let peer = peers(node)[0].id;
    events(node);
    (robin, peer)
}

/// The route to a saved peer is the device node's, read when asked for,
/// once however often it is asked, and again whenever they are heard.
#[test]
fn a_saved_peers_route_is_read_from_the_device_node() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    assert_eq!(node.peer_route(peer), None);
    node.load_route(peer);
    node.load_route(peer);
    assert!(matches!(node.command(), Some(Command::ReadRoute { peer }) if peer == robin));
    assert!(node.command().is_none(), "read once");

    let hints = [RepeaterHint([0xA1, 0x01]), RepeaterHint([0xB2, 0x02])];
    let route = || CachedRoute::source(&hints);
    clock.set(62_000);
    node.arrive(Arrival::Route {
        peer: robin,
        route: route(),
        confirmed_age_ms: Some(60_000),
        held: None,
        changed: false,
    });
    assert_eq!(events(&node), [NodeEvent::RouteChanged(peer)]);
    let shown = node.peer_route(peer).unwrap();
    assert_eq!(shown.kind, RouteKind::Source);
    assert_eq!(shown.hops, Some(3));
    let named: Vec<[u8; 2]> = shown.repeaters.iter().map(|r| r.hint).collect();
    assert_eq!(named, [[0xA1, 0x01], [0xB2, 0x02]]);
    assert_eq!(shown.confirmed.as_deref(), Some("1 min ago"));
    assert_eq!(
        node.peer_detail(peer).unwrap().route.as_deref(),
        Some("3 hops")
    );
    // The same route read again a moment later changes nothing.
    clock.set(62_300);
    node.arrive(Arrival::Route {
        peer: robin,
        route: route(),
        confirmed_age_ms: Some(60_300),
        held: None,
        changed: false,
    });
    assert!(events(&node).is_empty());

    let public = WellKnownGroups::derive().public;
    let payload = composed(robin, public, "Robin", "Anyone near the trailhead?");
    node.arrive(Arrival::Text(received(&public, robin, &payload)));
    assert!(asks(
        &node,
        |c| matches!(c, Command::ReadRoute { peer } if *peer == robin)
    ));

    node.reset_route(peer);
    assert!(asks(
        &node,
        |c| matches!(c, Command::ResetRoute { peer } if *peer == robin)
    ));
    node.arrive(Arrival::Route {
        peer: robin,
        route: None,
        confirmed_age_ms: None,
        held: None,
        changed: false,
    });
    assert!(events(&node).contains(&NodeEvent::RouteChanged(peer)));
    assert_eq!(node.peer_route(peer).unwrap().kind, RouteKind::Unknown);
    assert_eq!(
        node.peer_detail(peer).unwrap().route.as_deref(),
        Some("Not learned")
    );
}

/// A route held by hand is asked of the device node and read back as
/// manual, with how far it floods and how long it has left; a read a
/// moment later changes nothing, and once the hold runs out the route is an
/// ordinary one.
/// Forgetting a peer whose route is held by hand tells the chat with them
/// that its header no longer says so.
#[test]
fn forgetting_a_peer_held_by_hand_retells_their_chat() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let chat = node
        .direct_chat(&address_of(&robin), "Robin", &node.avatar())
        .unwrap();
    node.arrive(Arrival::Route {
        peer: robin,
        route: CachedRoute::source(&[RepeaterHint([0xA1, 0x01])]),
        confirmed_age_ms: None,
        held: Some(HeldRoute {
            remaining_ms: 3_600_000,
            flood_hops: 0,
            fallback_acks: 0,
            learned: None,
        }),
        changed: false,
    });
    assert!(matches!(
        node.chat(chat.id).unwrap().kind,
        ChatKind::Peer { manual: true, .. }
    ));
    events(&node);
    node.forget_peer(peer);
    assert!(events(&node).contains(&NodeEvent::ChatChanged(chat.id)));
    assert!(matches!(
        node.chat(chat.id).unwrap().kind,
        ChatKind::Peer { manual: false, .. }
    ));
}

/// A route read before the hold was changed, and answered after the
/// change was asked for, offers nothing: what it says is stale.
#[test]
fn a_route_read_before_a_change_offers_nothing() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let route = || CachedRoute::source(&[RepeaterHint([0xA1, 0x01])]);
    let read = |changed, learned: Option<Learned>| Arrival::Route {
        peer: robin,
        route: route(),
        confirmed_age_ms: None,
        held: Some(HeldRoute {
            remaining_ms: 3_600_000,
            flood_hops: 0,
            fallback_acks: if learned.is_some() { 2 } else { 0 },
            learned,
        }),
        changed,
    };
    let learned = Some(Learned {
        hops: 2,
        via: Some(RepeaterHint([0xB2, 0x02])),
    });
    clock.set(10_000);
    node.arrive(read(false, learned));
    assert!(node.learned_route(peer).is_some());

    // Held anew while a plain read is under way, which then lands.
    node.hold_route(peer, &[[0xA1, 0x01]], 0, 3_600_000);
    assert_eq!(node.learned_route(peer), None);
    node.arrive(read(false, learned));
    assert_eq!(node.learned_route(peer), None, "a stale read");
    // The hold's own answer stands, and so does a read after it.
    node.arrive(read(true, None));
    assert_eq!(node.learned_route(peer), None);
    node.arrive(read(false, learned));
    assert!(node.learned_route(peer).is_some());
}

#[test]
fn a_route_held_by_hand_counts_down_and_then_is_ordinary() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    node.hold_route(peer, &[[0xA1, 0x01]], 1, 3_600_000);
    assert!(asks(&node, |c| matches!(
        c,
        Command::HoldRoute { peer, hints, flood_hops: 1, hold_ms: 3_600_000 }
            if *peer == robin && hints.as_slice() == [RepeaterHint([0xA1, 0x01])]
    )));

    let route = || CachedRoute::source(&[RepeaterHint([0xA1, 0x01])]);
    let held = |remaining_ms| {
        Some(HeldRoute {
            remaining_ms,
            flood_hops: 1,
            fallback_acks: 0,
            learned: None,
        })
    };
    clock.set(10_000);
    node.arrive(Arrival::Route {
        peer: robin,
        route: route(),
        confirmed_age_ms: None,
        held: held(3_600_000),
        changed: false,
    });
    assert_eq!(events(&node), [NodeEvent::RouteChanged(peer)]);
    let manual = node.peer_route(peer).unwrap().manual.unwrap();
    assert_eq!(
        (manual.flood_hops, manual.left.as_str()),
        (1, "60 min left")
    );
    assert_eq!(
        node.peer_detail(peer).unwrap().route.as_deref(),
        Some("Manual \u{B7} 2 hops")
    );

    // Read again half a second on: the same hold.
    clock.set(10_500);
    node.arrive(Arrival::Route {
        peer: robin,
        route: route(),
        confirmed_age_ms: None,
        held: held(3_599_500),
        changed: false,
    });
    assert!(events(&node).is_empty());

    clock.set(10_000 + 3_600_000 - 61_000);
    let manual = node.peer_route(peer).unwrap().manual.unwrap();
    assert_eq!(manual.left.as_str(), "2 min left");
    // Running out is told, so the peer's page stops saying Manual.
    clock.set(10_000 + 3_600_000);
    node.tick();
    assert!(events(&node).contains(&NodeEvent::RouteChanged(peer)));
    let shown = node.peer_route(peer).unwrap();
    assert_eq!(shown.manual, None);
    assert_eq!(shown.kind, RouteKind::Source, "the route itself stays");
    assert_eq!(
        node.peer_detail(peer).unwrap().route.as_deref(),
        Some("2 hops")
    );

    // Only the hold changing is a change too.
    let now = 10_000 + 3_600_000;
    node.arrive(Arrival::Route {
        peer: robin,
        route: route(),
        confirmed_age_ms: None,
        held: held(600_000),
        changed: false,
    });
    assert_eq!(events(&node), [NodeEvent::RouteChanged(peer)]);
    clock.set(now + 1_000);
    node.arrive(Arrival::Route {
        peer: robin,
        route: route(),
        confirmed_age_ms: None,
        held: None,
        changed: false,
    });
    assert_eq!(events(&node), [NodeEvent::RouteChanged(peer)]);
    assert_eq!(node.peer_route(peer).unwrap().manual, None);
}

#[test]
fn a_ping_along_a_route_goes_by_it_and_holds_nothing() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let along = [RepeaterHint([0xA1, 0x01]), RepeaterHint([0xB2, 0x02])];
    node.ping_along(peer, &[along[0].0, along[1].0], 2);
    assert!(asks(&node, |c| matches!(
        c,
        Command::Ping { peer, options, report }
            // A report would teach the route the ping only tests.
            if *peer == robin
                && !report
                && options.source_route.as_deref() == Some(&along[..])
                && options.route_slack == Some(2)
                && options.flood_hops == Some(2)
                && options.trace
                && options.full_source
    )));
    assert_eq!(node.ping_view(peer), Some(PingView::Waiting));
    // An answer that came only once the route had failed says so.
    node.arrive(Arrival::Pong {
        peer: robin,
        round_trip_ms: 3_800,
        rx: rx(4),
        signal: Vec::new(),
        truncated: false,
        flooded: true,
        forward: None,
        retried: false,
    });
    let Some(PingView::Reply(reply)) = node.ping_view(peer) else {
        panic!("no reply");
    };
    assert!(reply.flooded);

    // No hints is direct: an empty source route, which keeps the MAC from
    // sending by the route it holds, and no flood past it.
    node.ping_along(peer, &[], 0);
    assert!(asks(&node, |c| matches!(
        c,
        Command::Ping { options, .. }
            if options.source_route.as_deref() == Some(&[][..])
                && options.flood_hops == Some(0)
    )));
    // A ping along a route holds nothing.
    assert!(!asks(&node, |c| matches!(c, Command::HoldRoute { .. })));
    assert_eq!(node.peer_route(peer).and_then(|route| route.manual), None);
}

/// A direct route shows how this device last heard the peer, and a flood
/// route as many unnamed repeaters as it crosses.
#[test]
fn a_direct_route_has_its_reading_and_a_flood_its_unnamed_repeaters() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let public = WellKnownGroups::derive().public;
    let payload = composed(robin, public, "Robin", "Anyone near the trailhead?");
    let mut inbound = received(&public, robin, &payload);
    inbound.rx = rx(1);
    node.arrive(Arrival::Text(inbound));
    node.arrive(Arrival::Route {
        peer: robin,
        route: Some(CachedRoute::Direct),
        confirmed_age_ms: None,
        held: None,
        changed: false,
    });
    let shown = node.peer_route(peer).unwrap();
    assert_eq!(shown.kind, RouteKind::Direct);
    assert_eq!(shown.signal, Some(Signal { rssi: -97, snr: 65 }));
    assert_eq!(shown.confirmed, None);

    node.arrive(Arrival::Route {
        peer: robin,
        route: CachedRoute::flood(3, &[]),
        confirmed_age_ms: None,
        held: None,
        changed: false,
    });
    let shown = node.peer_route(peer).unwrap();
    assert_eq!(shown.kind, RouteKind::Flood);
    assert_eq!((shown.hops, shown.unnamed), (Some(4), 3));
    assert_eq!(
        node.peer_detail(peer).unwrap().route.as_deref(),
        Some("Flood \u{B7} 4 hops")
    );
}

/// A ping waits until its answer comes, then keeps the path the answer
/// took and how each hop of it was heard, the hop into this device first.
#[test]
fn a_ping_answer_keeps_its_path_and_how_each_hop_was_heard() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    node.ping(peer);
    // It asks how it went out.
    assert!(matches!(
        node.command(),
        Some(Command::Ping { peer, report: true, .. }) if peer == robin
    ));
    assert_eq!(node.ping_view(peer), Some(PingView::Waiting));

    let mut heard = rx(4);
    heard.route_hints = vec![RepeaterHint([0xA1, 0x01]), RepeaterHint([0xB2, 0x02])];
    node.arrive(Arrival::Pong {
        peer: robin,
        round_trip_ms: 1_380,
        rx: heard,
        signal: vec![HopSignal::new(-104, 38), HopSignal::POINT_TO_POINT],
        truncated: false,
        flooded: false,
        forward: None,
        retried: false,
    });
    assert!(events(&node).contains(&NodeEvent::PingSettled(peer)));
    let Some(PingView::Reply(reply)) = node.ping_view(peer) else {
        panic!("no reply");
    };
    assert_eq!(reply.round_trip_ms, 1_380);
    let ways = &reply.ways;
    assert_eq!(ways.back_hops, Some(4));
    let stops: Vec<Stop> = ways.rows.iter().map(|row| row.stop).collect();
    assert_eq!(
        stops,
        [
            Stop::You,
            Stop::Repeater([0xA1, 0x01]),
            Stop::Repeater([0xB2, 0x02]),
            Stop::Peer,
        ]
    );
    // One hop more than were traced: a repeater that named none, between
    // the last named and the peer.
    assert_eq!(
        ways.back_lost,
        Some(LostStretch {
            from_row: 2,
            to_row: 3,
            unnamed: Some(1),
        })
    );
    // The hop into this device first; the one into the farthest named
    // came from the unnamed one, so is left out.
    let hop = |number, heard_by, leg| PingHop {
        way: Way::Back,
        number: Some(number),
        heard_by,
        leg,
    };
    assert_eq!(
        ways.hops.as_slice(),
        [
            hop(
                3,
                1,
                Leg::Heard(Signal {
                    rssi: -104,
                    snr: 38
                })
            ),
            hop(4, 0, Leg::Heard(Signal { rssi: -97, snr: 65 })),
        ]
    );
    // The answer can have taught the device node a route.
    assert!(matches!(node.command(), Some(Command::ReadRoute { peer }) if peer == robin));
}

/// An answer whose trace lost its farthest hops shows the repeaters it
/// names and that more went unnamed: how many when the answer flooded and
/// counted its hops, and an unknown number when it was source-routed and
/// did not. A trace that kept no hop at all is not a direct answer.
#[test]
fn a_truncated_ping_answer_never_shows_a_whole_path() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let nearest = vec![RepeaterHint([0xA1, 0x01])];
    for (hop_count, route_hints, unnamed) in [
        (Some(5), nearest.clone(), Some(3)),
        (None, nearest.clone(), None),
        (None, Vec::new(), None),
    ] {
        node.ping(peer);
        let mut heard = rx(1);
        heard.hop_count = hop_count;
        heard.route_hints = route_hints.clone();
        node.arrive(Arrival::Pong {
            peer: robin,
            round_trip_ms: 2_000,
            rx: heard,
            signal: Vec::new(),
            truncated: true,
            flooded: false,
            forward: None,
            retried: false,
        });
        let Some(PingView::Reply(reply)) = node.ping_view(peer) else {
            panic!("no reply");
        };
        let ways = &reply.ways;
        assert_eq!(ways.back_hops, hop_count);
        let named = ways
            .rows
            .iter()
            .filter(|row| matches!(row.stop, Stop::Repeater(_)))
            .count();
        assert_eq!(named, route_hints.len());
        let lost = ways.back_lost.expect("a lost stretch");
        assert_eq!(lost.unnamed, unnamed, "{hop_count:?} {route_hints:?}");
        // No hop is drawn out of the lost stretch.
        assert!(
            ways.hops
                .iter()
                .all(|hop| usize::from(hop.heard_by) < named)
        );
    }
}

const OUT_ONLY: RepeaterHint = RepeaterHint([0xA1, 0x01]);
const SHARED: RepeaterHint = RepeaterHint([0x5B, 0x02]);
const BACK_ONLY: RepeaterHint = RepeaterHint([0xC3, 0x03]);

/// How a hop's signal reads once carried in a trace.
fn carried(signal: HopSignal) -> Leg {
    Leg::Heard(Signal {
        rssi: signal.rssi_dbm().unwrap(),
        snr: signal.snr_centibels().unwrap(),
    })
}

/// Pings `peer` and answers it with `back` as the answer's own trace, and
/// `forward` as the way out the peer reported.
fn answered(
    node: &CommunicatorNode<Port>,
    robin: PublicKey,
    peer: u32,
    back: &[RepeaterHint],
    signal: Vec<HopSignal>,
    forward: Option<WayTrace>,
    retried: bool,
) -> PingReply {
    node.ping(peer);
    let mut heard = rx(back.len() as u8 + 1);
    heard.route_hints = back.to_vec();
    node.arrive(Arrival::Pong {
        peer: robin,
        round_trip_ms: 1_200,
        rx: heard,
        signal,
        truncated: false,
        flooded: false,
        forward,
        retried,
    });
    let Some(PingView::Reply(reply)) = node.ping_view(peer) else {
        panic!("no reply");
    };
    reply
}

/// An answer with the way out lays out both ways: a repeater both crossed
/// on one row, one each crossed on a row of its own, and each hop numbered
/// from its way's sender and heard by the row it reached.
#[test]
fn a_reported_way_out_shares_rows_with_the_way_back() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let (out_a, out_b) = (HopSignal::new(-88, 72), HopSignal::new(-101, 25));
    let (back_a, back_b) = (HopSignal::new(-93, 51), HopSignal::POINT_TO_POINT);
    // Out: this device, OUT_ONLY, SHARED, the peer. Back: the peer,
    // BACK_ONLY, SHARED, this device.
    let forward = WayTrace::new(
        Some(3),
        &[OUT_ONLY, SHARED],
        &[out_a, out_b],
        false,
        true,
        (Some(-99), Some(40)),
    );
    let reply = answered(
        &node,
        robin,
        peer,
        &[SHARED, BACK_ONLY],
        vec![back_a, back_b],
        Some(forward),
        false,
    );
    let ways = &reply.ways;
    let row = |stop, out, back| PingRow { stop, out, back };
    assert_eq!(
        ways.rows.as_slice(),
        [
            row(Stop::You, true, true),
            row(Stop::Repeater(OUT_ONLY.0), true, false),
            row(Stop::Repeater(SHARED.0), true, true),
            row(Stop::Repeater(BACK_ONLY.0), false, true),
            row(Stop::Peer, true, true),
        ]
    );
    let hop = |way, number, heard_by, leg| PingHop {
        way,
        number: Some(number),
        heard_by,
        leg,
    };
    assert_eq!(
        ways.hops.as_slice(),
        [
            hop(Way::Out, 1, 1, carried(out_a)),
            hop(Way::Out, 2, 2, carried(out_b)),
            hop(Way::Out, 3, 4, Leg::Heard(Signal { rssi: -99, snr: 40 })),
            hop(Way::Back, 1, 3, Leg::Bridge),
            hop(Way::Back, 2, 2, carried(back_a)),
            hop(Way::Back, 3, 0, Leg::Heard(Signal { rssi: -97, snr: 65 })),
        ]
    );
    let gaps: Vec<u8> = ways.hops.iter().map(PingHop::gap).collect();
    assert_eq!(gaps, [1, 2, 4, 4, 3, 1]);
    assert!(ways.out_reported);
    assert_eq!((ways.out_hops, ways.back_hops), (Some(3), Some(3)));
    assert_eq!((ways.out_lost, ways.back_lost), (None, None));
    // Each repeater is reached by the way that crossed it.
    assert_eq!(ways.before(1).as_deref(), Some(&[][..]));
    assert_eq!(ways.before(3).as_deref(), Some(&[SHARED.0][..]));
    assert!(!reply.retried);
}

/// A plain acknowledgment says nothing of the way out: only the way back
/// is laid out.
#[test]
fn a_plain_ping_answer_leaves_the_way_out_unreported() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let reply = answered(&node, robin, peer, &[SHARED], Vec::new(), None, false);
    let ways = &reply.ways;
    assert!(!ways.out_reported);
    assert_eq!(ways.out_hops, None);
    assert_eq!(ways.back_hops, Some(2));
    let stops: Vec<Stop> = ways.rows.iter().map(|row| row.stop).collect();
    assert_eq!(stops, [Stop::You, Stop::Repeater(SHARED.0), Stop::Peer]);
    assert!(ways.hops.iter().all(|hop| hop.way == Way::Back));
    assert_eq!(ways.hops.len(), 2);
    assert_eq!(ways.hops[0].leg, Leg::Unknown);
}

/// A way out whose report lost its start shows that stretch as lost, with
/// as many unnamed repeaters as its hop count says; one longer than a path
/// shows keeps the repeaters nearest the peer, and reads as lost too.
#[test]
fn a_truncated_way_out_shows_its_lost_stretch() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let forward = WayTrace::new(Some(4), &[SHARED], &[], true, true, (Some(-99), Some(40)));
    let reply = answered(
        &node,
        robin,
        peer,
        &[SHARED],
        Vec::new(),
        Some(forward),
        false,
    );
    let ways = &reply.ways;
    assert_eq!(
        ways.out_lost,
        Some(LostStretch {
            from_row: 0,
            to_row: 1,
            unnamed: Some(2),
        })
    );
    assert_eq!(ways.back_lost, None);
    // The hop out of the lost stretch is left out.
    let out: Vec<u8> = ways
        .hops
        .iter()
        .filter(|hop| hop.way == Way::Out)
        .map(|hop| hop.heard_by)
        .collect();
    assert_eq!(out, [2]);
    // The way back reaches the repeater whole.
    assert_eq!(ways.before(1).as_deref(), Some(&[][..]));

    let long: Vec<RepeaterHint> = (0..MAX_PATH as u8 + 2)
        .map(|i| RepeaterHint([0xD0, i]))
        .collect();
    let signal: Vec<HopSignal> = long.iter().map(|_| HopSignal::new(-90, 50)).collect();
    let cut = WayTrace::new(None, &long, &signal, false, true, (None, None));
    assert!(cut.truncated);
    assert_eq!(cut.hints.as_slice(), &long[2..]);
    assert_eq!(cut.signal.len(), MAX_PATH);
}

/// The way out a Route Report tells keeps its repeaters in the order the
/// ping crossed them, each with its signal, and how the peer heard the
/// last hop; one longer than a path shows keeps the repeaters nearest the
/// peer and reads as truncated.
#[test]
fn a_reported_way_out_keeps_the_repeaters_nearest_the_peer() {
    let signal = [HopSignal::new(-80, 60), HopSignal::new(-95, 20)];
    let report = umsh_node::ForwardLeg {
        hop_count: Some(3),
        route_hints: vec![RepeaterHint([0xA1, 0x01]), RepeaterHint([0xA2, 0x02])],
        trace_signal: signal.to_vec(),
        trace_truncated: false,
        rssi_dbm: Some(-101),
        snr_centibels: Some(-35),
        accepted: true,
    };
    let out = WayTrace::out(&report);
    assert_eq!(out.hop_count, Some(3));
    assert_eq!(
        out.hints.as_slice(),
        [RepeaterHint([0xA1, 0x01]), RepeaterHint([0xA2, 0x02])]
    );
    assert_eq!(out.signal.as_slice(), signal);
    assert!(!out.truncated);
    assert_eq!((out.rssi_dbm, out.snr_centibels), (Some(-101), Some(-35)));

    let long: Vec<RepeaterHint> = (0..MAX_PATH as u8 + 2)
        .map(|i| RepeaterHint([0xE0, i]))
        .collect();
    let signal: Vec<HopSignal> = (0..long.len() as i16)
        .map(|i| HopSignal::new(-70 - i, 40))
        .collect();
    let cut = WayTrace::out(&umsh_node::ForwardLeg {
        hop_count: None,
        route_hints: long.clone(),
        trace_signal: signal.clone(),
        trace_truncated: false,
        rssi_dbm: None,
        snr_centibels: None,
        accepted: true,
    });
    assert!(cut.truncated);
    assert_eq!(cut.hints.as_slice(), &long[2..]);
    assert_eq!(cut.signal.as_slice(), &signal[2..]);
}

/// An answer only to the Route Retry says so.
#[test]
fn a_ping_answered_only_by_its_retry_says_so() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    let reply = answered(&node, robin, peer, &[], Vec::new(), None, true);
    assert!(reply.retried);
}

/// A ping nobody answers ends as no reply; word of a timeout with no ping
/// waiting changes nothing.
#[test]
fn a_ping_unanswered_settles_as_no_reply() {
    let sim = device();
    let (node, clock) = started(&sim);
    let (robin, peer) = saved_robin(&sim, &node, clock);
    node.arrive(Arrival::PingTimeout { peer: robin });
    assert!(events(&node).is_empty());
    assert_eq!(node.ping_view(peer), None);

    node.ping(peer);
    node.arrive(Arrival::PingTimeout { peer: robin });
    assert_eq!(events(&node), [NodeEvent::PingSettled(peer)]);
    assert_eq!(node.ping_view(peer), Some(PingView::NoReply));
}

/// A repeater on a route is asked who it is by way of the repeaters before
/// it.
#[test]
fn a_repeater_is_asked_by_way_of_those_before_it() {
    let sim = device();
    let (node, _) = started(&sim);
    node.identify_repeater([0xB2, 0x02], &[[0xA1, 0x01]]);
    let Some(Command::AskRepeater { hint, route }) = node.command() else {
        panic!("nothing asked");
    };
    assert_eq!(hint, RepeaterHint([0xB2, 0x02]));
    assert_eq!(route, [RepeaterHint([0xA1, 0x01])]);
}

/// A node a repeater lists is asked who it is past that repeater, by the
/// route held to it when the ask goes.
#[test]
fn a_listed_node_is_asked_past_the_repeater_that_lists_it() {
    let sim = device();
    let (node, _) = started(&sim);
    let repeater = PublicKey([0x52; 32]);
    node.identify_neighbor(&address_of(&repeater), [0xB2, 0x02]);
    let Some(Command::AskPastRepeater {
        hint,
        repeater: past,
    }) = node.command()
    else {
        panic!("nothing asked");
    };
    assert_eq!(hint, RepeaterHint([0xB2, 0x02]));
    assert_eq!(past, repeater);
}

/// A repeater's listing is asked for a page at a time. A page answers only
/// the ask waiting, a later page adds what the listing does not already
/// hold, and an ask left unanswered says so and keeps what was read.
#[test]
fn a_repeaters_listing_is_read_a_page_at_a_time() {
    use umsh_communicator::task::NeighborsBody;
    use umsh_node::mac_command::{PeerRepeaterEntry, PeerRepeatersResponseBuilder};
    let sim = device();
    let (node, clock) = started(&sim);
    let repeater = PublicKey([0x52; 32]);
    let address = address_of(&repeater);
    assert_eq!(node.listing(&address), None);

    let asked = |more: bool| {
        let sent = Cell::new(None);
        node.ask_listing(&address, more, &[], None);
        assert!(asks(&node, |c| match c {
            Command::AskNeighbors {
                repeater: to,
                nonce,
                cursor,
                way: AskWay::Routed,
            } if *to == repeater => {
                sent.set(Some((*nonce, cursor.as_deref().map(<[u8]>::to_vec))));
                true
            }
            _ => false,
        }));
        sent.take().unwrap()
    };
    let page = |nonce: u16, cursor: Option<&[u8]>, entries: &[PeerRepeaterEntry<'_>]| {
        let mut builder = PeerRepeatersResponseBuilder::new(160).nonce(nonce).total(3);
        if let Some(cursor) = cursor {
            builder = builder.cursor(cursor);
        }
        for entry in entries {
            assert!(builder.try_push(entry).unwrap());
        }
        Arrival::Neighbors {
            repeater,
            body: NeighborsBody::from_slice(&builder.build().unwrap()).unwrap(),
        }
    };
    let ridge = PeerRepeaterEntry {
        hint: &[0xAA, 0xBB, 0xCC],
        name: Some("Ridge"),
        rssi_snr: Some((-97, Snr::from_decibels(-7))),
        last_heard_min: Some(12),
        ..PeerRepeaterEntry::default()
    };
    let bare = PeerRepeaterEntry {
        hint: &[0x11, 0x22],
        ..PeerRepeaterEntry::default()
    };
    let last = PeerRepeaterEntry {
        hint: &[0x33, 0x44],
        ..PeerRepeaterEntry::default()
    };

    clock.set(10_000);
    let (nonce, cursor) = asked(false);
    assert_eq!(cursor, None);
    assert_eq!(
        node.listing(&address).unwrap().asking,
        Some(ListingAsk::Top)
    );
    // A page answering another ask is not this one's.
    node.arrive(page(nonce.wrapping_add(1), None, &[ridge]));
    assert_eq!(node.listing(&address).unwrap().count, 0);
    node.arrive(page(nonce, Some(&[0, 0, 2]), &[ridge, bare]));
    let listing = node.listing(&address).unwrap();
    assert_eq!((listing.count, listing.total), (2, Some(3)));
    assert!(listing.more && listing.asking.is_none());
    assert_eq!(listing.read_ms_ago, Some(0));
    let first = node.listed(&address, 0).unwrap();
    assert_eq!(first.name.as_str(), "Ridge");
    assert_eq!(first.address, None);
    assert_eq!(first.hint, [0xAA, 0xBB]);
    assert_eq!(
        first.signal,
        Some(Signal {
            rssi: -97,
            snr: -70
        })
    );
    assert_eq!(first.heard_min, Some(12));

    // A cursor gone stale starts over: what is held is not held twice.
    let (nonce, cursor) = asked(true);
    assert_eq!(cursor.as_deref(), Some(&[0, 0, 2][..]));
    node.arrive(page(nonce, None, &[bare, last]));
    let listing = node.listing(&address).unwrap();
    assert_eq!(listing.count, 3);
    assert!(!listing.more);
    assert_eq!(node.listed(&address, 2).unwrap().hint, [0x33, 0x44]);

    // Unanswered, the ask gives up and the listing stays.
    asked(false);
    clock.set(40_001);
    node.tick();
    let listing = node.listing(&address).unwrap();
    assert!(listing.no_answer && listing.asking.is_none());
    assert_eq!(listing.count, 3);
}

/// A repeater's identity, named `name`, of twelve bytes at most.
fn repeater_named(name: &str) -> NodeIdentityPayload {
    let mut bytes = vec![
        NodeRole::Repeater.as_byte(),
        NodeCapabilities::REPEATER.bits(),
        name.len() as u8,
    ];
    bytes.extend_from_slice(name.as_bytes());
    NodeIdentityPayload::from_bytes(&bytes).unwrap()
}

/// Add hop asks a repeater along the route before it, flooding no further,
/// with none as direct; this device's own list is read here.
#[test]
fn an_ask_goes_the_way_add_hop_says() {
    let sim = device();
    let (node, _) = started(&sim);
    let repeater = PublicKey([0x52; 32]);
    let address = address_of(&repeater);
    let way = |along: Option<&[[u8; 2]]>, of: &str| {
        node.ask_listing(of, false, &[], along);
        let seen = RefCell::new(None);
        assert!(asks(&node, |c| match c {
            Command::AskNeighbors { way, .. } => {
                *seen.borrow_mut() = Some(way.clone());
                true
            }
            _ => false,
        }));
        seen.take().unwrap()
    };
    assert_eq!(
        way(Some(&[[0xA1, 0x01]]), &address),
        AskWay::Along([RepeaterHint([0xA1, 0x01])].into_iter().collect())
    );
    let other = address_of(&PublicKey([0x53; 32]));
    assert_eq!(
        way(Some(&[]), &other),
        AskWay::Along([].into_iter().collect())
    );
    assert_eq!(way(None, &node.address()), AskWay::Here);
}

/// Known repeaters are those that forward, the most recently heard first,
/// narrowed by a word of their names, less those the repeater lists; the
/// peer's place in a listing is found by its address.
#[test]
fn known_repeaters_come_most_recent_first_less_those_listed() {
    use umsh_communicator::task::NeighborsBody;
    use umsh_node::mac_command::{PeerRepeaterEntry, PeerRepeatersResponseBuilder};
    let sim = device();
    let (node, clock) = started(&sim);
    let heard = |key: PublicKey, identity: NodeIdentityPayload, at: u64| {
        clock.set(at);
        let mut buf = [0u8; 128];
        let len = identity.encode(&mut buf).unwrap();
        node.arrive(Arrival::Identity {
            key,
            identity,
            payload: buf[..len].to_vec(),
            update: IdentityUpdate::Replace,
            rx: rx(1),
        });
    };
    let (fox, eugene, coburg) = (
        PublicKey([0x61; 32]),
        PublicKey([0x62; 32]),
        PublicKey([0x63; 32]),
    );
    heard(fox, repeater_named("Fox Hollow"), 1_000);
    heard(PublicKey([0x64; 32]), chatter("Robin"), 2_000);
    heard(eugene, repeater_named("Eugene"), 3_000);
    heard(coburg, repeater_named("Coburg"), 4_000);
    clock.set(60_000);
    let names_but = |query: &str, repeater: &str, peer: &str| -> Vec<String> {
        (0..node.gather_known(query, repeater, peer))
            .map(|at| node.known_repeater(at).unwrap().name.to_string())
            .collect()
    };
    let names = |query: &str, repeater: &str| names_but(query, repeater, "");
    assert_eq!(names("", ""), ["Coburg", "Eugene", "Fox Hollow"]);
    assert_eq!(names("hol", ""), ["Fox Hollow"]);
    node.gather_known("", "", "");
    let first = node.known_repeater(0).unwrap();
    assert_eq!(node.known_repeater(3), None);
    assert_eq!(first.address.as_str(), address_of(&coburg));
    assert_eq!(first.hint, [0x63, 0x63]);

    // Coburg and Fox Hollow are listed by the repeater, and so are left out.
    let repeater = PublicKey([0x52; 32]);
    let at = address_of(&repeater);
    node.ask_listing(&at, false, &[], None);
    let nonce = Cell::new(0);
    assert!(asks(&node, |c| match c {
        Command::AskNeighbors { nonce: n, .. } => {
            nonce.set(*n);
            true
        }
        _ => false,
    }));
    let nonce = nonce.get();
    let mut page = PeerRepeatersResponseBuilder::new(160).nonce(nonce);
    for hint in [&[0x63, 0x63, 0x63][..], &[0x61, 0x61, 0x61]] {
        assert!(
            page.try_push(&PeerRepeaterEntry {
                hint,
                ..PeerRepeaterEntry::default()
            })
            .unwrap()
        );
    }
    node.arrive(Arrival::Neighbors {
        repeater,
        body: NeighborsBody::from_slice(&page.build().unwrap()).unwrap(),
    });
    assert_eq!(names("", &at), ["Eugene"]);
    assert_eq!(node.listed_place(&at, &address_of(&fox)), Some(1));
    assert_eq!(node.listed_place(&at, &address_of(&eugene)), None);

    // The peer of the route is left out, and the slot goes to the next.
    assert_eq!(
        names_but("", "", &address_of(&coburg)),
        ["Eugene", "Fox Hollow"]
    );
    // Under one hint, the more recently heard stands for both.
    let mut twin = [0x70; 32];
    twin[..2].copy_from_slice(&[0x61, 0x61]);
    heard(PublicKey(twin), repeater_named("Fox Twin"), 61_000);
    assert_eq!(names("", ""), ["Fox Twin", "Coburg", "Eugene"]);
}

/// Four hexadecimal digits are also read as Base58, and a Base58 prefix
/// too short to fix a hint is read as nothing.
#[test]
fn typed_text_is_read_as_the_repeater_hints_it_fixes() {
    let sim = device();
    let (node, _) = started(&sim);
    let reads = node.hint_reads("3D9F");
    assert!(reads.len() >= 2, "{reads:?}");
    assert_eq!(
        reads.last(),
        Some(&HintRead {
            hint: [0x3D, 0x9F],
            hex: true
        })
    );
    assert!(reads[..reads.len() - 1].iter().all(|read| !read.hex));
    assert!(node.hint_reads("3D9").is_empty());
    assert!(node.hint_reads("zzzz").iter().all(|read| !read.hex));
}

// ─── The rows kept between builds ───────────────────────────────────

/// A store that counts what is read of it.
struct Counted {
    store: MemoryStore,
    reads: Rc<Cell<usize>>,
}

impl Counted {
    fn new() -> (Self, Rc<Cell<usize>>) {
        let reads = Rc::new(Cell::new(0));
        let store = Self {
            store: MemoryStore::new(),
            reads: reads.clone(),
        };
        (store, reads)
    }

    fn read(&self) -> &MemoryStore {
        self.reads.set(self.reads.get() + 1);
        &self.store
    }
}

mod counted {
    use umsh_communicator::{
        Batch, ChatChange, ChatId, ChatRecord, ChatStore, Committed, GroupChange, GroupRecord,
        MessageId, MessageMeta, MessageRecord, PeerChange, PeerFilter, PeerId, PeerRecord,
        ReactorRecord, StoreError, Usage, WireAlias,
    };
    use umsh_core::{NodeHint, PublicKey, RepeaterHint, ShortGroupId};
    use umsh_text::ConversationKey;
    use umsh_text::engine::{ArchiveKey, StreamCheckpoint};

    use super::Counted;

    impl ChatStore for Counted {
        fn commit(&mut self, batch: &Batch<'_>) -> Result<Committed, StoreError> {
            self.store.commit(batch)
        }
        fn messages(
            &self,
            chat: ChatId,
            before: Option<MessageId>,
        ) -> impl Iterator<Item = Result<MessageRecord, StoreError>> + '_ {
            self.read().messages(chat, before)
        }
        fn message(&self, id: MessageId) -> Result<Option<MessageRecord>, StoreError> {
            self.read().message(id)
        }
        fn message_count(&self, chat: ChatId) -> usize {
            self.read().message_count(chat)
        }
        fn message_id_at(&self, chat: ChatId, index: usize) -> Option<MessageId> {
            self.read().message_id_at(chat, index)
        }
        fn message_meta(&self, id: MessageId) -> Result<Option<MessageMeta>, StoreError> {
            self.read().message_meta(id)
        }
        fn body<'b>(
            &self,
            id: MessageId,
            out: &'b mut [u8],
        ) -> Result<Option<&'b str>, StoreError> {
            self.read().body(id, out)
        }
        fn reactors(&self, id: MessageId) -> impl Iterator<Item = ReactorRecord> + '_ {
            self.read().reactors(id)
        }
        fn resolve_wire(&self, alias: &WireAlias) -> Option<MessageId> {
            self.read().resolve_wire(alias)
        }
        fn archive<'b>(
            &self,
            key: &ArchiveKey,
            out: &'b mut [u8],
        ) -> Result<Option<&'b [u8]>, StoreError> {
            self.read().archive(key, out)
        }
        fn checkpoint(&self, conversation: &ConversationKey) -> Option<StreamCheckpoint> {
            self.read().checkpoint(conversation)
        }
        fn recent_checkpoints(&self, limit: usize) -> impl Iterator<Item = StreamCheckpoint> + '_ {
            self.read().recent_checkpoints(limit)
        }
        fn chats(&self) -> impl Iterator<Item = Result<ChatRecord, StoreError>> + '_ {
            self.read().chats()
        }
        fn chat(&self, chat: ChatId) -> Option<ChatRecord> {
            self.read().chat(chat)
        }
        fn chat_count(&self) -> usize {
            self.read().chat_count()
        }
        fn chat_at(&self, index: usize) -> Option<ChatId> {
            self.read().chat_at(index)
        }
        fn request_count(&self) -> usize {
            self.read().request_count()
        }
        fn request_at(&self, index: usize) -> Option<ChatId> {
            self.read().request_at(index)
        }
        fn accepted(&self, conversation: &ConversationKey) -> bool {
            self.read().accepted(conversation)
        }
        fn acceptance(&self) -> u32 {
            self.read().acceptance()
        }
        fn accepted_senders(&self) -> impl Iterator<Item = PublicKey> + '_ {
            self.read().accepted_senders()
        }
        fn unread_chats(&self) -> usize {
            self.read().unread_chats()
        }
        fn chat_for(&self, conversation: &ConversationKey) -> Option<ChatId> {
            self.read().chat_for(conversation)
        }
        fn draft<'b>(
            &self,
            chat: ChatId,
            out: &'b mut [u8],
        ) -> Result<Option<&'b str>, StoreError> {
            self.read().draft(chat, out)
        }
        fn update_chat(
            &mut self,
            chat: ChatId,
            change: ChatChange<'_>,
        ) -> Result<ChatId, StoreError> {
            self.store.update_chat(chat, change)
        }
        fn evicted(&self) -> &[ChatId] {
            self.read().evicted()
        }
        fn evicted_peers(&self) -> &[PeerId] {
            self.read().evicted_peers()
        }
        fn peer(&self, key: &PublicKey) -> Result<Option<PeerRecord>, StoreError> {
            self.read().peer(key)
        }
        fn peers_with_hint(&self, hint: NodeHint) -> impl Iterator<Item = PublicKey> + '_ {
            self.read().peers_with_hint(hint)
        }
        fn peers_with_repeater_hint(
            &self,
            hint: RepeaterHint,
        ) -> impl Iterator<Item = PublicKey> + '_ {
            self.read().peers_with_repeater_hint(hint)
        }
        fn peers(
            &self,
            filter: PeerFilter,
        ) -> impl Iterator<Item = Result<PeerRecord, StoreError>> + '_ {
            self.read().peers(filter)
        }
        fn update_peer(
            &mut self,
            key: &PublicKey,
            change: PeerChange<'_>,
        ) -> Result<PeerId, StoreError> {
            self.store.update_peer(key, change)
        }
        fn groups(&self) -> impl Iterator<Item = Result<GroupRecord, StoreError>> + '_ {
            self.read().groups()
        }
        fn update_group(
            &mut self,
            short_id: &ShortGroupId,
            change: GroupChange<'_>,
        ) -> Result<(), StoreError> {
            self.store.update_group(short_id, change)
        }
        fn device_lists<'b>(&self, out: &'b mut [u8]) -> Result<Option<&'b [u8]>, StoreError> {
            self.read().device_lists(out)
        }
        fn keep_device_lists(&mut self, record: Option<&[u8]>) -> Result<(), StoreError> {
            self.store.keep_device_lists(record)
        }
        fn recent_picks<'b>(&self, out: &'b mut [u8]) -> Result<Option<&'b [u8]>, StoreError> {
            self.read().recent_picks(out)
        }
        fn keep_recent_picks(&mut self, record: Option<&[u8]>) -> Result<(), StoreError> {
            self.store.keep_recent_picks(record)
        }
        fn forward_secrecy_records<'b>(
            &self,
            out: &'b mut [u8],
        ) -> Result<Option<&'b [u8]>, StoreError> {
            self.read().forward_secrecy_records(out)
        }
        fn keep_forward_secrecy_records(
            &mut self,
            record: Option<&[u8]>,
        ) -> Result<(), StoreError> {
            self.store.keep_forward_secrecy_records(record)
        }
        fn interrupt(&mut self) -> Result<(), StoreError> {
            self.store.interrupt()
        }
        fn usage(&self) -> Usage {
            self.read().usage()
        }
        fn erase(&mut self) -> Result<(), StoreError> {
            self.store.erase()
        }
    }
}

/// What one build of the history reads of `rows` of `chat`, as
/// `view::conversation::history` reads it, and what each row shows.
fn build<S: ChatStore>(
    node: &CommunicatorNode<Port, S>,
    chat: u32,
    rows: std::ops::Range<usize>,
) -> Vec<(umsh_ux_communicator::model::Message, Option<u32>, bool)> {
    _ = node.rows(chat);
    _ = node.latest_sent(chat);
    let mut shown = Vec::new();
    for row in rows {
        _ = node.row_id(chat, row);
        let Some(message) = node.row_message(chat, row) else {
            continue;
        };
        let before = node.time_before(chat, row);
        let previous = row.checked_sub(1).and_then(|p| node.neighbor(chat, p));
        let next = node.neighbor(chat, row + 1);
        let same = previous.is_some_and(|p| p.sender == message.sender);
        _ = next;
        shown.push((message, before, same));
    }
    shown
}

/// How many times the store was read while `read` ran.
fn store_reads(reads: &Rc<Cell<usize>>, read: impl FnOnce()) -> usize {
    let before = reads.get();
    read();
    reads.get() - before
}

/// A long Group Chat: `count` messages from three members, by
/// name, each a second after the last, and every fifth of them mine.
fn long_public<S: ChatStore>(
    node: &CommunicatorNode<Port, S>,
    clock: &TestClock,
    count: usize,
) -> u32 {
    let public = WellKnownGroups::derive().public;
    let mut members: Vec<(PublicKey, ChatFacade, ConversationKey)> =
        [(0x37, "Robin"), (0x38, "Ash"), (0x39, "Kit")]
            .into_iter()
            .map(|(byte, name)| {
                let key = PublicKey([byte; 32]);
                let (facade, conversation) = member_session(key, public, name);
                (key, facade, conversation)
            })
            .collect();
    let mut chat = None;
    for at in 0..count {
        clock.set(1_000 * (at as u64 + 1));
        if at % 5 == 4 {
            let chat = *chat.get_or_insert_with(|| public_chat(node));
            node.send(chat, &format!("mine {at}"), None, false).unwrap();
            continue;
        }
        let (key, facade, conversation) = &mut members[at % 3];
        let (_, payload) = spoken(facade, *conversation, text(&format!("message {at}")));
        node.arrive(Arrival::Text(received(&public, *key, &payload)));
    }
    events(node);
    chat.unwrap_or_else(|| public_chat(node))
}

/// A build of rows read before reads nothing of the store, and turning by
/// a row reads only the row it brings in.
#[test]
fn a_build_read_again_reads_nothing_from_the_store() {
    let sim = device();
    let (store, reads) = Counted::new();
    let (node, clock) = started_with(&sim, store);
    let chat = long_public(&node, clock, 60);
    // One more, torn, whose missing parts can be asked for.
    let public = WellKnownGroups::derive().public;
    let wren = PublicKey([0x3A; 32]);
    let (mut facade, conversation) = member_session(wren, public, "Wren");
    let said = "The upper trail is washed out past the second crossing. ".repeat(6);
    let parts = spoken_in_parts(&mut facade, conversation, text(&said));
    node.arrive(Arrival::Text(received(&public, wren, &parts[0])));
    clock.set(200_000);
    node.tick();
    assert_eq!(node.rows(chat), 61);

    let window = 20..50;
    let first = store_reads(&reads, || _ = build(&node, chat, window.clone()));
    let mut shown = Vec::new();
    let again = store_reads(&reads, || shown = build(&node, chat, window.clone()));
    eprintln!("store reads: first build {first}, again {again}");
    assert!(first > 0);
    assert_eq!(again, 0);
    assert_eq!(shown.len(), 30);
    assert_eq!(&*shown[0].0.text, "message 20");
    assert_eq!(shown[1].1, Some(STARTED + 21));
    assert_eq!(&*shown[4].0.text, "mine 24");

    let turned = store_reads(&reads, || _ = build(&node, chat, 21..51));
    eprintln!("store reads: turned a row {turned}");
    assert!(turned > 0 && turned * 10 < first, "{turned} of {first}");
    assert_eq!(store_reads(&reads, || _ = build(&node, chat, 21..51)), 0);

    let first = store_reads(&reads, || _ = build(&node, chat, 55..61));
    let again = store_reads(&reads, || shown = build(&node, chat, 55..61));
    assert!(first > 0);
    assert_eq!(again, 0);
    assert!(shown[5].0.parts.unwrap().askable);
}

/// Asking for the ids of rows not built, as the engine does for the heights
/// it remembers and as it seeks a focus request through every row, keeps
/// none of them: the rows built stay kept.
#[test]
fn ids_asked_for_do_not_push_out_the_rows_built() {
    let sim = device();
    let (store, reads) = Counted::new();
    let (node, clock) = started_with(&sim, store);
    let chat = long_public(&node, clock, 60);
    let window = 20..50;
    _ = build(&node, chat, window.clone());

    // A seek through every row, twice: the second reads only the ids of
    // rows not built.
    let seek = |node: &CommunicatorNode<Port, Counted>| {
        (0..node.rows(chat))
            .map(|row| node.row_id(chat, row).unwrap())
            .collect::<Vec<_>>()
    };
    let ids = seek(&node);
    let unbuilt = node.rows(chat) - window.len();
    assert!(store_reads(&reads, || _ = seek(&node)) <= unbuilt);
    for row in [0, 19, 20, 49, 50, 59] {
        assert_eq!(node.row_message(chat, row).unwrap().id, ids[row]);
    }

    _ = build(&node, chat, window.clone());
    _ = seek(&node);
    assert_eq!(
        store_reads(&reads, || _ = build(&node, chat, window.clone())),
        0
    );
}

/// Every change that can alter what a row shows is shown by the next read
/// of the rows, read before it.
#[test]
fn each_change_shows_at_the_next_read() {
    let sim = device();
    let (store, reads) = Counted::new();
    let (node, clock) = started_with(&sim, store);
    let public = WellKnownGroups::derive().public;
    let robin = PublicKey([0x37; 32]);
    let (mut facade, conversation) = member_session(robin, public, "Robin");
    let hear = |payload: &[u8]| node.arrive(Arrival::Text(received(&public, robin, payload)));
    clock.set(1_000);
    let (asked, payload) = spoken(
        &mut facade,
        conversation,
        text("Anyone near the trailhead?"),
    );
    let asked = asked.unwrap();
    hear(&payload);
    let chat = public_chat(&node);
    let all = |node: &CommunicatorNode<Port, Counted>| build(node, chat, 0..node.rows(chat));
    let row = |row: usize| node.row_message(chat, row).unwrap();
    // Read once and kept: read again, the store is not.
    let reread = |node: &CommunicatorNode<Port, Counted>| {
        all(node);
        assert_eq!(store_reads(&reads, || _ = all(node)), 0);
    };
    reread(&node);

    // A new message.
    clock.set(2_000);
    let (_, payload) = spoken(&mut facade, conversation, text("Two of us"));
    hear(&payload);
    assert_eq!(
        row_texts(&node, chat),
        ["Anyone near the trailhead?", "Two of us"]
    );
    assert!(node.neighbor(chat, 1).is_some());
    reread(&node);

    // A reaction.
    let (_, payload) = spoken(
        &mut facade,
        conversation,
        ComposeIntent::Reply {
            body: "+1",
            regarding: asked,
            status: true,
        },
    );
    hear(&payload);
    assert_eq!(row(0).reactions.len(), 1);
    reread(&node);

    // An edit.
    let RegardingRef::Handle(handle) = asked else {
        panic!("asked by handle");
    };
    let original = umsh_text::engine::ComposeRef::Handle(handle);
    let (_, payload) = spoken(
        &mut facade,
        conversation,
        ComposeIntent::Edit {
            original,
            body: "Anyone at the trailhead?",
        },
    );
    hear(&payload);
    assert!(row(0).edited);
    assert_eq!(&*row(0).text, "Anyone at the trailhead?");
    reread(&node);

    // A deletion.
    let (_, payload) = spoken(
        &mut facade,
        conversation,
        ComposeIntent::Delete { original },
    );
    hear(&payload);
    assert!(row(0).deleted);
    reread(&node);

    // A message arriving in parts.
    let long = "Trail report: ".to_string() + &"mud past the second bridge, ".repeat(20);
    let batch = facade
        .compose(conversation, 2, text(&long), None, 0)
        .unwrap();
    let outbound = facade.commit(batch).unwrap();
    let parts: Vec<Vec<u8>> = outbound
        .transmissions()
        .iter()
        .map(|part| part.payload.to_vec())
        .collect();
    assert!(parts.len() > 1);
    hear(&parts[0]);
    let last = node.rows(chat) - 1;
    assert!(node.row_message(chat, last).unwrap().parts.is_some());
    all(&node);
    for part in &parts[1..] {
        hear(part);
    }
    let whole = node.row_message(chat, last).unwrap();
    assert_eq!(whole.parts, None);
    assert_eq!(&*whole.text, long);
    reread(&node);

    // The sender given an alias, and their own name again.
    let message = node.row_id(chat, 1).unwrap();
    let member = node.member(chat, message).unwrap();
    let peer = node.save_peer(&member).unwrap().id;
    all(&node);
    node.set_peer_alias(peer, Some("Rob"));
    assert_eq!(row(1).sender.unwrap().name, "Rob");
    assert_eq!(node.neighbor(chat, 1).unwrap().sender.unwrap().name, "Rob");
    all(&node);
    node.set_peer_alias(peer, None);
    assert_eq!(row(1).sender.unwrap().name, "Robin");
    reread(&node);

    // Mine, failing, sent again, and failing again.
    let mine = node.send(chat, "On my way", None, false).unwrap();
    let at = node.rows(chat) - 1;
    assert_eq!(node.latest_sent(chat), Some(mine.id));
    assert_eq!(row(at).delivery, Delivery::Sending);
    all(&node);
    let departure = node.depart().unwrap();
    assert!(node.departed(departure, Sent::Unsendable));
    assert_eq!(row(at).delivery, Delivery::Undelivered);
    all(&node);
    assert!(node.retry(chat, mine.id));
    assert_eq!(row(at).delivery, Delivery::Sending);
    all(&node);
    let departure = node.depart().unwrap();
    assert!(node.departed(departure, Sent::Unsendable));
    assert_eq!(row(at).delivery, Delivery::Undelivered);
    reread(&node);

    // Mine, deleted.
    node.delete_message(chat, mine.id);
    assert!(row(at).deleted);
    reread(&node);

    // Our name changed, as our status messages open with it.
    node.send(chat, "/me nods", None, false).unwrap();
    let nods = node.rows(chat) - 1;
    let before = row(nods).status.unwrap();
    all(&node);
    node.set_name("Trail Boss");
    node.pump();
    let after = row(nods).status.unwrap();
    assert_ne!(*before, *after);
    assert_eq!(&*after, "Trail Boss");
    reread(&node);

    // The chat renamed: what reads the chat's name reads it again.
    node.rename_chat(chat, Some("Trailhead"));
    assert!(store_reads(&reads, || _ = all(&node)) > 0);

    // Another chat opened, and this one again.
    let avatar = node.avatar();
    let direct = node
        .direct_chat(&address_of(&robin), "Robin", &avatar)
        .unwrap()
        .id;
    let theirs = node
        .send(direct, "Meet at the bridge", None, false)
        .unwrap();
    assert_eq!(node.row_id(direct, 0), Some(theirs.id));
    assert_eq!(
        &*node.row_message(direct, 0).unwrap().text,
        "Meet at the bridge"
    );
    assert_eq!(row_texts(&node, chat)[1], "Two of us");
    assert_eq!(node.row_id(direct, 0), Some(theirs.id));

    // Cleared.
    all(&node);
    node.clear_chat(chat);
    assert_eq!(node.rows(chat), 0);
    assert_eq!(node.row_message(chat, 0), None);
}

/// A member known only by their hint is shown by their address once their
/// identity is learned.
#[test]
fn a_member_learned_is_shown_at_the_next_read() {
    let sim = device();
    let (store, reads) = Counted::new();
    let (node, clock) = started_with(&sim, store);
    let crew = GroupKey([0x5C; 32]);
    phone_inserts(&sim, prop::DEV_GROUP_KEYS, &crew.0);
    clock.set(1_000);
    node.pump();
    let robin = PublicKey([0x37; 32]);
    let payload = composed(robin, crew, "", "hello");
    node.arrive(Arrival::Text(group_frame(&crew, robin, false, &payload)));
    let Some(NodeEvent::Arrived { chat, .. }) = events(&node)
        .into_iter()
        .find(|event| matches!(event, NodeEvent::Arrived { .. }))
    else {
        panic!("nothing arrived");
    };
    let by_hint = node.row_message(chat, 0).unwrap().sender.unwrap();
    let neighbor = node.neighbor(chat, 0).unwrap().sender.unwrap();
    assert_eq!(by_hint, neighbor);
    assert_eq!(store_reads(&reads, || _ = build(&node, chat, 0..1)), 0);

    clock.set(3_000);
    node.arrive(Arrival::Identity {
        key: robin,
        identity: chatter("Robin"),
        payload: Vec::new(),
        update: IdentityUpdate::Replace,
        rx: rx(2),
    });
    let learned = node.row_message(chat, 0).unwrap().sender.unwrap();
    assert_ne!(learned, by_hint);
    assert_eq!(node.neighbor(chat, 0).unwrap().sender.unwrap(), learned);
    let lettering = &address_of(&robin)[..4];
    assert_eq!(learned.name, format!("Member {lettering}").as_str());
}

/// A message of mine can be edited for four hours after it was sent,
/// counted on the uptime clock, and deleted as long as it stands. An edit
/// replaces its words and starts its delivery over, the edit's word being
/// the message's; words that change nothing, or none, are no edit.
#[test]
fn my_message_is_edited_within_its_window() {
    use umsh_ux_communicator::model::Revisable;
    let sim = device();
    let (node, clock) = started(&sim);
    let chat = public_chat(&node);
    let mine = node.send(chat, "ETA 20 min", None, false).unwrap();
    let delivery = || node.message(chat, mine.id).unwrap().delivery;
    let departure = node.depart().unwrap();
    assert!(node.departed(departure, Sent::Unsendable));
    assert_eq!(delivery(), Delivery::Undelivered);
    let both = Revisable {
        edit: true,
        delete: true,
    };
    assert_eq!(node.revisable(chat, mine.id), both);

    assert!(!node.edit_message(chat, mine.id, "ETA 20 min", false));
    assert!(!node.edit_message(chat, mine.id, "  ", false));
    assert!(!node.message(chat, mine.id).unwrap().edited);
    assert!(node.edit_message(chat, mine.id, "ETA 35 min", false));
    let edited = node.message(chat, mine.id).unwrap();
    assert!(edited.edited);
    assert_eq!(&*edited.text, "ETA 35 min");
    assert_eq!(edited.delivery, Delivery::Sending);
    let departure = node.depart().unwrap();
    let edit = umsh_text::codec::parse(departure.payload()).unwrap();
    assert!(edit.editing.is_some());
    assert_eq!(edit.body, b"ETA 35 min");
    assert!(node.departed(departure, Sent::Unsendable));
    assert_eq!(delivery(), Delivery::Undelivered);

    // Sent again, an edited message goes again as its edit.
    assert!(node.retry(chat, mine.id));
    assert_eq!(delivery(), Delivery::Sending);
    let departure = node.depart().unwrap();
    let again = umsh_text::codec::parse(departure.payload()).unwrap();
    assert!(again.editing.is_some());
    assert_eq!(again.body, b"ETA 35 min");
    assert!(node.departed(departure, Sent::Unsendable));
    assert_eq!(delivery(), Delivery::Undelivered);
    let still = node.message(chat, mine.id).unwrap();
    assert!(still.edited);
    assert_eq!(&*still.text, "ETA 35 min");

    clock.set(4 * 60 * 60 * 1000);
    assert_eq!(node.revisable(chat, mine.id), both);
    clock.set(4 * 60 * 60 * 1000 + 1);
    assert_eq!(
        node.revisable(chat, mine.id),
        Revisable {
            edit: false,
            delete: true,
        }
    );
    assert!(!node.edit_message(chat, mine.id, "ETA an hour", false));
    assert_eq!(&*node.message(chat, mine.id).unwrap().text, "ETA 35 min");

    node.delete_message(chat, mine.id);
    assert!(node.message(chat, mine.id).unwrap().deleted);
    assert_eq!(node.revisable(chat, mine.id), Revisable::default());
}

/// A message edited before its own frame went: word of that frame is no
/// word of the message, whose delivery is its edit's.
#[test]
fn an_edit_replaces_the_word_on_what_it_edits() {
    let sim = device();
    let (node, _) = started(&sim);
    let chat = public_chat(&node);
    let mine = node.send(chat, "ETA 20 min", None, false).unwrap();
    assert!(node.edit_message(chat, mine.id, "ETA 35 min", false));
    let delivery = || node.message(chat, mine.id).unwrap().delivery;

    let original = node.depart().unwrap();
    assert_eq!(
        umsh_text::codec::parse(original.payload()).unwrap().editing,
        None
    );
    assert!(node.departed(original, Sent::Unsendable));
    assert_eq!(delivery(), Delivery::Sending);

    let edit = node.depart().unwrap();
    assert!(
        umsh_text::codec::parse(edit.payload())
            .unwrap()
            .editing
            .is_some()
    );
    assert!(node.departed(edit, Sent::Unsendable));
    assert_eq!(delivery(), Delivery::Undelivered);
}

// ─── The map's places ───────────────────────────────────────────────

mod places {
    use super::*;
    use umsh_communicator::task::NeighborsBody;
    use umsh_node::location::NodeLocation;
    use umsh_node::mac_command::{PeerRepeaterEntry, PeerRepeatersResponseBuilder};
    use umsh_ux_communicator::model::{Filters, PlaceId, PlaceSource, Placed, Recency};

    const ANY: Filters<'static> = Filters {
        recency: Recency::Any,
        saved_only: false,
        name: "",
    };

    /// A cell of about 40 m at `lat`, `lon`.
    fn at(lat: f32, lon: f32) -> NodeLocation {
        NodeLocation::from_lat_lon(lat, lon, 5)
    }

    /// `key` is heard at `ms` saying it is a chatting node named `name`,
    /// at `place` when it says.
    fn hear<S: ChatStore>(
        node: &CommunicatorNode<Port, S>,
        clock: &TestClock,
        key: PublicKey,
        name: &str,
        place: Option<NodeLocation>,
        ms: u64,
    ) {
        hear_over(node, clock, key, name, place, ms, 1);
    }

    /// As [`hear`], `hops` away.
    fn hear_over<S: ChatStore>(
        node: &CommunicatorNode<Port, S>,
        clock: &TestClock,
        key: PublicKey,
        name: &str,
        place: Option<NodeLocation>,
        ms: u64,
        hops: u8,
    ) {
        hear_signed(node, clock, key, name, place, ms, hops, Some([7; 64]));
    }

    /// As [`hear_over`], signed with `signature` or, as an answer to an
    /// identity request in a sealed unicast is, not at all.
    #[allow(clippy::too_many_arguments)]
    fn hear_signed<S: ChatStore>(
        node: &CommunicatorNode<Port, S>,
        clock: &TestClock,
        key: PublicKey,
        name: &str,
        place: Option<NodeLocation>,
        ms: u64,
        hops: u8,
        signature: Option<[u8; 64]>,
    ) {
        let identity = NodeIdentityPayload {
            role: NodeRole::Chat,
            capabilities: NodeCapabilities::TEXT_MESSAGES,
            name: Some(name.into()),
            location: place,
            altitude_m: None,
            timestamp: None,
            supported_regions: None,
            nonce: None,
            signature,
        };
        let mut buf = [0u8; 128];
        let len = identity.encode(&mut buf).unwrap();
        clock.set(ms);
        node.arrive(Arrival::Identity {
            key,
            identity,
            payload: buf[..len].to_vec(),
            update: IdentityUpdate::Replace,
            rx: rx(hops),
        });
    }

    /// An entry of a listing: `hint`, named `name`, heard a minute before
    /// the read, at `place`.
    fn entry<'a>(
        hint: &'a [u8],
        name: Option<&'a str>,
        place: Option<NodeLocation>,
    ) -> PeerRepeaterEntry<'a> {
        PeerRepeaterEntry {
            hint,
            name,
            last_heard_min: Some(1),
            location: place,
            ..PeerRepeaterEntry::default()
        }
    }

    /// `repeater`'s listing is read at `ms`, four entries a page.
    fn listing(
        node: &CommunicatorNode<Port>,
        clock: &TestClock,
        repeater: PublicKey,
        entries: &[PeerRepeaterEntry<'_>],
        ms: u64,
    ) {
        clock.set(ms);
        let address = address_of(&repeater);
        let pages: Vec<&[PeerRepeaterEntry<'_>]> = if entries.is_empty() {
            vec![&[]]
        } else {
            entries.chunks(4).collect()
        };
        for (at, page) in pages.iter().enumerate() {
            node.ask_listing(&address, at > 0, &[], None);
            let nonce = Cell::new(0);
            assert!(asks(node, |c| match c {
                Command::AskNeighbors { nonce: n, .. } => {
                    nonce.set(*n);
                    true
                }
                _ => false,
            }));
            let mut builder = PeerRepeatersResponseBuilder::new(160).nonce(nonce.get());
            if at + 1 < pages.len() {
                builder = builder.cursor(&[0, 0, at as u8 + 1]);
            }
            for entry in page.iter() {
                assert!(builder.try_push(entry).unwrap());
            }
            node.arrive(Arrival::Neighbors {
                repeater,
                body: NeighborsBody::from_slice(&builder.build().unwrap()).unwrap(),
            });
        }
    }

    fn all<S: ChatStore>(node: &CommunicatorNode<Port, S>) -> Vec<Placed> {
        (0..node.placed_count())
            .map(|i| node.placed(i).unwrap())
            .collect()
    }

    fn names<S: ChatStore>(node: &CommunicatorNode<Port, S>) -> Vec<String> {
        all(node).iter().map(|p| p.name.to_string()).collect()
    }

    fn own_key<S: ChatStore>(node: &CommunicatorNode<Port, S>) -> [u8; 32] {
        umsh_core::base58::decode(node.address().as_bytes()).unwrap()
    }

    fn reporter(placed: &Placed) -> Option<String> {
        match &placed.source {
            PlaceSource::Own => None,
            PlaceSource::Reported { repeater, .. } => Some(repeater.to_string()),
        }
    }

    const R1: PublicKey = PublicKey([0x52; 32]);
    const R2: PublicKey = PublicKey([0x53; 32]);

    /// A node's own position wins over what any listing says of it, and
    /// the device is never placed, however a listing names it.
    #[test]
    fn a_nodes_own_position_wins_and_the_device_is_never_placed() {
        let sim = device();
        let (node, clock) = started(&sim);
        let robin = PublicKey([0x37; 32]);
        hear(&node, clock, robin, "Robin", Some(at(45.01, -122.0)), 1_000);
        let me = own_key(&node);
        listing(
            &node,
            clock,
            R1,
            &[
                entry(&[0x37, 0x37, 0x37], None, Some(at(45.5, -122.5))),
                entry(&me[..3], Some("Me"), Some(at(45.6, -122.6))),
                entry(&me[..2], Some("Me too"), Some(at(45.7, -122.7))),
            ],
            2_000,
        );
        // The device saying where it is is not a pin either.
        node.sort_placed(None, &ANY);
        let placed = all(&node);
        assert_eq!(placed.len(), 1, "{:?}", names(&node));
        assert_eq!(
            placed[0].id,
            PlaceId::Node(address_of(&robin).as_str().try_into().unwrap())
        );
        assert_eq!(placed[0].source, PlaceSource::Own);
        assert_eq!(placed[0].position, at(45.01, -122.0).center());
        // Projected from the cell's center in double precision.
        let ((south, west), (north, east)) = at(45.01, -122.0).bounds();
        assert_eq!(
            placed[0].world,
            umsh_ux_communicator::map::World::from_degrees(
                (f64::from(south) + f64::from(north)) / 2.0,
                (f64::from(west) + f64::from(east)) / 2.0,
            )
        );
        assert!(placed[0].cell_m > 0 && !placed[0].coarse());
        assert_eq!(placed[0].hops, Some(1));
        assert!(!placed[0].saved);
    }

    /// Without a position of its own, a node has one pin, from the
    /// freshest listing that reports it under any of its hints; a hint
    /// matched to no node is a subject of its own. When the freshest has
    /// no position, there is no pin, not an older one's.
    #[test]
    fn the_freshest_listing_places_a_node_by_its_key_or_its_hint() {
        let sim = device();
        let (node, clock) = started(&sim);
        let quiet = PublicKey([0x33; 32]);
        hear(&node, clock, quiet, "Quiet", None, 1_000);
        let unknown = [0xAB, 0xCD, 0xEF];
        listing(
            &node,
            clock,
            R1,
            &[
                entry(&[0x33, 0x33, 0x33], None, Some(at(45.1, -122.1))),
                entry(&unknown, Some("Far"), Some(at(45.2, -122.2))),
            ],
            10_000,
        );
        listing(
            &node,
            clock,
            R2,
            &[
                entry(&[0x33, 0x33], None, Some(at(45.3, -122.3))),
                entry(&unknown, Some("Far"), Some(at(45.4, -122.4))),
            ],
            20_000,
        );
        node.sort_placed(None, &ANY);
        let placed = all(&node);
        assert_eq!(names(&node), ["Far", "Quiet"]);
        let (far, quiet_pin) = (&placed[0], &placed[1]);
        assert_eq!(far.id, PlaceId::Hint(unknown, 3));
        assert_eq!(far.position, at(45.4, -122.4).center());
        assert_eq!(reporter(far), Some(address_of(&R2)));
        assert_eq!(
            quiet_pin.id,
            PlaceId::Node(address_of(&quiet).as_str().try_into().unwrap())
        );
        assert_eq!(quiet_pin.position, at(45.3, -122.3).center());
        assert_eq!(reporter(quiet_pin), Some(address_of(&R2)));

        // Read again, R2 reports both without positions: neither has a pin,
        // though R1 still places them.
        listing(
            &node,
            clock,
            R2,
            &[
                entry(&[0x33, 0x33], None, None),
                entry(&unknown, Some("Far"), None),
            ],
            30_000,
        );
        node.sort_placed(None, &ANY);
        assert_eq!(names(&node), Vec::<String>::new());

        // Equally fresh, the first in hint order wins: here the shorter.
        listing(
            &node,
            clock,
            R1,
            &[entry(&[0x33, 0x33, 0x33], None, Some(at(45.1, -122.1)))],
            40_000,
        );
        listing(
            &node,
            clock,
            R2,
            &[entry(&[0x33, 0x33], None, Some(at(45.3, -122.3)))],
            40_000,
        );
        node.sort_placed(None, &ANY);
        let placed = all(&node);
        assert_eq!(placed.len(), 1);
        assert_eq!(reporter(&placed[0]), Some(address_of(&R2)));
    }

    /// The map shows nodes as recent as asked, saved ones alone when
    /// asked, and those whose names match.
    #[test]
    fn places_are_filtered_by_recency_saved_and_name() {
        let sim = device();
        let (node, clock) = started(&sim);
        let (robin, _) = saved_robin(&sim, &node, clock);
        hear(&node, clock, robin, "Robin", Some(at(45.01, -122.0)), 3_000);
        hear(
            &node,
            clock,
            PublicKey([0x38; 32]),
            "Wren",
            Some(at(45.02, -122.0)),
            3_000,
        );
        clock.set(2 * 60 * 60 * 1_000);
        hear(
            &node,
            clock,
            PublicKey([0x39; 32]),
            "Lark",
            Some(at(45.03, -122.0)),
            2 * 60 * 60 * 1_000,
        );
        let sorted = |recency, saved_only, name| {
            node.sort_placed(
                Some((45.0, -122.0)),
                &Filters {
                    recency,
                    saved_only,
                    name,
                },
            );
            names(&node)
        };
        assert_eq!(sorted(Recency::Any, false, ""), ["Robin", "Wren", "Lark"]);
        assert_eq!(sorted(Recency::Hour, false, ""), ["Lark"]);
        assert_eq!(sorted(Recency::Day, true, ""), ["Robin"]);
        assert_eq!(sorted(Recency::Any, false, "wr"), ["Wren"]);
        assert_eq!(all(&node)[0].heard.as_str(), "1h");
    }

    /// No more than [`MAX_PLACED`] are placed, after the filters, the
    /// nearest the fix kept; without one, the nearest the node heard most
    /// recently.
    #[test]
    fn the_nearest_are_kept_past_the_cap() {
        use umsh_ux_communicator::model::MAX_PLACED;
        let sim = device();
        let (node, clock) = started(&sim);
        // 32 heard, northward from the fix, the farthest heard last.
        for i in 1..=32u8 {
            let lat = 45.0 + f32::from(i) * 0.01;
            hear(
                &node,
                clock,
                PublicKey([i; 32]),
                &format!("N{i:02}"),
                Some(at(lat, -122.0)),
                u64::from(i) * 1_000,
            );
        }
        // 32 more, farther still, reported by two repeaters.
        let hints: Vec<[u8; 3]> = (33..=64u8).map(|i| [0xE0, i, 0]).collect();
        let names_of: Vec<String> = (33..=64u8).map(|i| format!("H{i:02}")).collect();
        let reported = |range: core::ops::Range<usize>| -> Vec<PeerRepeaterEntry<'_>> {
            range
                .map(|n| {
                    let lat = 45.0 + (33 + n) as f32 * 0.01 + 0.003;
                    entry(&hints[n], Some(names_of[n].as_str()), Some(at(lat, -122.0)))
                })
                .collect()
        };
        listing(&node, clock, R1, &reported(0..16), 100_000);
        listing(&node, clock, R2, &reported(16..32), 100_000);
        events(&node);

        node.sort_placed(Some((45.0, -122.0)), &ANY);
        let near = names(&node);
        assert_eq!(near.len(), MAX_PLACED);
        assert_eq!(near.first().map(String::as_str), Some("N01"));
        assert_eq!(near.last().map(String::as_str), Some("H48"));

        // The filters come first: past the cap no longer, all are placed.
        node.sort_placed(Some((45.0, -122.0)), &Filters { name: "h", ..ANY });
        assert_eq!(node.placed_count(), 32);

        // Without a fix, the nearest N32, heard last, are kept, by name.
        node.sort_placed(None, &ANY);
        let near = names(&node);
        assert_eq!(near.len(), MAX_PLACED);
        let mut by_name = near.clone();
        by_name.sort();
        assert_eq!(near, by_name);
        assert!(near.contains(&"N32".to_string()) && near.contains(&"H33".to_string()));
        assert!(!near.contains(&"N01".to_string()) && !near.contains(&"H64".to_string()));
    }

    /// The generation changes when what is placed does, not when the same
    /// is gathered again a while later.
    #[test]
    fn the_generation_changes_only_with_what_is_placed() {
        let sim = device();
        let (node, clock) = started(&sim);
        hear(
            &node,
            clock,
            PublicKey([0x37; 32]),
            "Robin",
            Some(at(45.01, -122.0)),
            1_000,
        );
        node.sort_placed(None, &ANY);
        let first = node.placed_generation();
        assert_eq!(node.placed(0).unwrap().heard.as_str(), "now");
        clock.set(10 * 60 * 1_000);
        node.sort_placed(None, &ANY);
        assert_eq!(node.placed_generation(), first, "only older");
        assert_eq!(node.placed(0).unwrap().heard.as_str(), "9m");
        clock.set(15 * 60 * 1_000);
        assert_eq!(
            node.placed(0).unwrap().heard.as_str(),
            "14m",
            "aged as read"
        );

        hear(
            &node,
            clock,
            PublicKey([0x38; 32]),
            "Wren",
            Some(at(45.02, -122.0)),
            15 * 60 * 1_000,
        );
        node.sort_placed(None, &ANY);
        let second = node.placed_generation();
        assert_ne!(second, first);
        hear(
            &node,
            clock,
            PublicKey([0x38; 32]),
            "Wren",
            Some(at(45.05, -122.0)),
            16 * 60 * 1_000,
        );
        node.sort_placed(None, &ANY);
        assert_ne!(node.placed_generation(), second, "Wren moved");
    }

    /// A node advertising a new position, a listing that places nodes, and
    /// a placed peer forgotten each call for the places to be gathered
    /// again; the same position again does not.
    #[test]
    fn what_changes_the_places_says_so() {
        let sim = device();
        let (node, clock) = started(&sim);
        let changed =
            |node: &CommunicatorNode<Port>| events(node).contains(&NodeEvent::PlacesChanged);
        let (robin, peer) = saved_robin(&sim, &node, clock);
        hear(&node, clock, robin, "Robin", Some(at(45.01, -122.0)), 3_000);
        assert!(changed(&node));
        hear(&node, clock, robin, "Robin", Some(at(45.01, -122.0)), 4_000);
        assert!(!changed(&node), "where it was");
        hear(&node, clock, robin, "Robin", Some(at(45.02, -122.0)), 5_000);
        assert!(changed(&node));
        hear(&node, clock, PublicKey([0x38; 32]), "Wren", None, 5_000);
        assert!(!changed(&node), "nowhere");
        hear(
            &node,
            clock,
            PublicKey([0x39; 32]),
            "Lark",
            Some(at(45.03, -122.0)),
            6_000,
        );
        assert!(changed(&node), "a heard node too");

        listing(&node, clock, R1, &[entry(&[0xAB, 0xCD], None, None)], 7_000);
        assert!(!changed(&node), "nothing placed");
        listing(
            &node,
            clock,
            R1,
            &[entry(&[0xAB, 0xCD], None, Some(at(45.4, -122.0)))],
            8_000,
        );
        assert!(changed(&node));
        listing(&node, clock, R1, &[entry(&[0xAB, 0xCD], None, None)], 9_000);
        assert!(changed(&node), "no longer placed");

        node.forget_peer(peer);
        let after = events(&node);
        assert!(after.contains(&NodeEvent::PeerRemoved(peer)));
        assert!(after.contains(&NodeEvent::PlacesChanged));
        node.sort_placed(None, &ANY);
        let robin_pin = all(&node)
            .into_iter()
            .find(|p| p.name.as_str() == "Robin")
            .unwrap();
        assert!(!robin_pin.saved, "heard still, no longer saved");
    }

    /// A node heard again where it was shows how it was heard now without
    /// the places gathered again; heard after a quiet spell, it may now be
    /// recent enough, and the places say so.
    #[test]
    fn a_node_heard_again_shows_it_at_once() {
        let sim = device();
        let (node, clock) = started(&sim);
        let robin = PublicKey([0x37; 32]);
        hear(&node, clock, robin, "Robin", Some(at(45.01, -122.0)), 1_000);
        node.sort_placed(None, &ANY);
        events(&node);
        let generation = node.placed_generation();
        clock.set(10 * 60 * 1_000);
        assert_eq!(all(&node)[0].heard.as_str(), "9m");
        hear_over(
            &node,
            clock,
            robin,
            "Robin",
            Some(at(45.01, -122.0)),
            10 * 60 * 1_000,
            3,
        );
        assert!(!events(&node).contains(&NodeEvent::PlacesChanged));
        let placed = all(&node);
        assert_eq!(placed[0].heard.as_str(), "now");
        assert_eq!(placed[0].hops, Some(3));
        assert_eq!(placed[0].bars, None, "not heard directly");
        assert_eq!(node.placed_generation(), generation);
        // Unheard for the narrowest recency, then heard: the map gathers
        // again, as it may now admit it.
        let later = 10 * 60 * 1_000 + 60 * 60 * 1_000;
        hear(&node, clock, robin, "Robin", Some(at(45.01, -122.0)), later);
        assert!(events(&node).contains(&NodeEvent::PlacesChanged));
        // One not placed says nothing, however long it was quiet.
        hear(&node, clock, PublicKey([0x38; 32]), "Wren", None, later);
        assert!(!events(&node).contains(&NodeEvent::PlacesChanged));
    }

    /// A node's answer to an identity request comes unsigned, in a sealed
    /// unicast: its location places it all the same.
    #[test]
    fn an_unsigned_answer_places_the_node() {
        let sim = device();
        let (node, clock) = started(&sim);
        let robin = PublicKey([0x37; 32]);
        hear_signed(
            &node,
            clock,
            robin,
            "Robin",
            Some(at(45.01, -122.0)),
            1_000,
            1,
            None,
        );
        assert!(events(&node).contains(&NodeEvent::PlacesChanged));
        node.sort_placed(None, &ANY);
        assert_eq!(names(&node), ["Robin"]);
        assert_eq!(all(&node)[0].position, at(45.01, -122.0).center());
    }

    /// Whatever the filters leave, the node heard most recently is where
    /// an empty map looks.
    #[test]
    fn the_latest_place_is_kept_whatever_the_filters() {
        let sim = device();
        let (node, clock) = started(&sim);
        hear_over(
            &node,
            clock,
            PublicKey([0x37; 32]),
            "Robin",
            Some(at(45.01, -122.0)),
            1_000,
            1,
        );
        hear_over(
            &node,
            clock,
            PublicKey([0x38; 32]),
            "Wren",
            Some(at(46.5, -121.0)),
            9_000,
            1,
        );
        node.sort_placed(
            None,
            &Filters {
                saved_only: true,
                ..ANY
            },
        );
        assert_eq!(node.placed_count(), 0);
        let latest = node.latest_place().expect("heard with a position");
        assert_eq!(latest.name.as_str(), "Wren");
        assert_eq!(latest.position, at(46.5, -121.0).center());
    }

    /// A repeater's saturated last-heard figure is no age to show, and
    /// older than any recency but "any time".
    #[test]
    fn a_saturated_figure_is_long_ago() {
        let sim = device();
        let (node, clock) = started(&sim);
        let hint = [0xAB, 0xCD, 0xEF];
        let mut long_ago = entry(&hint, Some("Far"), Some(at(45.2, -122.2)));
        long_ago.last_heard_min = Some(u16::MAX);
        listing(&node, clock, R1, &[long_ago], 10_000);
        node.sort_placed(None, &ANY);
        let placed = all(&node);
        assert_eq!(names(&node), ["Far"]);
        assert!(placed[0].heard.is_empty(), "{}", placed[0].heard);
        for recency in [Recency::Hour, Recency::Day, Recency::Week] {
            node.sort_placed(None, &Filters { recency, ..ANY });
            assert_eq!(node.placed_count(), 0, "{recency:?}");
        }
    }

    /// A listing entry under a hint the device has is the device, though
    /// a peer shares the hint: that peer is never put where the device is.
    #[test]
    fn a_hint_the_device_has_never_places_a_peer() {
        let sim = device();
        let (node, clock) = started(&sim);
        let me = own_key(&node);
        let mut twin = [0x99; 32];
        twin[..2].copy_from_slice(&me[..2]);
        hear(&node, clock, PublicKey(twin), "Twin", None, 1_000);
        listing(
            &node,
            clock,
            R1,
            &[entry(&me[..2], None, Some(at(45.7, -122.7)))],
            2_000,
        );
        node.sort_placed(None, &ANY);
        assert_eq!(names(&node), Vec::<String>::new());
    }

    /// A node outside the places is found once, then read from what was
    /// found until what places nodes changes.
    #[test]
    fn a_node_located_outside_the_places_is_gathered_once() {
        let sim = device();
        let (store, reads) = Counted::new();
        let (node, clock) = started_with(&sim, store);
        let robin = PublicKey([0x37; 32]);
        let wren = PublicKey([0x38; 32]);
        hear(&node, clock, robin, "Robin", Some(at(45.01, -122.0)), 1_000);
        hear(&node, clock, wren, "Wren", None, 1_000);
        events(&node);
        // Robin is left out by name; Wren is placed nowhere.
        node.sort_placed(None, &Filters { name: "zz", ..ANY });
        assert_eq!(node.placed_count(), 0);
        let id = |key: &PublicKey| PlaceId::Node(address_of(key).as_str().try_into().unwrap());
        for key in [robin, wren] {
            let first = store_reads(&reads, || _ = node.locate(&id(&key)));
            assert!(first > 0);
            let again = store_reads(&reads, || _ = node.locate(&id(&key)));
            assert_eq!(again, 0);
        }
        assert!(node.locate(&id(&wren)).is_none());
        // Wren places itself: once that is taken, it is found.
        hear(&node, clock, wren, "Wren", Some(at(45.02, -122.0)), 2_000);
        assert!(events(&node).contains(&NodeEvent::PlacesChanged));
        let found = node.locate(&id(&wren)).expect("placed now");
        assert_eq!(found.position, at(45.02, -122.0).center());
        assert_eq!(found.heard.as_str(), "now");
    }
}

/// The payload of each frame `facade` sends of `intent`.
fn spoken_in_parts(
    facade: &mut ChatFacade,
    conversation: ConversationKey,
    intent: ComposeIntent<'_>,
) -> Vec<Vec<u8>> {
    let batch = facade.compose(conversation, 1, intent, None, 0).unwrap();
    let outbound = facade.commit(batch).unwrap();
    outbound
        .transmissions()
        .iter()
        .map(|transmission| transmission.payload.to_vec())
        .collect()
}

/// Only the first part of a member's long message came before the node
/// stopped. Started again, it asks the member, by the key it kept, for
/// every part, and the message fills in where it was.
#[test]
fn the_missing_parts_of_a_message_are_asked_for_after_a_restart() {
    let sim = device();
    identify(&sim);
    let flash = SharedFlash::new(64 * 4096);
    let public = WellKnownGroups::derive().public;
    let key = PublicKey([0x37; 32]);
    let (mut robin, conversation) = member_session(key, public, "Robin");
    let said = "The upper trail is washed out past the second crossing. ".repeat(6);
    let parts = spoken_in_parts(&mut robin, conversation, text(&said));
    assert!(parts.len() >= 2, "{}", parts.len());

    let first = node_on(&sim, &flash);
    first.arrive(Arrival::Text(received(&public, key, &parts[0])));
    let chat = public_chat(&first);
    let partial = first.row_id(chat, 0).unwrap();
    assert!(first.row_message(chat, 0).unwrap().parts.is_some());
    drop(first);

    let (second, clock) = node_and_clock_on(&sim, &flash);
    assert!(second.repairable(chat, partial));
    assert!(second.request_repair(chat, partial));
    assert!(!second.repairable(chat, partial), "asked already");
    let shown = second.message(chat, partial).unwrap();
    assert_eq!(
        shown.parts.map(|parts| parts.coming),
        Some(true),
        "awaited again"
    );

    let mut asked = Vec::new();
    for second_of in 1..=2 * parts.len() as u64 + 2 {
        clock.set(second_of * 1_000);
        second.tick();
        while let Some(departure) = second.depart() {
            let request = umsh_text::codec::parse(departure.payload()).unwrap();
            assert!(request.group_resend);
            asked.extend(request.sequence.and_then(|sequence| sequence.fragment));
            second.departed(departure, Sent::Unsendable);
        }
    }
    let asked: Vec<u8> = asked.iter().map(|fragment| fragment.index).collect();
    assert_eq!(asked, (0..parts.len() as u8).collect::<Vec<_>>());

    for part in &parts {
        second.arrive(Arrival::Text(received(&public, key, part)));
    }
    let whole = second.message(chat, partial).unwrap();
    assert_eq!(&*whole.text, said.as_str());
    assert_eq!(whole.parts, None);
    assert_eq!(second.rows(chat), 1, "{:?}", row_ids(&second, chat));
}

/// What `facade`, a member with nothing left to send again, answers
/// `request` from `node` with.
fn refused(
    facade: &mut ChatFacade,
    conversation: ConversationKey,
    node: PublicKey,
    request: &[u8],
    now_ms: u64,
) -> Vec<Vec<u8>> {
    let ConversationKey::GroupChat { group } = conversation else {
        panic!("a member's conversation");
    };
    let source = TextSource::GroupDirect { group, peer: node };
    facade.receive(source, request, now_ms).unwrap();
    let mut answers = Vec::new();
    loop {
        let drain = facade.drain();
        if drain.is_empty() {
            return answers;
        }
        for output in &drain.outputs {
            if let ChatOutput::Lookup(lookup) = output {
                facade.archive_result(lookup.request_id, ArchiveResult::Unknown, now_ms);
            }
        }
        let sent = drain.outbound.transmissions().iter();
        answers.extend(sent.map(|transmission| transmission.payload.to_vec()));
    }
}

/// A member who no longer has a message answers so for each part asked
/// for, and the missing ones are not offered to be asked for again.
#[test]
fn missing_parts_their_sender_no_longer_has_are_not_asked_for_again() {
    let sim = device();
    identify(&sim);
    let flash = SharedFlash::new(64 * 4096);
    let public = WellKnownGroups::derive().public;
    let key = PublicKey([0x37; 32]);
    let (mut robin, conversation) = member_session(key, public, "Robin");
    let said = "The upper trail is washed out past the second crossing. ".repeat(6);
    let parts = spoken_in_parts(&mut robin, conversation, text(&said));
    _ = robin.drain();
    let first = node_on(&sim, &flash);
    first.arrive(Arrival::Text(received(&public, key, &parts[0])));
    let chat = public_chat(&first);
    let partial = first.row_id(chat, 0).unwrap();
    drop(first);

    let (second, clock) = node_and_clock_on(&sim, &flash);
    let device = PublicKey(umsh_core::base58::decode(second.address().as_bytes()).unwrap());
    assert!(second.request_repair(chat, partial));
    let mut refusals = 0;
    for at in 1..=2 * parts.len() as u64 + 2 {
        clock.set(at * 1_000);
        second.tick();
        while let Some(departure) = second.depart() {
            let request = departure.payload().to_vec();
            second.departed(departure, Sent::Unsendable);
            for answer in refused(&mut robin, conversation, device, &request, at * 1_000) {
                let message = umsh_text::codec::parse(&answer).unwrap();
                assert_eq!(
                    message.message_type,
                    umsh_text::MessageType::MessageUnavailable
                );
                assert!(message.sequence.unwrap().fragment.is_some());
                refusals += 1;
                second.arrive(Arrival::Text(received(&public, key, &answer)));
            }
        }
    }
    assert!(refusals > 0);

    let settled = |shown: Parts| {
        assert!(!shown.coming);
        assert!(!shown.askable);
        assert!(shown.gaps.is_settled(), "{shown:?}");
    };
    settled(second.row_message(chat, 0).unwrap().parts.unwrap());
    assert!(!second.repairable(chat, partial));
    drop(second);
    let third = node_on(&sim, &flash);
    settled(third.row_message(chat, 0).unwrap().parts.unwrap());
    assert!(!third.repairable(chat, partial));
}

/// A message edited or deleted while it was still arriving stays so once
/// what was reassembling it would have given up.
#[test]
fn a_revision_of_a_message_still_arriving_stands() {
    let public = WellKnownGroups::derive().public;
    let key = PublicKey([0x37; 32]);
    let said = "The upper trail is washed out past the second crossing. ".repeat(6);
    for body in ["The upper trail is out", ""] {
        let sim = device();
        let (node, clock) = started(&sim);
        let (mut robin, conversation) = member_session(key, public, "Robin");
        let batch = robin
            .compose(conversation, 1, text(&said), None, 0)
            .unwrap();
        let original = umsh_text::engine::ComposeRef::Handle(batch.mutations[0].handle);
        let outbound = robin.commit(batch).unwrap();
        let part = &outbound.transmissions()[0].payload;
        node.arrive(Arrival::Text(received(&public, key, part)));
        let chat = public_chat(&node);
        assert!(node.row_message(chat, 0).unwrap().parts.unwrap().coming);

        let intent = if body.is_empty() {
            ComposeIntent::Delete { original }
        } else {
            ComposeIntent::Edit { original, body }
        };
        let (_, payload) = spoken(&mut robin, conversation, intent);
        node.arrive(Arrival::Text(received(&public, key, &payload)));
        for at in [1_000, 100_000, 200_000] {
            clock.set(at);
            node.tick();
            let shown = node.row_message(chat, 0).unwrap();
            assert_eq!(&*shown.text, body);
            assert_eq!(shown.deleted, body.is_empty());
            assert_eq!(shown.parts, None);
        }
    }
}

/// The missing parts of a message can be asked for until its sender no
/// longer answers for it, and the row says so when they cannot.
#[test]
fn a_row_is_read_again_once_its_missing_parts_cannot_be_asked_for() {
    const WINDOW_MS: u64 = 15 * 60 * 1_000;
    let sim = device();
    let (store, reads) = Counted::new();
    let (node, clock) = started_with(&sim, store);
    let public = WellKnownGroups::derive().public;
    let key = PublicKey([0x37; 32]);
    let (mut robin, conversation) = member_session(key, public, "Robin");
    let said = "The upper trail is washed out past the second crossing. ".repeat(6);
    let parts = spoken_in_parts(&mut robin, conversation, text(&said));
    node.arrive(Arrival::Text(received(&public, key, &parts[0])));
    let chat = public_chat(&node);
    let partial = node.row_id(chat, 0).unwrap();
    let askable = || node.row_message(chat, 0).unwrap().parts.unwrap().askable;
    assert!(!askable(), "still arriving");
    clock.set(100_000);
    node.tick();
    assert!(askable());

    assert!(node.request_repair(chat, partial));
    assert!(!askable(), "asked for");
    while let Some(departure) = node.depart() {
        node.departed(departure, Sent::Unsendable);
    }
    for at in 101..300 {
        clock.set(at * 1_000);
        node.tick();
    }
    assert!(askable(), "with no answer");

    clock.set(WINDOW_MS - 1);
    node.tick();
    events(&node);
    assert_eq!(store_reads(&reads, || assert!(askable())), 0);
    clock.set(WINDOW_MS);
    node.tick();
    let changed = NodeEvent::MessageChanged {
        chat,
        message: partial,
    };
    assert_eq!(events(&node), [changed]);
    assert!(!askable());
    assert!(!node.repairable(chat, partial));
}

/// How long ago a message from before a restart came is not known until
/// the time is, and neither is whether its sender may still be asked.
#[test]
fn a_row_is_read_again_once_the_time_is_known() {
    let sim = device();
    identify(&sim);
    let flash = SharedFlash::new(64 * 4096);
    let public = WellKnownGroups::derive().public;
    let key = PublicKey([0x37; 32]);
    let (mut robin, conversation) = member_session(key, public, "Robin");
    let said = "The upper trail is washed out past the second crossing. ".repeat(6);
    let parts = spoken_in_parts(&mut robin, conversation, text(&said));
    let first = node_on(&sim, &flash);
    first.arrive(Arrival::Text(received(&public, key, &parts[0])));
    let chat = public_chat(&first);
    drop(first);

    let (second, clock) = node_and_clock_on(&sim, &flash);
    let askable = || second.row_message(chat, 0).unwrap().parts.unwrap().askable;
    clock.unset.store(true, Ordering::Relaxed);
    assert!(!askable());
    clock.unset.store(false, Ordering::Relaxed);
    assert!(askable());
}

// ─── Limits ──────────────────────────────────────────────────────────

/// Whom the chats of a limited node last published as accepted.
static PUBLISHED_LIMITED: std::sync::Mutex<Vec<[u8; 32]>> = std::sync::Mutex::new(Vec::new());

fn publish_limited(keys: &[[u8; 32]]) {
    *PUBLISHED_LIMITED.lock().unwrap() = keys.to_vec();
}

/// Sets a PIN and limits the node to `level` from its own interface.
fn limit<S: ChatStore>(node: &CommunicatorNode<Port, S>, clock: &TestClock, level: LimitsLevel) {
    node.set_limits_pin("2468");
    node.pump();
    assert!(node.limits().unwrap().pin_set);
    node.set_limits(level);
    clock.set(clock.now_ms() + 1_000);
    node.pump();
    let limits = node.limits().unwrap();
    assert_eq!(limits.level, level);
    assert!(limits.pin_set);
    assert!(!limits.unlocked);
    events(node);
}

/// Enters `pin` as the PIN screen does, and what it came to.
fn enter<S: ChatStore>(node: &CommunicatorNode<Port, S>, pin: &str) -> Unlock {
    if let Some(outcome) = node.unlock(pin) {
        return outcome;
    }
    node.pump();
    assert!(events(node).contains(&NodeEvent::SettingsChanged));
    let outcome = node.unlock_outcome().expect("the session answered");
    assert_eq!(node.unlock_outcome(), None, "taken once");
    outcome
}

#[test]
fn limits_need_a_pin_and_lift_while_it_is_entered() {
    let sim = device();
    let (node, clock) = node(&sim);
    assert_eq!(
        node.limits(),
        Some(Limits {
            level: LimitsLevel::Off,
            pin_set: false,
            unlocked: false,
        })
    );

    // No PIN, no limits: nothing could lift them here.
    node.set_limits(LimitsLevel::Settings);
    assert!(events(&node).contains(&NodeEvent::SettingRefused(Setting::Limits)));
    assert_eq!(node.limits().unwrap().level, LimitsLevel::Off);

    limit(&node, clock, LimitsLevel::Settings);
    assert!(node.limits().unwrap().covers(LimitsLevel::Settings));
    assert!(!node.limits().unwrap().covers(LimitsLevel::Supervised));
    assert!(sim.borrow().kept_limits().is_some(), "kept apart");

    // A covered setting is refused, and one the limits leave free is not.
    node.set_name("Borrowed");
    node.set_brightness(40);
    clock.set(3_000);
    node.pump();
    let seen = events(&node);
    assert!(seen.contains(&NodeEvent::SettingRefused(Setting::Name)));
    assert!(!seen.contains(&NodeEvent::SettingRefused(Setting::Brightness)));
    assert_ne!(node.device_name().as_str(), "Borrowed");

    assert_eq!(enter(&node, "1357"), Unlock::Wrong);
    assert!(!node.limits().unwrap().unlocked);
    assert_eq!(enter(&node, "2468"), Unlock::Ok);
    assert!(node.limits().unwrap().unlocked);
    assert!(!node.limits().unwrap().covers(LimitsLevel::Settings));
    node.set_name("Borrowed");
    clock.set(4_000);
    node.pump();
    assert_eq!(node.device_name().as_str(), "Borrowed");

    // Locking brings them back.
    node.relock();
    node.pump();
    assert!(events(&node).contains(&NodeEvent::SettingsChanged));
    assert!(node.limits().unwrap().covers(LimitsLevel::Settings));
}

/// Wrong PINs past the free tries impose a wait, which the node answers
/// itself until it is over.
#[test]
fn too_many_wrong_pins_are_waited_out() {
    let sim = device();
    let (node, clock) = node(&sim);
    limit(&node, clock, LimitsLevel::Settings);
    for _ in 0..5 {
        assert_eq!(enter(&node, "0000"), Unlock::Wrong);
    }
    let wait = node.unlock_wait();
    assert!(wait > 0);
    assert_eq!(node.unlock("2468"), Some(Unlock::Wait(wait)));
    clock.set(clock.now_ms() + 5_000);
    assert_eq!(node.unlock_wait(), wait - 5);
    clock.set(clock.now_ms() + u64::from(wait) * 1_000);
    assert_eq!(node.unlock_wait(), 0);
    // A PIN longer than any is never right, and never asked about.
    assert_eq!(node.unlock("123456789"), Some(Unlock::Wrong));
}

/// What would change the chats before the device answers is refused here
/// first, so a refusal loses nothing.
#[test]
fn limited_changes_to_the_chats_are_refused_before_they_are_made() {
    let sim = device();
    let (node, clock) = started(&sim);
    let crew = node.add_group("Trail Crew").unwrap();
    let robin = PublicKey([0x37; 32]);
    let peer = node.keep_peer(&address_of(&robin)).unwrap();
    let member = node.known_member(&address_of(&robin)).unwrap();
    node.save_peer(&member).unwrap();
    clock.set(1_000);
    node.pump();
    limit(&node, clock, LimitsLevel::Settings);

    let before = chats(&node).len();
    node.leave_group(crew.id);
    assert!(events(&node).contains(&NodeEvent::SettingRefused(Setting::Limits)));
    assert_eq!(chats(&node).len(), before, "its messages are kept");
    assert!(node.add_group("Night Shift").is_none());
    assert!(events(&node).contains(&NodeEvent::SettingRefused(Setting::Limits)));

    // Lifting the limits without the PIN opens nothing while the device
    // has yet to answer, and it refuses.
    node.set_limits(LimitsLevel::Off);
    node.leave_group(crew.id);
    assert!(events(&node).contains(&NodeEvent::SettingRefused(Setting::Limits)));
    assert_eq!(chats(&node).len(), before, "its messages are kept");
    clock.set(1_500);
    node.pump();
    assert!(node.limits().unwrap().covers(LimitsLevel::Settings));
    events(&node);

    // Peers are free until they are limited too.
    node.forget_peer(peer);
    assert!(!events(&node).contains(&NodeEvent::SettingRefused(Setting::Limits)));
    node.save_peer(&node.known_member(&address_of(&robin)).unwrap())
        .unwrap();
    clock.set(2_000);
    node.pump();

    assert_eq!(enter(&node, "2468"), Unlock::Ok);
    node.set_limits(LimitsLevel::Supervised);
    node.relock();
    clock.set(3_000);
    node.pump();
    assert!(node.limits().unwrap().covers(LimitsLevel::Supervised));
    events(&node);
    node.forget_peer(peer);
    assert!(events(&node).contains(&NodeEvent::SettingRefused(Setting::Limits)));
    assert!(node.peer(peer).unwrap().saved, "still saved");
}

/// Supervised, only saved peers are reached and accepted: a stranger's
/// request chat taken up earlier is refused, and no one unsaved is saved
/// or messaged, but for the peer a contact exchange in person admits.
#[test]
fn supervised_reaches_saved_peers_alone() {
    let sim = device();
    let (node, clock) = started(&sim);
    node.publish_accepted(publish_limited);
    let alice = PublicKey([0x37; 32]);
    let robin = PublicKey([0x38; 32]);
    let sam = PublicKey([0x39; 32]);
    let hear = |from: PublicKey, body: &str| {
        let payload = composed_to(from, None, body);
        node.arrive(Arrival::Text(addressed_frame(None, from, &payload, false)));
    };
    // Alice's request is taken up, and Robin is saved.
    hear(alice, "Over by the gate");
    node.accept_chat(node.request_at(0).unwrap());
    node.save_peer(&node.known_member(&address_of(&robin)).unwrap())
        .unwrap();
    clock.set(1_000);
    node.pump();
    assert!(PUBLISHED_LIMITED.lock().unwrap().contains(&alice.0));

    limit(&node, clock, LimitsLevel::Supervised);
    assert_eq!(node.refuse_strangers(), Some(false), "never written back");
    let published = PUBLISHED_LIMITED.lock().unwrap().clone();
    assert!(published.contains(&robin.0));
    assert!(!published.contains(&alice.0));

    hear(alice, "Still there?");
    hear(robin, "On my way");
    assert_eq!(node.strangers_refused(), 1);

    let sams = node.keep_peer(&address_of(&sam)).unwrap();
    assert!(!node.can_reach(sams));
    let robins = node.saved_peer(&address_of(&robin)).unwrap();
    assert!(node.can_reach(robins));
    assert!(
        node.direct_chat(&address_of(&sam), "Sam", &node.avatar())
            .is_none()
    );
    assert!(
        node.direct_chat(&address_of(&robin), "Robin", &node.avatar())
            .is_some()
    );
    assert!(
        node.save_peer(&node.known_member(&address_of(&sam)).unwrap())
            .is_none()
    );
    node.set_peer_alias(sams, Some("Sam"));
    assert_ne!(node.peer(sams).unwrap().name, "Sam", "named only as saved");
    node.save_kept_peer(sams);
    assert!(!node.peer(sams).unwrap().saved);

    // Entered, the PIN lifts the limits on reaching, though only saved
    // peers are still accepted.
    assert_eq!(enter(&node, "2468"), Unlock::Ok);
    assert!(node.can_reach(sams));
    assert!(!PUBLISHED_LIMITED.lock().unwrap().contains(&alice.0));
}

/// A peer a contact exchange admits may be saved once while the peers are
/// limited, and no other.
#[test]
fn a_contact_exchange_admits_its_peer_once() {
    let sim = device();
    identify(&sim);
    let mut settings = Settings::new(Port(sim.clone()));
    let mut ignore = |_| {};
    settings.pump(0, &mut ignore);
    settings.set_limits_pin("2468");
    settings.pump(10, &mut ignore);
    assert!(settings.set_limits(LimitsLevel::Supervised));
    settings.pump(20, &mut ignore);
    assert!(settings.limited(LimitsLevel::Supervised));

    let met = [0x51; 32];
    assert!(!settings.may_save(&met));
    settings.admit(Some(met));
    assert!(settings.may_save(&met));
    assert!(!settings.may_save(&[0x52; 32]));
    assert!(settings.save_peer(&met));
    settings.pump(30, &mut ignore);
    assert!(settings.peers().contains(&met), "the device saved them");
    // Kept until the exchange closes, which clears it on the device too.
    assert!(settings.may_save(&met));
    settings.admit(None);
    assert!(!settings.may_save(&met));

    // Closing the exchange lets an admission go unspent.
    let other = [0x53; 32];
    settings.admit(Some(other));
    settings.admit(None);
    assert!(!settings.may_save(&other));
    assert!(settings.save_peer(&other));
    settings.pump(40, &mut ignore);
    assert!(!settings.peers().contains(&other), "the device refused");
}

/// A level changed elsewhere reaches the node, and locks it again.
#[test]
fn limits_changed_elsewhere_reach_the_node() {
    let sim = device();
    let (node, clock) = node(&sim);
    limit(&node, clock, LimitsLevel::Settings);
    assert_eq!(enter(&node, "2468"), Unlock::Ok);

    sim.borrow_mut().attach();
    while sim.borrow_mut().take_outbound().is_some() {}
    let mut request = [0u8; 32];
    let len = frame::prop_set(&mut request, 2, prop::LIMITS, &[2]).unwrap();
    let mut encoded = vec![0u8; hdlc::max_encoded_len(len)];
    let len = hdlc::encode_frame(&request[..len], &mut encoded).unwrap();
    sim.borrow_mut().ingest(&encoded[..len], 0).unwrap();

    clock.set(5_000);
    node.pump();
    assert!(events(&node).contains(&NodeEvent::SettingsChanged));
    let limits = node.limits().unwrap();
    assert_eq!(limits.level, LimitsLevel::Supervised);
    assert!(!limits.unlocked, "locked again");
}
